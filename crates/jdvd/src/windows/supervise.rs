//! Supervision wired (ADR-001 A2 decision 5; spec/local-channel.md §1.2). One task per console session feeds
//! jdv-platform-win's supervisor, its leave rule and its console tracker. The registry tells it of each
//! attach ([`Leaving`], which says how the attach ended), the create's `exited` of the agent's exit, and the
//! platform's console query of the console session. It launches through the registry's create and puts each new
//! agent into the session's channel after its startup, so the session's record, its epochs and its `frame_seq` and
//! `tile_seq` bases outlive the agent. A leave gets `pause`, then `shutdown`, and the kill at 5 s. An attach with no
//! agent waits for the next one (lifecycle.rs), which it sends `start`; a `Fail` gives the holder protocol §3's
//! agent-failure reply. Built on every target and run only on a console host.

use std::collections::VecDeque;
use std::sync::{Arc, Weak};
use std::time::Duration;

use jdv_platform_win::console_tracker::{Seen, Tracker};
use jdv_platform_win::leave::{Event, Leave};
use jdv_platform_win::supervisor::{Input, Output, Supervisor};
use tokio::sync::{Mutex, mpsc, watch};
use tokio::time::{Instant, sleep_until};

use crate::agent_relay::{AgentChannel, ChannelError};
use crate::sessions::{CONSOLE, Created, Exited, Platform, Registry, SHUTDOWN_GRACE};
use crate::windows::lock::{Outcome, on_leave};

/// What an attach tells the supervisor: when, what, and the attach's sequence number in the registry.
type Told = (Instant, Event, u64);
/// An agent's kill hook.
type Kill = Box<dyn FnOnce() + Send + Sync>;
/// The supervisor's events.
type Rx = mpsc::UnboundedReceiver<Told>;
/// How soon a `Left` that found the channel held (an older holder still letting go) is tried again.
const LEFT_RETRY: Duration = Duration::from_millis(100);

/// A console session's supervisor as the registry holds it: its events, the count of agents put in the channel,
/// and its life. Once the registry lets go of it (the session closed, or jdvd stopping), no agent is launched and no
/// holder failed.
pub(crate) struct Events {
    tx: mpsc::UnboundedSender<Told>,
    agents: watch::Receiver<u64>,
    _alive: Arc<()>,
}

/// An attach as the leave rule sees it: an `Attached` when made, and `why` it ended when dropped.
pub(crate) struct Leaving {
    tx: mpsc::UnboundedSender<Told>,
    agents: watch::Receiver<u64>,
    seq: u64,
    pub(crate) why: Event,
}

impl Leaving {
    /// Made under the registry's lock with the attach's sequence number, before the holder it supersedes is told.
    pub(crate) fn new(events: &Events, seq: u64) -> Self {
        let _ = events.tx.send((Instant::now(), Event::Attached, seq));
        let (tx, agents, why) = (events.tx.clone(), events.agents.clone(), Event::Dropped);
        Leaving {
            tx,
            agents,
            seq,
            why,
        }
    }

    /// Changes as each new agent goes into the channel.
    pub(crate) fn agents(&self) -> watch::Receiver<u64> {
        self.agents.clone()
    }
}

impl Drop for Leaving {
    fn drop(&mut self) {
        let _ = self.tx.send((Instant::now(), self.why, self.seq));
    }
}

/// Starts the supervisor of the console session whose first agent the create launched into `channel`.
pub(crate) fn spawn<P: Platform>(
    reg: &Arc<Registry<P>>,
    channel: Arc<Mutex<AgentChannel>>,
    exited: Exited,
) -> Events {
    let (tx, rx) = mpsc::unbounded_channel();
    let (alive, (launched, agents)) = (Arc::new(()), watch::channel(0));
    let mut run = Run {
        reg: Arc::downgrade(reg),
        channel,
        launched,
        alive: Arc::downgrade(&alive),
        sup: Supervisor::default(),
        leave: Leave::new(),
        tracker: Tracker::new(0),
        t0: Instant::now(),
        newest: 0,
        exited: Some(exited),
        kill: None,
        wait: None,
        left_retry: None,
        pending: VecDeque::new(),
    };
    // The create launched the first agent into the console session of that moment, for the select that attaches
    // next: within the leave's grace, or the agent is stopped.
    let session = reg.console_session().unwrap_or_default();
    let console = Input::Console(Seen::Console(session));
    for input in [console, Input::Attach, Input::Launched { session }] {
        run.sup.on(0, input);
    }
    run.leave.on(Event::Attached, 0);
    run.leave.on(Event::Dropped, 0);
    tokio::spawn(run.run(rx));
    Events {
        tx,
        agents,
        _alive: alive,
    }
}

struct Run<P: Platform> {
    reg: Weak<Registry<P>>,
    channel: Arc<Mutex<AgentChannel>>,
    /// The count of agents put in the channel, which an attach with no agent waits on.
    launched: watch::Sender<u64>,
    /// The registry's hold on the session.
    alive: Weak<()>,
    sup: Supervisor,
    leave: Leave,
    tracker: Tracker,
    /// The machines' clock is microseconds since this.
    t0: Instant,
    /// The newest attach's sequence number.
    newest: u64,
    /// The running agent's exit.
    exited: Option<Exited>,
    /// A stopped agent's kill hook and when it is due; the end of a back-off; when a `Left` owed is tried again.
    kill: Option<(Instant, Kill)>,
    wait: Option<Instant>,
    left_retry: Option<Instant>,
    /// Events that came during a lock's wait, taken before any new one.
    pending: VecDeque<Told>,
}

impl<P: Platform> Run<P> {
    fn us(&self, t: Instant) -> u64 {
        u64::try_from(t.duration_since(self.t0).as_micros()).unwrap_or(u64::MAX)
    }

    fn at(&self, us: u64) -> Instant {
        self.t0 + Duration::from_micros(us)
    }

    /// Until the registry and every attach have let go of the session.
    async fn run(mut self, mut events: Rx) {
        loop {
            if let Some((at, event, seq)) = self.pending.pop_front() {
                self.on_event(at, event, seq, &mut events).await;
                continue;
            }
            let now = self.us(Instant::now());
            let query = self.at(now + self.tracker.next_query(now));
            let (leave, kill) = (self.leave.deadline(), self.kill.as_ref());
            let timers = [
                leave.map(|us| self.at(us)),
                self.wait,
                kill.map(|k| k.0),
                self.left_retry,
            ];
            let due = timers.into_iter().flatten().fold(query, Instant::min);
            let exited = async {
                match self.exited.as_mut() {
                    Some(e) => e.await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                biased;
                e = events.recv() => match e {
                    Some((at, event, seq)) => self.on_event(at, event, seq, &mut events).await,
                    None => break,
                },
                _ = exited => self.on_exit().await,
                () = sleep_until(due) => self.on_time(&mut events).await,
            }
        }
        // The session has ended. A stopped agent still has until its 5 s, and then its kill.
        if let Some((due, kill)) = self.kill.take() {
            sleep_until(due).await;
            kill();
        }
    }

    /// An attach's news. An older attach's end is a supersede, whatever its connection saw: the newest was attached
    /// before it, and the registry had given it the session.
    async fn on_event(&mut self, at: Instant, event: Event, seq: u64, events: &mut Rx) {
        if seq < self.newest {
            return;
        }
        self.newest = seq;
        if self.leave.on(event, self.us(at)).is_some() {
            self.left(events).await;
        }
        if event == Event::Attached {
            // The newest attach holds the session, so a `Left` owed to an older one is void.
            self.left_retry = None;
            self.feed(Input::Attach).await;
        }
    }

    async fn on_time(&mut self, events: &mut Rx) {
        let now = Instant::now();
        let retry = self.left_retry.take_if(|r| *r <= now).is_some();
        if self.leave.on(Event::Tick, self.us(now)).is_some() || retry {
            self.left(events).await;
        }
        if self.wait.take_if(|w| *w <= now).is_some() {
            self.feed(Input::Tick).await;
        }
        if let Some((_, kill)) = self.kill.take_if(|k| k.0 <= now) {
            kill();
        }
        if self.tracker.next_query(self.us(now)) == 0 {
            self.query().await;
        }
    }

    /// The agent's process has ended, so a kill still owed runs now, and the channel's too if no attach saw the end.
    /// Then the tracker is woken and asked, and a supervisor tick decides.
    async fn on_exit(&mut self) {
        self.exited = None;
        if let Some((_, kill)) = self.kill.take() {
            kill();
        }
        let violated = {
            let mut ch = self.channel.lock().await;
            ch.fail(&ChannelError::Closed);
            ch.violated()
        };
        let exit = if violated {
            Input::Violated
        } else {
            Input::Exited
        };
        self.feed(exit).await;
        self.tracker.wake();
        self.query().await;
        self.feed(Input::Tick).await;
    }

    /// The leave rule's `Left`: `pause`, then `shutdown`, and the kill at 5 s unless the agent has exited
    /// by then. If the channel is held, by an older holder still letting go or by an attach that came as the grace
    /// ran out, the `Left` is tried again shortly, unless a newer attach's `Attached` comes first. Lock on leave
    /// first: an attach during its wait keeps the agent, and the supervisor never hears the `Left`.
    async fn left(&mut self, events: &mut Rx) {
        let channel = self.channel.clone();
        let Ok(mut ch) = channel.try_lock() else {
            self.left_retry = Some(Instant::now() + LEFT_RETRY);
            return;
        };
        // The registry isn't held through the wait.
        let lock = self.reg.upgrade().and_then(|r| r.lock_on_leave());
        if let Some(lock) = lock {
            let (newest, pending) = (self.newest, &mut self.pending);
            let attach = async {
                while let Some(told) = events.recv().await {
                    let newer = told.2 > newest;
                    pending.push_back(told);
                    if newer {
                        return;
                    }
                }
                std::future::pending().await
            };
            if on_leave(&mut ch, &lock, attach).await == Outcome::Kept {
                return;
            }
        }
        if self.sup.on(self.us(Instant::now()), Input::Left) == Some(Output::Stop) {
            self.kill = stop(&mut ch).await;
        }
    }

    /// The console session now: the tracker's report, if it has one, for the supervisor.
    async fn query(&mut self) {
        let session = self.reg.upgrade().and_then(|r| r.console_session());
        let now = self.us(Instant::now());
        if let Some(seen) = self.tracker.on_query(now, session) {
            self.feed(Input::Console(seen)).await;
        }
    }

    /// Feeds the supervisor `input`, and does what it says, and what it says to that in turn.
    async fn feed(&mut self, input: Input) {
        let mut out = self.sup.on(self.us(Instant::now()), input);
        while let Some(o) = out {
            out = match o {
                Output::Launch { session } => self.launch(session).await,
                // Protocol §3's agent-failure reply to the holder the supervisor decided on; the session stays.
                Output::Fail => {
                    if let Some(reg) = self.reg.upgrade().filter(|_| self.alive.strong_count() > 0)
                    {
                        reg.fail_holder(CONSOLE, self.newest);
                    }
                    None
                }
                Output::Wait(until) => {
                    self.wait = Some(self.at(until));
                    None
                }
                Output::AwaitConsole => {
                    self.tracker.wake();
                    None
                }
                // A launch that ended after a `Left`: that agent is stopped. (`Left`'s own `Stop` is `left`'s.)
                Output::Stop => {
                    let channel = self.channel.clone();
                    self.kill = stop(&mut *channel.lock().await).await;
                    None
                }
                // `Reattach`: the waiting attach sends the new agent `start`, with a new epoch and the bases
                // (lifecycle.rs).
                Output::Reattach => None,
            };
        }
    }

    /// A create into the console session of that moment, which the supervisor asked for as `session`.
    async fn launch(&mut self, session: u32) -> Option<Output> {
        let reg = self.reg.upgrade()?;
        let made = match self.alive.strong_count() {
            0 => Err("the session has ended".to_owned()),
            _ => match tokio::task::spawn_blocking(move || reg.launch()).await {
                Ok(Ok(c)) => self.put(c).await,
                Ok(Err(e)) => Err(format!("create failed: {e}")),
                Err(e) => Err(format!("create failed: {e}")), // a panic in the create
            },
        };
        let input = match made {
            Ok(exited) => {
                self.exited = Some(exited);
                self.launched.send_modify(|n| *n += 1);
                Input::Launched { session }
            }
            Err(why) => {
                log::warn!(target: "jdv::sessions", "session {CONSOLE}: the agent's launch: {why}");
                Input::LaunchFailed
            }
        };
        self.sup.on(self.us(Instant::now()), input)
    }

    /// Puts a launched agent into the channel and runs its startup; a failed one, or one whose session the registry
    /// let go of meanwhile (checked again under the lock, which `end` takes after it unregisters), has had its kill.
    async fn put(&mut self, c: Created) -> Result<Exited, String> {
        let ended = || "the session ended during the launch".to_owned();
        if self.alive.strong_count() == 0 {
            (c.kill)();
            return Err(ended());
        }
        let sock = match crate::platform::agent_stream(c.agent) {
            Ok(sock) => sock,
            Err(e) => {
                (c.kill)();
                return Err(format!("agent channel: {e}"));
            }
        };
        let mut ch = self.channel.lock().await;
        if self.alive.strong_count() == 0 {
            (c.kill)();
            return Err(ended());
        }
        ch.replace(sock, c.kill);
        let started = ch.startup().await;
        started.map_err(|e| format!("startup failed: {e:?}"))?;
        Ok(c.exited)
    }
}

/// `pause`, then `shutdown`, and the agent's kill, due at 5 s (spec/local-channel.md §1).
async fn stop(ch: &mut AgentChannel) -> Option<(Instant, Kill)> {
    let now = Instant::now();
    ch.pause().await;
    ch.shut_down().map(|kill| (now + SHUTDOWN_GRACE, kill))
}

#[cfg(test)]
mod tests;
