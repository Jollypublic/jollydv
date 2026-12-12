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

use jdv_platform_win::console::{Seen, Tracker};
use jdv_platform_win::leave::{Event, Leave};
use jdv_platform_win::supervisor::{Input, Output, Supervisor};
use tokio::sync::{Mutex, mpsc, watch};
use tokio::time::{Instant, sleep_until};

use crate::agent_relay::{AgentChannel, ChannelError};
use crate::sessions::{CONSOLE, Created, Exited, Platform, Registry, SHUTDOWN_GRACE};
use crate::win_lock::{Outcome, on_leave};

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
mod tests {
    use super::*;
    use crate::agent_relay::tests::{frame, read_msg, ready, report};
    use crate::lifecycle::tests::{PAUSE, SHUTDOWN};
    use crate::sessions::tests::serving::{self, Client, next_answering, select, start_as};
    use crate::sessions::tests::{ip, own};
    use crate::sessions::{Attached, End, Gone};
    use crate::tiles::tests::{tile, tmsg};
    use futures_util::SinkExt;
    use jdv_platform_win::console::RETRY;
    use jdv_platform_win::leave::GRACE;
    use jdv_platform_win::membership::Recheck;
    use jdv_platform_win::supervisor::{FAIL_AFTER, FIRST_DELAY};
    use jdv_proto::control::{Bye, Codec, Control, Error, ErrorCode};
    use jdv_proto::frame::FLAG_CBOR;
    use jdv_proto::local::Start;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};
    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt, DuplexStream};
    use tokio::sync::oneshot;

    const START: u16 = 0x7F01;

    #[cfg(unix)]
    type Far = tokio::net::UnixStream;
    #[cfg(windows)]
    type Far = DuplexStream;
    /// A launched agent's end of the channel and its process: dropping both is its exit.
    type Agent<S = Far> = (S, oneshot::Sender<()>);

    /// The channel's ends, the agent's holding `ready` and `layout_report`; a create runs on a blocking thread.
    #[cfg(unix)]
    fn ends() -> (crate::platform::AgentEnd, Far) {
        use std::io::Write;
        let (jdvd, mut agent) = std::os::unix::net::UnixStream::pair().unwrap();
        agent.write_all(&[ready(1), report()].concat()).unwrap();
        agent.set_nonblocking(true).unwrap();
        (jdvd, Far::from_std(agent).unwrap())
    }

    #[cfg(windows)]
    fn ends() -> (crate::platform::AgentEnd, Far) {
        let (jdvd, mut agent) = tokio::io::duplex(1 << 16);
        let startup = [ready(1), report()].concat();
        let rt = tokio::runtime::Handle::current();
        rt.block_on(agent.write_all(&startup)).unwrap();
        (jdvd, agent)
    }

    /// A console host whose creates launch agents, or fail while `fail` is set; on console session 1, or none
    /// while `no_console` is set. A create waits for `gate`'s go, if one is set.
    #[derive(Default)]
    struct Host {
        launches: AtomicUsize,
        kills: Arc<AtomicUsize>,
        fail: AtomicBool,
        no_console: AtomicBool,
        agents: std::sync::Mutex<Vec<Agent>>,
        gate: std::sync::Mutex<Option<std::sync::mpsc::Receiver<()>>>,
    }

    impl Platform for Arc<Host> {
        fn account(&self, user: &str) -> std::io::Result<(String, u32)> {
            Ok((user.into(), 1000))
        }

        fn recheck(&self, _: Option<crate::tokens::WinAccount>) -> Recheck {
            Recheck::Ok
        }

        fn create(
            &self,
            _: &str,
            _: u32,
            _: &str,
            _: &std::path::Path,
            _: std::net::IpAddr,
        ) -> std::io::Result<Created> {
            self.launches.fetch_add(1, SeqCst);
            let gate = self.gate.lock().unwrap().take();
            if let Some(go) = gate {
                let _ = go.recv();
            }
            if self.fail.load(SeqCst) {
                return Err(std::io::ErrorKind::Other.into());
            }
            let ((agent, far), (tx, rx)) = (ends(), oneshot::channel());
            self.agents.lock().unwrap().push((far, tx));
            let kills = self.kills.clone();
            let kill = Box::new(move || _ = kills.fetch_add(1, SeqCst));
            let exited = Box::pin(async move {
                let _ = rx.await;
                End::Failed
            });
            Ok(Created {
                agent,
                kill,
                exited,
            })
        }

        fn console(&self) -> bool {
            true
        }

        fn console_session(&self) -> Option<u32> {
            (!self.no_console.load(SeqCst)).then_some(1)
        }
    }

    type Reg = Arc<Registry<Arc<Host>>>;

    fn host() -> (Reg, Arc<Host>) {
        let host = Arc::new(Host::default());
        let r = Registry::new(host.clone(), "jdv-agent.exe".into());
        (Arc::new(r), host)
    }

    /// The agent the host launched last.
    async fn launched(host: &Host) -> Agent {
        loop {
            if let Some(a) = host.agents.lock().unwrap().pop() {
                return a;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    }

    /// alice's select on `r`, as the registry attaches it: no connection.
    async fn selected(r: &Reg) -> Attached {
        r.select("alice", ip(), &own()).await.unwrap()
    }

    // The registry's seams for the supervisor: a create into the console session, the console session now, and the
    // holder let go with the agent-failure reply while the session stays.
    #[tokio::test]
    async fn the_registry_launches_and_lets_a_holder_go_with_the_failure_reply() {
        let (r, host) = host();
        let mut attach = selected(&r).await;
        let _first = launched(&host).await;
        let reg = r.clone();
        let next = tokio::task::spawn_blocking(move || reg.launch())
            .await
            .unwrap();
        assert!(next.is_ok());
        assert_eq!(count(&host.launches), 2);
        assert_eq!(r.console_session(), Some(1));
        host.no_console.store(true, SeqCst);
        assert_eq!(r.console_session(), None);
        // Another attach's failure (here a newer one's) keeps this holder; its own lets it go.
        r.fail_holder(CONSOLE, 2);
        assert!(attach.superseded.try_recv().is_err());
        r.fail_holder(CONSOLE, 1);
        assert!(matches!(attach.superseded.await, Ok(Gone::Failed)));
        assert_eq!(r.count(), 1, "the session stays");
        host.fail.store(true, SeqCst);
        let reg = r.clone();
        let failed = tokio::task::spawn_blocking(move || reg.launch())
            .await
            .unwrap();
        assert!(failed.is_err());
    }

    /// A console session as its create leaves it, without the registry's record: its supervisor's handle, and its
    /// first agent, which runs.
    fn supervised() -> (
        Reg,
        Arc<Host>,
        Events,
        Arc<Mutex<AgentChannel>>,
        Agent<DuplexStream>,
    ) {
        let (r, host) = host();
        let ((agent, sock), (exit, exited)) = (tokio::io::duplex(1 << 16), oneshot::channel());
        let kills = host.kills.clone();
        let ch = AgentChannel::new(sock, 0).with_kill(move || _ = kills.fetch_add(1, SeqCst));
        let channel = Arc::new(Mutex::new(ch));
        let exited = Box::pin(async move {
            let _ = exited.await;
            End::Failed
        });
        let events = spawn(&r, channel.clone(), exited);
        (r, host, events, channel, (agent, exit))
    }

    /// The agent's next message but `client_alive`.
    async fn msg(a: &mut (impl AsyncRead + Unpin)) -> (u16, Vec<u8>) {
        loop {
            let m = read_msg(a).await;
            if m.0 != crate::agent_relay::CLIENT_ALIVE {
                return m;
            }
        }
    }

    /// The types of the agent's messages of the next `us` microseconds.
    async fn within(a: &mut (impl AsyncRead + Unpin), us: u64) -> Vec<u16> {
        let (mut got, end) = (Vec::new(), Instant::now() + Duration::from_micros(us));
        while let Ok(m) = tokio::time::timeout_at(end, msg(a)).await {
            got.push(m.0);
        }
        got
    }

    fn count(n: &AtomicUsize) -> usize {
        n.load(SeqCst)
    }

    #[tokio::test(start_paused = true)]
    async fn a_supersede_keeps_the_agent() {
        let (_r, host, events, _, (mut a, _exit)) = supervised();
        let (old, mut new) = (Leaving::new(&events, 1), Leaving::new(&events, 2));
        // The superseded attach ends after the newer one came, whatever its connection saw: no leave.
        drop(old);
        assert!(within(&mut a, 2 * GRACE).await.is_empty());
        // The newer one's `bye logout` is a leave at once.
        new.why = Event::ByeLogout;
        drop(new);
        assert_eq!(within(&mut a, 1).await, [PAUSE, SHUTDOWN]);
        assert_eq!(count(&host.kills), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn a_stopped_agent_is_killed_at_its_exit_or_at_5_s() {
        for exits in [true, false] {
            let (_r, host, events, _, (mut a, exit)) = supervised();
            // No attach comes in the grace of the select that created the session: a leave.
            assert_eq!(within(&mut a, GRACE + 1).await, [PAUSE, SHUTDOWN]);
            // Its exit runs the kill; without one the kill comes at 5 s, even though the session ends before.
            let mut held = (Some(events), Some(exit));
            match exits {
                true => held.1 = None,
                false => held.0 = None,
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
            assert_eq!(count(&host.kills), usize::from(exits));
            tokio::time::sleep(SHUTDOWN_GRACE).await;
            assert_eq!(count(&host.kills), 1);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn an_attach_as_the_grace_runs_out_keeps_the_agent() {
        let (_r, host, events, channel, (mut a, _exit)) = supervised();
        // The next attach has the channel as the grace runs out, and the supervisor hears of it only after.
        let held = channel.lock().await;
        tokio::time::sleep(Duration::from_micros(GRACE + 1)).await;
        let attach = Leaving::new(&events, 1);
        drop(held);
        assert!(within(&mut a, 2 * GRACE).await.is_empty());
        drop(attach);
        assert_eq!(within(&mut a, GRACE + 1).await, [PAUSE, SHUTDOWN]);
        assert_eq!((count(&host.launches), count(&host.kills)), (0, 0));
    }

    #[tokio::test(start_paused = true)]
    async fn an_exit_is_restarted_after_the_back_off_and_a_leave_stops_the_next_agent() {
        let (_r, host, events, _, (a, exit)) = supervised();
        let attach = Leaving::new(&events, 1);
        let exited = Instant::now();
        drop((a, exit));
        let mut b = launched(&host).await;
        assert!(exited.elapsed() >= Duration::from_micros(FIRST_DELAY));
        assert_eq!((count(&host.launches), count(&host.kills)), (1, 1));
        drop(attach);
        assert_eq!(within(&mut b.0, GRACE + 1).await, [PAUSE, SHUTDOWN]);
        // With no agent running, an attach launches.
        drop(b);
        let _attach = Leaving::new(&events, 2);
        launched(&host).await;
        assert_eq!(count(&host.launches), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn a_session_the_registry_let_go_of_launches_nothing() {
        let (_r, host, events, _, (a, exit)) = supervised();
        let attach = Leaving::new(&events, 1);
        // As at `jdv session close`: the registry lets go, the holder's attach goes on for now, the agent exits.
        drop(events);
        drop((a, exit));
        tokio::time::sleep(Duration::from_secs(60)).await;
        assert_eq!(count(&host.launches), 0);
        drop(attach);
    }

    #[tokio::test(start_paused = true)]
    async fn an_attach_launches_and_a_leave_stops_after_30_s() {
        let (r, host) = host();
        let attach = selected(&r).await;
        let mut a = launched(&host).await;
        assert_eq!(count(&host.launches), 1);
        let left = Instant::now();
        drop(attach);
        assert_eq!(within(&mut a.0, GRACE + 1).await, [PAUSE, SHUTDOWN]);
        assert!(left.elapsed() >= Duration::from_micros(GRACE));
        tokio::time::sleep(SHUTDOWN_GRACE - Duration::from_millis(1)).await;
        assert_eq!(count(&host.kills), 0);
        tokio::time::sleep(Duration::from_millis(2)).await;
        assert_eq!(count(&host.kills), 1, "terminated at 5 s");
    }

    #[tokio::test(start_paused = true)]
    async fn the_session_survives_its_agent() {
        let (r, host) = host();
        drop(selected(&r).await);
        let mut a = launched(&host).await;
        assert_eq!(within(&mut a.0, GRACE + 1).await, [PAUSE, SHUTDOWN]);
        drop(a);
        tokio::time::sleep(Duration::from_secs(1)).await;
        let rows: Vec<_> = r.list().into_iter().map(|s| (s.id, s.attached)).collect();
        assert_eq!(rows, [(CONSOLE.to_owned(), false)]);
        // The next attach is to the same session, and launches its next agent.
        let again = selected(&r).await;
        launched(&host).await;
        assert_eq!((r.count(), count(&host.launches)), (1, 2));
        assert!(again.leaving.is_some());
    }

    #[tokio::test(start_paused = true)]
    async fn an_exit_with_no_console_waits_and_is_not_a_failure() {
        let (r, host) = host();
        let _attach = selected(&r).await;
        let a = launched(&host).await;
        // As at a sign-out: the console session goes, and then the agent.
        host.no_console.store(true, SeqCst);
        drop(a);
        tokio::time::sleep(Duration::from_secs(10)).await;
        assert_eq!(count(&host.launches), 1, "nothing to launch into");
        // The next console session gets its agent at the tracker's next look, with no back-off.
        host.no_console.store(false, SeqCst);
        let back = Instant::now();
        launched(&host).await;
        assert!(back.elapsed() <= Duration::from_micros(RETRY));
        assert_eq!(count(&host.launches), 2);
    }

    /// A new connection of alice's, its select sent.
    async fn connect(r: &Reg) -> Client {
        let tokens = Arc::new(std::sync::Mutex::new(crate::tokens::Tokens::default()));
        let tok = crate::login::lock(&tokens).issue("alice", 1000, std::time::Instant::now());
        let (_, mut c) = start_as(r.clone(), Codec::Vp9, tokens, tok.unwrap(), 0).await;
        c.send(select("owner")).await.unwrap();
        c
    }

    /// The next agent launched, once it is sent `start`, with that `start`.
    async fn started(host: &Host) -> (Agent, Start) {
        let mut a = launched(host).await;
        loop {
            let (ty, body) = msg(&mut a.0).await;
            if ty == START {
                return (a, Start::decode(&body).unwrap());
            }
        }
    }

    /// Attached, its `clock`s answered; the first agent sends frame 7 and tile 4, then exits: the second agent and
    /// its `start`.
    async fn reattached() -> (Reg, Arc<Host>, Agent, Start) {
        let (r, host) = host();
        let mut c = connect(&r).await;
        tokio::spawn(async move { while next_answering(&mut c).await.is_some() {} });
        let (mut a, start) = started(&host).await;
        let bases = (start.frame_seq_base, start.tile_seq_base);
        assert_eq!((start.epoch, bases), (1, (Some(0), Some(0))));
        let sent = [frame(7), tmsg(tile(4, 7, b""))].concat();
        a.0.write_all(&sent).await.unwrap();
        drop(a);
        let (b, start) = started(&host).await;
        (r, host, b, start)
    }

    #[tokio::test(start_paused = true)]
    async fn an_agent_exit_while_attached_reattaches_with_a_new_epoch_and_the_bases() {
        let (_r, host, _b, start) = reattached().await;
        let bases = (start.frame_seq_base, start.tile_seq_base);
        assert_eq!((start.epoch, bases), (2, (Some(7), Some(4))));
        assert_eq!(count(&host.launches), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn a_frame_at_or_below_the_base_is_a_violation() {
        let (_r, host, mut b, _) = reattached().await;
        b.0.write_all(&frame(7)).await.unwrap();
        // That agent is ended at once (the first one's kill ran at its exit), and the next numbers on from the base.
        assert_eq!(msg(&mut b.0).await.0, SHUTDOWN);
        assert_eq!(count(&host.kills), 2);
        drop(b);
        let (_c, start) = started(&host).await;
        let got = (start.epoch, start.frame_seq_base, count(&host.launches));
        assert_eq!(got, (3, Some(7), 3));
    }

    #[tokio::test(start_paused = true)]
    async fn thirty_seconds_of_failed_restarts_send_the_failure_reply() {
        let (r, host) = host();
        let mut c = connect(&r).await;
        let (a, _) = started(&host).await;
        host.fail.store(true, SeqCst);
        let exited = Instant::now();
        drop(a);
        let error = loop {
            if let (crate::auth::TYPE_ERROR, body) = next_answering(&mut c).await.unwrap() {
                break Error::decode(&body).unwrap().code;
            }
        };
        assert_eq!(error, ErrorCode::Internal);
        assert!(exited.elapsed() >= Duration::from_micros(FAIL_AFTER));
        let bye = next_answering(&mut c).await.unwrap();
        assert_eq!(Bye::decode(&bye.1).unwrap().reason, "shutdown");
        assert!(count(&host.launches) > 5, "restarts were tried");
        assert_eq!(r.count(), 1, "the session stays");
    }

    #[tokio::test(start_paused = true)]
    async fn bye_logout_while_no_agent_runs_signs_out() {
        let (r, host) = host();
        let mut c = connect(&r).await;
        let (a, _) = started(&host).await;
        host.fail.store(true, SeqCst);
        drop(a);
        tokio::time::sleep(Duration::from_secs(1)).await;
        let bye = Bye {
            reason: "logout".into(),
        };
        c.send(serving::msg(0x000F, FLAG_CBOR, &bye.encode()))
            .await
            .unwrap();
        assert!(
            next_answering(&mut c).await.is_none(),
            "closed with no reply, long before the bound"
        );
    }

    // A real clock: the create runs on a blocking thread, which a paused clock doesn't wait for.
    #[tokio::test]
    async fn a_launch_in_flight_as_the_registry_lets_go_is_killed() {
        let (_r, host, events, _, (a, exit)) = supervised();
        let (go, gate) = std::sync::mpsc::channel();
        *host.gate.lock().unwrap() = Some(gate);
        let _attach = Leaving::new(&events, 1);
        drop((a, exit));
        // The restart's create has begun when the registry lets go (`jdv session close`), and then it returns.
        while count(&host.launches) == 0 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        drop(events);
        go.send(()).unwrap();
        let mut b = launched(&host).await;
        // That agent is killed, not put in the channel: its end closes (or resets, with its startup unread), and
        // both agents' kills have run.
        let mut buf = [0; 1];
        let read = tokio::time::timeout(Duration::from_secs(5), b.0.read(&mut buf)).await;
        assert!(matches!(read.expect("the end closes"), Ok(0) | Err(_)));
        let killed = async {
            while count(&host.kills) < 2 {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(5), killed)
            .await
            .expect("both kills");
        assert_eq!(count(&host.launches), 1);
    }

    // A real clock, as above: the create has returned, and its `put` waits for the channel when the registry lets go.
    #[tokio::test]
    async fn a_launch_put_as_the_registry_lets_go_is_killed() {
        let (_r, host, events, channel, (a, exit)) = supervised();
        let (go, gate) = std::sync::mpsc::channel();
        *host.gate.lock().unwrap() = Some(gate);
        let _attach = Leaving::new(&events, 1);
        drop((a, exit));
        while count(&host.launches) == 0 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        // The exit is handled and the create has begun: the channel is held until after the registry lets go.
        let held = channel.lock().await;
        go.send(()).unwrap();
        let mut b = launched(&host).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        drop(events);
        drop(held);
        let mut buf = [0; 1];
        let read = tokio::time::timeout(Duration::from_secs(5), b.0.read(&mut buf)).await;
        assert!(matches!(read.expect("the end closes"), Ok(0) | Err(_)));
        assert_eq!((count(&host.launches), count(&host.kills)), (1, 2));
        assert!(!channel.lock().await.runs(), "never put in the channel");
    }

    #[tokio::test(start_paused = true)]
    async fn a_leave_while_an_older_holder_lets_go_is_not_lost() {
        let (_r, _host, events, channel, (mut a, _exit)) = supervised();
        let old = Leaving::new(&events, 1);
        // The superseded holder is still pausing when the newer attach's token dies.
        let held = channel.lock().await;
        let mut new = Leaving::new(&events, 2);
        drop(old);
        new.why = Event::TokenExpired;
        drop(new);
        tokio::time::sleep(Duration::from_secs(1)).await;
        drop(held);
        assert_eq!(within(&mut a, 1_000_000).await, [PAUSE, SHUTDOWN]);
    }
}
