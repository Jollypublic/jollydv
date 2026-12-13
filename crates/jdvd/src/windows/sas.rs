//! The attention sequence wired (gates PA-04 and PA-65).
//!
//! A console host's channel holds a [`Sequence`]: the client's validated keys go through `sas_trigger`'s
//! [`Trigger`], and a fired Ctrl+Alt+Del is one task on the blocking pool. It reads the library's availability and
//! the policy value, asks `sas_plan`'s [`decide`], and for a plan that calls makes `sas_guard`'s guarded write if
//! the plan writes, sends, then deletes. `SendSAS` runs there, never on the async runtime, and so do the
//! sequence's reads and writes. The task's answer, the agent's `input_desktop` and the relay's timer feed
//! `sas_plan`'s [`Attempt`], started on the desktop of the fire; each outcome is logged and returned for
//! `console_state`. [`serve`] runs `sas_guard`'s `recover` on the service's `block_on` future, before its
//! listener binds and again at the stop when a marker is owed, and waits for a task in flight when serving ends,
//! inside the stop's grace. Built on Windows, and in tests on every target against the seams' fakes.

use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use futures_util::FutureExt;
use jdv_platform_win::followed_desktops::kind_of;
use jdv_platform_win::sas::Sas;
use jdv_platform_win::sas_guard::{Written, recover};
use jdv_platform_win::sas_plan::{Attempt, CONFIRM, Kind, Outcome, Plan, Refusal, decide};
use jdv_platform_win::sas_policy::SasPolicy;
use jdv_platform_win::sas_trigger::{Pass, Trigger};
use jdv_proto::control::SasOutcome;
use jdv_proto::input::Key;
use tokio::task::JoinHandle;

const LOG: &str = "jdv::sas";
/// How often the relay looks for a task's answer; the task takes milliseconds.
const POLL: Duration = Duration::from_millis(20);

/// A task's answer: sent, or the outcome of sending nothing.
type Answer = Result<(), SasOutcome>;

/// The process's seams and its one task in flight.
pub(crate) struct Seams {
    sas: Arc<dyn Sas + Send + Sync>,
    policy: Arc<dyn SasPolicy + Send + Sync>,
    /// The service's name when jdvd runs under the service control manager; `None` in the foreground.
    service: Option<&'static str>,
    in_flight: Mutex<Option<JoinHandle<Answer>>>,
    /// A failed delete or clear left the marker set: the next task and the stop try again.
    owed: AtomicBool,
}

impl Seams {
    pub(crate) fn new(
        sas: Arc<dyn Sas + Send + Sync>,
        policy: Arc<dyn SasPolicy + Send + Sync>,
        service: Option<&'static str>,
    ) -> Arc<Self> {
        let (in_flight, owed) = (Mutex::new(None), AtomicBool::new(false));
        Arc::new(Self {
            sas,
            policy,
            service,
            in_flight,
            owed,
        })
    }

    /// `SoftwareSASGeneration` as read now: the selftest's `sas` reads it before and after a sequence.
    pub(crate) fn read_policy(&self) -> jdv_platform_win::sas_plan::Policy {
        self.policy.read()
    }

    /// `sas_guard`'s `recover` for the service, logged; a failure leaves it owed.
    fn recover(&self, when: &str) {
        let Some(service) = self.service else { return };
        let r = recover(self.policy.as_ref(), service);
        self.owed.store(r.is_err(), Ordering::Relaxed);
        match r {
            Ok(found) => log::info!(target: LOG, "policy marker {when}: {found:?}"),
            Err(f) => {
                log::warn!(target: LOG, "policy marker {when}: {:?} failed: {:?}", f.call, f.code)
            }
        }
    }
}

/// The process's Win32 seams, made by the first call: the service's start makes them with its name before any
/// channel asks; in the foreground a channel makes them with none.
#[cfg(windows)]
pub(crate) fn win32(service: Option<&'static str>) -> Arc<Seams> {
    use jdv_platform_win::{sas, sas_policy};
    static SEAMS: std::sync::OnceLock<Arc<Seams>> = std::sync::OnceLock::new();
    let make = || {
        Seams::new(
            Arc::new(sas::Win32Sas),
            Arc::new(sas_policy::Win32SasPolicy),
            service,
        )
    };
    SEAMS.get_or_init(make).clone()
}

/// Awaits `serve`, the service's serving, after `sas_guard`'s `recover`, so before its listener binds; then waits
/// for a task in flight, and tries an owed marker once more.
pub(crate) async fn serve<F: Future>(seams: Arc<Seams>, serve: F) -> F::Output {
    seams.recover("at start");
    let served = serve.await;
    let task = seams
        .in_flight
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .take();
    if let Some(task) = task {
        let _ = task.await;
    }
    if seams.owed.load(Ordering::Relaxed) {
        seams.recover("at stop");
    }
    served
}

/// The task: the reads and `decide`, then for a plan that calls the guarded write, the call and the delete.
fn run(seams: &Seams) -> Answer {
    if seams.owed.load(Ordering::Relaxed) {
        seams.recover("before the sequence");
    }
    let (library, policy) = (seams.sas.availability(), seams.policy.read());
    let service = seams.service.unwrap_or_default();
    let written = match decide(library, seams.service.is_some(), policy) {
        Plan::Refuse(why) => {
            log::warn!(target: LOG, "not sent: {why:?}; {library:?}, service {service:?}, {policy:?}");
            return Err(match why {
                Refusal::Unavailable => SasOutcome::Unavailable,
                Refusal::PolicyDisallows => SasOutcome::Policy,
            });
        }
        Plan::Call => None,
        // Only for a value read absent: `write` writes 3 whatever is there.
        Plan::WriteCallDelete(_) => match Written::write(seams.policy.as_ref(), service) {
            Ok(written) => Some(written),
            Err(f) => {
                log::warn!(target: LOG, "not sent: {:?} failed with {:?}", f.call, f.code);
                return Err(SasOutcome::Policy);
            }
        },
    };
    let sent = seams.sas.send();
    if let Some(Err(f)) = written.map(Written::finish) {
        seams.owed.store(true, Ordering::Relaxed);
        log::warn!(target: LOG, "the value may remain: {:?} failed with {:?}", f.call, f.code);
    }
    if let Err(e) = sent {
        log::warn!(target: LOG, "not sent: {e}");
        return Err(SasOutcome::Unavailable);
    }
    log::info!(target: LOG, "sent, {policy:?}");
    Ok(())
}

/// A console channel's attention sequence.
pub(crate) struct Sequence {
    seams: Arc<Seams>,
    trigger: Trigger,
    attempt: Attempt,
    /// The agent's last `input_desktop`; before its first, a start can only be `sent`.
    kind: Option<Kind>,
    /// When a start on `Default` is `no_effect`, while it waits.
    due: Option<Instant>,
    /// From a fire to its start: the input desktop at the fire, and whether a secure one was reported since.
    fired: Option<(Kind, bool)>,
    dropped: u64,
}

impl Sequence {
    pub(crate) fn new(seams: Arc<Seams>) -> Self {
        let (trigger, attempt, dropped) = (Trigger::new(), Attempt::new(), 0);
        Self {
            seams,
            trigger,
            attempt,
            kind: None,
            due: None,
            fired: None,
            dropped,
        }
    }

    /// Whether a validated `key` body goes on to the agent: a fired Delete and its key-up do not.
    pub(crate) fn on_key(&mut self, body: &[u8], now: Instant) -> bool {
        let Ok(key) = Key::decode(body) else {
            return true;
        };
        let pass = self.trigger.on(key.code, key.pressed);
        if pass == Pass::Fire {
            self.fire(now);
        }
        pass == Pass::Forward
    }

    /// One sequence at a time: a trigger while a task is in flight or within 2 s of the last start is dropped and
    /// counted.
    fn fire(&mut self, now: Instant) {
        self.poll(now);
        let busy = self.attempt.busy(now);
        let mut in_flight = self
            .seams
            .in_flight
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if busy || in_flight.as_ref().is_some_and(|task| !task.is_finished()) {
            self.dropped += 1;
            log::info!(target: LOG, "Ctrl+Alt+Del dropped: one at a time ({} so far)", self.dropped);
            return;
        }
        let seams = self.seams.clone();
        *in_flight = Some(tokio::task::spawn_blocking(move || run(&seams)));
        self.fired = Some((self.kind.unwrap_or(Kind::Other), false));
    }

    /// The agent's `input_desktop` report `name`.
    pub(crate) fn on_desktop(&mut self, name: &str, now: Instant) -> Option<SasOutcome> {
        let kind = kind_of(name);
        self.kind = Some(kind);
        // A switch while the task runs, or before its answer is taken, still confirms it.
        if let Some((_, secure)) = &mut self.fired {
            *secure |= kind == Kind::Secure;
        }
        let answered = self.poll(now);
        let outcome = self.attempt.on_desktop(kind, now).map(of);
        self.report(outcome).or(answered)
    }

    /// The relay's timer, at [`Self::deadline`].
    pub(crate) fn tick(&mut self, now: Instant) -> Option<SasOutcome> {
        let answered = self.poll(now);
        let outcome = self.attempt.tick(now).map(of);
        self.report(outcome).or(answered)
    }

    /// When [`Self::tick`] is due: soon while a task is in flight, and at the end of a wait for the desktop.
    pub(crate) fn deadline(&self, now: Instant) -> Option<Instant> {
        let pending = self
            .seams
            .in_flight
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let polled = pending
            .as_ref()
            .filter(|_| self.fired.is_some())
            .map(|_| now + POLL);
        polled.into_iter().chain(self.due).min()
    }

    /// A new epoch: until its agent reports, a start can only be `sent`.
    pub(crate) fn on_epoch(&mut self) {
        self.kind = None;
    }

    /// A detach or a supersede: the held keys are forgotten.
    pub(crate) fn reset(&mut self) {
        self.trigger.reset();
    }

    /// The task's answer once it has come: a sequence sent starts the attempt on the input desktop of now.
    fn poll(&mut self, now: Instant) -> Option<SasOutcome> {
        // Only a task this sequence started: another's, left in the process's slot, is not its answer.
        self.fired.as_ref()?;
        let task = {
            let mut in_flight = self
                .seams
                .in_flight
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            in_flight.take_if(|task| task.is_finished())?
        };
        let (kind, secure) = self.fired.take().unwrap_or((Kind::Other, false));
        // A task that panicked: nothing says it sent. Polled outside the coop budget, which would make a finished
        // task read as pending once the relay's burst has spent it (#2237).
        let answer = tokio::task::unconstrained(task)
            .now_or_never()
            .and_then(Result::ok);
        if let Err(outcome) = answer.unwrap_or(Err(SasOutcome::Unavailable)) {
            return self.report(Some(outcome));
        }
        // A tick before each start: a start that replaces a waiting one still reports the earlier outcome.
        let earlier = self.attempt.tick(now).map(of);
        self.report(earlier);
        let started = self.attempt.start(now, kind);
        self.due = started.is_none().then_some(now + CONFIRM);
        let seen = secure
            .then(|| self.attempt.on_desktop(Kind::Secure, now))
            .flatten();
        self.report(started.or(seen).map(of))
    }

    fn report(&mut self, outcome: Option<SasOutcome>) -> Option<SasOutcome> {
        if let Some(outcome) = outcome {
            self.due = None;
            log::info!(target: LOG, "attention sequence: {outcome:?}");
        }
        outcome
    }
}

fn of(outcome: Outcome) -> SasOutcome {
    match outcome {
        Outcome::Confirmed => SasOutcome::Confirmed,
        Outcome::NoEffect => SasOutcome::NoEffect,
        Outcome::Sent => SasOutcome::Sent,
    }
}

#[cfg(test)]
pub(crate) mod tests;
