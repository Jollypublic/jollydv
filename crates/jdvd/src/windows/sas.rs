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
use jdv_platform_win::desktops::kind_of;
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
    let make = || Seams::new(Arc::new(sas::Win32), Arc::new(sas_policy::Win32), service);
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
pub(crate) mod tests {
    use std::io;
    use std::sync::mpsc;

    use jdv_platform_win::probe::{Code, Failure};
    use jdv_platform_win::sas_plan::{Availability, Policy};
    use jdv_platform_win::sas_policy::{Call, Fake};

    use super::*;

    const SVC: Option<&str> = Some("svc");
    pub(crate) const PRESENT: Availability = Availability::Present;
    const MS: Duration = Duration::from_millis(1);
    const CAD: [(&str, bool); 3] = [("ControlLeft", true), ("AltLeft", true), ("Delete", true)];

    /// A sender with a scripted availability that records the policy value at each send, held at `gate` if set.
    pub(crate) struct Sender {
        library: Availability,
        policy: Arc<Fake>,
        at_send: Mutex<Vec<Policy>>,
        gate: Mutex<Option<mpsc::Receiver<()>>>,
    }

    impl Sas for Sender {
        fn send(&self) -> io::Result<()> {
            if let Some(gate) = self.gate.lock().unwrap().as_ref() {
                gate.recv().unwrap();
            }
            self.at_send.lock().unwrap().push(self.policy.policy());
            Ok(())
        }

        fn availability(&self) -> Availability {
            self.library
        }
    }

    impl Sender {
        pub(crate) fn sends(&self) -> usize {
            self.at_send.lock().unwrap().len()
        }

        /// Holds each send until the returned sender gives it a go.
        fn gated(&self) -> mpsc::Sender<()> {
            let (go, gate) = mpsc::channel();
            *self.gate.lock().unwrap() = Some(gate);
            go
        }
    }

    pub(crate) fn seams(
        p: Fake,
        svc: Option<&'static str>,
        library: Availability,
    ) -> (Arc<Seams>, Arc<Sender>) {
        let (policy, at_send, gate) = (Arc::new(p), Mutex::default(), Mutex::default());
        let sender = Arc::new(Sender {
            library,
            policy: policy.clone(),
            at_send,
            gate,
        });
        (Seams::new(sender.clone(), policy, svc), sender)
    }

    fn keys(seq: &mut Sequence, keys: &[(&str, bool)]) -> Vec<bool> {
        keys_at(seq, keys, Instant::now())
    }

    fn keys_at(seq: &mut Sequence, keys: &[(&str, bool)], now: Instant) -> Vec<bool> {
        let key = |code, pressed| {
            let (monitor_id, mods) = (0, 0);
            let key = Key {
                monitor_id,
                pressed,
                mods,
                code,
            };
            key.encode().unwrap()
        };
        keys.iter()
            .map(|&(c, down)| seq.on_key(&key(c, down), now))
            .collect()
    }

    /// The answer of the task in flight.
    pub(crate) async fn settle(seams: &Seams) -> Answer {
        let task = seams.in_flight.lock().unwrap().take();
        task.expect("a task in flight").await.unwrap()
    }

    /// Waits for the task in flight to end; then the tick at `now` takes its answer, with the coop budget spent.
    fn answered(seq: &mut Sequence, now: Instant) -> Option<SasOutcome> {
        let ended = |t: &Option<JoinHandle<_>>| t.as_ref().is_none_or(JoinHandle::is_finished);
        while !ended(&seq.seams.in_flight.lock().unwrap()) {
            std::thread::sleep(MS);
        }
        crate::win_console::tests::spend_budget();
        seq.tick(now)
    }

    /// Ctrl+Alt+Del, then the task's answer.
    async fn fire(seq: &mut Sequence) -> Answer {
        assert_eq!(keys(seq, &CAD), [true, true, false]);
        settle(&seq.seams.clone()).await
    }

    #[tokio::test(start_paused = true)]
    async fn ctrl_alt_delete_calls_once() {
        let (seams, sender) = seams(Fake::new(Policy::Value(1)), SVC, PRESENT);
        let mut seq = Sequence::new(seams);
        assert_eq!(fire(&mut seq).await, Ok(()));
        let rest = [("Delete", true), ("Delete", false), ("AltLeft", false)];
        assert_eq!(keys(&mut seq, &rest), [false, false, true]);
        assert_eq!(keys(&mut seq, &[("Delete", true)]), [true]);
        assert_eq!(sender.sends(), 1);
        assert_eq!(sender.policy.calls(), [Call::Read]);
    }

    #[tokio::test(start_paused = true)]
    async fn an_absent_value_is_written_then_deleted() {
        let (seams, sender) = seams(Fake::new(Policy::Absent), SVC, PRESENT);
        assert_eq!(fire(&mut Sequence::new(seams)).await, Ok(()));
        assert_eq!(*sender.at_send.lock().unwrap(), [Policy::Value(3)]);
        let (svc, p) = (|| "svc".to_owned(), &sender.policy);
        let ends = [Call::Read, Call::Delete, Call::ClearMarker(svc())];
        let calls = [[Call::Read, Call::SetMarker(svc()), Call::Write(3)], ends].concat();
        assert_eq!(p.calls(), calls);
        assert_eq!((p.policy(), p.marked("svc")), (Policy::Absent, false));
    }

    #[tokio::test(start_paused = true)]
    async fn a_failed_write_reports_policy() {
        let fake = Fake::new(Policy::Absent).failing(Call::Write(3), 5);
        let (seams, sender) = seams(fake, SVC, PRESENT);
        let mut seq = Sequence::new(seams);
        keys(&mut seq, &CAD);
        assert_eq!(answered(&mut seq, Instant::now()), Some(SasOutcome::Policy));
        assert_eq!((sender.sends(), sender.policy.marked("svc")), (0, false));
    }

    #[tokio::test(start_paused = true)]
    async fn no_library_and_foreground_are_unavailable() {
        let code = Code::Win32(126);
        let missing = Availability::Missing(Failure {
            call: "LoadLibraryExW",
            code,
        });
        for (svc, library) in [(SVC, missing), (None, PRESENT)] {
            let (seams, sender) = seams(Fake::new(Policy::Absent), svc, library);
            let answer = fire(&mut Sequence::new(seams)).await;
            assert_eq!(answer, Err(SasOutcome::Unavailable));
            assert_eq!(
                (sender.sends(), sender.policy.policy()),
                (0, Policy::Absent)
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_second_trigger_is_dropped() {
        let (seams, sender) = seams(Fake::new(Policy::Value(1)), SVC, PRESENT);
        let (mut seq, go) = (Sequence::new(seams.clone()), sender.gated());
        let again = [("Delete", false), ("Delete", true)];
        assert_eq!(keys(&mut seq, &CAD), [true, true, false]);
        assert_eq!(keys(&mut seq, &again), [false, false]);
        assert_eq!(seq.dropped, 1);
        go.send(()).unwrap();
        assert_eq!(settle(&seams).await, Ok(()));
        // Once it has answered, the next one goes.
        assert_eq!(keys(&mut seq, &again), [false, false]);
        go.send(()).unwrap();
        assert_eq!(settle(&seams).await, Ok(()));
        assert_eq!((sender.sends(), seq.dropped), (2, 1));
        // Within 2 s of a start too, and not after them.
        let t0 = Instant::now();
        keys_at(&mut seq, &again, t0);
        go.send(()).unwrap();
        assert_eq!(answered(&mut seq, t0), Some(SasOutcome::Sent));
        assert_eq!(keys_at(&mut seq, &again, t0 + MS * 1999), [false, false]);
        assert_eq!(seq.dropped, 2);
        assert_eq!(keys_at(&mut seq, &again, t0 + CONFIRM), [false, false]);
        go.send(()).unwrap();
        assert_eq!(settle(&seams).await, Ok(()));
        assert_eq!((sender.sends(), seq.dropped), (4, 2));
    }

    #[tokio::test(start_paused = true)]
    async fn a_winlogon_report_confirms() {
        let (seams, _) = seams(Fake::new(Policy::Value(3)), SVC, PRESENT);
        let (mut seq, t0) = (Sequence::new(seams), Instant::now());
        // No desktop reported yet: no switch can be observed.
        keys_at(&mut seq, &CAD, t0);
        assert_eq!(answered(&mut seq, t0), Some(SasOutcome::Sent));
        let (t1, again) = (t0 + CONFIRM, [("Delete", false), ("Delete", true)]);
        assert_eq!(seq.on_desktop("Default", t1), None);
        keys_at(&mut seq, &again, t1);
        assert_eq!(answered(&mut seq, t1), None);
        assert_eq!(seq.deadline(t1), Some(t1 + CONFIRM));
        let confirmed = Some(SasOutcome::Confirmed);
        assert_eq!(seq.on_desktop("Winlogon", t1 + MS * 300), confirmed);
        assert_eq!(seq.deadline(t1), None);
        // On `Default` with no switch in 2 s: no effect.
        let t2 = t1 + CONFIRM;
        assert_eq!(seq.on_desktop("Default", t2), None);
        keys_at(&mut seq, &again, t2);
        assert_eq!(answered(&mut seq, t2), None);
        assert_eq!(seq.tick(t2 + CONFIRM), Some(SasOutcome::NoEffect));
    }

    #[tokio::test(start_paused = true)]
    async fn a_stop_waits_for_the_sequence() {
        let (seams, sender) = seams(Fake::new(Policy::Value(1)), SVC, PRESENT);
        let go = sender.gated();
        keys(&mut Sequence::new(seams.clone()), &CAD);
        std::thread::spawn(move || {
            std::thread::sleep(MS * 50);
            go.send(()).unwrap();
        });
        serve(seams, async {}).await;
        assert_eq!(sender.sends(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn a_marker_is_recovered_before_the_bind() {
        let fake = Fake::new(Policy::Value(3)).with_marker("svc");
        let (seams, sender) = seams(fake, SVC, PRESENT);
        let p = sender.policy.clone();
        let bind = async move { (p.policy(), p.marked("svc")) };
        assert_eq!(serve(seams, bind).await, (Policy::Absent, false));
    }

    #[tokio::test(start_paused = true)]
    async fn a_failed_delete_is_tried_again() {
        let fake = Fake::new(Policy::Absent).failing(Call::Delete, 5);
        let (seams, sender) = seams(fake, SVC, PRESENT);
        let (mut seq, p) = (Sequence::new(seams.clone()), sender.policy.clone());
        assert_eq!(fire(&mut seq).await, Ok(()));
        assert_eq!((p.policy(), p.marked("svc")), (Policy::Value(3), true));
        let tried = p.calls().len();
        keys(&mut seq, &[("Delete", false), ("Delete", true)]);
        assert_eq!(settle(&seams).await, Ok(()));
        assert_eq!(p.calls()[tried], Call::Marker("svc".to_owned()));
    }

    #[tokio::test(start_paused = true)]
    async fn a_failed_delete_is_tried_again_at_the_stop() {
        let fake = Fake::new(Policy::Absent).failing(Call::Delete, 5);
        let (seams, sender) = seams(fake, SVC, PRESENT);
        let mut seq = Sequence::new(seams.clone());
        serve(seams.clone(), async {
            assert_eq!(fire(&mut seq).await, Ok(()))
        })
        .await;
        let calls = sender.policy.calls();
        let marker = Call::Marker("svc".to_owned());
        assert_eq!(calls.iter().filter(|c| **c == marker).count(), 2);
        assert_eq!(calls[calls.len() - 3..], [marker, Call::Read, Call::Delete]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_winlogon_report_during_the_call_confirms() {
        let (seams, sender) = seams(Fake::new(Policy::Value(1)), SVC, PRESENT);
        let (mut seq, t0, go) = (Sequence::new(seams), Instant::now(), sender.gated());
        assert_eq!(seq.on_desktop("Default", t0), None);
        keys_at(&mut seq, &CAD, t0);
        assert_eq!(seq.on_desktop("Winlogon", t0 + MS), None);
        go.send(()).unwrap();
        assert_eq!(
            answered(&mut seq, t0 + MS * 30),
            Some(SasOutcome::Confirmed)
        );
        assert_eq!(seq.deadline(t0 + MS * 30), None);
    }

    #[tokio::test(start_paused = true)]
    async fn a_new_epoch_forgets_the_last_agents_desktop() {
        let (seams, _) = seams(Fake::new(Policy::Value(1)), SVC, PRESENT);
        let (mut seq, t0) = (Sequence::new(seams), Instant::now());
        assert_eq!(seq.on_desktop("Default", t0), None);
        seq.on_epoch();
        keys_at(&mut seq, &CAD, t0);
        assert_eq!(answered(&mut seq, t0), Some(SasOutcome::Sent));
    }

    /// The process's slot can hold a finished task that another sequence started; a new one
    /// neither polls for it nor takes it as the answer to a fire it never made.
    #[tokio::test]
    async fn a_task_another_sequence_left_is_not_taken() {
        let (seams, sender) = seams(Fake::new(Policy::Value(1)), SVC, PRESENT);
        let mut left = Sequence::new(seams.clone());
        keys(&mut left, &CAD);
        let ended = |s: &Seams| {
            s.in_flight
                .lock()
                .unwrap()
                .as_ref()
                .is_some_and(JoinHandle::is_finished)
        };
        while !ended(&seams) {
            std::thread::sleep(MS);
        }
        drop(left);
        let (mut seq, now) = (Sequence::new(seams.clone()), Instant::now());
        assert_eq!((seq.deadline(now), seq.tick(now)), (None, None));
        assert_eq!(sender.sends(), 1);
    }

    #[test]
    fn the_marker_names_the_service_jdvd_runs_as() {
        let name = jdv_platform_win_setup::names::SERVICE_NAME;
        assert_eq!(crate::win_service::NAME, name);
    }
}
