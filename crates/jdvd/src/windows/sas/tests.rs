use std::io;
use std::sync::mpsc;

use jdv_platform_win::probe::{Code, Failure};
use jdv_platform_win::sas_plan::{Availability, Policy};
use jdv_platform_win::sas_policy::{Call, FakeSasPolicy};

use super::*;

const SVC: Option<&str> = Some("svc");
pub(crate) const PRESENT: Availability = Availability::Present;
const MS: Duration = Duration::from_millis(1);
const CAD: [(&str, bool); 3] = [("ControlLeft", true), ("AltLeft", true), ("Delete", true)];

/// A sender with a scripted availability that records the policy value at each send, held at `gate` if set.
pub(crate) struct Sender {
    library: Availability,
    policy: Arc<FakeSasPolicy>,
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
    p: FakeSasPolicy,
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
    crate::windows::console::tests::spend_budget();
    seq.tick(now)
}

/// Ctrl+Alt+Del, then the task's answer.
async fn fire(seq: &mut Sequence) -> Answer {
    assert_eq!(keys(seq, &CAD), [true, true, false]);
    settle(&seq.seams.clone()).await
}

#[tokio::test(start_paused = true)]
async fn ctrl_alt_delete_calls_once() {
    let (seams, sender) = seams(FakeSasPolicy::new(Policy::Value(1)), SVC, PRESENT);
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
    let (seams, sender) = seams(FakeSasPolicy::new(Policy::Absent), SVC, PRESENT);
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
    let fake = FakeSasPolicy::new(Policy::Absent).failing(Call::Write(3), 5);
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
        let (seams, sender) = seams(FakeSasPolicy::new(Policy::Absent), svc, library);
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
    let (seams, sender) = seams(FakeSasPolicy::new(Policy::Value(1)), SVC, PRESENT);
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
    let (seams, _) = seams(FakeSasPolicy::new(Policy::Value(3)), SVC, PRESENT);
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
    let (seams, sender) = seams(FakeSasPolicy::new(Policy::Value(1)), SVC, PRESENT);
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
    let fake = FakeSasPolicy::new(Policy::Value(3)).with_marker("svc");
    let (seams, sender) = seams(fake, SVC, PRESENT);
    let p = sender.policy.clone();
    let bind = async move { (p.policy(), p.marked("svc")) };
    assert_eq!(serve(seams, bind).await, (Policy::Absent, false));
}

#[tokio::test(start_paused = true)]
async fn a_failed_delete_is_tried_again() {
    let fake = FakeSasPolicy::new(Policy::Absent).failing(Call::Delete, 5);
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
    let fake = FakeSasPolicy::new(Policy::Absent).failing(Call::Delete, 5);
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
    let (seams, sender) = seams(FakeSasPolicy::new(Policy::Value(1)), SVC, PRESENT);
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
    let (seams, _) = seams(FakeSasPolicy::new(Policy::Value(1)), SVC, PRESENT);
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
    let (seams, sender) = seams(FakeSasPolicy::new(Policy::Value(1)), SVC, PRESENT);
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
    assert_eq!(crate::windows::service::NAME, name);
}
