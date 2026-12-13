//! `console_state` to the client (spec/protocol.md §3 step 4, §4).
//!
//! A console host's channel keeps here the agent's last `capture_state` (across its epochs; forgotten with the
//! agent), the open epoch's last `input_desktop` (at most 30 a second, the latest over that taken when the window
//! opens: local-channel §1.2) and the console session's lock flag, which `Reads::console` reads on the blocking
//! pool at each attach, at each of the console tracker's polls while one lasts and at each change of the
//! desktop's kind. The channel feeds it
//! whatever it reads, also during a lock's wait (#2213). [`Watch::message`] is what the attached client is owed:
//! the first once the epoch's desktop and the attach's read are in, then one per change, and one after each
//! attention sequence's outcome, which only it carries. Built on every target, run only on a console host.

use std::sync::Arc;
use std::time::{Duration, Instant};

use futures_util::FutureExt;
use jdv_platform_win::console_tracker::POLL_US;
use jdv_platform_win::followed_desktops::kind_of;
use jdv_platform_win::lock_plan::LockState;
use jdv_platform_win::sas_plan::Kind;
use jdv_proto::control::{ConsoleCapture, ConsoleState, Control, DesktopKind, SasOutcome};
use jdv_proto::local_channel::CaptureState;
use tokio::task::JoinHandle;

use crate::win_lock::Reads;

pub(crate) use jdv_proto::message_type::CONSOLE_STATE;
const LOG: &str = "jdv::console";
/// `input_desktop`'s rate: at most this many a second.
const RATE: u32 = 30;
const WINDOW: Duration = Duration::from_secs(1);
/// The console tracker's poll, at which the flag is read again.
const WAKE: Duration = Duration::from_micros(POLL_US);
/// How often a read in flight is looked at; it takes milliseconds.
const READ_POLL: Duration = Duration::from_millis(20);

/// A console host's state for `console_state`.
pub(crate) struct Watch {
    reads: Arc<dyn Reads>,
    capture: CaptureState,
    /// The open epoch's last name taken; `None` until its first.
    name: Option<String>,
    /// Whether the latest read since the attach was `Locked`; `None` until the attach's read is in.
    locked: Option<bool>,
    reading: Option<JoinHandle<bool>>,
    /// While a client is attached: the next poll's read, the state it was last sent, and an outcome to send.
    wake: Option<Instant>,
    sent: Option<ConsoleState>,
    sas: Option<SasOutcome>,
    /// The rate's window (its start and count), the latest name over it, and how many were dropped.
    window: (Instant, u32),
    held: Option<String>,
    dropped: u64,
}

impl Watch {
    pub(crate) fn new(reads: Arc<dyn Reads>) -> Self {
        Self {
            reads,
            capture: CaptureState::Ok,
            name: None,
            locked: None,
            reading: None,
            wake: None,
            sent: None,
            sas: None,
            window: (Instant::now(), 0),
            held: None,
            dropped: 0,
        }
    }

    /// A new agent: until it sends a `capture_state`, `capture` reads `ok`.
    pub(crate) fn on_agent(&mut self) {
        self.capture = CaptureState::Ok;
    }

    /// `start` or `pause`: the epoch's name and the one held are forgotten, and the next epoch's state is sent anew.
    pub(crate) fn on_epoch(&mut self) {
        (self.name, self.held, self.sent) = (None, None, None);
    }

    pub(crate) fn on_capture(&mut self, state: CaptureState) {
        self.capture = state;
    }

    /// An `input_desktop` name, `open` whether an epoch is: the name taken, for the attention sequence.
    pub(crate) fn on_desktop(&mut self, name: String, open: bool, now: Instant) -> Option<String> {
        if !open {
            return None;
        }
        self.roll(now);
        if self.window.1 >= RATE {
            self.dropped += 1;
            log::debug!(target: LOG, "input_desktop over its rate ({} dropped)", self.dropped);
            self.held = Some(name);
            return None;
        }
        Some(self.take(name))
    }

    fn roll(&mut self, now: Instant) {
        if self.window.1 == 0 || now >= self.window.0 + WINDOW {
            self.window = (now, 0);
        }
    }

    /// A name taken: logged (control characters escaped), and a change of its kind reads the flag.
    fn take(&mut self, name: String) -> String {
        self.window.1 += 1;
        if self.name.as_deref() != Some(&name) {
            log::info!(target: LOG, "input desktop: {name:?}");
        }
        // The epoch's first name follows the attach's read.
        let was = self.name.as_deref().map(kind_of);
        if was.is_some_and(|k| k != kind_of(&name)) {
            self.read();
        }
        self.name = Some(name.clone());
        name
    }

    /// A read of the console session's flag on the blocking pool; it replaces one in flight, which is older.
    fn read(&mut self) {
        let reads = self.reads.clone();
        let locked = move || reads.console().is_some_and(|c| c.lock == LockState::Locked);
        self.reading = Some(tokio::task::spawn_blocking(locked));
    }

    /// A read's answer once it has come; one that panicked is a failed read. Polled outside the coop budget, which
    /// would make a finished handle read as pending once the relay's burst has spent it.
    fn collect(&mut self) {
        if let Some(read) = self.reading.take_if(|r| r.is_finished()) {
            let answer = tokio::task::unconstrained(read).now_or_never();
            self.locked = Some(answer.and_then(Result::ok).unwrap_or(false));
        }
    }

    /// An attach: the flag is read before its first message, and again at each poll while it lasts.
    pub(crate) fn attach(&mut self, now: Instant) {
        (self.sent, self.sas, self.locked) = (None, None, None);
        self.wake = Some(now + WAKE);
        self.read();
    }

    /// An attention sequence's outcome, which the next message carries.
    #[cfg(any(windows, test))]
    pub(crate) fn on_outcome(&mut self, outcome: SasOutcome) {
        self.sas = Some(outcome);
    }

    /// When [`Self::tick`] is due.
    pub(crate) fn deadline(&self, now: Instant) -> Option<Instant> {
        let read = self.reading.as_ref().map(|_| now + READ_POLL);
        let held = self.held.as_ref().map(|_| self.window.0 + WINDOW);
        [read, held, self.wake].into_iter().flatten().min()
    }

    /// The timer: a read's answer, a poll's read, and the held name once the window opens, taken for the sequence.
    pub(crate) fn tick(&mut self, now: Instant) -> Option<String> {
        self.collect();
        if self.wake.is_some_and(|w| w <= now) {
            self.wake = Some(now + WAKE);
            self.read();
        }
        self.roll(now);
        let name = self.held.take_if(|_| self.window.1 < RATE)?;
        Some(self.take(name))
    }

    /// The `console_state` body the attached client is owed, if any.
    pub(crate) fn message(&mut self) -> Option<Vec<u8>> {
        self.collect();
        let (Some(name), Some(locked)) = (&self.name, self.locked) else {
            return None;
        };
        let (capture, reason) = match self.capture {
            CaptureState::Ok => (ConsoleCapture::Ok, None),
            CaptureState::Waiting(r) => (ConsoleCapture::Waiting, Some(r)),
        };
        let desktop = match kind_of(name) {
            Kind::Default => DesktopKind::Default,
            Kind::Secure => DesktopKind::Secure,
            Kind::ScreenSaver => DesktopKind::Screensaver,
            Kind::Other => DesktopKind::Other,
        };
        let state = ConsoleState {
            desktop,
            capture,
            reason,
            sas: None,
            locked,
        };
        if self.sas.is_none() && self.sent.as_ref() == Some(&state) {
            return None;
        }
        self.sent = Some(state.clone());
        let sas = self.sas.take();
        Some(ConsoleState { sas, ..state }.encode())
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::Mutex;

    use jdv_platform_win::lock_plan::Console;
    use jdv_platform_win::sas_plan::Plan;
    use jdv_proto::local_channel::CaptureReason;

    use super::*;

    const LOCKED: Option<u32> = Some(0);
    const UNLOCKED: Option<u32> = Some(1);

    /// The flag's reads in order, the last repeated: `SessionFlags`, or `None` for a failed read.
    struct Flags(Mutex<Vec<Option<u32>>>);

    impl Reads for Flags {
        fn console(&self) -> Option<Console> {
            let mut f = self.0.lock().unwrap();
            let flag = if f.len() > 1 { f.remove(0) } else { f[0] };
            flag.map(|flag| Console::read("user", flag))
        }
        fn cad(&self) -> Option<u32> {
            None
        }
        fn sas(&self) -> Plan {
            Plan::Call
        }
    }

    /// The reads `flags`.
    pub(crate) fn flags(flags: &[Option<u32>]) -> Arc<dyn Reads> {
        Arc::new(Flags(Mutex::new(flags.to_vec())))
    }

    /// Attached at `t0` with the reads `flags`, and the epoch's first report, `Default`.
    fn attached(reads: &[Option<u32>], t0: Instant) -> Watch {
        let mut w = Watch::new(flags(reads));
        w.attach(t0);
        w.on_epoch();
        let first = w.on_desktop("Default".into(), true, t0);
        assert_eq!(first.as_deref(), Some("Default"));
        w
    }

    /// The message owed once the read in flight has answered, taken with the task's coop budget spent.
    fn message(w: &mut Watch) -> Option<ConsoleState> {
        while w.reading.as_ref().is_some_and(|r| !r.is_finished()) {
            std::thread::sleep(Duration::from_millis(1));
        }
        spend_budget();
        w.message().map(|b| ConsoleState::decode(&b).unwrap())
    }

    /// Spends the task's coop budget, as a burst of ready messages in the relay does.
    pub(crate) fn spend_budget() {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        for _ in 0..200 {
            tx.send(()).unwrap();
            let _ = rx.recv().now_or_never();
        }
    }

    fn state(desktop: DesktopKind, locked: bool) -> Option<ConsoleState> {
        let (capture, reason, sas) = (ConsoleCapture::Ok, None, None);
        Some(ConsoleState {
            desktop,
            capture,
            reason,
            sas,
            locked,
        })
    }

    #[tokio::test]
    async fn the_first_report_after_an_attach_sends_one_message() {
        let t0 = Instant::now();
        let mut w = Watch::new(flags(&[UNLOCKED]));
        w.attach(t0);
        assert_eq!(message(&mut w), None, "no report yet");
        // Outside the epoch.
        assert_eq!(w.on_desktop("Default".into(), false, t0), None);
        assert_eq!(message(&mut w), None);
        w.on_desktop("Default".into(), true, t0);
        assert_eq!(message(&mut w), state(DesktopKind::Default, false));
        assert_eq!(message(&mut w), None);
    }

    #[tokio::test]
    async fn an_unchanged_state_sends_nothing() {
        let t0 = Instant::now();
        let mut w = attached(&[UNLOCKED], t0);
        assert!(message(&mut w).is_some());
        w.on_capture(CaptureState::Ok);
        assert_eq!(message(&mut w), None);
        // Another name of the same kind, and a poll that reads the same flag.
        w.on_desktop("Other1".into(), true, t0);
        assert!(message(&mut w).is_some());
        w.on_desktop("Other2".into(), true, t0);
        assert_eq!(w.tick(t0 + WAKE), None);
        assert_eq!(message(&mut w), None);
    }

    #[tokio::test]
    async fn a_desktop_change_sends_the_new_kind() {
        let t0 = Instant::now();
        let mut w = attached(&[UNLOCKED, LOCKED], t0);
        assert_eq!(message(&mut w), state(DesktopKind::Default, false));
        // The change reads the flag again.
        w.on_desktop("Winlogon".into(), true, t0);
        assert_eq!(message(&mut w), state(DesktopKind::Secure, true));
        w.on_desktop("ScreenSaver".into(), true, t0);
        assert_eq!(message(&mut w), state(DesktopKind::Screensaver, true));
    }

    #[tokio::test]
    async fn waiting_carries_the_agents_reason() {
        let t0 = Instant::now();
        let mut w = attached(&[UNLOCKED], t0);
        w.on_capture(CaptureState::Waiting(CaptureReason::AccessDenied));
        // Kept across epochs: the agent never repeats it.
        w.on_epoch();
        w.on_desktop("Default".into(), true, t0);
        let waiting = message(&mut w).unwrap();
        assert_eq!(waiting.capture, ConsoleCapture::Waiting);
        assert_eq!(waiting.reason, Some(CaptureReason::AccessDenied));
        // Forgotten with the agent.
        w.on_agent();
        assert_eq!(message(&mut w), state(DesktopKind::Default, false));
    }

    #[tokio::test]
    async fn an_outcome_is_sent_once_and_not_repeated() {
        let t0 = Instant::now();
        let mut w = attached(&[UNLOCKED], t0);
        w.on_outcome(SasOutcome::Confirmed);
        let first = message(&mut w).unwrap();
        assert_eq!(first.sas, Some(SasOutcome::Confirmed));
        assert_eq!(message(&mut w), None);
        // The next outcome is sent though nothing else changed, and carried by that message alone.
        w.on_outcome(SasOutcome::NoEffect);
        assert_eq!(message(&mut w).unwrap().sas, Some(SasOutcome::NoEffect));
        w.on_desktop("Winlogon".into(), true, t0);
        assert_eq!(message(&mut w).unwrap().sas, None);
    }

    #[tokio::test]
    async fn the_thirty_first_report_in_a_second_waits_for_the_window() {
        let t0 = Instant::now();
        let mut w = attached(&[UNLOCKED], t0);
        for i in 1..RATE {
            let name = ["Winlogon", "Default"][i as usize % 2];
            assert!(w.on_desktop(name.into(), true, t0).is_some());
        }
        assert_eq!(w.on_desktop("Winlogon".into(), true, t0), None);
        assert_eq!(w.on_desktop("Other".into(), true, t0), None);
        assert_eq!((w.dropped, w.deadline(t0 + WINDOW)), (2, Some(t0 + WINDOW)));
        assert_eq!(w.tick(t0 + WINDOW / 2), None);
        // The latest, taken when the window opens.
        assert_eq!(w.tick(t0 + WINDOW).as_deref(), Some("Other"));
        assert_eq!(message(&mut w).unwrap().desktop, DesktopKind::Other);
    }

    #[tokio::test]
    async fn a_new_agent_epoch_sends_its_state_again() {
        let t0 = Instant::now();
        let mut w = attached(&[UNLOCKED], t0);
        let first = message(&mut w);
        assert!(first.is_some());
        w.on_agent();
        w.on_epoch();
        assert_eq!(message(&mut w), None, "until the new epoch's report");
        w.on_desktop("Default".into(), true, t0);
        assert_eq!(message(&mut w), first);
    }

    #[tokio::test]
    async fn a_lock_read_at_a_wake_up_sends_locked() {
        let t0 = Instant::now();
        let mut w = attached(&[UNLOCKED, LOCKED], t0);
        assert_eq!(message(&mut w), state(DesktopKind::Default, false));
        assert_eq!(w.deadline(t0), Some(t0 + WAKE));
        assert_eq!(w.tick(t0 + WAKE), None);
        assert_eq!(message(&mut w), state(DesktopKind::Default, true));
        assert_eq!(w.deadline(t0 + WAKE), Some(t0 + WAKE * 2));
    }

    #[tokio::test]
    async fn an_unknown_read_writes_no_locked() {
        let t0 = Instant::now();
        let mut w = attached(&[LOCKED, Some(7), LOCKED, None], t0);
        assert_eq!(message(&mut w), state(DesktopKind::Default, true));
        for (n, locked) in [(1, false), (2, true), (3, false)] {
            w.tick(t0 + WAKE * n);
            assert_eq!(message(&mut w), state(DesktopKind::Default, locked));
        }
    }

    #[tokio::test]
    async fn a_secure_desktop_with_the_flag_unlocked_writes_no_locked() {
        let t0 = Instant::now();
        let mut w = attached(&[UNLOCKED], t0);
        w.on_desktop("Winlogon".into(), true, t0);
        assert_eq!(message(&mut w), state(DesktopKind::Secure, false));
    }
}
