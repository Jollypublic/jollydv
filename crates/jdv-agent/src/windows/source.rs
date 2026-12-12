//! The agent's `Source` over Desktop Duplication, of the console's primary output. `Capture`
//! is the capture thread's work in steps: the follower over the desktop seam, the one
//! duplication behind `Dup`, and the recovery on the retry schedule. It makes no OS call, so it
//! is tested on every target with a scripted duplication. `WinSource` is the loop's `Source`: it
//! runs a `Capture` on a thread that owns no window and no hook (PA-12), and no capture waits
//! for an image without a bound. With `--display-mode`, the thread first makes the virtual
//! display the console's one display, behind `Display`, and puts back what that replaced if
//! the output it made then fails, or still gives only black when the agent ends.
//!
//! Every wait leaves a `capture_state` (spec/local-channel.md §1.2). Its reasons have none of
//! their own for four of the waits, which take the nearest: a desktop call that fails,
//! and a duplication lost again before a call on its successor worked, wait as `access_denied`;
//! no primary output, and a device lost again, as `unsupported`.
//!
//! The follower follows the desktops of jdv-platform-win's `FOLLOWED` and attaches through
//! `follow()`: `Winlogon` is captured as `Default` is. A change of the input desktop's
//! name starts the schedule again, and each step's read feeds `Desktops`, the
//! `input_desktop` reports. A lock passes through `Winlogon` for about 100 ms (#1828),
//! where a denied call is the `access_denied` wait above, not a fault.

use std::collections::VecDeque;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::Duration;
#[cfg(windows)]
use std::time::Instant;

use jdv_capture::dxgi::damage::{MAX_RECTS, damage, pending};
use jdv_capture::dxgi::recovery::{Action, State, on};
use jdv_capture::dxgi::schedule::{FIRST_COUNT, FIRST_WAIT, LAST_WAIT, SECOND_COUNT, SECOND_WAIT};
use jdv_capture::dxgi::{Failure, frame::Raw, schedule::Schedule};
use jdv_capture::{Frame, Rect};
use jdv_platform_win::desktop::Desktop;
use jdv_platform_win::desktops::{FOLLOWED, Reporter, kind_of};
#[cfg(windows)]
use jdv_platform_win::display;
use jdv_platform_win::display_plan::{Decision, Kind, Layout, Mode, Target, decide};
use jdv_platform_win::follower::{Action as Go, Follower, Why};
use jdv_platform_win::probe::{Code, Failure as Fail};
use jdv_platform_win::sas_plan::Kind as DesktopKind;
use jdv_proto::local::{CaptureReason as Reason, CaptureState, INPUT_DESKTOP_NAME_MAX};

use crate::control::InputDesktops;
use crate::win_cursor::Feed;
#[cfg(windows)]
use crate::win_cursor::{WinCursor, channel};

/// The one duplication, the most the agent holds. `open` makes it on a new device, `close`
/// drops both, and `next` is `None` after `AcquireNextFrame`'s 100 ms time-out.
pub trait Dup {
    fn open(&mut self) -> Result<(), Failure>;
    fn close(&mut self);
    fn next(&mut self) -> Result<Option<Raw>, Failure>;
}

/// The display configuration's calls behind a seam: jdv-platform-win's `display` in the
/// agent, a script in tests. It keeps what `read` read, for `apply`, and what an apply
/// replaced, for `restore`.
pub trait Display {
    /// `display::snapshot`: the distinct available targets, and each one's source's name while
    /// it is active.
    fn read(&mut self) -> Result<(Vec<Target>, Vec<Option<String>>), Fail>;
    /// `display::apply` of `decision`, an `Apply`, to what `read` last read.
    fn apply(&mut self, decision: &Decision) -> Result<(), Fail>;
    /// `display::restore` of what the apply replaced.
    fn restore(&mut self) -> Result<(), Fail>;
    /// A monotonic clock, which times the window of the check after an apply.
    fn now(&mut self) -> Duration;
}

/// `ERROR_ACCESS_DENIED`: the display calls' code for no access to the console's desktop.
const ACCESS_DENIED: Code = Code::Win32(5);

/// Where the display step is: due, or applied and its output being checked. A `Capture` with
/// nothing more to set or to check has none.
enum Stage {
    /// Due before the next creation, for this mode; set once a refusal of access was logged.
    Due(Mode, bool),
    /// Applied: the output it made is checked until its first frame with content.
    Watch(Watch),
}

/// The check of the output that an apply made: whether it can be captured.
#[derive(Default)]
struct Watch {
    /// The retries of failed calls since a call on a duplication last worked.
    retries: Schedule,
    /// How long duplications were asked for a frame since the apply: the window's clock, which
    /// a pause and a wait don't move.
    asked: Duration,
    /// A frame with an update came, and every one that did was black.
    black: bool,
}

/// The check's window: the time the retry schedule takes to reach its 5,000 ms step.
fn window() -> Duration {
    FIRST_WAIT * FIRST_COUNT + SECOND_WAIT * SECOND_COUNT
}

/// An entirely black frame: no pixel of the frame's image has a colour byte set.
fn is_black(raw: &Raw) -> bool {
    let (pixels, _) = raw.bgra.as_chunks::<4>();
    pixels.iter().all(|&[b, g, r, _]| (b, g, r) == (0, 0, 0))
}

/// A frame with damage, or the wait before the next step: zero to step again at once.
pub type Step = Result<Frame, Duration>;

/// The follower, the duplication and the recovery.
pub struct Capture<D, G> {
    desktop: D,
    dup: G,
    follower: Follower,
    schedule: Schedule,
    /// A duplication is held, and it has given no frame with an update yet.
    open: bool,
    first: bool,
    /// The duplication was lost and no call has worked since: the next step attaches before it
    /// creates one, and another loss waits on the schedule.
    lost: bool,
    /// The state last told, and the changes nobody has taken yet.
    told: Option<CaptureState>,
    pub changes: Vec<CaptureState>,
    /// The display calls and their step's stage, with `--display-mode` and until it is done.
    display: Option<(Box<dyn Display>, Stage)>,
    /// Where each frame's pointer goes, for the loop's cursor.
    pointer: Option<Feed>,
    /// Where each step's read of the input desktop goes.
    desktops: Desktops,
}

impl<D: Desktop, G: Dup> Capture<D, G> {
    #[rustfmt::skip]
    pub fn new(desktop: D, dup: G) -> Self {
        let (follower, schedule) = (Follower::new(&FOLLOWED), Schedule::new());
        Self { desktop, dup, follower, schedule, open: false, first: true, lost: false, told: None, changes: vec![], display: None, pointer: None, desktops: Desktops::default() }
    }

    /// Each step's read of the input desktop's name goes to `desktops`.
    pub fn reporting(mut self, desktops: Desktops) -> Self {
        self.desktops = desktops;
        self
    }

    /// The desktop seam, which the selftest asks where the thread is.
    pub fn desktop(&self) -> &D {
        &self.desktop
    }

    /// Each frame's pointer info goes to `feed`; a new duplication restarts it.
    pub fn feeding(mut self, feed: Feed) -> Self {
        self.pointer = Some(feed);
        self
    }

    /// With `--display-mode`, the display step for `want` comes before the next creation.
    /// Without the argument nothing of `display` is ever called.
    pub fn showing(mut self, want: Option<Mode>, display: Box<dyn Display>) -> Self {
        self.display = want.map(|want| (display, Stage::Due(want, false)));
        self
    }

    /// The follower, a duplication if none is held, and one frame. An error ends the agent, so
    /// that the supervisor restarts it.
    pub fn step(&mut self) -> Result<Step, String> {
        let thread = match self.desktop.thread_name() {
            Ok(thread) => thread,
            Err(e) => return Ok(self.wait(Reason::AccessDenied, &e)),
        };
        let named = self.desktops.read(|| self.desktop.input_name());
        let code = |e: &std::io::Error| Fail::from_io("OpenInputDesktop", e).code;
        let input = named.as_deref().map_err(code);
        let step = self.follower.step(thread.rsplit('\\').next(), input);
        if step.released {
            // Any wait's reason has gone: this step creates, on a new schedule.
            self.schedule.reset();
        }
        match step.action {
            Go::Wait(Why::OtherDesktop) => return Ok(self.wait(Reason::OtherDesktop, &named)),
            Go::Wait(Why::Failed(_)) => return Ok(self.wait(Reason::AccessDenied, &named)),
            Go::Stay if !self.lost => {}
            // A new desktop, or a lost duplication's re-attach: a new duplication.
            Go::Stay | Go::Attach => {
                self.close();
                if let Err(e) = self.desktop.follow() {
                    return Ok(self.wait(Reason::AccessDenied, &e)); // the thread stayed put
                }
            }
        }
        if !self.open {
            self.show(); // on the input desktop, and before the creation
            if let Err(failure) = self.dup.open() {
                return self.fail(failure);
            }
            (self.open, self.first) = (true, true);
            if let Some(feed) = &mut self.pointer {
                feed.restart();
            }
        }
        let began = self.watched().map(|(display, _)| display.now());
        let raw = match self.dup.next() {
            Ok(raw) => raw,
            Err(failure) => return self.fail(failure),
        };
        // The duplication works, whether or not the screen changed: `ok`, and a new schedule.
        (self.lost, self.schedule) = (false, Schedule::new());
        self.tell(CaptureState::Ok);
        if let Some(began) = began {
            self.judge(began, raw.as_ref());
        }
        let Some(raw) = raw else {
            return Ok(Err(Duration::ZERO)); // the time-out
        };
        // Before the damage: a frame may update the pointer only.
        if let Some(feed) = &mut self.pointer {
            feed.frame(&raw.pointer);
        }
        let side = |v: u32| u16::try_from(v).map_err(|_| format!("a side of {v} pixels"));
        let (width, height) = (side(raw.width)?, side(raw.height)?);
        let damage = damage(&raw.info, &raw.moves, &raw.dirty, width, height, self.first);
        self.first = pending(self.first, &raw.info);
        if damage.is_empty() {
            return Ok(Err(Duration::ZERO)); // no update, or no image yet
        }
        Ok(Ok(Frame {
            width,
            height,
            bgra: raw.bgra,
            damage,
        }))
    }

    /// The display step, before a creation: reads the configuration, decides for the
    /// product's layout, and applies an `Apply`. A refusal of access leaves the step due before
    /// the next creation. Every other outcome ends it for this process: an apply, a decision
    /// that sets nothing, and any other failure. Each is logged once, and capture goes on at
    /// the console's mode, whatever that then is.
    fn show(&mut self) {
        let Some((display, stage)) = &mut self.display else {
            return;
        };
        let Stage::Due(want, told) = stage else {
            return;
        };
        let set = display.read().and_then(|(targets, names)| {
            let decision = decide(&targets, *want, Layout::Only);
            if matches!(decision, Decision::Apply { .. }) {
                display.apply(&decision)?;
                // The decision leaves another adapter's active output as it is; the step names it.
                let other = |(t, _): &(&Target, _)| t.kind == Kind::Other;
                let kept = targets.iter().zip(&names).filter(other);
                for name in kept.filter_map(|(_, name)| name.as_deref()) {
                    eprintln!("jdv-agent: display: {name} is another adapter's and is kept");
                }
            }
            Ok(decision)
        });
        let again = matches!(set, Err(e) if e.code == ACCESS_DENIED);
        let said = match &set {
            Ok(Decision::Apply { mode, .. }) => format!("set to {mode}"),
            Ok(other) => format!("decided {other:?}, nothing set"),
            Err(e) if again => format!("{e}, to be tried again"),
            Err(e) => e.to_string(),
        };
        if !(again && std::mem::replace(told, true)) {
            eprintln!("jdv-agent: display: {said}");
        }
        match set {
            Ok(Decision::Apply { .. }) => *stage = Stage::Watch(Watch::default()),
            _ if again => {}
            _ => self.display = None,
        }
    }

    /// The display calls and the check, while an apply's output is being checked.
    fn watched(&mut self) -> Option<(&mut Box<dyn Display>, &mut Watch)> {
        match &mut self.display {
            Some((display, Stage::Watch(watch))) => Some((display, watch)),
            _ => None,
        }
    }

    /// The check after an acquire that returned, with a frame or its time-out. Its time
    /// since `began` moves the window's clock, and a frame with an update is judged: the first
    /// with content ends the check, since the output works. Once the window has passed with
    /// every such frame black, and at least one, the output has failed. Black frames and a loss
    /// at the window's start are what a working output gives after an apply.
    fn judge(&mut self, began: Duration, raw: Option<&Raw>) {
        let Some((display, watch)) = self.watched() else {
            return;
        };
        watch.asked += display.now().saturating_sub(began);
        watch.retries = Schedule::new();
        let updated = raw.filter(|raw| raw.info.last_present_time != 0);
        match updated.map(is_black) {
            Some(false) => return self.display = None, // the output works
            Some(true) => watch.black = true,
            None => {}
        }
        if watch.black && watch.asked >= window() {
            self.restore(&"every frame in the window was black");
        }
    }

    /// The output that the apply made can't be captured: what the apply replaced is put
    /// back, once, and nothing more is set in this process. The duplication is dropped, so the
    /// next is made on what is then the primary output.
    fn restore(&mut self, cause: &dyn std::fmt::Display) {
        let watched = |(_, stage): &mut (_, Stage)| matches!(stage, Stage::Watch(_));
        let Some((mut display, _)) = self.display.take_if(watched) else {
            return;
        };
        match display.restore() {
            Ok(()) => eprintln!("jdv-agent: display restored: {cause}"),
            Err(e) => eprintln!("jdv-agent: display not restored, {e}: {cause}"),
        }
        self.close();
    }

    /// The agent is ending. Inside the check, once every frame with an update has been black,
    /// what the apply replaced is put back now, as the window's end would have: no later start
    /// puts it back, since each one finds the virtual display set. Otherwise nothing is called.
    pub fn leave(&mut self) {
        let black = |(_, watch): (_, &mut Watch)| watch.black;
        if self.watched().is_some_and(black) {
            let _ = self.desktop.follow(); // the input desktop's, as the apply's; or stays put
            self.restore(&"the agent ended inside the window, every frame black");
        }
    }

    /// The recovery's action for a failed call, and the wait before the next attempt.
    fn fail(&mut self, (call, hr): Failure) -> Result<Step, String> {
        let action = on(call, hr);
        let lost = matches!(action, Action::Recreate | Action::RecreateDevice);
        if lost && !std::mem::replace(&mut self.lost, true) {
            self.close();
            return Ok(Err(Duration::ZERO)); // the first loss is made good at once
        }
        let reason = match action {
            Action::Wait(State::OtherDesktop) => Reason::OtherDesktop,
            Action::Wait(State::AccessDenied) | Action::Recreate => Reason::AccessDenied,
            Action::Wait(State::Limit) => Reason::Limit,
            Action::Wait(State::SessionDisconnected) => Reason::SessionDisconnected,
            // The mode or scenario; a device lost again; `Device::for_primary` found no output.
            Action::Wait(State::Unsupported) | Action::RecreateDevice | Action::EndOfOutputs => {
                Reason::Unsupported
            }
            fatal => {
                self.restore(&format_args!("{call:?} {hr:#010x}")); // and still fatal
                return Err(format!("{call:?}: {hr:#010x} ({fatal:?})"));
            }
        };
        // The applied output has failed: the retries reached the schedule's 5,000 ms step with
        // no call that worked.
        let last = |(_, watch): (_, &mut Watch)| watch.retries.next_wait() == LAST_WAIT;
        if self.watched().is_some_and(last) {
            self.restore(&"no frame up to the 5,000 ms step");
        }
        Ok(self.wait(reason, &format_args!("{call:?} {hr:#010x}")))
    }

    /// A waiting state holds no duplication, is told once, and looks again on the schedule. Its
    /// cause goes to stderr with it: several share a reason.
    fn wait(&mut self, reason: Reason, cause: &dyn std::fmt::Debug) -> Step {
        self.close();
        if self.tell(CaptureState::Waiting(reason)) {
            eprintln!("jdv-agent: capture waits, {}: {cause:?}", reason.name());
        }
        Err(self.schedule.next_wait())
    }

    /// The state last told, which holds until a change (the selftest's checks start from it).
    pub fn state(&self) -> Option<CaptureState> {
        self.told
    }

    /// True for a change, which is queued.
    fn tell(&mut self, state: CaptureState) -> bool {
        let change = self.told.replace(state) != Some(state);
        if change {
            self.changes.push(state);
        }
        change
    }

    /// Holds no duplication: on a pause, in a waiting state, and before a new one.
    pub fn close(&mut self) {
        if std::mem::take(&mut self.open) {
            self.dup.close();
        }
    }
}

/// `input_desktop`s in any second at most (spec/local-channel.md §1.2).
const REPORTS_PER_SECOND: usize = 30;

/// The input desktop's name for jdvd (spec/local-channel.md §1.2): jdv-platform-win's
/// `Reporter`, fed by each step of the capture's and the injector's followers, and the name the
/// loop owes jdvd. A clone for each follower and one for the loop share it.
#[derive(Clone, Default)]
pub struct Desktops(Arc<Mutex<Reports>>);

#[derive(Default)]
struct Reports {
    reporter: Reporter,
    /// The latest name reported and not yet taken, and the last one taken.
    owed: Option<String>,
    sent: Option<String>,
    /// When each name of the last second was taken, on the loop's clock (µs).
    taken: VecDeque<u64>,
    /// The last read's kind, every read counted, a failed or empty one as `Other`; `None` until
    /// the epoch's first read.
    kind: Option<DesktopKind>,
    /// Told of each change of `kind`: the clipboard's gate.
    told: Option<Told>,
}

/// What a change of the input desktop's kind is told to.
pub type Told = Arc<dyn Fn(DesktopKind) + Send + Sync>;

/// Tells the change `feed` returned, once the reports are released, so no thread holds both
/// them and the gate.
fn tell(change: Option<(Told, DesktopKind)>) {
    if let Some((told, kind)) = change {
        told(kind);
    }
}

impl Desktops {
    fn lock(&self) -> MutexGuard<'_, Reports> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// One follower step's read of the input desktop's name: a failed read, or an empty name,
    /// reports nothing. A name over the message's 56 bytes is cut back to a character boundary.
    /// The followers read through `read`; the tests feed names here.
    #[cfg(test)]
    pub fn on_name(&self, name: Result<&str, Code>) {
        let change = self.lock().feed(name.ok());
        tell(change);
    }

    /// A follower step's read, made by `read` while the reports are held, so that the two
    /// followers' reads reach the reporter in the order they were made (#2247).
    pub fn read(&self, read: impl FnOnce() -> std::io::Result<String>) -> std::io::Result<String> {
        let mut r = self.lock();
        let named = read();
        let change = r.feed(named.as_deref().ok());
        drop(r);
        tell(change);
        named
    }

    /// The last read's kind; `Other`, which is not `Default`, before any.
    pub fn kind(&self) -> DesktopKind {
        self.lock().kind.unwrap_or(DesktopKind::Other)
    }

    /// Tells `told` of each change of the kind, from the read that makes it.
    pub fn gating(&self, told: Told) {
        self.lock().told = Some(told);
    }
}

impl Reports {
    /// One read: its kind, and the name for the reporter. Returns the change to tell.
    fn feed(&mut self, name: Option<&str>) -> Option<(Told, DesktopKind)> {
        let name = name.filter(|name| !name.is_empty());
        let kind = name.map_or(DesktopKind::Other, kind_of);
        let changed = self.kind.replace(kind) != Some(kind);
        let change = self.told.clone().filter(|_| changed).map(|t| (t, kind));
        let Some(mut name) = name else {
            return change;
        };
        let mut end = name.len().min(INPUT_DESKTOP_NAME_MAX);
        while !name.is_char_boundary(end) {
            end -= 1;
        }
        name = &name[..end];
        if let Some((_, name)) = self.reporter.on_name(Ok(name)) {
            self.owed = Some(name.to_owned());
        }
        change
    }
}

impl InputDesktops for Desktops {
    fn restart(&self) {
        let mut r = self.lock();
        (r.reporter, r.owed, r.sent, r.kind) = (Reporter::new(), None, None, None);
    }

    /// At the rate, the latest name holds back until the second has room, and then goes only if
    /// it still differs from the last one taken.
    fn take(&self, now_us: u64) -> Option<String> {
        let mut r = self.lock();
        while r
            .taken
            .front()
            .is_some_and(|&t| now_us.saturating_sub(t) >= 1_000_000)
        {
            r.taken.pop_front();
        }
        if r.taken.len() >= REPORTS_PER_SECOND {
            return None;
        }
        let owed = r.owed.take();
        let name = owed.filter(|name| r.sent.as_ref() != Some(name))?;
        r.taken.push_back(now_us);
        r.sent = Some(name.clone());
        Some(name)
    }
}

/// What the capture thread and the loop share.
#[derive(Default)]
struct Shared {
    /// The newest image since the last pause, and the output's size for when there is none.
    image: Option<Arc<Frame>>,
    size: (u16, u16),
    /// The damage since the loop last captured, or `full`: the whole image.
    damage: Vec<Rect>,
    full: bool,
    /// The next capture may wait for an image: the first, and the first after a `resume`.
    patient: bool,
    /// The capturer is in a waiting state, so no image is coming yet.
    waiting: bool,
    changes: VecDeque<CaptureState>,
    paused: bool,
    /// A pause the thread has yet to close its duplication for; a `resume` leaves it set.
    closing: bool,
    /// A `resume` the thread has yet to wake for: it ends a wait on the schedule, so the new
    /// epoch's first step, and its `input_desktop`, don't wait (#2247).
    woken: bool,
    quit: bool,
    /// The capture thread has returned, and its `Capture` is dropped.
    ended: bool,
    fatal: Option<String>,
}

impl Shared {
    /// A new image and its damage. The first image since a pause, one of another size, and
    /// more than `MAX_RECTS` rectangles are each the whole image, which drops the damage held.
    fn put(&mut self, mut f: Frame) {
        let size = (f.width, f.height);
        let same = self.image.as_ref().map(|i| (i.width, i.height)) == Some(size);
        self.damage.append(&mut f.damage);
        if !same || self.damage.len() > MAX_RECTS {
            (self.full, self.damage) = (true, Vec::new());
        }
        (self.size, self.image) = (size, Some(Arc::new(f)));
    }

    /// A new epoch. Its first frame is a full one, and never an image from before the
    /// capturer began to wait: that is not the screen now.
    fn resume(&mut self) {
        (self.paused, self.full, self.patient, self.woken) = (false, true, true, true);
        if self.waiting {
            self.image = None;
        }
    }

    /// An image with damage is there for the next capture.
    fn ready(&self) -> bool {
        self.image.is_some() && (self.full || !self.damage.is_empty())
    }
}

type Pair = (Mutex<Shared>, Condvar);
type Guard<'a> = MutexGuard<'a, Shared>;

fn lock(pair: &Pair) -> Guard<'_> {
    pair.0.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The loop's `Source` over the capture thread, and the bound of a capture's wait for an image.
pub struct WinSource(Arc<Pair>, Duration);

impl WinSource {
    /// Starts the capture thread, which makes its `Capture` itself, so nothing crosses threads.
    /// `size` is the output's, for a capture that has no image; `patience` bounds its wait.
    pub fn spawn<D: Desktop, G: Dup>(
        size: (u16, u16),
        patience: Duration,
        make: impl FnOnce() -> Capture<D, G> + Send + 'static,
    ) -> Self {
        let mut shared = Shared::default();
        (shared.size, shared.patient) = (size, true);
        let pair = Arc::new((Mutex::new(shared), Condvar::new()));
        let theirs = Arc::clone(&pair);
        let thread = std::thread::Builder::new().name("capture".into());
        let spawned = thread.spawn(move || {
            serve(make(), &theirs);
            lock(&theirs).ended = true;
            theirs.1.notify_all();
        });
        spawned.expect("the capture thread starts"); // and is never joined
        Self(pair, patience)
    }

    /// Waits while `busy`, for `t` at most. A fatal step ends the wait and is the error.
    fn wait(&self, t: Duration, busy: impl Fn(&Shared) -> bool) -> Result<Guard<'_>, String> {
        let busy = |s: &mut Shared| s.fatal.is_none() && busy(s);
        let waited = self.0.1.wait_timeout_while(lock(&self.0), t, busy);
        let s = waited.unwrap_or_else(PoisonError::into_inner).0;
        s.fatal.clone().map_or(Ok(s), Err)
    }

    fn set(&self, change: impl FnOnce(&mut Shared)) -> Result<(), String> {
        change(&mut lock(&self.0));
        self.0.1.notify_all();
        Ok(())
    }
}

/// The capture thread: steps, each after the wait the last one asked for, until the source is
/// dropped, when it calls `Capture::leave`, or a step is fatal. A pause ends a wait, and
/// closes the duplication before the next step even when a `resume` came first: an epoch
/// starts on a new duplication.
fn serve<D: Desktop, G: Dup>(mut cap: Capture<D, G>, pair: &Pair) {
    let mut wait = Duration::ZERO;
    loop {
        let awake = |s: &mut Shared| !s.quit && !s.closing && !s.woken;
        let waited = pair.1.wait_timeout_while(lock(pair), wait, awake);
        let mut s = waited.unwrap_or_else(PoisonError::into_inner).0;
        s.woken = false;
        if std::mem::take(&mut s.closing) {
            s.waiting = false; // the first step after the pause says
            drop(s);
            cap.close(); // outside the lock
            let paused = pair.1.wait_while(lock(pair), |s| s.paused && !s.quit);
            s = paused.unwrap_or_else(PoisonError::into_inner);
            s.woken = false; // the step below is the epoch's first
        }
        if s.quit {
            drop(s);
            cap.leave(); // before a step, which would make a duplication
            return;
        }
        drop(s);
        let step = cap.step();
        let mut s = lock(pair);
        s.changes.extend(cap.changes.drain(..));
        s.waiting = matches!(cap.told, Some(CaptureState::Waiting(_)));
        wait = Duration::ZERO;
        match step {
            Ok(Ok(frame)) if !s.closing => s.put(frame),
            Ok(Ok(_)) => {} // the loop paused meanwhile, and wants no image from before
            Ok(Err(until_next)) => wait = until_next,
            Err(fatal) => s.fatal = Some(fatal),
        }
        pair.1.notify_all();
        if s.fatal.is_some() {
            return;
        }
    }
}

impl crate::control::Source for WinSource {
    /// The newest image with the damage since the last capture. With no image, the first
    /// capture and the first after a `resume` wait for one, for the source's bound at most
    /// and not at all while the capturer waits or is paused; then it is the output's size in
    /// black. The image is copied outside the lock.
    #[rustfmt::skip]
    fn capture(&mut self) -> Result<Frame, String> {
        let patience = if std::mem::take(&mut lock(&self.0).patient) { self.1 } else { Duration::ZERO };
        let mut s = self.wait(patience, |s| s.image.is_none() && !s.paused && !s.waiting)?;
        let (whole, damage) = (std::mem::take(&mut s.full), std::mem::take(&mut s.damage));
        let (image, (width, height)) = (s.image.clone(), s.size);
        drop(s);
        let all = vec![Rect { x: 0, y: 0, w: width, h: height }];
        let Some(image) = image else {
            let bgra = [0, 0, 0, 255].repeat(usize::from(width) * usize::from(height));
            return Ok(Frame { width, height, bgra, damage: all });
        };
        Ok(Frame { damage: if whole { all } else { damage }, ..Frame::clone(&image) })
    }
    /// The image goes with the pause, and its damage with the next image, which is a full one.
    fn pause(&mut self) -> Result<(), String> {
        self.set(|s| (s.paused, s.closing, s.image) = (true, true, None))
    }
    fn resume(&mut self) -> Result<(), String> {
        self.set(Shared::resume)
    }
    /// The host never resizes.
    fn recreate(&mut self) -> Result<(), String> {
        Ok(())
    }
    fn wait_damage(&mut self, timeout: Duration) -> Result<bool, String> {
        let s = self.wait(timeout, |s| !s.paused && !s.ready())?;
        Ok(!s.paused && s.ready())
    }
    /// The changes queued come before a fatal step's error.
    fn state_change(&mut self) -> Result<Option<CaptureState>, String> {
        let mut s = lock(&self.0);
        let fatal = s.fatal.clone().map_or(Ok(None), Err);
        s.changes.pop_front().map_or(fatal, |c| Ok(Some(c)))
    }
}

/// How long dropping the source waits for the capture thread to end.
// draft: with the writer's 1 s drain, inside spec/local-channel.md §1.2's 2 s after `shutdown`
const LEAVE: Duration = Duration::from_secs(1);

/// Tells the thread to end, and waits for it for `LEAVE` at most: it may be inside an acquire,
/// or putting the display back (`Capture::leave`), which the process's exit would cut short.
impl Drop for WinSource {
    fn drop(&mut self) {
        let _ = self.set(|s| s.quit = true);
        let pair = &*self.0;
        drop(pair.1.wait_timeout_while(lock(pair), LEAVE, |s| !s.ended));
    }
}

/// The real duplication, jdv-capture's, on a new device each time: nothing of the one before
/// outlives a mode change or a removed device.
#[cfg(windows)]
impl Dup for Option<jdv_capture::dxgi::device::Duplication> {
    fn open(&mut self) -> Result<(), Failure> {
        let device = jdv_capture::dxgi::device::Device::for_primary()?;
        *self = Some(device.duplicate().map_err(|(_, failure)| failure)?);
        Ok(())
    }
    fn close(&mut self) {
        *self = None;
    }
    fn next(&mut self) -> Result<Option<Raw>, Failure> {
        use jdv_capture::dxgi::{frame::TIMEOUT_MS, recovery::*};
        let held = self
            .as_mut()
            .ok_or((Call::AcquireNextFrame, INVALID_CALL))?;
        held.next(TIMEOUT_MS)
    }
}

/// How long the agent's first capture, and the first after a `resume`, waits for an image.
// draft: well inside jdvd's 10 s for `ready` and `layout_report` (spec/local-channel.md §1)
#[cfg(windows)]
const FIRST_IMAGE: Duration = Duration::from_secs(1);

/// The console's display through jdv-platform-win's `display`: what it last read, what an
/// apply replaced, and the start of the check's clock.
#[cfg(windows)]
struct Console(Option<display::Snapshot>, Option<display::Saved>, Instant);

#[cfg(windows)]
impl Display for Console {
    fn read(&mut self) -> Result<(Vec<Target>, Vec<Option<String>>), Fail> {
        let all = self.0.insert(display::snapshot()?);
        Ok((all.targets.clone(), all.names.clone()))
    }
    /// With no read before it, `display::apply` refuses the decision before any call.
    fn apply(&mut self, decision: &Decision) -> Result<(), Fail> {
        let all = self.0.take().unwrap_or_default();
        self.1 = Some(display::apply(&all, decision)?);
        Ok(())
    }
    fn restore(&mut self) -> Result<(), Fail> {
        let saved = self.1.take();
        saved.map_or(Ok(()), |saved| display::restore(&saved))
    }
    fn now(&mut self) -> Duration {
        self.2.elapsed()
    }
}

/// The agent's capture: the console's primary output, followed over the input desktop. The
/// size the agent reports before it has an image is the output's own description's, so its
/// start waits for no frame; an agent with no primary output does not start. With `mode`,
/// jdvd's `--display-mode`, the capture thread first sets the virtual display: the size
/// reported before the first image is then the output's from before that. The cursor it
/// returns is fed by the capture thread's frames.
#[cfg(windows)]
pub fn spawn_win32(
    mode: Option<Mode>,
    desktops: Desktops,
) -> Result<(WinSource, WinCursor), String> {
    let size = jdv_capture::dxgi::device::Device::for_primary().and_then(|d| d.size());
    let (w, h) = size.map_err(|(call, hr)| format!("the primary output: {call:?} {hr:#010x}"))?;
    let side = |v: i32| u16::try_from(v).map_err(|_| format!("a side of {v} pixels"));
    let (feed, cursor) = channel();
    let make = move || {
        let console = Console(None, None, Instant::now());
        let capture = Capture::new(jdv_platform_win::desktop::Win32, None).feeding(feed);
        let capture = capture.reporting(desktops);
        capture.showing(mode, Box::new(console))
    };
    let source = WinSource::spawn((side(w)?, side(h)?), FIRST_IMAGE, make);
    Ok((source, cursor))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::rc::Rc;
    use std::sync::mpsc::{Receiver, Sender, channel};

    use crate::control::Source;
    use jdv_capture::dxgi::damage::{Info, RectI32};
    use jdv_capture::dxgi::recovery::*;
    use jdv_capture::dxgi::schedule::{FIRST_WAIT as FIRST, SECOND_WAIT as SECOND};
    use jdv_platform_win::desktop::{FOLLOW_RIGHTS, Fake};
    use jdv_platform_win::display_plan::{Active, Key};
    use jdv_platform_win::probe::Code;
    use jdv_proto::local::CaptureState::{Ok as Fine, Waiting};

    type Next = Result<Option<Raw>, Failure>;
    type Got = Result<Vec<Rect>, Duration>;
    const DENIED: Result<(), Failure> = Err((Call::DuplicateOutput, E_ACCESSDENIED));
    const LOST: Next = Err((Call::AcquireNextFrame, ACCESS_LOST));
    /// The step after a loss, or a time-out: the next follows at once.
    const AT_ONCE: Got = Err(Duration::ZERO);

    /// Scripted `open` and `next` results (then: it opens, and times out), whether a
    /// duplication is held, and how many were opened.
    struct Script(VecDeque<Result<(), Failure>>, VecDeque<Next>, bool, usize);

    #[rustfmt::skip]
    impl Dup for Script {
        fn open(&mut self) -> Result<(), Failure> {
            assert!(!self.2, "a second duplication");
            let opened = self.0.pop_front().unwrap_or(Ok(()));
            (self.2, self.3) = (opened.is_ok(), self.3 + 1);
            opened
        }
        fn close(&mut self) { self.2 = false; }
        fn next(&mut self) -> Next {
            assert!(self.2, "a capture without a duplication");
            self.1.pop_front().unwrap_or(Ok(None))
        }
    }

    /// A 4 x 2 frame with an update; its one dirty rectangle is the top-left pixel.
    #[rustfmt::skip]
    fn raw() -> Next {
        let (info, dirty) = (Info { last_present_time: 1 }, vec![RectI32 { left: 0, top: 0, right: 1, bottom: 1 }]);
        Ok(Some(Raw { info, moves: vec![], dirty, width: 4, height: 2, bgra: vec![7; 32], pointer: Default::default() }))
    }

    /// The damage of the whole frame, or of its top-left pixel.
    fn rect(whole: bool) -> Got {
        let (w, h) = if whole { (4, 2) } else { (1, 1) };
        Ok(vec![Rect { x: 0, y: 0, w, h }])
    }

    /// A capture on Default with these opens and frames scripted.
    fn capture(opens: Vec<Result<(), Failure>>, frames: Vec<Next>) -> Capture<Fake, Script> {
        let script = Script(opens.into(), frames.into(), false, 0);
        Capture::new(Fake::new(r"WinSta0\Default", "Default"), script)
    }

    fn got(c: &mut Capture<Fake, Script>) -> Got {
        c.step().unwrap().map(|f| f.damage)
    }

    /// A duplication the test feeds from its own thread, as `AcquireNextFrame` waits for a frame
    /// or its time-out; each open (true) and close is logged. `LONG` is never reached.
    struct Fed(Receiver<Next>, Sender<bool>);
    const LONG: Duration = Duration::from_secs(600);

    #[rustfmt::skip]
    impl Dup for Fed {
        fn open(&mut self) -> Result<(), Failure> { let _ = self.1.send(true); Ok(()) }
        fn close(&mut self) { let _ = self.1.send(false); }
        fn next(&mut self) -> Next { self.0.recv().unwrap_or(Ok(None)) }
    }

    /// A source on Default over a `Fed`, with the feed and the log.
    fn fed(patience: Duration) -> (WinSource, Sender<Next>, Receiver<bool>) {
        let ((feed, next), (log, logged)) = (channel(), channel());
        let make = || Capture::new(Fake::new(r"WinSta0\Default", "Default"), Fed(next, log));
        (WinSource::spawn((4, 2), patience, make), feed, logged)
    }

    /// The capture's pixels (all one byte, or black) and its damage.
    fn shot(s: &mut WinSource) -> (Vec<u8>, Vec<Rect>) {
        let f = s.capture().unwrap();
        assert_eq!((f.width, f.height, f.bgra.len()), (4, 2, 32));
        (f.bgra[..4].to_vec(), f.damage)
    }

    #[test]
    fn a_pointer_only_frame_feeds_the_cursor() {
        use crate::cursor::CursorSource;
        use jdv_capture::dxgi::{pointer, shape};
        let (feed, mut cursor) = crate::win_cursor::channel();
        let (hot, rgba) = ((0, 0), vec![255; 4]);
        let shape = Some(Ok(pointer::Cursor {
            width: 1,
            height: 1,
            hot,
            rgba,
        }));
        let pointer = shape::Info {
            last_mouse_update_time: 1,
            top_left: (3, 4),
            visible: true,
            shape,
        };
        // No present and no rectangle: the frame updates the pointer only.
        let info = Info {
            last_present_time: 0,
        };
        let only = Raw {
            info,
            dirty: vec![],
            pointer,
            ..raw().unwrap().unwrap()
        };
        let mut c = capture(vec![], vec![Ok(Some(only))]).feeding(feed);
        assert_eq!(got(&mut c), AT_ONCE);
        assert!(cursor.poll().unwrap().is_some(), "the new shape");
    }

    #[test]
    fn pause_holds_no_duplication() {
        let (mut s, feed, log) = fed(LONG);
        feed.send(raw()).unwrap();
        assert_eq!(shot(&mut s), (vec![7; 4], rect(true).unwrap()));
        s.pause().unwrap();
        feed.send(Ok(None)).unwrap(); // the acquire the pause found waiting times out
        assert_eq!([log.recv(), log.recv()], [Ok(true), Ok(false)]);
        assert_eq!(s.wait_damage(LONG), Ok(false), "at once while paused");
        drop(s);
        assert!(log.recv().is_err(), "the thread ends without another step");
    }

    #[test]
    fn a_pause_and_a_resume_inside_one_acquire_make_a_new_duplication() {
        let (mut s, feed, log) = fed(LONG);
        feed.send(raw()).unwrap();
        shot(&mut s);
        s.pause().unwrap();
        s.resume().unwrap(); // a supersede: the thread never sees the pause as a state
        feed.send(Ok(None)).unwrap();
        let logged = [log.recv(), log.recv(), log.recv()];
        assert_eq!(logged, [Ok(true), Ok(false), Ok(true)], "close, open");
        feed.send(raw()).unwrap();
        let full = (vec![7; 4], rect(true).unwrap());
        assert_eq!(shot(&mut s), full, "a new duplication's, not black");
    }

    #[test]
    fn a_capture_with_no_image_is_the_outputs_size_in_black() {
        let (mut s, feed, _log) = fed(Duration::ZERO);
        let black = (vec![0, 0, 0, 255], rect(true).unwrap());
        assert_eq!(shot(&mut s), black, "the bound passed with no image");
        assert_eq!(s.wait_damage(Duration::ZERO), Ok(false));
        feed.send(raw()).unwrap();
        assert_eq!(s.wait_damage(LONG), Ok(true));
        assert_eq!(shot(&mut s), (vec![7; 4], rect(true).unwrap()));
        s.pause().unwrap();
        s.resume().unwrap();
        assert_eq!(shot(&mut s), black, "not the image from before the pause");
    }

    #[test]
    fn a_fatal_step_ends_the_source_after_its_queued_states() {
        let (mut s, feed, _log) = fed(LONG);
        feed.send(raw()).unwrap();
        shot(&mut s);
        feed.send(Err((Call::AcquireNextFrame, DXGI_ACCESS_DENIED)))
            .unwrap();
        assert!(s.wait_damage(LONG).is_err());
        assert_eq!(s.state_change(), Ok(Some(Fine)));
        assert!(s.state_change().is_err() && s.capture().is_err());
    }

    /// `Script`, each open told on a channel.
    struct Opens(Script, Sender<()>);

    #[rustfmt::skip]
    impl Dup for Opens {
        fn open(&mut self) -> Result<(), Failure> { let _ = self.1.send(()); self.0.open() }
        fn close(&mut self) { self.0.close() }
        fn next(&mut self) -> Next { self.0.next() }
    }

    /// A `start` inside an open epoch (#2247) resumes the source while the capture
    /// thread waits on the schedule; the epoch's first step, and its `input_desktop`, come at
    /// once, not after the wait (250 ms here, up to 5 s).
    #[test]
    fn a_resume_ends_the_capture_threads_wait() {
        let (log, logged) = channel();
        let script = Script(vec![DENIED; 9].into(), VecDeque::new(), false, 0);
        let desktop = Fake::new(r"WinSta0\Default", "Default");
        let make = move || Capture::new(desktop, Opens(script, log));
        let mut s = WinSource::spawn((4, 2), Duration::ZERO, make);
        assert_eq!(
            logged.recv(),
            Ok(()),
            "the first step's open, denied: a 250 ms wait"
        );
        s.resume().unwrap();
        let next = logged.recv_timeout(Duration::from_millis(150));
        assert_eq!(next, Ok(()), "the next step at once");
    }

    #[test]
    #[rustfmt::skip]
    fn damage_is_bounded_and_follows_the_size() {
        let dot = Rect { x: 0, y: 0, w: 1, h: 1 };
        let frame = |width, n| Frame { width, height: 2, bgra: vec![], damage: vec![dot; n] };
        let whole = |s: &mut Shared| std::mem::take(&mut s.full) && s.damage.is_empty();
        let mut s = Shared::default();
        s.put(frame(4, 1));
        assert!(whole(&mut s), "the first image");
        s.put(frame(4, MAX_RECTS));
        assert_eq!((s.full, s.damage.len()), (false, MAX_RECTS));
        s.put(frame(4, 1));
        assert!(whole(&mut s), "past the count");
        s.put(frame(4, 1));
        s.put(frame(8, 1));
        assert!(whole(&mut s) && s.size == (8, 2), "a new size drops the old one's damage");
        s.resume();
        assert!(s.full && s.patient && s.image.is_some(), "a running capturer's image is kept");
        s.waiting = true;
        s.resume();
        assert!(s.image.is_none(), "a waiting capturer's is not the screen now");
    }

    /// What jdvd reads, each message's type and body, from an agent that serves a source over
    /// `make`'s capture until end-of-file, which jdvd's end gives at once.
    fn served(make: fn() -> Capture<Fake, Script>) -> Vec<(u16, Vec<u8>)> {
        use jdv_proto::frame::{HEADER_LEN, Header};
        let (read, theirs) = std::io::pipe().unwrap();
        let (mut back, write) = std::io::pipe().unwrap();
        drop(theirs);
        let encoder: crate::MakeEncoder<dyn crate::Encode> = Box::new(|_, _| Err("none".into()));
        let source = WinSource::spawn((4, 2), LONG, make);
        crate::win_main::serve(read, write, source, encoder, vec![], |_| {}).unwrap();
        let (mut all, mut got) = (Vec::new(), Vec::new());
        std::io::Read::read_to_end(&mut back, &mut all).unwrap();
        let mut rest = &all[..];
        while !rest.is_empty() {
            let header = Header::decode(&rest[..HEADER_LEN]).unwrap();
            let (body, next) = rest[HEADER_LEN..].split_at(header.length as usize);
            got.push((header.message_type, body.to_vec()));
            rest = next;
        }
        got
    }

    #[test]
    fn an_agent_started_on_another_desktop_sends_ready_and_its_capture_state() {
        let other = || {
            let mut c = capture(vec![], vec![]);
            c.desktop.input = Ok(OTHER.into());
            c
        };
        // The other start with no image to come: `DuplicateOutput` keeps failing.
        let denied = || capture(vec![DENIED; 99], vec![]);
        let starts = [
            (served(other), Reason::OtherDesktop),
            (served(denied), Reason::AccessDenied),
        ];
        for (got, reason) in starts {
            let types: Vec<u16> = got.iter().map(|m| m.0).collect();
            assert_eq!(
                types,
                [0x7F07, 0x7F10, 0x7F11],
                "ready, layout_report, capture_state"
            );
            let layout = jdv_proto::local::LayoutReport::decode(&got[1].1).unwrap();
            assert_eq!(
                (layout.monitors[0].w, layout.monitors[0].h),
                (4, 2),
                "the output's size"
            );
            assert_eq!(CaptureState::decode(&got[2].1), Ok(Waiting(reason)));
        }
    }

    #[test]
    fn access_lost_recreates_and_the_next_frame_is_full() {
        let mut c = capture(vec![], vec![raw(), raw(), LOST, raw(), raw()]);
        assert_eq!([got(&mut c), got(&mut c)], [rect(true), rect(false)]);
        assert_eq!((got(&mut c), c.dup.2), (AT_ONCE, false));
        assert_eq!([got(&mut c), got(&mut c)], [rect(true), rect(false)]);
        let attaches = c.desktop.rights.lock().unwrap().len();
        assert_eq!((c.dup.3, attaches), (2, 1), "re-attached, then re-created");
        assert_eq!(c.changes, [Fine], "a loss made good at once is no change");
    }

    #[test]
    fn a_loss_that_comes_back_waits_on_the_schedule() {
        let mut c = capture(vec![], vec![raw(), LOST, LOST, LOST, raw()]);
        let steps: Vec<Got> = (0..5).map(|_| got(&mut c)).collect();
        let (full, wait) = (rect(true), Err(FIRST));
        assert_eq!(steps, [full.clone(), AT_ONCE, wait.clone(), wait, full]);
        assert_eq!(c.changes, [Fine, Waiting(Reason::AccessDenied), Fine]);
        let gone = Err((Call::AcquireNextFrame, DEVICE_REMOVED));
        let mut c = capture(vec![], vec![gone.clone(), gone]);
        assert_eq!([got(&mut c), got(&mut c)], [AT_ONCE, Err(FIRST)]);
        assert_eq!(c.changes, [Waiting(Reason::Unsupported)]);
    }

    /// A name outside `FOLLOWED`, as jdvd maps it to `other`.
    const OTHER: &str = "Disconnect";

    #[test]
    fn an_unknown_desktop_sends_other_desktop_and_no_frame() {
        let desktops = Desktops::default();
        let mut c = capture(vec![], vec![raw(); 4]).reporting(desktops.clone());
        assert_eq!(got(&mut c), rect(true));
        desktops.take(0);
        c.desktop.input = Ok(OTHER.into());
        assert!((0..3).all(|_| got(&mut c) == Err(FIRST)));
        assert_eq!(c.changes, [Fine, Waiting(Reason::OtherDesktop)]);
        let (held, unread) = (c.dup.2, c.dup.1.len());
        assert_eq!((held, unread), (false, 3), "no duplication, no capture");
        assert_eq!(desktops.take(1), Some(OTHER.into()), "its name, once");
        assert_eq!(desktops.take(2), None);
    }

    #[test]
    fn winlogon_is_captured_after_access_lost() {
        let mut c = capture(vec![], vec![raw(), LOST, raw()]);
        assert_eq!([got(&mut c), got(&mut c)], [rect(true), AT_ONCE]);
        // The Ctrl+Alt+Del screen: the loss came first, then the input desktop reads Winlogon.
        c.desktop.input = Ok("Winlogon".into());
        assert_eq!(got(&mut c), rect(true), "a new duplication's first frame");
        assert_eq!(c.desktop.thread_name().unwrap(), r"WinSta0\Winlogon");
        assert_eq!(*c.desktop.rights.lock().unwrap(), [FOLLOW_RIGHTS]);
        assert_eq!((c.dup.3, &c.changes[..]), (2, &[Fine][..]), "no wait");
    }

    #[test]
    fn the_first_winlogon_frame_is_full() {
        let mut c = capture(vec![], vec![raw(); 4]);
        assert_eq!([got(&mut c), got(&mut c)], [rect(true), rect(false)]);
        // The follower sees the switch before any `ACCESS_LOST`: a new duplication all the same.
        c.desktop.input = Ok("Winlogon".into());
        assert_eq!([got(&mut c), got(&mut c)], [rect(true), rect(false)]);
        assert_eq!(c.dup.3, 2);
    }

    #[test]
    fn a_name_change_skips_the_schedule() {
        let mut c = capture(vec![DENIED; 22], vec![]);
        assert!((0..20).all(|_| got(&mut c) == Err(FIRST)));
        assert_eq!(
            got(&mut c),
            Err(SECOND),
            "the schedule's second band, on Default"
        );
        // The step that reads the change creates, and a failure there starts the schedule again.
        c.desktop.input = Ok("Winlogon".into());
        assert_eq!((got(&mut c), c.dup.3), (Err(FIRST), 22));
    }

    #[test]
    fn a_denied_step_in_a_lock_resumes_on_default() {
        let mut c = capture(vec![Ok(()), DENIED], vec![raw(), raw()]);
        assert_eq!(got(&mut c), rect(true));
        // `LockWorkStation`: Winlogon is the input desktop for about 100 ms, and is denied.
        c.desktop.input = Ok("Winlogon".into());
        assert_eq!(got(&mut c), Err(FIRST));
        // Settled on Default: the change creates at once, and the first frame is full.
        c.desktop.input = Ok("Default".into());
        assert_eq!(got(&mut c), rect(true));
        assert_eq!(c.changes, [Fine, Waiting(Reason::AccessDenied), Fine]);
        assert_eq!(c.desktop.thread_name().unwrap(), r"WinSta0\Default");
    }

    #[test]
    fn each_change_sends_one_input_desktop() {
        let desktops = Desktops::default();
        let mut c = capture(vec![], vec![raw(); 6]).reporting(desktops.clone());
        let mut sent = vec![];
        for (t, name) in (0..).zip(["Default", "Default", "Winlogon", "Winlogon", "Default"]) {
            c.desktop.input = Ok(name.into());
            assert!(c.step().is_ok());
            sent.extend(desktops.take(t));
        }
        assert_eq!(sent, ["Default", "Winlogon", "Default"]);
        // A new epoch: its first read is sent, the same name or not.
        desktops.restart();
        assert!(c.step().is_ok());
        assert_eq!(desktops.take(10).as_deref(), Some("Default"));
        // At most 30 a second: the 31st waits for room, and then goes if it still differs from
        // the last one sent.
        let (base, names) = (2_000_000, ["Winlogon", "Default"]);
        for i in 0..31 {
            desktops.on_name(Ok(names[i % 2]));
            assert_eq!(desktops.take(base + i as u64).is_some(), i < 30, "{i}");
        }
        assert_eq!(desktops.take(base + 1_000_000).as_deref(), Some("Winlogon"));
        desktops.on_name(Ok("Default"));
        desktops.on_name(Ok("Winlogon"));
        assert_eq!(
            desktops.take(base + 1_000_001),
            None,
            "back to the last one sent"
        );
        desktops.on_name(Ok(&"é".repeat(30)));
        let cut = desktops.take(base + 1_000_002);
        assert_eq!(cut, Some("é".repeat(28)), "60 bytes cut to 56");
    }

    #[test]
    fn back_on_default_frames_resume() {
        let mut c = capture(vec![], vec![raw(); 2]);
        c.desktop.input = Ok(OTHER.into());
        assert_eq!((got(&mut c), c.dup.3), (Err(FIRST), 0));
        c.desktop.input = Ok("Default".into());
        assert_eq!([got(&mut c), got(&mut c)], [rect(true), rect(false)]);
        assert_eq!(c.changes, [Waiting(Reason::OtherDesktop), Fine]);
        assert_eq!(c.desktop.rights.lock().unwrap().len(), 1, "one attach");
    }

    #[test]
    fn an_unlisted_code_ends_the_agent() {
        let unlisted = Err((Call::AcquireNextFrame, DXGI_ACCESS_DENIED));
        assert!(capture(vec![], vec![unlisted]).step().is_err());
        let bug = Err((Call::DuplicateOutput, E_INVALIDARG));
        assert!(capture(vec![bug], vec![]).step().is_err());
    }

    #[test]
    fn the_schedule_is_followed_between_attempts() {
        let mut c = capture(vec![DENIED; 21], vec![raw()]);
        assert!((0..20).all(|_| got(&mut c) == Err(FIRST)));
        assert_eq!([got(&mut c), got(&mut c)], [Err(SECOND), rect(true)]);
        c.close(); // a pause
        c.dup.0 = vec![DENIED].into();
        assert_eq!(got(&mut c), Err(FIRST), "a success resets it");
        let denied = Waiting(Reason::AccessDenied);
        assert_eq!(c.changes, [denied, Fine, denied]);
    }

    #[test]
    fn every_wait_leaves_a_state_and_a_time_out_is_ok() {
        let none = Err((Call::EnumOutputs, NOT_FOUND));
        let mut c = capture(vec![none, Ok(())], vec![]);
        assert_eq!([got(&mut c), got(&mut c)], [Err(FIRST), AT_ONCE]);
        assert_eq!(c.changes, [Waiting(Reason::Unsupported), Fine]);
        // A desktop call that fails, and an attach that does: no duplication, and a state.
        let failed = std::io::ErrorKind::Unsupported.into(); // the contract names no code
        c.desktop.input = Err(Fail::from_io("OpenInputDesktop", &failed));
        assert_eq!((got(&mut c), c.dup.2), (Err(FIRST), false));
        c.desktop.input = Ok("Default".into());
        *c.desktop.thread.lock().unwrap() = r"WinSta0\Winlogon".into();
        c.desktop.set_thread_desktop = Some(Code::Win32(170));
        assert_eq!((got(&mut c), c.dup.3), (Err(FIRST), 2));
        assert_eq!(c.changes[2..], [Waiting(Reason::AccessDenied)]);
    }

    #[rustfmt::skip]
    const SVGA: Mode = Mode { width: 800, height: 600 };
    #[rustfmt::skip]
    const FHD: Mode = Mode { width: 1920, height: 1080 };
    const APPLY: &str = "apply 1920x1080 off=1";

    /// The display calls, scripted: `read`'s results (then: `beside`) and `apply`'s (then: it
    /// applies). The log has each call but the clock's, and each creation of the duplication,
    /// in order. The clock moves on by `tick` at each reading, so each acquire takes one `tick`.
    #[derive(Default)]
    struct Shown {
        reads: VecDeque<Result<Vec<Target>, Fail>>,
        applies: VecDeque<Result<(), Fail>>,
        log: Vec<String>,
        clock: Duration,
        tick: Duration,
    }
    type Screen = Rc<RefCell<Shown>>;

    #[rustfmt::skip]
    impl Display for Screen {
        fn read(&mut self) -> Result<(Vec<Target>, Vec<Option<String>>), Fail> {
            let mut shown = self.borrow_mut();
            shown.log.push("read".into());
            let targets = shown.reads.pop_front().unwrap_or_else(|| Ok(beside()))?;
            let name = |t: &Target| t.active.map(|_| "an output".to_owned());
            Ok((targets.clone(), targets.iter().map(name).collect()))
        }
        fn apply(&mut self, decision: &Decision) -> Result<(), Fail> {
            let Decision::Apply { mode, deactivate, .. } = decision else { panic!("{decision:?}") };
            let mut shown = self.borrow_mut();
            shown.log.push(format!("apply {mode} off={}", deactivate.len()));
            shown.applies.pop_front().unwrap_or(Ok(()))
        }
        fn restore(&mut self) -> Result<(), Fail> { self.borrow_mut().log.push("restore".into()); Ok(()) }
        fn now(&mut self) -> Duration {
            let mut shown = self.borrow_mut();
            let tick = shown.tick;
            shown.clock += tick;
            shown.clock
        }
    }

    /// `Script`, with each creation in the display's log.
    struct Logged(Script, Screen);

    #[rustfmt::skip]
    impl Dup for Logged {
        fn open(&mut self) -> Result<(), Failure> { self.1.borrow_mut().log.push("open".into()); self.0.open() }
        fn close(&mut self) { self.0.close() }
        fn next(&mut self) -> Next { self.0.next() }
    }

    /// A target of `kind`, active at (`x`, 0) in a mode or not active; it offers no mode list.
    #[rustfmt::skip]
    fn target(kind: Kind, placed: Option<(i32, Mode)>) -> Target {
        let active = placed.map(|(x, mode)| Active { x, y: 0, mode });
        Target { key: Key { adapter: kind as i64, target: 0 }, kind, active, offered: vec![] }
    }

    #[rustfmt::skip]
    fn failed(call: &'static str, code: u32) -> Fail { Fail { call, code: Code::Win32(code) } }

    /// The virtual display beside the Basic Display Adapter's output, which is the primary one,
    /// both at 800 x 600: what an install leaves.
    fn beside() -> Vec<Target> {
        let basic = target(Kind::Basic, Some((0, SVGA)));
        vec![basic, target(Kind::Virtual, Some((800, SVGA)))]
    }

    /// A capture on Default with `--display-mode` `want`, over a display with these reads
    /// scripted and a duplication with these frames; and that display.
    fn shown(
        want: Option<Mode>,
        reads: Vec<Result<Vec<Target>, Fail>>,
        frames: Vec<Next>,
    ) -> (Capture<Fake, Logged>, Screen) {
        let screen = Screen::default();
        screen.borrow_mut().reads = reads.into();
        let script = Script(VecDeque::new(), frames.into(), false, 0);
        let dup = Logged(script, screen.clone());
        let capture = Capture::new(Fake::new(r"WinSta0\Default", "Default"), dup);
        (capture.showing(want, Box::new(screen.clone())), screen)
    }

    /// The display's log after `n` more creations, each ended as a pause ends it.
    fn creations(c: &mut Capture<Fake, Logged>, screen: &Screen, n: usize) -> Vec<String> {
        for _ in 0..n {
            assert!(c.step().is_ok());
            c.close();
        }
        screen.borrow().log.clone()
    }

    #[test]
    fn one_apply_before_the_first_creation() {
        let (mut c, screen) = shown(Some(FHD), vec![], vec![raw(), LOST]);
        // Off the followed desktops there is no creation, and nothing of the display is called.
        c.desktop.input = Ok(OTHER.into());
        assert_eq!(creations(&mut c, &screen, 1), [""; 0]);
        c.desktop.input = Ok("Default".into());
        // A frame, a loss and the creation after it, then a pause's: one read and one apply,
        // which switches the Basic Display Adapter's output off (`Only`), before the first.
        (0..3).for_each(|_| assert!(c.step().is_ok()));
        c.close();
        let log = creations(&mut c, &screen, 1);
        assert_eq!(log, ["read", APPLY, "open", "open", "open"]);
    }

    #[test]
    fn nothing_applies_nothing() {
        let basic = target(Kind::Basic, Some((0, SVGA)));
        let virt = target(Kind::Virtual, None);
        let alone = target(Kind::Virtual, Some((0, FHD)));
        let mut no_mode = virt.clone();
        no_mode.offered = vec![Mode::parse("3840x2160").unwrap()];
        // The virtual display alone already; none; two; and one whose modes are all too large.
        // Each is read once, sets nothing, and capture goes on at the console's mode.
        for (read, decision) in [
            (vec![target(Kind::Basic, None), alone], Decision::Nothing),
            (vec![basic.clone()], Decision::NoVirtual),
            (vec![basic.clone(), virt.clone(), virt], Decision::Ambiguous),
            (vec![basic, no_mode], Decision::NoMode),
        ] {
            assert_eq!(decide(&read, FHD, Layout::Only), decision);
            let (mut c, screen) = shown(Some(FHD), vec![Ok(read)], vec![raw()]);
            assert!(c.step().unwrap().is_ok(), "a frame");
            c.close();
            assert_eq!(creations(&mut c, &screen, 1), ["read", "open", "open"]);
        }
    }

    #[test]
    fn access_denied_is_tried_again_at_the_next_creation_and_other_failures_are_not() {
        // Denied at the read, then at the apply, then applied; the fourth creation sets nothing.
        let read = vec![Err(failed("QueryDisplayConfig", 5))];
        let (mut c, screen) = shown(Some(FHD), read, vec![]);
        screen.borrow_mut().applies = vec![Err(failed("SetDisplayConfig", 5))].into();
        let tried = [
            "read", "open", "read", APPLY, "open", "read", APPLY, "open", "open",
        ];
        assert_eq!(creations(&mut c, &screen, 4), tried);
        // Any other failure, of the read or of the apply, is the step's end.
        let read = vec![Err(failed("QueryDisplayConfig", 31))];
        let (mut c, screen) = shown(Some(FHD), read, vec![]);
        assert_eq!(creations(&mut c, &screen, 2), ["read", "open", "open"]);
        let (mut c, screen) = shown(Some(FHD), vec![], vec![]);
        screen.borrow_mut().applies = vec![Err(failed("display::apply", 1610))].into();
        let log = creations(&mut c, &screen, 2);
        assert_eq!(log, ["read", APPLY, "open", "open"]);
    }

    #[test]
    fn no_argument_no_display_call() {
        let (mut c, screen) = shown(None, vec![], vec![raw(), LOST]);
        screen.borrow_mut().tick = SECOND;
        assert_eq!(creations(&mut c, &screen, 3), ["open", "open", "open"]);
        assert_eq!(screen.borrow().clock, Duration::ZERO, "nor its clock");
    }

    /// A frame with an update, every pixel of it black.
    fn black() -> Next {
        let frame = raw().unwrap().unwrap();
        let bgra = [0, 0, 0, 255].repeat(8);
        Ok(Some(Raw { bgra, ..frame }))
    }

    /// How many times the display was put back.
    fn restores(screen: &Screen) -> usize {
        let log = &screen.borrow().log;
        log.iter().filter(|call| *call == "restore").count()
    }

    /// `n` steps, none of them fatal, and then the count of restores.
    fn after(c: &mut Capture<Fake, Logged>, screen: &Screen, n: usize) -> usize {
        (0..n).for_each(|_| assert!(c.step().is_ok()));
        restores(screen)
    }

    #[test]
    fn a_fatal_duplication_code_restores_once() {
        let fatal: Next = Err((Call::AcquireNextFrame, DXGI_ACCESS_DENIED));
        let frames = vec![black(), fatal.clone(), fatal.clone()];
        let (mut c, screen) = shown(Some(FHD), vec![], frames);
        assert_eq!(after(&mut c, &screen, 1), 0);
        assert!(c.step().is_err(), "the code is still fatal");
        assert!(c.step().is_err());
        let log = ["read", APPLY, "open", "restore", "open"];
        assert_eq!(
            screen.borrow().log,
            log,
            "the next creation follows the restore"
        );
        // With nothing applied there is nothing to put back.
        let alone = vec![target(Kind::Virtual, Some((0, FHD)))];
        let (mut c, screen) = shown(Some(FHD), vec![Ok(alone)], vec![fatal]);
        assert!(c.step().is_err());
        assert_eq!(screen.borrow().log, ["read", "open"]);
    }

    #[test]
    fn retries_reaching_the_5000_ms_step_restore_once() {
        let (mut c, screen) = shown(Some(FHD), vec![], vec![]);
        let mut opens = vec![DENIED; 80];
        opens.push(Ok(()));
        opens.extend([DENIED; 81]);
        c.dup.0.0 = opens.into();
        // Eighty retries wait 250 ms and 2,000 ms; then a call works, a time-out, and the
        // count starts again. A pause follows, so that the next step creates.
        assert_eq!(after(&mut c, &screen, 81), 0);
        c.close();
        // Another desktop's waits pass the schedule's 5,000 ms step, and are not the check's
        // retries.
        c.desktop.input = Ok(OTHER.into());
        assert_eq!(after(&mut c, &screen, 100), 0);
        c.desktop.input = Ok("Default".into());
        assert_eq!(after(&mut c, &screen, 80), 0);
        // The 81st retry in a row is the 5,000 ms step: put back once, and capture goes on.
        assert_eq!(after(&mut c, &screen, 1), 1);
        assert_eq!((after(&mut c, &screen, 3), c.dup.0.2), (1, true));
    }

    #[test]
    fn all_black_frames_up_to_it_restore_once() {
        let stale = black().map(|frame| {
            let info = Info {
                last_present_time: 0,
            };
            frame.map(|frame| Raw { info, ..frame })
        });
        let frames = vec![stale.clone(), black(), black()];
        let (mut c, screen) = shown(Some(FHD), vec![], frames);
        screen.borrow_mut().tick = Duration::from_secs(1);
        assert_eq!(after(&mut c, &screen, 3), 0);
        // A pause: no duplication is asked for a frame, so the hour is outside the window.
        c.close();
        screen.borrow_mut().clock += Duration::from_secs(3600);
        // Black frames and then time-outs, a second each: 124 s, and the 125th ends the window.
        assert_eq!(after(&mut c, &screen, 121), 0);
        assert_eq!((after(&mut c, &screen, 1), c.dup.0.2), (1, false));
        c.dup.0.1 = vec![black(); 200].into();
        assert_eq!(after(&mut c, &screen, 200), 1);
        // A frame with no update is not the picture: with no other frame, nothing is judged.
        let (mut c, screen) = shown(Some(FHD), vec![], vec![stale]);
        screen.borrow_mut().tick = Duration::from_secs(1);
        assert_eq!(after(&mut c, &screen, 200), 0);
    }

    #[test]
    fn an_access_lost_and_black_frames_then_content_inside_the_window_restore_nothing() {
        let mut frames = vec![LOST, black(), black(), raw()];
        frames.extend(vec![black(); 200]);
        frames.push(Err((Call::AcquireNextFrame, DXGI_ACCESS_DENIED)));
        let (mut c, screen) = shown(Some(FHD), vec![], frames);
        screen.borrow_mut().tick = Duration::from_secs(1);
        assert_eq!(after(&mut c, &screen, 204), 0);
        // The output worked, so the check is over: black frames past the window, and then a
        // fatal code, put nothing back.
        assert!(c.step().is_err());
        assert_eq!(screen.borrow().log, ["read", APPLY, "open", "open"]);
    }

    #[test]
    fn leaving_inside_the_window_with_only_black_frames_restores_once() {
        let (mut c, screen) = shown(Some(FHD), vec![], vec![black(), black()]);
        screen.borrow_mut().tick = Duration::from_secs(1);
        assert_eq!(after(&mut c, &screen, 2), 0);
        c.leave();
        assert_eq!((restores(&screen), c.dup.0.2), (1, false));
        c.leave();
        assert_eq!(screen.borrow().log, ["read", APPLY, "open", "restore"]);
    }

    #[test]
    fn leaving_outside_the_black_window_changes_nothing() {
        let alone = vec![target(Kind::Virtual, Some((0, FHD)))];
        let applied = ["read", APPLY, "open"];
        // No `--display-mode`; nothing to set; content inside the window; no updated frame yet.
        for (want, reads, frames, log) in [
            (None, vec![], vec![black()], &["open"][..]),
            (Some(FHD), vec![Ok(alone)], vec![black()], &["read", "open"]),
            (Some(FHD), vec![], vec![black(), raw()], &applied),
            (Some(FHD), vec![], vec![], &applied),
        ] {
            let (mut c, screen) = shown(want, reads, frames);
            screen.borrow_mut().tick = Duration::from_secs(1);
            assert_eq!(after(&mut c, &screen, 3), 0);
            c.leave();
            assert_eq!(screen.borrow().log, log);
        }
        // The window's end put the display back already: leaving puts back nothing more.
        let (mut c, screen) = shown(Some(FHD), vec![], vec![black()]);
        screen.borrow_mut().tick = Duration::from_secs(200);
        assert_eq!(after(&mut c, &screen, 1), 1);
        c.leave();
        assert_eq!(restores(&screen), 1);
    }

    /// A `Screen` made on the capture thread, which tells the test of each restore.
    struct Told(Screen, Sender<()>);

    #[rustfmt::skip]
    impl Display for Told {
        fn read(&mut self) -> Result<(Vec<Target>, Vec<Option<String>>), Fail> { self.0.read() }
        fn apply(&mut self, decision: &Decision) -> Result<(), Fail> { self.0.apply(decision) }
        fn restore(&mut self) -> Result<(), Fail> { let _ = self.1.send(()); self.0.restore() }
        fn now(&mut self) -> Duration { self.0.now() }
    }

    #[test]
    fn dropping_the_source_inside_the_black_window_restores_before_it_returns() {
        // A black frame keeps the check open; a frame with content ends it.
        for (frame, restored) in [(black(), 1), (raw(), 0)] {
            let ((feed, next), (log, _logged), (told, restores)) =
                (channel(), channel(), channel());
            let make = move || {
                let c = Capture::new(Fake::new(r"WinSta0\Default", "Default"), Fed(next, log));
                c.showing(Some(FHD), Box::new(Told(Screen::default(), told)))
            };
            let mut s = WinSource::spawn((4, 2), LONG, make);
            feed.send(frame).unwrap();
            assert!(s.capture().is_ok(), "the frame was judged");
            // A leave: `pause`, then `shutdown`, which drops the source.
            s.pause().unwrap();
            drop(feed);
            drop(s);
            assert_eq!(restores.try_iter().count(), restored);
        }
    }
}
