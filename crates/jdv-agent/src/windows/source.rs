//! The agent's `CaptureSource` over Desktop Duplication, of the console's primary output. `Capture`
//! is the capture thread's work in steps: the follower over the desktop seam, the one
//! duplication behind `Dup`, and the recovery on the retry schedule. It makes no OS call, so it
//! is tested on every target with a scripted duplication. `WinSource` is the loop's `CaptureSource`: it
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
use jdv_capture::{CapturedFrame, DamageRect};
use jdv_platform_win::desktop::Desktop;
#[cfg(windows)]
use jdv_platform_win::display;
use jdv_platform_win::display_plan::{Decision, Kind, Layout, Mode, Target, decide};
use jdv_platform_win::followed_desktops::{FOLLOWED, Reporter, kind_of};
use jdv_platform_win::follower::{Action as Go, Follower, Why};
use jdv_platform_win::probe::{Code, Failure as Fail};
use jdv_platform_win::sas_plan::Kind as DesktopKind;
use jdv_proto::local_channel::{CaptureReason as Reason, CaptureState, INPUT_DESKTOP_NAME_MAX};

use crate::agent_loop::InputDesktops;
use crate::windows::cursor::Feed;
#[cfg(windows)]
use crate::windows::cursor::{WinCursor, channel};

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
pub type Step = Result<CapturedFrame, Duration>;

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
        Ok(Ok(CapturedFrame {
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
    image: Option<Arc<CapturedFrame>>,
    size: (u16, u16),
    /// The damage since the loop last captured, or `full`: the whole image.
    damage: Vec<DamageRect>,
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
    fn put(&mut self, mut f: CapturedFrame) {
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

/// The loop's `CaptureSource` over the capture thread, and the bound of a capture's wait for an image.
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

impl crate::agent_loop::CaptureSource for WinSource {
    /// The newest image with the damage since the last capture. With no image, the first
    /// capture and the first after a `resume` wait for one, for the source's bound at most
    /// and not at all while the capturer waits or is paused; then it is the output's size in
    /// black. The image is copied outside the lock.
    #[rustfmt::skip]
    fn capture(&mut self) -> Result<CapturedFrame, String> {
        let patience = if std::mem::take(&mut lock(&self.0).patient) { self.1 } else { Duration::ZERO };
        let mut s = self.wait(patience, |s| s.image.is_none() && !s.paused && !s.waiting)?;
        let (whole, damage) = (std::mem::take(&mut s.full), std::mem::take(&mut s.damage));
        let (image, (width, height)) = (s.image.clone(), s.size);
        drop(s);
        let all = vec![DamageRect { x: 0, y: 0, w: width, h: height }];
        let Some(image) = image else {
            let bgra = [0, 0, 0, 255].repeat(usize::from(width) * usize::from(height));
            return Ok(CapturedFrame { width, height, bgra, damage: all });
        };
        Ok(CapturedFrame { damage: if whole { all } else { damage }, ..CapturedFrame::clone(&image) })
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
        let capture = Capture::new(jdv_platform_win::desktop::Win32Desktop, None).feeding(feed);
        let capture = capture.reporting(desktops);
        capture.showing(mode, Box::new(console))
    };
    let source = WinSource::spawn((side(w)?, side(h)?), FIRST_IMAGE, make);
    Ok((source, cursor))
}

#[cfg(test)]
mod tests;
