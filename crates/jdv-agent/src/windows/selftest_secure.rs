//! `--selftest secure`: the
//! secure desktop's `capture-winlogon` and `input-winlogon` at the logon screen, and
//! `desktop-switch` while a user is signed in and the lock flag reads unlocked, across the lock
//! and then the Ctrl+Alt+Del screen that the selftest's runner stages. Each line runs only in its state; one whose state is
//! missing prints `FAIL not-run <state>`, so a locked console, which settles on `Default`
//! (#1828), runs neither Winlogon line. The capture is the agent's, following the input desktop; a
//! frame shows by PA-06's rule, the probe's `Image::shows`; and the pointer is read back on the
//! thread the injector moved. Judged on every target over fakes.

use std::time::{Duration, Instant};

use jdv_capture::CapturedFrame;
use jdv_platform_win::desktop::Desktop;
use jdv_platform_win::lock_plan::{Console, LockState};
use jdv_platform_win::probe::Image;
use jdv_platform_win::selftest::Line;

use super::{BOUND, Check, judged, line};
use crate::linux::input::Injector;
use crate::windows::source::Dup;

/// `desktop-switch`'s bound for each switch, a draft.
// draft: PA-06 supplies the measured figure
const SWITCH_MS: u128 = 2_000;
/// `input-winlogon`'s poll: every 10 ms for 200 ms.
const POLL: Duration = Duration::from_millis(10);
const POLLS: u32 = 20;
/// The logon screen's desktop.
pub(super) const WINLOGON: &str = "Winlogon";

/// A switch's time in milliseconds and the desktop of its first frame that shows.
type Switch = Result<(u128, String), String>;

/// PA-06's non-black: `nonblack` at least 1 %, or at least 1,000 lit
/// pixels with a peak luma of at least 128, the probe's rule.
pub(super) fn shows(f: &CapturedFrame) -> bool {
    let (width, height, stride) = (f.width.into(), f.height.into(), usize::from(f.width) * 4);
    let bytes = f.bgra.clone();
    Image {
        width,
        height,
        stride,
        bytes,
    }
    .shows()
}

/// The desktop the capture's thread is on, which its last frame came from.
pub(super) fn on<D: Desktop, G: Dup>(c: &Check<D, G>) -> String {
    let thread = c.0.desktop().thread_name().map_err(|e| e.to_string());
    let name = |t: String| t.rsplit('\\').next().unwrap_or_default().to_owned();
    thread.map_or_else(|e| e, name)
}

/// `capture-winlogon`: 120 acquires through the agent's capture, on `Winlogon`
/// throughout, no failure but a time-out, and an image that shows. The detail gives the mode
/// and the desktop.
fn capture_winlogon<D: Desktop, G: Dup>(c: &mut Check<D, G>) -> Line {
    let mut image = false;
    let short = c.acquire(|f| image = image || shows(f));
    let (s, desktop) = (c.1.borrow(), on(c));
    let ((w, h), n, t) = (s.size, s.acquires, s.timeouts);
    let detail = format!("mode={w}x{h} desktop={desktop} frames={n} timeouts={t}");
    let why = short.or_else(|| (desktop != WINLOGON).then(|| "left Winlogon".into()));
    let why = why.or_else(|| (!image).then(|| "a black image".into()));
    line("capture-winlogon", judged(why, detail))
}

/// `input-winlogon`: an absolute move to `(x, y)`, the screen's centre, through
/// the injector, which follows the input desktop; `cursor` reads the pointer back on the thread
/// that followed, within 1 px inside 200 ms.
fn input_winlogon(
    inj: &mut dyn Injector,
    (x, y): (i32, i32),
    cursor: &dyn Fn() -> Result<(i32, i32), String>,
    wait: &dyn Fn(Duration),
) -> Line {
    let mut run = || -> Result<String, String> {
        let small = |v: i32| i16::try_from(v).map_err(|_| format!("the centre {x},{y}"));
        inj.motion(small(x)?, small(y)?)
            .map_err(|e| e.to_string())?;
        let mut read = (0, 0);
        for i in 0..=POLLS {
            read = cursor()?;
            if x.abs_diff(read.0) <= 1 && y.abs_diff(read.1) <= 1 {
                let (rx, ry, ms) = (read.0, read.1, i * 10);
                return Ok(format!("to={x},{y} read={rx},{ry} after={ms}ms"));
            }
            wait(POLL);
        }
        let (rx, ry) = read;
        Err(format!(
            "not within 1 px in 200 ms: to={x},{y} read={rx},{ry}"
        ))
    };
    line("input-winlogon", run())
}

/// The two Winlogon lines: run when the input desktop is `Winlogon`, else `not-run`.
fn winlogon_lines<D: Desktop, G: Dup>(
    c: &mut Check<D, G>,
    inj: &mut dyn Injector,
    centre: (i32, i32),
    cursor: &dyn Fn() -> Result<(i32, i32), String>,
    wait: &dyn Fn(Duration),
) -> [Line; 2] {
    let why = match c.0.desktop().input_name() {
        Ok(name) if name == WINLOGON => None,
        Ok(name) => Some(format!("the input desktop is {name}")),
        Err(e) => Some(e.to_string()),
    };
    let Some(why) = why else {
        return [
            capture_winlogon(c),
            input_winlogon(inj, centre, cursor, wait),
        ];
    };
    let not_run = |name| line(name, Err(format!("not-run the logon screen ({why})")));
    [not_run("capture-winlogon"), not_run("input-winlogon")]
}

/// One switch the driver stages, `what`, which ends on `want`, the "new desktop": the
/// milliseconds from its first `ACCESS_LOST`, or from the step that read the change if that came
/// first (the follower may read the new name between two acquires), to a frame from `want` that
/// shows, within `bound`. A frame that shows on another desktop, as `Winlogon` may in a lock's
/// passage, doesn't end it.
fn switched<D: Desktop, G: Dup>(
    c: &mut Check<D, G>,
    what: &str,
    want: &str,
    bound: Duration,
) -> Switch {
    let (end, mut was, mut read) = (Instant::now() + bound, on(c), None);
    c.1.borrow_mut().lost = None;
    while let Some(left) = end.checked_duration_since(Instant::now()) {
        let began = Instant::now();
        let step = c.0.step()?;
        let now = on(c);
        if now != was {
            read.get_or_insert(began);
            was.clone_from(&now);
        }
        let from = [c.1.borrow().lost, read].into_iter().flatten().min();
        match (step, from) {
            (Ok(f), Some(at)) if now == want && shows(&f) => {
                return Ok((at.elapsed().as_millis(), now));
            }
            (Ok(_), _) => {}
            (Err(wait), _) => std::thread::sleep(wait.min(left)),
        }
    }
    let started = c.1.borrow().lost.or(read).is_some();
    match started {
        true => Err(format!(
            "no frame that shows on {want} in the bound, on {was}"
        )),
        false => Err(format!("no ACCESS_LOST or change of desktop after {what}")),
    }
}

/// `desktop-switch`: each switch's time and desktop; FAIL above `SWITCH_MS`, or
/// for a switch that didn't come.
fn desktop_switch(lock: Switch, cad: Switch) -> Line {
    let (mut why, mut detail) = (None, vec![]);
    for (what, got) in [("lock", lock), ("cad", cad)] {
        match got {
            Ok((ms, desktop)) => {
                detail.push(format!("{what}={ms}ms desktop={desktop}"));
                if ms > SWITCH_MS {
                    why.get_or_insert(format!("{what} above {SWITCH_MS}ms"));
                }
            }
            Err(e) => {
                detail.push(format!("{what}=none"));
                why.get_or_insert(format!("{what}: {e}"));
            }
        }
    }
    line("desktop-switch", judged(why, detail.join(" ")))
}

/// `desktop-switch` while a user is signed in and the flag reads unlocked at its start, else
/// `not-run`: a locked console has no lock for the driver to stage.
fn switch_line<D: Desktop, G: Dup>(c: &mut Check<D, G>, console: Result<Console, String>) -> Line {
    let why = match console {
        Ok(Console {
            signed_in: true,
            lock: LockState::Unlocked,
        }) => {
            let lock = switched(c, "the lock", "Default", BOUND);
            let screen = switched(c, "the Ctrl+Alt+Del screen", WINLOGON, BOUND);
            return desktop_switch(lock, screen);
        }
        Ok(Console {
            signed_in: false, ..
        }) => "nobody is".into(),
        Ok(Console { lock, .. }) => {
            let read = if lock == LockState::Locked {
                "locked"
            } else {
                "unknown"
            };
            format!("the flag reads {read}")
        }
        Err(e) => e,
    };
    let why = format!("not-run signed in and unlocked ({why})");
    line("desktop-switch", Err(why))
}

/// The three lines, over one capture that follows the input desktop as the agent's does, the
/// agent's injector on this thread, and `GetCursorPos`.
#[cfg(windows)]
pub(super) fn run() -> Vec<Line> {
    use jdv_platform_win::console_query::{ConsoleQuery, Win32Console};
    use jdv_platform_win::session_state::{SessionState, Win32SessionState};
    let session = Win32Console.session_of(std::process::id());
    let session = session.map_err(|e| format!("the agent's session: {e}"));
    let query = |s| {
        Win32SessionState
            .query(s)
            .map_err(|code| format!("the session's state: {code}"))
    };
    let console = session.and_then(query);
    let screen = jdv_input::sendinput::sender::screen();
    let centre = (
        screen.left + screen.width / 2,
        screen.top + screen.height / 2,
    );
    let cursor = || jdv_platform_win::probe::cursor().map_err(|e| e.to_string());
    let mut c = Check::new(jdv_platform_win::desktop::Win32Desktop, None);
    let inj = &mut crate::windows::input::win32();
    let mut lines = winlogon_lines(&mut c, inj, centre, &cursor, &std::thread::sleep).to_vec();
    lines.push(switch_line(&mut c, console));
    lines
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};
    use std::collections::VecDeque;
    use std::io;

    use jdv_capture::dxgi::damage::{Info, Win32Rect};
    use jdv_capture::dxgi::recovery::{ACCESS_LOST, Call, E_ACCESSDENIED};
    use jdv_capture::dxgi::{Failure, frame::Raw};
    use jdv_platform_win::desktop::{FakeDesktop, Rights};
    use jdv_proto::input::WheelMode;

    use crate::linux::input::Res;

    type Next = Result<Option<Raw>, Failure>;

    /// Scripted opens and frames, then opens that work and time-outs.
    struct Script(VecDeque<Result<(), Failure>>, VecDeque<Next>);
    #[rustfmt::skip]
    impl Dup for Script {
        fn open(&mut self) -> Result<(), Failure> { self.0.pop_front().unwrap_or(Ok(())) }
        fn close(&mut self) {}
        fn next(&mut self) -> Next { self.1.pop_front().unwrap_or(Ok(None)) }
    }

    /// A `w` x `h` frame with an update, black but for its first `lit` pixels in white.
    #[rustfmt::skip]
    fn raw(w: u32, h: u32, lit: usize) -> Next {
        let (info, dirty) = (Info { last_present_time: 1 }, vec![Win32Rect { left: 0, top: 0, right: 1, bottom: 1 }]);
        let mut bgra = [0, 0, 0, 255].repeat((w * h) as usize);
        bgra[..lit * 4].fill(255);
        Ok(Some(Raw { info, moves: vec![], dirty, width: w, height: h, bgra, pointer: Default::default() }))
    }

    fn on_winlogon(frames: Vec<Next>) -> Check<FakeDesktop, Script> {
        let desktop = FakeDesktop::new(r"WinSta0\Default", "Winlogon");
        Check::new(desktop, Script(VecDeque::new(), frames.into()))
    }

    /// The moves injected; nothing else is asked of it here.
    #[derive(Default)]
    struct Moves(Vec<(i16, i16)>);
    #[rustfmt::skip]
    impl Injector for Moves {
        fn key(&mut self, _: &str, _: bool) -> Result<bool, Box<dyn std::error::Error>> { Ok(true) }
        fn motion(&mut self, x: i16, y: i16) -> Res { self.0.push((x, y)); Ok(()) }
        fn button(&mut self, _: u8, _: bool) -> Res { Ok(()) }
        fn wheel(&mut self, _: i32, _: i32, _: WheelMode) -> Res { Ok(()) }
        fn release_all(&mut self) {}
    }

    #[test]
    fn a_black_winlogon_image_fails() {
        let got = capture_winlogon(&mut on_winlogon(vec![raw(4, 2, 0)])).to_string();
        let want = "SELFTEST capture-winlogon FAIL a black image: mode=4x2 desktop=Winlogon";
        assert_eq!(got, format!("{want} frames=120 timeouts=119"));
        // White text on near-black (PA-06's second arm): 1,000 lit pixels, under 1 %.
        let text = capture_winlogon(&mut on_winlogon(vec![raw(400, 300, 1_000)])).to_string();
        let want = "SELFTEST capture-winlogon PASS mode=400x300 desktop=Winlogon frames=120";
        assert!(text.starts_with(want), "{text}");
    }

    #[test]
    fn a_two_pixel_error_fails_input_winlogon() {
        let (mut inj, centre) = (Moves::default(), (960, 540));
        let got = input_winlogon(&mut inj, centre, &|| Ok((962, 540)), &|_| {}).to_string();
        let want =
            "SELFTEST input-winlogon FAIL not within 1 px in 200 ms: to=960,540 read=962,540";
        assert_eq!(got, want);
        let got = input_winlogon(&mut inj, centre, &|| Ok((961, 539)), &|_| {}).to_string();
        let want = "SELFTEST input-winlogon PASS to=960,540 read=961,539 after=0ms";
        assert_eq!((got.as_str(), &inj.0[..]), (want, &[(960, 540); 2][..]));
    }

    #[test]
    fn a_switch_above_the_bound_fails_and_prints_the_time() {
        let at = |ms, desktop: &str| Ok((ms, desktop.to_owned()));
        let within = desktop_switch(at(311, "Default"), at(44, "Winlogon")).to_string();
        let both = "lock=311ms desktop=Default cad=44ms desktop=Winlogon";
        assert_eq!(within, format!("SELFTEST desktop-switch PASS {both}"));
        let over = desktop_switch(at(311, "Default"), at(2_345, "Winlogon")).to_string();
        let both = "lock=311ms desktop=Default cad=2345ms desktop=Winlogon";
        let want = format!("SELFTEST desktop-switch FAIL cad above 2000ms: {both}");
        assert_eq!(over, want);
        let none = desktop_switch(
            Err("no ACCESS_LOST after the lock".into()),
            at(44, "Winlogon"),
        );
        let want = "FAIL lock: no ACCESS_LOST after the lock: lock=none cad=44ms";
        assert!(none.to_string().contains(want), "{none}");
        // Nobody signed in: nothing is waited for.
        let nobody = Ok(Console::read("", 0));
        let nobody = switch_line(&mut on_winlogon(vec![]), nobody).to_string();
        assert_eq!(
            nobody,
            "SELFTEST desktop-switch FAIL not-run signed in and unlocked (nobody is)"
        );
    }

    /// A locked console has no lock for the driver to stage, so the line is `not-run` there, as
    /// with the flag unknown, and waits for nothing.
    #[test]
    fn a_locked_or_unknown_flag_makes_desktop_switch_not_run() {
        for (flags, read) in [(0, "locked"), (7, "unknown")] {
            let console = Ok(Console::read("jdvtest", flags));
            let got = switch_line(&mut on_winlogon(vec![]), console).to_string();
            let want = format!(
                "SELFTEST desktop-switch FAIL not-run signed in and unlocked (the flag reads {read})"
            );
            assert_eq!(got, want);
        }
        let failed = switch_line(
            &mut on_winlogon(vec![]),
            Err("the session's state: 5".into()),
        );
        let want = "FAIL not-run signed in and unlocked (the session's state: 5)";
        assert!(failed.to_string().ends_with(want), "{failed}");
    }

    /// The input desktop's names at each read, the last one repeated, and the thread's desktop,
    /// which an attach sets to the name last read.
    struct Switching(
        RefCell<VecDeque<&'static str>>,
        Cell<&'static str>,
        Cell<&'static str>,
    );
    impl Desktop for Switching {
        fn input_name(&self) -> io::Result<String> {
            let mut names = self.0.borrow_mut();
            let name = if names.len() > 1 {
                names.pop_front()
            } else {
                names.front().copied()
            };
            self.1.set(name.unwrap_or_default());
            Ok(self.1.get().to_owned())
        }
        fn attach_with(&self, _: Rights) -> io::Result<String> {
            self.2.set(self.1.get());
            Ok(self.2.get().to_owned())
        }
        fn thread_name(&self) -> io::Result<String> {
            Ok(format!(r"WinSta0\{}", self.2.get()))
        }
    }

    #[test]
    fn a_lock_is_timed_to_the_default_frame() {
        // A frame on Default; the lock's `ACCESS_LOST`; Winlogon for one step, its creation denied;
        // then Default again, where the first frame that shows ends the measure.
        let names = ["Default", "Default", "Winlogon", "Default"];
        let desktop = Switching(
            RefCell::new(names.into()),
            Cell::new(""),
            Cell::new("Default"),
        );
        let denied = Err((Call::DuplicateOutput, E_ACCESSDENIED));
        let lost = Err((Call::AcquireNextFrame, ACCESS_LOST));
        let opens = vec![Ok(()), denied].into();
        let frames = vec![raw(4, 2, 8), lost, raw(4, 2, 8)].into();
        let mut c = Check::new(desktop, Script(opens, frames));
        let (ms, on) = switched(&mut c, "the lock", "Default", BOUND).unwrap();
        assert_eq!(on, "Default");
        assert!((250..SWITCH_MS).contains(&ms), "one 250 ms wait: {ms}");
    }

    /// A check over `Switching` through `names`, every open working, with these frames.
    fn switching(names: &[&'static str], frames: Vec<Next>) -> Check<Switching, Script> {
        let names = RefCell::new(names.iter().copied().collect());
        let desktop = Switching(names, Cell::new(""), Cell::new("Default"));
        Check::new(desktop, Script(VecDeque::new(), frames.into()))
    }

    /// In a lock's passage a frame from Winlogon may show; the lock's measure
    /// goes on to Default, and is timed from the first `ACCESS_LOST`.
    #[test]
    fn a_frame_on_winlogon_in_a_lock_does_not_end_its_measure() {
        let names = ["Default", "Default", "Winlogon", "Winlogon", "Default"];
        let lost = || Err((Call::AcquireNextFrame, ACCESS_LOST));
        let frames = vec![raw(4, 2, 8), lost(), raw(4, 2, 8), lost(), raw(4, 2, 8)];
        let mut c = switching(&names, frames);
        let got = switched(&mut c, "the lock", "Default", BOUND).map(|(_, on)| on);
        assert_eq!(got.as_deref(), Ok("Default"));
    }

    /// The follower read the new name between two acquires, so no
    /// `ACCESS_LOST` came; the step that read it is the start.
    #[test]
    fn a_switch_without_access_lost_is_timed_from_the_step_that_read_it() {
        let frames = vec![raw(4, 2, 8); 3];
        let mut c = switching(&["Default", "Default", "Winlogon"], frames);
        let screen = "the Ctrl+Alt+Del screen";
        let got = switched(&mut c, screen, "Winlogon", BOUND).map(|(_, on)| on);
        assert_eq!(got.as_deref(), Ok("Winlogon"));
    }

    #[test]
    fn a_measure_that_never_reaches_its_desktop_fails_naming_where_it_is() {
        let lost = Err((Call::AcquireNextFrame, ACCESS_LOST));
        let mut c = switching(
            &["Default", "Default", "Winlogon"],
            vec![raw(4, 2, 8), lost],
        );
        let short = Duration::from_millis(50);
        let got = switched(&mut c, "the lock", "Default", short).unwrap_err();
        assert_eq!(
            got,
            "no frame that shows on Default in the bound, on Winlogon"
        );
        let mut c = switching(&["Default"], vec![raw(4, 2, 8)]);
        let got = switched(&mut c, "the lock", "Default", short).unwrap_err();
        assert_eq!(got, "no ACCESS_LOST or change of desktop after the lock");
    }

    #[test]
    fn a_locked_console_on_default_makes_capture_winlogon_not_run() {
        let desktop = FakeDesktop::new(r"WinSta0\Default", "Default");
        let mut c = Check::new(desktop, Script(VecDeque::new(), vec![raw(4, 2, 8)].into()));
        let mut inj = Moves::default();
        let got = winlogon_lines(&mut c, &mut inj, (0, 0), &|| Ok((0, 0)), &|_| {});
        let not_run = "FAIL not-run the logon screen (the input desktop is Default)";
        let want =
            ["capture-winlogon", "input-winlogon"].map(|n| format!("SELFTEST {n} {not_run}"));
        assert_eq!(got.map(|l| l.to_string()), want);
        assert!(
            inj.0.is_empty() && c.1.borrow().acquires == 0,
            "nothing run"
        );
    }
}
