//! The agent's selftest lines for capture and the codec: `--selftest
//! capture` prints `capture-default`, `capture-idle`, `capture-damage` and `recovery-mode` from
//! one capture, and `--selftest codec` prints `codec-h264`, with no VP9 line (H.264 only). The
//! checks step `windows::source`'s `Capture` over a `Tap` that records what the duplication gave, and are
//! tested on every target with fakes; only `run` and what it calls are `cfg(windows)`.
//! `--selftest clipboard` prints `clipboard` over the platform's clipboard seam, judged
//! on every target with a fake, and `--selftest files` prints `files`.
//! `--selftest secure` prints the secure desktop's `capture-winlogon`, `input-winlogon` and
//! `desktop-switch`; `--selftest uac <marker>` its `uac`, and `--selftest clipboard-secure` its
//! `clipboard-secure`.

use std::cell::{Cell, RefCell};
use std::path::Path;
use std::rc::Rc;
use std::time::{Duration, Instant};

use jdv_capture::CapturedFrame;
use jdv_capture::dxgi::{Failure, frame::Raw, pointer::ShapeError, recovery::ACCESS_LOST};
use jdv_codec::h264::library_path;
use jdv_platform_win::clipboard::Clipboard;
use jdv_platform_win::clipboard_text::{from_clipboard, is_offered, to_clipboard};
use jdv_platform_win::desktop::Desktop;
use jdv_platform_win::display_plan::{Decision, Kind, Mode, Target};
use jdv_platform_win::line_grammar::Verdict;
use jdv_platform_win::probe::{self, Whose};
use jdv_platform_win::selftest::Line;
use jdv_proto::local_channel::{CaptureReason, CaptureState::Waiting};

use crate::Encode;
use crate::windows::source::{Capture, Dup};

#[path = "selftest_files.rs"]
mod files_line;
#[path = "selftest_input.rs"]
mod input_lines;
#[path = "selftest_secure.rs"]
mod secure_lines;
#[path = "selftest_clipboard.rs"]
mod selftest_clipboard;
#[path = "selftest_uac.rs"]
mod uac_lines;

/// The acquires of `capture-default` and `capture-damage`, and `codec-h264`'s timed frames.
const FRAMES: u32 = 120;
/// Each capture check's bound but `capture-idle`'s: 120 acquires of 100 ms take 12 s at most,
/// and the rest is for waits and DXGI's re-creation after `ACCESS_LOST` (#2139).
// draft: four bounds and the codec's frames stay well inside the selftest's 600 s
const BOUND: Duration = Duration::from_secs(30);
/// `capture-idle`'s window on a static desktop (PA-09).
const IDLE: Duration = Duration::from_secs(10);

/// What the duplication gave since a check began: `lost` is when the first `ACCESS_LOST` came,
/// `pointer` a pointer update, and `shape` a shape that could be read, with which the pointer
/// arrives separately from the image (PA-10).
#[derive(Default)]
#[rustfmt::skip]
struct Seen {
    acquires: u32, timeouts: u32, size: (u32, u32),
    failure: Option<Failure>, lost: Option<Instant>, waiting: Option<CaptureReason>,
    pointer: bool, shape: bool, shape_error: Option<ShapeError>,
}

/// The capture's duplication, what it gives recorded.
struct Tap<G>(G, Rc<RefCell<Seen>>);

#[rustfmt::skip]
impl<G: Dup> Dup for Tap<G> {
    fn open(&mut self) -> Result<(), Failure> { self.0.open() }
    fn close(&mut self) { self.0.close(); }
    fn next(&mut self) -> Result<Option<Raw>, Failure> {
        let got = self.0.next();
        let mut s = self.1.borrow_mut();
        s.acquires += 1;
        match &got {
            Ok(None) => s.timeouts += 1,
            Ok(Some(raw)) => {
                s.size = (raw.width, raw.height);
                s.pointer |= raw.pointer.last_mouse_update_time != 0;
                match &raw.pointer.shape {
                    Some(Ok(_)) => s.shape = true,
                    Some(Err(e)) => s.shape_error = Some(*e), // the cursor's feed logs it
                    None => {}
                }
            }
            Err(f) => {
                if f.1 == ACCESS_LOST { s.lost.get_or_insert_with(Instant::now); }
                s.failure.get_or_insert(*f);
            }
        }
        got
    }
}

/// `windows::source`'s `Capture` over a `Tap`, its pointer fed as the agent's is, and what the tap saw.
struct Check<D, G>(Capture<D, Tap<G>>, Rc<RefCell<Seen>>);

impl<D: Desktop, G: Dup> Check<D, G> {
    fn new(desktop: D, dup: G) -> Self {
        let seen = Rc::<RefCell<Seen>>::default();
        let (tap, feed) = (
            Tap(dup, Rc::clone(&seen)),
            crate::windows::cursor::channel().0,
        );
        Self(Capture::new(desktop, tap).feeding(feed), seen)
    }

    /// Steps from a new record until `done`, each frame with damage to `each`, for `bound` at
    /// most: true when `done` came first. An error is a fatal step's.
    #[rustfmt::skip]
    fn steps(&mut self, bound: Duration, mut each: impl FnMut(&CapturedFrame), done: impl Fn(&Seen) -> bool) -> Result<bool, String> {
        // A wait that goes on from an earlier check is no change, so `changes` won't show it.
        let waiting = match self.0.state() {
            Some(Waiting(r)) => Some(r),
            _ => None,
        };
        *self.1.borrow_mut() = Seen { waiting, ..Seen::default() };
        let end = Instant::now() + bound;
        while !done(&self.1.borrow()) {
            let left = end.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Ok(false);
            }
            match self.0.step()? {
                Ok(frame) => each(&frame),
                Err(wait) => std::thread::sleep(wait.min(left)),
            }
            for r in self.0.changes.drain(..).filter_map(|c| if let Waiting(r) = c { Some(r) } else { None }) {
                self.1.borrow_mut().waiting.get_or_insert(r);
            }
        }
        Ok(true)
    }

    /// 120 acquires, each frame with damage to `each`; why they fell short, if they did.
    fn acquire(&mut self, each: impl FnMut(&CapturedFrame)) -> Option<String> {
        let done = |s: &Seen| s.acquires >= FRAMES || stopped(s).is_some();
        match self.steps(BOUND, each, done) {
            Err(e) => Some(e),
            Ok(done) => stopped(&self.1.borrow()).or((!done).then(|| "the bound".into())),
        }
    }
}

/// The first failure, or else wait, a check met.
fn stopped(s: &Seen) -> Option<String> {
    let failed = s.failure.map(|(call, hr)| format!("{call:?} {hr:#010x}"));
    failed.or_else(|| s.waiting.map(|r| format!("waits, {}", r.name())))
}

/// "Entirely black": no pixel has a colour byte set.
fn black(f: &CapturedFrame) -> bool {
    f.bgra.as_chunks::<4>().0.iter().all(|p| p[..3] == [0; 3])
}

/// `detail`, or why the check failed before it.
fn judged(why: Option<String>, detail: String) -> Result<String, String> {
    why.map_or(Ok(detail.clone()), |why| Err(format!("{why}: {detail}")))
}

/// The line `name`: PASS with its detail, or FAIL with it.
fn line(name: &str, got: Result<String, String>) -> Line {
    let (verdict, detail) = got.map_or_else(|e| (Verdict::Fail, e), |d| (Verdict::Pass, d));
    Line::new(name, verdict, &detail).expect("the names here are in the grammar")
}

/// `capture-default`: 120 acquires, no failure but a time-out, and an image that is not
/// black. The detail gives the mode, the adapter (the primary target's kind: `Virtual`, `Basic`
/// or `Other`), whether the pointer arrives separately and a shape that could not be read
/// (#1762 item 1), before the counts.
fn capture_default<D: Desktop, G: Dup>(c: &mut Check<D, G>, adapter: &dyn Fn() -> String) -> Line {
    let mut image = false;
    let short = c.acquire(|f| image |= !black(f));
    let s = c.1.borrow();
    let pointer = match (s.shape, s.pointer) {
        (true, _) => "separate",
        (false, true) => "in-image",
        (false, false) => "no-update",
    };
    let shape = s.shape_error.map(|e| format!(" shape-error={e:?}"));
    let ((w, h), adapter, n, t) = (s.size, adapter(), s.acquires, s.timeouts);
    let shape = shape.unwrap_or_default();
    let detail = format!("mode={w}x{h} adapter={adapter} pointer={pointer}{shape} frames={n}");
    let why = short.or_else(|| (!image).then(|| "a black image".into()));
    line(
        "capture-default",
        judged(why, format!("{detail} timeouts={t}")),
    )
}

/// `capture-idle` (PA-09): the frames with damage in `window` on a static desktop, the count
/// the detail; only a failure or a wait fails it.
fn capture_idle<D: Desktop, G: Dup>(c: &mut Check<D, G>, window: Duration) -> Line {
    let mut count = 0;
    let ran = c.steps(window, |_| count += 1, |s| stopped(s).is_some());
    let why = ran.err().or_else(|| stopped(&c.1.borrow()));
    line("capture-idle", judged(why, count.to_string()))
}

/// The image rebuilt from each frame's damage, the frames, and the pixels in which the image has
/// differed from the frames' own full copies.
#[derive(Default)]
struct Rebuilt(Option<CapturedFrame>, u32, usize);

impl Rebuilt {
    fn frame(&mut self, f: &CapturedFrame) {
        self.1 += 1;
        let size = (f.width, f.height);
        let Some(img) = self.0.as_mut().filter(|i| (i.width, i.height) == size) else {
            return self.0 = Some(f.clone()); // the first: the whole image
        };
        let (row, rows) = (usize::from(f.width) * 4, usize::from(f.height));
        for r in &f.damage {
            let x = (usize::from(r.x) * 4).min(row);
            let end = (x + usize::from(r.w) * 4).min(row);
            for y in usize::from(r.y)..(usize::from(r.y) + usize::from(r.h)).min(rows) {
                let span = y * row + x..y * row + end;
                img.bgra[span.clone()].copy_from_slice(&f.bgra[span]);
            }
        }
        let (ours, theirs) = (img.bgra.as_chunks::<4>().0, f.bgra.as_chunks::<4>().0);
        self.2 += ours.iter().zip(theirs).filter(|(a, b)| a != b).count();
    }
}

/// `capture-damage`: over 120 acquires while a window moves, the image rebuilt
/// from damage differs from each frame's full copy in 0 pixels.
fn capture_damage<D: Desktop, G: Dup>(c: &mut Check<D, G>) -> Line {
    let mut rebuilt = Rebuilt::default();
    let short = c.acquire(|f| rebuilt.frame(f));
    let Rebuilt(_, n, differing) = rebuilt;
    let why = short
        .or_else(|| (n < 2).then(|| "no damage after the first frame".into()))
        .or_else(|| (differing > 0).then(|| format!("{differing} differing pixels")));
    let detail = format!("frames={n} differing={differing}");
    line("capture-damage", judged(why, detail))
}

/// `recovery-mode`'s measure once the mode has changed: the milliseconds from the first
/// `ACCESS_LOST` to a frame that is not black, within `bound`.
fn recovered<D: Desktop, G: Dup>(c: &mut Check<D, G>, bound: Duration) -> Result<u128, String> {
    let (seen, back) = (Rc::clone(&c.1), Cell::new(None));
    let each = |f: &CapturedFrame| {
        let lost = seen.borrow().lost.filter(|_| !black(f));
        back.set(back.get().or(lost.map(|at| at.elapsed().as_millis())));
    };
    let done = c.steps(bound, each, |_| back.get().is_some())?;
    match back.get() {
        Some(ms) if done => Ok(ms),
        _ if c.1.borrow().lost.is_some() => Err("no frame with content in the bound".into()),
        _ => Err("no ACCESS_LOST after the mode change".into()),
    }
}

/// The primary output's target: the active one at (0, 0).
fn primary(all: &[Target]) -> Option<&Target> {
    all.iter()
        .find(|t| t.active.is_some_and(|a| (a.x, a.y) == (0, 0)))
}

/// `recovery-mode`'s change: the primary output's target in another of the modes it offers
/// itself, and nothing else changed: no output is turned off or moved, so it is the mode alone.
/// Not `decide`, which sets nothing once the product's layout is in place. `display::apply`
/// sets the virtual display only, and refuses another primary target by name.
#[rustfmt::skip]
fn second_mode(targets: &[Target]) -> Result<(Mode, Decision), String> {
    let t = primary(targets).ok_or("no primary output")?;
    let now = t.active.map(|a| a.mode);
    let mut others = t.offered.iter().filter(|&&m| Some(m) != now);
    let &mode = others.next().ok_or("not-run no second mode")?;
    let kept = targets.iter().filter(|o| o.kind == Kind::Other && o.active.is_some()).count();
    Ok((mode, Decision::Apply { target: t.key, mode, deactivate: vec![], beside: None, kept }))
}

/// `codec-h264` (PA-55): the encoder `make` gives from `lib`, jdvd's
/// `--openh264-path`, makes a key frame of one 1920 x 1080 picture; then the p50 and p95 of 120
/// synthetic frames' encode times. A library that is not there fails it, naming the path.
fn codec_h264(lib: &Path, make: impl FnOnce(&Path) -> Result<Box<dyn Encode>, String>) -> Line {
    let run = || -> Result<String, String> {
        let absent = || format!("the OpenH264 path {lib:?} is not present");
        let path = lib.to_str().and_then(library_path).ok_or_else(absent)?;
        let mut enc = make(Path::new(path)).map_err(|e| format!("OpenH264 from {path:?}: {e}"))?;
        let (w, h) = (1920, 1080);
        let mut picture = [40, 80, 120, 255].repeat(w * h);
        let first = enc
            .encode(&picture)
            .map_err(|e| format!("the key frame: {e}"));
        if !first?.first().is_some_and(|p| p.key) {
            return Err("the first frame is not a key frame".into());
        }
        let mut times = Vec::new();
        for i in 0..FRAMES as usize {
            let band = (i * 16 % (h - 16)) * w * 4; // a band of 16 rows that moves down
            picture[band..band + 16 * w * 4].fill(i as u8);
            let began = Instant::now();
            let encoded = enc.encode(&picture);
            times.push(began.elapsed());
            encoded.map_err(|e| format!("frame {i}: {e}"))?;
        }
        times.sort();
        let at = |q: usize| times[(times.len() - 1) * q / 100].as_secs_f64() * 1e3;
        let (p50, p95) = (at(50), at(95));
        Ok(format!("{w}x{h} key frame; p50={p50:.1}ms p95={p95:.1}ms"))
    };
    line("codec-h264", run())
}

/// `clipboard`'s text: 1 MiB of UTF-8 in lines ended by LF, which the clipboard holds as CR-LF
/// (`to_clipboard`'s rule).
fn mib_text() -> String {
    "jdv selftest: é 😀 clipboard\n".repeat((1 << 20) / 32) // a line of 32 bytes
}

/// How long the write's own update may take to be heard.
// draft: the platform's `the_listener_hears_one_update_per_write` waits as long
const HEARD: Duration = Duration::from_secs(1);

/// The bytes in which `b` differs from `a`, a difference in length counted too.
fn differing(a: &[u8], b: &[u8]) -> usize {
    let changed = a.iter().zip(b).filter(|(x, y)| x != y).count();
    changed + a.len().abs_diff(b.len())
}

/// Whose token closed the clipboard last, as `GetClipboardAccessToken` gives it to the console's
/// user (PA-98): an `Err` for SYSTEM's, or when it cannot be told. A refusal gives no token.
fn closer(whose: Result<Whose, probe::Failure>) -> Result<String, String> {
    match whose {
        Ok(Whose::System) => Err("system".into()),
        Ok(Whose::Anonymous) => Ok("anonymous".into()),
        Ok(Whose::User) => Ok("user".into()),
        Ok(Whose::Other) => Ok("other".into()),
        Ok(Whose::Refused(f)) => Ok(format!("none ({f})")),
        Err(f) => Err(format!("unknown ({f})")),
    }
}

/// `clipboard`: 1 MiB written and read back with 0 differing bytes after CR-LF
/// normalisation; the write heard as an update and not offered, its owner being the agent's own
/// window; and whose token `token` says closed the clipboard, never SYSTEM's.
fn clipboard_line(
    board: &mut impl Clipboard,
    token: impl FnOnce() -> Result<Whose, probe::Failure>,
) -> Line {
    let run = || -> Result<String, String> {
        let text = mib_text();
        let units = to_clipboard(&text).map_err(|e| format!("the text: {e:?}"))?;
        let wrote = board.write(units);
        wrote.map_err(|e| format!("the write: {e:?}"))?;
        let heard = board.updated(HEARD);
        let offered = is_offered(board.owner_is_self(), "Default");
        let read = board.read().map_err(|e| format!("the read: {e:?}"))?;
        let back = from_clipboard(&read).map_err(|e| format!("the text read: {e:?}"))?;
        let n = differing(text.as_bytes(), back.as_bytes());
        let closed = closer(token());
        let by = closed.clone().unwrap_or_else(|e| e);
        let (bytes, detail) = (text.len(), format!("heard={heard} offered={offered}"));
        let detail = format!("bytes={bytes} differing={n} {detail} closed-by={by}");
        let why = (n > 0)
            .then(|| format!("{n} differing bytes"))
            .or_else(|| (!heard).then(|| "its write was not heard".into()))
            .or_else(|| offered.then(|| "its own write is offered".into()))
            .or_else(|| closed.err().map(|by| format!("closed by {by}")));
        judged(why, detail)
    };
    line("clipboard", run())
}

/// `--selftest capture`, `codec`, `clipboard`, `files`, `input`, `secure`, `uac` and
/// `clipboard-secure`: their lines in order; `None` for another name. `selftest` is the name,
/// then `uac`'s marker path; `lib` is jdvd's `--openh264-path`.
#[cfg(windows)]
pub fn run(selftest: &[String], lib: &Path) -> Option<Vec<Line>> {
    let (name, marker) = match selftest {
        [name] => (name.as_str(), None),
        [name, marker] => (name.as_str(), Some(Path::new(marker))),
        _ => return None,
    };
    let codec = |lib: &Path| {
        jdv_platform_win::dll::restrict_to_system()?; // as `start` does, before the library loads
        let (fps, bps) = (crate::FPS as f32, crate::bitrate_control::START_BPS);
        let enc = jdv_codec::h264::H264Encoder::new(lib, 1920, 1080, fps, bps);
        Ok(Box::new(enc.map_err(|e| e.to_string())?) as Box<dyn Encode>)
    };
    match name {
        "capture" => Some(capture()),
        "codec" => Some(vec![codec_h264(lib, codec)]),
        "clipboard" => Some(vec![clipboard()]),
        "files" => Some(vec![files_line::run()]),
        "input" => Some(input_lines::run()),
        "secure" => Some(secure_lines::run()),
        "uac" => Some(vec![uac_lines::run(marker)]),
        "clipboard-secure" => Some(vec![selftest_clipboard::run()]),
        _ => None,
    }
}

/// `clipboard` over the platform's clipboard thread; the closing token is read by the probe's call from
/// a thread on Default impersonating the console's user (PA-98). The line leaves its text on the
/// console user's clipboard in place of theirs, and fails with nobody signed in.
#[cfg(windows)]
fn clipboard() -> Line {
    use jdv_platform_win::probe::Probe;
    match jdv_platform_win::clipboard::Win32Clipboard::start() {
        Ok(mut board) => clipboard_line(&mut board, || probe::Win32Probe::new().clip_token()),
        Err(e) => line("clipboard", Err(format!("the clipboard thread: {e:?}"))),
    }
}

/// The capture lines, from one capture of the console's primary output that follows the input
/// desktop as the agent's does. The adapter is read once the thread is on the input desktop.
#[cfg(windows)]
fn capture() -> Vec<Line> {
    let mut c = Check::new(jdv_platform_win::desktop::Win32Desktop, None);
    let adapter = || match jdv_platform_win::display::snapshot() {
        Ok(all) => primary(&all.targets).map_or("none".into(), |t| format!("{:?}", t.kind)),
        Err(e) => e.to_string().replace(' ', "-"),
    };
    let default = capture_default(&mut c, &adapter);
    let idle = capture_idle(&mut c, IDLE);
    let damage = moving(|| capture_damage(&mut c));
    vec![default, idle, damage, recovery_mode(&mut c)]
}

/// `f`, while a window of the selftest's own moves 8 px every 15 ms on a second thread, which
/// attaches to the input desktop before it makes the window (PA-12). The window stops however
/// `f` ends, a panic included, so the scope never waits on it.
#[cfg(windows)]
fn moving<T>(f: impl FnOnce() -> T) -> T {
    use jdv_platform_win::{desktop::Win32Desktop, probe::Window};
    use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
    struct Stop<'a>(&'a AtomicBool);
    impl Drop for Stop<'_> {
        fn drop(&mut self) {
            self.0.store(true, Relaxed);
        }
    }
    let stop = AtomicBool::new(false);
    let mover = || {
        let attached = Win32Desktop.attach().map_err(|e| e.to_string());
        let window = attached.and_then(|_| Window::new(40, 40).map_err(|e| e.to_string()));
        let window = window.inspect_err(|e| eprintln!("jdv-agent: selftest: no window: {e}"));
        for i in (0..).take_while(|_| window.is_ok() && !stop.load(Relaxed)) {
            window.iter().for_each(|w| w.step(i));
            std::thread::sleep(Duration::from_millis(15));
        }
    };
    std::thread::scope(|s| {
        s.spawn(mover);
        let _stop = Stop(&stop);
        f()
    })
}

/// `recovery-mode`: the primary output is set to `second_mode`'s mode, the time to
/// recover is measured, and the mode is put back; a failed restore fails the line, naming the
/// mode the display was left in. `FAIL not-run` with no second mode.
#[cfg(windows)]
fn recovery_mode<D: Desktop, G: Dup>(c: &mut Check<D, G>) -> Line {
    use jdv_platform_win::display::{apply, restore, snapshot};
    let mut run = || -> Result<String, String> {
        let all = snapshot().map_err(|e| format!("{e}: the display was not read"))?;
        let (mode, decision) = second_mode(&all.targets)?;
        let saved = apply(&all, &decision).map_err(|e| format!("{e}: to {mode}"))?;
        let took = recovered(c, BOUND).map_err(|e| format!("{e}: to {mode}"));
        restore(&saved).map_err(|e| format!("{e}: the display was left in {mode}"))?;
        took.map(|ms| format!("{ms}ms to {mode}"))
    };
    line("recovery-mode", run())
}

#[cfg(test)]
mod tests {
    use super::*;
    use jdv_capture::dxgi::damage::{Info, Win32Rect};
    use jdv_capture::dxgi::recovery::Call;
    use jdv_platform_win::desktop::FakeDesktop;
    use jdv_platform_win::display_plan::{Active, Key};

    type Next = Result<Option<Raw>, Failure>;

    /// Scripted frames, then time-outs.
    struct Script(Vec<Next>);
    #[rustfmt::skip]
    impl Dup for Script {
        fn open(&mut self) -> Result<(), Failure> { Ok(()) }
        fn close(&mut self) {}
        fn next(&mut self) -> Next { if self.0.is_empty() { Ok(None) } else { self.0.remove(0) } }
    }

    /// A 4 x 2 frame of `bgra` with an update, its one dirty rectangle the top-left pixel.
    #[rustfmt::skip]
    fn raw(bgra: Vec<u8>) -> Next {
        let (info, dirty) = (Info { last_present_time: 1 }, vec![Win32Rect { left: 0, top: 0, right: 1, bottom: 1 }]);
        Ok(Some(Raw { info, moves: vec![], dirty, width: 4, height: 2, bgra, pointer: Default::default() }))
    }

    /// A check with the input desktop `input` and these frames.
    fn on(input: &str, next: Vec<Next>) -> Check<FakeDesktop, Script> {
        Check::new(FakeDesktop::new(r"WinSta0\Default", input), Script(next))
    }

    fn check(next: Vec<Next>) -> Check<FakeDesktop, Script> {
        on("Default", next)
    }

    fn default(next: Next) -> String {
        capture_default(&mut check(vec![next]), &|| "Virtual".into()).to_string()
    }

    #[test]
    fn a_black_image_fails_capture_default() {
        let got = default(raw([0, 0, 0, 255].repeat(8)));
        let want = "SELFTEST capture-default FAIL a black image: mode=4x2 adapter=Virtual";
        let counts = got.ends_with(" frames=120 timeouts=119");
        assert!(got.starts_with(want) && counts, "{got}");
        let got = default(raw(vec![7; 32]));
        assert!(
            got.starts_with("SELFTEST capture-default PASS mode=4x2"),
            "{got}"
        );
    }

    #[test]
    fn a_shape_error_is_printed_by_capture_default() {
        let Ok(Some(mut frame)) = raw(vec![7; 32]) else {
            panic!("a frame")
        };
        frame.pointer.last_mouse_update_time = 1;
        frame.pointer.shape = Some(Err(ShapeError::Short));
        let got = default(Ok(Some(frame)));
        assert!(got.starts_with("SELFTEST capture-default PASS"), "{got}");
        assert!(
            got.contains(" pointer=in-image shape-error=Short "),
            "{got}"
        );
    }

    #[test]
    fn one_differing_pixel_fails_capture_damage() {
        // The second frame changes the top-left pixel, its damage, and one pixel outside it.
        let mut second = [9; 4].to_vec();
        second.extend([7; 28]);
        let damage = |second| capture_damage(&mut check(vec![raw(vec![7; 32]), raw(second)]));
        let got = damage(second.clone()).to_string();
        assert_eq!(got, "SELFTEST capture-damage PASS frames=2 differing=0");
        second[31] = 1;
        let got = damage(second).to_string();
        let want = "SELFTEST capture-damage FAIL 1 differing pixels: frames=2 differing=1";
        assert_eq!(got, want);
    }

    #[test]
    fn a_missing_library_fails_codec_h264_by_name() {
        let lib = Path::new(r"C:\Program Files\jdv\openh264.dll");
        let got = codec_h264(lib, |_| Err("LoadLibraryExW: 126".into())).to_string();
        let want = r#"FAIL OpenH264 from "C:\\Program Files\\jdv\\openh264.dll""#;
        assert!(
            got.starts_with(&format!("SELFTEST codec-h264 {want}")),
            "{got}"
        );
        assert!(got.contains("126"), "{got}");
        let got = codec_h264(Path::new(""), |_| panic!("loaded")).to_string();
        assert!(
            got.contains(r#"FAIL the OpenH264 path "" is not present"#),
            "{got}"
        );
    }

    #[test]
    fn idle_counts_frames_and_recovery_is_timed_from_the_loss() {
        let short = Duration::from_millis(50);
        let idle = capture_idle(&mut check(vec![raw(vec![7; 32])]), short).to_string();
        assert_eq!(idle, "SELFTEST capture-idle PASS 1");
        let none = recovered(&mut check(vec![raw(vec![7; 32])]), short);
        assert!(none.is_err_and(|e| e.contains("no ACCESS_LOST")));
        let lost = Err((Call::AcquireNextFrame, ACCESS_LOST));
        assert!(recovered(&mut check(vec![lost, raw(vec![7; 32])]), short).is_ok());
    }

    /// #2139: `capture`'s worst case, three bounds and the idle window, is 100 s, which leaves
    /// 30 s of jdvd's 130 s bound for the mode's set and restore, and a margin.
    #[test]
    fn the_capture_lines_end_within_100_s() {
        assert_eq!(BOUND * 3 + IDLE, Duration::from_secs(100));
    }

    /// A wait that began in an earlier check, and goes on, fails
    /// the next check too; it is no change, so `changes` never shows it again.
    #[test]
    fn capture_idle_fails_while_a_wait_from_capture_default_goes_on() {
        let mut c = on("Disconnect", vec![]);
        let default = capture_default(&mut c, &|| "Virtual".into()).to_string();
        assert!(default.starts_with("SELFTEST capture-default FAIL waits, other_desktop"));
        let idle = capture_idle(&mut c, Duration::from_millis(50)).to_string();
        assert_eq!(idle, "SELFTEST capture-idle FAIL waits, other_desktop: 0");
    }

    #[rustfmt::skip]
    const FHD: Mode = Mode { width: 1920, height: 1080 };
    #[rustfmt::skip]
    const SVGA: Mode = Mode { width: 800, height: 600 };

    /// A target of `kind`, active at (`x`, 0) in a mode or not active, offering `offered`.
    #[rustfmt::skip]
    fn target(kind: Kind, placed: Option<(i32, Mode)>, offered: &[Mode]) -> Target {
        let active = placed.map(|(x, mode)| Active { x, y: 0, mode });
        Target { key: Key { adapter: kind as i64, target: 0 }, kind, active, offered: offered.to_vec() }
    }

    /// In the product's layout, the virtual display alone at the
    /// origin, a second mode it offers is set, and nothing else is changed.
    #[test]
    fn recovery_mode_finds_a_second_mode_in_the_products_layout() {
        let basic = target(Kind::Basic, None, &[SVGA]);
        let virt = target(Kind::Virtual, Some((0, FHD)), &[FHD, SVGA]);
        let (mode, decision) = second_mode(&[basic.clone(), virt.clone()]).unwrap();
        assert_eq!(mode, SVGA);
        #[rustfmt::skip]
        let only = Decision::Apply { target: virt.key, mode, deactivate: vec![], beside: None, kept: 0 };
        assert_eq!(decision, only, "the mode alone");
        let one = target(Kind::Virtual, Some((0, FHD)), &[FHD]);
        let none = second_mode(&[basic, one]).unwrap_err();
        assert_eq!(none, "not-run no second mode");
    }

    use jdv_platform_win::clipboard::{ClipError, FakeClipboard};

    /// The fake clipboard, its reads given back with one unit changed when `flip` is set.
    #[derive(Default)]
    struct Board(FakeClipboard, bool);
    #[rustfmt::skip]
    impl Clipboard for Board {
        fn read(&mut self) -> Result<Vec<u16>, ClipError> {
            let mut units = self.0.read()?;
            units[1000] ^= u16::from(self.1);
            Ok(units)
        }
        fn write(&mut self, units: Vec<u16>) -> Result<(), ClipError> { self.0.write(units) }
        fn owner_is_self(&self) -> bool { self.0.owner_is_self() }
        fn updated(&mut self, wait: Duration) -> bool { self.0.updated(wait) }
    }

    #[test]
    fn one_differing_byte_fails_the_clipboard_line() {
        assert_eq!(mib_text().len(), 1 << 20);
        let mut board = Board::default();
        let got = clipboard_line(&mut board, || Ok(Whose::Anonymous)).to_string();
        let pass = "SELFTEST clipboard PASS bytes=1048576 differing=0 heard=true offered=false";
        assert_eq!(got, format!("{pass} closed-by=anonymous"));
        board.1 = true;
        let got = clipboard_line(&mut board, || Ok(Whose::Anonymous)).to_string();
        let fail = "SELFTEST clipboard FAIL 1 differing bytes: bytes=1048576 differing=1";
        assert!(got.starts_with(fail), "{got}");
        // A close as SYSTEM fails it too.
        let got = clipboard_line(&mut Board::default(), || Ok(Whose::System)).to_string();
        let want = "SELFTEST clipboard FAIL closed by system";
        assert!(got.starts_with(want), "{got}");
        // With nobody signed in no user's token can tell who closed it, so the line fails.
        let code = probe::Code::Win32(1008);
        let none = probe::Failure {
            call: "WTSQueryUserToken",
            code,
        };
        let got = clipboard_line(&mut Board::default(), || Err(none)).to_string();
        let want = "SELFTEST clipboard FAIL closed by unknown (WTSQueryUserToken";
        assert!(got.starts_with(want), "{got}");
    }
}
