use super::*;
use std::cell::RefCell;
use std::rc::Rc;
use std::sync::mpsc::{Receiver, Sender, channel};

use crate::agent_loop::CaptureSource;
use jdv_capture::dxgi::damage::{Info, Win32Rect};
use jdv_capture::dxgi::recovery::*;
use jdv_capture::dxgi::schedule::{FIRST_WAIT as FIRST, SECOND_WAIT as SECOND};
use jdv_platform_win::desktop::{FOLLOW_RIGHTS, FakeDesktop};
use jdv_platform_win::display_plan::{Active, Key};
use jdv_platform_win::probe::Code;
use jdv_proto::local_channel::CaptureState::{Ok as Fine, Waiting};
use jdv_proto::local_channel::message_type::{CAPTURE_STATE, LAYOUT_REPORT, READY};

type Next = Result<Option<Raw>, Failure>;
type Got = Result<Vec<DamageRect>, Duration>;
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
    let (info, dirty) = (Info { last_present_time: 1 }, vec![Win32Rect { left: 0, top: 0, right: 1, bottom: 1 }]);
    Ok(Some(Raw { info, moves: vec![], dirty, width: 4, height: 2, bgra: vec![7; 32], pointer: Default::default() }))
}

/// The damage of the whole frame, or of its top-left pixel.
fn rect(whole: bool) -> Got {
    let (w, h) = if whole { (4, 2) } else { (1, 1) };
    Ok(vec![DamageRect { x: 0, y: 0, w, h }])
}

/// A capture on Default with these opens and frames scripted.
fn capture(opens: Vec<Result<(), Failure>>, frames: Vec<Next>) -> Capture<FakeDesktop, Script> {
    let script = Script(opens.into(), frames.into(), false, 0);
    Capture::new(FakeDesktop::new(r"WinSta0\Default", "Default"), script)
}

fn got(c: &mut Capture<FakeDesktop, Script>) -> Got {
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
    let make = || {
        Capture::new(
            FakeDesktop::new(r"WinSta0\Default", "Default"),
            Fed(next, log),
        )
    };
    (WinSource::spawn((4, 2), patience, make), feed, logged)
}

/// The capture's pixels (all one byte, or black) and its damage.
fn shot(s: &mut WinSource) -> (Vec<u8>, Vec<DamageRect>) {
    let f = s.capture().unwrap();
    assert_eq!((f.width, f.height, f.bgra.len()), (4, 2, 32));
    (f.bgra[..4].to_vec(), f.damage)
}

#[test]
fn a_pointer_only_frame_feeds_the_cursor() {
    use crate::linux::cursor::CursorSource;
    use jdv_capture::dxgi::{pointer, shape};
    let (feed, mut cursor) = crate::windows::cursor::channel();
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
    let desktop = FakeDesktop::new(r"WinSta0\Default", "Default");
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
    let dot = DamageRect { x: 0, y: 0, w: 1, h: 1 };
    let frame = |width, n| CapturedFrame { width, height: 2, bgra: vec![], damage: vec![dot; n] };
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
fn served(make: fn() -> Capture<FakeDesktop, Script>) -> Vec<(u16, Vec<u8>)> {
    use jdv_proto::header::{HEADER_LEN, Header};
    let (read, theirs) = std::io::pipe().unwrap();
    let (mut back, write) = std::io::pipe().unwrap();
    drop(theirs);
    let encoder: crate::MakeEncoder<dyn crate::Encode> = Box::new(|_, _| Err("none".into()));
    let source = WinSource::spawn((4, 2), LONG, make);
    crate::windows::main::serve(read, write, source, encoder, vec![], |_| {}).unwrap();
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
            [READY, LAYOUT_REPORT, CAPTURE_STATE],
            "ready, layout_report, capture_state"
        );
        let layout = jdv_proto::local_channel::LayoutReport::decode(&got[1].1).unwrap();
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
) -> (Capture<FakeDesktop, Logged>, Screen) {
    let screen = Screen::default();
    screen.borrow_mut().reads = reads.into();
    let script = Script(VecDeque::new(), frames.into(), false, 0);
    let dup = Logged(script, screen.clone());
    let capture = Capture::new(FakeDesktop::new(r"WinSta0\Default", "Default"), dup);
    (capture.showing(want, Box::new(screen.clone())), screen)
}

/// The display's log after `n` more creations, each ended as a pause ends it.
fn creations(c: &mut Capture<FakeDesktop, Logged>, screen: &Screen, n: usize) -> Vec<String> {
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
fn after(c: &mut Capture<FakeDesktop, Logged>, screen: &Screen, n: usize) -> usize {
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
        let ((feed, next), (log, _logged), (told, restores)) = (channel(), channel(), channel());
        let make = move || {
            let c = Capture::new(
                FakeDesktop::new(r"WinSta0\Default", "Default"),
                Fed(next, log),
            );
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
