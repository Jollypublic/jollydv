//! The agent's start on a Windows host (the launch of
//! spec/local-channel.md §1.2). The arguments, the writer thread and `serve` make no OS call, so
//! they are tested on every target; only `main` and what it calls are `cfg(windows)`. The
//! arguments' display mode is jdv-platform-win's type, so they build for Windows and for tests.
#![cfg_attr(
    not(any(windows, test)),
    expect(dead_code, reason = "used by `main` on Windows only")
)]

use std::cell::Cell;
use std::io::{self as stdio, Read, Write};
use std::path::Path;
#[cfg(any(windows, test))]
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::mpsc::{Receiver, SyncSender, channel, sync_channel};
use std::time::Duration;

use jdv_capture::Frame;
use jdv_codec::h264::{check_picture, library_path};
#[cfg(any(windows, test))]
use jdv_platform_win::display_plan::Mode;
use jdv_proto::local::{CaptureState, Codec};

use crate::control::{Agent, Source};
use crate::{Encode, MakeEncoder, io};

/// Messages the writer thread holds unsent at most, each up to a video frame's 8 MiB.
// draft: 8 is `send::WINDOW`, so a full window of video queues unblocked
const OUTBOX_DEPTH: usize = 8;

/// How long `serve`, at its end, waits for the writer thread to write what it holds.
// draft: inside spec/local-channel.md §1.2's 2 s after `shutdown`
const WRITER_DRAIN: Duration = Duration::from_secs(1);

/// What jdvd's launch plan passes (spec/local-channel.md §1.2): the read and the write end, as
/// the handle values the agent inherited; jdvd's own `--openh264-path`, empty when the library
/// is not present; jdvd's own `--display-mode`, the mode the capture thread sets on
/// the virtual display; and the selftest to print instead of serving, if
/// jdvd's asks: its name, then `uac`'s marker path.
#[cfg(any(windows, test))]
pub type Args = (usize, usize, PathBuf, Option<Mode>, Option<Vec<String>>);

/// Exactly `--read <handle> --write <handle> --openh264-path <path> [--display-mode <W>x<H>]
/// [--selftest <name>]`, or `--selftest uac <marker>`, the handles in decimal. Anything else is refused: a handle that is
/// missing, zero, not decimal or the other's value, a mode that `Mode::parse` refuses
/// (outside its bounds), and the Linux arguments.
#[cfg(any(windows, test))]
pub fn parse(args: &[String]) -> Result<Args, String> {
    let form = "--read <handle> --write <handle> --openh264-path <path> [--display-mode <W>x<H>]";
    let usage = || format!("usage: jdv-agent {form} [--selftest <name>], got {args:?}");
    let [r, read, w, write, o, lib, rest @ ..] = args else {
        return Err(usage());
    };
    let handle = |v: &String| {
        let decimal = v.bytes().all(|b| b.is_ascii_digit());
        v.parse().ok().filter(|&h: &usize| decimal && h != 0)
    };
    let (mode, rest) = match rest {
        [d, mode, rest @ ..] if d == "--display-mode" => {
            (Some(Mode::parse(mode).ok_or_else(usage)?), rest)
        }
        rest => (None, rest),
    };
    let selftest = match rest {
        [] => None,
        [s, name] if s == "--selftest" => Some(vec![name.clone()]),
        [s, name, marker] if s == "--selftest" && name == "uac" => {
            Some(vec![name.clone(), marker.clone()])
        }
        _ => return Err(usage()),
    };
    let named = r == "--read" && w == "--write" && o == "--openh264-path";
    match (handle(read), handle(write)) {
        (Some(read), Some(write)) if named && read != write => {
            Ok((read, write, lib.into(), mode, selftest))
        }
        _ => Err(usage()),
    }
}

/// The loop's `Write` face of the writer thread. Bytes gather until `flush`, which
/// `io::write_local` calls once per message, and then go to the thread as one buffer. A full
/// queue blocks the flush, as a full socket blocks the loop's write on Linux: the loop's
/// existing backpressure, with nothing dropped and nothing queued without bound.
pub struct Outbox(Vec<u8>, SyncSender<Vec<u8>>);

impl Write for Outbox {
    fn write(&mut self, b: &[u8]) -> stdio::Result<usize> {
        self.0.extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> stdio::Result<()> {
        let gone = |_| stdio::Error::new(stdio::ErrorKind::BrokenPipe, "the writer thread ended");
        self.1.send(std::mem::take(&mut self.0)).map_err(gone)
    }
}

/// Starts the one blocking writer thread for `w`. It ends when the `Outbox` is dropped
/// and the queue is written, or at the first failed write, which the loop's next flush sees.
/// The receiver ends (disconnects, never receiving) when the thread has.
pub fn spawn_writer<W: Write + Send + 'static>(mut w: W) -> (Outbox, Receiver<()>) {
    let (tx, rx) = sync_channel::<Vec<u8>>(OUTBOX_DEPTH);
    let (ended, written) = channel::<()>();
    std::thread::spawn(move || {
        let _ended = ended; // dropped as the thread ends, however it does
        for m in rx {
            if let Err(e) = w.write_all(&m).and_then(|()| w.flush()) {
                eprintln!("jdv-agent: local channel: {e}");
                break;
            }
        }
    });
    (Outbox(Vec::new(), tx), written)
}

/// Serves jdvd over the agent's two pipe ends, one blocking reader thread and one blocking
/// writer thread behind the loop's channels, until `shutdown` or end-of-file on
/// `read`. `wire` adds the injector and the bridges. No resizer is set, so a `resize` is
/// refused as unsupported and changes nothing. Before it returns, however it ends,
/// every key and button the injector holds is released, and then what the
/// writer thread holds is written, for at most `WRITER_DRAIN`.
pub fn serve<S: Source, E: Encode + ?Sized>(
    read: impl Read + Send + 'static,
    write: impl Write + Send + 'static,
    src: S,
    make: MakeEncoder<E>,
    codecs: Vec<Codec>,
    wire: impl FnOnce(&mut Agent<S, Outbox, E>),
) -> Result<(), String> {
    serve_draining(WRITER_DRAIN, read, write, src, make, codecs, wire)
}

/// `serve`, with the writer's drain bound a parameter.
fn serve_draining<S: Source, E: Encode + ?Sized>(
    drain: Duration,
    read: impl Read + Send + 'static,
    write: impl Write + Send + 'static,
    src: S,
    make: MakeEncoder<E>,
    codecs: Vec<Codec>,
    wire: impl FnOnce(&mut Agent<S, Outbox, E>),
) -> Result<(), String> {
    let (rx, reader) = io::spawn_reader(read);
    let (out, written) = spawn_writer(write);
    let mut agent = Agent::new(src, out, make, codecs);
    wire(&mut agent);
    let ran = agent.begin().and_then(|()| agent.run(&rx));
    agent.release_keys();
    // Keys first; then closing the `Outbox` lets the writer write its queue and end, which a
    // pipe jdvd doesn't read can hold up only for `drain`.
    drop(agent);
    let _ = written.recv_timeout(drain);
    if ran? {
        return Ok(()); // shutdown: the reader may be blocked in a read, and exiting ends it
    }
    // The channel closed, so the reader has returned: its result says end-of-file or error.
    let read = reader.join().map_err(|_| "the pipe reader panicked")?;
    read.map_err(|e| e.to_string())
}

/// The OpenH264 that `ready` may offer H.264 from: `lib`, jdvd's
/// `--openh264-path`, only when `library_path` accepts it and `load` makes an encoder from it.
/// `None` otherwise, and then `ready` lists no codec: VP9 is never offered on Windows, the
/// preview being H.264 only (VP9 there is after v0.2.0).
fn h264_library(lib: &Path, load: impl FnOnce(&Path) -> Result<(), String>) -> Option<&Path> {
    let Some(lib) = lib.to_str().and_then(library_path).map(Path::new) else {
        eprintln!("jdv-agent: no H.264: the OpenH264 path {lib:?} is not present");
        return None;
    };
    match load(lib) {
        Ok(()) => Some(lib),
        Err(e) => {
            eprintln!("jdv-agent: no H.264: OpenH264 from {lib:?}: {e}");
            None
        }
    }
}

/// The codecs `ready` lists: H.264 when its library loaded, else none.
fn ready_codecs(lib: Option<&Path>) -> Vec<Codec> {
    lib.map(|_| Codec::H264).into_iter().collect()
}

/// The encoder `start` makes for the codec the client's test decode chose, at the capture's
/// size: H.264 alone, from `lib`, and a picture above the limit refused by name before `build`
/// (and so OpenH264) sees it.
fn make_h264<E: ?Sized>(
    codec: Codec,
    (w, h): (usize, usize),
    lib: Option<&Path>,
    build: impl FnOnce(&Path, usize, usize) -> Result<Box<E>, String>,
) -> Result<Box<E>, String> {
    let Some(lib) = lib.filter(|_| codec == Codec::H264) else {
        return Err(format!("no {codec:?} encoder: this host offers H.264 only"));
    };
    check_picture(w, h).map_err(|e| e.to_string())?;
    build(lib, w, h)
}

/// The capture source with each frame cropped to an even size, as on Linux, since OpenH264
/// refuses odd dimensions, and that size kept for the encoder `start` makes.
struct Even<S>(S, Rc<Cell<(usize, usize)>>);

impl<S: Source> Source for Even<S> {
    fn capture(&mut self) -> Result<Frame, String> {
        let f = crate::crop_even(self.0.capture()?);
        self.1.set((f.width.into(), f.height.into()));
        Ok(f)
    }
    fn pause(&mut self) -> Result<(), String> {
        self.0.pause()
    }
    fn resume(&mut self) -> Result<(), String> {
        self.0.resume()
    }
    fn recreate(&mut self) -> Result<(), String> {
        self.0.recreate()
    }
    fn wait_damage(&mut self, timeout: Duration) -> Result<bool, String> {
        self.0.wait_damage(timeout)
    }
    fn state_change(&mut self) -> Result<Option<CaptureState>, String> {
        self.0.state_change()
    }
}

/// The Windows agent's `main`; returns its exit code: 2 for refused arguments, 1 for a failure.
#[cfg(windows)]
pub fn main() -> i32 {
    // The process's first call, before anything reads a coordinate. "Already set"
    // is a success inside it; any other failure ends the agent.
    let dpi = jdv_input::sendinput::sender::dpi_aware();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let ran = parse(&args).map_err(|e| (2, e)).and_then(|args| {
        let dpi = dpi.map_err(|e| (1, format!("SetProcessDpiAwarenessContext: {e}")));
        dpi.and_then(|_| start(args).map_err(|e| (1, e)))
    });
    let Err((code, e)) = ran else { return 0 };
    eprintln!("jdv-agent: {e}");
    code
}

/// Takes the two inherited pipe ends, refusing one that is not an open pipe, and serves them;
/// with `--selftest`, prints its line on the write end instead, or echoes jdvd's nonce there,
/// and returns.
#[cfg(windows)]
fn start((read, write, lib, mode, selftest): Args) -> Result<(), String> {
    use jdv_platform_win::launch;
    let ends = launch::inherited(read, write).map_err(|e| format!("the pipe handles: {e}"))?;
    let [read, mut write] = ends.map(std::fs::File::from);
    if let Some(selftest) = selftest {
        if selftest == ["channel"] {
            return echo(read, write).map_err(|e| format!("the channel selftest: {e}"));
        }
        // `capture`, `codec`, `clipboard` and `files`: their lines, in the order they ran.
        if let Some(lines) = crate::win_selftest::run(&selftest, &lib) {
            let mut each = lines.iter().map(|line| writeln!(write, "{line}"));
            return each.try_for_each(|r| r).map_err(|e| e.to_string());
        }
        // Counted while no thread blocks in a read, which the count would wait behind (#1727).
        let line = selftest_line(&selftest[0], launch::inheritable_pipes())?;
        return writeln!(write, "{line}").map_err(|e| e.to_string());
    }
    // OpenH264 only from jdvd's absolute path, once the DLL search is the system directory's
    // alone, so nothing it loads comes from the current directory or `PATH`.
    use jdv_codec::h264::{H264Encoder, settings};
    let encoder = |lib: &Path, w, h, bps| H264Encoder::new(lib, w, h, crate::FPS as f32, bps);
    let load = |lib: &Path| {
        jdv_platform_win::dll::restrict_to_system()?;
        encoder(lib, 16, 16, crate::rate::START_BPS)
            .map(drop)
            .map_err(|e| e.to_string())
    };
    let lib = h264_library(&lib, load).map(Path::to_path_buf);
    let codecs = ready_codecs(lib.as_deref());
    let size = Rc::new(Cell::new((0, 0)));
    let sized = size.clone();
    let make = move |c, bps| {
        make_h264(c, sized.get(), lib.as_deref(), |lib, w, h| {
            eprintln!("jdv-agent: H.264 encoder {w}x{h}: {}", settings());
            let enc = encoder(lib, w, h, bps).map_err(|e| e.to_string())?;
            Ok(Box::new(enc) as Box<dyn Encode>)
        })
    };
    // The store is made by the file bridge at the first `start` with file transfer on, on the
    // bridge's own thread: the only thread of the agent that ever impersonates.
    let files = || Ok(crate::storage::Storage::console());
    // Both followers read the input desktop's name, which the loop sends.
    let desktops = crate::win_source::Desktops::default();
    let (source, cursor) = crate::win_source::spawn_win32(mode, desktops.clone())?;
    let source = Even(source, size);
    serve::<_, dyn Encode>(read, write, source, Box::new(make), codecs, |agent| {
        agent.set_cursor(Box::new(cursor));
        let input = crate::win_input::win32().reporting(desktops.clone());
        agent.set_input(Box::new(input));
        agent.set_desktops(Box::new(desktops.clone()));
        agent.set_files(crate::file_bridge::spawn(Box::new(files)));
        // Gated on the kind the followers report.
        match crate::win_clipboard::spawn(desktops) {
            Ok((link, press)) => {
                agent.set_clip(link);
                agent.set_press_gate(press);
            }
            Err(e) => eprintln!("jdv-agent: clipboard disabled: {e}"),
        }
        // Started before the loop reads a message, from this thread while it is on `Default`.
        use jdv_platform_win::{desktop, lock};
        match crate::win_lock::spawn(lock::Win32, desktop::Win32, crate::win_lock::Real) {
            Ok(link) => agent.set_lock(link),
            Err(e) => eprintln!("jdv-agent: lock disabled: {e}"),
        }
    })
}

/// `--selftest channel` (the `channel` line; #1790 item 2): jdvd's 16-byte nonce, read from
/// the read end and written back on the write end, and nothing else. Returning ends the agent,
/// which jdvd sees as end-of-file.
fn echo(mut read: impl Read, mut write: impl Write) -> stdio::Result<()> {
    let mut nonce = [0; 16];
    read.read_exact(&mut nonce)?;
    write.write_all(&nonce)?;
    write.flush()
}

/// `--selftest handles` (the `launch` line): one line in the selftest's grammar with this
/// process's session, its token's user and `inherited`, the inheritable pipes it started with
/// (pipes, not every handle: #1727). jdvd judges the values; a failed read is an error.
#[cfg(windows)]
fn selftest_line(name: &str, inherited: usize) -> Result<String, String> {
    use jdv_platform_win::probe::{Probe, Win32};
    use jdv_platform_win::selftest::{Line, Verdict};
    if name != "handles" {
        return Err(format!("unknown selftest {name:?}"));
    }
    let id = Win32::new().identity().map_err(|e| e.to_string())?;
    let session = id.session.map_err(|e| e.to_string())?;
    let user = id.token.map_err(|e| e.to_string())?.sid;
    let detail = format!("session={session} user={user} inherited={inherited}");
    let line = Line::new(name, Verdict::Pass, &detail).ok_or("the selftest line")?;
    Ok(line.to_string())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::cell::Cell;
    use std::rc::Rc;
    use std::sync::{Arc, Mutex, atomic::AtomicUsize, atomic::Ordering::SeqCst};
    use std::time::Instant;

    use jdv_capture::Frame;
    use jdv_proto::control::{Control, Resize};
    use jdv_proto::frame::{HEADER_LEN, Header};
    use jdv_proto::input::WheelMode;
    use jdv_proto::local;

    use crate::input::{Injector, Res};

    /// A 64×32 screen that never changes; recreating it is an error, which ends `serve`.
    pub(crate) struct Still;
    impl Source for Still {
        fn capture(&mut self) -> Result<Frame, String> {
            Ok(Frame {
                width: 64,
                height: 32,
                bgra: vec![0; 64 * 32 * 4],
                damage: vec![],
            })
        }
        fn pause(&mut self) -> Result<(), String> {
            Ok(())
        }
        fn resume(&mut self) -> Result<(), String> {
            Ok(())
        }
        fn recreate(&mut self) -> Result<(), String> {
            Err("the screen was recreated".into())
        }
        fn wait_damage(&mut self, _: Duration) -> Result<bool, String> {
            Ok(false)
        }
    }

    /// An injector that counts its `release_all` calls.
    struct Keys(Rc<Cell<u32>>);
    impl Injector for Keys {
        fn key(&mut self, _: &str, _: bool) -> Result<bool, Box<dyn std::error::Error>> {
            Ok(true)
        }
        fn motion(&mut self, _: i16, _: i16) -> Res {
            Ok(())
        }
        fn button(&mut self, _: u8, _: bool) -> Res {
            Ok(())
        }
        fn wheel(&mut self, _: i32, _: i32, _: WheelMode) -> Res {
            Ok(())
        }
        fn release_all(&mut self) {
            self.0.set(self.0.get() + 1);
        }
    }

    /// jdvd's side over two pipes: it sends `sent` and closes its write end. Returns what
    /// `serve` did, the injector's count of releases, and what jdvd read up to end-of-file.
    fn served(sent: &[u8]) -> (Result<(), String>, u32, Vec<u8>) {
        let (read, mut theirs) = std::io::pipe().unwrap();
        let (mut back, write) = std::io::pipe().unwrap();
        theirs.write_all(sent).unwrap();
        drop(theirs);
        let released = Rc::new(Cell::new(0));
        let keys = Box::new(Keys(released.clone()));
        let make: MakeEncoder<dyn Encode> = Box::new(|_, _| Err("no encoder".into()));
        let ran = serve(read, write, Still, make, vec![], |a| a.set_input(keys));
        let mut got = Vec::new();
        back.read_to_end(&mut got).unwrap();
        (ran, released.get(), got)
    }

    #[test]
    fn eof_on_the_read_end_releases_keys_and_exits() {
        let (ran, released, got) = served(&[]);
        assert_eq!((ran, released), (Ok(()), 1));
        // `ready` came first, and `served` read to end-of-file: the agent closed its write end.
        let first = Header::decode(&got[..HEADER_LEN]).unwrap();
        assert_eq!(first.message_type, 0x7F07);
    }

    /// `pause`, which detach sends, releases what the injector holds, as end-of-file does.
    #[test]
    fn pause_releases_held_keys() {
        let (ran, released, _) = served(&local::encode_message(0x7F02, 0, false, &[]));
        assert_eq!((ran, released), (Ok(()), 2));
    }

    #[test]
    fn a_missing_handle_argument_refuses_to_start() {
        let args = |s: &str| s.split(' ').map(String::from).collect::<Vec<_>>();
        let plan = r"--read 428 --write 432 --openh264-path C:\jdv\openh264.dll";
        let lib = PathBuf::from(r"C:\jdv\openh264.dll");
        assert_eq!(parse(&args(plan)), Ok((428, 432, lib.clone(), None, None)));
        // The launch plan's longest form, and its "not present" library: an empty argument.
        let long = parse(&args(&format!(
            "{plan} --display-mode 1920x1080 --selftest handles"
        )));
        let (mode, name) = (Mode::parse("1920x1080"), Some(vec!["handles".into()]));
        assert_eq!(long, Ok((428, 432, lib, mode, name)));
        // `uac` alone takes the marker's path.
        let uac = parse(&args(&format!(r"{plan} --selftest uac C:\jdv\marker.txt")));
        let marker = vec!["uac".into(), r"C:\jdv\marker.txt".into()];
        assert_eq!(uac.map(|a| a.4), Ok(Some(marker)));
        let absent = "--read 428 --write 432 --openh264-path ";
        let none = (428, 432, PathBuf::new(), None, None);
        assert_eq!(parse(&args(absent)), Ok(none));
        for bad in [
            "--write 432 --openh264-path x",
            "--read 428 --openh264-path x",
            "--read --write 432 --openh264-path x",
            "--read 428 --write 428 --openh264-path x",
            "--read 0 --write 432 --openh264-path x",
            "--read 428 --write +432 --openh264-path x",
            "--write 432 --read 428 --openh264-path x",
            "--read 428 --write 432 --openh264-path x --codec h264",
            "--read 428 --write 432 --openh264-path x --selftest capture y",
            "--session s --display :1",
        ] {
            assert!(parse(&args(bad)).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_bad_display_mode_refuses_to_start() {
        // The mode's bounds, as `Mode::parse` has them; and a mode with no value.
        let plan = "--read 428 --write 432 --openh264-path x --display-mode";
        let args = |mode: &str| -> Vec<String> {
            let line = format!("{plan} {mode}");
            line.split(' ').map(String::from).collect()
        };
        let mode = Mode::parse("3840x2160");
        assert_eq!(parse(&args("3840x2160")).map(|a| a.3), Ok(mode));
        for bad in [
            "1920x",
            "0640x480",
            "+1920x1080",
            "7681x480",
            "4096x2400",
            "1920x1080x60",
            "--selftest handles",
            "1920x1080 1280x720",
        ] {
            assert!(parse(&args(bad)).is_err(), "{bad}");
        }
        assert!(parse(&args("")[..7]).is_err(), "no value");
    }

    #[test]
    fn the_launch_plans_command_line_parses() {
        use jdv_platform_win::display_plan::Mode;
        use jdv_platform_win::launch_plan::{Host, Pipes, plan};

        let lib = r"C:\jdv\openh264.dll";
        let pipes = Pipes {
            read: 428,
            write: 432,
            stderr: 436,
        };
        let line = |mode, selftest: Option<&str>| {
            let p = plan(
                r"C:\jdv\jdv-agent.exe",
                pipes,
                1,
                &Host::default(),
                lib,
                mode,
            )
            .unwrap();
            let p = match selftest {
                Some(name) => p.selftest(name).unwrap(),
                None => p,
            };
            let text = String::from_utf16(&p.command_line[..p.command_line.len() - 1]).unwrap();
            // The paths have no spaces, so splitting at them is the arguments; their quotes go.
            let args: Vec<String> = text.split(' ').map(|a| a.replace('"', "")).collect();
            parse(&args[1..]) // the first is the agent's own path
        };
        let lib = PathBuf::from(lib);
        let mode = Mode {
            width: 1920,
            height: 1080,
        };
        // The mode jdvd was given is the mode the agent reads, and none is none.
        for mode in [None, Some(mode)] {
            let parsed =
                |name: Option<&str>| (428, 432, lib.clone(), mode, name.map(|n| vec![n.into()]));
            assert_eq!(line(mode, None), Ok(parsed(None)));
            assert_eq!(line(mode, Some("handles")), Ok(parsed(Some("handles"))));
        }
    }

    #[test]
    fn a_resize_is_answered_unsupported() {
        // Nothing is resized or recreated and the agent serves on to end-of-file,
        // having sent what it sends without the request: no second `layout_report`.
        let (monitor, w, h) = (0, 800, 600);
        let resize = Resize { monitor, w, h }.encode();
        let (ran, _, got) = served(&local::encode_message(0x0007, 0, true, &resize));
        assert_eq!(ran, Ok(()));
        assert_eq!(got, served(&[]).2);
    }

    #[test]
    fn a_full_writer_queue_applies_the_existing_backpressure() {
        // Each message is larger than a pipe's buffer and jdvd reads nothing: the thread
        // blocks inside the first, the queue takes `OUTBOX_DEPTH` more, and the loop's next
        // write blocks, as its write to a full socket does on Linux. Nothing is dropped.
        const BODY: usize = 256 * 1024;
        let (total, held) = (OUTBOX_DEPTH + 4, OUTBOX_DEPTH + 1);
        let (mut theirs, ours) = std::io::pipe().unwrap();
        let (mut out, _) = spawn_writer(ours);
        let done = Arc::new(AtomicUsize::new(0));
        let count = done.clone();
        let looped = std::thread::spawn(move || {
            for i in 0..total {
                io::write_video_frame(&mut out, &vec![i as u8; BODY]).unwrap();
                count.fetch_add(1, SeqCst);
            }
        });
        let wait = |ms| std::thread::sleep(Duration::from_millis(ms));
        let short = |_: &u32| done.load(SeqCst) < held;
        (0..2000).take_while(short).for_each(|_| wait(5));
        wait(100);
        assert_eq!(done.load(SeqCst), held, "the loop is blocked");
        for i in 0..total {
            let mut m = vec![0; HEADER_LEN + BODY];
            theirs.read_exact(&mut m).unwrap();
            assert_eq!(
                Header::decode(&m[..HEADER_LEN]).unwrap().message_type,
                0x0100
            );
            assert!(m[HEADER_LEN..].iter().all(|&b| b == i as u8), "frame {i}");
        }
        looped.join().unwrap();
    }

    /// An injector that stamps when it released its keys.
    struct Stamp(Rc<Cell<Option<Instant>>>);
    impl Injector for Stamp {
        fn key(&mut self, _: &str, _: bool) -> Result<bool, Box<dyn std::error::Error>> {
            Ok(true)
        }
        fn motion(&mut self, _: i16, _: i16) -> Res {
            Ok(())
        }
        fn button(&mut self, _: u8, _: bool) -> Res {
            Ok(())
        }
        fn wheel(&mut self, _: i32, _: i32, _: WheelMode) -> Res {
            Ok(())
        }
        fn release_all(&mut self) {
            self.0.set(Some(Instant::now()));
        }
    }

    /// A write end whose every message takes 20 ms to reach its sink.
    struct Slow(Arc<Mutex<Vec<u8>>>);
    impl Write for Slow {
        fn write(&mut self, b: &[u8]) -> stdio::Result<usize> {
            std::thread::sleep(Duration::from_millis(20));
            self.0.lock().unwrap().extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> stdio::Result<()> {
            Ok(())
        }
    }

    /// A write end that never returns while the test holds the sender.
    struct Stuck(Receiver<()>);
    impl Write for Stuck {
        fn write(&mut self, _: &[u8]) -> stdio::Result<usize> {
            let _ = self.0.recv();
            Err(stdio::ErrorKind::BrokenPipe.into())
        }
        fn flush(&mut self) -> stdio::Result<()> {
            Ok(())
        }
    }

    const BOUND: Duration = Duration::from_millis(200);

    fn shutdown() -> Vec<u8> {
        local::encode_message(0x7F03, 0, false, &[])
    }

    #[test]
    fn queued_messages_are_written_before_serve_returns() {
        // `ready` and `layout_report` are queued, and `shutdown` is read, long before the
        // writer has written the first: both are in the sink when `serve` returns.
        let sink = Arc::new(Mutex::new(Vec::new()));
        let make: MakeEncoder<dyn Encode> = Box::new(|_, _| Err("no encoder".into()));
        let read = stdio::Cursor::new(shutdown());
        let write = Slow(sink.clone());
        let ran = serve_draining(BOUND, read, write, Still, make, vec![], |_| {});
        let got = sink.lock().unwrap().clone();
        assert_eq!(ran, Ok(()));
        // All the agent ever writes at `shutdown`, read to the write end's close over a pipe.
        let all = served(&shutdown()).2;
        assert_eq!(
            Header::decode(&all[..HEADER_LEN]).unwrap().message_type,
            0x7F07
        );
        assert!(all.len() > HEADER_LEN);
        assert_eq!(got, all);
    }

    #[test]
    fn a_stuck_writer_holds_the_exit_for_the_bound_only() {
        let (free, stuck) = channel();
        let released = Rc::new(Cell::new(None));
        let keys = Box::new(Stamp(released.clone()));
        let make: MakeEncoder<dyn Encode> = Box::new(|_, _| Err("no encoder".into()));
        let read = stdio::Cursor::new(shutdown());
        let began = Instant::now();
        let ran = serve_draining(BOUND, read, Stuck(stuck), Still, make, vec![], |a| {
            a.set_input(keys)
        });
        let returned = Instant::now();
        assert_eq!(ran, Ok(()));
        assert!(
            returned - began < BOUND + Duration::from_secs(1),
            "{:?}",
            returned - began
        );
        // The keys were released, and the wait for the writer came after.
        let released = released.get().expect("the keys were released");
        assert!(returned - released >= BOUND, "{:?}", returned - released);
        drop(free); // the stuck write returns, and the writer thread ends
    }

    #[test]
    fn the_channel_selftest_echoes_16_bytes_and_no_more() {
        let mut back = Vec::new();
        echo(&[7u8; 20][..], &mut back).unwrap();
        assert_eq!(back, [7; 16]);
        // jdvd gone before its whole nonce: an error, and nothing more is written.
        assert!(echo(&[7u8; 15][..], &mut back).is_err());
        assert_eq!(back.len(), 16);
    }

    const LIB: &str = r"C:\Program Files\jdv\openh264.dll";

    /// The encoder fake: `build` records the size it was asked for and makes nothing else.
    fn built(
        codec: Codec,
        size: (usize, usize),
        lib: Option<&Path>,
    ) -> Result<Box<(usize, usize)>, String> {
        make_h264(codec, size, lib, |l, w, h| {
            assert_eq!(l, Path::new(LIB));
            Ok(Box::new((w, h)))
        })
    }

    #[test]
    fn a_relative_path_offers_no_h264() {
        for lib in [
            r"jdv\openh264.dll",
            "openh264.dll",
            "",
            r"\\server\jdv\openh264.dll",
            r"\\.\C:\openh264.dll",
        ] {
            let loads = Cell::new(0);
            let load = |_: &Path| {
                loads.set(loads.get() + 1);
                Ok(())
            };
            assert_eq!(h264_library(Path::new(lib), load), None, "{lib}");
            assert_eq!(loads.get(), 0, "{lib}: nothing is loaded from it");
        }
        let lib = h264_library(Path::new(LIB), |_| Ok(()));
        assert_eq!(lib, Some(Path::new(LIB)));
        assert_eq!(ready_codecs(lib), [Codec::H264]);
    }

    #[test]
    fn vp9_is_never_offered() {
        let lib = h264_library(Path::new(LIB), |_| Ok(()));
        assert!(!ready_codecs(lib).contains(&Codec::Vp9));
        // A `start` naming VP9 makes no encoder, though the library is there.
        let vp9 = built(Codec::Vp9, (1920, 1080), lib);
        assert!(vp9.is_err_and(|e| e.contains("H.264 only")));
        assert_eq!(
            built(Codec::H264, (1920, 1080), lib),
            Ok(Box::new((1920, 1080)))
        );
    }

    #[test]
    fn without_the_library_ready_lists_no_codec() {
        let lib = h264_library(Path::new(LIB), |_| Err("LoadLibraryExW: 126".into()));
        assert_eq!(lib, None);
        assert_eq!(ready_codecs(lib), []);
        assert!(built(Codec::H264, (1920, 1080), lib).is_err());
        // `ready` carries the empty list, so jdvd gives its no-common-codec answer.
        let (read, theirs) = std::io::pipe().unwrap();
        let (mut back, write) = std::io::pipe().unwrap();
        drop(theirs); // end-of-file at once
        let make: MakeEncoder<dyn Encode> = Box::new(|_, _| Err("no encoder".into()));
        assert_eq!(
            serve(read, write, Still, make, ready_codecs(lib), |_| {}),
            Ok(())
        );
        let mut got = Vec::new();
        back.read_to_end(&mut got).unwrap();
        let header = Header::decode(&got[..HEADER_LEN]).unwrap();
        let body = &got[HEADER_LEN..HEADER_LEN + header.length as usize];
        assert_eq!(local::Ready::decode(body).unwrap().codecs, []);
    }

    #[test]
    fn a_picture_above_the_limit_is_refused_for_h264() {
        let lib = Some(Path::new(LIB));
        // 9,437,184 pixels is the limit itself; 4096 x 2306 is above it, and `build` never runs.
        assert_eq!(
            built(Codec::H264, (4096, 2304), lib),
            Ok(Box::new((4096, 2304)))
        );
        let refused = make_h264::<()>(Codec::H264, (4096, 2306), lib, |_, _, _| panic!("built"));
        assert!(refused.is_err_and(|e| e.contains("4096x2306") && e.contains("H.264 limit")));
    }

    #[test]
    fn the_encoder_is_made_at_the_last_captures_size() {
        let size = Rc::new(Cell::new((0, 0)));
        let mut src = Even(Still, size.clone());
        assert_eq!(src.capture().map(|f| (f.width, f.height)), Ok((64, 32)));
        let lib = Some(Path::new(LIB));
        assert_eq!(built(Codec::H264, size.get(), lib), Ok(Box::new((64, 32))));
    }

    #[cfg(windows)]
    #[test]
    fn the_handles_line_reads_this_process() {
        let line = selftest_line("handles", 3).unwrap();
        assert!(line.starts_with("SELFTEST handles PASS session="), "{line}");
        assert!(line.contains(" user=S-1-"), "{line}");
        assert!(line.ends_with(" inherited=3"), "{line}");
        assert!(selftest_line("capture", 3).is_err());
    }
}
