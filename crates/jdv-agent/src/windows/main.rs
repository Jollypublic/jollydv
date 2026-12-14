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

use jdv_capture::CapturedFrame;
use jdv_codec::h264::{check_picture, library_path};
#[cfg(any(windows, test))]
use jdv_platform_win::display_plan::Mode;
use jdv_proto::local_channel::{CaptureState, Codec};

use crate::agent_loop::{Agent, CaptureSource};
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
pub fn serve<S: CaptureSource, E: Encode + ?Sized>(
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
fn serve_draining<S: CaptureSource, E: Encode + ?Sized>(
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

impl<S: CaptureSource> CaptureSource for Even<S> {
    fn capture(&mut self) -> Result<CapturedFrame, String> {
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
        if let Some(lines) = crate::windows::selftest::run(&selftest, &lib) {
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
        encoder(lib, 16, 16, crate::bitrate_control::START_BPS)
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
    let files = || Ok(crate::windows::file_store::Storage::console());
    // Both followers read the input desktop's name, which the loop sends.
    let desktops = crate::windows::source::Desktops::default();
    let (source, cursor) = crate::windows::source::spawn_win32(mode, desktops.clone())?;
    let source = Even(source, size);
    serve::<_, dyn Encode>(read, write, source, Box::new(make), codecs, |agent| {
        agent.set_cursor(Box::new(cursor));
        let input = crate::windows::input::win32().reporting(desktops.clone());
        agent.set_input(Box::new(input));
        agent.set_desktops(Box::new(desktops.clone()));
        agent.set_files(crate::file_bridge::spawn(Box::new(files)));
        // Gated on the kind the followers report.
        match crate::windows::clipboard::spawn(desktops) {
            Ok((link, press)) => {
                agent.set_clip(link);
                agent.set_press_gate(press);
            }
            Err(e) => eprintln!("jdv-agent: clipboard disabled: {e}"),
        }
        // Started before the loop reads a message, from this thread while it is on `Default`.
        use jdv_platform_win::{desktop, lock};
        let clock = crate::windows::lock::Win32LockClock;
        match crate::windows::lock::spawn(lock::Win32Locker, desktop::Win32Desktop, clock) {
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
    use jdv_platform_win::line_grammar::Verdict;
    use jdv_platform_win::probe::{Probe, Win32Probe};
    use jdv_platform_win::selftest::Line;
    if name != "handles" {
        return Err(format!("unknown selftest {name:?}"));
    }
    let id = Win32Probe::new().identity().map_err(|e| e.to_string())?;
    let session = id.session.map_err(|e| e.to_string())?;
    let user = id.token.map_err(|e| e.to_string())?.sid;
    let detail = format!("session={session} user={user} inherited={inherited}");
    let line = Line::new(name, Verdict::Pass, &detail).ok_or("the selftest line")?;
    Ok(line.to_string())
}

#[cfg(test)]
pub(crate) mod tests;
