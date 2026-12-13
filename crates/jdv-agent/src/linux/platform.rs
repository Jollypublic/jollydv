//! Linux: X11 capture and injection, the local socket on fds 0 and 1, CLOCK_MONOTONIC, and
//! `start`, which wires them into the agent.

use std::cell::Cell;
use std::fs::File;
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::net::UnixStream;
use std::rc::Rc;
use std::time::Duration;

use jdv_capture::CapturedFrame;
use jdv_capture::x11::X11Capture;
use jdv_proto::input::WheelMode;

use super::input::{Injector, Res};
use super::{cursor, file_store, resize};
use crate::agent_loop::{self, CaptureSource};
use crate::{Encode, clipboard_bridge, file_bridge, io};
use crate::{crop_even, make_encoder, openh264_path, probe_codecs};

/// Microseconds on CLOCK_MONOTONIC, the clock jdvd uses for its hop stamps.
pub fn monotonic_us() -> u64 {
    let t = rustix::time::clock_gettime(rustix::time::ClockId::Monotonic);
    (t.tv_sec as u64) * 1_000_000 + (t.tv_nsec as u64) / 1_000
}

impl CaptureSource for X11Capture {
    fn capture(&mut self) -> Result<CapturedFrame, String> {
        X11Capture::capture(self).map_err(|e| e.to_string())
    }
    fn pause(&mut self) -> Result<(), String> {
        X11Capture::pause(self).map_err(|e| e.to_string())
    }
    fn resume(&mut self) -> Result<(), String> {
        X11Capture::resume(self).map_err(|e| e.to_string())
    }
    fn recreate(&mut self) -> Result<(), String> {
        Err("X11Capture cannot reconnect itself; this module's Capturer does".into())
    }
    fn wait_damage(&mut self, timeout: Duration) -> Result<bool, String> {
        X11Capture::wait_damage(self, timeout).map_err(|e| e.to_string())
    }
}

impl Injector for jdv_input::x11::XInjector {
    fn key(&mut self, code: &str, down: bool) -> Result<bool, Box<dyn std::error::Error>> {
        jdv_input::x11::XInjector::key(self, code, down)
    }
    fn motion(&mut self, x: i16, y: i16) -> Res {
        jdv_input::x11::XInjector::motion(self, x, y)
    }
    fn button(&mut self, button: u8, down: bool) -> Res {
        jdv_input::x11::XInjector::button(self, button, down)
    }
    fn wheel(&mut self, dx: i32, dy: i32, mode: WheelMode) -> Res {
        jdv_input::x11::XInjector::wheel(self, dx, dy, mode)
    }
}

/// The X11 capturer, keeping the size it last captured so `start` builds encoders to match.
struct Capturer {
    cap: X11Capture,
    size: Rc<Cell<(usize, usize)>>,
    display: String,
}

impl CaptureSource for Capturer {
    fn capture(&mut self) -> Result<CapturedFrame, String> {
        let f = crop_even(CaptureSource::capture(&mut self.cap)?);
        self.size.set((f.width.into(), f.height.into()));
        Ok(f)
    }
    fn pause(&mut self) -> Result<(), String> {
        CaptureSource::pause(&mut self.cap)
    }
    fn resume(&mut self) -> Result<(), String> {
        CaptureSource::resume(&mut self.cap)
    }
    fn wait_damage(&mut self, timeout: Duration) -> Result<bool, String> {
        CaptureSource::wait_damage(&mut self.cap, timeout)
    }
    /// Reconnects to the display, so the new capturer sees the new screen size.
    fn recreate(&mut self) -> Result<(), String> {
        self.cap = X11Capture::connect(Some(&self.display)).map_err(|e| e.to_string())?;
        Ok(())
    }
}

/// Runs the agent of session `session` on X display `display` over the local socket jdvd passed
/// on fds 0 and 1, until shutdown or the socket closes.
pub fn start(session: &str, display: &str) -> Result<(), String> {
    let sock = take_socket().map_err(|e| format!("local socket: {e}"))?;
    let (rx, reader) = io::spawn_reader(sock.try_clone().map_err(|e| e.to_string())?);
    let cap = X11Capture::connect(Some(display)).map_err(|e| e.to_string())?;
    let lib = openh264_path();
    let codecs = probe_codecs(&lib);
    let size = Rc::new(Cell::new((0, 0)));
    let src = Capturer {
        cap,
        size: size.clone(),
        display: display.to_string(),
    };
    let make = move |c, bps| {
        let (w, h) = size.get();
        make_encoder(c, w, h, bps, &lib)
    };
    let mut agent: agent_loop::Agent<_, _, dyn Encode> =
        agent_loop::Agent::new(src, sock, Box::new(make), codecs);
    // The agent's own X connection for injection; without it input is dropped, not fatal.
    match jdv_input::x11::XInjector::connect(Some(display)) {
        Ok(inj) => agent.set_input(Box::new(inj)),
        Err(e) => eprintln!("jdv-agent: input disabled: {e}"),
    }
    match resize::RandrResizer::connect(Some(display)) {
        Ok(r) => agent.set_resizer(Box::new(r)),
        Err(e) => eprintln!("jdv-agent: resize disabled: {e}"),
    }
    match cursor::XCursorWatcher::connect(Some(display)) {
        Ok(w) => agent.set_cursor(Box::new(w)),
        Err(e) => eprintln!("jdv-agent: cursor disabled: {e}"),
    }
    // A thread of its own, never the control or frame loop; without X it is off, not fatal.
    match clipboard_bridge::spawn(Some(display)) {
        Ok(link) => agent.set_clip(link),
        Err(e) => eprintln!("jdv-agent: clipboard disabled: {e}"),
    }
    // The folder under the HOME jdvd set (spec/local-channel.md §1), opened by the bridge at the
    // first `start` with file transfer on; without it, offers are answered `unavailable`.
    let home = std::env::var_os("HOME").ok_or_else(|| "HOME is not set".to_string());
    let euid = rustix::process::geteuid().as_raw();
    let open = move |h| {
        file_store::Storage::open(std::path::Path::new(&h), euid).map_err(|e| e.to_string())
    };
    agent.set_files(file_bridge::spawn(Box::new(move || home.and_then(open))));
    // Only a closure: the thread, encoder and sink come at the first `audio_on` 1.
    #[cfg(target_os = "linux")]
    {
        use jdv_capture::audio_pulse::Sink;
        let (s, enc) = (session.to_string(), jdv_codec::opus::OpusEncoder::new);
        let spawn = move || crate::audio_bridge::spawn(s.clone(), Sink::open, enc, monotonic_us);
        agent.set_audio(Box::new(spawn));
    }
    agent.begin()?;
    if agent.run(&rx)? {
        return Ok(()); // shutdown: the reader may be blocked on the socket, and exiting ends it
    }
    // The channel closed, so the reader has returned: its result says EOF or error.
    match reader.join() {
        Ok(Ok(())) => Ok(()),
        Ok(Err(e)) => Err(e.to_string()),
        Err(_) => Err("socket reader panicked".into()),
    }
}

/// Moves the local socket (fds 0 and 1 at spawn) to a private fd, then points fd 1 at fd 2 and
/// fd 0 at /dev/null, so a stray print or read can't touch the framing (spec/local-channel.md §1).
fn take_socket() -> std::io::Result<UnixStream> {
    let sock = private_fd(std::io::stdin().as_fd())?;
    rustix::stdio::dup2_stdout(std::io::stderr().as_fd())?;
    rustix::stdio::dup2_stdin(File::open("/dev/null")?)?;
    Ok(sock)
}

/// A close-on-exec duplicate of `fd`, numbered 3 or above.
fn private_fd(fd: BorrowedFd<'_>) -> std::io::Result<UnixStream> {
    Ok(UnixStream::from(fd.try_clone_to_owned()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn socket_moves_to_a_private_fd() {
        use std::io::{Read, Write};
        use std::os::fd::AsRawFd;
        let (mut jdvd, agent_end) = UnixStream::pair().unwrap();
        let mut sock = private_fd(agent_end.as_fd()).unwrap();
        assert!(sock.as_raw_fd() > 2 && sock.as_raw_fd() != agent_end.as_raw_fd());
        drop(agent_end); // the private fd keeps the socket open on its own
        sock.write_all(b"ok").unwrap();
        let mut got = [0; 2];
        jdvd.read_exact(&mut got).unwrap();
        assert_eq!(&got, b"ok");
        let flags = rustix::io::fcntl_getfd(&sock).unwrap();
        assert!(flags.contains(rustix::io::FdFlags::CLOEXEC));
    }
}
