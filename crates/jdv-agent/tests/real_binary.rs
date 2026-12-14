//! The real jdv-agent binary under a private Xvfb, spawned as jdvd spawns it (spec/local-channel.md
//! §1: the socket as fds 0 and 1, jdvd's argv), against a scripted jdvd. An integration test, so
//! that cargo builds the binary first; skipped without Xvfb or xauth. The Xvfb requires a cookie
//! (`-auth`), as a session's Xorg does, and only the agent child gets `XAUTHORITY`. Everything but
//! the argument check is Unix only, so the Windows build runs that one alone.

use std::process::{Command, Stdio};
#[cfg(unix)]
use {
    jdv_proto::header::{HEADER_LEN, Header},
    jdv_proto::local_channel::{Codec, LayoutReport, Ready, message_type::SHUTDOWN},
    jdv_proto::{channel, encode_message},
    std::io::{BufRead, BufReader, Read, Write},
    std::os::fd::{AsRawFd, OwnedFd},
    std::os::unix::net::UnixStream,
    std::path::{Path, PathBuf},
    std::process::Child,
    std::time::{Duration, Instant},
};

#[cfg(unix)]
struct Kill(Child);
#[cfg(unix)]
impl Drop for Kill {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// A private Xvfb that requires the cookie in `auth`, plus a scratch directory removed on drop.
#[cfg(unix)]
struct Xvfb {
    display: String,
    /// The server's cookie, filed for `display`: the agent's `XAUTHORITY`.
    auth: PathBuf,
    dir: PathBuf,
    /// The agent's `HOME` (mode 0700), inside `dir`: its `jdv-files` never lands in a real home.
    home: PathBuf,
    _server: Kill,
}
#[cfg(unix)]
impl Drop for Xvfb {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// 128 random bits as hex, as `mcookie` makes them.
#[cfg(unix)]
fn fresh_cookie() -> String {
    let mut b = [0; 16];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut b))
        .unwrap();
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Files an MIT cookie for `display` in `file` with xauth; false if xauth is missing or fails.
#[cfg(unix)]
fn xauth_add(file: &Path, display: &str, cookie: &str) -> bool {
    Command::new("xauth")
        .arg("-f")
        .arg(file)
        .args(["add", display, "MIT-MAGIC-COOKIE-1", cookie])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// A private Xvfb on a fresh cookie, as in jdv-capture's tests otherwise; None (test skipped) if
/// Xvfb or xauth is missing or the server cannot be started. `tag` keeps parallel cases apart.
#[cfg(unix)]
fn start_xvfb(tag: &str) -> Option<Xvfb> {
    let dir = std::env::temp_dir().join(format!("jdv-real-binary-{}-{tag}", std::process::id()));
    std::fs::create_dir_all(&dir).ok()?;
    let auth = dir.join("auth");
    let home = dir.join("home");
    {
        use std::os::unix::fs::DirBuilderExt;
        if std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&home)
            .is_err()
        {
            let _ = std::fs::remove_dir_all(&dir);
            return None;
        }
    }
    let cookie = fresh_cookie();
    let base = 950 + std::process::id() % 40;
    for n in base..base + 5 {
        let display = format!(":{n}");
        if !xauth_add(&auth, &display, &cookie) {
            let _ = std::fs::remove_dir_all(&dir);
            return None;
        }
        let child = Command::new("Xvfb")
            // -displayfd 1: our own server says on stdout when it listens, so no client probe (which
            // would need the cookie) and no taking another run's server on `n` for ours.
            .args([&display, "-noreset", "-nolisten", "tcp", "-displayfd", "1"])
            .arg("-auth")
            .arg(&auth)
            .args(["-screen", "0", "320x200x24"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn();
        let Ok(mut child) = child else { break };
        let stdout = child.stdout.take().unwrap();
        let server = Kill(child);
        // A line once listening; EOF if `n` is taken and Xvfb exits.
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut line = String::new();
            let _ = BufReader::new(stdout).read_line(&mut line);
            let _ = tx.send(line);
        });
        if rx.recv_timeout(Duration::from_secs(5)).ok().as_deref() == Some(&format!("{n}\n")) {
            return Some(Xvfb {
                display,
                auth,
                dir,
                home,
                _server: server,
            });
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
    None
}

/// The agent spawned as jdvd spawns it, on `display` with `xauthority` as its `XAUTHORITY`.
#[cfg(unix)]
fn spawn_agent(
    display: &str,
    xauthority: &Path,
    home: &Path,
    theirs: UnixStream,
    stderr: Stdio,
) -> Child {
    Command::new(env!("CARGO_BIN_EXE_jdv-agent"))
        .args(["--session", "test", "--display", display])
        .env("JDV_OPENH264_LIB", "/nonexistent/libopenh264.so")
        .env("XAUTHORITY", xauthority)
        .env("HOME", home)
        .stdin(OwnedFd::from(theirs.try_clone().unwrap()))
        .stdout(OwnedFd::from(theirs))
        .stderr(stderr)
        .spawn()
        .unwrap()
}

/// One message as `(type, body)`.
#[cfg(unix)]
fn read_message(r: &mut impl Read) -> (u16, Vec<u8>) {
    let mut h = [0; HEADER_LEN];
    r.read_exact(&mut h).unwrap();
    let h = Header::decode(&h).unwrap();
    let mut body = vec![0; h.length as usize];
    r.read_exact(&mut body).unwrap();
    (h.message_type, body)
}

#[test]
fn real_binary_refuses_the_no_sign_in_modes_codec_flag() {
    for args in [
        &["--codec", "vp9"][..],
        &["--session", "s", "--display", ":0", "--codec", "vp9"],
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_jdv-agent"))
            .args(args)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        assert!(out.stdout.is_empty());
    }
}

/// A fresh MIT cookie: 128 random bits per server, never a value fixed in the tree.
#[cfg(unix)]
#[test]
fn each_xvfb_gets_a_fresh_cookie() {
    let (a, b) = (fresh_cookie(), fresh_cookie());
    assert_ne!(a, b, "the same cookie twice");
    for c in [a, b] {
        assert!(c.len() == 32 && c.bytes().all(|x| x.is_ascii_hexdigit()));
        assert_ne!(c.trim_start_matches('0'), "", "an all-zero cookie");
    }
}

#[cfg(unix)]
#[test]
fn real_binary_sends_ready_then_layout_report() {
    let Some(xvfb) = start_xvfb("ok") else {
        eprintln!("skipped: could not start Xvfb");
        return;
    };
    let (mut jdvd, theirs) = UnixStream::pair().unwrap();
    let mut child = spawn_agent(
        &xvfb.display,
        &xvfb.auth,
        &xvfb.home,
        theirs,
        Stdio::piped(),
    );
    // Our end of the agent's stderr pipe, then drained on a thread so the agent never blocks.
    let stderr = child.stderr.take().unwrap();
    let our_pipe = std::fs::read_link(format!("/proc/self/fd/{}", stderr.as_raw_fd())).unwrap();
    std::thread::spawn(move || std::io::copy(&mut { stderr }, &mut std::io::sink()));
    let mut child = Kill(child);

    // jdvd's 10 s startup deadline.
    jdvd.set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let (ready_id, ready) = read_message(&mut jdvd);
    let (layout_id, layout) = read_message(&mut jdvd);
    assert_eq!(
        (ready_id, layout_id),
        (0x7F07, 0x7F10),
        "ready, then layout_report"
    );
    let ready = Ready::decode(&ready).unwrap();
    assert_eq!(
        (ready.protocol_version, ready.codecs),
        (1, vec![Codec::Vp9])
    );
    let m = &LayoutReport::decode(&layout).unwrap().monitors[0];
    assert_eq!((m.w, m.h), (320, 200));

    // The agent works in the scratch home, never the caller's (#1201), and makes no storage
    // folder there before a `start` with file transfer on.
    let environ = std::fs::read(format!("/proc/{}/environ", child.0.id())).unwrap();
    let want = format!("HOME={}", xvfb.home.display());
    assert!(
        environ.split(|b| *b == 0).any(|e| e == want.as_bytes()),
        "agent HOME is not {want}"
    );
    assert!(xvfb.home.starts_with(&xvfb.dir));
    assert!(
        !xvfb.home.join("jdv-files").exists(),
        "jdv-files before start"
    );

    // take_socket ran before `ready` (#336 item 5): fd 0 is /dev/null, and fds 1 and 2 both name
    // the stderr pipe, so a stray print or read can't touch the framing.
    let fd = |n: u8| std::fs::read_link(format!("/proc/{}/fd/{n}", child.0.id())).unwrap();
    assert_eq!(fd(0), Path::new("/dev/null"));
    assert!(
        our_pipe.to_string_lossy().starts_with("pipe:"),
        "{our_pipe:?}"
    );
    assert_eq!((fd(1), fd(2)), (our_pipe.clone(), our_pipe));

    // shutdown: the agent exits 0 within 2 s, though its reader is still blocked on the socket.
    let shutdown = encode_message(channel::CONTROL, SHUTDOWN, 0, &[]);
    jdvd.write_all(&shutdown).unwrap();
    let deadline = Instant::now() + Duration::from_secs(2);
    while child.0.try_wait().unwrap().is_none() {
        assert!(Instant::now() < deadline, "no exit within 2 s of shutdown");
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(child.0.wait().unwrap().success());
}

#[cfg(unix)]
#[test]
fn real_binary_with_a_wrong_cookie_exits_with_authorization_required() {
    let Some(xvfb) = start_xvfb("wrong") else {
        eprintln!("skipped: could not start Xvfb");
        return;
    };
    // A fresh cookie filed for another display: the agent finds none for its own and sends no
    // authorization, which the server refuses with "Authorization required" (as seen on a real host). A
    // wrong key for the right display would be refused as "Invalid MIT-MAGIC-COOKIE-1 key" instead.
    let wrong = xvfb.dir.join("wrong");
    assert!(xauth_add(
        &wrong,
        &format!("{}1", xvfb.display),
        &fresh_cookie()
    ));
    let (_jdvd, theirs) = UnixStream::pair().unwrap();
    let mut child = spawn_agent(&xvfb.display, &wrong, &xvfb.home, theirs, Stdio::piped());
    // Drained on a thread, so the agent can never block on a full pipe.
    let mut stderr = child.stderr.take().unwrap();
    let drain = std::thread::spawn(move || {
        let mut s = String::new();
        let _ = stderr.read_to_string(&mut s);
        s
    });
    let mut child = Kill(child);

    let deadline = Instant::now() + Duration::from_secs(10);
    let status = loop {
        if let Some(s) = child.0.try_wait().unwrap() {
            break s;
        }
        assert!(Instant::now() < deadline, "no exit within 10 s");
        std::thread::sleep(Duration::from_millis(20));
    };
    let err = drain.join().unwrap();
    assert!(!status.success(), "stderr: {err}");
    assert!(err.contains("Authorization required"), "stderr: {err}");
}
