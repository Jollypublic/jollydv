//! `jdv-session-worker` in a real logind session for jdvtest, with
//! `--rhost 127.0.0.1` and a stand-in agent (`cat`). Root only; skipped as below, and inside a logind session
//! (pam_systemd makes no nested one).
#![cfg(target_os = "linux")]

use jdv_platform_linux::session_files::SessionFiles;
use jdv_platform_linux::session_worker_args as checks;
use jdv_platform_linux::session_worker_client::{End, SessionWorkerClient, SessionWorkerSpec};
use jdv_platform_linux::spawn::SpawnSpec;
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};
use std::{fs, thread};

const WORKER: &str = env!("CARGO_BIN_EXE_jdv-session-worker");
const TEN: Duration = Duration::from_secs(10);
const LOGINCTL: &str = "/usr/bin/loginctl";

unsafe extern "C" {
    fn geteuid() -> u32;
    fn kill(pid: i32, sig: i32) -> i32;
}

/// The file, trimmed; empty if unreadable.
fn read(path: String) -> String {
    fs::read_to_string(path).unwrap_or_default().trim().into()
}

/// `pid`'s blocked signals, from the `SigBlk` line of its status.
fn sigblk(pid: &str) -> u64 {
    let status = read(format!("/proc/{pid}/status"));
    let hex = status.lines().find_map(|l| l.strip_prefix("SigBlk:"));
    u64::from_str_radix(hex.unwrap_or_else(|| panic!("{pid}: no SigBlk")).trim(), 16).unwrap()
}

/// `loginctl show-session`'s output; empty once logind no longer knows the session.
fn show(id: &str) -> String {
    let o = Command::new(LOGINCTL).args(["show-session", id]).output();
    String::from_utf8_lossy(&o.unwrap().stdout).into_owned()
}

fn within(limit: Duration, done: impl Fn() -> bool) -> bool {
    let end = Instant::now() + limit;
    while !done() && Instant::now() < end {
        thread::sleep(Duration::from_millis(50));
    }
    done()
}

/// One session, ended by `sig` to `target` (the worker, or its child of that name; `desktop` is the child that
/// is neither Xorg nor the agent) or, for `stop`, by closing the control pipe; it must end with `want`.
fn one(user: &SpawnSpec, target: &str, sig: i32, want: End) {
    let sid = format!("worker-{target}");
    let files = SessionFiles::create(&sid, (user.uid, user.gid)).unwrap();
    let agent_path = Path::new("/run/jdv").join(&sid).join("agent.sh");
    fs::write(&agent_path, "#!/bin/sh\nexec /bin/cat\n").unwrap();
    fs::set_permissions(&agent_path, fs::Permissions::from_mode(0o755)).unwrap();
    let spec = SessionWorkerSpec {
        path: WORKER.into(),
        session_id: sid,
        user: "jdvtest".into(),
        uid: user.uid,
        rhost: "127.0.0.1".parse().unwrap(),
        agent_path: agent_path.clone(),
        xkb_layout: "us".into(),
        allow_root: false,
        open_timeout: Duration::from_secs(30),
        stop_timeout: TEN,
    };
    let (c, status, io) = SessionWorkerClient::spawn(&spec).unwrap();
    // The worker is this thread's only child; its scope names the logind session.
    let pid: u32 = read("/proc/thread-self/children".into()).parse().unwrap();
    let cgroup = read(format!("/proc/{pid}/cgroup"));
    let lid = &cgroup[cgroup.rfind("/session-").unwrap() + 9..cgroup.len() - 6]; // ….scope
    let (props, uid) = (show(lid), user.uid);
    for p in format!("Class=user Type=x11 Remote=yes Service=jdv Leader={pid}").split(' ') {
        assert!(props.lines().any(|l| l == p), "{p} not in {props}");
    }
    assert_eq!(read(format!("/proc/{pid}/loginuid")), uid.to_string());
    // The agent, launched last, echoes on the channel jdvd handed over as fds 3 and 4.
    let mut ch = &io.channel;
    ch.set_read_timeout(Some(TEN)).unwrap();
    ch.write_all(b"ping").unwrap();
    ch.read_exact(&mut [0u8; 4]).unwrap();
    let kids = read(format!("/proc/{pid}/task/{pid}/children")); // Xorg, the desktop, cat
    let comm = |k: &&str| read(format!("/proc/{k}/comm"));
    // None of the worker's SIGHUP, SIGINT and SIGTERM stays blocked in its children; the
    // agent blocks nothing, and Xorg and the desktop may block others themselves.
    for k in kids.split_whitespace() {
        let (name, mask) = (comm(&k), sigblk(k));
        let want = if name == "cat" { u64::MAX } else { 0x4003 };
        assert_eq!(mask & want, 0, "{target}: {name} blocks {mask:#x}");
    }
    let is = |c: String| c == target || target == "desktop" && c != "Xorg" && c != "cat";
    let child = kids.split_whitespace().find(|k| is(comm(k)));
    let victim = match target {
        "worker" => Some(pid as i32),
        _ => child.map(|k| k.parse().unwrap()),
    };
    let (tx, rx) = std::sync::mpsc::channel();
    thread::spawn(move || tx.send(status.ended()));
    let (t, mut client) = (Instant::now(), Some(c));
    match victim {
        // SAFETY: kill takes two integers by value.
        Some(p) => assert_eq!(unsafe { kill(p, sig) }, 0),
        None => client.take().unwrap().stop().unwrap(), // closes fd 0, waits, sweeps
    }
    let limit = Duration::from_secs(if want == End::Desktop { 2 } else { 10 });
    assert_eq!(rx.recv_timeout(limit), Ok(want), "{target}"); // a desktop exit is seen within 2 s
    if let Some(c) = client {
        let zombie = || read(format!("/proc/{pid}/stat")).contains(") Z "); // exited, unreaped
        assert!(within(TEN.saturating_sub(t.elapsed()), zombie), "{target}");
        c.stop().unwrap(); // reaps and sweeps
    }
    assert!(t.elapsed() < TEN, "{target}: {:?}", t.elapsed());
    let scope = format!("/sys/fs/cgroup/user.slice/user-{uid}.slice/session-{lid}.scope");
    let gone = || show(lid).is_empty() && !Path::new(&scope).exists();
    assert!(within(TEN, gone), "{target}: {scope}");
    // agent.sh is this test's own file; SessionFiles removes only the ones it made, then the directory
    fs::remove_file(&agent_path).unwrap();
    files.remove().unwrap();
}

/// A `--uid` other than the user's own is refused with exit status 2, before PAM and
/// before the root check. Needs no root; skipped if `USER` is unset.
#[test]
fn the_worker_refuses_another_uid_before_pam() {
    let Some(name) = std::env::var_os("USER") else {
        return eprintln!("skipped: USER is unset");
    };
    let name = name.into_string().unwrap();
    let uid = SpawnSpec::for_user(&name).unwrap().uid;
    let other = (uid + 1).to_string();
    let argv = [
        "--session",
        "other-uid",
        "--user",
        &name,
        "--uid",
        &other,
        "--rhost",
        "127.0.0.1",
        "--agent-path",
        "/bin/cat",
        "--xkb-layout",
        "us",
    ];
    let out = Command::new(WORKER).args(argv).output().unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "{err}");
    let want = checks::same_account(uid, uid + 1).unwrap_err().to_string();
    assert!(err.contains(&want), "{err}");
    assert!(!err.contains("not running as root"), "{err}");
}

#[test]
fn the_worker_runs_a_login_session_and_reports_each_end() {
    let mut logind = Command::new("/usr/bin/systemctl");
    let logind = logind.args(["is-active", "-q", "systemd-logind"]).status();
    let pam = read("/etc/pam.d/jdv".into()).contains("pam_systemd.so");
    let stack =
        "/usr/lib/xorg/Xorg /etc/X11/jdv-dummy.conf /etc/X11/Xsession /usr/bin/xfce4-session";
    let stack = stack.split(' ').all(|p| Path::new(p).exists());
    let user = SpawnSpec::for_user("jdvtest");
    let nested = read("/proc/self/cgroup".into()).contains("/session-");
    // SAFETY: geteuid has no preconditions.
    let root = unsafe { geteuid() } == 0;
    if !root || !logind.is_ok_and(|s| s.success()) || !pam || !stack || nested || user.is_err() {
        let line =
            "needs root, logind, pam_systemd in /etc/pam.d/jdv, user jdvtest, the desktop stack";
        return eprintln!("skipped: {line} and no enclosing logind session");
    }
    // One at a time: one session per user, as in jdvd.
    for (target, sig, want) in [
        ("desktop", 9, End::Desktop),
        ("Xorg", 9, End::Xorg),
        ("cat", 9, End::Agent),
        ("stop", 0, End::Stop),
        ("worker", 15, End::Signal),
    ] {
        one(user.as_ref().unwrap(), target, sig, want);
    }
}
