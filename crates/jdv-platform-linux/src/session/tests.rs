use super::*;

fn base() -> SpawnSpec {
    SpawnSpec {
        program: "/bin/true".into(),
        args: vec![],
        user: "nobody".into(),
        uid: 65534,
        gid: 65534,
        home: "/nonexistent".into(),
        shell: "/usr/sbin/nologin".into(),
        display: String::new(),
        xauthority: String::new(),
        xdg_runtime_dir: String::new(),
        rust_log: None,
        login_env: Vec::new(),
    }
}

#[test]
fn layout_is_checked() {
    for ok in ["us", "de", "us,de", "us(dvorak)", "ca_fr-legacy"] {
        assert!(valid_layout(ok), "{ok}");
    }
    for bad in ["", "-option", "-", "US", "us de", "us;x", "us\n", "é"] {
        assert!(!valid_layout(bad), "{bad:?}");
    }
}

#[test]
fn environment_uses_session_dir_and_display() {
    let dir = Path::new("/run/jdv/abc");
    let u = with_dir(base(), dir).unwrap();
    let mut u = with_program(u, "/usr/bin/x", &["-layout", "us"]);
    u.display = ":7".into();
    assert_eq!(u.args, ["-layout", "us"]);
    let env: std::collections::HashMap<_, _> = u.env().into_iter().collect();
    assert_eq!(env["XAUTHORITY"], "/run/jdv/abc/xauthority");
    assert_eq!(env["XDG_RUNTIME_DIR"], "/run/jdv/abc/runtime");
    assert_eq!(env["DISPLAY"], ":7");
    assert_eq!(env.len(), 9);
}

#[test]
fn setxkbmap_uses_evdev_rules() {
    let kb = xkb_spec(base(), "us");
    assert_eq!(kb.program, Path::new(SETXKBMAP));
    assert_eq!(
        kb.args,
        ["-rules", "evdev", "-model", "pc105", "-layout", "us"]
    );
}

fn launch_spec(login: Option<Login>) -> LaunchSpec<'static> {
    LaunchSpec {
        user: base(),
        session_id: "s1",
        dir: Path::new("/run/jdv/abc"),
        agent_path: Path::new("/usr/bin/jdv-agent"),
        xkb_layout: "de",
        login,
    }
}

fn pairs(v: &[(&str, &str)]) -> Vec<(String, String)> {
    v.iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

/// local-channel §1's list for `base()` with `display` and `runtime`.
fn listed(display: &str, runtime: &str) -> Vec<(String, String)> {
    pairs(&[
        ("HOME", "/nonexistent"),
        ("USER", "nobody"),
        ("LOGNAME", "nobody"),
        ("SHELL", "/usr/sbin/nologin"),
        ("PATH", "/usr/local/bin:/usr/bin:/bin"),
        ("LANG", "C.UTF-8"),
        ("DISPLAY", display),
        ("XAUTHORITY", "/run/jdv/abc/xauthority"),
        ("XDG_RUNTIME_DIR", runtime),
    ])
}

fn check(s: &SpawnSpec, program: &str, args: &[&str], env: &[(String, String)]) {
    assert_eq!(s.program, Path::new(program));
    assert_eq!(s.args, args);
    assert_eq!(s.env(), env, "{program}");
}

const KB_ARGS: [&str; 6] = ["-rules", "evdev", "-model", "pc105", "-layout", "de"];
const AGENT_ARGS: [&str; 4] = ["--session", "s1", "--display", ":7"];

#[test]
fn programs_without_login_are_as_before() {
    let spec = launch_spec(None);
    let rt = "/run/jdv/abc/runtime";
    assert_eq!(x_user(&spec).unwrap().env(), listed("", rt));
    let [kb, desktop, agent] = programs(&spec, 7).unwrap();
    let env = listed(":7", rt);
    check(&kb, SETXKBMAP, &KB_ARGS, &env);
    let mut with_dirs = env.clone();
    with_dirs.extend(pairs(&[("XDG_CONFIG_DIRS", "/usr/share/jdv/xdg:/etc/xdg")]));
    check(
        &desktop,
        DBUS_RUN_SESSION,
        &["--", "xfce4-session"],
        &with_dirs,
    );
    check(&agent, "/usr/bin/jdv-agent", &AGENT_ARGS, &env);
}

#[test]
fn programs_in_a_login_session() {
    let spec = launch_spec(Some(Login {
        runtime_dir: "/run/user/65534".into(),
        env: pairs(&[
            ("PATH", "/usr/bin:/snap/bin"),
            ("XDG_SESSION_ID", "5"),
            ("XDG_CURRENT_DESKTOP", "GNOME"),
            ("XDG_RUNTIME_DIR", "/elsewhere"),
            ("XDG_CONFIG_DIRS", "/etc/xdg/xdg-x:/etc/xdg"),
        ]),
    }));
    let rt = "/run/user/65534";
    let login = |display: &str| {
        let mut v = listed(display, rt);
        v[4].1 = "/usr/bin:/snap/bin".into();
        v.extend(pairs(&[
            ("XDG_SESSION_ID", "5"),
            ("XDG_CONFIG_DIRS", "/etc/xdg/xdg-x:/etc/xdg"),
            ("XDG_CURRENT_DESKTOP", "XFCE"),
        ]));
        v
    };
    assert_eq!(x_user(&spec).unwrap().env(), login(""));
    let [kb, desktop, agent] = programs(&spec, 7).unwrap();
    check(&kb, SETXKBMAP, &KB_ARGS, &login(":7"));
    let mut want = login(":7");
    want.retain(|(k, _)| k != "XDG_CONFIG_DIRS");
    want.extend(pairs(&[(
        "XDG_CONFIG_DIRS",
        "/usr/share/jdv/xdg:/etc/xdg/xdg-x:/etc/xdg",
    )]));
    check(&desktop, XSESSION, &[XFCE4_SESSION], &want);
    check(&agent, "/usr/bin/jdv-agent", &AGENT_ARGS, &listed(":7", rt));
}

fn is_root() -> bool {
    unsafe extern "C" {
        fn geteuid() -> u32;
    }
    // SAFETY: geteuid has no preconditions.
    unsafe { geteuid() == 0 }
}

/// Full launch with a stand-in agent (`cat` after a stderr line); needs the desktop stack.
#[test]
fn launch_hands_back_channel_and_stderr() {
    use crate::session_files::SessionFiles;
    use std::io::{Read, Write};
    let have = |p: &str| Path::new(p).exists();
    if !is_root()
        || !have("/usr/lib/xorg/Xorg")
        || !have("/etc/X11/jdv-dummy.conf")
        || !have(SETXKBMAP)
        || !have(DBUS_RUN_SESSION)
        || !have("/usr/bin/xfce4-session")
        || !have("/sys/fs/cgroup/cgroup.controllers")
    {
        eprintln!("skipped: needs root, the desktop stack, the installed conf and cgroup v2");
        return;
    }
    let id = "desktop-test";
    let files = SessionFiles::create(id, (65534, 65534)).unwrap();
    let cg = Cgroup::create_under_self(id).unwrap();
    let dir = Path::new("/run/jdv").join(id);
    let agent = dir.join("agent.sh");
    std::fs::write(&agent, "#!/bin/sh\necho hello >&2\nexec /bin/cat\n").unwrap();
    std::fs::set_permissions(&agent, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    let r = Session::launch(
        LaunchSpec {
            user: base(),
            session_id: id,
            dir: &dir,
            agent_path: &agent,
            xkb_layout: "us",
            login: None,
        },
        Some(cg),
    );
    let res = r.map(|(s, mut io)| {
        let mut line = [0u8; 6];
        io.stderr.read_exact(&mut line).unwrap();
        io.channel.write_all(b"ping").unwrap();
        let mut echo = [0u8; 4];
        io.channel.read_exact(&mut echo).unwrap();
        let r = (line, echo);
        s.teardown().unwrap();
        r
    });
    let _ = std::fs::remove_file(&agent);
    files.remove().unwrap();
    let (line, echo) = res.unwrap();
    assert_eq!(&line, b"hello\n");
    assert_eq!(&echo, b"ping");
}

/// Whether `fd` polls readable within `ms`.
fn readable(fd: &OwnedFd, ms: i32) -> bool {
    use crate::xorg::{POLLIN, PollFd, poll};
    use std::os::fd::AsRawFd;
    let mut p = PollFd {
        fd: fd.as_raw_fd(),
        events: POLLIN,
        revents: 0,
    };
    // SAFETY: `p` is one valid pollfd and the count passed is 1.
    let r = unsafe { poll(&mut p, 1, ms) };
    r == 1 && p.revents & POLLIN != 0
}

fn sigkill(pid: u32) {
    unsafe extern "C" {
        fn kill(pid: i32, sig: i32) -> i32;
    }
    // SAFETY: kill takes two integers by value.
    assert_eq!(unsafe { kill(pid as i32, 9) }, 0);
}

#[test]
fn pidfd_is_readable_only_after_exit_and_close_on_exec() {
    unsafe extern "C" {
        fn fcntl(fd: i32, cmd: i32, ...) -> i32;
    }
    use std::os::fd::AsRawFd;
    let mut child = std::process::Command::new("sleep")
        .arg("30")
        .spawn()
        .unwrap();
    let fd = pidfd_open(child.id()).unwrap();
    // SAFETY: F_GETFD (1) takes no argument and reads only the fd's flags.
    let flags = unsafe { fcntl(fd.as_raw_fd(), 1) };
    let running = readable(&fd, 100);
    sigkill(child.id());
    let t = Instant::now();
    let exited = readable(&fd, 2000);
    let took = t.elapsed();
    child.wait().unwrap();
    assert_eq!(flags & 1, 1, "FD_CLOEXEC"); // FD_CLOEXEC = 1
    assert!(!running);
    assert!(exited && took < Duration::from_secs(2));
}

/// The error launch fails closed on; needs no root.
#[test]
fn pidfd_open_fails_for_a_gone_or_bad_pid() {
    let mut child = std::process::Command::new("true").spawn().unwrap();
    let pid = child.id();
    child.wait().unwrap();
    let e = pidfd_open(pid).unwrap_err();
    assert_eq!(e.raw_os_error(), Some(3)); // ESRCH
    let e = pidfd_open(u32::MAX).unwrap_err();
    assert_eq!(e.kind(), io::ErrorKind::InvalidInput);
}

/// The session's Xorg pidfd becomes readable within 2 s of killing Xorg, and not before.
#[test]
fn xorg_exit_is_readable_once_xorg_is_killed() {
    use crate::session_files::SessionFiles;
    let have = |p: &str| Path::new(p).exists();
    if !is_root()
        || !have("/usr/lib/xorg/Xorg")
        || !have("/etc/X11/jdv-dummy.conf")
        || !have(SETXKBMAP)
        || !have(DBUS_RUN_SESSION)
        || !have("/usr/bin/xfce4-session")
        || !have("/sys/fs/cgroup/cgroup.controllers")
    {
        eprintln!("skipped: needs root, the desktop stack, the installed conf and cgroup v2");
        return;
    }
    let id = "xorg-exit-test";
    let files = SessionFiles::create(id, (65534, 65534)).unwrap();
    let cg = Cgroup::create_under_self(id).unwrap();
    let dir = Path::new("/run/jdv").join(id);
    let agent = dir.join("agent.sh");
    std::fs::write(&agent, "#!/bin/sh\nexec /bin/cat\n").unwrap();
    std::fs::set_permissions(&agent, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    let r = Session::launch(
        LaunchSpec {
            user: base(),
            session_id: id,
            dir: &dir,
            agent_path: &agent,
            xkb_layout: "us",
            login: None,
        },
        Some(cg),
    );
    let res = r.map(|(s, _io)| {
        let fd = s.xorg_exit().unwrap();
        let running = readable(&fd, 200);
        sigkill(s.xorg.as_ref().unwrap().pid());
        let t = Instant::now();
        let exited = readable(&fd, 2000);
        let took = t.elapsed();
        s.teardown().unwrap();
        (running, exited, took)
    });
    let _ = std::fs::remove_file(&agent);
    files.remove().unwrap();
    let (running, exited, took) = res.unwrap();
    assert!(!running, "readable while Xorg runs");
    assert!(exited && took < Duration::from_secs(2), "{took:?}");
}

/// A launch in a logind session (no cgroup, a scratch runtime directory, a stand-in
/// agent); each pidfd turns readable within 2 s of killing its program.
#[test]
fn login_launch_pidfds_are_readable_once_each_program_is_killed() {
    use crate::session_files::SessionFiles;
    use std::os::unix::fs::PermissionsExt;
    let have = |p: &str| Path::new(p).exists();
    if !is_root()
        || !have("/usr/lib/xorg/Xorg")
        || !have("/etc/X11/jdv-dummy.conf")
        || !have(SETXKBMAP)
        || !have(XSESSION)
        || !have(XFCE4_SESSION)
    {
        eprintln!("skipped: needs root, the desktop stack, Xsession and the installed conf");
        return;
    }
    let id = "login-test";
    let files = SessionFiles::create(id, (65534, 65534)).unwrap();
    let dir = Path::new("/run/jdv").join(id);
    let agent = dir.join("agent.sh");
    std::fs::write(&agent, "#!/bin/sh\nexec /bin/cat\n").unwrap();
    std::fs::set_permissions(&agent, PermissionsExt::from_mode(0o755)).unwrap();
    let rt = std::env::temp_dir().join(format!("jdv-login-rt-{}", std::process::id()));
    std::fs::create_dir(&rt).unwrap();
    std::os::unix::fs::chown(&rt, Some(65534), Some(65534)).unwrap();
    std::fs::set_permissions(&rt, PermissionsExt::from_mode(0o700)).unwrap();
    let login = Login {
        runtime_dir: rt.to_str().unwrap().into(),
        env: Vec::new(),
    };
    let r = Session::launch(
        LaunchSpec {
            user: base(),
            session_id: id,
            dir: &dir,
            agent_path: &agent,
            xkb_layout: "us",
            login: Some(login),
        },
        None,
    );
    let res = r.map(|(s, _io)| {
        let fds = s.pidfds().unwrap();
        let running = readable(&fds.agent, 200);
        let pids = [
            (&fds.agent, s.agent_pid().unwrap()),
            (&fds.desktop, s.desktop.as_ref().unwrap().id()),
            (&fds.xorg, s.xorg.as_ref().unwrap().pid()),
        ];
        let took: Vec<_> = pids
            .into_iter()
            .map(|(fd, pid)| {
                sigkill(pid);
                let t = Instant::now();
                readable(fd, 2000).then(|| t.elapsed())
            })
            .collect();
        s.teardown().unwrap();
        (running, took)
    });
    let _ = std::fs::remove_file(&agent);
    let _ = std::fs::remove_dir_all(&rt);
    files.remove().unwrap();
    let (running, took) = res.unwrap();
    assert!(!running, "readable while the agent runs");
    for (name, t) in ["agent", "desktop", "xorg"].iter().zip(took) {
        assert!(
            t.is_some_and(|t| t < Duration::from_secs(2)),
            "{name}: {t:?}"
        );
    }
}

/// `<NAME> = code;` lines of `xkbcomp -xkb` output (aliases and indicators don't match).
fn keycode(xkb: &str, name: &str) -> Option<u32> {
    xkb.lines().find_map(|l| {
        let (k, v) = l.trim().split_once('=')?;
        if k.trim() != name {
            return None;
        }
        v.trim().trim_end_matches(';').trim().parse().ok()
    })
}

#[test]
fn keycode_parses_xkbcomp_lines() {
    let x = "    <UP>                 = 111;\n    alias <PRSC> = <SYRQ>;\n\t<PRSC> = 107;\n";
    assert_eq!(keycode(x, "<UP>"), Some(111));
    assert_eq!(keycode(x, "<PRSC>"), Some(107));
    assert_eq!(keycode(x, "<DOWN>"), None);
}

/// On the session's Xorg the keymap uses evdev keycodes, as jdv-input sends them.
#[test]
fn xorg_keymap_uses_evdev_keycodes() {
    use crate::session_files::SessionFiles;
    use std::process::Command;
    let have = |p: &str| Path::new(p).exists();
    if !is_root()
        || !have("/usr/lib/xorg/Xorg")
        || !have("/etc/X11/jdv-dummy.conf")
        || !have(SETXKBMAP)
        || !have("/usr/bin/xkbcomp")
        || !have("/sys/fs/cgroup/cgroup.controllers")
    {
        eprintln!(
            "skipped: needs root, Xorg, the installed conf, setxkbmap, xkbcomp and cgroup v2"
        );
        return;
    }
    let id = "xkb-test";
    let files = SessionFiles::create(id, (65534, 65534)).unwrap();
    let cg = Cgroup::create_under_self(id).unwrap();
    let dir = Path::new("/run/jdv").join(id);
    let user = with_dir(base(), &dir).unwrap();
    let xauth = user.xauthority.clone();
    let x = Xorg::start(
        user.clone(),
        Some(&cg),
        Path::new(&xauth),
        &dir.join("xorg.log"),
    );
    let out = x.as_ref().map_err(|e| e.to_string()).map(|x| {
        let disp = format!(":{}", x.display());
        let run = |prog: &str, args: &[String]| {
            Command::new(prog)
                .args(args)
                .env_clear()
                .env("DISPLAY", &disp)
                .env("XAUTHORITY", &xauth)
                .output()
                .map_err(|e| e.to_string())
        };
        let kb = run(SETXKBMAP, &xkb_spec(user.clone(), "us").args)?;
        if !kb.status.success() {
            return Err(format!("setxkbmap: {kb:?}"));
        }
        let args = ["-xkb".to_string(), disp.clone(), "-".to_string()];
        let o = run("/usr/bin/xkbcomp", &args)?;
        Ok(String::from_utf8_lossy(&o.stdout).into_owned())
    });
    drop(x);
    cg.kill_and_remove().unwrap();
    files.remove().unwrap();
    let xkb = out.unwrap().unwrap();
    assert_eq!(keycode(&xkb, "<UP>"), Some(111));
    assert_eq!(keycode(&xkb, "<PRSC>"), Some(107));
}
