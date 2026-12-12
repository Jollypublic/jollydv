use super::*;
use std::io::Read;
use std::os::fd::AsFd;

fn spec(program: &str, args: &[&str]) -> SpawnSpec {
    SpawnSpec {
        program: program.into(),
        args: args.iter().map(|s| s.to_string()).collect(),
        user: "nobody".into(),
        uid: 65534,
        gid: 65534,
        home: "/nonexistent".into(),
        shell: "/usr/sbin/nologin".into(),
        display: ":99".into(),
        xauthority: "/nonexistent/.Xauthority".into(),
        xdg_runtime_dir: "/run/user/65534".into(),
        rust_log: None,
        login_env: Vec::new(),
    }
}

fn login(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
    pairs
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

fn is_root() -> bool {
    unsafe extern "C" {
        fn geteuid() -> c_uint;
    }
    // SAFETY: geteuid has no preconditions.
    unsafe { geteuid() == 0 }
}

#[test]
fn for_user_resolves_root() {
    let s = SpawnSpec::for_user("root").unwrap();
    assert_eq!((s.user.as_str(), s.uid, s.gid), ("root", 0, 0));
    assert_eq!(s.home, "/root");
    assert!(s.program.as_os_str().is_empty() && s.display.is_empty());
}

#[test]
fn for_user_resolves_the_current_user() {
    let Ok(name) = std::env::var("USER") else {
        eprintln!("skipped: USER unset");
        return;
    };
    let s = SpawnSpec::for_user(&name).unwrap();
    // SAFETY: getuid has no preconditions.
    assert_eq!(s.uid, unsafe { getuid() });
    assert!(!s.home.is_empty());
}

#[test]
fn for_user_errors() {
    let e = SpawnSpec::for_user("jdv-no-such-user-xyz").err().unwrap();
    assert_eq!(e.kind(), io::ErrorKind::NotFound);
    let e = SpawnSpec::for_user("a\0b").err().unwrap();
    assert_eq!(e.kind(), io::ErrorKind::InvalidInput);
}

#[test]
fn env_is_exactly_the_fixed_set() {
    let mut s = spec("/bin/true", &[]);
    let keys: Vec<_> = s.env().into_iter().map(|(k, _)| k).collect();
    assert_eq!(
        keys,
        [
            "HOME",
            "USER",
            "LOGNAME",
            "SHELL",
            "PATH",
            "LANG",
            "DISPLAY",
            "XAUTHORITY",
            "XDG_RUNTIME_DIR"
        ]
    );
    s.rust_log = Some("info".into());
    assert_eq!(s.env().last().unwrap().0, "RUST_LOG");
}

#[test]
fn env_with_empty_login_env_is_todays() {
    let s = spec("/bin/true", &[]);
    assert_eq!(
        s.env(),
        login(&[
            ("HOME", "/nonexistent"),
            ("USER", "nobody"),
            ("LOGNAME", "nobody"),
            ("SHELL", "/usr/sbin/nologin"),
            ("PATH", PATH_VALUE),
            ("LANG", LANG_VALUE),
            ("DISPLAY", ":99"),
            ("XAUTHORITY", "/nonexistent/.Xauthority"),
            ("XDG_RUNTIME_DIR", "/run/user/65534"),
        ])
    );
}

#[test]
fn login_env_replaces_path_and_lang_and_follows_the_list() {
    let mut s = spec("/bin/true", &[]);
    s.rust_log = Some("info".into());
    s.login_env = login(&[
        ("XDG_SESSION_ID", "3"),
        ("LANG", "de_DE.UTF-8"),
        ("PATH", "/snap/bin:/usr/bin"),
        ("XDG_CURRENT_DESKTOP", "XFCE"),
    ]);
    let env = s.env();
    let keys: Vec<_> = env.iter().map(|(k, _)| k.as_str()).collect();
    assert_eq!(
        keys,
        [
            "HOME",
            "USER",
            "LOGNAME",
            "SHELL",
            "PATH",
            "LANG",
            "DISPLAY",
            "XAUTHORITY",
            "XDG_RUNTIME_DIR",
            "RUST_LOG",
            "XDG_SESSION_ID",
            "XDG_CURRENT_DESKTOP"
        ]
    );
    assert_eq!(env[4].1, "/snap/bin:/usr/bin");
    assert_eq!(env[5].1, "de_DE.UTF-8");
}

#[test]
fn login_env_never_overrides_the_seven() {
    let s0 = spec("/bin/true", &[]);
    let mut s = s0.clone();
    s.login_env = KEEP
        .iter()
        .map(|k| (k.to_string(), "evil".into()))
        .collect();
    assert_eq!(s.env(), s0.env());
    assert!(!s.env().iter().any(|(_, v)| v == "evil"));
}

#[test]
fn login_env_repeated_name_kept_once() {
    let mut s = spec("/bin/true", &[]);
    s.login_env = login(&[("FOO", "1"), ("PATH", "/a"), ("FOO", "2"), ("PATH", "/b")]);
    let env = s.env();
    let foo: Vec<_> = env.iter().filter(|(k, _)| k == "FOO").collect();
    assert_eq!(foo, [&("FOO".to_string(), "1".to_string())]);
    let path: Vec<_> = env.iter().filter(|(k, _)| k == "PATH").collect();
    assert_eq!(path, [&("PATH".to_string(), "/a".to_string())]);
    assert_eq!(env.len(), 10);
}

#[test]
fn session_id_cannot_escape_the_parent() {
    for bad in ["", "..", "a/b", "../x", "a\0b"] {
        assert!(
            Cgroup::create(Path::new("/nonexistent"), bad).is_err(),
            "{bad:?}"
        );
    }
}

#[test]
fn groups_for_root_start_with_the_given_gid() {
    let g = resolve_groups("root", 0).unwrap();
    assert_eq!(g[0], 0);
}

#[test]
fn spawn_as_user_drops_privilege_and_contains() {
    if !is_root() || !Path::new("/sys/fs/cgroup/cgroup.controllers").exists() {
        eprintln!("skipped: needs root and cgroup v2");
        return;
    }
    let cg = Cgroup::create_under_self("spawn-test").unwrap();
    let (mut rd, wr) = io::pipe().unwrap();
    let null = File::open("/dev/null").unwrap();
    let dup = |f: &dyn AsFd| f.as_fd().try_clone_to_owned().unwrap();
    let script =
        "id -u; id -G; cat /proc/self/cgroup; ls /proc/self/fd | wc -l; pwd; umask; env | sort";
    let stdio = [
        dup(&null),
        wr.as_fd().try_clone_to_owned().unwrap(),
        dup(&null),
    ];
    let mut child = spawn_as_user(&spec("/bin/sh", &["-c", script]), Some(&cg), stdio).unwrap();
    drop(wr);
    let mut out = String::new();
    rd.read_to_string(&mut out).unwrap();
    child.wait().unwrap();
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines[0], "65534");
    assert!(lines[2].ends_with("/session-spawn-test"), "{}", lines[2]);
    // nobody's home, /nonexistent, is missing, so the child starts in /.
    assert_eq!((lines[4], lines[5]), ("/", "0022"));
    assert!(!out.contains("\nHOSTNAME") && !out.contains("\nTERM="));
    assert!(out.contains("XDG_RUNTIME_DIR=/run/user/65534"));
    cg.kill_and_remove().unwrap();
}

/// Runs `pwd; umask` from inside `start` with umask 077, after `enter_home(home)`.
fn pwd_umask_after_enter_home(start: &Path, home: &CStr) -> String {
    let home = home.to_owned();
    let mut cmd = Command::new("/bin/sh");
    cmd.args(["-c", "pwd; umask"]).current_dir(start);
    // SAFETY: the closure is async-signal-safe: umask and chdir syscalls only.
    unsafe {
        cmd.pre_exec(move || {
            umask(0o077);
            enter_home(&home)
        })
    };
    let out = cmd.output().unwrap();
    assert!(out.status.success(), "{out:?}");
    String::from_utf8(out.stdout).unwrap()
}

#[test]
fn a_child_starts_in_its_home_with_umask_022() {
    let base = std::env::temp_dir().join(format!("jdv-home-test-{}", std::process::id()));
    let (start, home) = (base.join("start"), base.join("home"));
    fs::create_dir_all(&start).unwrap();
    fs::create_dir_all(&home).unwrap();
    let home = home.canonicalize().unwrap();
    let chome = CString::new(home.to_str().unwrap()).unwrap();
    let out = pwd_umask_after_enter_home(&start, &chome);
    assert_eq!(out, format!("{}\n0022\n", home.display()));
    let missing = CString::new(base.join("missing").to_str().unwrap()).unwrap();
    assert_eq!(pwd_umask_after_enter_home(&start, &missing), "/\n0022\n");
    fs::remove_dir_all(&base).unwrap();
}

/// SIGHUP, SIGINT and SIGTERM, the worker's signalfd set, as `SigBlk` shows it.
const WORKER_SET: u64 = 0x4003;

/// Runs `f` on a thread of its own whose signal mask is just [`WORKER_SET`].
fn blocked<T: Send>(f: impl FnOnce() -> T + Send) -> T {
    std::thread::scope(|s| {
        s.spawn(|| {
            let mut set = SigSet([0; 16]);
            set.0[0] = WORKER_SET;
            // SAFETY: `set` is a valid sigset_t and no old mask is asked for; it sets this thread's only.
            let r = unsafe { sigprocmask(SIG_SETMASK, &set, std::ptr::null_mut()) };
            assert_eq!(r, 0);
            f()
        })
        .join()
        .unwrap()
    })
}

/// The hex digits of the `SigBlk` line in a `/proc/<pid>/status` text.
fn sigblk(status: &str) -> &str {
    let line = status.lines().find_map(|l| l.strip_prefix("SigBlk:"));
    line.expect("no SigBlk line").trim()
}

#[test]
fn a_child_starts_with_no_signal_blocked() {
    let run = |reset: bool| {
        let mut cmd = Command::new("/bin/cat");
        cmd.arg("/proc/self/status");
        // SAFETY: the closure is async-signal-safe: one sigprocmask call, or nothing.
        unsafe { cmd.pre_exec(move || if reset { reset_signal_mask() } else { Ok(()) }) };
        String::from_utf8(cmd.output().unwrap().stdout).unwrap()
    };
    let (with, without) = blocked(|| (run(true), run(false)));
    assert_eq!(sigblk(&with), "0".repeat(16));
    // The premise: std's `Command` leaves the mask as the spawning thread has it.
    assert_eq!(sigblk(&without), format!("{WORKER_SET:016x}"));
}

#[test]
fn spawn_without_cgroup_stays_in_the_callers() {
    if !is_root() {
        eprintln!("skipped: needs root");
        return;
    }
    let own = fs::read_to_string("/proc/self/cgroup").unwrap();
    let (mut rd, wr) = io::pipe().unwrap();
    let null = File::open("/dev/null").unwrap();
    let dup = |f: &dyn AsFd| f.as_fd().try_clone_to_owned().unwrap();
    let script = "id -u; cat /proc/self/cgroup; grep SigBlk /proc/$$/status";
    let stdio = [dup(&null), dup(&wr), dup(&null)];
    let s = spec("/bin/sh", &["-c", script]);
    let mut child = blocked(|| spawn_as_user(&s, None, stdio)).unwrap();
    drop(wr);
    let mut out = String::new();
    rd.read_to_string(&mut out).unwrap();
    assert!(child.wait().unwrap().success());
    let (uid, rest) = out.split_once('\n').unwrap();
    let (cgroup, sig) = rest.trim_end().rsplit_once('\n').unwrap();
    assert_eq!(uid, "65534");
    assert_eq!(cgroup, own.trim_end());
    assert_eq!(sigblk(sig), "0".repeat(16)); // the shell's own mask: none the parent blocked
}
