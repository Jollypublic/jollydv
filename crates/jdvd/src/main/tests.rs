use super::*;
use std::path::Path;
use std::time::Duration;

#[test]
fn help_credits_cisco_under_openh264_path() {
    let lines: Vec<&str> = HELP.lines().collect();
    let i = lines
        .iter()
        .position(|l| l.trim_start().starts_with("--openh264-path"))
        .unwrap();
    let line = lines[i + 1];
    assert_eq!(
        line.trim(),
        "OpenH264 Video Codec provided by Cisco Systems, Inc."
    );
    assert!(line.starts_with(&" ".repeat(26)));
    assert!(!line.split_whitespace().any(|w| w.starts_with("--")));
}

/// #2279: on Windows the default is the installer's `openh264.dll` beside jdvd, in the flags and in the help; the
/// Linux default and help are unchanged.
#[test]
fn openh264_default_is_the_platforms_own() {
    let exe = Path::new("/opt/jdv/jdvd.exe");
    let dll = default_openh264(exe, true);
    assert_eq!(dll, PathBuf::from("/opt/jdv/openh264.dll"));
    let so = default_openh264(exe, false);
    assert_eq!(so, PathBuf::from("/usr/lib/jdv/libopenh264.so"));
    let line = |help: String| {
        let l = help.lines().find(|l| l.contains("--openh264-path"));
        l.unwrap().to_owned()
    };
    let win = line(help_for(true));
    assert!(
        win.ends_with(" (default: openh264.dll next to jdvd)"),
        "{win}"
    );
    assert!(!win.contains("/usr/lib"), "{win}");
    let linux = line(help_for(false));
    assert!(linux.ends_with(" (default: /usr/lib/jdv/libopenh264.so)"));
}

fn strings(a: &[&str]) -> Vec<String> {
    a.iter().map(|s| s.to_string()).collect()
}

#[test]
fn selftest_is_taken_only_as_the_first_argument() {
    let (yes, rest) = selftest_args(strings(&["selftest", "--agent-path", "x"]));
    assert!(yes);
    assert_eq!(rest, ["--agent-path", "x"]);
    let o = parse(rest).unwrap().unwrap();
    assert_eq!(o.cfg.agent_path, PathBuf::from("x"));
    let (no, all) = selftest_args(strings(&["--agent-path", "x", "selftest"]));
    assert!(!no);
    assert_eq!(all, ["--agent-path", "x", "selftest"]);
}

#[test]
fn the_selftest_account_is_taken_out_of_the_flags() {
    let args = strings(&["--agent-path", "x", "--selftest-account", "jdvtest"]);
    let (name, rest) = selftest_account(args).unwrap();
    assert_eq!(name.as_deref(), Some("jdvtest"));
    assert_eq!(rest, ["--agent-path", "x"]);
    let (name, rest) = selftest_account(strings(&["--agent-path", "x"])).unwrap();
    assert_eq!((name, rest), (None, strings(&["--agent-path", "x"])));
    let e = selftest_account(strings(&["--selftest-account"])).unwrap_err();
    assert_eq!(e, "--selftest-account needs a value");
    // Outside the selftest the flag is unknown.
    let e = p(&["--selftest-account", "jdvtest"]).err();
    assert_eq!(
        e.as_deref(),
        Some("unknown flag --selftest-account (see --help)")
    );
    assert!(help_for(true).contains("\n  --selftest-account NAME\n"));
    let (yes, rest) = selftest_switch(strings(&["--selftest-signout", "-x"]), "--selftest-signout");
    assert_eq!((yes, rest), (true, strings(&["-x"])));
    assert!(help_for(true).contains("\n  --selftest-signout      with selftest: "));
    let (yes, rest) = selftest_switch(strings(&["--kill-self", "-x"]), "--kill-self");
    assert_eq!((yes, rest), (true, strings(&["-x"])));
}

/// `jdvd.exe selftest secure [flags]`: `secure` names the run only right after `selftest`.
#[test]
fn secure_is_taken_only_right_after_selftest() {
    let (yes, rest) = selftest_args(strings(&["selftest", "secure", "--agent-path", "x"]));
    assert!(yes);
    let (secure, rest) = selftest_secure(rest).unwrap();
    assert!(secure);
    assert_eq!(rest, ["--agent-path", "x"]);
    // Anywhere else it is not the run's name, and the parser refuses it.
    let (secure, rest) = selftest_secure(strings(&["--agent-path", "x", "secure"])).unwrap();
    assert!(!secure);
    assert_eq!(rest, ["--agent-path", "x", "secure"]);
    assert!(p(&["--agent-path", "x", "secure"]).is_err());
    // The account is the `secure` run's too (its `unlock` types the password); the default run's own flags
    // are not.
    let (secure, rest) = selftest_secure(strings(&["secure", "--selftest-account", "u"])).unwrap();
    assert_eq!(
        (secure, rest),
        (true, strings(&["--selftest-account", "u"]))
    );
    for flag in ["--selftest-signout", "--kill-self"] {
        let e = selftest_secure(strings(&["secure", "-x", flag])).unwrap_err();
        assert_eq!(
            e,
            format!("selftest secure: {flag} is the default run's alone")
        );
        assert!(!selftest_secure(strings(&[flag])).unwrap().0);
    }
}

/// `--only LIST` is the `secure` run's alone; its names are checked by `windows::selftest::only`.
#[test]
fn only_is_taken_out_of_the_secure_runs_flags() {
    let args = strings(&["--only", "desktop-switch", "--agent-path", "x"]);
    let (list, rest) = selftest_only(args, true).unwrap();
    assert_eq!(list.as_deref(), Some("desktop-switch"));
    assert_eq!(rest, ["--agent-path", "x"]);
    let (list, rest) = selftest_only(strings(&["-x"]), true).unwrap();
    assert_eq!((list, rest), (None, strings(&["-x"])));
    let e = selftest_only(strings(&["--only"]), true).unwrap_err();
    assert_eq!(e, "--only needs a list of lines");
    let e = selftest_only(strings(&["--only", "console"]), false).unwrap_err();
    assert_eq!(e, "--only is the secure run's alone");
    assert!(p(&["--only", "console"]).is_err());
}

#[test]
fn the_selftest_exits_before_a_data_directory_is_touched() {
    let src =
        std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("src/main.rs")).unwrap();
    let after = src.split("async fn main()").nth(1).unwrap();
    let text = after.split("\n}\n").next().unwrap();
    let selftest = text
        .find("windows::selftest::main(")
        .expect("main runs the selftest");
    let data = text
        .find("data_dirs(")
        .expect("main reads the data directory");
    assert!(selftest < data);
}

/// The refusal to serve beyond loopback on the built-in certificate comes before a data directory, and so
/// the TLS directory, is touched, and before the server runs.
#[test]
fn the_exposure_refusal_comes_before_a_data_directory_is_touched() {
    let src =
        std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("src/main.rs")).unwrap();
    let after = src.split("async fn main()").nth(1).unwrap();
    let text = after.split("\n}\n").next().unwrap();
    let at = |what: &str| {
        text.find(what)
            .unwrap_or_else(|| panic!("main has no {what}"))
    };
    let refusal = at("tls::exposure_refusal(");
    assert!(refusal < at("data_dirs("));
    assert!(refusal < at("server::run("));
}

fn p(a: &[&str]) -> Result<Option<Opts>, String> {
    parse(a.iter().map(|s| s.to_string()))
}

#[test]
fn each_flag_has_its_default() {
    let o = p(&[]).unwrap().unwrap();
    let exe = std::env::current_exe().unwrap();
    let named = |name: &str| format!("{name}{EXE_SUFFIX}");
    assert_eq!(o.cfg.agent_path, exe.with_file_name(named("jdv-agent")));
    assert_eq!(o.layout, "us");
    #[cfg(all(feature = "no-sign-in", unix))]
    assert!(!o.no_sign_in);
    let l = &o.cfg.lifecycle;
    assert_eq!(
        (l.max_bitrate_bps, l.max_fps, l.idle_timeout),
        (10_000_000, 30, None)
    );
    assert_eq!(o.cfg.tls_cert, None);
    #[cfg(not(windows))]
    assert_eq!(
        o.cfg.openh264_path,
        PathBuf::from("/usr/lib/jdv/libopenh264.so")
    );
    // #2279: the installed library beside jdvd.exe, not the Linux path.
    #[cfg(windows)]
    assert_eq!(o.cfg.openh264_path, exe.with_file_name("openh264.dll"));
    assert_eq!(o.cfg.web_dir, PathBuf::from("web/dist"));
    assert!(!o.cfg.allow_root, "root is refused by default");
    // Beside the binary /proc/self/exe names; elsewhere, `current_exe`'s.
    #[cfg(target_os = "linux")]
    let proc_exe = std::fs::read_link("/proc/self/exe").unwrap();
    #[cfg(not(target_os = "linux"))]
    let proc_exe = exe;
    let worker = named("jdv-session-worker");
    assert_eq!(o.worker, proc_exe.with_file_name(worker));
    let o = p(&["--session-worker-path", "/w"]).unwrap().unwrap();
    assert_eq!(o.worker, PathBuf::from("/w"));
}

/// #1767: a Windows default ends in `.exe`, which the launch's application name must carry.
#[test]
fn a_default_binary_carries_the_targets_suffix() {
    let exe = Path::new("/opt/jdv/jdvd.exe");
    let agent = beside(exe, "jdv-agent", ".exe");
    assert_eq!(agent, Path::new("/opt/jdv/jdv-agent.exe"));
    let worker = beside(exe, "jdv-session-worker", ".exe");
    assert_eq!(worker, Path::new("/opt/jdv/jdv-session-worker.exe"));
    let bare = beside(exe, "jdv-agent", "");
    assert_eq!(bare, Path::new("/opt/jdv/jdv-agent"));
}

/// Only a root-owned regular file that root alone may write.
#[cfg(unix)]
#[test]
fn the_session_worker_is_refused_unless_root_alone_may_write_it() {
    assert_eq!(refusal(true, 0, 0o100755), None);
    assert_eq!(refusal(true, 0, 0o100700), None);
    assert_eq!(refusal(false, 0, 0o040755), Some("not a regular file"));
    assert_eq!(refusal(true, 1000, 0o100755), Some("not owned by root"));
    for mode in [0o100775, 0o100757, 0o100777] {
        assert_eq!(refusal(true, 0, mode), Some("writable by others than root"));
    }
    // A missing file, then a directory and a symlink (not followed) on disk.
    assert!(worker_refusal(Path::new("/nonexistent/jdv-session-worker")).is_some());
    for p in ["/", "/proc/self/exe"].map(Path::new) {
        assert_eq!(worker_refusal(p).as_deref(), Some("not a regular file"));
    }
}

/// #1149: the agent's path must be absolute and root alone may change what it names.
#[cfg(unix)]
#[test]
fn the_agent_is_refused_unless_root_alone_may_change_it() {
    use std::os::unix::fs::MetadataExt;
    let why = |p: &str| agent_refusal(Path::new(p)).unwrap_or_else(|| panic!("{p} accepted"));
    assert_eq!(why("jdv-agent"), "jdv-agent: not an absolute path");
    assert_eq!(why("/"), "/: not a regular file");
    // In a user namespace that maps root away (a sandboxed test run), `/` itself isn't root's.
    if std::fs::metadata("/").unwrap().uid() != 0 {
        eprintln!("root's files show as another uid here: only refusals checked");
        for p in ["/nonexistent/jdv-agent", "/proc/self/exe", "/usr/bin/env"] {
            assert!(why(p).starts_with("/: owned by uid "), "{p}");
        }
        return;
    }
    let missing = why("/nonexistent/jdv-agent");
    assert!(missing.starts_with("/nonexistent: "), "{missing}");
    // /proc/self is a symlink, followed; exe is one too, refused as the last name.
    assert!(why("/proc/self/exe").starts_with("/proc/"));
    assert_eq!(agent_refusal(Path::new("/usr/bin/env")), None);
}

/// Needs root, for files only root owns; under /run, since a temp directory isn't
/// root's alone to write.
#[cfg(unix)]
#[test]
fn the_agent_walk_checks_every_directory_and_symlink_target() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    if !rustix::process::geteuid().is_root() {
        eprintln!("skipped: needs root");
        return;
    }
    let base = PathBuf::from(format!("/run/jdvd-test-{}", std::process::id()));
    // A base a killed run left; then the guard removes this run's, a failed assertion too.
    let _ = std::fs::remove_dir_all(&base);
    struct Cleanup(PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let _cleanup = Cleanup(base.clone());
    let mode = |p: &Path, m| std::fs::set_permissions(p, PermissionsExt::from_mode(m)).unwrap();
    let dir = |p: &str, m| {
        let p = base.join(p);
        std::fs::create_dir(&p).unwrap();
        mode(&p, m);
    };
    let file = |p: &str, m| {
        let p = base.join(p);
        std::fs::write(&p, b"").unwrap();
        mode(&p, m);
    };
    dir("", 0o755);
    dir("open", 0o777);
    file("open/agent", 0o755);
    dir("ok", 0o755);
    file("ok/agent", 0o755);
    file("ok/loose", 0o775);
    dir("open/sub", 0o755);
    file("open/sub/agent", 0o755);
    symlink("../open/sub", base.join("ok/link")).unwrap();
    dir("v1", 0o755);
    file("v1/agent", 0o755);
    symlink(base.join("v1"), base.join("ok/current")).unwrap();
    // Each link's target is walked from its own directory, so the 0777 directory
    // the chain passes through is refused, though the path as given and its canonical form
    // (`good2/agent`) pass.
    dir("good", 0o755);
    dir("bad0777", 0o777);
    dir("good2", 0o755);
    file("good2/agent", 0o755);
    symlink("../bad0777/l2", base.join("good/l1")).unwrap();
    symlink("../good2", base.join("bad0777/l2")).unwrap();
    // Two links naming each other; then `chain/l1` .. `chain/l41`, each naming the next and
    // the last `t`: 41 hops from `l1`, 40 from `l2`.
    dir("loop", 0o755);
    symlink("b", base.join("loop/a")).unwrap();
    symlink("a", base.join("loop/b")).unwrap();
    dir("chain", 0o755);
    dir("chain/t", 0o755);
    file("chain/t/agent", 0o755);
    for i in 1..=41 {
        let to = if i == 41 {
            "t".into()
        } else {
            format!("l{}", i + 1)
        };
        symlink(to, base.join(format!("chain/l{i}"))).unwrap();
    }
    let paths = [
        "open/agent",
        "ok/loose",
        "ok/link/agent",
        "ok/agent",
        "ok/current/agent",
        "good/l1/agent",
        "loop/a/agent",
        "chain/l2/agent",
        "chain/l1/agent",
    ];
    let got = paths.map(|p| agent_refusal(&base.join(p)));
    let bad = |p: &str| {
        Some(format!(
            "{}/{p}: writable by group or others",
            base.display()
        ))
    };
    let looped = |p: &str| Some(format!("{}/{p}: too many symlinks", base.display()));
    let want = [
        bad("open"),
        bad("ok/loose"),
        bad("open"),
        None,
        None,
        bad("bad0777"),
        looped("loop/a/agent"),
        None,
        looped("chain/l1/agent"),
    ];
    assert_eq!(got, want);
    let canon = std::fs::canonicalize(base.join("good/l1/agent")).unwrap();
    assert_eq!(canon, base.join("good2/agent"));
    // The kernel's own walk agrees on each count.
    assert!(std::fs::metadata(base.join("chain/l2/agent")).is_ok());
    let eloop = Some(rustix::io::Errno::LOOP.raw_os_error());
    for p in ["loop/a/agent", "chain/l1/agent"] {
        let e = std::fs::metadata(base.join(p)).unwrap_err();
        assert_eq!(e.raw_os_error(), eloop, "{p}");
    }
}

#[test]
fn values_land_in_the_configs() {
    let args = "--agent-path /a --xkb-layout de --max-bitrate-bps 5 --max-fps 15 \
        --idle-timeout-s 60 --tls-cert c --tls-key k --openh264-path /o --web-dir /w --allow-root";
    let o = parse(args.split_whitespace().map(String::from))
        .unwrap()
        .unwrap();
    assert_eq!(o.layout, "de");
    assert!(o.cfg.allow_root);
    let c = o.cfg;
    assert_eq!(c.agent_path, PathBuf::from("/a"));
    let l = c.lifecycle;
    let idle = Some(Duration::from_secs(60));
    assert_eq!(
        (l.max_bitrate_bps, l.max_fps, l.idle_timeout),
        (5, 15, idle)
    );
    assert_eq!(c.tls_cert, Some(("c".into(), "k".into())));
    assert_eq!((c.openh264_path, c.web_dir), ("/o".into(), "/w".into()));
}

/// With no `--listen`: the IPv4 and the IPv6 loopback address on port 8443, marked as the default.
#[test]
fn listen_defaults_to_the_two_loopback_addresses() {
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
    let c = p(&[]).unwrap().unwrap().cfg;
    let v4 = SocketAddr::from((Ipv4Addr::LOCALHOST, 8443));
    assert_eq!(c.listen, [v4, (Ipv6Addr::LOCALHOST, 8443).into()]);
    assert!(!c.listen_given);
}

/// Each `--listen` adds its address, in the order given; an IPv6 address is in brackets.
#[test]
fn listen_flags_give_their_addresses_in_order() {
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
    let v6 = SocketAddr::from((Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1), 443));
    let v4 = SocketAddr::from((Ipv4Addr::new(192, 0, 2, 7), 8443));
    assert!(v6.to_string().starts_with('['), "{v6}");
    let (a, b) = (v6.to_string(), v4.to_string());
    let c = p(&["--listen", &a, "--listen", &b]).unwrap().unwrap().cfg;
    assert_eq!(c.listen, [v6, v4]);
    assert!(c.listen_given);
}

/// A `--listen` value with no port, a name, an unbracketed IPv6 address or nothing at all is an error
/// that names the flag and the value.
#[test]
fn a_listen_value_that_is_not_an_address_and_port_is_refused() {
    let bare_v6 = format!("{}:8443", std::net::Ipv6Addr::LOCALHOST);
    for bad in ["127.0.0.1", "localhost:8443", "", ":8443", &bare_v6] {
        let e = p(&["--listen", bad]).err();
        let e = e.unwrap_or_else(|| panic!("{bad:?} accepted"));
        assert!(e.starts_with("--listen: "), "{e}");
        assert!(e.contains(&format!("{bad:?}")), "{e}");
    }
    let e = p(&["--listen"]).err().expect("accepted");
    assert_eq!(e, "--listen needs a value");
}

/// The same `--listen` address twice is refused, naming the value: its second bind could only fail. The
/// wildcard address of one family is not a repeat of the other's.
#[test]
fn a_repeated_listen_address_is_refused() {
    let twice = ["127.0.0.1:8443", "0.0.0.0:8443", "127.0.0.1:8443"];
    let args = twice.map(|a| ["--listen", a]).concat();
    let e = p(&args).err().expect("accepted");
    assert_eq!(e, "--listen: \"127.0.0.1:8443\" is given twice");
    let any6 = format!("[{}]:8443", std::net::Ipv6Addr::UNSPECIFIED);
    let both = p(&["--listen", "0.0.0.0:8443", "--listen", &any6]);
    assert_eq!(both.unwrap().unwrap().cfg.listen.len(), 2);
}

/// Each `--trusted-source` adds a range or an address; none gives the empty set; `--help` lists it.
#[test]
fn trusted_source_flags_build_the_set() {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    let v4 = Ipv4Addr::new(192, 0, 2, 0);
    let v6 = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
    let (a, b) = (format!("{v4}/24"), v6.to_string());
    let c = p(&["--trusted-source", &a, "--trusted-source", &b]).unwrap();
    let t = c.unwrap().cfg.trusted;
    assert_eq!(t.len(), 2);
    assert!(t.contains(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 200))));
    assert!(t.contains(IpAddr::V6(v6)));
    assert!(!t.contains(IpAddr::V4(Ipv4Addr::new(192, 0, 3, 1))));
    assert!(p(&[]).unwrap().unwrap().cfg.trusted.is_empty());
    assert!(help().contains("  --trusted-source CIDR "), "{}", help());
}

/// With neither flag the allowed group is jdv-users; each `--allow-group` names one more; `--allow-all-accounts`
/// lifts the rule and is refused together with `--allow-group`; `--help` lists both.
#[cfg(unix)]
#[test]
fn allow_group_flags() {
    let groups = |a: &[&str]| p(a).unwrap().unwrap().cfg.allow_groups;
    let names = |n: &[&str]| Some(n.iter().map(|s| s.to_string()).collect::<Vec<_>>());
    assert_eq!(groups(&[]), names(&["jdv-users"]));
    assert_eq!(groups(&["--allow-group", "staff"]), names(&["staff"]));
    let two = ["--allow-group", "staff", "--allow-group", "pupils"];
    assert_eq!(groups(&two), names(&["staff", "pupils"]));
    assert_eq!(groups(&["--allow-all-accounts"]), None);
    let both = ["--allow-group", "staff", "--allow-all-accounts"];
    for a in [
        &both[..],
        &["--allow-all-accounts", "--allow-group", "staff"],
    ] {
        let e = p(a).err().unwrap_or_else(|| panic!("{a:?} accepted"));
        assert!(
            e.contains("--allow-group") && e.contains("--allow-all-accounts"),
            "{e}"
        );
    }
    let e = p(&["--allow-group"]).err().expect("accepted");
    assert_eq!(e, "--allow-group needs a value");
    assert!(help().contains("\n  --allow-group NAME "), "{}", help());
    assert!(help().contains("\n  --allow-all-accounts "), "{}", help());
}

/// A Windows build refuses each flag as Linux only.
#[cfg(not(unix))]
#[test]
fn allow_group_flags_are_refused_off_linux() {
    for a in [&["--allow-group", "staff"][..], &["--allow-all-accounts"]] {
        let e = p(a).err().unwrap_or_else(|| panic!("{a:?} accepted"));
        assert!(e.contains(a[0]) && e.contains("Linux only"), "{e}");
    }
}

/// A `--trusted-source` value that isn't a range or an address is an error naming the flag and the value.
#[test]
fn a_bad_trusted_source_is_refused() {
    let too_long = format!("{}/33", std::net::Ipv4Addr::new(192, 0, 2, 0));
    for bad in ["classroom", "", &too_long] {
        let e = p(&["--trusted-source", bad]).err();
        let e = e.unwrap_or_else(|| panic!("{bad:?} accepted"));
        assert!(e.starts_with("--trusted-source: "), "{e}");
        assert!(e.contains(&format!("{bad:?}")), "{e}");
    }
    let e = p(&["--trusted-source"]).err().expect("accepted");
    assert_eq!(e, "--trusted-source needs a value");
}

/// Port 0 is refused, naming the value: the UDP socket of `--webtransport on` shares the port's number.
#[test]
fn listen_port_0_is_refused() {
    let v6 = format!("[{}]:0", std::net::Ipv6Addr::LOCALHOST);
    for bad in ["127.0.0.1:0", &v6] {
        let e = p(&["--listen", bad]).err();
        let e = e.unwrap_or_else(|| panic!("{bad:?} accepted"));
        assert_eq!(e, format!("--listen: {bad:?}: the port can't be 0"));
    }
}

#[test]
fn self_signed_ok_is_off_until_given() {
    assert!(!p(&[]).unwrap().unwrap().self_signed_ok);
    let o = p(&["--self-signed-ok", "--max-fps", "5"]).unwrap().unwrap();
    assert!(o.self_signed_ok);
    assert_eq!(o.cfg.lifecycle.max_fps, 5, "it takes no value");
}

#[test]
fn help_lists_self_signed_ok() {
    let line = "\n  --self-signed-ok        serve beyond loopback on the built-in self-signed certificate \
        (default: refused)\n";
    assert!(help().contains(line), "{}", help());
}

#[test]
fn help_lists_listen() {
    let line = "\n  --listen ADDR:PORT      an address and port to serve on; may be given more than once \
        (default: loopback, port 8443)\n";
    assert!(help().contains(line), "{}", help());
}

#[test]
fn help_source_url_line_has_no_agpl_wording() {
    // The entry says "source code", and no line names the old licence wording.
    assert!(HELP.lines().any(|l| l
        == "  --source-url URL        where this build's source code is (default: this build's repository)"));
    for l in HELP.lines() {
        assert!(
            !l.contains("AGPL") && !l.contains("Corresponding Source"),
            "{l}"
        );
    }
}

#[test]
fn source_url_default_good_and_refused() {
    let o = p(&[]).unwrap().unwrap();
    assert_eq!(o.cfg.source_url, env!("CARGO_PKG_REPOSITORY"));
    let o = p(&["--source-url", "https://example.test/a/b"])
        .unwrap()
        .unwrap();
    assert_eq!(o.cfg.source_url, "https://example.test/a/b");
    let long = format!("https://{}", "a".repeat(2041));
    assert_eq!(long.len(), 2049);
    let ok = format!("https://{}", "a".repeat(2040));
    assert!(p(&["--source-url", &ok]).is_ok());
    for bad in [
        "http://x",
        "ftp://x",
        "https://a b",
        &long,
        "https://a\u{1}b",
    ] {
        let e = p(&["--source-url", bad])
            .err()
            .unwrap_or_else(|| panic!("{bad:?} accepted"));
        assert!(e.contains("--source-url"), "{e}");
    }
}

#[test]
fn bad_values_are_refused_with_a_message() {
    for bad in [
        &["--max-fps", "fast"][..],
        &["--max-bitrate-bps", "1e6"],
        &["--idle-timeout-s", "-1"],
        &["--max-fps"],
        &["--xkb-layout", "-option"],
        &["--tls-cert", "c"],
        &["--nope"],
    ] {
        let e = p(bad).err().unwrap_or_else(|| panic!("{bad:?} accepted"));
        assert!(e.contains(bad[0]), "{e}");
    }
}

/// Whether `unit`'s `reason = "…"` names the code that uses the item: the words `used by`,
/// then right after them a name in backticks, Rust identifiers joined by `::`, as in
/// ``reason = "used by `server::serve` on Linux"``. False for a missing or empty reason,
/// one that names no code (`"wired in later"`, `"used by a later change"`), and an empty
/// name or a broken one such as `` `server::` ``.
fn names_a_user(unit: &str) -> bool {
    let ident = |s: &str| {
        s.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
            && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
    };
    let reason = unit
        .split_once("reason")
        .and_then(|(_, r)| r.split('"').nth(1));
    reason.is_some_and(|r| {
        r.match_indices("used by `").any(|(i, m)| {
            let name = r[i + m.len()..].split_once('`').map(|(n, _)| n);
            name.is_some_and(|n| n.split("::").all(ident))
        })
    })
}

/// What one source unit (a line, or an attribute with its lines joined) holds that jdvd
/// doesn't allow, if anything.
fn dead_code_allowance(unit: &str) -> Option<&'static str> {
    let s: String = unit.chars().filter(|c| !c.is_whitespace()).collect();
    let lints = |at: &str| {
        let i = s.find(at)? + at.len();
        Some(s[i..].split(')').next().unwrap_or("").to_owned())
    };
    let lists = |l: String, p: &[&str]| l.split(',').any(|t| p.iter().any(|p| t.starts_with(p)));
    if lints("allow(").is_some_and(|l| lists(l, &["dead_code", "unused"])) {
        return Some("an allow(dead_code) or allow(unused…)");
    }
    if lints("expect(").is_some_and(|l| lists(l, &["dead_code"])) && !names_a_user(unit) {
        return Some("an expect(dead_code) whose reason names no user (used by `name`)");
    }
    // rustc never warns about a `PhantomData` field, so it could stand in for an unread one.
    s.contains("PhantomData")
        .then_some("a PhantomData stand-in for an unread field")
}

/// Each unit of `src` before its test module (a `#[cfg(test)]` line, then `mod`) that
/// `dead_code_allowance` refuses, by line number.
fn allowances(src: &str) -> Vec<(usize, &'static str)> {
    let code = |l: &str| l.split("//").next().unwrap_or("").trim().to_owned();
    let is_mod = |l: &str| {
        let t = l.trim_start();
        let t = t
            .strip_prefix("pub(crate) ")
            .or(t.strip_prefix("pub "))
            .unwrap_or(t);
        t.starts_with("mod ")
    };
    let depth = |u: &str| u.matches('[').count() > u.matches(']').count();
    let lines: Vec<&str> = src.lines().collect();
    let (mut out, mut i) = (Vec::new(), 0);
    while i < lines.len() {
        if lines[i].trim() == "#[cfg(test)]" && lines.get(i + 1).is_some_and(|l| is_mod(l)) {
            break;
        }
        let (start, mut unit) = (i, code(lines[i]));
        // An attribute rustfmt split over lines, up to its closing bracket.
        while unit.starts_with('#') && depth(&unit) && i + 1 < lines.len() {
            i += 1;
            unit.push_str(&code(lines[i]));
        }
        out.extend(dead_code_allowance(&unit).map(|w| (start + 1, w)));
        i += 1;
    }
    out
}

#[test]
fn the_line_check_on_samples() {
    let allow = "#[allow(dead_code)] // wired in later";
    let named = r#"#[expect(dead_code, reason = "used by `server::serve` on Linux")]"#;
    let unnamed = r#"#[expect(dead_code, reason = "wired in by a later task")]"#;
    assert!(dead_code_allowance(allow).is_some());
    assert_eq!(dead_code_allowance(named), None);
    assert!(dead_code_allowance(unnamed).is_some());
    // A missing or empty reason, one without `used by` and a name, an empty or broken name, and
    // a name in a trailing comment, outside the quoted reason.
    for bad in [
        "#[expect(dead_code)]",
        r#"#[expect(dead_code, reason = "")]"#,
        r#"#[expect(dead_code, reason = "used by a later change")]"#,
        r#"#[expect(dead_code, reason = "wired in later")] // used by `server::serve`"#,
        r#"#[expect(dead_code, reason = "wired into `server` later")]"#,
        r#"#[expect(dead_code, reason = "used by `` soon")]"#,
        r#"#[expect(dead_code, reason = "used by `server::` soon")]"#,
    ] {
        assert!(dead_code_allowance(bad).is_some(), "{bad}");
    }
    assert!(dead_code_allowance("#[allow(clippy::x, unused_imports)]").is_some());
    assert_eq!(
        dead_code_allowance("#[allow(clippy::result_large_err)]"),
        None
    );
    // A test-only alias of `PhantomData` is refused too.
    let alias = "type TestOnly<T> = std::marker::PhantomData<T>;";
    assert!(dead_code_allowance(alias).is_some());
}

#[test]
fn the_check_joins_split_attributes_and_stops_at_the_test_module() {
    let src = "#[expect(\n    dead_code,\n    reason = \"later\"\n)]\nfn f() {}\n\
        #[cfg(test)]\nconst X: u8 = 0;\n#[allow(unused)]\n\
        #[cfg(test)]\npub(crate) mod tests {\n    #[allow(dead_code)]\n}\n";
    assert_eq!(
        allowances(src).iter().map(|f| f.0).collect::<Vec<_>>(),
        [1, 8]
    );
}

#[test]
fn no_dead_code_allowance() {
    let mut dirs = vec![Path::new(env!("CARGO_MANIFEST_DIR")).join("src")];
    let mut found = Vec::new();
    while let Some(dir) = dirs.pop() {
        for e in std::fs::read_dir(&dir).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                dirs.push(p);
            } else if p.extension().is_some_and(|x| x == "rs") && !p.ends_with("tests.rs") {
                // A `tests.rs` is a module's test module, moved out of its file.
                let src = std::fs::read_to_string(&p).unwrap();
                for (n, what) in allowances(&src) {
                    found.push(format!("{}:{n}: {what}", p.display()));
                }
            }
        }
    }
    assert!(found.is_empty(), "{}", found.join("\n"));
}

#[test]
fn help_names_every_flag() {
    assert!(p(&["--max-fps", "1", "--help"]).unwrap().is_none());
    let mode = cfg!(all(feature = "no-sign-in", unix)).then_some(&"--no-sign-in");
    for f in VALUE_FLAGS
        .iter()
        .chain(mode)
        .chain(&["--allow-root", "--self-signed-ok", "--help"])
    {
        assert!(help().contains(&format!("  {f} ")), "{f}");
    }
}

/// `--file-transfer` is on by default, takes `on` or `off` only, and
/// `--help` lists it.
#[test]
fn file_transfer_flag_defaults_on_and_takes_on_or_off() {
    assert!(p(&[]).unwrap().unwrap().cfg.lifecycle.file_transfer);
    for (v, on) in [("off", false), ("on", true)] {
        let o = p(&["--file-transfer", v]).unwrap().unwrap();
        assert_eq!(o.cfg.lifecycle.file_transfer, on, "{v}");
    }
    for bad in [&["--file-transfer", "no"][..], &["--file-transfer"]] {
        let e = p(bad).err().unwrap_or_else(|| panic!("{bad:?} accepted"));
        assert!(e.contains("--file-transfer"), "{e}");
    }
    assert!(help().contains("  --file-transfer on|off  "), "{}", help());
    let line = help()
        .lines()
        .find(|l| l.contains("--file-transfer on|off"))
        .unwrap()
        .to_owned();
    assert!(line.contains("jdv-files"), "{line}");
}

/// `--clipboard` is on by default, takes `on` or `off` only, and `--help`
/// lists it after `--file-transfer`.
#[test]
fn clipboard_flag_defaults_on_and_takes_on_or_off() {
    assert!(p(&[]).unwrap().unwrap().cfg.lifecycle.clipboard);
    for (v, on) in [("off", false), ("on", true)] {
        let o = p(&["--clipboard", v]).unwrap().unwrap();
        assert_eq!(o.cfg.lifecycle.clipboard, on, "{v}");
    }
    for bad in [&["--clipboard", "no"][..], &["--clipboard"]] {
        let e = p(bad).err().unwrap_or_else(|| panic!("{bad:?} accepted"));
        assert!(e.contains("--clipboard"), "{e}");
    }
    let line =
        "  --clipboard on|off      clipboard text both ways; off relays none (default: on)\n";
    let at = help().find("  --file-transfer ").unwrap();
    assert!(help()[at..].contains(line), "{}", help());
}

/// The two quota flags default to 1000 transfers and 16 GiB, and take
/// 1 to 10000 and 1 to 1024.
#[test]
fn file_quota_flags_default_and_take_their_ranges() {
    let q = |a: &[&str]| p(a).unwrap().unwrap().cfg.lifecycle.file_quota;
    assert_eq!(q(&[]), QuotaLimits::default());
    assert_eq!((q(&[]).transfers(), q(&[]).bytes()), (1000, 16 << 30));
    for n in [1, 10000] {
        let s = n.to_string();
        assert_eq!(q(&["--file-quota-transfers", &s]).transfers(), n);
        assert_eq!(q(&["--file-quota-transfers", &s]).bytes(), 16 << 30);
    }
    for g in [1, 1024] {
        let s = g.to_string();
        assert_eq!(q(&["--file-quota-gib", &s]).bytes(), g << 30);
        assert_eq!(q(&["--file-quota-gib", &s]).transfers(), 1000);
    }
    let both = q(&["--file-quota-gib", "2", "--file-quota-transfers", "3"]);
    assert_eq!(both, QuotaLimits::new(3, 2).unwrap());
}

/// A missing, non-decimal or out-of-range quota value is an error that
/// names the flag and its range, never a default.
#[test]
fn file_quota_flags_fail_closed() {
    let t = "--file-quota-transfers";
    let g = "--file-quota-gib";
    // Leading zeros are still decimal digits (#1599).
    let quota = p(&[t, "007"]).unwrap().unwrap().cfg.lifecycle.file_quota;
    assert_eq!(quota.transfers(), 7);
    let bad: [(&[&str], &str); 14] = [
        (&[t, " 5"], "1 to 10000"),
        (&[t, "5 "], "1 to 10000"),
        (&[g, " 2"], "1 to 1024"),
        (&[g, "2\t"], "1 to 1024"),
        (&[t, "0"], "1 to 10000"),
        (&[t, "10001"], "1 to 10000"),
        (&[t, "x"], "1 to 10000"),
        (&[t, "-1"], "1 to 10000"),
        (&[t, "+5"], "1 to 10000"),
        (&[t, "99999999999999999999999"], "1 to 10000"),
        (&[t], "1 to 10000"),
        (&[g, "0"], "1 to 1024"),
        (&[g, "1025"], "1 to 1024"),
        (&[g], "1 to 1024"),
    ];
    for (args, range) in bad {
        let e = p(args).err().unwrap_or_else(|| panic!("{args:?} accepted"));
        assert!(e.contains(args[0]) && e.contains(range), "{args:?}: {e}");
    }
}

/// `--help` lists both quota flags after `--file-transfer`.
#[test]
fn help_lists_the_file_quota_flags() {
    let lines = "  --file-transfer on|off  file upload and download; off refuses each offer \
        and makes no jdv-files folder (default: on)\n  --file-quota-transfers N\n                          file transfers per \
        session per rolling hour, 1 to 10000 (default: 1000)\n  --file-quota-gib N      GiB \
        offered per session per rolling hour, 1 to 1024 (default: 16)\n";
    assert!(help().contains(lines), "{}", help());
}

/// The start line names the numbers in force.
#[test]
fn quota_line_names_the_limits() {
    assert_eq!(
        lifecycle::quota_line(&QuotaLimits::default()),
        "file quota: 1000 transfers and 16 GiB per session per rolling hour"
    );
    assert_eq!(
        lifecycle::quota_line(&QuotaLimits::new(3, 2).unwrap()),
        "file quota: 3 transfers and 2 GiB per session per rolling hour"
    );
}

/// With `--clipboard off` or `--file-transfer off` the start log says so; on, it says nothing more.
#[test]
fn off_lines_name_what_is_off() {
    let on = lifecycle::Config::default();
    assert!(lifecycle::off_lines(&on).is_empty());
    let off = lifecycle::Config {
        clipboard: false,
        file_transfer: false,
        ..on
    };
    assert_eq!(
        lifecycle::off_lines(&off),
        [
            "clipboard off (--clipboard off): no clipboard text is relayed either way",
            "file transfer off (--file-transfer off): every upload and download is refused",
        ]
    );
}

/// `--audio` is on by default, takes `on` or `off` only, and
/// `--help` lists it with what it adds beside `--max-bitrate-bps`. A Windows build takes the flag but
/// offers no sound.
#[test]
fn audio_flag_defaults_on_and_takes_on_or_off() {
    let host = !cfg!(windows);
    assert_eq!(p(&[]).unwrap().unwrap().cfg.lifecycle.audio, host);
    assert!(server::Config::default().lifecycle.audio);
    for (v, on) in [("off", false), ("on", host)] {
        let o = p(&["--audio", v]).unwrap().unwrap();
        assert_eq!(o.cfg.lifecycle.audio, on, "{v}");
    }
    for bad in [&["--audio", "yes"][..], &["--audio"]] {
        let e = p(bad).err().unwrap_or_else(|| panic!("{bad:?} accepted"));
        assert!(e.contains("--audio"), "{e}");
    }
    let line = "  --audio on|off          desktop sound to the browser; adds up to 96 kbit/s beside \
                --max-bitrate-bps (default: on)\n";
    assert!(help_for(false).contains(line), "{}", help_for(false));
}

/// A Windows host has no sound in this release: whatever `--audio` says, jdvd offers none, so `welcome`
/// carries no `audio` and the page's Sound control is off; its help says so.
#[test]
fn a_windows_host_offers_no_sound() {
    for (flag, windows, want) in [
        (true, false, true),
        (false, false, false),
        (true, true, false),
        (false, true, false),
    ] {
        assert_eq!(host_audio(flag, windows), want, "{flag} {windows}");
    }
    let line = |help: String| {
        let l = help.lines().find(|l| l.starts_with("  --audio "));
        l.unwrap().to_owned()
    };
    assert_eq!(
        line(help_for(true)),
        "  --audio on|off          taken, but a Windows host has no sound in this release"
    );
    assert!(line(help_for(false)).ends_with(" (default: on)"));
}

/// `--webtransport` is off by default and takes `on` or `off` only.
// `--webtransport on` is refused off Linux.
#[cfg(all(target_os = "linux", feature = "webtransport"))]
#[test]
fn webtransport_flag_parses() {
    assert!(!p(&[]).unwrap().unwrap().cfg.webtransport);
    for (v, on) in [("off", false), ("on", true)] {
        let o = p(&["--webtransport", v]).unwrap().unwrap();
        assert_eq!(o.cfg.webtransport, on, "{v}");
    }
    for bad in [&["--webtransport", "maybe"][..], &["--webtransport"]] {
        let e = p(bad).err().unwrap_or_else(|| panic!("{bad:?} accepted"));
        assert!(e.contains("--webtransport"), "{e}");
    }
}

/// A build without the `webtransport` feature refuses `--webtransport on` and says why; `off` is accepted.
#[cfg(not(feature = "webtransport"))]
#[test]
fn webtransport_on_is_refused_without_the_feature() {
    let e = p(&["--webtransport", "on"]).err().expect("on accepted");
    assert_eq!(e, "--webtransport on: this build has no WebTransport");
    let off = p(&["--webtransport", "off"]).unwrap().unwrap();
    assert!(!off.cfg.webtransport);
}

#[test]
fn help_lists_webtransport() {
    let line = "\n  --webtransport on|off   a second transport over UDP on the same port number \
        (default: off; on: Linux only,\n                          and only in a build with WebTransport)\n";
    assert!(help().contains(line), "{}", help());
}

/// The idle timeout's old flag is unknown, with no alias: only `--idle-timeout-s` sets it.
#[test]
fn the_old_idle_timeout_flag_is_unknown() {
    let e = p(&["--idle-timeout", "60"]).err(); // retired-name-kept: the old flag, refused
    let want = "unknown flag --idle-timeout (see --help)"; // retired-name-kept: its refusal
    assert_eq!(e.as_deref(), Some(want));
    let o = p(&["--idle-timeout-s", "60"]).unwrap().unwrap();
    assert_eq!(o.cfg.lifecycle.idle_timeout, Some(Duration::from_secs(60)));
}

/// A default (release) build has no no-sign-in mode: no `--no-sign-in` line, and the flag is unknown.
#[cfg(not(feature = "no-sign-in"))]
#[test]
fn no_sign_in_is_unknown_without_the_feature() {
    let h = help();
    assert!(!h.lines().any(|l| l.contains("--no-sign-in")), "{h}");
    let e = p(&["--no-sign-in"]).err().expect("--no-sign-in accepted");
    assert_eq!(e, "unknown flag --no-sign-in (see --help)");
}

/// Set by [`no_core_dumps_clears_the_dumpable_flag`] for the child it runs, so that
/// `--include-ignored` doesn't clear the flag of the main test process.
#[cfg(unix)]
const NO_CORE_CHILD: &str = "JDV_TEST_NO_CORE_DUMPS_CHILD";

/// Run in a process of its own by the test below, since the flag is per process.
#[cfg(unix)]
#[test]
#[ignore = "run in a child process by no_core_dumps_clears_the_dumpable_flag"]
fn no_core_dumps_child() {
    use rustix::process::{DumpableBehavior, dumpable_behavior};
    if std::env::var_os(NO_CORE_CHILD).is_none() {
        return;
    }
    no_core_dumps();
    assert_eq!(dumpable_behavior().unwrap(), DumpableBehavior::NotDumpable);
}

/// #1144: `no_core_dumps` leaves jdvd not dumpable; this process keeps its flag.
#[cfg(unix)]
#[test]
fn no_core_dumps_clears_the_dumpable_flag() {
    use rustix::process::{DumpableBehavior, dumpable_behavior};
    let out = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "tests::no_core_dumps_child", "--ignored"])
        .env(NO_CORE_CHILD, "1")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{stdout}\n{err}");
    assert!(stdout.contains("running 1 test\n"), "{stdout}");
    assert!(
        stdout.contains("test tests::no_core_dumps_child ... ok\n"),
        "{stdout}"
    );
    assert!(stdout.contains("1 passed; 0 failed"), "{stdout}");
    assert_ne!(dumpable_behavior().unwrap(), DumpableBehavior::NotDumpable);
}

/// The `data_dir` fake, with each call it is asked logged in order.
#[derive(Default)]
struct Logged {
    fake: jdv_platform_win::data_dir::FakeDataDir,
    calls: std::cell::RefCell<Vec<String>>,
}

impl jdv_platform_win::data_dir::DataDir for Logged {
    fn program_data(&self) -> Result<PathBuf, u32> {
        self.fake.program_data()
    }
    fn facts(&self, path: &Path) -> Result<jdv_platform_win::data_dir::DirFacts, u32> {
        self.calls
            .borrow_mut()
            .push(format!("facts {}", path.display()));
        self.fake.facts(path)
    }
    fn create(&self, path: &Path) -> Result<jdv_platform_win::data_dir::Created, u32> {
        self.calls
            .borrow_mut()
            .push(format!("create {}", path.display()));
        self.fake.create(path)
    }
}

const DATA: &str = r"C:\ProgramData\jdv";
const TLS: &str = r"C:\ProgramData\jdv\tls";
/// S-1-5-18, SYSTEM; S-1-5-32-545, Users; S-1-5-21-1-2-3-1001, a local user.
const SYSTEM: &[u8] = &[1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0];
const USERS: &[u8] = &[1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x21, 2, 0, 0];
const USER: &[u8] = &[
    1, 5, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 0xE9, 3, 0, 0,
];

/// What the service's create leaves: owned by SYSTEM, full control for SYSTEM and Administrators alone.
fn good() -> jdv_platform_win::data_dir::DirFacts {
    use jdv_platform_win::data_dir::Entry::Allow;
    use jdv_platform_win::membership::{ADMINISTRATORS, Sid};
    let system = Sid::new(SYSTEM.to_vec());
    jdv_platform_win::data_dir::DirFacts {
        reparse_point: false,
        directory: true,
        owner: system.clone(),
        dacl: Some(vec![
            Allow(system, 0x001F_01FF),
            Allow(ADMINISTRATORS, 0x001F_01FF),
        ]),
    }
}

/// The fake with ProgramData at `C:\ProgramData`, both directories good unless `change` says otherwise.
fn dirs(change: impl FnOnce(&mut jdv_platform_win::data_dir::FakeDataDir)) -> Logged {
    let mut fake = jdv_platform_win::data_dir::FakeDataDir {
        program_data: PathBuf::from(r"C:\ProgramData"),
        ..Default::default()
    };
    for d in [DATA, TLS] {
        fake.facts.insert(PathBuf::from(d), Ok(good()));
    }
    change(&mut fake);
    Logged {
        fake,
        ..Default::default()
    }
}

fn set(
    f: &mut jdv_platform_win::data_dir::FakeDataDir,
    dir: &str,
    change: impl FnOnce(&mut jdv_platform_win::data_dir::DirFacts),
) {
    let mut facts = good();
    change(&mut facts);
    f.facts.insert(PathBuf::from(dir), Ok(facts));
}

#[test]
fn data_dir_defaults_under_program_data() {
    let dd = dirs(|_| {});
    assert_eq!(data_dirs(&dd, None), Ok(PathBuf::from(TLS)));
    let d = r"D:\jdv data";
    let dd = dirs(|f| {
        for p in [d.to_owned(), format!(r"{d}\tls")] {
            f.facts.insert(PathBuf::from(p), Ok(good()));
        }
    });
    let tls = data_dirs(&dd, Some(d));
    assert_eq!(tls, Ok(PathBuf::from(r"D:\jdv data\tls")));
}

#[test]
fn a_relative_or_unc_data_dir_is_refused() {
    for bad in [
        "jdv",
        r"jdv\data",
        "",
        r"\jdv",
        r"C:jdv",
        r"\\server\share\jdv",
        r"\\?\UNC\server\share",
        r"\\.\C:\jdv",
        r"\\?\C:\jdv",
    ] {
        let dd = dirs(|_| {});
        let e = data_dirs(&dd, Some(bad)).expect_err(bad);
        assert!(e.contains("not an absolute path on a local drive"), "{e}");
        assert!(dd.calls.borrow().is_empty(), "{bad:?}: {:?}", dd.calls);
    }
    // A ProgramData folder that fails the rule is refused too: never the current directory.
    let dd = dirs(|f| f.program_data = PathBuf::from("ProgramData"));
    assert!(data_dirs(&dd, None).is_err());
}

#[test]
fn a_planted_junction_stops_the_start_before_the_key_is_read() {
    let dd = dirs(|f| set(f, DATA, |d| d.reparse_point = true));
    let e = data_dirs(&dd, None).unwrap_err();
    let want = format!(r"data directory {DATA}: refused: a reparse point (a junction or a link)");
    assert_eq!(e, want);
    // The TLS directory, where the key is, is never created nor looked at.
    let want = [format!("create {DATA}"), format!("facts {DATA}")];
    assert_eq!(*dd.calls.borrow(), want);
}

#[test]
fn a_directory_owned_by_a_user_stops_the_start() {
    use jdv_platform_win::membership::Sid;
    let dd = dirs(|f| set(f, DATA, |d| d.owner = Sid::new(USER.to_vec())));
    let e = data_dirs(&dd, None).unwrap_err();
    assert!(
        e.starts_with(&format!("data directory {DATA}: refused: ")),
        "{e}"
    );
    assert!(e.contains("owned by S-1-5-21-1-2-3-1001"), "{e}");
}

#[test]
fn a_tls_directory_that_grants_users_read_stops_the_start() {
    use jdv_platform_win::{data_dir::Entry::Allow, membership::Sid};
    let read = Allow(Sid::new(USERS.to_vec()), 0x0012_00A9);
    let dd = dirs(|f| set(f, TLS, |d| d.dacl.as_mut().unwrap().push(read)));
    let e = data_dirs(&dd, None).unwrap_err();
    let want = format!("TLS directory {TLS}: refused: grants S-1-5-32-545 access 0x001200a9");
    assert_eq!(e, want);
}

#[test]
fn a_missing_directory_is_created_then_checked() {
    let dd = dirs(|_| {});
    assert!(data_dirs(&dd, None).is_ok());
    let want = ["create", "facts"].map(|c| format!("{c} {DATA}"));
    let tls = ["create", "facts"].map(|c| format!("{c} {TLS}"));
    assert_eq!(*dd.calls.borrow(), [want, tls].concat());
    // A create that fails for another reason stops the start, naming the directory and the code.
    let dd = dirs(|f| f.create.extend([(PathBuf::from(TLS), Err(5))]));
    let e = data_dirs(&dd, None).unwrap_err();
    assert_eq!(
        e,
        format!("TLS directory {TLS}: cannot create it (error 5)")
    );
}

#[test]
fn a_directory_that_appears_during_create_is_checked_not_trusted() {
    use jdv_platform_win::{data_dir::Created::Existed, membership::Sid};
    let dd = dirs(|f| {
        f.create.insert(PathBuf::from(DATA), Ok(Existed));
        set(f, DATA, |d| d.owner = Sid::new(USER.to_vec()));
    });
    let e = data_dirs(&dd, None).unwrap_err();
    assert!(e.contains("owned by S-1-5-21-1-2-3-1001"), "{e}");
    // Found and good is no error; found and unreadable is.
    let dd = dirs(|f| f.create.extend([(PathBuf::from(TLS), Ok(Existed))]));
    assert!(data_dirs(&dd, None).is_ok());
    let dd = dirs(|f| f.facts.extend([(PathBuf::from(TLS), Err(2))]));
    let e = data_dirs(&dd, None).unwrap_err();
    assert_eq!(e, format!("TLS directory {TLS}: cannot read it (error 2)"));
}

/// `--data-dir` and `--foreground` are Windows flags; on Linux they stay unknown.
#[cfg(not(windows))]
#[test]
fn the_linux_parser_is_unchanged() {
    for f in [&["--data-dir", r"C:\jdv"][..], &["--foreground"]] {
        let e = p(f).err().unwrap_or_else(|| panic!("{f:?} accepted"));
        assert_eq!(e, format!("unknown flag {} (see --help)", f[0]));
    }
    let o = p(&[]).unwrap().unwrap();
    assert_eq!(o.cfg.tls_dir, PathBuf::from(tls::DEFAULT_TLS_DIR));
}

/// `--display-mode`'s value is `Mode::parse`'s; a bad one names the flag.
#[test]
fn display_mode_takes_a_mode_or_names_the_flag() {
    let m = display_mode("1920x1080").unwrap();
    assert_eq!((m.width, m.height), (1920, 1080));
    let e = display_mode("1920x").unwrap_err();
    let said = r#"--display-mode: "1920x" is not a mode WxH, such as 1920x1080"#;
    assert_eq!(e, said);
}

/// The Windows help lists `--display-mode` last before `--no-sign-in` or `--help`; the Linux help is
/// as it was, and there the flag stays unknown, as `--data-dir` does.
#[test]
fn display_mode_is_in_the_windows_help_alone() {
    let line = "  --display-mode WxH      the mode the agent gives the virtual display, e.g. 1920x1080 \
                (default: left unchanged)\n";
    let (win, linux) = (help_for(true), help_for(false));
    let win_only = win.replacen(SELFTEST_ACCOUNT_HELP, "", 1);
    let win_only = win_only.replacen(LOCK_ON_LEAVE_HELP, "", 1);
    let win_only = win_only.replacen(WINDOWS_OPENH264_DEFAULT, LINUX_OPENH264_DEFAULT, 1);
    let win_only = win_only.replacen(WINDOWS_AUDIO_HELP, LINUX_AUDIO_HELP, 1);
    assert_eq!(win_only.replacen(line, "", 1), linux);
    assert!(!linux.contains("--selftest-account"), "{linux}");
    assert!(!linux.contains("--display-mode"), "{linux}");
    let next = if cfg!(all(feature = "no-sign-in", unix)) {
        "  --no-sign-in "
    } else {
        "  --help "
    };
    assert!(
        win[win.find(line).unwrap() + line.len()..].starts_with(next),
        "{win}"
    );
    assert_eq!(help(), help_for(cfg!(windows)));
    #[cfg(not(windows))]
    assert_eq!(
        p(&["--display-mode", "1920x1080"]).err().as_deref(),
        Some("unknown flag --display-mode (see --help)")
    );
}

/// On Windows the parser takes `--display-mode WxH` and `Opts` carries the mode.
#[cfg(windows)]
#[test]
fn display_mode_parses_on_windows() {
    let o = p(&["--display-mode", "1920x1080"]).unwrap().unwrap();
    assert_eq!(o.display_mode, display_mode("1920x1080").ok());
    assert_eq!(p(&[]).unwrap().unwrap().display_mode, None);
    for bad in [&["--display-mode", "x"][..], &["--display-mode"]] {
        let e = p(bad).err().unwrap_or_else(|| panic!("{bad:?} accepted"));
        assert!(e.contains("--display-mode"), "{e}");
    }
}

/// The lines said, each with the states the service had reported when it was said.
type Said = std::sync::Arc<std::sync::Mutex<Vec<(String, Vec<jdv_platform_win::service::State>)>>>;

fn sayer(
    fake: &std::sync::Arc<jdv_platform_win::service::FakeService>,
) -> (Said, impl Fn(&str) + Clone + Send + 'static) {
    let (said, fake) = (Said::default(), fake.clone());
    let log = said.clone();
    let say = move |l: &str| log.lock().unwrap().push((l.to_owned(), fake.reported()));
    (said, say)
}

fn nolog() -> std::sync::Arc<dyn jdv_platform_win::eventlog::EventLog + Send + Sync> {
    std::sync::Arc::new(jdv_platform_win::eventlog::FakeEventLog::default())
}

/// A start error's line is written under its kind's code, after `say`.
#[test]
fn a_bad_flag_under_the_scm_writes_its_line_with_1() {
    use jdv_platform_win::{eventlog::FakeEventLog as Log, service::FakeService};
    use std::sync::Arc;
    let (fake, log) = (Arc::new(FakeService::new([])), Arc::new(Log::default()));
    let (_, say) = sayer(&fake);
    let line = "jdvd: --nope".to_owned();
    let why = StartError::BadFlag;
    stop_on_start_error(fake.clone(), log.clone(), false, why, line.clone(), say);
    assert_eq!(log.calls(), [(1, line)]);
}

#[test]
fn a_refused_data_directory_writes_2() {
    use jdv_platform_win::{eventlog::FakeEventLog as Log, service::FakeService};
    use std::sync::Arc;
    let (fake, log) = (Arc::new(FakeService::new([])), Arc::new(Log::default()));
    let (_, say) = sayer(&fake);
    let line = "jdvd: data directory refused".to_owned();
    let why = StartError::DataDir;
    stop_on_start_error(fake.clone(), log.clone(), false, why, line.clone(), say);
    assert_eq!(log.calls(), [(2, line)]);
}

#[test]
fn error_1063_and_the_foreground_write_nothing() {
    use jdv_platform_win::{eventlog::FakeEventLog as Log, service::FakeService};
    use std::sync::Arc;
    let log = Arc::new(Log::default());
    let say = |_: &str| {};
    let (no_scm, line) = (Arc::new(NoScm), "jdvd: x".to_owned());
    let why = StartError::BadFlag;
    assert_eq!(
        stop_on_start_error(no_scm, log.clone(), false, why, line.clone(), say),
        2
    );
    let fake = Arc::new(FakeService::new([]));
    stop_on_start_error(fake, log.clone(), true, StartError::DataDir, line, say);
    assert!(log.calls().is_empty());
}

const LOG: &str = r"C:\ProgramData\jdv\log";

/// Runs [`service_log`] on `dd`; returns the path it opened, if any, and the event log's calls.
fn route(
    foreground: bool,
    dd: &Logged,
    open: std::io::Result<()>,
) -> (Option<PathBuf>, Vec<(u32, String)>) {
    let (events, mut opened) = (jdv_platform_win::eventlog::FakeEventLog::default(), None);
    service_log(foreground, dd, None, &events, |p| {
        opened = Some(p.to_path_buf());
        open
    });
    (opened, events.calls())
}

/// #1994: under the service control manager the log is `jdvd.log` in `log`, created and checked as `tls` is.
#[test]
fn under_the_scm_the_log_is_a_file_in_the_checked_log_directory() {
    let dd = dirs(|f| set(f, LOG, |_| {}));
    let (opened, events) = route(false, &dd, Ok(()));
    assert_eq!(opened, Some(PathBuf::from(format!(r"{LOG}\jdvd.log"))));
    assert!(events.is_empty(), "{events:?}");
    let want = ["create", "facts"].map(|c| format!("{c} {LOG}"));
    assert!(dd.calls.borrow().ends_with(&want), "{:?}", dd.calls);
}

/// A refused log directory opens nothing: one line in the event log, and the service runs on.
#[test]
fn a_refused_log_directory_falls_back_to_one_event() {
    let dd = dirs(|f| set(f, LOG, |d| d.reparse_point = true));
    let (opened, events) = route(false, &dd, Ok(()));
    assert_eq!(opened, None);
    let line = format!(
        "jdvd: log directory {LOG}: refused: a reparse point (a junction or a link); the log is lost"
    );
    assert_eq!(events, [(EVENT_NO_LOG_FILE, line)]);
    // A file that won't open is the same.
    let dd = dirs(|f| set(f, LOG, |_| {}));
    let (_, events) = route(false, &dd, Err(std::io::ErrorKind::PermissionDenied.into()));
    assert_eq!(events.len(), 1);
    assert!(
        events[0]
            .1
            .starts_with(r"jdvd: log file C:\ProgramData\jdv\log\jdvd.log: ")
    );
    assert!(
        ![1, 2, 3, 4, 5].contains(&EVENT_NO_LOG_FILE),
        "no exit code"
    );
}

/// `--foreground` keeps standard error: no directory is made and no file opened.
#[test]
fn the_foreground_opens_no_log_file() {
    let dd = dirs(|f| set(f, LOG, |_| {}));
    assert_eq!(route(true, &dd, Ok(())), (None, vec![]));
    assert!(dd.calls.borrow().is_empty());
}

/// A dispatcher run from a console: it fails with 1063 and never runs the service main.
struct NoScm;

impl jdv_platform_win::service::Service for NoScm {
    fn run(&self, _: &str, _: Box<dyn FnOnce() + Send>) -> std::io::Result<()> {
        Err(std::io::Error::from_raw_os_error(NOT_UNDER_SCM))
    }
    fn report(&self, state: jdv_platform_win::service::State) -> std::io::Result<()> {
        panic!("{state:?} reported without the service control manager")
    }
    fn next_event(&self) -> std::io::Result<jdv_platform_win::service::Popped> {
        panic!("an event asked for without the service control manager")
    }
}

#[test]
fn a_bad_flag_under_the_scm_reports_stopped_with_the_exit_code_and_binds_nothing() {
    use jdv_platform_win::service::{FakeService, State::StoppedOnError};
    use std::sync::Arc;
    for bad in [&["--nope"][..], &["--max-fps"], &["--max-fps", "fast"]] {
        let e = p(bad).err().unwrap_or_else(|| panic!("{bad:?} accepted"));
        let fake = Arc::new(FakeService::new([]));
        let (said, say) = sayer(&fake);
        let line = format!("jdvd: {e}");
        let code = stop_on_start_error(
            fake.clone(),
            nolog(),
            false,
            StartError::BadFlag,
            line.clone(),
            say,
        );
        assert_eq!(code, 2);
        assert_eq!(fake.names(), [windows::service::NAME]);
        // Stopped with the code and nothing else: no start-pending, so no bind and no running.
        assert_eq!(fake.reported(), [StoppedOnError(EXIT_BAD_FLAG)], "{bad:?}");
        // The line, once, before stopped is reported.
        assert_eq!(*said.lock().unwrap(), [(line, vec![])]);
    }
    const { assert!(EXIT_BAD_FLAG != 0) };
}

#[test]
fn a_refused_data_directory_reports_stopped_with_its_own_code() {
    use jdv_platform_win::service::{FakeService, State::StoppedOnError};
    use std::sync::Arc;
    let dd = dirs(|f| set(f, DATA, |d| d.reparse_point = true));
    let e = data_dirs(&dd, None).unwrap_err();
    let fake = Arc::new(FakeService::new([]));
    let (said, say) = sayer(&fake);
    let line = format!("jdvd: {e}");
    let code = stop_on_start_error(
        fake.clone(),
        nolog(),
        false,
        StartError::DataDir,
        line.clone(),
        say,
    );
    assert_eq!(code, 2);
    assert_eq!(fake.reported(), [StoppedOnError(EXIT_DATA_DIR)]);
    assert_eq!(*said.lock().unwrap(), [(line, vec![])]);
    const { assert!(EXIT_DATA_DIR != 0 && EXIT_DATA_DIR != EXIT_BAD_FLAG) };
}

#[test]
fn a_bad_flag_in_the_foreground_exits_2() {
    use jdv_platform_win::service::FakeService;
    use std::sync::Arc;
    let args = ["--foreground", "--nope"].map(String::from);
    assert!(wants_foreground(&args));
    assert!(!wants_foreground(&["--nope".to_owned()]));
    let e = p(&["--nope"]).err().expect("--nope accepted");
    let fake = Arc::new(FakeService::new([]));
    let (said, say) = sayer(&fake);
    let line = format!("jdvd: {e}");
    for why in [StartError::BadFlag, StartError::DataDir] {
        assert_eq!(
            stop_on_start_error(fake.clone(), nolog(), true, why, line.clone(), say.clone()),
            2
        );
    }
    // The dispatcher is never called in the foreground.
    assert!(fake.names().is_empty() && fake.reported().is_empty());
    assert_eq!(
        *said.lock().unwrap(),
        [(line.clone(), vec![]), (line, vec![])]
    );
}

#[test]
fn error_1063_with_a_bad_flag_prints_the_line_and_exits_2() {
    let e = p(&["--nope"]).err().expect("--nope accepted");
    let said = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let log = said.clone();
    let say = move |l: &str| log.lock().unwrap().push(l.to_owned());
    let line = format!("jdvd: {e}");
    let service = std::sync::Arc::new(NoScm);
    let code = stop_on_start_error(
        service,
        nolog(),
        false,
        StartError::BadFlag,
        line.clone(),
        say,
    );
    assert_eq!(code, 2);
    assert_eq!(*said.lock().unwrap(), [line]);
}

#[test]
fn error_1063_with_good_flags_says_how_to_start() {
    use jdv_clock::FakeClock;
    use jdv_platform_win::console_query::FakeConsole;
    use std::sync::Arc;
    assert!(p(&[]).is_ok());
    let rt = tokio::runtime::Runtime::new().unwrap();
    let host = windows::service::Host {
        service: Arc::new(NoScm),
        console: Arc::new(FakeConsole::default()),
        clock: Arc::new(FakeClock::new(0)),
        rt: rt.handle().clone(),
        grace: windows::service::GRACE,
        log: nolog(),
    };
    let dispatched =
        windows::service::start(host, |_, _| async { panic!("served without the SCM") });
    assert_eq!(how_to_start(dispatched).unwrap_err(), HOW_TO_START);
    assert!(HOW_TO_START.contains("--foreground") && HOW_TO_START.contains("service jdvd"));
    // Any other dispatcher failure, and serving's own outcome, are kept.
    let other = how_to_start(Err(std::io::Error::from_raw_os_error(1056))).unwrap();
    assert_eq!(other.unwrap_err().raw_os_error(), Some(1056));
    assert!(how_to_start(Ok(Ok(()))).unwrap().is_ok());
}

#[cfg(all(feature = "no-sign-in", unix))]
#[test]
fn no_sign_in_flag_runs_the_no_sign_in_mode() {
    let o = p(&["--no-sign-in", "--allow-root"]).unwrap().unwrap();
    assert!(o.no_sign_in);
    assert!(help().contains("of the server\n  --help "), "{}", help());
}

/// A `no-sign-in` build that isn't Unix has no no-sign-in mode: `--no-sign-in` is a start error, not a
/// server started as if the flag weren't given, and `--help` doesn't list it.
#[cfg(all(feature = "no-sign-in", not(unix)))]
#[test]
fn no_sign_in_is_refused_off_unix() {
    let e = p(&["--no-sign-in", "--allow-root"])
        .err()
        .expect("--no-sign-in accepted");
    assert_eq!(e, "--no-sign-in: Unix only");
    let h = help();
    assert!(!h.lines().any(|l| l.contains("--no-sign-in")), "{h}");
}

/// Off Linux `--webtransport on` is a start error naming the flag and `Linux only`.
#[cfg(all(not(target_os = "linux"), feature = "webtransport"))]
#[test]
fn webtransport_on_is_refused_off_linux() {
    let e = p(&["--webtransport", "on"]).err().expect("on accepted");
    assert!(
        e.contains("--webtransport") && e.contains("Linux only"),
        "{e}"
    );
    assert!(
        !p(&["--webtransport", "off"])
            .unwrap()
            .unwrap()
            .cfg
            .webtransport
    );
}
