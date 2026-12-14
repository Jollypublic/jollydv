//! The unit, defaults, PAM, Xorg and tmpfiles files.
#![cfg(unix)]

mod common;

use common::{TempDir, build_deb, deb_dir};
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;
use std::process::Command;

fn unit() -> String {
    fs::read_to_string(deb_dir().join("jdvd.service")).unwrap()
}

/// The unit's directive lines (no comments).
fn directives(text: &str) -> Vec<&str> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect()
}

fn on_path(tool: &str) -> bool {
    Command::new("which")
        .arg(tool)
        .output()
        .is_ok_and(|o| o.status.success())
}

#[test]
fn unit_description_names_jollydv() {
    assert!(
        unit().lines().any(|l| l == "Description=JollyDV server"),
        "{}",
        unit()
    );
}

#[test]
fn unit_directives() {
    let text = unit();
    let lines = directives(&text);
    for want in [
        "Delegate=yes",
        "EnvironmentFile=-/etc/default/jdvd",
        "ExecStart=/usr/lib/jdv/jdvd --web-dir /usr/share/jdv/web --agent-path /usr/lib/jdv/jdv-agent $JDVD_OPTS",
        "ExecStartPre=/usr/bin/systemd-tmpfiles --create /usr/lib/tmpfiles.d/jdv.conf",
        "RuntimeDirectory=jdv",
        "StateDirectory=jdv",
        "Restart=on-failure",
        "RestartPreventExitStatus=2",
    ] {
        assert!(lines.contains(&want), "the unit lacks {want}");
    }
    for bad in [
        "LimitCORE",
        "ProtectSystem",
        "ProtectHome",
        "PrivateTmp",
        "NoNewPrivileges",
    ] {
        assert!(
            !lines.iter().any(|l| l.starts_with(bad)),
            "the unit has {bad}"
        );
    }
}

#[test]
fn unit_verifies() {
    if !on_path("systemd-analyze") {
        eprintln!("skipped: no systemd-analyze");
        return;
    }
    let t = TempDir::new();
    let stub = t.path().join("stub");
    fs::copy("/bin/true", &stub).unwrap();
    fs::set_permissions(&stub, fs::Permissions::from_mode(0o755)).unwrap();
    let stub = stub.to_str().unwrap();
    let text = unit()
        .replace("/usr/lib/jdv/jdvd ", &format!("{stub} "))
        .replace("/usr/bin/systemd-tmpfiles ", &format!("{stub} "));
    let path = t.path().join("jdvd.service");
    fs::write(&path, text).unwrap();
    let out = Command::new("systemd-analyze")
        .args(["verify", "--man=no"])
        .arg(&path)
        .output()
        .unwrap();
    let all = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let bad: Vec<_> = all.lines().filter(|l| l.contains("jdvd.service")).collect();
    assert!(bad.is_empty(), "systemd-analyze verify: {bad:?}");
}

#[test]
fn defaults_name_every_flag() {
    let main = Path::new(env!("CARGO_MANIFEST_DIR")).join("../jdvd/src/main.rs");
    let main = fs::read_to_string(main).unwrap();
    let start = main.find("const HELP: &str = \"").expect("HELP");
    let help = &main[start..main[start..].find("\";").unwrap() + start];
    let defaults = fs::read_to_string(deb_dir().join("jdvd.default")).unwrap();
    let mut n = 0;
    for flag in help.split_whitespace().filter(|w| w.starts_with("--")) {
        if flag == "--help" {
            continue;
        }
        n += 1;
        assert!(defaults.contains(flag), "jdvd.default lacks {flag}");
    }
    assert!(n >= 9, "found only {n} flags in HELP");
    assert!(defaults.contains("JDV_LOG"));
    assert!(defaults.contains("--openh264-path PATH    leave this alone"));
    assert!(defaults.contains("JDVD_OPTS=\"\""));
    // The OpenH264 attribution and the source URL.
    assert!(defaults.contains(
        "#                           OpenH264 Video Codec provided by Cisco Systems, Inc.\n"
    ));
    assert!(defaults.contains(
        "#   --source-url URL        where this build's source code is (default: this build's repository)\n"
    ));
    // The file-transfer and clipboard switches (#1202).
    assert!(defaults.contains(
        "#   --file-transfer on|off  file upload and download; off refuses each offer and makes no jdv-files folder (default: on)\n\
         #   --clipboard on|off      clipboard text both ways; off relays none (default: on)\n"
    ));
}

/// The licence's identity in the root files.
#[test]
fn the_licence_is_apache_2_0() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let cargo = fs::read_to_string(root.join("Cargo.toml")).unwrap();
    let table = cargo
        .split("[workspace.package]")
        .nth(1)
        .expect("[workspace.package]");
    let table = table.split("\n[").next().unwrap();
    assert!(
        table.lines().any(|l| l == "license = \"Apache-2.0\""),
        "{table}"
    );
    let deny = fs::read_to_string(root.join("deny.toml")).unwrap();
    let allow = deny.split("\nallow = [").nth(1).expect("allow = [");
    let allow = &allow[..allow.find("\n]").expect("]")];
    for id in [
        "AGPL-3.0-or-later",
        "AGPL-3.0-only",
        "GPL-3.0-or-later",
        "GPL-3.0-only",
        "GPL-2.0-or-later",
    ] {
        assert!(
            !allow.contains(&format!("\"{id}\"")),
            "deny.toml allows {id}"
        );
    }
    let notice = fs::read_to_string(root.join("NOTICE")).unwrap();
    assert_eq!(notice, "JollyDV\nCopyright (C) 2026 the JollyDV authors\n");
    let licence = fs::read_to_string(root.join("LICENSE")).unwrap();
    assert!(licence.contains("Apache License"), "LICENSE");
    assert!(licence.contains("Version 2.0, January 2004"), "LICENSE");
}

/// The defaults file says where jdvd listens after the install and shows the two steps that expose a host.
#[test]
fn defaults_show_the_two_steps_that_expose_a_host() {
    let defaults = fs::read_to_string(deb_dir().join("jdvd.default")).unwrap();
    let at = |text: &str| defaults.find(text).unwrap_or_else(|| panic!("no {text:?}"));
    let loopback = at("serves this machine only");
    let first = at("#   1. --listen ADDR:PORT");
    let second = at("#   2. A certificate");
    assert!(loopback < first && first < second);
    let rest = &defaults[second..];
    assert!(rest.contains("--tls-cert and --tls-key") && rest.contains("--self-signed-ok"));
    assert!(defaults.contains("With neither step, jdvd serves the loopback addresses only."));
    // The example exposes a host both ways the file names.
    assert!(defaults.contains("#   JDVD_OPTS=\"--listen 0.0.0.0:8443 --tls-cert "));
    assert!(defaults.contains("#   JDVD_OPTS=\"--listen 0.0.0.0:8443 --self-signed-ok\""));
}

/// The defaults file says when to name a trusted source: users who share one address, as a class behind one router.
#[test]
fn defaults_say_to_name_the_networks_the_users_come_from() {
    let defaults = fs::read_to_string(deb_dir().join("jdvd.default")).unwrap();
    let text = "Name the networks your users come from with --trusted-source CIDR";
    assert!(defaults.contains(text), "jdvd.default lacks {text:?}");
}

// `jdvd.default` names `--webtransport`, off by default.
#[test]
fn defaults_name_webtransport() {
    let defaults = fs::read_to_string(deb_dir().join("jdvd.default")).unwrap();
    let line = defaults
        .lines()
        .find(|l| l.contains("--webtransport on|off"))
        .expect("jdvd.default lacks --webtransport on|off");
    assert!(line.contains("default: off"), "{line}");
    // The package's jdvd is built without it.
    let rest = "(default: off; on is refused:\n#                           the package is built without WebTransport)\n";
    assert!(defaults.contains(rest), "{line}");
}

// `jdvd.default` names the two file quotas, with their ranges and defaults.
#[test]
fn defaults_name_file_quota() {
    let defaults = fs::read_to_string(deb_dir().join("jdvd.default")).unwrap();
    assert!(defaults.contains(
        "#   --file-quota-transfers N  file transfers per session per rolling hour, 1 to 10000 (default: 1000)\n"
    ));
    assert!(defaults.contains(
        "#   --file-quota-gib N      GiB offered per session per rolling hour, 1 to 1024 (default: 16)\n"
    ));
}

/// The file flags and `--audio` appear in `jdvd.default` in `--help`'s order (#1599).
#[test]
fn defaults_list_the_file_flags_in_helps_order() {
    let main = Path::new(env!("CARGO_MANIFEST_DIR")).join("../jdvd/src/main.rs");
    let main = fs::read_to_string(main).unwrap();
    let start = main.find("const HELP: &str = \"").expect("HELP");
    let help = &main[start..main[start..].find("\";").unwrap() + start];
    let defaults = fs::read_to_string(deb_dir().join("jdvd.default")).unwrap();
    let flags = [
        "--file-transfer ",
        "--file-quota-transfers ",
        "--file-quota-gib ",
        "--audio ",
    ];
    let at = |text: &str, f: &str| text.find(f).unwrap_or_else(|| panic!("no {f}"));
    let order = |text: &str| {
        let mut v: Vec<_> = flags.iter().map(|f| (at(text, f), *f)).collect();
        v.sort();
        v.into_iter().map(|(_, f)| f).collect::<Vec<_>>()
    };
    assert_eq!(order(help), flags, "--help");
    assert_eq!(order(&defaults), flags, "jdvd.default");
}

#[test]
fn packed_files() {
    let t = TempDir::new();
    let deb = build_deb(&t);
    let x = t.path().join("x");
    let c = t.path().join("c");
    for (flag, dir) in [("-x", &x), ("-e", &c)] {
        let st = Command::new("dpkg-deb")
            .arg(flag)
            .arg(&deb)
            .arg(dir)
            .status()
            .unwrap();
        assert!(st.success());
    }
    let data = Path::new(env!("CARGO_MANIFEST_DIR")).join("data");
    for (packed, src) in [
        ("etc/pam.d/jdv", data.join("pam.d/jdv")),
        ("etc/X11/jdv-dummy.conf", data.join("jdv-dummy.conf")),
        ("etc/default/jdvd", deb_dir().join("jdvd.default")),
        (
            "usr/lib/systemd/system/jdvd.service",
            deb_dir().join("jdvd.service"),
        ),
        (
            "usr/lib/tmpfiles.d/jdv.conf",
            deb_dir().join("jdv.tmpfiles"),
        ),
        (
            "etc/xdg/xfce4/terminal/accels.scm",
            deb_dir().join("xfce4-terminal-accels.scm"),
        ),
        // Hides xiccd's autostart.
        (
            "usr/share/jdv/xdg/autostart/xiccd.desktop",
            data.join("xiccd.desktop"),
        ),
        // NOTICE, byte for byte and uncompressed.
        (
            "usr/share/doc/jollydv/NOTICE",
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../NOTICE"),
        ),
    ] {
        assert_eq!(fs::read(x.join(packed)).unwrap(), fs::read(src).unwrap());
        assert_eq!(fs::metadata(x.join(packed)).unwrap().mode() & 0o7777, 0o644);
    }
    // Only the documentation and overrides paths move.
    for new in [
        "usr/share/doc/jollydv/copyright",
        "usr/share/doc/jollydv/changelog.Debian.gz",
        "usr/share/lintian/overrides/jollydv",
    ] {
        assert!(x.join(new).is_file(), "no {new}");
    }
    for old in ["usr/share/doc/jdv", "usr/share/lintian/overrides/jdv"] {
        assert!(!x.join(old).exists(), "{old} is still packed");
    }
    let xiccd = fs::read_to_string(x.join("usr/share/jdv/xdg/autostart/xiccd.desktop")).unwrap();
    assert!(xiccd.lines().any(|l| l == "Hidden=true"), "{xiccd}");
    let conffiles = fs::read_to_string(c.join("conffiles")).unwrap();
    let mut got: Vec<_> = conffiles.lines().collect();
    got.sort();
    assert_eq!(
        got,
        [
            "/etc/X11/jdv-dummy.conf",
            "/etc/default/jdvd",
            "/etc/pam.d/jdv",
            "/etc/xdg/xfce4/terminal/accels.scm"
        ]
    );
}

/// The PAM file's non-comment lines are exactly the login stack, in order.
#[test]
fn pam_stack_is_the_login_stack() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("data/pam.d/jdv");
    let text = fs::read_to_string(path).unwrap();
    assert_eq!(
        directives(&text),
        [
            "auth required pam_unix.so nodelay",
            "account required pam_nologin.so",
            "account required pam_unix.so",
            "session required pam_limits.so",
            "session required pam_env.so readenv=1 user_readenv=0",
            "session required pam_env.so readenv=1 envfile=/etc/default/locale user_readenv=0",
            "session optional pam_keyinit.so force revoke",
            "session required pam_loginuid.so",
            "session required pam_unix.so",
            "session required pam_systemd.so",
        ]
    );
    let header = text.lines().next().unwrap();
    assert!(header.starts_with('#'), "{header}");
    assert!(
        header.contains("/etc/pam.d/jdv") && header.contains("logind session"),
        "the header names the installed path and the logind session"
    );
}

/// Depends names xfce4-terminal, and /usr/lib/jdv/x-terminal-emulator (the x-terminal-emulator alternative
/// postinst installs) is a relative symlink to /usr/bin/xfce4-terminal.wrapper.
#[test]
fn terminal_is_xfce4_terminal() {
    let t = TempDir::new();
    let deb = build_deb(&t);
    let x = t.path().join("x");
    let c = t.path().join("c");
    for (flag, dir) in [("-x", &x), ("-e", &c)] {
        let st = Command::new("dpkg-deb")
            .arg(flag)
            .arg(&deb)
            .arg(dir)
            .status()
            .unwrap();
        assert!(st.success());
    }
    let control = fs::read_to_string(c.join("control")).unwrap();
    let depends = control
        .lines()
        .find_map(|l| l.strip_prefix("Depends: "))
        .expect("Depends");
    assert!(
        depends.split(", ").any(|d| d == "xfce4-terminal"),
        "Depends: {depends}"
    );
    let link = fs::read_link(x.join("usr/lib/jdv/x-terminal-emulator")).unwrap();
    assert!(link.is_relative(), "{link:?}");
    let mut target = std::path::PathBuf::from("/usr/lib/jdv");
    for part in link.components() {
        match part {
            std::path::Component::ParentDir => assert!(target.pop()),
            std::path::Component::Normal(p) => target.push(p),
            other => panic!("{link:?}: {other:?}"),
        }
    }
    assert_eq!(target, Path::new("/usr/bin/xfce4-terminal.wrapper"));
}

/// The package recommends only a sound server, and no browser: on Ubuntu the `firefox` package installs a snap, and
/// an install with recommended packages would then fail whenever the Snap Store can't be reached.
#[test]
fn recommends_a_sound_server_and_no_browser() {
    let t = TempDir::new();
    let deb = build_deb(&t);
    let c = t.path().join("c");
    let st = Command::new("dpkg-deb")
        .arg("-e")
        .arg(&deb)
        .arg(&c)
        .status()
        .unwrap();
    assert!(st.success());
    let control = fs::read_to_string(c.join("control")).unwrap();
    assert!(
        control
            .lines()
            .any(|l| l == "Recommends: pipewire-pulse | pulseaudio"),
        "{control}"
    );
    assert!(!control.contains("firefox"), "{control}");
}

/// Every regular file under `dir`, relative to `base`.
fn files_under(base: &Path, dir: &Path, out: &mut Vec<String>) {
    for e in fs::read_dir(dir).unwrap() {
        let e = e.unwrap();
        let p = e.path();
        let ty = e.file_type().unwrap();
        if ty.is_dir() {
            files_under(base, &p, out);
        } else if ty.is_file() {
            out.push(p.strip_prefix(base).unwrap().to_str().unwrap().to_string());
        }
    }
}

/// md5sums lists the regular files minus the conffiles, sorted, and checks out.
#[test]
fn md5sums_match_the_files() {
    let t = TempDir::new();
    let deb = build_deb(&t);
    let x = t.path().join("x");
    let c = t.path().join("c");
    for (flag, dir) in [("-x", &x), ("-e", &c)] {
        let st = Command::new("dpkg-deb")
            .arg(flag)
            .arg(&deb)
            .arg(dir)
            .status()
            .unwrap();
        assert!(st.success());
    }
    let sums = c.join("md5sums");
    assert_eq!(fs::metadata(&sums).unwrap().mode() & 0o7777, 0o644);
    let conffiles = fs::read_to_string(c.join("conffiles")).unwrap();
    let mut want = Vec::new();
    files_under(&x, &x, &mut want);
    want.retain(|f| !conffiles.lines().any(|l| l.trim_start_matches('/') == f));
    want.sort();
    let text = fs::read_to_string(&sums).unwrap();
    let got: Vec<&str> = text
        .lines()
        .map(|l| l.split_once("  ").expect("md5sum line").1)
        .collect();
    assert_eq!(got, want);
    let st = Command::new("md5sum")
        .arg("-c")
        .arg("--quiet")
        .arg(&sums)
        .current_dir(&x)
        .status()
        .unwrap();
    assert!(st.success(), "md5sum -c failed");
}

/// /usr/share/jdv/licenses.txt, 0644, uncompressed, its parts in order.
#[test]
fn licenses_file_is_packed_in_order() {
    let t = TempDir::new();
    let deb = build_deb(&t);
    let x = t.path().join("x");
    let st = Command::new("dpkg-deb")
        .arg("-x")
        .arg(&deb)
        .arg(&x)
        .status()
        .unwrap();
    assert!(st.success());
    let path = x.join("usr/share/jdv/licenses.txt");
    assert_eq!(fs::metadata(&path).unwrap().mode() & 0o7777, 0o644);
    let text = fs::read_to_string(&path).unwrap();
    let mut lines = text.lines();
    assert_eq!(lines.next(), Some("JollyDV"));
    assert_eq!(lines.next(), Some("Copyright (C) 2026 the JollyDV authors"));
    // The warranty line names the licence.
    assert_eq!(
        lines.next(),
        Some(
            "JollyDV comes with ABSOLUTELY NO WARRANTY. It is free software: you may share and change it \
             under the Apache License, Version 2.0."
        )
    );
    let rule = "=".repeat(78);
    assert_eq!(text.matches(&format!("\n{rule}\n")).count(), 3, "{text}");
    let mut from = 0;
    for want in [
        "Apache License\n",
        "stub-crate 1.0.0 MIT\n",
        "OpenH264 Video Codec provided by Cisco Systems, Inc.\n",
        "The OpenH264 binary is not part of this package: it is fetched from Cisco only if the administrator turns the option on.\n",
        "About The Cisco-Provided Binary of OpenH264 Video Codec\n",
    ] {
        let at = text[from..]
            .find(want)
            .unwrap_or_else(|| panic!("{want:?} missing or out of order"));
        from += at + want.len();
    }
}

/// The unit's Documentation= is the workspace repository URL.
#[test]
fn unit_documentation_is_the_repository() {
    let cargo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../Cargo.toml");
    let cargo = fs::read_to_string(cargo).unwrap();
    let repo = cargo
        .lines()
        .find_map(|l| l.strip_prefix("repository = \""))
        .and_then(|l| l.strip_suffix('"'))
        .expect("repository");
    let want = format!("Documentation={repo}");
    assert!(
        directives(&unit()).contains(&want.as_str()),
        "the unit lacks {want}"
    );
}

/// An empty, root-owned /etc/jdv/branding/ (0755); the logo path and size cap match jdvd's bundle.rs; the guide.
#[test]
fn branding_directory_and_guide() {
    let t = TempDir::new();
    let deb = build_deb(&t);
    let out = Command::new("dpkg-deb")
        .arg("--contents")
        .arg(&deb)
        .output()
        .unwrap();
    let listing = String::from_utf8_lossy(&out.stdout).into_owned();
    let dir: Vec<Vec<&str>> = listing
        .lines()
        .map(|l| l.split_whitespace().collect::<Vec<_>>())
        .filter(|e| e.len() == 6 && e[5].starts_with("./etc/jdv/branding"))
        .collect();
    assert_eq!(dir.len(), 1, "{listing}");
    assert_eq!(&dir[0][..2], ["drwxr-xr-x", "root/root"], "{listing}");
    assert_eq!(dir[0][5], "./etc/jdv/branding/");

    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let bundle = fs::read_to_string(root.join("crates/jdvd/src/bundle.rs")).unwrap();
    assert!(bundle.contains("BRAND_LOGO: &str = \"/etc/jdv/branding/logo.png\""));
    assert!(bundle.contains("BRAND_MAX_BYTES: u64 = 262_144"));
    let guide = fs::read_to_string(root.join("docs/branding.md")).unwrap();
    for want in [
        "/etc/jdv/branding/logo.png",
        "480×160",
        "240×80",
        "256 KiB",
        "2048",
        "transparent",
        "systemctl restart jdvd",
    ] {
        assert!(guide.contains(want), "docs/branding.md lacks {want}");
    }
}

fn is_root() -> bool {
    Command::new("id")
        .arg("-u")
        .output()
        .is_ok_and(|o| o.stdout == b"0\n")
}

#[test]
fn tmpfiles_repairs_x11_unix() {
    if !is_root() {
        eprintln!("skipped: not root");
        return;
    }
    let t = TempDir::new();
    let dir = t.path().join("tmp/.X11-unix");
    fs::create_dir_all(&dir).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
    let st = Command::new("chown")
        .args(["1000:1000"])
        .arg(&dir)
        .status()
        .unwrap();
    assert!(st.success());
    let st = Command::new("systemd-tmpfiles")
        .arg(format!("--root={}", t.path().display()))
        .arg("--create")
        .arg(deb_dir().join("jdv.tmpfiles"))
        .status()
        .unwrap();
    assert!(st.success());
    let m = fs::metadata(&dir).unwrap();
    assert_eq!((m.uid(), m.gid(), m.mode() & 0o7777), (0, 0, 0o1777));
}
