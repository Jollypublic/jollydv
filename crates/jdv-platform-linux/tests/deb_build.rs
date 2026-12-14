//! build-deb.sh packs the stubs at the package's paths with explicit modes.
#![cfg(unix)]

mod common;

use common::{STUB_NOTICES, STUB_SHA, TempDir, build_command, build_deb, stub_inputs};
use std::path::Path;
use std::process::Command;

/// The package's dependencies, each an entry of `Depends`.
const DEPENDS: &str = "xserver-xorg-core, xserver-xorg-video-dummy, x11-xkb-utils, xfce4, xfce4-terminal, dbus-x11, \
    dbus-daemon, systemd, init-system-helpers (>= 1.54~), debconf (>= 0.5) | debconf-2.0, curl, bzip2, passwd, \
    libvpx9 (>= 1.14.0-1ubuntu2.3)";
const DIR: &str = "drwxr-xr-x";
const FILE: &str = "-rw-r--r--";
const EXE: &str = "-rwxr-xr-x";

/// A key of the root Cargo.toml's `[workspace.package]`.
fn workspace_field(key: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../Cargo.toml");
    let text = std::fs::read_to_string(path).unwrap();
    let mut section = false;
    for line in text.lines() {
        if line.starts_with('[') {
            section = line.trim() == "[workspace.package]";
        } else if section
            && let Some((k, v)) = line.split_once('=')
            && k.trim() == key
        {
            return v.trim().trim_matches('"').to_string();
        }
    }
    panic!("no {key} in [workspace.package]");
}

/// Runs `cmd`, which must succeed, and returns its stdout.
fn run(cmd: &mut Command) -> String {
    let out = cmd.output().unwrap();
    assert!(out.status.success(), "{cmd:?} failed");
    String::from_utf8(out.stdout).unwrap()
}

fn field(deb: &Path, name: &str) -> String {
    let out = run(Command::new("dpkg-deb").arg("--field").arg(deb).arg(name));
    out.trim().to_string()
}

#[test]
fn control_fields() {
    let t = TempDir::new();
    let deb = build_deb(&t);
    // The package is jollydv and takes over jdv.
    assert_eq!(field(&deb, "Package"), "jollydv");
    assert_eq!(field(&deb, "Breaks"), "jdv (<< 0.2.0~)");
    assert_eq!(field(&deb, "Replaces"), "jdv (<< 0.2.0~)");
    let control = run(Command::new("dpkg-deb")
        .arg("--info")
        .arg(&deb)
        .arg("control"));
    for absent in ["Provides:", "Conflicts:"] {
        assert!(!control.lines().any(|l| l.starts_with(absent)), "{control}");
    }
    assert_eq!(field(&deb, "Architecture"), "amd64");
    assert_eq!(field(&deb, "Section"), "x11");
    assert_eq!(field(&deb, "Priority"), "optional");
    assert_eq!(field(&deb, "Homepage"), workspace_field("repository"));
    assert!(!field(&deb, "Maintainer").is_empty());
    assert!(!field(&deb, "Description").is_empty());

    // <workspace version>~git<14 digits>.<7 hex>, the hex being the --sha's prefix.
    let version = field(&deb, "Version");
    let prefix = format!("{}~git", workspace_field("version").replace('-', "~"));
    let rest = version.strip_prefix(&prefix).expect(&version);
    let (stamp, hex) = rest.split_once('.').expect(&version);
    assert_eq!(stamp.len(), 14, "{version}");
    assert!(stamp.bytes().all(|b| b.is_ascii_digit()), "{version}");
    assert_eq!(hex, &STUB_SHA[..7], "{version}");
    // The same version as a pattern, `<workspace version>~git[0-9]{14}\.[0-9a-f]{7}`, which sorts above every jdv
    // build.
    let rest = version.strip_prefix(&prefix).expect(&version);
    let (stamp, hex) = rest.split_once('.').expect(&version);
    assert!(
        stamp.len() == 14 && stamp.bytes().all(|b| b.is_ascii_digit()),
        "{version}"
    );
    assert!(
        hex.len() == 7
            && hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "{version}"
    );
    let name = deb.file_name().unwrap().to_str().unwrap();
    assert_eq!(name, format!("jollydv_{version}_amd64.deb"));
    // Exactly one .deb in --out.
    let debs: Vec<_> = std::fs::read_dir(deb.parent().unwrap())
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .filter(|n| n.to_string_lossy().ends_with(".deb"))
        .collect();
    assert_eq!(debs, [name], "{debs:?}");

    let depends = field(&deb, "Depends");
    let entries: Vec<&str> = depends.split(',').map(str::trim).collect();
    for want in DEPENDS.split(", ") {
        assert!(entries.contains(&want), "{want} not in Depends: {depends}");
    }
    // The codec library once, at the release with the VP9 encoder fix, never dpkg-shlibdeps' lower bound beside it.
    let vpx: Vec<_> = entries
        .iter()
        .filter(|e| e.starts_with("libvpx9"))
        .collect();
    assert_eq!(vpx, [&"libvpx9 (>= 1.14.0-1ubuntu2.3)"], "{depends}");
    // The logind session's packages.
    for want in ["libpam-systemd", "dbus-user-session", "x11-common"] {
        assert!(entries.contains(&want), "{want} not in Depends: {depends}");
    }
}

#[test]
fn contents_paths_modes_owners() {
    let t = TempDir::new();
    let deb = build_deb(&t);
    let listing = run(Command::new("dpkg-deb").arg("--contents").arg(&deb));
    // "<mode> <owner>/<group> <size> <date> <time> <path>"
    let entries: Vec<Vec<&str>> = listing
        .lines()
        .map(|l| l.split_whitespace().collect())
        .collect();
    for e in &entries {
        // The one symlink, "<...> <path> -> <target>".
        if e[0] == "lrwxrwxrwx" {
            assert_eq!(e[1], "root/root", "{e:?}");
            assert_eq!(
                e[5..],
                [
                    "./usr/lib/jdv/x-terminal-emulator",
                    "->",
                    "../../bin/xfce4-terminal.wrapper"
                ]
            );
            continue;
        }
        assert_eq!(e.len(), 6, "{e:?}");
        assert_eq!(e[1], "root/root", "{e:?}");
        // Only 0755 directories, 0644 files and 0755 executables: nothing group- or other-writable.
        assert!([DIR, FILE, EXE].contains(&e[0]), "{e:?}");
    }
    let expected = [
        ("./usr/lib/jdv/", DIR),
        ("./usr/lib/jdv/jdvd", EXE),
        ("./usr/lib/jdv/jdv-agent", EXE),
        ("./usr/lib/jdv/jdv-session-worker", EXE),
        ("./usr/bin/jdv", EXE),
        ("./usr/share/jdv/web/", DIR),
        ("./usr/share/jdv/web/index.html", FILE),
        ("./usr/share/jdv/web/assets/", DIR),
        ("./usr/share/jdv/web/assets/app.js", FILE),
        ("./usr/share/doc/jollydv/", DIR),
        ("./usr/share/doc/jollydv/third-party-licenses.txt.gz", FILE),
    ];
    for (path, mode) in expected {
        let found = entries.iter().find(|e| e[5] == path).map(|e| e[0]);
        assert_eq!(found, Some(mode), "{path} in\n{listing}");
    }
    // The container tests' library and client stay out of the package.
    for name in ["test-lib.sh", "test_client.py"] {
        assert!(!listing.contains(name), "{name} in\n{listing}");
    }
}

#[test]
fn notices_packed_gzipped() {
    let t = TempDir::new();
    let deb = build_deb(&t);
    let root = t.path().join("x");
    run(Command::new("dpkg-deb").arg("-x").arg(&deb).arg(&root));
    let gz = root.join("usr/share/doc/jollydv/third-party-licenses.txt.gz");
    assert_eq!(run(Command::new("gunzip").arg("-c").arg(gz)), STUB_NOTICES);
}

#[test]
fn missing_flag_named() {
    for flag in ["--bin-dir", "--web-dir", "--notices", "--sha", "--out"] {
        let t = TempDir::new();
        let stubs = stub_inputs(t.path());
        // The stub command line without `flag` and its value.
        let mut args: Vec<_> = build_command(&t, &stubs)
            .get_args()
            .map(|a| a.to_owned())
            .collect();
        let i = args.iter().position(|a| a == flag).unwrap();
        args.drain(i..i + 2);
        let out = Command::new("bash")
            .args(&args)
            .env("TMPDIR", t.path())
            .output()
            .unwrap();
        assert!(!out.status.success(), "ran without {flag}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        // "is missing": the usage line names every flag.
        assert!(stderr.contains(&format!("{flag} is missing")), "{stderr}");
        assert!(
            !t.path().join("out").exists(),
            "wrote output without {flag}"
        );
    }
}
