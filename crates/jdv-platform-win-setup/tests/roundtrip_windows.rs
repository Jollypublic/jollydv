//! The Windows round trip on a hosted CI runner: install, upgrade, uninstall and the refusals, on a real machine.
//!
//! It is `#[ignore]`d, so a plain `cargo test` lists it as ignored, never as passed: windows.yml's job `roundtrip` runs
//! it with `--ignored`, elevated. Even then it prints `skipped: JDV_SETUP_ROUNDTRIP unset` and passes unless
//! `JDV_SETUP_ROUNDTRIP=1`; with it, `JDV_SETUP_SOURCE` must name an extracted release zip, or the test fails. It
//! drives the built `jdv-setup` and reads the machine with Windows' own tools, each by its absolute System32 path.
//! What it makes outside the two directories is under `std::env::temp_dir()`, removed on drop. The steps share one machine, so they run in order in one test.
#![cfg(windows)]

use std::fs;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use jdv_platform_win_setup::args;
use jdv_platform_win_setup::names::{
    INSTALL_DIR_NAME, PORT, RULE_GROUP, RULE_NAME, SERVICE_NAME, UNINSTALL_KEY_NAME,
};
use jdv_platform_win_setup::plan::{KEPT_MARKER_NAME, MANIFEST_NAME};

const UNINSTALL: &str = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";
const MARKER: &str = "JdvRoundTripMarker";
const SYSTEM: &str = r"NT AUTHORITY\SYSTEM";
const ADMINS: &str = r"BUILTIN\Administrators";

/// `%SystemRoot%\System32\<tool>`.
fn system32(tool: &str) -> PathBuf {
    Path::new(&std::env::var_os("SystemRoot").expect("SystemRoot"))
        .join("System32")
        .join(tool)
}

/// Runs a System32 tool: whether it exited 0, and its output and error text.
#[rustfmt::skip]
fn tool(name: &str, args: &[&str]) -> (bool, String) {
    let out = Command::new(system32(name)).args(args).output().expect(name);
    (out.status.success(), String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr))
}

/// Runs a `jdv-setup`, by default the one this crate built: its exit code and its output.
fn setup(exe: Option<&Path>, args: &[&str]) -> (i32, String) {
    let exe = exe.map_or_else(
        || PathBuf::from(env!("CARGO_BIN_EXE_jdv-setup")),
        Path::to_path_buf,
    );
    let out = Command::new(exe).args(args).output().expect("jdv-setup");
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    (out.status.code().unwrap_or(-1), text)
}

/// `%ProgramFiles%\JollyDV` or `%ProgramData%\JollyDV`.
fn known(var: &str) -> PathBuf {
    Path::new(&std::env::var_os(var).expect(var)).join("JollyDV")
}

fn utf8(path: &Path) -> &str {
    path.to_str().expect("a UTF-8 path")
}

/// What it compares: services named `jdvd`, the rules of group `JollyDV`, the Uninstall key and both directories.
#[derive(Debug, PartialEq, Eq)]
struct Snapshot(bool, String, bool, bool, bool);

#[rustfmt::skip]
fn snapshot() -> Snapshot {
    let script = format!("Get-NetFirewallRule -Group '{RULE_GROUP}' -ErrorAction SilentlyContinue | ForEach-Object Name");
    let (_, rules) = tool(r"WindowsPowerShell\v1.0\powershell.exe", &["-NoProfile", "-Command", &script]);
    let key = tool("reg.exe", &["query", &format!(r"{UNINSTALL}\{UNINSTALL_KEY_NAME}")]).0;
    let service = tool("sc.exe", &["query", SERVICE_NAME]).0;
    Snapshot(service, rules.trim().to_owned(), key, known("ProgramFiles").exists(), known("ProgramData").exists())
}

/// A tool's output with every run of whitespace made one space, so its aligned columns compare as words.
fn words(name: &str, args: &[&str]) -> String {
    let (ok, out) = tool(name, args);
    assert!(ok, "{name} {args:?}: {out}");
    out.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// The rights `icacls` lists for `principal` on `path`, or `None`.
#[rustfmt::skip]
fn rights(path: &Path, principal: &str) -> Option<String> {
    let out = words("icacls.exe", &[utf8(path)]);
    out.split_once(&format!("{principal}:")).map(|(_, r)| r.split(' ').next().unwrap_or_default().to_owned())
}

/// The witnesses after an install: the service, the firewall rule and both directories' access lists.
#[rustfmt::skip]
fn witnesses() {
    let qc = words("sc.exe", &["qc", SERVICE_NAME]);
    let exe = format!(r"\{INSTALL_DIR_NAME}\jdvd.exe");
    for want in ["TYPE : 10 WIN32_OWN_PROCESS", "START_TYPE : 2 AUTO_START", "SERVICE_START_NAME : LocalSystem", &exe] {
        assert!(qc.contains(want), "{want}: {qc}");
    }
    // The service SID that the firewall rule's service condition matches.
    let sid = words("sc.exe", &["qsidtype", SERVICE_NAME]);
    assert!(sid.contains("SERVICE_SID_TYPE: UNRESTRICTED"), "{sid}");
    let failure = words("sc.exe", &["qfailure", SERVICE_NAME]);
    assert!(failure.contains("RESET_PERIOD (in seconds) : 86400"), "{failure}");
    let delays = "RESTART -- Delay = 2000 milliseconds. RESTART -- Delay = 2000 milliseconds. RESTART -- Delay = 60000";
    assert!(failure.contains(delays), "{failure}");
    let rule = words("netsh.exe", &["advfirewall", "firewall", "show", "rule", &format!("name={RULE_NAME}")]);
    for want in ["Direction: In", "Protocol: TCP", "LocalPort: 8443", "Action: Allow"] {
        assert!(rule.contains(want), "{want}: {rule}");
    }
    for (dir, principal) in [("ProgramFiles", SYSTEM), ("ProgramFiles", ADMINS), ("ProgramData", SYSTEM), ("ProgramData", ADMINS)] {
        assert_eq!(rights(&known(dir), principal).as_deref(), Some("(OI)(CI)(F)"), "{principal} on {dir}");
    }
    assert_eq!(rights(&known("ProgramFiles"), r"BUILTIN\Users").as_deref(), Some("(OI)(CI)(RX)"), "Users");
    assert_eq!(rights(&known("ProgramData"), r"BUILTIN\Users"), None, "Users on the data directory");
}

/// A directory under the temporary path, removed with its contents on drop (std's removal doesn't follow links).
struct Scratch(PathBuf);

impl Scratch {
    #[rustfmt::skip]
    fn new(name: &str) -> Self {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.subsec_nanos());
        let dir = std::env::temp_dir().join(format!("jdv-roundtrip-{name}-{}-{nanos}", std::process::id()));
        fs::create_dir(&dir).expect("a scratch directory");
        Self(dir)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn copy_tree(from: &Path, to: &Path) {
    for entry in fs::read_dir(from).expect("read the source") {
        let entry = entry.expect("an entry");
        let (path, target) = (entry.path(), to.join(entry.file_name()));
        if path.is_dir() {
            fs::create_dir(&target).expect("a directory");
            copy_tree(&path, &target);
        } else {
            fs::copy(&path, &target).expect("a file");
        }
    }
}

/// `icacls /setowner` on `path` (with `tree`, on everything under it), else a panic with each try's output. A file just
/// written can be held for a moment, as the hosted runner's scan of a new file does: try five times, three seconds
/// apart, and with /C report every file that fails. With /C icacls exits 0 past a file it couldn't change, so each
/// caller's next step judges the owner that results: the two source refusals check their reason, and an install adopts
/// the data directory only with its witness owned by Administrators.
#[rustfmt::skip]
fn set_owner(path: &Path, owner: &str, tree: bool) {
    let mut args = vec![utf8(path), "/setowner", owner, "/C", "/Q"];
    if tree { args.push("/T"); }
    let mut tries = Vec::new();
    let done = (0..5).any(|i| {
        if i > 0 { std::thread::sleep(Duration::from_secs(3)); }
        let (ok, out) = tool("icacls.exe", &args);
        tries.push(out);
        ok
    });
    assert!(done, "icacls /setowner {owner} on {}: {tries:?}", path.display());
}

/// A copy of the source that preflight accepts: owned by Administrators, writable by SYSTEM and Administrators alone.
/// The top folder gets just those two grants, the runner's own account removed (a folder made under its profile can
/// hold an explicit grant to it); everything below is reset to inherit from the top alone. Its access lists are
/// printed, for a run that fails.
#[rustfmt::skip]
fn protected_copy(source: &Path) -> Scratch {
    let copy = Scratch::new("source");
    copy_tree(source, &copy.0);
    let me = tool("whoami.exe", &["/user", "/fo", "csv", "/nh"]).1;
    let sid = me.trim().rsplit(',').next().unwrap_or_default().trim_matches('"').to_owned();
    assert!(sid.starts_with("S-1-"), "the runner account's SID: {me}");
    let top = ["/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F", "/remove:g"];
    let (ok, out) = tool("icacls.exe", &[&[utf8(&copy.0)][..], &top, &[&format!("*{sid}"), "/Q"]].concat());
    assert!(ok, "protect the copy: {out}");
    let below = copy.0.join("*");
    let (ok, out) = tool("icacls.exe", &[utf8(&below), "/reset", "/T", "/C", "/Q"]);
    assert!(ok, "reset what is below the copy: {out}");
    set_owner(&copy.0, "*S-1-5-32-544", true);
    for p in [copy.0.clone(), copy.0.join("jdvd.exe")] {
        eprintln!("protected copy: {}", tool("icacls.exe", &[utf8(&p)]).1.trim());
    }
    copy
}

/// The scope the installs give the firewall rule: an IPv4 and an IPv6 documentation range, written as numbers.
fn scope() -> String {
    let (v4, v6) = (
        Ipv4Addr::new(198, 51, 100, 0),
        Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0),
    );
    format!("{v4}/24,{v6}/32")
}

/// The rule's remote addresses as `netsh` shows them (its labels are English, as on the hosted runner), or `None`
/// when it finds no such rule.
#[rustfmt::skip]
fn rule_scope() -> Option<String> {
    let (ok, out) = tool("netsh.exe", &["advfirewall", "firewall", "show", "rule", &format!("name={RULE_NAME}")]);
    if !ok && out.contains("No rules match") { return None; }
    assert!(ok, "netsh show rule: {out}");
    let words = out.split_whitespace().collect::<Vec<_>>().join(" ");
    let (_, rest) = words.split_once("RemoteIP: ").unwrap_or_else(|| panic!("netsh shows no RemoteIP: {out}"));
    Some(rest.split(' ').next().unwrap_or_default().to_owned())
}

/// After a run that printed `out`: the rule admits [`scope`], in whatever form and order the firewall reports it,
/// and the run's output says so.
#[rustfmt::skip]
fn scoped(what: &str, out: &str) {
    let got = rule_scope().unwrap_or_else(|| panic!("{what}: no rule"));
    let want = args::parse_scope(&scope()).expect("the scope");
    assert!(args::scope_from(&got).same(&want), "{what}: the rule's remote addresses are {got}, not {}", scope());
    assert!(out.contains(&format!("firewall: TCP 8443 from {}", scope())), "{what}: {out}");
}

/// After an install or an upgrade: the service's command line, as `sc.exe qc` shows it, holds the installer's
/// `--listen` and the accepted built-in certificate; the service runs; and the port takes a connection.
#[rustfmt::skip]
fn listening(what: &str) {
    let qc = words("sc.exe", &["qc", SERVICE_NAME]);
    let listen = format!("--listen \"{}:{PORT}\"", Ipv4Addr::UNSPECIFIED);
    assert!(qc.contains(&listen) && qc.contains(" --self-signed-ok"), "{what}: {qc}");
    let state = words("sc.exe", &["query", SERVICE_NAME]);
    assert!(state.contains("STATE : 4 RUNNING"), "{what}: {state}");
    // The service reports that it runs a moment before it listens: try for half a minute.
    let port = SocketAddr::from((Ipv4Addr::LOCALHOST, PORT));
    let answers = (0..30).any(|_| {
        let ok = TcpStream::connect_timeout(&port, Duration::from_secs(1)).is_ok();
        if !ok { std::thread::sleep(Duration::from_secs(1)); }
        ok
    });
    assert!(answers, "{what}: nothing answers on {port}");
}

/// `jdv-setup install` from `source`, unattended and without OpenH264, with `more` flags.
#[rustfmt::skip]
fn install_with(source: &Path, more: &[&str]) -> (i32, String) {
    setup(None, &[&["install", "--source", utf8(source), "--yes", "--openh264", "no"], more].concat())
}

/// A first install's flags: the built-in certificate accepted, the rule's scope [`scope`].
fn install(source: &Path) -> (i32, String) {
    install_with(source, &["--self-signed-ok", "--remote-address", &scope()])
}

/// A first install refused: exit 1, and the machine as it was.
fn refused(source: &Path, what: &str) {
    refused_with(
        source,
        &["--self-signed-ok", "--remote-address", &scope()],
        what,
        "refused:",
    );
}

/// A first install with `more` flags refused, its output holding `why`: exit 1, and the machine as it was.
#[rustfmt::skip]
fn refused_with(source: &Path, more: &[&str], what: &str, why: &str) {
    let before = snapshot();
    let (code, out) = install_with(source, more);
    assert_eq!(code, 1, "{what}: {out}");
    assert!(out.contains(why), "{what} failed for another reason: {out}");
    assert_eq!(snapshot(), before, "{what} changed the machine");
}

/// The manifest's build replaced by another, so that the next install is an upgrade.
#[rustfmt::skip]
fn change_build() {
    let path = known("ProgramFiles").join(MANIFEST_NAME);
    let text = fs::read_to_string(&path).expect("the manifest");
    let changed: String = text.lines().map(|l| match l.split('\t').collect::<Vec<_>>()[..] {
        ["build", version, commit] => format!("build\t{version}-before\t{commit}\n"),
        _ => format!("{l}\n"),
    }).collect();
    assert_ne!(changed, text, "no build record");
    fs::write(&path, changed).expect("write the manifest");
}

/// `stage-uninstall`, then the staged copy's `uninstall --yes` and `extra`: its exit code and its output.
#[rustfmt::skip]
fn uninstall(extra: &[&str]) -> (i32, String) {
    let (code, out) = setup(None, &["stage-uninstall"]);
    assert_eq!(code, 0, "stage-uninstall: {out}");
    let staged = PathBuf::from(out.lines().rev().find(|l| !l.trim().is_empty()).expect("the copy's path").trim());
    let staged = if staged.is_dir() { staged.join("jdv-setup.exe") } else { staged };
    let manifest = known("ProgramFiles").join(MANIFEST_NAME);
    setup(Some(&staged), &[&["uninstall", "--manifest", utf8(&manifest), "--yes"], extra].concat())
}

#[rustfmt::skip]
fn round_trip(source: &Path, run: usize) {
    let before = snapshot();
    // No `--remote-address`: refused before any change, so there is no service and no rule.
    refused_with(source, &["--self-signed-ok"], "an install with no scope", "refused: no -RemoteAddress");
    // No certificate and no `--self-signed-ok`: refused the same way.
    let no_certificate = "refused: the service's command line holds no certificate";
    refused_with(source, &["--remote-address", &scope()], "an install with no certificate", no_certificate);
    assert!(!tool("sc.exe", &["query", SERVICE_NAME]).0 && rule_scope().is_none(), "run {run}: a service or a rule");
    let (code, out) = install(source);
    assert_eq!(code, 0, "run {run}, first install: {out}");
    scoped("the first install", &out);
    listening("the first install");
    let (_, out) = setup(None, &["check"]);
    let mut lines = out.lines().filter(|l| !l.trim().is_empty()).peekable();
    assert!(lines.peek().is_some() && lines.all(|l| l.contains(" PASS")), "run {run}, check: {out}");
    witnesses();

    // The upgrade keeps the service's registry key and, given neither flag, the rule's scope, `--listen` and the
    // accepted certificate.
    let key = format!(r"HKLM\SYSTEM\CurrentControlSet\Services\{SERVICE_NAME}");
    assert!(tool("reg.exe", &["add", &key, "/v", MARKER, "/t", "REG_DWORD", "/d", "1", "/f"]).0, "the marker");
    change_build();
    let (code, out) = install_with(source, &[]);
    assert_eq!(code, 0, "run {run}, upgrade: {out}");
    assert!(tool("reg.exe", &["query", &key, "/v", MARKER]).0, "run {run}: the service was recreated");
    scoped("the upgrade", &out);
    listening("the upgrade");

    // The same build again puts back what is gone: here `jdvd.exe` (once jdvd has let go of it) and the service.
    let exe = known("ProgramFiles").join("jdvd.exe");
    tool("sc.exe", &["stop", SERVICE_NAME]);
    let deleted = (0..60).any(|_| fs::remove_file(&exe).is_ok() || { std::thread::sleep(Duration::from_secs(1)); false });
    assert!(deleted && tool("sc.exe", &["delete", SERVICE_NAME]).0, "run {run}: delete jdvd.exe and the service");
    let (code, out) = install_with(source, &[]);
    assert!(code == 0 && exe.is_file() && tool("sc.exe", &["query", SERVICE_NAME]).0, "run {run}, repair: {out}");
    listening("the repair");

    // #2049: an uninstall without `--purge` keeps the data directory and its marker; an install adopts it.
    let data = known("ProgramData");
    fs::write(data.join("witness.txt"), "kept").expect("a witness in the data directory");
    // An install adopts the directory only if SYSTEM, Administrators or TrustedInstaller owns every file in it, and a
    // file the runner's account writes is owned by that account: give the witness to Administrators.
    set_owner(&data.join("witness.txt"), "*S-1-5-32-544", false);
    let (code, out) = uninstall(&[]);
    assert!(code == 0 && data.join(KEPT_MARKER_NAME).is_file(), "run {run}, plain uninstall: {out}");
    let (code, out) = install(source);
    assert_eq!(code, 0, "run {run}, an install over the kept directory: {out}");
    assert_eq!(fs::read_to_string(data.join("witness.txt")).ok().as_deref(), Some("kept"), "run {run}: the witness");
    assert!(!data.join(KEPT_MARKER_NAME).exists(), "run {run}: the marker is left");

    // A junction in the data directory: `--purge` removes it, never its target.
    let target = Scratch::new("junction-target");
    fs::write(target.0.join("witness.txt"), "kept").expect("a witness");
    let link = known("ProgramData").join("jdv-roundtrip-junction");
    assert!(tool("cmd.exe", &["/C", "mklink", "/J", utf8(&link), utf8(&target.0)]).0, "mklink /J");

    let (code, out) = uninstall(&["--purge"]);
    assert_eq!(code, 0, "run {run}, uninstall: {out}");
    assert_eq!(fs::read_to_string(target.0.join("witness.txt")).ok().as_deref(), Some("kept"), "run {run}: the target");
    assert_eq!(snapshot(), before, "run {run}: the machine after the uninstall");
    assert_eq!(rule_scope(), None, "run {run}: the uninstall left the rule");
}

#[test]
#[ignore = "runner: installs a service and a firewall rule; windows.yml's job `roundtrip` runs it"]
#[rustfmt::skip]
fn the_windows_round_trip() {
    if std::env::var("JDV_SETUP_ROUNDTRIP").as_deref() != Ok("1") { println!("skipped: JDV_SETUP_ROUNDTRIP unset"); return; }
    // Asked to run but given no source: a misconfigured job fails rather than passing untested.
    let source = std::env::var_os("JDV_SETUP_SOURCE").map(PathBuf::from).filter(|s| s.is_dir())
        .expect("JDV_SETUP_ROUNDTRIP=1 needs JDV_SETUP_SOURCE, an extracted release zip");
    for run in 1..=3 {
        round_trip(&source, run);
    }

    // Each first install below is refused with nothing changed. A kept data directory granting Users
    // read, its marker there, isn't adopted:
    assert_eq!(install(&source).0, 0, "an install to keep the data directory of");
    assert_eq!(uninstall(&[]).0, 0, "a plain uninstall");
    assert!(tool("icacls.exe", &[utf8(&known("ProgramData")), "/grant", "*S-1-5-32-545:(R)", "/Q"]).0, "grant Users read");
    refused(&source, "a kept data directory Users may read");
    fs::remove_dir_all(known("ProgramData")).expect("remove the kept data directory");

    // A service named `jdvd` made by another:
    let svchost = system32("svchost.exe");
    assert!(tool("sc.exe", &["create", SERVICE_NAME, "binPath=", utf8(&svchost), "start=", "demand"]).0, "sc create");
    refused(&source, "a pre-made service");
    assert!(tool("sc.exe", &["delete", SERVICE_NAME]).0, "sc delete");

    // A source folder that grants Users write:
    let copy = protected_copy(&source);
    assert!(tool("icacls.exe", &[utf8(&copy.0), "/grant", "*S-1-5-32-545:(OI)(CI)W", "/Q"]).0, "grant Users write");
    let ask = ["--self-signed-ok", "--remote-address", &scope()];
    refused_with(&copy.0, &ask, "a source folder Users may write", r"is writable by BUILTIN\Users (S-1-5-32-545)");

    // A source file owned by a standard user, its access list admin-only (inherited from the protected copy):
    let copy = protected_copy(&source);
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.subsec_nanos());
    let (user, password) = (format!("jdvrt{}", std::process::id()), format!("Jr-{nanos:08x}9Z"));
    assert!(tool("net.exe", &["user", &user, &password, "/add"]).0, "a standard user");
    let result = std::panic::catch_unwind(|| {
        set_owner(&copy.0.join("jdvd.exe"), &user, false);
        refused_with(&copy.0, &ask, "a source file owned by a user", &format!(r"jdvd.exe is owned by {}\{user} (S-1-5-21-", std::env::var("COMPUTERNAME").unwrap_or_default()));
    });
    tool("net.exe", &["user", &user, "/delete"]);
    assert!(result.is_ok(), "icacls /setowner to a standard user, or the refusal, failed (its message is above)");

    // The virtual display's part: only where the runner allows a driver install.
    if std::env::var("JDV_SETUP_ROUNDTRIP_VDD").as_deref() != Ok("1") { println!("skipped: JDV_SETUP_ROUNDTRIP_VDD unset"); return; }
    vdd_round_trip(&source);
}

// The round trip with the virtual display.

/// The `pnputil.exe` arguments that list the devices with their hardware IDs (without `/ids`, only instance IDs).
const ENUM_DEVICES: &[&str] = &["/enum-devices", "/ids"];
/// The exit codes allowed for the reconfigure with `off`; `trust` and the uninstall may also ask for a restart.
const OFF_CODES: &[i32] = &[0];
const TRUST_CODES: &[i32] = &[0, 3010];

/// The devices in `pnputil.exe /enum-devices /ids` output that list `id` among their hardware IDs. The labels are
/// English, as on the hosted runner.
#[rustfmt::skip]
fn devices_with_id(out: &str, id: &str) -> usize {
    out.split("Instance ID:").skip(1).filter(|device| device.lines().any(|line| {
        let line = line.trim();
        line.strip_prefix("Hardware IDs:").unwrap_or(line).trim().eq_ignore_ascii_case(id)
    })).count()
}

/// What it compares: `TrustedPublisher`'s listing, Root's count, the `Root\MttVDD` devices and the settings folder.
#[derive(Debug, PartialEq, Eq)]
struct VddSnapshot {
    publishers: String,
    roots: usize,
    devices: usize,
    folder: bool,
}

#[rustfmt::skip]
fn vdd_snapshot() -> VddSnapshot {
    use jdv_platform_win_setup::vdd::{HARDWARE_ID, SETTINGS_DIR};
    let (_, publishers) = tool("certutil.exe", &["-store", "TrustedPublisher"]);
    // certutil heads each certificate with a `================ Certificate N ================` line.
    let (ok, root) = tool("certutil.exe", &["-store", "Root"]);
    assert!(ok, "certutil -store Root: {root}");
    let roots = root.lines().filter(|l| l.trim_start().starts_with("================")).count();
    let (ok, devices) = tool("pnputil.exe", ENUM_DEVICES);
    assert!(ok, "pnputil {ENUM_DEVICES:?}: {devices}");
    VddSnapshot {
        publishers: publishers.split_whitespace().collect::<Vec<_>>().join(" "),
        roots,
        devices: devices_with_id(&devices, HARDWARE_ID),
        // Not `exists`, which follows a link: a dangling junction is still there.
        folder: Path::new(SETTINGS_DIR).symlink_metadata().is_ok(),
    }
}

fn vdd_install(source: &Path, mode: &str) -> (i32, String) {
    let args = [
        "install",
        "--source",
        utf8(source),
        "--yes",
        "--openh264",
        "no",
        "--self-signed-ok",
        "--remote-address",
        "Any",
        "--virtual-display",
        mode,
    ];
    setup(None, &args)
}

/// The pass: `trust`, `check`, `off`, `trust` again, the staged uninstall; the machine as before.
/// A panic part way leaves the driver and the certificate behind: run it on a throwaway runner.
#[rustfmt::skip]
fn vdd_round_trip(source: &Path) {
    use jdv_platform_win_setup::vdd::SIGNER_THUMBPRINT;
    let before = vdd_snapshot();
    let (code, out) = vdd_install(source, "trust");
    assert!(TRUST_CODES.contains(&code), "trust install, exit {code}: {out}");
    let (_, out) = setup(None, &["check"]);
    let mut lines = out.lines().filter(|l| !l.trim().is_empty()).peekable();
    assert!(lines.peek().is_some() && lines.all(|l| l.contains(" PASS")), "check after trust: {out}");
    let on = vdd_snapshot();
    assert_eq!((on.devices, on.folder), (1, true), "after trust: {on:?}");
    let compact: String = on.publishers.chars().filter(|c| !c.is_whitespace()).collect();
    assert!(compact.to_ascii_lowercase().contains(&SIGNER_THUMBPRINT.to_ascii_lowercase()), "the signer: {on:?}");

    let (code, out) = vdd_install(source, "off");
    assert!(OFF_CODES.contains(&code), "off reconfigure, exit {code}: {out}");
    let after_off = vdd_snapshot();
    assert!(off_restored(&before, &after_off), "off: the device, folder and certificate removed, Root unchanged: {after_off:?}");

    let (code, out) = vdd_install(source, "trust");
    assert!(TRUST_CODES.contains(&code), "trust again, exit {code}: {out}");
    assert_eq!(vdd_snapshot().devices, 1, "the device after trust again");
    let (code, out) = setup(None, &["stage-uninstall"]);
    assert_eq!(code, 0, "stage-uninstall: {out}");
    let staged = PathBuf::from(out.lines().rev().find(|l| !l.trim().is_empty()).expect("the copy's path").trim());
    let staged = if staged.is_dir() { staged.join("jdv-setup.exe") } else { staged };
    let manifest = known("ProgramFiles").join(MANIFEST_NAME);
    let (code, out) = setup(Some(&staged), &["uninstall", "--manifest", utf8(&manifest), "--purge", "--yes"]);
    assert!(TRUST_CODES.contains(&code), "uninstall, exit {code}: {out}");
    let after = vdd_snapshot();
    assert_eq!(after.roots, before.roots, "Root's count");
    assert_eq!(after, before, "the machine after the uninstall");
}

/// Without `/ids`, `pnputil` names a device by its instance ID (`ROOT\DISPLAY\nnnn`) only.
#[test]
#[rustfmt::skip]
fn vdd_devices_are_counted_by_hardware_id() {
    use jdv_platform_win_setup::vdd::HARDWARE_ID;
    let device = "Instance ID:                ROOT\\DISPLAY\\0000\r\nDevice Description:         Virtual Display Driver\r\n";
    let rest = "Class Name:                 Display\r\nStatus:                     Started\r\nDriver Name:                oem5.inf\r\n\r\n";
    let other = "Instance ID:                ROOT\\BasicDisplay\\0000\r\nHardware IDs:               ROOT\\BasicDisplay\r\n";
    let without_ids = format!("Microsoft PnP Utility\r\n\r\n{device}{rest}{other}{rest}");
    let with_ids = format!("Microsoft PnP Utility\r\n\r\n{device}Hardware IDs:               Root\\MttVDD\r\n{rest}{other}{rest}");
    assert_eq!(devices_with_id(&without_ids, HARDWARE_ID), 0, "no hardware IDs without /ids");
    assert_eq!(devices_with_id(&with_ids, HARDWARE_ID), 1, "the device by its hardware ID");
    assert!(ENUM_DEVICES.contains(&"/ids"), "the listing must carry the hardware IDs: {ENUM_DEVICES:?}");
}

/// After `off`, the whole snapshot (the certificate listing and Root's count too) must equal the first.
fn off_restored(before: &VddSnapshot, after: &VddSnapshot) -> bool {
    before == after
}

/// `off` is compared on the certificates and Root's count too, not only on the device and the folder.
#[test]
fn vdd_off_compares_certificates_and_root() {
    let snap = |p: &str, roots| VddSnapshot {
        publishers: p.into(),
        roots,
        devices: 0,
        folder: false,
    };
    assert!(off_restored(&snap("a", 3), &snap("a", 3)));
    assert!(
        !off_restored(&snap("a", 3), &snap("a b", 3)),
        "an extra TrustedPublisher certificate"
    );
    assert!(
        !off_restored(&snap("a", 3), &snap("a", 4)),
        "a changed Root count"
    );
}

/// The round trip wants the reconfigure with `off` to exit 0: a 3010 there is a removal still waiting for a restart.
#[test]
fn vdd_off_reconfigure_allows_only_exit_0() {
    assert_eq!(OFF_CODES, [0]);
}
