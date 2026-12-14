//! The container upgrade test from jdv to jollydv. `test-upgrade.sh` itself needs the systemd container and real
//! packages; here it gets `bash -n`, a check that it reports every check of `CHECKS`, its argument handling, and
//! each scenario's route, against fake package tools on `PATH`.
#![cfg(unix)]

mod common;

use common::{TempDir, deb_dir, fake_path, fake_tool};
use std::fs;
use std::process::Command;

/// The upgrade checks, as `test-upgrade.sh` names them in its `UPGRADE <scenario> <check>` lines.
const CHECKS: &[&str] = &[
    "1-packages",
    "2-admin-changes",
    "3-answer",
    "4-codec",
    "5-enablement",
    "6-listen",
    "7-sign-in",
    "allow-group",
    "tls",
    "listen",
    "restart-held",
    "restart-done",
    "stays-stopped",
    "removed",
    "warning",
    "restarted",
    "purge-jdv",
    "purge-jollydv",
];

fn script() -> String {
    fs::read_to_string(deb_dir().join("test-upgrade.sh")).unwrap()
}

#[test]
fn the_script_parses() {
    let out = Command::new("bash")
        .arg("-n")
        .arg(deb_dir().join("test-upgrade.sh"))
        .output()
        .unwrap();
    assert!(out.status.success(), "bash -n test-upgrade.sh: {out:?}");
}

#[test]
fn every_upgrade_check_is_reported() {
    let text = script();
    for check in CHECKS {
        assert!(
            text.contains(&format!("report {check} ")),
            "test-upgrade.sh never reports {check}"
        );
    }
    // Every upgrade command keeps the admin's conffiles without a prompt
    assert!(text.contains("Dpkg::Options::=--force-confold"), "{text}");
}

#[test]
fn an_unknown_scenario_or_a_missing_argument_exits_2_before_any_package_call() {
    for args in [
        &["old.deb", "new.deb", "trans.deb", "data", "bogus"][..],
        &["old.deb", "new.deb", "trans.deb", "data"][..],
    ] {
        let t = TempDir::new();
        for tool in ["apt-get", "dpkg", "dpkg-deb", "debconf-set-selections"] {
            fake_tool(&t, tool, "");
        }
        let out = Command::new("bash")
            .arg(deb_dir().join("test-upgrade.sh"))
            .args(args)
            .current_dir(t.path())
            .env("PATH", fake_path(&t))
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2), "{args:?}: {out:?}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("usage"), "{args:?}: {stderr}");
        let log = fs::read_to_string(t.path().join("calls.log")).unwrap_or_default();
        assert!(log.is_empty(), "{args:?} called:\n{log}");
    }
}

/// Sources `test-upgrade.sh` (which then only defines its functions) and replaces every `check_*` but those in
/// `$keep`, and every step that touches the machine beyond the package tools and `systemctl`, then runs the body.
const STUBS: &str = r#"
source "$1"
for f in $(compgen -A function check_); do
    case " $keep " in *" $f "*) ;; *) eval "$f() { :; }" ;; esac
done
admin_changes() { :; }
sign_in() { :; }
case " $keep " in *" live_session "*) ;; *) live_session() { :; } ;; esac
ready() { :; }
"#;

/// Fake `dpkg`, `apt-get`, `dpkg-query`, `debconf-set-selections` (which logs its stdin too) and `systemctl`.
fn fakes(t: &TempDir, apt_body: &str) {
    let log = t.path().join("calls.log");
    fake_tool(
        t,
        "debconf-set-selections",
        &format!("cat >> '{}'", log.display()),
    );
    fake_tool(t, "apt-get", apt_body);
    fake_tool(t, "dpkg-query", "printf 'rc '");
    for tool in ["dpkg", "systemctl", "gpasswd"] {
        fake_tool(t, tool, "");
    }
}

/// Runs `body` after [`STUBS`], keeping the checks named in `keep`; returns stdout, the call log and the status.
fn run(t: &TempDir, keep: &str, body: &str) -> (String, String, Option<i32>) {
    let out = Command::new("bash")
        .arg("-c")
        .arg(format!("keep='{keep}'\n{STUBS}\n{body}"))
        .arg("test-upgrade")
        .arg(deb_dir().join("test-upgrade.sh"))
        .current_dir(t.path())
        .env("PATH", fake_path(t))
        .env("TMPDIR", t.path())
        .output()
        .unwrap();
    let log = fs::read_to_string(t.path().join("calls.log")).unwrap_or_default();
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    (stdout, log, out.status.code())
}

/// The calls each scenario makes, in order, with OLD, NEW and TRANS in `d`; each ends by taking the test user out of
/// `jdv-users` before the purges, so the purge deletes the group and the next scenario under `all` starts without it.
fn route(scenario: &str, d: &str) -> String {
    route_to(scenario, d) + "gpasswd -d jdvupgrade jdv-users\n"
}

fn route_to(scenario: &str, d: &str) -> String {
    let old = |answer| {
        format!(
            "debconf-set-selections \njdv jdv/openh264 boolean {answer}\napt-get update -q\n\
             apt-get install -y -q {d}/OLD\n"
        )
    };
    let confold = "-o Dpkg::Options::=--force-confold";
    match scenario {
        "both" => old("true") + &format!("apt-get install -y -q {confold} {d}/NEW {d}/TRANS\n"),
        "jollydv-first" => {
            old("true") + &format!("dpkg --force-confold --auto-deconfigure -i {d}/NEW {d}/TRANS\n")
        }
        "transitional-first" => {
            old("false")
                + &format!(
                    "systemctl disable --now jdvd.service\nsystemctl is-enabled jdvd.service\n\
                     dpkg --force-confold -i {d}/TRANS {d}/NEW\nsystemctl start jdvd.service\n"
                )
        }
        "alone" => {
            old("true")
                + &format!(
                    "apt-get install -y -q -o Dpkg::Use-Pty=0 {confold} {d}/NEW\n\
                     apt-get install -y -q {confold} {d}/TRANS\n"
                )
        }
        _ => unreachable!(),
    }
}

const SCENARIOS: [&str; 4] = ["both", "jollydv-first", "transitional-first", "alone"];

#[test]
fn each_scenario_makes_the_tables_install_and_upgrade_calls_in_order() {
    for scenario in SCENARIOS {
        let t = TempDir::new();
        fakes(&t, "");
        let d = fs::canonicalize(t.path()).unwrap();
        let (stdout, log, code) = run(&t, "", &format!("main OLD NEW TRANS DATA {scenario}"));
        assert_eq!(code, Some(0), "{scenario}: {stdout}");
        assert_eq!(log, route(scenario, &d.display().to_string()), "{scenario}");
        assert!(
            stdout.contains(&format!("UPGRADE {scenario} purge-jollydv PASS")),
            "{scenario}: {stdout}"
        );
    }
}

/// The `listen` check: the unit serves loopback only, a jdvd started since the upgrade began logged the line on
/// `--listen`, and the admin's options are still in the defaults file.
#[test]
fn the_listen_check_wants_loopback_only_the_journals_line_and_the_admins_options() {
    let check = |listen: &str, journal: &str, kept: &str| {
        let t = TempDir::new();
        fakes(&t, "");
        fake_tool(&t, "jdv", "");
        fake_tool(&t, "ss", &format!("echo 'LISTEN 0 128 {listen} 0.0.0.0:*'"));
        fake_tool(
            &t,
            "journalctl",
            &format!("echo 'INFO jdv::net: {journal}'"),
        );
        let body = format!(
            "defaults=$PWD/jdvd; echo {kept} >jdvd; since='the upgrade'\ncheck_loopback; echo \"$?:$why\""
        );
        let (stdout, log, _) = run(&t, "check_loopback", &body);
        let journal = "journalctl -u jdvd.service --since the upgrade --no-pager -o cat\n";
        assert!(log.contains(journal) || !listen.starts_with("127"), "{log}");
        stdout
    };
    let line = "every listen address is loopback: --listen ADDR:PORT accepts remote connections";
    let v4 = "127.0.0.1:8443";
    assert_eq!(check(v4, line, "\"$opts\""), "0:\n");
    let why = "8443 listens on 0.0.0.0:8443, not on loopback only";
    assert_eq!(
        check("0.0.0.0:8443", line, "\"$opts\""),
        format!("1:{why}\n")
    );
    let why = "the journal doesn't say that --listen accepts remote connections";
    assert_eq!(check(v4, "listening", "\"$opts\""), format!("1:{why}\n"));
    assert!(check(v4, line, "JDVD_OPTS=").starts_with("1:the admin's JDVD_OPTS is gone from "));
}

/// Each scenario reports `listen` once the upgraded jdvd runs (in `both`, after the held restart is made), from
/// the time its upgrade began.
#[test]
fn each_scenario_reports_listen_after_the_upgrades_restart() {
    for scenario in SCENARIOS {
        let t = TempDir::new();
        fakes(&t, "");
        let body = format!(
            "check_loopback() {{ [ -n \"$since\" ] || fail 'no time'; }}\nmain OLD NEW TRANS DATA {scenario}"
        );
        let (stdout, _, _) = run(&t, "check_loopback", &body);
        let at = |check: &str| stdout.find(&format!("UPGRADE {scenario} {check} PASS"));
        let (listen, purge) = (at("listen"), at("purge-jdv"));
        assert!(
            listen.is_some() && at("tls") < listen && listen < purge,
            "{stdout}"
        );
        assert!(at("restart-done") < listen, "{stdout}");
    }
}

/// Each scenario reports `allow-group` once the upgraded jdvd runs: before the sign-in check, which needs the user
/// in the group, or in `both`, where the old jdvd runs until the held restart, after that restart.
#[test]
fn each_scenario_reports_allow_group_once_the_upgraded_jdvd_runs() {
    for scenario in SCENARIOS {
        let t = TempDir::new();
        fakes(&t, "");
        let (stdout, _, _) = run(&t, "", &format!("main OLD NEW TRANS DATA {scenario}"));
        let at = |check: &str| stdout.find(&format!("UPGRADE {scenario} {check} PASS"));
        let allow = at("allow-group");
        assert!(allow.is_some() && at("upgrade") < allow, "{stdout}");
        match scenario {
            "both" => assert!(
                at("restart-done") < allow && allow < at("listen"),
                "{stdout}"
            ),
            _ => assert!(allow < at("7-sign-in"), "{stdout}"),
        }
    }
}

/// The `allow-group` check: the group exists with no members and the journal names it in the start-up line since
/// the upgrade began; the user is refused, then added to the group, then signs in.
#[test]
fn the_allow_group_check_wants_an_empty_group_then_refuses_until_the_user_joins() {
    let check = |entry: &str, journal: &str| {
        let t = TempDir::new();
        fakes(&t, "");
        let group = format!("[ -z \"{entry}\" ] && exit 2; echo '{entry}'");
        fake_tool(&t, "getent", &group);
        fake_tool(
            &t,
            "journalctl",
            &format!("echo 'INFO jdvd::server: {journal}'"),
        );
        fake_tool(&t, "usermod", "");
        let body = "since='the upgrade'; sign_in() { echo \"sign_in $*\" >>calls.log; }\n\
                    check_allow_group; echo \"$?:$why\"";
        let (stdout, log, _) = run(&t, "check_allow_group", body);
        (stdout, log)
    };
    let (empty, line) = ("jdv-users:x:990:", "members of jdv-users may sign in");
    let (stdout, log) = check(empty, line);
    assert_eq!(stdout, "0:\n", "{log}");
    let order = "getent group jdv-users|journalctl -u jdvd.service --since the upgrade|sign_in 401\n\
                 |usermod -aG jdv-users jdvupgrade|sign_in \n";
    let mut from = 0;
    for call in order.split('|') {
        from += log[from..]
            .find(call)
            .unwrap_or_else(|| panic!("no {call:?} after {from} in:\n{log}"))
            + 1;
    }
    let fail = |entry, journal| check(entry, journal).0;
    let why = "the group jdv-users doesn't exist";
    assert_eq!(fail("", line), format!("1:{why}\n"));
    let why = "jdv-users has members: alice";
    assert_eq!(fail("jdv-users:x:990:alice", line), format!("1:{why}\n"));
    let why = "the journal has no start-up line naming jdv-users";
    assert_eq!(
        fail(empty, "members of jdv-staff may sign in"),
        format!("1:{why}\n")
    );
}

/// `sign_in 401` wants the refusal `auth_failed`; plain `sign_in` a token. The account is locked again either way.
#[test]
fn sign_in_checks_the_answer_it_is_told_to_expect() {
    let check = |want: &str, code: &str, body: &str| {
        let t = TempDir::new();
        fakes(&t, "");
        for tool in ["id", "useradd", "usermod", "chpasswd"] {
            fake_tool(&t, tool, "cat >/dev/null");
        }
        let curl = format!(
            "for a; do [ \"$o\" != -o ] || echo '{body}' >\"$a\"; o=$a; done; printf {code}"
        );
        fake_tool(&t, "curl", &curl);
        let body = format!("log=$PWD/log; source \"$1\"; sign_in {want}; echo \"$?:$why\"");
        let (stdout, log, _) = run(&t, "", &body);
        assert!(
            log.contains("usermod --lock --expiredate 1 jdvupgrade"),
            "{log}"
        );
        stdout
    };
    assert_eq!(check("", "200", r#"{"token":"t"}"#), "0:\n");
    assert_eq!(check("401", "401", r#"{"error":"auth_failed"}"#), "0:\n");
    let why = "POST /login returned 200, not 401";
    assert_eq!(
        check("401", "200", r#"{"token":"t"}"#),
        format!("1:{why}\n")
    );
    let why = "POST /login returned 401, not 200";
    assert_eq!(
        check("", "401", r#"{"error":"auth_failed"}"#),
        format!("1:{why}\n")
    );
    let why = "POST /login's 401 isn't auth_failed";
    assert_eq!(
        check("401", "401", r#"{"error":"internal"}"#),
        format!("1:{why}\n")
    );
}

#[test]
fn stop_unit_passes_when_systemctl_reports_the_unit_disabled() {
    // After `disable --now`, `systemctl is-enabled` prints `disabled` and exits 1. The step
    // records that state; it must not take the status as its own, or transitional-first stops at stop-unit.
    let t = TempDir::new();
    fakes(&t, "");
    fake_tool(
        &t,
        "systemctl",
        "case $1 in is-enabled) echo disabled; exit 1 ;; esac",
    );
    let (stdout, _, _) = run(&t, "", "main OLD NEW TRANS DATA transitional-first");
    assert!(
        stdout.contains("UPGRADE transitional-first stop-unit PASS"),
        "{stdout}"
    );
}

#[test]
fn all_runs_the_four_scenarios_in_turn_and_stops_at_the_first_failed_purge() {
    let t = TempDir::new();
    fakes(&t, "");
    let d = fs::canonicalize(t.path()).unwrap().display().to_string();
    let (stdout, log, code) = run(&t, "", "main OLD NEW TRANS DATA all");
    assert_eq!(code, Some(0), "{stdout}");
    assert_eq!(log, SCENARIOS.map(|s| route(s, &d)).concat());

    let t = TempDir::new();
    fakes(&t, "");
    let d = fs::canonicalize(t.path()).unwrap().display().to_string();
    let body = "check_purge_jdv() { [ \"$scenario\" != jollydv-first ] || fail 'stub'; }\n\
                main OLD NEW TRANS DATA all";
    let (stdout, log, code) = run(&t, "", body);
    assert_eq!(code, Some(1), "{stdout}");
    assert!(
        stdout.contains("UPGRADE jollydv-first purge-jdv FAIL stub"),
        "{stdout}"
    );
    assert_eq!(log, route("both", &d) + &route("jollydv-first", &d));
}

/// `from-release`: OLD is a released jollydv, so jollydv's question is preseeded (No), and NEW goes in alone by apt,
/// as a user upgrades. Every check but the TLS pair's is reported, `listen` last, and nothing is purged.
#[test]
fn from_release_installs_the_released_jollydv_then_new_alone_and_reports_its_checks() {
    let t = TempDir::new();
    fakes(&t, "");
    let d = fs::canonicalize(t.path()).unwrap().display().to_string();
    let (stdout, log, code) = run(&t, "", "main OLD NEW TRANS DATA from-release");
    assert_eq!(code, Some(0), "{stdout}");
    let want = format!(
        "debconf-set-selections \njollydv jollydv/openh264 boolean false\napt-get update -q\n\
         apt-get install -y -q {d}/OLD\napt-get install -y -q -o Dpkg::Options::=--force-confold {d}/NEW\n"
    );
    assert_eq!(log, want);
    let at = |check: &str| stdout.find(&format!("UPGRADE from-release {check} PASS"));
    let order = [
        "upgrade",
        "restarted",
        "1-packages",
        "2-admin-changes",
        "3-answer",
        "4-codec",
        "5-enablement",
        "6-listen",
        "allow-group",
        "7-sign-in",
        "listen",
    ];
    for pair in order.windows(2) {
        assert!(
            at(pair[0]).is_some() && at(pair[0]) < at(pair[1]),
            "{pair:?}: {stdout}"
        );
    }
    assert!(
        !stdout.contains(" tls ") && !stdout.contains("purge"),
        "{stdout}"
    );
}

/// In `from-release` only jollydv is installed, at NEW's version; the other scenarios want the transitional jdv too.
#[test]
fn the_packages_check_wants_jollydv_alone_in_from_release() {
    for (scenario, want) in [("from-release", "jollydv"), ("alone", "jollydv jdv")] {
        let t = TempDir::new();
        fakes(&t, "");
        fake_tool(&t, "dpkg-deb", "echo 1.2");
        fake_tool(&t, "dpkg-query", "printf 'ii 1.2'");
        let body = format!("scenario={scenario} new=NEW\ncheck_packages; echo \"$?:$why\"");
        let (stdout, log, _) = run(&t, "check_packages", &body);
        assert_eq!(stdout, "0:\n", "{scenario}: {log}");
        let got: Vec<&str> = log
            .lines()
            .filter(|l| l.starts_with("dpkg-query"))
            .map(|l| l.rsplit(' ').next().unwrap())
            .collect();
        assert_eq!(got.join(" "), want, "{scenario}: {log}");
    }
}

/// By default apt-get runs dpkg on a pty and copies everything the maintainer
/// scripts print, stderr included, to its own stdout. This fake apt-get does the same, unless it is given
/// `-o Dpkg::Use-Pty=0`, when the postinst's stderr is apt-get's stderr.
#[test]
fn alone_finds_the_removal_warning_on_stderr_where_apt_get_puts_it() {
    let warning = "jollydv: the jdv package was removed rather than upgraded. Do not purge it";
    let apt = format!(
        "case \"$*\" in 'install '*/NEW) ;; *) exit 0 ;; esac\n\
         case \"$*\" in *Dpkg::Use-Pty=0*) echo '{warning}' >&2 ;; *) echo '{warning}' ;; esac"
    );
    let t = TempDir::new();
    fakes(&t, &apt);
    let keep = "check_removed check_warning";
    let (stdout, _, code) = run(&t, keep, "main OLD NEW TRANS DATA alone");
    assert_eq!(code, Some(0), "{stdout}");
    assert!(stdout.contains("UPGRADE alone removed PASS"), "{stdout}");
    assert!(stdout.contains("UPGRADE alone warning PASS"), "{stdout}");

    // a postinst that prints no warning, or prints it on stdout, fails the check
    for apt in [
        String::new(),
        format!("case \"$*\" in 'install '*/NEW) echo '{warning}' ;; esac"),
    ] {
        let t = TempDir::new();
        fakes(&t, &apt);
        let (stdout, _, code) = run(&t, keep, "main OLD NEW TRANS DATA alone");
        assert_eq!(code, Some(1), "{apt}: {stdout}");
        assert!(
            stdout.contains("UPGRADE alone warning FAIL"),
            "{apt}: {stdout}"
        );
    }
}

/// The four scripts take what they share from `test-lib.sh`, and the protocol client is `test_client.py` alone: no
/// script holds a second copy of it.
#[test]
fn the_scripts_share_one_library_and_one_client() {
    let read = |name: &str| fs::read_to_string(deb_dir().join(name)).unwrap();
    for name in [
        "run-install-test.sh",
        "run-upgrade-test.sh",
        "test-install.sh",
        "test-upgrade.sh",
    ] {
        let text = read(name);
        assert!(
            text.contains("source \"$here/test-lib.sh\"\n"),
            "{name} doesn't source test-lib.sh"
        );
        for copy in ["def cbor(", "Sec-WebSocket-Key", "GET /ws"] {
            assert!(!text.contains(copy), "{name} holds {copy:?}");
        }
    }
    let lib = read("test-lib.sh");
    assert!(
        lib.contains("python3 \"$test_lib_dir/test_client.py\" \"$log\""),
        "{lib}"
    );
    assert!(!lib.contains("def cbor("), "{lib}");
    let client = read("test_client.py");
    assert!(client.contains("def cbor(") && client.contains("Sec-WebSocket-Key"));
}

/// The client compiles; `compile` writes no `__pycache__` into the source tree, as `py_compile` would.
#[test]
fn the_client_compiles() {
    let compile = "import sys; compile(open(sys.argv[1]).read(), sys.argv[1], 'exec')";
    let out = Command::new("python3")
        .args(["-I", "-c", compile])
        .arg(deb_dir().join("test_client.py"))
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
}

/// Runs `live_session` with fakes; `jdv session list` prints `list`. Returns the call log, stdout and status.
fn live(list: &str) -> (String, String, Option<i32>) {
    let t = TempDir::new();
    for tool in ["systemctl", "python3", "useradd", "usermod"] {
        fake_tool(&t, tool, "");
    }
    // Reads its stdin, as the real one does: under pipefail, `echo … | chpasswd` fails when echo gets SIGPIPE.
    fake_tool(&t, "chpasswd", "cat >/dev/null");
    fake_tool(
        &t,
        "curl",
        "out=$3; printf '{\"token\":\"x\"}' > \"$out\"; printf 200",
    );
    fake_tool(&t, "jdv", &format!("printf '{list}'"));
    let (stdout, log, code) = run(
        &t,
        "live_session",
        "live_session; r=$?; echo \"why=$why\"; exit $r",
    );
    (log, stdout, code)
}

#[test]
fn live_session_starts_logind_first_and_attaches_after_the_sign_in() {
    let (log, stdout, code) = live("ID\\tUSER\\tKIND\\tATTACHED\\n1\\tjdvupgrade\\tx11\\tyes\\n");
    assert_eq!(code, Some(0), "{stdout}\n{log}");
    let calls: Vec<&str> = log.lines().map(|l| l.split(' ').next().unwrap()).collect();
    assert_eq!(
        calls,
        [
            "systemctl",
            "useradd",
            "chpasswd",
            "usermod",
            "curl",
            "python3",
            "usermod",
            "jdv"
        ],
        "{log}"
    );
    assert!(
        log.starts_with("systemctl start systemd-logind.service"),
        "{log}"
    );
    assert!(log.contains("useradd -m "), "{log}");
    // the release before the upgrade takes protocol 1's hello
    let attach = log.lines().find(|l| l.starts_with("python3 "));
    assert!(attach.is_some_and(|l| l.ends_with(" older")), "{log}");
}

#[test]
fn live_session_fails_with_no_session_when_the_list_is_empty() {
    let (log, stdout, code) = live("ID\\tUSER\\tKIND\\tATTACHED\\n");
    assert_eq!(code, Some(1), "{stdout}\n{log}");
    assert!(stdout.contains("why=no session"), "{stdout}");
}

/// `run-upgrade-test.sh` against a fake `docker` on `PATH` that logs its arguments.
const FAKE_DOCKER: &str = r#"case "$1" in
run) echo fakecid ;;
exec) case "$*" in
    *is-system-running*) echo running ;;
    *test-upgrade.sh*) echo "UPGRADE both 1-packages PASS"; exit "${FAKE_STATUS:-0}" ;;
    esac ;;
esac"#;

fn drive(args: &[&str], status: &str) -> (std::process::Output, String) {
    let t = TempDir::new();
    fake_tool(&t, "docker", FAKE_DOCKER);
    for f in ["old.deb", "new.deb", "trans.deb"] {
        fs::write(t.path().join(f), "stub").unwrap();
    }
    let mut cmd = Command::new("bash");
    cmd.arg(deb_dir().join("run-upgrade-test.sh"));
    for a in args {
        if a.ends_with(".deb") {
            cmd.arg(t.path().join(a));
        } else {
            cmd.arg(a);
        }
    }
    let out = cmd
        .env("PATH", fake_path(&t))
        .env("FAKE_STATUS", status)
        .output()
        .unwrap();
    let log = fs::read_to_string(t.path().join("calls.log")).unwrap_or_default();
    (out, log)
}

#[test]
fn the_driver_starts_the_container_copies_the_files_and_runs_the_test() {
    let (out, log) = drive(&["old.deb", "new.deb", "trans.deb", "alone"], "0");
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let first = log.lines().next().unwrap();
    assert!(
        first.starts_with(
            "docker run -d --privileged --cgroupns=host --tmpfs /run --tmpfs /run/lock ubuntu:24.04 "
        ) && first.ends_with("exec /sbin/init"),
        "{first}"
    );
    for want in [
        "old.deb fakecid:/tmp/jdv-upgrade/old.deb",
        "new.deb fakecid:/tmp/jdv-upgrade/new.deb",
        "trans.deb fakecid:/tmp/jdv-upgrade/trans.deb",
        "/test-upgrade.sh fakecid:/tmp/jdv-upgrade/test-upgrade.sh",
        "/test-lib.sh fakecid:/tmp/jdv-upgrade/test-lib.sh",
        "/test_client.py fakecid:/tmp/jdv-upgrade/test_client.py",
    ] {
        assert!(log.contains(want), "no {want:?} in:\n{log}");
    }
    let deps = log
        .lines()
        .position(|l| l.contains("apt-get satisfy") && l.contains("rm -f /usr/sbin/policy-rc.d"));
    let test = log.lines().position(|l| l.contains("test-upgrade.sh /tmp"));
    assert!(deps.is_some() && deps < test, "{log}");
    assert!(
        log.contains(
            "docker exec fakecid bash /tmp/jdv-upgrade/test-upgrade.sh /tmp/jdv-upgrade/old.deb \
             /tmp/jdv-upgrade/new.deb /tmp/jdv-upgrade/trans.deb /tmp/jdv-upgrade/data alone"
        ),
        "{log}"
    );
    let (_, log) = drive(&["old.deb", "new.deb", "trans.deb"], "0");
    assert!(log.contains("/tmp/jdv-upgrade/data all"), "{log}");
}

#[test]
fn the_driver_passes_the_status_through_and_removes_the_container_last() {
    for status in ["0", "1", "3"] {
        let (out, log) = drive(&["old.deb", "new.deb", "trans.deb"], status);
        assert_eq!(out.status.code(), Some(status.parse().unwrap()), "{out:?}");
        assert_eq!(log.lines().last(), Some("docker rm -f fakecid"), "{log}");
    }
}

#[test]
fn the_driver_exits_2_on_a_missing_argument_before_calling_docker() {
    for args in [&[][..], &["old.deb", "new.deb"][..]] {
        let (out, log) = drive(args, "0");
        assert_eq!(out.status.code(), Some(2), "{args:?}: {out:?}");
        assert!(String::from_utf8_lossy(&out.stderr).contains("usage"));
        assert!(log.is_empty(), "{log}");
    }
}
