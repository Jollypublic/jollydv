//! The container install test's driver: `run-install-test.sh` against a fake `docker` on `PATH` that logs its
//! arguments. `test-install.sh` itself needs the container; here it gets `bash -n`, and its functions run
//! sourced, on canned lists and fake tools.
#![cfg(unix)]

mod common;

use common::{TempDir, deb_dir, fake_path, fake_tool};
use std::fs;
use std::process::{Command, Output};

/// The fake: `run` prints a container ID; `exec ... is-system-running` prints `$FAKE_STATE` (default `running`);
/// `exec ... test-install.sh` prints a check line and exits `$FAKE_STATUS` (default 0).
const FAKE_DOCKER: &str = r#"case "$1" in
run) echo fakecid ;;
exec) case "$*" in
    *is-system-running*) echo "${FAKE_STATE:-running}" ;;
    *test-install.sh*) echo "INSTALL 1-apt-install PASS"; exit "${FAKE_STATUS:-0}" ;;
    esac ;;
esac"#;

/// Runs the script on a stub deb with the fake docker and `envs`; returns its output and the docker log.
fn run(envs: &[(&str, &str)]) -> (Output, String) {
    let t = TempDir::new();
    fake_tool(&t, "docker", FAKE_DOCKER);
    let deb = t.path().join("jdv.deb");
    fs::write(&deb, "stub").unwrap();
    let out = Command::new("bash")
        .arg(deb_dir().join("run-install-test.sh"))
        .arg(&deb)
        .env("PATH", fake_path(&t))
        .envs(envs.iter().copied())
        .output()
        .unwrap();
    let log = fs::read_to_string(t.path().join("calls.log")).unwrap_or_default();
    (out, log)
}

fn removed_last(log: &str) {
    assert_eq!(
        log.lines().last(),
        Some("docker rm -f fakecid"),
        "the container isn't removed last:\n{log}"
    );
}

#[test]
fn starts_a_systemd_container_with_the_flags() {
    let (out, log) = run(&[]);
    assert!(out.status.success(), "{out:?}");
    let first = log.lines().next().unwrap();
    assert!(
        first.starts_with(
            "docker run -d --privileged --cgroupns=host --tmpfs /run --tmpfs /run/lock ubuntu:24.04 "
        ),
        "{first}"
    );
    assert!(
        first.contains("apt-get install") && first.contains("systemd"),
        "{first}"
    );
    // ubuntu:24.04's systemd has no /sbin/init; systemd-sysv provides it
    assert!(first.contains(" systemd-sysv "), "{first}");
    // ubuntu:24.04 is a minimized image whose dpkg config drops /usr/share/doc (the install test's check 2)
    assert!(
        first.contains("rm -f /etc/dpkg/dpkg.cfg.d/excludes && "),
        "{first}"
    );
    assert!(first.ends_with("exec /sbin/init"), "{first}");
    // its policy-rc.d (exit 101) stays while the dependencies install, then goes before jdv's postinst (check 3)
    let deps = log
        .lines()
        .position(|l| l.contains("apt-get satisfy") && l.contains("rm -f /usr/sbin/policy-rc.d"));
    let test = log
        .lines()
        .position(|l| l.contains("bash /tmp/jdv-install/test-install.sh"));
    assert!(deps.is_some() && deps < test, "{log}");
    for want in [
        "docker exec fakecid systemctl is-system-running",
        "docker cp ",
        "/test-install.sh fakecid:",
        "/test-lib.sh fakecid:/tmp/jdv-install/test-lib.sh",
        "/test_client.py fakecid:/tmp/jdv-install/test_client.py",
        "docker exec fakecid bash /tmp/jdv-install/test-install.sh /tmp/jdv-install/jdv.deb",
    ] {
        assert!(log.contains(want), "no {want:?} in:\n{log}");
    }
    assert!(
        log.contains("jdv.deb fakecid:/tmp/jdv-install/jdv.deb"),
        "{log}"
    );
}

#[test]
fn success_prints_the_output_and_removes_the_container() {
    let (out, log) = run(&[]);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("INSTALL 1-apt-install PASS"), "{stdout}");
    removed_last(&log);
}

#[test]
fn degraded_counts_as_booted() {
    let (out, log) = run(&[("FAKE_STATE", "degraded")]);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    assert!(log.contains("test-install.sh"), "{log}");
}

#[test]
fn the_exit_status_is_passed_through_and_the_container_removed() {
    for status in ["1", "3"] {
        let (out, log) = run(&[("FAKE_STATUS", status)]);
        assert_eq!(out.status.code(), Some(status.parse().unwrap()), "{out:?}");
        removed_last(&log);
    }
}

#[test]
fn a_boot_timeout_fails_and_removes_the_container() {
    let (out, log) = run(&[("FAKE_STATE", "starting"), ("JDV_BOOT_WAIT", "2")]);
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("systemd didn't come up"), "{stderr}");
    assert!(
        !log.contains("test-install.sh"),
        "the test ran without systemd:\n{log}"
    );
    removed_last(&log);
}

/// `check_files` fails when the session worker is missing (run with an `owned` that reports the paths in
/// `$MISSING` as missing, as the real one does for a path absent from the install).
#[test]
fn file_check_fails_when_the_session_worker_is_missing() {
    let script = deb_dir().join("test-install.sh");
    let body = format!(
        r#"fail() {{ echo "FAIL $*"; return 1; }}
owned() {{ case " $MISSING " in *" $1 "*) fail "$1 is missing" ;; *) echo "OK $1 $2" ;; esac; }}
eval "$(sed -n '/^check_files() {{/,/^}}/p' '{}')"
check_files"#,
        script.display()
    );
    let run = |missing: &str| {
        let out = Command::new("bash")
            .args(["-c", &body])
            .env("MISSING", missing)
            .output()
            .unwrap();
        String::from_utf8_lossy(&out.stdout).into_owned()
    };
    let worker = "/usr/lib/jdv/jdv-session-worker";
    let stdout = run(worker);
    assert!(
        stdout.contains(&format!("FAIL {worker} is missing")),
        "{stdout}"
    );
    let stdout = run("");
    assert!(stdout.contains(&format!("OK {worker} 755")), "{stdout}");
}

/// Runs `body` in a bash that sourced `test-install.sh` (which then only defines its functions), in `t`'s
/// directory with its fakes first on `PATH`; returns stdout.
fn sourced(t: &TempDir, body: &str, envs: &[(&str, &str)]) -> String {
    let out = Command::new("bash")
        .arg("-c")
        .arg(format!("source \"$1\"\n{body}"))
        .arg("test-install")
        .arg(deb_dir().join("test-install.sh"))
        .current_dir(t.path())
        .env("PATH", fake_path(t))
        .envs(envs.iter().copied())
        .output()
        .unwrap();
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// The package-list comparison on canned before and after lists.
#[test]
fn the_package_comparison_names_an_added_sound_server_and_a_removed_package() {
    const BODY: &str = r#"tr ' ' '\n' <<<"$B" >before; tr ' ' '\n' <<<"$A" >after
for c in check_no_sound_server check_nothing_removed; do $c before after; echo "$?:$why"; why=; done"#;
    // before | after | check_no_sound_server's reason | check_nothing_removed's
    for case in [
        "libc6 xfce4|jollydv libc6 pulseaudio xfce4|the install added pulseaudio|",
        "libc6 xfce4|jollydv xfce4||the install removed libc6",
        // clean: the sound server was there before, and the other two only have one's name in theirs
        "libc6 pipewire|jollydv libc6 libpipewire-0.3-0t64 pipewire pulseaudio-utils||",
    ] {
        let f: Vec<_> = case.split('|').collect();
        let stdout = sourced(&TempDir::new(), BODY, &[("B", f[0]), ("A", f[1])]);
        let line = |why: &str| format!("{}:{why}\n", u8::from(!why.is_empty()));
        assert_eq!(stdout, line(f[2]) + &line(f[3]), "{case}");
    }
}

/// What `check_session` meets, as `name:body` fakes: no sound server unless `$SOUND` names one, a `/sign-in` that
/// answers 200 with a token, a client that fails with `$ATTACH` if set, and a jdvd that has `jdvcheck`'s session
/// until it is closed.
const SESSION_FAKES: &str = r#"id:
usermod:
systemctl:
chpasswd:cat >/dev/null
ss:echo LISTEN
dpkg-query:printf 'installed %s\n' libpulse0 $SOUND; echo 'config-files pipewire'
curl:cat >/dev/null; for a; do [ "$o" != -o ] || echo '{"token":"t"}' >"$a"; o=$a; done; printf 200
python3:cat >/dev/null; [ -z "$ATTACH" ] || { printf 'Traceback\n%s\n' "$ATTACH" >&2; exit 1; }
jdv:case $* in *list) printf 'ID\tUSER\tKIND\tATTACHED\n'; [ -e closed ] || printf 's1\tjdvcheck\n' ;; *) : >closed ;; esac"#;

/// The session check signs in as the login check's user, attaches, locks the account
/// again whatever happened, and closes the session `jdv session list` showed.
#[test]
fn the_session_check_attaches_as_the_login_user_and_closes_its_session() {
    let run = |envs: &[(&str, &str)]| {
        let t = TempDir::new();
        for (name, body) in SESSION_FAKES.lines().map(|l| l.split_once(':').unwrap()) {
            fake_tool(&t, name, body);
        }
        let stdout = sourced(&t, "log=$PWD/log; check_session; echo \"$?:$why\"", envs);
        let log = t.path().join("calls.log");
        (stdout, fs::read_to_string(log).unwrap())
    };
    let (stdout, log) = run(&[]);
    assert_eq!(stdout, "0:\n", "{log}");
    let order =
        "usermod --expiredate  jdvcheck|curl |/test_client.py |usermod --lock|jdv session close s1";
    let at = |call| {
        log.find(call)
            .unwrap_or_else(|| panic!("no {call:?} in:\n{log}"))
    };
    assert!(order.split('|').is_sorted_by_key(at));
    let (stdout, log) = run(&[("ATTACH", "jdvd answered error")]);
    assert_eq!(stdout, "1:no session came up: jdvd answered error\n");
    assert!(log.contains("usermod --lock") && !log.contains(" close "));
    let (stdout, log) = run(&[("SOUND", "pulseaudio")]);
    let why = "pulseaudio is installed, so this host has a sound server";
    assert_eq!(
        (stdout, log.contains("curl")),
        (format!("1:{why}\n"), false)
    );
}

/// What `check_listen` meets, as `name:body` fakes: a jdvd that follows the defaults file `./jdvd` as the real one
/// does. It serves loopback (or `$LISTEN`) unless the file names an address, refuses a named address without
/// `--self-signed-ok` (unless `$BAD` is set), logs `$LOGGED` as its fingerprint and serves `$SERVED`.
const LISTEN_FAKES: &str = r#"hostname:echo "$ADDR "
date:echo now
jdv:
curl:printf 200
systemctl:case $1 in restart) s=active; [ -n "$BAD" ] || ! grep -q -e --listen jdvd || grep -q -e --self-signed-ok jdvd || s=failed; echo $s >state ;; is-failed) grep -q failed state ;; esac
ss:grep -q active state || exit 0; a=$(sed -n 's/.*--listen \([^ "]*\).*/\1/p' jdvd); echo "LISTEN 0 128 ${a:-$LISTEN} 0.0.0.0:*"
journalctl:echo "INFO jdv::tls: certificate sha256 $LOGGED (built-in)"; ! grep -q failed state || echo 'jdvd: give --tls-cert with --tls-key, or --self-signed-ok'"#;

/// The listen check: loopback only and the logged fingerprint is the served one; then, on the container's own
/// address, no start without a certificate or `--self-signed-ok`, a start that answers with it, and the shipped
/// defaults back at the end, whatever happened.
#[test]
fn the_listen_check_exposes_only_with_the_operators_word_and_restores_the_defaults() {
    let addr = [192, 0, 2, 10].map(|n: u8| n.to_string()).join(".");
    let digits = "0123456789abcdef".repeat(4);
    let run = |envs: &[(&str, &str)]| {
        let t = TempDir::new();
        for (name, body) in LISTEN_FAKES.lines().map(|l| l.split_once(':').unwrap()) {
            fake_tool(&t, name, body);
        }
        let base = [
            ("ADDR", addr.as_str()),
            ("LISTEN", "127.0.0.1:8443"),
            ("LOGGED", digits.as_str()),
            ("SERVED", digits.as_str()),
        ];
        let body = "defaults=$PWD/jdvd; sleep() { :; }; echo 'JDVD_OPTS=\"\"' >jdvd; echo active >state\n\
                    served_sha256() { echo \"$SERVED\"; }\n\
                    check_listen; echo \"$?:$why\"; cat jdvd state";
        let stdout = sourced(&t, body, &[&base[..], envs].concat());
        let log = fs::read_to_string(t.path().join("calls.log")).unwrap();
        (stdout, log)
    };
    let restored = "JDVD_OPTS=\"\"\nactive\n";
    let (stdout, log) = run(&[]);
    assert_eq!(stdout, format!("0:\n{restored}"), "{log}");
    let served = format!("curl -ksS -o /dev/null -w %{{http_code}} https://{addr}:8443/");
    assert!(log.contains(&served), "{log}");
    assert_eq!(
        log.matches("systemctl restart jdvd.service").count(),
        3,
        "{log}"
    );
    let v6 = format!("[{}]:8443", std::net::Ipv6Addr::LOCALHOST);
    assert_eq!(run(&[("LISTEN", &v6)]).0, format!("0:\n{restored}"));
    // Every address, not loopback: refused before the defaults are touched.
    for all in ["0.0.0.0:8443", "*:8443"] {
        let (stdout, log) = run(&[("LISTEN", all)]);
        let why = format!("8443 listens on {all}, not on loopback only");
        assert_eq!(stdout, format!("1:{why}\n{restored}"), "{log}");
        assert!(!log.contains("restart"), "{log}");
    }
    let other = "f".repeat(64);
    let (stdout, _) = run(&[("SERVED", &other)]);
    let why = format!("the journal says {digits}, the port serves {other}");
    assert_eq!(stdout, format!("1:{why}\n{restored}"));
    // A jdvd that starts on the address with neither a certificate nor the flag.
    let (stdout, log) = run(&[("BAD", "1")]);
    let why = format!("jdvd started on {addr} with no certificate and no --self-signed-ok");
    assert_eq!(stdout, format!("1:{why}\n{restored}"), "{log}");
}

/// What `check_trusted_source` meets, as `name:body` fakes: a jdvd that follows the defaults file `./jdvd` and
/// answers each `/sign-in` 200, or 429 past 30 since its start unless the file names a trusted source; `$BAD` makes it
/// count a trusted source too, `$OPEN` never refuse.
const TRUSTED_FAKES: &str = r#"id:
useradd:
chpasswd:cat >/dev/null
usermod:
jdv:
ss:echo "LISTEN 0 128 127.0.0.1:8443 0.0.0.0:*"
systemctl:[ "$1" != restart ] || rm -f n
curl:cat >/dev/null; n=$(($(cat n 2>/dev/null || echo 0) + 1)); echo $n >n; if { grep -q -e --trusted-source jdvd && [ -z "$BAD" ]; } || [ -n "$OPEN" ] || [ $n -le 30 ]; then echo 200; else echo 429; fi"#;

/// The trusted-source check: forty sign-ins all 200 with loopback trusted, at least one 429 with the shipped
/// defaults, which are back at the end, and the test user locked again.
#[test]
fn the_trusted_source_check_counts_forty_sign_ins_each_way_and_restores_the_defaults() {
    let run = |envs: &[(&str, &str)]| {
        let t = TempDir::new();
        for (name, body) in TRUSTED_FAKES.lines().map(|l| l.split_once(':').unwrap()) {
            fake_tool(&t, name, body);
        }
        let body = "defaults=$PWD/jdvd; sleep() { :; }; echo 'JDVD_OPTS=\"\"' >jdvd\n\
                    check_trusted_source; echo \"$?:$why\"; cat jdvd";
        let stdout = sourced(&t, body, envs);
        let log = fs::read_to_string(t.path().join("calls.log")).unwrap();
        (stdout, log)
    };
    let restored = "JDVD_OPTS=\"\"\n";
    let (stdout, log) = run(&[]);
    assert_eq!(stdout, format!("0:\n{restored}"), "{log}");
    assert_eq!(log.matches("curl ").count(), 80, "{log}");
    // In jdv-users, or jdvd's default allow-list would refuse every sign-in.
    assert!(log.contains("usermod -aG jdv-users jdvcheck"), "{log}");
    assert_eq!(
        log.matches("systemctl restart jdvd.service").count(),
        2,
        "{log}"
    );
    assert!(log.contains("usermod --lock"), "{log}");
    let (stdout, log) = run(&[("BAD", "1")]);
    let why = "with loopback trusted, 40 sign-ins were answered: 30 200 10 429";
    assert_eq!(stdout, format!("1:{why}\n{restored}"), "{log}");
    assert!(log.contains("usermod --lock"), "{log}");
    let (stdout, _) = run(&[("OPEN", "1")]);
    let why = "with the shipped defaults, 40 sign-ins were answered: 40 200";
    assert_eq!(stdout, format!("1:{why}\n{restored}"));
}

/// What the sign-in checks meet, as `name:body` fakes: accounts and `usermod -aG jdv-users`, which adds a name to
/// `./members`, and a jdvd whose `/sign-in` signs a member in, refuses anyone else with 401 `auth_failed`, or every
/// name with `$OPEN` set, and answers 429 with `Retry-After: $WAIT` (default 3600) once a name has `$LIMIT`
/// (default 10) failures.
const LOGIN_FAKES: &str = r#"id:
useradd:
chpasswd:cat >/dev/null
usermod:for a; do last=$a; done; case "$*" in "-aG jdv-users "*) echo "$last" >>members ;; esac
curl:b=$(cat); u=${b#*'"user":"'}; u=${u%%'"'*}; for a; do case $o in -o) out=$a ;; -D) hdr=$a ;; esac; o=$a; done; : >"$hdr"; n=$(cat fails 2>/dev/null | grep -cx "$u"); if [ -n "$OPEN" ] || grep -qsx "$u" members; then echo '{"token":"t"}' >"$out"; printf 200; elif [ "$n" -ge "${LIMIT:-10}" ]; then echo '{"error":"rate_limited"}' >"$out"; printf 'HTTP/1.1 429\r\nretry-after: %s\r\n' "${WAIT:-3600}" >"$hdr"; printf 429; else echo "$u" >>fails; echo '{"error":"auth_failed"}' >"$out"; printf 401; fi"#;

/// Runs `check` sourced against [`LOGIN_FAKES`] with `envs`; returns its `status:why` line and the calls.
fn login_check(check: &str, envs: &[(&str, &str)]) -> (String, String) {
    let t = TempDir::new();
    for (name, body) in LOGIN_FAKES.lines().map(|l| l.split_once(':').unwrap()) {
        fake_tool(&t, name, body);
    }
    let stdout = sourced(
        &t,
        &format!("log=$PWD/log; {check}; echo \"$?:$why\""),
        envs,
    );
    let log = fs::read_to_string(t.path().join("calls.log")).unwrap_or_default();
    (stdout, log)
}

/// The login check's user joins `jdv-users` before it signs in, so the default group lets it in.
#[test]
fn the_login_user_joins_the_group_first() {
    let (stdout, log) = login_check("check_login", &[]);
    assert_eq!(stdout, "0:\n", "{log}");
    let at = |call| {
        log.find(call)
            .unwrap_or_else(|| panic!("no {call:?} in:\n{log}"))
    };
    assert!(at("usermod -aG jdv-users jdvcheck") < at("curl "), "{log}");
}

/// A second user outside the group gets 401 `auth_failed` with its right password and signs in once added; it
/// is locked again whatever happened.
#[test]
fn the_allow_group_check_refuses_an_outsider_until_it_joins() {
    let (stdout, log) = login_check("check_allow_group", &[]);
    assert_eq!(stdout, "0:\n", "{log}");
    let order =
        "curl |usermod -aG jdv-users jdvcheck2|curl |usermod --lock --expiredate 1 jdvcheck2";
    let mut from = 0;
    for call in order.split('|') {
        from += log[from..]
            .find(call)
            .unwrap_or_else(|| panic!("no {call:?} after {from} in:\n{log}"))
            + 1;
    }
    let (stdout, log) = login_check("check_allow_group", &[("OPEN", "1")]);
    let why = "outside jdv-users, jdvcheck2 got 200, not 401 auth_failed";
    assert_eq!(stdout, format!("1:{why}\n"));
    assert!(
        log.contains("usermod --lock --expiredate 1 jdvcheck2"),
        "{log}"
    );
}

/// Ten wrong passwords for a name with no account are 401; the next is 429 with a `Retry-After` from 1 to
/// 3600; the test user still signs in.
#[test]
fn the_budget_check_spends_an_unknown_names_budget() {
    let (stdout, log) = login_check("check_budget", &[]);
    assert_eq!(stdout, "0:\n", "{log}");
    assert_eq!(log.matches("curl ").count(), 12, "{log}");
    assert!(
        log.contains("usermod --lock --expiredate 1 jdvcheck"),
        "{log}"
    );
    let fail = |envs: &[(&str, &str)]| login_check("check_budget", envs).0;
    let why = "attempt 11 for jdv-no-such-user got 401, not 429";
    assert_eq!(fail(&[("LIMIT", "11")]), format!("1:{why}\n"));
    let why = "attempt 5 for jdv-no-such-user got 429, not 401";
    assert_eq!(fail(&[("LIMIT", "4")]), format!("1:{why}\n"));
    for wait in ["0", "3601"] {
        let why = format!("the 429's Retry-After is {wait}, not 1 to 3600");
        assert_eq!(fail(&[("WAIT", wait)]), format!("1:{why}\n"));
    }
}

#[test]
fn both_scripts_parse() {
    for name in ["run-install-test.sh", "test-install.sh", "test-lib.sh"] {
        let out = Command::new("bash")
            .arg("-n")
            .arg(deb_dir().join(name))
            .output()
            .unwrap();
        assert!(out.status.success(), "bash -n {name}: {out:?}");
    }
}
