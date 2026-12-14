"""Tests for selftest-client.sh: bash with stub node, npm, npx, Xvfb, xauth, ip, systemd-run (and
systemctl) on PATH. Each stub appends one tab-separated line to $FAKE_LOG. They read nothing outside this suite."""
import os
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

HERE = Path(__file__).parent
SCRIPT = HERE / "selftest-client.sh"
PW = "s3cret-Passw0rd-xyz"

STUBS = {
    "node": 'rec node "$@"; rec env "DISPLAY=$DISPLAY" "JDV_URL=$JDV_URL" "JDV_NETIF=$JDV_NETIF" '
            '"PW=$(test "$JDV_TEST_PASSWORD" = "$FAKE_PW" && echo ok)" "XAUTH=$(test -s "$XAUTHORITY" && echo yes)"; case " $* " in *" $FAKE_NODE_FAIL_ON "*) exit 1;; esac; exit "${FAKE_NODE_RC:-0}"',
    "npm": 'rec npm "$@"',
    "npx": 'rec npx "$@"',
    "Xvfb": 'rec Xvfb "$@"; echo "${1#:}"; echo $$ >"$FAKE_XPID"; exec sleep 30',
    "xauth": 'rec xauth "$@"; echo cookie >"$2"',
    "ip": r'''rec ip "$@"
case "$*" in
    "-o route show default") printf '%s\n' "$FAKE_ROUTE" ;;
    "link show dev "*) [ "$4" != "$FAKE_MISSING_DEVICE" ] ;;
    *) exit 2 ;;
esac''',
    "systemd-run": r'''rec systemd-run "$@"
expand=yes
while [ "$#" -gt 0 ] && [ "$1" != tc ]; do
    [ "$1" != --expand-environment=no ] || expand=no
    shift
done
[ "$#" -eq 6 ] || exit 2
# Model systemd's double-dollar expansion; never invoke real tc.
dev=$5
case "$expand:$dev" in
    yes:*\$\$) dev=${dev%\$\$}\$ ;;
esac
rec tc "$2" "$3" "$4" "$dev" "$6"''',
    # No real X authority value is generated or recorded by the fake display.
    "od": 'cat >/dev/null; echo placeholder',
    "systemctl": 'rec systemctl "$@"',
    # pactl answers once the fake pulseaudio is up ($FAKE_PA_UP exists); FAKE_PA_DEAD keeps it down
    "pactl": 'test -e "$FAKE_PA_UP"',
    "pulseaudio": 'rec pulseaudio "$@"; [ -n "$FAKE_PA_DEAD" ] || touch "$FAKE_PA_UP"; echo $$ >"$FAKE_PAPID"; exec sleep 30',
}


class SelftestClient(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        t = Path(tmp.name)
        self.bin, self.log, self.xpid = t / "bin", t / "calls", t / "xpid"
        self.pa_up, self.papid = t / "pa-up", t / "papid"
        self.bin.mkdir()
        for name, body in STUBS.items():
            f = self.bin / name
            f.write_text("#!/bin/sh\nrec() { n=$1; shift; { printf '%s' \"$n\"; for a in \"$@\"; do printf '\\t%s' "
                         f"\"$a\"; done; echo; }} >>\"$FAKE_LOG\"; }}\n{body}\n")
            f.chmod(0o755)
        self.tmp = t

    def go(self, step, **env):
        e = {"PATH": f"{self.bin}:/usr/bin:/bin", "HOME": str(self.tmp), "FAKE_LOG": str(self.log),
             "FAKE_XPID": str(self.xpid), "FAKE_PA_UP": str(self.pa_up), "FAKE_PAPID": str(self.papid),
             "FAKE_PA_DEAD": "", "TMPDIR": str(self.tmp), "FAKE_ROUTE": "default dev eth9 proto dhcp",
             "FAKE_MISSING_DEVICE": "", "JDV_STEP": step, "JDV_PEER_JDV_LINUX": "peer.invalid",
             "JDV_TEST_USER": "jdvtest", "JDV_TEST_PASSWORD": PW, "FAKE_PW": PW, **env}
        r = subprocess.run(["bash", str(SCRIPT)], env=e, capture_output=True, text=True, timeout=30)
        calls = [ln.split("\t") for ln in self.log.read_text().splitlines()] if self.log.exists() else []
        self.assertNotIn(PW, self.log.read_text() if self.log.exists() else "")
        self.assertNotIn(PW, r.stdout + r.stderr)
        return r, calls

    def check_run(self, step, only, device="eth9", **env):
        r, calls = self.go(step, **env)
        self.assertEqual(r.returncode, 0, r.stderr)
        by = {c[0]: c for c in calls}
        self.assertEqual(by["npx"][1:], ["playwright", "install", "--with-deps", "firefox"])
        nodes = [c[1:] for c in calls if c[0] == "node"]
        self.assertEqual(nodes, [["jdv.spec.ts", *o] for o in only])
        env = dict(kv.split("=", 1) for kv in by["env"][1:])
        self.assertEqual((env["JDV_URL"], env["JDV_NETIF"], env["PW"], env["XAUTH"]),
                         ("https://peer.invalid:8443/", device, "ok", "yes"))
        self.assertEqual(by["Xvfb"][1], env["DISPLAY"])
        self.assertIn("--on-active=15min", by["systemd-run"])
        self.assertEqual(by["systemd-run"][-6:], ["tc", "qdisc", "del", "dev", device, "root"])
        self.assertEqual(by["tc"], ["tc", "qdisc", "del", "dev", device, "root"])
        return calls

    # Select and validate one device for the suite and cleanup.
    def test_explicit_device_takes_precedence(self):
        calls = self.check_run("4", [[]], device="wan0", JDV_NETIF="wan0")
        self.assertEqual([c for c in calls if c[0] == "ip"], [["ip", "link", "show", "dev", "wan0"]])

    def test_timer_preserves_literal_dollars_in_device(self):
        self.check_run("4", [[]], device="wan$$", JDV_NETIF="wan$$",
                       FAKE_ROUTE="default dev wan$$ proto dhcp")

    def test_route_device_named_dev_is_not_a_field_marker(self):
        calls = self.check_run("4", [[]], device="dev", FAKE_ROUTE="default dev dev scope link")
        self.assertEqual([c for c in calls if c[0] == "ip"],
                         [["ip", "-o", "route", "show", "default"], ["ip", "link", "show", "dev", "dev"]])

    def test_default_route_selects_non_eth0_device(self):
        calls = self.check_run("4", [[]], JDV_NETIF="")
        self.assertEqual([c for c in calls if c[0] == "ip"],
                         [["ip", "-o", "route", "show", "default"], ["ip", "link", "show", "dev", "eth9"]])

    def test_missing_default_route_and_override_refuses_run(self):
        r, calls = self.go("4", FAKE_ROUTE="")
        self.assertEqual(r.returncode, 1, r.stderr)
        self.assertIn("JDV_NETIF", r.stderr)
        self.assertEqual(calls, [["ip", "-o", "route", "show", "default"]])

    def test_invalid_device_does_not_start_suite_or_timer(self):
        for override in ("missing", ""):
            with self.subTest(override=override):
                r, calls = self.go("4", JDV_NETIF=override, FAKE_MISSING_DEVICE="missing",
                                   FAKE_ROUTE="default dev missing proto dhcp")
                self.assertEqual(r.returncode, 1, r.stderr)
                self.assertIn("missing", r.stderr)
                expected = [] if override else [["ip", "-o", "route", "show", "default"]]
                self.assertEqual(calls, expected + [["ip", "link", "show", "dev", "missing"]])
                self.log.unlink()

    def test_step_2_runs_sign_in_and_audio(self):
        # A browser asks for sound before the server step's audio check, and both results are fatal
        self.check_run("2", [["--only", "sign-in,audio"]])

    def test_step_2_audio_failure_is_fatal(self):
        # The client plays sound, so an audio FAIL fails the step
        r, calls = self.go("2", FAKE_NODE_RC="1")
        self.assertEqual(r.returncode, 1, r.stderr)
        self.assertEqual(len([c for c in calls if c[0] == "node"]), 1)

    def test_step_2_runs_selftest_only_when_set(self):
        # JDV_SELFTEST_ONLY picks step 2's test; empty reads as unset
        self.check_run("2", [["--only", "sign-in,audio"]], JDV_SELFTEST_ONLY="")
        self.log.unlink()
        self.check_run("2", [["--only", "file-quota"]], JDV_SELFTEST_ONLY="file-quota")

    def test_step_4_runs_the_whole_suite(self):
        # No --skip, audio included
        self.check_run("4", [[]])
        self.log.unlink()
        self.check_run("4", [[]], JDV_SELFTEST_ONLY="file-quota")  # step 2's only

    def win(self, step, **env):
        return self.go(step, JDV_PEER_JDV_LINUX="", JDV_PEER_JDV_WIN="win.invalid",
                       JDV_SELFTEST_EDGE=str(self.edge()), **env)

    def edge(self):
        f = self.tmp / "msedge"
        f.write_text("#!/bin/sh\n")
        f.chmod(0o755)
        return f

    def test_windows_peer_step_2_runs_the_windows_set(self):
        r, calls = self.win("2")
        self.assertEqual(r.returncode, 0, r.stderr)
        by = {c[0]: c for c in calls}
        self.assertEqual(by["node"][1:], ["jdv.spec.ts", "--host", "windows"])
        env = dict(kv.split("=", 1) for kv in by["env"][1:])
        self.assertEqual((env["JDV_URL"], env["PW"]), ("https://win.invalid:8443/", "ok"))

    def test_windows_peer_step_4_exits_2(self):
        r, calls = self.win("4")
        self.assertEqual(r.returncode, 2)
        self.assertEqual(calls, [])

    def test_both_peers_and_neither_fail(self):
        r, calls = self.go("2", JDV_PEER_JDV_WIN="win.invalid")
        self.assertEqual(r.returncode, 1)
        self.assertIn("both", r.stderr)
        self.assertEqual(calls, [])
        r, calls = self.go("2", JDV_PEER_JDV_LINUX="")
        self.assertEqual(r.returncode, 1)
        self.assertIn("JDV_PEER_JDV_LINUX", r.stderr)
        self.assertIn("JDV_PEER_JDV_WIN", r.stderr)
        self.assertEqual(calls, [])

    def test_edge_installed_only_when_missing(self):
        r, calls = self.go("2", JDV_PEER_JDV_LINUX="", JDV_PEER_JDV_WIN="win.invalid",
                           JDV_SELFTEST_EDGE=str(self.tmp / "absent"))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn(["npx", "playwright", "install", "--with-deps", "msedge"], calls)
        self.log.unlink()
        r, calls = self.win("2")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn(["npx", "playwright", "install", "--with-deps", "msedge"], calls)

    def test_linux_peer_never_installs_edge(self):
        _, calls = self.go("2")
        self.assertNotIn(["npx", "playwright", "install", "--with-deps", "msedge"], calls)

    def gone(self, pidfile, what):
        pid = int(pidfile.read_text())
        for _ in range(50):
            try:
                os.kill(pid, 0)
            except ProcessLookupError:
                return
            time.sleep(0.1)
        self.fail(f"{what} is still running")

    def test_exit_status_is_the_suites_and_xvfb_is_stopped(self):
        r, _ = self.go("4", FAKE_NODE_RC="3")
        self.assertEqual(r.returncode, 3)
        self.gone(self.xpid, "Xvfb")

    def test_sound_server_started_before_the_suite_and_stopped_after(self):
        # The job runs as root, and libpulse never autospawns for root, so the step starts one
        for step in ("2", "4"):
            r, calls = self.go(step, FAKE_NODE_RC="3")
            self.assertEqual(r.returncode, 3, r.stderr)
            names = [c[0] for c in calls]
            self.assertEqual(calls[names.index("pulseaudio")], ["pulseaudio", "--daemonize=no", "--exit-idle-time=-1"])
            self.assertLess(names.index("pulseaudio"), names.index("node"))
            self.gone(self.papid, "pulseaudio")
            self.log.unlink()
            self.pa_up.unlink()

    def test_running_sound_server_is_used_as_it_is(self):
        self.pa_up.touch()
        r, calls = self.go("2")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn("pulseaudio", [c[0] for c in calls])

    def test_sound_server_that_never_answers_fails_before_the_suite(self):
        r, calls = self.go("2", FAKE_PA_DEAD="1")
        self.assertEqual(r.returncode, 1)
        self.assertIn("sound server", r.stderr)
        self.assertNotIn("node", [c[0] for c in calls])
        self.gone(self.papid, "pulseaudio")

    def test_windows_peer_starts_no_sound_server(self):
        r, calls = self.win("2")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn("pulseaudio", [c[0] for c in calls])

    def test_unknown_step_exits_2(self):
        for step in ("1", "3", "", "x"):
            r, calls = self.go(step)
            self.assertEqual(r.returncode, 2)
            self.assertEqual(calls, [])


if __name__ == "__main__":
    unittest.main()
