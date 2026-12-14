// jdv.spec.ts's command line and result lines, run as a child process against
// fake-playwright.ts so the real `run` path executes without a browser.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

const here = import.meta.dirname;

function suite(args: string[], env: Record<string, string> = {}) {
  const dir = mkdtempSync(join(process.env.TMPDIR || tmpdir(), "jdv-suite-"));
  const log = join(dir, "launches");
  const r = spawnSync(process.execPath, ["--import", "./fake-playwright.ts", "jdv.spec.ts", ...args], {
    cwd: here, encoding: "utf8",
    env: { PATH: process.env.PATH ?? "", JDV_URL: "https://jdv.invalid/", JDV_TEST_USER: "u", JDV_TEST_PASSWORD: "p",
      JDV_SHOTS: join(dir, "shots"), FAKE_PW_LOG: log, JDV_WAIT_SCALE: "0.01", ...env },
  });
  const launches = existsSync(log) ? readFileSync(log, "utf8").split("\n").filter(Boolean) : [];
  return { status: r.status, lines: r.stdout.split("\n").filter(Boolean), stderr: r.stderr, launches, dir };
}

// open() closes its browser and rethrows when goto or the sign-in fails.
for (const [name, sw] of [["goto", "FAKE_PW_GOTO_FAIL"], ["signIn", "FAKE_PW_FILL_FAIL"]]) {
  test(`open closes its browser and rethrows when ${name} throws`, () => {
    const closes = join(mkdtempSync(join(process.env.TMPDIR || tmpdir(), "jdv-close-")), "closes");
    const r = suite(["--only", "session"], { [sw]: "chrome", FAKE_PW_CLOSE_LOG: closes });
    assert.equal(r.status, 1, r.stdout + r.stderr);
    assert.equal(r.lines.length, 1, r.lines.join("\n"));
    assert.match(r.lines[0], /^FAIL session chrome: /);
    assert.deepEqual(readFileSync(closes, "utf8").split("\n").filter(Boolean), ["chrome"]);
  });
}

// The tests a run would start: not the credentials line, nor the opt-in cases' line.
const listed =(lines: string[]) => lines.filter((l) => !l.startsWith("credentials:") && !l.startsWith("opt-in"));

// file-quota needs a jdvd started with `--file-quota-transfers 3`, so only
// `--only file-quota` runs it. The fake's Files hook stores the first $FAKE_PW_QUOTA (3) uploads and refuses the
// rest `quota` with `retry_after_s` $FAKE_PW_RETRY_S (3600), each row reading its outcome as the page's does.
test("--dry-run lists file-quota apart, never among the suite's tests", () => {
  const r = suite(["--dry-run"]);
  assert.equal(r.status, 0, r.stderr);
  assert.ok(!listed(r.lines).includes("file-quota"), r.lines.join("\n"));
  assert.ok(r.lines.includes("opt-in (--only): file-quota"), r.lines.join("\n"));
  const o = suite(["--dry-run", "--only", "file-quota"]);
  assert.equal(o.status, 0, o.stderr);
  assert.deepEqual(listed(o.lines), ["file-quota"]);
});

test("the whole suite never starts file-quota", () => {
  const bin = mkdtempSync(join(process.env.TMPDIR || tmpdir(), "jdv-bin-"));
  writeFileSync(join(bin, "sudo"), "#!/bin/sh\nexit 1\n", { mode: 0o755 }); // reconnect FAILs at once, cutting nothing
  const r = suite([], { PATH: `${bin}:${process.env.PATH ?? ""}` });
  assert.ok(r.lines.some((l) => l.startsWith("PASS session ")), r.lines.join("\n"));
  assert.ok(!r.lines.some((l) => l.includes("file-quota")), r.lines.join("\n"));
});

test("--only file-quota starts only it, in Chrome, and passes when the fourth upload is refused for 60 min", () => {
  const log = join(mkdtempSync(join(process.env.TMPDIR || tmpdir(), "jdv-quota-")), "uploads");
  const r = suite(["--only", "file-quota"], { FAKE_PW_UPLOAD_LOG: log });
  assert.equal(r.status, 0, r.stdout + r.stderr);
  assert.deepEqual(r.lines, ["PASS file-quota chrome"]);
  assert.deepEqual(r.launches, ["chrome"]);
  const up = readFileSync(log, "utf8").split("\n").filter(Boolean);
  assert.equal(up.length, 4, up.join("\n"));
  up.forEach((u, i) => assert.match(u, new RegExp(`^jdv-quota-\\d+-${i + 1}\\.bin 1024$`)));
});

test("file-quota passes with retry_after_s 3540 (59 min)", () => {
  const r = suite(["--only", "file-quota"], { FAKE_PW_RETRY_S: "3540" });
  assert.deepEqual(r.lines, ["PASS file-quota chrome"]);
});

test("file-quota fails when the retry time is under 59 min", () => {
  const r = suite(["--only", "file-quota"], { FAKE_PW_RETRY_S: "3539" });
  assert.equal(r.status, 1, r.stdout + r.stderr);
  assert.match(r.lines[0], /^FAIL file-quota chrome: .*retry_after_s 3539/);
});

test("file-quota fails when the fourth upload is stored", () => {
  const r = suite(["--only", "file-quota"], { FAKE_PW_QUOTA: "4" });
  assert.equal(r.status, 1, r.stdout + r.stderr);
  assert.match(r.lines[0], /^FAIL file-quota chrome: .*-4\.bin done, wanted failed quota/);
});

test("file-quota fails when the third upload is refused", () => {
  const r = suite(["--only", "file-quota"], { FAKE_PW_QUOTA: "2" });
  assert.equal(r.status, 1, r.stdout + r.stderr);
  assert.match(r.lines[0], /^FAIL file-quota chrome: .*-3\.bin failed quota, wanted done/);
});

test("--host windows --only file-quota exits 2: the case is Linux only", () => {
  const r = suite(["--host", "windows", "--only", "file-quota"]);
  assert.equal(r.status, 2, r.stderr);
  assert.deepEqual(r.launches, []);
});

test("--dry-run alone lists the nine tests, session last", () => {
  const r = suite(["--dry-run"]);
  assert.equal(r.status, 0, r.stderr);
  assert.deepEqual(listed(r.lines),
    ["sign-in", "resize", "clipboard", "reconnect", "codec", "supersede", "toolbar", "files", "transport", "audio", "session"]);
});

// --skip (added while the selftest's step 4 left audio out; the selftest no longer uses it).
test("--skip leaves the named tests out, and refuses a name the host doesn't have", () => {
  const r = suite(["--dry-run", "--skip", "audio,codec"]);
  assert.equal(r.status, 0, r.stderr);
  assert.deepEqual(listed(r.lines),
    ["sign-in", "resize", "clipboard", "reconnect", "supersede", "toolbar", "files", "transport", "session"]);
  const both = suite(["--dry-run", "--only", "sign-in,audio", "--skip", "audio"]);
  assert.deepEqual(listed(both.lines), ["sign-in"]);
  for (const args of [["--skip", "nope"], ["--skip"], ["--host", "windows", "--skip", "audio"]]) {
    const bad = suite(["--dry-run", ...args]);
    assert.equal(bad.status, 2, args.join(" "));
    assert.match(bad.stderr, /^--skip: unknown test/, args.join(" "));
  }
});

// The fake's Enter runs a pasted session line, which prints the login session's
// lines, or nothing when FAKE_PW_MUTE names the browser; a logout line ends the session.
test("session passes in Chrome when the shell prints the login session", () => {
  const r = suite(["--only", "session"]);
  assert.equal(r.status, 0, r.stdout + r.stderr);
  assert.deepEqual(r.lines, ["PASS session chrome"]);
  assert.deepEqual(r.launches, ["chrome"]);
});

// The paste lands FAKE_PW_PASTE_MS after Control+V; the wait is 3000 ms x 0.01 here.
test("session passes when the paste lands before the Enter", () => {
  const r = suite(["--only", "session"], { FAKE_PW_PASTE_MS: "5" });
  assert.equal(r.status, 0, r.stdout + r.stderr);
  assert.deepEqual(r.lines, ["PASS session chrome"]);
});

test("session fails when the paste lands after the Enter", () => {
  const r = suite(["--only", "session"], { FAKE_PW_PASTE_MS: "300" });
  assert.deepEqual(r.lines, ["FAIL session chrome: the terminal shows no login session within 120 s"]);
});

test("session fails when the shell prints nothing", () => {
  const r = suite(["--only", "session"], { FAKE_PW_MUTE: "chrome" });
  assert.equal(r.status, 1, r.stdout + r.stderr);
  assert.deepEqual(r.lines, ["FAIL session chrome: the terminal shows no login session within 120 s"]);
});

// The waits poll page.evaluate (waitForFunction throws EvalError under the app's CSP).
test("session fails when the sign-in card never shows the session ended", () => {
  const r = suite(["--only", "session"], { FAKE_PW_NOEND: "chrome" });
  assert.equal(r.status, 1, r.stdout + r.stderr);
  assert.deepEqual(r.lines, ["FAIL session chrome: Your desktop session ended not shown within 20 s"]);
});

// The fake's handle starts bottom-right, opens on hover, and a drag snaps it to
// the release point's corner, which a reload keeps unless FAKE_PW_FORGET names the browser.
test("toolbar passes in each browser, with one launch each", () => {
  const r = suite(["--only", "toolbar"]);
  assert.equal(r.status, 0, r.stdout + r.stderr);
  assert.deepEqual(r.lines, ["PASS toolbar chrome", "PASS toolbar firefox"]);
  assert.deepEqual(r.launches, ["chrome", "firefox"]);
});

// After the rename to JollyDV the suite knows only the new name.
test("toolbar passes with a handle named \"JollyDV toolbar\"", () => {
  const r = suite(["--only", "toolbar"], { FAKE_PW_TOOLBAR: "JollyDV toolbar" });
  assert.equal(r.status, 0, r.stdout + r.stderr);
  assert.deepEqual(r.lines, ["PASS toolbar chrome", "PASS toolbar firefox"]);
});

test("toolbar fails naming the missing handle when it is named \"JDV toolbar\"", () => {
  const r = suite(["--only", "toolbar"], { FAKE_PW_TOOLBAR: "JDV toolbar" });
  assert.equal(r.status, 1, r.stdout + r.stderr);
  assert.match(r.lines[0], /^FAIL toolbar chrome: .*no handle named "JollyDV toolbar"/);
});

test("toolbar fails naming the missing handle when it is named \"Other toolbar\"", () => {
  const r = suite(["--only", "toolbar"], { FAKE_PW_TOOLBAR: "Other toolbar" });
  assert.equal(r.status, 1, r.stdout + r.stderr);
  assert.match(r.lines[0], /^FAIL toolbar chrome: .*no handle named "JollyDV toolbar"/);
});

test("toolbar names its check when the corner is lost over a reload", () => {
  const r = suite(["--only", "toolbar"], { FAKE_PW_FORGET: "firefox" });
  assert.equal(r.status, 1, r.stdout + r.stderr);
  assert.deepEqual(r.lines,
    ["PASS toolbar chrome", "FAIL toolbar firefox: after reload: handle at bottom-right, wanted top-left"]);
});

// Regression test: superseding a session once had no end-to-end check. The
// fake's later launch of a browser supersedes its earlier page; under FAKE_PW_KEEP the earlier one stays active.
test("supersede opens two browsers of each kind and passes when the first is superseded", () => {
  const r = suite(["--only", "supersede"]);
  assert.equal(r.status, 0, r.stdout + r.stderr);
  assert.deepEqual(r.lines, ["PASS supersede chrome", "PASS supersede firefox"]);
  assert.deepEqual(r.launches, ["chrome", "chrome", "firefox", "firefox"]);
});

test("supersede fails when the first browser stays active", () => {
  const r = suite(["--only", "supersede"], { FAKE_PW_KEEP: "firefox" });
  assert.equal(r.status, 1, r.stdout + r.stderr);
  assert.deepEqual(r.lines, ["PASS supersede chrome", "FAIL supersede firefox: first browser did not show the sign-in card"]);
});

test("supersede gives a failing browser its FAIL line", () => {
  const r = suite(["--only", "supersede"], { FAKE_PW_FAIL: "chrome" });
  assert.equal(r.status, 1, r.stdout + r.stderr);
  assert.deepEqual(r.lines, ["FAIL supersede chrome: Timeout 30000ms exceeded.", "PASS supersede firefox"]);
});

test("--dry-run --only sign-in,codec lists those two", () => {
  const r = suite(["--dry-run", "--only", "sign-in,codec"]);
  assert.equal(r.status, 0, r.stderr);
  assert.deepEqual(listed(r.lines), ["sign-in", "codec"]);
});

// Regression test: codec once opened Chrome only with an override. The fake's
// hook reports a `?codec=` query's codec, else FAKE_PW_CODEC for Chrome, else h264 for Chrome and vp9 for Firefox.
test("codec opens Chrome's default first, then Firefox and Chrome's two overrides", () => {
  const r = suite(["--only", "codec"]);
  assert.equal(r.status, 0, r.stdout + r.stderr);
  assert.deepEqual(r.lines, ["PASS codec chrome+firefox"]);
  assert.deepEqual(r.launches, ["chrome", "firefox", "chrome", "chrome"]);
});

test("codec fails when Chrome with no override negotiates VP9", () => {
  const r = suite(["--only", "codec"], { FAKE_PW_CODEC: "vp9" });
  assert.equal(r.status, 1, r.stdout + r.stderr);
  assert.deepEqual(r.lines, ["FAIL codec chrome+firefox: chrome: negotiated vp9, wanted h264"]);
});

// `--host windows` runs the Windows set, each test in Chrome then Edge and
// codec's Chrome cases; the fake logs a Chromium launch as `edge` only when its channel is `msedge`.
// input joins the Windows set, second after sign-in (an intended change to the set's earlier order).
const WINDOWS = ["sign-in", "input", "reconnect", "supersede", "toolbar", "codec"];

test("--host windows --dry-run lists the Windows set in order", () => {
  const r = suite(["--host", "windows", "--dry-run"]);
  assert.equal(r.status, 0, r.stderr);
  assert.deepEqual(listed(r.lines), WINDOWS);
  assert.match(r.lines.at(-1) ?? "", /^credentials: /);
});

test("--host linux --dry-run is today's plan", () => {
  const r = suite(["--host", "linux", "--dry-run"]);
  assert.equal(r.status, 0, r.stderr);
  assert.deepEqual(listed(r.lines),
    ["sign-in", "resize", "clipboard", "reconnect", "codec", "supersede", "toolbar", "files", "transport", "audio", "session"]);
});

test("the Windows run gives each test in Chrome then Edge, then codec labelled chrome", () => {
  // A stub `sudo` that fails first on PATH, so reconnect never cuts a real link: its lines FAIL; the order shows.
  const bin = mkdtempSync(join(process.env.TMPDIR || tmpdir(), "jdv-bin-"));
  writeFileSync(join(bin, "sudo"), "#!/bin/sh\nexit 1\n", { mode: 0o755 });
  const r = suite(["--host", "windows"], { PATH: `${bin}:${process.env.PATH ?? ""}` });
  assert.deepEqual(r.lines.map((l) => l.replace(/:.*/, "")), [
    "PASS sign-in chrome", "PASS sign-in edge", "PASS input chrome", "PASS input edge", "FAIL reconnect chrome", "FAIL reconnect edge",
    "PASS supersede chrome", "PASS supersede edge", "PASS toolbar chrome", "PASS toolbar edge", "PASS codec chrome"]);
  assert.ok(!r.launches.includes("firefox"), r.launches.join(","));
});

test("Edge is launched through the msedge channel", () => {
  const r = suite(["--host", "windows", "--only", "sign-in,supersede"]);
  assert.equal(r.status, 0, r.stdout + r.stderr);
  assert.deepEqual(r.lines, ["PASS sign-in chrome", "PASS sign-in edge", "PASS supersede chrome", "PASS supersede edge"]);
  assert.deepEqual(r.launches, ["chrome", "edge", "chrome", "chrome", "edge", "edge"]);
});

// The Windows preview streams H.264 only, so Chrome's ?codec=vp9 case is not opened there (two launches, not three).
test("the Windows codec runs Chrome's H.264 cases without Firefox, labelled chrome", () => {
  const r = suite(["--host", "windows", "--only", "codec"]);
  assert.equal(r.status, 0, r.stdout + r.stderr);
  assert.deepEqual(r.lines, ["PASS codec chrome"]);
  assert.deepEqual(r.launches, ["chrome", "chrome"]);
  const f = suite(["--host", "windows", "--only", "codec"], { FAKE_PW_CODEC: "vp9" });
  assert.deepEqual(f.lines, ["FAIL codec chrome: chrome: negotiated vp9, wanted h264"]);
});

test("--host windows --only resize exits 2 naming the Windows set", () => {
  const r = suite(["--host", "windows", "--only", "resize"]);
  assert.equal(r.status, 2, r.stderr);
  assert.deepEqual(r.launches, []);
  assert.deepEqual(r.lines, []);
  assert.match(r.stderr, /sign-in,input,reconnect,supersede,toolbar,codec/);
});

// input clicks the stream's centre once and types INPUT_WORD, in Chrome then Edge.
// The fake logs each click and typed text; its canvas's box is 100,50 1000x600.
test("input clicks the stream's centre once and types the word, in Chrome then Edge", () => {
  const log = join(mkdtempSync(join(process.env.TMPDIR || tmpdir(), "jdv-input-")), "input");
  const r = suite(["--host", "windows", "--only", "input"], { FAKE_PW_INPUT_LOG: log });
  assert.equal(r.status, 0, r.stdout + r.stderr);
  assert.deepEqual(r.lines, ["PASS input chrome", "PASS input edge"]);
  assert.deepEqual(r.launches, ["chrome", "edge"]);
  assert.deepEqual(readFileSync(log, "utf8").split("\n").filter(Boolean),
    ["click chrome 600,350", "type chrome debug", "click edge 600,350", "type edge debug"]);
  assert.match(readFileSync(join(here, "jdv.spec.ts"), "utf8"), /^export const INPUT_WORD = "debug";$/m);
});

for (const args of [["--only", "input"], ["--host", "linux", "--only", "input"]]) {
  test(`${args.join(" ")} exits 2: input is Windows only`, () => {
    const r = suite(args);
    assert.equal(r.status, 2, r.stderr);
    assert.deepEqual(r.launches, []);
    assert.deepEqual(r.lines, []);
    assert.match(r.stderr, /unknown test input; linux tests: sign-in,resize,/);
  });
}

for (const args of [["--host", "mac"], ["--host"]]) {
  test(`${args.join(" ")} exits 2 before any browser starts`, () => {
    const r = suite([...args, "--dry-run"]);
    assert.equal(r.status, 2, r.stderr);
    assert.deepEqual(r.lines, []);
    assert.match(r.stderr, /--host/);
  });
}

test("an unknown --only name exits 2 before any browser starts", () => {
  const r = suite(["--only", "sign-in,bogus"]);
  assert.equal(r.status, 2, r.stderr);
  assert.deepEqual(r.launches, []);
  assert.deepEqual(r.lines, []);
});

// Regression test: sign-in once shared one screenshot baseline across Chrome and Firefox, so the
// second browser always failed against the first one's bytes. The fake renders different bytes per browser.
test("passing lines name the test and browser; sign-in keeps a baseline per browser", () => {
  const r = suite(["--only", "sign-in,resize"]);
  assert.equal(r.status, 0, r.stdout + r.stderr);
  assert.deepEqual(r.lines, ["PASS sign-in chrome", "PASS sign-in firefox", "PASS resize chrome", "PASS resize firefox"]);
  assert.deepEqual(r.launches, ["chrome", "firefox", "chrome", "firefox"]);
});

// Regression test: resize once passed with no remote resize, as it watched
// #app (100vw). It now needs the picture, which the fake keeps at 1280x720 under FAKE_PW_STUCK, to follow.
test("resize fails when the remote desktop keeps its size", () => {
  const r = suite(["--only", "resize"], { FAKE_PW_STUCK: "chrome" });
  assert.equal(r.status, 1, r.stdout + r.stderr);
  assert.deepEqual(r.lines, ["FAIL resize chrome: remote desktop stayed at 1280x720", "PASS resize firefox"]);
});

test("a failing browser gets a FAIL line with the first line of its error and the run exits 1", () => {
  const r = suite(["--only", "resize,clipboard"], { FAKE_PW_FAIL: "firefox" });
  assert.equal(r.status, 1, r.stdout + r.stderr);
  assert.deepEqual(r.lines,
    ["PASS resize chrome", "FAIL resize firefox: Timeout 30000ms exceeded.", "PASS clipboard chrome"]);
});

// Regression test: Ctrl+V once pasted the text written before the latest one. The fake's
// terminal does that under FAKE_PW_STALE, so the new text never follows the old.
test("clipboard passes when the terminal shows the new paste after the old", () => {
  const r = suite(["--only", "clipboard"]);
  assert.equal(r.status, 0, r.stdout + r.stderr);
  assert.deepEqual(r.lines, ["PASS clipboard chrome"]);
});

test("clipboard fails when Ctrl+V pastes the text written before the latest", () => {
  const r = suite(["--only", "clipboard"], { FAKE_PW_STALE: "chrome" });
  assert.equal(r.status, 1, r.stdout + r.stderr);
  assert.deepEqual(r.lines, ["FAIL clipboard chrome: remote terminal shows no new paste after the old"]);
});

// Regression test: firstFrame once passed on stats alone, which arrive without
// video, and sign-in never looked for the idle refinement's lossless tiles. The fake reports `frames` and `tiles` from knobs.
test("sign-in fails when no frame is decoded", () => {
  const r = suite(["--only", "sign-in"], { FAKE_PW_FRAMES: "0" });
  assert.equal(r.status, 1, r.stdout + r.stderr);
  assert.deepEqual(r.lines, ["FAIL sign-in chrome: no frame decoded", "FAIL sign-in firefox: no frame decoded"]);
});

test("sign-in fails when no lossless tile is drawn; resize doesn't need one", () => {
  const r = suite(["--only", "sign-in"], { FAKE_PW_TILES: "0" });
  assert.equal(r.status, 1, r.stdout + r.stderr);
  assert.deepEqual(r.lines,
    ["FAIL sign-in chrome: no lossless tile drawn", "FAIL sign-in firefox: no lossless tile drawn"]);
  const s = suite(["--only", "resize"], { FAKE_PW_TILES: "0" });
  assert.equal(s.status, 0, s.stdout + s.stderr);
  assert.deepEqual(s.lines, ["PASS resize chrome", "PASS resize firefox"]);
});

// The fake plays a tone at each `paplay` Enter, and keys typed while focus is
// in the toolbar (after a click on Sound) are lost. Scaled by 0.05 so the fake's 5 s tone outlasts the polls' jitter.
const audio = (env: Record<string, string> = {}) => suite(["--only", "audio"], { JDV_WAIT_SCALE: "0.05", ...env });

test("audio passes in Chrome and Firefox, and the line names the page's transport", () => {
  const r = audio();
  assert.equal(r.status, 0, r.stdout + r.stderr);
  assert.deepEqual(r.lines, ["PASS audio chrome over websocket", "PASS audio firefox over websocket"]);
  assert.deepEqual(r.launches, ["chrome", "firefox"]);
});

// Regression test: focus once stayed on the Sound button, so the second tone was never typed
// into the terminal and the muted checks held whether or not Sound muted anything.
test("audio fails when switching Sound off does not silence the tone", () => {
  const r = audio({ FAKE_PW_NOMUTE: "chrome" });
  assert.equal(r.status, 1, r.stdout + r.stderr);
  assert.deepEqual(r.lines, ["FAIL audio chrome: level 0.170 after Sound was switched off, wanted under 0.005 (over websocket)",
    "PASS audio firefox over websocket"]);
});

// Regression test: nothing once showed that the muted phase had a tone to silence.
test("audio fails when the tone played while muted never sounds", () => {
  const r = audio({ FAKE_PW_PLAYS: "1" });
  assert.equal(r.status, 1, r.stdout + r.stderr);
  assert.match(r.lines[0], /^FAIL audio chrome: the replayed tone was not heard after Sound was switched back on /);
});
