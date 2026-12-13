// The `audio` test's pure parts: `judge` and the shell lines it types.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { CLEANUP_LINE, REPLAY_LINE, judge, strokes, toneLine, type AudioSample, type Phase } from "./audio.ts";

const at = (phase: Phase, played: number, level: number, pressed = phase === "muted" ? "false" : "true"): AudioSample =>
  ({ phase, played, level, pressed });
/** `n` samples of `phase`, `played` rising by `step` from `from`, at `level`. */
const run = (phase: Phase, n: number, from: number, step: number, level: number) =>
  Array.from({ length: n }, (_, i) => at(phase, from + i * step, level));
const tone = run("tone", 60, 10, 5, 0.17); // played grows by 295, the tone's RMS
const muted = run("muted", 20, 0, 0, 0);
const again = run("unmuted", 30, 0, 5, 0.17);

test("judge passes a tone heard, silence while muted, and the tone heard again", () => {
  assert.equal(judge([...tone, ...muted, ...again]), null);
});

test("judge fails a silent tone", () => {
  assert.equal(judge([...run("tone", 60, 10, 5, 0.001), ...muted, ...again]),
    "level peaked at 0.001 during the tone, wanted at least 0.05");
});

test("judge fails a short tone: played grew by under 200", () => {
  assert.equal(judge([...run("tone", 20, 10, 5, 0.17), ...muted, ...again]),
    "played grew by 95 during the tone, wanted at least 200");
  assert.equal(judge([]), "no sample during the tone");
});

test("judge fails a tone that keeps playing after Sound is switched off", () => {
  assert.equal(judge([...tone, ...run("muted", 20, 0, 5, 0.17), ...again]),
    "level 0.170 after Sound was switched off, wanted under 0.005");
  assert.equal(judge([...tone, ...run("muted", 20, 0, 1, 0), ...again]),
    "played changed by 19 after Sound was switched off, wanted unchanged");
});

test("judge fails when the Sound control still reads pressed after the click", () => {
  assert.equal(judge([...tone, ...muted.map((s) => ({ ...s, pressed: "true" })), ...again]),
    "Sound reads aria-pressed true after it was switched off, wanted false");
});

// Silence while muted proves nothing unless the tone was playing then.
test("judge fails when the muted tone is not heard once Sound is switched back on", () => {
  assert.equal(judge([...tone, ...muted, ...run("unmuted", 30, 0, 5, 0)]),
    "the replayed tone was not heard after Sound was switched back on (played grew by 145, level peaked at 0.000)");
  assert.equal(judge([...tone, ...muted]),
    "the replayed tone was not heard after Sound was switched back on (played grew by 0, level peaked at 0.000)");
});

/** What the terminal typing sends: printable ASCII, and no `!`, which bash's history expansion would rewrite. */
const SENDABLE = /^[\x20\x22-\x7e]+$/;

test("the shell lines hold only characters the terminal typing can send", () => {
  for (const line of [toneLine(), REPLAY_LINE, CLEANUP_LINE]) assert.match(line, SENDABLE, line);
  assert.doesNotMatch("a!b", SENDABLE);
  assert.doesNotMatch("a\tb", SENDABLE);
});

// A regression: typed with `keyboard.type`, the tone line once reached the shell as `f=49mktemp --suffix=.wav0 77
// python3 -c 'import math,...`. Playwright types `$`, `(` or `"` with no Shift, and the page sends each key's
// physical position (keyboard.ts), so the shell got the unshifted `4`, `9` and `'`.
test("strokes types runs that need no Shift and presses Shift with the key for the rest (US layout)", () => {
  assert.deepEqual(strokes('ab "$f";Q'), [{ type: "ab " }, { press: "Shift+Quote" }, { press: "Shift+Digit4" },
    { type: "f" }, { press: "Shift+Quote" }, { type: ";" }, { press: "Shift+KeyQ" }]);
  assert.deepEqual(strokes('~!@#$%^&*()_+{}|:"<>?').map((s) => "press" in s && s.press), ["Shift+Backquote",
    "Shift+Digit1", "Shift+Digit2", "Shift+Digit3", "Shift+Digit4", "Shift+Digit5", "Shift+Digit6", "Shift+Digit7",
    "Shift+Digit8", "Shift+Digit9", "Shift+Digit0", "Shift+Minus", "Shift+Equal", "Shift+BracketLeft",
    "Shift+BracketRight", "Shift+Backslash", "Shift+Semicolon", "Shift+Quote", "Shift+Comma", "Shift+Period",
    "Shift+Slash"]);
  assert.deepEqual(strokes("a-z 0=9 `[]\\;',./"), [{ type: "a-z 0=9 `[]\\;',./" }]);
  assert.deepEqual(strokes(""), []);
});

test("the shell lines' typed runs hold only keys a US layout sends with no Shift", () => {
  for (const line of [toneLine(), REPLAY_LINE, CLEANUP_LINE]) {
    for (const s of strokes(line)) if ("type" in s) assert.match(s.type, /^[a-z0-9 `\-=[\]\\;',./]+$/, s.type);
  }
});

test("toneLine writes a 5 s, 440 Hz, 0.25, 48 kHz stereo WAV with python3 and plays it with paplay", () => {
  const l = toneLine();
  for (const s of ["python3 ", "mktemp", "setnchannels(2)", "setframerate(48000)", "440", "0.25", "range(240000)",
    'paplay "$f"']) assert.ok(l.includes(s), `${s} not in ${l}`);
  assert.equal(REPLAY_LINE, 'paplay "$f"');
});

// Regression test: jdv.spec.ts once imported `type Sample` from reconnect.ts and from audio.ts.
test("jdv.spec.ts imports each name once", () => {
  const src = readFileSync(new URL("./jdv.spec.ts", import.meta.url), "utf8");
  const names = [...src.matchAll(/^import\s*\{([^}]*)\}\s*from/gm)].flatMap((m) => m[1].split(","))
    .map((n) => n.trim().replace(/^type\s+/, "").split(/\s+as\s+/).at(-1)!).filter(Boolean);
  const twice = names.filter((n, i) => names.indexOf(n) !== i);
  assert.deepEqual(twice, [], `imported more than once: ${twice.join(", ")}`);
  assert.ok(names.includes("judge") && names.includes("toneLine"), "jdv.spec.ts does not import the audio helper");
});
