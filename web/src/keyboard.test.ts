// Tests for keyboard.ts: `npm test`. The golden vector is shared with the Rust tests.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { ProtoError, decodeHeader, HEADER_LEN } from "./proto.ts";
import * as k from "./keyboard.ts";

const vec = (name: string) =>
  readFileSync(new URL(`../../crates/jdv-proto/tests/vectors/${name}`, import.meta.url), "utf8");
const hex = (s: string) => new Uint8Array(s.trim().split(/\s+/).map((h) => parseInt(h, 16)));

const ev = (type: string, code: string, mods: string[] = [], extra: object = {}) => ({
  type, code, getModifierState: (m: string) => mods.includes(m), ...extra,
});

const decodeKey = (msg: Uint8Array) => {
  const h = decodeHeader(msg);
  const b = msg.subarray(HEADER_LEN);
  const code = new TextDecoder().decode(b.subarray(5));
  return { channel: h.channel, type: h.message_type, len: h.length, monitorId: b[0] | (b[1] << 8), pressed: b[2] === 1, mods: b[3], code };
};

test("encodeKey matches the key golden vector and its sidecar", () => {
  const side = JSON.parse(vec("body_key.json"));
  const want = hex(vec("body_key.hex"));
  const d = side.decoded;
  const got = k.encodeKey({ monitorId: d.monitor_id, pressed: d.pressed, mods: d.mods, code: d.code });
  assert.deepEqual(got, want);
  assert.deepEqual(got, new Uint8Array(Buffer.from(side.base64, "base64")));
});

test("keyMessage frames the body on the input channel as type 0x0300", () => {
  const m = decodeKey(k.keyMessage({ monitorId: 0, pressed: true, mods: 3, code: "KeyA" }));
  assert.deepEqual(m, { channel: 3, type: 0x0300, len: 9, monitorId: 0, pressed: true, mods: 3, code: "KeyA" });
});

test("encodeKey refuses empty, over-long codes and unknown mods bits", () => {
  const base = { monitorId: 0, pressed: true, mods: 0 };
  assert.equal(k.encodeKey({ ...base, code: "x".repeat(32) }).length, 37);
  for (const bad of [{ ...base, code: "" }, { ...base, code: "x".repeat(33) }, { ...base, mods: 64, code: "KeyA" }]) {
    assert.throws(() => k.encodeKey(bad), ProtoError);
  }
});

test("modsOf sets one bit per modifier", () => {
  assert.equal(k.modsOf(ev("keydown", "KeyA")), 0);
  assert.equal(k.modsOf(ev("keydown", "KeyA", ["Shift", "Control"])), 3);
  assert.equal(k.modsOf(ev("keydown", "KeyA", ["Alt", "Meta", "AltGraph", "CapsLock"])), 4 | 8 | 16 | 32);
});

test("keyBodyOf maps keydown/keyup and drops repeats, IME, unknown codes and other events", () => {
  assert.deepEqual(k.keyBodyOf(ev("keydown", "KeyC", ["Control"])), { monitorId: 0, pressed: true, mods: 2, code: "KeyC" });
  assert.deepEqual(k.keyBodyOf(ev("keyup", "AltLeft"), 1), { monitorId: 1, pressed: false, mods: 0, code: "AltLeft" });
  assert.equal(k.keyBodyOf(ev("keydown", "KeyA", [], { repeat: true })), undefined);
  assert.equal(k.keyBodyOf(ev("keydown", "KeyA", [], { isComposing: true })), undefined);
  assert.equal(k.keyBodyOf(ev("keydown", "")), undefined);
  assert.equal(k.keyBodyOf(ev("keydown", "Unidentified")), undefined);
  assert.equal(k.keyBodyOf(ev("keypress", "KeyA")), undefined);
});

const keyEvent = (type: string, code: string, extra: object = {}) =>
  Object.assign(new Event(type, { cancelable: true }), { code, getModifierState: () => false, ...extra });

test("attachKeyboard sends, prevents default, skips, releases held keys on blur and detaches", () => {
  const t = new EventTarget();
  const sent: ReturnType<typeof decodeKey>[] = [];
  const detach = k.attachKeyboard(t, (m) => sent.push(decodeKey(m)), { skip: (e) => e.code === "KeyV" });
  const down = keyEvent("keydown", "KeyA");
  t.dispatchEvent(down);
  assert.equal(down.defaultPrevented, true);
  const rep = keyEvent("keydown", "KeyA", { repeat: true });
  t.dispatchEvent(rep);
  assert.equal(rep.defaultPrevented, true);
  const skipped = keyEvent("keydown", "KeyV");
  t.dispatchEvent(skipped);
  assert.equal(skipped.defaultPrevented, false);
  t.dispatchEvent(keyEvent("keyup", "KeyZ")); // never pressed here: not sent
  t.dispatchEvent(keyEvent("keydown", "ShiftLeft"));
  t.dispatchEvent(keyEvent("keyup", "KeyA"));
  t.dispatchEvent(new Event("blur"));
  assert.deepEqual(sent.map((m) => [m.code, m.pressed]), [["KeyA", true], ["ShiftLeft", true], ["KeyA", false], ["ShiftLeft", false]]);
  detach();
  t.dispatchEvent(keyEvent("keydown", "KeyB"));
  assert.equal(sent.length, 4);
});

test("releaseHeld sends a key-up for listed held codes; until their key-up, Meta keydowns are swallowed", () => {
  const t = new EventTarget();
  const sent: ReturnType<typeof decodeKey>[] = [];
  const kb = k.attachKeyboard(t, (m) => sent.push(decodeKey(m)), { skip: (e) => e.code === "KeyV" });
  const meta = { getModifierState: (m: string) => m === "Meta" };
  t.dispatchEvent(keyEvent("keydown", "MetaLeft", meta));
  t.dispatchEvent(keyEvent("keydown", "ShiftLeft", meta));
  kb.releaseHeld(["MetaLeft", "MetaRight"]); // MetaRight was never held: nothing for it
  assert.deepEqual(sent.map((m) => [m.code, m.pressed]), [["MetaLeft", true], ["ShiftLeft", true], ["MetaLeft", false]]);
  const z = keyEvent("keydown", "KeyZ", meta);
  t.dispatchEvent(z); // Cmd+Z after the release: neither sent nor left to the browser
  assert.equal(z.defaultPrevented, true);
  t.dispatchEvent(keyEvent("keyup", "KeyZ", meta));
  const v = keyEvent("keydown", "KeyV", meta);
  t.dispatchEvent(v); // `skip` still takes it
  assert.equal(v.defaultPrevented, false);
  t.dispatchEvent(keyEvent("keyup", "MetaLeft")); // the user's Cmd key-up: already released
  assert.equal(sent.length, 3);
  t.dispatchEvent(keyEvent("keydown", "KeyA")); // after it, keys are sent again
  t.dispatchEvent(new Event("blur"));
  assert.deepEqual(sent.slice(3).map((m) => [m.code, m.pressed]), [["KeyA", true], ["ShiftLeft", false], ["KeyA", false]]);
  kb.releaseHeld(["MetaLeft"]); // nothing held: nothing sent, nothing swallowed
  t.dispatchEvent(keyEvent("keydown", "KeyB", meta));
  assert.deepEqual(sent.at(-1)?.code, "KeyB");
});

test("releaseHeld calls `before` once, just before its first key-up, and returns how many it released", () => {
  const t = new EventTarget();
  const sent: string[] = [];
  const kb = k.attachKeyboard(t, (m) => sent.push(`${decodeKey(m).code}:${decodeKey(m).pressed}`));
  let calls = 0;
  const before = () => (calls++, sent.push("before"));
  assert.equal(kb.releaseHeld(["MetaLeft", "MetaRight"], before), 0); // nothing held
  assert.equal(calls, 0);
  t.dispatchEvent(keyEvent("keydown", "MetaLeft"));
  t.dispatchEvent(keyEvent("keydown", "MetaRight"));
  assert.equal(kb.releaseHeld(["MetaLeft", "MetaRight"], before), 2);
  assert.equal(calls, 1);
  assert.deepEqual(sent, ["MetaLeft:true", "MetaRight:true", "before", "MetaLeft:false", "MetaRight:false"]);
});

test("releaseAll sends one key-up per held key and none for others; their key-ups are swallowed even when skipped", () => {
  const t = new EventTarget();
  const sent: string[] = [];
  let skipping = false; // as for a key aimed at the toolbar
  const kb = k.attachKeyboard(t, (m) => sent.push(`${decodeKey(m).code}:${decodeKey(m).pressed}`), {
    skip: () => skipping,
  });
  assert.equal(kb.releaseAll(), 0); // nothing held: nothing sent
  t.dispatchEvent(keyEvent("keydown", "ControlLeft"));
  t.dispatchEvent(keyEvent("keydown", "KeyA"));
  t.dispatchEvent(keyEvent("keydown", "KeyB"));
  t.dispatchEvent(keyEvent("keyup", "KeyB"));
  assert.equal(kb.releaseAll(), 2);
  assert.deepEqual(sent.slice(4), ["ControlLeft:false", "KeyA:false"]);
  assert.equal(kb.releaseAll(), 0); // released once
  t.dispatchEvent(keyEvent("keyup", "ControlLeft"));
  t.dispatchEvent(keyEvent("keyup", "KeyA"));
  assert.equal(sent.length, 6); // the user's key-ups send nothing
  t.dispatchEvent(keyEvent("keydown", "ControlLeft"));
  t.dispatchEvent(keyEvent("keyup", "ControlLeft"));
  assert.deepEqual(sent.slice(6), ["ControlLeft:true", "ControlLeft:false"]); // later presses are sent
  // A released key's key-up that `skip` takes is still swallowed, and left to the browser (a button's Space).
  t.dispatchEvent(keyEvent("keydown", "Space"));
  assert.equal(kb.releaseAll(), 1);
  skipping = true;
  const up = keyEvent("keyup", "Space");
  t.dispatchEvent(up);
  assert.equal(up.defaultPrevented, false);
  skipping = false;
  const n = sent.length;
  t.dispatchEvent(keyEvent("keydown", "Space"));
  t.dispatchEvent(keyEvent("keyup", "Space"));
  assert.deepEqual(sent.slice(n), ["Space:true", "Space:false"]); // not swallowed a second time
});

test("locksOnFullscreen locks in fullscreen, unlocks on exit, and reports no lock where absent", async () => {
  const doc = Object.assign(new EventTarget(), { fullscreenElement: null as unknown });
  const calls: string[] = [];
  const keyboard = { lock: async () => void calls.push("lock"), unlock: () => void calls.push("unlock") };
  const states: boolean[] = [];
  const env = { doc: doc as unknown as k.LockEnv["doc"], keyboard };
  assert.equal(k.locksOnFullscreen(env, (l) => states.push(l)), true);
  doc.fullscreenElement = {};
  doc.dispatchEvent(new Event("fullscreenchange"));
  await new Promise((r) => setImmediate(r));
  doc.fullscreenElement = null;
  doc.dispatchEvent(new Event("fullscreenchange"));
  assert.deepEqual(calls, ["lock", "unlock"]);
  assert.deepEqual(states, [true, false]);
  assert.equal(k.locksOnFullscreen({ doc: env.doc }, () => assert.fail("no lock")), false);
});

test("comboBodies presses in order and releases in reverse with mods tracked", () => {
  const got = k.comboBodies(["ControlLeft", "AltLeft", "Delete"]).map((b) => [b.code, b.pressed, b.mods]);
  assert.deepEqual(got, [
    ["ControlLeft", true, 2], ["AltLeft", true, 6], ["Delete", true, 6],
    ["Delete", false, 6], ["AltLeft", false, 2], ["ControlLeft", false, 0],
  ]);
});

test("every key menu entry encodes", () => {
  for (const { codes } of k.KEY_MENU) for (const b of k.comboBodies(codes)) k.encodeKey(b);
});

test("keyMenu builds one button per entry that sends its combo", () => {
  class El extends EventTarget {
    tag: string; children: El[] = []; className = ""; type = ""; textContent = "";
    constructor(tag: string) { super(); this.tag = tag; }
    append(c: El) { this.children.push(c); }
  }
  const doc = { createElement: (t: string) => new El(t) } as unknown as Pick<Document, "createElement">;
  const sent: ReturnType<typeof decodeKey>[] = [];
  const menu = k.keyMenu(doc, (m) => sent.push(decodeKey(m))) as unknown as El;
  assert.deepEqual(menu.children.map((b) => b.textContent), k.KEY_MENU.map((e) => e.label));
  const altTab = menu.children.find((b) => b.textContent === "Alt+Tab")!;
  assert.equal(altTab.type, "button");
  altTab.dispatchEvent(new Event("click"));
  assert.deepEqual(sent.map((m) => [m.code, m.pressed, m.mods]), [
    ["AltLeft", true, 4], ["Tab", true, 4], ["Tab", false, 4], ["AltLeft", false, 0],
  ]);
});
