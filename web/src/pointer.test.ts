// Tests for pointer.ts: `npm test`. The golden vectors are shared with the Rust tests.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { ProtoError, decodeHeader, HEADER_LEN } from "./proto.ts";
import { encode } from "./cbor.ts";
import * as p from "./pointer.ts";

// Node has no ImageData: a stub class, as browsers' putImageData accepts only the real thing.
class StubImageData {
  data: Uint8ClampedArray;
  width: number;
  height: number;
  constructor(data: Uint8ClampedArray, width: number, height: number) {
    [this.data, this.width, this.height] = [data, width, height];
  }
}
(globalThis as unknown as { ImageData: unknown }).ImageData = StubImageData;

const vec = (name: string) =>
  readFileSync(new URL(`../../crates/jdv-proto/tests/vectors/${name}`, import.meta.url), "utf8");
const hex = (s: string) => new Uint8Array(s.trim().split(/\s+/).map((h) => parseInt(h, 16)));
const golden = (name: string) => {
  const side = JSON.parse(vec(`${name}.json`));
  const want = hex(vec(`${name}.hex`));
  assert.deepEqual(want, new Uint8Array(Buffer.from(side.base64, "base64")));
  return { d: side.decoded, want };
};

test("encodes match the pointer_move, pointer_button and wheel golden vectors", () => {
  let g = golden("body_pointer_move");
  assert.deepEqual(p.encodePointerMove({ monitorId: g.d.monitor_id, x: g.d.x, y: g.d.y }), g.want);
  g = golden("body_pointer_button");
  assert.deepEqual(p.encodePointerButton({ monitorId: g.d.monitor_id, button: g.d.button, pressed: g.d.pressed, x: g.d.x, y: g.d.y }), g.want);
  g = golden("body_wheel");
  assert.deepEqual(p.encodeWheel({ monitorId: g.d.monitor_id, dx: g.d.dx, dy: g.d.dy, mode: g.d.mode }), g.want);
});

test("messages are framed on the input channel", () => {
  const h = decodeHeader(p.wheelMessage({ monitorId: 0, dx: 0, dy: 120, mode: 0 }));
  assert.deepEqual([h.channel, h.message_type, h.length], [3, 0x0303, 11]);
  assert.equal(decodeHeader(p.pointerMoveMessage({ monitorId: 0, x: 1, y: 2 })).message_type, 0x0301);
  assert.equal(p.pointerButtonMessage({ monitorId: 0, button: 0, pressed: true, x: 0, y: 0 }).length, HEADER_LEN + 12);
});

test("encodes refuse out-of-range values", () => {
  assert.throws(() => p.encodePointerButton({ monitorId: 0, button: 8, pressed: true, x: 0, y: 0 }), ProtoError);
  assert.throws(() => p.encodeWheel({ monitorId: 0, dx: 0, dy: 0, mode: 3 }), ProtoError);
  assert.throws(() => p.encodePointerMove({ monitorId: 0, x: 2 ** 31, y: 0 }), ProtoError);
});

test("wheel scales deltas by 120 in the event's own mode", () => {
  assert.deepEqual(p.wheelOf({ deltaX: 0, deltaY: -1, deltaMode: 1 }), { monitorId: 0, dx: 0, dy: -120, mode: 1 });
  assert.deepEqual(p.wheelOf({ deltaX: 0.5, deltaY: 100, deltaMode: 0 }), { monitorId: 0, dx: 60, dy: 12000, mode: 0 });
  assert.equal(p.wheelOf({ deltaX: 0, deltaY: 1, deltaMode: 2 }).mode, 2);
});

test("lock accumulation adds relative motion and clamps to the remote screen", () => {
  const t = new p.PointerTracker(100, 50);
  t.set(10, 10);
  t.accumulate(5, -3);
  t.accumulate(2, 1);
  assert.deepEqual([t.x, t.y], [17, 8]);
  t.accumulate(-500, -500);
  assert.deepEqual([t.x, t.y], [0, 0]);
  t.accumulate(500, 500);
  assert.deepEqual([t.x, t.y], [99, 49]);
});

const mouse = (type: string, extra: object = {}) =>
  Object.assign(new Event(type, { cancelable: true }), { clientX: 0, clientY: 0, ...extra });

class Target extends EventTarget {
  locks = 0;
  getBoundingClientRect() { return { left: 10, top: 20, width: 200, height: 100 }; }
  requestPointerLock() { this.locks++; }
}

const decodeBody = (m: Uint8Array) => ({ type: decodeHeader(m).message_type, body: m.subarray(HEADER_LEN) });

test("attachPointer scales client coordinates, requests lock on click and detaches", () => {
  const t = new Target();
  const sent: ReturnType<typeof decodeBody>[] = [];
  const tr = new p.PointerTracker(400, 200);
  const detach = p.attachPointer(t, tr, (m) => sent.push(decodeBody(m)));
  t.dispatchEvent(mouse("mousemove", { clientX: 110, clientY: 70 }));
  assert.deepEqual([tr.x, tr.y], [200, 100]);
  const down = mouse("mousedown", { clientX: 110, clientY: 70, button: 2 });
  t.dispatchEvent(down);
  assert.equal(down.defaultPrevented, true);
  assert.equal(t.locks, 1);
  t.dispatchEvent(mouse("mouseup", { clientX: 110, clientY: 70, button: 2 }));
  t.dispatchEvent(Object.assign(mouse("wheel"), { deltaX: 0, deltaY: 1, deltaMode: 1 }));
  assert.deepEqual(sent.map((m) => m.type), [0x0301, 0x0302, 0x0302, 0x0303]);
  assert.deepEqual([sent[1].body[2], sent[1].body[3], sent[2].body[3]], [2, 1, 0]);
  detach();
  t.dispatchEvent(mouse("mousemove"));
  assert.equal(sent.length, 4);
});

test("attachPointer in lock accumulates movement scaled to the remote and does not re-request the lock", () => {
  const t = new Target();
  const tr = new p.PointerTracker(400, 200);
  tr.set(100, 100);
  const sent: ReturnType<typeof decodeBody>[] = [];
  p.attachPointer(t, tr, (m) => sent.push(decodeBody(m)), { locked: () => true });
  t.dispatchEvent(mouse("mousemove", { movementX: 10, movementY: -5 }));
  assert.deepEqual([tr.x, tr.y], [120, 90]);
  t.dispatchEvent(mouse("mousedown", { button: 0 }));
  assert.equal(t.locks, 0);
  const v = new DataView(sent[0].body.buffer, sent[0].body.byteOffset);
  assert.deepEqual([v.getInt32(2, true), v.getInt32(6, true)], [120, 90]);
});

const run = (w: number, h: number, locked = false) => {
  const t = new Target();
  const tr = new p.PointerTracker(w, h);
  const sent: Uint8Array[] = [];
  p.attachPointer(t, tr, (m) => sent.push(m), { locked: () => locked });
  const at = (i: number) => {
    const v = new DataView(sent[i].buffer, sent[i].byteOffset + HEADER_LEN);
    return sent[i].length - HEADER_LEN === 10 ? [v.getInt32(2, true), v.getInt32(6, true)] : [v.getInt32(4, true), v.getInt32(8, true)];
  };
  return { t, tr, sent, at };
};

test("pointer coordinates follow the letterboxed picture", () => {
  let c = run(200, 200);
  c.t.dispatchEvent(mouse("mousemove", { clientX: 85, clientY: 45 }));
  assert.deepEqual(c.at(0), [50, 50]);
  c = run(200, 200);
  c.t.dispatchEvent(mouse("mousemove", { clientX: 30, clientY: 45 }));
  c.t.dispatchEvent(mouse("mousedown", { clientX: 30, clientY: 45 }));
  assert.equal(c.sent.length, 0);
  assert.equal(c.t.locks, 0);
  c.t.dispatchEvent(mouse("mouseup", { clientX: 30, clientY: 45 }));
  assert.equal(c.sent.length, 1);
  assert.equal(c.at(0)[0], 0);
  c = run(800, 200);
  c.t.dispatchEvent(mouse("mousemove", { clientX: 60, clientY: 60 }));
  assert.deepEqual(c.at(0), [200, 60]);
});

test("locked movement is scaled by the letterbox scale", () => {
  const c = run(200, 200, true);
  c.tr.set(100, 100);
  c.t.dispatchEvent(mouse("mousemove", { movementX: 10, movementY: 10 }));
  assert.deepEqual(c.at(0), [120, 120]);
});

test("decodeCursor reads a cursor body and refuses bad ones", () => {
  const rgba = new Uint8Array(2 * 2 * 4).fill(255);
  const c = p.decodeCursor(encode({ w: 2, h: 2, hot_x: 1, hot_y: 0, rgba }));
  assert.deepEqual([c.w, c.h, c.hotX, c.hotY, c.rgba.length], [2, 2, 1, 0, 16]);
  assert.throws(() => p.decodeCursor(encode({ w: 2, h: 2, hot_x: 0, hot_y: 0, rgba: new Uint8Array(3) })), ProtoError);
  assert.throws(() => p.decodeCursor(encode({ w: 65, h: 1, hot_x: 0, hot_y: 0, rgba: new Uint8Array(260) })), ProtoError);
});

test("drawCursor draws the default arrow first and the shape at the hotspot", () => {
  const calls: string[] = [];
  const ctx = new Proxy({}, { get: (_t, k) => (...a: unknown[]) => void calls.push(`${String(k)}:${a.slice(0, 3).join(",")}`), set: () => true });
  p.drawCursor(ctx as unknown as p.CursorCtx, { w: 100, h: 50 }, { x: 5, y: 6 });
  assert.equal(calls[0], "clearRect:0,0,100");
  assert.ok(calls.includes("translate:5,6"));
  calls.length = 0;
  p.drawCursor(ctx as unknown as p.CursorCtx, { w: 100, h: 50 }, { x: 5, y: 6 }, { w: 1, h: 1, hotX: 1, hotY: 2, rgba: new Uint8Array(4) });
  assert.ok(calls.some((c) => c.startsWith("putImageData:") && c.endsWith(",4,4")));
});

test("drawCursor puts a real ImageData of the shape's size and bytes at position minus hotspot", () => {
  const puts: { img: StubImageData; x: number; y: number }[] = [];
  const ctx = new Proxy({}, {
    get: (_t, k) => k !== "putImageData" ? () => {} : (img: unknown, x: number, y: number) => {
      if (!(img instanceof StubImageData)) throw new TypeError("parameter 1 is not of type 'ImageData'");
      puts.push({ img, x, y });
    },
    set: () => true,
  });
  const rgba = new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8]);
  p.drawCursor(ctx as unknown as p.CursorCtx, { w: 100, h: 50 }, { x: 5, y: 6 }, { w: 2, h: 1, hotX: 1, hotY: 2, rgba });
  assert.equal(puts.length, 1);
  assert.deepEqual([puts[0].img.width, puts[0].img.height, puts[0].x, puts[0].y], [2, 1, 4, 4]);
  assert.deepEqual([...puts[0].img.data], [...rgba]);
});

// No double cast in product code. #776's cursor defect was a
// plain object passed through `as unknown as ImageData`, which every fake accepted.
const doubleCastLines = (src: string): number[] =>
  src.split("\n").flatMap((l, i) => (/\bas\s+unknown\s+as\b/.test(l) ? [i + 1] : []));

test("the line check finds a double cast and passes a single one", () => {
  assert.deepEqual(doubleCastLines("const a = 1;\nconst e = ev as unknown as KeyLike;"), [2]);
  assert.deepEqual(doubleCastLines("const e = ev as KeyboardEvent;"), []);
});

test("no non-test .ts file under src has `as unknown as`", () => {
  const dir = new URL(".", import.meta.url);
  const files = readdirSync(dir, { recursive: true, encoding: "utf8" }).filter((f) => f.endsWith(".ts") && !f.endsWith(".test.ts"));
  assert.ok(files.includes("pointer.ts"));
  const hits = files.flatMap((f) => doubleCastLines(readFileSync(new URL(f, dir), "utf8")).map((n) => `${f}:${n}`));
  assert.deepEqual(hits, []);
});
