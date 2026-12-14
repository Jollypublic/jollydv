// Tests for resize.ts: `npm test`. Fake timers and a fake socket.
import { test } from "node:test";
import assert from "node:assert/strict";
import { decode } from "./cbor.ts";
import { decodeHeader, HEADER_LEN, validateHeader, FLAG_CBOR } from "./proto.ts";
import { RESIZE_DEBOUNCE_MS, createResizer } from "./resize.ts";

const fakeTimers = () => {
  let now = 0;
  let pending: { at: number; fn: () => void; id: number } | undefined;
  let n = 0;
  return {
    set: (fn: () => void, ms: number) => ((pending = { at: now + ms, fn, id: ++n }), n),
    clear: (id: unknown) => { if (pending?.id === id) pending = undefined; },
    advance: (ms: number) => {
      now += ms;
      if (pending && pending.at <= now) { const p = pending; pending = undefined; p.fn(); }
    },
  };
};

test("resize is debounced 300 ms and only the last size is sent", () => {
  const t = fakeTimers();
  const sent: Uint8Array[] = [];
  const r = createResizer((m) => sent.push(m), t.set, t.clear);
  assert.equal(RESIZE_DEBOUNCE_MS, 300);
  r.request(0, 800, 600);
  t.advance(200);
  r.request(0, 1024, 768);
  t.advance(299);
  assert.equal(sent.length, 0);
  t.advance(1);
  assert.equal(sent.length, 1);
  const h = decodeHeader(sent[0]!);
  assert.equal(validateHeader(h, "c2s")?.name, "resize");
  assert.equal(h.flags, FLAG_CBOR);
  assert.deepEqual(decode(sent[0]!.subarray(HEADER_LEN)), { monitor_id: 0, w: 1024, h: 768 });
  t.advance(1000);
  assert.equal(sent.length, 1);
});
