// Tests for stream_framer.ts: `npm test`. The vector file is shared with jdv-proto's StreamFramer.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createStreamFramer, StreamFramerError, type StreamFramer } from "./stream_framer.ts";
import { encodeMessage, FLAG_CBOR, maxBody } from "./proto.ts";

const s2c = (channel: number) => maxBody(channel, "s2c");
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const concat = (...parts: Uint8Array[]) => Uint8Array.from(parts.flatMap((p) => [...p]));
const errCode = (f: () => unknown) => {
  try { f(); return undefined; } catch (e) { assert.ok(e instanceof StreamFramerError, String(e)); return e.code; }
};

interface Case { name: string; dir: string; mode: "live" | "bulk"; chunks: string[]; messages: { bytes: string }[]; error?: string }

test("stream_framing vectors: server-to-client cases give the same messages and errors", () => {
  const url = new URL("../../crates/jdv-proto/tests/vectors/stream_framing.json", import.meta.url);
  const cases = (JSON.parse(readFileSync(url, "utf8")) as { cases: Case[] }).cases.filter((c) => c.dir === "server_to_client");
  const names = { BadChannel: "bad_channel", TooLarge: "too_large" } as Record<string, string>;
  assert.ok(cases.some((c) => c.mode === "live") && cases.some((c) => c.mode === "bulk"));
  // The audio cases are among them: channel 7 on the live stream, never on a bulk one.
  for (const n of ["live_audio_from_server", "bulk_refuses_audio"]) assert.ok(cases.some((c) => c.name === n), n);
  for (const c of cases) {
    const f = createStreamFramer(c.mode, s2c);
    const got: string[] = [];
    let error: string | undefined;
    for (const chunk of c.chunks) {
      error = errCode(() => got.push(...f.push(new Uint8Array(Buffer.from(chunk, "base64"))).map(hex)));
      if (error) break;
    }
    assert.deepEqual(got, c.messages.map((m) => Buffer.from(m.bytes, "base64").toString("hex")), c.name);
    assert.equal(error, c.error && names[c.error], c.name);
  }
});

const layout = encodeMessage(0, 0x0006, Uint8Array.from([0xa1, 0x61, 0x77, 0x19, 0x07, 0x80]), FLAG_CBOR);
const video = encodeMessage(1, 0x0100, Uint8Array.from({ length: 40 }, (_, i) => i));
const tile = encodeMessage(2, 0x0200, Uint8Array.from({ length: 17 }, (_, i) => 255 - i));
const all = concat(layout, video, tile);
const want = [layout, video, tile].map(hex);

test("every_split_point", () => {
  for (let i = 0; i <= all.length; i++) {
    const f = createStreamFramer("live", s2c);
    const got = [...f.push(all.subarray(0, i)), ...f.push(all.subarray(i))].map(hex);
    assert.deepEqual(got, want, `split at ${i}`);
  }
  const f = createStreamFramer("live", s2c);
  const got: string[] = [];
  for (let i = 0; i < all.length; i++) got.push(...f.push(all.subarray(i, i + 1)).map(hex));
  assert.deepEqual(got, want, "byte by byte");
});

test("keeps_a_partial_header", () => {
  const f = createStreamFramer("live", s2c);
  assert.deepEqual(f.push(video.subarray(0, 5)), []);
  assert.deepEqual(f.push(video.subarray(5, 8)), []);
  assert.deepEqual(f.push(video.subarray(8)).map(hex), [hex(video)]);
  assert.deepEqual(f.push(new Uint8Array(0)), []);
});

test("oversize_throws_before_buffering", () => {
  const over = (ch: number, type: number) => {
    const h = encodeMessage(ch, type, new Uint8Array(0)).subarray(0, 8);
    new DataView(h.buffer).setUint32(4, s2c(ch)! + 1, true);
    return h;
  };
  for (const [ch, type] of [[0, 0x0006], [1, 0x0100], [2, 0x0200], [7, 0x0600]]) {
    const f: StreamFramer = createStreamFramer("live", s2c);
    const h = over(ch, type);
    assert.deepEqual(f.push(h.subarray(0, 7)), [], "a partial header is kept");
    assert.equal(errCode(() => f.push(h.subarray(7))), "too_large", `channel ${ch}`);
    assert.equal(errCode(() => f.push(layout)), "too_large", "the error sticks");
  }
  // At exactly the limit the header passes.
  const ok = encodeMessage(0, 0x0006, new Uint8Array(0)).subarray(0, 8);
  new DataView(ok.buffer).setUint32(4, s2c(0)!, true);
  assert.deepEqual(createStreamFramer("live", s2c).push(ok), []);
});

test("live takes audio on channel 7", () => {
  const audio = encodeMessage(7, 0x0600, Uint8Array.from({ length: 19 }, (_, i) => i));
  assert.deepEqual(createStreamFramer("live", s2c).push(concat(video, audio, tile)).map(hex), [hex(video), hex(audio), hex(tile)]);
  // An audio header of length 1294, one over the limit, throws before its body is buffered.
  const h = encodeMessage(7, 0x0600, new Uint8Array(0)).subarray(0, 8);
  new DataView(h.buffer).setUint32(4, 1294, true);
  assert.equal(errCode(() => createStreamFramer("live", s2c).push(h)), "too_large");
});

test("live refuses channels outside 0 to 2 and 7", () => {
  for (const ch of [3, 4, 5, 6, 8, 16, 255]) {
    const h = encodeMessage(ch, 0, new Uint8Array(0));
    assert.equal(errCode(() => createStreamFramer("live", s2c).push(h)), "bad_channel", `channel ${ch}`);
    assert.equal(errCode(() => createStreamFramer("live", () => 100).push(h)), "bad_channel", `channel ${ch}, any limit`);
  }
});

test("bulk_binds", () => {
  const clip = encodeMessage(4, 0x0402, Uint8Array.from([0xa0]), FLAG_CBOR);
  const file = encodeMessage(5, 0x0502, Uint8Array.from([0xa0]), FLAG_CBOR);
  const f = createStreamFramer("bulk", s2c);
  assert.deepEqual(f.push(concat(clip, clip)).map(hex), [hex(clip), hex(clip)]);
  assert.equal(errCode(() => f.push(file)), "bad_channel", "bound to 4");
  const g = createStreamFramer("bulk", s2c);
  assert.deepEqual(g.push(file).map(hex), [hex(file)]);
  assert.equal(errCode(() => g.push(clip)), "bad_channel", "bound to 5");
  for (const ch of [0, 1, 2, 3, 6, 7, 16]) {
    const h = encodeMessage(ch, 0, new Uint8Array(0));
    assert.equal(errCode(() => createStreamFramer("bulk", () => 100).push(h)), "bad_channel", `first channel ${ch}`);
  }
});
