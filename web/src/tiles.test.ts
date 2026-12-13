// Tests for the browser tile layer (spec/protocol.md §5, "Tiles over video").
import assert from "node:assert/strict";
import { test } from "node:test";
import { decode } from "./cbor.ts";
import { encodeMessage, type VideoFrameBody } from "./proto.ts";
import { TileLayer, contains, decodeTile, decompressTile, intersects, tileAckMessage, type Surface } from "./tiles.ts";

type TileOpts = { seq?: number; frame?: number; mon?: number; x?: number; y?: number; w: number; h: number; enc?: number };
const tileBody = (o: TileOpts, payload: Uint8Array) => {
  const b = new Uint8Array(27 + payload.length);
  const v = new DataView(b.buffer);
  [o.seq ?? 1, o.frame ?? 0].forEach((n, i) => v.setBigUint64(i * 8, BigInt(n), true));
  [o.mon ?? 0, o.x ?? 0, o.y ?? 0, o.w, o.h].forEach((n, i) => v.setUint16(16 + i * 2, n, true));
  b[26] = o.enc ?? 1;
  return (b.set(payload, 27), b);
};

/** BGRA pixels: pixel i = [i, 2, 3, 0] (alpha 0, as X11 captures often are). */
const raw = (w: number, h: number) => Uint8Array.from({ length: w * h * 4 }, (_, i) => (i % 4 === 0 ? i / 4 : [0, 2, 3, 0][i % 4]));

/** A zstd frame (single segment, 4-byte content size `fcs`) around the given blocks. */
const frame = (fcs: number, blocks: number[][]) =>
  Uint8Array.from([0x28, 0xb5, 0x2f, 0xfd, 0xa0, fcs & 255, (fcs >> 8) & 255, (fcs >> 16) & 255, fcs >>> 24, ...blocks.flat()]);
const block = (type: 0 | 1, size: number, last: boolean, content: Uint8Array) => {
  const bh = (size << 3) | (type << 1) | (last ? 1 : 0);
  return [bh & 255, (bh >> 8) & 255, bh >> 16, ...content];
};
/** A raw-block frame holding `b`, declaring `fcs` (default: its true size). */
const z = (b: Uint8Array, fcs = b.length) => frame(fcs, [block(0, b.length, true, b)]);

type Put = { x: number; y: number; w: number; h: number; rgba: Uint8Array };
function rig() {
  const calls: string[] = [];
  const [puts, acks]: [Put[], bigint[]] = [[], []];
  const mk = (mon: number, w: number, h: number): Surface => {
    calls.push(`new${mon}:${w}x${h}`);
    return {
      w, h,
      put: (x, y, tw, th, rgba) => (puts.push({ x, y, w: tw, h: th, rgba }), calls.push(`put${mon}:${x},${y}`)),
      clear: (x, y, tw, th) => calls.push(`clear${mon}:${x},${y},${tw},${th}`),
      draw: () => calls.push(`draw${mon}`),
    };
  };
  const layer = new TileLayer({ surface: mk, ack: (s) => acks.push(s) });
  /** Queues and decodes a video frame, as the VideoDecoder output callback would. */
  const video = (seq: number, regions: VideoFrameBody["regions"], o: { mon?: number; key?: boolean; w?: number; h?: number } = {}) =>
    layer.decoded(layer.queued(vf(seq, regions, o.mon, o.key)), o.w ?? 1920, o.h ?? 1080);
  return { layer, calls, puts, acks, video };
}
const vf = (seq: number, regions: VideoFrameBody["regions"], mon = 0, key = false): VideoFrameBody => ({
  frameSeq: BigInt(seq), captureUs: 0n, monitorId: mon, codec: "vp9", keyframe: key, regions, payload: new Uint8Array(0),
});
const clears = (calls: string[]) => calls.filter((c) => c.startsWith("clear"));

test("decodeTile parses the fixed layout", () => {
  const t = decodeTile(tileBody({ seq: 7, frame: 3, mon: 2, x: 4, y: 5, w: 6, h: 7 }, new Uint8Array([9])));
  assert.deepEqual({ ...t, payload: [...t.payload] }, { tileSeq: 7n, frameSeq: 3n, monitorId: 2, x: 4, y: 5, w: 6, h: 7, encoding: 1, payload: [9] });
  assert.throws(() => decodeTile(new Uint8Array(10)));
});

test("decompressTile decodes raw and RLE blocks to exactly n bytes, and refuses anything else", () => {
  assert.deepEqual([...decompressTile(z(Uint8Array.from([1, 2, 3, 4])), 4)!], [1, 2, 3, 4]);
  const rle = frame(10, [block(0, 2, false, Uint8Array.from([5, 6])), block(1, 8, true, Uint8Array.from([7]))]);
  assert.deepEqual([...decompressTile(rle, 10)!], [5, 6, 7, 7, 7, 7, 7, 7, 7, 7]);
  assert.equal(decompressTile(z(new Uint8Array(12)), 16), undefined); // declared and actual short
  assert.equal(decompressTile(z(new Uint8Array(20)), 16), undefined); // declared and actual long
  assert.equal(decompressTile(z(new Uint8Array(12), 16), 16), undefined); // declares n, underruns
  assert.equal(decompressTile(z(new Uint8Array(20), 16), 16), undefined); // declares n, overruns
  assert.equal(decompressTile(frame(16, [block(1, 4000, true, Uint8Array.from([7]))]), 16), undefined); // RLE overrun
  assert.equal(decompressTile(Uint8Array.from([...z(new Uint8Array(16)), 0]), 16), undefined); // trailing byte
  assert.equal(decompressTile(Uint8Array.from([1, 2, 3]), 16), undefined); // not zstd
  assert.equal(decompressTile(Uint8Array.from([0x28, 0xb5, 0x2f, 0xfd, 0x80, 0xa0, 16, 0, 0, 0, ...block(0, 16, true, new Uint8Array(16))]), 16), undefined); // 1 GiB window
});

// #420 item 5: the header and block forms the agent's zstd (libzstd) can produce. A 64×64 BGRA tile, 8-pixel checks.
const checks = Uint8Array.from({ length: 64 * 64 * 4 }, (_, i) =>
  (((i >> 2) & 63) ^ (i >> 8)) & 8 ? [0xff, 0xff, 0xff, 0][i & 3] : [0x80, 0x40, 0x20, 0][i & 3]);
const hex = (s: string) => Uint8Array.from(s.match(/../g)!, (h) => parseInt(h, 16));
// A real level-3 frame over `checks`, made with Node's libzstd binding, as the agent's zstd::bulk::compress does:
//   node -e 'const z=require("zlib");const b=Uint8Array.from({length:16384},(_,i)=>{const p=i>>2,x=p&63,y=p>>6;
//     return ((x^y)&8)?[255,255,255,0][i&3]:[128,64,32,0][i&3]});console.log(z.zstdCompressSync(b,{pledgedSrcSize:
//     16384,params:{[z.constants.ZSTD_c_compressionLevel]:3}}).toString("hex"))'
// Single segment, fcf 1 (size 0x3f00 + 256), one compressed block. With ZSTD_c_checksumFlag 1 as well, the descriptor
// is 0x64 and the frame ends in the four checksum bytes `ZSTD_CHECKSUM`.
const ZSTD_L3 = hex("28b52ffd60003f8d02003880402000ffffff808ca8f09503e085e5122017fcfff124275905cb1c9d5f8bce5b7be7baabf3d076e7" +
  "d7a2f3b699773e246dc777d8b67c7eb2a96dcaee472bdbb4f8de34b9598bafcfead7d62ddfee14");
const ZSTD_CHECKSUM = hex("ca368801");
const MAGIC = [0x28, 0xb5, 0x2f, 0xfd];

test("decompressTile decodes a real level-3 compressed block, with or without a checksum", () => {
  assert.deepEqual(decompressTile(ZSTD_L3, checks.length), checks);
  const summed = Uint8Array.from([...ZSTD_L3, ...ZSTD_CHECKSUM]);
  summed[4] = 0x64;
  assert.deepEqual(decompressTile(summed, checks.length), checks);
  assert.equal(decompressTile(ZSTD_L3, checks.length - 1), undefined);
});

test("decompressTile reads each frame-content-size form and bounds the window descriptor at 1 MiB", () => {
  const b = (n: number) => block(0, n, true, new Uint8Array(n).fill(9));
  const ok = (p: number[], n: number) => assert.deepEqual(decompressTile(Uint8Array.from(p), n), new Uint8Array(n).fill(9));
  const no = (p: number[], n: number) => assert.equal(decompressTile(Uint8Array.from(p), n), undefined);
  ok([...MAGIC, 0x20, 200, ...b(200)], 200); // fcf 0, single segment: a 1-byte size
  no([...MAGIC, 0x00, 0x50, ...b(200)], 200); // fcf 0, not single segment: no content size
  ok([...MAGIC, 0x60, 44, 0, ...b(300)], 300); // fcf 1: 2 bytes, offset by 256
  no([...MAGIC, 0x60, 44, 0, ...b(44)], 44); // ... so 44 isn't 44
  ok([...MAGIC, 0x40, 0x50, 44, 0, ...b(300)], 300); // fcf 1 with a window descriptor
  ok([...MAGIC, 0x80, 0x50, 16, 0, 0, 0, ...b(16)], 16); // window exactly 1 MiB (exponent 10, mantissa 0)
  no([...MAGIC, 0x80, 0x51, 16, 0, 0, 0, ...b(16)], 16); // 1.125 MiB
  no([...MAGIC, 0x80, 0x58, 16, 0, 0, 0, ...b(16)], 16); // 2 MiB
});

test("a tile is decompressed, swizzled BGRA to opaque RGBA, drawn and acked", () => {
  const { layer, puts, acks, video } = rig();
  video(1, []);
  assert.equal(layer.onTile(tileBody({ seq: 5, frame: 1, x: 10, y: 20, w: 2, h: 2 }, z(raw(2, 2)))), "drawn");
  const p = puts[0];
  assert.deepEqual([p.x, p.y, p.w, p.h], [10, 20, 2, 2]);
  assert.deepEqual([...p.rgba.subarray(0, 8)], [3, 2, 0, 255, 3, 2, 1, 255]); // B and R swapped, alpha opaque
  assert.deepEqual(acks, [5n]);
});

test("a tile that does not decompress to exactly w*h*4 bytes is refused and not acked", () => {
  const { layer, calls, acks, video } = rig();
  video(1, []);
  assert.equal(layer.onTile(tileBody({ frame: 1, w: 2, h: 2 }, z(new Uint8Array(12), 16))), "refused");
  assert.equal(layer.onTile(tileBody({ frame: 1, w: 2, h: 2 }, z(new Uint8Array(20), 16))), "refused");
  assert.ok(!calls.some((c) => c.startsWith("put")));
  assert.deepEqual(acks, []);
  assert.equal(layer.onTile(tileBody({ frame: 1, w: 2, h: 2, enc: 2 }, z(raw(2, 2)))), "refused");
  assert.equal(layer.onTile(tileBody({ frame: 1, w: 0, h: 2 }, z(new Uint8Array(0)))), "refused");
  assert.equal(layer.onTile(tileBody({ frame: 1, w: 1024, h: 257 }, z(new Uint8Array(16)))), "refused"); // > 1 MiB raw
});

test("a video frame over a tile clears it once; one elsewhere or on another monitor does not", () => {
  const { layer, calls, video } = rig();
  video(1, []);
  layer.onTile(tileBody({ seq: 1, frame: 1, x: 10, y: 10, w: 4, h: 4 }, z(raw(4, 4))));
  video(2, [{ x: 100, y: 100, w: 5, h: 5 }]);
  video(3, [{ x: 0, y: 0, w: 99, h: 99 }], { mon: 1 });
  assert.deepEqual(clears(calls), []);
  video(4, [{ x: 12, y: 12, w: 50, h: 50 }]);
  video(5, [{ x: 12, y: 12, w: 50, h: 50 }]);
  assert.deepEqual(clears(calls), ["clear0:10,10,4,4"]);
});

test("a keyframe clears every tile on its monitor, whatever its regions", () => {
  const { layer, calls, video } = rig();
  video(1, []);
  video(2, [], { mon: 1 });
  layer.onTile(tileBody({ seq: 1, frame: 1, x: 0, y: 0, w: 2, h: 2 }, z(raw(2, 2))));
  layer.onTile(tileBody({ seq: 2, frame: 1, x: 500, y: 500, w: 2, h: 2 }, z(raw(2, 2))));
  layer.onTile(tileBody({ seq: 3, mon: 1, frame: 2, w: 2, h: 2 }, z(raw(2, 2))));
  video(3, [], { key: true });
  assert.deepEqual(clears(calls), ["clear0:0,0,2,2", "clear0:500,500,2,2"]);
  calls.length = 0;
  layer.composite(); // every monitor's cache is drawn above the video
  assert.deepEqual(calls, ["draw0", "draw1"]);
});

test("a stale tile is dropped and not acked", () => {
  const { layer, calls, acks, video } = rig();
  video(10, [{ x: 0, y: 0, w: 8, h: 8 }]);
  // Refines frame 9, but the decoded frame 10 already touched its rectangle.
  assert.equal(layer.onTile(tileBody({ frame: 9, x: 4, y: 4, w: 2, h: 2 }, z(raw(2, 2)))), "stale");
  assert.ok(!calls.some((c) => c.startsWith("put")));
  assert.deepEqual(acks, []);
  // Elsewhere, or refining the same frame: kept.
  assert.equal(layer.onTile(tileBody({ frame: 9, x: 50, y: 50, w: 2, h: 2 }, z(raw(2, 2)))), "drawn");
  assert.equal(layer.onTile(tileBody({ frame: 10, x: 4, y: 4, w: 2, h: 2 }, z(raw(2, 2)))), "drawn");
  // A keyframe makes every older tile on its monitor stale.
  video(20, [], { key: true });
  assert.equal(layer.onTile(tileBody({ frame: 15, x: 900, y: 900, w: 2, h: 2 }, z(raw(2, 2)))), "stale");
});

// The cache must follow the decoded frame's size, not stay sized from the canvas when the first tile arrived.
test("a tile before any decoded frame on its monitor, or outside it, is refused, not clipped and acked", () => {
  const { layer, calls, acks, video } = rig();
  assert.equal(layer.onTile(tileBody({ frame: 0, x: 400, y: 200, w: 2, h: 2 }, z(raw(2, 2)))), "refused");
  assert.deepEqual(calls, []); // no default-sized cache made
  video(1, [], { w: 640, h: 480 });
  assert.equal(layer.onTile(tileBody({ seq: 1, frame: 1, x: 639, y: 0, w: 2, h: 2 }, z(raw(2, 2)))), "refused");
  assert.equal(layer.onTile(tileBody({ seq: 2, frame: 1, x: 0, y: 479, w: 2, h: 2 }, z(raw(2, 2)))), "refused");
  assert.equal(layer.onTile(tileBody({ seq: 3, frame: 1, x: 638, y: 478, w: 2, h: 2 }, z(raw(2, 2)))), "drawn");
  assert.deepEqual(acks, [3n]);
});

test("a decoded frame of a new size recreates the cache at that size and drops its live tiles", () => {
  const { layer, calls, video } = rig();
  video(1, [], { w: 640, h: 480 });
  layer.onTile(tileBody({ frame: 1, x: 600, y: 400, w: 2, h: 2 }, z(raw(2, 2))));
  video(2, [], { w: 1920, h: 1080 });
  // The dropped tile is gone from the new cache: a later keyframe, at the same size, keeps the cache, clears nothing.
  video(3, [], { key: true, w: 1920, h: 1080 });
  assert.deepEqual(calls.filter((c) => c.startsWith("new")), ["new0:640x480", "new0:1920x1080"]);
  assert.deepEqual(clears(calls), []);
});

// onVideo must run on decode, not on receipt, and never for frames that are not decoded.
test("a queued frame clears nothing and stales nothing until it is decoded", () => {
  const { layer, calls, video } = rig();
  video(1, []);
  layer.onTile(tileBody({ seq: 1, frame: 1, x: 10, y: 10, w: 4, h: 4 }, z(raw(4, 4))));
  const ts = layer.queued(vf(2, [{ x: 0, y: 0, w: 100, h: 100 }]));
  assert.deepEqual(clears(calls), []);
  assert.equal(layer.onTile(tileBody({ seq: 2, frame: 1, x: 20, y: 20, w: 4, h: 4 }, z(raw(4, 4)))), "drawn");
  assert.equal(layer.decoded(ts, 1920, 1080), 2n); // its frame_seq, for the frame_ack; once only
  assert.equal(layer.decoded(ts, 1920, 1080), undefined);
  assert.deepEqual(clears(calls), ["clear0:10,10,4,4", "clear0:20,20,4,4"]);
});

test("a frame lost to a decoder reset never clears tiles or makes them stale", () => {
  const { layer, calls, video } = rig();
  video(1, []);
  layer.onTile(tileBody({ seq: 1, frame: 1, x: 10, y: 10, w: 4, h: 4 }, z(raw(4, 4))));
  const ts = layer.queued(vf(2, [{ x: 0, y: 0, w: 100, h: 100 }], 0, true));
  layer.reset();
  assert.equal(layer.decoded(ts, 1920, 1080), undefined); // a late output for a dropped frame
  assert.deepEqual(clears(calls), []);
  assert.equal(layer.onTile(tileBody({ seq: 2, frame: 1, x: 20, y: 20, w: 4, h: 4 }, z(raw(4, 4)))), "drawn");
});

// #420 item 3: a decoder that neither outputs nor errors must not grow `pending` without bound.
test("pending keeps the newest 256 queued frames; a dropped one never clears or stales anything", () => {
  const { layer, calls, video } = rig();
  video(1000, []);
  layer.onTile(tileBody({ seq: 1, frame: 1000, x: 10, y: 10, w: 4, h: 4 }, z(raw(4, 4))));
  const ts = Array.from({ length: 300 }, (_, i) => layer.queued(vf(i + 1, [{ x: 0, y: 0, w: 100, h: 100 }])));
  assert.equal((layer as unknown as { pending: Map<number, unknown> }).pending.size, 256);
  for (const t of ts.slice(0, 44)) assert.equal(layer.decoded(t, 1920, 1080), undefined);
  assert.deepEqual(clears(calls), []);
  assert.equal(layer.decoded(ts[44], 1920, 1080), 45n);
  assert.deepEqual(clears(calls), ["clear0:10,10,4,4"]);
});

test("tile_ack is a CBOR control message", () => {
  const m = tileAckMessage(9n, 1234n);
  assert.deepEqual([...m], [...encodeMessage(0, 0x0201, m.subarray(8), 1)]);
  assert.deepEqual(decode(m.subarray(8)), { tile_seq: 9, decoded_us: 1234 });
});

const region = (x: number, y: number, w: number, h: number) => ({ x, y, w, h });

test("intersects needs a shared pixel, either way round", () => {
  const a = region(0, 0, 10, 10);
  assert.equal(intersects(a, region(9, 9, 5, 5)), true);
  assert.equal(intersects(region(9, 9, 5, 5), a), true);
  assert.equal(intersects(a, region(10, 0, 5, 5)), false); // touches the right edge only
  assert.equal(intersects(region(0, 10, 5, 5), a), false); // touches the bottom edge only
});

test("contains takes the outer region first, and shared edges count", () => {
  const outer = region(0, 0, 10, 10);
  const inner = region(2, 2, 8, 8); // ends on outer's right and bottom edges
  assert.equal(contains(outer, inner), true);
  assert.equal(contains(inner, outer), false);
  assert.equal(contains(outer, outer), true);
  assert.equal(contains(outer, region(2, 2, 9, 8)), false); // one pixel over the right edge
  assert.equal(contains(outer, region(2, 2, 8, 9)), false); // one pixel over the bottom edge
});
