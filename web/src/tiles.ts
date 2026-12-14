// Lossless tiles over video (spec/protocol.md §5, "Tiles over video"): encoding 1 into
// a per-monitor overlay cache sized from its decoded video, the overlay rule against decoded frames only, acks.
import { Decompress } from "fzstd";
import { encode } from "./cbor.ts";
import { FLAG_CBOR, ProtoError, encodeMessage, type Region, type VideoFrameBody } from "./proto.ts";
import { CHANNEL, MESSAGE_TYPE } from "./protocol_constants.ts";

export const MAX_TILE_BYTES = 1 << 20; // the largest decompressed tile, and the largest `tile` body (§5)

/** Parses a `tile` body (§5); `payload` is a view. Throws ProtoError("short" | "too_large"). */
export function decodeTile(b: Uint8Array) {
  if (b.byteLength < 27) throw new ProtoError("short");
  if (b.byteLength > MAX_TILE_BYTES) throw new ProtoError("too_large");
  const v = new DataView(b.buffer, b.byteOffset, b.byteLength);
  const u = (i: number) => v.getUint16(i, true);
  return {
    tileSeq: v.getBigUint64(0, true), frameSeq: v.getBigUint64(8, true), monitorId: u(16),
    x: u(18), y: u(20), w: u(22), h: u(24), encoding: b[26], payload: b.subarray(27),
  };
}

/** A ready-to-send `tile_ack` (control channel, CBOR, client → server). */
export const tileAckMessage = (tileSeq: bigint, decodedUs: bigint): Uint8Array =>
  encodeMessage(CHANNEL.control, MESSAGE_TYPE.tile_ack, encode({ tile_seq: tileSeq, decoded_us: decodedUs }), FLAG_CBOR);

/**
 * One zstd frame decompressed to exactly `n` bytes, or undefined. The frame must declare size `n`, need at most a
 * 1 MiB window and end exactly at the payload's end (one frame, walked block by block), which bounds memory.
 * fzstd doesn't say how much it wrote into a given buffer, so the stream decoder's output is counted instead.
 */
export function decompressTile(p: Uint8Array, n: number): Uint8Array | undefined {
  if (p.byteLength < 6 || p[0] !== 0x28 || p[1] !== 0xb5 || p[2] !== 0x2f || p[3] !== 0xfd) return undefined;
  const d = p[4];
  const [fcf, single, checksum] = [d >> 6, (d >> 5) & 1, (d >> 2) & 1];
  if ((d & 0x0b) !== 0 || (fcf === 0 && !single)) return undefined; // reserved bit, dictionary, or no size
  const fcsLen = [1, 2, 4, 8][fcf];
  let at = 6 - single;
  if (p.byteLength < at + fcsLen) return undefined;
  let fcs = fcf === 1 ? 256 : 0;
  for (let i = 0; i < fcsLen; i++) fcs += p[at + i] * 256 ** i;
  const window = single ? fcs : 2 ** (10 + (p[5] >> 3)) * (1 + (p[5] & 7) / 8);
  if (fcs !== n || window > MAX_TILE_BYTES) return undefined;
  at += fcsLen;
  for (let last = 0, bh = 0; !last; at += 3 + ((bh & 6) === 2 ? 1 : bh >> 3)) { // an RLE block holds one byte
    bh = p[at] | (p[at + 1] << 8) | (p[at + 2] << 16);
    if (p.byteLength < at + 3 || (bh & 6) === 6) return undefined; // short, or a reserved block type
    last = bh & 1;
  }
  if (at + 4 * checksum !== p.byteLength) return undefined;
  const out = new Uint8Array(n);
  let got = 0;
  try {
    new Decompress((chunk) => {
      if (got + chunk.length > n) throw new Error("overrun");
      out.set(chunk, got);
      got += chunk.length;
    }).push(p, true);
  } catch {
    return undefined;
  }
  return got === n ? out : undefined;
}

/** One monitor's overlay cache, `w`×`h` like its decoded video. `put` also paints the tile onto the visible
 *  canvas; `draw` paints the whole cache there, above the video. The browser one is `offscreenSurface`. */
export interface Surface {
  readonly w: number; readonly h: number;
  put(x: number, y: number, w: number, h: number, rgba: Uint8Array): void;
  clear(x: number, y: number, w: number, h: number): void;
  draw(): void;
}

/** An overlay cache backed by an OffscreenCanvas, drawn onto `target` at (0, 0). */
export function offscreenSurface(target: CanvasRenderingContext2D, w: number, h: number): Surface {
  const cache = new OffscreenCanvas(w, h);
  const c = cache.getContext("2d");
  if (!c) throw new Error("jdv: no 2d offscreen canvas");
  return {
    w, h,
    put: (x, y, tw, th, rgba) => {
      const img = new ImageData(new Uint8ClampedArray(rgba.buffer as ArrayBuffer, rgba.byteOffset, rgba.byteLength), tw, th);
      c.putImageData(img, x, y);
      target.putImageData(img, x, y);
    },
    clear: (x, y, tw, th) => c.clearRect(x, y, tw, th),
    draw: () => target.drawImage(cache, 0, 0),
  };
}

export interface TileLayerOptions {
  /** Makes a monitor's overlay cache; called again, dropping the old one, when its video size changes. */
  surface: (monitorId: number, w: number, h: number) => Surface;
  ack: (tileSeq: bigint) => void; // the tile_seq of each drawn tile
}

type Pending = Pick<VideoFrameBody, "frameSeq" | "monitorId" | "keyframe" | "regions">;
interface FrameTouch { seq: bigint; regions: Region[] | null } // null: a keyframe, which touches everything

const HISTORY = 256; // decoded frames kept per monitor for the stale check, and the most frames queued to the decoder
/** Whether `a` and `b` share a pixel; regions that only touch at an edge do not. */
export const intersects = (a: Region, b: Region) => a.x < b.x + b.w && b.x < a.x + a.w && a.y < b.y + b.h && b.y < a.y + a.h;
/** Whether `outer` contains every pixel of `inner`; shared edges count. */
export const contains = (outer: Region, inner: Region) =>
  outer.x <= inner.x && outer.y <= inner.y && inner.x + inner.w <= outer.x + outer.w && inner.y + inner.h <= outer.y + outer.h;

/** The overlay of §5. Video frames reach it through queued() then decoded(), so only decoded frames count. */
export class TileLayer {
  private o: TileLayerOptions;
  private pending = new Map<number, Pending>();
  private surfaces = new Map<number, Surface>();
  private live = new Map<number, Region[]>();
  private touches = new Map<number, FrameTouch[]>();

  constructor(o: TileLayerOptions) { this.o = o; }

  /** A video frame goes to the decoder; returns the chunk timestamp to give it (frame_seq is unique, §5). */
  queued(v: VideoFrameBody): number {
    const { frameSeq, monitorId, keyframe, regions } = v; // not the payload
    this.pending.set(Number(frameSeq), { frameSeq, monitorId, keyframe, regions });
    // A decoder that neither outputs nor errors: drop the oldest frame_seq, which then counts as lost to a reset.
    while (this.pending.size > HISTORY) this.pending.delete(Math.min(...this.pending.keys()));
    return Number(frameSeq);
  }

  /** The decoder was reset: what it had queued will never be decoded. */
  reset(): void { this.pending.clear(); }

  /** Frame `ts` was decoded, `w`×`h`: it clears the tiles it covers (a keyframe, its monitor's), and a new size
   *  starts a fresh cache. Returns its frame_seq for the frame_ack, or undefined. */
  decoded(ts: number, w: number, h: number): bigint | undefined {
    const f = this.pending.get(ts);
    if (!f) return undefined;
    this.pending.delete(ts);
    const m = f.monitorId;
    let s = this.surfaces.get(m);
    if (!s || s.w !== w || s.h !== h) {
      this.surfaces.set(m, (s = this.o.surface(m, w, h)));
      this.live.delete(m);
    }
    const touch = { seq: f.frameSeq, regions: f.keyframe ? null : f.regions };
    this.touches.set(m, [...(this.touches.get(m) ?? []), touch].slice(-HISTORY));
    this.live.set(m, (this.live.get(m) ?? []).filter((t) => {
      if (!f.keyframe && !f.regions.some((r) => intersects(t, r))) return true;
      s.clear(t.x, t.y, t.w, t.h);
      return false;
    }));
    return f.frameSeq;
  }

  /** Handles a `tile` body. Throws ProtoError for a malformed body; "refused" for one that can't be trusted. */
  onTile(body: Uint8Array): "drawn" | "stale" | "refused" {
    const t = decodeTile(body);
    const n = t.w * t.h * 4;
    const s = this.surfaces.get(t.monitorId);
    // No decoded frame yet, or outside it: nowhere to put it, so it is not drawn or acked.
    if (t.encoding !== 1 || n === 0 || n > MAX_TILE_BYTES || !s || t.x + t.w > s.w || t.y + t.h > s.h) return "refused";
    const rect = { x: t.x, y: t.y, w: t.w, h: t.h };
    if (this.touches.get(t.monitorId)?.some((v) => v.seq > t.frameSeq && (v.regions === null || v.regions.some((r) => intersects(rect, r))))) {
      return "stale"; // a newer decoded frame already touched this rectangle (§5)
    }
    const px = decompressTile(t.payload, n);
    if (!px) return "refused";
    for (let i = 0; i < n; i += 4) { // BGRA to RGBA in place; opaque, as captures often leave alpha at 0
      const b = px[i];
      px[i] = px[i + 2]; px[i + 2] = b; px[i + 3] = 255;
    }
    s.put(t.x, t.y, t.w, t.h, px);
    // A tile it covers is overwritten, so the live list stays bounded by the cache's area.
    this.live.set(t.monitorId, [...(this.live.get(t.monitorId) ?? []).filter((l) => !contains(rect, l)), rect]);
    this.o.ack(t.tileSeq);
    return "drawn";
  }

  /** Draws every monitor's overlay cache; call after each video frame is painted. */
  composite(): void { for (const s of this.surfaces.values()) s.draw(); }
}
