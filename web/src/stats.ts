// Resize and stats overlay: a debounced `resize` message and a text
// overlay for the server's once-a-second `stats` (spec/protocol.md §4). Rendering only; no timers of its own.
import { encode, type Value } from "./cbor.ts";
import { FLAG_CBOR, encodeMessage } from "./proto.ts";
import type { TransportKind } from "./transport.ts";

export const RESIZE_DEBOUNCE_MS = 300;
const TYPE_RESIZE = 0x0007;

type SetTimer = (fn: () => void, ms: number) => unknown;

/** Sends `resize` once the window has been still for 300 ms; a newer request replaces a pending one. */
export function createResizer(
  send: (m: Uint8Array) => void,
  set: SetTimer = (fn, ms) => setTimeout(fn, ms),
  clear: (id: unknown) => void = (id) => clearTimeout(id as ReturnType<typeof setTimeout>),
) {
  let timer: unknown;
  return {
    request(monitor: number, w: number, h: number) {
      if (timer !== undefined) clear(timer);
      timer = set(() => {
        timer = undefined;
        send(encodeMessage(0, TYPE_RESIZE, encode({ monitor, w: Math.round(w), h: Math.round(h) }), FLAG_CBOR));
      }, RESIZE_DEBOUNCE_MS);
    },
  };
}

const num = (v: unknown): v is number => typeof v === "number";
const ms = (us: number) => `${+(us / 1000).toFixed(2)} ms`;

/** One line per stats key present, in the protocol's order; unknown keys are ignored. */
export function formatStats(s: Value | undefined, transport?: TransportKind): string[] {
  if (typeof s !== "object" || s === null || Array.isArray(s) || s instanceof Uint8Array) return ["no stats yet"];
  const o = s as { [k: string]: Value };
  const out: string[] = [];
  if (num(o.rtt_us)) out.push(`rtt ${ms(o.rtt_us)}`);
  if (num(o.offset_us)) out.push(`offset ${ms(o.offset_us)}`);
  if (num(o.fps)) out.push(`fps ${+o.fps.toFixed(1)}`);
  if (num(o.bitrate_bps)) out.push(`bitrate ${(o.bitrate_bps / 1e6).toFixed(2)} Mbit/s`);
  if (typeof o.codec === "string") out.push(`codec ${o.codec}`);
  if (transport) out.push(`transport ${transport}`); // the session's name for it, used everywhere, never abbreviated
  if (num(o.encode_us_p50)) out.push(`encode p50 ${ms(o.encode_us_p50)}`);
  if (num(o.drops)) out.push(`drops ${o.drops}`);
  return out;
}

/** The overlay element; `toggle()` shows or hides it (wire it to a key), `update()` re-renders from the latest stats. */
export function createOverlay(doc: Document = document) {
  const el = doc.createElement("pre");
  el.hidden = true;
  el.style.cssText = "position:fixed;top:0;left:0;margin:0;padding:4px;background:#000a;color:#0f0;font:12px monospace;pointer-events:none";
  return {
    el,
    toggle() { el.hidden = !el.hidden; },
    /** `extra`: lines appended after the stats' (the audio lines). */
    update(s: Value | undefined, transport?: TransportKind, extra: readonly string[] = []) {
      if (!el.hidden) el.textContent = [...formatStats(s, transport), ...extra].join("\n");
    },
  };
}
