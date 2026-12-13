// Pointer input and the remote cursor: `pointer_move`,
// `pointer_button` and `wheel` messages (spec/protocol.md §5), pointer lock with absolute
// coordinates accumulated and clamped, and the cursor drawn from `cursor` messages.
import { ProtoError, encodeMessage } from "./proto.ts";
import { decode } from "./cbor.ts";
import { CHANNEL, MESSAGE_TYPE } from "./protocol_constants.ts";


const i32 = (n: number) => Number.isInteger(n) && n >= -0x80000000 && n <= 0x7fffffff;

/** The fixed `pointer_move` body: monitor_id u16 LE, x i32 LE, y i32 LE. */
export function encodePointerMove(m: { monitorId: number; x: number; y: number }): Uint8Array {
  if (!i32(m.x) || !i32(m.y)) throw new ProtoError("bad_value");
  const b = new Uint8Array(10);
  const v = new DataView(b.buffer);
  v.setUint16(0, m.monitorId, true);
  v.setInt32(2, m.x, true);
  v.setInt32(6, m.y, true);
  return b;
}

/** The fixed `pointer_button` body: monitor_id u16, button u8 (≤ 7), pressed u8, x i32, y i32. */
export function encodePointerButton(m: { monitorId: number; button: number; pressed: boolean; x: number; y: number }): Uint8Array {
  if (!(m.button >= 0 && m.button <= 7) || !Number.isInteger(m.button) || !i32(m.x) || !i32(m.y)) throw new ProtoError("bad_value");
  const b = new Uint8Array(12);
  const v = new DataView(b.buffer);
  v.setUint16(0, m.monitorId, true);
  b[2] = m.button;
  b[3] = m.pressed ? 1 : 0;
  v.setInt32(4, m.x, true);
  v.setInt32(8, m.y, true);
  return b;
}

/** The fixed `wheel` body: monitor_id u16, dx i32, dy i32, mode u8 (0 pixel, 1 line, 2 page); deltas ×120. */
export function encodeWheel(m: { monitorId: number; dx: number; dy: number; mode: number }): Uint8Array {
  if (!i32(m.dx) || !i32(m.dy) || !(m.mode >= 0 && m.mode <= 2) || !Number.isInteger(m.mode)) throw new ProtoError("bad_value");
  const b = new Uint8Array(11);
  const v = new DataView(b.buffer);
  v.setUint16(0, m.monitorId, true);
  v.setInt32(2, m.dx, true);
  v.setInt32(6, m.dy, true);
  b[10] = m.mode;
  return b;
}

export const pointerMoveMessage = (m: Parameters<typeof encodePointerMove>[0]): Uint8Array =>
  encodeMessage(CHANNEL.input, MESSAGE_TYPE.pointer_move, encodePointerMove(m));
export const pointerButtonMessage = (m: Parameters<typeof encodePointerButton>[0]): Uint8Array =>
  encodeMessage(CHANNEL.input, MESSAGE_TYPE.pointer_button, encodePointerButton(m));
export const wheelMessage = (m: Parameters<typeof encodeWheel>[0]): Uint8Array =>
  encodeMessage(CHANNEL.input, MESSAGE_TYPE.wheel, encodeWheel(m));

/** A WheelEvent's deltas in its own mode's units, times 120 so fractions survive (§5). */
export const wheelOf = (e: { deltaX: number; deltaY: number; deltaMode: number }, monitorId = 0) => ({
  monitorId, dx: Math.round(e.deltaX * 120), dy: Math.round(e.deltaY * 120), mode: e.deltaMode,
});

/** The tracked remote pointer position, in the remote's physical pixels. */
export class PointerTracker {
  x = 0;
  y = 0;
  w: number;
  h: number;
  constructor(w: number, h: number) {
    this.w = w;
    this.h = h;
  }
  private clamp(v: number, max: number) { return Math.min(Math.max(v, 0), Math.max(max - 1, 0)); }
  /** Absolute position (unlocked pointer). */
  set(x: number, y: number) {
    this.x = this.clamp(Math.round(x), this.w);
    this.y = this.clamp(Math.round(y), this.h);
  }
  /** Relative motion (pointer lock): accumulated, then clamped to the remote screen. */
  accumulate(dx: number, dy: number) { this.set(this.x + dx, this.y + dy); }
}

export interface PointerLike {
  type: string; clientX: number; clientY: number; movementX?: number; movementY?: number; button?: number;
  deltaX?: number; deltaY?: number; deltaMode?: number; preventDefault(): void;
}

export interface PointerTarget extends EventTarget {
  getBoundingClientRect(): { left: number; top: number; width: number; height: number };
  requestPointerLock?(): void;
}

export interface PointerOptions {
  monitorId?: number;
  /** Whether the pointer is locked to `target` right now (document.pointerLockElement === target). */
  locked?: () => boolean;
}

/**
 * Sends pointer moves, buttons and wheel from `target` using `tracker` (remote pixel size).
 * Unlocked, client coordinates are scaled to the remote; locked, movement accumulates and clamps.
 * A click requests pointer lock. Returns a detach function.
 */
export function attachPointer(target: PointerTarget, tracker: PointerTracker, send: (msg: Uint8Array) => void, o: PointerOptions = {}): () => void {
  const monitorId = o.monitorId ?? 0;
  // The picture is letterboxed (`object-fit: contain`): one scale `s` of remote pixels per CSS pixel,
  // centred in the box. Returns false when an unlocked point falls outside the picture.
  const track = (e: PointerLike, always = false): boolean => {
    const r = target.getBoundingClientRect();
    const ok = r.width > 0 && r.height > 0;
    const s = ok ? Math.max(tracker.w / r.width, tracker.h / r.height) : 1;
    if (o.locked?.()) {
      tracker.accumulate((e.movementX ?? 0) * s, (e.movementY ?? 0) * s);
      return true;
    }
    const offX = ok ? (r.width - tracker.w / s) / 2 : 0;
    const offY = ok ? (r.height - tracker.h / s) / 2 : 0;
    const x = (e.clientX - r.left - offX) * s;
    const y = (e.clientY - r.top - offY) * s;
    const inside = x >= 0 && x <= tracker.w && y >= 0 && y <= tracker.h;
    if (inside || always) tracker.set(x, y);
    return inside;
  };
  const onMove = (ev: Event) => {
    if (!track(ev as MouseEvent)) return;
    send(pointerMoveMessage({ monitorId, x: tracker.x, y: tracker.y }));
  };
  const onButton = (ev: Event) => {
    const e = ev as MouseEvent; // mousedown/mouseup (a PointerEvent is a MouseEvent too)
    ev.preventDefault();
    const pressed = e.type === "mousedown" || e.type === "pointerdown";
    if (!track(e, !pressed) && pressed) return;
    if (pressed && !o.locked?.()) target.requestPointerLock?.();
    send(pointerButtonMessage({ monitorId, button: e.button ?? 0, pressed, x: tracker.x, y: tracker.y }));
  };
  const onWheel = (ev: Event) => {
    ev.preventDefault();
    send(wheelMessage(wheelOf(ev as WheelEvent, monitorId)));
  };
  const noMenu = (ev: Event) => ev.preventDefault();
  const on: [string, (e: Event) => void][] = [
    ["mousemove", onMove], ["mousedown", onButton], ["mouseup", onButton], ["wheel", onWheel], ["contextmenu", noMenu],
  ];
  for (const [t, f] of on) target.addEventListener(t, f);
  return () => { for (const [t, f] of on) target.removeEventListener(t, f); };
}

// ---- Remote cursor ----

export interface CursorShape { w: number; h: number; hotX: number; hotY: number; rgba: Uint8Array }

/** Decodes a `cursor` body (CBOR, §5): w and h in 1..64, rgba of w*h*4 bytes. */
export function decodeCursor(body: Uint8Array): CursorShape {
  const m = decode(body);
  if (m === null || typeof m !== "object" || Array.isArray(m) || m instanceof Uint8Array) throw new ProtoError("bad_value");
  const { w, h, hot_x: hotX, hot_y: hotY, rgba } = m as Record<string, unknown>;
  const dim = (n: unknown) => typeof n === "number" && Number.isInteger(n) && n >= 1 && n <= 64;
  const pos = (n: unknown) => typeof n === "number" && Number.isInteger(n) && n >= 0;
  if (!dim(w) || !dim(h) || !pos(hotX) || !pos(hotY) || !(rgba instanceof Uint8Array) || rgba.length !== (w as number) * (h as number) * 4) {
    throw new ProtoError("bad_value");
  }
  return { w: w as number, h: h as number, hotX: hotX as number, hotY: hotY as number, rgba };
}

/** The arrow shown until the server sends a cursor shape. */
export function drawDefaultArrow(ctx: Pick<CanvasRenderingContext2D, "beginPath" | "moveTo" | "lineTo" | "closePath" | "fill" | "stroke" | "save" | "restore" | "translate" | "fillStyle" | "strokeStyle">, x: number, y: number) {
  ctx.save();
  ctx.translate(x, y);
  ctx.beginPath();
  ctx.moveTo(0, 0);
  ctx.lineTo(0, 16);
  ctx.lineTo(4, 12);
  ctx.lineTo(8, 19);
  ctx.lineTo(11, 18);
  ctx.lineTo(7, 11);
  ctx.lineTo(12, 11);
  ctx.closePath();
  ctx.fillStyle = "#fff";
  ctx.strokeStyle = "#000";
  ctx.fill();
  ctx.stroke();
  ctx.restore();
}

export type CursorCtx = Parameters<typeof drawDefaultArrow>[0] & Pick<CanvasRenderingContext2D, "clearRect" | "putImageData">;

/** Clears the overlay and draws the cursor (the shape, or the default arrow) at the tracked position. */
export function drawCursor(ctx: CursorCtx, size: { w: number; h: number }, pos: { x: number; y: number }, shape?: CursorShape) {
  ctx.clearRect(0, 0, size.w, size.h);
  if (!shape) return drawDefaultArrow(ctx, pos.x, pos.y);
  const data = new ImageData(new Uint8ClampedArray(shape.rgba), shape.w, shape.h);
  ctx.putImageData(data, pos.x - shape.hotX, pos.y - shape.hotY);
}
