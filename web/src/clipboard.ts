// Text clipboard both ways (spec/protocol.md §4.3).
// text/plain only. Remote → local: request an offer at once, write inside the Ctrl+C activation,
// keep the text for the next `copy` event. Local → remote: on `paste`, offer and data, the last chunk marked
// `paste: true`; the agent presses Ctrl+V once it owns the text (ADR-004 Amendment 1).
import { FLAG_CBOR, HEADER_LEN, decodeHeader, encodeMessage } from "./proto.ts";
import { decode, encode } from "./cbor.ts";
import { comboBodies, keyMessage } from "./keyboard.ts";
import { MAX_BUFFERED } from "./files.ts";
import type { ConsoleState } from "./proto.ts";
import { MAX_CLIPBOARD_BYTES } from "./protocol_constants.ts";

export const CHANNEL_CLIPBOARD = 4;
export const TYPE_CLIP_OFFER = 0x0400;
export const TYPE_CLIP_REQUEST = 0x0401;
export const TYPE_CLIP_DATA = 0x0402;
export const MIME = "text/plain;charset=utf-8";
/** The largest `clip_data` chunk (§4). */
export const CHUNK = 32768;
/** How long after Ctrl+C the arriving text may still be written (transient user activation). */
export const ACTIVATION_MS = 4000;

export interface ClipboardEnv { writeText(text: string): Promise<void> }
export interface CopyLike { clipboardData: { setData(type: string, data: string): void } | null; preventDefault(): void }
export interface PasteLike { clipboardData: { getData(type: string): string } | null; preventDefault(): void }
export interface ClipKey { code: string; ctrlKey?: boolean; metaKey?: boolean }

const isCtrl = (e: ClipKey, code: string) => e.code === code && !!(e.ctrlKey || e.metaKey);
/** For attachKeyboard's `skip`: Ctrl+V is left to the browser so that `paste` fires. */
export const skipForClipboard = (e: ClipKey): boolean => isCtrl(e, "KeyV");

const cbor = (type: number, v: Record<string, number | boolean | string | string[] | Uint8Array>) =>
  encodeMessage(CHANNEL_CLIPBOARD, type, encode(v), FLAG_CBOR);

/** Cmd reaches the remote as these; they are released before the agent's Ctrl+V. */
const META_CODES = ["MetaLeft", "MetaRight"] as const;

/** At most this many clipboard messages in any second: under jdvd's 50, which closes with `bad_message`. */
export const PER_SECOND = 40;

export interface ClipPacing {
  /** The socket's `bufferedAmount`; chunks wait while it is files.ts's `MAX_BUFFERED` or more (protocol §1.1). */
  buffered?: () => number;
  /** Runs `fn` after `ms` to look again; injectable for tests. */
  defer?: (fn: () => void, ms: number) => void;
  /** The session's last `console_state`, or null; it can hold a paste back (`onPaste`). */
  consoleState?: () => ConsoleState | null;
  /** Called for a paste that was not sent because of `consoleState`. */
  onPasteBlocked?: () => void;
}

/** A queued clipboard message: `chunk` if it waits on `bufferedAmount`, `paste` if a new paste drops it. */
type Item = { m: Uint8Array; chunk: boolean; paste: boolean };

/** `releaseHeld` is attachKeyboard's: on a Cmd+V paste it lifts the remote Super, which Super+Ctrl+V would hit. */
export function createClipboard(
  send: (msg: Uint8Array) => void, env: ClipboardEnv, now: () => number = Date.now,
  releaseHeld: (codes: readonly string[], before?: () => void) => number = () => 0, pacing: ClipPacing = {},
) {
  let text: string | undefined; // the last remote text, kept for the next copy event
  let armedAt = -Infinity; // when Ctrl+C was last pressed
  let inbound: { id: number; size: number; chunks: Uint8Array[]; got: number } | undefined;
  let nextId = 1; // odd from the client (§4.3)
  const buffered = pacing.buffered ?? (() => 0);
  const defer = pacing.defer ?? ((fn: () => void, ms: number) => void setTimeout(fn, ms));
  let queue: Item[] = [];
  const sentAt: number[] = []; // when each clipboard message of the last second went
  let waiting = false;

  /** Sends from the queue while the rate and `bufferedAmount` allow; otherwise looks again later. */
  const pump = () => {
    while (queue.length > 0) {
      const it = queue[0];
      const t = now();
      while (sentAt.length > 0 && sentAt[0] <= t - 1000) sentAt.shift();
      const wait = sentAt.length >= PER_SECOND ? sentAt[0] + 1000 - t : it.chunk && buffered() >= MAX_BUFFERED ? 10 : 0;
      if (wait > 0) {
        if (!waiting) { waiting = true; defer(() => { waiting = false; pump(); }, wait); }
        return;
      }
      sentAt.push(t);
      queue.shift();
      send(it.m);
    }
  };

  const finish = (t: string) => {
    text = t;
    if (now() - armedAt <= ACTIVATION_MS) {
      armedAt = -Infinity;
      env.writeText(t).catch(() => {}); // the copy event is the fallback
    }
  };

  const onOffer = (b: Record<string, unknown>) => {
    const { id, mime, size } = b;
    inbound = undefined; // a new offer replaces the previous one
    if (typeof id !== "number" || typeof size !== "number" || !Array.isArray(mime)) return;
    if (!mime.includes(MIME) || size > MAX_CLIPBOARD_BYTES) return;
    inbound = { id, size, chunks: [], got: 0 };
    queue.unshift({ m: cbor(TYPE_CLIP_REQUEST, { id, mime: MIME }), chunk: false, paste: false }); // ahead of a paste
    pump();
  };

  const onData = (b: Record<string, unknown>) => {
    const t = inbound;
    const { id, offset, last, data } = b;
    if (!t || id !== t.id) return;
    if (offset !== t.got || typeof last !== "boolean" || !(data instanceof Uint8Array) || t.got + data.length > t.size) {
      inbound = undefined; // out of sequence: drop the transfer
      return;
    }
    t.chunks.push(data);
    t.got += data.length;
    if (!last) return;
    inbound = undefined;
    const all = new Uint8Array(t.got);
    let o = 0;
    for (const c of t.chunks) (all.set(c, o), (o += c.length));
    try {
      finish(new TextDecoder("utf-8", { fatal: true }).decode(all));
    } catch {
      /* bad UTF-8: ignore */
    }
  };

  return {
    /** The last text received from the remote, if any. */
    get text() { return text; },
    /** One server → client message on the clipboard channel; anything else is ignored. */
    receive(msg: Uint8Array) {
      const h = decodeHeader(msg);
      if (h.channel !== CHANNEL_CLIPBOARD || h.length !== msg.length - HEADER_LEN) return;
      let body: unknown;
      try {
        body = decode(msg.subarray(HEADER_LEN));
      } catch {
        return;
      }
      if (body === null || typeof body !== "object" || Array.isArray(body) || body instanceof Uint8Array) return;
      if (h.type === TYPE_CLIP_OFFER) onOffer(body as Record<string, unknown>);
      else if (h.type === TYPE_CLIP_DATA) onData(body as Record<string, unknown>);
    },
    /** Call from the keydown listener: Ctrl+C opens the window in which arriving text is written. */
    onKeydown(e: ClipKey) {
      if (isCtrl(e, "KeyC")) armedAt = now();
    },
    /** The `copy` event fallback: puts the kept text on the clipboard. */
    onCopy(e: CopyLike) {
      if (text === undefined || !e.clipboardData) return;
      e.clipboardData.setData("text/plain", text);
      e.preventDefault();
    },
    /**
     * The `paste` event: offer and data, the last chunk marked `paste: true` so the agent presses Ctrl+V once it owns
     * the text; the page sends no Ctrl+V. Paced: within the budget it all goes at once; a new paste
     * drops what is left of the one still being sent, its marked chunk included.
     */
    onPaste(e: PasteLike) {
      const t = e.clipboardData?.getData("text/plain");
      e.preventDefault();
      if (!t) return;
      // Held back with a notice: by `desktop`, the kind of the input desktop (`default` and no state paste as before),
      // and `locked` (protocol §4, #1828): the console session's lock flag, held back with the same notice.
      const cs = pacing.consoleState?.();
      const d = cs?.desktop;
      if (cs?.locked || d === "secure" || d === "screensaver" || d === "other") return void pacing.onPasteBlocked?.();
      const data = new TextEncoder().encode(t);
      if (data.length > MAX_CLIPBOARD_BYTES) return;
      // Cmd+V: lift the remote Super at once, inside Ctrl down/up so Super is never tapped alone (it opens a menu).
      const [ctrlDown, ctrlUp] = comboBodies(["ControlLeft"]);
      if (releaseHeld(META_CODES, () => send(keyMessage(ctrlDown))) > 0) send(keyMessage(ctrlUp));
      const id = nextId;
      nextId += 2;
      queue = queue.filter((it) => !it.paste);
      queue.push({ m: cbor(TYPE_CLIP_OFFER, { id, mime: [MIME], size: data.length }), chunk: false, paste: true });
      for (let o = 0; o < data.length; o += CHUNK) {
        const end = Math.min(o + CHUNK, data.length);
        const last = end === data.length;
        const body = { id, offset: o, last, data: data.subarray(o, end) };
        queue.push({ m: cbor(TYPE_CLIP_DATA, last ? { ...body, paste: true } : body), chunk: true, paste: true });
      }
      pump();
    },
  };
}
