// File-channel messages and the server's offer listing (spec/protocol.md §4.4).
// Channel 5, CBOR bodies: downloads and their failures, name checks, and uploads and their failures.
import { FLAG_CBOR, HEADER_LEN, decodeHeader, encodeMessage } from "./proto.ts";
import { decode, encode } from "./cbor.ts";
import { Sha256 } from "./sha256.ts";
import { ACK_EVERY_BYTES, MAX_FILE_BYTES, STALL_S } from "./protocol_constants.ts";

export const CHANNEL_FILE = 5;
export const TYPE_FILE_OFFER = 0x0500;
export const TYPE_FILE_ACCEPT = 0x0501;
export const TYPE_FILE_CHUNK = 0x0502;
export const TYPE_FILE_DONE = 0x0503;
export const TYPE_FILE_CANCEL = 0x0504;
/** At most this many live server offers per connection (§4.4). */
export const MAX_OFFERS = 64;

/** Unicode 15.0's format characters (Cf), a fixed list (not `\p{Cf}`) so the set doesn't move with the browser. */
const FORMAT_RANGES: [number, number][] = [
  [0xad, 0xad], [0x600, 0x605], [0x61c, 0x61c], [0x6dd, 0x6dd], [0x70f, 0x70f], [0x890, 0x891], [0x8e2, 0x8e2],
  [0x180e, 0x180e], [0x200b, 0x200f], [0x202a, 0x202e], [0x2060, 0x2064], [0x2066, 0x206f], [0xfeff, 0xfeff],
  [0xfff9, 0xfffb], [0x110bd, 0x110bd], [0x110cd, 0x110cd], [0x13430, 0x1343f], [0x1bca0, 0x1bca3],
  [0x1d173, 0x1d17a], [0xe0001, 0xe0001], [0xe0020, 0xe007f],
];
const hex = (c: number) => `\\u{${c.toString(16)}}`;
const FORMAT = new RegExp(`[${FORMAT_RANGES.map(([a, b]) => (a === b ? hex(a) : `${hex(a)}-${hex(b)}`)).join("")}]`, "u");
const EDGE_NBSP = new RegExp(`^[${hex(0xa0)}${hex(0x2007)}${hex(0x202f)}-]|[${hex(0xa0)}${hex(0x2007)}${hex(0x202f)}]$`, "u");

const RESERVED = /^(CONIN\$|CONOUT\$|CON|PRN|AUX|NUL|COM[0-9\u00B9\u00B2\u00B3]|LPT[0-9\u00B9\u00B2\u00B3])$/;

/** True if `name` is an acceptable basename (§4.1; the TypeScript twin of `jdv_proto::file_name::check`). */
export function checkName(name: string): boolean {
  const n = new TextEncoder().encode(name).length;
  if (n < 1 || n > 255) return false;
  // `..`, controls (Cc), bidi marks, U+2028/9, the Windows-forbidden set, and `/` and `\`.
  if (/[/\\<>:"|?*\u0000-\u001F\u007F-\u009F\u061C\u200E\u200F\u202A-\u202E\u2066-\u2069\u2028\u2029]|\.\./.test(name)) return false;
  if (/^[. ]/.test(name) || /[. ]$/.test(name)) return false;
  if (FORMAT.test(name) || EDGE_NBSP.test(name)) return false;
  if (/^[   -]|[   ]$/.test(name)) return false;
  // ASCII-only upcase: `toUpperCase` would also fold e.g. U+0131 to I, so map A-Z by hand.
  const stem = name.split(".")[0].replace(/ +$/, "").replace(/[a-z]/g, (c) => c.toUpperCase());
  return !RESERVED.test(stem);
}

const msg = (type: number, v: Record<string, number | string | Uint8Array>) =>
  encodeMessage(CHANNEL_FILE, type, encode(v), FLAG_CBOR);

// Key order matches the jdv-proto golden vectors.
export const encodeOffer = (o: { id: number; name: string; size: number }) => msg(TYPE_FILE_OFFER, o);
export const encodeAccept = (a: { id: number; offset?: number }) => msg(TYPE_FILE_ACCEPT, a.offset === undefined ? { id: a.id } : { id: a.id, offset: a.offset });
export const encodeChunk = (c: { id: number; offset: number; data: Uint8Array }) =>
  msg(TYPE_FILE_CHUNK, { id: c.id, offset: c.offset, data: c.data });
export const encodeDone = (d: { id: number; sha256: Uint8Array; name?: string }) =>
  msg(TYPE_FILE_DONE, d.name === undefined ? { id: d.id, sha256: d.sha256 } : { id: d.id, sha256: d.sha256, name: d.name });
export const encodeCancel = (c: { id: number; reason: string }) => msg(TYPE_FILE_CANCEL, c);

/** A file the server offers for download. */
export interface Offer { id: number; name: string; size: number }
/** A transfer as the test hook reports it. */
export interface TransferState { id: number; bytes: number; state: string; reason?: string; name?: string; retry_s?: number; dir?: "up" | "down" }

/** Chunk size, window past the last ack (§4.4) and the part-Blob size (the chunk buffers' cap). */
export const CHUNK = 32768;
export const WINDOW = 786432;
export const PART = 8 * 1024 * 1024;
const REASONS = new Set(["cancelled", "bad_name", "too_large", "exists", "no_space", "busy", "sequence", "bad_hash",
  "timeout", "gone", "io", "denied", "unavailable", "quota", "space_floor"]);

export interface FilesOptions {
  /** Sends one encoded message to the server. */
  send?: (m: Uint8Array) => void;
  /** Hands a verified download to the browser (an `<a download>` link). */
  save?: (blob: Blob, name: string) => void;
  /** Builds a Blob from parts; injectable so tests can see the 8 MiB batching. */
  blob?: (parts: BlobPart[]) => Blob;
  /** Milliseconds clock for the stall check; injectable for tests. */
  now?: () => number;
  /** The socket's `bufferedAmount`; uploads pause while it is `MAX_BUFFERED` or more (protocol §1.1). */
  buffered?: () => number;
  /** Runs `fn` a little later to look at `bufferedAmount` again; injectable for tests. */
  defer?: (fn: () => void) => void;
}

/** A local file to upload: a browser `File`, or a fake in the tests. */
export interface FileLike { name: string; size: number; slice(start: number, end: number): { arrayBuffer(): Promise<ArrayBuffer> } }
/** The `bufferedAmount` an upload waits under (protocol §1.1). */
export const MAX_BUFFERED = 1048576;

interface Upload { file: FileLike; t: TransferState; hash: Sha256; acked: number; accepted: boolean; last: number; busy: boolean; waiting: boolean; digest: Uint8Array | null }

/** A transfer with no message for this long fails as `timeout`, 10 s after jdvd's own stall of `STALL_S` (§4.4). */
export const STALL_BACKSTOP_MS = (STALL_S + 10) * 1000;

interface Download { offer: Offer; t: TransferState; hash: Sha256; acked: number; last: number; pending: Uint8Array<ArrayBuffer>[]; pendingBytes: number; parts: Blob[] }

const same = (a: Uint8Array, b: Uint8Array) => a.length === b.length && a.every((x, i) => x === b[i]);

export function createFiles(opts: FilesOptions = {}) {
  let offers: Offer[] = [];
  let transfers: TransferState[] = [];
  let active: Download | null = null;
  let queue: Download[] = [];
  const send = (m: Uint8Array) => opts.send?.(m);
  const now = opts.now ?? Date.now;
  const blob = opts.blob ?? ((p: BlobPart[]) => new Blob(p));
  const buffered = opts.buffered ?? (() => 0);
  const defer = opts.defer ?? ((fn: () => void) => { setTimeout(fn, 10); });
  let up: Upload | null = null;
  let upQueue: Upload[] = [];
  let nextId = 1; // client ids are odd (§4.4)

  const nextUpload = () => {
    const u = upQueue.shift();
    if (!u) return;
    up = u;
    u.last = now();
    u.t.state = "offered";
    send(encodeOffer({ id: u.t.id, name: u.file.name, size: u.file.size }));
  };
  const failUpload = (u: Upload, reason: string, sendCancel = true) => {
    u.t.state = "failed";
    u.t.reason = reason;
    // After its own file_done an upload is never cancelled on the wire.
    if (sendCancel && !u.digest) send(encodeCancel({ id: u.t.id, reason }));
    up = null;
    nextUpload();
  };
  /** Sends chunks while the window and `bufferedAmount` allow; one runs per upload, re-entered by accepts and `defer`. */
  const pump = async (u: Upload) => {
    if (u.busy) return;
    u.busy = true;
    try {
      while (up === u && u.t.bytes < u.file.size) {
        const at = u.t.bytes;
        const endAt = Math.min(at + CHUNK, u.file.size);
        if (endAt - u.acked > WINDOW) return; // the next progress file_accept resumes it
        if (buffered() >= MAX_BUFFERED) {
          if (!u.waiting) { u.waiting = true; defer(() => { u.waiting = false; void pump(u); }); }
          return;
        }
        const data = new Uint8Array(await u.file.slice(at, endAt).arrayBuffer());
        if (up !== u) return;
        if (data.length !== endAt - at) return failUpload(u, "io");
        u.hash.update(data);
        send(encodeChunk({ id: u.t.id, offset: at, data }));
        u.t.bytes = endAt;
      }
      if (up === u && !u.digest) {
        u.digest = u.hash.digest();
        u.t.state = "finishing";
        send(encodeDone({ id: u.t.id, sha256: u.digest }));
      }
    } catch {
      if (up === u) failUpload(u, "io");
    } finally {
      u.busy = false;
    }
  };
  const onAccept = (b: Record<string, unknown>) => {
    const u = up;
    if (!u || b.id !== u.t.id) return;
    u.last = now();
    const off = b.offset;
    if (!u.accepted) {
      if (off !== undefined && off !== 0) return failUpload(u, "sequence");
      u.accepted = true;
      u.t.state = "uploading";
    } else {
      if (off === undefined) return;
      // Integers only: NaN or 1.5 would pass the range checks and break the window.
      if (!Number.isSafeInteger(off) || (off as number) < u.acked || (off as number) > u.t.bytes) return failUpload(u, "sequence");
      if (off === u.acked) return; // doesn't advance: ignored
      u.acked = off as number;
    }
    void pump(u);
  };
  const onReceipt = (u: Upload, b: Record<string, unknown>) => {
    u.last = now();
    if (!u.digest || !(b.sha256 instanceof Uint8Array)) return failUpload(u, "sequence");
    if (!same(u.digest, b.sha256)) return failUpload(u, "bad_hash");
    if (typeof b.name === "string" && checkName(b.name)) u.t.name = b.name; // the name it was stored under
    u.t.state = "done";
    up = null;
    nextUpload();
  };

  const start = (d: Download) => {
    active = d;
    d.t.state = "downloading";
    d.last = now();
    send(encodeAccept({ id: d.offer.id, offset: 0 }));
  };
  const next = () => {
    const d = queue.shift();
    if (d) start(d);
  };
  /** Ends a download as failed; any cancel of a download withdraws its offer (§4.4). */
  const end = (d: Download, reason: string, sendCancel: boolean) => {
    d.t.state = "failed";
    d.t.reason = reason;
    offers = offers.filter((o) => o.id !== d.offer.id);
    if (sendCancel) send(encodeCancel({ id: d.offer.id, reason }));
    if (active === d) { active = null; next(); } else queue = queue.filter((q) => q !== d);
  };
  const flush = (d: Download) => {
    if (d.pendingBytes > 0) d.parts.push(blob(d.pending));
    d.pending = [];
    d.pendingBytes = 0;
  };

  const onChunk = (b: Record<string, unknown>) => {
    const d = active;
    if (!d) return;
    d.last = now();
    const { id, offset, data } = b;
    const size = d.offer.size;
    const len = data instanceof Uint8Array ? data.length : 0;
    const endAt = d.t.bytes + len;
    if (id !== d.offer.id || offset !== d.t.bytes || len < 1 || len > CHUNK || endAt > size ||
        (len !== CHUNK && endAt !== size) || endAt - d.acked > WINDOW) return end(d, "sequence", true);
    const bytes = (data as Uint8Array).slice(); // a copy, so the decoded message isn't kept alive
    d.hash.update(bytes);
    d.pending.push(bytes);
    d.pendingBytes += len;
    d.t.bytes = endAt;
    if (d.pendingBytes >= PART) flush(d);
    if (endAt - d.acked >= ACK_EVERY_BYTES) {
      d.acked = endAt;
      send(encodeAccept({ id: d.offer.id, offset: endAt }));
    }
  };

  const onDone = (b: Record<string, unknown>) => {
    const d = active;
    if (!d) return;
    if (b.id !== d.offer.id || d.t.bytes !== d.offer.size || !(b.sha256 instanceof Uint8Array)) return end(d, "sequence", true);
    const digest = d.hash.digest();
    if (!same(digest, b.sha256)) return end(d, "bad_hash", true);
    send(encodeDone({ id: d.offer.id, sha256: digest }));
    flush(d);
    const file = blob(d.parts);
    d.parts = [];
    d.t.state = "done";
    active = null;
    try { opts.save?.(file, d.offer.name); } finally { next(); }
  };

  const onCancel = (b: Record<string, unknown>) => {
    const reason = typeof b.reason === "string" && REASONS.has(b.reason) ? b.reason : "cancelled";
    const r = b.retry_s;
    const retry = reason === "quota" && typeof r === "number" && Number.isInteger(r) && r >= 1 && r <= 3600 ? r : undefined;
    if (up && b.id === up.t.id) {
      const t = up.t;
      failUpload(up, reason, false);
      if (retry !== undefined) t.retry_s = retry;
      return;
    }
    const d = [active, ...queue].find((x) => x?.offer.id === b.id);
    if (d) {
      end(d, reason, false);
      if (retry !== undefined) d.t.retry_s = retry;
    } else offers = offers.filter((o) => o.id !== b.id);
  };

  const onOffer = (b: Record<string, unknown>) => {
    const { id, name, size } = b;
    if (typeof id !== "number" || typeof name !== "string" || typeof size !== "number") return;
    if (!Number.isSafeInteger(id) || id <= 0 || id % 2 !== 0 || !Number.isSafeInteger(size) || size < 0) return; // server ids are even
    if (!checkName(name)) return; // a refused name is not listed
    if (offers.length >= MAX_OFFERS || offers.some((o) => o.id === id)) return;
    offers.push({ id, name, size });
  };

  return {
    /** The server's live offers, in arrival order. */
    get offers(): readonly Offer[] { return offers; },
    /** One server → client message; anything not on the file channel or malformed is ignored. */
    receive(m: Uint8Array) {
      if (m.length < HEADER_LEN) return;
      const h = decodeHeader(m);
      if (h.channel !== CHANNEL_FILE || h.length !== m.length - HEADER_LEN) return;
      let b: unknown;
      try { b = decode(m.subarray(HEADER_LEN)); } catch { return; }
      if (b === null || typeof b !== "object" || Array.isArray(b) || b instanceof Uint8Array) return;
      const body = b as Record<string, unknown>;
      if (h.type === TYPE_FILE_OFFER) onOffer(body);
      else if (h.type === TYPE_FILE_CHUNK) onChunk(body);
      else if (h.type === TYPE_FILE_ACCEPT) onAccept(body);
      else if (h.type === TYPE_FILE_DONE) {
        if (up && body.id === up.t.id) onReceipt(up, body);
        else onDone(body);
      }
      else if (h.type === TYPE_FILE_CANCEL) onCancel(body);
    },
    /** Downloads a listed offer; one runs at a time and later ones queue. */
    download(id: number) {
      const offer = offers.find((o) => o.id === id);
      if (!offer || active?.offer.id === id || queue.some((q) => q.offer.id === id)) return;
      const t: TransferState = { id, bytes: 0, state: "queued", name: offer.name, dir: "down" };
      transfers.push(t);
      const d: Download = { offer, t, hash: new Sha256(), acked: 0, last: 0, pending: [], pendingBytes: 0, parts: [] };
      if (active) queue.push(d);
      else start(d);
    },
    /** Queues files to upload, one at a time; a refused name or an over-cap size fails at once and sends nothing. */
    upload(list: Iterable<FileLike>) {
      for (const file of list) {
        const t: TransferState = { id: nextId, bytes: 0, state: "queued", name: file.name, dir: "up" };
        nextId += 2;
        transfers.push(t);
        const reason = !checkName(file.name) ? "bad_name"
          : !Number.isSafeInteger(file.size) || file.size < 0 || file.size > MAX_FILE_BYTES ? "too_large" : null;
        if (reason) { t.state = "failed"; t.reason = reason; continue; }
        upQueue.push({ file, t, hash: new Sha256(), acked: 0, accepted: false, last: 0, busy: false, waiting: false, digest: null });
      }
      if (!up) nextUpload();
    },
    /** A new connection: the listing and the downloads are cleared; the upload in flight fails and the rest wait. */
    reset() {
      const lost = [active, ...queue, up].filter((d): d is Download | Upload => d !== null).map((d) => d.t);
      for (const t of lost) { t.state = "failed"; t.reason = "connection lost"; }
      up = null;
      offers = [];
      transfers = [...lost, ...upQueue.map((u) => u.t)];
      active = null;
      queue = [];
    },
    /** Fails the download or upload in flight if it has been silent for 70 s; call about once a second. */
    tick() {
      if (up && now() - up.last >= STALL_BACKSTOP_MS) failUpload(up, "timeout");
      if (active && now() - active.last >= STALL_BACKSTOP_MS) end(active, "timeout", true);
    },
    /** The user cancels a download; the agent re-offers the file (§4.4). */
    cancel(id: number) {
      if (up && up.t.id === id) return up.digest ? undefined : failUpload(up, "cancelled");
      const q = upQueue.find((x) => x.t.id === id); // not offered yet: the server knows nothing of it
      if (q) { upQueue = upQueue.filter((x) => x !== q); q.t.state = "failed"; q.t.reason = "cancelled"; return; }
      const d = [active, ...queue].find((x) => x?.offer.id === id);
      if (d) end(d, "cancelled", true);
    },
    /** For the test hook (`window.__jdvFiles`). */
    state() { return { offers: offers.map((o) => ({ ...o })), transfers: transfers.map((t) => ({ ...t })) }; },
  };
}
