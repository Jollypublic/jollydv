// Browser side of jdv wire protocol v0: framing, the channel and type tables, body limits
// (spec/protocol.md §1, §1.1, §2) and the video_frame / frame_ack bodies (§5). Mirrors
// crates/jdv-proto/src/frame.rs and media.rs. Plus the WebCodecs codec probe.

import { encode as encodeCbor } from "./cbor.ts";
import { REGISTRY } from "./protocol_constants.ts";

export const HEADER_LEN = 8;
/** Header flag bit 0: the body is CBOR. */
export const FLAG_CBOR = 1;
/** Largest body an extension channel may declare (§1.1). */
export const MAX_EXTENSION_BODY = 1 << 20;
export const TYPE_VIDEO_FRAME = 0x0100;
export const TYPE_FRAME_ACK = 0x0102;

/** Who sends a message: client → server or server → client. */
export type Dir = "c2s" | "s2c";

/** Same cases as jdv-proto's FrameError and BodyError. On a header, all but "short" are `bad_message`. */
export type ProtoErrorCode =
  | "short" | "length_mismatch" | "bad_channel" | "wrong_channel_or_dir"
  | "too_large" | "flag_mismatch" | "trailing" | "bad_value";

export class ProtoError extends Error {
  code: ProtoErrorCode;
  constructor(code: ProtoErrorCode) { super(`jdv proto: ${code}`); this.code = code; }
}

const BULK = 32768 + 256;

/** Core channels 0–5 (§1.1), indexed by id, with their max body per direction. */
export const CHANNELS: readonly ({ name: string; c2s: number; s2c: number } | undefined)[] = [
  { name: "control", c2s: 4096, s2c: 32768 },
  { name: "video", c2s: 0, s2c: 8 << 20 },
  { name: "tiles", c2s: 0, s2c: 1 << 20 },
  { name: "input", c2s: 64, s2c: 0 },
  { name: "clipboard", c2s: BULK, s2c: BULK },
  { name: "file", c2s: BULK, s2c: BULK },
  undefined, // 6: reserved
  { name: "audio", c2s: 0, s2c: 1293 },
];

/** Max body for a core channel; undefined for reserved (6–15) and extension (16–255) channels. */
export const maxBody = (channel: number, dir: Dir): number | undefined => CHANNELS[channel]?.[dir];

/** One row of the type registry; `cbor`: the body is CBOR (flag bit 0 set), not a fixed layout. */
export interface TypeInfo { id: number; name: string; channel: number; dir: Dir | "both"; cbor: boolean }

/** The type registry (§2), from the generated rows: each type under the name the wire carries. */
export const TYPES: readonly TypeInfo[] = REGISTRY.map((t) => ({ ...t }));
const BY_ID = new Map(TYPES.map((t) => [t.id, t]));
export const typeInfo = (id: number): TypeInfo | undefined => BY_ID.get(id);

/** The 8-byte header (§1), little endian. */
export interface Header { channel: number; type: number; flags: number; length: number }

const view = (b: Uint8Array) => new DataView(b.buffer, b.byteOffset, b.byteLength);

/** Parses the first 8 bytes; no validation beyond length. */
export function decodeHeader(b: Uint8Array): Header {
  if (b.byteLength < HEADER_LEN) throw new ProtoError("short");
  const v = view(b);
  return { channel: b[0], type: v.getUint16(1, true), flags: b[3], length: v.getUint32(4, true) };
}

/** Header followed by `body`, ready to send as one WebSocket binary message. */
export function encodeMessage(channel: number, type: number, body: Uint8Array, flags = 0): Uint8Array {
  const b = new Uint8Array(HEADER_LEN + body.byteLength);
  [b[0], b[3]] = [channel, flags];
  view(b).setUint16(1, type, true);
  view(b).setUint32(4, body.byteLength, true);
  b.set(body, HEADER_LEN);
  return b;
}

/**
 * Validates a header from `sender` past `auth_ok` (§1). `extLimit` is the declared limit for an
 * extension channel (capped at 1 MiB); undefined means not negotiated. Returns the type, or
 * undefined for an unknown type in a known channel (skip it). Throws ProtoError otherwise.
 */
export function validateHeader(h: Header, sender: Dir, extLimit?: number): TypeInfo | undefined {
  let limit = maxBody(h.channel, sender);
  if (limit === undefined) {
    if (h.channel < 16 || extLimit === undefined) throw new ProtoError("bad_channel");
    limit = Math.min(extLimit, MAX_EXTENSION_BODY);
  }
  const info = typeInfo(h.type);
  if (info) {
    if (info.channel !== h.channel || (info.dir !== "both" && info.dir !== sender)) {
      throw new ProtoError("wrong_channel_or_dir");
    }
    if ((h.flags & FLAG_CBOR) !== 0 !== info.cbor) throw new ProtoError("flag_mismatch");
  }
  if (h.length > limit) throw new ProtoError("too_large");
  return info;
}

/** Splits and checks one WebSocket binary message from the server. `body` is a view, not a copy. */
export function parseMessage(msg: Uint8Array, extLimit?: number) {
  const header = decodeHeader(msg);
  if (header.length !== msg.byteLength - HEADER_LEN) throw new ProtoError("length_mismatch");
  const info = validateHeader(header, "s2c", extLimit);
  return { header, info, body: msg.subarray(HEADER_LEN) };
}

export type Codec = "h264" | "vp9" | "vp8";
/** Codec IDs (§5), indexed by id. */
export const CODEC_IDS: readonly (Codec | undefined)[] = [undefined, "h264", "vp9", "vp8"];

export interface Region { x: number; y: number; w: number; h: number }

/** A `video_frame` body; `payload` is a view onto the codec payload (EncodedVideoChunk data). */
export interface VideoFrameBody {
  frameSeq: bigint; captureUs: bigint; monitorId: number; codec: Codec; keyframe: boolean;
  regions: Region[]; payload: Uint8Array;
}

const VIDEO_FIXED = 22;

export function decodeVideoFrame(b: Uint8Array): VideoFrameBody {
  if (b.byteLength < VIDEO_FIXED) throw new ProtoError("short");
  const v = view(b);
  const codec = CODEC_IDS[b[18]];
  if (!codec || b[19] > 1) throw new ProtoError("bad_value");
  const end = VIDEO_FIXED + v.getUint16(20, true) * 8;
  if (b.byteLength < end) throw new ProtoError("short"); // checked before the loop: no hostile count
  const regions: Region[] = [];
  for (let o = VIDEO_FIXED; o < end; o += 8) {
    const u = (i: number) => v.getUint16(o + i, true);
    regions.push({ x: u(0), y: u(2), w: u(4), h: u(6) });
  }
  const [frameSeq, captureUs, monitorId] = [v.getBigUint64(0, true), v.getBigUint64(8, true), v.getUint16(16, true)];
  return { frameSeq, captureUs, monitorId, codec, keyframe: b[19] === 1, regions, payload: b.subarray(end) };
}

/** A `frame_ack` body: fixed 16 bytes. */
export interface FrameAck { frameSeq: bigint; decodedUs: bigint }

export function encodeFrameAck(a: FrameAck): Uint8Array {
  const b = new Uint8Array(16);
  view(b).setBigUint64(0, a.frameSeq, true);
  view(b).setBigUint64(8, a.decodedUs, true);
  return b;
}

export function decodeFrameAck(b: Uint8Array): FrameAck {
  if (b.byteLength < 16) throw new ProtoError("short");
  if (b.byteLength > 16) throw new ProtoError("trailing");
  return { frameSeq: view(b).getBigUint64(0, true), decodedUs: view(b).getBigUint64(8, true) };
}

// ---- console_state (protocol §4 "Console state"; Windows hosts only) ----

/**
 * What the Windows console is doing. `desktop` is the KIND of the desktop that takes input (`default`,
 * `secure` = Winlogon, `screensaver`, `other`); it is not a lock state. `locked` is the console session's lock
 * flag (protocol §4), present only when true. `reason` is present with `waiting` only;
 * `sas` is the outcome of one attention sequence and only that message carries it.
 */
export interface ConsoleState {
  desktop: "default" | "secure" | "screensaver" | "other";
  locked?: true;
  capture: "ok" | "waiting";
  reason?: string;
  sas?: "confirmed" | "sent" | "no_effect" | "unavailable" | "policy";
}

const DESKTOPS = ["default", "secure", "screensaver", "other"];
const SAS = ["confirmed", "sent", "no_effect", "unavailable", "policy"];
const REASONS = ["other_desktop", "access_denied", "unsupported", "session_disconnected", "limit"];

/** Decodes a `console_state` body (already CBOR-decoded). Unknown keys are ignored; null means the message
 *  fails the schema: the caller drops and counts it and keeps the connection. */
export function decodeConsoleState(v: unknown): ConsoleState | null {
  if (typeof v !== "object" || v === null || Array.isArray(v) || v instanceof Uint8Array) return null;
  const m = v as Record<string, unknown>;
  const { desktop, capture, reason, sas } = m;
  if (typeof desktop !== "string" || !DESKTOPS.includes(desktop)) return null;
  if (capture !== "ok" && capture !== "waiting") return null;
  const out: ConsoleState = { desktop: desktop as ConsoleState["desktop"], capture };
  if (capture === "waiting") {
    if (typeof reason !== "string" || !REASONS.includes(reason)) return null;
    out.reason = reason;
  } else if (reason !== undefined) return null;
  if (sas !== undefined) {
    if (typeof sas !== "string" || !SAS.includes(sas)) return null;
    out.sas = sas as ConsoleState["sas"];
  }
  if (m.locked !== undefined) {
    if (typeof m.locked !== "boolean") return null;
    if (m.locked) out.locked = true;
  }
  return out;
}

// ---- audio (protocol §4, §5) ----

export const TYPE_AUDIO = 0x0600;
export const TYPE_AUDIO_REQUEST = 0x0601;
const AUDIO_FIXED = 18;
const AUDIO_MAX_BODY = 1293;

/** An `audio` body; `payload` is a view onto the codec payload (EncodedAudioChunk data). */
export interface AudioBody { seq: bigint; captureUs: bigint; codec: number; first: boolean; payload: Uint8Array }

export function decodeAudio(b: Uint8Array): AudioBody {
  if (b.byteLength < AUDIO_FIXED + 1) throw new ProtoError("short");
  if (b.byteLength > AUDIO_MAX_BODY) throw new ProtoError("too_large");
  const v = view(b);
  return {
    seq: v.getBigUint64(0, true), captureUs: v.getBigUint64(8, true), codec: b[16], first: (b[17] & 1) !== 0,
    payload: b.subarray(AUDIO_FIXED),
  };
}

/** The framed `audio_request` message (control channel, CBOR). */
export const audioRequestMessage = (on: boolean): Uint8Array =>
  encodeMessage(0, TYPE_AUDIO_REQUEST, encodeCbor({ on }), FLAG_CBOR);

export interface AudioEnv { AudioContext?: typeof AudioContext; AudioDecoder?: typeof AudioDecoder }

/** The audio codecs this page can decode and play: ["opus"] or []. Never rejects. */
export async function probeAudio(env = globalThis as AudioEnv): Promise<"opus"[]> {
  try {
    if (!env.AudioContext || !env.AudioDecoder) return [];
    const r = await env.AudioDecoder.isConfigSupported({ codec: "opus", sampleRate: 48000, numberOfChannels: 2 });
    return r?.supported ? ["opus"] : [];
  } catch {
    return [];
  }
}

// ---- WebCodecs codec probe ----

/** The WebCodecs constructors the probe needs; injectable so tests can fake them. */
export interface CodecEnv { VideoEncoder?: typeof VideoEncoder; VideoDecoder?: typeof VideoDecoder; VideoFrame?: typeof VideoFrame }

/** WebCodecs strings: H.264 constrained baseline 3.1 (what OpenH264 emits), VP9 profile 0. */
export const CODEC_STRINGS: Record<Codec, string> = { h264: "avc1.42E01F", vp9: "vp09.00.10.08", vp8: "vp8" };
/**
 * The video decoder's config, for every page's `VideoDecoder.configure` (not the probe's).
 * Without `optimizeForLatency` Chromium frame-threads its software H.264 decoder and holds back one frame (two
 * with a 1080p coded size), so no `codedWidth`/`codedHeight` either.
 */
export const decoderConfig = (codec: Codec): VideoDecoderConfig => ({ codec: CODEC_STRINGS[codec], optimizeForLatency: true });
/**
 * Probe order, which is also the preference order. Firefox prefers VP9 because its H.264 is
 * unreliable; every other browser (Chrome, Edge, Safari, FxiOS, unknown) prefers H.264,
 * the hardware-decoded codec.
 */
export function probeOrder(userAgent: string): readonly Codec[] {
  return /\bFirefox\//.test(userAgent) ? ["vp9", "h264", "vp8"] : ["h264", "vp9", "vp8"];
}

/**
 * Real test decode: encodes one 64×64 keyframe with VideoEncoder and decodes it with VideoDecoder.
 * True only if a decoded frame comes out within `timeoutMs`. Never throws; always closes both codecs.
 */
export async function probeCodec(codec: Codec, env = globalThis as CodecEnv, timeoutMs = 5000): Promise<boolean> {
  const { VideoEncoder: Enc, VideoDecoder: Dec, VideoFrame: Frame } = env;
  if (!Enc || !Dec || !Frame) return false;
  const [s, str] = [64, CODEC_STRINGS[codec]];
  let enc: VideoEncoder | undefined, dec: VideoDecoder | undefined;
  let timer: ReturnType<typeof setTimeout> | undefined;
  const run = async () => {
    const chunks: [EncodedVideoChunk, EncodedVideoChunkMetadata | undefined][] = [];
    let decoded = 0;
    // Errors surface as flush() rejections, so the callbacks can ignore them.
    enc = new Enc({ output: (c, m) => chunks.push([c, m]), error: () => {} });
    dec = new Dec({ output: (f) => (f.close(), decoded++), error: () => {} });
    const avc = codec === "h264" ? { avc: { format: "annexb" as const } } : {};
    enc.configure({ codec: str, width: s, height: s, bitrate: 200_000, ...avc });
    const init = { format: "I420" as const, codedWidth: s, codedHeight: s, timestamp: 0 };
    const frame = new Frame(new Uint8Array((s * s * 3) / 2).fill(128), init);
    enc.encode(frame, { keyFrame: true });
    frame.close();
    await enc.flush();
    if (chunks.length === 0) return false;
    dec.configure({ ...chunks[0][1]?.decoderConfig, codec: str, codedWidth: s, codedHeight: s });
    for (const [c] of chunks) dec.decode(c);
    await dec.flush();
    return decoded > 0;
  };
  const work = run();
  work.catch(() => {}); // a late rejection after the timeout or close is expected
  try {
    const timeout = new Promise<boolean>((r) => (timer = setTimeout(() => r(false), timeoutMs)));
    return await Promise.race([work, timeout]);
  } catch {
    return false;
  } finally {
    clearTimeout(timer);
    for (const c of [enc, dec]) if (c && c.state !== "closed") c.close();
  }
}

/** Probes every codec, in probeOrder(userAgent); returns the ones that decoded. */
export async function probeCodecs(
  env?: CodecEnv, timeoutMs?: number,
  userAgent: string = (globalThis as { navigator?: { userAgent?: string } }).navigator?.userAgent ?? "",
): Promise<Codec[]> {
  const ok: Codec[] = [];
  for (const c of probeOrder(userAgent)) if (await probeCodec(c, env, timeoutMs)) ok.push(c);
  return ok;
}
