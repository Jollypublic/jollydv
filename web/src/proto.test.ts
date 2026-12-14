// Unit tests for proto.ts: `npm test` (node:test with type stripping, Node ≥ 22.18).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import * as p from "./proto.ts";
import { decode as decodeCbor } from "./cbor.ts";
import { MESSAGE_TYPE, REGISTRY } from "./protocol_constants.ts";

// Golden vectors, shared with the Rust tests.
const vector = (name: string) =>
  Uint8Array.from(
    readFileSync(new URL(`../../crates/jdv-proto/tests/vectors/${name}.hex`, import.meta.url), "utf8")
      .split(/\s+/).filter(Boolean).map((h) => parseInt(h, 16)),
  );
const code = (f: () => unknown) => {
  try { f(); return "ok"; } catch (e) { return (e as p.ProtoError).code; }
};
const hdr = (channel: number, message_type: number, flags: number, length: number) => ({ channel, message_type, flags, length });

test("header golden vectors", () => {
  const cases: [string, p.Header][] = [
    ["header_auth", hdr(0, 1, 0, 32)],
    ["header_video_frame", hdr(1, 0x0100, 0, 5)],
    ["header_pointer_button", hdr(3, 0x0302, 0, 12)],
    ["header_error_cbor", hdr(0, 0x000e, 1, 10000)],
    ["header_extension", hdr(16, 0x8001, 0, 1 << 20)],
  ];
  for (const [name, h] of cases) {
    const bytes = vector(name);
    assert.deepEqual(p.decodeHeader(bytes), h, name);
    assert.deepEqual(p.encodeMessage(h.channel, h.message_type, new Uint8Array(h.length), h.flags).subarray(0, 8), bytes, name);
  }
  assert.equal(code(() => p.decodeHeader(new Uint8Array(7))), "short");
});

test("channel limits table", () => {
  const rows: [number, p.Dir, number | undefined][] = [
    [0, "c2s", 4096], [0, "s2c", 32768], [1, "c2s", 0], [1, "s2c", 8 << 20], [2, "s2c", 1 << 20],
    [3, "c2s", 64], [3, "s2c", 0], [4, "c2s", 33024], [5, "s2c", 33024], [6, "c2s", undefined], [16, "s2c", undefined],
  ];
  for (const [ch, dir, want] of rows) assert.equal(p.maxBody(ch, dir), want, `${ch} ${dir}`);
});

test("the page's registry holds exactly the generated rows", () => {
  assert.deepEqual(p.TYPES, REGISTRY.map((t) => ({ ...t })));
  assert.equal(p.typeInfo(0x000a), undefined); // once token_renew, now an unknown type
  assert.equal(p.typeInfo(0x0103), undefined); // once codec_switch, now an unknown type
  assert.deepEqual(p.typeInfo(0x000b), { id: 0x000b, name: "cursor", channel: 0, dir: "s2c", cbor: true });
  // The rows carry the wire names, which the connection dispatches on.
  assert.equal(p.typeInfo(0x0008)?.name, "clock_sync");
  assert.equal(p.typeInfo(0x0400)?.name, "clipboard_offer");
});

// A declaration of a type or channel number: a name like `TYPE_KEY`, `CHANNEL_FILE` or `TYPE` (one name, an array
// or an object pattern) whose value starts with a number, in an array or an object too.
const NUMBER_DECLARATION =
  /\b(?:const|let|var)\s+([A-Za-z_$][\w$]*|\[[^\]]*\]|\{[^}]*\})\s*(?::[^=;\n]+)?=(?!=)\s*[[{(]?\s*(?:[\w$]+\s*:\s*)?(?:0x[0-9a-f]+|\d+)\b/gi;
const TYPE_OR_CHANNEL = /\b(?:[A-Z0-9_]*_)?(?:TYPE|CHANNEL)S?(?:_[A-Z0-9_]*)?\b/;
const numberDeclarations = (src: string) =>
  [...src.matchAll(NUMBER_DECLARATION)].filter((m) => TYPE_OR_CHANNEL.test(m[1])).map((m) => m[0]);

test("the scan finds a type or channel number declared by hand, and nothing else", () => {
  // `\x3d` is `=`: this file's own lines must not match.
  for (const src of [
    "export const TYPE_KEY \x3d 0x0300;", "const CHANNEL_FILE \x3d 5;", "const TYPE \x3d { auth: 0x1, bye: 0xf } as const;",
    "const [TYPE_STATS, TYPE_CURSOR] \x3d [0x0009, 0x000b];", "let FILE_CHANNEL: number \x3d 5;",
  ]) assert.equal(numberDeclarations(src).length, 1, src);
  for (const src of [
    "const MAX_OFFERS \x3d 64;", "const t \x3d MESSAGE_TYPE.key;", "const CHANNELS \x3d [\n  { name: \"control\" },",
    "for (const t of p.TYPES) assert.ok(t.channel <\x3d 7);",
  ]) assert.deepEqual(numberDeclarations(src), [], src);
});

test("no type or channel number is declared in the page outside the generated file", () => {
  const dir = new URL("./", import.meta.url);
  const hits = readdirSync(dir).filter((f) => f.endsWith(".ts") && f !== "protocol_constants.ts")
    .flatMap((f) => numberDeclarations(readFileSync(new URL(f, dir), "utf8")).map((d) => `${f}: ${d}`));
  assert.deepEqual(hits, []);
});

test("type registry is consistent", () => {
  assert.equal(p.TYPES.length, 33); // the Rust registry's rows
  assert.equal(new Set(p.TYPES.map((t) => t.id)).size, 33);
  assert.equal(new Set(p.TYPES.map((t) => t.name)).size, 33);
  assert.deepEqual(p.typeInfo(0x000c), { id: 0x000c, name: "console_state", channel: 0, dir: "s2c", cbor: true });
  for (const t of p.TYPES) assert.ok(t.channel <= 7 && t.channel !== 6, t.name);
  assert.deepEqual(p.typeInfo(0x0600), { id: 0x0600, name: "audio", channel: 7, dir: "s2c", cbor: false });
  assert.deepEqual(p.typeInfo(0x0601), { id: 0x0601, name: "audio_request", channel: 0, dir: "c2s", cbor: true });
  assert.deepEqual(p.typeInfo(MESSAGE_TYPE.frame_ack), { id: 0x0102, name: "frame_ack", channel: 0, dir: "c2s", cbor: false });
  assert.equal(p.typeInfo(MESSAGE_TYPE.video_frame)?.channel, 1);
  assert.equal(p.typeInfo(0x0999), undefined);
});

// ---- console_state (protocol §4 "Console state") ----
const sidecar = (name: string) =>
  JSON.parse(readFileSync(new URL(`../../crates/jdv-proto/tests/vectors/${name}.json`, import.meta.url), "utf8"));

test("each_vector_decodes_to_its_sidecar", () => {
  for (const k of ["default", "waiting", "sas"]) {
    const name = `control_console_state_${k}`;
    assert.deepEqual(p.decodeConsoleState(decodeCbor(vector(name))), sidecar(name).value, name);
  }
});

test("the_locked_vector_decodes_to_its_sidecar", () => {
  const name = "control_console_state_locked";
  assert.deepEqual(p.decodeConsoleState(decodeCbor(vector(name))), sidecar(name).value, name);
});

test("locked_false_decodes_as_absent", () => {
  assert.deepEqual(p.decodeConsoleState({ desktop: "default", capture: "ok", locked: false }), { desktop: "default", capture: "ok" });
});

test("a_locked_that_is_not_a_bool_drops_the_message", () => {
  for (const locked of ["yes", 1, 0, null]) {
    assert.equal(p.decodeConsoleState({ desktop: "default", capture: "ok", locked }), null);
  }
});

test("each_desktop_value_decodes", () => {
  for (const desktop of ["default", "secure", "screensaver", "other"]) {
    assert.deepEqual(p.decodeConsoleState({ desktop, capture: "ok" }), { desktop, capture: "ok" });
  }
});

test("waiting_carries_its_reason", () => {
  assert.deepEqual(
    p.decodeConsoleState({ desktop: "other", capture: "waiting", reason: "other_desktop" }),
    { desktop: "other", capture: "waiting", reason: "other_desktop" },
  );
});

test("an_unknown_key_is_ignored", () => {
  assert.deepEqual(p.decodeConsoleState({ desktop: "default", capture: "ok", extra: true }), { desktop: "default", capture: "ok" });
});

test("an_unknown_value_drops_the_message_and_keeps_the_connection", () => {
  assert.equal(p.decodeConsoleState({ desktop: "future", capture: "ok" }), null);
  assert.equal(p.decodeConsoleState({ desktop: "default", capture: "ok", sas: "later" }), null);
  assert.equal(p.decodeConsoleState({ desktop: "default", capture: "ok", reason: "other_desktop" }), null); // reason with ok
  assert.equal(p.decodeConsoleState({ desktop: "default", capture: "waiting", reason: "future" }), null);
  assert.equal(p.decodeConsoleState({ desktop: "default", capture: 3 }), null);
  assert.equal(p.decodeConsoleState({ capture: "ok" }), null);
});

test("waiting_without_a_reason_is_dropped", () => {
  assert.equal(p.decodeConsoleState({ desktop: "default", capture: "waiting" }), null);
});

test("audio channel limits", () => {
  assert.equal(p.maxBody(6, "s2c"), undefined);
  assert.equal(p.maxBody(8, "s2c"), undefined);
  assert.equal(p.maxBody(7, "s2c"), 1293);
  assert.equal(p.maxBody(7, "c2s"), 0);
});

test("audio golden vectors and rejects", () => {
  const good = vector("body_audio");
  assert.deepEqual(p.decodeAudio(good), {
    seq: 3n, captureUs: 1_000_000n, codec: 1, first: true, payload: Uint8Array.of(0xde, 0xad, 0xbe, 0xef),
  });
  assert.throws(() => p.decodeAudio(good.slice(0, 18)));
  assert.throws(() => p.decodeAudio(new Uint8Array(1294)));
  assert.doesNotThrow(() => p.decodeAudio(new Uint8Array(1293)));
  const req = vector("control_audio_request");
  const framed = p.audioRequestMessage(true);
  assert.deepEqual(framed.subarray(8), req);
  assert.deepEqual(p.decodeHeader(framed), { channel: 0, message_type: 0x0601, flags: 1, length: req.length });
  assert.equal(p.validateHeader(p.decodeHeader(framed), "c2s")?.name, "audio_request");
  assert.notDeepEqual(p.audioRequestMessage(false).subarray(8), req);
});

test("audio probe", async () => {
  const ctx = class {} as unknown as typeof AudioContext;
  const dec = (r: () => Promise<unknown>) => ({ isConfigSupported: r }) as unknown as typeof AudioDecoder;
  assert.deepEqual(await p.probeAudio({}), []);
  assert.deepEqual(await p.probeAudio({ AudioContext: ctx }), []);
  assert.deepEqual(await p.probeAudio({ AudioDecoder: dec(async () => ({ supported: true })) }), []);
  assert.deepEqual(await p.probeAudio({ AudioContext: ctx, AudioDecoder: dec(async () => ({ supported: true })) }), ["opus"]);
  assert.deepEqual(await p.probeAudio({ AudioContext: ctx, AudioDecoder: dec(async () => ({ supported: false })) }), []);
  assert.deepEqual(await p.probeAudio({ AudioContext: ctx, AudioDecoder: dec(async () => { throw new Error("x"); }) }), []);
});

test("header validation", () => {
  assert.equal(p.validateHeader(hdr(1, 0x0100, 0, 100), "s2c")?.name, "video_frame");
  assert.equal(p.validateHeader(hdr(0, 0x00f0, 0, 1), "c2s"), undefined); // unknown type: skip
  for (const id of [0x000a, 0x0103]) assert.equal(p.validateHeader(hdr(0, id, 1, 1), "c2s"), undefined); // once reserved
  const rows: [p.Header, p.Dir, number | undefined, string][] = [
    [hdr(1, 0x0100, 0, 1), "c2s", undefined, "wrong_channel_or_dir"],
    [hdr(1, 0x0102, 0, 16), "c2s", undefined, "wrong_channel_or_dir"],
    [hdr(6, 0x7000, 0, 0), "c2s", undefined, "bad_channel"],
    [hdr(9, 0x0001, 0, 0), "s2c", undefined, "bad_channel"],
    [hdr(16, 0x8000, 0, 0), "c2s", undefined, "bad_channel"],
    [hdr(0, 0x0003, 1, 4097), "c2s", undefined, "too_large"],
    [hdr(0, 0x0004, 1, 16384), "s2c", undefined, "ok"],
    [hdr(0, 0x000b, 1, 16423), "s2c", undefined, "ok"], // a 64x64 cursor: 16384 RGBA bytes and its CBOR framing
    [hdr(0, 0x0004, 1, 32768), "s2c", undefined, "ok"], // protocol §1.1: control, server to client, 32768
    [hdr(0, 0x0004, 1, 32769), "s2c", undefined, "too_large"],
    [hdr(3, 0x0301, 0, 65), "c2s", undefined, "too_large"],
    [hdr(1, 0x0100, 0, (8 << 20) + 1), "s2c", undefined, "too_large"],
    [hdr(0, 0x0001, 1, 32), "c2s", undefined, "flag_mismatch"],
    [hdr(0, 0x0003, 0, 8), "c2s", undefined, "flag_mismatch"],
    [hdr(0, 0x0001, 0xfe, 32), "c2s", undefined, "ok"], // reserved flag bits ignored
    [hdr(16, 0x8000, 0, (1 << 20) + 1), "c2s", 2 ** 32 - 1, "too_large"], // extension capped at 1 MiB
    [hdr(16, 0x8000, 0, 10), "c2s", 10, "ok"],
  ];
  for (const [h, d, ext, want] of rows) assert.equal(code(() => p.validateHeader(h, d, ext)), want, JSON.stringify(h));
});

const golden = {
  frameSeq: 258n, captureUs: 1_000_000n, monitorId: 1, codec: "h264", keyframe: true,
  regions: [{ x: 0x10, y: 0x20, w: 0x300, h: 0x200 }], payload: Uint8Array.of(0xde, 0xad, 0xbe, 0xef),
};

test("video_frame golden vector and rejects", () => {
  const good = vector("body_video_frame");
  assert.deepEqual(p.decodeVideoFrame(good), golden);
  for (let n = 0; n < 30; n++) assert.equal(code(() => p.decodeVideoFrame(good.slice(0, n))), "short", `n=${n}`);
  const bad = (i: number, val: number) => code(() => p.decodeVideoFrame(good.map((b, j) => (j === i ? val : b))));
  assert.equal(bad(18, 9), "bad_value"); // codec
  assert.equal(bad(18, 0), "bad_value");
  assert.equal(bad(19, 2), "bad_value"); // keyframe
  const huge = good.slice();
  huge[20] = huge[21] = 0xff; // region_count far beyond the body
  assert.equal(code(() => p.decodeVideoFrame(huge)), "short");
});

test("parseMessage splits and checks a server message", () => {
  const msg = p.encodeMessage(1, MESSAGE_TYPE.video_frame, vector("body_video_frame"));
  const m = p.parseMessage(msg);
  assert.equal(m.info?.name, "video_frame");
  assert.deepEqual(p.decodeVideoFrame(m.body), golden);
  assert.equal(code(() => p.parseMessage(msg.subarray(0, msg.length - 1))), "length_mismatch");
  const ack = p.encodeMessage(0, MESSAGE_TYPE.frame_ack, new Uint8Array(16));
  assert.equal(code(() => p.parseMessage(ack)), "wrong_channel_or_dir"); // frame_ack is c2s only
});

test("frame_ack golden vector", () => {
  const bytes = vector("body_frame_ack");
  const a = { frameSeq: 258n, decodedUs: 1_000_500n };
  assert.deepEqual(p.decodeFrameAck(bytes), a);
  assert.deepEqual(p.encodeFrameAck(a), bytes);
  assert.equal(code(() => p.decodeFrameAck(bytes.subarray(0, 15))), "short");
  assert.equal(code(() => p.decodeFrameAck(Uint8Array.of(...bytes, 0))), "trailing");
});

// ---- codec probe, against fake WebCodecs ----

type Mode = "ok" | "no_chunks" | "dec_error" | "no_output" | "hang";
function fakeEnv(mode: (codecString: string) => Mode) {
  const log = { closed: 0, configs: [] as Record<string, unknown>[] };
  type Init = { output: (...a: unknown[]) => void };
  class Codec {
    state = "unconfigured";
    cfg: Record<string, unknown> = {};
    init: Init;
    constructor(init: Init) { this.init = init; }
    configure(cfg: Record<string, unknown>) { [this.cfg, this.state] = [cfg, "configured"]; log.configs.push(cfg); }
    close() { this.state = "closed"; log.closed++; }
    get mode() { return mode(String(this.cfg.codec)); }
  }
  class VideoEncoder extends Codec {
    encode() {}
    async flush() {
      if (this.mode === "hang") return new Promise(() => {});
      if (this.mode !== "no_chunks") this.init.output({}, { decoderConfig: { codec: "from-encoder" } });
    }
  }
  class VideoDecoder extends Codec {
    decode() {}
    async flush() {
      if (this.mode === "dec_error") throw new Error("EncodingError");
      if (this.mode === "ok") this.init.output({ close() {} });
    }
  }
  const VideoFrame = class { close() {} };
  return { env: { VideoEncoder, VideoDecoder, VideoFrame } as unknown as p.CodecEnv, log };
}

const FIREFOX = "Mozilla/5.0 (X11; Linux x86_64; rv:130.0) Gecko/20100101 Firefox/130.0";
const CHROME = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.6723.70 Safari/537.36";
const EDGE = `${CHROME} Edg/130.0.2849.68`;
const SAFARI_MAC = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Safari/605.1.15";
const SAFARI_IOS = "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Mobile/15E148 Safari/604.1";
const FXIOS = "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) FxiOS/130.0 Mobile/15E148 Safari/605.1.15";

test("probeOrder: VP9 first for Firefox, H.264 first for every other browser", () => {
  assert.deepEqual(p.probeOrder(FIREFOX), ["vp9", "h264", "vp8"]);
  for (const ua of [CHROME, EDGE, SAFARI_MAC, SAFARI_IOS, FXIOS, "SomethingElse/1.0", ""]) {
    assert.deepEqual(p.probeOrder(ua), ["h264", "vp9", "vp8"], ua);
  }
});

test("probe: Chrome with a failing H.264 gets VP9 first", async () => {
  const { env } = fakeEnv((c) => (c.startsWith("avc1") ? "dec_error" : "ok"));
  assert.deepEqual(await p.probeCodecs(env, undefined, CHROME), ["vp9", "vp8"]);
});

test("probe: every codec decodes, in preference order, and codecs are closed", async () => {
  const { env, log } = fakeEnv(() => "ok");
  assert.deepEqual(await p.probeCodecs(env, undefined, CHROME), ["h264", "vp9", "vp8"]);
  assert.deepEqual(await p.probeCodecs(env, undefined, FIREFOX), ["vp9", "h264", "vp8"]);
  log.closed = 0;
  await p.probeCodecs(env, undefined, FIREFOX);
  assert.equal(log.closed, 6);
  const h264 = log.configs.filter((c) => c.codec === p.CODEC_STRINGS.h264);
  assert.deepEqual(h264[0].avc, { format: "annexb" }); // encoder: Annex B, as OpenH264 emits
  assert.equal(h264[1].codedWidth, 64); // decoder: our codec string wins over the encoder's
});

test("probe: a codec that fails any step is left out", async () => {
  const modes: Record<string, Mode> = { vp09: "dec_error", avc1: "no_chunks", vp8: "no_output" };
  const { env, log } = fakeEnv((c) => modes[c.split(".")[0]]);
  assert.deepEqual(await p.probeCodecs(env), []);
  assert.equal(log.closed, 6);
  const { env: ok } = fakeEnv((c) => (c === "vp8" ? "ok" : "dec_error"));
  assert.deepEqual(await p.probeCodecs(ok), ["vp8"]);
});

test("probe: times out on a hung codec and closes it", async () => {
  const { env, log } = fakeEnv(() => "hang");
  assert.equal(await p.probeCodec("vp9", env, 20), false);
  assert.equal(log.closed, 2);
});

test("probe: no WebCodecs means no codecs", async () => {
  assert.deepEqual(await p.probeCodecs({}), []);
});

test("decoderConfig: low delay and no coded size, for each codec", () => {
  for (const c of ["h264", "vp9", "vp8"] as const) {
    const cfg = p.decoderConfig(c);
    assert.deepEqual(cfg, { codec: p.CODEC_STRINGS[c], optimizeForLatency: true });
    assert.ok(!("codedWidth" in cfg) && !("codedHeight" in cfg));
  }
});
