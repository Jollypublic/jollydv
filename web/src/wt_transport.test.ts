// Tests for wt_transport.ts, the WebTransport transport, against a fake
// `WebTransport` built on Node's web streams.
import { test } from "node:test";
import assert from "node:assert/strict";
import { setImmediate as tick } from "node:timers/promises";
import { createWtTransport } from "./wt_transport.ts";
import { encodeMessage, FLAG_CBOR } from "./proto.ts";
import { Connection } from "./connection.ts";

const settle = async () => { for (let i = 0; i < 10; i++) await tick(); };
const msg = (channel: number, type: number, n: number) => encodeMessage(channel, type, new Uint8Array(n).fill(channel + 1));
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");

/** A sink recording each write; while `held`, a write's promise waits for `release()`. */
class Sink {
  chunks: Uint8Array[] = [];
  held = false;
  private waiting: (() => void)[] = [];
  readonly stream = new WritableStream<Uint8Array>({
    write: (c) => {
      this.chunks.push(c);
      if (this.held) return new Promise<void>((r) => this.waiting.push(r));
    },
  });
  release() { this.held = false; this.waiting.splice(0).forEach((r) => r()); }
}

class FakeWt {
  url = "";
  options?: WebTransportOptions;
  closeInfo?: WebTransportCloseInfo;
  readonly ready: Promise<void>;
  readonly closed: Promise<WebTransportCloseInfo>;
  readonly live = new Sink();
  readonly uni: Sink[] = [];
  liveIn!: ReadableStreamDefaultController<Uint8Array>;
  private uniIn!: ReadableStreamDefaultController<ReadableStream<Uint8Array>>;
  readonly incomingUnidirectionalStreams = new ReadableStream<ReadableStream<Uint8Array>>({ start: (c) => { this.uniIn = c; } });
  readonly incomingBidirectionalStreams = new ReadableStream();
  private liveOut = new ReadableStream<Uint8Array>({ start: (c) => { this.liveIn = c; } });
  bidis = 0;
  open!: () => void;
  fail!: (e: Error) => void;
  serverClose!: () => void;

  constructor() {
    this.ready = new Promise((ok, no) => { this.open = ok; this.fail = no; });
    this.closed = new Promise((ok) => { this.serverClose = () => ok({ closeCode: 1000, reason: "" }); });
  }
  close(info?: WebTransportCloseInfo) {
    this.closeInfo = info;
    try { this.liveIn.error(new Error("session closed")); } catch { /* already closed */ }
    this.serverClose();
  }
  async createBidirectionalStream() {
    this.bidis++;
    return { readable: this.liveOut, writable: this.live.stream };
  }
  async createUnidirectionalStream() {
    const s = new Sink();
    this.uni.push(s);
    return s.stream;
  }
  /** The server opens a unidirectional stream; returns its controller. */
  pushUni(): ReadableStreamDefaultController<Uint8Array> {
    let ctl!: ReadableStreamDefaultController<Uint8Array>;
    this.uniIn.enqueue(new ReadableStream<Uint8Array>({ start: (c) => { ctl = c; } }));
    return ctl;
  }
}

function setup(hashes: string[] = []) {
  const wt = new FakeWt();
  const w = createWtTransport("https://desk.example/wt", {
    hashes,
    make: (u, o) => { wt.url = u; wt.options = o; return wt as unknown as WebTransport; },
  });
  const got: string[] = [];
  const events: string[] = [];
  w.onopen = () => events.push("open");
  w.onmessage = (m) => got.push(hex(m));
  w.onclose = (error) => events.push(`close:${error ?? ""}`);
  return { wt, w, got, events };
}

async function opened(hashes?: string[]) {
  const s = setup(hashes);
  s.wt.open();
  await settle();
  return s;
}

test("auth_goes_first_on_the_live_stream", async () => {
  const wt = new FakeWt();
  const store = new Map<string, string>();
  const token = Buffer.alloc(32, 7).toString("base64url");
  const s = new Connection({
    url: "https://desk.example/wt", codecs: ["vp9"], token,
    storage: { getItem: (k) => store.get(k) ?? null, setItem: (k, v) => void store.set(k, v), removeItem: (k) => void store.delete(k) },
    createTransport: () => createWtTransport("https://desk.example/wt", { hashes: [], make: () => wt as unknown as WebTransport }),
  });
  assert.equal(s.transportKind, "webtransport");
  assert.equal(wt.live.chunks.length, 0);
  wt.open();
  await settle();
  assert.equal(wt.bidis, 1);
  assert.equal(hex(wt.live.chunks[0]), hex(encodeMessage(0, 0x0001, new Uint8Array(32).fill(7))));
  assert.equal(s.state, "authenticating");
});

test("channels_route_to_streams", async () => {
  const { wt, w, events } = await opened();
  assert.deepEqual(events, ["open"]);
  const sent = [0, 1, 2, 3, 4, 5, 4, 0].map((c, i) => msg(c, c << 8, i + 1));
  sent.forEach((m) => w.send(m));
  await settle();
  assert.deepEqual(wt.live.chunks.map(hex), [0, 1, 2, 3, 7].map((i) => hex(sent[i])));
  assert.equal(wt.uni.length, 2, "one unidirectional stream per bulk channel");
  assert.deepEqual(wt.uni[0].chunks.map(hex), [hex(sent[4]), hex(sent[6])]);
  assert.deepEqual(wt.uni[1].chunks.map(hex), [hex(sent[5])]);
  assert.throws(() => w.send(msg(16, 0x1000, 1)));
  // Audio is server-to-client only, so the page has no stream for a channel 7 message.
  assert.throws(() => w.send(msg(7, 0x0600, 19)), /no stream for channel 7/);
  assert.equal(w.transport, "webtransport");
});

test("audio_on_the_live_stream_is_delivered", async () => {
  const { wt, got, events } = await opened();
  const audio = msg(7, 0x0600, 19);
  const video = msg(1, 0x0100, 40);
  wt.liveIn.enqueue(Uint8Array.from([...audio, ...video, ...audio]));
  await settle();
  assert.deepEqual([got, events], [[hex(audio), hex(video), hex(audio)], ["open"]]);
});

test("audio_on_a_bulk_stream_closes", async () => {
  const { wt, w, got, events } = await opened();
  w.allowBulk();
  wt.pushUni().enqueue(msg(7, 0x0600, 19));
  await settle();
  assert.deepEqual([got, events], [[], ["open", "close:jdv framer: bad_channel"]]);
});

test("messages_split_across_chunks_arrive_whole", async () => {
  const { wt, got } = await opened();
  const layout = encodeMessage(0, 0x0006, Uint8Array.from([0xa0]), FLAG_CBOR);
  const video = msg(1, 0x0100, 300);
  const all = Uint8Array.from([...layout, ...video]);
  // Cuts inside the first header, at its end, inside the second header, and inside the second body.
  const cuts = [0, 3, 8, 12, 200];
  for (let i = 1; i < cuts.length; i++) wt.liveIn.enqueue(all.slice(cuts[i - 1], cuts[i]));
  await settle();
  assert.deepEqual(got, [hex(layout)]);
  wt.liveIn.enqueue(all.slice(200));
  await settle();
  assert.deepEqual(got, [hex(layout), hex(video)]);
});

test("buffered_counts_pending_writes", async () => {
  const { wt, w } = await opened();
  wt.live.held = true;
  w.send(msg(3, 0x0301, 10));
  w.send(msg(0, 0x0008, 20));
  assert.equal(w.buffered, 18 + 28);
  await settle();
  assert.equal(w.buffered, 18 + 28);
  wt.live.release();
  await settle();
  assert.equal(w.buffered, 0);
  w.send(msg(5, 0x0502, 100));
  assert.equal(w.buffered, 108, "a write waiting for its stream counts");
  await settle();
  assert.equal(w.buffered, 0);
});

test("bulk_waits_for_allow", async () => {
  const { wt, w, got, events } = await opened();
  const clip = msg(4, 0x0400, 5);
  wt.pushUni().enqueue(clip);
  await settle();
  assert.deepEqual(got, [], "no bulk stream is read before layout");
  w.allowBulk();
  await settle();
  assert.deepEqual(got, [hex(clip)]);
  const file = wt.pushUni();
  file.enqueue(msg(5, 0x0502, 3).subarray(0, 4));
  file.enqueue(msg(5, 0x0502, 3).subarray(4));
  await settle();
  assert.deepEqual(got, [hex(clip), hex(msg(5, 0x0502, 3))]);
  assert.deepEqual(events, ["open"]);
  file.close();
  await settle();
  assert.deepEqual(events, ["open", "close:bulk stream ended"]);
});

test("third_incoming_stream_closes", async () => {
  const { wt, events } = await opened();
  wt.pushUni();
  wt.pushUni();
  await settle();
  assert.deepEqual(events, ["open"]);
  wt.pushUni();
  await settle();
  assert.deepEqual(events, ["open", "close:too many streams"]);
  assert.equal(wt.closeInfo?.closeCode, 1000);
});

test("a_framer_error_closes", async () => {
  const { wt, got, events } = await opened();
  wt.liveIn.enqueue(Uint8Array.from([...msg(4, 0x0400, 1), ...msg(0, 0x0008, 1)]));
  await settle();
  assert.deepEqual([got, events], [[], ["open", "close:jdv framer: bad_channel"]]);
});

test("bye_is_delivered_before_onclose", async () => {
  const { wt, w } = await opened();
  const order: string[] = [];
  w.onmessage = (m) => order.push(`msg:${m[1]}`); // the type's low byte
  w.onclose = (error) => order.push(`close:${error ?? ""}`);
  // The server's close: the session's close, then a clock and the bye, then the live stream's end, all at once.
  wt.serverClose();
  wt.liveIn.enqueue(encodeMessage(0, 0x0008, Uint8Array.from([0xa0]), FLAG_CBOR));
  wt.liveIn.enqueue(encodeMessage(0, 0x000f, Uint8Array.from([0xa0]), FLAG_CBOR));
  wt.liveIn.close();
  await settle();
  assert.deepEqual(order, ["msg:8", "msg:15", "close:"]);
  assert.equal(wt.closeInfo?.closeCode, 1000);
  w.send(msg(0, 0x0008, 1)); // after the close: dropped, no throw
  assert.equal(w.buffered, 0);
});

test("hashes_only_when_given", async () => {
  const none = setup();
  assert.equal(none.wt.url, "https://desk.example/wt");
  assert.deepEqual(none.wt.options, {});
  const digest = Buffer.alloc(32, 0xab);
  const one = setup([digest.toString("base64url")]);
  const opts = one.wt.options!;
  assert.equal("allowPooling" in opts, false);
  assert.equal(opts.serverCertificateHashes?.length, 1);
  assert.equal(opts.serverCertificateHashes![0].algorithm, "sha-256");
  assert.equal(hex(opts.serverCertificateHashes![0].value as Uint8Array), digest.toString("hex"));
});

test("ready_rejection_fires_onclose", async () => {
  const { wt, w, events } = setup();
  assert.throws(() => w.send(msg(0, 0x0008, 1)), "nothing is sent before the wire is open");
  wt.fail(new Error("refused"));
  await settle();
  assert.deepEqual(events, ["close:"]);
  assert.equal(wt.bidis, 0);
});

test("close_uses_code_1000", async () => {
  const { wt, w, events } = await opened();
  w.close();
  await settle();
  assert.deepEqual([wt.closeInfo, events], [{ closeCode: 1000, reason: "" }, ["open", "close:"]]);
  w.close();
  await settle();
  assert.deepEqual(events, ["open", "close:"]);
});
