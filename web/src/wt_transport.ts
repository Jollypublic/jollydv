// The WebTransport transport: channels 0 to 3 on one bidirectional live
// stream (and the server's audio, channel 7; the page sends none), channels 4 and 5 each on a unidirectional stream per direction, every stream read through stream_framer.ts.
import { createStreamFramer, StreamFramerError, type StreamFramer } from "./stream_framer.ts";
import { maxBody } from "./proto.ts";
import type { Transport } from "./transport.ts";

/** A transport that also knows when bulk streams may be read: `allowBulk()` at the first `layout` (protocol §1). */
export interface WtTransport extends Transport {
  allowBulk(): void;
}

export interface WtOptions {
  /** `/transports`' `cert_sha256`: base64url SHA-256 digests to pin; empty for a certificate the browser validates. */
  hashes: readonly string[];
  make?: (url: string, options: WebTransportOptions) => WebTransport;
}

/** The server opens at most this many unidirectional streams: one per bulk channel (protocol §1). */
const MAX_INCOMING_UNI = 2;
const fromB64url = (s: string) => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));
const s2c = (channel: number) => maxBody(channel, "s2c");

export function createWtTransport(url: string, { hashes, make = (u, o) => new WebTransport(u, o) }: WtOptions): WtTransport {
  const options: WebTransportOptions = hashes.length === 0 ? {} : {
    serverCertificateHashes: hashes.map((h) => ({ algorithm: "sha-256", value: fromB64url(h) })),
  };
  const t = make(url, options);
  let opened = false;
  let closing = false; // no message is delivered and no write is started once set
  let fired = false;
  let error: string | undefined;
  let buffered = 0;
  let live: ReadableStreamDefaultReader<Uint8Array> | undefined;
  let liveDone: Promise<void> = Promise.resolve();
  let bulkAllowed = false;
  const waiting: ReadableStream<Uint8Array>[] = [];
  /** One writer per stream: 0 is the live stream, 4 and 5 the bulk streams, created on first use. */
  const writers = new Map<number, Promise<WritableStreamDefaultWriter<Uint8Array>>>();

  const end = () => {
    closing = true;
    if (fired) return;
    fired = true;
    w.onclose?.(error);
  };
  const stop = (why?: string) => {
    if (closing) return;
    closing = true;
    error = why;
    try { t.close({ closeCode: 1000, reason: "" }); } catch { /* already closed */ }
    live?.cancel().catch(() => {}); // the live loop then ends and fires onclose
  };
  /** Delivers the whole messages in `chunk`; false once the wire is closing. */
  const deliver = (f: StreamFramer, chunk: Uint8Array): boolean => {
    let msgs: Uint8Array[];
    try {
      msgs = f.push(chunk);
    } catch (e) {
      if (!(e instanceof StreamFramerError)) throw e;
      stop(e.message);
      return false;
    }
    for (const m of msgs) {
      if (closing) return false;
      w.onmessage?.(m);
    }
    return !closing;
  };

  const readLive = async (r: ReadableStreamDefaultReader<Uint8Array>) => {
    const f = createStreamFramer("live", s2c);
    try {
      for (;;) {
        const { done, value } = await r.read();
        if (done || !deliver(f, value)) break;
      }
    } catch { /* the stream was reset or the session closed */ }
    // The live stream's end is the server's close (protocol §1): every message before it has been delivered.
    stop();
    end();
  };
  const readBulk = async (s: ReadableStream<Uint8Array>) => {
    const r = s.getReader();
    const f = createStreamFramer("bulk", s2c);
    try {
      for (;;) {
        const { done, value } = await r.read();
        if (closing) return;
        if (done) return stop("bulk stream ended");
        if (!deliver(f, value)) return;
      }
    } catch { /* a reset: the session is closing, and the live stream says so */ }
  };
  const acceptUni = async () => {
    const r = (t.incomingUnidirectionalStreams as ReadableStream<ReadableStream<Uint8Array>>).getReader();
    for (let n = 1; ; n++) {
      const { done, value } = await r.read();
      if (done || closing) return;
      if (n > MAX_INCOMING_UNI) return stop("too many streams");
      if (bulkAllowed) void readBulk(value);
      else waiting.push(value);
    }
  };

  const open = async () => {
    if (closing) return end();
    const bidi = await t.createBidirectionalStream();
    if (closing) return end();
    writers.set(0, Promise.resolve(bidi.writable.getWriter()));
    live = bidi.readable.getReader();
    liveDone = readLive(live);
    acceptUni().catch(() => {});
    opened = true;
    w.onopen?.();
  };
  t.ready.then(open).catch(() => { stop(); end(); });
  // A session that closes before the live stream ends (or before it opens) fires onclose after the live loop.
  t.closed.catch(() => {}).then(() => liveDone).then(end);

  const w: WtTransport = {
    transport: "webtransport",
    send(msg) {
      if (closing) return;
      if (!opened) throw new Error("jdv wt: not open");
      const ch = msg[0];
      const key = ch <= 3 ? 0 : ch === 4 || ch === 5 ? ch : -1;
      if (key < 0) throw new Error(`jdv wt: no stream for channel ${ch}`);
      let wr = writers.get(key);
      if (!wr) {
        wr = t.createUnidirectionalStream().then((s) => s.getWriter() as WritableStreamDefaultWriter<Uint8Array>);
        writers.set(key, wr);
      }
      buffered += msg.length;
      wr.then((x) => x.write(msg))
        .catch(() => stop())
        .finally(() => { buffered -= msg.length; });
    },
    get buffered() { return buffered; },
    close: () => stop(),
    allowBulk() {
      if (bulkAllowed) return;
      bulkAllowed = true;
      waiting.splice(0).forEach((s) => void readBulk(s));
    },
  };
  return w;
}
