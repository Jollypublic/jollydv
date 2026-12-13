// jdv browser client, no-sign-in page: canvas, codec probe, WebSocket, WebCodecs
// VideoDecoder, paint, and a frame_ack per decoded frame. No sign-in and no sessions on this page.
import {
  decodeVideoFrame, decoderConfig, encodeFrameAck, encodeMessage, parseMessage, probeCodecs,
  type Codec,
} from "./proto.ts";
import { codecList } from "./connection.ts";
import { TileLayer, offscreenSurface, tileAckMessage } from "./tiles.ts";
import { CHANNEL, MESSAGE_TYPE } from "./protocol_constants.ts";

/** The page's codec: the first probed one, or `?codec=`'s if probed; undefined if none. */
export const pickCodec = (probed: readonly Codec[], search: string): Codec | undefined => codecList(probed, search)[0];

export const wsUrl = (host: string, codec: Codec): string =>
  `wss://${host.includes(":") && !host.startsWith("[") ? `[${host}]` : host}:8443/ws?codec=${codec}`;

/** A ready-to-send frame_ack (control channel, client → server). */
export const ackFor = (frameSeq: bigint, decodedUs: bigint): Uint8Array =>
  encodeMessage(CHANNEL.control, MESSAGE_TYPE.frame_ack, encodeFrameAck({ frameSeq, decodedUs }));

const nowUs = () => BigInt(Math.round(performance.now() * 1000));

async function start(app: HTMLElement, status: (s: string) => void) {
  const canvas = document.createElement("canvas");
  app.replaceChildren(canvas);
  const ctx = canvas.getContext("2d");
  if (!ctx) return status("jdv: no 2d canvas");

  const codec = pickCodec(await probeCodecs(), location.search);
  if (!codec) return status("jdv: no usable video codec in this browser");

  const ws = new WebSocket(wsUrl(location.hostname, codec));
  ws.binaryType = "arraybuffer";
  // The tile overlay also keeps each queued frame's facts by chunk timestamp, so a decoded frame is acked with
  // its own seq and the overlay rule only ever sees frames that were decoded (§5).
  const tiles = new TileLayer({
    surface: (_m, w, h) => offscreenSurface(ctx, w, h),
    ack: (seq) => ws.readyState === WebSocket.OPEN && ws.send(tileAckMessage(seq, nowUs()) as Uint8Array<ArrayBuffer>),
  });
  let decoder: VideoDecoder | undefined;
  let needKey = true;

  const newDecoder = () => {
    decoder = new VideoDecoder({
      output: (f) => {
        if (canvas.width !== f.displayWidth || canvas.height !== f.displayHeight) {
          [canvas.width, canvas.height] = [f.displayWidth, f.displayHeight];
        }
        ctx.drawImage(f, 0, 0);
        const seq = tiles.decoded(f.timestamp, f.displayWidth, f.displayHeight);
        tiles.composite(); // the overlay stays above the video
        f.close();
        if (seq !== undefined && ws.readyState === WebSocket.OPEN) ws.send(ackFor(seq, nowUs()) as Uint8Array<ArrayBuffer>);
      },
      error: (e) => {
        status(`jdv: decoder error: ${e.message}`);
        tiles.reset();
        needKey = true; // wait for the next keyframe on a fresh decoder
        newDecoder();
      },
    });
    decoder.configure(decoderConfig(codec)); // the first decoder and each one after a decoder error
  };
  newDecoder();

  ws.onopen = () => status("");
  ws.onclose = () => status("jdv: disconnected");
  ws.onmessage = (ev) => {
    if (!(ev.data instanceof ArrayBuffer)) return;
    try {
      const { info, body } = parseMessage(new Uint8Array(ev.data));
      if (info?.name === "tile") {
        tiles.onTile(body); // painted and acked if drawn, else dropped unacked; a malformed one throws
        return;
      }
      if (info?.name !== "video_frame") return;
      const v = decodeVideoFrame(body);
      if (v.codec !== codec || !decoder || decoder.state !== "configured") return;
      if (needKey && !v.keyframe) return;
      needKey = false;
      // Timestamps must be unique per chunk; frame_seq is monotonic, so use it (µs units are nominal).
      const ts = tiles.queued(v);
      decoder.decode(new EncodedVideoChunk({
        type: v.keyframe ? "key" : "delta", timestamp: ts, data: v.payload,
      }));
    } catch (e) {
      status(`jdv: ${(e as Error).message}`);
      ws.close();
    }
  };
}

const app = typeof document === "undefined" ? null : document.querySelector<HTMLDivElement>("#app");
if (app) {
  const msg = document.createElement("div");
  document.body.append(msg);
  void start(app, (s) => (msg.textContent = s)).catch((e) => (msg.textContent = `jdv: ${e}`));
}
