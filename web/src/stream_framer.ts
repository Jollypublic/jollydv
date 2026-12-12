// The browser's stream framer: whole messages out of the
// bytes of one WebTransport stream from the server. Pure. Mirrors jdv-proto's StreamFramer in the
// server-to-client direction and passes its shared vectors (stream_framing.json).
import { HEADER_LEN } from "./proto.ts";

export type FramerErrorCode = "bad_channel" | "too_large";

export class FramerError extends Error {
  code: FramerErrorCode;
  constructor(code: FramerErrorCode) { super(`jdv framer: ${code}`); this.code = code; }
}

export interface Framer {
  /** Takes the next bytes; returns the messages (header and body) now complete. Throws FramerError. */
  push(bytes: Uint8Array): Uint8Array[];
}

/**
 * `live`: channels 0 to 2 and 7 (audio) in any mix (what a server sends on the live stream). `bulk`: the first
 * message's channel, 4 or 5, and no other after it. `maxBody` gives a channel's server-to-client
 * limit (proto.ts's `maxBody(channel, "s2c")`); a header over it throws before any body byte is kept.
 * Holds at most one header and one body; after a throw every push throws the same error.
 */
export function createFramer(mode: "live" | "bulk", maxBody: (channel: number) => number | undefined): Framer {
  const head = new Uint8Array(HEADER_LEN);
  let headLen = 0;
  let msg: Uint8Array | undefined; // header and body of the message being filled
  let filled = 0;
  let bound: number | undefined;
  let failed: FramerError | undefined;

  const fail = (code: FramerErrorCode): never => { throw (failed = new FramerError(code)); };
  const check = (): Uint8Array => {
    const channel = head[0];
    const length = new DataView(head.buffer).getUint32(4, true);
    const ok = mode === "live" ? channel <= 2 || channel === 7 : bound === undefined ? channel === 4 || channel === 5 : channel === bound;
    const limit = ok ? maxBody(channel) : undefined;
    if (limit === undefined) fail("bad_channel");
    if (length > limit!) fail("too_large");
    if (mode === "bulk") bound = channel;
    const m = new Uint8Array(HEADER_LEN + length);
    m.set(head);
    return m;
  };

  return {
    push(bytes) {
      if (failed) throw failed;
      const out: Uint8Array[] = [];
      let i = 0;
      for (;;) {
        if (!msg) {
          const n = Math.min(HEADER_LEN - headLen, bytes.length - i);
          head.set(bytes.subarray(i, i + n), headLen);
          headLen += n;
          i += n;
          if (headLen < HEADER_LEN) return out;
          msg = check();
          filled = HEADER_LEN;
          headLen = 0;
        }
        const n = Math.min(msg.length - filled, bytes.length - i);
        msg.set(bytes.subarray(i, i + n), filled);
        filled += n;
        i += n;
        if (filled < msg.length) return out;
        out.push(msg);
        msg = undefined;
      }
    },
  };
}
