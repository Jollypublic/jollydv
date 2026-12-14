// Resize: a debounced `resize` message when the window's size changes (spec/protocol.md §4).
import { encode } from "./cbor.ts";
import { FLAG_CBOR, encodeMessage } from "./proto.ts";
import { CHANNEL, MESSAGE_TYPE } from "./protocol_constants.ts";

export const RESIZE_DEBOUNCE_MS = 300;

type SetTimer = (fn: () => void, ms: number) => unknown;

/** Sends `resize` once the window has been still for 300 ms; a newer request replaces a pending one. */
export function createResizer(
  send: (m: Uint8Array) => void,
  set: SetTimer = (fn, ms) => setTimeout(fn, ms),
  clear: (id: unknown) => void = (id) => clearTimeout(id as ReturnType<typeof setTimeout>),
) {
  let timer: unknown;
  return {
    request(monitor_id: number, w: number, h: number) {
      if (timer !== undefined) clear(timer);
      timer = set(() => {
        timer = undefined;
        send(encodeMessage(CHANNEL.control, MESSAGE_TYPE.resize, encode({ monitor_id, w: Math.round(w), h: Math.round(h) }), FLAG_CBOR));
      }, RESIZE_DEBOUNCE_MS);
    },
  };
}
