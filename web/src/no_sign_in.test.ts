// Unit tests for the pure helpers in no_sign_in.ts.
import { test } from "node:test";
import assert from "node:assert/strict";
import { wsUrl, ackFor, pickCodec } from "./no_sign_in.ts";
import * as p from "./proto.ts";
import { MESSAGE_TYPE } from "./protocol_constants.ts";

test("pickCodec: first probed codec, or the ?codec= override if it was probed", () => {
  assert.equal(pickCodec(["h264", "vp9", "vp8"], ""), "h264");
  assert.equal(pickCodec(["h264", "vp9", "vp8"], "?codec=vp9"), "vp9");
  assert.equal(pickCodec(["vp9", "h264"], "?codec=h264"), "h264");
  assert.equal(pickCodec(["vp9", "vp8"], "?codec=h264"), undefined); // unprobed: "no usable video codec"
});

test("wsUrl uses the page host, port 8443 and the codec choice", () => {
  assert.equal(wsUrl("desk.example", "vp9"), "wss://desk.example:8443/ws?codec=vp9");
  assert.equal(wsUrl("::1", "h264"), "wss://[::1]:8443/ws?codec=h264");
});

test("ackFor builds a frame_ack message on the control channel", () => {
  const msg = ackFor(7n, 99n);
  const h = p.decodeHeader(msg);
  assert.equal(h.channel, 0);
  assert.equal(h.message_type, MESSAGE_TYPE.frame_ack);
  assert.equal(p.validateHeader(h, "c2s")?.name, "frame_ack");
  assert.deepEqual(p.decodeFrameAck(msg.subarray(p.HEADER_LEN)), { frameSeq: 7n, decodedUs: 99n });
});
