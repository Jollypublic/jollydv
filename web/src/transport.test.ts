import { test } from "node:test";
import assert from "node:assert/strict";
import { createWebSocketTransport } from "./transport.ts";

class MockWs {
  sent: Uint8Array[] = [];
  closed = false;
  binaryType = "";
  bufferedAmount = 0;
  onopen?: () => void;
  onclose?: () => void;
  onmessage?: (e: { data: unknown }) => void;
  send(b: Uint8Array) { this.sent.push(b); }
  close() { this.closed = true; this.onclose?.(); }
}

function setup() {
  const ws = new MockWs();
  let url = "";
  const w = createWebSocketTransport("wss://desk.example/ws", (u) => ((url = u), ws as unknown as WebSocket));
  const got: Uint8Array[] = [];
  const events: string[] = [];
  w.onopen = () => events.push("open");
  w.onmessage = (m) => got.push(m);
  w.onclose = (error) => events.push(`close:${error ?? ""}`);
  return { ws, w, got, events, url: () => url };
}

test("ws_wire_passes_messages_and_buffered", () => {
  const { ws, w, got, events, url } = setup();
  assert.deepEqual([url(), ws.binaryType, w.transport], ["wss://desk.example/ws", "arraybuffer", "websocket"]);
  ws.onopen!();
  assert.deepEqual(events, ["open"]);
  w.send(new Uint8Array([1, 2, 3]));
  assert.deepEqual(ws.sent.map((b) => [...b]), [[1, 2, 3]]);
  ws.onmessage!({ data: new Uint8Array([4, 5]).buffer });
  assert.equal(got.length, 1);
  assert.ok(got[0] instanceof Uint8Array);
  assert.deepEqual([...got[0]], [4, 5]);
  assert.equal(w.buffered, 0);
  ws.bufferedAmount = 77;
  assert.equal(w.buffered, 77);
  w.close();
  assert.deepEqual([ws.closed, events], [true, ["open", "close:"]]);
});

test("text_message_closes", () => {
  const { ws, got, events } = setup();
  ws.onopen!();
  ws.onmessage!({ data: "hi" });
  assert.deepEqual([ws.closed, got.length, events], [true, 0, ["open", "close:text message"]]);
});
