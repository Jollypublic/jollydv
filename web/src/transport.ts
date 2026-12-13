// The transport under `Connection`: send a message, the bytes not yet written, message and
// close events, close. `createWebSocketTransport` wraps a `WebSocket` with the behaviour connection.ts had before the transport existed.

/** The transport's name, as `hello.transport` and the stats overlay give it. */
export type TransportKind = "websocket" | "webtransport";

export interface Transport {
  readonly transport: TransportKind;
  /** Writes one whole protocol message. */
  send(msg: Uint8Array): void;
  /** Bytes sent but not yet on the wire. */
  readonly buffered: number;
  close(): void;
  onopen?: () => void;
  /** One whole protocol message. */
  onmessage?: (msg: Uint8Array) => void;
  /** Fired once the wire is closed; `error` is set when the wire closed itself on bad input. */
  onclose?: (error?: string) => void;
}

/** A `WebSocket` transport: binary messages only (a text message closes it), `bufferedAmount` as `buffered`. */
export function createWebSocketTransport(url: string, make: (url: string) => WebSocket = (u) => new WebSocket(u)): Transport {
  const ws = make(url);
  ws.binaryType = "arraybuffer";
  let error: string | undefined;
  const w: Transport = {
    transport: "websocket",
    send: (msg) => ws.send(msg as Uint8Array<ArrayBuffer>),
    get buffered() { return ws.bufferedAmount; },
    close: () => ws.close(),
  };
  ws.onopen = () => w.onopen?.();
  ws.onclose = () => w.onclose?.(error);
  ws.onmessage = (ev) => {
    if (!(ev.data instanceof ArrayBuffer)) {
      error = "text message";
      return ws.close();
    }
    w.onmessage?.(new Uint8Array(ev.data));
  };
  return w;
}
