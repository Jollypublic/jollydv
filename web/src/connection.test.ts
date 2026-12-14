// Mock-WebSocket tests for connection.ts.
import { test, type TestContext } from "node:test";
import assert from "node:assert/strict";
import { decode, encode, type Value } from "./cbor.ts";
import { FLAG_CBOR, HEADER_LEN, decodeHeader, encodeMessage, type Codec } from "./proto.ts";
import { Connection, RELOADED_KEY, TOKEN_KEY, codecList, exposeHook, revokeToken, signIn, savedToken } from "./connection.ts";
import type { TransportKind, Transport } from "./transport.ts";

const TOKEN = Buffer.alloc(32, 7).toString("base64url");
const T = { auth_ok: 2, welcome: 4, layout: 6, clock: 8, stats: 9, error: 0xe, bye: 0xf };

class MockWs {
  sent: Uint8Array[] = [];
  closed = false;
  binaryType = "";
  onopen?: () => void;
  onclose?: () => void;
  onmessage?: (e: { data: unknown }) => void;
  send(b: Uint8Array) { this.sent.push(b); }
  close() { this.closed = true; this.onclose?.(); }
  recv(type: number, v: Value) {
    const m = encodeMessage(0, type, encode(v), FLAG_CBOR);
    this.onmessage?.({ data: m.buffer.slice(m.byteOffset, m.byteOffset + m.byteLength) });
  }
  last() {
    const b = this.sent[this.sent.length - 1];
    const h = decodeHeader(b);
    return { type: h.message_type, flags: h.flags, body: decode(b.subarray(HEADER_LEN)) as any };
  }
}

function setup(codecs: Codec[] = ["vp9", "h264"]) {
  const ws = new MockWs();
  const store = new Map<string, string>();
  const storage = {
    getItem: (k: string) => store.get(k) ?? null,
    setItem: (k: string, v: string) => void store.set(k, v),
    removeItem: (k: string) => void store.delete(k),
  };
  let t = 1000;
  let url = "";
  const s = new Connection({
    url: "wss://desk.example:8443/ws", codecs, token: TOKEN, storage, maxResolution: [1920, 1080], now: () => t++,
    ws: (u) => ((url = u), ws as unknown as WebSocket),
  });
  return { ws, s, store, storage, url: () => url };
}

/** Drives the session to `active`. */
function connect(codecs?: Codec[]) {
  const c = setup(codecs);
  c.ws.onopen!();
  c.ws.recv(T.auth_ok, { user: "u", role: "owner", expires_in_ms: 1800000 });
  c.ws.recv(T.welcome, { protocol_version: 2, codecs: ["vp9"], default_codec: "vp9", extensions: {} });
  c.ws.recv(T.layout, { session_id: "a", kind: "virtual", monitors: [] });
  return c;
}

test("no_message_leaves_the_state_null", () => {
  const { s } = connect();
  assert.equal(s.consoleState, null);
});

test("console_state is kept, listened to, and a bad one is counted without ending the connection", () => {
  const seen: unknown[] = [];
  const ws = new MockWs();
  const storage = { getItem: () => null, setItem: () => {}, removeItem: () => {} };
  const s = new Connection({
    url: "wss://desk.example:8443/ws", codecs: ["vp9"], token: TOKEN, storage, maxResolution: [1920, 1080],
    ws: () => ws as unknown as WebSocket, onConsoleState: (c) => seen.push(c),
  });
  ws.onopen!();
  ws.recv(T.auth_ok, { user: "u", role: "owner", expires_in_ms: 1 });
  ws.recv(T.welcome, { protocol_version: 2, codecs: ["vp9"], default_codec: "vp9", extensions: {} });
  ws.recv(T.layout, { session_id: "a", kind: "virtual", monitors: [] });
  ws.recv(0xc, { desktop: "secure", capture: "ok", sas: "sent", more: 1 });
  assert.deepEqual(s.consoleState, { desktop: "secure", capture: "ok", sas: "sent" });
  ws.recv(0xc, { desktop: "future", capture: "ok" });
  assert.equal(s.consoleStateDrops, 1);
  assert.equal(s.state, "active");
  assert.deepEqual(s.consoleState, { desktop: "secure", capture: "ok", sas: "sent" });
  assert.equal(seen.length, 1);
});

test("welcome.clipboard is recorded; off only when it is the boolean false", () => {
  for (const [v, want] of [[false, false], [true, true], [undefined, true], ["no", true], [0, true]] as const) {
    const { ws, s } = setup();
    ws.onopen!();
    ws.recv(T.auth_ok, { user: "u", role: "owner", expires_in_ms: 1 });
    ws.recv(T.welcome, { protocol_version: 2, codecs: ["vp9"], default_codec: "vp9", extensions: {}, ...(v === undefined ? {} : { clipboard: v }) });
    assert.equal(s.clipboard, want, String(v));
  }
});

test("the whole sequence: binary auth, hello, session_select, layout, stats, clock and the hook", () => {
  const { ws, s, storage, url } = setup();
  assert.equal(url(), "wss://desk.example:8443/ws"); // no token in the URL
  assert.equal(savedToken(storage), TOKEN);
  assert.equal(s.state, "connecting");
  ws.onopen!();
  const auth = ws.sent[0];
  const h = decodeHeader(auth);
  assert.deepEqual([h.channel, h.message_type, h.flags, h.length], [0, 1, 0, 32]);
  assert.deepEqual([...auth.subarray(HEADER_LEN)], Array(32).fill(7));
  assert.equal(s.state, "authenticating");

  ws.recv(T.auth_ok, { user: "u", role: "owner", expires_in_ms: 1800000 });
  assert.equal(s.state, "negotiating");
  const hello = ws.last();
  assert.deepEqual([hello.type, hello.flags], [3, FLAG_CBOR]);
  assert.deepEqual(hello.body, { protocol_version: 2, codecs: ["vp9", "h264"], max_resolution: [1920, 1080], transport: ["websocket"], extensions: {} });

  ws.recv(T.welcome, { protocol_version: 2, codecs: ["vp9", "h264"], default_codec: "vp9", extensions: {} });
  assert.equal(s.codec, "vp9");
  assert.equal(s.state, "selecting");
  assert.deepEqual([ws.last().type, ws.last().body], [5, { role: "owner" }]);

  ws.recv(T.layout, { session_id: "a", kind: "virtual", monitors: [] });
  assert.equal(s.state, "active");
  ws.recv(T.stats, { fps: 30, codec: "vp9" });
  ws.recv(0x00ee, {}); // an unknown channel-0 type is skipped
  ws.recv(T.clock, { seq: 3, t1_us: 55 });
  const c = ws.last();
  assert.deepEqual([c.type, c.body.seq, c.body.t1_us], [8, 3, 55]);
  assert.ok(c.body.t3_us > c.body.t2_us);

  const g = {};
  exposeHook(s, g);
  assert.deepEqual((g as any).__jdv, {
    state: "active", codec: "vp9", stats: { fps: 30, codec: "vp9" }, notice: "", frames: 0, tiles: 0,
  });
  exposeHook(s, g, () => ({ frames: 3, tiles: 5 })); // the page's painted frames and drawn tiles
  assert.deepEqual([(g as any).__jdv.frames, (g as any).__jdv.tiles], [3, 5]);
  assert.equal(ws.closed, false);
});

test("bye superseded shows the notice, drops the token and closes", () => {
  const { ws, s, store } = connect();
  ws.recv(T.bye, { reason: "superseded" });
  assert.equal(s.state, "superseded");
  assert.match(s.notice, /superseded/);
  assert.ok(ws.closed);
  assert.equal(store.has(TOKEN_KEY), false);
});

test("a protocol_version refusal reloads once, a second one shows the error, and a welcome clears the mark", () => {
  const store = new Map<string, string>();
  const storage = {
    getItem: (k: string) => store.get(k) ?? null,
    setItem: (k: string, v: string) => void store.set(k, v),
    removeItem: (k: string) => void store.delete(k),
  };
  let reloads = 0;
  const negotiating = () => {
    const ws = new MockWs();
    const s = new Connection({
      url: "wss://desk.example:8443/ws", codecs: ["vp9"], token: TOKEN, storage, maxResolution: [1920, 1080],
      ws: () => ws as unknown as WebSocket, reload: () => void reloads++,
    });
    ws.onopen!();
    ws.recv(T.auth_ok, { user: "u", role: "owner", expires_in_ms: 1 });
    return { ws, s };
  };
  const refusal = { code: "unsupported", detail: "protocol_version" };
  const first = negotiating();
  first.ws.recv(T.error, refusal);
  assert.deepEqual([reloads, first.ws.closed, store.get(RELOADED_KEY)], [1, true, "1"]);
  const second = negotiating();
  second.ws.recv(T.error, refusal);
  assert.deepEqual([reloads, second.s.state, second.s.notice], [1, "error", "error: unsupported (protocol_version)"]);
  negotiating().ws.recv(T.welcome, { protocol_version: 2, codecs: ["vp9"], default_codec: "vp9", extensions: {} });
  assert.equal(store.has(RELOADED_KEY), false);
});

test("error auth_failed drops the token; another error keeps it; both close", () => {
  const a = setup();
  a.ws.onopen!();
  a.ws.recv(T.error, { code: "auth_failed" });
  assert.deepEqual([a.s.state, a.ws.closed, a.store.has(TOKEN_KEY)], ["error", true, false]);
  assert.match(a.s.notice, /auth_failed/);

  const b = setup(["h264"]);
  b.ws.onopen!();
  b.ws.recv(T.auth_ok, { user: "u", role: "owner", expires_in_ms: 1 });
  b.ws.recv(T.error, { code: "unsupported", detail: "no common codec" });
  assert.deepEqual([b.s.state, b.ws.closed, b.store.has(TOKEN_KEY)], ["error", true, true]);
  assert.match(b.s.notice, /unsupported \(no common codec\)/);
});

test("bye sign_out and expired drop the token; malformed input and a plain close end the session", () => {
  for (const reason of ["sign_out", "expired", "ended"]) {
    const c = connect();
    c.ws.recv(T.bye, { reason });
    assert.deepEqual([c.s.state, c.ws.closed, c.store.has(TOKEN_KEY)], ["closed", true, false]);
  }
  const bad = connect();
  bad.ws.onmessage!({ data: new ArrayBuffer(3) });
  assert.deepEqual([bad.s.state, bad.ws.closed], ["error", true]);
  const text = connect();
  text.ws.onmessage!({ data: "hi" });
  assert.equal(text.s.state, "error");
  const notMap = connect();
  notMap.ws.recv(T.stats, [1]);
  assert.equal(notMap.s.state, "error");
  const plain = connect();
  plain.ws.onclose!();
  assert.equal(plain.s.state, "closed");
});

test("bye ended is final: token removed, closed with notice", () => {
  const c = connect();
  c.ws.recv(T.bye, { reason: "ended" });
  assert.deepEqual([c.s.state, c.s.notice, c.store.has(TOKEN_KEY)], ["closed", "disconnected: ended", false]);
});

/** A session driven to `state` (every state a Sign out click can meet, and the ends). */
const inState: Record<string, () => ReturnType<typeof setup>> = {
  connecting: () => setup(),
  authenticating: () => { const c = setup(); c.ws.onopen!(); return c; },
  negotiating: () => { const c = inState.authenticating(); c.ws.recv(T.auth_ok, { user: "u", role: "owner", expires_in_ms: 1 }); return c; },
  selecting: () => { const c = inState.negotiating(); c.ws.recv(T.welcome, { protocol_version: 2, codecs: ["vp9"], default_codec: "vp9", extensions: {} }); return c; },
  active: () => connect(),
  superseded: () => { const c = connect(); c.ws.recv(T.bye, { reason: "superseded" }); return c; },
  closed: () => { const c = connect(); c.ws.onclose!(); return c; },
  error: () => { const c = inState.negotiating(); c.ws.recv(T.error, { code: "unsupported" }); return c; },
};

test("signOut sends bye sign_out on its socket after auth_ok, never before or after the end; the token goes in every state", () => {
  for (const [state, make] of Object.entries(inState)) {
    const c = make();
    assert.equal(c.s.state, state);
    const sent = c.ws.sent.length;
    const authed = ["negotiating", "selecting", "active"].includes(state);
    assert.equal(c.s.signOut(), authed, state);
    assert.equal(c.ws.sent.length, sent + (authed ? 1 : 0), state);
    if (authed) assert.deepEqual([c.ws.last().type, c.ws.last().flags, c.ws.last().body], [T.bye, FLAG_CBOR, { reason: "sign_out" }]);
    assert.deepEqual([c.s.notice, c.ws.closed, c.store.has(TOKEN_KEY)], ["signed out", true, false], state);
  }
});

test("signOut is true only with nothing buffered and a message within 3000 ms; the bye is always sent", () => {
  for (const [buffered, ago, want] of [[0, 100, true], [1, 100, false], [0, 3001, false]] as const) {
    const fake = new FakeTransport("websocket");
    let t = 0;
    const s = new Connection({
      url: "wss://x/ws", codecs: ["vp9"], token: TOKEN, storage: { getItem: () => null, setItem() {}, removeItem() {} },
      maxResolution: [1, 1], ws: () => { throw new Error("no socket"); }, createTransport: () => fake, now: () => t,
    });
    fake.onopen!();
    fake.recv(T.auth_ok, { user: "u", role: "owner", expires_in_ms: 1 });
    fake.recv(T.welcome, { protocol_version: 2, codecs: ["vp9"], default_codec: "vp9", extensions: {} });
    fake.recv(T.layout, { session_id: "a", kind: "virtual", monitors: [] });
    assert.equal(s.state, "active");
    t += ago * 1000;
    fake.buffered = buffered;
    const sent = fake.sent.length;
    assert.equal(s.signOut(), want, `${buffered} ${ago}`);
    assert.deepEqual([fake.sent.length, decodeHeader(fake.sent[sent]).message_type], [sent + 1, T.bye]);
  }
});

test("signOut whose send throws leaves no stored token and returns false", () => {
  const c = connect();
  c.ws.send = () => { throw new Error("send failed"); };
  assert.equal(c.s.signOut(), false);
  assert.deepEqual([c.store.has(TOKEN_KEY), c.ws.closed], [false, true]);
});

test("revokeToken with a ws factory that throws resolves false", async () => {
  const ok = await revokeToken({ url: "wss://desk.example/ws", token: TOKEN, ws: () => { throw new Error("no socket"); } });
  assert.equal(ok, false);
});

/** revokeToken on a mock socket: the messages it sent (header and body) and its result, once settled. */
function revoking(t: TestContext) {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const ws = new MockWs();
  let url = "";
  let result: boolean | undefined;
  const p = revokeToken({ url: "wss://desk.example/ws", token: TOKEN, ws: (u) => ((url = u), ws as unknown as WebSocket) });
  void p.then((v) => (result = v));
  const sent = () => ws.sent.map((b) => {
    const h = decodeHeader(b);
    const body = b.subarray(HEADER_LEN);
    return [h.channel, h.message_type, h.flags, h.flags & FLAG_CBOR ? decode(body) : [...body]];
  });
  return { ws, url: () => url, result: async () => (await flush(), result), sent };
}
const flush = () => new Promise((r) => setImmediate(r));
const AUTH = [0, 1, 0, Array(32).fill(7)];

test("revokeToken sends auth on open and bye sign_out on auth_ok, then closes: true, and no hello", async (t) => {
  const r = revoking(t);
  assert.equal(r.url(), "wss://desk.example/ws");
  assert.deepEqual(r.sent(), []);
  r.ws.onopen!();
  assert.deepEqual(r.sent(), [AUTH]);
  assert.equal(await r.result(), undefined);
  r.ws.recv(T.auth_ok, { user: "u", role: "owner", expires_in_ms: 1 });
  assert.deepEqual(r.sent(), [AUTH, [0, T.bye, FLAG_CBOR, { reason: "sign_out" }]]);
  assert.deepEqual([r.ws.closed, await r.result()], [true, true]);
});

for (const [why, after] of [
  ["an error", (ws: MockWs) => ws.recv(T.error, { code: "auth_failed" })],
  ["a bye", (ws: MockWs) => ws.recv(T.bye, { reason: "busy" })],
  ["a close before auth_ok", (ws: MockWs) => ws.close()],
] as const) {
  test(`revokeToken gives up on ${why}: false, only auth sent, closed`, async (t) => {
    const r = revoking(t);
    r.ws.onopen!();
    after(r.ws);
    assert.deepEqual([r.sent(), r.ws.closed, await r.result()], [[AUTH], true, false]);
    r.ws.recv(T.auth_ok, { user: "u", role: "owner", expires_in_ms: 1 }); // too late: nothing more is sent
    assert.deepEqual(r.sent(), [AUTH]);
  });
}

test("revokeToken gives up after 3 s with no auth_ok: false, closed, nothing more sent", async (t) => {
  const r = revoking(t);
  r.ws.onopen!();
  t.mock.timers.tick(2999);
  assert.deepEqual([r.ws.closed, await r.result()], [false, undefined]);
  t.mock.timers.tick(1);
  assert.deepEqual([r.sent(), r.ws.closed, await r.result()], [[AUTH], true, false]);
  r.ws.recv(T.auth_ok, { user: "u", role: "owner", expires_in_ms: 1 });
  assert.deepEqual(r.sent(), [AUTH]);
});

test("revokeToken whose socket never opens gives up at 3000 ms: false, closed, nothing sent", async (t) => {
  const r = revoking(t);
  t.mock.timers.tick(2999);
  assert.deepEqual([r.ws.closed, await r.result()], [false, undefined]);
  t.mock.timers.tick(1);
  assert.deepEqual([r.sent(), r.ws.closed, await r.result()], [[], true, false]);
});

for (const [why, send] of [
  ["a text frame", (ws: MockWs) => ws.onmessage!({ data: "hello" })],
  ["a malformed binary message", (ws: MockWs) => ws.onmessage!({ data: new Uint8Array([1, 2, 3]).buffer })],
  ["a message of another type", (ws: MockWs) => ws.recv(T.stats, { a: 1 })],
] as const) {
  test(`revokeToken gives up on ${why} before auth_ok: false, only auth sent, closed`, async (t) => {
    const r = revoking(t);
    r.ws.onopen!();
    send(r.ws);
    assert.deepEqual([r.sent(), r.ws.closed, await r.result()], [[AUTH], true, false]);
  });
}

test("onRaw sees every message in order, even malformed ones; sendRaw writes the bytes unchanged", () => {
  const ws = new MockWs();
  const store = new Map<string, string>();
  const storage = { getItem: (k: string) => store.get(k) ?? null, setItem: (k: string, v: string) => void store.set(k, v), removeItem: (k: string) => void store.delete(k) };
  const raw: Uint8Array[] = [];
  const s = new Connection({
    url: "wss://x/ws", codecs: ["vp9"], token: TOKEN, storage, maxResolution: [1, 1],
    ws: () => ws as unknown as WebSocket, onRaw: (m) => raw.push(m),
  });
  ws.onopen!();
  ws.recv(T.auth_ok, { user: "u", role: "owner", expires_in_ms: 1 });
  ws.recv(T.stats, { a: 1 });
  ws.onmessage!({ data: new Uint8Array([1, 2, 3]).buffer }); // malformed: still tapped
  assert.equal(raw.length, 3);
  assert.equal(decodeHeader(raw[0]).message_type, T.auth_ok);
  assert.equal(decodeHeader(raw[1]).message_type, T.stats);
  assert.deepEqual([...raw[2]], [1, 2, 3]);
  const before = ws.sent.length;
  const bytes = new Uint8Array([9, 8, 7, 6]);
  s.sendRaw(bytes);
  assert.equal(ws.sent.length, before + 1);
  assert.deepEqual([...ws.sent[before]], [9, 8, 7, 6]);
});

/** A fake transport: records what the connection sends and lets the test drive its events. */
class FakeTransport implements Transport {
  sent: Uint8Array[] = [];
  closed = false;
  buffered = 0;
  onopen?: () => void;
  onmessage?: (msg: Uint8Array) => void;
  onclose?: (error?: string) => void;
  readonly transport: TransportKind;
  constructor(transport: TransportKind) { this.transport = transport; }
  send(msg: Uint8Array) { this.sent.push(msg); }
  close() { this.closed = true; this.onclose?.(); }
  recv(type: number, v: Value) { this.onmessage?.(encodeMessage(0, type, encode(v), FLAG_CBOR)); }
}

function onTransport(transport: TransportKind) {
  const fake = new FakeTransport(transport);
  const storage = { getItem: () => null, setItem: () => {}, removeItem: () => {} };
  const s = new Connection({
    url: "wss://x/ws", codecs: ["vp9"], token: TOKEN, storage, maxResolution: [1, 1],
    ws: () => { throw new Error("the fake transport is used, not a socket"); }, createTransport: () => fake,
  });
  return { fake, s };
}

test("hello_names_the_wire", () => {
  assert.equal(setup().s.transportKind, "websocket");
  for (const transport of ["websocket", "webtransport"] as const) {
    const { fake, s } = onTransport(transport);
    assert.equal(s.transportKind, transport);
    fake.onopen!();
    fake.recv(T.auth_ok, { user: "u", role: "owner", expires_in_ms: 1 });
    const hello = fake.sent[1];
    assert.equal(decodeHeader(hello).message_type, 3);
    assert.deepEqual((decode(hello.subarray(HEADER_LEN)) as any).transport, [transport]);
  }
});

test("a_custom_wire_is_used", async () => {
  const { fake, s } = onTransport("webtransport");
  fake.onopen!();
  assert.equal(s.state, "authenticating");
  assert.deepEqual([decodeHeader(fake.sent[0]).message_type, fake.sent[0].length - HEADER_LEN], [1, 32]);
  fake.recv(T.auth_ok, { user: "u", role: "owner", expires_in_ms: 1 });
  fake.recv(T.welcome, { protocol_version: 2, codecs: ["vp9"], default_codec: "vp9", extensions: {} });
  fake.recv(T.layout, { session_id: "a", kind: "virtual", monitors: [] });
  assert.deepEqual([s.state, s.codec], ["active", "vp9"]);
  fake.buffered = 42;
  assert.equal(s.bufferedAmount, 42);
  s.sendRaw(new Uint8Array([9, 8]));
  assert.deepEqual([...fake.sent[fake.sent.length - 1]], [9, 8]);
  fake.onclose!("framer error");
  assert.deepEqual([s.state, s.notice], ["error", "framer error"]);
  s.close();
  assert.equal(fake.closed, true);

  const r = new FakeTransport("webtransport");
  const p = revokeToken({ url: "wss://x/ws", token: TOKEN, ws: () => { throw new Error("unused"); }, createTransport: () => r });
  r.onopen!();
  r.recv(T.auth_ok, { user: "u", role: "owner", expires_in_ms: 1 });
  assert.equal(await p, true);
  assert.deepEqual([r.sent.map((b) => decodeHeader(b).message_type), r.closed], [[1, T.bye], true]);
});

test("?codec= restricts the probe's list and keeps its order", () => {
  assert.deepEqual(codecList(["vp9", "h264"], "?codec=h264"), ["h264"]);
  assert.deepEqual(codecList(["vp9", "h264"], "?codec=vp8"), []);
  assert.deepEqual(codecList(["vp9", "h264"], ""), ["vp9", "h264"]);
  const { ws } = setup(codecList(["vp9", "h264"], "?codec=h264"));
  ws.onopen!();
  ws.recv(T.auth_ok, { user: "u", role: "owner", expires_in_ms: 1 });
  assert.deepEqual(ws.last().body.codecs, ["h264"]);
});

test("signIn posts JSON to /sign-in and returns the token; a failure throws", async () => {
  let seen: any;
  const ok = (async (u: string, init: any) => ((seen = [u, init]), { ok: true, json: async () => ({ token: "tok" }) })) as any;
  assert.equal(await signIn("u", "p", ok), "tok");
  assert.equal(seen[0], "/sign-in");
  assert.equal(seen[1].method, "POST");
  assert.deepEqual(JSON.parse(seen[1].body), { user: "u", password: "p" });
  await assert.rejects(signIn("u", "p", (async () => ({ ok: false, status: 401 })) as any), /sign-in failed/);
  await assert.rejects(signIn("u", "p", (async () => ({ ok: false, status: 429 })) as any), /too many/);
});
