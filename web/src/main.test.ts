// Tests for the page with a fake DOM, socket, fetch and decoder: no globals.
import assert from "node:assert/strict";
import { test, type TestContext } from "node:test";
import { decode, encode, type Value } from "./cbor.ts";
import {
  FLAG_CBOR, decodeHeader, encodeMessage, type AudioBody,
  type Codec,
} from "./proto.ts";
import { OTHER_DESKTOP_TEXT, REASON_TEXT } from "./console_state.ts";
import { ENDED_KEY, HIDDEN_KEY, RELOAD_MS, mount, type MountEnv, type PageEnv } from "./main.ts";
import { MESSAGE_TYPE } from "./protocol_constants.ts";

const TOKEN = Buffer.alloc(32, 7).toString("base64url");
const T = { auth_ok: 2, welcome: 4, layout: 6, stats: 9, bye: 0xf };

class El {
  children: El[] = [];
  style: Record<string, string> = {};
  textContent = "";
  value = "";
  width = 0;
  height = 0;
  onsubmit?: (e: { preventDefault(): void }) => void;
  onclick?: () => void;
  type = "";
  tag: string;
  constructor(tag: string) { this.tag = tag; }
  append(...c: El[]) { this.children.push(...c); }
  replaceChildren(...c: El[]) { this.children = c; }
  name = "";
  className = "";
  title = "";
  disabled = false;
  attrs: Record<string, string> = {};
  setAttribute(k: string, v: string) { this.attrs[k] = v; }
  removeAttribute(k: string) { delete this.attrs[k]; }
  addEventListener() {}
  contains(n: El | null): boolean { return n === this || this.children.some((c) => c.contains(n)); }
  befores: El[] = []; // what toolbar.add put before this one
  before(...c: El[]) { this.befores.push(...c); }
  find(name: string): El | undefined {
    return this.name === name ? this : this.children.map((c) => c.find(name)).find((c) => c);
  }
  getContext() { return { drawImage() {} }; }
}

class Ws {
  sent: number[] = []; // the types of the messages sent
  msgs: Uint8Array[] = [];
  closed = false;
  binaryType = "";
  onopen?: () => void;
  onclose?: () => void;
  onmessage?: (e: { data: unknown }) => void;
  failSend = false;
  send(b: Uint8Array) {
    if (this.failSend) throw new Error("send failed");
    this.sent.push(decodeHeader(b).message_type);
    this.msgs.push(b);
  }
  close() { if (!this.closed) (this.closed = true), this.onclose?.(); }
  recv(m: Uint8Array) { this.onmessage?.({ data: m.slice().buffer }); }
  cbor(type: number, v: Value) { this.recv(encodeMessage(0, type, encode(v), FLAG_CBOR)); }
  /** Drives the session to `active`: auth, welcome with `codec` (and `more`), layout. */
  up(codec = "vp9", more: { [k: string]: Value } = {}) {
    this.onopen!();
    this.cbor(T.auth_ok, { user: "u", role: "owner", expires_in_ms: 1800000 });
    this.cbor(T.welcome, { protocol_version: 2, codecs: [codec], default_codec: codec, extensions: {}, ...more });
    this.cbor(T.layout, { session_id: "a", kind: "virtual", monitors: [] });
  }
}

/** A video_frame with no regions and one payload byte; codec id 2 is vp9. */
const video = (seq: number, key: boolean) => {
  const b = new Uint8Array(23);
  new DataView(b.buffer).setBigUint64(0, BigInt(seq), true);
  [b[18], b[19]] = [2, key ? 1 : 0];
  return encodeMessage(1, MESSAGE_TYPE.video_frame, b);
};
/** A 1×1 tile, tile_seq 1 over frame_seq 2, as a raw-block zstd frame. */
const tile = encodeMessage(2, 0x0200, Uint8Array.from([
  1, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 1, 0, 1,
  0x28, 0xb5, 0x2f, 0xfd, 0xa0, 4, 0, 0, 0, 33, 0, 0, 1, 2, 3, 0,
]));

/** A `WebTransport` on Node's web streams: `sent` holds the types written on the live stream. */
class FakeWt {
  url: string;
  options: WebTransportOptions;
  sent: number[] = [];
  closedByPage = false;
  readonly ready: Promise<void>;
  readonly closed: Promise<object>;
  readonly incomingUnidirectionalStreams = new ReadableStream();
  open!: () => void;
  fail!: (e: Error) => void;
  private end!: () => void;
  private live?: ReadableStreamDefaultController<Uint8Array>;
  constructor(url: string, options: WebTransportOptions) {
    [this.url, this.options] = [url, options];
    this.ready = new Promise((ok, no) => { this.open = ok; this.fail = no; });
    this.closed = new Promise((ok) => { this.end = () => ok({}); });
  }
  async createBidirectionalStream() {
    return {
      readable: new ReadableStream<Uint8Array>({ start: (c) => { this.live = c; } }),
      writable: new WritableStream<Uint8Array>({ write: (m) => void this.sent.push(decodeHeader(m).message_type) }),
    };
  }
  close() {
    this.closedByPage = true;
    try { this.live?.error(new Error("closed")); } catch { /* already ended */ }
    this.end();
  }
  cbor(type: number, v: Value) { this.live!.enqueue(encodeMessage(0, type, encode(v), FLAG_CBOR)); }
  /** The server ends the session: the live stream ends. */
  drop() { this.live!.close(); this.end(); }
  /** Opens and drives the session to `active`, as `Ws.up` does. */
  async up() {
    this.open();
    await flush();
    this.cbor(T.auth_ok, { user: "u", role: "owner", expires_in_ms: 1800000 });
    this.cbor(T.welcome, { protocol_version: 2, codecs: ["vp9"], default_codec: "vp9", extensions: {} });
    this.cbor(T.layout, { session_id: "a", kind: "virtual", monitors: [] });
    await flush();
  }
}

/** `ended` presets the end notice; `throwing` makes every storage call on it throw. `wt` gives the page
 *  `WebTransport`, and `transports` is `/transports`' body. */
function rig(t: TestContext, o: {
  codecs?: Codec[]; search?: string; status?: number; ended?: string; throwing?: boolean; prefs?: () => Storage;
  wt?: boolean; transports?: unknown; audio?: { probe: "opus"[]; player: FakePlayer }; nav?: string;
} = {}) {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const [app, body] = [new El("div"), new El("body")];
  const [sockets, decoders, hooks, urls]: [Ws[], Dec[], PageEnv[], string[]] = [[], [], [], []];
  const [wts, fetches]: [FakeWt[], string[]] = [[], []];
  let [logins, reloads] = [0, 0];
  class Dec {
    state = "unconfigured";
    codec = "";
    init: VideoDecoderInit;
    constructor(init: VideoDecoderInit) { this.init = init; decoders.push(this); }
    config: VideoDecoderConfig | undefined;
    configure(c: VideoDecoderConfig) { [this.codec, this.state, this.config] = [c.codec, "configured", c]; }
    decode(c: { timestamp: number }) {
      this.init.output({ timestamp: c.timestamp, displayWidth: 64, displayHeight: 48, close() {} } as unknown as VideoFrame);
    }
    close() { this.state = "closed"; }
  }
  const store = new Map<string, string>();
  if (o.ended !== undefined) store.set(ENDED_KEY, o.ended);
  const guard = (k: string) => {
    if (o.throwing && k === ENDED_KEY) throw new Error("storage refused");
  };
  const hookTarget: { __jdv?: { state: string; frames: number; tiles: number; transport?: string; audio?: unknown } } = {};
  const listeners: [string, () => void][] = [];
  const clock = { ms: 1_000_000 }; // the wall clock `now` reads
  const hides: (() => void)[] = [];
  const env = {
    document: {
      querySelector: () => app, createElement: (tag: string) => new El(tag), body,
      addEventListener: (t: string, f: () => void) => void listeners.push([t, f]),
    },
    ...(o.audio ? { audio: { probe: async () => o.audio!.probe, player: o.audio.player } } : {}),
    ws: (u: string) => (urls.push(u), sockets[sockets.push(new Ws()) - 1]),
    ...(o.wt ? { wt: (u: string, opts: WebTransportOptions) => wts[wts.push(new FakeWt(u, opts)) - 1] } : {}),
    fetch: async (u: string) => u.endsWith("/transports")
      ? (fetches.push(u), { ok: true, status: 200, text: async () => JSON.stringify(o.transports ?? null) })
      : (logins++, { ok: !o.status, status: o.status ?? 200, json: async () => ({ token: TOKEN }) }),
    VideoDecoder: Dec,
    EncodedVideoChunk: class { constructor(i: object) { Object.assign(this, i); } },
    location: { host: "desk.example", search: o.search ?? "" },
    storage: {
      getItem: (k: string) => (guard(k), store.get(k) ?? null),
      setItem: (k: string, v: string) => (guard(k), void store.set(k, v)),
      removeItem: (k: string) => (guard(k), void store.delete(k)),
    },
    reload: () => void reloads++,
    navigation: o.nav ?? "navigate",
    now: () => clock.ms,
    onPageHide: (f: () => void) => void hides.push(f),
    view: { innerWidth: 1280, innerHeight: 720 },
    prefs: o.prefs,
    probe: async () => o.codecs ?? ["vp9", "h264"],
    hookTarget,
    maxResolution: [1920, 1080],
    surface: (_c: unknown, w: number, h: number) => ({ w, h, put() {}, clear() {}, draw() {} }),
    mounted: (p: PageEnv) => void hooks.push(p),
  } as unknown as MountEnv;
  const signIn = () => {
    const f = app.children[0];
    [f.find("user")!.value, f.find("password")!.value] = ["u", "p"];
    f.onsubmit!({ preventDefault() {} });
  };
  return {
    app, env, sockets, decoders, hooks, urls, hookTarget, signIn, store, logins: () => logins, reloads: () => reloads,
    wts, fetches, overlay: () => body.children[0], notice: () => body.children[1],
    fire: (type: string) => { for (const [t, f] of listeners) if (t === type) f(); },
    clock, hide: () => { for (const f of hides) f(); },
  };
}
const flush = () => new Promise((r) => setImmediate(r));

async function signedIn(t: TestContext) {
  const r = rig(t);
  await mount(r.env);
  r.signIn();
  await flush();
  return r;
}

test("the session's console_state reaches the notices, and a drawn frame ends them", async (t) => {
  const r = await signedIn(t);
  const ws = r.sockets[0];
  ws.up();
  ws.cbor(0xc, { desktop: "other", capture: "ok" });
  assert.equal(r.notice().textContent, OTHER_DESKTOP_TEXT);
  assert.match(r.notice().style.cssText, /z-index:8/); // below the reconnect overlay
  ws.cbor(0xc, { desktop: "default", capture: "ok" });
  ws.recv(video(1, true));
  assert.match(r.notice().style.cssText, /display:none/);
  ws.cbor(0xc, { desktop: "default", capture: "waiting", reason: "limit" });
  t.mock.timers.tick(2000);
  assert.equal(r.notice().textContent, REASON_TEXT.limit);
});

test("sign-in, then the first layout mounts the canvas, decoder and tiles once, calls the hook once and acks", async (t) => {
  const r = await signedIn(t);
  assert.deepEqual(r.urls, ["wss://desk.example/ws"]);
  const ws = r.sockets[0];
  ws.up();
  const canvas = r.app.children[0];
  assert.equal(canvas.tag, "canvas");
  assert.match(r.app.style.cssText, /width:100vw;height:100vh/);
  assert.match(canvas.style.cssText, /object-fit:contain/);
  assert.deepEqual(r.decoders.map((d) => d.codec), ["vp09.00.10.08"]);
  assert.equal(r.hooks.length, 1);
  assert.equal(r.hookTarget.__jdv?.state, "active");

  ws.recv(video(1, false)); // before any keyframe: the gate drops it
  assert.ok(!ws.sent.includes(MESSAGE_TYPE.frame_ack));
  ws.recv(video(2, true));
  ws.recv(tile);
  assert.deepEqual(ws.sent.slice(-2), [MESSAGE_TYPE.frame_ack, MESSAGE_TYPE.tile_ack]);

  const raws: Uint8Array[] = [];
  r.hooks[0].onRaw((m) => raws.push(m));
  ws.cbor(T.layout, { session_id: "a", kind: "virtual", monitors: [1] });
  assert.equal(raws.length, 1);
  assert.deepEqual(r.hooks[0].layout(), { session_id: "a", kind: "virtual", monitors: [1] });
  assert.equal(r.app.children[0], canvas);
  assert.equal(r.decoders.length, 1);
  assert.equal(r.hooks.length, 1);
});

test("a reconnect remounts nothing, needs no second sign-in, resets the gate and follows a new codec", async (t) => {
  const r = await signedIn(t);
  r.sockets[0].up();
  const canvas = r.app.children[0];
  r.sockets[0].close();
  t.mock.timers.tick(5000);
  assert.equal(r.sockets.length, 2);
  assert.equal(r.logins(), 1);
  const ws = r.sockets[1];
  ws.up("h264");
  assert.equal(r.app.children[0], canvas);
  assert.equal(r.hooks.length, 1);
  assert.deepEqual(r.decoders.map((d) => [d.codec, d.state]), [["vp09.00.10.08", "closed"], ["avc1.42E01F", "configured"]]);
  assert.equal(r.hookTarget.__jdv?.state, "active");
  assert.deepEqual(r.hooks[0].layout(), { session_id: "a", kind: "virtual", monitors: [] });
  r.hooks[0].sendRaw(encodeMessage(0, MESSAGE_TYPE.frame_ack, new Uint8Array(16)));
  assert.equal(ws.sent.at(-1), MESSAGE_TYPE.frame_ack); // sendRaw follows the current session
});

test("the hook counts painted frames and drawn tiles for the life of the page", async (t) => {
  const r = await signedIn(t);
  r.sockets[0].up();
  const hook = () => [r.hookTarget.__jdv?.frames, r.hookTarget.__jdv?.tiles];
  assert.deepEqual(hook(), [0, 0]);
  r.sockets[0].recv(tile); // no decoded frame yet: refused
  assert.deepEqual(hook(), [0, 0]);
  r.sockets[0].recv(video(2, true));
  assert.deepEqual(hook(), [1, 0]);
  r.sockets[0].recv(tile);
  assert.deepEqual(hook(), [1, 1]);
  r.sockets[0].close();
  t.mock.timers.tick(5000);
  const ws = r.sockets[1];
  ws.up();
  assert.deepEqual(hook(), [1, 1]); // a second Connection keeps the counts
  ws.recv(video(3, true));
  assert.deepEqual(hook(), [2, 1]);
});

test("every decoder is configured low-delay with no coded size, for both codecs", async (t) => {
  const r = await signedIn(t);
  r.sockets[0].up();
  r.sockets[0].close();
  t.mock.timers.tick(5000);
  r.sockets[1].up("h264"); // a layout that changes the codec
  assert.deepEqual(r.decoders.map((d) => d.codec), ["vp09.00.10.08", "avc1.42E01F"]);
  for (const d of r.decoders) {
    assert.equal(d.config?.optimizeForLatency, true);
    assert.ok(!("codedWidth" in d.config!) && !("codedHeight" in d.config!));
  }
});

test("a bye shows the session's notice, and superseded doesn't reconnect", async (t) => {
  const r = await signedIn(t);
  r.sockets[0].up();
  r.sockets[0].cbor(T.bye, { reason: "superseded" });
  assert.match(r.app.children[1].textContent, /^superseded/);
  t.mock.timers.tick(30000);
  assert.equal(r.sockets.length, 1);
});

test("a refused sign-in shows its message in the card's error line and mounts nothing", async (t) => {
  const r = rig(t, { status: 401 });
  await mount(r.env);
  r.signIn();
  await flush();
  assert.deepEqual(r.app.children.map((c) => c.tag), ["form"]);
  const card = r.app.children[0].children[0];
  const line = card.children.at(-1)!;
  assert.equal(line.textContent, "sign-in failed");
  assert.equal(line.className, "signin-error");
  assert.equal(line.attrs.role, "alert");
  assert.equal(r.sockets.length, 0);
  assert.equal(r.hooks.length, 0);
});

const toolbars = (app: El) => app.children.filter((c) => c.className === "jdv-toolbar");
const signOut = (app: El) => toolbars(app).flatMap((t) => t.children[1].children.filter((c) => c.className === "jdv-signout"));

test("one toolbar from the first layout, none on the form, no second after a reconnect; the hook gets it", async (t) => {
  const r = rig(t);
  await mount(r.env);
  assert.equal(toolbars(r.app).length, 0);
  r.signIn();
  await flush();
  assert.equal(toolbars(r.app).length, 0);
  r.sockets[0].up();
  const [bar] = toolbars(r.app);
  assert.deepEqual(r.app.children.map((c) => c.tag), ["canvas", "div", "div"]);
  assert.equal(r.app.children[2], bar);
  assert.equal(bar.style.zIndex, "10");
  assert.equal(r.hooks[0].toolbar.el as unknown, bar);
  const box = bar.children[1];
  assert.equal(box.children.at(-1)!.className, "jdv-signout"); // last
  r.sockets[0].close();
  t.mock.timers.tick(5000);
  r.sockets[1].up();
  assert.equal(toolbars(r.app).length, 1);
  assert.equal(r.hooks.length, 1);
});

test("a prefs that throws still mounts the toolbar at bottom-right", async (t) => {
  const r = rig(t, { prefs: () => { throw new Error("denied"); } });
  await mount(r.env);
  r.signIn();
  await flush();
  r.sockets[0].up();
  const [bar] = toolbars(r.app);
  assert.deepEqual([bar.style.bottom, bar.style.right, bar.style.top], ["8px", "8px", ""]);
});

test("one sign-out button from the first layout; a click sends bye sign_out, says so and stays signed out", async (t) => {
  const r = rig(t);
  await mount(r.env);
  assert.equal(signOut(r.app).length, 0);
  r.signIn();
  await flush();
  assert.equal(signOut(r.app).length, 0);
  r.sockets[0].up();
  const [b] = signOut(r.app);
  assert.deepEqual([signOut(r.app).length, b.tag, b.type, b.textContent], [1, "button", "button", "Sign out"]);
  r.sockets[0].close();
  t.mock.timers.tick(5000);
  r.sockets[1].up(); // a reconnect adds no second button
  assert.equal(signOut(r.app).length, 1);
  b.onclick!();
  assert.equal(r.sockets[1].sent.at(-1), T.bye);
  assert.ok(r.sockets[1].closed);
  assert.deepEqual([r.store.get(ENDED_KEY), r.reloads()], ["sign_out", 1]); // the close that follows is the same end
  assert.equal(r.store.has("jdv.token"), false);
  b.onclick!(); // a second click does nothing
  t.mock.timers.tick(30000);
  assert.equal(r.sockets.length, 2);
  assert.equal(r.reloads(), 1);
});

test("a Sign out click whose socket's send throws still stores the notice and reloads once; a second click does nothing", async (t) => {
  const r = await signedIn(t);
  r.sockets[0].up();
  r.sockets[0].failSend = true;
  signOut(r.app)[0].onclick!();
  signOut(r.app)[0].onclick!();
  r.sockets[1].onopen!(); // the revoke on a socket of its own: no auth_ok, so it times out
  t.mock.timers.tick(3000);
  await flush();
  assert.deepEqual([r.store.get(ENDED_KEY), r.reloads(), r.store.has("jdv.token")], ["sign_out", 1, false]);
  t.mock.timers.tick(30000);
  await flush();
  assert.deepEqual([r.sockets.length, r.reloads()], [2, 1]);
});

test("a Sign out with bytes buffered also revokes on one new socket, and shows Signing out… until the reload", async (t) => {
  const r = await signedIn(t);
  r.sockets[0].up();
  (r.sockets[0] as unknown as { bufferedAmount: number }).bufferedAmount = 5;
  signOut(r.app)[0].onclick!();
  assert.equal(r.app.children[1].textContent, "Signing out…");
  assert.deepEqual([r.sockets[0].sent.at(-1), r.sockets.length, r.reloads()], [T.bye, 2, 0]);
  const ws = r.sockets[1];
  ws.onopen!();
  ws.cbor(T.auth_ok, { user: "u", role: "owner", expires_in_ms: 1800000 });
  await flush();
  assert.equal(r.reloads(), 1);
});

/** Signed in, attached, then the link drops: a retry is pending with the token held in memory. */
async function pending(t: TestContext) {
  const r = await signedIn(t);
  r.sockets[0].up();
  r.sockets[0].close();
  const sent = r.sockets[0].sent.length;
  signOut(r.app)[0].onclick!();
  signOut(r.app)[0].onclick!(); // a second click does nothing
  assert.equal(r.sockets[0].sent.length, sent); // the dead socket gets nothing
  assert.deepEqual([r.sockets.length, r.urls[1], r.store.has("jdv.token"), r.reloads()], [2, "wss://desk.example/ws", false, 0]);
  return r;
}

test("signing out while a reconnect is pending stops it and revokes on one new socket before the reload", async (t) => {
  const r = await pending(t);
  const ws = r.sockets[1];
  ws.onopen!();
  ws.cbor(T.auth_ok, { user: "u", role: "owner", expires_in_ms: 1800000 });
  assert.deepEqual([ws.sent, ws.closed], [[1, T.bye], true]); // auth, then bye sign_out: no hello
  await flush();
  assert.deepEqual([r.store.get(ENDED_KEY), r.reloads()], ["sign_out", 1]);
  t.mock.timers.tick(30000);
  await flush();
  assert.deepEqual([r.sockets.length, r.reloads()], [2, 1]); // no retry follows
});

test("signing out while a reconnect is pending reloads after 3 s with no auth_ok", async (t) => {
  const r = await pending(t);
  r.sockets[1].onopen!();
  t.mock.timers.tick(2999);
  await flush();
  assert.equal(r.reloads(), 0);
  t.mock.timers.tick(1);
  await flush();
  assert.deepEqual([r.sockets[1].sent, r.sockets[1].closed, r.store.get(ENDED_KEY), r.reloads()], [[1], true, "sign_out", 1]);
  t.mock.timers.tick(30000);
  await flush();
  assert.deepEqual([r.sockets.length, r.reloads()], [2, 1]);
});

for (const [why, after] of [
  ["an error reply", (ws: Ws) => ws.cbor(T.error, { code: "auth_failed" })],
  ["a close before auth_ok", (ws: Ws) => ws.close()],
] as const) {
  test(`a Sign out whose revoke gets ${why} stores the notice and reloads once`, async (t) => {
    const r = await pending(t);
    const ws = r.sockets[1];
    ws.onopen!();
    after(ws);
    await flush();
    assert.deepEqual([ws.sent, ws.closed, r.store.get(ENDED_KEY), r.reloads()], [[1], true, "sign_out", 1]);
    t.mock.timers.tick(30000);
    await flush();
    assert.deepEqual([r.sockets.length, r.reloads()], [2, 1]);
  });
}

test("a Sign out clicked while a reconnect attempt is connecting stops it and revokes on one new socket", async (t) => {
  const r = await signedIn(t);
  r.sockets[0].up();
  r.sockets[0].close();
  t.mock.timers.tick(5000); // the retry connects: its socket exists but has not opened
  assert.equal(r.sockets.length, 2);
  signOut(r.app)[0].onclick!();
  signOut(r.app)[0].onclick!(); // a second click does nothing
  assert.equal(r.sockets.length, 3); // one new socket for the revoke
  const ws = r.sockets[2];
  ws.onopen!();
  ws.cbor(T.auth_ok, { user: "u", role: "owner", expires_in_ms: 1800000 });
  assert.deepEqual([ws.sent, ws.closed], [[1, T.bye], true]);
  await flush();
  assert.deepEqual([r.store.get(ENDED_KEY), r.reloads()], ["sign_out", 1]);
  t.mock.timers.tick(30000);
  await flush();
  assert.deepEqual([r.sockets.length, r.reloads()], [3, 1]);
});

for (const [why, end, ended] of [
  ["a supersede", (ws: Ws) => ws.cbor(T.bye, { reason: "superseded" }), "superseded"],
  ["an expiry", (ws: Ws) => ws.cbor(T.bye, { reason: "expired" }), "expired"],
  ["an ended desktop session", (ws: Ws) => ws.cbor(T.bye, { reason: "ended" }), "ended"],
  ["a refused token", (ws: Ws) => ws.cbor(0x000e, { code: "auth_failed" }), "error: auth_failed"],
] as const) {
  test(`${why} ends the page once: it writes ${ended} and reloads`, async (t) => {
    const r = await signedIn(t);
    r.sockets[0].up();
    end(r.sockets[0]);
    t.mock.timers.tick(60000);
    assert.equal(r.sockets.length, 1);
    assert.deepEqual([r.store.get(ENDED_KEY), r.reloads()], [ended, 1]);
    assert.equal(r.store.has("jdv.token"), false); // the reload shows the card, not this session again
    r.hide();
    await mount({ ...r.env, navigation: "reload" });
    assert.deepEqual([r.app.children[0].tag, r.sockets.length], ["form", 1]);
  });
}

/** A page left with the token saved and the page hidden at the rig's clock, as a reload leaves it. */
const hidden = (r: ReturnType<typeof rig>) => {
  r.store.set("jdv.token", TOKEN);
  r.store.set(HIDDEN_KEY, String(r.clock.ms));
};

test("a reload with the tab's saved token reconnects to the session without a sign-in", async (t) => {
  const r = rig(t, { nav: "reload" });
  hidden(r);
  r.clock.ms += RELOAD_MS;
  await mount(r.env);
  assert.equal(r.app.children[0].tag, "div"); // no sign-in card
  assert.deepEqual([r.app.children[0].textContent, r.app.children[0].className, r.app.children[0].attrs.role],
    ["Reconnecting…", "", "status"]);
  assert.deepEqual([r.logins(), r.urls, r.store.has(HIDDEN_KEY)], [0, ["wss://desk.example/ws"], false]);
  const ws = r.sockets[0];
  ws.up();
  assert.deepEqual([...ws.msgs[0].slice(-32)], [...Buffer.from(TOKEN, "base64url")]); // auth with the saved token
  assert.equal(r.app.children[0].tag, "canvas");
  assert.equal(r.app.children[1].textContent, "");
  assert.equal(r.hookTarget.__jdv?.state, "active");
});

test("leaving the page stamps the time, so the reload after it resumes", async (t) => {
  const r = await signedIn(t);
  r.sockets[0].up();
  r.clock.ms += 5000;
  r.hide();
  assert.equal(r.store.get(HIDDEN_KEY), String(r.clock.ms));
  r.clock.ms += 1000;
  await mount({ ...r.env, navigation: "reload" });
  assert.deepEqual([r.app.children[0].textContent, r.sockets.length, r.logins()], ["Reconnecting…", 2, 1]);
});

for (const [why, nav, stamp] of [
  ["a new load (a reopened or restored tab)", "navigate", 0],
  ["a duplicated tab, its storage copied", "navigate", 1],
  ["a back or forward load", "back_forward", 0],
  ["a reload with no stamp", "reload", undefined],
  ["a reload whose stamp is too old", "reload", RELOAD_MS + 1],
  ["a reload whose stamp is in the future", "reload", -1000],
  ["a reload whose stamp is not a time", "reload", Number.NaN],
] as const) {
  test(`${why} with a saved token shows the card, drops the token and connects nothing`, async (t) => {
    const r = rig(t, { nav });
    hidden(r);
    if (stamp === undefined) r.store.delete(HIDDEN_KEY);
    else if (Number.isNaN(stamp)) r.store.set(HIDDEN_KEY, "x");
    else r.clock.ms += stamp;
    await mount(r.env);
    assert.deepEqual([r.app.children[0].tag, r.sockets.length], ["form", 0]);
    assert.deepEqual([r.store.has("jdv.token"), r.store.has(HIDDEN_KEY)], [false, false]);
  });
}

test("a reload whose saved token the server refuses ends at the card with its notice, once", async (t) => {
  const r = rig(t, { nav: "reload" });
  hidden(r);
  await mount(r.env);
  r.sockets[0].onopen!();
  r.sockets[0].cbor(0x000e, { code: "auth_failed" });
  t.mock.timers.tick(60000);
  assert.deepEqual([r.sockets.length, r.store.get(ENDED_KEY), r.store.has("jdv.token"), r.reloads()],
    [1, "error: auth_failed", false, 1]);
  await mount(r.env);
  assert.equal(r.app.children[0].tag, "form");
});

test("a stored end notice shows the card even after a fresh reload with a saved token, and connects nothing", async (t) => {
  const r = rig(t, { ended: "superseded", nav: "reload" });
  hidden(r);
  await mount(r.env);
  assert.deepEqual([r.app.children[0].tag, r.sockets.length, r.store.has("jdv.token")], ["form", 0, false]);
});

for (const [ended, text] of [
  ["sign_out", "You signed out. Your desktop should still be running: sign in to return to it."],
  ["superseded", "This desktop was opened in another browser window. Sign in to use it here."],
  ["expired", "Your sign-in expired. Sign in again to return to your desktop."],
  ["ended", "Your desktop session ended. Sign in to start a new one."],
  ["error: auth_failed", "The server restarted, or your sign-in is no longer valid. Sign in again."],
  ["error: internal", "Disconnected (error: internal). Sign in to reconnect."],
]) {
  test(`a stored ${ended} notice is shown once above an empty form, and cleared`, async (t) => {
    const r = rig(t, { ended });
    await mount(r.env);
    const form = r.app.children[0];
    assert.equal(form.tag, "form");
    assert.deepEqual([form.find("user")!.value, form.find("password")!.value], ["", ""]);
    assert.equal(form.children[0].children.at(-1)!.textContent, text);
    assert.equal(r.store.has(ENDED_KEY), false);
    await mount(r.env); // the next load shows no notice
    assert.notEqual(r.app.children[0], form);
    assert.equal(r.app.children[0].children[0].children.at(-1)!.textContent, "");
  });
}

test("a storage that throws still shows the form, and an end still reloads", async (t) => {
  const r = rig(t, { throwing: true });
  await mount(r.env);
  assert.equal(r.app.children[0].tag, "form");
  r.signIn();
  await flush();
  r.sockets[0].up();
  signOut(r.app)[0].onclick!();
  assert.equal(r.reloads(), 1);
});

test("after the first layout #app holds only the canvas, the bare message and the toolbar", async (t) => {
  const r = await signedIn(t);
  r.sockets[0].up();
  assert.deepEqual(r.app.children.map((c) => c.tag), ["canvas", "div", "div"]);
  assert.equal(r.app.children[1].className, "");
  assert.equal(r.app.children[1].attrs.role, undefined);
});

test("no usable codec (here after ?codec=vp8) shows it and connects nothing", async (t) => {
  const r = rig(t, { search: "?codec=vp8" });
  await mount(r.env);
  assert.deepEqual(r.app.children.map((c) => c.textContent), ["no usable video codec"]);
  assert.equal(r.logins(), 0);
  assert.equal(r.sockets.length, 0);
});

test("a double submit of the sign-in form signs in once and opens one session", async (t) => {
  const r = rig(t);
  await mount(r.env);
  r.signIn();
  r.signIn();
  await flush();
  assert.equal(r.logins(), 1);
  assert.equal(r.sockets.length, 1);
});

// WebTransport when advertised, WebSocket after a failure.
const HASH = Buffer.alloc(32, 9).toString("base64url");
const ADVERTISED = { webtransport: { cert_sha256: [HASH] } };

async function wtSignedIn(t: TestContext, o: { search?: string; transports?: unknown } = {}) {
  const r = rig(t, { wt: true, transports: ADVERTISED, ...o });
  await mount(r.env);
  r.signIn();
  await flush();
  return r;
}
const shown = (r: ReturnType<typeof rig>) => r.overlay().style.display === "flex";
const errorLine = (r: ReturnType<typeof rig>) => r.app.children[0].children[0].children.at(-1)!.textContent;

test("uses_webtransport_when_advertised", async (t) => {
  const r = await wtSignedIn(t);
  assert.deepEqual(r.fetches, ["https://desk.example/transports"]);
  assert.equal(r.sockets.length, 0);
  assert.equal(r.wts.length, 1);
  const wt = r.wts[0];
  assert.equal(wt.url, "https://desk.example/wt");
  assert.equal(wt.options.serverCertificateHashes?.length, 1);
  await wt.up();
  assert.deepEqual(wt.sent.slice(0, 3), [1, 3, 5]); // auth, hello, session_select
  assert.equal(r.hooks.length, 1);
  assert.equal(r.hookTarget.__jdv?.state, "active");
  assert.equal(r.app.children[0].tag, "canvas");
});

test("falls_back_after_3s_without_auth_ok", async (t) => {
  const r = await wtSignedIn(t);
  const wt = r.wts[0];
  wt.open();
  await flush();
  assert.deepEqual(wt.sent, [1]);
  t.mock.timers.tick(2999);
  await flush();
  assert.equal(r.sockets.length, 0);
  t.mock.timers.tick(1);
  assert.deepEqual(r.urls, ["wss://desk.example/ws"]);
  assert.ok(wt.closedByPage);
  assert.ok(!shown(r));
  assert.equal(errorLine(r), "");
  r.sockets[0].up();
  await flush();
  assert.deepEqual([wt.sent, r.sockets[0].sent.filter((x) => x === 1).length], [[1], 1]); // the token once on each
  assert.equal(r.hookTarget.__jdv?.state, "active");
  t.mock.timers.tick(30000);
  assert.equal(r.sockets.length, 1); // the session it fell back to stays up
});

test("stays_on_websocket_after_a_failure", async (t) => {
  const r = await wtSignedIn(t);
  r.wts[0].fail(new Error("refused")); // the wire closes before auth_ok: no need to wait out the 3 s
  await flush();
  assert.equal(r.sockets.length, 1);
  assert.ok(!shown(r));
  r.sockets[0].up();
  r.sockets[0].close();
  t.mock.timers.tick(5000);
  await flush();
  assert.deepEqual([r.sockets.length, r.wts.length, r.fetches.length], [2, 1, 1]);
});

test("retries_webtransport_after_an_established_session_drops", async (t) => {
  const r = await wtSignedIn(t);
  await r.wts[0].up();
  r.wts[0].drop();
  await flush();
  assert.ok(shown(r)); // reconnects as today
  t.mock.timers.tick(5000);
  await flush();
  assert.deepEqual([r.sockets.length, r.wts.length, r.fetches.length], [0, 2, 2]);
  await r.wts[1].up();
  assert.ok(!shown(r));
  assert.equal(r.hookTarget.__jdv?.state, "active");
});

test("transport_ws_never_fetches", async (t) => {
  const r = await wtSignedIn(t, { search: "?transport=ws" });
  assert.deepEqual([r.fetches.length, r.wts.length, r.sockets.length], [0, 0, 1]);
});

test("wt_only_reports_the_failure", async (t) => {
  const r = await wtSignedIn(t, { search: "?transport=wt", transports: { webtransport: null } });
  assert.equal(r.wts.length, 1);
  assert.equal(r.wts[0].options.serverCertificateHashes, undefined);
  r.wts[0].fail(new Error("refused"));
  await flush();
  assert.equal(r.sockets.length, 0);
  assert.ok(shown(r)); // an ordinary connection error: the overlay and a retry
  assert.equal(r.overlay().textContent, "Reconnecting…");
  t.mock.timers.tick(5000);
  await flush();
  assert.deepEqual([r.sockets.length, r.wts.length], [0, 2]);
});

test("hook_names_the_transport", async (t) => {
  const r = await wtSignedIn(t);
  await r.wts[0].up();
  assert.equal(r.hookTarget.__jdv?.transport, "webtransport");
  await t.test("websocket", async (t) => { // a rig of its own: one mock clock per test
    const w = await signedIn(t);
    w.sockets[0].up();
    assert.equal(w.hookTarget.__jdv?.transport, "websocket");
  });
});

// The page's audio wiring, with a fake player (audio.ts's own tests cover the real one).
type Placed = { at: number; captureUs: bigint; now: number; outputLatency?: number };
class FakePlayer {
  unlocks = 0;
  starts = true; // false: the browser refuses the resume, so the context stays suspended
  on = false;
  pushed: AudioBody[] = [];
  placed?: (s: Placed) => void;
  private watchers: ((r: boolean) => void)[] = [];
  unlock() {
    this.unlocks++;
    if (this.starts && !this.on) (this.on = true), this.watchers.forEach((w) => w(true));
  }
  stop() {}
  running() { return this.on; }
  onRunning(cb: (r: boolean) => void) { this.watchers.push(cb); }
  push(p: AudioBody) { this.pushed.push(p); }
  level() { return 0.25; }
  metrics() { return { played: 3, underruns: 1, reanchors: 2, gaps: 0 }; }
  onPlaced(cb: (s: Placed) => void) { this.placed = cb; }
}
const OPUS = { audio: "opus" };
/** A first Opus packet, `seq`, with one payload byte. */
const audioMsg = (seq: number) => {
  const b = new Uint8Array(19);
  new DataView(b.buffer).setBigUint64(0, BigInt(seq), true);
  [b[16], b[17]] = [1, 1];
  return encodeMessage(7, MESSAGE_TYPE.audio, b);
};
const bodies = (ws: Ws, type: number) => ws.msgs.filter((m) => decodeHeader(m).message_type === type).map((m) => decode(m.subarray(8)));
const requests = (ws: Ws) => bodies(ws, MESSAGE_TYPE.audio_request);
const sounds = (app: El) => signOut(app).flatMap((b) => b.befores.filter((c) => c.className === "jdv-sound"));

async function audioIn(t: TestContext, probe: "opus"[] = ["opus"], starts = true) {
  const player = new FakePlayer();
  player.starts = starts;
  const r = rig(t, { audio: { probe, player } });
  await mount(r.env);
  r.signIn();
  await flush();
  return { ...r, player };
}

test("no hello.audio when the probe gives none", async (t) => {
  const a = await audioIn(t, []);
  a.sockets[0].up();
  assert.equal("audio" in (bodies(a.sockets[0], 3)[0] as object), false);
});

test("hello.audio is the probe's list", async (t) => {
  const a = await audioIn(t);
  a.sockets[0].up();
  assert.deepEqual((bodies(a.sockets[0], 3)[0] as { audio?: Value }).audio, ["opus"]);
});

test("no audio_request before a gesture; nothing but a gesture unlocks", async (t) => {
  const a = await audioIn(t, ["opus"], false); // the sign-in's unlock is refused
  assert.equal(a.player.unlocks, 1);
  a.sockets[0].up("vp9", OPUS);
  assert.deepEqual(requests(a.sockets[0]), []);
  assert.equal(a.player.unlocks, 1);
});

test("a key press after the layout starts sound when welcome.audio is opus; a later press asks nothing more", async (t) => {
  const a = await audioIn(t, ["opus"], false);
  a.sockets[0].up("vp9", OPUS);
  a.player.starts = true;
  a.fire("keydown");
  assert.deepEqual(requests(a.sockets[0]), [{ on: true }]);
  a.fire("pointerdown"); // running already: no unlock, no second request
  assert.deepEqual([a.player.unlocks, requests(a.sockets[0]).length], [2, 1]);
});

test("without welcome.audio a pointer press sends nothing and the control is disabled", async (t) => {
  const a = await audioIn(t, ["opus"], false);
  a.sockets[0].up();
  a.player.starts = true;
  a.fire("pointerdown");
  assert.deepEqual(requests(a.sockets[0]), []);
  assert.equal(sounds(a.app)[0].disabled, true);
});

test("without welcome.audio the hook says neither offered nor running, though the sign-in started the context", async (t) => {
  const a = await audioIn(t); // the sign-in started the context
  a.sockets[0].up();
  assert.equal(a.player.running(), true);
  const h = a.hookTarget.__jdv?.audio as { offered: boolean; running: boolean };
  assert.deepEqual([h.offered, h.running], [false, false]);
  assert.equal(sounds(a.app)[0].title, "Sound is off on this host");
});

test("the request is repeated after a reconnect, and a reconnect adds no second control", async (t) => {
  const a = await audioIn(t); // the sign-in started the context
  a.sockets[0].up("vp9", OPUS);
  assert.deepEqual(requests(a.sockets[0]), [{ on: true }]);
  assert.equal(sounds(a.app).length, 1);
  a.sockets[0].close();
  t.mock.timers.tick(5000);
  a.sockets[1].up("vp9", OPUS);
  assert.deepEqual(requests(a.sockets[1]), [{ on: true }]);
  assert.equal(sounds(a.app).length, 1);
  assert.equal(a.hooks.length, 1);
});

test("a channel 7 message reaches the player and no other handler", async (t) => {
  const a = await audioIn(t);
  a.sockets[0].up("vp9", OPUS);
  const raws: Uint8Array[] = [];
  a.hooks[0].onRaw((m) => raws.push(m));
  const sent = a.sockets[0].sent.length;
  a.sockets[0].recv(audioMsg(5));
  assert.deepEqual(a.player.pushed.map((p) => [p.seq, p.codec, p.first]), [[5n, 1, true]]);
  assert.deepEqual([raws.length, a.sockets[0].sent.length, a.decoders.length], [0, sent, 1]);
});

test("window.__jdv.audio's shape, the meter fed by frames and packets, stats to the control, the overlay's lines", async (t) => {
  const a = await audioIn(t);
  const ws = a.sockets[0];
  ws.up("vp9", OPUS);
  const hook = () => a.hookTarget.__jdv?.audio as { [k: string]: unknown };
  assert.deepEqual(hook(), {
    offered: true, running: true, played: 3, underruns: 1, reanchors: 2, gaps: 0, level: 0.25,
    latency_us: undefined, skew_us: undefined,
  });
  ws.cbor(T.stats, { offset_us: 0, audio: "on" });
  ws.recv(video(2, true)); // one drawn frame
  a.player.placed!({ at: 1, captureUs: 0n, now: 1, outputLatency: 0 }); // one scheduled packet
  ws.recv(audioMsg(6));
  ws.cbor(T.stats, { offset_us: 0, audio: "none" }); // the second's end
  assert.equal(typeof hook().latency_us, "number");
  assert.equal(typeof hook().skew_us, "number");
  assert.equal(sounds(a.app)[0].title, "This desktop has no sound service");
  assert.equal(a.hooks[0].audioLines!().at(-1), "audio packets 1 played 3 underruns 1 re-anchors 2 gaps 0");
  assert.ok(a.hooks[0].audioLines!().some((l) => l.startsWith("skew ")));
});
