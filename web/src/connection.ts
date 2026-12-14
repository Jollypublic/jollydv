// Browser connection: sign-in, binary auth, hello, session_select, layout,
// error/bye handling and the clock responder (spec/protocol.md §3, §4.2). The token lives in memory and in
// sessionStorage only: never in a URL, a cookie or localStorage.
import { decode, encode, type Value } from "./cbor.ts";
import { FLAG_CBOR, decodeConsoleState, encodeMessage, parseMessage, type Codec, type ConsoleState } from "./proto.ts";
import { createWebSocketTransport, type TransportKind, type Transport } from "./transport.ts";
import { CHANNEL, MESSAGE_TYPE, PROTOCOL_VERSION } from "./protocol_constants.ts";

export const TOKEN_KEY = "jdv.token";
/** Set once the page has reloaded for jdvd's `protocol_version` refusal: a second refusal shows the error. */
export const RELOADED_KEY = "jdv.protocol_version_reloaded";

export type State = "connecting" | "authenticating" | "negotiating" | "selecting" | "active" | "superseded" | "closed" | "error";
type Body = { [k: string]: Value };
type Store = Pick<Storage, "getItem" | "setItem" | "removeItem">;

/** POSTs the credentials to /sign-in (protocol §3 step 1) and returns the base64url token. Throws on any failure. */
export async function signIn(user: string, password: string, f: typeof fetch = fetch): Promise<string> {
  const r = await f("/sign-in", {
    method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ user, password }),
  });
  const body = r.ok ? ((await r.json()) as { token?: unknown }) : undefined;
  if (typeof body?.token !== "string") throw new Error(r.status === 429 ? "too many attempts" : "sign-in failed");
  return body.token;
}

/**
 * The sign-in card; `submit` gets the credentials. `error` is the card's error line (made here if omitted).
 * The name/type selectors the behaviour suite and other automation use (`input[name=user]`, `input[name=password]`,
 * `button[type=submit]`) are unchanged.
 */
export function signInForm(
  submit: (user: string, password: string) => void,
  doc: Pick<Document, "createElement"> = document,
  error: HTMLElement = doc.createElement("div"),
): HTMLFormElement {
  const form = doc.createElement("form");
  form.className = "signin";
  form.setAttribute("aria-label", "Sign in to JollyDV");
  const card = doc.createElement("div");
  card.className = "signin-card";
  const logo = Object.assign(doc.createElement("img"), { className: "signin-logo", src: "/branding/logo", alt: "", width: 240, height: 80 });
  const field = (id: string, text: string, name: string, type: string, autocomplete: string) => {
    const label = Object.assign(doc.createElement("label"), { htmlFor: id, textContent: text });
    const input = Object.assign(doc.createElement("input"), { id, name, type, autocomplete, required: true });
    return [label, input] as const;
  };
  const [ul, u] = field("signin-user", "Username", "user", "text", "username");
  const [pl, p] = field("signin-password", "Password", "password", "password", "current-password");
  error.className = "signin-error";
  error.setAttribute("role", "alert");
  card.append(logo, ul, u, pl, p, Object.assign(doc.createElement("button"), { type: "submit", textContent: "Sign in" }), error);
  form.append(card);
  form.onsubmit = (e) => {
    e.preventDefault();
    submit(u.value, p.value);
    p.value = "";
  };
  return form;
}

/** The probe's codecs in preference order, restricted to `?codec=` when given (a dev override). */
export const codecList = (probed: readonly Codec[], search: string): Codec[] => {
  const only = new URLSearchParams(search).get("codec");
  return probed.filter((c) => !only || c === only);
};

/** A token saved by an earlier connection in this tab, if any (a reload reconnects without signing in). */
export const savedToken = (storage: Store): string | null => storage.getItem(TOKEN_KEY);

const fromB64url = (s: string) => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));

export interface Options {
  url: string;
  codecs: Codec[];
  /** The audio codecs the page can play (`probeAudio`): `hello.audio` when not empty. */
  audio?: readonly string[];
  token: string;
  storage: Store;
  ws?: (url: string) => WebSocket;
  /** The transport to use; `createWebSocketTransport(url, ws)` if omitted. */
  createTransport?: () => Transport;
  /** The client clock in µs. */
  now?: () => number;
  maxResolution?: [number, number];
  /** Called after each server message is handled (the reconnect loop's silence timer). */
  onMessage?: () => void;
  /** Called when the socket closes, whatever the cause. */
  onClose?: () => void;
  /** Called with every received message, before it is parsed (the page's taps). */
  onRaw?: (msg: Uint8Array) => void;
  /** Called with each valid `console_state`. */
  onConsoleState?: (s: ConsoleState) => void;
  /** Reloads the page, once, when jdvd refuses this page's protocol version: the reload fetches jdvd's own page. */
  reload?: () => void;
}

export class Connection {
  state: State = "connecting";
  codec?: Codec;
  /** `welcome.audio`: the audio codec the host will send, absent when it sends none. */
  audio?: string;
  /** `welcome.clipboard`: false only when the host said the boolean `false`; absent reads as on. */
  clipboard = true;
  stats?: Value;
  layout?: Value;
  /** The last `console_state`; null until one arrives, so always null on a Linux host. */
  consoleState: ConsoleState | null = null;
  /** `console_state` messages dropped for failing the schema. */
  consoleStateDrops = 0;
  notice = "";
  /** The transport's kind, as `hello.transport` names it. */
  readonly transportKind: TransportKind;
  private transport: Transport;
  private o: Options;
  private now: () => number;
  /** When the last message of any type arrived (µs on `now`'s clock); jdvd sends `clock_sync` once a second. */
  private lastMsg = 0;

  constructor(o: Options) {
    this.o = o;
    const now = (this.now = o.now ?? (() => Math.round(performance.now() * 1000)));
    this.lastMsg = now();
    o.storage.setItem(TOKEN_KEY, o.token);
    const transport = (this.transport = (o.createTransport ?? (() => createWebSocketTransport(o.url, o.ws)))());
    this.transportKind = transport.transport;
    transport.onopen = () => {
      this.state = "authenticating";
      // auth: channel 0, flags 0, the 32 raw token bytes (protocol §3 step 2).
      transport.send(encodeMessage(CHANNEL.control, MESSAGE_TYPE.auth, fromB64url(o.token)));
    };
    transport.onclose = (error) => {
      if (error !== undefined) {
        // The transport closed itself on bad input (a WebSocket text message): the session fails with it.
        this.state = "error";
        this.notice = error;
      } else if (this.state !== "superseded" && this.state !== "error") this.state = "closed";
      o.onClose?.();
    };
    transport.onmessage = (raw) => {
      const t2 = (this.lastMsg = now());
      o.onRaw?.(raw);
      try {
        const { info, body } = parseMessage(raw);
        // Unknown types are skipped; binary bodies (video, tiles) are the video path's.
        if (info?.cbor) this.on(info.name, decode(body), t2, now);
      } catch (e) {
        this.fail((e as Error).message);
      }
      o.onMessage?.();
    };
  }

  close() {
    this.transport.close();
  }

  /** Signs out (protocol §3 step 5): on a socket that has had `auth_ok`, `bye sign_out` so jdvd
   *  revokes the token; the stored token goes in every state, so the reconnect loop stops. Returns whether a
   *  `bye` was sent and is likely to arrive (nothing buffered before it, a message within 3 s): if
   *  not, the caller revokes with `revokeToken`. */
  signOut(): boolean {
    const authed = this.state === "negotiating" || this.state === "selecting" || this.state === "active";
    this.o.storage.removeItem(TOKEN_KEY); // before the send, so a throw can't leave it stored
    let sent = false;
    if (authed) {
      try {
        const safe = !(this.transport.buffered > 0) && this.now() - this.lastMsg <= 3_000_000;
        this.send(MESSAGE_TYPE.bye, { reason: "sign_out" });
        sent = safe;
      } catch { /* the caller revokes on a socket of its own */ }
      this.state = "closed";
    }
    this.notice = "signed out";
    this.transport.close();
    return sent;
  }

  /** The transport's `buffered` (a socket's `bufferedAmount`): bytes sent but not yet on the wire. */
  get bufferedAmount(): number {
    return this.transport.buffered;
  }

  /** Writes an already-encoded message to the wire unchanged. */
  sendRaw(msg: Uint8Array) {
    this.transport.send(msg);
  }

  private send(type: number, v: Value) {
    this.transport.send(encodeMessage(0, type, encode(v), FLAG_CBOR));
  }

  private fail(notice: string) {
    this.state = "error";
    this.notice = notice;
    this.transport.close();
  }

  private on(name: string, v: Value, t2: number, now: () => number) {
    if (typeof v !== "object" || v === null || Array.isArray(v) || v instanceof Uint8Array) {
      return this.fail(`bad ${name}`);
    }
    const m = v as Body;
    switch (name) {
      case "auth_ok": {
        this.state = "negotiating";
        const res = this.o.maxResolution ?? [screen.width * devicePixelRatio, screen.height * devicePixelRatio];
        const max_resolution = res.map(Math.round);
        const hello: Body = {
          protocol_version: PROTOCOL_VERSION, codecs: this.o.codecs, max_resolution, transport: [this.transportKind], extensions: {},
        };
        if (this.o.audio?.length) hello.audio = [...this.o.audio];
        this.send(MESSAGE_TYPE.hello, hello);
        break;
      }
      case "welcome":
        this.o.storage.removeItem(RELOADED_KEY);
        this.codec = m.default_codec as Codec;
        if (typeof m.audio === "string") this.audio = m.audio;
        this.clipboard = m.clipboard !== false;
        this.state = "selecting";
        // No `session_id` key: the user's own virtual session (protocol §3 step 4).
        this.send(MESSAGE_TYPE.session_select, { role: "owner" });
        break;
      case "layout":
        this.layout = m;
        this.state = "active";
        break;
      case "console_state": {
        const c = decodeConsoleState(m);
        if (c) {
          this.consoleState = c;
          this.o.onConsoleState?.(c);
        } else this.consoleStateDrops++; // a newer server's value must not end this session
        break;
      }
      case "stats":
        this.stats = m;
        break;
      case "clock_sync":
        // Echo seq and t1_us, adding receipt and send times (protocol §4.2).
        this.send(MESSAGE_TYPE.clock_sync, { seq: m.seq, t1_us: m.t1_us, t2_us: t2, t3_us: now() });
        break;
      case "error":
        if (m.code === "unsupported" && m.detail === "protocol_version" && this.o.reload && !this.o.storage.getItem(RELOADED_KEY)) {
          this.o.storage.setItem(RELOADED_KEY, "1");
          this.fail("reloading for the server's version");
          return this.o.reload();
        }
        if (m.code === "auth_failed") this.o.storage.removeItem(TOKEN_KEY);
        this.fail(`error: ${String(m.code)}${typeof m.detail === "string" ? ` (${m.detail})` : ""}`);
        break;
      case "bye":
        if (m.reason === "superseded") {
          this.o.storage.removeItem(TOKEN_KEY); // the page ends at the sign-in card; nothing resumes this token
          this.state = "superseded";
          this.notice = "superseded: this session was opened in another browser";
        } else {
          if (m.reason === "sign_out" || m.reason === "expired" || m.reason === "ended") this.o.storage.removeItem(TOKEN_KEY);
          this.state = "closed";
          this.notice = `disconnected: ${String(m.reason)}`;
        }
        this.transport.close();
        break;
    }
  }
}

/** Revokes `token` on a connection of its own: `auth` on open, `bye sign_out` on `auth_ok`, then
 *  closes; never `hello`. True once the `bye` is sent; false on any other reply, a close before `auth_ok` or
 *  after `timeoutMs`. Never rejects. */
export function revokeToken(o: {
  url: string; token: string; ws?: (url: string) => WebSocket; createTransport?: () => Transport; timeoutMs?: number;
}): Promise<boolean> {
  return new Promise((resolve) => {
    let ws: Transport;
    try {
      ws = (o.createTransport ?? (() => createWebSocketTransport(o.url, o.ws)))();
    } catch {
      return resolve(false);
    }
    let done = false;
    const finish = (sent: boolean) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      ws.close();
      resolve(sent);
    };
    const timer = setTimeout(() => finish(false), o.timeoutMs ?? 3000);
    ws.onopen = () => ws.send(encodeMessage(CHANNEL.control, MESSAGE_TYPE.auth, fromB64url(o.token)));
    ws.onclose = () => finish(false);
    ws.onmessage = (msg) => {
      let name: string | undefined;
      try {
        name = parseMessage(msg).info?.name;
      } catch { /* malformed: give up */ }
      if (name !== "auth_ok" || done) return finish(false);
      ws.send(encodeMessage(CHANNEL.control, MESSAGE_TYPE.bye, encode({ reason: "sign_out" }), FLAG_CBOR));
      finish(true);
    };
  });
}

/** The test hook `window.__jdv`: the state, the negotiated codec, the last stats and, from `counts`,
 *  the page's painted frames and drawn tiles (0 without it). */
export function exposeHook(s: Connection, g: object = globalThis, counts?: () => { frames: number; tiles: number }) {
  Object.defineProperty(g, "__jdv", {
    configurable: true,
    get: () => ({
      state: s.state, codec: s.codec, stats: s.stats, notice: s.notice, ...(counts?.() ?? { frames: 0, tiles: 0 }),
    }),
  });
}
