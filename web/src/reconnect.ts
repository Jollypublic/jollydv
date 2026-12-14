// Browser reconnect: dead-link detection from server silence, backoff,
// re-auth with the token from memory or sessionStorage, a keyframe gate for video and a reconnecting overlay.
import { savedToken, type Options, type Connection } from "./connection.ts";

export const SILENCE_MS = 3000;
/** Server `error`s retried in a row; 30 s of `active` resets the count. */
export const ERROR_RETRIES = 3;
export const STABLE_MS = 30000;
const BASE_MS = 500;
const MAX_MS = 5000;

/** Delay before attempt `n` (0-based): 0.5 s doubling, at most 5 s; jitter only shortens it (50–100%). */
export const backoffMs = (n: number, random: () => number = Math.random): number =>
  Math.min(MAX_MS, BASE_MS * 2 ** n) * (0.5 + 0.5 * random());

/** Drops video until a keyframe arrives; call `reset()` on every (re)connect. */
export class KeyframeGate {
  private open = false;
  reset() { this.open = false; }
  admits(isKeyframe: boolean): boolean {
    if (isKeyframe) this.open = true;
    return this.open;
  }
}

/** A full-screen "reconnecting" overlay; returns the callback for `onReconnecting`. */
export function reconnectOverlay(doc: Document = document): (show: boolean, text?: string) => void {
  const el = doc.createElement("div");
  el.textContent = "Reconnecting…";
  el.setAttribute("role", "status");
  el.style.cssText = "position:fixed;inset:0;display:none;align-items:center;justify-content:center;background:#000a;color:#fff;font:2rem sans-serif;z-index:9";
  doc.body.append(el);
  return (show, text) => {
    el.textContent = text ?? "Reconnecting…";
    el.style.display = show ? "flex" : "none";
  };
}

type AttemptConnection = Pick<Connection, "state" | "close" | "notice">;
type Hooks = Pick<Options, "token" | "onMessage" | "onClose">;

export interface ReconnectOptions {
  storage: Options["storage"];
  /** Creates a connection for an attempt; it must pass `onMessage` and `onClose` on to `Connection`. */
  create: (hooks: Hooks) => AttemptConnection;
  token?: string;
  random?: () => number;
  /** True while the link is down and we are retrying (drives the overlay and discards video via the gate). */
  onReconnecting: (show: boolean, text?: string) => void;
  /** Called at most once, when reconnecting stops for good; the overlay is hidden instead of
   *  showing the "Reload to sign in again" text. Without it the old overlay text stays. */
  onGaveUp?: (state: string, notice: string) => void;
}

export class Reconnector {
  private token: string | undefined;
  private attempt = 0;
  private timer: ReturnType<typeof setTimeout> | undefined;
  private current: AttemptConnection | undefined;
  private stopped = false;
  private errors = 0;
  private stable: ReturnType<typeof setTimeout> | undefined;
  private gaveUp = false;

  private o: ReconnectOptions;

  constructor(o: ReconnectOptions) {
    this.o = o;
    this.token = o.token;
  }

  start() {
    this.stopped = false;
    this.connect();
  }

  stop() {
    this.stopped = true;
    this.token = undefined; // a later start() reads only sessionStorage
    clearTimeout(this.timer);
    clearTimeout(this.stable);
    this.current?.close();
    this.o.onReconnecting(false);
  }

  private connect() {
    const token = this.token ?? savedToken(this.o.storage);
    if (!token) return this.o.onReconnecting(false);
    this.token = token;
    let live = true;
    const arm = () => {
      clearTimeout(this.timer);
      this.timer = setTimeout(dead, SILENCE_MS);
    };
    const dead = () => {
      if (!live) return;
      live = false;
      clearTimeout(this.timer);
      s.close();
      this.lost(s);
    };
    const s = this.o.create({
      token,
      onMessage: () => {
        if (!live) return;
        arm();
        if (s.state === "active") {
          this.attempt = 0;
          this.o.onReconnecting(false);
          this.stable ??= setTimeout(() => { this.errors = 0; }, STABLE_MS);
        }
      },
      onClose: dead,
    });
    this.current = s;
    arm();
  }

  private lost(s: AttemptConnection) {
    clearTimeout(this.stable);
    this.stable = undefined;
    if (this.stopped || s.state === "superseded" || !savedToken(this.o.storage)) {
      this.token = undefined;
      this.o.onReconnecting(false);
      return this.giveUp(s);
    }
    if (s.state === "error" && ++this.errors > ERROR_RETRIES) {
      this.token = undefined;
      if (!this.o.onGaveUp) return this.o.onReconnecting(true, `Disconnected (${s.notice}). Reload to sign in again.`);
      this.o.onReconnecting(false);
      return this.giveUp(s);
    }
    this.o.onReconnecting(true);
    this.timer = setTimeout(() => this.connect(), backoffMs(this.attempt++, this.o.random));
  }

  private giveUp(s: AttemptConnection) {
    if (this.gaveUp || !this.o.onGaveUp) return;
    this.gaveUp = true;
    this.o.onGaveUp(s.state, s.notice);
  }
}
