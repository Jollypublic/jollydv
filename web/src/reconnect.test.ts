// Fake-timer tests for reconnect.ts.
import { test } from "node:test";
import assert from "node:assert/strict";
import { Reconnector, KeyframeGate, backoffMs, SILENCE_MS } from "./reconnect.ts";
import { TOKEN_KEY, type Options } from "./connection.ts";

const TOKEN = "tok";
type Hooks = Pick<Options, "token" | "onMessage" | "onClose">;

class FakeSession {
  state = "connecting";
  notice = "bad_message";
  closed = false;
  o: Hooks;
  constructor(o: Hooks) { this.o = o; }
  close() {
    if (!this.closed) { this.closed = true; this.o.onClose?.(); }
  }
}

function setup(withGaveUp = false) {
  const store = new Map<string, string>([[TOKEN_KEY, TOKEN]]);
  const gave: [string, string][] = [];
  // Spread, so this file typechecks with or without the option.
  const extra = withGaveUp ? { onGaveUp: (state: string, notice: string) => void gave.push([state, notice]) } : {};
  const storage = {
    getItem: (k: string) => store.get(k) ?? null,
    setItem: (k: string, v: string) => void store.set(k, v),
    removeItem: (k: string) => void store.delete(k),
  };
  const made: FakeSession[] = [];
  const overlay: boolean[] = [];
  const texts: string[] = [];
  const r = new Reconnector({
    storage, random: () => 1,
    create: (o) => { const s = new FakeSession(o); made.push(s); return s as any; },
    onReconnecting: (v, text) => { overlay.push(v); if (text) texts.push(text); },
    ...extra,
  });
  return { r, made, overlay, store, texts, gave };
}

/** Four server errors in a row: the error give-up branch. */
function failFour(t: { mock: { timers: { tick(ms: number): void } } }, made: FakeSession[]) {
  for (let i = 0; i < 4; i++) {
    made[i].state = "active"; made[i].o.onMessage!();
    made[i].state = "error"; made[i].close();
    t.mock.timers.tick(500);
  }
}

test("backoff doubles from 0.5 s, is capped at 5 s and jitter only shortens it", () => {
  assert.deepEqual([0, 1, 2, 3, 4, 5, 9].map((n) => backoffMs(n, () => 1)), [500, 1000, 2000, 4000, 5000, 5000, 5000]);
  assert.equal(backoffMs(2, () => 0), 1000);
});

test("3 s of silence kills the link; reconnect waits the backoff and re-auths with the token", (t) => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const { r, made, overlay } = setup();
  r.start(); // the token comes from sessionStorage
  assert.equal(made.length, 1);
  assert.equal(made[0].o.token, TOKEN);
  t.mock.timers.tick(SILENCE_MS - 1);
  made[0].o.onMessage!(); // any message re-arms the timer
  t.mock.timers.tick(SILENCE_MS - 1);
  assert.equal(made[0].closed, false);
  t.mock.timers.tick(1);
  assert.ok(made[0].closed);
  assert.deepEqual(overlay, [true]);
  t.mock.timers.tick(499);
  assert.equal(made.length, 1);
  t.mock.timers.tick(1);
  assert.equal(made.length, 2);
  assert.equal(made[1].o.token, TOKEN);
  // The second attempt stays silent: the next retry waits 1 s after the 3 s.
  // (1 ms steps: the mock clock jumps ahead before it fires timers scheduled mid-tick.)
  for (let i = 0; i < SILENCE_MS + 999; i++) t.mock.timers.tick(1);
  assert.equal(made.length, 2);
  t.mock.timers.tick(1);
  assert.equal(made.length, 3);
  // Success resets the backoff and hides the overlay.
  made[2].state = "active";
  made[2].o.onMessage!();
  assert.deepEqual(overlay, [true, true, false]);
  made[2].close();
  t.mock.timers.tick(500);
  assert.equal(made.length, 4);
  r.stop();
});

test("after stop(), start() reads the token from storage, not the first one", (t) => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const { r, made, store } = setup();
  r.start();
  r.stop();
  store.set(TOKEN_KEY, "other");
  r.start();
  assert.equal(made.at(-1)!.o.token, "other");
});

test("a socket close reconnects; superseded and a dropped token stop the loop", (t) => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const a = setup();
  a.r.start();
  a.made[0].close();
  t.mock.timers.tick(500);
  assert.equal(a.made.length, 2);
  a.made[1].state = "superseded";
  a.made[1].close();
  t.mock.timers.tick(60000);
  assert.equal(a.made.length, 2);
  assert.equal(a.overlay.at(-1), false);

  const b = setup();
  b.r.start();
  b.store.delete(TOKEN_KEY); // bye sign_out / expired
  b.made[0].close();
  t.mock.timers.tick(60000);
  assert.equal(b.made.length, 1);
});

test("a server error is retried at most ERROR_RETRIES times in a row, then gives up with the notice", (t) => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const { r, made, texts } = setup();
  r.start();
  const fail = (i: number) => {
    made[i].state = "active"; made[i].o.onMessage!();
    made[i].state = "error"; made[i].close();
  };
  fail(0);
  t.mock.timers.tick(500);
  assert.equal(made.length, 2);
  fail(1); t.mock.timers.tick(500);
  fail(2); t.mock.timers.tick(500);
  assert.equal(made.length, 4);
  fail(3);
  t.mock.timers.tick(60000);
  assert.equal(made.length, 4);
  assert.deepEqual(texts, ["Disconnected (bad_message). Reload to sign in again."]);
});

test("30 s of active resets the error count", (t) => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const { r, made } = setup();
  r.start();
  for (let i = 0; i < 3; i++) {
    made[i].state = "active"; made[i].o.onMessage!();
    made[i].state = "error"; made[i].close();
    t.mock.timers.tick(500);
  }
  assert.equal(made.length, 4);
  made[3].state = "active"; made[3].o.onMessage!();
  for (let i = 0; i < 30; i++) { t.mock.timers.tick(1000); made[3].o.onMessage!(); }
  made[3].state = "error"; made[3].close();
  t.mock.timers.tick(500);
  assert.equal(made.length, 5);
});

// onGaveUp(state, notice) replaces the overlay text in both give-up branches, at most once.
test("onGaveUp: superseded gives up once with the state and notice and shows no overlay text", (t) => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const { r, made, overlay, texts, gave } = setup(true);
  r.start();
  made[0].state = "superseded";
  made[0].close();
  t.mock.timers.tick(60000);
  assert.equal(made.length, 1);
  assert.deepEqual(gave, [["superseded", "bad_message"]]);
  assert.deepEqual(texts, []);
  assert.equal(overlay.at(-1), false);
});

test("onGaveUp: a dropped token gives up once and shows no overlay text", (t) => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const { r, made, overlay, store, texts, gave } = setup(true);
  r.start();
  made[0].state = "active"; made[0].o.onMessage!();
  store.delete(TOKEN_KEY);
  made[0].close();
  t.mock.timers.tick(60000);
  assert.equal(made.length, 1);
  assert.deepEqual(gave, [["active", "bad_message"]]);
  assert.deepEqual(texts, []);
  assert.equal(overlay.at(-1), false);
});

test("onGaveUp: stop() gives up once through the stopped branch and shows no overlay text", (t) => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const { r, made, overlay, texts, gave } = setup(true);
  r.start();
  made[0].state = "active"; made[0].o.onMessage!();
  r.stop(); // closes the session, so `lost` runs with `stopped` set
  t.mock.timers.tick(60000);
  assert.equal(made.length, 1);
  assert.deepEqual(gave, [["active", "bad_message"]]);
  assert.deepEqual(texts, []);
  assert.equal(overlay.at(-1), false);
});

test("onGaveUp: too many server errors give up once with the notice instead of the overlay text", (t) => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const { r, made, overlay, texts, gave } = setup(true);
  r.start();
  failFour(t, made);
  t.mock.timers.tick(60000);
  assert.equal(made.length, 4);
  assert.deepEqual(gave, [["error", "bad_message"]]);
  assert.deepEqual(texts, []);
  assert.equal(overlay.at(-1), false);
});

test("onGaveUp: a successful reconnect never calls it and still hides the overlay", (t) => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const { r, made, overlay, gave } = setup(true);
  r.start();
  made[0].close();
  t.mock.timers.tick(500);
  made[1].state = "active"; made[1].o.onMessage!();
  assert.deepEqual(overlay, [true, false]);
  assert.deepEqual(gave, []);
});

test("onGaveUp: a second close after giving up does not call it again", (t) => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const { r, made, gave } = setup(true);
  r.start();
  made[0].state = "superseded"; made[0].close();
  r.start(); // a later session on the same Reconnector
  made[1].state = "superseded"; made[1].close();
  r.stop();
  t.mock.timers.tick(60000);
  assert.deepEqual(gave, [["superseded", "bad_message"]]);
});

test("without onGaveUp the old overlay text is shown on the error give-up and superseded hides it", (t) => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const a = setup();
  a.r.start();
  failFour(t, a.made);
  assert.deepEqual(a.texts, ["Disconnected (bad_message). Reload to sign in again."]);
  assert.equal(a.overlay.at(-1), true);

  const b = setup();
  b.r.start();
  b.made[0].state = "superseded"; b.made[0].close();
  assert.deepEqual(b.texts, []);
  assert.equal(b.overlay.at(-1), false);
});

test("video is discarded until a keyframe", () => {
  const g = new KeyframeGate();
  assert.equal(g.admits(false), false);
  assert.equal(g.admits(true), true);
  assert.equal(g.admits(false), true);
  g.reset();
  assert.equal(g.admits(false), false);
  assert.equal(g.admits(true), true);
});
