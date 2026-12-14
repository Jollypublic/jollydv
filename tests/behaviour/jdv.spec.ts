// Behaviour scaffold for jdv: the functional tests.
//
//   cd tests/behaviour && npm install
//   DISPLAY=:99 JDV_URL=https://host:port/ JDV_TEST_USER=.. JDV_TEST_PASSWORD=.. node jdv.spec.ts [--host linux|windows] [--dry-run] [--only <test>[,<test>]] (or --only file-quota) [--skip <test>[,<test>]]
//
// `--host windows` runs sign-in, input, reconnect, supersede and toolbar in Chrome and then Edge
// (`channel: 'msedge'`, Chrome's context options), and codec's Chrome cases, labelled `chrome`; `linux`, the default,
// runs the plan below. input (Windows only) clicks the stream's centre once and types
// INPUT_WORD; its PASS means only that the page shows no error notice and the sign-in card did not return: whether
// the word and the click reached the console is the host's verdict, its `browser-key` and `browser-click` lines.
//
// Browsers run headed (run under Xvfb), with ignoreHTTPSErrors. Chrome is Playwright's `channel: 'chrome'`: the
// bundled Chromium can't decode H.264. Credentials come from the environment only. The link cut uses
// `sudo -n tc` on JDV_NETIF. For direct invocation, set JDV_NETIF if eth0 (the suite default) is wrong.
// selftest-client.sh validates an explicit JDV_NETIF or the detected default-route device and passes the same
// device to the suite and cleanup timer. Clipboard opens xfce4-terminal with Control+Alt+T and pastes into it.
// sign-in, resize, reconnect and supersede run in Chrome and in Firefox, clipboard in Chrome only; codec opens both
// itself, per codec.ts's CODEC_CASES: Chrome with no override (H.264) first, then Firefox (VP9), then Chrome with
// `?codec=h264` and `?codec=vp9`; on `--host windows`, Chrome's two H.264 cases alone. supersede signs a second browser of the same kind in with the same account and checks the first is told
// it was superseded while the second keeps the session. toolbar checks
// the one JDV toolbar in both browsers: its corner, opacity and controls, the local pointer over it, a drag, and the
// corner kept over a reload, which resumes the session without a sign-in. session, Chrome only
// and last, runs one shell line in xfce4-terminal: the desktop must be a logind session of the jdv service with a
// runtime directory, where the Firefox snap starts; XFCE's logout then ends it.
// file-quota (Linux, Chrome only) needs a jdvd started with `--file-quota-transfers 3`, so only `--only file-quota`
// runs it, never the whole suite, and `--dry-run` lists it on an `opt-in` line of its own: four 1 KiB uploads, the
// first three stored, the fourth refused `quota` with 59 or 60 min to wait.
// audio (Chrome and Firefox, on the page's own transport) plays a 5 s tone in xfce4-terminal with python3 and paplay,
// then again with Sound off, then switches it back on; audio.ts judges the hook's audio.
// Each run prints `PASS <test> <browser>` or `FAIL <test> <browser>: <first line>`;
// audio's line also names the page's transport (`over webtransport` or `over websocket`).
import { execFileSync } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { pastedInOrder } from "./clipboard.ts";
import { codecCases, mismatch } from "./codec.ts";
import { cornerOf, type Box, type Corner } from "./corner.ts";
import { painted, tiled, type Hook } from "./frames.ts";
import { pace } from "./pace.ts";
import { recovered, type Sample } from "./reconnect.ts";
import { resized, type Size } from "./resize.ts";
import { loginReal, sessionLine } from "./logind_session.ts";
import { CLEANUP_LINE, REPLAY_LINE, judge, strokes, toneLine, type AudioSample, type Phase } from "./audio.ts";
import { withTempFile } from "./temp_file.ts";
import { NOTICE, superseded } from "./supersede.ts";
import { BLOCKED_MS, SIGN_IN_MS, blockedVerdict, dropUdp, undropUdp, verdict, withTransport, type THook } from "./transport.ts";

type Page = import("playwright").Page;
type Ctx = { url: string; user: string; password: string; shots: string; host: string };

const TESTS = ["sign-in", "input", "resize", "clipboard", "reconnect", "codec", "supersede", "toolbar", "files", "transport", "audio", "session"] as const;
/** Thrown by a test that does not apply on this jdvd; printed as `SKIP`. */
class Skip extends Error {}
/** The word input types: letters QWERTY, QWERTZ and AZERTY all place alike. The host's `browser-key` line checks it. */
export const INPUT_WORD = "debug";
/** Cases only `--only` runs, never the whole suite: each needs a jdvd started for it. */
const OPT_IN = ["file-quota"] as const;
type Name = (typeof TESTS)[number] | (typeof OPT_IN)[number];
type Kind = "chrome" | "firefox" | "edge";
const BOTH = ["chrome", "firefox"] as const;
const WIN = ["chrome", "edge"] as const;
/** Each host's tests, in run order, with their browsers (Windows has no Firefox). */
const HOSTS: Record<string, Partial<Record<Name, readonly string[]>>> = {
  linux: { "sign-in": BOTH, resize: BOTH, clipboard: ["chrome"], reconnect: BOTH, codec: ["chrome+firefox"], supersede: BOTH,
    toolbar: BOTH, files: BOTH, transport: BOTH, audio: BOTH, session: ["chrome"] },
  windows: { "sign-in": WIN, input: WIN, reconnect: WIN, supersede: WIN, toolbar: WIN, codec: ["chrome"] },
};
/** Each host's OPT_IN cases with their browsers: file-quota in Chrome only. */
const HOSTS_OPT_IN: Record<string, Partial<Record<Name, readonly string[]>>> = {
  linux: { "file-quota": ["chrome"] },
  windows: {},
};
const env = (k: string) => process.env[k] ?? "";
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
/** Multiplies the first-frame, tile and clipboard waits; only the unit tests set it (against the fake). */
const SCALE = Number(env("JDV_WAIT_SCALE") || 1);

/** `pin` false opens the page with no `transport=ws` (only `transport` asks). */
async function open(pw: typeof import("playwright"), kind: Kind, c: Ctx, query = "", pin = true) {
  const browser = kind === "firefox"
    ? await pw.firefox.launch({ headless: false })
    : await pw.chromium.launch({ channel: kind === "edge" ? "msedge" : "chrome", headless: false });
  const context = await browser.newContext({ // Edge takes Chrome's options
    ignoreHTTPSErrors: true,
    ...(kind !== "firefox" ? { permissions: ["clipboard-read", "clipboard-write"] } : {}),
  });
  try {
    const page = await context.newPage();
    await paced();
    await page.goto(c.url + withTransport(query, pin));
    await signIn(page, c);
    return { browser, page };
  } catch (e) {
    await browser.close();
    throw e;
  }
}

const loads: number[] = [];
/** Waits so that fewer than 7 page loads fall in any 60 s (scaled), then records this one. */
async function paced() {
  const ms = pace(loads, Date.now(), SCALE);
  if (ms > 0) await sleep(ms);
  loads.push(Date.now());
}

async function signIn(page: Page, c: Ctx) {
  await page.fill("input[name=user]", c.user);
  await page.fill("input[name=password]", c.password);
  await page.click("button[type=submit]");
}

const hook = (p: Page) => p.evaluate(() => (window as unknown as { __jdv?: Hook }).__jdv ?? null);

/** Polls window.__jdv every 250 ms (scaled) for up to `ms` until `ok`; returns the last snapshot and verdict. */
async function poll(p: Page, ok: (j: Hook | null) => boolean, ms: number) {
  const end = Date.now() + ms * SCALE;
  for (let j = await hook(p); ; j = await hook(p)) {
    if (ok(j) || Date.now() >= end) return { j, ok: ok(j) };
    await sleep(250 * SCALE);
  }
}

/** Polls page.evaluate(fn, arg) every 250 ms (scaled) for up to `ms`; false on timeout. No eval, so the app's CSP allows it. */
async function waitFor<A>(p: Page, fn: (a: A) => boolean, arg: A, ms: number): Promise<boolean> {
  const end = Date.now() + ms * SCALE;
  for (;;) {
    if (await p.evaluate(fn, arg)) return true;
    if (Date.now() >= end) return false;
    await sleep(250 * SCALE);
  }
}

/** Waits for the first decoded frame through window.__jdv (`painted`). */
async function firstFrame(p: Page, timeout = 30_000): Promise<Hook> {
  const { j, ok } = await poll(p, painted, timeout);
  if (!ok) throw new Error(j?.state === "active" ? "no frame decoded" : "no active session");
  return j!;
}

type Seen = { now: Size | null; want: Size };
/** The picture's size (the first canvas in #app, sized from each decoded frame) and the viewport in device px. */
const seen = (p: Page) => p.evaluate((): Seen => {
  const c = document.querySelector<HTMLCanvasElement>("#app canvas");
  return { now: c && { width: c.width, height: c.height },
    want: { width: innerWidth * devicePixelRatio, height: innerHeight * devicePixelRatio } };
});

/** Polls for up to `ms` until `resized` says the remote desktop matches the viewport; returns its size. */
async function remoteResize(p: Page, before: Size | null, ms = 15_000): Promise<Size> {
  let s = await seen(p);
  for (let waited = 0; !resized(before, s.now, s.want); waited += 250) {
    if (waited >= ms) throw new Error(`remote desktop stayed at ${s.now ? `${s.now.width}x${s.now.height}` : "no size"}`);
    await p.waitForTimeout(250);
    s = await seen(p);
  }
  return s.now!;
}

/** A screenshot diff of the test app's window (#app) only; the first run records the baseline. */
async function shotDiff(p: Page, c: Ctx, name: string) {
  mkdirSync(c.shots, { recursive: true });
  const png = await p.locator("#app").screenshot();
  const base = `${c.shots}/${name}.png`;
  if (!existsSync(base)) return writeFileSync(base, png);
  if (!readFileSync(base).equals(png)) {
    writeFileSync(`${c.shots}/${name}.actual.png`, png);
    throw new Error(`screenshot ${name} differs from its baseline`);
  }
}

/** Four of the toolbar's controls, each found by role and exact name, collapsed and expanded. */
const CONTROLS = ["Sign out", "Fullscreen", "Ctrl+Alt+Del", "Alt+Tab"];
type Pt = { x: number; y: number };
type Bar = { stray: number; opacity: number; inBar: boolean; cursor: string; layerHidden: boolean;
  view: { width: number; height: number }; pic: Pt };
/** The toolbar's state in the page, and the element at `at` (the handle's centre) when given. */
const bar = (p: Page, at: Pt | null = null) => p.evaluate((pt): Bar => {
  const app = document.querySelector("#app")!;
  const tb = app.querySelector(".jdv-toolbar");
  const hit = pt && document.elementFromPoint(pt.x, pt.y);
  const pic = app.querySelector("canvas")!.getBoundingClientRect();
  return { stray: [...app.querySelectorAll("button")].filter((b) => !tb?.contains(b)).length,
    opacity: tb ? Number(getComputedStyle(tb).opacity) : NaN, inBar: !!(hit && tb?.contains(hit)),
    cursor: hit ? getComputedStyle(hit).cursor : "", layerHidden: !!app.querySelectorAll("canvas")[1]?.hidden,
    view: { width: innerWidth, height: innerHeight }, pic: { x: pic.x + pic.width / 2, y: pic.y + pic.height / 2 } };
}, at);
const handleOf = (p: Page) => p.getByRole("button", { name: "JollyDV toolbar", exact: true });
async function handleBox(p: Page, check: string): Promise<Box> {
  const b = await handleOf(p).boundingBox();
  if (!b) throw new Error(`${check}: no handle named "JollyDV toolbar"`);
  return b;
}
async function cornerIs(p: Page, check: string, want: Corner) {
  const got = cornerOf(await handleBox(p, check), (await bar(p)).view);
  if (got !== want) throw new Error(`${check}: handle at ${got ?? "no corner"}, wanted ${want}`);
}
async function controlsFound(p: Page, check: string) {
  for (const name of CONTROLS) {
    const n = await p.getByRole("button", { name, exact: true }).count();
    if (n !== 1) throw new Error(`${check}: ${n} buttons named "${name}", wanted 1`);
  }
}

const tc = (...a: string[]) => execFileSync("sudo", ["-n", "tc", ...a], { stdio: "pipe" });
const netem = (dev: string) => ["qdisc", "add", "dev", dev, "root", "netem", "loss", "100%"];
const uncut = (dev: string) => { try { tc("qdisc", "del", "dev", dev, "root"); } catch { /* none present */ } };

/** The hook's audio fields the audio test reads. */
type AHook = THook & { audio?: { offered?: boolean; running?: boolean; played?: number; level?: number } };

/** Runs one test; a note it returns follows its PASS line (audio's transport). */
async function run(name: Name, browserName: string, pw: typeof import("playwright"), c: Ctx): Promise<string | void> {
  const kind = browserName as Kind; // codec ignores it and opens its own browsers
  if (name === "sign-in") {
    const { browser, page } = await open(pw, kind, c);
    try {
      await firstFrame(page);
      // The first keyframe's screen is refined 500 ms after its ack.
      if (!(await poll(page, tiled, 15_000)).ok) throw new Error("no lossless tile drawn");
      await shotDiff(page, c, `sign-in-${kind}`); // one baseline per browser: their renders differ
    } finally { await browser.close(); }
  } else if (name === "input") {
    // The console's own record is the verdict (its `browser-key` and `browser-click` lines); here only the page is checked.
    const { browser, page } = await open(pw, kind, c);
    try {
      await firstFrame(page);
      const box = await page.locator("#app canvas").first().boundingBox();
      if (!box) throw new Error("input: the stream has no box");
      await page.mouse.click(box.x + box.width / 2, box.y + box.height / 2);
      await page.keyboard.type(INPUT_WORD);
      await sleep(1000 * SCALE);
      const card = await page.evaluate(() => ({ form: !!document.querySelector("input[name=user]"),
        text: document.body.innerText || "" }));
      if (card.form) throw new Error("input: the sign-in card returned");
      const j = (await hook(page)) as (Hook & { notice?: string }) | null;
      if (j?.state !== "active" || j.notice) {
        throw new Error(`input: session ${j?.state ?? "without a hook"}${j?.notice ? `, notice ${j.notice}` : ""}`);
      }
    } finally { await browser.close(); }
  } else if (name === "resize") {
    const { browser, page } = await open(pw, kind, c);
    try {
      await firstFrame(page);
      const before = await remoteResize(page, null); // the mount's own: the session may be at the last browser's
      await page.setViewportSize({ width: 800, height: 600 });
      await remoteResize(page, before);
    } finally { await browser.close(); }
  } else if (name === "clipboard") {
    // Two texts, so a paste of the one written before the latest fails.
    const { browser, page } = await open(pw, kind, c);
    const write = (s: string) => page.evaluate((t) => navigator.clipboard.writeText(t), s);
    try {
      await firstFrame(page);
      await page.locator("#app").click();
      await page.keyboard.press("Control+Alt+T"); // XFCE's terminal shortcut
      await sleep(3000 * SCALE);
      const t = Date.now(), old = `jdv-old-${t}`, fresh = `jdv-new-${t}`;
      for (const s of [old, fresh]) {
        await write(s);
        await page.keyboard.press("Control+V"); // local -> remote
        await sleep(3000 * SCALE);
      }
      await write("");
      await page.keyboard.press("Control+Shift+A"); // xfce4-terminal: select all
      await page.keyboard.press("Control+Shift+C"); // remote -> local
      const end = Date.now() + 15_000 * SCALE;
      while (!pastedInOrder(await page.evaluate(() => navigator.clipboard.readText()), old, fresh)) {
        if (Date.now() >= end) throw new Error("remote terminal shows no new paste after the old");
        await sleep(250 * SCALE);
      }
    } finally {
      try { // clear the line and close the terminal
        await page.keyboard.press("Control+U");
        await page.keyboard.type("exit");
        await page.keyboard.press("Enter");
      } finally { await browser.close(); }
    }
  } else if (name === "reconnect") {
    const dev = env("JDV_NETIF") || "eth0";
    const { browser, page } = await open(pw, kind, c);
    const clean = () => { uncut(dev); process.exit(1); };
    process.once("SIGINT", clean);
    process.once("SIGTERM", clean);
    uncut(dev);
    try {
      await firstFrame(page);
      const samples: Sample[] = [];
      const snap = async () => {
        const j = await hook(page);
        samples.push({ state: j?.state ?? "none", stats: JSON.stringify(j?.stats ?? null) });
      };
      await snap();
      tc(...netem(dev));
      const end = Date.now() + 10_000;
      while (Date.now() < end) { await snap(); await sleep(500); }
      uncut(dev);
      const deadline = Date.now() + 60_000;
      while (Date.now() < deadline && !recovered(samples)) { await sleep(500); await snap(); }
      if (!recovered(samples)) throw new Error("session did not drop and come back after the link cut");
    } finally {
      process.off("SIGINT", clean);
      process.off("SIGTERM", clean);
      uncut(dev);
      await browser.close();
    }
  } else if (name === "supersede") {
    const a = await open(pw, kind, c);
    let b: Awaited<ReturnType<typeof open>> | undefined;
    try {
      await firstFrame(a.page);
      b = await open(pw, kind, c);
      await firstFrame(b.page);
      // The superseded page reloads to the sign-in card, so its hook is gone: read the card.
      await waitFor(a.page, (n: string) => !!document.querySelector("input[name=user]") &&
        (document.body.innerText || "").includes(n), NOTICE, 15_000); // soft: the checks below name what is missing
      const first = await a.page.evaluate(() => ({ form: !!document.querySelector("input[name=user]"),
        text: document.body.innerText || "" }));
      await sleep(2000 * SCALE); // the first must not take the session back
      const second = await hook(b.page);
      if (!superseded(first, second)) {
        throw new Error(!first.form || !first.text.includes(NOTICE) ? "first browser did not show the sign-in card"
          : `second browser is ${second?.state ?? "without a hook"} 2 s later`);
      }
    } finally {
      try { await b?.browser.close(); } finally { await a.browser.close(); }
    }
  } else if (name === "toolbar") {
    const { browser, page } = await open(pw, kind, c);
    try {
      await firstFrame(page);
      const idle = await bar(page);
      if (idle.stray) throw new Error(`buttons: ${idle.stray} in #app outside .jdv-toolbar`);
      await cornerIs(page, "first corner", "bottom-right");
      if (idle.opacity !== 0.5) throw new Error(`collapsed opacity: ${idle.opacity}, wanted 0.5`);
      await controlsFound(page, "collapsed");
      await page.mouse.move(idle.pic.x, idle.pic.y);
      await handleOf(page).hover();
      const end = Date.now() + 500;
      let open1 = await bar(page);
      while (open1.opacity !== 1 && Date.now() < end) { await sleep(50); open1 = await bar(page); }
      if (open1.opacity !== 1) throw new Error(`hover opacity: ${open1.opacity} after 500 ms, wanted 1`);
      await controlsFound(page, "expanded");
      const h = await handleBox(page, "pointer");
      const mid = { x: h.x + h.width / 2, y: h.y + h.height / 2 };
      const at = await bar(page, mid);
      if (!at.inBar) throw new Error("pointer: the element at the handle's centre is outside the toolbar");
      if (!at.cursor || at.cursor === "none") throw new Error(`pointer: cursor ${at.cursor || "unset"} over the handle`);
      if (!at.layerHidden) throw new Error("remote cursor layer: not hidden over the toolbar");
      await page.mouse.move(mid.x, mid.y);
      await page.mouse.down();
      await page.mouse.move(100, 100, { steps: 10 });
      await page.mouse.up();
      await cornerIs(page, "drag", "top-left");
      await paced();
      await page.reload();
      await firstFrame(page); // the tab's token resumes the session: no sign-in card
      await cornerIs(page, "after reload", "top-left");
    } finally { await browser.close(); }
  } else if (name === "files") {
    // Upload, a second upload renamed, download, a refused name, a cancel.
    const { browser, page } = await open(pw, kind, c);
    type FState = { offers: { name: string; size: number }[]; transfers: { name?: string; state: string; bytes: number; reason?: string }[] };
    // The predicates take (state, arg); the page function's source embeds them, as the app's CSP forbids eval.
    const until = async (fn: (s: FState, a: string) => boolean, arg: string, what: string, ms = 60_000) => {
      const src = `(a) => (${fn.toString()})(window.__jdvFiles, a)`;
      const wrapped = Object.assign((_a: string) => false, { toString: () => src });
      if (await waitFor(page, wrapped, arg, ms)) return;
      const last = await page.evaluate(() => JSON.stringify((window as unknown as { __jdvFiles?: unknown }).__jdvFiles));
      throw new Error(`files: ${what} not seen in ${ms / 1000} s (last state ${last})`);
    };
    const base = `jdv-beh-${Date.now()}-${kind}`;
    const mib = 1048576;
    const send = (name: string, buffer: Buffer) =>
      page.locator("input[type=file]").setInputFiles({ name, mimeType: "application/octet-stream", buffer });
    try {
      await firstFrame(page);
      await handleOf(page).hover(); // opens the toolbar
      await page.getByRole("button", { name: "Files", exact: true }).click();
      const data = randomBytes(3 * mib);
      const sum = createHash("sha256").update(data).digest("hex");
      await send(`${base}-1.bin`, data);
      await until((s, n) => s.transfers.some((t) => t.name === n && t.state === "done") &&
        s.offers.some((o) => o.name === n && o.size === 3145728), `${base}-1.bin`, "the first upload's receipt and listing");
      await send(`${base}-1.bin`, data);
      await until((s, n) => s.offers.some((o) => o.name === n), `${base}-1 (1).bin`, "the renamed second copy");
      const row = page.locator("div", { has: page.locator(`span:text-is("${base}-1.bin (3.0 MB)")`) })
        .getByRole("button", { name: "Download", exact: true }).last();
      const [dl] = await Promise.all([page.waitForEvent("download", { timeout: 60_000 * SCALE }), row.click()]);
      const got = createHash("sha256").update(readFileSync(await dl.path())).digest("hex");
      if (got !== sum) throw new Error("files: the downloaded file's SHA-256 differs from the original's");
      await send("con.txt", Buffer.from("x"));
      await until((s) => s.transfers.some((t) => t.name === "con.txt" && t.state === "failed" && t.reason === "bad_name"),
        "", "con.txt refused by the client", 10_000);
      const big = `${base}-2.bin`;
      // The file must outlive the upload: the page reads it lazily, so the whole wait and the cancel sit inside.
      await withTempFile(big, randomBytes(64 * mib), async (path) => {
        await page.locator("input[type=file]").setInputFiles(path);
        await until((s, n) => s.transfers.some((t) => t.name === n && t.state === "uploading" && t.bytes >= 32 * 1048576),
          big, "the 64 MiB upload at half");
        await page.locator("div", { has: page.locator(`span:has-text("${big}")`) })
          .getByRole("button", { name: "Cancel", exact: true }).last().click();
        await until((s, n) => s.transfers.some((t) => t.name === n && t.state === "failed"), big, "the cancelled upload failed", 20_000);
      });
      await sleep(3000 * SCALE);
      const left = await page.evaluate((n) => (window as unknown as { __jdvFiles: FState }).__jdvFiles.offers
        .some((o) => o.name.startsWith(n)), `${base}-2`);
      if (left) throw new Error("files: the cancelled upload is listed");
    } finally { await browser.close(); }
  } else if (name === "transport") {
    // WebTransport, then `?transport=ws`, then the fallback with UDP blocked; SKIP when GET /transports says null.
    const dev = env("JDV_NETIF") || "eth0";
    const check = async (query: string, want: "webtransport" | "websocket", pin: boolean) => {
      const { browser, page } = await open(pw, kind, c, query, pin);
      try {
        if (!pin) {
          const t = await page.evaluate(() => fetch("/transports").then((r) => r.json()));
          if (t?.webtransport == null) throw new Skip();
        }
        const { j } = await poll(page, painted, SIGN_IN_MS);
        const bad = verdict(j as THook | null, want);
        if (bad) throw new Error(`${query || "no override"}: ${bad}`);
      } finally { await browser.close(); }
    };
    await check("", "webtransport", false);
    await check("?transport=ws", "websocket", true);
    const clean = () => { undropUdp(dev).forEach((a) => { try { tc(...a); } catch { /* none */ } }); process.exit(1); };
    process.once("SIGINT", clean);
    process.once("SIGTERM", clean);
    try {
      for (const a of dropUdp(dev)) tc(...a);
      const t0 = Date.now();
      const { browser, page } = await open(pw, kind, c, "", false);
      try {
        const { j } = await poll(page, painted, BLOCKED_MS - (Date.now() - t0));
        const bad = blockedVerdict(j as THook | null, Date.now() - t0);
        if (bad) throw new Error(`UDP blocked: ${bad}`);
      } finally { await browser.close(); }
    } finally {
      process.off("SIGINT", clean);
      process.off("SIGTERM", clean);
      for (const a of undropUdp(dev)) { try { tc(...a); } catch { /* none */ } }
    }
  } else if (name === "file-quota") {
    // jdvd runs with `--file-quota-transfers 3`.
    const { browser, page } = await open(pw, kind, c);
    type T = { name?: string; state: string; reason?: string; retry_after_s?: number };
    type Seen = { files: { transfers: T[] } | null; rows: string[] };
    const look = () => page.evaluate((): Seen => ({
      files: (window as unknown as { __jdvFiles?: Seen["files"] }).__jdvFiles ?? null,
      rows: [...document.querySelectorAll("span")].map((s) => s.textContent ?? "") }));
    /** Polls until the upload named `n` is done or failed; its transfer and the rows' texts then. */
    const ended = async (n: string) => {
      const end = Date.now() + 60_000 * SCALE;
      for (;;) {
        const s = await look();
        const t = s.files?.transfers.find((x) => x.name === n && (x.state === "done" || x.state === "failed"));
        if (t) return { t, rows: s.rows };
        if (Date.now() >= end) throw new Error(`file-quota: ${n} not ended in 60 s (last state ${JSON.stringify(s.files)})`);
        await sleep(250 * SCALE);
      }
    };
    const outcome = (t: T) => [t.state, t.reason].filter(Boolean).join(" ");
    const base = `jdv-quota-${Date.now()}`;
    try {
      await firstFrame(page);
      await handleOf(page).hover(); // opens the toolbar
      await page.getByRole("button", { name: "Files", exact: true }).click();
      for (let n = 1; n <= 4; n++) { // one after another: each waits for the last to end
        const file = `${base}-${n}.bin`;
        await page.locator("input[type=file]").setInputFiles({ name: file, mimeType: "application/octet-stream",
          buffer: randomBytes(1024) });
        const { t, rows } = await ended(file);
        if (n < 4) {
          if (t.state !== "done") throw new Error(`file-quota: ${file} ${outcome(t)}, wanted done`);
          continue;
        }
        if (t.state !== "failed" || t.reason !== "quota") throw new Error(`file-quota: ${file} ${outcome(t)}, wanted failed quota`);
        const r = t.retry_after_s;
        if (!Number.isInteger(r) || r! < 3540 || r! > 3600) throw new Error(`file-quota: retry_after_s ${r}, wanted 3540 to 3600`);
        const row = rows.find((x) => x.startsWith(`${file}: `)) ?? "";
        if (!/refused: hourly limit reached, try again in (59|60) min/.test(row)) {
          throw new Error(`file-quota: the row reads "${row}"`);
        }
      }
    } finally { await browser.close(); }
  } else if (name === "audio") {
    // The page picks its transport (no `transport=ws`), named on the line.
    const { browser, page } = await open(pw, kind, c, "", false);
    const sound = page.getByRole("button", { name: "Sound", exact: true });
    const samples: AudioSample[] = [];
    let transport = "unreported";
    const audio = async () => {
      const j = (await hook(page)) as AHook | null;
      transport = j?.transport ?? transport;
      return j?.audio;
    };
    /** Polls the hook every 100 ms (scaled) for `ms`, each sample marked `phase`. */
    const sample = async (phase: Phase, ms: number) => {
      const pressed = await sound.getAttribute("aria-pressed");
      for (const end = Date.now() + ms * SCALE; Date.now() < end; await sleep(100 * SCALE)) {
        const a = await audio();
        samples.push({ phase, played: a?.played ?? 0, level: a?.level ?? 0, pressed });
      }
    };
    /** Clicks Sound in the opened toolbar, then gives the keys back to the session: while focus is on the button,
     *  page_input.ts keeps every key in the toolbar, so nothing typed would reach the terminal. The
     *  gesture's click took pointer lock (pointer.ts), which keeps the pointer off the toolbar until it is released
     *  (a hover on it then times out), so the lock goes first. */
    const toggle = async () => {
      await page.evaluate(() => document.exitPointerLock());
      await handleOf(page).hover();
      await sound.click();
      await page.evaluate(() => (document.activeElement as HTMLElement | null)?.blur());
    };
    /** Types `s` and Enter. Shifted characters go as Shift chords: the page sends physical keys (audio.ts). */
    const line = async (s: string) => {
      for (const k of strokes(s)) await ("press" in k ? page.keyboard.press(k.press) : page.keyboard.type(k.type));
      await page.keyboard.press("Enter");
    };
    try {
      await firstFrame(page);
      const box = await page.locator("#app canvas").first().boundingBox();
      if (!box) throw new Error("the stream has no box");
      await page.mouse.click(box.x + box.width / 2, box.y + box.height / 2); // the user gesture the page's audio needs
      await poll(page, (h) => !!(h as AHook | null)?.audio?.running, 5_000);
      const a = await audio();
      if (!a?.running) throw new Error(a?.offered ? "audio offered but not running after the click" : "audio not offered");
      await page.keyboard.press("Control+Alt+T"); // XFCE's terminal shortcut
      await sleep(3000 * SCALE);
      await line(toneLine());
      await sample("tone", 10_000); // python3 writes the file, then the 5 s tone
      await toggle();
      await sleep(500 * SCALE);
      await line(REPLAY_LINE); // the same file: the tone starts as the line runs
      await sample("muted", 2_500);
      await toggle(); // the rest of the replayed tone must be heard: the muted phase had a tone to silence
      await sample("unmuted", 3_000);
      const bad = judge(samples);
      if (bad) throw new Error(bad);
      return ` over ${transport}`;
    } catch (e) {
      throw new Error(`${(e as Error).message.split("\n")[0]} (over ${transport})`);
    } finally {
      try { // stop the tone, remove the file and close the terminal
        await page.keyboard.press("Control+C");
        await line(CLEANUP_LINE);
      } finally { await browser.close(); }
    }
  } else if (name === "session") {
    // Through xfce4-terminal, as clipboard does.
    const { browser, page } = await open(pw, kind, c);
    const write = (s: string) => page.evaluate((t) => navigator.clipboard.writeText(t), s);
    const paste = async (s: string) => {
      await write(s);
      await page.keyboard.press("Control+V");
      await sleep(3000 * SCALE); // the paste is asynchronous: an Enter at once runs the empty line
      await page.keyboard.press("Enter");
    };
    let out = false;
    try {
      await firstFrame(page);
      await page.locator("#app").click();
      await page.keyboard.press("Control+Alt+T");
      await sleep(3000 * SCALE);
      const t = Date.now();
      await paste(sessionLine(t));
      const end = Date.now() + 120_000 * SCALE; // the snap's first start may take most of its 90 s
      for (;;) {
        await sleep(2000 * SCALE);
        await page.keyboard.press("Control+Shift+A");
        await page.keyboard.press("Control+Shift+C");
        await sleep(500 * SCALE);
        if (loginReal(await page.evaluate(() => navigator.clipboard.readText()), t)) break;
        if (Date.now() >= end) throw new Error("the terminal shows no login session within 120 s");
      }
      await paste("xfce4-session-logout --logout");
      out = true;
      const msg = "Your desktop session ended";
      if (!await waitFor(page, (n: string) => !!document.querySelector("input[name=user]") &&
        document.body.innerText.includes(n), msg, 20_000)) throw new Error(`${msg} not shown within 20 s`);
    } finally {
      try { // stop the line and close the terminal unless the session was logged out
        if (!out) {
          await page.keyboard.press("Control+C");
          await page.keyboard.type("exit");
          await page.keyboard.press("Enter");
        }
      } finally { await browser.close(); }
    }
  } else {
    // The label names the browsers whose cases run: `chrome+firefox` all, `chrome` (Windows) Chrome's only.
    for (const [kind, query, want] of codecCases(c.host).filter(([k]) => browserName.split("+").includes(k))) {
      const { browser, page } = await open(pw, kind, c, query);
      try {
        const bad = mismatch(kind, query, want, (await firstFrame(page)).codec);
        if (bad) throw new Error(bad);
      } finally { await browser.close(); }
    }
  }
}

/** `--host`'s set (`linux` without it); exits 2 on another or a missing value. */
function hostSet(argv: string[]) {
  const i = argv.indexOf("--host");
  const host = i < 0 ? "linux" : argv[i + 1] ?? "";
  if (!Object.hasOwn(HOSTS, host)) {
    console.error(`--host: unknown host ${host || "(none given)"}; known: ${Object.keys(HOSTS).join(",")}`);
    process.exit(2);
  }
  return { host, set: HOSTS[host], optIn: HOSTS_OPT_IN[host] ?? {} };
}

/** The host's tests `--only` names, in its order then its opt-in cases'; the tests alone without it. `--skip` then
 *  leaves out the tests it names (added while the selftest left audio out; it no longer passes it). Exits 2 on a name outside both. */
function selected(argv: string[], host: string, set: Partial<Record<Name, readonly string[]>>,
  optIn: Partial<Record<Name, readonly string[]>>): Name[] {
  const all = Object.keys(set) as Name[];
  const known = [...all, ...Object.keys(optIn) as Name[]];
  const named = (flag: string) => {
    const i = argv.indexOf(flag);
    if (i < 0) return undefined;
    const names = (argv[i + 1] ?? "").split(",").filter(Boolean);
    const bad = names.filter((n) => !(known as string[]).includes(n));
    if (!names.length || bad.length) {
      console.error(`${flag}: unknown test ${bad.join(",") || "(none given)"}; ${host} tests: ${known.join(",")}`);
      process.exit(2);
    }
    return names;
  };
  const only = named("--only"), skip = named("--skip") ?? [];
  return (only ? known.filter((t) => only.includes(t)) : all).filter((t) => !skip.includes(t));
}

async function main() {
  const argv = process.argv.slice(2);
  const { host, set: suiteSet, optIn } = hostSet(argv);
  const tests = selected(argv, host, suiteSet, optIn);
  const set = { ...suiteSet, ...optIn };
  if (process.argv.includes("--dry-run")) {
    for (const t of tests) console.log(t);
    const opt = Object.keys(optIn);
    if (opt.length) console.log(`opt-in (--only): ${opt.join(",")}`);
    console.log(`credentials: JDV_TEST_USER ${env("JDV_TEST_USER") ? "set" : "unset"}, ` +
      `JDV_TEST_PASSWORD ${env("JDV_TEST_PASSWORD") ? "set" : "unset"}`);
    return;
  }
  const c: Ctx = { url: env("JDV_URL"), user: env("JDV_TEST_USER"), password: env("JDV_TEST_PASSWORD"),
    shots: env("JDV_SHOTS") || "screenshots", host };
  if (!c.url || !c.user || !c.password) throw new Error("JDV_URL, JDV_TEST_USER and JDV_TEST_PASSWORD are required");
  const pw = await import("playwright");
  let failed = 0;
  for (const t of tests) {
    for (const b of set[t]!) {
      try { const note = await run(t, b, pw, c); console.log(`PASS ${t} ${b}${note ?? ""}`); }
      catch (e) {
        if (e instanceof Skip) { console.log(`SKIP ${t} ${b}`); continue; }
        failed++; console.log(`FAIL ${t} ${b}: ${(e as Error).message.split("\n")[0]}`); }
    }
  }
  process.exitCode = failed ? 1 : 0;
}

await main();
