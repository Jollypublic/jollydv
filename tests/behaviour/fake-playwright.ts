// A stand-in for Playwright for suite.test.ts: `node --import ./fake-playwright.ts
// jdv.spec.ts` resolves `playwright` to this file, so the real `run` path executes without a browser.
// Every launch appends its browser to $FAKE_PW_LOG; $FAKE_PW_FAIL names a browser whose waits and hook reads
// time out. Screenshots return the browser's name, so two browsers never render the same bytes. `evaluate` also
// reports the picture's size, which follows `setViewportSize` from 1280x720 unless $FAKE_PW_STUCK names the
// browser, and the hook's `frames` and `tiles`: 1, or $FAKE_PW_FRAMES and $FAKE_PW_TILES. The page models the remote
// terminal: each Control+V appends the last text written to the clipboard, or the one before it when
// $FAKE_PW_STALE names the browser, and a clipboard read returns the terminal's text. A later launch of
// the same browser supersedes the earlier page: it shows the sign-in card with the notice
// and has no hook, unless $FAKE_PW_KEEP names the browser, whose earlier page then stays `active`. The hook's `codec` is a
// `codec=` query's given to `goto`, else $FAKE_PW_CODEC for Chrome when set, else h264 for Chrome and vp9 for
// Firefox. Enter runs the terminal's last line: a session line for time t
// prints the login session's four lines unless $FAKE_PW_MUTE names the browser, and `xfce4-session-logout --logout`
// ends the session, which the wait for the sign-in card needs. Chromium's launch is `chrome` for `channel: "chrome"`
// and `edge` for `channel: "msedge"`, and refuses any other channel. Each `mouse.click` appends
// `click <browser> <x>,<y>` and each `keyboard.type` `type <browser> <text>` to $FAKE_PW_INPUT_LOG; the stream's
// canvas (`#app canvas`) has the box 100,50 1000x600, so its centre is 600,350. Each
// `setInputFiles` of a named buffer appends `<name> <bytes>` to $FAKE_PW_UPLOAD_LOG and is an upload; a page
// function reading `__jdvFiles` and the rows' `textContent` gets the Files state, the first $FAKE_PW_QUOTA (3)
// uploads done and listed and the rest failed `quota` with `retry_after_s` $FAKE_PW_RETRY_S (3600).
// Sound: a click on the control named "Sound" toggles its `aria-pressed` and, unless
// $FAKE_PW_NOMUTE names the browser, the sound, and leaves focus in the toolbar, where typed keys are lost until a
// `blur()` or a click on the stream. Enter on a typed line holding `paplay` plays the tone for 5 s (scaled by
// $JDV_WAIT_SCALE), the first $FAKE_PW_PLAYS times only when set. The hook's `audio.played` grows by 5 a read while
// the sound is on and drops to 0 when it goes off; its `level` is 0.17 during a tone heard, else 0. The page sends
// each key's physical position, as the real one does (keyboard.ts), on a US layout: `keyboard.type` has no Shift, so
// its `"`, `$` or `(` reach the shell as `'`, `4` or `9`; `press("Shift+Quote")` sends `"`. Only a typed line holding
// `paplay "$f"` plays. A `mouse.click` on the stream's canvas takes pointer lock
// (pointer.ts); while it holds, a hover on the toolbar's handle times out, and an `evaluate` calling
// `exitPointerLock` releases it.
import { appendFileSync } from "node:fs";
import { registerHooks } from "node:module";

registerHooks({
  resolve: (spec, ctx, next) => spec === "playwright" ? { url: import.meta.url, shortCircuit: true } : next(spec, ctx),
});

let launches = 0;
const latest: Record<string, number> = {};

const CHANNELS: Record<string, string> = { chrome: "chrome", msedge: "edge" };
/** A US layout's keys with a shifted character: code, unshifted, shifted. */
const US: [string, string, string][] = [["Backquote", "`", "~"], ["Digit1", "1", "!"], ["Digit2", "2", "@"],
  ["Digit3", "3", "#"], ["Digit4", "4", "$"], ["Digit5", "5", "%"], ["Digit6", "6", "^"], ["Digit7", "7", "&"],
  ["Digit8", "8", "*"], ["Digit9", "9", "("], ["Digit0", "0", ")"], ["Minus", "-", "_"], ["Equal", "=", "+"],
  ["BracketLeft", "[", "{"], ["BracketRight", "]", "}"], ["Backslash", "\\", "|"], ["Semicolon", ";", ":"],
  ["Quote", "'", "\""], ["Comma", ",", "<"], ["Period", ".", ">"], ["Slash", "/", "?"]];
/** What a character typed with no Shift reaches the shell as. */
const unshifted = (c: string) => US.find((k) => k[2] === c)?.[1] ?? c.toLowerCase();
/** What a Shift chord reaches the shell as. */
const shiftedOf = (code: string) => /^Key[A-Z]$/.test(code) ? code.slice(3) : US.find((k) => k[0] === code)?.[2] ?? "";
const input = (line: string) => {
  if (process.env.FAKE_PW_INPUT_LOG) appendFileSync(process.env.FAKE_PW_INPUT_LOG, `${line}\n`);
};

function browser(engine: string) {
  return {
    launch: async (o: { channel?: string } = {}) => {
      const kind = engine === "firefox" ? engine : CHANNELS[o.channel ?? ""];
      if (!kind) throw new Error(`fake: no Chromium channel ${o.channel}`);
      if (process.env.FAKE_PW_LOG) appendFileSync(process.env.FAKE_PW_LOG, `${kind}\n`);
      const id = latest[kind] = ++launches;
      const gone = () => latest[kind] !== id && process.env.FAKE_PW_KEEP !== kind;
      const timeout = () => {
        if (process.env.FAKE_PW_FAIL === kind) throw new Error("Timeout 30000ms exceeded.\n=== logs ===");
      };
      let want = { width: 1280, height: 720 };
      let now = { ...want };
      const written: string[] = [];
      let terminal = "";
      let ended = false;
      let codec = kind === "firefox" ? "vp9" : process.env.FAKE_PW_CODEC || "h264";
      // The toolbar: a 32 px handle 8 px into its corner, opaque while hovered; a drag that
      // starts on the handle snaps to the release point's corner, which a reload keeps unless $FAKE_PW_FORGET
      // names the browser.
      let corner = "bottom-right";
      let hovered = false;
      let mouse = { x: 0, y: 0 };
      let pressed = false;
      const handle = () => ({ x: corner.endsWith("left") ? 8 : want.width - 40,
        y: corner.startsWith("top") ? 8 : want.height - 40, width: 32, height: 32 });
      const onHandle = (p: { x: number; y: number }) => {
        const h = handle();
        return p.x >= h.x && p.x <= h.x + h.width && p.y >= h.y && p.y <= h.y + h.height;
      };
      // $FAKE_PW_TOOLBAR names the handle the page serves: "JollyDV toolbar" unless set.
      const toolbar = process.env.FAKE_PW_TOOLBAR || "JollyDV toolbar";
      const named = new Set([toolbar, "Sign out", "Fullscreen", "Ctrl+Alt+Del", "Alt+Tab"]);
      const isToolbar = (n: string | RegExp) => typeof n === "string" ? n === toolbar : n.test(toolbar);
      const uploads: string[] = [];
      const scale = Number(process.env.JDV_WAIT_SCALE || 1);
      let soundPressed = true, soundOn = true, inBar = false, played = 0, plays = 0, toneUntil = 0, typed = "";
      let locked = false; // pointer lock on the stream's canvas
      const audio = () => {
        if (soundOn) played += 5;
        return { offered: true, running: true, played, level: soundOn && Date.now() < toneUntil ? 0.17 : 0 };
      };
      const filesSeen = () => {
        const quota = Number(process.env.FAKE_PW_QUOTA ?? 3), retry = Number(process.env.FAKE_PW_RETRY_S ?? 3600);
        const transfers = uploads.map((name, id) => id < quota ? { id, name, state: "done", bytes: 1024 }
          : { id, name, state: "failed", bytes: 0, reason: "quota", retry_after_s: retry });
        return { files: { offers: transfers.filter((t) => t.state === "done").map((t) => ({ name: t.name, size: 1024 })),
          transfers }, rows: transfers.map((t) => `${t.name}: ${t.state === "done" ? "done"
          : `refused: hourly limit reached, try again in ${Math.ceil(retry / 60)} min`}`) };
      };
      const page = {
        goto: async (url: string) => {
          if (process.env.FAKE_PW_GOTO_FAIL === kind) throw new Error("net::ERR_CONNECTION_CLOSED");
          codec = /[?&]codec=([^&]*)/.exec(url)?.[1] ?? codec; },
        reload: async () => {
          hovered = false;
          if (process.env.FAKE_PW_FORGET === kind) corner = "bottom-right";
        },
        getByRole: (_role: string, o: { name: string | RegExp }) => ({
          count: async () => typeof o.name === "string" ? (named.has(o.name) ? 1 : 0) : isToolbar(o.name) ? 1 : 0,
          boundingBox: async () => isToolbar(o.name) ? handle() : null,
          hover: async () => {
            if (locked && isToolbar(o.name)) throw new Error("locator.hover: Timeout 30000ms exceeded.");
            const h = handle();
            mouse = { x: h.x + h.width / 2, y: h.y + h.height / 2 };
            hovered = true;
          },
          click: async () => {
            if (o.name !== "Sound") return;
            inBar = true;
            soundPressed = !soundPressed;
            if (process.env.FAKE_PW_NOMUTE === kind) return;
            soundOn = soundPressed;
            if (!soundOn) played = 0;
          },
          getAttribute: async (a: string) => o.name === "Sound" && a === "aria-pressed" ? String(soundPressed) : null,
        }),
        mouse: {
          move: async (x: number, y: number) => {
            mouse = { x, y };
            hovered = onHandle(mouse);
          },
          down: async () => void (pressed = onHandle(mouse)),
          up: async () => {
            const v = mouse.y < want.height / 2 ? "top" : "bottom";
            if (pressed) corner = `${v}-${mouse.x < want.width / 2 ? "left" : "right"}`;
            pressed = hovered = false;
          },
          click: async (x: number, y: number) => {
            inBar = false;
            locked ||= x >= 100 && x <= 1100 && y >= 50 && y <= 650;
            input(`click ${kind} ${x},${y}`);
          },
        },
        fill: async () => {
          if (process.env.FAKE_PW_FILL_FAIL === kind) throw new Error("sign-in form missing");
        }, click: async () => {}, waitForTimeout: async () => {},
        setViewportSize: async (v: typeof want) => {
          want = { ...v };
          if (process.env.FAKE_PW_STUCK !== kind) now = { ...v };
        },
        keyboard: {
          press: async (key: string) => {
            if (inBar) return;
            if (key === "Control+V") {
              // The paste lands after FAKE_PW_PASTE_MS; an Enter before it runs the line as it was.
              const text = written.at(process.env.FAKE_PW_STALE === kind ? -2 : -1) ?? "";
              const ms = Number(process.env.FAKE_PW_PASTE_MS ?? 0);
              if (ms > 0) setTimeout(() => void (terminal += text), ms); else terminal += text;
            }
            const chord = /^Shift\+(\w+)$/.exec(key);
            if (chord) typed += shiftedOf(chord[1]);
            if (key !== "Enter") return;
            if (typed.includes('paplay "$f"') && plays++ < Number(process.env.FAKE_PW_PLAYS ?? Infinity)) {
              toneUntil = Date.now() + 5000 * scale;
            }
            typed = "";
            // The shell: a pasted session line prints the login session, a logout line ends it.
            const t = /jdv-ff-(\d+)\.png/.exec(terminal.slice(terminal.lastIndexOf("\n") + 1))?.[1];
            terminal += "\n";
            if (t && process.env.FAKE_PW_MUTE !== kind) {
              terminal += "jdv-ls:Class=user,Remote=yes,Service=jdv,Type=x11\njdv-rt:/run/user/1000\n" +
                `jdv-path:/snap/bin\njdv-ff-ok-${Number(t) + 1}\n`;
            }
            if (terminal.includes("xfce4-session-logout --logout\n")) ended = process.env.FAKE_PW_NOEND !== kind;
          },
          type: async (text: string) => {
            if (inBar) return;
            typed += [...text].map(unshifted).join("");
            input(`type ${kind} ${text}`);
          },
        },
        evaluate: async (fn: () => unknown, arg?: unknown) => {
          timeout();
          if (String(fn).includes("__jdvFiles") && String(fn).includes("textContent")) return filesSeen();
          if (String(fn).includes("clipboard.writeText")) return void written.push(String(arg));
          if (String(fn).includes("clipboard.readText")) return terminal;
          if (String(fn).includes("exitPointerLock")) return void (locked = false);
          if (String(fn).includes("blur()")) return void (inBar = false);
          if (String(fn).includes("jdv-toolbar")) {
            return { stray: 0, opacity: hovered ? 1 : 0.5, inBar: !!arg && onHandle(arg as typeof mouse),
              cursor: "grab", layerHidden: hovered, view: want, pic: { x: want.width / 2, y: want.height / 2 } };
          }
          // A polled predicate (waitFor) takes the text to find as its argument and returns a boolean.
          if (typeof arg === "string" && String(fn).includes("innerText.includes(")) {
            return arg.includes("session ended") ? ended : arg.includes("another browser window") && gone();
          }
          // A superseded page reloads to the sign-in card: its hook is gone.
          if (String(fn).includes("input[name=user]")) {
            return { form: gone(), text: gone() ? "Sign in\nThis desktop was opened in another browser window" : "" };
          }
          if (gone()) return null;
          return { state: "active", notice: "", stats: {}, codec, now, want, transport: "websocket", audio: audio(),
            frames: Number(process.env.FAKE_PW_FRAMES ?? 1), tiles: Number(process.env.FAKE_PW_TILES ?? 1) };
        },
        // The app's CSP has no 'unsafe-eval', so Playwright's waitForFunction fails there.
        waitForFunction: async () => { throw new EvalError("call to eval() blocked by CSP"); },
        locator: (sel: string) => {
          const l = { screenshot: async () => Buffer.from(kind), click: async () => {},
            boundingBox: async () => sel === "#app canvas" ? { x: 100, y: 50, width: 1000, height: 600 } : null,
            setInputFiles: async (f: { name?: string; buffer?: Buffer } | string) => {
              if (typeof f !== "object" || !f.name) return;
              uploads.push(f.name);
              if (process.env.FAKE_PW_UPLOAD_LOG) appendFileSync(process.env.FAKE_PW_UPLOAD_LOG, `${f.name} ${f.buffer?.length}\n`);
            },
            first: () => l };
          return l;
        },
      };
      return { newContext: async () => ({ newPage: async () => page }), close: async () => {
        if (process.env.FAKE_PW_CLOSE_LOG) appendFileSync(process.env.FAKE_PW_CLOSE_LOG, `${kind}\n`);
      } };
    },
  };
}

export const chromium = browser("chromium");
export const firefox = browser("firefox");
