// The page: codec probe, sign-in, the reconnecting session and, on the first layout,
// the canvas, a VideoDecoder behind a keyframe gate and the tile layer. page_input.ts attaches input in `mounted`.
import { createPlayer, type Player } from "./audio.ts";
import { audioLatencyUs, createMeter, formatAudio, videoLatencyUs, type AudioMetrics } from "./audio_stats.ts";
import { createSound, type SoundPlayer } from "./audio_ui.ts";
import type { Value } from "./cbor.ts";
import { createConsoleNotices, type ConsoleNotices } from "./console_state.ts";
import type { KeyboardLock } from "./keyboard.ts";
import { mountFiles } from "./files_ui.ts";
import { inputMounted } from "./page_input.ts";
import {
  decodeAudio, decodeVideoFrame, decoderConfig, encodeFrameAck, encodeMessage, parseMessage, probeAudio,
  probeCodecs, type Codec, type ConsoleState,
} from "./proto.ts";
import { KeyframeGate, Reconnector, reconnectOverlay, type ReconnectOptions } from "./reconnect.ts";
import {
  Connection, TOKEN_KEY, codecList, exposeHook, revokeToken, signIn, savedToken, signInForm, type Options,
} from "./connection.ts";
import { createToolbar, type Toolbar } from "./toolbar.ts";
import { TileLayer, offscreenSurface, tileAckMessage } from "./tiles.ts";
import { WT_BUDGET_MS, choose, fetchTransports, type Transports } from "./transport_choice.ts";
import type { TransportKind, Transport } from "./transport.ts";
import { createWtTransport, type WtTransport } from "./wt_transport.ts";
import { CHANNEL, MESSAGE_TYPE } from "./protocol_constants.ts";

type Hooks = Parameters<ReconnectOptions["create"]>[0];

/** What the input modules get (page_input.ts); every member follows the current Connection across reconnects. */
export interface PageEnv {
  app: HTMLElement;
  canvas: HTMLCanvasElement;
  /** The toolbar: controls are added with `toolbar.add`. */
  toolbar: Toolbar;
  sendRaw: (msg: Uint8Array) => void;
  layout: () => Value | undefined;
  onLayout: (cb: (layout: Value) => void) => void;
  onRaw: (cb: (msg: Uint8Array) => void) => void;
  stats: () => Value | undefined;
  /** The current session's transport, for the stats overlay. */
  transport?: () => TransportKind | undefined;
  /** The current socket's `bufferedAmount` (0 with none), for pacing large sends. */
  buffered?: () => number;
  /** The current connection's `welcome.clipboard` was `false`: the page relays no clipboard. */
  clipboardOff?: () => boolean;
  /** The current session's last `console_state`, and the notice for a paste that was not sent. */
  consoleState?: () => ConsoleState | null;
  pasteBlocked?: () => void;
  /** The F9 overlay's audio lines; none without the Sound control. */
  audioLines?: () => string[];
}

/** The slice of audio.ts's player the page uses. */
export type PagePlayer = SoundPlayer & Pick<Player, "push" | "level" | "metrics" | "onPlaced">;

/** The page's dependencies, injected so tests need no globals. */
export interface MountEnv {
  document: Document;
  ws: (url: string) => WebSocket;
  /** `new WebTransport(url, options)`; none where the browser has no `WebTransport`, so the page uses WebSocket. */
  wt?: (url: string, options: WebTransportOptions) => WebTransport;
  /** `navigator.vendor`: Safari's (`Apple…`) never tries WebTransport. */
  vendor?: string;
  fetch: typeof fetch;
  VideoDecoder: typeof VideoDecoder;
  EncodedVideoChunk: typeof EncodedVideoChunk;
  location: Pick<Location, "host" | "search">;
  storage: Options["storage"];
  /** Reloads the page (`location.reload()`): the end path's way back to the sign-in card. */
  reload: () => void;
  /** This load's navigation type (`PerformanceNavigationTiming.type`): only `reload` may resume the tab's session. */
  navigation?: string;
  /** The wall clock in ms (`Date.now`), for the `pagehide` stamp. */
  now?: () => number;
  /** Registers a `pagehide` listener. */
  onPageHide?: (f: () => void) => void;
  probe?: () => Promise<Codec[]>;
  /** The audio probe (`probeAudio`) and the player; none: no audio at all. */
  audio?: { probe: () => Promise<"opus"[]>; player: PagePlayer };
  /** The window, for the toolbar's drag (default `window`). */
  view?: Pick<Window, "innerWidth" | "innerHeight">;
  /** Returns `localStorage` for the toolbar's corner; may throw; none means no saving. */
  prefs?: () => Storage;
  hookTarget?: object; // where `__jdv` goes (default globalThis)
  maxResolution?: [number, number];
  surface?: typeof offscreenSurface;
  /** Called once, on the first layout. */
  mounted?: (page: PageEnv) => void;
}

const nowUs = () => BigInt(Math.round(performance.now() * 1000));

/** When this tab last hid its page (ms, `pagehide`): a reload's proof that the page was just left. */
export const HIDDEN_KEY = "jdv.hidden";
/** A reload resumes the tab's session only this soon after `pagehide`. Longer, it may be a closed tab reopened or a
 *  browser's restored session (both keep sessionStorage), which must ask for the password, as closing the tab does. */
export const RELOAD_MS = 10_000;

/** Why the last page ended, kept across the reload for the sign-in card. */
export const ENDED_KEY = "jdv.ended";
const endedText = (r: string) =>
  r === "sign_out" ? "You signed out. Your desktop should still be running: sign in to return to it."
  : r === "superseded" ? "This desktop was opened in another browser window. Sign in to use it here."
  : r === "expired" ? "Your sign-in expired. Sign in again to return to your desktop."
  : r === "ended" ? "Your desktop session ended. Sign in to start a new one."
  // The server refused the saved token: it keeps tokens in memory only, so a restart (an upgrade among them) forgets it.
  : r === "error: auth_failed" ? "The server restarted, or your sign-in is no longer valid. Sign in again."
  : `Disconnected (${r}). Sign in to reconnect.`;

export async function mount(env: MountEnv): Promise<void> {
  const doc = env.document;
  const app = doc.querySelector<HTMLElement>("#app")!;
  const msg = doc.createElement("div");
  const say = (s: string) => void (msg.textContent = s);
  let endedBefore: string | null = null;
  try {
    endedBefore = env.storage.getItem(ENDED_KEY);
    env.storage.removeItem(ENDED_KEY);
  } catch { /* no notice to show */ }
  // The one end path (at most once): `first` runs before the notice is written, so its close is the same end;
  // if it returns a promise, the notice and the reload wait for it.
  let ended = false;
  const end = (reason: string, first?: () => Promise<unknown> | void) => {
    if (ended) return;
    ended = true;
    const finish = () => {
      try {
        env.storage.removeItem(TOKEN_KEY); // the reload shows the card: it doesn't resume this session
      } catch { /* the notice below stops the resume */ }
      try {
        env.storage.setItem(ENDED_KEY, reason);
      } catch { /* the card shows no notice */ }
      try {
        env.reload();
      } catch { /* nothing more to do */ }
    };
    let p: Promise<unknown> | void = undefined;
    try {
      p = first?.();
    } catch { /* the notice and the reload still follow */ }
    if (p) void p.then(finish, finish);
    else finish();
  };
  const codecs = codecList(await (env.probe ?? probeCodecs)(), env.location.search);
  if (codecs.length === 0) return void (app.replaceChildren(msg), say("no usable video codec"));
  const audioCodecs = env.audio ? await env.audio.probe() : [];
  const player = env.audio?.player;
  const prefs = env.prefs ?? (() => { throw new Error("no prefs"); });

  let cur: Connection | undefined;
  let canvas: HTMLCanvasElement | undefined;
  let ctx: CanvasRenderingContext2D | undefined;
  let tiles: TileLayer | undefined;
  let toolbar: Toolbar | undefined;
  let notices: ConsoleNotices | undefined; // the Windows console's notices, from the first layout
  let decoder: VideoDecoder | undefined;
  let decoderCodec: Codec | undefined;
  const counts = { frames: 0, tiles: 0 }; // for the hook, for the life of the page
  const gate = new KeyframeGate();
  const [layoutCbs, rawCbs]: [((l: Value) => void)[], ((m: Uint8Array) => void)[]] = [[], []];
  const sendRaw = (m: Uint8Array) => void (cur?.state === "active" && cur.sendRaw(m));
  const resetVideo = () => (gate.reset(), tiles?.reset());

  // Audio: the Sound control from the first layout, the meter's last second and the packets received.
  let sound: Pick<ReturnType<typeof createSound>, "onStats" | "onAttach" | "gesture"> | undefined;
  let offered = false;
  const meter = createMeter();
  let measured: AudioMetrics = {};
  let audioPackets = 0;
  const captures = new Map<number, bigint>(); // the queued frames' capture_us, by chunk timestamp
  const perfUs = () => performance.now() * 1000;
  const offsetUs = () => {
    const o = (cur?.stats as { [k: string]: Value } | undefined)?.offset_us;
    return typeof o === "number" ? o : undefined;
  };
  player?.onPlaced((p) => {
    const offset = offsetUs();
    if (offset === undefined) return;
    const captureUs = Number(p.captureUs);
    meter.audio(audioLatencyUs({ at: p.at, outputLatency: p.outputLatency, ctxNow: p.now, perfNowUs: perfUs(), offsetUs: offset, captureUs }));
  });
  /** A user gesture unlocks the context; before the control exists (the sign-in), when the page can play. */
  const gesture = () => {
    if (!player || player.running()) return;
    if (sound) sound.gesture();
    else if (audioCodecs.length) player.unlock();
  };
  if (player) for (const t of ["pointerdown", "keydown"]) doc.addEventListener(t, gesture, true);
  const audioHook = () => {
    const m = player?.metrics();
    return {
      // `running`: sound is on its way, so false on a host that offers none whatever the context's state.
      offered, running: offered && (player?.running() ?? false), played: m?.played ?? 0, underruns: m?.underruns ?? 0,
      reanchors: m?.reanchors ?? 0, gaps: m?.gaps ?? 0, level: player?.level() ?? 0,
      latency_us: measured.latency_us, skew_us: measured.skew_us,
    };
  };
  const onAudio = (raw: Uint8Array) => {
    try {
      const { info, body } = parseMessage(raw);
      if (info?.name !== "audio" || !player) return;
      const pkt = decodeAudio(body);
      audioPackets++;
      player.push(pkt);
    } catch { /* a bad packet is dropped */ }
  };
  const onStats = (st: Value | undefined) => {
    measured = meter.second(); // stats come once a second
    const a = (st as { [k: string]: Value } | undefined)?.audio;
    sound?.onStats(typeof a === "string" ? a : undefined);
  };

  const newDecoder = (codec: Codec) => {
    if (decoder && decoder.state !== "closed") decoder.close();
    resetVideo();
    decoderCodec = codec;
    const d: VideoDecoder = (decoder = new env.VideoDecoder({
      output: (f) => {
        const [w, h] = [f.displayWidth, f.displayHeight];
        if (canvas!.width !== w || canvas!.height !== h) [canvas!.width, canvas!.height] = [w, h];
        ctx!.drawImage(f, 0, 0);
        counts.frames++;
        notices?.onFrame();
        const [captureUs, offset] = [captures.get(f.timestamp), offsetUs()];
        captures.delete(f.timestamp);
        if (captureUs !== undefined && offset !== undefined) {
          meter.video(videoLatencyUs({ drawnUs: perfUs(), offsetUs: offset, captureUs: Number(captureUs) }));
        }
        const seq = tiles!.decoded(f.timestamp, w, h);
        tiles!.composite(); // the overlay stays above the video
        f.close();
        if (seq !== undefined) sendRaw(encodeMessage(CHANNEL.control, MESSAGE_TYPE.frame_ack, encodeFrameAck({ frameSeq: seq, decodedUs: nowUs() })));
      },
      error: () => {
        if (decoder !== d) return;
        decoder = undefined; // a fresh one at the next keyframe, so a bad stream can't spin
        resetVideo();
      },
    }));
    d.configure(decoderConfig(codec));
  };

  const onVideo = (raw: Uint8Array) => {
    const { info, body } = parseMessage(raw);
    if (!tiles || !cur) return;
    if (info?.name === "tile") return void (tiles.onTile(body) === "drawn" && counts.tiles++); // else dropped unacked
    if (info?.name !== "video_frame") return;
    const v = decodeVideoFrame(body);
    if (v.codec !== cur.codec || !codecs.includes(v.codec)) return;
    if (v.keyframe && (!decoder || decoderCodec !== v.codec)) newDecoder(v.codec);
    if (!decoder || !gate.admits(v.keyframe)) return;
    // frame_seq is unique per chunk, so it is the chunk timestamp (µs units are nominal).
    const ts = tiles.queued(v);
    captures.set(ts, v.captureUs);
    if (captures.size > 64) captures.delete(captures.keys().next().value!); // a decoder that loses outputs
    decoder.decode(new env.EncodedVideoChunk({ type: v.keyframe ? "key" : "delta", timestamp: ts, data: v.payload }));
  };

  /** `attach`: the session's first layout. */
  const onLayout = (s: Connection, attach: boolean) => {
    say("");
    const first = !canvas;
    if (first) {
      canvas = doc.createElement("canvas");
      const c = (ctx = canvas.getContext("2d")!);
      app.style.cssText = "width:100vw;height:100vh;overflow:hidden";
      canvas.style.cssText = "width:100%;height:100%;display:block;object-fit:contain";
      msg.className = ""; // no longer the card's error line
      msg.removeAttribute("role");
      msg.style.cssText = "position:fixed;top:0;left:0;color:#fff;background:#000a";
      doc.body.style.margin = "0";
      const out = Object.assign(doc.createElement("button"), { type: "button", className: "jdv-signout", textContent: "Sign out" });
      out.onclick = () => {
        const s = cur;
        if (!s) return;
        // signOut() first: rec.stop() closes the current socket, which may still carry the `bye`. rec.stop(): a
        // retry already scheduled would reuse the token. With no `bye` sent, revoke on a connection of its own
        // with the token still in memory; `end` makes a second click a no-op.
        end("sign_out", () => {
          say("Signing out…"); // until the reload
          const token = held;
          held = undefined; // the page keeps no copy once Sign out has the token
          const sent = s.signOut();
          rec?.stop();
          return sent || !token ? undefined : revokeToken({ url, token, ws: env.ws });
        });
      };
      // z-index 10, above reconnect.ts's overlay (z-index 9); a throwing `prefs` is toolbar_geom.ts's to catch
      toolbar = createToolbar(doc, {
        end: out, view: env.view ?? window, prefs,
        setTimeout: (fn, ms) => setTimeout(fn, ms),
      });
      app.replaceChildren(canvas, msg, toolbar.el);
      // On the body after reconnect.ts's overlay, and below it (z-index 8)
      notices = createConsoleNotices(doc, doc.body, { set: (fn, ms) => setTimeout(fn, ms), clear: (id) => clearTimeout(id as number) });
      tiles = new TileLayer({
        surface: (_m, w, h) => (env.surface ?? offscreenSurface)(c, w, h),
        ack: (seq) => sendRaw(tileAckMessage(seq, nowUs())),
      });
    }
    if (s.codec && codecs.includes(s.codec) && s.codec !== decoderCodec) newDecoder(s.codec);
    if (first) {
      env.mounted?.({
        app, canvas: canvas!, toolbar: toolbar!, sendRaw, layout: () => cur?.layout, stats: () => cur?.stats,
        transport: () => cur?.transportKind,
        buffered: () => cur?.bufferedAmount ?? 0,
        clipboardOff: () => cur?.clipboard === false,
        consoleState: () => cur?.consoleState ?? null, pasteBlocked: () => notices?.pasteBlocked(),
        onLayout: (cb) => void layoutCbs.push(cb), onRaw: (cb) => void rawCbs.push(cb),
        audioLines: () => sound && player ? formatAudio(measured, { ...player.metrics(), packets: audioPackets }) : [],
      });
      if (player) {
        // After the hook's controls, so before Sign out alone; offered for the life of the page.
        offered = s.audio === "opus" && audioCodecs.includes("opus");
        const ctl = createSound({ createElement: () => doc.createElement("button") }, {
          prefs: { getItem: (k) => prefs().getItem(k), setItem: (k, v) => prefs().setItem(k, v) },
          player, send: sendRaw, offered,
        });
        toolbar!.add(ctl.el);
        sound = ctl;
      }
    } else if (attach) sound?.onAttach();
    for (const cb of layoutCbs) cb(s.layout!);
  };

  let rec: Reconnector | undefined;
  let held: string | undefined; // the current attempt's token, for Sign out's revoke
  const url = `wss://${env.location.host}/ws`;
  const origin = `https://${env.location.host}`;
  /** One session on `createTransport` (a WebSocket if omitted); `onMessage` gets each message, `onClose` the close. */
  const open = (token: string, onMessage: () => void, onClose: () => void, createTransport?: () => Transport) => {
    resetVideo(); // every attempt waits for a keyframe
    notices?.onState(null); // a new connection starts again from no console state
    let [seen, seenStats]: (Value | undefined)[] = [];
    held = token;
    const s: Connection = new Connection({
      url, codecs, audio: audioCodecs, token, storage: env.storage, ws: env.ws, createTransport,
      maxResolution: env.maxResolution, reload: env.reload,
      onRaw: (m) => {
        if (s !== cur) return; // a closing socket's late messages
        if (m[0] === 7) return onAudio(m); // channel 7 is the player's alone
        try {
          onVideo(m);
        } catch (e) {
          say(`jdv: ${(e as Error).message}`);
        }
        for (const cb of rawCbs) cb(m);
      },
      onMessage: () => {
        if (s === cur && s.layout && s.layout !== seen) {
          const attach = seen === undefined;
          seen = s.layout;
          onLayout(s, attach);
        }
        if (s === cur && s.stats !== seenStats) (seenStats = s.stats), onStats(s.stats);
        onMessage();
      },
      onClose,
      onConsoleState: (c) => void (s === cur && notices?.onState(c)),
    });
    cur = s;
    exposeHook(s, env.hookTarget, () => Object.assign({ transport: s.transportKind, audio: audioHook() }, counts));
    return s;
  };

  // A failed WebTransport attempt keeps the page on WebSocket until it is reloaded.
  let wtFailed = false;
  const pick = (advertised: Transports | null) => choose({
    search: env.location.search, hasWebTransport: env.wt !== undefined, vendor: env.vendor ?? "", advertised, failed: wtFailed,
  });
  /** One reconnect step: `/transports` and `choose`, then a WebTransport session that, short of `auth_ok`
   *  within 3 s, gives way to a WebSocket session in the same step; or a WebSocket session alone. The Reconnector
   *  sees one session. `hooks.onMessage()` re-arms its silence timer when a session starts after the step began. */
  const step = (hooks: Hooks) => {
    let inner: Connection | undefined;
    let over = false; // closed by the Reconnector
    let budget: ReturnType<typeof setTimeout> | undefined;
    const closed = (s: Connection) => {
      if (s.notice && !ended) say(s.notice); // after Sign out, "Signing out…" stays until the reload
      hooks.onClose?.();
    };
    const ws = () => {
      const s: Connection = (inner = open(hooks.token, () => hooks.onMessage?.(), () => closed(s)));
    };
    const wt = (hashes: readonly string[], only: boolean) => {
      let w: WtTransport | undefined;
      let authed = false;
      const fail = () => {
        if (inner !== s || over) return;
        clearTimeout(budget);
        inner = undefined; // its late close is ignored
        s.close();
        wtFailed = true;
        ws();
        hooks.onMessage?.();
      };
      const s: Connection = (inner = open(hooks.token, () => {
        if (inner !== s) return;
        if (!authed && s.state !== "connecting" && s.state !== "authenticating" && s.state !== "error") {
          authed = true;
          clearTimeout(budget);
        }
        if (s.layout) w?.allowBulk(); // bulk streams are read from the first layout
        hooks.onMessage?.();
      }, () => {
        if (inner !== s) return;
        if (!authed && !only) return fail();
        closed(s);
      }, () => (w = createWtTransport(`${origin}/wt`, { hashes, make: env.wt }))));
      if (!only) budget = setTimeout(fail, WT_BUDGET_MS);
      hooks.onMessage?.(); // after the budget's timer, so at the same deadline the budget fires first
    };
    if (pick({ webtransport: { cert_sha256: [] } }) === "ws") ws(); // decided without asking (e.g. ?transport=ws)
    else {
      void fetchTransports(env.fetch, origin).then((advertised) => {
        if (over) return;
        const c = pick(advertised);
        if (c === "ws") return void (ws(), hooks.onMessage?.());
        try {
          wt(advertised?.webtransport?.cert_sha256 ?? [], c === "wt-only");
        } catch {
          if (c === "wt-only") return hooks.onClose?.(); // a connection error, retried as one
          wtFailed = true;
          ws();
          hooks.onMessage?.();
        }
      });
    }
    return {
      get state() { return inner?.state ?? (over ? "closed" : "connecting"); },
      get notice() { return inner?.notice ?? ""; },
      close() {
        over = true;
        clearTimeout(budget);
        inner?.close();
      },
    };
  };
  const connect = (token: string) => (rec = new Reconnector({
    storage: env.storage, token, onReconnecting: reconnectOverlay(doc),
    onGaveUp: (state, notice) => end(state === "superseded" ? "superseded"
      : notice === "disconnected: expired" ? "expired" : notice.replace(/^disconnected: /, "")),
    create: step,
  })).start();

  let signing = false;
  const form = signInForm(async (user, password) => {
    gesture(); // the submit is a gesture
    if (signing) return; // set before signIn() resolves: a double submit signs in once
    signing = true;
    say("");
    let token: string;
    try {
      token = await signIn(user, password, env.fetch);
    } catch (e) {
      signing = false;
      return say((e as Error).message);
    }
    connect(token);
  }, doc, msg);
  // A reload keeps the tab's session: the token its last connection saved reconnects without a sign-in, as a
  // reconnect after a broken link does. Only a reload within RELOAD_MS of `pagehide`, and with no end notice,
  // resumes; any other load (a new tab, a duplicate, a reopened or restored one) drops the token and shows the card.
  const now = env.now ?? Date.now;
  let saved: string | null = null;
  try {
    const hid = Number(env.storage.getItem(HIDDEN_KEY) ?? Number.NaN);
    env.storage.removeItem(HIDDEN_KEY);
    const age = now() - hid;
    saved = savedToken(env.storage);
    if (endedBefore !== null || env.navigation !== "reload" || !(age >= 0 && age <= RELOAD_MS)) {
      if (saved !== null) env.storage.removeItem(TOKEN_KEY);
      saved = null;
    }
  } catch { saved = null; /* sign in */ }
  env.onPageHide?.(() => {
    try {
      env.storage.setItem(HIDDEN_KEY, String(now()));
    } catch { /* the next load asks for sign-in */ }
  });
  if (saved) {
    signing = true;
    msg.className = ""; // a status line, not the card's error line
    msg.setAttribute("role", "status");
    app.replaceChildren(msg);
    say("Reconnecting…");
    return connect(saved);
  }
  app.replaceChildren(form);
  if (endedBefore !== null) say(endedText(endedBefore));
}

if (typeof document !== "undefined" && document.querySelector("#app")) {
  const input = inputMounted({
    window, document, clipboard: navigator.clipboard, keyboard: (navigator as { keyboard?: KeyboardLock }).keyboard,
  });
  void mount({
    document, ws: (u) => new WebSocket(u), vendor: navigator.vendor,
    wt: typeof WebTransport === "function" ? (u, o) => new WebTransport(u, o) : undefined, fetch: fetch.bind(globalThis), VideoDecoder: globalThis.VideoDecoder,
    EncodedVideoChunk: globalThis.EncodedVideoChunk, location, storage: sessionStorage, reload: () => location.reload(),
    navigation: (performance.getEntriesByType("navigation")[0] as PerformanceNavigationTiming | undefined)?.type,
    now: Date.now, onPageHide: (f) => window.addEventListener("pagehide", f),
    prefs: () => localStorage, view: window,
    audio: {
      probe: () => probeAudio(),
      player: createPlayer({
        AudioContext: globalThis.AudioContext, AudioDecoder: globalThis.AudioDecoder, EncodedAudioChunk: globalThis.EncodedAudioChunk,
      }),
    },
    mounted: (page) => {
      input(page);
      mountFiles(page, document);
    },
  });
}
