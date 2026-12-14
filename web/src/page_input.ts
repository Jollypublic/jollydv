// The page's input: keyboard with Keyboard Lock and the key menu, pointer and the
// remote cursor, clipboard, resize and the stats overlay, attached once in main.ts's `mounted` hook.
// Everything sends through `page.sendRaw`, which follows the current Connection across reconnects.
import type { Value } from "./cbor.ts";
import { HEADER_LEN, decodeHeader } from "./proto.ts";
import type { PageEnv } from "./main.ts";
import { attachKeyboard, keyMenu, locksOnFullscreen, type KeyboardLock } from "./keyboard.ts";
import { PointerTracker, attachPointer, decodeCursor, drawCursor, type CursorCtx, type CursorShape } from "./pointer.ts";
import { createClipboard, skipForClipboard, type ClipboardEnv } from "./clipboard.ts";
import { createResizer } from "./resize.ts";
import { createStatsOverlay } from "./stats.ts";
import type { Toolbar } from "./toolbar.ts";
import { createLockHint } from "./lock_hint.ts";
import { CHANNEL, MESSAGE_TYPE } from "./protocol_constants.ts";

/** Shows or hides the stats overlay; left to the browser, never sent to the remote. */
export const OVERLAY_KEY = "F9";

export interface InputEnv {
  window: EventTarget & { innerWidth: number; innerHeight: number; devicePixelRatio?: number };
  document: Document;
  keyboard?: KeyboardLock; // navigator.keyboard, where the browser has it
  clipboard: ClipboardEnv;
}

/** Monitor 0's size in a layout (v0.1 has one monitor), or undefined. */
export function monitorSize(layout: Value | undefined): { w: number; h: number } | undefined {
  const ms = (layout as { monitors?: unknown } | undefined)?.monitors;
  const m = Array.isArray(ms) ? (ms[0] as { w?: unknown; h?: unknown } | null) : undefined;
  if (typeof m !== "object" || m === null || typeof m.w !== "number" || typeof m.h !== "number") return undefined;
  return { w: m.w, h: m.h };
}

/**
 * The way into fullscreen, and so to Keyboard Lock: F11 raises no `fullscreenchange`. The whole page goes
 * fullscreen so reconnect.ts's overlay on `body` still shows. No button where the browser has no `requestFullscreen`.
 * It goes into the toolbar, first from the handle.
 */
function fullscreenButton(doc: Document, toolbar: Pick<Toolbar, "add">): void {
  const root = doc.documentElement as Partial<HTMLElement> | null;
  if (typeof root?.requestFullscreen !== "function") return;
  const btn = doc.createElement("button");
  [btn.type, btn.className, btn.textContent] = ["button", "jdv-fullscreen", "Fullscreen"];
  btn.addEventListener("click", () => {
    const p = doc.fullscreenElement ? doc.exitFullscreen() : root.requestFullscreen!();
    Promise.resolve(p).catch(() => {}); // refused (no user activation, policy): stay as we are
  });
  doc.addEventListener("fullscreenchange", () => {
    btn.textContent = doc.fullscreenElement ? "Exit fullscreen" : "Fullscreen";
  });
  toolbar.add(btn);
}

/** The `mounted` hook: attaches every input module once; later layouts only resize the tracker. */
export function inputMounted(env: InputEnv) {
  return (page: PageEnv) => {
    const { window: win, document: doc } = env;
    const { app, canvas, sendRaw } = page;
    const size = monitorSize(page.layout()) ?? { w: canvas.width, h: canvas.height };
    const tracker = new PointerTracker(size.w, size.h);

    // The remote cursor on its own layer, sized like the remote so it lines up with the video.
    const layer = doc.createElement("canvas");
    layer.style.cssText = "position:fixed;top:0;left:0;width:100vw;height:100vh;object-fit:contain;pointer-events:none";
    const ctx = layer.getContext("2d") as CursorCtx | null;
    let shape: CursorShape | undefined;
    const redraw = () => {
      if (layer.width !== tracker.w || layer.height !== tracker.h) [layer.width, layer.height] = [tracker.w, tracker.h];
      if (ctx) drawCursor(ctx, { w: tracker.w, h: tracker.h }, tracker, shape);
    };
    canvas.style.cursor = "none";

    const overlay = createStatsOverlay(doc);
    const refresh = () => overlay.update(page.stats(), page.transport?.(), page.audioLines?.());
    app.append(layer, overlay.el);
    // Fullscreen, then the key menu, in the toolbar. The menu's own box goes (`display: contents`), so its
    // buttons are the toolbar's flex items and wrap with it.
    fullscreenButton(doc, page.toolbar);
    const menu = keyMenu(doc, sendRaw);
    menu.style.display = "contents";
    page.toolbar.add(menu);
    // The menu stays shown while locked (the local OS keeps Ctrl+Alt+Del from every page); the locking is unchanged.
    let kbLocked = false;
    locksOnFullscreen({ doc, keyboard: env.keyboard }, (l) => void (kbLocked = l));
    // A brief hint at the first 3 pointer locks, beside the handle.
    createLockHint(doc, canvas, page.toolbar.el, { set: (f, ms) => setTimeout(f, ms), clear: (id) => clearTimeout(id as number) }, () => kbLocked);

    // Keys aimed at the toolbar, and copies and pastes while it has focus, stay local: neither sent nor prevented, so Enter, Space and Tab work
    // on its controls. Focus entering it releases every key the remote holds, as a blur does.
    // With the host's clipboard off (welcome.clipboard false) nothing is relayed and Ctrl+V goes as keys;
    // read per event, so a reconnect follows its own welcome.
    const clipOff = () => page.clipboardOff?.() === true;
    const inToolbar = (e: { target?: EventTarget | null }) => page.toolbar.contains(e.target as Node | null);
    const kb = attachKeyboard(win, sendRaw, {
      skip: (e) => e.code === OVERLAY_KEY || (!clipOff() && skipForClipboard(e)) || inToolbar(e),
    });
    page.toolbar.el.addEventListener("focusin", () => void kb.releaseAll());
    const clip = createClipboard(sendRaw, env.clipboard, Date.now, kb.releaseHeld, {
      buffered: page.buffered, consoleState: page.consoleState, onPasteBlocked: page.pasteBlocked,
    });
    win.addEventListener("keydown", (ev) => {
      const e = ev as KeyboardEvent;
      if (!inToolbar(e) && !clipOff()) clip.onKeydown(e);
      if (e.code === OVERLAY_KEY && !e.repeat) (overlay.toggle(), refresh());
    });
    // Chrome aims them at the element holding the selection start (the handle's text), so focus decides, not the target.
    const focusInToolbar = () => page.toolbar.contains(doc.activeElement);
    doc.addEventListener("copy", (e) => void (clipOff() || focusInToolbar() || clip.onCopy(e as ClipboardEvent)));
    doc.addEventListener("paste", (e) => void (clipOff() || focusInToolbar() || clip.onPaste(e as ClipboardEvent)));

    attachPointer(canvas, tracker, sendRaw, { locked: () => doc.pointerLockElement === canvas });
    // The layer hides when the pointer leaves the canvas (over the toolbar) and shows on its next move, before the
    // redraw, with no message either way. After attachPointer's listener, so the tracker has moved.
    canvas.addEventListener("mouseleave", () => void (layer.hidden = true));
    canvas.addEventListener("mousemove", () => {
      layer.hidden = false;
      redraw();
    });
    // A primary press takes pointer capture, so a remote drag's release reaches the canvas wherever it ends.
    canvas.addEventListener("pointerdown", (ev) => {
      const e = ev as PointerEvent;
      if (e.button !== 0) return;
      try {
        canvas.setPointerCapture(e.pointerId);
      } catch {
        // no such method, or the pointer is gone: nothing changes
      }
    });
    redraw(); // the default arrow until the first `cursor`

    const resizer = createResizer(sendRaw);
    const fit = () => {
      const r = win.devicePixelRatio ?? 1;
      resizer.request(0, win.innerWidth * r, win.innerHeight * r);
    };
    win.addEventListener("resize", fit);
    fit(); // the first request, now that the first layout is in

    page.onLayout((l) => {
      const s = monitorSize(l);
      if (!s || (s.w === tracker.w && s.h === tracker.h)) return;
      [tracker.w, tracker.h] = [s.w, s.h];
      tracker.set(tracker.x, tracker.y); // clamp to the new size
      redraw();
    });

    page.onRaw((m) => {
      if (m.length < HEADER_LEN) return;
      const h = decodeHeader(m);
      if (h.channel === CHANNEL.clipboard) return clipOff() ? undefined : clip.receive(m);
      if (h.channel !== 0) return;
      if (h.message_type === MESSAGE_TYPE.cursor) {
        try {
          shape = decodeCursor(m.subarray(HEADER_LEN));
        } catch {
          return; // a bad shape keeps the current one
        }
        redraw();
      } else if (h.message_type === MESSAGE_TYPE.stats) {
        queueMicrotask(refresh); // the Connection stores it after the raw tap
      }
    });

    return { tracker, overlay };
  };
}
