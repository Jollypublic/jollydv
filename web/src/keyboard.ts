// Keyboard input: `key` messages built from
// KeyboardEvent.code (spec/protocol.md §5), Keyboard Lock while fullscreen where the browser has
// it, and an on-screen key menu that sends OS shortcuts otherwise.
import { ProtoError, encodeMessage } from "./proto.ts";
import { CHANNEL, MESSAGE_TYPE } from "./protocol_constants.ts";

export const MAX_CODE_LEN = 32;

/** `mods` bits (§5). Advisory: the server injects modifiers as their own key events. */
export const MOD = { Shift: 1, Control: 2, Alt: 4, Meta: 8, AltGraph: 16, CapsLock: 32 } as const;
type ModName = keyof typeof MOD;
const MOD_NAMES = Object.keys(MOD) as ModName[];

export interface KeyBody { monitorId: number; pressed: boolean; mods: number; code: string }

/** The fixed `key` body: monitor_id u16 LE, pressed u8, mods u8, code_len u8, code (UTF-8). */
export function encodeKey(k: KeyBody): Uint8Array {
  const code = new TextEncoder().encode(k.code);
  if (code.length === 0 || code.length > MAX_CODE_LEN || (k.mods & ~63) !== 0) throw new ProtoError("bad_value");
  const b = new Uint8Array(5 + code.length);
  new DataView(b.buffer).setUint16(0, k.monitorId, true);
  [b[2], b[3], b[4]] = [k.pressed ? 1 : 0, k.mods, code.length];
  b.set(code, 5);
  return b;
}

/** A whole `key` message (header and body), ready for the socket. */
export const keyMessage = (k: KeyBody): Uint8Array => encodeMessage(CHANNEL.input, MESSAGE_TYPE.key, encodeKey(k));

/** The parts of a KeyboardEvent this module reads. */
export interface KeyLike {
  type: string; code: string; repeat?: boolean; isComposing?: boolean;
  target?: EventTarget | null; // for `skip`, e.g. a key aimed at the toolbar
  getModifierState(key: string): boolean;
}

export const modsOf = (e: Pick<KeyLike, "getModifierState">): number =>
  MOD_NAMES.reduce((m, n) => (e.getModifierState(n) ? m | MOD[n] : m), 0);

/**
 * Maps a keydown/keyup to its `key` body, or undefined when nothing should be sent: other event
 * types, auto-repeats (the remote repeats a held key itself), IME composition, and codes the
 * wire can't carry (empty, "Unidentified", over 32 bytes).
 */
export function keyBodyOf(e: KeyLike, monitorId = 0): KeyBody | undefined {
  if ((e.type !== "keydown" && e.type !== "keyup") || e.repeat || e.isComposing) return undefined;
  const { code } = e;
  if (!code || code === "Unidentified" || new TextEncoder().encode(code).length > MAX_CODE_LEN) return undefined;
  return { monitorId, pressed: e.type === "keydown", mods: modsOf(e), code };
}

export interface KeyboardOptions {
  monitorId?: number;
  /** Events to leave to the browser: neither sent nor prevented (e.g. Ctrl+V for the clipboard). */
  skip?: (e: KeyLike) => boolean;
}

/**
 * attachKeyboard's detach function, with `releaseHeld` for the clipboard's Cmd+V and `releaseAll`, which
 * releases every held key the same way, for focus entering the toolbar.
 */
export type KeyboardHandle = (() => void) & {
  releaseHeld(codes: readonly string[], before?: () => void): number;
  releaseAll(): number;
};

/**
 * Sends every key on `target` and prevents the browser's default for it. Keys still held when the
 * target loses focus are released, so none stick on the remote. Returns a detach function whose
 * `releaseHeld(codes, before?)` sends a key-up for each listed code still held, calling `before()` once
 * just before the first, and returns how many it released; the user's own key-up for it
 * then sends nothing, and until then a keydown with Meta down that `skip` doesn't take is swallowed
 * (neither sent nor left to the browser), so Cmd+V then Cmd+Z types no `z` on the remote.
 */
export function attachKeyboard(target: EventTarget, send: (msg: Uint8Array) => void, o: KeyboardOptions = {}): KeyboardHandle {
  const held = new Set<string>();
  const released = new Set<string>(); // released by releaseHeld, the user's key-up still to come
  const monitorId = o.monitorId ?? 0;
  const onKey = (ev: Event) => {
    const e = ev as KeyboardEvent; // registered for keydown/keyup only
    // A released key's next key-up is swallowed wherever it lands, so the release is the remote's only one; one that
    // `skip` takes (aimed at the toolbar) is still left to the browser.
    if (e.type === "keyup" && released.delete(e.code)) return void (o.skip?.(e) || ev.preventDefault());
    if (o.skip?.(e)) return;
    if (e.type === "keydown" && released.size > 0 && e.getModifierState("Meta")) return void ev.preventDefault();
    const k = keyBodyOf(e, monitorId);
    if (e.repeat || k) ev.preventDefault();
    if (!k) return;
    if (k.pressed) held.add(k.code);
    else if (!held.delete(k.code)) return; // its keydown went elsewhere
    send(keyMessage(k));
  };
  const onBlur = () => {
    for (const code of held) send(keyMessage({ monitorId, pressed: false, mods: 0, code }));
    held.clear();
    released.clear(); // their key-ups go elsewhere
  };
  target.addEventListener("keydown", onKey);
  target.addEventListener("keyup", onKey);
  target.addEventListener("blur", onBlur);
  const detach = () => {
    target.removeEventListener("keydown", onKey);
    target.removeEventListener("keyup", onKey);
    target.removeEventListener("blur", onBlur);
  };
  const releaseHeld = (codes: readonly string[], before?: () => void) => {
    let n = 0;
    for (const code of codes) {
      if (!held.delete(code)) continue;
      if (n++ === 0) before?.();
      released.add(code);
      send(keyMessage({ monitorId, pressed: false, mods: 0, code }));
    }
    return n;
  };
  return Object.assign(detach, { releaseHeld, releaseAll: () => releaseHeld([...held]) });
}

// ---- Keyboard Lock ----

/** The Keyboard Lock API (Chromium only; not in lib.dom). */
export interface KeyboardLock { lock(codes?: string[]): Promise<void>; unlock(): void }

export interface LockEnv {
  doc: Pick<Document, "fullscreenElement" | "addEventListener">;
  keyboard?: KeyboardLock;
}

/**
 * Locks the keyboard while the document is fullscreen, so OS shortcuts reach the remote, and
 * calls `onChange(locked)` on each change. Returns false (and never calls it) where the browser
 * has no Keyboard Lock: the key menu then stays the only way to send OS shortcuts.
 */
export function locksOnFullscreen(env: LockEnv, onChange: (locked: boolean) => void): boolean {
  const kb = env.keyboard;
  if (!kb || typeof kb.lock !== "function") return false;
  env.doc.addEventListener("fullscreenchange", async () => {
    if (!env.doc.fullscreenElement) return (kb.unlock(), onChange(false));
    try {
      await kb.lock();
      onChange(true);
    } catch {
      onChange(false);
    }
  });
  return true;
}

// ---- On-screen key menu ----

/** OS shortcuts the browser keeps for itself without Keyboard Lock; codes pressed in order. */
export const KEY_MENU: readonly { label: string; codes: readonly string[] }[] = [
  { label: "Ctrl+Alt+Del", codes: ["ControlLeft", "AltLeft", "Delete"] },
  { label: "Alt+Tab", codes: ["AltLeft", "Tab"] },
  { label: "Alt+F4", codes: ["AltLeft", "F4"] },
  { label: "Super", codes: ["MetaLeft"] },
  { label: "Ctrl+W", codes: ["ControlLeft", "KeyW"] },
  { label: "Ctrl+T", codes: ["ControlLeft", "KeyT"] },
  { label: "Ctrl+N", codes: ["ControlLeft", "KeyN"] },
  { label: "Ctrl+Q", codes: ["ControlLeft", "KeyQ"] },
  { label: "Esc", codes: ["Escape"] },
  { label: "F11", codes: ["F11"] },
];

const modOfCode = (code: string): number => {
  const n = MOD_NAMES.find((m) => code.startsWith(m));
  return n ? MOD[n] : 0;
};

/** The key bodies for a combo: press each code in order, then release in reverse, with mods tracked. */
export function comboBodies(codes: readonly string[], monitorId = 0): KeyBody[] {
  const out: KeyBody[] = [];
  let mods = 0;
  for (const code of codes) {
    mods |= modOfCode(code);
    out.push({ monitorId, pressed: true, mods, code });
  }
  for (const code of [...codes].reverse()) {
    mods &= ~modOfCode(code);
    out.push({ monitorId, pressed: false, mods, code });
  }
  return out;
}

/** A menu of buttons, one per KEY_MENU entry, each sending its combo. */
export function keyMenu(doc: Pick<Document, "createElement">, send: (msg: Uint8Array) => void, monitorId = 0): HTMLElement {
  const menu = doc.createElement("div");
  menu.className = "jdv-key-menu";
  for (const { label, codes } of KEY_MENU) {
    const b = doc.createElement("button");
    b.type = "button";
    b.textContent = label;
    b.addEventListener("click", () => comboBodies(codes, monitorId).forEach((k) => send(keyMessage(k))));
    menu.append(b);
  }
  return menu;
}
