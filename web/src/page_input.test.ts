// Tests for the page's input with a fake window, document and page env: no globals.
import assert from "node:assert/strict";
import { test, type TestContext } from "node:test";
import { decode, encode, type Value } from "./cbor.ts";
import { FLAG_CBOR, HEADER_LEN, decodeHeader, encodeMessage } from "./proto.ts";
import type { PageEnv } from "./main.ts";
import { OVERLAY_KEY, inputMounted, monitorSize, type InputEnv } from "./page_input.ts";
import { createToolbar } from "./toolbar.ts";
import { MESSAGE_TYPE } from "./protocol_constants.ts";

// Node has no ImageData: a stub class, as a browser's putImageData accepts only the real thing.
class StubImageData {
  data: Uint8ClampedArray;
  width: number;
  height: number;
  constructor(data: Uint8ClampedArray, width: number, height: number) {
    [this.data, this.width, this.height] = [data, width, height];
  }
}
(globalThis as unknown as { ImageData: unknown }).ImageData = StubImageData;


/** An EventTarget that records the type of every listener added to it. */
class Target extends EventTarget {
  added: string[] = [];
  addEventListener(t: string, f: EventListenerOrEventListenerObject | null, o?: AddEventListenerOptions | boolean) {
    this.added.push(t);
    super.addEventListener(t, f, o);
  }
}

class El extends Target {
  children: El[] = [];
  parent: El | null = null;
  attrs: Record<string, string> = {};
  style: Record<string, string> = {};
  hidden = false;
  textContent = "";
  width = 0;
  height = 0;
  drawn: string[] = []; // the cursor layer's draw calls
  threw: unknown[] = []; // what its putImageData refused
  tag: string;
  constructor(tag: string) { super(); this.tag = tag; }
  append(...c: El[]) { for (const x of c) (x.parent = this), this.children.push(x); }
  // What the toolbar uses: attributes, insertion before its last control, and `contains`.
  setAttribute(k: string, v: string) { this.attrs[k] = v; }
  before(...c: El[]) {
    const p = this.parent!;
    for (const x of c) (x.parent = p), p.children.splice(p.children.indexOf(this), 0, x);
  }
  contains(n: El | null): boolean { for (let x = n; x; x = x.parent) if (x === this) return true; return false; }
  getBoundingClientRect() { return { left: 0, top: 0, width: 640, height: 360 }; }
  getContext() {
    const rec = (n: string) => () => void this.drawn.push(n);
    const put = (img: unknown) => {
      try {
        if (!(img instanceof StubImageData)) throw new TypeError("parameter 1 is not of type 'ImageData'");
        this.drawn.push("shape");
      } catch (e) { this.threw.push(e); }
    };
    return {
      clearRect: rec("clear"), putImageData: put, save() {}, restore() {}, translate() {}, beginPath: rec("arrow"),
      moveTo() {}, lineTo() {}, closePath() {}, fill() {}, stroke() {}, fillStyle: "", strokeStyle: "",
    };
  }
}

const layout = (w: number, h: number): Value => ({
  session_id: "a", kind: "virtual", monitors: [{ id: 0, w, h, scale: 1, x: 0, y: 0, codec: "vp9" }],
});
const key = (type: string, code: string, ctrl = false) => Object.assign(new Event(type, { cancelable: true }), {
  code, ctrlKey: ctrl, getModifierState: (k: string) => ctrl && k === "Control",
});
const mouse = (clientX: number, clientY: number) => Object.assign(new Event("mousemove"), { clientX, clientY });
const cbor = (type: number, v: Value) => encodeMessage(0, type, encode(v), FLAG_CBOR);

function rig(t: TestContext, { fullscreen = true, clipboardOff = false } = {}) {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const sent: Uint8Array[] = [];
  const calls: string[] = []; // requestFullscreen / exitFullscreen / lock / unlock, in order
  const [layoutCbs, rawCbs]: [((l: Value) => void)[], ((m: Uint8Array) => void)[]] = [[], []];
  const s: { layout: Value; stats?: Value } = { layout: layout(1280, 720) };
  const win = Object.assign(new Target(), { innerWidth: 800, innerHeight: 600, devicePixelRatio: 2 });
  const doc = Object.assign(new Target(), {
    createElement: (tag: string) => new El(tag), fullscreenElement: null as El | null, pointerLockElement: null,
    body: new El("body"), activeElement: null as El | null,
    documentElement: new El("html") as El & { requestFullscreen?: () => Promise<void> },
    async exitFullscreen() {
      calls.push("exitFullscreen");
      doc.fullscreenElement = null;
      doc.dispatchEvent(new Event("fullscreenchange"));
    },
  });
  if (fullscreen) {
    doc.documentElement.requestFullscreen = async function (this: El) {
      calls.push(`requestFullscreen:${this.tag}`);
      doc.fullscreenElement = this;
      doc.dispatchEvent(new Event("fullscreenchange"));
    };
  }
  const [app, canvas] = [new El("div"), new El("canvas")];
  // The toolbar as main.ts creates it, on the fake document, with sign-out as its end.
  const signout = Object.assign(new El("button"), { className: "jdv-signout", textContent: "Sign out" });
  const toolbar = createToolbar(doc as unknown as Document, {
    end: signout as unknown as HTMLElement, view: win, prefs: () => { throw new Error("no storage"); },
    setTimeout: (fn, ms) => setTimeout(fn, ms),
  });
  // The toolbar's controls, from the handle outwards: Fullscreen, the key menu, then sign-out.
  const controls = () => (toolbar.el as unknown as El).children[1].children;
  const page = {
    app, canvas, toolbar, sendRaw: (m: Uint8Array) => void sent.push(m), layout: () => s.layout, stats: () => s.stats,
    clipboardOff: () => clipboardOff,
    onLayout: (cb: (l: Value) => void) => void layoutCbs.push(cb), onRaw: (cb: (m: Uint8Array) => void) => void rawCbs.push(cb),
  } as unknown as PageEnv;
  const keyboard = { lock: async () => void calls.push("lock"), unlock: () => void calls.push("unlock") };
  const env = { window: win, document: doc, keyboard, clipboard: { writeText: async () => {} } };
  const h = inputMounted(env as unknown as InputEnv)(page);
  const newLayout = (l: Value) => ((s.layout = l), layoutCbs.forEach((cb) => cb(l)));
  newLayout(s.layout); // main.ts runs the layout callbacks right after the hook
  const raw = (m: Uint8Array) => rawCbs.forEach((cb) => cb(m));
  const types = () => sent.map((m) => decodeHeader(m).message_type);
  return { ...h, s, sent, calls, types, win, doc, app, canvas, toolbar, controls, layoutCbs, rawCbs, newLayout, raw };
}

/** `ev` as if aimed at `target` (a fake element the window's listeners see through `e.target`). */
const aimed = <E extends Event>(ev: E, target: El): E => Object.defineProperty(ev, "target", { value: target });

const settle = () => new Promise<void>((r) => setImmediate(r)); // lets the lock's awaits run

type Control = El & { type?: string; className?: string };
const names = (cs: Control[]) => cs.map((c) => c.className);

test("Fullscreen then the key menu go into the toolbar, before sign-out; a later layout adds nothing", (t) => {
  const r = rig(t);
  const [b, menu] = r.controls() as Control[];
  assert.deepEqual(names(r.controls()), ["jdv-fullscreen", "jdv-key-menu", "jdv-signout"]);
  assert.deepEqual([b.type, b.textContent], ["button", "Fullscreen"]);
  assert.equal(b.style.cssText, undefined); // no fixed position of its own
  assert.equal(menu.style.cssText, undefined);
  // The menu's own box goes away, so its ten buttons are flex items of the toolbar and wrap with it.
  assert.equal(menu.style.display, "contents");
  assert.equal(menu.children.length, 10);
  assert.deepEqual(menu.children.slice(0, 2).map((c) => c.textContent), ["Ctrl+Alt+Del", "Alt+Tab"]);
  assert.deepEqual(r.app.children.map((c) => c.tag), ["canvas", "pre"]); // the cursor layer and the overlay only
  r.newLayout(layout(1920, 1080));
  assert.equal(r.controls().length, 3);
  assert.equal(r.app.children.length, 2);
});

test("the button enters fullscreen on the whole page, which locks the keyboard; a second click exits", async (t) => {
  const r = rig(t);
  const [b, menu] = r.controls();
  assert.equal(menu.hidden, false);
  b.dispatchEvent(new Event("click"));
  await settle();
  assert.deepEqual(r.calls, ["requestFullscreen:html", "lock"]);
  assert.equal(menu.hidden, false); // the menu stays shown while locked
  assert.equal(b.textContent, "Exit fullscreen");
  b.dispatchEvent(new Event("click"));
  await settle();
  assert.deepEqual(r.calls.slice(2), ["exitFullscreen", "unlock"]);
  assert.equal(menu.hidden, false);
  assert.equal(b.textContent, "Fullscreen");
});

test("a refused fullscreen request is ignored", async (t) => {
  const r = rig(t);
  r.doc.documentElement.requestFullscreen = () => Promise.reject(new TypeError("not allowed"));
  r.controls()[0].dispatchEvent(new Event("click"));
  await settle();
  assert.equal(r.controls()[0].textContent, "Fullscreen");
});

test("without requestFullscreen there is no button; the key menu is still in the toolbar", (t) => {
  const r = rig(t, { fullscreen: false });
  assert.deepEqual(names(r.controls()), ["jdv-key-menu", "jdv-signout"]);
  assert.deepEqual(r.app.children.map((c) => c.tag), ["canvas", "pre"]);
});

test("each module is attached once per page; later layouts (a reconnect) and messages attach nothing more", (t) => {
  const r = rig(t);
  const listeners = () => [r.win.added.toSorted(), r.doc.added.toSorted(), r.canvas.added.toSorted()];
  const want = [
    ["blur", "keydown", "keydown", "keyup", "resize"], // keyboard, clipboard + overlay key, resizer
    ["copy", "fullscreenchange", "fullscreenchange", "paste", "pointerlockchange"], // clipboard, Keyboard Lock, fullscreen button, lock hint
    ["contextmenu", "mousedown", "mouseleave", "mousemove", "mousemove", "mouseup", "pointerdown", "wheel"], // pointer, cursor layer, capture
  ];
  assert.deepEqual(listeners(), want);
  // cursor layer, overlay; the key menu and the fullscreen button are in the toolbar
  assert.deepEqual(r.app.children.map((c) => c.tag), ["canvas", "pre"]);
  assert.equal(r.controls().length, 3);
  assert.deepEqual([r.layoutCbs.length, r.rawCbs.length], [1, 1]);

  r.newLayout({ session_id: "b", kind: "virtual", monitors: [] }); // as after a reconnect
  r.newLayout(layout(1280, 720));
  r.raw(cbor(MESSAGE_TYPE.stats, { fps: 30 }));
  assert.deepEqual(listeners(), want);
  assert.deepEqual([r.app.children.length, r.controls().length], [2, 3]);

  r.win.dispatchEvent(key("keydown", "KeyA"));
  assert.deepEqual(r.types(), [MESSAGE_TYPE.key]);
  const paste = key("keydown", "KeyV", true);
  r.win.dispatchEvent(paste); // Ctrl+V is left to the browser so `paste` fires
  assert.equal(r.sent.length, 1);
  assert.equal(paste.defaultPrevented, false);
});

test("keys aimed at a toolbar button are neither sent nor prevented; other keys are unchanged", (t) => {
  const r = rig(t);
  const button = r.controls()[0];
  for (const code of ["Enter", "Space", "Tab", "KeyA"]) {
    for (const type of ["keydown", "keyup"]) {
      const e = aimed(key(type, code), button);
      r.win.dispatchEvent(e);
      assert.equal(e.defaultPrevented, false, `${type} ${code}`);
    }
  }
  assert.deepEqual(r.sent, []);
  const down = aimed(key("keydown", "KeyA"), r.canvas); // aimed elsewhere: sent and prevented as before
  r.win.dispatchEvent(down);
  assert.equal(down.defaultPrevented, true);
  assert.deepEqual(r.types(), [MESSAGE_TYPE.key]);
});

test("focus entering the toolbar releases a held key once; its key-up there is swallowed, later ones are sent", (t) => {
  const r = rig(t);
  const keys = () => r.sent.filter((m) => decodeHeader(m).message_type === MESSAGE_TYPE.key).map((m) => {
    const b = m.subarray(HEADER_LEN);
    return `${new TextDecoder().decode(b.subarray(5))}:${b[2] === 1}`;
  });
  r.win.dispatchEvent(key("keydown", "ControlLeft"));
  const el = r.toolbar.el as unknown as El;
  el.dispatchEvent(new Event("focusin"));
  el.dispatchEvent(new Event("focusin")); // a second focus change inside it: nothing more
  assert.deepEqual(keys(), ["ControlLeft:true", "ControlLeft:false"]);
  r.win.dispatchEvent(aimed(key("keyup", "ControlLeft"), r.controls()[0]));
  assert.equal(keys().length, 2);
  r.win.dispatchEvent(key("keydown", "ControlLeft"));
  r.win.dispatchEvent(key("keyup", "ControlLeft"));
  assert.deepEqual(keys().slice(2), ["ControlLeft:true", "ControlLeft:false"]);
});

// Chrome aims copy and paste at the element holding the selection start (the handle's text), so focus decides.
const clipEvent = (r: ReturnType<typeof rig>, type: "copy" | "paste", target: El) => {
  const e = Object.assign(new Event(type, { cancelable: true }), {
    clipboardData: { getData: () => "hello", setData() {} },
  });
  r.doc.dispatchEvent(aimed(e, target));
  return e;
};

test("a paste aimed at the handle while the body is active is sent and prevented", (t) => {
  const r = rig(t);
  r.doc.activeElement = r.doc.body;
  const e = clipEvent(r, "paste", (r.toolbar.el as unknown as El).children[0]);
  assert.equal(e.defaultPrevented, true);
  assert.equal(r.types()[0], MESSAGE_TYPE.clipboard_offer);
  assert.equal(r.types().length, 2); // the offer and the data
});

test("with the host's clipboard off a paste sends nothing and Ctrl+V goes out as keys", (t) => {
  const r = rig(t, { clipboardOff: true });
  r.doc.activeElement = r.doc.body;
  const e = clipEvent(r, "paste", r.doc.body);
  assert.equal(e.defaultPrevented, false);
  assert.deepEqual(r.sent, []);
  const v = key("keydown", "KeyV", true);
  r.win.dispatchEvent(v);
  assert.equal(v.defaultPrevented, true);
  assert.deepEqual(r.types(), [MESSAGE_TYPE.key]); // the V key, with Ctrl held
});

test("a paste while a toolbar control has focus sends nothing and is not prevented", (t) => {
  const r = rig(t);
  r.doc.activeElement = r.controls()[0];
  const e = clipEvent(r, "paste", r.doc.body);
  assert.equal(e.defaultPrevented, false);
  assert.deepEqual(r.sent, []);
});

test("a copy aimed at the handle while the body is active is answered; with a toolbar control focused it is left alone", (t) => {
  const r = rig(t);
  r.raw(encodeMessage(4, MESSAGE_TYPE.clipboard_offer, encode({ id: 2, mime: ["text/plain;charset=utf-8"], size: 2 }), FLAG_CBOR));
  const data = { id: 2, offset: 0, last: true, data: new TextEncoder().encode("hi") };
  r.raw(encodeMessage(4, 0x0402, encode(data), FLAG_CBOR));
  r.doc.activeElement = r.controls()[0];
  assert.equal(clipEvent(r, "copy", r.doc.body).defaultPrevented, false);
  r.doc.activeElement = r.doc.body;
  assert.equal(clipEvent(r, "copy", (r.toolbar.el as unknown as El).children[0]).defaultPrevented, true);
});

test("a later layout resizes the tracker and the cursor layer", (t) => {
  const r = rig(t);
  assert.deepEqual([r.tracker.w, r.tracker.h], [1280, 720]);
  r.canvas.dispatchEvent(mouse(640, 360)); // the canvas is 640×360 on screen
  assert.deepEqual([r.tracker.x, r.tracker.y], [1279, 719]);
  r.newLayout(layout(1920, 1080));
  assert.deepEqual([r.tracker.w, r.tracker.h], [1920, 1080]);
  assert.deepEqual([r.app.children[0].width, r.app.children[0].height], [1920, 1080]);
  r.canvas.dispatchEvent(mouse(640, 360));
  assert.deepEqual([r.tracker.x, r.tracker.y], [1919, 1079]);
  assert.equal(r.types().at(-1), MESSAGE_TYPE.pointer_move);
  r.newLayout({ session_id: "a", kind: "virtual", monitors: [] }); // no monitor: the size stays
  assert.deepEqual([r.tracker.w, r.tracker.h], [1920, 1080]);
});

test("the first resize follows the first layout and a burst of window resizes sends one debounced request", (t) => {
  const r = rig(t);
  const resizes = () => r.sent.filter((m) => decodeHeader(m).message_type === MESSAGE_TYPE.resize).map((m) => decode(m.subarray(HEADER_LEN)));
  t.mock.timers.tick(300);
  assert.deepEqual(resizes(), [{ monitor_id: 0, w: 1600, h: 1200 }]); // window size in physical pixels
  for (const w of [900, 1000, 1100]) (r.win.innerWidth = w), r.win.dispatchEvent(new Event("resize"));
  t.mock.timers.tick(299);
  assert.equal(resizes().length, 1);
  t.mock.timers.tick(1);
  assert.deepEqual(resizes(), [{ monitor_id: 0, w: 1600, h: 1200 }, { monitor_id: 0, w: 2200, h: 1200 }]);
});

test("the overlay key toggles the overlay, isn't sent, and the overlay follows session.stats", async (t) => {
  const r = rig(t);
  assert.equal(r.overlay.el.hidden, true);
  r.s.stats = { fps: 30, drops: 2 };
  r.win.dispatchEvent(key("keydown", OVERLAY_KEY));
  assert.equal(r.overlay.el.hidden, false);
  assert.equal(r.overlay.el.textContent, "fps 30\ndrops 2");
  r.s.stats = { fps: 60, drops: 3 };
  r.raw(cbor(MESSAGE_TYPE.stats, r.s.stats));
  await Promise.resolve();
  assert.equal(r.overlay.el.textContent, "fps 60\ndrops 3");
  r.win.dispatchEvent(key("keydown", OVERLAY_KEY));
  assert.equal(r.overlay.el.hidden, true);
  assert.ok(!r.types().includes(MESSAGE_TYPE.key));
});

test("the cursor is the default arrow until a valid `cursor` arrives; a bad one keeps the shape", (t) => {
  const r = rig(t);
  const layer = r.app.children[0];
  assert.deepEqual(layer.drawn, ["clear", "arrow"]);
  r.raw(cbor(MESSAGE_TYPE.cursor, { w: 1, h: 1, hot_x: 0, hot_y: 0, rgba: new Uint8Array(4) }));
  assert.deepEqual(layer.drawn.slice(-2), ["clear", "shape"]);
  r.raw(cbor(MESSAGE_TYPE.cursor, { w: 1, h: 1, hot_x: 0, hot_y: 0, rgba: new Uint8Array(3) }));
  r.canvas.dispatchEvent(mouse(10, 10));
  assert.deepEqual(layer.drawn.slice(-2), ["clear", "shape"]);
  assert.deepEqual(layer.threw, []);
});

test("mouseleave hides the cursor layer and sends nothing; the next mousemove shows it, drawn, with one move", (t) => {
  const r = rig(t);
  const layer = r.app.children[0];
  r.canvas.dispatchEvent(mouse(320, 180));
  const [before, drawn] = [r.sent.length, layer.drawn.length];
  r.canvas.dispatchEvent(new Event("mouseleave"));
  assert.equal(layer.hidden, true);
  assert.equal(r.sent.length, before);
  r.canvas.dispatchEvent(mouse(160, 90));
  assert.equal(layer.hidden, false);
  assert.deepEqual(layer.drawn.slice(drawn).slice(-2), ["clear", "arrow"]);
  assert.equal(r.sent.length, before + 1);
  assert.equal(decodeHeader(r.sent[before]).message_type, MESSAGE_TYPE.pointer_move);
  assert.equal(r.tracker.x, 320);
});

test("a primary pointerdown on the canvas captures its pointer, a right one does not; a missing method is fine", (t) => {
  const r = rig(t);
  const captured: number[] = [];
  Object.assign(r.canvas, { setPointerCapture: (id: number) => void captured.push(id) });
  const down = (button: number, pointerId: number) => Object.assign(new Event("pointerdown"), { button, pointerId });
  r.canvas.dispatchEvent(down(0, 7));
  r.canvas.dispatchEvent(down(2, 8));
  assert.deepEqual(captured, [7]);
  Object.assign(r.canvas, { setPointerCapture: () => { throw new Error("no such pointer"); } });
  assert.doesNotThrow(() => r.canvas.dispatchEvent(down(0, 9)));
  delete (r.canvas as Partial<{ setPointerCapture: unknown }>).setPointerCapture;
  assert.doesNotThrow(() => r.canvas.dispatchEvent(down(0, 10)));
});

test("a mousedown on the canvas then a mouseup delivered to it sends the release", (t) => {
  const r = rig(t);
  const ev = (type: string) => Object.assign(new Event(type, { cancelable: true }), { clientX: 320, clientY: 180, button: 0 });
  r.canvas.dispatchEvent(ev("mousedown"));
  r.canvas.dispatchEvent(ev("mouseup"));
  const buttons = r.sent.filter((m) => decodeHeader(m).message_type === 0x0302);
  assert.equal(buttons.length, 2); // the press, then the release
  assert.notDeepEqual(buttons[0], buttons[1]);
});

test("monitorSize reads monitor 0 and ignores anything malformed", () => {
  assert.deepEqual(monitorSize(layout(64, 48)), { w: 64, h: 48 });
  for (const l of [undefined, 3, { monitors: [] }, { monitors: [null] }, { monitors: [{ w: "1", h: 2 }] }]) {
    assert.equal(monitorSize(l as Value), undefined);
  }
});
