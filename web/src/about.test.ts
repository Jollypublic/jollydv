import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createAbout } from "./about.ts";

test("the pages' titles say JollyDV", () => {
  for (const page of ["../index.html", "../no_sign_in.html"]) {
    const html = readFileSync(new URL(page, import.meta.url), "utf8");
    assert.match(html, /<title>JollyDV<\/title>/, page);
  }
});

test("the web package's licence is Apache-2.0", () => {
  const pkg = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8"));
  assert.equal(pkg.license, "Apache-2.0");
});

type Ev = { type: string; target: Fake; key?: string; detail?: number };
let active: Fake | null = null;

/** The DOM slice the About uses. Focus follows the browser's rules: see `focus` and `pointerClick`. */
class Fake {
  children: Fake[] = [];
  parent: Fake | null = null;
  style: Record<string, string> = {};
  attrs: Record<string, string> = {};
  id = "";
  className = "";
  type = "";
  textContent = "";
  href = "";
  target = "";
  rel = "";
  hidden = false;
  tabIndex: number | undefined;
  listeners: Record<string, ((e: Ev) => void)[]> = {};
  tag: string;
  constructor(tag: string) { this.tag = tag; }
  setAttribute(k: string, v: string) { this.attrs[k] = v; }
  append(...c: Fake[]) { for (const x of c) { x.parent = this; this.children.push(x); } }
  contains(n: Fake | null): boolean { for (let x = n; x; x = x.parent) if (x === this) return true; return false; }
  addEventListener(t: string, f: (e: Ev) => void) { (this.listeners[t] ??= []).push(f); }
  /** `click` and `keydown` bubble, as in the browser. */
  emit(type: string, init: Partial<Ev> = {}) {
    const e: Ev = { type, target: this, ...init };
    for (let x: Fake | null = this; x; x = x.parent) for (const f of x.listeners[type] ?? []) f(e);
  }
  get focusable(): boolean { return this.tag === "button" || this.tag === "a" || this.tabIndex !== undefined; }
  get shown(): boolean { for (let x: Fake | null = this; x; x = x.parent) if (x.hidden) return false; return true; }
  /** Does nothing on an element that can't take focus, or that is hidden or inside something hidden. */
  focus() { if (this.focusable && this.shown) active = this; }
  /** A pointer click: focus goes to the nearest focusable element at or above the target, else to nothing. */
  pointerClick() {
    let x: Fake | null = this;
    while (x && !x.focusable) x = x.parent;
    active = x;
    this.emit("click", { detail: 1 });
  }
}

function setup() {
  active = null;
  const about = createAbout({ createElement: (t: string) => new Fake(t) } as unknown as Document);
  const button = about.button as unknown as Fake;
  const panel = about.panel as unknown as Fake;
  const [l1, l2, l3, links, close] = panel.children as [Fake, Fake, Fake, Fake, Fake];
  const [source, licences] = links.children as [Fake, Fake];
  /** A key goes to the element that has focus, never to one the test picks. */
  const press = (key: string) => {
    assert.ok(active, "a key needs a focused element");
    active.emit("keydown", { key });
  };
  const isOpen = () => {
    assert.equal(button.attrs["aria-expanded"], String(!panel.hidden));
    return !panel.hidden;
  };
  /** Opens with the pointer; focus must have moved into the panel. */
  const open = () => {
    button.pointerClick();
    assert.equal(isOpen(), true);
    assert.ok(active && panel.contains(active), "focus is in the panel after opening");
  };
  const closed = (how: string) => {
    assert.equal(isOpen(), false, how);
    assert.equal(active, button, `${how}: focus is back on About`);
  };
  return { about, button, panel, l1, l2, l3, links, close, source, licences, press, isOpen, open, closed };
}

test("the button and the panel: roles, names, the exact texts and hrefs, hidden at first", () => {
  const { button, panel, l1, l2, l3, links, close, source, licences, isOpen } = setup();
  assert.equal(button.tag, "button");
  assert.equal(button.type, "button");
  assert.equal(button.textContent, "About");
  assert.equal(button.attrs["aria-expanded"], "false");
  assert.ok(panel.id);
  assert.equal(button.attrs["aria-controls"], panel.id);

  assert.equal(panel.tag, "div");
  assert.equal(panel.className, "jdv-about");
  assert.equal(panel.attrs.role, "dialog");
  assert.equal(panel.attrs["aria-label"], "About JollyDV");
  assert.equal(panel.hidden, true);
  assert.equal(isOpen(), false);
  assert.equal(panel.children.length, 5);
  assert.deepEqual([l1, l2, l3, links].map((p) => p.tag), ["p", "p", "p", "p"]);
  assert.equal(l1.textContent, "JollyDV");
  assert.equal(l2.textContent, "Copyright (C) 2026 the JollyDV authors");
  assert.equal(
    l3.textContent,
    "JollyDV comes with ABSOLUTELY NO WARRANTY. It is free software: you may share and change it under the Apache "
      + "License, Version 2.0.",
  );
  assert.equal(links.children.length, 2);
  for (const [a, text, href] of [[source, "Source code", "/source"], [licences, "Licences", "/licenses"]] as const) {
    assert.equal(a.tag, "a");
    assert.equal(a.textContent, text);
    assert.equal(a.href, href);
    assert.equal(a.target, "_blank");
    assert.equal(a.rel, "noopener");
  }
  assert.equal(close.tag, "button");
  assert.equal(close.type, "button");
  assert.equal(close.textContent, "Close");
});

test("the look is set through el.style: fixed, centred, at most 32em wide, above the toolbar", () => {
  const { panel } = setup();
  const s = panel.style;
  assert.equal(s.position, "fixed");
  assert.equal(s.zIndex, "11");
  assert.equal(s.maxWidth, "32em");
  assert.deepEqual([s.top, s.left, s.transform], ["50%", "50%", "translate(-50%, -50%)"]);
  assert.equal("style" in panel.attrs, false);
});

test("two Abouts on one page have their own panel ids", () => {
  const a = setup();
  const b = setup();
  assert.notEqual(a.panel.id, b.panel.id);
  assert.equal(b.button.attrs["aria-controls"], b.panel.id);
});

test("About opens the panel and moves focus into it; About again closes it", () => {
  const { button, isOpen, open, closed } = setup();
  open();
  button.pointerClick();
  closed("About again");
  // Keyboard activation: Enter or Space on the focused button clicks it with `detail` 0 and moves no focus itself.
  button.emit("click", { detail: 0 });
  assert.equal(isOpen(), true);
  button.emit("click", { detail: 0 });
  closed("About again, by keyboard");
});

test("Close closes it, by pointer and by keyboard", () => {
  const { close, open, closed } = setup();
  open();
  close.pointerClick();
  closed("Close, by pointer");
  open();
  close.focus(); // Tab to it
  close.emit("click", { detail: 0 });
  closed("Close, by keyboard");
});

test("Escape closes it from wherever focus is in the panel, starting where opening put it", () => {
  const { panel, l3, close, source, licences, press, open, closed } = setup();
  open();
  press("Escape");
  closed("Escape straight after opening");

  for (const [name, el] of [["Source code", source], ["Licences", licences], ["Close", close]] as const) {
    open();
    el.focus(); // Tab to it
    assert.equal(active, el);
    press("Escape");
    closed(`Escape on ${name}`);
  }

  open();
  l3.pointerClick(); // a click on the text keeps focus in the panel
  assert.equal(active, panel);
  press("Escape");
  closed("Escape after a click on the text");
});

test("no other key closes it", () => {
  const { press, isOpen, open } = setup();
  open();
  for (const key of ["Enter", " ", "Tab", "a", "Esc"]) {
    press(key);
    assert.equal(isOpen(), true, key);
  }
});

test("contains: the button, the panel and everything in it; no other node", () => {
  const { about, button, panel, l1, l2, l3, links, close, source, licences } = setup();
  for (const n of [button, panel, l1, l2, l3, links, close, source, licences]) {
    assert.equal(about.contains(n as unknown as Node), true, n.tag);
  }
  const other = new Fake("div");
  other.append(new Fake("button"));
  assert.equal(about.contains(other as unknown as Node), false);
  assert.equal(about.contains(other.children[0] as unknown as Node), false);
  assert.equal(about.contains(null), false);
});
