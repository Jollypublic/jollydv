// Tests for files_ui.ts: `npm test`, with a minimal fake document.
import { test } from "node:test";
import assert from "node:assert/strict";
import { encodeMessage, FLAG_CBOR } from "./proto.ts";
import { decode, encode } from "./cbor.ts";
import { CHUNK, MAX_BUFFERED, STALL_BACKSTOP_MS, encodeAccept, encodeOffer } from "./files.ts";
import type { Corner } from "./toolbar_geom.ts";
import { createFilesUi, makeSave, mountFiles, outcomeText, type Doc, type El, type FilesApi } from "./files_ui.ts";
import { MESSAGE_TYPE } from "./protocol_constants.ts";

class Fake implements El {
  textContent: string | null = "";
  hidden = false;
  style = { position: "", inset: "", top: "", right: "", bottom: "", left: "", zIndex: "" };
  children: Fake[] = [];
  handlers: Record<string, (() => void)[]> = {};
  clicks = 0;
  files?: any;
  tag: string;
  constructor(tag: string) { this.tag = tag; }
  append(...c: El[]) { this.children.push(...(c as Fake[])); }
  replaceChildren(...c: El[]) { this.children = c as Fake[]; }
  addEventListener(t: string, f: () => void) { (this.handlers[t] ??= []).push(f); }
  click() { this.clicks++; this.fire("click"); }
  fire(t: string) { this.handlers[t]?.forEach((f) => f()); }
  all(): Fake[] { return [this, ...this.children.flatMap((c) => c.all())]; }
  find(tag: string, text: string) { return this.all().find((e) => e.tag === tag && e.textContent === text)!; }
}
const mk = () => {
  const body = new Fake("body");
  const doc: Doc = { createElement: (t) => new Fake(t), body };
  return { doc, body };
};
const api = (state: ReturnType<FilesApi["state"]>) => {
  const calls: any[] = [];
  const f: FilesApi = {
    state: () => state,
    download: (id) => calls.push(["download", id]),
    upload: (l) => calls.push(["upload", Array.from(l)]),
    cancel: (id) => calls.push(["cancel", id]),
  };
  return { f, calls };
};

test("a name containing <b> is shown literally, as text", () => {
  const { doc, body } = mk();
  const { f } = api({ offers: [{ id: 2, name: "<b>x</b>.txt", size: 2048 }], transfers: [] });
  const ui = createFilesUi(doc, f);
  body.find("button", "Files").click();
  assert.equal(ui.panel.hidden, false);
  assert.ok(body.all().some((e) => e.textContent === "<b>x</b>.txt (2.0 KB)"));
  assert.ok(!body.all().some((e) => e.tag === "b"));
});

test("Download and Upload call the files module", () => {
  const { doc, body } = mk();
  const { f, calls } = api({ offers: [{ id: 2, name: "a.txt", size: 1 }], transfers: [] });
  createFilesUi(doc, f);
  body.find("button", "Files").click();
  body.find("button", "Download").click();
  const input = body.all().find((e) => e.tag === "input")!;
  body.find("button", "Upload").click();
  assert.equal(input.clicks, 1);
  input.files = [{ name: "u.txt", size: 1 }];
  input.fire("change");
  assert.deepEqual(calls, [["download", 2], ["upload", [{ name: "u.txt", size: 1 }]]]);
});

test("Cancel shows on a running transfer only and calls cancel", () => {
  const { doc, body } = mk();
  const { f, calls } = api({ offers: [], transfers: [
    { id: 1, bytes: 10, state: "uploading", name: "u" }, { id: 3, bytes: 0, state: "done", name: "d" }] });
  createFilesUi(doc, f);
  body.find("button", "Files").click();
  assert.equal(body.all().filter((e) => e.textContent === "Cancel").length, 1);
  body.find("button", "Cancel").click();
  assert.deepEqual(calls, [["cancel", 1]]);
});

test("a finishing row reads finishing with no Cancel; a done upload says stored as, a done download saved as", () => {
  const { doc, body } = mk();
  const { f } = api({ offers: [], transfers: [
    { id: 1, bytes: 10, state: "finishing", name: "a.txt", dir: "up" },
    { id: 3, bytes: 10, state: "done", name: "a.txt", dir: "up" },
    { id: 4, bytes: 10, state: "done", name: "b.txt", dir: "down" }] });
  createFilesUi(doc, f);
  body.find("button", "Files").click();
  assert.equal(body.all().filter((e) => e.textContent === "Cancel").length, 0);
  const texts = body.all().map((e) => e.textContent);
  assert.ok(texts.includes("a.txt: finishing"));
  assert.ok(texts.includes("a.txt: stored as a.txt"));
  assert.ok(texts.includes("b.txt: saved as b.txt"));
});

test("each reason has its fixed string, and the stored name is shown", () => {
  const want: Record<string, string> = {
    cancelled: "cancelled", bad_name: "refused: bad name", too_large: "refused: too large", exists: "refused: file exists",
    no_space: "refused: no space", busy: "refused: busy", sequence: "failed: out of sequence", bad_hash: "failed: checksum mismatch",
    timeout: "timed out", gone: "failed: file gone", io: "failed: disk error", denied: "refused: transfers are off",
    unavailable: "refused: unavailable", quota: "refused: hourly limit reached", "connection lost": "connection lost",
  };
  for (const [r, s] of Object.entries(want)) assert.equal(outcomeText({ id: 1, bytes: 0, state: "failed", reason: r }), s);
  assert.equal(outcomeText({ id: 1, bytes: 0, state: "failed", reason: "<b>x" }), "failed");
  assert.equal(outcomeText({ id: 1, bytes: 5, state: "done", name: "a (1).txt" }), "saved as a (1).txt");
});

test("quota with retry_after_s reads minutes rounded up; space_floor has its own words", () => {
  const q = (retry_after_s?: number) => outcomeText({ id: 1, bytes: 0, state: "failed", reason: "quota", retry_after_s });
  assert.equal(q(754), "refused: hourly limit reached, try again in 13 min");
  assert.equal(q(1), "refused: hourly limit reached, try again in 1 min");
  assert.equal(q(3600), "refused: hourly limit reached, try again in 60 min");
  assert.equal(q(), "refused: hourly limit reached");
  assert.equal(outcomeText({ id: 1, bytes: 0, state: "failed", reason: "space_floor" }),
    "refused: the host keeps its last 1 GiB of disk free, and this file would use it");
});

test("dropping files anywhere uploads them, with an overlay while dragging", () => {
  const { doc, body } = mk();
  const handlers: Record<string, ((e: any) => void)[]> = {};
  doc.addEventListener = (t, f) => { (handlers[t] ??= []).push(f); };
  const { f, calls } = api({ offers: [], transfers: [] });
  createFilesUi(doc, f);
  const overlay = body.find("div", "Drop to upload to jdv-files");
  assert.equal(overlay.hidden, true);
  const ev = (files: any[], types = ["Files"]) => {
    const e = { dataTransfer: { types, files }, prevented: 0, preventDefault() { e.prevented++; } };
    return e;
  };
  const fire = (t: string, e: any) => handlers[t]?.forEach((h) => h(e));
  const enter = ev([]);
  fire("dragenter", enter);
  assert.equal(overlay.hidden, false);
  assert.equal(enter.prevented, 1);
  fire("dragenter", ev([]));
  fire("dragleave", ev([]));
  assert.equal(overlay.hidden, false);
  fire("dragleave", ev([]));
  assert.equal(overlay.hidden, true);
  fire("dragenter", ev([]));
  const over = ev([]);
  fire("dragover", over);
  assert.equal(over.prevented, 1);
  const drop = ev([{ name: "d.txt", size: 1 }]);
  fire("drop", drop);
  assert.equal(drop.prevented, 1);
  assert.equal(overlay.hidden, true);
  assert.deepEqual(calls, [["upload", [{ name: "d.txt", size: 1 }]]]);
  // A drag that carries no files is left alone.
  const text = ev([], ["text/plain"]);
  fire("drop", text);
  assert.equal(text.prevented, 0);
  assert.equal(calls.length, 1);
});

test("save clicks an <a download> on an object URL revoked 60 s later", () => {
  const { doc, body } = mk();
  const log: string[] = [];
  let fire = () => {};
  let ms = 0;
  const save = makeSave(doc, {
    url: { createObjectURL: () => "blob:x", revokeObjectURL: (u) => log.push(`revoke ${u}`) },
    setTimeout: (fn, t) => { fire = fn; ms = t; },
  });
  save(new Blob(["x"]), "a.txt");
  const a = body.children[0] as Fake & { href: string; download: string };
  assert.equal(a.tag, "a");
  assert.equal(a.href, "blob:x");
  assert.equal(a.download, "a.txt");
  assert.equal(a.clicks, 1);
  assert.deepEqual(log, []);
  assert.equal(ms, 60000);
  fire();
  assert.deepEqual(log, ["revoke blob:x"]);
});

// The Files button in the toolbar
test("with place, the Files button goes there only and still opens and closes the panel", () => {
  const { doc, body } = mk();
  const placed: El[] = [];
  const ui = createFilesUi(doc, api({ offers: [], transfers: [] }).f, (b) => void placed.push(b));
  assert.deepEqual(placed, [ui.button]);
  assert.ok(!body.all().includes(ui.button as Fake));
  assert.ok(body.all().includes(ui.panel as Fake) && body.all().includes(ui.overlay as Fake));
  ui.button.click();
  assert.equal(ui.panel.hidden, false);
  ui.button.click();
  assert.equal(ui.panel.hidden, true);
});

test("without place, the Files button goes to body as before", () => {
  const { doc, body } = mk();
  const ui = createFilesUi(doc, api({ offers: [], transfers: [] }).f);
  assert.deepEqual(body.children, [ui.button, ui.panel, ui.overlay]);
});

test("the panel and the overlay leave the flow, above the toolbar", () => {
  const { doc } = mk();
  const ui = createFilesUi(doc, api({ offers: [], transfers: [] }).f);
  assert.deepEqual((ui.overlay as Fake).style, { position: "fixed", inset: "0", top: "", right: "", bottom: "", left: "", zIndex: "20" });
  assert.deepEqual((ui.panel as Fake).style, { position: "fixed", inset: "", top: "8px", right: "8px", bottom: "", left: "", zIndex: "20" });
});

// mountFiles
const AUTH_OK = encodeMessage(0, 0x0002, new Uint8Array(0));
const mountEnv = (buffered?: () => number, toolbar?: { add(...els: El[]): void; corner?: () => Corner; onCorner?: (fn: (c: Corner) => void) => void }) => {
  const raws: ((m: Uint8Array) => void)[] = [];
  const sent: Uint8Array[] = [];
  const handlers: Record<string, ((e: any) => void)[]> = {};
  const { doc, body } = mk();
  doc.addEventListener = (t, f) => void (handlers[t] ??= []).push(f);
  const target: any = {};
  const timers: [() => void, number][] = [];
  let now = 1000;
  const setInterval = (fn: () => void, ms: number) => void timers.push([fn, ms]);
  const env = { onRaw: (cb: (m: Uint8Array) => void) => void raws.push(cb), sendRaw: (m: Uint8Array) => void sent.push(m) };
  mountFiles({ ...env, buffered, toolbar, setInterval, now: () => now }, doc, target);
  const feed = (m: Uint8Array) => raws.forEach((f) => f(m));
  const advance = (ms: number) => { now += ms; timers.forEach(([fn]) => fn()); };
  return { feed, sent, handlers, target, body, timers, advance };
};

// The module's stall check runs once a second, so a silent download fails `timeout` at STALL_BACKSTOP_MS.
test("mountFiles: a download silent for STALL_BACKSTOP_MS fails timeout on the page's 1 s timer", () => {
  const m = mountEnv();
  assert.deepEqual(m.timers.map(([, ms]) => ms), [1000]);
  m.feed(encodeOffer({ id: 2, name: "a.txt", size: 2 * CHUNK }));
  m.body.find("button", "Files").click();
  m.body.find("button", "Download").click();
  const state = () => m.target.__jdvFiles.transfers[0]?.state;
  assert.equal(state(), "downloading");
  m.advance(STALL_BACKSTOP_MS - 1);
  assert.equal(state(), "downloading");
  m.advance(1);
  assert.equal(state(), "failed");
  assert.equal(m.target.__jdvFiles.transfers[0].reason, "timeout");
  assert.ok(m.body.all().some((e) => e.textContent?.includes("timed out")), "the open panel shows it");
});

test("mountFiles: only channel-5 messages reach the module; the hook shows its state", () => {
  const m = mountEnv();
  assert.deepEqual(m.target.__jdvFiles.offers, []);
  m.feed(encodeMessage(4, MESSAGE_TYPE.file_offer, encode({ id: 2, name: "a.txt", size: 1 }), FLAG_CBOR));
  assert.equal(m.target.__jdvFiles.offers.length, 0);
  m.feed(encodeOffer({ id: 2, name: "a.txt", size: 1 }));
  assert.equal(m.target.__jdvFiles.offers.length, 1);
  assert.ok(Object.getOwnPropertyDescriptor(m.target, "__jdvFiles")!.configurable);
});

test("mountFiles: the Files button goes to the env's toolbar when it has one", () => {
  const added: El[][] = [];
  const m = mountEnv(undefined, { add: (...els) => void added.push(els) });
  assert.equal(added.length, 1);
  assert.equal(added[0].length, 1);
  assert.equal(added[0][0].textContent, "Files");
  assert.ok(!m.body.all().some((e) => e.textContent === "Files"));
  assert.ok(mountEnv().body.all().some((e) => e.textContent === "Files"));
});

test("mountFiles: an auth_ok resets the module", () => {
  const m = mountEnv();
  m.feed(encodeOffer({ id: 2, name: "a.txt", size: 1 }));
  m.feed(AUTH_OK);
  assert.equal(m.target.__jdvFiles.offers.length, 0);
});

test("mountFiles: a buffered amount at MAX_BUFFERED holds the next chunk", async () => {
  let buf = MAX_BUFFERED;
  const m = mountEnv(() => buf);
  const file = { name: "f.bin", size: 4, slice: () => ({ arrayBuffer: async () => new Uint8Array(4).buffer }) };
  m.handlers.drop[0]({ dataTransfer: { types: ["Files"], files: [file] }, preventDefault() {} });
  assert.equal(m.sent.length, 1); // the offer
  const id = (decode(m.sent[0].subarray(8)) as any).id;
  m.feed(encodeAccept({ id }));
  await new Promise((r) => setTimeout(r, 40));
  assert.equal(m.sent.length, 1);
  buf = 0;
  await new Promise((r) => setTimeout(r, 60));
  assert.ok(m.sent.length >= 2);
  m.feed(AUTH_OK);
});

// The panel opens in the corner opposite the toolbar's
const OPPOSITE: Record<Corner, Corner> = {
  "top-right": "bottom-left", "top-left": "bottom-right", "bottom-right": "top-left", "bottom-left": "top-right",
};
const offsets = (c: Corner) => {
  const [v, h] = c.split("-");
  return { top: v === "top" ? "8px" : "", bottom: v === "bottom" ? "8px" : "", left: h === "left" ? "8px" : "", right: h === "right" ? "8px" : "" };
};
const sitting = (p: El) => { const s = p.style; return { top: s.top, bottom: s.bottom, left: s.left, right: s.right }; };
const fakeBar = (start: Corner) => {
  let c = start;
  const fns: ((c: Corner) => void)[] = [];
  return { corner: () => c, onCorner: (fn: (c: Corner) => void) => void fns.push(fn), drop: (n: Corner) => { c = n; fns.forEach((f) => f(n)); } };
};

test("for each toolbar corner the opened panel sits in the opposite one, the other two offsets empty", () => {
  for (const c of Object.keys(OPPOSITE) as Corner[]) {
    const { doc } = mk();
    const ui = createFilesUi(doc, api({ offers: [], transfers: [] }).f, undefined, fakeBar(c));
    ui.button.click();
    assert.deepEqual(sitting(ui.panel), offsets(OPPOSITE[c]), c);
  }
});

test("a drop while the panel is open, or between openings, moves it", () => {
  const { doc } = mk();
  const bar = fakeBar("top-right");
  const ui = createFilesUi(doc, api({ offers: [], transfers: [] }).f, undefined, bar);
  ui.button.click();
  assert.deepEqual(sitting(ui.panel), offsets("bottom-left"));
  bar.drop("bottom-left");
  assert.deepEqual(sitting(ui.panel), offsets("top-right"));
  ui.button.click(); // closed
  bar.drop("top-left");
  ui.button.click();
  assert.deepEqual(sitting(ui.panel), offsets("bottom-right"));
});

test("without a toolbar the panel is at top-right; mountFiles passes the toolbar's corner and onCorner", () => {
  const { doc } = mk();
  const ui = createFilesUi(doc, api({ offers: [], transfers: [] }).f);
  ui.button.click();
  assert.deepEqual(sitting(ui.panel), { top: "8px", bottom: "", left: "", right: "8px" });
  const bar = fakeBar("bottom-right");
  const added: El[] = [];
  const m = mountEnv(undefined, { add: (...els) => void added.push(...els), corner: bar.corner, onCorner: bar.onCorner });
  added[0].click();
  const panel = m.body.children.find((e) => e.style.position === "fixed" && e.style.zIndex === "20" && e.style.inset === "")!;
  assert.deepEqual(sitting(panel), offsets("top-left"));
  bar.drop("top-left");
  assert.deepEqual(sitting(panel), offsets("bottom-right"));
});

// Rows keep their nodes while their transfer or offer lives
const keyedUi = () => {
  const { doc, body } = mk();
  const state: ReturnType<FilesApi["state"]> = { offers: [], transfers: [] };
  const { f, calls } = api(state);
  const ui = createFilesUi(doc, f);
  ui.button.click(); // open
  const parentOf = (e: Fake) => body.all().find((p) => p.children.includes(e))!;
  const rowOf = (text: string) => parentOf(body.all().find((e) => e.tag === "span" && e.textContent === text)!);
  return { state, calls, ui, body, parentOf, rowOf };
};

test("a running transfer's row and Cancel survive a progress render, and the click cancels that id", () => {
  const k = keyedUi();
  k.state.transfers = [{ id: 7, bytes: 10, state: "uploading", name: "u" }];
  k.ui.render();
  const row = k.rowOf("u: uploading: 10 B");
  const cancel = row.children.find((e) => e.textContent === "Cancel")!;
  const parent = k.parentOf(row);
  const kids = parent.children;
  k.state.transfers = [{ id: 7, bytes: 20, state: "uploading", name: "u" }];
  k.ui.render();
  assert.equal(parent.children, kids);
  assert.equal(kids[0], row);
  assert.equal(row.children[0].textContent, "u: uploading: 20 B");
  assert.equal(row.children.find((e) => e.textContent === "Cancel"), cancel);
  cancel.click();
  assert.deepEqual(k.calls, [["cancel", 7]]);
});

test("a finished transfer loses its Cancel; the same id running again after reset() gets one back", () => {
  const k = keyedUi();
  k.state.transfers = [{ id: 1, bytes: 10, state: "uploading", name: "u" }];
  k.ui.render();
  k.state.transfers = [{ id: 1, bytes: 10, state: "done", name: "u" }];
  k.ui.render();
  const row = k.rowOf("u: saved as u");
  assert.ok(!row.children.some((e) => e.textContent === "Cancel"));
  k.state.transfers = []; // reset()
  k.ui.render();
  k.state.transfers = [{ id: 1, bytes: 0, state: "uploading", name: "u" }];
  k.ui.render();
  k.rowOf("u: uploading: 0 B").children.find((e) => e.textContent === "Cancel")!.click();
  // and without a render between failed and running, the kept row gets its Cancel back
  k.state.transfers = [{ id: 1, bytes: 3, state: "failed", reason: "cancelled", name: "u" }];
  k.ui.render();
  k.state.transfers = [{ id: 1, bytes: 0, state: "uploading", name: "u" }];
  k.ui.render();
  assert.equal(k.rowOf("u: uploading: 0 B").children.filter((e) => e.textContent === "Cancel").length, 1);
  assert.deepEqual(k.calls, [["cancel", 1]]);
});

test("a gone transfer's row is removed and a new one lands after the others", () => {
  const k = keyedUi();
  k.state.transfers = [{ id: 1, bytes: 0, state: "uploading", name: "a" }, { id: 2, bytes: 0, state: "uploading", name: "b" }];
  k.ui.render();
  const a = k.rowOf("a: uploading: 0 B");
  const b = k.rowOf("b: uploading: 0 B");
  const parent = k.parentOf(a);
  k.state.transfers = [{ id: 2, bytes: 0, state: "uploading", name: "b" }, { id: 3, bytes: 0, state: "uploading", name: "c" }];
  k.ui.render();
  assert.equal(parent.children.length, 2);
  assert.equal(parent.children[0], b);
  assert.equal(parent.children[1].children[0].textContent, "c: uploading: 0 B");
  assert.ok(!k.body.all().includes(a));
});

test("an offer's row and Download are kept across renders; a gone offer's row is removed, a new one appended", () => {
  const k = keyedUi();
  k.state.offers = [{ id: 4, name: "x.txt", size: 1 }];
  k.ui.render();
  const row = k.rowOf("x.txt (1 B)");
  const dl = row.children.find((e) => e.textContent === "Download")!;
  const parent = k.parentOf(row);
  const kids = parent.children;
  k.ui.render();
  assert.equal(parent.children, kids);
  assert.equal(row.children.find((e) => e.textContent === "Download"), dl);
  dl.click();
  assert.deepEqual(k.calls, [["download", 4]]);
  k.state.offers = [{ id: 5, name: "y.txt", size: 2 }, { id: 6, name: "z.txt", size: 3 }];
  k.ui.render();
  assert.ok(!k.body.all().includes(row));
  assert.deepEqual(parent.children.map((r) => r.children[0].textContent), ["y.txt (2 B)", "z.txt (3 B)"]);
  const z = k.rowOf("z.txt (3 B)");
  k.state.offers = [{ id: 6, name: "z.txt", size: 3 }, { id: 7, name: "w.txt", size: 4 }];
  k.ui.render();
  assert.deepEqual(parent.children.map((r) => r.children[0].textContent), ["z.txt (3 B)", "w.txt (4 B)"]);
  assert.equal(parent.children[0], z);
});
