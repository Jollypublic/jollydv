// The Files panel. Every name is set with `textContent` only.
import { createFiles, type FileLike, type Offer, type TransferState } from "./files.ts";
import { HEADER_LEN, decodeHeader } from "./proto.ts";
import type { Toolbar } from "./toolbar.ts";
import type { Corner } from "./toolbar_geom.ts";
import { CHANNEL, MESSAGE_TYPE } from "./protocol_constants.ts";

/** The few DOM members the panel uses; the tests supply a fake. */
export interface El {
  textContent: string | null;
  hidden: boolean | string; // the DOM lib's type
  style: { position: string; inset: string; top: string; right: string; bottom: string; left: string; zIndex: string };
  type?: string;
  multiple?: boolean;
  files?: ArrayLike<FileLike> | null;
  href?: string;
  download?: string;
  append(...c: El[]): void;
  replaceChildren(...c: El[]): void;
  addEventListener(t: string, f: () => void): void;
  click(): void;
}
/** The slice of a drag event the drop target uses. */
export interface DragEv { dataTransfer?: { types?: ArrayLike<string>; files?: ArrayLike<FileLike> } | null; preventDefault(): void }
export interface Doc {
  createElement(tag: string): El;
  body: El;
  addEventListener?(t: string, f: (e: DragEv) => void): void;
}
/** The slice of the files module (`createFiles()`) the panel needs. */
export interface FilesApi {
  state(): { offers: Offer[]; transfers: TransferState[] };
  download(id: number): void;
  upload(list: Iterable<FileLike>): void;
  cancel(id: number): void;
}
export interface UiOptions {
  url?: { createObjectURL(b: Blob): string; revokeObjectURL(u: string): void };
  setTimeout?: (fn: () => void, ms: number) => unknown;
}

/** Plain words for each protocol §4.4 cancel reason; anything else reads as the reason itself. */
const WORDS: Record<string, string> = {
  cancelled: "cancelled", bad_name: "refused: bad name", too_large: "refused: too large", exists: "refused: file exists",
  no_space: "refused: no space", busy: "refused: busy", sequence: "failed: out of sequence", bad_hash: "failed: checksum mismatch",
  timeout: "timed out", gone: "failed: file gone", io: "failed: disk error", denied: "refused: transfers are off",
  unavailable: "refused: unavailable", quota: "refused: hourly limit reached",
  space_floor: "refused: the host keeps its last 1 GiB of disk free, and this file would use it",
  "connection lost": "connection lost",
};
export const reasonText = (r: string | undefined) => (r === undefined ? "failed" : WORDS[r] ?? "failed");

export const formatSize = (n: number) =>
  n < 1024 ? `${n} B` : n < 1048576 ? `${(n / 1024).toFixed(1)} KB` : n < 1073741824 ? `${(n / 1048576).toFixed(1)} MB` : `${(n / 1073741824).toFixed(1)} GB`;

/** The outcome or progress line of one transfer. */
export function outcomeText(t: TransferState): string {
  if (t.state === "failed") {
    const w = reasonText(t.reason);
    return t.reason === "quota" && t.retry_after_s !== undefined ? `${w}, try again in ${Math.ceil(t.retry_after_s / 60)} min` : w;
  }
  if (t.state === "done") return t.name ? `${t.dir === "up" ? "stored" : "saved"} as ${t.name}` : "done";
  if (t.state === "finishing") return "finishing";
  return `${t.state}: ${formatSize(t.bytes)}`;
}

/** Builds the `save` for `createFiles`: an `<a download>` click on an object URL, revoked 60 s later. */
export function makeSave(doc: Doc, opts: UiOptions = {}) {
  const url = opts.url ?? URL;
  const later = opts.setTimeout ?? ((fn: () => void, ms: number) => setTimeout(fn, ms));
  return (blob: Blob, name: string) => {
    const href = url.createObjectURL(blob);
    const a = doc.createElement("a");
    a.href = href;
    a.download = name;
    doc.body.append(a);
    a.click();
    later(() => url.revokeObjectURL(href), 60000);
  };
}

const el = (doc: Doc, tag: string, text?: string) => {
  const e = doc.createElement(tag);
  if (text !== undefined) e.textContent = text;
  return e;
};

/** One row per id under `parent`, kept across renders: a row's span text is set in place, its button
 *  (`label`, clicking calls `act(id)`) exists exactly while the item is `live`, a gone id's row is dropped, and
 *  `parent.replaceChildren` runs only when the ordered set of rows changed, so a progress update moves no node
 *  and a click on the button always lands. */
function keyedRows(doc: Doc, parent: El, label: string, act: (id: number) => void) {
  const map = new Map<number, { row: El; span: El; btn?: El }>();
  let shown: El[] = [];
  return (items: { id: number; text: string; live: boolean }[]) => {
    const seen = new Set<number>();
    const next = items.map(({ id, text, live }) => {
      seen.add(id);
      let r = map.get(id);
      if (!r) {
        r = { row: el(doc, "div"), span: el(doc, "span") };
        r.row.append(r.span);
        map.set(id, r);
      }
      if (r.span.textContent !== text) r.span.textContent = text;
      if (live && !r.btn) {
        r.btn = el(doc, "button", label);
        r.btn.addEventListener("click", () => act(id));
        r.row.append(r.btn);
      } else if (!live && r.btn) {
        r.btn = undefined;
        r.row.replaceChildren(r.span);
      }
      return r.row;
    });
    for (const id of map.keys()) if (!seen.has(id)) map.delete(id);
    if (next.length !== shown.length || next.some((r, i) => r !== shown[i])) parent.replaceChildren(...next);
    shown = next;
  };
}

/** Adds the Files button (through `place`, by default to `body`) and its panel to the page; `render()` redraws
 *  from the files module's state. The panel and the drop overlay are fixed, out of the flow, so the signed-in page
 *  never scrolls, and above the toolbar's z-index 10. With a `toolbar` the panel opens in the corner
 *  opposite the toolbar's, 8px from both edges, so it never covers it; without one it is at top right. */
export function createFilesUi(
  doc: Doc, files: FilesApi, place: (button: El) => void = (b) => doc.body.append(b),
  toolbar?: { corner?: () => Corner; onCorner?: (fn: (c: Corner) => void) => void },
) {
  const button = el(doc, "button", "Files");
  const panel = el(doc, "div");
  panel.hidden = true;
  Object.assign(panel.style, { position: "fixed", top: "8px", right: "8px", bottom: "", left: "", zIndex: "20" });
  const OPPOSITE: Record<Corner, [string, string]> = {
    "top-right": ["bottom", "left"], "top-left": ["bottom", "right"], "bottom-right": ["top", "left"], "bottom-left": ["top", "right"],
  };
  const parkOpposite = () => {
    if (!toolbar?.corner) return;
    const [v, h] = OPPOSITE[toolbar.corner()];
    Object.assign(panel.style, { top: "", bottom: "", left: "", right: "", [v]: "8px", [h]: "8px" });
  };
  const list = el(doc, "div");
  const rows = el(doc, "div");
  const pick = el(doc, "input");
  pick.type = "file";
  pick.multiple = true;
  pick.hidden = true;
  const uploadBtn = el(doc, "button", "Upload");

  const overlay = el(doc, "div", "Drop to upload to jdv-files");
  overlay.hidden = true;
  Object.assign(overlay.style, { position: "fixed", inset: "0", zIndex: "20" });

  const offerRows = keyedRows(doc, list, "Download", (id) => { files.download(id); render(); });
  const transferRows = keyedRows(doc, rows, "Cancel", (id) => { files.cancel(id); render(); });
  const render = () => {
    const { offers, transfers } = files.state();
    offerRows(offers.map((o) => ({ id: o.id, text: `${o.name} (${formatSize(o.size)})`, live: true })));
    transferRows(transfers.map((t) => ({
      id: t.id, text: `${t.name ?? `#${t.id}`}: ${outcomeText(t)}`, live: !["done", "failed", "finishing"].includes(t.state),
    })));
  };

  button.addEventListener("click", () => { panel.hidden = !panel.hidden; if (!panel.hidden) { parkOpposite(); render(); } });
  toolbar?.onCorner?.(parkOpposite);
  uploadBtn.addEventListener("click", () => pick.click());
  pick.addEventListener("change", () => { files.upload(Array.from(pick.files ?? [])); render(); });
  panel.append(uploadBtn, pick, list, rows);
  place(button);
  doc.body.append(panel, overlay);

  // Drop anywhere uploads; `preventDefault` keeps the drop off the page and the remote desktop.
  let depth = 0;
  const isFiles = (e: DragEv) => Array.from(e.dataTransfer?.types ?? []).includes("Files");
  doc.addEventListener?.("dragenter", (e) => {
    if (!isFiles(e)) return;
    e.preventDefault();
    depth++;
    overlay.hidden = false;
  });
  doc.addEventListener?.("dragover", (e) => { if (isFiles(e)) e.preventDefault(); });
  doc.addEventListener?.("dragleave", (e) => {
    if (!isFiles(e)) return;
    depth = Math.max(0, depth - 1);
    if (depth === 0) overlay.hidden = true;
  });
  doc.addEventListener?.("drop", (e) => {
    if (!isFiles(e)) return;
    e.preventDefault();
    depth = 0;
    overlay.hidden = true;
    files.upload(Array.from(e.dataTransfer?.files ?? []));
    render();
  });
  return { button, panel, overlay, render };
}


/** The part of main.ts's `PageEnv` the Files panel needs. */
export interface FilesEnv {
  onRaw: (cb: (msg: Uint8Array) => void) => void;
  sendRaw: (msg: Uint8Array) => void;
  buffered?: () => number;
  /** The toolbar: the Files button goes in with `add`, after the key menu and before Sign out. */
  toolbar?: Pick<Toolbar, "add"> & Partial<Pick<Toolbar, "corner" | "onCorner">>;
  /** The page's timer and clock for the module's stall check; injectable for tests. */
  setInterval?: (fn: () => void, ms: number) => unknown;
  now?: () => number;
}

/** Mounts the Files panel: channel-5 messages go to the module, an `auth_ok` resets it, and
 *  `window.__jdvFiles` shows its state. */
export function mountFiles(env: FilesEnv, page: Doc | Document, hookTarget: object = globalThis) {
  const doc = page as Doc; // a real Document does everything `Doc` lists; only its method types are wider
  const files = createFiles({ send: env.sendRaw, save: makeSave(doc), buffered: env.buffered, now: env.now });
  const bar = env.toolbar;
  // With a toolbar the page is a real one, whose `createElement` makes HTMLElements.
  const ui = createFilesUi(doc, files, bar && ((b) => bar.add(b as El & HTMLElement)), bar);
  env.onRaw((m) => {
    if (m.length < HEADER_LEN) return;
    const h = decodeHeader(m);
    if (h.channel === CHANNEL.control && h.message_type === MESSAGE_TYPE.auth_ok) files.reset();
    else if (h.channel === CHANNEL.file) files.receive(m);
    else return;
    if (!ui.panel.hidden) ui.render();
  });
  // The page's stall backstop (STALL_BACKSTOP_MS), checked once a second: nothing called `tick`, so a download whose agent
  // ended without a word stayed `downloading`.
  (env.setInterval ?? setInterval)(() => {
    files.tick();
    if (!ui.panel.hidden) ui.render();
  }, 1000);
  Object.defineProperty(hookTarget, "__jdvFiles", { configurable: true, get: () => files.state() });
}
