// Tests for the sign-in stylesheet, the default logo and the sign-in card: `npm test`.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { signInForm } from "./connection.ts";

const webDir = join(new URL(".", import.meta.url).pathname, "..");
const read = (p: string) => readFileSync(join(webDir, p), "utf8");

// Rule bodies keyed by each selector of the rule's selector list; declarations normalised to `prop: value`.
function rules(css: string): Map<string, string[]> {
  const out = new Map<string, string[]>();
  const clean = css.replace(/\/\*[\s\S]*?\*\//g, "");
  for (const m of clean.matchAll(/([^{}]+)\{([^{}]*)\}/g)) {
    const decls = m[2]!
      .split(";")
      .map((d) => d.trim().replace(/\s*:\s*/, ": ").replace(/\s+/g, " "))
      .filter((d) => d.length > 0);
    for (const sel of m[1]!.split(",")) {
      const s = sel.trim().replace(/\s+/g, " ");
      out.set(s, [...(out.get(s) ?? []), ...decls]);
    }
  }
  return out;
}

test("index.html links the sign-in stylesheet", () => {
  assert.match(read("index.html"), /<link rel="stylesheet" href="\/src\/signin\.css"\s*\/?>/);
});

const CSS = read("src/signin.css");
const RULES = rules(CSS);

const WANT: Record<string, string[]> = {
  ".signin": [
    "position: fixed",
    "inset: 0",
    "background: linear-gradient(135deg, #312e81, #1d4ed8 50%, #0d9488)",
    "padding: 16px",
    "display: flex",
    "align-items: center",
    "justify-content: center",
  ],
  ".signin-card": ["background: #fff", "width: 100%", "max-width: 360px", "box-sizing: border-box", "padding: 24px"],
  ".signin-logo": ["width: 240px", "max-width: 100%", "height: 80px", "object-fit: contain"],
};

for (const [sel, decls] of Object.entries(WANT)) {
  test(`signin.css: ${sel} has the specified declarations`, () => {
    const got = RULES.get(sel);
    assert.ok(got, `${sel} missing`);
    for (const d of decls) assert.ok(got.includes(d), `${sel} lacks ${d}`);
  });
}

test("signin.css: system fonts, 16px full-width inputs and button, focus outline, red error", () => {
  assert.ok(RULES.get(".signin")!.some((d) => d.startsWith("font-family: system-ui")));
  const field = [...RULES].filter(([s]) => /\b(input|button)$/.test(s));
  assert.ok(field.some(([s]) => s.endsWith("input")) && field.some(([s]) => s.endsWith("button")));
  for (const [s, d] of field) {
    assert.ok(d.includes("width: 100%") && d.includes("font-size: 16px"), `${s} not full-width 16px`);
  }
  assert.ok([...RULES].some(([s, d]) => s.endsWith(":focus-visible") && d.some((x) => x.startsWith("outline: "))));
  assert.ok(RULES.get(".signin-error")?.includes("color: #b91c1c"));
});

test("signin.css: no url(, @import or @font-face", () => {
  for (const bad of ["url(", "@import", "@font-face"]) assert.ok(!CSS.includes(bad), `signin.css has ${bad}`);
});

const SVG = read("public/branding/logo.svg");

test("logo.svg: viewBox, one user-space gradient with the stops, three paths", () => {
  assert.match(SVG, /<svg [^>]*viewBox="0 0 480 160"/);
  assert.equal(SVG.match(/<linearGradient\b/g)?.length, 1);
  assert.match(SVG, /<linearGradient [^>]*gradientUnits="userSpaceOnUse"/);
  const stops = [...SVG.matchAll(/<stop [^>]*stop-color="(#[0-9a-f]{6})"/g)].map((m) => m[1]);
  assert.deepEqual(stops, ["#312e81", "#1d4ed8", "#0d9488"]);
  assert.equal(SVG.match(/<path\b/g)?.length, 3);
});

test("logo.svg: presentation attributes only, nothing the CSP or an <img> would block", () => {
  for (const bad of ["<script", "<style", "style=", "<text", "href"]) {
    assert.ok(!SVG.includes(bad), `logo.svg has ${bad}`);
  }
});

// The page declares its own icon, so the browser asks for no /favicon.ico (which jdvd doesn't have).
test("index.html declares /favicon.svg as its icon, and the bundle has it", () => {
  const links = [...read("index.html").matchAll(/<link [^>]*rel="icon"[^>]*>/g)].map((m) => m[0]);
  assert.equal(links.length, 1);
  assert.match(links[0]!, /href="\/favicon\.svg"/);
  assert.match(links[0]!, /type="image\/svg\+xml"/);
  const icon = read("public/favicon.svg");
  assert.match(icon, /^<svg [^>]*viewBox="0 0 64 64"/);
  for (const bad of ["<script", "<style", "style=", "<text", "href"]) {
    assert.ok(!icon.includes(bad), `favicon.svg has ${bad}`);
  }
});

// ---- the sign-in card (fake DOM) ----
class El {
  children: El[] = [];
  attrs: Record<string, string> = {};
  [k: string]: unknown;
  tag: string;
  constructor(tag: string) { this.tag = tag; }
  append(...c: El[]) { this.children.push(...c); }
  setAttribute(k: string, v: string) { this.attrs[k] = v; }
  all(): El[] { return [this, ...this.children.flatMap((c) => c.all())]; }
}
const fakeDoc = { createElement: (tag: string) => new El(tag) } as unknown as Pick<Document, "createElement">;
const build = (submit: (u: string, p: string) => void = () => {}) => signInForm(submit, fakeDoc) as unknown as El;
// A small `tag[attr=value]` matcher.
const find = (root: El, sel: string) => {
  const [, tag, attr, value] = /^(\w+)\[(\w+)=(\w+)\]$/.exec(sel)!;
  return root.all().filter((e) => e.tag === tag && e[attr!] === value);
};

test("the automation selectors each hit exactly one element", () => {
  const f = build();
  for (const s of ["input[name=user]", "input[name=password]", "button[type=submit]"]) {
    assert.equal(find(f, s).length, 1, s);
  }
});

test("the card: form, logo, labelled fields, button and error line in order", () => {
  const f = build();
  assert.equal(f.tag, "form");
  assert.equal(f.className, "signin");
  assert.equal(f.attrs["aria-label"], "Sign in to JollyDV");
  const card = f.children[0]!;
  assert.equal(card.className, "signin-card");
  assert.equal(card.children.length, 7);
  const [logo, ul, u, pl, p, btn, err] = card.children as El[];
  assert.deepEqual([logo!.tag, logo!.className, logo!.src, logo!.alt, logo!.width, logo!.height], ["img", "signin-logo", "/branding/logo", "", 240, 80]);
  assert.deepEqual([ul!.tag, ul!.textContent, u!.autocomplete, u!.name], ["label", "Username", "username", "user"]);
  assert.deepEqual([pl!.tag, pl!.textContent, p!.autocomplete, p!.name], ["label", "Password", "current-password", "password"]);
  assert.equal(ul!.htmlFor, u!.id);
  assert.equal(pl!.htmlFor, p!.id);
  assert.notEqual(u!.id, p!.id);
  assert.deepEqual([btn!.tag, btn!.textContent], ["button", "Sign in"]);
  assert.equal(err!.className, "signin-error");
  assert.equal(err!.attrs.role, "alert");
});

test("a submit calls submit once with both values and clears the password", () => {
  const calls: string[][] = [];
  const f = build((u, p) => void calls.push([u, p]));
  const [u, p] = [find(f, "input[name=user]")[0]!, find(f, "input[name=password]")[0]!];
  [u.value, p.value] = ["me", "pw"];
  (f.onsubmit as (e: { preventDefault(): void }) => void)({ preventDefault() {} });
  assert.deepEqual(calls, [["me", "pw"]]);
  assert.equal(p.value, "");
});
