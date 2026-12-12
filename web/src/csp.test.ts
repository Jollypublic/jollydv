// The client must fit the app CSP.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";

type Rule = [string, RegExp];

const HTML_RULES: Rule[] = [
  ["inline <script>", /<script\b(?![^>]*\bsrc\s*=)[^>]*>/i],
  ["<style> element", /<style\b/i],
  ["style= attribute", /\sstyle\s*=/i],
  ["on<event>= attribute", /\son[a-z]+\s*=/i],
  ["javascript: URL", /javascript:/i],
  ["external src/href", /\b(?:src|href)\s*=\s*["']?\s*(?:https?:|\/\/)/i],
];

const TS_RULES: Rule[] = [
  ["innerHTML", /\binnerHTML\b/],
  ["outerHTML", /\bouterHTML\b/],
  ["insertAdjacentHTML", /\binsertAdjacentHTML\b/],
  ["document.write", /\bdocument\.write\b/],
  ["eval(", /\beval\s*\(/],
  ["new Function", /\bnew\s+Function\b/],
  ["string setTimeout/setInterval", /\bset(?:Timeout|Interval)\s*\(\s*["'`]/],
  ['setAttribute("style"', /setAttribute\(\s*["']style["']/],
  ['setAttribute("on', /setAttribute\(\s*["']on/i],
  ["new Worker(", /\bnew\s+Worker\s*\(/],
  ["new SharedWorker(", /\bnew\s+SharedWorker\s*\(/],
  ["WebAssembly.", /\bWebAssembly\./],
  ['import("http', /\bimport\s*\(\s*["'`]http/],
];

function scan(file: string, text: string, rules: Rule[]): string[] {
  const out: string[] = [];
  text.split("\n").forEach((line, i) => {
    for (const [name, re] of rules) {
      if (re.test(line)) out.push(`${file}:${i + 1}: ${name}`);
    }
  });
  return out;
}

const srcDir = new URL(".", import.meta.url).pathname;
const webDir = join(srcDir, "..");
const tsFiles = readdirSync(srcDir).filter(
  (f) => f.endsWith(".ts") && !f.endsWith(".test.ts") && f !== "no_sign_in.ts",
);

test("the app page and client sources fit the CSP", () => {
  assert.ok(tsFiles.includes("page_input.ts"));
  const bad = scan("index.html", readFileSync(join(webDir, "index.html"), "utf8"), HTML_RULES);
  for (const f of tsFiles) bad.push(...scan(f, readFileSync(join(srcDir, f), "utf8"), TS_RULES));
  assert.deepEqual(bad, []);
});

const HTML_FIXTURES: Record<string, string> = {
  "inline <script>": "<script>alert(1)</script>",
  "<style> element": "<style>a{}</style>",
  "style= attribute": '<div style="color:red"></div>',
  "on<event>= attribute": '<button onclick="x()"></button>',
  "javascript: URL": '<a href="javascript:x()"></a>',
  "external src/href": '<script src="https://example.invalid/x.js"></script>',
};

const TS_FIXTURES: Record<string, string> = {
  innerHTML: "el.innerHTML = x;",
  outerHTML: "el.outerHTML = x;",
  insertAdjacentHTML: 'el.insertAdjacentHTML("beforeend", x);',
  "document.write": "document.write(x);",
  "eval(": "eval(x);",
  "new Function": 'new Function("return 1");',
  "string setTimeout/setInterval": 'setInterval("go()", 5);',
  'setAttribute("style"': 'el.setAttribute("style", "a:b");',
  'setAttribute("on': 'el.setAttribute("onclick", "x()");',
  "new Worker(": 'new Worker("w.js");',
  "new SharedWorker(": 'new SharedWorker("w.js");',
  "WebAssembly.": "WebAssembly.instantiate(b);",
  'import("http': 'await import("https://example.invalid/m.js");',
};

for (const [rules, fixtures] of [
  [HTML_RULES, HTML_FIXTURES],
  [TS_RULES, TS_FIXTURES],
] as const) {
  for (const [name] of rules) {
    test(`fixture fails: ${name}`, () => {
      const hits = scan("fixture", fixtures[name]!, rules);
      assert.ok(hits.some((h) => h.endsWith(name)), `${name} not caught`);
    });
  }
}

test("fixtures: allowed forms pass", () => {
  assert.deepEqual(scan("f", '<script type="module" src="/src/main.ts"></script>', HTML_RULES), []);
  assert.deepEqual(scan("f", "setTimeout(() => x(), 5);", TS_RULES), []);
});
