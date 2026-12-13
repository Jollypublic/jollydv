// The default build has one page entry, the app; `--mode no-sign-in` adds the no-sign-in page.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { matchesGlob } from "node:path";
import config from "../vite.config.ts";

const input = (mode) => config({ mode, command: "build" }).build.rollupOptions.input;

test("the default build's rollup input is main only", () => {
  assert.deepEqual(input("production"), { main: "index.html" });
});

test("no-sign-in mode adds the no-sign-in entry", () => {
  assert.deepEqual(input("no-sign-in"), { main: "index.html", no_sign_in: "no_sign_in.html" });
});

test("build:no-sign-in builds in no-sign-in mode and build does not", () => {
  const pkg = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8"));
  assert.equal(pkg.scripts["build:no-sign-in"], "tsc && vite build --mode no-sign-in");
  assert.doesNotMatch(pkg.scripts.build, /--mode/);
});

// `npm test` takes a glob, not a hand-kept list, so no test file is left out.
test("npm test's pattern matches every *.test.ts file under src", () => {
  const pkg = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8"));
  const m = /^node --test "([^"]+)"$/.exec(pkg.scripts.test);
  assert.ok(m, `unexpected test script: ${pkg.scripts.test}`);
  const pattern = m[1];
  const files = readdirSync(new URL(".", import.meta.url), { recursive: true, encoding: "utf8" })
    .map((f) => "src/" + f.split("\\").join("/"))
    .filter((f) => f.endsWith(".test.ts"));
  assert.ok(files.length >= 18, `only ${files.length} test files found`);
  for (const f of files) {
    assert.ok(matchesGlob(f, pattern), `${f} is not matched by ${pattern}`);
  }
});
