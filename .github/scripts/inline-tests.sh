#!/usr/bin/env bash
# The files whose inline tests are too long: a module of tests over 300 lines moves to a sibling file (`foo.rs` keeps
# `#[cfg(test)] mod tests;`, its body goes to `foo/tests.rs`).
#   inline-tests.sh [DIR]   every tracked Rust file under DIR (default: the repository) but third_party/'s vendored
#                           crates, with each inline test module over the limit as `<lines> <path>:<line> mod <name>`
# A test module is an inline `mod <name> {` whose attributes, on the lines just above it, hold a `#[cfg(...)]` that
# names `test`. Its lines are those between the `mod` line and its closing brace, both left out: blank and comment
# lines count. The closing brace is the first later line that is the `mod` line's indentation and `}`, as rustfmt
# lays it out. A module of exactly 300 lines is within the limit.
# Exit 0 when no module is over the limit, 1 when one is, 2 on an error.
set -euo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)
dir=$(cd "${1:-$root}" && pwd) || exit 2
cd "$dir"
git ls-files -z -- '*.rs' ':(exclude)third_party/**' | python3 -I -c '
import re
import sys

LIMIT = 300
MOD = re.compile(r"^(\s*)(?:pub(?:\([^)]*\))? )?mod (\w+) \{\s*$")
ATTR = re.compile(r"^\s*#\[")
CFG_TEST = re.compile(r"^\s*#\[cfg\(.*\btest\b.*\)\]\s*$")

found = 0
for path in sorted(p for p in sys.stdin.read().split("\0") if p):
    try:
        lines = open(path, encoding="utf-8").read().splitlines()
    except (OSError, UnicodeDecodeError):
        print(f"cannot read {path}", file=sys.stderr)
        sys.exit(2)
    for i, line in enumerate(lines):
        m = MOD.match(line)
        if not m:
            continue
        j = i - 1
        attrs = []
        while j >= 0 and ATTR.match(lines[j]):
            attrs.append(lines[j])
            j -= 1
        if not any(CFG_TEST.match(a) for a in attrs):
            continue
        close = m.group(1) + "}"
        end = next((k for k in range(i + 1, len(lines)) if lines[k].rstrip() == close), None)
        if end is None:
            print(f"no closing brace for mod {m.group(2)} at {path}:{i + 1}", file=sys.stderr)
            sys.exit(2)
        n = end - i - 1
        if n > LIMIT:
            print(f"{n} {path}:{i + 1} mod {m.group(2)}")
            found = 1
sys.exit(found)
'
