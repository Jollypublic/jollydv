#!/usr/bin/env bash
# The diff-size gate for a PR (ci.yml's step "diff size"): at most 400 counted lines, with reviewed PR stacks.
#   stack-size.sh        CI: the PR's counted lines against its base are at most 400 (the plain check), or, for a PR
#                        whose body has one line `Stack: #A #B` (its lower layers, lowest first), each layer's own diff
#                        and the top's own diff are at most 400, whatever the total. The top and every layer are PRs
#                        from branches of this repository, whatever the branch's name; a fork's Stack: line fails.
#                        A promotion, this repository's develop into main, is not sized: each change on develop was
#                        sized in its own PR (promotion.sh refuses any other PR into main). A fork's develop is sized.
#   stack-size.sh test   the cases below, against a fixture repository and a fake gh
# Reads BASE_REF, PR, HEAD_SHA, GITHUB_REPOSITORY, GH_TOKEN (`pull-requests: read`) and the exported function
# `counted` (ci.yml's counting rule over a git diff range). Any API, git or parse error fails the step, never passes.
#
# The pieces telescope, so together they are exactly the top's diff: M is the merge base of the PR's base and its head,
# T(x) the tree of x merged onto M (git merge-tree, so main merged into the top or a layer isn't counted again), and
# the pieces are M -> T(A) -> T(B) -> ... -> the top's head. A merge-tree conflict fails: merge bottom-up instead.
set -uo pipefail
export LC_ALL=C
LIMIT=400

# shellcheck source=.github/scripts/ci-lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/ci-lib.sh" || exit 1

plain_size() {
  local n
  n=$(counted "origin/$BASE_REF...HEAD") || die "diff size: git diff failed"
  echo "changed lines (counted): $n"
  [ "$n" -le "$LIMIT" ] || die "diff is $n lines, over the $LIMIT-line limit (CONTRIBUTING.md): split the task"
}

# the PR's JSON on stdout; dies unless it is in this repository, from a branch of this repository, open or merged
read_pr() {
  local j
  j=$(gh api "repos/$GITHUB_REPOSITORY/pulls/$1") || die "stack: cannot read PR #$1"
  jq -e --arg r "$GITHUB_REPOSITORY" '.base.repo.full_name == $r and .head.repo.full_name == $r
      and (.state == "open" or .merged_at != null) and (.head.sha | test("^[0-9a-f]{40}$"))' <<< "$j" > /dev/null \
    || die "stack: PR #$1 is not an open or merged PR of $GITHUB_REPOSITORY from one of its branches"
  printf '%s\n' "$j"
}

# x's tree merged onto M; fetches x by its pull ref ($2) when the checkout lacks it
onto_base() {
  local t
  git cat-file -e "$1^{commit}" 2> /dev/null || git fetch -q --no-tags origin "+refs/pull/$2/head:refs/stack/$2" \
    || die "stack: cannot fetch PR #$2"
  git merge-base --is-ancestor "$1" "$HEAD_SHA" || die "stack: #$2's head ${1:0:8} is not an ancestor of the top's head"
  t=$(git merge-tree --write-tree --no-messages "$M" "$1") && [[ $t =~ ^[0-9a-f]{40}$ ]] \
    || die "stack: #$2 does not merge cleanly onto ${M:0:8}: merge the stack bottom-up"
  echo "$t"
}

piece() { # $1 $2: the diff range; $3: what it is
  local n
  n=$(counted "$1" "$2") || die "stack: git diff failed for $3"
  echo "$3: $n counted lines"
  [ "$n" -le "$LIMIT" ] || die "$3 is $n lines, over the $LIMIT-line limit (CONTRIBUTING.md): split it"
}

gate() {
  local j body st prev t n
  local -a layers
  type -t counted > /dev/null || die "diff size: no counting rule (counted) in the environment"
  [[ $PR =~ ^[0-9]+$ && $HEAD_SHA =~ ^[0-9a-f]{40}$ ]] || die "diff size: bad PR or HEAD_SHA"
  j=$(gh api "repos/$GITHUB_REPOSITORY/pulls/$PR") || die "diff size: cannot read PR #$PR"
  [ "$(jq -r .head.sha <<< "$j")" = "$HEAD_SHA" ] || die "diff size: PR #$PR's head moved during this run: re-run"
  if [ "$BASE_REF" = main ] && jq -e --arg r "$GITHUB_REPOSITORY" '.base.ref == "main" and .head.ref == "develop"
      and .base.repo.full_name == $r and .head.repo.full_name == $r' <<< "$j" > /dev/null; then
    echo "a promotion from develop: not sized (each change was sized in its own pull request)"
    return
  fi
  body=$(jq -r '.body // ""' <<< "$j" | tr -d '\r') || die "diff size: cannot read PR #$PR's body"
  st=$(grep -E '^Stack:' <<< "$body")
  [ -n "$st" ] || { plain_size; return; }
  j=$(read_pr "$PR") || exit 1 # a stack's top, too, is a branch of this repository
  [[ $st =~ ^Stack:(\ \#[1-9][0-9]*)+\ *$ ]] || die "stack: want exactly one line 'Stack: #A #B' (lowest layer first), got: $st"
  read -ra layers <<< "${st#Stack:}"
  [ "$(printf '%s\n' "${layers[@]}" "#$PR" | sort | uniq -d)" = "" ] || die "stack: a PR is listed twice, or the top"
  n=$(counted "origin/$BASE_REF...HEAD") || die "diff size: git diff failed"
  echo "stack ${layers[*]} #$PR: $n counted lines in all"
  M=$(git merge-base "origin/$BASE_REF" "$HEAD_SHA") || die "stack: no merge base with origin/$BASE_REF"
  prev=$M
  for n in "${layers[@]}"; do
    n=${n#\#}
    j=$(read_pr "$n") || exit 1
    t=$(onto_base "$(jq -r .head.sha <<< "$j")" "$n") || exit 1
    piece "$prev" "$t" "layer #$n"
    prev=$t
  done
  piece "$prev" "$HEAD_SHA" "the top #$PR over its last layer"
}

# --- test: a fixture repository, a fake gh serving $FIX/<api path>, and ci.yml's own `counted` ---
lines_of() { seq "$2" > "$1" && git add "$1" && git commit -qm "$1" && git rev-parse HEAD; }
# m.rs with $1 inline test lines; with $2 = split, the tests moved to m/tests.rs and de-indented, as rustfmt leaves them;
# $3: a sed edit of m/tests.rs, or dup to paste the tests there twice
rs_tests() {
  local t='#[test] fn double_&() { assert_eq!(double(&), & * 2); }'
  printf 'pub fn double(n: u32) -> u32 {\n    n.wrapping_mul(2)\n}\n\n#[cfg(test)]\n' > m.rs
  if [ "${2:-}" = split ]; then
    echo 'mod tests;' >> m.rs && mkdir -p m && { echo 'use super::*;'; seq "$1" | sed "s/.*/$t/"; } > m/tests.rs
    if [ "${3:-}" = dup ]; then seq "$1" | sed "s/.*/$t/" >> m/tests.rs; else sed -i "${3:-}" m/tests.rs; fi
    git add m/tests.rs
  else
    { printf 'mod tests {\n    use super::*;\n'; seq "$1" | sed "s/.*/    $t/"; echo '}'; } >> m.rs
  fi
  git add m.rs && git commit -qm "m.rs ${2:-inline}" && git rev-parse HEAD
}
# files f1..f5 of 300 lines each, unique to the file; each argument <block>:<file> appends the block's 200 lines to it
block_files() {
  local f
  for f in f1 f2 f3 f4 f5; do seq 300 | sed "s/.*/let ${f}_& = & + 1; \/\/ filler of $f/" > "$f.rs"; done
  for f in "$@"; do block "${f%%:*}" >> "${f#*:}.rs"; done
  git add f?.rs && git commit -qm "blocks $*" && git rev-parse HEAD
}
block() { seq 200 | sed "s/.*/let $1_& = & * 3; \/\/ a moved block, $1/"; }
pr_json() { # number sha ref [state merged_at]
  mkdir -p "$FIX/repos/o/r/pulls"
  jq -n --arg s "$2" --arg r "$3" --arg st "${4:-open}" --arg m "${5:-}" '{base: {ref: "main", repo: {full_name: "o/r"}},
    head: {sha: $s, ref: $r, repo: {full_name: "o/r"}}, state: $st, merged_at: (if $m == "" then null else $m end),
    body: "Layer.\r\nStack: #11 #12\r\n"}' > "$FIX/repos/o/r/pulls/$1"
}
# exit code; text the output must hold; name; head; head_ref; [the top's body]. $api_head: the API's head; $head_repo:
# the head's repository (o/r; none: gone); $base: the base branch (main)
want_case() {
  local got=0 b=${6-$(jq -r .body "$FIX/repos/o/r/pulls/13")}
  jq --arg s "${api_head:-$4}" --arg b "$b" --arg r "$5" --arg hr "${head_repo:-o/r}" --arg br "${base:-main}" \
    '.head.sha = $s | .body = $b | .head.ref = $r | .base.ref = $br
    | .head.repo = (if $hr == "none" then null else {full_name: $hr} end)' \
    "$FIX/repos/o/r/pulls/13" > "$FIX/b" \
    && cp "$FIX/b" "$FIX/repos/o/r/pulls/13" && git checkout -q --detach "$4" || die "test: fixture for $3"
  PR=13 HEAD_SHA=$4 BASE_REF=${base:-main} GITHUB_REPOSITORY=o/r bash "$self" > "$FIX/out" 2>&1 || got=$?
  if [ "$got" = "$1" ] && grep -qF -- "$2" "$FIX/out"; then
    echo "ok   $3"
  else
    echo "FAIL $3 (want exit $1 and: $2)" && cat "$FIX/out" && fails=$((fails + 1))
  fi
}

selftest() {
  local h1 h2 h3 g m2 top big bigtop bigc stray plain q qtop # root: global, for the EXIT trap
  self=$(cd "$(dirname "$0")" && pwd)/$(basename "$0") fails=0
  eval "$(sed -n '/^ *counted() {$/,/^ *}$/p' "$(dirname "$self")/../workflows/ci.yml")"
  type -t counted > /dev/null || die "test: no counted() in ci.yml"
  export -f counted
  root=$(mktemp -d) FIX=$root/fix && mkdir -p "$root/bin" "$FIX" && export FIX
  trap 'rm -rf "$root"' EXIT
  printf '#!/bin/sh\n[ "$1" = api ] && [ -f "$FIX/$2" ] && exec cat "$FIX/$2"\nexit 1\n' > "$root/bin/gh"
  chmod +x "$root/bin/gh" && export PATH=$root/bin:$PATH
  cd "$root" && git init -q -b main repo && cd repo || die "test: no fixture repository"
  git config user.email t@example.invalid && git config user.name t
  lines_of base 5 > /dev/null && rs_tests 500 > /dev/null
  h1=$(lines_of a 300) h2=$(lines_of b 300) h3=$(lines_of c 300)
  git checkout -q --detach "$h1~1" && g=$(lines_of g 300)
  m2=$(lines_of base 7) # main
  git update-ref refs/remotes/origin/main "$m2" && git update-ref refs/remotes/origin/develop "$m2"
  git update-ref refs/remotes/origin/release "$m2"
  git checkout -q --detach "$h3" && git merge -q --no-edit "$m2" && top=$(git rev-parse HEAD)
  git checkout -q --detach "$h1" && big=$(lines_of b 450) && bigtop=$(lines_of c 300)
  git checkout -q --detach "$h2" && bigc=$(lines_of c 450)
  git checkout -q --detach "$h1~1" && q=$(lines_of base 1) && git merge -q --no-edit "$m2" > /dev/null 2>&1
  seq 1 > base && git commit -qam "resolved" && qtop=$(lines_of c 10)
  git checkout -q --detach "$m2" && stray=$(lines_of s 10) && plain=$(lines_of p 450)
  git checkout -q --detach "$m2" && split=$(rs_tests 500 split) && splitbig=$(lines_of p 400)
  git checkout -q --detach "$m2" && splitedit=$(rs_tests 500 split '250s/2);/3);/')
  git checkout -q --detach "$m2" && splitdup=$(rs_tests 500 split dup)
  # x leaves f1 once and arrives in f4 and f5; z leaves f2 and f3 and arrives in f1 once: 400 lines of real change
  git checkout -q --detach "$m2" && zbase=$(block_files x:f1 z:f2 z:f3) && cross=$(block_files x:f4 x:f5 z:f1)
  # a user's config can't change what is marked as moved
  git config color.diff.old magenta && git config color.diff.new cyan && git config color.diff.meta magenta
  git config color.diff.newMoved 'bold red' && git config diff.colorMoved zebra && git config color.ui never
  git config diff.colorMovedWS ignore-all-space
  pr_json 11 "$h1" feature/a closed 2026-11-22T00:00:00Z && pr_json 12 "$h2" feature/b && pr_json 13 "$top" feature/c
  want_case 1 "diff is 460 lines" "a single PR over 400 fails" "$plain" feature/p "no stack"
  want_case 0 "a promotion from develop: not sized" "this repository's develop into main is not sized" \
    "$plain" develop "no stack"
  want_case 0 "a promotion from develop: not sized" "and not when its body has a Stack: line" "$plain" develop \
    "Stack: #11 #12"
  head_repo=fork/r want_case 1 "diff is 460 lines" "a fork's develop into main is sized" "$plain" develop "no stack"
  head_repo=none want_case 1 "diff is 460 lines" "a develop whose repository is gone is sized" "$plain" develop \
    "no stack"
  want_case 1 "diff is 460 lines" "a branch whose name only starts with develop is sized" "$plain" develop-x \
    "no stack"
  base=release want_case 1 "diff is 460 lines" "develop into another base is sized" "$plain" develop "no stack"
  base=develop want_case 1 "diff is 460 lines" "a PR into develop is sized" "$plain" feature/p "no stack"
  base=develop want_case 0 "the top #13 over its last layer: 300" "and a stack into develop passes as before" \
    "$top" feature/c "Stack: #11 #12"
  want_case 0 "1005 changed, 1002 moved, 3 counted" "tests moved out to a file and de-indented count as moved" \
    "$split" feature/m "no stack"
  want_case 1 "diff is 403 lines" "the same split with 400 more lines fails" "$splitbig" feature/m "no stack"
  want_case 0 "1005 changed, 1000 moved, 5 counted" "a line edited inside the moved tests is counted" \
    "$splitedit" feature/m "no stack"
  want_case 1 "1505 changed, 1002 moved, 503 counted" "tests moved out and pasted twice count the second copy" \
    "$splitdup" feature/m "no stack"
  git update-ref refs/remotes/origin/main "$zbase"
  want_case 0 "1200 changed, 800 moved, 400 counted" "a surplus copy of one block isn't paid for by another's" \
    "$cross" feature/m "no stack"
  git update-ref refs/remotes/origin/main "$m2"
  if counted no-such-rev...HEAD > /dev/null 2>&1; then
    echo "FAIL counted on a range git refuses must fail" && fails=$((fails + 1))
  else
    echo "ok   counted on a range git refuses fails, never counts 0"
  fi
  want_case 0 "the top #13 over its last layer: 300" "a 3-layer stack, 300 each, 900 in all, main merged into the top, passes" \
    "$top" feature/c "Stack: #11 #12"
  want_case 0 "the top #13 over its last layer: 300" "the same stack from a fix/ branch passes" "$top" fix/c
  want_case 0 "the top #13 over its last layer: 300" "and from a branch with no prefix" "$top" c
  want_case 1 "diff is 900 lines" "a fix/ branch without a Stack: line gets the plain check" "$top" fix/c "no stack"
  want_case 1 "want exactly one line" "a malformed Stack: line fails" "$top" fix/c "Stack: #11, #12"
  want_case 1 "want exactly one line" "a layer number with a leading 0 fails" "$top" feature/c "Stack: #011 #12"
  want_case 1 "listed twice, or the top" "the top listed in its own stack fails" "$top" feature/c "Stack: #11 #13"
  want_case 1 "listed twice, or the top" "a layer listed twice fails" "$top" c "Stack: #11 #11 #12"
  want_case 1 "the top #13 over its last layer is 450 lines" "a top over 400 fails" "$bigc" feature/c "Stack: #11 #12"
  want_case 1 "the top #13 over its last layer is 450 lines" "and from a fix/ branch" "$bigc" fix/c "Stack: #11 #12"
  api_head=$h3 want_case 1 "head moved during this run" "the API's head is not the run's: fails" "$top" feature/c
  pr_json 10 "$g" feature/z closed 2026-11-21T00:00:00Z
  want_case 0 "layer #10: 0 counted lines" "a layer already in main counts 0 and passes" "$top" feature/c "Stack: #10 #11 #12"
  pr_json 12 "$q" feature/b
  want_case 1 "does not merge cleanly" "a layer that conflicts with main fails" "$qtop" feature/c "Stack: #12"
  want_case 1 "does not merge cleanly" "and from a branch with no prefix" "$qtop" c "Stack: #12"
  pr_json 12 "$big" feature/b
  want_case 1 "layer #12 is 450 lines" "a layer over 400 fails" "$bigtop" feature/c "Stack: #11 #12"
  pr_json 12 "$big" fix/b && want_case 1 "layer #12 is 450 lines" "and from fix/ branches" "$bigtop" fix/c "Stack: #11 #12"
  pr_json 12 "$stray" feature/b
  want_case 1 "not an ancestor" "a layer that is not an ancestor of the top fails" "$top" feature/c
  want_case 1 "not an ancestor" "and from a fix/ branch" "$top" fix/c
  pr_json 12 "$h2" feature/b closed && want_case 1 "not an open or merged PR" "a closed, unmerged layer fails" "$top" feature/c
  pr_json 12 "$h2" feature/b && jq '.head.repo.full_name = "fork/r"' "$FIX/repos/o/r/pulls/12" > "$FIX/b" \
    && cp "$FIX/b" "$FIX/repos/o/r/pulls/12" && want_case 1 "not an open or merged PR" "a layer from a fork fails" "$top" feature/c
  want_case 1 "not an open or merged PR" "and under a top with no prefix" "$top" c
  pr_json 12 "$h2" topic/b && want_case 0 "layer #12: 300" "a layer from a topic/ branch passes" "$top" feature/c
  pr_json 12 "$h2" b && want_case 0 "layer #12: 300" "and one with no prefix, under a top with none" "$top" c
  head_repo=fork/r want_case 1 "PR #13 is not an open or merged PR" "a top from a fork fails" "$top" c
  rm "$FIX/repos/o/r/pulls/12" && want_case 1 "cannot read PR #12" "an API error fails" "$top" feature/c
  [ "$fails" = 0 ] || die "test: $fails case(s) failed"
  echo "all cases pass"
}

case ${1:-} in
  test) selftest ;;
  '') gate ;;
  *) die "usage: stack-size.sh [test]" ;;
esac
