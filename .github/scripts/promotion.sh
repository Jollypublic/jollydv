#!/usr/bin/env bash
# A PR to main is a promotion (promotion.yml, the check `promotion` that main's ruleset requires).
#   promotion.sh        CI: fails unless the PR's head is this repository's own develop: not another branch, and not a
#                       fork's develop. A repository with no develop branch yet merges its work to main, so there it
#                       passes and says so. An error listing the branches fails it.
#   promotion.sh test   the cases below, with a fake gh
# Reads GITHUB_REPOSITORY, HEAD_REPO (the head's repository, owner/name), HEAD_REF and GH_TOKEN (`contents: read`).
set -uo pipefail
export LC_ALL=C

# shellcheck source=.github/scripts/ci-lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/ci-lib.sh" || exit 1

check() {
  local refs
  [ -n "${GITHUB_REPOSITORY:-}" ] || die "no GITHUB_REPOSITORY"
  refs=$(gh api --paginate "repos/$GITHUB_REPOSITORY/git/matching-refs/heads/develop" --jq '.[].ref') ||
    die "cannot list the branches of $GITHUB_REPOSITORY"
  if ! grep -qx 'refs/heads/develop' <<< "$refs"; then
    echo "no develop branch yet: a PR to main may come from any branch"
  elif [ "${HEAD_REPO:-}" != "$GITHUB_REPOSITORY" ] || [ "${HEAD_REF:-}" != develop ]; then
    die "a PR to main must come from develop, not ${HEAD_REPO:-}:${HEAD_REF:-}"
  else
    echo "a promotion from develop"
  fi
}

# WANT_EXIT TEXT DESCRIPTION REFS HEAD_REPO HEAD_REF [VAR=VALUE...]: REFS is what the fake gh's branch listing prints,
# or "error" for a failed call.
want_case() {
  local want=$1 text=$2 desc=$3 got=0 kv
  printf '%s\n' "$4" > "$FIX/refs"
  (export GITHUB_REPOSITORY=o/r HEAD_REPO=$5 HEAD_REF=$6
    shift 6
    for kv in "$@"; do export "${kv?}"; done
    check) > "$FIX/log" 2>&1 || got=$?
  if { [ "$want" = 0 ] && [ "$got" = 0 ]; } || { [ "$want" != 0 ] && [ "$got" != 0 ]; }; then
    grep -qF -- "$text" "$FIX/log"
  else false; fi || { echo "FAIL $desc (want exit $want and: $text)" && cat "$FIX/log" && fails=$((fails + 1)); return; }
  echo "ok   $desc"
}

selftest() {
  fails=0 FIX=$(mktemp -d) || die "test: no temporary directory"
  trap 'rm -rf "$FIX"' EXIT
  export FIX PATH="$FIX/bin:$PATH"
  mkdir "$FIX/bin" || die "test: no fixture directory"
  # The fake gh answers only the one call, for o/r, with --jq: it prints the refs file, or fails on "error".
  cat > "$FIX/bin/gh" << 'EOF'
#!/bin/sh
[ "$*" = "api --paginate repos/o/r/git/matching-refs/heads/develop --jq .[].ref" ] || exit 1
[ "$(cat "$FIX/refs")" = error ] && exit 1
exec cat "$FIX/refs"
EOF
  chmod +x "$FIX/bin/gh" || die "test: no fake gh"
  local dev=refs/heads/develop
  want_case 0 "no develop branch yet" "no develop yet: a PR to main from any branch passes" "" o/r feature
  want_case 0 "no develop branch yet" "a branch whose name only starts with develop isn't develop" \
    "refs/heads/develop-old" o/r feature
  want_case 0 "a promotion from develop" "develop's PR to main passes" "$dev" o/r develop
  want_case 0 "a promotion from develop" "develop among the listed refs is found" \
    "refs/heads/develop-old"$'\n'"$dev" o/r develop
  want_case 1 "not o/r:feature" "another branch's PR to main fails" "$dev" o/r feature
  want_case 1 "not fork/r:develop" "a fork's develop fails" "$dev" fork/r develop
  want_case 1 "not :develop" "a head repository that is gone fails" "$dev" "" develop
  want_case 1 "cannot list the branches" "an API error fails" error o/r develop
  want_case 1 "cannot list the branches" "another repository's call fails (the fake answers o/r only)" "$dev" \
    other/r develop GITHUB_REPOSITORY=other/r
  want_case 1 "no GITHUB_REPOSITORY" "no repository fails" "$dev" o/r develop GITHUB_REPOSITORY=
  [ "$fails" = 0 ] || die "test: $fails case(s) failed"
  echo "all cases pass"
}

case ${1:-} in
  test) selftest ;;
  '') check ;;
  *) die "usage: promotion.sh [test]" ;;
esac
