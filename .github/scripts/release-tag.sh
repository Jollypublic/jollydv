#!/usr/bin/env bash
# The release's version and tag check (release.yml's step "Version and tag").
#   release-tag.sh        CI: Cargo.toml's workspace version must be N.N.N, or a pre-release N.N.N-beta.N or
#                         N.N.N-rc.N. On a tag it also fails unless the tag is v<version> and its commit is on the
#                         branch that version releases from: a pre-release's on develop, a final version's on main. A
#                         missing branch refuses the tag. Then it writes version, deb_version, prerelease, label and
#                         publish to $GITHUB_OUTPUT.
#   release-tag.sh test   the cases below, in a fixture repository
# Reads Cargo.toml in the current directory, GITHUB_REF_TYPE, GITHUB_REF_NAME, GITHUB_SHA, GITHUB_EVENT_NAME, DRY_RUN
# (a dispatch's input) and GITHUB_OUTPUT, and the branches as origin/develop and origin/main (a checkout with
# fetch-depth: 0 fetches every branch). Any git or parse error fails, never passes; a refused run writes no output.
set -uo pipefail
export LC_ALL=C

# shellcheck source=.github/scripts/ci-lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/ci-lib.sh" || exit 1

check() {
  local v deb prerelease=false branch=main publish=false label
  [[ ${GITHUB_SHA:-} =~ ^[0-9a-f]{40}$ ]] || die "GITHUB_SHA '${GITHUB_SHA:-}' is not a commit"
  [ -n "${GITHUB_OUTPUT:-}" ] || die "no GITHUB_OUTPUT"
  [ -f Cargo.toml ] || die "no Cargo.toml in $PWD"
  v=$(awk '/^\[/ { s = ($0 == "[workspace.package]") }
    s && $1 == "version" && $2 == "=" { gsub(/"/, "", $3); print $3; exit }' Cargo.toml)
  # The Debian version maps the `-` to `~` (build-deb.sh), so the final release sorts above its pre-releases.
  [[ $v =~ ^[0-9]+\.[0-9]+\.[0-9]+(-(beta|rc)\.[0-9]+)?$ ]] ||
    die "Cargo.toml's workspace version '$v' is not N.N.N, N.N.N-beta.N or N.N.N-rc.N"
  deb=${v//-/\~}
  [ "$deb" = "$v" ] || prerelease=true branch=develop
  label=$v-dev.${GITHUB_SHA:0:7}
  if [ "${GITHUB_REF_TYPE:-}" = tag ]; then
    [ "${GITHUB_REF_NAME:-}" = "v$v" ] || die "tag ${GITHUB_REF_NAME:-} is not v$v (Cargo.toml)"
    git rev-parse -q --verify "refs/remotes/origin/$branch^{commit}" > /dev/null ||
      die "tag $GITHUB_REF_NAME: there is no branch $branch, and a v$v tag must be on it"
    git merge-base --is-ancestor "$GITHUB_SHA" "refs/remotes/origin/$branch" ||
      die "tag $GITHUB_REF_NAME's commit $GITHUB_SHA is not on $branch, where a v$v tag must be"
    label=$v
    if [ "${GITHUB_EVENT_NAME:-}" = push ] ||
      { [ "${GITHUB_EVENT_NAME:-}" = workflow_dispatch ] && [ "${DRY_RUN:-}" = false ]; }; then
      publish=true
    fi
  fi
  echo "version $v, Debian $deb, pre-release $prerelease, label $label, publish $publish"
  printf 'version=%s\ndeb_version=%s\nprerelease=%s\nlabel=%s\npublish=%s\n' \
    "$v" "$deb" "$prerelease" "$label" "$publish" >> "$GITHUB_OUTPUT" || die "cannot write GITHUB_OUTPUT"
}

# WANT_EXIT TEXT DESCRIPTION SHA [VAR=VALUE...]: a tag push of SHA (checked out) unless the VARs say otherwise. A pass
# must write exactly TEXT's outputs (space-separated); a refusal must print TEXT and write no output.
want_case() {
  local want=$1 text=$2 desc=$3 sha=$4 got=0 kv
  shift 4
  : > "$FIX/out"
  git -C "$FIX/repo" checkout -q --detach "$sha" || die "test: cannot check out $sha"
  (cd "$FIX/repo" || exit 2
    export GITHUB_REF_TYPE=tag GITHUB_REF_NAME=v0.2.0-beta.2 GITHUB_SHA="$sha" GITHUB_EVENT_NAME=push DRY_RUN='' \
      GITHUB_OUTPUT="$FIX/out"
    for kv in "$@"; do export "${kv?}"; done
    check) > "$FIX/log" 2>&1 || got=$?
  if [ "$want" = 0 ]; then
    [ "$got" = 0 ] && [ "$(paste -sd' ' "$FIX/out")" = "$text" ]
  else
    [ "$got" != 0 ] && [ ! -s "$FIX/out" ] && grep -qF -- "$text" "$FIX/log"
  fi || { echo "FAIL $desc (want exit $want and: $text)" && cat "$FIX/log" "$FIX/out" && fails=$((fails + 1)); return; }
  echo "ok   $desc"
}

selftest() {
  local email r d1 rc d2 m1 m2 x pre fin
  fails=0 FIX=$(mktemp -d) || die "test: no temporary directory"
  trap 'rm -rf "$FIX"' EXIT
  email=$(printf '%s@%s' t example.invalid) # assembled, so the tree holds no literal address
  git init -q -b x "$FIX/repo" || die "test: no fixture repository"
  commit() { # VERSION NAME: a commit on HEAD with that workspace version; prints its SHA
    printf '[workspace]\nmembers = []\n\n[workspace.package]\nversion = "%s"\n' "$1" > "$FIX/repo/Cargo.toml" &&
      echo "$2" > "$FIX/repo/f" && git -C "$FIX/repo" add -A &&
      git -C "$FIX/repo" -c user.name=t -c user.email="$email" -c core.hooksPath=/dev/null -c commit.gpgsign=false \
        commit -qm "$2" && git -C "$FIX/repo" rev-parse HEAD
  }
  # develop: r, d1 (beta.2), rc (rc.1), d2 (0.2.0). main: r, m1 (beta.2), m2 (0.2.0). x (0.2.0-beta4, a bad form):
  # neither.
  if ! { r=$(commit 0.2.0-beta.2 r) && d1=$(commit 0.2.0-beta.2 d1) && rc=$(commit 0.2.0-rc.1 rc) &&
    d2=$(commit 0.2.0 d2) && git -C "$FIX/repo" checkout -q --detach "$r" && m1=$(commit 0.2.0-beta.2 m1) &&
    m2=$(commit 0.2.0 m2) && git -C "$FIX/repo" checkout -q --detach "$r" && x=$(commit 0.2.0-beta4 x) &&
    git -C "$FIX/repo" update-ref refs/remotes/origin/develop "$d2" &&
    git -C "$FIX/repo" update-ref refs/remotes/origin/main "$m2"; }; then die "test: cannot build the fixture"; fi
  pre="version=0.2.0-beta.2 deb_version=0.2.0~beta.2 prerelease=true label=0.2.0-beta.2"
  fin="version=0.2.0 deb_version=0.2.0 prerelease=false label=0.2.0"
  want_case 0 "$pre publish=true" "a pre-release tag on develop passes" "$d1"
  want_case 0 "version=0.2.0-rc.1 deb_version=0.2.0~rc.1 prerelease=true label=0.2.0-rc.1 publish=true" \
    "an rc tag on develop passes, a pre-release with its Debian ~" "$rc" GITHUB_REF_NAME=v0.2.0-rc.1
  want_case 0 "$pre publish=true" "a pre-release tag on develop and main (their base) passes" "$r"
  want_case 1 "is not on develop" "a pre-release tag on a commit only on main is refused" "$m1"
  want_case 1 "is not on main" "a final tag on develop is refused" "$d2" GITHUB_REF_NAME=v0.2.0
  want_case 0 "$fin publish=true" "a final tag on main passes" "$m2" GITHUB_REF_NAME=v0.2.0
  want_case 1 "is not v0.2.0-beta.2" "a tag that isn't the workspace version is refused" "$d1" GITHUB_REF_NAME=v0.2.0-beta.3
  want_case 1 "is not v0.2.0 " "a pre-release tag on a final version's commit is refused" "$m2"
  want_case 1 "is not N.N.N" "a workspace version of another form is refused" "$x" GITHUB_REF_NAME=v0.2.0-beta4
  want_case 1 "is not N.N.N" "and on a branch too" "$x" GITHUB_REF_TYPE=branch GITHUB_EVENT_NAME=pull_request
  want_case 0 "$pre-dev.${m1:0:7} publish=false" "a branch run (a PR's dry run) has no tag to check, and passes" \
    "$m1" GITHUB_REF_TYPE=branch GITHUB_REF_NAME=x GITHUB_EVENT_NAME=pull_request
  want_case 0 "version=0.2.0 deb_version=0.2.0 prerelease=false label=0.2.0-dev.${d2:0:7} publish=false" \
    "a final version's branch run passes, on any branch" "$d2" GITHUB_REF_TYPE=branch GITHUB_REF_NAME=x \
    GITHUB_EVENT_NAME=pull_request
  want_case 0 "$pre publish=false" "a dispatch on a tag with dry_run on checks the tag and makes no release" "$d1" \
    GITHUB_EVENT_NAME=workflow_dispatch DRY_RUN=true
  want_case 0 "$pre publish=true" "a dispatch on a tag with dry_run off releases" "$d1" \
    GITHUB_EVENT_NAME=workflow_dispatch DRY_RUN=false
  want_case 1 "is not on develop" "a dispatch on a misplaced tag is refused, even with dry_run on" "$m1" \
    GITHUB_EVENT_NAME=workflow_dispatch DRY_RUN=true
  want_case 1 "is not a commit" "a missing GITHUB_SHA is refused" "$d1" GITHUB_SHA=
  want_case 1 "no GITHUB_OUTPUT" "a missing GITHUB_OUTPUT is refused" "$d1" GITHUB_OUTPUT=
  want_case 1 "is not on develop" "a commit the repository doesn't hold is refused" "$d1" GITHUB_SHA="${d1//?/0}"
  git -C "$FIX/repo" update-ref -d refs/remotes/origin/main || die "test: cannot delete main"
  want_case 1 "there is no branch main" "a final tag with no main is refused" "$m2" GITHUB_REF_NAME=v0.2.0
  want_case 0 "$pre publish=true" "a pre-release tag on develop passes with no main" "$d1"
  git -C "$FIX/repo" update-ref -d refs/remotes/origin/develop || die "test: cannot delete develop"
  want_case 1 "there is no branch develop" "a pre-release tag with no develop is refused" "$d1"
  [ "$fails" = 0 ] || die "test: $fails case(s) failed"
  echo "all cases pass"
}

case ${1:-} in
  test) selftest ;;
  '') check ;;
  *) die "usage: release-tag.sh [test]" ;;
esac
