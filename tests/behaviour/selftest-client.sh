#!/usr/bin/env bash
# Self-test client step, run as root on the client machine by the job wrapper. JDV_STEP picks the run:
#   2  the suite's `sign-in` and `audio` tests only (or $JDV_SELFTEST_ONLY's);   4  the whole suite.   Any other step exits 2.
# Installs the suite's pinned Playwright and its Firefox when missing, starts Xvfb on a free display with a fresh
# cookie, points the suite at the peer and at JDV_NETIF (or the default route's device), arms a transient timer that deletes
# that device's root qdisc after 15 minutes (a killed run cannot leave the box cut off), and runs the suite with the
# credentials from the job environment (JDV_TEST_USER / JDV_TEST_PASSWORD: never argv, never a file). For a Linux
# peer it starts a sound server for the browsers when none answers.
# Exits with the suite's status; Xvfb, the sound server it started and the timer are stopped on every path.
set -uo pipefail

lin=${JDV_PEER_JDV_LINUX:-} win=${JDV_PEER_JDV_WIN:-}
if [[ -n $lin && -n $win ]]; then
  echo "selftest-client: both JDV_PEER_JDV_LINUX and JDV_PEER_JDV_WIN are set" >&2; exit 1
elif [[ -z $lin && -z $win ]]; then
  echo "selftest-client: neither JDV_PEER_JDV_LINUX nor JDV_PEER_JDV_WIN is set" >&2; exit 1
fi
if [[ -n $win ]]; then
  # a Windows host: one client step, the whole Windows set
  peer=$win
  case ${JDV_STEP:-} in
  2) only=(--host windows) ;;
  *) echo "selftest-client: unknown step ${JDV_STEP:-}" >&2; exit 2 ;;
  esac
else
  peer=$lin
  case ${JDV_STEP:-} in
  # empty reads as unset. `audio` too, so a browser has asked for sound before the server step's audio check
  # (the client plays sound, so every result is fatal)
  2) only=(--only "${JDV_SELFTEST_ONLY:-sign-in,audio}") ;;
  4) only=() ;;
  *) echo "selftest-client: unknown step ${JDV_STEP:-}" >&2; exit 2 ;;
  esac
fi

# Validate one device before starting anything; an explicit choice takes precedence.
dev=${JDV_NETIF:-}
if [[ -z $dev ]]; then
  read -r -a route <<<"$(ip -o route show default | head -n 1)"
  for ((i = 0; i < ${#route[@]} - 1; i++)); do
    if [[ ${route[i]} == dev ]]; then
      dev=${route[i + 1]}
      break  # the device itself may be named dev
    fi
  done
  [[ -n $dev ]] || { echo "selftest-client: no default route device found. Set JDV_NETIF" >&2; exit 1; }
fi
ip link show dev "$dev" >/dev/null 2>&1 ||
  { echo "selftest-client: cannot find network device '$dev'" >&2; exit 1; }

dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)

work=$(mktemp -d) || exit 1
xpid="" timer="" pa=""
cleanup() {
  [[ -z $xpid ]] || kill "$xpid" 2>/dev/null
  [[ -z $pa ]] || kill "$pa" 2>/dev/null
  [[ -z $timer ]] || systemctl stop "$timer.timer" "$timer.service" >/dev/null 2>&1
  rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 143' INT TERM HUP

cd "$dir" || exit 1
[[ -d node_modules/playwright ]] || npm install --no-audit --no-fund >&2 || { echo "selftest-client: npm install failed" >&2; exit 1; }
browsers=${PLAYWRIGHT_BROWSERS_PATH:-${HOME:-/root}/.cache/ms-playwright}
compgen -G "$browsers/firefox-*" >/dev/null ||
  npx playwright install --with-deps firefox >&2 || { echo "selftest-client: Firefox install failed" >&2; exit 1; }
if [[ -n $win ]]; then
  # Playwright puts Edge here, never under PLAYWRIGHT_BROWSERS_PATH; JDV_SELFTEST_EDGE is for tests only
  edge=${JDV_SELFTEST_EDGE:-/opt/microsoft/msedge/msedge}
  [[ -f $edge && -x $edge ]] ||
    npx playwright install --with-deps msedge >&2 || { echo "selftest-client: Edge install failed" >&2; exit 1; }
fi

timer=jdv-selftest-qdisc-$$
# Keep literal dollar signs in the device, just as passed to the suite.
systemd-run --collect --unit "$timer" --on-active=15min --expand-environment=no tc qdisc del dev "$dev" root >&2 ||
  { echo "selftest-client: cannot arm the qdisc timer" >&2; timer=""; exit 1; }

# a free display and a fresh cookie
n=90
while [[ -e /tmp/.X11-unix/X$n || -e /tmp/.X$n-lock ]]; do n=$((n + 1)); done
cookie=$(head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n')
export XAUTHORITY=$work/xauth
xauth -f "$XAUTHORITY" add ":$n" . "$cookie" >&2 || { echo "selftest-client: xauth failed" >&2; exit 1; }
exec 3< <(exec env -u JDV_TEST_PASSWORD Xvfb ":$n" -auth "$XAUTHORITY" -nolisten tcp -screen 0 1280x800x24 -displayfd 1)
xpid=$!
read -r -t 10 got <&3 && [[ $got == "$n" ]] || { echo "selftest-client: Xvfb did not start" >&2; exit 1; }

# The browsers play into a sound server (pulseaudio). The job runs as root, and libpulse never
# autospawns one for root, so the step starts one for its run when none answers (its default sink is auto_null)
if [[ -n $lin ]] && ! pactl info >/dev/null 2>&1; then
  env -u JDV_TEST_PASSWORD pulseaudio --daemonize=no --exit-idle-time=-1 >"$work/pulse.log" 2>&1 3<&- &
  pa=$!
  for ((i = 0; i < 25; i++)); do pactl info >/dev/null 2>&1 && break; sleep 0.2; done
  pactl info >/dev/null 2>&1 || { tail -n 5 "$work/pulse.log" >&2; echo "selftest-client: the sound server did not start" >&2; exit 1; }
fi

DISPLAY=:$n JDV_URL="https://$peer:8443/" JDV_NETIF=$dev node jdv.spec.ts "${only[@]}" 3<&-
