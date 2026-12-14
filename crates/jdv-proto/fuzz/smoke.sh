#!/usr/bin/env bash
# Fuzz smoke run: every cargo-fuzz
# target for a short, fixed time from a seed corpus built from the golden
# vectors. Needs nightly and cargo-fuzz. Writes only under fuzz/target/ and a
# temporary directory, which is kept on a failure.
#
# Usage: fuzz/smoke.sh [seconds]   (default 20 per target)
set -euo pipefail

seconds="${1:-20}"
case "$seconds" in
  '' | *[!0-9]*)
    echo "usage: $0 [seconds]" >&2
    exit 2
    ;;
esac

fuzz_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
vectors="$fuzz_dir/../tests/vectors"
tmp="$(mktemp -d)"

cleanup() {
  local rc=$?
  if [ "$rc" -eq 0 ]; then
    rm -rf "$tmp"
  fi
  exit "$rc"
}
trap cleanup EXIT

# seed <corpus dir> <file>...: copy golden vectors into the corpus, decoding
# `.hex` files to bytes.
seed() {
  local dir="$1" f
  shift
  for f in "$@"; do
    [ -f "$f" ] || continue
    case "$f" in
      *.hex)
        python3 -c 'import sys; sys.stdout.buffer.write(bytes.fromhex(open(sys.argv[1]).read()))' \
          "$f" >"$dir/$(basename "$f" .hex)"
        ;;
      *) cp "$f" "$dir/" ;;
    esac
  done
}

targets="$(cd "$fuzz_dir/.." && cargo fuzz list)"
if [ -z "$targets" ]; then
  echo "smoke.sh: cargo fuzz list found no targets" >&2
  exit 1
fi

while IFS= read -r t; do
  [ -n "$t" ] || continue
  corpus="$tmp/corpus/$t"
  artifacts="$tmp/artifacts/$t"
  mkdir -p "$corpus" "$artifacts"
  case "$t" in
    client_header | agent_to_jdvd) seed "$corpus" "$vectors"/header_*.hex ;;
    # control_*.hex: control bodies whose CBOR is all printable (audio_request), kept as hex.
    cbor_profile) seed "$corpus" "$vectors"/control_*.cbor "$vectors"/control_*.hex ;;
    control_bodies)
      seed "$corpus" "$vectors"/control_*.cbor "$vectors"/control_*.hex
      # Inline bodies from control_socket.rs's test vectors: the status and session_close requests, the error response.
      n=0
      for h in \
        a1626f7066737461747573 \
        a2626f706d73657373696f6e5f636c6f7365626964627331 \
        a2626f70656572726f72676d6573736167656f6e6f20737563682073657373696f6e; do
        n=$((n + 1))
        python3 -c 'import sys; sys.stdout.buffer.write(bytes.fromhex(sys.argv[1]))' "$h" >"$corpus/ctl_$n"
      done
      ;;
    binary_bodies) seed "$corpus" "$vectors"/body_*.hex ;;
    local_bodies)
      # Inline bodies: `started` (epoch 1) from local_channel.rs's golden vectors, and a 24-byte `relayed_frame_ack`.
      n=0
      for h in \
        a16565706f636801 \
        010000000000000002000000000000000300000000000000 \
        01 \
        02; do
        n=$((n + 1))
        python3 -c 'import sys; sys.stdout.buffer.write(bytes.fromhex(sys.argv[1]))' "$h" >"$corpus/local_$n"
      done
      # The Windows additions (local-channel §1.2): `start` with the bases, both
      # `capture_state` vectors, and `client_alive`'s empty body.
      seed "$corpus" "$vectors"/local_*.cbor "$vectors"/local_*.hex
      : >"$corpus/local_client_alive"
      ;;
    sign_in_body)
      # Inline bodies, sign_in_body.rs's seeds(): plain, every one-letter escape, a \u surrogate pair
      # (U+1F600), and two 1024-byte fields.
      printf -v f '%1024s' ''
      f="${f// /x}"
      n=0
      for b in \
        '{"user":"alice","password":"x"}' \
        '{"user":"\"\\\/\b\f\n\r\t","password":"\"\\\/\b\f\n\r\t"}' \
        '{"user":"\ud83d\ude00","password":"\ud83d\ude00"}' \
        "{\"user\":\"$f\",\"password\":\"$f\"}"; do
        n=$((n + 1))
        printf '%s' "$b" >"$corpus/login_$n"
      done
      ;;
    file_relay)
      # fuzzing.rs's hand-built upload: transfers on (01), then one op a line (op, type, u16 LE length,
      # body, time step): the client's offer, the agent's accept, the client's 1-byte chunk and done,
      # the agent's receipt.
      python3 -c 'import sys; sys.stdout.buffer.write(bytes.fromhex(sys.argv[1]))' "
        01
        00001600a362696401646e616d6565612e7478746473697a650100
        01010500a16269640100
        00021400a362696401666f6666736574006464617461417800
        00032e00a262696401667368613235365820070707070707070707070707070707070707070707070707070707070707070700
        01033900a3626964016673686132353658200707070707070707070707070707070707070707070707070707070707070707646e616d6565612e74787400
      " >"$corpus/upload"
      # fuzzing.rs's window: transfers on, the client's offer of 4 × WINDOW bytes, the agent's accept,
      # then 25 op 5s (05 00 0000 00, six a line), the upload's next chunk: 24 fill the window and the
      # 25th is cancelled `sequence`.
      python3 -c 'import sys; sys.stdout.buffer.write(bytes.fromhex(sys.argv[1]))' "
        01
        00001a00a362696401646e616d6565612e7478746473697a651a0030000000
        01010500a16269640100
        050000000005000000000500000000050000000005000000000500000000
        050000000005000000000500000000050000000005000000000500000000
        050000000005000000000500000000050000000005000000000500000000
        050000000005000000000500000000050000000005000000000500000000
        0500000000
      " >"$corpus/window"
      ;;
    audio_relay)
      # fuzzing.rs's valid run: the switch on and an agent that can (03), then one op a line (op, u16
      # LE length, body, time step of b × 10 ms): start, the request on, a packet at seq 1 with every
      # flag bit set, `audio_state` shed, 100 next packets (06 0000 00, eight a line) of which the
      # last is past the second's 100, `audio_state` capturing with a 1 s step, a next packet, a
      # pause and a next packet.
      python3 -c 'import sys; sys.stdout.buffer.write(bytes.fromhex(sys.argv[1]))' "
        03
        00000000
        03000000
        0415000100000000000000e80300000000000001ff01020300
        0501000200
        0600000006000000060000000600000006000000060000000600000006000000
        0600000006000000060000000600000006000000060000000600000006000000
        0600000006000000060000000600000006000000060000000600000006000000
        0600000006000000060000000600000006000000060000000600000006000000
        0600000006000000060000000600000006000000060000000600000006000000
        0600000006000000060000000600000006000000060000000600000006000000
        0600000006000000060000000600000006000000060000000600000006000000
        0600000006000000060000000600000006000000060000000600000006000000
        0600000006000000060000000600000006000000060000000600000006000000
        0600000006000000060000000600000006000000060000000600000006000000
        0600000006000000060000000600000006000000060000000600000006000000
        0600000006000000060000000600000006000000060000000600000006000000
        06000000060000000600000006000000
        0501000164
        06000000
        01000000
        06000000
      " >"$corpus/run"
      # fuzzing.rs's non-increasing seq: the same start and request, then two packets at seq 5.
      python3 -c 'import sys; sys.stdout.buffer.write(bytes.fromhex(sys.argv[1]))' "
        03
        00000000
        03000000
        0415000500000000000000e803000000000000010001020300
        0415000500000000000000e803000000000000010001020300
      " >"$corpus/seq"
      ;;
    stream_framer)
      # One seed a case of stream_framing.json, as fuzzing.rs's
      # stream_framer_seeds_give_the_shared_vectors builds them: the flags byte (1 server to
      # client, 2 bulk, 4 pre-auth), the first chunk's length less one (mod 64), the chunks.
      python3 -c '
import base64, json, sys
for c in json.load(open(sys.argv[1]))["cases"]:
    chunks = [base64.b64decode(x) for x in c["chunks"]]
    flags = (c["dir"] == "server_to_client") | (c["mode"] == "bulk") << 1 | c["pre_auth"] << 2
    seed = bytes([flags, (len(chunks[0]) + 63) % 64]) + b"".join(chunks)
    open(sys.argv[2] + "/" + c["name"], "wb").write(seed)
' "$vectors/stream_framing.json" "$corpus"
      ;;
    *) ;; # no golden vectors yet: libFuzzer starts from an empty corpus
  esac

  echo "== $t: ${seconds}s"
  if ! (cd "$fuzz_dir/.." && cargo fuzz run "$t" "$corpus" -- \
    -seed=1 -max_total_time="$seconds" -rss_limit_mb=2048 -timeout=10 \
    -artifact_prefix="$artifacts/" </dev/null); then
    echo "FAIL: $t" >&2
    found=0
    for a in "$artifacts"/*; do
      [ -f "$a" ] || continue
      found=1
      echo "artifact: $a" >&2
      od -An -tx1 "$a" >&2
    done
    if [ "$found" -eq 0 ]; then
      echo "no artifact (build or setup failure)" >&2
    fi
    exit 1
  fi
done <<<"$targets"

echo "smoke.sh: all targets PASS"
