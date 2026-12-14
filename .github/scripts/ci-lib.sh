# shellcheck shell=bash
# The functions the CI scripts share: promotion.sh, release-tag.sh and stack-size.sh source this file. It is not run
# on its own.

# die MESSAGE...: prints MESSAGE as a GitHub error annotation and exits 1.
die() { echo "::error::$*" >&2; exit 1; }
