#!/bin/bash
# run-install-test.sh <deb>: runs test-install.sh as root in a privileged ubuntu:24.04 container with systemd as
# PID 1 and the host's cgroup namespace, so Delegate=yes works.
# Prints the test's output and exits with its status. The container is removed however the run ends.
# JDV_BOOT_WAIT (seconds, default 120) bounds the wait for systemd to come up.
set -euo pipefail

[ $# -eq 1 ] && [ -f "$1" ] || {
    echo "usage: $0 <deb>" >&2
    exit 2
}
deb=$1
here=$(cd "$(dirname "$0")" && pwd)
dir=/tmp/jdv-install
source "$here/test-lib.sh"

cid=
boot_container run-install-test
copy_tests "$dir" test-install.sh
docker cp "$deb" "$cid:$dir/jdv.deb"
install_depends run-install-test "$dir/jdv.deb"

status=0
docker exec "$cid" bash "$dir/test-install.sh" "$dir/jdv.deb" "$dir/data" || status=$?
exit "$status"
