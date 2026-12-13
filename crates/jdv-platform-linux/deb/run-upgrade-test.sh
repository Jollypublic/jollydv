#!/bin/bash
# run-upgrade-test.sh OLD NEW TRANS [SCENARIO]: runs test-upgrade.sh as root in a privileged ubuntu:24.04 container
# with systemd as PID 1, as run-install-test.sh does.
# OLD is the jdv package (in `from-release`, a released jollydv package), NEW the jollydv package, TRANS the
# transitional jdv package. SCENARIO defaults to `all`.
# Prints the test's output and exits with its status. The container is removed however the run ends.
# JDV_BOOT_WAIT (seconds, default 120) bounds the wait for systemd to come up.
set -euo pipefail

[ $# -ge 3 ] && [ $# -le 4 ] && [ -f "$1" ] && [ -f "$2" ] && [ -f "$3" ] || {
    echo "usage: $0 OLD NEW TRANS [SCENARIO]" >&2
    exit 2
}
old=$1
new=$2
trans=$3
scenario=${4:-all}
here=$(cd "$(dirname "$0")" && pwd)
dir=/tmp/jdv-upgrade
source "$here/test-lib.sh"

cid=
boot_container run-upgrade-test
copy_tests "$dir" test-upgrade.sh
docker cp "$old" "$cid:$dir/old.deb"
docker cp "$new" "$cid:$dir/new.deb"
docker cp "$trans" "$cid:$dir/trans.deb"
# NEW's dependencies, as in run-install-test.sh.
install_depends run-upgrade-test "$dir/new.deb"

status=0
docker exec "$cid" bash "$dir/test-upgrade.sh" "$dir/old.deb" "$dir/new.deb" "$dir/trans.deb" "$dir/data" "$scenario" || status=$?
exit "$status"
