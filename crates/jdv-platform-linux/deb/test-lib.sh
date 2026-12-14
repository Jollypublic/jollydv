# shellcheck shell=bash
# test-lib.sh: what the package's container tests share. run-install-test.sh and run-upgrade-test.sh source it on
# the host, test-install.sh and test-upgrade.sh in the container. It only sets test_lib_dir and EMPTY and defines
# functions. The protocol client is test_client.py, beside it. Neither file is shipped in the package.
# The container side's functions use the sourcing script's $unit (jdvd's unit) and $log (a scratch file).
# shellcheck disable=SC2154

test_lib_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)

# Host side.

remove_container() {
    [ -z "$cid" ] || docker rm -f "$cid" >/dev/null 2>&1 || true
}

# $1, the caller's name for its messages: starts a privileged ubuntu:24.04 container with systemd as PID 1 and the
# host's cgroup namespace, so Delegate=yes works, and leaves its ID in $cid. The container is removed however the
# run ends. JDV_BOOT_WAIT (seconds, default 120) bounds the wait for systemd to come up.
boot_container() {
    local state='' deadline wait_s=${JDV_BOOT_WAIT:-120}
    trap remove_container EXIT
    cid=$(docker run -d --privileged --cgroupns=host --tmpfs /run --tmpfs /run/lock ubuntu:24.04 bash -c \
        'rm -f /etc/dpkg/dpkg.cfg.d/excludes && apt-get update -q && DEBIAN_FRONTEND=noninteractive apt-get install -y -q systemd systemd-sysv iproute2 && exec /sbin/init')
    deadline=$((SECONDS + wait_s))
    while :; do
        state=$(docker exec "$cid" systemctl is-system-running 2>/dev/null || true)
        case $state in
            running | degraded) return 0 ;;
        esac
        if [ "$SECONDS" -ge "$deadline" ]; then
            echo "$1: systemd didn't come up in ${wait_s} s (state: ${state:-none})" >&2
            docker logs --tail 50 "$cid" >&2 || true
            exit 1
        fi
        sleep 1
    done
}

# $1 the container's test directory, $2 the test script: copies in the script, this library, the client and the
# crate's data files the test compares with.
copy_tests() {
    local data=$test_lib_dir/../data f
    docker exec "$cid" mkdir -p "$1/data/pam.d"
    for f in "$2" test-lib.sh test_client.py; do
        docker cp "$test_lib_dir/$f" "$cid:$1/$f"
    done
    docker cp "$data/pam.d/jdv" "$cid:$1/data/pam.d/jdv"
    docker cp "$data/jdv-dummy.conf" "$cid:$1/data/jdv-dummy.conf"
}

# $1 the caller's name, $2 a .deb in the container. The image's policy-rc.d (exit 101) stops package scripts starting
# services. The .deb's dependencies go in with it in place, since some of their services can't start in a container;
# then it goes, so jdv's postinst starts jdvd as on a real system. Recommends stay out, so the test shows the package
# works with its Depends alone.
install_depends() {
    docker exec "$cid" sh -c 'echo "APT::Install-Recommends \"false\";" >/etc/apt/apt.conf.d/99jdv-install-test'
    docker exec "$cid" bash -c 'DEBIAN_FRONTEND=noninteractive apt-get satisfy -y -q "$(dpkg-deb -f "$1" Depends)" >/dev/null && rm -f /usr/sbin/policy-rc.d' _ "$2" ||
        { echo "$1: installing the .deb's dependencies failed" >&2; exit 1; }
}

# Container side.

# Leaves its arguments in $why, which the sourcing script's `report` prints, and fails.
fail() {
    # shellcheck disable=SC2034
    why=$*
    return 1
}

main_pid() {
    systemctl show -p MainPID --value "$unit"
}

# Waits up to 30 s for jdvd to answer the CLI and to listen on 8443.
ready() {
    for _ in $(seq 30); do
        if jdv session list >/dev/null 2>&1 && ss -Htln 'sport = :8443' | grep -q .; then
            return 0
        fi
        sleep 1
    done
    return 1
}

# The output of `jdv session list` with no session in it.
EMPTY=$(printf 'ID\tUSER\tKIND\tATTACHED')

close_sessions() {
    local list id
    ready || fail "jdvd isn't ready" || return
    list=$(jdv session list) || fail "jdv session list failed" || return
    for id in $(tail -n +2 <<<"$list" | cut -f 1); do
        jdv session close "$id" >/dev/null || fail "jdv session close $id failed" || return
    done
    [ "$(jdv session list)" = "$EMPTY" ] || fail "jdv session list isn't empty"
}

# Only loopback addresses listen on TCP 8443: `ss` gives each socket's local address in its fourth column, and
# `got` is those that aren't loopback, or `nothing` with no socket.
only_loopback() {
    local got
    got=$(ss -Htln 'sport = :8443' | python3 -c '
import ipaddress, sys

def loopback(local):
    host = local.rsplit(":", 1)[0].strip("[]").split("%")[0]
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:  # "*": every address
        return False

socks = sorted({line.split()[3] for line in sys.stdin if line.strip()})
print(" ".join(s for s in socks if not loopback(s)) if socks else "nothing")
') || fail "reading the sockets on 8443 failed" || return
    [ -z "$got" ] || fail "8443 listens on $got, not on loopback only"
}

# test_client.py, with the /login answer and its token in $log: the session is up once it exits 0; otherwise it
# says on stderr why it gave up. `attach older` attaches to the upgrade test's release before the upgrade.
attach() {
    python3 "$test_lib_dir/test_client.py" "$log" "$@"
}
