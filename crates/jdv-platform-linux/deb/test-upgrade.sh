#!/bin/bash
# test-upgrade.sh OLD NEW TRANS DATA SCENARIO: the upgrade test from jdv to jollydv, run as root
# in the systemd container that run-upgrade-test.sh starts, with NEW's dependencies installed. OLD is a `jdv`
# package from v0.1.0's packaging, NEW the `jollydv` package, TRANS the transitional `jdv`. In `from-release` OLD is
# instead the `jollydv` package of the newest earlier release, and TRANS goes unused. DATA holds copies of
# the crate's data files (jdv-dummy.conf). From a clean machine it installs OLD, makes the admin's three changes,
# upgrades by SCENARIO's route, runs the checks and the two purges, prints
# `UPGRADE <scenario> <check> PASS|FAIL <why>` for each, and exits 1 on any FAIL (2 on a usage error).
# A failed setup step stops the run: nothing after it could pass. Scenarios: both, jollydv-first,
# transitional-first, alone, all (the four in turn, stopping at the first failed purge, since the next would
# start dirty), or from-release, which purges nothing. Sourced (by deb_upgrade.rs), it only defines its functions.
set -uo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
source "$here/test-lib.sh"

usage() {
    echo "usage: $0 OLD NEW TRANS DATA SCENARIO (SCENARIO: both, jollydv-first, transitional-first, alone, all," \
        "from-release)" >&2
    exit 2
}

old='' new='' trans='' data='' scenario=''
unit=jdvd.service
defaults=/etc/default/jdvd
lib=/usr/lib/jdv/libopenh264.so
tls=/var/lib/jdv/tls
pending=/run/jdv-restart-pending
logo=/etc/jdv/branding/logo.png
opts='JDVD_OPTS="--max-fps 25"'
pam_line='# added by the upgrade test'
user=jdvupgrade
log=$(mktemp)
export DEBIAN_FRONTEND=noninteractive
# An edited conffile whose shipped copy changed is kept without a prompt, as an unattended admin would.
confold=(-o Dpkg::Options::=--force-confold)
failed=0
why='' answer='' apt_out='' apt_err=''
tls0='' admin0='' enabled0='' codec0='' pid0='' since=''

# Prints check $1's line from its status $2 and the `why` it left.
report() {
    if [ "$2" = 0 ]; then
        echo "UPGRADE $scenario $1 PASS${why:+ $why}"
    else
        echo "UPGRADE $scenario $1 FAIL ${why:-failed}"
        failed=1
    fi
    why=''
}

finish() {
    rm -f "$log"
    exit "$failed"
}

# $1 name, then a setup command: reported, and the run stops if it failed. The time the upgrade begins is kept.
must() {
    local name=$1 r
    shift
    [ "$name" != upgrade ] || since=$(date '+%Y-%m-%d %H:%M:%S')
    "$@"
    r=$?
    report "$name" "$r"
    [ "$r" = 0 ] || finish
}

# OLD's question: jollydv's in from-release, else jdv's.
preseed() {
    local p=jdv
    [ "$scenario" != from-release ] || p=jollydv
    echo "$p $p/openh264 boolean $1" | debconf-set-selections
}

tls_sum() { sha256sum "$tls/cert.pem" "$tls/key.pem"; }
admin_sum() { sha256sum /etc/default/jdvd /etc/pam.d/jdv "$logo"; }
codec_stat() { stat -c '%i %Y' "$lib" 2>/dev/null; }
enablement() { systemctl is-enabled "$unit" 2>/dev/null; }

# $1 true|false: installs OLD with that OpenH264 answer preseeded.
install_old() {
    answer=$1
    preseed "$1" || fail "debconf-set-selections failed" || return
    apt-get update -q >"$log" 2>&1 || fail "apt-get update: $(tail -n 1 "$log")" || return
    apt-get install -y -q "$old" >"$log" 2>&1 || { tail -n 40 "$log" >&2; fail "apt-get install OLD: $(tail -n 1 "$log")"; }
}

# The admin's three changes, the restart that applies them, then the state the checks compare with.
admin_changes() {
    local png
    echo "$opts" >>/etc/default/jdvd || fail "appending to /etc/default/jdvd failed" || return
    echo "$pam_line" >>/etc/pam.d/jdv || fail "appending to /etc/pam.d/jdv failed" || return
    png=$(mktemp)
    printf '\211PNG\r\n\032\n' >"$png"
    install -o root -g root -m 0644 "$png" "$logo" || fail "installing $logo failed" || return
    rm -f "$png"
    systemctl restart "$unit" || fail "systemctl restart $unit failed" || return
    ready || fail "jdvd isn't ready after the admin's restart" || return
    tls0=$(tls_sum) || fail "no TLS pair in $tls" || return
    admin0=$(admin_sum) || fail "an admin change is missing" || return
    enabled0=$(enablement)
    codec0=$(codec_stat)
    pid0=$(main_pid)
    [ "$pid0" != 0 ] || fail "jdvd has no main PID" || return
    # A user that signed in before the upgrade, for the allow-group check. Not in from-release: a release that has
    # jdv-users already refuses the user, and check_allow_group makes it.
    [ "$scenario" = from-release ] || sign_in
}

# A sign-in as a throwaway user, as test-install.sh's check_login does. It only gets a token: no session (see live_session).
# With $1 401 it wants the refusal auth_failed instead.
sign_in() {
    local pw code
    pw=$(LC_ALL=C tr -dc 'A-Za-z0-9' < <(head -c 1024 /dev/urandom))
    pw=${pw:0:24}
    [ ${#pw} = 24 ] || fail "no 24-character password" || return
    id "$user" >/dev/null 2>&1 || useradd -M -s /usr/sbin/nologin "$user" || fail "useradd failed" || return
    echo "$user:$pw" | chpasswd || fail "chpasswd failed" || return
    usermod --expiredate '' "$user" || fail "unexpiring $user failed" || return
    # On stdin, so the password isn't in curl's arguments.
    code=$(printf '{"user":"%s","password":"%s"}' "$user" "$pw" |
        curl -ksS -o "$log" -w '%{http_code}' -H 'Origin: https://127.0.0.1:8443' \
            -H 'Content-Type: application/json' --data-binary @- https://127.0.0.1:8443/sign-in)
    usermod --lock --expiredate 1 "$user" || fail "locking $user failed" || return
    [ "$code" = "${1:-200}" ] || fail "POST /sign-in returned ${code:-nothing}, not ${1:-200}" || return
    if [ "$code" = 401 ]; then
        grep -q '"auth_failed"' "$log" || fail "POST /sign-in's 401 isn't auth_failed"
    else
        grep -q '"token"' "$log" || fail "POST /sign-in has no token"
    fi
}

# Once the upgraded jdvd runs: the group jdv-users exists with no members, and the journal's start-up line since the
# upgrade began names it; the user that signed in before the upgrade is refused with its right password, and signs
# in once added to the group.
check_allow_group() {
    local entry
    entry=$(getent group jdv-users) || fail "the group jdv-users doesn't exist" || return
    [ -z "${entry##*:}" ] || fail "jdv-users has members: ${entry##*:}" || return
    journalctl -u "$unit" --since "$since" --no-pager -o cat | grep -qF 'members of jdv-users may sign in' ||
        fail "the journal has no start-up line naming jdv-users" || return
    sign_in 401 || return
    usermod -aG jdv-users "$user" || fail "adding $user to jdv-users failed" || return
    sign_in
}

# A session is a client's `session_select`, which a sign-in alone doesn't send. As test-install.sh's
# check_session makes one: logind first, the account with a home and unlocked until attach is done, then locked,
# and the session shown by `jdv session list`. The session stays open.
live_session() {
    local pw code out r got
    systemctl start systemd-logind.service >/dev/null 2>&1
    pw=$(LC_ALL=C tr -dc 'A-Za-z0-9' < <(head -c 1024 /dev/urandom))
    pw=${pw:0:24}
    [ ${#pw} = 24 ] || fail "no 24-character password" || return
    id "$user" >/dev/null 2>&1 || useradd -m -s /usr/sbin/nologin "$user" || fail "useradd failed" || return
    echo "$user:$pw" | chpasswd || fail "chpasswd failed" || return
    usermod --expiredate '' "$user" || fail "unexpiring $user failed" || return
    code=$(printf '{"user":"%s","password":"%s"}' "$user" "$pw" |
        curl -ksS -o "$log" -w '%{http_code}' -H 'Origin: https://127.0.0.1:8443' \
            -H 'Content-Type: application/json' --data-binary @- https://127.0.0.1:8443/sign-in)
    if [ "$code" = 200 ] && grep -q '"token"' "$log"; then
        out=$(attach 2>&1)
        r=$?
    else
        out="POST /sign-in returned ${code:-nothing}"
        r=1
    fi
    usermod --lock --expiredate 1 "$user" || fail "locking $user failed" || return
    [ "$r" = 0 ] || fail "no session came up: ${out##*$'\n'}" || return
    got=$(jdv session list | awk -F '\t' -v u="$user" 'NR > 1 && $2 == u')
    [ -n "$got" ] || fail "no session"
}

# apt-get install with --force-confold; apt's output is kept for the notice check.
apt_upgrade() {
    apt-get install -y -q "${confold[@]}" "$@" >"$log" 2>&1 || { tail -n 40 "$log" >&2; fail "apt-get install: $(tail -n 1 "$log")"; }
    local r=$?
    apt_out=$(cat "$log")
    return "$r"
}

# dpkg with --force-confold and the scenario's arguments.
dpkg_upgrade() {
    dpkg --force-confold "$@" >"$log" 2>&1 || { tail -n 40 "$log" >&2; fail "dpkg $*: $(tail -n 1 "$log")"; }
}

# `alone`: apt-get install NEW only, keeping its stderr for postinst's removal warning. With Dpkg::Use-Pty (the default)
# apt-get runs dpkg on a pty and copies the maintainer scripts' stderr to its own stdout; without it, dpkg writes
# to apt-get's stderr.
apt_alone() {
    local err r
    err=$(mktemp)
    apt-get install -y -q -o Dpkg::Use-Pty=0 "${confold[@]}" "$1" >"$log" 2>"$err"
    r=$?
    apt_err=$(cat "$err")
    rm -f "$err"
    [ "$r" = 0 ] || { tail -n 40 "$log" >&2; fail "apt-get install NEW: $(tail -n 1 "$log")"; }
}

# `transitional-first`: the admin disabled and stopped jdvd before the upgrade.
stop_unit() {
    systemctl disable --now "$unit" || fail "systemctl disable --now $unit failed" || return
    enabled0=$(enablement) || : # is-enabled exits 1 for the disabled unit it records
}

start_unit() {
    systemctl start "$unit" || fail "systemctl start $unit failed" || return
    ready || fail "jdvd isn't ready after systemctl start"
}

# `alone`: dpkg removed the old jdv for Breaks, leaving it in config-files state.
check_removed() {
    local got
    got=$(dpkg-query -W -f '${db:Status-Abbrev}' jdv 2>/dev/null)
    [ "$got" = "rc " ] || fail "jdv is '${got:-unknown}', not 'rc '"
}

# `alone`: postinst's removal warning, on stderr.
check_warning() {
    grep -qF "removed rather than upgraded" <<<"$apt_err" || fail "the removal warning isn't on apt-get's stderr"
}

# `alone`: the old prerm stopped jdvd and jollydv's postinst started it again. `from-release`: postinst restarted it.
check_restarted() {
    local pid
    pid=$(main_pid)
    [ "$pid" != 0 ] && [ "$pid" != "$pid0" ] || fail "jdvd's main PID is $pid (was $pid0)"
}

# `transitional-first`: the upgrade left the unit disabled and inactive.
check_stays_stopped() {
    local now
    now=$(enablement)
    [ "$now" = "$enabled0" ] || fail "$unit is ${now:-unknown}, was $enabled0" || return
    ! systemctl is-active --quiet "$unit" || fail "the upgrade started $unit"
}

# Check 1: both packages installed, at NEW's version; in from-release, jollydv alone.
check_packages() {
    local want got p pkgs=(jollydv jdv)
    [ "$scenario" != from-release ] || pkgs=(jollydv)
    want=$(dpkg-deb -f "$new" Version) || fail "dpkg-deb -f NEW Version failed" || return
    for p in "${pkgs[@]}"; do
        got=$(dpkg-query -W -f '${db:Status-Abbrev}${Version}' "$p" 2>/dev/null)
        [ "$got" = "ii $want" ] || fail "$p is '${got:-unknown}', not 'ii $want'" || return
    done
}

# Check 2: the admin's changes unchanged; an unedited conffile is NEW's.
check_admin() {
    [ "$(admin_sum 2>&1)" = "$admin0" ] || fail "an admin change was lost or altered: $(admin_sum 2>&1 | tr '\n' ' ')" || return
    cmp -s /etc/X11/jdv-dummy.conf "$data/jdv-dummy.conf" || fail "/etc/X11/jdv-dummy.conf differs from data/jdv-dummy.conf"
}

check_answer() {
    local out
    out=$(debconf-show jollydv 2>&1)
    grep -qxF "* jollydv/openh264: $answer" <<<"$out" || fail "debconf-show jollydv: ${out:-nothing}"
}

check_codec() {
    if [ "$answer" = true ]; then
        [ -f "$lib" ] || fail "$lib is absent with a Yes answer" || return
        case $scenario in
        both | jollydv-first) [ "$(codec_stat)" = "$codec0" ] || fail "$lib was fetched again: $(codec_stat), was $codec0" ;;
        alone) [ "$(codec_stat)" != "$codec0" ] || fail "$lib wasn't fetched again after the old postrm" ;;
        esac
    else
        [ ! -e "$lib" ] || fail "$lib is present with a No answer"
    fi
}

check_enablement() {
    local now
    now=$(enablement)
    [ "$now" = "$enabled0" ] || fail "$unit is ${now:-unknown}, was $enabled0"
}

check_listen() {
    local pid
    ready || fail "jdvd doesn't answer or doesn't listen on 8443 after 30 s" || return
    pid=$(main_pid)
    ss -Htlnp 'sport = :8443' | grep -q "pid=$pid," || fail "8443 isn't held by the main PID $pid" || return
    tr '\0' ' ' <"/proc/$pid/cmdline" | grep -qF -- ' --max-fps 25 ' || fail "jdvd's command line has no --max-fps 25"
}

check_tls() {
    [ "$(tls_sum 2>&1)" = "$tls0" ] || fail "the TLS pair changed"
}

# The `listen` check, of the jdvd started since the upgrade began: the unit is active and serves loopback only, its
# journal says how to accept remote connections, and the admin's JDVD_OPTS is as it was.
check_loopback() {
    systemctl is-active --quiet "$unit" || fail "$unit is $(systemctl is-active "$unit")" || return
    ready || fail "jdvd doesn't answer or doesn't listen on 8443 after 30 s" || return
    only_loopback || return
    journalctl -u "$unit" --since "$since" --no-pager -o cat |
        grep -qF -e '--listen ADDR:PORT accepts remote connections' ||
        fail "the journal doesn't say that --listen accepts remote connections" || return
    grep -qxF -e "$opts" "$defaults" || fail "the admin's JDVD_OPTS is gone from $defaults"
}

# `both`: the live session held the restart back.
check_held() {
    local pid
    pid=$(main_pid)
    [ "$pid" = "$pid0" ] || fail "the upgrade changed jdvd's main PID from $pid0 to $pid" || return
    [ -e "$pending" ] || fail "$pending is missing" || return
    grep -qF "a JollyDV session is live" <<<"$apt_out" || fail "the held-restart notice isn't in apt's output"
}

# `both`: with no session, the reconfigure makes the held restart.
check_restart_done() {
    local pid
    close_sessions || return
    dpkg-reconfigure -f noninteractive jollydv >"$log" 2>&1 || fail "dpkg-reconfigure jollydv: $(tail -n 1 "$log")" || return
    pid=$(main_pid)
    [ "$pid" != 0 ] && [ "$pid" != "$pid0" ] || fail "dpkg-reconfigure jollydv left jdvd's main PID at $pid (was $pid0)" || return
    [ ! -e "$pending" ] || fail "$pending is left after the reconfigure"
}

# Purge step 1: retiring the transitional package leaves jollydv as it was.
check_purge_jdv() {
    local p out
    apt-get purge -y -q jdv >"$log" 2>&1 || fail "apt-get purge jdv: $(tail -n 1 "$log")" || return
    systemctl is-active --quiet "$unit" || fail "$unit is $(systemctl is-active "$unit") after purging jdv" || return
    check_enablement || return
    for p in /etc/default/jdvd /etc/pam.d/jdv /etc/X11/jdv-dummy.conf /etc/xdg/xfce4/terminal/accels.scm; do
        [ -f "$p" ] || fail "$p is gone after purging jdv" || return
    done
    [ "$(admin_sum 2>&1)" = "$admin0" ] || fail "purging jdv altered an admin change" || return
    [ "$(tls_sum 2>&1)" = "$tls0" ] || fail "purging jdv changed the TLS pair" || return
    out=$(debconf-show jdv 2>/dev/null)
    [ -z "$out" ] || fail "debconf-show jdv after its purge: $out"
}

# Purge step 2: nothing left, but the admin's logo (docs/branding.md), which the test then deletes.
check_purge_jollydv() {
    local p out
    apt-get purge -y -q jollydv >"$log" 2>&1 || fail "apt-get purge jollydv: $(tail -n 1 "$log")" || return
    for p in /etc/default/jdvd /etc/pam.d/jdv /etc/X11/jdv-dummy.conf /var/lib/jdv /usr/lib/jdv /usr/share/jdv \
        /usr/share/doc/jdv /usr/share/doc/jollydv; do
        [ ! -e "$p" ] || fail "$p is left after the purges" || return
    done
    out=$(systemctl show -p LoadState --value "$unit")
    [ "$out" = not-found ] || fail "systemd still knows $unit ($out)" || return
    ! deb-systemd-helper debian-installed "$unit" || fail "deb-systemd-helper still has state for $unit" || return
    out=$(find /var/lib/systemd/deb-systemd-helper-enabled /var/lib/systemd/deb-systemd-helper-masked \
        -name "$unit*" 2>/dev/null)
    [ -z "$out" ] || fail "deb-systemd-helper state left: $(tr '\n' ' ' <<<"$out")" || return
    ! update-alternatives --query x-terminal-emulator 2>/dev/null | grep -q '/usr/lib/jdv/' ||
        fail "an x-terminal-emulator alternative under /usr/lib/jdv is left" || return
    for p in jdv jollydv; do
        out=$(debconf-show "$p" 2>/dev/null)
        [ -z "$out" ] || fail "debconf-show $p after the purges: $out" || return
    done
    out=$(find /etc/jdv ! -type d 2>/dev/null)
    [ "$out" = "$logo" ] || fail "under /etc/jdv: $(tr '\n' ' ' <<<"${out:-nothing}"), not exactly $logo" || return
    rm -rf /etc/jdv || fail "rm -rf /etc/jdv failed"
}

# Checks 1 to 7 and the TLS check, in every scenario but from-release's TLS check.
after_checks() {
    check_packages
    report 1-packages $?
    check_admin
    report 2-admin-changes $?
    check_answer
    report 3-answer $?
    check_codec
    report 4-codec $?
    check_enablement
    report 5-enablement $?
    check_listen
    report 6-listen $?
    # In `both` the old jdvd runs until the held restart, after which scenario_both checks it.
    if [ "$scenario" != both ]; then
        check_allow_group
        report allow-group $?
    fi
    sign_in
    report 7-sign-in $?
    # Not from a release: from one that kept no `names` file beside the TLS pair (0.2.0-beta.3 and earlier), the
    # first start makes a new pair.
    if [ "$scenario" != from-release ]; then
        check_tls
        report tls $?
    fi
}

# The `listen` check, once the upgraded jdvd runs (in `both`, after the held restart is made), then the two purges;
# fails if either purge did, so that `all` stops before a dirty machine.
purges() {
    local r1 r2
    # check_allow_group put the test user in jdv-users, and the purge keeps a group with members; out of it, the
    # group goes with the purge, and the next scenario under `all` starts without it. Not a member is no error.
    gpasswd -d "$user" jdv-users >/dev/null 2>&1 || :
    check_loopback
    report listen $?
    check_purge_jdv
    r1=$?
    report purge-jdv "$r1"
    check_purge_jollydv
    r2=$?
    report purge-jollydv "$r2"
    [ "$r1" = 0 ] && [ "$r2" = 0 ]
}

# The supported route, NEW and TRANS in one apt run, with a user signed in.
scenario_both() {
    must install-old install_old true
    must setup admin_changes
    must live-session live_session
    must upgrade apt_upgrade "$new" "$trans"
    check_held
    report restart-held $?
    after_checks
    check_restart_done
    report restart-done $?
    check_allow_group
    report allow-group $?
    purges
}

scenario_jollydv_first() {
    must install-old install_old true
    must setup admin_changes
    must upgrade dpkg_upgrade --auto-deconfigure -i "$new" "$trans"
    after_checks
    purges
}

scenario_transitional_first() {
    must install-old install_old false
    must setup admin_changes
    must stop-unit stop_unit
    must upgrade dpkg_upgrade -i "$trans" "$new"
    check_stays_stopped
    report stays-stopped $?
    must start-unit start_unit
    after_checks
    purges
}

# NEW alone (the removal route), then TRANS as the recovery before the checks.
scenario_alone() {
    must install-old install_old true
    must setup admin_changes
    must upgrade apt_alone "$new"
    check_removed
    report removed $?
    check_warning
    report warning $?
    check_restarted
    report restarted $?
    must recovery apt_upgrade "$trans"
    after_checks
    purges
}

# The upgrade a user makes today: from the newest earlier release, NEW alone by apt, as docs/INSTALL.md says, with
# no session live; then the `listen` check, and no purge (the other scenarios purge).
scenario_from_release() {
    must install-old install_old false
    must setup admin_changes
    must upgrade apt_upgrade "$new"
    check_restarted
    report restarted $?
    after_checks
    check_loopback
    report listen $?
}

main() {
    local s
    [ $# -eq 5 ] || usage
    case $5 in
    both | jollydv-first | transitional-first | alone | all | from-release) ;;
    *)
        echo "test-upgrade: unknown scenario $5" >&2
        usage
        ;;
    esac
    old=$(realpath "$1")
    new=$(realpath "$2")
    trans=$(realpath "$3")
    data=$4
    if [ "$5" = all ]; then
        for s in both jollydv-first transitional-first alone; do
            scenario=$s
            "scenario_${s//-/_}" || break
        done
    else
        scenario=$5
        "scenario_${scenario//-/_}"
    fi
    finish
}

[ "${BASH_SOURCE[0]}" != "$0" ] || main "$@"
