#!/bin/bash
# test-install.sh <deb> <data dir>: the package's install test, run as root in the systemd container that
# run-install-test.sh starts, where no recommends are installed, so no sound server. <data dir> holds copies of
# the crate's data files (pam.d/jdv, jdv-dummy.conf). It runs the package's checks 1-8 in order, the `listen` check
# after check 3, the `trusted-source` check after check 5, the `allow-group` and `budget` checks after it, and the
# audio checks 9-11 (9, the session, between 5 and 6: the reconfigure needs it closed), prints
# `INSTALL <check> PASS|FAIL <why>` for each in that order, and exits 1 on any FAIL.
set -uo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
source "$here/test-lib.sh"

unit=jdvd.service
defaults=/etc/default/jdvd
lib=/usr/lib/jdv/libopenh264.so
user=jdvcheck
export DEBIAN_FRONTEND=noninteractive
failed=0
why=

# Prints check $1's line from its status $2 and the `why` it left.
report() {
    if [ "$2" = 0 ]; then
        echo "INSTALL $1 PASS${why:+ $why}"
    else
        echo "INSTALL $1 FAIL ${why:-failed}"
        failed=1
    fi
    why=
}

preseed() {
    echo "jollydv jollydv/openh264 boolean $1" | debconf-set-selections
}

# The installed packages, one name a line, sorted for comm.
packages() {
    dpkg-query -W -f '${db:Status-Status} ${Package}\n' | sed -n 's/^installed //p' | LC_ALL=C sort -u
}

# The sound servers (the package pulls none in) among the package names on stdin, on one line.
sound_servers() {
    grep -xE 'pulseaudio|pipewire-pulse|pipewire-audio|pipewire' | paste -sd ' '
}

# Leaves the package lists from before and after the install in $before and $after, for checks 10 and 11.
check_install() {
    local r
    packages >"$before"
    preseed false || fail "debconf-set-selections failed" || return
    apt-get update -q >"$log" 2>&1 || fail "apt-get update: $(tail -n 1 "$log")" || return
    apt-get install -y -q "$deb" >"$log" 2>&1
    r=$?
    packages >"$after"
    [ "$r" = 0 ] || { tail -n 40 "$log" >&2; fail "apt-get install: $(tail -n 1 "$log")"; }
}

# $1 path, $2 octal mode: a root:root file with that mode.
owned() {
    [ -e "$1" ] || fail "$1 is missing" || return
    local got
    got=$(stat -c '%a %U:%G' "$1")
    [ "$got" = "$2 root:root" ] || fail "$1 is $got, not $2 root:root"
}

check_files() {
    local p
    for p in /usr/lib/jdv/jdvd /usr/lib/jdv/jdv-agent /usr/lib/jdv/jdv-session-worker /usr/lib/jdv/jdv-openh264 /usr/bin/jdv; do
        owned "$p" 755 || return
    done
    for p in /usr/lib/systemd/system/jdvd.service /etc/default/jdvd /etc/pam.d/jdv /etc/X11/jdv-dummy.conf \
        /usr/lib/tmpfiles.d/jdv.conf /usr/share/doc/jollydv/copyright /usr/share/doc/jollydv/changelog.Debian.gz \
        /usr/share/doc/jollydv/third-party-licenses.txt.gz /usr/share/lintian/overrides/jollydv \
        /usr/share/jdv/web/index.html; do
        owned "$p" 644 || return
    done
    owned /usr/share/jdv/web 755 || return
    # The whole bundle root-owned, no group or other write.
    p=$(find /usr/share/jdv/web \( ! -user root -o ! -group root -o -perm /022 \) -print -quit)
    [ -z "$p" ] || fail "$p in the bundle is not root-owned or is group/other-writable" || return
    cmp -s /etc/pam.d/jdv "$data/pam.d/jdv" || fail "/etc/pam.d/jdv differs from data/pam.d/jdv" || return
    cmp -s /etc/X11/jdv-dummy.conf "$data/jdv-dummy.conf" ||
        fail "/etc/X11/jdv-dummy.conf differs from data/jdv-dummy.conf" || return
    owned /tmp/.X11-unix 1777
}

check_unit() {
    systemctl is-active --quiet "$unit" || fail "$unit is $(systemctl is-active "$unit")" || return
    ready || fail "jdvd doesn't answer or doesn't listen on 8443 after 30 s" || return
    local pid
    pid=$(main_pid)
    ss -Htlnp 'sport = :8443' | grep -q "pid=$pid," || fail "8443 isn't held by the main PID $pid"
}

# The SHA-256 of the certificate 127.0.0.1:8443 serves, as hexadecimal digits.
served_sha256() {
    python3 - <<'PY'
import hashlib, socket, ssl

ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE  # jdvd's own certificate, as curl -k
with ctx.wrap_socket(socket.create_connection(("127.0.0.1", 8443), timeout=15)) as s:
    print(hashlib.sha256(s.getpeercert(True)).hexdigest())
PY
}

# The journal's last fingerprint line holds the digits of the certificate the port serves.
check_fingerprint() {
    local logged served
    logged=$(journalctl -u "$unit" -b --no-pager -o cat | grep -oE 'certificate sha256 [0-9a-f]{64}' | tail -n 1)
    [ -n "$logged" ] || fail "the journal has no certificate sha256 line" || return
    served=$(served_sha256) || fail "no certificate read from 127.0.0.1:8443" || return
    [ "${logged##* }" = "$served" ] || fail "the journal says ${logged##* }, the port serves $served"
}

# Puts JDVD_OPTS="$1" in the defaults file and restarts the unit. Whether that start fails is the caller's to judge.
restart_with() {
    sed -i "s|^JDVD_OPTS=.*|JDVD_OPTS=\"$1\"|" "$defaults" || fail "editing $defaults failed" || return
    systemctl reset-failed "$unit" >/dev/null 2>&1
    systemctl restart "$unit" >/dev/null 2>&1
    return 0
}

# $1 is an address of the container's own. With `--listen` for it and no certificate the unit fails to start and
# the journal names both ways out; with `--self-signed-ok` added jdvd starts and answers on that address.
check_exposed() {
    local since out code
    since=$(date '+%Y-%m-%d %H:%M:%S')
    restart_with "--listen $1:8443" || return
    for _ in $(seq 30); do
        ! systemctl is-failed --quiet "$unit" || break
        sleep 1
    done
    systemctl is-failed --quiet "$unit" ||
        fail "jdvd started on $1 with no certificate and no --self-signed-ok" || return
    for _ in $(seq 10); do # the journal may get the refusal a moment after the unit has failed
        out=$(journalctl -u "$unit" --since "$since" --no-pager -o cat)
        ! { grep -qF -e --tls-cert <<<"$out" && grep -qF -e --self-signed-ok <<<"$out"; } || break
        sleep 1
    done
    grep -qF -e --tls-cert <<<"$out" && grep -qF -e --self-signed-ok <<<"$out" ||
        fail "the journal doesn't name --tls-cert and --self-signed-ok" || return
    restart_with "--listen $1:8443 --self-signed-ok" || return
    ready || fail "jdvd doesn't serve on $1 with --self-signed-ok" || return
    code=$(curl -ksS -o /dev/null -w '%{http_code}' "https://$1:8443/") || fail "curl https://$1:8443/ failed" || return
    [ "$code" = 200 ] || fail "GET / on $1 returned $code"
}

# After the install jdvd serves loopback only, and logs the fingerprint of the certificate it serves. Exposing it
# takes `--listen` and a certificate or `--self-signed-ok` (check_exposed). The shipped defaults are back at the
# end, whatever happened, and the unit serves loopback only again.
check_listen() {
    local addr keep r up
    only_loopback || return
    check_fingerprint || return
    addr=$(hostname -I | tr ' ' '\n' | grep -m 1 -E '^[0-9]+(\.[0-9]+){3}$')
    [ -n "$addr" ] || fail "the container has no IPv4 address of its own" || return
    keep=$(mktemp) && cp -p "$defaults" "$keep" || fail "copying $defaults failed" || return
    check_exposed "$addr"
    r=$?
    # An earlier failure's reason is kept.
    cp -p "$keep" "$defaults" && rm -f "$keep" || fail "${why:-restoring $defaults failed}" || return
    systemctl reset-failed "$unit" >/dev/null 2>&1
    systemctl restart "$unit" >/dev/null 2>&1
    ready
    up=$?
    [ "$r" = 0 ] || return "$r"
    [ "$up" = 0 ] || fail "jdvd isn't ready again on the shipped defaults" || return
    only_loopback
}

check_page() {
    local code
    code=$(curl -ksS -o "$log" -w '%{http_code}' https://127.0.0.1:8443/) || fail "curl / failed" || return
    [ "$code" = 200 ] || fail "GET / returned $code" || return
    grep -q '<div id="app">' "$log" || fail 'GET / has no <div id="app">'
}

# POSTs /sign-in for user $1 with password $2 and prints the status code; the answer is left in $log and its headers
# in $log.h. The password goes on stdin, so it isn't in curl's arguments.
login_as() {
    printf '{"user":"%s","password":"%s"}' "$1" "$2" |
        curl -ksS -o "$log" -D "$log.h" -w '%{http_code}' -H 'Origin: https://127.0.0.1:8443' \
            -H 'Content-Type: application/json' --data-binary @- https://127.0.0.1:8443/sign-in
}

# Makes account $1 if it is missing (with a home if $2 is -m), gives it a new password and unexpires it; the password
# is left in $pw.
account() {
    pw=$(LC_ALL=C tr -dc 'A-Za-z0-9' < <(head -c 1024 /dev/urandom))
    pw=${pw:0:24}
    [ ${#pw} = 24 ] || fail "no 24-character password" || return
    id "$1" >/dev/null 2>&1 || useradd "${2:--M}" -s /usr/sbin/nologin "$1" || fail "useradd $1 failed" || return
    echo "$1:$pw" | chpasswd || fail "chpasswd failed" || return
    usermod --expiredate '' "$1" || fail "unexpiring $1 failed"
}

# Signs in as $user, made on first use and put in jdv-users, the group jdvd lets in by default, with a new password,
# and leaves /sign-in's answer, with its token, in $log. The account stays usable until lock_user.
sign_in() {
    local pw code
    # With a home, as a desktop session needs one (check 9).
    account "$user" -m || return
    usermod -aG jdv-users "$user" || fail "adding $user to jdv-users failed" || return
    code=$(login_as "$user" "$pw")
    [ "$code" = 200 ] || fail "POST /sign-in returned ${code:-nothing}" || return
    grep -q '"token"' "$log" || fail "POST /sign-in has no token"
}

# Locks and expires $1 (default $user). An earlier failure's reason is kept.
lock_user() {
    usermod --lock --expiredate 1 "${1:-$user}" || fail "${why:-locking ${1:-$user} failed}"
}

check_login() {
    local r
    sign_in
    r=$?
    lock_user && return "$r"
}

# Prints the HTTP code of each of $1 sign-ins of $user with the password $2, one a line (000: no answer).
sign_ins() {
    for _ in $(seq "$1"); do
        printf '{"user":"%s","password":"%s"}' "$user" "$2" |
            curl -ksS -o /dev/null -w '%{http_code}\n' -H 'Origin: https://127.0.0.1:8443' \
                -H 'Content-Type: application/json' --data-binary @- https://127.0.0.1:8443/sign-in 2>/dev/null || :
    done
}

# Forty sign-ins of $user within a minute from this host's loopback address: with loopback a trusted source each is
# answered 200; with the shipped defaults at least one is 429 (30 a minute a source). The shipped defaults are back
# at the end, whatever happened, and a minute passes, so the next checks' sign-ins aren't counted with these.
check_trusted_source() {
    local pw keep codes r
    pw=$(LC_ALL=C tr -dc 'A-Za-z0-9' < <(head -c 1024 /dev/urandom))
    pw=${pw:0:24}
    [ ${#pw} = 24 ] || fail "no 24-character password" || return
    id "$user" >/dev/null 2>&1 || useradd -m -s /usr/sbin/nologin "$user" || fail "useradd failed" || return
    echo "$user:$pw" | chpasswd || fail "chpasswd failed" || return
    usermod --expiredate '' "$user" || fail "unexpiring $user failed" || return
    # In jdv-users, the group jdvd lets in by default, so each sign-in that isn't limited is a 200.
    usermod -aG jdv-users "$user" || fail "adding $user to jdv-users failed" || return
    keep=$(mktemp) && cp -p "$defaults" "$keep" || fail "copying $defaults failed" || return
    restart_with "--trusted-source 127.0.0.1" && { ready || fail "jdvd isn't ready with --trusted-source"; } &&
        codes=$(sign_ins 40 "$pw" | sort | uniq -c | xargs) &&
        { [ "$codes" = "40 200" ] || fail "with loopback trusted, 40 sign-ins were answered: $codes"; }
    r=$?
    # An earlier failure's reason is kept.
    if ! { cp -p "$keep" "$defaults" && rm -f "$keep"; }; then
        fail "${why:-restoring $defaults failed}"
        r=1
    fi
    systemctl reset-failed "$unit" >/dev/null 2>&1
    systemctl restart "$unit" >/dev/null 2>&1
    if [ "$r" = 0 ]; then
        if ready; then
            codes=$(sign_ins 40 "$pw" | sort | uniq -c | xargs)
            grep -qw 429 <<<"$codes" || fail "with the shipped defaults, 40 sign-ins were answered: $codes"
        else
            fail "jdvd isn't ready again on the shipped defaults"
        fi
        r=$?
    fi
    sleep 61 # a new minute for the next checks' sign-ins
    lock_user && return "$r"
}

# A second user, outside jdv-users, gets 401 auth_failed with its right password, and signs in once added to the
# group. It is locked again whatever happened.
check_allow_group() {
    local other=jdvcheck2 pw code r=0
    account "$other" || { lock_user "$other"; return 1; }
    code=$(login_as "$other" "$pw")
    if [ "$code" != 401 ] || ! grep -q '"auth_failed"' "$log"; then
        fail "outside jdv-users, $other got ${code:-nothing}, not 401 auth_failed" || r=1
    elif ! usermod -aG jdv-users "$other"; then
        fail "adding $other to jdv-users failed" || r=1
    else
        code=$(login_as "$other" "$pw")
        [ "$code" = 200 ] && grep -q '"token"' "$log" || fail "in jdv-users, $other got ${code:-nothing}" || r=1
    fi
    lock_user "$other" && return "$r"
}

# Ten wrong passwords for a name with no account are each 401; the next is 429 with a Retry-After from 1 to 3600.
# The test user's right password still signs in.
check_budget() {
    local name=jdv-no-such-user i code want wait
    for i in $(seq 11); do
        code=$(login_as "$name" wrong)
        want=401
        [ "$i" -le 10 ] || want=429
        [ "$code" = "$want" ] || fail "attempt $i for $name got ${code:-nothing}, not $want" || return
    done
    wait=$(sed -n 's/^retry-after: *\([0-9]*\).*/\1/Ip' "$log.h")
    [ -n "$wait" ] && [ "$wait" -ge 1 ] && [ "$wait" -le 3600 ] ||
        fail "the 429's Retry-After is ${wait:-missing}, not 1 to 3600" || return
    check_login
}

# On a host with no sound server a sign-in still gets its session, which `jdv session list`
# shows; the session is closed again.
check_session() {
    local got out r
    got=$(packages | sound_servers)
    [ -z "$got" ] || fail "$got is installed, so this host has a sound server" || return
    # A session is a logind session, and nothing has started logind if it was installed under
    # run-install-test.sh's policy-rc.d.
    systemctl start systemd-logind.service >/dev/null 2>&1
    sign_in || { lock_user; return 1; }
    out=$(attach 2>&1)
    r=$?
    lock_user || return
    [ "$r" = 0 ] || fail "no session came up: ${out##*$'\n'}" || return
    got=$(jdv session list | awk -F '\t' -v u="$user" 'NR > 1 && $2 == u')
    [ -n "$got" ] || fail "jdv session list doesn't show $user's session" || return
    close_sessions
}

check_no_lib() {
    [ ! -e "$lib" ] || fail "$lib is present"
}

# $1 true|false: reconfigures with that answer; jdvd must get a new main PID and the file must follow.
reconfigure() {
    local before after state
    ready || fail "jdvd isn't ready before the reconfigure to $1" || return
    before=$(main_pid)
    preseed "$1" || fail "debconf-set-selections failed" || return
    dpkg-reconfigure -f noninteractive jollydv >"$log" 2>&1 ||
        fail "dpkg-reconfigure ($1): $(tail -n 1 "$log")" || return
    after=$(main_pid)
    [ "$after" != 0 ] && [ "$after" != "$before" ] ||
        fail "reconfigure to $1 left jdvd's main PID at $after (was $before)" || return
    state=$(/usr/lib/jdv/jdv-openh264 status)
    if [ "$1" = true ]; then
        [ -f "$lib" ] || fail "$lib is absent after the reconfigure to true" || return
        [ "$state" = on ] || fail "jdv-openh264 status says $state after the reconfigure to true"
    else
        [ ! -e "$lib" ] || fail "$lib is present after the reconfigure to false" || return
        [ "$state" = off ] || fail "jdv-openh264 status says $state after the reconfigure to false"
    fi
}

check_reconfigure() {
    # A session check 9 left would hold the restart back.
    close_sessions || return
    reconfigure true || return
    reconfigure false
}

# $1, $2: the package lists from before and after the install. The package adds no sound server.
check_no_sound_server() {
    local got
    got=$(LC_ALL=C comm -13 "$1" "$2" | sound_servers)
    [ -z "$got" ] || fail "the install added $got"
}

check_nothing_removed() {
    local got
    got=$(LC_ALL=C comm -23 "$1" "$2" | paste -sd ' ')
    [ -z "$got" ] || fail "the install removed $got"
}

check_purge() {
    apt-get purge -y -q jollydv >"$log" 2>&1 || fail "apt-get purge: $(tail -n 1 "$log")" || return
    local p state
    for p in /etc/pam.d/jdv /var/lib/jdv /usr/lib/jdv; do
        [ ! -e "$p" ] || fail "$p is left after the purge" || return
    done
    state=$(systemctl show -p LoadState --value "$unit")
    [ "$state" = not-found ] || fail "systemd still knows $unit ($state)"
}

# Sourced (by deb_install.rs), the script only defines its functions.
[ "${BASH_SOURCE[0]}" = "$0" ] || return 0

deb=$(realpath "$1")
data=$2
log=$(mktemp) before=$(mktemp) after=$(mktemp)
check_install
report 1-apt-install $?
check_files
report 2-files $?
check_unit
r=$?
if [ "$r" != 0 ]; then # why, while the unit still exists: its status and journal, on stderr
    systemctl status jdvd.service --no-pager -l >&2 || true
    journalctl -u jdvd.service -b --no-pager -n 60 >&2 || true
fi
report 3-unit "$r"
check_listen
r=$?
[ "$r" = 0 ] || journalctl -u jdvd.service -b --no-pager -n 60 >&2 || true
report listen "$r"
check_page
report 4-app-page $?
check_login
report 5-login $?
check_trusted_source
report trusted-source $?
check_allow_group
report allow-group $?
check_budget
report budget $?
check_session # check 9: run here, since the reconfigure needs its session closed, and reported in its place
s=$? s_why=$why why=
[ "$s" = 0 ] || journalctl -u jdvd.service -b --no-pager -n 60 >&2 || true
check_no_lib
report 6-no-openh264 $?
check_reconfigure
report 7-reconfigure $?
check_purge
report 8-purge $?
why=$s_why
report 9-session "$s"
check_no_sound_server "$before" "$after"
report 10-no-sound-server $?
check_nothing_removed "$before" "$after"
report 11-nothing-removed $?
rm -f "$log" "$log.h" "$before" "$after"
exit "$failed"
