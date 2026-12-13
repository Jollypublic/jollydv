#!/usr/bin/env bash
# Packs jollydv_<version>_amd64.deb from release binaries and the web bundle, and prints its path
# on stdout. It packs builds; it doesn't make them, except with --src.
set -euo pipefail

me=build-deb.sh
here=$(cd "$(dirname "$0")" && pwd)
tree=$(cd "$here/../../.." && pwd)

usage() {
    echo "usage: $me (--bin-dir DIR --web-dir DIR --notices FILE | --src DIR) --sha HEX [--release VERSION] --out DIR" >&2
    exit 2
}

bin_dir='' web_dir='' notices='' notices_nv='' sha='' out='' src='' release='' release_set=''
while [ $# -gt 0 ]; do
    case $1 in
        --bin-dir | --web-dir | --notices | --src | --sha | --release | --out)
            [ $# -ge 2 ] || { echo "$me: $1 needs a value" >&2; exit 2; }
            case $1 in
                --bin-dir) bin_dir=$2 ;;
                --web-dir) web_dir=$2 ;;
                --notices) notices=$2 ;;
                --src) src=$2 ;;
                --sha) sha=$2 ;;
                --release) release=$2 release_set=1 ;;
                --out) out=$2 ;;
            esac
            shift 2
            ;;
        *) echo "$me: unknown argument: $1" >&2; usage ;;
    esac
done
if [ -n "$src" ] && [ -n "$bin_dir$web_dir$notices" ]; then
    echo "$me: --src is refused together with --bin-dir, --web-dir or --notices" >&2
    exit 2
fi
required=(sha out)
if [ -n "$src" ]; then required+=(src); else required+=(bin-dir web-dir notices); fi
for flag in "${required[@]}"; do
    var=${flag//-/_}
    [ -n "${!var}" ] || { echo "$me: --$flag is missing" >&2; usage; }
done

die() {
    echo "$me: $*" >&2
    exit 1
}

# The inputs are checked before anything is built, staged or written to --out.
[[ $sha =~ ^[0-9a-fA-F]{7,40}$ ]] || die "--sha $sha: not 7 to 40 hex digits"
# A key from the root Cargo.toml's [workspace.package] table.
workspace_field() {
    local v
    v=$(awk -v k="$1" '/^\[/ { s = ($0 == "[workspace.package]") }
        s && $1 == k && $2 == "=" { gsub(/"/, "", $3); print $3; exit }' "$tree/Cargo.toml")
    [ -n "$v" ] || { echo "$me: no $1 in $tree/Cargo.toml [workspace.package]" >&2; exit 1; }
    printf '%s\n' "$v"
}

# The release mode, for a tag build: the version is exactly --release, which must be Cargo.toml's.
if [ -n "$release_set" ]; then
    ws_version=$(workspace_field version)
    [ "$release" = "$ws_version" ] || die "--release '$release': not Cargo.toml's workspace version $ws_version"
fi
built=''
trap '[ -z "$built" ] || rm -rf "$built"' EXIT
if [ -n "$src" ]; then
    # Build the three inputs from the tree at --src. A failing step exits here, before any .deb is written.
    [ -d "$src" ] || die "--src: $src is not a directory"
    src=$(cd "$src" && pwd)
    built=$(mktemp -d)
    export JDV_SHA=$sha # jdvd's build.rs records it for /source, with or without a .git
    (cd "$src" && cargo build --release --locked -p jdvd -p jdv-agent -p jdv-cli -p jdv-platform-linux >&2) || die "cargo build failed"
    (cd "$src/web" && npm ci >&2) || die "npm ci failed"
    (cd "$src/web" && npm run build >&2) || die "npm run build failed"
    python3 -I "$here/notices.py" "$src" "$built/notices.txt" >&2 || die "notices.py failed"
    python3 -I "$here/notices.py" --no-versions "$src" "$built/notices-nv.txt" >&2 || die "notices.py failed"
    notices_nv=$built/notices-nv.txt
    # Cargo's target directory: $CARGO_TARGET_DIR when set and not empty (relative to $src, where cargo ran).
    tgt=${CARGO_TARGET_DIR:-$src/target}
    case $tgt in /*) ;; *) tgt=$src/$tgt ;; esac
    bin_dir=$tgt/release web_dir=$src/web/dist notices=$built/notices.txt
fi
for bin in jdvd jdv-agent jdv jdv-session-worker; do
    f=$bin_dir/$bin
    [ -f "$f" ] || die "--bin-dir: $f is missing"
    # ELF magic, 64-bit (2), little-endian (1), and e_machine (offset 18) EM_X86_64 (0x3e).
    h=$(od -An -tx1 -N20 -v "$f" | tr -d ' \n')
    [[ ${h:0:12} == 7f454c460201 && ${h:36:4} == 3e00 ]] || die "--bin-dir: $f is not an x86-64 ELF file"
done
[ -f "$web_dir/index.html" ] || die "--web-dir: $web_dir has no index.html"
[ -f "$notices" ] || die "--notices: $notices is missing"
# Inputs from the tree: the copyright template, the licence text, NOTICE, and Cisco's text the copyright file carries.
licence_text=$tree/LICENSE
notice=$tree/NOTICE
cisco_text=$here/openh264-BINARY_LICENSE.txt
for f in "$licence_text" "$notice" "$cisco_text" "$here/copyright.in"; do
    [ -s "$f" ] || die "$f is missing or empty"
done

now=$(date -u +%s) # one build time for the version and the changelog
# A Cargo pre-release's `-` is `~` in the Debian version (0.2.0-beta.1 is 0.2.0~beta.1), so it sorts below its final
# release, and a native package carries no Debian revision.
deb_of() { printf '%s\n' "${1//-/\~}"; }
if [ -n "$release_set" ]; then
    version=$(deb_of "$release")
else
    version="$(deb_of "$(workspace_field version)")~git$(date -u -d "@$now" +%Y%m%d%H%M%S).${sha:0:7}"
fi
homepage=$(workspace_field repository)
# The package's own dependencies, after dpkg-shlibdeps' shlibs:Depends (below).
depends='xserver-xorg-core, xserver-xorg-video-dummy, x11-xkb-utils, xfce4, xfce4-terminal, dbus-x11, dbus-daemon, systemd'
depends+=', init-system-helpers (>= 1.54~), debconf (>= 0.5) | debconf-2.0, curl, bzip2, passwd'
# For the logind session: pam_systemd.so, the user bus of systemd --user, /etc/X11/Xsession.
depends+=', libpam-systemd, dbus-user-session, x11-common'

stage=$(mktemp -d)
trap 'rm -rf "$stage"; [ -z "$built" ] || rm -rf "$built"' EXIT
root=$stage/root

mkdir -p "$root/DEBIAN" "$root/usr/lib/jdv" "$root/usr/bin" "$root/usr/share/jdv/web" "$root/usr/share/doc/jollydv"
cp "$bin_dir/jdvd" "$bin_dir/jdv-agent" "$bin_dir/jdv-session-worker" "$root/usr/lib/jdv/"
cp "$bin_dir/jdv" "$root/usr/bin/jdv"
cp "$here/jdv-openh264.sh" "$root/usr/lib/jdv/jdv-openh264"
# postinst's x-terminal-emulator alternative, so xfce4's helpers.rc runs xfce4-terminal (relative: lintian).
ln -s ../../bin/xfce4-terminal.wrapper "$root/usr/lib/jdv/x-terminal-emulator"
bins=("$root/usr/lib/jdv/jdvd" "$root/usr/lib/jdv/jdv-agent" "$root/usr/lib/jdv/jdv-session-worker" "$root/usr/bin/jdv")
strip --remove-section=.comment --remove-section=.note "${bins[@]}"

# dpkg-shlibdeps reads debian/control, so it runs in a directory holding a two-stanza one (no source tree).
mkdir -p "$stage/src/debian"
printf 'Source: jollydv\n\nPackage: jollydv\nArchitecture: amd64\n' >"$stage/src/debian/control"
shlibs=$(cd "$stage/src" && dpkg-shlibdeps -O "${bins[@]/#/-e}")
shlibs=$(printf '%s\n' "$shlibs" | sed -n 's/^shlibs:Depends=//p')
[ -n "$shlibs" ] || die "dpkg-shlibdeps printed no shlibs:Depends"
# The codec library at Ubuntu 24.04's release with the VP9 encoder fix (CVE-2026-2447), in place of dpkg-shlibdeps'
# lower bound, which is only the soname's first release.
shlibs=$(printf '%s\n' "$shlibs" | tr ',' '\n' | sed 's/^ *//' | { grep -v '^libvpx9\( \|$\)' || true; } |
    paste -sd, - | sed 's/,/, /g')
depends="$shlibs, $depends, libvpx9 (>= 1.14.0-1ubuntu2.3)"

# One entry: the version and the build date.
maintainer=$(sed -n 's/^Maintainer: //p' "$here/control.in")
printf 'jollydv (%s) noble; urgency=medium\n\n  * Built from commit %s.\n\n -- %s  %s\n' \
    "$version" "$sha" "$maintainer" "$(date -u -R -d "@$now")" |
    gzip -9n >"$root/usr/share/doc/jollydv/changelog.Debian.gz"
# -L: a symlink in the bundle is packed as the file it points to, never as a link.
cp -RL "$web_dir/." "$root/usr/share/jdv/web/"
gzip -9n <"$notices" >"$root/usr/share/doc/jollydv/third-party-licenses.txt.gz"
cp "$notice" "$root/usr/share/doc/jollydv/NOTICE" # uncompressed, byte for byte
# The licences file, its four parts in order: the header, the licence text, the notices and Cisco's text. With
# --notices alone, that file stands in for the versionless notices (--src writes the real one).
rule=$(printf '=%.0s' $(seq 78))
{
    printf '%s\n' 'JollyDV' \
        'Copyright (C) 2026 the JollyDV authors' \
        'JollyDV comes with ABSOLUTELY NO WARRANTY. It is free software: you may share and change it under the Apache License, Version 2.0.' \
        'Source code: /source. Licence texts and third-party notices: /licenses.' "$rule"
    cat "$licence_text"
    printf '%s\n' "$rule"
    cat "${notices_nv:-$notices}"
    printf '%s\n' "$rule" 'OpenH264 Video Codec provided by Cisco Systems, Inc.' \
        'The OpenH264 binary is not part of this package: it is fetched from Cisco only if the administrator turns the option on.'
    cat "$cisco_text"
} >"$root/usr/share/jdv/licenses.txt"
# '#' as the delimiter: Depends holds '|' and Homepage '/'.
sed -e "s#@VERSION@#$version#" -e "s#@DEPENDS@#$depends#" -e "s#@HOMEPAGE@#$homepage#" \
    "$here/control.in" >"$root/DEBIAN/control"

# The placeholders become the source line and Cisco's text (a space before each line, blank ones as " .").
# The Apache-2.0 text is referred to in common-licenses, not copied. The values go in through the environment: awk -v
# would process backslashes.
SOURCE="$homepage (commit $sha)" CISCO="$cisco_text" awk '
    function text(f,   l) { while ((getline l < f) > 0) print (l == "" ? " ." : " " l); close(f) }
    $0 == "@OPENH264_TEXT@" { text(ENVIRON["CISCO"]); next }
    { i = index($0, "@SOURCE@"); if (i) $0 = substr($0, 1, i - 1) ENVIRON["SOURCE"] substr($0, i + 8); print }
' "$here/copyright.in" >"$root/usr/share/doc/jollydv/copyright"

# The unit, defaults, tmpfiles line and the two conffiles taken byte for byte from the crate's data.
mkdir -p "$root/usr/lib/systemd/system" "$root/usr/lib/tmpfiles.d" "$root/etc/default" "$root/etc/pam.d" "$root/etc/X11"
mkdir -p "$root/etc/jdv/branding" # empty: the operator's logo.png (docs/branding.md), kept across upgrade and purge
cp "$here/jdvd.service" "$root/usr/lib/systemd/system/jdvd.service"
cp "$here/jdv.tmpfiles" "$root/usr/lib/tmpfiles.d/jdv.conf"
cp "$here/jdvd.default" "$root/etc/default/jdvd"
cp "$here/../data/pam.d/jdv" "$root/etc/pam.d/jdv"
cp "$here/../data/jdv-dummy.conf" "$root/etc/X11/jdv-dummy.conf"
# xfce4-terminal pastes on Ctrl+V (the page sends Cmd+V on as Ctrl+V) for users without their own accels.scm.
mkdir -p "$root/etc/xdg/xfce4/terminal"
cp "$here/xfce4-terminal-accels.scm" "$root/etc/xdg/xfce4/terminal/accels.scm"
# First in the desktop's XDG_CONFIG_DIRS, this directory hides /etc/xdg/autostart/xiccd.desktop (not a conffile).
mkdir -p "$root/usr/share/jdv/xdg/autostart"
cp "$here/../data/xiccd.desktop" "$root/usr/share/jdv/xdg/autostart/xiccd.desktop"
printf '%s\n' /etc/default/jdvd /etc/pam.d/jdv /etc/X11/jdv-dummy.conf /etc/xdg/xfce4/terminal/accels.scm \
    >"$root/DEBIAN/conffiles"
mkdir -p "$root/usr/share/lintian/overrides"
cp "$here/lintian-overrides" "$root/usr/share/lintian/overrides/jollydv"
# The maintainer scripts and the debconf question (the OpenH264 toggle).
scripts=(postinst prerm postrm config)
for s in "${scripts[@]}"; do cp "$here/$s.sh" "$root/DEBIAN/$s"; done
cp "$here/templates" "$root/DEBIAN/templates"

# Explicit modes, whatever the inputs' modes and the umask: directories 0755, files 0644, executables 0755.
find "$root" -type d -exec chmod 0755 {} +
find "$root" -type f -exec chmod 0644 {} +
chmod 0755 "$root/usr/lib/jdv/jdvd" "$root/usr/lib/jdv/jdv-agent" "$root/usr/lib/jdv/jdv-openh264" "$root/usr/lib/jdv/jdv-session-worker" \
    "$root/usr/bin/jdv" "${scripts[@]/#/$root/DEBIAN/}"

# md5sums last, for every regular file but the conffiles, sorted bytewise.
(
    cd "$root"
    sed 's#^/##' DEBIAN/conffiles >"$stage/conffiles.rel"
    find . -type f ! -path './DEBIAN/*' -printf '%P\n' | grep -vxFf "$stage/conffiles.rel" | LC_ALL=C sort |
        xargs -d '\n' md5sum >DEBIAN/md5sums
)
chmod 0644 "$root/DEBIAN/md5sums"

mkdir -p "$out"
deb="$out/jollydv_${version}_amd64.deb"
dpkg-deb --root-owner-group -Zxz --build "$root" "$deb" >&2
printf '%s\n' "$deb"
