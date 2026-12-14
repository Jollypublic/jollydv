# Changelog

All notable changes to JollyDV are listed here. To install it, see
[docs/INSTALL.md](docs/INSTALL.md). To use it, see [docs/USER-GUIDE.md](docs/USER-GUIDE.md).

## v0.2.1 (unreleased)

- Names in the Rust crates, the web client and the tests now follow the rules and the glossary of
  [docs/NAMING.md](docs/NAMING.md): one term for each concept, in every layer. The internal renames change no
  behaviour; the names an operator sees, and the new protocol version check, are under "Upgrading".

### Linux

- Logging out of the desktop shows "Your desktop session ended" again every time. Before, the session agent
  sometimes exited a moment before the desktop at a logout, the server took that for an agent failure, and the page
  reconnected to a new desktop.

### Upgrading

No old name below is kept as an alias: each one is refused, or answered as an unknown one would be.

- **The protocol is version 2, and `jdvd` checks it.** The page's `hello` carries `protocol_version` and
  `max_resolution`, which were `proto` and `max_res`, and `welcome` and the agent's `ready` take the same names. A
  `hello` with another version gets `error` `unsupported`, with `detail` `protocol_version`, and the connection
  closes; the page then reloads once to fetch the server's own page. **A page left open across the upgrade** is the
  previous release's, so its `hello` gets `bad_message` once instead: reload it.
- **The other renamed keys and types.** `monitor` is `monitor_id` (in `resize` and `keyframe_request`), `session` is
  `session_id` (in `session_select` and `layout`), `expires_ms` is `expires_in_ms` (in the sign-in reply and
  `auth_ok`) and `retry_s` is `retry_after_s` (in `file_cancel`). The message types `clip_offer`, `clip_request` and
  `clip_data` are `clipboard_offer`, `clipboard_request` and `clipboard_data`, and `clock` is `clock_sync`; on the
  local channel, `ack` is `relayed_frame_ack` and `keyframe_request` is `local_keyframe_request`. No number changed.
  The registry no longer lists the reserved types 0x000A and 0x0103, which are skipped like any unknown type.
- **The page signs in at `/sign-in`.** The old path, `/login`, answers as any unknown path does: 404 to a `GET`, 405
  to a `POST`. The `bye` reason that signs out is `sign_out`, which was `logout`.
- **`jdv sign-in reset <name>` clears a name's failed sign-ins.** It replaces jdv unlock, which is refused, and
  prints `sign-in reset` where the old command printed `unlocked`. On the control socket the operation is
  `sign_in_reset`, and `jdvd`'s audit line now starts `sign-in reset:`. Update any script or log filter that uses
  the old command, operation or line.
- **The idle timeout's flag is `--idle-timeout-s`.** A host whose `jdvd` flags still say `--idle-timeout` won't
  start `jdvd` until the flag is renamed: on Linux, edit `JDVD_OPTS` in `/etc/default/jdvd`; on Windows, run the
  installer again with `-JdvdArgs` holding `--idle-timeout-s`.
- **The single-client development mode is `--no-sign-in`,** built with the Cargo feature `no-sign-in`, and its page
  is `/no_sign_in.html` (`npm run build:no-sign-in`). They were `--spike`, `spike` and `/spike.html`. Release builds
  and the packages still leave the mode out.

## v0.2.0 (7 Dec 2026)

This is the v0.2.0 release. The entries here are the changes since v0.2.0-rc.1; the [changelog](CHANGELOG.md)'s
pre-release sections, v0.2.0-beta.1 to v0.2.0-rc.1, list the earlier ones.

- `jdvd` logs a line at start when `--clipboard off` or `--file-transfer off` is set.
- Text and images that stop moving turn sharp again sooner on slow or lossy links. The lossless refresh of a
  still area no longer waits until every video frame sent has been acknowledged, so another part of the screen that
  keeps changing, such as a clock or a video, no longer holds it back. One burst of refresh is now at most half a
  second of the current bitrate, so it delays the picture and input behind it less.

### Web client

- Reloading the page returns to the same desktop without a new sign-in, as a reconnect after a broken link does.
  Before, a reload showed the sign-in page. A page that ended (sign-out, another window took the desktop, or the
  server refused the sign-in) still shows the sign-in page after its reload, and so do a new, copied, reopened or
  restored tab.
- The page declares its own icon, so the browser no longer asks for a `/favicon.ico` the server doesn't have and logs
  no error on the sign-in page.

### Linux

- `jdvd` no longer logs the session agent's once-a-second `RATE` and `AUDIO` statistics as warnings: they appear
  only with `JDV_LOG=debug`. The agent's own warnings are still logged.

### Windows (preview)

- A Windows host's `jdvd` offers the page no sound, whatever `--audio` says: the Sound control is off and the page's
  audio state no longer says sound is offered and running. Its `--help` says the flag has no effect there.
- Each line of the service's log file, `jdvd.log`, starts with its time in UTC.
- The session agent's warnings and errors now reach `jdvd.log`, as they reach the journal on Linux; before, they
  were lost. Its `RATE` statistics and per-frame `HOP` timing lines appear only with `JDV_LOG=debug`.
- When the installer refuses a file or folder for its owner or for an account that can write it, the message names
  that account beside its SID, for example `EXAMPLE\Administrator (S-1-5-21-…-500)`, instead of the SID alone.
  INSTALL.md says how to give a kept data directory back to Administrators.
- `jdv-setup.exe` no longer looks for any DLL in the folder it runs from. It imported `newdev.dll`, whose own DLLs
  were still looked for there first; it now loads `newdev.dll` from System32 when it installs the virtual display.
- Running the same release's installer again repairs the installation: a program file that is missing or differs
  from the zip's is written back, a deleted service or firewall rule is created again, and a changed one is set back.
  It used to compare only the build it had recorded, so it said `nothing to change` and left them as they were.

## v0.2.0-rc.1 (6 Dec 2026)

- `jdvd` logs a warning at start for each `--trusted-source` range wider than a /8 (IPv4) or a /32 (IPv6), naming
  it: every address in such a range skips the per-source limits, and on Linux the failure budget too.
- On Linux, every spelling of one account shares its budget of failed sign-ins: a directory that accepts
  `alice@AD` and `AD+alice` for one account no longer gives each its own.
- A sign-in refused by the per-source limit, or on Windows by a spent budget of failed sign-ins, writes its line at
  most once a minute, after a count of those that had none, so a stream of refusals can't push earlier lines out
  of the log. Linux's line for a spent budget keeps its own rule.
- The guides say what has been reviewed in WebTransport, and that the packages are still made without it. SECURITY.md
  lists a Windows limit: failed sign-ins under about a thousand different names within one window make the host
  refuse every other name until the window passes.
- The repository is now at https://github.com/Jollypublic/jollydv. Links to the old address still lead there. `jdvd`'s
  `/source` page, the package's metadata and the service's documentation link give the new address.

### Web client

- A 64x64 cursor, as HiDPI cursor scaling gives, no longer closes the page's connection with `too_large` and a
  reconnect loop. The page now accepts control messages from the server up to the 32768 bytes the protocol allows
  (#33).

### Linux

- The package requires `libvpx9` 1.14.0-1ubuntu2.3 or later, Ubuntu 24.04's release with the fix for
  CVE-2026-2447 in the VP9 encoder. `apt` upgrades the library with the package.

### Windows (preview)

- With the virtual display, a client that leaves while the new display still shows only black, in about its first
  two minutes, no longer leaves the console on that display: the agent puts back the displays it found before it
  exits, as it does when the client stays. Before, only `install.ps1 -VirtualDisplay Off` brought them back.
- The installer compares the build's commit as well as its version, so a newer development build of the same
  version upgrades in place and replaces the files, instead of only reconfiguring the service (#13).
- `jdv-setup.exe` loads the DLLs it imports from System32 alone, never from the folder it runs from (the linker's
  `/DEPENDENTLOADFLAG`), as it already did for every DLL it loads later.

## v0.2.0-beta.4 (6 Dec 2026)

### Upgrading

- **Linux: after the upgrade only members of the group `jdv-users` may sign in.** The upgrade makes the group, with
  nobody in it: add your users with `sudo usermod -aG jdv-users <user>`, or set `--allow-all-accounts` in
  `/etc/default/jdvd`. See "Who can sign in" in [docs/INSTALL.md](docs/INSTALL.md).
- **Linux: after the upgrade `jdvd` listens on loopback only**, until you set `--listen` in `/etc/default/jdvd`. To
  serve other machines it also needs a certificate (`--tls-cert` and `--tls-key`) or `--self-signed-ok`; see "Let
  other machines in" in [docs/INSTALL.md](docs/INSTALL.md). The first start after the upgrade makes a new
  self-signed certificate, so browsers warn once more.
- **Windows: an upgrade asks for `-SelfSignedOk` or a certificate.** The installer stops, before any change, until
  you pass `-SelfSignedOk` or give `--tls-cert` in `-JdvdArgs`.
- **Windows: a fresh install needs `-RemoteAddress`**, the addresses the firewall rule admits, or the word `Any` for
  every address. An upgrade keeps the recorded scope and prints it: an installation made without `-RemoteAddress`
  recorded `Any`.

### Linux

- `--listen ADDR:PORT` sets the addresses `jdvd` serves on, and may be given more than once. The default is the
  loopback addresses, port 8443.
- The self-signed certificate names the host and the listen addresses, and `jdvd` logs the fingerprint of the
  certificate it serves; `jdv status` prints it too.
- `jdvd` refuses to start on a private key that its group or others can use, or that belongs to a user other than
  root or the one `jdvd` runs as.
- The packages and the release builds are made without WebTransport, and refuse `--webtransport on`. A build from
  source with the Cargo feature `webtransport` has it, for testing.
- `--trusted-source CIDR` names a network your users come from, such as a class behind one router: its addresses may
  hold 64 connections before sign-in in place of 8, and have no cap on sign-ins a minute. The slowdown on each user's
  failed sign-ins still applies; on Linux the budget of failed sign-ins doesn't. It may be given more than once; see
  "A class behind one address" in [docs/INSTALL.md](docs/INSTALL.md). On Windows it goes in `-JdvdArgs`.
- `--allow-group NAME` names a group whose members may sign in, `jdv-users` by default; `--allow-all-accounts` lets
  in every account at or above the system's first ordinary uid. A system account is always refused. Membership is
  checked again at each attach and each desktop start.
- Ten failed sign-ins for a name from addresses outside the trusted sources stop further attempts on it from there
  until an hour passes with none, answered with 429. `sudo jdv unlock <name>` clears a name's failures.

### Windows (preview)

- The installer has the service listen on every IPv4 address (`--listen 0.0.0.0:8443`), and takes `-SelfSignedOk`.
- The installer no longer opens the port to every address by default: it wants `-RemoteAddress`, and prints the
  firewall rule's scope after an install and an upgrade.

## v0.2.0-beta.3 (4 Dec 2026)

### Linux

- `jollydv` no longer recommends `firefox`, which on Ubuntu installs a snap. If an install of 0.2.0-beta.2 stopped on
  that snap, run `sudo apt remove firefox`, then install again.

### Windows (preview)

- A Windows host no longer offers VP9, which it can't encode. A browser that lists VP9 first now gets H.264, if it can
  decode it, instead of being refused.
- The setup tool starts the service again after a failed upgrade or reconfigure, and says to run the install again.

### Web client

- When the server refuses a sign-in token, for example after it restarts, the page shows "The server restarted, or your
  sign-in is no longer valid. Sign in again." instead of the raw `auth_failed` code.

### Documentation

- New or fuller pages: the complete `jdvd` flag reference, with the Windows flags and the installer's parameters; the
  Windows host's log and service recovery; the architecture page (the audio channel, the send order, the crate map);
  and CONTRIBUTING (CI, workflows, the package build). `ROADMAP.md` is linked from the docs.
- The minimum supported Rust is now 1.99.1.

## v0.2.0-beta.2 (1 Dec 2026)

### Linux

- If you edited `/etc/pam.d/jdv` or `/etc/X11/jdv-dummy.conf`, dpkg asks about that file on the upgrade: only the
  comments the package ships in it changed. Answer `N` (keep your version) at dpkg's prompt, which is the default.

## v0.2.0-beta.1 (unreleased)

The first published release, a beta: not yet for production use. v0.2.0 follows the security reviews. It adds
sound, WebTransport and a file-transfer quota on Linux, renames the package to `jollydv`, and brings a preview of a
Windows Server host.

### Linux

- **The package is now `jollydv`.** Install with `sudo apt install ./jollydv_0.2.0-beta.1_amd64.deb`. To upgrade a `jdv`
  install, install both files of the release, `jollydv` and the transitional `jdv`, in one apt run; see "Upgrading
  from the `jdv` package" in [docs/INSTALL.md](docs/INSTALL.md). Do not install `jollydv` alone over `jdv`. The
  binaries, paths, the service and the `jdv` command keep their names in this release.
- **Sound.** The desktop's sound plays in the browser, in Chrome and Firefox. It works with the stock Xfce desktop's
  sound, tested with PipeWire's pulse server (`pipewire-pulse`) on a clean install and with PulseAudio. `--audio off`
  turns it off for the host.
  Known limitations: sound follows the picture by roughly 0.1 to 0.2 s; JollyDV's sync target isn't met yet. On a
  host that uses PipeWire, installing JollyDV also installs PulseAudio, through the Xfce desktop packages, so two
  sound servers are installed; JollyDV uses whichever answers. A fix is planned.
- **WebTransport, off by default.** `--webtransport on` adds a second transport over UDP 8443 for Chrome and
  Firefox. Safari stays on WebSocket, and the page falls back to WebSocket when UDP is blocked.
  Its security review isn't done yet: turn it on only for testing. Known limitations: on lossy links it is slower
  than WebSocket at the 95th percentile, and on very lossy links (about 200 ms with 3% loss) it may not start a
  picture at all. Use WebSocket, the default.
- **A file-transfer quota per session**, set with `--file-quota-transfers` and `--file-quota-gib`. A refused
  transfer says when to try again, and the host always keeps its last 1 GiB of disk free.
- **A sign-in belongs to the account's name and its uid**, so an account re-created with the same name can't reach
  the old account's desktop.
- The web client's own text says JollyDV.

### Windows Server (preview)

A preview of a Windows host: one browser at a time attaches to the machine's console. Read "JollyDV for Windows"
in [docs/INSTALL.md](docs/INSTALL.md) before you install it.

- **Unsigned.** The zip, `jollydv_0.2.0-beta.1_windows-x64-preview.zip`, carries no signature. Check it against
  `SHA256SUMS` from the release. Windows and PowerShell warn about unsigned code, and execution policies of
  Restricted or AllSigned refuse the installer.
- **Windows Server 2025 with Desktop Experience, x64, is the only supported host.** The installer stops on Server
  Core and on older builds. Windows 11 (24H2 and later) is not known to be broken, but it is untested; Smart App
  Control blocks unsigned code there.
- **Chrome.** A Windows host is tested in Chrome; Edge (Chromium) is expected to work but not tested in this
  pre-release. The preview streams H.264 only, and JollyDV gives Firefox VP9, so Firefox can't show a Windows desktop.
  Safari is untested.
- **H.264 needs OpenH264.** Answer Yes to the installer's OpenH264 question (the default is No). Without it the
  host has no video codec and the browser shows no picture. Cisco's patent cover excludes paid use.
- **The logon, lock and UAC screens.** You sign in to JollyDV with a local account in the Administrators group,
  then to Windows through the streamed logon screen. The page sends Ctrl+Alt+Del. Lock screens and UAC prompts are
  shown and take input. Domain accounts are untested; Microsoft and Entra ID accounts are not supported; change an
  expired password outside JollyDV.
- **Lock on leave**, on by default: when the client leaves, the console is locked if it can then be unlocked
  through the stream. `--lock-on-leave off` turns it off. A client that leaves at the Ctrl+Alt+Del screen or with a
  UAC prompt up may leave the console unlocked.
- **The console's own resolution.** A host without a GPU runs at 800 x 600 unless you opt in to the virtual display
  driver, which the installer adds only on request and which means trusting its publisher's driver packages. The
  browser scales the picture; resizing the window doesn't resize the desktop.
- **Text clipboard and file transfer** work. There is no sound and no WebTransport on a Windows host, no text input
  method (IME) path, and one connection at a time: a new one takes over.
- **A restart or an upgrade of the service ends the session.**

## v0.1.0 (unreleased)

The first release: a self-hosted remote desktop for Ubuntu 24.04. The machine serves the browser client and
streams the desktop to it directly.

- **Install from a `.deb`.** One package on Ubuntu 24.04 (amd64) installs the server, the desktop (Xorg and XFCE)
  and a systemd service. See [docs/INSTALL.md](docs/INSTALL.md).
- **Sign in with a system account.** The first sign-in starts the user's desktop. Each user has one desktop, and
  a second sign-in by the same user takes it over.
- **Chrome and Firefox.** The browser picks the video codec by a real test decode: H.264 when it works, VP9
  otherwise. Safari is untested in this release.
- **Optional H.264 through OpenH264.** The package never bundles it. If the administrator says yes at install,
  the package fetches Cisco's prebuilt binary and checks its hash. Without it, browsers get VP9.
- **A real login session for each desktop.** Apps that need one, such as Ubuntu's Firefox (a snap), start in a JollyDV
  desktop, and logging out of XFCE ends the JollyDV session.
- **Resize.** Resizing the browser window resizes the desktop.
- **Copy and paste of text** in both directions.
- **Reconnect.** When the link drops, the page says so, retries and resumes the same desktop.
- **File transfer** in both directions, through a shared folder in the user's home.
- **Your own certificate.** jdvd makes a self-signed certificate on first start, and browsers warn about it. A
  certificate for the machine's DNS name replaces it with two flags.
- **Administration with the `jdv` command.** `jdv status`, `jdv session list` and `jdv session close <id>` work over a
  root-only control socket.
- **Source for the running server** at `/source`.

Known limitations are listed in [docs/INSTALL.md](docs/INSTALL.md): sign-in with local system accounts only,
XFCE only, and a restart or upgrade of jdvd ends every session.

## Roadmap

What comes next is in [ROADMAP.md](ROADMAP.md).
