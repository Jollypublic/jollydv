# Roadmap

What JollyDV's releases hold, and what may come after them. Nothing here is a promise or a date. What each
release changed is in the [changelog](CHANGELOG.md), and the rules a change follows are in
[CONTRIBUTING.md](CONTRIBUTING.md). To suggest something for this page, open an issue.

## Where it stands

`v0.3.0` is the current release. The release before it, v0.2.0, followed a security review of what it added: the
Windows host's service and agent, WebTransport, sound and the clipboard. Releases are tagged on the `main` branch, and pre-releases on `develop`.

## v0.2.0

On a Linux host (Ubuntu 24.04, amd64):

- the `jollydv` package, with a transitional `jdv` package that upgrades an older install;
- the desktop's sound, played in the browser;
- WebTransport beside WebSocket in a build from source, off by default and for testing only: the packages are made
  without it;
- a file-transfer quota per session;
- sign-ins bound to the account's name and its uid.

On a Windows Server 2025 host, as a preview:

- one browser at a time attached to the machine's console, the logon and lock screens and UAC prompts included;
- Ctrl+Alt+Del from the page, and lock on leave;
- text clipboard and file transfer;
- H.264 only, through OpenH264, tested in Chrome, and unsigned, with published checksums.

## v0.3.0

This release. It renames what an operator sees and adds a protocol version check; both are under "Upgrading" in
the [changelog](CHANGELOG.md).

## After v0.3.0

- A signed Windows build.
- Sound kept in step with the picture, and no second sound server installed on a host that uses PipeWire.
- A text input path for input methods (IME), phones and tablets, with Safari on macOS and iOS.
- A signed apt repository, for automatic updates.
- The binaries, paths, service and command renamed `jollydv`, the old names kept for one release (this may wait for
  a later release). The transitional `jdv` package ships in v0.3.0 too and goes in a later release.

## After that, in no fixed order

- **The Windows host beyond the preview:** sound; VP9, so Firefox can show a Windows desktop; WebTransport; resizing
  the desktop with the browser window; more than one monitor; an MSI package; and domain accounts, tested and
  supported.
- **Multiple monitors** on Linux, through the dummy display driver.
- **Several desktops per Linux user** (multi-session), and capture of the physical console.
- **WebTransport by default**, and a native desktop client built on QUIC.
- **Image clipboard** and **microphone** on Linux.
- **A broker or gateway**, and **OIDC** sign-in.
- **A built-in ACME client**, so the certificate renews itself.
- **A test run on Windows Server 2022.**

## Bigger changes under consideration

- **Sessions that outlive `jdvd`:** each session in its own systemd scope with a PAM session opened, and `jdvd`
  finding its agents again after a restart. Upgrades would stop ending desktops, and directory accounts could work.
- **A low-privilege network process:** TLS, HTTP and protocol parsing would move out of the process that runs as root on
  Linux and as SYSTEM on Windows.

## Out of scope for now

Wayland, GPU encoding, USB redirection, smart cards, printing, webcams, gamepads and a macOS host.
