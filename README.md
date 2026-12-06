# JollyDV

JollyDV is a self-hosted remote desktop. You install it on an Ubuntu machine or cloud VM, or as a preview on Windows
Server 2025. That machine serves the web client and streams the desktop straight to your browser, with no server in
the middle.

This is the `v0.2.0-rc.1` pre-release: it is not yet ready for production use, and `v0.2.0` follows the security
reviews.

JollyDV is free software under the Apache-2.0 licence. The running server names its own source at `/source`.

## What v0.2.0 does

- Runs on an Ubuntu 24.04 host (amd64) with Xorg and XFCE, each desktop in its own login session.
- Signs users in with their system accounts.
- Plays the desktop's sound in the browser.
- Copies and pastes text, both ways, and moves files both ways.
- Reconnects to the same desktop after a dropped link.
- Resizes the desktop with the browser window.
- Has WebTransport beside WebSocket in its source, for testing only in this release: the packages are built without
  it.
- **Windows Server 2025 (preview):** streams the machine's console to Chrome (Edge is expected to work, untested),
  including the logon and lock screens and UAC prompts. It is unsigned, H.264 only and has no sound. See "JollyDV for
  Windows" in the [install guide](docs/INSTALL.md).

## Quick start

On an Ubuntu 24.04 amd64 machine, with `jollydv_<version>_amd64.deb` downloaded:

```sh
sudo apt install ./jollydv_<version>_amd64.deb
systemctl status jdvd
sudo jdv status
```

After the install `jdvd` serves that machine only, and only members of the group `jdv-users` may sign in. To let
your users in, follow "Putting JollyDV on a network" in the [install guide](docs/INSTALL.md), in order: a certificate
their browsers verify, where to listen, their networks if many share one address, the users in `jdv-users`, and a
firewall that admits port 8443 from their networks only. For a first try on a closed network, with the self-signed
certificate:

```sh
sudo usermod -aG jdv-users <user>
# in /etc/default/jdvd:
JDVD_OPTS="--listen 0.0.0.0:8443 --self-signed-ok"
```

Restart with `sudo systemctl restart jdvd`, then browse to `https://<host>:8443/` and sign in as that user.

## Browsers

| Browser | Status |
|---|---|
| Chrome | Supported. |
| Firefox | Supported over VP9. H.264 through WebCodecs is unreliable there (Mozilla bug 1918769). Firefox has no Keyboard Lock, so special keys go through the key menu. |
| Edge | Shares Chrome's engine. Not tested separately: expected to work against a Linux or a Windows host. |
| Safari (macOS and iOS) | Not tested. On the roadmap. |
| Firefox for Android | Not supported (no WebCodecs). |

A Windows host is tested in Chrome; Edge (Chromium) is expected to work but not tested in this pre-release. The
Windows preview streams H.264 only, which is unreliable in Firefox (above) and untested there.

## Certificates

A certificate for the machine's DNS name is the recommended setup. Get one from a certificate authority, for example
with certbot, and pass it to `jdvd` with `--tls-cert` and `--tls-key`.

If you give none, `jdvd` makes a self-signed certificate on its first start. It is the fallback. Browsers warn about
it until you set a real one, and `jdvd` serves it to other machines only with `--self-signed-ok`. It logs the
certificate's fingerprint, to compare with the one the browser shows. The [install guide](docs/INSTALL.md) has the
steps.

## OpenH264

JollyDV never bundles OpenH264. At install, and only if the administrator says yes, the package downloads Cisco's
prebuilt binary. Cisco's patent licence covers that binary. A copy built from source is not covered, and whoever
distributes one carries the royalty question. Without the binary, a Linux host sends VP9; a Windows host has no other
codec in this release, so it needs the binary.

OpenH264 Video Codec provided by Cisco Systems, Inc.

Two warnings:

1. Cisco's patent cover is limited to uses that earn no remuneration. If you are paid for the service JollyDV is part
   of, take advice, or leave the option off and use VP9.
2. Whoever bakes the binary into a machine image or a container image redistributes it, and loses Cisco's cover.
   Let each machine fetch it at install, as the package does.

## Known limitations

- Sign-in uses local system accounts only (PAM, `pam_unix`). There is no multi-factor sign-in. On Linux only members
  of the group `jdv-users` may sign in, and the package makes it empty when it doesn't exist.
- On Linux, ten failed sign-ins for a name from outside the trusted sources stop further attempts on it from outside
  for up to an hour. JollyDV itself never locks an account.
- One desktop per user, and XFCE only.
- Restarting or upgrading `jdvd` ends every session.
- The certificate is self-signed by default, so browsers warn until you set a real one.
- Serve other networks only as the install guide's "Putting JollyDV on a network" sets out, ending with a firewall
  that admits only the networks that need it.
- WebTransport's listener has had a security review, but the QUIC and HTTP/3 libraries under it have not been reviewed
  by this project, so the packages are made without it. Leave it off, its default, except for testing.
- The Windows host is a preview: unsigned, Windows Server 2025 with Desktop Experience only, one connection at a
  time, H.264 only, and no sound or WebTransport.

## Not in scope

Wayland and GPU encoding are not planned for now. Sound and VP9 on Windows, and a signed Windows build, are on the
[roadmap](ROADMAP.md).

## Documentation

- [Install guide](docs/INSTALL.md), for the administrator
- [User guide](docs/USER-GUIDE.md), for the user
- [Architecture](docs/ARCHITECTURE.md), for the contributor
- [Contributing](CONTRIBUTING.md)
- [Changelog](CHANGELOG.md), what each release changed
- [Roadmap](ROADMAP.md), what may come next
- [Security policy](SECURITY.md), and how to report a flaw
- [Branding the sign-in page](docs/branding.md)
- [The specification](spec/), with the wire protocol, the local channel, the Windows contract and the design decisions

## Contact

For questions about JollyDV, write to jdv@jolly.pub. Report bugs and feature requests in the issue tracker.
Report a security vulnerability privately, never by e-mail or in a public issue: see [SECURITY.md](SECURITY.md).

## Licence

JollyDV is licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).

Copyright (C) 2026 the JollyDV authors
