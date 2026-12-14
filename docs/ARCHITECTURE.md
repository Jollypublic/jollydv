# JollyDV architecture

This document is for contributors. It explains how JollyDV is put together, so you can find where
a change belongs. The decisions behind it are in [ADR-001](../spec/adr/ADR-001-architecture.md). The wire protocol is
in [spec/protocol.md](../spec/protocol.md), and the channel between the daemon and the agent is in
[spec/local-channel.md](../spec/local-channel.md). Where this document and those files differ, those files win.
The terms it uses, and the rules for new names, are in [NAMING.md](NAMING.md).

## The parts at a glance

```
Browser (web client)
   │  HTTPS and one WebSocket, over TLS on TCP 8443
   ▼
jdvd (root, one per host)  ◀── jdv CLI, over the root-only control socket
   │  local channel: a socketpair, one per session
   ▼
jdv-agent (the session user, one per session)
   │  X11
   ▼
Xorg (dummy driver) and XFCE, one desktop per user
```

## Processes and privilege

- **jdvd** runs as root, one per host, under `jdvd.service`. It is the only process with a network socket. It owns
  the listener, TLS, the web bundle, sign-in through PAM, the sessions and their policy, the idle timeout and the
  control socket. It also serves `/source`, which points at the running server's source code.
- **jdv-agent** runs once per session, as the session's user, with no privilege. It owns screen capture, video
  encoding, the lossless tiles, input injection, the clipboard bridge and file transfer in `~/jdv-files`. File I/O
  always runs as the user, never as root.
- **The desktop** is Xorg with its dummy video driver, so no monitor or GPU is needed, and XFCE on top. jdvd starts
  them for the session's user. One user has one desktop.
- **The `jdv` CLI** (`jdv status`, `jdv session list`, `jdv session close <id>`) talks to jdvd over a Unix socket at
  `/run/jdv/control.sock`. The socket is mode 0600 and owned by root, so only root can use it.

> Each session is a logind session, a systemd-logind session (ADR-001, amendment A1). jdvd starts
> a small root helper per session, `jdv-session-worker`, which opens the PAM session and then starts Xorg, the
> desktop and the agent inside the session's logind scope. jdvd itself never opens a PAM session.
> [spec/local-channel.md](../spec/local-channel.md) §1.1 gives the helper's contract.

## The local channel

jdvd and the agent talk over a pre-connected socketpair that jdvd creates when it starts the agent. There is never
a listening path, so no other process can connect to it. The agent gets its end as its standard input and output.

The channel is the privilege boundary. jdvd is root, but the agent runs as the user, who can replace it or attach a
debugger to it. So **jdvd treats every byte from the agent as untrusted**:

- It checks each message's header against the local channel's own closed table (`jdv_proto::local_channel`) before it reads
  or allocates the body.
- It decodes every CBOR body, checks it, and **re-encodes** it before passing it on, in both directions. It never
  forwards a client's or the agent's raw bytes, so the two sides can't read one message differently.
- Everything jdvd keeps because of the agent's messages has a fixed bound, and a broken rule ends the session.

The agent starts paused. Its first messages are `ready` (the codecs it can really encode) and `layout_report` (its
monitors). Each time a client attaches, jdvd sends `start` with a new epoch number and the chosen codec, and the
agent answers `started` before it sends any media. When no client is attached, jdvd sends `pause` and the agent
stops capturing.

## The media path

Video goes from the agent, through jdvd, to the browser:

1. The agent captures the screen (MIT-SHM grabs and XDamage regions), splits the damage into tiles and classifies
   them.
2. It encodes video with H.264 or VP9, and sends lossless tiles (zstd over raw pixels) to refine areas that stop
   changing, such as text.
3. jdvd checks each frame and tile against the latest layout, frames it, and writes it to the client's transport.
4. The browser decodes video with WebCodecs and draws it on a canvas, with the lossless tiles as an overlay above.

The agent owns the encoder's rate controller and its drop-to-keyframe logic. The browser acks each frame
(`frame_ack`), and jdvd relays the acks and a backpressure signal to the agent. jdvd holds at most one unsent frame
per monitor, so a slow client makes the agent lower its rate or skip to a keyframe, instead of jdvd queueing.

## Connection sequence and channels

1. **Sign-in.** The page posts the user name and password once, over HTTPS, to `/sign-in`. jdvd checks them with PAM
   and returns an opaque random token. It stores only a hash of the token. The token is never put in a URL or a
   cookie. Sign-in is rate-limited.
2. **Authentication.** The page opens one WebSocket. The first and only message accepted before authentication is
   `auth`, a fixed binary body holding the token, so no CBOR decoder is reachable before it. jdvd answers `auth_ok`.
3. **Negotiation.** The page sends `hello` with the codecs it can decode, and jdvd answers `welcome` with the codec
   it chose.
4. **Session.** The page sends `session_select`. jdvd checks that the session's owner is the token's user, creates
   the user's desktop if it isn't running yet, and sends `layout` with each monitor's size and codec. A newer
   connection by the same user takes over the session, and the older one gets `bye superseded`.

Every message has an 8-byte header: channel, type, flags and length. Each channel has a maximum body length per
direction, checked before anything is read. Control, clipboard and file bodies are CBOR maps with string keys,
described in CDDL. Video, tiles and input use fixed binary layouts.

| ID | Channel | Carries |
|---|---|---|
| 0 | `control` | sign-in, negotiation, layout, resize, `clock_sync`, stats, errors, `bye`, acks |
| 1 | `video` | encoded frames, server to client |
| 2 | `tiles` | lossless tiles, server to client |
| 3 | `input` | keys, pointer, wheel and touch, client to server |
| 4 | `clipboard` | text in both directions |
| 5 | `file` | file offers and chunks in both directions |
| 7 | `audio` | Opus packets, server to client |

Channel 6 is reserved for desktop metadata, channels 8 to 15 are reserved for core use, and channels 16 to 255 are
negotiated extensions. jdvd sends in this order: a layout; after each video message, one waiting control message and
then every queued audio message; video; the cursor; control; audio; tiles; and the bulk channels (clipboard and file)
only when nothing else is waiting. Audio is not held behind a layout, and each client's audio queue holds at most 10
messages: an eleventh drops the oldest.

## Codec choice

The browser runs a real test decode of each codec with WebCodecs and lists the ones that work, in its order of
preference: H.264 first, except on Firefox, which puts VP9 first. jdvd picks the first one the host can encode:

- **VP9** is always available on a Linux host, through the system's libvpx. A Windows host has no VP9 in v0.3.0: its
  preview is H.264 only.
- **H.264** is available only when Cisco's OpenH264 library is installed at `/usr/lib/jdv/libopenh264.so` and
  matches its pinned hash. JollyDV never bundles it. jdvd only checks the file; the agent loads it at run time.

With no codec in common, the connection ends with `error unsupported`.

## The transport

By default JollyDV uses one WebSocket over TLS on TCP port 8443, the same port that serves the page. On TCP the channels share
one stream, so jdvd gives each channel its own bounded queue and a priority, which is prioritisation, not isolation.
The `Transport` trait in `jdv-transport` hides the connection from the rest of jdvd. WebTransport over QUIC is a
second implementation of the same trait. It exists in a build with the Cargo feature `webtransport`, which the
packages and the release builds leave out, behind `--webtransport on` (off by default), on UDP port 8443: the live
stream carries the interactive channels, and separate bulk streams carry the bulk ones, so a slow transfer
does not hold up the live stream. The message format is the same, and the page falls back to
WebSocket when WebTransport is unavailable.

## Reconnect

A session outlives its connections, so a dropped link or a closed tab never loses work. The server sends a `clock_sync`
message every second. If the page hears nothing for about 3 seconds, it shows a reconnecting overlay and retries
with backoff (from half a second, doubling, up to 5 seconds), with the token it already holds. It repeats the
authentication, negotiation and session steps, and the same desktop comes back. Video resumes at the next
keyframe. "Sign out" (`bye sign_out`) revokes the token and detaches, and the desktop keeps running.

## Crate map

The Rust workspace is in `crates/`, and the web client is in `web/`.

| Path | What it is |
|---|---|
| `crates/jdvd` | The daemon: the listener and TLS (`server.rs`, `tls.rs`), the HTTP routes and sign-in (`sign_in.rs`, with `sign_in_rate_limit.rs` and `failure_budget.rs`), tokens (`tokens.rs`), the sessions (`sessions.rs`, `lifecycle.rs`), the relays between a client and its agent (`agent_relay.rs` and the other `*_relay.rs` files) and the control socket (`control_socket.rs`). Its platform code is in `linux/` and `windows/`. |
| `crates/jdv-agent` | The per-session agent: its loop (`agent_loop.rs`), capture and encode, the lossless tiles (`tile_router.rs`), bitrate control (`bitrate_control.rs`), input, and the bridges to the OS for sound, the clipboard and files (`audio_bridge.rs`, `clipboard_bridge.rs`, `file_bridge.rs`). Its platform code is in `linux/` and `windows/`. |
| `crates/jdv-proto` | The wire protocol and the local channel: the message header (`header.rs`), the message types and channels (`message_type.rs`, `channel.rs`, `registry.rs`), the CBOR profile and the bodies, the local channel (`local_channel.rs`), the control socket's messages (`control_socket.rs`), and the checks `jdvd` and the agent share (`rate_window.rs`, `line_throttle.rs`, `geometry.rs`, `closed_map.rs`). |
| `crates/jdv-clock` | The host's monotonic clock in microseconds: the `MonotonicClock` trait that a time source implements, the read of `CLOCK_MONOTONIC` on Unix, and a fake for tests. |
| `crates/jdv-transport` | The server's side of a connection: the `Transport` and `ServerConnection` traits, their WebSocket implementation (`ws.rs`) and, behind the Cargo feature `webtransport`, their WebTransport one (`wt.rs`), with the per-channel queues and video slots. |
| `crates/jdv-capture` | X11 screen capture with MIT-SHM and XDamage, PulseAudio sound capture, and on Windows the Desktop Duplication frame, damage and recovery logic. |
| `crates/jdv-codec` | The H.264 (OpenH264, loaded at run time) and VP9 (libvpx) encoders, the Opus audio encoder, the tile grid and the lossless tiles. |
| `crates/jdv-input` | Input injection through XTest, and on Windows through `SendInput` with scancodes, with the held-key and pointer state. |
| `crates/jdv-platform-linux` | Linux sessions (Xorg with the dummy driver, XFCE), PAM, per-session files, and the `.deb` package in `deb/`. |
| `crates/jdv-platform-win` | The Windows host's platform code, a preview in v0.3.0: the console session and its desktops, the secure desktop, the clipboard and the probe's checks. |
| `crates/jdv-platform-win-setup` | The Windows installer, `jdv-setup.exe`: its install, upgrade and uninstall steps, tested against a fake system. |
| `crates/jdv-win-probe` | The Windows probe: it prints what a SYSTEM process on a Windows host can see and do (session, capture and input checks). |
| `crates/jdv-cli` | The `jdv` command-line tool. |
| `third_party/openh264` | The `openh264` Rust wrapper crate (BSD-2-Clause), vendored with one change: setting the running encoder's bitrate in place. The OpenH264 library itself is never in the tree. |
| `third_party/vpx-encode` | An upstream VP9 encoder crate, vendored so its realtime settings can be added. |
| `web/` | The browser client in TypeScript, built with Vite and served by jdvd. |

`unsafe` code is allowed only in `jdv-capture`, `jdv-input`, the `jdv-platform-*` crates and `third_party/`. Every
other crate forbids it.

## Where the tests live

- **Unit tests** sit beside the code: in each Rust file's `tests` module, which moves to a sibling file (the tests of
  foo.rs go in foo/tests.rs) once it passes 300 lines, and in `web/src/*.test.ts` for the web client.
- **Integration tests** are in each crate's `tests/` directory. For example, `crates/jdv-agent/tests/` runs the real
  agent binary, and `crates/jdv-platform-linux/tests/` builds and checks the `.deb`.
- **Golden test vectors** for the protocol are in `crates/jdv-proto/tests/vectors/`. Both the Rust and the
  TypeScript code decode them.
- **Fuzz targets** for the protocol and the local channel are in `crates/jdv-proto/fuzz/`.
- **Behaviour tests**, which drive a real browser against a running server, are in `tests/behaviour/`.

The rules the tests hold the code to are in `spec/`. For example, reconnecting is in
[spec/protocol.md](../spec/protocol.md) §3 (resuming a dropped connection) and §4.2 (the dead-link timer and its
backoff), and file transfer is in §4.4.
