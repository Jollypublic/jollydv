# ADR-001: JollyDV architecture

Status: **accepted (6 Nov 2026)**, with the conditions recorded under each decision, and amended six times:
A1 (12 Nov 2026: Linux login sessions), A2 (14 Nov 2026: the Windows host), A3 (16 Nov 2026: a session belongs to
the account's name), A4 (16 Nov 2026: WebTransport over streams), A5 (16 Nov 2026: audio is core channel 7) and A6
(6 Dec 2026: who signs in, trusted sources and listening).
Sources: the project's own design and public specs only: RFC 6455, RFC 8949 (CBOR), RFC 8610 (CDDL), W3C WebCodecs
and WebTransport. Nothing here comes from a proprietary product's internals.

## Context

The shape is given: a privileged daemon `jdvd`, a per-session `jdv-agent`, a Rust server, a TypeScript browser
client, WebSocket first and WebTransport later behind one `Transport` trait, codecs negotiated by a real test
decode, Linux first and the Windows console session after it. This ADR fixes the boundaries between
the parts so per-crate specs can be written.

## Decisions

1. **Processes and privilege.**
   - **`jdvd`**, one per host, runs as root or SYSTEM. It owns the listeners, TLS, authentication (PAM or
     `LogonUserW`), the session lifecycle and policy, and the web bundle.
   - **`jdv-agent`**, one per session, runs in the user's session: unprivileged on Linux, SYSTEM in the console
     session on Windows. It owns capture, encode, input injection and clipboard.
   - They talk over a local channel that **jdvd creates and hands to the agent at spawn**: a pre-connected
     socketpair on Linux, an inherited pipe handle on Windows. There is never a listening path. On Linux the agent
     runs as the user, so `SO_PEERCRED` couldn't tell it apart from the user's other processes. On Linux the
     socketpair end reaches the agent through the session's worker, which passes it on unread (A1).
   - That channel is the privilege boundary. **jdvd treats everything from the agent as untrusted**, and forwards
     only messages it has validated and **re-encoded**, never a client's raw bytes.

2. **Media path: through `jdvd`.**
   - The agent sends encoded frames to `jdvd` over the local channel. `jdvd` frames them and writes them to the
     client's transport. TLS and the network socket live only in `jdvd`.
   - **The agent owns the encoder's rate controller and the drop-to-keyframe logic.** `jdvd` relays `frame_ack`
     and a backpressure signal to the agent. It never holds more than **one unsent frame per client per channel**,
     so a slow client makes the agent adapt rather than letting `jdvd` queue.
   - The extra hop is **measured in the first end-to-end prototype**. If it costs anything, the escape hatch is a
     shared-memory ring: `memfd` plus fd passing on Linux, a file mapping on Windows.
   - **`jdv-transport` is a dependency of `jdvd` only**, never of `jdv-agent`.

3. **One WebSocket, several channels.**
   - Each client gets one WebSocket, multiplexed by channel ID:

     | ID | Channel |
     |---|---|
     | 0 | `control` (reliable, ordered) |
     | 1 | `video` |
     | 2 | `tiles` (the lossless overlay) |
     | 3 | `input` |
     | 4 | `clipboard` |
     | 5 | `file` |
     | 6 | `metadata`: reserved for issue #80, unspecified |
     | 7–15 | reserved for core use |
     | 16–255 | extension channels |

   - **On TCP this gives per-channel queues and prioritisation, not isolation:**
     - a per-client priority scheduler in `jdvd`, with video ≥ control > bulk;
     - bulk (clipboard, file) is sent in chunks of **≤ 32 KB**, and only when nothing higher is pending;
     - `TCP_NOTSENT_LOWAT` on Linux keeps the kernel queue short; on Windows the rule of §2 does (A2);
     - the client paces its uploads on `WebSocket.bufferedAmount`.
   - **Stream-level isolation comes with WebTransport,** where channels map to separate streams and video goes in
     datagrams. The `Transport` trait hides the mapping. (Narrowed for v0.2.0 by A4: one live stream, a stream per
     bulk channel, no datagrams.)

4. **Encoding: CBOR.**
   - Every message has a fixed 8-byte header: channel, type, flags and length.
   - Hot-path bodies (video, tiles, input) use fixed binary layouts.
   - Control, clipboard, file and extension bodies are **CBOR maps with string keys** in v0. Every one of those
     schemas is written in **CDDL (RFC 8610)** in `spec/protocol.md`.
   - **Two deliberate exceptions on the control channel**, both fixed binary:
     - `auth`: no CBOR decoder is reachable before authentication.
     - `frame_ack`: the hot path.

     This narrows the condition this decision was accepted with, "CDDL for every control schema", for those two
     messages.
   - **Shared golden test vectors** are validated against the CDDL and decoded by both the Rust implementation
     (`ciborium`) and the TypeScript one, in CI.
   - Each channel has a **maximum body length per direction**. The WebSocket library's own size limit is set to
     match (64 bytes before authentication), so nothing larger is ever buffered.
   - A strict **CBOR decoding profile** applies: definite lengths, no tags, duplicate keys rejected, and caps on
     depth, item counts and string lengths (`spec/protocol.md` §4).

5. **Extensibility (issue #80).**
   - A message-type registry with reserved ranges. After authentication, unknown types within a known channel are skipped, not fatal, subject to the skip rate cap.
   - Per-extension IDs and versions negotiated in `hello`. An extension's messages are sent only when both sides
     opt in.
   - A reserved, unspecified range and channel for **desktop and element metadata**: the window and element tree,
     with roles, names and bounding boxes, as snapshots and deltas. It's for later agent use, opt-in per session and
     policy-gated, collected in `jdv-agent`.

6. **Timing and coordinates.**
   - Every frame carries `frame_seq` (u64), a capture timestamp (server monotonic µs) and `monitor_id`.
   - `clock_sync` request and response pairs estimate the offset and RTT.
   - Coordinates are per monitor, in physical pixels, with a scale factor per monitor sent in `layout`.
   - Input and later metadata use the same space.

7. **Authentication and tokens.**
   - The browser posts its credentials once over TLS to `jdvd`, which checks them with PAM or `LogonUserW`.
   - `jdvd` returns an **opaque 32-byte random token**, held server-side with **sliding expiry**. The issuer and
     the verifier are the same process on one host, so signed claims add nothing in v0.1. Signed tokens come back
     with the v0.2 broker.
   - jdvd stores only a hash of the token and compares it in constant time. Expiry slides, with an absolute maximum
     lifetime.
   - `/sign-in` and the WebSocket upgrade check `Origin`, and `/sign-in` is rate-limited from the first build. On
     Windows `jdvd` also keeps a per-account failure budget, and every attach re-checks the account (A2). On Linux
     only an allowed group signs in, a failure budget applies, and every attach re-checks membership (A6).
   - The token is sent in **the first and only message accepted before authentication**: a fixed 32-byte binary
     `auth`, so no CBOR decoder is reachable before it. **Nothing is negotiated before authentication succeeds.** It
     is never sent in a URL. There's an auth timeout, and a cap on unauthenticated connections.

8. **Users and connections.**
   - **One owner per session.** The token's server-side record and `session_select` carry a **`role`** from day one:
     `owner` now, `viewer` later.
   - The **session owner** is an identity fixed when the session is created. The **active connection** is separate,
     and there's one at a time.
   - A new owner connection for the same user and session **supersedes** the old one, which receives `bye` with a
     reason.
   - `session_select` is authorised: the session's owner must be the token's user, and the requested role can't
     exceed the token record's role.

9. **Session model.**
   - Linux: one **virtual session per user**. Plan on **Xorg-dummy**, because live resize needs RandR;
     Xvfb is fine for the first prototype. Each one is a **systemd-logind login session** (A1).
   - Windows: the console session, whichever Windows session holds the console at the time (A2).
   - In v0.1.0 every session just has a **`kind`** (`virtual` or `console`). Linux console capture moves to the
     v0.2 roadmap.

10. **Flow control.** The client acks `frame_seq`. The agent's rate controller adapts bitrate and frame rate from
    the acks and from `jdvd`'s backpressure signal. On sustained backlog it drops to the next keyframe rather than
    queueing.

## Consequences

- **`jdv-proto`** defines the header, the registry, per-channel length limits, the CDDL-described CBOR schemas, the
  fixed media layouts and the golden vectors. `web/` implements the same in TypeScript, and CI checks both against
  the vectors.
- **The local channel** between `jdvd` and `jdv-agent` is a security boundary, so it gets fuzzing and a security review.
- **WebTransport** is a new `Transport` impl and a channel mapping (A4; `spec/protocol.md` §1). The message format
  doesn't change.

## Amendments

### A1. Every Linux session is a systemd-logind login session (12 Nov 2026)

From v0.1.0 a Linux session is a real login session. It changes §1
(how the agent's channel reaches it) and §9 (what a Linux session is); the rest stands.
`spec/local-channel.md` §1.1 holds the worker's contract.

**Why.** Until A1 a Linux session was `dbus-run-session -- xfce4-session` with a private `XDG_RUNTIME_DIR` under
`/run/jdv/<id>/runtime`, in a cgroup inside `jdvd.service`, and `/etc/pam.d/jdv` had no session stack. With no logind
session there is no user manager (`systemd --user`) and no user bus, so a snap application, Ubuntu 24.04's Firefox
among them, can't create its scope and doesn't start (#893). polkit, gvfs, keyrings and notifications find no session.
And jdvd watched only the agent, so an XFCE logout left a JollyDV session with no desktop.

**Decision.**
1. **A per-session worker opens the PAM session.** For each session jdvd spawns `jdv-session-worker`, a root binary
   of jdv-platform-linux installed beside jdvd. Before it starts any session program it runs, in one PAM transaction
   of service `jdv` for the session's user: `pam_acct_mgmt` (the account may have changed since sign-in),
   `pam_setcred(PAM_ESTABLISH_CRED)`, then `pam_open_session`. It keeps the handle for the session's life, and on
   every end it is alive for it stops the session's programs and then runs `pam_close_session`,
   `pam_setcred(PAM_DELETE_CRED)` and `pam_end`. jdvd never opens a PAM session itself: `pam_systemd` moves its
   caller into the new session's scope, and `pam_loginuid`, `pam_limits` and `pam_keyinit` change the caller's own
   loginuid, limits and keyring. None of that may happen to the daemon that serves every user, and jdvd is
   multithreaded, so it can't do it in a forked child either.
2. **A remote, seatless x11 user session.** The worker sets `PAM_RHOST` to the creating client's address and the
   PAM environment `XDG_SESSION_TYPE=x11`, `XDG_SESSION_CLASS=user` and `XDG_SESSION_DESKTOP=xfce`. `XDG_SEAT`,
   `XDG_VTNR` and `PAM_TTY` stay unset. logind reports `Remote=yes`, so polkit applies its rules for remote sessions,
   never the ones for a local active session (which would let a remote user, for one, reboot the host).
3. **The PAM stack** (`/etc/pam.d/jdv`): `account` gains `pam_nologin`; `session` is `pam_limits`, `pam_env` (system
   files only, `user_readenv=0`), `pam_keyinit force revoke` (optional), `pam_loginuid`, `pam_unix` and `pam_systemd`,
   all required except `pam_keyinit`. A host without logind fails closed: the worker checks that it sits in
   `session-<XDG_SESSION_ID>.scope` after `pam_open_session` and starts nothing otherwise.
4. **Containment is the logind scope.** Xorg, the desktop and the agent are the worker's children, so they live in
   its scope. The per-session cgroup under `jdvd.service` is no longer used (its code and the unit's `Delegate=yes` are
   removed after v0.1.0). Ending a
   session: the worker stops its programs and closes the PAM session; once it has exited, jdvd runs `loginctl
   kill-session --signal=SIGKILL` and `loginctl terminate-session` on it, which a `setsid` can't escape either. JollyDV
   doesn't rely on logind's `KillUserProcesses` and never enables lingering, so neither setting changes a JollyDV end.
5. **The worker supervises the session, and jdvd supervises the worker.** The worker waits on pidfds of Xorg, the
   desktop and the agent, on its control pipe from jdvd and on SIGTERM, SIGHUP and SIGINT, and reports the first end
   on its status pipe. jdvd learns every end from the worker (its `ended` line, or the pipe closing if the worker
   dies); the agent's stderr is drained for logs only. EOF on the control pipe, because jdvd stopped, restarted or
   crashed, ends the session, so a session never outlives its jdvd.
6. **`XDG_RUNTIME_DIR` is `/run/user/<uid>`**, from `pam_systemd`, and `/run/jdv/<id>/runtime` is no longer used. The X cookie and
   `xorg.log` stay in `/run/jdv/<id>/` (root-made, user-owned, 0600, in a 0711 directory), so root never writes into a
   directory the user owns. The local channel stays a socketpair, never a path.
7. **The session bus is the user bus** of the user manager (`dbus-user-session`), not `dbus-run-session`. The desktop
   starts as `/etc/X11/Xsession /usr/bin/xfce4-session` (Debian's `Xsession(5)`), which exports `DISPLAY` and
   `XAUTHORITY` to the user manager for bus activation and adds the snap paths, as a display manager's session does.
8. **The desktop's exit ends the JollyDV session.** An XFCE logout, or logind terminating the session, ends it: the
   attached client gets `bye ended`, its token is revoked, and the page shows its end card (`spec/protocol.md` §3
   step 5). `jdv session close` ends a session the same way.
9. **One JollyDV session per user stays (§9).** `/run/user/<uid>`, the user manager and the user bus are the user's, so
   the user's other logins (SSH, a local desktop) share them. Linux multi-session (v0.2) inherits this: two JollyDV
   desktops of one user would share one bus and one activation environment.

**Rejected.** jdvd calling `pam_open_session` itself (item 1). The desktop as a `systemd-run --user` unit: it needs a
logind session and a user manager first, and logind would no longer see the desktop as the session's. Keeping
`dbus-run-session` beside a logind session: snap and the user's services talk to the user bus, so two buses would
split the session.

**Prior art (design only; no code is copied):** GDM's per-session
`gdm-session-worker` and LightDM's session child, each of which opens the PAM session before it starts the session's
programs, holds the handle and closes it when they end; `pam_systemd(8)` and
`systemd-logind.service(8)` for the session's properties and for remote sessions; Debian's `Xsession(5)`; and
`systemd-run --user`, with which snap puts each app in a scope of its own, which is why snap needs a logind session
and a user manager.

**Consequences.**
- The worker is a new root binary. jdvd → worker is a new process boundary inside the trusted side (both root, both
  ours); the agent's channel is still the privilege boundary of §1, unchanged.
- The worker is forked from jdvd, so it still inherits `jdvd.service`'s namespaces: the package's rule (no
  `ProtectSystem`, `PrivateTmp` or `NoNewPrivileges` on the unit) stands, nor `CapabilityBoundingSet` or
  `SystemCallFilter`: the worker needs CAP_SYS_ADMIN (logind's CreateSession), CAP_AUDIT_CONTROL (pam_loginuid) and
  CAP_SETUID/SETGID.
- The package depends on `libpam-systemd`, `dbus-user-session` and `x11-common`.

### A2. The Windows host (14 Nov 2026)

These calls settle the open decisions for a first Windows host on Windows Server, and each rests on the findings given
beside it (PA-nn is a check of the Windows probe, `jdv-win-probe`, and NEW-n a check added to the probe's list). A2 changes §3, §7 and §9 **for a
Windows host only**, and confirms §1 for it; the Linux host is unchanged. `spec/protocol.md` §3 carries
the wire for decisions 2 and 3. The target is Windows Server 2025 with Desktop Experience.

**Gates.** A rule here that rests on an inference or an unverified finding is a direction, not a requirement, until
its gate passes; each names its gate and what happens if the gate fails. The Windows host's requirements follow
them. Three gates are checks on a test machine, added with these calls; they join the probe's checks beside
NEW-3:
- **NEW-4** (a test machine or the hosted runner, with PA-26 and PA-84): as SYSTEM in session 0, `NetUserModalsGet` (level
  3) prints the lockout threshold, window and duration: PASS when they equal what PA-26's method (`net accounts` and
  a security-policy export) prints on the same machine, run in the same job. For PA-84's staged accounts, an
  enabled, a disabled, a deleted and a removed-from-group account are told apart without a password, by the
  account's lookup by SID, its flags and the local group's member list read by SID: PASS when all four answers are
  right.
- **NEW-5** (a test machine, once the WebSocket path runs there): from a Linux client at the 2 Mbit profile, the age
  of the newest frame at the client (the client's own figure) is recorded with Windows' default send buffering and with a
  fixed send buffer, whose size the check sets and prints. PASS when both runs complete and print p50 and p95 of
  the frame age with the buffer size; the numbers are compared with the Linux host's under decision 1.
- **NEW-7** (a test machine, with the Windows host's skeleton): from `session_select` to the first frame at the
  client, with the agent started on attach, at the logon screen and signed in. PASS at 3 s or less in both.

**Decision.**
1. **§3 on Windows: the short queue is the application's rule.** `TCP_NOTSENT_LOWAT` is Linux's lever.
   Windows documents no equivalent and no per-socket congestion choice, and the nearest levers are unmeasured.
   On Windows v0.2.0 sets `TCP_NODELAY`, as on Linux, and relies on §2's rule (one unsent frame per client per
   channel) with §3's scheduler for a short queue. No Windows substitute for `TCP_NOTSENT_LOWAT` is built before a
   measurement asks for one. The listener sets `SO_EXCLUSIVEADDRUSE` before its bind, so no unprivileged local
   process can take the port with `SO_REUSEADDR`, and it retries the bind with back-off after a restart, which is
   that option's documented cost. It binds what the configuration says, as on Linux.
   - *Gate:* NEW-5. If the frame age at the 2 Mbit profile is worse than the Linux host's by more than the agreed
     tolerance, a fixed send buffer is set, and then the ideal-send-backlog query if that isn't enough.
2. **§7 on Windows: JollyDV's failures alone never reach the lockout threshold.** On a Windows host the rule
   that nobody can lock a user out (`spec/protocol.md` §3, the per-user limit) yields to this one, and `jdvd` owns a
   per-account failure budget.
   - Before each `LogonUserW` call `jdvd` checks a budget of the failures it has itself caused for that account.
     When the budget is spent it answers 429 with `Retry-After` and doesn't call Windows. The answer is the same for
     an account that exists and one that doesn't, because the budget is keyed on the name as typed, in its canonical
     form: the name forms of `spec/protocol.md` §3 step 1 that name one local account are one key.
   - The budget is the host's lockout threshold less one, counted over the host's observation window, both read from
     the host (`NetUserModalsGet`). Where the host has no threshold there is no budget, and protocol §3's limits stand
     alone. Where the policy can't be read, and for an account that isn't local, the budget is 2 failures in 15
     minutes.
   - The budget applies from the first attempt, before the per-user rule of 5 failures a minute. Its table is bounded
     and errs towards refusing.
   - The cost: an unauthenticated client can deny one named account JollyDV sign-in for a window at a time; the account
     itself stays unlocked, for RDP and the console. So the guide leads with restricting who can reach port 8443.
   - *Conditions added with these calls (14 Nov 2026):*
     - **How the window is counted.** How Windows counts failures over its window is unconfirmed. Two
       readings stand: a sliding window, where each failure stops counting a window after it happened; and a counter
       that clears only when a whole window passes with no failure. The budget uses the second, which refuses sooner:
       its count of JollyDV failures for a name clears only after a whole observation window with no JollyDV failure for it.
     - **What the budget guarantees.** JollyDV's failures alone never reach the threshold. It doesn't guarantee that JollyDV
       never locks an account: Windows also counts failures over RDP, file sharing and other channels, which the
       budget can't see, so when such failures already sit in the window a JollyDV failure can be the one that locks the
       account.
   - *Why:* ten failures fit in 10 to 12 s and three arrive before the per-user rule engages. Windows 11 locks at 10 by
     its documented default; Server 2025's default is undocumented (PA-26 is the check); and
     Microsoft's Server 2025 baseline locks at 3.
     A locked built-in Administrator loses every network logon, RDP included; a spent JollyDV budget loses only JollyDV. The
     figures (9 in 10 minutes by default, 2 in 15 under the baseline) are reached by reading the
     policy instead of assuming it; the fallback is the fixed budget below.
   - *Gate:* PA-26 (the image's values), PA-27 (a failed check counts towards lockout, and the console stays open) and
     NEW-4 (the policy read works from the service). That a failed `LogonUserW` counts towards lockout is an inference:
     if PA-27 shows that failed checks do not count, the budget is not built and protocol §3 stands
     unchanged on Windows. If NEW-4 fails, the fixed budget of 2 in 15 minutes is the only one, and the operator can
     configure it.
3. **§7 on Windows: every attach re-checks the token's account.** Membership is fixed when a Windows token
   is minted, so a 12 h JollyDV token would outlive a disabled account or a removal from the group; Linux re-checks the
   account at session start (A1, item 1), and a Windows attach has no such step (an inference). So on Windows
   every attach (`spec/protocol.md` §3 step 4) re-checks the account without the password: the account, by the SID
   recorded at sign-in, still exists, is enabled, and is still a member of the group. A failed re-check
   revokes the token and refuses the attach. In v0.2.0 the re-check covers local accounts, where a local user's
   membership of a local group is direct and a member-list read by SID is exact; the same read for a domain user
   needs a controller and resolves one nesting level, so for a domain account it is skipped and the guide
   says so. The 12 h maximum is unchanged.
   - *Gate:* NEW-4. If the lookups don't work from the service, v0.2.0 has no re-check and documents the gap, and that
     restarting the service revokes every token.
4. **§9 on Windows: one console session.** The console session is whichever Windows session holds the
   console terminal at the moment `jdvd` asks, never a remembered ID. The JollyDV session of kind `console` is one per
   host and outlives every Windows session behind it. "No console session" is a transient state that is retried.
   When the console's user connects by RDP, JollyDV shows what the console then shows, the logon screen; it doesn't
   follow that user into the RDP session.
   - *Why:* the session behind the console changes on an RDP takeover, on a fast user switch and
     at sign-out, so the live value is compared each time. Following the user
     would mean capturing a remote session, which the display model doesn't offer.
   - *Gate:* PA-33 (the ID across a sign-out, and how long "no console" lasts) and PA-36 (an RDP visit by the console
     user). They set the retry bound and the guide's wording.
5. **§9 on Windows: session-change events and supervision.**
   - **Events are wake-ups only.** After any session-change event, and on a slow poll, `jdvd` re-queries the console
     session and the agent's process. No decision rests on an event's content or order. *Why:* a logon is reported
     only if the service was fully loaded before it, and no ordering is documented.
   - **The agent runs only while a client is attached, or a lock is owed** (the lock on leave). `jdvd`
     starts it at attach, on `winsta0\default` of the session that holds the console at that moment, and stops it
     after the leave. If it exits while a client is attached, `jdvd` starts it again in the current console session
     and re-attaches the client with a new epoch. A console move doesn't count as a failure; other exits back off,
     and after the bound the client gets protocol §3's agent-failure reply. *Why:* this is an inference.
     Protocol §3 already pauses the agent while nothing is attached, and with no client there is
     nothing to capture; a SYSTEM process on the interactive desktop only while it is needed is closer to
     Microsoft's advice; and the missed-logon and stale-session cases go away when the session is looked up
     at attach.
   - *Gate:* PA-32 (the real event sequences), PA-34 (launching during a transition), PA-40 (an agent started on
     Default before logon) and NEW-7. If NEW-7 fails, the agent is started at boot and kept running, with the same
     re-query rule. If PA-40 fails, the agent is restarted at sign-in.
   - The restart path waits for the channel's Windows contract: how `frame_seq` and `tile_seq` carry across a
     restarted agent, and how `spec/local-channel.md` §1's exit rule (an agent that exits without `shutdown` ends
     the session) reads on Windows, are written in that file's Windows section (decision 6). Until
     then the restart path isn't built.
6. **§1 on Windows: the agent's channel.** §1 stands as written for a Windows host: two anonymous pipes,
   the agent's two ends inherited through the handle list, never a named endpoint. The agent's two handles, with its
   standard error's pipe, are the only inheritable handles in `jdvd`, for the length of one launch. The Windows
   section of `spec/local-channel.md` carries the rest of this decision.
   - *Assumption:* the handle list lets a handle reach a process in another session, which Microsoft's note says
     inheritance doesn't. Nothing in the code shows that it does, so this is an assumption to be tested, and PA-01
     is the test.
   - *Gate:* PA-01 (handles inherited from session 0 into the console session, on Default and on Winlogon), against
     Microsoft's note that handles can't be inherited across sessions.
     If PA-01 fails, the channel comes back as an ADR-001 amendment before the Windows host is built, choosing among
     the other pipe options.

**Deferred to after v0.2.0.** For the budget: a reserved share for a browser that has signed in to that account
before, so that an attacker can't spend all of it, and a policy read for domain accounts, whose policy sits at the
controller. A re-check for domain accounts, and a CLI command that revokes a user's tokens. Following a user's
session off the console, and fast user switching (Windows 11). Power events and Modern Standby, and a job with
completion-port notifications. The ideal-send-backlog query, and a dual-stack listener by default.

**Not decided here.**
- What `session_select` without a `session_id` key means on a Windows host: the Windows host's protocol change. (The
  wire for decision 5, that an agent exit is not by itself a session end on Windows, is recorded in `spec/protocol.md`
  §3 step 5, #1051.)
- For the budget: the `Retry-After` value; what happens at a host threshold of 1, where the budget is 0; how a domain
  account's `DOMAIN\user` and `user@<DNS domain>` forms count as one name; and whether a success clears the count.
- The retry bound for "no console session", the agent's back-off and its bound (PA-33, PA-34), and the
  frame-age tolerance for NEW-5.
- Anything about the Linux host.

**Consequences.**
- The Windows host carries these as requirements once their gates pass. Its supervisor state machine shrinks to "attached or
  not". The budget is one pure function, tested on Linux, and one policy read.
- The guide gains three lines: restrict who can reach port 8443; the re-check skips domain accounts; an RDP visit by
  the console's user shows the logon screen.

### A3. A session belongs to the account's name, not yet its uid (16 Nov 2026)

A sign-in token, its caps and its session belong to the passwd entry PAM checked: a name whose
entry doesn't look up to itself is refused. The uid isn't carried: the token holds the name, the session registry is
keyed by name, and the session's spawn looks the name up again.

**The residual (#1258).** An administrator deletes an account and creates another under the same name, with a new
uid. It needs an administrator's action, and it was there before that rule too. Two things can then happen:
- a token of the old account (up to 12 h) opens the new account's desktop;
- a session of the old account still live (after `userdel -f`, say) is selected by the new account's sign-in, which
  then gets the old uid's desktop.

**Decision:** documented now, fixed in v0.2.0. Until then the install guide (docs/INSTALL.md, "Re-creating an
account") says to restart jdvd after re-creating an account: a restart revokes every token and ends every session.
The v0.2.0 fix carries the uid from the token through the registry to the platform's session create, and refuses a
`select` whose uid differs from the account's at that moment or from the live session's. It is specified in
`spec/protocol.md` §3 step 4: the first refusal revokes the token with `error auth_failed`, the second is `error
forbidden`.

### A4. WebTransport over streams (16 Nov 2026)

The WebTransport decisions were accepted on 16 Nov 2026. `spec/protocol.md` §1 holds the mapping.

- **§3 is narrowed for v0.2.0.** "Stream-level isolation comes with WebTransport, where channels map to separate
  streams and video goes in datagrams" becomes: the live channels (0 to 3) share one stream, because they depend on
  one another's order (the layout barrier; tiles over video), and the bulk channels (4, 5) get a stream each per
  direction. There are no datagrams: the encoders produce a chain of delta frames with no loss
  tolerance, so a frame missing one datagram would cost a keyframe.
- **Consequences** loses "plus the datagram sub-header".
- **§7:** the token is presented the same way on a WebTransport session: the fixed 32-byte `auth` is the first
  message on the live stream, never in a URL, and nothing is negotiated before it succeeds; and the CONNECT checks `Origin` as the upgrade does.
- **§10 is unchanged:** the backpressure signal comes from the slots on both transports.
- **Scope:** a Linux host, behind `jdvd --webtransport`, off by default. A Windows host stays WebSocket only in
  v0.2.0.

### A5. Audio is core channel 7 (16 Nov 2026)

Audio went into v0.2.0 on 16 Nov 2026, with the amendments below. `spec/protocol.md` §1.1, §2,
§4 and §5 and `spec/local-channel.md` §2 and §3 hold the contract.

- Audio is core channel 7. It is media from the agent like video, bounded like every queue (§2), and scheduled
  after control and before tiles and bulk. On TCP that is prioritisation, not isolation (§3).
- On WebTransport it is a live channel (A4 as narrowed): it shares the live stream with channels 0 to 3, because
  its turn in the send order depends on video's and control's, and a loss on that stream delays it as it delays
  video; a stream of its own is a later, measured choice.
- The agent captures it inside the user's login session (A1) and never from another session.
- **§3's channel table** reads `7 | audio` and `8–15 | reserved for core use`.

### A6. Who signs in, trusted sources and listening (6 Dec 2026)

A host gains rules for who signs in, which networks it trusts and where it listens, so that it can be reached from
more than its own machine. `spec/protocol.md` §3 holds the contract. A6 changes §7. The allowed group and the
failure budget below are a Linux host's: a Windows host keeps A2's administrator rule and its own budget, which
applies to trusted sources too, and refuses `--allow-group` and `--allow-all-accounts`. Trusted sources and listening
apply to both hosts.

- **Who may sign in (Linux).** Only an account in an allowed group can sign in: `jdv-users` by default, which the
  package creates empty, or the groups the operator names (`--allow-group`); `--allow-all-accounts` lifts the rule. An
  account below the first ordinary uid is refused whatever its groups and flags, and root stays under `--allow-root`
  alone. A refused account takes the unknown-name path, so a refusal looks like a wrong password and PAM never sees the
  name. Membership is checked again at every attach, as the Windows host re-checks the account (A2).
- **A failure budget (Linux).** §7's "`/sign-in` is rate-limited" gains, on a Linux host, a budget of the failures `jdvd`
  sees from addresses outside the trusted sources: ten failures against a bucket of names, cleared only by an hour with
  none. A spent bucket answers 429 with `Retry-After` before PAM is called. Buckets are a keyed hash of the name as
  typed, lowercased, so the answer is the same for a name that exists and one that doesn't. An attempt in flight holds a
  reservation, so parallel attempts can't pass the budget together.
  - **What it costs.** From outside the trusted sources, ten wrong passwords lock a name out of `jdvd`, and only out of
    `jdvd`, an hour at a time, and anyone who knows the name can repeat it. It doesn't lock the account. That is the
    trade for bounding how fast a name can be guessed; `jdv sign-in reset` clears a bucket.
- **Trusted sources.** The operator can name trusted networks (`--trusted-source`). Their connections get a higher cap
  and are never evicted; they skip the per-source rates and, on a Linux host, the budget, and their failures don't count
  towards it. The per-user delay between attempts still applies to them. They exist so that a classroom or office behind
  one address isn't throttled as one client.
- **Listening.** `jdvd` listens on loopback unless the operator names the addresses (`--listen`), and refuses to serve
  beyond loopback on its built-in certificate unless told to (`--self-signed-ok`). Exposing a host is then two
  deliberate steps.
