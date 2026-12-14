# jdvd ↔ jdv-agent local channel v0

Status: **v0**. It follows ADR-001 §1–§2 and reuses `spec/protocol.md` where it can.
Since ADR-001 A1 a Linux session
is a systemd-logind login session, and jdvd reaches the agent through the session worker of §1.1. The channel is a
**privilege boundary**: jdvd is root, while on Linux the agent runs as the session user, who can replace it or
attach a debugger to it. **jdvd treats every byte from the agent as hostile**, and everything jdvd keeps because of
an agent's (or a client's) messages has a fixed bound.

## 1. Spawn, startup and exit

- **Linux:** jdvd creates a socketpair (`UnixStream::pair()`) and hands one end, through the session worker (§1.1),
  to the agent as fds 0 and 1. In the agent's child, after the `dup2`s, the worker calls `close_range(3, ~0)`, so no
  other descriptor survives. That includes any that PAM or NSS modules opened without CLOEXEC.
  - fd 2 is a pipe that jdvd drains continuously. That pipe never blocks the agent.
  - At startup the agent moves the socket to a private fd and points fd 1 at fd 2, so a stray print can't corrupt
    the framing.
  - The worker never reads or writes either descriptor; it only passes them on. It sets fds 3 and 4 close-on-exec at
    startup and closes its copies once the agent is spawned.
- **Windows:** §1.2. There the agent runs as SYSTEM, so the threat model of the Linux bullet (an agent that the
  session's user controls) applies to Linux; jdvd validates a Windows agent's messages all the same (§2).
- **argv:** `jdv-agent --session <id> --display :<n>`. There are no codec, size or credential arguments.
- **Environment:** exactly `HOME`, `USER`, `LOGNAME`, `SHELL`, `PATH`, `LANG`, `DISPLAY`, `XAUTHORITY`,
  `XDG_RUNTIME_DIR`, and optionally `RUST_LOG`. `XDG_RUNTIME_DIR` is the login session's, `/run/user/<uid>`. The
  agent gets none of the PAM environment; the desktop does.
- **Containment:** every process of a session (Xorg, the desktop and the agent) is a descendant of its worker, so
  it lives in the login session's scope (`session-<n>.scope`). Ending a session (§1.1) kills that scope through
  logind (`loginctl kill-session --signal=SIGKILL`), which a terminal's `setsid` can't escape.
- **Startup:** the agent starts **paused**: it doesn't capture and sends no media.
  - Its first message is `ready`, and its second is `layout_report`. Both must arrive within 10 s of spawn, or the
    session ends with `error internal` to the client.
  - A `ready.protocol_version` that differs from jdvd's ends the session with a log line naming both versions.
- **Exit:** the agent exits when the channel closes, or 2 s after `shutdown`.
  - jdvd stops the session (§1.1) if the agent hasn't exited 5 s after `shutdown`, and at once on a violation (§2).
  - An agent that exits without `shutdown` ends the session, the same way a violation does. On Linux, an agent EOF
    while a client is attached waits up to 2 s for the worker's `ended` line first (§1.1), because logind signals
    every process of the scope at once.

### 1.1 The session worker (Linux; ADR-001 A1)

`jdv-session-worker` is jdvd's per-session root helper. It holds the session's PAM handle, starts the session's
programs inside the login session and reports how the session ended. jdvd spawns it as root, with an empty
environment and no other descriptors, from the directory of jdvd's own binary unless `--session-worker-path` says
otherwise.

- **argv:** `jdv-session-worker --session <id> --user <name> --uid <uid> --rhost <ip> --agent-path <path>
  --xkb-layout <layout> [--allow-root]`. `<uid>` is the decimal uid the token was issued for (from
  v0.2.0). `<id>` is the session's id, `[A-Za-z0-9_-]{1,64}`, and the session files are `/run/jdv/<id>/`; `<ip>` is the
  creating connection's peer address in its text form; `--allow-root` is passed only when jdvd has it.
  The worker exits with status 2, before opening PAM, unless its euid is 0, for any other argv, for a
  user whose passwd entry has uid 0 (the uid, never the name) without `--allow-root`, and for a user whose passwd
  entry's uid isn't `<uid>`.
- **Descriptors:** fd 0 is the read end of the control pipe, whose write end only jdvd holds; fd 1 is the write end
  of the status pipe; fd 2 is jdvd's stderr (log lines prefixed `jdv-session-worker[<id>]:`); fd 3 is the agent's
  end of the socketpair; fd 4 is the write end of the agent's stderr pipe. Every jdvd-side end is close-on-exec, so
  no worker holds another session's pipes.
- **Control, jdvd → worker:** nothing is ever written. EOF on fd 0 means stop: jdvd closed it, or jdvd is gone.
- **Status, worker → jdvd:** at most two lines of at most 128 bytes, ASCII, `\n`-terminated:
  - `opened <logind-id>` once the PAM session is open and the worker has checked that it sits in
    `session-<logind-id>.scope`; `<logind-id>` is `XDG_SESSION_ID`, `[A-Za-z0-9]{1,32}`. It must arrive within 30 s of
    the spawn, or jdvd kills the worker and the create fails.
  - `ended <reason>` when the session ends, `<reason>` being `desktop` (the desktop exited: an XFCE logout), `signal`
    (SIGTERM, SIGHUP or SIGINT, e.g. `loginctl terminate-session`), `xorg`, `agent`, `stop` (EOF on fd 0) or `error`
    (a launch step failed).
  - `ended error` may come first, when the PAM session or its scope check fails; the create then fails.
  - jdvd reads anything else, a third line, or the pipe's close without an `ended` line, as `error`.
- **Ends:** on `desktop` or `signal` the worker writes its line and then waits up to 5 s for EOF on fd 0 before it
  stops anything, so jdvd ends the session (and tells the client) before the agent's channel closes. On every other
  reason it stops at once, except `agent`: when the agent exits, the worker first waits up to 1 s, and if the desktop
  exits or a signal comes within it the reason is `desktop` or `signal` instead, because at an XFCE logout the agent
  can hit an X error and exit just before the desktop does. The 1 s ends well inside jdvd's 2 s wait after an agent
  EOF. jdvd closes fd 0 as soon as it sees that EOF, so EOF on fd 0 within the wait doesn't end it: the worker reads
  fd 0 after the pidfds in a `poll` round, remembers the EOF, and once the reason is known stops at once, without the
  5 s wait for an EOF that has already come. Xorg's exit within the wait gives `agent` at once, and a failed `poll`
  gives `error`, as it does at any other time. When logind signals the scope (`loginctl terminate-session`, shutdown),
  the agent, the desktop and the worker get SIGTERM together, so within one `poll` round the worker reads its signalfd
  before its pidfds, and the reason is `signal`. Stopping is: the agent, then the desktop, then Xorg, each killed and
  reaped; then `pam_close_session`, `pam_setcred(PAM_DELETE_CRED)`, `pam_end`; then `loginctl terminate-session
  <logind-id>`; then exit 0 (1 after `error`). jdvd waits up to 10 s for the worker to exit after closing fd 0, then
  kills it with SIGKILL and reaps it.
- **Sweep:** once the worker has exited, however it ended, jdvd runs `/usr/bin/loginctl kill-session
  --signal=SIGKILL -- <logind-id>` and then `/usr/bin/loginctl terminate-session -- <logind-id>`, each killed after
  5 s, and only then removes `/run/jdv/<id>/`. A session logind no longer knows (the worker's own
  `terminate-session` usually got there first) is logged, not an error; any sweep failure is logged and the end goes on.
- **What jdvd tells the client:** `desktop` and `signal` end the session as `jdv session close` does (`bye ended`,
  `spec/protocol.md` §3 step 5); `xorg`, `agent` and `error` as an agent failure does (`error internal`, then `bye
  shutdown`). When the agent's channel reaches EOF while a client is attached, jdvd waits up to 2 s for the
  worker's `ended` line before it chooses its reply: `desktop` or `signal` gives `bye ended`; any other line, the
  status pipe's close, or nothing within 2 s gives the agent-failure reply. Every other channel error (§2) is fatal
  at once.

### 1.2 A Windows host (ADR-001 A2)

Everything in this section is for a Windows host only; a Linux jdvd never sends the messages and keys it adds, and a
Linux agent never sends `capture_state`, `input_desktop` or `lock_result`. The rules that rest on a probe check stay
gated as ADR-001 A2 has them (the channel itself on PA-01; the restart on PA-32, PA-34, PA-40 and NEW-7), and the
secure desktop's on PA-11 (the desktops' names) and PA-37 (the lock, its wait and its confirmation).

- **The channel is two anonymous pipes**, one per direction. jdvd creates both, and a third for the agent's
  standard error ("Standard handles", below). The agent's three ends reach it through the launch's
  `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`, which names exactly those three handles;
  there is never a named endpoint. The three ends are the only inheritable handles in jdvd, inside one process-wide
  launch lock and for the length of one `CreateProcessAsUserW` call, and jdvd starts no other process on Windows.
  jdvd closes its copies of the agent's ends as soon as the launch returns, so that the agent's exit shows
  as end-of-file on jdvd's read end.
- **Threads.** Anonymous pipes have no overlapped I/O, so each side serves its two ends with one blocking reader
  thread and one blocking writer thread. §2's framing and outcomes are unchanged, and so are its limits but for `start`, which the two
  bases take past 64 bytes: its limit is 128 on every host (§2). That limit is the one thing this section changes on a Linux host; it is
  harmless there, because `start` comes from jdvd, the trusted side, which never sends more than it did.
- **argv:** `jdv-agent.exe --read <handle> --write <handle> --openh264-path <absolute path> [--display-mode <W>x<H>]`, the handle values in
  decimal; jdvd's selftest alone adds `--selftest <name>` after them (`handles`, `channel` and the names of `jdvd selftest`'s checks),
  with which the agent prints its lines on its write end as text and exits without serving the channel; for `channel` it instead writes back the 16 bytes it reads from its read end, and exits. `uac` alone takes one more argument, the marker file's path; the driver launches it directly, as it does `secure`. A mode whose name has a hyphen or takes an argument (`clipboard-secure`, `uac <marker>`) can't be relayed by jdvd's selftest, whose launch plan takes lower-case letters only, so a later relay would rename it. There is no `--session` or `--display`: a Windows host has one session of kind `console`. The agent
  refuses to start when a handle argument is missing or is not a pipe. `--openh264-path` is jdvd's own
  `--openh264-path` value, the file whose SHA-256 jdvd's capability check pinned; a path that is not absolute on a
  local drive is "not present". There are no codec or credential arguments. The one size argument, `--display-mode`, is jdvd's own `--display-mode`
  value: the mode the agent sets when it makes the virtual display the console's only display;
  without it the agent never changes the display configuration.
- **Standard handles.** The agent's standard input and output are NULL; its standard error is the third pipe's
  write end, which jdvd drains on a thread of its own for the agent's whole life and logs as it does a Linux agent's
  fd 2: bounded, escaped, and its routine statistics at debug. Nothing may be written to the channel but §2's
  frames.
- **Environment and directory:** the allow-listed block jdvd builds, never the console user's, and the install
  directory.
- **Exit.** The agent exits when its read end reaches end-of-file, or 2 s after `shutdown`; before it exits it
  releases every key and button it holds, and then writes what it had queued for jdvd, for at most 1 s (a draft).
  jdvd terminates an agent that hasn't exited 5 s after `shutdown`, and at once on a violation
  (§2).
- **An agent exit is not by itself a session end** (protocol §3 step 5). The agent runs
  only while a client is attached: jdvd launches it at attach and sends `pause`, then `shutdown`, after the leave
  (with `lock` between the two when a lock is owed: "The order at a leave", below).
  The rule of §1, "an agent that exits without `shutdown` ends the session", reads on Windows: the session of kind
  `console` outlives its agents; an exit without `shutdown` while a client is attached makes jdvd launch a new
  agent in the console session of that moment and attach the client to it with a new `start` (a new epoch); an
  exit with no console session waits for one; and only when the restarts have failed for 30 s in a row, its bound,
  does the client get the agent-failure reply (`error internal`, then `bye shutdown`). A violation (§2) still ends that agent at once, and counts as a failed start: it backs off and counts towards
  that bound as a crash does. A new agent begins as any agent does: `ready`, then
  `layout_report`, before jdvd's `start`.
- **Sequence numbers across agents.** `frame_seq` and `tile_seq` are "strictly increasing for the session" (§3), and
  on Windows the session spans agents. So on a Windows host `start` carries two more keys, `frame_seq_base` and
  `tile_seq_base`: the highest `frame_seq` and `tile_seq` that passed jdvd's check from any agent of this session, whether jdvd then
  forwarded the frame or dropped it (§2), and 0 before the first. The agent numbers its frames and tiles from above them, and jdvd checks every frame and tile against them
  as it checks one against its predecessor: a `frame_seq` or `tile_seq` at or below its base is a violation (§2,
  Fatal). `relayed_frame_ack` and `tile_dropped` then need no translation. A `start` without the keys means bases of 0. A base of 2^64 − 1 leaves no number above it: jdvd then
  sends no `start` and ends the session as an agent failure.
- **`client_alive`** (0x7F0A, jdvd → agent, empty body). jdvd sends one for each `clock_sync` echo it receives from the
  attached client (protocol §4.2: once a second), at most one a second, and none while no agent runs. The agent
  counts it, `relayed_frame_ack` and each key event as proof that the client is there, and stops its key repeat when none has
  come for 3 s. Its body is empty; one with a body is refused by the agent's decoder, as any body over a type's shape is.
- **`capture_state`** (0x7F11, agent → jdvd, CBOR). The agent sends it on every change of its capture state and
  never repeats an unchanged one: `ok` while frames can be captured, or `waiting` with the reason.
  jdvd logs each change and its selftest reads the latest; it reaches the client only in `console_state`
  (protocol §4). At most 10 a second; over that the excess is dropped silently and counted,
  as §2's over-rate rows are. An unknown `state` or `reason`, a `reason` with `ok`, or `waiting` without one, is a
  body that doesn't decode (§2, Fatal). The agent's "never repeats" is for its whole life, not per epoch: `start`
  and `pause` reset nothing on either side, and jdvd keeps the latest for as long as that agent lives (and
  protocol §3 step 4 says what a new client then reads).
- **`input_desktop`** (0x7F13, agent → jdvd, CBOR). The name of the desktop that takes input, as
  the agent's follower read it from `OpenInputDesktop`.
  - **When.** One at the agent's first follower step that reads a name after each `started`, whatever the name, and
    one on each change of the name after that. A step whose read of the name fails reports nothing, so an empty
    name is never sent. An unchanged name is never repeated inside an epoch, and none is sent outside an open
    epoch, where the agent doesn't follow.
  - **Limits.** `name` is 1 to 56 bytes of UTF-8, which with its key is the 64 bytes of §2. A longer name is sent as
    its first 56 bytes, cut back to a character boundary: a cut name equals none of the followed names, so it is
    `other` either way. At most 30 a second: at that cap the agent holds back the latest name and
    sends it when the second has room, if it still differs from the last one it sent.
  - **jdvd's checks.** An empty name, one over 56 bytes, a `name` that isn't text, or any other key is a body that
    doesn't decode (§2, Fatal). One outside an open epoch (before the first `start`, after `pause`, or between
    `start` and its `started`) is dropped silently, as media there is, and takes no place in the rate.
  - **Over the rate is a drop, not a violation.** Past 30 in one of jdvd's one-second windows, the excess is
    dropped silently and counted, and jdvd holds the latest of it and takes it when the window opens: the rule §2
    gives `cursor`, whose bound this one borrows. The held name is forgotten at `pause` and at `start`. It is a
    drop, not a violation, because jdvd's windows aren't aligned with the agent's seconds, and
    messages that queued arrive together, so an agent inside its cap can put more than 30 in one window; every
    other over-rate rule of §2 drops, and none ends an agent that kept its own cap.
  - **What jdvd does with it.** It keeps the latest name it accepted from that agent, one name. It maps the name to
    a kind, compared case-sensitively: `Default`; `Winlogon`, the secure desktop; the
    screen-saver desktop; any other name, which is not followed. It logs each change with control characters
    replaced, and uses the kind for the attention sequence's outcome and for `console_state` (protocol §3
    step 4, §4). The name never reaches a client; only its kind does.
  - **The name is not a lock state.** On the machines probed (Server 2025) a locked console's input desktop was
    `Default` once the lock had settled, and `Winlogon` only in passing while Windows switched: it read `Winlogon`
    101 ms after the call. "Locked" means the
    session's lock flag. So a lock may arrive here as two changes, to `Winlogon` and
    back, or as none, when no follower step falls inside the switch. jdvd never reads `Winlogon` as locked or
    `Default` as unlocked: it asks for the session's flag.
- **`lock`** (0x7F0C, jdvd → agent, empty body). jdvd asks the agent to lock the console.
  - **When.** At most once per leave, only when jdvd finds a lock owed, after `pause` and before
    `shutdown`, and only to an agent whose `ready` and `layout_report` have arrived. It is never sent again for the
    same leave, whatever the answer.
  - **What the agent does.** It honours `lock` while paused, the state it is in at a leave. It calls
    `LockWorkStation` once, from a thread that stays on `Default`. If the input desktop isn't `Default` when `lock`
    arrives, the agent first looks again every 300 ms for at most 5 s (both drafts), then calls whatever the
    desktop. It answers with exactly one `lock_result`; `lock`s are answered in the
    order they came. Nothing else changes: capture and input stay as they were. jdvd sends `lock` only after
    `pause`, so the agent reads it paused; one that it reads in any other state (inside an open epoch, or before
    its first `start`) is honoured the same way, because when a lock is owed is jdvd's decision and jdvd is the
    trusted side. A `lock` with a body is refused by the agent's decoder, as any body over a type's shape is.
- **`lock_result`** (0x7F14, agent → jdvd, CBOR). The answer to one `lock`.
  - **Fields.** `initiated` is whether `LockWorkStation` returned nonzero. `code` is `GetLastError`'s value when it
    returned zero, present then and only then. `waited_ms` is how long the agent waited before the call,
    0 when it called at once. `waited_ms` and `code` are at most 2^32 − 1. No rate: one per `lock`.
  - **jdvd's checks.** `initiated: true` with a `code`, `initiated: false` without one, a number over 2^32 − 1, a
    key of the wrong type, or any other key is a body that doesn't decode (§2, Fatal). A `lock_result` beyond the
    `lock`s jdvd has sent that agent is Fatal too. It is accepted whether or not an epoch is open; one that arrives
    after the confirmation bound has passed is logged and changes nothing.
  - **`initiated` is not a lock.** Microsoft documents a nonzero return as "initiated" only. In the probe,
    `LockWorkStation` returned nonzero in every case run, the two that a `DisableLockWorkstation` policy stopped
    included. So jdvd
    takes `initiated: true` only as the start of the confirmation bound, and confirms a lock from the session's lock flag alone.
    `initiated: false` is "not confirmed" at once, with the code in the log.
- **The order at a leave** (ADR-001 A2 decision 5). `pause`; then, when a lock is owed, `lock`,
  after which jdvd waits until the session's lock flag reads locked or the confirmation bound has passed (5 s after
  `lock_result`, or 10 s after `lock` with no answer; both drafts); then `shutdown`. With no lock owed it is `pause`,
  then `shutdown`, as before. An attach that arrives during the wait is a normal attach to the same agent (`start`,
  a new epoch): no `shutdown` is sent, the `lock` already sent stands, and its `lock_result` is still accepted.

```cddl
; Windows host only. `start` is §3's map with two optional keys added.
start            = { epoch: uint, codec: codec, max_bitrate_bps: uint, max_fps: uint,
                     ? frame_seq_base: uint, ? tile_seq_base: uint, * tstr => any }
; client_alive has an empty body: no CBOR item at all
capture_state    = { state: "ok" } / { state: "waiting", reason: capture_reason }
capture_reason   = "other_desktop" / "access_denied" / "unsupported" / "session_disconnected" / "limit"
; lock has an empty body: no CBOR item at all. Both maps are closed.
input_desktop    = { name: tstr .size (1..56) }           ; .size counts bytes of UTF-8
lock_result      = { initiated: true, waited_ms: uint32 } / { initiated: false, waited_ms: uint32, code: uint32 }
uint32           = 0..4294967295
```

`codec` is protocol §4's. Golden vectors, in `crates/jdv-proto/tests/vectors/` with a JSON sidecar each, as the
control messages have: `local_start_bases` (epoch 3, `h264`, 20000000, 30, bases 4096 and 512; 85 bytes, its keys in the order
jdv-proto's encoder writes them: `epoch`, `codec`, `max_bitrate_bps`, `max_fps`, `frame_seq_base`, `tile_seq_base`),
`local_capture_state_ok` and `local_capture_state_waiting` (reason `other_desktop`). The two `capture_state`
vectors are `.hex` files, as the fixed bodies' are: their CBOR is all printable text, and the repository's
end-of-file hook appends a newline to such a `.cbor` file, which would make it invalid. `client_alive` has no body and
so no vector. jdv-proto has the encoders, the strict decoders and the tests that read these files; 0x7F09
stays unassigned, as jdv-proto's test of unknown local types uses it.

The secure desktop's vectors are `.hex` files too, each with its sidecar: `local_input_desktop` (name `Default`; 14 bytes),
`local_lock_result_initiated` (`initiated` true, `waited_ms` 0; 23 bytes) and `local_lock_result_refused`
(`initiated` false, `waited_ms` 5000, `code` 5; 31 bytes), their keys in the order jdv-proto's encoder writes them:
`initiated`, `waited_ms`, `code`. `lock` has no body and so no vector. jdv-proto has the encoders, the strict
decoders and the tests that read these files. The next free numbers are 0x7F0D (jdvd → agent) and 0x7F15 (agent →
jdvd).

## 2. Framing, validation and what happens to each message

- **Framing:** every message uses the 8-byte header of `spec/protocol.md` §1.
  - Relayed types keep their client-wire channel, type and body format, except where §3 says otherwise.
  - Local-only types are `0x7F00`–`0x7FFF` on channel 0. Their bodies are at most 64 bytes, except
    `layout_report` and `start`, whose limit is 128 bytes on a Linux host too (its worst case on a Windows host, with every number a
    full u64, is 116: §1.2), and they never reach a client. jdvd rejects them from clients (protocol §2).
- **Validation:** the local channel has **its own closed table**, `jdv_proto::local_channel`, one per direction. It
  never goes through the client-wire `Header::validate`, which would admit server-to-client types from the agent and
  skip unknown ones.
- **Order of checks:** jdvd checks the header before reading or allocating a body: the channel/type pair is in the
  agent → jdvd table, the flags match the type, and the length is within its limit. Then it decodes the body, then
  makes the semantic checks in §3. Geometry arithmetic is done in u32.
- **Body limits, agent → jdvd:**

  | Message | Limit |
  |---|---|
  | `video_frame` | 8 MiB |
  | `tile` | 1 MiB |
  | `audio` | 1293 |
  | `cursor` | 16384 + 256 |
  | clipboard | 32768 + 256 |
  | file (0x0500–0x0504) | 32768 + 256 |
  | `layout_report` | 4096 |
  | any other relayed CBOR body | 4096 |
  | every other local-only type | 64 |

- **Re-encoding:** jdvd decodes and re-encodes every CBOR body in both directions, and drops unknown keys from
  agent bodies. Codec and tile payloads pass through opaque, after their headers and fields are checked.
- **What jdvd does with each agent message:**

  | Outcome | Cases |
  |---|---|
  | **Fatal** (ends the session: log, `shutdown`, kill, then the client gets `error internal` and `bye shutdown`) | Bad framing, type or flags. An over-limit length, or a body that doesn't decode. (On a Windows host a violation ends that agent, not the session, and counts as a failed start: §1.2.) Geometry out of range. A `frame_seq` or `tile_seq` that doesn't increase, checked on every frame and tile whether dropped or not. Any media before `ready` and `layout_report`. Within an open epoch, a `video_frame` whose codec isn't that epoch's. A `started` for an epoch jdvd never sent, or a second `started` for the open epoch. A second `ready`. A `clipboard_offer` from the agent with an odd id. A `file_offer` from the agent with an odd id. A `cursor` whose `rgba` size is wrong. Any other failed check in §3 for which neither this table nor §3 gives an outcome. An `audio` whose `audio_seq` doesn't increase, checked on every packet, dropped or not; an `audio` whose `codec` is not 1 or whose payload is 0 bytes; an `audio_state` over 2. On a Windows host, a `lock_result` beyond the `lock`s jdvd sent that agent (§1.2). |
  | **Dropped silently** | A `started` for an epoch older than the last `start`, or for one that `pause` ended. Media outside an open epoch: before the first `start`, after `pause`, or between `start` and its `started`. Within an open epoch, each monitor's frames until its first keyframe of that epoch. A `tile` whose `frame_seq` jdvd dropped, or is older than the last 256 frames received (jdvd keeps a sent/dropped bit for each of those). A `clipboard_request` from the agent that doesn't name the client's live offer, or `clipboard_data` from the agent that doesn't name the agent's own live offer (protocol §4.3). Clipboard messages for a replaced or finished transfer, or whose client has detached. A `cursor` or `layout_report` over its rate (§3), keeping the latest, which is sent when the window opens. A file message naming no live offer or transfer of the current attach, and an agent `file_offer` before `started` of the current epoch (protocol §4.4). An `audio` outside an open epoch, or while the attach's audio is off or the host's switch (`jdvd --audio`) is off. `audio` beyond 100 messages in a second (twice the nominal 50), counted, with at most one log line a minute per session. `audio_state` beyond 10 in a second; jdvd keeps only the latest `audio_state` it accepted. Every clipboard message while `jdvd --clipboard off`. An `input_desktop` outside an open epoch, or over its rate, keeping the latest, which jdvd takes when the window opens (§1.2). |
  | **Overflow, video** (one unsent slot per monitor, and at most 8 MiB of unsent video per client in total; this is ADR-001 §2's bound, per monitor) | The 8 MiB test applies to every frame, using the client's total after any replacement. An arriving keyframe that passes it replaces its monitor's unsent frame. A frame that fails it, or a non-keyframe that finds its slot full, is dropped, and so is every later non-keyframe on that monitor until a keyframe is accepted. jdvd sends the agent `local_keyframe_request` for that monitor at once, except after a dropped keyframe, whose request waits for the next `backpressure` drained. A deferred request counts as outstanding: later drops on that monitor send nothing, and it is sent at the next `backpressure` drained. `backpressure` is full from the first overflow on any monitor until every slot is empty, then drained. Any arriving keyframe for a monitor ends its outstanding `local_keyframe_request`, as does the next `start`. |
  | **Overflow, tiles** (a 1 MiB queue per client, protocol §1.1) | The tile is dropped, and the agent learns it through `tile_dropped`. jdvd holds one pending value outside the queue, the highest dropped `tile_seq`, and sends it when the queue to the agent has room, never dropping it. |
  | **Overflow, clipboard** (the client's 1 MiB bulk queue) | jdvd stops relaying that transfer, drops its remaining messages and logs it; the client sees an incomplete transfer, which the next offer replaces (protocol §4.3). jdvd paces clipboard by the bulk scheduler, so this happens only on a link slower than the agent's rate cap. |
  | **Cancelled, file** | Any other agent file message that breaks protocol §4.4 cancels that transfer with `file_cancel` to both sides. Over 200 file messages a second from the agent other than chunks and acks advancing ≥ 262144 bytes or to all the bytes sent are dropped and counted, with at most one log line a minute per session. |
  | **Overflow, file** (the client's 1 MiB bulk queue) | A file message the queue refuses cancels that transfer (`io`) both ways; a `file_cancel` the queue refuses waits in one pending slot per direction and is sent when there is room. With the window of protocol §4.4 kept, this doesn't happen. |

- **Latest-value slots:** `cursor` and `layout` each have one slot per client, outside the control queue's byte count. A new one replaces the unsent one, so a busy animated cursor can't fill the control queue.
- **`layout` is an ordering barrier:** media validated against a layout is sent only after that layout, or a later one that replaced it, has been written. Before writing a layout, jdvd drops any unsent media and tiles for monitors whose geometry differs from the layout they were validated against, and each such monitor waits for a keyframe (with a `local_keyframe_request`).
- **jdvd → agent queue:** bounded at 1 MiB. While it's full, jdvd stops reading from the client. If it stays full
  for 10 s, that's an agent failure (fatal).
- **Ack and transfer state:** jdvd tracks acks over a fixed window, the last 256 frames and the last 256 tiles it
  sent. Clipboard has at most one live offer per direction (a new offer replaces the sender's previous one) and one
  transfer in flight per direction. File transfer has at most 64 live server offers and one transfer in flight per
  direction (protocol §4.4).
- **Agent stderr:** each session gets a log budget of 20 lines a second, a burst of 200 and 4 MiB an hour. The
  excess is drained and dropped, with one warning a minute on `jdv::agent`, `[<id>] N agent stderr lines
  suppressed`. Lines are capped at 1 KiB
  and logged to their own target (`jdv::agent`), with control characters and invalid UTF-8 escaped. That way a
  hostile agent can't flood root's log or hide jdvd's own audit lines. Lines starting `HOP `, `RATE ` or `AUDIO `
  (the latency trace and the once-a-second statistics, logged only at `JDV_LOG=debug`) have a budget of their own: 120 lines a second, a burst of 240 and 16 MiB an hour (two monitors at
  the 60 fps ceiling), counted with the suppressed lines when over it.

## 3. Messages

**Epochs:** jdvd sends the first `start` only after `ready` and `layout_report` have arrived. jdvd numbers each attach. `start` carries the new `epoch`, and the agent answers `started` with the
same `epoch` before any media of that epoch. Everything the agent sent between `start` and `started` is dropped
silently, because it belonged to the previous client. `pause` ends the epoch.

### jdvd → agent

| Type | Name | Body | Meaning |
|---|---|---|---|
| 0x7F01 | `start` | CBOR `{ "epoch": uint, "codec": codec, "max_bitrate_bps": uint, "max_fps": uint, * tstr => any }`; jdvd sends its config values, by default 10000000 and 30. On a Windows host also `"frame_seq_base": uint` and `"tile_seq_base": uint` (§1.2). On any host also `"files": bool`, optional: false means file transfer is off (`jdvd --file-transfer off`); absent is true | A client attached, or a superseding one did. The agent (re)creates its encoder with this codec, clears any backpressure, answers `started`, resumes capture and sends a keyframe for every monitor first; the agent opens (and creates) its storage folder only at a `start` whose `files` isn't false. |
| 0x7F02 | `pause` | empty | No client is attached. The agent stops capture and encoding until the next `start`. |
| 0x7F03 | `shutdown` | empty | The session is ending. |
| 0x7F00 | `backpressure` | `state` u8 (0 drained, 1 full) | The video slot of §2 filled or drained. |
| 0x7F04 | `local_keyframe_request` | `monitor_id` u16 | From the client (jdvd checks that the monitor is in the layout and converts it), or from jdvd itself. At most one is outstanding per monitor; jdvd coalesces the rest. |
| 0x7F05 | `relayed_frame_ack` | `frame_seq` u64, `client_decoded_us` u64, `jdvd_recv_us` u64 | A client `frame_ack`, relayed. `jdvd_recv_us` is the host's CLOCK_MONOTONIC when jdvd read the ack, so the agent can measure delay without mapping the client's clock. At most one per `frame_seq`, and only for frames jdvd sent in the current epoch. |
| 0x7F06 | `tile_dropped` | `tile_seq` u64 | Tiles after the previous `tile_dropped`, up to and including this `tile_seq`, may have been dropped (§2). The agent re-refines all of their regions. |
| 0x7F0A | `client_alive` | empty | Windows host only (§1.2): the attached client echoed a `clock_sync`. At most one a second. |
| 0x7F0B | `audio_on` | `on` u8 (0 or 1; any other value is ignored) | The attached client's wish for audio changed (its `audio_request`, protocol §4). Sent only on a change inside an open epoch, and only if `ready.audio` lists `opus`. Every `start` and `pause` sets the agent's audio off without a message. |
| 0x7F0C | `lock` | empty | Windows host only (§1.2): lock the console. At most one per leave, after `pause` and before `shutdown`; the agent calls `LockWorkStation` once and answers with one `lock_result`. |
| 0x0300–0x0304 | input | the fixed bodies of protocol §5 | Only after jdvd's validation. `touch` is validated, then dropped on Linux. |
| 0x0007 | `resize` | protocol CDDL | `monitor_id` must be in the layout, or the request is dropped. `w` and `h` are clamped to [64, the framebuffer maximum of §4] and rounded down to even. Limited to 1 a second: the latest is kept and sent when the window opens, so the end of a drag always arrives. |
| 0x0400–0x0402 | clipboard | protocol CDDL | Client → session, after the checks of protocol §4.1 and §4.3. `clipboard_data` keeps `paste` only on a client's chunk with `last: true` (protocol §4.3); the agent acts on it as §3.1 says. |
| 0x0500–0x0504 | file | protocol CDDL | Client → session, after the checks of protocol §4.1 and §4.4. |

### agent → jdvd

| Type | Name | Body | jdvd's checks |
|---|---|---|---|
| 0x7F07 | `ready` | CBOR `{ "protocol_version": uint, "codecs": [* codec], ? "audio" ^ => [* audio-codec], * tstr => any }` | The first message. `audio` (protocol §4's `audio-codec`) is the audio the agent can encode; absent means none. `codecs` is what the agent can really encode. If it doesn't include the codec that `welcome` chose from the host's capability (protocol §3), that connection gets `error unsupported`; the session keeps running. |
| 0x7F08 | `started` | CBOR `{ "epoch": uint, * tstr => any }` | Equals the last `start`'s epoch. |
| 0x7F10 | `layout_report` | CBOR `{ "monitors": [* { "id": uint, "w": uint, "h": uint, "scale": float, "x": int, "y": int }] }` | 1–16 monitors with unique ids ≤ 65535; `w` and `h` in 64..8192; `x` and `y` within ±32767; `scale` finite, in 0.5..4. Sent second at startup, and again before any frame or tile at a changed geometry. At most 10 a second. jdvd validates media against the latest report it received, adds each monitor's `codec`, and writes `layout` to the client before any media validated against it. |
| 0x7F11 | `capture_state` | CBOR `{ "state": "ok" }` or `{ "state": "waiting", "reason": tstr }` (§1.2's CDDL) | Windows host only (§1.2). A known state and reason. At most 10 a second. Logged; not forwarded. |
| 0x7F12 | `audio_state` | `state` u8 (0 no source, 1 capturing, 2 shed) | Sent after each `audio_on` 1 once the outcome is known, and on each change. A value over 2 is fatal. At most 10 a second; the excess is dropped. jdvd keeps the latest and reports it in `stats.audio` (protocol §4). |
| 0x7F13 | `input_desktop` | CBOR `{ "name": tstr }` (§1.2's CDDL) | Windows host only (§1.2). A name of 1 to 56 bytes and no other key. At most 30 a second; the excess is dropped, keeping the latest. Dropped outside an open epoch. jdvd keeps the latest, logs each change and maps it to a kind; the name is not forwarded and is not a lock state. |
| 0x7F14 | `lock_result` | CBOR `{ "initiated": bool, "waited_ms": uint, ? "code": uint }` (§1.2's CDDL) | Windows host only (§1.2). `code` exactly when `initiated` is false; both numbers at most 2^32 − 1; no other key. At most one per `lock` jdvd sent; one more is fatal. `initiated` true confirms nothing: the session's lock flag does. |
| 0x0100 | `video_frame` | protocol §5 | `frame_seq` strictly increasing for the session, checked on every frame, dropped or not; on a Windows host also above `start`'s `frame_seq_base` (§1.2). `monitor_id` in the current layout. Every region inside the monitor. `region_count` ≤ 256. Until a monitor's first keyframe in an epoch, its frames are dropped (§2). |
| 0x0200 | `tile` | protocol §5 | `tile_seq` strictly increasing, and on a Windows host above `start`'s `tile_seq_base` (§1.2); `frame_seq` ≤ the last `frame_seq` received from the agent; the rectangle inside the monitor; `w*h*4` ≤ 1 MiB; `encoding` known. |
| 0x0600 | `audio` | protocol §5 | `audio_seq` strictly increasing for the session, checked on every packet, dropped or not; `codec` 1; a payload of 1 to 1275 bytes. Forwarded only inside an open epoch while the attached client's audio is on; at most 100 a second (§2). jdvd forwards the 18 header bytes rebuilt, with the reserved flag bits 0, and the payload opaque. |
| 0x000B | `cursor` | protocol CDDL `cursor` | `w` and `h` ≤ 64; `hot_x` < `w`; `hot_y` < `h`; `rgba` exactly `w*h*4` bytes. At most 30 a second. |
| 0x0400–0x0402 | clipboard | protocol CDDL | Session → client, with the same checks. The agent's offer ids are even. At most 50 messages a second; over that, the transfer is dropped as in Overflow, clipboard. jdvd drops `paste` from the agent's `clipboard_data`. |
| 0x0500–0x0504 | file | protocol CDDL | Session → client, with the same checks. The agent's offer ids are even. Outcomes as §2's file rows. |

### 3.1 Paste (ADR-004 Amendment 1)

A `clipboard_data` with `last: true` and `paste: true` asks the agent to press paste once it owns that text. Nothing
goes back to jdvd for it; the only change on this channel is `clipboard_data`'s `paste`.
- **Hold.** When the agent hands such a chunk to its clipboard owner, it starts holding every later input message
  (0x0300–0x0304) in arrival order, at most **256**. A chunk it can't hand over (the owner is busy or absent) asks
  for nothing and holds nothing.
- **Owned.** Once the agent owns CLIPBOARD with exactly that transfer's text, it injects: ControlLeft down if
  neither ControlLeft nor ControlRight is down; the release of each of ShiftLeft, ShiftRight, AltLeft, AltRight,
  MetaLeft and MetaRight that is down; KeyV down and up; those of Shift and Alt down again (Meta stays up); ControlLeft up if it pressed it.
  "Down" means pressed by the input the agent has injected and not yet released. Then it injects the held input,
  in order, and stops holding.
- **Never older text.** If the text was not owned (an out-of-sequence chunk, or the owner failed), if **2 s** pass
  after the chunk with no outcome, if a 257th input message arrives, or on `pause` or `start`, the agent injects
  no keystroke, injects the held input in order and stops holding. An outcome that arrives later is ignored, and
  so is one for any transfer but the pending one. A newer `paste` chunk ends a pending one as a timeout does (no
  keystroke, held input injected), then starts its own hold.
- With no paste pending, input is injected at once, as before. That covers a page loaded before this change, which
  sends no `paste` and its own Ctrl+V.

## 4. Session framebuffer limits

The Xorg-dummy configuration sets `Virtual 3840 2160`. jdvd clamps `resize` to that, and refuses a
`layout_report` beyond 8192 × 8192 whatever the configuration says.

## 5. Changes to existing jdv-proto code

These jdv-proto changes came before any jdvd or agent code used them:
- **Registry (`registry.rs`):**
  - `token_renew` and `codec_switch` are removed;
  - `cursor` (0x000B, S→C, CBOR) is added;
  - 0x7F00–0x7FFF from a client becomes `bad_message` instead of being skipped;
  - `max_body(0, ServerToClient)` becomes 32768;
  - `tile_ack` becomes CBOR (protocol §4).
- **The local table (`local_channel.rs`, new):**
  - the closed per-direction table of §3, with its limits;
  - `start`, `started`, `ready`, `pause`, `shutdown`, `relayed_frame_ack`, `tile_dropped` and `layout_report`;
  - `keyframe_request` moves from 0x0101 to 0x7F04 on the local channel, as `local_keyframe_request`, with a u16
    body, `monitor_id`;
  - `backpressure` has a one-byte body, `state`;
  - media.rs's doc comment for `KeyframeRequest` names 0x7F04;
  - the file types 0x0500–0x0504 in both directions at 32768 + 256, with `file_cancel` 0x0504 also in `registry.rs`
    (protocol §4.4).
- **Vectors and tests:** golden vectors for every local type, and a fuzz target for jdvd's agent-side validator
  (ADR-001, Consequences).

## 6. Not in v0

Shared-memory frames (the ADR-001 §2 escape hatch), metadata (channel 6) and extension
channels. Each needs its own type here first.
