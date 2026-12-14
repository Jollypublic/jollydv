# ADR-004: clipboard

**Status**: Accepted (12 Nov 2026). Amended 12 Nov 2026
(Amendment 1: the agent presses paste) and 14 Nov 2026 (Amendment 2: the clipboard on a Windows host;
its rule 1 has a lock clause) ·
**Specs**:
`spec/protocol.md` §1.1, §4.1, §4.3 and
`spec/local-channel.md` §2, §3 (the wire). This ADR records decisions already made there and in the code when it was
written; it re-decides none of them. Line references are to the files as they were then. Anything not checked
in code or in a test is marked *unverified*.

## Context

**What the user sees.**
- *Local → remote.* The user copies on their own machine, focuses the remote app and presses Ctrl+V (Windows,
  Linux) or Cmd+V (macOS). The browser's own Edit → Paste should do the same (*unverified*). The remote app
  receives Ctrl+V with the local text on its CLIPBOARD. In xfce4-terminal that prints `^V`, because its paste key is Ctrl+Shift+V
  (decision 6 fixes this).
- *Remote → local.* The user copies in the remote app with **Ctrl+C**, or Ctrl+Shift+C in a terminal, on every
  system: on a Mac that is the Control key, not Cmd (decision 3). For 4 s after the key the arriving text is
  written to the local clipboard. Text copied any other way (a remote menu, right-click → Copy) is kept by the
  page, and reaches the local clipboard only through the browser's own Copy command (the `copy` event).
- Only text crosses, up to 16 MiB, and only the CLIPBOARD selection; nothing is shown to the user when a transfer
  is refused or dropped.

**Browser constraints.**
- *Reading* the local clipboard: `navigator.clipboard.readText()` needs the `clipboard-read` permission, which
  Chrome asks the user for; Safari shows a paste prompt instead. The `paste` event's
  `clipboardData` is readable without any permission, but only inside a paste the user started.
- *Writing* it: `navigator.clipboard.writeText()` needs transient user activation (a recent key press or click),
  whose length is browser-defined (about 5 s in Chrome: *unverified*). The `copy` event's
  `clipboardData.setData()` needs no permission, but fires only when the user copies through the browser.
- `navigator.clipboard` exists only in a secure context; JollyDV is served over HTTPS.
- **Permissions:** the page never calls `readText`, so it needs no `clipboard-read` permission and never causes a
  prompt for it. It calls only `writeText` (`web/src/clipboard.ts:41`), inside a key press's activation. The
  permissions Chrome lists for the site are not needed by the design. The behaviour test grants `clipboard-read`
  and `clipboard-write` (`tests/behaviour/jdv.spec.ts:38`) because the test itself calls `readText` and `writeText`
  from `page.evaluate` (`:124-131`), not because the page does. Whether a user who blocks Chrome's clipboard
  permission also blocks `writeText` is *unverified*; if it does, the `copy` fallback still works.
- Keyboard: the page prevents the default of every key it sends (`web/src/keyboard.ts:62-74`). A key left to the
  browser keeps its default; that is how Ctrl+V and Cmd+V still raise `paste`.

## Decisions

1. **Local → remote goes through the `paste` event, then an injected Ctrl+V.**
   - Ctrl+V and Cmd+V are left to the browser (`skipForClipboard`, `web/src/clipboard.ts:24-26`, wired in
     `web/src/page_input.ts:84-88`). On `paste` the page reads `text/plain`, sends `clipboard_offer`, then every
     `clipboard_data` chunk unsolicited, then Ctrl+V (ControlLeft, KeyV, released in reverse) on the input channel
     (`web/src/clipboard.ts:104-118`, `web/src/keyboard.ts:141-153`).
   - jdvd relays in order on the one queue to the agent (`crates/jdvd/src/agent_relay.rs:653-669`, `:888-910`); the
     agent's bridge thread takes CLIPBOARD with the text (`crates/jdv-agent/src/clipboard_bridge.rs:160-164`,
     `crates/jdv-agent/src/linux/clipboard_owner.rs:66-92`) and the remote app's Ctrl+V reads it from there.
   - *Rationale:* the `paste` event is the only permission-free way to read the local clipboard, and it ties every
     read to a user action.
   - *Specified in:* protocol §4.3's second order
     (`spec/protocol.md:322-323`).
   - *Amended:* the page no longer sends the Ctrl+V; the agent presses it once it owns the text (Amendment 1).
2. **Remote → local goes through a Ctrl+C window, with the `copy` event as fallback.**
   - The agent watches CLIPBOARD owner changes with XFixes and fetches each new owner's text
     (`crates/jdv-agent/src/linux/clipboard.rs:93-112`, `:172-216`), then offers it with a new even id
     (`clipboard_bridge.rs:44-51`). It never offers back its own ownership (`clipboard.rs:86-89`, `:104-108`).
   - The page requests every text offer at once (`web/src/clipboard.ts:45-52`) and keeps the last text. Ctrl+C or
     Cmd+C opens a 4 s window (`:17`, `:93-96`); text completed inside it is written with `writeText`
     (`:37-43`). Text that completes later is put on the clipboard by the next `copy` event (`:97-102`).
   - *Rationale:* `writeText` needs user activation, and the remote copy finishes after the key press, so the key
     press's activation is the only one available; driven by events, never by polling.
3. **Cmd stands for Ctrl in the two clipboard triggers, and nowhere else.**
   - `isCtrl` accepts `ctrlKey || metaKey` (`web/src/clipboard.ts:24`), so Cmd+V pastes (decision 1) and Cmd+C
     opens the copy window. There is no general Cmd → Ctrl remapping: the Cmd key itself is sent as `MetaLeft`
     (`web/src/keyboard.ts:45-50`), which jdv-input injects as evdev 125, Super (`crates/jdv-proto/src/keycodes.rs:110`).
   - So **Cmd+C reaches the remote as Super+C**, which is neither copy nor SIGINT; a Mac user copies remotely with
     Control+C. During a Cmd+V paste, Super is still held on the remote when the injected Ctrl+V arrives.
   - *Specified in:* nowhere. Modifiers are injected as their own key events;
     `metaKey` has no test in `web/src/clipboard.test.ts`. This ADR records
     the behaviour; whether to change it is open question 1.
4. **Text only, 16 MiB, 32 KiB chunks.**
   - Only `text/plain;charset=utf-8` is relayed. jdvd accepts `text/plain` in any case or spacing and re-encodes
     the MIME list to that one type (`crates/jdvd/src/clipboard_relay.rs:90-94`, `:166-182`); an offer with no text is
     dropped and still replaces the previous one. The page and the agent check the type again
     (`web/src/clipboard.ts:49`, `clipboard_bridge.rs:59`) and require valid UTF-8 (`web/src/clipboard.ts:69-73`,
     `clipboard.rs:215`).
   - The cap is 16 MiB per transfer at every hop (`web/src/clipboard.ts:14`, `crates/jdvd/src/clipboard_relay.rs:18`,
     `crates/jdv-agent/src/linux/clipboard.rs:17`). Data must come in sequence from offset 0, end exactly at the offer's
     `size`, and is cut into chunks of at most 32768 bytes (`web/src/clipboard.ts:15`, `clipboard_bridge.rs:19`).
   - Rates: 50 clipboard messages a second per direction (`crates/jdvd/src/clipboard_relay.rs:20`); the agent paces
     itself to that (`crates/jdv-agent/src/agent_loop.rs:33`, `:488-507`).
   - *Specified in:* protocol §1.1 (`spec/protocol.md:44`, `:65`, `:72`), the CDDL (`:281-283`), §4.1 (`:300-302`)
     and §4.3 (`:316-329`); local-channel §2–§3
     (`spec/local-channel.md:63-67`, `:103`, `:116`).
5. **Only CLIPBOARD is bridged; PRIMARY is not.**
   - The reader watches and fetches CLIPBOARD only (`crates/jdv-agent/src/linux/clipboard.rs:59`, `:105`); the owner
     serves only CLIPBOARD, with the targets TARGETS, TIMESTAMP, UTF8_STRING and STRING (Latin-1)
     (`crates/jdv-agent/src/linux/clipboard_owner.rs:128-145`). The reader asks only for UTF8_STRING (`clipboard.rs:178`).
   - *Rationale:* the browser has one clipboard, and the copy and paste keys map to CLIPBOARD.
   - *Specified in:* nowhere.
6. **The session's terminal pastes on Ctrl+V.**
   - The package installs `/etc/xdg/xfce4/terminal/accels.scm` binding xfce4-terminal's paste to `<Primary>v`, as a
     conffile, so the injected Ctrl+V pastes there too. This was chosen over a client change (Shift+paste
     sending Ctrl+Shift+V, which #847 withdrew before it reached main).
   - *Status:* on main since #847. It takes effect only once xfce4-terminal is the session's terminal
     (Amendment 1, item 6).

## Consequences

The known gaps, each with its status.

- **Terminal paste.** Prints `^V` today. *In flight:* #847. Its hand check, Cmd+V in xfce4-terminal
  on a test machine, must cover decision 3's held Super: GTK may not match `<Primary>v` while Super is down
  (*unverified*). On Linux and Windows, Ctrl+Shift+V also raises the browser's `paste`, and the injected Ctrl+V
  then arrives with Shift held, so it may already paste in the terminal (*unverified*). #849 releases
  the held Super before the injected Ctrl+V.
- **Terminal copy.** On Linux and Windows, Ctrl+C reaches a terminal as Ctrl+C, SIGINT, as it would locally; copy
  there with Ctrl+Shift+C, which also opens the copy window. Right-click → Copy is kept only for the `copy`
  fallback. On macOS, Cmd+C is Super+C (decision 3), so it neither copies nor interrupts. *Open:* question 1.
- **The `copy` fallback is hard to reach.** The page prevents Ctrl+C's and Cmd+C's default
  (`web/src/keyboard.ts:69`), so the keyboard never raises `copy`; only the browser's menu does. Whether Chrome
  and Firefox raise `copy` from their menus on a page with no selection is *unverified*. *Open:* question 2.
- **Non-text types** (images, rich text, files) are dropped by jdvd and ignored by both ends. File transfer is
  a feature of its own (protocol §4.4), which puts clipboard file lists out of scope. *Not planned for
  v0.1.*
- **PRIMARY** (select, then middle-click) stays inside the remote session; a remote selection never reaches the
  browser. *Not planned for v0.1.*
- **Large pastes.** *Defect, filed as #849:* the page sends the offer and every chunk at once
  (`web/src/clipboard.ts:112-116`, through `web/src/connection.ts:132-134`, which does not pace), while jdvd closes the
  connection with `bad_message` on a client's 51st clipboard message in a second
  (`crates/jdvd/src/clipboard_relay.rs:151-154`, `spec/protocol.md:65`). A paste of more than 49 chunks,
  1,605,632 bytes, that reaches jdvd within a second therefore drops the connection and is lost; the 16 MiB cap is
  reachable only on a slow link. A round trip of 1 MB stays under it. The fix is
  client pacing under the 50-a-second cap, plus a `bufferedAmount` gate like the one `web/src/files.ts:65-75`
  defines (not yet wired to a socket). Client pacing cannot remove the risk entirely, since jdvd counts on receipt;
  exempting sequential `clipboard_data` from the count, as `file_chunk` is, would need a protocol change (question 8).
  Also: a paste over 16 MiB does nothing, with no
  notice (`web/src/clipboard.ts:109`).
- **Large remote copies.** The agent sends at most 50 chunks a second, about 1.6 MB/s, so a copy larger than about
  6 MB cannot complete inside the 4 s window and needs the `copy` fallback. A remote copy over 16 MiB, or not
  UTF-8, is not offered at all, so the page keeps the previous text (`clipboard.rs:206-215`).
- **Paste ordering.** *Defect, fixed by Amendment 1:* the agent injects input on its control thread at
  once (`crates/jdv-agent/src/agent_loop.rs:286-290`) but hands clipboard messages to the bridge thread
  (`:277-284`), which looks at them only between X waits of up to 10 ms each (`clipboard_bridge.rs:23`, `:153-170`), or
  after a fetch of up to 5 s (`clipboard.rs:19`). Nothing makes the injected Ctrl+V wait until the agent owns
  CLIPBOARD, so the remote app can paste the previous clipboard. *Open:* question 7 (issue #850). A full bridge queue (64,
  `clipboard_bridge.rs:21`) drops the message and with it the transfer (`agent_loop.rs:278-283`).
- **Held Ctrl.** *Minor defect, fixed by Amendment 1 (the agent presses Ctrl only if it is up):* the injected combo releases ControlLeft (`web/src/keyboard.ts:148-151`) while the
  user may still hold Ctrl, so Ctrl+V followed by Ctrl+A without lifting Ctrl sends a plain `a`.
- **A copy made while no client is attached is lost.** The agent offers on every owner change, attached or not
  (`agent_loop.rs:559-560`), and jdvd drops the agent's messages outside an open epoch
  (`crates/jdvd/src/clipboard_relay.rs:148-150`). The next client sees nothing until the next remote copy.
- **Shortcuts that skip the sync.** Shift+Insert is sent to the remote with its default prevented
  (`web/src/keyboard.ts:69`), so no `paste` is raised and the remote pastes its own, stale CLIPBOARD. Ctrl+V on a
  Mac (Control, not Cmd) is left to the browser like Cmd+V (`skipForClipboard` accepts either,
  `web/src/clipboard.ts:24-26`), but macOS raises no `paste` for it (*unverified* for the browsers' defaults), so
  the remote receives Control alone and nothing is pasted.
- **Security.**
  - Before authentication jdvd accepts exactly one message, the 32-byte `auth`; no clipboard message and no CBOR
    decoder are reachable (`spec/protocol.md:162-164`, `crates/jdvd/src/auth.rs:91-93`).
  - After it, only the session's owner attaches: another user's session is `forbidden`, and `viewer` is
    `unsupported` in v0.1 (`spec/protocol.md:186-188`, `crates/jdvd/src/sessions.rs:188-196`). One connection is
    attached at a time, and the relay's clipboard state is reset at every attach and detach
    (`crates/jdvd/src/agent_relay.rs:546`, `:562`), so no transfer crosses from one client to the next.
  - jdvd decodes and re-encodes every clipboard body, checks id parity, sequence, size and type, and forwards only
    text (`crates/jdvd/src/clipboard_relay.rs:138-224`, `agent_relay.rs:864-910`). A client fault gets `error` and keeps
    the connection; a bad body or the rate gets `bad_message` and a close. An agent's undecodable body or odd offer is fatal; its other
    faults are dropped unlogged so it cannot fill jdvd's log (`agent_relay.rs:878-881`).
  - The page reads the local clipboard only inside a user's paste, and writes it only inside a Ctrl+C window or a
    `copy` event. It does, however, download every remote copy into page memory unasked (decision 2).
  - On the remote, the text the agent owns is readable by any X client of the session, as any copied text is.
  - There is no operator switch to turn clipboard off, or one direction of it. *Open:* question 6.
- No clipboard code is borrowed: `docs/THIRD_PARTY.md` lists none.
- Tests: unit tests at each hop (`web/src/clipboard.test.ts`, `crates/jdvd/src/clipboard_relay.rs:227-`, the agent's
  X fixtures) and the `clipboard` behaviour test, Chrome only, Ctrl+V then Ctrl+A, Ctrl+C into a focused remote
  text field (`tests/behaviour/jdv.spec.ts:119-133`). Firefox is a hand check before the tag and Safari is v0.2.
  Nothing tests the macOS keys.

## Amendment 1 (12 Nov 2026): the agent presses paste once it owns the text

**Observed.** In a test by hand of a build with three fixes (xfce4-terminal pastes on `<Primary>v`; Cmd+V
releases Super first; large pastes paced) found that Cmd+V and Ctrl+V still pasted nothing in the
terminal program, while right click and paste did. xfce4-terminal 1.1.3 was checked to honour the system
`accels.scm` (under Xvfb, Ctrl+V pasted with the file and not without it), so the terminal binding is not the cause.
The cause is the ordering in Consequences, "Paste ordering": the agent's control thread injects the page's Ctrl+V
at once (`crates/jdv-agent/src/agent_loop.rs:286-290`), while the bridge thread takes CLIPBOARD only between its X
waits of 10 ms each (`clipboard_bridge.rs:23`, `:153-170`) or after a fetch of up to 5 s. So the remote app reads
CLIPBOARD before the agent owns the new text, and pastes the previous one, or nothing if there was none. A
right-click Paste comes later, when the agent owns it, so it works.

**Options compared.**
- **(a) The page marks the paste, the agent presses it.** The last `clipboard_data` of a paste carries `paste: true`;
  the page sends no Ctrl+V. The agent presses Ctrl+V only after `own` has returned for that text. One optional
  key on an existing message, no new type, no round trip. The agent already sees every key it injects, so it
  can press only the modifiers that are up, which also fixes "Held Ctrl".
- **(b) The agent acks ownership, the page then sends Ctrl+V.** It needs a new agent → client type in both
  type tables, jdvd checks for it on the hostile side, a timeout in the page, and an added round trip on every
  paste. The page's Ctrl+V still races the user's next keys and clicks, which go out at once, unless the page
  holds all input for that round trip too.
- **A fixed delay** in the page or the agent is not correct: the bridge may be in a fetch of up to 5 s.
- **Ordering input behind every clipboard transfer** in the agent, without a marker, can't tell the paste's
  Ctrl+V from other keys, so on a failed transfer it would still paste the old text.

**Decision: (a).** Exactly, as `spec/protocol.md` §4.3 and `spec/local-channel.md` §3.1 now say:
1. **The page.** On `paste` it sends `clipboard_offer` and the chunks as before, paced, and sets `paste: true`
   on the chunk with `last: true`. It sends no Ctrl+V. On a Cmd+V paste it still lifts the remote Super
   at once, on the input channel, between a ControlLeft press and release so that Super is never tapped alone.
   A new paste still ends one still being sent; the ended one's last chunk, and so its `paste`, is never sent.
2. **jdvd** forwards `paste` only from a client and only on a chunk with `last: true`, and drops it everywhere
   else when it re-encodes.
3. **The agent.** When control.rs hands a `paste` chunk to the bridge, it holds every later input message, in
   order, at most 256 of them. The bridge reports, for that transfer, either that `own` returned for its text, or
   that it was not owned. On "owned" the agent presses ControlLeft if neither Control is down, lifts any held
   Shift, Alt or Super, presses and releases KeyV, presses the lifted Shift and Alt again (Super stays up), and
   releases ControlLeft if it pressed it. So the remote sees exactly Ctrl+V, and the user's own held Ctrl, Shift
   and Alt are left as they were. Then it injects the held input in order.
4. **Never a stale paste.** On "not owned", a full bridge, 2 s with no report, a 257th held message, `pause` or
   `start`, the agent presses nothing and injects the held input in order. A report for any transfer other than
   the pending one is ignored. A newer `paste` chunk ends a pending one as a timeout does (no keystroke, held
   input injected), then starts its own hold.
5. **The key is Ctrl+V everywhere,** as decision 6 chose: the package makes xfce4-terminal paste on it, so no
   terminal gets Ctrl+Shift+V.
6. **The session's terminal is xfce4-terminal.** The package depended on `xfce4` only, which doesn't
   pull in xfce4-terminal on Ubuntu 24.04, while `xfce4` Recommends `xorg`, which depends on
   `gnome-terminal | xterm | x-terminal-emulator`. So a fresh install gets gnome-terminal, which pastes on
   Ctrl+Shift+V, and decision 6's `accels.scm` configures a terminal that isn't there. XFCE launches its terminal
   through `/etc/xdg/xfce4/helpers.rc`, whose `TerminalEmulator=debian-x-terminal-emulator` runs the
   `x-terminal-emulator` alternative. That file is a conffile of `xfce4-helpers`, so JollyDV can't ship it. The package
   instead depends on `xfce4-terminal` and registers it as that alternative above gnome-terminal's priority.

**Versions.** There is no version field for this, and no `protocol_version` change: the page is served by the jdvd it
talks to, and jdvd and the agent ship in one package and check `ready.protocol_version` (`spec/local-channel.md` §1).
The one mixed case is a tab opened before an upgrade: it sends its own Ctrl+V and no `paste`, and the agent injects that
Ctrl+V at once, so it behaves as before this amendment.

**Cost.** Up to 2 s of held input, only between a paste's last chunk and the bridge's report, normally under
50 ms (two X waits and `own`'s round trip). A paste whose report is late is not pressed, but the agent still
owns the text when it comes, so a second Ctrl+V or right-click Paste works.

**Changes.** jdv-proto, jdvd, jdv-agent and the web client; the package's terminal; and the behaviour test
(which pastes old and then new text into xfce4-terminal on the
installed product).

## Amendment 2 (14 Nov 2026): the clipboard on a Windows host

**Decided.** The Linux host is
unchanged. On Windows the agent is a SYSTEM process in the console session (ADR-001 §1), and three rules are added to
the decisions above:

1. **No bridging while the input desktop is not Default, or while the session is locked.** While any other desktop
   is the input desktop (Winlogon above all: the logon screen, the Ctrl+Alt+Del screen, a UAC prompt), and while the
   console session's lock flag is set, the agent offers no clipboard text to the client and accepts no `clipboard_data`
   from it; a paste then gets the existing "not owned" outcome, and the agent presses nothing. *The lock clause:*
   the rule first named the lock screen among Winlogon's desktops, but a locked console's input desktop is `Default`
   once the lock has settled, and `Winlogon` is the input desktop only for about 100 ms during the switch, so the
   desktop alone would let text cross while locked. "Locked" is the session's lock flag; a flag that can't be read lets nothing cross,
   since an unknown state is never taken as unlocked. Why: the
   Default and Winlogon desktops of the console session probably share one clipboard (an inference from
   Microsoft's window-station and desktop pages), so text pasted at the logon screen, a password above all, would
   stay readable by the signed-in session's programs afterwards and could enter its clipboard history; the person
   attached need not be the person signed in. Paste is documented as blocked on the secure desktop of
   a UAC prompt. A password is typed at the sign-in screen as key events.
2. **Agent writes stay out of clipboard history and cloud sync.** Every text the agent places carries the
   `ExcludeClipboardContentFromMonitorProcessing` format, which keeps the item out of Windows' clipboard history and
   off the user's other devices. Why: a remote paste is not the signed-in user's own copy.
3. **The clipboard is never closed under the SYSTEM token.** The agent closes it under the anonymous token and
   reverts. Why: since Windows 8
   the token of whoever closes the clipboard is readable by other processes on the desktop, so a plain close as SYSTEM
   would expose a SYSTEM token (second-hand and untested on the targets).

**Before any of these becomes a requirement**, three
probe checks run on the test machine: PA-47 (one clipboard across the desktops of the
session), PA-50 (where an injected Ctrl+V pastes, the logon password box included) and PA-98 (whether a close as
SYSTEM leaves its token readable). If a check contradicts a reason given here, the decision goes back to the maintainer
before a requirement rests on it.

**Not decided here:** where the listener lives (a message-only window in the agent, or a
user-context helper), how the agent's own writes are told from a user's copy, `OpenClipboard`'s retry budget, the
handling of an embedded NUL and of the 16 MiB cap's 64 MiB worst case on Windows, and re-offering at attach (open
question 4); whether another application's history-exclusion mark means "do not offer"; which consoles must paste
on Ctrl+V and whether a second paste key is offered; synchronous placement against delayed rendering; and the "type
this text" alternative (Unicode injection at the sign-in screen), which was considered beside the rule
chosen here and which the Windows host's chosen direction, scancode input only, does not include.

## Open questions

Questions for the maintainer:
1. Should Cmd map to Ctrl on macOS for more than the two triggers, so Cmd+C copies remotely, and if so for which
   keys (Cmd+A, Cmd+X, Cmd+Z)? How would terminals then get Ctrl+C and copy?
2. Should the page show the user something when text arrives too late for `writeText`, or when a transfer is
   refused (over the cap, not text)?
3. Should the page fetch remote text only when it will be written (on Ctrl+C) rather than on every offer?
4. Should the agent re-offer the current CLIPBOARD at each attach?
5. Should PRIMARY be bridged, one way or both, and should HTML or images follow text?
6. Should the operator be able to turn clipboard off, or one direction, per host or per user?
7. Should the injected Ctrl+V wait for the agent to own CLIPBOARD? (Issue #850.) *Answered by Amendment 1:* yes;
   the agent presses it, after it owns CLIPBOARD with the pasted text, and never for older text.
8. Should sequential `clipboard_data` be exempt from the clipboard rate count, as `file_chunk` is from the file count
   (`spec/protocol.md:66-68`)? That is a protocol change, made in `spec/protocol.md` first.
9. *Unverified:* macOS browsers may not fire a keyup for a key pressed while Cmd is held, which could leave
   Cmd+C's KeyC down on the remote. It needs a hand check on a Mac.
