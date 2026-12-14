//! `--selftest clipboard-secure` (gate PA-47). Its state,
//! read at its start: the console locked (the session's lock flag; the input desktop is then `Default`, #1828), or the
//! Ctrl+Alt+Del screen up on an unlocked session (`Winlogon`); outside it the line is `FAIL not-run`. There a paste
//! through the Windows bridge is answered "not owned", no update is offered, and `GetClipboardSequenceNumber` reads the
//! same before and after. The detail gives the desktop and the flag. Judged on every target over the fakes.
//!
//! The OS denies a SYSTEM thread's opens on a locked console, so a gate that let the paste through would still read
//! "not owned" with the sequence number unchanged: every write or read the bridge *attempts* is counted, and any fails
//! the line. `offered=0` holds trivially unless something copies during the line.
//! `GetClipboardSequenceNumber` reads 0 when the window station denies clipboard access, as it does for the SYSTEM
//! agent on `Winlogon` and on a locked console (as seen on a Windows host): 0 at both ends prints `sequence=unreadable`
//! and does not fail the line, whose proof is then the counter; a change, one end 0 included, fails it.

use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering::SeqCst};
use std::time::{Duration, Instant};

use jdv_platform_win::clipboard::{ClipError, Clipboard};
use jdv_platform_win::desktop::Desktop;
use jdv_platform_win::lock_plan::LockState;
use jdv_platform_win::selftest::Line;
use jdv_platform_win::session_state::SessionState;
use jdv_proto::control::{Bstr, ClipboardData, ClipboardOffer, Control};
use jdv_proto::local_channel::LocalDirection;
use jdv_proto::message_type::{CLIPBOARD_DATA, CLIPBOARD_OFFER};
use jdv_proto::testing::local_type;

use super::{judged, line};
use crate::clipboard_bridge::TEXT;
use crate::io::Message;
use crate::windows::clipboard::{Ask, WinClip, spawn_with};
use crate::windows::source::Desktops;

const NAME: &str = "clipboard-secure";
/// The paste's report is due inside ADR-004 Amendment 1's 2 s.
const ANSWER: Duration = Duration::from_secs(2);
/// How long the bridge is watched for an offer after the report.
// draft: about a hundred of the bridge's 10 ms polls
const WATCH: Duration = Duration::from_secs(1);
/// The client's text, never placed.
const PASTE: &[u8] = b"jdv selftest clipboard-secure";

/// One message from jdvd of type `id`.
fn msg(id: u16, body: Vec<u8>) -> Message {
    Message {
        ty: local_type(LocalDirection::JdvdToAgent, id),
        body,
    }
}

/// The board, each write and read it is asked for counted, whether or not the open behind it succeeds.
struct Counted<C>(C, Arc<[AtomicU32; 2]>);

impl<C: Clipboard> Clipboard for Counted<C> {
    fn read(&mut self) -> Result<Vec<u16>, ClipError> {
        self.1[1].fetch_add(1, SeqCst);
        self.0.read()
    }
    fn write(&mut self, units: Vec<u16>) -> Result<(), ClipError> {
        self.1[0].fetch_add(1, SeqCst);
        self.0.write(units)
    }
    fn owner_is_self(&self) -> bool {
        self.0.owner_is_self()
    }
    fn updated(&mut self, wait: Duration) -> bool {
        self.0.updated(wait)
    }
}

/// The desktop and the flag when the line's state holds, else why it is not run.
fn state(
    desktop: &impl Desktop,
    state: &impl SessionState,
    session: u32,
) -> Result<String, String> {
    let name = desktop
        .input_name()
        .map_err(|e| format!("the input desktop: {e}"))?;
    let lock = state
        .query(session)
        .map_err(|code| format!("the session's state: {code}"))?;
    let flag = match lock.lock {
        LockState::Locked => "locked",
        LockState::Unlocked => "unlocked",
        LockState::Unknown => "unknown",
    };
    let at = format!("desktop={name} flag={flag}");
    match (lock.lock, name.as_str()) {
        (LockState::Locked, _) | (LockState::Unlocked, "Winlogon") => Ok(at),
        _ => Err(at),
    }
}

/// The line over `board`, `desktop` and `session_state` for the agent's `session`; `sequence` is
/// `GetClipboardSequenceNumber`.
fn clipboard_secure<C, D, S>(
    (board, desktop, session_state): (C, D, S),
    session: u32,
    sequence: &dyn Fn() -> u32,
) -> Line
where
    C: Clipboard + Send + 'static,
    D: Desktop + Send + Sync + 'static,
    S: SessionState + Send + Sync + 'static,
{
    let at = match state(&desktop, &session_state, session) {
        Ok(at) => at,
        Err(at) => {
            let why = format!("not-run locked or the Ctrl+Alt+Del screen ({at})");
            return line(NAME, Err(why));
        }
    };
    let before = sequence();
    let ask = Ask::new(Desktops::default(), desktop, session_state, session);
    let tried = Arc::new([AtomicU32::new(0), AtomicU32::new(0)]);
    let board = Counted(board, Arc::clone(&tried));
    let (to_bridge, from_bridge, pasted) = spawn_with(WinClip::new(board, ask));
    let (id, size) = (1, PASTE.len() as u64);
    let mime = vec![TEXT.into()];
    let data = ClipboardData {
        id,
        offset: 0,
        last: true,
        data: Bstr(PASTE.to_vec()),
        paste: Some(true),
    };
    let sent = [
        msg(CLIPBOARD_OFFER, ClipboardOffer { id, mime, size }.encode()),
        msg(CLIPBOARD_DATA, data.encode()),
    ];
    let sent = sent.into_iter().try_for_each(|m| to_bridge.send(m)).is_ok();
    let report = pasted.recv_timeout(ANSWER);
    let (end, mut offered) = (Instant::now() + WATCH, 0);
    while let Some(left) = end.checked_duration_since(Instant::now()) {
        match from_bridge.recv_timeout(left) {
            Ok((ty, _)) => offered += usize::from(ty == CLIPBOARD_OFFER),
            Err(_) => break,
        }
    }
    drop(to_bridge); // the bridge thread ends
    let after = sequence();
    let pasted = match report {
        Ok(p) if p.owned => "owned",
        Ok(_) => "not-owned",
        Err(_) => "none",
    };
    let [writes, reads] = [0, 1].map(|i| tried[i].load(SeqCst));
    let tried = format!("writes={writes} reads={reads}");
    // 0 at both ends is the window station denying clipboard access: the counter is then the proof.
    let ends = match (before, after) {
        (0, 0) => "unreadable".to_owned(),
        _ => format!("{before}..{after}"),
    };
    let detail = format!("{at} pasted={pasted} {tried} offered={offered} sequence={ends}");
    let why = (!sent).then(|| "the bridge ended".to_owned());
    let why = why.or_else(|| (pasted != "not-owned").then(|| format!("the paste was {pasted}")));
    let why = why.or_else(|| (writes + reads > 0).then(|| "the clipboard was opened".into()));
    let why = why.or_else(|| (offered > 0).then(|| "an update was offered".into()));
    let why = why.or_else(|| (before != after).then(|| "the sequence number changed".into()));
    line(NAME, judged(why, detail))
}

/// The line over the platform's clipboard thread, the input desktop and the session's state, for the agent's session.
#[cfg(windows)]
pub(super) fn run() -> Line {
    use jdv_platform_win::console_query::{ConsoleQuery, Win32Console};
    use jdv_platform_win::{clipboard, desktop, session_state};
    let session = Win32Console.session_of(std::process::id());
    let session = session.map_err(|e| format!("the agent's session: {e}"));
    let board =
        clipboard::Win32Clipboard::start().map_err(|e| format!("the clipboard thread: {e:?}"));
    match session.and_then(|s| board.map(|b| (s, b))) {
        Ok((s, b)) => {
            let seams = (b, desktop::Win32Desktop, session_state::Win32SessionState);
            clipboard_secure(seams, s, &clipboard::sequence)
        }
        Err(e) => line(NAME, Err(e)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    use jdv_platform_win::clipboard::FakeClipboard;
    use jdv_platform_win::desktop::FakeDesktop;
    use jdv_platform_win::lock_plan::Console;
    use jdv_platform_win::session_state::FakeSessionState;

    const SESSION: u32 = 3;

    /// The line with the input desktop `input` and the flag `flags` (0 locked, 1 unlocked), the sequence number
    /// reading `seq` in turn.
    fn on(input: &str, flags: u32, seq: &[u32]) -> String {
        reads(input, &[flags], FakeClipboard::default(), seq)
    }

    /// As `on`, the flag reading `flags` in turn (the line's own read first, then the gate's), over `board`.
    fn reads(input: &str, flags: &[u32], board: FakeClipboard, seq: &[u32]) -> String {
        let desktop = FakeDesktop::new(r"WinSta0\Default", input);
        let flags = flags.iter().map(|&f| Ok(Console::read("alice", f)));
        let state = FakeSessionState::new(flags, None);
        let i = Cell::new(0);
        let sequence = || {
            i.set(i.get() + 1);
            seq[(i.get() - 1).min(seq.len() - 1)]
        };
        let seams = (board, desktop, state);
        clipboard_secure(seams, SESSION, &sequence).to_string()
    }

    #[test]
    fn a_changed_sequence_number_fails_clipboard_secure() {
        let got = on("Default", 0, &[7, 8]);
        let at =
            "desktop=Default flag=locked pasted=not-owned writes=0 reads=0 offered=0 sequence=7..8";
        assert_eq!(
            got,
            format!("SELFTEST clipboard-secure FAIL the sequence number changed: {at}")
        );
    }

    #[test]
    fn an_unlocked_default_makes_clipboard_secure_not_run() {
        let got = on("Default", 1, &[]);
        let want = "FAIL not-run locked or the Ctrl+Alt+Del screen (desktop=Default flag=unlocked)";
        assert_eq!(got, format!("SELFTEST clipboard-secure {want}"));
    }

    #[test]
    fn a_locked_default_runs_clipboard_secure() {
        let got = on("Default", 0, &[7]);
        let at =
            "desktop=Default flag=locked pasted=not-owned writes=0 reads=0 offered=0 sequence=7..7";
        assert_eq!(got, format!("SELFTEST clipboard-secure PASS {at}"));
        // The Ctrl+Alt+Del screen on an unlocked session runs it too.
        let got = on("Winlogon", 1, &[7]);
        let at = "desktop=Winlogon flag=unlocked pasted=not-owned writes=0 reads=0 offered=0 sequence=7..7";
        assert_eq!(got, format!("SELFTEST clipboard-secure PASS {at}"));
    }

    /// On a locked console the OS denies a SYSTEM thread's opens, so a gate that let the paste
    /// through would still read "not owned" with the sequence number unchanged. The attempted write fails the line.
    #[test]
    fn a_leaky_gate_with_denied_opens_fails_clipboard_secure() {
        let denied = FakeClipboard {
            failing: 100,
            ..FakeClipboard::default()
        };
        // Locked for the line's read, then unlocked for every one of the gate's: the gate lets the paste cross.
        let got = reads("Default", &[0, 1], denied, &[7]);
        let at =
            "desktop=Default flag=locked pasted=not-owned writes=1 reads=0 offered=0 sequence=7..7";
        let want = format!("SELFTEST clipboard-secure FAIL the clipboard was opened: {at}");
        assert_eq!(got, want);
    }

    /// On a Windows host `GetClipboardSequenceNumber` reads 0 for the SYSTEM agent on `Winlogon` and on a
    /// locked console, the window station denying clipboard access. Unreadable at both ends, the counter is the proof.
    #[test]
    fn an_unreadable_sequence_with_no_attempt_passes_clipboard_secure() {
        let tail = "pasted=not-owned writes=0 reads=0 offered=0 sequence=unreadable";
        let got = on("Default", 0, &[0]);
        assert_eq!(
            got,
            format!("SELFTEST clipboard-secure PASS desktop=Default flag=locked {tail}")
        );
        let got = on("Winlogon", 1, &[0]);
        assert_eq!(
            got,
            format!("SELFTEST clipboard-secure PASS desktop=Winlogon flag=unlocked {tail}")
        );
    }

    #[test]
    fn an_unreadable_sequence_with_a_write_attempt_fails_clipboard_secure() {
        let denied = FakeClipboard {
            failing: 100,
            ..FakeClipboard::default()
        };
        let got = reads("Default", &[0, 1], denied, &[0]);
        let at = "desktop=Default flag=locked pasted=not-owned writes=1 reads=0 offered=0 sequence=unreadable";
        assert_eq!(
            got,
            format!("SELFTEST clipboard-secure FAIL the clipboard was opened: {at}")
        );
    }

    /// One end unreadable and the other not is a change, and fails.
    #[test]
    fn one_unreadable_end_fails_clipboard_secure() {
        for (seq, ends) in [([0, 5], "0..5"), ([5, 0], "5..0")] {
            let got = on("Default", 0, &seq);
            let at = format!(
                "desktop=Default flag=locked pasted=not-owned writes=0 reads=0 offered=0 sequence={ends}"
            );
            assert_eq!(
                got,
                format!("SELFTEST clipboard-secure FAIL the sequence number changed: {at}")
            );
        }
    }
}
