//! A session's state, the real call (`spec/win32-contract.md`, "Extended session information").
//!
//! One query of a session's extended information (`WTSQuerySessionInformationW`, `WTSSessionInfoEx`, on the local
//! server) gives its user name and its `SessionFlags`, which [`Console::read`] turns into who is signed in and
//! whether the session is locked. **The flag, not the input desktop, is what "locked" means** (#1828): `Winlogon`
//! as the input desktop is not "locked" and `Default` is not "unlocked". The flag
//! reads locked with nobody signed in too, so a reader asks `signed_in` first where that matters. The
//! state is asked for when a decision needs it, never tracked.
//!
//! Two callers ask through this one query: `jdvd` for the console session (its `console_state`, its lock on
//! leave), and the agent for its own session, the console session while it serves the console (its clipboard
//! gate, its selftest). A failed query returns `GetLastError` unchanged, and the callers take any `Err` as
//! "unknown": no state is claimed. [`SessionState::cad`] reads `DisableCAD` for [`cad_required`].
//!
//! The seam and its fake build on every target; only `Win32SessionState` is `cfg(windows)`.
//!
//! [`cad_required`]: crate::lock_plan::cad_required

use std::collections::VecDeque;
use std::sync::{Mutex, PoisonError};

use crate::lock_plan::Console;

/// `ERROR_INCORRECT_SIZE`: the query succeeded with fewer bytes than the extended session information holds.
pub const SHORT: u32 = 1462;

/// `ERROR_INVALID_LEVEL`: the query succeeded with extended session information of a level other than 1.
pub const NOT_LEVEL_1: u32 = 124;

/// A session's state, asked for each time.
pub trait SessionState {
    /// The state of `session` from one query of its extended information; an `Err` holds the Windows code, which
    /// callers take as "unknown".
    fn query(&self, session: u32) -> Result<Console, u32>;

    /// The `DisableCAD` policy value as a DWORD; `None` when it is missing or can't be read as one, which
    /// [`cad_required`](crate::lock_plan::cad_required) takes as required.
    fn cad(&self) -> Option<u32>;
}

/// The seam for tests: [`query`](SessionState::query) gives its script of answers in order, whatever the session,
/// then repeats the last, and records each session asked; [`cad`](SessionState::cad) gives its value.
#[derive(Debug)]
pub struct FakeSessionState {
    script: Mutex<VecDeque<Result<Console, u32>>>,
    cad: Option<u32>,
    asked: Mutex<Vec<u32>>,
}

impl FakeSessionState {
    /// `script` is the answers in order, at least one; `cad` the policy value.
    pub fn new(script: impl IntoIterator<Item = Result<Console, u32>>, cad: Option<u32>) -> Self {
        Self {
            script: Mutex::new(script.into_iter().collect()),
            cad,
            asked: Mutex::new(Vec::new()),
        }
    }

    /// The sessions queried, in order.
    pub fn asked(&self) -> Vec<u32> {
        self.asked
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

impl SessionState for FakeSessionState {
    fn query(&self, session: u32) -> Result<Console, u32> {
        self.asked
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(session);
        let mut script = self.script.lock().unwrap_or_else(PoisonError::into_inner);
        let answer = if script.len() > 1 {
            script.pop_front()
        } else {
            script.front().copied()
        };
        answer.expect("FakeSessionState: no answer scripted")
    }

    fn cad(&self) -> Option<u32> {
        self.cad
    }
}

#[cfg(windows)]
pub use win32::{Win32SessionState, Win32SessionState as Win32};

#[cfg(windows)]
mod win32 {
    use windows::Win32::Foundation::ERROR_SUCCESS;
    use windows::Win32::System::Registry::{HKEY_LOCAL_MACHINE, RRF_RT_REG_DWORD, RegGetValueW};
    use windows::Win32::System::RemoteDesktop::{
        WTSFreeMemory, WTSINFOEXW, WTSQuerySessionInformationW, WTSSessionInfoEx,
    };
    use windows::core::{PWSTR, w};

    use super::{NOT_LEVEL_1, SHORT, SessionState};
    use crate::datadir;
    use crate::lock_plan::Console;

    /// The seam as Win32 calls: [`WTSQuerySessionInformationW`] and [`RegGetValueW`].
    ///
    /// [`WTSQuerySessionInformationW`]: windows::Win32::System::RemoteDesktop::WTSQuerySessionInformationW
    /// [`RegGetValueW`]: windows::Win32::System::Registry::RegGetValueW
    #[derive(Clone, Copy, Debug, Default)]
    pub struct Win32SessionState;

    impl SessionState for Win32SessionState {
        fn query(&self, session: u32) -> Result<Console, u32> {
            let (mut buffer, mut bytes) = (PWSTR::null(), 0);
            // SAFETY: no server handle is the local server (WTS_CURRENT_SERVER_HANDLE); `buffer` and `bytes` are live
            // values the call writes, and the buffer it allocates is freed by `Buffer` below.
            let asked = unsafe {
                WTSQuerySessionInformationW(
                    None,
                    session,
                    WTSSessionInfoEx,
                    &mut buffer,
                    &mut bytes,
                )
            };
            // Freed when this returns, on every path.
            let buffer = Buffer(buffer);
            asked.map_err(|e| datadir::code(&e))?;
            if buffer.0.is_null() || (bytes as usize) < size_of::<WTSINFOEXW>() {
                return Err(SHORT);
            }
            // SAFETY: the call succeeded and wrote `bytes` bytes at `buffer`, at least a WTSINFOEXW, alive until
            // `buffer` drops; it is copied out unaligned, so the allocation's alignment does not matter.
            let info = unsafe { buffer.0.0.cast::<WTSINFOEXW>().read_unaligned() };
            if info.Level != 1 {
                return Err(NOT_LEVEL_1);
            }
            // SAFETY: `Level` 1 says the union holds the level-1 structure, which is integers and arrays alone.
            let level1 = unsafe { info.Data.WTSInfoExLevel1 };
            let user = crate::text(&level1.UserName);
            Ok(Console::read(&user, level1.SessionFlags.cast_unsigned()))
        }

        fn cad(&self) -> Option<u32> {
            // This key alone: on a test machine PA-03 read `DisableCAD` 0 here and 1 under
            // `SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon`, and the logon and lock screens both asked for
            // the sequence, so this key's 0 won over the Winlogon key's 1.
            let key = w!(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System");
            let (name, flags) = (w!("DisableCAD"), RRF_RT_REG_DWORD);
            let (mut value, mut bytes) = (0u32, size_of::<u32>() as u32);
            let (data, size) = (Some((&raw mut value).cast()), Some(&raw mut bytes));
            // SAFETY: `key` and `name` are NUL-terminated literals; `data` points to `value`, a live u32 of `bytes`
            // bytes, the most a REG_DWORD (all `flags` accepts) needs; `size` points to `bytes`, which the call writes.
            let read =
                unsafe { RegGetValueW(HKEY_LOCAL_MACHINE, key, name, flags, None, data, size) };
            // A missing value or key (`ERROR_FILE_NOT_FOUND`), and any other failure, is `None`.
            (read == ERROR_SUCCESS).then_some(value)
        }
    }

    /// A buffer `WTSQuerySessionInformationW` allocated, freed when dropped.
    struct Buffer(PWSTR);

    impl Drop for Buffer {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: the pointer came from WTSQuerySessionInformationW and is freed once, here.
                unsafe { WTSFreeMemory(self.0.0.cast()) };
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::console_query::{ConsoleQuery, Win32Console};

        /// Whatever the runner's session is (signed in or not, locked or not), it reads as a state, or fails with a
        /// code.
        #[test]
        fn this_process_session_has_a_state_or_a_code() {
            let session = Win32Console
                .session_of(std::process::id())
                .expect("this process's session");
            if let Err(code) = Win32SessionState.query(session) {
                assert_ne!(code, 0, "session {session}: a failure carries its code");
            }
        }

        #[test]
        fn a_session_that_does_not_exist_is_an_error() {
            // Far above any session a host makes, and clear of 0xFFFFFFFF (WTS_CURRENT_SESSION) and 0xFFFFFFFE.
            let code = Win32SessionState
                .query(0x00FF_FFFF)
                .expect_err("no such session");
            assert_ne!(code, 0);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lock_plan::LockState;

    #[test]
    fn the_fake_returns_the_scripted_states() {
        let unlocked = Console::read("alice", 1);
        let nobody = Console::read("", 0);
        // ERROR_ACCESS_DENIED, returned unchanged.
        let fake = FakeSessionState::new([Ok(unlocked), Ok(nobody), Err(5)], Some(1));
        assert_eq!(fake.query(1), Ok(unlocked));
        assert_eq!(fake.query(1), Ok(nobody));
        assert_eq!(fake.query(2), Err(5));
        // The last answer stands.
        assert_eq!(fake.query(2), Err(5));
        assert_eq!(fake.asked(), [1, 1, 2, 2]);
        assert_eq!(fake.cad(), Some(1));
        assert_eq!(
            (unlocked.signed_in, unlocked.lock),
            (true, LockState::Unlocked)
        );
        assert_eq!((nobody.signed_in, nobody.lock), (false, LockState::Locked));
        let unknown = Console::read("bob", u32::MAX);
        let fake = FakeSessionState::new([Ok(unknown)], None);
        assert_eq!(fake.query(3), Ok(unknown));
        assert_eq!(fake.cad(), None);
    }
}
