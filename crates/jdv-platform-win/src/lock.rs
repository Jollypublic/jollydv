//! The lock request, the real call (gate PA-37;
//! `spec/win32-contract.md`, "Lock").
//!
//! [`Locker::request`] calls `LockWorkStation` once, on the calling thread. It waits for nothing and retries nothing:
//! its reply is the confirmation's input, [`Confirm::on_reply`]'s `initiated` and `code`. A nonzero return means only
//! that the lock was initiated; the console session's lock flag, read through `session_state`'s query, confirms it.
//!
//! **The caller's rule**: the calling thread is on `Default` and never follows the input desktop. The agent
//! makes the call from its channel's own thread, started on `Default`, after the input desktop has returned to
//! `Default` or 5 s have passed. PA-37: after the call from a thread on `Default`, never
//! attached, the lock flag read locked with the Ctrl+Alt+Del screen and with a UAC prompt as the input desktop.
//!
//! The seam and its fake build on every target; only `Win32Locker` is `cfg(windows)`. No test calls the real function,
//! which would lock the runner's own session (the lock is checked on a Windows host).
//!
//! [`Confirm::on_reply`]: crate::lock_confirm::Confirm::on_reply

use std::collections::VecDeque;
use std::sync::{Mutex, PoisonError};

/// Asks Windows to lock the console session.
pub trait Locker {
    /// One `LockWorkStation` call on the calling thread: whether it returned nonzero and, when it returned zero,
    /// `GetLastError`'s code (0 when it returned nonzero).
    fn request(&self) -> (bool, u32);
}

/// What [`Locker::request`] answers for the call's result: `Ok` when it returned nonzero, `Err` with
/// `GetLastError`'s code when it returned zero.
pub fn reply(called: Result<(), u32>) -> (bool, u32) {
    match called {
        Ok(()) => (true, 0),
        Err(code) => (false, code),
    }
}

/// The seam for tests: [`request`](Locker::request) answers its script of call results in order, then repeats the
/// last, and records the name of each calling thread.
#[derive(Debug)]
pub struct FakeLocker {
    script: Mutex<VecDeque<Result<(), u32>>>,
    calls: Mutex<Vec<Option<String>>>,
}

impl FakeLocker {
    /// `script` is the call's results in order, at least one: `Ok` for nonzero, `Err` with the code for zero.
    pub fn new(script: impl IntoIterator<Item = Result<(), u32>>) -> Self {
        Self {
            script: Mutex::new(script.into_iter().collect()),
            calls: Mutex::new(Vec::new()),
        }
    }

    /// The calling thread's name for each request, in order (`None` for an unnamed thread).
    pub fn calls(&self) -> Vec<Option<String>> {
        self.calls
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

impl Locker for FakeLocker {
    fn request(&self) -> (bool, u32) {
        let thread = std::thread::current().name().map(str::to_owned);
        self.calls
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(thread);
        let mut script = self.script.lock().unwrap_or_else(PoisonError::into_inner);
        let called = if script.len() > 1 {
            script.pop_front()
        } else {
            script.front().copied()
        };
        reply(called.expect("FakeLocker: no result scripted"))
    }
}

#[cfg(windows)]
pub use win32::{Win32Locker, Win32Locker as Win32};

#[cfg(windows)]
mod win32 {
    use windows::Win32::System::Shutdown::LockWorkStation;

    use super::{Locker, reply};
    use crate::datadir;

    /// The seam as the Win32 call [`LockWorkStation`].
    ///
    /// [`LockWorkStation`]: windows::Win32::System::Shutdown::LockWorkStation
    #[derive(Clone, Copy, Debug, Default)]
    pub struct Win32Locker;

    impl Locker for Win32Locker {
        fn request(&self) -> (bool, u32) {
            // SAFETY: the call takes no argument; on a zero return the binding reads GetLastError at once.
            let called = unsafe { LockWorkStation() };
            reply(called.map_err(|e| datadir::code(&e)))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `ERROR_ACCESS_DENIED`.
    const DENIED: u32 = 5;

    #[test]
    fn the_fake_returns_the_scripted_reply() {
        let fake = FakeLocker::new([Ok(()), Err(DENIED)]);
        assert_eq!(fake.request(), (true, 0));
        assert_eq!(fake.request(), (false, DENIED));
        // The last answer stands.
        assert_eq!(fake.request(), (false, DENIED));
        // Each call is recorded with the calling thread's name, so a caller's test can tell which thread called.
        let on_default = std::thread::Builder::new().name("lock-on-default".into());
        std::thread::scope(|s| {
            let called = on_default.spawn_scoped(s, || fake.request()).unwrap();
            assert_eq!(called.join().unwrap(), (false, DENIED));
        });
        let calls = fake.calls();
        assert_eq!(calls.len(), 4);
        let test_thread = std::thread::current().name().map(str::to_owned);
        assert_eq!(calls[..3], vec![test_thread; 3]);
        assert_eq!(calls[3].as_deref(), Some("lock-on-default"));
    }

    #[test]
    fn a_zero_result_carries_the_code() {
        assert_eq!(reply(Err(DENIED)), (false, DENIED));
        // A zero return whose last error is 0 says so; it is still not "initiated".
        assert_eq!(reply(Err(0)), (false, 0));
        // Nonzero, "initiated", carries no code.
        assert_eq!(reply(Ok(())), (true, 0));
        let fake = FakeLocker::new([Err(DENIED)]);
        assert_eq!(fake.request(), (false, DENIED));
    }
}
