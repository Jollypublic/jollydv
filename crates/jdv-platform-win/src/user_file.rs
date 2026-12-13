//! The signed-in user's token and the impersonation guard.
//!
//! The [`TokenSource`] seam and its fake build on every target; the rest is `cfg(windows)` and runs on the one file
//! thread. `Console` takes the console session's user token with `WTSQueryUserToken` (it needs SYSTEM); `OwnProcess`
//! duplicates this process's token for the hosted runner's tests and is built only for tests. `impersonate` calls
//! `ImpersonateLoggedOnUser` and returns a `Guard` that reverts on drop; `profile` resolves the user's profile
//! directory with the token. The linked token is never asked for, and every token handle is closed on every path.

use std::collections::VecDeque;

/// `ERROR_NO_TOKEN`: `WTSQueryUserToken` with nobody signed in, and the fake's
/// answer once its script is empty.
pub const NO_TOKEN: u32 = 1008;

/// Where the user's token comes from.
pub trait TokenSource {
    type Token;
    /// The token, or the Windows code unchanged; any failure means nobody is signed in, `unavailable`.
    fn token(&mut self) -> Result<Self::Token, u32>;
}

/// A token source for tests: it gives its script of results in order, then repeats the last; an empty script fails
/// every call with [`NO_TOKEN`].
#[derive(Debug, Default)]
pub struct FakeSource {
    script: VecDeque<Result<(), u32>>,
}

impl FakeSource {
    pub fn new(script: impl IntoIterator<Item = Result<(), u32>>) -> Self {
        Self {
            script: script.into_iter().collect(),
        }
    }
}

impl TokenSource for FakeSource {
    type Token = ();

    fn token(&mut self) -> Result<(), u32> {
        let result = if self.script.len() > 1 {
            self.script.pop_front()
        } else {
            self.script.front().copied()
        };
        result.unwrap_or(Err(NO_TOKEN))
    }
}

#[cfg(windows)]
pub use win32::{Console, Guard, Token, impersonate, profile};
#[cfg(windows)]
pub(crate) use win32::{code, profile_code};

#[cfg(all(test, windows))]
pub use win32::{OwnProcess, TOKENS};

#[cfg(windows)]
mod win32 {
    use std::cell::Cell;
    use std::ffi::OsString;
    use std::marker::PhantomData;
    use std::os::windows::ffi::OsStringExt;
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use std::path::PathBuf;

    use windows::Win32::Foundation::ERROR_BAD_IMPERSONATION_LEVEL;
    use windows::Win32::Foundation::{HANDLE, WIN32_ERROR};
    use windows::Win32::Security::{
        GetTokenInformation, ImpersonateLoggedOnUser, RevertToSelf, SECURITY_IMPERSONATION_LEVEL,
        SecurityImpersonation, TOKEN_QUERY, TokenImpersonationLevel,
    };
    use windows::Win32::System::Com::CoTaskMemFree;
    use windows::Win32::System::RemoteDesktop::{WTSGetActiveConsoleSessionId, WTSQueryUserToken};
    use windows::Win32::System::Threading::{GetCurrentThread, OpenThreadToken};
    use windows::Win32::UI::Shell::{FOLDERID_Profile, KF_FLAG_DEFAULT, SHGetKnownFolderPath};
    use windows::core::PWSTR;

    use super::TokenSource;
    use crate::user_file_plan::StoreError;

    /// A token handle, closed when dropped.
    #[derive(Debug)]
    pub struct Token(OwnedHandle);

    impl Token {
        /// # Safety
        /// `handle` is a token handle a call has just opened, with no other owner.
        unsafe fn own(handle: HANDLE) -> Self {
            // SAFETY: the caller's guarantee.
            Self(unsafe { OwnedHandle::from_raw_handle(handle.0) })
        }

        fn raw(&self) -> HANDLE {
            HANDLE(self.0.as_raw_handle())
        }
    }

    /// The user signed in on the console session of the moment, through `WTSQueryUserToken` (SYSTEM only).
    #[derive(Clone, Copy, Debug, Default)]
    pub struct Console;

    impl TokenSource for Console {
        type Token = Token;

        fn token(&mut self) -> Result<Token, u32> {
            // SAFETY: a call with no arguments.
            let session = unsafe { WTSGetActiveConsoleSessionId() };
            let mut token = HANDLE::default();
            // SAFETY: `token` is a live HANDLE the call writes; a session with nobody signed in fails with a code.
            unsafe { WTSQueryUserToken(session, &mut token) }.map_err(|e| code(&e))?;
            // SAFETY: the call succeeded, so `token` is new and ours alone.
            Ok(unsafe { Token::own(token) })
        }
    }

    /// This process's own token as an impersonation token, for the hosted runner's tests, which do not run as
    /// SYSTEM; never built outside tests.
    #[cfg(test)]
    #[derive(Clone, Copy, Debug, Default)]
    pub struct OwnProcess;

    #[cfg(test)]
    impl TokenSource for OwnProcess {
        type Token = Token;

        fn token(&mut self) -> Result<Token, u32> {
            own_token(SecurityImpersonation)
        }
    }

    /// Held by every test that opens a token, so that no other test's token reuses a closed handle's value.
    #[cfg(test)]
    pub static TOKENS: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// This process's token, duplicated as an impersonation token at `level`.
    #[cfg(test)]
    fn own_token(level: SECURITY_IMPERSONATION_LEVEL) -> Result<Token, u32> {
        use windows::Win32::Security::{
            DuplicateTokenEx, TOKEN_DUPLICATE, TOKEN_IMPERSONATE, TokenImpersonation,
        };
        use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
        let mut own = HANDLE::default();
        // SAFETY: the pseudo handle needs no closing; `own` is a live HANDLE the call writes.
        unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE, &mut own) }
            .map_err(|e| code(&e))?;
        // SAFETY: the call succeeded, so `own` is new and ours alone; it is closed on every return.
        let own = unsafe { Token::own(own) };
        let (access, mut new) = (TOKEN_QUERY | TOKEN_IMPERSONATE, HANDLE::default());
        let kind = TokenImpersonation;
        // SAFETY: `own` is open with TOKEN_DUPLICATE; `new` is a live HANDLE the call writes.
        unsafe { DuplicateTokenEx(own.raw(), access, None, level, kind, &mut new) }
            .map_err(|e| code(&e))?;
        // SAFETY: as for `own`.
        Ok(unsafe { Token::own(new) })
    }

    thread_local! {
        /// Whether a [`Guard`] is alive on this thread.
        static LIVE: Cell<bool> = const { Cell::new(false) };
    }

    /// Impersonation in effect on the thread that made it, which ends when it is dropped. It is neither `Send` nor
    /// `Sync`, so it is dropped on that thread.
    #[derive(Debug)]
    pub struct Guard(PhantomData<*const ()>);

    impl Drop for Guard {
        fn drop(&mut self) {
            // SAFETY: a call with no arguments; it ends this thread's impersonation.
            if unsafe { RevertToSelf() }.is_err() {
                // The thread would go on as the user: no further call may run on it.
                std::process::abort();
            }
            LIVE.set(false);
        }
    }

    /// Impersonates `token` on this thread until the guard is dropped; an `Err` holds the Windows code, and the
    /// thread is then not impersonating. An impersonation below `SecurityImpersonation`, as Windows gives
    /// a caller without the right to impersonate, is reverted and refused with `ERROR_BAD_IMPERSONATION_LEVEL`.
    /// One guard at a time: a second while one is alive panics, as the first one's revert would end both.
    pub fn impersonate(token: &Token) -> Result<Guard, u32> {
        on(token.raw())
    }

    fn on(handle: HANDLE) -> Result<Guard, u32> {
        assert!(!LIVE.get(), "a second impersonation guard on one thread");
        // SAFETY: any handle value; one that is not an open token fails with a code.
        unsafe { ImpersonateLoggedOnUser(handle) }.map_err(|e| code(&e))?;
        LIVE.set(true);
        // Reverts if the level is refused or cannot be read.
        let guard = Guard(PhantomData);
        if level()?.0 < SecurityImpersonation.0 {
            return Err(ERROR_BAD_IMPERSONATION_LEVEL.0);
        }
        Ok(guard)
    }

    /// The impersonation level of this thread's token.
    fn level() -> Result<SECURITY_IMPERSONATION_LEVEL, u32> {
        let mut handle = HANDLE::default();
        // SAFETY: the pseudo handle needs no closing; `handle` is a live HANDLE the call writes.
        unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, true, &mut handle) }
            .map_err(|e| code(&e))?;
        // SAFETY: the call succeeded, so the handle is new and ours alone.
        let token = unsafe { Token::own(handle) };
        let (mut level, mut len) = (SECURITY_IMPERSONATION_LEVEL::default(), 0);
        let size = size_of_val(&level) as u32;
        let out = Some((&raw mut level).cast());
        // SAFETY: `out` points to a live SECURITY_IMPERSONATION_LEVEL of `size` bytes; `len` is a live u32.
        unsafe { GetTokenInformation(token.raw(), TokenImpersonationLevel, out, size, &mut len) }
            .map_err(|e| code(&e))?;
        Ok(level)
    }

    /// The user's profile directory, resolved with `token` by `SHGetKnownFolderPath`; any failure is
    /// [`StoreError::Unavailable`].
    pub fn profile(token: &Token) -> Result<PathBuf, StoreError> {
        profile_code(token).map_err(|_| StoreError::Unavailable)
    }

    /// As [`profile`], with the call's code on failure.
    pub(crate) fn profile_code(token: &Token) -> Result<PathBuf, u32> {
        // SAFETY: the GUID is a static; `token` is open and outlives the call.
        let path =
            unsafe { SHGetKnownFolderPath(&FOLDERID_Profile, KF_FLAG_DEFAULT, Some(token.raw())) }
                .map_err(|e| code(&e))?;
        let path = TaskMem(path);
        // SAFETY: the call succeeded, so it wrote a NUL-terminated string, alive until `path` is dropped.
        let wide = unsafe { path.0.as_wide() };
        Ok(PathBuf::from(OsString::from_wide(wide)))
    }

    /// A string the system allocated for us, freed when dropped.
    struct TaskMem(PWSTR);

    impl Drop for TaskMem {
        fn drop(&mut self) {
            // SAFETY: the string came from SHGetKnownFolderPath and is freed once, here.
            unsafe { CoTaskMemFree(Some(self.0.0.cast_const().cast())) };
        }
    }

    /// A failed call's code as `GetLastError` gave it.
    pub(crate) fn code(error: &windows::core::Error) -> u32 {
        WIN32_ERROR::from_error(error).map_or(error.code().0.cast_unsigned(), |c| c.0)
    }

    #[cfg(test)]
    mod tests {
        use std::sync::PoisonError;

        use windows::Win32::Foundation::{ERROR_INVALID_HANDLE, ERROR_NO_TOKEN};
        use windows::Win32::Security::SecurityIdentification;

        use super::super::OwnProcess;
        use super::*;

        fn own() -> (std::sync::MutexGuard<'static, ()>, Token) {
            let lock = TOKENS.lock().unwrap_or_else(PoisonError::into_inner);
            (lock, OwnProcess.token().expect("this process's token"))
        }

        /// Whether this thread is impersonating: `OpenThreadToken` fails with `ERROR_NO_TOKEN` when it is not.
        fn impersonating() -> bool {
            let mut handle = HANDLE::default();
            // SAFETY: the pseudo handle needs no closing; `handle` is a live HANDLE the call writes.
            let opened =
                unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, true, &mut handle) };
            match opened {
                // SAFETY: the call succeeded, so the handle is ours alone; it is closed at once.
                Ok(()) => drop(unsafe { Token::own(handle) }),
                Err(ref e) => assert_eq!(code(e), ERROR_NO_TOKEN.0),
            }
            opened.is_ok()
        }

        #[test]
        fn the_guard_reverts_on_drop() {
            let (_lock, token) = own();
            assert!(!impersonating());
            let guard = impersonate(&token).expect("impersonation");
            assert!(impersonating());
            drop(guard);
            assert!(!impersonating());
        }

        #[test]
        fn the_profile_is_an_absolute_directory() {
            let (_lock, token) = own();
            let path = profile(&token).expect("the profile");
            assert!(path.is_absolute() && path.is_dir(), "{path:?}");
        }

        #[test]
        fn a_closed_token_fails_impersonation_with_its_code() {
            let (_lock, token) = own();
            let closed = token.raw();
            drop(token);
            assert_eq!(on(closed).map(drop), Err(ERROR_INVALID_HANDLE.0));
            assert!(!impersonating());
        }

        #[test]
        fn an_identification_token_is_refused_with_1346() {
            let (_lock, _) = own();
            let token = own_token(SecurityIdentification).expect("an identification token");
            assert_eq!(impersonate(&token).map(drop), Err(1346));
            assert!(!impersonating());
        }

        #[test]
        #[should_panic(expected = "a second impersonation guard")]
        fn a_second_guard_on_one_thread_panics() {
            let (_lock, token) = own();
            let _first = impersonate(&token).expect("impersonation");
            let _second = impersonate(&token);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_fake_source_returns_each_scripted_failure() {
        // `WTSQueryUserToken`'s codes: 1008 nobody signed in, 1314 once.
        let mut source = FakeSource::new([Err(1008), Err(1314), Ok(())]);
        assert_eq!(source.token(), Err(1008));
        assert_eq!(source.token(), Err(1314));
        assert_eq!((source.token(), source.token()), (Ok(()), Ok(())));
        assert_eq!(FakeSource::default().token(), Err(NO_TOKEN));
    }
}
