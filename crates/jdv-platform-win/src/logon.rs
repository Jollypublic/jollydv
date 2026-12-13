//! The account check's real calls.
//!
//! The `Logon` seam, its fake and [`Password`] build on every target; only `Win32Logon` is `cfg(windows)`. A check is
//! one `LogonUserW` with the network logon type and the default provider, then the token's user SID and its
//! groups, each with its attributes, for [`crate::membership`] to decide on. The token handle is closed and the
//! password zeroed before a check returns, on every path. `CheckTokenMembership` is never called.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, PoisonError};

use zeroize::Zeroize;

use crate::account::Account;
use crate::membership::{Group, Sid};

/// `ERROR_LOGON_FAILURE`: a wrong password or an unknown user, and the fake's answer once its script is
/// empty.
pub const LOGON_FAILURE: u32 = 1326;

/// A password as `LogonUserW` reads it: UTF-16 with its terminating NUL, in one allocation made at its final size,
/// which nothing grows or moves (a reallocation would leave a copy behind). It is overwritten with zeros on drop,
/// and by every check before it returns, with writes the compiler cannot remove (`zeroize`).
pub struct Password<B: AsMut<[u16]> = Box<[u16]>>(B);

impl Password {
    /// `text` as UTF-16, written once into a buffer of its final size; `None` when `text` holds a NUL, which
    /// Windows would read as the end, checking a shorter password than the one typed.
    pub fn new(text: &str) -> Option<Self> {
        if text.contains('\0') {
            return None;
        }
        let mut buffer = vec![0; text.encode_utf16().count() + 1].into_boxed_slice();
        // The last unit stays the NUL.
        buffer
            .iter_mut()
            .zip(text.encode_utf16())
            .for_each(|(unit, c)| *unit = c);
        Some(Self(buffer))
    }
}

impl<B: AsRef<[u16]> + AsMut<[u16]>> Password<B> {
    /// The UTF-16 units, the terminating NUL included.
    pub fn as_wide(&self) -> &[u16] {
        self.0.as_ref()
    }

    /// Overwrites every unit with zero.
    pub fn zero(&mut self) {
        self.0.as_mut().zeroize();
    }
}

impl<B: AsMut<[u16]>> Drop for Password<B> {
    fn drop(&mut self) {
        self.0.as_mut().zeroize();
    }
}

/// Zeroes the password it holds when dropped, so that every path out of a check, a panic included, zeroes it.
struct Wiped<'a>(&'a mut Password);

impl Drop for Wiped<'_> {
    fn drop(&mut self) {
        self.0.zero();
    }
}

/// A passed check: the account's SID from `TokenUser` and every entry of `TokenGroups` with its attributes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Checked {
    pub user: Sid,
    pub groups: Vec<Group>,
}

/// The account check.
pub trait Logon {
    /// Checks `password` for `account`, as [`crate::account::parse`] made it. An `Err` holds the Windows code
    /// unchanged; every one is the same `auth_failed` ([`crate::account::outcome`]). `password` is zeroed before
    /// this returns, whatever the outcome.
    fn check(&self, account: &Account, password: &mut Password) -> Result<Checked, u32>;
}

/// An account check for tests: it gives its script of results in order, then repeats the last; an empty script
/// fails every check with [`LOGON_FAILURE`]. It zeroes the password as the real check does and counts its calls.
#[derive(Debug, Default)]
pub struct FakeLogon {
    script: Mutex<VecDeque<Result<Checked, u32>>>,
    calls: AtomicUsize,
}

impl FakeLogon {
    pub fn new(script: impl IntoIterator<Item = Result<Checked, u32>>) -> Self {
        Self {
            script: Mutex::new(script.into_iter().collect()),
            calls: AtomicUsize::new(0),
        }
    }

    /// How many checks were made.
    pub fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl Logon for FakeLogon {
    fn check(&self, _account: &Account, password: &mut Password) -> Result<Checked, u32> {
        let _wiped = Wiped(password);
        self.calls.fetch_add(1, Ordering::SeqCst);
        let mut script = self.script.lock().unwrap_or_else(PoisonError::into_inner);
        let result = if script.len() > 1 {
            script.pop_front()
        } else {
            script.front().cloned()
        };
        result.unwrap_or(Err(LOGON_FAILURE))
    }
}

#[cfg(windows)]
pub use win32::{Win32Logon, Win32Logon as Win32};

#[cfg(windows)]
mod win32 {
    use std::ffi::c_void;
    use std::mem::offset_of;

    use windows::Win32::Foundation::{CloseHandle, ERROR_INSUFFICIENT_BUFFER, HANDLE, WIN32_ERROR};
    use windows::Win32::Security::{
        GetLengthSid, GetTokenInformation, LOGON32_LOGON_NETWORK, LOGON32_PROVIDER_DEFAULT,
        LogonUserW, PSID, SID_AND_ATTRIBUTES, TOKEN_GROUPS, TOKEN_INFORMATION_CLASS, TOKEN_USER,
        TokenGroups, TokenUser,
    };
    use windows::core::PCWSTR;

    use super::{Checked, Logon, Password, Wiped};
    use crate::account::Account;
    use crate::membership::{Group, Sid};

    /// The account check as Win32 calls: [`LogonUserW`], then [`GetTokenInformation`] for `TokenUser` and
    /// `TokenGroups`.
    ///
    /// [`LogonUserW`]: windows::Win32::Security::LogonUserW
    /// [`GetTokenInformation`]: windows::Win32::Security::GetTokenInformation
    #[derive(Clone, Copy, Debug, Default)]
    pub struct Win32Logon;

    impl Logon for Win32Logon {
        fn check(&self, account: &Account, password: &mut Password) -> Result<Checked, u32> {
            let password = Wiped(password);
            let user = wide(&account.user);
            let domain = account.domain.as_deref().map(wide);
            let domain = domain
                .as_ref()
                .map_or(PCWSTR::null(), |d| PCWSTR(d.as_ptr()));
            let mut token = HANDLE::default();
            // SAFETY: the name, the domain (or NULL, for a UPN) and the password are NUL-terminated UTF-16 that
            // outlive the call; `token` is a live HANDLE the call writes.
            let logged = unsafe {
                LogonUserW(
                    PCWSTR(user.as_ptr()),
                    domain,
                    PCWSTR(password.0.as_wide().as_ptr()),
                    LOGON32_LOGON_NETWORK,
                    LOGON32_PROVIDER_DEFAULT,
                    &mut token,
                )
            };
            // Zeroed after the call; `Wiped` zeroes it again on the way out.
            password.0.zero();
            logged.map_err(|e| code(&e))?;
            // Closed when this returns, on every path (the logon lasts while a handle is open).
            let token = Token(token);
            let user = information(&token, TokenUser)?;
            // SAFETY: the buffer holds what `TokenUser` wrote: a TOKEN_USER whose SID lies in the same buffer, and
            // the buffer is aligned for it.
            let user = unsafe { sid(user.as_ptr().cast::<TOKEN_USER>().read().User.Sid) };
            let groups = information(&token, TokenGroups)?;
            Ok(Checked {
                user,
                groups: entries(&groups),
            })
        }
    }

    /// A token handle, closed when dropped.
    struct Token(HANDLE);

    impl Drop for Token {
        fn drop(&mut self) {
            // SAFETY: the handle came from a successful LogonUserW and is closed once, here.
            let _ = unsafe { CloseHandle(self.0) };
        }
    }

    /// `text` as NUL-terminated UTF-16.
    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain([0]).collect()
    }

    /// A failed call's code as `GetLastError` gave it.
    fn code(error: &windows::core::Error) -> u32 {
        WIN32_ERROR::from_error(error).map_or(error.code().0.cast_unsigned(), |c| c.0)
    }

    /// The token's `class`, in a buffer sized by a first call and aligned for the structures it holds.
    fn information(token: &Token, class: TOKEN_INFORMATION_CLASS) -> Result<Vec<u64>, u32> {
        let mut len = 0;
        // SAFETY: no buffer and a length of 0 ask for the size, which the call writes to the live `len`.
        if let Err(e) = unsafe { GetTokenInformation(token.0, class, None, 0, &mut len) } {
            let code = code(&e);
            if code != ERROR_INSUFFICIENT_BUFFER.0 {
                return Err(code);
            }
        }
        let mut buffer = vec![0u64; (len as usize).div_ceil(size_of::<u64>())];
        let ptr = buffer.as_mut_ptr().cast::<c_void>();
        // SAFETY: `buffer` holds at least `len` writable bytes; `len` is a live u32 the call writes.
        unsafe { GetTokenInformation(token.0, class, Some(ptr), len, &mut len) }
            .map_err(|e| code(&e))?;
        Ok(buffer)
    }

    /// The groups of a `TokenGroups` buffer, each SID copied with its attributes. A count running past the buffer is
    /// cut to what it holds, which can only drop groups and so errs towards refusing.
    fn entries(buffer: &[u64]) -> Vec<Group> {
        let groups = buffer.as_ptr().cast::<TOKEN_GROUPS>();
        let room = size_of_val(buffer).saturating_sub(offset_of!(TOKEN_GROUPS, Groups));
        // SAFETY: the buffer holds what `TokenGroups` wrote, a TOKEN_GROUPS, and is aligned for it; the entries
        // read are those that lie inside it, from a pointer that keeps the whole buffer's provenance.
        let entries = unsafe {
            let count = ((*groups).GroupCount as usize).min(room / size_of::<SID_AND_ATTRIBUTES>());
            std::slice::from_raw_parts((&raw const (*groups).Groups).cast(), count)
        };
        let group = |e: &SID_AND_ATTRIBUTES| Group {
            // SAFETY: a SID the call wrote, in the same live buffer.
            sid: unsafe { sid(e.Sid) },
            attributes: e.Attributes,
        };
        entries.iter().map(group).collect()
    }

    /// A copy of the SID at `psid`.
    ///
    /// # Safety
    /// `psid` points to a valid SID that stays alive during the call.
    unsafe fn sid(psid: PSID) -> Sid {
        // SAFETY: the caller's guarantee; GetLengthSid gives the SID's length in bytes.
        let len = unsafe { GetLengthSid(psid) } as usize;
        // SAFETY: the SID's `len` bytes are readable, per the caller's guarantee.
        Sid::new(unsafe { std::slice::from_raw_parts(psid.0.cast::<u8>(), len) }.to_vec())
    }

    #[cfg(test)]
    mod tests {
        use windows::Win32::System::Threading::{GetCurrentProcess, GetProcessHandleCount};

        use super::*;
        use crate::account::parse;

        /// A local name no host has.
        const NOBODY: &str = "jdv-no-such-user-020";

        fn handles() -> u32 {
            let mut count = 0;
            // SAFETY: the pseudo-handle needs no closing; `count` is a live u32 the call writes.
            unsafe { GetProcessHandleCount(GetCurrentProcess(), &mut count) }
                .expect("handle count");
            count
        }

        #[test]
        fn an_unknown_user_returns_1326_and_zeroes_the_password() {
            let account = parse(NOBODY, "jdv-test-host").expect("a bare name");
            let mut password = Password::new("not-a-password").expect("no NUL");
            assert_eq!(Win32Logon.check(&account, &mut password), Err(1326));
            assert!(password.as_wide().iter().all(|&u| u == 0));
        }

        #[test]
        fn the_handle_count_is_unchanged_over_100_failed_checks() {
            let account = parse(NOBODY, "jdv-test-host").expect("a bare name");
            let check = || {
                let mut password = Password::new("not-a-password").expect("no NUL");
                assert!(Win32Logon.check(&account, &mut password).is_err());
            };
            // The first check loads what the logon keeps loaded. Other tests run alongside, so a round is
            // retried: a handle leaked per check shows in every round.
            // A handle left per call adds at least 100 a round; the runner's parallel tests add a few (#1987).
            const NOISE: u32 = 50;
            check();
            let round = |_| {
                let before = handles();
                (0..100).for_each(|_| check());
                (before, handles())
            };
            let rounds: Vec<(u32, u32)> = (0..3).map(round).collect();
            assert!(
                rounds.iter().any(|(b, a)| a.saturating_sub(*b) < NOISE),
                "{rounds:?}"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::account::{LISTED, parse};
    use crate::membership::ADMINISTRATORS;

    fn account() -> Account {
        parse("alice", "WIN-HOST").expect("a bare name")
    }

    fn zeroed(password: &Password<impl AsRef<[u16]> + AsMut<[u16]>>) -> bool {
        password.as_wide().iter().all(|&u| u == 0)
    }

    #[test]
    fn the_fake_returns_each_listed_code() {
        let fake = FakeLogon::new(LISTED.iter().map(|&(code, _)| Err(code)));
        for (code, name) in LISTED {
            let mut password = Password::new("hunter2").expect("no NUL");
            assert_eq!(fake.check(&account(), &mut password), Err(code), "{name}");
            assert!(zeroed(&password), "{name}");
        }
        assert_eq!(fake.calls(), LISTED.len());
        let checked = Checked {
            user: ADMINISTRATORS,
            groups: vec![],
        };
        let mut password = Password::new("hunter2").expect("no NUL");
        let fake = FakeLogon::new([Ok(checked.clone())]);
        assert_eq!(fake.check(&account(), &mut password), Ok(checked));
        assert!(zeroed(&password));
        let empty = FakeLogon::default().check(&account(), &mut password);
        assert_eq!(empty, Err(LOGON_FAILURE));
    }

    #[test]
    fn a_password_is_zeroed_on_drop() {
        // Observed through a borrowed buffer, as a freed one cannot be read.
        let mut store: Vec<u16> = "hunter2".encode_utf16().chain([0]).collect();
        drop(Password(&mut store[..]));
        assert_eq!(store, [0; 8]);
    }

    #[test]
    fn a_password_never_reallocates() {
        let text = "pässwörd 🔑";
        let mut password = Password::new(text).expect("no NUL");
        assert!(
            password
                .as_wide()
                .iter()
                .copied()
                .eq(text.encode_utf16().chain([0]))
        );
        let (ptr, len) = (password.as_wide().as_ptr(), password.as_wide().len());
        let _ = FakeLogon::default().check(&account(), &mut password);
        password.zero();
        assert_eq!(password.as_wide().as_ptr(), ptr);
        assert_eq!(password.as_wide().len(), len);
        assert!(zeroed(&password));
    }

    #[test]
    fn a_password_with_a_nul_is_refused() {
        assert!(Password::new("hunter\0two").is_none());
        assert_eq!(Password::new("").expect("empty").as_wide(), [0]);
    }
}
