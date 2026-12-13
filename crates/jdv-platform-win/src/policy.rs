//! The host's lockout policy and the account lookups by SID (ADR-001 A2 decisions 2 and 3).
//!
//! The `Policy` seam, its [`FakePolicy`] and the decisions on what the calls give build on every target, with no OS
//! call; only `Win32Policy` is `cfg(windows)`.
//! [`Policy::lockout`] is what `budget_table`'s `set_policy` is fed; [`Policy::account`] and [`Policy::members`] are
//! the lookups every attach's [`recheck`](crate::membership::recheck) judges. A group is named only by its SID.
//! Every failure is returned as its code, and the callers treat any one as `budget::Policy::Unreadable` or refuse
//! alike: no failure of these calls is singled out.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use crate::membership::{Lookup, Sid};

/// `ERROR_NONE_MAPPED`: `LookupAccountSidW` found no account name for the SID (Microsoft's page for the call). A
/// deleted account's lookup gives it, as a run on a Windows host showed.
pub const NONE_MAPPED: u32 = 1332;

/// `UF_ACCOUNTDISABLE`, in `USER_INFO_23`'s flags.
pub const DISABLED: u32 = 0x0002;

/// The fake's answer once a script is empty. The contract lists no failure for these calls, so a fake's failure is
/// any code; this one is no Windows code.
pub const FAILED: u32 = u32::MAX;

/// The lockout policy of `USER_MODALS_INFO_3`: its threshold, and its observation window in seconds. A threshold of
/// 0 is Windows' "never lock out": no budget.
pub fn modals(threshold: u32, window: u32) -> Option<(u32, Duration)> {
    (threshold != 0).then(|| (threshold, Duration::from_secs(window.into())))
}

/// What the lookup by `sid` found. `named` is `LookupAccountSidW`'s answer: the account's name and whether it names
/// a user; `read` reads the SID and the flags of the local account of that name (`NetUserGetInfo`), and is called
/// only for a user. [`NONE_MAPPED`] is no account with the SID, as a deleted one shows; so are a SID that
/// names no user, and a name that now holds another SID (a re-created account: ADR-001 A3). Any other code is
/// returned unchanged.
pub fn found<N>(
    sid: &Sid,
    named: Result<(N, bool), u32>,
    read: impl FnOnce(N) -> Result<(Sid, u32), u32>,
) -> Result<Lookup, u32> {
    let name = match named {
        Err(NONE_MAPPED) | Ok((_, false)) => return Ok(Lookup::Missing),
        Err(code) => return Err(code),
        Ok((name, true)) => name,
    };
    let (held, flags) = read(name)?;
    if held != *sid {
        return Ok(Lookup::Missing);
    }
    let enabled = flags & DISABLED == 0;
    Ok(Lookup::Found { sid: held, enabled })
}

/// Whether `bytes` are one whole SID, as `GetLengthSid` measures it: revision 1, at most 15 sub-authorities
/// (`SID_MAX_SUB_AUTHORITIES`), and 8 bytes plus 4 for each. No call is handed a SID it would read past.
pub fn well_formed(bytes: &[u8]) -> bool {
    match bytes {
        [1, count, ..] => *count <= 15 && bytes.len() == 8 + 4 * usize::from(*count),
        _ => false,
    }
}

/// The host's lockout policy and the lookups by SID. An `Err` holds the call's code unchanged.
pub trait Policy {
    /// The lockout threshold and its observation window, or `None` for no threshold (`NetUserModalsGet`, level 3).
    fn lockout(&self) -> Result<Option<(u32, Duration)>, u32>;
    /// The local account with `sid`: [`Lookup::Found`] with whether it is enabled, or [`Lookup::Missing`]; never
    /// [`Lookup::NotLocal`], which only the caller gives.
    fn account(&self, sid: &Sid) -> Result<Lookup, u32>;
    /// The SIDs of the members of the local group whose SID is `group`.
    fn members(&self, group: &Sid) -> Result<Vec<Sid>, u32>;
}

/// The seam for tests: each call gives the next answer of its own script, then repeats the last; an empty script
/// fails every call with [`FAILED`]. It counts the calls of each kind.
#[derive(Debug)]
pub struct FakePolicy {
    lockout: Script<Option<(u32, Duration)>>,
    account: Script<Lookup>,
    members: Script<Vec<Sid>>,
}

pub use FakePolicy as Fake;

/// How many calls of each kind a [`FakePolicy`] answered.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Calls {
    pub lockout: usize,
    pub account: usize,
    pub members: usize,
}

impl FakePolicy {
    pub fn new(
        lockout: impl IntoIterator<Item = Result<Option<(u32, Duration)>, u32>>,
        account: impl IntoIterator<Item = Result<Lookup, u32>>,
        members: impl IntoIterator<Item = Result<Vec<Sid>, u32>>,
    ) -> Self {
        Self {
            lockout: Script::new(lockout),
            account: Script::new(account),
            members: Script::new(members),
        }
    }

    pub fn calls(&self) -> Calls {
        Calls {
            lockout: self.lockout.calls.load(Ordering::SeqCst),
            account: self.account.calls.load(Ordering::SeqCst),
            members: self.members.calls.load(Ordering::SeqCst),
        }
    }
}

impl Policy for FakePolicy {
    fn lockout(&self) -> Result<Option<(u32, Duration)>, u32> {
        self.lockout.next()
    }

    fn account(&self, _sid: &Sid) -> Result<Lookup, u32> {
        self.account.next()
    }

    fn members(&self, _group: &Sid) -> Result<Vec<Sid>, u32> {
        self.members.next()
    }
}

/// One kind of call's answers, in order with the last repeated, and its count of calls.
#[derive(Debug)]
struct Script<T> {
    answers: Mutex<VecDeque<Result<T, u32>>>,
    calls: AtomicUsize,
}

impl<T: Clone> Script<T> {
    fn new(answers: impl IntoIterator<Item = Result<T, u32>>) -> Self {
        Self {
            answers: Mutex::new(answers.into_iter().collect()),
            calls: AtomicUsize::new(0),
        }
    }

    fn next(&self) -> Result<T, u32> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let mut answers = self.answers.lock().unwrap_or_else(PoisonError::into_inner);
        let answer = if answers.len() > 1 {
            answers.pop_front()
        } else {
            answers.front().cloned()
        };
        answer.unwrap_or(Err(FAILED))
    }
}

#[cfg(windows)]
pub use win32::{Win32Policy, Win32Policy as Win32};

#[cfg(windows)]
mod win32 {
    use std::ptr::null_mut;
    use std::time::Duration;

    use windows::Win32::Foundation::{
        ERROR_INSUFFICIENT_BUFFER, ERROR_INVALID_DATA, ERROR_INVALID_SID, ERROR_MORE_DATA,
        ERROR_NONE_MAPPED,
    };
    use windows::Win32::NetworkManagement::NetManagement::{
        LOCALGROUP_MEMBERS_INFO_0, MAX_PREFERRED_LENGTH, NERR_Success, NetApiBufferFree,
        NetLocalGroupGetMembers, NetUserGetInfo, NetUserModalsGet, UF_ACCOUNTDISABLE, USER_INFO_23,
        USER_MODALS_INFO_3,
    };
    use windows::Win32::Security::{LookupAccountSidW, PSID, SID_NAME_USE, SidTypeUser};
    use windows::core::{PCWSTR, PWSTR};

    use super::{DISABLED, NONE_MAPPED, Policy, found, modals, well_formed};
    use crate::datadir::{code, sid};
    use crate::membership::{Lookup, Sid};

    // The decisions' constants are Windows' own.
    const _: () = assert!(DISABLED == UF_ACCOUNTDISABLE.0 && NONE_MAPPED == ERROR_NONE_MAPPED.0);

    /// The seam as Win32 calls, each on the local computer: [`NetUserModalsGet`] at level 3; [`LookupAccountSidW`]
    /// then [`NetUserGetInfo`] at level 23 for an account; [`LookupAccountSidW`] then [`NetLocalGroupGetMembers`] at
    /// level 0 for a group. Every Net buffer is freed with [`NetApiBufferFree`] on every path, a failed call's
    /// included. Two codes are jdv's, not Windows': `ERROR_INVALID_SID` for a SID that is not whole, before any call,
    /// and `ERROR_INVALID_DATA` for a success that leaves no buffer to read.
    ///
    /// [`NetUserModalsGet`]: windows::Win32::NetworkManagement::NetManagement::NetUserModalsGet
    /// [`LookupAccountSidW`]: windows::Win32::Security::LookupAccountSidW
    /// [`NetUserGetInfo`]: windows::Win32::NetworkManagement::NetManagement::NetUserGetInfo
    /// [`NetLocalGroupGetMembers`]: windows::Win32::NetworkManagement::NetManagement::NetLocalGroupGetMembers
    /// [`NetApiBufferFree`]: windows::Win32::NetworkManagement::NetManagement::NetApiBufferFree
    #[derive(Clone, Copy, Debug, Default)]
    pub struct Win32Policy;

    impl Policy for Win32Policy {
        fn lockout(&self) -> Result<Option<(u32, Duration)>, u32> {
            let mut buffer = NetBuffer(null_mut());
            // SAFETY: NULL names the local computer and level 3 asks for a USER_MODALS_INFO_3; the call writes the
            // live out-pointer, which `buffer` frees on every path.
            let status = unsafe { NetUserModalsGet(PCWSTR::null(), 3, &mut buffer.0) };
            if status != NERR_Success {
                return Err(status);
            }
            // SAFETY: after a success the buffer, which the call allocated aligned for it, holds a
            // USER_MODALS_INFO_3, read here while `buffer` lives; NULL gives no reference.
            let info = unsafe { buffer.0.cast::<USER_MODALS_INFO_3>().as_ref() };
            let info = info.ok_or(ERROR_INVALID_DATA.0)?;
            let window = info.usrmod3_lockout_observation_window;
            Ok(modals(info.usrmod3_lockout_threshold, window))
        }

        fn account(&self, sid: &Sid) -> Result<Lookup, u32> {
            found(sid, name(sid), |name| user(&name))
        }

        fn members(&self, group: &Sid) -> Result<Vec<Sid>, u32> {
            let (name, _) = name(group)?;
            let (mut members, mut resume) = (Vec::new(), 0);
            loop {
                let mut buffer = NetBuffer(null_mut());
                let (mut read, mut total) = (0, 0);
                // SAFETY: NULL names the local computer; `name` is NUL-terminated UTF-16 that outlives the call;
                // level 0 asks for LOCALGROUP_MEMBERS_INFO_0 entries and MAX_PREFERRED_LENGTH for all of them; the
                // call writes the live out-pointer, which `buffer` frees on every path, the two live counts and the
                // live resume handle.
                let status = unsafe {
                    NetLocalGroupGetMembers(
                        PCWSTR::null(),
                        PCWSTR(name.as_ptr()),
                        0,
                        &mut buffer.0,
                        MAX_PREFERRED_LENGTH,
                        &mut read,
                        &mut total,
                        Some(&raw mut resume),
                    )
                };
                // ERROR_MORE_DATA: these entries, then the next call from the resume handle, as Microsoft says
                // ("failure to do so can result in an RPC connection leak").
                let more = status == ERROR_MORE_DATA.0;
                if status != NERR_Success && !more {
                    return Err(status);
                }
                if read > 0 {
                    if buffer.0.is_null() {
                        return Err(ERROR_INVALID_DATA.0);
                    }
                    let first = buffer.0.cast::<LOCALGROUP_MEMBERS_INFO_0>().cast_const();
                    // SAFETY: the buffer, which the call allocated aligned for them, holds `read` entries, read here
                    // while `buffer` lives.
                    let entries = unsafe { std::slice::from_raw_parts(first, read as usize) };
                    // SAFETY: each entry's SID lies in the same live buffer.
                    members.extend(entries.iter().map(|e| unsafe { sid(e.lgrmi0_sid) }));
                }
                match (more, read) {
                    (false, _) => return Ok(members),
                    // No entry and more to come: returned, not asked again for ever.
                    (true, 0) => return Err(status),
                    (true, _) => {}
                }
            }
        }
    }

    /// A buffer a Net call allocated, freed with `NetApiBufferFree` when dropped: on every path, a failed call's
    /// included. It starts NULL and the call writes it; NULL is not freed, as in Microsoft's samples.
    struct NetBuffer(*mut u8);

    impl Drop for NetBuffer {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: a buffer a Net call allocated and wrote here, freed once, here; nothing read from it
                // outlives the guard.
                unsafe { NetApiBufferFree(Some(self.0.cast_const().cast())) };
            }
        }
    }

    /// The name `LookupAccountSidW` gives `sid` on the local computer, NUL-terminated, and whether it names a user.
    /// The buffers are sized by a first call. A SID that is not whole is `ERROR_INVALID_SID` before any call, since
    /// the call would read past it.
    fn name(sid: &Sid) -> Result<(Vec<u16>, bool), u32> {
        if !well_formed(sid.as_bytes()) {
            return Err(ERROR_INVALID_SID.0);
        }
        let psid = PSID(sid.as_bytes().as_ptr().cast_mut().cast());
        let (mut name_len, mut domain_len, mut kind) = (0, 0, SID_NAME_USE::default());
        let local = PCWSTR::null();
        // SAFETY: `psid` points to the whole SID `sid` holds, which outlives the call and which it only reads; NULL
        // names the local computer; no buffers and lengths of 0 ask for the sizes, written to the live locals.
        let sized = unsafe {
            LookupAccountSidW(
                local,
                psid,
                None,
                &mut name_len,
                None,
                &mut domain_len,
                &mut kind,
            )
        };
        if let Err(e) = sized
            && code(&e) != ERROR_INSUFFICIENT_BUFFER.0
        {
            return Err(code(&e));
        }
        let mut name = vec![0; name_len.max(1) as usize];
        let mut domain = vec![0; domain_len.max(1) as usize];
        (name_len, domain_len) = (name.len() as u32, domain.len() as u32);
        let (n, d) = (PWSTR(name.as_mut_ptr()), PWSTR(domain.as_mut_ptr()));
        // SAFETY: as above; each buffer holds the length passed with it, and the call writes at most that.
        unsafe {
            LookupAccountSidW(
                local,
                psid,
                Some(n),
                &mut name_len,
                Some(d),
                &mut domain_len,
                &mut kind,
            )
        }
        .map_err(|e| code(&e))?;
        // The count leaves out the NUL; one follows it whatever the call wrote.
        name.truncate(name_len as usize);
        name.push(0);
        Ok((name, kind == SidTypeUser))
    }

    /// The SID and the flags `NetUserGetInfo` reads for the local account `name`, NUL-terminated, at level 23,
    /// which Microsoft recommends over 20.
    fn user(name: &[u16]) -> Result<(Sid, u32), u32> {
        let mut buffer = NetBuffer(null_mut());
        // SAFETY: NULL names the local computer; `name` is NUL-terminated UTF-16 that outlives the call; level 23
        // asks for a USER_INFO_23; the call writes the live out-pointer, which `buffer` frees on every path.
        let status =
            unsafe { NetUserGetInfo(PCWSTR::null(), PCWSTR(name.as_ptr()), 23, &mut buffer.0) };
        if status != NERR_Success {
            return Err(status);
        }
        // SAFETY: after a success the buffer, which the call allocated aligned for it, holds a USER_INFO_23, read
        // here while `buffer` lives; NULL gives no reference.
        let info = unsafe { buffer.0.cast::<USER_INFO_23>().as_ref() };
        let info = info.ok_or(ERROR_INVALID_DATA.0)?;
        // SAFETY: NULL, or the account's SID in the same live buffer.
        let held = unsafe { sid(info.usri23_user_sid) };
        Ok((held, info.usri23_flags.0))
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::membership::ADMINISTRATORS;

        /// S-1-5-21-1-2-3-1000: an account SID no host has.
        fn nobody() -> Sid {
            let mut b = vec![1, 5, 0, 0, 0, 0, 0, 5];
            for sub in [21, 1, 2, 3, 1000] {
                b.extend_from_slice(&u32::to_le_bytes(sub));
            }
            Sid::new(b)
        }

        fn administrators() -> Vec<Sid> {
            Win32Policy
                .members(&ADMINISTRATORS)
                .expect("NetLocalGroupGetMembers")
        }

        #[test]
        fn the_policy_read_returns_a_threshold_or_none() {
            let policy = Win32Policy.lockout().expect("NetUserModalsGet");
            assert!(
                policy.is_none_or(|(threshold, _)| threshold > 0),
                "{policy:?}"
            );
            assert_eq!(Win32Policy.lockout(), Ok(policy), "a second read agrees");
        }

        #[test]
        fn the_administrators_group_has_at_least_one_member() {
            let members = administrators();
            assert!(!members.is_empty());
            assert!(
                members.iter().all(|m| well_formed(m.as_bytes())),
                "{members:?}"
            );
        }

        #[test]
        fn an_unknown_sid_is_an_error() {
            assert!(Win32Policy.members(&nobody()).is_err());
            // Revision 1, five sub-authorities, none of them there.
            let cut = Sid::new(vec![1, 5, 0, 0, 0, 0, 0, 5]);
            assert_eq!(Win32Policy.members(&cut), Err(ERROR_INVALID_SID.0));
            assert_eq!(Win32Policy.account(&cut), Err(ERROR_INVALID_SID.0));
        }

        #[test]
        fn a_sid_no_account_has_is_missing() {
            assert_eq!(Win32Policy.account(&nobody()), Ok(Lookup::Missing));
            // A group names no user account.
            assert_eq!(Win32Policy.account(&ADMINISTRATORS), Ok(Lookup::Missing));
        }

        #[test]
        fn a_member_of_administrators_is_found_by_its_sid() {
            let found = |m: &Sid| matches!(Win32Policy.account(m), Ok(Lookup::Found { sid, .. }) if sid == *m);
            let members = administrators();
            assert!(members.iter().any(found), "{members:?}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::membership::ADMINISTRATORS;

    /// S-1-5-21-1-2-3-`rid`: a local account's SID.
    fn account(rid: u32) -> Sid {
        let mut b = vec![1, 5, 0, 0, 0, 0, 0, 5];
        for sub in [21, 1, 2, 3, rid] {
            b.extend_from_slice(&u32::to_le_bytes(sub));
        }
        Sid::new(b)
    }

    /// Any code: the contract lists none for these calls.
    const CODE: u32 = 7;
    /// `UF_NORMAL_ACCOUNT | UF_SCRIPT`, without [`DISABLED`].
    const NORMAL: u32 = 0x0201;
    const TEN_MINUTES: Duration = Duration::from_secs(600);

    fn unread(_: ()) -> Result<(Sid, u32), u32> {
        panic!("read for a SID that names no user")
    }

    #[test]
    fn the_fake_returns_a_scripted_policy() {
        let user = account(1001);
        let found = Lookup::Found {
            sid: user.clone(),
            enabled: true,
        };
        let fake = FakePolicy::new(
            [Ok(Some((10, TEN_MINUTES))), Ok(None), Err(CODE)],
            [Ok(found.clone()), Ok(Lookup::Missing), Err(CODE)],
            [Ok(vec![user.clone()]), Err(CODE)],
        );
        assert_eq!(fake.lockout(), Ok(Some((10, TEN_MINUTES))));
        assert_eq!(fake.lockout(), Ok(None));
        assert_eq!(fake.lockout(), Err(CODE));
        assert_eq!(fake.lockout(), Err(CODE), "the last answer repeats");
        assert_eq!(fake.account(&user), Ok(found));
        assert_eq!(fake.account(&user), Ok(Lookup::Missing));
        assert_eq!(fake.account(&user), Err(CODE));
        assert_eq!(fake.members(&ADMINISTRATORS), Ok(vec![user]));
        assert_eq!(fake.members(&ADMINISTRATORS), Err(CODE));
        let calls = Calls {
            lockout: 4,
            account: 3,
            members: 2,
        };
        assert_eq!(fake.calls(), calls);
        let empty = FakePolicy::new([], [], []);
        assert_eq!(empty.lockout(), Err(FAILED));
        assert_eq!(empty.account(&account(1001)), Err(FAILED));
        assert_eq!(empty.members(&ADMINISTRATORS), Err(FAILED));
    }

    #[test]
    fn threshold_0_is_no_lockout() {
        assert_eq!(modals(0, 600), None);
        assert_eq!(modals(0, 0), None);
        assert_eq!(modals(10, 600), Some((10, TEN_MINUTES)));
        assert_eq!(modals(3, 900), Some((3, Duration::from_secs(900))));
    }

    #[test]
    fn none_mapped_is_a_missing_account() {
        assert_eq!(
            found(&account(1001), Err(NONE_MAPPED), unread),
            Ok(Lookup::Missing)
        );
    }

    #[test]
    fn any_other_lookup_code_is_returned() {
        for code in [CODE, 5, 122, FAILED] {
            assert_eq!(found(&account(1001), Err(code), unread), Err(code));
        }
    }

    #[test]
    fn a_sid_that_names_no_user_is_missing() {
        let named = Ok(((), false));
        assert_eq!(found(&ADMINISTRATORS, named, unread), Ok(Lookup::Missing));
    }

    #[test]
    fn a_name_that_now_holds_another_sid_is_missing() {
        let read = |()| Ok((account(1002), NORMAL));
        let lookup = found(&account(1001), Ok(((), true)), read);
        assert_eq!(lookup, Ok(Lookup::Missing));
    }

    #[test]
    fn the_flags_say_whether_the_account_is_enabled() {
        let user = account(1001);
        let enabled = found(&user, Ok(((), true)), |()| Ok((user.clone(), NORMAL)));
        let sid = user.clone();
        assert_eq!(enabled, Ok(Lookup::Found { sid, enabled: true }));
        let off = |()| Ok((user.clone(), NORMAL | DISABLED));
        let sid = user.clone();
        let disabled = Lookup::Found {
            sid,
            enabled: false,
        };
        assert_eq!(found(&user, Ok(((), true)), off), Ok(disabled));
    }

    #[test]
    fn a_failed_read_is_its_code() {
        let read = |()| Err(CODE);
        assert_eq!(found(&account(1001), Ok(((), true)), read), Err(CODE));
    }

    #[test]
    fn only_a_whole_sid_is_well_formed() {
        assert!(well_formed(ADMINISTRATORS.as_bytes()));
        let user = account(1001);
        assert!(well_formed(user.as_bytes()));
        assert!(well_formed(&[1, 0, 0, 0, 0, 0, 0, 0]), "no sub-authority");
        let mut long = user.as_bytes().to_vec();
        long.push(0);
        let short = &user.as_bytes()[..user.as_bytes().len() - 1];
        let mut revision = user.as_bytes().to_vec();
        revision[0] = 2;
        let mut sixteen = vec![1, 16, 0, 0, 0, 0, 0, 5];
        sixteen.resize(8 + 4 * 16, 0);
        for bad in [&long[..], short, &revision, &sixteen, &[1, 0], &[1], &[]] {
            assert!(!well_formed(bad), "{bad:?}");
        }
    }
}
