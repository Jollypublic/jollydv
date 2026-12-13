//! The host's account domain, which says whether a signed-in account is local.
//!
//! The typed name can't say it: on a Windows host, `X\u` for an unknown `X`, and `FQDN\u`, log on to the local
//! account `u`. The account's SID can. A local account's SID is the
//! host's account-domain SID (`LsaQueryInformationPolicy`, `PolicyAccountDomainInformation`) followed by one more
//! sub-authority, its RID. The `Domain` seam, its fake and [`is_local`] build on every target; only `Win32Domain` is
//! `cfg(windows)`.

use std::sync::atomic::{AtomicUsize, Ordering};

use crate::membership::Sid;
use crate::policy::well_formed;

/// `ERROR_INVALID_SID`: the account domain read is not a whole S-1-5-21 SID.
pub const INVALID_SID: u32 = 1337;

/// The host's account domain.
pub trait Domain {
    /// The account domain's SID in its binary form, as read; an `Err` holds the Windows code.
    fn read(&self) -> Result<Vec<u8>, u32>;

    /// The account domain's SID: what [`Domain::read`] gave, if [`account_domain`] accepts it. Implementations give
    /// `read` and never override this, so that every read is checked.
    fn local_domain(&self) -> Result<Sid, u32> {
        account_domain(self.read()?)
    }
}

/// `bytes` as the account domain's SID when they are a whole SID of the NT authority whose first sub-authority is 21
/// (S-1-5-21-…), else [`INVALID_SID`]: a bad domain fails the read, and so the sign-in, rather than making every
/// account not local.
pub fn account_domain(bytes: Vec<u8>) -> Result<Sid, u32> {
    let nt = bytes.len() >= 12 && bytes[2..12] == [0, 0, 0, 0, 0, 5, 21, 0, 0, 0];
    if well_formed(&bytes) && nt {
        Ok(Sid::new(bytes))
    } else {
        Err(INVALID_SID)
    }
}

/// Whether `user` is an account of the domain whose SID is `domain`: the same revision and authority, and the
/// domain's sub-authorities followed by exactly one more. A malformed SID on either side is never local.
pub fn is_local(user: &Sid, domain: &Sid) -> bool {
    let (u, d) = (user.as_bytes(), domain.as_bytes());
    well_formed(u) && well_formed(d) && u[1] == d[1] + 1 && u[2..d.len()] == d[2..]
}

/// The seam for tests: every call gives `answer` and is counted.
#[derive(Debug)]
pub struct FakeDomain {
    answer: Result<Sid, u32>,
    calls: AtomicUsize,
}

impl FakeDomain {
    pub fn new(answer: Result<Sid, u32>) -> Self {
        Self {
            answer,
            calls: AtomicUsize::new(0),
        }
    }

    pub fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl Domain for FakeDomain {
    fn read(&self) -> Result<Vec<u8>, u32> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.answer
            .as_ref()
            .map(|s| s.as_bytes().to_vec())
            .map_err(|&e| e)
    }
}

#[cfg(windows)]
pub use win32::{Win32Domain, Win32Domain as Win32};

#[cfg(windows)]
mod win32 {
    use std::ffi::c_void;

    use windows::Win32::Foundation::{ERROR_NO_SUCH_DOMAIN, NTSTATUS};
    use windows::Win32::Security::Authentication::Identity::{
        LSA_HANDLE, LSA_OBJECT_ATTRIBUTES, LsaClose, LsaFreeMemory, LsaNtStatusToWinError,
        LsaOpenPolicy, LsaQueryInformationPolicy, POLICY_ACCOUNT_DOMAIN_INFO,
        POLICY_VIEW_LOCAL_INFORMATION, PolicyAccountDomainInformation,
    };
    use windows::Win32::Security::GetLengthSid;

    use super::Domain;

    /// The account domain as the local LSA policy holds it: [`LsaOpenPolicy`], then [`LsaQueryInformationPolicy`].
    ///
    /// [`LsaOpenPolicy`]: windows::Win32::Security::Authentication::Identity::LsaOpenPolicy
    /// [`LsaQueryInformationPolicy`]: windows::Win32::Security::Authentication::Identity::LsaQueryInformationPolicy
    #[derive(Clone, Copy, Debug, Default)]
    pub struct Win32Domain;

    impl Domain for Win32Domain {
        fn read(&self) -> Result<Vec<u8>, u32> {
            let attributes = LSA_OBJECT_ATTRIBUTES::default();
            let mut handle = LSA_HANDLE::default();
            let access = POLICY_VIEW_LOCAL_INFORMATION.cast_unsigned();
            // SAFETY: no system name (this host), zeroed attributes as the call requires, and a live handle it writes.
            ok(unsafe { LsaOpenPolicy(None, &attributes, access, &mut handle) })?;
            // Closed when this returns, on every path.
            let policy = Policy(handle);
            let mut info: *mut c_void = std::ptr::null_mut();
            let class = PolicyAccountDomainInformation;
            // SAFETY: an open policy handle, and a live pointer the call sets to a buffer the LSA allocates.
            ok(unsafe { LsaQueryInformationPolicy(policy.0, class, &mut info) })?;
            // Freed when this returns, on every path.
            let info = Buffer(info);
            // SAFETY: the call succeeded, so the buffer holds a POLICY_ACCOUNT_DOMAIN_INFO; its SID, if any, lies in
            // the same allocation, alive until `info` drops.
            let sid = unsafe { info.0.cast::<POLICY_ACCOUNT_DOMAIN_INFO>().read() }.DomainSid;
            if sid.0.is_null() {
                return Err(ERROR_NO_SUCH_DOMAIN.0);
            }
            // SAFETY: a valid SID in the live buffer; GetLengthSid gives its length in bytes.
            let len = unsafe { GetLengthSid(sid) } as usize;
            // SAFETY: the SID's `len` bytes are readable while `info` lives.
            let bytes = unsafe { std::slice::from_raw_parts(sid.0.cast::<u8>(), len) };
            Ok(bytes.to_vec())
        }
    }

    /// `status` as a result, a failure as its Windows code.
    fn ok(status: NTSTATUS) -> Result<(), u32> {
        if status.is_ok() {
            return Ok(());
        }
        // SAFETY: a plain conversion of a status value; no memory is read.
        Err(unsafe { LsaNtStatusToWinError(status) })
    }

    /// An open LSA policy handle, closed when dropped.
    struct Policy(LSA_HANDLE);

    impl Drop for Policy {
        fn drop(&mut self) {
            // SAFETY: the handle came from a successful LsaOpenPolicy and is closed once, here.
            let _ = unsafe { LsaClose(self.0) };
        }
    }

    /// A buffer the LSA allocated, freed when dropped.
    struct Buffer(*mut c_void);

    impl Drop for Buffer {
        fn drop(&mut self) {
            // SAFETY: the pointer came from a successful LsaQueryInformationPolicy and is freed once, here.
            let _ = unsafe { LsaFreeMemory(Some(self.0)) };
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::domain::is_local;
        use crate::membership::Sid;

        /// On any host (a hosted CI runner too) the account domain is an S-1-5-21 domain.
        #[test]
        fn the_host_has_an_account_domain() {
            let domain = Win32Domain.local_domain().expect("the account domain");
            let b = domain.as_bytes();
            assert_eq!(&b[..2], &[1, 4], "S-1-5-21-a-b-c: {b:?}");
            assert_eq!(&b[2..12], &[0, 0, 0, 0, 0, 5, 21, 0, 0, 0]);
            // Administrator, RID 500, is one of its accounts.
            let mut admin = b.to_vec();
            admin[1] += 1;
            admin.extend_from_slice(&500u32.to_le_bytes());
            assert!(is_local(&Sid::new(admin), &domain));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::membership::ADMINISTRATORS;

    /// S-1-5-`subs`.
    fn sid(subs: &[u32]) -> Sid {
        let count = u8::try_from(subs.len()).unwrap();
        let mut b = vec![1, count, 0, 0, 0, 0, 0, 5];
        subs.iter()
            .for_each(|s| b.extend_from_slice(&s.to_le_bytes()));
        Sid::new(b)
    }

    #[test]
    fn an_account_of_the_host_domain_is_local() {
        let domain = sid(&[21, 1, 2, 3]);
        assert!(is_local(&sid(&[21, 1, 2, 3, 500]), &domain));
        assert!(is_local(&sid(&[21, 1, 2, 3, 1001]), &domain));
    }

    #[test]
    fn another_domains_account_is_not_local() {
        let domain = sid(&[21, 1, 2, 3]);
        for user in [
            sid(&[21, 9, 9, 9, 1001]),
            sid(&[21, 1, 2, 4, 1001]),
            sid(&[21, 1, 2, 3]),
            sid(&[21, 1, 2, 3, 1001, 7]),
            sid(&[21, 1, 2]),
            ADMINISTRATORS,
        ] {
            assert!(!is_local(&user, &domain), "{user:?}");
        }
        // Another authority with the same sub-authorities.
        let mut other = sid(&[21, 1, 2, 3, 1001]).as_bytes().to_vec();
        other[7] = 16;
        assert!(!is_local(&Sid::new(other), &domain));
    }

    #[test]
    fn a_malformed_sid_is_never_local() {
        let domain = sid(&[21, 1, 2, 3]);
        let user = sid(&[21, 1, 2, 3, 1001]).as_bytes().to_vec();
        let mut revision = user.clone();
        revision[0] = 2;
        let mut count = user.clone();
        count[1] = 9;
        for bad in [&user[..user.len() - 1], &revision, &count, &[1, 5], &[]] {
            assert!(!is_local(&Sid::new(bad.to_vec()), &domain), "{bad:?}");
        }
        assert!(!is_local(
            &sid(&[21, 1, 2, 3, 1001]),
            &Sid::new(vec![1, 4, 0])
        ));
    }

    /// A bad domain is a read error, never a `false` from `is_local`.
    #[test]
    fn a_malformed_or_foreign_domain_is_a_read_error() {
        let mut short = sid(&[21, 1, 2, 3]).as_bytes().to_vec();
        short.pop();
        let mut authority = sid(&[21, 1, 2, 3]).as_bytes().to_vec();
        authority[7] = 16;
        for bad in [
            short,
            authority,
            sid(&[32]).as_bytes().to_vec(),
            sid(&[]).as_bytes().to_vec(),
        ] {
            let fake = FakeDomain::new(Ok(Sid::new(bad.clone())));
            assert_eq!(fake.local_domain(), Err(INVALID_SID), "{bad:?}");
        }
        assert_eq!(ADMINISTRATORS.as_bytes()[8], 32, "BUILTIN is S-1-5-32");
        let fake = FakeDomain::new(Ok(ADMINISTRATORS));
        assert_eq!(fake.local_domain(), Err(INVALID_SID));
        let domain = sid(&[21, 1, 2, 3]);
        assert_eq!(
            FakeDomain::new(Ok(domain.clone())).local_domain(),
            Ok(domain)
        );
    }

    #[test]
    fn the_fake_gives_its_answer_and_counts() {
        let domain = sid(&[21, 1, 2, 3]);
        let fake = FakeDomain::new(Ok(domain.clone()));
        assert_eq!(
            (fake.local_domain(), fake.local_domain()),
            (Ok(domain.clone()), Ok(domain))
        );
        assert_eq!(fake.calls(), 2);
        assert_eq!(FakeDomain::new(Err(5)).local_domain(), Err(5));
    }
}
