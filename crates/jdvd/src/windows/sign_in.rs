//! `/sign-in` with a Windows account.
//!
//! The typed name is parsed first (`account_name::parse`), with no OS call, and a name that doesn't parse never reaches
//! the `Logon` seam. The check runs on the blocking pool, and the token's groups decide membership of Administrators
//! with `membership`'s `member` and `decide`, given no member list: the probe found the group enabled on a network
//! token, so the fallback stays off. Every failure, a refused membership included, is the one `auth_failed` reply on
//! protocol §3's 300 ms grid (the probe's worst check took 1 ms). Why it failed goes to the `sign-in failed` audit
//! line alone, never to the client. A success issues the usual token, whose record holds the account's SID and
//! whether it is local, for the re-check at every attach: by the SID against the host's account domain, never by the
//! typed name. An unreadable domain refuses the sign-in.
//!
//! [`Signin::recheck`] is that re-check: by the record's SID, through the `Policy` seam, with `membership`'s
//! `recheck`; the console host's attach runs it on the blocking pool in the name lookup's place.
//!
//! The failure budget runs first, before the per-user limiter and any Windows call: `NamedKeys`' check with the parsed
//! name's key, the typed name's form saying whether it is local. The host's lockout policy is read
//! through the `Policy` seam at the first sign-in and again at the first one 15 minutes after the last read, any
//! failure being `Unreadable`. A spent budget is the limiter's 429 with `Retry-After` in whole seconds rounded up.
//! The reservation is held across the call: a failure Windows answered settles it as `failed`, any other outcome
//! (no call, or a call that passed) as `succeeded`, and a request cancelled before the call drops it, a failure.

use std::fmt;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use http::StatusCode as S;
use http::header::RETRY_AFTER;
use jdv_platform_win::account_name::{self, Account, NameError};
use jdv_platform_win::domain::{Domain, is_local};
use jdv_platform_win::lockout_policy;
use jdv_platform_win::logon::{Logon, Password};
use jdv_platform_win::membership::{
    ADMINISTRATORS, Decision, Lookup, Recheck, Sid, decide, member, recheck,
};
use jdv_platform_win::policy::Policy;
use zeroize::Zeroizing;

use crate::failure_budget::named_keys::NamedKeys;
use crate::failure_budget::{FailureBudget, Reservation};
use crate::sign_in::{
    AUDIT, Resp, Router, error, lock, log_refused, now, pad, token_reply, user_field,
};
use crate::tokens::WinAccount;

/// A Windows account has no uid, and the console session belongs to no user: the token's uid is this.
pub(crate) const NO_UID: u32 = u32::MAX;

/// How long a read of the host's lockout policy is used before it is read again.
const REREAD: Duration = Duration::from_secs(15 * 60);

/// The Windows sign-in: the account check, the host's account domain, its name to parse a typed name against, the
/// lookups by SID that every attach re-checks the account with, and the failure budget.
pub(crate) struct Signin {
    logon: Arc<dyn Logon + Send + Sync>,
    domain: Arc<HostDomain>,
    policy: Arc<dyn Policy + Send + Sync>,
    computer: String,
    budget: Arc<Lockout>,
}

impl Signin {
    /// `fixed` is the configured budget (failures, window) that replaces [`lockout_policy::FIXED`].
    pub(crate) fn new(
        logon: Arc<dyn Logon + Send + Sync>,
        domain: Arc<dyn Domain + Send + Sync>,
        policy: Arc<dyn Policy + Send + Sync>,
        computer: String,
        fixed: (u32, Duration),
    ) -> Self {
        let domain = Arc::new(HostDomain(domain, Mutex::default()));
        let keys = NamedKeys::with_fixed(lockout_policy::Policy::Unreadable, fixed);
        let budget = Arc::new(Lockout(keys.into(), Mutex::default()));
        Self {
            logon,
            domain,
            policy,
            computer,
            budget,
        }
    }

    /// The budget's check for `key`, after the policy's read if one is due: a reservation, or the wait.
    async fn reserve(&self, key: &str, local: bool) -> Result<Reservation<NamedKeys>, Duration> {
        if self.budget.due(now()) {
            let (budget, policy, at) = (Arc::clone(&self.budget), Arc::clone(&self.policy), now());
            // A read that panicked leaves the last policy in place, and is due again.
            let _ = tokio::task::spawn_blocking(move || budget.read(&*policy, at)).await;
        }
        self.budget.0.check((key, local), now())
    }

    /// The real check, one for the process, which `/sign-in` and the attaches share.
    #[cfg(windows)]
    pub(crate) fn system() -> Arc<Self> {
        static SYSTEM: std::sync::OnceLock<Arc<Signin>> = std::sync::OnceLock::new();
        SYSTEM.get_or_init(|| Arc::new(Self::win32())).clone()
    }

    /// The real check, with the host's name from the service's `COMPUTERNAME`.
    #[cfg(windows)]
    fn win32() -> Self {
        let computer = std::env::var("COMPUTERNAME").unwrap_or_default();
        if computer.is_empty() {
            log::warn!("COMPUTERNAME is unset: a name typed as HOST\\user is not taken as local");
        }
        let domain = Arc::new(jdv_platform_win::domain::Win32Domain);
        let policy = Arc::new(jdv_platform_win::policy::Win32Policy);
        Self::new(
            Arc::new(jdv_platform_win::logon::Win32Logon),
            domain,
            policy,
            computer,
            lockout_policy::FIXED,
        )
    }

    /// The re-check at an attach of the token whose record is `win` (ADR-001 A2 decision 3), blocking. A
    /// token with no record, or whose locality was never judged, is refused; one whose account is not local makes
    /// no lookup. Otherwise the account with the record's SID is looked up, then, if it is there and enabled, the
    /// Administrators member list by SID.
    pub(crate) fn recheck(&self, win: Option<WinAccount>) -> Recheck {
        let Some(WinAccount {
            sid,
            local: Some(local),
        }) = win
        else {
            return Recheck::Revoke;
        };
        let account = match local {
            true => self.policy.account(&Sid::new(sid)),
            false => Ok(Lookup::NotLocal),
        };
        let members = match &account {
            Ok(Lookup::Found { enabled: true, .. }) => self.policy.members(&ADMINISTRATORS),
            _ => Ok(Vec::new()),
        };
        if let Some(code) = account.as_ref().err().or(members.as_ref().err()) {
            log::warn!("the account re-check's lookup failed: code={code}");
        }
        recheck(account, members.as_deref().map_err(|&code| code))
    }

    /// `/sign-in`'s blocking step alone, for `jdvd.exe selftest`'s sign-in lines: no failure budget, limiter,
    /// token or audit line. `password` is zeroed whatever the outcome, as in [`login`].
    pub(crate) fn selftest(&self, user: &str, password: Zeroizing<Vec<u8>>) -> Result<(), Why> {
        let account = account_name::parse(user, &self.computer);
        check(&*self.logon, &self.domain, account, password).map(drop)
    }
}

/// The host's account-domain SID, read through the seam once and kept; a failed read is tried again next time.
struct HostDomain(Arc<dyn Domain + Send + Sync>, Mutex<Option<Sid>>);

impl HostDomain {
    fn get(&self) -> Result<Sid, u32> {
        let mut kept = lock(&self.1);
        if let Some(sid) = &*kept {
            return Ok(sid.clone());
        }
        let sid = self.0.local_domain()?;
        *kept = Some(sid.clone());
        Ok(sid)
    }
}

/// The failure budget, and when the host's lockout policy was last read into it.
struct Lockout(FailureBudget<NamedKeys>, Mutex<Option<Instant>>);

impl Lockout {
    fn due(&self, now: Instant) -> bool {
        lock(&self.1).is_none_or(|at| now.saturating_duration_since(at) >= REREAD)
    }

    /// Reads the policy through the seam into the budget, if still due; blocking. The lock is held across the read,
    /// so sign-ins that find it due together make one read, and each checks under its answer.
    fn read(&self, policy: &dyn Policy, now: Instant) {
        let mut at = lock(&self.1);
        if at.is_some_and(|at| now.saturating_duration_since(at) < REREAD) {
            return;
        }
        let read = match policy.lockout() {
            Ok(Some((threshold, window))) => lockout_policy::Policy::Host { threshold, window },
            Ok(None) => lockout_policy::Policy::None,
            Err(code) => {
                log::warn!(
                    "the lockout policy's read failed: code={code}; the fixed budget applies"
                );
                lockout_policy::Policy::Unreadable
            }
        };
        self.0.set_policy(read);
        *at = Some(now);
    }
}

/// A spent budget's 429, as the limiter's (`Router::admit`), its wait in whole seconds rounded up; logged as the
/// limiter's refusals are, at most once a minute.
fn spent(router: &Router, user: &str, peer: IpAddr, wait: Duration) -> Resp {
    let secs = wait.as_secs() + u64::from(wait.subsec_nanos() > 0);
    log_refused(&router.limiter, peer, secs, user);
    let mut r = error(S::TOO_MANY_REQUESTS, "rate_limited");
    r.headers_mut().insert(RETRY_AFTER, secs.into());
    r
}

/// Why a sign-in failed: for the audit line alone, as its `code=` field, and for `jdvd.exe selftest`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Why {
    /// The typed name has no form the parse accepts; Windows isn't called.
    Name,
    /// The password holds a NUL, where Windows would cut it; Windows isn't called.
    Password,
    /// The check's Windows code, unchanged.
    Code(u32),
    /// The check passed, but the token shows no membership of Administrators.
    Group,
    /// The host's account domain couldn't be read, with the Windows code: whether the account is local is unknown.
    Domain(u32),
    /// The blocking step ended without an answer (`internal`).
    Internal,
}

impl fmt::Display for Why {
    /// The code's number, or the variant's name in lower case.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Code(code) => write!(f, "{code}"),
            Self::Domain(code) => write!(f, "domain-{code}"),
            other => f.write_str(&format!("{other:?}").to_lowercase()),
        }
    }
}

/// `/sign-in`'s Windows step, after login.rs's request rules: `user` and `password` as the body held them.
pub(crate) async fn login(
    router: &Router,
    signin: &Signin,
    user: String,
    password: Zeroizing<Vec<u8>>,
    peer: IpAddr,
) -> Resp {
    // No OS call, and ahead of the limiter, where the failure budget keys on it.
    let account = account_name::parse(&user, &signin.computer);
    // The per-user rule keys on the parsed name's key, the user part, which every spelling shares.
    let key = account
        .as_ref()
        .map_or_else(|_| user.to_lowercase(), |a| a.key.clone());
    // The budget first: `u`, `.\u` and `HOST\u` are local; a name that doesn't parse never reaches Windows.
    let local = account.as_ref().is_ok_and(|a| a.local);
    let reservation = match signin.reserve(&key, local).await {
        Ok(reservation) => reservation,
        Err(wait) => return spent(router, &user, peer, wait),
    };
    let held = match router.admit(&key, &user, peer).await {
        Ok(held) => held,
        Err(refused) => {
            // Windows wasn't called: nothing to count.
            reservation.succeeded();
            return refused;
        }
    };
    // The ticket and the reservation are settled on the blocking thread, so a dropped connection still counts.
    let started = tokio::time::Instant::now();
    let (logon, domain) = (Arc::clone(&signin.logon), Arc::clone(&signin.domain));
    let checked = tokio::task::spawn_blocking(move || {
        let checked = check(&*logon, &domain, account, password);
        held.settle(checked.is_ok());
        // Only a failure Windows answered is one of the budget's.
        match checked {
            Err(Why::Code(_)) => reservation.failed(now()),
            _ => reservation.succeeded(),
        }
        checked
    });
    let checked = checked.await.unwrap_or(Err(Why::Internal));
    pad(started).await;
    let (from, field) = (peer.to_canonical(), user_field(&user));
    // The token's name is the key too, so the caps count every spelling as one.
    let issued = checked.map(|(key, sid, local)| {
        let sid = sid.as_bytes().to_vec();
        let win = WinAccount {
            sid,
            local: Some(local),
        };
        let t = lock(&router.tokens).issue_for(&key, NO_UID, Some(win), now());
        t.map(Zeroizing::new)
    });
    match issued {
        Ok(Ok(t)) => {
            log::info!(target: AUDIT, "sign-in ok from={from} user={field}");
            token_reply(&t)
        }
        Ok(Err(_)) => {
            log::warn!(target: AUDIT, "sign-in failed from={from} code=token user={field}");
            error(S::INTERNAL_SERVER_ERROR, "internal")
        }
        Err(why) => {
            log::warn!(target: AUDIT, "sign-in failed from={from} code={why} user={field}");
            error(S::UNAUTHORIZED, "auth_failed")
        }
    }
}

/// The blocking step: the check, the SID's locality, then membership of Administrators; gives the key, SID and locality.
fn check(
    logon: &dyn Logon,
    domain: &HostDomain,
    account: Result<Account, NameError>,
    password: Zeroizing<Vec<u8>>,
) -> Result<(String, Sid, bool), Why> {
    let account = account.map_err(|_| Why::Name)?;
    // JSON's strings are UTF-8, read in place: the password leaves the request's buffer once, as UTF-16, and that
    // buffer is zeroed here, before Windows is called. The seam zeroes the UTF-16 one.
    let wide = std::str::from_utf8(&password).ok().and_then(Password::new);
    drop(password);
    let mut wide = wide.ok_or(Why::Password)?;
    let checked = logon.check(&account, &mut wide).map_err(|code| {
        let account_name::Outcome::AuthFailed { log } = account_name::outcome(code);
        Why::Code(log)
    })?;
    // By the SID, never by the typed name, which only the budget reads.
    let local = is_local(&checked.user, &domain.get().map_err(Why::Domain)?);
    // gate: PA-25. No member list: the fallback is off.
    let member = member(&checked.groups, &ADMINISTRATORS);
    match decide(member, local, &checked.user, None) {
        Decision::Admit => Ok((account.key, checked.user, local)),
        Decision::Refuse => Err(Why::Group),
    }
}

#[cfg(test)]
mod tests;
