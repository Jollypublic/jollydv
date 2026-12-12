//! `/login` with a Windows account.
//!
//! The typed name is parsed first (`account::parse`), with no OS call, and a name that doesn't parse never reaches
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
//! The failure budget runs first, before the per-user limiter and any Windows call: `Budget::check` with the parsed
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
use jdv_platform_win::account::{self, Account, NameError};
use jdv_platform_win::budget;
use jdv_platform_win::budget_table::{Budget, Reservation, Verdict};
use jdv_platform_win::domain::{Domain, is_local};
use jdv_platform_win::logon::{Logon, Password};
use jdv_platform_win::membership::{
    ADMINISTRATORS, Decision, Lookup, Recheck, Sid, decide, member, recheck,
};
use jdv_platform_win::policy::Policy;
use zeroize::Zeroizing;

use crate::login::{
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
    /// `fixed` is the configured budget (failures, window) that replaces [`budget::FIXED`].
    pub(crate) fn new(
        logon: Arc<dyn Logon + Send + Sync>,
        domain: Arc<dyn Domain + Send + Sync>,
        policy: Arc<dyn Policy + Send + Sync>,
        computer: String,
        fixed: (u32, Duration),
    ) -> Self {
        let domain = Arc::new(HostDomain(domain, Mutex::default()));
        let table = Budget::with_fixed(budget::Policy::Unreadable, fixed);
        let budget = Arc::new(Lockout(table, Mutex::default()));
        Self {
            logon,
            domain,
            policy,
            computer,
            budget,
        }
    }

    /// The budget's check for `key`, after the policy's read if one is due: a reservation, or the wait.
    async fn reserve(&self, key: &str, local: bool) -> Result<Reservation, Duration> {
        if self.budget.due(now()) {
            let (budget, policy, at) = (Arc::clone(&self.budget), Arc::clone(&self.policy), now());
            // A read that panicked leaves the last policy in place, and is due again.
            let _ = tokio::task::spawn_blocking(move || budget.read(&*policy, at)).await;
        }
        match self.budget.0.check(key, local, now()) {
            Verdict::Allow(reservation) => Ok(reservation),
            Verdict::Refuse { retry_after } => Err(retry_after),
        }
    }

    /// The real check, one for the process, which `/login` and the attaches share.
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
        let domain = Arc::new(jdv_platform_win::domain::Win32);
        let policy = Arc::new(jdv_platform_win::policy::Win32);
        Self::new(
            Arc::new(jdv_platform_win::logon::Win32),
            domain,
            policy,
            computer,
            budget::FIXED,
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

    /// `/login`'s blocking step alone, for `jdvd.exe selftest`'s sign-in lines: no failure budget, limiter,
    /// token or audit line. `password` is zeroed whatever the outcome, as in [`login`].
    pub(crate) fn selftest(&self, user: &str, password: Zeroizing<Vec<u8>>) -> Result<(), Why> {
        let account = account::parse(user, &self.computer);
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
struct Lockout(Budget, Mutex<Option<Instant>>);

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
            Ok(Some((threshold, window))) => budget::Policy::Host { threshold, window },
            Ok(None) => budget::Policy::None,
            Err(code) => {
                log::warn!(
                    "the lockout policy's read failed: code={code}; the fixed budget applies"
                );
                budget::Policy::Unreadable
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

/// `/login`'s Windows step, after login.rs's request rules: `user` and `password` as the body held them.
pub(crate) async fn login(
    router: &Router,
    signin: &Signin,
    user: String,
    password: Zeroizing<Vec<u8>>,
    peer: IpAddr,
) -> Resp {
    // No OS call, and ahead of the limiter, where the failure budget keys on it.
    let account = account::parse(&user, &signin.computer);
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
        let account::Outcome::AuthFailed { log } = account::outcome(code);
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
mod tests {
    use super::*;
    use crate::auth::Revoker;
    use crate::login::PAD;
    use crate::sessions::tests::serving::{self, start_as};
    use crate::sessions::tests::{ip, own};
    use crate::sessions::{Attached, Gone, Registry, SelectError};
    use crate::tokens::{Open, Tokens};
    use crate::win_platform::tests::{Host, host_with};
    use data_encoding::BASE64URL_NOPAD;
    use futures_util::SinkExt;
    use jdv_platform_win::account::LISTED;
    use jdv_platform_win::budget::FIXED;
    use jdv_platform_win::domain::FakeDomain;
    use jdv_platform_win::logon::{Checked, FakeLogon, LOGON_FAILURE};
    use jdv_platform_win::membership::{DENY_ONLY, ENABLED, Group};
    use jdv_platform_win::policy::{Calls, Fake as FakePolicy};
    use jdv_proto::control::{Codec, ErrorCode};
    use tokio::time::Instant as T;

    const FROM: &str = "2001:db8::1";

    /// S-1-5-21-`d`-2-3-`rid`: with `d` 1, an account of the host's domain, S-1-5-21-1-2-3.
    fn sid_in(d: u32, rid: u32) -> Sid {
        let subs = [21, d, 2, 3, rid].map(u32::to_le_bytes);
        Sid::new([&[1, 5, 0, 0, 0, 0, 0, 5][..], subs.as_flattened()].concat())
    }

    fn sid(rid: u32) -> Sid {
        sid_in(1, rid)
    }

    /// Account 1001's passed check: in group 513, and in Administrators with the attributes `admins`, if any.
    fn passed(admins: Option<u32>) -> Result<Checked, u32> {
        let groups = [
            Some((sid(513), ENABLED)),
            admins.map(|a| (ADMINISTRATORS, a)),
        ];
        let groups = groups.into_iter().flatten();
        let groups = groups.map(|(sid, attributes)| Group { sid, attributes });
        let user = sid(1001);
        let groups = groups.collect();
        Ok(Checked { user, groups })
    }

    struct Fx {
        router: Router,
        signin: Signin,
        fake: Arc<FakeLogon>,
        domain: Arc<FakeDomain>,
        policy: Arc<FakePolicy>,
    }

    /// S-1-5-21-1-2-3, the host's account domain.
    fn host_domain() -> Sid {
        let mut domain = sid(0).as_bytes()[..24].to_vec();
        domain[1] = 4;
        Sid::new(domain)
    }

    /// A router, and a Windows sign-in whose check is the fake, giving `script`, on the host domain S-1-5-21-1-2-3.
    fn fx(script: impl IntoIterator<Item = Result<Checked, u32>>) -> Fx {
        fx_on(script, Ok(host_domain()))
    }

    /// A fixed budget no test outside the budget's own spends: the policy fake can't be read, so it is every name's.
    const ROOMY: (u32, Duration) = (1000, MIN);

    /// [`fx`], with the domain's seam giving `domain`.
    fn fx_on(
        script: impl IntoIterator<Item = Result<Checked, u32>>,
        domain: Result<Sid, u32>,
    ) -> Fx {
        fx_with(script, domain, [], ROOMY)
    }

    /// [`fx_on`], with the policy's reads giving `lockout` and the fixed budget `fixed`.
    fn fx_with(
        script: impl IntoIterator<Item = Result<Checked, u32>>,
        domain: Result<Sid, u32>,
        lockout: impl IntoIterator<Item = Result<Option<(u32, Duration)>, u32>>,
        fixed: (u32, Duration),
    ) -> Fx {
        let fake = Arc::new(FakeLogon::new(script));
        let domain = Arc::new(FakeDomain::new(domain));
        let router = Router {
            pam: crate::platform::Pam::system(),
            limiter: Arc::default(),
            tokens: Arc::default(),
            trusted: Default::default(),
            #[cfg(unix)]
            allow_root: false,
            #[cfg(unix)]
            account_of: crate::login::account_of,
            #[cfg(unix)]
            allowed: crate::login::allow_list(None),
            #[cfg(unix)]
            budget: crate::login_budget::Buckets::new().unwrap(),
        };
        let policy = Arc::new(FakePolicy::new(lockout, [], []));
        let host = "WIN-HOST".to_owned();
        let signin = Signin::new(fake.clone(), domain.clone(), policy.clone(), host, fixed);
        Fx {
            router,
            signin,
            fake,
            domain,
            policy,
        }
    }

    type Seen = (S, http::HeaderMap, Vec<u8>);

    async fn login(fx: &Fx, user: &str, password: &str) -> Seen {
        let password = Zeroizing::new(password.as_bytes().to_vec());
        let peer = FROM.parse().unwrap();
        let r = super::login(&fx.router, &fx.signin, user.into(), password, peer).await;
        (r.status(), r.headers().clone(), r.into_body())
    }

    /// A wrong password's reply.
    async fn wrong() -> Seen {
        let res = login(&fx([Err(LOGON_FAILURE)]), "alice", "x").await;
        assert_eq!(res.0, S::UNAUTHORIZED);
        assert_eq!(res.2, br#"{"error":"auth_failed"}"#);
        res
    }

    /// The token of a 200, and its record.
    fn token(fx: &Fx, res: Seen) -> ([u8; 32], Option<WinAccount>) {
        assert_eq!(res.0, S::OK);
        let t = BASE64URL_NOPAD.decode(&res.2[10..53]).unwrap();
        let t = t.try_into().unwrap();
        (t, lock(&fx.router.tokens).account(&t, now()))
    }

    fn failed(why: &str, user: &str) -> String {
        format!(r#"WARN jdv::auth: sign-in failed from={FROM} code={why} user="{user}""#)
    }

    #[test]
    fn the_selftest_step_gives_the_code_and_skips_the_budget() {
        let admin = fx_with([passed(Some(ENABLED))], Ok(host_domain()), [], (0, MIN));
        let pw = |p: &str| Zeroizing::new(p.as_bytes().to_vec());
        assert_eq!(admin.signin.selftest("alice", pw("pw")), Ok(()));
        let refused = fx([Err(1385), passed(None)]);
        assert_eq!(
            refused.signin.selftest("alice", pw("pw")),
            Err(Why::Code(1385))
        );
        assert_eq!(refused.signin.selftest("alice", pw("pw")), Err(Why::Group));
        assert_eq!(refused.signin.selftest(r"a\b\c", pw("pw")), Err(Why::Name));
        assert_eq!(refused.fake.calls(), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn an_administrator_signs_in_and_the_token_records_the_sid() {
        let fx = fx([passed(Some(ENABLED))]);
        crate::log::capture::start();
        let t = T::now();
        let (tok, record) = token(&fx, login(&fx, "Alice", "pw").await);
        assert!(t.elapsed() >= PAD && t.elapsed() < PAD * 2);
        let sid = sid(1001).as_bytes().to_vec();
        // The SID alone judges locality, never the typed name.
        assert_eq!(
            record,
            Some(WinAccount {
                sid,
                local: Some(true)
            })
        );
        let opened = lock(&fx.router.tokens).open(&tok, now());
        assert_eq!(opened, Open::Opened("alice".into(), NO_UID));
        let ok = format!(r#"INFO jdv::auth: sign-in ok from={FROM} user="Alice""#);
        assert_eq!(crate::log::capture::take(), [ok]);
    }

    /// Locality is the SID's, whatever the typed name says.
    #[tokio::test(start_paused = true)]
    async fn a_domain_prefixed_name_that_logs_on_locally_is_local() {
        // Another domain's account is not local, though its name is bare.
        let mut theirs = passed(Some(ENABLED)).unwrap();
        theirs.user = sid_in(9, 1001);
        let other = fx([Ok(theirs)]);
        let (_, record) = token(&other, login(&other, "alice", "pw").await);
        assert_eq!(record.map(|a| a.local), Some(Some(false)));
        let fx = fx([passed(Some(ENABLED))]);
        for name in [r"X\alice", r"win-host.corp.example\alice", "alice@WIN-HOST"] {
            let (_, record) = token(&fx, login(&fx, name, "pw").await);
            assert_eq!(record.map(|a| a.local), Some(Some(true)), "{name}");
        }
        assert_eq!(fx.domain.calls(), 1, "the domain is read once, and kept");
    }

    #[tokio::test(start_paused = true)]
    async fn an_unreadable_account_domain_refuses_the_sign_in() {
        let wrong = wrong().await;
        let fx = fx_on([passed(Some(ENABLED))], Err(5));
        crate::log::capture::start();
        for tries in 1..=2 {
            assert_eq!(login(&fx, "alice", "pw").await, wrong);
            let calls = (fx.fake.calls(), fx.domain.calls());
            assert_eq!(calls, (tries, tries), "a failed read isn't kept");
        }
        assert_eq!(lock(&fx.router.tokens).len(), 0);
        let line = failed("domain-5", "alice");
        assert_eq!(crate::log::capture::take(), [line.clone(), line]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_deny_only_administrator_signs_in() {
        let fx = fx([passed(Some(DENY_ONLY))]);
        let (_, record) = token(&fx, login(&fx, "alice", "pw").await);
        assert!(record.is_some_and(|a| a.sid == sid(1001).as_bytes()));
    }

    /// Every spelling of a name counts in that user's window of the per-user rule.
    #[tokio::test(start_paused = true)]
    async fn a_domain_prefixed_spelling_shares_the_users_limiter_window() {
        let fx = fx([Err(LOGON_FAILURE)]);
        for name in [
            r"A\alice",
            r"B\alice",
            "alice",
            r".\alice",
            r"WIN-HOST\Alice",
        ] {
            login(&fx, name, "x").await;
        }
        let t = T::now();
        login(&fx, r"C\alice", "x").await;
        assert!(t.elapsed() >= std::time::Duration::from_secs(2) + PAD);
        let t = T::now();
        login(&fx, "bob", "x").await;
        assert!(t.elapsed() < PAD * 2, "another name is unaffected");
    }

    #[tokio::test(start_paused = true)]
    async fn a_standard_user_gets_auth_failed() {
        let wrong = wrong().await;
        // No entry for Administrators, or one with neither attribute.
        for admins in [None, Some(0)] {
            let fx = fx([passed(admins)]);
            crate::log::capture::start();
            assert_eq!(login(&fx, "bob", "pw").await, wrong, "{admins:?}");
            assert_eq!((fx.fake.calls(), lock(&fx.router.tokens).len()), (1, 0));
            assert_eq!(crate::log::capture::take(), [failed("group", "bob")]);
        }
    }

    /// Each code of the failure table, and codes it doesn't list, reply as a wrong password does, on the same step.
    #[tokio::test(start_paused = true)]
    async fn each_listed_code_gives_the_same_bytes_as_a_wrong_password() {
        let wrong = wrong().await;
        for code in LISTED
            .iter()
            .map(|&(c, _)| c)
            .chain([0, 5, 87, 1300, u32::MAX])
        {
            let fx = fx([Err(code)]);
            let t = T::now();
            assert_eq!(login(&fx, "alice", "pw").await, wrong, "{code}");
            assert!(t.elapsed() >= PAD && t.elapsed() < PAD * 2, "{code}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn the_code_is_logged_and_not_sent() {
        let fx = fx([Err(1909)]);
        crate::log::capture::start();
        let (status, headers, body) = login(&fx, "alice", "s3cret").await;
        let lines = crate::log::capture::take();
        assert_eq!(lines, [failed("1909", "alice")]);
        let sent = format!("{status} {headers:?} {}", String::from_utf8_lossy(&body));
        assert!(
            !sent.contains("1909") && !lines[0].contains("s3cret"),
            "{sent}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_bad_name_form_never_reaches_the_seam() {
        let wrong = wrong().await;
        // The fake would admit any check it saw.
        let fx = fx([passed(Some(ENABLED))]);
        crate::log::capture::start();
        let names = [
            r"a\b\alice",
            r"\alice",
            r"CORP\",
            "alice@",
            "@corp.example",
            "",
            "ali\0ce",
        ];
        for name in names {
            assert_eq!(login(&fx, name, "pw").await, wrong, "{name:?}");
        }
        let lines = crate::log::capture::take();
        assert_eq!(lines.len(), names.len());
        assert!(
            lines.iter().all(|l| l.contains(" code=name user=")),
            "{lines:?}"
        );
        // Nor does a password that Windows would cut at its NUL.
        assert_eq!(login(&fx, "alice", "pw\0x").await, wrong);
        assert_eq!(crate::log::capture::take(), [failed("password", "alice")]);
        assert_eq!((fx.fake.calls(), lock(&fx.router.tokens).len()), (0, 0));
    }

    // The failure budget runs before the per-user limiter and the `Logon` seam.

    const MIN: Duration = Duration::from_secs(60);

    /// A sign-in whose every check fails, on a host whose policy reads give `lockout`, with the default fixed budget.
    fn spending(lockout: impl IntoIterator<Item = Result<Option<(u32, Duration)>, u32>>) -> Fx {
        fx_with([Err(LOGON_FAILURE)], Ok(host_domain()), lockout, FIXED)
    }

    /// The `Retry-After` of a spent budget's 429.
    fn spent(res: &Seen) -> &str {
        assert_eq!(
            (res.0, &res.2[..]),
            (S::TOO_MANY_REQUESTS, &br#"{"error":"rate_limited"}"#[..])
        );
        res.1[RETRY_AFTER].to_str().unwrap()
    }

    /// `n` failed sign-ins as `user`, each reaching the seam.
    async fn fail(fx: &Fx, user: &str, n: usize) {
        for i in 0..n {
            assert_eq!(login(fx, user, "x").await.0, S::UNAUTHORIZED, "{user} {i}");
        }
    }

    /// At a threshold of 10, nine failures reach Windows and the tenth is refused without a call.
    #[tokio::test(start_paused = true)]
    async fn the_tenth_attempt_gets_429_and_the_seam_is_not_called() {
        let fx = spending([Ok(Some((10, MIN * 10)))]);
        fail(&fx, "alice", 9).await;
        assert_eq!(fx.fake.calls(), 9);
        spent(&login(&fx, "alice", "x").await);
        assert_eq!(fx.fake.calls(), 9);
    }

    /// A spent budget's refusals are logged once a minute, however many there are.
    #[tokio::test(start_paused = true)]
    async fn a_spent_budgets_refusals_are_logged_once_a_minute() {
        let fx = spending([Err(5)]);
        fail(&fx, "alice", 2).await;
        crate::log::capture::start();
        for _ in 0..50 {
            spent(&login(&fx, "alice", "x").await);
        }
        let lines = crate::log::capture::take();
        let refused: Vec<_> = lines.iter().filter(|l| l.contains("refused")).collect();
        assert_eq!(refused.len(), 1, "{lines:?}");
    }

    #[tokio::test(start_paused = true)]
    async fn an_unreadable_policy_allows_two() {
        let fx = spending([Err(5)]);
        fail(&fx, "alice", 2).await;
        spent(&login(&fx, "alice", "x").await);
        assert_eq!((fx.fake.calls(), fx.policy.calls().lockout), (2, 1));
    }

    #[tokio::test(start_paused = true)]
    async fn a_name_that_does_not_exist_gets_the_same_429() {
        let mut seen = Vec::new();
        // Windows answers 1326 for a wrong password and for a name it doesn't know alike.
        for user in ["alice", "nobody"] {
            let fx = spending([Err(5)]);
            fail(&fx, user, 2).await;
            let res = login(&fx, user, "x").await;
            spent(&res);
            seen.push(res);
            assert_eq!(fx.fake.calls(), 2);
        }
        assert_eq!(seen[0], seen[1]);
    }

    #[tokio::test(start_paused = true)]
    async fn retry_after_is_whole_seconds_rounded_up() {
        let fx = spending([Err(5)]);
        // Failures at 0 s and 0.3 s, on the 300 ms grid: at 0.6 s the count clears in 899.7 s.
        fail(&fx, "alice", 2).await;
        assert_eq!(spent(&login(&fx, "alice", "x").await), "900");
        tokio::time::advance(Duration::from_secs(899)).await;
        assert_eq!(spent(&login(&fx, "alice", "x").await), "1");
        tokio::time::advance(Duration::from_secs(1)).await;
        assert_eq!(login(&fx, "alice", "x").await.0, S::UNAUTHORIZED);
    }

    #[tokio::test(start_paused = true)]
    async fn ten_parallel_logins_with_a_budget_of_two_call_the_seam_twice() {
        let fx = spending([Err(5)]);
        let all = (0..10).map(|_| login(&fx, "alice", "x"));
        let seen = futures_util::future::join_all(all).await;
        let refused = seen.iter().filter(|r| r.0 == S::TOO_MANY_REQUESTS).count();
        assert_eq!((fx.fake.calls(), refused), (2, 8));
    }

    #[tokio::test(start_paused = true)]
    async fn the_budget_runs_before_the_per_user_limiter() {
        let fx = spending([Err(5)]);
        fail(&fx, "alice", 2).await;
        // 40 refusals inside a minute: none is the limiter's, nor waits on it, nor counts in it.
        let t = T::now();
        for _ in 0..40 {
            assert_eq!(spent(&login(&fx, "alice", "x").await), "900");
        }
        assert_eq!(t.elapsed(), Duration::ZERO);
        // The source's 30 a minute (protocol §3) would refuse bob had the limiter seen them.
        assert_eq!(login(&fx, "bob", "x").await.0, S::UNAUTHORIZED);
        assert_eq!(fx.fake.calls(), 3);
    }

    /// The Windows failure budget applies to a trusted source as to any other.
    #[tokio::test(start_paused = true)]
    async fn a_trusted_sources_spent_budget_still_refuses() {
        let mut fx = spending([Err(5)]);
        fx.router.trusted = crate::trusted_source::Trusted::parse([FROM]).unwrap();
        fail(&fx, "alice", 2).await;
        spent(&login(&fx, "alice", "x").await);
        assert_eq!(fx.fake.calls(), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn a_policy_change_is_picked_up_at_the_next_read() {
        let fx = spending([Ok(Some((10, MIN * 30))), Ok(Some((2, MIN * 30)))]);
        fail(&fx, "alice", 2).await;
        tokio::time::advance(MIN * 14).await;
        // Read at the first sign-in, and not again inside 15 minutes.
        fail(&fx, "alice", 1).await;
        assert_eq!(fx.policy.calls().lockout, 1);
        tokio::time::advance(MIN).await;
        // Threshold 2 from this read on: one failure in 30 minutes, and three are counted.
        spent(&login(&fx, "alice", "x").await);
        assert_eq!((fx.policy.calls().lockout, fx.fake.calls()), (2, 3));
    }

    /// `X\u` and `u@suffix` can reach the local `u` or a domain's account, so get the stricter budget.
    #[tokio::test(start_paused = true)]
    async fn a_domain_prefixed_name_gets_the_stricter_budget() {
        for name in [r"X\alice", "alice@corp.example"] {
            // Threshold 2 in 10 minutes: one failure, over 15 minutes, not 10.
            let fx = spending([Ok(Some((2, MIN * 10)))]);
            fail(&fx, name, 1).await;
            assert_eq!(spent(&login(&fx, name, "x").await), "900", "{name}");
            // No threshold: the fixed 2 in 15 minutes.
            let fx = spending([Ok(None)]);
            fail(&fx, name, 2).await;
            assert_eq!(spent(&login(&fx, name, "x").await), "900", "{name}");
        }
        // The local name's: threshold 2 is one failure over the host's 10 minutes, and no threshold no budget.
        let fx = spending([Ok(Some((2, MIN * 10)))]);
        fail(&fx, "alice", 1).await;
        assert_eq!(spent(&login(&fx, r".\alice", "x").await), "600");
        let fx = spending([Ok(None)]);
        fail(&fx, r"WIN-HOST\alice", 4).await;
    }

    // Every attach re-checks the account by the SID in the token's record.

    /// Account 1001's record, of the locality `local`.
    fn record(local: Option<bool>) -> Option<WinAccount> {
        let sid = sid(1001).as_bytes().to_vec();
        Some(WinAccount { sid, local })
    }

    /// The lookup's answer for account 1001.
    fn found(enabled: bool) -> Result<Lookup, u32> {
        let sid = sid(1001);
        Ok(Lookup::Found { sid, enabled })
    }

    /// A console host whose attaches re-check the account with `policy`.
    fn console(policy: &Arc<FakePolicy>) -> Arc<Registry<Arc<Host>>> {
        let (logon, domain) = (FakeLogon::new([]), FakeDomain::new(Err(5)));
        let signin = Signin::new(
            Arc::new(logon),
            Arc::new(domain),
            policy.clone(),
            String::new(),
            FIXED,
        );
        host_with(Some(Box::new(move |win| signin.recheck(win)))).0
    }

    /// A select on `r` by a new token of alice's whose record is `win`.
    async fn select(
        r: &Arc<Registry<Arc<Host>>>,
        tokens: &Arc<Mutex<Tokens>>,
        win: Option<WinAccount>,
    ) -> Result<Attached, SelectError> {
        let tok = lock(tokens).issue_for("alice", NO_UID, win, now()).unwrap();
        let revoker = Revoker::new(tokens.clone(), &tok);
        r.select_as("alice", NO_UID, ip(), &own(), revoker).await
    }

    /// A select over `serve` by a token of alice's whose record is `win`, on a console host with `policy`: the
    /// `error` it gets before the close, whether the token is still live, its `jdv::auth` lines, and the lookups.
    async fn served(
        policy: FakePolicy,
        win: Option<WinAccount>,
    ) -> (ErrorCode, bool, Vec<String>, Calls) {
        let policy = Arc::new(policy);
        let tokens = Arc::new(Mutex::new(Tokens::default()));
        let tok = lock(&tokens)
            .issue_for("alice", NO_UID, win, now())
            .unwrap();
        let (h, mut c) = start_as(console(&policy), Codec::Vp9, tokens.clone(), tok, 0).await;
        crate::log::capture::start();
        c.send(serving::select("owner")).await.unwrap();
        let code = serving::error_then_closed(&mut c, h).await;
        let live = Revoker::new(tokens, &tok).live();
        let lines = crate::lifecycle::tests::audit(&tok);
        (code, live, lines, policy.calls())
    }

    /// `served`, which must revoke the token as `bye logout` does and answer `error auth_failed`: the lookups
    /// made.
    async fn revoked(policy: FakePolicy, win: Option<WinAccount>) -> Calls {
        let (code, live, lines, calls) = served(policy, win).await;
        assert_eq!((code, live), (ErrorCode::AuthFailed, false));
        let why = r#"INFO jdv::auth: token revoked from=192.0.2.1 why=account user="alice""#;
        assert_eq!(lines, [why]);
        calls
    }

    #[tokio::test(start_paused = true)]
    async fn a_disabled_account_is_revoked_at_attach() {
        let policy = FakePolicy::new([], [found(false)], [Ok(vec![sid(1001)])]);
        let calls = revoked(policy, record(Some(true))).await;
        assert_eq!((calls.account, calls.members), (1, 0));
    }

    #[tokio::test(start_paused = true)]
    async fn a_deleted_account_is_revoked_at_attach() {
        let policy = FakePolicy::new([], [Ok(Lookup::Missing)], [Ok(vec![sid(1001)])]);
        let calls = revoked(policy, record(Some(true))).await;
        assert_eq!((calls.account, calls.members), (1, 0));
    }

    #[tokio::test(start_paused = true)]
    async fn an_account_removed_from_the_group_is_revoked_at_attach() {
        for members in [vec![sid(500)], vec![]] {
            let policy = FakePolicy::new([], [found(true)], [Ok(members)]);
            let calls = revoked(policy, record(Some(true))).await;
            assert_eq!((calls.account, calls.members), (1, 1));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_lookup_error_is_error_internal_and_keeps_the_token() {
        // The account's lookup fails, or the member list's.
        for (account, members) in [(Err(1722), Ok(vec![sid(1001)])), (found(true), Err(2221))] {
            let policy = FakePolicy::new([], [account], [members]);
            let (code, live, lines, _) = served(policy, record(Some(true))).await;
            assert_eq!((code, live), (ErrorCode::Internal, true));
            assert!(lines.is_empty(), "{lines:?}");
        }
    }

    /// A token whose locality was never judged is refused, never taken as not local.
    #[tokio::test(start_paused = true)]
    async fn a_token_with_no_windows_record_is_refused() {
        let policy = FakePolicy::new([], [found(true)], [Ok(vec![sid(1001)])]);
        assert_eq!(revoked(policy, None).await, Calls::default());
    }

    #[tokio::test(start_paused = true)]
    async fn an_unjudged_locality_is_refused() {
        let policy = FakePolicy::new([], [found(true)], [Ok(vec![sid(1001)])]);
        assert_eq!(revoked(policy, record(None)).await, Calls::default());
    }

    #[tokio::test]
    async fn a_domain_account_is_not_rechecked() {
        // A fake that fails every lookup: none is made, and the attach proceeds.
        let policy = Arc::new(FakePolicy::new([], [], []));
        let (r, tokens) = (console(&policy), Arc::default());
        assert!(select(&r, &tokens, record(Some(false))).await.is_ok());
        assert_eq!(policy.calls(), Calls::default());
    }

    #[tokio::test]
    async fn a_supersede_is_rechecked_too() {
        // Two attaches pass; by the third, the account has left Administrators.
        let member = Ok(vec![sid(1001)]);
        let members = [member.clone(), member, Ok(vec![sid(500)])];
        let policy = Arc::new(FakePolicy::new([], [found(true)], members));
        let (r, tokens) = (console(&policy), Arc::default());
        let mut first = select(&r, &tokens, record(Some(true))).await.unwrap();
        let mut second = select(&r, &tokens, record(Some(true))).await.unwrap();
        assert!(matches!(first.superseded.try_recv(), Ok(Gone::Superseded)));
        let third = select(&r, &tokens, record(Some(true))).await.err();
        assert_eq!(third, Some(SelectError::AccountChanged));
        assert!(second.superseded.try_recv().is_err(), "the holder is kept");
        assert_eq!((policy.calls().account, policy.calls().members), (3, 3));
    }
}
