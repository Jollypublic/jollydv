use super::*;
use crate::auth::Revoker;
use crate::sessions::tests::serving::{self, start_as};
use crate::sessions::tests::{ip, own};
use crate::sessions::{Attached, Gone, Registry, SelectError};
use crate::sign_in::PAD;
use crate::tokens::{Open, Tokens};
use crate::windows::agent_launch::tests::{Host, host_with};
use data_encoding::BASE64URL_NOPAD;
use futures_util::SinkExt;
use jdv_platform_win::account_name::LISTED;
use jdv_platform_win::domain::FakeDomain;
use jdv_platform_win::lockout_policy::FIXED;
use jdv_platform_win::logon::{Checked, FakeLogon, LOGON_FAILURE};
use jdv_platform_win::membership::{DENY_ONLY, ENABLED, Group};
use jdv_platform_win::policy::{Calls, FakePolicy};
use jdv_proto::control::ErrorCode;
use jdv_proto::media::Codec;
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
fn fx_on(script: impl IntoIterator<Item = Result<Checked, u32>>, domain: Result<Sid, u32>) -> Fx {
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
        pam: crate::platform::SignInBackend::system(),
        limiter: Arc::default(),
        tokens: Arc::default(),
        trusted: Default::default(),
        #[cfg(unix)]
        allow_root: false,
        #[cfg(unix)]
        account_of: crate::sign_in::account_of,
        #[cfg(unix)]
        allowed: crate::sign_in::allow_list(None),
        #[cfg(unix)]
        budget: crate::failure_budget::FailureBudget::new().unwrap(),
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

/// The fake's check, held until the gate opens, or for 5 s of the real clock at most.
struct GatedLogon(Mutex<bool>, std::sync::Condvar, FakeLogon);

impl Logon for GatedLogon {
    fn check(&self, account: &Account, password: &mut Password) -> Result<Checked, u32> {
        let open = lock(&self.0);
        drop(
            self.1
                .wait_timeout_while(open, Duration::from_secs(5), |open| !*open),
        );
        self.2.check(account, password)
    }
}

/// Two sign-ins still at the Windows check fill a budget of two, and no failure is counted yet: a third is refused
/// with `Retry-After: 1`, as one of them settles soon.
#[tokio::test(start_paused = true)]
async fn reservations_alone_refuse_for_one_second() {
    let mut fx = spending([Err(5)]);
    let fake = FakeLogon::new([Err(LOGON_FAILURE)]);
    let gate = Arc::new(GatedLogon(Mutex::new(true), Default::default(), fake));
    let (domain, policy) = (fx.domain.clone(), fx.policy.clone());
    fx.signin = Signin::new(gate.clone(), domain, policy, "WIN-HOST".into(), FIXED);
    // A first sign-in reads the policy; the gate then holds the next ones at the check.
    fail(&fx, "bob", 1).await;
    *lock(&gate.0) = false;
    let held = futures_util::future::join_all((0..2).map(|_| login(&fx, "alice", "x")));
    let third = async {
        tokio::task::yield_now().await;
        tokio::time::advance(MIN * 5).await;
        let res = login(&fx, "alice", "x").await;
        *lock(&gate.0) = true;
        gate.1.notify_all();
        res
    };
    let (held, res) = tokio::join!(held, third);
    assert_eq!(spent(&res), "1");
    assert!(held.iter().all(|r| r.0 == S::UNAUTHORIZED));
    assert_eq!(gate.2.calls(), 3);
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

// The failure budget's bounds (protocol §3 step 1, "On a Windows host"), by their numbers.

/// A name's count clears only after a whole window with no failure: a failure late in the window keeps the earlier
/// one counted.
#[tokio::test(start_paused = true)]
async fn a_late_failure_keeps_the_earlier_one_counted() {
    let fx = spending([Err(5)]);
    fail(&fx, "alice", 1).await;
    tokio::time::advance(MIN * 14).await;
    fail(&fx, "alice", 1).await;
    let last = T::now() - PAD;
    // The first failure is over 15 minutes old here: only a count that clears as a whole still holds it.
    tokio::time::sleep_until(last + Duration::from_secs(899)).await;
    assert_eq!(spent(&login(&fx, "alice", "x").await), "1");
    tokio::time::advance(Duration::from_secs(1)).await;
    assert_eq!(login(&fx, "alice", "x").await.0, S::UNAUTHORIZED);
}

/// A sign-in dropped before Windows answers is a failure, dated at its check.
#[tokio::test(start_paused = true)]
async fn a_dropped_sign_in_is_a_failure_dated_at_its_check() {
    let fx = fx_with(
        [Err(LOGON_FAILURE)],
        Ok(host_domain()),
        [Err(5)],
        (7, MIN * 15),
    );
    fail(&fx, "alice", 5).await;
    // From the fifth failure in a minute the per-user rule holds each attempt 2 s: each is dropped after 1 s.
    let mut checked = T::now();
    for _ in 0..2 {
        checked = T::now();
        let held = tokio::time::timeout(Duration::from_secs(1), login(&fx, "alice", "x"));
        assert!(held.await.is_err());
    }
    assert_eq!(fx.fake.calls(), 5);
    let wait = checked + MIN * 15 - T::now();
    assert_eq!(
        spent(&login(&fx, "alice", "x").await),
        wait.as_secs().to_string()
    );
    assert_eq!(fx.fake.calls(), 5);
}

/// The table holds 1,024 names: a new name past them is refused for the longest window, without a call, until a
/// name's count is a whole window old and leaves it.
#[tokio::test(start_paused = true)]
async fn the_table_holds_1024_names() {
    let mut fx = spending([Err(5)]);
    fx.router.trusted = crate::trusted_source::Trusted::parse([FROM]).unwrap();
    fail(&fx, "u0", 1).await;
    let first = T::now() - PAD;
    for i in 1..1024 {
        fail(&fx, &format!("u{i}"), 1).await;
    }
    assert_eq!(fx.fake.calls(), 1024);
    assert_eq!(spent(&login(&fx, "new", "x").await), "900");
    assert_eq!(fx.fake.calls(), 1024);
    // The first name's failure is 15 minutes old: it leaves, and the new name takes its place.
    tokio::time::sleep_until(first + MIN * 15).await;
    assert_eq!(login(&fx, "new", "x").await.0, S::UNAUTHORIZED);
}

/// A name whose sign-in is still at the Windows check keeps its place in a full table, though it has no failure:
/// a new name is refused for the whole window, and the held sign-in's failure counts when it settles.
#[tokio::test(start_paused = true)]
async fn a_name_at_the_check_keeps_its_place_in_a_full_table() {
    let mut fx = spending([Err(5)]);
    fx.router.trusted = crate::trusted_source::Trusted::parse([FROM]).unwrap();
    let fake = FakeLogon::new([Err(LOGON_FAILURE)]);
    let gate = Arc::new(GatedLogon(Mutex::new(true), Default::default(), fake));
    let (domain, policy) = (fx.domain.clone(), fx.policy.clone());
    fx.signin = Signin::new(gate.clone(), domain, policy, "WIN-HOST".into(), FIXED);
    for i in 0..1023 {
        fail(&fx, &format!("u{i}"), 1).await;
    }
    *lock(&gate.0) = false;
    let new = async {
        tokio::task::yield_now().await;
        let res = login(&fx, "new", "x").await;
        *lock(&gate.0) = true;
        gate.1.notify_all();
        res
    };
    let (held, new) = tokio::join!(login(&fx, "held", "x"), new);
    assert_eq!(spent(&new), "900");
    assert_eq!(held.0, S::UNAUTHORIZED);
    // Its failure counted: one more of the fixed two, then the budget is spent.
    fail(&fx, "held", 1).await;
    spent(&login(&fx, "held", "x").await);
    assert_eq!(gate.2.calls(), 1025);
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

/// `served`, which must revoke the token as `bye sign_out` does and answer `error auth_failed`: the lookups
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
