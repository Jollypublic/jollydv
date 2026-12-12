//! HTTPS `/login` of spec/protocol.md §3 step 1. The listener
//! must stop reading at the same caps; the router checks them again before the JSON parser runs.

#[cfg(any(unix, test))]
use std::io;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use data_encoding::BASE64URL_NOPAD;
use http::StatusCode as S;
use http::header::{ALLOW, CACHE_CONTROL, CONTENT_TYPE, HOST, HeaderName, ORIGIN, RETRY_AFTER};
use http::{HeaderMap, HeaderValue, Method, Request, Response};
// The body parser lives in jdv-proto so that a fuzz target can reach it.
use jdv_proto::login::parse_creds;
use zeroize::{Zeroize, Zeroizing};

// `crate::login::account_of` is the platform's lookup.
use crate::platform::Pam;
#[cfg(unix)]
pub use crate::platform::account_of;
use crate::ratelimit::{Limiter, Login, Outcome, Ticket};
use crate::tokens::Tokens;
use crate::trusted_source::Trusted;

const MAX_HEAD: usize = 8 * 1024;
pub(crate) const MAX_BODY: usize = 4 * 1024;
/// Every `/login` outcome that reaches the check answers on a multiple of this, from its start.
pub(crate) const PAD: Duration = Duration::from_millis(300);
/// PAM's name for an attempt whose name may not sign in: no local account can hold a `:`.
#[cfg(unix)]
const NO_ACCOUNT: &str = "jdv:no-account";

/// When to answer, from the start of the check: the next multiple of [`PAD`], never before the first.
fn reply_at(elapsed: Duration) -> Duration {
    let steps = elapsed.as_nanos().div_ceil(PAD.as_nanos()).max(1);
    PAD * u32::try_from(steps).unwrap_or(u32::MAX)
}

/// The audit lines' target.
pub(crate) const AUDIT: &str = "jdv::auth";
/// How much of a typed name an audit line keeps, in bytes.
const NAME_CUT: usize = 256;

/// An audit line's `user=` field: the name cut at [`NAME_CUT`] bytes on a character
/// boundary, its `\` and `"` escaped, then escaped as the agent log escapes agent text, in quotes.
pub(crate) fn user_field(name: &str) -> String {
    let mut end = name.len().min(NAME_CUT);
    while !name.is_char_boundary(end) {
        end -= 1;
    }
    let name = name[..end].replace('\\', r"\\").replace('"', r#"\""#);
    format!("\"{}\"", crate::agent_log::escape(name.as_bytes()))
}

/// Relative lifetime reported with a fresh token: the 30 minute idle window.
pub(crate) const EXPIRES_MS: u64 = 30 * 60 * 1000;

pub(crate) type Resp = Response<Vec<u8>>;

fn with(mut r: Resp, name: HeaderName, value: &'static str) -> Resp {
    r.headers_mut()
        .insert(name, HeaderValue::from_static(value));
    r
}

fn reply(status: S, content_type: &'static str, body: Vec<u8>) -> Resp {
    let mut r = Response::new(body);
    *r.status_mut() = status;
    with(r, CONTENT_TYPE, content_type)
}

pub(crate) fn error(status: S, code: &str) -> Resp {
    let body = format!("{{\"error\":\"{code}\"}}").into_bytes();
    reply(status, "application/json", body)
}

pub(crate) fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// tokio's clock, so that the limiter and the padding agree when tests pause time.
pub(crate) fn now() -> Instant {
    tokio::time::Instant::now().into_std()
}

/// The header's value if it appears exactly once.
pub(crate) fn one(h: &HeaderMap, name: HeaderName) -> Option<&str> {
    let mut v = h.get_all(name).into_iter();
    v.next().filter(|_| v.next().is_none())?.to_str().ok()
}

/// A limiter ticket, finished with its outcome on drop: abandoned unless one was set.
pub(crate) struct Held(Arc<Mutex<Limiter>>, Option<Ticket>, Outcome);

impl Held {
    /// Finishes the ticket as a success or a failure.
    pub(crate) fn settle(mut self, ok: bool) {
        self.2 = if ok {
            Outcome::Success
        } else {
            Outcome::Failure
        };
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        let outcome = std::mem::replace(&mut self.2, Outcome::Abandoned);
        if let Some(t) = self.1.take() {
            lock(&self.0).finish(t, outcome, now());
        }
    }
}

/// Whether an account other than root may sign in, asked with its passwd entry's name and uid: its groups and
/// the first ordinary uid (`jdv_platform_linux::accounts`). An error is a refusal. Root is under `--allow-root` alone.
#[cfg(unix)]
pub type Allowed = Arc<dyn Fn(&str, u32) -> io::Result<bool> + Send + Sync>;

/// The allow-list for `groups` (`--allow-group`), or for every account with `None` (`--allow-all-accounts`):
/// an account at or above the system's first ordinary uid, read once here, and a member of one of the groups.
#[cfg(unix)]
pub fn allow_list(groups: Option<Vec<String>>) -> Allowed {
    use jdv_platform_linux::accounts::{in_any_group, system_uid_min};
    let min = system_uid_min();
    Arc::new(move |name, uid| match &groups {
        _ if uid < min => Ok(false),
        None => Ok(true),
        Some(groups) => in_any_group(name, groups),
    })
}

/// The limiter is shared with the connection limits of the listener.
pub struct Router {
    pub pam: Pam,
    pub limiter: Arc<Mutex<Limiter>>,
    pub tokens: Arc<Mutex<Tokens>>,
    /// `--trusted-source`: the addresses exempt from the per-source limits.
    pub trusted: Trusted,
    /// `--allow-root`: without it a uid-0 name gets a wrong password's answer, and PAM is
    /// asked under the reserved name, never root's.
    #[cfg(unix)]
    pub allow_root: bool,
    /// [`account_of`] in jdvd; a fake in tests.
    #[cfg(unix)]
    pub account_of: fn(&str) -> io::Result<(String, u32)>,
    /// Who may sign in besides root ([`Allowed`]); asked on the blocking pool, after [`account_of`].
    #[cfg(unix)]
    pub allowed: Allowed,
    /// The failure budget for sources outside the trusted ones.
    #[cfg(unix)]
    pub budget: crate::login_budget::Buckets,
}

impl Router {
    /// Every response carries `Cache-Control: no-store`; the body is zeroized whatever happens.
    pub async fn handle(&self, req: Request<Vec<u8>>, peer: IpAddr) -> Resp {
        let (parts, mut body) = req.into_parts();
        let mut head = parts.uri.to_string().len();
        for (n, v) in &parts.headers {
            head += n.as_str().len() + v.len() + 4;
        }
        let r = if head > MAX_HEAD {
            error(S::REQUEST_HEADER_FIELDS_TOO_LARGE, "headers_too_large")
        } else if body.len() > MAX_BODY {
            error(S::PAYLOAD_TOO_LARGE, "body_too_large")
        } else {
            match (&parts.method, parts.uri.path()) {
                (&Method::POST, "/login") => self.login(&parts.headers, &body, peer).await,
                (_, "/login") => with(error(S::METHOD_NOT_ALLOWED, "bad_method"), ALLOW, "POST"),
                _ => error(S::NOT_FOUND, "not_found"),
            }
        };
        body.zeroize();
        with(r, CACHE_CONTROL, "no-store")
    }

    async fn login(&self, h: &HeaderMap, body: &[u8], peer: IpAddr) -> Resp {
        let host = one(h, HOST);
        if host.is_none() || one(h, ORIGIN) != host.map(|h| format!("https://{h}")).as_deref() {
            return error(S::FORBIDDEN, "bad_origin");
        }
        let media = one(h, CONTENT_TYPE).and_then(|c| c.split(';').next());
        if !media.is_some_and(|m| m.trim().eq_ignore_ascii_case("application/json")) {
            return error(S::UNSUPPORTED_MEDIA_TYPE, "unsupported_media_type");
        }
        let Some((user, password)) = parse_creds(body) else {
            return error(S::BAD_REQUEST, "bad_request");
        };
        // A Windows host checks a Windows account.
        #[cfg(windows)]
        return crate::win_login::login(self, self.pam.signin(), user, password, peer).await;
        #[cfg(unix)]
        self.pam_login(user, password, peer).await
    }

    /// `/login`'s PAM step, after the request's rules: `user` and `password` as the body held them.
    #[cfg(unix)]
    async fn pam_login(&self, user: String, password: Zeroizing<Vec<u8>>, peer: IpAddr) -> Resp {
        let from = peer.to_canonical();
        // The failure budget first, for a source outside the trusted ones, as windows/sign_in.rs's: a spent
        // budget is the limiter's 429, and PAM isn't called. It keys on the name lowercased too.
        let reservation = match self.trusted.contains(peer) {
            true => None,
            false => match self.budget.check(&user, now()) {
                Ok(reservation) => Some(reservation),
                Err(refusal) => return spent(&refusal, peer),
            },
        };
        // The per-user rule keys on the name lowercased, so its spellings share one window where
        // NSS ignores case; PAM, the token and the sign-in lines keep the typed name.
        let held = match self.admit(&user.to_lowercase(), &user, peer).await {
            Ok(held) => held,
            Err(refused) => {
                // PAM wasn't called: nothing to count.
                if let Some(r) = reservation {
                    r.succeeded();
                }
                return refused;
            }
        };
        // `Pam::authenticate` releases PAM's lock before it returns, so the padding is outside it.
        // The ticket is finished on the blocking thread, so a dropped connection still counts.
        let started = tokio::time::Instant::now();
        let (pam, name, allow_root, account_of) = (
            self.pam.clone(),
            user.clone(),
            self.allow_root,
            self.account_of,
        );
        let allowed = Arc::clone(&self.allowed);
        // A source the typed name's budget counts is counted under the account's own name too.
        let (budget, typed) = (
            reservation.is_some().then(|| self.budget.clone()),
            user.to_lowercase(),
        );
        // PAM_RHOST, in canonical form as the audit lines have it.
        let rhost = from.to_string();
        // `Some((entry's name, root))` once PAM accepts. Any uid-0 name is root, under
        // `--allow-root` alone; any other account must pass the allow-list. A failed lookup
        // fails closed, as does an entry whose own name looks up to another (`Alice` finding a
        // case-blind directory's entry behind the local `alice`'s). Every name runs one
        // PAM transaction, under the entry's name as the session's is, a refused one under
        // NO_ACCOUNT.
        let ok = tokio::task::spawn_blocking(move || {
            let entry = account_of(&name)
                .ok()
                .filter(|e| account_of(&e.0).is_ok_and(|own| own == *e))
                .filter(|(account, uid)| match uid {
                    0 => allow_root,
                    _ => allowed(account, *uid).unwrap_or(false),
                });
            // A directory may give one account several spellings beyond case (`alice@AD`,
            // `AD+alice`): each is a bucket of its own, so the account's name is checked as well, and its
            // failure counted too. Spent, the attempt is refused as the allow-list's are, PAM asked under
            // NO_ACCOUNT, so it answers on the same step as any other name.
            let (own, refusal) = match (&budget, &entry) {
                (Some(b), Some((account, _))) if account.to_lowercase() != typed => {
                    match b.check(account, now()) {
                        Ok(r) => (Some(r), None),
                        Err(refusal) => (None, Some(refusal)),
                    }
                }
                _ => (None, None),
            };
            let entry = entry.filter(|_| refusal.is_none());
            let asked = entry.as_ref().map_or(NO_ACCOUNT, |e| &e.0);
            let accepted = pam.authenticate_from(asked, password, &rhost).is_ok();
            let ok = entry.filter(|_| accepted);
            if let Some(r) = own {
                match ok {
                    Some(_) => r.succeeded(),
                    None => r.failed(now()),
                }
            }
            held.settle(ok.is_some());
            // Every refusal is the budget's failure, the reserved name's included.
            match (reservation, &ok) {
                (Some(r), None) => r.failed(now()),
                (Some(r), Some(_)) => r.succeeded(),
                (None, _) => {}
            }
            (ok, refusal)
        });
        let (ok, refusal) = ok.await.unwrap_or((None, None));
        if let Some(refusal) = refusal {
            log_spent(&refusal, peer);
        }
        pad(started).await;
        // The token is the entry's, name and uid, so `Authed`, the caps and the session are; the
        // sign-in lines keep the name as typed.
        let issued = ok.map(|(account, uid)| {
            let t = lock(&self.tokens).issue(&account, uid, now());
            (uid == 0, t.map(Zeroizing::new))
        });
        let field = user_field(&user);
        let Some((root, Ok(t))) = issued else {
            // No token, whatever the cause: the line doesn't say which.
            log::warn!(target: AUDIT, "sign-in failed from={from} user={field}");
            return match issued {
                Some(_) => error(S::INTERNAL_SERVER_ERROR, "internal"),
                None => error(S::UNAUTHORIZED, "auth_failed"),
            };
        };
        if root {
            log::warn!("root signed in from {peer}: --allow-root is set");
        }
        log::info!(target: AUDIT, "sign-in ok from={from} user={field}");
        token_reply(&t)
    }

    /// The per-user limiter's step (protocol §3 step 1): a refused attempt's 429, logged, or its
    /// ticket once its delay has passed. `key` is the per-user rule's key; `user`, the name as
    /// typed, is the audit line's.
    #[allow(clippy::result_large_err)] // the Err is the response, sent at once
    pub(crate) async fn admit(&self, key: &str, user: &str, peer: IpAddr) -> Result<Held, Resp> {
        let trusted = self.trusted.contains(peer);
        let login = lock(&self.limiter).check_login(key, peer.into(), trusted, now());
        let (ticket, delay) = match login {
            Login::Refused { retry_after_s } => {
                log_refused(&self.limiter, peer, retry_after_s, user);
                let mut r = error(S::TOO_MANY_REQUESTS, "rate_limited");
                r.headers_mut().insert(RETRY_AFTER, retry_after_s.into());
                return Err(r);
            }
            Login::Proceed(t) => (t, Duration::ZERO),
            Login::Delay(t, d) => (t, d),
        };
        let held = Held(Arc::clone(&self.limiter), Some(ticket), Outcome::Abandoned);
        tokio::time::sleep(delay).await;
        Ok(held)
    }
}

/// A refused sign-in's audit line, when one is due ([`Limiter::refusal_line`]), after the count of those held back.
pub(crate) fn log_refused(limiter: &Mutex<Limiter>, peer: IpAddr, retry_after_s: u64, user: &str) {
    let Some(held) = lock(limiter).refusal_line(now()) else {
        return;
    };
    if held > 0 {
        log::warn!(target: AUDIT, "{held} more sign-ins refused without a line of their own");
    }
    let (from, user) = (peer.to_canonical(), user_field(user));
    log::warn!(target: AUDIT, "sign-in refused from={from} retry_after_s={retry_after_s} user={user}");
}

/// A spent budget's 429, as the limiter's, its wait in whole seconds rounded up. The bucket's refusals
/// are logged at most once a window, with their count and no name, so a guessed name leaves no line of
/// its own.
#[cfg(unix)]
fn spent(refusal: &crate::login_budget::Refusal, peer: IpAddr) -> Resp {
    let secs = log_spent(refusal, peer);
    let mut r = error(S::TOO_MANY_REQUESTS, "rate_limited");
    r.headers_mut().insert(RETRY_AFTER, secs.into());
    r
}

/// A bucket's refusal line, when it is due; the wait in whole seconds, rounded up.
#[cfg(unix)]
fn log_spent(refusal: &crate::login_budget::Refusal, peer: IpAddr) -> u64 {
    let wait = refusal.retry_after;
    let secs = wait.as_secs() + u64::from(wait.subsec_nanos() > 0);
    if let Some(refused) = refusal.log {
        let from = peer.to_canonical();
        log::warn!(target: AUDIT, "sign-in budget spent from={from} refused={refused} retry_after_s={secs}");
    }
    secs
}

/// Waits until the reply is due: the next step of the 300 ms grid from `started`, the check's start.
pub(crate) async fn pad(started: tokio::time::Instant) {
    tokio::time::sleep_until(started + reply_at(started.elapsed())).await;
}

/// The 200 that carries the token `t`.
pub(crate) fn token_reply(t: &[u8; 32]) -> Resp {
    // The token's copies are zeroized; the body, built in one allocation so that no grown
    // copy is freed unzeroed, is zeroized by server.rs's `Wiped` once hyper lets go of it.
    let token = Zeroizing::new(BASE64URL_NOPAD.encode(&t[..]));
    let tail = format!("\",\"expires_ms\":{EXPIRES_MS}}}");
    let head = b"{\"token\":\"";
    let mut body = Vec::with_capacity(head.len() + token.len() + tail.len());
    body.extend_from_slice(head);
    body.extend_from_slice(token.as_bytes());
    body.extend_from_slice(tail.as_bytes());
    reply(S::OK, "application/json", body)
}

#[cfg(test)]
mod tests {
    // Off Unix, the helpers of the Unix-only tests below go unused.
    #![cfg_attr(not(unix), allow(dead_code, unused_imports))]
    use super::*;
    #[cfg(unix)]
    use jdv_platform_linux::pam::{AuthError, PamBackend};
    use tokio::time::Instant as T;

    /// jdv-proto's per-field limit (`jdv_proto::login`), which `request_rules` probes.
    const MAX_FIELD: usize = 1024;

    /// Records the names that reach it; with `all`, accepts every name. The third field records
    /// each attempt's address.
    #[derive(Default)]
    struct TestPam(Mutex<Vec<String>>, bool, Mutex<Vec<String>>);
    #[cfg(unix)]
    impl PamBackend for TestPam {
        fn authenticate_from(&self, user: &str, pw: &[u8], rhost: &str) -> Result<(), AuthError> {
            lock(&self.2).push(rhost.to_owned());
            self.authenticate(user, pw)
        }
        fn authenticate(&self, user: &str, password: &[u8]) -> Result<(), AuthError> {
            lock(&self.0).push(user.to_owned());
            match (user, password) {
                _ if self.1 => Ok(()),
                ("alice" | "carol" | "root" | "toor", b"pw") => Ok(()),
                ("expired" | "locked", b"pw") => Err(AuthError::Account),
                _ => Err(AuthError::Denied),
            }
        }
    }
    impl TestPam {
        fn calls(&self) -> usize {
            lock(&self.0).len()
        }
        fn take(&self) -> Vec<String> {
            std::mem::take(&mut *lock(&self.0))
        }
    }

    /// Takes 320 ms on the real clock, so the attempt passes the first 300 ms step.
    struct SlowPam;
    #[cfg(unix)]
    impl PamBackend for SlowPam {
        fn authenticate(&self, _: &str, _: &[u8]) -> Result<(), AuthError> {
            std::thread::sleep(Duration::from_millis(320));
            Err(AuthError::Denied)
        }
    }

    /// `root` and `toor` are uid 0; `nouid` has no passwd entry. As a case-blind directory behind
    /// `files` would, `Alice` finds the directory's `alice` (5000), `alice` the local one (1000),
    /// and `Bob` and `bob` the one `bob`.
    fn fake_account(name: &str) -> io::Result<(String, u32)> {
        match name {
            "root" | "toor" => Ok((name.to_owned(), 0)),
            "nouid" => Err(io::ErrorKind::NotFound.into()),
            "Alice" => Ok(("alice".to_owned(), 5000)),
            "Bob" | "bob" => Ok(("bob".to_owned(), 1001)),
            "daemon" => Ok((name.to_owned(), 2)),
            "Outsider" => Ok(("outsider".to_owned(), 1000)),
            // A directory's other spellings of one account, beyond case.
            "carol@AD" | "AD+carol" | "carol" => Ok(("carol".to_owned(), 5001)),
            _ => Ok((name.to_owned(), 1000)),
        }
    }

    /// The allow-list, asked with the passwd entry's name (`Outsider` finds `outsider`): `outsider` is in no allowed
    /// group, nor is root, which `--allow-root` alone governs; `broken`'s group lookup fails; a uid below 1000 is
    /// below the first ordinary uid.
    fn fake_allowed(name: &str, uid: u32) -> io::Result<bool> {
        match name {
            "outsider" | "root" | "toor" => Ok(false),
            "broken" => Err(io::Error::other("lookup failed")),
            _ => Ok(uid >= 1000),
        }
    }

    #[cfg(unix)]
    fn router_with(allow_root: bool) -> (Router, Arc<TestPam>) {
        router_on(allow_root, TestPam::default())
    }

    #[cfg(unix)]
    fn router_on<P: PamBackend>(allow_root: bool, pam: P) -> (Router, Arc<P>) {
        let pam = Arc::new(pam);
        let r = Router {
            pam: Pam::new(pam.clone()),
            limiter: Arc::default(),
            tokens: Arc::default(),
            trusted: Default::default(),
            allow_root,
            account_of: fake_account,
            allowed: Arc::new(fake_allowed),
            budget: crate::login_budget::Buckets::new().unwrap(),
        };
        (r, pam)
    }

    #[cfg(unix)]
    fn router() -> Router {
        router_with(false).0
    }
    const H: [(&str, &str); 3] = [
        ("host", "jdv.test"),
        ("origin", "https://jdv.test"),
        ("content-type", "application/json"),
    ];
    /// Sends `"METHOD /path"` from source `from` (one IPv6 /64 each, 64 to a /48, so each
    /// has its own limiter key) and checks no-store.
    async fn send(r: &Router, line: &str, h: &[(&str, &str)], body: &str, from: u16) -> Resp {
        let (method, uri) = line.split_once(' ').unwrap();
        let mut b = Request::builder().method(method).uri(uri);
        for (n, v) in h {
            b = b.header(*n, *v);
        }
        let peer = IpAddr::from([0x2001, 0xdb8, from / 64, from % 64, 0, 0, 0, 1]);
        let res = r.handle(b.body(body.into()).unwrap(), peer).await;
        assert_eq!(res.headers()[CACHE_CONTROL], "no-store");
        res
    }
    async fn post(r: &Router, h: &[(&str, &str)], body: &str) -> u16 {
        send(r, "POST /login", h, body, 1).await.status().as_u16()
    }
    async fn login(r: &Router, u: &str, p: &str, from: u16) -> Resp {
        let body = format!(r#"{{"user":"{u}","password":"{p}"}}"#);
        send(r, "POST /login", &H, &body, from).await
    }

    #[cfg(unix)]
    #[tokio::test(start_paused = true)]
    async fn token_in_body_after_padding_then_30_a_minute_per_source() {
        let r = router();
        for _ in 0..30 {
            let t = T::now();
            let res = login(&r, "alice", "pw", 1).await;
            assert!(t.elapsed() >= PAD && !res.headers().contains_key("set-cookie"));
            let body = String::from_utf8(res.into_body()).unwrap();
            let token = body.strip_prefix(r#"{"token":""#).unwrap();
            assert_eq!(token.find(r#"","expires_ms":1800000}"#), Some(43), "{body}");
        }
        let res = login(&r, "alice", "pw", 1).await;
        assert_eq!(res.status(), 429);
        assert!(res.headers().contains_key(RETRY_AFTER));
        assert_eq!(login(&r, "alice", "pw", 2).await.status(), 200);
    }

    /// From a trusted address 35 sign-ins in a minute all reach PAM; from another the 31st is 429.
    #[cfg(unix)]
    #[tokio::test(start_paused = true)]
    async fn a_trusted_address_has_no_per_source_sign_in_cap() {
        let (mut r, pam) = router_with(false);
        // `send`'s source 1.
        let one = std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 1, 0, 0, 0, 1);
        r.trusted = Trusted::parse([one.to_string()]).unwrap();
        for i in 0..35 {
            assert_eq!(login(&r, "alice", "pw", 1).await.status(), 200, "{i}");
        }
        assert_eq!(pam.calls(), 35);
        for i in 0..30 {
            assert_eq!(login(&r, "alice", "pw", 2).await.status(), 200, "{i}");
        }
        assert_eq!(login(&r, "alice", "pw", 2).await.status(), 429);
        assert_eq!(pam.calls(), 65);
    }

    #[cfg(unix)]
    #[tokio::test(start_paused = true)]
    async fn failures_are_identical_and_padded() {
        let r = router();
        let mut seen = Vec::new();
        // An unknown user, a wrong password, an expired and a locked account.
        for u in ["ghost", "alice", "expired", "locked"] {
            let (t, p) = (T::now(), ["pw", "x"][(u == "alice") as usize]);
            let res = login(&r, u, p, 1).await;
            assert!(t.elapsed() >= PAD && t.elapsed() < PAD * 2);
            seen.push((res.status(), res.headers().clone(), res.into_body()));
        }
        assert_eq!(seen[0].0, S::UNAUTHORIZED);
        assert_eq!(seen[0].2, br#"{"error":"auth_failed"}"#);
        assert!(seen.iter().all(|s| *s == seen[0]));
    }

    #[cfg(unix)]
    #[tokio::test(start_paused = true)]
    async fn request_rules() {
        let r = router();
        let body = r#"{"user":"alice","password":"pw"}"#;
        let (host, origin, json) = (H[0], H[1], H[2]);
        for o in ["http://jdv.test", "https://x.test", "https://jdv.test:1"] {
            assert_eq!(post(&r, &[host, ("origin", o), json], body).await, 403);
        }
        assert_eq!(post(&r, &[host, json], body).await, 403);
        assert_eq!(post(&r, &[origin, json], body).await, 403);
        assert_eq!(post(&r, &[host, origin, origin, json], body).await, 403);
        let charset = ("content-type", "application/json; charset=utf-8");
        assert_eq!(post(&r, &[host, origin, charset], body).await, 200);
        let text = ("content-type", "text/plain");
        assert_eq!(post(&r, &[host, origin, text], body).await, 415);
        let big = [host, origin, json, ("x-pad", &"x".repeat(MAX_HEAD))];
        assert_eq!(post(&r, &big, body).await, 431);
        let pad = "a".repeat(MAX_BODY);
        assert_eq!(post(&r, &H, &pad).await, 400); // within the cap, but not JSON
        assert_eq!(post(&r, &H, &format!("{pad}a")).await, 413);
        for body in [
            r#"{"user":"a"}"#,
            r#"{"user":"a","password":"b","x":"c"}"#,
            r#"{"user":"a","user":"b","password":"c"}"#,
            r#"{"user":1,"password":"b"}"#,
            r#"{"user":"a","password":"b"} x"#,
            r#"{"user":"a","password":"\u+abc"}"#,
        ] {
            assert_eq!(post(&r, &H, body).await, 400, "{body}");
        }
        let (u, p) = (&"u".repeat(MAX_FIELD), &"p".repeat(MAX_FIELD));
        assert_eq!(login(&r, u, p, 2).await.status(), 401);
        assert_eq!(login(&r, &format!("{u}u"), "pw", 2).await.status(), 400);
        assert_eq!(login(&r, "alice", &format!("{p}p"), 2).await.status(), 400);
        let raw = r#" { "user" : "aé😀", "password":"p\"w\\\u0000😀\/\t" } "#;
        let (u, p) = parse_creds(raw.as_bytes()).unwrap();
        assert_eq!((u.as_str(), &p[..]), ("aé😀", "p\"w\\\0😀/\t".as_bytes()));
        // The app page comes from the server's bundle now, not the router.
        assert_eq!(send(&r, "GET /", &[], "", 1).await.status(), S::NOT_FOUND);
        let res = send(&r, "GET /login", &H, "", 1).await;
        assert_eq!(res.status(), S::METHOD_NOT_ALLOWED);
        assert_eq!(res.headers()[ALLOW], "POST");
        assert_eq!(send(&r, "GET /nope", &H, "", 1).await.status(), 404);
    }

    /// Through jdv-proto's parser, a duplicate `user` is still refused before PAM.
    #[cfg(unix)]
    #[tokio::test(start_paused = true)]
    async fn duplicate_user_key_is_bad_request() {
        let r = router();
        let t = T::now();
        let body = r#"{"user":"alice","user":"alice","password":"pw"}"#;
        let res = send(&r, "POST /login", &H, body, 1).await;
        assert_eq!(res.status(), S::BAD_REQUEST);
        assert_eq!(res.headers()[CONTENT_TYPE], "application/json");
        assert_eq!(res.into_body(), br#"{"error":"bad_request"}"#);
        assert!(t.elapsed() < PAD, "refused before PAM and its padding");
    }

    #[cfg(unix)]
    #[tokio::test(start_paused = true)]
    async fn bad_password_rejected_then_rate_limited() {
        let r = router();
        for _ in 0..5 {
            assert_eq!(login(&r, "alice", "bad", 1).await.status(), 401);
        }
        // Now alice's attempts wait 2 s, one per source; a second from the same source gets 429.
        let t = T::now();
        let (a, b) = tokio::join!(login(&r, "alice", "bad", 3), login(&r, "alice", "pw", 3));
        assert_eq!((a.status().as_u16(), b.status().as_u16()), (401, 429));
        assert!(b.headers().contains_key(RETRY_AFTER));
        assert!(t.elapsed() >= Duration::from_secs(2) + PAD);
        // The right password still gets in, so a user can't be locked out; bob is unaffected.
        assert_eq!(login(&r, "alice", "pw", 4).await.status(), 200);
        let t = T::now();
        assert_eq!(login(&r, "bob", "pw", 5).await.status(), 401);
        assert!(t.elapsed() < Duration::from_secs(1));
    }

    /// #1147 (protocol §3 step 1, Per user): a name's failures count whatever its case,
    /// so where NSS ignores case its spellings can't each get five; another name is unaffected.
    #[cfg(unix)]
    #[tokio::test(start_paused = true)]
    async fn a_names_failures_count_whatever_its_case() {
        let r = router();
        for (u, from) in ["alice", "Alice", "ALICE", "aLice", "alicE"]
            .iter()
            .zip(1..)
        {
            assert_eq!(login(&r, u, "bad", from).await.status(), 401, "{u}");
        }
        let t = T::now();
        assert_eq!(login(&r, "ALIce", "bad", 6).await.status(), 401);
        assert!(t.elapsed() >= Duration::from_secs(2) + PAD);
        let t = T::now();
        assert_eq!(login(&r, "bob", "bad", 7).await.status(), 401);
        assert!(t.elapsed() < Duration::from_secs(1));
    }

    /// Without `--allow-root`, any uid-0 name (and a failed lookup) gets a wrong password's
    /// answer on the same step, and counts as a failure. PAM is asked once, under the
    /// reserved name, never under root's.
    #[cfg(unix)]
    #[tokio::test(start_paused = true)]
    async fn root_is_refused_like_a_wrong_password() {
        let (r, pam) = router_with(false);
        crate::log::capture::start();
        let res = login(&r, "alice", "x", 1).await;
        let want = (res.status(), res.headers().clone(), res.into_body());
        assert_eq!(pam.take(), ["alice"]);
        for u in ["root", "toor", "nouid"] {
            let t = T::now();
            let res = login(&r, u, "pw", 2).await;
            assert!(t.elapsed() >= PAD && t.elapsed() < PAD * 2, "{u}");
            assert_eq!((res.status(), res.headers().clone(), res.into_body()), want);
            assert_eq!(
                pam.take(),
                [NO_ACCOUNT],
                "{u}: its own account is never asked"
            );
        }
        // Five refusals delay root's sixth try, as five bad passwords do.
        for _ in 0..4 {
            assert_eq!(login(&r, "root", "pw", 1).await.status(), 401);
        }
        let t = T::now();
        assert_eq!(login(&r, "root", "pw", 3).await.status(), 401);
        assert!(t.elapsed() >= Duration::from_secs(2) + PAD);
        assert_eq!(pam.take(), [NO_ACCOUNT; 5]);
        // Each refusal logs a failed sign-in's line, as the wrong password does.
        let lines = crate::log::capture::take();
        assert_eq!(lines.len(), 9, "{lines:?}");
        let failed = "WARN jdv::auth: sign-in failed from=";
        assert!(lines.iter().all(|l| l.starts_with(failed)), "{lines:?}");
        assert_eq!(login(&r, "alice", "pw", 4).await.status(), 200);
    }

    /// The reserved name fails even when PAM accepts it, with a wrong password's
    /// status, headers and body, and no token.
    #[cfg(unix)]
    #[tokio::test(start_paused = true)]
    async fn reserved_name_fails_whatever_pam_answers() {
        let res = login(&router(), "alice", "x", 1).await;
        let want = (res.status(), res.headers().clone(), res.into_body());
        let (r, pam) = router_on(false, TestPam(Mutex::default(), true, Mutex::default()));
        for u in ["root", "toor", "nouid"] {
            let res = login(&r, u, "pw", 1).await;
            assert_eq!(
                (res.status(), res.headers().clone(), res.into_body()),
                want,
                "{u}"
            );
            assert_eq!(pam.take(), [NO_ACCOUNT], "{u}");
        }
        assert_eq!(
            login(&r, "alice", "x", 1).await.status(),
            200,
            "it accepts any name"
        );
    }

    /// #1147: a typed name's entry counts only if it looks up to itself, and
    /// PAM and the token get the entry's own name, so `Alice` never gets the local `alice`'s
    /// desktop; the sign-in lines keep the typed name.
    #[cfg(unix)]
    #[tokio::test(start_paused = true)]
    async fn the_token_belongs_to_the_entry_pam_checked() {
        let res = login(&router(), "alice", "x", 1).await;
        let want = (res.status(), res.headers().clone(), res.into_body());
        let (r, pam) = router_on(false, TestPam(Mutex::default(), true, Mutex::default()));
        crate::log::capture::start();
        let res = login(&r, "Alice", "pw", 1).await;
        assert_eq!((res.status(), res.headers().clone(), res.into_body()), want);
        assert_eq!(pam.take(), [NO_ACCOUNT]);
        assert_eq!(lock(&r.tokens).len(), 0, "no token issued");
        let res = login(&r, "Bob", "pw", 1).await;
        assert_eq!(res.status(), 200);
        assert_eq!(pam.take(), ["bob"]);
        let t = BASE64URL_NOPAD.decode(&res.into_body()[10..53]).unwrap();
        let t: [u8; 32] = t.try_into().unwrap();
        let opened = lock(&r.tokens).open(&t, now());
        assert_eq!(opened, crate::tokens::Open::Opened("bob".into(), 1001));
        let lines = crate::log::capture::take();
        assert!(lines[0].ends_with(r#" user="Alice""#), "{lines:?}");
        assert!(lines[1].ends_with(r#" user="Bob""#), "{lines:?}");
    }

    /// An account outside the allowed groups, one below the first ordinary uid and one whose lookup fails each
    /// take the reserved name's path: a wrong password's answer on the same step, and PAM sees only the reserved
    /// name, even a PAM that accepts every name. A member signs in.
    #[cfg(unix)]
    #[tokio::test(start_paused = true)]
    async fn an_account_the_allow_list_refuses_takes_the_reserved_name() {
        let res = login(&router(), "alice", "x", 1).await;
        let want = (res.status(), res.headers().clone(), res.into_body());
        let (r, pam) = router_on(false, TestPam(Mutex::default(), true, Mutex::default()));
        for u in ["outsider", "Outsider", "daemon", "broken"] {
            let t = T::now();
            let res = login(&r, u, "pw", 1).await;
            assert!(t.elapsed() >= PAD && t.elapsed() < PAD * 2, "{u}");
            let got = (res.status(), res.headers().clone(), res.into_body());
            assert_eq!(got, want, "{u}");
            assert_eq!(pam.take(), [NO_ACCOUNT], "{u}");
        }
        assert_eq!(lock(&r.tokens).len(), 0, "no token issued");
        assert_eq!(login(&r, "alice", "pw", 2).await.status(), 200);
        assert_eq!(pam.take(), ["alice"]);
    }

    /// The allow-list jdvd builds: with no group rule every account at or above the first ordinary uid; with
    /// one, only a member; below that uid, nobody. An unknown account is a lookup error.
    #[cfg(unix)]
    #[test]
    fn the_allow_list_checks_the_groups_and_the_first_ordinary_uid() {
        let id = |a: &[&str]| {
            let out = std::process::Command::new("id").args(a).output().unwrap();
            String::from_utf8(out.stdout).unwrap().trim().to_owned()
        };
        let me = id(&["-un"]);
        let primary = id(&["-gn", &me]);
        let min = jdv_platform_linux::accounts::system_uid_min();
        let all = allow_list(None);
        assert!(all(&me, min).unwrap() && !all(&me, min - 1).unwrap());
        let mine = allow_list(Some(vec![primary]));
        assert!(mine(&me, min).unwrap() && !mine(&me, min - 1).unwrap());
        let other = allow_list(Some(vec!["jdv-no-such-group-xyz".to_owned()]));
        assert!(!other(&me, min).unwrap());
        assert!(other("jdv-no-such-user-xyz", min).is_err());
    }

    /// The address of `send`'s source `from`.
    fn source(from: u16) -> IpAddr {
        IpAddr::from([0x2001, 0xdb8, from / 64, from % 64, 0, 0, 0, 1])
    }

    /// Ten failures from untrusted sources spend a name's budget: the next untrusted attempt is the limiter's 429,
    /// with no PAM call, and the refusal is logged once, with a count and no name. A trusted source still reaches
    /// PAM, and its failures don't count.
    #[cfg(unix)]
    #[tokio::test(start_paused = true)]
    async fn a_spent_budget_refuses_untrusted_attempts_before_pam() {
        let (mut r, pam) = router_with(false);
        r.trusted = Trusted::parse([source(100).to_string()]).unwrap();
        // Trusted failures first: they spend nothing.
        for _ in 0..12 {
            assert_eq!(login(&r, "ghost", "x", 100).await.status(), 401);
        }
        for from in 1..=10 {
            assert_eq!(login(&r, "ghost", "x", from).await.status(), 401, "{from}");
        }
        assert_eq!(pam.take().len(), 22);
        crate::log::capture::start();
        for from in [11, 12] {
            let res = login(&r, "ghost", "x", from).await;
            assert_eq!(res.status(), 429);
            let wait: u64 = res.headers()[RETRY_AFTER]
                .to_str()
                .unwrap()
                .parse()
                .unwrap();
            assert!((1..=3600).contains(&wait), "{wait}");
            assert_eq!(res.into_body(), br#"{"error":"rate_limited"}"#);
        }
        assert_eq!(pam.calls(), 0, "PAM isn't asked");
        let lines = crate::log::capture::take();
        let spent: Vec<_> = lines.iter().filter(|l| l.contains("budget")).collect();
        assert_eq!(spent.len(), 1, "{lines:?}");
        assert!(
            spent[0].starts_with("WARN jdv::auth: sign-in budget spent from="),
            "{spent:?}"
        );
        assert!(
            spent[0].contains(" refused=1 ") && !spent[0].contains("ghost"),
            "{spent:?}"
        );
        // The trusted source still reaches PAM.
        assert_eq!(login(&r, "ghost", "x", 100).await.status(), 401);
        assert_eq!(pam.take(), ["ghost"]);
    }

    /// A directory's spellings of one account share its budget: failures under other spellings spend the account's
    /// own name, and once the account's name is spent another spelling is refused as a failure, without PAM.
    #[cfg(unix)]
    #[tokio::test(start_paused = true)]
    async fn every_spelling_of_one_account_shares_its_budget() {
        let (r, pam) = router_with(false);
        for from in 1..=5 {
            assert_eq!(login(&r, "carol@AD", "x", from).await.status(), 401);
            assert_eq!(login(&r, "AD+carol", "x", from + 5).await.status(), 401);
        }
        assert_eq!(pam.take().len(), 10);
        assert_eq!(
            login(&r, "carol", "x", 11).await.status(),
            429,
            "the account's name is spent"
        );
        let (r, pam) = router_with(false);
        for from in 1..=10 {
            assert_eq!(login(&r, "carol", "x", from).await.status(), 401);
        }
        assert_eq!(pam.take().len(), 10);
        crate::log::capture::start();
        let res = login(&r, "carol@AD", "pw", 11).await;
        let wrong = login(&router(), "alice", "x", 11).await;
        assert_eq!(
            (res.status(), res.headers()),
            (wrong.status(), wrong.headers())
        );
        assert_eq!(
            res.into_body(),
            wrong.into_body(),
            "a wrong password's answer"
        );
        assert_eq!(pam.take(), [NO_ACCOUNT], "PAM isn't asked for the account");
        let lines = crate::log::capture::take();
        assert!(
            lines
                .iter()
                .any(|l| l.contains("sign-in budget spent from=")),
            "{lines:?}"
        );
    }

    /// A success under a spelling gives the account's place back: it isn't a failure.
    #[cfg(unix)]
    #[tokio::test(start_paused = true)]
    async fn a_success_under_a_spelling_spends_nothing_of_the_account() {
        let (r, _) = router_with(false);
        for from in 1..=9 {
            assert_eq!(login(&r, "carol", "x", from).await.status(), 401);
        }
        assert_eq!(login(&r, "carol@AD", "pw", 10).await.status(), 200);
        assert_eq!(
            login(&r, "carol", "x", 11).await.status(),
            401,
            "the tenth failure"
        );
        assert_eq!(login(&r, "carol", "x", 12).await.status(), 429);
    }

    /// With PAM slower than a step, a spelling of a spent account answers on the same step as a name with no
    /// account: PAM is still asked, under the reserved name.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_spent_accounts_spelling_answers_on_the_same_step_as_an_unknown_name() {
        let (r, _) = router_on(false, SlowPam);
        let tries = (1..=10).map(|from| login(&r, "carol", "x", from));
        futures_util::future::join_all(tries).await;
        assert_eq!(login(&r, "carol", "x", 11).await.status(), 429);
        for (u, from) in [("carol@AD", 12), ("nouid", 13)] {
            let t = std::time::Instant::now();
            assert_eq!(login(&r, u, "x", from).await.status(), 401, "{u}");
            assert!(t.elapsed() >= PAD * 2, "{u}: {:?}", t.elapsed());
        }
    }

    /// Eleven untrusted attempts at once on a fresh name make at most ten PAM calls.
    #[cfg(unix)]
    #[tokio::test(start_paused = true)]
    async fn parallel_attempts_cannot_pass_the_budget() {
        let (r, pam) = router_with(false);
        let tries = (1..=11).map(|from| login(&r, "zed", "x", from));
        let res = futures_util::future::join_all(tries).await;
        assert!(pam.calls() <= 10, "{}", pam.calls());
        assert!(res.iter().any(|r| r.status() == 429));
    }

    /// The same twelve untrusted attempts, for names that exist and names that don't, refused by the allow-list or
    /// not: every answer's status, headers, body and time are the same, before, at and after the spent budget.
    #[cfg(unix)]
    #[tokio::test(start_paused = true)]
    async fn the_budget_answers_alike_for_every_name() {
        let mut seen = Vec::new();
        for name in [
            "alice", "Bob", "nouid", "ghost", "outsider", "daemon", "root",
        ] {
            let r = router();
            let mut script = Vec::new();
            for from in 1..=12 {
                let t = T::now();
                let res = login(&r, name, "x", from).await;
                let head = (res.status(), res.headers().clone());
                script.push((head, res.into_body(), t.elapsed()));
            }
            seen.push((name, script));
        }
        let first = &seen[0].1;
        assert_eq!(first[9].0.0, 401);
        assert_eq!(first[10].0.0, 429);
        for (name, script) in &seen {
            assert_eq!(script, first, "{name}");
        }
    }

    /// PAM held past the first step moves a real account's failure and a name
    /// with no account alike to the next step.
    #[cfg(unix)]
    #[tokio::test]
    async fn slow_pam_answers_on_the_next_step() {
        let (r, _) = router_on(false, SlowPam);
        for u in ["alice", "nouid"] {
            let t = std::time::Instant::now();
            assert_eq!(login(&r, u, "x", 1).await.status(), 401, "{u}");
            assert!(t.elapsed() >= PAD * 2, "{u}: {:?}", t.elapsed());
        }
    }

    #[test]
    fn reply_on_the_300_ms_grid() {
        let ms = Duration::from_millis;
        for (at, want) in [
            (0, 300),
            (299, 300),
            (300, 300),
            (301, 600),
            (600, 600),
            (601, 900),
        ] {
            assert_eq!(reply_at(ms(at)), ms(want), "{at} ms");
        }
    }

    /// With `--allow-root`, root gets a token and one warning naming the peer.
    #[cfg(unix)]
    #[tokio::test(start_paused = true)]
    async fn allowed_root_signs_in_with_a_warning() {
        let (r, pam) = router_with(true);
        crate::log::capture::start();
        for u in ["root", "toor"] {
            let res = login(&r, u, "pw", 1).await;
            assert_eq!(res.status(), 200, "{u}");
            let body = String::from_utf8(res.into_body()).unwrap();
            assert!(body.starts_with(r#"{"token":""#), "{body}");
            let peer = IpAddr::from([0x2001, 0xdb8, 0, 1, 0, 0, 0, 1]);
            let msg = format!("root signed in from {peer}: --allow-root is set");
            // Then the sign-in's own line.
            let lines = crate::log::capture::take();
            let ok = format!(r#"INFO jdv::auth: sign-in ok from={peer} user="{u}""#);
            assert!(
                lines.len() == 2 && lines[0].starts_with("WARN "),
                "{lines:?}"
            );
            assert!(lines[0].ends_with(&msg) && lines[1] == ok, "{lines:?}");
            assert!(!lines[0].contains("pw") && !lines[0].contains(&body[10..53]));
        }
        assert_eq!(login(&r, "root", "x", 1).await.status(), 401);
        assert_eq!(login(&r, "alice", "pw", 1).await.status(), 200);
        assert_eq!(pam.calls(), 4);
        let lines = crate::log::capture::take();
        assert!(
            lines.iter().all(|l| l.contains(" jdv::auth: ")),
            "{lines:?}"
        );
    }

    /// A sign-in's line for a success, a wrong password, an unknown name and a 429,
    /// with neither the password nor the token.
    #[cfg(unix)]
    #[tokio::test(start_paused = true)]
    async fn each_sign_in_logs_its_line() {
        let r = router();
        crate::log::capture::start();
        let from = "2001:db8:0:1::1";
        let res = login(&r, "alice", "pw", 1).await;
        let body = String::from_utf8(res.into_body()).unwrap();
        let token = &body[10..53];
        assert_eq!(login(&r, "alice", "s3cret", 1).await.status(), 401);
        assert_eq!(login(&r, "nouid", "s3cret", 1).await.status(), 401);
        let mut lines = crate::log::capture::take();
        let want = [
            format!(r#"INFO jdv::auth: sign-in ok from={from} user="alice""#),
            format!(r#"WARN jdv::auth: sign-in failed from={from} user="alice""#),
            format!(r#"WARN jdv::auth: sign-in failed from={from} user="nouid""#),
        ];
        assert_eq!(lines, want);
        for _ in 0..27 {
            login(&r, "alice", "pw", 1).await;
        }
        crate::log::capture::start();
        let res = login(&r, "alice", "s3cret", 1).await;
        assert_eq!(res.status(), 429);
        let n = res.headers()[RETRY_AFTER].to_str().unwrap().to_owned();
        let refused = crate::log::capture::take();
        let line = format!(r#"sign-in refused from={from} retry_after_s={n} user="alice""#);
        assert_eq!(refused, [format!("WARN jdv::auth: {line}")]);
        lines.extend(refused);
        for l in &lines {
            assert!(!l.contains("s3cret") && !l.contains(token), "{l}");
        }
    }

    /// Past the per-source limit, refusals keep coming but their lines don't: one a minute, then a count.
    #[cfg(unix)]
    #[tokio::test(start_paused = true)]
    async fn refusals_past_the_first_are_logged_once_a_minute() {
        let r = router();
        for _ in 0..30 {
            login(&r, "alice", "pw", 1).await;
        }
        crate::log::capture::start();
        for _ in 0..5 {
            assert_eq!(login(&r, "alice", "x", 1).await.status(), 429);
        }
        let lines = crate::log::capture::take();
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(lines[0].contains("sign-in refused from="), "{lines:?}");
        tokio::time::advance(Duration::from_secs(61)).await;
        for _ in 0..30 {
            login(&r, "alice", "pw", 1).await;
        }
        crate::log::capture::start();
        assert_eq!(login(&r, "alice", "x", 1).await.status(), 429);
        let lines = crate::log::capture::take();
        assert_eq!(lines.len(), 2, "{lines:?}");
        assert!(
            lines[0].ends_with("4 more sign-ins refused without a line of their own"),
            "{lines:?}"
        );
        assert!(lines[1].contains("sign-in refused from="), "{lines:?}");
    }

    /// A hostile name stays on one line inside the quotes; a long one is cut.
    #[cfg(unix)]
    #[tokio::test(start_paused = true)]
    async fn a_hostile_name_is_held_in_its_quotes() {
        let r = router();
        crate::log::capture::start();
        let body = r#"{"user":"a\nb\" from=192.0.2.9 \\c","password":"x"}"#;
        assert_eq!(send(&r, "POST /login", &H, body, 1).await.status(), 401);
        let lines = crate::log::capture::take();
        let user = r#""a\u{a}b\" from=192.0.2.9 \\c""#;
        let want = format!("WARN jdv::auth: sign-in failed from=2001:db8:0:1::1 user={user}");
        assert_eq!(lines, [want]);
        let (head, quoted) = lines[0].split_once(" user=").unwrap();
        assert_eq!(head.matches("from=").count(), 1);
        assert!(quoted.starts_with('"') && quoted.ends_with('"'));
        assert_eq!(
            login(&r, &"u".repeat(MAX_FIELD), "x", 2).await.status(),
            401
        );
        let lines = crate::log::capture::take();
        assert!(lines[0].ends_with(&format!("user=\"{}\"", "u".repeat(256))));
    }

    #[test]
    fn the_name_is_cut_on_a_character_boundary_then_escaped() {
        let cut = user_field(&format!("a{}", "é".repeat(512)));
        assert_eq!(cut, format!("\"a{}\"", "é".repeat(127)));
        let quotes = user_field(&"\"".repeat(300));
        assert_eq!(quotes, format!("\"{}\"", r#"\""#.repeat(256)));
        assert_eq!(user_field("\u{7f}\t\\"), r#""\u{7f}\u{9}\\""#);
    }

    /// PAM is told the peer's canonical address, for a name with no account too.
    #[cfg(unix)]
    #[tokio::test(start_paused = true)]
    async fn pam_sees_the_canonical_peer_address() {
        let (r, pam) = router_with(false);
        crate::log::capture::start();
        let mapped = IpAddr::from([0, 0, 0, 0, 0, 0xffff, 0xc000, 0x0201]);
        for u in ["alice", "nouid"] {
            let body = format!(r#"{{"user":"{u}","password":"pw"}}"#);
            let mut b = Request::builder().method("POST").uri("/login");
            for (n, v) in H {
                b = b.header(n, v);
            }
            r.handle(b.body(body.into()).unwrap(), mapped).await;
        }
        assert_eq!(*lock(&pam.2), ["192.0.2.1"; 2]);
        let lines = crate::log::capture::take();
        assert!(lines[0].starts_with("INFO jdv::auth: sign-in ok from=192.0.2.1 "));
        assert!(lines[1].starts_with("WARN jdv::auth: sign-in failed from=192.0.2.1 "));
    }

    #[cfg(unix)]
    #[tokio::test(start_paused = true)]
    async fn global_300_failures_then_delayed_never_refused() {
        let r = router();
        let users: Vec<String> = (0..300).map(|i| format!("u{i}")).collect();
        let tries = users.iter().zip(0..).map(|(u, i)| login(&r, u, "pw", i));
        futures_util::future::join_all(tries).await;
        let t = T::now();
        assert_eq!(login(&r, "alice", "pw", 1000).await.status(), 200);
        assert!(t.elapsed() >= Duration::from_secs(2));
    }
}
