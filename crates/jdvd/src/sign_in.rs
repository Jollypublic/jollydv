//! HTTPS `/sign-in` of spec/protocol.md §3 step 1. The listener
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
use jdv_proto::sign_in_body::parse_creds;
use zeroize::{Zeroize, Zeroizing};

// `crate::sign_in::account_of` is the platform's lookup.
#[cfg(unix)]
use crate::failure_budget::FailureBudget;
#[cfg(unix)]
use crate::failure_budget::hashed_buckets::{HashedBuckets, Refusal};
use crate::platform::SignInBackend;
#[cfg(unix)]
pub use crate::platform::account_of;
use crate::sign_in_rate_limit::{Login, Outcome, SignInRateLimit, Ticket};
use crate::tokens::Tokens;
use crate::trusted_source::Trusted;

const MAX_HEAD: usize = 8 * 1024;
pub(crate) const MAX_BODY: usize = 4 * 1024;
/// Every `/sign-in` outcome that reaches the check answers on a multiple of this, from its start.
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
pub(crate) struct Held(Arc<Mutex<SignInRateLimit>>, Option<Ticket>, Outcome);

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
    pub pam: SignInBackend,
    pub limiter: Arc<Mutex<SignInRateLimit>>,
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
    pub budget: FailureBudget<HashedBuckets>,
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
                (&Method::POST, "/sign-in") => self.login(&parts.headers, &body, peer).await,
                (_, "/sign-in") => with(error(S::METHOD_NOT_ALLOWED, "bad_method"), ALLOW, "POST"),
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
        return crate::windows::sign_in::login(self, self.pam.signin(), user, password, peer).await;
        #[cfg(unix)]
        self.pam_login(user, password, peer).await
    }

    /// `/sign-in`'s PAM step, after the request's rules: `user` and `password` as the body held them.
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
        // `SignInBackend::authenticate` releases PAM's lock before it returns, so the padding is outside it.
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

/// A refused sign-in's audit line, when one is due ([`SignInRateLimit::refusal_line`]), after the count of those held
/// back.
pub(crate) fn log_refused(
    limiter: &Mutex<SignInRateLimit>,
    peer: IpAddr,
    retry_after_s: u64,
    user: &str,
) {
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
fn spent(refusal: &Refusal, peer: IpAddr) -> Resp {
    let secs = log_spent(refusal, peer);
    let mut r = error(S::TOO_MANY_REQUESTS, "rate_limited");
    r.headers_mut().insert(RETRY_AFTER, secs.into());
    r
}

/// A bucket's refusal line, when it is due; the wait in whole seconds, rounded up.
#[cfg(unix)]
fn log_spent(refusal: &Refusal, peer: IpAddr) -> u64 {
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
    let tail = format!("\",\"expires_in_ms\":{EXPIRES_MS}}}");
    let head = b"{\"token\":\"";
    let mut body = Vec::with_capacity(head.len() + token.len() + tail.len());
    body.extend_from_slice(head);
    body.extend_from_slice(token.as_bytes());
    body.extend_from_slice(tail.as_bytes());
    reply(S::OK, "application/json", body)
}

#[cfg(test)]
mod tests;
