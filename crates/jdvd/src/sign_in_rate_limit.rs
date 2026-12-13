//! Rate limits of spec/protocol.md §3 step 1: no I/O and no clock; the caller passes `now`.
//!
//! Every `/login` attempt that isn't refused holds a [`Ticket`] until the caller hands it back
//! through [`SignInRateLimit::finish`], when the attempt completes or its connection drops. Waiting
//! attempts are therefore bounded by live connections (the 64-connection cap), and attempts
//! still in flight count towards the per-user threshold.
//!
//! A source gets 240 TLS handshakes a minute but 60 WebSocket upgrades: a browser's page load
//! opens several TLS connections, and several browsers can share one NAT address. A QUIC
//! handshake (WebTransport) has a count of its own, 60 a minute. A source the caller marks
//! trusted is counted for none of the three.
//!
//! Each per-source map (the attempts, the TLS and QUIC handshakes and the upgrades) holds at most 1024 IPv4
//! addresses and 256 IPv4 /24s, and 1024 IPv6 /64s and 256 IPv6 /48s, each tier capped on its
//! own ([`SourceMap::window`]). At most 64 addresses of one /24, and 64 /64s of one /48, have
//! keys of their own ([`NET_KEYS`]), so no network fills a tier with its own sources: past 64 a
//! network's further sources share its key. A source counts under its most specific key already
//! held, else the most specific with room; sources under one /24 or /48 key share its counts.
//! Past that a source isn't counted: it meets only the connection caps and the per-user and
//! global rules. No key is evicted, so no source can reset its count by filling a tier: a key
//! leaves only at the prune, its window run out. The one-delayed-attempt rule uses the exact
//! source, bounded by live connections.
//!
//! The per-user map ([`UserMap`]) holds at most 1024 names and 256 buckets, a name's bucket
//! picked by a hash keyed per [`SignInRateLimit`]. A name counts under its own key or its bucket,
//! whichever is held, else its own key while there's room, else its bucket; none is evicted.
//! Past 1024 names a minute, one bucket's names queue together, delayed, never refused.
//!
//! Each per-user key also counts its failures since its last success, each when its attempt
//! ends as a failure (in flight doesn't count, abandoned never does); names in a bucket share
//! its count. From the 10th, every attempt for the key goes through the per-user rule whatever
//! its minute holds, held from its arrival by 4 s at 10, 8 s at 11, 16 s at 12 and 30 s from 13
//! on, and released at the later of that and the previous release plus 2 s. A success sets the
//! count to 0; nothing is refused for it. A key with a count stays at the prune until its last
//! failure is 15 minutes old.

use std::collections::{HashMap, VecDeque};
use std::hash::{BuildHasher, RandomState};
use std::net::IpAddr;
use std::time::{Duration, Instant};

use crate::bounded_map::{BoundedMap, Capped};

const WINDOW: Duration = Duration::from_secs(60);
const DELAY: Duration = Duration::from_secs(2);
const USER_FAILURES: usize = 5;
const SOURCE_ATTEMPTS: usize = 30;
/// At most one refused sign-in's audit line in this time.
const REFUSAL_LINES: Duration = Duration::from_secs(60);
const GLOBAL_FAILURES: usize = 300;
const HANDSHAKES_PER_SOURCE: usize = 240;
const UPGRADES_PER_SOURCE: usize = 60;
const QUIC_HANDSHAKES_PER_SOURCE: usize = 60;
/// From this many failures since a user's last success its delay grows.
const GROWTH_FROM: u32 = 10;
const GROWTH_CAP: Duration = Duration::from_secs(30);
/// A per-user key with failures leaves at the prune once its last failure is this old.
const FORGET: Duration = Duration::from_secs(15 * 60);

/// The delay from an attempt's arrival for a key with `count` failures since its last success:
/// none below [`GROWTH_FROM`], then 2 s × 2^(count − 9), at most [`GROWTH_CAP`].
fn grown(count: u32) -> Duration {
    if count < GROWTH_FROM {
        return Duration::ZERO;
    }
    (DELAY * (1 << (count - (GROWTH_FROM - 1)).min(5))).min(GROWTH_CAP)
}

/// An IPv4 address or an IPv6 /64. IPv4-mapped IPv6 addresses count as IPv4.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SourceKey {
    V4([u8; 4]),
    V6([u8; 8]),
}

/// `server.rs`'s name for [`SourceKey`].
pub use self::SourceKey as Source;

impl From<IpAddr> for SourceKey {
    fn from(ip: IpAddr) -> Self {
        match ip.to_canonical() {
            IpAddr::V4(a) => SourceKey::V4(a.octets()),
            IpAddr::V6(a) => {
                let mut p = [0; 8];
                p.copy_from_slice(&a.octets()[..8]);
                SourceKey::V6(p)
            }
        }
    }
}

/// Held by one live `/login` attempt; give it back with [`SignInRateLimit::finish`].
#[derive(Debug, PartialEq, Eq)]
pub struct Ticket(u64);

#[derive(Debug, PartialEq, Eq)]
pub enum Login {
    /// Check the credentials now.
    Proceed(Ticket),
    /// Wait this long, then check the credentials.
    Delay(Ticket, Duration),
    /// 429 with `Retry-After` in whole seconds.
    Refused { retry_after_s: u64 },
}

pub enum Outcome {
    Success,
    Failure,
    /// The connection dropped before the credentials were checked.
    Abandoned,
}

/// What a per-source connection count is for; each has its own count a minute.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum Conn {
    /// 240 a minute: a page load opens several TLS connections, and behind one NAT address
    /// so do its neighbours' page loads.
    TlsHandshake,
    /// 60 a minute.
    WsUpgrade,
    /// 60 a minute, counted once QUIC has validated the address.
    QuicHandshake,
}

impl Conn {
    fn per_source(self) -> usize {
        match self {
            Conn::TlsHandshake => HANDSHAKES_PER_SOURCE,
            Conn::WsUpgrade => UPGRADES_PER_SOURCE,
            Conn::QuicHandshake => QUIC_HANDSHAKES_PER_SOURCE,
        }
    }
}

/// The most recent `limit` event times, enough to tell whether `limit` fell inside the window.
#[derive(Default)]
struct SlidingWindow(VecDeque<Instant>);

impl SlidingWindow {
    /// `Some(retry_after_s)` if `limit` events fell inside the window.
    fn full(&self, now: Instant, limit: usize) -> Option<u64> {
        let oldest = *self.0.front()?;
        (self.0.len() >= limit && fresh(now, oldest))
            .then(|| ceil_s((oldest + WINDOW).saturating_duration_since(now)))
    }
    fn push(&mut self, now: Instant, limit: usize) {
        if self.0.len() >= limit {
            self.0.pop_front();
        }
        self.0.push_back(now);
    }
    fn stale(&self, now: Instant) -> bool {
        !self.0.back().is_some_and(|&t| fresh(now, t))
    }
}

/// Whether `t` falls inside the window ending at `now`.
fn fresh(now: Instant, t: Instant) -> bool {
    now.saturating_duration_since(t) < WINDOW
}

fn ceil_s(d: Duration) -> u64 {
    (d.as_millis().div_ceil(1000) as u64).max(1)
}

/// A per-source map's key: an IPv4 address, an IPv4 /24, an IPv6 /64 or an IPv6 /48.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Key {
    V4([u8; 4]),
    V4Net([u8; 3]),
    V6([u8; 8]),
    V6Net([u8; 6]),
}

/// The most keys each tier holds, in the order of [`Key::tier`].
const TIER_CAPS: [usize; 4] = [1024, 256, 1024, 256];

impl Capped for Key {
    const CAPS: &'static [usize] = &TIER_CAPS;

    fn class(&self) -> usize {
        self.tier()
    }
}

impl Key {
    fn tier(self) -> usize {
        match self {
            Key::V4(_) => 0,
            Key::V4Net(_) => 1,
            Key::V6(_) => 2,
            Key::V6Net(_) => 3,
        }
    }

    /// An own key's network key; `None` for a network key.
    fn net(self) -> Option<Key> {
        match self {
            Key::V4(a) => Some(keys(SourceKey::V4(a))[1]),
            Key::V6(p) => Some(keys(SourceKey::V6(p))[1]),
            Key::V4Net(_) | Key::V6Net(_) => None,
        }
    }
}

/// A source's own key, then its network's.
fn keys(source: SourceKey) -> [Key; 2] {
    match source {
        SourceKey::V4(a @ [a0, a1, a2, _]) => [Key::V4(a), Key::V4Net([a0, a1, a2])],
        SourceKey::V6(p @ [p0, p1, p2, p3, p4, p5, ..]) => {
            [Key::V6(p), Key::V6Net([p0, p1, p2, p3, p4, p5])]
        }
    }
}

/// The most own keys (IPv4 addresses or IPv6 /64s) one /24 or /48 holds.
const NET_KEYS: usize = 64;

/// One per-source map, its tiers capped by [`TIER_CAPS`] and each network by [`NET_KEYS`].
#[derive(Default)]
struct SourceMap {
    windows: BoundedMap<Key, SlidingWindow>,
    /// Own keys held per /24 or /48 key, for networks holding any.
    nets: HashMap<Key, usize>,
}

impl SourceMap {
    /// The window `source` counts under: its most specific key held, else the most specific
    /// with room (its own key only while its network holds fewer than [`NET_KEYS`]). `None`:
    /// every tier it could use is full, and it isn't counted.
    fn window(&mut self, source: SourceKey) -> Option<&mut SlidingWindow> {
        let [own, net] = keys(source);
        let windows = &self.windows;
        let key = if windows.contains_key(&own) {
            own
        } else if windows.contains_key(&net) {
            net
        } else if windows.has_room(&own) && self.nets.get(&net).is_none_or(|&n| n < NET_KEYS) {
            own
        } else if windows.has_room(&net) {
            net
        } else {
            return None;
        };
        if key == own && !windows.contains_key(&key) {
            *self.nets.entry(net).or_default() += 1;
        }
        self.windows.get_or_insert(key)
    }

    fn prune(&mut self, now: Instant) {
        self.windows.retain(|_, w| !w.stale(now));
        self.nets.clear();
        for &k in self.windows.keys() {
            if let Some(net) = k.net() {
                *self.nets.entry(net).or_default() += 1;
            }
        }
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.windows.len()
    }
}

/// The most names the per-user map holds; past that a name counts under one of [`USER_BUCKETS`] buckets.
const USER_NAMES: usize = 1024;
/// The per-user map's buckets: a name's is one byte of its keyed hash.
const USER_BUCKETS: usize = 256;

/// A per-user map's key: a name, or a bucket of names.
#[derive(Clone, PartialEq, Eq, Hash)]
enum UserKey {
    Name(String),
    Bucket(u8),
}

impl Capped for UserKey {
    const CAPS: &'static [usize] = &[USER_NAMES, USER_BUCKETS];

    fn class(&self) -> usize {
        match self {
            UserKey::Name(_) => 0,
            UserKey::Bucket(_) => 1,
        }
    }
}

/// One per-user key's failures: those in the last minute, and the count since its last success.
#[derive(Default)]
struct UserFailures {
    window: SlidingWindow,
    count: u32,
}

impl UserFailures {
    /// Whether the count is kept: its last failure, the window's newest, is under 15 minutes old.
    fn remembered(&self, now: Instant) -> bool {
        self.count > 0
            && (self.window.0.back()).is_some_and(|&t| now.saturating_duration_since(t) < FORGET)
    }
}

/// The per-user map: at most [`USER_NAMES`] names and [`USER_BUCKETS`] buckets.
#[derive(Default)]
struct UserMap {
    windows: BoundedMap<UserKey, UserFailures>,
    /// Keyed per [`SignInRateLimit`], so a peer can't pick the bucket a target's name falls in.
    hasher: RandomState,
}

impl UserMap {
    /// The key `name` counts under: the name if held, else its bucket if held, else the name
    /// if there's room, else its bucket.
    fn key(&self, name: &str) -> UserKey {
        let own = UserKey::Name(name.to_owned());
        let bucket = UserKey::Bucket(self.hasher.hash_one(name) as u8);
        if self.windows.contains_key(&own) {
            own
        } else if self.windows.contains_key(&bucket) || !self.windows.has_room(&own) {
            bucket
        } else {
            own
        }
    }

    /// Makes `key`'s window if it has none: [`UserMap::key`] gives only a key that is held or has room.
    fn hold(&mut self, key: &UserKey) {
        let held = self.windows.get_or_insert(key.clone());
        debug_assert!(held.is_some(), "a key with no place");
    }

    /// Drops keys with nothing inside the window, but not those a live attempt holds or whose
    /// count is remembered.
    fn prune(&mut self, now: Instant, live: &HashMap<u64, Live>) {
        self.windows.retain(|k, u| {
            !u.window.stale(now) || u.remembered(now) || live.values().any(|l| l.user == *k)
        });
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.windows.len()
    }

    #[cfg(test)]
    fn is_empty(&self) -> bool {
        self.windows.len() == 0
    }
}

/// One [`SourceMap`] per [`Conn`].
#[derive(Default)]
struct Conns([SourceMap; 3]);

impl Conns {
    fn get(&mut self, kind: Conn) -> &mut SourceMap {
        &mut self.0[kind as usize]
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.0.iter().map(SourceMap::len).sum()
    }
}

struct Live {
    /// The per-user key the attempt counts under.
    user: UserKey,
    source: SourceKey,
    /// From a trusted source: it takes no source's delayed slot.
    trusted: bool,
    /// When a delayed attempt may proceed; the source's slot is taken until then.
    release: Option<Instant>,
}

#[derive(Default)]
pub struct SignInRateLimit {
    next_id: u64,
    live: HashMap<u64, Live>,
    user_failures: UserMap,
    global_failures: SlidingWindow,
    source_attempts: SourceMap,
    conns: Conns,
    last_prune: Option<Instant>,
    /// When the last refusal's line was logged, and how many refusals have had none since.
    refusal_lines: (Option<Instant>, u32),
}

impl SignInRateLimit {
    /// Whether a refused sign-in's audit line is due: at most one a minute, so that refusals, which cost the sender
    /// nothing, can't push the earlier lines out of the log. `Some(n)`: due, after `n` refusals with no line.
    pub fn refusal_line(&mut self, now: Instant) -> Option<u32> {
        let (last, held) = &mut self.refusal_lines;
        match *last {
            Some(at) if now.saturating_duration_since(at) < REFUSAL_LINES => {
                *held += 1;
                None
            }
            _ => {
                *last = Some(now);
                Some(std::mem::take(held))
            }
        }
    }

    /// A `/login` attempt for `user` from `source`. A `trusted` source isn't counted in the
    /// per-source attempts, may hold several delayed attempts, and isn't delayed by the global
    /// rule; the per-user rule applies to it as to any source, and its failures count.
    pub fn check_login(
        &mut self,
        user: &str,
        source: SourceKey,
        trusted: bool,
        now: Instant,
    ) -> Login {
        self.maybe_prune(now);
        // A trusted source isn't counted: its attempts meet the per-user and global counts only.
        if !trusted && let Some(attempts) = self.source_attempts.window(source) {
            if let Some(retry_after_s) = attempts.full(now, SOURCE_ATTEMPTS) {
                return Login::Refused { retry_after_s };
            }
            attempts.push(now, SOURCE_ATTEMPTS);
        }

        // Attempts in flight count as failures until they finish, so parallel attempts
        // can't get past the threshold.
        let recent = |w: &SlidingWindow| w.0.iter().filter(|&&t| fresh(now, t)).count();
        let user = self.user_failures.key(user);
        let held = self.user_failures.windows.get(&user);
        let failures = held.map_or(0, |u| recent(&u.window));
        let count = held.map_or(0, |u| u.count);
        let in_flight = self.live.values().filter(|l| l.user == user).count();
        let serialised = failures + in_flight >= USER_FAILURES || count >= GROWTH_FROM;
        let global = self.global_failures.full(now, GLOBAL_FAILURES).is_some();

        let release = if serialised {
            // One at a time, 2 s apart, after the user's attempts still waiting, and from the
            // 10th failure since a success no sooner than the grown delay from its arrival.
            let last = self
                .live
                .values()
                .filter(|l| l.user == user)
                .filter_map(|l| l.release)
                .filter(|&r| r > now)
                .max();
            Some((now + grown(count)).max(last.unwrap_or(now) + DELAY))
        } else if global && !trusted {
            Some(now + DELAY)
        } else {
            None
        };

        if release.is_some() && !trusted {
            // At most one delayed attempt per untrusted source, across all users.
            let held = self
                .live
                .values()
                .filter(|l| l.source == source && !l.trusted)
                .filter_map(|l| l.release)
                .find(|&r| r > now);
            if let Some(r) = held {
                return Login::Refused {
                    retry_after_s: ceil_s(r - now),
                };
            }
        }

        let id = self.next_id;
        self.next_id += 1;
        self.user_failures.hold(&user);
        self.live.insert(
            id,
            Live {
                user,
                source,
                trusted,
                release,
            },
        );
        match release {
            Some(r) => Login::Delay(Ticket(id), r - now),
            None => Login::Proceed(Ticket(id)),
        }
    }

    pub fn finish(&mut self, ticket: Ticket, outcome: Outcome, now: Instant) {
        let Some(live) = self.live.remove(&ticket.0) else {
            return;
        };
        // The key was made in `check_login`, and the prune keeps it while `live` holds it.
        let user = self.user_failures.windows.get_mut(&live.user);
        match outcome {
            Outcome::Failure => {
                if let Some(u) = user {
                    u.window.push(now, USER_FAILURES);
                    u.count = u.count.saturating_add(1);
                }
                self.global_failures.push(now, GLOBAL_FAILURES);
            }
            Outcome::Success => {
                if let Some(u) = user {
                    u.count = 0;
                }
            }
            Outcome::Abandoned => {}
        }
    }

    /// TLS and QUIC handshakes and WebSocket upgrades: `Err(retry_after_s)` means 429, a closed
    /// handshake or a refused QUIC attempt. A `trusted` source is neither counted nor refused.
    pub fn check_conn(
        &mut self,
        kind: Conn,
        source: SourceKey,
        trusted: bool,
        now: Instant,
    ) -> Result<(), u64> {
        self.maybe_prune(now);
        if trusted {
            return Ok(());
        }
        let Some(w) = self.conns.get(kind).window(source) else {
            return Ok(());
        };
        let limit = kind.per_source();
        if let Some(retry_after_s) = w.full(now, limit) {
            return Err(retry_after_s);
        }
        w.push(now, limit);
        Ok(())
    }

    /// Drops keys with nothing inside the window, at most once a window, so memory follows
    /// the last minute's users and sources.
    fn maybe_prune(&mut self, now: Instant) {
        if self.last_prune.is_some_and(|t| fresh(now, t)) {
            return;
        }
        self.last_prune = Some(now);
        self.user_failures.prune(now, &self.live);
        self.source_attempts.prune(now);
        for map in &mut self.conns.0 {
            map.prune(now);
        }
    }
}

#[cfg(test)]
mod tests;
