//! Rate limits of spec/protocol.md §3 step 1: no I/O and no clock; the caller passes `now`.
//!
//! Every `/login` attempt that isn't refused holds a [`Ticket`] until the caller hands it back
//! through [`Limiter::finish`], when the attempt completes or its connection drops. Waiting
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
//! picked by a hash keyed per [`Limiter`]. A name counts under its own key or its bucket,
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
pub enum Source {
    V4([u8; 4]),
    V6([u8; 8]),
}

impl From<IpAddr> for Source {
    fn from(ip: IpAddr) -> Self {
        match ip.to_canonical() {
            IpAddr::V4(a) => Source::V4(a.octets()),
            IpAddr::V6(a) => {
                let mut p = [0; 8];
                p.copy_from_slice(&a.octets()[..8]);
                Source::V6(p)
            }
        }
    }
}

/// Held by one live `/login` attempt; give it back with [`Limiter::finish`].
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
struct Window(VecDeque<Instant>);

impl Window {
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
            Key::V4(a) => Some(keys(Source::V4(a))[1]),
            Key::V6(p) => Some(keys(Source::V6(p))[1]),
            Key::V4Net(_) | Key::V6Net(_) => None,
        }
    }
}

/// A source's own key, then its network's.
fn keys(source: Source) -> [Key; 2] {
    match source {
        Source::V4(a @ [a0, a1, a2, _]) => [Key::V4(a), Key::V4Net([a0, a1, a2])],
        Source::V6(p @ [p0, p1, p2, p3, p4, p5, ..]) => {
            [Key::V6(p), Key::V6Net([p0, p1, p2, p3, p4, p5])]
        }
    }
}

/// The most own keys (IPv4 addresses or IPv6 /64s) one /24 or /48 holds.
const NET_KEYS: usize = 64;

/// One per-source map, its tiers capped by [`TIER_CAPS`] and each network by [`NET_KEYS`].
#[derive(Default)]
struct SourceMap {
    windows: HashMap<Key, Window>,
    /// Keys held per tier.
    held: [usize; 4],
    /// Own keys held per /24 or /48 key, for networks holding any.
    nets: HashMap<Key, usize>,
}

impl SourceMap {
    /// The window `source` counts under: its most specific key held, else the most specific
    /// with room (its own key only while its network holds fewer than [`NET_KEYS`]). `None`:
    /// every tier it could use is full, and it isn't counted.
    fn window(&mut self, source: Source) -> Option<&mut Window> {
        let [own, net] = keys(source);
        let room = |k: Key| self.held[k.tier()] < TIER_CAPS[k.tier()];
        let key = if self.windows.contains_key(&own) {
            own
        } else if self.windows.contains_key(&net) {
            net
        } else if room(own) && self.nets.get(&net).is_none_or(|&n| n < NET_KEYS) {
            own
        } else if room(net) {
            net
        } else {
            return None;
        };
        if !self.windows.contains_key(&key) {
            self.held[key.tier()] += 1;
            if key == own {
                *self.nets.entry(net).or_default() += 1;
            }
        }
        Some(self.windows.entry(key).or_default())
    }

    fn prune(&mut self, now: Instant) {
        self.windows.retain(|_, w| !w.stale(now));
        self.held = [0; 4];
        self.nets.clear();
        for &k in self.windows.keys() {
            self.held[k.tier()] += 1;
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

/// The most names the per-user map holds; past that a name counts under one of 256 buckets.
const USER_NAMES: usize = 1024;

/// A per-user map's key: a name, or a bucket of names.
#[derive(Clone, PartialEq, Eq, Hash)]
enum UserKey {
    Name(String),
    Bucket(u8),
}

/// One per-user key's failures: those in the last minute, and the count since its last success.
#[derive(Default)]
struct UserFailures {
    window: Window,
    count: u32,
}

impl UserFailures {
    /// Whether the count is kept: its last failure, the window's newest, is under 15 minutes old.
    fn remembered(&self, now: Instant) -> bool {
        self.count > 0
            && (self.window.0.back()).is_some_and(|&t| now.saturating_duration_since(t) < FORGET)
    }
}

/// The per-user map: at most [`USER_NAMES`] names and 256 buckets.
#[derive(Default)]
struct UserMap {
    windows: HashMap<UserKey, UserFailures>,
    /// Names held.
    names: usize,
    /// Keyed per [`Limiter`], so a peer can't pick the bucket a target's name falls in.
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
        } else if self.windows.contains_key(&bucket) || self.names >= USER_NAMES {
            bucket
        } else {
            own
        }
    }

    /// Makes `key`'s window if it has none.
    fn hold(&mut self, key: &UserKey) {
        if !self.windows.contains_key(key) {
            self.names += usize::from(matches!(key, UserKey::Name(_)));
            self.windows.insert(key.clone(), UserFailures::default());
        }
    }

    /// Drops keys with nothing inside the window, but not those a live attempt holds or whose
    /// count is remembered.
    fn prune(&mut self, now: Instant, live: &HashMap<u64, Live>) {
        self.windows.retain(|k, u| {
            !u.window.stale(now) || u.remembered(now) || live.values().any(|l| l.user == *k)
        });
        self.names = self
            .windows
            .keys()
            .filter(|k| matches!(k, UserKey::Name(_)))
            .count();
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.windows.len()
    }

    #[cfg(test)]
    fn is_empty(&self) -> bool {
        self.windows.is_empty()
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
    source: Source,
    /// From a trusted source: it takes no source's delayed slot.
    trusted: bool,
    /// When a delayed attempt may proceed; the source's slot is taken until then.
    release: Option<Instant>,
}

#[derive(Default)]
pub struct Limiter {
    next_id: u64,
    live: HashMap<u64, Live>,
    user_failures: UserMap,
    global_failures: Window,
    source_attempts: SourceMap,
    conns: Conns,
    last_prune: Option<Instant>,
    /// When the last refusal's line was logged, and how many refusals have had none since.
    refusal_lines: (Option<Instant>, u32),
}

impl Limiter {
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
        source: Source,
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
        let recent = |w: &Window| w.0.iter().filter(|&&t| fresh(now, t)).count();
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
        source: Source,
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
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    /// Fake clock: a fixed origin plus whole seconds.
    fn clock() -> impl Fn(u64) -> Instant {
        let t0 = Instant::now();
        move |s| t0 + Duration::from_secs(s)
    }

    fn v4(d: u8) -> Source {
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, d)).into()
    }

    fn v6(net: u16) -> Source {
        IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, net, 0, 0, 0, 1)).into()
    }

    fn ticket(l: Login) -> Ticket {
        match l {
            Login::Proceed(t) | Login::Delay(t, _) => t,
            Login::Refused { .. } => panic!("refused"),
        }
    }

    fn fail(rl: &mut Limiter, user: &str, src: Source, now: Instant) {
        let t = ticket(rl.check_login(user, src, false, now));
        rl.finish(t, Outcome::Failure, now);
    }

    #[test]
    fn source_is_ipv4_address_or_ipv6_slash_64() {
        assert_ne!(v4(1), v4(2));
        let a: Source = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 7, 1, 2, 3, 4)).into();
        let b: Source = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 7, 9, 9, 9, 9)).into();
        assert_eq!(a, b);
        assert_ne!(v6(7), v6(8));
        let mapped: Source = IpAddr::V6(Ipv4Addr::new(192, 0, 2, 1).to_ipv6_mapped()).into();
        assert_eq!(mapped, Source::V4([192, 0, 2, 1]));
    }

    #[test]
    fn per_user_five_failures_a_minute_then_delayed_2s() {
        let (at, mut rl) = (clock(), Limiter::default());
        for i in 0..4 {
            fail(&mut rl, "alice", v4(i), at(i as u64));
        }
        assert!(matches!(
            rl.check_login("alice", v4(9), false, at(5)),
            Login::Proceed(_)
        ));
        let mut rl = Limiter::default();
        for i in 0..5 {
            fail(&mut rl, "alice", v4(i), at(i as u64));
        }
        let delayed = rl.check_login("alice", v4(9), false, at(5));
        assert!(matches!(delayed, Login::Delay(_, d) if d == DELAY));
        assert!(matches!(
            rl.check_login("bob", v4(8), false, at(5)),
            Login::Proceed(_)
        ));
        rl.finish(ticket(delayed), Outcome::Abandoned, at(5));
        // The first failure leaves the minute at 60 s.
        assert!(matches!(
            rl.check_login("alice", v4(7), false, at(60)),
            Login::Proceed(_)
        ));
    }

    #[test]
    fn per_user_attempts_in_flight_count_towards_five() {
        let (at, mut rl) = (clock(), Limiter::default());
        for i in 0..5 {
            assert!(matches!(
                rl.check_login("alice", v4(i), false, at(0)),
                Login::Proceed(_)
            ));
        }
        assert!(matches!(
            rl.check_login("alice", v4(9), false, at(0)),
            Login::Delay(..)
        ));
    }

    #[test]
    fn per_user_serialised_2s_apart_one_slot_per_source_never_locked_out() {
        let (at, mut rl) = (clock(), Limiter::default());
        for i in 0..5 {
            fail(&mut rl, "alice", v4(i), at(0));
        }
        let a = rl.check_login("alice", v4(10), false, at(1));
        assert!(matches!(a, Login::Delay(_, d) if d == Duration::from_secs(2)));
        let b = rl.check_login("alice", v4(11), false, at(1));
        assert!(matches!(b, Login::Delay(_, d) if d == Duration::from_secs(4)));
        // A second waiting attempt from v4(11) gets 429 until its slot frees at 5 s.
        let refused = rl.check_login("alice", v4(11), false, at(2));
        assert_eq!(refused, Login::Refused { retry_after_s: 3 });
        // That 429 affects only that source: another source still queues, behind b (5 s).
        let c = rl.check_login("alice", v4(12), false, at(2));
        assert!(matches!(c, Login::Delay(_, d) if d == Duration::from_secs(5)));
        // Abandoned attempts give back their slot and leave the queue.
        rl.finish(ticket(b), Outcome::Abandoned, at(2));
        assert!(matches!(
            rl.check_login("alice", v4(11), false, at(2)),
            Login::Delay(..)
        ));
        rl.finish(ticket(a), Outcome::Abandoned, at(2));
    }

    #[test]
    fn per_source_30_attempts_a_minute_then_429_with_retry_after() {
        let (at, mut rl) = (clock(), Limiter::default());
        for i in 0..30 {
            let t = ticket(rl.check_login(&format!("u{i}"), v6(1), false, at(10)));
            rl.finish(t, Outcome::Success, at(10));
        }
        assert_eq!(
            rl.check_login("x", v6(1), false, at(20)),
            Login::Refused { retry_after_s: 50 }
        );
        assert!(matches!(
            rl.check_login("x", v6(2), false, at(20)),
            Login::Proceed(_)
        ));
        assert!(matches!(
            rl.check_login("x", v6(1), false, at(70)),
            Login::Proceed(_)
        ));
    }

    /// A refusal's audit line is due at most once a minute; the next one due carries how many were held back.
    #[test]
    fn a_refusal_line_is_due_once_a_minute_with_the_count_held_back() {
        let (at, mut rl) = (clock(), Limiter::default());
        assert_eq!(rl.refusal_line(at(0)), Some(0));
        for s in [0, 1, 59] {
            assert_eq!(rl.refusal_line(at(s)), None, "{s}");
        }
        assert_eq!(rl.refusal_line(at(60)), Some(3));
        assert_eq!(rl.refusal_line(at(61)), None);
        assert_eq!(rl.refusal_line(at(300)), Some(1));
    }

    #[test]
    fn global_300_failures_a_minute_then_every_attempt_delayed_never_refused() {
        let (at, mut rl) = (clock(), Limiter::default());
        for i in 0..299u16 {
            fail(&mut rl, &format!("u{i}"), v6_64th(i), at(0));
        }
        assert!(matches!(
            rl.check_login("new", v4(1), false, at(1)),
            Login::Proceed(_)
        ));
        fail(&mut rl, "u299", v6_64th(299), at(1));
        for i in 0..20 {
            let l = rl.check_login(&format!("n{i}"), v4(i), false, at(2));
            assert!(matches!(l, Login::Delay(_, d) if d == DELAY));
        }
        // One delayed attempt per source still holds in global mode.
        assert_eq!(
            rl.check_login("other", v4(0), false, at(3)),
            Login::Refused { retry_after_s: 1 }
        );
        // The first 299 failures leave the minute at 60 s.
        assert!(matches!(
            rl.check_login("late", v4(100), false, at(60)),
            Login::Proceed(_)
        ));
    }

    #[test]
    fn forty_names_sign_in_from_one_trusted_source_within_a_minute() {
        let (at, mut rl) = (clock(), Limiter::default());
        for i in 0..40 {
            let t = ticket(rl.check_login(&format!("u{i}"), v4(1), true, at(i)));
            rl.finish(t, Outcome::Success, at(i));
        }
        assert_eq!(rl.source_attempts.len(), 0, "no key for the trusted source");
        // The same address untrusted is counted as today: 30, then 429.
        for i in 0..30 {
            ticket(rl.check_login(&format!("v{i}"), v4(1), false, at(50)));
        }
        assert!(matches!(
            rl.check_login("v", v4(1), false, at(50)),
            Login::Refused { .. }
        ));
    }

    #[test]
    fn global_mode_neither_delays_nor_refuses_a_trusted_source() {
        let (at, mut rl) = (clock(), Limiter::default());
        for i in 0..300u16 {
            fail(&mut rl, &format!("u{i}"), v6_64th(i), at(0));
        }
        assert!(matches!(
            rl.check_login("a", v4(1), false, at(1)),
            Login::Delay(..)
        ));
        assert!(matches!(
            rl.check_login("b", v4(1), false, at(1)),
            Login::Refused { .. }
        ));
        // The same address trusted: not delayed by the global rule.
        assert!(matches!(
            rl.check_login("c", v4(1), true, at(1)),
            Login::Proceed(_)
        ));
        // Two attempts delayed by the per-user rule from one trusted source: both wait.
        for _ in 0..5 {
            fail(&mut rl, "alice", v4(9), at(1));
        }
        let d = rl.check_login("alice", v4(3), true, at(1));
        assert!(matches!(d, Login::Delay(_, d) if d == DELAY));
        let d = rl.check_login("alice", v4(3), true, at(1));
        assert!(matches!(d, Login::Delay(_, d) if d == 2 * DELAY));
        // They take no delayed slot from the same address untrusted.
        let d = rl.check_login("z", v4(3), false, at(1));
        assert!(matches!(d, Login::Delay(_, d) if d == DELAY));
    }

    #[test]
    fn the_per_user_rule_still_applies_to_a_trusted_source() {
        let (at, mut rl) = (clock(), Limiter::default());
        // Its failures count towards the per-user rule, and the global count.
        for i in 0..5 {
            let t = ticket(rl.check_login("alice", v4(1), true, at(i)));
            rl.finish(t, Outcome::Failure, at(i));
        }
        assert_eq!(rl.global_failures.0.len(), 5);
        let a = rl.check_login("alice", v4(1), true, at(5));
        assert!(matches!(a, Login::Delay(_, d) if d == DELAY));
        let b = rl.check_login("alice", v4(1), true, at(5));
        assert!(matches!(b, Login::Delay(_, d) if d == 2 * DELAY));
        let c = rl.check_login("alice", v4(2), false, at(5));
        assert!(matches!(c, Login::Delay(_, d) if d == 3 * DELAY));
        for t in [a, b, c] {
            rl.finish(ticket(t), Outcome::Abandoned, at(5));
        }
        // Past the 10th failure since a success the growing delay applies to it too.
        for i in 5..10 {
            let t = ticket(rl.check_login("alice", v4(1), true, at(100 + i)));
            rl.finish(t, Outcome::Failure, at(100 + i));
        }
        let d = rl.check_login("alice", v4(1), true, at(120));
        assert!(matches!(d, Login::Delay(_, d) if d == grown(10)));
    }

    #[test]
    fn handshakes_240_and_upgrades_60_a_minute_per_source_each() {
        let (at, mut rl) = (clock(), Limiter::default());
        for (kind, limit) in [(Conn::TlsHandshake, 240), (Conn::WsUpgrade, 60)] {
            for _ in 0..limit {
                assert_eq!(rl.check_conn(kind, v4(1), false, at(0)), Ok(()));
            }
            assert_eq!(rl.check_conn(kind, v4(1), false, at(15)), Err(45));
            assert_eq!(rl.check_conn(kind, v4(2), false, at(15)), Ok(()));
        }
        assert_eq!(
            rl.check_conn(Conn::TlsHandshake, v4(1), false, at(60)),
            Ok(())
        );
    }

    #[test]
    fn a_trusted_source_is_never_counted_for_handshakes_or_upgrades() {
        let (at, mut rl) = (clock(), Limiter::default());
        let kinds = [Conn::TlsHandshake, Conn::WsUpgrade, Conn::QuicHandshake];
        for kind in kinds {
            for i in 0..300 {
                assert_eq!(rl.check_conn(kind, v4(1), true, at(i / 5)), Ok(()));
            }
        }
        assert_eq!(rl.conns.len(), 0, "no key for the trusted source");
        // The same address untrusted meets today's counts, untouched by the trusted ones.
        for (kind, limit) in kinds.into_iter().zip([240, 60, 60]) {
            for _ in 0..limit {
                assert_eq!(rl.check_conn(kind, v4(1), false, at(59)), Ok(()));
            }
            assert_eq!(rl.check_conn(kind, v4(1), false, at(59)), Err(60));
            assert_eq!(rl.check_conn(kind, v4(1), true, at(59)), Ok(()));
        }
    }

    #[test]
    fn idle_keys_are_pruned() {
        let (at, mut rl) = (clock(), Limiter::default());
        fail(&mut rl, "alice", v4(1), at(0));
        rl.check_conn(Conn::WsUpgrade, v4(1), false, at(0)).unwrap();
        rl.check_conn(Conn::WsUpgrade, v4(2), false, at(61))
            .unwrap();
        // A key with a failure since its last success stays 15 minutes.
        assert_eq!(rl.user_failures.len(), 1);
        assert_eq!(rl.source_attempts.len(), 0);
        assert_eq!(rl.conns.len(), 1);
        rl.maybe_prune(at(900));
        assert!(rl.user_failures.is_empty());
    }

    /// The /64 `net64` of the /48 `net48`, in the documentation prefix.
    fn v6_in(net48: u16, net64: u16) -> Source {
        IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, net48, net64, 0, 0, 0, 1)).into()
    }

    /// The `n`th address of the benchmarking range (a /15).
    fn v4_nth(n: u32) -> Source {
        IpAddr::V4(Ipv4Addr::from(0xc612_0000 + n)).into()
    }

    /// The `n`th /64 of the /48s from 0x1000, which no other test source uses, 64 to a /48
    /// so each gets its own key.
    fn v6_64th(n: u16) -> Source {
        v6_in(0x1000 + n / 64, n % 64)
    }

    const TLS: Conn = Conn::TlsHandshake;

    /// Fills the IPv6 /64 tier at `now`, 64 /64s to a /48.
    fn fill_v6_64s(rl: &mut Limiter, now: Instant) {
        for n in 0..1024 {
            rl.check_conn(TLS, v6_64th(n), false, now).unwrap();
        }
    }

    /// `src` gets exactly `n` handshakes at `now`.
    fn handshakes(rl: &mut Limiter, src: Source, n: usize, now: Instant) {
        for _ in 0..n {
            assert_eq!(rl.check_conn(TLS, src, false, now), Ok(()));
        }
        assert!(rl.check_conn(TLS, src, false, now).is_err());
    }

    #[test]
    fn a_thousand_and_twenty_four_slash_64s_keep_240_handshakes_each() {
        let (at, mut rl) = (clock(), Limiter::default());
        for n in 0..1024 {
            handshakes(&mut rl, v6_64th(n), 240, at(0));
        }
    }

    #[test]
    fn two_new_slash_64s_of_a_new_slash_48_share_240() {
        let (at, mut rl) = (clock(), Limiter::default());
        fill_v6_64s(&mut rl, at(0));
        for _ in 0..120 {
            rl.check_conn(TLS, v6_in(1, 0), false, at(0)).unwrap();
        }
        handshakes(&mut rl, v6_in(1, 1), 120, at(0));
        assert!(rl.check_conn(TLS, v6_in(1, 0), false, at(0)).is_err());
    }

    #[test]
    fn past_256_slash_48s_a_new_slash_64_is_never_refused() {
        let (at, mut rl) = (clock(), Limiter::default());
        fill_v6_64s(&mut rl, at(0));
        for n48 in 1..=256 {
            rl.check_conn(TLS, v6_in(n48, 0), false, at(0)).unwrap();
        }
        // The attempts map too.
        for src in (0..1024).map(v6_64th).chain((1..=256).map(|n| v6_in(n, 0))) {
            let t = ticket(rl.check_login("u", src, false, at(0)));
            rl.finish(t, Outcome::Success, at(0));
        }
        assert_eq!(rl.source_attempts.len(), 1280);
        for _ in 0..1000 {
            assert_eq!(rl.check_conn(TLS, v6_in(999, 0), false, at(0)), Ok(()));
            let t = ticket(rl.check_login("u", v6_in(999, 0), false, at(0)));
            rl.finish(t, Outcome::Success, at(0));
        }
    }

    #[test]
    fn with_the_ipv6_tiers_full_each_new_ipv4_address_keeps_its_own_240() {
        let (at, mut rl) = (clock(), Limiter::default());
        fill_v6_64s(&mut rl, at(0));
        for n48 in 1..=300 {
            rl.check_conn(TLS, v6_in(n48, 0), false, at(0)).unwrap();
        }
        handshakes(&mut rl, v4(1), 240, at(0));
        handshakes(&mut rl, v4(2), 240, at(0));
    }

    #[test]
    fn a_source_counted_under_a_slash_48_stays_refused_after_the_prune_frees_slash_64_room() {
        let (at, mut rl) = (clock(), Limiter::default());
        fill_v6_64s(&mut rl, at(0));
        handshakes(&mut rl, v6_in(1, 0), 240, at(30));
        // The prune drops the 1024 /64s; the /48's window still holds 240 from 30 s.
        assert_eq!(rl.check_conn(TLS, v6_in(1, 0), false, at(61)), Err(29));
        assert_eq!(rl.conns.len(), 1);
    }

    #[test]
    fn after_100_000_sources_no_map_holds_over_2560_keys_and_the_prune_empties_them() {
        let (at, mut rl) = (clock(), Limiter::default());
        for i in 0..100_000u32 {
            let six = v6_in((i >> 8) as u16, (i & 0xff) as u16);
            for src in [v4_nth(i), six] {
                for kind in [Conn::TlsHandshake, Conn::WsUpgrade] {
                    let _ = rl.check_conn(kind, src, false, at(0));
                }
                if let Login::Proceed(t) = rl.check_login("u", src, false, at(0)) {
                    rl.finish(t, Outcome::Success, at(0));
                }
            }
        }
        // Every tier fills, and none holds more than its cap.
        assert_eq!(rl.source_attempts.len(), 2560);
        for kind in [Conn::TlsHandshake, Conn::WsUpgrade] {
            assert_eq!(rl.conns.get(kind).len(), 2560);
        }
        rl.maybe_prune(at(60));
        assert_eq!(rl.source_attempts.len(), 0);
        assert_eq!(rl.conns.len(), 0);
        // The tiers have room again: a new address is counted.
        handshakes(&mut rl, v4(1), 240, at(60));
    }

    const QUIC: Conn = Conn::QuicHandshake;

    #[test]
    fn quic_handshakes_are_60_a_minute() {
        let (at, mut rl) = (clock(), Limiter::default());
        for _ in 0..60 {
            assert_eq!(rl.check_conn(QUIC, v4(1), false, at(0)), Ok(()));
        }
        assert_eq!(rl.check_conn(QUIC, v4(1), false, at(15)), Err(45));
        assert_eq!(rl.check_conn(QUIC, v4(1), false, at(59)), Err(1));
        assert_eq!(rl.check_conn(QUIC, v4(1), false, at(60)), Ok(()));
    }

    #[test]
    fn quic_count_is_separate() {
        let (at, mut rl) = (clock(), Limiter::default());
        for (kind, n) in [(TLS, 240), (Conn::WsUpgrade, 60)] {
            for _ in 0..n {
                assert_eq!(rl.check_conn(kind, v4(1), false, at(0)), Ok(()));
            }
        }
        for _ in 0..60 {
            assert_eq!(rl.check_conn(QUIC, v4(1), false, at(0)), Ok(()));
        }
        assert!(rl.check_conn(QUIC, v4(1), false, at(0)).is_err());

        // The reverse: 60 QUIC handshakes leave the TLS and upgrade counts whole.
        for _ in 0..60 {
            assert_eq!(rl.check_conn(QUIC, v4(2), false, at(0)), Ok(()));
        }
        handshakes(&mut rl, v4(2), 240, at(0));
        for _ in 0..60 {
            assert_eq!(rl.check_conn(Conn::WsUpgrade, v4(2), false, at(0)), Ok(()));
        }
        assert!(rl.check_conn(Conn::WsUpgrade, v4(2), false, at(0)).is_err());
    }

    #[test]
    fn quic_map_is_bounded() {
        let (at, mut rl) = (clock(), Limiter::default());
        for i in 0..100_000u32 {
            let six = v6_in((i >> 8) as u16, (i & 0xff) as u16);
            for src in [v4_nth(i), six] {
                let _ = rl.check_conn(QUIC, src, false, at(0));
            }
        }
        // Every tier fills, none holds more than its cap, and the other maps hold nothing.
        let map = rl.conns.get(QUIC);
        assert_eq!(map.held, TIER_CAPS);
        assert_eq!(map.len(), 2560);
        assert_eq!(rl.conns.len(), 2560);
        rl.maybe_prune(at(60));
        assert_eq!(rl.conns.len(), 0);
        for _ in 0..60 {
            assert_eq!(rl.check_conn(QUIC, v4(1), false, at(60)), Ok(()));
        }
        assert!(rl.check_conn(QUIC, v4(1), false, at(60)).is_err());
    }

    /// The /24 or /48 counts of finer keys `kind`'s map holds, IPv4's then IPv6's.
    fn net_counts(rl: &mut Limiter, kind: Conn) -> (usize, usize) {
        let nets = &rl.conns.get(kind).nets;
        let v4 = nets.keys().filter(|k| matches!(k, Key::V4Net(_))).count();
        (v4, nets.len() - v4)
    }

    #[test]
    fn sixty_four_slash_64s_of_a_slash_48_get_own_keys_and_the_65th_counts_under_the_48s() {
        let (at, mut rl) = (clock(), Limiter::default());
        for n in 0..64 {
            handshakes(&mut rl, v6_in(1, n), 240, at(0));
        }
        for _ in 0..120 {
            rl.check_conn(TLS, v6_in(1, 64), false, at(0)).unwrap();
        }
        handshakes(&mut rl, v6_in(1, 65), 120, at(0));
        // A /64 of another /48 still gets its own key.
        handshakes(&mut rl, v6_in(2, 0), 240, at(0));
    }

    #[test]
    fn sixteen_slash_48s_of_64_each_fill_the_slash_64_tier() {
        let (at, mut rl) = (clock(), Limiter::default());
        fill_v6_64s(&mut rl, at(0));
        assert_eq!(rl.conns.get(TLS).held[Key::V6([0; 8]).tier()], 1024);
        assert_eq!(net_counts(&mut rl, TLS), (0, 16));
        for _ in 0..120 {
            rl.check_conn(TLS, v6_in(1, 0), false, at(0)).unwrap();
        }
        handshakes(&mut rl, v6_in(1, 1), 120, at(0));
    }

    #[test]
    fn sixty_four_addresses_of_a_slash_24_get_own_keys_and_the_65th_counts_under_the_24s() {
        let (at, mut rl) = (clock(), Limiter::default());
        for n in 0..64 {
            handshakes(&mut rl, v4_nth(n), 240, at(0));
        }
        for _ in 0..120 {
            rl.check_conn(TLS, v4_nth(64), false, at(0)).unwrap();
        }
        handshakes(&mut rl, v4_nth(65), 120, at(0));
        // An address of another /24 still gets its own key.
        handshakes(&mut rl, v4_nth(256), 240, at(0));
    }

    #[test]
    fn a_slash_64_held_before_its_slash_48_reached_64_keeps_its_key() {
        let (at, mut rl) = (clock(), Limiter::default());
        for _ in 0..120 {
            rl.check_conn(TLS, v6_in(1, 0), false, at(0)).unwrap();
        }
        for n in 1..=64 {
            rl.check_conn(TLS, v6_in(1, n), false, at(0)).unwrap();
        }
        // /64 64 counts under the /48's key; /64 0 still under its own.
        handshakes(&mut rl, v6_in(1, 0), 120, at(0));
        handshakes(&mut rl, v6_in(1, 65), 239, at(0));
    }

    #[test]
    fn after_the_prune_frees_a_slash_48s_keys_its_next_slash_64_gets_its_own() {
        let (at, mut rl) = (clock(), Limiter::default());
        for n in 0..=64 {
            rl.check_conn(TLS, v6_in(1, n), false, at(0)).unwrap();
        }
        // The prune at 61 s drops the 64 /64s and the /48's key.
        handshakes(&mut rl, v6_in(1, 65), 240, at(61));
        handshakes(&mut rl, v6_in(1, 66), 240, at(61));
    }

    #[test]
    fn with_one_source_per_network_the_counts_reach_1024_per_family_and_the_prune_empties_them() {
        let (at, mut rl) = (clock(), Limiter::default());
        for n in 0..2000u16 {
            rl.check_conn(TLS, v4_nth(u32::from(n) << 8), false, at(0))
                .unwrap();
            rl.check_conn(TLS, v6_in(n, 0), false, at(0)).unwrap();
        }
        assert_eq!(net_counts(&mut rl, TLS), (1024, 1024));
        rl.maybe_prune(at(60));
        assert_eq!(net_counts(&mut rl, TLS), (0, 0));
    }

    /// `n` names each sign in once, successfully, at `now`, each from its own /64.
    fn fill_names(rl: &mut Limiter, n: u16, now: Instant) {
        for i in 0..n {
            let t = ticket(rl.check_login(&format!("f{i}"), v6_64th(i), false, now));
            rl.finish(t, Outcome::Success, now);
        }
    }

    fn own_key(rl: &Limiter, name: &str) -> bool {
        rl.user_failures
            .windows
            .contains_key(&UserKey::Name(name.into()))
    }

    fn delayed(l: Login, by: Duration) -> Ticket {
        match l {
            Login::Delay(t, d) if d == by => t,
            l => panic!("{l:?}, not delayed {by:?}"),
        }
    }

    #[test]
    fn a_thousand_and_twenty_four_names_keep_their_own_windows() {
        let (at, mut rl) = (clock(), Limiter::default());
        fill_names(&mut rl, 1024, at(0));
        assert!((0..1024).all(|i| own_key(&rl, &format!("f{i}"))));
        assert_eq!(rl.user_failures.len(), 1024);
        for i in 0..5 {
            fail(&mut rl, "f0", v4(i), at(1));
        }
        delayed(rl.check_login("f0", v4(10), false, at(1)), DELAY);
        assert!(matches!(
            rl.check_login("f1", v4(11), false, at(1)),
            Login::Proceed(_)
        ));
    }

    #[test]
    fn past_1024_names_a_new_names_five_failures_delay_its_sixth_never_refused() {
        let (at, mut rl) = (clock(), Limiter::default());
        fill_names(&mut rl, 1024, at(0));
        for i in 0..5 {
            fail(&mut rl, "new", v4(i), at(1));
        }
        assert!(!own_key(&rl, "new"));
        // Each from a free source: queued 2 s apart, never refused.
        for i in 0..10u8 {
            let by = DELAY * (u32::from(i) + 1);
            delayed(rl.check_login("new", v4(10 + i), false, at(1)), by);
        }
    }

    #[test]
    fn past_1024_names_five_attempts_in_flight_delay_a_sixth() {
        let (at, mut rl) = (clock(), Limiter::default());
        fill_names(&mut rl, 1024, at(0));
        for i in 0..5 {
            assert!(matches!(
                rl.check_login("new", v4(i), false, at(1)),
                Login::Proceed(_)
            ));
        }
        delayed(rl.check_login("new", v4(9), false, at(1)), DELAY);
    }

    #[test]
    fn a_name_held_before_the_map_filled_keeps_its_own_count() {
        let (at, mut rl) = (clock(), Limiter::default());
        for i in 0..4 {
            fail(&mut rl, "alice", v4(i), at(0));
        }
        fill_names(&mut rl, 1023, at(0));
        assert_eq!(rl.user_failures.len(), 1024);
        // Names past the bound fail under buckets, not under alice's key.
        for i in 0..20 {
            fail(&mut rl, &format!("o{i}"), v4(100 + i), at(1));
        }
        assert!(own_key(&rl, "alice"));
        let t = rl.check_login("alice", v4(4), false, at(1));
        assert!(matches!(t, Login::Proceed(_)));
        rl.finish(ticket(t), Outcome::Failure, at(1));
        delayed(rl.check_login("alice", v4(5), false, at(1)), DELAY);
    }

    #[test]
    fn a_failure_in_flight_across_a_prune_still_counts() {
        let (at, mut rl) = (clock(), Limiter::default());
        let t = ticket(rl.check_login("alice", v4(0), false, at(0)));
        // The prune at 61 s keeps alice's key, empty but held by the attempt.
        rl.check_conn(TLS, v4(9), false, at(61)).unwrap();
        assert!(own_key(&rl, "alice"));
        rl.finish(t, Outcome::Failure, at(61));
        for i in 1..5 {
            fail(&mut rl, "alice", v4(i), at(61));
        }
        delayed(rl.check_login("alice", v4(5), false, at(61)), DELAY);
    }

    /// The `n`th /48 of the documentation prefix 3fff::/20.
    fn v6_nth48(n: u32) -> Source {
        IpAddr::V6(Ipv6Addr::from((0x3fff_u128 << 112) | (u128::from(n) << 80))).into()
    }

    #[test]
    fn after_100_000_failing_names_the_user_map_holds_1280_keys_and_the_prune_empties_it() {
        let (at, mut rl) = (clock(), Limiter::default());
        for i in 0..100_000u32 {
            fail(&mut rl, &format!("n{i}"), v6_nth48(i), at(0));
        }
        // 1024 names and every one of the 256 buckets.
        assert_eq!(rl.user_failures.len(), 1280);
        // Keys with failures stay until the last is 15 minutes old.
        rl.maybe_prune(at(60));
        assert_eq!(rl.user_failures.len(), 1280);
        rl.maybe_prune(at(900));
        assert_eq!(rl.user_failures.len(), 0);
    }

    /// `n` failures for `user` at `now`, each from its own source of 198.51.100.0/24.
    fn failures(rl: &mut Limiter, user: &str, n: u8, now: Instant) {
        for i in 0..n {
            let src = IpAddr::V4(Ipv4Addr::new(198, 51, 100, i)).into();
            fail(rl, user, src, now);
        }
    }

    #[test]
    fn from_ten_failures_the_delay_doubles_to_30s_whatever_the_minute_holds() {
        let (at, mut rl) = (clock(), Limiter::default());
        failures(&mut rl, "alice", 9, at(0));
        let t = delayed(rl.check_login("alice", v4(0), false, at(0)), DELAY);
        rl.finish(t, Outcome::Failure, at(0));
        // Counts 10 to 20, each a minute after the last failure, so the minute holds none.
        for (k, s) in [4, 8, 16, 30, 30, 30, 30, 30, 30, 30, 30]
            .into_iter()
            .enumerate()
        {
            let now = at(61 * (k as u64 + 1));
            let t = delayed(
                rl.check_login("alice", v4(k as u8 + 1), false, now),
                Duration::from_secs(s),
            );
            rl.finish(t, Outcome::Failure, now);
        }
        // Another user is unaffected.
        assert!(matches!(
            rl.check_login("bob", v4(50), false, at(700)),
            Login::Proceed(_)
        ));
    }

    #[test]
    fn behind_63_waiting_sources_at_count_13_a_64th_waits_30s_to_30s_plus_63_times_2s() {
        let (at, mut rl) = (clock(), Limiter::default());
        failures(&mut rl, "alice", 13, at(0));
        for i in 0..63 {
            match rl.check_login("alice", v4(100 + i), false, at(61)) {
                Login::Delay(_, d) => assert!(d >= GROWTH_CAP),
                l => panic!("{l:?}"),
            }
        }
        match rl.check_login("alice", v4(200), false, at(61)) {
            Login::Delay(_, d) => assert!(d >= GROWTH_CAP && d <= GROWTH_CAP + DELAY * 63),
            l => panic!("{l:?}"),
        }
    }

    #[test]
    fn a_success_restores_the_five_a_minute_rule() {
        let (at, mut rl) = (clock(), Limiter::default());
        failures(&mut rl, "alice", 13, at(0));
        let t = delayed(rl.check_login("alice", v4(0), false, at(0)), GROWTH_CAP);
        rl.finish(t, Outcome::Success, at(30));
        // The minute still holds 5 failures: today's 2 s.
        let t = delayed(rl.check_login("alice", v4(1), false, at(30)), DELAY);
        rl.finish(t, Outcome::Abandoned, at(30));
        assert!(matches!(
            rl.check_login("alice", v4(2), false, at(61)),
            Login::Proceed(_)
        ));
    }

    #[test]
    fn an_abandoned_attempt_does_not_count() {
        let (at, mut rl) = (clock(), Limiter::default());
        failures(&mut rl, "alice", 9, at(0));
        let t = delayed(rl.check_login("alice", v4(0), false, at(0)), DELAY);
        rl.finish(t, Outcome::Abandoned, at(0));
        assert!(matches!(
            rl.check_login("alice", v4(1), false, at(61)),
            Login::Proceed(_)
        ));
    }

    #[test]
    fn fifteen_quiet_minutes_forget_the_count() {
        let (at, mut rl) = (clock(), Limiter::default());
        failures(&mut rl, "alice", 13, at(0));
        let t = delayed(rl.check_login("alice", v4(0), false, at(840)), GROWTH_CAP);
        rl.finish(t, Outcome::Abandoned, at(840));
        assert!(matches!(
            rl.check_login("alice", v4(1), false, at(900)),
            Login::Proceed(_)
        ));
        assert_eq!(
            rl.user_failures.windows[&UserKey::Name("alice".into())].count,
            0
        );
    }
}
