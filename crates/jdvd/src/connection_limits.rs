//! Connection limits of spec/protocol.md §3 step 1. No I/O and no clock: the caller passes `now`.
//!
//! [`ConnectionLimits`] counts every connection from accept until it authenticates. At accept the caller
//! makes a `oneshot` pair, hands the sender to `auth::authenticate` (or keeps it for a plain HTTP
//! connection) and runs [`release_on`] with the receiver: the slot is freed when the signal fires
//! or the sender is dropped with the connection. [`Timers`] holds one connection's HTTP deadlines;
//! the caller closes the connection once `now` reaches [`Timers::deadline`].

use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::sync::oneshot;

use crate::sign_in::lock;
use crate::trusted_source::Trusted;

/// The most connections held in all, with no trusted set.
const TOTAL: usize = 64;
/// The most connections held in all, with a trusted set that isn't empty.
const TOTAL_TRUSTED: usize = 256;
/// The most untrusted connections one source holds.
const PER_SOURCE: usize = 8;
/// The most trusted connections one source holds, besides its untrusted ones.
const PER_TRUSTED_SOURCE: usize = 64;
const REQUEST: Duration = Duration::from_secs(5);
const IDLE: Duration = Duration::from_secs(5);
const RESPONSE: Duration = Duration::from_secs(10);

/// An IPv4 address or an IPv6 /48. IPv4-mapped IPv6 addresses count as IPv4.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SourceNet {
    V4([u8; 4]),
    V6([u8; 6]),
}

/// `wt_server`'s tests' name for [`SourceNet`].
#[cfg(all(test, feature = "webtransport"))]
pub use self::SourceNet as Source;

impl From<IpAddr> for SourceNet {
    fn from(ip: IpAddr) -> Self {
        match ip.to_canonical() {
            IpAddr::V4(a) => SourceNet::V4(a.octets()),
            IpAddr::V6(a) => {
                let o = a.octets();
                SourceNet::V6([o[0], o[1], o[2], o[3], o[4], o[5]])
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Admit {
    /// The source holds its cap (8, or 64 trusted), or the table is full and no untrusted holder
    /// qualifies for eviction.
    Refused,
    /// Accepted as `id`; the caller must close the `evicted` connection.
    Accepted { id: u64, evicted: Option<u64> },
}

/// Unauthenticated connections, oldest first, each with whether its source is trusted; never
/// more than 64, or 256 for a server with trusted sources.
///
/// A source's trusted and untrusted connections are counted apart: an IPv6 source is a /48, and a
/// trusted range can be narrower, so neither kind uses up the other's room. Only untrusted
/// connections are ever evicted, and only untrusted counts make a source a large holder.
#[derive(Default)]
pub struct ConnectionLimits {
    conns: Vec<(u64, SourceNet, bool)>,
    next_id: u64,
    /// Built with a trusted set that isn't empty: the table holds [`TOTAL_TRUSTED`].
    wide: bool,
}

/// `server.rs`'s name for [`ConnectionLimits`].
pub use self::ConnectionLimits as Limits;

impl ConnectionLimits {
    /// A table for a server with these trusted sources.
    pub fn new(trusted: &Trusted) -> Self {
        ConnectionLimits {
            wide: !trusted.is_empty(),
            ..ConnectionLimits::default()
        }
    }

    #[cfg(test)]
    pub fn count(&self) -> usize {
        self.conns.len()
    }

    fn held(&self, s: SourceNet, trusted: bool) -> usize {
        self.conns
            .iter()
            .filter(|c| c.1 == s && c.2 == trusted)
            .count()
    }

    /// Admits a connection from `src`, `trusted` if its address is in the trusted set. When the
    /// table is full, the oldest connection of the largest untrusted holder is evicted: for a
    /// trusted arrival always, for an untrusted one if that holder holds more than it does.
    pub fn admit(&mut self, src: SourceNet, trusted: bool) -> Admit {
        debug_assert!(
            !trusted || self.wide,
            "a trusted arrival in a table built without trust"
        );
        let mine = self.held(src, trusted);
        if mine >= cap(trusted) {
            return Admit::Refused;
        }
        let mut evicted = None;
        if self.conns.len() >= if self.wide { TOTAL_TRUSTED } else { TOTAL } {
            // The largest untrusted holder. Scanning oldest first with a strict `>`, the first
            // entry seen at the top count is both the tie-break (the oldest connection) and its
            // source's oldest.
            let mut best: Option<(usize, usize)> = None; // (count, index)
            for (i, &(_, s, t)) in self.conns.iter().enumerate() {
                let n = self.held(s, false);
                if !t && best.is_none_or(|b| n > b.0) {
                    best = Some((n, i));
                }
            }
            match best {
                Some((n, i)) if trusted || mine < n => evicted = Some(self.conns.remove(i).0),
                _ => return Admit::Refused,
            }
        }
        let id = self.next_id;
        self.next_id += 1;
        self.conns.push((id, src, trusted));
        Admit::Accepted { id, evicted }
    }

    /// Whether `src` holds half its cap of `trusted` connections or more (4 of 8, 32 of 64).
    pub fn near_cap(&self, src: SourceNet, trusted: bool) -> bool {
        self.held(src, trusted) * 2 >= cap(trusted)
    }

    /// Frees the slot: the connection authenticated or closed. Unknown ids (evicted) are ignored.
    pub fn release(&mut self, id: u64) {
        self.conns.retain(|c| c.0 != id);
    }
}

/// The most connections one source holds of its trusted, or of its untrusted, ones.
fn cap(trusted: bool) -> usize {
    if trusted {
        PER_TRUSTED_SOURCE
    } else {
        PER_SOURCE
    }
}

/// Holds `id`'s slot until `authenticate`'s `authenticated_tx` fires, or is dropped because the connection
/// ended, then frees it.
pub async fn release_on(
    limits: Arc<Mutex<ConnectionLimits>>,
    id: u64,
    authenticated: oneshot::Receiver<()>,
) {
    let _ = authenticated.await;
    lock(&limits).release(id);
}

#[derive(Clone, Copy, Debug)]
enum State {
    /// Until the first request is complete: 5 s from accept, whatever arrives.
    First(Instant),
    /// Keep-alive between requests: 5 s.
    Idle(Instant),
    /// A later request: 5 s from its first byte.
    Reading(Instant),
    /// Request complete. `deadline`: 10 s after the last write, none before the response's first
    /// byte (a queued `/login` attempt is bounded by its queue). `next`: the first byte of a
    /// pipelined request, whose 5 s start when this response is done. `queued`: pipelined
    /// requests already complete, each waiting for the response before it to be flushed.
    Responding {
        deadline: Option<Instant>,
        next: Option<Instant>,
        queued: usize,
    },
    /// Upgraded to WebSocket: `authenticate`'s 5 s `auth` deadline takes over.
    Upgraded,
}

/// A request just completed: no deadline before its response's first byte.
fn responding() -> State {
    State::Responding {
        deadline: None,
        next: None,
        queued: 0,
    }
}

pub struct Timers {
    state: State,
}

impl Timers {
    pub fn new(accepted: Instant) -> Self {
        Timers {
            state: State::First(accepted + REQUEST),
        }
    }

    /// When the connection must be closed, if ever.
    pub fn deadline(&self) -> Option<Instant> {
        match self.state {
            State::First(d) | State::Idle(d) | State::Reading(d) => Some(d),
            State::Responding { deadline, .. } => deadline,
            State::Upgraded => None,
        }
    }

    /// Bytes arrived. Only the first byte of a later request starts its 5 s.
    pub fn read(&mut self, now: Instant) {
        match &mut self.state {
            State::Idle(_) => self.state = State::Reading(now + REQUEST),
            State::Responding { next, .. } => *next = next.or(Some(now)),
            _ => {}
        }
    }

    /// The request's headers and body are complete.
    pub fn request_done(&mut self) {
        match &mut self.state {
            // The previous response isn't flushed yet: keep its deadline, and queue this request.
            State::Responding { queued, .. } => *queued += 1,
            State::Upgraded => {}
            _ => self.state = responding(),
        }
    }

    /// The response wrote bytes: 10 s more without progress closes.
    pub fn wrote(&mut self, now: Instant) {
        if let State::Responding { deadline, .. } = &mut self.state {
            *deadline = Some(now + RESPONSE);
        }
    }

    /// The response is complete: the next queued request's response, idle keep-alive, or the
    /// pipelined request's 5 s. Called once per response, in order.
    pub fn response_done(&mut self, now: Instant) {
        self.state = match self.state {
            // The bytes that set `next` may be the queued request's own; a later request's next
            // byte starts its 5 s again.
            State::Responding {
                queued: q @ 1.., ..
            } => State::Responding {
                deadline: None,
                next: None,
                queued: q - 1,
            },
            State::Responding { next: Some(t), .. } => State::Reading(t + REQUEST),
            State::Upgraded => State::Upgraded,
            _ => State::Idle(now + IDLE),
        };
    }

    pub fn upgraded(&mut self) {
        self.state = State::Upgraded;
    }
}

#[cfg(test)]
mod tests;
