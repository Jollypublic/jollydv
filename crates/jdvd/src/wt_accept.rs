//! The admission decision for a QUIC (WebTransport) attempt: a Retry until the address is
//! validated, then the per-source rate, then a slot of the connection pool. No
//! I/O, no locking and no clock: the caller holds the limiter and the pool, and passes `now`.
//!
//! The order is the TCP accept loop's: the per-source rate first, then the shared pool, so a
//! source over its rate takes no slot and evicts nobody. The caller says whether the source is
//! trusted, which both steps take as the TCP loop's do.

use std::net::IpAddr;
use std::time::Instant;

use crate::connection_limits::{Admit, ConnectionLimits};
use crate::server::Refused;
use crate::sign_in_rate_limit::{Conn, SignInRateLimit};

#[derive(Debug, PartialEq, Eq)]
pub enum Decision {
    /// The address isn't validated yet: send a Retry, count nothing.
    Retry,
    /// Refuse the attempt.
    Refuse(Refused),
    /// Admitted as `id`; the caller must close the `evicted` connection.
    Admit { id: u64, evicted: Option<u64> },
}

pub fn decide(
    validated: bool,
    src: IpAddr,
    trusted: bool,
    limiter: &mut SignInRateLimit,
    limits: &mut ConnectionLimits,
    now: Instant,
) -> Decision {
    if !validated {
        return Decision::Retry;
    }
    if limiter
        .check_conn(Conn::QuicHandshake, src.into(), trusted, now)
        .is_err()
    {
        return Decision::Refuse(Refused::Rate);
    }
    match limits.admit(src.into(), trusted) {
        Admit::Accepted { id, evicted } => Decision::Admit { id, evicted },
        Admit::Refused => Decision::Refuse(Refused::Slots),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::trusted_source::Trusted;
    use std::net::Ipv4Addr;

    /// The `n`th address of the benchmarking range, never a real one.
    fn ip(n: u32) -> IpAddr {
        IpAddr::V4(Ipv4Addr::from(0xc612_0000 + n))
    }

    fn admitted(d: Decision) -> (u64, Option<u64>) {
        match d {
            Decision::Admit { id, evicted } => (id, evicted),
            d => panic!("{d:?}, not admitted"),
        }
    }

    /// A connection admitted as the TCP accept loop admits it: its rate, then a slot.
    fn tcp(rl: &mut SignInRateLimit, l: &mut ConnectionLimits, src: IpAddr, now: Instant) -> u64 {
        rl.check_conn(Conn::TlsHandshake, src.into(), false, now)
            .unwrap();
        match l.admit(src.into(), false) {
            Admit::Accepted { id, .. } => id,
            Admit::Refused => panic!("refused"),
        }
    }

    #[test]
    fn unvalidated_touches_nothing() {
        let (now, mut rl, mut l) = (
            Instant::now(),
            SignInRateLimit::default(),
            ConnectionLimits::default(),
        );
        for _ in 0..1000 {
            assert_eq!(
                decide(false, ip(1), false, &mut rl, &mut l, now),
                Decision::Retry
            );
            // From a trusted address too: a Retry only.
            assert_eq!(
                decide(false, ip(1), true, &mut rl, &mut l, now),
                Decision::Retry
            );
        }
        assert_eq!(l.count(), 0);
        for _ in 0..60 {
            assert_eq!(
                rl.check_conn(Conn::QuicHandshake, ip(1).into(), false, now),
                Ok(())
            );
        }
        assert!(
            rl.check_conn(Conn::QuicHandshake, ip(1).into(), false, now)
                .is_err()
        );
    }

    #[test]
    fn over_rate_takes_no_slot() {
        let (now, mut rl, mut l) = (
            Instant::now(),
            SignInRateLimit::default(),
            ConnectionLimits::default(),
        );
        // 63 slots held by sources 100..=162; then source 1 takes the 64th.
        for n in 100..163 {
            tcp(&mut rl, &mut l, ip(n), now);
        }
        let first = admitted(decide(true, ip(1), false, &mut rl, &mut l, now)).0;
        assert_eq!(l.count(), 64);
        // Source 2 has used its 60 QUIC handshakes this minute, without taking a slot.
        for _ in 0..60 {
            rl.check_conn(Conn::QuicHandshake, ip(2).into(), false, now)
                .unwrap();
        }
        for _ in 0..10 {
            assert_eq!(
                decide(true, ip(2), false, &mut rl, &mut l, now),
                Decision::Refuse(Refused::Rate)
            );
        }
        assert_eq!(l.count(), 64);
        // Nobody was evicted: a newcomer still evicts the oldest holder, source 100's first.
        assert_eq!(
            admitted(decide(true, ip(3), false, &mut rl, &mut l, now)),
            (first + 1, Some(0))
        );
    }

    #[test]
    fn pool_is_shared_with_tcp() {
        let (now, mut rl, mut l) = (
            Instant::now(),
            SignInRateLimit::default(),
            ConnectionLimits::default(),
        );
        // Source 1 holds 8, sources 2..=57 one each: 64 slots, all taken by the TCP loop.
        let oldest = tcp(&mut rl, &mut l, ip(1), now);
        for _ in 1..8 {
            tcp(&mut rl, &mut l, ip(1), now);
        }
        for n in 2..=57 {
            tcp(&mut rl, &mut l, ip(n), now);
        }
        assert_eq!(l.count(), 64);
        // A QUIC attempt from a new source evicts the largest holder's oldest.
        let (_, evicted) = admitted(decide(true, ip(99), false, &mut rl, &mut l, now));
        assert_eq!(evicted, Some(oldest));
        assert_eq!(l.count(), 64);
        // Source 1, still the largest holder (7), is refused.
        assert_eq!(
            decide(true, ip(1), false, &mut rl, &mut l, now),
            Decision::Refuse(Refused::Slots)
        );
        assert_eq!(l.count(), 64);
    }

    #[test]
    fn eight_per_source_across_both() {
        let (now, mut rl, mut l) = (
            Instant::now(),
            SignInRateLimit::default(),
            ConnectionLimits::default(),
        );
        for _ in 0..4 {
            tcp(&mut rl, &mut l, ip(1), now);
            admitted(decide(true, ip(1), false, &mut rl, &mut l, now));
        }
        assert_eq!(l.count(), 8);
        assert_eq!(
            decide(true, ip(1), false, &mut rl, &mut l, now),
            Decision::Refuse(Refused::Slots)
        );
        assert_eq!(l.admit(ip(1).into(), false), Admit::Refused);
        admitted(decide(true, ip(2), false, &mut rl, &mut l, now));
    }

    /// A trusted source passes the QUIC handshake rate where another is refused, and holds a ninth
    /// unauthenticated connection.
    #[test]
    fn a_trusted_source_skips_the_rate_and_holds_more() {
        let range = format!("{}/24", Ipv4Addr::from(0xc612_0000u32));
        let trusted = Trusted::parse([range]).unwrap();
        let (now, mut rl, mut l) = (
            Instant::now(),
            SignInRateLimit::default(),
            ConnectionLimits::new(&trusted),
        );
        let quic = |src: u32, rl: &mut SignInRateLimit, l: &mut ConnectionLimits| {
            decide(true, ip(src), trusted.contains(ip(src)), rl, l, now)
        };
        assert!(trusted.contains(ip(1)) && !trusted.contains(ip(0x100)));
        // 60 attempts each in a minute: the other source holds 8 and is refused the rest for slots.
        for _ in 0..60 {
            let _ = quic(0x100, &mut rl, &mut l);
            admitted(quic(1, &mut rl, &mut l));
        }
        assert_eq!(
            quic(0x100, &mut rl, &mut l),
            Decision::Refuse(Refused::Rate)
        );
        // The trusted source's 61st passes the rate, and it holds 61 unauthenticated connections.
        admitted(quic(1, &mut rl, &mut l));
        assert_eq!(l.count(), 8 + 61);
    }

    /// `Conn::QuicHandshake` carries no `expect(dead_code)`: `decide` makes the variant live, so
    /// such an expectation is unfulfilled and clippy's `-D warnings` fails.
    #[test]
    fn ratelimit_expects_no_dead_code() {
        let src = include_str!("sign_in_rate_limit.rs");
        assert!(!src.contains("expect(dead_code"));
    }
}
