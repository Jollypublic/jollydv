use super::*;
use std::net::{Ipv4Addr, Ipv6Addr};

/// Fake clock: a fixed origin plus whole seconds.
fn clock() -> impl Fn(u64) -> Instant {
    let t0 = Instant::now();
    move |s| t0 + Duration::from_secs(s)
}

fn v4(d: u8) -> SourceKey {
    IpAddr::V4(Ipv4Addr::new(192, 0, 2, d)).into()
}

fn v6(net: u16) -> SourceKey {
    IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, net, 0, 0, 0, 1)).into()
}

fn ticket(l: Login) -> Ticket {
    match l {
        Login::Proceed(t) | Login::Delay(t, _) => t,
        Login::Refused { .. } => panic!("refused"),
    }
}

fn fail(rl: &mut SignInRateLimit, user: &str, src: SourceKey, now: Instant) {
    let t = ticket(rl.check_login(user, src, false, now));
    rl.finish(t, Outcome::Failure, now);
}

#[test]
fn source_is_ipv4_address_or_ipv6_slash_64() {
    assert_ne!(v4(1), v4(2));
    let a: SourceKey = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 7, 1, 2, 3, 4)).into();
    let b: SourceKey = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 7, 9, 9, 9, 9)).into();
    assert_eq!(a, b);
    assert_ne!(v6(7), v6(8));
    let mapped: SourceKey = IpAddr::V6(Ipv4Addr::new(192, 0, 2, 1).to_ipv6_mapped()).into();
    assert_eq!(mapped, SourceKey::V4([192, 0, 2, 1]));
}

#[test]
fn per_user_five_failures_a_minute_then_delayed_2s() {
    let (at, mut rl) = (clock(), SignInRateLimit::default());
    for i in 0..4 {
        fail(&mut rl, "alice", v4(i), at(i as u64));
    }
    assert!(matches!(
        rl.check_login("alice", v4(9), false, at(5)),
        Login::Proceed(_)
    ));
    let mut rl = SignInRateLimit::default();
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
    let (at, mut rl) = (clock(), SignInRateLimit::default());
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
    let (at, mut rl) = (clock(), SignInRateLimit::default());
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
    let (at, mut rl) = (clock(), SignInRateLimit::default());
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
    let (at, mut rl) = (clock(), SignInRateLimit::default());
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
    let (at, mut rl) = (clock(), SignInRateLimit::default());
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
    let (at, mut rl) = (clock(), SignInRateLimit::default());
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
    let (at, mut rl) = (clock(), SignInRateLimit::default());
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
    let (at, mut rl) = (clock(), SignInRateLimit::default());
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
    let (at, mut rl) = (clock(), SignInRateLimit::default());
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
    let (at, mut rl) = (clock(), SignInRateLimit::default());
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
    let (at, mut rl) = (clock(), SignInRateLimit::default());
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
fn v6_in(net48: u16, net64: u16) -> SourceKey {
    IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, net48, net64, 0, 0, 0, 1)).into()
}

/// The `n`th address of the benchmarking range (a /15).
fn v4_nth(n: u32) -> SourceKey {
    IpAddr::V4(Ipv4Addr::from(0xc612_0000 + n)).into()
}

/// The `n`th /64 of the /48s from 0x1000, which no other test source uses, 64 to a /48
/// so each gets its own key.
fn v6_64th(n: u16) -> SourceKey {
    v6_in(0x1000 + n / 64, n % 64)
}

const TLS: Conn = Conn::TlsHandshake;

/// Fills the IPv6 /64 tier at `now`, 64 /64s to a /48.
fn fill_v6_64s(rl: &mut SignInRateLimit, now: Instant) {
    for n in 0..1024 {
        rl.check_conn(TLS, v6_64th(n), false, now).unwrap();
    }
}

/// `src` gets exactly `n` handshakes at `now`.
fn handshakes(rl: &mut SignInRateLimit, src: SourceKey, n: usize, now: Instant) {
    for _ in 0..n {
        assert_eq!(rl.check_conn(TLS, src, false, now), Ok(()));
    }
    assert!(rl.check_conn(TLS, src, false, now).is_err());
}

#[test]
fn a_thousand_and_twenty_four_slash_64s_keep_240_handshakes_each() {
    let (at, mut rl) = (clock(), SignInRateLimit::default());
    for n in 0..1024 {
        handshakes(&mut rl, v6_64th(n), 240, at(0));
    }
}

#[test]
fn two_new_slash_64s_of_a_new_slash_48_share_240() {
    let (at, mut rl) = (clock(), SignInRateLimit::default());
    fill_v6_64s(&mut rl, at(0));
    for _ in 0..120 {
        rl.check_conn(TLS, v6_in(1, 0), false, at(0)).unwrap();
    }
    handshakes(&mut rl, v6_in(1, 1), 120, at(0));
    assert!(rl.check_conn(TLS, v6_in(1, 0), false, at(0)).is_err());
}

#[test]
fn past_256_slash_48s_a_new_slash_64_is_never_refused() {
    let (at, mut rl) = (clock(), SignInRateLimit::default());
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
    let (at, mut rl) = (clock(), SignInRateLimit::default());
    fill_v6_64s(&mut rl, at(0));
    for n48 in 1..=300 {
        rl.check_conn(TLS, v6_in(n48, 0), false, at(0)).unwrap();
    }
    handshakes(&mut rl, v4(1), 240, at(0));
    handshakes(&mut rl, v4(2), 240, at(0));
}

#[test]
fn a_source_counted_under_a_slash_48_stays_refused_after_the_prune_frees_slash_64_room() {
    let (at, mut rl) = (clock(), SignInRateLimit::default());
    fill_v6_64s(&mut rl, at(0));
    handshakes(&mut rl, v6_in(1, 0), 240, at(30));
    // The prune drops the 1024 /64s; the /48's window still holds 240 from 30 s.
    assert_eq!(rl.check_conn(TLS, v6_in(1, 0), false, at(61)), Err(29));
    assert_eq!(rl.conns.len(), 1);
}

#[test]
fn after_100_000_sources_no_map_holds_over_2560_keys_and_the_prune_empties_them() {
    let (at, mut rl) = (clock(), SignInRateLimit::default());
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
    let (at, mut rl) = (clock(), SignInRateLimit::default());
    for _ in 0..60 {
        assert_eq!(rl.check_conn(QUIC, v4(1), false, at(0)), Ok(()));
    }
    assert_eq!(rl.check_conn(QUIC, v4(1), false, at(15)), Err(45));
    assert_eq!(rl.check_conn(QUIC, v4(1), false, at(59)), Err(1));
    assert_eq!(rl.check_conn(QUIC, v4(1), false, at(60)), Ok(()));
}

#[test]
fn quic_count_is_separate() {
    let (at, mut rl) = (clock(), SignInRateLimit::default());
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
    let (at, mut rl) = (clock(), SignInRateLimit::default());
    for i in 0..100_000u32 {
        let six = v6_in((i >> 8) as u16, (i & 0xff) as u16);
        for src in [v4_nth(i), six] {
            let _ = rl.check_conn(QUIC, src, false, at(0));
        }
    }
    // Every tier fills, none holds more than its cap, and the other maps hold nothing.
    let map = rl.conns.get(QUIC);
    assert_eq!(map.windows.held(), TIER_CAPS);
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
fn net_counts(rl: &mut SignInRateLimit, kind: Conn) -> (usize, usize) {
    let nets = &rl.conns.get(kind).nets;
    let v4 = nets.keys().filter(|k| matches!(k, Key::V4Net(_))).count();
    (v4, nets.len() - v4)
}

#[test]
fn sixty_four_slash_64s_of_a_slash_48_get_own_keys_and_the_65th_counts_under_the_48s() {
    let (at, mut rl) = (clock(), SignInRateLimit::default());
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
    let (at, mut rl) = (clock(), SignInRateLimit::default());
    fill_v6_64s(&mut rl, at(0));
    assert_eq!(
        rl.conns.get(TLS).windows.held()[Key::V6([0; 8]).tier()],
        1024
    );
    assert_eq!(net_counts(&mut rl, TLS), (0, 16));
    for _ in 0..120 {
        rl.check_conn(TLS, v6_in(1, 0), false, at(0)).unwrap();
    }
    handshakes(&mut rl, v6_in(1, 1), 120, at(0));
}

#[test]
fn sixty_four_addresses_of_a_slash_24_get_own_keys_and_the_65th_counts_under_the_24s() {
    let (at, mut rl) = (clock(), SignInRateLimit::default());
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
    let (at, mut rl) = (clock(), SignInRateLimit::default());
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
    let (at, mut rl) = (clock(), SignInRateLimit::default());
    for n in 0..=64 {
        rl.check_conn(TLS, v6_in(1, n), false, at(0)).unwrap();
    }
    // The prune at 61 s drops the 64 /64s and the /48's key.
    handshakes(&mut rl, v6_in(1, 65), 240, at(61));
    handshakes(&mut rl, v6_in(1, 66), 240, at(61));
}

#[test]
fn with_one_source_per_network_the_counts_reach_1024_per_family_and_the_prune_empties_them() {
    let (at, mut rl) = (clock(), SignInRateLimit::default());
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
fn fill_names(rl: &mut SignInRateLimit, n: u16, now: Instant) {
    for i in 0..n {
        let t = ticket(rl.check_login(&format!("f{i}"), v6_64th(i), false, now));
        rl.finish(t, Outcome::Success, now);
    }
}

fn own_key(rl: &SignInRateLimit, name: &str) -> bool {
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
    let (at, mut rl) = (clock(), SignInRateLimit::default());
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
    let (at, mut rl) = (clock(), SignInRateLimit::default());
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
    let (at, mut rl) = (clock(), SignInRateLimit::default());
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
    let (at, mut rl) = (clock(), SignInRateLimit::default());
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
    let (at, mut rl) = (clock(), SignInRateLimit::default());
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
fn v6_nth48(n: u32) -> SourceKey {
    IpAddr::V6(Ipv6Addr::from((0x3fff_u128 << 112) | (u128::from(n) << 80))).into()
}

#[test]
fn after_100_000_failing_names_the_user_map_holds_1280_keys_and_the_prune_empties_it() {
    let (at, mut rl) = (clock(), SignInRateLimit::default());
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
fn failures(rl: &mut SignInRateLimit, user: &str, n: u8, now: Instant) {
    for i in 0..n {
        let src = IpAddr::V4(Ipv4Addr::new(198, 51, 100, i)).into();
        fail(rl, user, src, now);
    }
}

#[test]
fn from_ten_failures_the_delay_doubles_to_30s_whatever_the_minute_holds() {
    let (at, mut rl) = (clock(), SignInRateLimit::default());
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
    let (at, mut rl) = (clock(), SignInRateLimit::default());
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
    let (at, mut rl) = (clock(), SignInRateLimit::default());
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
    let (at, mut rl) = (clock(), SignInRateLimit::default());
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
    let (at, mut rl) = (clock(), SignInRateLimit::default());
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

// The maps' bounds (protocol §3 step 1, "Bounds"), by their numbers, through the limiter's own calls alone.

/// Source `own` of network `net`: an IPv4 address of a /24 in the private range 10/8, or with `six` a /64 of a /48
/// of 2001:db8::/32.
fn of_net(six: bool, net: u16, own: u8) -> SourceKey {
    match six {
        false => IpAddr::V4(Ipv4Addr::from(
            0x0a00_0000 | u32::from(net) << 8 | u32::from(own),
        )),
        true => IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, net, own.into(), 0, 0, 0, 1)),
    }
    .into()
}

/// One count against `src` in the sign-in attempts' map (`kind` `None`) or a connection kind's; whether it passed.
fn counted(rl: &mut SignInRateLimit, kind: Option<Conn>, src: SourceKey, now: Instant) -> bool {
    match kind {
        Some(kind) => rl.check_conn(kind, src, false, now).is_ok(),
        None => match rl.check_login("u", src, false, now) {
            Login::Proceed(t) => {
                rl.finish(t, Outcome::Success, now);
                true
            }
            Login::Refused { .. } => false,
            l @ Login::Delay(..) => panic!("{l:?}"),
        },
    }
}

/// `src` gets exactly `n` counts at `now`, and the next is refused.
fn exactly(rl: &mut SignInRateLimit, kind: Option<Conn>, src: SourceKey, n: usize, now: Instant) {
    for i in 0..n {
        assert!(counted(rl, kind, src, now), "{src:?} {i}");
    }
    assert!(!counted(rl, kind, src, now), "{src:?} {n}");
}

/// Each per-source map, in each family: 1024 own keys, then 256 network keys, then no count at all, and no key
/// leaves before its minute has run out.
#[test]
fn each_source_map_holds_1024_own_keys_then_256_network_keys() {
    for (kind, cap) in [(None, 30), (Some(Conn::WsUpgrade), 60)] {
        for six in [false, true] {
            let (at, mut rl) = (clock(), SignInRateLimit::default());
            let rl = &mut rl;
            for net in 0..1023 {
                assert!(counted(rl, kind, of_net(six, net, 0), at(0)));
            }
            // The 1024th own key: its count is its own.
            exactly(rl, kind, of_net(six, 1023, 0), cap, at(0));
            // The own keys are spent: two sources of a new network share its key.
            for _ in 0..cap / 2 {
                assert!(counted(rl, kind, of_net(six, 2000, 0), at(0)));
            }
            exactly(rl, kind, of_net(six, 2000, 1), cap - cap / 2, at(0));
            // The 1024th's neighbour counts under their network's key, not under the 1024th's own.
            exactly(rl, kind, of_net(six, 1023, 1), cap, at(0));
            for net in 3000..3253 {
                assert!(counted(rl, kind, of_net(six, net, 0), at(0)));
            }
            // The 256th network key.
            exactly(rl, kind, of_net(six, 3253, 0), cap, at(0));
            // Past it a new network's source isn't counted, and no key was evicted for it.
            for _ in 0..1000 {
                assert!(counted(rl, kind, of_net(six, 4000, 0), at(0)));
            }
            assert!(!counted(rl, kind, of_net(six, 1023, 0), at(59)));
            // Its minute run out, every key leaves: the new network's source is counted again.
            exactly(rl, kind, of_net(six, 4000, 0), cap, at(60));
        }
    }
}

/// The per-user map holds 1024 names; the 1025th counts under its bucket, which the names past the bound share, and
/// a name in a spent bucket is delayed, never refused.
#[test]
fn the_user_map_holds_1024_names_then_names_share_buckets() {
    let (at, mut rl) = (clock(), SignInRateLimit::default());
    fill_names(&mut rl, 1023, at(0));
    let t = ticket(rl.check_login("held", v4(1), false, at(0)));
    rl.finish(t, Outcome::Success, at(0));
    fail(&mut rl, "past", v4(2), at(0));
    // Forty failures a bucket, on average: every bucket is past the per-user rule's five.
    for i in 0..10_240 {
        fail(&mut rl, &format!("n{i}"), v6_nth48(i), at(1));
    }
    // From a trusted source, which the global rule doesn't delay.
    assert!(matches!(
        rl.check_login("held", v4(3), true, at(1)),
        Login::Proceed(_)
    ));
    assert!(matches!(
        rl.check_login("past", v4(4), true, at(1)),
        Login::Delay(..)
    ));
}
