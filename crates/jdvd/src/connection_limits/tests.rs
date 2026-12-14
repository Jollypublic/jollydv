use super::*;
use std::net::{Ipv4Addr, Ipv6Addr};

// Synthetic sources from small numbers, never a real address.
fn src(n: u32) -> SourceNet {
    SourceNet::from(IpAddr::V4(Ipv4Addr::from(n)))
}
fn v6(a: u16, b: u16, c: u16, d: u16) -> SourceNet {
    SourceNet::from(IpAddr::V6(Ipv6Addr::new(a, b, c, d, 0, 0, 0, 1)))
}
fn at(t0: Instant, s: u64) -> Instant {
    t0 + Duration::from_secs(s)
}
fn id(a: Admit) -> u64 {
    match a {
        Admit::Accepted { id, .. } => id,
        Admit::Refused => panic!("refused"),
    }
}
/// Eight sources holding eight each, oldest first as (source, id).
fn full() -> (ConnectionLimits, Vec<(u32, u64)>) {
    let mut l = ConnectionLimits::default();
    let mut ids = vec![];
    for s in 1..=8 {
        for _ in 0..8 {
            ids.push((s, id(l.admit(src(s), false))));
        }
    }
    (l, ids)
}

#[test]
fn per_source_cap_is_eight() {
    let mut l = ConnectionLimits::default();
    for _ in 0..8 {
        id(l.admit(src(1), false));
    }
    assert_eq!(l.admit(src(1), false), Admit::Refused);
    id(l.admit(src(2), false));
    assert_eq!(l.count(), 9);
}

#[test]
fn ipv6_counts_per_48_and_mapped_ipv4_as_ipv4() {
    assert_eq!(v6(1, 2, 3, 4), v6(1, 2, 3, 0xffff));
    assert_ne!(v6(1, 2, 3, 4), v6(1, 2, 4, 4));
    let mapped = Ipv4Addr::from(7u32).to_ipv6_mapped();
    assert_eq!(SourceNet::from(IpAddr::V6(mapped)), src(7));
    let mut l = ConnectionLimits::default();
    for d in 0..8 {
        id(l.admit(v6(1, 2, 3, d), false));
    }
    assert_eq!(l.admit(v6(1, 2, 3, 99), false), Admit::Refused);
}

#[test]
fn total_cap_is_64_and_evicts_the_largest_holders_oldest() {
    let (mut l, ids) = full();
    assert_eq!(l.count(), 64);
    // A tie at 8: a newcomer holding none evicts the oldest connection of all.
    let a = l.admit(src(9), false);
    assert_eq!(
        a,
        Admit::Accepted {
            id: 64,
            evicted: Some(ids[0].1)
        }
    );
    // Source 1 now holds 7; sources 2..=8 hold 8, so source 2's oldest goes next.
    let a = l.admit(src(9), false);
    assert_eq!(
        a,
        Admit::Accepted {
            id: 65,
            evicted: Some(ids[8].1)
        }
    );
    assert_eq!(l.count(), 64);
    // One largest holder: source 5 holds two, everyone else one; it loses its oldest (id 4).
    let mut l = ConnectionLimits::default();
    for s in 1..=32 {
        id(l.admit(src(s), false));
    }
    let second5 = id(l.admit(src(5), false));
    for s in 33..=63 {
        id(l.admit(src(s), false));
    }
    assert_eq!(l.count(), 64);
    assert_eq!(
        l.admit(src(100), false),
        Admit::Accepted {
            id: 64,
            evicted: Some(4)
        }
    );
    // Now all hold one: the next newcomer evicts the oldest of all (id 0), not source 5's.
    assert_eq!(
        l.admit(src(101), false),
        Admit::Accepted {
            id: 65,
            evicted: Some(0)
        }
    );
    assert!(l.conns.iter().any(|c| c.0 == second5));
}

#[test]
fn a_full_cap_refuses_a_source_as_large_as_the_largest() {
    let mut l = ConnectionLimits::default();
    for s in 1..=32 {
        id(l.admit(src(s), false));
        id(l.admit(src(s), false));
    }
    id(l.admit(src(33), false));
    id(l.admit(src(33), false));
    assert_eq!(l.count(), 64);
    assert_eq!(l.admit(src(33), false), Admit::Refused);
    assert_eq!(l.count(), 64);
}

/// A table built with a trusted set that isn't empty.
fn wide() -> ConnectionLimits {
    let range = format!("{}/24", Ipv4Addr::new(192, 0, 2, 0));
    ConnectionLimits::new(&Trusted::parse([range]).unwrap())
}
fn evicted(a: Admit) -> Option<u64> {
    match a {
        Admit::Accepted { evicted, .. } => evicted,
        Admit::Refused => panic!("refused"),
    }
}
fn holds(l: &ConnectionLimits, ids: &[u64]) -> bool {
    ids.iter().all(|i| l.conns.iter().any(|c| c.0 == *i))
}

#[test]
fn a_trusted_source_holds_64_and_another_8() {
    let mut l = wide();
    for _ in 0..64 {
        id(l.admit(src(1), true));
    }
    assert_eq!(l.admit(src(1), true), Admit::Refused);
    for _ in 0..8 {
        id(l.admit(src(2), false));
    }
    assert_eq!(l.admit(src(2), false), Admit::Refused);
    assert_eq!(l.count(), 72);
}

#[test]
fn the_table_holds_256_with_a_trusted_set_and_64_without() {
    let mut l = ConnectionLimits::new(&Trusted::default());
    for s in 1..=64 {
        assert_eq!(evicted(l.admit(src(s), false)), None);
    }
    assert_eq!(evicted(l.admit(src(65), false)), Some(0));
    let mut l = wide();
    for s in 1..=256 {
        assert_eq!(evicted(l.admit(src(s), false)), None);
    }
    assert_eq!(evicted(l.admit(src(257), false)), Some(0));
    assert_eq!(l.count(), 256);
}

#[test]
fn a_trusted_arrival_evicts_the_largest_untrusted_holders_oldest_whatever_the_counts() {
    // Untrusted singles fill the table: the oldest of all goes.
    let mut l = wide();
    for s in 1..=256 {
        id(l.admit(src(s), false));
    }
    assert_eq!(evicted(l.admit(src(1000), true)), Some(0));
    // One untrusted source holds two: it loses its oldest, though the arrival holds more.
    let mut l = wide();
    let mut mine = vec![];
    for _ in 0..63 {
        mine.push(id(l.admit(src(1000), true)));
    }
    let first5 = id(l.admit(src(5), false));
    for s in 6..=196 {
        id(l.admit(src(s), false));
    }
    id(l.admit(src(5), false));
    assert_eq!(l.count(), 256);
    assert_eq!(evicted(l.admit(src(1000), true)), Some(first5));
    assert!(holds(&l, &mine));
    // At its cap of 64 it is refused.
    assert_eq!(l.admit(src(1000), true), Admit::Refused);
}

#[test]
fn no_arrival_evicts_a_trusted_connection() {
    let mut l = wide();
    let mut trusted = vec![];
    for s in 1..=3 {
        for _ in 0..64 {
            trusted.push(id(l.admit(src(s), true)));
        }
    }
    for s in 10..=73 {
        id(l.admit(src(s), false));
    }
    assert_eq!(l.count(), 256);
    for k in 0..300 {
        let a = match k % 3 {
            0 => l.admit(src(4 + k % 2), true),
            1 => l.admit(src(1000 + k), false),
            _ => l.admit(src(2000), false),
        };
        if let Admit::Accepted {
            evicted: Some(e), ..
        } = a
        {
            assert!(!trusted.contains(&e), "arrival {k} evicted trusted {e}");
        }
    }
    assert!(holds(&l, &trusted));
}

#[test]
fn a_table_full_of_trusted_holders_refuses_every_arrival() {
    let mut l = wide();
    for s in 1..=4 {
        for _ in 0..64 {
            id(l.admit(src(s), true));
        }
    }
    assert_eq!(l.admit(src(9), false), Admit::Refused);
    assert_eq!(l.admit(src(10), true), Admit::Refused);
    assert_eq!(l.count(), 256);
}

#[test]
fn a_48s_trusted_and_untrusted_connections_are_counted_apart() {
    // Trusted from one /64 of the /48, untrusted from another.
    let (inside, outside) = (v6(0x2001, 0xdb8, 0, 1), v6(0x2001, 0xdb8, 0, 2));
    assert_eq!(inside, outside, "one /48, one source");
    let mut l = wide();
    let trusted: Vec<u64> = (0..64).map(|_| id(l.admit(inside, true))).collect();
    assert_eq!(l.admit(inside, true), Admit::Refused);
    let untrusted: Vec<u64> = (0..8).map(|_| id(l.admit(outside, false))).collect();
    assert_eq!(l.admit(outside, false), Admit::Refused);
    for s in 1..=184 {
        id(l.admit(src(s), false));
    }
    assert_eq!(l.count(), 256);
    // Its 64 trusted don't count towards its size as a holder: its 8 untrusted do.
    assert_eq!(evicted(l.admit(src(1000), true)), Some(untrusted[0]));
    assert_eq!(evicted(l.admit(src(1001), false)), Some(untrusted[1]));
    assert!(holds(&l, &trusted));
}

#[test]
fn a_sources_trusted_connections_dont_make_it_a_large_holder() {
    let (inside, outside) = (v6(0x2001, 0xdb8, 0, 1), v6(0x2001, 0xdb8, 0, 2));
    let mut l = wide();
    for _ in 0..64 {
        id(l.admit(inside, true));
    }
    let lone = id(l.admit(outside, false));
    let first1 = id(l.admit(src(1), false));
    id(l.admit(src(1), false));
    for s in 2..=190 {
        id(l.admit(src(s), false));
    }
    assert_eq!(l.count(), 256);
    // The /48 holds 65 in all but 1 untrusted: source 1, with 2, is the largest holder.
    assert_eq!(evicted(l.admit(src(1000), true)), Some(first1));
    assert!(holds(&l, &[lone]));
}

#[test]
fn a_source_is_near_its_cap_from_half_of_it() {
    let mut l = wide();
    for _ in 0..3 {
        id(l.admit(src(1), false));
    }
    assert!(!l.near_cap(src(1), false));
    id(l.admit(src(1), false));
    assert!(l.near_cap(src(1), false));
    // Its trusted connections are counted apart, against 64.
    for _ in 0..31 {
        id(l.admit(src(1), true));
    }
    assert!(!l.near_cap(src(1), true));
    id(l.admit(src(1), true));
    assert!(l.near_cap(src(1), true));
    assert!(!l.near_cap(src(2), false));
}

#[tokio::test(start_paused = true)]
async fn slot_is_released_on_the_authenticated_signal() {
    let limits = Arc::new(Mutex::new(ConnectionLimits::default()));
    let mut held = vec![];
    for _ in 0..2 {
        let c = id(lock(&limits).admit(src(1), false));
        let (tx, rx) = oneshot::channel();
        held.push((tokio::spawn(release_on(limits.clone(), c, rx)), tx));
    }
    tokio::time::sleep(Duration::from_secs(60)).await;
    assert_eq!(lock(&limits).count(), 2, "held until authenticated");
    let (task, tx) = held.remove(0);
    tx.send(()).unwrap();
    task.await.unwrap();
    assert_eq!(lock(&limits).count(), 1);
    // A connection that ends without authenticating drops its sender: the slot goes too.
    let (task, tx) = held.remove(0);
    drop(tx);
    task.await.unwrap();
    assert_eq!(lock(&limits).count(), 0);
}

#[test]
fn first_request_must_finish_within_5_s_of_accept() {
    let t0 = Instant::now();
    let mut t = Timers::new(t0);
    t.read(at(t0, 1));
    t.read(at(t0, 4));
    assert_eq!(t.deadline(), Some(at(t0, 5)));
}

#[test]
fn later_request_must_finish_within_5_s_of_its_first_byte() {
    let t0 = Instant::now();
    let mut t = Timers::new(t0);
    t.request_done();
    t.wrote(at(t0, 1));
    t.response_done(at(t0, 2));
    t.read(at(t0, 4));
    assert_eq!(t.deadline(), Some(at(t0, 9)));
    t.read(at(t0, 8));
    assert_eq!(t.deadline(), Some(at(t0, 9)));
    // A request pipelined behind a response: its 5 s run from its first byte, not from idle.
    t.request_done();
    t.read(at(t0, 9));
    t.wrote(at(t0, 10));
    t.response_done(at(t0, 11));
    assert_eq!(t.deadline(), Some(at(t0, 14)));
}

#[test]
fn idle_keep_alive_closes_after_5_s() {
    let t0 = Instant::now();
    let mut t = Timers::new(t0);
    t.request_done();
    t.wrote(t0);
    t.response_done(at(t0, 3));
    assert_eq!(t.deadline(), Some(at(t0, 8)));
}

#[test]
fn response_without_progress_for_10_s_after_its_first_byte_closes() {
    let t0 = Instant::now();
    let mut t = Timers::new(t0);
    t.request_done();
    t.wrote(at(t0, 20));
    assert_eq!(t.deadline(), Some(at(t0, 30)));
    t.wrote(at(t0, 28));
    assert_eq!(t.deadline(), Some(at(t0, 38)));
}

/// A `/sign-in` attempt queued behind other sources
/// writes nothing for over 10 s; the timer must not close it before its first byte.
#[test]
fn queued_response_has_no_deadline_before_its_first_byte() {
    let t0 = Instant::now();
    let mut t = Timers::new(t0);
    t.request_done();
    assert_eq!(t.deadline(), None);
    t.read(at(t0, 2)); // pipelined bytes don't start a deadline either
    assert_eq!(t.deadline(), None);
}

/// A pipelined request reaching the service while the previous
/// response is still unflushed must not wipe that response's progress deadline.
#[test]
fn pipelined_request_keeps_the_unflushed_responses_deadline() {
    let t0 = Instant::now();
    let mut t = Timers::new(t0);
    t.request_done();
    t.wrote(t0);
    t.read(at(t0, 1));
    t.request_done(); // the next request, before the first response's flush
    assert_eq!(t.deadline(), Some(at(t0, 10)));
}

/// The request that waited behind an unflushed response is responding once that response is
/// done, not on the 5 s of an idle or reading connection.
#[test]
fn a_queued_request_is_responding_after_the_previous_response_is_done() {
    let t0 = Instant::now();
    let mut t = Timers::new(t0);
    t.request_done();
    t.wrote(t0);
    t.read(at(t0, 1));
    t.request_done(); // queued behind the unflushed response
    t.response_done(at(t0, 2));
    assert_eq!(t.deadline(), None); // none before its first byte: a queued `/sign-in`
    t.wrote(at(t0, 30));
    assert_eq!(t.deadline(), Some(at(t0, 40))); // its writes extend it: a download
    t.response_done(at(t0, 31));
    assert_eq!(t.deadline(), Some(at(t0, 36)));
}

/// With two requests queued, each response done moves on to the next one.
#[test]
fn two_queued_requests_are_answered_in_turn() {
    let t0 = Instant::now();
    let mut t = Timers::new(t0);
    t.request_done();
    t.wrote(t0);
    t.request_done();
    t.request_done();
    t.response_done(at(t0, 1));
    assert_eq!(t.deadline(), None);
    t.wrote(at(t0, 2));
    assert_eq!(t.deadline(), Some(at(t0, 12)));
    t.response_done(at(t0, 3));
    assert_eq!(t.deadline(), None, "the third response hasn't started");
    t.wrote(at(t0, 4));
    t.read(at(t0, 4)); // a fourth request's first byte
    assert_eq!(t.deadline(), Some(at(t0, 14)));
    t.response_done(at(t0, 5));
    assert_eq!(t.deadline(), Some(at(t0, 9)));
    // One flush can end several bodies: the responses are done back to back.
    t.request_done();
    t.wrote(at(t0, 6));
    t.request_done();
    t.response_done(at(t0, 7));
    t.response_done(at(t0, 7));
    assert_eq!(t.deadline(), Some(at(t0, 12)));
}

#[test]
fn upgrade_hands_the_deadline_to_auth() {
    let t0 = Instant::now();
    let mut t = Timers::new(t0);
    t.request_done();
    t.wrote(t0);
    t.upgraded();
    assert_eq!(t.deadline(), None);
}
