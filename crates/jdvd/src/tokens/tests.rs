use super::*;

const MIN: Duration = Duration::from_secs(60);

fn opened(o: Open) -> bool {
    matches!(o, Open::Opened(..))
}

/// Connections counted for `user` (tombstones included).
fn count(s: &Tokens, user: &str) -> usize {
    s.0.iter().filter(|e| e.user == user).map(|e| e.open).sum()
}

#[test]
fn stores_only_the_hash() {
    let t0 = Instant::now();
    let mut s = Tokens::default();
    let tok = s.issue("u", 1000, t0).unwrap();
    assert_ne!(s.0[0].hash, tok);
    assert_eq!(s.0[0].hash, hash(&tok));
    assert_eq!(s.open(&[0; 32], t0), Open::Unknown);
}

/// A Windows check's token keeps the account's SID and locality; PAM's has none.
#[test]
fn the_record_keeps_the_windows_account() {
    let t0 = Instant::now();
    let mut s = Tokens::default();
    let win = WinAccount {
        sid: vec![1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0],
        local: Some(true),
    };
    let tok = s.issue_for("alice", 1000, Some(win.clone()), t0).unwrap();
    let idle = s.issue_for("carol", 1000, Some(win.clone()), t0).unwrap();
    let pam = s.issue("bob", 1000, t0).unwrap();
    assert_eq!(s.account(&tok, t0), Some(win));
    assert_eq!(s.open(&tok, t0), Open::Opened("alice".into(), 1000));
    assert_eq!(s.account(&pam, t0), None);
    assert_eq!(s.account(&[0; 32], t0), None);
    s.revoke(&tok);
    assert_eq!(s.account(&tok, t0), None, "a revoked token has no record");
    assert_eq!(s.account(&idle, t0 + MIN * 30), None, "nor an expired one");
}

#[test]
fn expires_30_min_after_issue_when_never_used() {
    let t0 = Instant::now();
    let mut s = Tokens::default();
    let tok = s.issue("u", 1000, t0).unwrap();
    assert_eq!(s.open(&tok, t0 + MIN * 29), Open::Opened("u".into(), 1000));
    let tok = s.issue("u", 1000, t0).unwrap();
    assert_eq!(s.open(&tok, t0 + MIN * 30), Open::Unknown);
}

#[test]
fn slides_from_the_last_close() {
    let t0 = Instant::now();
    let mut s = Tokens::default();
    let tok = s.issue("u", 1000, t0).unwrap();
    assert!(opened(s.open(&tok, t0)));
    // Attached connections never idle out.
    let t = t0 + MIN * 180;
    assert!(opened(s.open(&tok, t)));
    s.close(&tok, t + MIN);
    s.close(&tok, t + MIN * 40);
    assert!(s.find(&tok, t + MIN * 69).is_some());
    assert!(s.find(&tok, t + MIN * 70).is_none());
}

#[test]
fn absolute_cap_beats_sliding() {
    let t0 = Instant::now();
    let mut s = Tokens::default();
    let tok = s.issue("u", 1000, t0).unwrap();
    assert!(opened(s.open(&tok, t0)));
    assert!(opened(s.open(&tok, t0 + MAX_AGE - MIN)));
    assert_eq!(s.open(&tok, t0 + MAX_AGE), Open::Unknown);
}

#[test]
fn remaining_is_12h_minus_age() {
    let t0 = Instant::now();
    let mut s = Tokens::default();
    let tok = s.issue("u", 1000, t0).unwrap();
    assert_eq!(s.remaining(&tok, t0), Some(MAX_AGE));
    assert!(opened(s.open(&tok, t0)));
    assert_eq!(s.remaining(&tok, t0 + MIN * 5), Some(MAX_AGE - MIN * 5));
    assert_eq!(s.remaining(&[0; 32], t0), None);
}

#[test]
fn revoke_stops_the_token() {
    let t0 = Instant::now();
    let mut s = Tokens::default();
    let tok = s.issue("u", 1000, t0).unwrap();
    let other = s.issue("v", 1000, t0).unwrap();
    s.revoke(&tok);
    assert_eq!(s.open(&tok, t0), Open::Unknown);
    assert_eq!(s.open(&other, t0), Open::Opened("v".into(), 1000));
}

/// A revoke signals that token's receivers only, and a revoked token gives no receiver.
#[test]
fn revoke_signals_only_that_tokens_receivers() {
    let t0 = Instant::now();
    let mut s = Tokens::default();
    let tok = s.issue("u", 1000, t0).unwrap();
    let other = s.issue("u", 1000, t0).unwrap();
    assert!(opened(s.open(&tok, t0)));
    let (mut a, b) = (s.watch(&tok, t0).unwrap(), s.watch(&other, t0).unwrap());
    assert!(!*a.borrow_and_update() && !*b.borrow());
    s.revoke(&tok);
    assert!(a.has_changed().unwrap() && *a.borrow());
    assert!(!b.has_changed().unwrap() && !*b.borrow());
    assert!(s.watch(&tok, t0).is_none(), "a revoked token gives none");
    assert!(s.watch(&[0; 32], t0).is_none());
}

/// Each hash-keyed call acts as its token-keyed one.
#[test]
fn hash_keyed_calls_act_as_the_token_keyed_ones() {
    let t0 = Instant::now();
    let mut s = Tokens::default();
    let tok = s.issue("u", 1000, t0).unwrap();
    let h = hash(&tok);
    assert_eq!(s.open_hash(&h, t0), Open::Opened("u".into(), 1000));
    assert_eq!(s.open(&tok, t0), Open::Opened("u".into(), 1000));
    assert_eq!(count(&s, "u"), 2);
    let t = t0 + MIN;
    assert_eq!(s.remaining_hash(&h, t), Some(MAX_AGE - MIN));
    assert_eq!(s.remaining_hash(&h, t), s.remaining(&tok, t));
    let (mut a, mut b) = (s.watch_hash(&h, t).unwrap(), s.watch(&tok, t).unwrap());
    assert!(!*a.borrow_and_update() && !*b.borrow_and_update());
    s.close_hash(&h, t);
    assert_eq!(count(&s, "u"), 1);
    s.close(&tok, t);
    assert_eq!(count(&s, "u"), 0);
    // Both closes restart the idle window from `t`.
    assert!(s.live_hash(&h, t + MIN * 29));
    assert_eq!(s.open_hash(&h, t + MIN * 30), Open::Unknown);
    let tok = s.issue("u", 1000, t0).unwrap();
    let h = hash(&tok);
    assert!(
        opened(s.open_hash(&h, t0)),
        "an open connection keeps the senders"
    );
    let (mut a, mut b) = (s.watch_hash(&h, t0).unwrap(), s.watch(&tok, t0).unwrap());
    assert!(!*a.borrow_and_update() && !*b.borrow_and_update());
    s.revoke_hash(&h);
    assert!(a.has_changed().unwrap() && *a.borrow());
    assert!(b.has_changed().unwrap() && *b.borrow());
    assert_eq!(s.open_hash(&h, t0), Open::Unknown);
    assert!(s.watch_hash(&h, t0).is_none() && s.remaining_hash(&h, t0).is_none());
    assert!(!s.live_hash(&h, t0));
}

/// An unknown hash changes nothing.
#[test]
fn an_unknown_hash_changes_nothing() {
    let t0 = Instant::now();
    let mut s = Tokens::default();
    let tok = s.issue("u", 1000, t0).unwrap();
    assert!(opened(s.open(&tok, t0)));
    let mut w = s.watch(&tok, t0).unwrap();
    assert!(!*w.borrow_and_update());
    let h = hash(&[0; 32]);
    assert_eq!(s.open_hash(&h, t0), Open::Unknown);
    assert!(s.watch_hash(&h, t0).is_none());
    assert_eq!(s.remaining_hash(&h, t0), None);
    assert!(!s.live_hash(&h, t0));
    s.close_hash(&h, t0);
    s.revoke_hash(&h);
    assert_eq!(count(&s, "u"), 1);
    assert!(!w.has_changed().unwrap());
    assert_eq!(s.remaining(&tok, t0), Some(MAX_AGE));
    assert_eq!(s.open(&tok, t0), Open::Opened("u".into(), 1000));
}

#[test]
fn ninth_open_for_one_user_is_busy_until_a_close() {
    let t0 = Instant::now();
    let mut s = Tokens::default();
    let a = s.issue("u", 1000, t0).unwrap();
    let b = s.issue("u", 1000, t0).unwrap();
    let v = s.issue("v", 1000, t0).unwrap();
    for _ in 0..MAX_OPEN_PER_USER {
        assert_eq!(s.open(&a, t0), Open::Opened("u".into(), 1000));
    }
    assert_eq!(s.open(&a, t0), Open::Busy);
    assert_eq!(
        s.open(&b, t0),
        Open::Busy,
        "the cap is per user, not per token"
    );
    assert_eq!(count(&s, "u"), MAX_OPEN_PER_USER, "Busy counts nothing");
    assert!(opened(s.open(&v, t0)), "another user is not affected");
    s.close(&a, t0 + MIN);
    assert_eq!(s.open(&b, t0 + MIN), Open::Opened("u".into(), 1000));
    assert_eq!(s.open(&a, t0 + MIN), Open::Busy);
}

/// The token keeps its uid; the caps stay per name.
#[test]
fn a_token_opens_with_its_uid_and_the_cap_is_per_name() {
    let t0 = Instant::now();
    let mut s = Tokens::default();
    let a = s.issue("alice", 1000, t0).unwrap();
    let b = s.issue("alice", 1001, t0).unwrap();
    assert_eq!(s.open(&a, t0), Open::Opened("alice".into(), 1000));
    assert_eq!(s.open(&b, t0), Open::Opened("alice".into(), 1001));
    for i in 2..MAX_OPEN_PER_USER {
        let tok = if i % 2 == 0 { &a } else { &b };
        assert!(opened(s.open(tok, t0)));
    }
    assert_eq!(s.open(&a, t0), Open::Busy, "one name, whatever the uid");
    assert_eq!(s.open(&b, t0), Open::Busy);
}

#[test]
fn open_257_across_users_is_busy_until_a_close() {
    let t0 = Instant::now();
    let mut s = Tokens::default();
    let users = MAX_OPEN_TOTAL / MAX_OPEN_PER_USER;
    let toks: Vec<_> = (0..users)
        .map(|i| s.issue(&format!("u{i}"), 1000, t0).unwrap())
        .collect();
    for tok in &toks {
        for _ in 0..MAX_OPEN_PER_USER {
            assert!(opened(s.open(tok, t0)));
        }
    }
    let late = s.issue("late", 1000, t0).unwrap();
    assert_eq!(s.open(&late, t0), Open::Busy);
    let all: usize = s.0.iter().map(|e| e.open).sum();
    assert_eq!(all, MAX_OPEN_TOTAL, "Busy counts nothing");
    s.close(&toks[0], t0 + MIN);
    assert_eq!(s.open(&late, t0 + MIN), Open::Opened("late".into(), 1000));
    assert_eq!(s.open(&toks[1], t0 + MIN), Open::Busy);
}

#[test]
fn seventeenth_issue_removes_the_oldest_idle_token_and_keeps_open_ones() {
    let t0 = Instant::now();
    let mut s = Tokens::default();
    let other = s.issue("v", 1000, t0).unwrap();
    let toks: Vec<_> = (0..MAX_TOKENS_PER_USER as u32)
        .map(|i| s.issue("u", 1000, t0 + MIN * i).unwrap())
        .collect();
    let t = t0 + MIN * 20;
    // The two oldest have connections open; the third is then the oldest idle one.
    assert!(opened(s.open(&toks[0], t)));
    assert!(opened(s.open(&toks[1], t)));
    let fresh = s.issue("u", 1000, t).unwrap();
    assert_eq!(s.0.iter().filter(|e| e.user == "u").count(), 16);
    assert_eq!(s.open(&toks[2], t), Open::Unknown);
    for tok in [&toks[0], &toks[1], &toks[3], &toks[15], &fresh, &other] {
        assert!(opened(s.open(tok, t)));
    }
}

// Entries removed while connections were still open would let those connections drop out of
// both caps.
#[test]
fn revoked_tokens_connections_still_count() {
    let t0 = Instant::now();
    let mut s = Tokens::default();
    let tok = s.issue("u", 1000, t0).unwrap();
    for _ in 0..MAX_OPEN_PER_USER {
        assert!(opened(s.open(&tok, t0)));
    }
    s.revoke(&tok); // `bye sign_out` on one of them; the other 7 stay open
    let again = s.issue("u", 1000, t0).unwrap();
    assert_eq!(s.open(&tok, t0), Open::Unknown);
    assert_eq!(s.open(&again, t0), Open::Busy);
    s.close(&tok, t0);
    assert!(opened(s.open(&again, t0)));
    for _ in 1..MAX_OPEN_PER_USER {
        s.close(&tok, t0);
    }
    assert_eq!(count(&s, "u"), 1);
    // The tombstone is purged at the next lookup after its last connection closed.
    assert!(s.find(&tok, t0).is_none());
    assert_eq!(s.0.len(), 1);
}

#[test]
fn expired_tokens_connections_still_count() {
    let t0 = Instant::now();
    let mut s = Tokens::default();
    let tok = s.issue("u", 1000, t0).unwrap();
    for _ in 0..MAX_OPEN_PER_USER {
        assert!(opened(s.open(&tok, t0)));
    }
    let t = t0 + MAX_AGE;
    let again = s.issue("u", 1000, t).unwrap(); // purges what is no longer kept
    assert_eq!(s.open(&tok, t), Open::Unknown);
    assert_eq!(s.remaining(&tok, t), None);
    assert_eq!(s.open(&again, t), Open::Busy);
    s.close(&tok, t);
    assert!(opened(s.open(&again, t)));
}
