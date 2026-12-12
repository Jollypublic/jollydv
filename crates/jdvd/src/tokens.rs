//! Login tokens of spec/protocol.md §3 step 1: no I/O and no clock; the caller passes `now`.
//!
//! A token is 32 random bytes; only its SHA-256 is kept. It lives 30 minutes after the last
//! connection using it closes (or after it was issued, if none ever opened) and never past 12 h.
//!
//! Caps: authenticated connections are counted from `auth_ok` until they close.
//! A token that was revoked or reached 12 h while connections were open stays as a tombstone: it
//! authenticates nothing, but its connections keep counting until the last one closes.
//!
//! Each entry holds a `watch` sender that `revoke` sets, so its connections close; the 12 h
//! limit is each connection's own deadline.

use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::sync::watch;

const IDLE: Duration = Duration::from_secs(30 * 60);
const MAX_AGE: Duration = Duration::from_secs(12 * 3600);
pub const MAX_OPEN_PER_USER: usize = 8;
pub const MAX_OPEN_TOTAL: usize = 256;
pub const MAX_TOKENS_PER_USER: usize = 16;

/// What [`Tokens::open_hash`] did.
#[derive(Debug, PartialEq, Eq)]
pub enum Open {
    /// Counted; the token belongs to this user and uid.
    Opened(String, u32),
    /// A valid token, but the user or the host is at its connection cap. Nothing was counted.
    Busy,
    /// Not a live token.
    Unknown,
}

pub(crate) type Hash = [u8; 32];

/// The Windows account a token was issued for: its SID's binary form and whether
/// the account is local, which every attach re-checks it by. `local` is judged from the SID alone,
/// never from the typed name; `None` is not judged, which the re-check must refuse.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WinAccount {
    pub sid: Vec<u8>,
    pub local: Option<bool>,
}

struct Entry {
    hash: Hash,
    user: String,
    /// The uid of the entry PAM checked; the caps key on `user` alone.
    uid: u32,
    /// The Windows account, for a token Windows' check issued.
    win: Option<WinAccount>,
    issued: Instant,
    /// Connections currently attached with this token.
    open: usize,
    /// When the idle window started: issue time, then the close of the last connection.
    idle_since: Instant,
    /// `bye logout` happened; kept only while connections are still open.
    revoked: bool,
    /// Set to `true` by `revoke`; each connection on the token holds a receiver.
    dead: watch::Sender<bool>,
}

impl Entry {
    /// The token can authenticate a connection.
    fn live(&self, now: Instant) -> bool {
        !self.revoked
            && now.saturating_duration_since(self.issued) < MAX_AGE
            && (self.open > 0 || now.saturating_duration_since(self.idle_since) < IDLE)
    }

    /// The entry stays in the store: live, or still holding connections that count to the caps.
    fn kept(&self, now: Instant) -> bool {
        self.open > 0 || self.live(now)
    }
}

#[derive(Default)]
pub struct Tokens(Vec<Entry>);

pub(crate) fn hash(token: &[u8; 32]) -> Hash {
    Sha256::digest(token).into()
}

impl Tokens {
    /// [`Tokens::issue_for`] with no Windows account: PAM's tokens.
    #[cfg(any(unix, test))]
    pub fn issue(&mut self, user: &str, uid: u32, now: Instant) -> std::io::Result<[u8; 32]> {
        self.issue_for(user, uid, None, now)
    }

    /// Issue a fresh token for `user` with `uid`, and `win` in its record. At
    /// [`MAX_TOKENS_PER_USER`] live tokens, that user's token without an open connection and with
    /// the oldest idle start is removed first.
    pub fn issue_for(
        &mut self,
        user: &str,
        uid: u32,
        win: Option<WinAccount>,
        now: Instant,
    ) -> std::io::Result<[u8; 32]> {
        let mut token = [0u8; 32];
        getrandom::fill(&mut token).map_err(std::io::Error::other)?;
        self.0.retain(|e| e.kept(now));
        let mine = |e: &Entry| e.user == user && e.live(now);
        if self.0.iter().filter(|e| mine(e)).count() >= MAX_TOKENS_PER_USER {
            let oldest = (self.0.iter().enumerate())
                .filter(|(_, e)| mine(e) && e.open == 0)
                .min_by_key(|(_, e)| e.idle_since)
                .map(|(i, _)| i);
            // At most MAX_OPEN_PER_USER (8 < 16) of them have a connection open.
            debug_assert!(oldest.is_some());
            if let Some(i) = oldest {
                self.0.remove(i);
            }
        }
        self.0.push(Entry {
            hash: hash(&token),
            user: user.to_owned(),
            uid,
            win,
            issued: now,
            open: 0,
            idle_since: now,
            revoked: false,
            dead: watch::Sender::new(false),
        });
        Ok(token)
    }

    /// `find_hash` by the token.
    #[cfg(test)]
    fn find(&mut self, token: &[u8; 32], now: Instant) -> Option<usize> {
        self.find_hash(&hash(token), now)
    }

    /// Index of the kept entry for hash `h` (live, or a tombstone with connections open);
    /// compares every stored hash in constant time.
    fn find_hash(&mut self, h: &Hash, now: Instant) -> Option<usize> {
        self.0.retain(|e| e.kept(now));
        let mut found = None;
        for (i, e) in self.0.iter().enumerate() {
            if bool::from(e.hash.ct_eq(h)) {
                found = Some(i);
            }
        }
        found
    }

    /// The token with hash `h` is live, as `remaining` is `Some` (for a `Revoker`).
    pub(crate) fn live_hash(&mut self, h: &Hash, now: Instant) -> bool {
        self.find_hash(h, now).is_some_and(|i| self.0[i].live(now))
    }

    /// Index of the live entry for hash `h`.
    fn find_live_hash(&mut self, h: &Hash, now: Instant) -> Option<usize> {
        self.find_hash(h, now).filter(|&i| self.0[i].live(now))
    }

    /// `open_hash` by the token.
    #[cfg(test)]
    pub fn open(&mut self, token: &[u8; 32], now: Instant) -> Open {
        self.open_hash(&hash(token), now)
    }

    /// A connection presents the token with hash `h`: counted unless its user or the host is at
    /// its cap.
    pub(crate) fn open_hash(&mut self, h: &Hash, now: Instant) -> Open {
        let Some(i) = self.find_live_hash(h, now) else {
            return Open::Unknown;
        };
        let user = &self.0[i].user;
        let mine: usize = (self.0.iter().filter(|e| &e.user == user))
            .map(|e| e.open)
            .sum();
        let all: usize = self.0.iter().map(|e| e.open).sum();
        if mine >= MAX_OPEN_PER_USER || all >= MAX_OPEN_TOTAL {
            return Open::Busy;
        }
        self.0[i].open += 1;
        Open::Opened(self.0[i].user.clone(), self.0[i].uid)
    }

    /// `close_hash` by the token.
    #[cfg(test)]
    pub fn close(&mut self, token: &[u8; 32], now: Instant) {
        self.close_hash(&hash(token), now);
    }

    /// A connection that was opened with the token with hash `h` closed; the idle window
    /// restarts when it was the last.
    pub(crate) fn close_hash(&mut self, h: &Hash, now: Instant) {
        if let Some(i) = self.find_hash(h, now) {
            let e = &mut self.0[i];
            e.open = e.open.saturating_sub(1);
            if e.open == 0 {
                e.idle_since = now;
            }
        }
    }

    /// `remaining_hash` by the token.
    #[cfg(test)]
    pub fn remaining(&mut self, token: &[u8; 32], now: Instant) -> Option<Duration> {
        self.remaining_hash(&hash(token), now)
    }

    /// Time left to the 12 h limit of the token with hash `h`: 12 h from issue minus its age.
    /// `None` if it is not live.
    pub(crate) fn remaining_hash(&mut self, h: &Hash, now: Instant) -> Option<Duration> {
        let i = self.find_live_hash(h, now)?;
        let age = now.saturating_duration_since(self.0[i].issued);
        Some(MAX_AGE.saturating_sub(age))
    }

    /// `account_hash` by the token.
    #[cfg(test)]
    pub fn account(&mut self, token: &[u8; 32], now: Instant) -> Option<WinAccount> {
        self.account_hash(&hash(token), now)
    }

    /// The Windows account in the record of the live token with hash `h`: `None` if it is not
    /// live, or if it was not issued for a Windows account.
    pub(crate) fn account_hash(&mut self, h: &Hash, now: Instant) -> Option<WinAccount> {
        let i = self.find_live_hash(h, now)?;
        self.0[i].win.clone()
    }

    /// `watch_hash` by the token.
    #[cfg(test)]
    pub fn watch(&mut self, token: &[u8; 32], now: Instant) -> Option<watch::Receiver<bool>> {
        self.watch_hash(&hash(token), now)
    }

    /// What tells a connection on the token with hash `h` that it was revoked: `true` once it
    /// is, closed if the entry goes. `None` if the token is not live.
    pub(crate) fn watch_hash(&mut self, h: &Hash, now: Instant) -> Option<watch::Receiver<bool>> {
        let i = self.find_live_hash(h, now)?;
        Some(self.0[i].dead.subscribe())
    }

    /// `revoke_hash` by the token.
    #[cfg(test)]
    pub fn revoke(&mut self, token: &[u8; 32]) {
        self.revoke_hash(&hash(token));
    }

    /// `bye logout` (or a final end's `Revoker`): the token with hash `h` stops
    /// working at once, and its connections are told; they still count until they close.
    pub(crate) fn revoke_hash(&mut self, h: &Hash) {
        for e in &mut self.0 {
            if bool::from(e.hash.ct_eq(h)) {
                e.revoked = true;
                e.dead.send_replace(true);
            }
        }
        self.0.retain(|e| !e.revoked || e.open > 0);
    }

    /// Entries held, live or not: login.rs's and windows/sign_in.rs's tests check none was issued.
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.0.len()
    }
}

#[cfg(test)]
mod tests {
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
        s.revoke(&tok); // `bye logout` on one of them; the other 7 stay open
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
}
