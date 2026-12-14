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
    /// `bye sign_out` happened; kept only while connections are still open.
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

    /// `bye sign_out` (or a final end's `Revoker`): the token with hash `h` stops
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
mod tests;
