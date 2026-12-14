//! A session's file quota (protocol §4.4 Quota): transfers and offered bytes
//! over a rolling hour, held in a fixed ring. No I/O: the caller passes `now`.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

/// Transfers a session may count per rolling hour.
pub const QUOTA_TRANSFERS: usize = 1000;
/// Offered bytes a session may count per rolling hour: 16 GiB.
pub const QUOTA_BYTES: u64 = 17_179_869_184;
/// How long a counted transfer is held.
pub const QUOTA_WINDOW: Duration = Duration::from_secs(3600);

/// Most transfers a settable quota may allow per hour.
pub const MAX_QUOTA_TRANSFERS: u64 = 10_000;
/// Most GiB a settable quota may allow per hour.
pub const MAX_QUOTA_GIB: u64 = 1024;
const GIB: u64 = 1_073_741_824;

/// A quota's limits: transfers and bytes per rolling hour.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuotaLimits {
    transfers: u64,
    bytes: u64,
}

impl QuotaLimits {
    /// `None` unless 1 ≤ `transfers` ≤ [`MAX_QUOTA_TRANSFERS`] and 1 ≤ `gib` ≤ [`MAX_QUOTA_GIB`].
    pub fn new(transfers: u64, gib: u64) -> Option<Self> {
        if !(1..=MAX_QUOTA_TRANSFERS).contains(&transfers) || !(1..=MAX_QUOTA_GIB).contains(&gib) {
            return None;
        }
        Some(Self {
            transfers,
            bytes: gib * GIB,
        })
    }

    /// Transfers allowed per hour.
    pub fn transfers(&self) -> u64 {
        self.transfers
    }

    /// Bytes allowed per hour.
    pub fn bytes(&self) -> u64 {
        self.bytes
    }
}

impl Default for QuotaLimits {
    fn default() -> Self {
        Self {
            transfers: QUOTA_TRANSFERS as u64,
            bytes: QUOTA_BYTES,
        }
    }
}

/// The transfers counted in the last [`QUOTA_WINDOW`], oldest first, and the sum of their bytes.
/// The ring is made with room for the limits' transfers and never holds more.
#[derive(Debug)]
pub struct Quota {
    held: VecDeque<(Instant, u64)>,
    bytes: u64,
    limits: QuotaLimits,
    /// When [`Quota::reached`] last answered true.
    reached_at: Option<Instant>,
}

impl Default for Quota {
    fn default() -> Self {
        Self::new(QuotaLimits::default())
    }
}

impl Quota {
    /// An empty quota with `limits`.
    pub fn new(limits: QuotaLimits) -> Self {
        Self {
            held: VecDeque::with_capacity(limits.transfers() as usize),
            bytes: 0,
            limits,
            reached_at: None,
        }
    }

    /// The limits this quota was made with.
    pub fn limits(&self) -> QuotaLimits {
        self.limits
    }

    /// Drops the head entries counted [`QUOTA_WINDOW`] or more before `now`.
    fn retire(&mut self, now: Instant) {
        while let Some(&(at, bytes)) = self.held.front() {
            if now.saturating_duration_since(at) < QUOTA_WINDOW {
                break;
            }
            self.held.pop_front();
            self.bytes -= bytes;
        }
    }

    /// True when the limit's transfers are held at `now`.
    pub fn full(&mut self, now: Instant) -> bool {
        self.retire(now);
        self.held.len() as u64 >= self.limits.transfers()
    }

    /// Counts one transfer of `bytes` at `now`. False, counting nothing, when full or when the held
    /// bytes plus `bytes` would pass the limit's bytes.
    pub fn admits(&mut self, now: Instant, bytes: u64) -> bool {
        if self.full(now) {
            return false;
        }
        match self.bytes.checked_add(bytes) {
            Some(sum) if sum <= self.limits.bytes() => {
                self.held.push_back((now, bytes));
                self.bytes = sum;
                true
            }
            _ => false,
        }
    }

    /// The least whole seconds `s`, in 1..=3600, such that `admits(now + s, b)` would be true with nothing
    /// more counted, `b` being `bytes` capped at the limit's bytes. The entries
    /// that must leave are the oldest ones, for the count and for the bytes; the newest of them leaves
    /// at its time plus [`QUOTA_WINDOW`].
    pub fn retry_after_s(&mut self, now: Instant, bytes: u64) -> u64 {
        self.retire(now);
        let b = bytes.min(self.limits.bytes());
        // For the count: held − limit + 1 of the oldest, when full.
        let for_count = (self.held.len() as u64 + 1).saturating_sub(self.limits.transfers());
        // For the bytes: the shortest oldest-first prefix whose removal leaves room for `b`.
        let mut need = self
            .bytes
            .saturating_add(b)
            .saturating_sub(self.limits.bytes());
        let mut for_bytes = 0u64;
        for &(_, held) in &self.held {
            if need == 0 {
                break;
            }
            need = need.saturating_sub(held);
            for_bytes += 1;
        }
        let leaving = for_count.max(for_bytes);
        let Some(&(at, _)) = leaving
            .checked_sub(1)
            .and_then(|i| self.held.get(i as usize))
        else {
            return 1;
        };
        let wait = (at + QUOTA_WINDOW).saturating_duration_since(now);
        let secs = wait.as_secs() + u64::from(wait.subsec_nanos() > 0);
        secs.clamp(1, 3600)
    }

    /// True at its first call, and then at the first call [`QUOTA_WINDOW`] or more after the last
    /// true: the session's "reached" line, at most one an hour.
    pub fn reached(&mut self, now: Instant) -> bool {
        match self.reached_at {
            Some(last) if now.saturating_duration_since(last) < QUOTA_WINDOW => false,
            _ => {
                self.reached_at = Some(now);
                true
            }
        }
    }

    /// Transfers held (as of the last call).
    pub fn held(&self) -> usize {
        self.held.len()
    }

    /// Bytes held (as of the last call).
    pub fn bytes(&self) -> u64 {
        self.bytes
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::file::MAX_FILE_BYTES;

    fn at(t0: Instant, secs: u64) -> Instant {
        t0 + Duration::from_secs(secs)
    }

    #[test]
    fn a_thousand_transfers_an_hour() {
        let t0 = Instant::now();
        let mut q = Quota::default();
        for _ in 0..QUOTA_TRANSFERS {
            assert!(q.admits(t0, 1));
        }
        assert!(!q.admits(t0, 1));
        assert!(q.full(t0));
        assert_eq!(q.held(), 1000);
        assert_eq!(q.bytes(), 1000);
        assert!(!q.admits(at(t0, 3599), 0));
        assert_eq!(q.held(), 1000);
        assert!(q.admits(at(t0, 3600), 1));
        assert_eq!(q.held(), 1);
        assert_eq!(q.bytes(), 1);
    }

    #[test]
    fn sixteen_gib_an_hour() {
        assert_eq!(16 * MAX_FILE_BYTES, QUOTA_BYTES);
        let t0 = Instant::now();
        let mut q = Quota::default();
        for _ in 0..16 {
            assert!(q.admits(t0, MAX_FILE_BYTES));
        }
        assert!(!q.admits(t0, 1));
        assert_eq!((q.held(), q.bytes()), (16, QUOTA_BYTES));
        assert!(q.admits(t0, 0));
        assert_eq!((q.held(), q.bytes()), (17, QUOTA_BYTES));
        assert!(!q.full(at(t0, 3600)));
        assert_eq!((q.held(), q.bytes()), (0, 0));
    }

    #[test]
    fn a_huge_take_fails_without_a_panic() {
        let t0 = Instant::now();
        let mut q = Quota::default();
        assert!(!q.admits(t0, u64::MAX));
        assert!(q.admits(t0, 1));
        assert!(!q.admits(t0, u64::MAX));
        assert_eq!((q.held(), q.bytes()), (1, 1));
    }

    #[test]
    fn the_ring_stays_its_size() {
        let t0 = Instant::now();
        let mut q = Quota::default();
        let capacity = q.held.capacity();
        // 5000 takes over 10 hours: one each 7.2 s.
        for i in 0..5000u64 {
            q.admits(t0 + Duration::from_millis(i * 7200), 1);
            assert!(q.held() <= QUOTA_TRANSFERS);
            assert_eq!(q.held.capacity(), capacity);
        }
    }

    #[test]
    fn limits_new_bounds() {
        for (t, g, ok) in [
            (0, 1, false),
            (1, 1, true),
            (10000, 1024, true),
            (10001, 1, false),
            (1, 0, false),
            (1, 1025, false),
        ] {
            assert_eq!(QuotaLimits::new(t, g).is_some(), ok, "{t} {g}");
        }
        assert_eq!(QuotaLimits::new(1, u64::MAX), None);
        assert_eq!(QuotaLimits::new(u64::MAX, 1), None);
        let l = QuotaLimits::new(10000, 1024).unwrap();
        assert_eq!((l.transfers(), l.bytes()), (10000, 1024 * GIB));
        assert_eq!(QuotaLimits::default().transfers(), 1000);
        assert_eq!(QuotaLimits::default().bytes(), QUOTA_BYTES);
    }

    #[test]
    fn a_small_quota_counts() {
        let t0 = Instant::now();
        let limits = QuotaLimits::new(3, 2).unwrap();
        let mut q = Quota::new(limits);
        assert_eq!(q.limits(), limits);
        for _ in 0..3 {
            assert!(q.admits(t0, 0));
        }
        assert!(!q.admits(t0, 0));
        let mut q = Quota::new(limits);
        assert!(q.admits(t0, GIB));
        assert!(q.admits(t0, GIB));
        assert!(!q.admits(t0, 1));
    }

    #[test]
    fn a_small_ring_stays_its_size() {
        let t0 = Instant::now();
        let mut q = Quota::new(QuotaLimits::new(3, 2).unwrap());
        let capacity = q.held.capacity();
        assert!(capacity >= 3);
        for i in 0..5000u64 {
            q.admits(t0 + Duration::from_millis(i * 7200), 1);
            assert!(q.held() <= 3);
            assert_eq!(q.held.capacity(), capacity);
        }
    }

    #[test]
    fn retry_after_s_waits_for_the_oldest_to_leave() {
        let t0 = Instant::now();
        let mut q = Quota::default();
        for _ in 0..QUOTA_TRANSFERS {
            assert!(q.admits(t0, 1));
        }
        assert_eq!(q.retry_after_s(at(t0, 600), 0), 3000);
        assert_eq!(
            q.retry_after_s(t0 + Duration::from_millis(599_500), 0),
            3001
        );
        assert_eq!(q.held(), 1000);
    }

    #[test]
    fn retry_after_s_waits_for_room_for_the_bytes() {
        let t0 = Instant::now();
        let mut q = Quota::default();
        assert!(q.admits(t0, 4 * GIB));
        assert!(q.admits(at(t0, 10), 4 * GIB));
        assert!(q.admits(at(t0, 20), 8 * GIB));
        let now = at(t0, 100);
        assert_eq!(q.retry_after_s(now, GIB), 3500);
        assert_eq!(q.retry_after_s(now, 5 * GIB), 3510);
        assert_eq!(q.retry_after_s(now, u64::MAX), 3520);
        assert_eq!((q.held(), q.bytes()), (3, QUOTA_BYTES));
        // Each answer is the least wait: one second less and the take still fails.
        assert!(!q.admits(at(t0, 3619), 16 * GIB));
        assert!(q.admits(at(t0, 3620), 16 * GIB));
    }

    #[test]
    fn retry_after_s_full_and_short_of_bytes_is_the_later() {
        let t0 = Instant::now();
        let mut q = Quota::new(QuotaLimits::new(3, 2).unwrap());
        assert!(q.admits(t0, 0));
        assert!(q.admits(at(t0, 10), GIB));
        assert!(q.admits(at(t0, 20), GIB));
        let now = at(t0, 100);
        assert!(q.full(now));
        assert_eq!(q.retry_after_s(now, 0), 3500);
        assert_eq!(q.retry_after_s(now, GIB), 3510);
        assert_eq!(q.retry_after_s(now, 2 * GIB), 3520);
    }

    #[test]
    fn retry_after_s_is_clamped() {
        let t0 = Instant::now();
        let mut q = Quota::default();
        assert_eq!(q.retry_after_s(t0, GIB), 1);
        assert!(q.admits(t0, QUOTA_BYTES));
        assert_eq!(q.retry_after_s(t0, 1), 3600);
        assert_eq!(q.retry_after_s(t0 + Duration::from_millis(3_599_999), 1), 1);
        assert_eq!(q.retry_after_s(at(t0, 3600), 1), 1);
        assert_eq!((q.held(), q.bytes()), (0, 0));
    }

    #[test]
    fn reached_once_an_hour() {
        let t0 = Instant::now();
        let mut q = Quota::default();
        assert!(q.reached(t0));
        assert!(!q.reached(t0));
        assert!(!q.reached(at(t0, 3599)));
        assert!(q.reached(at(t0, 3600)));
        assert!(!q.reached(at(t0, 3600)));
        assert!(!q.reached(at(t0, 7199)));
    }

    #[test]
    fn default_quota_keeps_its_limits() {
        let q = Quota::default();
        assert_eq!(q.limits(), QuotaLimits::default());
        assert_eq!(q.limits().transfers(), 1000);
        assert_eq!(q.limits().bytes(), 16 * GIB);
    }
}
