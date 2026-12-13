//! The sign-in's failure budget for sources outside the trusted networks: the policy [`HashedBuckets`].
//!
//! No I/O and no clock: every time is the caller's `now`, and the key is drawn once, when the table is made.
//! A submitted name, lowercased, is hashed with that key (SHA-256 of the key and the name) into one of
//! [`BUCKETS`] buckets, so a name that exists and one that doesn't are counted alike and the memory is fixed:
//! invented names can't crowd a real one out of a table of names, they can only share its bucket. Each bucket
//! is a [`Count`] under [`LIMIT`], the Windows budget's arithmetic: its failures clear
//! only after a whole window with none.
//!
//! A [`Refusal`] carries the wait, and says when it is to be logged: at most once a bucket a window, with
//! the bucket's refusals since its last line and no name.
#![cfg_attr(
    not(any(test, unix)),
    expect(dead_code, reason = "used by `sign_in::Router` on Linux only")
)]

use std::io;
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};

use super::{BudgetPolicy, Count, FailureBudget};
use crate::sign_in::lock;

/// The number of buckets.
pub(crate) const BUCKETS: usize = 4096;

/// Ten failures in a bucket leave no room until an hour passes with none.
pub(crate) const LIMIT: (u32, Duration) = (10, Duration::from_secs(3600));

/// The budget of `sign_in::Router` and the control socket's reset, under the name they know it by.
#[cfg(unix)]
pub(crate) type Buckets = FailureBudget<HashedBuckets>;

/// What a check answers when the bucket has no room.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Refusal {
    /// The time until the bucket's failures clear, or [`RESERVED_WAIT`](super::RESERVED_WAIT) when reservations alone fill it.
    pub(crate) retry_after: Duration,
    /// When this refusal is to be logged: the bucket's refusals since its last line, this one included. The
    /// first refusal a whole window ([`LIMIT`]'s) after the bucket's last line is logged; the others aren't.
    pub(crate) log: Option<u32>,
}

/// One bucket: its count, and its refusals since its last log line.
#[derive(Clone, Copy, Debug, Default)]
struct Bucket {
    count: Count,
    refused: u32,
    logged: Option<Instant>,
}

impl Bucket {
    /// The refusal for a check at `now` that `Count::room` answered with `wait`.
    fn refuse(&mut self, now: Instant, wait: Duration) -> Refusal {
        self.refused = self.refused.saturating_add(1);
        let due = self
            .logged
            .is_none_or(|at| now.saturating_duration_since(at) >= LIMIT.1);
        let log = due.then(|| {
            self.logged = Some(now);
            std::mem::take(&mut self.refused)
        });
        Refusal {
            retry_after: wait,
            log,
        }
    }
}

/// [`BUCKETS`] buckets under a key, a name's picked by the keyed hash.
#[derive(Debug)]
pub(crate) struct HashedBuckets {
    key: [u8; 32],
    buckets: Vec<Bucket>,
}

impl HashedBuckets {
    /// The bucket of `name`, lowercased.
    fn index(&self, name: &str) -> usize {
        let digest = Sha256::new()
            .chain_update(self.key)
            .chain_update(name.to_lowercase())
            .finalize();
        let mut first = [0u8; 8];
        first.copy_from_slice(&digest[..8]);
        (u64::from_le_bytes(first) % BUCKETS as u64) as usize
    }
}

impl BudgetPolicy for HashedBuckets {
    type Ask<'a> = &'a str;
    /// The bucket's index.
    type Slot = usize;
    type Refusal = Refusal;

    fn reserve(&mut self, name: &str, now: Instant) -> Result<usize, Refusal> {
        let index = self.index(name);
        let bucket = &mut self.buckets[index];
        if let Err(wait) = bucket.count.room(now, Some(LIMIT)) {
            return Err(bucket.refuse(now, wait));
        }
        bucket.count.reserve();
        Ok(index)
    }

    fn count(&mut self, index: &usize) -> Option<&mut Count> {
        Some(&mut self.buckets[*index].count)
    }
}

impl FailureBudget<HashedBuckets> {
    /// Empty buckets under a key drawn from the system's random source.
    pub(crate) fn new() -> io::Result<Self> {
        let mut key = [0u8; 32];
        getrandom::fill(&mut key).map_err(io::Error::other)?;
        let buckets = vec![Bucket::default(); BUCKETS];
        Ok(HashedBuckets { key, buckets }.into())
    }

    /// The bucket of `name`, lowercased.
    #[cfg(test)]
    pub(crate) fn index(&self, name: &str) -> usize {
        lock(&self.0).index(name)
    }

    /// Empties `name`'s bucket, its refusals included. A reservation still in flight on it settles against
    /// the emptied count.
    pub(crate) fn clear(&self, name: &str) {
        let mut b = lock(&self.0);
        let index = b.index(name);
        b.buckets[index] = Bucket::default();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::failure_budget::{RESERVED_WAIT, Reservation};
    use std::sync::Arc;

    const MIN: Duration = Duration::from_secs(60);
    const HOUR: Duration = LIMIT.1;

    fn fail(b: &FailureBudget<HashedBuckets>, name: &str, at: Instant) {
        b.check(name, at).expect("room").failed(at);
    }

    /// A name whose bucket isn't `name`'s.
    fn other(b: &FailureBudget<HashedBuckets>, name: &str) -> String {
        (0..)
            .map(|i| format!("user{i}"))
            .find(|o| b.index(o) != b.index(name))
            .unwrap()
    }

    #[test]
    fn ten_failures_leave_no_room_until_an_hour_after_the_last() {
        let b = FailureBudget::new().unwrap();
        let t0 = Instant::now();
        for i in 0..10 {
            fail(&b, "alice", t0 + MIN * i);
        }
        // The last failure was at t0 + 9 min: it clears at t0 + 69 min.
        assert_eq!(
            b.check("alice", t0 + MIN * 10).unwrap_err().retry_after,
            MIN * 59
        );
        let just_before = t0 + MIN * 69 - Duration::from_secs(1);
        assert_eq!(
            b.check("alice", just_before).unwrap_err().retry_after,
            Duration::from_secs(1)
        );
    }

    #[test]
    fn an_hour_with_no_failure_clears_the_bucket() {
        let b = FailureBudget::new().unwrap();
        let t0 = Instant::now();
        for _ in 0..10 {
            fail(&b, "alice", t0);
        }
        let t1 = t0 + HOUR;
        // Cleared, not just waiting: ten more fit, and only ten.
        for _ in 0..10 {
            fail(&b, "alice", t1);
        }
        assert_eq!(b.check("alice", t1).unwrap_err().retry_after, HOUR);
    }

    #[test]
    fn a_refusal_is_not_a_failure() {
        let b = FailureBudget::new().unwrap();
        let t0 = Instant::now();
        for _ in 0..10 {
            fail(&b, "alice", t0);
        }
        for m in 1..60 {
            assert_eq!(
                b.check("alice", t0 + MIN * m).unwrap_err().retry_after,
                MIN * (60 - m)
            );
        }
        assert!(b.check("alice", t0 + HOUR).is_ok());
    }

    #[test]
    fn a_success_clears_nothing() {
        let b = FailureBudget::new().unwrap();
        let t0 = Instant::now();
        for _ in 0..9 {
            fail(&b, "alice", t0);
        }
        b.check("alice", t0).unwrap().succeeded();
        fail(&b, "alice", t0 + MIN);
        assert_eq!(b.check("alice", t0 + MIN).unwrap_err().retry_after, HOUR);
    }

    #[test]
    fn ten_reservations_in_flight_leave_no_room() {
        let b = FailureBudget::new().unwrap();
        let t0 = Instant::now();
        let mut held: Vec<_> = (0..10).map(|_| b.check("alice", t0).unwrap()).collect();
        // No failure is recorded yet: one of them settles soon.
        assert_eq!(b.check("alice", t0).unwrap_err().retry_after, RESERVED_WAIT);
        held.pop().unwrap().succeeded();
        let last = b.check("alice", t0).unwrap();
        assert!(b.check("alice", t0).is_err());
        last.succeeded();
        held.into_iter().for_each(Reservation::succeeded);
    }

    #[test]
    fn a_dropped_reservation_is_a_failure_dated_at_its_check() {
        let b = FailureBudget::new().unwrap();
        let t0 = Instant::now();
        for _ in 0..10 {
            drop(b.check("alice", t0).unwrap());
        }
        assert_eq!(
            b.check("alice", t0 + MIN * 30).unwrap_err().retry_after,
            MIN * 30
        );
        assert!(b.check("alice", t0 + HOUR).is_ok());
    }

    #[test]
    fn a_name_in_any_case_is_one_bucket() {
        let b = FailureBudget::new().unwrap();
        let t0 = Instant::now();
        for name in ["Alice", "ALICE", "alice", "aLiCe", "alicE"]
            .iter()
            .cycle()
            .take(10)
        {
            fail(&b, name, t0);
        }
        assert!(b.check("aLICE", t0).is_err());
        assert_eq!(b.index("Ålice"), b.index("åLICE"));
    }

    #[test]
    fn two_tables_put_one_name_in_different_buckets() {
        let (a, b) = (FailureBudget::new().unwrap(), FailureBudget::new().unwrap());
        let names: Vec<String> = (0..16).map(|i| format!("user{i}")).collect();
        assert!(
            names
                .iter()
                .all(|n| a.index(n) < BUCKETS && b.index(n) < BUCKETS)
        );
        assert!(names.iter().any(|n| a.index(n) != b.index(n)));
        // One table always puts a name in the same bucket.
        let first: Vec<usize> = names.iter().map(|n| a.index(n)).collect();
        assert_eq!(first, names.iter().map(|n| a.index(n)).collect::<Vec<_>>());
    }

    #[test]
    fn a_failure_among_the_reservations_gives_the_time_to_clear() {
        let b = FailureBudget::new().unwrap();
        let t0 = Instant::now();
        fail(&b, "alice", t0);
        let held: Vec<_> = (0..9).map(|_| b.check("alice", t0).unwrap()).collect();
        assert_eq!(
            b.check("alice", t0 + MIN).unwrap_err().retry_after,
            MIN * 59
        );
        held.into_iter().for_each(Reservation::succeeded);
    }

    #[test]
    fn a_refusal_is_logged_once_a_bucket_a_window_with_its_count() {
        let b = FailureBudget::new().unwrap();
        let t0 = Instant::now();
        let log = |name: &str, at| b.check(name, at).unwrap_err().log;
        let bob = other(&b, "alice");
        for _ in 0..10 {
            fail(&b, "alice", t0);
            fail(&b, &bob, t0);
        }
        assert_eq!(log("alice", t0 + MIN), Some(1));
        assert_eq!(log("alice", t0 + MIN * 2), None);
        assert_eq!(log("alice", t0 + MIN * 3), None);
        // Another bucket has its own line.
        assert_eq!(log(&bob, t0 + MIN * 3), Some(1));
        // Ten more failures once the bucket clears; the next line is a window after the last, and counts
        // the refusals since it.
        for _ in 0..10 {
            fail(&b, "alice", t0 + HOUR);
        }
        assert_eq!(log("alice", t0 + HOUR), None);
        assert_eq!(log("alice", t0 + HOUR + MIN), Some(4));
        assert_eq!(log("alice", t0 + HOUR + MIN * 2), None);
    }

    #[test]
    fn parallel_checks_take_at_most_ten_reservations() {
        use std::sync::Barrier;
        let b = FailureBudget::new().unwrap();
        let now = Instant::now();
        let barrier = Arc::new(Barrier::new(16));
        let threads: Vec<_> = (0..16)
            .map(|_| {
                let (b, barrier) = (b.clone(), Arc::clone(&barrier));
                std::thread::spawn(move || {
                    barrier.wait();
                    b.check("alice", now)
                })
            })
            .collect();
        // Every reservation is held until all are counted.
        let answers: Vec<_> = threads.into_iter().map(|t| t.join().unwrap()).collect();
        assert_eq!(answers.iter().filter(|a| a.is_ok()).count(), 10);
        let waits = answers.iter().filter_map(|a| a.as_ref().err());
        assert!(waits.map(|r| r.retry_after).all(|w| w == RESERVED_WAIT));
    }

    #[test]
    fn clear_empties_one_bucket_only() {
        let b = FailureBudget::new().unwrap();
        let t0 = Instant::now();
        let bob = other(&b, "alice");
        for _ in 0..10 {
            fail(&b, "alice", t0);
            fail(&b, &bob, t0);
        }
        b.clear("ALICE");
        for _ in 0..10 {
            fail(&b, "alice", t0);
        }
        assert!(b.check("alice", t0).is_err());
        assert!(b.check(&bob, t0).is_err());
        // A name with nothing counted clears to the same.
        b.clear("nobody-at-all");
    }
}
