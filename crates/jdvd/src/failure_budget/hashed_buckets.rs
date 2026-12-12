//! The sign-in's failure budget for sources outside the trusted networks.
//!
//! No I/O and no clock: every time is the caller's `now`, and the key is drawn once, when the table is made.
//! A submitted name, lowercased, is hashed with that key (SHA-256 of the key and the name) into one of
//! [`BUCKETS`] buckets, so a name that exists and one that doesn't are counted alike and the memory is fixed:
//! invented names can't crowd a real one out of a table of names, they can only share its bucket. Each bucket
//! is a `jdv_platform_win::budget::Count` under [`LIMIT`], the Windows budget's arithmetic: its failures clear
//! only after a whole window with none.
//!
//! [`Buckets::check`] finds room and takes a [`Reservation`] in one critical section, so parallel attempts
//! can't all pass before a failure is counted. A reservation counts against the limit until
//! [`Reservation::failed`] makes it a failure or [`Reservation::succeeded`] releases it; one dropped unsettled
//! (a cancelled request, a panic) is a failure dated at its own check, as `budget_table`'s is.
//!
//! A [`Refusal`] carries the wait, and says when it is to be logged: at most once a bucket a window, with
//! the bucket's refusals since its last line and no name.
#![cfg_attr(
    not(any(test, unix)),
    expect(dead_code, reason = "used by `login::Router` on Linux only")
)]

use std::io;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use jdv_platform_win::budget::Count;
use sha2::{Digest, Sha256};

use crate::login::lock;

/// The number of buckets.
pub(crate) const BUCKETS: usize = 4096;

/// Ten failures in a bucket leave no room until an hour passes with none.
pub(crate) const LIMIT: (u32, Duration) = (10, Duration::from_secs(3600));

/// The wait while reservations alone fill a bucket: one of them settles soon.
pub(crate) const RESERVED_WAIT: Duration = Duration::from_secs(1);

/// What a check answers when the bucket has no room.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Refusal {
    /// The time until the bucket's failures clear, or [`RESERVED_WAIT`] when reservations alone fill it.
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
        // After `room`, a count that is idle once its reservations are given back has no failure recorded.
        let mut failures = self.count;
        for _ in 0..LIMIT.0 {
            failures.release();
        }
        let reserved = failures.idle(now, LIMIT.1);
        self.refused = self.refused.saturating_add(1);
        let due = self
            .logged
            .is_none_or(|at| now.saturating_duration_since(at) >= LIMIT.1);
        let log = due.then(|| {
            self.logged = Some(now);
            std::mem::take(&mut self.refused)
        });
        Refusal {
            retry_after: if reserved { RESERVED_WAIT } else { wait },
            log,
        }
    }
}

#[derive(Debug)]
struct Table {
    key: [u8; 32],
    buckets: Mutex<Vec<Bucket>>,
}

/// The buckets, shared by every sign-in and every reservation in flight.
#[derive(Clone, Debug)]
pub(crate) struct Buckets(Arc<Table>);

impl Buckets {
    /// Empty buckets under a key drawn from the system's random source.
    pub(crate) fn new() -> io::Result<Self> {
        let mut key = [0u8; 32];
        getrandom::fill(&mut key).map_err(io::Error::other)?;
        Ok(Self(Arc::new(Table {
            key,
            buckets: Mutex::new(vec![Bucket::default(); BUCKETS]),
        })))
    }

    /// The bucket of `name`, lowercased.
    pub(crate) fn index(&self, name: &str) -> usize {
        let digest = Sha256::new()
            .chain_update(self.0.key)
            .chain_update(name.to_lowercase())
            .finalize();
        let mut first = [0u8; 8];
        first.copy_from_slice(&digest[..8]);
        (u64::from_le_bytes(first) % BUCKETS as u64) as usize
    }

    /// Finds room in `name`'s bucket and takes a reservation, in one critical section; or, with no room,
    /// a [`Refusal`]. A refusal is not a failure.
    pub(crate) fn check(&self, name: &str, now: Instant) -> Result<Reservation, Refusal> {
        let index = self.index(name);
        let mut buckets = lock(&self.0.buckets);
        let bucket = &mut buckets[index];
        if let Err(wait) = bucket.count.room(now, Some(LIMIT)) {
            return Err(bucket.refuse(now, wait));
        }
        bucket.count.reserve();
        drop(buckets);
        Ok(Reservation {
            table: Arc::clone(&self.0),
            index: Some(index),
            at: now,
        })
    }

    /// Empties `name`'s bucket, its refusals included. A reservation still in flight on it settles against
    /// the emptied count.
    pub(crate) fn clear(&self, name: &str) {
        let index = self.index(name);
        lock(&self.0.buckets)[index] = Bucket::default();
    }
}

/// One check's place in its bucket until the attempt's outcome settles it; a failure dated at its check if
/// dropped.
#[derive(Debug)]
pub(crate) struct Reservation {
    table: Arc<Table>,
    /// `None` once settled.
    index: Option<usize>,
    at: Instant,
}

impl Reservation {
    /// The attempt failed at `now`: the reservation becomes a failure.
    pub(crate) fn failed(mut self, now: Instant) {
        self.settle(Some(now));
    }

    /// The attempt succeeded: the reservation is released and no failure is cleared.
    pub(crate) fn succeeded(mut self) {
        self.settle(None);
    }

    fn settle(&mut self, failed: Option<Instant>) {
        let Some(index) = self.index.take() else {
            return;
        };
        let count = &mut lock(&self.table.buckets)[index].count;
        count.release();
        if let Some(at) = failed {
            count.fail(at);
        }
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        let at = self.at;
        self.settle(Some(at));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIN: Duration = Duration::from_secs(60);
    const HOUR: Duration = LIMIT.1;

    fn fail(b: &Buckets, name: &str, at: Instant) {
        b.check(name, at).expect("room").failed(at);
    }

    /// A name whose bucket isn't `name`'s.
    fn other(b: &Buckets, name: &str) -> String {
        (0..)
            .map(|i| format!("user{i}"))
            .find(|o| b.index(o) != b.index(name))
            .unwrap()
    }

    #[test]
    fn ten_failures_leave_no_room_until_an_hour_after_the_last() {
        let b = Buckets::new().unwrap();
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
        let b = Buckets::new().unwrap();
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
        let b = Buckets::new().unwrap();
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
        let b = Buckets::new().unwrap();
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
        let b = Buckets::new().unwrap();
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
        let b = Buckets::new().unwrap();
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
        let b = Buckets::new().unwrap();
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
        let (a, b) = (Buckets::new().unwrap(), Buckets::new().unwrap());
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
        let b = Buckets::new().unwrap();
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
        let b = Buckets::new().unwrap();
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
        let b = Buckets::new().unwrap();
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
        let b = Buckets::new().unwrap();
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
