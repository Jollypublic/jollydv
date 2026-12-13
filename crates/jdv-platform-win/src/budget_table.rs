//! The failure budget's reservations and its table (ADR-001 A2 decision 2).
//!
//! No OS call and no clock: every time is the caller's `now`. [`Budget::check`] runs before each `LogonUserW` call
//! and, in one critical section, finds room under its limit for the key and takes a [`Reservation`], so parallel
//! `/login`s cannot all pass before a failure is recorded. A reservation counts against the limit until
//! [`Reservation::failed`] makes it a failure or [`Reservation::succeeded`] releases it; one dropped unsettled (a
//! cancelled request, a panic) becomes a failure dated at its own check time. Each reservation holds the table, as
//! jdvd's login `Held` holds its limiter, so its `Drop` reaches it.
//!
//! The table holds at most [`MAX_KEYS`] keys (the bound of `/login`'s per-user table). When it is full, keys whose
//! window has passed and that hold no reservation are dropped, and a new key is then refused, whatever the policy.
//! The trade: about 1,024 junk names' failures inside one window deny every new name's
//! sign-in until that window passes; names already in the table keep their own budgets.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use crate::lockout_policy::{Count, Counter, FIXED, Policy};

/// The most keys the table holds.
pub const MAX_KEYS: usize = 1024;

/// What a check answers.
#[derive(Debug)]
pub enum Verdict {
    /// No room: answer 429 with `Retry-After` and do not call Windows.
    Refuse { retry_after: Duration },
    /// Room: call Windows and settle the reservation with its outcome.
    Allow(Reservation),
}

#[derive(Debug)]
struct Table {
    counter: Counter,
    counts: HashMap<String, Count>,
}

impl Table {
    /// The longest window any account's limit counts over: a key idle that long may be dropped.
    fn window(&self) -> Duration {
        let window = |local| self.counter.limit(local).map_or(FIXED.1, |(_, w)| w);
        window(true).max(window(false))
    }
}

fn lock(m: &Mutex<Table>) -> MutexGuard<'_, Table> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// The failure table, shared by every `/login` and every reservation in flight.
#[derive(Clone, Debug)]
pub struct Budget(Arc<Mutex<Table>>);

impl Budget {
    pub fn new(policy: Policy) -> Self {
        Self::with_fixed(policy, FIXED)
    }

    /// [`Budget::new`], with the configured `fixed` budget in [`FIXED`]'s place ([`Counter::with_fixed`]).
    pub fn with_fixed(policy: Policy, fixed: (u32, Duration)) -> Self {
        Self(Arc::new(Mutex::new(Table {
            counter: Counter::with_fixed(policy, fixed),
            counts: HashMap::new(),
        })))
    }

    /// Replaces the policy (the 15-minute re-read), keeping the fixed budget and every count and reservation.
    pub fn set_policy(&self, policy: Policy) {
        let mut table = lock(&self.0);
        table.counter = Counter::with_fixed(policy, table.counter.fixed());
    }

    /// Finds room for `key` under the limit for a `local` account or not, and takes a reservation; one critical
    /// section.
    pub fn check(&self, key: &str, local: bool, now: Instant) -> Verdict {
        let mut guard = lock(&self.0);
        let table = &mut *guard;
        let limit = table.counter.limit(local);
        if !table.counts.contains_key(key) && table.counts.len() >= MAX_KEYS {
            let window = table.window();
            table.counts.retain(|_, count| !count.idle(now, window));
            if table.counts.len() >= MAX_KEYS {
                return Verdict::Refuse {
                    retry_after: window,
                };
            }
        }
        let count = table.counts.entry(key.to_owned()).or_default();
        if let Err(retry_after) = count.room(now, limit) {
            return Verdict::Refuse { retry_after };
        }
        count.reserve();
        drop(guard);
        Verdict::Allow(Reservation {
            table: Arc::clone(&self.0),
            key: Some(key.to_owned()),
            at: now,
        })
    }
}

/// One check's place in the budget until its call's outcome settles it; a failure dated at its check if dropped.
#[derive(Debug)]
pub struct Reservation {
    table: Arc<Mutex<Table>>,
    /// `None` once settled.
    key: Option<String>,
    at: Instant,
}

impl Reservation {
    /// The call failed at `now`: the reservation becomes a failure.
    pub fn failed(mut self, now: Instant) {
        self.settle(Some(now));
    }

    /// The call succeeded: the reservation is released and no failure is cleared.
    pub fn succeeded(mut self) {
        self.settle(None);
    }

    fn settle(&mut self, failed: Option<Instant>) {
        let Some(key) = self.key.take() else {
            return;
        };
        let mut table = lock(&self.table);
        // A key with a reservation is never dropped, so it is there.
        if let Some(count) = table.counts.get_mut(&key) {
            count.release();
            if let Some(at) = failed {
                count.fail(at);
            }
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
    use std::sync::Barrier;
    use std::thread;

    use super::*;
    use crate::lockout_policy::RESERVED_WAIT;

    const MIN: Duration = Duration::from_secs(60);

    fn host(threshold: u32, minutes: u32) -> Policy {
        Policy::Host {
            threshold,
            window: MIN * minutes,
        }
    }

    fn allow(v: Verdict) -> Reservation {
        match v {
            Verdict::Allow(r) => r,
            Verdict::Refuse { retry_after } => panic!("refused, retry after {retry_after:?}"),
        }
    }

    fn refused(v: Verdict) -> Duration {
        match v {
            Verdict::Refuse { retry_after } => retry_after,
            Verdict::Allow(_) => panic!("allowed"),
        }
    }

    #[test]
    fn concurrent_checks_never_exceed_the_budget() {
        let budget = Budget::new(Policy::Unreadable);
        let now = Instant::now();
        let barrier = Arc::new(Barrier::new(16));
        let threads: Vec<_> = (0..16)
            .map(|_| {
                let (budget, barrier) = (budget.clone(), Arc::clone(&barrier));
                thread::spawn(move || {
                    barrier.wait();
                    budget.check("alice", true, now)
                })
            })
            .collect();
        // Every verdict, and so every reservation, is held until all are counted.
        let verdicts: Vec<_> = threads.into_iter().map(|t| t.join().unwrap()).collect();
        let allowed = verdicts
            .iter()
            .filter(|v| matches!(v, Verdict::Allow(_)))
            .count();
        assert_eq!(allowed, 2);
    }

    #[test]
    fn the_tenth_attempt_is_refused_with_no_further_call() {
        let budget = Budget::new(host(10, 10));
        let now = Instant::now();
        let mut calls = 0;
        for _ in 0..10 {
            if let Verdict::Allow(r) = budget.check("alice", true, now) {
                calls += 1;
                r.failed(now);
            }
        }
        assert_eq!(calls, 9);
        assert_eq!(refused(budget.check("alice", true, now)), MIN * 10);
    }

    #[test]
    fn a_dropped_reservation_is_a_failure_dated_at_its_check() {
        // Threshold 2: a budget of one failure in 10 minutes.
        let budget = Budget::new(host(2, 10));
        let t0 = Instant::now();
        let r = allow(budget.check("alice", true, t0));
        // Still in flight five minutes on, then cancelled.
        assert_eq!(
            refused(budget.check("alice", true, t0 + MIN * 5)),
            RESERVED_WAIT
        );
        drop(r);
        assert_eq!(refused(budget.check("alice", true, t0 + MIN * 5)), MIN * 5);
        allow(budget.check("alice", true, t0 + MIN * 10)).succeeded();
    }

    #[test]
    fn set_policy_keeps_counts_and_reservations() {
        let budget = Budget::new(host(10, 10));
        let t0 = Instant::now();
        for _ in 0..2 {
            allow(budget.check("alice", true, t0)).failed(t0);
        }
        let held = allow(budget.check("bob", true, t0));
        // Limit 2 in 15 minutes from now on.
        budget.set_policy(host(3, 15));
        assert_eq!(refused(budget.check("alice", true, t0)), MIN * 15);
        let second = allow(budget.check("bob", true, t0));
        assert_eq!(refused(budget.check("bob", true, t0)), RESERVED_WAIT);
        // The reservation taken before the change still settles into the table.
        drop(held);
        second.succeeded();
        let r = allow(budget.check("bob", true, t0 + MIN));
        assert_eq!(refused(budget.check("bob", true, t0 + MIN)), MIN * 14);
        r.succeeded();
    }

    #[test]
    fn a_success_frees_its_reservation_and_clears_nothing() {
        let budget = Budget::new(Policy::Unreadable);
        let t0 = Instant::now();
        allow(budget.check("alice", false, t0)).failed(t0);
        let r = allow(budget.check("alice", false, t0));
        assert_eq!(refused(budget.check("alice", false, t0)), MIN * 15);
        r.succeeded();
        let again = allow(budget.check("alice", false, t0 + MIN));
        // The failure still counts after the success.
        assert_eq!(refused(budget.check("alice", false, t0 + MIN)), MIN * 14);
        again.succeeded();
    }

    fn fill(budget: &Budget, now: Instant) {
        for i in 0..MAX_KEYS {
            allow(budget.check(&format!("junk{i}"), false, now)).failed(now);
        }
    }

    #[test]
    fn a_full_table_refuses_a_new_key() {
        let budget = Budget::new(Policy::Unreadable);
        let t0 = Instant::now();
        fill(&budget, t0);
        assert_eq!(refused(budget.check("alice", false, t0 + MIN)), MIN * 15);
        // A key already in the table keeps its own budget.
        allow(budget.check("junk0", false, t0 + MIN)).succeeded();
        // Once the window has passed the idle keys are dropped and a new key fits.
        allow(budget.check("alice", false, t0 + MIN * 15)).succeeded();
        assert_eq!(lock(&budget.0).counts.len(), 1);
    }

    #[test]
    fn a_key_with_a_live_reservation_is_never_dropped() {
        // Threshold 2: a budget of one failure for a local account.
        let budget = Budget::new(host(2, 15));
        let t0 = Instant::now();
        let held = allow(budget.check("held", true, t0));
        for i in 1..MAX_KEYS {
            allow(budget.check(&format!("junk{i}"), false, t0)).failed(t0);
        }
        let later = t0 + MIN * 60;
        allow(budget.check("alice", false, later)).succeeded();
        let table = lock(&budget.0);
        assert!(table.counts.contains_key("held"));
        assert_eq!(table.counts.len(), 2);
        drop(table);
        // Still counted: no room for a second check until it settles (its failure, dated at t0, has cleared).
        assert_eq!(refused(budget.check("held", true, later)), RESERVED_WAIT);
        drop(held);
        allow(budget.check("held", true, later)).succeeded();
    }
}
