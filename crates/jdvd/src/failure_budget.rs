//! Failure budgets: the failed attempts counted for each key, and the policies that bound how many keys are kept,
//! hashed into buckets or named one by one, so that a flood of failures cannot grow memory without limit.
//!
//! No I/O and no clock: every time is the caller's `now`. [`FailureBudget::check`] finds room under the policy's
//! limit and takes a [`Reservation`] in one critical section, so parallel attempts can't all pass before a failure
//! is counted. A reservation counts against the limit until [`Reservation::failed`] makes it a failure or
//! [`Reservation::succeeded`] releases it; one dropped unsettled (a cancelled request, a panic) is a failure dated at
//! its own check. Each reservation holds the budget, so its `Drop` reaches it.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::sign_in::lock;

pub(crate) mod hashed_buckets;
#[cfg(any(windows, test))]
pub(crate) mod named_keys;

/// The wait while reservations alone fill a budget, with no failure recorded: one of them settles soon.
pub(crate) const RESERVED_WAIT: Duration = Duration::from_secs(1);

/// One key's count: the failures since the count last cleared, the newest one's time, and the reservations of
/// checks still in flight.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Count {
    failures: u32,
    last: Option<Instant>,
    reservations: u32,
}

impl Count {
    /// `Ok` while failures plus reservations are below `limit`'s count; always `Ok` with no budget. A whole
    /// window since the last failure clears the count first. The error is the time until the recorded failures
    /// clear; with none recorded, [`RESERVED_WAIT`] when reservations fill the budget, or the whole window when
    /// nothing can (threshold 1).
    pub(crate) fn room(
        &mut self,
        now: Instant,
        limit: Option<(u32, Duration)>,
    ) -> Result<(), Duration> {
        let Some((max, window)) = limit else {
            return Ok(());
        };
        if self
            .last
            .is_some_and(|last| now.saturating_duration_since(last) >= window)
        {
            self.failures = 0;
            self.last = None;
        }
        if self.failures.saturating_add(self.reservations) < max {
            return Ok(());
        }
        match self.last {
            Some(last) => Err((last + window).saturating_duration_since(now)),
            None if self.reservations > 0 => Err(RESERVED_WAIT),
            None => Err(window),
        }
    }

    /// Records one failure at `now`. A failure dated before the newest one (a dropped reservation, dated at its
    /// check) counts but does not move the window back. Only [`Count::room`] clears, so a failure recorded a whole
    /// window after the last one with no check between counts with them until the next check: the cautious side.
    pub(crate) fn fail(&mut self, now: Instant) {
        self.failures = self.failures.saturating_add(1);
        self.last = Some(self.last.map_or(now, |last| last.max(now)));
    }

    /// Takes one reservation; the caller has found [`Count::room`] first.
    pub(crate) fn reserve(&mut self) {
        self.reservations = self.reservations.saturating_add(1);
    }

    /// Gives one reservation back, on a success or before [`Count::fail`] records it.
    pub(crate) fn release(&mut self) {
        self.reservations = self.reservations.saturating_sub(1);
    }

    /// No reservation, and no failure in the whole `window` before `now`: the policy may drop the key.
    #[cfg(any(windows, test))]
    pub(crate) fn idle(&self, now: Instant, window: Duration) -> bool {
        self.reservations == 0
            && self
                .last
                .is_none_or(|last| now.saturating_duration_since(last) >= window)
    }
}

/// Where a budget keeps its counts, and the limit a check meets: [`hashed_buckets::HashedBuckets`], or the Windows
/// sign-in's `named_keys::NamedKeys`.
pub(crate) trait BudgetPolicy {
    /// What a check is asked with.
    type Ask<'a>;
    /// Where a reservation's count is kept until it settles.
    type Slot;
    /// What a check answers when there is no room.
    type Refusal;

    /// Finds room for `ask` at `now` and takes a reservation on its count; or, with no room, the refusal.
    fn reserve(&mut self, ask: Self::Ask<'_>, now: Instant) -> Result<Self::Slot, Self::Refusal>;

    /// The count a reservation on `slot` settles against, if the policy still keeps it.
    fn count(&mut self, slot: &Self::Slot) -> Option<&mut Count>;
}

/// The counts under a policy, shared by every check and every reservation in flight.
#[derive(Debug)]
pub(crate) struct FailureBudget<K>(Arc<Mutex<K>>);

impl<K> Clone for FailureBudget<K> {
    fn clone(&self) -> Self {
        Self(Arc::clone(&self.0))
    }
}

impl<K: BudgetPolicy> From<K> for FailureBudget<K> {
    fn from(policy: K) -> Self {
        Self(Arc::new(Mutex::new(policy)))
    }
}

impl<K: BudgetPolicy> FailureBudget<K> {
    /// Finds room for `ask` and takes a reservation, in one critical section; or, with no room, the policy's
    /// refusal. A refusal is not a failure.
    pub(crate) fn check(
        &self,
        ask: K::Ask<'_>,
        now: Instant,
    ) -> Result<Reservation<K>, K::Refusal> {
        let slot = lock(&self.0).reserve(ask, now)?;
        Ok(Reservation {
            budget: Arc::clone(&self.0),
            slot: Some(slot),
            at: now,
        })
    }
}

/// One check's place in its count until the attempt's outcome settles it; a failure dated at its check if dropped.
#[derive(Debug)]
pub(crate) struct Reservation<K: BudgetPolicy> {
    budget: Arc<Mutex<K>>,
    /// `None` once settled.
    slot: Option<K::Slot>,
    at: Instant,
}

impl<K: BudgetPolicy> Reservation<K> {
    /// The attempt failed at `now`: the reservation becomes a failure.
    pub(crate) fn failed(mut self, now: Instant) {
        self.settle(Some(now));
    }

    /// The attempt succeeded: the reservation is released and no failure is cleared.
    pub(crate) fn succeeded(mut self) {
        self.settle(None);
    }

    fn settle(&mut self, failed: Option<Instant>) {
        let Some(slot) = self.slot.take() else {
            return;
        };
        let mut policy = lock(&self.budget);
        // A count with a reservation is never dropped, so it is there.
        if let Some(count) = policy.count(&slot) {
            count.release();
            if let Some(at) = failed {
                count.fail(at);
            }
        }
    }
}

impl<K: BudgetPolicy> Drop for Reservation<K> {
    fn drop(&mut self) {
        let at = self.at;
        self.settle(Some(at));
    }
}

#[cfg(test)]
mod tests;
