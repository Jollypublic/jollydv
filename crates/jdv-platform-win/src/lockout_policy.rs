//! The failure budget's arithmetic (ADR-001 A2 decision 2).
//!
//! No OS call and no clock: every time is the caller's `now`. [`Counter`] turns the host's lockout policy, read
//! with `NetUserModalsGet` (level 3) by the caller, into the budget for one account; [`Count`] is one key's
//! failures and reservations, which `budget_table` holds. A key's count clears only after a whole window with no
//! failure for it, and a success changes nothing.

use std::time::{Duration, Instant};

/// The default fixed budget, for a name that is not local when the host has no threshold, or for any name when the
/// policy cannot be read: 2 failures in 15 minutes. A configuration value replaces it ([`Counter::with_fixed`]).
pub const FIXED: (u32, Duration) = (2, Duration::from_secs(15 * 60));

/// The wait while reservations alone fill a budget, with no failure recorded: one of them settles soon.
pub const RESERVED_WAIT: Duration = Duration::from_secs(1);

/// The host's lockout policy as the caller read it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Policy {
    /// The lockout threshold and its observation window. A threshold of 0 is Windows' "never lock out".
    Host { threshold: u32, window: Duration },
    /// No threshold: no budget for a local name.
    None,
    /// The policy could not be read: the fixed budget.
    Unreadable,
}

/// The budget for one host's policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Counter {
    policy: Policy,
    fixed: (u32, Duration),
}

impl Counter {
    /// The budget for `policy`, with [`FIXED`] as the fixed budget.
    pub fn new(policy: Policy) -> Self {
        Self::with_fixed(policy, FIXED)
    }

    /// The budget for `policy`, with `fixed` (failures, window) in [`FIXED`]'s place: the configuration value.
    pub fn with_fixed(policy: Policy, fixed: (u32, Duration)) -> Self {
        Self { policy, fixed }
    }

    /// The fixed budget this counter was made with.
    pub fn fixed(&self) -> (u32, Duration) {
        self.fixed
    }

    /// The budget for an account: the failures allowed and the window they are counted over, or `None` for no
    /// budget. A `local` name (`u`, `.\u`, `HOST\u`) gets the host's threshold less one over the host's window (0
    /// at threshold 1, so never any room). Any other name (`u@suffix`, another `X\u`) can reach the local `u`
    /// or a domain's account, so it gets the stricter of both: min(threshold less one, the fixed count)
    /// over max(the window, the fixed window), or the fixed budget with no threshold. Any name gets the fixed
    /// budget when the policy is unreadable.
    pub fn limit(&self, local: bool) -> Option<(u32, Duration)> {
        let (count, span) = self.fixed;
        match self.policy {
            Policy::Host { threshold: 0, .. } | Policy::None if local => None,
            Policy::Host { threshold: 0, .. } | Policy::None | Policy::Unreadable => {
                Some(self.fixed)
            }
            Policy::Host { threshold, window } if local => Some((threshold - 1, window)),
            Policy::Host { threshold, window } => {
                Some(((threshold - 1).min(count), window.max(span)))
            }
        }
    }
}

/// One key's count: the failures since the count last cleared, the newest one's time, and the reservations of
/// checks still in flight.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Count {
    failures: u32,
    last: Option<Instant>,
    reservations: u32,
}

impl Count {
    pub fn new() -> Self {
        Self::default()
    }

    /// `Ok` while failures plus reservations are below `limit`'s count; always `Ok` with no budget. A whole
    /// window since the last failure clears the count first. The error is the time until the recorded failures
    /// clear; with none recorded, [`RESERVED_WAIT`] when reservations fill the budget, or the whole window when
    /// nothing can (threshold 1).
    pub fn room(&mut self, now: Instant, limit: Option<(u32, Duration)>) -> Result<(), Duration> {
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

    /// Records one failure at `now`. A failure dated before the newest one (the table's dropped reservation, dated at
    /// its check) counts but does not move the window back. Only [`Count::room`] clears, so a failure recorded a
    /// whole window after the last one with no check between counts with them until the next check: the
    /// cautious side.
    pub fn fail(&mut self, now: Instant) {
        self.failures = self.failures.saturating_add(1);
        self.last = Some(self.last.map_or(now, |last| last.max(now)));
    }

    /// Takes one reservation; the caller has found [`Count::room`] first.
    pub fn reserve(&mut self) {
        self.reservations = self.reservations.saturating_add(1);
    }

    /// Gives one reservation back, on a success or before [`Count::fail`] records it.
    pub fn release(&mut self) {
        self.reservations = self.reservations.saturating_sub(1);
    }

    /// No reservation, and no failure in the whole `window` before `now`: the table may drop the key.
    pub fn idle(&self, now: Instant, window: Duration) -> bool {
        self.reservations == 0
            && self
                .last
                .is_none_or(|last| now.saturating_duration_since(last) >= window)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIN: Duration = Duration::from_secs(60);

    fn host(threshold: u32, minutes: u32) -> Counter {
        Counter::new(Policy::Host {
            threshold,
            window: MIN * minutes,
        })
    }

    /// How many failures fit under `limit` at `now` before a check finds no room.
    fn fits(limit: Option<(u32, Duration)>, now: Instant) -> u32 {
        let mut count = Count::new();
        let mut n = 0;
        while count.room(now, limit).is_ok() && n < 100 {
            count.fail(now);
            n += 1;
        }
        n
    }

    #[test]
    fn nine_fit_and_the_tenth_does_not_under_10_in_10() {
        let limit = host(10, 10).limit(true);
        assert_eq!(limit, Some((9, MIN * 10)));
        assert_eq!(fits(limit, Instant::now()), 9);
    }

    #[test]
    fn two_fit_and_the_third_does_not_under_3_in_15() {
        let limit = host(3, 15).limit(true);
        assert_eq!(limit, Some((2, MIN * 15)));
        assert_eq!(fits(limit, Instant::now()), 2);
    }

    #[test]
    fn unreadable_allows_two_in_15_minutes() {
        let limit = Counter::new(Policy::Unreadable).limit(true);
        assert_eq!(limit, Some((2, MIN * 15)));
        assert_eq!(fits(limit, Instant::now()), 2);
    }

    /// A name that is not local gets the stricter of the host's limit and the fixed one.
    #[test]
    fn a_non_local_name_gets_the_stricter_of_both_limits() {
        for (counter, limit) in [
            (host(10, 10), (2, MIN * 15)),
            (host(3, 30), (2, MIN * 30)),
            (host(2, 5), (1, MIN * 15)),
            (host(1, 5), (0, MIN * 15)),
            (host(0, 10), (2, MIN * 15)),
            (Counter::new(Policy::None), (2, MIN * 15)),
            (Counter::new(Policy::Unreadable), (2, MIN * 15)),
        ] {
            assert_eq!(counter.limit(false), Some(limit), "{counter:?}");
        }
    }

    #[test]
    fn a_configured_fixed_budget_replaces_two_in_15() {
        let fixed = (5, MIN * 60);
        let unreadable = Counter::with_fixed(Policy::Unreadable, fixed);
        assert_eq!(unreadable.fixed(), fixed);
        assert_eq!(unreadable.limit(true), Some(fixed));
        let none = Counter::with_fixed(Policy::None, fixed);
        assert_eq!((none.limit(true), none.limit(false)), (None, Some(fixed)));
        let host = Counter::with_fixed(host(10, 10).policy, fixed);
        assert_eq!(host.limit(false), Some((5, MIN * 60)));
        assert_eq!(host.limit(true), Some((9, MIN * 10)));
    }

    #[test]
    fn no_threshold_always_has_room() {
        let now = Instant::now();
        for counter in [Counter::new(Policy::None), host(0, 10)] {
            let limit = counter.limit(true);
            assert_eq!(limit, None);
            let mut count = Count::new();
            for _ in 0..1000 {
                count.fail(now);
                count.reserve();
            }
            assert_eq!(count.room(now, limit), Ok(()));
        }
    }

    #[test]
    fn a_failure_inside_the_window_restarts_the_wait() {
        let t0 = Instant::now();
        let limit = Some((2, MIN * 15));
        let mut count = Count::new();
        count.fail(t0);
        count.fail(t0 + MIN * 10);
        // A whole window after the first failure, the second still counts.
        assert_eq!(count.room(t0 + MIN * 16, limit), Err(MIN * 9));
        assert_eq!(count.room(t0 + MIN * 25, limit), Ok(()));
    }

    #[test]
    fn a_whole_quiet_window_clears_the_count() {
        let t0 = Instant::now();
        let window = MIN * 15;
        let limit = Some((2, window));
        let mut count = Count::new();
        count.fail(t0);
        count.fail(t0);
        assert!(
            count
                .room(t0 + window - Duration::from_secs(1), limit)
                .is_err()
        );
        let t1 = t0 + window;
        assert_eq!(count.room(t1, limit), Ok(()));
        // Cleared, not just waiting: two more fit again, and only two.
        count.fail(t1);
        assert_eq!(count.room(t1, limit), Ok(()));
        count.fail(t1);
        assert_eq!(count.room(t1, limit), Err(window));
    }

    #[test]
    fn threshold_1_never_has_room() {
        let t0 = Instant::now();
        let limit = host(1, 30).limit(true);
        assert_eq!(limit, Some((0, MIN * 30)));
        let mut count = Count::new();
        for t in [t0, t0 + MIN * 31, t0 + MIN * 600] {
            assert_eq!(count.room(t, limit), Err(MIN * 30));
        }
    }

    #[test]
    fn the_wait_is_the_time_to_clear() {
        let t0 = Instant::now();
        let limit = Some((2, MIN * 15));
        let mut count = Count::new();
        count.fail(t0);
        count.fail(t0 + MIN);
        assert_eq!(count.room(t0 + MIN * 5, limit), Err(MIN * 11));
        assert_eq!(count.room(t0 + MIN * 16, limit), Ok(()));
    }

    #[test]
    fn reservations_count_against_the_limit_and_a_success_clears_nothing() {
        let t0 = Instant::now();
        let window = MIN * 15;
        let limit = Some((2, window));
        let mut count = Count::new();
        count.fail(t0);
        count.reserve();
        assert_eq!(count.room(t0, limit), Err(window));
        // The reservation succeeds: it is released and the failure still counts.
        count.release();
        assert_eq!(count.room(t0, limit), Ok(()));
        count.fail(t0 + MIN);
        assert_eq!(count.room(t0 + MIN * 2, limit), Err(MIN * 14));
    }

    #[test]
    fn an_older_failure_does_not_move_the_window_back() {
        let t0 = Instant::now();
        let window = MIN * 15;
        let mut count = Count::new();
        count.fail(t0 + MIN * 5);
        count.fail(t0);
        assert_eq!(count.room(t0 + MIN * 6, Some((2, window))), Err(MIN * 14));
    }
}
