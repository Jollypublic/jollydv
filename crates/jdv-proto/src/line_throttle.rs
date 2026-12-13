//! A throttle for repeated log lines: either the first line in full and then a count, or one summary line per
//! window, so that a flood of one refusal writes a bounded number of lines.
//! No I/O: the caller passes `now`, a reading of the monotonic clock in microseconds or an `Instant`.

use crate::rate_window::MonotonicTime;
use std::time::Duration;

/// Lines about one kind of event, at most one per `period`. A throttle is used in one of two modes:
/// [`LineThrottle::first_then_count`], where an event's own line is due or the event is held and counted, or
/// [`LineThrottle::add`] with [`LineThrottle::summary`], where events are only counted and a line reports the count.
#[derive(Debug, Clone)]
pub struct LineThrottle<T> {
    period: Duration,
    /// When the last line was due.
    last: Option<T>,
    /// The events counted since then.
    held: u64,
}

impl<T: MonotonicTime> LineThrottle<T> {
    /// A throttle that lets one line through each `period`.
    pub fn new(period: Duration) -> Self {
        Self {
            period,
            last: None,
            held: 0,
        }
    }

    /// Whether a line is due at `now`: there was none yet, or the last was at least `period` ago.
    fn is_due(&self, now: T) -> bool {
        self.last
            .is_none_or(|t| now.saturating_duration_since(t) >= self.period)
    }

    /// One event at `now`. `Some(n)`: its line is due, after `n` events with none; `None`: it is held and counted.
    pub fn first_then_count(&mut self, now: T) -> Option<u64> {
        if !self.is_due(now) {
            self.held = self.held.saturating_add(1);
            return None;
        }
        self.last = Some(now);
        Some(std::mem::take(&mut self.held))
    }

    /// Counts one event, for the next [`LineThrottle::summary`].
    pub fn add(&mut self) {
        self.held = self.held.saturating_add(1);
    }

    /// The count, taken, when it isn't zero and its line is due at `now`, or `now_anyway`.
    pub fn summary(&mut self, now: T, now_anyway: bool) -> Option<u64> {
        if self.held == 0 || !(now_anyway || self.is_due(now)) {
            return None;
        }
        self.last = Some(now);
        Some(std::mem::take(&mut self.held))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    const MINUTE: Duration = Duration::from_secs(60);

    /// A copy of jdvd's sign-in limiter's `refusal_line`, on its own state.
    #[derive(Default)]
    struct RefusalLines((Option<Instant>, u32));

    impl RefusalLines {
        fn refusal_line(&mut self, now: Instant) -> Option<u32> {
            let (last, held) = &mut self.0;
            match *last {
                Some(at) if now.saturating_duration_since(at) < MINUTE => {
                    *held += 1;
                    None
                }
                _ => {
                    *last = Some(now);
                    Some(std::mem::take(held))
                }
            }
        }
    }

    /// A copy of the file relay's `Tally`.
    #[derive(Default)]
    struct Tally {
        n: u64,
        last: Option<Instant>,
    }

    impl Tally {
        fn add(&mut self) {
            self.n = self.n.saturating_add(1);
        }

        fn take(&mut self, now: Instant, now_anyway: bool) -> Option<u64> {
            let due = now_anyway
                || self
                    .last
                    .is_none_or(|t| now.saturating_duration_since(t) >= MINUTE);
            if self.n == 0 || !due {
                return None;
            }
            self.last = Some(now);
            Some(std::mem::take(&mut self.n))
        }
    }

    /// Seconds from the start: a burst, the minute's last instant and its edge, a quiet gap, and another burst.
    const SCRIPT: [u64; 14] = [0, 0, 1, 30, 59, 60, 60, 61, 119, 120, 300, 300, 301, 361];

    #[test]
    fn first_then_count_gives_refusal_lines_lines_at_their_times() {
        let t0 = Instant::now();
        let (mut old, mut new) = (RefusalLines::default(), LineThrottle::new(MINUTE));
        for s in SCRIPT {
            let now = t0 + Duration::from_secs(s);
            assert_eq!(
                new.first_then_count(now),
                old.refusal_line(now).map(u64::from),
                "at {s} s"
            );
        }
    }

    #[test]
    fn summary_gives_the_tallys_lines_at_their_times() {
        let t0 = Instant::now();
        let (mut old, mut new) = (Tally::default(), LineThrottle::new(MINUTE));
        // At each step: whether an event comes first, then the line asked for, forced on every fifth.
        for (i, s) in SCRIPT.iter().enumerate() {
            let now = t0 + Duration::from_secs(*s);
            if i % 3 != 2 {
                old.add();
                new.add();
            }
            let anyway = i % 5 == 4;
            assert_eq!(new.summary(now, anyway), old.take(now, anyway), "at {s} s");
        }
    }
}
