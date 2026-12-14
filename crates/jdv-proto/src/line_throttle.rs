//! A throttle for repeated log lines: either the first line in full and then a count, or one summary line per
//! window, so that a flood of one refusal writes a bounded number of lines.
//! No I/O: the caller passes `now`, a reading of the monotonic clock in microseconds or an `Instant`.

use crate::rate_window::MonotonicReading;
use std::time::Duration;

/// Lines about one kind of event, at most one per `period`. A throttle is used in one of three modes:
/// [`LineThrottle::first_then_count`], where an event's own line is due or the event is held and counted;
/// [`LineThrottle::add`] with [`LineThrottle::summary`], where events are only counted and a line reports the count;
/// or [`LineThrottle::add_at`] with [`LineThrottle::due_at`] and [`LineThrottle::take`], where the line for the
/// events held is due a `period` after the first of them.
#[derive(Debug, Clone, Copy)]
pub struct LineThrottle<T> {
    period: Duration,
    /// When the last line was due.
    last: Option<T>,
    /// The events counted since then.
    held: u64,
}

impl<T: MonotonicReading> LineThrottle<T> {
    /// A throttle that lets one line through each `period`.
    pub fn new(period: Duration) -> Self {
        Self {
            period,
            last: None,
            held: 0,
        }
    }

    /// A throttle whose last line was at `now`: the next is due a `period` later.
    pub fn starting_at(period: Duration, now: T) -> Self {
        let mut t = Self::new(period);
        t.last = Some(now);
        t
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

    /// Counts one event at `now`; the first one held starts the `period` its line waits for.
    pub fn add_at(&mut self, now: T) {
        if self.held == 0 {
            self.last = Some(now);
        }
        self.add();
    }

    /// When the line for the events held is due: a `period` after the first of them; `None` when none is held.
    pub fn due_at(&self) -> Option<T> {
        let first = self.last.filter(|_| self.held > 0)?;
        first.checked_add(self.period)
    }

    /// The events held, taken, for their line.
    pub fn take(&mut self) -> u64 {
        std::mem::take(&mut self.held)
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

    /// A copy of jdvd's agent-log `Drain::report`, its last report starting at the drain's creation.
    fn report(drain: &mut (u64, Instant), now: Instant, force: bool) -> Option<u64> {
        let (suppressed, last_report) = drain;
        if *suppressed == 0 || !(force || now.saturating_duration_since(*last_report) >= MINUTE) {
            return None;
        }
        *last_report = now;
        Some(std::mem::take(suppressed))
    }

    #[test]
    fn a_summary_started_at_creation_is_the_agent_logs_drain() {
        let t0 = Instant::now();
        let (mut old, mut new) = ((0, t0), LineThrottle::starting_at(MINUTE, t0));
        for (i, s) in SCRIPT.iter().enumerate() {
            let now = t0 + Duration::from_secs(*s);
            if i % 4 != 3 {
                old.0 += 1;
                new.add();
            }
            assert_eq!(
                new.summary(now, i == 7),
                report(&mut old, now, i == 7),
                "at {s} s"
            );
        }
    }

    #[test]
    fn the_first_events_period_is_the_servers_refusals() {
        // A copy of jdvd's `server::Refusals`, its counts as one: due a minute after the first refusal, then
        // written and started over.
        let t0 = Instant::now();
        let (mut old, mut new) = ((0, None::<Instant>), LineThrottle::new(MINUTE));
        for (i, s) in SCRIPT.iter().enumerate() {
            let now = t0 + Duration::from_secs(*s);
            if old.1.is_some_and(|t| now >= t + MINUTE) {
                assert_eq!(
                    new.take(),
                    std::mem::take(&mut old).0,
                    "the deadline's write at {s} s"
                );
            }
            if i % 3 != 1 {
                old.0 += 1;
                old.1.get_or_insert(now);
                new.add_at(now);
            }
            assert_eq!(new.due_at(), old.1.map(|t| t + MINUTE), "at {s} s");
        }
    }

    /// A copy of jdvd's `Bucket::refuse` logging: the refusals since the bucket's line, this one included.
    fn bucket_log(logged: &mut Option<Instant>, refused: &mut u32, now: Instant) -> Option<u32> {
        *refused = refused.saturating_add(1);
        let due = logged.is_none_or(|at| now.saturating_duration_since(at) >= MINUTE);
        due.then(|| {
            *logged = Some(now);
            std::mem::take(refused)
        })
    }

    /// A copy of the audio relay's `drop_line`, on the monotonic clock's microseconds.
    fn drop_line(last_line: &mut Option<u64>, unlogged: &mut u64, now_us: u64) -> Option<u64> {
        if *unlogged == 0 || last_line.is_some_and(|t| now_us.saturating_sub(t) < 60_000_000) {
            return None;
        }
        *last_line = Some(now_us);
        Some(std::mem::take(unlogged))
    }

    #[test]
    fn the_buckets_count_and_the_audio_drop_line_in_microseconds() {
        let t0 = Instant::now();
        let (mut logged, mut refused, mut bucket) = (None, 0, LineThrottle::new(MINUTE));
        let (mut last_line, mut unlogged, mut drops) = (None, 0, LineThrottle::new(MINUTE));
        for (i, s) in SCRIPT.iter().enumerate() {
            let (now, now_us) = (t0 + Duration::from_secs(*s), s * 1_000_000);
            let line = bucket.first_then_count(now).map(|n| n + 1);
            assert_eq!(
                line,
                bucket_log(&mut logged, &mut refused, now).map(u64::from),
                "at {s} s"
            );
            if i % 3 != 2 {
                unlogged += 1;
                drops.add();
            }
            assert_eq!(
                drops.summary(now_us, false),
                drop_line(&mut last_line, &mut unlogged, now_us),
                "at {s} s"
            );
        }
        assert_eq!(LineThrottle::<u64>::new(MINUTE).due_at(), None);
    }
}
