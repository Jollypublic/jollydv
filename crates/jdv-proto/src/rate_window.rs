//! A one-second rate window: it counts the events in the current second and says when they pass a cap.
//! No I/O: the caller passes `now`, a reading of the monotonic clock in microseconds or an `Instant`.

use std::time::{Duration, Instant};

/// A reading of the monotonic clock, as the rate window and the line throttle measure time: microseconds since the
/// clock's origin (`u64`), or an `Instant`.
pub trait MonotonicReading: Copy {
    /// The time from `earlier` to `self`; zero when `earlier` is later.
    fn saturating_duration_since(self, earlier: Self) -> Duration;

    /// The reading `d` after `self`; `None` past the type's range.
    fn checked_add(self, d: Duration) -> Option<Self>;
}

impl MonotonicReading for u64 {
    fn saturating_duration_since(self, earlier: Self) -> Duration {
        Duration::from_micros(self.saturating_sub(earlier))
    }

    fn checked_add(self, d: Duration) -> Option<Self> {
        u64::try_from(d.as_micros())
            .ok()
            .and_then(|us| u64::checked_add(self, us))
    }
}

impl MonotonicReading for Instant {
    fn saturating_duration_since(self, earlier: Self) -> Duration {
        Instant::saturating_duration_since(&self, earlier)
    }

    fn checked_add(self, d: Duration) -> Option<Self> {
        Instant::checked_add(&self, d)
    }
}

/// The events of one second (or of another length), from the first event that finds no window open, against a cap.
#[derive(Debug, Clone)]
pub struct RateWindow<T> {
    cap: u32,
    length: Duration,
    /// The current window's start and the events counted in it.
    window: Option<(T, u32)>,
}

impl<T: MonotonicReading> RateWindow<T> {
    /// A window that allows `cap` events a second.
    pub fn new(cap: u32) -> Self {
        Self::with_length(cap, Duration::from_secs(1))
    }

    /// A window that allows `cap` events each `length`.
    pub fn with_length(cap: u32, length: Duration) -> Self {
        Self {
            cap,
            length,
            window: None,
        }
    }

    /// A one-second window of `cap` events that is already open at `now`, with no event counted.
    pub fn starting_at(cap: u32, now: T) -> Self {
        let mut w = Self::new(cap);
        w.window = Some((now, 0));
        w
    }

    /// Whether a window is open and has ended at `now`, so that the next event starts the next one.
    pub fn has_ended(&self, now: T) -> bool {
        let length = self.length;
        self.window
            .is_some_and(|(start, _)| now.saturating_duration_since(start) >= length)
    }

    /// When the open window ends; `None` when none is open.
    pub fn ends_at(&self) -> Option<T> {
        self.window
            .and_then(|(start, _)| start.checked_add(self.length))
    }

    /// Counts one event at `now`, and whether it is over the cap in its window. A window ends its length after its
    /// first event; the next event starts the next one.
    pub fn is_over_cap(&mut self, now: T) -> bool {
        if self.has_ended(now) {
            self.window = None;
        }
        let (_, n) = self.window.get_or_insert((now, 0));
        *n = n.saturating_add(1);
        *n > self.cap
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A copy of jdvd's `ControlRate` for control messages alone, with `now` passed in: its window opens when it is
    /// made, and `count` is true while the message is allowed.
    struct ControlRate {
        start: Instant,
        control: u32,
    }

    impl ControlRate {
        fn new(now: Instant) -> Self {
            Self {
                start: now,
                control: 0,
            }
        }

        fn count(&mut self, now: Instant) -> bool {
            if now.duration_since(self.start) >= Duration::from_secs(1) {
                (self.start, self.control) = (now, 0);
            }
            self.control = self.control.saturating_add(1);
            self.control <= 200
        }
    }

    /// Events at these offsets from the start, in milliseconds: the cap, one over it, the window's last instant,
    /// its edge, and a later second.
    fn script() -> Vec<u64> {
        let mut at = vec![0; 200];
        at.extend([0, 500, 999, 1000]);
        at.extend(std::iter::repeat_n(1000, 200));
        at.extend([1999, 2000, 2001, 5000]);
        at
    }

    #[test]
    fn is_over_cap_is_control_rates_refusal_at_and_across_the_edge() {
        let t0 = Instant::now();
        let (mut old, mut new) = (ControlRate::new(t0), RateWindow::new(200));
        for ms in script() {
            let now = t0 + Duration::from_millis(ms);
            assert_eq!(new.is_over_cap(now), !old.count(now), "at {ms} ms");
        }
    }

    #[test]
    fn microseconds_count_as_instants_do() {
        let t0 = Instant::now();
        let (mut us, mut instant) = (RateWindow::new(3), RateWindow::new(3));
        for ms in [0, 1, 2, 3, 999, 1000, 1001, 1002, 1003, 2003, 1500] {
            let over = instant.is_over_cap(t0 + Duration::from_millis(ms));
            assert_eq!(us.is_over_cap(ms * 1000), over, "at {ms} ms");
        }
    }

    /// A copy of jdvd's whole `ControlRate` (0 a control message, 1 a skipped one, 2 an ack): two caps on one
    /// window, opened when it is made, that any message at or past its end restarts.
    fn control_rate(state: &mut (Instant, [u32; 2]), now: Instant, kind: usize) -> bool {
        if now.duration_since(state.0) >= Duration::from_secs(1) {
            *state = (now, [0, 0]);
        }
        let Some(n) = state.1.get_mut(kind) else {
            return true;
        };
        *n = n.saturating_add(1);
        *n <= [200, 100][kind]
    }

    #[test]
    fn two_windows_started_and_restarted_together_are_the_shared_control_rate() {
        let t0 = Instant::now();
        let (mut old, start) = ((t0, [0, 0]), |now| {
            [
                RateWindow::starting_at(200, now),
                RateWindow::starting_at(100, now),
            ]
        });
        let mut new = start(t0);
        // (ms, kind): a late first message, a flood of each kind, and acks that restart the window.
        let mut script = vec![(500, 0), (1200, 2)];
        script.extend([(1300, 0); 201].into_iter().chain([(1400, 1); 101]));
        script.extend([(2199, 0), (2200, 2), (2300, 0), (2300, 1)]);
        for (ms, kind) in script {
            let now = t0 + Duration::from_millis(ms);
            if new[0].has_ended(now) {
                new = start(now);
            }
            let over = new.get_mut(kind).is_some_and(|w| w.is_over_cap(now));
            assert_eq!(over, !control_rate(&mut old, now, kind), "at {ms} ms");
        }
    }

    /// A copy of the file relay's `Rate::over_in`, its window `len` long from its first message.
    fn over_in(rate: &mut Option<(Instant, u32)>, now: Instant, cap: u32, len: Duration) -> bool {
        if rate.is_some_and(|(t, _)| now.saturating_duration_since(t) >= len) {
            *rate = None;
        }
        let (_, n) = rate.get_or_insert((now, 0));
        *n = n.saturating_add(1);
        *n > cap
    }

    #[test]
    fn a_window_of_another_length_is_the_file_relays_over_in() {
        let (t0, minute) = (Instant::now(), Duration::from_secs(60));
        let (mut old, mut new) = (None, RateWindow::with_length(10, minute));
        for s in [0, 0, 1, 5, 9, 20, 30, 40, 50, 59, 59, 60, 61, 119, 120, 200] {
            let now = t0 + Duration::from_secs(s);
            assert_eq!(
                new.is_over_cap(now),
                over_in(&mut old, now, 10, minute),
                "at {s} s"
            );
        }
    }

    #[test]
    fn closing_an_ended_window_and_reading_its_end_are_the_clipboard_relays() {
        // A copy of the clipboard relay's `Side::expire`; its count is `over_in`'s, at 50 a second.
        let expire = |w: &mut Option<(Instant, u32)>, now| {
            if w.is_some_and(|(t, _)| now >= t + Duration::from_secs(1)) {
                *w = None;
            }
        };
        let (t0, second) = (Instant::now(), Duration::from_secs(1));
        let (mut old, mut new) = (None, RateWindow::new(50));
        // (ms, a message, or else the deadline's expiry alone)
        let mut script = vec![(0, false), (10, true)];
        script.extend([(20, true); 50]);
        script.extend([
            (1009, false),
            (1010, false),
            (1500, false),
            (1600, true),
            (2600, false),
            (2601, true),
        ]);
        for (ms, message) in script {
            let now = t0 + Duration::from_millis(ms);
            if message {
                expire(&mut old, now);
                assert_eq!(
                    new.is_over_cap(now),
                    over_in(&mut old, now, 50, second),
                    "at {ms} ms"
                );
            } else if new.has_ended(now) {
                new = RateWindow::new(50);
            }
            expire(&mut old, now);
            assert_eq!(new.ends_at(), old.map(|(t, _)| t + second), "at {ms} ms");
        }
        assert_eq!(RateWindow::starting_at(1, u64::MAX - 5).ends_at(), None);
    }
}
