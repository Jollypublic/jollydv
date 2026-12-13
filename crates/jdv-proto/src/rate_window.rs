//! A one-second rate window: it counts the events in the current second and says when they pass a cap.
//! No I/O: the caller passes `now`, a reading of the monotonic clock in microseconds or an `Instant`.

use std::time::{Duration, Instant};

/// A reading of the monotonic clock, as the rate window and the line throttle measure time: microseconds since the
/// clock's origin (`u64`), or an `Instant`.
pub trait MonotonicTime: Copy {
    /// The time from `earlier` to `self`; zero when `earlier` is later.
    fn saturating_duration_since(self, earlier: Self) -> Duration;
}

impl MonotonicTime for u64 {
    fn saturating_duration_since(self, earlier: Self) -> Duration {
        Duration::from_micros(self.saturating_sub(earlier))
    }
}

impl MonotonicTime for Instant {
    fn saturating_duration_since(self, earlier: Self) -> Duration {
        Instant::saturating_duration_since(&self, earlier)
    }
}

/// The events of one second, from the first event that finds no window open, against a cap.
#[derive(Debug, Clone)]
pub struct RateWindow<T> {
    cap: u32,
    /// The current window's start and the events counted in it.
    window: Option<(T, u32)>,
}

impl<T: MonotonicTime> RateWindow<T> {
    /// A window that allows `cap` events a second.
    pub fn new(cap: u32) -> Self {
        Self { cap, window: None }
    }

    /// Counts one event at `now`, and whether it is over the cap in its second. A window ends a second after its
    /// first event; the next event starts the next one.
    pub fn is_over_cap(&mut self, now: T) -> bool {
        let second = Duration::from_secs(1);
        if self
            .window
            .is_some_and(|(start, _)| now.saturating_duration_since(start) >= second)
        {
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
}
