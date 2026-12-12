//! The host's monotonic clock in microseconds: the trait a time source implements, a fake for tests, and on Unix
//! the read of `CLOCK_MONOTONIC`. jdvd and the agent subtract each other's stamps, so both read the host's clock,
//! never one that counts from each process's start. On Windows the source is `jdv-platform-win`'s `Win32Clock`,
//! which implements [`MonotonicClock`]; this crate holds no `unsafe`.
#![forbid(unsafe_code)]

use std::sync::atomic::{AtomicU64, Ordering};

/// The host's monotonic clock.
pub trait MonotonicClock {
    /// Microseconds since an arbitrary start; never goes back.
    fn now_us(&self) -> u64;
}

/// Microseconds on `CLOCK_MONOTONIC`, the host's clock, which jdvd and the agent stamp their hops with.
#[cfg(unix)]
pub fn monotonic_us() -> u64 {
    let t = rustix::time::clock_gettime(rustix::time::ClockId::Monotonic);
    (t.tv_sec as u64) * 1_000_000 + (t.tv_nsec as u64) / 1_000
}

/// A clock for tests: it reads what it was set to and moves only when told.
#[derive(Debug, Default)]
pub struct FakeClock(AtomicU64);

impl FakeClock {
    /// A clock that reads `now_us` until it is moved.
    pub fn new(now_us: u64) -> Self {
        Self(AtomicU64::new(now_us))
    }

    /// Moves the clock on by `us`.
    pub fn advance(&self, us: u64) {
        self.0.fetch_add(us, Ordering::Relaxed);
    }
}

impl MonotonicClock for FakeClock {
    fn now_us(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
}

#[cfg(test)]
mod tests {
    use super::{FakeClock, MonotonicClock};

    #[test]
    fn the_fake_moves_only_when_told() {
        let clock = FakeClock::new(5);
        assert_eq!(clock.now_us(), 5);
        assert_eq!(clock.now_us(), 5, "a second reading, with no move between");
        clock.advance(7);
        assert_eq!(clock.now_us(), 12);
        assert_eq!(clock.now_us(), 12);
        clock.advance(0);
        assert_eq!(clock.now_us(), 12);
        assert_eq!(FakeClock::default().now_us(), 0);
    }

    /// The origin is the host's `CLOCK_MONOTONIC`, read here directly through rustix. `std::time::Instant` reads
    /// the same clock on Linux but exposes no reading of it, only differences, so it could not pin the origin.
    #[cfg(unix)]
    #[test]
    fn a_reading_lies_between_two_direct_readings_of_clock_monotonic() {
        use rustix::time::{ClockId, clock_gettime};
        let ns = |t: rustix::time::Timespec| t.tv_sec as u128 * 1_000_000_000 + t.tv_nsec as u128;
        let before = ns(clock_gettime(ClockId::Monotonic));
        let reading = u128::from(super::monotonic_us());
        let after = ns(clock_gettime(ClockId::Monotonic));
        // A whole microsecond: the reading's start is at or before `after`, and its end after `before`.
        assert!(reading * 1_000 <= after, "{reading} us is after {after} ns");
        assert!(
            (reading + 1) * 1_000 > before,
            "{reading} us is before {before} ns"
        );
    }
}
