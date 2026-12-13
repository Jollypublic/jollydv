//! The clock jdvd reads to stamp the agent's hops.

/// Microseconds on CLOCK_MONOTONIC, the clock the agent stamps its hops with.
#[cfg(unix)]
pub use jdv_clock::monotonic_us;

/// Microseconds on `QueryPerformanceCounter`, the clock the agent stamps its hops with: the same
/// `Win32Clock`, so a stamp from the agent and one from jdvd subtract to a delay.
/// Zero if the counter's frequency can't be read, as in the agent.
#[cfg(windows)]
pub fn monotonic_us() -> u64 {
    use jdv_platform_win::console_query::Win32Clock;
    static CLOCK: std::sync::OnceLock<Option<Win32Clock>> = std::sync::OnceLock::new();
    read_us(CLOCK.get_or_init(|| Win32Clock::new().ok()).as_ref())
}

/// One reading of `clock`, 0 without one.
#[cfg(any(windows, test))]
fn read_us(clock: Option<&impl jdv_clock::MonotonicClock>) -> u64 {
    clock.map_or(0, jdv_clock::MonotonicClock::now_us)
}

#[cfg(test)]
mod tests {
    use super::read_us;
    use jdv_clock::FakeClock;

    /// A counter-style clock far from zero (host uptime): the agent's stamp and jdvd's receive stamp
    /// subtract to the real delay, where the old per-process origin made it 0 (#1924).
    #[test]
    fn one_counter_clock_gives_the_real_delay() {
        let host = FakeClock::new(5_000_000_000);
        let sent_us = read_us(Some(&host));
        host.advance(42_000);
        let jdvd_recv_us = read_us(Some(&host));
        assert_eq!(jdvd_recv_us.saturating_sub(sent_us), 42_000);
    }

    #[test]
    fn no_clock_reads_zero() {
        assert_eq!(read_us(None::<&FakeClock>), 0);
    }
}
