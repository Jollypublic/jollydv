//! The console session query, and the host's clock on Windows.
//!
//! The query is a seam with a fake that builds on every target for the console tracker's and the agent's tests; only
//! `Win32Console` and `Win32Clock` are `cfg(windows)`. The console session is asked for each time it is needed,
//! never remembered. `Win32Clock` is the host's monotonic clock in microseconds, `QueryPerformanceCounter`, which
//! `jdvd` and the agent read alike; it implements `jdv_clock::MonotonicClock`, whose fake is `jdv_clock::FakeClock`.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::num::NonZeroU64;
use std::sync::{Mutex, PoisonError};

// The clock's old paths, kept for their users.
pub use jdv_clock::FakeClock;
pub use jdv_clock::MonotonicClock as Clock;

/// `WTSGetActiveConsoleSessionId`'s answer while no session is attached to the console: the ordinary state "no
/// console session yet".
pub const NO_CONSOLE: u32 = 0xFFFF_FFFF;

/// Which session is on the console, and which session a process runs in.
pub trait ConsoleQuery {
    /// The console session now, or `None` for [`NO_CONSOLE`].
    fn current(&self) -> Option<u32>;
    /// The session process `pid` runs in.
    fn session_of(&self, pid: u32) -> io::Result<u32>;
}

/// A raw console answer as [`ConsoleQuery::current`] gives it: `None` for [`NO_CONSOLE`].
pub fn console(raw: u32) -> Option<u32> {
    (raw != NO_CONSOLE).then_some(raw)
}

/// `ticks` of a counter running at `frequency` ticks a second, in whole microseconds. The product is taken in 128
/// bits, so no `u64` tick count overflows (a 10 MHz counter reaches `u64::MAX` after some 58,000 years); a result
/// past `u64::MAX`, possible only below 1 MHz, saturates.
pub fn ticks_to_us(ticks: u64, frequency: NonZeroU64) -> u64 {
    let us = u128::from(ticks) * 1_000_000 / u128::from(frequency.get());
    u64::try_from(us).unwrap_or(u64::MAX)
}

/// A console query for tests. [`current`](ConsoleQuery::current) gives its script of raw answers in order, as
/// `WTSGetActiveConsoleSessionId` would ([`NO_CONSOLE`] for none), then repeats the last; an empty script is `None`.
/// [`session_of`](ConsoleQuery::session_of) gives each scripted process's session, and
/// [`io::ErrorKind::NotFound`] for any other process.
#[derive(Debug, Default)]
pub struct FakeConsole {
    script: Mutex<VecDeque<u32>>,
    sessions: HashMap<u32, u32>,
}

impl FakeConsole {
    /// `script` is the raw console answers in order; `sessions` the `(pid, session)` pairs.
    pub fn new(
        script: impl IntoIterator<Item = u32>,
        sessions: impl IntoIterator<Item = (u32, u32)>,
    ) -> Self {
        Self {
            script: Mutex::new(script.into_iter().collect()),
            sessions: sessions.into_iter().collect(),
        }
    }
}

impl ConsoleQuery for FakeConsole {
    fn current(&self) -> Option<u32> {
        let mut script = self.script.lock().unwrap_or_else(PoisonError::into_inner);
        let raw = if script.len() > 1 {
            script.pop_front()
        } else {
            script.front().copied()
        };
        raw.and_then(console)
    }

    fn session_of(&self, pid: u32) -> io::Result<u32> {
        self.sessions
            .get(&pid)
            .copied()
            .ok_or_else(|| io::ErrorKind::NotFound.into())
    }
}

#[cfg(windows)]
pub use win32::{Win32Clock, Win32Console};

#[cfg(windows)]
mod win32 {
    use std::io;
    use std::num::NonZeroU64;

    use windows::Win32::System::Performance::{QueryPerformanceCounter, QueryPerformanceFrequency};
    use windows::Win32::System::RemoteDesktop::{
        ProcessIdToSessionId, WTSGetActiveConsoleSessionId,
    };

    use jdv_clock::MonotonicClock;

    use super::{ConsoleQuery, console, ticks_to_us};
    use crate::launch::failure;

    /// The console query as Win32 calls: [`WTSGetActiveConsoleSessionId`] and [`ProcessIdToSessionId`]. A failed
    /// call's error carries its code, as `GetLastError` gave it.
    ///
    /// [`WTSGetActiveConsoleSessionId`]: windows::Win32::System::RemoteDesktop::WTSGetActiveConsoleSessionId
    /// [`ProcessIdToSessionId`]: windows::Win32::System::RemoteDesktop::ProcessIdToSessionId
    #[derive(Clone, Copy, Debug, Default)]
    pub struct Win32Console;

    impl ConsoleQuery for Win32Console {
        fn current(&self) -> Option<u32> {
            // SAFETY: the call takes no argument and cannot fail; NO_CONSOLE means no session is attached.
            console(unsafe { WTSGetActiveConsoleSessionId() })
        }

        fn session_of(&self, pid: u32) -> io::Result<u32> {
            let mut session = 0;
            // SAFETY: `session` is a live u32 the call writes.
            unsafe { ProcessIdToSessionId(pid, &mut session) }
                .map_err(|e| failure("ProcessIdToSessionId", &e))?;
            Ok(session)
        }
    }

    /// The clock as Win32 calls: [`QueryPerformanceCounter`] over the frequency [`QueryPerformanceFrequency`] gave
    /// when the clock was made. The frequency is fixed at boot (Microsoft's page), so it is read once.
    ///
    /// [`QueryPerformanceCounter`]: windows::Win32::System::Performance::QueryPerformanceCounter
    /// [`QueryPerformanceFrequency`]: windows::Win32::System::Performance::QueryPerformanceFrequency
    #[derive(Clone, Copy, Debug)]
    pub struct Win32Clock {
        frequency: NonZeroU64,
    }

    impl Win32Clock {
        /// Reads the counter's frequency. Since Windows XP the call always succeeds with a frequency above zero
        /// (Microsoft's page); a failure is returned all the same.
        pub fn new() -> io::Result<Self> {
            let mut frequency = 0;
            // SAFETY: `frequency` is a live i64 the call writes.
            unsafe { QueryPerformanceFrequency(&mut frequency) }
                .map_err(|e| failure("QueryPerformanceFrequency", &e))?;
            let frequency = u64::try_from(frequency)
                .ok()
                .and_then(NonZeroU64::new)
                .ok_or_else(|| io::Error::other("QueryPerformanceFrequency gave no frequency"))?;
            Ok(Self { frequency })
        }
    }

    impl MonotonicClock for Win32Clock {
        fn now_us(&self) -> u64 {
            let mut ticks = 0;
            // SAFETY: `ticks` is a live i64 the call writes. Since Windows XP the call always succeeds (Microsoft's
            // page), so its result is not checked.
            let _ = unsafe { QueryPerformanceCounter(&mut ticks) };
            ticks_to_us(u64::try_from(ticks).unwrap_or(0), self.frequency)
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn the_clock_never_goes_back_over_1000_reads() {
            let clock = Win32Clock::new().expect("the counter's frequency");
            let mut last = clock.now_us();
            for _ in 0..1000 {
                let now = clock.now_us();
                assert!(now >= last, "{now} us after {last} us");
                last = now;
            }
        }

        #[test]
        fn this_process_has_a_session() {
            Win32Console
                .session_of(std::process::id())
                .expect("this process's session");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_fake_returns_the_scripted_ids() {
        let fake = FakeConsole::new([1, NO_CONSOLE, 2], [(100, 1), (200, 2)]);
        assert_eq!(fake.current(), Some(1));
        assert_eq!(fake.current(), None);
        assert_eq!(fake.current(), Some(2));
        // The last answer stands.
        assert_eq!(fake.current(), Some(2));
        assert_eq!(fake.session_of(100).expect("scripted"), 1);
        assert_eq!(fake.session_of(200).expect("scripted"), 2);
        let unscripted = fake.session_of(300).expect_err("not scripted");
        assert_eq!(unscripted.kind(), io::ErrorKind::NotFound);
        assert_eq!(FakeConsole::default().current(), None);
    }

    #[test]
    fn the_fake_clock_moves_only_when_told() {
        let clock = FakeClock::new(5);
        assert_eq!(clock.now_us(), 5);
        clock.advance(300_000);
        assert_eq!(clock.now_us(), 300_005);
    }

    #[test]
    fn ticks_to_microseconds_does_not_overflow() {
        let frequency = NonZeroU64::new(10_000_000).expect("non-zero");
        // 100 years of 365.25 days: ticks * 1,000,000 would overflow a u64 after some 21 days at this frequency.
        let seconds: u64 = 100 * 36_525 * 86_400 / 100;
        assert_eq!(
            ticks_to_us(seconds * 10_000_000, frequency),
            seconds * 1_000_000
        );
        assert_eq!(ticks_to_us(9, frequency), 0);
        assert_eq!(ticks_to_us(10, frequency), 1);
        assert_eq!(ticks_to_us(u64::MAX, frequency), u64::MAX / 10);
    }
}
