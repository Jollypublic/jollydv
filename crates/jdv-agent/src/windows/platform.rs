//! The Windows platform, the agent's platform code kept in one module: the clock, which is the
//! one jdvd stamps with. The agent's start is `win_main` and its capture `win_source`.

use std::sync::OnceLock;

use jdv_platform_win::console_query::{Clock, Win32Clock};

/// `QueryPerformanceCounter` in microseconds (`Win32Clock`). Zero if the counter's frequency
/// can't be read, which Microsoft documents as never happening since Windows XP.
pub fn monotonic_us() -> u64 {
    static CLOCK: OnceLock<Option<Win32Clock>> = OnceLock::new();
    let clock = CLOCK.get_or_init(|| Win32Clock::new().ok());
    clock.as_ref().map_or(0, Clock::now_us)
}
