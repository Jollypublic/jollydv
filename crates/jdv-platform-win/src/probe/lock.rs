//! The probe's lock check (PA-37): `LockWorkStation` from the
//! calling thread, which the probe has attached to the input desktop, then what shows whether the lock happened.
//! Microsoft documents the call as asynchronous, so its return value says only that a lock was started.

use std::time::{Duration, Instant};

use windows::Win32::System::RemoteDesktop::*;
use windows::Win32::System::Shutdown::LockWorkStation;
use windows::Win32::System::Threading::GetCurrentProcessId;
use windows::core::PWSTR;

use super::{Code, Failure, Locked, wait_locked};
use crate::desktop::{self, Desktop};
use crate::launch::code_of;

/// How often the input desktop and the session's flags are read after the call.
const POLL: Duration = Duration::from_millis(100);

/// Reads this session's `SessionFlags`, calls `LockWorkStation`, then reads the input desktop and the flags every
/// 100 ms until they show the lock or `wait` has passed ([`wait_locked`]).
pub(super) fn lock(wait: Duration) -> Locked {
    let before = flags();
    let start = Instant::now();
    // SAFETY: the call takes no argument.
    let refused = unsafe { LockWorkStation() }.err().map(|e| Failure {
        call: "LockWorkStation",
        code: code_of(&e),
    });
    let mut read = || {
        let desktop = desktop::Win32Desktop.input_name();
        let desktop = desktop.map_err(|e| Failure::from_io("OpenInputDesktop", &e));
        (desktop, flags())
    };
    let ((desktop, after), at) = wait_locked(
        wait,
        POLL,
        &mut read,
        &mut || start.elapsed(),
        &mut std::thread::sleep,
    );
    Locked {
        before,
        refused,
        desktop,
        ms: u32::try_from(at.as_millis()).unwrap_or(u32::MAX),
        flags: after,
    }
}

/// `WTSINFOEX_LEVEL1.SessionFlags` of the calling process's session: `WTS_SESSIONSTATE_LOCK` (0) when it is locked.
fn flags() -> Result<i32, Failure> {
    let failed = |call| {
        move |e: windows::core::Error| Failure {
            call,
            code: code_of(&e),
        }
    };
    let mut session = 0;
    // SAFETY: `session` is a live u32 the call writes.
    unsafe { ProcessIdToSessionId(GetCurrentProcessId(), &mut session) }
        .map_err(failed("ProcessIdToSessionId"))?;
    let (mut buffer, mut bytes) = (PWSTR::null(), 0);
    // SAFETY: `buffer` and `bytes` are live values the call writes; it allocates the buffer, freed below.
    unsafe {
        WTSQuerySessionInformationW(None, session, WTSSessionInfoEx, &mut buffer, &mut bytes)
    }
    .map_err(failed("WTSQuerySessionInformationW"))?;
    let unsupported = Err(Failure {
        call: "WTSQuerySessionInformationW",
        code: Code::Unsupported,
    });
    let read = if (bytes as usize) < size_of::<WTSINFOEXW>() || buffer.is_null() {
        unsupported
    } else {
        // SAFETY: the call succeeded and wrote a WTSINFOEXW of `bytes` bytes, at least its size, at `buffer`, which it
        // allocated with LocalAlloc: its alignment (MEMORY_ALLOCATION_ALIGNMENT, 16 bytes on x64) is enough for the
        // structure's.
        let info = unsafe { &*buffer.0.cast::<WTSINFOEXW>() };
        if info.Level == 1 {
            // SAFETY: as above; `Level` 1 says the union holds the level-1 structure.
            Ok(unsafe { info.Data.WTSInfoExLevel1.SessionFlags })
        } else {
            unsupported
        }
    };
    // SAFETY: `buffer` came from WTSQuerySessionInformationW and is freed once; `info` is not used after this.
    unsafe { WTSFreeMemory(buffer.0.cast()) };
    read
}
