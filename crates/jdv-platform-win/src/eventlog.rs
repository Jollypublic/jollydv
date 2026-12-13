//! The error line of a stop, in the Application event log.
//! The seam [`EventLog`], its [`FakeEventLog`] and the cut [`string`] build on every target; only `Win32EventLog` is
//! `cfg(windows)`. No source is registered and no message file shipped: an event under an unknown source goes to the
//! Application log without a description, and the line is its one string. Anyone signed in can write under the same
//! source, so an event is for a person to read and nothing decides on it.

use std::sync::{Mutex, PoisonError};

/// The local event source the line is written under.
pub const SOURCE: &str = "jdvd";

/// The most UTF-16 units of a line that are written.
pub const MAX_UNITS: usize = 1024;

/// One error event per call.
pub trait EventLog {
    /// Writes `line`, cut by [`string`], as one error event with the event ID `id`. A failed call gives its code.
    fn error(&self, id: u32, line: &str) -> Result<(), u32>;
}

/// The event's string: `line` up to its first NUL, as UTF-16, cut at [`MAX_UNITS`] units and never inside a
/// surrogate pair. No terminating NUL.
pub fn string(line: &str) -> Vec<u16> {
    let mut units = Vec::new();
    for c in line.chars().take_while(|&c| c != '\0') {
        let mut pair = [0; 2];
        let encoded = c.encode_utf16(&mut pair);
        if units.len() + encoded.len() > MAX_UNITS {
            break;
        }
        units.extend_from_slice(encoded);
    }
    units
}

/// The seam for tests: keeps each call's ID and line, and answers `fail`'s code if it has one.
#[derive(Debug, Default)]
pub struct FakeEventLog {
    pub fail: Option<u32>,
    calls: Mutex<Vec<(u32, String)>>,
}

pub use FakeEventLog as Fake;

impl FakeEventLog {
    /// Each call so far, in order: its ID and its line as given.
    pub fn calls(&self) -> Vec<(u32, String)> {
        self.calls
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

impl EventLog for FakeEventLog {
    fn error(&self, id: u32, line: &str) -> Result<(), u32> {
        let mut calls = self.calls.lock().unwrap_or_else(PoisonError::into_inner);
        calls.push((id, line.to_owned()));
        self.fail.map_or(Ok(()), Err)
    }
}

#[cfg(windows)]
pub use win32::{Win32EventLog, Win32EventLog as Win32};

/// This process's open handles, for the tests that check a call leaves none behind.
#[cfg(all(test, windows))]
pub(crate) fn handles() -> u32 {
    use windows::Win32::System::Threading::{GetCurrentProcess, GetProcessHandleCount};
    let mut count = 0;
    // SAFETY: the pseudo-handle needs no closing; `count` is a live u32 the call writes.
    unsafe { GetProcessHandleCount(GetCurrentProcess(), &mut count) }.expect("handle count");
    count
}

#[cfg(windows)]
mod win32 {
    use std::iter::once;

    use windows::Win32::Foundation::WIN32_ERROR;
    use windows::Win32::System::EventLog::{
        DeregisterEventSource, EVENTLOG_ERROR_TYPE, RegisterEventSourceW, ReportEventW,
    };
    use windows::core::PCWSTR;

    use super::{EventLog, SOURCE, string};

    /// `RegisterEventSourceW` for the local source `jdvd`, one `ReportEventW`, then `DeregisterEventSource`.
    #[derive(Clone, Copy, Debug, Default)]
    pub struct Win32EventLog;

    fn code(error: &windows::core::Error) -> u32 {
        WIN32_ERROR::from_error(error).map_or(error.code().0.cast_unsigned(), |c| c.0)
    }

    impl EventLog for Win32EventLog {
        fn error(&self, id: u32, line: &str) -> Result<(), u32> {
            let source: Vec<u16> = SOURCE.encode_utf16().chain(once(0)).collect();
            let text: Vec<u16> = string(line).into_iter().chain(once(0)).collect();
            // SAFETY: `source` is NUL-terminated and outlives the call; a null server name is the local computer.
            let log = unsafe { RegisterEventSourceW(PCWSTR::null(), PCWSTR(source.as_ptr())) }
                .map_err(|e| code(&e))?;
            let strings = [PCWSTR(text.as_ptr())];
            // SAFETY: `log` is the open handle from above; the one string is NUL-terminated and `text` outlives
            // the call; no SID and no data, so neither pointer is read.
            let reported = unsafe {
                ReportEventW(
                    log,
                    EVENTLOG_ERROR_TYPE,
                    0,
                    id,
                    None,
                    0,
                    Some(&strings),
                    None,
                )
            }
            .map_err(|e| code(&e));
            // SAFETY: `log` came from RegisterEventSourceW above and is closed once, here, on every path past it.
            let closed = unsafe { DeregisterEventSource(log) }.map_err(|e| code(&e));
            reported.and(closed)
        }
    }

    #[cfg(test)]
    mod tests {
        use std::path::Path;
        use std::process::Command;
        use std::sync::{Mutex, PoisonError};

        use super::*;
        use crate::eventlog::handles;

        /// The two tests write under the same source, so the read-back's newest event is its own.
        static WRITES: Mutex<()> = Mutex::new(());

        /// The newest event of source `jdvd` in the Application log: its ID and its first property, read by
        /// System32's PowerShell. `-FilterXPath`, since `-ProviderName` can fail for an unregistered source.
        fn newest() -> (String, String) {
            let script = "Get-WinEvent -LogName Application -MaxEvents 1 \
                -FilterXPath \"*[System[Provider[@Name='jdvd']]]\" \
                | ForEach-Object { $_.Id; $_.Properties[0].Value }";
            let root = std::env::var_os("SystemRoot").expect("SystemRoot");
            let shell = Path::new(&root).join(r"System32\WindowsPowerShell\v1.0\powershell.exe");
            let out = Command::new(shell)
                .args(["-NoProfile", "-NonInteractive", "-Command", script])
                .output()
                .expect("powershell");
            let text = String::from_utf8_lossy(&out.stdout).into_owned();
            let err = String::from_utf8_lossy(&out.stderr);
            assert!(out.status.success(), "{text}{err}");
            let mut lines = text.lines().map(|l| l.trim().to_owned());
            let id = lines.next().unwrap_or_default();
            (id, lines.next().unwrap_or_default())
        }

        #[test]
        fn an_event_is_written_and_read_back() {
            let _one = WRITES.lock().unwrap_or_else(PoisonError::into_inner);
            let line = format!("jdvd: event log test, process {}", std::process::id());
            assert_eq!(Win32EventLog.error(5, &line), Ok(()));
            assert_eq!(newest(), ("5".to_owned(), line));
        }

        #[test]
        fn no_handle_is_left_after_100_writes() {
            let _one = WRITES.lock().unwrap_or_else(PoisonError::into_inner);
            let write = || {
                assert_eq!(
                    Win32EventLog.error(5, "jdvd: event log handle test"),
                    Ok(())
                )
            };
            // The first write loads what the event log client keeps loaded. Other tests run alongside, so a round
            // is retried: a handle leaked per write shows in every round.
            write();
            let round = |_| {
                let before = handles();
                (0..100).for_each(|_| write());
                (before, handles())
            };
            let rounds: Vec<(u32, u32)> = (0..3).map(round).collect();
            assert!(rounds.iter().any(|(b, a)| a <= b), "{rounds:?}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().collect()
    }

    #[test]
    fn the_fake_keeps_the_id_and_the_line() {
        let fake = FakeEventLog::default();
        assert_eq!(fake.error(3, "jdvd: the bundle"), Ok(()));
        assert_eq!(fake.error(1, "jdvd: a\0flag"), Ok(()));
        let calls = vec![
            (3, "jdvd: the bundle".to_owned()),
            (1, "jdvd: a\0flag".to_owned()),
        ];
        assert_eq!(fake.calls(), calls);
        let failing = FakeEventLog {
            fail: Some(87),
            ..FakeEventLog::default()
        };
        assert_eq!(failing.error(2, "jdvd: data"), Err(87));
        assert_eq!(failing.calls(), vec![(2, "jdvd: data".to_owned())]);
    }

    #[test]
    fn a_line_is_cut_at_1024_units_or_a_nul_never_in_a_pair() {
        let face = "\u{1F600}"; // two UTF-16 units
        assert_eq!(string("jdvd: x"), wide("jdvd: x"));
        assert_eq!(string("ab\0cd"), wide("ab"));
        assert_eq!(string("\0ab"), Vec::<u16>::new());
        assert_eq!(string(""), Vec::<u16>::new());
        assert_eq!(string(&"x".repeat(2000)), wide(&"x".repeat(MAX_UNITS)));
        assert_eq!(string(&"é".repeat(MAX_UNITS)).len(), MAX_UNITS);
        let last_fits = "x".repeat(MAX_UNITS - 2) + face + "y";
        assert_eq!(
            string(&last_fits),
            wide(&("x".repeat(MAX_UNITS - 2) + face))
        );
        let straddles = "x".repeat(MAX_UNITS - 1) + face;
        assert_eq!(string(&straddles), wide(&"x".repeat(MAX_UNITS - 1)));
        let pairs = face.repeat(MAX_UNITS);
        assert_eq!(string(&pairs), wide(&face.repeat(MAX_UNITS / 2)));
        let nul_first = "x".repeat(10) + "\0" + &"y".repeat(2000);
        assert_eq!(string(&nul_first), wide(&"x".repeat(10)));
    }
}
