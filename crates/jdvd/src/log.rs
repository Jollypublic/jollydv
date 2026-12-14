//! jdvd's logger: `<level> <target>: <message>` lines on stderr, at Info, or at Debug when
//! `JDV_LOG=debug`. Installed first thing in `main`; without it every `log::` call is dropped. Under the Windows
//! service control manager, which gives a service no stderr, [`file::to`] sends the same lines, the agent's stderr
//! lines among them (`agent_log` logs through here), to a file instead (#1994), each after its UTC time. On Linux
//! journald reads stderr and stamps each line itself.

use std::io::Write;

use log::{LevelFilter, Log, Metadata, Record};

struct Stderr;

impl Log for Stderr {
    fn enabled(&self, m: &Metadata) -> bool {
        m.level() <= log::max_level()
    }

    fn log(&self, r: &Record) {
        if self.enabled(r.metadata()) {
            let line = line(r);
            #[cfg(any(windows, test))]
            if file::emits(file::FILE.get(), std::time::SystemTime::now(), &line) {
                return;
            }
            // A closed stderr loses the line; it never takes jdvd down.
            _ = writeln!(std::io::stderr().lock(), "{line}");
        }
    }

    fn flush(&self) {}
}

fn line(r: &Record) -> String {
    format!("{} {}: {}", r.level(), r.target(), r.args())
}

/// The level `JDV_LOG`'s value selects.
fn level(v: Option<&str>) -> LevelFilter {
    match v {
        Some("debug") => LevelFilter::Debug,
        _ => LevelFilter::Info,
    }
}

/// Installs the stderr logger at the level `JDV_LOG` selects.
pub fn init() {
    if log::set_logger(&Stderr).is_ok() {
        log::set_max_level(level(std::env::var("JDV_LOG").ok().as_deref()));
    }
}

/// The service's log file: on Windows, and in tests on every target.
#[cfg(any(windows, test))]
pub(crate) mod file {
    use std::fs::{File, OpenOptions};
    use std::io::{self, Write};
    use std::path::{Path, PathBuf};
    use std::sync::{Mutex, OnceLock, PoisonError};
    use std::time::{SystemTime, UNIX_EPOCH};

    /// The file once [`to`] has opened it.
    pub(super) static FILE: OnceLock<Mutex<Rolling>> = OnceLock::new();

    /// The size at which the file rolls: it becomes `<name>.1`, replacing the one before.
    const CAP: u64 = 10 << 20;

    /// From now on every line goes to `path`, and none to stderr: the lines are the same, so no secret is in
    /// them. Fails if the file won't open, or one is open already.
    #[cfg(windows)]
    pub fn to(path: &Path) -> io::Result<()> {
        let file = Mutex::new(Rolling::open(path, CAP)?);
        FILE.set(file)
            .map_err(|_| io::Error::other("a log file is open already"))
    }

    /// Writes `line` to `file` after `now`, as [`stamp`] gives it; false if there is no file. A line the file
    /// won't take is lost, never fatal.
    pub(super) fn emits(file: Option<&Mutex<Rolling>>, now: SystemTime, line: &str) -> bool {
        let Some(f) = file else { return false };
        let line = format!("{} {line}", stamp(now));
        f.lock()
            .unwrap_or_else(PoisonError::into_inner)
            .write(&line);
        true
    }

    /// `t` in UTC as RFC 3339 to the millisecond, `2026-12-06T10:00:00.123Z`; a time before 1970 reads as 1970.
    pub(super) fn stamp(t: SystemTime) -> String {
        let d = t.duration_since(UNIX_EPOCH).unwrap_or_default();
        let (secs, ms) = (d.as_secs(), d.subsec_millis());
        let (h, m, s) = (secs / 3600 % 24, secs / 60 % 60, secs % 60);
        // Days since 1970 to a Gregorian date, counting years from 1 March so the leap day ends one.
        let z = secs / 86_400 + 719_468;
        let (era, doe) = (z / 146_097, z % 146_097);
        let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let day = doy - (153 * mp + 2) / 5 + 1;
        let month = if mp < 10 { mp + 3 } else { mp - 9 };
        let year = era * 400 + yoe + u64::from(month <= 2);
        format!("{year:04}-{month:02}-{day:02}T{h:02}:{m:02}:{s:02}.{ms:03}Z")
    }

    /// A file that rolls at its cap, keeping one previous file. Each line is one unbuffered write.
    pub(super) struct Rolling {
        path: PathBuf,
        file: Option<File>,
        len: u64,
        cap: u64,
    }

    impl Rolling {
        /// Opens `path` to append to it, creating it if missing: in the log directory, it takes that list.
        fn open(path: &Path, cap: u64) -> io::Result<Rolling> {
            let file = OpenOptions::new().create(true).append(true).open(path)?;
            let (path, len) = (path.to_path_buf(), file.metadata()?.len());
            let file = Some(file);
            Ok(Rolling {
                path,
                file,
                len,
                cap,
            })
        }

        fn write(&mut self, line: &str) {
            let text = format!("{line}\n");
            let n = text.len() as u64;
            if self.len > 0 && self.len + n > self.cap {
                self.roll();
            }
            if let Some(f) = &mut self.file
                && f.write_all(text.as_bytes()).is_ok()
            {
                self.len += n;
            }
        }

        /// Moves the file to `<name>.1` and starts an empty one; if the move fails the file is emptied, so the cap
        /// holds. If no file opens, lines are lost until the next start.
        fn roll(&mut self) {
            self.file = None;
            let mut old = self.path.clone().into_os_string();
            old.push(".1");
            _ = std::fs::rename(&self.path, old);
            let mut new = OpenOptions::new();
            self.file = new
                .create(true)
                .write(true)
                .truncate(true)
                .open(&self.path)
                .ok();
            self.len = 0;
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::time::Duration;

        /// 2026-12-06T10:00:00.123Z, the time the tests' lines are logged at.
        fn at() -> SystemTime {
            UNIX_EPOCH + Duration::from_millis(1_796_551_200_123)
        }

        /// Each line in the file starts with its UTC time, so a line's timing can be read from the file.
        #[test]
        fn each_line_starts_with_its_utc_time() {
            let dir = LogDir::new("stamp");
            emits(Some(&dir.file(CAP)), at(), "INFO jdv: one");
            assert_eq!(
                dir.read("jdvd.log"),
                "2026-12-06T10:00:00.123Z INFO jdv: one\n"
            );
            let t = |s: u64| stamp(UNIX_EPOCH + Duration::from_secs(s));
            assert_eq!(t(0), "1970-01-01T00:00:00.000Z");
            assert_eq!(t(951_868_800), "2000-03-01T00:00:00.000Z");
            assert_eq!(t(1_835_481_599), "2028-02-29T23:59:59.000Z");
            assert_eq!(stamp(UNIX_EPOCH - Duration::from_secs(1)), t(0));
        }

        /// A scratch directory, removed with what it holds on drop.
        struct LogDir(PathBuf);

        impl LogDir {
            fn new(name: &str) -> LogDir {
                let d =
                    std::env::temp_dir().join(format!("jdvd-log-{name}-{}", std::process::id()));
                let _ = std::fs::remove_dir_all(&d);
                std::fs::create_dir(&d).expect("a scratch directory");
                LogDir(d)
            }
            fn read(&self, name: &str) -> String {
                std::fs::read_to_string(self.0.join(name)).unwrap_or_default()
            }
            fn file(&self, cap: u64) -> Mutex<Rolling> {
                Mutex::new(Rolling::open(&self.0.join("jdvd.log"), cap).expect("the log file"))
            }
        }

        impl Drop for LogDir {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }

        /// #1994: under the service control manager each line goes to the file; a restart appends to it.
        #[test]
        fn under_the_scm_lines_go_to_the_file() {
            let dir = LogDir::new("file");
            let f = dir.file(CAP);
            assert!(
                emits(Some(&f), at(), "INFO jdv: one") && emits(Some(&f), at(), "WARN jdv: two")
            );
            let t = "2026-12-06T10:00:00.123Z";
            assert_eq!(
                dir.read("jdvd.log"),
                format!("{t} INFO jdv: one\n{t} WARN jdv: two\n")
            );
            emits(Some(&dir.file(CAP)), at(), "INFO jdv: three");
            assert!(
                dir.read("jdvd.log")
                    .ends_with(&format!("two\n{t} INFO jdv: three\n"))
            );
        }

        /// `--foreground`, and Linux, where journald reads stderr: no file, so the logger writes the line there.
        #[test]
        fn without_a_file_lines_go_to_stderr() {
            assert!(!emits(None, at(), "INFO jdv: one"));
        }

        /// At the cap the file becomes `jdvd.log.1`, replacing an older one, and a new file starts.
        #[test]
        fn the_file_rolls_at_the_cap_keeping_one() {
            let dir = LogDir::new("roll");
            let f = dir.file(2 * 36);
            for n in 1..=5 {
                emits(Some(&f), at(), &format!("line {n} ---"));
            }
            let t = "2026-12-06T10:00:00.123Z";
            assert_eq!(
                dir.read("jdvd.log.1"),
                format!("{t} line 3 ---\n{t} line 4 ---\n")
            );
            assert_eq!(dir.read("jdvd.log"), format!("{t} line 5 ---\n"));
            assert_eq!(std::fs::read_dir(&dir.0).unwrap().count(), 2);
            assert_eq!(CAP, 10 << 20);
        }

        /// An agent's stderr line, as `agent_log::drain` logs it, lands in the file with jdvd's own.
        #[test]
        fn a_relayed_agent_line_lands_in_the_file() {
            let dir = LogDir::new("agent");
            let r = log::Record::builder()
                .level(log::Level::Warn)
                .target("jdv::agent")
                .args(format_args!("[s1] capture failed"))
                .build();
            emits(Some(&dir.file(CAP)), at(), &super::super::line(&r));
            assert_eq!(
                dir.read("jdvd.log"),
                "2026-12-06T10:00:00.123Z WARN jdv::agent: [s1] capture failed\n"
            );
        }
    }
}

/// A logger for tests: each thread sees the lines logged on it.
#[cfg(test)]
pub(crate) mod capture {
    use std::cell::RefCell;

    use log::{LevelFilter, Log, Metadata, Record};

    thread_local!(static LINES: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) });

    struct Capture;

    impl Log for Capture {
        fn enabled(&self, _: &Metadata) -> bool {
            true
        }
        fn log(&self, r: &Record) {
            LINES.with(|l| l.borrow_mut().push(super::line(r)));
        }
        fn flush(&self) {}
    }

    static INSTALL: std::sync::Once = std::sync::Once::new();

    /// Installs the capturing logger and its level (once per test binary) and clears this thread's lines.
    /// Every caller waits on the one installation: `log`'s level starts at `Off` and `set_logger` passes
    /// through an initialising state, so a test that only lost the race to install could otherwise log before
    /// the logger and its level were set, and lose its lines (#1253).
    pub(crate) fn start() {
        INSTALL.call_once(|| {
            let _ = log::set_logger(&Capture);
            log::set_max_level(LevelFilter::Debug);
        });
        take();
    }

    /// This thread's lines since the last `start` or `take`.
    pub(crate) fn take() -> Vec<String> {
        LINES.with(|l| std::mem::take(&mut *l.borrow_mut()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jdv_log_debug_selects_debug_and_anything_else_info() {
        assert_eq!(level(Some("debug")), LevelFilter::Debug);
        for v in [None, Some(""), Some("info"), Some("DEBUG"), Some("trace")] {
            assert_eq!(level(v), LevelFilter::Info, "{v:?}");
        }
    }

    #[test]
    fn lines_are_level_target_message() {
        capture::start();
        log::warn!(target: "jdv::test", "hello {}", 1);
        assert_eq!(capture::take(), ["WARN jdv::test: hello 1"]);
    }
}
