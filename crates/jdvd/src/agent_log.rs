//! The agent's stderr, drained for the session's whole life and logged to `jdv::agent`.
//!
//! Always read, so a chatty agent never blocks on a full pipe, but bounded in what it can make
//! jdvd log: 20 lines a second with a burst of 200, 4 MiB an hour, 1 KiB a line with control
//! characters and invalid UTF-8 escaped, and one "suppressed" line a minute. `HOP `, `RATE ` and
//! `AUDIO ` lines (per-frame timing and the once-a-second statistics) go to Debug on a budget of
//! their own, so they can't crowd out the agent's error lines nor flood root's log: 120 lines a
//! second with a burst of 240 (one a frame: two monitors at 60 fps) and 16 MiB an hour, the excess
//! counted in the same "suppressed" line.
//! [`Drain`] does no I/O and has no clock; the caller passes `now`.

use std::time::{Duration, Instant};

#[cfg(unix)]
use tokio::io::{AsyncRead, AsyncReadExt};

const LINES_PER_SEC: f64 = 20.0;
const BURST: f64 = 200.0;
const BYTES_PER_HOUR: usize = 4 << 20;
const HOUR: Duration = Duration::from_secs(3600);
const HOP_LINES_PER_SEC: f64 = 120.0;
const HOP_BURST: f64 = 240.0;
const HOP_BYTES_PER_HOUR: usize = 16 << 20;
const REPORT_EVERY: Duration = Duration::from_secs(60);
const MAX_LINE: usize = 1024;
/// The agent's routine lines, logged at Debug: per-frame timing and its once-a-second rate and audio statistics.
const DEBUG_PREFIXES: [&[u8]; 3] = [b"HOP ", b"RATE ", b"AUDIO "];

pub struct Drain<F: FnMut(&str)> {
    sink: F,
    line: Vec<u8>,
    tokens: f64,
    refilled: Instant,
    hour_start: Instant,
    hour_bytes: usize,
    suppressed: u64,
    last_report: Instant,
    /// The session, for the Debug lines, which bypass the sink.
    tag: String,
    hop: Budget,
}

/// The Debug lines' budget, its hour kept as [`Drain`]'s own is.
struct Budget {
    tokens: f64,
    refilled: Instant,
    hour_start: Instant,
    hour_bytes: usize,
}

impl Budget {
    /// Charges a line of `len` bytes; false if it's over the budget.
    fn take(&mut self, now: Instant, len: usize) -> bool {
        let dt = now.saturating_duration_since(self.refilled).as_secs_f64();
        self.refilled = self.refilled.max(now);
        self.tokens = (self.tokens + dt * HOP_LINES_PER_SEC).min(HOP_BURST);
        if now.saturating_duration_since(self.hour_start) >= HOUR {
            self.hour_start = now;
            self.hour_bytes = 0;
        }
        if self.tokens < 1.0 || self.hour_bytes + len > HOP_BYTES_PER_HOUR {
            return false;
        }
        self.tokens -= 1.0;
        self.hour_bytes += len;
        true
    }
}

impl<F: FnMut(&str)> Drain<F> {
    /// Names the session in the lines logged at Debug.
    pub fn tagged(mut self, session: &str) -> Self {
        session.clone_into(&mut self.tag);
        self
    }

    pub fn new(now: Instant, sink: F) -> Self {
        Drain {
            sink,
            line: Vec::new(),
            tokens: BURST,
            refilled: now,
            hour_start: now,
            hour_bytes: 0,
            suppressed: 0,
            last_report: now,
            tag: String::new(),
            hop: Budget {
                tokens: HOP_BURST,
                refilled: now,
                hour_start: now,
                hour_bytes: 0,
            },
        }
    }

    /// Takes bytes as read; every complete line is logged or counted as suppressed.
    pub fn feed(&mut self, data: &[u8], now: Instant) {
        for part in data.split_inclusive(|&b| b == b'\n') {
            let (body, end) = match part.split_last() {
                Some((b'\n', body)) => (body, true),
                _ => (part, false),
            };
            // Anything past the cap is dropped without being held.
            let room = MAX_LINE.saturating_sub(self.line.len());
            self.line.extend_from_slice(&body[..body.len().min(room)]);
            if end {
                let line = std::mem::take(&mut self.line);
                self.line_done(&line, now);
            }
        }
    }

    /// The stream ended: a last line without a newline counts, and so does any suppression.
    pub fn finish(&mut self, now: Instant) {
        if !self.line.is_empty() {
            let line = std::mem::take(&mut self.line);
            self.line_done(&line, now);
        }
        self.report(now, true);
    }

    fn line_done(&mut self, raw: &[u8], now: Instant) {
        // Per-frame timing and the once-a-second statistics go to Debug on a budget of their own, so
        // they can't crowd out the agent's error lines nor fill the log at the default level.
        if DEBUG_PREFIXES.iter().any(|p| raw.starts_with(p)) {
            let text = escape(raw);
            if self.hop.take(now, text.len()) {
                log::debug!(target: "jdv::agent", "[{}] {text}", self.tag);
            } else {
                self.suppressed += 1;
            }
            self.report(now, false);
            return;
        }
        let dt = now.saturating_duration_since(self.refilled).as_secs_f64();
        self.refilled = self.refilled.max(now);
        self.tokens = (self.tokens + dt * LINES_PER_SEC).min(BURST);
        if now.saturating_duration_since(self.hour_start) >= HOUR {
            self.hour_start = now;
            self.hour_bytes = 0;
        }
        let text = escape(raw);
        if self.tokens < 1.0 || self.hour_bytes + text.len() > BYTES_PER_HOUR {
            self.suppressed += 1;
        } else {
            self.tokens -= 1.0;
            self.hour_bytes += text.len();
            (self.sink)(&text);
        }
        self.report(now, false);
    }

    fn report(&mut self, now: Instant, force: bool) {
        if self.suppressed > 0
            && (force || now.saturating_duration_since(self.last_report) >= REPORT_EVERY)
        {
            (self.sink)(&format!(
                "{} agent stderr lines suppressed",
                self.suppressed
            ));
            self.suppressed = 0;
            self.last_report = now;
        }
    }
}

/// Valid text with control characters as `\u{..}`, each invalid byte as `\xNN`.
pub(crate) fn escape(raw: &[u8]) -> String {
    let mut out = String::with_capacity(raw.len());
    for chunk in raw.utf8_chunks() {
        for c in chunk.valid().chars() {
            if c.is_control() {
                out.extend(c.escape_unicode());
            } else {
                out.push(c);
            }
        }
        for b in chunk.invalid() {
            out.push_str(&format!("\\x{b:02x}"));
        }
    }
    out
}

/// The drain of `session`'s agent stderr: its lines at Warn, its routine ones at Debug, both to `jdv::agent`.
fn logger(session: &str) -> Drain<impl FnMut(&str) + '_> {
    let warn = move |l: &str| log::warn!(target: "jdv::agent", "[{session}] {l}");
    Drain::new(Instant::now(), warn).tagged(session)
}

/// Reads `stderr` to its end and logs it to `jdv::agent`.
#[cfg(unix)]
pub async fn drain(mut stderr: impl AsyncRead + Unpin, session: &str) {
    let mut d = logger(session);
    let mut buf = [0u8; 4096];
    while let Ok(n) = stderr.read(&mut buf).await {
        if n == 0 {
            break;
        }
        d.feed(&buf[..n], Instant::now());
    }
    d.finish(Instant::now());
}

/// [`drain`] for a blocking reader, on a thread of its own: a Windows agent's stderr pipe, which has no
/// overlapped I/O. It returns at end-of-file, the agent's exit, or at an error.
#[cfg(any(windows, test))]
pub fn drain_blocking(mut stderr: impl std::io::Read, session: &str) {
    let mut d = logger(session);
    let mut buf = [0u8; 4096];
    loop {
        match stderr.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => d.feed(&buf[..n], Instant::now()),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => break,
        }
    }
    d.finish(Instant::now());
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    fn run(f: impl FnOnce(&mut Drain<&mut dyn FnMut(&str)>, Instant)) -> Vec<String> {
        let out = RefCell::new(Vec::new());
        let mut sink = |l: &str| out.borrow_mut().push(l.to_string());
        let t0 = Instant::now();
        let mut d = Drain::new(t0, &mut sink as &mut dyn FnMut(&str));
        f(&mut d, t0);
        drop(d);
        out.into_inner()
    }

    #[test]
    fn burst_then_rate() {
        let got = run(|d, t0| {
            for _ in 0..300 {
                d.feed(b"x\n", t0);
            }
            // One second later 20 more are allowed.
            let t1 = t0 + Duration::from_secs(1);
            for _ in 0..30 {
                d.feed(b"y\n", t1);
            }
        });
        assert_eq!(got.iter().filter(|l| *l == "x").count(), 200);
        assert_eq!(got.iter().filter(|l| *l == "y").count(), 20);
    }

    #[test]
    fn hourly_byte_budget() {
        let got = run(|d, t0| {
            let line = format!("{}\n", "a".repeat(1000));
            // Two lines a second for under an hour: about 7 MB offered.
            for i in 0..3500u64 {
                let t = t0 + Duration::from_secs(i);
                d.feed(line.repeat(2).as_bytes(), t);
            }
            // The next hour starts afresh.
            d.feed(b"later\n", t0 + Duration::from_secs(3601));
        });
        let bytes: usize = got
            .iter()
            .filter(|l| l.len() == 1000)
            .map(|l| l.len())
            .sum();
        assert!(bytes <= BYTES_PER_HOUR && bytes > BYTES_PER_HOUR - 1000);
        assert!(got.iter().any(|l| l == "later"));
        assert!(got.iter().any(|l| l.contains("suppressed")));
    }

    #[test]
    fn escaping_and_cap() {
        let got = run(|d, t0| {
            d.feed(b"a\x1b[31mb\xff\xfec\r\x7f\n", t0);
            d.feed("h\u{85}é\n".as_bytes(), t0);
            let mut long = vec![b'z'; 5000];
            long.push(b'\n');
            d.feed(&long, t0);
            // A line split across reads, and a last line without a newline.
            d.feed(b"sp", t0);
            d.feed(b"lit\nend", t0);
            d.finish(t0);
        });
        assert_eq!(got[0], "a\\u{1b}[31mb\\xff\\xfec\\u{d}\\u{7f}");
        assert_eq!(got[1], "h\\u{85}é");
        assert_eq!(got[2], "z".repeat(1024));
        assert_eq!(got[3], "split");
        assert_eq!(got[4], "end");
    }

    #[test]
    fn hop_lines_go_to_debug_and_leave_the_error_line_logged() {
        crate::log::capture::start();
        let got = run(|d, t0| {
            for i in 0..100 {
                d.feed(format!("HOP agent {i} 5 6\n").as_bytes(), t0);
            }
            d.feed(b"error: encoder failed\n", t0);
            // Only the error line was charged.
            assert!((d.tokens - (BURST - 1.0)).abs() < 1e-9);
        });
        assert_eq!(got, ["error: encoder failed"]);
        let hops = crate::log::capture::take();
        assert_eq!(hops.len(), 100);
        assert_eq!(hops[7], "DEBUG jdv::agent: [] HOP agent 7 5 6");
    }

    /// The agent's once-a-second `RATE` and `AUDIO` statistics go to Debug, not to the default level, while an
    /// agent warning among them is still logged.
    #[test]
    fn rate_and_audio_lines_go_to_debug_and_leave_the_warning_logged() {
        crate::log::capture::start();
        let got = run(|d, t0| {
            d.feed(
                b"RATE target=4000000 applied=4000000 fps=30 step=none frames=1\n",
                t0,
            );
            d.feed(
                b"AUDIO sent=50 dropped=0 encode_us_max=300 wait_us_max=12 state=1\n",
                t0,
            );
            d.feed(b"jdv-agent: resize refused\n", t0);
            assert!((d.tokens - (BURST - 1.0)).abs() < 1e-9);
        });
        assert_eq!(got, ["jdv-agent: resize refused"]);
        let debug = crate::log::capture::take();
        assert_eq!(debug.len(), 2, "{debug:?}");
        assert!(
            debug[0].starts_with("DEBUG jdv::agent: [] RATE target="),
            "{debug:?}"
        );
        assert!(
            debug[1].starts_with("DEBUG jdv::agent: [] AUDIO sent="),
            "{debug:?}"
        );
    }

    #[test]
    fn hop_lines_have_a_burst_and_rate_of_their_own() {
        crate::log::capture::start();
        let got = run(|d, t0| {
            for i in 0..300 {
                d.feed(format!("HOP agent {i} 5 6\n").as_bytes(), t0);
            }
            d.finish(t0);
            assert_eq!(crate::log::capture::take().len(), 240);
            // The other budget is untouched.
            assert!((d.tokens - BURST).abs() < 1e-9);
            // One second later 120 more are allowed.
            let t1 = t0 + Duration::from_secs(1);
            for i in 0..130 {
                d.feed(format!("HOP agent {i} 5 6\n").as_bytes(), t1);
            }
            assert_eq!(crate::log::capture::take().len(), 120);
        });
        assert_eq!(got, ["60 agent stderr lines suppressed"]);
    }

    #[test]
    fn hop_lines_have_an_hourly_byte_budget_of_their_own() {
        crate::log::capture::start();
        run(|d, t0| {
            let line = format!("HOP {}\n", "a".repeat(1020));
            // 100 lines a second for 200 s: about 20 MB offered.
            for i in 0..200u64 {
                let t = t0 + Duration::from_secs(i);
                d.feed(line.repeat(100).as_bytes(), t);
            }
            let logged = crate::log::capture::take().len();
            assert_eq!(logged * 1024, HOP_BYTES_PER_HOUR);
            // The next hour starts afresh.
            d.feed(line.as_bytes(), t0 + Duration::from_secs(3601));
            assert_eq!(crate::log::capture::take().len(), 1);
        });
    }

    /// A Windows agent's stderr, read on a thread of its own, is logged as the Linux one is: its routine
    /// statistics at Debug, its warnings at Warn, a last line without a newline included.
    #[test]
    fn a_blocking_reader_is_logged_at_the_same_levels() {
        crate::log::capture::start();
        let stderr: &[u8] = b"RATE target=4000000 fps=30\njdv-agent: lock disabled: x\nlast";
        drain_blocking(stderr, "console");
        assert_eq!(
            crate::log::capture::take(),
            [
                "DEBUG jdv::agent: [console] RATE target=4000000 fps=30",
                "WARN jdv::agent: [console] jdv-agent: lock disabled: x",
                "WARN jdv::agent: [console] last",
            ]
        );
    }

    #[test]
    fn one_suppression_line_a_minute() {
        let got = run(|d, t0| {
            for _ in 0..250 {
                d.feed(b"x\n", t0);
            }
            // Within the minute: counted, not reported.
            d.feed(b"x\n", t0 + Duration::from_millis(10));
            d.feed(b"x\n", t0 + Duration::from_millis(20));
            // After it: the line gets through and the report follows it.
            d.feed(b"y\n", t0 + Duration::from_secs(61));
            d.feed(b"x\n", t0 + Duration::from_secs(62));
        });
        let sup: Vec<_> = got.iter().filter(|l| l.contains("suppressed")).collect();
        assert_eq!(sup.len(), 1, "{got:?}");
        assert!(sup[0].starts_with("52 "), "{sup:?}");
        assert!(got.iter().any(|l| l == "y"));
    }
}
