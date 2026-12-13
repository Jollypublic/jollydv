//! The relaunch's platform-neutral half: the child's argv, the relay of its lines, and the
//! `relaunch` and `sas` verdicts. A [`Spawner`] starts the child: on Windows `win32::Win32Spawner`, whose module also
//! holds the child's side of the pipes; in the tests a fake or [`Unsupported`].
//!
//! PA-01: the parent writes a nonce down the child's read pipe, the
//! child echoes it as its first line, `echo`, over its write pipe, and the parent prints `inherit-cross-session`.

use crate::report::{Line, Summary, Verdict};
use crate::run::{self, Report};
use crate::{Args, Desktop, Session};
use jdv_platform_win::audio_probe::AudioProbe;
use jdv_platform_win::display_plan::Layout;
use jdv_platform_win::probe::{Code, Failure, Probe, Switch};
use std::io::Write;
use std::time::Duration;

/// The most child lines relayed.
const RELAYED: usize = 48;
/// The wait between `SendSAS` and the second child.
const SAS_WAIT: Duration = Duration::from_secs(2);
/// How long a child under `--audio` may run, whatever `--frames`: AUD-4's two 10 s reads, the
/// unconverted fallback's two and `--watch 30`, with margin.
const AUDIO_BOUND: Duration = Duration::from_secs(120);
/// The longest the child waits for the nonce on its read pipe (PA-01).
#[cfg_attr(
    not(windows),
    expect(dead_code, reason = "the Win32 child reads the nonce")
)]
const NONCE_WAIT: Duration = Duration::from_secs(5);

/// What a child did: its lines as read, its exit code if it gave one, whether the bound ran out first, and how
/// writing the nonce down its read pipe failed, if it did (PA-01).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Outcome {
    pub lines: Vec<String>,
    pub exit: Option<u32>,
    pub timed_out: bool,
    pub nonce_unsent: Option<Failure>,
}

/// Starts the probe as SYSTEM in `session` on `desktop` (`winsta0\default` or `winsta0\winlogon`) with `args` after
/// its pipes' handles ([`child_args`]), writes `nonce` and a newline down its read pipe, reads its lines until it
/// exits or `bound` runs out, and ends it then.
pub trait Spawner {
    #[rustfmt::skip]
    fn run(&mut self, session: u32, desktop: &str, args: &[String], nonce: &str, bound: Duration) -> Result<Outcome, Failure>;

    /// [`Spawner::run`], handing each line read to `on_line`: here once the child is done, in order; the
    /// Win32 spawner hands each on as it reads it.
    #[rustfmt::skip]
    fn run_with(&mut self, session: u32, desktop: &str, args: &[String], nonce: &str, bound: Duration, on_line: &mut dyn FnMut(&str)) -> Result<Outcome, Failure> {
        let outcome = self.run(session, desktop, args, nonce, bound)?;
        outcome.lines.iter().for_each(|line| on_line(line));
        Ok(outcome)
    }
}

/// The child's argv: `--child <read> <write>` in decimal, then `args`, which [`parent`] gives as the
/// forwarded `--frames`, `--no-attach`, the check's flag, `--audio` and `--watch N`, or `--identity-only`.
#[cfg_attr(
    not(any(test, windows)),
    expect(dead_code, reason = "the Win32 spawner calls it")
)]
pub fn child_args(read: usize, write: usize, args: &[String]) -> Vec<String> {
    let handles = ["--child".to_owned(), read.to_string(), write.to_string()];
    handles.into_iter().chain(args.iter().cloned()).collect()
}

/// The child's lines, each renamed `<prefix>.<name>` or, if it doesn't parse, `relay FAIL malformed line`;
/// after 48 lines, one `relay FAIL over 48 lines` and nothing more.
pub fn relay(lines: &[String], prefix: &str) -> Vec<Line> {
    let fail = |detail| Line::new("relay", Verdict::Fail, detail).expect("a valid name");
    let renamed = |text: &String| {
        let line = Line::parse(text)?;
        let name = format!("{prefix}.{}", line.name);
        Line::new(&name, line.verdict, &line.detail)
    };
    let relay = |text: &String| renamed(text).unwrap_or_else(|| fail("malformed line"));
    let mut relayed: Vec<Line> = lines.iter().take(RELAYED).map(relay).collect();
    if lines.len() > RELAYED {
        relayed.push(fail("over 48 lines"));
    }
    relayed
}

/// Relaunches the probe as `args` asks, printing its own identity lines, the child's relayed lines
/// and the verdicts to `out`, then the summary; each child is sent `nonce` (PA-01). Without `--relaunch`, it is
/// [`run::run`]. Under `--audio`, `sound` answers the audio check's session 0 lines, after the identity (AUD-8).
pub fn parent(
    probe: &mut dyn Probe,
    sound: &mut dyn AudioProbe,
    spawner: &mut dyn Spawner,
    args: &Args,
    nonce: &str,
    out: &mut dyn Write,
) -> Summary {
    #[rustfmt::skip]
    let Args::Probe { relaunch: Some((session, desktop)), sas, frames, attach, lock, damage, display, thread_rule, wrong_desktop, clipboard, paste, audio, watch, keys, sas_child, sas_write, key_repeat, rights, switch } = *args else {
        return run::run(probe, sound, args, out);
    };
    let mut report = Report::new(out);
    let identity = run::identity(probe, &mut report);
    if audio {
        run::audio(sound, true, None, &mut report);
    }
    let target = match session {
        Session::Id(id) => Ok(Some(id)),
        Session::Console => identity.and_then(|i| i.console),
    };
    let Ok(Some(target)) = target else {
        let judged = target.map(|_| (false, "no console session".to_owned()));
        report.judge("relaunch", judged.clone());
        if sas {
            report.judge("sas", judged);
        }
        return report.finish();
    };
    let desktop = match desktop {
        Desktop::Default => r"winsta0\default",
        Desktop::Winlogon => r"winsta0\winlogon",
    };
    let mut forwarded = vec!["--frames".to_owned(), frames.to_string()];
    forwarded.extend((!attach).then(|| "--no-attach".to_owned()));
    forwarded.extend(lock.then(|| "--lock".to_owned()));
    forwarded.extend(damage.then(|| "--damage".to_owned()));
    forwarded.extend(thread_rule.then(|| "--thread-rule".to_owned()));
    forwarded.extend(wrong_desktop.then(|| "--wrong-desktop".to_owned()));
    forwarded.extend(clipboard.then(|| "--clipboard".to_owned()));
    forwarded.extend(paste.then(|| "--paste".to_owned()));
    if let Some(keys) = keys {
        forwarded.extend(["--keys".to_owned(), keys.to_string()]);
    }
    forwarded.extend(sas_child.then(|| "--sas-child".to_owned()));
    forwarded.extend(key_repeat.then(|| "--key-repeat".to_owned()));
    if let Some(rights) = rights {
        forwarded.extend(["--rights".to_owned(), rights.to_string()]);
    }
    if let Some(kind) = switch {
        forwarded.extend(["--switch".to_owned(), kind.name().to_owned()]);
    }
    forwarded.extend(audio.then(|| "--audio".to_owned()));
    if let Some(seconds) = watch {
        forwarded.extend(["--watch".to_owned(), seconds.to_string()]);
    }
    if let Some((mode, layout)) = display {
        forwarded.extend(["--display-mode".to_owned(), mode.to_string()]);
        // `only` is the child's default, so it is left out.
        if layout == Layout::Beside {
            forwarded.extend(["--display-layout".to_owned(), "beside".to_owned()]);
        }
    }
    let limit = if audio { AUDIO_BOUND } else { bound(frames) };
    // Under `--switch cad`, `SendSAS` once, as the child's `switch.ready` is read.
    let (cad, mut sent) = (switch == Some(Switch::Cad), None);
    let mut on_line = |line: &str| {
        if cad {
            on_ready(&mut *probe, &mut sent, line);
        }
    };
    let first = spawner.run_with(target, desktop, &forwarded, nonce, limit, &mut on_line);
    let before = first.as_ref().ok().and_then(|c| detail(c, "input-desktop"));
    let inherit = first.as_ref().map_err(|&f| f).map(|c| echoed(c, nonce));
    let judged = first.map(|child| {
        let relayed = relay(&child.lines, "child");
        relayed.iter().for_each(|l| report.print(l));
        let judged = relaunched(&child, target, desktop, limit);
        judged.map_or_else(|why| (false, why), |detail| (true, detail))
    });
    report.judge("relaunch", judged);
    report.judge("inherit-cross-session", inherit);
    if cad {
        let not_run = Ok((false, "not-run no switch.ready".to_owned()));
        let judged = sent.map_or(not_run, |sent| sent.map(|()| (true, "sent".to_owned())));
        report.judge("switch-sas", judged);
    }
    if sas {
        // Under `--sas-write` the value is written around the call; a failed read or write sends nothing.
        let written = sas_write.then(|| send_written(probe));
        let sent = match &written {
            None => probe.send_sas(),
            Some(Ok((_, sent))) => *sent,
            Some(Err(failure)) => Err(*failure),
        };
        if sent.is_ok() {
            std::thread::sleep(SAS_WAIT);
        }
        if let Some(written) = written {
            let judged = written.map(|(written, _)| written.judged(probe.sas_policy()));
            report.judge("sas-write", judged);
        }
        let second = sent.and_then(|()| {
            spawner.run(
                target,
                desktop,
                &["--identity-only".to_owned()],
                nonce,
                bound(0),
            )
        });
        let judged = second.map(|child| {
            let relayed = relay(&child.lines, "after-sas");
            relayed.iter().for_each(|l| report.print(l));
            sas_moved(before, detail(&child, "input-desktop"))
        });
        report.judge("sas", judged);
    }
    report.finish()
}

/// How long a child may run: 15 s plus 0.4 s per frame.
fn bound(frames: u32) -> Duration {
    Duration::from_secs(15) + Duration::from_millis(400) * frames
}

/// The detail of the child's relayed line `name`, if that line passed.
#[rustfmt::skip]
fn detail(child: &Outcome, name: &str) -> Option<String> {
    let line = child.lines.iter().take(RELAYED).filter_map(|l| Line::parse(l)).find(|l| l.name == name)?;
    (line.verdict == Verdict::Pass).then_some(line.detail)
}

/// `relaunch`: the child ran in `target`, on `desktop` (its last part, any case) and exited within `bound`;
/// otherwise the first condition unmet.
#[rustfmt::skip]
fn relaunched(child: &Outcome, target: u32, desktop: &str, bound: Duration) -> Result<String, String> {
    let id = detail(child, "session").and_then(|d| d.strip_prefix("id=")?.split(' ').next()?.parse::<u32>().ok());
    let id = id.ok_or("no session id")?;
    if id != target {
        return Err(format!("session {id} not {target}"));
    }
    let thread = detail(child, "thread-desktop").ok_or("no thread-desktop")?;
    let wanted = desktop.trim_start_matches("winsta0");
    if !thread.to_ascii_lowercase().ends_with(wanted) {
        return Err(format!("thread-desktop {thread} not {wanted}"));
    }
    if child.timed_out {
        return Err(format!("still running at {:.1} s", bound.as_secs_f64()));
    }
    let exit = child.exit.ok_or("no exit code")?;
    Ok(format!("session={id} desktop={thread} exit={exit}"))
}

/// `inherit-cross-session` (PA-01): PASS only if the child's `echo` line passed with the nonce it was sent; else the
/// failed write, the child's own `echo` FAIL, a different echo, or none.
fn echoed(child: &Outcome, nonce: &str) -> (bool, String) {
    if let Some(failure) = child.nonce_unsent {
        return (false, failure.to_string());
    }
    let mut lines = child
        .lines
        .iter()
        .take(RELAYED)
        .filter_map(|l| Line::parse(l));
    let Some(echo) = lines.find(|l| l.name == "echo") else {
        return (false, "no echo".to_owned());
    };
    let sent = format!("nonce={nonce}");
    match echo.verdict {
        Verdict::Pass if echo.detail == sent => (true, sent),
        Verdict::Pass => (false, format!("sent {sent} echoed {}", echo.detail)),
        Verdict::Fail => (false, format!("echo {}", echo.detail)),
    }
}

/// The child's first line, `echo` (PA-01): PASS `nonce=<what it read>` for a line read from its read pipe before
/// [`NONCE_WAIT`] ran out, its newline dropped; else FAIL, an empty read being the pipe closed first.
#[cfg_attr(
    not(any(test, windows)),
    expect(dead_code, reason = "the Win32 child prints it")
)]
pub fn echo(read: Result<Vec<u8>, String>) -> Line {
    let read = read.and_then(|bytes| match bytes.strip_suffix(b"\n") {
        Some(nonce) => Ok(format!("nonce={}", String::from_utf8_lossy(nonce))),
        None if bytes.is_empty() => Err("pipe closed before a nonce".to_owned()),
        None => Err("no newline after the nonce".to_owned()),
    });
    let (verdict, detail) = read.map_or_else(|e| (Verdict::Fail, e), |d| (Verdict::Pass, d));
    Line::new("echo", verdict, &detail).expect("a valid name")
}

/// `sas`: PASS only if the input desktop was `Default` before `SendSAS` and is `Winlogon` after it.
fn sas_moved(before: Option<String>, after: Option<String>) -> (bool, String) {
    let is = |d: &Option<String>, name| d.as_ref().is_some_and(|d| d.eq_ignore_ascii_case(name));
    let pass = is(&before, "Default") && is(&after, "Winlogon");
    let shown = |d: Option<String>| d.unwrap_or_else(|| "none".to_owned());
    let detail = format!("before={} after={}", shown(before), shown(after));
    (pass, detail)
}

/// `--switch cad`'s parent half: at the child's first `switch.ready` PASS, `SendSAS` once, its result kept
/// in `sent` for `switch-sas`; any other line, or a later one, calls nothing.
fn on_ready(probe: &mut dyn Probe, sent: &mut Option<Result<(), Failure>>, text: &str) {
    let ready =
        Line::parse(text).is_some_and(|l| l.name == "switch.ready" && l.verdict == Verdict::Pass);
    if ready && sent.is_none() {
        *sent = Some(probe.send_sas());
    }
}

/// `sas-child` (PA-04's child half): the input desktop read, `SendSAS`, `SAS_WAIT` and the input desktop
/// read again, judged as `sas` is; a failed call is FAIL naming it.
pub fn sas_child(probe: &mut dyn Probe, report: &mut Report<'_>) {
    let input = |probe: &mut dyn Probe| probe.identity().and_then(|i| i.input_desktop);
    let judged = input(probe).and_then(|before| {
        probe.send_sas()?;
        std::thread::sleep(SAS_WAIT);
        Ok(sas_moved(Some(before), Some(input(probe)?)))
    });
    report.judge("sas-child", judged);
}

/// What `--sas-write` found and did before `SAS_WAIT`: the value found, and the delete's result when
/// it wrote 3.
struct Written {
    found: Option<u32>,
    deleted: Option<Result<(), Failure>>,
}

/// Reads `sas_policy`; absent, writes 3, sends `SendSAS` and deletes the value as soon as the call returns; found,
/// writes nothing and sends as `--sas` does. Gives what it did and the send's result; a failed read or write sends
/// nothing and is the error.
fn send_written(probe: &mut dyn Probe) -> Result<(Written, Result<(), Failure>), Failure> {
    let found = probe.sas_policy()?;
    if found.is_some() {
        return Ok((
            Written {
                found,
                deleted: None,
            },
            probe.send_sas(),
        ));
    }
    probe.sas_write(3)?;
    let sent = probe.send_sas();
    let deleted = Some(probe.sas_delete());
    Ok((Written { found, deleted }, sent))
}

impl Written {
    /// `sas-write`: `found=absent|<n> wrote=3|no deleted=yes|no|<failure>
    /// after=absent|<n>|<failure>`, PASS when found absent, written, deleted and read absent `after` the wait.
    fn judged(&self, after: Result<Option<u32>, Failure>) -> (bool, String) {
        let shown = |v: Option<u32>| v.map_or_else(|| "absent".to_owned(), |n| n.to_string());
        let wrote = if self.deleted.is_some() { "3" } else { "no" };
        let deleted = match self.deleted {
            None => "no".to_owned(),
            Some(Ok(())) => "yes".to_owned(),
            Some(Err(failure)) => failure.to_string(),
        };
        let pass = self.found.is_none() && self.deleted == Some(Ok(())) && after == Ok(None);
        let after = after.map_or_else(|failure| failure.to_string(), shown);
        let found = shown(self.found);
        (
            pass,
            format!("found={found} wrote={wrote} deleted={deleted} after={after}"),
        )
    }
}

/// The spawner without its Win32 calls: the child never starts.
#[cfg_attr(
    all(windows, not(test)),
    expect(dead_code, reason = "main runs the Win32 spawner")
)]
pub struct Unsupported;

#[rustfmt::skip]
impl Spawner for Unsupported {
    fn run(&mut self, _: u32, _: &str, _: &[String], _: &str, _: Duration) -> Result<Outcome, Failure> {
        Err(Failure { call: "CreateProcessAsUserW", code: Code::Unsupported })
    }
}

#[cfg(windows)]
pub mod win32 {
    //! The relaunch's Win32 half: the parent's spawner, [`Win32Spawner`], through `jdv-platform-win`'s
    //! `launch` seam, and the child's side of the two pipes, [`child`].
    use super::{NONCE_WAIT, Outcome, RELAYED, Spawner, child_args};
    use jdv_platform_win::launch::{self, Launch, Spawn};
    use jdv_platform_win::probe::Failure;
    use std::ffi::OsStr;
    use std::fs::File;
    use std::io::{self, BufRead, BufReader, Read, Write};
    use std::os::windows::io::{AsHandle, AsRawHandle};
    use std::sync::mpsc::{self, RecvTimeoutError};
    use std::time::{Duration, Instant};
    use std::{env, process, thread};

    /// How long the parent waits for the child to exit once its lines end.
    const EXIT_WAIT: Duration = Duration::from_secs(5);
    /// The most the child reads for the nonce's line (PA-01): 16 hex digits and a newline fit well within it.
    const NONCE_MOST: u64 = 64;

    /// Starts the probe's own executable as the child, passing it one end of each of two anonymous pipes: it writes
    /// its lines to the first and watches the second, whose other end the parent holds until the child is done.
    pub struct Win32Spawner;

    impl Spawner for Win32Spawner {
        fn run(
            &mut self,
            session: u32,
            desktop: &str,
            args: &[String],
            nonce: &str,
            bound: Duration,
        ) -> Result<Outcome, Failure> {
            self.run_with(session, desktop, args, nonce, bound, &mut |_| {})
        }

        /// Hands each line kept to `on_line` as it is read, while the child runs (`--switch`'s `switch.ready`).
        fn run_with(
            &mut self,
            session: u32,
            desktop: &str,
            args: &[String],
            nonce: &str,
            bound: Duration,
            on_line: &mut dyn FnMut(&str),
        ) -> Result<Outcome, Failure> {
            let deadline = Instant::now() + bound;
            let failed = |call| move |e: io::Error| Failure::from_io(call, &e);
            let (lines, their_write) = io::pipe().map_err(failed("CreatePipe"))?;
            // Ours carries the nonce, then stays open until the child is done: its close tells a child that outlives
            // us to exit 3.
            let (their_read, mut ours) = io::pipe().map_err(failed("CreatePipe"))?;
            let program = env::current_exe().map_err(failed("GetModuleFileNameW"))?;
            let value = |end: &dyn AsRawHandle| end.as_raw_handle() as usize;
            let argv = child_args(value(&their_read), value(&their_write), args);
            let argv: Vec<&OsStr> = argv.iter().map(OsStr::new).collect();
            let pipes = [their_read.as_handle(), their_write.as_handle()];
            let spawn = Spawn {
                program: &program,
                args: &argv,
                session,
                desktop,
                pipes,
            };
            let launched = launch::Win32Launch.launch(&spawn);
            // The child holds its own copies now; with ours closed, its exit ends the read below.
            drop((their_read, their_write));
            let process = launched.map_err(|e| {
                e.downcast::<Failure>()
                    .unwrap_or_else(|e| Failure::from_io("CreateProcessAsUserW", &e))
            })?;
            // PA-01: one line down the child's inherited read end; a few bytes, so the pipe's buffer takes them at once.
            let sent = ours.write_all(format!("{nonce}\n").as_bytes());
            let nonce_unsent = sent.err().map(|e| Failure::from_io("WriteFile", &e));
            let (send, received) = mpsc::channel();
            thread::spawn(move || {
                for line in BufReader::new(lines).lines().map_while(Result::ok) {
                    if send.send(line).is_err() {
                        break;
                    }
                }
            });
            let mut outcome = Outcome {
                nonce_unsent,
                ..Outcome::default()
            };
            loop {
                match received.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
                    // Past the relay's cap a line is read and dropped, so the child never blocks on a full pipe.
                    Ok(line) if outcome.lines.len() <= RELAYED => {
                        on_line(&line);
                        outcome.lines.push(line);
                    }
                    Ok(_) => {}
                    Err(RecvTimeoutError::Disconnected) => break,
                    Err(RecvTimeoutError::Timeout) => {
                        outcome.timed_out = true;
                        break;
                    }
                }
            }
            if !outcome.timed_out {
                // A failed wait is no exit code, which `relaunch` reports.
                outcome.exit = launch::wait(&process, EXIT_WAIT).ok().flatten();
            }
            if outcome.exit.is_none() {
                // Still running at the bound, or after its lines ended: it is ended, and its read thread with it.
                let _ = launch::kill(&process);
            }
            Ok(outcome)
        }
    }

    /// The child's side: takes the two pipe ends named in its argv, exits 3 as soon as the read end
    /// closes (its parent is gone), and gives the write end, for its lines, with the nonce's line as read from the
    /// read end within [`NONCE_WAIT`] (PA-01), or why it wasn't.
    pub fn child(read: usize, write: usize) -> io::Result<(File, Result<Vec<u8>, String>)> {
        let [read, write] = launch::inherited(read, write)?;
        let (send, received) = mpsc::channel();
        thread::spawn(move || {
            let mut read = BufReader::new(File::from(read));
            let mut nonce = Vec::new();
            let line = (&mut read).take(NONCE_MOST).read_until(b'\n', &mut nonce);
            let line = line
                .map(|_| nonce)
                .map_err(|e| Failure::from_io("ReadFile", &e).to_string());
            let _ = send.send(line);
            // After its one line the parent writes nothing, so this returns only once its end closes, or the read
            // fails.
            let _ = io::copy(&mut read, &mut io::sink());
            process::exit(3);
        });
        let nonce = received.recv_timeout(NONCE_WAIT);
        let wait = NONCE_WAIT.as_secs();
        let nonce = nonce.unwrap_or_else(|_| Err(format!("no nonce within {wait} s")));
        Ok((File::from(write), nonce))
    }
}

#[cfg(test)]
mod tests;
