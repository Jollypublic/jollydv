//! `jdvd.exe selftest`: the service's own lines.
//!
//! Run as SYSTEM in session 0 beside the installed service, it prints `agent-orphan`, then the lines of the agent's
//! own `--selftest capture`, `codec`, `clipboard`, `files` and `input`, relayed, then `console-state` and
//! `sas-policy`, then `session-signout`, then the lines for `service`, `service-badflag`, `console`, `launch` and
//! `channel`, then `signin` and `signin-rights`, and exits with its report's code. The checks ask the host
//! through [`Host`], which the tests script, so they build and are tested on every target; only [`Win32Host`] is
//! `cfg(windows)`. Each check runs on a thread of its own and is cut at its bound.
//!
//! `jdvd.exe selftest secure` is a second run with its own 600 s: `console-state` with the input desktop's name,
//! then the relay of the agent's `--selftest secure`, then `sas`, then `lock-leave` and `unlock`, in each state its
//! driver stages. `console-state`, `sas`, `lock-leave` and `unlock` drive a real agent over the local channel, as a
//! client's relay does; `unlock` types the staged password through it.
//!
//! The `service` line only asks the service control manager: its stop is the stop control, never a termination, so
//! an agent is ended by the service's own stop path and by nothing here; the supervisor gives that path the 5 s
//! after `shutdown` in which the agent releases its keys (the note on #1790). A stop that overruns is a FAIL line,
//! and the service is then asked to start all the same. The selftest's own agents run with `--selftest`: they serve
//! nothing, and only `input`'s injects, releasing every key it pressed before it prints its last line.
//! Each is killed once its check has ended or been cut, before the next check starts.
//!
//! The sign-in lines need `--selftest-account NAME`, a local administrator staged on the box, and its password on
//! standard input; without them they print `FAIL not-run`. The password is never printed or logged, and every copy
//! of it is zeroed when dropped; the run's own copy before the process exits.
//!
//! `agent-orphan` takes two runs: `jdvd.exe selftest --kill-self` runs no check; it launches an agent,
//! keeps its process ID and the time in a record, and ends without the agent's kill, as a killed `jdvd` does. The
//! next run's `agent-orphan` reads the record and finds no such agent; without a record it is `FAIL not-run`.

use std::fmt::Display;
use std::io::{self, Read, Write};
use std::sync::{Arc, Mutex, PoisonError, mpsc};
use std::time::{Duration, Instant, SystemTime};

use jdv_platform_win::line_grammar::Verdict;
use jdv_platform_win::lock_confirm::{Confirm, READ, State};
use jdv_platform_win::lock_plan::{self, Console, In, LockState, Owed, cad_required};
use jdv_platform_win::probe::{Code, Failure};
use jdv_platform_win::sas_plan::{Availability, Plan, Policy, decide};
use jdv_platform_win::scm::{
    DOES_NOT_EXIST, Entry, NEVER_STARTED, Op, RUNNING, SPECIFIC_ERROR, STOPPED, TEMP,
};
use jdv_platform_win::selftest::{Line, Report};
use jdv_proto::control::SasOutcome;
use jdv_proto::header::{HEADER_LEN, Header};
use jdv_proto::local_channel::{
    self, Codec, InputDesktop, LocalDirection, LockResult, Ready, Start, Started,
};
use jdv_proto::{channel, message_type};

use zeroize::Zeroizing;

#[cfg(windows)]
use crate::sign_in::lock;
use crate::windows::agent_launch::Kill;
use crate::windows::sas::{Seams, Sequence};
use crate::windows::service::NAME;
use crate::windows::sign_in::Why;
#[cfg(windows)]
use jdv_platform_win::processes::Process;

/// SYSTEM's SID, the user of the agent's token.
const SYSTEM: &str = "S-1-5-18";

/// jdvd's two ends of a selftest agent's channel: what the agent writes, and what it reads.
pub type Ends = (Box<dyn Read + Send>, Box<dyn Write + Send>);
/// A launched agent: its two ends and its kill. A kill of an agent that has exited fails, and is ignored.
pub type Launched = (Box<dyn Read + Send>, Box<dyn Write + Send>, Kill);

/// The kills of the agents a check has launched, shared by its thread and [`run`]; `None` once `run` has taken
/// them, when a launch that returns late is killed at once.
type Kills = Mutex<Option<Vec<Kill>>>;

/// What the checks ask of the host.
pub trait Host: Send + Sync + 'static {
    /// The service `name` as the service control manager reports it now.
    fn service(&self, name: &str) -> io::Result<Entry>;
    /// Does `op` to the service `name`, without waiting for what follows.
    fn control(&self, name: &str, op: Op<'_>) -> io::Result<()>;
    /// The console session of this moment; `None` for `0xFFFFFFFF`.
    fn console(&self) -> Option<u32>;
    /// Launches the agent with `--selftest <name>` by the service's own launch path.
    fn agent(&self, name: &'static str) -> io::Result<Launched>;
    /// Launches a real agent, with no `--selftest`, by the same path into the console session.
    fn served(&self) -> io::Result<Launched>;
    /// A copy of the staged account; `None` without `--selftest-account` or without a password.
    fn staged(&self) -> Option<Staged>;
    /// `/sign-in`'s sign-in step for `user` with `password`, without the failure budget: `Ok` when it admits.
    fn signin(&self, user: &str, password: Zeroizing<Vec<u8>>) -> Result<(), Why>;
    /// Whether `--selftest-signout` allows `session-signout` to sign the console's user out.
    fn signout_allowed(&self) -> bool;
    /// Whether a user is signed in at the console now.
    fn signed_in(&self) -> io::Result<bool>;
    /// SYSTEM's agent processes running now: each one's process ID and session.
    fn agents(&self) -> io::Result<Vec<(u32, u32)>>;
    /// Signs the user of session `id` out, without waiting for what follows.
    fn signout(&self, id: u32) -> io::Result<()>;
    /// The time now, by which the session lines are timed; the tests' host scripts it.
    fn now(&self) -> Instant {
        Instant::now()
    }
    /// Waits `d` between two polls; the tests' host only moves its clock.
    fn sleep(&self, d: Duration) {
        std::thread::sleep(d);
    }
    /// Keeps `record` for the next run, in place of any kept before.
    fn keep(&self, record: &str) -> io::Result<()>;
    /// Takes the record the last `--kill-self` run kept, if there is one.
    fn kept(&self) -> io::Result<Option<String>>;
    /// Session `id`'s state by `session_state`'s query: who is signed in and the lock flag; `Err` holds the code.
    fn session_state(&self, id: u32) -> Result<Console, u32>;
    /// Whether `SendSAS` resolves, and the `SoftwareSASGeneration` value read now.
    fn sas(&self) -> (Availability, Policy);
    /// The attention sequence's seams as jdvd's service has them, its service name the marker's.
    fn seams(&self) -> Arc<Seams>;
    /// `sas_guard`'s `recover` for the service's marker, its result logged.
    fn recover(&self);
    /// `DisableCAD` by `session_state`'s read, for `lock_plan`'s `cad_required`.
    fn cad(&self) -> Option<u32>;
    /// Milliseconds since the Unix epoch, by which `agent-orphan`'s two runs are timed apart.
    fn wall_ms(&self) -> u64 {
        let since = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH);
        since.map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
    }
}

/// The account `--selftest-account` names and the password read from standard input. No `Debug`: the
/// password is never printed, and it is zeroed when dropped.
#[derive(Clone)]
pub struct Staged {
    pub name: String,
    pub password: Zeroizing<Vec<u8>>,
}

/// At most this many bytes of password are read from standard input.
const PASSWORD_MAX: u64 = 1024;

/// The staged account: `name` with the password read from `input`, its line end taken off (PowerShell's
/// `WriteLine` ends it with CR LF). `None` without a name, or with an empty password. The buffer is never grown, so
/// no copy is left behind unzeroed.
pub fn read_staged(name: Option<String>, mut input: impl Read) -> io::Result<Option<Staged>> {
    let Some(name) = name else { return Ok(None) };
    let mut password = Zeroizing::new(Vec::with_capacity(2 * PASSWORD_MAX as usize));
    (&mut input)
        .take(PASSWORD_MAX + 1)
        .read_to_end(&mut password)?;
    if password.len() as u64 > PASSWORD_MAX {
        let more = format!("more than {PASSWORD_MAX} bytes of password");
        return Err(io::Error::new(io::ErrorKind::InvalidData, more));
    }
    for end in *b"\n\r" {
        if password.last() == Some(&end) {
            password.pop();
        }
    }
    Ok((!password.is_empty()).then_some(Staged { name, password }))
}

/// A check's detail: `Ok` for PASS, `Err` for FAIL. A check takes the host, its second, which tests shorten, and
/// the list its agents' kills go to.
type Checked = Result<String, String>;
type Check = fn(&dyn Host, Duration, &Kills) -> Checked;

/// Launches the agent `name` and hands its kill to [`run`] as soon as the launch returns.
fn agent(host: &dyn Host, kills: &Kills, name: &'static str) -> io::Result<Ends> {
    host.agent(name).map(|launched| hold(kills, launched))
}

/// A launched agent's kill, handed to [`run`]; its ends.
fn hold(kills: &Kills, (read, write, kill): Launched) -> Ends {
    let mut held = kills.lock().unwrap_or_else(PoisonError::into_inner);
    match held.as_mut() {
        Some(list) => list.push(kill),
        None => {
            drop(held);
            kill();
        }
    }
    (read, write)
}

/// A failed step's detail: what failed, then its error.
fn why<E: Display>(what: &str) -> impl Fn(E) -> String + '_ {
    move |e| format!("{what}: {e}")
}

/// A check: the line of its entry's name, or an agent's selftest whose lines are relayed.
#[derive(Clone, Copy)]
enum Kind {
    One(Check),
    /// The agent launched through [`agent`] with `--selftest <the entry's name>`, which owes these lines, in order.
    Relay(&'static [&'static str]),
}
use Kind::{One, Relay};

/// Each run ends within 600 s.
const BUDGET: u32 = 600;

/// A row of a run: a check's name, its bound in seconds and its kind.
type Row = (&'static str, u32, Kind);

/// The two runs, each within [`BUDGET`] by its own bounds: `jdvd.exe selftest`, and `jdvd.exe selftest secure`,
/// whose lines need the states its driver stages.
#[derive(Clone, Copy)]
pub enum Run {
    Default,
    Secure,
}

impl Run {
    /// The run's checks, in the order they run.
    fn checks(self) -> &'static [Row] {
        match self {
            Run::Default => &CHECKS,
            Run::Secure => &SECURE_CHECKS,
        }
    }

    /// The run's lines, in the order it gives them.
    fn lines(self) -> Vec<&'static str> {
        self.checks().iter().flat_map(owed).collect()
    }
}

/// The lines a row gives: its own, or those its relay owes.
fn owed(&(name, _, kind): &Row) -> Vec<&'static str> {
    match kind {
        One(_) => vec![name],
        Relay(owed) => owed.to_vec(),
    }
}

/// `--only`'s list: each name a line of the `secure` run, in the list's order; any other name, or
/// an empty one, is an error, which `main` makes a usage error.
pub fn only(list: &str) -> Result<Vec<&'static str>, String> {
    let lines = Run::Secure.lines();
    let line = |n: &str| lines.iter().copied().find(|l| *l == n);
    let each = |n| line(n).ok_or_else(|| format!("--only: {n:?} is not a line of the secure run"));
    list.split(',').map(each).collect()
}

/// The default run's checks, in the order they run.
const CHECKS: [Row; 16] = [
    // Before the sign-out, which would end a surviving orphan with its session and so pass this line.
    ("agent-orphan", 30, One(orphan)),
    // The agent's own lines: after `agent-orphan`, whose time they would stretch, and before the sign-out,
    // since `clipboard` and `files` need the console's user and the capture follows Default alone. The
    // agent's own bounds, 30 s for each 120 acquires, 10 s idle and 30 s to recover, and 30 s over them for the
    // mode's set and restore, so a cut never lands before the restore (#2139).
    (
        "capture",
        130,
        Relay(&[
            "capture-default",
            "capture-idle",
            "capture-damage",
            "recovery-mode",
        ]),
    ),
    // OpenH264 loaded from jdvd's `--openh264-path`, a 1080p key frame and 120 frames.
    ("codec", 25, Relay(&["codec-h264"])),
    // 1 MiB out and back, 1 s for its update to be heard, and the token that closed the clipboard.
    ("clipboard", 15, Relay(&["clipboard"])),
    // Two uploads and a junction's, as the console's user, and their clean-up.
    ("files", 15, Relay(&["files"])),
    // Input on Default, which needs the console's user, and after the capture, whose idle line wants a static
    // desktop. The agent's own time, about 5 s: a 2 s hold, 200 ms polls and 100 ms steps; 30 s over it.
    (
        "input",
        35,
        Relay(&[
            "input-pointer",
            "input-key",
            "input-repeat",
            "input-release",
        ]),
    ),
    // The console's state (the input desktop's name is the `secure` run's) and the sequence's policy, in the state
    // the driver staged, so before the sign-out. Each is one or two reads: 5 s.
    ("console-state", 5, One(console_state)),
    ("sas-policy", 5, One(sas_policy)),
    // Before `service`, whose stop ends the driver's client with `shutdown`, and a client that is not attached is
    // `not-run` here (#2096). The lines after it run at the new console session, as a run with nobody signed in does.
    ("session-signout", 75, One(signout)),
    ("service", 60, One(service)),
    ("service-badflag", 40, One(badflag)),
    ("console", 15, One(console)),
    ("launch", 30, One(launch)),
    ("channel", 30, One(channel)),
    ("signin", 30, One(signin)),
    ("signin-rights", 30, One(rights)),
];

/// The `secure` run's checks, in the order they run, each in the state the driver staged.
const SECURE_CHECKS: [Row; 5] = [
    // A real agent's start and its first `input_desktop`, within [`FIRST`], and 5 s over them.
    ("console-state", 10, One(console_named)),
    // The agent's 30 s at the logon screen, or two switches of 30 s each signed in; 30 s over it.
    (
        "secure",
        90,
        Relay(&["capture-winlogon", "input-winlogon", "desktop-switch"]),
    ),
    // A real agent's start and first report within [`FIRST`], the call and `sas_plan`'s 2 s `CONFIRM`, [`SETTLE`],
    // 2 s for the Escape's report and 1 s for the agent's end; 5 s over them.
    ("sas", 20, One(sas)),
    // The start and first report, the agent's wait of up to 5 s for `Default` and `lock_confirm`'s 5 s after its
    // reply, the end; 5 s over them.
    ("lock-leave", 25, One(lock_leave)),
    // The start and first report, the sequence where it is required, the agent's `Winlogon` within [`FIRST`] and
    // [`SETTLE`], the typing, [`UNLOCK`] and the end; 5 s over.
    ("unlock", 60, One(unlock)),
];

/// The sum of `checks`' bounds, in seconds.
const fn total(checks: &[Row]) -> u32 {
    let (mut sum, mut i) = (0, 0);
    while i < checks.len() {
        (sum, i) = (sum + checks[i].1, i + 1);
    }
    sum
}
const _: () = assert!(total(&CHECKS) <= BUDGET, "the run ends within 600 s");
const _: () = assert!(
    total(&SECURE_CHECKS) <= BUDGET,
    "the secure run ends within 600 s"
);

/// Runs every check of the run `which` against `host`, each cut at its bound, and returns the report. `unit` is
/// the checks' second, which the tests shorten. Once a check has ended or been cut, each agent it launched is killed before the next
/// check starts; a cut check's thread then ends, its read at end-of-file. A relay's lines are given as it
/// ends, with those it read before a cut. With `chosen` (`--only`), a check runs only when a line it owes is chosen,
/// and only the chosen lines are given.
pub fn run<H: Host>(
    host: &Arc<H>,
    which: Run,
    chosen: Option<&[&str]>,
    unit: Duration,
    each: &mut dyn FnMut(&Line),
) -> Report {
    let (mut report, mut marked) = (Report::default(), false);
    let wanted = |name: &str| chosen.is_none_or(|c| c.contains(&name));
    for row @ &(name, bound, kind) in which.checks() {
        if !owed(row).into_iter().any(wanted) {
            continue;
        }
        let kills = Arc::new(Mutex::new(Some(Vec::new())));
        let read = Arc::new(Mutex::new(Vec::new()));
        let theirs = (kills.clone(), read.clone());
        let (host, (tx, rx)) = (host.clone(), mpsc::channel());
        std::thread::spawn(move || {
            tx.send(match kind {
                One(check) => check(&*host, unit, &theirs.0),
                Relay(owed) => relay(&*host, &theirs.0, name, owed, &theirs.1),
            })
        });
        let checked = rx.recv_timeout(unit * bound);
        let launched = kills.lock().unwrap_or_else(PoisonError::into_inner).take();
        launched.into_iter().flatten().for_each(|kill| kill());
        let cut = |e| Err(format!("cut at its bound of {bound} s: {e}"));
        let checked = checked.unwrap_or_else(cut);
        let lines = match kind {
            One(_) => vec![line(name, checked)],
            Relay(owed) => {
                let read =
                    std::mem::take(&mut *read.lock().unwrap_or_else(PoisonError::into_inner));
                relayed(name, owed, read, checked)
            }
        };
        for line in lines.into_iter().filter(|l| wanted(&l.name)) {
            let ran = line.verdict == Verdict::Fail && !line.detail.starts_with("not-run");
            marked |= ran && SEQUENCES.contains(&line.name.as_str());
            each(&line);
            report.push(line);
        }
    }
    if marked {
        host.recover();
    }
    report
}

/// The lines whose sequence may write `SoftwareSASGeneration`: after one of them failed or was cut, a value of 3 and
/// the marker may be left, so `sas_guard`'s `recover` runs before the exit rather than at the service's next start.
const SEQUENCES: [&str; 2] = ["sas", "unlock"];

/// The line `name`: PASS with the detail of `Ok`, FAIL with that of `Err`.
fn line(name: &str, checked: Checked) -> Line {
    let (verdict, detail) = match checked {
        Ok(detail) => (Verdict::Pass, detail),
        Err(detail) => (Verdict::Fail, detail),
    };
    Line::new(name, verdict, &detail).expect("a valid name")
}

/// The agent launched with `--selftest <name>`, at most [`READ_MAX`] bytes read from it a line at a time, and
/// each line it owes put in `read` as it comes, as it printed it, when it is the one due. `Err` is why it stopped.
fn relay(
    host: &dyn Host,
    kills: &Kills,
    name: &'static str,
    owed: &[&str],
    read: &Mutex<Vec<Line>>,
) -> Checked {
    let (from, _write) = agent(host, kills, name).map_err(why("the launch"))?;
    let mut from = io::BufReader::new(from.take(READ_MAX));
    for (i, due) in owed.iter().enumerate() {
        let mut said = String::new();
        if io::BufRead::read_line(&mut from, &mut said).map_err(why("the read"))? == 0 {
            return Err(format!("end-of-file after {i} of {} lines", owed.len()));
        }
        let line = Line::parse(said.trim_end_matches(['\r', '\n'])).filter(|l| l.name == *due);
        let line = line.ok_or_else(|| format!("line {} is not {due}: {said:?}", i + 1))?;
        read.lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(line);
    }
    Ok(String::new())
}

/// A relay's lines: those it read, then a FAIL for each one it still owes, naming why it stopped.
fn relayed(name: &str, owed: &[&str], read: Vec<Line>, checked: Checked) -> Vec<Line> {
    let why = checked.err().unwrap_or_default();
    let owing = owed.iter().skip(read.len());
    let owing = owing.map(|due| line(due, Err(format!("--selftest {name}: {why}"))));
    read.into_iter().chain(owing).collect()
}

/// An entry in a detail's words, the account last: a detail is cut at 160 characters.
fn brief(entry: &Entry) -> String {
    let Entry {
        account,
        state,
        exit,
    } = entry;
    format!("state {state}, exit {exit:?}, {account}")
}

/// Does `op` to the service `name` and polls it four times a second until `done`: the time that took, counted
/// from before `op`, and the entry then. Past 20 s it is an error, done or not.
fn timed(
    host: &dyn Host,
    name: &str,
    unit: Duration,
    op: Op<'_>,
    done: impl Fn(&Entry) -> bool,
) -> Result<(Duration, Entry), String> {
    let began = Instant::now();
    let sent = host.control(name, op);
    loop {
        let entry = host.service(name).map_err(why(name))?;
        let took = began.elapsed();
        if took > unit * 20 {
            let sent = sent.err().map_or("sent".into(), |e| e.to_string());
            let entry = brief(&entry);
            return Err(format!("{name} {op:?} {sent}: after 20 s {entry}"));
        }
        if done(&entry) {
            return Ok((took, entry));
        }
        std::thread::sleep(unit / 4);
    }
}

/// `service`: installed, LocalSystem and running; then a stop and a start, each within 20 s.
fn service(host: &dyn Host, unit: Duration, _: &Kills) -> Checked {
    let now = host.service(NAME).map_err(why(NAME))?;
    if !now.account.eq_ignore_ascii_case("LocalSystem") || now.state != RUNNING {
        return Err(format!("{}: not LocalSystem and running", brief(&now)));
    }
    let stopped = timed(host, NAME, unit, Op::Stop, |e| e.state == STOPPED);
    if stopped.is_err() {
        // The line FAILs, but the stop was sent and may yet complete: the box is not left without its service.
        // A start is refused while the stop is pending, so it is asked once a second, for 20 s at most.
        for _ in 0..20 {
            let _ = host.control(NAME, Op::Start);
            if host.service(NAME).is_ok_and(|e| e.state == RUNNING) {
                break;
            }
            std::thread::sleep(unit);
        }
    }
    let (stop, _) = stopped?;
    let (start, _) = timed(host, NAME, unit, Op::Start, |e| e.state == RUNNING)?;
    let (stop, start) = (stop.as_millis(), start.as_millis());
    Ok(format!("LocalSystem; stop {stop} ms, start {start} ms"))
}

/// `service-badflag`: a second entry for this `jdvd.exe` with an unknown flag fails its start within 20 s with
/// `ERROR_SERVICE_SPECIFIC_ERROR` and a service-specific exit code that is not 0. The entry is removed.
fn badflag(host: &dyn Host, unit: Duration, _: &Kills) -> Checked {
    let exe = std::env::current_exe().map_err(why("this program's path"))?;
    let line = format!("\"{}\" --no-such-flag", exe.display());
    // What a run that was cut at its bound left behind.
    let _ = host.control(TEMP, Op::Delete);
    host.control(TEMP, Op::Create(&line))
        .map_err(why("create"))?;
    // A new entry is stopped too, with 1077; the failed start's exit code is any other. The start's own answer
    // decides nothing: the entry's exit codes do.
    let ended = |e: &Entry| e.state == STOPPED && e.exit.0 != NEVER_STARTED;
    let failed = timed(host, TEMP, unit, Op::Start, ended);
    if failed.is_err() {
        // It may still run, and a delete only marks an entry that runs: it is asked to stop first.
        let _ = host.control(TEMP, Op::Stop);
    }
    let removed = host.control(TEMP, Op::Delete);
    let (took, entry) = failed?;
    removed.map_err(why("delete"))?;
    // A delete only marks the entry; the manager drops it when the last handle closes. Polled four times a
    // second for 20 s until the query fails with 1060: any other error leaves the delete unproven.
    let began = Instant::now();
    loop {
        match host.service(TEMP) {
            Ok(_) if began.elapsed() > unit * 20 => {
                return Err(format!(
                    "{TEMP} is still there after its delete (exit {:?})",
                    entry.exit
                ));
            }
            Ok(_) => std::thread::sleep(unit / 4),
            Err(e) if Failure::from_io("OpenServiceW", &e).code == Code::Win32(DOES_NOT_EXIST) => {
                break;
            }
            Err(e) => return Err(format!("the query of {TEMP} after its delete: {e}")),
        }
    }
    let took = took.as_millis();
    match entry.exit {
        (SPECIFIC_ERROR, code @ 1..) => Ok(format!("specific exit code {code}, {took} ms")),
        exit => Err(format!("exit {exit:?}: no service-specific code")),
    }
}

/// `console`: the console session sampled ten times a second for 5 s; a window is a run of samples without one.
fn console(host: &dyn Host, unit: Duration, _: &Kills) -> Checked {
    let (began, mut samples) = (Instant::now(), Vec::new());
    while began.elapsed() < unit * 5 {
        samples.push((began.elapsed(), host.console()));
        std::thread::sleep(unit / 10);
    }
    judge_console(&samples)
}

/// A console sample: the time since the check's start, and the console session then (`None` for `0xFFFFFFFF`).
type Sample = (Duration, Option<u32>);

/// The verdict and detail of the `console` line, a pure function of its samples. A window is timed from
/// the sample before its first empty one (the check's start, when that one is first) to the next sample with a
/// session, or to the last sample.
fn judge_console(samples: &[Sample]) -> Checked {
    let (mut ids, mut windows, mut longest) = (Vec::<u32>::new(), 0, Duration::ZERO);
    let (mut open, mut before) = (None::<Duration>, Duration::ZERO);
    for &(at, reading) in samples {
        match (reading, open) {
            (Some(id), from) => {
                if !ids.contains(&id) {
                    ids.push(id);
                }
                if let Some(from) = from {
                    longest = longest.max(at - from);
                }
                open = None;
            }
            (None, None) => (windows, open) = (windows + 1, Some(before)),
            (None, Some(_)) => {}
        }
        before = at;
    }
    if let (Some(from), Some(&(last, _))) = (open, samples.last()) {
        longest = longest.max(last - from);
    }
    let list: Vec<String> = ids.iter().take(8).map(u32::to_string).collect();
    let seen = if list.is_empty() {
        "none".to_owned()
    } else {
        list.join(", ")
    };
    let ms = longest.as_millis();
    let gaps = format!("0xFFFFFFFF windows {windows}, longest {ms} ms");
    match samples.last() {
        Some(&(_, Some(id))) => Ok(format!("session {id}; seen {seen}; {gaps}")),
        _ => Err(format!(
            "no console session at the end of 5 s; seen {seen}; {gaps}"
        )),
    }
}

/// At most this many bytes are read from the agent.
const READ_MAX: u64 = 4096;

/// `launch`: the agent, launched with `--selftest handles`, says on its write end that it runs in the
/// console session as SYSTEM with exactly 2 inherited handles, and ends. The console session is read before the
/// launch and again once the agent's line is read; either may match.
fn launch(host: &dyn Host, _: Duration, kills: &Kills) -> Checked {
    let first = host.console();
    let (read, _write) = agent(host, kills, "handles").map_err(why("the launch"))?;
    let mut said = Vec::new();
    read.take(READ_MAX + 1)
        .read_to_end(&mut said)
        .map_err(why("the read"))?;
    if said.len() as u64 > READ_MAX {
        return Err(format!("more than {READ_MAX} bytes from the agent"));
    }
    let said = String::from_utf8(said).map_err(why("the read"))?;
    judge_launch(first, host.console(), &said)
}

/// The verdict and detail of the `launch` line from the two console readings and what the agent said.
fn judge_launch(first: Option<u32>, then: Option<u32>, said: &str) -> Checked {
    let line = Line::parse(said.trim_end()).ok_or(format!("not a line: {said:?}"))?;
    if first.is_none() && then.is_none() {
        return Err("no console session".into());
    }
    let wants: Vec<String> = [first, then]
        .into_iter()
        .flatten()
        .map(|s| format!("session={s} user={SYSTEM} inherited=3"))
        .collect();
    if line.name == "handles" && line.verdict == Verdict::Pass && wants.contains(&line.detail) {
        let show = |r: Option<u32>| r.map_or("none".to_owned(), |s| s.to_string());
        let moved = if first == then {
            String::new()
        } else {
            format!(" (console {} then {})", show(first), show(then))
        };
        Ok(format!("{}{moved}", line.detail))
    } else {
        let got = if line.name == "handles" && line.verdict == Verdict::Pass {
            line.detail.clone()
        } else {
            line.to_string()
        };
        Err(format!("{got}, not {}", wants.join(" or ")))
    }
}

/// `channel`: a 16-byte nonce out on one pipe comes back on the other from an agent launched with
/// `--selftest channel`, and then end-of-file, which is the agent's exit.
fn channel(host: &dyn Host, _: Duration, kills: &Kills) -> Checked {
    let (mut read, mut write) = agent(host, kills, "channel").map_err(why("the launch"))?;
    let (mut nonce, mut back, mut rest) = ([0; 16], [0; 16], Vec::new());
    getrandom::fill(&mut nonce).map_err(why("the nonce"))?;
    let sent = write.write_all(&nonce).and_then(|()| write.flush());
    sent.map_err(why("the write"))?;
    read.read_exact(&mut back).map_err(why("the read"))?;
    // jdvd's write end is not the pipe the agent writes to: end-of-file here is the agent's own ends closing.
    drop(write);
    read.read_to_end(&mut rest).map_err(why("end-of-file"))?;
    match (back == nonce, rest.len()) {
        (true, 0) => Ok("16 bytes out and back, then end-of-file".into()),
        (true, more) => Err(format!("{more} bytes after the nonce")),
        (false, _) => Err("the nonce came back changed".into()),
    }
}

/// The staged account, or the detail of a line that needs one and has none.
fn staged(host: &dyn Host) -> Result<Staged, String> {
    let none = "not-run no --selftest-account, or no password on standard input";
    host.staged().ok_or_else(|| none.to_owned())
}

/// `signin`: the staged administrator is admitted, and a wrong password and an unknown name get the same reply,
/// `auth_failed`, which `/sign-in` gives every refusal. The wrong password is the staged one with a letter added: one
/// failed logon on the account's lockout count. The unknown name is `jdvnone` and 8 random hex digits.
fn signin(host: &dyn Host, _: Duration, _: &Kills) -> Checked {
    let Staged { name, password } = staged(host)?;
    let mut wrong = Zeroizing::new(Vec::with_capacity(password.len() + 1));
    wrong.extend_from_slice(&password);
    wrong.push(b'x');
    let mut tail = [0; 4];
    getrandom::fill(&mut tail).map_err(why("the unknown name"))?;
    let unknown = format!("jdvnone{:08x}", u32::from_le_bytes(tail));
    let right = host.signin(&name, password.clone());
    let wrong = host.signin(&name, wrong);
    judge_signin(right, wrong, host.signin(&unknown, password))
}

/// The verdict and detail of the `signin` line from the three sign-ins' outcomes.
fn judge_signin(
    right: Result<(), Why>,
    wrong: Result<(), Why>,
    unknown: Result<(), Why>,
) -> Checked {
    let reply = |r: &Result<(), Why>| if r.is_ok() { "a token" } else { "auth_failed" };
    match (right, wrong, unknown) {
        (Err(why), ..) => Err(format!("the staged account was refused: code={why}")),
        (Ok(()), Err(w), Err(u)) => Ok(format!(
            "admitted; a wrong password and an unknown name both get auth_failed (code={w}, code={u})"
        )),
        (Ok(()), w, u) => Err(format!(
            "a wrong password gets {}, an unknown name {}",
            reply(&w),
            reply(&u)
        )),
    }
}

/// `signin-rights`: the staged administrator's check with the right password; 1385 or 1380 names the network
/// logon right.
fn rights(host: &dyn Host, _: Duration, _: &Kills) -> Checked {
    let Staged { name, password } = staged(host)?;
    judge_rights(host.signin(&name, password))
}

/// The verdict and detail of the `signin-rights` line. The check passed when its step after the logon decided.
fn judge_rights(signed: Result<(), Why>) -> Checked {
    match signed {
        Err(Why::Code(code @ (1380 | 1385))) => Err(format!(
            "code {code}: network logon not granted: SeNetworkLogonRight (Access this computer from the network) \
             missing, or SeDenyNetworkLogonRight held"
        )),
        Err(Why::Code(code)) => Err(format!("the check failed with code {code}")),
        Err(why @ (Why::Name | Why::Password | Why::Internal)) => Err(format!("no check: {why}")),
        Ok(()) | Err(Why::Group | Why::Domain(_)) => Ok("the network logon is granted".into()),
    }
}

/// `session-signout`: with a client attached by the driver, so that an agent runs in the console session, the
/// console's user is signed out; the time from the console session changing to an agent in the new one is printed,
/// and above 30 s fails. Each is polled four times a second; the console has 30 s to change.
fn signout(host: &dyn Host, unit: Duration, _: &Kills) -> Checked {
    let refused = "not-run sign-out not allowed (--selftest-signout)";
    host.signout_allowed().then_some(()).ok_or(refused)?;
    let was = host.console().ok_or("not-run no console session")?;
    let agents = host.agents().map_err(why("the agents"))?;
    if !agents.iter().any(|&(_, session)| session == was) {
        return Err(format!(
            "not-run no agent in console session {was}: no client attached"
        ));
    }
    let nobody = "not-run no user signed in at the console";
    let user = host.signed_in().map_err(why("the console's user"))?;
    user.then_some(()).ok_or(nobody)?;
    host.signout(was).map_err(why("the sign-out"))?;
    let began = host.now();
    let (now, changed) = loop {
        let at = host.now();
        match host.console() {
            Some(id) if id != was => break (id, at),
            _ if at - began > unit * 30 => {
                return Err(format!("console session {was} 30 s after its sign-out"));
            }
            _ => host.sleep(unit / 4),
        }
    };
    let moved = format!(
        "console {was} then {now} after {} ms",
        (changed - began).as_millis()
    );
    loop {
        let took = host.now() - changed;
        let agents = host.agents().map_err(why("the agents"))?;
        let seen = agents.iter().any(|&(_, session)| session == now);
        let ms = took.as_millis();
        match (seen, took > unit * 30) {
            (true, false) => {
                return Ok(format!("{moved}; an agent in session {now} {ms} ms later"));
            }
            (true, true) => {
                return Err(format!(
                    "{moved}; an agent in session {now} {ms} ms later, above 30 s"
                ));
            }
            (false, true) => return Err(format!("{moved}; no agent in session {now} after 30 s")),
            (false, false) => host.sleep(unit / 4),
        }
    }
}

/// The default run's `console-state`: the console session's state by `session_state`'s query, whether a user is
/// signed in and the lock flag, which reads locked with nobody signed in too. The line's other half, the input
/// desktop's name, is the `secure` run's, from a real agent's `input_desktop`.
fn console_state(host: &dyn Host, _: Duration, _: &Kills) -> Checked {
    let (read, _) = console_read(host)?;
    Ok(format!(
        "{read}; the input desktop's name is checked in the secure run"
    ))
}

/// The first half of `console-state`: the console session's state in words, and the state.
fn console_read(host: &dyn Host) -> Result<(String, Console), String> {
    let id = host.console().ok_or("no console session")?;
    let state = host.session_state(id);
    let state = state.map_err(|code| format!("session {id}: the query failed with code {code}"))?;
    let user = if state.signed_in {
        "a user signed in"
    } else {
        "nobody signed in"
    };
    let flag = match state.lock {
        LockState::Locked => "locked",
        LockState::Unlocked => "unlocked",
        LockState::Unknown => return Err(format!("session {id}, {user}, the flag unknown")),
    };
    Ok((format!("session {id}, {user}, the flag {flag}"), state))
}

/// The `secure` run's `console-state`, in any state. The first half, then the input desktop's name as a real agent
/// reports it, which PASSes only when the name is in `followed_desktops::FOLLOWED`.
fn console_named(host: &dyn Host, unit: Duration, kills: &Kills) -> Checked {
    let (read, _) = console_read(host)?;
    let mut agent = Served::start(host, kills)?;
    let name = agent
        .desktop(unit * FIRST)
        .map_err(|e| format!("{read}; {e}"));
    agent.end(unit);
    let name = name?;
    match jdv_platform_win::followed_desktops::FOLLOWED.contains(&name.as_str()) {
        true => Ok(format!("{read}; the input desktop {name}")),
        false => Err(format!("{read}; the input desktop {name:?}, not followed")),
    }
}

/// A real agent's `started` and its first `input_desktop` come within this many seconds of its launch.
const FIRST: u32 = 5;
/// The `start` the selftest sends: spec/local-channel.md §3's defaults, H.264 alone and no files.
const START: Start = Start {
    epoch: 1,
    codec: Codec::H264,
    max_bitrate_bps: 10_000_000,
    max_fps: 30,
    frame_seq_base: Some(0),
    tile_seq_base: Some(0),
    files: Some(false),
};

/// A real agent driven over the local channel, as a client's relay drives one: its startup, then
/// ordinary `key` messages. A reader thread reads every message it sends, checks each header against the closed
/// table, and passes on the names of its `input_desktop` reports inside the epoch; the rest are dropped.
struct Served {
    write: Box<dyn Write + Send>,
    /// Each event in turn; then why the reading stopped.
    events: mpsc::Receiver<Result<Event, String>>,
}

/// What the reader passes on: an `input_desktop`'s name inside the epoch, or a `lock_result`.
enum Event {
    Desktop(String),
    Lock(LockResult),
}

impl Served {
    /// Launches the agent, reads up to its `layout_report` and sends `start`.
    fn start(host: &dyn Host, kills: &Kills) -> Result<Self, String> {
        let launched = host.served().map_err(why("the agent's launch"))?;
        let (mut read, mut write) = hold(kills, launched);
        let mut h264 = false;
        loop {
            match message(&mut read)? {
                ("ready", body) => {
                    h264 = Ready::decode(&body).is_ok_and(|r| r.codecs.contains(&Codec::H264))
                }
                ("layout_report", _) => break,
                _ => {}
            }
        }
        if !h264 {
            return Err("the agent offers no H.264 (--openh264-path?)".into());
        }
        let start = local_channel::encode_message(
            local_channel::message_type::START,
            channel::CONTROL,
            true,
            &START.encode(),
        );
        write.write_all(&start).map_err(why("the start"))?;
        let (tx, events) = mpsc::channel();
        std::thread::spawn(move || {
            let mut open = false;
            loop {
                let event = match message(&mut read) {
                    Err(e) => return tx.send(Err(e)),
                    Ok(("started", body)) => {
                        open = Started::decode(&body).is_ok_and(|s| s.epoch == START.epoch);
                        continue;
                    }
                    Ok(("input_desktop", body)) if open => {
                        InputDesktop::decode(&body).map(|d| Event::Desktop(d.name))
                    }
                    Ok(("lock_result", body)) => LockResult::decode(&body).map(Event::Lock),
                    Ok(_) => continue,
                };
                if tx
                    .send(event.map_err(|e| format!("a body: {e:?}")))
                    .is_err()
                {
                    return Ok(());
                }
            }
        });
        Ok(Self { write, events })
    }

    /// The next event within `wait`, or `None` when none came.
    fn event(&mut self, wait: Duration) -> Result<Option<Event>, String> {
        match self.events.recv_timeout(wait) {
            Ok(event) => event.map(Some),
            Err(mpsc::RecvTimeoutError::Timeout) => Ok(None),
            Err(e) => Err(format!("the agent's reports: {e}")),
        }
    }

    /// The next name the agent reports within `wait`.
    fn desktop(&mut self, wait: Duration) -> Result<String, String> {
        match self.event(wait)? {
            Some(Event::Desktop(name)) => Ok(name),
            _ => Err(format!("no input_desktop in {} ms", wait.as_millis())),
        }
    }

    /// One `lock`, which the agent honours in any state.
    fn lock(&mut self) -> Result<(), String> {
        let msg = local_channel::encode_message(
            local_channel::message_type::LOCK,
            channel::CONTROL,
            false,
            &[],
        );
        self.write.write_all(&msg).map_err(why("the lock"))
    }

    /// The `key` message a client's relay sends for `code`.
    fn key(&mut self, code: &str, pressed: bool) -> Result<(), String> {
        let msg = local_channel::encode_message(
            message_type::KEY,
            channel::INPUT,
            false,
            &key(code, pressed),
        );
        self.write.write_all(&msg).map_err(why("a key"))
    }

    /// The end of its read end: the agent releases what it holds and exits (local-channel §1.2), which is waited
    /// for, a second at most, before [`run`] kills it.
    fn end(self, unit: Duration) {
        drop(self.write);
        let ended = Instant::now() + unit;
        while let Some(left) = ended.checked_duration_since(Instant::now()) {
            if !matches!(self.events.recv_timeout(left), Ok(Ok(_))) {
                break;
            }
        }
    }
}

/// `sas`: signed in, unlocked and the input desktop `Default` at its start, else `not-run`. Ctrl+Alt+Del goes as
/// a client's keys through `windows::sas`'s [`Sequence`] with the service's seams, the keys it forwards to a real
/// agent, whose `input_desktop` reports and the timer feed the attempt. PASS when the outcome is `confirmed` and the
/// policy value afterwards equals the one before; the time from the Delete is printed. Escape
/// then goes to the agent to leave the screen, and the desktop it reports then is printed, not judged. The seams are
/// the service's, so `decide` takes this SYSTEM process in session 0 for it (PA-04's session-0 caller), and a marker
/// left by a failed delete is recovered before the exit ([`SEQUENCES`]), or else at the service's next start.
fn sas(host: &dyn Host, unit: Duration, kills: &Kills) -> Checked {
    let (read, state) = console_read(host).map_err(|e| format!("not-run {e}"))?;
    if !state.signed_in || state.lock != LockState::Unlocked {
        return Err(format!("not-run {read}"));
    }
    let mut agent = Served::start(host, kills)?;
    let checked = attention(host, unit, &mut agent);
    agent.end(unit);
    checked
}

/// `sas` once its agent runs: the state's last part, the sequence, its outcome and the Escape.
fn attention(host: &dyn Host, unit: Duration, agent: &mut Served) -> Checked {
    let mut desktop = agent.desktop(unit * FIRST)?;
    if desktop != "Default" {
        return Err(format!("not-run the input desktop {desktop:?}"));
    }
    let seams = host.seams();
    let before = seams.read_policy();
    let (outcome, took) = sequence(seams.clone(), unit, agent, &mut desktop)?;
    let (took, after) = (took.as_millis(), seams.read_policy());
    if outcome == SasOutcome::Confirmed {
        follow(agent, unit * SETTLE, &mut desktop, None)?;
    }
    let (b, a) = (shown(before), shown(after));
    let left = leave(unit, agent);
    let detail = format!(
        "{} in {took} ms, the policy {b} before, {a} after; {left}",
        named(outcome)
    );
    match (outcome, before == after) {
        (SasOutcome::Confirmed, true) => Ok(detail),
        _ => Err(detail),
    }
}

/// How long, in the checks' seconds, the agent's `Winlogon` is left before the first key there: the report comes
/// before the screen takes keys. An Escape sent 100 ms after the report was lost, and so was a password typed at
/// once.
// draft: the time LogonUI takes is unmeasured
const SETTLE: u32 = 2;

/// Waits `wait` for the agent's reports, `desktop` the last one, and returns early once it is `until`.
fn follow(
    agent: &mut Served,
    wait: Duration,
    desktop: &mut String,
    until: Option<&str>,
) -> Result<(), String> {
    let by = Instant::now() + wait;
    while until != Some(desktop.as_str()) {
        let Some(left) = by.checked_duration_since(Instant::now()) else {
            break;
        };
        if let Some(Event::Desktop(name)) = agent.event(left)? {
            *desktop = name;
        }
    }
    Ok(())
}

/// The attention sequence once, as the relay takes it: Ctrl+Alt+Del as a client's keys through a [`Sequence`] on
/// `seams`, started on `desktop`, the keys it forwards sent to the agent, whose reports and the sequence's timer
/// feed the attempt. The outcome, and the time from the Delete to it; `desktop` is then the agent's last report.
fn sequence(
    seams: Arc<Seams>,
    unit: Duration,
    agent: &mut Served,
    desktop: &mut String,
) -> Result<(SasOutcome, Duration), String> {
    // The sequence's task runs on a blocking pool, as in the service.
    let rt = tokio::runtime::Builder::new_current_thread().build();
    let rt = rt.map_err(why("the runtime"))?;
    let _rt = rt.enter();
    let (mut seq, fired) = (Sequence::new(seams), Instant::now());
    seq.on_desktop(desktop, fired);
    for (code, pressed) in CAD {
        if seq.on_key(&key(code, pressed), Instant::now()) {
            agent.key(code, pressed)?;
        }
    }
    loop {
        let now = Instant::now();
        let wait = seq
            .deadline(now)
            .map_or(unit, |d| d.saturating_duration_since(now));
        let outcome = match agent.event(wait)? {
            Some(Event::Desktop(name)) => {
                *desktop = name;
                seq.on_desktop(desktop, Instant::now())
            }
            Some(Event::Lock(_)) => None,
            None => seq.tick(Instant::now()),
        };
        if let Some(outcome) = outcome {
            return Ok((outcome, fired.elapsed()));
        }
    }
}

/// `lock-leave`: signed in and unlocked at its start, else `not-run`. Lock on leave's path with no grace:
/// `lock_plan`'s decision from the reads of now, then one `lock` to a real agent and `lock_confirm`'s confirmation
/// from the flag, read every 300 ms, with the agent's `lock_result`. PASS when the flag reads locked within 5 s of the
/// reply; the time from the `lock`, `waited_ms` and the input desktop the agent last reported before its reply are
/// printed: `Default`, or `Winlogon` with the Ctrl+Alt+Del screen up. So after a `sas` whose Escape left that screen
/// up, this line names it. The agent is not paused first, so its reports go on.
fn lock_leave(host: &dyn Host, unit: Duration, kills: &Kills) -> Checked {
    let (read, state) = console_read(host).map_err(|e| format!("not-run {e}"))?;
    if !state.signed_in || state.lock != LockState::Unlocked {
        return Err(format!("not-run {read}"));
    }
    let (library, policy) = host.sas();
    let (console, cad_required) = (Some(state), cad_required(host.cad()));
    let sas = decide(library, true, policy);
    let (enabled, agent_running) = (true, true);
    let decided = lock_plan::owed(In {
        enabled,
        agent_running,
        console,
        cad_required,
        sas,
    });
    if !matches!(decided, Owed::Lock(_)) {
        return Err(format!("no lock owed: {}", decided.reason()));
    }
    let mut agent = Served::start(host, kills)?;
    let checked = locked(host, unit, &mut agent);
    agent.end(unit);
    checked
}

/// `lock-leave` once its agent runs: the `lock` and its confirmation.
fn locked(host: &dyn Host, unit: Duration, agent: &mut Served) -> Checked {
    let mut desktop = agent.desktop(unit * FIRST)?;
    agent.lock()?;
    let mut confirm = Confirm::requested(Instant::now());
    let (mut state, mut waited) = (State::Pending, None);
    while let Some(due) = confirm.next_read() {
        match agent.event(due.saturating_duration_since(Instant::now()))? {
            Some(Event::Desktop(name)) if waited.is_none() => desktop = name,
            Some(Event::Desktop(_)) => {}
            Some(Event::Lock(reply)) => {
                let (initiated, ms, code) = match reply {
                    LockResult::Initiated { waited_ms } => (true, waited_ms, 0),
                    LockResult::Refused { waited_ms, code } => (false, waited_ms, code),
                };
                waited.get_or_insert(ms);
                state = confirm.on_reply(initiated, code, Instant::now());
            }
            None => state = confirm.on_read(flag(host), Instant::now()),
        }
    }
    let waited = waited.map_or("no lock_result".into(), |ms| format!("waited_ms {ms}"));
    match state {
        State::Locked { after } => Ok(format!(
            "locked {} ms after the lock, {waited}, on {desktop}",
            after.as_millis()
        )),
        _ => Err(format!("not confirmed: {state:?}, {waited}, on {desktop}")),
    }
}

/// The lock flag of the console session of now, by `session_state`'s query; `Unknown` when it can't be read.
fn flag(host: &dyn Host) -> LockState {
    let state = host.console().and_then(|id| host.session_state(id).ok());
    state.map_or(LockState::Unknown, |c| c.lock)
}

/// How long after Enter the flag may take to read unlocked.
// draft: Windows' time to unlock is unmeasured (PA-40)
const UNLOCK: u32 = 31;

/// `unlock`: a user signed in and the flag locked at its start, else `not-run`, so with nobody signed in the
/// password is never typed at the logon screen; `--selftest-account` with its password on standard input, which is
/// never printed or logged. When `cad_required` says Ctrl+Alt+Del is required, the attention sequence sends it
/// first, and the line goes on only when it is `confirmed`. The password then goes to a real agent as
/// ordinary `key` messages, one down and one up per character, then Enter. PASS when the flag reads unlocked within
/// [`UNLOCK`]; the time from Enter and the agent's last desktop (`Default` while locked too, #1828) are printed.
fn unlock(host: &dyn Host, unit: Duration, kills: &Kills) -> Checked {
    let (read, state) = console_read(host).map_err(|e| format!("not-run {e}"))?;
    if !state.signed_in || state.lock != LockState::Locked {
        return Err(format!("not-run {read}"));
    }
    let Staged { password, .. } = staged(host)?;
    let codes =
        typed(&password).ok_or("not-run the password is not lower-case letters and digits only")?;
    let mut agent = Served::start(host, kills)?;
    let checked = unlocked(host, unit, &mut agent, &codes);
    agent.end(unit);
    checked
}

/// `unlock` once its agent runs: the sequence where it is required, the typing and the flag.
fn unlocked(host: &dyn Host, unit: Duration, agent: &mut Served, codes: &[String]) -> Checked {
    let mut desktop = agent.desktop(unit * FIRST)?;
    let mut sent = "";
    if cad_required(host.cad()) {
        let (outcome, took) = sequence(host.seams(), unit, agent, &mut desktop)?;
        if outcome != SasOutcome::Confirmed {
            return Err(format!(
                "the sequence: {} in {} ms",
                named(outcome),
                took.as_millis()
            ));
        }
        sent = "the sequence confirmed; ";
        // The keys go only once the agent itself is on the credential screen, and it has settled.
        follow(agent, unit * FIRST, &mut desktop, Some("Winlogon"))?;
        follow(agent, unit * SETTLE, &mut desktop, None)?;
        if desktop != "Winlogon" {
            let not = "not Winlogon, after the settle: nothing typed";
            return Err(format!(
                "{sent}the agent's input desktop is {desktop}, {not}"
            ));
        }
    }
    for code in codes.iter().map(String::as_str).chain(["Enter"]) {
        agent.key(code, true)?;
        agent.key(code, false)?;
    }
    let (entered, by) = (Instant::now(), Instant::now() + unit * UNLOCK);
    loop {
        let (lock, ms) = (flag(host), entered.elapsed().as_millis());
        let then = format!("{ms} ms after Enter, the input desktop {desktop}");
        if lock == LockState::Unlocked {
            return Ok(format!("{sent}unlocked {then}"));
        }
        if Instant::now() >= by {
            return Err(format!("{sent}still {lock:?} {then}"));
        }
        if let Some(Event::Desktop(name)) = agent.event(READ.min(unit))? {
            desktop = name;
        }
    }
}

/// The `key` codes that type `password` on a US layout without Shift: `KeyA` to `KeyZ` and `Digit0` to `Digit9`;
/// `None` for any other character, which the line does not type.
fn typed(password: &[u8]) -> Option<Zeroizing<Vec<String>>> {
    let code = |c: &u8| match c {
        b'a'..=b'z' => Some(format!("Key{}", c.to_ascii_uppercase() as char)),
        b'0'..=b'9' => Some(format!("Digit{}", *c as char)),
        _ => None,
    };
    password
        .iter()
        .map(code)
        .collect::<Option<Vec<_>>>()
        .map(Zeroizing::new)
}

/// A client's Ctrl+Alt+Del: each key down, then each up.
const CAD: [(&str, bool); 6] = [
    ("ControlLeft", true),
    ("AltLeft", true),
    ("Delete", true),
    ("Delete", false),
    ("AltLeft", false),
    ("ControlLeft", false),
];

/// A `key` body on the v0.1 monitor, with no modifier bits.
fn key(code: &str, pressed: bool) -> Vec<u8> {
    let (monitor_id, mods) = (0, 0);
    let key = jdv_proto::input::Key {
        monitor_id,
        pressed,
        mods,
        code,
    };
    key.encode().expect("a code of at most 32 bytes")
}

/// Escape to the agent, which leaves the Ctrl+Alt+Del screen, and whether it then reports `Default` within 2 s.
fn leave(unit: Duration, agent: &mut Served) -> String {
    let sent = agent
        .key("Escape", true)
        .and_then(|()| agent.key("Escape", false));
    let by = Instant::now() + unit * 2;
    while sent.is_ok() {
        match agent.desktop(by.saturating_duration_since(Instant::now())) {
            Ok(name) if name == "Default" => return "Escape: Default".into(),
            Ok(_) => {}
            Err(e) => return format!("Escape: {e}"),
        }
    }
    format!("Escape: {}", sent.unwrap_err())
}

/// An outcome's name, as `console_state` writes it.
fn named(outcome: SasOutcome) -> &'static str {
    match outcome {
        SasOutcome::Confirmed => "confirmed",
        SasOutcome::Sent => "sent",
        SasOutcome::NoEffect => "no_effect",
        SasOutcome::Unavailable => "unavailable",
        SasOutcome::Policy => "policy",
    }
}

/// A `SoftwareSASGeneration` value read, in words.
fn shown(policy: Policy) -> String {
    match policy {
        Policy::Absent => "absent".to_owned(),
        Policy::Value(v) => v.to_string(),
        Policy::Unreadable(code) => format!("unreadable ({code:?})"),
    }
}

/// One message from the agent: its type's name in the closed table, and its body.
fn message(read: &mut dyn Read) -> Result<(&'static str, Vec<u8>), String> {
    let mut head = [0; HEADER_LEN];
    read.read_exact(&mut head)
        .map_err(why("the agent's read"))?;
    let h = Header::decode(&head).map_err(|e| format!("a header: {e:?}"))?;
    let t = local_channel::validate_header(LocalDirection::AgentToJdvd, &h)
        .map_err(|e| format!("{h:?}: {e:?}"))?;
    let mut body = vec![0; h.length as usize];
    read.read_exact(&mut body)
        .map_err(why("the agent's read"))?;
    Ok((t.name, body))
}

/// `sas-policy`: `SoftwareSASGeneration` as read now, the row of `decide`'s table it selects, and whether
/// `SendSAS` resolves. This process is not the service, and `decide` refuses any caller that is not one, so the row
/// is the one jdvd's service, `SERVICE_NAME`, would take; the library is judged apart.
fn sas_policy(host: &dyn Host, _: Duration, _: &Kills) -> Checked {
    let (library, policy) = host.sas();
    let value = shown(policy);
    let row = match decide(Availability::Present, true, policy) {
        Plan::Call => "call".to_owned(),
        Plan::WriteCallDelete(v) => format!("write {v}, call, delete"),
        Plan::Refuse(_) => "refused (policy)".to_owned(),
    };
    let service = jdv_platform_win_setup::names::SERVICE_NAME;
    let read = format!("SoftwareSASGeneration {value}: {row}, as the service {service}");
    match library {
        Availability::Present => Ok(format!("{read}; sas.dll resolves")),
        Availability::Missing(f) => Err(format!("{read}; SendSAS does not resolve: {f}")),
    }
}

/// `jdvd.exe selftest --kill-self`, the first of `agent-orphan`'s two runs: an agent launched through
/// [`agent`] with `--selftest channel`, which waits for a nonce that never comes, is kept by its process ID and the
/// time. Its ends are returned for the caller to exit with, open, so that the agent sees end-of-file only as this
/// process ends; its kill is not called. On a failure the agent is killed.
pub fn kill_self(host: &dyn Host) -> Result<(String, Ends), String> {
    let before = host.agents().map_err(why("the agents"))?;
    let kills = Mutex::new(Some(Vec::new()));
    let ends = agent(host, &kills, "channel").map_err(why("the launch"))?;
    let kept = host.agents().map_err(why("the agents")).and_then(|after| {
        let new: Vec<u32> = after
            .iter()
            .map(|a| a.0)
            .filter(|p| !before.iter().any(|b| b.0 == *p))
            .collect();
        let [pid] = new[..] else {
            return Err(format!("{} new agents after the launch, not 1", new.len()));
        };
        let record = format!("{pid} {}", host.wall_ms());
        host.keep(&record).map_err(why("the record"))?;
        Ok(format!(
            "agent {pid} launched; this jdvd ends without its kill"
        ))
    });
    if kept.is_err() {
        let launched = kills.lock().unwrap_or_else(PoisonError::into_inner).take();
        launched.into_iter().flatten().for_each(|kill| kill());
    }
    Ok((kept?, ends))
}

/// The second of `agent-orphan`'s two runs. The agent the `--kill-self` run kept is gone; it is polled
/// four times a second until 20 s after that run ended. The time since then is printed, an upper bound.
fn orphan(host: &dyn Host, unit: Duration, _: &Kills) -> Checked {
    let kept = host.kept().map_err(why("the record"))?;
    let kept = kept.ok_or("not-run no --kill-self run before this one")?;
    let parsed = kept.trim().split_once(' ');
    let parsed =
        parsed.and_then(|(pid, at)| Some((pid.parse::<u32>().ok()?, at.parse::<u64>().ok()?)));
    let (pid, at) =
        parsed.ok_or("not-run the --kill-self run's record is not a process ID and a time")?;
    loop {
        let ago = host.wall_ms().saturating_sub(at);
        let runs = host
            .agents()
            .map_err(why("the agents"))?
            .iter()
            .any(|a| a.0 == pid);
        match (runs, Duration::from_millis(ago) > unit * 20) {
            (false, _) => {
                return Ok(format!(
                    "no agent {pid}: gone at most {ago} ms after its jdvd ended"
                ));
            }
            (true, true) => {
                return Err(format!(
                    "agent {pid} still runs {ago} ms after its jdvd ended"
                ));
            }
            (true, false) => host.sleep(unit / 4),
        }
    }
}

/// The real host: the service control manager, the console query, the service's launch of the agent at this path,
/// and `/sign-in`'s sign-in with the staged account, which [`main`] zeroes before it exits.
#[cfg(windows)]
pub struct Win32Host {
    agent: std::path::PathBuf,
    openh264: std::path::PathBuf,
    staged: Mutex<Option<Staged>>,
    signout: bool,
}

#[cfg(windows)]
impl Host for Win32Host {
    fn service(&self, name: &str) -> io::Result<Entry> {
        jdv_platform_win::scm::query(name)
    }
    fn control(&self, name: &str, op: Op<'_>) -> io::Result<()> {
        jdv_platform_win::scm::control(name, op)
    }
    fn console(&self) -> Option<u32> {
        use jdv_platform_win::console_query::{ConsoleQuery, Win32Console};
        Win32Console.current()
    }
    fn agent(&self, name: &'static str) -> io::Result<Launched> {
        let (read, write, kill) =
            crate::windows::agent_launch::selftest_agent(&self.agent, Some(name), &self.openh264)?;
        Ok((Box::new(read), Box::new(write), kill))
    }
    fn served(&self) -> io::Result<Launched> {
        let (read, write, kill) =
            crate::windows::agent_launch::selftest_agent(&self.agent, None, &self.openh264)?;
        Ok((Box::new(read), Box::new(write), kill))
    }
    fn staged(&self) -> Option<Staged> {
        lock(&self.staged).clone()
    }
    fn signin(&self, user: &str, password: Zeroizing<Vec<u8>>) -> Result<(), Why> {
        crate::windows::sign_in::Signin::system().selftest(user, password)
    }
    fn agents(&self) -> io::Result<Vec<(u32, u32)>> {
        let image = self.agent.file_name().unwrap_or_default();
        let named = |p: &Process| p.system && image.eq_ignore_ascii_case(&p.name);
        let list = jdv_platform_win::processes::list()?
            .into_iter()
            .filter(named);
        Ok(list.map(|p| (p.pid, p.session)).collect())
    }
    fn signout(&self, id: u32) -> io::Result<()> {
        jdv_platform_win::processes::logoff(id)
    }
    fn signout_allowed(&self) -> bool {
        self.signout
    }
    fn signed_in(&self) -> io::Result<bool> {
        use jdv_platform_win::user_file::{Console, NO_TOKEN, TokenSource};
        match Console.token() {
            Ok(_) => Ok(true),
            Err(NO_TOKEN) => Ok(false),
            Err(code) => Err(io::Error::from_raw_os_error(code.cast_signed())),
        }
    }
    fn keep(&self, record: &str) -> io::Result<()> {
        // Made new by SYSTEM, so no other account wrote it.
        let _ = std::fs::remove_file(record_path());
        let mut file = std::fs::File::options()
            .write(true)
            .create_new(true)
            .open(record_path())?;
        file.write_all(record.as_bytes())
    }
    fn session_state(&self, id: u32) -> Result<Console, u32> {
        use jdv_platform_win::session_state::{SessionState, Win32SessionState};
        Win32SessionState.query(id)
    }
    fn seams(&self) -> Arc<Seams> {
        crate::windows::sas::win32(Some(jdv_platform_win_setup::names::SERVICE_NAME))
    }
    fn cad(&self) -> Option<u32> {
        use jdv_platform_win::session_state::{SessionState, Win32SessionState};
        Win32SessionState.cad()
    }
    fn recover(&self) {
        let service = jdv_platform_win_setup::names::SERVICE_NAME;
        let found = jdv_platform_win::sas_guard::recover(
            &jdv_platform_win::sas_policy::Win32SasPolicy,
            service,
        );
        eprintln!("jdvd: selftest: the policy marker before the exit: {found:?}");
    }
    fn sas(&self) -> (Availability, Policy) {
        use jdv_platform_win::sas::{Sas, Win32Sas};
        use jdv_platform_win::sas_policy::{SasPolicy, Win32SasPolicy};
        (Win32Sas.availability(), Win32SasPolicy.read())
    }
    fn kept(&self) -> io::Result<Option<String>> {
        let mut kept = String::new();
        let read =
            std::fs::File::open(record_path()).and_then(|f| f.take(64).read_to_string(&mut kept));
        match read.map(|_| kept) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            read => std::fs::remove_file(record_path()).and(read.map(Some)),
        }
    }
}

/// Where the `--kill-self` run keeps its agent: SYSTEM's temporary directory, which std reads with `GetTempPath2W`
/// where Windows has it: `C:\Windows\SystemTemp`, which only SYSTEM and Administrators may write.
#[cfg(windows)]
fn record_path() -> std::path::PathBuf {
    std::env::temp_dir().join("jdv-selftest-orphan.txt")
}

/// `jdvd.exe selftest`, or its `secure` run as `which` says: runs the checks, prints their lines and exits with the
/// report's code, never 3010. With `account`, the password is read from standard input's handle unbuffered, so no
/// copy is left in std's buffer.
/// `openh264` is jdvd's own `--openh264-path`, which `codec`'s agent is given as the service's are.
#[cfg(windows)]
pub fn main(
    agent_path: std::path::PathBuf,
    openh264: std::path::PathBuf,
    account: Option<String>,
    signout: bool,
    kill_self: bool,
    which: Run,
    chosen: Option<Vec<&'static str>>,
) -> ! {
    if kill_self {
        let host = Win32Host {
            agent: agent_path,
            openh264,
            staged: Mutex::new(None),
            signout: false,
        };
        let (verdict, detail, _ends) = match self::kill_self(&host) {
            Ok((detail, ends)) => (Verdict::Pass, detail, Some(ends)),
            Err(detail) => (Verdict::Fail, detail, None),
        };
        println!(
            "{}",
            Line::new("kill-self", verdict, &detail).expect("a valid name")
        );
        let _ = io::stdout().flush();
        // No destructor runs: the agent's ends close as the process ends.
        std::process::exit(i32::from(verdict == Verdict::Fail));
    }
    use std::os::windows::io::AsHandle;
    let staged = match account {
        None => Ok(None),
        Some(name) => (io::stdin().as_handle().try_clone_to_owned())
            .and_then(|h| read_staged(Some(name), std::fs::File::from(h))),
    };
    let staged = staged.unwrap_or_else(|e| {
        eprintln!("jdvd: selftest: the password on standard input: {e}");
        None
    });
    // Each line is out as its check ends, so a run killed from outside has printed the checks that ended.
    let mut print = |line: &Line| {
        println!("{line}");
        let _ = io::stdout().flush();
    };
    let host = Arc::new(Win32Host {
        agent: agent_path,
        openh264,
        staged: Mutex::new(staged),
        signout,
    });
    let report = run(
        &host,
        which,
        chosen.as_deref(),
        Duration::from_secs(1),
        &mut print,
    );
    // The exit runs no destructor: the password is zeroed here. A cut check's copy is zeroed as its thread ends.
    lock(&host.staged).take();
    std::process::exit(report.exit_code().cast_signed())
}

#[cfg(test)]
mod tests;
