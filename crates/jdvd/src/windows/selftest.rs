//! `jdvd.exe selftest`: the service's own lines.
//!
//! Run as SYSTEM in session 0 beside the installed service, it prints `agent-orphan`, then the lines of the agent's
//! own `--selftest capture`, `codec`, `clipboard`, `files` and `input`, relayed, then `console-state` and
//! `sas-policy`, then `session-signout`, then the lines for `service`, `service-badflag`, `console`, `launch` and
//! `channel`, then `signin` and `signin-rights`, and exits with its report's code. The checks ask the host
//! through [`Host`], which the tests script, so they build and are tested on every target; only [`Win32`] is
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

use jdv_platform_win::lock_confirm::{Confirm, READ, State};
use jdv_platform_win::lock_plan::{self, Console, In, LockState, Owed, cad_required};
use jdv_platform_win::probe::{Code, Failure};
use jdv_platform_win::sas_plan::{Availability, Plan, Policy, decide};
use jdv_platform_win::scm::{
    DOES_NOT_EXIST, Entry, NEVER_STARTED, Op, RUNNING, SPECIFIC_ERROR, STOPPED, TEMP,
};
use jdv_platform_win::selftest::{Line, Report, Verdict};
use jdv_proto::control::SasOutcome;
use jdv_proto::frame::{HEADER_LEN, Header};
use jdv_proto::local::{self, Codec, Dir, InputDesktop, LockResult, Ready, Start, Started};

use zeroize::Zeroizing;

#[cfg(windows)]
use crate::login::lock;
use crate::win_login::Why;
use crate::win_platform::Kill;
use crate::win_sas::{Seams, Sequence};
use crate::win_service::NAME;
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
    /// `/login`'s sign-in step for `user` with `password`, without the failure budget: `Ok` when it admits.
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
/// `auth_failed`, which `/login` gives every refusal. The wrong password is the staged one with a letter added: one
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

/// The `secure` run's `console-state`, in any state. The first half, then the
/// input desktop's name as a real agent reports it, which PASSes only when the name is in `desktops::FOLLOWED`.
fn console_named(host: &dyn Host, unit: Duration, kills: &Kills) -> Checked {
    let (read, _) = console_read(host)?;
    let mut agent = Served::start(host, kills)?;
    let name = agent
        .desktop(unit * FIRST)
        .map_err(|e| format!("{read}; {e}"));
    agent.end(unit);
    let name = name?;
    match jdv_platform_win::desktops::FOLLOWED.contains(&name.as_str()) {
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
        let start = local::encode_message(0x7F01, 0, true, &START.encode());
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
        let msg = local::encode_message(0x7F0C, 0, false, &[]);
        self.write.write_all(&msg).map_err(why("the lock"))
    }

    /// The `key` message a client's relay sends for `code`.
    fn key(&mut self, code: &str, pressed: bool) -> Result<(), String> {
        let msg = local::encode_message(crate::input::KEY, 3, false, &key(code, pressed));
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
/// a client's keys through win_sas's [`Sequence`] with the service's seams, the keys it forwards to a real agent,
/// whose `input_desktop` reports and the timer feed the attempt. PASS when the outcome is `confirmed` and the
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
    let t = local::validate_header(Dir::AgentToJdvd, &h).map_err(|e| format!("{h:?}: {e:?}"))?;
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
/// and `/login`'s sign-in with the staged account, which [`main`] zeroes before it exits.
#[cfg(windows)]
pub struct Win32 {
    agent: std::path::PathBuf,
    openh264: std::path::PathBuf,
    staged: Mutex<Option<Staged>>,
    signout: bool,
}

#[cfg(windows)]
impl Host for Win32 {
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
            crate::win_platform::selftest_agent(&self.agent, Some(name), &self.openh264)?;
        Ok((Box::new(read), Box::new(write), kill))
    }
    fn served(&self) -> io::Result<Launched> {
        let (read, write, kill) =
            crate::win_platform::selftest_agent(&self.agent, None, &self.openh264)?;
        Ok((Box::new(read), Box::new(write), kill))
    }
    fn staged(&self) -> Option<Staged> {
        lock(&self.staged).clone()
    }
    fn signin(&self, user: &str, password: Zeroizing<Vec<u8>>) -> Result<(), Why> {
        crate::win_login::Signin::system().selftest(user, password)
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
        use jdv_platform_win::userfile::{Console, NO_TOKEN, TokenSource};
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
        use jdv_platform_win::session_state::{SessionState, Win32};
        Win32.query(id)
    }
    fn seams(&self) -> Arc<Seams> {
        crate::win_sas::win32(Some(jdv_platform_win_setup::names::SERVICE_NAME))
    }
    fn cad(&self) -> Option<u32> {
        use jdv_platform_win::session_state::{SessionState, Win32};
        Win32.cad()
    }
    fn recover(&self) {
        let service = jdv_platform_win_setup::names::SERVICE_NAME;
        let found =
            jdv_platform_win::sas_guard::recover(&jdv_platform_win::sas_policy::Win32, service);
        eprintln!("jdvd: selftest: the policy marker before the exit: {found:?}");
    }
    fn sas(&self) -> (Availability, Policy) {
        use jdv_platform_win::sas::{Sas, Win32 as Library};
        use jdv_platform_win::sas_policy::{SasPolicy, Win32 as Value};
        (Library.availability(), Value.read())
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
        let host = Win32 {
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
    let host = Arc::new(Win32 {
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
mod tests {
    use super::*;
    use jdv_platform_win::sas::Sas;
    use jdv_platform_win::sas_policy::{Call as Op2, Fake as PolicyFake};
    use jdv_platform_win::scm::allowed;
    use std::collections::HashMap;
    use std::sync::Mutex;

    /// What a scripted host does wrong.
    #[derive(PartialEq)]
    enum Fault {
        None,
        FourHandles,
        WrongNonce,
        /// The `handles` agent says nothing and never ends.
        Hang,
        /// The entry with the bad flag starts and keeps running.
        BadFlagRuns,
        /// `jdvd`'s stop stays pending, and completes only when a start has been refused.
        SlowStop,
        /// A deleted [`TEMP`] entry is still seen by this many queries.
        Lingers(u32),
        /// A query of a deleted [`TEMP`] entry fails with this Win32 code in place of 1060.
        Unreadable(u32),
        /// The relayed agent prints its script, then nothing more and no end-of-file until its kill.
        Silent(&'static str),
    }

    /// `SERVICE_STOP_PENDING`.
    const STOP_PENDING: u32 = 3;

    /// A good host but for its fault: `jdvd` is installed and obeys a stop and a start at once, a started
    /// [`TEMP`] entry stops with the bad flag's exit codes, and the console session is 1. Its log has each agent's
    /// launch and kill, in their order, with the time of each; then the hung agent's write end, until its kill.
    struct Fake(
        Mutex<HashMap<String, State>>,
        Fault,
        Arc<Mutex<Log>>,
        Arc<Mutex<Option<io::PipeWriter>>>,
        Arc<Script>,
    );
    /// What a test scripts: the console readings in turn (session 1 once they are used up), and what the `handles`
    /// agent says in place of its good line.
    #[derive(Default)]
    struct Script {
        console: Mutex<std::collections::VecDeque<Option<u32>>>,
        says: Mutex<Option<Vec<u8>>>,
        /// What a relayed agent prints in place of a PASS for each line it owes.
        prints: Mutex<HashMap<&'static str, Vec<u8>>>,
        /// The queries that still see a deleted [`TEMP`] entry.
        ghost: Mutex<u32>,
        /// The staged account; any other name or password is refused with 1326.
        staged: Mutex<Option<Staged>>,
        /// What the staged account's right password gets in place of `Ok`.
        right: Mutex<Option<Why>>,
        /// Each sign-in's user and password, in order.
        signins: Mutex<Vec<(String, Vec<u8>)>>,
        /// With a client attached, its agent (100) runs in session 1; a sign-out moves the console to session 2,
        /// where an agent (101) runs this long after it. `None`: no client, and no agent.
        client: Mutex<Option<Duration>>,
        /// The record a `--kill-self` run kept; an orphan's process ID and how long it runs.
        kept: Mutex<Option<String>>,
        orphan: Mutex<Option<(u32, Duration)>>,
        /// No `--selftest-signout`; nobody signed in at the console.
        refuse: (Mutex<bool>, Mutex<bool>),
        /// The console session's state in place of a signed-in, unlocked one.
        state: Mutex<Option<Result<Console, u32>>>,
        /// `SendSAS`'s availability and the policy value in place of present and absent.
        sas: Mutex<Option<(Availability, Policy)>>,
        /// A real agent's first `input_desktop` in place of `Default`, and its end of the channel.
        desktop: Mutex<Option<&'static str>>,
        screen: Screen,
        /// The policy value the sequence reads and writes, absent if unset; whether a call leaves no Winlogon.
        policy: std::sync::OnceLock<Arc<PolicyFake>>,
        no_effect: Mutex<bool>,
        /// A real agent whose `ready` lists no H.264 (no OpenH264).
        no_h264: Mutex<bool>,
        /// `DisableCAD`; whether the agent's lock is refused, and whether Enter leaves the console locked.
        cad: Mutex<Option<u32>>,
        refused: Mutex<bool>,
        stays_locked: Mutex<bool>,
        /// The call's Ctrl+Alt+Del screen goes at once: the agent reports `Winlogon`, then `Default`.
        bounce: Mutex<bool>,
        /// The clock's start, and the time slept since; the fake time of the sign-out.
        clock: (
            std::sync::OnceLock<Instant>,
            Mutex<Duration>,
            Mutex<Option<Duration>>,
        ),
    }

    const USER: &str = "jdvtest";
    const PASSWORD: &[u8] = b"pw-6789";

    fn staged_as(name: &str, password: &[u8]) -> Option<Staged> {
        let (name, password) = (name.to_owned(), Zeroizing::new(password.to_vec()));
        Some(Staged { name, password })
    }
    /// An entry's state and its exit codes.
    type State = (u32, (u32, u32));
    type Log = Vec<(String, Instant)>;

    impl Fake {
        fn log(&self, what: String) {
            self.2.lock().unwrap().push((what, Instant::now()));
        }
    }

    /// What a real agent writes to the selftest while it runs.
    type Screen = Arc<Mutex<Option<io::PipeWriter>>>;

    /// The agent writes the message `name` of its table with `body`.
    fn says(screen: &Screen, name: &str, body: &[u8]) {
        let t = local::AGENT_TO_JDVD
            .iter()
            .find(|t| t.name == name)
            .unwrap();
        let msg = local::encode_message(t.id, t.channel, t.cbor, body);
        if let Some(w) = screen.lock().unwrap().as_mut() {
            w.write_all(&msg).unwrap();
        }
    }

    /// A real agent's read end: `start` gets a name of the epoch before, which is dropped, then `started`
    /// and the first `input_desktop`; each key is logged, and Escape leaves to `Default`. Its drop is the end of the
    /// selftest's write end, after which the agent exits.
    struct Agent(Arc<Script>, Arc<Mutex<Log>>);

    /// The call, which brings up the Ctrl+Alt+Del screen unless the test says it has no effect.
    struct Call(Screen, bool, Arc<Mutex<Log>>, bool);

    impl Sas for Call {
        fn send(&self) -> io::Result<()> {
            self.2.lock().unwrap().push(("send".into(), Instant::now()));
            let name = "Winlogon".to_owned();
            if self.1 {
                says(&self.0, "input_desktop", &InputDesktop { name }.encode());
            }
            if self.3 {
                let name = "Default".to_owned();
                says(&self.0, "input_desktop", &InputDesktop { name }.encode());
            }
            Ok(())
        }
        fn availability(&self) -> Availability {
            Availability::Present
        }
    }

    impl Write for Agent {
        fn write(&mut self, msg: &[u8]) -> io::Result<usize> {
            let h = Header::decode(msg).unwrap();
            let body = &msg[HEADER_LEN..];
            assert_eq!(body.len(), h.length as usize, "one message a write");
            let (screen, desktop) = (&self.0.screen, |name: &str| {
                InputDesktop { name: name.into() }.encode()
            });
            if h.message_type == 0x7F01 {
                let epoch = Start::decode(body).unwrap().epoch;
                says(screen, "input_desktop", &desktop("Before"));
                says(screen, "started", &Started { epoch }.encode());
                let first = self.0.desktop.lock().unwrap().unwrap_or("Default");
                says(screen, "input_desktop", &desktop(first));
            }
            let state =
                |flags| *self.0.state.lock().unwrap() = Some(Ok(Console::read(USER, flags)));
            if h.message_type == 0x7F0C {
                let (waited_ms, code) = (0, 5);
                let reply = match *self.0.refused.lock().unwrap() {
                    true => LockResult::Refused { waited_ms, code },
                    false => LockResult::Initiated { waited_ms },
                };
                says(screen, "lock_result", &reply.encode());
                if !*self.0.refused.lock().unwrap() {
                    state(0);
                }
            }
            if h.message_type == crate::input::KEY {
                let key = jdv_proto::input::Key::decode(body).unwrap();
                if (key.code, key.pressed) == ("Enter", true)
                    && !*self.0.stays_locked.lock().unwrap()
                {
                    state(1);
                }
                let what = format!(
                    "key {} {}",
                    key.code,
                    if key.pressed { "down" } else { "up" }
                );
                self.1.lock().unwrap().push((what, Instant::now()));
                if (key.code, key.pressed) == ("Escape", true) {
                    says(screen, "input_desktop", &desktop("Default"));
                }
            }
            Ok(msg.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl Drop for Agent {
        fn drop(&mut self) {
            self.0.screen.lock().unwrap().take();
        }
    }

    impl Host for Fake {
        fn service(&self, name: &str) -> io::Result<Entry> {
            let entries = self.0.lock().unwrap();
            let kept =
                (name == TEMP && !entries.contains_key(name)).then(|| self.4.ghost.lock().unwrap());
            if let Some(mut ghost) = kept.filter(|g| **g > 0) {
                *ghost -= 1;
                let (account, state) = ("LocalSystem".to_owned(), STOPPED);
                return Ok(Entry {
                    account,
                    state,
                    exit: (SPECIFIC_ERROR, 1),
                });
            }
            // As the manager answers for a missing entry: `OpenServiceW`'s 1060, or the fault's code.
            let code = match self.1 {
                Fault::Unreadable(code) if name == TEMP => code,
                _ => DOES_NOT_EXIST,
            };
            let (call, code) = ("OpenServiceW", Code::Win32(code));
            let missing = || io::Error::other(Failure { call, code });
            let (state, exit) = *entries.get(name).ok_or_else(missing)?;
            let account = "LocalSystem".to_owned();
            Ok(Entry {
                account,
                state,
                exit,
            })
        }
        fn control(&self, name: &str, op: Op<'_>) -> io::Result<()> {
            assert!(allowed(name, op), "{op:?} to {name}");
            if (name, op) == (NAME, Op::Stop) {
                // The service's stop ends the attached client with `shutdown`, and it does not come back (#2096).
                *self.4.client.lock().unwrap() = None;
            }
            let mut entries = self.0.lock().unwrap();
            let was = entries.remove(name);
            if let (Op::Delete, Fault::Lingers(n)) = (op, &self.1) {
                *self.4.ghost.lock().unwrap() = *n;
            }
            let stopping = was.is_some_and(|(state, _)| state == STOP_PENDING);
            let now = match (op, name, &self.1) {
                // A delete only marks an entry that is not stopped: it stays.
                (Op::Delete, ..) => was.filter(|(state, _)| *state != STOPPED),
                (Op::Create(_), ..) => Some((STOPPED, (NEVER_STARTED, 0))),
                // A start is refused while a stop is pending; the stop then completes.
                (Op::Start, ..) if stopping => Some((STOPPED, (0, 0))),
                (Op::Start, TEMP, Fault::BadFlagRuns) => Some((RUNNING, (0, 0))),
                (Op::Start, TEMP, _) => Some((STOPPED, (SPECIFIC_ERROR, 1))),
                (Op::Start, ..) => Some((RUNNING, (0, 0))),
                (Op::Stop, NAME, Fault::SlowStop) => Some((STOP_PENDING, (0, 0))),
                (Op::Stop, ..) => Some((STOPPED, (0, 0))),
            };
            entries.extend(now.map(|now| (name.to_owned(), now)));
            let refused = stopping && op == Op::Start;
            (!refused)
                .then_some(())
                .ok_or(io::ErrorKind::ResourceBusy.into())
        }
        fn console(&self) -> Option<u32> {
            let next = self.4.console.lock().unwrap().pop_front();
            let moved = self.4.clock.2.lock().unwrap().is_some();
            next.unwrap_or(Some(if moved { 2 } else { 1 }))
        }
        fn agent(&self, name: &'static str) -> io::Result<Launched> {
            self.log(format!("launch {name}"));
            let log = self.2.clone();
            let killed = move || {
                log.lock()
                    .unwrap()
                    .push((format!("kill {name}"), Instant::now()))
            };
            let script = || self.4.prints.lock().unwrap().remove(name);
            let silent = self.1 == Fault::Silent(name);
            if (name, &self.1) == ("handles", &Fault::Hang) || silent {
                // A hung agent holds the write end of the pipe the check reads; only its kill closes that end, so
                // a kill dropped unused leaves the check's read blocked.
                let (read, mut write) = io::pipe()?;
                write.write_all(&script().unwrap_or_default())?;
                let held = self.3.clone();
                *held.lock().unwrap() = Some(write);
                let kill: Kill = Box::new(move || {
                    killed();
                    held.lock().unwrap().take();
                });
                return Ok((Box::new(read), Box::new(io::sink()), kill));
            }
            let inherited = if self.1 == Fault::FourHandles { 4 } else { 3 };
            let session = if self.4.clock.2.lock().unwrap().is_some() {
                2
            } else {
                1
            };
            let said = format!("session={session} user={SYSTEM} inherited={inherited}");
            let said = format!("SELFTEST handles PASS {said}\n");
            let says = match (name, &self.1) {
                ("handles", _) => Some(
                    self.4
                        .says
                        .lock()
                        .unwrap()
                        .take()
                        .unwrap_or(said.into_bytes()),
                ),
                ("channel", Fault::WrongNonce) => Some(vec![0; 16]),
                ("channel", _) => None,
                _ => Some(script().unwrap_or_else(|| good(name))),
            };
            // Without words of its own it is one pipe's two ends: what the check writes comes back, and nothing
            // comes unasked, nor end-of-file while the check holds the write end.
            let (read, write) = io::pipe()?;
            let (read, write): Ends = match says {
                Some(bytes) => (Box::new(io::Cursor::new(bytes)), Box::new(io::sink())),
                None => (Box::new(read), Box::new(write)),
            };
            Ok((read, write, Box::new(killed)))
        }
        fn served(&self) -> io::Result<Launched> {
            self.log("launch served".into());
            let (read, write) = io::pipe()?;
            let screen = self.4.screen.clone();
            *screen.lock().unwrap() = Some(write);
            let codecs = if *self.4.no_h264.lock().unwrap() {
                vec![]
            } else {
                vec![Codec::H264]
            };
            let (proto, audio) = (1, vec![]);
            says(
                &screen,
                "ready",
                &local::Ready {
                    proto,
                    codecs,
                    audio,
                }
                .encode(),
            );
            let monitors = vec![];
            says(
                &screen,
                "layout_report",
                &local::LayoutReport { monitors }.encode(),
            );
            let (log, theirs) = (self.2.clone(), screen.clone());
            let kill: Kill = Box::new(move || {
                log.lock()
                    .unwrap()
                    .push(("kill served".into(), Instant::now()));
                theirs.lock().unwrap().take();
            });
            Ok((
                Box::new(read),
                Box::new(Agent(self.4.clone(), self.2.clone())),
                kill,
            ))
        }
        fn seams(&self) -> Arc<Seams> {
            let effect = !*self.4.no_effect.lock().unwrap();
            let bounce = *self.4.bounce.lock().unwrap();
            let call = Call(self.4.screen.clone(), effect, self.2.clone(), bounce);
            let policy = self
                .4
                .policy
                .get_or_init(|| Arc::new(PolicyFake::new(Policy::Absent)));
            let service = Some(jdv_platform_win_setup::names::SERVICE_NAME);
            Seams::new(Arc::new(call), policy.clone(), service)
        }
        fn cad(&self) -> Option<u32> {
            *self.4.cad.lock().unwrap()
        }
        fn recover(&self) {
            self.log("recover".into());
            let policy = self
                .4
                .policy
                .get_or_init(|| Arc::new(PolicyFake::new(Policy::Absent)));
            let _ = jdv_platform_win::sas_guard::recover(
                policy.as_ref(),
                jdv_platform_win_setup::names::SERVICE_NAME,
            );
        }
        fn staged(&self) -> Option<Staged> {
            self.4.staged.lock().unwrap().clone()
        }
        fn signin(&self, user: &str, password: Zeroizing<Vec<u8>>) -> Result<(), Why> {
            let good = self
                .staged()
                .is_some_and(|s| s.name == user && s.password == password);
            let tried = (user.to_owned(), password.to_vec());
            self.4.signins.lock().unwrap().push(tried);
            match (good, *self.4.right.lock().unwrap()) {
                (true, None) => Ok(()),
                (true, Some(why)) => Err(why),
                (false, _) => Err(Why::Code(1326)),
            }
        }
        fn agents(&self) -> io::Result<Vec<(u32, u32)>> {
            let (out, slept) = (
                *self.4.clock.2.lock().unwrap(),
                *self.4.clock.1.lock().unwrap(),
            );
            let mut agents = match (*self.4.client.lock().unwrap(), out) {
                (None, _) => vec![],
                (Some(_), None) => vec![(100, 1)],
                (Some(after), Some(at)) => [(101, 2)]
                    .into_iter()
                    .filter(|_| slept >= at + after)
                    .collect(),
            };
            // An orphan in session 1 ends with it at the sign-out.
            let orphan = self
                .4
                .orphan
                .lock()
                .unwrap()
                .filter(|o| slept < o.1 && out.is_none());
            agents.extend(orphan.map(|o| (o.0, 1)));
            // A `channel` agent the log shows launched and not killed is 700.
            let last = said(self).into_iter().rfind(|w| w.ends_with(" channel"));
            agents.extend((last.as_deref() == Some("launch channel")).then_some((700, 1)));
            Ok(agents)
        }
        fn keep(&self, record: &str) -> io::Result<()> {
            *self.4.kept.lock().unwrap() = Some(record.to_owned());
            Ok(())
        }
        fn kept(&self) -> io::Result<Option<String>> {
            Ok(self.4.kept.lock().unwrap().take())
        }
        fn wall_ms(&self) -> u64 {
            1_000_000 + self.4.clock.1.lock().unwrap().as_millis() as u64
        }
        fn signout_allowed(&self) -> bool {
            !*self.4.refuse.0.lock().unwrap()
        }
        fn signed_in(&self) -> io::Result<bool> {
            Ok(!*self.4.refuse.1.lock().unwrap())
        }
        fn signout(&self, id: u32) -> io::Result<()> {
            assert_eq!(id, 1, "the console session's user is signed out");
            *self.4.clock.2.lock().unwrap() = Some(*self.4.clock.1.lock().unwrap());
            Ok(())
        }
        fn now(&self) -> Instant {
            *self.4.clock.0.get_or_init(Instant::now) + *self.4.clock.1.lock().unwrap()
        }
        fn sleep(&self, d: Duration) {
            *self.4.clock.1.lock().unwrap() += d;
        }
        fn session_state(&self, id: u32) -> Result<Console, u32> {
            assert_eq!(id, 1, "the console session's state");
            let unlocked = Console::read(USER, 1);
            self.4.state.lock().unwrap().unwrap_or(Ok(unlocked))
        }
        fn sas(&self) -> (Availability, Policy) {
            let good = (Availability::Present, Policy::Absent);
            self.4.sas.lock().unwrap().unwrap_or(good)
        }
    }

    /// A host with `fault`, and the account [`USER`] staged with [`PASSWORD`].
    fn host(fault: Fault) -> Arc<Fake> {
        let installed = HashMap::from([(NAME.to_owned(), (RUNNING, (0, 0)))]);
        let staged = Mutex::new(staged_as(USER, PASSWORD));
        Arc::new(Fake(
            Mutex::new(installed),
            fault,
            Arc::default(),
            Arc::default(),
            Arc::new(Script {
                staged,
                client: Mutex::new(Some(Duration::from_millis(80))),
                kept: Mutex::new(Some("555 1000000".into())),
                ..Script::default()
            }),
        ))
    }

    /// The marks and exit code of a run in which the lines at `failed` fail and every other passes.
    fn failing(failed: &[usize]) -> (String, u32) {
        let mark = |i| if failed.contains(&i) { 'F' } else { 'P' };
        (
            (0..names().len()).map(mark).collect(),
            u32::from(!failed.is_empty()),
        )
    }

    /// A run on a host with `fault`, at 40 ms to the second: its lines, and its verdicts with its exit code.
    fn ran(fault: Fault) -> (Vec<String>, (String, u32)) {
        ran_on(&host(fault))
    }

    fn ran_on(host: &Arc<Fake>) -> (Vec<String>, (String, u32)) {
        ran_run(host, Run::Default)
    }

    /// [`ran_on`] for the run `which`.
    fn ran_run(host: &Arc<Fake>, which: Run) -> (Vec<String>, (String, u32)) {
        ran_only(host, which, None)
    }

    /// [`ran_run`] with `--only`'s lines.
    fn ran_only(
        host: &Arc<Fake>,
        which: Run,
        chosen: Option<&[&str]>,
    ) -> (Vec<String>, (String, u32)) {
        let report = run(host, which, chosen, Duration::from_millis(40), &mut |_| {});
        // Whatever went wrong, the temporary entry is gone and `jdvd` runs.
        let left: Vec<(String, State)> = host.0.lock().unwrap().clone().into_iter().collect();
        assert_eq!(left, [(NAME.to_owned(), (RUNNING, (0, 0)))]);
        let mark = |l: &Line| if l.verdict == Verdict::Pass { 'P' } else { 'F' };
        let marks = report.lines().iter().map(mark).collect();
        let lines = report.lines().iter().map(Line::to_string).collect();
        (lines, (marks, report.exit_code()))
    }

    #[test]
    fn each_line_passes_on_a_scripted_good_host() {
        let (lines, verdicts) = ran(Fault::None);
        assert_eq!(verdicts, failing(&[]), "{lines:#?}");
        let named = |(line, name): (&String, &str)| line.starts_with(&format!("SELFTEST {name} "));
        assert!(lines.iter().zip(names()).all(named), "{lines:#?}");
        // After the sign-out, in the new console session.
        let launch = "SELFTEST launch PASS session=2 user=S-1-5-18 inherited=3";
        assert_eq!(lines[at("launch")], launch);
    }

    #[test]
    fn four_handles_fail_the_launch_line() {
        let (lines, verdicts) = ran(Fault::FourHandles);
        assert_eq!(verdicts, failing(&[at("launch")]), "{lines:#?}");
        assert!(
            lines[at("launch")].contains(" inherited=4, not "),
            "{lines:#?}"
        );
    }

    #[test]
    fn a_wrong_nonce_fails_the_channel_line() {
        let (lines, verdicts) = ran(Fault::WrongNonce);
        assert_eq!(verdicts, failing(&[at("channel")]), "{lines:#?}");
        let channel = "SELFTEST channel FAIL the nonce came back changed";
        assert_eq!(lines[at("channel")], channel);
    }

    #[test]
    fn a_bad_flag_that_keeps_running_is_stopped_and_still_deleted() {
        let (lines, verdicts) = ran(Fault::BadFlagRuns);
        assert_eq!(verdicts, failing(&[at("service-badflag")]), "{lines:#?}");
        let running = "jdvd-selftest Start sent: after 20 s state 4";
        assert!(lines[at("service-badflag")].contains(running), "{lines:#?}");
    }

    #[test]
    fn a_delete_the_manager_completes_late_still_passes() {
        let (lines, verdicts) = ran(Fault::Lingers(5));
        assert_eq!(verdicts, failing(&[]), "{lines:#?}");
        assert!(
            lines[at("service-badflag")].contains("specific exit code 1"),
            "{lines:#?}"
        );
    }

    #[test]
    fn an_entry_that_outlives_the_bound_fails_with_its_exit_code() {
        let (lines, verdicts) = ran(Fault::Lingers(u32::MAX));
        assert_eq!(verdicts, failing(&[at("service-badflag")]), "{lines:#?}");
        let gone = "SELFTEST service-badflag FAIL jdvd-selftest is still there after its delete (exit (1066, 1))";
        assert_eq!(lines[at("service-badflag")], gone, "{lines:#?}");
    }

    #[test]
    fn a_deleted_entry_that_cannot_be_read_fails_with_the_code() {
        let (lines, verdicts) = ran(Fault::Unreadable(5));
        assert_eq!(verdicts, failing(&[at("service-badflag")]), "{lines:#?}");
        let unread = "SELFTEST service-badflag FAIL the query of jdvd-selftest after its delete: \
                      OpenServiceW ERROR_ACCESS_DENIED (0x00000005)";
        assert_eq!(lines[at("service-badflag")], unread, "{lines:#?}");
    }

    #[test]
    fn a_stop_that_overruns_still_gets_the_service_started() {
        let (lines, verdicts) = ran(Fault::SlowStop);
        assert_eq!(verdicts, failing(&[at("service")]), "{lines:#?}");
        let pending = "jdvd Stop sent: after 20 s state 3";
        assert!(lines[at("service")].contains(pending), "{lines:#?}");
    }

    #[test]
    fn a_check_that_hangs_is_cut_at_its_bound_and_fails() {
        let began = Instant::now();
        let (lines, verdicts) = ran(Fault::Hang);
        // The launch line's 30 s, at 40 ms to the second; the line after it still runs.
        assert!(began.elapsed() >= Duration::from_millis(1200));
        assert_eq!(verdicts, failing(&[at("launch")]), "{lines:#?}");
        let cut = "SELFTEST launch FAIL cut at its bound of 30 s";
        assert!(lines[at("launch")].starts_with(cut), "{lines:#?}");
    }

    /// What the host's log says happened, without the times.
    fn said(host: &Fake) -> Vec<String> {
        host.2
            .lock()
            .unwrap()
            .iter()
            .map(|(what, _)| what.clone())
            .collect()
    }

    #[test]
    fn a_hung_agent_is_killed_at_the_bound() {
        let host = host(Fault::Hang);
        let (lines, verdicts) = ran_on(&host);
        assert_eq!(verdicts, failing(&[at("launch")]), "{lines:#?}");
        let order = [
            "launch handles",
            "kill handles",
            "launch channel",
            "kill channel",
        ];
        assert_eq!(said(&host), [&RELAYED[..], &order].concat());
        // The cut check's thread holds a clone of the host until its read is at end-of-file and it ends.
        let killed = host.2.lock().unwrap()[RELAYED.len() + 1].1;
        let deadline = killed + Duration::from_secs(1);
        while Arc::strong_count(&host) > 1 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        let still = "the hung check's thread runs 1 s after its agent's kill";
        assert_eq!(Arc::strong_count(&host), 1, "{still}");
    }

    /// A run whose callback logs into the host's own log: the log, in order.
    fn logged(fault: Fault) -> Vec<String> {
        let host = host(fault);
        let log = host.2.clone();
        let mut each = |l: &Line| {
            let at = (format!("line {}", l.name), Instant::now());
            log.lock().unwrap().push(at);
        };
        run(
            &host,
            Run::Default,
            None,
            Duration::from_millis(40),
            &mut each,
        );
        said(&host)
    }

    #[test]
    fn each_line_is_given_once_as_its_check_ends() {
        let order = logged(Fault::None);
        let relays = [
            "line agent-orphan",
            "launch capture",
            "kill capture",
            "line capture-default",
            "line capture-idle",
            "line capture-damage",
            "line recovery-mode",
            "launch codec",
            "kill codec",
            "line codec-h264",
            "launch clipboard",
            "kill clipboard",
            "line clipboard",
            "launch files",
            "kill files",
            "line files",
            "launch input",
            "kill input",
            "line input-pointer",
            "line input-key",
            "line input-repeat",
            "line input-release",
        ];
        let want = [
            "line console-state",
            "line sas-policy",
            "line session-signout",
            "line service",
            "line service-badflag",
            "line console",
            "launch handles",
            "kill handles",
            "line launch",
            "launch channel",
            "kill channel",
            "line channel",
            "line signin",
            "line signin-rights",
        ];
        assert_eq!(order, [&relays[..], &want].concat());
    }

    #[test]
    fn session_signout_runs_after_agent_orphan_and_before_the_service_restart() {
        assert!(at("agent-orphan") < at("session-signout"));
        assert!(at("session-signout") < at("service"), "#2096");
        // The fake's service stop ends the client: after it, the line would be `not-run`.
        let (lines, verdicts) = ran(Fault::None);
        assert_eq!(verdicts, failing(&[]), "{lines:#?}");
        let passed = "SELFTEST session-signout PASS console 1 then 2 ";
        assert!(
            lines[at("session-signout")].starts_with(passed),
            "{lines:#?}"
        );
    }

    #[test]
    fn the_console_line_comes_before_the_launch_is_cut() {
        let order = logged(Fault::Hang);
        let at = |what: &str| order.iter().position(|w| w == what).unwrap();
        assert!(at("line console") < at("launch handles"), "{order:?}");
        assert!(at("line console") < at("kill handles"), "{order:?}");
        assert!(at("kill handles") < at("line launch"), "{order:?}");
    }

    fn ms(n: u64) -> Duration {
        Duration::from_millis(n)
    }

    #[test]
    fn a_console_gone_at_the_end_fails() {
        let samples = [(ms(0), Some(1)), (ms(100), None), (ms(200), None)];
        let want =
            "no console session at the end of 5 s; seen 1; 0xFFFFFFFF windows 1, longest 200 ms";
        assert_eq!(judge_console(&samples), Err(want.to_owned()));
    }

    #[test]
    fn sessions_are_listed_in_order() {
        let samples = [2, 1, 2, 3]
            .map(Some)
            .into_iter()
            .zip(0..)
            .collect::<Vec<_>>();
        let samples: Vec<Sample> = samples.into_iter().map(|(r, i)| (ms(i * 100), r)).collect();
        let want = "session 3; seen 2, 1, 3; 0xFFFFFFFF windows 0, longest 0 ms";
        assert_eq!(judge_console(&samples), Ok(want.to_owned()));
    }

    #[test]
    fn a_window_starts_at_the_sample_before_it() {
        let samples = [
            (ms(100), Some(1)),
            (ms(200), None),
            (ms(300), None),
            (ms(400), Some(1)),
        ];
        let want = "session 1; seen 1; 0xFFFFFFFF windows 1, longest 300 ms";
        assert_eq!(judge_console(&samples), Ok(want.to_owned()));
        // A first sample that is empty starts its window at the check's start.
        let samples = [(ms(50), None), (ms(150), Some(1))];
        let want = "session 1; seen 1; 0xFFFFFFFF windows 1, longest 150 ms";
        assert_eq!(judge_console(&samples), Ok(want.to_owned()));
    }

    /// The `launch` check on a host whose console reads `console` in turn and whose agent says `says`.
    fn launched(console: &[Option<u32>], says: Option<&str>) -> Checked {
        let host = host(Fault::None);
        host.4
            .console
            .lock()
            .unwrap()
            .extend(console.iter().copied());
        *host.4.says.lock().unwrap() = says.map(|s| s.as_bytes().to_vec());
        launch(
            &*host,
            Duration::from_millis(40),
            &Mutex::new(Some(Vec::new())),
        )
    }

    const GOOD: &str = "session=1 user=S-1-5-18 inherited=3";

    #[test]
    fn a_console_change_is_named() {
        let done = launched(&[Some(1), Some(2)], None);
        assert_eq!(done, Ok(format!("{GOOD} (console 1 then 2)")));
        let done = launched(&[Some(2), Some(1)], None);
        assert_eq!(done, Ok(format!("{GOOD} (console 2 then 1)")));
    }

    #[test]
    fn a_console_seen_only_after_passes() {
        assert!(launched(&[None, Some(1)], None).is_ok());
        assert!(launched(&[Some(1), None], None).is_ok());
        assert_eq!(
            launched(&[None, None], None),
            Err("no console session".into())
        );
    }

    #[test]
    fn another_name_or_verdict_fails() {
        for said in [
            format!("SELFTEST channel PASS {GOOD}\n"),
            format!("SELFTEST handles FAIL {GOOD}\n"),
        ] {
            assert!(launched(&[], Some(&said)).is_err(), "{said}");
        }
        assert!(launched(&[], Some(&format!("SELFTEST handles PASS {GOOD}\n"))).is_ok());
    }

    #[test]
    fn over_4096_bytes_fail() {
        let line = format!("SELFTEST handles PASS {GOOD}");
        let ok = format!("{line}{}", " ".repeat(4096 - line.len()));
        assert!(launched(&[], Some(&ok)).is_ok());
        let more = format!("{ok} ");
        let err = launched(&[], Some(&more)).unwrap_err();
        assert!(err.contains("more than 4096 bytes"), "{err}");
    }

    #[test]
    fn every_agent_is_killed_once() {
        let host = host(Fault::None);
        let (lines, verdicts) = ran_on(&host);
        assert_eq!(verdicts, failing(&[]), "{lines:#?}");
        let order = [
            "launch handles",
            "kill handles",
            "launch channel",
            "kill channel",
        ];
        assert_eq!(said(&host), [&RELAYED[..], &order].concat());
    }

    /// A run on a good host whose staged account is `staged` and whose right password gets `right`.
    fn signed(
        staged: Option<Staged>,
        right: Option<Why>,
    ) -> (Vec<String>, (String, u32), Arc<Fake>) {
        let host = host(Fault::None);
        *host.4.staged.lock().unwrap() = staged;
        *host.4.right.lock().unwrap() = right;
        let (lines, verdicts) = ran_on(&host);
        (lines, verdicts, host)
    }

    /// The position of the line `name` in a run's report.
    fn at(name: &str) -> usize {
        names()
            .iter()
            .position(|n| *n == name)
            .expect("a line's name")
    }

    /// Every line's name, in the order the default run gives them.
    fn names() -> Vec<&'static str> {
        names_of(Run::Default)
    }

    /// Every line's name, in the order the run `which` gives them.
    fn names_of(which: Run) -> Vec<&'static str> {
        which.lines()
    }

    /// What the relayed agent `name` prints on a good host: a PASS for each line it owes.
    fn good(name: &str) -> Vec<u8> {
        let owed = CHECKS
            .iter()
            .chain(&SECURE_CHECKS)
            .find_map(|&(n, _, kind)| match kind {
                Relay(owed) if n == name => Some(owed),
                _ => None,
            });
        let pass = |l: &&str| format!("SELFTEST {l} PASS ok\n");
        owed.unwrap_or_default()
            .iter()
            .map(pass)
            .collect::<String>()
            .into_bytes()
    }

    /// Each relayed agent's launch and kill, in the order of a run.
    const RELAYED: [&str; 10] = [
        "launch capture",
        "kill capture",
        "launch codec",
        "kill codec",
        "launch clipboard",
        "kill clipboard",
        "launch files",
        "kill files",
        "launch input",
        "kill input",
    ];

    #[test]
    fn code_1385_fails_signin_rights_and_names_the_right() {
        for code in [1385, 1380] {
            let (lines, verdicts, _) = signed(staged_as(USER, PASSWORD), Some(Why::Code(code)));
            let both = [at("signin"), at("signin-rights")];
            assert_eq!(verdicts, failing(&both), "{lines:#?}");
            let refused =
                format!("SELFTEST signin FAIL the staged account was refused: code={code}");
            assert_eq!(lines[at("signin")], refused);
            let rights = &lines[at("signin-rights")];
            let want =
                format!("SELFTEST signin-rights FAIL code {code}: network logon not granted: ");
            assert!(rights.starts_with(&want), "{rights}");
            assert!(rights.contains(" SeNetworkLogonRight "), "{rights}");
        }
        // Past the logon the right was granted, whatever the step after it decided.
        let (lines, ..) = signed(staged_as(USER, PASSWORD), Some(Why::Group));
        let granted = "SELFTEST signin-rights PASS the network logon is granted";
        assert_eq!(lines[at("signin-rights")], granted);
        let (lines, ..) = signed(staged_as(USER, PASSWORD), Some(Why::Code(1326)));
        let failed = "SELFTEST signin-rights FAIL the check failed with code 1326";
        assert_eq!(lines[at("signin-rights")], failed);
    }

    #[test]
    fn a_missing_account_argument_is_not_run() {
        let (lines, verdicts, host) = signed(None, None);
        let names = ["signin", "signin-rights"];
        assert_eq!(verdicts, failing(&names.map(at)), "{lines:#?}");
        let why = "FAIL not-run no --selftest-account, or no password on standard input";
        for name in names {
            assert_eq!(lines[at(name)], format!("SELFTEST {name} {why}"));
        }
        assert!(host.4.signins.lock().unwrap().is_empty());
    }

    #[test]
    fn a_wrong_password_and_an_unknown_name_get_the_same_reply() {
        let (lines, verdicts, host) = signed(staged_as(USER, PASSWORD), None);
        assert_eq!(verdicts, failing(&[]), "{lines:#?}");
        let both = "admitted; a wrong password and an unknown name both get auth_failed (code=1326, code=1326)";
        assert_eq!(lines[at("signin")], format!("SELFTEST signin PASS {both}"));
        let tried = host.4.signins.lock().unwrap().clone();
        let (users, passwords): (Vec<_>, Vec<_>) = tried.into_iter().unzip();
        assert_eq!(&users[..2], [USER, USER]);
        assert!(
            users[2].starts_with("jdvnone") && users[2].len() == 15,
            "{users:?}"
        );
        assert_eq!(users[3], USER);
        let wrong = [PASSWORD, b"x"].concat();
        assert_eq!(passwords, [PASSWORD, &wrong, PASSWORD, PASSWORD]);
        // A wrong password that signs in fails the line, and so does an unknown name.
        let refused = || Err(Why::Code(1326));
        let said = "a wrong password gets a token, an unknown name auth_failed";
        assert_eq!(judge_signin(Ok(()), Ok(()), refused()), Err(said.into()));
        assert!(judge_signin(Ok(()), refused(), Ok(())).is_err());
    }

    #[test]
    fn the_password_never_reaches_the_report() {
        let password = "secret-word-42";
        for right in [None, Some(Why::Code(1385)), Some(Why::Group)] {
            let (lines, ..) = signed(staged_as(USER, password.as_bytes()), right);
            assert!(lines.iter().all(|l| !l.contains(password)), "{lines:#?}");
        }
    }

    #[test]
    fn the_password_is_read_without_its_line_end() {
        let read = |input: &[u8]| {
            read_staged(Some(USER.into()), input).map(|s| s.map(|s| s.password.to_vec()))
        };
        assert_eq!(read(b"pw\r\n").unwrap(), Some(b"pw".to_vec()));
        assert_eq!(read(b"pw\n").unwrap(), Some(b"pw".to_vec()));
        assert_eq!(read(b"pw").unwrap(), Some(b"pw".to_vec()));
        assert_eq!(read(b"\r\n").unwrap(), None);
        assert!(read_staged(None, &b"pw"[..]).unwrap().is_none());
        assert!(read(&[b'a'; 1024]).is_ok());
        assert!(read(&[b'a'; 1025]).is_err());
    }

    /// A run on a good host whose client's agent in the new console session comes `after` the sign-out, if any.
    fn signed_out(after: Option<Duration>) -> String {
        let host = host(Fault::None);
        *host.4.client.lock().unwrap() = after;
        let (lines, _) = ran_on(&host);
        lines[at("session-signout")].clone()
    }

    #[test]
    fn signout_above_30_s_fails() {
        // At 40 ms to the second, and polled every 10 ms.
        let fine = "SELFTEST session-signout PASS console 1 then 2 after 0 ms; an agent in session 2 1200 ms later";
        assert_eq!(signed_out(Some(ms(1200))), fine);
        let late =
            "FAIL console 1 then 2 after 0 ms; an agent in session 2 1210 ms later, above 30 s";
        assert_eq!(
            signed_out(Some(ms(1210))),
            format!("SELFTEST session-signout {late}")
        );
        let none = "FAIL console 1 then 2 after 0 ms; no agent in session 2 after 30 s";
        assert_eq!(
            signed_out(Some(ms(60_000))),
            format!("SELFTEST session-signout {none}")
        );
    }

    #[test]
    fn no_client_no_user_or_no_flag_makes_session_signout_not_run() {
        let not_run = |set: &dyn Fn(&Fake), why: &str| {
            let host = host(Fault::None);
            set(&host);
            let (lines, verdicts) = ran_on(&host);
            assert_eq!(verdicts, failing(&[at("session-signout")]), "{lines:#?}");
            let want = format!("SELFTEST session-signout FAIL not-run {why}");
            assert_eq!(lines[at("session-signout")], want);
            assert!(host.4.clock.2.lock().unwrap().is_none(), "no sign-out");
        };
        let no_client = |h: &Fake| *h.4.client.lock().unwrap() = None;
        not_run(
            &no_client,
            "no agent in console session 1: no client attached",
        );
        let no_user = |h: &Fake| *h.4.refuse.1.lock().unwrap() = true;
        not_run(&no_user, "no user signed in at the console");
        // An admin's run on a host with a real user at the console loses nobody's work.
        let no_flag = |h: &Fake| *h.4.refuse.0.lock().unwrap() = true;
        not_run(&no_flag, "sign-out not allowed (--selftest-signout)");
    }

    /// The `agent-orphan` line on a good host that kept `kept`, with the orphan 555 running for `runs`, if at all.
    fn orphaned(kept: Option<&str>, runs: Option<Duration>) -> Checked {
        let host = host(Fault::None);
        *host.4.kept.lock().unwrap() = kept.map(str::to_owned);
        *host.4.orphan.lock().unwrap() = runs.map(|d| (555, d));
        orphan(&*host, ms(40), &Mutex::new(Some(Vec::new())))
    }

    #[test]
    fn an_orphan_agent_fails_the_line() {
        // At 40 ms to the second, polled every 10 ms; the bound is 20 s after the --kill-self run.
        let late = "agent 555 still runs 810 ms after its jdvd ended";
        assert_eq!(
            orphaned(Some("555 1000000"), Some(ms(60_000))),
            Err(late.into())
        );
        let gone = "no agent 555: gone at most 300 ms after its jdvd ended";
        assert_eq!(
            orphaned(Some("555 1000000"), Some(ms(300))),
            Ok(gone.into())
        );
        let none = "not-run no --kill-self run before this one";
        assert_eq!(orphaned(None, None), Err(none.into()));
        assert!(
            orphaned(Some("555"), None)
                .unwrap_err()
                .starts_with("not-run ")
        );
        // In a whole run it comes before the sign-out, which would end the orphan with its session.
        let host = host(Fault::None);
        *host.4.orphan.lock().unwrap() = Some((555, ms(60_000)));
        let (lines, _) = ran_on(&host);
        let late = "SELFTEST agent-orphan FAIL agent 555 still runs ";
        assert!(lines[at("agent-orphan")].starts_with(late), "{lines:#?}");
    }

    #[test]
    fn the_kill_self_run_keeps_its_agent_and_does_not_kill_it() {
        let first = host(Fault::None);
        let (detail, _ends) = kill_self(&*first).unwrap();
        assert_eq!(
            detail,
            "agent 700 launched; this jdvd ends without its kill"
        );
        assert_eq!(first.4.kept.lock().unwrap().as_deref(), Some("700 1000000"));
        assert_eq!(said(&first), ["launch channel"]);
        // With the agent not to be told apart, it is killed and nothing is kept.
        let host = host(Fault::None);
        host.4.kept.lock().unwrap().take();
        host.log("launch channel".into());
        assert!(kill_self(&*host).is_err());
        assert_eq!(
            said(&host),
            ["launch channel", "launch channel", "kill channel"]
        );
        assert!(host.4.kept.lock().unwrap().is_none());
    }

    /// A run on a good host whose relayed agents print `prints` in place of a PASS for each line they owe.
    fn printing(prints: &[(&'static str, &str)]) -> (Vec<String>, (String, u32)) {
        let host = host(Fault::None);
        let scripts = prints.iter().map(|&(n, s)| (n, s.as_bytes().to_vec()));
        host.4.prints.lock().unwrap().extend(scripts);
        ran_on(&host)
    }

    const CAPTURE: [&str; 4] = [
        "capture-default",
        "capture-idle",
        "capture-damage",
        "recovery-mode",
    ];

    #[test]
    fn the_capture_lines_are_relayed_by_name() {
        let said = [
            "SELFTEST capture-default PASS mode=1920x1080 adapter=Basic pointer=separate frames=120 timeouts=3",
            "SELFTEST capture-idle FAIL waits, desktop",
            "SELFTEST capture-damage PASS frames=60 differing=0",
            "SELFTEST recovery-mode FAIL not-run no second mode",
        ];
        // As the agent prints them with nobody signed in; the last line without its line end.
        let clipboard =
            "SELFTEST clipboard FAIL closed by unknown (no token): bytes=1048576 differing=0";
        let files = "SELFTEST files PASS nobody signed in: unavailable";
        let capture = said.join("\r\n") + "\n";
        let prints = [
            ("capture", &capture[..]),
            ("clipboard", clipboard),
            ("files", files),
        ];
        let (lines, verdicts) = printing(&prints);
        let failed = ["capture-idle", "recovery-mode", "clipboard"].map(at);
        assert_eq!(verdicts, failing(&failed), "{lines:#?}");
        assert_eq!(lines[at(CAPTURE[0])..=at(CAPTURE[3])], said);
        assert_eq!(
            [&lines[at("clipboard")], &lines[at("files")]],
            [clipboard, files]
        );
        assert_eq!(lines[at("codec-h264")], "SELFTEST codec-h264 PASS ok");
    }

    /// The agent's four input lines, relayed as it prints them, a FAIL among them.
    #[test]
    fn the_input_lines_are_relayed_by_name() {
        let said = [
            "SELFTEST input-pointer PASS to=260,200 read=260,200 after=0ms",
            "SELFTEST input-key FAIL NumLock did not toggle: off>off>off",
            "SELFTEST input-repeat PASS downs=32 first=500ms rate=20.0/s",
            "SELFTEST input-release PASS down-before=5/5 none-after=10ms order=Both",
        ];
        let input = said.join("\n") + "\n";
        let (lines, verdicts) = printing(&[("input", &input)]);
        assert_eq!(verdicts, failing(&[at("input-key")]), "{lines:#?}");
        assert_eq!(lines[at("input-pointer")..=at("input-release")], said);
        assert!(at("files") < at("input-pointer") && at("input-release") < at("session-signout"));
    }

    #[test]
    fn an_agent_that_prints_nothing_fails_every_expected_line() {
        let (lines, verdicts) = printing(&[("capture", ""), ("files", "")]);
        let failed = [&CAPTURE.map(at)[..], &[at("files")]].concat();
        assert_eq!(verdicts, failing(&failed), "{lines:#?}");
        for name in CAPTURE {
            let want =
                format!("SELFTEST {name} FAIL --selftest capture: end-of-file after 0 of 4 lines");
            assert_eq!(lines[at(name)], want);
        }
        let files = "SELFTEST files FAIL --selftest files: end-of-file after 0 of 1 lines";
        assert_eq!(lines[at("files")], files);
        // An agent that ends early still owes the lines after those it printed.
        let (lines, verdicts) = printing(&[("capture", "SELFTEST capture-default PASS ok\n")]);
        assert_eq!(verdicts, failing(&CAPTURE.map(at)[1..]), "{lines:#?}");
        let idle = "SELFTEST capture-idle FAIL --selftest capture: end-of-file after 1 of 4 lines";
        assert_eq!(lines[at("capture-idle")], idle);
    }

    #[test]
    fn a_malformed_line_fails() {
        let first = "SELFTEST capture-default PASS ok\n";
        for (then, why) in [
            ("garbage\n", r#"line 2 is not capture-idle: "garbage\n""#),
            // A line, but not the one due.
            (
                "SELFTEST capture-damage PASS ok\n",
                r#"line 2 is not capture-idle: "SELFTEST capture-damage PASS ok\n""#,
            ),
            (
                "SELFTEST capture-idle pass 0\n",
                r#"line 2 is not capture-idle: "SELFTEST capture-idle pass 0\n""#,
            ),
        ] {
            let (lines, verdicts) = printing(&[("capture", &format!("{first}{then}"))]);
            assert_eq!(verdicts, failing(&CAPTURE.map(at)[1..]), "{lines:#?}");
            assert_eq!(lines[at("capture-default")], first.trim_end());
            for name in &CAPTURE[1..] {
                let want = format!("SELFTEST {name} FAIL --selftest capture: {why}");
                assert_eq!(lines[at(name)], want);
            }
        }
        let (lines, _) = printing(&[("codec", "SELFTEST codec-h264 PASS \u{ff}\n")]);
        assert!(
            lines[at("codec-h264")]
                .starts_with("SELFTEST codec-h264 FAIL --selftest codec: line 1 is not")
        );
    }

    #[test]
    fn a_silent_agent_is_cut_at_its_bound_and_killed() {
        let host = host(Fault::Silent("files"));
        let (lines, verdicts) = ran_on(&host);
        assert_eq!(verdicts, failing(&[at("files")]), "{lines:#?}");
        let cut = "SELFTEST files FAIL --selftest files: cut at its bound of 15 s";
        assert!(lines[at("files")].starts_with(cut), "{lines:#?}");
        let order = [
            "launch handles",
            "kill handles",
            "launch channel",
            "kill channel",
        ];
        assert_eq!(said(&host), [&RELAYED[..], &order].concat());
        // A relay cut after its first line keeps it.
        let read = vec![Line::parse("SELFTEST capture-default PASS ok").unwrap()];
        let lines = relayed("capture", &CAPTURE, read, Err("cut".into()));
        let shown: Vec<String> = lines.iter().map(Line::to_string).collect();
        assert_eq!(shown[0], "SELFTEST capture-default PASS ok");
        assert_eq!(
            shown[3],
            "SELFTEST recovery-mode FAIL --selftest capture: cut"
        );
    }

    #[test]
    fn the_bounds_fit_the_budget() {
        let sum: u32 = CHECKS.iter().map(|c| c.1).sum();
        // The default run's bounds sum to 570 s of its 600; `console-state` and `sas-policy` take 10 s of them.
        assert_eq!((sum, BUDGET), (570, 600));
        // capture's holds the agent's own, 30 s for each 120 acquires, 10 s idle and 30 s to recover, with at
        // least 30 s over it for the mode's set and restore, so a cut never lands before the restore (#2139).
        let capture = CHECKS.iter().find(|c| c.0 == "capture").unwrap().1;
        assert!(capture >= 30 + 10 + 30 + 30 + 30, "{capture}");
        // input's holds the agent's own, about 5 s: a 2 s hold, 200 ms polls and 100 ms steps, with 30 s over it.
        let input = CHECKS.iter().find(|c| c.0 == "input").unwrap().1;
        assert!(input >= 5 + 30, "{input}");
        assert!(names().len() <= jdv_platform_win::selftest::MAX_LINES);
        // The `secure` run has its own 600 s and its own 40 lines (`MAX_LINES`).
        let sum: u32 = SECURE_CHECKS.iter().map(|c| c.1).sum();
        assert_eq!((sum, BUDGET), (205, 600));
        // `console-state` and `sas` hold a real agent's start and first report, and `sas` the call, `CONFIRM`, the
        // Escape's report and the agent's end, 5 s over them.
        let bound = |name| SECURE_CHECKS.iter().find(|c| c.0 == name).unwrap().1;
        assert!(bound("console-state") >= FIRST + 5);
        assert!(bound("sas") >= FIRST + 2 + SETTLE + 2 + 1 + 5);
        // `lock-leave` and `unlock`: the agent's 5 s wait and the confirmation's 5 s; the sequence, the typing and
        // [`UNLOCK`].
        assert!(bound("lock-leave") >= FIRST + 5 + 5 + 1 + 5);
        assert!(bound("unlock") >= FIRST + 3 + FIRST + SETTLE + 1 + UNLOCK + 1 + 5);
        // secure's holds the agent's own, 30 s at the logon screen or two switches of 30 s signed in, 30 s over it.
        let secure = SECURE_CHECKS.iter().find(|c| c.0 == "secure").unwrap().1;
        assert!(secure >= 2 * 30 + 30, "{secure}");
        assert!(names_of(Run::Secure).len() <= jdv_platform_win::selftest::MAX_LINES);
    }

    const SECURE: [&str; 3] = ["capture-winlogon", "input-winlogon", "desktop-switch"];

    /// The agent's `--selftest secure`, relayed by name in the `secure` run, a FAIL among them.
    #[test]
    fn secure_relays_its_three_lines_in_order() {
        let printed = [
            "SELFTEST capture-winlogon PASS mode=1920x1080 desktop=Winlogon frames=120 timeouts=2",
            "SELFTEST input-winlogon PASS to=960,540 read=960,540 after=0ms",
            "SELFTEST desktop-switch FAIL not-run signed in",
        ];
        let scripted = host(Fault::None);
        let script = (printed.join("\r\n") + "\n").into_bytes();
        scripted.4.prints.lock().unwrap().insert("secure", script);
        let (lines, verdicts) = ran_only(&scripted, Run::Secure, Some(&SECURE));
        let mut order = vec!["console-state"];
        order.extend(SECURE.iter().chain(&["sas", "lock-leave", "unlock"]));
        assert_eq!(names_of(Run::Secure), order);
        assert_eq!(lines, printed);
        assert_eq!(verdicts, ("PPF".into(), 1));
        // One agent, killed before the run ends; the default run's checks are not run.
        assert_eq!(said(&scripted), ["launch secure", "kill secure"]);
        // On a good host each line passes, each agent killed in turn; the default run is as it was.
        // `lock-leave` leaves the console locked, and `unlock` types the staged password.
        let good = host(Fault::None);
        *good.4.staged.lock().unwrap() = staged_as(USER, b"pw6789");
        let (lines, verdicts) = ran_run(&good, Run::Secure);
        assert_eq!(verdicts, ("PPPPPPP".into(), 0), "{lines:#?}");
        let agents = [
            "launch served",
            "kill served",
            "launch secure",
            "kill secure",
        ];
        let agents = [&agents[..], &agents[..2], &agents[..2], &agents[..2]].concat();
        let theirs: Vec<String> = said(&good)
            .into_iter()
            .filter(|w| w.ends_with(" served") || w.ends_with(" secure"))
            .collect();
        assert_eq!(theirs, agents);
        assert!(!names().contains(&"capture-winlogon"));
    }

    /// `--only`: a check runs when a line it owes is chosen, and only chosen lines are printed.
    #[test]
    fn only_runs_and_prints_the_chosen_lines() {
        let scripted = host(Fault::None);
        let (lines, verdicts) = ran_only(&scripted, Run::Secure, Some(&["desktop-switch"]));
        assert_eq!(lines, ["SELFTEST desktop-switch PASS ok"]);
        assert_eq!(verdicts, ("P".into(), 0));
        assert_eq!(said(&scripted), ["launch secure", "kill secure"]);
        // A check that owes no chosen line is not run: no agent, and the table's order, not the list's.
        let scripted = host(Fault::None);
        let chosen = ["console", "agent-orphan"];
        let (lines, _) = ran_only(&scripted, Run::Default, Some(&chosen));
        let named: Vec<&str> = lines.iter().map(|l| l.split(' ').nth(1).unwrap()).collect();
        assert_eq!(named, ["agent-orphan", "console"]);
        assert!(said(&scripted).is_empty(), "{:?}", said(&scripted));
    }

    #[test]
    fn an_unknown_only_name_is_a_usage_error() {
        let both = ["capture-winlogon"];
        assert_eq!(
            only("desktop-switch,capture-winlogon").unwrap(),
            ["desktop-switch", both[0]]
        );
        // The default run's lines, a check's name, an empty list or name are not the secure run's lines.
        for list in ["console", "secure", "", "desktop-switch,", "Desktop-switch"] {
            let e = only(list).unwrap_err();
            assert!(e.starts_with("--only: "), "{list:?}: {e}");
        }
    }

    #[test]
    fn a_cut_secure_relay_fails_the_lines_it_owed() {
        let host = host(Fault::Silent("secure"));
        let first = "SELFTEST capture-winlogon PASS ok";
        let script = format!("{first}\n").into_bytes();
        host.4.prints.lock().unwrap().insert("secure", script);
        let (lines, verdicts) = ran_only(&host, Run::Secure, Some(&SECURE));
        assert_eq!(verdicts, ("PFF".into(), 1), "{lines:#?}");
        assert_eq!(lines[0], first);
        let cut = "FAIL --selftest secure: cut at its bound of 90 s";
        for (line, name) in lines[1..].iter().zip(&SECURE[1..]) {
            assert!(
                line.starts_with(&format!("SELFTEST {name} {cut}")),
                "{line}"
            );
        }
        assert_eq!(said(&host), ["launch secure", "kill secure"]);
    }

    /// A run on a good host but for the console's state or the attention sequence's reads: its line `name`.
    fn line_with(
        state: Option<Result<Console, u32>>,
        sas: Option<(Availability, Policy)>,
        name: &str,
    ) -> String {
        let host = host(Fault::None);
        *host.4.state.lock().unwrap() = state;
        *host.4.sas.lock().unwrap() = sas;
        ran_on(&host).0[at(name)].clone()
    }

    /// The `secure` run's `console-state`: the first half and the name a real agent reports.
    #[test]
    fn an_unknown_desktop_name_fails_console_state() {
        let named = |desktop| {
            let host = host(Fault::None);
            *host.4.desktop.lock().unwrap() = desktop;
            let (lines, _) = ran_only(&host, Run::Secure, Some(&["console-state"]));
            assert_eq!(said(&host), ["launch served", "kill served"]);
            lines
        };
        let read =
            "console-state PASS session 1, a user signed in, the flag unlocked; the input desktop";
        assert_eq!(named(None), [format!("SELFTEST {read} Default")]);
        assert_eq!(
            named(Some("Winlogon")),
            [format!("SELFTEST {read} Winlogon")]
        );
        let read = read.replace("PASS", "FAIL");
        let other = format!("SELFTEST {read} \"Elsewhere\", not followed");
        assert_eq!(named(Some("Elsewhere")), [other]);
    }

    /// The `sas` line on `host`, at 200 ms to the second, so that `sas_plan`'s 2 s `CONFIRM` fits inside its bound.
    fn sas_line(host: &Arc<Fake>) -> String {
        line_at(host, "sas", 200)
    }

    /// The secure run's line `name` alone on `host`, at `ms` to the second.
    fn line_at(host: &Arc<Fake>, name: &str, ms: u64) -> String {
        let unit = Duration::from_millis(ms);
        let report = run(host, Run::Secure, Some(&[name]), unit, &mut |_| {});
        report.lines()[0].to_string()
    }

    /// Ctrl+Alt+Del through the attention sequence to a real agent; Delete is not forwarded, Escape is.
    #[test]
    fn a_value_left_behind_fails_sas() {
        let good = host(Fault::None);
        let pass = "SELFTEST sas PASS confirmed in ";
        let line = sas_line(&good);
        assert!(line.starts_with(pass), "{line}");
        assert!(
            line.ends_with(" ms, the policy absent before, absent after; Escape: Default"),
            "{line}"
        );
        let keys = "ControlLeft down,AltLeft down,AltLeft up,ControlLeft up,Escape down,Escape up"
            .split(',');
        let mut sent = vec!["launch served".to_owned()];
        sent.extend(
            keys.map(|k| format!("key {k}"))
                .chain(["kill served".into()]),
        );
        // The call is the task's, so it may come among the keys' records.
        let (calls, rest): (Vec<_>, Vec<_>) = said(&good).into_iter().partition(|w| w == "send");
        assert_eq!((calls.len(), rest), (1, sent));
        // Escape waits for the screen to settle after the agent's `Winlogon` (one sent 100 ms after it was lost).
        assert!(after(&good, "send", "key Escape down") >= Duration::from_millis(200) * SETTLE);
        // A delete that fails leaves the 3 written.
        let left = host(Fault::None);
        let policy = PolicyFake::new(Policy::Absent).failing(Op2::Delete, 5);
        assert!(left.4.policy.set(Arc::new(policy)).is_ok());
        let line = sas_line(&left);
        let left = (
            line.starts_with("SELFTEST sas FAIL confirmed in "),
            line.contains("absent before, 3 after"),
        );
        assert_eq!(left, (true, true), "{line}");
    }

    #[test]
    fn no_effect_fails_sas() {
        let host = host(Fault::None);
        *host.4.no_effect.lock().unwrap() = true;
        let line = sas_line(&host);
        let after = " ms, the policy absent before, absent after; Escape: Default";
        let failed = (
            line.starts_with("SELFTEST sas FAIL no_effect in "),
            line.ends_with(after),
        );
        assert_eq!(failed, (true, true), "{line}");
    }

    #[test]
    fn a_logon_screen_makes_sas_not_run() {
        // Nobody signed in, so the flag reads locked: no agent is launched and nothing is called.
        let host = host(Fault::None);
        *host.4.state.lock().unwrap() = Some(Ok(Console::read("", 0)));
        let not_run = "SELFTEST sas FAIL not-run session 1, nobody signed in, the flag locked";
        assert_eq!(sas_line(&host), not_run);
        assert!(said(&host).is_empty());
        assert!(host.4.policy.get().is_none());
    }

    /// #2275: `sas` needs `Default` too, so a Ctrl+Alt+Del screen already up makes it not-run.
    #[test]
    fn a_ctrl_alt_del_screen_makes_sas_not_run() {
        let host = host(Fault::None);
        *host.4.desktop.lock().unwrap() = Some("Winlogon");
        let not_run = "SELFTEST sas FAIL not-run the input desktop \"Winlogon\"";
        assert_eq!(sas_line(&host), not_run);
        assert_eq!(said(&host), ["launch served", "kill served"]);
        assert!(host.4.policy.get().is_none());
    }

    /// A name before `started` is the epoch before's and is dropped; an agent whose `ready`
    /// lists no H.264 is named for it, not left to end at end-of-file.
    #[test]
    fn an_input_desktop_before_started_is_dropped() {
        // The fake agent sends `Before` ahead of `started`; the line reads the epoch's first name.
        let host = host(Fault::None);
        let (lines, _) = ran_only(&host, Run::Secure, Some(&["console-state"]));
        assert!(
            lines[0].ends_with("; the input desktop Default"),
            "{lines:?}"
        );
        *host.4.no_h264.lock().unwrap() = true;
        let (lines, _) = ran_only(&host, Run::Secure, Some(&["console-state"]));
        let none = "SELFTEST console-state FAIL the agent offers no H.264 (--openh264-path?)";
        assert_eq!(lines, [none]);
    }

    /// After a `sas` that failed, `sas_guard`'s `recover` runs before the exit; not after a PASS or
    /// a `not-run`.
    #[test]
    fn a_failed_sas_recovers_the_marker_before_the_exit() {
        let recovered = |host: &Arc<Fake>| said(host).contains(&"recover".to_owned());
        let left = host(Fault::None);
        let policy = PolicyFake::new(Policy::Absent).failing(Op2::Delete, 5);
        assert!(left.4.policy.set(Arc::new(policy)).is_ok());
        assert!(sas_line(&left).starts_with("SELFTEST sas FAIL confirmed"));
        assert!(recovered(&left));
        let service = jdv_platform_win_setup::names::SERVICE_NAME.to_owned();
        let calls = left.4.policy.get().unwrap().calls();
        assert!(
            calls.ends_with(&[Op2::Marker(service), Op2::Read, Op2::Delete]),
            "{calls:?}"
        );
        let good = host(Fault::None);
        assert!(sas_line(&good).starts_with("SELFTEST sas PASS"));
        let nobody = host(Fault::None);
        *nobody.4.state.lock().unwrap() = Some(Ok(Console::read("", 0)));
        assert!(sas_line(&nobody).starts_with("SELFTEST sas FAIL not-run"));
        assert!(!recovered(&good) && !recovered(&nobody));
    }

    /// `lock-leave` and `unlock`, in a module of their own: the sign-in lines have a test of the same name.
    mod lock_and_unlock {
        use super::*;

        /// A console signed in and locked, a typeable password staged, and `DisableCAD` as `cad`.
        fn locked_host(cad: Option<u32>) -> Arc<Fake> {
            let host = host(Fault::None);
            *host.4.state.lock().unwrap() = Some(Ok(Console::read(USER, 0)));
            *host.4.staged.lock().unwrap() = staged_as(USER, b"pw6789");
            *host.4.cad.lock().unwrap() = cad;
            host
        }

        /// One `lock` to a real agent, confirmed from the flag; the desktop it was called on is named.
        #[test]
        fn a_lock_not_confirmed_fails_lock_leave() {
            let line = line_at(&host(Fault::None), "lock-leave", 200);
            assert!(
                line.starts_with("SELFTEST lock-leave PASS locked "),
                "{line}"
            );
            assert!(
                line.ends_with(" ms after the lock, waited_ms 0, on Default"),
                "{line}"
            );
            // With the Ctrl+Alt+Del screen up, as a `sas` whose Escape failed leaves it.
            let screen = host(Fault::None);
            *screen.4.desktop.lock().unwrap() = Some("Winlogon");
            assert!(line_at(&screen, "lock-leave", 200).ends_with(", on Winlogon"));
            let refused = host(Fault::None);
            *refused.4.refused.lock().unwrap() = true;
            let not = "SELFTEST lock-leave FAIL not confirmed: NotConfirmed(Refused(5)), waited_ms 0, on Default";
            assert_eq!(line_at(&refused, "lock-leave", 200), not);
            // Already locked: not-run, and no agent.
            let locked = locked_host(None);
            let not_run =
                "SELFTEST lock-leave FAIL not-run session 1, a user signed in, the flag locked";
            assert_eq!(line_at(&locked, "lock-leave", 200), not_run);
            assert!(said(&locked).is_empty());
        }

        #[test]
        fn letters_and_digits_map_to_their_key_codes() {
            assert_eq!(
                *typed(b"az09").unwrap(),
                ["KeyA", "KeyZ", "Digit0", "Digit9"]
            );
            // One down and one up for each, then Enter, as ordinary `key` messages to the agent.
            let host = locked_host(Some(1));
            assert!(line_at(&host, "unlock", 40).starts_with("SELFTEST unlock PASS unlocked "));
            let keys: Vec<String> = said(&host)
                .into_iter()
                .filter(|w| w.starts_with("key "))
                .collect();
            let codes = "KeyP,KeyW,Digit6,Digit7,Digit8,Digit9,Enter".split(',');
            let want: Vec<String> = codes
                .flat_map(|k| [format!("key {k} down"), format!("key {k} up")])
                .collect();
            assert_eq!(keys, want);
        }

        #[test]
        fn another_character_is_not_run() {
            for bad in [
                &b"Pw6789"[..],
                b"pw-6789",
                b"pw 6789",
                "pw\u{e9}".as_bytes(),
            ] {
                assert!(typed(bad).is_none(), "{bad:?}");
            }
            let host = locked_host(Some(1));
            *host.4.staged.lock().unwrap() = staged_as(USER, PASSWORD);
            let not_run = "SELFTEST unlock FAIL not-run the password is not lower-case letters and digits only";
            assert_eq!(line_at(&host, "unlock", 40), not_run);
            assert!(said(&host).is_empty());
        }

        #[test]
        fn nobody_signed_in_makes_unlock_not_run() {
            // The logon screen: the flag reads locked, but nobody is signed in, so no password is typed there.
            let nobody = locked_host(Some(1));
            *nobody.4.state.lock().unwrap() = Some(Ok(Console::read("", 0)));
            let not_run =
                "SELFTEST unlock FAIL not-run session 1, nobody signed in, the flag locked";
            assert_eq!(line_at(&nobody, "unlock", 40), not_run);
            let unlocked = locked_host(Some(1));
            *unlocked.4.state.lock().unwrap() = None;
            let not_run =
                "SELFTEST unlock FAIL not-run session 1, a user signed in, the flag unlocked";
            assert_eq!(line_at(&unlocked, "unlock", 40), not_run);
            assert!(said(&nobody).is_empty() && said(&unlocked).is_empty());
        }

        #[test]
        fn the_sequence_is_sent_only_when_required() {
            let sends = |host: &Arc<Fake>| said(host).iter().filter(|w| *w == "send").count();
            let off = locked_host(Some(1));
            assert!(line_at(&off, "unlock", 40).starts_with("SELFTEST unlock PASS unlocked "));
            let required = locked_host(None);
            let line = line_at(&required, "unlock", 200);
            assert!(
                line.starts_with("SELFTEST unlock PASS the sequence confirmed; unlocked "),
                "{line}"
            );
            assert_eq!((sends(&off), sends(&required)), (0, 1));
            // A sequence that does not confirm: nothing is typed.
            let none = locked_host(None);
            *none.4.no_effect.lock().unwrap() = true;
            assert!(
                line_at(&none, "unlock", 200)
                    .starts_with("SELFTEST unlock FAIL the sequence: no_effect in ")
            );
            assert!(!said(&none).iter().any(|w| w.starts_with("key Digit")));
        }

        #[test]
        fn the_password_never_reaches_the_report() {
            let stays = locked_host(Some(1));
            *stays.4.stays_locked.lock().unwrap() = true;
            for host in [locked_host(Some(1)), locked_host(None), stays] {
                let report = run(
                    &host,
                    Run::Secure,
                    None,
                    Duration::from_millis(200),
                    &mut |_| {},
                );
                let lines: Vec<String> = report.lines().iter().map(Line::to_string).collect();
                assert!(
                    lines.iter().any(|l| l.starts_with("SELFTEST unlock ")),
                    "{lines:#?}"
                );
                for typed in ["pw6789", "Key", "Digit"] {
                    assert!(!lines.iter().any(|l| l.contains(typed)), "{lines:#?}");
                }
            }
        }

        #[test]
        fn a_console_still_locked_fails() {
            let host = locked_host(Some(1));
            *host.4.stays_locked.lock().unwrap() = true;
            let line = line_at(&host, "unlock", 40);
            assert!(
                line.starts_with("SELFTEST unlock FAIL still Locked "),
                "{line}"
            );
            assert!(
                line.ends_with(" ms after Enter, the input desktop Default"),
                "{line}"
            );
            // A failed `unlock` ends the run with `sas_guard`'s recover.
            assert!(said(&host).contains(&"recover".to_owned()));
        }

        /// A password typed at once after `confirmed` was lost. It waits for the agent's own
        /// `Winlogon` and a settle, and the detail gives the agent's last desktop, not the one before the call.
        #[test]
        fn the_password_waits_for_the_screen_to_settle() {
            let host = locked_host(None);
            *host.4.stays_locked.lock().unwrap() = true;
            let line = line_at(&host, "unlock", 40);
            let still = "SELFTEST unlock FAIL the sequence confirmed; still Locked ";
            assert!(line.starts_with(still), "{line}");
            assert!(
                line.ends_with(" ms after Enter, the input desktop Winlogon"),
                "{line}"
            );
            assert!(after(&host, "send", "key KeyP down") >= Duration::from_millis(40) * SETTLE);
        }

        #[test]
        fn an_agent_that_leaves_winlogon_types_nothing() {
            let host = locked_host(None);
            *host.4.bounce.lock().unwrap() = true;
            let not = "SELFTEST unlock FAIL the sequence confirmed; the agent's input desktop is Default, not \
                       Winlogon, after the settle: nothing typed";
            assert_eq!(line_at(&host, "unlock", 40), not);
            assert!(!said(&host).iter().any(|w| w.starts_with("key KeyP")));
        }
    }

    /// The time from the host's first record `from` to its first record `to`.
    fn after(host: &Fake, from: &str, to: &str) -> Duration {
        let log = host.2.lock().unwrap();
        let at = |w: &str| log.iter().find(|(x, _)| x == w).map(|r| r.1).expect(w);
        at(to) - at(from)
    }

    #[test]
    fn console_state_prints_the_user_and_the_flag() {
        let unlocked = "SELFTEST console-state PASS session 1, a user signed in, the flag unlocked; the input \
                        desktop's name is checked in the secure run";
        assert_eq!(line_with(None, None, "console-state"), unlocked);
        // Nobody signed in reads locked too.
        let nobody = Some(Ok(Console::read("", 0)));
        let locked = "SELFTEST console-state PASS session 1, nobody signed in, the flag locked; the input \
                      desktop's name is checked in the secure run";
        assert_eq!(line_with(nobody, None, "console-state"), locked);
    }

    #[test]
    fn an_unknown_flag_or_a_failed_query_fails_console_state() {
        let unknown = Some(Ok(Console::read(USER, 7)));
        let unknown = line_with(unknown, None, "console-state");
        let want = "SELFTEST console-state FAIL session 1, a user signed in, the flag unknown";
        assert_eq!(unknown, want);
        let failed = line_with(Some(Err(5)), None, "console-state");
        let want = "SELFTEST console-state FAIL session 1: the query failed with code 5";
        assert_eq!(failed, want);
    }

    #[test]
    fn sas_policy_prints_the_value_and_its_row() {
        let as_service = "as the service jdvd; sas.dll resolves";
        for (policy, row) in [
            (Policy::Absent, "absent: write 3, call, delete"),
            (Policy::Value(1), "1: call"),
            (Policy::Value(3), "3: call"),
            (Policy::Value(0), "0: refused (policy)"),
            (Policy::Value(2), "2: refused (policy)"),
            (
                Policy::Unreadable(Code::Win32(5)),
                "unreadable (Win32(5)): refused (policy)",
            ),
        ] {
            let line = line_with(None, Some((Availability::Present, policy)), "sas-policy");
            let want =
                format!("SELFTEST sas-policy PASS SoftwareSASGeneration {row}, {as_service}");
            assert_eq!(line, want, "{policy:?}");
        }
    }

    #[test]
    fn a_missing_library_fails_sas_policy() {
        let missing = Failure {
            call: "LoadLibraryExW",
            code: Code::Win32(126),
        };
        let sas = Some((Availability::Missing(missing), Policy::Value(1)));
        let line = line_with(None, sas, "sas-policy");
        let want = format!(
            "SELFTEST sas-policy FAIL SoftwareSASGeneration 1: call, as the service jdvd; SendSAS does not resolve: \
             {missing}"
        );
        assert_eq!(line, want);
    }
}
