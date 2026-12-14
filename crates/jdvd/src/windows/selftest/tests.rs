use super::*;
use jdv_platform_win::sas::Sas;
use jdv_platform_win::sas_policy::{Call as Op2, FakeSasPolicy};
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
struct FakeHost(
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
    policy: std::sync::OnceLock<Arc<FakeSasPolicy>>,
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

impl FakeHost {
    fn log(&self, what: String) {
        self.2.lock().unwrap().push((what, Instant::now()));
    }
}

/// What a real agent writes to the selftest while it runs.
type Screen = Arc<Mutex<Option<io::PipeWriter>>>;

/// The agent writes the message `name` of its table with `body`.
fn says(screen: &Screen, name: &str, body: &[u8]) {
    let t = local_channel::AGENT_TO_JDVD
        .iter()
        .find(|t| t.name == name)
        .unwrap();
    let msg = local_channel::encode_message(t.id, t.channel, t.cbor, body);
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
        if h.message_type == local_channel::message_type::START {
            let epoch = Start::decode(body).unwrap().epoch;
            says(screen, "input_desktop", &desktop("Before"));
            says(screen, "started", &Started { epoch }.encode());
            let first = self.0.desktop.lock().unwrap().unwrap_or("Default");
            says(screen, "input_desktop", &desktop(first));
        }
        let state = |flags| *self.0.state.lock().unwrap() = Some(Ok(Console::read(USER, flags)));
        if h.message_type == local_channel::message_type::LOCK {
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
        if h.message_type == message_type::KEY {
            let key = jdv_proto::input::Key::decode(body).unwrap();
            if (key.code, key.pressed) == ("Enter", true) && !*self.0.stays_locked.lock().unwrap() {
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

impl Host for FakeHost {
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
        let (protocol_version, audio) = (1, vec![]);
        says(
            &screen,
            "ready",
            &local_channel::Ready {
                protocol_version,
                codecs,
                audio,
            }
            .encode(),
        );
        let monitors = vec![];
        says(
            &screen,
            "layout_report",
            &local_channel::LayoutReport { monitors }.encode(),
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
            .get_or_init(|| Arc::new(FakeSasPolicy::new(Policy::Absent)));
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
            .get_or_init(|| Arc::new(FakeSasPolicy::new(Policy::Absent)));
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
fn host(fault: Fault) -> Arc<FakeHost> {
    let installed = HashMap::from([(NAME.to_owned(), (RUNNING, (0, 0)))]);
    let staged = Mutex::new(staged_as(USER, PASSWORD));
    Arc::new(FakeHost(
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

fn ran_on(host: &Arc<FakeHost>) -> (Vec<String>, (String, u32)) {
    ran_run(host, Run::Default)
}

/// [`ran_on`] for the run `which`.
fn ran_run(host: &Arc<FakeHost>, which: Run) -> (Vec<String>, (String, u32)) {
    ran_only(host, which, None)
}

/// [`ran_run`] with `--only`'s lines.
fn ran_only(
    host: &Arc<FakeHost>,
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
fn said(host: &FakeHost) -> Vec<String> {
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
    let want = "no console session at the end of 5 s; seen 1; 0xFFFFFFFF windows 1, longest 200 ms";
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
) -> (Vec<String>, (String, u32), Arc<FakeHost>) {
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
        let refused = format!("SELFTEST signin FAIL the staged account was refused: code={code}");
        assert_eq!(lines[at("signin")], refused);
        let rights = &lines[at("signin-rights")];
        let want = format!("SELFTEST signin-rights FAIL code {code}: network logon not granted: ");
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
    let late = "FAIL console 1 then 2 after 0 ms; an agent in session 2 1210 ms later, above 30 s";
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
    let not_run = |set: &dyn Fn(&FakeHost), why: &str| {
        let host = host(Fault::None);
        set(&host);
        let (lines, verdicts) = ran_on(&host);
        assert_eq!(verdicts, failing(&[at("session-signout")]), "{lines:#?}");
        let want = format!("SELFTEST session-signout FAIL not-run {why}");
        assert_eq!(lines[at("session-signout")], want);
        assert!(host.4.clock.2.lock().unwrap().is_none(), "no sign-out");
    };
    let no_client = |h: &FakeHost| *h.4.client.lock().unwrap() = None;
    not_run(
        &no_client,
        "no agent in console session 1: no client attached",
    );
    let no_user = |h: &FakeHost| *h.4.refuse.1.lock().unwrap() = true;
    not_run(&no_user, "no user signed in at the console");
    // An admin's run on a host with a real user at the console loses nobody's work.
    let no_flag = |h: &FakeHost| *h.4.refuse.0.lock().unwrap() = true;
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
fn sas_line(host: &Arc<FakeHost>) -> String {
    line_at(host, "sas", 200)
}

/// The secure run's line `name` alone on `host`, at `ms` to the second.
fn line_at(host: &Arc<FakeHost>, name: &str, ms: u64) -> String {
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
    let keys =
        "ControlLeft down,AltLeft down,AltLeft up,ControlLeft up,Escape down,Escape up".split(',');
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
    let policy = FakeSasPolicy::new(Policy::Absent).failing(Op2::Delete, 5);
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
    let recovered = |host: &Arc<FakeHost>| said(host).contains(&"recover".to_owned());
    let left = host(Fault::None);
    let policy = FakeSasPolicy::new(Policy::Absent).failing(Op2::Delete, 5);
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
    fn locked_host(cad: Option<u32>) -> Arc<FakeHost> {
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
        let not_run =
            "SELFTEST unlock FAIL not-run the password is not lower-case letters and digits only";
        assert_eq!(line_at(&host, "unlock", 40), not_run);
        assert!(said(&host).is_empty());
    }

    #[test]
    fn nobody_signed_in_makes_unlock_not_run() {
        // The logon screen: the flag reads locked, but nobody is signed in, so no password is typed there.
        let nobody = locked_host(Some(1));
        *nobody.4.state.lock().unwrap() = Some(Ok(Console::read("", 0)));
        let not_run = "SELFTEST unlock FAIL not-run session 1, nobody signed in, the flag locked";
        assert_eq!(line_at(&nobody, "unlock", 40), not_run);
        let unlocked = locked_host(Some(1));
        *unlocked.4.state.lock().unwrap() = None;
        let not_run = "SELFTEST unlock FAIL not-run session 1, a user signed in, the flag unlocked";
        assert_eq!(line_at(&unlocked, "unlock", 40), not_run);
        assert!(said(&nobody).is_empty() && said(&unlocked).is_empty());
    }

    #[test]
    fn the_sequence_is_sent_only_when_required() {
        let sends = |host: &Arc<FakeHost>| said(host).iter().filter(|w| *w == "send").count();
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
fn after(host: &FakeHost, from: &str, to: &str) -> Duration {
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
        let want = format!("SELFTEST sas-policy PASS SoftwareSASGeneration {row}, {as_service}");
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
