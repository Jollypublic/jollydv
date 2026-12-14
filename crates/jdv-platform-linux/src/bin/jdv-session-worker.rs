//! `jdv-session-worker`, jdvd's per-session root helper (ADR-001 A1; `spec/local-channel.md`
//! §1.1): PAM session, scope check, `opened <id>`, launch, then `worker`'s state machine fed from one poll loop. It is
//! single-threaded, so only this thread touches the PAM handle. Logs go to fd 2.

#[cfg(target_os = "linux")]
fn main() {
    std::process::exit(linux::main())
}

#[cfg(not(target_os = "linux"))]
fn main() {} // Linux only

#[cfg(target_os = "linux")]
mod linux {
    use jdv_platform_linux::pam_session::{PamError, PamSession};
    use jdv_platform_linux::session::{LaunchSpec, Login, Session};
    use jdv_platform_linux::session_worker::{Action, Child, Event, Machine};
    use jdv_platform_linux::{logind, session_worker_args as checks, spawn::SpawnSpec};
    use std::ffi::{c_int, c_short, c_ulong};
    use std::fmt::Display;
    use std::fs::File;
    use std::io::{self, Read, Write};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::path::Path;
    use std::time::Instant;

    const SIGNALS: [c_int; 3] = [15, 1, 2]; // SIGTERM, SIGHUP, SIGINT
    const SFD_NONBLOCK_CLOEXEC: c_int = 0o4000 | 0o2000000;

    /// glibc's `sigset_t`; all zeros is the empty set.
    #[repr(C)]
    struct SigSet([u64; 16]);

    #[repr(C)]
    struct PollFd(c_int, c_short, c_short); // fd, events, revents

    unsafe extern "C" {
        fn geteuid() -> u32;
        fn fcntl(fd: c_int, cmd: c_int, ...) -> c_int;
        fn sigaddset(set: *mut SigSet, sig: c_int) -> c_int;
        fn sigprocmask(how: c_int, set: *const SigSet, old: *mut SigSet) -> c_int;
        fn signalfd(fd: c_int, mask: *const SigSet, flags: c_int) -> c_int;
        fn poll(fds: *mut PollFd, n: c_ulong, timeout_ms: c_int) -> c_int;
    }

    fn signal_set() -> SigSet {
        let mut set = SigSet([0; 16]);
        for s in SIGNALS {
            // SAFETY: `set` is a valid, writable sigset_t and `s` a valid signal number.
            unsafe { sigaddset(&mut set, s) };
        }
        set
    }

    fn warn(id: &str, what: &str, r: Result<(), impl Display>) {
        if let Err(e) = r {
            eprintln!("jdv-session-worker[{id}]: {what}: {e}");
        }
    }

    fn pam_err(e: PamError) -> String {
        format!("{} failed: {}", e.step, e.code)
    }

    /// The checks before PAM; an `Err` (the log line) is exit status 2. The fds are 0 (control), 1 (status), the
    /// signalfd, and 3 and 4 (the agent's).
    fn prepare() -> Result<(checks::Args, SpawnSpec, [File; 3], [OwnedFd; 2]), String> {
        let argv: Vec<_> = std::env::args_os().skip(1).collect();
        let args = checks::parse(&argv).map_err(|r| format!("jdv-session-worker: {r}"))?;
        let fail = |e: &dyn Display| format!("jdv-session-worker[{}]: {e}", args.session);
        let user = SpawnSpec::for_user(&args.user).map_err(|e| fail(&e))?;
        checks::same_account(user.uid, args.uid).map_err(|r| fail(&r))?;
        // SAFETY: geteuid has no preconditions.
        checks::may_run(unsafe { geteuid() }, user.uid, args.allow_root).map_err(|r| fail(&r))?;
        for fd in [0, 1, 3, 4] {
            // SAFETY: F_GETFD (1), and F_SETFD (2) with FD_CLOEXEC (1), only read or set the fd's flags.
            if unsafe { fcntl(fd, 1) < 0 || (fd > 2 && fcntl(fd, 2, 1) < 0) } {
                return Err(fail(&format!("fd {fd}: {}", io::Error::last_os_error())));
            }
        }
        // SAFETY: -1 asks for a new fd; the set is valid and the kernel copies it.
        let sfd = unsafe { signalfd(-1, &signal_set(), SFD_NONBLOCK_CLOEXEC) };
        if sfd < 0 {
            return Err(fail(&format!("signalfd: {}", io::Error::last_os_error())));
        }
        // SAFETY: fds 0, 1, 3 and 4 are open (checked above) and jdvd's to hand over, and `sfd` is new; nothing
        // else in this process owns any of them.
        unsafe {
            let (f, o) = (|fd| File::from_raw_fd(fd), |fd| OwnedFd::from_raw_fd(fd));
            Ok((args, user, [f(0), f(1), f(sfd)], [o(3), o(4)]))
        }
    }

    /// Checks the login environment and the scope against the logind session; returns its id.
    fn check(env: &[(String, String)], uid: u32) -> Result<String, String> {
        let lid = checks::check_env(env, uid).map_err(|r| r.to_string())?;
        let text = std::fs::read_to_string("/proc/self/cgroup").map_err(|e| e.to_string())?;
        checks::check_cgroup(&text, &lid).map_err(|r| r.to_string())?;
        Ok(lid)
    }

    /// The machine and what its actions act on.
    struct State {
        id: String,
        m: Machine,
        status: File,
        pam: Option<PamSession>,
        session: Option<Session>,
        grace: Option<Instant>,
    }

    impl State {
        /// Logs a failed open or launch and ends `error`; returns the exit status.
        fn fail(&mut self, what: &str, e: impl Display, event: Event) -> i32 {
            warn(&self.id, what, Err(e));
            self.on(event).unwrap_or(1)
        }

        /// Feeds `e` to the machine and does its actions in order; `Some(code)` at `Exit(code)`.
        fn on(&mut self, e: Event) -> Option<i32> {
            let id = &self.id;
            for a in self.m.on(e) {
                match a {
                    Action::Write(line) => warn(id, "status", writeln!(self.status, "{line}")),
                    Action::StartGrace(d) => self.grace = Some(Instant::now() + d),
                    // Drop kills and reaps the agent, the desktop and Xorg; with no cgroup nothing else can fail.
                    Action::Stop => drop(self.session.take()),
                    Action::ClosePam => {
                        let pam = self.pam.take().map(PamSession::close);
                        warn(id, "PAM", pam.unwrap_or(Ok(())).map_err(pam_err));
                    }
                    Action::Terminate(lid) => warn(id, "logind", logind::terminate(&lid)),
                    Action::Exit(code) => return Some(code),
                }
            }
            None
        }
    }

    pub fn main() -> i32 {
        // First, so a signal sent while PAM opens waits for the signalfd. Children inherit the mask;
        // `spawn_as_user` resets it, so the session's programs start with none blocked.
        // SAFETY: the set is valid; no old mask is asked for. SIG_BLOCK is 0.
        unsafe { sigprocmask(0, &signal_set(), std::ptr::null_mut()) };
        let (args, user, [mut control, status, mut signals], agent) = match prepare() {
            Ok(v) => v,
            Err(e) => {
                eprintln!("{e}");
                return 2;
            }
        };
        let mut st = State {
            id: args.session.clone(),
            m: Machine::new(),
            status,
            pam: None,
            session: None,
            grace: None,
        };
        let pam = PamSession::open(&args.user, &args.rhost.to_string()).map_err(pam_err);
        let opened = pam.and_then(|pam| {
            let env = pam.env();
            match check(&env, user.uid) {
                Ok(lid) => Ok((pam, env, lid)),
                Err(e) => {
                    warn(&st.id, "PAM", pam.close().map_err(pam_err));
                    Err(e)
                }
            }
        });
        let (pam, env, lid) = match opened {
            Ok(v) => v,
            Err(e) => return st.fail("open", e, Event::OpenFailed),
        };
        st.pam = Some(pam);
        if let Some(code) = st.on(Event::Opened(lid)) {
            return code;
        }
        let dir = Path::new("/run/jdv").join(&args.session);
        let runtime_dir = format!("/run/user/{}", user.uid);
        let spec = LaunchSpec {
            session_id: &args.session,
            dir: &dir,
            agent_path: &args.agent_path,
            xkb_layout: &args.xkb_layout,
            login: Some(Login { runtime_dir, env }),
            user,
        };
        // The launch takes fds 3 and 4: our copies are closed once the agent is spawned, or on failure.
        let launched = Session::launch_login(spec, agent).and_then(|s| Ok((s.pidfds()?, s)));
        let (pids, s) = match launched {
            Ok(v) => v,
            Err(e) => return st.fail("launch", e, Event::LaunchFailed),
        };
        st.session = Some(s);
        // The signalfd first, so a signal and a child's exit in one round give `signal`; fd 0 is read last.
        let p = &pids;
        let raw: [&dyn AsRawFd; 5] = [&signals, &control, &p.xorg, &p.desktop, &p.agent];
        let mut fds = raw.map(|f| PollFd(f.as_raw_fd(), 1, 0)); // POLLIN
        let mut buf = [0u8; 128]; // one signalfd_siginfo
        loop {
            let left = |end: Instant| end.saturating_duration_since(Instant::now()).as_millis();
            let timeout = st.grace.map_or(-1, |end| left(end) as c_int + 1); // at most 5 s
            // SAFETY: `fds` is an array of five valid pollfds and its length is passed; poll skips fd -1.
            let n = unsafe { poll(fds.as_mut_ptr(), fds.len() as c_ulong, timeout) };
            let ready: [bool; 5] = std::array::from_fn(|i| n > 0 && fds[i].2 != 0);
            let mut events = Vec::new();
            if n < 0 && io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
                warn(&st.id, "poll", Err(io::Error::last_os_error()));
                events.extend([Event::LaunchFailed, Event::GraceOver]);
            }
            while ready[0] && signals.read(&mut buf).is_ok_and(|n| n > 0) {
                events.push(Event::Signal);
            }
            for (i, child) in [(2, Child::Xorg), (3, Child::Desktop), (4, Child::Agent)] {
                if ready[i] {
                    fds[i].0 = -1; // an exited child's pidfd stays readable
                    events.push(Event::Exited(child));
                }
            }
            // Nothing is ever written to fd 0: EOF, or a read error, is the end. After the pidfds, as jdvd closes fd 0
            // when it sees the agent's EOF: the agent's exit in the same round starts the agent's wait.
            if ready[1] && !matches!(control.read(&mut buf), Ok(1..)) {
                fds[1].0 = -1;
                events.push(Event::ControlEof);
            }
            // Checked before the round's events are fed: if the agent's wait runs out in the round the desktop
            // exits in, the desktop's grace that starts then ends at once, which is harmless, as the agent's
            // channel is already closed.
            if st.grace.is_some_and(|end| Instant::now() >= end) {
                events.push(Event::GraceOver);
            }
            for e in events {
                if let Some(code) = st.on(e) {
                    return code;
                }
            }
        }
    }
}
