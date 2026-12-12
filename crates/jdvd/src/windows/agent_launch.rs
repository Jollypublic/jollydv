//! jdvd's Windows platform: the listener (ADR-001 A2 decision 1), and the agent's launch into the console session
//! with its channel (spec/local-channel.md §1.2).
//!
//! The retry is a pure schedule with no OS call, so it builds and is tested on every target; only the socket is
//! `cfg(windows)`. The listener's socket gets `SO_EXCLUSIVEADDRUSE` before its bind and never `SO_REUSEADDR`; it
//! binds what the configuration says and touches no machine-wide setting. Accepted sockets get `TCP_NODELAY` in
//! the accept loop, as on Linux.
//!
//! A create makes the channel's two anonymous pipes and a third for the agent's standard error, launches the agent
//! with its three ends and drops jdvd's copies of those as soon as the launch returns, so the agent's exit is
//! end-of-file on jdvd's read end. The stderr pipe is drained to jdvd's log on a thread of its own by `agent_log`,
//! as on Linux, so the agent's writes to it never block. Only the launch itself, through jdv-platform-win, is
//! `cfg(windows)`; the pipes and their threads are tested on every target with a launch fake. Nothing else in jdvd
//! starts a process on Windows, which a source test holds.
//!
//! The platform makes the registry a `console` host: every select names the one console session, whoever sends
//! it, and its agent gets `client_alive` for the client's `clock` echoes. Both are
//! in `crate::sessions` and `crate::agent_relay`, built on every target, and tested here with fakes.

use std::fmt::Display;
use std::future::Future;
use std::io::{self, PipeReader, PipeWriter, Read, Write};
use std::path::Path;
use std::time::Duration;

#[cfg(any(windows, test))]
use jdv_platform_win::display_plan::Mode;
use jdv_platform_win::supervisor::{FAIL_AFTER, FIRST_DELAY, MAX_DELAY};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::runtime::Handle;
use tokio::sync::oneshot;

use crate::sessions::{End, Exited};

/// A refused bind's back-off: the supervisor's schedule, 100 ms doubling to 60 s. A draft until the hosted
/// runner has measured a restart with a client connected.
#[derive(Clone, Debug)]
pub struct Retry {
    next: Duration,
    waited: Duration,
    /// The most the waits may add up to; none, for ever.
    limit: Option<Duration>,
}

impl Retry {
    /// In the foreground: retried until it binds or a stop (Ctrl-C) comes.
    pub fn foreground() -> Self {
        Self::new(None)
    }

    /// Under the service control manager, which sends no stop to a service whose start is pending: the start
    /// fails once the next wait would take the waits past the supervisor's 30 s of failures in a row, so
    /// the service stops and the manager's recovery takes over instead of a service stuck start-pending. Its
    /// longest wait, 12.8 s, is inside the 20 s wait hint each try's start-pending report carries.
    pub fn service() -> Self {
        Self::new(Some(Duration::from_micros(FAIL_AFTER)))
    }

    fn new(limit: Option<Duration>) -> Self {
        Self {
            next: Duration::from_micros(FIRST_DELAY),
            waited: Duration::ZERO,
            limit,
        }
    }

    /// The wait before the next try after the bind failed with `e`, or `None` when `e` is final: only an address
    /// in use is retried, and only while the waits stay within the limit.
    pub fn after(&mut self, e: &io::Error) -> Option<Duration> {
        if e.kind() != io::ErrorKind::AddrInUse {
            return None;
        }
        let wait = self.next;
        if self.limit.is_some_and(|limit| self.waited + wait > limit) {
            return None;
        }
        self.waited += wait;
        self.next = (wait * 2).min(Duration::from_micros(MAX_DELAY));
        Some(wait)
    }
}

/// Calls `bind` until it succeeds or `retry` gives up, and returns its listener or its last error. Each refusal
/// retried is logged and told to `retrying` before its wait, which `sleep` waits.
pub async fn bind_retrying<L, S: Future<Output = ()>>(
    addr: impl Display,
    mut bind: impl FnMut() -> io::Result<L>,
    mut retry: Retry,
    mut sleep: impl FnMut(Duration) -> S,
    mut retrying: impl FnMut(),
) -> io::Result<L> {
    loop {
        let e = match bind() {
            Ok(listener) => return Ok(listener),
            Err(e) => e,
        };
        let Some(wait) = retry.after(&e) else {
            return Err(e);
        };
        log::warn!("cannot bind {addr}: {e}; trying again in {wait:?}");
        retrying();
        sleep(wait).await;
    }
}

/// A listener on `addr` whose socket has `SO_EXCLUSIVEADDRUSE` set before its bind, so no other socket, one with
/// `SO_REUSEADDR` included, can take the port while it is held. Non-blocking, for tokio.
#[cfg(windows)]
pub fn bind_exclusive(addr: std::net::SocketAddr) -> io::Result<std::net::TcpListener> {
    use socket2::{Domain, Protocol, Socket, Type};
    use std::os::windows::io::AsSocket;
    let socket = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
    jdv_platform_win::net::exclusive_address_use(socket.as_socket())?;
    socket.bind(&addr.into())?;
    // tokio's own backlog for `TcpListener::bind`.
    socket.listen(1024)?;
    socket.set_nonblocking(true)?;
    Ok(socket.into())
}

/// Ends the agent's process; the agent channel's fatal path and jdvd's stop call it.
pub type Kill = Box<dyn FnOnce() + Send + Sync>;

/// Blocks until the agent's process has ended (`launch::wait`); a create runs it on a thread of its own, off the
/// runtime. An error is logged and reports nothing.
pub type Wait = Box<dyn FnOnce() -> io::Result<()> + Send>;

/// The launch seam: starts the agent at a path with its read end, its write end and its standard error's write
/// end, borrowed for the call, and returns its kill and the wait for its end. Tests replace it.
pub type Launch = Box<
    dyn Fn(&Path, &PipeReader, &PipeWriter, &PipeWriter) -> io::Result<(Kill, Wait)> + Send + Sync,
>;

/// Bridges jdvd's two ends to the relay's stream; tests replace [`bridge`].
type Bridged = io::Result<(DuplexStream, oneshot::Receiver<()>)>;

/// A launched agent, as a create hands it to `crate::platform`.
pub struct Agent {
    /// jdvd's end of the local channel: the relay's stream, bridged to the two pipe threads.
    pub stream: DuplexStream,
    pub kill: Kill,
    /// Resolves at end-of-file on jdvd's read end, which is the agent's exit.
    pub exited: Exited,
}

/// The bytes each direction holds between its pipe thread and the relay: a full one blocks its writer, as a full
/// socket does on Linux, so nothing is dropped or queued without bound. A draft: no run has sized it yet.
const BRIDGE: usize = 64 * 1024;

/// Makes the channel's two pipes and the stderr pipe and runs `launch` with the agent's read end, write end and
/// stderr end. jdvd's copies of those three are dropped as soon as it returns, launched or not, so that the agent's
/// exit is end-of-file on jdvd's read ends. Returns jdvd's read end, its write end, its stderr read end and the
/// launch's result; a failed launch drops all three.
fn piped<R, W, T>(
    pipe: impl Fn() -> io::Result<(R, W)>,
    launch: impl FnOnce(&R, &W, &W) -> io::Result<T>,
) -> io::Result<(R, W, R, T)> {
    let (agent_read, write) = pipe()?;
    let (read, agent_write) = pipe()?;
    let (stderr, agent_stderr) = pipe()?;
    let launched = launch(&agent_read, &agent_write, &agent_stderr);
    drop((agent_read, agent_write, agent_stderr));
    Ok((read, write, stderr, launched?))
}

/// Logs the agent's stderr (`agent_log`) on a thread of its own, to its end-of-file, which is the agent's exit.
fn drain(id: &str, stderr: impl Read + Send + 'static) -> io::Result<()> {
    let id = id.to_owned();
    let thread = std::thread::Builder::new().name("jdvd-agent-stderr".into());
    thread.spawn(move || crate::agent_log::drain_blocking(stderr, &id))?;
    Ok(())
}

/// Serves jdvd's two ends: anonymous pipes have no overlapped I/O, so one thread blocks reading `read` and one
/// blocks writing `write`, each bridged to the returned stream by an in-memory pipe of [`BRIDGE`] bytes. The relay
/// frames, validates and bounds what crosses it as it does a socket's bytes (spec/local-channel.md §2). The
/// receiver resolves when `read` ends: at end-of-file, which is the agent's exit, or at an error. Dropping the
/// stream closes `write`, which is end-of-file for the agent.
fn bridge(
    rt: &Handle,
    mut read: impl Read + Send + 'static,
    mut write: impl Write + Send + 'static,
) -> Bridged {
    let (relay, threads) = tokio::io::duplex(BRIDGE);
    let (mut from_relay, mut to_relay) = tokio::io::split(threads);
    let (ended, exited) = oneshot::channel();
    let thread = |name: &str| std::thread::Builder::new().name(name.into());
    let (reading, writing) = (rt.clone(), rt.clone());
    thread("jdvd-agent-read").spawn(move || {
        let mut buf = vec![0; BRIDGE];
        loop {
            match read.read(&mut buf) {
                Ok(0) => break,
                // A relay that has gone refuses the bytes; the read goes on to the agent's exit all the same.
                Ok(n) => _ = reading.block_on(to_relay.write_all(&buf[..n])),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => {
                    log::warn!("the agent's pipe: {e}");
                    break;
                }
            }
        }
        let _ = reading.block_on(to_relay.shutdown());
        let _ = ended.send(());
    })?;
    thread("jdvd-agent-write").spawn(move || {
        let mut buf = vec![0; BRIDGE];
        // Zero bytes: the relay dropped its stream. A failed write: the agent closed its read end.
        while let Ok(n @ 1..) = writing.block_on(from_relay.read(&mut buf)) {
            if write.write_all(&buf[..n]).is_err() {
                break;
            }
        }
    })?;
    Ok((relay, exited))
}

/// `launch_plan`'s plan for the agent at `path` in `session`, with `openh264` as its `--openh264-path` and jdvd's
/// own `--display-mode` as the agent's, when it was given one.
#[cfg(any(windows, test))]
fn agent_plan(
    path: &str,
    pipes: jdv_platform_win::launch_plan::Pipes,
    session: u32,
    vars: Vec<(String, String)>,
    system_dir: &str,
    openh264: &str,
    display_mode: Option<Mode>,
) -> io::Result<jdv_platform_win::launch_plan::Plan> {
    use jdv_platform_win::launch_plan::{self, Host};
    let host = Host {
        vars,
        system_dir: system_dir.to_owned(),
    };
    launch_plan::plan(path, pipes, session, &host, openh264, display_mode).map_err(|e| {
        let why = format!("the launch plan for {path}: {e:?}");
        io::Error::new(io::ErrorKind::InvalidInput, why)
    })
}

/// The launch through jdv-platform-win: `launch_plan`'s plan for the console session of this moment, with
/// `openh264` as its `--openh264-path`, given to its `launch`. The kill is `TerminateProcess`. Only the
/// selftest names a `selftest`, the agent's last argument (spec/local-channel.md §1.2).
#[cfg(windows)]
fn launch(openh264: String, selftest: Option<&'static str>, display_mode: Option<Mode>) -> Launch {
    use jdv_platform_win::console_query::{ConsoleQuery, Win32Console};
    use jdv_platform_win::launch::{self, Launch as _};
    use jdv_platform_win::launch_plan::Pipes;
    use std::os::windows::io::{AsHandle, AsRawHandle};
    Box::new(move |agent_path, read, write, stderr| {
        let invalid = |why: String| io::Error::new(io::ErrorKind::InvalidInput, why);
        let text = |path: &Path| path.to_str().map(str::to_owned);
        let path = text(agent_path).ok_or_else(|| invalid("--agent-path is not Unicode".into()))?;
        let system_dir = text(&launch::system_directory()?)
            .ok_or_else(|| invalid("the system directory is not Unicode".into()))?;
        // The plan copies only its allow-list; a variable that is not Unicode is left out (#1727 item 1).
        let vars = std::env::vars_os().filter_map(|(name, value)| {
            Some((name.into_string().ok()?, value.into_string().ok()?))
        });
        let value = |end: &dyn AsRawHandle| end.as_raw_handle() as usize;
        // With no console session there is nothing to launch into; waiting for one is the supervisor's.
        let session = Win32Console.current().ok_or_else(|| {
            io::Error::new(io::ErrorKind::NotFound, "there is no console session")
        })?;
        let pipes = Pipes {
            read: value(read),
            write: value(write),
            stderr: value(stderr),
        };
        let plan = agent_plan(
            &path,
            pipes,
            session,
            vars.collect(),
            &system_dir,
            &openh264,
            display_mode,
        )?;
        let named = |name| invalid(format!("the selftest name {name}"));
        let plan = match selftest {
            Some(name) => plan.selftest(name).ok_or_else(|| named(name))?,
            None => plan,
        };
        let ends = [read.as_handle(), write.as_handle(), stderr.as_handle()];
        let process = launch::Win32.agent(&plan, ends)?;
        log::info!("the agent runs in console session {session}");
        let process = std::sync::Arc::new(process);
        let kill: Kill = {
            let process = process.clone();
            // It fails for an agent that has ended already, which is as good.
            Box::new(move || drop(launch::kill(&process)))
        };
        // The bound is below INFINITE, so the wait is asked again until the process has ended.
        let wait: Wait = Box::new(move || {
            while launch::wait(&process, Duration::MAX)?.is_none() {}
            Ok(())
        });
        Ok((kill, wait))
    })
}

/// The selftest's launch: the agent at `agent_path` with `--selftest <name>`, through the launch and
/// the pipes every create uses: jdvd's read end and write end, and the agent's kill; its stderr is drained as a
/// create's is. Such an agent serves nothing
/// and holds no key; the selftest calls its kill once its check has ended or been cut. `openh264`
/// is passed on as [`Agents::new`] passes it, for `--selftest codec`. With no `name` it is a real agent,
/// which serves the channel as a client's does and which the selftest drives.
#[cfg(windows)]
pub fn selftest_agent(
    agent_path: &Path,
    name: Option<&'static str>,
    openh264: &Path,
) -> io::Result<(PipeReader, PipeWriter, Kill)> {
    let openh264 = openh264.to_str().unwrap_or_default().to_owned();
    let launch = launch(openh264, name, None);
    let (read, write, stderr, (kill, _)) = piped(io::pipe, |r, w, e| launch(agent_path, r, w, e))?;
    if let Err(e) = drain("selftest", stderr) {
        kill();
        return Err(e);
    }
    Ok((read, write, kill))
}

/// The Windows platform's create step: each create launches one agent into the console session.
pub struct Agents {
    /// Runs the bridge's two in-memory halves; the pipe threads block on it.
    rt: Handle,
    launch: Launch,
}

impl Agents {
    /// `openh264` is jdvd's own `--openh264-path`, which each launch passes on; one that is not Unicode is
    /// passed as empty, which the agent reads as "not present". `display_mode` is jdvd's own `--display-mode`.
    #[cfg(windows)]
    pub fn new(rt: Handle, openh264: &Path, display_mode: Option<Mode>) -> Self {
        let openh264 = openh264.to_str().unwrap_or_default().to_owned();
        Self::with_launch(rt, launch(openh264, None, display_mode))
    }

    fn with_launch(rt: Handle, launch: Launch) -> Self {
        Self { rt, launch }
    }

    /// Launches the agent at `agent_path` for session `id` and serves its channel. An agent's exit is a failure
    /// until the supervisor restarts it.
    pub fn create(&self, id: &str, agent_path: &Path) -> io::Result<Agent> {
        self.start(id, agent_path, |read, write| bridge(&self.rt, read, write))
    }

    /// [`Self::create`] through `bridge`. A failed launch is returned as it is, with nothing bridged or waited on;
    /// after a launch, a failed bridge, wait thread or stderr thread kills the agent.
    fn start(
        &self,
        id: &str,
        agent_path: &Path,
        bridge: impl FnOnce(PipeReader, PipeWriter) -> Bridged,
    ) -> io::Result<Agent> {
        let launch = |r: &_, w: &_, e: &_| (self.launch)(agent_path, r, w, e);
        let (read, write, stderr, (kill, wait)) = piped(io::pipe, launch)?;
        let id = id.to_owned();
        let (ended, process) = oneshot::channel();
        let waiting = |(stream, eof)| {
            let log = id.clone();
            let thread = std::thread::Builder::new().name("jdvd-agent-wait".into());
            thread.spawn(move || match wait() {
                Ok(()) => _ = ended.send(()),
                Err(e) => log::warn!("[{log}] the wait for the agent's process: {e}"),
            })?;
            Ok((stream, eof))
        };
        let draining = |bridged| drain(&id, stderr).map(|()| bridged);
        let (stream, eof) = match bridge(read, write).and_then(waiting).and_then(draining) {
            Ok(bridged) => bridged,
            Err(e) => {
                kill();
                return Err(e);
            }
        };
        let exited = Box::pin(async move {
            // A failed wait reports nothing: the pipe's end-of-file still does.
            let process = async {
                if process.await.is_err() {
                    std::future::pending::<()>().await;
                }
            };
            tokio::select! {
                // The sender goes only with the reader thread, which has then ended all the same.
                _ = eof => log::info!("[{id}] the agent's pipe is at its end: the agent has exited"),
                () = process => log::info!("[{id}] the agent's process has ended"),
            }
            End::Failed
        });
        Ok(Agent {
            stream,
            kill,
            exited,
        })
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use io::ErrorKind::*;
    use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
    use std::sync::{Arc, Mutex};

    fn ms(n: u64) -> Duration {
        Duration::from_millis(n)
    }

    /// The agent's command line holds `--display-mode WxH` when jdvd was given it, and no
    /// `--display-mode` otherwise.
    #[test]
    fn the_agents_command_line_carries_jdvds_display_mode_or_none() {
        let line = |mode| {
            let pipes = jdv_platform_win::launch_plan::Pipes {
                read: 420,
                write: 440,
                stderr: 460,
            };
            let plan = agent_plan(
                "C:\\jdv\\jdv-agent.exe",
                pipes,
                1,
                Vec::new(),
                "C:\\Windows",
                "",
                mode,
            )
            .unwrap();
            String::from_utf16(&plan.command_line).unwrap()
        };
        let given = line(Mode::parse("1920x1080"));
        assert!(given.contains(" --display-mode 1920x1080"), "{given}");
        assert!(!line(None).contains("--display-mode"));
    }

    #[test]
    fn a_refused_bind_is_retried_100_200_400_ms() {
        let in_use = io::Error::from(AddrInUse);
        let mut retry = Retry::foreground();
        let first = [(); 3].map(|()| retry.after(&in_use));
        assert_eq!(first, [Some(ms(100)), Some(ms(200)), Some(ms(400))]);
        // Doubling to 60 s, then 60 s for as long as the port is held.
        let rest: Vec<_> = (0..20).map(|_| retry.after(&in_use).unwrap()).collect();
        assert_eq!(
            rest[..7],
            [800, 1600, 3200, 6400, 12800, 25600, 51200].map(ms)
        );
        assert!(rest[7..].iter().all(|w| *w == ms(60_000)), "{rest:?}");
    }

    #[tokio::test]
    async fn the_port_is_taken_once_it_is_free() {
        let (mut tries, mut told, mut waits) = (0, 0, Vec::new());
        let bind = || {
            tries += 1;
            if tries < 3 {
                Err(AddrInUse.into())
            } else {
                Ok(tries)
            }
        };
        let sleep = |d| {
            waits.push(d);
            std::future::ready(())
        };
        let got = bind_retrying("t", bind, Retry::foreground(), sleep, || told += 1).await;
        assert_eq!(got.unwrap(), 3);
        assert_eq!((waits, told), (vec![ms(100), ms(200)], 2));
    }

    #[tokio::test]
    async fn a_bind_error_other_than_in_use_is_fatal_at_once() {
        for kind in [PermissionDenied, AddrNotAvailable, InvalidInput, Other] {
            assert_eq!(Retry::foreground().after(&kind.into()), None, "{kind:?}");
            assert_eq!(Retry::service().after(&kind.into()), None, "{kind:?}");
            let mut tries = 0;
            let bind = || {
                tries += 1;
                Err::<(), _>(kind.into())
            };
            let sleep = |_| -> std::future::Ready<()> { panic!("waited after {kind:?}") };
            let retrying = || panic!("retried {kind:?}");
            let got = bind_retrying("t", bind, Retry::foreground(), sleep, retrying).await;
            assert_eq!((got.unwrap_err().kind(), tries), (kind, 1));
        }
    }

    #[cfg(windows)]
    fn held() -> (std::net::TcpListener, std::net::SocketAddr) {
        let held = bind_exclusive("127.0.0.1:0".parse().unwrap()).expect("a free port");
        let addr = held.local_addr().unwrap();
        (held, addr)
    }

    #[cfg(windows)]
    #[test]
    fn a_second_bind_of_the_port_is_refused() {
        let (_held, addr) = held();
        // As the address in use that the retry waits out.
        let second = bind_exclusive(addr).unwrap_err();
        assert_eq!(second.kind(), AddrInUse, "{second}");
        assert!(std::net::TcpListener::bind(addr).is_err());
    }

    #[cfg(windows)]
    #[test]
    fn a_socket_with_reuseaddr_cannot_take_the_port() {
        use socket2::{Domain, Socket, Type};
        let (_held, addr) = held();
        let other = Socket::new(Domain::IPV4, Type::STREAM, None).unwrap();
        other.set_reuse_address(true).unwrap();
        assert!(other.bind(&addr.into()).is_err());
    }

    type Open = Arc<Mutex<Vec<&'static str>>>;

    /// A pipe end for `piped`'s tests: its name is in `Open` until it is dropped.
    struct FakeEnd(&'static str, Open);

    impl Drop for FakeEnd {
        fn drop(&mut self) {
            self.1.lock().unwrap().retain(|name| *name != self.0);
        }
    }

    /// The channel's two pipes and the stderr pipe as `piped` makes them, each a read end with its write end.
    fn fake_pipes(open: &Open) -> impl Fn() -> io::Result<(FakeEnd, FakeEnd)> {
        let pipes = [
            ("jdvd stderr", "agent stderr"),
            ("jdvd read", "agent write"),
            ("agent read", "jdvd write"),
        ];
        let pipes = Mutex::new(pipes.to_vec());
        move || {
            let (read, write) = pipes.lock().unwrap().pop().expect("three pipes only");
            open.lock().unwrap().extend([read, write]);
            Ok((FakeEnd(read, open.clone()), FakeEnd(write, open.clone())))
        }
    }

    #[test]
    fn the_agents_ends_are_dropped_after_the_launch() {
        let open = Open::default();
        let launch = |read: &FakeEnd, write: &FakeEnd, stderr: &FakeEnd| {
            let ends = (read.0, write.0, stderr.0);
            assert_eq!(ends, ("agent read", "agent write", "agent stderr"));
            Ok(open.lock().unwrap().len())
        };
        let (read, write, stderr, during) = piped(fake_pipes(&open), launch).unwrap();
        // All six are open inside the launch, where the child inherits the agent's three; then only jdvd's are.
        assert_eq!(during, 6);
        let jdvds = ["jdvd write", "jdvd read", "jdvd stderr"];
        assert_eq!(*open.lock().unwrap(), jdvds);
        assert_eq!((read.0, write.0, stderr.0), (jdvds[1], jdvds[0], jdvds[2]));
    }

    #[test]
    fn a_failed_launch_closes_all_six_ends() {
        let open = Open::default();
        let refused = |_: &FakeEnd, _: &FakeEnd, _: &FakeEnd| Err::<(), _>(PermissionDenied.into());
        let failed = piped(fake_pipes(&open), refused).err().map(|e| e.kind());
        assert_eq!(failed, Some(PermissionDenied));
        assert_eq!(*open.lock().unwrap(), [""; 0]);
    }

    const WAIT: Duration = Duration::from_secs(5);

    /// A launch fake that counts its calls and its kills; its process ends at the kill, as `TerminateProcess` ends
    /// it, and its wait counts when it returns.
    fn counted(
        calls: &Arc<AtomicUsize>,
        kills: &Arc<AtomicUsize>,
        waits: &Arc<AtomicUsize>,
    ) -> (Kill, Wait) {
        calls.fetch_add(1, SeqCst);
        let (killed, waited) = (kills.clone(), waits.clone());
        let (gone, process) = std::sync::mpsc::channel::<()>();
        let kill: Kill = Box::new(move || {
            killed.fetch_add(1, SeqCst);
            drop(gone);
        });
        let wait: Wait = Box::new(move || {
            let _ = process.recv();
            waited.fetch_add(1, SeqCst);
            Ok(())
        });
        (kill, wait)
    }

    /// A create whose launch fake "starts" an agent that holds clones of its three ends, as a child holds the
    /// handles it inherited, and counts its kills. Returns the agent's ends, its stderr last: dropping its read
    /// and write ends is its exit.
    fn launched() -> (Agent, PipeReader, PipeWriter, PipeWriter, Arc<AtomicUsize>) {
        let (agent, kills) = (Arc::new(Mutex::new(None)), Arc::new(AtomicUsize::new(0)));
        let (inherited, killed) = (agent.clone(), kills.clone());
        let calls = Arc::new(AtomicUsize::new(0));
        let launch: Launch = Box::new(move |path, read, write, stderr| {
            assert_eq!(path, Path::new(r"C:\jdv\jdv-agent.exe"));
            let ends = (read.try_clone()?, write.try_clone()?, stderr.try_clone()?);
            *inherited.lock().unwrap() = Some(ends);
            Ok(counted(&calls, &killed, &Arc::default()))
        });
        let agents = Agents::with_launch(Handle::current(), launch);
        let created = agents.create("s1", Path::new(r"C:\jdv\jdv-agent.exe"));
        let (read, write, stderr) = agent.lock().unwrap().take().expect("launched");
        (created.unwrap(), read, write, stderr, kills)
    }

    /// The agent's stderr is read for its whole life: far more than a pipe holds is written without blocking, as
    /// jdvd drains it.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_agents_stderr_is_drained() {
        let (_jdvd, _read, _write, mut stderr, _) = launched();
        let line = [&[b'x'; 1023][..], b"\n"].concat();
        let (wrote, done) = std::sync::mpsc::channel();
        // A thread of its own, which an undrained pipe would leave blocked without holding the test up.
        std::thread::spawn(move || wrote.send((0..1024).try_for_each(|_| stderr.write_all(&line))));
        done.recv_timeout(WAIT).expect("drained").unwrap();
    }

    /// The process's end is the agent's exit too, while its pipe ends are still held open.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_process_end_is_reported_as_the_agents_exit() {
        let (mut jdvd, _read, _write, _stderr, kills) = launched();
        let running = tokio::time::timeout(Duration::from_millis(100), &mut jdvd.exited).await;
        assert!(running.is_err(), "no exit while the process runs");
        (jdvd.kill)();
        let exited = tokio::time::timeout(WAIT, &mut jdvd.exited).await;
        assert_eq!(exited.ok(), Some(End::Failed));
        assert_eq!(kills.load(SeqCst), 1);
    }

    /// The counts of a create through `bridge`: (launches, kills, waits that returned), and its result's error kind.
    fn create_through(
        launch: impl Fn(&Arc<AtomicUsize>, &Arc<AtomicUsize>) -> io::Result<(Kill, Wait)>
        + Send
        + Sync
        + 'static,
        bridge: impl FnOnce(PipeReader, PipeWriter) -> Bridged,
    ) -> ([usize; 3], Option<io::ErrorKind>) {
        let counts: [Arc<AtomicUsize>; 3] = Default::default();
        let [calls, kills, waits] = counts.clone();
        let launch: Launch = Box::new(move |_, _, _, _| {
            calls.fetch_add(1, SeqCst);
            launch(&kills, &waits)
        });
        let agents = Agents::with_launch(Handle::current(), launch);
        let created = agents.start("s1", Path::new(r"C:\jdv\jdv-agent.exe"), bridge);
        let err = created.err().map(|e| e.kind());
        (counts.map(|n| n.load(SeqCst)), err)
    }

    #[tokio::test(start_paused = true)]
    async fn a_failed_launch_returns_its_error_and_runs_nothing() {
        let bridged = Arc::new(AtomicUsize::new(0));
        let b = bridged.clone();
        let refused = |_: &Arc<AtomicUsize>, _: &Arc<AtomicUsize>| Err(PermissionDenied.into());
        let bridge = move |_, _| {
            b.fetch_add(1, SeqCst);
            Err(io::Error::from(Other))
        };
        let (counts, err) = create_through(refused, bridge);
        assert_eq!((counts, err), ([1, 0, 0], Some(PermissionDenied)));
        assert_eq!(bridged.load(SeqCst), 0, "nothing bridged");
    }

    #[tokio::test(start_paused = true)]
    async fn a_failed_bridge_kills_the_launched_agent() {
        let calls = Arc::new(AtomicUsize::new(0));
        let launch = move |kills: &Arc<AtomicUsize>, waits: &Arc<AtomicUsize>| {
            Ok(counted(&calls, kills, waits))
        };
        let (counts, err) = create_through(launch, |_, _| Err(io::Error::from(OutOfMemory)));
        // Killed, and no thread waits on the process: its wait was dropped without a call.
        assert_eq!((counts, err), ([1, 1, 0], Some(OutOfMemory)));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn eof_is_reported_as_the_agents_exit() {
        let (mut jdvd, mut read, mut write, _stderr, kills) = launched();
        let mut got = [0; 5];
        // Both directions cross the two threads.
        write.write_all(b"ready").unwrap();
        jdvd.stream.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"ready");
        jdvd.stream.write_all(b"start").await.unwrap();
        read.read_exact(&mut got).unwrap();
        assert_eq!(&got, b"start");
        let running = tokio::time::timeout(Duration::from_millis(100), &mut jdvd.exited).await;
        assert!(running.is_err(), "no exit while the agent holds its ends");
        // The agent exits. jdvd holds no copy of its write end, so jdvd's read end is at end-of-file.
        drop((read, write));
        let exited = tokio::time::timeout(WAIT, &mut jdvd.exited).await;
        assert_eq!(exited.ok(), Some(End::Failed));
        assert_eq!(
            jdvd.stream.read(&mut got).await.unwrap(),
            0,
            "the relay too"
        );
        // The kill is the launch's, and no create calls it.
        assert_eq!(kills.load(SeqCst), 0);
        (jdvd.kill)();
        assert_eq!(kills.load(SeqCst), 1);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn dropping_the_relays_stream_is_end_of_file_for_the_agent() {
        let (jdvd, mut read, _write, _stderr, _) = launched();
        drop(jdvd.stream);
        // The writer thread closes jdvd's write end, the only one, so the agent's read ends.
        let eof = tokio::task::spawn_blocking(move || read.read(&mut [0; 1]));
        let eof = tokio::time::timeout(WAIT, eof).await.expect("end-of-file");
        assert_eq!(eof.unwrap().unwrap(), 0);
    }

    // The console session's selection and the liveness signal.
    use crate::agent_relay::tests as relay;
    use crate::auth::Revoker;
    use crate::liveness::{AlivePacer, Liveness, TYPE_CLOCK};
    use crate::sessions::{Attached, CONSOLE, Created, Gone, Platform, Registry, SelectError};
    use crate::tokens::WinAccount;
    use jdv_platform_win::membership::Recheck;
    use jdv_proto::control::{Clock, Control, Role, SessionKind, SessionSelect};
    use jdv_transport::Transport;
    use std::net::IpAddr;
    use tokio::time::{Instant, timeout};

    /// A Windows host's platform: each create is an agent launch whose end already holds `ready` and
    /// `layout_report`. The agent's end is kept, so the channel stays open. An attach's re-check of the account
    /// is `recheck`'s, if set, and passes otherwise.
    #[derive(Default)]
    pub(crate) struct Host {
        launches: AtomicUsize,
        agents: Mutex<Vec<Box<dyn Send>>>,
        recheck: Option<Box<Check>>,
    }

    type Check = dyn Fn(Option<WinAccount>) -> Recheck + Send + Sync;

    fn uid(user: &str) -> u32 {
        if user == "alice" { 1000 } else { 1001 }
    }

    fn startup() -> Vec<u8> {
        [relay::ready(1), relay::report()].concat()
    }

    /// The agent channel's two ends: jdvd's, which a create hands back, and the agent's.
    #[cfg(unix)]
    fn agent_ends() -> io::Result<(crate::platform::AgentEnd, Box<dyn Send>)> {
        let (jdvd, mut agent) = std::os::unix::net::UnixStream::pair()?;
        agent.write_all(&startup())?;
        Ok((jdvd, Box::new(agent)))
    }

    #[cfg(windows)]
    fn agent_ends() -> io::Result<(crate::platform::AgentEnd, Box<dyn Send>)> {
        let (jdvd, mut agent) = tokio::io::duplex(1 << 16);
        // A create runs on a blocking thread, outside the runtime's tasks.
        Handle::current().block_on(agent.write_all(&startup()))?;
        Ok((jdvd, Box::new(agent)))
    }

    impl Platform for Arc<Host> {
        fn account(&self, user: &str) -> io::Result<(String, u32)> {
            Ok((user.to_owned(), uid(user)))
        }

        fn create(&self, _: &str, _: u32, _: &str, _: &Path, _: IpAddr) -> io::Result<Created> {
            self.launches.fetch_add(1, SeqCst);
            let (agent, end) = agent_ends()?;
            self.agents.lock().unwrap().push(end);
            Ok(Created {
                agent,
                kill: Box::new(|| {}),
                exited: Box::pin(std::future::pending()),
            })
        }

        fn console(&self) -> bool {
            true
        }

        fn recheck(&self, win: Option<WinAccount>) -> Recheck {
            self.recheck.as_ref().map_or(Recheck::Ok, |f| f(win))
        }
    }

    fn host() -> (Arc<Registry<Arc<Host>>>, Arc<Host>) {
        host_with(None)
    }

    /// [`host`], whose attaches re-check the account with `recheck`.
    pub(crate) fn host_with(recheck: Option<Box<Check>>) -> (Arc<Registry<Arc<Host>>>, Arc<Host>) {
        let host = Arc::new(Host {
            recheck,
            ..Host::default()
        });
        let r = Registry::new(host.clone(), r"C:\jdv\jdv-agent.exe".into());
        (Arc::new(r), host)
    }

    /// `user`'s `session_select` of `kind` and `session`, with a live token of its own.
    async fn select(
        r: &Arc<Registry<Arc<Host>>>,
        user: &str,
        kind: Option<SessionKind>,
        session: Option<&str>,
    ) -> Result<Attached, SelectError> {
        let tokens = Arc::new(Mutex::new(crate::tokens::Tokens::default()));
        let now = std::time::Instant::now();
        let token = crate::login::lock(&tokens).issue(user, uid(user), now);
        let revoker = Revoker::new(tokens, &token.unwrap());
        let session = session.map(str::to_owned);
        let req = SessionSelect {
            role: Role::Owner,
            kind,
            session,
        };
        let peer = IpAddr::from([192, 0, 2, 1]);
        r.select_as(user, uid(user), peer, &req, revoker).await
    }

    #[tokio::test]
    async fn select_without_a_key_attaches_the_console_session() {
        let (r, host) = host();
        let a = select(&r, "alice", None, None).await.unwrap();
        let row = jdv_proto::ctl::SessionInfo {
            id: CONSOLE.into(),
            user: CONSOLE.into(),
            kind: "console".into(),
            attached: true,
        };
        assert_eq!(r.list(), [row]);
        // Again, by its kind and by its id: the same session, whose agent was launched once.
        let b = select(&r, "alice", Some(SessionKind::Console), None).await;
        let c = select(&r, "alice", None, Some(CONSOLE)).await;
        for other in [b.unwrap(), c.unwrap()] {
            assert!(Arc::ptr_eq(&a.channel, &other.channel));
        }
        assert_eq!((r.count(), host.launches.load(SeqCst)), (1, 1));
    }

    #[tokio::test]
    async fn a_second_user_attaching_supersedes_the_first() {
        let (r, host) = host();
        let mut alice = select(&r, "alice", None, None).await.unwrap();
        // The session has no owner, so bob's attach is to it and supersedes alice's.
        let mut bob = select(&r, "bob", None, None).await.unwrap();
        assert!(matches!(alice.superseded.try_recv(), Ok(Gone::Superseded)));
        assert!(Arc::ptr_eq(&alice.channel, &bob.channel));
        // And no binding to whoever came first: alice's new connection supersedes bob's.
        let again = select(&r, "alice", None, None).await.unwrap();
        assert!(matches!(bob.superseded.try_recv(), Ok(Gone::Superseded)));
        assert!(Arc::ptr_eq(&again.channel, &bob.channel));
        assert_eq!((r.count(), host.launches.load(SeqCst)), (1, 1));
    }

    /// A console host's select re-checks the account by the token's record, in the name lookup's
    /// place; `Revoke` is the answer that revokes the token, `Error` the one that keeps it.
    #[tokio::test]
    async fn a_console_select_is_rechecked_with_the_tokens_record() {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let answer = Arc::new(Mutex::new(Recheck::Ok));
        let (s, a) = (seen.clone(), answer.clone());
        let check = move |win| {
            s.lock().unwrap().push(win);
            *a.lock().unwrap()
        };
        let (r, host) = host_with(Some(Box::new(check)));
        let tokens = Arc::new(Mutex::new(crate::tokens::Tokens::default()));
        let win = WinAccount {
            sid: vec![1, 0, 0, 0, 0, 0, 0, 5],
            local: Some(true),
        };
        let now = std::time::Instant::now;
        let select = async |win: Option<WinAccount>| {
            let token = crate::login::lock(&tokens).issue_for("alice", 1000, win, now());
            let revoker = Revoker::new(tokens.clone(), &token.unwrap());
            let peer = IpAddr::from([192, 0, 2, 1]);
            let req = crate::sessions::tests::own();
            r.select_as("alice", 1000, peer, &req, revoker).await.err()
        };
        let answers = [
            (Recheck::Revoke, Some(SelectError::AccountChanged)),
            (Recheck::Error, Some(SelectError::Unavailable)),
            (Recheck::Skip, None),
            (Recheck::Ok, None),
        ];
        for (given, want) in answers {
            *answer.lock().unwrap() = given;
            assert_eq!(select(Some(win.clone())).await, want, "{given:?}");
        }
        assert_eq!(select(None).await, None, "a token with no record");
        assert_eq!(
            *seen.lock().unwrap(),
            [vec![Some(win); 4], vec![None]].concat()
        );
        // A dead token is not re-checked.
        let token = crate::login::lock(&tokens).issue_for("alice", 1000, None, now());
        let revoker = Revoker::new(tokens.clone(), &token.unwrap());
        revoker.revoke();
        let peer = IpAddr::from([192, 0, 2, 1]);
        let dead = r.select_as("alice", 1000, peer, &crate::sessions::tests::own(), revoker);
        assert_eq!(dead.await.err(), Some(SelectError::TokenDead));
        assert_eq!(seen.lock().unwrap().len(), 5);
        assert_eq!(host.launches.load(SeqCst), 1);
    }

    #[tokio::test]
    async fn an_unknown_session_key_is_refused() {
        let (r, host) = host();
        let unknown = ["s1", "Console", "console ", ""];
        for key in unknown {
            let got = select(&r, "alice", None, Some(key)).await.err();
            assert_eq!(got, Some(SelectError::Forbidden), "{key:?}");
        }
        // A refusal launches nothing; with the console session attached, the same keys are still refused.
        assert_eq!(host.launches.load(SeqCst), 0);
        let _a = select(&r, "alice", None, None).await.unwrap();
        for key in unknown {
            let got = select(&r, "bob", None, Some(key)).await.err();
            assert_eq!(got, Some(SelectError::Forbidden), "{key:?}");
        }
        // There is no virtual session on a Windows host.
        let virt = select(&r, "bob", Some(SessionKind::Virtual), None)
            .await
            .err();
        assert_eq!(virt, Some(SelectError::Unsupported));
        assert_eq!((r.count(), host.launches.load(SeqCst)), (1, 1));
    }

    /// The `client_alive`s the agent has been sent, other messages skipped.
    async fn client_alives(agent: &mut tokio::io::DuplexStream) -> usize {
        let mut n = 0;
        while let Ok((ty, body)) = timeout(ms(10), relay::read_msg(agent)).await {
            if ty == crate::agent_relay::CLIENT_ALIVE {
                assert!(body.is_empty());
                n += 1;
            }
        }
        n
    }

    #[tokio::test(start_paused = true)]
    async fn one_client_alive_per_clock_echo() {
        // A Windows host's channel, then a Linux host's, which sends none.
        for (windows, want) in [(true, 5), (false, 0)] {
            let (ch, mut agent) = relay::started().await;
            let (mut server, mut client) = relay::authed_pair().await;
            let mut ch = ch.with_client_alive(windows);
            let relaying = tokio::spawn(async move {
                let mut live = Liveness::new(Instant::now());
                let _ = ch.attach(&mut server, &mut live).await;
            });
            let mut clocks = 0;
            // Five `clock`s, a second apart, each echoed twice at once: the second echo is within the second.
            while clocks < 6 {
                let m = client.recv().await.unwrap().unwrap();
                if m.header.message_type != TYPE_CLOCK {
                    continue;
                }
                clocks += 1;
                // The sixth only shows that the relay has read every echo before it.
                if clocks < 6 {
                    let c = Clock::decode(&m.body).unwrap();
                    relay::answer(&client, &c, 0);
                    relay::answer(&client, &c, 0);
                }
            }
            assert_eq!(client_alives(&mut agent).await, want, "windows: {windows}");
            relaying.abort();
        }
    }

    #[test]
    fn no_client_alive_without_an_agent() {
        let (mut alive, t0) = (AlivePacer::default(), Instant::now());
        assert!(!alive.on_echo(t0, false));
        assert!(!alive.on_echo(t0 + ms(1000), false));
        // An agent runs again: its first echo is sent at once, then at most one a second.
        assert!(alive.on_echo(t0 + ms(1500), true));
        assert!(!alive.on_echo(t0 + ms(2499), true));
        assert!(alive.on_echo(t0 + ms(2500), true));
        assert!(!alive.on_echo(t0 + ms(4000), false));
    }

    /// The spawner's name, spelt so that this file doesn't name it.
    const SPAWNER: &str = concat!("Comm", "and");

    /// The first line of `src`'s product code (what comes before its test module, comments apart) that names the
    /// process spawner, by any path or import: std's or tokio's.
    fn names_the_spawner(src: &str) -> Option<&str> {
        let product = src.split("mod tests {").next().unwrap_or(src);
        let ident = |c: char| c.is_alphanumeric() || c == '_';
        product.lines().find(|line| {
            let code = line.split("//").next().unwrap_or("");
            code.split(|c| !ident(c)).any(|word| word == SPAWNER)
        })
    }

    /// The files of the modules `root` declares for Unix alone, by their paths under src/: a `mod` line under a `cfg`
    /// line that names `unix`. `dir` is the folder of `root`'s modules, with its `/`: empty for main.rs.
    fn unix_only(root: &str, dir: &str) -> Vec<String> {
        let lines: Vec<&str> = root.lines().collect();
        let unix = |cfg: &str| cfg.starts_with("#[cfg(") && cfg.contains("unix");
        let file = |pair: &[&str]| {
            let line = pair[1].strip_prefix("pub(crate) ").unwrap_or(pair[1]);
            let name = line.strip_prefix("mod ")?.strip_suffix(';')?;
            unix(pair[0]).then(|| format!("{dir}{name}.rs"))
        };
        lines.windows(2).filter_map(file).collect()
    }

    /// On Windows jdvd starts no process but the agent, and that through jdv-platform-win's launch
    /// with its handle list. A spawn of std's or tokio's would let the child inherit every inheritable handle.
    #[test]
    fn jdvd_names_no_process_command_on_windows() {
        let named = |src: &str| names_the_spawner(&src.replace("SPAWN", SPAWNER)).is_some();
        assert!(named("fn f() { tokio::process::SPAWN::new(\"x\"); }"));
        assert!(named(
            "use std::process::{Child, SPAWN};\n#[cfg(test)]\nmod tests {}"
        ));
        assert!(!named(
            "fn f() {} // SPAWN\n#[cfg(test)]\nmod tests { use std::process::SPAWN; }"
        ));
        let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let read = |file: &str| std::fs::read_to_string(src.join(file)).unwrap();
        let mut unix = unix_only(&read("main.rs"), "");
        unix.extend(unix_only(&read("linux.rs"), "linux/"));
        let known = [
            "control_socket.rs",
            "no_sign_in_relay.rs",
            "no_sign_in_server.rs",
            "linux/platform.rs",
        ];
        assert_eq!(unix, known, "a new Unix-only module is added here");
        let mut found = Vec::new();
        // Every source file, subfolders included, by its path under src/ with `/` between the parts.
        let mut dirs = vec![src.clone()];
        let mut files = Vec::new();
        while let Some(dir) = dirs.pop() {
            for entry in std::fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    dirs.push(path);
                } else {
                    files.push(path);
                }
            }
        }
        for path in files {
            let parts = path.strip_prefix(&src).unwrap().components();
            let name = parts
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join("/");
            // A `tests.rs` is a module's test module, moved out of its file.
            if name.ends_with(".rs") && !name.ends_with("/tests.rs") && !unix.contains(&name) {
                let src = std::fs::read_to_string(&path).unwrap();
                found.extend(names_the_spawner(&src).map(|line| format!("{name}: {line}")));
            }
        }
        assert!(found.is_empty(), "built on Windows:\n{}", found.join("\n"));
    }
}
