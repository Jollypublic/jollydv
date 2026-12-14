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
//! it, and its agent gets `client_alive` for the client's `clock_sync` echoes. Both are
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
        let process = launch::Win32Launch.agent(&plan, ends)?;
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
pub(crate) mod tests;
