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
    let launch =
        move |kills: &Arc<AtomicUsize>, waits: &Arc<AtomicUsize>| Ok(counted(&calls, kills, waits));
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
use crate::liveness::{AlivePacer, Liveness};
use crate::sessions::{Attached, CONSOLE, Created, Gone, Platform, Registry, SelectError};
use crate::tokens::WinAccount;
use jdv_platform_win::membership::Recheck;
use jdv_proto::control::{ClockSync, Control, Role, SessionKind, SessionSelect};
use jdv_proto::local_channel;
use jdv_proto::message_type;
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
    let token = crate::sign_in::lock(&tokens).issue(user, uid(user), now);
    let revoker = Revoker::new(tokens, &token.unwrap());
    let session = session.map(str::to_owned);
    let req = SessionSelect {
        role: Role::Owner,
        kind,
        session_id: session,
    };
    let peer = IpAddr::from([192, 0, 2, 1]);
    r.select_as(user, uid(user), peer, &req, revoker).await
}

#[tokio::test]
async fn select_without_a_key_attaches_the_console_session() {
    let (r, host) = host();
    let a = select(&r, "alice", None, None).await.unwrap();
    let row = jdv_proto::control_socket::SessionInfo {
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
        let token = crate::sign_in::lock(&tokens).issue_for("alice", 1000, win, now());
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
    let token = crate::sign_in::lock(&tokens).issue_for("alice", 1000, None, now());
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
        if ty == local_channel::message_type::CLIENT_ALIVE {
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
        // Five `clock_sync`s, a second apart, each echoed twice at once: the second echo is within the second.
        while clocks < 6 {
            let m = client.recv().await.unwrap().unwrap();
            if m.header.message_type != message_type::CLOCK_SYNC {
                continue;
            }
            clocks += 1;
            // The sixth only shows that the relay has read every echo before it.
            if clocks < 6 {
                let c = ClockSync::decode(&m.body).unwrap();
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
