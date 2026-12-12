//! The Linux `Platform` adapter: what jdvd's registry runs for each create, on the blocking thread
//! the registry gives it. The account's lookup, the session files, and the session's worker, which
//! opens the login session and runs the session's programs in it.

use std::io;
use std::net::IpAddr;
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};
use std::thread::JoinHandle;

use jdv_platform_linux::session::AgentIo;
use jdv_platform_linux::session_files::SessionFiles;
use jdv_platform_linux::spawn::SpawnSpec;
use jdv_platform_linux::worker_client::{self, End as WorkerEnd, WorkerClient, WorkerSpec};
use tokio::net::unix::pipe::Receiver;
use tokio::runtime::Handle;
use tokio::sync::oneshot;

use crate::agent_log;
use crate::sessions::{Created, End, Exited, Platform};

pub use jdv_platform_linux::pam::Pam;

/// jdvd's end of a session's local channel, as a create hands it back.
pub type AgentEnd = std::os::unix::net::UnixStream;

/// The agent's end as the async socket the agent channel runs on.
pub fn agent_stream(agent: AgentEnd) -> io::Result<tokio::net::UnixStream> {
    agent
        .set_nonblocking(true)
        .and_then(|()| tokio::net::UnixStream::from_std(agent))
}

/// A name's passwd entry, its own name and uid, through jdv-platform-linux's `getpwnam_r` lookup,
/// as the session launch resolves it.
pub fn account_of(name: &str) -> io::Result<(String, u32)> {
    SpawnSpec::for_user(name).map(|s| (s.user, s.uid))
}

type Step<T> = Box<dyn FnOnce() -> T + Send + Sync>;

/// What a launch leaves running. Dropped, the worker stops before the files go (field order).
pub struct Launched {
    /// `WorkerClient::stop`, which sweeps the logind session.
    stop: Step<io::Result<()>>,
    /// The session files' removal.
    remove: Step<io::Result<()>>,
    /// `WorkerStatus::ended`: blocks for the worker's end.
    ended: Step<WorkerEnd>,
    io: AgentIo,
}

/// The worker's spec to a running session; tests replace it.
type Launch = Box<dyn Fn(&WorkerSpec) -> io::Result<Launched> + Send + Sync>;

/// The kill hooks' teardown threads that may still be running.
static TEARDOWNS: Mutex<Vec<JoinHandle<()>>> = Mutex::new(Vec::new());

/// Waits for every teardown a kill hook started, so jdvd's exit cuts none short (#590).
pub fn join_teardowns() {
    let running = std::mem::take(&mut *TEARDOWNS.lock().unwrap_or_else(PoisonError::into_inner));
    for t in running {
        let _ = t.join();
    }
}

/// The files, then the worker; a failure drops (and so removes) the files. A name whose entry has
/// another uid than the token's by now makes nothing.
fn launch(spec: &WorkerSpec) -> io::Result<Launched> {
    let user = SpawnSpec::for_user(&spec.user)?;
    if user.uid != spec.uid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("{} is uid {} now, not {}", spec.user, user.uid, spec.uid),
        ));
    }
    let files = SessionFiles::create(&spec.session_id, (user.uid, user.gid))?;
    let (client, status, io) = WorkerClient::spawn(spec)?;
    Ok(Launched {
        stop: Box::new(move || client.stop()),
        remove: Box::new(move || files.remove()),
        ended: Box::new(move || status.ended()),
        io,
    })
}

pub struct LinuxPlatform {
    rt: Handle,
    layout: String,
    worker: PathBuf,
    allow_root: bool,
    launch: Launch,
    /// The allow-list, as the sign-in's (`crate::login::allow_list`).
    allowed: crate::login::Allowed,
    /// Random per jdvd process: the registry's ids restart at `s1` after a restart, while a session
    /// killed with jdvd (`systemctl stop`, a crash) leaves `/run/jdv/<id>`, which `SessionFiles` creates
    /// with `O_EXCL`; so `/run/jdv/s1` made every first create after a restart fail (seen on a real host).
    boot: String,
}

impl LinuxPlatform {
    /// `rt` is the runtime that reads each agent's stderr; the creates run off it. `worker` is the
    /// session worker's path, and `allow_root` passes it `--allow-root`. `allowed` is the allow-list.
    pub fn new(
        rt: Handle,
        layout: String,
        worker: PathBuf,
        allow_root: bool,
        allowed: crate::login::Allowed,
    ) -> Self {
        let mut p = Self::with_launch(rt, layout, Box::new(launch));
        (p.worker, p.allow_root, p.allowed) = (worker, allow_root, allowed);
        p
    }

    /// With no worker path and no `--allow-root`.
    fn with_launch(rt: Handle, layout: String, launch: Launch) -> Self {
        let mut b = [0u8; 4];
        // A failed draw only loses uniqueness across restarts, never safety: `SessionFiles` still
        // refuses an existing dir.
        if let Err(e) = getrandom::fill(&mut b) {
            log::warn!("session names not unique across restarts: random tag unavailable: {e}");
        }
        let boot = b.iter().map(|x| format!("{x:02x}")).collect();
        Self {
            rt,
            layout,
            worker: PathBuf::new(),
            allow_root: false,
            launch,
            allowed: std::sync::Arc::new(|_, _| Ok(true)),
            boot,
        }
    }

    /// The session's name on disk and the worker's `--session`: `<id>-<boot>`, within `SessionFiles`'
    /// `[A-Za-z0-9_-]{1,64}`.
    fn disk_id(&self, id: &str) -> String {
        format!("{id}-{}", self.boot)
    }
}

impl Platform for LinuxPlatform {
    fn account(&self, user: &str) -> io::Result<(String, u32)> {
        account_of(user)
    }

    fn allowed(&self, user: &str, uid: u32) -> io::Result<bool> {
        (self.allowed)(user, uid)
    }

    fn create(
        &self,
        user: &str,
        uid: u32,
        id: &str,
        agent_path: &Path,
        rhost: IpAddr,
    ) -> io::Result<Created> {
        // The allow-list again, as at the attach: a refused account, or a failed lookup, launches nothing.
        if uid != 0 && !(self.allowed)(user, uid).unwrap_or(false) {
            let (from, name) = (rhost.to_canonical(), crate::login::user_field(user));
            log::warn!(target: crate::login::AUDIT,
                "launch refused from={from} reason=group uid={uid} user={name}");
            let why = format!("{user} is not allowed to sign in (group or uid)");
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, why));
        }
        let spec = WorkerSpec {
            path: self.worker.clone(),
            session_id: self.disk_id(id),
            user: user.to_owned(),
            uid,
            rhost,
            agent_path: agent_path.to_owned(),
            xkb_layout: self.layout.clone(),
            allow_root: self.allow_root,
            open_timeout: worker_client::OPEN_TIMEOUT,
            stop_timeout: worker_client::STOP_TIMEOUT,
        };
        let l = (self.launch)(&spec)?;
        // Fails closed (#572 item 1): a session whose end can't be watched isn't handed out. On an
        // error, `l`'s other fields drop in order: the worker stops, then the files go.
        let exited = exits(&self.rt, id, OwnedFd::from(l.io.stderr), l.ended)?;
        let (stop, remove) = (l.stop, l.remove);
        let sid = id.to_owned();
        // `fail` calls this from the runtime, so the teardown gets a thread of its own.
        let kill = move || {
            let t = std::thread::spawn(move || {
                if let Err(e) = stop() {
                    log::warn!("[{sid}] session worker: {e}");
                }
                if let Err(e) = remove() {
                    log::warn!("[{sid}] session files: {e}");
                }
            });
            let mut running = TEARDOWNS.lock().unwrap_or_else(PoisonError::into_inner);
            running.retain(|t| !t.is_finished());
            running.push(t);
        };
        Ok(Created {
            agent: l.io.channel,
            kill: Box::new(kill),
            exited,
        })
    }
}

/// `desktop` (a logout) and `signal` (logind's terminate, a shutdown) are final; the rest failures.
fn end_of(e: WorkerEnd) -> End {
    match e {
        WorkerEnd::Desktop | WorkerEnd::Signal => End::Final,
        WorkerEnd::Xorg | WorkerEnd::Agent | WorkerEnd::Stop | WorkerEnd::Error => End::Failed,
    }
}

/// Resolves as soon as the worker's status pipe gives its line or closes (`ended`, on a thread of its
/// own), so the registry's 2 s wait after an agent EOF sees it. A session must not outlive its Xorg (#572
/// item 1): the worker reports `ended xorg` then, replacing a pidfd watch on Xorg. The agent's stderr is
/// drained for the logs only. An error fails the create.
fn exits(rt: &Handle, id: &str, stderr: OwnedFd, ended: Step<WorkerEnd>) -> io::Result<Exited> {
    let (tx, rx) = oneshot::channel();
    let status = std::thread::Builder::new().name("jdvd-worker-status".into());
    status.spawn(move || {
        let _ = tx.send(ended());
    })?;
    let sid = id.to_owned();
    rt.spawn(async move {
        match Receiver::from_owned_fd(stderr) {
            Ok(rx) => agent_log::drain(rx, &sid).await,
            Err(e) => log::warn!("[{sid}] agent stderr: {e}"),
        }
    });
    let sid = id.to_owned();
    Ok(Box::pin(async move {
        let end = rx.await.unwrap_or(WorkerEnd::Error);
        log::info!("[{sid}] session worker ended: {end:?}");
        end_of(end)
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsString;
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex};

    fn rt() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap()
    }

    fn platform(rt: &tokio::runtime::Runtime, allow_root: bool, launch: Launch) -> LinuxPlatform {
        let mut p = LinuxPlatform::with_launch(rt.handle().clone(), "de".into(), launch);
        (p.worker, p.allow_root) = ("/opt/w".into(), allow_root);
        p
    }

    fn create(p: &LinuxPlatform) -> io::Result<Created> {
        p.create(
            "alice",
            1000,
            "s1",
            "/opt/agent".as_ref(),
            [192, 0, 2, 1].into(),
        )
    }

    /// The worker gets the user, the on-disk id, the create's rhost, the agent path, the layout,
    /// `--allow-root` as jdvd has it, its path and the two time limits.
    #[test]
    fn the_launch_sees_every_field() {
        let rt = rt();
        for allow_root in [false, true] {
            let seen = Arc::new(Mutex::new(String::new()));
            let rec = seen.clone();
            let stub: Launch = Box::new(move |s| {
                *rec.lock().unwrap() = format!("{s:?}");
                Err(io::ErrorKind::Other.into())
            });
            let p = platform(&rt, allow_root, stub);
            assert!(create(&p).is_err());
            let want = WorkerSpec {
                path: "/opt/w".into(),
                session_id: format!("s1-{}", p.boot),
                user: "alice".into(),
                uid: 1000,
                rhost: [192, 0, 2, 1].into(),
                agent_path: "/opt/agent".into(),
                xkb_layout: "de".into(),
                allow_root,
                open_timeout: worker_client::OPEN_TIMEOUT,
                stop_timeout: worker_client::STOP_TIMEOUT,
            };
            assert_eq!(*seen.lock().unwrap(), format!("{want:?}"));
        }
    }

    /// An account the allow-list refuses, or whose lookup fails, launches nothing, with an audit line.
    #[test]
    fn a_launch_outside_the_allowed_groups_is_refused() {
        let rt = rt();
        for verdict in [Ok(false), Err(io::ErrorKind::Other)] {
            let launched = Arc::new(Mutex::new(0));
            let rec = launched.clone();
            let stub: Launch = Box::new(move |_| {
                *rec.lock().unwrap() += 1;
                Err(io::ErrorKind::Other.into())
            });
            let mut p = platform(&rt, false, stub);
            p.allowed = Arc::new(move |_, _| verdict.map_err(io::Error::from));
            crate::log::capture::start();
            let e = create(&p).err().map(|e| e.kind());
            assert_eq!(e, Some(io::ErrorKind::PermissionDenied), "{verdict:?}");
            assert_eq!(*launched.lock().unwrap(), 0, "{verdict:?}");
            let lines = crate::log::capture::take();
            let from = std::net::Ipv4Addr::from([192, 0, 2, 1]);
            let want = format!(
                r#"WARN jdv::auth: launch refused from={from} reason=group uid=1000 user="alice""#
            );
            assert!(lines.contains(&want), "{lines:?}");
        }
    }

    /// A name whose entry has another uid than the token's launches
    /// nothing, refused before the session files are made.
    #[test]
    fn a_launch_for_another_uid_is_permission_denied() {
        let spec = WorkerSpec {
            path: "/nonexistent/w".into(),
            session_id: format!("other-uid-{}", std::process::id()),
            user: "root".into(),
            uid: 1,
            rhost: [192, 0, 2, 1].into(),
            agent_path: "/nonexistent/agent".into(),
            xkb_layout: "us".into(),
            allow_root: false,
            open_timeout: worker_client::OPEN_TIMEOUT,
            stop_timeout: worker_client::STOP_TIMEOUT,
        };
        let got = launch(&spec).err().map(|e| e.kind());
        assert_eq!(got, Some(io::ErrorKind::PermissionDenied));
        assert!(!Path::new("/run/jdv").join(&spec.session_id).exists());
    }

    type Steps = Arc<Mutex<Vec<&'static str>>>;

    fn step(steps: &Steps, name: &'static str) -> Step<io::Result<()>> {
        let s = steps.clone();
        Box::new(move || {
            s.lock().unwrap().push(name);
            Ok(())
        })
    }

    /// A fake worker behind the launch seam: it ends with `end` once `go` is sent or dropped, and its
    /// stop and the files' removal are recorded in order.
    fn fake(end: WorkerEnd, go: std::sync::mpsc::Receiver<()>, steps: Steps) -> Launch {
        let go = Mutex::new(Some(go));
        Box::new(move |_| {
            let (channel, _agent) = std::os::unix::net::UnixStream::pair()?;
            let (stderr, _) = io::pipe()?;
            // In a mutex: a receiver isn't `Sync`, and the step must be.
            let go = Mutex::new(go.lock().unwrap().take().unwrap());
            Ok(Launched {
                stop: step(&steps, "stop"),
                remove: step(&steps, "remove"),
                ended: Box::new(move || {
                    let _ = go.into_inner().unwrap().recv();
                    end
                }),
                io: AgentIo { channel, stderr },
            })
        })
    }

    /// `desktop` and `signal` are final, every other end a failure; `exited` waits for
    /// the worker's line and resolves as soon as it comes.
    #[test]
    fn each_worker_end_maps_to_final_or_failed() {
        use std::time::Duration;
        let rt = rt();
        use WorkerEnd::*;
        let finals = [Desktop, Signal].map(|e| (e, End::Final));
        let failures = [Xorg, Agent, Stop, Error].map(|e| (e, End::Failed));
        for (end, want) in finals.into_iter().chain(failures) {
            let (go, rx) = std::sync::mpsc::channel();
            let p = platform(&rt, false, fake(end, rx, Arc::default()));
            let mut exited = create(&p).unwrap().exited;
            let wait =
                |e: &mut Exited, ms| rt.block_on(async { tokio::time::timeout(ms, e).await });
            let pending = wait(&mut exited, Duration::from_millis(100));
            assert!(pending.is_err(), "{end:?}: resolved too early");
            go.send(()).unwrap();
            let got = wait(&mut exited, Duration::from_secs(2));
            assert_eq!(got.ok(), Some(want), "{end:?}");
        }
    }

    /// The kill hook's teardown stops the worker (which sweeps), then removes the files, and
    /// `join_teardowns` waits for it.
    #[test]
    fn the_kill_hook_stops_the_worker_before_it_removes_the_files() {
        let rt = rt();
        let steps = Arc::new(Mutex::new(Vec::new()));
        let (_go, rx) = std::sync::mpsc::channel();
        let p = platform(&rt, false, fake(WorkerEnd::Stop, rx, steps.clone()));
        let c = create(&p).unwrap();
        assert!(steps.lock().unwrap().is_empty());
        (c.kill)();
        join_teardowns();
        assert_eq!(*steps.lock().unwrap(), ["stop", "remove"]);
    }

    /// A jdvd restart starts the registry's ids at `s1` again; the name on disk must not repeat.
    #[test]
    fn the_on_disk_name_differs_across_restarts() {
        let rt = rt();
        let stub = || -> Launch { Box::new(|_| Err(io::ErrorKind::Other.into())) };
        let a = LinuxPlatform::with_launch(rt.handle().clone(), "us".into(), stub());
        let b = LinuxPlatform::with_launch(rt.handle().clone(), "us".into(), stub());
        let (da, db) = (a.disk_id("s1"), b.disk_id("s1"));
        assert_ne!(da, db);
        for d in [&da, &db] {
            assert!(d.starts_with("s1-") && d.len() == 11, "{d}");
            assert!(
                d.bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_'),
                "{d}"
            );
        }
    }

    /// The registry's fake platform: its `exited` resolving `Failed` while its agent stays
    /// connected is what the worker's `ended xorg` looks like to the session's watcher.
    mod xorg_exit {
        use crate::auth::TYPE_ERROR;
        use crate::lifecycle::TICK;
        use crate::lifecycle::tests::{
            PAUSE, SHUTDOWN, agent, attach_as, bye_reason, ended, new_session, read, started,
        };
        use crate::sessions::tests::serving::next_answering;
        use crate::sessions::tests::{Fake, select_id, setup};
        use jdv_proto::control::{Codec, Control, Error, ErrorCode};
        use std::sync::atomic::Ordering::SeqCst;
        use tokio::time::Instant;

        fn exit(f: &Fake) {
            crate::lifecycle::tests::exit(f, crate::sessions::End::Failed);
        }

        /// `error internal`, `bye shutdown`, then the close.
        async fn ended_fatally(c: &mut crate::sessions::tests::serving::Client) {
            let (t, body) = next_answering(c).await.expect("error");
            assert_eq!(t, TYPE_ERROR);
            assert_eq!(Error::decode(&body).unwrap().code, ErrorCode::Internal);
            assert_eq!(bye_reason(c).await, "shutdown");
            assert!(next_answering(c).await.is_none(), "then the close");
        }

        #[tokio::test(start_paused = true)]
        async fn an_xorg_exit_ends_an_attached_session_within_one_look() {
            let (r, fake) = setup(None);
            let (h, mut c) = attach_as(&r, Codec::Vp9).await;
            let mut a = agent(&fake).await;
            started(&mut a).await;
            let t = Instant::now();
            exit(&fake);
            ended(&fake).await;
            assert!(t.elapsed() <= TICK, "{:?}", t.elapsed());
            ended_fatally(&mut c).await;
            h.await.unwrap();
            assert_eq!(read(&mut a).await, (PAUSE, vec![]));
            assert_eq!(read(&mut a).await, (SHUTDOWN, vec![]));
            assert_eq!(fake.kills.load(SeqCst), 1);
            new_session(&r, &fake, "s1").await;
        }

        #[tokio::test(start_paused = true)]
        async fn an_xorg_exit_ends_a_detached_session_within_one_look() {
            let (r, fake) = setup(None);
            let old = select_id(&r, "alice").await;
            let mut a = agent(&fake).await;
            let t = Instant::now();
            exit(&fake);
            ended(&fake).await;
            assert!(t.elapsed() <= TICK, "{:?}", t.elapsed());
            assert_eq!(read(&mut a).await, (SHUTDOWN, vec![]));
            new_session(&r, &fake, &old).await;
        }

        /// An agent exit (its channel closes too) while attached ends the session as before.
        #[tokio::test(start_paused = true)]
        async fn an_agent_exit_while_attached_ends_the_session_as_before() {
            let (r, fake) = setup(None);
            let (h, mut c) = attach_as(&r, Codec::Vp9).await;
            let mut a = agent(&fake).await;
            started(&mut a).await;
            drop(a);
            exit(&fake);
            ended_fatally(&mut c).await;
            h.await.unwrap();
            ended(&fake).await;
            assert_eq!(fake.kills.load(SeqCst), 1);
            new_session(&r, &fake, "s1").await;
        }
    }

    /// The jdv-agent the root test runs: `JDV_AGENT`, else the one cargo builds beside `deps/`.
    fn test_agent(exe: &Path, env: Option<OsString>) -> PathBuf {
        env.map(PathBuf::from).unwrap_or_else(|| {
            let profile = exe.parent().and_then(Path::parent);
            profile.unwrap_or(Path::new("/")).join("jdv-agent")
        })
    }

    /// Why the root test can't run here, if it can't: the login stack, the agent and the worker
    /// cargo builds beside it.
    fn skip_reason(root: bool, agent: &Path) -> Option<String> {
        if !root {
            return Some("not root".into());
        }
        // pam_systemd makes no session inside a session, as the worker's own test has it.
        let cg = std::fs::read_to_string("/proc/self/cgroup").unwrap_or_default();
        if cg.contains("/session-") {
            return Some("already in a logind session".into());
        }
        let stack = [
            "/usr/lib/xorg/Xorg",
            "/etc/X11/jdv-dummy.conf",
            "/usr/bin/setxkbmap",
            "/etc/X11/Xsession",
            "/usr/bin/xfce4-session",
            "/usr/bin/loginctl",
        ];
        let worker = agent.with_file_name("jdv-session-worker");
        let missing = stack.map(Path::new).into_iter().chain([agent, &worker]);
        let mut missing = missing.filter(|p| !p.exists());
        missing.next().map(|p| format!("{} missing", p.display()))
    }

    /// A unit test runs from `target/<profile>/deps/`, and cargo builds jdv-agent
    /// one directory up, so the root test must look there (or at `JDV_AGENT`).
    #[test]
    fn root_test_finds_the_agent_cargo_builds() {
        let exe = Path::new("/t/debug/deps/jdvd-0123abcd");
        assert_eq!(test_agent(exe, None), PathBuf::from("/t/debug/jdv-agent"));
        let env = Some(OsString::from("/opt/jdv-agent"));
        assert_eq!(test_agent(exe, env), PathBuf::from("/opt/jdv-agent"));
    }

    /// As root, a missing agent (or desktop stack) skips the test, not panics it.
    #[test]
    fn root_test_skips_without_the_agent() {
        assert!(skip_reason(false, Path::new("/bin/sh")).is_some());
        assert!(skip_reason(true, Path::new("/nonexistent/jdv-agent")).is_some());
    }

    /// Needs root, logind, the desktop stack and a built jdv-agent and worker; skipped without them.
    #[test]
    fn creates_and_tears_down_a_session_for_a_non_root_user() {
        let root = rustix::process::geteuid().is_root();
        let agent = test_agent(
            &std::env::current_exe().unwrap(),
            std::env::var_os("JDV_AGENT"),
        );
        if let Some(why) = skip_reason(root, &agent) {
            eprintln!("skipped: {why}");
            return;
        }
        let rt = rt();
        let worker = agent.with_file_name("jdv-session-worker");
        // nobody is below the first ordinary uid: an allow-list that lets it launch.
        let all: crate::login::Allowed = Arc::new(|_, _| Ok(true));
        let p = LinuxPlatform::new(rt.handle().clone(), "us".into(), worker, false, all);
        let id = format!("launch-{}", std::process::id());
        let uid = SpawnSpec::for_user("nobody").expect("nobody").uid;
        let c = p
            .create("nobody", uid, &id, &agent, IpAddr::from([127, 0, 0, 1]))
            .expect("create");
        // The files live under the tagged name, so watch that one, and prove it existed.
        let dir = Path::new("/run/jdv").join(p.disk_id(&id));
        assert!(dir.is_dir(), "{} was not created", dir.display());
        (c.kill)();
        for _ in 0..100 {
            if !dir.exists() {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        panic!("session files not removed");
    }
}
