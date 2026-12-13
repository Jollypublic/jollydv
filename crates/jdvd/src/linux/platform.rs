//! The Linux `Platform` adapter: what jdvd's registry runs for each create, on the blocking thread
//! the registry gives it. The account's lookup, the session files, and the session's worker, which
//! opens the logind session and runs the session's programs in it.

use std::io;
use std::net::IpAddr;
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};
use std::thread::JoinHandle;

use jdv_platform_linux::session::AgentIo;
use jdv_platform_linux::session_files::SessionFiles;
use jdv_platform_linux::session_worker_client::{
    self, End as WorkerEnd, SessionWorkerClient, SessionWorkerSpec,
};
use jdv_platform_linux::spawn::SpawnSpec;
use tokio::net::unix::pipe::Receiver;
use tokio::runtime::Handle;
use tokio::sync::oneshot;

use crate::agent_log;
use crate::sessions::{Created, End, Exited, Platform};

/// The sign-in check: an account's password, through PAM.
pub use jdv_platform_linux::pam::Pam as SignInBackend;

pub use SignInBackend as Pam;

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
    /// `SessionWorkerClient::stop`, which sweeps the logind session.
    stop: Step<io::Result<()>>,
    /// The session files' removal.
    remove: Step<io::Result<()>>,
    /// `SessionWorkerStatus::ended`: blocks for the worker's end.
    ended: Step<WorkerEnd>,
    io: AgentIo,
}

/// The worker's spec to a running session; tests replace it.
type Launch = Box<dyn Fn(&SessionWorkerSpec) -> io::Result<Launched> + Send + Sync>;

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
fn launch(spec: &SessionWorkerSpec) -> io::Result<Launched> {
    let user = SpawnSpec::for_user(&spec.user)?;
    if user.uid != spec.uid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("{} is uid {} now, not {}", spec.user, user.uid, spec.uid),
        ));
    }
    let files = SessionFiles::create(&spec.session_id, (user.uid, user.gid))?;
    let (client, status, io) = SessionWorkerClient::spawn(spec)?;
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
    /// The allow-list, as the sign-in's (`crate::sign_in::allow_list`).
    allowed: crate::sign_in::Allowed,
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
        allowed: crate::sign_in::Allowed,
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
            let (from, name) = (rhost.to_canonical(), crate::sign_in::user_field(user));
            log::warn!(target: crate::sign_in::AUDIT,
                "launch refused from={from} reason=group uid={uid} user={name}");
            let why = format!("{user} is not allowed to sign in (group or uid)");
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, why));
        }
        let spec = SessionWorkerSpec {
            path: self.worker.clone(),
            session_id: self.disk_id(id),
            user: user.to_owned(),
            uid,
            rhost,
            agent_path: agent_path.to_owned(),
            xkb_layout: self.layout.clone(),
            allow_root: self.allow_root,
            open_timeout: session_worker_client::OPEN_TIMEOUT,
            stop_timeout: session_worker_client::STOP_TIMEOUT,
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
mod tests;
