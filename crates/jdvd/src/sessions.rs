//! Session registry (spec/protocol.md §3 step 4). No I/O on the connection.
//! The lock is never held across a create. The registry owns each create (spawned under the lock with its
//! registration), so "creating" ends only when the create ends. Same-user callers wait on a `watch`.

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use std::pin::Pin;

use jdv_proto::control::{Bye, Control, ErrorCode, Role, SessionKind, SessionSelect};
use jdv_proto::header::{FLAG_CBOR, HeaderError};
use jdv_proto::{channel, encode_message, message_type};
use jdv_transport::TransportError;
use jdv_transport::ws::CloseReason;
use tokio::sync::{oneshot, watch};
use tokio::time::Instant;

use crate::agent_relay::{AgentChannel, ChannelError};
use crate::auth::Revoker;
use crate::handshake::{Negotiated, refuse};
use crate::lifecycle::Config;
use crate::liveness::{Answer, Client};
use crate::tokens::WinAccount;
use crate::windows::supervise::{Events, Leaving};
use jdv_platform_win::membership::Recheck;

/// How long a user is refused after a failed create.
const COOL_DOWN: Duration = Duration::from_secs(30);
/// How long an agent has to exit after `shutdown` before its kill: at jdvd's stop, and at a console host's leave
/// (spec/local-channel.md §1).
pub(crate) const SHUTDOWN_GRACE: Duration = Duration::from_secs(5);

/// What starts a session. The production adapter is jdv-platform-linux's `Session` and `AgentIo`.
pub trait Platform: Send + Sync + 'static {
    /// Blocking lookup of `user`'s account now, its entry's own name and uid:
    /// `NotFound` when the name has no entry.
    fn account(&self, user: &str) -> io::Result<(String, u32)>;

    /// Blocking test of the allow-list for an account other than root, `user` of `uid`, as at sign-in: whether
    /// it is in an allowed group and at or above the first ordinary uid. An error is a refusal. A host that
    /// doesn't answer refuses every account; a console host is never asked.
    fn allowed(&self, _user: &str, _uid: u32) -> io::Result<bool> {
        Ok(false)
    }

    /// A console host's blocking re-check of the account at an attach, in `account`'s place: by the record `win` of
    /// the select's token, `None` for a token with none. A host without one refuses.
    fn recheck(&self, _win: Option<WinAccount>) -> Recheck {
        Recheck::Revoke
    }

    /// Blocking create of `user`'s virtual session, as `uid` (its token's),
    /// running the agent at `agent_path`. `rhost` is the address of the connection whose select
    /// starts the create.
    fn create(
        &self,
        user: &str,
        uid: u32,
        id: &str,
        agent_path: &Path,
        rhost: IpAddr,
    ) -> io::Result<Created>;

    /// Whether the host has one session of kind `console` and no virtual ones: a Windows host. Its
    /// selects all name that one session, whoever sends them.
    fn console(&self) -> bool {
        false
    }

    /// A Windows host's console session now, for its supervisor; never remembered. None on Linux.
    fn console_session(&self) -> Option<u32> {
        None
    }

    /// A console host's lock on leave; `None` on Linux, where nothing locks at leaving.
    fn lock_on_leave(&self) -> Option<crate::windows::lock::LockOnLeave> {
        None
    }
}

/// The id, and the registry's owner key, of a Windows host's one session of kind `console`:
/// fixed, so it is the same for every agent the session outlives.
pub(crate) const CONSOLE: &str = "console";

/// What a create hands back.
pub struct Created {
    /// jdvd's end of the local channel.
    pub agent: crate::platform::AgentEnd,
    /// Kills the session's cgroup; the agent channel's fatal path calls it.
    pub kill: Box<dyn FnOnce() + Send + Sync>,
    /// Resolves when the session's programs end, saying how (the session's watcher watches it).
    pub exited: Exited,
}

/// How a session ended, as the platform reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum End {
    /// A final end (a logout, logind's terminate, a shutdown): `bye ended`.
    Final,
    /// The agent or Xorg failed: `error internal`, then `bye shutdown`.
    Failed,
}

pub(crate) type Exited = Pin<Box<dyn Future<Output = End> + Send>>;

/// What a session's watcher found at one look.
pub(crate) enum Tick {
    /// A connection is attached, or has attached since the last look.
    Attached,
    /// Nothing is attached and the session goes on.
    Detached,
    /// The session has ended and is no longer registered; with its channel if this look ended it.
    Ended(Option<Arc<tokio::sync::Mutex<AgentChannel>>>),
}

/// Why a watcher ends a detached session.
pub(crate) enum Ending {
    /// The agent has exited or its queue has stalled: the channel's fatal path, the kill at once.
    Fail(ChannelError),
    /// The idle time has passed: the agent gets its 5 s after `shutdown`.
    Idle,
}

/// Why a `select` did not attach.
#[derive(Debug, PartialEq, Eq)]
pub enum SelectError {
    /// Not the user's session, or unknown (indistinguishable): `error forbidden`.
    Forbidden,
    /// A `viewer` role or a `console` kind: `error unsupported`.
    Unsupported,
    /// A newer connection already holds the session: `bye superseded`.
    Superseded,
    /// The create failed, or the user is in the cool-down: `error internal`.
    Unavailable,
    /// The token died (revoked or past 12 h) after `serve`'s check: `bye expired`.
    TokenDead,
    /// The token's name has no account now, or one of another name or uid, or a console host's
    /// re-check refused it: `serve` revokes the token, then
    /// `error auth_failed`.
    AccountChanged,
}

/// Why a holder is let go.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Gone {
    /// A newer connection took the session: `bye superseded`.
    Superseded,
    /// `Registry::shutdown_all` (jdvd stops): `bye shutdown`.
    Closed,
    /// A final end, `Registry::close`: the token is revoked, then `bye ended`.
    Ended,
    /// The agent failed: `error internal`, then `bye shutdown`.
    Failed,
}

/// An attached connection's view of a session.
pub struct Attached {
    /// Fires when this connection is let go (a newer one supersedes it, or the session ends). A
    /// dropped sender counts as `Closed`.
    pub superseded: oneshot::Receiver<Gone>,
    /// Ends the session after an agent failure seen inside `attach` (removes it, so the user's
    /// next select creates a new one).
    pub end: Box<dyn Fn() + Send + Sync>,
    /// The session's agent channel; one attached connection holds its lock at a time.
    pub channel: Arc<tokio::sync::Mutex<AgentChannel>>,
    /// On a console host, this attach as the session's supervisor sees it.
    pub(crate) leaving: Option<Leaving>,
}

type Outcome = Result<Attached, SelectError>;

enum UserState {
    Creating,
    Ready(String),
    CoolDown(Instant),
}

struct Entry {
    owner: String,
    /// The uid it was created as.
    uid: u32,
    channel: Arc<tokio::sync::Mutex<AgentChannel>>,
    /// Sequence number of the current holder, the signal for it, and its token's `Revoker`.
    holder: Option<(u64, oneshot::Sender<Gone>, Revoker)>,
    /// Attaches so far, so the watcher sees one that came and went between two looks.
    attaches: u64,
    /// A console host's supervisor, in the watcher's place.
    supervise: Option<Events>,
}

struct State {
    seq: u64,
    next_id: u64,
    sessions: HashMap<String, Entry>,
    users: HashMap<String, UserState>,
}

/// The registry of sessions, by owner; callers share it as an `Arc`.
pub struct Registry<P: Platform> {
    platform: P,
    agent_path: PathBuf,
    config: Config,
    state: Mutex<State>,
    /// Bumped whenever a create ends.
    done: watch::Sender<u64>,
}

impl<P: Platform> Registry<P> {
    /// A registry whose creates run `platform` with `agent_path` (jdvd's `--agent-path`).
    pub fn new(platform: P, agent_path: PathBuf) -> Self {
        let state = State {
            seq: 0,
            next_id: 0,
            sessions: HashMap::new(),
            users: HashMap::new(),
        };
        Self {
            platform,
            agent_path,
            config: Config::default(),
            state: Mutex::new(state),
            done: watch::channel(0).0,
        }
    }

    /// The lifecycle's configuration (jdvd's flags).
    pub fn with_config(mut self, config: Config) -> Self {
        self.config = config;
        self
    }

    /// The configuration [`Self::with_config`] set.
    pub fn config(&self) -> &Config {
        &self.config
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// `select_as` with a live token of `user`'s on a store of its own.
    #[cfg(test)]
    pub fn select(
        self: &Arc<Self>,
        user: &str,
        peer: IpAddr,
        req: &SessionSelect,
    ) -> impl Future<Output = Outcome> + Send + use<P> {
        let own = Arc::new(Mutex::new(crate::tokens::Tokens::default()));
        let now = std::time::Instant::now();
        let tok = crate::sign_in::lock(&own)
            .issue(user, 1000, now)
            .expect("a token");
        self.select_as(user, 1000, peer, req, Revoker::new(own, &tok))
    }

    /// Authorises `req` for `user` of `uid` and attaches; a final end revokes the holder's token
    /// with `revoker`. The supersede sequence number is taken now, at the call, not when the future
    /// is first polled. Dropping the future drops only this waiter.
    pub fn select_as(
        self: &Arc<Self>,
        user: &str,
        uid: u32,
        peer: IpAddr,
        req: &SessionSelect,
        revoker: Revoker,
    ) -> impl Future<Output = Outcome> + Send + use<P> {
        let seq = {
            let mut st = self.lock();
            st.seq += 1;
            st.seq
        };
        let (this, user, req) = (self.clone(), user.to_owned(), req.clone());
        async move {
            // The account is read again before the registry is asked, off its lock; on a console host, by the
            // token's record, on a new attach, a reconnect and a supersede alike.
            let (r, u) = (this.clone(), user.clone());
            if this.platform.console() {
                if !revoker.live() {
                    return Err(SelectError::TokenDead);
                }
                let win = revoker.account();
                match tokio::task::spawn_blocking(move || r.platform.recheck(win)).await {
                    Ok(Recheck::Ok | Recheck::Skip) => {}
                    Ok(Recheck::Revoke) => return Err(SelectError::AccountChanged),
                    _ => return Err(SelectError::Unavailable), // a failed lookup, or a panic in it
                }
            } else {
                match tokio::task::spawn_blocking(move || r.platform.account(&u)).await {
                    Ok(Ok((name, id))) if name == user && id == uid => {}
                    Ok(Ok(_)) => return Err(SelectError::AccountChanged),
                    Ok(Err(e)) if e.kind() == io::ErrorKind::NotFound => {
                        return Err(SelectError::AccountChanged);
                    }
                    _ => return Err(SelectError::Unavailable), // a failed lookup, or a panic in it
                }
                // The allow-list, as at sign-in, also off the lock; root is under `--allow-root` alone. A
                // refusal, or a failed lookup, is another uid's answer.
                let (r, u) = (this.clone(), user.clone());
                if uid != 0
                    && !matches!(
                        tokio::task::spawn_blocking(move || r.platform.allowed(&u, uid)).await,
                        Ok(Ok(true))
                    )
                {
                    let (from, name) = (peer.to_canonical(), crate::sign_in::user_field(&user));
                    log::warn!(target: crate::sign_in::AUDIT,
                        "select refused from={from} reason=group uid={uid} user={name}");
                    return Err(SelectError::Forbidden);
                }
            }
            let mut rx = this.done.subscribe();
            loop {
                if let Some(r) = this.step(&user, uid, peer, &req, seq, &revoker) {
                    return r;
                }
                rx.changed().await.map_err(|_| SelectError::Unavailable)?;
            }
        }
    }

    /// One look under the lock: `Some` is the outcome, `None` means wait for a create to end.
    fn step(
        self: &Arc<Self>,
        user: &str,
        uid: u32,
        peer: IpAddr,
        req: &SessionSelect,
        seq: u64,
        revoker: &Revoker,
    ) -> Option<Outcome> {
        let mut st = self.lock();
        // Under the lock, so a final end's revoke comes wholly before or after.
        if !revoker.live() {
            return Some(Err(SelectError::TokenDead));
        }
        // On a Windows host every select names the console session. It has no owner identity: it is registered
        // under `CONSOLE` with uid 0, so each user attaches to the one session and the newest connection
        // supersedes. A key that is not its id gets the unknown-session answer.
        let console = self.platform.console();
        if console && req.session_id.as_deref().is_some_and(|id| id != CONSOLE) {
            return Some(Err(SelectError::Forbidden));
        }
        let (user, uid, session) = if console {
            (CONSOLE, 0, &None)
        } else {
            (user, uid, &req.session_id)
        };
        if let Some(id) = session
            && st.sessions.get(id).is_none_or(|e| e.owner != user)
        {
            return Some(Err(SelectError::Forbidden));
        }
        // The kind the host doesn't have.
        let other = if console {
            SessionKind::Virtual
        } else {
            SessionKind::Console
        };
        if req.role == Role::Viewer || req.kind == Some(other) {
            return Some(Err(SelectError::Unsupported));
        }
        let id = match (session, st.users.get(user)) {
            (Some(id), _) => id.clone(),
            // A `Ready` whose session has ended is as good as none.
            (None, Some(UserState::Ready(id))) if st.sessions.contains_key(id) => id.clone(),
            (None, Some(UserState::Creating)) => return None,
            (None, Some(UserState::CoolDown(until))) if Instant::now() < *until => {
                return Some(Err(SelectError::Unavailable));
            }
            (None, _) => {
                self.start_create(&mut st, user, uid, peer);
                return None;
            }
        };
        // Another uid's session, own or named, is refused and its holder kept.
        if let Some(e) = st.sessions.get(&id)
            && e.uid != uid
        {
            let (from, name, theirs) =
                (peer.to_canonical(), crate::sign_in::user_field(user), e.uid);
            log::warn!(target: crate::sign_in::AUDIT,
                "select refused from={from} session={id} session_uid={theirs} uid={uid} user={name}");
            return Some(Err(SelectError::Forbidden));
        }
        let this = Arc::downgrade(self);
        let end: Box<dyn Fn() + Send + Sync> = {
            let id = id.clone();
            Box::new(move || {
                if let Some(r) = this.upgrade() {
                    r.end(&id, Gone::Failed);
                }
            })
        };
        Some(attach(st.sessions.get_mut(&id), seq, end, revoker))
    }

    /// Marks `user` creating and spawns the create with its registration (called under the lock).
    fn start_create(self: &Arc<Self>, st: &mut State, user: &str, uid: u32, peer: IpAddr) {
        st.users.insert(user.to_owned(), UserState::Creating);
        st.next_id += 1;
        let console = self.platform.console();
        let id = if console {
            CONSOLE.to_owned()
        } else {
            format!("s{}", st.next_id)
        };
        let (user, this) = (user.to_owned(), self.clone());
        tokio::spawn(async move {
            let (r, u, i) = (this.clone(), user.clone(), id.clone());
            let made = tokio::task::spawn_blocking(move || {
                r.platform.create(&u, uid, &i, &r.agent_path, peer)
            });
            let opened = match made.await {
                Ok(Ok(c)) => open(c, &id, &user, &this.config, console).await,
                Ok(Err(e)) => Err(format!("create failed: {e}")),
                Err(e) => Err(format!("create failed: {e}")), // a panic in the create
            };
            match opened {
                Ok((channel, exited)) => {
                    // A console host tells its client the console's state.
                    let reads = this.lock_on_leave().filter(|_| console).map(|l| l.reads);
                    let channel = Arc::new(tokio::sync::Mutex::new(channel.with_console(reads)));
                    // A console host's session outlives its agents: no exit ends it, and its supervisor watches
                    // each.
                    let (supervise, exited) = if console {
                        let events =
                            crate::windows::supervise::spawn(&this, channel.clone(), exited);
                        (Some(events), None)
                    } else {
                        (None, Some(exited))
                    };
                    let entry = Entry {
                        owner: user.clone(),
                        uid,
                        channel,
                        holder: None,
                        attaches: 0,
                        supervise,
                    };
                    // One lock for both, so no end can come between them, then the watcher.
                    let mut st = this.lock();
                    st.sessions.insert(id.clone(), entry);
                    st.users.insert(user, UserState::Ready(id.clone()));
                    drop(st);
                    let (idle, weak) = (this.config.idle_timeout, Arc::downgrade(&this));
                    if let Some(exited) = exited {
                        tokio::spawn(crate::lifecycle::watch(weak, id, exited, idle));
                    }
                }
                // An error or a panic in the create, or a failed startup, cools the user down.
                Err(why) => {
                    log::warn!(target: "jdv::sessions", "session {id} for {user}: {why}");
                    let until = Instant::now() + COOL_DOWN;
                    this.lock().users.insert(user, UserState::CoolDown(until));
                }
            }
            this.done.send_modify(|n| *n += 1);
        });
    }

    /// One look at session `id` for its watcher, under the registry lock so no select can
    /// attach mid-look. `seen` is the attach count of the last look. While nothing is attached,
    /// `end` may give a reason: the session is then removed (with its user's `Ready`), so the next
    /// select creates, and its channel takes the fatal path (`shutdown`, then the kill hook) or, for
    /// `Idle`, the graceful one (`shutdown`, the kill once the agent has exited or at 5 s).
    pub(crate) fn tick(
        &self,
        id: &str,
        seen: &mut u64,
        end: impl FnOnce(&AgentChannel) -> Option<Ending>,
    ) -> Tick {
        let mut st = self.lock();
        let Some(e) = st.sessions.get(id) else {
            return Tick::Ended(None);
        };
        // A holder's receiver lives as long as its connection's attach.
        let held = e.holder.as_ref().is_some_and(|(_, tx, _)| !tx.is_closed());
        let fresh = std::mem::replace(seen, e.attaches) != e.attaches;
        let channel = e.channel.clone();
        // Locked: the last holder is still letting go (its `pause`).
        let Ok(mut ch) = channel.clone().try_lock_owned() else {
            return Tick::Attached;
        };
        if held || fresh {
            return Tick::Attached;
        }
        let Some(why) = end(&ch) else {
            return Tick::Detached;
        };
        unregister(&mut st, id);
        drop(st);
        match why {
            Ending::Fail(why) => ch.fail(&why),
            Ending::Idle => {
                tokio::spawn(stop(ch, Instant::now() + SHUTDOWN_GRACE));
                return Tick::Ended(None);
            }
        }
        drop(ch);
        Tick::Ended(Some(channel))
    }

    /// A console host's next agent: the create as for its first, blocking.
    pub(crate) fn launch(&self) -> io::Result<Created> {
        let any = IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED);
        (self.platform).create(CONSOLE, 0, CONSOLE, &self.agent_path, any)
    }

    /// The platform's console session now.
    pub(crate) fn console_session(&self) -> Option<u32> {
        self.platform.console_session()
    }

    /// The platform's lock on leave.
    pub(crate) fn lock_on_leave(&self) -> Option<crate::windows::lock::LockOnLeave> {
        self.platform.lock_on_leave()
    }

    /// Lets session `id`'s holder go with protocol §3's agent-failure reply, and keeps the session: a console
    /// host's restarts have failed for their bound. Only the attach `seq` the supervisor
    /// decided on: a newer holder, or another session's under the same id, is kept.
    pub(crate) fn fail_holder(&self, id: &str, seq: u64) {
        let mut st = self.lock();
        let e = st.sessions.get_mut(id);
        let held = e.and_then(|e| e.holder.take_if(|(held, _, _)| *held == seq));
        if let Some((_, tx, _)) = held {
            let _ = tx.send(Gone::Failed);
        }
    }

    /// The number of registered sessions.
    pub fn count(&self) -> usize {
        self.lock().sessions.len()
    }

    /// The registered sessions for `jdv session list`, by id, at most 256 rows.
    pub fn list(&self) -> Vec<jdv_proto::control_socket::SessionInfo> {
        let st = self.lock();
        let kind = if self.platform.console() {
            "console"
        } else {
            "virtual"
        };
        let mut rows: Vec<_> = st
            .sessions
            .iter()
            .map(|(id, e)| jdv_proto::control_socket::SessionInfo {
                id: id.clone(),
                user: e.owner.clone(),
                kind: kind.into(),
                attached: e.holder.as_ref().is_some_and(|(_, tx, _)| !tx.is_closed()),
            })
            .collect();
        rows.sort_by(|a, b| a.id.cmp(&b.id));
        rows.truncate(256);
        rows
    }

    /// Ends session `id` for `jdv session close` (a final end): an attached
    /// connection has its token revoked and gets `bye ended` and a close, then the agent gets
    /// `shutdown`, and the kill hook runs once the agent has exited or at 5 s, so it can release
    /// what it holds. False for an unknown id. Needs a tokio runtime.
    pub fn close(&self, id: &str) -> bool {
        self.end_as(id, Gone::Ended, true)
    }

    /// Ends every session as jdvd stops (#590): an attached connection gets `bye shutdown`
    /// and a close, every agent `shutdown`. Returns once each session's kill hook has run: when
    /// its agent has exited (its end of the channel closed), and for the rest at once after 5 s
    /// (spec/local-channel.md §1).
    pub async fn shutdown_all(&self) {
        let deadline = Instant::now() + SHUTDOWN_GRACE;
        let ended: Vec<_> = {
            let mut st = self.lock();
            let ids: Vec<_> = st.sessions.keys().cloned().collect();
            ids.iter()
                .filter_map(|id| unregister(&mut st, id))
                .collect()
        };
        let mut ends = tokio::task::JoinSet::new();
        for e in ended {
            if let Some((_, tx, _)) = e.holder {
                let _ = tx.send(Gone::Closed);
            }
            // The holder lets go of the channel after its `pause`.
            let channel = e.channel;
            ends.spawn(async move { stop(channel.lock_owned().await, deadline).await });
        }
        while ends.join_next().await.is_some() {}
    }

    /// Signals the session's holder `why` (also one still waiting for the channel), removes the
    /// session, and spawns its fatal path for when the channel is free. For `Ended`, a holder still
    /// listening has its token revoked after the signal (so its `dead` finds the `Gone` waiting) and
    /// before the session goes, all under the registry lock (then `Tokens`'s), so no select on that
    /// token can come between and create one. An agent's
    /// failure or exit takes it: the kill is at once.
    pub(crate) fn end(&self, id: &str, why: Gone) -> bool {
        self.end_as(id, why, false)
    }

    /// [`Self::end`]; with `grace`, the channel takes [`stop`]'s path in place of the fatal one.
    fn end_as(&self, id: &str, why: Gone, grace: bool) -> bool {
        let deadline = Instant::now() + SHUTDOWN_GRACE;
        let mut st = self.lock();
        let Some(e) = st.sessions.get_mut(id) else {
            return false;
        };
        if let Some((_, tx, revoker)) = e.holder.take()
            && tx.send(why).is_ok()
            && why == Gone::Ended
        {
            revoker.revoke();
        }
        let Some(e) = unregister(&mut st, id) else {
            return false;
        };
        drop(st);
        tokio::spawn(async move {
            if grace {
                return stop(e.channel.lock_owned().await, deadline).await;
            }
            e.channel.lock().await.fail(&ChannelError::Closed);
            crate::lifecycle::flush(&e.channel).await;
        });
        true
    }
}

/// A jdvd-side end (spec/local-channel.md §1.2): `shutdown`, then the kill hook once the
/// agent's end of the channel has closed, or at `deadline`, so the agent can release its held keys first. Nothing
/// if the session's kill has been taken already.
async fn stop(mut ch: tokio::sync::OwnedMutexGuard<AgentChannel>, deadline: Instant) {
    let Some(kill) = ch.shut_down() else { return };
    let exited = async { while ch.next().await.is_ok() {} };
    let _ = tokio::time::timeout_at(deadline, exited).await;
    kill();
}

/// Removes session `id` and its user's `Ready` (under the registry lock).
fn unregister(st: &mut State, id: &str) -> Option<Entry> {
    let mut e = st.sessions.remove(id)?;
    // Its supervisor's hold goes here, under the lock, so a launch it puts after this is killed.
    e.supervise = None;
    if matches!(st.users.get(&e.owner), Some(UserState::Ready(i)) if i == id) {
        st.users.remove(&e.owner);
    }
    Some(e)
}

/// The session's agent channel after its startup (`ready`, then `layout_report`). An error is a
/// failed create, saying why, and the kill hook has run (a failed startup takes the channel's fatal
/// path). `cfg` gives `--file-transfer`, `--audio` and the file quota flags' limits. On a `console`
/// host the channel sends `client_alive`.
async fn open(
    c: Created,
    id: &str,
    user: &str,
    cfg: &Config,
    console: bool,
) -> Result<(AgentChannel, Exited), String> {
    let sock = match crate::platform::agent_stream(c.agent) {
        Ok(s) => s,
        Err(e) => {
            (c.kill)();
            return Err(format!("agent channel: {e}"));
        }
    };
    let ch = AgentChannel::new(sock, 0).with_kill(c.kill);
    let ch = ch.with_session(id).with_user(user);
    let ch = ch
        .with_file_transfer(cfg.file_transfer)
        .with_clipboard(cfg.clipboard)
        .with_audio(cfg.audio)
        .with_file_quota(cfg.file_quota)
        .with_client_alive(console);
    // A Windows console host's Ctrl+Alt+Del is the attention sequence.
    #[cfg(windows)]
    let ch = ch.with_sas(console.then(|| crate::windows::sas::win32(None)));
    let mut ch = ch;
    if let Err(e) = ch.startup().await {
        return Err(format!("startup failed: {e:?}"));
    }
    Ok((ch, c.exited))
}

/// The attach with the highest sequence number holds the session; it signals the holder it replaces.
fn attach(
    entry: Option<&mut Entry>,
    seq: u64,
    end: Box<dyn Fn() + Send + Sync>,
    revoker: &Revoker,
) -> Outcome {
    let e = entry.ok_or(SelectError::Unavailable)?;
    if e.holder.as_ref().is_some_and(|(held, _, _)| *held > seq) {
        return Err(SelectError::Superseded);
    }
    let (tx, superseded) = oneshot::channel();
    e.attaches += 1;
    // Before the holder is told, so the supervisor hears of this attach before that one's end.
    let leaving = e.supervise.as_ref().map(|s| Leaving::new(s, seq));
    if let Some((_, old, _)) = e.holder.replace((seq, tx, revoker.clone())) {
        let _ = old.send(Gone::Superseded);
    }
    Ok(Attached {
        superseded,
        end,
        channel: e.channel.clone(),
        leaving,
    })
}

/// `bye superseded`, then a close.
pub(crate) fn superseded<C: Client>(ws: &C) {
    let body = Bye {
        reason: "superseded".into(),
    };
    let _ = ws.send(encode_message(
        channel::CONTROL,
        message_type::BYE,
        FLAG_CBOR,
        &body.encode(),
    ));
    ws.close(CloseReason::Normal);
}

/// A select's refusal: `bye superseded`, `bye expired` for a dead token, else `error`; then a close.
fn refused<C: Client>(ws: &C, e: SelectError) {
    let code = match e {
        SelectError::Superseded => return superseded(ws),
        SelectError::TokenDead => return crate::lifecycle::expired(ws),
        SelectError::Forbidden => ErrorCode::Forbidden,
        SelectError::Unsupported => ErrorCode::Unsupported,
        SelectError::Unavailable => ErrorCode::Internal,
        SelectError::AccountChanged => ErrorCode::AuthFailed,
    };
    refuse(ws, code, CloseReason::Normal);
}

type Select = Pin<Box<dyn Future<Output = Outcome> + Send>>;

/// Serves a negotiated connection (spec/protocol.md §3 step 4): `session_select` is polled as a branch
/// of the connection's `select!`, so `clock_sync` probes and the 10 s deadline keep running during a create.
/// The registry owns the create, so it completes even if this connection goes away. A refusal gets
/// `error` then a close; a superseded connection gets `bye superseded` then a close.
pub async fn serve<C: Client, P: Platform>(mut ws: C, mut n: Negotiated, reg: Arc<Registry<P>>) {
    let mut selecting: Option<Select> = None;
    let dead = n.authed.dead();
    tokio::pin!(dead);
    loop {
        let m = tokio::select! {
            // A dead token first; the registry still finishes a create.
            biased;
            () = &mut dead => return crate::lifecycle::expired(&ws),
            probe = n.authed.liveness.next() => {
                // `None`: 10 s unanswered.
                let stamp = |seq| ws.send_stamped(n.authed.liveness.clock(seq)).is_err();
                if probe.is_none_or(stamp) {
                    ws.close(CloseReason::Normal);
                    return;
                }
                continue;
            }
            out = async { selecting.as_mut().unwrap().await }, if selecting.is_some() => {
                match out {
                    // The lifecycle relays from here.
                    Ok(a) => return crate::lifecycle::attach(ws, n, a, &reg.config).await,
                    Err(e) => {
                        // As for `bye sign_out`, the token is revoked.
                        if e == SelectError::AccountChanged {
                            crate::lifecycle::revoke(&n.authed, n.peer, "account");
                        }
                        return refused(&ws, e);
                    }
                }
            }
            m = ws.recv() => m,
        };
        let m = match m {
            Ok(Some(m)) => m,
            Ok(None) => return ws.close(CloseReason::Normal),
            Err(TransportError::Header(
                HeaderError::LocalType | HeaderError::WrongChannelOrDir,
            )) => {
                return refuse(&ws, ErrorCode::BadMessage, CloseReason::BadMessage);
            }
            Err(e) => return ws.close(CloseReason::for_error(&e)),
        };
        let h = m.header;
        // The handshake's window carries on: over a cap is `bad_message`.
        let bad = if !n.authed.rate.count(h.channel, h.message_type, m.known) {
            true
        } else if !m.known {
            false // an unknown type within a known channel is skipped (protocol §1)
        } else if (h.channel, h.message_type) == (channel::CONTROL, message_type::CLOCK_SYNC) {
            n.authed.liveness.answered(h.message_type, &m.body) == Answer::Malformed
        } else if (h.channel, h.message_type) == (channel::CONTROL, message_type::SESSION_SELECT) {
            // One select per connection.
            match SessionSelect::decode(&m.body) {
                Ok(req) if selecting.is_none() => {
                    // A dead token selects nothing: the registry isn't asked.
                    if n.authed.remaining().is_none() {
                        return crate::lifecycle::expired(&ws);
                    }
                    let revoker = n.authed.revoker();
                    selecting = Some(Box::pin(reg.select_as(
                        &n.user,
                        n.authed.uid,
                        n.peer,
                        &req,
                        revoker,
                    )));
                    false
                }
                _ => true,
            }
        } else if crate::handshake::is_logout(h.channel, h.message_type, &m.body) {
            // A pending select is dropped; the registry still finishes its create.
            return crate::handshake::log_out(&ws, &n.authed, n.peer);
        } else {
            true
        };
        if bad {
            return refuse(&ws, ErrorCode::BadMessage, CloseReason::BadMessage);
        }
    }
}

#[cfg(test)]
pub(crate) mod tests;
