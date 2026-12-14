// Off Unix, the helpers of the Unix-only tests below go unused.
#![cfg_attr(not(unix), allow(dead_code, unused_imports))]
use super::SelectError as E;
use super::*;
use crate::agent_relay::tests::{msg as agent_msg, report};
use jdv_proto::local_channel::{
    Ready,
    message_type::{PAUSE, READY, SHUTDOWN},
};
use jdv_proto::media::Codec;
use jdv_transport::ws::WsTransport;
use std::io::Write;
#[cfg(unix)]
use std::os::unix::net::UnixStream;
use std::sync::Barrier;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

/// A fake platform. With a `gate`, alice's create blocks on it. Its agent end of the channel
/// already holds `ready` and `layout_report`, and is kept in `agents` for the test to script.
#[cfg(unix)]
#[derive(Default)]
pub(crate) struct Fake {
    pub(crate) calls: AtomicUsize,
    /// 0 creates, 1 returns an error, 2 panics, 3 creates an agent that never sends `ready`.
    pub(crate) mode: AtomicUsize,
    gate: Option<Arc<Barrier>>,
    paths: Mutex<Vec<PathBuf>>,
    /// The `rhost` of each create.
    rhosts: Mutex<Vec<IpAddr>>,
    /// The uid of each create.
    uids: Mutex<Vec<u32>>,
    /// The agent's `ready.codecs` is `[H264]` instead of `[Vp9]`.
    pub(crate) h264_only: bool,
    pub(crate) agents: Mutex<Vec<UnixStream>>,
    pub(crate) kills: Arc<AtomicUsize>,
    /// Each create's end: a send resolves its `exited` with that `End`, a drop with `Failed`.
    pub(crate) exits: Mutex<Vec<oneshot::Sender<End>>>,
    /// Each name's account now, by name; one not here is `(name, 1000)`.
    pub(crate) accounts: Mutex<HashMap<String, Account>>,
    /// The names the allow-list refuses (`None`) or whose lookup fails (`Some(kind)`); any other is allowed.
    pub(crate) outside: Mutex<HashMap<String, Option<io::ErrorKind>>>,
}

/// An account as a lookup finds it: its own name and uid, or the error's kind.
type Account = Result<(String, u32), io::ErrorKind>;

#[cfg(unix)]
impl Fake {
    /// Makes `user`'s account `now`.
    pub(crate) fn account_is(&self, user: &str, now: Result<(&str, u32), io::ErrorKind>) {
        let now = now.map(|(name, uid)| (name.to_owned(), uid));
        self.accounts.lock().unwrap().insert(user.to_owned(), now);
    }
}

#[cfg(unix)]
impl Platform for Arc<Fake> {
    fn account(&self, user: &str) -> io::Result<(String, u32)> {
        let now = self.accounts.lock().unwrap().get(user).cloned();
        now.unwrap_or_else(|| Ok((user.to_owned(), 1000)))
            .map_err(io::Error::from)
    }

    fn allowed(&self, user: &str, _uid: u32) -> io::Result<bool> {
        match self.outside.lock().unwrap().get(user) {
            None => Ok(true),
            Some(None) => Ok(false),
            Some(Some(kind)) => Err((*kind).into()),
        }
    }

    fn create(
        &self,
        user: &str,
        uid: u32,
        _: &str,
        agent_path: &Path,
        rhost: IpAddr,
    ) -> io::Result<Created> {
        self.calls.fetch_add(1, SeqCst);
        self.uids.lock().unwrap().push(uid);
        self.rhosts.lock().unwrap().push(rhost);
        self.paths.lock().unwrap().push(agent_path.to_owned());
        if let (Some(g), "alice") = (&self.gate, user) {
            g.wait();
        }
        let mode = self.mode.load(SeqCst);
        match mode {
            1 => return Err(io::Error::other("fake create fails")),
            2 => panic!("fake create panics"),
            _ => {}
        }
        let (agent, mut peer) = UnixStream::pair()?;
        if mode != 3 {
            let codecs = vec![[Codec::Vp9, Codec::H264][usize::from(self.h264_only)]];
            peer.write_all(&agent_msg(
                READY,
                &Ready {
                    protocol_version: 1,
                    codecs,
                    audio: vec![],
                }
                .encode(),
            ))?;
            peer.write_all(&report())?;
        }
        self.agents.lock().unwrap().push(peer);
        let kills = self.kills.clone();
        let (exit, exited) = oneshot::channel::<End>();
        self.exits.lock().unwrap().push(exit);
        Ok(Created {
            agent,
            kill: Box::new(move || _ = kills.fetch_add(1, SeqCst)),
            exited: Box::pin(async move { exited.await.unwrap_or(End::Failed) }),
        })
    }
}

#[cfg(unix)]
pub(crate) type Reg = Arc<Registry<Arc<Fake>>>;

#[cfg(unix)]
pub(crate) fn setup(gate: Option<Arc<Barrier>>) -> (Reg, Arc<Fake>) {
    let fake = Arc::new(Fake {
        gate,
        ..Fake::default()
    });
    (
        Arc::new(Registry::new(fake.clone(), "/opt/agent".into())),
        fake,
    )
}

fn req(role: Role, kind: Option<SessionKind>, session: Option<&str>) -> SessionSelect {
    SessionSelect {
        role,
        kind,
        session_id: session.map(str::to_owned),
    }
}

pub(crate) fn own() -> SessionSelect {
    req(Role::Owner, None, None)
}

/// The address the tests' connections come from.
pub(crate) fn ip() -> IpAddr {
    IpAddr::from([192, 0, 2, 1])
}

#[cfg(unix)]
#[tokio::test]
async fn the_create_gets_the_first_selects_address_and_a_later_one_changes_nothing() {
    let (r, fake) = setup(None);
    let (first, second) = (ip(), IpAddr::from([192, 0, 2, 2]));
    let a = r.select("alice", first, &own()).await.unwrap();
    let b = r.select("alice", second, &own()).await.unwrap();
    assert_eq!(row(&r, &a).id, row(&r, &b).id);
    assert_eq!(fake.calls.load(SeqCst), 1);
    assert_eq!(*fake.rhosts.lock().unwrap(), [first]);
}

/// The registry's row for the session `a` is attached to (`Attached` carries no id).
#[cfg(unix)]
pub(crate) fn row(r: &Reg, a: &Attached) -> jdv_proto::control_socket::SessionInfo {
    let st = r.lock();
    let mut ids = st.sessions.iter();
    let id = ids.find(|(_, e)| Arc::ptr_eq(&e.channel, &a.channel));
    let id = id.expect("attached to a registered session").0.clone();
    drop(st);
    r.list().into_iter().find(|s| s.id == id).unwrap()
}

/// The id of the session `user`'s select attaches to.
#[cfg(unix)]
pub(crate) async fn select_id(r: &Reg, user: &str) -> String {
    row(r, &r.select(user, ip(), &own()).await.unwrap()).id
}

#[cfg(unix)]
async fn err(r: &Reg, user: &str, q: &SessionSelect) -> Option<E> {
    r.select(user, ip(), q).await.err()
}

/// Waits until the fake platform has been called `n` times.
#[cfg(unix)]
async fn called(f: &Fake, n: usize) {
    while f.calls.load(SeqCst) < n {
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
}

/// Lets the blocked create go.
async fn release(gate: Arc<Barrier>) {
    tokio::task::spawn_blocking(move || gate.wait())
        .await
        .unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn authorisation_outcomes_and_auto_create_runs_once() {
    let (r, fake) = setup(None);
    let a = row(&r, &r.select("alice", ip(), &own()).await.unwrap());
    assert_eq!(select_id(&r, "alice").await, a.id);
    assert_eq!(a.user, "alice");
    assert_eq!(fake.calls.load(SeqCst), 1);
    assert_eq!(*fake.paths.lock().unwrap(), [PathBuf::from("/opt/agent")]);
    // Someone else's session and an unknown one are indistinguishable.
    let theirs = req(Role::Owner, None, Some(&a.id));
    assert_eq!(err(&r, "bob", &theirs).await, Some(E::Forbidden));
    let unknown = req(Role::Owner, None, Some("x"));
    assert_eq!(err(&r, "bob", &unknown).await, Some(E::Forbidden));
    let named = req(Role::Owner, Some(SessionKind::Virtual), Some(&a.id));
    assert!(r.select("alice", ip(), &named).await.is_ok());
    let viewer = req(Role::Viewer, None, None);
    let console = req(Role::Owner, Some(SessionKind::Console), None);
    assert_eq!(err(&r, "alice", &viewer).await, Some(E::Unsupported));
    assert_eq!(err(&r, "bob", &console).await, Some(E::Unsupported));
    assert_eq!(fake.calls.load(SeqCst), 1);
}

#[cfg(unix)]
#[tokio::test]
async fn failed_or_panicking_create_cools_down_that_user_only() {
    tokio::time::pause();
    for panics in [false, true] {
        let (r, fake) = setup(None);
        fake.mode.store(if panics { 2 } else { 1 }, SeqCst);
        assert_eq!(err(&r, "alice", &own()).await, Some(E::Unavailable));
        assert_eq!(err(&r, "alice", &own()).await, Some(E::Unavailable));
        assert_eq!(fake.calls.load(SeqCst), 1); // refused without calling the platform
        fake.mode.store(0, SeqCst);
        assert!(r.select("bob", ip(), &own()).await.is_ok());
        tokio::time::advance(COOL_DOWN + Duration::from_secs(1)).await;
        assert!(r.select("alice", ip(), &own()).await.is_ok());
        assert_eq!(fake.calls.load(SeqCst), 3);
    }
}

#[cfg(unix)]
#[tokio::test]
async fn a_failed_or_panicking_create_logs_one_line_and_a_good_one_none() {
    use crate::log::capture;
    for (mode, why) in [(1, "fake create fails"), (2, "fake create panics")] {
        capture::start();
        let (r, fake) = setup(None);
        fake.mode.store(mode, SeqCst);
        assert_eq!(err(&r, "alice", &own()).await, Some(E::Unavailable));
        let lines = capture::take();
        assert_eq!(lines.len(), 1, "{lines:?}");
        let head = "WARN jdv::sessions: session s1 for alice: create failed: ";
        assert!(
            lines[0].starts_with(head) && lines[0].contains(why),
            "{lines:?}"
        );
    }
    capture::start();
    let (r, _fake) = setup(None);
    assert!(r.select("alice", ip(), &own()).await.is_ok());
    assert_eq!(capture::take(), Vec::<String>::new());
}

#[cfg(unix)]
#[tokio::test]
async fn other_users_proceed_while_a_create_blocks_and_same_user_waits_then_attaches() {
    let gate = Arc::new(Barrier::new(2));
    let (r, fake) = setup(Some(gate.clone()));
    let first = tokio::spawn(r.select("alice", ip(), &own()));
    called(&fake, 1).await;
    // A second connection of the same user waits; it does not start a second create.
    let mut second = Box::pin(r.select("alice", ip(), &own()));
    let waited = tokio::time::timeout(Duration::from_millis(50), &mut second).await;
    assert!(waited.is_err());
    // Another user's select completes while alice's create is still blocked.
    let bob = r.select("bob", ip(), &own()).await.unwrap();
    assert!(row(&r, &bob).user == "bob" && !first.is_finished());
    release(gate).await;
    let (first, second) = (first.await.unwrap(), second.await.unwrap());
    // Both attach to the one created session (the older may find itself superseded).
    assert_eq!(row(&r, &second).user, "alice");
    let same = |a: Attached| Arc::ptr_eq(&a.channel, &second.channel);
    assert!(first.map_or_else(|e| e == E::Superseded, same));
    assert_eq!(fake.calls.load(SeqCst), 2);
}

#[cfg(unix)]
#[tokio::test]
async fn supersede_signals_the_older_holder_and_waiters_resolve_in_call_order() {
    let (r, _) = setup(None);
    let mut older = r.select("alice", ip(), &own()).await.unwrap();
    let mut newer = r.select("alice", ip(), &own()).await.unwrap();
    assert!(older.superseded.try_recv().is_ok());
    assert!(
        newer.superseded.try_recv().is_err(),
        "the holder is not signalled"
    );
    // Two waiters on one create: whichever wakes first, the later call ends up holding.
    let gate = Arc::new(Barrier::new(2));
    let (r, fake) = setup(Some(gate.clone()));
    let (a, b) = (
        tokio::spawn(r.select("alice", ip(), &own())),
        tokio::spawn(r.select("alice", ip(), &own())),
    );
    called(&fake, 1).await;
    release(gate).await;
    let (a, mut b) = (a.await.unwrap(), b.await.unwrap().unwrap());
    assert!(b.superseded.try_recv().is_err());
    match a {
        Ok(mut a) => assert!(a.superseded.try_recv().is_ok()),
        Err(e) => assert_eq!(e, E::Superseded),
    }
}

#[cfg(unix)]
#[tokio::test]
async fn dropping_a_select_mid_create_does_not_stop_the_create() {
    let gate = Arc::new(Barrier::new(2));
    let (r, fake) = setup(Some(gate.clone()));
    let first = tokio::spawn(r.select("alice", ip(), &own()));
    called(&fake, 1).await;
    first.abort();
    let _ = first.await;
    let second = tokio::spawn(r.select("alice", ip(), &own()));
    release(gate).await;
    assert_eq!(row(&r, &second.await.unwrap().unwrap()).user, "alice");
    assert_eq!(fake.calls.load(SeqCst), 1);
}

/// A user left `Ready(id)` for a session that has ended is not stranded.
#[cfg(unix)]
#[tokio::test]
async fn a_ready_user_whose_session_is_gone_gets_a_new_one() {
    let (r, fake) = setup(None);
    let a = select_id(&r, "alice").await;
    r.lock().sessions.clear(); // the stuck state, set up directly
    assert_ne!(select_id(&r, "alice").await, a);
    assert_eq!(fake.calls.load(SeqCst), 2);
}

/// A token store with one token for alice, the token, and its `Revoker`.
fn store() -> (Arc<Mutex<crate::tokens::Tokens>>, [u8; 32], Revoker) {
    let tokens = Arc::new(Mutex::new(crate::tokens::Tokens::default()));
    let now = std::time::Instant::now();
    let tok = crate::sign_in::lock(&tokens)
        .issue("alice", 1000, now)
        .unwrap();
    let rv = Revoker::new(tokens.clone(), &tok);
    (tokens, tok, rv)
}

fn live(tokens: &Mutex<crate::tokens::Tokens>, tok: &[u8; 32]) -> bool {
    let now = std::time::Instant::now();
    crate::sign_in::lock(tokens).remaining(tok, now).is_some()
}

/// The holder's token is revoked by the time `close`
/// returns, before the holder has run, so no select can come in between.
#[cfg(unix)]
#[tokio::test(start_paused = true)]
async fn when_close_returns_the_holders_token_is_revoked() {
    let (r, _fake) = setup(None);
    let (tokens, tok, rv) = store();
    let a = r.select_as("alice", 1000, ip(), &own(), rv).await.unwrap();
    assert!(live(&tokens, &tok));
    assert!(r.closes(&row(&r, &a).id));
    assert!(!live(&tokens, &tok));
    drop(a);
}

/// Only a final end with a holder listening revokes.
#[cfg(unix)]
#[tokio::test(start_paused = true)]
async fn a_failure_shutdown_all_and_a_close_after_the_detach_revoke_nothing() {
    let (r, _fake) = setup(None);
    let (tokens, tok, rv) = store();
    let a = r.select_as("alice", 1000, ip(), &own(), rv).await.unwrap();
    (a.end)(); // Gone::Failed
    assert!(live(&tokens, &tok), "a failure");
    drop(a);
    let (r, _fake) = setup(None);
    let (tokens, tok, rv) = store();
    let a = r.select_as("alice", 1000, ip(), &own(), rv).await.unwrap();
    r.shutdown_all().await;
    assert!(live(&tokens, &tok), "shutdown_all");
    drop(a);
    let (r, _fake) = setup(None);
    let (tokens, tok, rv) = store();
    let a = r.select_as("alice", 1000, ip(), &own(), rv).await.unwrap();
    let id = row(&r, &a).id;
    drop(a); // the page detaches
    assert!(r.closes(&id));
    assert!(live(&tokens, &tok), "a close after the detach");
}

/// #1198: a select that passed `serve`'s check before
/// the store revoked its token creates, attaches and supersedes nothing.
#[cfg(unix)]
#[tokio::test]
async fn a_step_after_the_store_revokes_the_token_is_token_dead() {
    let (r, fake) = setup(None);
    let (tokens, tok, rv) = store();
    crate::sign_in::lock(&tokens).revoke(&tok);
    let got = r.step("alice", 1000, ip(), &own(), 1, &rv).map(|o| o.err());
    assert_eq!(got, Some(Some(E::TokenDead)));
    tokio::task::yield_now().await;
    assert_eq!(fake.calls.load(SeqCst), 0);
    assert!(
        r.lock().users.is_empty() && r.list().is_empty(),
        "nothing registered"
    );
    // With a session held on a live token: the dead one neither attaches nor supersedes.
    let (_, _, live_rv) = store();
    let mut a = r
        .select_as("alice", 1000, ip(), &own(), live_rv)
        .await
        .unwrap();
    let got = r
        .step("alice", 1000, ip(), &own(), u64::MAX, &rv)
        .map(|o| o.err());
    assert_eq!(got, Some(Some(E::TokenDead)));
    assert!(a.superseded.try_recv().is_err(), "the holder is not let go");
    assert_eq!(r.lock().sessions.values().next().unwrap().attaches, 1);
    assert_eq!(fake.calls.load(SeqCst), 1);
}

/// A session keeps the uid it was created as, and
/// a select of its name with another uid is refused, own or named, superseding no one, with
/// one `select refused` line each; the session's uid still attaches.
#[cfg(unix)]
#[tokio::test]
async fn a_select_of_another_uid_is_forbidden_and_the_holder_kept() {
    use crate::log::capture;
    let (r, fake) = setup(None);
    let mut a = r.select("alice", ip(), &own()).await.unwrap();
    assert_eq!(*fake.uids.lock().unwrap(), [1000]);
    let id = row(&r, &a).id;
    // The name's account re-created as 1001 (a select re-reads it).
    fake.account_is("alice", Ok(("alice", 1001)));
    for q in [own(), req(Role::Owner, None, Some(&id))] {
        capture::start();
        let tokens = Arc::new(Mutex::new(crate::tokens::Tokens::default()));
        let now = std::time::Instant::now();
        let tok = crate::sign_in::lock(&tokens).issue("alice", 1001, now);
        let rv = Revoker::new(tokens, &tok.unwrap());
        let got = r.select_as("alice", 1001, ip(), &q, rv).await.err();
        assert_eq!(got, Some(E::Forbidden), "{q:?}");
        assert!(a.superseded.try_recv().is_err(), "the holder is kept");
        let lines = capture::take().into_iter();
        let lines: Vec<_> = lines.filter(|l| l.contains(" jdv::auth: ")).collect();
        let want = format!(
            r#"WARN jdv::auth: select refused from=192.0.2.1 session={id} session_uid=1000 uid=1001 user="alice""#
        );
        assert_eq!(lines, [want]);
    }
    fake.account_is("alice", Ok(("alice", 1000)));
    let b = r.select("alice", ip(), &own()).await.unwrap();
    assert!(Arc::ptr_eq(&a.channel, &b.channel), "1000 attaches");
    assert!(a.superseded.try_recv().is_ok());
    assert_eq!(*fake.uids.lock().unwrap(), [1000]);
}

/// A platform that doesn't answer the allow-list refuses every account.
#[test]
fn the_allow_list_refuses_by_default() {
    struct Bare;
    impl Platform for Bare {
        fn account(&self, user: &str) -> io::Result<(String, u32)> {
            Ok((user.to_owned(), 1000))
        }
        fn create(&self, _: &str, _: u32, _: &str, _: &Path, _: IpAddr) -> io::Result<Created> {
            Err(io::ErrorKind::Unsupported.into())
        }
    }
    assert!(!Bare.allowed("alice", 1000).unwrap_or(false));
}

/// A user taken out of the allowed groups after its sign-in is refused at its next select, own or named,
/// with a `select refused` line holding `reason=group`; so is one whose lookup fails. The holder is kept and
/// nothing is created; a member attaches, and root is under `--allow-root` alone.
#[cfg(unix)]
#[tokio::test]
async fn a_select_outside_the_allowed_groups_is_forbidden() {
    use crate::log::capture;
    let (r, fake) = setup(None);
    let mut a = r.select("alice", ip(), &own()).await.unwrap();
    let id = row(&r, &a).id;
    for outside in [None, Some(io::ErrorKind::Other)] {
        fake.outside.lock().unwrap().insert("alice".into(), outside);
        for q in [own(), req(Role::Owner, None, Some(&id))] {
            capture::start();
            let got = r.select("alice", ip(), &q).await.err();
            assert_eq!(got, Some(E::Forbidden), "{outside:?} {q:?}");
            assert!(a.superseded.try_recv().is_err(), "the holder is kept");
            let lines = capture::take().into_iter();
            let lines: Vec<_> = lines.filter(|l| l.contains(" jdv::auth: ")).collect();
            let want = r#"WARN jdv::auth: select refused from=192.0.2.1 reason=group uid=1000 user="alice""#;
            assert_eq!(lines, [want]);
        }
    }
    fake.outside.lock().unwrap().clear();
    let b = r.select("alice", ip(), &own()).await.unwrap();
    assert!(Arc::ptr_eq(&a.channel, &b.channel), "a member attaches");
    // Root, outside every group, attaches with a token of uid 0.
    fake.account_is("root", Ok(("root", 0)));
    fake.outside.lock().unwrap().insert("root".into(), None);
    let tokens = Arc::new(Mutex::new(crate::tokens::Tokens::default()));
    let tok = crate::sign_in::lock(&tokens).issue("root", 0, std::time::Instant::now());
    let rv = Revoker::new(tokens, &tok.unwrap());
    assert!(r.select_as("root", 0, ip(), &own(), rv).await.is_ok());
    assert_eq!(fake.calls.load(SeqCst), 2);
}

/// The connection path takes any `Client`. The upgrade (upgrade.rs), the
/// impls (liveness.rs, sent_message_count.rs) and the no-sign-in mode (no_sign_in_server.rs, main.rs's `run_no_sign_in`) may
/// name the WebSocket type; these files' code above their tests may not.
#[test]
fn connection_path_never_names_the_websocket() {
    let files = [
        ("auth.rs", include_str!("../auth.rs"), "fn authenticate<"),
        (
            "handshake.rs",
            include_str!("../handshake.rs"),
            "fn negotiate<",
        ),
        ("handshake.rs", include_str!("../handshake.rs"), "fn run<"),
        (
            "lifecycle.rs",
            include_str!("../lifecycle.rs"),
            "fn attach<",
        ),
        ("sessions.rs", include_str!("../sessions.rs"), "fn serve<"),
    ];
    for (name, src, sig) in files {
        // Earlier `#[cfg(test)]` items sit above the tests module: cut at the one that opens it.
        let cut = [
            "#[cfg(test)]\nmod tests",
            "#[cfg(test)]\npub(crate) mod tests",
        ]
        .iter()
        .find_map(|m| src.find(m))
        .unwrap_or_else(|| panic!("{name}: the tests module opener"));
        let code = &src[..cut];
        assert!(code.contains(sig), "{name} holds `{sig}`");
        assert!(!code.contains("WsTransport"), "{name} names WsTransport");
    }
}

pub(crate) mod serving {
    use super::*;
    use crate::capability::Capability;
    use crate::sign_in::lock;
    use crate::tokens::Tokens;
    use futures_util::{SinkExt, StreamExt};
    use jdv_proto::control::{ClockSync, ErrorMessage, Hello};
    use jdv_proto::header::{HEADER_LEN, Header};
    use jdv_proto::registry::Direction;
    use jdv_proto::testing::message;
    use tokio::io::{DuplexStream, duplex};
    use tokio::task::JoinHandle;
    use tokio_tungstenite::WebSocketStream;
    use tokio_tungstenite::tungstenite::Message;
    use tokio_tungstenite::tungstenite::protocol::Role as WsRole;

    pub(crate) type Client = WebSocketStream<DuplexStream>;

    pub(crate) fn binary(m: Vec<u8>) -> Message {
        Message::Binary(m.into())
    }

    /// A channel-0 message with the header as given: for a type the registry lacks, and for the lifecycle's
    /// and the Windows supervisor's tests.
    pub(crate) fn msg(message_type: u16, flags: u8, body: &[u8]) -> Message {
        binary(encode_message(channel::CONTROL, message_type, flags, body))
    }

    fn ty(b: &[u8]) -> u16 {
        Header::decode(b).unwrap().message_type
    }

    /// Answers a `clock_sync` frame.
    async fn answer(c: &mut Client, b: &[u8]) {
        let mut ck = ClockSync::decode(&b[HEADER_LEN..]).unwrap();
        (ck.t2_us, ck.t3_us) = (Some(1), Some(2));
        let _ = c
            .send(binary(message(message_type::CLOCK_SYNC, &ck.encode())))
            .await;
    }

    /// Next message but `clock_sync` and an attach's `layout` as (type, body); `None` at the end.
    pub(crate) async fn next_answering(c: &mut Client) -> Option<(u16, Vec<u8>)> {
        loop {
            match c.next().await? {
                Ok(Message::Binary(b)) if ty(&b) == message_type::CLOCK_SYNC => answer(c, &b).await,
                Ok(Message::Binary(b)) if ty(&b) == message_type::LAYOUT => {}
                Ok(Message::Binary(b)) => return Some((ty(&b), b[HEADER_LEN..].to_vec())),
                Ok(Message::Close(_)) | Err(_) => return None,
                Ok(_) => {}
            }
        }
    }

    /// Authenticates and negotiates as alice, then serves on `reg`.
    #[cfg(unix)]
    async fn start(reg: Reg) -> (JoinHandle<()>, Client) {
        start_with(reg, Codec::Vp9).await
    }

    /// `start` with `codec` as the one the client and the host both have.
    #[cfg(unix)]
    pub(crate) async fn start_with(reg: Reg, codec: Codec) -> (JoinHandle<()>, Client) {
        let tokens = Arc::new(Mutex::new(Tokens::default()));
        start_on(reg, codec, tokens).await.1
    }

    /// `start_with` on the token store `tokens`: the issued token, and the connection.
    #[cfg(unix)]
    pub(crate) async fn start_on(
        reg: Reg,
        codec: Codec,
        tokens: Arc<Mutex<Tokens>>,
    ) -> ([u8; 32], (JoinHandle<()>, Client)) {
        start_after(reg, codec, tokens, 0).await
    }

    /// `start_on`, sending `strays` unsolicited `clock_sync`s between `auth_ok` and `hello`.
    #[cfg(unix)]
    async fn start_after(
        reg: Reg,
        codec: Codec,
        tokens: Arc<Mutex<Tokens>>,
        strays: usize,
    ) -> ([u8; 32], (JoinHandle<()>, Client)) {
        let tok = lock(&tokens)
            .issue("alice", 1000, std::time::Instant::now())
            .unwrap();
        (tok, start_as(reg, codec, tokens, tok, strays).await)
    }

    /// `start_on` with `tok`, a token already issued in `tokens`: one more connection on it.
    #[cfg(unix)]
    pub(crate) async fn start_again(
        reg: Reg,
        codec: Codec,
        tokens: Arc<Mutex<Tokens>>,
        tok: [u8; 32],
    ) -> (JoinHandle<()>, Client) {
        start_as(reg, codec, tokens, tok, 0).await
    }

    /// `start_after` with `tok` already issued, on any platform's registry.
    pub(crate) async fn start_as<P: Platform>(
        reg: Arc<Registry<P>>,
        codec: Codec,
        tokens: Arc<Mutex<Tokens>>,
        tok: [u8; 32],
        strays: usize,
    ) -> (JoinHandle<()>, Client) {
        let (a, b) = duplex(1 << 16);
        let ws = WsTransport::from_raw(a, WsRole::Server, Direction::ServerToClient, None).await;
        let mut client = WebSocketStream::from_raw_socket(b, WsRole::Client, None).await;
        client
            .send(binary(message(message_type::AUTH, &tok)))
            .await
            .unwrap();
        let cap = Capability::with_h264(codec == Codec::H264);
        let (tx, _rx) = oneshot::channel();
        let h = tokio::spawn(async move {
            let origin = Instant::now();
            let (ws, n) = crate::handshake::run(ws, &tokens, cap, true, true, tx, origin, ip())
                .await
                .unwrap();
            serve(ws, n, reg).await;
        });
        assert_eq!(
            next_answering(&mut client).await.unwrap().0,
            message_type::AUTH_OK
        );
        send_n(&mut client, &stray_clock(), strays).await;
        let hello = Hello {
            protocol_version: 2,
            codecs: vec![codec],
            max_resolution: [1920, 1080],
            transport: vec!["websocket-binary-frames".into()],
            extensions: Default::default(),
            audio: vec![],
        };
        let hello = binary(message(message_type::HELLO, &hello.encode()));
        client.send(hello).await.unwrap();
        assert_eq!(
            next_answering(&mut client).await.unwrap().0,
            message_type::WELCOME
        );
        (h, client)
    }

    /// Waits for the create to start, without a timer: a blocking create stops the paused clock.
    #[cfg(unix)]
    async fn started(f: &Fake) {
        while f.calls.load(SeqCst) < 1 {
            tokio::task::yield_now().await;
        }
    }

    pub(crate) fn select(role: &str) -> Message {
        let body = [
            &b"\xa1\x64role"[..],
            &[0x60 + role.len() as u8],
            role.as_bytes(),
        ]
        .concat();
        binary(message(message_type::SESSION_SELECT, &body))
    }

    // One control-rate window (`ControlRate`) for the whole connection.

    /// A decodable `clock_sync` echoing no probe sent: ignored, but a control message.
    fn stray_clock() -> Message {
        let ck = ClockSync {
            seq: 1 << 40,
            t1_us: 0,
            t2_us: Some(1),
            t3_us: Some(2),
        };
        binary(message(message_type::CLOCK_SYNC, &ck.encode()))
    }

    async fn send_n(c: &mut Client, m: &Message, n: usize) {
        for _ in 0..n {
            c.send(m.clone()).await.unwrap();
        }
    }

    /// `error bad_message` comes (within 3 s; other messages are passed over), then the close.
    async fn bad_then_closed(c: &mut Client, h: JoinHandle<()>) {
        let error = async {
            loop {
                let (t, body) = next_answering(c).await.expect("an error before the close");
                if t == message_type::ERROR {
                    return ErrorMessage::decode(&body).unwrap().code;
                }
            }
        };
        let code = tokio::time::timeout(Duration::from_secs(3), error).await;
        assert_eq!(code.expect("an error"), ErrorCode::BadMessage);
        assert!(next_answering(c).await.is_none(), "then the close");
        h.await.unwrap();
    }

    /// A connection attached to alice's started session, 1 s after its last control message.
    #[cfg(unix)]
    async fn attached() -> (JoinHandle<()>, Client, tokio::net::UnixStream) {
        use crate::lifecycle::tests as lt;
        let (r, fake) = setup(None);
        let (h, c) = lt::attach_as(&r, Codec::Vp9).await;
        let mut agent = lt::agent(&fake).await;
        lt::started(&mut agent).await;
        tokio::time::sleep(Duration::from_secs(1)).await;
        (h, c, agent)
    }

    fn stats() -> Message {
        binary(message(message_type::STATS, b"\xa0"))
    }

    /// `serve` answers a `TokenDead` select `bye expired`, not `error internal`.
    /// (A revoke races `serve`'s own `dead` branch, so the outcome is given to its answer here.)
    #[tokio::test]
    async fn serve_answers_a_token_dead_select_bye_expired() {
        let (a, b) = duplex(1 << 16);
        let ws = WsTransport::from_raw(a, WsRole::Server, Direction::ServerToClient, None).await;
        let mut c = WebSocketStream::from_raw_socket(b, WsRole::Client, None).await;
        refused(&ws, E::TokenDead);
        let (t, body) = next_answering(&mut c).await.expect("a bye");
        assert_eq!(
            (t, Bye::decode(&body).unwrap().reason.as_str()),
            (message_type::BYE, "expired")
        );
        assert!(next_answering(&mut c).await.is_none(), "then the close");
    }

    #[cfg(unix)]
    #[tokio::test(start_paused = true)]
    async fn the_window_from_the_handshake_carries_on_after_welcome() {
        let (r, _) = setup(None);
        let tokens = Arc::new(Mutex::new(Tokens::default()));
        let (_, (h, mut c)) = start_after(r, Codec::Vp9, tokens, 150).await;
        send_n(&mut c, &stray_clock(), 60).await;
        bad_then_closed(&mut c, h).await;
    }

    #[cfg(unix)]
    #[tokio::test(start_paused = true)]
    async fn a_session_takes_200_stats_a_second_and_closes_at_the_201st() {
        let (h, mut c, _agent) = attached().await;
        for _ in 0..5 {
            send_n(&mut c, &stats(), 200).await;
            tokio::time::sleep(Duration::from_secs(1)).await;
            assert!(!h.is_finished(), "200 in a second are accepted");
        }
        send_n(&mut c, &stats(), 201).await;
        bad_then_closed(&mut c, h).await;
    }

    #[cfg(unix)]
    #[tokio::test(start_paused = true)]
    async fn a_session_closes_at_the_101st_unknown_type_on_channel_0_in_a_second() {
        let (h, mut c, _agent) = attached().await;
        let unknown = msg(0x00F0, 0, &[0; 8]);
        send_n(&mut c, &unknown, 100).await;
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(!h.is_finished(), "100 in a second are skipped");
        send_n(&mut c, &unknown, 101).await;
        bad_then_closed(&mut c, h).await;
    }

    #[cfg(unix)]
    #[tokio::test(start_paused = true)]
    async fn acks_count_only_to_the_ignored_ack_cap() {
        use jdv_proto::control::TileAck;
        use jdv_proto::media::FrameAck;
        let (h, mut c, _agent) = attached().await;
        let fa = FrameAck {
            frame_seq: 7,
            decoded_us: 0,
        };
        let ta = TileAck {
            tile_seq: 7,
            decoded_us: 0,
        };
        send_n(&mut c, &stats(), 200).await;
        let fa = binary(message(message_type::FRAME_ACK, &fa.encode()));
        send_n(&mut c, &fa, 50).await;
        send_n(
            &mut c,
            &binary(message(message_type::TILE_ACK, &ta.encode())),
            50,
        )
        .await;
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(!h.is_finished(), "acks are not control messages");
        // The 101st ignored ack in the window goes over the cap.
        send_n(&mut c, &fa, 1).await;
        bad_then_closed(&mut c, h).await;
    }

    #[cfg(unix)]
    #[tokio::test(start_paused = true)]
    async fn clocks_and_connection_survive_a_slow_create_then_supersede_says_bye() {
        let gate = Arc::new(Barrier::new(2));
        let (r, fake) = setup(Some(gate.clone()));
        let (h, mut c) = start(r.clone()).await;
        c.send(select("owner")).await.unwrap();
        started(&fake).await;
        // A blocking create holds back the paused clock's auto-advance, so step it by hand.
        let mut last = None;
        for _ in 0..12 {
            tokio::time::advance(Duration::from_secs(1)).await;
            let Some(Ok(Message::Binary(b))) = c.next().await else {
                panic!("connection ended during the create");
            };
            assert_eq!(ty(&b), message_type::CLOCK_SYNC);
            let seq = ClockSync::decode(&b[HEADER_LEN..]).unwrap().seq;
            assert!(last.is_none_or(|l| seq == l + 1), "one clock per second");
            last = Some(seq);
            answer(&mut c, &b).await;
        }
        assert!(!h.is_finished());
        release(gate).await;
        // A newer connection of the same user supersedes this one, whichever attaches first.
        let newer = r.select("alice", ip(), &own()).await;
        let (t, body) = next_answering(&mut c).await.expect("bye");
        assert_eq!(t, message_type::BYE);
        assert_eq!(Bye::decode(&body).unwrap().reason, "superseded");
        assert!(next_answering(&mut c).await.is_none(), "then the close");
        h.await.unwrap();
        drop(newer);
        assert_eq!(fake.calls.load(SeqCst), 1);
    }

    #[cfg(unix)]
    #[tokio::test(start_paused = true)]
    async fn refused_select_gets_error_then_close() {
        let (r, _) = setup(None);
        let (h, mut c) = start(r).await;
        c.send(select("viewer")).await.unwrap();
        let (t, body) = next_answering(&mut c).await.expect("error");
        assert_eq!(t, message_type::ERROR);
        assert_eq!(
            ErrorMessage::decode(&body).unwrap().code,
            ErrorCode::Unsupported
        );
        assert!(next_answering(&mut c).await.is_none(), "then the close");
        h.await.unwrap();
    }

    #[cfg(unix)]
    #[tokio::test(start_paused = true)]
    async fn disconnect_mid_create_still_registers_the_session() {
        let gate = Arc::new(Barrier::new(2));
        let (r, fake) = setup(Some(gate.clone()));
        let (h, mut c) = start(r.clone()).await;
        c.send(select("owner")).await.unwrap();
        started(&fake).await;
        drop((c, h));
        release(gate).await;
        let a = r.select("alice", ip(), &own()).await.unwrap();
        assert_eq!(row(&r, &a).user, "alice");
        assert_eq!(fake.calls.load(SeqCst), 1);
    }

    /// A token revoked while its select waits on the create: the `bye expired` comes at the
    /// revoke, before the create ends.
    #[cfg(unix)]
    #[tokio::test(start_paused = true)]
    async fn a_token_revoked_during_the_create_gets_bye_expired_and_no_start() {
        use crate::lifecycle::tests as lt;
        let gate = Arc::new(Barrier::new(2));
        let (r, fake) = setup(Some(gate.clone()));
        let tokens = Arc::new(Mutex::new(Tokens::default()));
        let (tok, (h, mut c)) = start_on(r.clone(), Codec::Vp9, tokens.clone()).await;
        c.send(select("owner")).await.unwrap();
        started(&fake).await;
        lock(&tokens).revoke(&tok);
        // The blocking create stops the paused clock, so the wait is bounded by hand; the
        // gate opens before any assert, or a failure would wait on the create for ever.
        let told = tokio::select! {
            biased;
            r = lt::bye_reason(&mut c) => Some(r),
            () = async {
                for _ in 0..30 {
                    tokio::time::advance(Duration::from_millis(100)).await;
                }
            } => None,
        };
        release(gate).await;
        assert_eq!(told.as_deref(), Some("expired"), "during the create");
        assert!(next_answering(&mut c).await.is_none(), "then the close");
        h.await.unwrap();
        let mut agent = lt::agent(&fake).await;
        assert_eq!(lt::sent(&mut agent).await, Vec::<u16>::new(), "no start");
        assert_eq!(
            (r.count(), fake.calls.load(SeqCst)),
            (1, 1),
            "still registered"
        );
    }

    /// A connection left after `welcome` closes when its token is
    /// revoked, and nothing is created.
    #[cfg(unix)]
    #[tokio::test(start_paused = true)]
    async fn a_revoke_after_welcome_gets_bye_expired_and_creates_nothing() {
        use crate::lifecycle::tests as lt;
        let (r, fake) = setup(None);
        let tokens = Arc::new(Mutex::new(Tokens::default()));
        let (tok, (h, mut c)) = start_on(r, Codec::Vp9, tokens.clone()).await;
        lock(&tokens).revoke(&tok);
        let told = tokio::time::timeout(Duration::from_secs(5), lt::bye_reason(&mut c)).await;
        assert_eq!(told.expect("a bye"), "expired");
        assert!(next_answering(&mut c).await.is_none(), "then the close");
        h.await.unwrap();
        assert_eq!(fake.calls.load(SeqCst), 0);
    }

    fn bye(reason: &str) -> Message {
        let body = Bye {
            reason: reason.into(),
        };
        binary(message(message_type::BYE, &body.encode()))
    }

    fn valid(tokens: &Mutex<Tokens>, tok: &[u8; 32]) -> bool {
        let open = lock(tokens).open(tok, std::time::Instant::now());
        matches!(open, crate::tokens::Open::Opened(..))
    }

    /// `bye sign_out` after `welcome` revokes the token and closes
    /// with no reply; a second connection on the token gets `bye expired`.
    #[cfg(unix)]
    #[tokio::test(start_paused = true)]
    async fn bye_logout_after_welcome_revokes_and_closes_without_a_reply() {
        use crate::lifecycle::tests as lt;
        let (r, fake) = setup(None);
        let tokens = Arc::new(Mutex::new(Tokens::default()));
        let (tok, (h, mut c)) = start_on(r.clone(), Codec::Vp9, tokens.clone()).await;
        let (h2, mut c2) = start_again(r, Codec::Vp9, tokens.clone(), tok).await;
        crate::log::capture::start();
        c.send(bye("sign_out")).await.unwrap();
        let next = tokio::time::timeout(Duration::from_secs(5), next_answering(&mut c));
        assert_eq!(next.await.expect("the close"), None, "no reply");
        h.await.unwrap();
        // The revoke's audit line, through lifecycle's one helper.
        let why = r#"token revoked from=192.0.2.1 why=sign_out user="alice""#;
        assert_eq!(lt::audit(&tok), [format!("INFO jdv::auth: {why}")]);
        let told = tokio::time::timeout(Duration::from_secs(5), lt::bye_reason(&mut c2)).await;
        assert_eq!(told.expect("a bye"), "expired");
        assert!(next_answering(&mut c2).await.is_none(), "then the close");
        h2.await.unwrap();
        assert!(!valid(&tokens, &tok), "revoked");
        assert_eq!(fake.calls.load(SeqCst), 0);
    }

    /// `bye sign_out` while the select waits on the create: the
    /// token is revoked at once, and the registry still finishes and registers the create.
    #[cfg(unix)]
    #[tokio::test(start_paused = true)]
    async fn bye_logout_during_the_create_revokes_and_the_session_registers() {
        let gate = Arc::new(Barrier::new(2));
        let (r, fake) = setup(Some(gate.clone()));
        let tokens = Arc::new(Mutex::new(Tokens::default()));
        let (tok, (h, mut c)) = start_on(r.clone(), Codec::Vp9, tokens.clone()).await;
        c.send(select("owner")).await.unwrap();
        started(&fake).await;
        c.send(bye("sign_out")).await.unwrap();
        // The blocking create stops the paused clock, so the wait is bounded by hand; the
        // gate opens before any assert, or a failure would wait on the create for ever.
        let closed = tokio::select! {
            biased;
            m = next_answering(&mut c) => Some(m),
            () = async {
                for _ in 0..30 {
                    tokio::time::advance(Duration::from_millis(100)).await;
                }
            } => None,
        };
        let revoked = !valid(&tokens, &tok);
        release(gate).await;
        assert_eq!(
            closed,
            Some(None),
            "a close with no reply, during the create"
        );
        assert!(revoked, "revoked during the create");
        h.await.unwrap();
        let a = r.select("alice", ip(), &own()).await.unwrap();
        assert_eq!(row(&r, &a).user, "alice");
        assert_eq!(fake.calls.load(SeqCst), 1);
    }

    /// A `bye` with another reason stays `bad_message`.
    #[cfg(unix)]
    #[tokio::test(start_paused = true)]
    async fn bye_with_another_reason_after_welcome_gets_bad_message() {
        let (r, _) = setup(None);
        let tokens = Arc::new(Mutex::new(Tokens::default()));
        let (tok, (h, mut c)) = start_on(r, Codec::Vp9, tokens.clone()).await;
        c.send(bye("x")).await.unwrap();
        bad_then_closed(&mut c, h).await;
        assert!(valid(&tokens, &tok), "not revoked");
    }

    /// The `error` a refused select gets, then the close.
    pub(crate) async fn error_then_closed(c: &mut Client, h: JoinHandle<()>) -> ErrorCode {
        let (t, body) = next_answering(c).await.expect("an error");
        assert_eq!(t, message_type::ERROR);
        assert!(next_answering(c).await.is_none(), "then the close");
        h.await.unwrap();
        ErrorMessage::decode(&body).unwrap().code
    }

    /// A token of (alice, 1000) whose account is now
    /// (alice, 1001), gone, or `Alice`'s, gets `error auth_failed` and a close, is revoked
    /// with one `why=account` line, and nothing is created.
    #[cfg(unix)]
    #[tokio::test(start_paused = true)]
    async fn a_select_whose_account_is_gone_or_re_created_revokes_the_token() {
        use crate::lifecycle::tests as lt;
        let gone = Err(io::ErrorKind::NotFound);
        for now in [Ok(("alice", 1001)), gone, Ok(("Alice", 1000))] {
            let (r, fake) = setup(None);
            fake.account_is("alice", now);
            let tokens = Arc::new(Mutex::new(Tokens::default()));
            let (tok, (h, mut c)) = start_on(r, Codec::Vp9, tokens.clone()).await;
            crate::log::capture::start();
            c.send(select("owner")).await.unwrap();
            let code = error_then_closed(&mut c, h).await;
            assert_eq!(code, ErrorCode::AuthFailed, "{now:?}");
            let why = r#"token revoked from=192.0.2.1 why=account user="alice""#;
            assert_eq!(lt::audit(&tok), [format!("INFO jdv::auth: {why}")]);
            assert!(!valid(&tokens, &tok), "revoked: {now:?}");
            assert_eq!(fake.calls.load(SeqCst), 0, "no create: {now:?}");
        }
    }

    /// A lookup that fails otherwise is `error internal` and the
    /// token stays live; once it matches again, the token's select attaches.
    #[cfg(unix)]
    #[tokio::test(start_paused = true)]
    async fn a_failed_account_lookup_gets_error_internal_and_the_token_stays_live() {
        use crate::lifecycle::tests as lt;
        let (r, fake) = setup(None);
        fake.account_is("alice", Err(io::ErrorKind::Other));
        let tokens = Arc::new(Mutex::new(Tokens::default()));
        let (tok, (h, mut c)) = start_on(r.clone(), Codec::Vp9, tokens.clone()).await;
        c.send(select("owner")).await.unwrap();
        assert_eq!(error_then_closed(&mut c, h).await, ErrorCode::Internal);
        assert!(valid(&tokens, &tok), "not revoked");
        assert_eq!(fake.calls.load(SeqCst), 0);
        fake.account_is("alice", Ok(("alice", 1000)));
        let (_h, mut c) = start_again(r, Codec::Vp9, tokens, tok).await;
        c.send(select("owner")).await.unwrap();
        let mut agent = lt::agent(&fake).await;
        lt::started(&mut agent).await;
    }

    /// A connection left after `welcome`, answering every `clock_sync`,
    /// gets `bye expired` at the token's 12 h limit.
    #[cfg(unix)]
    #[tokio::test(start_paused = true)]
    async fn one_left_after_welcome_gets_bye_expired_at_12h() {
        use crate::lifecycle::tests as lt;
        let (r, fake) = setup(None);
        let (h, mut c) = start(r).await;
        let t0 = Instant::now();
        let h12 = Duration::from_secs(12 * 3600);
        let told = tokio::time::timeout(h12 + Duration::from_secs(60), lt::bye_reason(&mut c));
        assert_eq!(told.await.expect("a bye"), "expired");
        // The token's age on the real clock is a few ms by now.
        assert!(t0.elapsed() <= h12 && t0.elapsed() > h12 - Duration::from_secs(1));
        assert!(next_answering(&mut c).await.is_none(), "then the close");
        h.await.unwrap();
        assert_eq!(fake.calls.load(SeqCst), 0);
    }

    /// jdvd's stop ends both sessions, the attached one's connection with `bye shutdown`,
    /// and each kill hook runs as its agent exits.
    #[cfg(unix)]
    #[tokio::test]
    async fn shutdown_all_ends_every_session_and_says_bye_to_the_attached_one() {
        use crate::lifecycle::tests as lt;
        let (r, fake) = setup(None);
        let (h, mut c) = lt::attach_as(&r, Codec::Vp9).await;
        let mut alice = lt::agent(&fake).await;
        lt::started(&mut alice).await;
        drop(r.select("bob", ip(), &own()).await.unwrap());
        let bob = lt::agent(&fake).await;
        let t = Instant::now();
        let reg = r.clone();
        let stop = tokio::spawn(async move { reg.shutdown_all().await });
        assert_eq!(lt::bye_reason(&mut c).await, "shutdown");
        assert!(next_answering(&mut c).await.is_none(), "then the close");
        h.await.unwrap();
        assert_eq!(lt::read(&mut alice).await, (PAUSE, vec![]));
        for mut a in [alice, bob] {
            assert_eq!(lt::read(&mut a).await, (SHUTDOWN, vec![]));
            drop(a); // the agent exits
        }
        stop.await.unwrap();
        assert!(
            t.elapsed() < SHUTDOWN_GRACE,
            "each hook ran as its agent exited"
        );
        assert_eq!((fake.kills.load(SeqCst), r.count()), (2, 0));
    }

    #[cfg(unix)]
    #[tokio::test(start_paused = true)]
    async fn an_agent_that_ignores_shutdown_has_its_hook_run_at_5s() {
        use crate::lifecycle::tests as lt;
        let (r, fake) = setup(None);
        drop(r.select("alice", ip(), &own()).await.unwrap());
        let mut a = lt::agent(&fake).await;
        let t = Instant::now();
        let reg = r.clone();
        let stop = tokio::spawn(async move { reg.shutdown_all().await });
        tokio::time::sleep(SHUTDOWN_GRACE - Duration::from_millis(1)).await;
        assert_eq!(fake.kills.load(SeqCst), 0);
        stop.await.unwrap();
        assert_eq!(t.elapsed(), SHUTDOWN_GRACE);
        assert_eq!(fake.kills.load(SeqCst), 1);
        assert_eq!(lt::read(&mut a).await, (SHUTDOWN, vec![]));
    }

    /// spec/local-channel.md §1.2: the watcher's idle end queues `shutdown` and runs the
    /// kill hook when the agent exits, not at once, so the agent can release what it holds.
    #[cfg(unix)]
    #[tokio::test(start_paused = true)]
    async fn an_idle_end_waits_for_the_agents_exit() {
        use crate::lifecycle::{TICK, tests as lt};
        let idle = Duration::from_secs(60);
        let cfg = Config {
            idle_timeout: Some(idle),
            ..Config::default()
        };
        let (_, fake) = setup(None);
        let r = Arc::new(Registry::new(fake.clone(), "/opt/agent".into()).with_config(cfg));
        let t = Instant::now();
        drop(r.select("alice", ip(), &own()).await.unwrap());
        let mut a = lt::agent(&fake).await;
        assert_eq!(lt::read(&mut a).await, (SHUTDOWN, vec![]));
        // The idle time runs from the first look that found nothing attached, after the one that saw the attach.
        assert!(t.elapsed() >= idle && t.elapsed() <= idle + 2 * TICK);
        assert_eq!(r.count(), 0, "unregistered at the end");
        tokio::time::sleep(SHUTDOWN_GRACE / 2).await;
        assert_eq!(fake.kills.load(SeqCst), 0, "the agent still has its time");
        let exit = Instant::now();
        drop(a); // the agent exits
        lt::ended(&fake).await;
        assert!(exit.elapsed() < TICK, "the hook ran as the agent exited");
        assert_eq!(fake.kills.load(SeqCst), 1);
    }

    /// `jdv session close` gives the agent its 5 s after `shutdown`, then the kill hook runs.
    #[cfg(unix)]
    #[tokio::test(start_paused = true)]
    async fn a_session_close_kills_after_5_s_when_the_agent_stays() {
        use crate::lifecycle::tests as lt;
        let (r, fake) = setup(None);
        let id = select_id(&r, "alice").await;
        let mut a = lt::agent(&fake).await;
        let t = Instant::now();
        assert!(r.closes(&id));
        assert_eq!(r.count(), 0, "unregistered at once");
        assert_eq!(lt::read(&mut a).await, (SHUTDOWN, vec![]));
        tokio::time::sleep(SHUTDOWN_GRACE - Duration::from_millis(1)).await;
        assert_eq!(fake.kills.load(SeqCst), 0);
        lt::ended(&fake).await;
        // `ended` looks once a millisecond.
        let ms = Duration::from_millis(1);
        assert!(t.elapsed() >= SHUTDOWN_GRACE && t.elapsed() <= SHUTDOWN_GRACE + ms);
        assert_eq!(fake.kills.load(SeqCst), 1);
        drop(a);
    }

    /// An agent failure (the holder's `end`) and an exit the platform reported, a final one
    /// included, keep the immediate kill: such an agent has nothing to release.
    #[cfg(unix)]
    #[tokio::test(start_paused = true)]
    async fn an_agent_error_still_kills_at_once() {
        use crate::lifecycle::tests as lt;
        let (r, fake) = setup(None);
        let a = r.select("alice", ip(), &own()).await.unwrap();
        let _agent = lt::agent(&fake).await;
        let t = Instant::now();
        (a.end)(); // Gone::Failed
        lt::ended(&fake).await;
        assert!(t.elapsed() < SHUTDOWN_GRACE, "{:?}", t.elapsed());
        for end in [End::Failed, End::Final] {
            let (r, fake) = setup(None);
            let _a = r.select("alice", ip(), &own()).await.unwrap();
            let _agent = lt::agent(&fake).await;
            let t = Instant::now();
            lt::exit(&fake, end);
            lt::ended(&fake).await;
            assert!(t.elapsed() < SHUTDOWN_GRACE, "{end:?}: {:?}", t.elapsed());
        }
    }

    #[cfg(unix)]
    #[tokio::test(start_paused = true)]
    async fn shutdown_all_without_sessions_returns_at_once() {
        let (r, _) = setup(None);
        let t = Instant::now();
        r.shutdown_all().await;
        assert_eq!(t.elapsed(), Duration::ZERO);
    }

    #[tokio::test]
    async fn superseded_takes_any_client() {
        let (a, b) = duplex(1 << 16);
        let mut ws =
            WsTransport::from_raw(a, WsRole::Server, Direction::ServerToClient, None).await;
        ws.auth_done();
        let mut c = WebSocketStream::from_raw_socket(b, WsRole::Client, None).await;
        let count = Arc::new(crate::sent_message_count::SentMessageCount::default());
        superseded(&crate::sent_message_count::Counted::new(
            &mut ws,
            count.clone(),
        ));
        let (t, body) = next_answering(&mut c).await.expect("bye");
        assert_eq!(t, message_type::BYE);
        assert_eq!(Bye::decode(&body).unwrap().reason, "superseded");
        assert!(next_answering(&mut c).await.is_none(), "then the close");
        let l = count.take("s", 1.0).unwrap();
        assert!(l.contains(" other=1/"), "{l}");
    }

    #[tokio::test]
    async fn refused_takes_any_client() {
        let (a, b) = duplex(1 << 16);
        let mut ws =
            WsTransport::from_raw(a, WsRole::Server, Direction::ServerToClient, None).await;
        ws.auth_done();
        let mut c = WebSocketStream::from_raw_socket(b, WsRole::Client, None).await;
        let count = Arc::new(crate::sent_message_count::SentMessageCount::default());
        let counted = crate::sent_message_count::Counted::new(&mut ws, count.clone());
        refused(&counted, SelectError::Forbidden);
        let (t, body) = next_answering(&mut c).await.expect("error");
        assert_eq!(t, message_type::ERROR);
        assert_eq!(
            ErrorMessage::decode(&body).unwrap().code,
            ErrorCode::Forbidden
        );
        assert!(next_answering(&mut c).await.is_none(), "then the close");
        let l = count.take("s", 1.0).unwrap();
        assert!(l.contains(" other=1/"), "{l}");
    }

    /// `session_select` to `layout`, served through a `Counted` wrapper.
    #[cfg(unix)]
    #[tokio::test]
    async fn serve_takes_any_client() {
        use crate::sent_message_count::{Counted, SentMessageCount};
        let (r, _fake) = setup(None);
        let (a, b) = duplex(1 << 16);
        let mut ws =
            WsTransport::from_raw(a, WsRole::Server, Direction::ServerToClient, None).await;
        let mut c = WebSocketStream::from_raw_socket(b, WsRole::Client, None).await;
        let tokens = Arc::new(Mutex::new(Tokens::default()));
        let tok = lock(&tokens).issue("alice", 1000, std::time::Instant::now());
        let tok = tok.unwrap();
        let count = Arc::new(SentMessageCount::default());
        let (tx, _rx) = oneshot::channel();
        let counted = Counted::new(&mut ws, count.clone());
        let server = async {
            let cap = Capability::with_h264(false);
            let run =
                crate::handshake::run(counted, &tokens, cap, true, true, tx, Instant::now(), ip());
            let (counted, n) = run.await.unwrap();
            serve(counted, n, r.clone()).await;
        };
        let client = async {
            c.send(binary(message(message_type::AUTH, &tok)))
                .await
                .unwrap();
            assert_eq!(
                next_answering(&mut c).await.unwrap().0,
                message_type::AUTH_OK
            );
            let hello = Hello {
                protocol_version: 2,
                codecs: vec![Codec::Vp9],
                max_resolution: [1920, 1080],
                transport: vec!["websocket-binary-frames".into()],
                extensions: Default::default(),
                audio: vec![],
            };
            let hello = binary(message(message_type::HELLO, &hello.encode()));
            c.send(hello).await.unwrap();
            assert_eq!(
                next_answering(&mut c).await.unwrap().0,
                message_type::WELCOME
            );
            c.send(select("owner")).await.unwrap();
            // `next_answering` passes over `layout`: wait for it here.
            loop {
                match c.next().await.expect("a layout").expect("a message") {
                    Message::Binary(b) if ty(&b) == message_type::LAYOUT => break,
                    Message::Binary(b) if ty(&b) == message_type::CLOCK_SYNC => {
                        answer(&mut c, &b).await
                    }
                    _ => {}
                }
            }
            drop(c);
        };
        tokio::join!(server, client);
        let l = count.take("s", 1.0).unwrap();
        assert!(l.contains(" layout=1/"), "{l}");
    }
}
