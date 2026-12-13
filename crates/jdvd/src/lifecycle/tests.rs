// Off Unix, the helpers of the Unix-only tests below go unused.
#![cfg_attr(not(unix), allow(dead_code, unused_imports))]
use super::*;
#[cfg(unix)]
use crate::sessions::tests::serving::{Client, next_answering, select, start_with};
#[cfg(unix)]
use crate::sessions::tests::{Fake, Reg, ip, own, row, select_id};
use crate::sessions::{Registry, SelectError};
use futures_util::SinkExt;
use jdv_proto::control::{Bye, Control, Error};
use jdv_proto::frame::{HEADER_LEN, Header};
use jdv_proto::local::Start;
use jdv_proto::local_channel;
use jdv_transport::ws::WsTransport;
use std::sync::Arc;
use std::sync::atomic::Ordering::SeqCst;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
#[cfg(unix)]
use tokio::net::UnixStream;

// The old names, kept for linux/platform/tests.rs and sessions/tests.rs.
pub(crate) use jdv_proto::local_channel::message_type::{PAUSE, SHUTDOWN};

#[test]
fn default_config_caps_at_10_mbit_and_30_fps() {
    // 10 Mbit/s and 30 fps unless the flags say otherwise.
    let c = Config::default();
    assert_eq!((c.max_bitrate_bps, c.max_fps), (10_000_000, 30));
}

#[cfg(unix)]
fn reg(fake: Fake, cfg: Config) -> (Reg, Arc<Fake>) {
    let fake = Arc::new(fake);
    let r = Registry::new(fake.clone(), "/opt/agent".into()).with_config(cfg);
    (Arc::new(r), fake)
}

/// The scripted agent's end of the first create's channel.
#[cfg(unix)]
pub(crate) async fn agent(f: &Fake) -> UnixStream {
    loop {
        if let Some(s) = f.agents.lock().unwrap().pop() {
            s.set_nonblocking(true).unwrap();
            return UnixStream::from_std(s).unwrap();
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
}

/// The next message jdvd sent the agent, as (type, body).
#[cfg(unix)]
pub(crate) async fn read(a: &mut UnixStream) -> (u16, Vec<u8>) {
    let mut hb = [0; HEADER_LEN];
    a.read_exact(&mut hb).await.unwrap();
    let h = Header::decode(&hb).unwrap();
    let mut body = vec![0; h.length as usize];
    a.read_exact(&mut body).await.unwrap();
    (h.message_type, body)
}

#[cfg(unix)]
pub(crate) async fn started(a: &mut UnixStream) -> Start {
    let (t, body) = read(a).await;
    assert_eq!(t, local_channel::message_type::START);
    Start::decode(&body).unwrap()
}

/// A connection with `codec` that selects the user's own session.
#[cfg(unix)]
pub(crate) async fn attach_as(
    r: &Reg,
    codec: control::Codec,
) -> (tokio::task::JoinHandle<()>, Client) {
    let (h, mut c) = start_with(r.clone(), codec).await;
    c.send(select("owner")).await.unwrap();
    (h, c)
}

#[cfg(unix)]
#[tokio::test]
async fn start_with_the_configured_values_on_attach_and_pause_on_detach() {
    let mut cfg = Config::default();
    (cfg.max_bitrate_bps, cfg.max_fps) = (5_000_000, 15);
    let (r, fake) = reg(Fake::default(), cfg);
    let (h, c) = attach_as(&r, control::Codec::Vp9).await;
    let mut a = agent(&fake).await;
    let s = started(&mut a).await;
    assert_eq!((s.epoch, s.codec), (1, Codec::Vp9));
    assert_eq!((s.max_bitrate_bps, s.max_fps), (5_000_000, 15));
    drop(c);
    assert_eq!(
        read(&mut a).await,
        (local_channel::message_type::PAUSE, vec![])
    );
    h.await.unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn expired_takes_any_client() {
    use jdv_proto::frame::Dir;
    use tokio_tungstenite::WebSocketStream;
    use tokio_tungstenite::tungstenite::protocol::Role as WsRole;
    let (a, b) = tokio::io::duplex(1 << 16);
    let mut ws = WsTransport::from_raw(a, WsRole::Server, Dir::ServerToClient, None).await;
    ws.auth_done();
    let mut c = WebSocketStream::from_raw_socket(b, WsRole::Client, None).await;
    let count = Arc::new(crate::tx_count::TxCount::default());
    expired(&crate::tx_count::Counted::new(&mut ws, count.clone()));
    let (t, body) = next_answering(&mut c).await.expect("bye");
    assert_eq!(t, 0x000F);
    assert_eq!(Bye::decode(&body).unwrap().reason, "expired");
    assert!(next_answering(&mut c).await.is_none(), "then the close");
    let l = count.take("s", 1.0).unwrap();
    assert!(l.contains(" other=1/"), "{l}");
}

#[cfg(unix)]
#[tokio::test]
async fn attach_takes_any_client() {
    use crate::sessions::tests::serving::msg;
    use crate::tx_count::{Counted, TxCount};
    use jdv_proto::control::Hello;
    use jdv_proto::frame::{Dir, FLAG_CBOR};
    use tokio_tungstenite::WebSocketStream;
    use tokio_tungstenite::tungstenite::protocol::Role as WsRole;
    let (r, fake) = reg(Fake::default(), Config::default());
    let (a, b) = tokio::io::duplex(1 << 16);
    let mut ws = WsTransport::from_raw(a, WsRole::Server, Dir::ServerToClient, None).await;
    let mut c = WebSocketStream::from_raw_socket(b, WsRole::Client, None).await;
    let tokens = Arc::new(std::sync::Mutex::new(crate::tokens::Tokens::default()));
    let tok = crate::login::lock(&tokens).issue("alice", 1000, std::time::Instant::now());
    let tok = tok.unwrap();
    let count = Arc::new(TxCount::default());
    let (tx, _rx) = oneshot::channel();
    let cap = crate::capability::Capability::with_h264(false);
    let counted = Counted::new(&mut ws, count.clone());
    let now = Instant::now();
    let server = crate::handshake::run(counted, &tokens, cap, true, true, tx, now, ip());
    let client = async {
        c.send(msg(0x0001, 0, &tok)).await.unwrap();
        assert_eq!(next_answering(&mut c).await.unwrap().0, 0x0002);
        let hello = Hello {
            proto: 1,
            codecs: vec![control::Codec::Vp9],
            max_res: [1920, 1080],
            transport: vec!["websocket-binary-frames".into()],
            extensions: Default::default(),
            audio: vec![],
        };
        let hello = msg(0x0003, FLAG_CBOR, &hello.encode());
        c.send(hello).await.unwrap();
        assert_eq!(next_answering(&mut c).await.unwrap().0, 0x0004);
    };
    let (out, ()) = tokio::join!(server, client);
    let (counted, n) = out.unwrap();
    let relay = async {
        let a = r.select("alice", ip(), &own()).await.unwrap();
        attach(counted, n, a, &Config::default()).await;
    };
    let agent_side = async {
        let mut ag = agent(&fake).await;
        assert_eq!(started(&mut ag).await.codec, Codec::Vp9);
        drop(c);
        assert_eq!(
            read(&mut ag).await,
            (local_channel::message_type::PAUSE, vec![])
        );
    };
    tokio::join!(relay, agent_side);
    let l = count.take("s", 1.0).unwrap();
    assert!(l.contains(" other=2/"), "auth_ok and welcome: {l}");
}

fn bye(reason: &str) -> tokio_tungstenite::tungstenite::Message {
    let body = Bye {
        reason: reason.into(),
    };
    let f = crate::auth::frame(0x000F, &body.encode());
    tokio_tungstenite::tungstenite::Message::Binary(f.into())
}

#[cfg(unix)]
#[tokio::test]
async fn logout_revokes_the_token_and_the_session_keeps_running() {
    use crate::sessions::tests::serving::start_on;
    let (r, fake) = reg(Fake::default(), Config::default());
    let tokens = Arc::new(std::sync::Mutex::new(crate::tokens::Tokens::default()));
    crate::log::capture::start();
    let (tok, (h, mut c)) = start_on(r.clone(), control::Codec::Vp9, tokens.clone()).await;
    c.send(select("owner")).await.unwrap();
    let mut a = agent(&fake).await;
    assert_eq!(started(&mut a).await.epoch, 1);
    c.send(bye("logout")).await.unwrap();
    assert_eq!(
        read(&mut a).await,
        (local_channel::message_type::PAUSE, vec![])
    );
    assert!(next_answering(&mut c).await.is_none(), "then the close");
    h.await.unwrap();
    // The audit lines: the attach's, then the revoke's.
    let why = r#"token revoked from=192.0.2.1 why=logout user="alice""#;
    assert_eq!(
        audit(&tok),
        [ATTACH.to_owned(), format!("INFO jdv::auth: {why}")]
    );
    let now = std::time::Instant::now();
    use crate::tokens::Open;
    assert_eq!(crate::login::lock(&tokens).open(&tok, now), Open::Unknown);
    // A fresh token still attaches to the running session.
    let (fresh, (_h2, mut c2)) = start_on(r.clone(), control::Codec::Vp9, tokens.clone()).await;
    c2.send(select("owner")).await.unwrap();
    assert_eq!(started(&mut a).await.epoch, 2);
    assert!(matches!(
        crate::login::lock(&tokens).open(&fresh, now),
        Open::Opened(..)
    ));
    assert_eq!((fake.calls.load(SeqCst), fake.kills.load(SeqCst)), (1, 0));
}

const ATTACH: &str = r#"INFO jdv::auth: attach from=192.0.2.1 user="alice" transport=websocket"#;

/// This thread's `jdv::auth` lines since `capture::start`, none holding `tok`'s text.
pub(crate) fn audit(tok: &[u8; 32]) -> Vec<String> {
    let text = data_encoding::BASE64URL_NOPAD.encode(tok);
    let lines = crate::log::capture::take().into_iter();
    let lines: Vec<String> = lines.filter(|l| l.contains(" jdv::auth: ")).collect();
    assert!(lines.iter().all(|l| !l.contains(&text)), "{lines:?}");
    lines
}

#[cfg(unix)]
#[tokio::test(start_paused = true)]
async fn bye_expired_at_12h_and_the_session_is_kept() {
    let (r, fake) = reg(Fake::default(), Config::default());
    let (h, mut c) = attach_as(&r, control::Codec::Vp9).await;
    let mut a = agent(&fake).await;
    started(&mut a).await;
    let t0 = tokio::time::Instant::now();
    let reason = loop {
        let (t, body) = next_answering(&mut c).await.expect("bye");
        if t == 0x000F {
            break Bye::decode(&body).unwrap().reason;
        }
    };
    assert_eq!(reason, "expired");
    // The token's age on the real clock is a few ms by now.
    let h12 = Duration::from_secs(12 * 3600);
    assert!(t0.elapsed() <= h12 && t0.elapsed() > h12 - Duration::from_secs(1));
    assert!(next_answering(&mut c).await.is_none(), "then the close");
    h.await.unwrap();
    assert_eq!(
        read(&mut a).await,
        (local_channel::message_type::PAUSE, vec![])
    );
    assert_eq!((fake.calls.load(SeqCst), fake.kills.load(SeqCst)), (1, 0));
}

#[cfg(unix)]
#[tokio::test]
async fn unsupported_codec_refuses_only_that_connection() {
    let mut fake = Fake::default();
    fake.h264_only = true;
    let (r, fake) = reg(fake, Config::default());
    let (h, mut c) = attach_as(&r, control::Codec::Vp9).await;
    let (t, body) = next_answering(&mut c).await.expect("error");
    assert_eq!(t, message_type::ERROR);
    assert_eq!(Error::decode(&body).unwrap().code, ErrorCode::Unsupported);
    assert!(next_answering(&mut c).await.is_none(), "then the close");
    h.await.unwrap();
    let (_h, _c) = attach_as(&r, control::Codec::H264).await;
    let mut a = agent(&fake).await;
    assert_eq!(started(&mut a).await.codec, Codec::H264);
    assert_eq!(fake.calls.load(SeqCst), 1);
}

#[cfg(unix)]
#[tokio::test]
async fn superseding_connection_gets_the_channel_after_bye_superseded() {
    let (r, fake) = reg(Fake::default(), Config::default());
    let (h, mut c) = attach_as(&r, control::Codec::Vp9).await;
    let mut a = agent(&fake).await;
    assert_eq!(started(&mut a).await.epoch, 1);
    let (_h2, _c2) = attach_as(&r, control::Codec::Vp9).await;
    let (t, body) = next_answering(&mut c).await.expect("bye");
    assert_eq!(t, 0x000F);
    assert_eq!(Bye::decode(&body).unwrap().reason, "superseded");
    assert!(next_answering(&mut c).await.is_none(), "then the close");
    h.await.unwrap();
    assert_eq!(
        read(&mut a).await,
        (local_channel::message_type::PAUSE, vec![])
    );
    assert_eq!(started(&mut a).await.epoch, 2);
    assert_eq!(fake.calls.load(SeqCst), 1);
}

#[cfg(unix)]
#[tokio::test]
async fn agent_violation_during_an_attach_calls_the_kill_hook() {
    let (r, fake) = reg(Fake::default(), Config::default());
    let (h, mut c) = attach_as(&r, control::Codec::Vp9).await;
    let mut a = agent(&fake).await;
    started(&mut a).await;
    a.write_all(&[0xFF; HEADER_LEN]).await.unwrap(); // bad framing
    let (t, body) = next_answering(&mut c).await.expect("error");
    assert_eq!(t, message_type::ERROR);
    assert_eq!(Error::decode(&body).unwrap().code, ErrorCode::Internal);
    h.await.unwrap();
    assert_eq!(
        read(&mut a).await,
        (local_channel::message_type::SHUTDOWN, vec![])
    );
    assert_eq!(fake.kills.load(SeqCst), 1);
}

/// The platform reports the last create's end as `e`.
#[cfg(unix)]
pub(crate) fn exit(f: &Fake, e: End) {
    f.exits.lock().unwrap().pop().unwrap().send(e).unwrap();
}

/// Waits for the session's end (its kill hook).
#[cfg(unix)]
pub(crate) async fn ended(f: &Fake) {
    while f.kills.load(SeqCst) == 0 {
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
}

/// After an end, the user's next select creates a new session.
#[cfg(unix)]
pub(crate) async fn new_session(r: &Reg, fake: &Fake, old: &str) {
    assert_ne!(select_id(r, "alice").await, old);
    assert_eq!(fake.calls.load(SeqCst), 2);
}

#[cfg(unix)]
#[tokio::test(start_paused = true)]
async fn a_queue_full_for_10s_while_detached_ends_the_session() {
    use crate::agent_relay::QUEUE_LIMIT;
    let (r, fake) = reg(Fake::default(), Config::default());
    let a = r.select("alice", ip(), &own()).await.unwrap();
    let (old, t) = (row(&r, &a).id, Instant::now());
    // Twice the bound: the agent reads nothing, so its socket's buffer can't take it all.
    let ch = a.channel.clone();
    drop(a);
    ch.lock()
        .await
        .send(vec![0; 2 * QUEUE_LIMIT])
        .await
        .unwrap();
    drop(ch);
    ended(&fake).await;
    assert!(t.elapsed() >= QUEUE_STALL && t.elapsed() <= QUEUE_STALL + TICK);
    new_session(&r, &fake, &old).await;
}

#[cfg(unix)]
#[tokio::test(start_paused = true)]
async fn an_agent_exit_while_detached_ends_the_session() {
    let (r, fake) = reg(Fake::default(), Config::default());
    let old = select_id(&r, "alice").await;
    let mut a = agent(&fake).await;
    exit(&fake, End::Failed);
    ended(&fake).await;
    assert_eq!(
        read(&mut a).await,
        (local_channel::message_type::SHUTDOWN, vec![])
    );
    new_session(&r, &fake, &old).await;
}

#[cfg(unix)]
#[tokio::test(start_paused = true)]
async fn idle_timeout_ends_a_detached_session_and_without_one_it_stays() {
    let idle = Duration::from_secs(60);
    let cfg = Config {
        idle_timeout: Some(idle),
        ..Config::default()
    };
    let (r, fake) = reg(Fake::default(), cfg);
    let held = r.select("alice", ip(), &own()).await.unwrap();
    // Attached for longer than the timeout: the idle clock doesn't run.
    tokio::time::sleep(3 * idle).await;
    assert_eq!(fake.kills.load(SeqCst), 0);
    let (old, t) = (row(&r, &held).id, Instant::now());
    drop(held);
    let mut a = agent(&fake).await;
    ended(&fake).await;
    // The agent's end stays open, so its kill comes after `shutdown`'s 5 s.
    let grace = idle + crate::sessions::SHUTDOWN_GRACE;
    assert!(t.elapsed() >= grace && t.elapsed() <= grace + TICK);
    assert_eq!(
        read(&mut a).await,
        (local_channel::message_type::SHUTDOWN, vec![])
    );
    new_session(&r, &fake, &old).await;
    // Off by default: a detached session stays.
    let (r, fake) = reg(Fake::default(), Config::default());
    let old = select_id(&r, "alice").await;
    tokio::time::sleep(Duration::from_secs(2 * 3600)).await;
    assert_eq!(select_id(&r, "alice").await, old);
    assert_eq!((fake.calls.load(SeqCst), fake.kills.load(SeqCst)), (1, 0));
}

/// The client's frames up to its `bye`, and that `bye`'s reason.
#[cfg(unix)]
pub(crate) async fn bye_reason(c: &mut Client) -> String {
    loop {
        let (t, body) = next_answering(c).await.expect("bye");
        if t == 0x000F {
            return Bye::decode(&body).unwrap().reason;
        }
    }
}

/// The connection logs in as alice, so it is alice's next select after an agent failure inside
/// `attach` that must create a new session.
#[cfg(unix)]
#[tokio::test(start_paused = true)]
async fn an_agent_failure_inside_attach_then_the_users_select_creates_a_new_session() {
    let (r, fake) = reg(Fake::default(), Config::default());
    let (h, mut c) = attach_as(&r, control::Codec::Vp9).await;
    let mut a = agent(&fake).await;
    started(&mut a).await;
    let t0 = Instant::now();
    a.write_all(&[0xFF; HEADER_LEN]).await.unwrap(); // bad framing
    let (t, body) = next_answering(&mut c).await.expect("error");
    assert_eq!(t, message_type::ERROR);
    assert_eq!(Error::decode(&body).unwrap().code, ErrorCode::Internal);
    // Only an agent EOF waits for the platform's end.
    assert!(t0.elapsed() < EOF_WAIT, "{:?}", t0.elapsed());
    assert_eq!(bye_reason(&mut c).await, "shutdown");
    assert!(next_answering(&mut c).await.is_none(), "then the close");
    h.await.unwrap();
    assert_eq!(fake.kills.load(SeqCst), 1);
    new_session(&r, &fake, "s1").await;
}

/// Whether `tok` still opens a connection.
fn valid(tokens: &std::sync::Mutex<crate::tokens::Tokens>, tok: &[u8; 32]) -> bool {
    let now = std::time::Instant::now();
    let open = crate::login::lock(tokens).open(tok, now);
    matches!(open, crate::tokens::Open::Opened(..))
}

/// An attached connection on a token store of its own: (store, token, connection, agent).
#[cfg(unix)]
async fn attached_on(
    r: &Reg,
    fake: &Fake,
) -> (
    Arc<std::sync::Mutex<crate::tokens::Tokens>>,
    [u8; 32],
    (tokio::task::JoinHandle<()>, Client),
    UnixStream,
) {
    use crate::sessions::tests::serving::start_on;
    let tokens = Arc::new(std::sync::Mutex::new(crate::tokens::Tokens::default()));
    let (tok, (h, mut c)) = start_on(r.clone(), control::Codec::Vp9, tokens.clone()).await;
    c.send(select("owner")).await.unwrap();
    let mut a = agent(fake).await;
    started(&mut a).await;
    (tokens, tok, (h, c), a)
}

/// `c`'s `bye` reason within 5 s, well before the token's 12 h limit on a paused clock.
#[cfg(unix)]
async fn bye_soon(c: &mut Client) -> String {
    let told = tokio::time::timeout(Duration::from_secs(5), bye_reason(c)).await;
    told.expect("a bye before the 12 h limit")
}

/// A token revoked elsewhere closes its attached connection, and
/// the session keeps running.
#[cfg(unix)]
#[tokio::test(start_paused = true)]
async fn an_attached_connection_whose_token_is_revoked_gets_bye_expired() {
    use crate::sessions::tests::serving::start_on;
    let (r, fake) = reg(Fake::default(), Config::default());
    let (tokens, tok, (h, mut c), mut a) = attached_on(&r, &fake).await;
    crate::login::lock(&tokens).revoke(&tok);
    assert_eq!(bye_soon(&mut c).await, "expired");
    assert!(next_answering(&mut c).await.is_none(), "then the close");
    h.await.unwrap();
    assert_eq!(
        read(&mut a).await,
        (local_channel::message_type::PAUSE, vec![])
    );
    assert_eq!((fake.calls.load(SeqCst), fake.kills.load(SeqCst)), (1, 0));
    let (_tok, (_h2, mut c2)) = start_on(r.clone(), control::Codec::Vp9, tokens.clone()).await;
    c2.send(select("owner")).await.unwrap();
    assert_eq!(started(&mut a).await.epoch, 2);
    assert_eq!((fake.calls.load(SeqCst), fake.kills.load(SeqCst)), (1, 0));
}

/// A connection waiting for an older holder's channel gets `bye
/// expired` when its token is revoked, while the lock is still held, and the agent no `start`.
#[cfg(unix)]
#[tokio::test(start_paused = true)]
async fn a_connection_waiting_for_the_channel_gets_bye_expired_on_the_revoke() {
    use crate::sessions::tests::serving::start_on;
    let (r, fake) = reg(Fake::default(), Config::default());
    let mut held = r.select("alice", ip(), &own()).await.unwrap();
    let guard = held.channel.lock().await;
    let tokens = Arc::new(std::sync::Mutex::new(crate::tokens::Tokens::default()));
    let (tok, (h, mut c)) = start_on(r.clone(), control::Codec::Vp9, tokens.clone()).await;
    c.send(select("owner")).await.unwrap();
    // Its select has superseded the test's hold: it waits for the lock now.
    assert_eq!((&mut held.superseded).await, Ok(Gone::Superseded));
    tokio::time::sleep(Duration::from_millis(10)).await;
    crate::login::lock(&tokens).revoke(&tok);
    assert_eq!(bye_soon(&mut c).await, "expired");
    assert!(next_answering(&mut c).await.is_none(), "then the close");
    h.await.unwrap();
    drop(guard);
    let mut a = agent(&fake).await;
    assert_eq!(sent(&mut a).await, Vec::<u16>::new(), "no start");
    assert_eq!((fake.calls.load(SeqCst), fake.kills.load(SeqCst)), (1, 0));
}

/// `jdv session close` is final, so the page doesn't reconnect.
#[cfg(unix)]
#[tokio::test(start_paused = true)]
async fn close_of_an_attached_session_says_bye_ended_revokes_then_shutdown_and_kill() {
    let (r, fake) = reg(Fake::default(), Config::default());
    let (tokens, tok, (h, mut c), mut a) = attached_on(&r, &fake).await;
    assert!(r.close("s1"));
    assert_eq!(bye_reason(&mut c).await, "ended");
    assert!(next_answering(&mut c).await.is_none(), "then the close");
    h.await.unwrap();
    assert!(!valid(&tokens, &tok), "revoked as for bye logout");
    assert_eq!(
        read(&mut a).await,
        (local_channel::message_type::PAUSE, vec![])
    );
    assert_eq!(
        read(&mut a).await,
        (local_channel::message_type::SHUTDOWN, vec![])
    );
    ended(&fake).await;
    new_session(&r, &fake, "s1").await;
}

/// jdvd stopping is not final: `bye shutdown`, and the token keeps working.
#[cfg(unix)]
#[tokio::test(start_paused = true)]
async fn shutdown_all_says_bye_shutdown_and_revokes_nothing() {
    let (r, fake) = reg(Fake::default(), Config::default());
    let (tokens, tok, (h, mut c), mut a) = attached_on(&r, &fake).await;
    let reg = r.clone();
    let stop = tokio::spawn(async move { reg.shutdown_all().await });
    assert_eq!(bye_reason(&mut c).await, "shutdown");
    assert!(next_answering(&mut c).await.is_none(), "then the close");
    h.await.unwrap();
    assert!(valid(&tokens, &tok));
    assert_eq!(
        read(&mut a).await,
        (local_channel::message_type::PAUSE, vec![])
    );
    assert_eq!(
        read(&mut a).await,
        (local_channel::message_type::SHUTDOWN, vec![])
    );
    drop(a); // the agent exits
    stop.await.unwrap();
    assert_eq!(fake.kills.load(SeqCst), 1);
}

#[cfg(unix)]
#[tokio::test(start_paused = true)]
async fn close_of_a_detached_session_and_of_an_unknown_id() {
    let (r, fake) = reg(Fake::default(), Config::default());
    let old = select_id(&r, "alice").await;
    let mut a = agent(&fake).await;
    assert!(!r.close("nope"));
    assert_eq!(fake.kills.load(SeqCst), 0);
    assert!(r.close(&old));
    assert_eq!(
        read(&mut a).await,
        (local_channel::message_type::SHUTDOWN, vec![])
    );
    ended(&fake).await;
    assert!(!r.close(&old), "gone now");
    new_session(&r, &fake, &old).await;
}

/// A page that has detached is told nothing, and its token is kept.
#[cfg(unix)]
#[tokio::test(start_paused = true)]
async fn close_after_the_page_detached_sends_nothing_and_revokes_nothing() {
    let (r, fake) = reg(Fake::default(), Config::default());
    let (tokens, tok, (h, c), mut a) = attached_on(&r, &fake).await;
    drop(c); // the page detaches
    h.await.unwrap();
    assert_eq!(
        read(&mut a).await,
        (local_channel::message_type::PAUSE, vec![])
    );
    assert!(r.close("s1"));
    assert_eq!(
        read(&mut a).await,
        (local_channel::message_type::SHUTDOWN, vec![])
    );
    ended(&fake).await;
    assert!(valid(&tokens, &tok));
}

/// A final end from the platform, with a page attached.
#[cfg(unix)]
#[tokio::test(start_paused = true)]
async fn a_final_end_while_attached_says_bye_ended_revokes_then_shutdown_and_kill() {
    let (r, fake) = reg(Fake::default(), Config::default());
    crate::log::capture::start();
    let (tokens, tok, (h, mut c), mut a) = attached_on(&r, &fake).await;
    let t = Instant::now();
    exit(&fake, End::Final);
    assert_eq!(bye_reason(&mut c).await, "ended");
    assert!(next_answering(&mut c).await.is_none(), "then the close");
    h.await.unwrap();
    assert!(!valid(&tokens, &tok), "revoked as for bye logout");
    // The revoke's audit line.
    let why = r#"token revoked from=192.0.2.1 why=ended user="alice""#;
    assert_eq!(
        audit(&tok),
        [ATTACH.to_owned(), format!("INFO jdv::auth: {why}")]
    );
    assert_eq!(
        read(&mut a).await,
        (local_channel::message_type::PAUSE, vec![])
    );
    assert_eq!(
        read(&mut a).await,
        (local_channel::message_type::SHUTDOWN, vec![])
    );
    ended(&fake).await;
    assert!(t.elapsed() <= TICK, "{:?}", t.elapsed());
    new_session(&r, &fake, "s1").await;
}

/// A final end with nothing attached sends nothing and revokes nothing.
#[cfg(unix)]
#[tokio::test(start_paused = true)]
async fn a_final_end_while_detached_ends_the_session_and_sends_nothing() {
    let (r, fake) = reg(Fake::default(), Config::default());
    let (tokens, tok, (h, c), mut a) = attached_on(&r, &fake).await;
    drop(c); // the page detaches
    h.await.unwrap();
    assert_eq!(
        read(&mut a).await,
        (local_channel::message_type::PAUSE, vec![])
    );
    exit(&fake, End::Final);
    assert_eq!(
        read(&mut a).await,
        (local_channel::message_type::SHUTDOWN, vec![])
    );
    ended(&fake).await;
    assert!(valid(&tokens, &tok));
    new_session(&r, &fake, "s1").await;
}

/// An agent EOF waits up to 2 s for the platform's end, and a final
/// one within them gives `bye ended`.
#[cfg(unix)]
#[tokio::test(start_paused = true)]
async fn an_agent_eof_then_a_final_end_within_2s_says_bye_ended() {
    let (r, fake) = reg(Fake::default(), Config::default());
    let (tokens, tok, (h, mut c), a) = attached_on(&r, &fake).await;
    drop(a); // the agent's EOF
    tokio::time::sleep(EOF_WAIT / 2).await;
    assert_eq!(fake.kills.load(SeqCst), 1, "the relay has seen the EOF");
    exit(&fake, End::Final);
    assert_eq!(bye_reason(&mut c).await, "ended");
    assert!(next_answering(&mut c).await.is_none(), "then the close");
    h.await.unwrap();
    assert!(!valid(&tokens, &tok));
    new_session(&r, &fake, "s1").await;
}

/// An agent EOF and no end from the platform: the fatal reply after 2 s.
#[cfg(unix)]
#[tokio::test(start_paused = true)]
async fn an_agent_eof_and_no_end_gives_error_internal_after_2s() {
    let (r, fake) = reg(Fake::default(), Config::default());
    let (tokens, tok, (h, mut c), a) = attached_on(&r, &fake).await;
    let t0 = Instant::now();
    drop(a); // the agent's EOF
    let (t, body) = next_answering(&mut c).await.expect("error");
    assert_eq!(t, message_type::ERROR);
    assert_eq!(Error::decode(&body).unwrap().code, ErrorCode::Internal);
    let waited = t0.elapsed();
    assert!(
        waited >= EOF_WAIT && waited <= EOF_WAIT + TICK,
        "{waited:?}"
    );
    assert_eq!(bye_reason(&mut c).await, "shutdown");
    assert!(next_answering(&mut c).await.is_none(), "then the close");
    h.await.unwrap();
    assert!(valid(&tokens, &tok));
    new_session(&r, &fake, "s1").await;
}

/// A failure that removes the session tells a newer connection still waiting for the channel
/// `Failed` (`error internal`, `bye shutdown`), not `superseded`.
#[cfg(unix)]
#[tokio::test(start_paused = true)]
async fn a_failure_ends_a_waiting_newer_connection_with_shutdown_not_superseded() {
    let (r, _fake) = reg(Fake::default(), Config::default());
    let older = r.select("alice", ip(), &own()).await.unwrap();
    let mut newer = r.select("alice", ip(), &own()).await.unwrap();
    (older.end)();
    assert_eq!(newer.superseded.try_recv(), Ok(Gone::Failed));
}

/// The types jdvd sends the agent until it is quiet for 200 ms or its end closes.
#[cfg(unix)]
pub(crate) async fn sent(a: &mut UnixStream) -> Vec<u16> {
    let mut got = vec![];
    loop {
        let mut hb = [0; HEADER_LEN];
        let quiet = Duration::from_millis(200);
        let Ok(Ok(_)) = tokio::time::timeout(quiet, a.read_exact(&mut hb)).await else {
            return got;
        };
        let h = Header::decode(&hb).unwrap();
        let mut body = vec![0; h.length as usize];
        if a.read_exact(&mut body).await.is_err() {
            return got;
        }
        got.push(h.message_type);
    }
}

/// A `key` press of KeyA on monitor 0 (channel 3, type 0x0300).
fn key() -> tokio_tungstenite::tungstenite::Message {
    let body = [0u8, 0, 1, 0, 4, b'K', b'e', b'y', b'A'];
    let h = Header {
        channel: 3,
        message_type: 0x0300,
        flags: 0,
        length: body.len() as u32,
    };
    tokio_tungstenite::tungstenite::Message::Binary([&h.encode()[..], &body].concat().into())
}

/// The parked connection `c` sends `session_select` and 100 key presses in one burst, then
/// must get `bye expired` and the close. Its sends may fail: it may be closed already.
#[cfg(unix)]
async fn select_dead(c: &mut Client, h: tokio::task::JoinHandle<()>) {
    let _ = c.feed(select("owner")).await;
    for _ in 0..100 {
        let _ = c.feed(key()).await;
    }
    let _ = c.flush().await;
    let told = tokio::time::timeout(Duration::from_secs(5), bye_reason(c)).await;
    assert_eq!(told.expect("a bye"), "expired");
    assert!(next_answering(c).await.is_none(), "then the close");
    h.await.unwrap();
}

/// After `bye logout` revoked the token, a
/// connection that authenticated with it earlier selects the running session and types.
#[cfg(unix)]
#[tokio::test(start_paused = true)]
async fn a_parked_connection_selects_nothing_after_logout() {
    use crate::sessions::tests::serving::{start_again, start_on};
    for _ in 0..60 {
        let (r, fake) = reg(Fake::default(), Config::default());
        let tokens = Arc::new(std::sync::Mutex::new(crate::tokens::Tokens::default()));
        let (tok, (ha, mut ca)) = start_on(r.clone(), control::Codec::Vp9, tokens.clone()).await;
        let (hb, mut cb) = start_again(r.clone(), control::Codec::Vp9, tokens.clone(), tok).await;
        ca.send(select("owner")).await.unwrap();
        let mut a = agent(&fake).await;
        assert_eq!(started(&mut a).await.epoch, 1);
        ca.send(bye("logout")).await.unwrap();
        assert_eq!(
            read(&mut a).await,
            (local_channel::message_type::PAUSE, vec![])
        );
        assert!(next_answering(&mut ca).await.is_none());
        ha.await.unwrap();
        assert!(!valid(&tokens, &tok));
        select_dead(&mut cb, hb).await;
        assert_eq!(sent(&mut a).await, Vec::<u16>::new(), "no start, no key");
        assert_eq!(fake.calls.load(SeqCst), 1);
    }
}

/// After `Registry::close` (a final end, which
/// revokes the token), the parked connection selects: nothing is created for it.
#[cfg(unix)]
#[tokio::test(start_paused = true)]
async fn a_parked_connection_creates_nothing_after_session_close() {
    use crate::sessions::tests::serving::{start_again, start_on};
    for _ in 0..60 {
        let (r, fake) = reg(Fake::default(), Config::default());
        let tokens = Arc::new(std::sync::Mutex::new(crate::tokens::Tokens::default()));
        let (tok, (ha, mut ca)) = start_on(r.clone(), control::Codec::Vp9, tokens.clone()).await;
        let (hb, mut cb) = start_again(r.clone(), control::Codec::Vp9, tokens.clone(), tok).await;
        ca.send(select("owner")).await.unwrap();
        let mut a = agent(&fake).await;
        assert_eq!(started(&mut a).await.epoch, 1);
        let id = r.list()[0].id.clone();
        assert!(r.close(&id));
        while next_answering(&mut ca).await.is_some() {}
        ha.await.unwrap();
        assert!(!valid(&tokens, &tok));
        select_dead(&mut cb, hb).await;
        // Its `pause` and `shutdown` may still be on the way.
        let got = sent(&mut a).await;
        assert!(
            !got.iter()
                .any(|t| [local_channel::message_type::START, 0x0300].contains(t)),
            "{got:?}"
        );
        assert_eq!(fake.calls.load(SeqCst), 1, "no second session");
    }
}

/// #1198: a parked connection's select
/// already sent when `Registry::close` runs finds the token revoked, not the session gone.
#[cfg(unix)]
#[tokio::test(start_paused = true)]
async fn a_select_in_the_window_of_a_final_end_creates_nothing() {
    use crate::sessions::tests::serving::{start_again, start_on};
    for _ in 0..40 {
        let (r, fake) = reg(Fake::default(), Config::default());
        let tokens = Arc::new(std::sync::Mutex::new(crate::tokens::Tokens::default()));
        let (tok, (ha, mut ca)) = start_on(r.clone(), control::Codec::Vp9, tokens.clone()).await;
        let (hb, mut cb) = start_again(r.clone(), control::Codec::Vp9, tokens.clone(), tok).await;
        ca.send(select("owner")).await.unwrap();
        let mut a = agent(&fake).await;
        assert_eq!(started(&mut a).await.epoch, 1);
        let id = r.list()[0].id.clone();
        let _ = cb.feed(select("owner")).await;
        let _ = cb.flush().await;
        assert!(r.close(&id));
        let told = tokio::time::timeout(Duration::from_secs(5), bye_reason(&mut cb)).await;
        assert_eq!(told.expect("a bye"), "expired");
        assert!(next_answering(&mut cb).await.is_none(), "then the close");
        hb.await.unwrap();
        assert_eq!(bye_reason(&mut ca).await, "ended");
        while next_answering(&mut ca).await.is_some() {}
        ha.await.unwrap();
        let got = sent(&mut a).await;
        assert!(
            !got.contains(&local_channel::message_type::START),
            "{got:?}"
        );
        assert_eq!(fake.calls.load(SeqCst), 1, "no second session");
    }
}

#[cfg(unix)]
#[tokio::test(start_paused = true)]
async fn startup_without_ready_cools_the_user_down_at_10s() {
    let fake = Fake::default();
    fake.mode.store(3, SeqCst);
    let (r, fake) = reg(fake, Config::default());
    let (t, refused) = (tokio::time::Instant::now(), Some(SelectError::Unavailable));
    assert_eq!(r.select("alice", ip(), &own()).await.err(), refused);
    assert_eq!(t.elapsed(), Duration::from_secs(10));
    assert_eq!(fake.kills.load(SeqCst), 1);
    assert_eq!(r.select("alice", ip(), &own()).await.err(), refused);
    assert_eq!(fake.calls.load(SeqCst), 1);
}
