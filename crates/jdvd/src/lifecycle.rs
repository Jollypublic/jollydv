//! The session lifecycle (spec/protocol.md §3 steps 4–5, spec/local-channel.md §3): attach
//! (`start`, the relay, `pause`), `watch`, which ends a detached session, and the ends of an
//! attached one (`Registry::close`, an agent failure inside `attach`). `bye logout` and the
//! token's 12 h limit end only the connection, and the session keeps running. The relay runs the
//! connection's `clock` and sends `stats`.

use std::net::IpAddr;
use std::sync::Weak;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::time::Duration;

use jdv_platform_win::leave::Event;
use jdv_proto::control::{self as ctl, Control, ErrorCode};
use jdv_proto::file_quota::QuotaLimits;
use jdv_proto::media::Codec;
use jdv_transport::ws::CloseReason;
use tokio::sync::oneshot;
use tokio::time::{Instant, MissedTickBehavior};

use crate::agent_relay::{AgentChannel, ChannelError, QUEUE_STALL};
use crate::auth::Authed;
use crate::handshake::{Negotiated, is_logout, log_out, refuse};
use crate::liveness::{Client, TYPE_CLOCK};
use crate::sessions::{Attached, End, Ending, Exited, Gone, Platform, Registry, Tick, superseded};
use crate::win_supervise::Leaving;

/// jdvd's lifecycle flags, filled from main.rs's flags; `idle_timeout` is `watch`'s.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    pub max_bitrate_bps: u64,
    pub max_fps: u64,
    pub idle_timeout: Option<Duration>,
    /// `--file-transfer`: whether each attach's `FileRelay` is enabled.
    pub file_transfer: bool,
    /// `--file-quota-transfers` and `--file-quota-gib`: each session's quota.
    pub file_quota: QuotaLimits,
    /// `--audio`: whether each session's audio relay is enabled and `welcome` may carry
    /// `audio`.
    pub audio: bool,
    /// `--clipboard`: `false` relays no clipboard message either way.
    pub clipboard: bool,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            max_bitrate_bps: 10_000_000,
            max_fps: 30,
            idle_timeout: None,
            file_transfer: true,
            file_quota: QuotaLimits::default(),
            audio: true,
            clipboard: true,
        }
    }
}

/// jdvd's start line for the quota in force.
pub fn quota_line(l: &QuotaLimits) -> String {
    format!(
        "file quota: {} transfers and {} GiB per session per rolling hour",
        l.transfers(),
        l.bytes() >> 30
    )
}

/// jdvd's start lines for the relays `--clipboard off` and `--file-transfer off` turn off; none for those on.
pub fn off_lines(c: &Config) -> Vec<&'static str> {
    let mut lines = Vec::new();
    if !c.clipboard {
        lines.push("clipboard off (--clipboard off): no clipboard text is relayed either way");
    }
    if !c.file_transfer {
        lines.push("file transfer off (--file-transfer off): every upload and download is refused");
    }
    lines
}

/// jdv_proto's two codec enums have no conversion.
fn media_codec(c: ctl::Codec) -> Codec {
    match c {
        ctl::Codec::H264 => Codec::H264,
        ctl::Codec::Vp9 => Codec::Vp9,
        ctl::Codec::Vp8 => Codec::Vp8,
    }
}

/// Relays `ws` on its session until it detaches or is superseded, once an older holder lets go of
/// the channel. A codec the agent can't encode refuses only this connection (`error unsupported`).
pub async fn attach<C: Client>(ws: C, n: Negotiated, a: Attached, cfg: &Config) {
    // On a console host the session outlives its agent: the attach goes on with each next one.
    let mut next = Some((ws, n, a));
    while let Some((ws, n, a)) = next.take() {
        attach_one(ws, n, a, cfg, &mut next).await;
    }
}

/// [`attach`] to one agent. If a console host's agent ends under it, the connection comes back in `again`.
async fn attach_one<C: Client>(
    mut ws: C,
    mut n: Negotiated,
    mut a: Attached,
    cfg: &Config,
    again: &mut Option<(C, Negotiated, Attached)>,
) {
    // The token revoked elsewhere or past its 12 h limit. This connection's
    // own revokes come after both `select!`s, so it never sees them here.
    let dead = n.authed.dead();
    tokio::pin!(dead);
    // On a console host with no agent running, the supervisor's next one is waited for; its
    // `Fail` comes as `Gone::Failed`.
    let (channel, mut agents) = (&a.channel, a.leaving.as_ref().map(Leaving::agents));
    let waiting = &AtomicBool::new(false);
    let mut lock = Box::pin(async move {
        loop {
            let ch = channel.lock().await;
            let Some(next) = agents.as_mut().filter(|_| !ch.runs()) else {
                return Some(ch);
            };
            next.mark_unchanged();
            drop(ch);
            waiting.store(true, Relaxed);
            next.changed().await.ok()?;
        }
    });
    // The `clock` probes and the 10 s deadline keep running while an older holder lets go.
    let mut ch = loop {
        tokio::select! {
            // A dead token first. An ended session's lock may come free with
            // its signal: the signal wins.
            biased;
            () = &mut dead => {
                left(&mut a.leaving, Event::TokenExpired);
                return dead_or_gone(&ws, &n.authed, n.peer, &mut a.superseded);
            }
            g = &mut a.superseded => return let_go(&ws, &n.authed, n.peer, g),
            ch = &mut lock => match ch {
                Some(ch) => break ch,
                None => return ws.close(CloseReason::Normal),
            },
            // The wait for an agent may outlast the 10 s, so the `clock` answers are read. `bye logout` signs
            // out as it does before an attach; nothing else has an agent to go to.
            m = ws.recv(), if waiting.load(Relaxed) => match m {
                Ok(Some(m)) if (m.header.channel, m.header.message_type) == (0, TYPE_CLOCK) => {
                    let _ = n.authed.liveness.answered(TYPE_CLOCK, &m.body);
                }
                Ok(Some(m)) if is_logout(m.header.channel, m.header.message_type, &m.body) => {
                    left(&mut a.leaving, Event::ByeLogout);
                    return log_out(&ws, &n.authed, n.peer);
                }
                Ok(Some(_)) => {}
                _ => return ws.close(CloseReason::Normal),
            },
            probe = n.authed.liveness.next() => {
                let stamp = |seq| ws.send_stamped(n.authed.liveness.clock(seq)).is_err();
                if probe.is_none_or(stamp) {
                    return ws.close(CloseReason::Normal);
                }
            }
        }
    };
    // Revoked or past 12 h while this waited: the agent is sent nothing.
    if n.authed.remaining().is_none() {
        left(&mut a.leaving, Event::TokenExpired);
        return dead_or_gone(&ws, &n.authed, n.peer, &mut a.superseded);
    }
    let codec = media_codec(n.codec);
    if !ch.codecs().contains(&codec) {
        return refuse(&ws, ErrorCode::Unsupported, CloseReason::Normal);
    }
    ch.start(codec, cfg.max_bitrate_bps, cfg.max_fps).await;
    let user = crate::login::user_field(&n.user);
    let (from, transport) = (n.peer, ws.transport());
    log::info!(target: crate::login::AUDIT, "attach from={from} user={user} transport={transport}");
    // `attach` is cancel-safe, so a supersede may drop it mid-relay. The expiry is polled first,
    // so nothing more is relayed once the token is dead.
    let mut ended = false;
    let (gone, lapsed) = tokio::select! {
        biased;
        // A final end revokes after its signal: the `Gone` is taken, so it says `bye ended`.
        () = &mut dead => match a.superseded.try_recv() {
            Ok(g) => (Some(Ok(g)), false),
            Err(_) => (None, true),
        },
        g = &mut a.superseded => (Some(g), false),
        r = ch.attach_counted(&mut ws, &mut n.authed.liveness, &mut n.authed.rate, n.audio) => match r {
            Ok(()) => (None, false),
            // A console host's supervisor launches the next agent, or gives the reply at its bound.
            Err(_) if a.leaving.is_some() => {
                ended = true;
                (None, false)
            }
            // An agent EOF: logind's SIGTERM reaches the agent and the worker together, so the
            // platform's end, if it comes within `EOF_WAIT`, says which.
            Err(ChannelError::Closed) => {
                match tokio::time::timeout(EOF_WAIT, &mut a.superseded).await {
                    Ok(g) => (Some(g), false),
                    Err(_) => {
                        (a.end)();
                        (Some(Ok(Gone::Failed)), false)
                    }
                }
            }
            // The agent failed (the client has its reply): the session is over, and a newer
            // connection waiting for the lock is told so.
            Err(_) => {
                (a.end)();
                (None, false)
            }
        },
    };
    if ended {
        drop((ch, lock));
        *again = Some((ws, n, a));
        return;
    }
    // Both before the lock is let go, so the newer connection's `start` follows this `pause`.
    ch.pause().await;
    let why = match gone {
        _ if lapsed => Event::TokenExpired,
        Some(Ok(Gone::Superseded)) => Event::Superseded,
        _ if ch.logged_out() => Event::ByeLogout,
        _ => Event::Dropped,
    };
    left(&mut a.leaving, why);
    if let Some(g) = gone {
        let_go(&ws, &n.authed, n.peer, g);
    } else if lapsed {
        expired(&ws);
    } else if ch.logged_out() {
        // The session keeps running; only this login ends.
        revoke(&n.authed, n.peer, "logout");
        ws.close(CloseReason::Normal);
    }
}

/// How the attach ended, for a console host's leave rule; a connection that just went is
/// `Dropped`, which a `Leaving` says unless told.
fn left(leaving: &mut Option<Leaving>, why: Event) {
    if let Some(l) = leaving {
        l.why = why;
    }
}

/// Ends this connection as `g` says: `bye superseded`, `bye shutdown` (also for a dropped signal),
/// after an agent failure `error internal` and then `bye shutdown`, or, for a final end, the token
/// revoked as for `bye logout` and then `bye ended`.
fn let_go<C: Client>(
    ws: &C,
    authed: &Authed,
    peer: IpAddr,
    g: Result<Gone, oneshot::error::RecvError>,
) {
    match g {
        Ok(Gone::Superseded) => superseded(ws),
        Ok(Gone::Failed) => crate::agent_relay::end_fatal(ws),
        Ok(Gone::Ended) => {
            revoke(authed, peer, "ended");
            bye(ws, "ended");
        }
        Ok(Gone::Closed) | Err(_) => bye(ws, "shutdown"),
    }
}

/// A dead token: `bye expired`, unless a `Gone` was already sent. A final end sends its `Gone`
/// before it revokes, and then this connection says `bye ended`.
fn dead_or_gone<C: Client>(
    ws: &C,
    authed: &Authed,
    peer: IpAddr,
    superseded: &mut oneshot::Receiver<Gone>,
) {
    match superseded.try_recv() {
        Ok(g) => let_go(ws, authed, peer, Ok(g)),
        Err(_) => expired(ws),
    }
}

/// Revokes `authed`'s token for `why` (`logout` or `ended`) and logs it.
pub(crate) fn revoke(authed: &Authed, peer: IpAddr, why: &str) {
    authed.revoke();
    let (from, user) = (peer.to_canonical(), crate::login::user_field(&authed.user));
    log::info!(target: crate::login::AUDIT, "token revoked from={from} why={why} user={user}");
}

/// Waits until everything queued to the agent has been written, at most `FLUSH`.
pub(crate) async fn flush(ch: &tokio::sync::Mutex<AgentChannel>) {
    let ch = ch.lock().await;
    let _ = tokio::time::timeout(FLUSH, ch.flushed()).await;
}

/// How often a session's watcher looks at it.
pub(crate) const TICK: Duration = Duration::from_secs(1);
/// How long an ended session's channel is kept for its `shutdown` (the kill deadline, §1).
const FLUSH: Duration = Duration::from_secs(5);
/// How long an attach waits after an agent EOF for the platform's end.
const EOF_WAIT: Duration = Duration::from_secs(2);

/// Session `id`'s watcher (spec/local-channel.md §1–§2), started when the create registers
/// it. While nothing is attached it ends the session once the agent has exited, the queue to the
/// agent has been full for 10 s, or `idle` has passed since the last detach; it never waits on the
/// channel's lock, so an attach is never held up. An end from `exited` (the agent's or its Xorg's
/// exit, or a final end from the platform) also ends an attached session; the other ends while
/// attached are `attach`'s own and `Registry::close`'s.
pub(crate) async fn watch<P: Platform>(
    reg: Weak<Registry<P>>,
    id: String,
    mut exited: Exited,
    idle: Option<Duration>,
) {
    let mut tick = tokio::time::interval(TICK);
    tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    // Since when nothing has been attached, from the first look that found it so.
    let (mut gone, mut seen, mut detached) = (None::<End>, 0, None::<Instant>);
    loop {
        tokio::select! {
            e = &mut exited, if gone.is_none() => gone = Some(e),
            _ = tick.tick() => {}
        }
        let Some(reg) = reg.upgrade() else { return };
        let now = Instant::now();
        let since = detached.unwrap_or(now);
        let end = |ch: &AgentChannel| {
            let stalled = ch
                .queue_full_since()
                .is_some_and(|t| now >= t + QUEUE_STALL);
            if gone.is_some() {
                Some(Ending::Fail(ChannelError::Closed))
            } else if stalled {
                Some(Ending::Fail(ChannelError::QueueFull))
            } else if idle.is_some_and(|d| now >= since + d) {
                eprintln!("jdvd: session {id} idle, ending it");
                Some(Ending::Idle)
            } else {
                None
            }
        };
        match reg.tick(&id, &mut seen, end) {
            Tick::Ended(None) => return,
            // Unregistered, so no one else takes its lock: kept until `shutdown` is out.
            Tick::Ended(Some(ch)) => {
                drop(reg);
                flush(&ch).await;
                return;
            }
            // A final end: the holder's token is revoked and it gets `bye ended`. The agent or the
            // session's Xorg has exited (#572 item 1): it gets
            // `error internal` and `bye shutdown`. Then the kill hook runs.
            Tick::Attached if gone.is_some() => {
                let final_end = gone == Some(End::Final);
                reg.end(&id, if final_end { Gone::Ended } else { Gone::Failed });
                return;
            }
            Tick::Attached => detached = None,
            Tick::Detached => detached = Some(since),
        }
    }
}

/// `bye expired`, then a close.
pub(crate) fn expired<C: Client>(ws: &C) {
    bye(ws, "expired");
}

/// `bye <reason>`, then a close.
fn bye<C: Client>(ws: &C, reason: &str) {
    let body = ctl::Bye {
        reason: reason.into(),
    };
    let _ = ws.send(crate::auth::frame(0x000F, &body.encode()));
    ws.close(CloseReason::Normal);
}

#[cfg(test)]
pub(crate) mod tests {
    // Off Unix, the helpers of the Unix-only tests below go unused.
    #![cfg_attr(not(unix), allow(dead_code, unused_imports))]
    use super::*;
    use crate::auth::TYPE_ERROR;
    #[cfg(unix)]
    use crate::sessions::tests::serving::{Client, next_answering, select, start_with};
    #[cfg(unix)]
    use crate::sessions::tests::{Fake, Reg, ip, own, row, select_id};
    use crate::sessions::{Registry, SelectError};
    use futures_util::SinkExt;
    use jdv_proto::control::{Bye, Control, Error};
    use jdv_proto::frame::{HEADER_LEN, Header};
    use jdv_proto::local::Start;
    use jdv_transport::ws::WsTransport;
    use std::sync::Arc;
    use std::sync::atomic::Ordering::SeqCst;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    #[cfg(unix)]
    use tokio::net::UnixStream;

    const START: u16 = 0x7F01;
    pub(crate) const PAUSE: u16 = 0x7F02;
    pub(crate) const SHUTDOWN: u16 = 0x7F03;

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
        assert_eq!(t, START);
        Start::decode(&body).unwrap()
    }

    /// A connection with `codec` that selects the user's own session.
    #[cfg(unix)]
    pub(crate) async fn attach_as(
        r: &Reg,
        codec: ctl::Codec,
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
        let (h, c) = attach_as(&r, ctl::Codec::Vp9).await;
        let mut a = agent(&fake).await;
        let s = started(&mut a).await;
        assert_eq!((s.epoch, s.codec), (1, Codec::Vp9));
        assert_eq!((s.max_bitrate_bps, s.max_fps), (5_000_000, 15));
        drop(c);
        assert_eq!(read(&mut a).await, (PAUSE, vec![]));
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
                codecs: vec![ctl::Codec::Vp9],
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
            assert_eq!(read(&mut ag).await, (PAUSE, vec![]));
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
        let (tok, (h, mut c)) = start_on(r.clone(), ctl::Codec::Vp9, tokens.clone()).await;
        c.send(select("owner")).await.unwrap();
        let mut a = agent(&fake).await;
        assert_eq!(started(&mut a).await.epoch, 1);
        c.send(bye("logout")).await.unwrap();
        assert_eq!(read(&mut a).await, (PAUSE, vec![]));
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
        let (fresh, (_h2, mut c2)) = start_on(r.clone(), ctl::Codec::Vp9, tokens.clone()).await;
        c2.send(select("owner")).await.unwrap();
        assert_eq!(started(&mut a).await.epoch, 2);
        assert!(matches!(
            crate::login::lock(&tokens).open(&fresh, now),
            Open::Opened(..)
        ));
        assert_eq!((fake.calls.load(SeqCst), fake.kills.load(SeqCst)), (1, 0));
    }

    const ATTACH: &str =
        r#"INFO jdv::auth: attach from=192.0.2.1 user="alice" transport=websocket"#;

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
        let (h, mut c) = attach_as(&r, ctl::Codec::Vp9).await;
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
        assert_eq!(read(&mut a).await, (PAUSE, vec![]));
        assert_eq!((fake.calls.load(SeqCst), fake.kills.load(SeqCst)), (1, 0));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn unsupported_codec_refuses_only_that_connection() {
        let mut fake = Fake::default();
        fake.h264_only = true;
        let (r, fake) = reg(fake, Config::default());
        let (h, mut c) = attach_as(&r, ctl::Codec::Vp9).await;
        let (t, body) = next_answering(&mut c).await.expect("error");
        assert_eq!(t, TYPE_ERROR);
        assert_eq!(Error::decode(&body).unwrap().code, ErrorCode::Unsupported);
        assert!(next_answering(&mut c).await.is_none(), "then the close");
        h.await.unwrap();
        let (_h, _c) = attach_as(&r, ctl::Codec::H264).await;
        let mut a = agent(&fake).await;
        assert_eq!(started(&mut a).await.codec, Codec::H264);
        assert_eq!(fake.calls.load(SeqCst), 1);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn superseding_connection_gets_the_channel_after_bye_superseded() {
        let (r, fake) = reg(Fake::default(), Config::default());
        let (h, mut c) = attach_as(&r, ctl::Codec::Vp9).await;
        let mut a = agent(&fake).await;
        assert_eq!(started(&mut a).await.epoch, 1);
        let (_h2, _c2) = attach_as(&r, ctl::Codec::Vp9).await;
        let (t, body) = next_answering(&mut c).await.expect("bye");
        assert_eq!(t, 0x000F);
        assert_eq!(Bye::decode(&body).unwrap().reason, "superseded");
        assert!(next_answering(&mut c).await.is_none(), "then the close");
        h.await.unwrap();
        assert_eq!(read(&mut a).await, (PAUSE, vec![]));
        assert_eq!(started(&mut a).await.epoch, 2);
        assert_eq!(fake.calls.load(SeqCst), 1);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn agent_violation_during_an_attach_calls_the_kill_hook() {
        let (r, fake) = reg(Fake::default(), Config::default());
        let (h, mut c) = attach_as(&r, ctl::Codec::Vp9).await;
        let mut a = agent(&fake).await;
        started(&mut a).await;
        a.write_all(&[0xFF; HEADER_LEN]).await.unwrap(); // bad framing
        let (t, body) = next_answering(&mut c).await.expect("error");
        assert_eq!(t, TYPE_ERROR);
        assert_eq!(Error::decode(&body).unwrap().code, ErrorCode::Internal);
        h.await.unwrap();
        assert_eq!(read(&mut a).await, (SHUTDOWN, vec![]));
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
        assert_eq!(read(&mut a).await, (SHUTDOWN, vec![]));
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
        assert_eq!(read(&mut a).await, (SHUTDOWN, vec![]));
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
        let (h, mut c) = attach_as(&r, ctl::Codec::Vp9).await;
        let mut a = agent(&fake).await;
        started(&mut a).await;
        let t0 = Instant::now();
        a.write_all(&[0xFF; HEADER_LEN]).await.unwrap(); // bad framing
        let (t, body) = next_answering(&mut c).await.expect("error");
        assert_eq!(t, TYPE_ERROR);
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
        let (tok, (h, mut c)) = start_on(r.clone(), ctl::Codec::Vp9, tokens.clone()).await;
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
        assert_eq!(read(&mut a).await, (PAUSE, vec![]));
        assert_eq!((fake.calls.load(SeqCst), fake.kills.load(SeqCst)), (1, 0));
        let (_tok, (_h2, mut c2)) = start_on(r.clone(), ctl::Codec::Vp9, tokens.clone()).await;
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
        let (tok, (h, mut c)) = start_on(r.clone(), ctl::Codec::Vp9, tokens.clone()).await;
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
        assert_eq!(read(&mut a).await, (PAUSE, vec![]));
        assert_eq!(read(&mut a).await, (SHUTDOWN, vec![]));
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
        assert_eq!(read(&mut a).await, (PAUSE, vec![]));
        assert_eq!(read(&mut a).await, (SHUTDOWN, vec![]));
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
        assert_eq!(read(&mut a).await, (SHUTDOWN, vec![]));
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
        assert_eq!(read(&mut a).await, (PAUSE, vec![]));
        assert!(r.close("s1"));
        assert_eq!(read(&mut a).await, (SHUTDOWN, vec![]));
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
        assert_eq!(read(&mut a).await, (PAUSE, vec![]));
        assert_eq!(read(&mut a).await, (SHUTDOWN, vec![]));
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
        assert_eq!(read(&mut a).await, (PAUSE, vec![]));
        exit(&fake, End::Final);
        assert_eq!(read(&mut a).await, (SHUTDOWN, vec![]));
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
        assert_eq!(t, TYPE_ERROR);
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
            let (tok, (ha, mut ca)) = start_on(r.clone(), ctl::Codec::Vp9, tokens.clone()).await;
            let (hb, mut cb) = start_again(r.clone(), ctl::Codec::Vp9, tokens.clone(), tok).await;
            ca.send(select("owner")).await.unwrap();
            let mut a = agent(&fake).await;
            assert_eq!(started(&mut a).await.epoch, 1);
            ca.send(bye("logout")).await.unwrap();
            assert_eq!(read(&mut a).await, (PAUSE, vec![]));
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
            let (tok, (ha, mut ca)) = start_on(r.clone(), ctl::Codec::Vp9, tokens.clone()).await;
            let (hb, mut cb) = start_again(r.clone(), ctl::Codec::Vp9, tokens.clone(), tok).await;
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
            assert!(!got.iter().any(|t| [START, 0x0300].contains(t)), "{got:?}");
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
            let (tok, (ha, mut ca)) = start_on(r.clone(), ctl::Codec::Vp9, tokens.clone()).await;
            let (hb, mut cb) = start_again(r.clone(), ctl::Codec::Vp9, tokens.clone(), tok).await;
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
            assert!(!got.contains(&START), "{got:?}");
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
}
