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
use jdv_proto::control::{self, Control, ErrorCode};
use jdv_proto::file_quota::QuotaLimits;
use jdv_proto::media::Codec;
use jdv_proto::{channel, message_type};
use jdv_transport::ws::CloseReason;
use tokio::sync::oneshot;
use tokio::time::{Instant, MissedTickBehavior};

use crate::agent_relay::{AgentChannel, ChannelError, QUEUE_STALL};
use crate::auth::Authed;
use crate::handshake::{Negotiated, is_logout, log_out, refuse};
use crate::liveness::Client;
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
fn media_codec(c: control::Codec) -> Codec {
    match c {
        control::Codec::H264 => Codec::H264,
        control::Codec::Vp9 => Codec::Vp9,
        control::Codec::Vp8 => Codec::Vp8,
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
                Ok(Some(m)) if (m.header.channel, m.header.message_type) == (channel::CONTROL, message_type::CLOCK_SYNC) => {
                    let _ = n.authed.liveness.answered(message_type::CLOCK_SYNC, &m.body);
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
    let body = control::Bye {
        reason: reason.into(),
    };
    let _ = ws.send(crate::auth::frame(message_type::BYE, &body.encode()));
    ws.close(CloseReason::Normal);
}

#[cfg(test)]
pub(crate) mod tests;
