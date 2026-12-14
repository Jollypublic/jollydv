//! `hello`/`welcome` (spec/protocol.md §3 step 3): after `auth_ok` the client has to send
//! `hello`; jdvd picks a codec and answers `welcome`. The `clock_sync` probes of `liveness` run from
//! `auth_ok`, so they are polled here beside `recv`.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

use jdv_proto::control::{AudioCodec, Bye, Control, ErrorCode, ErrorMessage, Hello, Welcome};
use jdv_proto::header::{FLAG_CBOR, HeaderError};
use jdv_proto::media::Codec;
use jdv_proto::{PROTOCOL_VERSION, channel, encode_message, message_type};
use jdv_transport::TransportError;
use jdv_transport::ws::CloseReason;
use tokio::sync::oneshot;

use crate::auth::{Authed, authenticate};
use crate::capability::Capability;
use crate::liveness::{Answer, Client, Origin};
use crate::tokens::Tokens;

/// What the session layer gets once `hello`/`welcome` is done.
pub struct Negotiated {
    pub user: String,
    /// The accepted connection's address, canonical (an IPv4-mapped IPv6 address is the IPv4 one).
    pub peer: IpAddr,
    pub codec: Codec,
    /// Whether `welcome` carried `audio`: only then may this connection turn audio on.
    pub audio: bool,
    /// Holds the running probes (`authed.liveness`); dropping it releases the token.
    pub authed: Authed,
}

/// Queues `error` `code` and closes; the close drains the error first.
pub(crate) fn refuse<C: Client>(ws: &C, code: ErrorCode, reason: CloseReason) {
    refuse_with(ws, code, None, reason);
}

/// `refuse`, with the error's `detail`.
fn refuse_with<C: Client>(ws: &C, code: ErrorCode, detail: Option<&str>, reason: CloseReason) {
    let detail = detail.map(str::to_owned);
    let body = ErrorMessage { code, detail }.encode();
    let _ = ws.send(encode_message(
        channel::CONTROL,
        message_type::ERROR,
        FLAG_CBOR,
        &body,
    ));
    ws.close(reason);
}

/// Whether a known channel-0 message is a `bye` that decodes with reason `sign_out`.
pub(crate) fn is_logout(channel: u8, message_type: u16, body: &[u8]) -> bool {
    (channel, message_type) == (channel::CONTROL, message_type::BYE)
        && Bye::decode(body).is_ok_and(|b| b.reason == "sign_out")
}

/// `bye sign_out` before attach: the token is revoked and the connection closed
/// normally, with no reply, as the attach relay does.
pub(crate) fn log_out<C: Client>(ws: &C, authed: &Authed, peer: IpAddr) {
    crate::lifecycle::revoke(authed, peer, "sign_out");
    ws.close(CloseReason::Normal);
}

/// Runs `hello`/`welcome` on an authenticated `ws`. On any refusal the connection is closed (with
/// `error` where the protocol says so) and `None` returned. `audio` is jdvd's `--audio` switch:
/// `welcome.audio` is `opus` only when it is on, `hello.audio` lists `opus` and `ws` carries
/// channel 7.
pub async fn negotiate<C: Client>(
    mut ws: C,
    mut authed: Authed,
    cap: Capability,
    audio: bool,
    clipboard: bool,
    peer: IpAddr,
) -> Option<(C, Negotiated)> {
    let bad = |ws: &C| refuse(ws, ErrorCode::BadMessage, CloseReason::BadMessage);
    let dead = authed.dead();
    tokio::pin!(dead);
    let hello = loop {
        let m = tokio::select! {
            // A dead token first.
            biased;
            () = &mut dead => {
                crate::lifecycle::expired(&ws);
                return None;
            }
            probe = authed.liveness.next() => {
                // `None`: 10 s unanswered.
                if probe.is_none_or(|seq| ws.send_stamped(authed.liveness.clock(seq)).is_err()) {
                    ws.close(CloseReason::Normal);
                    return None;
                }
                continue;
            }
            m = ws.recv() => m,
        };
        let m = match m {
            Ok(Some(m)) => m,
            Ok(None) => {
                ws.close(CloseReason::Normal);
                return None;
            }
            // The transport leaves these to us, so `error` can go out before the close.
            Err(TransportError::Header(
                HeaderError::LocalType | HeaderError::WrongChannelOrDir,
            )) => {
                bad(&ws);
                return None;
            }
            Err(e) => {
                ws.close(CloseReason::for_error(&e));
                return None;
            }
        };
        let h = m.header;
        if !authed.rate.admits(h.channel, h.message_type, m.known) {
            bad(&ws);
            return None;
        }
        if !m.known {
            // An unknown type within a known channel is skipped (protocol §1).
        } else if (h.channel, h.message_type) == (channel::CONTROL, message_type::CLOCK_SYNC) {
            if authed.liveness.answered(h.message_type, &m.body) == Answer::Malformed {
                bad(&ws);
                return None;
            }
        } else if let (channel::CONTROL, message_type::HELLO, Ok(hello)) =
            (h.channel, h.message_type, Hello::decode(&m.body))
        {
            break hello;
        } else if is_logout(h.channel, h.message_type, &m.body) {
            log_out(&ws, &authed, peer);
            return None;
        } else {
            bad(&ws);
            return None;
        }
    };
    // The version before the codecs: a client of another version is refused, and a page reloads once on the detail.
    if hello.protocol_version != PROTOCOL_VERSION {
        let detail = Some("protocol_version");
        refuse_with(&ws, ErrorCode::Unsupported, detail, CloseReason::Normal);
        return None;
    }
    // The client's codecs the host can encode, each once, in the client's order; the first is
    // the pick.
    let mut codecs: Vec<Codec> = Vec::new();
    for c in hello.codecs {
        if cap.can_encode(c) && !codecs.contains(&c) {
            codecs.push(c);
        }
    }
    let Some(&codec) = codecs.first() else {
        refuse(&ws, ErrorCode::Unsupported, CloseReason::Normal);
        return None;
    };
    let offered = hello.audio.contains(&AudioCodec::Opus);
    let audio = (audio && offered && ws.carries_audio()).then_some(AudioCodec::Opus);
    let welcome = Welcome {
        protocol_version: PROTOCOL_VERSION,
        codecs,
        default_codec: codec,
        extensions: BTreeMap::new(),
        audio,
        // `--clipboard off`: the page learns it from `welcome`.
        clipboard: (!clipboard).then_some(false),
    };
    let welcome = encode_message(
        channel::CONTROL,
        message_type::WELCOME,
        FLAG_CBOR,
        &welcome.encode(),
    );
    if ws.send(welcome).is_err() {
        ws.close(CloseReason::Normal);
        return None;
    }
    let user = authed.user.clone();
    Some((
        ws,
        Negotiated {
            user,
            peer: peer.to_canonical(),
            codec,
            audio: audio.is_some(),
            authed,
        },
    ))
}

/// `authenticate` then `negotiate`, for the listener.
#[allow(clippy::too_many_arguments)] // both listeners (WebSocket and WebTransport) pass each part as they hold it
pub async fn run<C: Client>(
    mut ws: C,
    tokens: &Arc<Mutex<Tokens>>,
    cap: Capability,
    audio: bool,
    clipboard: bool,
    authenticated_tx: oneshot::Sender<()>,
    origin: impl Into<Origin>,
    peer: IpAddr,
) -> Option<(C, Negotiated)> {
    let authed = authenticate(&mut ws, tokens, authenticated_tx, origin).await?;
    negotiate(ws, authed, cap, audio, clipboard, peer).await
}

#[cfg(test)]
mod tests;
