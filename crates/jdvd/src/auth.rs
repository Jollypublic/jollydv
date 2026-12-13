//! The `auth` step of spec/protocol.md §3 step 2. Exactly one message is read
//! before authentication: channel 0, type `auth`, flags 0, 32 raw token bytes. No CBOR decoder is
//! reachable until the token is known.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use jdv_proto::control::{AuthOk, Bye, Control, Error, ErrorCode, Role};
use jdv_proto::header::FLAG_CBOR;
use jdv_proto::{channel, encode_message, message_type};
use jdv_transport::ws::CloseReason;
use tokio::sync::{oneshot, watch};
use tokio::time::Instant;
use zeroize::Zeroize;

use crate::control_rate::ControlRate;
use crate::liveness::{Client, Liveness, Origin};
use crate::login::{EXPIRES_MS, lock};
use crate::tokens::{Hash, Open, Tokens, WinAccount};

/// The error message's type, for the tests in other files until they use the protocol's constant.
#[cfg(test)]
pub(crate) use jdv_proto::message_type::ERROR as TYPE_ERROR;
const DEADLINE: Duration = Duration::from_secs(5);

/// An authenticated connection. Dropping it tells the token store the connection closed.
pub struct Authed {
    pub user: String,
    /// The uid of the entry PAM checked, from the token.
    pub uid: u32,
    /// The token's hash, never the token: a memory disclosure must not yield a usable token.
    hash: Hash,
    pub liveness: Liveness,
    /// The control and skipped-message caps, counted from `auth_ok`.
    pub rate: ControlRate,
    tokens: Arc<Mutex<Tokens>>,
    /// `true` once the token is revoked.
    revoked: watch::Receiver<bool>,
    /// The token's 12 h limit, on tokio's clock.
    deadline: Instant,
}

impl Drop for Authed {
    fn drop(&mut self) {
        lock(&self.tokens).close_hash(&self.hash, std::time::Instant::now());
    }
}

impl Authed {
    /// `bye logout`: the token stops working at once.
    pub fn revoke(&self) {
        lock(&self.tokens).revoke_hash(&self.hash);
    }

    /// What lets the registry revoke this token at a final end.
    pub fn revoker(&self) -> Revoker {
        Revoker::from_hash(self.tokens.clone(), self.hash)
    }

    /// Time left to the token's 12 h limit.
    pub fn remaining(&self) -> Option<Duration> {
        lock(&self.tokens).remaining_hash(&self.hash, std::time::Instant::now())
    }

    /// Resolves when the token is revoked, its 12 h limit passes or the store's signal is gone
    /// (fail closed); at once if it already has. Owned, so the connection's
    /// other branches may borrow `self`.
    pub fn dead(&self) -> impl Future<Output = ()> + Send + use<> {
        let (mut revoked, deadline) = (self.revoked.clone(), self.deadline);
        async move {
            let revoked = async {
                let _ = revoked.wait_for(|&r| r).await.map(drop);
            };
            tokio::select! {
                () = revoked => {}
                () = tokio::time::sleep_until(deadline) => {}
            }
        }
    }
}

/// Revokes one token, by its hash: not the token, and not an `Authed` (it counts no connection).
/// The registry keeps one with each holder; take it under the registry lock, never the reverse.
#[derive(Clone)]
pub struct Revoker {
    tokens: Arc<Mutex<Tokens>>,
    hash: Hash,
}

impl Revoker {
    /// `from_hash` by the token.
    #[cfg(test)]
    pub(crate) fn new(tokens: Arc<Mutex<Tokens>>, token: &[u8; 32]) -> Self {
        Self::from_hash(tokens, crate::tokens::hash(token))
    }

    /// A `Revoker` for the token with hash `hash`.
    pub(crate) fn from_hash(tokens: Arc<Mutex<Tokens>>, hash: Hash) -> Self {
        Self { tokens, hash }
    }

    /// The token stops working at once, as for `bye logout`.
    pub fn revoke(&self) {
        lock(&self.tokens).revoke_hash(&self.hash);
    }

    /// The token is live: not revoked, not past 12 h (`Authed::remaining` is `Some`).
    pub fn live(&self) -> bool {
        lock(&self.tokens).live_hash(&self.hash, std::time::Instant::now())
    }

    /// The Windows account in the token's record, which a console host's attach re-checks:
    /// `None` if the token is not live or has none.
    pub fn account(&self) -> Option<WinAccount> {
        lock(&self.tokens).account_hash(&self.hash, std::time::Instant::now())
    }
}

/// A control message: CBOR `body` on the control channel.
fn control(message_type: u16, body: &[u8]) -> Vec<u8> {
    encode_message(channel::CONTROL, message_type, FLAG_CBOR, body)
}

/// Runs the auth step on `ws`. On any refusal the connection is closed and `None` returned;
/// `authenticated_tx` fires only on success.
pub async fn authenticate<C: Client>(
    ws: &mut C,
    tokens: &Arc<Mutex<Tokens>>,
    authenticated_tx: oneshot::Sender<()>,
    origin: impl Into<Origin>,
) -> Option<Authed> {
    let mut msg = match tokio::time::timeout(DEADLINE, ws.recv()).await {
        Ok(Ok(Some(m))) => m,
        Ok(Ok(None)) => {
            ws.close(CloseReason::Normal);
            return None;
        }
        Ok(Err(e)) => {
            ws.close(CloseReason::for_error(&e));
            return None;
        }
        Err(_) => {
            ws.close(CloseReason::BadMessage);
            return None;
        }
    };
    let h = msg.header;
    // Only the token's hash outlives this block; both copies of the token are wiped here.
    let mut token = <[u8; 32]>::try_from(msg.body.as_slice()).ok();
    msg.body.zeroize();
    let well_formed = h.channel == channel::CONTROL
        && h.message_type == message_type::AUTH
        && h.flags == 0
        && h.length == 32;
    let hash = (token.as_ref())
        .filter(|_| well_formed)
        .map(crate::tokens::hash);
    token.zeroize();
    let Some(hash) = hash else {
        ws.close(CloseReason::BadMessage);
        return None;
    };
    // The signal and the limit are taken under the same lock as the count.
    let (opened, revoked, left) = {
        let mut t = lock(tokens);
        let now = std::time::Instant::now();
        let opened = t.open_hash(&hash, now);
        (
            opened,
            t.watch_hash(&hash, now),
            t.remaining_hash(&hash, now),
        )
    };
    let (user, uid) = match opened {
        Open::Opened(user, uid) => (user, uid),
        Open::Busy => {
            // At a connection cap; nothing was counted, the token stays valid,
            // and the connection never leaves the pre-auth state.
            let body = Bye {
                reason: "busy".into(),
            }
            .encode();
            let _ = ws.send(control(message_type::BYE, &body));
            ws.close(CloseReason::Normal); // drains the bye first
            return None;
        }
        Open::Unknown => {
            let body = Error {
                code: ErrorCode::AuthFailed,
                detail: None,
            }
            .encode();
            let _ = ws.send(control(message_type::ERROR, &body));
            ws.close(CloseReason::Normal); // drains the error first
            return None;
        }
    };
    // From here on `authed` closes the token again if we bail out.
    let authed = Authed {
        user: user.clone(),
        uid,
        hash,
        liveness: Liveness::new(origin),
        rate: ControlRate::new(),
        tokens: tokens.clone(),
        // Both are there for an opened token; without them it is dead at once.
        revoked: revoked.unwrap_or_else(|| watch::channel(true).1),
        deadline: Instant::now() + left.unwrap_or_default(),
    };
    let body = AuthOk {
        user,
        role: Role::Owner,
        expires_ms: EXPIRES_MS,
    }
    .encode();
    if ws.send(control(message_type::AUTH_OK, &body)).is_err() {
        ws.close(CloseReason::Normal);
        return None;
    }
    // No await between the send and this call: the pre-auth cap holds exactly until `auth_ok`.
    ws.auth_done();
    let _ = authenticated_tx.send(());
    Some(authed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::{SinkExt, StreamExt};
    use jdv_proto::control::Clock;
    use jdv_proto::frame::{Dir, HEADER_LEN};
    use jdv_proto::header::Header;
    use jdv_transport::Transport;
    use jdv_transport::ws::WsTransport;
    use tokio::io::{DuplexStream, duplex};
    use tokio_tungstenite::WebSocketStream;
    use tokio_tungstenite::tungstenite::Message;
    use tokio_tungstenite::tungstenite::protocol::Role as WsRole;

    type Client = WebSocketStream<DuplexStream>;
    const MIN: Duration = Duration::from_secs(60);

    async fn setup() -> (WsTransport<DuplexStream>, Client) {
        let (a, b) = duplex(1 << 16);
        let server = WsTransport::from_raw(a, WsRole::Server, Dir::ServerToClient, None).await;
        let client = WebSocketStream::from_raw_socket(b, WsRole::Client, None).await;
        (server, client)
    }

    fn raw(message_type: u16, flags: u8, length: u32, body: &[u8]) -> Message {
        let h = Header {
            channel: 0,
            message_type,
            flags,
            length,
        };
        let mut v = h.encode().to_vec();
        v.extend_from_slice(body);
        Message::Binary(v.into())
    }

    fn auth_msg(token: &[u8; 32]) -> Message {
        raw(message_type::AUTH, 0, 32, token)
    }

    fn store() -> (Arc<Mutex<Tokens>>, [u8; 32]) {
        let tokens = Arc::new(Mutex::new(Tokens::default()));
        let tok = lock(&tokens)
            .issue("alice", 1000, std::time::Instant::now())
            .unwrap();
        (tokens, tok)
    }

    /// Runs `authenticate` against `msgs` and checks the connection was refused.
    async fn refused(msgs: Vec<Message>) -> Duration {
        let (mut ws, mut client) = setup().await;
        let (tokens, _) = store();
        for m in msgs {
            client.send(m).await.unwrap();
        }
        let (tx, mut rx) = oneshot::channel();
        let t0 = Instant::now();
        assert!(authenticate(&mut ws, &tokens, tx, t0).await.is_none());
        assert!(ws.close_reason().is_some());
        assert!(rx.try_recv().is_err(), "signal must not fire");
        t0.elapsed()
    }

    #[tokio::test(start_paused = true)]
    async fn malformed_auth_is_refused() {
        let tok = [7u8; 32];
        for m in [
            raw(message_type::AUTH, 0, 31, &tok[..31]),
            raw(message_type::AUTH, 0, 33, &[7; 33]),
            raw(message_type::AUTH, 1, 32, &tok),
            raw(0x0020, 0, 32, &tok),
        ] {
            assert_eq!(refused(vec![m]).await, Duration::ZERO);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn sixty_five_bytes_refused_at_once() {
        let body = [0u8; 57];
        assert_eq!(
            refused(vec![raw(message_type::AUTH, 0, 57, &body)]).await,
            Duration::ZERO
        );
    }

    #[tokio::test(start_paused = true)]
    async fn one_kib_waits_for_the_deadline() {
        let body = [0u8; 1016];
        assert_eq!(
            refused(vec![raw(message_type::AUTH, 0, 1016, &body)]).await,
            DEADLINE
        );
    }

    #[tokio::test(start_paused = true)]
    async fn silence_closes_at_five_seconds() {
        assert_eq!(refused(vec![]).await, DEADLINE);
    }

    #[tokio::test(start_paused = true)]
    async fn unknown_token_gets_auth_failed_then_close() {
        let (mut ws, mut client) = setup().await;
        let (tokens, _) = store();
        client.send(auth_msg(&[9; 32])).await.unwrap();
        let (tx, mut rx) = oneshot::channel();
        assert!(
            authenticate(&mut ws, &tokens, tx, Instant::now())
                .await
                .is_none()
        );
        assert!(rx.try_recv().is_err());
        let Some(Ok(Message::Binary(b))) = client.next().await else {
            panic!("expected the error message");
        };
        let h = Header::decode(&b).unwrap();
        assert_eq!(h.message_type, message_type::ERROR);
        let e = Error::decode(&b[HEADER_LEN..]).unwrap();
        assert_eq!(e.code, ErrorCode::AuthFailed);
        assert!(!matches!(client.next().await, Some(Ok(Message::Binary(_)))));
    }

    #[tokio::test(start_paused = true)]
    async fn success_sends_auth_ok_and_fires_the_signal() {
        let (mut ws, mut client) = setup().await;
        let (tokens, tok) = store();
        client.send(auth_msg(&tok)).await.unwrap();
        let (tx, rx) = oneshot::channel();
        let authed = authenticate(&mut ws, &tokens, tx, Instant::now())
            .await
            .unwrap();
        assert_eq!(authed.user, "alice");
        assert_eq!(authed.uid, 1000, "the token's uid");
        assert_eq!(authed.hash, crate::tokens::hash(&tok));
        rx.await.unwrap();
        let Some(Ok(Message::Binary(b))) = client.next().await else {
            panic!("expected auth_ok");
        };
        assert_eq!(
            Header::decode(&b).unwrap().message_type,
            message_type::AUTH_OK
        );
        let ok = AuthOk::decode(&b[HEADER_LEN..]).unwrap();
        assert_eq!(
            ok,
            AuthOk {
                user: "alice".into(),
                role: Role::Owner,
                expires_ms: EXPIRES_MS
            }
        );
    }

    #[tokio::test(start_paused = true)]
    async fn pipelined_message_is_received_after_auth_ok() {
        let (mut ws, mut client) = setup().await;
        let (tokens, tok) = store();
        client.send(auth_msg(&tok)).await.unwrap();
        client.send(raw(0x0020, 0, 92, &[0; 92])).await.unwrap(); // 100 bytes
        let (tx, _rx) = oneshot::channel();
        let _authed = authenticate(&mut ws, &tokens, tx, Instant::now())
            .await
            .unwrap();
        let m = ws.recv().await.unwrap().unwrap();
        assert_eq!((m.header.message_type, m.body.len()), (0x0020, 92));
    }

    #[tokio::test(start_paused = true)]
    async fn drop_starts_the_thirty_minute_window() {
        let (tokens, tok) = store();
        let other = lock(&tokens)
            .issue("bob", 1000, std::time::Instant::now())
            .unwrap();
        for t in [tok, other] {
            let (mut ws, mut client) = setup().await;
            client.send(auth_msg(&t)).await.unwrap();
            let (tx, _rx) = oneshot::channel();
            drop(authenticate(&mut ws, &tokens, tx, Instant::now()).await);
        }
        let now = std::time::Instant::now();
        let open = |t, at| lock(&tokens).open(t, at);
        assert_eq!(
            open(&tok, now + MIN * 29),
            Open::Opened("alice".into(), 1000)
        );
        assert_eq!(open(&other, now + MIN * 30), Open::Unknown);
    }

    /// Authenticates one connection with `tok`; keep the client so the duplex stays open.
    async fn open_one(tokens: &Arc<Mutex<Tokens>>, tok: &[u8; 32]) -> (Option<Authed>, Client) {
        let (mut ws, mut client) = setup().await;
        client.send(auth_msg(tok)).await.unwrap();
        let (tx, _rx) = oneshot::channel();
        (
            authenticate(&mut ws, tokens, tx, Instant::now()).await,
            client,
        )
    }

    #[tokio::test(start_paused = true)]
    async fn dead_resolves_at_once_for_a_revoked_or_expired_token() {
        let at_once = |a: &Authed| tokio::time::timeout(Duration::ZERO, a.dead());
        let (tokens, tok) = store();
        let (a, _c) = open_one(&tokens, &tok).await;
        let a = a.unwrap();
        assert!(at_once(&a).await.is_err(), "live");
        lock(&tokens).revoke(&tok);
        assert!(at_once(&a).await.is_ok(), "revoked");
        let other = lock(&tokens).issue("bob", 1000, std::time::Instant::now());
        let (b, _c) = open_one(&tokens, &other.unwrap()).await;
        let b = b.unwrap();
        tokio::time::advance(MIN * (12 * 60 - 1)).await;
        assert!(at_once(&b).await.is_err(), "live for 12 h");
        tokio::time::advance(MIN).await;
        assert!(at_once(&b).await.is_ok(), "expired");
    }

    #[tokio::test(start_paused = true)]
    async fn ninth_connection_gets_bye_busy_then_close() {
        let (tokens, tok) = store();
        let mut held = Vec::new();
        for _ in 0..crate::tokens::MAX_OPEN_PER_USER {
            let (a, c) = open_one(&tokens, &tok).await;
            held.push((a.expect("under the cap"), c));
        }
        let (mut ws, mut client) = setup().await;
        client.send(auth_msg(&tok)).await.unwrap();
        let (tx, mut rx) = oneshot::channel();
        assert!(
            authenticate(&mut ws, &tokens, tx, Instant::now())
                .await
                .is_none()
        );
        assert!(ws.close_reason().is_some());
        assert!(rx.try_recv().is_err(), "signal must not fire");
        let Some(Ok(Message::Binary(b))) = client.next().await else {
            panic!("expected bye");
        };
        let h = Header::decode(&b).unwrap();
        assert_eq!((h.channel, h.message_type, h.flags), (0, 0x000F, FLAG_CBOR));
        assert_eq!(Bye::decode(&b[HEADER_LEN..]).unwrap().reason, "busy");
        assert!(!matches!(client.next().await, Some(Ok(Message::Binary(_)))));
        // One connection closes: the token still works.
        drop(held.pop());
        let (again, mut c) = open_one(&tokens, &tok).await;
        assert_eq!(again.unwrap().user, "alice");
        let Some(Ok(Message::Binary(b))) = c.next().await else {
            panic!("expected auth_ok");
        };
        assert_eq!(
            Header::decode(&b).unwrap().message_type,
            message_type::AUTH_OK
        );
    }

    #[tokio::test(start_paused = true)]
    async fn two_connections_share_one_origin() {
        let origin = Instant::now();
        let (tokens, tok) = store();
        let (mut ws1, mut c1) = setup().await;
        c1.send(auth_msg(&tok)).await.unwrap();
        let (tx, _r1) = oneshot::channel();
        let mut a = authenticate(&mut ws1, &tokens, tx, origin).await.unwrap();
        tokio::time::sleep(Duration::from_secs(1)).await;
        let (mut ws2, mut c2) = setup().await;
        c2.send(auth_msg(&tok)).await.unwrap();
        let (tx, _r2) = oneshot::channel();
        let mut b = authenticate(&mut ws2, &tokens, tx, origin).await.unwrap();
        let t1 = |f: Vec<u8>| Clock::decode(&f[HEADER_LEN..]).unwrap().t1_us;
        let (sa, sb) = (
            a.liveness.next().await.unwrap(),
            b.liveness.next().await.unwrap(),
        );
        let (fa, fb) = (a.liveness.clock(sa)(), b.liveness.clock(sb)());
        assert_eq!((t1(fa), t1(fb)), (1_000_000, 1_000_000));
    }

    /// The same `auth` step over any `Client`.
    #[tokio::test(start_paused = true)]
    async fn authenticate_takes_any_client() {
        let (tokens, tok) = store();
        for (t, want) in [(tok, message_type::AUTH_OK), ([9; 32], message_type::ERROR)] {
            let (mut ws, mut client) = setup().await;
            client.send(auth_msg(&t)).await.unwrap();
            let count = Arc::new(crate::tx_count::TxCount::default());
            let mut counted = crate::tx_count::Counted::new(&mut ws, count.clone());
            let (tx, _rx) = oneshot::channel();
            let authed = authenticate(&mut counted, &tokens, tx, Instant::now()).await;
            assert_eq!(authed.is_some(), want == message_type::AUTH_OK);
            let Some(Ok(Message::Binary(b))) = client.next().await else {
                panic!("expected an answer");
            };
            assert_eq!(Header::decode(&b).unwrap().message_type, want);
            if want == message_type::ERROR {
                let e = Error::decode(&b[HEADER_LEN..]).unwrap();
                assert_eq!(e.code, ErrorCode::AuthFailed);
                assert!(!matches!(client.next().await, Some(Ok(Message::Binary(_)))));
            }
            let l = count.take("s", 1.0).unwrap();
            assert!(l.contains(" other=1/"), "{l}");
        }
    }
}
