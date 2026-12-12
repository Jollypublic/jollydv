//! WebSocket transport: one connection, per-channel queues, priority video ≥ control > bulk,
//! at most one unsent video frame (ADR-001 §2).

use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use futures_util::stream::{SplitSink, SplitStream};
use futures_util::{SinkExt, StreamExt};
use jdv_proto::frame::{Dir, FrameError, HEADER_LEN, Header, MAX_EXTENSION_BODY, max_body};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{Notify, watch};
use tokio::time::Instant;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_tungstenite::tungstenite::protocol::{CloseFrame, Role, WebSocketConfig};
use tokio_tungstenite::tungstenite::{Error as WsError, Message};

use crate::queues::{LinkState, Make, Queues};
use crate::shared::{CLOSE_TIMEOUT, Closing, Shared, Turn};
use crate::slots::{SendVideo, SlotState, Slots};
use crate::{Incoming, SendOutcome, Session, Transport, TransportError};

pub(crate) const TYPE_LAYOUT: u16 = 0x0006;
pub(crate) const TYPE_CURSOR: u16 = 0x000B;

/// Largest WebSocket payload (header included) a peer may send us, from the channel limits.
fn max_payload(recv: Dir, ext_limit: Option<u32>) -> usize {
    let core = (0..=5).filter_map(|c| max_body(c, recv)).max().unwrap_or(0);
    let ext = ext_limit.unwrap_or(0).min(MAX_EXTENSION_BODY);
    HEADER_LEN + core.max(ext) as usize
}

fn opposite(d: Dir) -> Dir {
    match d {
        Dir::ClientToServer => Dir::ServerToClient,
        Dir::ServerToClient => Dir::ClientToServer,
    }
}

/// The WebSocket config for a connection where we send as `own`: message and frame size are
/// capped from the channel limits so tungstenite refuses oversize data before buffering it.
/// [`WsTransport::from_raw`] applies it; a stream's limits can't be changed after construction.
pub fn ws_config(own: Dir, ext_limit: Option<u32>) -> WebSocketConfig {
    let max = max_payload(opposite(own), ext_limit);
    WebSocketConfig::default()
        .max_message_size(Some(max))
        .max_frame_size(Some(max))
}

/// Most a peer may send before auth: one frame header (≤ 14 bytes) and a 64-byte payload.
const PRE_AUTH_READ: usize = 78;
/// Largest message `recv` yields before `auth_done()`.
const PRE_AUTH_MSG: usize = 64;

#[derive(Default)]
struct CapState {
    capped: bool,
    authed: bool,
    read: usize,
    waker: Option<Waker>,
}

/// An `AsyncRead` adapter that, while capped, lets only [`PRE_AUTH_READ`] bytes through and then
/// stays `Pending` (never `Ok(0)`) until the cap is lifted. Writes pass through.
struct PreAuthCap<S> {
    inner: S,
    st: Arc<Mutex<CapState>>,
}

impl<S: AsyncRead + Unpin> AsyncRead for PreAuthCap<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let room = {
            let mut st = self.st.lock().unwrap();
            if !st.capped {
                drop(st);
                return Pin::new(&mut self.inner).poll_read(cx, buf);
            }
            let left = PRE_AUTH_READ - st.read;
            if left == 0 {
                st.waker = Some(cx.waker().clone());
                return Poll::Pending;
            }
            left.min(buf.remaining())
        };
        let mut sub = ReadBuf::new(buf.initialize_unfilled_to(room));
        let r = Pin::new(&mut self.inner).poll_read(cx, &mut sub);
        let n = sub.filled().len();
        if r.is_ready() {
            buf.advance(n);
            self.st.lock().unwrap().read += n;
        }
        r
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PreAuthCap<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        b: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, b)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// The WebSocket close code to send for a transport error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CloseReason {
    Normal,
    BadMessage,
    NotBinary,
    ControlStall,
    TooLarge,
}

impl CloseReason {
    pub fn code(self) -> u16 {
        match self {
            Self::Normal => 1000,
            Self::BadMessage => 1002,
            Self::NotBinary => 1003,
            Self::ControlStall => 1008,
            Self::TooLarge => 1009,
        }
    }

    pub fn for_error(e: &TransportError) -> Self {
        match e {
            TransportError::Closed => Self::Normal,
            TransportError::Full => Self::ControlStall,
            TransportError::NotBinary => Self::NotBinary,
            TransportError::Header(FrameError::TooLarge) => Self::TooLarge,
            TransportError::Header(_) | TransportError::WebSocket(_) => Self::BadMessage,
        }
    }
}

type Sink<S> = SplitSink<WebSocketStream<PreAuthCap<S>>, Message>;

enum Step {
    Sent,
    Failed,
    Stalled,
    /// The close was started without a drain, or its 2 s have run out.
    Abort,
}

async fn sleep_opt(t: Option<Instant>) {
    match t {
        Some(t) => tokio::time::sleep_until(t).await,
        None => std::future::pending().await,
    }
}

/// One write (`send`: true once written whole), raced against the control stall deadline and
/// the close deadline, so neither a full control queue nor a `close` waits for a peer that has
/// stopped reading.
async fn send_one(
    s: &Shared,
    link: &mut watch::Receiver<LinkState>,
    close: &mut watch::Receiver<Option<Closing>>,
    send: impl Future<Output = bool>,
) -> Step {
    tokio::pin!(send);
    loop {
        let stall = s.q.lock().unwrap().stall_deadline();
        let c = *close.borrow();
        if c.is_some_and(|c| !c.drain) {
            return Step::Abort;
        }
        tokio::select! {
            r = &mut send => return if r { Step::Sent } else { Step::Failed },
            () = sleep_opt(stall) => {}
            _ = link.changed() => {}
            () = sleep_opt(c.map(|c| c.at + CLOSE_TIMEOUT)) => return Step::Abort,
            _ = close.changed() => {}
        }
        s.q.lock().unwrap().tick(Instant::now());
        if link.borrow().stalled {
            return Step::Stalled;
        }
    }
}

/// Where a writer puts one whole message; the future is true once it is written.
pub(crate) trait WriteMsg {
    fn write(&mut self, m: Vec<u8>) -> impl Future<Output = bool> + Send;
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send> WriteMsg for Sink<S> {
    async fn write(&mut self, m: Vec<u8>) -> bool {
        self.send(Message::Binary(m.into())).await.is_ok()
    }
}

/// The writer's loop, both transports': it takes [`Shared::next`] and hands each whole message
/// to `write` until a close reason is set, and returns that reason.
pub(crate) async fn write_loop(s: &Shared, write: &mut impl WriteMsg) -> Closing {
    let mut link = s.q.lock().unwrap().subscribe();
    let mut close = s.close.subscribe();
    let mut turn = Turn::default();
    loop {
        let c = *close.borrow();
        if let Some(c) = c {
            return c;
        }
        let next = s.next(&mut turn, Instant::now());
        match next {
            Some((e, is_layout)) => {
                let step = match s.build(e) {
                    Some(m) => send_one(s, &mut link, &mut close, write.write(m)).await,
                    None => Step::Failed, // a stamped message failing `check`: as a bad write
                };
                match step {
                    Step::Sent => {
                        if is_layout {
                            s.slots.lock().unwrap().layout_written();
                        }
                    }
                    Step::Abort => {}
                    Step::Failed => s.end(CloseReason::BadMessage, false),
                    Step::Stalled => s.end(CloseReason::ControlStall, false),
                }
            }
            None => tokio::select! {
                () = s.wake.notified() => {}
                _ = close.changed() => {}
            },
        }
    }
}

async fn writer<S: AsyncRead + AsyncWrite + Unpin + Send>(s: Arc<Shared>, mut tx: Sink<S>) {
    let end = write_loop(&s, &mut tx).await;
    let frame = Message::Close(Some(CloseFrame {
        code: CloseCode::from(end.reason.code()),
        reason: "".into(),
    }));
    // A peer that stopped reading never accepts the close frame, so it is bounded.
    let _ = tokio::time::timeout_at(end.at + CLOSE_TIMEOUT, async {
        loop {
            let e = s.q.lock().unwrap().pop_control(Instant::now());
            match e.filter(|_| end.drain).and_then(|e| s.build(e)) {
                Some(m) => tx.send(Message::Binary(m.into())).await?,
                None => break,
            }
        }
        tx.send(frame).await?;
        tx.flush().await
    })
    .await;
    // `SplitSink` can't reach `poll_shutdown`: the socket closes when both halves are dropped.
    drop(tx);
}

/// A [`Transport`] over one WebSocket connection.
pub struct WsTransport<S> {
    own: Dir,
    ext_limit: Option<u32>,
    shared: Arc<Shared>,
    /// `None` once a local close has dropped the read half.
    rx: Option<SplitStream<WebSocketStream<PreAuthCap<S>>>>,
    cap: Arc<Mutex<CapState>>,
    link: watch::Receiver<LinkState>,
    close: watch::Receiver<Option<Closing>>,
    /// `recv` ended the connection itself by returning an error; it may still be called.
    failed: bool,
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send + 'static> WsTransport<S> {
    /// Wraps an upgraded connection with [`ws_config`] limits; must be called inside a tokio
    /// runtime. `own` is the direction we send in. A `Role::Server` is read-capped until
    /// [`auth_done`](Self::auth_done); a `Role::Client` starts authenticated.
    pub async fn from_raw(stream: S, role: Role, own: Dir, ext_limit: Option<u32>) -> Self {
        let cap = Arc::new(Mutex::new(CapState {
            capped: role == Role::Server,
            authed: role != Role::Server,
            ..CapState::default()
        }));
        let stream = PreAuthCap {
            inner: stream,
            st: cap.clone(),
        };
        let ws =
            WebSocketStream::from_raw_socket(stream, role, Some(ws_config(own, ext_limit))).await;
        let (tx, rx) = ws.split();
        let q = Queues::new();
        let link = q.subscribe();
        let shared = Arc::new(Shared {
            q: Mutex::new(q),
            slots: Mutex::new(Slots::new()),
            ended: watch::channel(None).0,
            wake: Notify::new(),
            close: watch::channel(None).0,
            own,
            ext_limit,
        });
        tokio::spawn(writer(shared.clone(), tx));
        WsTransport {
            own,
            ext_limit,
            close: shared.close.subscribe(),
            shared,
            rx: Some(rx),
            cap,
            link,
            failed: false,
        }
    }

    /// Ends the connection: new sends are refused with `Closed`; the writer finishes the send in
    /// progress, sends what control already holds, then a close frame carrying `reason`, all
    /// within 2 s of this call. A pending or the next `recv` then returns `Closed`.
    pub fn close(&self, reason: CloseReason) {
        self.shared.end(reason, true);
    }

    /// Why the connection ended locally, if it did (the first reason wins).
    pub fn close_reason(&self) -> Option<CloseReason> {
        self.shared.close.borrow().map(|c| c.reason)
    }

    /// Lifts the pre-auth read cap and the 64-byte message check.
    pub fn auth_done(&self) {
        let mut st = self.cap.lock().unwrap();
        st.capped = false;
        st.authed = true;
        if let Some(w) = st.waker.take() {
            w.wake();
        }
    }
}

impl<S> WsTransport<S> {
    /// Queues a control message whose whole bytes `make` returns when the writer takes it from
    /// the control queue, just before the WebSocket write (protocol §4.2: a timestamp is taken
    /// when the message is written, not when it's queued). It counts as 64 bytes against the
    /// control queue's bound. The writer checks the message as `send` does, and it must be one
    /// `send` would queue on control (channel 0 other than a layout or cursor, or channel 3); one
    /// that fails ends the connection as a failed write does, with 1002.
    pub fn send_stamped(&self, make: Make) -> Result<(), TransportError> {
        self.shared.send_stamped(make)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send + 'static> Session for WsTransport<S> {
    fn send_video(&self, msg: Vec<u8>) -> Result<SendVideo, TransportError> {
        self.shared.send_video(msg)
    }

    fn auth_done(&self) {
        WsTransport::auth_done(self);
    }

    fn close(&self, reason: CloseReason) {
        WsTransport::close(self, reason);
    }

    fn close_reason(&self) -> Option<CloseReason> {
        WsTransport::close_reason(self)
    }

    fn control_queue_state(&self) -> watch::Receiver<LinkState> {
        self.link.clone()
    }

    fn slot_events(&self) -> watch::Receiver<SlotState> {
        self.shared.slots.lock().unwrap().subscribe()
    }

    fn discard_monitor(&self, monitor: u16) {
        self.shared.slots.lock().unwrap().discard_monitor(monitor);
    }

    fn close_events(&self) -> watch::Receiver<Option<CloseReason>> {
        self.shared.ended.subscribe()
    }

    fn audio_dropped(&self) -> u64 {
        self.shared.audio_dropped()
    }

    fn carries_audio(&self) -> bool {
        true
    }
}

impl<S> Drop for WsTransport<S> {
    fn drop(&mut self) {
        self.shared.end(CloseReason::Normal, true);
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send + 'static> Transport for WsTransport<S> {
    fn send(&self, msg: Vec<u8>) -> Result<SendOutcome, TransportError> {
        self.shared.send(msg)
    }

    async fn recv(&mut self) -> Result<Option<Incoming>, TransportError> {
        match self.read_one().await {
            // Registry failures are the caller's to answer (protocol §1.1, "Who enforces what"),
            // with `error` `bad_message` (§1, §2) and then `close`: the stream is still in sync,
            // so the connection stays open for that one reply (§1).
            Err(
                e @ TransportError::Header(FrameError::LocalType | FrameError::WrongChannelOrDir),
            ) => Err(e),
            Err(e) if e != TransportError::Closed => {
                self.failed = true;
                self.shared.end(CloseReason::for_error(&e), false);
                Err(e)
            }
            r => r,
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send + 'static> WsTransport<S> {
    /// Cancel-safe: tungstenite keeps a partly read message in its own buffer, every future in
    /// the `select!` is cancel-safe, and nothing awaits once a message has been taken.
    async fn read_one(&mut self) -> Result<Option<Incoming>, TransportError> {
        loop {
            // A local close (not one our own error caused) releases the read half.
            if !self.failed && self.close.borrow().is_some() {
                self.rx = None;
            }
            let Some(rx) = self.rx.as_mut() else {
                return Err(TransportError::Closed);
            };
            let paused = self.link.borrow().paused;
            let item = tokio::select! {
                r = rx.next(), if !paused => r,
                _ = self.link.changed() => continue,
                _ = self.close.changed() => continue,
            };
            let bytes = match item {
                None | Some(Ok(Message::Close(_))) => return Ok(None),
                Some(Err(WsError::ConnectionClosed | WsError::AlreadyClosed)) => return Ok(None),
                Some(Err(WsError::Capacity(_))) => {
                    return Err(TransportError::Header(FrameError::TooLarge));
                }
                Some(Err(e)) => return Err(TransportError::WebSocket(e.to_string())),
                Some(Ok(Message::Binary(b))) => b,
                Some(Ok(Message::Text(_))) => return Err(TransportError::NotBinary),
                Some(Ok(_)) => continue, // ping, pong
            };
            if bytes.len() > PRE_AUTH_MSG && !self.cap.lock().unwrap().authed {
                return Err(TransportError::Header(FrameError::TooLarge));
            }
            let h = Header::decode(&bytes)?;
            let info = h.validate(opposite(self.own), self.ext_limit)?;
            h.check_ws_payload(bytes.len())?;
            return Ok(Some(Incoming {
                header: h,
                known: info.is_some(),
                body: bytes[HEADER_LEN..].to_vec(),
            }));
        }
    }
}

impl From<FrameError> for TransportError {
    fn from(e: FrameError) -> Self {
        TransportError::Header(e)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use jdv_proto::tiles::Tile;
    use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
    use std::time::Duration;
    use tokio::io::duplex;

    fn msg(channel: u8, message_type: u16, flags: u8, body: &[u8]) -> Vec<u8> {
        let h = Header {
            channel,
            message_type,
            flags,
            length: body.len() as u32,
        };
        let mut v = h.encode().to_vec();
        v.extend_from_slice(body);
        v
    }

    #[test]
    fn config_comes_from_channel_limits() {
        // a server receives client→server: the largest body is 33024 (bulk), plus the header
        assert_eq!(max_payload(Dir::ClientToServer, None), 33024 + HEADER_LEN);
        // a client receives server→client: video, 8 MiB
        assert_eq!(
            max_payload(Dir::ServerToClient, None),
            (8 << 20) + HEADER_LEN
        );
        let c = ws_config(Dir::ServerToClient, None);
        assert_eq!(c.max_message_size, Some(33024 + HEADER_LEN));
    }

    async fn pair() -> (
        WsTransport<tokio::io::DuplexStream>,
        WsTransport<tokio::io::DuplexStream>,
    ) {
        let (a, b) = duplex(1 << 16);
        let server = WsTransport::from_raw(a, Role::Server, Dir::ServerToClient, None).await;
        let client = WsTransport::from_raw(b, Role::Client, Dir::ClientToServer, None).await;
        server.auth_done();
        (server, client)
    }

    #[tokio::test]
    async fn round_trip_and_unsent_video_is_replaced() {
        let (server, mut client) = pair().await;
        // Both video sends happen before the writer task can run (single-threaded runtime).
        // Video goes through the slots, so the bodies are real frames, and the second
        // (a keyframe) replaces the first.
        let a = server.send(crate::video_msg(0, true, b"one")).unwrap();
        let b = server.send(crate::video_msg(0, true, b"two")).unwrap();
        assert!(!a.replaced_unsent && b.replaced_unsent);
        let got = client.recv().await.unwrap().unwrap();
        assert!(got.body.ends_with(b"two"));
        assert!(got.known);
        server.send(msg(0, 0x0004, 1, b"\xa0")).unwrap();
        assert_eq!(client.recv().await.unwrap().unwrap().header.channel, 0);
    }

    #[tokio::test]
    async fn send_rejects_bad_messages() {
        let (server, _client) = pair().await;
        // wrong direction: the server may not send input
        assert!(server.send(msg(3, 0x0301, 0, b"x")).is_err());
        // length field disagrees with the payload
        let mut m = crate::video_msg(0, true, b"abc");
        m.pop();
        assert!(server.send(m).is_err());
    }

    #[tokio::test]
    async fn oversize_and_bad_input_are_refused() {
        let (a, b) = duplex(1 << 20);
        let mut server = WsTransport::from_raw(a, Role::Server, Dir::ServerToClient, None).await;
        server.auth_done();
        // A raw peer that ignores our limits.
        let mut peer = WebSocketStream::from_raw_socket(b, Role::Client, None).await;
        // Header declares a small body but the message is far over the size cap.
        let big = msg(4, 0x0400, 1, &vec![0u8; 40_000]);
        peer.send(Message::Binary(big.into())).await.unwrap();
        assert!(matches!(
            server.recv().await,
            Err(TransportError::WebSocket(_) | TransportError::Header(_))
        ));

        let (a, b) = duplex(1 << 20);
        let mut server = WsTransport::from_raw(a, Role::Server, Dir::ServerToClient, None).await;
        server.auth_done();
        let mut peer = WebSocketStream::from_raw_socket(b, Role::Client, None).await;
        // Declared length 100 on a 64-byte-limit input channel: refused from the header alone.
        let mut m = Header {
            channel: 3,
            message_type: 0x0301,
            flags: 0,
            length: 100,
        }
        .encode()
        .to_vec();
        m.extend_from_slice(&[0; 100]);
        peer.send(Message::Binary(m.into())).await.unwrap();
        assert_eq!(
            server.recv().await.unwrap_err(),
            TransportError::Header(FrameError::TooLarge)
        );
        peer.send(Message::Text("hi".into())).await.unwrap();
        assert_eq!(server.recv().await.unwrap_err(), TransportError::NotBinary);
    }

    const TOO_LARGE: TransportError = TransportError::Header(FrameError::TooLarge);

    async fn raw_server() -> (
        WsTransport<tokio::io::DuplexStream>,
        WebSocketStream<tokio::io::DuplexStream>,
    ) {
        let (a, b) = duplex(1 << 16);
        let server = WsTransport::from_raw(a, Role::Server, Dir::ServerToClient, None).await;
        let peer = WebSocketStream::from_raw_socket(b, Role::Client, None).await;
        (server, peer)
    }

    #[tokio::test]
    async fn first_message_over_64_bytes_is_refused() {
        let (mut server, mut peer) = raw_server().await;
        peer.send(Message::Binary(vec![0u8; 65].into()))
            .await
            .unwrap();
        assert_eq!(server.recv().await.unwrap_err(), TOO_LARGE);
    }

    #[tokio::test]
    async fn pre_auth_stream_is_not_read_past_78_bytes() {
        let (mut server, mut peer) = raw_server().await;
        // 1 MiB as 1000-byte messages: each is within the size limit, so only the cap holds it.
        tokio::spawn(async move {
            for _ in 0..1050 {
                if peer
                    .send(Message::Binary(vec![0u8; 1000].into()))
                    .await
                    .is_err()
                {
                    break;
                }
            }
        });
        let r = tokio::time::timeout(std::time::Duration::from_millis(200), server.recv()).await;
        assert!(r.is_err(), "recv must stay pending");
        assert!(server.cap.lock().unwrap().read <= PRE_AUTH_READ);
        // Lifting the cap wakes the reader: recv now yields (an all-zero message is bad).
        server.auth_done();
        assert!(server.recv().await.is_err());
    }

    #[tokio::test]
    async fn pipelined_message_after_auth_done_passes() {
        let (mut server, mut peer) = raw_server().await;
        let first = msg(4, 0x0400, 1, &[1; 32]);
        let second = msg(4, 0x0400, 1, &[2; 92]);
        assert_eq!((first.len(), second.len()), (40, 100));
        peer.send(Message::Binary(first.into())).await.unwrap();
        peer.send(Message::Binary(second.into())).await.unwrap();
        assert_eq!(server.recv().await.unwrap().unwrap().body.len(), 32);
        server.auth_done();
        assert_eq!(server.recv().await.unwrap().unwrap().body.len(), 92);
    }

    #[tokio::test]
    async fn client_role_starts_authenticated() {
        let (a, b) = duplex(1 << 16);
        let mut client = WsTransport::from_raw(a, Role::Client, Dir::ClientToServer, None).await;
        let mut peer = WebSocketStream::from_raw_socket(b, Role::Server, None).await;
        let m = msg(1, 0x0100, 0, &[0; 92]);
        peer.send(Message::Binary(m.into())).await.unwrap();
        assert_eq!(client.recv().await.unwrap().unwrap().body.len(), 92);
    }

    // Closing, stall and pause. A 64 KiB duplex (not TCP) keeps paused time from running
    // past real I/O; the peer is a raw WebSocket that reads only when a test says so.
    type Pipe = tokio::io::DuplexStream;
    type Peer = WebSocketStream<Pipe>;
    type Looped =
        tokio::task::JoinHandle<(Result<Option<Incoming>, TransportError>, WsTransport<Pipe>)>;

    async fn stalled_pair() -> (WsTransport<Pipe>, Peer) {
        let (a, b) = duplex(64 * 1024);
        let server = WsTransport::from_raw(a, Role::Server, Dir::ServerToClient, None).await;
        server.auth_done();
        let peer = WebSocketStream::from_raw_socket(b, Role::Client, None).await;
        (server, peer)
    }

    fn ctrl() -> Vec<u8> {
        msg(0, 0x6FFF, 0, &[0; 8192])
    }

    /// A whole `tile` message for `monitor` whose body is `body_len` bytes.
    pub(crate) fn tile_for(monitor: u16, body_len: usize) -> Vec<u8> {
        let payload = vec![0; body_len - jdv_proto::tiles::TILE_FIXED];
        let body = Tile {
            tile_seq: 0,
            frame_seq: 0,
            monitor_id: monitor,
            x: 0,
            y: 0,
            w: 0,
            h: 0,
            encoding: jdv_proto::tiles::ENCODING_ZSTD_BGRA,
            payload: &payload,
        }
        .encode()
        .unwrap();
        msg(2, 0x0200, 0, &body)
    }

    fn tile() -> Vec<u8> {
        tile_for(0, 1 << 20)
    }

    // Tiles live in the per-monitor slots.
    #[tokio::test]
    async fn tile_waits_behind_an_unwritten_layout() {
        let (server, mut client) = pair().await;
        server.send(tile_for(0, 100)).unwrap();
        server.send(msg(0, TYPE_LAYOUT, 1, b"\xa0")).unwrap();
        assert_eq!(client.recv().await.unwrap().unwrap().header.channel, 0);
        assert_eq!(client.recv().await.unwrap().unwrap().header.channel, 2);
    }

    #[tokio::test]
    async fn discard_monitor_drops_that_monitors_video_and_tiles_only() {
        let (server, mut client) = pair().await;
        server.send(crate::video_msg(0, true, b"zero")).unwrap();
        server.send(crate::video_msg(1, true, b"one")).unwrap();
        server.send(tile_for(0, 100)).unwrap();
        server.send(tile_for(1, 100)).unwrap();
        Session::discard_monitor(&server, 0);
        let mut got = vec![];
        for _ in 0..2 {
            let m = client.recv().await.unwrap().unwrap();
            got.push((
                m.header.channel,
                u16::from_le_bytes([m.body[16], m.body[17]]),
            ));
        }
        got.sort();
        let video_monitor = got.iter().find(|g| g.0 == 1).unwrap().1;
        assert_eq!(video_monitor, 1);
        let tiles: Vec<_> = got.iter().filter(|g| g.0 == 2).collect();
        assert!(tiles.iter().all(|t| t.1 == 1));
        // Nothing else (monitor 0's video and tile) follows.
        let more = tokio::time::timeout(Duration::from_millis(100), client.recv()).await;
        assert!(more.is_err());
    }

    #[tokio::test]
    async fn tile_cap_and_bad_body_are_refused() {
        let (server, _client) = pair().await;
        server.send(tile()).unwrap(); // an empty queue takes one up to the cap
        assert_eq!(server.send(tile_for(0, 100)), Err(TransportError::Full));
        let (server, _client) = pair().await;
        assert_eq!(
            server.send(msg(2, 0x0200, 0, b"short")),
            Err(TransportError::Header(FrameError::Short))
        );
    }

    /// The server looping on `recv` until it errors or the peer closes.
    fn loop_recv(mut server: WsTransport<Pipe>, n: Arc<AtomicUsize>) -> Looped {
        tokio::spawn(async move {
            loop {
                match server.recv().await {
                    Ok(Some(_)) => n.fetch_add(1, Relaxed),
                    r => return (r, server),
                };
            }
        })
    }

    /// Two waves of 7 control messages overflow the pipe, so the writer blocks with control full.
    /// Returns when control became full.
    async fn fill_control(server: &WsTransport<Pipe>) -> Instant {
        for _ in 0..7 {
            server.send(ctrl()).unwrap();
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
        for _ in 0..7 {
            server.send(ctrl()).unwrap();
        }
        let filled = Instant::now();
        tokio::time::sleep(Duration::from_millis(1)).await;
        assert!(server.link.borrow().paused);
        filled
    }

    /// True once both server halves are dropped, seen by a write failing, without reading.
    async fn released(peer: &mut Peer) -> bool {
        peer.send(Message::Ping(Vec::new().into())).await.is_err()
    }

    async fn drains_to_eof(peer: &mut Peer) {
        let eof = async { while let Some(Ok(_)) = peer.next().await {} };
        tokio::time::timeout(Duration::from_secs(1), eof)
            .await
            .expect("the peer's read side reaches EOF");
    }

    #[tokio::test(start_paused = true)]
    async fn control_stall_ends_the_connection_between_10_and_13s() {
        let (server, mut peer) = stalled_pair().await;
        let filled = fill_control(&server).await;
        let h = loop_recv(server, Arc::default());
        tokio::time::sleep_until(filled + Duration::from_millis(9900)).await;
        assert!(!h.is_finished());
        tokio::time::sleep_until(filled + Duration::from_secs(13)).await;
        let (r, server) = h.await.unwrap();
        assert_eq!(r, Err(TransportError::Closed));
        assert_eq!(server.close_reason(), Some(CloseReason::ControlStall));
        assert!(released(&mut peer).await);
        drains_to_eof(&mut peer).await;
    }

    #[tokio::test(start_paused = true)]
    async fn reads_pause_while_control_is_full_and_resume_when_it_drains() {
        let (server, mut peer) = stalled_pair().await;
        fill_control(&server).await;
        let n = Arc::new(AtomicUsize::new(0));
        let h = loop_recv(server, n.clone());
        let m = msg(0, 0x6FFF, 0, b"x");
        peer.send(Message::Binary(m.into())).await.unwrap();
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(n.load(Relaxed), 0, "the socket is not polled while paused");
        for _ in 0..14 {
            peer.next().await.unwrap().unwrap();
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert_eq!(n.load(Relaxed), 1);
        h.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn a_waiting_recv_is_woken_by_close() {
        let (mut server, _peer) = stalled_pair().await;
        let sh = server.shared.clone();
        let h = tokio::spawn(async move { server.recv().await });
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert!(!h.is_finished());
        sh.end(CloseReason::Normal, true); // what `close` does; `recv` holds `&mut`
        assert_eq!(h.await.unwrap(), Err(TransportError::Closed));
    }

    #[tokio::test(start_paused = true)]
    async fn control_queued_before_close_arrives_before_the_close_frame() {
        let (server, mut peer) = stalled_pair().await;
        server.send(msg(0, 0x6FFF, 0, b"hi")).unwrap();
        server.close(CloseReason::Normal);
        assert_eq!(server.send(ctrl()), Err(TransportError::Closed));
        match peer.next().await.unwrap().unwrap() {
            Message::Binary(b) => assert_eq!(&b[HEADER_LEN..], b"hi"),
            m => panic!("{m:?}"),
        }
        match peer.next().await.unwrap().unwrap() {
            Message::Close(Some(f)) => assert_eq!(u16::from(f.code), 1000),
            m => panic!("{m:?}"),
        }
    }

    #[tokio::test(start_paused = true)]
    async fn control_filling_during_a_blocked_tile_send_still_stalls() {
        let (server, mut peer) = stalled_pair().await;
        server.send(tile()).unwrap();
        tokio::time::sleep(Duration::from_millis(1)).await; // the writer blocks in the tile
        for _ in 0..4 {
            server.send(ctrl()).unwrap();
        }
        let filled = Instant::now();
        let h = loop_recv(server, Arc::default());
        tokio::time::sleep_until(filled + Duration::from_secs(13)).await;
        let (r, server) = h.await.unwrap();
        assert_eq!(r, Err(TransportError::Closed));
        assert_eq!(server.close_reason(), Some(CloseReason::ControlStall));
        assert!(released(&mut peer).await);
        drains_to_eof(&mut peer).await;
    }

    #[tokio::test(start_paused = true)]
    async fn close_to_a_peer_that_stopped_reading_releases_the_socket_within_2s() {
        let (server, mut peer) = stalled_pair().await;
        let sh = server.shared.clone();
        server.send(tile()).unwrap();
        tokio::time::sleep(Duration::from_millis(1)).await; // the writer blocks in the tile
        let h = loop_recv(server, Arc::default());
        sh.end(CloseReason::Normal, true);
        tokio::time::sleep(Duration::from_millis(2100)).await;
        // The peer has read nothing, so the writer was not unblocked: the 2 s bound did it.
        assert!(h.is_finished());
        assert!(released(&mut peer).await);
    }

    // A local type (0x7F00), a server-to-client type (0x0002) or a channel 3 type on
    // channel 0 (0x0300) is the caller's to answer with `error` before it closes.
    #[tokio::test(start_paused = true)]
    async fn registry_failures_leave_the_connection_open_for_one_reply() {
        for (ty, want) in [
            (0x7F00u16, FrameError::LocalType),
            (0x0002, FrameError::WrongChannelOrDir),
            (0x0300, FrameError::WrongChannelOrDir),
        ] {
            let (a, b) = duplex(1 << 16);
            let mut server =
                WsTransport::from_raw(a, Role::Server, Dir::ServerToClient, None).await;
            let mut peer = WebSocketStream::from_raw_socket(b, Role::Client, None).await;
            server.auth_done();
            let m = msg(0, ty, 0, b"");
            peer.send(Message::Binary(m.into())).await.unwrap();
            assert_eq!(server.recv().await, Err(TransportError::Header(want)));
            server.send(msg(0, 0x000E, 1, b"\xa0")).unwrap();
            server.close(CloseReason::BadMessage);
            let Some(Ok(Message::Binary(b))) = peer.next().await else {
                panic!("type {ty:#06x}: the reply must reach the peer");
            };
            assert_eq!(Header::decode(&b).unwrap().message_type, 0x000E);
            match peer.next().await {
                Some(Ok(Message::Close(Some(f)))) => {
                    assert_eq!(u16::from(f.code), 1002, "type {ty:#06x}");
                }
                m => panic!("type {ty:#06x}: expected the close frame, got {m:?}"),
            }
        }
    }

    // The close frame the peer reads for each close path.
    #[derive(Debug, Clone, Copy)]
    enum Path {
        Close,
        FrameError,
        Text,
        Stall,
        PreAuthBig,
    }

    #[tokio::test(start_paused = true)]
    async fn each_close_path_puts_its_code_on_the_wire() {
        let cases = [
            (Path::Close, 1000),
            (Path::FrameError, 1002),
            (Path::Text, 1003),
            (Path::Stall, 1008),
            (Path::PreAuthBig, 1009),
        ];
        for (path, want) in cases {
            let (a, b) = duplex(64 * 1024);
            let mut server =
                WsTransport::from_raw(a, Role::Server, Dir::ServerToClient, None).await;
            let mut peer = WebSocketStream::from_raw_socket(b, Role::Client, None).await;
            if !matches!(path, Path::PreAuthBig) {
                server.auth_done();
            }
            match path {
                Path::Close => server.close(CloseReason::Normal),
                Path::FrameError => {
                    // channel 9 does not exist
                    let bad = msg(9, 0, 0, b"");
                    peer.send(Message::Binary(bad.into())).await.unwrap();
                    assert_eq!(
                        server.recv().await,
                        Err(TransportError::Header(FrameError::BadChannel))
                    );
                }
                Path::Text => {
                    peer.send(Message::Text("hi".into())).await.unwrap();
                    assert_eq!(server.recv().await.unwrap_err(), TransportError::NotBinary);
                }
                Path::PreAuthBig => {
                    peer.send(Message::Binary(vec![0u8; 65].into()))
                        .await
                        .unwrap();
                    assert_eq!(server.recv().await.unwrap_err(), TOO_LARGE);
                }
                Path::Stall => {
                    let filled = fill_control(&server).await;
                    let h = loop_recv(server, Arc::default());
                    // The peer reads nothing until 10.5 s: inside the 2 s window after the stall.
                    tokio::time::sleep_until(filled + Duration::from_millis(10500)).await;
                    let code = loop {
                        match peer.next().await {
                            Some(Ok(Message::Close(Some(f)))) => break u16::from(f.code),
                            Some(Ok(_)) => {}
                            m => panic!("{path:?}: {m:?}"),
                        }
                    };
                    assert_eq!(code, want, "{path:?}");
                    h.abort();
                    continue;
                }
            }
            let code = loop {
                match peer.next().await {
                    Some(Ok(Message::Close(Some(f)))) => break u16::from(f.code),
                    Some(Ok(_)) => {}
                    m => panic!("{path:?}: {m:?}"),
                }
            };
            assert_eq!(code, want, "{path:?}");
        }
    }

    // A stamped control message is made when the writer takes it, not when it is queued.
    #[tokio::test(start_paused = true)]
    async fn stamped_message_is_made_when_written() {
        let (server, mut peer) = stalled_pair().await;
        server
            .send(crate::video_msg(0, true, &[0; 1 << 20]))
            .unwrap();
        tokio::time::sleep(Duration::from_millis(1)).await; // the writer blocks in the video
        let ran = Arc::new(AtomicUsize::new(0));
        let r = ran.clone();
        let stamped = msg(0, 0x6FFF, 0, b"stamped");
        let want = stamped.clone();
        server
            .send_stamped(Box::new(move || {
                r.fetch_add(1, Relaxed);
                stamped
            }))
            .unwrap();
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(
            ran.load(Relaxed),
            0,
            "not made while the peer isn't reading"
        );
        match peer.next().await.unwrap().unwrap() {
            Message::Binary(b) => assert_eq!(Header::decode(&b).unwrap().channel, 1, "video first"),
            m => panic!("{m:?}"),
        }
        match peer.next().await.unwrap().unwrap() {
            Message::Binary(b) => assert_eq!(b.to_vec(), want),
            m => panic!("{m:?}"),
        }
        assert_eq!(ran.load(Relaxed), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn malformed_stamped_message_closes_with_1002() {
        for bad in [
            vec![0; 3],
            msg(0, TYPE_LAYOUT, 1, b"\xa0"),
            msg(9, 0, 0, b""),
        ] {
            let (server, mut peer) = stalled_pair().await;
            server.send_stamped(Box::new(move || bad)).unwrap();
            match peer.next().await {
                Some(Ok(Message::Close(Some(f)))) => assert_eq!(u16::from(f.code), 1002),
                m => panic!("expected the close frame, got {m:?}"),
            }
            assert_eq!(server.close_reason(), Some(CloseReason::BadMessage));
        }
    }

    #[tokio::test]
    async fn recv_dropped_half_way_through_a_message_loses_nothing() {
        use tokio::io::AsyncWriteExt;
        let (a, mut raw) = duplex(1 << 16);
        let mut client = WsTransport::from_raw(a, Role::Client, Dir::ClientToServer, None).await;
        let m = msg(0, 0x0004, 1, b"\xa0");
        let mut frame = vec![0x82, m.len() as u8]; // an unmasked binary frame from the server
        frame.extend_from_slice(&m);
        raw.write_all(&frame[..5]).await.unwrap();
        let r = tokio::time::timeout(Duration::from_millis(50), client.recv()).await;
        assert!(r.is_err(), "half a message: recv is pending, then dropped");
        raw.write_all(&frame[5..]).await.unwrap();
        let got = client.recv().await.unwrap().unwrap();
        assert_eq!(got.header, Header::decode(&m).unwrap());
        assert_eq!(got.body, b"\xa0");
    }

    #[test]
    fn close_reasons() {
        use CloseReason::*;
        let cases = [
            (TransportError::Closed, Normal, 1000),
            (
                TransportError::Header(FrameError::BadChannel),
                BadMessage,
                1002,
            ),
            (TransportError::WebSocket("x".into()), BadMessage, 1002),
            (TransportError::NotBinary, CloseReason::NotBinary, 1003),
            (TransportError::Full, ControlStall, 1008),
            (TOO_LARGE, CloseReason::TooLarge, 1009),
        ];
        for (e, want, code) in cases {
            assert_eq!(CloseReason::for_error(&e), want);
            assert_eq!(want.code(), code);
        }
    }
}
