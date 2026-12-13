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
use crate::{Incoming, SendOutcome, ServerConnection, Transport, TransportError};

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

impl<S: AsyncRead + AsyncWrite + Unpin + Send + 'static> ServerConnection for WsTransport<S> {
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
pub(crate) mod tests;
