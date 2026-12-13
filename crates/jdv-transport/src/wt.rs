//! WebTransport transport: the live stream's reader (protocol
//! §1.1); the bulk streams' reader is wt_bulk.rs, the writer wt_send.rs; the traits.

use std::sync::{Arc, Mutex};

use jdv_proto::frame::{Dir, FrameError};
use jdv_proto::stream::{PRE_AUTH_BYTES, StreamFramer, StreamMode};
use tokio::sync::{Notify, watch};
use wtransport::error::{ConnectionError, StreamReadError};
use wtransport::{Connection, RecvStream};

use crate::queues::{LinkState, Make, Queues};
use crate::shared::{Closing, Shared};
use crate::slots::{SendVideo, SlotState, Slots};
use crate::wt_bulk::Bulk;
use crate::wt_config::after_auth;
use crate::wt_pace::Pacer;
use crate::wt_send::{Streams, writer};
use crate::{CloseReason, Incoming, SendOutcome, ServerConnection, Transport, TransportError};

/// What one read from the live stream may take; the buffer is fixed.
pub(crate) const READ_BUF: usize = 16 * 1024;

/// A WebTransport session's transport on jdvd's side.
pub struct WtTransport {
    /// Shared with the writer, which opens the bulk streams on it.
    pub(crate) conn: Arc<Connection>,
    pub(crate) shared: Arc<Shared>,
    /// The writer's pacer, shared to read the window it last set.
    pub(crate) pacer: Arc<Pacer>,
    /// The client's unidirectional streams, read only after `auth_done`.
    pub(crate) bulk: Bulk,
    /// `None` once a local close has released it.
    live: Option<RecvStream>,
    framer: StreamFramer,
    /// Bytes read from the live stream that the framer has not taken yet: `buf[start..end]`.
    buf: Box<[u8]>,
    start: usize,
    end: usize,
    /// Bytes read from the live stream in all, counted only before `auth_done`.
    read: usize,
    pre_auth: bool,
    authed: watch::Sender<bool>,
    auth_rx: watch::Receiver<bool>,
    link: watch::Receiver<LinkState>,
    close: watch::Receiver<Option<Closing>>,
    /// `recv` ended the connection itself by returning an error.
    failed: bool,
}

impl WtTransport {
    /// Takes the client's first bidirectional stream as the live stream. `ext_limit` is kept
    /// for what we send; nothing negotiates an extension on WebTransport.
    pub async fn accept(conn: Connection, ext_limit: Option<u32>) -> Result<Self, ConnectionError> {
        let (tx, rx) = conn.accept_bi().await?;
        let q = Queues::new();
        let link = q.subscribe();
        let shared = Arc::new(Shared {
            q: Mutex::new(q),
            slots: Mutex::new(Slots::new()),
            ended: watch::channel(None).0,
            wake: Notify::new(),
            close: watch::channel(None).0,
            own: Dir::ServerToClient,
            ext_limit,
        });
        let (authed, auth_rx) = watch::channel(false);
        let conn = Arc::new(conn);
        let pacer = Arc::new(Pacer::new(conn.clone()));
        let streams = Streams::new(conn.clone(), tx, pacer.clone());
        tokio::spawn(writer(shared.clone(), streams));
        Ok(WtTransport {
            conn,
            pacer,
            close: shared.close.subscribe(),
            shared,
            bulk: Bulk::default(),
            live: Some(rx),
            framer: StreamFramer::new(Dir::ClientToServer, StreamMode::Live, true),
            buf: vec![0; READ_BUF].into_boxed_slice(),
            start: 0,
            end: 0,
            read: 0,
            pre_auth: true,
            authed,
            auth_rx,
            link,
            failed: false,
        })
    }

    /// Lifts the 64-byte pre-auth read cap and raises the QUIC limits (`wt_config::after_auth`).
    pub fn auth_done(&self) {
        if !self.authed.send_replace(true) {
            after_auth(&self.conn);
        }
    }

    /// Records the end of the connection (the first reason wins); the writer closes it in order
    /// (wt_close.rs).
    pub fn close(&self, reason: CloseReason) {
        self.shared.end(reason, true);
    }

    pub fn close_reason(&self) -> Option<CloseReason> {
        self.shared.close.borrow().map(|c| c.reason)
    }

    /// The control-queue state; `paused` is the stop-reading state.
    pub fn control_queue_state(&self) -> watch::Receiver<LinkState> {
        self.link.clone()
    }

    /// Next message from the live stream; `Ok(None)` when the peer closed the connection.
    /// A registry failure (`FrameError::LocalType`, `FrameError::WrongChannelOrDir`) leaves the
    /// connection open for the caller's one `error` `bad_message` and its `close`; any other
    /// error ends it. Cancel-safe: the partial message is the framer's and the unread bytes
    /// `buf`'s, never the future's.
    pub async fn recv(&mut self) -> Result<Option<Incoming>, TransportError> {
        match self.read_one().await {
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

    async fn read_one(&mut self) -> Result<Option<Incoming>, TransportError> {
        loop {
            // A local close (not one our own error caused) releases the live stream.
            if !self.failed && self.close.borrow().is_some() {
                self.live = None;
            }
            let Some(live) = self.live.as_mut() else {
                return Err(TransportError::Closed);
            };
            if self.pre_auth && *self.auth_rx.borrow() {
                self.pre_auth = false;
                self.framer.auth_done();
            }
            // Nothing is read, not even bytes already buffered, while control is full (§1.1).
            if self.link.borrow().paused {
                tokio::select! {
                    _ = self.link.changed() => {}
                    _ = self.close.changed() => {}
                }
                continue;
            }
            if self.start < self.end {
                let n = self.framer.push(&self.buf[self.start..self.end])?;
                self.start += n;
                if let Some((header, known, body)) = self.framer.take() {
                    return Ok(Some(Incoming {
                        header,
                        known,
                        body,
                    }));
                }
                if self.start < self.end {
                    // Only the pre-auth cap leaves bytes behind (`read` keeps it from happening).
                    tokio::select! {
                        _ = self.auth_rx.changed() => {}
                        _ = self.close.changed() => {}
                    }
                    continue;
                }
            }
            (self.start, self.end) = (0, 0);
            // Then the bulk streams, which nothing reads before `auth_done`.
            if !self.pre_auth
                && let Some(m) = self.bulk.take()?
            {
                return Ok(Some(m));
            }
            let room = if self.pre_auth {
                PRE_AUTH_BYTES - self.read
            } else {
                READ_BUF
            };
            // The live stream is polled first.
            let r = tokio::select! {
                biased;
                r = live.read(&mut self.buf[..room]), if room > 0 => r,
                _ = self.link.changed() => continue,
                _ = self.close.changed() => continue,
                _ = self.auth_rx.changed() => continue,
                // The live stream is the only bidirectional one a client may open.
                b = self.conn.accept_bi() => return match b {
                    Ok(_) => Err(TransportError::WebSocket("second bidirectional stream".into())),
                    Err(_) => Ok(None),
                },
                b = self.bulk.wait(&self.conn), if !self.pre_auth => match b? {
                    true => continue,
                    false => return Ok(None),
                },
            };
            match r {
                Ok(Some(n)) => {
                    self.end = n;
                    if self.pre_auth {
                        self.read += n;
                    }
                }
                // The client may not end the live stream while the session is open.
                Ok(None) => return Err(TransportError::WebSocket("live stream finished".into())),
                Err(StreamReadError::Reset(_)) => {
                    return Err(TransportError::WebSocket("live stream reset".into()));
                }
                Err(StreamReadError::NotConnected) => return Ok(None),
                Err(e) => return Err(TransportError::WebSocket(e.to_string())),
            }
        }
    }
}

impl WtTransport {
    /// As [`WsTransport::send_stamped`](crate::ws::WsTransport::send_stamped).
    pub fn send_stamped(&self, make: Make) -> Result<(), TransportError> {
        self.shared.send_stamped(make)
    }

    /// The QUIC send window last set; 0 before the first write.
    pub fn send_window(&self) -> u64 {
        self.pacer.last()
    }
}

impl Drop for WtTransport {
    fn drop(&mut self) {
        self.shared.end(CloseReason::Normal, true);
    }
}

impl Transport for WtTransport {
    fn send(&self, msg: Vec<u8>) -> Result<SendOutcome, TransportError> {
        self.shared.send(msg)
    }

    async fn recv(&mut self) -> Result<Option<Incoming>, TransportError> {
        WtTransport::recv(self).await
    }
}

impl ServerConnection for WtTransport {
    fn send_video(&self, msg: Vec<u8>) -> Result<SendVideo, TransportError> {
        self.shared.send_video(msg)
    }

    fn auth_done(&self) {
        WtTransport::auth_done(self);
    }

    fn close(&self, reason: CloseReason) {
        WtTransport::close(self, reason);
    }

    fn close_reason(&self) -> Option<CloseReason> {
        WtTransport::close_reason(self)
    }

    fn control_queue_state(&self) -> watch::Receiver<LinkState> {
        WtTransport::control_queue_state(self)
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

    /// Channel 7 rides the live stream, which the stream framers read.
    fn carries_audio(&self) -> bool {
        true
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::wt_config::tests::pair_with;
    use std::time::Duration;
    use tokio::time::{Instant, timeout};
    use wtransport::endpoint::endpoint_side::{Client, Server};
    use wtransport::{ClientConfig, Endpoint, SendStream, VarInt};

    pub(crate) const WAIT: Duration = Duration::from_millis(200);
    pub(crate) const LONG: Duration = Duration::from_secs(5);

    pub(crate) fn msg(channel: u8, message_type: u16, flags: u8, body: &[u8]) -> Vec<u8> {
        let h = jdv_proto::frame::Header {
            channel,
            message_type,
            flags,
            length: body.len() as u32,
        };
        [&h.encode()[..], body].concat()
    }

    /// 40 bytes, the size of a valid `auth`.
    pub(crate) fn auth() -> Vec<u8> {
        msg(0, 0x0003, 1, &[0xa0; 32])
    }

    pub(crate) fn key() -> Vec<u8> {
        msg(3, 0x0300, 0, &[7; 12])
    }

    pub(crate) fn bytes(m: Incoming) -> Vec<u8> {
        [&m.header.encode()[..], &m.body].concat()
    }

    pub(crate) struct Live {
        pub(crate) t: WtTransport,
        pub(crate) tx: SendStream,
        pub(crate) c: Connection,
        /// The client's read half of the live stream.
        pub(crate) rx: RecvStream,
        _ends: (Endpoint<Server>, Endpoint<Client>),
    }

    /// A transport whose client has written `first` on its live stream.
    pub(crate) async fn live(first: &[u8]) -> Live {
        live_with(first, |_| {}).await
    }

    /// As [`live`], with the client's configuration changed by `tune`.
    pub(crate) async fn live_with(first: &[u8], tune: impl FnOnce(&mut ClientConfig)) -> Live {
        let (s, c, se, ce) = pair_with(tune).await;
        let (mut tx, rx) = timeout(LONG, async { c.open_bi().await.unwrap().await })
            .await
            .unwrap()
            .unwrap();
        tx.write_all(first).await.unwrap();
        let t = timeout(LONG, WtTransport::accept(s, None))
            .await
            .unwrap()
            .unwrap();
        Live {
            t,
            tx,
            c,
            rx,
            _ends: (se, ce),
        }
    }

    /// Makes control full behind a video frame larger than the client's stream window, which
    /// the client never reads, so the writer (`wt_send`) can't drain it.
    pub(crate) fn fill_control(t: &WtTransport) {
        let video = crate::video_msg(0, true, &[0; 4 << 20]);
        t.shared.send_video(video).unwrap();
        let full = vec![0; (64 << 10) - 32775]; // free 32775: full
        t.shared
            .q
            .lock()
            .unwrap()
            .push(0, full, Instant::now())
            .unwrap();
        assert!(t.control_queue_state().borrow().paused);
    }

    pub(crate) async fn next(t: &mut WtTransport) -> Result<Option<Incoming>, TransportError> {
        timeout(LONG, t.recv()).await.expect("recv waits")
    }

    pub(crate) async fn next_msg(t: &mut WtTransport) -> Vec<u8> {
        bytes(next(t).await.unwrap().unwrap())
    }

    #[tokio::test]
    async fn auth_then_messages() {
        let mut l = live(&auth()).await;
        assert_eq!(next_msg(&mut l.t).await, auth());
        l.t.auth_done();
        let big = msg(0, 0x0003, 1, &[0xa0; 1000]);
        let unknown = msg(0, 0x00F0, 0, &[1]);
        let sent = [key(), big.clone(), unknown.clone(), key()];
        l.tx.write_all(&sent.concat()).await.unwrap();
        for want in sent {
            let m = next(&mut l.t).await.unwrap().unwrap();
            assert_eq!(m.known, want != unknown);
            assert_eq!(bytes(m), want);
        }
        assert_eq!(l.t.close_reason(), None);
    }

    #[tokio::test]
    async fn pre_auth_reads_64_bytes_only() {
        let second = msg(0, 0x0003, 1, &[0xa0; 40]); // 24 of its 48 bytes fit under the cap
        let mut l = live(&[auth(), second.clone()].concat()).await;
        assert_eq!(next_msg(&mut l.t).await, auth());
        assert!(timeout(WAIT, l.t.recv()).await.is_err(), "the cap holds");
        assert_eq!(l.t.read, PRE_AUTH_BYTES);
        l.t.auth_done();
        assert_eq!(next_msg(&mut l.t).await, second);
        // a first `length` over 56 is refused, and ends the connection
        let mut l = live(&msg(0, 0x0003, 1, &[0xa0; 57])).await;
        let too_large = TransportError::Header(FrameError::TooLarge);
        assert_eq!(next(&mut l.t).await, Err(too_large));
        assert_eq!(l.t.close_reason(), Some(CloseReason::TooLarge));
    }

    #[tokio::test]
    async fn reads_pause_while_control_is_full() {
        let mut l = live(&auth()).await;
        fill_control(&l.t);
        assert!(timeout(WAIT, l.t.recv()).await.is_err(), "paused");
        assert_eq!(l.t.read, 0, "nothing read while paused");
        l.t.shared.q.lock().unwrap().pop_control(Instant::now());
        assert!(!l.t.control_queue_state().borrow().paused);
        assert_eq!(next_msg(&mut l.t).await, auth());
    }

    #[tokio::test]
    async fn registry_failure_leaves_it_open_for_one_reply() {
        for (bad, e) in [
            (msg(1, 0x0100, 0, &[]), FrameError::WrongChannelOrDir),
            (msg(0, 0x7F00, 0, &[]), FrameError::LocalType),
        ] {
            let mut l = live(&auth()).await;
            assert_eq!(next_msg(&mut l.t).await, auth());
            l.t.auth_done();
            l.tx.write_all(&bad).await.unwrap();
            assert_eq!(next(&mut l.t).await, Err(TransportError::Header(e)));
            assert_eq!(l.t.close_reason(), None, "still open");
            l.t.shared.send(msg(0, 0x0004, 1, b"\xa0")).unwrap(); // the one reply
            l.t.close(CloseReason::BadMessage);
            assert_eq!(l.t.close_reason(), Some(CloseReason::BadMessage));
            assert_eq!(next(&mut l.t).await, Err(TransportError::Closed));
        }
    }

    #[tokio::test]
    async fn live_stream_finished_is_bad_message() {
        for reset in [false, true] {
            let mut l = live(&auth()).await;
            assert_eq!(next_msg(&mut l.t).await, auth());
            if reset {
                l.tx.reset(VarInt::from_u32(0)).unwrap();
            } else {
                l.tx.finish().await.unwrap();
            }
            let r = next(&mut l.t).await;
            assert!(matches!(r, Err(TransportError::WebSocket(_))), "{r:?}");
            assert_eq!(l.t.close_reason(), Some(CloseReason::BadMessage));
        }
    }

    #[tokio::test]
    async fn recv_dropped_mid_message_loses_nothing() {
        let m = key();
        let mut l = live(&m[..5]).await; // part of the header
        assert!(timeout(WAIT, l.t.recv()).await.is_err());
        l.tx.write_all(&m[5..12]).await.unwrap(); // the header and part of the body
        assert!(timeout(WAIT, l.t.recv()).await.is_err());
        l.tx.write_all(&m[12..]).await.unwrap();
        assert_eq!(next_msg(&mut l.t).await, m);
    }

    #[tokio::test]
    async fn datagrams_are_left_unread() {
        let mut l = live(&auth()).await;
        l.c.send_datagram(b"dgram").unwrap();
        assert_eq!(next_msg(&mut l.t).await, auth());
        l.t.auth_done();
        l.tx.write_all(&key()).await.unwrap();
        assert_eq!(next_msg(&mut l.t).await, key());
        let d = timeout(LONG, l.t.conn.receive_datagram()).await.unwrap();
        assert_eq!(d.unwrap().payload().as_ref(), b"dgram", "still queued");
    }
}
