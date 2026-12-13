//! The server's side of a client connection: the `Transport` and `ServerConnection` traits, over
//! WebSocket, and over WebTransport behind the `webtransport` feature.
#![forbid(unsafe_code)]

pub mod queues;
mod shared;
pub mod slots;
pub mod socket;
pub mod ws;
#[cfg(feature = "webtransport")]
pub mod wt;
#[cfg(feature = "webtransport")]
mod wt_bulk;
#[cfg(feature = "webtransport")]
mod wt_close;
#[cfg(feature = "webtransport")]
pub mod wt_config;
#[cfg(feature = "webtransport")]
pub mod wt_pace;
#[cfg(feature = "webtransport")]
mod wt_send;

use jdv_proto::frame::{FrameError, Header};
use queues::LinkState;
pub use shared::CloseReason;
use shared::SharedTransport;
use slots::{SendVideo, SlotState};
use tokio::sync::watch;

/// A validated message received from the peer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Incoming {
    pub header: Header,
    /// False for an unknown type in a known channel (callers skip it).
    pub known: bool,
    pub body: Vec<u8>,
}

/// What `send` did with the message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SendOutcome {
    /// A video frame still unsent was dropped in favour of this one.
    pub replaced_unsent: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransportError {
    Closed,
    /// The control or bulk queue is full.
    Full,
    /// A text WebSocket message arrived.
    NotBinary,
    Header(FrameError),
    WebSocket(String),
}

impl std::fmt::Display for TransportError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The text keeps the variants' earlier names, `Frame` and `Ws`.
        match self {
            Self::Header(e) => write!(f, "Frame({e:?})"),
            Self::WebSocket(e) => write!(f, "Ws({e:?})"),
            _ => write!(f, "{self:?}"),
        }
    }
}

impl std::error::Error for TransportError {}

/// What a server session needs beyond [`Transport`]: video through per-monitor slots, the
/// pre-auth cap, closing with a reason, and read-only receivers for the latest state. All of it
/// is built in `queues`, `slots` and `shared`; `ext_limit` is fixed at construction.
pub trait ServerConnection: Transport {
    /// Offers a `video_frame` message; its monitor and keyframe flag are read from the body.
    fn send_video(&self, msg: Vec<u8>) -> Result<SendVideo, TransportError>;
    /// Lifts the pre-auth read cap.
    fn auth_done(&self);
    /// Ends the connection with `reason` (the first reason wins).
    fn close(&self, reason: CloseReason);
    fn close_reason(&self) -> Option<CloseReason>;
    /// The control-queue state; `paused` is the stop-reading state.
    fn control_queue_state(&self) -> watch::Receiver<LinkState>;
    /// The drained (`drained`), written (`layout_written`) and `full` state of the slots.
    fn slot_events(&self) -> watch::Receiver<SlotState>;
    /// Drops `monitor`'s unsent video and tiles (a geometry change); no-op by default.
    fn discard_monitor(&self, _monitor: u16) {}
    /// The connection event: `Some(reason)` once it is ending locally.
    fn close_events(&self) -> watch::Receiver<Option<CloseReason>>;
    /// How many `audio` messages the queue dropped; 0 by default.
    fn audio_dropped(&self) -> u64 {
        0
    }
    /// Whether this transport carries channel 7 to the page; false by default.
    fn carries_audio(&self) -> bool {
        false
    }
}

/// The trait's earlier name.
pub use ServerConnection as Session;

/// One connection carrying framed messages (header + body), with priority and backpressure.
pub trait Transport {
    /// Validates and queues a whole message (8-byte header + body) without blocking.
    fn send(&self, msg: Vec<u8>) -> Result<SendOutcome, TransportError>;
    /// Next validated message; `Ok(None)` when the peer closed.
    /// A registry failure (`FrameError::LocalType`, `FrameError::WrongChannelOrDir`) leaves the connection
    /// open: the caller answers it (`error` `bad_message`) and then calls `close`.
    /// Cancel-safe (jdvd polls it inside `select!`): a future dropped before it completes loses
    /// nothing, and a message it had partly read is returned whole by the next call.
    fn recv(&mut self) -> impl Future<Output = Result<Option<Incoming>, TransportError>> + Send;
}

/// Both transports' `Transport`: `send` and the one `recv`, over `shared()`.
impl<T: SharedTransport> Transport for T {
    fn send(&self, msg: Vec<u8>) -> Result<SendOutcome, TransportError> {
        self.shared().send(msg)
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
                self.set_failed();
                self.shared().end(CloseReason::for_error(&e), false);
                Err(e)
            }
            r => r,
        }
    }
}

/// Both transports' `ServerConnection`, over `shared()`.
impl<T: SharedTransport> ServerConnection for T {
    fn send_video(&self, msg: Vec<u8>) -> Result<SendVideo, TransportError> {
        self.shared().send_video(msg)
    }

    fn auth_done(&self) {
        self.lift_pre_auth_cap();
    }

    /// The writer then closes the connection in order (`ws.rs`, `wt_close.rs`).
    fn close(&self, reason: CloseReason) {
        self.shared().end(reason, true);
    }

    fn close_reason(&self) -> Option<CloseReason> {
        self.shared().close.borrow().map(|c| c.reason)
    }

    fn control_queue_state(&self) -> watch::Receiver<LinkState> {
        self.control_queue_receiver().clone()
    }

    fn slot_events(&self) -> watch::Receiver<SlotState> {
        self.shared().slots.lock().unwrap().subscribe()
    }

    fn discard_monitor(&self, monitor: u16) {
        self.shared().slots.lock().unwrap().discard_monitor(monitor);
    }

    fn close_events(&self) -> watch::Receiver<Option<CloseReason>> {
        self.shared().ended.subscribe()
    }

    fn audio_dropped(&self) -> u64 {
        self.shared().audio_dropped()
    }

    /// Both carry channel 7: on the WebSocket, and on WebTransport's live stream.
    fn carries_audio(&self) -> bool {
        true
    }
}

/// A whole `video_frame` message (channel 1) for `monitor`.
#[cfg(test)]
pub(crate) fn video_msg(monitor: u16, keyframe: bool, payload: &[u8]) -> Vec<u8> {
    use jdv_proto::media::{Codec, VideoFrame};
    let body = VideoFrame {
        frame_seq: 0,
        capture_us: 0,
        monitor_id: monitor,
        codec: Codec::H264,
        keyframe,
        regions: vec![],
        payload,
    }
    .encode()
    .unwrap();
    let h = Header {
        channel: 1,
        message_type: 0x0100,
        flags: 0,
        length: body.len() as u32,
    };
    let mut v = h.encode().to_vec();
    v.extend_from_slice(&body);
    v
}

/// The `ServerConnection` surface through `WsTransport` on a loopback pair.
#[cfg(test)]
mod tests {
    use super::*;
    use crate::ws::WsTransport;
    use jdv_proto::frame::Dir;
    use tokio::io::{DuplexStream, duplex};
    use tokio_tungstenite::tungstenite::protocol::Role;

    async fn pair() -> (WsTransport<DuplexStream>, WsTransport<DuplexStream>) {
        let (a, b) = duplex(1 << 16);
        let server = WsTransport::from_raw(a, Role::Server, Dir::ServerToClient, None).await;
        let client = WsTransport::from_raw(b, Role::Client, Dir::ClientToServer, None).await;
        (server, client)
    }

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

    #[tokio::test]
    async fn video_outcomes_sent_replaced_full() {
        let (server, _client) = pair().await;
        let v = |m| server.send_video(m).unwrap();
        assert_eq!(v(video_msg(0, true, b"a")), SendVideo::Sent);
        assert_eq!(v(video_msg(0, true, b"b")), SendVideo::Replaced);
        // a delta finding its monitor's slot full is dropped, and the monitor then wants a key
        assert_eq!(v(video_msg(0, false, b"c")), SendVideo::Full);
        assert!(server.slot_events().borrow().full);
        // the 8 MiB cap holds for `send` too: it is the same path
        let big = vec![0u8; 5 << 20];
        assert_eq!(v(video_msg(1, true, &big)), SendVideo::Sent);
        let out = server.send(video_msg(2, true, &big)).unwrap();
        assert!(out.replaced_unsent);
        // not a video message, or not a parseable one
        assert!(server.send_video(msg(0, 0x0004, 1, b"\xa0")).is_err());
        assert!(server.send(msg(1, 0x0100, 0, b"junk")).is_err());
    }

    #[tokio::test]
    async fn drained_and_written_events_and_layout_goes_before_video() {
        let (server, mut client) = pair().await;
        let mut ev = server.slot_events();
        server.send_video(video_msg(0, true, b"a")).unwrap();
        server.send_video(video_msg(0, false, b"b")).unwrap(); // Full
        server.send(msg(0, 0x0006, 1, b"\xa0")).unwrap(); // layout
        server.send(msg(0, 0x000B, 1, b"\xa0")).unwrap(); // cursor
        let first = client.recv().await.unwrap().unwrap();
        assert_eq!(first.header.message_type, 0x0006, "layout is the barrier");
        let second = client.recv().await.unwrap().unwrap();
        assert_eq!(second.header.channel, 1);
        let third = client.recv().await.unwrap().unwrap();
        assert_eq!(third.header.message_type, 0x000B);
        let s = *ev
            .wait_for(|s| s.layout_written == 1 && s.drained == 1)
            .await
            .unwrap();
        assert!(!s.full);
    }

    #[tokio::test]
    async fn close_with_a_reason_is_an_event_and_ends_the_peer() {
        let (server, mut client) = pair().await;
        let mut conn = server.close_events();
        assert_eq!(ServerConnection::close_reason(&server), None);
        ServerConnection::close(&server, CloseReason::TooLarge);
        ServerConnection::close(&server, CloseReason::Normal); // the first reason wins
        assert_eq!(
            ServerConnection::close_reason(&server),
            Some(CloseReason::TooLarge)
        );
        let seen = *conn.wait_for(Option::is_some).await.unwrap();
        assert_eq!(seen, Some(CloseReason::TooLarge));
        assert_eq!(
            server.send(msg(0, 0x0004, 1, b"\xa0")),
            Err(TransportError::Closed)
        );
        assert_eq!(client.recv().await.unwrap(), None);
    }

    #[tokio::test]
    async fn auth_done_lifts_the_pre_auth_cap_and_link_starts_clear() {
        let (mut server, client) = pair().await;
        assert_eq!(*server.control_queue_state().borrow(), LinkState::default());
        ServerConnection::auth_done(&server);
        client.send(msg(4, 0x0400, 1, &[0xa0; 100])).unwrap();
        assert_eq!(server.recv().await.unwrap().unwrap().body.len(), 100);
    }

    /// Each method written once over `shared()` reaches `t`'s own `Shared`. No await, so the
    /// writer (single-threaded runtime) takes nothing meanwhile.
    fn methods_reach_the_shared_state<T: SharedTransport>(t: &T) {
        let (s, now) = (t.shared(), tokio::time::Instant::now());
        let control = msg(0, 0x0004, 1, b"\xa0");
        t.send(control.clone()).unwrap();
        let queued = s.q.lock().unwrap().pop_control(now).unwrap();
        assert_eq!(s.build(queued), Some(control), "send");
        let video = video_msg(1, true, b"v");
        assert_eq!(t.send_video(video.clone()), Ok(SendVideo::Sent));
        assert_eq!(s.slots.lock().unwrap().pop_video(), Some((1, video)));
        t.send_video(video_msg(2, true, b"v")).unwrap();
        t.discard_monitor(2);
        assert_eq!(s.slots.lock().unwrap().pop_video(), None, "discard_monitor");
        let slots = t.slot_events();
        let mut sl = s.slots.lock().unwrap();
        sl.set_layout(b"layout".to_vec());
        sl.take_layout();
        sl.layout_written();
        drop(sl);
        assert_eq!(slots.borrow().layout_written, 1, "slot_events");
        let link = t.control_queue_state();
        let full = vec![0; (64 << 10) - 32775]; // free 32775: full
        s.q.lock().unwrap().push(0, full, now).unwrap();
        assert!(link.borrow().paused, "control_queue_state");
        for n in 0..=10 {
            t.send(msg(7, 0x0600, 0, &[n; 20])).unwrap();
        }
        assert_eq!((t.audio_dropped(), s.audio_dropped()), (1, 1));
        assert!(t.carries_audio());
        let ended = t.close_events();
        t.close(CloseReason::TooLarge);
        let reason = s.close.borrow().map(|c| c.reason);
        assert_eq!(reason, Some(CloseReason::TooLarge), "close");
        assert_eq!(t.close_reason(), reason);
        assert_eq!(*ended.borrow(), reason, "close_events");
    }

    #[tokio::test]
    async fn ws_methods_reach_the_shared_state() {
        let (server, _client) = pair().await;
        methods_reach_the_shared_state(&server);
    }

    #[cfg(feature = "webtransport")]
    #[tokio::test]
    async fn wt_methods_reach_the_shared_state() {
        use crate::wt::tests::{auth, live};
        let l = live(&auth()).await;
        methods_reach_the_shared_state(&l.t);
    }
}
