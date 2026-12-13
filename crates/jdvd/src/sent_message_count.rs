//! A per-type count of what jdvd sends each client (#886), logged once per period by
//! `agent_relay`. [`Counted`] wraps the client for the relay and counts each message it takes,
//! header included; relaxed atomics only, so a message costs no lock, allocation or syscall.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

use jdv_proto::header::HEADER_LEN;
use jdv_proto::{local_channel, message_type};
use jdv_transport::queues::{LinkState, Make};
use jdv_transport::slots::{SendVideo, SlotState};
use jdv_transport::ws::CloseReason;
use jdv_transport::{Incoming, SendOutcome, ServerConnection, Transport, TransportError};
use tokio::sync::watch;

use crate::liveness::{Client, SendStamped};

const KINDS: [&str; 10] = [
    "video_key",
    "video_delta",
    "tile",
    "cursor",
    "layout",
    "stats",
    "clock",
    "clip",
    "file",
    "other",
];
const EVENTS: [&str; 5] = [
    "replaced",
    "full",
    "tile_full",
    "keyframe_request",
    "backpressure",
];
const TILE: usize = 2;
/// Indices into `EVENTS`.
const REPLACED: usize = 0;
const FULL: usize = 1;
const TILE_FULL: usize = 2;
const KEY_REQ: usize = 3;
const BP: usize = 4;
/// `video_frame`'s keyframe byte: after frame_seq, capture_us, monitor_id and codec.
const KEYFRAME_AT: usize = HEADER_LEN + 19;

fn message_type(m: &[u8]) -> u16 {
    m.get(1..3).map_or(0, |b| u16::from_le_bytes([b[0], b[1]]))
}

/// The kind a whole client message (header and body) is counted as: an index into `KINDS`.
fn kind(m: &[u8]) -> usize {
    match message_type(m) {
        message_type::VIDEO_FRAME if m.get(KEYFRAME_AT) == Some(&1) => 0,
        message_type::VIDEO_FRAME => 1,
        message_type::TILE => TILE,
        message_type::CURSOR => 3,
        message_type::LAYOUT => 4,
        message_type::STATS => 5,
        message_type::CLOCK_SYNC => 6,
        // Every type of the clipboard family (0x04xx) and of the file family (0x05xx).
        0x0400..=0x04FF => 7,
        0x0500..=0x05FF => 8,
        _ => 9,
    }
}

/// Messages and bytes per kind, and the events beside them, since the last
/// [`SentMessageCount::take`].
#[derive(Debug, Default)]
pub struct SentMessageCount {
    msgs: [AtomicU64; 10],
    bytes: [AtomicU64; 10],
    events: [AtomicU64; 5],
}

// The old name, kept for the files that still use it.
pub use SentMessageCount as TxCount;

impl SentMessageCount {
    fn count(&self, k: usize, len: usize) {
        self.msgs[k].fetch_add(1, Relaxed);
        self.bytes[k].fetch_add(len as u64, Relaxed);
    }

    fn event(&self, e: usize) {
        self.events[e].fetch_add(1, Relaxed);
    }

    /// A message of kind `k` and `len` bytes that `send` took; a tile refused as full apart.
    fn sent(&self, k: usize, len: usize, r: &Result<SendOutcome, TransportError>) {
        match r {
            Ok(_) => self.count(k, len),
            Err(TransportError::Full) if k == TILE => self.event(TILE_FULL),
            Err(_) => {}
        }
    }

    /// A `video_frame` offered to `send_video`: counted when taken, `Replaced` and `Full` beside.
    fn video(&self, k: usize, len: usize, r: &Result<SendVideo, TransportError>) {
        match r {
            Ok(SendVideo::Sent) => self.count(k, len),
            Ok(SendVideo::Replaced) => {
                self.count(k, len);
                self.event(REPLACED);
            }
            Ok(SendVideo::Full) => self.event(FULL),
            Err(_) => {}
        }
    }

    /// A message jdvd queues for the agent: its `keyframe_request`s and `backpressure` changes.
    pub fn to_agent(&self, m: &[u8]) {
        match message_type(m) {
            local_channel::message_type::LOCAL_KEYFRAME_REQUEST => self.event(KEY_REQ),
            local_channel::message_type::BACKPRESSURE => self.event(BP),
            _ => {}
        }
    }

    /// The period's line, zeroing the count, or `None` when nothing was counted.
    pub fn take(&self, session: &str, secs: f64) -> Option<String> {
        let take = |a: &AtomicU64| a.swap(0, Relaxed);
        let msgs = self.msgs.each_ref().map(take);
        let bytes = self.bytes.each_ref().map(take);
        let events = self.events.each_ref().map(take);
        if msgs.iter().chain(&events).all(|&n| n == 0) {
            return None;
        }
        let mut l = format!("TX [{session}] {secs:.1}s");
        for (i, name) in KINDS.iter().enumerate() {
            l += &format!(" {name}={}/{}", msgs[i], bytes[i]);
        }
        for (name, n) in EVENTS.iter().zip(events) {
            l += &format!(" {name}={n}");
        }
        Some(l)
    }
}

/// The client as the relay sees it: every call goes through, and each send is counted.
pub struct Counted<'a, C> {
    inner: &'a mut C,
    count: Arc<SentMessageCount>,
}

impl<'a, C> Counted<'a, C> {
    pub fn new(inner: &'a mut C, count: Arc<SentMessageCount>) -> Self {
        Counted { inner, count }
    }
}

impl<C: ServerConnection> Transport for Counted<'_, C> {
    fn send(&self, msg: Vec<u8>) -> Result<SendOutcome, TransportError> {
        let (k, len) = (kind(&msg), msg.len());
        let r = self.inner.send(msg);
        self.count.sent(k, len, &r);
        r
    }

    fn recv(&mut self) -> impl Future<Output = Result<Option<Incoming>, TransportError>> + Send {
        self.inner.recv()
    }
}

impl<C: SendStamped> SendStamped for Counted<'_, C> {
    /// Counted when the writer makes it, if it is ever made.
    fn send_stamped(&self, make: Make) -> Result<(), TransportError> {
        let count = self.count.clone();
        self.inner.send_stamped(Box::new(move || {
            let m = make();
            count.count(kind(&m), m.len());
            m
        }))
    }
}

impl<C: Client> Client for Counted<'_, C> {
    fn transport(&self) -> &'static str {
        self.inner.transport()
    }
}

impl<C: ServerConnection> ServerConnection for Counted<'_, C> {
    fn send_video(&self, msg: Vec<u8>) -> Result<SendVideo, TransportError> {
        let (k, len) = (kind(&msg), msg.len());
        let r = self.inner.send_video(msg);
        self.count.video(k, len, &r);
        r
    }
    fn auth_done(&self) {
        self.inner.auth_done();
    }
    fn close(&self, reason: CloseReason) {
        self.inner.close(reason);
    }
    fn close_reason(&self) -> Option<CloseReason> {
        self.inner.close_reason()
    }
    fn control_queue_state(&self) -> watch::Receiver<LinkState> {
        self.inner.control_queue_state()
    }
    fn slot_events(&self) -> watch::Receiver<SlotState> {
        self.inner.slot_events()
    }
    fn discard_monitor(&self, monitor: u16) {
        self.inner.discard_monitor(monitor);
    }
    fn close_events(&self) -> watch::Receiver<Option<CloseReason>> {
        self.inner.close_events()
    }
    fn audio_dropped(&self) -> u64 {
        self.inner.audio_dropped()
    }
    fn carries_audio(&self) -> bool {
        self.inner.carries_audio()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use jdv_proto::channel;
    use jdv_proto::local_channel::encode_message;
    use jdv_proto::local_channel::message_type::{BACKPRESSURE, LOCAL_KEYFRAME_REQUEST, PAUSE};
    use jdv_proto::media::{Codec, VideoFrame};

    fn video(keyframe: bool, n: usize) -> Vec<u8> {
        let payload = vec![7; n];
        let f = VideoFrame {
            frame_seq: 1,
            capture_us: 0,
            monitor_id: 0,
            codec: Codec::Vp9,
            keyframe,
            regions: vec![],
            payload: &payload,
        };
        encode_message(
            message_type::VIDEO_FRAME,
            channel::VIDEO,
            false,
            &f.encode().unwrap(),
        )
    }

    #[test]
    fn each_kind_and_event_is_counted_in_one_line_and_an_empty_count_gives_none() {
        let c = SentMessageCount::default();
        let (key, delta) = (video(true, 100), video(false, 10));
        let tile = encode_message(message_type::TILE, channel::TILES, false, &[0; 40]);
        let stats = encode_message(message_type::STATS, 0, true, &[0xa0]);
        let rec = |m: &[u8], r| c.video(kind(m), m.len(), &Ok(r));
        rec(&key, SendVideo::Sent);
        rec(&delta, SendVideo::Sent);
        rec(&delta, SendVideo::Sent);
        rec(&delta, SendVideo::Full);
        for _ in 0..3 {
            c.sent(
                kind(&tile),
                tile.len(),
                &Ok(SendOutcome {
                    replaced_unsent: false,
                }),
            );
        }
        c.sent(
            kind(&stats),
            stats.len(),
            &Ok(SendOutcome {
                replaced_unsent: false,
            }),
        );
        let (k, d, t, s) = (key.len(), delta.len() * 2, tile.len() * 3, stats.len());
        let want = format!(
            "TX [s1] 10.0s video_key=1/{k} video_delta=2/{d} tile=3/{t} cursor=0/0 layout=0/0 \
             stats=1/{s} clock=0/0 clip=0/0 file=0/0 other=0/0 replaced=0 full=1 tile_full=0 \
             keyframe_request=0 backpressure=0"
        );
        assert_eq!(c.take("s1", 10.0), Some(want));
        assert_eq!(c.take("s1", 10.0), None); // zeroed
    }

    #[test]
    fn refused_tiles_replaced_frames_and_agent_messages_are_events() {
        let c = SentMessageCount::default();
        let tile = encode_message(message_type::TILE, channel::TILES, false, &[0; 40]);
        c.sent(kind(&tile), tile.len(), &Err(TransportError::Full));
        c.sent(kind(&tile), tile.len(), &Err(TransportError::Closed));
        let key = video(true, 5);
        c.video(kind(&key), key.len(), &Ok(SendVideo::Replaced));
        c.to_agent(&encode_message(LOCAL_KEYFRAME_REQUEST, 0, false, &[0, 0]));
        c.to_agent(&encode_message(BACKPRESSURE, 0, false, &[1]));
        c.to_agent(&encode_message(PAUSE, 0, false, &[]));
        let l = c.take("s", 2.0).unwrap();
        assert!(l.starts_with("TX [s] 2.0s video_key=1/"), "{l}");
        assert!(l.contains(" tile=0/0 "), "{l}");
        let events = "replaced=1 full=0 tile_full=1 keyframe_request=1 backpressure=1";
        assert!(l.ends_with(events), "{l}");
    }

    async fn ws_pair() -> (
        jdv_transport::ws::WsTransport<tokio::io::DuplexStream>,
        tokio_tungstenite::WebSocketStream<tokio::io::DuplexStream>,
    ) {
        use jdv_proto::registry::Direction;
        use tokio_tungstenite::tungstenite::protocol::Role;
        let (a, b) = tokio::io::duplex(64 * 1024);
        let ws = jdv_transport::ws::WsTransport::from_raw(
            a,
            Role::Server,
            Direction::ServerToClient,
            None,
        )
        .await;
        ws.auth_done();
        let peer = tokio_tungstenite::WebSocketStream::from_raw_socket(b, Role::Client, None).await;
        (ws, peer)
    }

    /// Any connection code generic over `Client`.
    fn send_through<C: Client>(c: &C, msg: Vec<u8>) {
        c.send(msg).unwrap();
    }

    #[tokio::test]
    async fn counted_is_a_client() {
        let (mut ws, _peer) = ws_pair().await;
        let count = Arc::new(SentMessageCount::default());
        let c = Counted::new(&mut ws, count.clone());
        let stats = encode_message(message_type::STATS, 0, true, &[0xa0]);
        let len = stats.len();
        send_through(&c, stats);
        let l = count.take("s", 1.0).unwrap();
        assert!(l.contains(&format!(" stats=1/{len} ")), "{l}");
    }

    #[tokio::test]
    async fn transport_names() {
        let (mut ws, _peer) = ws_pair().await;
        assert_eq!(ws.transport(), "websocket");
        let c = Counted::new(&mut ws, Arc::default());
        assert_eq!(c.transport(), "websocket");
    }
}
