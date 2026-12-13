//! WebTransport transport: the writer and the traits. One writer
//! task takes `Shared::next` as the WebSocket writer does and writes each whole message to the
//! live stream, or to its channel's unidirectional stream (4 and 5), opened on first use.
//! Audio (channel 7) goes to the live stream in `Shared::next`'s order.

use std::sync::Arc;

use jdv_proto::frame::Header;
use tokio::sync::watch;
use wtransport::{Connection, SendStream};

use crate::queues::{LinkState, Make};
use crate::shared::Shared;
use crate::slots::{SendVideo, SlotState};
use crate::ws::{WriteMsg, write_loop};
use crate::wt::WtTransport;
use crate::wt_bulk::BULK_STREAMS;
use crate::wt_close;
use crate::wt_pace::Pacer;
use crate::{CloseReason, Incoming, SendOutcome, ServerConnection, Transport, TransportError};

/// The live stream's send priority, above the bulk streams', so QUIC schedules and
/// retransmits live bytes first.
pub(crate) const LIVE_PRIORITY: i32 = 1;
pub(crate) const BULK_PRIORITY: i32 = 0;

/// The streams the writer writes on: the live stream and the two bulk streams, a fixed array.
pub(crate) struct Streams {
    pub(crate) conn: Arc<Connection>,
    pub(crate) live: SendStream,
    bulk: [Option<SendStream>; BULK_STREAMS],
    /// Sets the send window before and during each write.
    pacer: Arc<Pacer>,
}

impl Streams {
    pub(crate) fn new(conn: Arc<Connection>, live: SendStream, pacer: Arc<Pacer>) -> Self {
        live.set_priority(LIVE_PRIORITY);
        Streams {
            conn,
            live,
            bulk: Default::default(),
            pacer,
        }
    }
}

impl WriteMsg for Streams {
    /// Writes the whole message `m` (already checked) to its stream, paced; false if it can't.
    async fn write(&mut self, m: Vec<u8>) -> bool {
        let stream = match Header::decode(&m).map(|h| h.channel) {
            Ok(4) => 0,
            Ok(5) => 1,
            _ => {
                let w = self.live.write_all(&m);
                return self.pacer.paced(m.len(), w).await.is_ok();
            }
        };
        if self.bulk[stream].is_none() {
            let Ok(opening) = self.conn.open_uni().await else {
                return false;
            };
            let Ok(s) = opening.await else {
                return false;
            };
            s.set_priority(BULK_PRIORITY);
            self.bulk[stream] = Some(s);
        }
        let s = self.bulk[stream].as_mut().expect("opened above");
        self.pacer.paced(m.len(), s.write_all(&m)).await.is_ok()
    }
}

/// The connection's writer: each write is raced against the control-stall deadline, as the
/// WebSocket writer's is. Once a close reason is set it closes the connection in order.
pub(crate) async fn writer(s: Arc<Shared>, mut st: Streams) {
    let end = write_loop(&s, &mut st).await;
    wt_close::close(&s, &mut st, end).await;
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
    use crate::video_msg;
    use crate::ws::tests::tile_for;
    use crate::wt::tests::{LONG, Live, WAIT, auth, live, msg, next, next_msg};
    use jdv_proto::frame::{FrameError, HEADER_LEN};
    use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
    use std::time::Duration;
    use tokio::time::{Instant, sleep, sleep_until, timeout};
    use wtransport::RecvStream;

    fn ctrl() -> Vec<u8> {
        msg(0, 0x0004, 1, b"\xa0")
    }

    fn big_ctrl() -> Vec<u8> {
        msg(0, 0x6FFF, 0, &[0; 8192])
    }

    /// A keyframe larger than the client's stream window: the writer blocks in it until the
    /// client reads.
    pub(crate) fn big_video() -> Vec<u8> {
        video_msg(0, true, &[0; 4 << 20])
    }

    /// One whole message from a client's read half.
    pub(crate) async fn read_msg(rx: &mut RecvStream) -> Vec<u8> {
        let mut m = vec![0; HEADER_LEN];
        timeout(LONG, rx.read_exact(&mut m)).await.unwrap().unwrap();
        let len = Header::decode(&m).unwrap().length as usize;
        m.resize(HEADER_LEN + len, 0);
        let body = &mut m[HEADER_LEN..];
        timeout(LONG, rx.read_exact(body)).await.unwrap().unwrap();
        m
    }

    pub(crate) async fn authed() -> Live {
        let mut l = live(&auth()).await;
        assert_eq!(next_msg(&mut l.t).await, auth());
        l.t.auth_done();
        l
    }

    #[tokio::test]
    async fn channels_reach_their_streams() {
        let mut l = authed().await;
        for m in [ctrl(), video_msg(0, true, b"v"), tile_for(0, 100)] {
            l.t.send(m.clone()).unwrap();
            assert_eq!(read_msg(&mut l.rx).await, m);
        }
        let (clip, file) = (msg(4, 0x0400, 1, b"\xa0"), msg(5, 0x0502, 1, b"\xa0"));
        l.t.send(clip.clone()).unwrap();
        l.t.send(file.clone()).unwrap();
        let mut got = Vec::new();
        for _ in 0..2 {
            let mut s = timeout(LONG, l.c.accept_uni()).await.unwrap().unwrap();
            got.push(read_msg(&mut s).await);
        }
        got.sort();
        assert_eq!(got, [clip, file], "one message on each of two streams");
        assert!(timeout(WAIT, l.c.accept_uni()).await.is_err(), "no third");
    }

    #[tokio::test]
    async fn layout_goes_before_video() {
        let mut l = authed().await;
        let mut ev = l.t.slot_events();
        let (video, layout) = (video_msg(0, true, b"v"), msg(0, 0x0006, 1, b"\xa0"));
        l.t.send(video.clone()).unwrap();
        l.t.send(layout.clone()).unwrap();
        assert_eq!(read_msg(&mut l.rx).await, layout);
        assert_eq!(read_msg(&mut l.rx).await, video);
        let written = ev.wait_for(|s| s.layout_written == 1);
        timeout(LONG, written).await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn unsent_video_is_replaced() {
        let mut l = authed().await;
        // Both sends happen before the writer runs (single-threaded runtime).
        assert_eq!(
            l.t.send_video(video_msg(0, true, b"one")),
            Ok(SendVideo::Sent)
        );
        let two = video_msg(0, true, b"two");
        assert!(l.t.send(two.clone()).unwrap().replaced_unsent);
        assert_eq!(read_msg(&mut l.rx).await, two);
        l.t.send(ctrl()).unwrap();
        assert_eq!(read_msg(&mut l.rx).await, ctrl(), "nothing in between");
    }

    #[tokio::test]
    async fn control_stall_closes_between_10_and_13s() {
        let l = authed().await;
        l.t.send(big_video()).unwrap();
        sleep(WAIT).await; // the writer blocks in the video: the client reads nothing
        for _ in 0..4 {
            l.t.send(big_ctrl()).unwrap();
        }
        let filled = Instant::now();
        assert!(l.t.control_queue_state().borrow().paused);
        tokio::time::pause();
        // Datagrams keep QUIC's idle timer from ending the connection first.
        let at = |ms| filled + Duration::from_millis(ms);
        let mut ms = 0;
        while ms < 9900 {
            let _ = l.c.send_datagram(b"k");
            ms += 300;
            sleep_until(at(ms.min(9900))).await;
        }
        assert_eq!(l.t.close_reason(), None);
        sleep_until(at(13_000)).await;
        assert_eq!(l.t.close_reason(), Some(CloseReason::ControlStall));
        tokio::time::resume();
        timeout(LONG, l.c.closed())
            .await
            .expect("the connection ends");
    }

    #[tokio::test]
    async fn stamped_message_is_made_when_written() {
        let mut l = authed().await;
        let video = big_video();
        l.t.send(video.clone()).unwrap();
        sleep(WAIT).await; // the writer blocks in the video
        let ran = Arc::new(AtomicUsize::new(0));
        let (r, stamped) = (ran.clone(), msg(0, 0x6FFF, 0, b"stamped"));
        let want = stamped.clone();
        let make = move || {
            r.fetch_add(1, Relaxed);
            stamped
        };
        l.t.send_stamped(Box::new(make)).unwrap();
        sleep(WAIT).await;
        assert_eq!(
            ran.load(Relaxed),
            0,
            "not made while the client isn't reading"
        );
        assert_eq!(read_msg(&mut l.rx).await, video);
        assert_eq!(read_msg(&mut l.rx).await, want);
        assert_eq!(ran.load(Relaxed), 1);
    }

    #[tokio::test]
    async fn bulk_goes_only_when_nothing_higher_waits() {
        let mut l = authed().await;
        let video = big_video();
        l.t.send(video.clone()).unwrap();
        sleep(WAIT).await; // the writer blocks in the video
        let clip = msg(4, 0x0400, 1, b"\xa0");
        l.t.send(clip.clone()).unwrap();
        l.t.send(ctrl()).unwrap();
        assert!(timeout(WAIT, l.c.accept_uni()).await.is_err(), "bulk waits");
        assert_eq!(read_msg(&mut l.rx).await, video);
        assert_eq!(read_msg(&mut l.rx).await, ctrl(), "control before bulk");
        let mut s = timeout(LONG, l.c.accept_uni()).await.unwrap().unwrap();
        assert_eq!(read_msg(&mut s).await, clip);
    }

    // Channel 7 rides the live stream, in `Shared::next`'s order.
    fn audio(n: u8) -> Vec<u8> {
        msg(7, 0x0600, 0, &[n; 20])
    }

    #[tokio::test]
    async fn audio_reaches_the_live_stream() {
        let mut l = authed().await;
        assert!(l.t.carries_audio());
        l.t.send(audio(1)).unwrap();
        assert_eq!(read_msg(&mut l.rx).await, audio(1));
        assert!(timeout(WAIT, l.c.accept_uni()).await.is_err(), "no stream");
        assert_eq!(ServerConnection::audio_dropped(&l.t), 0);
    }

    #[tokio::test]
    async fn wt_writer_keeps_audio_order() {
        let mut l = authed().await;
        let (video, c1, tile) = (video_msg(0, true, b"v"), ctrl(), tile_for(0, 100));
        let chunk = msg(5, 0x0502, 1, b"\xa0");
        let a: Vec<_> = (1..=3).map(audio).collect();
        // every send lands before the writer runs (single-threaded runtime)
        for m in [&chunk, &tile, &a[0], &c1, &a[1], &a[2], &video] {
            l.t.send(m.clone()).unwrap();
        }
        for want in [&video, &c1, &a[0], &a[1], &a[2], &tile] {
            assert_eq!(&read_msg(&mut l.rx).await, want);
        }
        let mut s = timeout(LONG, l.c.accept_uni()).await.unwrap().unwrap();
        assert_eq!(
            read_msg(&mut s).await,
            chunk,
            "the chunk on its bulk stream"
        );
    }

    #[tokio::test]
    async fn eleven_audio_sends_behind_a_stalled_peer_deliver_the_newest_ten() {
        let mut l = authed().await;
        let video = big_video();
        l.t.send(video.clone()).unwrap();
        sleep(WAIT).await; // the writer blocks in the video
        for n in 0..=10 {
            assert!(!l.t.send(audio(n)).unwrap().replaced_unsent);
        }
        assert_eq!(ServerConnection::audio_dropped(&l.t), 1);
        assert_eq!(read_msg(&mut l.rx).await, video);
        for n in 1..=10 {
            assert_eq!(read_msg(&mut l.rx).await, audio(n));
        }
    }

    #[tokio::test]
    async fn clients_audio_is_refused_before_and_after_auth() {
        let wrong = Err(TransportError::Header(FrameError::WrongChannelOrDir));
        let mut l = live(&audio(1)).await;
        assert_eq!(next(&mut l.t).await, wrong, "before auth_done");
        assert_eq!(l.t.close_reason(), None, "open for the one reply");
        let mut l = authed().await;
        l.tx.write_all(&audio(2)).await.unwrap();
        assert_eq!(next(&mut l.t).await, wrong, "after auth_done");
        assert_eq!(l.t.close_reason(), None, "open for the one reply");
    }
}
