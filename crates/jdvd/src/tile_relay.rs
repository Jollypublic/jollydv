//! The agent's `tile`s and the client's `tile_ack`s (spec/local-channel.md §2–§3).
//! Every tile is checked, dropped or not (the body, `tile_seq`, `frame_seq`; within an open epoch
//! the monitor and rectangle too), each failure fatal. Tiles of dropped or too old frames are
//! dropped silently. The rest go to the client's 1 MiB tile slots on channel 2; one that doesn't
//! fit, or whose monitor's layout the client hasn't taken yet, becomes the pending `tile_dropped`.
//! When the layout barrier purges a monitor, the highest tile sent unacked becomes pending.

use std::collections::VecDeque;

use jdv_proto::control::{Control, TileAck};
use jdv_proto::local::{self, Monitor};
use jdv_proto::tiles::Tile;
use jdv_transport::{Session, TransportError};

use crate::agent_relay::ChannelError;

const TILE: u16 = 0x0200;
const TILE_DROPPED: u16 = 0x7F06;
/// The `tiles` channel (protocol §1.1).
const TILES: u8 = 2;
/// The last this many frames received keep a sent bit, and tiles sent an acked bit (§2).
const WINDOW: usize = 256;

/// The session's tile state, kept by the `AgentChannel` across attaches.
#[derive(Debug, Default)]
pub struct Tiles {
    /// The last `tile_seq` received, dropped or not.
    last_seq: Option<u64>,
    /// The last [`WINDOW`] frames received and whether `send_video` took each (sorted).
    frames: VecDeque<(u64, bool)>,
    /// Per monitor, the last frame `send_video` took (at most one unsent frame each).
    taken: Vec<(u16, u64)>,
    /// The last [`WINDOW`] tiles sent in this epoch and whether each was acked.
    sent: VecDeque<(u64, bool)>,
    /// The tiles that left `sent` unacked in this epoch: acks for them still count.
    late: u64,
    /// The highest dropped `tile_seq` not yet reported to the agent.
    pending: Option<u64>,
}

fn push(w: &mut VecDeque<(u64, bool)>, seq: u64, bit: bool) {
    if w.len() == WINDOW {
        w.pop_front();
    }
    w.push_back((seq, bit));
}

impl Tiles {
    /// The last `tile_seq` received, dropped or not.
    pub fn last_seq(&self) -> Option<u64> {
        self.last_seq
    }

    /// A `start`: the last client's tiles can't be acked, and no frame it was sent counts.
    pub fn start(&mut self) {
        self.sent.clear();
        self.late = 0;
        self.taken.clear();
        self.frames.iter_mut().for_each(|f| f.1 = false);
    }

    /// A `video_frame` of `monitor` received, whether the client's `send_video` took it, and
    /// whether it replaced the monitor's unsent frame (which jdvd then dropped).
    pub fn on_frame(&mut self, frame_seq: u64, monitor: u16, sent: bool, replaced: bool) {
        if replaced {
            self.untake(monitor);
        }
        if sent {
            self.taken.retain(|t| t.0 != monitor);
            self.taken.push((monitor, frame_seq));
        }
        push(&mut self.frames, frame_seq, sent);
    }

    /// The layout barrier purged the monitor's queued media (`discard_monitor`): its last taken
    /// frame's tiles are dropped from now on, and the highest tile sent unacked becomes pending so
    /// the agent refines it again. `sent` has no monitors, so this may over-report.
    pub fn discard(&mut self, monitor: u16) {
        self.untake(monitor);
        if let Some(&(seq, _)) = self.sent.iter().rev().find(|s| !s.1) {
            self.pending = self.pending.max(Some(seq));
        }
    }

    /// The monitor's last taken frame may be unsent or stale: its tiles are dropped from now on.
    fn untake(&mut self, monitor: u16) {
        let Some(i) = self.taken.iter().position(|t| t.0 == monitor) else {
            return;
        };
        let seq = self.taken.remove(i).1;
        if let Ok(i) = self.frames.binary_search_by_key(&seq, |f| f.0) {
            self.frames[i].1 = false;
        }
    }

    /// Whether the tiles of `frame_seq` are dropped: jdvd dropped that frame, or it is older
    /// than the window. A `frame_seq` that never came as a frame (tiles only) passes.
    fn frame_dropped(&self, frame_seq: u64) -> bool {
        let found = self.frames.binary_search_by_key(&frame_seq, |f| f.0);
        let old = self.frames.len() == WINDOW && self.frames[0].0 > frame_seq;
        old || found.is_ok_and(|i| !self.frames[i].1)
    }

    /// Checks one agent `tile` body against the last `frame_seq` received, the latest layout and
    /// the client's (`written`); returns whether it went into `client`'s tile queue.
    pub fn on_tile<C: Session>(
        &mut self,
        body: &[u8],
        open: bool,
        last_frame: Option<u64>,
        monitors: &[Monitor],
        written: &[Monitor],
        client: &C,
    ) -> Result<bool, ChannelError> {
        let t = Tile::decode(body).map_err(|_| ChannelError::Body)?;
        if self.last_seq.is_some_and(|s| t.tile_seq <= s) {
            return Err(ChannelError::Tile("tile_seq"));
        }
        self.last_seq = Some(t.tile_seq);
        if last_frame.is_none_or(|f| t.frame_seq > f) {
            return Err(ChannelError::Tile("frame_seq"));
        }
        if !open {
            return Ok(false); // outside an open epoch: dropped silently (§2)
        }
        let m = monitors
            .iter()
            .find(|m| m.id == t.monitor_id)
            .ok_or(ChannelError::Tile("monitor_id"))?;
        let u = u32::from;
        if u(t.x) + u(t.w) > m.w || u(t.y) + u(t.h) > m.h {
            return Err(ChannelError::Tile("rect"));
        }
        if self.frame_dropped(t.frame_seq) {
            return Ok(false);
        }
        if !written.contains(m) {
            // The client hasn't taken this monitor's layout yet (it waits for the rate): the tile
            // is reported as an overflow is, since the barrier's keyframe won't refine it.
            self.pending = Some(t.tile_seq);
            return Ok(false);
        }
        let r = client.send(local::encode_message(TILE, TILES, false, body));
        match r {
            Ok(_) => {
                if self.sent.len() == WINDOW && !self.sent[0].1 {
                    self.late += 1; // its push evicts an unacked tile
                }
                push(&mut self.sent, t.tile_seq, false);
            }
            Err(TransportError::Full) => self.pending = Some(t.tile_seq), // the highest (§2)
            Err(_) => {}
        }
        Ok(r.is_ok())
    }

    /// A `tile_ack` body: true, once, for one of the last [`WINDOW`] tiles sent in this epoch, and
    /// for one below them while a tile left the window unacked.
    pub fn on_ack(&mut self, body: &[u8]) -> bool {
        let Ok(a) = TileAck::decode(body) else {
            return false;
        };
        if self.late > 0 && self.sent.front().is_some_and(|s| a.tile_seq < s.0) {
            self.late -= 1;
            return true;
        }
        let found = self.sent.binary_search_by_key(&a.tile_seq, |s| s.0);
        found.is_ok_and(|i| !std::mem::replace(&mut self.sent[i].1, true))
    }

    /// The pending `tile_dropped` message, taken once.
    pub fn take_dropped(&mut self) -> Option<Vec<u8>> {
        let seq = self.pending.take()?.to_le_bytes();
        Some(local::encode_message(TILE_DROPPED, 0, false, &seq))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::agent_relay::AgentChannel;
    use crate::agent_relay::tests::{msg, ready, report};
    use crate::liveness::Liveness;
    use jdv_proto::frame::{Dir, HEADER_LEN, Header};
    use jdv_proto::local::{LayoutReport, Started, encode_message};
    use jdv_proto::media::{Codec, VideoFrame};
    use jdv_proto::tiles::{MAX_TILE_BYTES, TILE_FIXED};
    use jdv_transport::Transport;
    use jdv_transport::ws::WsTransport;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};
    use tokio::time::timeout;
    use tokio_tungstenite::tungstenite::protocol::Role;

    type Ws = WsTransport<DuplexStream>;

    fn frame(frame_seq: u64, keyframe: bool) -> Vec<u8> {
        let f = VideoFrame {
            frame_seq,
            capture_us: 0,
            monitor_id: 0,
            codec: Codec::Vp9,
            keyframe,
            regions: vec![],
            payload: b"p",
        };
        msg(0x0100, &f.encode().unwrap())
    }

    /// A 64x64 tile at the top left of monitor 0.
    pub(crate) fn tile(tile_seq: u64, frame_seq: u64, payload: &[u8]) -> Tile<'_> {
        Tile {
            tile_seq,
            frame_seq,
            monitor_id: 0,
            x: 0,
            y: 0,
            w: 64,
            h: 64,
            encoding: 1,
            payload,
        }
    }

    pub(crate) fn tmsg(t: Tile) -> Vec<u8> {
        msg(TILE, &t.encode().unwrap())
    }

    fn ack(tile_seq: u64) -> Vec<u8> {
        let a = TileAck {
            tile_seq,
            decoded_us: 5,
        };
        a.encode()
    }

    /// A client transport whose writer never runs between offers, and monitor 0 (1920x1080).
    async fn client() -> (Ws, DuplexStream, Vec<Monitor>) {
        let (a, b) = duplex(1 << 16);
        let server = WsTransport::from_raw(a, Role::Server, Dir::ServerToClient, None).await;
        let l = LayoutReport::decode(&report()[HEADER_LEN..]).unwrap();
        (server, b, l.monitors)
    }

    #[tokio::test]
    async fn each_check_in_order() {
        let (c, _b, ms) = client().await;
        let mut t = Tiles::default();
        t.on_frame(1, 0, true, false);
        t.on_frame(2, 0, false, false);
        let offer = |t: &mut Tiles, tl: Tile, open, written: &[Monitor]| {
            t.on_tile(&tl.encode().unwrap(), open, Some(2), &ms, written, &c)
        };
        let at = |tile_seq, x, y, monitor_id| Tile {
            tile_seq,
            x,
            y,
            monitor_id,
            ..tile(0, 1, b"")
        };
        assert_eq!(
            t.on_tile(&[1, 2], true, Some(2), &ms, &ms, &c),
            Err(ChannelError::Body)
        );
        // Outside an open epoch, dropped; its tile_seq still counts.
        assert_eq!(offer(&mut t, tile(5, 1, b""), false, &ms), Ok(false));
        let want = |f| Err(ChannelError::Tile(f));
        assert_eq!(offer(&mut t, tile(5, 1, b""), true, &ms), want("tile_seq"));
        assert_eq!(offer(&mut t, tile(6, 3, b""), true, &ms), want("frame_seq"));
        assert_eq!(offer(&mut t, at(7, 0, 0, 3), true, &ms), want("monitor_id"));
        assert_eq!(offer(&mut t, at(8, 1857, 0, 0), true, &ms), want("rect"));
        assert_eq!(offer(&mut t, at(9, 0, 1017, 0), true, &ms), want("rect"));
        let none =
            Tiles::default().on_tile(&tile(1, 0, b"").encode().unwrap(), true, None, &ms, &ms, &c);
        assert_eq!(none, want("frame_seq")); // no frame received yet
        // Dropped silently: a dropped frame's.
        assert_eq!(offer(&mut t, tile(10, 2, b""), true, &ms), Ok(false));
        assert_eq!(t.take_dropped(), None);
        // Dropped and reported: a monitor whose layout the client hasn't taken yet.
        assert_eq!(offer(&mut t, tile(11, 1, b""), true, &[]), Ok(false));
        let want = encode_message(TILE_DROPPED, 0, false, &11u64.to_le_bytes());
        assert_eq!(t.take_dropped(), Some(want));
        // The bottom right corner, and a frame_seq that came only as tiles, pass.
        assert_eq!(offer(&mut t, at(12, 1856, 1016, 0), true, &ms), Ok(true));
        assert_eq!(t.sent.back(), Some(&(12, false)));
        assert_eq!(t.take_dropped(), None);
    }

    #[test]
    fn the_frame_window_is_the_last_256_received() {
        let mut t = Tiles::default();
        t.on_frame(1, 0, true, false);
        t.on_frame(2, 0, false, false);
        t.on_frame(4, 0, true, false);
        assert!(!t.frame_dropped(1) && t.frame_dropped(2) && !t.frame_dropped(3));
        (5..=258).for_each(|s| t.on_frame(s, 0, true, false)); // frame 1 leaves the window
        assert!(t.frame_dropped(1) && t.frame_dropped(2) && !t.frame_dropped(3));
        t.start(); // frames sent to the last client no longer count
        assert!(t.frame_dropped(258));
    }

    #[test]
    fn a_replaced_or_discarded_frame_loses_its_sent_bit_on_its_monitor_only() {
        let mut t = Tiles::default();
        t.on_frame(1, 0, true, false);
        t.on_frame(2, 1, true, false);
        t.on_frame(3, 0, true, true); // replaced monitor 0's frame 1, not monitor 1's 2
        assert!(t.frame_dropped(1) && !t.frame_dropped(2) && !t.frame_dropped(3));
        t.discard(1);
        assert!(t.frame_dropped(2) && !t.frame_dropped(3));
        t.discard(1); // nothing left on monitor 1
        assert!(!t.frame_dropped(3));
    }

    #[tokio::test]
    async fn overflow_drops_the_tile_and_keeps_the_highest_pending() {
        // No await between the offers, so the writer takes nothing off the queue.
        let (server, _b, ms) = client().await;
        let mut t = Tiles::default();
        t.on_frame(1, 0, true, false);
        let big = vec![0; MAX_TILE_BYTES - TILE_FIXED];
        let mut offer = |s, p: &[u8]| {
            let body = tile(s, 1, p).encode().unwrap();
            t.on_tile(&body, true, Some(1), &ms, &ms, &server)
        };
        assert_eq!(offer(1, &big), Ok(true)); // an empty queue takes any tile
        assert_eq!(offer(2, b"a"), Ok(false));
        assert_eq!(offer(3, b"b"), Ok(false));
        let want = encode_message(TILE_DROPPED, 0, false, &3u64.to_le_bytes());
        assert_eq!(t.take_dropped(), Some(want));
        assert_eq!(t.take_dropped(), None);
    }

    async fn read_msg(agent: &mut DuplexStream) -> (u16, Vec<u8>) {
        let mut h = [0u8; HEADER_LEN];
        agent.read_exact(&mut h).await.unwrap();
        let h = Header::decode(&h).unwrap();
        let mut b = vec![0; h.length as usize];
        agent.read_exact(&mut b).await.unwrap();
        (h.message_type, b)
    }

    /// Past startup (monitor 0, 1920x1080), epoch 1 started on VP9, and a client link holding
    /// `link` bytes: a tiny one never takes the first `layout`, so every tile waits behind it.
    async fn open(link: usize) -> (AgentChannel, DuplexStream, Ws, Ws) {
        open_on(link, &report()).await
    }

    /// [`open`] with the startup `layout_report` given.
    async fn open_on(link: usize, report: &[u8]) -> (AgentChannel, DuplexStream, Ws, Ws) {
        let (mut agent, sock) = duplex(1 << 23); // holds a few 1 MiB tiles
        agent.write_all(&ready(1)).await.unwrap();
        agent.write_all(report).await.unwrap();
        let mut ch = AgentChannel::new(sock, 4);
        ch.startup().await.unwrap();
        ch.start(Codec::Vp9, 1, 1).await;
        assert_eq!(read_msg(&mut agent).await.0, 0x7F01);
        let started = msg(0x7F08, &Started { epoch: 1 }.encode());
        agent.write_all(&started).await.unwrap();
        let (a, b) = duplex(link);
        let server = WsTransport::from_raw(a, Role::Server, Dir::ServerToClient, None).await;
        let client = WsTransport::from_raw(b, Role::Client, Dir::ClientToServer, None).await;
        server.auth_done();
        client.auth_done();
        (ch, agent, server, client)
    }

    /// True while the attach is still relaying after a moment. The helpers' timeouts are for
    /// tests on the paused clock (#1681): with every stream in memory, time only moves once no
    /// task can run, so the moment ends after all that was written has been handled.
    async fn pump(ch: &mut AgentChannel, server: &mut Ws) -> bool {
        let mut l = Liveness::quiet();
        let r = timeout(Duration::from_millis(50), ch.attach(server, &mut l));
        r.await.is_err()
    }

    /// The `tile_seq` of the next tile the client gets, or `None` once nothing is in flight;
    /// `layout` and video skipped.
    async fn seen(client: &mut Ws) -> Option<u64> {
        loop {
            let m = timeout(Duration::from_millis(20), client.recv())
                .await
                .ok()?;
            let m = m.unwrap().unwrap();
            if m.header.channel == TILES {
                return Some(Tile::decode(&m.body).unwrap().tile_seq);
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn valid_tiles_reach_the_client_and_tiles_of_dropped_frames_dont() {
        let (mut ch, mut agent, mut server, mut client) = open(1 << 16).await;
        // Frame 1 is dropped (no keyframe yet), 2 and 4 are sent, 3 is tiles only.
        for m in [frame(1, false), frame(2, true), frame(4, true)] {
            agent.write_all(&m).await.unwrap();
        }
        for (s, f) in [(1, 1), (2, 2), (3, 3), (4, 4)] {
            agent.write_all(&tmsg(tile(s, f, b"z"))).await.unwrap();
        }
        assert!(pump(&mut ch, &mut server).await);
        for want in [Some(2), Some(3), Some(4), None] {
            assert_eq!(seen(&mut client).await, want);
        }
        // An ack reaches its hook and nothing else; the connection stays open.
        client
            .send(encode_message(0x0201, 0, true, &ack(2)))
            .unwrap();
        assert!(pump(&mut ch, &mut server).await);
        assert_eq!(server.close_reason(), None);
        // Outside an open epoch a tile is dropped, but its tile_seq still counts.
        ch.pause().await;
        assert_eq!(read_msg(&mut agent).await.0, 0x7F02);
        agent.write_all(&tmsg(tile(5, 4, b""))).await.unwrap();
        assert!(pump(&mut ch, &mut server).await);
        assert_eq!(seen(&mut client).await, None);
        agent.write_all(&tmsg(tile(5, 4, b""))).await.unwrap();
        let want = Err(ChannelError::Tile("tile_seq"));
        assert_eq!(ch.attach(&mut server, &mut Liveness::quiet()).await, want);
    }

    #[tokio::test(start_paused = true)]
    async fn each_fatal_check_ends_the_session() {
        let at = |tile_seq, x, y, monitor_id| Tile {
            tile_seq,
            x,
            y,
            monitor_id,
            ..tile(2, 1, b"")
        };
        let cases = [
            (msg(TILE, &[1, 2]), ChannelError::Body),
            (tmsg(tile(1, 1, b"")), ChannelError::Tile("tile_seq")), // repeats the last one
            (tmsg(tile(2, 2, b"")), ChannelError::Tile("frame_seq")), // after the last frame
            (tmsg(at(2, 0, 0, 3)), ChannelError::Tile("monitor_id")),
            (tmsg(at(2, 1857, 0, 0)), ChannelError::Tile("rect")),
            (tmsg(at(2, 0, 1017, 0)), ChannelError::Tile("rect")),
        ];
        for (bad, want) in cases {
            let (mut ch, mut agent, mut server, mut client) = open(1 << 16).await;
            agent.write_all(&frame(1, true)).await.unwrap();
            // Tile 1 passes every check, 64x64 at the monitor's bottom right corner.
            let edge = tmsg(at(1, 1856, 1016, 0));
            agent.write_all(&edge).await.unwrap();
            assert!(pump(&mut ch, &mut server).await, "{want:?}");
            assert_eq!(seen(&mut client).await, Some(1));
            agent.write_all(&bad).await.unwrap();
            let got = ch.attach(&mut server, &mut Liveness::quiet()).await;
            assert_eq!(got, Err(want.clone()));
            assert_eq!(read_msg(&mut agent).await.0, 0x7F03); // shutdown
        }
    }

    #[tokio::test(start_paused = true)]
    async fn the_relay_reports_each_overflow_to_the_agent() {
        // The client's link never takes the first `layout`, so tile 1 waits behind it.
        let (mut ch, mut agent, mut server, mut client) = open(16).await;
        agent.write_all(&frame(1, true)).await.unwrap();
        let big = vec![0; MAX_TILE_BYTES - TILE_FIXED];
        agent.write_all(&tmsg(tile(1, 1, &big))).await.unwrap();
        agent.write_all(&tmsg(tile(2, 1, b"a"))).await.unwrap();
        agent.write_all(&tmsg(tile(3, 1, b"b"))).await.unwrap();
        assert!(pump(&mut ch, &mut server).await);
        assert_eq!(next_dropped(&mut agent).await, 2);
        assert_eq!(next_dropped(&mut agent).await, 3);
        // Read, the link lets the layout and then tile 1 through; the dropped 2 and 3 never come.
        assert_eq!(seen(&mut client).await, Some(1));
        assert_eq!(seen(&mut client).await, None);
    }

    /// The `tile_seq` of the next `tile_dropped` the agent gets.
    async fn next_dropped(agent: &mut DuplexStream) -> u64 {
        loop {
            let r = timeout(Duration::from_secs(2), read_msg(agent));
            let (ty, b) = r.await.unwrap();
            if ty == TILE_DROPPED {
                return u64::from_le_bytes(b.try_into().unwrap());
            }
        }
    }

    /// Tile 1 (of `frame`) fills the client's tile queue, then a tile of each `probe` frame and
    /// one more of `frame`: a probe relayed would overflow and be reported before the last one.
    async fn probe(agent: &mut DuplexStream, frame: u64, probes: &[u64]) -> u64 {
        let big = vec![0; MAX_TILE_BYTES - TILE_FIXED];
        agent.write_all(&tmsg(tile(1, frame, &big))).await.unwrap();
        for (s, &f) in (2..).zip(probes) {
            agent.write_all(&tmsg(tile(s, f, b"a"))).await.unwrap();
        }
        let last = probes.len() as u64 + 2;
        agent
            .write_all(&tmsg(tile(last, frame, b"b")))
            .await
            .unwrap();
        last
    }

    #[tokio::test(start_paused = true)]
    async fn tiles_of_a_frame_a_keyframe_replaced_are_dropped_silently() {
        // Frame 1 waits unsent behind the layout; keyframe 2 replaces it, and keyframe 3 replaces 2.
        let (mut ch, mut agent, mut server, _client) = open(16).await;
        for s in 1..=3 {
            agent.write_all(&frame(s, true)).await.unwrap();
        }
        let last = probe(&mut agent, 3, &[1, 2]).await;
        assert!(pump(&mut ch, &mut server).await);
        assert_eq!(
            next_dropped(&mut agent).await,
            last,
            "a replaced frame's tile was relayed"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn tiles_of_a_frame_the_barrier_discarded_are_dropped_silently() {
        // Frame 1 waits unsent; monitor 0's geometry changes, so the barrier discards it (§2).
        let (mut ch, mut agent, mut server, _client) = open(16).await;
        agent.write_all(&frame(1, true)).await.unwrap();
        let mut l = LayoutReport::decode(&report()[HEADER_LEN..]).unwrap();
        l.monitors[0].w = 1280;
        agent.write_all(&msg(0x7F10, &l.encode())).await.unwrap();
        agent.write_all(&frame(2, true)).await.unwrap();
        let last = probe(&mut agent, 2, &[1]).await;
        assert!(pump(&mut ch, &mut server).await);
        assert_eq!(
            next_dropped(&mut agent).await,
            last,
            "a discarded frame's tile was relayed"
        );
    }

    /// A `layout_report` of monitor 0 at width `w`.
    fn report_w(w: u32) -> Vec<u8> {
        let mut l = LayoutReport::decode(&report()[HEADER_LEN..]).unwrap();
        l.monitors[0].w = w;
        msg(0x7F10, &l.encode())
    }

    #[tokio::test(start_paused = true)]
    async fn a_tile_sent_before_the_client_takes_its_layout_is_reported() {
        let (mut ch, mut agent, mut server, _client) = open(1 << 16).await;
        // Frames 1 and 3 are sent; 2 is tiles only.
        for s in [1, 3] {
            agent.write_all(&frame(s, true)).await.unwrap();
        }
        // Ten changes fill the layout rate's second, so the eleventh waits for its window.
        for w in (1001..=1010).chain([1280]) {
            agent.write_all(&report_w(w)).await.unwrap();
        }
        agent.write_all(&tmsg(tile(1, 2, b"a"))).await.unwrap();
        assert!(pump(&mut ch, &mut server).await);
        assert_eq!(next_dropped(&mut agent).await, 1);
    }

    /// A `layout_report` with monitor 0 moved to x = 100.
    fn report_moved() -> Vec<u8> {
        let mut l = LayoutReport::decode(&report()[HEADER_LEN..]).unwrap();
        l.monitors[0].x = 100;
        msg(0x7F10, &l.encode())
    }

    /// Asserts the agent gets no `tile_dropped` before nothing more is in flight to it.
    async fn no_dropped(agent: &mut DuplexStream) {
        while let Ok((ty, b)) = timeout(Duration::from_millis(100), read_msg(agent)).await {
            assert_ne!(ty, TILE_DROPPED, "tile_dropped {b:?}");
        }
    }

    // The barrier's purge reports the highest unacked tile sent (§2).
    #[tokio::test(start_paused = true)]
    async fn a_layout_that_moves_a_monitor_reports_its_highest_unacked_tile_once() {
        // Tiles 1 and 2 wait behind the first `layout`, unacked; monitor 0's move purges them.
        let (mut ch, mut agent, mut server, _client) = open(16).await;
        agent.write_all(&frame(1, true)).await.unwrap();
        agent.write_all(&tmsg(tile(1, 1, b"a"))).await.unwrap();
        agent.write_all(&tmsg(tile(2, 1, b"b"))).await.unwrap();
        assert!(pump(&mut ch, &mut server).await);
        agent.write_all(&report_moved()).await.unwrap();
        assert!(pump(&mut ch, &mut server).await);
        assert_eq!(next_dropped(&mut agent).await, 2);
        no_dropped(&mut agent).await;
    }

    #[tokio::test(start_paused = true)]
    async fn a_layout_that_moves_a_monitor_whose_tiles_are_acked_reports_none() {
        let (mut ch, mut agent, mut server, mut client) = open(1 << 16).await;
        agent.write_all(&frame(1, true)).await.unwrap();
        agent.write_all(&tmsg(tile(1, 1, b"a"))).await.unwrap();
        assert!(pump(&mut ch, &mut server).await);
        assert_eq!(seen(&mut client).await, Some(1));
        client
            .send(encode_message(0x0201, 0, true, &ack(1)))
            .unwrap();
        assert!(pump(&mut ch, &mut server).await);
        agent.write_all(&report_moved()).await.unwrap();
        assert!(pump(&mut ch, &mut server).await);
        no_dropped(&mut agent).await;
    }

    #[test]
    fn acks_count_once_over_the_last_256_tiles_sent() {
        let mut t = Tiles::default();
        (1..=257).for_each(|s| push(&mut t.sent, s, false)); // tile 1 leaves the window
        assert!(!t.on_ack(&ack(1)));
        assert!(t.on_ack(&ack(2)));
        assert!(!t.on_ack(&ack(2))); // a second one
        assert!(t.on_ack(&ack(257)));
        assert!(!t.on_ack(&ack(300))); // never sent
        assert!(!t.on_ack(&[0xff]));
        t.start(); // a new epoch's client never got them
        assert!(!t.on_ack(&ack(3)));
    }

    // A late `tile_ack` (its tile left the window unacked) isn't an ignored one.
    fn client_errors(got: &[jdv_transport::Incoming]) -> usize {
        let errors = got
            .iter()
            .filter(|m| m.header.message_type == crate::auth::TYPE_ERROR);
        errors.count()
    }

    async fn drain(client: &mut Ws) -> Vec<jdv_transport::Incoming> {
        let mut got = Vec::new();
        while let Ok(Ok(Some(m))) = timeout(Duration::from_millis(1), client.recv()).await {
            got.push(m);
        }
        got
    }

    #[tokio::test(start_paused = true)]
    async fn a_hidpi_keyframes_tiles_acked_in_order_keep_the_connection() {
        crate::log::capture::start();
        // 3024x1714: a 1512x857 window at devicePixelRatio 2, in 48x27 tiles of at most 64x64.
        let (w, h) = (3024u16, 1714u16);
        let mut l = LayoutReport::decode(&report()[HEADER_LEN..]).unwrap();
        (l.monitors[0].w, l.monitors[0].h) = (w.into(), h.into());
        l.monitors[0].scale = 2.0;
        let (mut ch, mut agent, mut server, mut client) =
            open_on(1 << 22, &msg(0x7F10, &l.encode())).await;
        agent.write_all(&frame(1, true)).await.unwrap();
        let cells = (0..h)
            .step_by(64)
            .flat_map(|y| (0..w).step_by(64).map(move |x| (x, y)));
        for (s, (x, y)) in (1..).zip(cells) {
            let (w, h) = (64.min(w - x), 64.min(h - y));
            let t = Tile {
                x,
                y,
                w,
                h,
                ..tile(s, 1, b"z")
            };
            agent.write_all(&tmsg(t)).await.unwrap();
        }
        assert!(pump(&mut ch, &mut server).await);
        for s in 1..=1296 {
            assert_eq!(seen(&mut client).await, Some(s));
        }
        assert_eq!(seen(&mut client).await, None);
        // Each acked once, in order: none is ignored.
        for batch in (1..=1296).collect::<Vec<u64>>().chunks(256) {
            for &s in batch {
                client
                    .send(encode_message(0x0201, 0, true, &ack(s)))
                    .unwrap();
            }
            assert!(pump(&mut ch, &mut server).await);
        }
        assert_eq!(server.close_reason(), None);
        assert_eq!(client_errors(&drain(&mut client).await), 0);
        // 101 more of tile 1 are ignored: `bad_message`, a close and a log line.
        for _ in 0..101 {
            client
                .send(encode_message(0x0201, 0, true, &ack(1)))
                .unwrap();
        }
        let mut l = Liveness::quiet();
        let r = timeout(Duration::from_millis(500), ch.attach(&mut server, &mut l));
        assert_eq!(r.await, Ok(Ok(())));
        assert_eq!(
            server.close_reason(),
            Some(jdv_transport::ws::CloseReason::BadMessage)
        );
        assert_eq!(client_errors(&drain(&mut client).await), 1);
        let logged = crate::log::capture::take();
        assert!(
            logged
                .iter()
                .any(|l| l.starts_with("WARN jdv::relay: bad_message")),
            "{logged:?}"
        );
    }

    /// `n` tiles of frame 1 offered from `tile_seq` `from`, each relayed.
    fn relay(t: &mut Tiles, c: &Ws, ms: &[Monitor], from: u64, n: u64) {
        for s in from..from + n {
            let body = tile(s, 1, b"").encode().unwrap();
            assert_eq!(t.on_tile(&body, true, Some(1), ms, ms, c), Ok(true));
        }
    }

    #[tokio::test]
    async fn a_tile_acked_in_the_window_adds_no_credit_when_evicted() {
        let (c, _b, ms) = client().await;
        let mut t = Tiles::default();
        t.on_frame(1, 0, true, false);
        relay(&mut t, &c, &ms, 1, 1);
        assert!(t.on_ack(&ack(1)));
        relay(&mut t, &c, &ms, 2, 256); // tile 1 leaves the window acked
        assert!(!t.on_ack(&ack(1)));
        relay(&mut t, &c, &ms, 258, 1); // tile 2 leaves it unacked: one credit
        assert!(t.on_ack(&ack(2)));
        assert!(!t.on_ack(&ack(2)));
    }

    #[tokio::test]
    async fn after_start_an_old_tiles_ack_is_ignored() {
        let (c, _b, ms) = client().await;
        let mut t = Tiles::default();
        t.on_frame(1, 0, true, false);
        relay(&mut t, &c, &ms, 1, 260); // tiles 1 to 4 left the window unacked: unspent credit
        t.start();
        t.on_frame(2, 0, true, false);
        let body = tile(261, 2, b"").encode().unwrap();
        assert_eq!(t.on_tile(&body, true, Some(2), &ms, &ms, &c), Ok(true));
        assert!(!t.on_ack(&ack(1)));
        assert!(t.on_ack(&ack(261)));
    }
}
