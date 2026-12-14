use super::*;
use crate::agent_relay::AgentChannel;
use crate::agent_relay::tests::{msg, ready, report};
use crate::liveness::Liveness;
use jdv_proto::header::{HEADER_LEN, Header};
use jdv_proto::local_channel::message_type::{
    LAYOUT_REPORT, PAUSE, SHUTDOWN, START, STARTED, TILE_DROPPED,
};
use jdv_proto::local_channel::{LayoutReport, Started, encode_message};
use jdv_proto::media::{Codec, VideoFrame};
use jdv_proto::registry::Direction;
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
    msg(message_type::VIDEO_FRAME, &f.encode().unwrap())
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
    msg(message_type::TILE, &t.encode().unwrap())
}

fn ack(tile_seq: u64) -> Vec<u8> {
    let a = TileAck {
        tile_seq,
        decoded_us: 5,
    };
    a.encode()
}

/// A client transport whose writer never runs between offers, and monitor 0 (1920x1080).
async fn client() -> (Ws, DuplexStream, Vec<ReportedMonitor>) {
    let (a, b) = duplex(1 << 16);
    let server = WsTransport::from_raw(a, Role::Server, Direction::ServerToClient, None).await;
    let l = LayoutReport::decode(&report()[HEADER_LEN..]).unwrap();
    (server, b, l.monitors)
}

#[tokio::test]
async fn each_check_in_order() {
    let (c, _b, ms) = client().await;
    let mut t = Tiles::default();
    t.on_frame(1, 0, true, false);
    t.on_frame(2, 0, false, false);
    let offer = |t: &mut Tiles, tl: Tile, open, written: &[ReportedMonitor]| {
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

/// An empty tile fits at the monitor's bottom right corner, and not a pixel past either edge.
#[tokio::test]
async fn an_empty_tile_fits_at_the_edge_and_not_a_pixel_past_it() {
    let (c, _b, ms) = client().await;
    let mut t = Tiles::default();
    t.on_frame(1, 0, true, false);
    let mut offer = |tile_seq, x, y| {
        let empty = Tile {
            tile_seq,
            x,
            y,
            w: 0,
            h: 0,
            ..tile(0, 1, b"")
        };
        t.on_tile(&empty.encode().unwrap(), true, Some(1), &ms, &ms, &c)
    };
    assert_eq!(offer(1, 1920, 1080), Ok(true));
    assert_eq!(offer(2, 1921, 0), Err(ChannelError::Tile("rect")));
    assert_eq!(offer(3, 0, 1081), Err(ChannelError::Tile("rect")));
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
    assert_eq!(read_msg(&mut agent).await.0, START);
    let started = msg(STARTED, &Started { epoch: 1 }.encode());
    agent.write_all(&started).await.unwrap();
    let (a, b) = duplex(link);
    let server = WsTransport::from_raw(a, Role::Server, Direction::ServerToClient, None).await;
    let client = WsTransport::from_raw(b, Role::Client, Direction::ClientToServer, None).await;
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
        if m.header.channel == channel::TILES {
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
        .send(encode_message(message_type::TILE_ACK, 0, true, &ack(2)))
        .unwrap();
    assert!(pump(&mut ch, &mut server).await);
    assert_eq!(server.close_reason(), None);
    // Outside an open epoch a tile is dropped, but its tile_seq still counts.
    ch.pause().await;
    assert_eq!(read_msg(&mut agent).await.0, PAUSE);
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
        (msg(message_type::TILE, &[1, 2]), ChannelError::Body),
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
        assert_eq!(read_msg(&mut agent).await.0, SHUTDOWN);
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
    agent
        .write_all(&msg(LAYOUT_REPORT, &l.encode()))
        .await
        .unwrap();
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
    msg(LAYOUT_REPORT, &l.encode())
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
    msg(LAYOUT_REPORT, &l.encode())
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
        .send(encode_message(message_type::TILE_ACK, 0, true, &ack(1)))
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
        .filter(|m| m.header.message_type == message_type::ERROR);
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
        open_on(1 << 22, &msg(LAYOUT_REPORT, &l.encode())).await;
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
                .send(encode_message(message_type::TILE_ACK, 0, true, &ack(s)))
                .unwrap();
        }
        assert!(pump(&mut ch, &mut server).await);
    }
    assert_eq!(server.close_reason(), None);
    assert_eq!(client_errors(&drain(&mut client).await), 0);
    // 101 more of tile 1 are ignored: `bad_message`, a close and a log line.
    for _ in 0..101 {
        client
            .send(encode_message(message_type::TILE_ACK, 0, true, &ack(1)))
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
fn relay(t: &mut Tiles, c: &Ws, ms: &[ReportedMonitor], from: u64, n: u64) {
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
