use super::*;
use crate::agent_relay::AgentChannel;
use crate::liveness::Liveness;
use jdv_proto::header::{HEADER_LEN, Header};
use jdv_proto::local_channel::LocalDirection::AgentToJdvd;
use jdv_proto::local_channel::message_type::{
    BACKPRESSURE, LAYOUT_REPORT, LOCAL_KEYFRAME_REQUEST, READY, SHUTDOWN, START, STARTED,
};
use jdv_proto::local_channel::{LayoutReport, Ready, Started, encode_message};
use jdv_proto::registry::Direction;
use jdv_proto::testing::local_message;
use jdv_transport::Transport;
use jdv_transport::ws::WsTransport;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};
use tokio::time::timeout;
use tokio_tungstenite::tungstenite::protocol::Role;

type Ws = WsTransport<DuplexStream>;

fn vf(seq: u64, monitor_id: u16, keyframe: bool) -> VideoFrame<'static> {
    VideoFrame {
        frame_seq: seq,
        capture_us: 0,
        monitor_id,
        codec: Codec::Vp9,
        keyframe,
        regions: vec![],
        payload: b"p",
    }
}

fn bytes(f: &VideoFrame) -> Vec<u8> {
    local_message(AgentToJdvd, message_type::VIDEO_FRAME, &f.encode().unwrap())
}

fn started(epoch: u64) -> Vec<u8> {
    local_message(AgentToJdvd, STARTED, &Started { epoch }.encode())
}

async fn read_msg(agent: &mut DuplexStream) -> (u16, Vec<u8>) {
    let mut h = [0u8; HEADER_LEN];
    agent.read_exact(&mut h).await.unwrap();
    let h = Header::decode(&h).unwrap();
    let mut b = vec![0; h.length as usize];
    agent.read_exact(&mut b).await.unwrap();
    (h.message_type, b)
}

/// The helpers' timeouts and sleeps are for tests on the paused clock (#1681): with every
/// stream in memory, time only moves once no task can run, so a moment ends after all that
/// was written has been handled, however loaded the host.
async fn agent_idle(agent: &mut DuplexStream) -> bool {
    let mut b = [0u8; 1];
    let r = timeout(Duration::from_millis(20), agent.read(&mut b));
    r.await.is_err()
}

/// Past startup with monitors 0 and 1 (1920x1080), epoch 1 started on VP9 (its `started`
/// written, read by the first attach), and a server/client transport pair.
async fn open() -> (AgentChannel, DuplexStream, Ws, Ws) {
    let (mut agent, sock) = duplex(1 << 16);
    let mon = |id| ReportedMonitor {
        id,
        w: 1920,
        h: 1080,
        scale: 1.0,
        x: 0,
        y: 0,
    };
    let ready = Ready {
        protocol_version: 1,
        codecs: vec![Codec::Vp9],
        audio: vec![],
    };
    let layout = LayoutReport {
        monitors: vec![mon(0), mon(1)],
    };
    agent
        .write_all(&local_message(AgentToJdvd, READY, &ready.encode()))
        .await
        .unwrap();
    agent
        .write_all(&local_message(AgentToJdvd, LAYOUT_REPORT, &layout.encode()))
        .await
        .unwrap();
    let mut ch = AgentChannel::new(sock, 4);
    ch.startup().await.unwrap();
    ch.start(Codec::Vp9, 1, 1).await;
    assert_eq!(read_msg(&mut agent).await.0, START);
    agent.write_all(&started(1)).await.unwrap();
    let (a, b) = duplex(1 << 16);
    let server = WsTransport::from_raw(a, Role::Server, Direction::ServerToClient, None).await;
    let client = WsTransport::from_raw(b, Role::Client, Direction::ClientToServer, None).await;
    server.auth_done();
    client.auth_done();
    (ch, agent, server, client)
}

/// True while the attach is still relaying after a moment.
async fn pump(ch: &mut AgentChannel, server: &mut Ws) -> bool {
    let mut l = Liveness::quiet();
    let r = timeout(Duration::from_millis(50), ch.attach(server, &mut l));
    r.await.is_err()
}

/// The `frame_seq` of the next frame the client gets, or `None` once nothing is in flight.
/// The `layout` every attach writes first is skipped.
async fn seen(client: &mut Ws) -> Option<u64> {
    let m = timeout(Duration::from_millis(20), client.recv())
        .await
        .ok()?;
    let m = m.unwrap().unwrap();
    if m.header.message_type == message_type::LAYOUT {
        return Box::pin(seen(client)).await;
    }
    assert_eq!(m.header.message_type, message_type::VIDEO_FRAME);
    Some(VideoFrame::decode(&m.body).unwrap().frame_seq)
}

#[tokio::test(start_paused = true)]
async fn each_fatal_check_ends_the_session() {
    let region = |x, y, w, h| Region { x, y, w, h };
    let with = |regions: Vec<Region>, codec| VideoFrame {
        regions,
        codec,
        ..vf(3, 0, true)
    };
    let cases = [
        (bytes(&vf(2, 0, true)), "frame_seq"), // repeats the last one
        (bytes(&vf(3, 2, true)), "monitor_id"),
        (
            bytes(&with(vec![region(1900, 0, 21, 1)], Codec::Vp9)),
            "region",
        ),
        // Would wrap in u16 arithmetic.
        (
            bytes(&with(vec![region(0, 65535, 1, 2)], Codec::Vp9)),
            "region",
        ),
        (
            bytes(&with(vec![region(0, 0, 1, 1); 257], Codec::Vp9)),
            "region_count",
        ),
        (bytes(&with(vec![], Codec::Vp8)), "codec"),
    ];
    for (bad, field) in cases {
        let (mut ch, mut agent, mut server, mut client) = open().await;
        // Frame 2 passes every check: 256 regions, each inside, at the monitor's edge.
        let edge = VideoFrame {
            frame_seq: 2,
            ..with(vec![region(1900, 1079, 20, 1); 256], Codec::Vp9)
        };
        agent.write_all(&bytes(&edge)).await.unwrap();
        assert!(pump(&mut ch, &mut server).await, "{field}");
        assert_eq!(seen(&mut client).await, Some(2));
        agent.write_all(&bad).await.unwrap();
        let want = Err(ChannelError::Video(field));
        assert_eq!(
            ch.attach(&mut server, &mut Liveness::quiet()).await,
            want,
            "{field}"
        );
        assert_eq!(read_msg(&mut agent).await.0, SHUTDOWN);
    }
}

#[tokio::test(start_paused = true)]
async fn frame_seq_is_checked_on_dropped_frames() {
    // A frame waiting for its keyframe, then one outside an open epoch (a bad monitor
    // there is dropped, not checked): each still counts.
    let (mut ch, mut agent, mut server, mut client) = open().await;
    agent.write_all(&bytes(&vf(5, 0, false))).await.unwrap();
    assert!(pump(&mut ch, &mut server).await);
    ch.pause().await;
    agent.write_all(&bytes(&vf(6, 9, true))).await.unwrap();
    assert!(pump(&mut ch, &mut server).await);
    assert_eq!(seen(&mut client).await, None);
    agent.write_all(&bytes(&vf(6, 0, true))).await.unwrap();
    let want = Err(ChannelError::Video("frame_seq"));
    assert_eq!(ch.attach(&mut server, &mut Liveness::quiet()).await, want);
}

#[tokio::test(start_paused = true)]
async fn each_monitor_waits_for_its_first_keyframe_of_the_epoch() {
    let (mut ch, mut agent, mut server, mut client) = open().await;
    // (frame, whether the client gets it), one at a time so no slot is ever full.
    let steps = [
        (vf(1, 0, false), false),
        (vf(2, 0, true), true),
        (vf(3, 0, false), true),
        (vf(4, 1, false), false), // monitor 1 has had no keyframe yet
        (vf(5, 1, true), true),
    ];
    for (f, sent) in &steps {
        agent.write_all(&bytes(f)).await.unwrap();
        assert!(pump(&mut ch, &mut server).await);
        assert_eq!(seen(&mut client).await, sent.then_some(f.frame_seq));
    }
    // A new epoch: both monitors wait again.
    ch.start(Codec::Vp9, 1, 1).await;
    agent.write_all(&started(2)).await.unwrap();
    for (f, sent) in [(vf(6, 0, false), false), (vf(7, 1, false), false)]
        .into_iter()
        .chain([(vf(8, 0, true), true), (vf(9, 0, false), true)])
    {
        agent.write_all(&bytes(&f)).await.unwrap();
        assert!(pump(&mut ch, &mut server).await);
        assert_eq!(seen(&mut client).await, sent.then_some(f.frame_seq));
    }
}

#[tokio::test(start_paused = true)]
async fn a_client_request_is_converted_coalesced_and_ended() {
    let (mut ch, mut agent, mut server, client) = open().await;
    let req = |monitor: u64| {
        let body = ClientRequest {
            monitor_id: monitor,
        }
        .encode();
        client
            .send(encode_message(
                message_type::KEYFRAME_REQUEST,
                0,
                true,
                &body,
            ))
            .unwrap();
    };
    let local_req = |id: u16| (LOCAL_KEYFRAME_REQUEST, id.to_le_bytes().to_vec());
    // Converted once; the repeat is coalesced and a monitor not in the layout dropped.
    req(0);
    req(0);
    req(9);
    assert!(pump(&mut ch, &mut server).await);
    assert_eq!(read_msg(&mut agent).await, local_req(0));
    assert!(agent_idle(&mut agent).await);
    // A keyframe for that monitor ends it, so the next request goes out.
    agent.write_all(&bytes(&vf(1, 0, true))).await.unwrap();
    assert!(pump(&mut ch, &mut server).await);
    req(0);
    req(1);
    assert!(pump(&mut ch, &mut server).await);
    assert_eq!(read_msg(&mut agent).await, local_req(0));
    assert_eq!(read_msg(&mut agent).await, local_req(1));
    assert!(agent_idle(&mut agent).await);
    // The next `start` ends every outstanding request.
    ch.start(Codec::Vp9, 1, 1).await;
    assert_eq!(read_msg(&mut agent).await.0, START);
    req(1);
    assert!(pump(&mut ch, &mut server).await);
    assert_eq!(read_msg(&mut agent).await, local_req(1));
}

/// An agent `video_frame` with `n` payload bytes.
fn big(seq: u64, id: u16, key: bool, n: usize) -> Vec<u8> {
    let payload = vec![0; n];
    bytes(&VideoFrame {
        payload: &payload,
        ..vf(seq, id, key)
    })
}

/// What the agent gets until nothing more is in flight to it.
async fn agent_msgs(agent: &mut DuplexStream) -> Vec<(u16, Vec<u8>)> {
    let mut v = Vec::new();
    while let Ok(m) = timeout(Duration::from_millis(20), read_msg(agent)).await {
        v.push(m);
    }
    v
}

/// Attached while the client reads everything it is sent, so every slot empties.
async fn client_reads(ch: &mut AgentChannel, server: &mut Ws, client: &mut Ws) {
    let mut l = Liveness::quiet();
    let attach = timeout(Duration::from_millis(300), ch.attach(server, &mut l));
    let read = async {
        while timeout(Duration::from_millis(30), client.recv())
            .await
            .is_ok()
        {}
    };
    let _ = tokio::join!(attach, read);
}

fn req(id: u16) -> (u16, Vec<u8>) {
    (LOCAL_KEYFRAME_REQUEST, id.to_le_bytes().to_vec())
}

fn bp(full: bool) -> (u16, Vec<u8>) {
    (BACKPRESSURE, vec![u8::from(full)])
}

/// Writes `frames` one at a time, each relayed before the next (so the transport's writer
/// has taken a frame before the next arrives).
async fn feed(ch: &mut AgentChannel, agent: &mut DuplexStream, server: &mut Ws, f: &[Vec<u8>]) {
    for m in f {
        // Written while attached: a big frame is larger than the socket's buffer.
        let (w, relaying) = tokio::join!(agent.write_all(m), pump(ch, server));
        w.unwrap();
        assert!(relaying);
    }
}

#[tokio::test(start_paused = true)]
async fn a_non_keyframe_finding_its_slot_full_requests_at_once() {
    let (mut ch, mut agent, mut server, mut client) = open().await;
    // Frame 1 stalls the socket and is in flight, 2 takes the slot and 3 replaces it.
    feed(
        &mut ch,
        &mut agent,
        &mut server,
        &[big(1, 0, true, 1 << 18)],
    )
    .await;
    feed(
        &mut ch,
        &mut agent,
        &mut server,
        &[big(2, 0, true, 8), big(3, 0, true, 8)],
    )
    .await;
    assert_eq!(agent_msgs(&mut agent).await, []); // `Replaced` is no overflow
    feed(&mut ch, &mut agent, &mut server, &[big(4, 0, false, 8)]).await;
    let got = agent_msgs(&mut agent).await;
    assert_eq!(got.len(), 2);
    assert!(got.contains(&req(0)) && got.contains(&bp(true)), "{got:?}");
    // The rest of the dropped run sends nothing: the request is outstanding.
    feed(
        &mut ch,
        &mut agent,
        &mut server,
        &[big(5, 0, false, 8), big(6, 0, false, 8)],
    )
    .await;
    assert_eq!(agent_msgs(&mut agent).await, []);
    client_reads(&mut ch, &mut server, &mut client).await;
    assert_eq!(agent_msgs(&mut agent).await, [bp(false)]);
}

async fn over_the_cap(key: bool) -> Vec<(u16, Vec<u8>)> {
    let (mut ch, mut agent, mut server, mut client) = open().await;
    let fill = jdv_transport::slots::VIDEO_CAP - 10 - (big(0, 0, true, 0).len() - HEADER_LEN);
    feed(
        &mut ch,
        &mut agent,
        &mut server,
        &[big(1, 0, true, 1 << 18)],
    )
    .await;
    feed(&mut ch, &mut agent, &mut server, &[big(2, 1, true, fill)]).await;
    feed(&mut ch, &mut agent, &mut server, &[big(3, 0, key, 64)]).await;
    let mut got = agent_msgs(&mut agent).await;
    // Later drops of the run send nothing more.
    feed(
        &mut ch,
        &mut agent,
        &mut server,
        &[big(4, 0, false, 64), big(5, 0, false, 64)],
    )
    .await;
    assert_eq!(agent_msgs(&mut agent).await, []);
    client_reads(&mut ch, &mut server, &mut client).await;
    got.extend(agent_msgs(&mut agent).await);
    got
}

#[tokio::test(start_paused = true)]
async fn a_non_keyframe_over_the_cap_requests_at_once() {
    let got = over_the_cap(false).await;
    assert_eq!(got.len(), 3, "{got:?}");
    assert!(
        got[..2].contains(&req(0)) && got[..2].contains(&bp(true)),
        "{got:?}"
    );
    assert_eq!(got[2], bp(false));
}

#[tokio::test(start_paused = true)]
async fn a_keyframe_over_the_cap_waits_for_drained() {
    // `backpressure` full, then, only when every slot is empty, drained and the request.
    assert_eq!(over_the_cap(true).await, [bp(true), bp(false), req(0)]);
}

/// A keyframe that arrives while its monitor isn't in
/// the client's layout yet ends the outstanding request (§2), the deferred one too, or the
/// barrier's request and the drained's make two outstanding for one monitor (§3, 0x7F04).
#[tokio::test(start_paused = true)]
async fn a_keyframe_outside_the_written_layout_ends_a_deferred_request() {
    let (_ch, _agent, server, _client) = open().await;
    let mon = |id, w| ReportedMonitor {
        id,
        w,
        h: 1080,
        scale: 1.0,
        x: 0,
        y: 0,
    };
    let old = [mon(0, 1920), mon(1, 1920)];
    let new = [mon(0, 1920), mon(1, 1280)];
    let body = |seq, id, n: usize| {
        let f = VideoFrame {
            frame_seq: seq,
            monitor_id: id,
            payload: &vec![0; n],
            ..vf(seq, id, true)
        };
        f.encode().unwrap()
    };
    let empty = body(0, 0, 0).len();
    let mut v = Video::default();
    v.start(Codec::Vp9);
    // A big frame stalls the socket's writer; monitor 0's fills the cap; monitor 1's can't fit.
    let fill = jdv_transport::slots::VIDEO_CAP - 10 - empty;
    for (b, want) in [
        (body(1, 1, 1 << 18), SendVideo::Sent),
        (body(2, 0, fill), SendVideo::Sent),
    ] {
        let r = v.on_frame(&b, true, &old, &old, &server);
        assert_eq!(r, Ok(Some(want)));
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let r = v.on_frame(&body(3, 1, 64), true, &old, &old, &server);
    assert_eq!(r, Ok(Some(SendVideo::Full)));
    // The dropped keyframe's request is deferred, which counts as outstanding.
    assert!(v.request_keyframe(1).is_none());
    // Its monitor changed and a keyframe arrives before the layout is written.
    let r = v.on_frame(&body(4, 1, 64), true, &new, &old, &server);
    assert_eq!(r, Ok(None));
    assert!(v.request_keyframe(1).is_some()); // the barrier's
    assert!(v.on_drained().is_empty(), "a second request for monitor 1");
}

/// `last` is the last frame's seq and monitor, dropped or not, so the relay needn't
/// decode it again; a frame refused for its monitor leaves it as it was.
#[tokio::test]
async fn last_is_the_last_frames_seq_and_monitor() {
    let (_ch, _agent, server, _client) = open().await;
    let mon = |id| ReportedMonitor {
        id,
        w: 1920,
        h: 1080,
        scale: 1.0,
        x: 0,
        y: 0,
    };
    let ms = [mon(0), mon(1)];
    let mut v = Video::default();
    v.start(Codec::Vp9);
    let mut frame = |f: VideoFrame| v.on_frame(&f.encode().unwrap(), true, &ms, &ms, &server);
    assert_eq!(frame(vf(1, 1, true)), Ok(Some(SendVideo::Sent)));
    assert_eq!(frame(vf(2, 0, false)), Ok(None)); // before monitor 0's keyframe
    assert_eq!(v.last(), Some((2, 0)));
    let r = v.on_frame(&vf(3, 9, true).encode().unwrap(), true, &ms, &ms, &server);
    assert_eq!(r, Err(ChannelError::Video("monitor_id")));
    assert_eq!(v.last(), Some((2, 0)));
}

/// An empty region fits at the monitor's bottom right corner, and not a pixel past either edge.
#[tokio::test]
async fn an_empty_region_fits_at_the_edge_and_not_a_pixel_past_it() {
    let (_ch, _agent, server, _client) = open().await;
    let ms = [ReportedMonitor {
        id: 0,
        w: 1920,
        h: 1080,
        scale: 1.0,
        x: 0,
        y: 0,
    }];
    let mut v = Video::default();
    v.start(Codec::Vp9);
    let frame = |seq, x, y| {
        let regions = vec![Region { x, y, w: 0, h: 0 }];
        VideoFrame {
            regions,
            ..vf(seq, 0, true)
        }
        .encode()
        .unwrap()
    };
    let r = v.on_frame(&frame(1, 1920, 1080), true, &ms, &ms, &server);
    assert_eq!(r, Ok(Some(SendVideo::Sent)));
    for (seq, x, y) in [(2, 1921, 0), (3, 0, 1081)] {
        let r = v.on_frame(&frame(seq, x, y), true, &ms, &ms, &server);
        assert_eq!(r, Err(ChannelError::Video("region")));
    }
}
