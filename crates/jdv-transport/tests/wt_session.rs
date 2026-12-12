//! One conformance suite for both transports: each body is
//! written once, generic over `Session`, and runs against a WebSocket server on a duplex pipe and
//! a WebTransport server on a loopback endpoint. Every body asserts the same outcomes on both.
//! It runs only with the `webtransport` feature.
#![cfg(feature = "webtransport")]

use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use jdv_proto::frame::{Dir, FrameError, HEADER_LEN, Header};
use jdv_proto::media::{Codec, VideoFrame};
use jdv_transport::queues::LinkState;
use jdv_transport::slots::SendVideo;
use jdv_transport::ws::WsTransport;
use jdv_transport::wt::WtTransport;
use jdv_transport::wt_config::server_config;
use jdv_transport::{CloseReason, Session, TransportError};
use tokio::io::{DuplexStream, duplex};
use tokio::time::{sleep, timeout};
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::protocol::Role;
use wtransport::endpoint::endpoint_side::{Client, Server};
use wtransport::{ClientConfig, Connection, Endpoint, Identity, RecvStream, SendStream};

const WAIT: Duration = Duration::from_millis(200);
const LONG: Duration = Duration::from_secs(10);

fn msg(channel: u8, message_type: u16, flags: u8, body: &[u8]) -> Vec<u8> {
    let h = Header {
        channel,
        message_type,
        flags,
        length: body.len() as u32,
    };
    [&h.encode()[..], body].concat()
}

fn video(monitor: u16, keyframe: bool, payload: &[u8]) -> Vec<u8> {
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
    msg(1, 0x0100, 0, &body)
}

fn auth() -> Vec<u8> {
    msg(0, 0x0003, 1, &[0xa0; 32])
}

fn message_type(m: &[u8]) -> u16 {
    Header::decode(m).unwrap().message_type
}

/// The client end of a pair: whole messages in, whole messages out, `None` once it is over.
enum Peer {
    Ws(WebSocketStream<DuplexStream>),
    Wt {
        tx: SendStream,
        rx: RecvStream,
        _keep: (Connection, Endpoint<Server>, Endpoint<Client>),
    },
}

impl Peer {
    async fn write(&mut self, m: Vec<u8>) {
        match self {
            Peer::Ws(p) => p.send(Message::Binary(m.into())).await.unwrap(),
            Peer::Wt { tx, .. } => tx.write_all(&m).await.unwrap(),
        }
    }

    async fn read(&mut self) -> Option<Vec<u8>> {
        match self {
            Peer::Ws(p) => loop {
                match timeout(LONG, p.next()).await.expect("peer read waits") {
                    Some(Ok(Message::Binary(b))) => return Some(b.to_vec()),
                    Some(Ok(Message::Close(_)) | Err(_)) | None => return None,
                    Some(Ok(_)) => {}
                }
            },
            Peer::Wt { rx, .. } => {
                let mut m = vec![0; HEADER_LEN];
                timeout(LONG, rx.read_exact(&mut m))
                    .await
                    .expect("peer read waits")
                    .ok()?;
                let len = Header::decode(&m).unwrap().length as usize;
                m.resize(HEADER_LEN + len, 0);
                let body = &mut m[HEADER_LEN..];
                timeout(LONG, rx.read_exact(body))
                    .await
                    .expect("peer read waits")
                    .ok()?;
                Some(m)
            }
        }
    }
}

/// A server and its client, with the client's `auth` already received (not yet `auth_done`).
struct Rig<S> {
    server: S,
    peer: Peer,
}

trait Build: Session + Send + Sized {
    async fn rig() -> Rig<Self>;
}

async fn start<S: Session + Send>(mut server: S, mut peer: Peer) -> Rig<S> {
    peer.write(auth()).await;
    let got = timeout(LONG, server.recv())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(got.header.message_type, 0x0003);
    Rig { server, peer }
}

impl Build for WsTransport<DuplexStream> {
    async fn rig() -> Rig<Self> {
        let (a, b) = duplex(1 << 16);
        let server = WsTransport::from_raw(a, Role::Server, Dir::ServerToClient, None).await;
        let peer = WebSocketStream::from_raw_socket(b, Role::Client, None).await;
        start(server, Peer::Ws(peer)).await
    }
}

impl Build for WtTransport {
    async fn rig() -> Rig<Self> {
        let loopback = || "127.0.0.1:0".parse().unwrap();
        let id = Identity::self_signed(["localhost", "127.0.0.1"]).unwrap();
        let hash = id.certificate_chain().as_slice()[0].hash();
        let server = Endpoint::server(server_config(loopback(), id)).unwrap();
        let port = server.local_addr().unwrap().port();
        let cfg = ClientConfig::builder()
            .with_bind_address(loopback())
            .with_server_certificate_hashes([hash])
            .build();
        let client = Endpoint::client(cfg).unwrap();
        let accept = async { server.accept().await.await.unwrap().accept().await.unwrap() };
        let connect = async {
            let url = format!("https://127.0.0.1:{port}/wt");
            client.connect(url).await.unwrap()
        };
        let (s, c) = timeout(LONG, async { tokio::join!(accept, connect) })
            .await
            .expect("loopback handshake");
        let (tx, rx) = timeout(LONG, async { c.open_bi().await.unwrap().await })
            .await
            .unwrap()
            .unwrap();
        let mut peer = Peer::Wt {
            tx,
            rx,
            _keep: (c, server, client),
        };
        // The server sees the live stream once the client has written to it.
        peer.write(auth()).await;
        let mut t = timeout(LONG, WtTransport::accept(s, None))
            .await
            .unwrap()
            .unwrap();
        let got = timeout(LONG, t.recv()).await.unwrap().unwrap().unwrap();
        assert_eq!(got.header.message_type, 0x0003);
        Rig { server: t, peer }
    }
}

macro_rules! both {
    ($($name:ident),* $(,)?) => {$(
        mod $name {
            use super::*;
            #[tokio::test]
            async fn websocket() {
                super::$name::<WsTransport<DuplexStream>>().await;
            }
            #[tokio::test]
            async fn webtransport() {
                super::$name::<WtTransport>().await;
            }
        }
    )*};
}

both!(
    video_outcomes_sent_replaced_full,
    drained_and_written_events,
    close_with_a_reason_is_an_event_and_ends_the_peer,
    auth_done_lifts_the_pre_auth_cap,
    oversize_is_too_large,
    reads_pause_while_control_is_full_and_resume_when_it_drains,
    registry_failures_leave_the_connection_open_for_one_reply,
    control_queued_before_close_arrives_before_the_close,
    messages_keep_their_order,
);

async fn video_outcomes_sent_replaced_full<S: Build>() {
    let server = S::rig().await.server;
    let v = |m| server.send_video(m).unwrap();
    assert_eq!(v(video(0, true, b"a")), SendVideo::Sent);
    assert_eq!(v(video(0, true, b"b")), SendVideo::Replaced);
    // a delta finding its monitor's slot full is dropped, and the monitor then wants a key
    assert_eq!(v(video(0, false, b"c")), SendVideo::Full);
    assert!(server.slot_events().borrow().full);
    // the 8 MiB cap holds for `send` too: it is the same path
    let big = vec![0u8; 5 << 20];
    assert_eq!(v(video(1, true, &big)), SendVideo::Sent);
    let out = server.send(video(2, true, &big)).unwrap();
    assert!(out.replaced_unsent);
    // not a video message, or not a parseable one
    assert!(server.send_video(msg(0, 0x0004, 1, b"\xa0")).is_err());
    assert!(server.send(msg(1, 0x0100, 0, b"junk")).is_err());
}

async fn drained_and_written_events<S: Build>() {
    let Rig { server, mut peer } = S::rig().await;
    let mut ev = server.slot_events();
    server.send_video(video(0, true, b"a")).unwrap();
    server.send_video(video(0, false, b"b")).unwrap(); // Full
    server.send(msg(0, 0x0006, 1, b"\xa0")).unwrap(); // layout
    server.send(msg(0, 0x000B, 1, b"\xa0")).unwrap(); // cursor
    let first = peer.read().await.unwrap();
    assert_eq!(message_type(&first), 0x0006, "layout is the barrier");
    let second = peer.read().await.unwrap();
    assert_eq!(second[0], 1, "then the video");
    let third = peer.read().await.unwrap();
    assert_eq!(message_type(&third), 0x000B);
    let wait = ev.wait_for(|s| s.layout_written == 1 && s.drained == 1);
    let s = *timeout(LONG, wait).await.unwrap().unwrap();
    assert!(!s.full);
}

async fn close_with_a_reason_is_an_event_and_ends_the_peer<S: Build>() {
    let Rig { server, mut peer } = S::rig().await;
    let mut conn = server.close_events();
    assert_eq!(server.close_reason(), None);
    server.close(CloseReason::TooLarge);
    server.close(CloseReason::Normal); // the first reason wins
    assert_eq!(server.close_reason(), Some(CloseReason::TooLarge));
    let seen = *timeout(LONG, conn.wait_for(Option::is_some))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(seen, Some(CloseReason::TooLarge));
    assert_eq!(
        server.send(msg(0, 0x0004, 1, b"\xa0")),
        Err(TransportError::Closed)
    );
    assert_eq!(peer.read().await, None);
}

async fn auth_done_lifts_the_pre_auth_cap<S: Build>() {
    let Rig {
        mut server,
        mut peer,
    } = S::rig().await;
    assert_eq!(*server.control_queue_state().borrow(), LinkState::default());
    server.auth_done();
    peer.write(msg(0, 0x0003, 1, &[0xa0; 100])).await;
    let got = timeout(LONG, server.recv())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(got.body.len(), 100);
}

async fn oversize_is_too_large<S: Build>() {
    let Rig {
        mut server,
        mut peer,
    } = S::rig().await;
    server.auth_done();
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
    peer.write(m).await;
    let r = timeout(LONG, server.recv()).await.unwrap();
    assert_eq!(r, Err(TransportError::Header(FrameError::TooLarge)));
    assert_eq!(server.close_reason(), Some(CloseReason::TooLarge));
}

async fn reads_pause_while_control_is_full_and_resume_when_it_drains<S: Build>() {
    let Rig {
        mut server,
        mut peer,
    } = S::rig().await;
    server.auth_done();
    // A frame the peer's windows can't take, which it doesn't read: the writer blocks in it.
    server.send(video(0, true, &vec![0u8; 4 << 20])).unwrap();
    sleep(WAIT).await;
    let link = server.control_queue_state();
    for n in 0.. {
        if link.borrow().paused {
            break;
        }
        assert!(n < 20, "control never filled");
        server.send(msg(0, 0x6FFF, 0, &[0; 8192])).unwrap();
    }
    peer.write(msg(0, 0x6FFF, 0, b"x")).await;
    assert!(timeout(WAIT, server.recv()).await.is_err(), "paused");
    while link.borrow().paused {
        peer.read().await.expect("still open");
    }
    let got = timeout(LONG, server.recv())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(got.body, b"x");
}

async fn registry_failures_leave_the_connection_open_for_one_reply<S: Build>() {
    for (ty, want) in [
        (0x7F00u16, FrameError::LocalType),
        (0x0002, FrameError::WrongChannelOrDir),
        (0x0300, FrameError::WrongChannelOrDir),
    ] {
        let Rig {
            mut server,
            mut peer,
        } = S::rig().await;
        server.auth_done();
        peer.write(msg(0, ty, 0, b"")).await;
        let r = timeout(LONG, server.recv()).await.unwrap();
        assert_eq!(r, Err(TransportError::Header(want)), "type {ty:#06x}");
        assert_eq!(server.close_reason(), None, "still open");
        server.send(msg(0, 0x000E, 1, b"\xa0")).unwrap(); // the one reply
        server.close(CloseReason::BadMessage);
        let reply = peer.read().await.expect("the reply reaches the peer");
        assert_eq!(message_type(&reply), 0x000E, "type {ty:#06x}");
        assert_eq!(peer.read().await, None, "then the close");
    }
}

async fn control_queued_before_close_arrives_before_the_close<S: Build>() {
    let Rig { server, mut peer } = S::rig().await;
    let hi = msg(0, 0x6FFF, 0, b"hi");
    server.send(hi.clone()).unwrap();
    server.close(CloseReason::Normal);
    let more = msg(0, 0x6FFF, 0, &[0; 8192]);
    assert_eq!(server.send(more), Err(TransportError::Closed));
    assert_eq!(peer.read().await, Some(hi));
    assert_eq!(peer.read().await, None);
}

async fn messages_keep_their_order<S: Build>() {
    let Rig { server, mut peer } = S::rig().await;
    for i in 0..1000u32 {
        server.send(msg(0, 0x6FFF, 0, &i.to_le_bytes())).unwrap();
    }
    for i in 0..1000u32 {
        let m = peer.read().await.expect("open");
        assert_eq!(m[HEADER_LEN..], i.to_le_bytes(), "message {i}");
    }
}
