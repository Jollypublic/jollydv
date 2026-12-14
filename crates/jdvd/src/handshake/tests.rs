use super::*;
use crate::sign_in::lock;
use futures_util::{SinkExt, StreamExt};
use jdv_proto::control::AudioCodec;
use jdv_proto::control::ClockSync;
use jdv_proto::header::{HEADER_LEN, Header};
use jdv_proto::registry::Direction;
use jdv_proto::testing::message;
use jdv_transport::ServerConnection;
use jdv_transport::ws::WsTransport;
use sha2::{Digest, Sha256};
use std::time::Duration;
use tokio::io::{DuplexStream, duplex};
use tokio::sync::watch::Receiver;
use tokio::task::JoinHandle;
use tokio::time::Instant;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::protocol::Role as WsRole;

type Client = WebSocketStream<DuplexStream>;
type Outcome = Option<(WsTransport<DuplexStream>, Negotiated)>;

fn msg(message_type: u16, body: &[u8]) -> Message {
    Message::Binary(message(message_type, body).into())
}

/// A message with the header as given, for the types and channels the registry doesn't hold.
fn msg_on(channel: u8, message_type: u16, flags: u8, body: &[u8]) -> Message {
    Message::Binary(encode_message(channel, message_type, flags, body).into())
}

fn hello(codecs: &[Codec]) -> Message {
    hello_audio(codecs, &[])
}

fn hello_audio(codecs: &[Codec], audio: &[AudioCodec]) -> Message {
    let body = Hello {
        protocol_version: 2,
        codecs: codecs.to_vec(),
        max_resolution: [1920, 1080],
        transport: vec!["websocket-binary-frames".into()],
        extensions: BTreeMap::new(),
        audio: audio.to_vec(),
    }
    .encode();
    let m = msg(message_type::HELLO, &body);
    assert!(
        matches!(&m, Message::Binary(b) if b.len() > 64),
        "must need auth_done"
    );
    m
}

/// A `Capability` from a unique temporary file and, for H.264, that file's own SHA-256; with VP9 on every
/// platform (`without_vp9` gives a Windows host's).
fn cap(h264: bool) -> Capability {
    static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!("jdvd-hs-{}-{n}", std::process::id()));
    std::fs::write(&p, b"fake openh264").unwrap();
    let sha = Sha256::digest(if h264 {
        &b"fake openh264"[..]
    } else {
        b"other"
    });
    let c = Capability::detect(&p, &format!("{sha:x}")).with_vp9();
    std::fs::remove_file(&p).unwrap();
    c
}

/// `run` on a fresh connection; the client has sent `auth` and read `auth_ok`.
async fn start(cap: Capability) -> (JoinHandle<Outcome>, Client) {
    let (h, c, _) = start_on(cap).await;
    (h, c)
}

/// Revokes the connection's token in the store, as another connection's `bye sign_out` does.
type Revoke = Box<dyn FnOnce()>;

/// `start`, and what revokes its token.
async fn start_on(cap: Capability) -> (JoinHandle<Outcome>, Client, Revoke) {
    let tokens = Arc::new(Mutex::new(Tokens::default()));
    let (h, client, tok) = start_in(cap, tokens.clone()).await;
    (h, client, Box::new(move || lock(&tokens).revoke(&tok)))
}

/// `start` on the token store `tokens`, and the token it issued there.
async fn start_in(
    cap: Capability,
    tokens: Arc<Mutex<Tokens>>,
) -> (JoinHandle<Outcome>, Client, [u8; 32]) {
    start_clip(cap, tokens, true).await
}

/// `start_in` with jdvd's `--clipboard` switch `clip`.
async fn start_clip(
    cap: Capability,
    tokens: Arc<Mutex<Tokens>>,
    clip: bool,
) -> (JoinHandle<Outcome>, Client, [u8; 32]) {
    let (a, b) = duplex(1 << 16);
    let ws = WsTransport::from_raw(a, WsRole::Server, Direction::ServerToClient, None).await;
    let mut client = WebSocketStream::from_raw_socket(b, WsRole::Client, None).await;
    let tok = lock(&tokens).issue("alice", 1000, std::time::Instant::now());
    let tok = tok.unwrap();
    client.send(msg(message_type::AUTH, &tok)).await.unwrap();
    let (tx, _rx) = oneshot::channel();
    let peer = IpAddr::from([192, 0, 2, 1]);
    let h =
        tokio::spawn(
            async move { run(ws, &tokens, cap, true, clip, tx, Instant::now(), peer).await },
        );
    assert_eq!(
        next_frame(&mut client).await.unwrap().0,
        message_type::AUTH_OK
    );
    (h, client, tok)
}

/// A WebSocket client whose transport says it can't carry channel 7.
struct NoAudio(WsTransport<DuplexStream>);

impl jdv_transport::Transport for NoAudio {
    fn send(&self, msg: Vec<u8>) -> Result<jdv_transport::SendOutcome, TransportError> {
        self.0.send(msg)
    }
    fn recv(
        &mut self,
    ) -> impl Future<Output = Result<Option<jdv_transport::Incoming>, TransportError>> + Send {
        self.0.recv()
    }
}

impl ServerConnection for NoAudio {
    fn send_video(&self, msg: Vec<u8>) -> Result<jdv_transport::slots::SendVideo, TransportError> {
        self.0.send_video(msg)
    }
    fn auth_done(&self) {
        self.0.auth_done();
    }
    fn close(&self, reason: CloseReason) {
        self.0.close(reason);
    }
    fn close_reason(&self) -> Option<CloseReason> {
        self.0.close_reason()
    }
    fn control_queue_state(&self) -> Receiver<jdv_transport::queues::LinkState> {
        self.0.control_queue_state()
    }
    fn slot_events(&self) -> Receiver<jdv_transport::slots::SlotState> {
        self.0.slot_events()
    }
    fn close_events(&self) -> Receiver<Option<CloseReason>> {
        self.0.close_events()
    }
    // `carries_audio` is the trait's default: false.
}

impl crate::liveness::SendStamped for NoAudio {
    fn send_stamped(&self, make: jdv_transport::queues::Make) -> Result<(), TransportError> {
        self.0.send_stamped(make)
    }
}

impl crate::liveness::Client for NoAudio {
    fn transport(&self) -> &'static str {
        "websocket"
    }
}

/// `hello` offering `offered` audio, with the switch `on`, over a transport that `carried` or
/// not: `welcome.audio`, and what `Negotiated` recorded.
async fn audio_case(offered: bool, on: bool, carried: bool) -> (Option<AudioCodec>, bool) {
    let (a, b) = duplex(1 << 16);
    let ws = WsTransport::from_raw(a, WsRole::Server, Direction::ServerToClient, None).await;
    assert!(ws.carries_audio(), "a WebSocket carries audio");
    let mut c = WebSocketStream::from_raw_socket(b, WsRole::Client, None).await;
    let tokens = Arc::new(Mutex::new(Tokens::default()));
    let tok = lock(&tokens).issue("alice", 1000, std::time::Instant::now());
    c.send(msg(message_type::AUTH, &tok.unwrap()))
        .await
        .unwrap();
    let (tx, _rx) = oneshot::channel();
    let peer = IpAddr::from([192, 0, 2, 1]);
    let h = tokio::spawn(async move {
        let t0 = Instant::now();
        if carried {
            let n = run(ws, &tokens, cap(false), on, true, tx, t0, peer).await;
            n.map(|(_, n)| n)
        } else {
            let n = run(NoAudio(ws), &tokens, cap(false), on, true, tx, t0, peer).await;
            n.map(|(_, n)| n)
        }
    });
    assert_eq!(next_frame(&mut c).await.unwrap().0, message_type::AUTH_OK);
    let audio: &[AudioCodec] = if offered { &[AudioCodec::Opus] } else { &[] };
    c.send(hello_audio(&[Codec::Vp9], audio)).await.unwrap();
    let w = welcome(&mut c).await;
    let n = h.await.unwrap().expect("negotiated");
    (w.audio, n.audio)
}

#[tokio::test(start_paused = true)]
async fn offered_on_and_carried_gives_welcome_audio() {
    let got = audio_case(true, true, true).await;
    assert_eq!(got, (Some(AudioCodec::Opus), true));
}

#[tokio::test(start_paused = true)]
async fn each_of_the_three_missing_gives_no_welcome_audio() {
    for (offered, on, carried) in [
        (false, true, true),
        (true, false, true),
        (true, true, false),
    ] {
        let got = audio_case(offered, on, carried).await;
        assert_eq!(
            got,
            (None, false),
            "offered {offered} on {on} carried {carried}"
        );
    }
}

/// Next binary message as (type, body), clocks skipped; `None` once the stream ends.
async fn next_frame(c: &mut Client) -> Option<(u16, Vec<u8>)> {
    loop {
        match c.next().await? {
            Ok(Message::Binary(b)) => {
                let ty = Header::decode(&b).unwrap().message_type;
                if ty != message_type::CLOCK_SYNC {
                    return Some((ty, b[HEADER_LEN..].to_vec()));
                }
            }
            Ok(Message::Close(_)) | Err(_) => return None,
            Ok(_) => {}
        }
    }
}

/// The close frame's code, clocks skipped; panics on any other message or a missing close.
async fn close_code(c: &mut Client) -> u16 {
    loop {
        match c.next().await {
            Some(Ok(Message::Close(Some(f)))) => return f.code.into(),
            Some(Ok(Message::Binary(b)))
                if Header::decode(&b).unwrap().message_type == message_type::CLOCK_SYNC => {}
            other => panic!("expected a close frame, got {other:?}"),
        }
    }
}

/// Sends `m` and checks the client gets `error` `code`, then the close with its close code
/// (1002 for `bad_message`).
async fn refused(cap: Capability, m: Message, code: ErrorCode) {
    let (h, mut c) = start(cap).await;
    c.send(m).await.unwrap();
    let (ty, body) = next_frame(&mut c).await.expect("an error before the close");
    assert_eq!(
        (ty, ErrorMessage::decode(&body).unwrap().code),
        (message_type::ERROR, code)
    );
    let want = match code {
        ErrorCode::BadMessage => CloseReason::BadMessage,
        _ => CloseReason::Normal,
    };
    assert_eq!(close_code(&mut c).await, want.code(), "then the close");
    assert!(h.await.unwrap().is_none());
}

async fn welcome(c: &mut Client) -> Welcome {
    let (ty, body) = next_frame(c).await.unwrap();
    assert_eq!(ty, message_type::WELCOME);
    Welcome::decode(&body).unwrap()
}

#[tokio::test(start_paused = true)]
async fn picks_the_clients_first_encodable_codec() {
    for (codecs, want) in [
        (vec![Codec::H264, Codec::Vp9], Codec::H264),
        (vec![Codec::Vp9, Codec::H264], Codec::Vp9),
    ] {
        let (h, mut c) = start(cap(true)).await;
        c.send(hello(&codecs)).await.unwrap();
        assert_eq!(welcome(&mut c).await.default_codec, want);
        let (_ws, n) = h.await.unwrap().unwrap();
        assert_eq!((n.codec, n.user.as_str()), (want, "alice"));
    }
}

#[tokio::test(start_paused = true)]
async fn welcome_carries_codecs_default_and_no_extensions() {
    let (h, mut c) = start(cap(true)).await;
    c.send(hello(&[Codec::Vp8, Codec::Vp9, Codec::H264]))
        .await
        .unwrap();
    let w = welcome(&mut c).await;
    assert_eq!((w.protocol_version, w.default_codec), (2, Codec::Vp9));
    assert_eq!(w.codecs, [Codec::Vp9, Codec::H264]);
    assert!(w.extensions.is_empty());
    assert_eq!(h.await.unwrap().unwrap().1.codec, Codec::Vp9);
}

#[tokio::test(start_paused = true)]
async fn welcome_has_no_clipboard_key_by_default_and_false_with_the_switch_off() {
    for clip in [true, false] {
        let tokens = Arc::new(Mutex::new(Tokens::default()));
        let (h, mut c, _) = start_clip(cap(true), tokens, clip).await;
        c.send(hello(&[Codec::Vp9])).await.unwrap();
        let w = welcome(&mut c).await;
        assert_eq!(w.clipboard, (!clip).then_some(false));
        assert_eq!((w.protocol_version, w.default_codec), (2, Codec::Vp9));
        assert_eq!(w.codecs, [Codec::Vp9]);
        assert!(w.extensions.is_empty());
        h.await.unwrap().unwrap();
    }
}

#[tokio::test(start_paused = true)]
async fn welcome_lists_each_codec_once() {
    let (h, mut c) = start(cap(true)).await;
    c.send(hello(&[Codec::Vp9, Codec::Vp9, Codec::H264]))
        .await
        .unwrap();
    let w = welcome(&mut c).await;
    assert_eq!(w.codecs, [Codec::Vp9, Codec::H264]);
    assert_eq!(w.default_codec, Codec::Vp9);
    h.await.unwrap().unwrap();
}

#[tokio::test(start_paused = true)]
async fn nothing_encodable_gets_unsupported() {
    refused(cap(true), hello(&[Codec::Vp8]), ErrorCode::Unsupported).await;
    refused(cap(false), hello(&[Codec::H264]), ErrorCode::Unsupported).await;
    let no_vp9 = cap(true).without_vp9();
    refused(no_vp9, hello(&[Codec::Vp9]), ErrorCode::Unsupported).await;
}

/// A `hello` of another version is refused before its codecs are read: `unsupported` with `detail`
/// `protocol_version`, then the close. One of this version is welcomed.
#[tokio::test(start_paused = true)]
async fn another_protocol_version_gets_unsupported_with_its_detail() {
    for protocol_version in [1, 3] {
        let body = Hello {
            protocol_version,
            codecs: vec![Codec::Vp9],
            max_resolution: [1920, 1080],
            transport: vec!["websocket-binary-frames".into()],
            extensions: BTreeMap::new(),
            audio: vec![],
        };
        let (h, mut c) = start(cap(true)).await;
        c.send(msg(message_type::HELLO, &body.encode()))
            .await
            .unwrap();
        let (ty, body) = next_frame(&mut c).await.expect("an error before the close");
        let e = ErrorMessage::decode(&body).unwrap();
        let want = (ErrorCode::Unsupported, Some("protocol_version"));
        assert_eq!(
            (ty, (e.code, e.detail.as_deref())),
            (message_type::ERROR, want)
        );
        assert_eq!(close_code(&mut c).await, CloseReason::Normal.code());
        assert!(h.await.unwrap().is_none());
    }
    let (h, mut c) = start(cap(true)).await;
    c.send(hello(&[Codec::Vp9])).await.unwrap();
    assert_eq!(welcome(&mut c).await.protocol_version, PROTOCOL_VERSION);
    h.await.unwrap().unwrap();
}

/// A host without VP9 (a Windows host) skips a client's first choice of VP9 for its next one.
#[tokio::test(start_paused = true)]
async fn a_host_without_vp9_picks_the_clients_next_codec() {
    let (h, mut c) = start(cap(true).without_vp9()).await;
    c.send(hello(&[Codec::Vp9, Codec::H264])).await.unwrap();
    let w = welcome(&mut c).await;
    assert_eq!(w.codecs, [Codec::H264]);
    assert_eq!(w.default_codec, Codec::H264);
    assert_eq!(h.await.unwrap().unwrap().1.codec, Codec::H264);
}

#[tokio::test(start_paused = true)]
async fn session_select_and_wrong_typed_hello_get_bad_message() {
    // A complete `hello` whose only fault is `protocol_version` as a text string: `2` becomes `"x"`.
    let good = Hello {
        protocol_version: 2,
        codecs: vec![Codec::Vp9],
        max_resolution: [1920, 1080],
        transport: vec!["websocket-binary-frames".into()],
        extensions: BTreeMap::new(),
        audio: vec![],
    }
    .encode();
    let (from, to) = (
        &b"\x70protocol_version\x02"[..],
        &b"\x70protocol_version\x61x"[..],
    );
    let at = good.windows(from.len()).position(|w| w == from).unwrap();
    let typed = [&good[..at], to, &good[at + from.len()..]].concat();
    assert!(Hello::decode(&good).is_ok() && Hello::decode(&typed).is_err());
    assert!(typed.len() > 64, "must need auth_done");
    // {"protocol_version": "x", "pad": <80 bytes>}: a wrong-typed key, and over 64 bytes.
    let wrong = [
        &b"\xa2\x70protocol_version\x61x\x63pad\x78\x50"[..],
        &[b'a'; 80],
    ]
    .concat();
    let select = b"\xa1\x64role\x65owner"; // session_select {"role": "owner"}
    for (ty, body) in [
        (message_type::SESSION_SELECT, &select[..]),
        (message_type::HELLO, &typed[..]),
        (message_type::HELLO, &wrong[..]),
    ] {
        let m = msg(ty, body);
        refused(cap(true), m, ErrorCode::BadMessage).await;
    }
}

#[tokio::test(start_paused = true)]
async fn registry_failures_get_bad_message_then_close() {
    // 0x7F00/0x7FFF: local; 0x0002: auth_ok is server to client; 0x0300: channel 3's on 0.
    for ty in [0x7F00u16, 0x7FFF, 0x0002, 0x0300] {
        refused(
            cap(true),
            msg_on(channel::CONTROL, ty, 0, &[0; 80]),
            ErrorCode::BadMessage,
        )
        .await;
    }
}

#[tokio::test(start_paused = true)]
async fn unknown_channel_zero_type_is_skipped() {
    let (h, mut c) = start(cap(true)).await;
    c.send(msg_on(channel::CONTROL, 0x00F0, 0, &[0; 80]))
        .await
        .unwrap();
    c.send(hello(&[Codec::Vp9])).await.unwrap();
    assert_eq!(welcome(&mut c).await.default_codec, Codec::Vp9);
    h.await.unwrap().unwrap();
}

/// Sends `m` `n` times, all within one window, then checks for `error bad_message` and a close.
async fn closed_after(m: Message, n: usize) {
    let (h, mut c) = start(cap(true)).await;
    for _ in 0..n {
        c.send(m.clone()).await.unwrap();
    }
    let (ty, body) = next_frame(&mut c).await.expect("an error before the close");
    let code = ErrorMessage::decode(&body).unwrap().code;
    assert_eq!((ty, code), (message_type::ERROR, ErrorCode::BadMessage));
    assert!(next_frame(&mut c).await.is_none(), "then the close");
    assert!(h.await.unwrap().is_none());
}

/// Sends `m` `n` times, then `hello`, and checks the handshake still completes.
async fn welcomed_after(m: Message, n: usize) {
    let (h, mut c) = start(cap(true)).await;
    for _ in 0..n {
        c.send(m.clone()).await.unwrap();
    }
    c.send(hello(&[Codec::Vp9])).await.unwrap();
    assert_eq!(welcome(&mut c).await.default_codec, Codec::Vp9);
    h.await.unwrap().unwrap();
}

/// A decodable `clock_sync` echoing no probe sent: ignored, but a control message.
fn stray_clock() -> Message {
    let ck = ClockSync {
        seq: 1 << 40,
        t1_us: 0,
        t2_us: Some(1),
        t3_us: Some(2),
    };
    msg(message_type::CLOCK_SYNC, &ck.encode())
}

#[tokio::test(start_paused = true)]
async fn control_cap_before_hello() {
    // `stats` before `hello` is refused at the first one, so the cap is exercised with clocks.
    welcomed_after(stray_clock(), 199).await; // 199 clocks and hello: 200 in the window
    closed_after(stray_clock(), 201).await;
    closed_after(msg(message_type::STATS, b"\xa0"), 1).await;
}

#[tokio::test(start_paused = true)]
async fn skipped_cap_on_channel_three_before_hello() {
    let unknown = msg_on(channel::INPUT, 0x03F0, 0, &[0; 8]);
    welcomed_after(unknown.clone(), 100).await;
    closed_after(unknown, 101).await;
}

#[tokio::test(start_paused = true)]
async fn unknown_type_on_channel_four_is_skipped() {
    welcomed_after(msg_on(channel::CLIPBOARD, 0x04F0, 0, &[0; 80]), 1).await;
}

#[tokio::test(start_paused = true)]
async fn answered_clocks_keep_the_connection_past_ten_seconds() {
    let (h, mut c) = start(cap(true)).await;
    let t0 = Instant::now();
    while t0.elapsed() < Duration::from_secs(15) {
        let Some(Ok(Message::Binary(b))) = c.next().await else {
            panic!("connection ended");
        };
        let mut ck = ClockSync::decode(&b[HEADER_LEN..]).unwrap();
        (ck.t2_us, ck.t3_us) = (Some(1), Some(2));
        c.send(msg(message_type::CLOCK_SYNC, &ck.encode()))
            .await
            .unwrap();
    }
    c.send(hello(&[Codec::Vp9])).await.unwrap();
    welcome(&mut c).await;
    h.await.unwrap().unwrap();
}

#[tokio::test(start_paused = true)]
async fn ten_seconds_unanswered_closes() {
    let (h, _c) = start(cap(true)).await;
    let t0 = Instant::now();
    assert!(h.await.unwrap().is_none());
    assert_eq!(t0.elapsed(), Duration::from_secs(10));
}

/// A connection left after `auth_ok` closes when its token dies.
#[tokio::test(start_paused = true)]
async fn a_revoke_after_auth_ok_gets_bye_expired_then_close() {
    let (h, mut c, revoke) = start_on(cap(true)).await;
    revoke();
    let (ty, body) = next_frame(&mut c).await.expect("a bye before the close");
    let reason = jdv_proto::control::Bye::decode(&body).unwrap().reason;
    assert_eq!((ty, reason.as_str()), (message_type::BYE, "expired"));
    assert_eq!(close_code(&mut c).await, CloseReason::Normal.code());
    assert!(h.await.unwrap().is_none());
}

fn bye(reason: &str) -> Message {
    let body = jdv_proto::control::Bye {
        reason: reason.into(),
    };
    msg(message_type::BYE, &body.encode())
}

/// `bye sign_out` after `auth_ok` revokes the token and closes, with
/// no reply; any other `bye`, or one that doesn't decode, is `bad_message`.
#[tokio::test(start_paused = true)]
async fn bye_logout_after_auth_ok_revokes_and_closes_without_a_reply() {
    let tokens = Arc::new(Mutex::new(Tokens::default()));
    let (h, mut c, tok) = start_in(cap(true), tokens.clone()).await;
    c.send(bye("sign_out")).await.unwrap();
    // `close_code` panics on anything but a clock or the close: no `error`, no `bye`.
    assert_eq!(close_code(&mut c).await, CloseReason::Normal.code());
    assert!(h.await.unwrap().is_none());
    let open = lock(&tokens).open(&tok, std::time::Instant::now());
    assert!(matches!(open, crate::tokens::Open::Unknown), "revoked");
    refused(cap(true), bye("x"), ErrorCode::BadMessage).await;
    let undecodable = msg(message_type::BYE, b"\xa0");
    refused(cap(true), undecodable, ErrorCode::BadMessage).await;
}

#[tokio::test(start_paused = true)]
async fn malformed_clock_reply_gets_bad_message() {
    let m = msg(message_type::CLOCK_SYNC, &[0xa0]);
    refused(cap(true), m, ErrorCode::BadMessage).await;
}

#[tokio::test]
async fn refuse_takes_any_client() {
    let (a, b) = duplex(1 << 16);
    let mut ws = WsTransport::from_raw(a, WsRole::Server, Direction::ServerToClient, None).await;
    ws.auth_done();
    let mut c = WebSocketStream::from_raw_socket(b, WsRole::Client, None).await;
    let count = Arc::new(crate::sent_message_count::SentMessageCount::default());
    let counted = crate::sent_message_count::Counted::new(&mut ws, count.clone());
    refuse(&counted, ErrorCode::BadMessage, CloseReason::BadMessage);
    let (ty, body) = next_frame(&mut c).await.expect("an error before the close");
    let code = ErrorMessage::decode(&body).unwrap().code;
    assert_eq!((ty, code), (message_type::ERROR, ErrorCode::BadMessage));
    assert_eq!(close_code(&mut c).await, CloseReason::BadMessage.code());
    let l = count.take("s", 1.0).unwrap();
    assert!(l.contains(" other=1/"), "{l}");
}

/// `auth`, `hello` and `welcome` through a `Counted` wrapper: the `Negotiated` of
/// `picks_the_clients_first_encodable_codec`, and `auth_ok` and `welcome` counted.
#[tokio::test(start_paused = true)]
async fn run_takes_any_client() {
    let (a, b) = duplex(1 << 16);
    let mut ws = WsTransport::from_raw(a, WsRole::Server, Direction::ServerToClient, None).await;
    let mut c = WebSocketStream::from_raw_socket(b, WsRole::Client, None).await;
    let tokens = Arc::new(Mutex::new(Tokens::default()));
    let tok = lock(&tokens).issue("alice", 1000, std::time::Instant::now());
    let tok = tok.unwrap();
    let count = Arc::new(crate::sent_message_count::SentMessageCount::default());
    let counted = crate::sent_message_count::Counted::new(&mut ws, count.clone());
    let (tx, _rx) = oneshot::channel();
    let peer = IpAddr::from([192, 0, 2, 1]);
    let client = async {
        c.send(msg(message_type::AUTH, &tok)).await.unwrap();
        assert_eq!(next_frame(&mut c).await.unwrap().0, message_type::AUTH_OK);
        c.send(hello(&[Codec::H264, Codec::Vp9])).await.unwrap();
        welcome(&mut c).await.default_codec
    };
    let server = run(
        counted,
        &tokens,
        cap(true),
        true,
        true,
        tx,
        Instant::now(),
        peer,
    );
    let (out, codec) = tokio::join!(server, client);
    let (_counted, n) = out.unwrap();
    assert_eq!(codec, Codec::H264);
    assert_eq!((n.codec, n.user.as_str(), n.peer), (codec, "alice", peer));
    let l = count.take("s", 1.0).unwrap();
    assert!(l.contains(" other=2/"), "auth_ok and welcome: {l}");
}
