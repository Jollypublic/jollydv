//! `hello`/`welcome` (spec/protocol.md §3 step 3): after `auth_ok` the client has to send
//! `hello`; jdvd picks a codec and answers `welcome`. The `clock` probes of `liveness` run from
//! `auth_ok`, so they are polled here beside `recv`.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

use jdv_proto::control::{AudioCodec, Bye, Codec, Control, Error, ErrorCode, Hello, Welcome};
use jdv_proto::frame::FrameError;
use jdv_transport::TransportError;
use jdv_transport::ws::CloseReason;
use tokio::sync::oneshot;

use crate::auth::{Authed, TYPE_ERROR, authenticate, frame};
use crate::capability::Capability;
use crate::liveness::{Answer, Client, Origin, TYPE_CLOCK};
use crate::tokens::Tokens;

const TYPE_HELLO: u16 = 0x0003;
const TYPE_WELCOME: u16 = 0x0004;
const TYPE_BYE: u16 = 0x000F;

/// What the session layer gets once `hello`/`welcome` is done.
pub struct Negotiated {
    pub user: String,
    /// The accepted connection's address, canonical (an IPv4-mapped IPv6 address is the IPv4 one).
    pub peer: IpAddr,
    pub codec: Codec,
    /// Whether `welcome` carried `audio`: only then may this connection turn audio on.
    pub audio: bool,
    /// Holds the running probes (`authed.liveness`); dropping it releases the token.
    pub authed: Authed,
}

/// Queues `error` `code` and closes; the close drains the error first.
pub(crate) fn refuse<C: Client>(ws: &C, code: ErrorCode, reason: CloseReason) {
    let _ = ws.send(frame(TYPE_ERROR, &Error { code, detail: None }.encode()));
    ws.close(reason);
}

/// Whether a known channel-0 message is a `bye` that decodes with reason `logout`.
pub(crate) fn is_logout(channel: u8, message_type: u16, body: &[u8]) -> bool {
    (channel, message_type) == (0, TYPE_BYE)
        && Bye::decode(body).is_ok_and(|b| b.reason == "logout")
}

/// `bye logout` before attach: the token is revoked and the connection closed
/// normally, with no reply, as the attach relay does.
pub(crate) fn log_out<C: Client>(ws: &C, authed: &Authed, peer: IpAddr) {
    crate::lifecycle::revoke(authed, peer, "logout");
    ws.close(CloseReason::Normal);
}

/// Runs `hello`/`welcome` on an authenticated `ws`. On any refusal the connection is closed (with
/// `error` where the protocol says so) and `None` returned. `audio` is jdvd's `--audio` switch:
/// `welcome.audio` is `opus` only when it is on, `hello.audio` lists `opus` and `ws` carries
/// channel 7.
pub async fn negotiate<C: Client>(
    mut ws: C,
    mut authed: Authed,
    cap: Capability,
    audio: bool,
    clipboard: bool,
    peer: IpAddr,
) -> Option<(C, Negotiated)> {
    let bad = |ws: &C| refuse(ws, ErrorCode::BadMessage, CloseReason::BadMessage);
    let dead = authed.dead();
    tokio::pin!(dead);
    let hello = loop {
        let m = tokio::select! {
            // A dead token first.
            biased;
            () = &mut dead => {
                crate::lifecycle::expired(&ws);
                return None;
            }
            probe = authed.liveness.next() => {
                // `None`: 10 s unanswered.
                if probe.is_none_or(|seq| ws.send_stamped(authed.liveness.clock(seq)).is_err()) {
                    ws.close(CloseReason::Normal);
                    return None;
                }
                continue;
            }
            m = ws.recv() => m,
        };
        let m = match m {
            Ok(Some(m)) => m,
            Ok(None) => {
                ws.close(CloseReason::Normal);
                return None;
            }
            // The transport leaves these to us, so `error` can go out before the close.
            Err(TransportError::Header(FrameError::LocalType | FrameError::WrongChannelOrDir)) => {
                bad(&ws);
                return None;
            }
            Err(e) => {
                ws.close(CloseReason::for_error(&e));
                return None;
            }
        };
        let h = m.header;
        if !authed.rate.count(h.channel, h.message_type, m.known) {
            bad(&ws);
            return None;
        }
        if !m.known {
            // An unknown type within a known channel is skipped (protocol §1).
        } else if h.channel == 0 && h.message_type == TYPE_CLOCK {
            if authed.liveness.answered(h.message_type, &m.body) == Answer::Malformed {
                bad(&ws);
                return None;
            }
        } else if let (0, TYPE_HELLO, Ok(hello)) =
            (h.channel, h.message_type, Hello::decode(&m.body))
        {
            break hello;
        } else if is_logout(h.channel, h.message_type, &m.body) {
            log_out(&ws, &authed, peer);
            return None;
        } else {
            bad(&ws);
            return None;
        }
    };
    // The client's codecs the host can encode, each once, in the client's order; the first is
    // the pick.
    let mut codecs: Vec<Codec> = Vec::new();
    for c in hello.codecs {
        if cap.can_encode(c) && !codecs.contains(&c) {
            codecs.push(c);
        }
    }
    let Some(&codec) = codecs.first() else {
        refuse(&ws, ErrorCode::Unsupported, CloseReason::Normal);
        return None;
    };
    let offered = hello.audio.contains(&AudioCodec::Opus);
    let audio = (audio && offered && ws.carries_audio()).then_some(AudioCodec::Opus);
    let welcome = Welcome {
        proto: 1,
        codecs,
        default_codec: codec,
        extensions: BTreeMap::new(),
        audio,
        // `--clipboard off`: the page learns it from `welcome`.
        clipboard: (!clipboard).then_some(false),
    };
    if ws.send(frame(TYPE_WELCOME, &welcome.encode())).is_err() {
        ws.close(CloseReason::Normal);
        return None;
    }
    let user = authed.user.clone();
    Some((
        ws,
        Negotiated {
            user,
            peer: peer.to_canonical(),
            codec,
            audio: audio.is_some(),
            authed,
        },
    ))
}

/// `authenticate` then `negotiate`, for the listener.
#[allow(clippy::too_many_arguments)] // both listeners (WebSocket and WebTransport) pass each part as they hold it
pub async fn run<C: Client>(
    mut ws: C,
    tokens: &Arc<Mutex<Tokens>>,
    cap: Capability,
    audio: bool,
    clipboard: bool,
    authenticated_tx: oneshot::Sender<()>,
    origin: impl Into<Origin>,
    peer: IpAddr,
) -> Option<(C, Negotiated)> {
    let authed = authenticate(&mut ws, tokens, authenticated_tx, origin).await?;
    negotiate(ws, authed, cap, audio, clipboard, peer).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::login::lock;
    use futures_util::{SinkExt, StreamExt};
    use jdv_proto::control::AudioCodec;
    use jdv_proto::control::Clock;
    use jdv_proto::frame::{Dir, FLAG_CBOR, HEADER_LEN, Header};
    use jdv_transport::Session;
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

    fn msg(message_type: u16, flags: u8, body: &[u8]) -> Message {
        msg_on(0, message_type, flags, body)
    }

    fn msg_on(channel: u8, message_type: u16, flags: u8, body: &[u8]) -> Message {
        let h = Header {
            channel,
            message_type,
            flags,
            length: body.len() as u32,
        };
        Message::Binary([&h.encode()[..], body].concat().into())
    }

    fn hello(codecs: &[Codec]) -> Message {
        hello_audio(codecs, &[])
    }

    fn hello_audio(codecs: &[Codec], audio: &[AudioCodec]) -> Message {
        let body = Hello {
            proto: 1,
            codecs: codecs.to_vec(),
            max_res: [1920, 1080],
            transport: vec!["websocket-binary-frames".into()],
            extensions: BTreeMap::new(),
            audio: audio.to_vec(),
        }
        .encode();
        let m = msg(TYPE_HELLO, FLAG_CBOR, &body);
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

    /// Revokes the connection's token in the store, as another connection's `bye logout` does.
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
        let ws = WsTransport::from_raw(a, WsRole::Server, Dir::ServerToClient, None).await;
        let mut client = WebSocketStream::from_raw_socket(b, WsRole::Client, None).await;
        let tok = lock(&tokens).issue("alice", 1000, std::time::Instant::now());
        let tok = tok.unwrap();
        client.send(msg(0x0001, 0, &tok)).await.unwrap();
        let (tx, _rx) = oneshot::channel();
        let peer = IpAddr::from([192, 0, 2, 1]);
        let h = tokio::spawn(async move {
            run(ws, &tokens, cap, true, clip, tx, Instant::now(), peer).await
        });
        assert_eq!(next_frame(&mut client).await.unwrap().0, 0x0002);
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
        ) -> impl Future<Output = Result<Option<jdv_transport::Incoming>, TransportError>> + Send
        {
            self.0.recv()
        }
    }

    impl jdv_transport::Session for NoAudio {
        fn send_video(
            &self,
            msg: Vec<u8>,
        ) -> Result<jdv_transport::slots::SendVideo, TransportError> {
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
        let ws = WsTransport::from_raw(a, WsRole::Server, Dir::ServerToClient, None).await;
        assert!(ws.carries_audio(), "a WebSocket carries audio");
        let mut c = WebSocketStream::from_raw_socket(b, WsRole::Client, None).await;
        let tokens = Arc::new(Mutex::new(Tokens::default()));
        let tok = lock(&tokens).issue("alice", 1000, std::time::Instant::now());
        c.send(msg(0x0001, 0, &tok.unwrap())).await.unwrap();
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
        assert_eq!(next_frame(&mut c).await.unwrap().0, 0x0002);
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
                    if ty != TYPE_CLOCK {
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
                    if Header::decode(&b).unwrap().message_type == TYPE_CLOCK => {}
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
        assert_eq!((ty, Error::decode(&body).unwrap().code), (TYPE_ERROR, code));
        let want = match code {
            ErrorCode::BadMessage => CloseReason::BadMessage,
            _ => CloseReason::Normal,
        };
        assert_eq!(close_code(&mut c).await, want.code(), "then the close");
        assert!(h.await.unwrap().is_none());
    }

    async fn welcome(c: &mut Client) -> Welcome {
        let (ty, body) = next_frame(c).await.unwrap();
        assert_eq!(ty, TYPE_WELCOME);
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
        assert_eq!((w.proto, w.default_codec), (1, Codec::Vp9));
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
            assert_eq!((w.proto, w.default_codec), (1, Codec::Vp9));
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
        // A complete `hello` whose only fault is `proto` as a text string: `1` becomes `"x"`.
        let good = Hello {
            proto: 1,
            codecs: vec![Codec::Vp9],
            max_res: [1920, 1080],
            transport: vec!["websocket-binary-frames".into()],
            extensions: BTreeMap::new(),
            audio: vec![],
        }
        .encode();
        let (from, to) = (&b"\x65proto\x01"[..], &b"\x65proto\x61x"[..]);
        let at = good.windows(from.len()).position(|w| w == from).unwrap();
        let typed = [&good[..at], to, &good[at + from.len()..]].concat();
        assert!(Hello::decode(&good).is_ok() && Hello::decode(&typed).is_err());
        assert!(typed.len() > 64, "must need auth_done");
        // {"proto": "x", "pad": <80 bytes>}: a wrong-typed key, and over 64 bytes.
        let wrong = [&b"\xa2\x65proto\x61x\x63pad\x78\x50"[..], &[b'a'; 80]].concat();
        let select = b"\xa1\x64role\x65owner"; // session_select {"role": "owner"}
        for (ty, body) in [
            (0x0005, &select[..]),
            (TYPE_HELLO, &typed[..]),
            (TYPE_HELLO, &wrong[..]),
        ] {
            let m = msg(ty, FLAG_CBOR, body);
            refused(cap(true), m, ErrorCode::BadMessage).await;
        }
    }

    #[tokio::test(start_paused = true)]
    async fn registry_failures_get_bad_message_then_close() {
        // 0x7F00/0x7FFF: local; 0x0002: auth_ok is server to client; 0x0300: channel 3's on 0.
        for ty in [0x7F00u16, 0x7FFF, 0x0002, 0x0300] {
            refused(cap(true), msg(ty, 0, &[0; 80]), ErrorCode::BadMessage).await;
        }
    }

    #[tokio::test(start_paused = true)]
    async fn unknown_channel_zero_type_is_skipped() {
        let (h, mut c) = start(cap(true)).await;
        c.send(msg(0x00F0, 0, &[0; 80])).await.unwrap();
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
        let code = Error::decode(&body).unwrap().code;
        assert_eq!((ty, code), (TYPE_ERROR, ErrorCode::BadMessage));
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

    /// A decodable `clock` echoing no probe sent: ignored, but a control message.
    fn stray_clock() -> Message {
        let ck = Clock {
            seq: 1 << 40,
            t1_us: 0,
            t2_us: Some(1),
            t3_us: Some(2),
        };
        msg(TYPE_CLOCK, FLAG_CBOR, &ck.encode())
    }

    #[tokio::test(start_paused = true)]
    async fn control_cap_before_hello() {
        // `stats` before `hello` is refused at the first one, so the cap is exercised with clocks.
        welcomed_after(stray_clock(), 199).await; // 199 clocks and hello: 200 in the window
        closed_after(stray_clock(), 201).await;
        closed_after(msg(0x0009, FLAG_CBOR, b"\xa0"), 1).await;
    }

    #[tokio::test(start_paused = true)]
    async fn skipped_cap_on_channel_three_before_hello() {
        let unknown = msg_on(3, 0x03F0, 0, &[0; 8]);
        welcomed_after(unknown.clone(), 100).await;
        closed_after(unknown, 101).await;
    }

    #[tokio::test(start_paused = true)]
    async fn unknown_type_on_channel_four_is_skipped() {
        welcomed_after(msg_on(4, 0x04F0, 0, &[0; 80]), 1).await;
    }

    #[tokio::test(start_paused = true)]
    async fn answered_clocks_keep_the_connection_past_ten_seconds() {
        let (h, mut c) = start(cap(true)).await;
        let t0 = Instant::now();
        while t0.elapsed() < Duration::from_secs(15) {
            let Some(Ok(Message::Binary(b))) = c.next().await else {
                panic!("connection ended");
            };
            let mut ck = Clock::decode(&b[HEADER_LEN..]).unwrap();
            (ck.t2_us, ck.t3_us) = (Some(1), Some(2));
            c.send(msg(TYPE_CLOCK, FLAG_CBOR, &ck.encode()))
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
        assert_eq!((ty, reason.as_str()), (0x000F, "expired"));
        assert_eq!(close_code(&mut c).await, CloseReason::Normal.code());
        assert!(h.await.unwrap().is_none());
    }

    fn bye(reason: &str) -> Message {
        let body = jdv_proto::control::Bye {
            reason: reason.into(),
        };
        msg(0x000F, FLAG_CBOR, &body.encode())
    }

    /// `bye logout` after `auth_ok` revokes the token and closes, with
    /// no reply; any other `bye`, or one that doesn't decode, is `bad_message`.
    #[tokio::test(start_paused = true)]
    async fn bye_logout_after_auth_ok_revokes_and_closes_without_a_reply() {
        let tokens = Arc::new(Mutex::new(Tokens::default()));
        let (h, mut c, tok) = start_in(cap(true), tokens.clone()).await;
        c.send(bye("logout")).await.unwrap();
        // `close_code` panics on anything but a clock or the close: no `error`, no `bye`.
        assert_eq!(close_code(&mut c).await, CloseReason::Normal.code());
        assert!(h.await.unwrap().is_none());
        let open = lock(&tokens).open(&tok, std::time::Instant::now());
        assert!(matches!(open, crate::tokens::Open::Unknown), "revoked");
        refused(cap(true), bye("x"), ErrorCode::BadMessage).await;
        let undecodable = msg(0x000F, FLAG_CBOR, b"\xa0");
        refused(cap(true), undecodable, ErrorCode::BadMessage).await;
    }

    #[tokio::test(start_paused = true)]
    async fn malformed_clock_reply_gets_bad_message() {
        let m = msg(TYPE_CLOCK, FLAG_CBOR, &[0xa0]);
        refused(cap(true), m, ErrorCode::BadMessage).await;
    }

    #[tokio::test]
    async fn refuse_takes_any_client() {
        let (a, b) = duplex(1 << 16);
        let mut ws = WsTransport::from_raw(a, WsRole::Server, Dir::ServerToClient, None).await;
        ws.auth_done();
        let mut c = WebSocketStream::from_raw_socket(b, WsRole::Client, None).await;
        let count = Arc::new(crate::tx_count::TxCount::default());
        let counted = crate::tx_count::Counted::new(&mut ws, count.clone());
        refuse(&counted, ErrorCode::BadMessage, CloseReason::BadMessage);
        let (ty, body) = next_frame(&mut c).await.expect("an error before the close");
        let code = Error::decode(&body).unwrap().code;
        assert_eq!((ty, code), (TYPE_ERROR, ErrorCode::BadMessage));
        assert_eq!(close_code(&mut c).await, CloseReason::BadMessage.code());
        let l = count.take("s", 1.0).unwrap();
        assert!(l.contains(" other=1/"), "{l}");
    }

    /// `auth`, `hello` and `welcome` through a `Counted` wrapper: the `Negotiated` of
    /// `picks_the_clients_first_encodable_codec`, and `auth_ok` and `welcome` counted.
    #[tokio::test(start_paused = true)]
    async fn run_takes_any_client() {
        let (a, b) = duplex(1 << 16);
        let mut ws = WsTransport::from_raw(a, WsRole::Server, Dir::ServerToClient, None).await;
        let mut c = WebSocketStream::from_raw_socket(b, WsRole::Client, None).await;
        let tokens = Arc::new(Mutex::new(Tokens::default()));
        let tok = lock(&tokens).issue("alice", 1000, std::time::Instant::now());
        let tok = tok.unwrap();
        let count = Arc::new(crate::tx_count::TxCount::default());
        let counted = crate::tx_count::Counted::new(&mut ws, count.clone());
        let (tx, _rx) = oneshot::channel();
        let peer = IpAddr::from([192, 0, 2, 1]);
        let client = async {
            c.send(msg(0x0001, 0, &tok)).await.unwrap();
            assert_eq!(next_frame(&mut c).await.unwrap().0, 0x0002);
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
}
