//! One WebTransport connection, from the QUIC handshake to the session: the session
//! request's path and `Origin`, then the `/ws` route's own two calls,
//! `handshake::run` and `sessions::serve`, with the same token store, capability and registry.

use std::net::IpAddr;
use std::sync::Arc;

use jdv_transport::TransportError;
use jdv_transport::queues::Make;
use jdv_transport::wt::WtTransport;
use tokio::sync::oneshot;
use wtransport::endpoint::IncomingSession;

use crate::liveness::{Client, SendStamped};
use crate::server::Shared;
use crate::sessions::{self, Platform};
use crate::{handshake, upgrade};

/// The one path a session is accepted on, with no query.
pub(crate) const PATH: &str = "/wt";

impl SendStamped for WtTransport {
    fn send_stamped(&self, make: Make) -> Result<(), TransportError> {
        WtTransport::send_stamped(self, make)
    }
}

impl Client for WtTransport {
    fn transport(&self) -> &'static str {
        "webtransport"
    }
}

/// The status a session request is refused with, if it is: 404 when `path`, query included,
/// is not exactly [`PATH`]; else 403 when `Origin` is missing or is not `https://<authority>`,
/// the upgrade's rule.
fn refusal(path: &str, authority: &str, origin: Option<&str>) -> Option<u16> {
    if path != PATH {
        Some(404)
    } else if !origin.is_some_and(|o| upgrade::same_origin(authority, o)) {
        Some(403)
    } else {
        None
    }
}

/// The listener's handler: serves one admitted attempt to its end. `auth_ok` is the sender
/// `handshake::run` fires once the client has authenticated.
pub(crate) async fn serve<P: Platform>(
    sh: Arc<Shared<P>>,
    incoming: IncomingSession,
    peer: IpAddr,
    auth_ok: oneshot::Sender<()>,
) {
    let Ok(req) = incoming.await else {
        return;
    };
    match refusal(req.path(), req.authority(), req.origin()) {
        Some(404) => return req.not_found().await,
        Some(_) => return req.forbidden().await,
        None => {}
    }
    let Ok(conn) = req.accept().await else {
        return;
    };
    // Nothing negotiates an extension on WebTransport.
    let Ok(t) = WtTransport::accept(conn, None).await else {
        return;
    };
    let run = handshake::run(
        t,
        &sh.router.tokens,
        sh.cap,
        sh.reg.config().audio,
        sh.reg.config().clipboard,
        auth_ok,
        sh.origin,
        peer,
    );
    if let Some((t, n)) = run.await {
        sessions::serve(t, n, sh.reg.clone()).await;
    }
}

// Its fixture signs in through jdv-platform-linux's PAM seam.
#[cfg(unix)]
#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::sessions::tests::serving::next_answering;
    use crate::{auth::TYPE_ERROR, liveness::TYPE_CLOCK, login::lock, platform::Pam, wt_server};
    use crate::{server::Unsupported, server::tests::TestPam, tokens::MAX_OPEN_PER_USER};
    use data_encoding::BASE64URL_NOPAD;
    use futures_util::SinkExt;
    use jdv_proto::control::{Bye, Control, ErrorCode, ErrorMessage, Hello, Welcome};
    use jdv_proto::frame::{Dir, FLAG_CBOR, HEADER_LEN, Header};
    use jdv_proto::media::Codec;
    use jdv_transport::{ws::WsTransport, wt_config::server_config};
    use std::net::{Ipv4Addr, SocketAddr};
    use std::{future::pending, time::Duration};
    use tokio::time::timeout;
    use tokio_tungstenite::WebSocketStream;
    use tokio_tungstenite::tungstenite::{Message, protocol::Role as WsRole};
    use wtransport::endpoint::{ConnectOptions, endpoint_side};
    use wtransport::{ClientConfig, Connection, Endpoint, Identity, RecvStream, SendStream};

    const LONG: Duration = Duration::from_secs(10);
    const LOOPBACK: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
    pub(crate) const AUTH: u16 = 0x0001;
    const AUTH_OK: u16 = 0x0002;
    const WELCOME: u16 = 0x0004;
    const BYE: u16 = 0x000F;

    pub(crate) fn msg(message_type: u16, flags: u8, body: &[u8]) -> Vec<u8> {
        let length = body.len() as u32;
        let h = Header {
            channel: 0,
            message_type,
            flags,
            length,
        };
        [&h.encode()[..], body].concat()
    }

    /// One client of either kind: whole messages out, and in as (type, body) until the end.
    pub(crate) trait Peer {
        async fn put(&mut self, m: Vec<u8>);
        async fn get(&mut self) -> Option<(u16, Vec<u8>)>;
    }

    /// A WebTransport client and its live stream.
    pub(crate) struct Wt {
        pub(crate) c: Connection,
        pub(crate) tx: SendStream,
        pub(crate) rx: RecvStream,
    }

    impl Peer for Wt {
        async fn put(&mut self, m: Vec<u8>) {
            self.tx.write_all(&m).await.unwrap();
        }

        /// Skips `clock`: no test here runs long enough to need an answer.
        async fn get(&mut self) -> Option<(u16, Vec<u8>)> {
            loop {
                let mut h = [0; HEADER_LEN];
                self.rx.read_exact(&mut h).await.ok()?;
                let h = Header::decode(&h).unwrap();
                let mut body = vec![0; h.length as usize];
                self.rx.read_exact(&mut body).await.ok()?;
                if h.message_type != TYPE_CLOCK {
                    return Some((h.message_type, body));
                }
            }
        }
    }

    type Ws = WebSocketStream<tokio::io::DuplexStream>;

    impl Peer for Ws {
        async fn put(&mut self, m: Vec<u8>) {
            self.send(Message::Binary(m.into())).await.unwrap();
        }

        async fn get(&mut self) -> Option<(u16, Vec<u8>)> {
            next_answering(self).await
        }
    }

    async fn recv(p: &mut impl Peer) -> Option<(u16, Vec<u8>)> {
        timeout(LONG, p.get()).await.expect("a message or the end")
    }

    /// `auth_ok`, then `hello` and its `welcome`, with VP9 (the test capability's only codec).
    pub(crate) async fn welcomed<P: Peer>(mut p: P) -> P {
        assert_eq!(recv(&mut p).await.expect("auth_ok").0, AUTH_OK);
        let hello = Hello {
            proto: 1,
            codecs: vec![Codec::Vp9],
            max_res: [1920, 1080],
            transport: vec!["webtransport".into()],
            extensions: Default::default(),
            audio: vec![],
        };
        p.put(msg(0x0003, FLAG_CBOR, &hello.encode())).await;
        let (ty, body) = recv(&mut p).await.expect("welcome");
        assert_eq!(ty, WELCOME);
        assert_eq!(Welcome::decode(&body).unwrap().default_codec, Codec::Vp9);
        p
    }

    /// A `bye` with `reason`, then the end.
    async fn bye_then_end(p: &mut impl Peer, reason: &str) {
        let (ty, body) = recv(p).await.expect("bye");
        assert_eq!(ty, BYE);
        assert_eq!(Bye::decode(&body).unwrap().reason, reason);
        assert!(recv(p).await.is_none(), "then the close");
    }

    struct Fx {
        sh: Arc<Shared<Unsupported>>,
        port: u16,
        client: Endpoint<endpoint_side::Client>,
    }

    impl Fx {
        /// The listener's loop with this module's handler, the test PAM backend and no agent.
        async fn start(name: &str) -> Fx {
            let dir = std::env::temp_dir().join(format!("jdvd-wt-{name}-{}", std::process::id()));
            let mut sh = Shared::bare(&dir);
            sh.router.pam = Pam::new(Arc::new(TestPam));
            // alice has no passwd entry on the test host.
            sh.router.account_of = |name| Ok((name.to_owned(), 1000));
            let sh = Arc::new(sh);
            let id = Identity::self_signed(["localhost", "127.0.0.1"]).unwrap();
            let hash = id.certificate_chain().as_slice()[0].hash();
            let bind = SocketAddr::new(LOOPBACK, 0);
            let endpoint = Endpoint::server(server_config(bind, id)).unwrap();
            let port = endpoint.local_addr().unwrap().port();
            let held = sh.clone();
            let handler = move |i, ip, tx| serve(held.clone(), i, ip, tx);
            tokio::spawn(wt_server::serve(endpoint, sh.clone(), handler, pending()));
            let cfg = ClientConfig::builder().with_bind_address(bind);
            let cfg = cfg.with_server_certificate_hashes([hash]).build();
            let client = Endpoint::client(cfg).unwrap();
            Fx { sh, port, client }
        }

        /// alice's token from `POST /login`.
        async fn login(&self) -> [u8; 32] {
            let req = http::Request::post("/login")
                .header("host", "localhost")
                .header("origin", "https://localhost")
                .header("content-type", "application/json")
                .body(br#"{"user":"alice","password":"pw"}"#.to_vec())
                .unwrap();
            let body = self.sh.router.handle(req, LOOPBACK).await.into_body();
            let body = String::from_utf8(body).unwrap();
            let b64 = body.strip_prefix(r#"{"token":""#).expect(&body);
            let tok = BASE64URL_NOPAD.decode(&b64.as_bytes()[..43]).unwrap();
            tok.try_into().unwrap()
        }

        fn authority(&self) -> String {
            format!("127.0.0.1:{}", self.port)
        }

        fn origin(&self) -> String {
            format!("https://{}", self.authority())
        }

        /// The session, or `None` when the request is refused.
        async fn connect(&self, path: &str, origin: Option<&str>) -> Option<Connection> {
            let mut o = ConnectOptions::builder(format!("https://{}{path}", self.authority()));
            if let Some(v) = origin {
                o = o.add_header("origin", v);
            }
            timeout(LONG, self.client.connect(o.build()))
                .await
                .unwrap()
                .ok()
        }

        /// A WebTransport session whose live stream has sent `auth` with `tok`.
        async fn wt(&self, tok: &[u8; 32]) -> Wt {
            let c = self.connect(PATH, Some(&self.origin())).await.unwrap();
            let open = async { c.open_bi().await.unwrap().await.unwrap() };
            let (tx, rx) = timeout(LONG, open).await.unwrap();
            let mut w = Wt { c, tx, rx };
            w.put(msg(AUTH, 0, tok)).await;
            w
        }

        /// A WebSocket connection served by the `/ws` route's two calls on this server's
        /// state, whose client has sent `auth` with `tok`.
        async fn ws(&self, tok: &[u8; 32]) -> Ws {
            let (a, b) = tokio::io::duplex(1 << 16);
            let ws = WsTransport::from_raw(a, WsRole::Server, Dir::ServerToClient, None).await;
            let sh = self.sh.clone();
            tokio::spawn(async move {
                let (tx, _rx) = oneshot::channel();
                let run = handshake::run(
                    ws,
                    &sh.router.tokens,
                    sh.cap,
                    true,
                    true,
                    tx,
                    sh.origin,
                    LOOPBACK,
                );
                if let Some((ws, n)) = run.await {
                    sessions::serve(ws, n, sh.reg.clone()).await;
                }
            });
            let mut c = WebSocketStream::from_raw_socket(b, WsRole::Client, None).await;
            c.put(msg(AUTH, 0, tok)).await;
            c
        }
    }

    #[tokio::test]
    async fn good_token_reaches_welcome() {
        let f = Fx::start("good").await;
        let w = welcomed(f.wt(&f.login().await).await).await;
        // `auth_ok` reached the listener's loop: the slot is released while the session runs on.
        let released = async {
            while lock(&f.sh.limits).count() > 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        timeout(LONG, released).await.unwrap();
        assert!(w.c.quic_connection().close_reason().is_none());
    }

    #[tokio::test]
    async fn bad_origin_is_403() {
        let f = Fx::start("origin").await;
        let a = f.authority();
        let (port, slash) = (
            format!("https://127.0.0.1:{}", f.port + 1),
            f.origin() + "/",
        );
        for o in ["https://evil.test", &format!("http://{a}"), &port, &slash] {
            assert_eq!(refusal(PATH, &a, Some(o)), Some(403), "{o}");
            assert!(f.connect(PATH, Some(o)).await.is_none(), "{o} was accepted");
        }
        assert_eq!(refusal(PATH, &a, Some(&f.origin())), None);
    }

    #[tokio::test]
    async fn missing_origin_is_403() {
        let f = Fx::start("no-origin").await;
        assert_eq!(refusal(PATH, &f.authority(), None), Some(403));
        assert!(f.connect(PATH, None).await.is_none());
    }

    #[tokio::test]
    async fn other_path_or_query_is_404() {
        let f = Fx::start("path").await;
        let (a, o) = (f.authority(), f.origin());
        for p in ["/", "/ws", "/wt/", "/WT", "/wt?x=1", "/wt?"] {
            // The path goes first: without `Origin` it is still a 404.
            assert_eq!(refusal(p, &a, Some(&o)), Some(404), "{p}");
            assert_eq!(refusal(p, &a, None), Some(404), "{p}");
            assert!(f.connect(p, Some(&o)).await.is_none(), "{p} was accepted");
        }
    }

    #[tokio::test]
    async fn bad_token_gets_auth_failed_then_the_close() {
        let f = Fx::start("bad-token").await;
        let _real = f.login().await;
        let mut w = f.wt(&[9; 32]).await;
        let (ty, body) = recv(&mut w).await.expect("the error, before the end");
        assert_eq!(ty, TYPE_ERROR);
        assert_eq!(
            ErrorMessage::decode(&body).unwrap().code,
            ErrorCode::AuthFailed
        );
        assert!(recv(&mut w).await.is_none(), "then the close");
        timeout(LONG, w.c.closed()).await.unwrap();
    }

    #[tokio::test]
    async fn ninth_connection_of_a_user_gets_bye_busy() {
        let f = Fx::start("busy").await;
        let tok = f.login().await;
        let (mut ws, mut wt) = (Vec::new(), Vec::new());
        for _ in 0..4 {
            ws.push(welcomed(f.ws(&tok).await).await);
            wt.push(welcomed(f.wt(&tok).await).await);
        }
        assert_eq!(ws.len() + wt.len(), MAX_OPEN_PER_USER);
        // One count for both kinds: the ninth is refused on either.
        bye_then_end(&mut f.wt(&tok).await, "busy").await;
        bye_then_end(&mut f.ws(&tok).await, "busy").await;
    }

    #[tokio::test]
    async fn revoking_the_token_closes_both_kinds() {
        let f = Fx::start("revoke").await;
        let tok = f.login().await;
        let mut c = welcomed(f.ws(&tok).await).await;
        let mut w = welcomed(f.wt(&tok).await).await;
        lock(&f.sh.router.tokens).revoke(&tok);
        bye_then_end(&mut c, "expired").await;
        bye_then_end(&mut w, "expired").await;
        timeout(LONG, w.c.closed()).await.unwrap();
    }
}
