//! `GET /ws` upgrade of spec/protocol.md §3 step 2, done by hand: axum's `WebSocketUpgrade`
//! hands out a stream that can't take the pre-auth cap. The transport built here stays capped
//! until authentication calls `auth_done()`; nothing in this module reads a message.

use std::future::Future;

use data_encoding::BASE64;
use http::header::{CACHE_CONTROL, CONNECTION, HOST, HeaderName, HeaderValue, ORIGIN, UPGRADE};
use http::{Method, Request, Response, StatusCode as S};
use hyper::upgrade::Upgraded;
use hyper_util::rt::TokioIo;
use jdv_proto::registry::Direction;
use jdv_transport::ws::WsTransport;
use tokio_tungstenite::tungstenite::handshake::derive_accept_key;
use tokio_tungstenite::tungstenite::protocol::Role;

use crate::sign_in::{Resp, error, one};

const VERSION: HeaderName = HeaderName::from_static("sec-websocket-version");
const KEY: HeaderName = HeaderName::from_static("sec-websocket-key");
const ACCEPT: HeaderName = HeaderName::from_static("sec-websocket-accept");

/// The server's transport over the upgraded stream, still under the pre-auth cap.
pub type Server = WsTransport<TokioIo<Upgraded>>;

fn refuse(status: S, code: &str) -> Resp {
    let mut r = error(status, code);
    r.headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

/// `Origin` is `https://` and then the request's host: the rule of this upgrade and of the
/// WebTransport session.
pub(crate) fn same_origin(host: &str, origin: &str) -> bool {
    origin.strip_prefix("https://") == Some(host)
}

/// Checks the handshake of `req` (the caller has routed `/ws` here). On success returns the 101
/// response and a future that yields the transport once hyper has written it; the connection
/// must be served with `.with_upgrades()`.
#[allow(clippy::result_large_err)] // the Err is the response, sent at once
pub fn accept<B>(
    req: &mut Request<B>,
) -> Result<
    (
        Resp,
        impl Future<Output = Result<Server, hyper::Error>> + use<B>,
    ),
    Resp,
> {
    let h = req.headers();
    let same_origin = one(h, HOST)
        .zip(one(h, ORIGIN))
        .is_some_and(|(host, origin)| same_origin(host, origin));
    if !same_origin {
        return Err(refuse(S::FORBIDDEN, "bad_origin"));
    }
    let tokens = |name: HeaderName| {
        h.get_all(name)
            .into_iter()
            .filter_map(|v| v.to_str().ok())
            .flat_map(|v| v.split(','))
            .map(|t| t.trim().to_ascii_lowercase())
            .collect::<Vec<_>>()
    };
    let key = one(h, KEY).filter(|k| BASE64.decode(k.as_bytes()).is_ok_and(|b| b.len() == 16));
    let ok = req.method() == Method::GET
        && one(h, UPGRADE).is_some_and(|u| u.trim().eq_ignore_ascii_case("websocket"))
        && tokens(CONNECTION).iter().any(|t| t == "upgrade")
        && one(h, VERSION) == Some("13");
    let Some(key) = key.filter(|_| ok) else {
        return Err(refuse(S::BAD_REQUEST, "bad_request"));
    };
    let accept = derive_accept_key(key.as_bytes());
    let on = hyper::upgrade::on(&mut *req);
    let mut r = Response::new(Vec::new());
    *r.status_mut() = S::SWITCHING_PROTOCOLS;
    let hs = r.headers_mut();
    hs.insert(UPGRADE, HeaderValue::from_static("websocket"));
    hs.insert(CONNECTION, HeaderValue::from_static("Upgrade"));
    hs.insert(
        ACCEPT,
        HeaderValue::from_str(&accept).expect("base64 is a header value"),
    );
    hs.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    let transport = async move {
        let up = on.await?;
        Ok(WsTransport::from_raw(
            TokioIo::new(up),
            Role::Server,
            Direction::ServerToClient,
            None,
        )
        .await)
    };
    Ok((r, transport))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    use futures_util::SinkExt;
    use http_body_util::Full;
    use hyper::service::service_fn;
    use jdv_proto::header::{FLAG_CBOR, HeaderError};
    use jdv_proto::{channel, encode_message, message_type};
    use jdv_transport::{Transport, TransportError};
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
    use tokio_tungstenite::WebSocketStream;
    use tokio_tungstenite::tungstenite::Message;

    const SAMPLE_KEY: &str = "dGhlIHNhbXBsZSBub25jZQ==";
    const SAMPLE_ACCEPT: &str = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=";

    /// A good request, with `(name, value)` replaced; an empty value removes the header.
    fn req(method: Method, edit: &[(&str, &str)]) -> Request<()> {
        let mut r = Request::builder().method(method).uri("/ws");
        for (n, v) in [
            ("host", "pc.example"),
            ("origin", "https://pc.example"),
            ("upgrade", "websocket"),
            ("connection", "keep-alive, Upgrade"),
            ("sec-websocket-version", "13"),
            ("sec-websocket-key", SAMPLE_KEY),
        ] {
            if !edit.iter().any(|(e, _)| *e == n) {
                r = r.header(n, v);
            }
        }
        for (n, v) in edit.iter().filter(|(_, v)| !v.is_empty()) {
            r = r.header(*n, *v);
        }
        r.body(()).unwrap()
    }

    fn status(r: Request<()>) -> (S, Option<HeaderValue>) {
        match accept(&mut { r }) {
            Ok((r, _)) => (r.status(), r.headers().get(ACCEPT).cloned()),
            Err(r) => {
                assert_eq!(r.headers()[CACHE_CONTROL], "no-store");
                (r.status(), None)
            }
        }
    }

    #[test]
    fn sample_key_gets_101_and_its_accept_value() {
        let (s, a) = status(req(Method::GET, &[]));
        assert_eq!(s, S::SWITCHING_PROTOCOLS);
        assert_eq!(a.unwrap(), SAMPLE_ACCEPT);
    }

    #[test]
    fn each_header_missing_or_wrong_is_refused() {
        for (name, wrong, code) in [
            ("host", "other.example", S::FORBIDDEN),
            ("origin", "https://other.example", S::FORBIDDEN),
            ("origin", "http://pc.example", S::FORBIDDEN),
            ("upgrade", "h2c", S::BAD_REQUEST),
            ("connection", "keep-alive", S::BAD_REQUEST),
            ("sec-websocket-version", "8", S::BAD_REQUEST),
            ("sec-websocket-key", "AAAA", S::BAD_REQUEST),
            ("sec-websocket-key", "not base64!", S::BAD_REQUEST),
        ] {
            assert_eq!(
                status(req(Method::GET, &[(name, wrong)])).0,
                code,
                "{name} {wrong}"
            );
        }
        for name in [
            "host",
            "origin",
            "upgrade",
            "connection",
            "sec-websocket-version",
            "sec-websocket-key",
        ] {
            let code = if name == "host" || name == "origin" {
                S::FORBIDDEN
            } else {
                S::BAD_REQUEST
            };
            // Present in `edit` with an empty value: removed.
            assert_eq!(
                status(req(Method::GET, &[(name, "")])).0,
                code,
                "{name} missing"
            );
        }
    }

    #[test]
    fn duplicated_origin_and_non_get_are_refused() {
        let mut r = req(Method::GET, &[]);
        r.headers_mut()
            .append(ORIGIN, HeaderValue::from_static("https://pc.example"));
        assert_eq!(status(r).0, S::FORBIDDEN);
        assert_eq!(status(req(Method::POST, &[])).0, S::BAD_REQUEST);
    }

    /// One real handshake over a duplex, then `first` as the client's first message.
    async fn first_message(len: usize) -> Result<Option<usize>, TransportError> {
        let (srv, mut cli) = duplex(1 << 16);
        let (tx, rx) = tokio::sync::oneshot::channel();
        let tx = std::sync::Mutex::new(Some(tx));
        let svc = service_fn(move |mut req: Request<hyper::body::Incoming>| {
            let (resp, fut) = accept(&mut req).map_err(|_| "refused").unwrap();
            let tx = tx.lock().unwrap().take().unwrap();
            tokio::spawn(async move { tx.send(fut.await.unwrap()).ok() });
            let (p, body) = resp.into_parts();
            std::future::ready(Ok::<_, std::convert::Infallible>(Response::from_parts(
                p,
                Full::new(VecDeque::from(body)),
            )))
        });
        tokio::spawn(
            hyper::server::conn::http1::Builder::new()
                .serve_connection(TokioIo::new(srv), svc)
                .with_upgrades(),
        );
        let head = format!(
            "GET /ws HTTP/1.1\r\nHost: pc.example\r\nOrigin: https://pc.example\r\n\
             Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\n\
             Sec-WebSocket-Key: {SAMPLE_KEY}\r\n\r\n"
        );
        cli.write_all(head.as_bytes()).await.unwrap();
        let mut resp = Vec::new();
        while !resp.ends_with(b"\r\n\r\n") {
            resp.push(cli.read_u8().await.unwrap());
        }
        let resp = String::from_utf8(resp).unwrap();
        assert!(resp.starts_with("HTTP/1.1 101"), "{resp}");
        assert!(resp.contains(SAMPLE_ACCEPT), "{resp}");
        let mut peer = WebSocketStream::from_raw_socket(cli, Role::Client, None).await;
        let mut server = rx.await.unwrap();
        let body = vec![1; len - 8];
        let m = encode_message(
            channel::CLIPBOARD,
            message_type::CLIPBOARD_OFFER,
            FLAG_CBOR,
            &body,
        );
        peer.send(Message::Binary(m.into())).await.unwrap();
        server.recv().await.map(|i| i.map(|i| i.body.len()))
    }

    #[tokio::test]
    async fn upgraded_transport_is_pre_auth_capped() {
        assert_eq!(
            first_message(65).await,
            Err(TransportError::Header(HeaderError::TooLarge))
        );
        assert_eq!(first_message(40).await, Ok(Some(32)));
    }
}
