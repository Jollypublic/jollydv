//! The no-sign-in mode's server: TLS with a self-signed certificate, the static web bundle,
//! and one WebSocket client at `/ws?codec=vp9|h264|vp8`. No auth, no relay (no-sign-in mode only).

use std::io;
use std::net::SocketAddr;
use std::path::{Component, Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::ServerConfig;
#[cfg(test)]
use tokio_rustls::rustls::pki_types::CertificateDer;
use tokio_rustls::rustls::pki_types::PrivatePkcs8KeyDer;
use tokio_rustls::server::TlsStream;

/// Most bytes accepted for a request head before the connection is dropped.
const MAX_HEAD: usize = 8192;

/// The codec the browser chose, passed to the agent as `--codec`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Codec {
    H264,
    Vp9,
    Vp8,
}

impl Codec {
    fn parse(s: &str) -> Option<Codec> {
        match s {
            "h264" => Some(Codec::H264),
            "vp9" => Some(Codec::Vp9),
            "vp8" => Some(Codec::Vp8),
            _ => None,
        }
    }
}

/// A stream that replays already-read bytes before reading from the inner stream.
pub struct Prefixed<S> {
    prefix: Vec<u8>,
    pos: usize,
    inner: S,
}

impl<S: AsyncRead + Unpin> AsyncRead for Prefixed<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.pos < self.prefix.len() {
            let n = (self.prefix.len() - self.pos).min(buf.remaining());
            let start = self.pos;
            buf.put_slice(&self.prefix[start..start + n]);
            self.pos += n;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Prefixed<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        b: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, b)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// The upgraded connection, after the HTTP handshake.
pub type WsConn = Prefixed<TlsStream<TcpStream>>;

/// A listening no-sign-in server.
pub struct NoSignInServer {
    listener: TcpListener,
    acceptor: TlsAcceptor,
    web_dir: Arc<PathBuf>,
    #[cfg(test)]
    cert: CertificateDer<'static>,
    /// Test hook: sees each accepted stream after tuning, before TLS.
    #[cfg(test)]
    on_accept: Option<AcceptHook>,
}

#[cfg(test)]
type AcceptHook = Box<dyn Fn(&TcpStream) + Send + Sync>;

impl NoSignInServer {
    /// Binds `addr` and makes a fresh self-signed certificate (for `localhost`).
    pub async fn bind(addr: SocketAddr, web_dir: PathBuf) -> io::Result<Self> {
        Self::bind_listener(TcpListener::bind(addr).await?, web_dir)
    }

    fn bind_listener(listener: TcpListener, web_dir: PathBuf) -> io::Result<Self> {
        let other = |e: &dyn std::fmt::Display| io::Error::other(e.to_string());
        let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
            .map_err(|e| other(&e))?;
        let cert = ck.cert.der().clone();
        let key = PrivatePkcs8KeyDer::from(ck.signing_key.serialize_der());
        let cfg = ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert.clone()], key.into())
            .map_err(|e| other(&e))?;
        Ok(NoSignInServer {
            listener,
            acceptor: TlsAcceptor::from(Arc::new(cfg)),
            web_dir: Arc::new(web_dir),
            #[cfg(test)]
            cert,
            #[cfg(test)]
            on_accept: None,
        })
    }

    #[cfg(test)]
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    /// The server's certificate (DER), so tests can trust it.
    #[cfg(test)]
    pub fn cert_der(&self) -> &CertificateDer<'static> {
        &self.cert
    }

    /// Serves the bundle until one WebSocket client has connected at `/ws` with a valid codec,
    /// then returns that connection. Other WebSocket attempts meanwhile get a 4xx.
    pub async fn accept_ws(&self) -> io::Result<(WsConn, Codec)> {
        let (tx, mut rx) = tokio::sync::mpsc::channel(1);
        loop {
            tokio::select! {
                Some(found) = rx.recv() => return Ok(found),
                accepted = self.listener.accept() => {
                    let (tcp, _) = accepted?;
                    // No Nagle, small unsent queue, BBR; refusals warn and go on.
                    jdv_transport::socket::tune(&tcp);
                    #[cfg(test)]
                    if let Some(hook) = &self.on_accept {
                        hook(&tcp);
                    }
                    let acceptor = self.acceptor.clone();
                    let dir = self.web_dir.clone();
                    let tx = tx.clone();
                    tokio::spawn(async move {
                        if let Ok(tls) = acceptor.accept(tcp).await
                            && let Ok(Some(found)) = handle(tls, &dir).await
                        {
                            let _ = tx.send(found).await;
                        }
                    });
                }
            }
        }
    }
}

/// Handles one connection: static file, error, or (returned) a WebSocket session.
async fn handle(
    mut tls: TlsStream<TcpStream>,
    web_dir: &Path,
) -> io::Result<Option<(WsConn, Codec)>> {
    let mut head = Vec::new();
    let mut chunk = [0u8; 1024];
    while !head.windows(4).any(|w| w == b"\r\n\r\n") {
        let n = tls.read(&mut chunk).await?;
        if n == 0 || head.len() + n > MAX_HEAD {
            return Ok(None);
        }
        head.extend_from_slice(&chunk[..n]);
    }
    let line = head.split(|&b| b == b'\r').next().unwrap_or_default();
    let line = String::from_utf8_lossy(line);
    let mut parts = line.split(' ');
    let (method, target) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    if method != "GET" {
        respond(&mut tls, "405 Method Not Allowed", "text/plain", b"").await?;
        return Ok(None);
    }
    if path == "/ws" {
        let codec = query
            .split('&')
            .filter_map(|kv| kv.strip_prefix("codec="))
            .find_map(Codec::parse);
        let Some(codec) = codec else {
            respond(&mut tls, "400 Bad Request", "text/plain", b"codec").await?;
            return Ok(None);
        };
        let stream = Prefixed {
            prefix: head,
            pos: 0,
            inner: tls,
        };
        // Handshake only; the caller rebuilds the socket with `WsTransport::from_raw`, which
        // applies the size limits and the pre-auth cap.
        return match tokio_tungstenite::accept_async(stream).await {
            Ok(ws) => Ok(Some((ws.into_inner(), codec))),
            Err(_) => Ok(None),
        };
    }
    match static_file(web_dir, path).await {
        Some((ctype, body)) => respond(&mut tls, "200 OK", ctype, &body).await?,
        None => respond(&mut tls, "404 Not Found", "text/plain", b"not found").await?,
    }
    Ok(None)
}

async fn respond<W: AsyncWrite + Unpin>(
    w: &mut W,
    status: &str,
    ctype: &str,
    body: &[u8],
) -> io::Result<()> {
    let head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    w.write_all(head.as_bytes()).await?;
    w.write_all(body).await?;
    w.shutdown().await
}

/// Reads a file under `web_dir`; any path with a component other than a plain name is refused.
pub(crate) async fn static_file(web_dir: &Path, url_path: &str) -> Option<(&'static str, Vec<u8>)> {
    let rel = Path::new(url_path.trim_start_matches('/'));
    if !rel.components().all(|c| matches!(c, Component::Normal(_))) || url_path.contains('\\') {
        return None;
    }
    let mut file = web_dir.join(rel);
    if url_path.ends_with('/') || url_path.is_empty() {
        file.push("index.html");
    }
    let body = tokio::fs::read(&file).await.ok()?;
    let ctype = match file.extension().and_then(|e| e.to_str()) {
        Some("html") => "text/html; charset=utf-8",
        Some("js" | "mjs") => "text/javascript",
        Some("css") => "text/css",
        Some("json") => "application/json",
        Some("wasm") => "application/wasm",
        Some("svg") => "image/svg+xml",
        _ => "application/octet-stream",
    };
    Some((ctype, body))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio_rustls::TlsConnector;
    use tokio_rustls::rustls::{ClientConfig, RootCertStore, pki_types::ServerName};

    fn tmp_dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("jdvd-no-sign-in-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    async fn start(dir: PathBuf) -> (Arc<NoSignInServer>, SocketAddr, TlsConnector) {
        let l = TcpListener::bind("localhost:0").await.unwrap();
        let s = Arc::new(NoSignInServer::bind_listener(l, dir).unwrap());
        let mut roots = RootCertStore::empty();
        roots.add(s.cert_der().clone()).unwrap();
        let cfg = ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let addr = s.local_addr().unwrap();
        (s, addr, TlsConnector::from(Arc::new(cfg)))
    }

    async fn connect(
        addr: SocketAddr,
        c: &TlsConnector,
    ) -> tokio_rustls::client::TlsStream<TcpStream> {
        let tcp = TcpStream::connect(addr).await.unwrap();
        c.connect(ServerName::try_from("localhost").unwrap(), tcp)
            .await
            .unwrap()
    }

    async fn get(addr: SocketAddr, c: &TlsConnector, path: &str) -> String {
        let mut t = connect(addr, c).await;
        t.write_all(format!("GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n").as_bytes())
            .await
            .unwrap();
        let mut out = Vec::new();
        let _ = t.read_to_end(&mut out).await;
        String::from_utf8_lossy(&out).into_owned()
    }

    #[tokio::test]
    async fn serves_bundle_over_tls_and_refuses_traversal() {
        let dir = tmp_dir("static");
        std::fs::write(dir.join("index.html"), "<p>hi</p>").unwrap();
        let (s, addr, c) = start(dir).await;
        let srv = tokio::spawn(async move { s.accept_ws().await.map(|_| ()) });
        let r = get(addr, &c, "/").await;
        assert!(r.starts_with("HTTP/1.1 200"), "{r}");
        assert!(r.ends_with("<p>hi</p>"));
        assert!(
            get(addr, &c, "/missing.js")
                .await
                .starts_with("HTTP/1.1 404")
        );
        assert!(
            get(addr, &c, "/../etc/passwd")
                .await
                .starts_with("HTTP/1.1 404")
        );
        srv.abort();
    }

    #[tokio::test]
    async fn accepts_ws_with_codec_and_rejects_bad_codec() {
        let (s, addr, c) = start(tmp_dir("ws")).await;
        let srv = tokio::spawn(async move { s.accept_ws().await });
        assert!(
            get(addr, &c, "/ws?codec=av1")
                .await
                .starts_with("HTTP/1.1 400")
        );
        assert!(get(addr, &c, "/ws").await.starts_with("HTTP/1.1 400"));
        let t = connect(addr, &c).await;
        let url = "wss://localhost/ws?codec=vp9";
        let (_ws, _) = tokio_tungstenite::client_async(url, t).await.unwrap();
        let (_conn, codec) = srv.await.unwrap().unwrap();
        assert_eq!(codec, Codec::Vp9);
    }

    #[tokio::test]
    async fn accepted_socket_is_tuned_before_tls() {
        let (s, addr, c) = start(tmp_dir("tune")).await;
        let mut s = Arc::into_inner(s).unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        s.on_accept = Some(Box::new(move |tcp| {
            let sock = socket2::SockRef::from(tcp);
            let opts = (tcp.nodelay().unwrap(), sock.tcp_notsent_lowat().unwrap());
            tx.send(opts).unwrap();
        }));
        let srv = tokio::spawn(async move { s.accept_ws().await });
        let t = connect(addr, &c).await;
        let (_ws, _) = tokio_tungstenite::client_async("wss://localhost/ws?codec=h264", t)
            .await
            .unwrap();
        srv.await.unwrap().unwrap();
        let (nodelay, lowat) = rx.recv().unwrap();
        assert!(nodelay, "TCP_NODELAY");
        assert_eq!(
            lowat,
            jdv_transport::socket::NOTSENT_LOWAT,
            "TCP_NOTSENT_LOWAT"
        );
    }
}
