//! The jdvd server: accept, limit, TLS, HTTP routes, `/ws` into the handshake and the session
//! layer, with the HTTP timers. main.rs fills [`Config`] from the flags.

use std::collections::HashMap;
use std::convert::Infallible;
use std::fs;
use std::io::{self, IoSlice};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use data_encoding::BASE64URL_NOPAD;
use http::header::{ALLOW, CONNECTION, CONTENT_LENGTH, CONTENT_TYPE, RETRY_AFTER};
use http::{HeaderValue, Method, Request, Response, StatusCode as S};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::{Bytes, Incoming};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
#[cfg(feature = "webtransport")]
use time::OffsetDateTime;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpListener;
#[cfg(unix)]
use tokio::net::UnixListener;
use tokio::sync::{Notify, oneshot, watch};
use tokio::time::Instant;
use tokio_rustls::TlsAcceptor;
use zeroize::Zeroize;

use crate::bundle::{Bundle, LoadError, check_owner, read_same};
use crate::capability::{Capability, pinned};
use crate::conn_limits::{Admit, Limits, Timers, release_on};
#[cfg(unix)]
use crate::control;
use crate::headers::{self, Page};
use crate::liveness::Origin;
use crate::login::{MAX_BODY, Resp, Router, error, lock, now};
use crate::platform::Pam;
use crate::ratelimit::{Conn, Source};
use crate::sessions::{self, Platform, Registry};
use crate::trusted_source::Trusted;
use crate::{handshake, tls, upgrade};
#[cfg(feature = "webtransport")]
use crate::{wt_conn, wt_server};

/// What main.rs fills from the flags.
pub struct Config {
    /// `--listen`: the addresses to serve on, in the order given.
    pub listen: Vec<SocketAddr>,
    /// Whether the operator gave `--listen`; false for the default, [`default_listen`].
    pub listen_given: bool,
    /// Operator certificate and key (PEM); `None` for the self-signed pair in `tls_dir`.
    pub tls_cert: Option<(PathBuf, PathBuf)>,
    pub tls_dir: PathBuf,
    pub openh264_path: PathBuf,
    pub web_dir: PathBuf,
    /// The uid that must own the bundle: 0, or a test's own.
    pub web_uid: u32,
    /// The operator's sign-in logo; no flag sets it.
    pub brand_logo: PathBuf,
    pub agent_path: PathBuf,
    /// The session lifecycle's flags (`--max-bitrate-bps`, `--max-fps`, `--idle-timeout`, `--file-transfer`,
    /// `--audio`).
    pub lifecycle: crate::lifecycle::Config,
    /// `--allow-root`: root may sign in, with a warning each time.
    pub allow_root: bool,
    /// `--source-url`: where this build's source code is.
    pub source_url: String,
    /// The package's licences file, served at `/licenses`; no flag sets it.
    pub licenses_path: PathBuf,
    /// The sign-in's passwd lookup, [`crate::login::account_of`]; tests give a fake.
    #[cfg(unix)]
    pub account_of: fn(&str) -> io::Result<(String, u32)>,
    /// `--webtransport`: the QUIC listener on the TCP listener's address and port.
    pub webtransport: bool,
    /// `--trusted-source`: the ranges exempt from the per-source limits; empty by default.
    pub trusted: Trusted,
    /// `--allow-group`, each name in order (`jdv-users` by default), or `None` for `--allow-all-accounts`.
    #[cfg(unix)]
    pub allow_groups: Option<Vec<String>>,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            listen: default_listen().into(),
            listen_given: false,
            tls_cert: None,
            tls_dir: PathBuf::from(tls::DEFAULT_TLS_DIR),
            openh264_path: PathBuf::from("/usr/lib/jdv/libopenh264.so"),
            web_dir: PathBuf::from("web/dist"),
            web_uid: 0,
            // None on Windows: the Linux path would resolve on the current drive.
            brand_logo: PathBuf::from(if cfg!(windows) {
                ""
            } else {
                crate::bundle::BRAND_LOGO
            }),
            agent_path: PathBuf::from("/usr/lib/jdv/jdv-agent"),
            lifecycle: Default::default(),
            allow_root: false,
            source_url: env!("CARGO_PKG_REPOSITORY").to_owned(),
            licenses_path: PathBuf::from(if cfg!(windows) {
                ""
            } else {
                "/usr/share/jdv/licenses.txt"
            }),
            #[cfg(unix)]
            account_of: crate::login::account_of,
            webtransport: false,
            trusted: Trusted::default(),
            #[cfg(unix)]
            allow_groups: Some(vec![DEFAULT_GROUP.to_owned()]),
        }
    }
}

/// The group whose members may sign in when `--allow-group` names none.
#[cfg(unix)]
pub const DEFAULT_GROUP: &str = "jdv-users";

/// The start-up line on who may sign in.
#[cfg(unix)]
fn allow_line(groups: Option<&[String]>) -> String {
    match groups {
        None => {
            "every account at or above the first ordinary uid may sign in (--allow-all-accounts)"
                .to_owned()
        }
        Some(groups) => format!("members of {} may sign in", groups.join(", ")),
    }
}

/// Logs who may sign in, and warns of each allowed group that doesn't exist.
#[cfg(unix)]
fn log_allowed(groups: Option<&[String]>) {
    log::info!("{}", allow_line(groups));
    for group in groups.unwrap_or_default() {
        match jdv_platform_linux::accounts::group_exists(group) {
            Ok(true) => {}
            Ok(false) => {
                log::warn!("the allowed group {group} doesn't exist: nobody signs in through it")
            }
            Err(e) => log::warn!("the allowed group {group} can't be looked up: {e}"),
        }
    }
}

/// What a trusted source skips, on this host.
#[cfg(unix)]
const TRUSTED_SKIPS: &str = "the failure budget and the per-source limits";
#[cfg(not(unix))]
const TRUSTED_SKIPS: &str = "the per-source limits";

/// A start-up warning for each `--trusted-source` range wider than a /8 or a /32. The range is
/// kept: the operator may mean it.
fn wide_lines(trusted: &Trusted) -> Vec<String> {
    trusted
        .wide()
        .map(|r| {
            format!(
                "--trusted-source {r} is wider than a /8 (IPv4) or a /32 (IPv6): every address in it \
                 skips {TRUSTED_SKIPS}"
            )
        })
        .collect()
}

/// The start-up line on `--trusted-source`.
fn trusted_line(trusted: &Trusted) -> String {
    match trusted.len() {
        0 => "no trusted sources: every address meets the per-source limits".to_owned(),
        1 => "trusted sources: 1 range".to_owned(),
        n => format!("trusted sources: {n} ranges"),
    }
}

/// The port jdvd serves on unless `--listen` names another.
const DEFAULT_PORT: u16 = 8443;

/// Where jdvd listens with no `--listen`: the IPv4 and the IPv6 loopback address, port 8443.
fn default_listen() -> [SocketAddr; 2] {
    let v6 = SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, DEFAULT_PORT));
    [([127, 0, 0, 1], DEFAULT_PORT).into(), v6]
}

/// A start refused for a reason a restart can't mend, already logged: jdvd exits with status 2,
/// which its unit does not restart on.
#[derive(Debug)]
struct NoRestart(String);

impl std::fmt::Display for NoRestart {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for NoRestart {}

/// The TLS configuration was refused, unreadable or not written: the Windows service's code 4.
#[cfg(any(windows, test))]
#[derive(Debug)]
pub struct TlsRefused(pub String);

#[cfg(any(windows, test))]
impl std::fmt::Display for TlsRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

#[cfg(any(windows, test))]
impl std::error::Error for TlsRefused {}

/// The error of a start whose TLS configuration was refused, unreadable or not written. On unix a restart
/// can't mend it (a key's mode or owner, a bad PEM): it is logged and the exit is status 2, so the unit doesn't
/// start jdvd again every two seconds to refuse it again. On Windows the service ends with its TLS code.
fn tls_refused(e: io::Error) -> io::Error {
    #[cfg(unix)]
    return refused_start(format!("cannot set up TLS: {e}"));
    #[cfg(windows)]
    return io::Error::other(TlsRefused(e.to_string()));
}

/// Logs `why` and makes it the error of a start that a restart can't mend.
pub(crate) fn refused_start(why: String) -> io::Error {
    log::error!("{why}");
    io::Error::other(NoRestart(why))
}

/// Whether [`run`] failed with a [`NoRestart`].
pub fn no_restart(e: &io::Error) -> bool {
    e.get_ref().is_some_and(|e| e.is::<NoRestart>())
}

/// Bytes the licences file may hold.
const LICENSES_MAX_BYTES: u64 = 4 * 1024 * 1024;

/// `/licenses` when the file is missing or refused: the licences file's own first three lines (the name, the
/// copyright line and the licence), then two lines naming where the licence text and the third-party notices are.
const LICENSES_FALLBACK: &str = "JollyDV\n\
    Copyright (C) 2026 the JollyDV authors\n\
    JollyDV comes with ABSOLUTELY NO WARRANTY. It is free software: you may share and change it under the Apache \
    License, Version 2.0.\n\
    The licence text: https://www.apache.org/licenses/LICENSE-2.0\n\
    The third-party notices ship with the JollyDV package.\n";

/// The body of `/licenses`, read once at start: the file at `path` as read, or the fallback. A
/// missing file is silent; a refused one is logged once and never fails the start.
fn licenses(path: &Path, uid: u32) -> Vec<u8> {
    match read_licenses(path, uid) {
        Ok(Some(body)) => body,
        Ok(None) => LICENSES_FALLBACK.into(),
        Err(e) => {
            log::warn!(
                "licences file: {}: {}; serving the fallback",
                e.path.display(),
                e.reason
            );
            LICENSES_FALLBACK.into()
        }
    }
}

/// The licences file at `path`, checked as the operator's logo is: `Ok(None)` when there is none.
fn read_licenses(path: &Path, uid: u32) -> Result<Option<Vec<u8>>, LoadError> {
    let refused = |p: &Path, reason: String| LoadError {
        path: p.to_path_buf(),
        reason,
    };
    let md = match fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        r => r.map_err(|e| refused(path, e.to_string()))?,
    };
    if !md.is_file() {
        return Err(refused(path, "not a regular file".into()));
    }
    let dir = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let dmd = fs::symlink_metadata(dir).map_err(|e| refused(dir, e.to_string()))?;
    if !dmd.is_dir() {
        return Err(refused(dir, "not a directory".into()));
    }
    check_owner(dir, &dmd, uid)?;
    check_owner(path, &md, uid)?;
    if md.len() > LICENSES_MAX_BYTES {
        return Err(refused(
            path,
            format!("more than {LICENSES_MAX_BYTES} bytes"),
        ));
    }
    let body = read_same(path, &md)?;
    if std::str::from_utf8(&body).is_err() {
        return Err(refused(path, "not UTF-8".into()));
    }
    Ok(Some(body))
}

/// A test platform: every create fails, so `session_select` gets `error internal`.
#[cfg(test)]
pub struct Unsupported;

#[cfg(test)]
impl Platform for Unsupported {
    fn account(&self, user: &str) -> io::Result<(String, u32)> {
        Ok((user.to_owned(), 1000))
    }

    fn create(
        &self,
        _: &str,
        _: u32,
        _: &str,
        _: &std::path::Path,
        _: IpAddr,
    ) -> io::Result<sessions::Created> {
        Err(io::ErrorKind::Unsupported.into())
    }
}

pub(crate) struct Shared<P: Platform> {
    pub(crate) router: Router,
    pub(crate) limits: Arc<Mutex<Limits>>,
    /// Per unauthenticated connection, what closes it when it is evicted.
    pub(crate) kills: Mutex<HashMap<u64, Arc<Notify>>>,
    /// Both accept loops add to it; the TCP loop's timer writes the line.
    pub(crate) refusals: Arc<Mutex<Refusals>>,
    pub(crate) cap: Capability,
    pub(crate) reg: Arc<Registry<P>>,
    /// The web bundle, loaded once at startup.
    bundle: Bundle,
    /// HSTS on every response: only with an operator certificate.
    hsts: bool,
    /// Where `/source` says this build's source code is.
    source_url: String,
    /// `/licenses`'s body, read once at startup.
    licenses: Vec<u8>,
    /// What `/transports` names: `None` with the QUIC listener off, else the
    /// SHA-256 of each certificate a client may pin: none with the operator's.
    pub(crate) transports: Option<watch::Receiver<Vec<[u8; 32]>>>,
    /// The one server-monotonic origin of every `handshake::run`.
    pub(crate) origin: Origin,
    /// The serving certificate's fingerprint (`tls::fingerprint`), which the control socket's `status` answers.
    #[cfg(unix)]
    pub(crate) cert_sha256: Arc<str>,
}

/// One connection's HTTP timers, and what wakes [`Clock::watch`] when they change.
struct Clock {
    timers: Mutex<Timers>,
    /// Response bodies gone (see [`Done`]); those responses end at the next completed flush.
    ended: AtomicUsize,
    changed: Notify,
}

impl Clock {
    fn new() -> Arc<Self> {
        Arc::new(Clock {
            timers: Mutex::new(Timers::new(now())),
            ended: AtomicUsize::new(0),
            changed: Notify::new(),
        })
    }

    fn with(&self, f: impl FnOnce(&mut Timers)) {
        f(&mut lock(&self.timers));
        self.changed.notify_one();
    }

    /// Returns once `now` reaches the deadline; never, while there is none (upgraded). The
    /// deadline is read again when the sleep ends: it may have moved without the wake being seen.
    async fn watch(&self) {
        loop {
            let changed = self.changed.notified();
            let deadline = lock(&self.timers).deadline();
            match deadline {
                None => changed.await,
                Some(d) => tokio::select! {
                    _ = tokio::time::sleep_until(Instant::from_std(d)) => {
                        if lock(&self.timers).deadline().is_some_and(|d| now() >= d) {
                            return;
                        }
                    },
                    _ = changed => {}
                },
            }
        }
    }
}

/// A stream whose reads and writes reach the connection's [`Timers`].
struct Timed<S> {
    inner: S,
    clock: Arc<Clock>,
}

impl<S: AsyncRead + Unpin> AsyncRead for Timed<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let r = Pin::new(&mut self.inner).poll_read(cx, buf);
        if matches!(r, Poll::Ready(Ok(()))) && buf.filled().len() > before {
            self.clock.with(|t| t.read(now()));
        }
        r
    }
}

impl<S> Timed<S> {
    fn wrote(&self, r: Poll<io::Result<usize>>) -> Poll<io::Result<usize>> {
        if matches!(r, Poll::Ready(Ok(n)) if n > 0) {
            self.clock.with(|t| t.wrote(now()));
        }
        r
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Timed<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let r = Pin::new(&mut self.inner).poll_write(cx, data);
        self.wrote(r)
    }

    /// Forwarded, so hyper queues each body instead of copying it into one flat buffer.
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let r = Pin::new(&mut self.inner).poll_write_vectored(cx, bufs);
        self.wrote(r)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    /// hyper flushes this stream only once its own buffer is written out, and a TLS stream's
    /// flush completes once its records are with the socket: after the body is gone, that is
    /// the response's end.
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let r = Pin::new(&mut self.inner).poll_flush(cx);
        // One flush can end several pipelined responses, each matched to its request in order.
        let ended = match r {
            Poll::Ready(Ok(())) => self.clock.ended.swap(0, Ordering::Relaxed),
            _ => 0,
        };
        if ended > 0 {
            self.clock
                .with(|t| (0..ended).for_each(|_| t.response_done(now())));
        }
        r
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Dropped with the response body, which hyper does however the response ends (a HEAD or empty
/// body is never polled), but once the body is in hyper's buffer, before it is written. So the
/// drop only marks the body ended; [`Timed::poll_flush`] ends the response.
struct Done(Arc<Clock>);

impl Drop for Done {
    fn drop(&mut self) {
        self.0.ended.fetch_add(1, Ordering::Relaxed);
    }
}

/// The plain-HTTP connection's authenticated sender, taken by `/ws`.
type Slot = Arc<Mutex<Option<oneshot::Sender<()>>>>;

/// Cisco's attribution, for a capability that includes H.264.
fn h264_notice(cap: &Capability) -> Option<&'static str> {
    cap.can_encode(jdv_proto::control::Codec::H264)
        .then_some("H.264 is on: OpenH264 Video Codec provided by Cisco Systems, Inc.")
}

/// Binds every address of `listen` with `bind`, before any is accepted on, and names each at info; when all
/// are loopback, one more line says how to accept remote connections. A failed bind is an error naming its
/// address, and the listeners bound before it are dropped: nothing stays bound. Only with no `--listen`
/// (`given` false), an IPv6 address that won't bind is a warning and the IPv4 one serves alone: a host with no
/// IPv6.
async fn bind_all(
    listen: &[SocketAddr],
    given: bool,
    mut bind: impl AsyncFnMut(SocketAddr) -> io::Result<TcpListener>,
) -> io::Result<Vec<TcpListener>> {
    let mut bound = Vec::new();
    for &addr in listen {
        match bind(addr).await {
            Ok(listener) => bound.push((listener.local_addr()?, listener)),
            Err(e) if !given && addr.is_ipv6() => {
                log::warn!(target: "jdv::net", "cannot listen on {addr}: {e}; serving without it");
            }
            Err(e) => {
                let named = format!("cannot listen on {addr}: {e}");
                return Err(io::Error::new(e.kind(), named));
            }
        }
    }
    if bound.is_empty() {
        let none = "no listen address";
        return Err(io::Error::new(io::ErrorKind::InvalidInput, none));
    }
    for (addr, _) in &bound {
        log::info!(target: "jdv::net", "listening on tcp {addr}");
    }
    if bound.iter().all(|(addr, _)| addr.ip().is_loopback()) {
        log::info!(
            target: "jdv::net",
            "every listen address is loopback: --listen ADDR:PORT accepts remote connections"
        );
    }
    Ok(bound.into_iter().map(|(_, listener)| listener).collect())
}

/// The backlog tokio's own `TcpListener::bind` listens with, which is the standard library's.
#[cfg(unix)]
const TOKIO_BACKLOG: u32 = 128;

/// A listener on `addr` as tokio's own `bind` makes one (address reuse, its backlog of 128), except that an IPv6
/// one takes IPv6 only, whatever the host's `bindv6only`. So the IPv4 and the IPv6 wildcard address bind on one
/// port, as they do on Windows, and no IPv4 client arrives at an IPv6 listener as a mapped address.
#[cfg(unix)]
async fn bind_tcp(addr: SocketAddr) -> io::Result<TcpListener> {
    let socket = match addr {
        SocketAddr::V4(_) => tokio::net::TcpSocket::new_v4()?,
        SocketAddr::V6(_) => tokio::net::TcpSocket::new_v6()?,
    };
    if addr.is_ipv6() {
        socket2::SockRef::from(&socket).set_only_v6(true)?;
    }
    socket.set_reuseaddr(true)?;
    socket.bind(addr)?;
    socket.listen(TOKIO_BACKLOG)
}

/// Binds `cfg.listen` ([`bind_all`]) and serves until an error, SIGTERM or SIGINT. On a signal it stops
/// accepting, ends every session (`Registry::shutdown_all`) and returns `Ok`.
#[cfg(unix)]
pub async fn run<P: Platform>(cfg: Config, platform: P) -> io::Result<()> {
    use tokio::signal::unix::{SignalKind, signal};
    let (mut term, mut int) = (
        signal(SignalKind::terminate())?,
        signal(SignalKind::interrupt())?,
    );
    let stop = async move {
        tokio::select! {
            _ = term.recv() => {}
            _ = int.recv() => {}
        }
    };
    let listeners = bind_all(&cfg.listen, cfg.listen_given, bind_tcp).await?;
    let control = control::bind(&control::socket_path(), 0)?;
    serve_with(
        listeners,
        Some(control),
        cfg,
        platform,
        Pam::system(),
        stop,
        || {},
    )
    .await
}

/// [`run`] on Windows: Ctrl-C alone stops it, and it opens no control socket.
#[cfg(windows)]
pub async fn run<P: Platform>(cfg: Config, platform: P) -> io::Result<()> {
    let mut ctrl_c = tokio::signal::windows::ctrl_c()?;
    let stop = async move {
        ctrl_c.recv().await;
    };
    let foreground = crate::win_platform::Retry::foreground();
    bind_then_serve(cfg, platform, stop, foreground, || {}, || {}).await
}

/// [`run`] under the service control manager: `stop` alone stops it, `retrying` is called before each wait of
/// the bind's retry, which fails the start at its bound, `bound` once the listener is bound, and no console
/// control handler is installed.
#[cfg(windows)]
pub async fn run_until<P: Platform>(
    cfg: Config,
    platform: P,
    stop: impl Future<Output = ()>,
    retrying: impl FnMut(),
    bound: impl FnOnce(),
) -> io::Result<()> {
    let service = crate::win_platform::Retry::service();
    bind_then_serve(cfg, platform, stop, service, retrying, bound).await
}

/// Binds `cfg.listen` ([`bind_all`]), each address exclusively and a bind refused as in use retried on `retry`,
/// then serves until `stop`. A stop during the retry ends it.
#[cfg(windows)]
async fn bind_then_serve<P: Platform>(
    cfg: Config,
    platform: P,
    stop: impl Future<Output = ()>,
    retry: crate::win_platform::Retry,
    mut retrying: impl FnMut(),
    bound: impl FnOnce(),
) -> io::Result<()> {
    use crate::win_platform::{bind_exclusive, bind_retrying};
    let bind = async |addr| {
        let bind = || bind_exclusive(addr).and_then(TcpListener::from_std);
        bind_retrying(addr, bind, retry.clone(), tokio::time::sleep, &mut retrying).await
    };
    tokio::pin!(stop);
    let listeners = tokio::select! {
        listeners = bind_all(&cfg.listen, cfg.listen_given, bind) => listeners?,
        () = &mut stop => return Ok(()),
    };
    serve_with(listeners, None, cfg, platform, Pam::system(), stop, bound).await
}

/// The CLI socket's listener: none on Windows yet, so `None` is the only value there.
#[cfg(unix)]
type ControlListener = UnixListener;
#[cfg(windows)]
type ControlListener = Infallible;

/// [`run`] on a listener the caller bound (tests need the port) with `pam`, without a control
/// socket.
#[cfg(all(test, unix))]
pub async fn serve<P: Platform>(
    listener: TcpListener,
    cfg: Config,
    platform: P,
    pam: Pam,
) -> io::Result<()> {
    serve_with(
        vec![listener],
        None,
        cfg,
        platform,
        pam,
        std::future::pending(),
        || {},
    )
    .await
}

async fn serve_with<P: Platform>(
    listeners: Vec<TcpListener>,
    control: Option<ControlListener>,
    cfg: Config,
    platform: P,
    pam: Pam,
    stop: impl Future<Output = ()>,
    ready: impl FnOnce(),
) -> io::Result<()> {
    // Once, before anything else: a bundle that fails its checks refuses the start.
    let mut bundle = Bundle::load(&cfg.web_dir, cfg.web_uid).map_err(|e| {
        log::error!("{e}");
        io::Error::other(e)
    })?;
    // A refused logo is logged and replaced by the default; it never fails the start.
    bundle.brand(&cfg.brand_logo, cfg.web_uid);
    // Likewise a refused licences file: the fallback is served instead.
    let licenses = licenses(&cfg.licenses_path, cfg.web_uid);
    let operator = cfg
        .tls_cert
        .as_ref()
        .map(|(c, k)| (c.as_path(), k.as_path()));
    let tls = tls::server_config(operator, &cfg.tls_dir, &cfg.listen).map_err(tls_refused)?;
    // Once, for the operator to compare with what a browser shows.
    log::info!(target: "jdv::tls", "{}", tls.log_line());
    let acceptor = TlsAcceptor::from(tls.config);
    // A build without WebTransport has no listener to start; main.rs refuses the flag at the parse.
    #[cfg(not(feature = "webtransport"))]
    if cfg.webtransport {
        let why = "--webtransport on: this build has no WebTransport";
        return Err(refused_start(why.to_owned()));
    }
    // Off binds no UDP socket; on binds one per listen address, before anything is accepted.
    #[cfg(feature = "webtransport")]
    let (wt, rotation) = if cfg.webtransport {
        let addrs = listeners.iter().map(TcpListener::local_addr);
        let addrs = addrs.collect::<io::Result<Vec<_>>>()?;
        wt_server::endpoints(&addrs, cfg.listen_given, operator).await?
    } else {
        (Vec::new(), None)
    };
    if cfg.allow_root {
        log::warn!("--allow-root is set: root may sign in");
    }
    log::info!("{}", trusted_line(&cfg.trusted));
    for line in wide_lines(&cfg.trusted) {
        log::warn!("{line}");
    }
    #[cfg(unix)]
    log_allowed(cfg.allow_groups.as_deref());
    // 256 unauthenticated connections in all with a trusted source, else 64.
    let limits = Arc::new(Mutex::new(Limits::new(&cfg.trusted)));
    let cap = Capability::detect(&cfg.openh264_path, pinned());
    if let Some(line) = h264_notice(&cap) {
        log::info!("{line}");
    }
    #[cfg(feature = "webtransport")]
    let (hashes, pins) = watch::channel(rotation.iter().map(|r| r.pinned.sha256).collect());
    let sh = Arc::new(Shared {
        router: Router {
            pam,
            limiter: Arc::default(),
            tokens: Arc::default(),
            trusted: cfg.trusted,
            #[cfg(unix)]
            allow_root: cfg.allow_root,
            #[cfg(unix)]
            account_of: cfg.account_of,
            #[cfg(unix)]
            allowed: crate::login::allow_list(cfg.allow_groups),
            #[cfg(unix)]
            budget: crate::login_budget::Buckets::new()?,
        },
        limits,
        kills: Mutex::default(),
        refusals: Arc::default(),
        cap,
        reg: Arc::new(Registry::new(platform, cfg.agent_path).with_config(cfg.lifecycle)),
        hsts: cfg.tls_cert.is_some(),
        source_url: cfg.source_url,
        licenses,
        bundle,
        // The pinned certificate's hash; none with the operator's.
        #[cfg(feature = "webtransport")]
        transports: cfg.webtransport.then_some(pins),
        #[cfg(not(feature = "webtransport"))]
        transports: None,
        origin: Origin::now(),
        #[cfg(unix)]
        cert_sha256: tls.sha256.into(),
    });
    if let Some(c) = control {
        #[cfg(unix)]
        let served = control::Served {
            reg: sh.reg.clone(),
            started: sh.origin.at,
            cert_sha256: sh.cert_sha256.clone(),
            budget: sh.router.budget.clone(),
        };
        #[cfg(unix)]
        tokio::spawn(control::serve(c, served, 0));
        #[cfg(windows)]
        match c {}
    }
    // The QUIC loops, one per UDP socket and all on the one handler, stop with the TCP ones: when `wt_stop`
    // is sent or dropped. The rotation never ends: it stops with them.
    #[cfg(feature = "webtransport")]
    let (wt_stop, wt_stopped) = oneshot::channel::<()>();
    #[cfg(feature = "webtransport")]
    let wt_loop = (!wt.is_empty()).then(|| {
        let (held, sh) = (sh.clone(), sh.clone());
        tokio::spawn(async move {
            let handler = |i, ip, tx| wt_conn::serve(held.clone(), i, ip, tx);
            let never = std::future::pending;
            let serving = wt
                .iter()
                .map(|e| wt_server::serve(e, sh.clone(), &handler, never()));
            let rotating = async {
                let now = OffsetDateTime::now_utc;
                match rotation {
                    Some(r) => wt_server::rotate(&wt, &hashes, now, r, tls::pinned).await,
                    None => never().await,
                }
            };
            tokio::select! {
                _ = futures_util::future::join_all(serving) => {}
                () = rotating => {}
                _ = wt_stopped => {}
            }
        })
    });
    // Running means serving: the bundle is loaded and the TLS configuration made.
    ready();
    // One accept loop per listen address, all on the one limiter and the one admission table. None ends by
    // itself: at the stop they are dropped, and their listeners with them.
    let loops = listeners
        .into_iter()
        .map(|l| accept_tcp(l, sh.clone(), acceptor.clone()));
    tokio::select! {
        _ = futures_util::future::join_all(loops) => {}
        () = stop => {}
    }
    #[cfg(feature = "webtransport")]
    drop(wt_stop);
    #[cfg(feature = "webtransport")]
    if let Some(l) = wt_loop {
        let _ = l.await; // its endpoints, and so the UDP sockets, are dropped with it
    }
    lock(&sh.refusals).write();
    sh.reg.shutdown_all().await;
    Ok(())
}

/// One listen address's TCP accept loop, which never ends: the caller drops it at the stop. Its timer writes
/// the refusals' minute line for every loop, the QUIC one's included.
async fn accept_tcp<P: Platform>(listener: TcpListener, sh: Arc<Shared<P>>, acceptor: TlsAcceptor) {
    // One warning per process for options the kernel refuses.
    let warned = AtomicBool::new(false);
    let refusals = &sh.refusals;
    loop {
        let due = lock(refusals).due();
        // With none pending it looks again within the minute: the QUIC loop may add the first
        // refusal while this one waits on `accept`, and that line is due a minute after it.
        let wake = due.unwrap_or_else(|| Instant::now() + REFUSALS_EVERY);
        let accepted = tokio::select! {
            a = listener.accept() => a,
            () = tokio::time::sleep_until(wake) => {
                if due.is_some() {
                    lock(refusals).write();
                }
                continue;
            }
        };
        let Ok((tcp, peer)) = accepted else {
            tokio::time::sleep(Duration::from_millis(10)).await;
            continue;
        };
        tune_quietly(&tcp, jdv_transport::socket::CONGESTION, &warned);
        // Before `admit`, so a source over its rate never takes a slot or evicts a holder.
        let (limiter, trusted) = (&sh.router.limiter, sh.router.trusted.contains(peer.ip()));
        let limited =
            lock(limiter).check_conn(Conn::TlsHandshake, Source::from(peer.ip()), trusted, now());
        if limited.is_err() {
            lock(refusals).add(Refused::Rate, Via::Tcp, peer.ip());
            continue; // dropping `tcp` closes it
        }
        let admit = lock(&sh.limits).admit(peer.ip().into(), trusted);
        let Admit::Accepted { id, evicted } = admit else {
            lock(refusals).add(Refused::Slots, Via::Tcp, peer.ip());
            continue; // refused: dropping `tcp` closes it
        };
        if let Some(k) = evicted.and_then(|e| lock(&sh.kills).get(&e).cloned()) {
            k.notify_one();
        }
        let kill = Arc::new(Notify::new());
        lock(&sh.kills).insert(id, kill.clone());
        let (tx, rx) = oneshot::channel();
        let held = sh.clone();
        tokio::spawn(async move {
            release_on(held.limits.clone(), id, rx).await;
            lock(&held.kills).remove(&id);
        });
        tokio::spawn(conn(sh.clone(), acceptor.accept(tcp), peer.ip(), kill, tx));
    }
}

/// A `Shared` with no bundle, no agent and the system PAM, for tests.
#[cfg(test)]
impl Shared<Unsupported> {
    pub(crate) fn bare(dir: &Path) -> Self {
        Shared {
            router: Router {
                pam: Pam::system(),
                limiter: Arc::default(),
                tokens: Arc::default(),
                trusted: Default::default(),
                #[cfg(unix)]
                allow_root: false,
                #[cfg(unix)]
                account_of: crate::login::account_of,
                #[cfg(unix)]
                allowed: crate::login::allow_list(None),
                #[cfg(unix)]
                budget: crate::login_budget::Buckets::new().expect("the budget's key"),
            },
            limits: Arc::default(),
            kills: Mutex::default(),
            refusals: Arc::default(),
            cap: Capability::detect(&dir.join("none"), pinned()).with_vp9(),
            reg: Arc::new(Registry::new(Unsupported, dir.join("agent"))),
            bundle: Bundle::default(),
            hsts: false,
            source_url: String::new(),
            licenses: Vec::new(),
            transports: None,
            origin: Origin::now(),
            #[cfg(unix)]
            cert_sha256: "".into(),
        }
    }
}

/// Why an accept loop closed a connection before its TLS or QUIC handshake.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Refused {
    /// Over `check_conn`'s handshake rate.
    Rate,
    /// Refused by `Limits::admit`.
    Slots,
}

/// The accept loop a refusal came from: TCP's, or QUIC's (WebTransport).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Via {
    Tcp,
    Quic,
}

/// How often the refusals' line may be written: a minute after the first refusal.
const REFUSALS_EVERY: Duration = Duration::from_secs(60);

/// Both accept loops' refusals since the last line (#1276): two counts per transport and the
/// minute's first source, so a browser's reset shows in the log at most once a minute. No
/// per-source state. A Retry is not a refusal and is never added.
#[derive(Default)]
pub(crate) struct Refusals {
    /// Over the rate and over the slots, indexed by [`Via`].
    rate: [u64; 2],
    slots: [u64; 2],
    first: Option<(Instant, IpAddr)>,
}

impl Refusals {
    pub(crate) fn add(&mut self, why: Refused, via: Via, from: IpAddr) {
        match why {
            Refused::Rate => self.rate[via as usize] += 1,
            Refused::Slots => self.slots[via as usize] += 1,
        }
        self.first.get_or_insert((Instant::now(), from));
    }

    /// When the pending line is due: a minute after the first refusal.
    fn due(&self) -> Option<Instant> {
        self.first.map(|(t, _)| t + REFUSALS_EVERY)
    }

    /// Writes the pending line, if any, and starts over.
    fn write(&mut self) {
        if let Some((_, from)) = self.first {
            let (r, s) = (self.rate, self.slots);
            log::warn!(
                target: "jdv::net",
                "connections refused in the last minute: tcp: {} over the handshake rate, {} over \
                 the connection slots; quic: {} over the handshake rate, {} over the connection \
                 slots; first from={from}",
                r[Via::Tcp as usize],
                s[Via::Tcp as usize],
                r[Via::Quic as usize],
                s[Via::Quic as usize],
            );
        }
        *self = Self::default();
    }

    /// The counts over the rate and over the slots, both transports together.
    #[cfg(all(test, feature = "webtransport"))]
    pub(crate) fn counts(&self) -> (u64, u64) {
        (self.rate.iter().sum(), self.slots.iter().sum())
    }
}

/// One connection, from `accept` (its TLS handshake) on.
/// Tunes `tcp` as [`jdv_transport::socket::tune`] does, but sends refusals to jdvd's logger, and
/// only for the first socket that has any: later sockets with refusals log nothing.
fn tune_quietly(tcp: &tokio::net::TcpStream, congestion: &str, warned: &AtomicBool) {
    let mut refused = Vec::new();
    jdv_transport::socket::tune_with(tcp, congestion, |m| refused.push(m.to_string()));
    if !refused.is_empty() && !warned.swap(true, Ordering::Relaxed) {
        for m in refused {
            log::warn!(target: "jdv::net", "{m}");
        }
    }
}

async fn conn<P: Platform, S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    sh: Arc<Shared<P>>,
    accept: impl Future<Output = io::Result<S>>,
    ip: IpAddr,
    kill: Arc<Notify>,
    tx: oneshot::Sender<()>,
) {
    let slot: Slot = Arc::new(Mutex::new(Some(tx)));
    let clock = Clock::new();
    let served = async {
        let Ok(inner) = accept.await else {
            return;
        };
        let stream = Timed {
            inner,
            clock: clock.clone(),
        };
        let svc = service_fn(|req| {
            let (slot, kill, clock) = (slot.clone(), kill.clone(), clock.clone());
            route(sh.clone(), ip, slot, kill, clock, req)
        });
        // The head (start line included) is capped at 8 KiB while hyper reads it, so an
        // unauthenticated peer can't make jdvd hold more (#1145); hyper answers 431.
        // The read buffer is capped at 32 KiB too, so pipelined requests can't grow it to hyper's
        // default of about 400 KiB (#1215); hyper's floor is 8 KiB, and the head cap
        // refuses an over-long head first. For writes it is only the level past which hyper stops
        // buffering before a flush: a body chunk is still buffered whole, so large responses are
        // unaffected.
        let http = http1::Builder::new()
            .max_header_size(8192)
            .max_buf_size(32 * 1024)
            .serve_connection(TokioIo::new(stream), svc);
        let _ = http.with_upgrades().await;
    };
    tokio::select! {
        _ = served => {},
        _ = kill.notified() => {},
        _ = clock.watch() => {},
    }
}

fn reply(status: S, content_type: &'static str, body: Vec<u8>) -> Resp {
    let mut r = Response::new(body);
    *r.status_mut() = status;
    r.headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static(content_type));
    r
}

/// `/transports`: `null` with the QUIC listener off, else the hashes in `wt`, each
/// base64url without padding. GET and HEAD (the GET's length, no body), else 405.
fn transports(method: &Method, wt: Option<&watch::Receiver<Vec<[u8; 32]>>>) -> Resp {
    if method != Method::GET && method != Method::HEAD {
        let mut r = error(S::METHOD_NOT_ALLOWED, "bad_method");
        r.headers_mut()
            .insert(ALLOW, HeaderValue::from_static("GET, HEAD"));
        return r;
    }
    let body = match wt {
        None => r#"{"webtransport":null}"#.to_owned(),
        Some(rx) => {
            let hashes: Vec<String> = (rx.borrow().iter())
                .map(|h| format!("\"{}\"", BASE64URL_NOPAD.encode(h)))
                .collect();
            format!(
                r#"{{"webtransport":{{"cert_sha256":[{}]}}}}"#,
                hashes.join(",")
            )
        }
    };
    let len = body.len();
    let body = if method == Method::HEAD {
        Vec::new()
    } else {
        body.into_bytes()
    };
    let mut r = reply(S::OK, "application/json", body);
    r.headers_mut().insert(CONTENT_LENGTH, len.into());
    r
}

/// A `/login` body, which holds the token: zeroized when hyper drops its last `Bytes` handle, once
/// the body is written or copied into hyper's write buffer (#1146). Only jdvd's copy is reached:
/// hyper's write buffer and rustls's plaintext and record buffers are theirs, and stay out of reach.
struct Wiped<T: AsRef<[u8]> + AsMut<[u8]>>(T);

impl<T: AsRef<[u8]> + AsMut<[u8]>> AsRef<[u8]> for Wiped<T> {
    fn as_ref(&self) -> &[u8] {
        self.0.as_ref()
    }
}

impl<T: AsRef<[u8]> + AsMut<[u8]>> Drop for Wiped<T> {
    fn drop(&mut self) {
        self.0.as_mut().zeroize();
    }
}

async fn route<P: Platform>(
    sh: Arc<Shared<P>>,
    ip: IpAddr,
    slot: Slot,
    kill: Arc<Notify>,
    clock: Arc<Clock>,
    mut req: Request<Incoming>,
) -> Result<Response<BoxBody<Bytes, Infallible>>, Infallible> {
    let get = req.method() == Method::GET;
    let path = req.uri().path().to_owned();
    // Only `/login`'s body is read here; hyper drains any other after the service returns, so the
    // next request can reach this point before this response is flushed (see `request_done`).
    if path != "/login" {
        clock.with(Timers::request_done);
    }
    let mut r = match path.as_str() {
        "/ws" if get => {
            let (src, trusted) = (Source::from(ip), sh.router.trusted.contains(ip));
            match lock(&sh.router.limiter).check_conn(Conn::WsUpgrade, src, trusted, now()) {
                Ok(()) => ws(&sh, &slot, kill, clock.clone(), &mut req, ip),
                Err(retry_after_s) => {
                    let mut r = error(S::TOO_MANY_REQUESTS, "rate_limited");
                    r.headers_mut().insert(RETRY_AFTER, retry_after_s.into());
                    r
                }
            }
        }
        "/source" if get => reply(
            S::OK,
            "text/plain",
            tls::source_body(&sh.source_url).into_bytes(),
        ),
        "/licenses" if get => reply(S::OK, "text/plain; charset=utf-8", sh.licenses.clone()),
        "/transports" => transports(req.method(), sh.transports.as_ref()),
        "/login" => router(&sh, &clock, req, ip).await,
        // The app page and the assets, from memory: GET and HEAD, else 405.
        _ => {
            let target = req.uri().path_and_query().map_or("", |p| p.as_str());
            sh.bundle.get(req.method(), target)
        }
    };
    // After routing, so no route, refusal or 101 leaves without the header set. Only the bundle
    // answers 200 on these paths, and only to GET and HEAD.
    let app = r.status() == S::OK && matches!(path.as_str(), "/" | "/index.html");
    let page = if app { Page::App } else { Page::Other };
    headers::apply(&mut r, page, sh.hsts);
    if r.status() == S::SWITCHING_PROTOCOLS {
        // No `Done`: the 101 stays under the response rules until `ws` gets the stream.
        return Ok(r.map(|b| Full::new(Bytes::from(b)).boxed()));
    }
    // A source holding half its cap or more (4 of 8, 32 of 64) gives this slot back after the response.
    if lock(&sh.limits).near_cap(ip.into(), sh.router.trusted.contains(ip)) {
        r.headers_mut()
            .insert(CONNECTION, HeaderValue::from_static("close"));
    }
    // The wrapped body hides its size from hyper, which would else send it chunked. A HEAD's
    // empty body keeps the length the bundle set, the GET's (RFC 9110 §8.6).
    let len = r.body().len();
    r.headers_mut().entry(CONTENT_LENGTH).or_insert(len.into());
    let done = Done(clock);
    let wipe = path == "/login";
    Ok(r.map(|b| {
        let b = if wipe {
            Bytes::from_owner(Wiped(b))
        } else {
            Bytes::from(b)
        };
        let body = Full::new(b);
        body.map_frame(move |f| {
            let _ = &done;
            f
        })
        .boxed()
    }))
}

async fn router<P: Platform>(
    sh: &Shared<P>,
    clock: &Clock,
    req: Request<Incoming>,
    ip: IpAddr,
) -> Resp {
    let (parts, body) = req.into_parts();
    // One byte past the cap, so the router sees an oversized body and answers 413.
    let body = Limited::new(body, MAX_BODY + 1).collect().await;
    clock.with(Timers::request_done);
    match body {
        Ok(b) => {
            let b = b.to_bytes();
            // The router zeroizes this copy. The collected `Bytes` too, where jdvd owns it alone
            // (several chunks gathered); one that shares hyper's read buffer is left to hyper.
            let req = Request::from_parts(parts, b.to_vec());
            if let Ok(mut b) = b.try_into_mut() {
                b[..].zeroize();
            }
            sh.router.handle(req, ip).await
        }
        Err(_) => error(S::PAYLOAD_TOO_LARGE, "body_too_large"),
    }
}

/// `/ws`: the 101, then (once hyper has written it) authentication, `hello` and the session.
fn ws<P: Platform>(
    sh: &Arc<Shared<P>>,
    slot: &Slot,
    kill: Arc<Notify>,
    clock: Arc<Clock>,
    req: &mut Request<Incoming>,
    peer: IpAddr,
) -> Resp {
    let (resp, upgraded) = match upgrade::accept(req) {
        Ok(ok) => ok,
        Err(refusal) => return refusal,
    };
    let tx = lock(slot).take();
    let sh = sh.clone();
    tokio::spawn(async move {
        let (Ok(ws), Some(tx)) = (upgraded.await, tx) else {
            return;
        };
        // The 101 is flushed and the stream handed over: the WebSocket's own limits from here.
        clock.with(Timers::upgraded);
        let run = handshake::run(
            ws,
            &sh.router.tokens,
            sh.cap,
            sh.reg.config().audio,
            sh.reg.config().clipboard,
            tx,
            sh.origin,
            peer,
        );
        // Evicted while unauthenticated: dropping the handshake closes the connection.
        let neg = tokio::select! { _ = kill.notified() => None, n = run => n };
        if let Some((ws, n)) = neg {
            sessions::serve(ws, n, sh.reg.clone()).await;
        }
    });
    resp
}

#[cfg(test)]
pub(crate) mod tests {
    // Off Unix, the helpers of the Unix-only tests below go unused.
    #![cfg_attr(not(unix), allow(dead_code, unused_imports))]
    use super::*;
    #[cfg(unix)]
    use jdv_platform_linux::pam::{AuthError, PamBackend};
    #[cfg(feature = "webtransport")]
    use jdv_transport::wt_config::server_config;
    use std::fs;
    use std::path::Path;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;
    use tokio_rustls::TlsConnector;
    use tokio_rustls::client::TlsStream;
    use tokio_rustls::rustls::pki_types::pem::PemObject;
    use tokio_rustls::rustls::pki_types::{CertificateDer, ServerName};
    use tokio_rustls::rustls::{ClientConfig, RootCertStore};
    #[cfg(feature = "webtransport")]
    use wtransport::{Endpoint, Identity};

    /// An owner whose `Drop` records whether its bytes were all zero by then.
    struct Probe(Vec<u8>, Arc<Mutex<Option<bool>>>);

    impl AsRef<[u8]> for Probe {
        fn as_ref(&self) -> &[u8] {
            &self.0
        }
    }

    impl AsMut<[u8]> for Probe {
        fn as_mut(&mut self) -> &mut [u8] {
            &mut self.0
        }
    }

    impl Drop for Probe {
        fn drop(&mut self) {
            *lock(&self.1) = Some(self.0.iter().all(|&b| b == 0));
        }
    }

    /// The `/login` body's owner is zeroed once its last `Bytes` handle drops, not before.
    #[test]
    fn wiped_zeroes_its_bytes_once_the_last_handle_drops() {
        let seen = Arc::new(Mutex::new(None));
        let body = Bytes::from_owner(Wiped(Probe(b"token".to_vec(), seen.clone())));
        let clone = body.clone();
        drop(body);
        assert_eq!(*lock(&seen), None);
        assert_eq!(&clone[..], b"token");
        drop(clone);
        assert_eq!(*lock(&seen), Some(true));
    }

    #[test]
    fn cisco_line_only_with_h264() {
        let p = std::env::temp_dir().join(format!("jdvd-cisco-{}", std::process::id()));
        fs::write(&p, b"fake openh264").unwrap();
        let sha: String = <sha2::Sha256 as sha2::Digest>::digest(b"fake openh264")
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let on = Capability::detect(&p, &sha);
        fs::remove_file(&p).unwrap();
        assert_eq!(
            h264_notice(&on),
            Some("H.264 is on: OpenH264 Video Codec provided by Cisco Systems, Inc.")
        );
        assert_eq!(h264_notice(&Capability::detect(&p, &sha)), None);
    }

    struct Fx {
        addr: SocketAddr,
        client: TlsConnector,
        dir: PathBuf,
    }

    fn trusting(cert: &Path) -> TlsConnector {
        let mut roots = RootCertStore::empty();
        for c in CertificateDer::pem_file_iter(cert).unwrap() {
            roots.add(c.unwrap()).unwrap();
        }
        let cfg = ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        TlsConnector::from(Arc::new(cfg))
    }

    /// A server on 127.0.0.1:0 with a bundle; `operator` serves a certificate of the test's own.
    #[cfg(unix)]
    async fn start(name: &str, operator: bool) -> Fx {
        start_with(name, operator, &[]).await
    }

    /// The test's own uid, the bundle's `expected_uid` in tests.
    #[cfg(unix)]
    fn me() -> u32 {
        rustix::process::getuid().as_raw()
    }

    /// Writes `body` to `p`, mode 0644 whatever the umask, so the bundle loads.
    #[cfg(unix)]
    fn put(p: &Path, body: &[u8]) {
        use std::os::unix::fs::PermissionsExt;
        fs::write(p, body).unwrap();
        fs::set_permissions(p, fs::Permissions::from_mode(0o644)).unwrap();
    }

    /// The test's config: a bundle (`index.html`, `app.js` and `extra`) under `dir/web`, mode 0755.
    #[cfg(unix)]
    fn config(dir: &Path, extra: &[(&str, Vec<u8>)]) -> Config {
        use std::os::unix::fs::PermissionsExt;
        let web = dir.join("web");
        fs::create_dir_all(&web).unwrap();
        fs::set_permissions(&web, fs::Permissions::from_mode(0o755)).unwrap();
        put(&web.join("index.html"), b"<p>hi</p>");
        put(&web.join("app.js"), b"let x;");
        for (n, body) in extra {
            let p = web.join(n);
            let parent = p.parent().unwrap();
            fs::create_dir_all(parent).unwrap();
            fs::set_permissions(parent, fs::Permissions::from_mode(0o755)).unwrap();
            put(&p, body);
        }
        Config {
            listen: vec!["127.0.0.1:0".parse().unwrap()],
            tls_dir: dir.join("tls"),
            openh264_path: dir.join("none"),
            web_dir: web,
            web_uid: me(),
            // Never the host's own logo: one inside the test's directory, absent unless a test writes it.
            brand_logo: dir.join("branding/logo.png"),
            agent_path: dir.join("agent"),
            source_url: "https://example.test/jdv-fork".to_owned(),
            // Never the host's own file: absent unless a test writes it.
            licenses_path: dir.join("share/licenses.txt"),
            // alice has no passwd entry on the test host, nor a group.
            account_of: |name| Ok((name.to_owned(), 1000)),
            allow_groups: None,
            ..Default::default()
        }
    }

    /// [`start`] with `extra` files in the bundle, which is loaded once at start.
    #[cfg(unix)]
    async fn start_with(name: &str, operator: bool, extra: &[(&str, Vec<u8>)]) -> Fx {
        let dir = std::env::temp_dir().join(format!("jdvd-server-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let cfg = config(&dir, extra);
        launch(dir, cfg, operator).await
    }

    /// Serves `cfg`, made under `dir` by [`config`]; `operator` as for [`start`].
    #[cfg(unix)]
    async fn launch(dir: PathBuf, cfg: Config, operator: bool) -> Fx {
        launch_with(dir, cfg, operator, Pam::new(Arc::new(TestPam))).await
    }

    /// [`launch`] on `pam`.
    #[cfg(unix)]
    async fn launch_with(dir: PathBuf, cfg: Config, operator: bool, pam: Pam) -> Fx {
        let tls_dir = dir.join("tls");
        let (tls_cert, trusted) = if operator {
            let (c, k) = operator_pair(&dir);
            (Some((c.clone(), k)), c)
        } else {
            tls::server_config(None, &tls_dir, &cfg.listen).unwrap(); // makes the pair the test trusts
            (None, tls_dir.join("cert.pem"))
        };
        let cfg = Config { tls_cert, ..cfg };
        let listener = if cfg.webtransport {
            tcp_and_udp().await.0 // the UDP socket is dropped here, for serve to bind
        } else {
            TcpListener::bind(cfg.listen[0]).await.unwrap()
        };
        let addr = listener.local_addr().unwrap();
        tokio::spawn(serve(listener, cfg, Unsupported, pam));
        Fx {
            addr,
            client: trusting(&trusted),
            dir,
        }
    }

    /// An operator's certificate and key for `localhost` (ECDSA P-256), written under `dir`, complete on return.
    /// Valid for under 14 days, so a WebTransport client may pin it by hash.
    fn operator_pair(dir: &Path) -> (PathBuf, PathBuf) {
        let mut params = rcgen::CertificateParams::new(vec!["localhost".to_owned()]).unwrap();
        params.not_before = time::OffsetDateTime::now_utc() - time::Duration::hours(1);
        params.not_after = params.not_before + time::Duration::days(13);
        let key = rcgen::KeyPair::generate().unwrap();
        let (c, k) = (dir.join("op-cert.pem"), dir.join("op-key.pem"));
        fs::write(&c, params.self_signed(&key).unwrap().pem()).unwrap();
        fs::write(&k, key.serialize_pem()).unwrap();
        // jdvd refuses a key that group or others can use.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&k, fs::Permissions::from_mode(0o600)).unwrap();
        }
        (c, k)
    }

    /// A TCP listener on a port of 127.0.0.1 that is free on UDP too, and that UDP port, held.
    /// With `--webtransport` jdvd binds UDP on its TCP port, and another test's UDP
    /// socket may hold that number: such a port is passed over, not retried (#1546).
    async fn tcp_and_udp() -> (TcpListener, std::net::UdpSocket) {
        loop {
            let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
            match std::net::UdpSocket::bind(tcp.local_addr().unwrap()) {
                Ok(udp) => return (tcp, udp),
                Err(e) if e.kind() == io::ErrorKind::AddrInUse => {}
                Err(e) => panic!("udp: {e}"),
            }
        }
    }

    async fn connect(f: &Fx) -> TlsStream<TcpStream> {
        let tcp = TcpStream::connect(f.addr).await.unwrap();
        let name = ServerName::try_from("localhost").unwrap();
        f.client.connect(name, tcp).await.unwrap()
    }

    /// The PAM test backend: `alice` with `pw` gets in, nothing else does.
    pub(crate) struct TestPam;
    #[cfg(unix)]
    impl PamBackend for TestPam {
        fn authenticate(&self, user: &str, password: &[u8]) -> Result<(), AuthError> {
            match (user, password) {
                ("alice", b"pw") => Ok(()),
                _ => Err(AuthError::Denied),
            }
        }
    }

    /// The whole response as sent, to `req` with `Connection: close`.
    async fn send_raw(f: &Fx, line: &str, headers: &str, body: &str) -> String {
        let mut t = connect(f).await;
        let req = format!(
            "{line} HTTP/1.1\r\nHost: localhost\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        t.write_all(req.as_bytes()).await.unwrap();
        let mut out = Vec::new();
        let _ = t.read_to_end(&mut out).await;
        String::from_utf8_lossy(&out).into_owned()
    }

    /// The whole response (lower-cased), to `req` with `Connection: close`.
    async fn send(f: &Fx, line: &str, headers: &str, body: &str) -> String {
        send_raw(f, line, headers, body).await.to_ascii_lowercase()
    }

    /// The two CSPs, written out here, not taken from headers.rs.
    const CSP_APP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; \
        connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";
    const CSP_OTHER: &str =
        "default-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

    /// Asserts that the head of `res` carries the header set once each, with `csp`, and HSTS
    /// exactly when `hsts`.
    fn assert_set(res: &str, csp: &str, hsts: bool) {
        let head = &res[..res.find("\r\n\r\n").expect("a response head")];
        let fields: Vec<(String, &str)> = (head.lines().skip(1))
            .map(|l| l.split_once(':').unwrap())
            .map(|(n, v)| (n.to_ascii_lowercase(), v.trim()))
            .collect();
        let values = |name: &str| -> Vec<&str> {
            (fields.iter().filter(|(n, _)| n == name))
                .map(|(_, v)| *v)
                .collect()
        };
        let perms = "camera=(), microphone=(), geolocation=(), payment=(), usb=()";
        for (name, value) in [
            ("content-security-policy", csp),
            ("x-content-type-options", "nosniff"),
            ("x-frame-options", "DENY"),
            ("referrer-policy", "no-referrer"),
            ("cross-origin-opener-policy", "same-origin"),
            ("cross-origin-resource-policy", "same-origin"),
            ("permissions-policy", perms),
            ("cache-control", "no-store"),
        ] {
            assert_eq!(values(name), [value], "{name} in {head}");
        }
        let sts = values("strict-transport-security");
        let want: &[&str] = if hsts { &["max-age=86400"] } else { &[] };
        assert_eq!(sts, want, "{head}");
    }

    /// The 101's head (as sent) to an upgrade of `/ws` that offers `permessage-deflate`.
    async fn upgrade_offering_deflate(f: &Fx) -> String {
        let key = data_encoding::BASE64.encode(&[7u8; 16]);
        let req = format!(
            "GET /ws HTTP/1.1\r\nHost: localhost\r\nOrigin: https://localhost\r\nUpgrade: websocket\r\nConnection: upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Extensions: permessage-deflate; client_max_window_bits\r\n\r\n"
        );
        let mut t = connect(f).await;
        t.write_all(req.as_bytes()).await.unwrap();
        let mut got = Vec::new();
        while !got.ends_with(b"\r\n\r\n") {
            got.push(t.read_u8().await.unwrap());
        }
        String::from_utf8(got).unwrap()
    }

    /// Through the service: every route, error and refusal carries
    /// the header set, the app page its own CSP, and the 101 no extension.
    #[cfg(unix)]
    #[tokio::test]
    async fn every_response_carries_the_security_headers() {
        let (f, op) = (start("hdrs", false).await, start("hdrs-op", true).await);
        let json = "origin: https://localhost\r\ncontent-type: application/json\r\n";
        let creds = |p: &str| format!(r#"{{"user":"alice","password":"{p}"}}"#);
        let pad = format!("{json}x-pad: {}\r\n", "x".repeat(8 * 1024));
        let cases: [(&str, &str, String, &str, &str); 9] = [
            ("GET /", "", String::new(), "200", CSP_APP),
            ("GET /index.html", "", String::new(), "200", CSP_APP),
            ("POST /login", json, creds("pw"), "200", CSP_OTHER),
            ("POST /login", json, creds("bad"), "401", CSP_OTHER),
            ("GET /source", "", String::new(), "200", CSP_OTHER),
            ("GET /licenses", "", String::new(), "200", CSP_OTHER),
            ("GET /missing.js", "", String::new(), "404", CSP_OTHER),
            ("GET /login", "", String::new(), "405", CSP_OTHER),
            // Read whole (one byte past the cap), so the close can't reset the reply.
            (
                "POST /login",
                json,
                "a".repeat(MAX_BODY + 1),
                "413",
                CSP_OTHER,
            ),
        ];
        for (fx, hsts) in [(&f, false), (&op, true)] {
            for (line, headers, body, status, csp) in &cases {
                let res = send_raw(fx, line, headers, body).await;
                assert!(
                    res.starts_with(&format!("HTTP/1.1 {status}")),
                    "{line}: {res}"
                );
                assert_set(&res, csp, hsts);
            }
            // An over-long head is hyper's own 431 now, outside the set (protocol
            // §3.1); the router's 431 is covered by login.rs's direct test.
            let res = send_raw(fx, "POST /login", &pad, &creds("pw")).await;
            assert!(res.starts_with("HTTP/1.1 431"), "{res}");
            assert!(!res.to_ascii_lowercase().contains("cache-control"), "{res}");
            let head = upgrade_offering_deflate(fx).await;
            assert!(head.starts_with("HTTP/1.1 101"), "{head}");
            assert!(
                !head
                    .to_ascii_lowercase()
                    .contains("sec-websocket-extensions")
            );
            assert_set(&head, CSP_OTHER, hsts);
        }
    }

    /// #1145: hyper caps the head at 8 KiB while it reads it, so an over-long one
    /// never reaches the router; one under the cap still logs in.
    #[cfg(unix)]
    #[tokio::test]
    async fn an_over_long_head_is_refused_while_hyper_reads_it() {
        let f = start("head-cap", false).await;
        let json = "origin: https://localhost\r\ncontent-type: application/json\r\n";
        let creds = r#"{"user":"alice","password":"pw"}"#;
        let pad = |kib: usize| format!("{json}x-pad: {}\r\n", "x".repeat(kib * 1024));
        let big = send(&f, "POST /login", &pad(9), creds).await;
        assert!(big.starts_with("http/1.1 431"), "{big}");
        assert!(!big.contains("cache-control"), "{big}");
        assert!(!big.contains("headers_too_large"), "{big}");
        let ok = send(&f, "POST /login", &pad(7), creds).await;
        assert!(ok.starts_with("http/1.1 200"), "{ok}");
        assert!(ok.contains(r#"{"token":""#), "{ok}");
    }

    /// #1215: with hyper's buffer capped at 32 KiB, 1,000 small requests pipelined
    /// in one write (over 32 KiB) are each still answered, in order, with the header set.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_thousand_pipelined_requests_are_each_answered_in_order() {
        let f = start("pipeline-1000", false).await;
        let (mut rd, mut wr) = tokio::io::split(connect(&f).await);
        let get = "GET /source HTTP/1.1\r\nHost: localhost\r\n\r\n";
        let last = "GET /source HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
        let pipeline = format!("{}{last}", get.repeat(999));
        assert!(pipeline.len() > 32 * 1024);
        let writer = tokio::spawn(async move {
            wr.write_all(pipeline.as_bytes()).await.unwrap();
            wr // kept open: the server closes after the last response
        });
        let mut out = Vec::new();
        rd.read_to_end(&mut out).await.unwrap();
        let _ = writer.await.unwrap();
        let want = tls::source_body("https://example.test/jdv-fork");
        let mut rest = &out[..];
        for n in 0..1000 {
            let end = rest.windows(4).position(|w| w == b"\r\n\r\n");
            let end = end.unwrap_or_else(|| panic!("response {n}: no head")) + 4;
            let head = std::str::from_utf8(&rest[..end]).unwrap();
            assert!(head.starts_with("HTTP/1.1 200"), "response {n}: {head}");
            assert_set(head, CSP_OTHER, false);
            let len: usize = (head.lines())
                .find_map(|l| {
                    l.to_ascii_lowercase()
                        .strip_prefix("content-length:")?
                        .trim()
                        .parse()
                        .ok()
                })
                .unwrap_or_else(|| panic!("response {n}: no content-length"));
            assert_eq!(&rest[end..end + len], want.as_bytes(), "response {n}");
            rest = &rest[end + len..];
        }
        assert!(rest.is_empty(), "nothing past the 1,000th response");
    }

    async fn get(f: &Fx, path: &str) -> String {
        send(f, &format!("GET {path}"), "", "").await
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn routes_answer_and_every_response_is_no_store() {
        let f = start("routes", false).await;
        let (index, js) = (get(&f, "/").await, get(&f, "/app.js").await);
        assert!(index.starts_with("http/1.1 200") && index.ends_with("<p>hi</p>"));
        assert!(js.starts_with("http/1.1 200") && js.ends_with("let x;"));
        let source = get(&f, "/source").await;
        assert!(
            source.starts_with("http/1.1 200")
                && source.contains("repository: https://example.test/jdv-fork\n")
        );
        assert!(get(&f, "/../etc/passwd").await.starts_with("http/1.1 404"));
        let missing = get(&f, "/missing.js").await;
        assert!(missing.starts_with("http/1.1 404"));
        let bad = "origin: https://evil.test\r\ncontent-type: application/json\r\n";
        let login = send(&f, "POST /login", bad, "{}").await;
        assert!(login.starts_with("http/1.1 403"), "{login}");
        for r in [&index, &js, &source, &missing, &login] {
            assert!(r.contains("cache-control: no-store"), "{r}");
        }
        // The key is made at run time, not written as a literal.
        let key = data_encoding::BASE64.encode(&[7u8; 16]);
        let upgrade = format!(
            "origin: https://localhost\r\nupgrade: websocket\r\nconnection: upgrade\r\nsec-websocket-version: 13\r\nsec-websocket-key: {key}\r\n"
        );
        let mut t = connect(&f).await;
        let req = format!("GET /ws HTTP/1.1\r\nHost: localhost\r\n{upgrade}\r\n");
        t.write_all(req.as_bytes()).await.unwrap();
        let mut head = [0u8; 12];
        t.read_exact(&mut head).await.unwrap();
        assert_eq!(&head, b"HTTP/1.1 101");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn operator_certificate_is_served_as_given() {
        let f = start("operator", true).await;
        // The client trusts only the operator's certificate, so the handshake proves it was served.
        assert!(get(&f, "/source").await.starts_with("http/1.1 200"));
        assert!(!f.dir.join("tls").exists(), "no self-signed pair was made");
    }

    /// The value of header `name` in the head of `res` as sent.
    fn field<'a>(res: &'a str, name: &str) -> Option<&'a str> {
        let head = &res[..res.find("\r\n\r\n")?];
        (head.lines().filter_map(|l| l.split_once(':')))
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.trim())
    }

    /// A HEAD of a bundle file once sent `Content-Length: 0`. RFC 9110
    /// §8.6: a HEAD's `Content-Length` is the one the GET would send, with no body after the head.
    #[cfg(unix)]
    #[tokio::test]
    async fn head_sends_the_content_length_of_the_get() {
        let f = start("head-length", false).await;
        for path in ["/", "/index.html"] {
            let get = send_raw(&f, &format!("GET {path}"), "", "").await;
            let head = send_raw(&f, &format!("HEAD {path}"), "", "").await;
            assert!(head.starts_with("HTTP/1.1 200"), "{head}");
            assert!(head.ends_with("\r\n\r\n"), "no body: {head}");
            assert_eq!(field(&get, "content-length"), Some("9"), "{get}");
            assert_eq!(field(&head, "content-length"), Some("9"), "{head}");
        }
    }

    /// The bundle loaded at start is what is served, from memory,
    /// each file with its `Content-Type` and the header set; a name it lacks gets 404.
    #[cfg(unix)]
    #[tokio::test]
    async fn the_bundle_is_served_with_its_types_and_the_headers() {
        let f = start("bundle", false).await;
        let page = send_raw(&f, "GET /?codec=vp9", "", "").await;
        assert!(page.starts_with("HTTP/1.1 200") && page.ends_with("<p>hi</p>"));
        let html = Some("text/html; charset=utf-8");
        assert_eq!(field(&page, "content-type"), html);
        assert_set(&page, CSP_APP, false);
        let head = send_raw(&f, "HEAD /index.html", "", "").await;
        assert_eq!(field(&head, "content-type"), html);
        assert_set(&head, CSP_APP, false);
        let js = send_raw(&f, "GET /app.js", "", "").await;
        assert!(js.starts_with("HTTP/1.1 200") && js.ends_with("let x;"));
        let ct = Some("text/javascript; charset=utf-8");
        assert_eq!(field(&js, "content-type"), ct);
        assert_set(&js, CSP_OTHER, false);
        // Loaded once: a file added after the start is never read.
        put(&f.dir.join("web/late.js"), b"late");
        for line in ["GET /late.js", "GET /missing.js", "GET /%61pp.js"] {
            let res = send_raw(&f, line, "", "").await;
            assert!(res.starts_with("HTTP/1.1 404"), "{line}: {res}");
            assert_set(&res, CSP_OTHER, false);
        }
        let post = send_raw(&f, "POST /", "", "").await;
        assert!(post.starts_with("HTTP/1.1 405"), "{post}");
        assert_eq!(field(&post, "allow"), Some("GET, HEAD"));
        assert_set(&post, CSP_OTHER, false);
    }

    /// `/branding/logo` is served from memory under the default set; only that exact
    /// name answers.
    #[cfg(unix)]
    #[tokio::test]
    async fn the_sign_in_logo_is_served_under_the_default_headers() {
        let svg = b"<svg/>".to_vec();
        let f = start_with("brand", false, &[("branding/logo.svg", svg)]).await;
        let res = send_raw(&f, "GET /branding/logo", "", "").await;
        assert!(
            res.starts_with("HTTP/1.1 200") && res.ends_with("<svg/>"),
            "{res}"
        );
        assert_eq!(field(&res, "content-type"), Some("image/svg+xml"));
        assert_set(&res, CSP_OTHER, false);
        for line in ["GET /branding/logo.png", "GET /branding/%6cogo"] {
            let res = send_raw(&f, line, "", "").await;
            assert!(res.starts_with("HTTP/1.1 404"), "{line}: {res}");
        }
    }

    /// Makes `dir`, mode 0755 whatever the umask, so the licences file's directory passes.
    #[cfg(unix)]
    fn mkdir(dir: &Path) {
        use std::os::unix::fs::PermissionsExt;
        fs::create_dir_all(dir).unwrap();
        fs::set_permissions(dir, fs::Permissions::from_mode(0o755)).unwrap();
    }

    /// A licences file with a non-ASCII byte, as the package writes it.
    const NOTICES: &str = "JollyDV\n====\nzlib: Copyright \u{a9} Jean-loup Gailly\n";

    /// `/licenses` serves the file read at start, as read, with
    /// `text/plain; charset=utf-8` and the headers `/source` gets.
    #[cfg(unix)]
    #[tokio::test]
    async fn licenses_serves_the_file_read_at_start() {
        let dir = std::env::temp_dir().join(format!("jdvd-server-lic-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let cfg = config(&dir, &[]);
        mkdir(&dir.join("share"));
        put(&cfg.licenses_path, NOTICES.as_bytes());
        let f = launch(dir, cfg, false).await;
        let res = send_raw(&f, "GET /licenses", "", "").await;
        assert!(res.starts_with("HTTP/1.1 200"), "{res}");
        assert_eq!(res.split_once("\r\n\r\n").unwrap().1, NOTICES);
        let text = Some("text/plain; charset=utf-8");
        assert_eq!(field(&res, "content-type"), text);
        assert_set(&res, CSP_OTHER, false);
        // Read once: a change after the start is never seen.
        put(&f.dir.join("share/licenses.txt"), b"late");
        assert!(
            send_raw(&f, "GET /licenses", "", "")
                .await
                .ends_with(NOTICES)
        );
    }

    /// Without the file, the fallback; HEAD and POST fall through as `/source`'s do.
    #[cfg(unix)]
    #[tokio::test]
    async fn licenses_without_the_file_serves_the_fallback() {
        let f = start("lic-missing", false).await;
        let res = send_raw(&f, "GET /licenses", "", "").await;
        assert!(res.starts_with("HTTP/1.1 200"), "{res}");
        assert!(res.ends_with(LICENSES_FALLBACK), "{res}");
        // The served text says JollyDV, from its first line to its last.
        let body = res.split_once("\r\n\r\n").unwrap().1;
        assert!(body.starts_with("JollyDV\n"), "{body}");
        assert!(body.ends_with("\nThe third-party notices ship with the JollyDV package.\n"));
        for method in ["HEAD", "POST"] {
            let lic = send_raw(&f, &format!("{method} /licenses"), "", "").await;
            let src = send_raw(&f, &format!("{method} /source"), "", "").await;
            let status = |r: &str| r.lines().next().unwrap().to_owned();
            assert_eq!(status(&lic), status(&src), "{method}");
            assert_eq!(field(&lic, "allow"), field(&src, "allow"), "{method}");
            assert_set(&lic, CSP_OTHER, false);
        }
    }

    /// The fallback holds the licences file's first three lines, then its own two, word for word:
    /// JollyDV, Apache-2.0 and the JollyDV authors.
    #[test]
    fn the_licenses_fallback_is_the_spec_text() {
        let lines: Vec<&str> = LICENSES_FALLBACK.lines().collect();
        assert_eq!(
            lines,
            [
                "JollyDV",
                "Copyright (C) 2026 the JollyDV authors",
                "JollyDV comes with ABSOLUTELY NO WARRANTY. It is free software: you may share and \
                 change it under the Apache License, Version 2.0.",
                "The licence text: https://www.apache.org/licenses/LICENSE-2.0",
                "The third-party notices ship with the JollyDV package.",
            ]
        );
    }

    /// The fallback's first three lines are the ones `build-deb.sh` writes at the top of
    /// the licences file, each a quoted `printf` argument there.
    #[test]
    fn the_fallbacks_first_three_lines_are_the_packages() {
        let script = include_str!("../../jdv-platform-linux/deb/build-deb.sh");
        for line in LICENSES_FALLBACK.lines().take(3) {
            assert!(
                script.contains(&format!("'{line}'")),
                "build-deb.sh lacks {line:?}"
            );
        }
    }

    /// A refused file serves the fallback with one warning, a missing one without; a bad
    /// file never fails the start (the body is always there).
    #[cfg(unix)]
    #[test]
    fn a_refused_licenses_file_serves_the_fallback_with_one_warning() {
        use crate::log::capture;
        use std::os::unix::fs::{PermissionsExt, symlink};
        type Spoil = fn(&Path, &Path);
        let cases: [(&str, Spoil, bool); 6] = [
            ("good", |_, f| put(f, NOTICES.as_bytes()), false),
            ("missing", |_, _| {}, false),
            (
                "over 4 MiB",
                |_, f| put(f, &vec![b'a'; LICENSES_MAX_BYTES as usize + 1]),
                true,
            ),
            ("not UTF-8", |_, f| put(f, b"JDV \xff\xfe\n"), true),
            (
                "group-writable",
                |_, f| {
                    put(f, NOTICES.as_bytes());
                    fs::set_permissions(f, fs::Permissions::from_mode(0o664)).unwrap();
                },
                true,
            ),
            (
                "symlink to a good file",
                |d, f| {
                    put(&d.join("real.txt"), NOTICES.as_bytes());
                    symlink(d.join("real.txt"), f).unwrap();
                },
                true,
            ),
        ];
        for (i, (case, spoil, warns)) in cases.into_iter().enumerate() {
            let d = std::env::temp_dir().join(format!("jdvd-lic-{i}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&d);
            mkdir(&d);
            let f = d.join("licenses.txt");
            spoil(&d, &f);
            capture::start();
            let body = licenses(&f, me());
            let logged = capture::take();
            let want = if case == "good" {
                NOTICES
            } else {
                LICENSES_FALLBACK
            };
            assert_eq!(body, want.as_bytes(), "{case}");
            assert_eq!(logged.len(), usize::from(warns), "{case}: {logged:?}");
            if warns {
                assert!(logged[0].starts_with("WARN "), "{case}: {logged:?}");
                assert!(logged[0].contains("licenses.txt"), "{case}: {logged:?}");
            }
            fs::remove_dir_all(&d).unwrap();
        }
    }

    /// A bundle that fails a check refuses the start, naming the path, before a
    /// self-signed pair is made; production expects uid 0.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_bundle_load_error_refuses_start() {
        assert_eq!(Config::default().web_uid, 0);
        let dir = std::env::temp_dir().join(format!("jdvd-server-refused-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let cfg = config(&dir, &[]);
        let web = cfg.web_dir.clone();
        let cfg = Config {
            web_uid: me().wrapping_add(1),
            ..cfg
        };
        let listener = TcpListener::bind(cfg.listen[0]).await.unwrap();
        let pam = Pam::new(Arc::new(TestPam));
        let refused = serve(listener, cfg, Unsupported, pam);
        let e = tokio::time::timeout(Duration::from_secs(5), refused)
            .await
            .expect("refused at once")
            .unwrap_err();
        assert!(e.to_string().contains(&web.display().to_string()), "{e}");
        assert!(!dir.join("tls").exists(), "no self-signed pair was made");
        fs::remove_dir_all(&dir).unwrap();
    }

    /// `ready` is called once the bundle is loaded and the TLS configuration made, and never
    /// when the load is refused.
    #[cfg(unix)]
    #[tokio::test]
    async fn ready_comes_after_the_load() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let dir = std::env::temp_dir().join(format!("jdvd-server-ready-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let cfg = config(&dir, &[]);
        let refused = Config {
            web_uid: me().wrapping_add(1),
            ..config(&dir, &[])
        };
        let called = AtomicBool::new(false);
        let listener = TcpListener::bind(cfg.listen[0]).await.unwrap();
        let pam = Pam::new(Arc::new(TestPam));
        let e = serve_with(
            vec![listener],
            None,
            refused,
            Unsupported,
            pam,
            std::future::pending(),
            || called.store(true, Ordering::Relaxed),
        );
        e.await.unwrap_err();
        assert!(
            !called.load(Ordering::Relaxed),
            "ready after a refused load"
        );
        let (go, stop) = oneshot::channel::<()>();
        let go = std::cell::Cell::new(Some(go));
        let listener = TcpListener::bind(cfg.listen[0]).await.unwrap();
        let pam = Pam::new(Arc::new(TestPam));
        let ready = || {
            called.store(true, Ordering::Relaxed);
            drop(go.take());
        };
        let stop = async { drop(stop.await) };
        let served = serve_with(vec![listener], None, cfg, Unsupported, pam, stop, ready);
        let served = tokio::time::timeout(Duration::from_secs(5), served).await;
        served.expect("stopped at once").expect("served");
        assert!(called.load(Ordering::Relaxed), "ready after the load");
        fs::remove_dir_all(&dir).unwrap();
    }

    /// Every listen address is served: two addresses both answer `/`, and the stop closes both.
    #[cfg(unix)]
    #[tokio::test]
    async fn two_listen_addresses_both_answer() {
        let dir = std::env::temp_dir().join(format!("jdvd-server-two-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let cfg = config(&dir, &[]);
        tls::server_config(None, &cfg.tls_dir, &cfg.listen).unwrap(); // makes the pair the test trusts
        let client = trusting(&cfg.tls_dir.join("cert.pem"));
        let lo: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let listeners = bind_all(&[lo, lo], true, TcpListener::bind).await.unwrap();
        let addrs: Vec<_> = listeners.iter().map(|l| l.local_addr().unwrap()).collect();
        assert_eq!(addrs.len(), 2);
        let (go, stop) = oneshot::channel::<()>();
        let stop = async { drop(stop.await) };
        let pam = Pam::new(Arc::new(TestPam));
        let served = serve_with(listeners, None, cfg, Unsupported, pam, stop, || {});
        let served = tokio::spawn(served);
        for &addr in &addrs {
            let (client, dir) = (client.clone(), dir.clone());
            let res = send(&Fx { addr, client, dir }, "GET /", "", "").await;
            assert!(res.starts_with("http/1.1 200"), "{addr}: {res}");
        }
        drop(go);
        served.await.unwrap().unwrap();
        for addr in addrs {
            let e = TcpStream::connect(addr).await.unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::ConnectionRefused, "{addr}");
        }
        fs::remove_dir_all(&dir).unwrap();
    }

    /// The IPv4 and the IPv6 wildcard address bind on one port, as `--listen` may name them, and both answer: an
    /// IPv6 listener takes IPv6 only, whatever the host's setting.
    #[cfg(unix)]
    #[tokio::test]
    async fn both_wildcard_addresses_bind_on_one_port() {
        use std::net::{Ipv4Addr, Ipv6Addr};
        // A host with no IPv6 has nothing to bind here.
        if std::net::TcpListener::bind((Ipv6Addr::LOCALHOST, 0)).is_err() {
            return;
        }
        let dir = std::env::temp_dir().join(format!("jdvd-server-any-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let cfg = config(&dir, &[]);
        tls::server_config(None, &cfg.tls_dir, &cfg.listen).unwrap(); // makes the pair the test trusts
        let client = trusting(&cfg.tls_dir.join("cert.pem"));
        let v4 = bind_tcp((Ipv4Addr::UNSPECIFIED, 0).into()).await.unwrap();
        let port = v4.local_addr().unwrap().port();
        let v6 = [(Ipv6Addr::UNSPECIFIED, port).into()];
        let mut listeners = bind_all(&v6, true, bind_tcp).await.unwrap();
        listeners.push(v4);
        let (pam, stop) = (Pam::new(Arc::new(TestPam)), std::future::pending());
        tokio::spawn(serve_with(
            listeners,
            None,
            cfg,
            Unsupported,
            pam,
            stop,
            || {},
        ));
        for ip in [
            IpAddr::from(Ipv4Addr::LOCALHOST),
            Ipv6Addr::LOCALHOST.into(),
        ] {
            let (addr, client, dir) = ((ip, port).into(), client.clone(), dir.clone());
            let res = send(&Fx { addr, client, dir }, "GET /", "", "").await;
            assert!(res.starts_with("http/1.1 200"), "{ip}: {res}");
        }
        fs::remove_dir_all(&dir).unwrap();
    }

    /// An address already in use fails the start with that address in the error, and the address bound before
    /// it is not left listening.
    #[tokio::test]
    async fn an_address_in_use_fails_the_start_and_nothing_stays_bound() {
        let taken = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let taken = taken.local_addr().unwrap();
        let free: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let seen = Mutex::new(Vec::new());
        let bind = async |a| {
            let l = TcpListener::bind(a).await?;
            lock(&seen).push(l.local_addr()?);
            Ok(l)
        };
        let e = bind_all(&[free, taken], true, bind).await.unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::AddrInUse);
        let named = format!("cannot listen on {taken}: ");
        assert!(e.to_string().starts_with(&named), "{e}");
        let first = lock(&seen)[0];
        let e = TcpStream::connect(first).await.unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::ConnectionRefused);
    }

    /// With no `--listen`, an IPv6 loopback address that won't bind is a warning and the IPv4 one serves alone;
    /// the same failure of an address the operator gave is fatal and names it.
    #[tokio::test]
    async fn the_defaults_ipv6_failure_is_not_fatal() {
        let v6 = SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, 0));
        let listen = ["127.0.0.1:0".parse().unwrap(), v6];
        let absent = || io::Error::from(io::ErrorKind::AddrNotAvailable);
        let no_v6 = async |a: SocketAddr| match a.is_ipv6() {
            true => Err(absent()),
            false => TcpListener::bind(a).await,
        };
        crate::log::capture::start();
        let bound = bind_all(&listen, false, &no_v6).await.unwrap();
        assert_eq!(bound.len(), 1);
        let warning = format!(
            "WARN jdv::net: cannot listen on {v6}: {}; serving without it",
            absent()
        );
        assert_eq!(crate::log::capture::take()[0], warning);
        let e = bind_all(&listen, true, &no_v6).await.unwrap_err();
        assert!(e.to_string().contains(&v6.to_string()), "{e}");
    }

    /// The start names each address it listens on, and says how to accept remote connections when every one is
    /// loopback.
    #[tokio::test]
    async fn the_start_logs_each_address_and_says_when_all_are_loopback() {
        let lo: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let line = |l: &TcpListener| {
            let addr = l.local_addr().unwrap();
            format!("INFO jdv::net: listening on tcp {addr}")
        };
        crate::log::capture::start();
        let bound = bind_all(&[lo, lo], true, TcpListener::bind).await.unwrap();
        let mut want: Vec<String> = bound.iter().map(line).collect();
        assert_eq!(want.len(), 2);
        want.push(
            "INFO jdv::net: every listen address is loopback: --listen ADDR:PORT accepts remote connections"
                .to_owned(),
        );
        assert_eq!(crate::log::capture::take(), want);
        let any: SocketAddr = "0.0.0.0:0".parse().unwrap();
        let bound = bind_all(&[lo, any], true, TcpListener::bind).await.unwrap();
        let want: Vec<String> = bound.iter().map(line).collect();
        assert_eq!(crate::log::capture::take(), want);
    }

    /// A server with the operator's pair, `--webtransport` `on` or off.
    #[cfg(unix)]
    async fn wt_start(name: &str, on: bool) -> Fx {
        let dir =
            std::env::temp_dir().join(format!("jdvd-server-wt-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let cfg = Config {
            webtransport: on,
            ..config(&dir, &[])
        };
        launch(dir, cfg, true).await
    }

    /// alice's token from `POST /login`; once it is answered, `serve_with`'s accept loop runs.
    async fn token(f: &Fx) -> [u8; 32] {
        let json = "Origin: https://localhost\r\nContent-Type: application/json\r\n";
        let res = send_raw(
            f,
            "POST /login",
            json,
            r#"{"user":"alice","password":"pw"}"#,
        )
        .await;
        let b64 = res.split_once(r#"{"token":""#).expect(&res).1;
        let tok = data_encoding::BASE64URL_NOPAD.decode(&b64.as_bytes()[..43]);
        tok.unwrap().try_into().unwrap()
    }

    /// Off, the UDP port of the TCP listener stays free.
    #[cfg(unix)]
    #[tokio::test]
    async fn off_binds_no_udp_socket() {
        let f = wt_start("off", false).await;
        token(&f).await;
        std::net::UdpSocket::bind(f.addr).expect("the UDP port is free");
    }

    /// On, UDP is bound on the TCP listener's address and port, and a loopback client
    /// pinned to the operator's certificate reaches `welcome` through `serve`.
    #[cfg(feature = "webtransport")]
    #[cfg(unix)]
    #[tokio::test]
    async fn on_binds_udp_on_the_tcp_port() {
        let f = wt_start("on", true).await;
        let tok = token(&f).await;
        let held = std::net::UdpSocket::bind(f.addr).unwrap_err();
        assert_eq!(held.kind(), io::ErrorKind::AddrInUse, "{held}");
        welcome_pinned(&f, &tok, op_hash(&f).await).await;
    }

    /// The SHA-256 of the operator's certificate in `f`.
    #[cfg(feature = "webtransport")]
    #[cfg(unix)]
    async fn op_hash(f: &Fx) -> wtransport::tls::Sha256Digest {
        let (c, k) = (f.dir.join("op-cert.pem"), f.dir.join("op-key.pem"));
        let id = Identity::load_pemfiles(c, k).await.unwrap();
        id.certificate_chain().as_slice()[0].hash()
    }

    /// A loopback client pinned to `hash` reaches `welcome` through `serve` with `tok`.
    #[cfg(feature = "webtransport")]
    #[cfg(unix)]
    async fn welcome_pinned(f: &Fx, tok: &[u8; 32], hash: wtransport::tls::Sha256Digest) {
        use crate::wt_conn::tests::{AUTH, Wt, msg, welcomed};
        use wtransport::{ClientConfig, endpoint::ConnectOptions};
        let cfg = ClientConfig::builder().with_bind_address("127.0.0.1:0".parse().unwrap());
        let client = Endpoint::client(cfg.with_server_certificate_hashes([hash]).build()).unwrap();
        let url = format!("https://{}{}", f.addr, wt_conn::PATH);
        let o = ConnectOptions::builder(url).add_header("origin", format!("https://{}", f.addr));
        let wait = Duration::from_secs(10);
        let c = tokio::time::timeout(wait, client.connect(o.build())).await;
        let c = c.unwrap().unwrap();
        let live = async { c.open_bi().await.unwrap().await.unwrap() };
        let (mut tx, rx) = tokio::time::timeout(wait, live).await.unwrap();
        tx.write_all(&msg(AUTH, 0, tok)).await.unwrap();
        welcomed(Wt { c, tx, rx }).await;
    }

    /// The hashes `/transports` names, decoded.
    #[cfg(feature = "webtransport")]
    #[cfg(unix)]
    async fn pinned_hashes(f: &Fx) -> Vec<[u8; 32]> {
        let res = send_raw(f, "GET /transports", "", "").await;
        let b64 = body_of(&res).split('"').filter(|s| s.len() == 43);
        let hash = |s: &str| {
            BASE64URL_NOPAD
                .decode(s.as_bytes())
                .unwrap()
                .try_into()
                .unwrap()
        };
        b64.map(hash).collect()
    }

    /// Without the operator's pair the QUIC listener serves a pinned
    /// certificate, `/transports` names its hash, and a client pinned to it reaches `welcome`.
    #[cfg(feature = "webtransport")]
    #[cfg(unix)]
    #[tokio::test]
    async fn self_signed_mode_reaches_welcome() {
        let dir = std::env::temp_dir().join(format!("jdvd-server-wt-pin-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let cfg = Config {
            webtransport: true,
            ..config(&dir, &[])
        };
        let f = launch(dir, cfg, false).await;
        let tok = token(&f).await;
        let hashes = pinned_hashes(&f).await;
        assert_eq!(hashes.len(), 1);
        welcome_pinned(&f, &tok, hashes[0].into()).await;
    }

    /// With two listen addresses WebTransport is on both: `/transports` names the one pinned certificate, and a
    /// session reaches `welcome` on each address's UDP port.
    #[cfg(feature = "webtransport")]
    #[cfg(unix)]
    #[tokio::test]
    async fn webtransport_is_served_on_every_listen_address() {
        let dir = std::env::temp_dir().join(format!("jdvd-server-wt-two-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let cfg = Config {
            webtransport: true,
            ..config(&dir, &[])
        };
        tls::server_config(None, &cfg.tls_dir, &cfg.listen).unwrap(); // makes the pair the test trusts
        let client = trusting(&cfg.tls_dir.join("cert.pem"));
        // Each UDP socket is dropped here, for the start to bind.
        let listeners = vec![tcp_and_udp().await.0, tcp_and_udp().await.0];
        let addrs: Vec<_> = listeners.iter().map(|l| l.local_addr().unwrap()).collect();
        let pam = Pam::new(Arc::new(TestPam));
        let stop = std::future::pending();
        tokio::spawn(serve_with(
            listeners,
            None,
            cfg,
            Unsupported,
            pam,
            stop,
            || {},
        ));
        for addr in addrs {
            let (client, dir) = (client.clone(), dir.clone());
            let f = Fx { addr, client, dir };
            let tok = token(&f).await;
            let hashes = pinned_hashes(&f).await;
            assert_eq!(hashes.len(), 1, "{addr}");
            welcome_pinned(&f, &tok, hashes[0].into()).await;
        }
    }

    /// The operator's certificate is not pinned and never replaced: eight days on,
    /// `/transports` names no hash and the listener still serves the operator's certificate.
    #[cfg(feature = "webtransport")]
    #[cfg(unix)]
    #[tokio::test]
    async fn no_rotation_with_the_operator_certificate() {
        let f = wt_start("no-rotation", true).await;
        let (c, k) = (f.dir.join("op-cert.pem"), f.dir.join("op-key.pem"));
        let addr = "127.0.0.1:0".parse().unwrap();
        let made = wt_server::endpoints(&[addr], true, Some((&c, &k))).await;
        let (_, rotation) = made.unwrap();
        assert!(rotation.is_none());
        token(&f).await;
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(8 * 86_400)).await;
        tokio::time::resume();
        assert!(pinned_hashes(&f).await.is_empty());
        let tok = token(&f).await;
        welcome_pinned(&f, &tok, op_hash(&f).await).await;
    }

    /// The body of `res` as sent.
    fn body_of(res: &str) -> &str {
        res.split_once("\r\n\r\n").expect("a response head").1
    }

    /// Off, `/transports` says `null`, the query ignored; HEAD has the GET's length.
    #[cfg(unix)]
    #[tokio::test]
    async fn transports_null_when_off() {
        let f = wt_start("transports-off", false).await;
        let want = r#"{"webtransport":null}"#;
        let res = send_raw(&f, "GET /transports?x=1", "", "").await;
        assert!(res.starts_with("HTTP/1.1 200"), "{res}");
        assert_eq!(field(&res, "content-type"), Some("application/json"));
        assert_eq!(body_of(&res), want);
        let head = send_raw(&f, "HEAD /transports", "", "").await;
        assert!(head.starts_with("HTTP/1.1 200"), "{head}");
        assert_eq!(body_of(&head), "", "no body");
        let len = want.len().to_string();
        assert_eq!(field(&head, "content-length"), Some(len.as_str()));
    }

    /// On, with the operator's certificate, the list is empty.
    #[cfg(feature = "webtransport")]
    #[cfg(unix)]
    #[tokio::test]
    async fn transports_empty_list_with_operator_cert() {
        let f = wt_start("transports-on", true).await;
        let res = send_raw(&f, "GET /transports", "", "").await;
        assert!(res.starts_with("HTTP/1.1 200"), "{res}");
        assert_eq!(body_of(&res), r#"{"webtransport":{"cert_sha256":[]}}"#);
    }

    /// A hash put in the watch is named, base64url without padding (43 characters).
    #[tokio::test]
    async fn transports_lists_the_hash() {
        let b64 = data_encoding::BASE64URL_NOPAD.encode(&[0xfb; 32]);
        assert_eq!(b64.len(), 43);
        let want = format!(r#"{{"webtransport":{{"cert_sha256":["{b64}"]}}}}"#);
        assert_eq!(transports_body(vec![[0xfb; 32]]).await, want);
    }

    /// Around a rotation both hashes are named, in the watch's order.
    #[tokio::test]
    async fn transports_lists_two_hashes() {
        let b64 = |h| data_encoding::BASE64URL_NOPAD.encode(&[h; 32]);
        let (a, b) = (b64(0xfb), b64(0x04));
        let want = format!(r#"{{"webtransport":{{"cert_sha256":["{a}","{b}"]}}}}"#);
        assert_eq!(transports_body(vec![[0xfb; 32], [0x04; 32]]).await, want);
    }

    /// `GET /transports`' body with `hashes` in the watch.
    async fn transports_body(hashes: Vec<[u8; 32]>) -> String {
        let dir = std::env::temp_dir().join(format!("jdvd-server-wt-hash-{}", std::process::id()));
        let (tx, rx) = tokio::sync::watch::channel(Vec::new());
        tx.send_replace(hashes);
        let mut sh = Shared::bare(&dir);
        sh.transports = Some(rx);
        let (mut t, stream) = tokio::io::duplex(4096);
        let (done, _held) = oneshot::channel();
        let ip = IpAddr::from([127, 0, 0, 1]);
        tokio::spawn(conn(
            Arc::new(sh),
            async { Ok(stream) },
            ip,
            Arc::default(),
            done,
        ));
        let req = "GET /transports HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
        t.write_all(req.as_bytes()).await.unwrap();
        let mut out = String::new();
        let read = t.read_to_string(&mut out);
        tokio::time::timeout(Duration::from_secs(5), read)
            .await
            .unwrap()
            .unwrap();
        body_of(&out).to_owned()
    }

    /// Any method but GET and HEAD gets 405 with `Allow: GET, HEAD`.
    #[cfg(unix)]
    #[tokio::test]
    async fn transports_post_is_405() {
        let f = wt_start("transports-405", false).await;
        for m in ["POST", "PUT", "DELETE", "OPTIONS"] {
            let res = send_raw(&f, &format!("{m} /transports"), "", "").await;
            assert!(res.starts_with("HTTP/1.1 405"), "{m}: {res}");
            assert_eq!(field(&res, "allow"), Some("GET, HEAD"), "{m}");
            assert_set(&res, CSP_OTHER, true);
        }
    }

    /// Protocol §3.1: `/transports` carries the set `/source` does, HSTS only with the
    /// operator's certificate.
    #[cfg(unix)]
    #[tokio::test]
    async fn transports_has_the_default_headers() {
        let f = start("transports-set", false).await;
        let op = start("transports-set-op", true).await;
        for (fx, hsts) in [(&f, false), (&op, true)] {
            for line in ["GET /transports", "HEAD /transports"] {
                let res = send_raw(fx, line, "", "").await;
                assert!(res.starts_with("HTTP/1.1 200"), "{line}: {res}");
                assert_set(&res, CSP_OTHER, hsts);
            }
        }
    }

    /// A UDP port already held refuses the start, naming it, with status 2.
    #[cfg(feature = "webtransport")]
    #[cfg(unix)]
    #[tokio::test]
    async fn udp_bind_failure_is_status_2() {
        let dir = std::env::temp_dir().join(format!("jdvd-server-wt-held-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let cfg = config(&dir, &[]);
        // TCP first, then UDP on its number, both held: binding UDP first left the TCP port
        // free for another test's listener to take (#1546).
        let (listener, _udp) = tcp_and_udp().await;
        let addr = listener.local_addr().unwrap();
        let cfg = Config {
            tls_cert: Some(operator_pair(&dir)),
            webtransport: true,
            ..cfg
        };
        let refused = serve(listener, cfg, Unsupported, Pam::new(Arc::new(TestPam)));
        let e = tokio::time::timeout(Duration::from_secs(5), refused)
            .await
            .expect("refused at once")
            .unwrap_err();
        assert!(no_restart(&e), "{e}");
        assert!(e.to_string().contains(&format!("udp {addr}")), "{e}");
        fs::remove_dir_all(&dir).unwrap();
    }

    /// A build without WebTransport that is handed `webtransport: true` refuses the start, with status 2:
    /// main.rs refuses the flag first, and this is behind it.
    #[cfg(not(feature = "webtransport"))]
    #[cfg(unix)]
    #[tokio::test]
    async fn webtransport_on_is_refused_in_a_build_without_it() {
        let dir = std::env::temp_dir().join(format!("jdvd-server-no-wt-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let cfg = Config {
            webtransport: true,
            ..config(&dir, &[])
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let refused = serve(listener, cfg, Unsupported, Pam::new(Arc::new(TestPam)));
        let e = tokio::time::timeout(Duration::from_secs(5), refused)
            .await
            .expect("refused at once")
            .unwrap_err();
        assert!(no_restart(&e), "{e}");
        let why = "--webtransport on: this build has no WebTransport";
        assert_eq!(e.to_string(), why);
        fs::remove_dir_all(&dir).unwrap();
    }

    /// A key that others can use refuses the start with status 2, which the unit doesn't restart on: started
    /// again, it would only be refused again.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_refused_key_is_status_2() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("jdvd-server-key-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let cfg = config(&dir, &[]);
        let (c, k) = operator_pair(&dir);
        fs::set_permissions(&k, fs::Permissions::from_mode(0o644)).unwrap();
        let cfg = Config {
            tls_cert: Some((c, k.clone())),
            ..cfg
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let refused = serve(listener, cfg, Unsupported, Pam::new(Arc::new(TestPam)));
        let e = tokio::time::timeout(Duration::from_secs(5), refused)
            .await
            .expect("refused at once")
            .unwrap_err();
        assert!(no_restart(&e), "{e}");
        let why = format!(
            "TLS key {} has group or other permission bits (mode 0644)",
            k.display()
        );
        assert!(e.to_string().contains(&why), "{e}");
        fs::remove_dir_all(&dir).unwrap();
    }

    /// The start-up line names the allowed groups, or says every ordinary account may sign in.
    #[cfg(unix)]
    #[test]
    fn the_allow_line_names_the_groups() {
        let all =
            "every account at or above the first ordinary uid may sign in (--allow-all-accounts)";
        assert_eq!(allow_line(None), all);
        let one = ["jdv-users".to_owned()];
        assert_eq!(allow_line(Some(&one)), "members of jdv-users may sign in");
        let two = ["staff".to_owned(), "pupils".to_owned()];
        assert_eq!(
            allow_line(Some(&two)),
            "members of staff, pupils may sign in"
        );
    }

    /// Who may sign in is logged at start, and each allowed group that doesn't exist is warned of.
    #[cfg(unix)]
    #[test]
    fn a_missing_allowed_group_is_warned_of() {
        let id = |a: &[&str]| {
            let out = std::process::Command::new("id").args(a).output().unwrap();
            String::from_utf8(out.stdout).unwrap().trim().to_owned()
        };
        let primary = id(&["-gn", &id(&["-un"])]);
        let groups = [primary.clone(), "jdv-no-such-group-xyz".to_owned()];
        crate::log::capture::start();
        log_allowed(Some(&groups));
        let lines = crate::log::capture::take();
        let want = [
            format!("INFO jdvd::server: members of {primary}, jdv-no-such-group-xyz may sign in"),
            "WARN jdvd::server: the allowed group jdv-no-such-group-xyz doesn't exist: nobody signs in through it"
                .to_owned(),
        ];
        assert_eq!(lines, want);
    }

    /// The start-up line says how many trusted ranges there are, or that there are none.
    #[test]
    fn the_trusted_line_counts_the_ranges() {
        assert_eq!(
            trusted_line(&Trusted::default()),
            "no trusted sources: every address meets the per-source limits"
        );
        let one = Trusted::parse([std::net::Ipv4Addr::new(192, 0, 2, 0).to_string()]).unwrap();
        assert_eq!(trusted_line(&one), "trusted sources: 1 range");
        let a = format!("{}/24", std::net::Ipv4Addr::new(192, 0, 2, 0));
        let two = Trusted::parse([a, std::net::Ipv6Addr::LOCALHOST.to_string()]).unwrap();
        assert_eq!(trusted_line(&two), "trusted sources: 2 ranges");
    }

    /// A range wider than a /8 or a /32 gets its own warning at start, naming it and what its sources skip.
    #[test]
    fn a_wide_trusted_range_is_warned_about() {
        let wide = format!("{}/7", std::net::Ipv4Addr::new(192, 0, 0, 0));
        let narrow = format!("{}/24", std::net::Ipv4Addr::new(192, 0, 2, 0));
        let lines = wide_lines(&Trusted::parse([wide.clone(), narrow]).unwrap());
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(lines[0].contains(&wide), "{}", lines[0]);
        assert!(lines[0].contains("the per-source limits"), "{}", lines[0]);
        #[cfg(unix)]
        assert!(lines[0].contains("the failure budget"), "{}", lines[0]);
        assert!(
            wide_lines(
                &Trusted::parse([format!("{}/8", std::net::Ipv4Addr::new(192, 0, 0, 0))]).unwrap()
            )
            .is_empty()
        );
        assert!(wide_lines(&Trusted::default()).is_empty());
    }

    /// A TLS connection from `127.0.0.{n}`.
    async fn tls_from(f: &Fx, n: u8) -> TlsStream<TcpStream> {
        let name = ServerName::try_from("localhost").unwrap();
        f.client
            .connect(name, connect_from(f, n).await)
            .await
            .unwrap()
    }

    /// Sends `req` on `t` and gives the response's head, lower-cased.
    async fn head_of(t: &mut TlsStream<TcpStream>, req: &str) -> String {
        t.write_all(req.as_bytes()).await.unwrap();
        let mut got = Vec::new();
        while !got.ends_with(b"\r\n\r\n") {
            got.push(t.read_u8().await.unwrap());
        }
        String::from_utf8(got).unwrap().to_ascii_lowercase()
    }

    /// At three held connections a source's plain response keeps its connection; at four it closes it.
    /// A 101 is never closed by the rule.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_source_at_half_its_cap_gets_its_plain_responses_closed() {
        let f = start("near-cap", false).await;
        let get = "GET /source HTTP/1.1\r\nHost: localhost\r\n\r\n";
        let mut held = Vec::new();
        for _ in 0..3 {
            held.push(tls_from(&f, 5).await);
        }
        let h = head_of(&mut held[2], get).await;
        assert!(
            h.starts_with("http/1.1 200") && !h.contains("connection: close"),
            "{h}"
        );
        assert!(!closes_within(&mut held[2], Duration::from_millis(300)).await);
        held.push(tls_from(&f, 5).await);
        let h = head_of(&mut held[3], get).await;
        assert!(h.contains("connection: close"), "{h}");
        assert!(closes_within(&mut held[3], Duration::from_secs(2)).await);
        for _ in 0..2 {
            held.push(tls_from(&f, 5).await);
        }
        let key = data_encoding::BASE64.encode(&[7u8; 16]);
        let ws = format!(
            "GET /ws HTTP/1.1\r\nHost: localhost\r\nOrigin: https://localhost\r\nUpgrade: websocket\r\nConnection: upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: {key}\r\n\r\n"
        );
        let h = head_of(&mut held[5], &ws).await;
        assert!(
            h.starts_with("http/1.1 101") && !h.contains("connection: close"),
            "{h}"
        );
    }

    /// A trusted address holds a ninth unauthenticated connection; another address doesn't.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_trusted_address_holds_a_ninth_connection() {
        let dir = std::env::temp_dir().join(format!("jdvd-server-trusted9-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let trusted = std::net::Ipv4Addr::new(127, 0, 0, 2).to_string();
        let cfg = Config {
            trusted: Trusted::parse([trusted]).unwrap(),
            ..config(&dir, &[])
        };
        let f = launch(dir, cfg, false).await;
        let mut held = Vec::new();
        for n in [2, 3] {
            for _ in 0..8 {
                held.push(connect_from(&f, n).await);
            }
        }
        let mut trusted = connect_from(&f, 2).await;
        let mut other = connect_from(&f, 3).await;
        assert!(closes_within(&mut other, Duration::from_secs(2)).await);
        assert!(!closes_within(&mut trusted, Duration::from_millis(200)).await);
    }

    /// A PAM that takes `pw` for every name.
    struct EveryonePam;
    #[cfg(unix)]
    impl PamBackend for EveryonePam {
        fn authenticate(&self, _user: &str, password: &[u8]) -> Result<(), AuthError> {
            match password {
                b"pw" => Ok(()),
                _ => Err(AuthError::Denied),
            }
        }
    }

    /// One response on the keep-alive `t`: its head, lower-cased, and its body.
    async fn response(t: &mut TlsStream<TcpStream>) -> io::Result<(String, Vec<u8>)> {
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(t.read_u8().await?);
        }
        let head = String::from_utf8_lossy(&head).to_ascii_lowercase();
        let len = head
            .lines()
            .find_map(|l| l.strip_prefix("content-length: "));
        let mut body = vec![0; len.map_or(0, |n| n.trim().parse().unwrap())];
        t.read_exact(&mut body).await?;
        Ok((head, body))
    }

    /// Client `i` from 127.0.0.5, on one connection: loads `/`, signs in as `user{i}`, upgrades `/ws` and
    /// sends the token, up to `auth_ok`. An error says where it was refused.
    async fn class_client(f: &Fx, i: usize) -> Result<(), String> {
        // An I/O error: jdvd closed the connection, refused or evicted.
        let at = |what: &'static str| move |e: io::Error| format!("{i} closed at {what}: {e}");
        let name = ServerName::try_from("localhost").unwrap();
        let mut t = f
            .client
            .connect(name, connect_from(f, 5).await)
            .await
            .map_err(at("tls"))?;
        let mut ask = async |req: String| {
            t.write_all(req.as_bytes()).await?;
            response(&mut t).await
        };
        let (h, _) = ask("GET / HTTP/1.1\r\nHost: localhost\r\n\r\n".into())
            .await
            .map_err(at("/"))?;
        h.starts_with("http/1.1 200")
            .then_some(())
            .ok_or(format!("{i} /: {h}"))?;
        let body = format!(r#"{{"user":"user{i}","password":"pw"}}"#);
        let json = "Origin: https://localhost\r\nContent-Type: application/json";
        let post = format!(
            "POST /login HTTP/1.1\r\nHost: localhost\r\n{json}\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let (h, body) = ask(post).await.map_err(at("login"))?;
        h.starts_with("http/1.1 200")
            .then_some(())
            .ok_or(format!("{i} login: {h}"))?;
        let body = String::from_utf8_lossy(&body);
        let token = body
            .split_once(r#""token":""#)
            .and_then(|(_, r)| r.split_once('"'));
        let (token, _) = token.ok_or(format!("{i} login: no token in {body}"))?;
        let token = BASE64URL_NOPAD.decode(token.as_bytes()).unwrap();
        let key = data_encoding::BASE64.encode(&[7u8; 16]);
        let ws = format!(
            "GET /ws HTTP/1.1\r\nHost: localhost\r\nOrigin: https://localhost\r\nUpgrade: websocket\r\nConnection: upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: {key}\r\n\r\n"
        );
        let (h, _) = ask(ws).await.map_err(at("ws"))?;
        h.starts_with("http/1.1 101")
            .then_some(())
            .ok_or(format!("{i} ws: {h}"))?;
        // The auth message in one masked binary frame.
        let head = jdv_proto::frame::Header {
            channel: 0,
            message_type: 1,
            flags: 0,
            length: 32,
        };
        let mask = [1u8, 2, 3, 4];
        let mut frame = vec![0x82, 0x80 | 40];
        frame.extend(mask);
        let payload = head.encode().into_iter().chain(token);
        frame.extend(payload.enumerate().map(|(k, b)| b ^ mask[k % 4]));
        t.write_all(&frame).await.map_err(at("auth"))?;
        let mut fh = [0u8; 2];
        t.read_exact(&mut fh).await.map_err(at("auth_ok"))?;
        let mut len = usize::from(fh[1] & 0x7f);
        if len == 126 {
            len = usize::from(t.read_u16().await.map_err(at("auth_ok"))?);
        }
        let mut msg = vec![0; len];
        t.read_exact(&mut msg).await.map_err(at("auth_ok"))?;
        let got = jdv_proto::frame::Header::decode(&msg).map(|h| h.message_type);
        (fh[0] == 0x82 && got == Ok(2))
            .then_some(())
            .ok_or(format!("{i} auth_ok: {fh:?} {got:?}"))
    }

    /// Thirty clients at once from 127.0.0.5, `trusted` or not, while 64 other sources fill the table with
    /// unauthenticated connections (4 each of 256 with the trusted set, 1 each of 64 without), so every
    /// arrival must evict: each client's outcome, within ten seconds.
    #[cfg(unix)]
    async fn thirty_clients(trusted: bool) -> Vec<Result<(), String>> {
        let name = format!("class-{trusted}-{}", std::process::id());
        let dir = std::env::temp_dir().join(format!("jdvd-server-{name}"));
        let _ = fs::remove_dir_all(&dir);
        let mut cfg = config(&dir, &[]);
        if trusted {
            cfg.trusted =
                Trusted::parse([std::net::Ipv4Addr::new(127, 0, 0, 5).to_string()]).unwrap();
        }
        let f = launch_with(dir, cfg, false, Pam::new(Arc::new(EveryonePam))).await;
        let mut others = Vec::new();
        for n in 10..74 {
            for _ in 0..if trusted { 4 } else { 1 } {
                others.push(connect_from(&f, n).await);
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await; // accepted and admitted
        let all = futures_util::future::join_all((0..30).map(|i| class_client(&f, i)));
        tokio::time::timeout(Duration::from_secs(10), all)
            .await
            .expect("ten seconds")
    }

    /// A class behind one trusted address: none of the thirty is refused, and all attach.
    #[cfg(unix)]
    #[tokio::test]
    async fn thirty_clients_from_a_trusted_address_all_attach() {
        let seen = thirty_clients(true).await;
        let refused: Vec<_> = seen.iter().filter_map(|r| r.as_ref().err()).collect();
        assert!(refused.is_empty(), "{refused:?}");
    }

    /// Without the trusted set the same thirty meet at least one refusal: a closed connection or a 429.
    #[cfg(unix)]
    #[tokio::test]
    async fn thirty_clients_without_trust_meet_a_refusal() {
        let seen = thirty_clients(false).await;
        let refused: Vec<_> = seen.iter().filter_map(|r| r.as_ref().err()).collect();
        assert!(!refused.is_empty());
        let kind = |e: &&String| e.contains(" closed at ") || e.contains("http/1.1 429");
        assert!(refused.iter().all(kind), "{refused:?}");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn ninth_unauthenticated_connection_from_one_source_is_closed() {
        let f = start("ninth", false).await;
        let mut held = Vec::new();
        for _ in 0..8 {
            held.push(TcpStream::connect(f.addr).await.unwrap());
        }
        let mut ninth = TcpStream::connect(f.addr).await.unwrap();
        let read = tokio::time::timeout(Duration::from_secs(5), ninth.read(&mut [0u8; 1])).await;
        assert!(matches!(read, Ok(Ok(0) | Err(_))), "{read:?}");
    }

    /// A plain TCP connection from `127.0.0.{n}`, so a test can be several sources.
    async fn connect_from(f: &Fx, n: u8) -> TcpStream {
        let s = tokio::net::TcpSocket::new_v4().unwrap();
        s.bind(SocketAddr::from(([127, 0, 0, n], 0))).unwrap();
        s.connect(f.addr).await.unwrap()
    }

    /// #595 item 2: the handshake rate was checked after `admit`, so an over-rate source still
    /// evicted another source's connection from a full table before it was itself closed.
    #[cfg(unix)]
    #[tokio::test(start_paused = true)]
    async fn with_the_slots_full_an_over_rate_source_is_closed_and_evicts_nobody() {
        let f = start("over-rate", false).await;
        for _ in 0..240 {
            drop(connect_from(&f, 9).await);
            tokio::time::sleep(Duration::from_millis(10)).await; // the server sees the close
        }
        // 64 = 8 sources x 8, so a source holding none would evict one of them.
        let mut held = Vec::new();
        for n in 1..=8 {
            for _ in 0..8 {
                held.push(connect_from(&f, n).await);
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        let mut over = connect_from(&f, 9).await;
        assert!(closes_within(&mut over, Duration::from_secs(1)).await);
        tokio::time::sleep(Duration::from_millis(50)).await;
        for (i, t) in held.iter().enumerate() {
            let r = t.try_read(&mut [0u8; 1]);
            assert!(
                matches!(&r, Err(e) if e.kind() == io::ErrorKind::WouldBlock),
                "{i}: {r:?}"
            );
        }
    }

    /// #595 item 1: `watch` closed on the deadline it read before sleeping, even when the
    /// deadline was pushed back while it slept and the wake for that change was not yet seen.
    #[tokio::test(start_paused = true)]
    async fn a_deadline_pushed_back_during_the_wait_keeps_the_connection() {
        let clock = Clock::new(); // closes at 5 s
        let watching = clock.clone();
        let mut watch = tokio::spawn(async move { watching.watch().await });
        tokio::time::sleep(Duration::from_secs(4)).await;
        // Moved without the wake, as when the sleep fires in the same poll as the change.
        *lock(&clock.timers) = Timers::new(now()); // now closes at 9 s
        assert!(
            tokio::time::timeout(Duration::from_secs(4), &mut watch)
                .await
                .is_err()
        );
        assert!(
            tokio::time::timeout(Duration::from_secs(2), &mut watch)
                .await
                .is_ok()
        );
    }

    // The timer tests run on tokio's paused clock: sleeping in a test moves every deadline.

    /// Whether the peer closes within `d`: reads and discards until EOF, an error or the timeout.
    async fn closes_within<R: AsyncReadExt + Unpin>(t: &mut R, d: Duration) -> bool {
        let read = async { while matches!(t.read(&mut [0u8; 256]).await, Ok(n) if n > 0) {} };
        tokio::time::timeout(d, read).await.is_ok()
    }

    /// #1583: whether `t`'s peer has closed it once the paused clock is `d` further on, which
    /// must take it past the server's deadline. The server closes on this thread when its timer
    /// fires, but the close reaches `t` through the kernel, on no timer: a paused timeout alone
    /// could be run out by auto-advance before the socket's event came. So the wait for it is on
    /// the real clock, up to 2 s, blocking the thread so the paused clock stays where it is.
    #[cfg(unix)]
    async fn closed_after(t: &mut TlsStream<TcpStream>, d: Duration) -> bool {
        use rustix::event::{PollFd, PollFlags, poll};
        tokio::time::sleep(d).await;
        let two = rustix::time::Timespec {
            tv_sec: 2,
            tv_nsec: 0,
        };
        let ready = poll(&mut [PollFd::new(t.get_ref().0, PollFlags::IN)], Some(&two));
        // Readable now, so the read below sees it at the runtime's next look, before any timer.
        ready.is_ok_and(|n| n > 0) && closes_within(t, Duration::from_millis(1)).await
    }

    /// Reads a response head; returns how many body bytes came with it.
    async fn read_head<R: AsyncReadExt + Unpin>(t: &mut R) -> usize {
        read_head_text(t).await.1
    }

    /// Reads a response head; returns it (lower-cased) and how many body bytes came with it.
    async fn read_head_text<R: AsyncReadExt + Unpin>(t: &mut R) -> (String, usize) {
        let mut got = Vec::new();
        while !got.windows(4).any(|w| w == b"\r\n\r\n") {
            let mut b = [0u8; 256];
            let n = t.read(&mut b).await.unwrap();
            assert!(n > 0, "closed before the response head");
            got.extend_from_slice(&b[..n]);
        }
        let end = got.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
        let head = String::from_utf8_lossy(&got[..end]).to_ascii_lowercase();
        (head, got.len() - end)
    }

    /// Reads until `want` bytes or the end, pausing `per_read` after each read; returns the count.
    /// Never reads past `want`, so a pipelined response behind is left whole.
    async fn read_body<R: AsyncReadExt + Unpin>(
        t: &mut R,
        want: usize,
        per_read: Duration,
    ) -> usize {
        let (mut have, mut buf) = (0, [0u8; 16384]);
        while have < want {
            let n = (want - have).min(buf.len());
            match t.read(&mut buf[..n]).await {
                Ok(n) if n > 0 => have += n,
                _ => break,
            }
            tokio::time::sleep(per_read).await;
        }
        have
    }

    async fn read_response<R: AsyncReadExt + Unpin>(t: &mut R, body_len: usize) {
        let have = read_head(t).await;
        let rest = body_len.saturating_sub(have);
        assert_eq!(
            read_body(t, rest, Duration::ZERO).await,
            rest,
            "closed in the body"
        );
    }

    const KEEP_ALIVE: &str = "Host: localhost\r\n\r\n";

    #[cfg(unix)]
    #[tokio::test(start_paused = true)]
    async fn two_hundred_and_forty_first_tls_handshake_from_one_source_is_closed() {
        let f = start("tls241", false).await;
        for _ in 0..240 {
            drop(connect(&f).await);
            tokio::time::sleep(Duration::from_millis(10)).await; // the server sees the close
        }
        let tcp = TcpStream::connect(f.addr).await.unwrap();
        let name = ServerName::try_from("localhost").unwrap();
        assert!(f.client.connect(name, tcp).await.is_err());
    }

    /// #1276: this thread's `connections refused` lines since the last `take`.
    fn refusal_lines() -> Vec<String> {
        let all = crate::log::capture::take();
        all.into_iter()
            .filter(|l| l.contains("connections refused"))
            .collect()
    }

    /// 240 handshakes from `127.0.0.{n}`, then a 241st, which is closed.
    async fn over_rate(f: &Fx, n: u8) {
        for _ in 0..240 {
            drop(connect_from(f, n).await);
            tokio::time::sleep(Duration::from_millis(10)).await; // the server sees the close
        }
        let mut over = connect_from(f, n).await;
        assert!(closes_within(&mut over, Duration::from_secs(1)).await);
    }

    /// #1276: one warning a minute after the first refusal, with no further connection; a minute
    /// with no refusals writes none.
    #[cfg(unix)]
    #[tokio::test(start_paused = true)]
    async fn the_241st_handshake_is_logged_once_a_minute_later() {
        crate::log::capture::start();
        let f = start("refused-rate", false).await;
        over_rate(&f, 9).await;
        tokio::time::sleep(Duration::from_secs(58)).await;
        assert_eq!(refusal_lines(), Vec::<String>::new());
        tokio::time::sleep(Duration::from_secs(3)).await;
        assert_eq!(
            refusal_lines(),
            [
                "WARN jdv::net: connections refused in the last minute: tcp: 1 over the \
                 handshake rate, 0 over the connection slots; quic: 0 over the handshake rate, 0 \
                 over the connection slots; first from=127.0.0.9"
            ]
        );
        tokio::time::sleep(Duration::from_secs(120)).await;
        assert_eq!(refusal_lines(), Vec::<String>::new());
    }

    /// #1276: later refusals in the minute, over the rate or the slots, add to its line's counts
    /// and write nothing themselves.
    #[cfg(unix)]
    #[tokio::test(start_paused = true)]
    async fn later_refusals_in_the_minute_add_to_its_line() {
        crate::log::capture::start();
        let f = start("refused-both", false).await;
        over_rate(&f, 9).await;
        let mut again = connect_from(&f, 9).await;
        assert!(closes_within(&mut again, Duration::from_secs(1)).await);
        let mut held = Vec::new();
        for _ in 0..8 {
            held.push(connect_from(&f, 1).await);
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        let mut ninth = connect_from(&f, 1).await;
        assert!(closes_within(&mut ninth, Duration::from_secs(1)).await);
        assert_eq!(refusal_lines(), Vec::<String>::new());
        tokio::time::sleep(Duration::from_secs(61)).await;
        assert_eq!(
            refusal_lines(),
            [
                "WARN jdv::net: connections refused in the last minute: tcp: 2 over the \
                 handshake rate, 1 over the connection slots; quic: 0 over the handshake rate, 0 \
                 over the connection slots; first from=127.0.0.9"
            ]
        );
    }

    /// The TCP accept loop alone, on a bare `Shared` a test adds to as the QUIC loop
    /// does; loopback is the TCP clients' source.
    async fn tcp_loop(name: &str) -> (Arc<Shared<Unsupported>>, SocketAddr) {
        let dir =
            std::env::temp_dir().join(format!("jdvd-server-tcp-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let sh = Arc::new(Shared::bare(&dir));
        let acceptor = TlsAcceptor::from(tls::test_config(&dir.join("tls")));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(accept_tcp(listener, sh.clone(), acceptor));
        (sh, addr)
    }

    /// The QUIC loop's refusals join the TCP loop's minute line, counted under
    /// their own transport; QUIC's alone are written too, while the TCP loop waits on `accept`.
    #[tokio::test(start_paused = true)]
    async fn quic_refusals_join_the_minute_warning() {
        crate::log::capture::start();
        let (sh, addr) = tcp_loop("quic-join").await;
        let quic = IpAddr::from([127, 0, 0, 7]);
        for n in 0..30 {
            let why = if n < 20 {
                Refused::Rate
            } else {
                Refused::Slots
            };
            lock(&sh.refusals).add(why, Via::Quic, quic);
        }
        // Loopback's TLS handshakes are spent: its next two connections are refused.
        let lo = Source::from(IpAddr::from([127, 0, 0, 1]));
        for _ in 0..240 {
            let mut rl = lock(&sh.router.limiter);
            rl.check_conn(Conn::TlsHandshake, lo, false, now()).unwrap();
        }
        // #1681, as #1583: the connect, the accept and the close come through the kernel, on no
        // timer, so on the paused clock auto-advance could run out the second, or reach the
        // minute's line, before they came. They are waited for on the real clock instead.
        tokio::time::resume();
        for _ in 0..2 {
            let mut t = TcpStream::connect(addr).await.unwrap();
            assert!(closes_within(&mut t, Duration::from_secs(1)).await);
        }
        tokio::time::pause();
        assert_eq!(refusal_lines(), Vec::<String>::new());
        tokio::time::sleep(Duration::from_secs(61)).await;
        assert_eq!(
            refusal_lines(),
            [
                "WARN jdv::net: connections refused in the last minute: tcp: 2 over the \
                 handshake rate, 0 over the connection slots; quic: 20 over the handshake rate, \
                 10 over the connection slots; first from=127.0.0.7"
            ]
        );
        lock(&sh.refusals).add(Refused::Slots, Via::Quic, quic);
        tokio::time::sleep(Duration::from_secs(61)).await;
        assert_eq!(
            refusal_lines(),
            [
                "WARN jdv::net: connections refused in the last minute: tcp: 0 over the \
                 handshake rate, 0 over the connection slots; quic: 0 over the handshake rate, 1 \
                 over the connection slots; first from=127.0.0.7"
            ]
        );
    }

    /// An attempt that gets a Retry is counted nowhere and logged
    /// nowhere, then or in the minute's line.
    #[cfg(feature = "webtransport")]
    #[tokio::test]
    async fn retries_are_not_logged() {
        use wtransport::{ClientConfig, endpoint::IncomingSession};
        crate::log::capture::start();
        let (sh, _) = tcp_loop("retry").await;
        let id = Identity::self_signed(["localhost", "127.0.0.1"]).unwrap();
        let hash = id.certificate_chain().as_slice()[0].hash();
        let bind = "127.0.0.1:0".parse().unwrap();
        let endpoint = Endpoint::server(server_config(bind, id)).unwrap();
        let url = format!("https://{}/wt", endpoint.local_addr().unwrap());
        let calls = Arc::new(AtomicUsize::new(0));
        let seen = calls.clone();
        let handler = move |i: IncomingSession, _: IpAddr, _: oneshot::Sender<()>| {
            seen.fetch_add(1, Ordering::SeqCst);
            async move { drop(i.await) }
        };
        let stop = std::future::pending();
        tokio::spawn(wt_server::serve(endpoint, sh.clone(), handler, stop));
        let cfg = ClientConfig::builder().with_bind_address(bind);
        let client = Endpoint::client(cfg.with_server_certificate_hashes([hash]).build()).unwrap();
        // The first attempt gets a Retry; the second is admitted and reaches the handler.
        let _ = tokio::time::timeout(Duration::from_secs(10), client.connect(url)).await;
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(lock(&sh.refusals).counts(), (0, 0));
        tokio::time::pause();
        tokio::time::sleep(Duration::from_secs(121)).await;
        let lines = crate::log::capture::take();
        let quiet = |l: &String| !l.contains("refused") && !l.to_lowercase().contains("retry");
        assert!(lines.iter().all(quiet), "{lines:?}");
    }

    /// One info line at start names the UDP address; the listener's lines say nothing
    /// of the key, and no line holds any of it. (tls.rs's mode warning names the key's path.)
    #[cfg(feature = "webtransport")]
    #[cfg(unix)]
    #[tokio::test]
    async fn start_line_names_the_address() {
        crate::log::capture::start();
        let f = wt_start("start-line", true).await;
        token(&f).await;
        let lines = crate::log::capture::take();
        let want = format!("INFO jdv::net: webtransport: listening on udp {}", f.addr);
        assert_eq!(lines.iter().filter(|l| **l == want).count(), 1, "{lines:?}");
        let net = lines.iter().filter(|l| l.contains(" jdv::net: "));
        assert!(net.clone().count() > 0 && net.clone().all(|l| !l.contains("key")));
        let pem = fs::read_to_string(f.dir.join("op-key.pem")).unwrap();
        let body: Vec<&str> = pem.lines().filter(|l| !l.starts_with("-----")).collect();
        assert!(!body.is_empty());
        let keyless = |l: &String| !l.contains("PRIVATE") && body.iter().all(|b| !l.contains(b));
        assert!(lines.iter().all(keyless), "{lines:?}");
    }

    /// The start logs the fingerprint once, and it is the SHA-256 of the certificate a client is served: the
    /// built-in one, then an operator's.
    #[cfg(unix)]
    #[tokio::test]
    async fn the_start_logs_the_fingerprint_of_the_certificate_served() {
        use sha2::{Digest, Sha256};
        for (operator, tail) in [(false, " (built-in)"), (true, "")] {
            crate::log::capture::start();
            let f = start(&format!("fingerprint-{operator}"), operator).await;
            let t = connect(&f).await;
            let served = t.get_ref().1.peer_certificates().unwrap()[0].to_vec();
            let digits: String = Sha256::digest(&served)
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            let lines = crate::log::capture::take();
            let logged: Vec<_> = lines
                .iter()
                .filter(|l| l.contains("certificate sha256"))
                .collect();
            let want = format!("INFO jdv::tls: certificate sha256 {digits}{tail}");
            assert_eq!(logged, [&want], "{lines:?}");
        }
    }

    #[cfg(unix)]
    #[tokio::test(start_paused = true)]
    async fn sixty_first_ws_upgrade_from_one_source_gets_429() {
        let f = start("ws61", false).await;
        let mut t = connect(&f).await;
        // Plain GETs of /ws on one keep-alive connection: the count is of requests to /ws.
        for i in 0..61 {
            let req = format!("GET /ws HTTP/1.1\r\n{KEEP_ALIVE}");
            t.write_all(req.as_bytes()).await.unwrap();
            // A refusal is small: head and body come in one read.
            let mut buf = [0u8; 2048];
            let n = t.read(&mut buf).await.unwrap();
            let raw = String::from_utf8_lossy(&buf[..n]);
            let res = raw.to_ascii_lowercase();
            assert_eq!(res.starts_with("http/1.1 429"), i == 60, "{i}: {res}");
            assert_eq!(res.contains("retry-after: "), i == 60, "{i}: {res}");
            assert_set(&raw, CSP_OTHER, false); // the refusals and the 429 alike
        }
    }

    #[cfg(unix)]
    #[tokio::test(start_paused = true)]
    async fn a_connection_that_sends_nothing_is_closed_at_5s() {
        let f = start("silent", false).await;
        let mut tcp = TcpStream::connect(f.addr).await.unwrap();
        assert!(!closes_within(&mut tcp, Duration::from_secs(4)).await);
        assert!(closes_within(&mut tcp, Duration::from_secs(2)).await);
    }

    #[cfg(unix)]
    #[tokio::test(start_paused = true)]
    async fn a_request_trickled_over_more_than_5s_is_closed() {
        let f = start("trickle", false).await;
        let mut t = connect(&f).await;
        let req = format!("GET / HTTP/1.1\r\n{KEEP_ALIVE}");
        t.write_all(req.as_bytes()).await.unwrap();
        read_response(&mut t, 9).await;
        // A later request: its 5 s run from its first byte, however many bytes follow.
        t.write_all(b"GET / HTTP/1.1\r\n").await.unwrap();
        tokio::time::sleep(Duration::from_secs(3)).await;
        t.write_all(b"X-A: 1\r\n").await.unwrap();
        assert!(!closes_within(&mut t, Duration::from_secs(1)).await);
        t.write_all(b"X-B: 1\r\n").await.unwrap();
        assert!(closes_within(&mut t, Duration::from_secs(2)).await);
    }

    #[cfg(unix)]
    async fn idle_keep_alive_closes_at_5s(name: &str, method: &str, body_len: usize) {
        let f = start(name, false).await;
        let mut t = connect(&f).await;
        let req = format!("{method} / HTTP/1.1\r\n{KEEP_ALIVE}");
        t.write_all(req.as_bytes()).await.unwrap();
        read_response(&mut t, body_len).await;
        assert!(!closes_within(&mut t, Duration::from_secs(4)).await);
        assert!(closed_after(&mut t, Duration::from_secs(2)).await);
    }

    #[cfg(unix)]
    #[tokio::test(start_paused = true)]
    async fn an_idle_keep_alive_connection_is_closed_at_5s() {
        idle_keep_alive_closes_at_5s("idle", "GET", 9).await;
    }

    /// Hyper never polls the body of a HEAD response, so tying
    /// `response_done` to the body being polled left such a connection on the 10 s timer.
    #[cfg(unix)]
    #[tokio::test(start_paused = true)]
    async fn an_idle_keep_alive_connection_after_head_is_closed_at_5s() {
        idle_keep_alive_closes_at_5s("idle-head", "HEAD", 0).await;
    }

    /// Past what the sockets buffer, so most of the body waits in the server's buffers.
    const BIG: usize = 8 << 20;

    /// GETs a `BIG` file: pauses `stall` after the head, then `per_read` after each read.
    #[cfg(unix)]
    async fn fetch_big(name: &str, stall: Duration, per_read: Duration) -> usize {
        let f = start_with(name, false, &[("big.js", vec![b'x'; BIG])]).await;
        let mut t = connect(&f).await;
        let req = format!("GET /big.js HTTP/1.1\r\n{KEEP_ALIVE}");
        t.write_all(req.as_bytes()).await.unwrap();
        let have = read_head(&mut t).await;
        tokio::time::sleep(stall).await;
        have + read_body(&mut t, BIG - have, per_read).await
    }

    /// The body is dropped once hyper has buffered it, before it is
    /// written; ending the response there put a download still in progress on the 5 s idle timer.
    #[cfg(unix)]
    #[tokio::test(start_paused = true)]
    async fn a_large_response_read_slowly_over_more_than_5s_arrives_in_full() {
        let t0 = tokio::time::Instant::now();
        let got = fetch_big("slow-read", Duration::ZERO, Duration::from_millis(50)).await;
        assert!(t0.elapsed() > Duration::from_secs(5));
        assert_eq!(got, BIG);
    }

    /// A response stalled mid-body is closed after 10 s without
    /// progress, not at the 5 s of an idle connection.
    #[cfg(unix)]
    #[tokio::test(start_paused = true)]
    async fn a_response_stalled_mid_body_is_closed_at_10s_not_5s() {
        assert_eq!(
            fetch_big("stall-8", Duration::from_secs(8), Duration::ZERO).await,
            BIG
        );
        assert!(fetch_big("stall-12", Duration::from_secs(12), Duration::ZERO).await < BIG);
    }

    /// The body of a failed `/login`'s 401.
    const AUTH_FAILED: usize = r#"{"error":"auth_failed"}"#.len();

    /// Reads a failed `/login`'s 401, head and body: the header set makes the head long enough
    /// that the body may come in a later read.
    async fn read_401<R: AsyncReadExt + Unpin>(t: &mut R) {
        let (head, have) = read_head_text(t).await;
        assert!(head.starts_with("http/1.1 401"), "{head}");
        let rest = AUTH_FAILED - have;
        assert_eq!(read_body(t, rest, Duration::ZERO).await, rest);
    }

    /// A failing `/login` attempt for `user`.
    fn bad_login(user: &str) -> String {
        let body = format!(r#"{{"user":"{user}","password":"wrong"}}"#);
        format!(
            "POST /login HTTP/1.1\r\nHost: localhost\r\nOrigin: https://localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
    }

    /// #589, on the real path: requests pipelined behind a large download
    /// keep the response rules. A `/login` attempt waits about 6 s in its user's queue, so its
    /// response has no deadline before its first byte, and a large download behind it is read
    /// slowly over more than 5 s. (hyper reads a pipelined request once the response before it
    /// is flushed, unless a request body is drained later; the `Timers` tests pin that case.)
    #[cfg(unix)]
    #[tokio::test(start_paused = true)]
    async fn requests_pipelined_behind_a_large_download_keep_the_response_rules() {
        let f = start_with("pipelined", false, &[("big.js", vec![b'x'; BIG])]).await;
        let user = "jdv-test-nobody";
        let mut t = connect(&f).await;
        // Five failures queue the user's attempts 2 s apart; two other sources wait first.
        for _ in 0..5 {
            t.write_all(bad_login(user).as_bytes()).await.unwrap();
            read_401(&mut t).await;
        }
        let mut ahead = Vec::new();
        for src in [[127, 0, 0, 2], [127, 0, 0, 3]] {
            let sock = tokio::net::TcpSocket::new_v4().unwrap();
            sock.bind(SocketAddr::from((src, 0))).unwrap();
            let tcp = sock.connect(f.addr).await.unwrap();
            let name = ServerName::try_from("localhost").unwrap();
            let mut a = f.client.connect(name, tcp).await.unwrap();
            a.write_all(bad_login(user).as_bytes()).await.unwrap();
            tokio::time::sleep(Duration::from_millis(10)).await; // queued in this order
            ahead.push(a);
        }
        let get = format!("GET /big.js HTTP/1.1\r\n{KEEP_ALIVE}");
        let t0 = tokio::time::Instant::now();
        let pipeline = format!("{get}{}{get}", bad_login(user));
        t.write_all(pipeline.as_bytes()).await.unwrap();
        let have = read_head(&mut t).await;
        assert_eq!(
            have + read_body(&mut t, BIG - have, Duration::ZERO).await,
            BIG
        );
        read_401(&mut t).await;
        assert!(t0.elapsed() > Duration::from_secs(5), "queued past the 5 s");
        let t1 = tokio::time::Instant::now();
        let have = read_head(&mut t).await;
        let per_read = Duration::from_millis(50);
        assert_eq!(have + read_body(&mut t, BIG - have, per_read).await, BIG);
        assert!(t1.elapsed() > Duration::from_secs(5));
    }

    /// #592: the upgrade was marked as soon as the 101 was built, so a
    /// client that never read the 101 held its slot with no deadline. Over a stream too small
    /// for the 101, the response rule closes it 10 s after its last write.
    #[tokio::test(start_paused = true)]
    async fn an_unread_101_is_closed_at_10s() {
        let dir = std::env::temp_dir().join(format!("jdvd-server-101-{}", std::process::id()));
        let sh = Arc::new(Shared {
            router: Router {
                pam: Pam::system(),
                limiter: Arc::default(),
                tokens: Arc::default(),
                trusted: Default::default(),
                #[cfg(unix)]
                allow_root: false,
                #[cfg(unix)]
                account_of: crate::login::account_of,
                #[cfg(unix)]
                allowed: crate::login::allow_list(None),
                #[cfg(unix)]
                budget: crate::login_budget::Buckets::new().expect("the budget's key"),
            },
            limits: Arc::default(),
            kills: Mutex::default(),
            refusals: Arc::default(),
            cap: Capability::detect(&dir.join("none"), pinned()).with_vp9(),
            reg: Arc::new(Registry::new(Unsupported, dir.join("agent"))),
            bundle: Bundle::default(),
            hsts: false,
            source_url: String::new(),
            licenses: Vec::new(),
            transports: None,
            origin: Origin::now(),
            #[cfg(unix)]
            cert_sha256: "".into(),
        });
        let (mut t, stream) = tokio::io::duplex(64);
        let ip = IpAddr::from([127, 0, 0, 1]);
        let (tx, _rx) = oneshot::channel();
        tokio::spawn(conn(sh, async { Ok(stream) }, ip, Arc::default(), tx));
        let key = data_encoding::BASE64.encode(&[7u8; 16]);
        let req = format!(
            "GET /ws HTTP/1.1\r\nHost: localhost\r\nOrigin: https://localhost\r\nUpgrade: websocket\r\nConnection: upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: {key}\r\n\r\n"
        );
        t.write_all(req.as_bytes()).await.unwrap();
        tokio::time::sleep(Duration::from_secs(11)).await;
        // Reading now lets the 101 out; unclosed, the WebSocket's 5 s `auth` limit is still due.
        assert!(closes_within(&mut t, Duration::from_secs(1)).await);
    }

    #[cfg(unix)]
    #[tokio::test(start_paused = true)]
    async fn an_upgraded_ws_connection_outlives_the_http_timers() {
        let f = start("upgraded", false).await;
        let mut t = connect(&f).await;
        tokio::time::sleep(Duration::from_secs(3)).await;
        let key = data_encoding::BASE64.encode(&[7u8; 16]);
        let req = format!(
            "GET /ws HTTP/1.1\r\nHost: localhost\r\nOrigin: https://localhost\r\nUpgrade: websocket\r\nConnection: upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: {key}\r\n\r\n"
        );
        t.write_all(req.as_bytes()).await.unwrap();
        let mut head = [0u8; 12];
        t.read_exact(&mut head).await.unwrap();
        assert_eq!(&head, b"HTTP/1.1 101");
        // Past 5 s from accept and 5 s idle; the WebSocket's own 5 s `auth` limit is not yet due.
        assert!(!closes_within(&mut t, Duration::from_millis(4500)).await);
    }

    async fn accepted() -> (TcpStream, TcpStream) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let c = TcpStream::connect(l.local_addr().unwrap()).await.unwrap();
        (l.accept().await.unwrap().0, c)
    }

    // Only Linux sets TCP_CONGESTION, so only there can it be refused (jdv-transport's socket.rs).
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_refused_option_warns_once_per_process_through_the_logger() {
        use crate::log::capture;
        let warned = AtomicBool::new(false);
        let ((a, _ca), (b, _cb)) = (accepted().await, accepted().await);
        capture::start();
        tune_quietly(&a, "no-such-algo", &warned);
        let first = capture::take();
        assert_eq!(first.len(), 1, "{first:?}");
        assert!(
            first[0].starts_with("WARN jdv::net: could not set TCP_CONGESTION"),
            "{first:?}"
        );
        tune_quietly(&b, "no-such-algo", &warned);
        assert_eq!(capture::take(), Vec::<String>::new());
        assert!(a.nodelay().unwrap() && b.nodelay().unwrap());
    }

    #[tokio::test]
    async fn an_allowed_congestion_logs_nothing_and_leaves_the_flag() {
        use crate::log::capture;
        let warned = AtomicBool::new(false);
        let (a, _c) = accepted().await;
        capture::start();
        tune_quietly(&a, "reno", &warned);
        assert_eq!(capture::take(), Vec::<String>::new());
        assert!(!warned.load(Ordering::Relaxed));
    }
}
