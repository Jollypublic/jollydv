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
use jdv_proto::line_throttle::LineThrottle;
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
use crate::connection_limits::{Admit, ConnectionLimits, Timers, release_on};
#[cfg(unix)]
use crate::control_socket;
#[cfg(unix)]
use crate::failure_budget::{FailureBudget, hashed_buckets::HashedBuckets};
use crate::headers::{self, Page};
use crate::liveness::Origin;
use crate::platform::SignInBackend;
use crate::sessions::{self, Platform, Registry};
use crate::sign_in::{MAX_BODY, Resp, Router, error, lock, now};
use crate::sign_in_rate_limit::{Conn, SourceKey};
use crate::trusted_source::Trusted;
use crate::{handshake, tls, upgrade};
#[cfg(feature = "webtransport")]
use crate::{wt_connection, wt_server};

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
    /// The session lifecycle's flags (`--max-bitrate-bps`, `--max-fps`, `--idle-timeout-s`, `--file-transfer`,
    /// `--audio`).
    pub lifecycle: crate::lifecycle::Config,
    /// `--allow-root`: root may sign in, with a warning each time.
    pub allow_root: bool,
    /// `--source-url`: where this build's source code is.
    pub source_url: String,
    /// The package's licences file, served at `/licenses`; no flag sets it.
    pub licenses_path: PathBuf,
    /// The sign-in's passwd lookup, [`crate::sign_in::account_of`]; tests give a fake.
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
            account_of: crate::sign_in::account_of,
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
    pub(crate) limits: Arc<Mutex<ConnectionLimits>>,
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

/// One connection's HTTP timers, and what wakes [`TimerWatch::watch`] when they change.
struct TimerWatch {
    timers: Mutex<Timers>,
    /// Response bodies gone (see [`Done`]); those responses end at the next completed flush.
    ended: AtomicUsize,
    changed: Notify,
}

impl TimerWatch {
    fn new() -> Arc<Self> {
        Arc::new(TimerWatch {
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
    clock: Arc<TimerWatch>,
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
struct Done(Arc<TimerWatch>);

impl Drop for Done {
    fn drop(&mut self) {
        self.0.ended.fetch_add(1, Ordering::Relaxed);
    }
}

/// The plain-HTTP connection's authenticated sender, taken by `/ws`.
type Slot = Arc<Mutex<Option<oneshot::Sender<()>>>>;

/// Cisco's attribution, for a capability that includes H.264.
fn h264_notice(cap: &Capability) -> Option<&'static str> {
    cap.can_encode(jdv_proto::media::Codec::H264)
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
    let control = control_socket::bind(&control_socket::socket_path(), 0)?;
    serve_with(
        listeners,
        Some(control),
        cfg,
        platform,
        SignInBackend::system(),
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
    let foreground = crate::windows::agent_launch::Retry::foreground();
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
    let service = crate::windows::agent_launch::Retry::service();
    bind_then_serve(cfg, platform, stop, service, retrying, bound).await
}

/// Binds `cfg.listen` ([`bind_all`]), each address exclusively and a bind refused as in use retried on `retry`,
/// then serves until `stop`. A stop during the retry ends it.
#[cfg(windows)]
async fn bind_then_serve<P: Platform>(
    cfg: Config,
    platform: P,
    stop: impl Future<Output = ()>,
    retry: crate::windows::agent_launch::Retry,
    mut retrying: impl FnMut(),
    bound: impl FnOnce(),
) -> io::Result<()> {
    use crate::windows::agent_launch::{bind_exclusive, bind_retrying};
    let bind = async |addr| {
        let bind = || bind_exclusive(addr).and_then(TcpListener::from_std);
        bind_retrying(addr, bind, retry.clone(), tokio::time::sleep, &mut retrying).await
    };
    tokio::pin!(stop);
    let listeners = tokio::select! {
        listeners = bind_all(&cfg.listen, cfg.listen_given, bind) => listeners?,
        () = &mut stop => return Ok(()),
    };
    serve_with(
        listeners,
        None,
        cfg,
        platform,
        SignInBackend::system(),
        stop,
        bound,
    )
    .await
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
    pam: SignInBackend,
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
    pam: SignInBackend,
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
    let limits = Arc::new(Mutex::new(ConnectionLimits::new(&cfg.trusted)));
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
            allowed: crate::sign_in::allow_list(cfg.allow_groups),
            #[cfg(unix)]
            budget: FailureBudget::<HashedBuckets>::new()?,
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
        let served = control_socket::Served {
            reg: sh.reg.clone(),
            started: sh.origin.at,
            cert_sha256: sh.cert_sha256.clone(),
            budget: sh.router.budget.clone(),
        };
        #[cfg(unix)]
        tokio::spawn(control_socket::serve(c, served, 0));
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
            let handler = |i, ip, tx| wt_connection::serve(held.clone(), i, ip, tx);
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
        let limited = lock(limiter).check_conn(
            Conn::TlsHandshake,
            SourceKey::from(peer.ip()),
            trusted,
            now(),
        );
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
                pam: SignInBackend::system(),
                limiter: Arc::default(),
                tokens: Arc::default(),
                trusted: Default::default(),
                #[cfg(unix)]
                allow_root: false,
                #[cfg(unix)]
                account_of: crate::sign_in::account_of,
                #[cfg(unix)]
                allowed: crate::sign_in::allow_list(None),
                #[cfg(unix)]
                budget: FailureBudget::<HashedBuckets>::new().expect("the budget's key"),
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
    /// Refused by `ConnectionLimits::admit`.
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
pub(crate) struct Refusals {
    /// Over the rate and over the slots, indexed by [`Via`].
    rate: [u64; 2],
    slots: [u64; 2],
    first_from: Option<IpAddr>,
    /// The line, due a minute after the first refusal it reports.
    line: LineThrottle<std::time::Instant>,
}

impl Default for Refusals {
    fn default() -> Self {
        Self {
            rate: [0; 2],
            slots: [0; 2],
            first_from: None,
            line: LineThrottle::new(REFUSALS_EVERY),
        }
    }
}

impl Refusals {
    pub(crate) fn add(&mut self, why: Refused, via: Via, from: IpAddr) {
        match why {
            Refused::Rate => self.rate[via as usize] += 1,
            Refused::Slots => self.slots[via as usize] += 1,
        }
        self.first_from.get_or_insert(from);
        self.line.add_at(Instant::now().into_std());
    }

    /// When the pending line is due: a minute after the first refusal.
    fn due(&self) -> Option<Instant> {
        self.line.due_at().map(Instant::from_std)
    }

    /// Writes the pending line, if any, and starts over.
    fn write(&mut self) {
        if let (1.., Some(from)) = (self.line.take(), self.first_from) {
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
    let clock = TimerWatch::new();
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

/// A `/sign-in` body, which holds the token: zeroized when hyper drops its last `Bytes` handle, once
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
    clock: Arc<TimerWatch>,
    mut req: Request<Incoming>,
) -> Result<Response<BoxBody<Bytes, Infallible>>, Infallible> {
    let get = req.method() == Method::GET;
    let path = req.uri().path().to_owned();
    // Only `/sign-in`'s body is read here; hyper drains any other after the service returns, so the
    // next request can reach this point before this response is flushed (see `request_done`).
    if path != "/sign-in" {
        clock.with(Timers::request_done);
    }
    let mut r = match path.as_str() {
        "/ws" if get => {
            let (src, trusted) = (SourceKey::from(ip), sh.router.trusted.contains(ip));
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
        "/sign-in" => router(&sh, &clock, req, ip).await,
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
    let wipe = path == "/sign-in";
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
    clock: &TimerWatch,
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
    clock: Arc<TimerWatch>,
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
pub(crate) mod tests;
