//! The WebTransport listener's accept loop. Each attempt gets
//! [`decide`]: a Retry while its address is unvalidated, then the TCP loop's handshake rate and
//! its slot pool. An admitted attempt has 5 s from admission to `auth_ok` (step 4); its slot is
//! released at `auth_ok` or at the close, and an evicted one is closed. [`rotate`] announces the
//! next pinned certificate a day early and replaces the served one when it is due.

use std::borrow::Borrow;
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use jdv_transport::wt_config::server_config;
use time::OffsetDateTime;
use tokio::sync::{Notify, oneshot, watch};
use tokio::time::{Instant, MissedTickBehavior};
use wtransport::{
    Endpoint, Identity, endpoint::IncomingSession, endpoint::endpoint_side::Server, quinn,
};

use crate::server::{Shared, Via, refused_start};
use crate::sign_in::{lock, now};
use crate::tls::{PINNED_OVERLAP, Pinned};
use crate::{sessions::Platform, wt_accept::Decision, wt_accept::decide};

/// From admission to `auth_ok`: the QUIC handshake, the CONNECT and the `auth` message.
pub const AUTH_DEADLINE: Duration = Duration::from_secs(5);

/// Accepts on `endpoint` until `stop`. `handler(incoming, peer, auth_ok)` serves one admitted
/// attempt and fires `auth_ok` when the client has authenticated (`handshake::run` does).
pub(crate) async fn serve<P, H, F>(
    endpoint: impl Borrow<Endpoint<Server>>,
    sh: Arc<Shared<P>>,
    handler: H,
    stop: impl Future<Output = ()>,
) where
    P: Platform,
    H: Fn(IncomingSession, IpAddr, oneshot::Sender<()>) -> F,
    F: Future<Output = ()> + Send + 'static,
{
    let endpoint = endpoint.borrow();
    tokio::pin!(stop);
    loop {
        let incoming = tokio::select! {
            i = endpoint.accept() => i,
            () = &mut stop => break,
        };
        let ip = incoming.remote_address().ip();
        let validated = incoming.remote_address_validated();
        let decision = {
            let (mut limiter, trusted) = (lock(&sh.router.limiter), sh.router.trusted.contains(ip));
            decide(
                validated,
                ip,
                trusted,
                &mut limiter,
                &mut lock(&sh.limits),
                now(),
            )
        };
        let (id, evicted) = match decision {
            Decision::Retry => {
                incoming.retry();
                continue;
            }
            Decision::Refuse(why) => {
                incoming.refuse();
                lock(&sh.refusals).add(why, Via::Quic, ip);
                continue;
            }
            Decision::Admit { id, evicted } => (id, evicted),
        };
        if let Some(k) = evicted.and_then(|e| lock(&sh.kills).get(&e).cloned()) {
            k.notify_one();
        }
        let kill = Arc::new(Notify::new());
        lock(&sh.kills).insert(id, kill.clone());
        let (tx, rx) = oneshot::channel();
        let conn = handler(incoming, ip, tx);
        tokio::spawn(admitted(sh.clone(), id, kill, rx, conn));
    }
}

/// Runs one admitted connection. Until `auth_ok` fires it holds slot `id`, and the deadline or
/// `kill` drops `conn`, which closes the connection. The slot is released exactly once: at
/// `auth_ok`, when `conn` ends, or when the sender is dropped unfired, which leaves the deadline.
async fn admitted<P: Platform>(
    sh: Arc<Shared<P>>,
    id: u64,
    kill: Arc<Notify>,
    auth_ok: oneshot::Receiver<()>,
    conn: impl Future<Output = ()>,
) {
    let release = || {
        lock(&sh.limits).release(id);
        lock(&sh.kills).remove(&id);
    };
    tokio::pin!(conn);
    let deadline = tokio::time::sleep(AUTH_DEADLINE);
    tokio::pin!(deadline);
    let signal = tokio::select! {
        s = auth_ok => s,
        () = &mut conn => return release(),
        () = &mut deadline => return release(),
        () = kill.notified() => return release(),
    };
    release();
    if signal.is_ok() {
        conn.await;
    } else {
        let _ = tokio::time::timeout_at(deadline.deadline(), conn).await;
    }
}

/// How often [`rotate`] looks at the pinned certificate's age, on tokio's clock.
pub const ROTATE_EVERY: Duration = Duration::from_secs(3600);

/// The pinned certificate in use, and the listener's first QUIC configuration, whose Retry token
/// key every replacement keeps, so a client given a Retry before a change takes no second one.
pub(crate) struct Rotation {
    pub pinned: Pinned,
    quic: quinn::ServerConfig,
}

/// The listener on UDP `bind` with `pinned`'s certificate, and what [`rotate`] needs.
pub(crate) fn pinned_endpoint(
    bind: SocketAddr,
    pinned: Pinned,
) -> io::Result<(Endpoint<Server>, Rotation)> {
    let cfg = server_config(bind, pinned.identity.clone_identity());
    let quic = cfg.quic_config().clone();
    Ok((Endpoint::server(cfg)?, Rotation { pinned, quic }))
}

impl Rotation {
    /// One more listener, on UDP `bind`, with the same certificate and the same QUIC configuration, so the same
    /// Retry token key.
    fn endpoint(&self, bind: SocketAddr) -> io::Result<Endpoint<Server>> {
        let mut cfg = server_config(bind, self.pinned.identity.clone_identity());
        *cfg.quic_config_mut() = self.quic.clone();
        Endpoint::server(cfg)
    }
}

/// The WebTransport listeners: one UDP socket per address of `addrs`, the TCP listeners' own, each with the
/// operator's pair, or else all with one pinned certificate and what replaces it. A bind that fails refuses the
/// start, naming the address, and the sockets bound before it are dropped. Only with no `--listen` (`given`
/// false), an IPv6 address that won't bind is a warning and the others serve without it, as for TCP.
pub(crate) async fn endpoints(
    addrs: &[SocketAddr],
    given: bool,
    operator: Option<(&Path, &Path)>,
) -> io::Result<(Vec<Endpoint<Server>>, Option<Rotation>)> {
    let operator = match operator {
        Some((cert, key)) => Some(
            Identity::load_pemfiles(cert, key)
                .await
                .map_err(|e| refused_start(format!("webtransport: {}: {e}", cert.display())))?,
        ),
        None => None,
    };
    let (mut bound, mut rotation) = (Vec::new(), None);
    for &addr in addrs {
        let made = if let Some(id) = &operator {
            Endpoint::server(server_config(addr, id.clone_identity()))
        } else if let Some(r) = &rotation {
            Rotation::endpoint(r, addr)
        } else {
            let p = crate::tls::pinned(OffsetDateTime::now_utc())
                .map_err(|e| refused_start(format!("webtransport: no pinned certificate: {e}")))?;
            pinned_endpoint(addr, p).map(|(endpoint, r)| {
                rotation = Some(r);
                endpoint
            })
        };
        match made {
            // The address only: nothing about the certificate or its key.
            Ok(endpoint) => {
                log::info!(target: "jdv::net", "webtransport: listening on udp {addr}");
                bound.push(endpoint);
            }
            Err(e) if !given && addr.is_ipv6() => log::warn!(
                target: "jdv::net",
                "webtransport: cannot bind udp {addr}: {e}; serving without it"
            ),
            Err(e) => {
                let why = format!("webtransport: cannot bind udp {addr}: {e}");
                return Err(refused_start(why));
            }
        }
    }
    Ok((bound, rotation))
}

/// Every [`ROTATE_EVERY`], looks at the served certificate's age at `clock()`. From
/// [`Pinned::announce_due`], `make` makes the next one, which is kept here in
/// memory only, and `hashes` names both, the served one first. From [`Pinned::due`] the endpoint
/// takes the next one for new handshakes only and the old key is dropped; `hashes` names the new
/// one, then the old, and [`PINNED_OVERLAP`] later the new one alone. The listener only ever
/// serves one certificate, on every one of `endpoints`, and sessions already open go on. The one exception: when
/// the reload of some socket fails after others took the new certificate, the sockets serve different
/// certificates, every one of them named in `hashes`, until a later look has loaded the new one into them all. A failure to make or load one keeps
/// the served certificate, logs one warning, and is tried again at the next look; a next one
/// first made when the served one is already due is taken at that same look. A next one that is
/// itself due, unserved, after a jump of the clock is dropped and never served, and `hashes` names
/// the served one alone from that look, even if making another fails there. A reload that fails
/// keeps the announced next one, named as before and loaded again at the next look, without
/// `make` being called again. Never ends.
pub(crate) async fn rotate(
    endpoints: &[impl Borrow<Endpoint<Server>>],
    hashes: &watch::Sender<Vec<[u8; 32]>>,
    clock: impl Fn() -> OffsetDateTime,
    r: Rotation,
    make: impl FnMut(OffsetDateTime) -> io::Result<Pinned>,
) {
    // Each socket's reload; one that fails leaves the next one announced, and every socket is loaded again
    // at the next look.
    let load = |q: &quinn::ServerConfig, p: &Pinned| {
        let loaded = endpoints.iter().map(|e| reload(e.borrow(), q, p));
        let last = loaded.collect::<io::Result<Vec<_>>>()?.pop();
        last.ok_or_else(|| io::Error::other("no listener"))
    };
    rotate_with(hashes, clock, r, make, load).await;
}

/// [`rotate`], with `load` in place of the endpoint's reload: it takes the QUIC configuration in
/// use and the certificate to serve, and returns the configuration now in use.
async fn rotate_with(
    hashes: &watch::Sender<Vec<[u8; 32]>>,
    clock: impl Fn() -> OffsetDateTime,
    mut r: Rotation,
    mut make: impl FnMut(OffsetDateTime) -> io::Result<Pinned>,
    mut load: impl FnMut(&quinn::ServerConfig, &Pinned) -> io::Result<quinn::ServerConfig>,
) {
    let mut look = tokio::time::interval_at(Instant::now() + ROTATE_EVERY, ROTATE_EVERY);
    look.set_missed_tick_behavior(MissedTickBehavior::Skip);
    // The error is rcgen's or the endpoint's: no key material.
    let failed = |e: io::Error| {
        log::warn!(
            target: "jdv::net",
            "webtransport: the pinned certificate was not replaced, trying again in 1 h: {e}"
        );
    };
    // The announced certificate, not served yet.
    let mut next: Option<Pinned> = None;
    loop {
        look.tick().await;
        let now = clock();
        // The clock jumped: a next one as old as that is not served, nor named any longer.
        if next.as_ref().is_some_and(|n| n.due(now)) {
            next = None;
            hashes.send_replace(vec![r.pinned.sha256]);
        }
        if next.is_none() && r.pinned.announce_due(now) {
            match make(now) {
                Ok(p) => {
                    hashes.send_replace(vec![r.pinned.sha256, p.sha256]);
                    next = Some(p);
                }
                Err(e) => failed(e),
            }
        }
        let Some(pinned) = next.take_if(|_| r.pinned.due(now)) else {
            continue;
        };
        match load(&r.quic, &pinned) {
            Ok(quic) => {
                hashes.send_replace(vec![pinned.sha256, r.pinned.sha256]);
                // The old certificate's key goes with the old config; the token key is kept.
                r = Rotation { pinned, quic };
                // The old hash stays named this long, though its certificate is served no more.
                tokio::time::sleep(PINNED_OVERLAP).await;
                hashes.send_replace(vec![r.pinned.sha256]);
            }
            Err(e) => {
                next = Some(pinned);
                failed(e);
            }
        }
    }
}

/// Loads `p`'s certificate into `endpoint` for new handshakes only, keeping `quic`'s Retry
/// token key: a client given a Retry before the reload takes no second one (RFC 9000, "Handling a Retry Packet").
/// Returns the configuration loaded, which shares that key and holds only `p`'s certificate.
fn reload(
    endpoint: &Endpoint<Server>,
    quic: &quinn::ServerConfig,
    p: &Pinned,
) -> io::Result<quinn::ServerConfig> {
    let mut cfg = server_config(endpoint.local_addr()?, p.identity.clone_identity());
    let crypto = cfg.quic_config().crypto.clone();
    let q = cfg.quic_config_mut();
    *q = quic.clone();
    q.crypto = crypto;
    let kept = q.clone();
    endpoint.reload_config(cfg, false)?;
    Ok(kept)
}

#[cfg(test)]
mod tests;
