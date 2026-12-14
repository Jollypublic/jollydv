//! The local control socket: `jdv status`, `jdv session list`, `jdv session close <id>` and
//! `jdv sign-in reset <name>` from the CLI. Framing is the CLI's: a 4-byte big-endian length, then that
//! many bytes of `jdv_proto::control_socket` CBOR; one request and one response per connection.

use std::io;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use jdv_proto::control_socket::{Request, Response, SessionInfo};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::time::Instant;

use crate::failure_budget::{FailureBudget, hashed_buckets::HashedBuckets};
use crate::sessions::{Platform, Registry};

/// The CLI's message cap.
const MAX_MESSAGE: usize = 1 << 20;
/// A peer that stalls mid-message is dropped after this.
const IO_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_SOCKET: &str = "/run/jdv/control.sock";

/// What the control socket asks of the session registry.
pub trait Sessions: Send + Sync + 'static {
    fn count(&self) -> u64;
    /// At most 256 rows, jdv_proto::control_socket's limit.
    fn list(&self) -> Vec<SessionInfo>;
    /// False for an unknown id.
    fn closes(&self, id: &str) -> bool;
}

impl<P: Platform> Sessions for Registry<P> {
    fn count(&self) -> u64 {
        self.count() as u64
    }
    fn list(&self) -> Vec<SessionInfo> {
        Registry::list(self)
    }
    fn closes(&self, id: &str) -> bool {
        Registry::closes(self, id)
    }
}

/// `$JDV_CONTROL_SOCKET`, as jdv-cli reads it, else `/run/jdv/control.sock`.
pub fn socket_path() -> PathBuf {
    std::env::var_os("JDV_CONTROL_SOCKET").map_or_else(|| DEFAULT_SOCKET.into(), PathBuf::from)
}

fn error(message: &str) -> Response {
    Response::Error {
        message: message.into(),
    }
}

/// Answers one request; `cert` is the serving certificate's fingerprint, for `status`, and `budget`
/// the sign-in's failure budget, for `sign_in_reset`.
pub(crate) fn handle(
    req: Request,
    reg: &dyn Sessions,
    started: Instant,
    cert: &str,
    budget: &FailureBudget<HashedBuckets>,
) -> Response {
    match req {
        Request::Status => Response::Status {
            version: env!("CARGO_PKG_VERSION").into(),
            uptime_s: started.elapsed().as_secs(),
            sessions: reg.count(),
            cert_sha256: Some(cert.to_owned()),
        },
        Request::SessionList => Response::Sessions(reg.list()),
        Request::SessionClose { id } if reg.closes(&id) => Response::Closed,
        Request::SessionClose { .. } => error("unknown session"),
        // The same answer whether the name has failures, none, or no account; the line names no one.
        Request::SignInReset { name } => {
            budget.clear(&name);
            log::info!(target: crate::sign_in::AUDIT, "sign-in reset: one name's sign-in failures cleared");
            Response::SignInReset
        }
    }
}

/// Prepares `path` for root (`owner` is 0 in production): the directory must be a real directory
/// owned by `owner` with no group or other write (made 0755 if missing); a stale file at `path` is
/// removed first.
fn prepare(path: &Path, owner: u32) -> io::Result<()> {
    let dir = path.parent().unwrap_or(Path::new("/"));
    if let Err(e) = std::fs::DirBuilder::new().mode(0o755).create(dir)
        && e.kind() != io::ErrorKind::AlreadyExists
    {
        return Err(e);
    }
    let m = std::fs::symlink_metadata(dir)?;
    if !m.is_dir() || m.uid() != owner || m.mode() & 0o022 != 0 {
        return Err(io::Error::other(format!(
            "{} must be a directory owned by root with no group or other write",
            dir.display()
        )));
    }
    match std::fs::symlink_metadata(path) {
        Ok(m) if !m.is_dir() => std::fs::remove_file(path),
        _ => Ok(()),
    }
}

/// Binds `path` as [`prepare`] leaves it, with mode 0600.
pub fn bind(path: &Path, owner: u32) -> io::Result<UnixListener> {
    prepare(path, owner)?;
    let listener = UnixListener::bind(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    Ok(listener)
}

/// What every answer is made from: the sessions, jdvd's start and the serving certificate's fingerprint.
#[derive(Clone)]
pub struct Served {
    pub reg: Arc<dyn Sessions>,
    pub started: Instant,
    pub cert_sha256: Arc<str>,
    /// The sign-in's failure budget, the one `sign_in::Router` asks.
    pub(crate) budget: FailureBudget<HashedBuckets>,
}

/// Serves connections until an accept error. Only peers with uid `allowed` (root) are read from.
pub async fn serve(listener: UnixListener, served: Served, allowed: u32) {
    while let Ok((conn, _)) = listener.accept().await {
        admit(conn, served.clone(), allowed);
    }
}

/// Checks the peer's uid through `SO_PEERCRED` and serves it; any other peer is refused before a byte
/// is read (dropping `conn` closes it).
fn admit(conn: UnixStream, served: Served, allowed: u32) {
    if conn.peer_cred().is_ok_and(|c| c.uid() == allowed) {
        tokio::spawn(async move {
            let _ = tokio::time::timeout(IO_TIMEOUT, connection(conn, &served)).await;
        });
    }
}

async fn connection(mut conn: UnixStream, served: &Served) -> io::Result<()> {
    let resp = match read_request(&mut conn).await? {
        Ok(req) => handle(
            req,
            &*served.reg,
            served.started,
            &served.cert_sha256,
            &served.budget,
        ),
        Err(msg) => error(msg),
    };
    let body = resp.encode();
    let mut out = (body.len() as u32).to_be_bytes().to_vec();
    out.extend_from_slice(&body);
    conn.write_all(&out).await?;
    conn.shutdown().await
}

/// `Err(message)` inside is a refusal to answer with `error`.
async fn read_request(conn: &mut UnixStream) -> io::Result<Result<Request, &'static str>> {
    let len = conn.read_u32().await? as usize;
    if len > MAX_MESSAGE {
        return Ok(Err("message too large"));
    }
    let mut body = vec![0u8; len];
    conn.read_exact(&mut body).await?;
    Ok(Request::decode(&body).map_err(|_| "malformed request"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[derive(Default)]
    struct Fake(Mutex<Vec<String>>);

    impl Sessions for Fake {
        fn count(&self) -> u64 {
            self.0.lock().unwrap().len() as u64
        }
        fn list(&self) -> Vec<SessionInfo> {
            let ids = self.0.lock().unwrap();
            let row = |id: &String| SessionInfo {
                id: id.clone(),
                user: "ann".into(),
                kind: "virtual".into(),
                attached: false,
            };
            ids.iter().map(row).collect()
        }
        fn closes(&self, id: &str) -> bool {
            let mut ids = self.0.lock().unwrap();
            let n = ids.len();
            ids.retain(|i| i != id);
            ids.len() != n
        }
    }

    fn fake() -> Arc<Fake> {
        Arc::new(Fake(Mutex::new(vec!["s1".into(), "s2".into()])))
    }

    #[test]
    fn requests_against_a_fake_registry() {
        let (reg, t, b) = (
            fake(),
            Instant::now(),
            FailureBudget::<HashedBuckets>::new().unwrap(),
        );
        let handle = |req| handle(req, &*reg, t, CERT, &b);
        match handle(Request::Status) {
            Response::Status {
                version, sessions, ..
            } => assert_eq!((version.as_str(), sessions), (env!("CARGO_PKG_VERSION"), 2)),
            r => panic!("{r:?}"),
        }
        let Response::Sessions(rows) = handle(Request::SessionList) else {
            panic!()
        };
        assert_eq!(rows.len(), 2);
        assert_eq!(
            (rows[0].id.as_str(), rows[0].kind.as_str()),
            ("s1", "virtual")
        );
        let close = |id: &str| handle(Request::SessionClose { id: id.into() });
        assert_eq!(close("s1"), Response::Closed);
        assert!(matches!(close("s1"), Response::Error { .. }));
        assert_eq!(reg.count(), 1);
    }

    /// Spends `name`'s budget: ten failures.
    fn spend(b: &FailureBudget<HashedBuckets>, name: &str) {
        let now = std::time::Instant::now();
        for _ in 0..10 {
            b.check(name, now).unwrap().failed(now);
        }
        assert!(b.check(name, now).is_err());
    }

    /// `sign_in_reset` gives a spent name its room back and leaves another's spent, logged with no name; the
    /// answer is `sign_in_reset` for a spent name, one with no failures and one that doesn't exist.
    #[test]
    fn sign_in_reset_clears_one_names_budget() {
        let (reg, t, b) = (
            fake(),
            Instant::now(),
            FailureBudget::<HashedBuckets>::new().unwrap(),
        );
        let names = ["Alice", "carol", "jdv-no-such-user-xyz"];
        // A name in none of their buckets.
        let other = (0..)
            .map(|i| format!("user{i}"))
            .find(|o| names.iter().all(|n| b.index(o) != b.index(n)))
            .unwrap();
        spend(&b, "alice");
        spend(&b, &other);
        for name in names {
            crate::log::capture::start();
            let got = handle(
                Request::SignInReset { name: name.into() },
                &*reg,
                t,
                CERT,
                &b,
            );
            assert_eq!(got, Response::SignInReset, "{name}");
            let lines = crate::log::capture::take();
            assert_eq!(
                lines,
                ["INFO jdv::auth: sign-in reset: one name's sign-in failures cleared"]
            );
        }
        let now = std::time::Instant::now();
        assert!(b.check("alice", now).is_ok(), "alice has room again");
        assert!(b.check(&other, now).is_err(), "{other}'s is untouched");
    }

    fn me() -> u32 {
        rustix::process::getuid().as_raw()
    }

    /// The fingerprint the test server is started with: 64 hexadecimal digits.
    const CERT: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

    /// A client end whose server end is admitted as `admit` would, trusting only uid `allowed`.
    fn start(allowed: u32) -> UnixStream {
        let (client, server) = UnixStream::pair().unwrap();
        let served = Served {
            reg: fake(),
            started: Instant::now(),
            cert_sha256: CERT.into(),
            budget: FailureBudget::<HashedBuckets>::new().unwrap(),
        };
        admit(server, served, allowed);
        client
    }

    async fn exchange(mut c: UnixStream, frame: &[u8]) -> Vec<u8> {
        let _ = c.write_all(frame).await;
        let mut out = Vec::new();
        let _ = c.read_to_end(&mut out).await;
        out
    }

    fn framed(body: &[u8]) -> Vec<u8> {
        let mut f = (body.len() as u32).to_be_bytes().to_vec();
        f.extend_from_slice(body);
        f
    }

    fn response(raw: &[u8]) -> Response {
        let len = u32::from_be_bytes(raw[..4].try_into().unwrap()) as usize;
        assert_eq!(raw.len(), 4 + len);
        Response::decode(&raw[4..]).unwrap()
    }

    #[tokio::test]
    async fn non_root_peer_is_refused_without_a_reply() {
        // The server here trusts one uid that isn't ours: uid 0 as in production, or uid 1 when the tests run as root
        // (a self-test runs the jdvd suite as root on a real host).
        let other = if me() == 0 { 1 } else { 0 };
        let raw = exchange(start(other), &framed(&Request::Status.encode())).await;
        assert!(raw.is_empty());
    }

    /// The status answer carries the fingerprint the server was started with.
    #[tokio::test]
    async fn status_carries_the_serving_certificates_fingerprint() {
        let raw = exchange(start(me()), &framed(&Request::Status.encode())).await;
        let Response::Status { cert_sha256, .. } = response(&raw) else {
            panic!("not a status")
        };
        assert_eq!(cert_sha256.as_deref(), Some(CERT));
    }

    #[tokio::test]
    async fn trusted_peer_gets_one_framed_response() {
        let raw = exchange(start(me()), &framed(&Request::SessionList.encode())).await;
        assert!(matches!(response(&raw), Response::Sessions(r) if r.len() == 2));
    }

    #[tokio::test]
    async fn oversize_length_and_malformed_body_get_error() {
        let big = ((MAX_MESSAGE + 1) as u32).to_be_bytes();
        let raw = exchange(start(me()), &big).await;
        assert!(matches!(response(&raw), Response::Error { .. }));
        let raw = exchange(start(me()), &framed(b"\xff\xff not cbor")).await;
        assert!(matches!(response(&raw), Response::Error { .. }));
    }

    #[test]
    fn prepare_checks_the_directory_and_removes_a_stale_file() {
        let d = std::env::temp_dir().join(format!("jdvd-ctl-prep-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let path = d.join("control.sock");
        prepare(&path, me()).unwrap(); // makes the directory
        assert_eq!(
            std::fs::metadata(&d).unwrap().permissions().mode() & 0o022,
            0
        );
        std::fs::write(&path, b"stale").unwrap();
        prepare(&path, me()).unwrap();
        assert!(!path.exists());
        // Owned by someone else, or group-writable: refused.
        assert!(prepare(&path, me() + 1).is_err());
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o775)).unwrap();
        assert!(prepare(&path, me()).is_err());
        let _ = std::fs::remove_dir_all(&d);
    }
}
