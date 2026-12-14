//! TLS certificate setup and the `/source` body, which names the repository and the release version.
//!
//! An operator-supplied certificate and key are used as given. Otherwise a self-signed pair is made
//! with rcgen for this host's names and kept (mode 0600) in the TLS directory, `/var/lib/jdv/tls` by default; on
//! Windows each of its files is judged through the trusted-files seam (windows/tls.rs). On unix a private key that
//! group or others can use, or that another user owns, stops the start, whichever pair it belongs to.
//! The QUIC listener's pinned certificate is made in memory and never written.

use std::fs::{self, File};
use std::io;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;

#[cfg(feature = "webtransport")]
use time::{Duration, OffsetDateTime};
use tokio_rustls::rustls::ServerConfig;
use tokio_rustls::rustls::pki_types::pem::PemObject;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer};
#[cfg(feature = "webtransport")]
use wtransport::Identity;

/// Where the self-signed pair lives unless told otherwise.
pub const DEFAULT_TLS_DIR: &str = "/var/lib/jdv/tls";

fn other(e: impl std::fmt::Display) -> io::Error {
    io::Error::other(e.to_string())
}

/// The bytes of `path`; an error names `what` the file is, and its path.
fn read_named(what: &str, path: &Path) -> io::Result<Vec<u8>> {
    fs::read(path).map_err(|e| named(what, path, e))
}

/// `e` with `what` the file is and its path before it.
fn named(what: &str, path: &Path, e: io::Error) -> io::Error {
    io::Error::new(e.kind(), format!("{what} {}: {e}", path.display()))
}

/// The `/source` response body: `url` (where this build's source code is) and the release
/// version of this binary.
pub fn source_body(url: &str) -> String {
    format!(
        "repository: {url}\nversion: {}\n",
        env!("CARGO_PKG_VERSION")
    )
}

/// Why jdvd won't start on these listen addresses: one of them is not loopback, the certificate would be the
/// built-in self-signed one (`operator_certificate` is false) and the operator hasn't `accepted` that with
/// `--self-signed-ok`. A browser can't tell that certificate from an impostor's, so beyond loopback it is the
/// operator's choice. The message names the first such address and both ways out; `None` when the start may go on.
pub fn exposure_refusal(
    listen: &[SocketAddr],
    operator_certificate: bool,
    accepted: bool,
) -> Option<String> {
    if operator_certificate || accepted {
        return None;
    }
    let beyond = listen.iter().find(|a| !a.ip().is_loopback())?;
    Some(format!(
        "--listen {beyond}: serving beyond loopback needs a certificate: give --tls-cert with --tls-key, or \
         accept the built-in self-signed certificate with --self-signed-ok"
    ))
}

/// Whose certificate jdvd serves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CertOrigin {
    /// The operator's, from `--tls-cert`.
    Operator,
    /// jdvd's own, self-signed; `new` when this start made it, for the first time or again.
    BuiltIn { new: bool },
}

/// The TLS configuration jdvd serves with, and the certificate in it.
pub struct Served {
    pub config: Arc<ServerConfig>,
    /// The [`fingerprint`] of the leaf certificate.
    pub sha256: String,
    pub source: CertOrigin,
}

impl Served {
    /// The line jdvd logs once at its start, for an operator to compare with what a browser shows.
    pub fn log_line(&self) -> String {
        let whose = match self.source {
            CertOrigin::Operator => "",
            CertOrigin::BuiltIn { new: false } => " (built-in)",
            CertOrigin::BuiltIn { new: true } => " (built-in, new)",
        };
        format!("certificate sha256 {}{whose}", self.sha256)
    }
}

/// A certificate's fingerprint: the SHA-256 of its DER, as 64 lowercase hexadecimal digits.
pub fn fingerprint(der: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(der)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// The file beside the built-in pair that lists the names its certificate was made for, one a line.
#[cfg(unix)]
const NAMES: &str = "names";

/// The names the built-in certificate is made for, each once: the host's name when it is read and is a DNS name,
/// `localhost`, then each listen address that is an address and not a wildcard, in their order.
pub(crate) fn own_names(host: Option<&str>, listen: &[SocketAddr]) -> Vec<String> {
    let ips = listen.iter().map(SocketAddr::ip);
    let ips = ips
        .filter(|ip| !ip.is_unspecified())
        .map(|ip| ip.to_string());
    let host = host.and_then(dns_name).into_iter();
    let mut names = Vec::new();
    for name in host.chain(["localhost".to_owned()]).chain(ips) {
        if !names.contains(&name) {
            names.push(name);
        }
    }
    names
}

/// `host` in lower case, when a certificate can hold it as a DNS name: labels of ASCII letters, digits and inner
/// hyphens, each of 1 to 63 bytes, 253 bytes in all, and not the text of an address.
fn dns_name(host: &str) -> Option<String> {
    let label = |l: &str| {
        let inner = l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
        (1..=63).contains(&l.len()) && inner && !l.starts_with('-') && !l.ends_with('-')
    };
    let named = host.len() <= 253 && host.split('.').all(label);
    (named && host.parse::<std::net::IpAddr>().is_err()).then(|| host.to_ascii_lowercase())
}

/// The host's own name, as the system gives it; `None` when it can't be read as text.
fn host_name() -> Option<String> {
    #[cfg(unix)]
    return Some(rustix::system::uname().nodename().to_str().ok()?.to_owned());
    #[cfg(windows)]
    return std::env::var("COMPUTERNAME").ok();
}

/// Builds the server config from `operator` (certificate and key PEM paths) if given, else from the self-signed
/// pair in `dir`. That pair is made for the host's name, `localhost` and the `listen` addresses ([`own_names`]):
/// on unix it is made when it is not there and again when the names it was made for, listed in the file `names`
/// beside it, are not these; on Windows it is made when it is not there (windows/tls.rs). The answer says whose
/// certificate it is, whether this call made it, and its fingerprint.
pub fn server_config(
    operator: Option<(&Path, &Path)>,
    dir: &Path,
    listen: &[SocketAddr],
) -> io::Result<Served> {
    config_for(operator, dir, &own_names(host_name().as_deref(), listen))
}

/// [`server_config`] with the names of a built-in certificate it makes.
fn config_for(
    operator: Option<(&Path, &Path)>,
    dir: &Path,
    names: &[String],
) -> io::Result<Served> {
    let own = (dir.join("cert.pem"), dir.join("key.pem"));
    let ((cert, key), source) = match operator {
        Some((c, k)) => {
            eprintln!("jdvd: TLS: using operator certificate {}", c.display());
            let cert = read_named("TLS certificate", c)?;
            ((cert, private_key(k)?), CertOrigin::Operator)
        }
        #[cfg(unix)]
        None => {
            let found = own.0.exists() && own.1.exists();
            let made_for = fs::read_to_string(dir.join(NAMES)).ok();
            let new = !found || made_for.as_deref() != Some(&listed(names));
            if new {
                generate(dir, &own.0, &own.1, names)?;
            }
            let (was, at) = (own.0.display(), dir.display());
            let own_pair = "browsers will warn; pass --tls-cert and --tls-key to use your own";
            match (new, found) {
                (false, _) => eprintln!("jdvd: TLS: using self-signed certificate {was}"),
                (true, false) => eprintln!(
                    "jdvd: TLS: no certificate supplied; made a self-signed one in {at} ({own_pair})"
                ),
                (true, true) => eprintln!(
                    "jdvd: TLS: the self-signed certificate in {at} doesn't list the names wanted now, this \
                     host's and the listen addresses; made a new one ({own_pair})"
                ),
            }
            let pair = (fs::read(&own.0)?, private_key(&own.1)?);
            (pair, CertOrigin::BuiltIn { new })
        }
        // The bytes of the handles judged `Private`, the pair written first when it is not there.
        #[cfg(windows)]
        None => {
            let files = jdv_platform_win::trusted::Win32Trusted;
            let (cert, key, new) =
                crate::windows::tls::own_pair(&files, dir, &own.0, &own.1, names)?;
            eprintln!("jdvd: TLS: using the self-signed pair in {}", dir.display());
            ((cert, key), CertOrigin::BuiltIn { new })
        }
    };
    let chain = CertificateDer::pem_slice_iter(&cert)
        .collect::<Result<Vec<_>, _>>()
        .map_err(other)?;
    let leaf = chain
        .first()
        .ok_or_else(|| other("no certificate in the PEM"))?;
    let sha256 = fingerprint(leaf);
    let key = PrivateKeyDer::from_pem_slice(&key).map_err(other)?;
    let cfg = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .map_err(other)?;
    Ok(Served {
        config: Arc::new(cfg),
        sha256,
        source,
    })
}

/// How far a pinned certificate's `notBefore` lies before it is made (1 hour).
#[cfg(feature = "webtransport")]
pub const PINNED_BACKDATE: Duration = Duration::hours(1);
/// A pinned certificate's whole validity, from `notBefore` (13 days; the browsers' limit
/// is under 14).
#[cfg(feature = "webtransport")]
pub const PINNED_VALIDITY: Duration = Duration::days(13);
/// A pinned certificate's age at which it is replaced (7 days).
#[cfg(feature = "webtransport")]
pub const PINNED_ROTATE: Duration = Duration::days(7);
/// A pinned certificate's age at which the next one is made and its hash named beside the served
/// one's (6 days), so a page pins both before the listener changes.
#[cfg(feature = "webtransport")]
pub const PINNED_ANNOUNCE: Duration = Duration::days(6);
/// How long the replaced certificate's hash is still named after the change (300 s).
#[cfg(feature = "webtransport")]
pub const PINNED_OVERLAP: std::time::Duration = std::time::Duration::from_secs(300);

/// The QUIC listener's short-lived certificate for a self-signed install, which
/// the page pins by `sha256`. Its key lives in memory only; it has no `Debug`, so it is never
/// printed.
#[cfg(feature = "webtransport")]
pub struct Pinned {
    pub identity: Identity,
    /// The SHA-256 of the certificate's DER.
    pub sha256: [u8; 32],
    pub made: OffsetDateTime,
}

#[cfg(feature = "webtransport")]
impl Pinned {
    /// Whether it is due to be replaced: from [`PINNED_ROTATE`] after it was made.
    pub fn due(&self, now: OffsetDateTime) -> bool {
        now >= self.made + PINNED_ROTATE
    }

    /// Whether the next one is due to be made and announced: from [`PINNED_ANNOUNCE`] after it
    /// was made.
    pub fn announce_due(&self, now: OffsetDateTime) -> bool {
        now >= self.made + PINNED_ANNOUNCE
    }
}

/// A new pinned certificate made at `now`: self-signed ECDSA P-256 for `localhost`, valid from
/// `now` − [`PINNED_BACKDATE`] for [`PINNED_VALIDITY`]. Nothing is written to disk.
#[cfg(feature = "webtransport")]
pub fn pinned(now: OffsetDateTime) -> io::Result<Pinned> {
    let not_before = now - PINNED_BACKDATE;
    let identity = Identity::self_signed_builder()
        .subject_alt_names(["localhost"])
        .not_before(not_before)
        .offset_from_not_before(PINNED_VALIDITY)
        .build()
        .map_err(other)?;
    let cert = identity.certificate_chain().as_slice().first();
    let sha256 = *cert.ok_or_else(|| other("no certificate"))?.hash().as_ref();
    Ok(Pinned {
        identity,
        sha256,
        made: now,
    })
}

/// Why jdvd won't serve the private key at `key`, whose file has this `mode` and `owner`: a group or other
/// permission bit, or an owner that is neither root nor `me`, the uid jdvd runs as. Anyone who can read the key
/// can pass for this host, and anyone who can write it chooses the key. `None` when the key may be served.
#[cfg(unix)]
fn key_refusal(key: &Path, mode: u32, owner: u32, me: u32) -> Option<String> {
    let (k, mode) = (key.display(), mode & 0o7777);
    if mode & 0o077 != 0 {
        return Some(format!(
            "TLS key {k} has group or other permission bits (mode {mode:04o}); `chmod 600 {k}` fixes it"
        ));
    }
    (owner != 0 && owner != me).then(|| {
        format!("TLS key {k} (mode {mode:04o}) is owned by uid {owner}, not by root or jdvd's own uid {me}")
    })
}

/// The bytes of the private key jdvd is about to serve, the operator's or its own (a symlink is followed): read
/// from the one handle whose mode and owner pass [`key_refusal`], so the file judged is the file read.
#[cfg(unix)]
fn private_key(key: &Path) -> io::Result<Vec<u8>> {
    use std::io::Read;
    use std::os::unix::fs::MetadataExt;
    let unread = |e| named("TLS key", key, e);
    let mut file = File::open(key).map_err(unread)?;
    let m = file.metadata().map_err(unread)?;
    let me = rustix::process::geteuid().as_raw();
    if let Some(why) = key_refusal(key, m.mode(), m.uid(), me) {
        return Err(other(why));
    }
    let mut pem = Vec::new();
    file.read_to_end(&mut pem).map_err(unread)?;
    Ok(pem)
}

/// On Windows the operator's key is read as it is; the built-in key's access list is windows/tls.rs's.
#[cfg(windows)]
fn private_key(key: &Path) -> io::Result<Vec<u8>> {
    read_named("TLS key", key)
}

/// The text of the `names` file for `names`: one a line.
#[cfg(unix)]
fn listed(names: &[String]) -> String {
    names.iter().map(|n| format!("{n}\n")).collect()
}

/// Makes the TLS directory 0700 if it is missing, then writes a fresh pair for `names` there with [`write_pair`]
/// and, last, the list of those names, each file 0600. The old list goes first, so a crash on the way leaves no
/// list, and the next start writes again.
#[cfg(unix)]
fn generate(dir: &Path, cert: &Path, key: &Path, names: &[String]) -> io::Result<()> {
    use std::fs::OpenOptions;
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)?;
    // create_new refuses to follow a planted symlink.
    let create = |tmp: &Path| {
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(tmp)
    };
    let list = dir.join(NAMES);
    match fs::remove_file(&list) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    write_pair(cert, key, names, create)?;
    put(&list, listed(names).as_bytes(), &create)
}

/// Writes `bytes` to `path`: the file is made by `create` at a temporary name, written, synced and renamed into
/// place, so a crash leaves no truncated file.
fn put(path: &Path, bytes: &[u8], create: &impl Fn(&Path) -> io::Result<File>) -> io::Result<()> {
    use std::io::Write;
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    match fs::remove_file(&tmp) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    let mut f = create(Path::new(&tmp))?;
    f.write_all(bytes)?;
    f.sync_all()?;
    fs::rename(&tmp, path)
}

/// Writes a fresh self-signed pair for `names`, replacing any half-present one. Each file goes through [`put`],
/// key first: a crash leaves no truncated file, and a missing `cert.pem` makes the next start write again.
pub(crate) fn write_pair(
    cert: &Path,
    key: &Path,
    names: &[String],
    create: impl Fn(&Path) -> io::Result<File>,
) -> io::Result<()> {
    let ck = rcgen::generate_simple_self_signed(names).map_err(other)?;
    let _ = fs::remove_file(cert);
    put(key, ck.signing_key.serialize_pem().as_bytes(), &create)?;
    put(cert, ck.cert.pem().as_bytes(), &create)
}

/// A server config for tests: the self-signed pair in `dir` on unix; on Windows, whose own pair
/// passes only on files owned by SYSTEM or Administrators, an operator pair
/// written there.
#[cfg(test)]
pub(crate) fn test_config(dir: &Path) -> Arc<ServerConfig> {
    #[cfg(unix)]
    return server_config(None, dir, &[]).unwrap().config;
    #[cfg(not(unix))]
    {
        let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let (c, k) = (dir.join("c.pem"), dir.join("k.pem"));
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(&c, ck.cert.pem()).unwrap();
        std::fs::write(&k, ck.signing_key.serialize_pem()).unwrap();
        server_config(Some((&c, &k)), dir, &[]).unwrap().config
    }
}

#[cfg(test)]
mod tests;
