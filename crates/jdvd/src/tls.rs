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
pub enum Source {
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
    pub source: Source,
}

impl Served {
    /// The line jdvd logs once at its start, for an operator to compare with what a browser shows.
    pub fn log_line(&self) -> String {
        let whose = match self.source {
            Source::Operator => "",
            Source::BuiltIn { new: false } => " (built-in)",
            Source::BuiltIn { new: true } => " (built-in, new)",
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
            ((cert, private_key(k)?), Source::Operator)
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
            (pair, Source::BuiltIn { new })
        }
        // The bytes of the handles judged `Private`, the pair written first when it is not there.
        #[cfg(windows)]
        None => {
            let files = jdv_platform_win::trusted::Win32;
            let (cert, key, new) = crate::win_tls::own_pair(&files, dir, &own.0, &own.1, names)?;
            eprintln!("jdvd: TLS: using the self-signed pair in {}", dir.display());
            ((cert, key), Source::BuiltIn { new })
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
mod tests {
    use super::*;
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;

    struct Scratch(PathBuf);
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn scratch(name: &str) -> Scratch {
        let d = std::env::temp_dir().join(format!("jdvd-tls-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        Scratch(d)
    }

    /// Port 8443 of an address given as numbers.
    fn on(ip: impl Into<std::net::IpAddr>) -> SocketAddr {
        SocketAddr::new(ip.into(), 8443)
    }

    #[test]
    fn loopback_only_is_never_refused() {
        use std::net::{Ipv4Addr, Ipv6Addr};
        let lo = [on(Ipv4Addr::LOCALHOST), on(Ipv6Addr::LOCALHOST)];
        let other = on(Ipv4Addr::new(127, 9, 9, 9));
        for (operator, accepted) in [(false, false), (true, false), (false, true)] {
            assert_eq!(exposure_refusal(&lo, operator, accepted), None);
            assert_eq!(exposure_refusal(&[other], operator, accepted), None);
        }
    }

    /// An address beyond loopback, the wildcard ones included, is refused on the built-in certificate until
    /// the operator accepts it or gives a certificate.
    #[test]
    fn beyond_loopback_needs_a_certificate_or_the_operators_word() {
        use std::net::{Ipv4Addr, Ipv6Addr};
        let v6 = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 7);
        // The IPv4 loopback address in its IPv6-mapped form is not loopback here: refusing is the safe side.
        let mapped = Ipv4Addr::LOCALHOST.to_ipv6_mapped();
        let beyond = [
            on(mapped),
            on(Ipv4Addr::new(192, 0, 2, 7)),
            on(Ipv4Addr::UNSPECIFIED),
            on(Ipv6Addr::UNSPECIFIED),
            on(v6),
        ];
        for addr in beyond {
            let listen = [on(Ipv4Addr::LOCALHOST), addr];
            assert!(exposure_refusal(&listen, false, false).is_some(), "{addr}");
            assert_eq!(exposure_refusal(&listen, true, false), None, "{addr}");
            assert_eq!(exposure_refusal(&listen, false, true), None, "{addr}");
        }
    }

    #[test]
    fn the_refusal_names_the_first_address_beyond_loopback_and_both_ways_out() {
        use std::net::{Ipv4Addr, Ipv6Addr};
        let first = on(Ipv4Addr::new(192, 0, 2, 7));
        let listen = [on(Ipv4Addr::LOCALHOST), first, on(Ipv6Addr::UNSPECIFIED)];
        let why = exposure_refusal(&listen, false, false).expect("refused");
        assert_eq!(
            why,
            format!(
                "--listen {first}: serving beyond loopback needs a certificate: give --tls-cert with --tls-key, \
                 or accept the built-in self-signed certificate with --self-signed-ok"
            )
        );
        assert!(!why.contains("[::]"), "{why}");
    }

    #[cfg(unix)]
    #[test]
    fn self_signed_is_made_0600_and_reused() {
        let s = scratch("own");
        let dir = s.0.join("tls");
        server_config(None, &dir, &[]).unwrap();
        let cert = fs::read(dir.join("cert.pem")).unwrap();
        for f in ["cert.pem", "key.pem"] {
            let m = fs::metadata(dir.join(f)).unwrap().permissions().mode();
            assert_eq!(m & 0o777, 0o600, "{f}");
        }
        let names: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(
            names.len(),
            3,
            "the pair and its names, no temporary file: {names:?}"
        );
        let m = fs::metadata(dir.join("names"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(m & 0o777, 0o600, "names");
        server_config(None, &dir, &[]).unwrap();
        assert_eq!(cert, fs::read(dir.join("cert.pem")).unwrap());
    }

    /// The names in the certificate at `cert`, each with its type: `dns:` and the name, or `ip:` and the address.
    #[cfg(unix)]
    fn names_in(cert: &Path) -> Vec<String> {
        use std::net::{Ipv4Addr, Ipv6Addr};
        use x509_parser::extensions::GeneralName;
        let der = CertificateDer::from_pem_file(cert).unwrap();
        let (_, cert) = x509_parser::parse_x509_certificate(&der).unwrap();
        let san = cert.subject_alternative_name().unwrap().unwrap();
        let text = |n: &GeneralName| match n {
            GeneralName::DNSName(d) => format!("dns:{d}"),
            GeneralName::IPAddress(b) => match <[u8; 4]>::try_from(*b) {
                Ok(v4) => format!("ip:{}", Ipv4Addr::from(v4)),
                Err(_) => format!("ip:{}", Ipv6Addr::from(<[u8; 16]>::try_from(*b).unwrap())),
            },
            other => panic!("{other:?}"),
        };
        san.value.general_names.iter().map(text).collect()
    }

    /// Two literal listen addresses, as numbers, and their texts.
    fn two_addresses() -> ([SocketAddr; 2], [String; 2]) {
        let v4 = std::net::Ipv4Addr::new(192, 0, 2, 7);
        let v6 = std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 7);
        ([on(v4), on(v6)], [v4.to_string(), v6.to_string()])
    }

    /// The host's name in lower case, `localhost`, then each literal listen address, each once.
    #[test]
    fn the_names_are_the_host_localhost_and_the_literal_listen_addresses() {
        let (listen, [v4, v6]) = two_addresses();
        let names = own_names(Some("Box-7.example.test"), &listen);
        assert_eq!(names, ["box-7.example.test", "localhost", &v4, &v6]);
        let twice = [listen[0], SocketAddr::new(listen[0].ip(), 9443)];
        assert_eq!(own_names(Some("localhost"), &twice), ["localhost", &v4]);
    }

    /// A wildcard address adds no name, and a host name that can't be read or isn't a DNS name is left out.
    #[test]
    fn a_wildcard_address_or_an_unusable_host_name_adds_no_name() {
        use std::net::{Ipv4Addr, Ipv6Addr};
        let wild = [on(Ipv4Addr::UNSPECIFIED), on(Ipv6Addr::UNSPECIFIED)];
        assert_eq!(own_names(Some("box"), &wild), ["box", "localhost"]);
        for host in [
            None,
            Some(""),
            Some("a b"),
            Some("box_1"),
            Some("-box"),
            Some("h\u{e9}te"),
        ] {
            assert_eq!(own_names(host, &wild), ["localhost"], "{host:?}");
        }
        let long = "a".repeat(64);
        assert_eq!(own_names(Some(&long), &[]), ["localhost"]);
    }

    #[cfg(unix)]
    #[test]
    fn the_built_in_certificate_holds_its_names() {
        let s = scratch("names");
        let (listen, [v4, v6]) = two_addresses();
        config_for(None, &s.0, &own_names(Some("box-7"), &listen)).unwrap();
        // The host's name and `localhost` as DNS names, each address as an IP name.
        let held = names_in(&s.0.join("cert.pem"));
        let (v4, v6) = (format!("ip:{v4}"), format!("ip:{v6}"));
        assert_eq!(held, ["dns:box-7", "dns:localhost", &v4, &v6]);
    }

    /// The names the pair was made for are listed beside it, one a line.
    #[cfg(unix)]
    fn listed_in(dir: &Path) -> String {
        fs::read_to_string(dir.join("names")).unwrap()
    }

    #[cfg(unix)]
    #[test]
    fn a_changed_list_remakes_the_pair_and_an_unchanged_one_keeps_the_key() {
        let s = scratch("names-changed");
        let (listen, [v4, v6]) = two_addresses();
        let key = || fs::read(s.0.join("key.pem")).unwrap();
        let one = own_names(Some("box-7"), &listen[..1]);
        config_for(None, &s.0, &one).unwrap();
        assert_eq!(listed_in(&s.0), format!("box-7\nlocalhost\n{v4}\n"));
        let first = key();
        config_for(None, &s.0, &one).unwrap();
        assert_eq!(key(), first, "the same list keeps the pair");
        // One address more, then one name less: each is another list.
        let more = own_names(Some("box-7"), &listen);
        for (other, n) in [(more, 4), (own_names(None, &listen[..1]), 2)] {
            let before = key();
            config_for(None, &s.0, &other).unwrap();
            assert_ne!(key(), before, "{other:?}");
            let held = names_in(&s.0.join("cert.pem"));
            let named = |(h, o): (&String, &String)| h.split_once(':').unwrap().1 == o;
            assert!(
                held.len() == n && held.iter().zip(&other).all(named),
                "{held:?}"
            );
        }
        assert_eq!(listed_in(&s.0), format!("localhost\n{v4}\n"));
        assert!(!listed_in(&s.0).contains(&v6));
    }

    #[cfg(unix)]
    #[test]
    fn a_missing_names_file_remakes_the_pair() {
        let s = scratch("names-missing");
        let names = own_names(Some("box-7"), &[]);
        config_for(None, &s.0, &names).unwrap();
        let first = fs::read(s.0.join("key.pem")).unwrap();
        fs::remove_file(s.0.join("names")).unwrap();
        config_for(None, &s.0, &names).unwrap();
        assert_ne!(fs::read(s.0.join("key.pem")).unwrap(), first);
        assert_eq!(listed_in(&s.0), "box-7\nlocalhost\n");
    }

    /// A temporary file left by a start that died on the way is cleared, and the start succeeds.
    #[cfg(unix)]
    #[test]
    fn leftover_temporary_files_are_cleared() {
        let s = scratch("names-leftover");
        for left in ["key.pem.tmp", "cert.pem.tmp", "names.tmp"] {
            fs::write(s.0.join(left), "half").unwrap();
        }
        let names = own_names(Some("box-7"), &[]);
        config_for(None, &s.0, &names).unwrap();
        let mut files: Vec<_> = fs::read_dir(&s.0)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        files.sort();
        assert_eq!(files, ["cert.pem", "key.pem", "names"]);
        assert_eq!(listed_in(&s.0), "box-7\nlocalhost\n");
    }

    /// The operator's certificate is served as it is, whatever the names, and no list is written.
    #[test]
    fn the_operators_certificate_is_not_remade() {
        let s = scratch("names-operator");
        let ck = rcgen::generate_simple_self_signed(vec!["example.test".to_string()]).unwrap();
        let (c, k) = (s.0.join("c.pem"), s.0.join("k.pem"));
        fs::write(&c, ck.cert.pem()).unwrap();
        fs::write(&k, ck.signing_key.serialize_pem()).unwrap();
        #[cfg(unix)]
        fs::set_permissions(&k, fs::Permissions::from_mode(0o600)).unwrap();
        config_for(Some((&c, &k)), &s.0, &own_names(Some("box-7"), &[])).unwrap();
        assert_eq!(fs::read_to_string(&c).unwrap(), ck.cert.pem());
        assert!(!s.0.join("names").exists());
    }

    /// The SHA-256 of `abc`, from the standard's own examples.
    #[test]
    fn a_known_der_gives_its_known_digest() {
        let abc = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        assert_eq!(fingerprint(b"abc"), abc);
    }

    #[test]
    fn the_log_line_says_whose_certificate_it_is() {
        let config = test_config(&scratch("line").0);
        let mut served = Served {
            config,
            sha256: "0f".repeat(32),
            source: Source::Operator,
        };
        let digits = "0f".repeat(32);
        assert_eq!(served.log_line(), format!("certificate sha256 {digits}"));
        served.source = Source::BuiltIn { new: false };
        assert_eq!(
            served.log_line(),
            format!("certificate sha256 {digits} (built-in)")
        );
        served.source = Source::BuiltIn { new: true };
        assert_eq!(
            served.log_line(),
            format!("certificate sha256 {digits} (built-in, new)")
        );
    }

    /// The fingerprint is of the certificate in the file, and the pair is new only at the start that made it.
    #[cfg(unix)]
    #[test]
    fn the_served_fingerprint_is_the_certificates_and_a_made_pair_is_new() {
        let s = scratch("served");
        let on_disk = || {
            let der = CertificateDer::from_pem_file(s.0.join("cert.pem")).unwrap();
            fingerprint(&der)
        };
        let names = own_names(Some("box-7"), &[]);
        let made = config_for(None, &s.0, &names).unwrap();
        assert_eq!(
            (made.source, &made.sha256),
            (Source::BuiltIn { new: true }, &on_disk())
        );
        assert_eq!(made.sha256.len(), 64);
        let kept = config_for(None, &s.0, &names).unwrap();
        assert_eq!(
            (kept.source, &kept.sha256),
            (Source::BuiltIn { new: false }, &made.sha256)
        );
        let remade = config_for(None, &s.0, &own_names(None, &[])).unwrap();
        assert_eq!(
            (remade.source, &remade.sha256),
            (Source::BuiltIn { new: true }, &on_disk())
        );
        assert_ne!(remade.sha256, made.sha256);
        let operator = (s.0.join("cert.pem"), s.0.join("key.pem"));
        let theirs = config_for(Some((&operator.0, &operator.1)), &s.0, &names).unwrap();
        assert_eq!(
            (theirs.source, theirs.sha256),
            (Source::Operator, on_disk())
        );
    }

    #[cfg(unix)]
    #[test]
    fn half_present_pair_is_replaced() {
        let s = scratch("half");
        fs::write(s.0.join("cert.pem"), "junk").unwrap();
        server_config(None, &s.0, &[]).unwrap();
        let cert = fs::read_to_string(s.0.join("cert.pem")).unwrap();
        assert!(cert.starts_with("-----BEGIN CERTIFICATE-----"), "{cert}");
        assert!(s.0.join("key.pem").exists());
    }

    #[test]
    fn operator_pair_is_used_and_default_dir_untouched() {
        let supplied = scratch("op-supplied");
        let ck = rcgen::generate_simple_self_signed(vec!["example.test".to_string()]).unwrap();
        let (c, k) = (supplied.0.join("c.pem"), supplied.0.join("k.pem"));
        fs::write(&c, ck.cert.pem()).unwrap();
        fs::write(&k, ck.signing_key.serialize_pem()).unwrap();
        #[cfg(unix)]
        fs::set_permissions(&k, fs::Permissions::from_mode(0o600)).unwrap();
        let dir = scratch("op-dir");
        server_config(Some((&c, &k)), &dir.0, &[]).unwrap();
        assert_eq!(fs::read_dir(&dir.0).unwrap().count(), 0);
    }

    #[test]
    fn bad_operator_files_are_errors() {
        let s = scratch("bad");
        let d = &s.0;
        fs::write(d.join("c.pem"), "not pem").unwrap();
        fs::write(d.join("k.pem"), "not pem").unwrap();
        assert!(server_config(Some((&d.join("c.pem"), &d.join("k.pem"))), d, &[]).is_err());
        assert!(server_config(Some((&d.join("none"), &d.join("none"))), d, &[]).is_err());
    }

    /// A certificate or key that can't be opened is named in the error.
    #[test]
    fn a_file_that_cannot_be_opened_is_named() {
        let s = scratch("unopened");
        let (c, k) = (s.0.join("c.pem"), s.0.join("k.pem"));
        let refused = |c: &Path, k: &Path| match server_config(Some((c, k)), &s.0, &[]) {
            Ok(_) => panic!("served"),
            Err(e) => e.to_string(),
        };
        let no_cert = refused(&c, &k);
        assert!(
            no_cert.starts_with(&format!("TLS certificate {}: ", c.display())),
            "{no_cert}"
        );
        fs::write(&c, "").unwrap();
        let no_key = refused(&c, &k);
        assert!(
            no_key.starts_with(&format!("TLS key {}: ", k.display())),
            "{no_key}"
        );
    }

    /// Writes an operator pair in `d` with the key at `mode`; returns (cert, key).
    #[cfg(unix)]
    fn operator_pair(d: &Path, mode: u32) -> (PathBuf, PathBuf) {
        let ck = rcgen::generate_simple_self_signed(vec!["example.test".to_string()]).unwrap();
        let (c, k) = (d.join("c.pem"), d.join("k.pem"));
        fs::write(&c, ck.cert.pem()).unwrap();
        fs::write(&k, ck.signing_key.serialize_pem()).unwrap();
        fs::set_permissions(&k, fs::Permissions::from_mode(mode)).unwrap();
        (c, k)
    }

    /// What the start says of a key at `mode` that group or others can use.
    #[cfg(unix)]
    fn shared(k: &Path, mode: u32) -> String {
        let k = k.display();
        format!(
            "TLS key {k} has group or other permission bits (mode {mode:04o}); `chmod 600 {k}` fixes it"
        )
    }

    /// Any group or other bit on the key stops the start, with the path and the mode.
    #[cfg(unix)]
    #[test]
    fn a_key_with_a_group_or_other_bit_is_refused() {
        for mode in [0o640, 0o604, 0o644, 0o610, 0o601] {
            let s = scratch(&format!("mode-{mode:o}"));
            let (c, k) = operator_pair(&s.0, mode);
            let e = server_config(Some((&c, &k)), &s.0, &[])
                .err()
                .expect("refused");
            assert_eq!(e.to_string(), shared(&k, mode));
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_key_only_its_owner_can_use_passes() {
        for mode in [0o600, 0o400] {
            let s = scratch(&format!("mode-{mode:o}"));
            let (c, k) = operator_pair(&s.0, mode);
            crate::log::capture::start();
            server_config(Some((&c, &k)), &s.0, &[]).unwrap();
            assert!(crate::log::capture::take().is_empty(), "{mode:o}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_operator_key_is_judged_by_its_target() {
        for (mode, refused) in [(0o600, false), (0o644, true)] {
            let s = scratch(&format!("link-{mode:o}"));
            let (c, k) = operator_pair(&s.0, mode);
            let link = s.0.join("privkey.pem");
            std::os::unix::fs::symlink(&k, &link).unwrap();
            let e = server_config(Some((&c, &link)), &s.0, &[]).err();
            let want = refused.then(|| shared(&link, mode));
            assert_eq!(e.map(|e| e.to_string()), want);
        }
    }

    /// The key's owner must be root or the uid jdvd runs as.
    #[cfg(unix)]
    #[test]
    fn a_key_owned_by_another_uid_is_refused() {
        let k = Path::new("/etc/jdv/key.pem");
        for (owner, me) in [(0, 0), (0, 1000), (1000, 1000)] {
            assert_eq!(key_refusal(k, 0o100600, owner, me), None, "{owner} {me}");
        }
        let theirs = key_refusal(k, 0o100600, 1001, 1000).expect("refused");
        assert_eq!(
            theirs,
            "TLS key /etc/jdv/key.pem (mode 0600) is owned by uid 1001, not by root or jdvd's own uid 1000"
        );
        assert!(
            key_refusal(k, 0o100400, 1000, 0).is_some(),
            "root serves root's keys only"
        );
    }

    /// The key jdvd wrote itself passes; made readable by others afterwards, it stops the start as any key does.
    #[cfg(unix)]
    #[test]
    fn the_built_in_key_is_checked_too() {
        let s = scratch("own-checked");
        server_config(None, &s.0, &[]).unwrap();
        server_config(None, &s.0, &[]).unwrap();
        let key = s.0.join("key.pem");
        fs::set_permissions(&key, fs::Permissions::from_mode(0o644)).unwrap();
        let e = server_config(None, &s.0, &[]).err().expect("refused");
        assert_eq!(e.to_string(), shared(&key, 0o644));
    }

    /// A made time with whole seconds, as X.509 records them.
    #[cfg(feature = "webtransport")]
    fn at() -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(1_795_000_000).unwrap()
    }

    #[cfg(feature = "webtransport")]
    fn der(p: &Pinned) -> &[u8] {
        p.identity.certificate_chain().as_slice()[0].der()
    }

    #[cfg(feature = "webtransport")]
    #[test]
    fn pinned_validity_is_13_days_from_an_hour_ago() {
        let p = pinned(at()).unwrap();
        let (_, cert) = x509_parser::parse_x509_certificate(der(&p)).unwrap();
        let v = cert.validity();
        let start = (at() - Duration::hours(1)).unix_timestamp();
        assert_eq!(v.not_before.timestamp(), start);
        assert_eq!(v.not_after.timestamp(), start + 13 * 86_400);
        assert_eq!(p.made, at());
    }

    #[cfg(feature = "webtransport")]
    #[test]
    fn pinned_key_is_p256() {
        use x509_parser::oid_registry::{OID_EC_P256, OID_KEY_TYPE_EC_PUBLIC_KEY};
        let p = pinned(at()).unwrap();
        let (_, cert) = x509_parser::parse_x509_certificate(der(&p)).unwrap();
        let alg = &cert.public_key().algorithm;
        assert_eq!(alg.algorithm, OID_KEY_TYPE_EC_PUBLIC_KEY);
        let curve = alg.parameters.as_ref().unwrap().as_oid().unwrap();
        assert_eq!(curve, OID_EC_P256);
        let names = cert.subject_alternative_name().unwrap().unwrap();
        assert_eq!(
            format!("{:?}", names.value.general_names),
            r#"[DNSName("localhost")]"#
        );
    }

    #[cfg(feature = "webtransport")]
    #[test]
    fn pinned_hash_matches_the_der() {
        use sha2::{Digest, Sha256};
        let p = pinned(at()).unwrap();
        assert_eq!(p.sha256, <[u8; 32]>::from(Sha256::digest(der(&p))));
    }

    #[cfg(feature = "webtransport")]
    #[test]
    fn two_calls_differ() {
        let (a, b) = (pinned(at()).unwrap(), pinned(at()).unwrap());
        assert_ne!(a.sha256, b.sha256);
        let key = |p: &Pinned| p.identity.private_key().secret_der().to_vec();
        assert_ne!(key(&a), key(&b));
    }

    #[cfg(feature = "webtransport")]
    #[test]
    fn due_at_7_days() {
        let p = pinned(at()).unwrap();
        let week = Duration::days(7);
        assert!(!p.due(at() + week - Duration::seconds(1)));
        assert!(p.due(at() + week));
        assert!(!p.due(at()));
    }

    /// The next one is announced a day before, and the old hash goes 300 s after.
    #[cfg(feature = "webtransport")]
    #[test]
    fn announced_at_6_days() {
        let p = pinned(at()).unwrap();
        let six = Duration::days(6);
        assert!(!p.announce_due(at() + six - Duration::seconds(1)));
        assert!(p.announce_due(at() + six));
        assert!(!p.due(at() + six));
        assert_eq!(PINNED_ROTATE - PINNED_ANNOUNCE, Duration::days(1));
        assert_eq!(PINNED_OVERLAP.as_secs(), 300);
    }

    #[cfg(feature = "webtransport")]
    #[test]
    fn nothing_is_written() {
        let s = scratch("pinned");
        test_config(&s.0);
        let listing = || {
            let mut l: Vec<_> = fs::read_dir(&s.0)
                .unwrap()
                .map(|e| {
                    let e = e.unwrap();
                    (e.file_name(), fs::read(e.path()).unwrap())
                })
                .collect();
            l.sort();
            l
        };
        let before = listing();
        let _kept = (
            pinned(at()).unwrap(),
            pinned(OffsetDateTime::now_utc()).unwrap(),
        );
        assert_eq!(listing(), before);
    }

    /// The repository and the release version, two lines; no commit id.
    #[test]
    fn source_body_has_repository_and_version() {
        let b = source_body(env!("CARGO_PKG_REPOSITORY"));
        let want = format!(
            "repository: https://github.com/Jollypublic/jollydv\nversion: {}\n",
            env!("CARGO_PKG_VERSION")
        );
        assert_eq!(b, want);
        let other = source_body("https://example.test/fork");
        assert!(other.starts_with("repository: https://example.test/fork\nversion: "));
        assert_eq!(other.lines().count(), 2);
        let hex_run = b
            .split(|c: char| !c.is_ascii_hexdigit())
            .map(str::len)
            .max();
        assert!(hex_run < Some(40), "{b}");
    }
}
