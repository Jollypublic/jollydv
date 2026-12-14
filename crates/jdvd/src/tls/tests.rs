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
        source: CertOrigin::Operator,
    };
    let digits = "0f".repeat(32);
    assert_eq!(served.log_line(), format!("certificate sha256 {digits}"));
    served.source = CertOrigin::BuiltIn { new: false };
    assert_eq!(
        served.log_line(),
        format!("certificate sha256 {digits} (built-in)")
    );
    served.source = CertOrigin::BuiltIn { new: true };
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
        (CertOrigin::BuiltIn { new: true }, &on_disk())
    );
    assert_eq!(made.sha256.len(), 64);
    let kept = config_for(None, &s.0, &names).unwrap();
    assert_eq!(
        (kept.source, &kept.sha256),
        (CertOrigin::BuiltIn { new: false }, &made.sha256)
    );
    let remade = config_for(None, &s.0, &own_names(None, &[])).unwrap();
    assert_eq!(
        (remade.source, &remade.sha256),
        (CertOrigin::BuiltIn { new: true }, &on_disk())
    );
    assert_ne!(remade.sha256, made.sha256);
    let operator = (s.0.join("cert.pem"), s.0.join("key.pem"));
    let theirs = config_for(Some((&operator.0, &operator.1)), &s.0, &names).unwrap();
    assert_eq!(
        (theirs.source, theirs.sha256),
        (CertOrigin::Operator, on_disk())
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
