//! jdvd's own TLS pair on Windows. Unless both files are
//! there, the pair is written into the TLS directory `data_dirs` made and checked, never creating it. Written or
//! found, each file is then read once through the trusted-files seam and judged `Private` on that handle's facts,
//! and the TLS configuration is built from those bytes. Generic over `Trusted`, so the fake tests it on every
//! target; tls.rs's `cfg(windows)` `own_pair` calls it with `Win32Trusted`.

use std::fs::{self, OpenOptions};
use std::io;
use std::path::Path;

use jdv_platform_win::trusted::{self, Kind, Rule, Trusted};

use crate::tls::write_pair;
use crate::windows::files::refused;

/// The most bytes read of either file.
pub(crate) const MAX: u64 = 65_536;

fn named(path: &Path, reason: impl std::fmt::Display) -> io::Error {
    io::Error::other(format!("{}: {reason}", path.display()))
}

/// The bytes of the file at `path`, from the one handle whose facts pass the `Private` rule as a file.
fn judged(files: &impl Trusted, path: &Path) -> io::Result<Vec<u8>> {
    let (facts, body) = files
        .read(path, MAX)
        .map_err(|c| named(path, format!("cannot read it (error {c})")))?;
    trusted::judge(&facts, Kind::File, Rule::Private)
        .map_err(|why| named(path, format!("refused: {}", refused(why))))?;
    Ok(body)
}

/// The bytes of `cert` and `key`, and whether this call wrote them: they are written first, for `names`, into
/// `dir`, which must be a directory already, unless both are there. A found pair is kept whatever names it
/// holds: deleting it is how the operator has it made again. A pair refused just after its write is removed; a
/// found one is kept, and the error says how to replace it.
pub(crate) fn own_pair(
    files: &impl Trusted,
    dir: &Path,
    cert: &Path,
    key: &Path,
    names: &[String],
) -> io::Result<(Vec<u8>, Vec<u8>, bool)> {
    let found = cert.exists() && key.exists();
    if !found {
        let unwritten = |e: io::Error| named(dir, format!("cannot write the TLS pair there: {e}"));
        if !fs::metadata(dir).map_err(unwritten)?.is_dir() {
            return Err(unwritten(io::ErrorKind::NotADirectory.into()));
        }
        write_pair(cert, key, names, |tmp| {
            OpenOptions::new().write(true).create_new(true).open(tmp)
        })
        .map_err(unwritten)?;
    }
    let pair = judged(files, key).and_then(|k| Ok((judged(files, cert)?, k, !found)));
    pair.map_err(|e| {
        if found {
            let (c, k) = (cert.display(), key.display());
            io::Error::other(format!(
                "{e}; deleting both {c} and {k} makes jdvd write a new pair"
            ))
        } else {
            let _ = fs::remove_file(key);
            let _ = fs::remove_file(cert);
            e
        }
    })
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::ffi::OsString;
    use std::path::PathBuf;

    use jdv_platform_win::data_dir::{DirFacts, Entry};
    use jdv_platform_win::membership::{ADMINISTRATORS, Sid};
    use jdv_platform_win::trusted::{FakeTrusted, READ_EXECUTE};

    use super::*;

    /// S-1-5-18, SYSTEM.
    const SYSTEM: &[u8] = &[1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0];
    /// S-1-5-32-545, BUILTIN\Users.
    const USERS: &[u8] = &[1, 2, 0, 0, 0, 0, 0, 5, 0x20, 0, 0, 0, 0x21, 0x02, 0, 0];
    /// S-1-5-21-1-2-3-1001, a local user.
    const USER: &[u8] = &[
        1, 5, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 0xE9, 3, 0, 0,
    ];
    /// FILE_ALL_ACCESS, icacls's (F).
    const FULL: u32 = 0x001F_01FF;
    /// What the seam's handles give, never what is on disk: the bytes returned must be these.
    const CERT: &[u8] = b"the judged certificate";
    const KEY: &[u8] = b"the judged key";

    fn sid(bytes: &[u8]) -> Sid {
        Sid::new(bytes.to_vec())
    }

    /// A file of jdvd's data tree: owned by Administrators, SYSTEM and Administrators full.
    fn private() -> DirFacts {
        DirFacts {
            reparse_point: false,
            directory: false,
            owner: ADMINISTRATORS,
            dacl: Some(vec![
                Entry::Allow(sid(SYSTEM), FULL),
                Entry::Allow(ADMINISTRATORS, FULL),
            ]),
        }
    }

    /// A private file that Users may read too: the bundle's rule passes it, the pair's does not.
    fn readable() -> DirFacts {
        let mut f = private();
        f.dacl
            .as_mut()
            .expect("a list")
            .push(Entry::Allow(sid(USERS), READ_EXECUTE));
        f
    }

    /// The fake, keeping each `read` it is asked for; `facts` is never the way to the pair.
    #[derive(Default)]
    struct Seen {
        fake: FakeTrusted,
        reads: RefCell<Vec<(PathBuf, u64)>>,
    }

    impl Trusted for Seen {
        fn facts(&self, path: &Path) -> Result<DirFacts, u32> {
            panic!("facts asked for {}", path.display())
        }

        fn read(&self, path: &Path, max: u64) -> Result<(DirFacts, Vec<u8>), u32> {
            self.reads.borrow_mut().push((path.to_path_buf(), max));
            self.fake.read(path, max)
        }
    }

    /// A seam whose handles of `dir`'s pair give these answers.
    fn seam(dir: &Path, cert: Result<DirFacts, u32>, key: Result<DirFacts, u32>) -> Seen {
        let mut seen = Seen::default();
        let (c, k) = paths(dir);
        seen.fake.read.insert(c, cert.map(|f| (f, CERT.to_vec())));
        seen.fake.read.insert(k, key.map(|f| (f, KEY.to_vec())));
        seen
    }

    fn paths(dir: &Path) -> (PathBuf, PathBuf) {
        (dir.join("cert.pem"), dir.join("key.pem"))
    }

    struct Scratch(PathBuf);
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn scratch(name: &str) -> Scratch {
        let d = std::env::temp_dir().join(format!("jdvd-win-tls-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).expect("scratch");
        Scratch(d)
    }

    /// Each file in `dir` with its bytes, by name.
    fn listing(dir: &Path) -> Vec<(OsString, Vec<u8>)> {
        let mut l: Vec<_> = fs::read_dir(dir)
            .expect("listing")
            .map(|e| {
                let e = e.expect("entry");
                (e.file_name(), fs::read(e.path()).expect("bytes"))
            })
            .collect();
        l.sort();
        l
    }

    #[test]
    fn a_pair_is_written_and_both_files_judged() {
        let s = scratch("written");
        let (cert, key) = paths(&s.0);
        let seen = seam(&s.0, Ok(private()), Ok(private()));
        let pair = own_pair(&seen, &s.0, &cert, &key, &[]).expect("written");
        assert_eq!(pair, (CERT.to_vec(), KEY.to_vec(), true), "written now");
        let each = vec![(key.clone(), MAX), (cert.clone(), MAX)];
        assert_eq!(*seen.reads.borrow(), each);
        assert_eq!(MAX, 65_536);
        let written = listing(&s.0);
        let names: Vec<_> = written.iter().map(|(n, _)| n.clone()).collect();
        assert_eq!(names, ["cert.pem", "key.pem"], "no temporary file left");
        let text = |i: usize| String::from_utf8(written[i].1.clone()).expect("PEM");
        assert!(text(0).starts_with("-----BEGIN CERTIFICATE-----"));
        assert!(text(1).contains("PRIVATE KEY-----"));
        // Found the next time: judged again, never written again.
        let again = seam(&s.0, Ok(private()), Ok(private()));
        let pair = own_pair(&again, &s.0, &cert, &key, &[]).expect("found");
        assert_eq!(pair, (CERT.to_vec(), KEY.to_vec(), false), "found, not new");
        assert_eq!(*again.reads.borrow(), each);
        assert_eq!(listing(&s.0), written);
    }

    /// The pair is written for the names given; a found one is kept whatever names are asked for, and no list
    /// of names is written beside it.
    #[test]
    fn a_written_pair_holds_the_names_and_a_found_one_is_kept() {
        use tokio_rustls::rustls::pki_types::{CertificateDer, pem::PemObject};
        let s = scratch("names");
        let (cert, key) = paths(&s.0);
        let seen = seam(&s.0, Ok(private()), Ok(private()));
        let names = ["win-box-7".to_owned(), "localhost".to_owned()];
        own_pair(&seen, &s.0, &cert, &key, &names).expect("written");
        let der = CertificateDer::from_pem_file(&cert).expect("PEM");
        let (_, parsed) = x509_parser::parse_x509_certificate(&der).expect("a certificate");
        let san = parsed
            .subject_alternative_name()
            .expect("one")
            .expect("names");
        assert_eq!(
            format!("{:?}", san.value.general_names),
            r#"[DNSName("win-box-7"), DNSName("localhost")]"#
        );
        let kept = listing(&s.0);
        let other = ["other".to_owned()];
        own_pair(&seen, &s.0, &cert, &key, &other).expect("found");
        assert_eq!(listing(&s.0), kept);
        assert_eq!(kept.len(), 2, "the pair alone");
    }

    #[test]
    fn a_missing_directory_is_not_made() {
        let s = scratch("missing");
        let dir = s.0.join("tls");
        let (cert, key) = paths(&dir);
        let seen = seam(&dir, Ok(private()), Ok(private()));
        let e = own_pair(&seen, &dir, &cert, &key, &[]).expect_err("no directory");
        let unwritten = format!("{}: cannot write the TLS pair there: ", dir.display());
        assert!(e.to_string().starts_with(&unwritten), "{e}");
        assert!(!dir.exists());
        // A file where the directory should be is not one either, and is left as it is.
        fs::write(&dir, b"").expect("a file");
        let e = own_pair(&seen, &dir, &cert, &key, &[]).expect_err("a file");
        assert_eq!(e.to_string(), format!("{unwritten}not a directory"));
        assert!(dir.is_file());
        assert!(seen.reads.borrow().is_empty());
    }

    #[test]
    fn a_pair_refused_after_the_write_is_removed() {
        let users = "refused: grants S-1-5-32-545 access 0x001200a9";
        let cases = [
            ("key", Ok(private()), Ok(readable()), users),
            ("cert", Ok(readable()), Ok(private()), users),
            ("unread", Ok(private()), Err(5), "cannot read it (error 5)"),
        ];
        for (name, cert_facts, key_facts, why) in cases {
            let s = scratch(&format!("refused-{name}"));
            let (cert, key) = paths(&s.0);
            let seen = seam(&s.0, cert_facts, key_facts);
            let e = own_pair(&seen, &s.0, &cert, &key, &[]).expect_err(name);
            let path = if name == "cert" { &cert } else { &key };
            assert_eq!(
                e.to_string(),
                format!("{}: {why}", path.display()),
                "{name}"
            );
            assert_eq!(listing(&s.0), [], "{name}");
        }
    }

    #[test]
    fn a_found_pair_is_refused_and_kept_for_its_key_or_its_certificate() {
        let mut users = private();
        users.owner = sid(USER);
        let owner = "refused: owned by S-1-5-21-1-2-3-1001, not SYSTEM or Administrators";
        let cases = [
            ("key", Ok(private()), Ok(users.clone())),
            ("cert", Ok(users), Ok(private())),
        ];
        for (name, cert_facts, key_facts) in cases {
            let s = scratch(&format!("found-{name}"));
            let (cert, key) = paths(&s.0);
            fs::write(&cert, b"a found certificate").expect("cert");
            fs::write(&key, b"a found key").expect("key");
            let found = listing(&s.0);
            let seen = seam(&s.0, cert_facts, key_facts);
            let e = own_pair(&seen, &s.0, &cert, &key, &[]).expect_err(name);
            let path = if name == "cert" { &cert } else { &key };
            let (c, k) = (cert.display(), key.display());
            let hint = format!("deleting both {c} and {k} makes jdvd write a new pair");
            assert_eq!(
                e.to_string(),
                format!("{}: {owner}; {hint}", path.display()),
                "{name}"
            );
            assert_eq!(listing(&s.0), found, "{name}");
        }
    }
}
