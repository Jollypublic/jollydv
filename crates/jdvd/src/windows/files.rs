//! What `jdvd` serves, checked on Windows through jdv-platform-win's seam: every
//! directory and file of the bundle, the operator's logo and the licences file pass `trusted::judge`'s `Readable`
//! rule, and a file's bytes come from the handle whose facts were judged. Generic over `Trusted`, so the fake
//! tests it on every target; bundle.rs's `cfg(windows)` `check_owner` and `read_same` call it with `Win32Trusted`.

use std::path::Path;

use jdv_platform_win::data_dir::DirRefused;
use jdv_platform_win::trusted::{self, Kind, Refused, Rule, Trusted};

use crate::bundle::LoadError;

fn err(path: &Path, reason: impl Into<String>) -> LoadError {
    LoadError {
        path: path.to_path_buf(),
        reason: reason.into(),
    }
}

/// The refusal as one line, in main.rs's `refused_text` words.
pub(crate) fn refused(why: Refused) -> String {
    crate::refused_text(&match why {
        Refused::NotFile => return "not a file (a directory)".into(),
        Refused::ReparsePoint => DirRefused::ReparsePoint,
        Refused::NotDirectory => DirRefused::NotDirectory,
        Refused::Owner(sid) => DirRefused::Owner(sid),
        Refused::NullDacl => DirRefused::NullDacl,
        Refused::Grants(sid, mask) => DirRefused::Grants(sid, mask),
        Refused::UnknownEntry(kind) => DirRefused::UnknownEntry(kind),
    })
}

/// An empty path names no file: it is refused before any call, so it can never pass.
fn named(path: &Path) -> Result<(), LoadError> {
    if path.as_os_str().is_empty() {
        return Err(err(path, "an empty path names no file"));
    }
    Ok(())
}

/// The object at `path`, a directory when `dir`, passes the `Readable` rule on the facts of one handle.
pub(crate) fn check(files: &impl Trusted, path: &Path, dir: bool) -> Result<(), LoadError> {
    named(path)?;
    let facts = files
        .facts(path)
        .map_err(|c| err(path, format!("cannot read it (error {c})")))?;
    let kind = if dir { Kind::Directory } else { Kind::File };
    trusted::judge(&facts, kind, Rule::Readable).map_err(|why| err(path, refused(why)))
}

/// The `len` bytes of the file at `path`, read through the handle whose facts pass the `Readable` rule as a file;
/// any other length is refused as changed while loading.
pub(crate) fn read(files: &impl Trusted, path: &Path, len: u64) -> Result<Vec<u8>, LoadError> {
    named(path)?;
    let (facts, body) = files
        .read(path, len)
        .map_err(|c| err(path, format!("cannot read it (error {c})")))?;
    trusted::judge(&facts, Kind::File, Rule::Readable).map_err(|why| err(path, refused(why)))?;
    if body.len() as u64 != len {
        return Err(err(path, "changed while loading"));
    }
    Ok(body)
}

#[cfg(test)]
mod tests {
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
    /// icacls's (M).
    const MODIFY: u32 = 0x0013_01BF;
    const BODY: &[u8] = b"<html>";

    fn sid(bytes: &[u8]) -> Sid {
        Sid::new(bytes.to_vec())
    }

    /// The installer's descriptor, owned by Administrators: SYSTEM and Administrators full, Users (RX).
    fn installed(directory: bool) -> DirFacts {
        DirFacts {
            reparse_point: false,
            directory,
            owner: ADMINISTRATORS,
            dacl: Some(vec![
                Entry::Allow(sid(SYSTEM), FULL),
                Entry::Allow(ADMINISTRATORS, FULL),
                Entry::Allow(sid(USERS), READ_EXECUTE),
            ]),
        }
    }

    fn web() -> PathBuf {
        PathBuf::from(r"C:\Program Files\jdv\web")
    }

    fn index() -> PathBuf {
        web().join("index.html")
    }

    /// A fake holding the installer's directory and one file, each changed by `change`.
    fn tree(change: impl Fn(&mut DirFacts)) -> FakeTrusted {
        let (mut dir, mut file) = (installed(true), installed(false));
        change(&mut dir);
        change(&mut file);
        let mut fake = FakeTrusted::default();
        fake.facts.insert(web(), Ok(dir));
        fake.facts.insert(index(), Ok(file.clone()));
        fake.read.insert(index(), Ok((file, BODY.to_vec())));
        fake
    }

    /// Each of the three ways to the tree's objects, refused or not.
    fn all(fake: &FakeTrusted) -> [Result<(), String>; 3] {
        let reason = |r: Result<(), LoadError>| r.map_err(|e| e.reason);
        [
            reason(check(fake, &web(), true)),
            reason(check(fake, &index(), false)),
            reason(read(fake, &index(), BODY.len() as u64).map(|_| ())),
        ]
    }

    #[test]
    fn the_installer_s_tree_passes() {
        let fake = tree(|_| {});
        assert_eq!(all(&fake), [Ok(()), Ok(()), Ok(())]);
        assert_eq!(read(&fake, &index(), 6).expect("read"), BODY);
        let kind = check(&fake, &index(), true).expect_err("a file as a directory");
        assert_eq!(kind.reason, "not a directory");
        let kind = check(&fake, &web(), false).expect_err("a directory as a file");
        assert_eq!(kind.reason, "not a file (a directory)");
    }

    #[test]
    fn a_file_users_can_write_is_refused_with_sid_and_mask() {
        let fake = tree(|f| f.dacl.as_mut().expect("a list")[2] = Entry::Allow(sid(USERS), MODIFY));
        let why = Err("grants S-1-5-32-545 access 0x001301bf".to_owned());
        assert_eq!(all(&fake), [why.clone(), why.clone(), why]);
        let e = check(&fake, &index(), false).expect_err("refused");
        assert_eq!(e.path, index());
        assert_eq!(e.to_string().lines().count(), 1, "{e}");
    }

    #[test]
    fn a_user_s_file_is_refused() {
        let fake = tree(|f| f.owner = sid(USER));
        let why = Err("owned by S-1-5-21-1-2-3-1001, not SYSTEM or Administrators".to_owned());
        assert_eq!(all(&fake), [why.clone(), why.clone(), why]);
    }

    #[test]
    fn a_reparse_point_is_refused() {
        let fake = tree(|f| f.reparse_point = true);
        let why = Err("a reparse point (a junction or a link)".to_owned());
        assert_eq!(all(&fake), [why.clone(), why.clone(), why]);
    }

    #[test]
    fn the_bytes_are_the_judged_handle_s() {
        // `facts` answers for the file the installer wrote; the handle `read` opened is a user's.
        let mut fake = tree(|_| {});
        let mut swapped = installed(false);
        swapped.owner = sid(USER);
        fake.read.insert(index(), Ok((swapped, BODY.to_vec())));
        assert_eq!(check(&fake, &index(), false).map_err(|e| e.reason), Ok(()));
        let e = read(&fake, &index(), 6).expect_err("the read handle's facts");
        assert_eq!(
            e.reason,
            "owned by S-1-5-21-1-2-3-1001, not SYSTEM or Administrators"
        );
    }

    #[test]
    fn a_changed_length_is_refused() {
        let fake = tree(|_| {});
        for len in [0, 5, 7] {
            let e = read(&fake, &index(), len).expect_err("another length");
            assert_eq!(e.reason, "changed while loading", "{len}");
        }
    }

    #[test]
    fn a_failed_call_names_its_code() {
        let mut fake = tree(|_| {});
        fake.facts.insert(web(), Err(5));
        fake.read.insert(index(), Err(223));
        let e = check(&fake, &web(), true).expect_err("5");
        assert_eq!(
            (e.path, e.reason),
            (web(), "cannot read it (error 5)".into())
        );
        let e = read(&fake, &index(), 6).expect_err("223");
        assert_eq!(e.reason, "cannot read it (error 223)");
        let e = check(&FakeTrusted::default(), &index(), false).expect_err("2");
        assert_eq!(e.reason, "cannot read it (error 2)");
    }

    #[test]
    fn an_empty_path_is_no_file() {
        // Even a seam that answers for the empty path is never asked.
        let empty = PathBuf::new();
        let mut fake = FakeTrusted::default();
        fake.facts.insert(empty.clone(), Ok(installed(false)));
        fake.read
            .insert(empty.clone(), Ok((installed(false), Vec::new())));
        let why = Err("an empty path names no file".to_owned());
        assert_eq!(check(&fake, &empty, false).map_err(|e| e.reason), why);
        assert_eq!(check(&fake, &empty, true).map_err(|e| e.reason), why);
        assert_eq!(
            read(&fake, &empty, 0).map(|_| ()).map_err(|e| e.reason),
            why
        );
    }
}
