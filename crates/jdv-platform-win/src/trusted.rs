//! What `jdvd` trusts on Windows: the files it serves and its own certificate pair. The
//! rule [`judge`] is pure and builds on every target, over datadir's [`DirFacts`] and [`Entry`]; the seam
//! [`Trusted`] and its [`FakeTrusted`] build on every target too, and only `Win32Trusted` is `cfg(windows)`.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use crate::datadir::{self, DirFacts, Entry, NOT_FOUND};
use crate::membership::Sid;

/// `FILE_GENERIC_READ | FILE_EXECUTE`, which icacls shows as (RX): the only bits [`Rule::Readable`] lets another SID
/// hold. A list of the bits allowed, so a right nobody thought of fails closed.
pub const READ_EXECUTE: u32 = 0x0012_00A9;

/// Which SIDs other than SYSTEM and Administrators may hold an allow entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rule {
    /// None, for any right: the data directory's rule, the same as `datadir::judge` (the data tree, the key pair).
    Private,
    /// Any, for bits inside [`READ_EXECUTE`] alone (the web bundle the installer writes, readable by Users).
    Readable,
}

/// The kind of object expected at the path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Directory,
    File,
}

/// Why [`judge`] refused, named as `DirRefused` names it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refused {
    ReparsePoint,
    /// A directory was expected and something else is there.
    NotDirectory,
    /// A file was expected and a directory is there.
    NotFile,
    /// The owner, neither SYSTEM nor Administrators.
    Owner(Sid),
    NullDacl,
    /// An allow entry for another SID that the rule does not let it hold, with its mask.
    Grants(Sid, u32),
    /// An entry of this `AceType`, neither allow nor deny.
    UnknownEntry(u8),
}

/// Passes an object that is not a reparse point, is of `kind`, is owned by SYSTEM or Administrators, and has an
/// access list (an empty one grants nothing) whose allow entries for any other SID `rule` lets through. Deny entries
/// pass. It refuses in that order, and the list in its own order, at its first entry that fails.
pub fn judge(facts: &DirFacts, kind: Kind, rule: Rule) -> Result<(), Refused> {
    if facts.reparse_point {
        return Err(Refused::ReparsePoint);
    }
    match (kind, facts.directory) {
        (Kind::Directory, false) => return Err(Refused::NotDirectory),
        (Kind::File, true) => return Err(Refused::NotFile),
        _ => {}
    }
    if !datadir::trusted(&facts.owner) {
        return Err(Refused::Owner(facts.owner.clone()));
    }
    for entry in facts.dacl.as_ref().ok_or(Refused::NullDacl)? {
        match entry {
            Entry::Allow(sid, mask) if !datadir::trusted(sid) => {
                if rule == Rule::Private || mask & !READ_EXECUTE != 0 {
                    return Err(Refused::Grants(sid.clone(), *mask));
                }
            }
            Entry::Other(kind) => return Err(Refused::UnknownEntry(*kind)),
            Entry::Allow(..) | Entry::Deny(_) => {}
        }
    }
    Ok(())
}

/// The reading `judge` needs: the facts of one object, and the facts and bytes of one file, each from one handle
/// that did not follow a reparse point. A failed call gives its code.
pub trait Trusted {
    /// The facts of the object at `path`.
    fn facts(&self, path: &Path) -> Result<DirFacts, u32>;
    /// The facts of the object at `path` and at most `max` of its bytes, from the same handle.
    fn read(&self, path: &Path, max: u64) -> Result<(DirFacts, Vec<u8>), u32>;
}

/// The seam for tests: each scripted path's answers, and [`NOT_FOUND`] (2) for any other path.
#[derive(Clone, Debug, Default)]
pub struct FakeTrusted {
    pub facts: HashMap<PathBuf, Result<DirFacts, u32>>,
    pub read: HashMap<PathBuf, Result<(DirFacts, Vec<u8>), u32>>,
}

pub use FakeTrusted as Fake;

impl Trusted for FakeTrusted {
    fn facts(&self, path: &Path) -> Result<DirFacts, u32> {
        self.facts.get(path).cloned().unwrap_or(Err(NOT_FOUND))
    }

    fn read(&self, path: &Path, _max: u64) -> Result<(DirFacts, Vec<u8>), u32> {
        self.read.get(path).cloned().unwrap_or(Err(NOT_FOUND))
    }
}

#[cfg(windows)]
pub use win32::{Win32Trusted, Win32Trusted as Win32};

#[cfg(windows)]
mod win32 {
    use std::os::windows::io::AsRawHandle;
    use std::path::Path;

    use windows::Win32::Foundation::{ERROR_FILE_TOO_LARGE, HANDLE};
    use windows::Win32::Storage::FileSystem::{FILE_READ_DATA, FILE_SHARE_READ, ReadFile};

    use super::{DirFacts, Trusted};
    use crate::datadir::{self, DataDir};

    /// The seam as Win32 calls: datadir's one open, which follows no reparse point, and the attributes, the owner
    /// and the list from that handle; `read` then takes the bytes from the same handle with [`ReadFile`].
    #[derive(Clone, Copy, Debug, Default)]
    pub struct Win32Trusted;

    impl Trusted for Win32Trusted {
        fn facts(&self, path: &Path) -> Result<DirFacts, u32> {
            datadir::Win32DataDir.facts(path)
        }

        fn read(&self, path: &Path, max: u64) -> Result<(DirFacts, Vec<u8>), u32> {
            // Reading is all that is shared: a file another handle holds open for writing or delete fails with 32,
            // and none can be opened for either while this handle is open.
            let (handle, facts) =
                datadir::Win32DataDir::opened(path, FILE_READ_DATA.0, FILE_SHARE_READ)?;
            let (mut bytes, mut chunk) = (Vec::new(), vec![0; 65_536]);
            // Nothing is read from a reparse point or a directory: `judge` refuses these facts for a file.
            if facts.reparse_point || facts.directory {
                return Ok((facts, bytes));
            }
            loop {
                let (raw, mut got) = (HANDLE(handle.as_raw_handle()), 0);
                // SAFETY: `handle` is open with FILE_READ_DATA until this returns, and not for overlapped use, so
                // the call is done when it returns; it writes at most `chunk.len()` bytes to the live `chunk`, and
                // their count to the live `got`.
                unsafe { ReadFile(raw, Some(&mut chunk), Some(&mut got), None) }
                    .map_err(|e| datadir::code(&e))?;
                if got == 0 {
                    return Ok((facts, bytes)); // the end of the file
                }
                bytes.extend_from_slice(&chunk[..got as usize]);
                if bytes.len() as u64 > max {
                    return Err(ERROR_FILE_TOO_LARGE.0);
                }
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use std::path::PathBuf;
        use std::process::Command;

        use windows::Win32::System::Threading::{GetCurrentProcess, GetProcessHandleCount};

        use super::*;
        use crate::membership::Sid;
        use crate::trusted::Kind::{Directory, File};
        use crate::trusted::Refused::{Grants, NotFile, ReparsePoint};
        use crate::trusted::Rule::{Private, Readable};
        use crate::trusted::{READ_EXECUTE, judge};

        /// What the file `a` of a [`tree`] holds.
        const PAGE: &[u8] = b"<html>jdv</html>";

        /// A scratch directory, removed with what it holds on drop (std's removal does not follow a link).
        struct Tree(PathBuf);

        impl Drop for Tree {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }

        /// Runs a System32 tool on `path`, with `before` and `after` around it.
        fn system32(tool: &str, before: &[&str], path: &Path, after: &[&str]) {
            let root = std::env::var_os("SystemRoot").expect("SystemRoot");
            let mut tool = Command::new(Path::new(&root).join("System32").join(tool));
            let out = tool.args(before).arg(path).args(after).output();
            let out = out.expect("a tool");
            assert!(
                out.status.success(),
                "{before:?} {path:?} {after:?}: {out:?}"
            );
        }

        /// A tree made as the installer makes one: a directory created with its protected list (datadir's: SYSTEM
        /// and Administrators full, inherited by what is inside), to which icacls adds Users `users` (if any); then
        /// the file `a` written into it; both owned by Administrators. The list is not made with icacls from a
        /// directory std created: on the hosted runner that left the runner's own account full control.
        fn tree(name: &str, users: Option<&str>) -> Tree {
            let name = format!("jdv-trusted-{name}-{}", std::process::id());
            let tree = Tree(std::env::temp_dir().join(name));
            assert_eq!(
                datadir::Win32DataDir.create(&tree.0),
                Ok(datadir::Created::New)
            );
            if let Some(rights) = users {
                let users = format!("*S-1-5-32-545:(OI)(CI){rights}");
                system32("icacls.exe", &[], &tree.0, &["/grant", &users, "/Q"]);
            }
            std::fs::write(tree.0.join("a"), PAGE).expect("write the file");
            let owner = ["/setowner", "*S-1-5-32-544", "/T", "/Q"];
            system32("icacls.exe", &[], &tree.0, &owner);
            tree
        }

        /// S-1-5-32-545, BUILTIN\Users.
        fn users() -> Sid {
            Sid::new(vec![
                1, 2, 0, 0, 0, 0, 0, 5, 0x20, 0, 0, 0, 0x21, 0x02, 0, 0,
            ])
        }

        #[test]
        fn the_installer_s_tree_passes_readable() {
            let tree = tree("installed", Some("RX"));
            let (dir, file) = (
                Win32Trusted.facts(&tree.0),
                Win32Trusted.facts(&tree.0.join("a")),
            );
            let (dir, file) = (dir.expect("the directory"), file.expect("the file"));
            assert_eq!(judge(&dir, Directory, Readable), Ok(()), "{dir:?}");
            assert_eq!(judge(&file, File, Readable), Ok(()), "{file:?}");
            // The entry for Users was read as it is: Private names its SID and its mask.
            let refused = Err(Grants(users(), READ_EXECUTE));
            assert_eq!(judge(&file, File, Private), refused, "{file:?}");
        }

        #[test]
        fn a_file_users_may_modify_is_refused() {
            let tree = tree("modify", Some("RX"));
            let file = tree.0.join("a");
            system32(
                "icacls.exe",
                &[],
                &file,
                &["/grant", "*S-1-5-32-545:M", "/Q"],
            );
            let (facts, bytes) = Win32Trusted.read(&file, 64).expect("read");
            // icacls's (M) is 0x1301BF; the bytes are given all the same, and it is `judge` that refuses.
            let refused = Err(Grants(users(), 0x0013_01BF));
            assert_eq!(judge(&facts, File, Readable), refused, "{facts:?}");
            assert_eq!(
                (Win32Trusted.facts(&file), bytes),
                (Ok(facts), PAGE.to_vec())
            );
            let dir = Win32Trusted.facts(&tree.0).expect("the directory");
            assert_eq!(judge(&dir, Directory, Readable), Ok(()), "{dir:?}");
        }

        #[test]
        fn a_data_tree_passes_private() {
            let tree = tree("data", None);
            let (dir, file) = (
                Win32Trusted.facts(&tree.0),
                Win32Trusted.read(&tree.0.join("a"), 64),
            );
            let (dir, (file, _)) = (dir.expect("the directory"), file.expect("the file"));
            assert_eq!(judge(&dir, Directory, Private), Ok(()), "{dir:?}");
            assert_eq!(judge(&file, File, Private), Ok(()), "{file:?}");
        }

        #[test]
        fn a_junction_and_a_file_link_are_reparse_points_and_nothing_is_read() {
            let tree = tree("links", Some("RX"));
            let (junction, link, file) = (tree.0.join("j"), tree.0.join("l"), tree.0.join("a"));
            let target = tree.0.to_str().expect("a UTF-8 path");
            system32("cmd.exe", &["/C", "mklink", "/J"], &junction, &[target]);
            std::os::windows::fs::symlink_file(&file, &link).expect("a file link");
            // Followed, the link gives the file's bytes; opened as itself, none.
            assert_eq!(std::fs::read(&link).expect("through the link"), PAGE);
            for (path, kind) in [(&junction, Directory), (&link, File)] {
                let (facts, bytes) = Win32Trusted.read(path, 64).expect("read");
                assert_eq!(Win32Trusted.facts(path).as_ref(), Ok(&facts), "{path:?}");
                assert!(
                    facts.reparse_point && bytes.is_empty(),
                    "{path:?} {facts:?} {bytes:?}"
                );
                assert_eq!(judge(&facts, kind, Readable), Err(ReparsePoint), "{path:?}");
            }
            // A directory is opened and judged, and nothing is read from it either.
            let (facts, bytes) = Win32Trusted.read(&tree.0, 64).expect("read");
            assert!(facts.directory && bytes.is_empty(), "{facts:?} {bytes:?}");
            assert_eq!(judge(&facts, File, Readable), Err(NotFile));
        }

        #[test]
        fn read_gives_the_bytes_and_the_facts_of_one_handle() {
            let tree = tree("read", Some("RX"));
            let file = tree.0.join("a");
            let (facts, bytes) = Win32Trusted.read(&file, PAGE.len() as u64).expect("read");
            assert_eq!(bytes, PAGE);
            assert_eq!(judge(&facts, File, Readable), Ok(()), "{facts:?}");
            assert_eq!(Win32Trusted.facts(&file), Ok(facts));
            // The handle shares reading only: with a writer's handle open the read is 32, not a file that can
            // change under it. The facts ask for no data, so they are still given.
            let writer = std::fs::OpenOptions::new().write(true).open(&file);
            assert_eq!(Win32Trusted.read(&file, 64), Err(32), "{writer:?}");
            assert!(writer.is_ok() && Win32Trusted.facts(&file).is_ok());
        }

        #[test]
        fn one_byte_over_max_is_223() {
            let tree = tree("max", Some("RX"));
            let (file, big) = (tree.0.join("a"), vec![7; 100_000]);
            assert_eq!(Win32Trusted.read(&file, PAGE.len() as u64 - 1), Err(223));
            assert_eq!(Win32Trusted.read(&file, 0), Err(223));
            // More than one chunk: all of it at its length, and 223 one byte under.
            std::fs::write(&file, &big).expect("write the file");
            assert_eq!(Win32Trusted.read(&file, 99_999), Err(223));
            assert_eq!(
                Win32Trusted.read(&file, 100_000).map(|(_, bytes)| bytes),
                Ok(big)
            );
        }

        #[test]
        fn a_missing_path_is_2() {
            let missing =
                std::env::temp_dir().join(format!("jdv-trusted-no-{}", std::process::id()));
            // The contract's row: 2; 3 when the parent is missing too; 87 for a NUL, before any call.
            let cases = [
                (missing.clone(), 2),
                (missing.join("a"), 3),
                (PathBuf::from("a\0b"), 87),
            ];
            for (path, code) in cases {
                assert_eq!(Win32Trusted.facts(&path), Err(code), "{path:?}");
                assert_eq!(Win32Trusted.read(&path, 64), Err(code), "{path:?}");
            }
        }

        fn handles() -> u32 {
            let mut count = 0;
            // SAFETY: the pseudo-handle needs no closing; `count` is a live u32 the call writes.
            unsafe { GetProcessHandleCount(GetCurrentProcess(), &mut count) }
                .expect("handle count");
            count
        }

        #[test]
        fn no_handle_is_left_after_100_reads() {
            let tree = tree("handles", Some("RX"));
            let (file, missing) = (tree.0.join("a"), tree.0.join("none"));
            // Each path out of `read` and `facts`: the bytes, a directory, 223, and a failed open.
            let reads = || {
                assert!(Win32Trusted.read(&file, 64).is_ok() && Win32Trusted.facts(&file).is_ok());
                assert!(Win32Trusted.read(&tree.0, 64).is_ok());
                assert_eq!(Win32Trusted.read(&file, 1), Err(223));
                assert_eq!(Win32Trusted.read(&missing, 64), Err(2));
            };
            // Other tests run alongside, so a round is retried: a handle left per read shows in every round.
            // A handle left per call adds at least 100 a round; the runner's parallel tests add a few (#1987).
            const NOISE: u32 = 50;
            let round = |_| {
                let before = handles();
                (0..100).for_each(|_| reads());
                (before, handles())
            };
            let rounds: Vec<(u32, u32)> = (0..3).map(round).collect();
            assert!(
                rounds.iter().any(|(b, a)| a.saturating_sub(*b) < NOISE),
                "{rounds:?}"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Kind::{Directory, File};
    use super::Refused::{
        Grants, NotDirectory, NotFile, NullDacl, Owner, ReparsePoint, UnknownEntry,
    };
    use super::Rule::{Private, Readable};
    use super::*;
    use crate::datadir::{DirRefused, SYSTEM};
    use crate::membership::ADMINISTRATORS;

    /// S-1-5-32-545, BUILTIN\Users.
    const USERS: &[u8] = &[1, 2, 0, 0, 0, 0, 0, 5, 0x20, 0, 0, 0, 0x21, 0x02, 0, 0];
    /// S-1-5-21-1-2-3-1001, a local user.
    const USER: &[u8] = &[
        1, 5, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 0xE9, 3, 0, 0,
    ];
    /// FILE_ALL_ACCESS, icacls's (F).
    const FULL: u32 = 0x001F_01FF;
    /// icacls's (M): read, write, execute and delete.
    const MODIFY: u32 = 0x0013_01BF;

    fn sid(bytes: &[u8]) -> Sid {
        Sid::new(bytes.to_vec())
    }

    /// The installer's descriptor, owned by Administrators: SYSTEM and Administrators full, Users (RX).
    fn installed(kind: Kind) -> DirFacts {
        DirFacts {
            reparse_point: false,
            directory: kind == Directory,
            owner: ADMINISTRATORS,
            dacl: Some(vec![
                Entry::Allow(sid(SYSTEM), FULL),
                Entry::Allow(ADMINISTRATORS, FULL),
                Entry::Allow(sid(USERS), READ_EXECUTE),
            ]),
        }
    }

    /// The installed facts of `kind`, changed, then judged.
    fn judged(kind: Kind, rule: Rule, change: impl FnOnce(&mut DirFacts)) -> Result<(), Refused> {
        let mut facts = installed(kind);
        change(&mut facts);
        judge(&facts, kind, rule)
    }

    /// The installed list with the Users entry granted `mask`.
    fn users(mask: u32) -> impl FnOnce(&mut DirFacts) {
        move |f| f.dacl.as_mut().expect("a list")[2] = Entry::Allow(sid(USERS), mask)
    }

    /// The installed list with `entry` put at `at`.
    fn put(at: usize, entry: Entry) -> impl FnOnce(&mut DirFacts) {
        move |f| f.dacl.as_mut().expect("a list").insert(at, entry)
    }

    /// Each kind under each rule.
    const EACH: [(Kind, Rule); 4] = [
        (Directory, Private),
        (Directory, Readable),
        (File, Private),
        (File, Readable),
    ];

    #[test]
    fn the_installer_s_list_passes_readable_not_private() {
        for kind in [Directory, File] {
            assert_eq!(judged(kind, Readable, |_| {}), Ok(()), "{kind:?}");
            let refused = Err(Grants(sid(USERS), READ_EXECUTE));
            assert_eq!(judged(kind, Private, |_| {}), refused, "{kind:?}");
            let alone = |f: &mut DirFacts| f.dacl.as_mut().expect("a list").truncate(2);
            assert_eq!(judged(kind, Private, alone), Ok(()), "{kind:?}");
        }
    }

    #[test]
    fn users_modify_is_refused_by_both() {
        for (kind, rule) in EACH {
            let refused = Err(Grants(sid(USERS), MODIFY));
            assert_eq!(
                judged(kind, rule, users(MODIFY)),
                refused,
                "{kind:?} {rule:?}"
            );
        }
    }

    #[test]
    fn each_bit_outside_read_and_execute_is_refused() {
        for bit in (0..32).map(|n| 1u32 << n) {
            let mask = READ_EXECUTE | bit;
            let wanted = if READ_EXECUTE & bit == 0 {
                Err(Grants(sid(USERS), mask))
            } else {
                Ok(())
            };
            assert_eq!(judged(File, Readable, users(mask)), wanted, "{bit:#010x}");
            assert_eq!(
                judged(File, Readable, users(READ_EXECUTE & bit)),
                Ok(()),
                "{bit:#010x}"
            );
        }
    }

    /// `Refused` as `DirRefused`, where the two name the same case.
    fn as_dir(refused: Refused) -> DirRefused {
        match refused {
            ReparsePoint => DirRefused::ReparsePoint,
            NotDirectory => DirRefused::NotDirectory,
            Owner(sid) => DirRefused::Owner(sid),
            NullDacl => DirRefused::NullDacl,
            Grants(sid, mask) => DirRefused::Grants(sid, mask),
            UnknownEntry(kind) => DirRefused::UnknownEntry(kind),
            NotFile => panic!("a directory is never refused as not a file"),
        }
    }

    #[test]
    fn private_agrees_with_datadir_s_judge() {
        let owners = [sid(SYSTEM), ADMINISTRATORS, sid(USER), Sid::new(Vec::new())];
        let (admins, system) = (
            Entry::Allow(ADMINISTRATORS, FULL),
            Entry::Allow(sid(SYSTEM), FULL),
        );
        let (rx, nothing) = (
            Entry::Allow(sid(USERS), READ_EXECUTE),
            Entry::Allow(sid(USERS), 0),
        );
        let lists = [
            None,
            Some(vec![]),
            Some(vec![system, admins.clone()]),
            Some(vec![rx]),
            Some(vec![nothing]),
            Some(vec![Entry::Deny(sid(USERS)), admins.clone()]),
            Some(vec![Entry::Other(9)]),
            Some(vec![admins, Entry::Other(2), Entry::Allow(sid(USER), 1)]),
            Some(vec![Entry::Allow(sid(USER), 1), Entry::Other(2)]),
        ];
        let mut cases = 0;
        for reparse_point in [false, true] {
            for directory in [false, true] {
                for owner in &owners {
                    for dacl in &lists {
                        let facts = DirFacts {
                            reparse_point,
                            directory,
                            owner: owner.clone(),
                            dacl: dacl.clone(),
                        };
                        let ours = judge(&facts, Directory, Private).map_err(as_dir);
                        assert_eq!(ours, datadir::judge(&facts), "{facts:?}");
                        cases += 1;
                    }
                }
            }
        }
        assert_eq!(cases, 144);
    }

    #[test]
    fn a_link_a_user_s_owner_a_null_list_and_an_unknown_entry_are_refused() {
        let nobody = Sid::new(Vec::new());
        for (kind, rule) in EACH {
            let at = format!("{kind:?} {rule:?}");
            let link = judged(kind, rule, |f| f.reparse_point = true);
            assert_eq!(link, Err(ReparsePoint), "{at}");
            let user = judged(kind, rule, |f| f.owner = sid(USER));
            assert_eq!(user, Err(Owner(sid(USER))), "{at}");
            let none = judged(kind, rule, |f| f.owner = nobody.clone());
            assert_eq!(none, Err(Owner(nobody.clone())), "{at}");
            assert_eq!(judged(kind, rule, |f| f.dacl = None), Err(NullDacl), "{at}");
            // First in the list, so Private's refusal of the Users entry after it does not come first.
            let unknown = judged(kind, rule, put(0, Entry::Other(9)));
            assert_eq!(unknown, Err(UnknownEntry(9)), "{at}");
            let denied = judged(kind, Readable, put(3, Entry::Deny(sid(USER))));
            assert_eq!(denied, Ok(()), "{at}");
            let empty = judged(kind, rule, |f| f.dacl = Some(Vec::new()));
            assert_eq!(empty, Ok(()), "{at}");
        }
    }

    #[test]
    fn the_wrong_kind_is_refused() {
        for rule in [Private, Readable] {
            assert_eq!(judge(&installed(Directory), File, rule), Err(NotFile));
            assert_eq!(judge(&installed(File), Directory, rule), Err(NotDirectory));
        }
    }

    #[test]
    fn refusals_keep_their_order() {
        let mut facts = DirFacts {
            reparse_point: true,
            directory: true,
            owner: sid(USER),
            dacl: None,
        };
        assert_eq!(judge(&facts, File, Readable), Err(ReparsePoint));
        facts.reparse_point = false;
        assert_eq!(judge(&facts, File, Readable), Err(NotFile));
        facts.directory = false;
        assert_eq!(judge(&facts, File, Readable), Err(Owner(sid(USER))));
        facts.owner = sid(SYSTEM);
        assert_eq!(judge(&facts, File, Readable), Err(NullDacl));
        let grant = Entry::Allow(sid(USERS), MODIFY);
        facts.dacl = Some(vec![grant.clone(), Entry::Other(9)]);
        let grants = Err(Grants(sid(USERS), MODIFY));
        assert_eq!(judge(&facts, File, Readable), grants);
        facts.dacl = Some(vec![Entry::Other(9), grant]);
        assert_eq!(judge(&facts, File, Readable), Err(UnknownEntry(9)));
        // Read and execute passes Readable, so the entry after it is judged; Private stops at it.
        facts.dacl = Some(vec![
            Entry::Allow(sid(USERS), READ_EXECUTE),
            Entry::Other(9),
        ]);
        assert_eq!(judge(&facts, File, Readable), Err(UnknownEntry(9)));
        let grants = Err(Grants(sid(USERS), READ_EXECUTE));
        assert_eq!(judge(&facts, File, Private), grants);
    }

    #[test]
    fn the_fake_gives_its_script_and_2_otherwise() {
        let (dir, file) = (PathBuf::from(r"C:\web"), PathBuf::from(r"C:\web\a"));
        let read = Ok((installed(File), b"<html>".to_vec()));
        let mut fake = FakeTrusted::default();
        fake.facts.insert(dir.clone(), Ok(installed(Directory)));
        fake.read.insert(file.clone(), read.clone());
        assert_eq!(fake.facts(&dir), Ok(installed(Directory)));
        assert_eq!(fake.read(&file, 6), read);
        assert_eq!(fake.facts(&file), Err(2));
        assert_eq!(fake.read(&dir, 6), Err(2));
    }
}
