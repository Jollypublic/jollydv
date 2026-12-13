//! `--selftest files`' folders. The agent is SYSTEM and
//! the folders are in the user's profile, where the user can plant links, so every file call made
//! there runs impersonating the console's user (the `user_file` guard), with their rights: a link
//! they plant redirects a call only to what they could change themselves. The store
//! impersonates for its own calls. Judged on every target over a fake box.
//!
//! The line: signed in, `REPORT.TXT` then `Report.txt` are stored, which the
//! store must keep apart as `Report (1).txt`, and an upload through the junction must be refused
//! with nothing written where it leads; with nobody signed in, an upload must be `unavailable`.

use std::io;
use std::path::{Path, PathBuf};

use jdv_platform_win::selftest::Line;

use super::line;
use crate::file_upload::FileStore;

/// What `files` needs of the box. Every call in the user's area takes `As`, the console user's
/// impersonation on this thread, so it is made with their rights; none is alive while a store
/// works, since the store impersonates on its own and a thread holds one guard at a time.
trait UserArea {
    type As;
    type S: FileStore;
    /// Whether a user is signed in on the agent's session.
    fn signed_in(&mut self) -> Result<bool, String>;
    /// The console's store, with `jdv-files` under `base` in place of the profile when `Some`.
    fn store(&mut self, base: Option<PathBuf>) -> Self::S;
    /// The impersonation, the user's profile, and a folder outside it in which users make folders.
    fn as_user(&mut self) -> Result<(Self::As, PathBuf, PathBuf), String>;
    /// Makes the folder `path`, failing if anything is there.
    fn make_dir(&mut self, user: &Self::As, path: &Path) -> io::Result<()>;
    /// Makes the empty folder `dir` a junction to `target`.
    fn junction(&mut self, user: &Self::As, dir: &Path, target: &Path) -> io::Result<()>;
    fn read(&mut self, user: &Self::As, path: &Path) -> io::Result<Vec<u8>>;
    /// The entries of the folder `path`.
    fn count(&mut self, user: &Self::As, path: &Path) -> io::Result<usize>;
    /// Removes `path` and what it holds; a junction itself, never what it leads to.
    fn remove(&mut self, user: &Self::As, path: &Path) -> io::Result<()>;
    /// Whether `e` is the store's refusal of a reparse point, not another failure.
    fn refused(&self, e: &io::Error) -> bool;
}

/// `files`' folders, each recorded once made: `jdv-selftest-<pid>` in the user's profile, holding
/// `collide` and `junction`, whose `jdv-files` leads to `jdv-selftest-<pid>` outside the profile.
struct Profile<A> {
    area: A,
    scratch: Option<PathBuf>,
    outside: Option<PathBuf>,
}

fn named() -> String {
    format!("jdv-selftest-{}", std::process::id())
}

#[rustfmt::skip]
impl<A: UserArea> Profile<A> {
    fn new(area: A) -> Self { Self { area, scratch: None, outside: None } }

    /// A store whose `jdv-files` is to be made in `<scratch>\collide`.
    fn planted(&mut self) -> Result<A::S, String> {
        let (user, home, _) = self.area.as_user()?;
        let scratch = home.join(named());
        let made = self.area.make_dir(&user, &scratch);
        made.map_err(|e| format!("{scratch:?}: {e}"))?;
        let collide = self.scratch.insert(scratch).join("collide");
        let made = self.area.make_dir(&user, &collide);
        made.map_err(|e| format!("{collide:?}: {e}"))?;
        drop(user);
        Ok(self.area.store(Some(collide)))
    }

    /// A file of `<scratch>\collide\jdv-files`.
    fn read(&mut self, name: &str) -> io::Result<Vec<u8>> {
        let scratch = self.scratch.as_ref().ok_or(io::ErrorKind::NotFound)?;
        let path = scratch.join("collide").join("jdv-files").join(name);
        let (user, ..) = self.area.as_user().map_err(io::Error::other)?;
        self.area.read(&user, &path)
    }

    /// A store whose `jdv-files` is `<scratch>\junction\jdv-files`, a junction to the folder outside.
    fn junction(&mut self) -> Result<A::S, String> {
        let base = self.scratch.as_ref().ok_or("no scratch folder")?.join("junction");
        let (user, _, shared) = self.area.as_user()?;
        let outside = shared.join(named());
        let made = self.area.make_dir(&user, &outside);
        made.map_err(|e| format!("{outside:?}: {e}"))?;
        let (outside, link) = (self.outside.insert(outside).clone(), base.join("jdv-files"));
        let made = [&base, &link].into_iter().try_for_each(|d| self.area.make_dir(&user, d));
        let made = made.and_then(|()| self.area.junction(&user, &link, &outside));
        made.map_err(|e| format!("the junction: {e}"))?;
        drop(user);
        Ok(self.area.store(Some(base)))
    }

    /// The entries of the folder outside the profile.
    fn outside(&mut self) -> io::Result<usize> {
        let outside = self.outside.clone().ok_or(io::ErrorKind::NotFound)?;
        let (user, ..) = self.area.as_user().map_err(io::Error::other)?;
        self.area.count(&user, &outside)
    }

    /// Removes what was made, the junction first, as itself; what could not be.
    fn clean(&mut self) -> Result<(), String> {
        let (scratch, outside) = (self.scratch.take(), self.outside.take());
        if scratch.is_none() && outside.is_none() {
            return Ok(());
        }
        let (user, ..) = self.area.as_user()?;
        let link = scratch.as_ref().map(|s| s.join("junction").join("jdv-files"));
        let left = link.iter().chain(&scratch).chain(&outside).filter(|p| {
            let removed = self.area.remove(&user, p);
            removed.is_err_and(|e| e.kind() != io::ErrorKind::NotFound)
        });
        let left: Vec<_> = left.collect();
        left.is_empty().then_some(()).ok_or_else(|| format!("left {left:?}"))
    }
}

/// `files`' upload, and what the file it is stored beside holds.
const NEW: &[u8] = b"jdv selftest: the upload\n";
const OLD: &[u8] = b"jdv selftest: already there\n";

/// `bytes` uploaded through `store` as `name`, in the file bridge's steps: the stored name.
fn upload<S: FileStore>(store: &S, name: &str, bytes: &[u8]) -> io::Result<String> {
    let part = store.create_partial(1)?;
    if let Err(e) = store.write(&part, bytes) {
        let _ = store.discard(part);
        return Err(e);
    }
    let stored = store.commit(part, name);
    stored.map_err(|e| io::Error::other(format!("{e:?}")))
}

/// `files`' checks: signed in, the case and the junction; with nobody signed in, `unavailable`.
fn stored<A: UserArea>(p: &mut Profile<A>) -> Result<String, String> {
    if !p.area.signed_in()? {
        let console = p.area.store(None);
        return match upload(&console, "a.txt", NEW) {
            Err(e) if console.is_unavailable(&e) => Ok("nobody signed in: unavailable".into()),
            Err(e) => Err(format!("nobody signed in, but not unavailable: {e}")),
            Ok(name) => Err(format!("nobody signed in, but {name:?} was stored")),
        };
    }
    // `REPORT.TXT` goes in through the store too, as the user and under its reparse-point rule.
    let planted = p.planted()?;
    let old = upload(&planted, "REPORT.TXT", OLD).map_err(|e| format!("REPORT.TXT: {e}"))?;
    let name = upload(&planted, "Report.txt", NEW).map_err(|e| format!("Report.txt: {e}"))?;
    let was = p.read(&old).map_err(|e| format!("{old}: {e}"))?;
    if (&old[..], &was[..]) != ("REPORT.TXT", OLD) {
        return Err(format!("REPORT.TXT overwritten: stored={name:?}"));
    }
    let new = p.read(&name).map_err(|e| format!("{name}: {e}"))?;
    if (&name[..], &new[..]) != ("Report (1).txt", NEW) {
        return Err(format!("not stored beside REPORT.TXT: stored={name:?}"));
    }
    let through = upload(&p.junction()?, "a.txt", NEW);
    let outside = p.outside();
    let outside = outside.map_err(|e| format!("outside the profile: {e}"))?;
    let detail = format!("stored={name:?} outside={outside}");
    match through {
        Ok(at) => Err(format!("the junction was followed to {at:?}: {detail}")),
        Err(_) if outside > 0 => Err(format!("written outside the profile: {detail}")),
        Err(e) if p.area.refused(&e) => Ok(format!("{detail} junction=refused")),
        Err(e) => Err(format!(
            "the junction's upload failed, not refused: {e}: {detail}"
        )),
    }
}

/// `files`: [`stored`]'s checks, then everything they
/// made removed, which a FAIL names otherwise.
fn files_line<A: UserArea>(p: &mut Profile<A>) -> Line {
    let got = stored(p);
    let got = match (got, p.clean()) {
        (got, Ok(())) => got,
        (Ok(d), Err(left)) => Err(format!("{left}: {d}")),
        (Err(e), Err(left)) => Err(format!("{e}; {left}")),
    };
    line("files", got)
}

/// `--selftest files` on this box.
#[cfg(windows)]
pub(super) fn run() -> Line {
    files_line(&mut Profile::new(OnBox))
}

/// The box: the agent's session, `windows::file_store`'s `Storage`, and the impersonation of the console's user.
#[cfg(windows)]
struct OnBox;

#[cfg(windows)]
#[rustfmt::skip]
impl UserArea for OnBox {
    /// The guard, then the token it was made from, closed after the revert.
    type As = (jdv_platform_win::user_file::Guard, jdv_platform_win::user_file::Token);
    type S = crate::windows::file_store::Storage;

    fn signed_in(&mut self) -> Result<bool, String> {
        use jdv_platform_win::console_query::{ConsoleQuery, Win32Console};
        use jdv_platform_win::session_state::{SessionState, Win32SessionState};
        let session = Win32Console.session_of(std::process::id());
        let session = session.map_err(|e| format!("the agent's session: {e}"))?;
        Ok(Win32SessionState.query(session).map_err(|code| format!("the session's state: {code}"))?.signed_in)
    }

    fn store(&mut self, base: Option<PathBuf>) -> Self::S { crate::windows::file_store::Storage::console_in(base) }

    /// The token, the profile and ProgramData are found as SYSTEM, which makes no file call.
    fn as_user(&mut self) -> Result<(Self::As, PathBuf, PathBuf), String> {
        use jdv_platform_win::data_dir::{DataDir, Win32DataDir};
        use jdv_platform_win::user_file::{Console, TokenSource, impersonate, profile};
        let token = Console.token().map_err(|code| format!("WTSQueryUserToken {code}"))?;
        let home = profile(&token).map_err(|e| format!("the profile: {e:?}"))?;
        let shared = Win32DataDir.program_data().map_err(|code| format!("ProgramData {code}"))?;
        let guard = impersonate(&token).map_err(|code| format!("ImpersonateLoggedOnUser {code}"))?;
        Ok(((guard, token), home, shared))
    }

    fn make_dir(&mut self, _: &Self::As, path: &Path) -> io::Result<()> { std::fs::create_dir(path) }

    fn junction(&mut self, _: &Self::As, dir: &Path, target: &Path) -> io::Result<()> {
        let made = jdv_platform_win::user_file_fs::mount_point(dir, target);
        made.map_err(|code| io::Error::from_raw_os_error(code.cast_signed()))
    }

    fn read(&mut self, _: &Self::As, path: &Path) -> io::Result<Vec<u8>> { std::fs::read(path) }

    fn count(&mut self, _: &Self::As, path: &Path) -> io::Result<usize> {
        Ok(std::fs::read_dir(path)?.count())
    }

    /// `remove_dir` takes a junction itself, or an empty folder; `remove_dir_all` follows no link.
    fn remove(&mut self, _: &Self::As, path: &Path) -> io::Result<()> {
        std::fs::remove_dir(path).or_else(|_| std::fs::remove_dir_all(path))
    }

    fn refused(&self, e: &io::Error) -> bool { crate::windows::file_store::refused(e) }
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};
    use std::collections::BTreeMap;
    use std::rc::Rc;

    use super::*;
    use crate::linux::file_store::CommitError;

    const HOME: &str = "/home";
    const SHARED: &str = "/shared";
    /// A folder only SYSTEM may change, holding one of the name the store uses.
    const SYSTEM: &str = "/system";

    /// A folder, `true` when only SYSTEM may change what it holds, a junction, or a file.
    #[derive(Clone, Debug, PartialEq)]
    enum Node {
        Dir(bool),
        Link(PathBuf),
        File(Vec<u8>),
    }

    /// The box's folders by path, and whether the console's user acts (SYSTEM otherwise). A junction
    /// on a path is followed from the root down, except a path's last one when made or removed.
    struct Tree(BTreeMap<PathBuf, Node>, Rc<Cell<bool>>);

    fn tree() -> Rc<RefCell<Tree>> {
        let dirs = [("/", true), (HOME, false), (SHARED, false), (SYSTEM, true)];
        let mut nodes: BTreeMap<_, _> = dirs.map(|(p, s)| (p.into(), Node::Dir(s))).into();
        nodes.insert(Path::new(SYSTEM).join("jdv-files"), Node::Dir(true));
        Rc::new(RefCell::new(Tree(nodes, Rc::default())))
    }

    #[rustfmt::skip]
    impl Tree {
        /// `path` with each junction on it followed; its last component's too when `last`.
        fn at(&self, path: &Path, last: bool) -> PathBuf {
            let mut path = path.to_path_buf();
            for _ in 0..8 {
                let ups: Vec<_> = path.ancestors().skip(usize::from(!last)).collect();
                let link = ups.into_iter().rev().find_map(|up| match self.0.get(up) {
                    Some(Node::Link(to)) => Some((up.to_path_buf(), to.clone())),
                    _ => None,
                });
                let Some((up, to)) = link else { break };
                path = to.join(path.strip_prefix(&up).expect("an ancestor"));
            }
            path
        }

        /// Whether whoever acts may change what the folder `dir` holds.
        fn may(&self, dir: &Path) -> io::Result<()> {
            match self.0.get(dir) {
                Some(Node::Dir(true)) if self.1.get() => Err(io::ErrorKind::PermissionDenied.into()),
                Some(Node::Dir(_)) => Ok(()),
                _ => Err(io::ErrorKind::NotFound.into()),
            }
        }

        /// Puts `node` at `path`, which must be new.
        fn make(&mut self, path: &Path, node: Node) -> io::Result<()> {
            let path = self.at(path, false);
            self.may(path.parent().expect("not the root"))?;
            if self.0.contains_key(&path) { return Err(io::ErrorKind::AlreadyExists.into()) }
            self.0.insert(path, node);
            Ok(())
        }

        /// Removes `path` and what is under it, never what a junction there leads to.
        fn remove(&mut self, path: &Path) -> io::Result<()> {
            let path = self.at(path, false);
            let gone: Vec<_> = self.0.keys().filter(|k| k.starts_with(&path)).cloned().collect();
            if gone.is_empty() { return Err(io::ErrorKind::NotFound.into()) }
            for k in &gone { self.may(k.parent().expect("not the root"))?; }
            gone.iter().for_each(|k| drop(self.0.remove(k)));
            Ok(())
        }
    }

    /// Whoever acts is the console's user while this lives, if it is made with `user`.
    struct User(Rc<Cell<bool>>);

    #[rustfmt::skip]
    impl User {
        fn on(acting: &Rc<Cell<bool>>, user: bool) -> Self { acting.set(user); Self(acting.clone()) }
    }

    #[rustfmt::skip]
    impl Drop for User { fn drop(&mut self) { self.0.set(false); } }

    /// The store: nothing with `nobody`; a junction at `jdv-files` refused, or with `odd` failing
    /// otherwise, unless it `follows` it; a taken name replaced if it `overwrites`.
    #[derive(Clone, Copy, Default)]
    #[rustfmt::skip]
    struct How { nobody: bool, odd: bool, follows: bool, overwrites: bool }

    /// The store over the tree, acting as the user, as it impersonates: `jdv-files` under its
    /// base, and a taken name, found without regard to case as on NTFS, stored as `stem (1).ext`.
    struct Up(Rc<RefCell<Tree>>, PathBuf, How);

    #[rustfmt::skip]
    impl FileStore for Up {
        type Part = RefCell<Vec<u8>>;
        fn create_partial(&self, _: u64) -> io::Result<Self::Part> {
            let (tree, How { nobody, odd, follows, .. }) = (self.0.borrow(), self.2);
            let link = matches!(tree.0.get(&tree.at(&self.1.join("jdv-files"), false)), Some(Node::Link(_)));
            match (nobody, link && !follows) {
                (true, _) => Err(io::ErrorKind::NotConnected.into()),
                (_, true) => Err(io::Error::other(if odd { "odd" } else { "Refused" })),
                _ => Ok(RefCell::default()),
            }
        }
        fn discard(&self, _: Self::Part) -> io::Result<()> { Ok(()) }
        fn free_bytes(&self) -> io::Result<u64> { Ok(u64::MAX) }
        fn is_unavailable(&self, e: &io::Error) -> bool { e.kind() == io::ErrorKind::NotConnected }
        fn is_full(&self, _: &io::Error) -> bool { false }
        fn write(&self, part: &Self::Part, data: &[u8]) -> io::Result<()> {
            part.borrow_mut().extend(data);
            Ok(())
        }
        fn commit(&self, part: Self::Part, name: &str) -> Result<String, CommitError> {
            let (mut tree, folder) = (self.0.borrow_mut(), self.1.join("jdv-files"));
            let _user = User::on(&tree.1, true);
            match tree.make(&folder, Node::Dir(false)) {
                Err(e) if e.kind() != io::ErrorKind::AlreadyExists => return Err(CommitError::Io(e)),
                _ => {}
            }
            let dir = tree.at(&folder, true);
            let taken = |n: &std::ffi::OsStr| n.eq_ignore_ascii_case(name);
            let same = |k: &&PathBuf| k.parent() == Some(&dir) && k.file_name().is_some_and(taken);
            let name = match tree.0.keys().find(same).cloned() {
                Some(at) if self.2.overwrites => {
                    tree.0.insert(at, Node::File(part.into_inner()));
                    return Ok(name.into());
                }
                Some(_) => name.replacen('.', " (1).", 1),
                None => name.into(),
            };
            tree.make(&dir.join(&name), Node::File(part.into_inner())).map_err(CommitError::Io)?;
            Ok(name)
        }
    }

    /// The box: its tree, whether `as_user` impersonates (#2066's calls were made as SYSTEM), and a
    /// path the user makes a junction to another before the given `as_user` call, as they can with
    /// a folder of theirs; then whether a user is signed in, and how its store behaves.
    #[rustfmt::skip]
    struct FakeUserArea {
        tree: Rc<RefCell<Tree>>, impersonates: bool, race: Option<(usize, PathBuf, PathBuf)>, calls: usize,
        signed_in: bool, how: How,
    }

    #[rustfmt::skip]
    fn fake() -> FakeUserArea {
        FakeUserArea { tree: tree(), impersonates: true, race: None, calls: 0, signed_in: true, how: How::default() }
    }

    #[rustfmt::skip]
    impl UserArea for FakeUserArea {
        type As = User;
        type S = Up;
        fn signed_in(&mut self) -> Result<bool, String> { Ok(self.signed_in) }
        fn store(&mut self, base: Option<PathBuf>) -> Up {
            Up(self.tree.clone(), base.unwrap_or_else(|| HOME.into()), self.how)
        }
        fn as_user(&mut self) -> Result<(User, PathBuf, PathBuf), String> {
            let (mut tree, calls) = (self.tree.borrow_mut(), self.calls + 1);
            self.calls = calls;
            if let Some((_, from, to)) = self.race.take_if(|r| r.0 == calls) {
                tree.0.retain(|k, _| !k.starts_with(&from));
                tree.0.insert(from, Node::Link(to));
            }
            Ok((User::on(&tree.1, self.impersonates), HOME.into(), SHARED.into()))
        }
        fn make_dir(&mut self, _: &User, path: &Path) -> io::Result<()> {
            self.tree.borrow_mut().make(path, Node::Dir(false))
        }
        fn junction(&mut self, _: &User, dir: &Path, target: &Path) -> io::Result<()> {
            let mut tree = self.tree.borrow_mut();
            let dir = tree.at(dir, false);
            tree.may(&dir)?;
            tree.0.insert(dir, Node::Link(target.into()));
            Ok(())
        }
        fn read(&mut self, _: &User, path: &Path) -> io::Result<Vec<u8>> {
            let tree = self.tree.borrow();
            match tree.0.get(&tree.at(path, true)) {
                Some(Node::File(bytes)) => Ok(bytes.clone()),
                _ => Err(io::ErrorKind::NotFound.into()),
            }
        }
        fn count(&mut self, _: &User, path: &Path) -> io::Result<usize> {
            let tree = self.tree.borrow();
            let dir = tree.at(path, true);
            Ok(tree.0.keys().filter(|k| k.parent() == Some(&dir)).count())
        }
        fn remove(&mut self, _: &User, path: &Path) -> io::Result<()> { self.tree.borrow_mut().remove(path) }
        fn refused(&self, e: &io::Error) -> bool { e.to_string() == "Refused" }
    }

    /// What the folders hold under `root`.
    #[rustfmt::skip]
    fn under(tree: &Rc<RefCell<Tree>>, root: &str) -> Vec<(PathBuf, Node)> {
        let tree = tree.borrow();
        let under = tree.0.iter().filter(|(k, _)| k.starts_with(root));
        under.map(|(k, n)| (k.clone(), n.clone())).collect()
    }

    /// `files`' steps on `f`: what each gave, and the box's folders afterwards.
    fn steps(f: FakeUserArea) -> (Vec<Result<(), String>>, Rc<RefCell<Tree>>) {
        let (tree, mut p) = (f.tree.clone(), Profile::new(f));
        let (planted, junction) = (p.planted().map(drop), p.junction().map(drop));
        let outside = p.outside().map(drop).map_err(|e| e.to_string());
        (vec![planted, junction, outside, p.clean()], tree)
    }

    #[test]
    #[rustfmt::skip]
    fn the_folders_are_made_as_the_user_and_all_removed() {
        let f = fake();
        let tree = f.tree.clone();
        let mut p = Profile::new(f);
        let scratch = Path::new(HOME).join(named());
        assert_eq!(p.planted().map(|s| s.1), Ok(scratch.join("collide")));
        assert_eq!(p.junction().map(|s| s.1), Ok(scratch.join("junction")));
        let link = tree.borrow().0.get(&scratch.join("junction").join("jdv-files")).cloned();
        assert_eq!(link, Some(Node::Link(Path::new(SHARED).join(named()))));
        assert_eq!((p.outside().ok(), p.clean()), (Some(0), Ok(())));
        assert!(tree.borrow().0 == self::tree().borrow().0, "something made was left");
    }

    #[test]
    #[rustfmt::skip]
    fn a_junction_the_user_plants_redirects_no_system_write_or_delete() {
        let (scratch, system) = (Path::new(HOME).join(named()), under(&tree(), SYSTEM));
        let race = |call, at: &str, impersonates| {
            let race = Some((call, scratch.join(at), PathBuf::from(SYSTEM)));
            steps(FakeUserArea { race, impersonates, ..fake() })
        };
        // Planted before the run (the pid is easy to watch for), it is neither
        // used nor removed.
        let (got, after) = race(1, "", true);
        assert!(got[0].as_ref().is_err_and(|e| e.contains("exists")), "{got:?}");
        let link = after.borrow().0.get(&scratch).cloned();
        assert_eq!((&got[3], link), (&Ok(()), Some(Node::Link(SYSTEM.into()))));
        // The 2nd call makes the junction: the scratch folder made a junction to the SYSTEM folder
        // first would have `junction` made there. The 4th removes it: its `junction` made one first
        // would have the SYSTEM folder's `jdv-files` removed. As the user both are refused and the
        // step fails; as SYSTEM, as #2066 made its calls, both land.
        for (call, at, step) in [(2, "", 1), (4, "junction", 3)] {
            let (got, after) = race(call, at, true);
            assert!(got[step].is_err() && under(&after, SYSTEM) == system, "{got:?}");
            let (got, after) = race(call, at, false);
            let landed = got[step].is_ok() && under(&after, SYSTEM) != system;
            assert!(landed, "nothing was redirected as SYSTEM: {got:?}");
        }
    }

    /// `files` on `f`: its line, and whether the box's folders are as they were.
    fn files(f: FakeUserArea) -> (String, bool) {
        let tree = f.tree.clone();
        let got = files_line(&mut Profile::new(f)).to_string();
        (got, tree.borrow().0 == self::tree().borrow().0)
    }

    #[test]
    #[rustfmt::skip]
    fn an_overwritten_file_fails_the_files_line() {
        let store = |how| files(FakeUserArea { how, ..fake() });
        let pass = r#"SELFTEST files PASS stored="Report (1).txt" outside=0 junction=refused"#;
        assert_eq!(files(fake()), (pass.into(), true));
        let fail = r#"SELFTEST files FAIL REPORT.TXT overwritten: stored="Report.txt""#;
        assert_eq!(store(How { overwrites: true, ..How::default() }), (fail.into(), true));
        let (got, same) = store(How { follows: true, ..How::default() });
        assert!(got.starts_with("SELFTEST files FAIL the junction was followed") && same, "{got}");
        // Another failure of the junction's upload is not its refusal.
        let (got, same) = store(How { odd: true, ..How::default() });
        let fail = "SELFTEST files FAIL the junction's upload failed, not refused: odd";
        assert!(got.starts_with(fail) && same, "{got}");
    }

    #[test]
    #[rustfmt::skip]
    fn unavailable_with_nobody_signed_in_passes() {
        let nobody = How { nobody: true, ..How::default() };
        let pass = "SELFTEST files PASS nobody signed in: unavailable";
        assert_eq!(files(FakeUserArea { signed_in: false, how: nobody, ..fake() }), (pass.into(), true));
        let fail = r#"SELFTEST files FAIL nobody signed in, but "a.txt" was stored"#;
        assert_eq!(files(FakeUserArea { signed_in: false, ..fake() }).0, fail);
    }
}
