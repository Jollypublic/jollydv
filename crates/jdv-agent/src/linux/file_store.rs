//! The file-transfer storage folder: file I/O only inside it, as the session user.
//!
//! `~/jdv-files` and its `.partial` are opened once, as directory fds, and
//! checked with `fstat`; every later call goes through those fds. The one
//! path used after that is the agent's own fd, `/proc/self/fd/<n>` of a
//! partial, which a commit links into `jdv-files`, never over a taken name.

use jdv_proto::file_name::NameError;
use std::io;
#[cfg(unix)]
use std::path::Path;
#[cfg(unix)]
use {
    jdv_proto::file::MAX_FILE,
    jdv_proto::file_name,
    rustix::fs::{
        AtFlags, CWD, Dir, FileType, Mode, OFlags, fstat, fstatvfs, fsync, linkat, mkdirat, openat,
        statat, unlinkat,
    },
    rustix::io::Errno,
    rustix::process::{Pid, getpid, test_kill_process},
    rustix::rand::{GetRandomFlags, getrandom},
    std::ffi::CStr,
    std::os::fd::{AsFd, AsRawFd, OwnedFd},
    std::time::{SystemTime, UNIX_EPOCH},
};

#[cfg(unix)]
const FILES_DIR: &str = "jdv-files";
#[cfg(unix)]
const PARTIAL_DIR: &str = ".partial";

/// The two open directory fds. Later operations are `*at` calls on these.
#[cfg(unix)]
pub struct Storage {
    pub(crate) files: OwnedFd,
    pub(crate) partial: OwnedFd,
}

#[cfg(unix)]
fn err(e: Errno) -> io::Error {
    io::Error::from_raw_os_error(e.raw_os_error())
}

#[cfg(unix)]
fn denied(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, msg.to_string())
}

/// Make `name` (0700) under `parent` if missing, open it without following a
/// symlink, and accept it only if `euid` owns it and nobody else can write.
#[cfg(unix)]
fn open_checked(parent: impl AsFd, name: &str, euid: u32) -> io::Result<OwnedFd> {
    match mkdirat(&parent, name, Mode::from_raw_mode(0o700)) {
        Ok(()) | Err(Errno::EXIST) => {}
        Err(e) => return Err(err(e)),
    }
    let fd = openat(
        &parent,
        name,
        OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::RDONLY,
        Mode::empty(),
    )
    .map_err(err)?;
    let st = fstat(&fd).map_err(err)?;
    if FileType::from_raw_mode(st.st_mode) != FileType::Directory {
        return Err(denied("storage folder is not a directory"));
    }
    if st.st_uid != euid {
        return Err(denied("storage folder is not owned by the session user"));
    }
    if st.st_mode & 0o022 != 0 {
        return Err(denied("storage folder is group- or world-writable"));
    }
    Ok(fd)
}

#[cfg(unix)]
impl Storage {
    pub fn open(home: &Path, euid: u32) -> io::Result<Storage> {
        if euid == 0 {
            return Err(denied("file transfer is refused for root"));
        }
        let home = openat(
            CWD,
            home,
            OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::RDONLY,
            Mode::empty(),
        )
        .map_err(err)?;
        let files = open_checked(&home, FILES_DIR, euid)?;
        let partial = open_checked(&files, PARTIAL_DIR, euid)?;
        let storage = Storage { files, partial };
        storage.clear_partial()?;
        Ok(storage)
    }

    /// A second handle on the same two directory fds.
    pub fn try_clone(&self) -> io::Result<Storage> {
        let (files, partial) = (self.files.try_clone()?, self.partial.try_clone()?);
        Ok(Storage { files, partial })
    }

    /// Appends all of `data` to the partial before returning.
    pub fn write(&self, part: &Partial, mut data: &[u8]) -> io::Result<()> {
        while !data.is_empty() {
            match rustix::io::write(&part.fd, data) {
                Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                Ok(n) => data = &data[n..],
                Err(Errno::INTR) => {}
                Err(e) => return Err(err(e)),
            }
        }
        Ok(())
    }

    /// Whether a failed write ran out of space (`ENOSPC`).
    pub fn is_full(e: &io::Error) -> bool {
        e.raw_os_error() == Some(Errno::NOSPC.raw_os_error())
    }

    /// Unlink the stale entries of `.partial` through its fd: a name
    /// not `<pid>-<16 hex>-<id>`, one whose pid is gone, or one older than
    /// `STALE_SECS` by mtime, so a second agent leaves a live one alone.
    /// Never follows a link and never recursive: a subdirectory is
    /// left in place and logged.
    fn clear_partial(&self) -> io::Result<()> {
        let mut dir = Dir::read_from(&self.partial).map_err(err)?;
        while let Some(entry) = dir.read() {
            let entry = entry.map_err(err)?;
            let name = entry.file_name();
            if name == c"." || name == c".." || !self.is_stale(name) {
                continue;
            }
            match unlinkat(&self.partial, name, AtFlags::empty()) {
                // NOENT: another agent committed or discarded it meanwhile.
                Ok(()) | Err(Errno::NOENT) => {}
                Err(Errno::ISDIR | Errno::PERM) => {
                    eprintln!("jdv-agent: leaving {name:?} in {PARTIAL_DIR}: not a file");
                }
                Err(e) => return Err(err(e)),
            }
        }
        Ok(())
    }

    fn is_stale(&self, name: &CStr) -> bool {
        let Some(pid) = name.to_str().ok().and_then(parse_partial) else {
            return true;
        };
        // ESRCH only: EPERM means the process exists under another user.
        if test_kill_process(pid) == Err(Errno::SRCH) {
            return true;
        }
        let Ok(st) = statat(&self.partial, name, AtFlags::SYMLINK_NOFOLLOW) else {
            return false;
        };
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs() as i64);
        now.saturating_sub(st.st_mtime) > STALE_SECS
    }

    /// A new `<pid>-<16 hex>-<id>` file in `.partial`, 0600, never following
    /// a link. The pid and random part keep two agents' names apart.
    pub fn create_partial(&self, id: u64) -> io::Result<Partial> {
        let mut r = [0u8; 8];
        if getrandom(&mut r, GetRandomFlags::empty()).map_err(err)? != r.len() {
            return Err(io::Error::other("short getrandom"));
        }
        let pid = getpid().as_raw_nonzero();
        let name = format!("{pid}-{:016x}-{id}", u64::from_ne_bytes(r));
        let fd = openat(
            &self.partial,
            name.as_str(),
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
        )
        .map_err(err)?;
        Ok(Partial { name, fd })
    }

    /// Move a finished partial into `jdv-files` under `name`, or under
    /// `name (n).ext` (n in 1..=99) when taken. Never replaces a file.
    /// Returns the stored name.
    /// On any failure the partial is unlinked, so none is left in `.partial`.
    pub fn commit(&self, partial: Partial, name: &str) -> Result<String, CommitError> {
        let r = self.try_commit(&partial, name);
        if r.is_err() {
            let _ = self.unlink_own(&partial);
        }
        r
    }

    fn try_commit(&self, partial: &Partial, name: &str) -> Result<String, CommitError> {
        file_name::check(name).map_err(CommitError::BadName)?;
        fsync(&partial.fd).map_err(|e| CommitError::Io(err(e)))?;
        let mut candidate = name.to_string();
        let mut n = 0;
        loop {
            match self.link_into(partial, &candidate) {
                Ok(()) => return Ok(candidate),
                Err(Errno::EXIST) if n < 99 => {
                    n += 1;
                    candidate = file_name::suffixed(name, n).ok_or(CommitError::Exists)?;
                }
                Err(Errno::EXIST) => return Err(CommitError::Exists),
                Err(e) => return Err(CommitError::Io(err(e))),
            }
        }
    }

    /// Link the file behind the partial's own fd into `jdv-files` as `to`
    /// (so the bytes stored are the ones written, whatever the partial's
    /// name holds now), then drop that name if it is still this file.
    /// `linkat` fails with EEXIST atomically if `to` exists, never replacing.
    fn link_into(&self, partial: &Partial, to: &str) -> Result<(), Errno> {
        let own = format!("/proc/self/fd/{}", partial.fd.as_raw_fd());
        linkat(CWD, own.as_str(), &self.files, to, AtFlags::SYMLINK_FOLLOW)?;
        // Stored: a name left behind is swept as stale by a later start.
        let _ = self.unlink_own(partial);
        Ok(())
    }

    /// Unlink the partial's name only if it still names the file of its fd
    /// (same `st_dev` and `st_ino`, the name not followed); else leave it.
    fn unlink_own(&self, partial: &Partial) -> io::Result<()> {
        let mine = fstat(&partial.fd).map_err(err)?;
        let named = statat(
            &self.partial,
            partial.name.as_str(),
            AtFlags::SYMLINK_NOFOLLOW,
        );
        match named {
            Ok(st) if st.st_dev == mine.st_dev && st.st_ino == mine.st_ino => {
                unlinkat(&self.partial, partial.name.as_str(), AtFlags::empty()).map_err(err)
            }
            Ok(_) => Ok(()),
            Err(e) => Err(err(e)),
        }
    }

    /// Remove a partial file, if its name still names it.
    pub fn discard(&self, partial: Partial) -> io::Result<()> {
        self.unlink_own(&partial)
    }

    /// The newest `MAX_OFFERS` regular files of `jdv-files`, newest first
    /// (ties by name), read from at most `MAX_ENTRIES` directory entries.
    pub fn list(&self) -> io::Result<Vec<Listed>> {
        Ok(self.scan(MAX_ENTRIES)?.0)
    }

    /// `list` with the entry cap as a parameter; also returns how many
    /// entries (other than `.` and `..`) were read.
    fn scan(&self, max: usize) -> io::Result<(Vec<Listed>, usize)> {
        let mut dir = Dir::read_from(&self.files).map_err(err)?;
        let mut out = Vec::new();
        let mut seen = 0;
        while let Some(entry) = dir.read() {
            let entry = entry.map_err(err)?;
            let raw = entry.file_name();
            if raw == c"." || raw == c".." {
                continue;
            }
            // Count every entry before any name check, so none escapes the cap.
            if seen == max {
                break;
            }
            seen += 1;
            let Ok(name) = raw.to_str() else {
                continue;
            };
            if file_name::check(name).is_err() {
                continue;
            }
            let Ok(st) = statat(&self.files, name, AtFlags::SYMLINK_NOFOLLOW) else {
                continue;
            };
            let size = st.st_size as u64;
            if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile || size > MAX_FILE {
                continue;
            }
            out.push(Listed {
                name: name.to_string(),
                size,
                mtime: (st.st_mtime, st.st_mtime_nsec as i64),
                inode: st.st_ino,
            });
        }
        out.sort_by(|a, b| b.mtime.cmp(&a.mtime).then_with(|| a.name.cmp(&b.name)));
        out.truncate(MAX_OFFERS);
        Ok((out, seen))
    }

    /// Open `name` for reading without following a link or blocking. `Gone`
    /// unless it is a regular file of exactly `size` bytes.
    pub fn open_read(&self, name: &str, size: u64) -> Result<OwnedFd, ReadError> {
        file_name::check(name).map_err(|_| ReadError::Gone)?;
        let fd = match openat(
            &self.files,
            name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(Errno::LOOP | Errno::NOENT | Errno::NXIO) => return Err(ReadError::Gone),
            Err(e) => return Err(ReadError::Io(err(e))),
        };
        let st = fstat(&fd).map_err(|e| ReadError::Io(err(e)))?;
        if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile || st.st_size as u64 != size
        {
            return Err(ReadError::Gone);
        }
        Ok(fd)
    }

    /// Bytes available to an unprivileged writer on the storage filesystem.
    pub fn free_bytes(&self) -> io::Result<u64> {
        let st = fstatvfs(&self.files).map_err(err)?;
        Ok(st.f_bavail.saturating_mul(st.f_frsize))
    }
}

/// Why a commit failed.
#[derive(Debug)]
pub enum CommitError {
    BadName(NameError),
    Exists,
    Io(io::Error),
}

/// At most this many directory entries are read per listing.
#[cfg(unix)]
const MAX_ENTRIES: usize = 4096;
/// At most this many files are offered.
#[cfg(unix)]
const MAX_OFFERS: usize = 64;

/// One file of the listing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listed {
    pub name: String,
    pub size: u64,
    /// Seconds and nanoseconds since the epoch.
    pub mtime: (i64, i64),
    pub inode: u64,
}

/// Why a file cannot be read.
#[derive(Debug)]
pub enum ReadError {
    /// Missing, not a regular file, or its size changed.
    Gone,
    /// Nobody is signed in.
    #[cfg(any(windows, test))]
    Unavailable,
    Io(io::Error),
}

/// A partial older than this, by mtime, is stale whatever its pid (jdvd
/// cancels a stalled upload after 60 s, so a reused pid can't keep one).
#[cfg(unix)]
const STALE_SECS: i64 = 3600;

/// The pid of a `<pid>-<16 hex>-<id>` partial name, or `None` if the name
/// is not of that form.
#[cfg(unix)]
fn parse_partial(name: &str) -> Option<Pid> {
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    let mut it = name.splitn(3, '-');
    let (pid, hex, id) = (it.next()?, it.next()?, it.next()?);
    let hex_ok = hex.len() == 16 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    if !digits(pid) || !hex_ok || !digits(id) {
        return None;
    }
    id.parse::<u64>().ok()?;
    Pid::from_raw(pid.parse().ok()?)
}

/// An open partial file: its name in `.partial` and the write fd.
#[cfg(unix)]
pub struct Partial {
    pub(crate) name: String,
    pub(crate) fd: OwnedFd,
}

/// On a Windows host the storage is the console user's files.
#[cfg(windows)]
pub use crate::win_store::Storage;

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use rustix::fs::symlinkat;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;

    struct Home(PathBuf);
    impl Home {
        fn new(tag: &str) -> Home {
            let p = std::env::temp_dir().join(format!("jdv-storage-{tag}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&p);
            std::fs::create_dir_all(&p).unwrap();
            Home(p)
        }
    }
    impl Drop for Home {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn euid() -> u32 {
        rustix::process::geteuid().as_raw()
    }

    fn mode(p: &Path) -> u32 {
        std::fs::metadata(p).unwrap().permissions().mode() & 0o777
    }

    #[test]
    fn creates_folder_at_0700() {
        let h = Home::new("mk");
        Storage::open(&h.0, euid()).unwrap();
        assert_eq!(mode(&h.0.join("jdv-files")), 0o700);
        assert_eq!(mode(&h.0.join("jdv-files/.partial")), 0o700);
        // Reopening an existing folder is fine.
        Storage::open(&h.0, euid()).unwrap();
    }

    #[test]
    fn symlinked_folder_is_refused() {
        let h = Home::new("ln");
        let other = h.0.join("other");
        std::fs::create_dir(&other).unwrap();
        symlinkat(&other, rustix::fs::CWD, h.0.join("jdv-files")).unwrap();
        assert!(Storage::open(&h.0, euid()).is_err());
        assert_eq!(std::fs::read_dir(&other).unwrap().count(), 0);
        let _ = unlinkat(rustix::fs::CWD, h.0.join("jdv-files"), AtFlags::empty());
    }

    #[test]
    fn group_writable_folder_is_refused() {
        let h = Home::new("gw");
        let d = h.0.join("jdv-files");
        std::fs::create_dir(&d).unwrap();
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o770)).unwrap();
        assert!(Storage::open(&h.0, euid()).is_err());
    }

    #[test]
    fn open_empties_partial_without_following_links() {
        let h = Home::new("clr");
        Storage::open(&h.0, euid()).unwrap();
        let p = h.0.join("jdv-files/.partial");
        let victim = h.0.join("victim");
        std::fs::write(&victim, b"keep").unwrap();
        std::fs::write(p.join("stale-1"), b"x").unwrap();
        symlinkat(&victim, rustix::fs::CWD, p.join("link")).unwrap();
        std::fs::create_dir(p.join("sub")).unwrap();
        Storage::open(&h.0, euid()).unwrap();
        assert_eq!(std::fs::read(&victim).unwrap(), b"keep");
        let left: Vec<_> = std::fs::read_dir(&p)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(left, vec![std::ffi::OsString::from("sub")]);
    }

    #[test]
    fn partials_are_0600_unique_and_discardable() {
        let h = Home::new("part");
        let s = Storage::open(&h.0, euid()).unwrap();
        let a = s.create_partial(7).unwrap();
        let b = s.create_partial(7).unwrap();
        assert_ne!(a.name, b.name);
        let p = h.0.join("jdv-files/.partial");
        assert_eq!(mode(&p.join(&a.name)), 0o600);
        s.discard(a).unwrap();
        s.discard(b).unwrap();
        assert_eq!(std::fs::read_dir(&p).unwrap().count(), 0);
    }

    fn my_pid() -> i32 {
        rustix::process::getpid().as_raw_nonzero().get()
    }

    #[test]
    fn second_open_keeps_a_live_partial() {
        let h = Home::new("two");
        let s1 = Storage::open(&h.0, euid()).unwrap();
        let p = put(&s1, b"first");
        let name = p.name.clone();
        let _s2 = Storage::open(&h.0, euid()).unwrap();
        assert!(h.0.join("jdv-files/.partial").join(&name).exists());
        let got = s1.commit(p, "up.txt").unwrap();
        assert_eq!(
            std::fs::read(h.0.join("jdv-files").join(got)).unwrap(),
            b"first"
        );
    }

    #[test]
    fn open_sweeps_dead_and_foreign_names_and_keeps_own() {
        let h = Home::new("sweep");
        Storage::open(&h.0, euid()).unwrap();
        let mut child = std::process::Command::new("true").spawn().unwrap();
        let dead = child.id();
        child.wait().unwrap();
        let p = h.0.join("jdv-files/.partial");
        let gone = format!("{dead}-0123456789abcdef-1");
        let mine = format!("{}-0123456789abcdef-2", my_pid());
        for n in [gone.as_str(), "9-0", mine.as_str()] {
            std::fs::write(p.join(n), b"x").unwrap();
        }
        Storage::open(&h.0, euid()).unwrap();
        assert!(!p.join(&gone).exists());
        assert!(!p.join("9-0").exists());
        assert!(p.join(&mine).exists());
    }

    #[test]
    fn partial_names_start_with_this_pid_and_differ() {
        let h = Home::new("pid");
        let s = Storage::open(&h.0, euid()).unwrap();
        let a = s.create_partial(5).unwrap();
        let b = s.create_partial(5).unwrap();
        let prefix = format!("{}-", my_pid());
        assert!(a.name.starts_with(&prefix), "{}", a.name);
        assert!(b.name.starts_with(&prefix), "{}", b.name);
        assert!(a.name.ends_with("-5"), "{}", a.name);
        assert_eq!(parse_partial(&a.name), Some(rustix::process::getpid()));
        assert_ne!(a.name, b.name);
    }

    #[test]
    fn own_partial_older_than_an_hour_is_swept() {
        let h = Home::new("old");
        Storage::open(&h.0, euid()).unwrap();
        let path = h.0.join(format!(
            "jdv-files/.partial/{}-0123456789abcdef-3",
            my_pid()
        ));
        let f = std::fs::File::create(&path).unwrap();
        let two_hours = std::time::Duration::from_secs(2 * 3600);
        f.set_modified(std::time::SystemTime::now() - two_hours)
            .unwrap();
        drop(f);
        Storage::open(&h.0, euid()).unwrap();
        assert!(!path.exists());
    }

    #[test]
    fn free_bytes_is_nonzero() {
        let h = Home::new("free");
        let s = Storage::open(&h.0, euid()).unwrap();
        assert!(s.free_bytes().unwrap() > 0);
    }

    fn put(s: &Storage, body: &[u8]) -> Partial {
        let p = s.create_partial(1).unwrap();
        rustix::io::write(&p.fd, body).unwrap();
        p
    }

    fn partial_count(h: &Home) -> usize {
        std::fs::read_dir(h.0.join("jdv-files/.partial"))
            .unwrap()
            .count()
    }

    #[test]
    fn commit_beside_existing_name_is_suffixed() {
        let h = Home::new("c1");
        let s = Storage::open(&h.0, euid()).unwrap();
        std::fs::write(h.0.join("jdv-files/a.txt"), b"old").unwrap();
        let got = s.commit(put(&s, b"new"), "a.txt").unwrap();
        assert_eq!(got, "a (1).txt");
        assert_eq!(std::fs::read(h.0.join("jdv-files/a.txt")).unwrap(), b"old");
        assert_eq!(
            std::fs::read(h.0.join("jdv-files/a (1).txt")).unwrap(),
            b"new"
        );
        assert_eq!(partial_count(&h), 0);
    }

    #[test]
    fn link_path_stores_and_refuses_existing() {
        let h = Home::new("c2");
        let s = Storage::open(&h.0, euid()).unwrap();
        let p = put(&s, b"new");
        s.link_into(&p, "b.txt").unwrap();
        assert_eq!(std::fs::read(h.0.join("jdv-files/b.txt")).unwrap(), b"new");
        assert_eq!(partial_count(&h), 0);
        std::fs::write(h.0.join("jdv-files/c.txt"), b"old").unwrap();
        let q = put(&s, b"x");
        assert_eq!(s.link_into(&q, "c.txt"), Err(Errno::EXIST));
        assert_eq!(std::fs::read(h.0.join("jdv-files/c.txt")).unwrap(), b"old");
        assert_eq!(partial_count(&h), 1);
    }

    #[test]
    fn commit_stores_the_fd_not_what_the_name_holds() {
        let h = Home::new("swap");
        let s = Storage::open(&h.0, euid()).unwrap();
        let p = put(&s, b"mine");
        let at = h.0.join("jdv-files/.partial").join(&p.name);
        std::fs::rename(&at, h.0.join("aside")).unwrap();
        std::fs::write(&at, b"other").unwrap();
        let got = s.commit(p, "d.txt").unwrap();
        assert_eq!(
            std::fs::read(h.0.join("jdv-files").join(got)).unwrap(),
            b"mine"
        );
        assert_eq!(std::fs::read(&at).unwrap(), b"other");
        assert_eq!(partial_count(&h), 1);
    }

    #[test]
    fn plain_commit_leaves_partial_empty() {
        let h = Home::new("plain");
        let s = Storage::open(&h.0, euid()).unwrap();
        let got = s.commit(put(&s, b"x"), "e.txt").unwrap();
        assert_eq!(got, "e.txt");
        assert_eq!(partial_count(&h), 0);
    }

    #[test]
    fn ninety_nine_taken_suffixes_give_exists_and_no_partial_is_left() {
        let h = Home::new("c3");
        let s = Storage::open(&h.0, euid()).unwrap();
        let d = h.0.join("jdv-files");
        std::fs::write(d.join("a.txt"), b"0").unwrap();
        for n in 1..=99 {
            std::fs::write(d.join(format!("a ({n}).txt")), b"0").unwrap();
        }
        let r = s.commit(put(&s, b"new"), "a.txt");
        assert!(matches!(r, Err(CommitError::Exists)));
        assert!(!d.join("a (100).txt").exists());
        // A failed commit must not leave the partial behind.
        assert_eq!(partial_count(&h), 0);
    }

    #[test]
    fn bad_name_is_refused_before_rename_and_discards_the_partial() {
        let h = Home::new("c4");
        let s = Storage::open(&h.0, euid()).unwrap();
        let r = s.commit(put(&s, b"new"), "../x");
        assert!(matches!(r, Err(CommitError::BadName(_))));
        let n = std::fs::read_dir(h.0.join("jdv-files")).unwrap().count();
        assert_eq!(n, 1); // only .partial
        assert_eq!(partial_count(&h), 0);
    }

    fn mkfile(h: &Home, name: &str, body: &[u8]) {
        std::fs::write(h.0.join("jdv-files").join(name), body).unwrap();
    }

    fn names(v: &[Listed]) -> Vec<&str> {
        v.iter().map(|l| l.name.as_str()).collect()
    }

    fn mkfifo(path: PathBuf) {
        rustix::fs::mknodat(
            rustix::fs::CWD,
            path,
            FileType::Fifo,
            Mode::from_raw_mode(0o600),
            0,
        )
        .unwrap();
    }

    #[test]
    fn scan_cap_counts_non_utf8_names() {
        // A non-UTF-8 name must be counted, not skipped.
        use std::os::unix::ffi::OsStrExt;
        let h = Home::new("cap");
        let s = Storage::open(&h.0, euid()).unwrap();
        for i in 0..10u8 {
            let raw = [0xff, b'a' + i];
            let n = std::ffi::OsStr::from_bytes(&raw);
            std::fs::write(h.0.join("jdv-files").join(n), b"x").unwrap();
        }
        let (listed, seen) = s.scan(4).unwrap();
        assert!(listed.is_empty());
        assert_eq!(seen, 4);
    }

    #[test]
    fn list_skips_links_fifos_dirs_bad_names_and_over_cap() {
        let h = Home::new("ls");
        let s = Storage::open(&h.0, euid()).unwrap();
        let d = h.0.join("jdv-files");
        mkfile(&h, "ok.txt", b"abc");
        symlinkat("ok.txt", rustix::fs::CWD, d.join("link")).unwrap();
        mkfifo(d.join("fifo"));
        std::fs::create_dir(d.join("sub")).unwrap();
        mkfile(&h, ".hidden", b"x");
        let big = std::fs::File::create(d.join("big")).unwrap();
        big.set_len(MAX_FILE + 1).unwrap();
        let l = s.list().unwrap();
        assert_eq!(names(&l), vec!["ok.txt"]);
        assert_eq!(l[0].size, 3);
    }

    #[test]
    fn list_keeps_newest_64_of_70_in_order() {
        let h = Home::new("l70");
        let s = Storage::open(&h.0, euid()).unwrap();
        let d = h.0.join("jdv-files");
        let base = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_000_000);
        for i in 0..70u64 {
            let f = std::fs::File::create(d.join(format!("f{i:02}"))).unwrap();
            f.set_modified(base + std::time::Duration::from_secs(i))
                .unwrap();
        }
        let l = s.list().unwrap();
        let want: Vec<String> = (6..70).rev().map(|i| format!("f{i:02}")).collect();
        let want: Vec<&str> = want.iter().map(String::as_str).collect();
        assert_eq!(names(&l), want);
    }

    #[test]
    fn open_read_reads_a_regular_file_and_refuses_the_rest() {
        let h = Home::new("rd");
        let s = Storage::open(&h.0, euid()).unwrap();
        let d = h.0.join("jdv-files");
        mkfile(&h, "a.txt", b"hello");
        let fd = s.open_read("a.txt", 5).unwrap();
        let mut buf = [0u8; 8];
        assert_eq!(rustix::io::read(&fd, &mut buf).unwrap(), 5);
        assert_eq!(&buf[..5], b"hello");
        assert!(matches!(s.open_read("a.txt", 4), Err(ReadError::Gone)));
        symlinkat("a.txt", rustix::fs::CWD, d.join("link")).unwrap();
        assert!(matches!(s.open_read("link", 5), Err(ReadError::Gone)));
        mkfifo(d.join("fifo"));
        assert!(matches!(s.open_read("fifo", 0), Err(ReadError::Gone)));
        std::fs::create_dir(d.join("sub")).unwrap();
        assert!(matches!(s.open_read("sub", 0), Err(ReadError::Gone)));
    }

    #[test]
    fn root_is_refused() {
        let h = Home::new("root");
        assert!(Storage::open(&h.0, 0).is_err());
        assert!(!h.0.join("jdv-files").exists());
    }
}
