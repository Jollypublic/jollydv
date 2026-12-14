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
    jdv_proto::file::MAX_FILE_BYTES,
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
            if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile || size > MAX_FILE_BYTES
            {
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
pub use crate::windows::file_store::Storage;

#[cfg(all(test, unix))]
mod tests;
