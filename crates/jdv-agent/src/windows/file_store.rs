//! The file store on a Windows host: every file call as the signed-in console user.
//!
//! [`WinStore`] is the agent's `FileStore`, its download list and its download reader, over
//! jdv-platform-win's steps. The file bridge's opener makes it on the bridge's thread and it holds
//! the only `UserFs`, so no other thread of the agent impersonates. Every transfer shares one
//! `Session`: an upload's [`Part`], the open download and a listing each hold it, and
//! impersonation ends when the last holder goes, after its handles. Before each step the store
//! asks whether the console session is still this agent's own: once it is not, the user has
//! signed out, and nothing more of theirs is read or written. The store keeps the download's
//! file itself, not its [`Reader`], so that it can close it at that moment.

use std::cell::{Cell, RefCell};
use std::io::{self, ErrorKind, Read};
use std::rc::{Rc, Weak};

use jdv_platform_win::user_file_plan::{self as plan, Session, StoreError, Upload, UserFs};
use jdv_proto::file::MAX_FILE_BYTES;
use jdv_proto::file_name;

use crate::file_upload::FileStore;
use crate::linux::file_store::{CommitError, Listed, ReadError};

/// The Windows agent's storage: the files of the user on the console.
#[cfg(windows)]
pub type Storage =
    WinStore<jdv_platform_win::user_file_fs::Win32UserFs<jdv_platform_win::user_file::Console>>;

#[cfg(windows)]
impl Storage {
    /// The store for as long as the console session is the one this process runs in.
    pub fn console() -> Self {
        Self::console_in(None)
    }

    /// As [`Self::console`], with `jdv-files` under `base` in place of the user's profile: the
    /// selftest's scratch folders, which it makes as the user.
    pub fn console_in(base: Option<std::path::PathBuf>) -> Self {
        use jdv_platform_win::console_query::{ConsoleQuery, Win32Console};
        let own = Win32Console.session_of(std::process::id()).ok();
        let here = move || own.is_some() && Win32Console.current() == own;
        let source = jdv_platform_win::user_file::Console;
        let fs = jdv_platform_win::user_file_fs::Win32UserFs { source, base };
        Self::new(fs, Box::new(here))
    }
}

pub struct WinStore<F: UserFs>(Rc<Inner<F>>);

struct Inner<F: UserFs> {
    fs: RefCell<F>,
    /// Whether the console session is still this agent's own. Unlike the token call, which
    /// needs LocalSystem, it can be asked while the thread impersonates.
    here: Box<dyn Fn() -> bool>,
    /// The session every live transfer shares.
    live: RefCell<Weak<Session<F>>>,
    /// The open download, and how many have been opened.
    download: RefCell<Option<Open<F>>>,
    opened: Cell<u64>,
}

/// A download's number and its file.
type Open<F> = (u64, Held<<F as UserFs>::Handle, F>);

/// The open download, by its number.
pub struct Reader<F: UserFs>(u64, Rc<Inner<F>>);

/// Something open, with the session it was opened in. Declared first, it is closed first, so
/// under impersonation.
struct Held<T, F: UserFs>(T, Rc<Session<F>>);

/// An upload in flight, and whether a write to it has failed.
pub struct Part<F: UserFs>(RefCell<Held<Upload<F>, F>>, Cell<bool>);

/// Nobody signed in: the store's own error, which `is_unavailable` claims.
fn signed_out() -> io::Error {
    io::Error::new(
        ErrorKind::NotConnected,
        "nobody is signed in on the console",
    )
}

/// A store error as the agent's: a failed call keeps its Windows code.
fn io_error(e: StoreError) -> io::Error {
    match e {
        StoreError::Unavailable => signed_out(),
        StoreError::Failed(_, code) => io::Error::from_raw_os_error(code.cast_signed()),
        e => io::Error::other(format!("{e:?}")),
    }
}

/// Whether `e` is [`io_error`]'s for a reparse point refused, which the client gets as
/// `io`; the selftest tells it from any other failure.
pub fn refused(e: &io::Error) -> bool {
    e.kind() == ErrorKind::Other && e.to_string() == format!("{:?}", StoreError::Refused)
}

impl<F: UserFs> Inner<F> {
    /// Whether the console has moved away from this agent's session. If so the open download
    /// is closed at once: a file opened for one user is never read after they sign out (#1806).
    fn signed_out(&self) -> bool {
        let off = !(self.here)();
        if off {
            self.download.take();
        }
        off
    }

    /// The session to work in: the live one, or a new one, whose token call finds nobody signed
    /// in. With the console moved away from this agent the answer is `Unavailable`.
    fn session(&self) -> Result<Rc<Session<F>>, StoreError> {
        if self.signed_out() {
            return Err(StoreError::Unavailable);
        }
        if let Some(live) = self.live.borrow().upgrade() {
            return Ok(live);
        }
        let session = Rc::new(plan::open(&mut *self.fs.borrow_mut())?);
        self.live.replace(Rc::downgrade(&session));
        Ok(session)
    }
}

impl<F: UserFs> WinStore<F> {
    pub fn new(fs: F, here: Box<dyn Fn() -> bool>) -> Self {
        let (fs, live, download) = (RefCell::new(fs), RefCell::default(), RefCell::default());
        let opened = Cell::new(0);
        Self(Rc::new(Inner {
            fs,
            here,
            live,
            download,
            opened,
        }))
    }

    /// A second handle on the same store, for the `DownloadSender`.
    pub fn try_clone(&self) -> io::Result<Self> {
        Ok(Self(self.0.clone()))
    }

    /// The download list: the folder's regular files, each with the size `stat` reads,
    /// since a directory record's size can lag (#1803). A listing holds no file open for reading.
    /// With nobody signed in it is empty, so the offers are withdrawn.
    pub fn list(&self) -> io::Result<Vec<Listed>> {
        let session = match self.0.session() {
            Ok(session) => session,
            Err(StoreError::Unavailable) => return Ok(Vec::new()),
            Err(e) => return Err(io_error(e)),
        };
        let (g, folder, mut fs) = (session.guard(), session.folder(), self.0.fs.borrow_mut());
        let mut listed = Vec::new();
        for e in plan::list(&mut *fs, g, folder).map_err(io_error)? {
            let stat = fs.stat(g, folder, &e.name).ok();
            if let Some(size) = stat
                .filter(|s| s.regular && s.size <= MAX_FILE_BYTES)
                .map(|s| s.size)
            {
                let (name, mtime, inode) = (e.name, (e.written, 0), e.id);
                listed.push(Listed {
                    name,
                    size,
                    mtime,
                    inode,
                });
            }
        }
        Ok(listed)
    }

    /// Opens `name` for a download, through the session's guard and the reparse-point rule an
    /// upload has. It replaces the open download, if there is one.
    pub fn open_read(&self, name: &str, size: u64) -> Result<Reader<F>, ReadError> {
        let inner = &self.0;
        let session = inner.session().map_err(|e| match e {
            StoreError::Unavailable => ReadError::Unavailable,
            e => ReadError::Io(io_error(e)),
        })?;
        let (g, folder) = (session.guard(), session.folder());
        let opened = plan::open_read(&mut *inner.fs.borrow_mut(), g, folder, name, size);
        let file = opened.map_err(|e| match e {
            plan::ReadError::Gone => ReadError::Gone,
            e => ReadError::Io(io::Error::other(format!("{e:?}"))),
        })?;
        inner.opened.set(inner.opened.get() + 1);
        inner
            .download
            .replace(Some((inner.opened.get(), Held(file, session))));
        Ok(Reader(inner.opened.get(), inner.clone()))
    }
}

impl<F: UserFs> Read for Reader<F> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let inner = &self.1;
        inner.signed_out();
        let mut open = inner.download.borrow_mut();
        let Some((_, Held(file, session))) = open.as_mut().filter(|(n, _)| *n == self.0) else {
            return Err(signed_out());
        };
        let read = inner.fs.borrow_mut().read(session.guard(), file, buf);
        read.map_err(|code| io::Error::from_raw_os_error(code.cast_signed()))
    }
}

impl<F: UserFs> Drop for Reader<F> {
    fn drop(&mut self) {
        let mut open = self.1.download.borrow_mut();
        if open.as_ref().is_some_and(|(n, _)| *n == self.0) {
            open.take();
        }
    }
}

impl<F: UserFs> FileStore for WinStore<F> {
    type Part = Part<F>;

    fn create_partial(&self, _: u64) -> io::Result<Part<F>> {
        let session = self.0.session().map_err(io_error)?;
        let up = session.begin(&mut *self.0.fs.borrow_mut());
        Ok(Part(
            RefCell::new(Held(up.map_err(io_error)?, session)),
            Cell::new(false),
        ))
    }

    /// After a sign-out nothing more is written: the write fails and the caller discards the part.
    fn write(&self, part: &Part<F>, data: &[u8]) -> io::Result<()> {
        let mut held = part.0.borrow_mut();
        let Held(up, session) = &mut *held;
        let written = match self.0.signed_out() {
            false => session.write(&mut *self.0.fs.borrow_mut(), up, data),
            true => Err(StoreError::Unavailable),
        };
        part.1.set(part.1.get() || written.is_err());
        written.map_err(io_error)
    }

    fn discard(&self, part: Part<F>) -> io::Result<()> {
        let Held(up, session) = part.0.into_inner();
        let removed = session.abandon(&mut *self.0.fs.borrow_mut(), up);
        removed.map_err(io_error)
    }

    /// The bytes free to the user on the folder's volume, read under the session's guard
    /// so the shared reserve check holds here too. With nobody signed in it is `signed_out`, so
    /// `unavailable`; any other failure keeps its code, and the shared check answers `no_space`.
    fn free_bytes(&self) -> io::Result<u64> {
        let session = self.0.session().map_err(io_error)?;
        let free = self
            .0
            .fs
            .borrow_mut()
            .free_bytes(session.guard(), session.folder());
        free.map_err(|code| io::Error::from_raw_os_error(code.cast_signed()))
    }

    fn is_unavailable(&self, e: &io::Error) -> bool {
        e.kind() == ErrorKind::NotConnected && e.raw_os_error().is_none()
    }

    /// `ERROR_DISK_FULL` (112) and `ERROR_HANDLE_DISK_FULL` (39): `no_space`.
    fn is_full(&self, e: &io::Error) -> bool {
        matches!(e.raw_os_error(), Some(112 | 39))
    }

    fn on_console(&self) -> bool {
        !self.0.signed_out()
    }

    /// An upload whose write failed, or whose user has signed out, is never committed: its
    /// partial is removed.
    fn commit(&self, part: Part<F>, name: &str) -> Result<String, CommitError> {
        if part.1.get() || self.0.signed_out() {
            let _ = self.discard(part);
            let abandoned = io::Error::other("the upload was abandoned");
            return Err(CommitError::Io(abandoned));
        }
        let Held(up, session) = part.0.into_inner();
        let stored = session.commit(&mut *self.0.fs.borrow_mut(), up, name);
        stored
            .map(|s| s.name)
            .map_err(|e| match (e, file_name::check(name)) {
                (StoreError::Exists, _) => CommitError::Exists,
                (StoreError::BadName, Err(rule)) => CommitError::BadName(rule),
                (e, _) => CommitError::Io(io_error(e)),
            })
    }
}

#[cfg(test)]
mod tests;
