//! The file store on a Windows host: every file call as the signed-in console user.
//!
//! [`WinStore`] is the agent's `Store`, its download list and its download reader, over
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

use jdv_platform_win::userfile_plan::{self as plan, Session, StoreError, Upload, UserFs};
use jdv_proto::file::MAX_FILE;
use jdv_proto::file_name;

use crate::files::Store;
use crate::storage::{CommitError, Listed, ReadError};

/// The Windows agent's storage: the files of the user on the console.
#[cfg(windows)]
pub type Storage =
    WinStore<jdv_platform_win::userfile_fs::Win32<jdv_platform_win::userfile::Console>>;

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
        let source = jdv_platform_win::userfile::Console;
        let fs = jdv_platform_win::userfile_fs::Win32 { source, base };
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

    /// A second handle on the same store, for the `Outbox`.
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
                .filter(|s| s.regular && s.size <= MAX_FILE)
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

impl<F: UserFs> Store for WinStore<F> {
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
mod tests {
    use jdv_platform_win::userfile_plan::{Entry, Fake, FakeGuard, Renamed, Stat};
    use jdv_proto::control::Control;
    use jdv_proto::file::{self, FileCancel, FileOffer};
    use jdv_proto::local::{self, Dir};

    use super::*;
    use crate::files::{FILE_ACCEPT, FILE_CANCEL, FILE_OFFER, Inbox};
    use crate::io::Message;

    type H = <Fake as UserFs>::Handle;

    /// The platform's fake, with handles that panic when closed after the revert, and
    /// by how much each file has grown since its directory record was written (#1803).
    struct Pinned(Fake, Rc<Cell<bool>>, u64);
    struct Guard(FakeGuard, Rc<Cell<bool>>);
    struct Handle(H, Rc<Cell<bool>>);

    impl Drop for Guard {
        fn drop(&mut self) {
            self.1.set(false);
        }
    }

    impl Drop for Handle {
        fn drop(&mut self) {
            let live = self.1.get() || std::thread::panicking();
            assert!(live, "{} closed after the revert", self.0);
        }
    }

    impl Pinned {
        fn held(&self, h: H) -> Handle {
            Handle(h, self.1.clone())
        }
    }

    impl UserFs for Pinned {
        type Token = ();
        type Guard = Guard;
        type Handle = Handle;

        fn token(&mut self) -> Result<(), u32> {
            self.0.token()
        }
        fn impersonate(&mut self, token: &()) -> Result<Guard, u32> {
            let g = self.0.impersonate(token)?;
            self.1.set(true);
            Ok(Guard(g, self.1.clone()))
        }
        fn open_folder(&mut self, g: &Guard) -> Result<Handle, u32> {
            self.0.open_folder(&g.0).map(|h| self.held(h))
        }
        fn open_partial(&mut self, g: &Guard, dir: &Handle) -> Result<Handle, u32> {
            self.0.open_partial(&g.0, &dir.0).map(|h| self.held(h))
        }
        fn is_reparse_point(&mut self, g: &Guard, h: &Handle) -> Result<bool, u32> {
            self.0.is_reparse_point(&g.0, &h.0)
        }
        fn create_new(&mut self, g: &Guard, partial: &Handle) -> Result<Handle, u32> {
            self.0.create_new(&g.0, &partial.0).map(|h| self.held(h))
        }
        fn write(&mut self, g: &Guard, file: &mut Handle, bytes: &[u8]) -> Result<(), u32> {
            self.0.write(&g.0, &mut file.0, bytes)
        }
        fn flush(&mut self, g: &Guard, file: &mut Handle) -> Result<(), u32> {
            self.0.flush(&g.0, &mut file.0)
        }
        fn rename_no_replace(&mut self, g: &Guard, dir: &Handle, f: &Handle, to: &str) -> Renamed {
            self.0.rename_no_replace(&g.0, &dir.0, &f.0, to)
        }
        fn remove(&mut self, g: &Guard, file: Handle) -> Result<(), u32> {
            self.0.remove(&g.0, file.0)
        }
        fn free_bytes(&mut self, g: &Guard, dir: &Handle) -> Result<u64, u32> {
            self.0.free_bytes(&g.0, &dir.0)
        }
        fn list(&mut self, g: &Guard, dir: &Handle, max: usize) -> Result<Vec<Entry>, u32> {
            self.0.list(&g.0, &dir.0, max)
        }
        fn open_read(&mut self, g: &Guard, dir: &Handle, name: &str) -> Result<Handle, u32> {
            self.0.open_read(&g.0, &dir.0, name).map(|h| self.held(h))
        }
        fn size(&mut self, g: &Guard, file: &Handle) -> Result<u64, u32> {
            self.0.size(&g.0, &file.0).map(|size| size + self.2)
        }
        fn stat(&mut self, g: &Guard, dir: &Handle, name: &str) -> Result<Stat, u32> {
            let stat = self.0.stat(&g.0, &dir.0, name)?;
            Ok(Stat {
                size: stat.size + self.2,
                ..stat
            })
        }
        fn read(&mut self, g: &Guard, f: &mut Handle, buf: &mut [u8]) -> Result<usize, u32> {
            self.0.read(&g.0, &mut f.0, buf)
        }
    }

    /// A gibibyte: the reserve an upload leaves free.
    const GIB: u64 = 1 << 30;

    /// A store whose folder holds `a.txt` of 3 bytes on a roomy volume, after `set`, and the
    /// switch that moves the console away from this agent's session, as a sign-out does.
    fn with(set: impl FnOnce(&mut Fake)) -> (WinStore<Pinned>, Rc<Cell<bool>>) {
        let (mut fake, here) = (Fake::default(), Rc::new(Cell::new(true)));
        fake.free = u64::MAX / 2;
        let (name, size, attributes) = ("a.txt".into(), 3, 0x20);
        let entry = Entry {
            name,
            size,
            attributes,
            ..Entry::default()
        };
        fake.entries.push(entry);
        set(&mut fake);
        let (fs, flag) = (Pinned(fake, Rc::default(), 0), here.clone());
        (WinStore::new(fs, Box::new(move || flag.get())), here)
    }

    /// How many of the fake's calls start with each of `calls`.
    fn count<const N: usize>(s: &WinStore<Pinned>, calls: [&str; N]) -> [usize; N] {
        let fs = s.0.fs.borrow();
        calls.map(|call| fs.0.calls.iter().filter(|c| c.starts_with(call)).count())
    }

    fn live(s: &WinStore<Pinned>) -> bool {
        s.0.fs.borrow().0.impersonating()
    }

    /// An `Inbox` over `s` that has just been offered upload 1, `a.txt` of 5 bytes.
    fn offered(s: &WinStore<Pinned>) -> Inbox<WinStore<Pinned>> {
        let mut inbox = Inbox::new(Some(s.try_clone().expect("a second handle")));
        let (id, name, size) = (1, "a.txt".into(), 5);
        deliver(
            &mut inbox,
            FILE_OFFER,
            FileOffer { id, name, size }.encode(),
        );
        inbox
    }

    fn deliver(inbox: &mut Inbox<WinStore<Pinned>>, id: u16, body: Vec<u8>) {
        let types = local::table(Dir::JdvdToAgent);
        let ty = types.iter().find(|t| t.id == id).expect("the type");
        inbox.on_jdvd(&Message { ty, body });
    }

    /// The reason of the cancel `inbox` sends next.
    fn cancelled(inbox: &mut Inbox<WinStore<Pinned>>) -> String {
        let (ty, body) = inbox.next_out().expect("an answer");
        assert_eq!(ty, FILE_CANCEL);
        FileCancel::decode(&body).expect("a cancel").reason
    }

    #[test]
    fn free_bytes_with_nobody_signed_in_is_unavailable() {
        let (s, _) = with(|f| f.fails = vec![("token", 1008)]);
        assert_eq!(cancelled(&mut offered(&s)), file::UNAVAILABLE);
        assert_eq!(s.0.fs.borrow().0.calls, ["token"], "nothing is read");
        // The console moved away: no call at all.
        let (s, here) = with(|_| ());
        here.set(false);
        let refused = s.free_bytes().expect_err("nobody signed in");
        assert!(s.is_unavailable(&refused));
        assert_eq!(cancelled(&mut offered(&s)), file::UNAVAILABLE);
        assert_eq!(count(&s, [""]), [0]);
    }

    #[test]
    fn an_upload_leaving_under_1_gib_free_is_space_floor() {
        let (s, _) = with(|f| f.free = 5 + GIB - 1);
        assert_eq!(cancelled(&mut offered(&s)), file::SPACE_FLOOR);
        assert_eq!((count(&s, ["create_new"]), live(&s)), ([0], false));
    }

    #[test]
    fn an_unreadable_free_space_is_no_space() {
        let (s, _) = with(|f| f.fails = vec![("free_bytes", 21)]);
        let failed = s.free_bytes().expect_err("a failed read");
        assert!(failed.raw_os_error() == Some(21) && !s.is_unavailable(&failed));
        assert_eq!(cancelled(&mut offered(&s)), file::NO_SPACE);
        assert_eq!((count(&s, ["create_new"]), live(&s)), ([0], false));
    }

    #[test]
    fn a_disk_full_write_is_no_space() {
        for code in [112, 39] {
            let (s, _) = with(|f| f.fails = vec![("write", code)]);
            let mut inbox = offered(&s);
            assert_eq!(inbox.next_out().map(|m| m.0), Some(FILE_ACCEPT));
            let (id, offset, data) = (1, 0, jdv_proto::control::Bstr(b"hello".to_vec()));
            let chunk = file::FileChunk { id, offset, data };
            deliver(&mut inbox, crate::files::FILE_CHUNK, chunk.encode());
            assert_eq!(cancelled(&mut inbox), file::NO_SPACE, "code {code}");
            assert_eq!((count(&s, ["remove"]), live(&s)), ([1], false));
        }
        let other = io::Error::from_raw_os_error(5);
        assert!(!with(|_| ()).0.is_full(&other), "access denied is not full");
    }

    #[test]
    fn free_bytes_is_read_under_the_guard() {
        // The fake panics on a call under a guard not its own live one.
        let (s, _) = with(|f| f.free = 7 << 30);
        assert_eq!(s.free_bytes().expect("the free bytes"), 7 << 30);
        let last = s.0.fs.borrow().0.calls.last().cloned();
        assert_eq!(last.as_deref(), Some("free_bytes"));
        assert!(!live(&s), "the read ends its own session");
        // With an upload live, the read shares its session.
        let part = s.create_partial(1).expect("a partial");
        s.free_bytes().expect("the free bytes");
        assert_eq!(count(&s, ["token", "free_bytes"]), [2, 2]);
        assert!(live(&s));
        drop(part);
        assert!(!live(&s));
    }

    #[test]
    fn an_upload_that_fits_is_accepted() {
        let (s, _) = with(|f| f.free = 5 + GIB);
        assert_eq!(offered(&s).next_out().map(|m| m.0), Some(FILE_ACCEPT));
        let fs = s.0.fs.borrow();
        let at = |call: &str| fs.0.calls.iter().position(|c| c == call).expect(call);
        assert!(at("free_bytes") < at("create_new"), "{:?}", fs.0.calls);
    }

    #[test]
    fn a_stalled_upload_ends_at_the_tick_after_a_sign_out() {
        let (s, here) = with(|_| ());
        let mut inbox = offered(&s);
        assert_eq!(inbox.next_out().map(|m| m.0), Some(FILE_ACCEPT));
        inbox.tick();
        assert!(
            live(&s) && inbox.next_out().is_none(),
            "on the console it goes on"
        );
        // No chunk comes. The tick finds the sign-out: the partial goes and impersonation ends.
        here.set(false);
        inbox.tick();
        let (ty, body) = inbox.next_out().expect("a cancel");
        let reason = FileCancel::decode(&body).expect("a cancel").reason;
        assert_eq!((ty, &reason[..]), (FILE_CANCEL, file::IO));
        assert_eq!((count(&s, ["remove"]), live(&s)), ([1], false));
    }

    #[test]
    fn an_upload_with_nobody_signed_in_is_unavailable() {
        let (s, _) = with(|f| f.fails = vec![("token", 1008)]);
        let mut inbox = offered(&s);
        let (ty, body) = inbox.next_out().expect("an answer");
        let reason = FileCancel::decode(&body).expect("a cancel").reason;
        assert_eq!((ty, &reason[..]), (FILE_CANCEL, file::UNAVAILABLE));
        assert_eq!(s.0.fs.borrow().0.calls, ["token"], "nothing is written");
    }

    #[test]
    fn a_taken_name_is_stored_as_stem_1() {
        let (s, _) = with(|f| f.taken = vec!["REPORT.TXT".into()]);
        let part = s.create_partial(1).expect("a partial");
        s.write(&part, b"abc").expect("a write");
        let stored = s.commit(part, "Report.txt").expect("a commit");
        assert_eq!((&stored[..], live(&s)), ("Report (1).txt", false));
    }

    #[test]
    fn the_guard_is_dropped_when_the_transfer_ends() {
        let (s, here) = with(|_| ());
        let part = s.create_partial(1).expect("a partial");
        assert!(
            live(&s) && s.commit(part, "a.txt").is_ok() && !live(&s),
            "a commit"
        );
        let part = s.create_partial(3).expect("a partial");
        assert!(
            live(&s) && s.discard(part).is_ok() && !live(&s),
            "a discard"
        );
        // Two uploads share one impersonation, which ends with the second of them.
        let (first, second) = (s.create_partial(5), s.create_partial(7));
        assert_eq!(
            count(&s, ["token", "impersonate", "open_folder"]),
            [3, 3, 3]
        );
        drop(first);
        assert!(live(&s), "one upload is still live");
        drop(second);
        assert!(!live(&s));
        // A download: live while its reader is, and ended at once by a sign-out, which the next
        // listing or read finds. Its file is closed and never read again (#1806).
        s.0.fs.borrow_mut().0.content = b"abcdef".to_vec();
        let (mut reader, mut buf) = (s.open_read("a.txt", 3).expect("a download"), [0; 2]);
        assert_eq!((reader.read(&mut buf).ok(), live(&s)), (Some(2), true));
        drop(reader);
        assert!(!live(&s), "a download's end");
        for by_listing in [true, false] {
            here.set(true);
            let mut reader = s.open_read("a.txt", 3).expect("a download");
            here.set(false);
            let reads = count(&s, ["read"]);
            assert!(!by_listing || s.list().expect("a listing").is_empty());
            assert!(reader.read(&mut buf).is_err(), "by a listing: {by_listing}");
            assert_eq!((count(&s, ["read"]), live(&s)), (reads, false));
        }
    }

    #[test]
    fn a_download_with_nobody_signed_in_is_unavailable() {
        let (s, _) = with(|f| f.fails = vec![("token", 1008)]);
        assert!(matches!(
            s.open_read("a.txt", 3),
            Err(ReadError::Unavailable)
        ));
        // An accept that races a sign-out: the file was listed, then the console moved away.
        let (s, here) = with(|_| ());
        assert_eq!(s.list().expect("a listing").len(), 1);
        here.set(false);
        assert!(matches!(
            s.open_read("a.txt", 3),
            Err(ReadError::Unavailable)
        ));
        assert!(!live(&s));
    }

    #[test]
    fn a_listing_with_nobody_signed_in_is_empty() {
        let (s, _) = with(|f| f.fails = vec![("token", 1008)]);
        assert_eq!(s.list().expect("a listing"), []);
        let (s, here) = with(|_| ());
        here.set(false);
        assert_eq!(s.list().expect("a listing"), []);
        assert_eq!(count(&s, [""]), [0], "off the console, no call is made");
    }

    #[test]
    fn a_reparse_point_is_refused_for_a_download_too() {
        // Its record does not show it; the opened handle does. It is neither offered nor read.
        let (s, _) = with(|f| {
            f.reparse = vec!["download"];
            f.entries[0].attributes |= 0x400;
        });
        assert_eq!(s.list().expect("a listing"), []);
        assert!(matches!(s.open_read("a.txt", 3), Err(ReadError::Io(_))));
        assert_eq!((count(&s, ["read"]), live(&s)), ([0], false));
    }

    #[test]
    fn a_refusal_is_told_from_another_failure() {
        // The selftest's `files` passes on this refusal only.
        let (s, _) = with(|f| f.reparse = vec!["folder"]);
        let refusal = s.create_partial(1).map(drop).expect_err("a refusal");
        let (s, _) = with(|f| f.fails = vec![("open_folder", 5)]);
        let failure = s.create_partial(1).map(drop).expect_err("a failure");
        assert_eq!((refused(&refusal), refused(&failure)), (true, false));
    }

    #[test]
    fn an_upload_and_a_download_share_one_impersonation() {
        let (s, _) = with(|_| ());
        let part = s.create_partial(1).expect("a partial");
        let reader = s.open_read("a.txt", 3).expect("a download");
        assert_eq!(s.list().expect("a listing").len(), 1);
        assert_eq!(
            count(&s, ["token", "impersonate", "open_folder"]),
            [1, 1, 1]
        );
        drop(reader);
        assert!(live(&s), "the upload is still live");
        s.discard(part).expect("the partial removed");
        assert!(!live(&s));
    }

    #[test]
    fn an_offer_s_size_is_the_opened_file_s() {
        let (s, _) = with(|_| ());
        s.0.fs.borrow_mut().2 = 4;
        let listed = s.list().expect("a listing");
        assert_eq!((&listed[0].name[..], listed[0].size), ("a.txt", 7));
        assert!(
            s.open_read("a.txt", 7).is_ok(),
            "the download opens at the offered size"
        );
        assert!(matches!(s.open_read("a.txt", 3), Err(ReadError::Gone)));
    }

    #[test]
    fn the_listing_opens_no_file_to_read() {
        let (s, _) = with(|f| {
            for name in ["b.txt", "c.txt"] {
                let entry = Entry {
                    name: name.into(),
                    size: 3,
                    attributes: 0x20,
                    ..Entry::default()
                };
                f.entries.push(entry);
            }
        });
        assert_eq!(s.list().expect("a listing").len(), 3);
        assert_eq!(count(&s, ["stat", "open_read"]), [3, 0]);
    }

    #[test]
    fn a_name_whose_stat_fails_or_is_not_regular_is_not_listed() {
        let (s, _) = with(|f| {
            f.fails = vec![("stat a.txt", 5)];
            let link = Entry {
                name: "link".into(),
                size: 3,
                attributes: 0x400,
                ..Entry::default()
            };
            f.entries.push(link);
        });
        assert_eq!(s.list().expect("a listing"), []);
    }

    /// A hosted runner is not SYSTEM on its own console: the console's store offers it nothing.
    #[cfg(windows)]
    #[test]
    fn the_console_store_offers_nothing_to_a_process_that_is_not_system() {
        assert_eq!(Storage::console().list().expect("a listing"), []);
    }

    #[test]
    fn a_refused_name_at_commit_is_bad_name() {
        let (s, _) = with(|_| ());
        let part = s.create_partial(1).expect("a partial");
        let refused = s.commit(part, "..\\a.txt");
        assert!(
            matches!(refused, Err(CommitError::BadName(_))),
            "{refused:?}"
        );
        assert_eq!((count(&s, ["rename", "remove"]), live(&s)), ([0, 1], false));
    }

    #[test]
    fn a_failed_write_is_never_committed() {
        let (s, _) = with(|f| f.fails = vec![("write", 112)]);
        let part = s.create_partial(1).expect("a partial");
        let failed = s.write(&part, b"x").expect_err("a full disk");
        assert_eq!(failed.raw_os_error(), Some(112));
        assert!(s.commit(part, "a.txt").is_err());
        assert_eq!(count(&s, ["flush", "rename", "remove"]), [0, 0, 1]);
        assert!(!live(&s));
    }

    #[test]
    fn an_upload_ends_at_sign_out() {
        let (s, here) = with(|_| ());
        let (written, committed) = (s.create_partial(1), s.create_partial(3));
        let (written, committed) = (written.expect("a partial"), committed.expect("a partial"));
        here.set(false);
        // Nothing more is written or stored, each partial is removed, and no new upload starts.
        assert!(s.write(&written, b"x").is_err() && s.discard(written).is_ok());
        assert!(s.commit(committed, "a.txt").is_err());
        assert_eq!(
            count(&s, ["write", "flush", "rename", "remove"]),
            [0, 0, 0, 2]
        );
        let refused = s
            .create_partial(5)
            .err()
            .expect("no upload off the console");
        assert!(s.is_unavailable(&refused) && !live(&s));
    }
}
