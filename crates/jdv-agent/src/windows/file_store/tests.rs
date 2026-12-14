use jdv_platform_win::user_file_plan::{Entry, FakeGuard, FakeUserFs, Renamed, Stat};
use jdv_proto::control::Control;
use jdv_proto::file::{self, FileCancel, FileOffer};
use jdv_proto::local_channel::LocalDirection;
use jdv_proto::message_type::{FILE_ACCEPT, FILE_CANCEL, FILE_CHUNK, FILE_OFFER};
use jdv_proto::testing::local_type;

use super::*;
use crate::file_upload::UploadReceiver;
use crate::io::Message;

type H = <FakeUserFs as UserFs>::Handle;

/// The platform's fake, with handles that panic when closed after the revert, and
/// by how much each file has grown since its directory record was written (#1803).
struct Pinned(FakeUserFs, Rc<Cell<bool>>, u64);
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
fn with(set: impl FnOnce(&mut FakeUserFs)) -> (WinStore<Pinned>, Rc<Cell<bool>>) {
    let (mut fake, here) = (FakeUserFs::default(), Rc::new(Cell::new(true)));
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

/// An `UploadReceiver` over `s` that has just been offered upload 1, `a.txt` of 5 bytes.
fn offered(s: &WinStore<Pinned>) -> UploadReceiver<WinStore<Pinned>> {
    let mut inbox = UploadReceiver::new(Some(s.try_clone().expect("a second handle")));
    let (id, name, size) = (1, "a.txt".into(), 5);
    deliver(
        &mut inbox,
        FILE_OFFER,
        FileOffer { id, name, size }.encode(),
    );
    inbox
}

fn deliver(inbox: &mut UploadReceiver<WinStore<Pinned>>, id: u16, body: Vec<u8>) {
    let ty = local_type(LocalDirection::JdvdToAgent, id);
    inbox.on_jdvd(&Message { ty, body });
}

/// The reason of the cancel `inbox` sends next.
fn cancelled(inbox: &mut UploadReceiver<WinStore<Pinned>>) -> String {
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
        deliver(&mut inbox, FILE_CHUNK, chunk.encode());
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
