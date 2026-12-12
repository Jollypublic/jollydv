//! Upload receiver (spec/protocol.md §4.4): the protocol side without threads, as
//! clip_bridge.rs's `Clip` is. The storage sits behind `Store` so tests can fail its calls.

use std::collections::VecDeque;
use std::io;

use jdv_proto::control::{Bstr, Control};
use jdv_proto::file::{
    self, ACK_EVERY, CHUNK, FileAccept, FileCancel, FileChunk, FileDone, FileOffer, MAX_FILE,
    WINDOW,
};
use jdv_proto::file_name;
use sha2::{Digest, Sha256};

use crate::clip_bridge::Out;
use crate::io::Message;
use crate::storage::CommitError;
#[cfg(unix)]
use crate::storage::{Partial, Storage};

pub const FILE_OFFER: u16 = 0x0500;
pub const FILE_ACCEPT: u16 = 0x0501;
pub const FILE_CHUNK: u16 = 0x0502;
pub const FILE_DONE: u16 = 0x0503;
pub const FILE_CANCEL: u16 = 0x0504;
/// Free space an upload must leave on the folder's filesystem (1 GiB, protocol §4.4's floor).
const RESERVE: u64 = 1_073_741_824;

/// The storage calls the receiver makes.
pub trait Store {
    type Part;
    fn create_partial(&self, id: u64) -> io::Result<Self::Part>;
    fn discard(&self, part: Self::Part) -> io::Result<()>;
    fn free_bytes(&self) -> io::Result<u64>;
    /// Whether a `free_bytes` or `create_partial` error means no folder to store in.
    fn is_unavailable(&self, e: &io::Error) -> bool;
    /// Whether a failed write ran out of space.
    fn is_full(&self, e: &io::Error) -> bool;
    /// Whether the user the store writes for is still there. Only a Windows host's store ever
    /// answers false: once the console has left the agent's session, as at a sign-out.
    fn on_console(&self) -> bool {
        true
    }
    /// Appends all of `data` to the partial before returning.
    fn write(&self, part: &Self::Part, data: &[u8]) -> io::Result<()>;
    /// Moves the partial into the folder as `name` or a suffixed name, returned; on failure the
    /// partial is removed.
    fn commit(&self, part: Self::Part, name: &str) -> Result<String, CommitError>;
}

#[cfg(unix)]
impl Store for Storage {
    type Part = Partial;
    fn create_partial(&self, id: u64) -> io::Result<Partial> {
        Storage::create_partial(self, id)
    }
    fn write(&self, part: &Partial, data: &[u8]) -> io::Result<()> {
        Storage::write(self, part, data)
    }
    fn discard(&self, part: Partial) -> io::Result<()> {
        Storage::discard(self, part)
    }
    fn free_bytes(&self) -> io::Result<u64> {
        Storage::free_bytes(self)
    }
    fn commit(&self, part: Partial, name: &str) -> Result<String, CommitError> {
        Storage::commit(self, part, name)
    }
    fn is_unavailable(&self, _: &io::Error) -> bool {
        false
    }
    fn is_full(&self, e: &io::Error) -> bool {
        Storage::is_full(e)
    }
}

/// The upload in flight.
struct Upload<P> {
    id: u64,
    name: String,
    size: u64,
    part: P,
    /// Bytes written to the partial so far.
    written: u64,
    /// The offset last sent in a `file_accept`.
    acked: u64,
    /// SHA-256 of the bytes written so far.
    hash: Sha256,
}

/// Client uploads relayed by jdvd: one in flight, its partial file, and the messages for jdvd.
pub struct Inbox<S: Store> {
    store: Option<S>,
    current: Option<Upload<S::Part>>,
    out: VecDeque<Out>,
}

impl<S: Store> Inbox<S> {
    /// `None` when the storage folder could not be opened: every offer gets `unavailable`.
    pub fn new(store: Option<S>) -> Self {
        Inbox {
            store,
            current: None,
            out: VecDeque::new(),
        }
    }

    /// One file message from jdvd. Anything naming another id, or not decoding, is ignored.
    pub fn on_jdvd(&mut self, m: &Message) {
        match m.ty.id {
            FILE_OFFER => {
                let Ok(o) = FileOffer::decode(&m.body) else {
                    return;
                };
                if o.id % 2 == 1 {
                    self.offer(o);
                }
            }
            FILE_CANCEL => {
                let Ok(c) = FileCancel::decode(&m.body) else {
                    return;
                };
                if self.current.as_ref().is_some_and(|u| u.id == c.id) {
                    self.discard();
                }
            }
            FILE_CHUNK => {
                if let Ok(c) = FileChunk::decode(&m.body) {
                    self.chunk(c);
                }
            }
            FILE_DONE => {
                if let Ok(d) = FileDone::decode(&m.body) {
                    self.done(d);
                }
            }
            _ => {}
        }
    }

    /// Checks a client offer again (protocol §4.4) and accepts it with a new partial, or cancels it.
    fn offer(&mut self, o: FileOffer) {
        let reason = if file_name::check(&o.name).is_err() {
            file::BAD_NAME
        } else if o.size > MAX_FILE {
            file::TOO_LARGE
        } else if self.current.is_some() {
            file::BUSY
        } else if let Some(store) = &self.store {
            match store.free_bytes() {
                Ok(free) if free >= o.size + RESERVE => match store.create_partial(o.id) {
                    Ok(part) => {
                        let (id, name, size) = (o.id, o.name, o.size);
                        self.current = Some(Upload {
                            id,
                            name,
                            size,
                            part,
                            written: 0,
                            acked: 0,
                            hash: Sha256::new(),
                        });
                        let a = FileAccept {
                            id,
                            offset: Some(0),
                        };
                        self.out.push_back((FILE_ACCEPT, a.encode()));
                        return;
                    }
                    Err(e) => {
                        eprintln!("jdv-agent: upload {} not started: {e}", o.id);
                        if store.is_unavailable(&e) {
                            file::UNAVAILABLE
                        } else {
                            file::IO
                        }
                    }
                },
                Ok(_) => file::SPACE_FLOOR,
                Err(e) => {
                    eprintln!("jdv-agent: free space unknown: {e}");
                    if store.is_unavailable(&e) {
                        file::UNAVAILABLE
                    } else {
                        file::NO_SPACE
                    }
                }
            }
        } else {
            file::UNAVAILABLE
        };
        self.cancel(o.id, reason);
    }

    /// One chunk of the upload in flight: checked, written at once and hashed, never kept.
    /// With no upload in flight there is nothing to cancel, and the chunk is ignored.
    fn chunk(&mut self, c: FileChunk) {
        let (Some(u), Some(store)) = (self.current.as_mut(), &self.store) else {
            return;
        };
        let data = &c.data.0;
        let len = data.len() as u64;
        let end = u.written + len; // written ≤ size ≤ MAX_FILE and len ≤ CHUNK: no overflow
        let in_order = c.id == u.id && c.offset == u.written;
        let sized = len == CHUNK as u64 || (len >= 1 && end == u.size);
        if !(in_order && sized && end <= u.size && end <= u.acked + WINDOW) {
            return self.fail(file::SEQUENCE);
        }
        if let Err(e) = store.write(&u.part, data) {
            eprintln!("jdv-agent: upload {} not written: {e}", u.id);
            let full = store.is_full(&e);
            return self.fail(if full { file::NO_SPACE } else { file::IO });
        }
        u.hash.update(data);
        u.written = end;
        if end - u.acked >= ACK_EVERY {
            u.acked = end;
            let a = FileAccept {
                id: u.id,
                offset: Some(end),
            };
            self.out.push_back((FILE_ACCEPT, a.encode()));
        }
    }

    /// The sender's `file_done` (protocol §4.4): with all `size` bytes and the same hash the partial is
    /// committed and the receipt sent with the stored name, else the upload is cancelled.
    /// One naming another id is ignored.
    fn done(&mut self, d: FileDone) {
        let Some(u) = self.current.as_ref().filter(|u| u.id == d.id) else {
            return;
        };
        if u.written != u.size {
            return self.fail(file::SEQUENCE);
        }
        let hash = u.hash.clone().finalize().to_vec();
        if d.sha256.0 != hash {
            return self.fail(file::BAD_HASH);
        }
        let (Some(u), Some(store)) = (self.current.take(), &self.store) else {
            return;
        };
        match store.commit(u.part, &u.name) {
            Ok(name) => {
                let (id, sha256, name) = (u.id, Bstr(hash), Some(name));
                let r = FileDone { id, sha256, name };
                self.out.push_back((FILE_DONE, r.encode()));
            }
            Err(e) => {
                let (reason, why) = match e {
                    CommitError::Exists => (file::EXISTS, "no free name".to_string()),
                    CommitError::BadName(n) => (file::BAD_NAME, format!("{n:?}")),
                    CommitError::Io(e) => (file::IO, e.to_string()),
                };
                eprintln!("jdv-agent: upload {} not stored: {why}", u.id);
                self.cancel(u.id, reason);
            }
        }
    }

    /// Cancels the upload in flight with `reason` and removes its partial.
    pub fn fail(&mut self, reason: &str) {
        if let Some(id) = self.current.as_ref().map(|u| u.id) {
            self.cancel(id, reason);
            self.discard();
        }
    }

    fn cancel(&mut self, id: u64, reason: &str) {
        let reason = reason.to_string();
        self.out
            .push_back((FILE_CANCEL, FileCancel { id, reason }.encode()));
    }

    /// Ends the upload in flight, if any, and removes its partial.
    fn discard(&mut self) {
        let (Some(u), Some(store)) = (self.current.take(), &self.store) else {
            return;
        };
        if let Err(e) = store.discard(u.part) {
            eprintln!("jdv-agent: partial of upload {} not removed: {e}", u.id);
        }
    }

    /// The bridge's 2 s tick. An upload whose user has signed out fails with `io` and its partial
    /// goes, even when no chunk comes to find the sign-out (#1840): a stalled upload would
    /// otherwise keep the store's session, and its impersonation, alive.
    pub fn tick(&mut self) {
        if self.current.is_some() && self.store.as_ref().is_some_and(|s| !s.on_console()) {
            self.fail(file::IO);
        }
    }

    /// For `pause`, `start` and shutdown: the upload ends, its partial goes, nothing is left to send.
    pub fn reset(&mut self) {
        self.discard();
        self.out.clear();
    }

    /// The next message for jdvd.
    pub fn next_out(&mut self) -> Option<Out> {
        self.out.pop_front()
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use jdv_proto::local::{self, Dir};
    use rustix::io::Errno;
    use std::cell::Cell;
    use std::path::PathBuf;

    fn msg(id: u16, body: Vec<u8>) -> Message {
        let ty = local::table(Dir::JdvdToAgent).iter().find(|t| t.id == id);
        Message {
            ty: ty.unwrap(),
            body,
        }
    }
    fn offer(id: u64, name: &str, size: u64) -> Message {
        let name = name.into();
        msg(FILE_OFFER, FileOffer { id, name, size }.encode())
    }
    fn cancel(id: u64) -> Message {
        let reason = file::CANCELLED.into();
        msg(FILE_CANCEL, FileCancel { id, reason }.encode())
    }
    fn drain<S: Store>(i: &mut Inbox<S>) -> Vec<Out> {
        std::iter::from_fn(|| i.next_out()).collect()
    }
    fn cancelled(out: &[Out]) -> Vec<(u64, String)> {
        let c = out.iter().map(|(ty, b)| {
            assert_eq!(*ty, FILE_CANCEL);
            let c = FileCancel::decode(b).unwrap();
            (c.id, c.reason)
        });
        c.collect()
    }

    struct Home(PathBuf);
    impl Home {
        fn new(tag: &str) -> Home {
            let p = std::env::temp_dir().join(format!("jdv-files-{tag}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&p);
            std::fs::create_dir_all(&p).unwrap();
            Home(p)
        }
        fn inbox(&self) -> Inbox<Storage> {
            let euid = rustix::process::geteuid().as_raw();
            Inbox::new(Some(Storage::open(&self.0, euid).unwrap()))
        }
        fn partials(&self) -> usize {
            let p = self.0.join("jdv-files/.partial");
            std::fs::read_dir(p).unwrap().count()
        }
    }
    impl Drop for Home {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// A store with a set free space, counting live partials and bytes written; `fail` fails writes.
    #[derive(Default)]
    struct Fake {
        free: u64,
        live: Cell<u32>,
        wrote: Cell<u64>,
        fail: Cell<Option<Errno>>,
        /// `free_bytes` fails with this errno.
        free_err: Cell<Option<Errno>>,
        /// The errno `is_unavailable` claims.
        unavailable: Cell<Option<Errno>>,
        /// An errno besides `ENOSPC` that `is_full` claims.
        full: Cell<Option<Errno>>,
    }
    impl Store for Fake {
        fn write(&self, _: &(), data: &[u8]) -> io::Result<()> {
            if let Some(e) = self.fail.get() {
                return Err(io::Error::from_raw_os_error(e.raw_os_error()));
            }
            self.wrote.set(self.wrote.get() + data.len() as u64);
            Ok(())
        }
        type Part = ();
        fn create_partial(&self, _: u64) -> io::Result<()> {
            self.live.set(self.live.get() + 1);
            Ok(())
        }
        fn discard(&self, _: ()) -> io::Result<()> {
            self.live.set(self.live.get() - 1);
            Ok(())
        }
        fn free_bytes(&self) -> io::Result<u64> {
            if let Some(e) = self.free_err.get() {
                return Err(io::Error::from_raw_os_error(e.raw_os_error()));
            }
            Ok(self.free)
        }
        fn is_unavailable(&self, e: &io::Error) -> bool {
            self.unavailable.get().map(|u| u.raw_os_error()) == e.raw_os_error()
        }
        fn is_full(&self, e: &io::Error) -> bool {
            let f = self.full.get().map(|u| u.raw_os_error());
            e.raw_os_error() == Some(Errno::NOSPC.raw_os_error()) || f == e.raw_os_error()
        }
        fn commit(&self, _: (), name: &str) -> Result<String, CommitError> {
            self.live.set(self.live.get() - 1);
            Ok(name.into())
        }
    }

    #[test]
    fn an_accepted_offer_gets_file_accept_offset_0_and_a_partial() {
        let h = Home::new("ok");
        let mut i = h.inbox();
        i.on_jdvd(&offer(1, "a.txt", 5));
        let out = drain(&mut i);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].0, FILE_ACCEPT);
        let a = FileAccept::decode(&out[0].1).unwrap();
        assert_eq!((a.id, a.offset), (1, Some(0)));
        assert_eq!(h.partials(), 1);
    }

    #[test]
    fn bad_name_too_large_and_busy_are_cancelled_without_a_partial() {
        let h = Home::new("refuse");
        let mut i = h.inbox();
        i.on_jdvd(&offer(1, "../x", 5));
        i.on_jdvd(&offer(3, "big.bin", MAX_FILE + 1));
        let want = [(1, file::BAD_NAME.into()), (3, file::TOO_LARGE.into())];
        assert_eq!(cancelled(&drain(&mut i)), want);
        assert_eq!(h.partials(), 0);
        i.on_jdvd(&offer(5, "a.txt", 5));
        assert_eq!(drain(&mut i)[0].0, FILE_ACCEPT);
        i.on_jdvd(&offer(7, "b.txt", 5));
        assert_eq!(cancelled(&drain(&mut i)), [(7, file::BUSY.into())]);
        assert_eq!(h.partials(), 1, "only the upload in flight");
    }

    #[test]
    fn a_tick_leaves_an_upload_alone_where_the_store_is_always_there() {
        let h = Home::new("tick");
        let mut i = h.inbox();
        i.on_jdvd(&offer(1, "a.txt", 5));
        assert_eq!(drain(&mut i).len(), 1);
        i.tick();
        assert_eq!((drain(&mut i).len(), h.partials()), (0, 1));
    }

    #[test]
    fn no_storage_is_unavailable() {
        let mut i = Inbox::<Storage>::new(None);
        i.on_jdvd(&offer(1, "a.txt", 5));
        assert_eq!(cancelled(&drain(&mut i)), [(1, file::UNAVAILABLE.into())]);
    }

    #[test]
    fn an_offer_leaving_under_1_gib_free_is_space_floor() {
        let fake = |free| {
            let live = Cell::new(0);
            Inbox::new(Some(Fake {
                free,
                live,
                ..Fake::default()
            }))
        };
        let mut i = fake(5 + RESERVE - 1);
        i.on_jdvd(&offer(1, "a.txt", 5));
        assert_eq!(cancelled(&drain(&mut i)), [(1, file::SPACE_FLOOR.into())]);
        assert_eq!(i.store.as_ref().unwrap().live.get(), 0);
        let mut i = fake(5 + RESERVE);
        i.on_jdvd(&offer(1, "a.txt", 5));
        assert_eq!(drain(&mut i)[0].0, FILE_ACCEPT);
        assert_eq!(i.store.as_ref().unwrap().live.get(), 1);
    }

    #[test]
    fn a_free_space_error_is_no_space_or_unavailable_when_the_store_says_so() {
        let mut i = Inbox::new(Some(Fake::default()));
        i.store.as_ref().unwrap().free_err.set(Some(Errno::IO));
        i.on_jdvd(&offer(1, "a.txt", 5));
        assert_eq!(cancelled(&drain(&mut i)), [(1, file::NO_SPACE.into())]);
        i.store.as_ref().unwrap().unavailable.set(Some(Errno::IO));
        i.on_jdvd(&offer(3, "a.txt", 5));
        assert_eq!(cancelled(&drain(&mut i)), [(3, file::UNAVAILABLE.into())]);
        assert_eq!(i.store.as_ref().unwrap().live.get(), 0);
    }

    #[test]
    fn a_write_error_the_store_marks_full_is_no_space() {
        let mut i = Inbox::new(Some(Fake {
            free: 5 + RESERVE,
            ..Fake::default()
        }));
        i.on_jdvd(&offer(1, "a.txt", 5));
        drain(&mut i);
        let f = i.store.as_ref().unwrap();
        f.fail.set(Some(Errno::IO));
        f.full.set(Some(Errno::IO));
        i.on_jdvd(&chunk(1, 0, b"hello".to_vec()));
        assert_eq!(cancelled(&drain(&mut i)), [(1, file::NO_SPACE.into())]);
    }

    #[test]
    fn an_even_id_is_ignored() {
        let h = Home::new("even");
        let mut i = h.inbox();
        i.on_jdvd(&offer(2, "a.txt", 5));
        assert!(drain(&mut i).is_empty());
        assert_eq!(h.partials(), 0);
        // It is not taken as in flight either: an odd offer after it is accepted.
        i.on_jdvd(&offer(1, "a.txt", 5));
        assert_eq!(drain(&mut i)[0].0, FILE_ACCEPT);
    }

    #[test]
    fn a_cancel_from_jdvd_discards_the_partial_and_other_ids_are_ignored() {
        let h = Home::new("cancel");
        let mut i = h.inbox();
        i.on_jdvd(&offer(1, "a.txt", 5));
        drain(&mut i);
        i.on_jdvd(&cancel(3));
        assert_eq!(h.partials(), 1, "a cancel naming another id is ignored");
        i.on_jdvd(&cancel(1));
        assert!(drain(&mut i).is_empty());
        assert_eq!(h.partials(), 0);
        // The upload has ended: a new offer is not busy.
        i.on_jdvd(&offer(3, "b.txt", 5));
        assert_eq!(drain(&mut i)[0].0, FILE_ACCEPT);
    }

    #[test]
    fn reset_discards_the_partial_and_the_pending_messages() {
        let h = Home::new("reset");
        let mut i = h.inbox();
        i.on_jdvd(&offer(1, "a.txt", 5));
        i.reset();
        assert!(drain(&mut i).is_empty());
        assert_eq!(h.partials(), 0);
        i.reset(); // nothing in flight: a no-op
        i.on_jdvd(&offer(3, "b.txt", 5));
        assert_eq!(drain(&mut i)[0].0, FILE_ACCEPT);
    }

    const C: u64 = CHUNK as u64;

    fn chunk(id: u64, offset: u64, data: Vec<u8>) -> Message {
        let data = jdv_proto::control::Bstr(data);
        msg(FILE_CHUNK, FileChunk { id, offset, data }.encode())
    }
    /// An inbox over a roomy fake with upload 1 of `size` accepted.
    fn upload(size: u64) -> Inbox<Fake> {
        let free = u64::MAX / 2;
        let mut i = Inbox::new(Some(Fake {
            free,
            ..Fake::default()
        }));
        i.on_jdvd(&offer(1, "a.bin", size));
        assert_eq!(drain(&mut i)[0].0, FILE_ACCEPT);
        i
    }
    fn fake(i: &Inbox<Fake>) -> &Fake {
        i.store.as_ref().unwrap()
    }
    fn acks(out: &[Out]) -> Vec<u64> {
        let a = out.iter().map(|(ty, b)| {
            assert_eq!(*ty, FILE_ACCEPT);
            let a = FileAccept::decode(b).unwrap();
            assert_eq!(a.id, 1);
            a.offset.unwrap()
        });
        a.collect()
    }
    /// The upload was cancelled with `reason`, its partial removed, and it is no longer in flight.
    fn ended(i: &mut Inbox<Fake>, reason: &str) {
        assert_eq!(cancelled(&drain(i)), [(1, reason.into())]);
        assert_eq!(fake(i).live.get(), 0);
        assert!(i.current.is_none());
    }

    #[test]
    fn chunks_are_written_at_once_hashed_and_acknowledged_every_256_kib() {
        let size = 3 * ACK_EVERY + 100;
        let mut i = upload(size);
        let data: Vec<u8> = (0..size).map(|n| (n % 251) as u8).collect();
        let mut got = Vec::new();
        for (n, part) in data.chunks(CHUNK).enumerate() {
            let offset = n as u64 * C;
            i.on_jdvd(&chunk(1, offset, part.to_vec()));
            let at = offset + part.len() as u64;
            assert_eq!(fake(&i).wrote.get(), at, "written at once, never buffered");
            got.extend(acks(&drain(&mut i)));
        }
        assert_eq!(got, [ACK_EVERY, 2 * ACK_EVERY, 3 * ACK_EVERY]);
        let u = i.current.as_ref().unwrap();
        assert_eq!(u.written, size, "the short last chunk is taken");
        assert_eq!(u.hash.clone().finalize(), Sha256::digest(&data));
        assert_eq!(fake(&i).live.get(), 1);
    }

    #[test]
    fn chunks_reach_the_partial_file_on_disk() {
        let h = Home::new("chunks");
        let mut i = h.inbox();
        i.on_jdvd(&offer(1, "a.bin", C + 5));
        drain(&mut i);
        i.on_jdvd(&chunk(1, 0, vec![7; CHUNK]));
        i.on_jdvd(&chunk(1, C, vec![8; 5]));
        assert!(drain(&mut i).is_empty());
        let p = h.0.join("jdv-files/.partial");
        let f = std::fs::read_dir(p).unwrap().next().unwrap().unwrap();
        let bytes = std::fs::read(f.path()).unwrap();
        assert_eq!((bytes.len(), bytes[0], bytes[CHUNK]), (CHUNK + 5, 7, 8));
    }

    #[test]
    fn each_chunk_rule_broken_is_sequence_and_discards_the_partial() {
        let full = || vec![7u8; CHUNK];
        // (rule, offered size, chunks before, the chunk breaking it)
        let cases = [
            ("another id", 2 * C, vec![], chunk(3, 0, full())),
            ("offset ahead", 2 * C, vec![], chunk(1, C, full())),
            (
                "offset behind",
                2 * C,
                vec![chunk(1, 0, full())],
                chunk(1, 0, full()),
            ),
            (
                "short, not the last",
                2 * C,
                vec![],
                chunk(1, 0, vec![7; 100]),
            ),
            (
                "empty at the end",
                C,
                vec![chunk(1, 0, full())],
                chunk(1, C, vec![]),
            ),
            ("full, beyond size", 100, vec![], chunk(1, 0, full())),
            ("short, beyond size", 100, vec![], chunk(1, 0, vec![7; 101])),
        ];
        for (rule, size, before, bad) in cases {
            let mut i = upload(size);
            for m in &before {
                i.on_jdvd(m);
            }
            assert!(
                drain(&mut i).is_empty(),
                "{rule}: the chunks before are fine"
            );
            i.on_jdvd(&bad);
            assert_eq!(
                cancelled(&drain(&mut i)),
                [(1, file::SEQUENCE.into())],
                "{rule}"
            );
            assert_eq!(fake(&i).live.get(), 0, "{rule}");
            assert!(i.current.is_none(), "{rule}");
        }
        // With no upload in flight a chunk is ignored.
        let mut i = Inbox::new(Some(Fake::default()));
        i.on_jdvd(&chunk(1, 0, full()));
        assert!(drain(&mut i).is_empty());
    }

    #[test]
    fn a_chunk_beyond_the_window_is_sequence() {
        // The agent's own acknowledgements keep a sender inside the window, so the state of
        // one that went unacknowledged is set directly: WINDOW - C written, nothing acked.
        let mut i = upload(2 * WINDOW);
        let u = i.current.as_mut().unwrap();
        (u.written, u.acked) = (WINDOW - C, 0);
        i.on_jdvd(&chunk(1, WINDOW - C, vec![7; CHUNK]));
        assert_eq!(
            acks(&drain(&mut i)),
            [WINDOW],
            "ending at the window's edge is fine"
        );
        let u = i.current.as_mut().unwrap();
        (u.written, u.acked) = (WINDOW, 0);
        i.on_jdvd(&chunk(1, WINDOW, vec![7; CHUNK]));
        ended(&mut i, file::SEQUENCE);
    }

    #[test]
    fn a_write_error_is_io_and_enospc_is_no_space_each_discarding_the_partial() {
        for (e, reason) in [(Errno::IO, file::IO), (Errno::NOSPC, file::NO_SPACE)] {
            let mut i = upload(2 * C);
            i.on_jdvd(&chunk(1, 0, vec![7; CHUNK]));
            fake(&i).fail.set(Some(e));
            i.on_jdvd(&chunk(1, C, vec![7; CHUNK]));
            ended(&mut i, reason);
        }
    }

    fn done(id: u64, sha256: Vec<u8>) -> Message {
        let sha256 = jdv_proto::control::Bstr(sha256);
        let name = None;
        msg(FILE_DONE, FileDone { id, sha256, name }.encode())
    }
    /// Upload 1 of `data` as `name` into the real storage, every chunk sent, the acks drained.
    fn sent(h: &Home, name: &str, data: &[u8]) -> Inbox<Storage> {
        let mut i = h.inbox();
        i.on_jdvd(&offer(1, name, data.len() as u64));
        for (n, part) in data.chunks(CHUNK).enumerate() {
            i.on_jdvd(&chunk(1, n as u64 * C, part.to_vec()));
        }
        assert!(drain(&mut i).iter().all(|(ty, _)| *ty == FILE_ACCEPT));
        i
    }
    /// The upload was cancelled with `reason`, nothing is left in `.partial` and nothing in flight.
    fn refused(h: &Home, i: &mut Inbox<Storage>, reason: &str) {
        assert_eq!(cancelled(&drain(i)), [(1, reason.into())]);
        assert_eq!(h.partials(), 0);
        assert!(i.current.is_none());
    }

    #[test]
    fn an_upload_end_to_end_is_stored_and_gets_the_receipt_with_the_stored_name() {
        let h = Home::new("e2e");
        let data: Vec<u8> = (0..2 * C + 10).map(|n| (n % 251) as u8).collect();
        let mut i = sent(&h, "a.txt", &data);
        let dir = h.0.join("jdv-files");
        std::fs::write(dir.join("a.txt"), b"old").unwrap();
        i.on_jdvd(&done(1, Sha256::digest(&data).to_vec()));
        let out = drain(&mut i);
        assert_eq!((out.len(), out[0].0), (1, FILE_DONE));
        let r = FileDone::decode(&out[0].1).unwrap();
        assert_eq!(r.id, 1);
        assert_eq!(r.sha256.0, Sha256::digest(&data).to_vec());
        assert_eq!(r.name.as_deref(), Some("a (1).txt"));
        assert_eq!(std::fs::read(dir.join("a (1).txt")).unwrap(), data);
        assert_eq!(std::fs::read(dir.join("a.txt")).unwrap(), b"old");
        assert_eq!(h.partials(), 0);
        assert!(i.current.is_none());
    }

    #[test]
    fn an_early_file_done_is_sequence_and_another_id_is_ignored() {
        let h = Home::new("early");
        let mut i = h.inbox();
        i.on_jdvd(&offer(1, "a.bin", C + 1));
        i.on_jdvd(&chunk(1, 0, vec![7; CHUNK]));
        drain(&mut i);
        let hash = Sha256::digest(vec![7; CHUNK]).to_vec();
        i.on_jdvd(&done(3, hash.clone()));
        assert!(drain(&mut i).is_empty());
        assert_eq!(h.partials(), 1, "a file_done naming another id is ignored");
        i.on_jdvd(&done(1, hash));
        refused(&h, &mut i, file::SEQUENCE);
        assert!(!h.0.join("jdv-files/a.bin").exists());
    }

    #[test]
    fn a_hash_mismatch_is_bad_hash() {
        let h = Home::new("hash");
        let mut i = sent(&h, "a.txt", b"hello");
        i.on_jdvd(&done(1, Sha256::digest(b"hellp").to_vec()));
        refused(&h, &mut i, file::BAD_HASH);
        assert!(!h.0.join("jdv-files/a.txt").exists());
    }

    #[test]
    fn exists_at_commit_is_exists() {
        // A 255-byte name has no suffixed form, so one existing file is enough for `Exists`.
        let h = Home::new("exists");
        let name = "x".repeat(255);
        let mut i = sent(&h, &name, b"new");
        let taken = h.0.join("jdv-files").join(&name);
        std::fs::write(&taken, b"old").unwrap();
        i.on_jdvd(&done(1, Sha256::digest(b"new").to_vec()));
        refused(&h, &mut i, file::EXISTS);
        assert_eq!(std::fs::read(&taken).unwrap(), b"old");
    }

    #[test]
    fn a_failing_commit_is_io() {
        use std::os::unix::fs::PermissionsExt;
        let h = Home::new("io");
        let mut i = sent(&h, "a.txt", b"hello");
        // A read-only folder makes the rename fail (EACCES); Storage refuses root, so it applies.
        let dir = h.0.join("jdv-files");
        let mode = |m| std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(m));
        mode(0o500).unwrap();
        i.on_jdvd(&done(1, Sha256::digest(b"hello").to_vec()));
        mode(0o700).unwrap();
        refused(&h, &mut i, file::IO);
        assert!(!dir.join("a.txt").exists());
    }
}
