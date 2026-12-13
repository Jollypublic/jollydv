use super::*;
use jdv_proto::local_channel::{self, LocalDirection};
use rustix::io::Errno;
use std::cell::Cell;
use std::path::PathBuf;

fn msg(id: u16, body: Vec<u8>) -> Message {
    let ty = local_channel::table(LocalDirection::JdvdToAgent)
        .iter()
        .find(|t| t.id == id);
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
fn drain<S: FileStore>(i: &mut UploadReceiver<S>) -> Vec<Out> {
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
    fn inbox(&self) -> UploadReceiver<Storage> {
        let euid = rustix::process::geteuid().as_raw();
        UploadReceiver::new(Some(Storage::open(&self.0, euid).unwrap()))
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
impl FileStore for Fake {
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
    let mut i = UploadReceiver::<Storage>::new(None);
    i.on_jdvd(&offer(1, "a.txt", 5));
    assert_eq!(cancelled(&drain(&mut i)), [(1, file::UNAVAILABLE.into())]);
}

#[test]
fn an_offer_leaving_under_1_gib_free_is_space_floor() {
    let fake = |free| {
        let live = Cell::new(0);
        UploadReceiver::new(Some(Fake {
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
    let mut i = UploadReceiver::new(Some(Fake::default()));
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
    let mut i = UploadReceiver::new(Some(Fake {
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
fn upload(size: u64) -> UploadReceiver<Fake> {
    let free = u64::MAX / 2;
    let mut i = UploadReceiver::new(Some(Fake {
        free,
        ..Fake::default()
    }));
    i.on_jdvd(&offer(1, "a.bin", size));
    assert_eq!(drain(&mut i)[0].0, FILE_ACCEPT);
    i
}
fn fake(i: &UploadReceiver<Fake>) -> &Fake {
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
fn ended(i: &mut UploadReceiver<Fake>, reason: &str) {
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
    let mut i = UploadReceiver::new(Some(Fake::default()));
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
fn sent(h: &Home, name: &str, data: &[u8]) -> UploadReceiver<Storage> {
    let mut i = h.inbox();
    i.on_jdvd(&offer(1, name, data.len() as u64));
    for (n, part) in data.chunks(CHUNK).enumerate() {
        i.on_jdvd(&chunk(1, n as u64 * C, part.to_vec()));
    }
    assert!(drain(&mut i).iter().all(|(ty, _)| *ty == FILE_ACCEPT));
    i
}
/// The upload was cancelled with `reason`, nothing is left in `.partial` and nothing in flight.
fn refused(h: &Home, i: &mut UploadReceiver<Storage>, reason: &str) {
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
