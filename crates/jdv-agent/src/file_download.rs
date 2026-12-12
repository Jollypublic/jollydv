//! Download sender, offers (spec/protocol.md §4.4): the protocol side without
//! threads, as files.rs's `Inbox` is. Each listed file of the storage folder is a live server offer.

use std::collections::VecDeque;
#[cfg(unix)]
use std::fs::File;
use std::io::Read;

use jdv_proto::control::{Bstr, Control};
use jdv_proto::file::{
    self, CHUNK, FileAccept, FileCancel, FileChunk, FileDone, FileOffer, MAX_OFFERS, WINDOW,
};
use sha2::{Digest, Sha256};

use crate::clip_bridge::Out;
use crate::files::{FILE_ACCEPT, FILE_CANCEL, FILE_CHUNK, FILE_DONE, FILE_OFFER};
use crate::io::Message;
use crate::storage::{Listed, ReadError, Storage};

/// The download in flight: one at a time, under the receiver's window.
struct Download {
    id: u64,
    size: u64,
    file: Box<dyn Read>,
    /// Bytes read and sent as chunks so far.
    sent: u64,
    /// The client's last reported offset.
    acked: u64,
    /// SHA-256 of the bytes read so far.
    hash: Sha256,
    /// The sender's `file_done` has been sent; the receipt is awaited.
    done: bool,
}

/// One live server offer: its even id and the file as listed when it was offered.
struct Offer {
    id: u64,
    file: Listed,
}

/// The server's offers of the storage folder's files, and the messages for jdvd.
pub struct Outbox {
    store: Option<Storage>,
    offers: Vec<Offer>,
    /// The next even id; never reset, so no id is reused within the agent's life.
    next_id: u64,
    current: Option<Download>,
    out: VecDeque<Out>,
}

impl Outbox {
    /// `None` when the storage folder could not be opened: nothing is offered.
    pub fn new(store: Option<Storage>) -> Self {
        Outbox {
            store,
            offers: Vec::new(),
            next_id: 2,
            current: None,
            out: VecDeque::new(),
        }
    }

    /// One file message from jdvd: the client's `file_accept`s and receipt of a download, and any
    /// `file_cancel` of one. Anything
    /// naming no live offer, or not decoding, is ignored.
    pub fn on_jdvd(&mut self, m: &Message) {
        match m.ty.id {
            FILE_ACCEPT => {
                if let Ok(a) = FileAccept::decode(&m.body) {
                    self.accept(a);
                }
            }
            FILE_DONE => {
                if let Ok(d) = FileDone::decode(&m.body) {
                    self.receipt(d);
                }
            }
            FILE_CANCEL => {
                if let Ok(c) = FileCancel::decode(&m.body) {
                    self.cancelled(c.id);
                }
            }
            _ => {}
        }
    }

    /// A `file_cancel` from jdvd (A4 Cancel), the client's relayed or jdvd's own: jdvd has already
    /// withdrawn that offer, so it ends the download if it is this one and drops the offer; the next
    /// rescan offers the file again under a new id if it is still there.
    fn cancelled(&mut self, id: u64) {
        if self.current.as_ref().is_some_and(|d| d.id == id) {
            self.current = None;
        }
        self.offers.retain(|o| o.id != id);
    }

    /// A `file_accept`: for the download in flight it reports the client's progress, which
    /// may neither go backwards nor pass the bytes sent; with offset 0 for another live offer it
    /// starts that download, or gets `busy` while one is in flight.
    fn accept(&mut self, a: FileAccept) {
        let offset = a.offset.unwrap_or(0);
        if let Some(d) = self.current.as_mut().filter(|d| d.id == a.id) {
            if offset < d.acked || offset > d.sent {
                self.fail(file::SEQUENCE);
            } else {
                d.acked = offset;
            }
            return;
        }
        let Some(o) = self.offers.iter().find(|o| o.id == a.id) else {
            return;
        };
        if offset != 0 {
            return;
        }
        if self.current.is_some() {
            return self.cancel(a.id, file::BUSY);
        }
        let Some(store) = &self.store else {
            return;
        };
        match store.open_read(&o.file.name, o.file.size) {
            Ok(file) => {
                #[cfg(unix)]
                let file = File::from(file);
                self.current = Some(Download {
                    id: o.id,
                    size: o.file.size,
                    file: Box::new(file),
                    sent: 0,
                    acked: 0,
                    hash: Sha256::new(),
                    done: false,
                });
            }
            // Nobody signed in on a Windows host.
            #[cfg(any(windows, test))]
            Err(ReadError::Unavailable) => self.cancel(a.id, file::UNAVAILABLE),
            Err(e) => {
                if let ReadError::Io(e) = e {
                    eprintln!("jdv-agent: download {} not opened: {e}", a.id);
                }
                self.cancel(a.id, file::GONE);
            }
        }
    }

    /// The client's receipt ends the download in flight; a different hash is logged. One before
    /// the sender's `file_done` is out of sequence.
    fn receipt(&mut self, r: FileDone) {
        let Some(d) = self.current.as_ref().filter(|d| d.id == r.id) else {
            return;
        };
        if !d.done {
            return self.fail(file::SEQUENCE);
        }
        if r.sha256.0 != d.hash.clone().finalize().as_slice() {
            eprintln!("jdv-agent: download {} received with another hash", d.id);
        }
        self.current = None;
    }

    /// The download's next message, if the window allows: a chunk of the next bytes read, or
    /// at `size` bytes the sender's `file_done`. A short read cancels with `gone`, an error `io`.
    fn produce(&mut self) -> Option<Out> {
        let d = self.current.as_mut().filter(|d| !d.done)?;
        if d.sent == d.size {
            d.done = true;
            let sha256 = Bstr(d.hash.clone().finalize().to_vec());
            let r = FileDone {
                id: d.id,
                sha256,
                name: None,
            };
            return Some((FILE_DONE, r.encode()));
        }
        let len = (d.size - d.sent).min(CHUNK as u64);
        if d.sent + len > d.acked + WINDOW {
            return None;
        }
        let mut data = vec![0; len as usize];
        if let Err(e) = d.file.read_exact(&mut data) {
            let short = e.kind() == std::io::ErrorKind::UnexpectedEof;
            if !short {
                eprintln!("jdv-agent: download {} not read: {e}", d.id);
            }
            self.fail(if short { file::GONE } else { file::IO });
            return self.out.pop_front();
        }
        d.hash.update(&data);
        let offset = d.sent;
        d.sent += len;
        let c = FileChunk {
            id: d.id,
            offset,
            data: Bstr(data),
        };
        Some((FILE_CHUNK, c.encode()))
    }

    /// Cancels the download in flight with `reason` and ends it.
    pub fn fail(&mut self, reason: &str) {
        if let Some(d) = self.current.take() {
            self.cancel(d.id, reason);
        }
    }

    /// The agent's own `file_cancel` of an offer withdraws it on all three sides (A4 Cancel).
    fn cancel(&mut self, id: u64, reason: &str) {
        self.offers.retain(|o| o.id != id);
        let reason = reason.to_string();
        self.out
            .push_back((FILE_CANCEL, FileCancel { id, reason }.encode()));
    }

    /// Diffs the listing against the live offers: an offer whose file is gone or changed
    /// (another size, mtime or inode) is withdrawn with `gone`, then each new or changed file is
    /// offered under a new even id, never more than `MAX_OFFERS` live. The offer being downloaded is
    /// never withdrawn: its download reads the open file. A failed listing changes nothing.
    pub fn rescan(&mut self) {
        let current = self.current.as_ref().map(|d| d.id);
        let Some(store) = &self.store else {
            return;
        };
        let listed = match store.list() {
            Ok(l) => l,
            Err(e) => {
                eprintln!("jdv-agent: storage folder not listed: {e}");
                return;
            }
        };
        let mut gone = Vec::new();
        self.offers.retain(|o| {
            let keep = current == Some(o.id) || listed.contains(&o.file);
            if !keep {
                gone.push(o.id);
            }
            keep
        });
        for id in gone {
            let reason = file::GONE.to_string();
            self.out
                .push_back((FILE_CANCEL, FileCancel { id, reason }.encode()));
        }
        for l in listed {
            if self.offers.len() >= MAX_OFFERS {
                break;
            }
            if self.offers.iter().any(|o| o.file.name == l.name) {
                continue;
            }
            let id = self.next_id;
            self.next_id += 2;
            let (name, size) = (l.name.clone(), l.size);
            self.out
                .push_back((FILE_OFFER, FileOffer { id, name, size }.encode()));
            self.offers.push(Offer { id, file: l });
        }
    }

    /// For `pause`, `start` and shutdown: no offer or download stays live and nothing is left to
    /// send. Ids keep increasing, so a stale message never names a reused id.
    pub fn reset(&mut self) {
        self.current = None;
        self.offers.clear();
        self.out.clear();
    }

    /// The next message for jdvd: queued ones first, then the download's, read only when asked for.
    pub fn next_out(&mut self) -> Option<Out> {
        self.out.pop_front().or_else(|| self.produce())
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::time::{Duration, UNIX_EPOCH};

    struct Home(PathBuf);
    impl Home {
        fn new(tag: &str) -> Home {
            let p = std::env::temp_dir().join(format!("jdv-out-{tag}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&p);
            std::fs::create_dir_all(&p).unwrap();
            Home(p)
        }
        fn outbox(&self) -> Outbox {
            let euid = rustix::process::geteuid().as_raw();
            Outbox::new(Some(Storage::open(&self.0, euid).unwrap()))
        }
        fn file(&self, name: &str, body: &[u8]) -> PathBuf {
            let p = self.0.join("jdv-files").join(name);
            std::fs::write(&p, body).unwrap();
            p
        }
    }
    impl Drop for Home {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[derive(Debug, PartialEq)]
    enum Msg {
        Offer(u64, String, u64),
        Gone(u64),
    }

    fn drain(o: &mut Outbox) -> Vec<Msg> {
        let m = std::iter::from_fn(|| o.next_out()).map(|(ty, b)| match ty {
            FILE_OFFER => {
                let f = FileOffer::decode(&b).unwrap();
                Msg::Offer(f.id, f.name, f.size)
            }
            FILE_CANCEL => {
                let c = FileCancel::decode(&b).unwrap();
                assert_eq!(c.reason, file::GONE);
                Msg::Gone(c.id)
            }
            _ => panic!("unexpected type {ty:#x}"),
        });
        m.collect()
    }

    fn offered(m: &[Msg]) -> Vec<(u64, &str)> {
        let o = m.iter().filter_map(|m| match m {
            Msg::Offer(id, name, _) => Some((*id, name.as_str())),
            Msg::Gone(_) => None,
        });
        o.collect()
    }

    #[test]
    fn rescan_offers_withdraws_deleted_and_reoffers_changed() {
        let h = Home::new("diff");
        let mut o = h.outbox();
        let a = h.file("a.txt", b"one");
        let b = h.file("b.txt", b"two");
        o.rescan();
        let first = drain(&mut o);
        assert_eq!(first.len(), 2);
        let ids: Vec<u64> = offered(&first).iter().map(|x| x.0).collect();
        assert!(ids.iter().all(|id| id % 2 == 0 && *id > 0));
        assert_ne!(ids[0], ids[1]);
        let id_of = |n: &str| offered(&first).iter().find(|x| x.1 == n).unwrap().0;
        let (ia, ib) = (id_of("a.txt"), id_of("b.txt"));

        // Unchanged: nothing to say.
        o.rescan();
        assert_eq!(drain(&mut o), vec![]);

        // Deleted: withdrawn.
        std::fs::remove_file(&a).unwrap();
        o.rescan();
        assert_eq!(drain(&mut o), vec![Msg::Gone(ia)]);

        // Changed: withdrawn, then offered under a new, larger id.
        std::fs::write(&b, b"changed").unwrap();
        let f = std::fs::File::options().write(true).open(&b).unwrap();
        f.set_modified(UNIX_EPOCH + Duration::from_secs(2_000_000))
            .unwrap();
        o.rescan();
        let m = drain(&mut o);
        assert_eq!(m[0], Msg::Gone(ib));
        let Msg::Offer(nb, ref name, size) = m[1] else {
            panic!("{m:?}")
        };
        assert_eq!((name.as_str(), size), ("b.txt", 7));
        assert!(nb > ia.max(ib) && nb % 2 == 0);
        assert_eq!(m.len(), 2);
    }

    #[test]
    fn ids_keep_increasing_after_reset() {
        let h = Home::new("reset");
        let mut o = h.outbox();
        h.file("a.txt", b"one");
        o.rescan();
        let before = offered(&drain(&mut o))[0].0;
        h.file("b.txt", b"two");
        o.rescan(); // queued, then dropped by reset
        o.reset();
        assert!(o.next_out().is_none());
        o.rescan();
        let after = drain(&mut o);
        let after = offered(&after);
        assert_eq!(after.len(), 2);
        assert!(after.iter().all(|(id, _)| *id > before + 2 && id % 2 == 0));
    }

    #[test]
    fn seventy_files_give_sixty_four_live_offers() {
        let h = Home::new("cap");
        let mut o = h.outbox();
        for i in 0..70u64 {
            let p = h.file(&format!("f{i:02}"), b"x");
            let f = std::fs::File::options().write(true).open(&p).unwrap();
            f.set_modified(UNIX_EPOCH + Duration::from_secs(1_000_000 + i))
                .unwrap();
        }
        o.rescan();
        let m = drain(&mut o);
        assert_eq!(offered(&m).len(), MAX_OFFERS);
        assert_eq!(o.offers.len(), MAX_OFFERS);
        o.rescan();
        assert_eq!(drain(&mut o), vec![]);
    }

    const C: u64 = CHUNK as u64;

    fn msg(id: u16, body: Vec<u8>) -> Message {
        use jdv_proto::local::{self, Dir};
        let ty = local::table(Dir::JdvdToAgent).iter().find(|t| t.id == id);
        Message {
            ty: ty.unwrap(),
            body,
        }
    }
    fn accept(id: u64, offset: u64) -> Message {
        let offset = Some(offset);
        msg(FILE_ACCEPT, FileAccept { id, offset }.encode())
    }
    /// An outbox with `name` of `body` offered, the offer drained; returns its id.
    fn offered_one(h: &Home, name: &str, body: &[u8]) -> (Outbox, u64) {
        let mut o = h.outbox();
        h.file(name, body);
        o.rescan();
        let id = offered(&drain(&mut o))[0].0;
        (o, id)
    }
    /// Every message out, chunks as (offset, data), anything else as its type and body.
    fn pull(o: &mut Outbox) -> (Vec<(u64, Vec<u8>)>, Vec<Out>) {
        let (mut chunks, mut rest) = (Vec::new(), Vec::new());
        while let Some((ty, b)) = o.next_out() {
            if ty == FILE_CHUNK {
                let c = FileChunk::decode(&b).unwrap();
                chunks.push((c.offset, c.data.0));
            } else {
                rest.push((ty, b));
            }
        }
        (chunks, rest)
    }
    fn cancels(out: &[Out]) -> Vec<(u64, String)> {
        let c = out.iter().map(|(ty, b)| {
            assert_eq!(*ty, FILE_CANCEL);
            let c = FileCancel::decode(b).unwrap();
            (c.id, c.reason)
        });
        c.collect()
    }

    #[test]
    fn a_download_end_to_end_stays_inside_the_window_and_ends_with_the_hash() {
        let h = Home::new("dl");
        let data: Vec<u8> = (0..2 * WINDOW + 10).map(|n| (n % 251) as u8).collect();
        let (mut o, id) = offered_one(&h, "a.bin", &data);
        o.on_jdvd(&accept(id, 0));
        let (mut got, mut acked, mut done) = (Vec::new(), 0, None);
        while done.is_none() {
            let (chunks, rest) = pull(&mut o);
            for (offset, part) in chunks {
                assert_eq!(offset, got.len() as u64, "in order from 0");
                assert!(part.len() == CHUNK || offset + part.len() as u64 == data.len() as u64);
                got.extend(part);
                assert!(got.len() as u64 <= acked + WINDOW, "inside the window");
            }
            if let Some((ty, b)) = rest.first() {
                assert_eq!((*ty, rest.len()), (FILE_DONE, 1));
                done = Some(FileDone::decode(b).unwrap());
            } else {
                assert_eq!(got.len() as u64, acked + WINDOW, "stopped at the window");
                acked = got.len() as u64;
                o.on_jdvd(&accept(id, acked));
            }
        }
        assert_eq!(got, data);
        let d = done.unwrap();
        assert_eq!((d.id, d.name), (id, None));
        assert_eq!(d.sha256.0, Sha256::digest(&data).to_vec());
        let name = None;
        let r = FileDone {
            id,
            sha256: d.sha256,
            name,
        };
        o.on_jdvd(&msg(FILE_DONE, r.encode()));
        assert!(o.current.is_none(), "the receipt ends it");
        assert!(o.next_out().is_none());
    }

    #[test]
    fn a_second_accept_is_busy() {
        let h = Home::new("busy");
        let (mut o, ia) = offered_one(&h, "a.bin", &vec![7; 2 * WINDOW as usize]);
        h.file("b.bin", b"two");
        o.rescan();
        let ib = offered(&drain(&mut o))[0].0;
        o.on_jdvd(&accept(ia, 0));
        o.on_jdvd(&accept(ib, 0));
        let (chunks, rest) = pull(&mut o);
        assert_eq!(cancels(&rest), [(ib, file::BUSY.into())]);
        assert_eq!(chunks.len() as u64, WINDOW / C, "the first goes on");
    }

    #[test]
    fn an_ack_backwards_or_past_the_bytes_sent_is_sequence() {
        let h = Home::new("seq");
        for (first, bad) in [(2 * C, C), (C, WINDOW + 1)] {
            let (mut o, id) = offered_one(&h, "a.bin", &vec![7; 2 * WINDOW as usize]);
            o.on_jdvd(&accept(id, 0));
            let (chunks, _) = pull(&mut o);
            assert_eq!(chunks.len() as u64, WINDOW / C);
            o.on_jdvd(&accept(id, first));
            o.on_jdvd(&accept(id, bad));
            let (chunks, rest) = pull(&mut o);
            assert_eq!(cancels(&rest), [(id, file::SEQUENCE.into())], "{bad}");
            assert!(chunks.is_empty() && o.current.is_none());
        }
    }

    #[test]
    fn a_file_shrunk_after_its_offer_is_gone() {
        let mut f = File::options();
        f.write(true);
        // Before the accept: the open sees the other size.
        let h = Home::new("gone");
        let (mut o, id) = offered_one(&h, "a.bin", &[7; 2 * CHUNK]);
        f.open(h.0.join("jdv-files/a.bin"))
            .unwrap()
            .set_len(C)
            .unwrap();
        o.on_jdvd(&accept(id, 0));
        assert_eq!(cancels(&pull(&mut o).1), [(id, file::GONE.into())]);
        assert!(o.current.is_none());
        // After it: the read comes up short.
        let h = Home::new("gone-read");
        let (mut o, id) = offered_one(&h, "b.bin", &[7; 2 * CHUNK]);
        o.on_jdvd(&accept(id, 0));
        f.open(h.0.join("jdv-files/b.bin"))
            .unwrap()
            .set_len(C + 1)
            .unwrap();
        let (chunks, rest) = pull(&mut o);
        assert_eq!(chunks.len(), 1);
        assert_eq!(cancels(&rest), [(id, file::GONE.into())]);
        assert!(o.current.is_none());
    }

    /// An outbox mid-download of a 2-window file: the first window pulled.
    fn mid_download(h: &Home) -> (Outbox, u64) {
        let (mut o, id) = offered_one(h, "a.bin", &vec![7; 2 * WINDOW as usize]);
        o.on_jdvd(&accept(id, 0));
        assert_eq!(pull(&mut o).0.len() as u64, WINDOW / C);
        (o, id)
    }

    /// The next rescan offers `name` again, under an id above `old`, and withdraws nothing.
    fn reoffered(o: &mut Outbox, old: u64, name: &str) {
        o.rescan();
        let m = drain(o);
        assert_eq!(m.len(), 1, "{m:?}");
        let (id, n) = offered(&m)[0];
        assert!(id > old && id % 2 == 0 && n == name, "{m:?}");
    }

    #[test]
    fn a_cancel_mid_download_drops_the_offer_and_the_rescan_reoffers_it() {
        let h = Home::new("cancel");
        for reason in [file::CANCELLED, file::TIMEOUT, file::IO] {
            let (mut o, id) = mid_download(&h);
            let reason = reason.to_string();
            o.on_jdvd(&msg(FILE_CANCEL, FileCancel { id, reason }.encode()));
            assert!(o.current.is_none() && o.next_out().is_none());
            o.on_jdvd(&accept(id, WINDOW));
            assert!(o.next_out().is_none(), "the transfer is over");
            reoffered(&mut o, id, "a.bin");
        }
    }

    #[test]
    fn the_agents_own_cancels_drop_the_offer() {
        // A backwards ack: `sequence`.
        let h = Home::new("own");
        let (mut o, id) = mid_download(&h);
        o.on_jdvd(&accept(id, C));
        o.on_jdvd(&accept(id, 0));
        assert_eq!(cancels(&pull(&mut o).1), [(id, file::SEQUENCE.into())]);
        reoffered(&mut o, id, "a.bin");
        // A second accept: `busy` drops that offer, and the first goes on.
        h.file("b.bin", b"two");
        o.rescan();
        let ib = offered(&drain(&mut o))[0].0;
        let ia = o.offers.iter().find(|x| x.file.name == "a.bin").unwrap().id;
        o.on_jdvd(&accept(ia, 0));
        o.on_jdvd(&accept(ib, 0));
        assert_eq!(cancels(&pull(&mut o).1), [(ib, file::BUSY.into())]);
        reoffered(&mut o, ib, "b.bin");
        assert!(o.current.is_some());
    }

    #[test]
    fn a_file_shrunk_after_its_offer_is_reoffered_if_still_there() {
        let mut f = File::options();
        f.write(true);
        // Shrunk before the accept, then after it.
        for before in [true, false] {
            let h = Home::new("shrunk");
            let (mut o, id) = offered_one(&h, "a.bin", &[7; 2 * CHUNK]);
            let shrink = || f.open(h.0.join("jdv-files/a.bin"))?.set_len(C + 1);
            if before {
                shrink().unwrap();
            }
            o.on_jdvd(&accept(id, 0));
            if !before {
                shrink().unwrap();
            }
            assert_eq!(cancels(&pull(&mut o).1), [(id, file::GONE.into())]);
            o.rescan();
            assert_eq!(
                drain(&mut o)[0..],
                [Msg::Offer(id + 2, "a.bin".into(), C + 1)]
            );
            // Deleted instead: nothing is offered.
            std::fs::remove_file(h.0.join("jdv-files/a.bin")).unwrap();
            o.on_jdvd(&accept(id + 2, 0));
            assert_eq!(cancels(&pull(&mut o).1), [(id + 2, file::GONE.into())]);
            o.rescan();
            assert_eq!(drain(&mut o), vec![]);
        }
    }

    #[test]
    fn a_rescan_mid_download_keeps_that_offer() {
        let h = Home::new("keep");
        let (mut o, id) = mid_download(&h);
        std::fs::remove_file(h.0.join("jdv-files/a.bin")).unwrap();
        o.rescan();
        assert_eq!(drain(&mut o), vec![], "not withdrawn");
        // The download goes on from the open file to its end and receipt.
        o.on_jdvd(&accept(id, WINDOW));
        let (chunks, rest) = pull(&mut o);
        assert_eq!(chunks.len() as u64, WINDOW / C);
        assert_eq!(rest.len(), 1);
        let sha256 = FileDone::decode(&rest[0].1).unwrap().sha256;
        o.on_jdvd(&accept(id, 2 * WINDOW));
        let name = None;
        o.on_jdvd(&msg(FILE_DONE, FileDone { id, sha256, name }.encode()));
        assert!(o.current.is_none());
        // Then the next rescan withdraws it.
        o.rescan();
        assert_eq!(drain(&mut o), vec![Msg::Gone(id)]);
    }

    #[test]
    fn reset_mid_download_ends_it() {
        let h = Home::new("reset-dl");
        let (mut o, id) = mid_download(&h);
        o.reset();
        assert!(o.current.is_none() && o.next_out().is_none());
        o.on_jdvd(&accept(id, WINDOW));
        assert!(o.next_out().is_none());
        reoffered(&mut o, id, "a.bin");
    }

    #[test]
    fn no_storage_offers_nothing() {
        let mut o = Outbox::new(None);
        o.rescan();
        assert!(o.next_out().is_none());
    }
}
