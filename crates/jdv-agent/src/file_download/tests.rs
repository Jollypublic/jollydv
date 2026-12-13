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
    fn outbox(&self) -> DownloadSender {
        let euid = rustix::process::geteuid().as_raw();
        DownloadSender::new(Some(Storage::open(&self.0, euid).unwrap()))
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

fn drain(o: &mut DownloadSender) -> Vec<Msg> {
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
    use jdv_proto::local_channel::{self, LocalDirection};
    let ty = local_channel::table(LocalDirection::JdvdToAgent)
        .iter()
        .find(|t| t.id == id);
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
fn offered_one(h: &Home, name: &str, body: &[u8]) -> (DownloadSender, u64) {
    let mut o = h.outbox();
    h.file(name, body);
    o.rescan();
    let id = offered(&drain(&mut o))[0].0;
    (o, id)
}
/// Every message out, chunks as (offset, data), anything else as its type and body.
fn pull(o: &mut DownloadSender) -> (Vec<(u64, Vec<u8>)>, Vec<Out>) {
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
fn mid_download(h: &Home) -> (DownloadSender, u64) {
    let (mut o, id) = offered_one(h, "a.bin", &vec![7; 2 * WINDOW as usize]);
    o.on_jdvd(&accept(id, 0));
    assert_eq!(pull(&mut o).0.len() as u64, WINDOW / C);
    (o, id)
}

/// The next rescan offers `name` again, under an id above `old`, and withdraws nothing.
fn reoffered(o: &mut DownloadSender, old: u64, name: &str) {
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
    let mut o = DownloadSender::new(None);
    o.rescan();
    assert!(o.next_out().is_none());
}
