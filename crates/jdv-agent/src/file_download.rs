//! Download sender, offers (spec/protocol.md §4.4): the protocol side without
//! threads, as file_upload.rs's `UploadReceiver` is. Each listed file of the storage folder is a
//! live server offer.

use std::collections::VecDeque;
#[cfg(unix)]
use std::fs::File;
use std::io::Read;

use jdv_proto::control::{Bstr, Control};
use jdv_proto::file::{
    self, CHUNK, FileAccept, FileCancel, FileChunk, FileDone, FileOffer, MAX_OFFERS, WINDOW,
};
use jdv_proto::message_type::{FILE_ACCEPT, FILE_CANCEL, FILE_CHUNK, FILE_DONE, FILE_OFFER};
use sha2::{Digest, Sha256};

use crate::clipboard_bridge::Out;
use crate::io::Message;
use crate::linux::file_store::{Listed, ReadError, Storage};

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
pub struct DownloadSender {
    store: Option<Storage>,
    offers: Vec<Offer>,
    /// The next even id; never reset, so no id is reused within the agent's life.
    next_id: u64,
    current: Option<Download>,
    out: VecDeque<Out>,
}

impl DownloadSender {
    /// `None` when the storage folder could not be opened: nothing is offered.
    pub fn new(store: Option<Storage>) -> Self {
        DownloadSender {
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
mod tests;
