//! Upload receiver (spec/protocol.md §4.4): the protocol side without threads, as
//! clipboard_bridge.rs's `Clip` is. The storage sits behind `FileStore` so tests can fail its
//! calls.

use std::collections::VecDeque;
use std::io;

use jdv_proto::control::{Bstr, Control};
use jdv_proto::file::{
    self, ACK_EVERY, CHUNK, FileAccept, FileCancel, FileChunk, FileDone, FileOffer, MAX_FILE,
    WINDOW,
};
use jdv_proto::file_name;
use sha2::{Digest, Sha256};

use crate::clipboard_bridge::Out;
use crate::io::Message;
use crate::linux::file_store::CommitError;
#[cfg(unix)]
use crate::linux::file_store::{Partial, Storage};

#[cfg(not(test))]
use jdv_proto::message_type::{FILE_ACCEPT, FILE_CANCEL, FILE_CHUNK, FILE_DONE, FILE_OFFER};
// In tests, also under this module's path, for the tests under `windows/` that still use it.
#[cfg(test)]
pub use jdv_proto::message_type::{FILE_ACCEPT, FILE_CANCEL, FILE_CHUNK, FILE_DONE, FILE_OFFER};
/// Free space an upload must leave on the folder's filesystem (1 GiB, protocol §4.4's floor).
const RESERVE: u64 = 1_073_741_824;

/// The storage calls the receiver makes.
pub trait FileStore {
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

// The old names, for the files under `windows/` that still use them.
#[cfg(any(windows, test))]
pub use FileStore as Store;
#[cfg(test)]
pub use UploadReceiver as Inbox;

#[cfg(unix)]
impl FileStore for Storage {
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
pub struct UploadReceiver<S: FileStore> {
    store: Option<S>,
    current: Option<Upload<S::Part>>,
    out: VecDeque<Out>,
}

impl<S: FileStore> UploadReceiver<S> {
    /// `None` when the storage folder could not be opened: every offer gets `unavailable`.
    pub fn new(store: Option<S>) -> Self {
        UploadReceiver {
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
mod tests;
