//! File bridge (spec/protocol.md §4.4): a thread of its own, never the control or
//! frame loop, runs file_upload.rs's `UploadReceiver` and file_download.rs's `DownloadSender`
//! and talks to agent_loop.rs through bounded channels only, as clipboard_bridge.rs does for the
//! clipboard.

use std::collections::VecDeque;
use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, TrySendError, sync_channel};
use std::time::Duration;

use jdv_proto::file;

use crate::clipboard_bridge::Out;
use crate::file_download::DownloadSender;
use crate::file_upload::{FILE_DONE, UploadReceiver};
use crate::io::Message;
use crate::linux::file_store::Storage;

/// Depth of each channel to and from agent_loop.rs.
const DEPTH: usize = 64;
/// How long the bridge waits for agent_loop.rs while attached before it rescans or sends again.
const POLL: Duration = Duration::from_millis(10);
/// The listing is rescanned this often while attached (2 s), in microseconds.
const RESCAN_US: u64 = 2_000_000;

/// What agent_loop.rs tells the bridge.
pub enum Cmd {
    Jdvd(Message),
    /// `start` of this epoch, after `started` is written, and whether file transfer is on (its
    /// `files` isn't false).
    Start(u64, bool),
    Pause,
    Shutdown,
}

/// One message for jdvd, tagged with the epoch it belongs to; agent_loop.rs drops older ones.
pub type Tagged = (u64, Out);

/// agent_loop.rs's ends of the bridge.
pub struct Link {
    pub tx: SyncSender<Cmd>,
    pub rx: Receiver<Tagged>,
    /// Set by agent_loop.rs when `tx` was full and a message was dropped: the transfers end with
    /// `io`.
    pub full: Arc<AtomicBool>,
}

/// Opens (and creates) the storage folder; called at most once, on the bridge's thread.
pub type Opener = Box<dyn FnOnce() -> Result<Storage, String> + Send>;

/// Starts the bridge without storage. It calls `open` at the first `start` while file transfer is
/// on; until then, or when the open fails, every client offer gets
/// `unavailable` and nothing is offered.
pub fn spawn(open: Opener) -> Link {
    spawn_with(open, crate::io::monotonic_us)
}

/// `spawn` with the clock (microseconds) injected.
fn spawn_with(open: Opener, clock: impl Fn() -> u64 + Send + 'static) -> Link {
    let (tx, cmds) = sync_channel(DEPTH);
    let (out, rx) = sync_channel(DEPTH);
    let full = Arc::new(AtomicBool::new(false));
    let flag = full.clone();
    // The bridge is made on its own thread: a Windows host's storage impersonates the user on
    // the thread that holds it, and never leaves that thread.
    std::thread::spawn(move || {
        let mut bridge = Bridge {
            inbox: UploadReceiver::new(None),
            outbox: DownloadSender::new(None),
            open: Some(open),
            epoch: None,
            last_scan: 0,
            pending: None,
        };
        bridge.run(&cmds, &out, &flag, clock);
    });
    Link { tx, rx, full }
}

struct Bridge {
    inbox: UploadReceiver<Storage>,
    outbox: DownloadSender,
    /// The storage opener, until the first `start` with file transfer on takes it.
    open: Option<Opener>,
    /// The current epoch while attached (between `start` and `pause`).
    epoch: Option<u64>,
    last_scan: u64,
    /// A message agent_loop.rs's channel had no room for, sent first next time.
    pending: Option<Tagged>,
}

impl Bridge {
    fn run(
        &mut self,
        cmds: &Receiver<Cmd>,
        out: &SyncSender<Tagged>,
        full: &AtomicBool,
        clock: impl Fn() -> u64,
    ) {
        loop {
            // Paused, there is nothing to send or scan: block until agent_loop.rs says something.
            let mut next = match self.epoch {
                Some(_) => cmds.recv_timeout(POLL),
                None => cmds.recv().map_err(|_| RecvTimeoutError::Disconnected),
            };
            if let Err(RecvTimeoutError::Disconnected) = next {
                break;
            }
            while let Ok(c) = next {
                // Before the message: one sent after a drop finds the transfers already ended.
                self.check_full(full);
                if !self.on(c, clock()) {
                    return;
                }
                next = cmds.try_recv().map_err(|_| RecvTimeoutError::Timeout);
            }
            self.check_full(full);
            let now = clock();
            if self.epoch.is_some() && now.saturating_sub(self.last_scan) >= RESCAN_US {
                self.inbox.tick();
                self.outbox.rescan();
                self.last_scan = now;
            }
            if !self.feed(out) {
                break;
            }
        }
        self.reset(); // a closed channel: the agent is going
    }

    /// One command; false on `shutdown`.
    fn on(&mut self, c: Cmd, now: u64) -> bool {
        if !matches!(c, Cmd::Jdvd(_)) {
            self.reset(); // `start`, `pause` and `shutdown`
        }
        match c {
            // Paused, no client is attached and a file message has nobody to answer.
            Cmd::Jdvd(m) if self.epoch.is_some() => {
                self.inbox.on_jdvd(&m);
                self.outbox.on_jdvd(&m);
            }
            Cmd::Jdvd(_) => {}
            Cmd::Start(epoch, files) => {
                if let Some(open) = self.open.take_if(|_| files) {
                    self.open_storage(open);
                }
                self.epoch = Some(epoch);
                self.outbox.rescan();
                self.last_scan = now;
            }
            Cmd::Pause => self.epoch = None,
            Cmd::Shutdown => return false,
        }
        true
    }

    /// Opens the storage and hands the `UploadReceiver` and `DownloadSender` their handles; a
    /// failed open leaves both without storage, logged once.
    fn open_storage(&mut self, open: Opener) {
        let store = open().map_err(|e| eprintln!("jdv-agent: file storage off: {e}"));
        // A second handle on the same two directory fds, for the `DownloadSender`.
        let dup = |s: Storage| -> io::Result<_> {
            let d = s.try_clone()?;
            Ok((s, d))
        };
        let pair = store.ok().map(dup).transpose();
        let pair = pair.map_err(|e| eprintln!("jdv-agent: file transfer off: {e}"));
        let (up, down) = pair.ok().flatten().unzip();
        self.inbox = UploadReceiver::new(up);
        self.outbox = DownloadSender::new(down);
    }

    /// A message to the bridge was dropped: both transfers end with `io`.
    fn check_full(&mut self, full: &AtomicBool) {
        if full.swap(false, Ordering::SeqCst) {
            self.inbox.fail(file::IO);
            self.outbox.fail(file::IO);
        }
    }

    fn reset(&mut self) {
        self.inbox.reset();
        self.outbox.reset();
        self.pending = None;
    }

    /// Hands messages to `out`, the upload's first, until it is full; false once agent_loop.rs has
    /// gone. A stored upload's receipt is followed by a rescan, so the new file is offered.
    fn feed(&mut self, out: &SyncSender<Tagged>) -> bool {
        let epoch = self.epoch.unwrap_or_default(); // paused, nothing is queued: `reset` cleared it
        while let Some(m) = (self.pending.take()).or_else(|| Some(epoch).zip(self.next_out())) {
            match out.try_send(m) {
                Ok(()) => {}
                Err(TrySendError::Full(m)) => {
                    self.pending = Some(m);
                    return true;
                }
                Err(TrySendError::Disconnected(_)) => return false,
            }
        }
        true
    }

    fn next_out(&mut self) -> Option<Out> {
        let m = self.inbox.next_out();
        if m.as_ref().is_some_and(|m| m.0 == FILE_DONE) {
            self.outbox.rescan();
        }
        m.or_else(|| self.outbox.next_out())
    }
}

/// Protocol §1.1: the bridge's file messages written a second, other than `file_chunk`s and acks.
/// jdvd drops the agent's over 200 in any second (spec/local-channel.md §2); two of these fixed
/// seconds never exceed that.
pub const PER_SECOND: u32 = 100;
/// Held messages beyond which agent_loop.rs stops taking from the bridge. A rescan gives at most 64
/// withdrawals and 64 offers, so this fills only under a flood the client keeps up.
const HELD: usize = 2 * DEPTH;
const SECOND_US: u64 = 1_000_000;

/// What agent_loop.rs writes from the bridge (protocol §1.1): at most `PER_SECOND` messages a
/// second other than chunks and acks (`file_accept`s with an offset past 0), in order; the rest
/// wait for the next second. Chunks are bounded by the window and acks by one per `ACK_EVERY`
/// stored, so neither is ever held, nor queued behind a held message.
#[derive(Default)]
pub struct Limiter {
    /// The current second's start and the messages counted in it.
    second: Option<(u64, u32)>,
    held: VecDeque<Tagged>,
}

impl Limiter {
    /// Hands `write` the held messages whose turn has come, then what `rx` has, holding those over
    /// the cap; at `HELD` held it leaves the rest in `rx`.
    pub fn drain<E>(
        &mut self,
        rx: &Receiver<Tagged>,
        now: u64,
        mut write: impl FnMut(Tagged) -> Result<(), E>,
    ) -> Result<(), E> {
        if self
            .second
            .is_some_and(|(t, _)| now.saturating_sub(t) >= SECOND_US)
        {
            self.second = None;
        }
        while !self.held.is_empty() && self.count(now) {
            write(self.held.pop_front().expect("not empty"))?;
        }
        while self.held.len() < HELD {
            let Ok(m) = rx.try_recv() else { break };
            // An other behind a held one waits too, so the others keep their order.
            if exempt(&m.1) || (self.held.is_empty() && self.count(now)) {
                write(m)?;
            } else {
                self.held.push_back(m);
            }
        }
        Ok(())
    }

    /// Counts one message in the second; false when the second's `PER_SECOND` are spent.
    fn count(&mut self, now: u64) -> bool {
        let (_, n) = self.second.get_or_insert((now, 0));
        if *n >= PER_SECOND {
            return false;
        }
        *n += 1;
        true
    }
}

/// A chunk, or one of the bridge's acks: a `file_accept` with an offset past 0.
fn exempt((ty, body): &Out) -> bool {
    use crate::file_upload::{FILE_ACCEPT, FILE_CHUNK};
    use jdv_proto::control::Control;
    let ack = || file::FileAccept::decode(body).is_ok_and(|a| a.offset.unwrap_or(0) > 0);
    *ty == FILE_CHUNK || (*ty == FILE_ACCEPT && ack())
}

#[cfg(test)]
mod tests;
