//! The file relay's per-transfer checks (protocol §4.4). No I/O and no
//! filesystem access: jdvd decodes each file message with [`crate::file`], passes it here with `now`, and
//! forwards the re-encoded body only on [`Verdict::Forward`].
//!
//! Per transfer: the accept and the chunk sequence, progress acks, `file_cancel`, the stall, `file_done`,
//! the receipt and the audit [`Record`]. [`FileRelay`], the connection's policy over its transfers, takes
//! the raw bodies and returns [`Action`]s: uploads, the agent's offers and downloads, the stall timer,
//! jdvd's own cancel and the detach, the rate caps and the session's quota.

use std::fmt;
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};

use crate::control::Control;
use crate::file_name;
use crate::file_quota::Quota;

use crate::file::{
    ACK_EVERY, BAD_HASH, BAD_NAME, BUSY, CANCELLED, CHUNK, DENIED, EXISTS, FileAccept, FileCancel,
    FileChunk, FileDone, FileOffer, GONE, IO, MAX_FILE, MAX_OFFERS, NO_SPACE, QUOTA, SEQUENCE,
    SPACE_FLOOR, STALL_SECS, TIMEOUT, TOO_LARGE, UNAVAILABLE, WINDOW, quota_cancel,
};

/// At most one audit line a minute for the agent's dropped file messages, and for the client's
/// refused offers folded.
const SUMMARY_EVERY: Duration = Duration::from_secs(60);

/// The refused client offers that get their own Record in a `SUMMARY_EVERY` window; past
/// that they are folded.
const RECORDED_REFUSALS: u32 = 10;

/// The client's file messages a second other than chunks and full acks; over it,
/// `bad_message`.
pub const CLIENT_PER_SECOND: u32 = 100;

/// The client's ignored file messages a second; over it, `bad_message`.
pub const IGNORED_PER_SECOND: u32 = 100;

/// A second's cap on the agent's file messages other than chunks and the upload's
/// acks advancing ≥ 262144 bytes or to all the bytes sent; over it, dropped and counted.
pub const AGENT_PER_SECOND: u32 = 200;

/// A fixed one-second window of counted messages: its start and the count in it.
#[derive(Debug, Default)]
struct Rate(Option<(Instant, u32)>);

impl Rate {
    /// Counts one message at `now`; true when it is over `cap` in its second.
    fn over(&mut self, now: Instant, cap: u32) -> bool {
        self.over_in(now, cap, Duration::from_secs(1))
    }

    /// As [`Rate::over`], in a window `len` long from its first message.
    fn over_in(&mut self, now: Instant, cap: u32, len: Duration) -> bool {
        if self
            .0
            .is_some_and(|(t, _)| now.saturating_duration_since(t) >= len)
        {
            self.0 = None;
        }
        let (_, n) = self.0.get_or_insert((now, 0));
        *n = n.saturating_add(1);
        *n > cap
    }
}

/// A count written as one audit line at most once every `SUMMARY_EVERY`.
#[derive(Debug, Default)]
struct Tally {
    n: u64,
    /// When the last line was written.
    last: Option<Instant>,
}

impl Tally {
    fn add(&mut self) {
        self.n = self.n.saturating_add(1);
    }

    /// The count, taken, when it is non-zero and the line is due at `now` (or `now_anyway`).
    fn take(&mut self, now: Instant, now_anyway: bool) -> Option<u64> {
        let due = now_anyway
            || self
                .last
                .is_none_or(|t| now.saturating_duration_since(t) >= SUMMARY_EVERY);
        if self.n == 0 || !due {
            return None;
        }
        self.last = Some(now);
        Some(std::mem::take(&mut self.n))
    }
}

/// The outcome of a transfer that ended with its receipt (the audit line's `outcome=done`).
pub const DONE: &str = "done";

/// The outcome of a transfer its connection's detach ended; not a `file_cancel` reason, never sent.
pub const DETACHED: &str = "detached";

/// The `file_cancel` reasons; any other reads as [`CANCELLED`].
const REASONS: [&str; 15] = [
    CANCELLED,
    BAD_NAME,
    TOO_LARGE,
    EXISTS,
    NO_SPACE,
    SPACE_FLOOR,
    BUSY,
    SEQUENCE,
    BAD_HASH,
    TIMEOUT,
    GONE,
    IO,
    DENIED,
    UNAVAILABLE,
    QUOTA,
];

/// A `file_cancel` reason as `REASONS` reads it.
pub fn reason(r: &str) -> &'static str {
    REASONS.into_iter().find(|k| *k == r).unwrap_or(CANCELLED)
}

/// A decoded file message, borrowed so a chunk's data is never copied.
#[derive(Debug, Clone, Copy)]
pub enum Msg<'a> {
    Offer(&'a FileOffer),
    Accept(&'a FileAccept),
    Chunk(&'a FileChunk),
    Done(&'a FileDone),
    Cancel(&'a FileCancel),
}

impl Msg<'_> {
    fn id(&self) -> u64 {
        match self {
            Msg::Offer(m) => m.id,
            Msg::Accept(m) => m.id,
            Msg::Chunk(m) => m.id,
            Msg::Done(m) => m.id,
            Msg::Cancel(m) => m.id,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Send the message on to the other side. `full_ack` is true only for a progress `file_accept` that
    /// advanced the offset by at least `ACK_EVERY` or to all the bytes sent (the client's rate cap counts the others).
    Forward { full_ack: bool },
    /// Send nothing; the transfer goes on.
    Ignore,
    /// End the transfer with `file_cancel` to both sides with this reason (a [`crate::file`] constant).
    Cancel(&'static str),
    /// The message was a `file_cancel`: the transfer is over with this reason, read as `reason` says. Send the
    /// other side a `file_cancel` with it.
    Ended(&'static str),
    /// The message was the receiver's receipt, its hash equal to the sender's: forward it; the transfer is
    /// over with [`DONE`].
    Done,
}

/// Any forwarded message but a full progress ack.
const FORWARD: Verdict = Verdict::Forward { full_ack: false };

/// One transfer, an upload or a download: the same rules hold in either direction.
#[derive(Debug)]
pub struct Transfer {
    id: u64,
    name: String,
    size: u64,
    accepted: bool,
    /// Bytes the sender has sent, the next chunk's `offset`.
    sent: u64,
    /// The receiver's last acknowledged offset.
    acked: u64,
    /// The hash of the sender's `file_done`, once it has been sent.
    sha256: Option<Vec<u8>>,
    /// jdvd's own hash of the chunks it forwarded.
    relayed: Sha256,
    /// The name the accepted receipt gave the stored file; only an upload's has one.
    stored: Option<String>,
    /// When the offer arrived, for the Record's milliseconds.
    started: Instant,
    /// When the last message for this transfer arrived.
    last: Instant,
    /// [`DONE`] or the reason it ended with, once it has; every later message is ignored.
    ended: Option<&'static str>,
}

/// Which way the file goes, read from the offer's id: odd from the client, even from the server (§4.4 Ids).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    Upload,
    Download,
}

impl fmt::Display for Direction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Direction::Upload => "upload",
            Direction::Download => "download",
        })
    }
}

/// The audit line for one ended transfer; its `Display` is the line jdvd writes to `jdv::file`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    pub session: String,
    pub user: String,
    pub direction: Direction,
    pub name: String,
    /// The name the receipt says the upload was stored as, `None` (written `-`) if none did.
    pub stored: Option<String>,
    pub size: u64,
    /// Bytes the sender sent.
    pub bytes: u64,
    /// The sender's hash in lowercase hex, `None` (written `-`) if its `file_done` never came.
    pub sha256: Option<String>,
    /// jdvd's own hash of the bytes it forwarded, in lowercase hex: `None` (written `-`) unless the
    /// transfer was accepted and every byte went through, the last to a client queue that took it.
    pub relay_sha256: Option<String>,
    /// [`DONE`], a [`crate::file`] reason, or `detached`.
    pub outcome: &'static str,
    /// From the offer to the end.
    pub ms: u64,
}

impl fmt::Display for Record {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "file session={} user=\"{}\" dir={} name=\"{}\" ",
            self.session,
            self.user.escape_debug(),
            self.direction,
            self.name.escape_debug(),
        )?;
        match &self.stored {
            Some(s) => write!(f, "stored=\"{}\" ", s.escape_debug())?,
            None => f.write_str("stored=- ")?,
        }
        write!(
            f,
            "size={} bytes={} sha256={} relay_sha256={} outcome={} ms={}",
            self.size,
            self.bytes,
            self.sha256.as_deref().unwrap_or("-"),
            self.relay_sha256.as_deref().unwrap_or("-"),
            self.outcome,
            self.ms,
        )
    }
}

/// Lowercase hex.
fn hex(b: &[u8]) -> String {
    b.iter().map(|b| format!("{b:02x}")).collect()
}

impl Transfer {
    /// From an offer the caller has already checked (its name, `MAX_FILE`, one in flight).
    pub fn new(offer: &FileOffer, now: Instant) -> Self {
        Transfer {
            id: offer.id,
            name: offer.name.clone(),
            size: offer.size,
            accepted: false,
            sent: 0,
            acked: 0,
            sha256: None,
            relayed: Sha256::new(),
            stored: None,
            started: now,
            last: now,
            ended: None,
        }
    }

    pub fn direction(&self) -> Direction {
        if self.id % 2 == 1 {
            Direction::Upload
        } else {
            Direction::Download
        }
    }

    /// Ends the transfer with `outcome` unless it has already ended (a [`Verdict::Done`] or
    /// [`Verdict::Ended`] keeps its own), and returns its audit Record. For a [`Verdict::Cancel`], a
    /// stall, a refused offer or a detach, `outcome` is the reason.
    pub fn finish(
        &mut self,
        outcome: &'static str,
        session: &str,
        user: &str,
        now: Instant,
    ) -> Record {
        let outcome = *self.ended.get_or_insert(outcome);
        let ms = now.saturating_duration_since(self.started).as_millis();
        Record {
            session: session.into(),
            user: user.into(),
            direction: self.direction(),
            name: self.name.clone(),
            stored: self.stored.clone(),
            size: self.size,
            bytes: self.sent,
            sha256: self.sha256.as_deref().map(hex),
            relay_sha256: (self.accepted && self.sent == self.size)
                .then(|| hex(&self.relayed.clone().finalize())),
            outcome,
            ms: u64::try_from(ms).unwrap_or(u64::MAX),
        }
    }

    pub fn id(&self) -> u64 {
        self.id
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn size(&self) -> u64 {
        self.size
    }

    /// Bytes sent so far.
    pub fn sent(&self) -> u64 {
        self.sent
    }

    pub fn accepted(&self) -> bool {
        self.accepted
    }

    /// When the last message for this transfer arrived.
    pub fn last(&self) -> Instant {
        self.last
    }

    /// The hash of the sender's `file_done`, once it has been sent.
    pub fn sha256(&self) -> Option<&[u8]> {
        self.sha256.as_deref()
    }

    /// [`DONE`] after the receipt, or the reason of the `file_cancel` that ended the transfer. A
    /// [`Verdict::Cancel`] isn't recorded here: the caller ends the transfer itself.
    pub fn ended(&self) -> Option<&'static str> {
        self.ended
    }

    /// `STALL_SECS` without a message, for a transfer that hasn't ended.
    pub fn stalled(&self, now: Instant) -> bool {
        self.ended.is_none()
            && now.saturating_duration_since(self.last) >= Duration::from_secs(STALL_SECS)
    }

    /// Either side's `file_cancel` ends the transfer with its reason.
    fn cancel(&mut self, c: &FileCancel) -> Verdict {
        let r = reason(&c.reason);
        self.ended = Some(r);
        Verdict::Ended(r)
    }

    /// §4.4 Window: a progress ack advances the offset, never past the bytes sent.
    fn ack(&mut self, a: &FileAccept) -> Verdict {
        let offset = a.offset.unwrap_or(0);
        if offset == self.acked {
            return Verdict::Ignore;
        }
        if offset < self.acked || offset > self.sent {
            return Verdict::Cancel(SEQUENCE);
        }
        let full_ack = self.full_ack(offset);
        self.acked = offset;
        Verdict::Forward { full_ack }
    }

    /// Whether a progress ack to `offset` would be forwarded as advancing the offset by at least
    /// `ACK_EVERY` or to all the bytes sent, the acks the rate cap doesn't count.
    pub fn full_ack(&self, offset: u64) -> bool {
        self.accepted
            && self.ended.is_none()
            && offset > self.acked
            && offset <= self.sent
            && (offset - self.acked >= ACK_EVERY || offset == self.sent)
    }

    /// A message from the offer's receiver.
    pub fn from_receiver(&mut self, msg: Msg<'_>, now: Instant) -> Verdict {
        if msg.id() != self.id || self.ended.is_some() {
            return Verdict::Ignore;
        }
        self.last = now;
        match msg {
            Msg::Accept(a) if !self.accepted => {
                if a.offset.unwrap_or(0) != 0 {
                    // An offset beyond the 0 bytes sent (§4.4 Window).
                    return Verdict::Cancel(SEQUENCE);
                }
                self.accepted = true;
                FORWARD
            }
            Msg::Accept(a) => self.ack(a),
            Msg::Cancel(c) => self.cancel(c),
            Msg::Done(d) => self.receipt(d),
            // Only the sender sends chunks.
            Msg::Chunk(_) => Verdict::Cancel(SEQUENCE),
            Msg::Offer(_) => Verdict::Ignore,
        }
    }

    /// A message from the offer's sender.
    pub fn from_sender(&mut self, msg: Msg<'_>, now: Instant) -> Verdict {
        if msg.id() != self.id || self.ended.is_some() {
            return Verdict::Ignore;
        }
        self.last = now;
        match msg {
            Msg::Chunk(c) => self.chunk(c),
            Msg::Cancel(c) => self.cancel(c),
            Msg::Done(d) => self.done(d),
            // Only the receiver accepts.
            Msg::Accept(_) => Verdict::Cancel(SEQUENCE),
            Msg::Offer(_) => Verdict::Ignore,
        }
    }

    /// §4.4 Order: the sender's `file_done` once, after the accept, with all `size` bytes sent.
    fn done(&mut self, d: &FileDone) -> Verdict {
        if !self.accepted || self.sent != self.size || self.sha256.is_some() {
            return Verdict::Cancel(SEQUENCE);
        }
        self.sha256 = Some(d.sha256.0.clone());
        FORWARD
    }

    /// The receipt, only after the sender's `file_done`, with its hash and, if it names the stored
    /// file, a name `file_name::check` allows.
    fn receipt(&mut self, d: &FileDone) -> Verdict {
        let Some(sent) = &self.sha256 else {
            return Verdict::Cancel(SEQUENCE);
        };
        if d.sha256.0 != *sent {
            return Verdict::Cancel(BAD_HASH);
        }
        if d.name
            .as_deref()
            .is_some_and(|n| file_name::check(n).is_err())
        {
            return Verdict::Cancel(BAD_NAME);
        }
        self.stored = d.name.clone();
        self.ended = Some(DONE);
        Verdict::Done
    }

    /// §4.4 Order and Window: after the accept, from the bytes sent so far, exactly `CHUNK` bytes except
    /// the last, which carries 1..=`CHUNK` and ends at `size`, never more than `WINDOW` beyond the ack.
    fn chunk(&mut self, c: &FileChunk) -> Verdict {
        let len = c.data.0.len();
        let end = self.sent.saturating_add(len as u64);
        let sized = len == CHUNK || ((1..=CHUNK).contains(&len) && end == self.size);
        if !self.accepted
            || c.offset != self.sent
            || !sized
            || end > self.size
            || end > self.acked.saturating_add(WINDOW)
        {
            return Verdict::Cancel(SEQUENCE);
        }
        self.sent = end;
        self.relayed.update(&c.data.0);
        FORWARD
    }
}

/// The file-channel message types (protocol §2).
pub const FILE_OFFER: u16 = 0x0500;
pub const FILE_ACCEPT: u16 = 0x0501;
pub const FILE_CHUNK: u16 = 0x0502;
pub const FILE_DONE: u16 = 0x0503;
pub const FILE_CANCEL: u16 = 0x0504;

/// What jdvd does with one file message; [`FileRelay`] returns them in order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// Send this type and re-encoded body to the agent.
    ToAgent(u16, Vec<u8>),
    /// Send this type and re-encoded body to the client.
    ToClient(u16, Vec<u8>),
    /// Close the client with `error bad_message` (protocol §1.1).
    BadMessage,
    /// The agent broke a fatal rule (local-channel §2).
    AgentFatal,
    /// A transfer or a refused offer ended: write its audit line.
    Record(Record),
    /// Write this audit line, the count of the agent's dropped file messages or of the client's
    /// refused offers folded, or the quota's "reached" line, to `jdv::file`.
    Summary(String),
    /// Nothing sent: the message named no live offer or transfer, or changed nothing (the client's rate cap counts these).
    Ignored,
}

/// A decoded file message, owned.
enum Body {
    Offer(FileOffer),
    Accept(FileAccept),
    Chunk(FileChunk),
    Done(FileDone),
    Cancel(FileCancel),
}

impl Body {
    fn decode(ty: u16, body: &[u8]) -> Option<Body> {
        match ty {
            FILE_OFFER => FileOffer::decode(body).ok().map(Body::Offer),
            FILE_ACCEPT => FileAccept::decode(body).ok().map(Body::Accept),
            FILE_CHUNK => FileChunk::decode(body).ok().map(Body::Chunk),
            FILE_DONE => FileDone::decode(body).ok().map(Body::Done),
            FILE_CANCEL => FileCancel::decode(body).ok().map(Body::Cancel),
            _ => None,
        }
    }

    fn msg(&self) -> Msg<'_> {
        match self {
            Body::Offer(m) => Msg::Offer(m),
            Body::Accept(m) => Msg::Accept(m),
            Body::Chunk(m) => Msg::Chunk(m),
            Body::Done(m) => Msg::Done(m),
            Body::Cancel(m) => Msg::Cancel(m),
        }
    }

    /// The re-encoded body: unknown keys are not carried.
    fn encode(&self) -> Vec<u8> {
        match self {
            Body::Offer(m) => m.encode(),
            Body::Accept(m) => m.encode(),
            Body::Chunk(m) => m.encode(),
            Body::Done(m) => m.encode(),
            Body::Cancel(m) => m.encode(),
        }
    }
}

fn cancel_body(id: u64, reason: &str) -> Vec<u8> {
    let reason = reason.into();
    FileCancel { id, reason }.encode()
}

/// One attached connection's file state: fresh at each attach.
#[derive(Debug)]
pub struct FileRelay {
    session: String,
    user: String,
    /// `jdvd --file-transfer`.
    enabled: bool,
    /// The client's offer, pending until the agent accepts it, then in flight: one at a time.
    upload: Option<Transfer>,
    /// The agent's live offers, at most `MAX_OFFERS`; an offer stays live after its download's receipt.
    offers: Vec<FileOffer>,
    /// The download in flight, from the client's accept of a live offer: one at a time.
    download: Option<Transfer>,
    /// Agent file messages dropped since their last [`Action::Summary`].
    dropped: Tally,
    /// The client's refused offers in the current window, and those past `RECORDED_REFUSALS` in it,
    /// folded since their last [`Action::Summary`].
    refusals: Rate,
    folded: Tally,
    /// The session's quota, handed from one attach's relay to the next.
    quota: Quota,
    /// The client's counted file messages, its ignored ones, and the agent's file messages
    /// other than chunks and the upload's acks advancing ≥ 262144 bytes or to all the bytes sent.
    client_rate: Rate,
    client_ignored: Rate,
    agent_rate: Rate,
}

impl FileRelay {
    pub fn new(session: &str, user: &str, enabled: bool) -> Self {
        FileRelay {
            session: session.into(),
            user: user.into(),
            enabled,
            upload: None,
            offers: Vec::new(),
            download: None,
            dropped: Tally::default(),
            refusals: Rate::default(),
            folded: Tally::default(),
            quota: Quota::default(),
            client_rate: Rate::default(),
            client_ignored: Rate::default(),
            agent_rate: Rate::default(),
        }
    }

    /// This relay with the session's quota `q`, taken from the relay before it.
    pub fn with_quota(mut self, q: Quota) -> Self {
        self.quota = q;
        self
    }

    /// The session's quota, taken for the next relay; this one is left an empty one.
    pub fn take_quota(&mut self) -> Quota {
        std::mem::take(&mut self.quota)
    }

    /// Drops the agent's offer `id` as if it had never been made (one the client's queue refused).
    pub fn forget(&mut self, id: u64) {
        self.withdraw(id);
    }

    /// Each transfer `STALL_SECS` without a message is cancelled `timeout` to both sides, with its
    /// Record; then the summary of the agent's messages dropped since the last one, and its fold
    /// line of the client's refused offers, each once a minute is up (never at once: only `detach`
    /// writes them early).
    pub fn tick(&mut self, now: Instant) -> Vec<Action> {
        let mut out = Vec::new();
        for d in [Direction::Upload, Direction::Download] {
            let slot = self.slot(d == Direction::Upload);
            if slot.as_ref().is_some_and(|t| t.stalled(now)) {
                out.extend(self.cancel(d, TIMEOUT, now, None));
            }
        }
        out.extend(self.summary(now, false));
        out.extend(self.fold(now, false));
        out
    }

    /// jdvd's own cancel (a client queue that refused the transfer's message: `io`): ends the transfer
    /// going `d`, if any, with `reason` to both sides and its Record; a download's offer is withdrawn
    /// as well. `refused` is the type of the message the client's queue refused, if that is why: a
    /// refused chunk never reached the client, so the Record has no `relay_sha256`.
    pub fn cancel(
        &mut self,
        d: Direction,
        reason: &'static str,
        now: Instant,
        refused: Option<u16>,
    ) -> Vec<Action> {
        let Some(mut t) = self.slot(d == Direction::Upload).take() else {
            return Vec::new();
        };
        let id = t.id();
        self.withdraw(id);
        let mut rec = t.finish(reason, &self.session, &self.user, now);
        if refused == Some(FILE_CHUNK) {
            rec.relay_sha256 = None;
        }
        vec![
            Action::ToClient(FILE_CANCEL, cancel_body(id, reason)),
            Action::ToAgent(FILE_CANCEL, cancel_body(id, reason)),
            Action::Record(rec),
        ]
    }

    /// The connection is gone. Every transfer ends with [`DETACHED`] and its Record, and the offers
    /// with it; nothing is sent (the agent's `pause` discards its side). The agent's pending
    /// dropped-message line, then the client's pending fold line of refused offers, are written at
    /// once, as `tick` and `drop_agent` write theirs only when a minute is up.
    pub fn detach(&mut self, now: Instant) -> Vec<Action> {
        self.offers.clear();
        let mut out: Vec<_> = [self.upload.take(), self.download.take()]
            .into_iter()
            .flatten()
            .map(|mut t| Action::Record(t.finish(DETACHED, &self.session, &self.user, now)))
            .collect();
        out.extend(self.summary(now, true));
        out.extend(self.fold(now, true));
        out
    }

    /// The agent ended under a client that stays attached (a console host's sign-out): each
    /// transfer ends `io` and each other live offer is withdrawn `gone`, to the client alone, with each transfer's
    /// Record. Nothing goes to the agent, which is gone.
    pub fn agent_ended(&mut self, now: Instant) -> Vec<Action> {
        let mut out = Vec::new();
        for mut t in [self.upload.take(), self.download.take()]
            .into_iter()
            .flatten()
        {
            self.withdraw(t.id());
            out.push(Action::ToClient(FILE_CANCEL, cancel_body(t.id(), IO)));
            out.push(Action::Record(t.finish(IO, &self.session, &self.user, now)));
        }
        let offers = std::mem::take(&mut self.offers);
        out.extend(
            offers
                .iter()
                .map(|o| Action::ToClient(FILE_CANCEL, cancel_body(o.id, GONE))),
        );
        out
    }

    fn live(&self, id: u64) -> bool {
        self.offers.iter().any(|o| o.id == id)
    }

    fn withdraw(&mut self, id: u64) {
        self.offers.retain(|o| o.id != id);
    }

    fn slot(&mut self, upload: bool) -> &mut Option<Transfer> {
        if upload {
            &mut self.upload
        } else {
            &mut self.download
        }
    }

    /// An agent offer: forwarded to the client and kept live, or dropped and counted.
    fn server_offer(&mut self, o: &FileOffer, now: Instant, epoch_open: bool) -> Vec<Action> {
        let drop = !epoch_open
            || file_name::check(&o.name).is_err()
            || o.size > MAX_FILE
            || self.live(o.id)
            || self.offers.len() >= MAX_OFFERS;
        if drop {
            return self.drop_agent(now);
        }
        self.offers.push(o.clone());
        vec![Action::ToClient(FILE_OFFER, o.encode())]
    }

    /// Counts a dropped agent message, with the summary line at most once a minute.
    fn drop_agent(&mut self, now: Instant) -> Vec<Action> {
        self.dropped.add();
        let mut out = vec![Action::Ignored];
        out.extend(self.summary(now, false));
        out
    }

    /// The audit line for the agent's dropped messages, if there are any and a minute has passed since
    /// the last, or at once when `detached`.
    fn summary(&mut self, now: Instant, detached: bool) -> Option<Action> {
        let n = self.dropped.take(now, detached)?;
        let line = format!("agent[{}]: {n} file messages dropped", self.session);
        Some(Action::Summary(line))
    }

    /// The fold line for the client's refused offers past `RECORDED_REFUSALS` a minute, if there
    /// are any and a minute has passed since the last, or at once when `detached`.
    fn fold(&mut self, now: Instant, detached: bool) -> Option<Action> {
        let n = self.folded.take(now, detached)?;
        let line = format!("client[{}]: {n} refused file offers folded", self.session);
        Some(Action::Summary(line))
    }

    /// A refused client offer's, or quota-refused client accept's, Record; past `RECORDED_REFUSALS` in
    /// its minute none, and it is folded.
    fn refusal(&mut self, mut t: Transfer, r: &'static str, now: Instant) -> Option<Action> {
        if self.refusals.over_in(now, RECORDED_REFUSALS, SUMMARY_EVERY) {
            self.folded.add();
            return None;
        }
        Some(Action::Record(t.finish(r, &self.session, &self.user, now)))
    }

    /// A quota refusal of transfer `id` of `size` bytes: the client's cancel with its retry time
    /// (`retry_s`), and the session's "reached" line when it is due, which the
    /// caller puts last, outside the fold.
    fn quota_refused(&mut self, id: u64, size: u64, now: Instant) -> (Action, Option<Action>) {
        let retry_s = self.quota.retry_s(now, size);
        let cancel = Action::ToClient(FILE_CANCEL, quota_cancel(id, retry_s));
        let reached = self.quota.reached(now).then(|| {
            let (q, l) = (&self.quota, self.quota.limits());
            Action::Summary(format!(
                "file quota session={} user=\"{}\" reached held={} held_bytes={} limit={} \
                 limit_bytes={} retry_s={retry_s}",
                self.session,
                self.user.escape_debug(),
                q.held(),
                q.bytes(),
                l.transfers(),
                l.bytes(),
            ))
        });
        (cancel, reached)
    }

    /// A client accept of a live offer other than the download's: starts that download, counted by the
    /// quota, or, while one is in flight (`busy`, uncounted) or over the quota, cancels it to both sides,
    /// withdraws the offer and records it, a `quota` one through the fold.
    fn start(&mut self, m: &Body, now: Instant) -> Option<Vec<Action>> {
        let Body::Accept(a) = m else { return None };
        if self.download.as_ref().is_some_and(|t| t.id() == a.id) {
            return None;
        }
        let mut t = Transfer::new(self.offers.iter().find(|o| o.id == a.id)?, now);
        let r = if self.download.is_some() {
            BUSY
        } else if self.quota.take(now, t.size()) {
            self.download = Some(t);
            return None;
        } else {
            QUOTA
        };
        self.withdraw(a.id);
        let (client, reached) = if r == BUSY {
            (Action::ToClient(FILE_CANCEL, cancel_body(a.id, r)), None)
        } else {
            self.quota_refused(a.id, t.size(), now)
        };
        let mut out = vec![client, Action::ToAgent(FILE_CANCEL, cancel_body(a.id, r))];
        if r == BUSY {
            out.push(Action::Record(t.finish(
                BUSY,
                &self.session,
                &self.user,
                now,
            )));
        } else {
            out.extend(self.refusal(t, QUOTA, now));
        }
        out.extend(reached);
        Some(out)
    }

    /// Whether `m` is a full progress ack (`Transfer::full_ack`) of the live upload, or download, the
    /// acks neither side's rate cap counts.
    fn full_ack(&self, m: &Body, upload: bool) -> bool {
        let Body::Accept(a) = m else { return false };
        let t = if upload { &self.upload } else { &self.download };
        t.as_ref()
            .is_some_and(|t| t.id() == a.id && t.full_ack(a.offset.unwrap_or(0)))
    }

    /// A message naming no transfer: the agent's `file_cancel` of a live offer withdraws it; anything
    /// else, a client's cancel of an offer it hasn't accepted included, is ignored.
    fn no_transfer(&mut self, m: &Body, from_client: bool) -> Vec<Action> {
        match m {
            Body::Cancel(c) if !from_client && self.live(c.id) => {
                self.withdraw(c.id);
                let body = cancel_body(c.id, reason(&c.reason));
                vec![Action::ToClient(FILE_CANCEL, body)]
            }
            _ => vec![Action::Ignored],
        }
    }

    /// One client file message of type `ty`. Over `CLIENT_PER_SECOND` messages a second other than
    /// chunks and full acks, or over `IGNORED_PER_SECOND` ignored ones, is `bad_message`.
    pub fn from_client(&mut self, ty: u16, b: &[u8], now: Instant) -> Vec<Action> {
        let Some(mut m) = Body::decode(ty, b) else {
            return vec![Action::BadMessage];
        };
        // The client acks only downloads.
        let exempt = matches!(m, Body::Chunk(_)) || self.full_ack(&m, false);
        if !exempt && self.client_rate.over(now, CLIENT_PER_SECOND) {
            return vec![Action::BadMessage];
        }
        let out = match &mut m {
            Body::Offer(o) => self.offer(o, now),
            Body::Done(d) => {
                // Only the agent's receipt for an upload names the stored file.
                d.name = None;
                self.step(ty, &m, true, now)
            }
            _ => self.step(ty, &m, true, now),
        };
        if out == [Action::Ignored] && self.client_ignored.over(now, IGNORED_PER_SECOND) {
            return vec![Action::BadMessage];
        }
        out
    }

    /// One agent file message of type `ty`; `epoch_open` is whether the agent's epoch has started.
    pub fn from_agent(&mut self, ty: u16, b: &[u8], now: Instant, epoch_open: bool) -> Vec<Action> {
        let Some(mut m) = Body::decode(ty, b) else {
            return vec![Action::AgentFatal];
        };
        match &m {
            // An agent offer with an odd id: fatal, as for clipboard.
            Body::Offer(o) if !o.id.is_multiple_of(2) => return vec![Action::AgentFatal],
            // Chunks and the upload's full acks pass; over the cap, the rest is dropped and
            // counted. The agent acks only uploads.
            Body::Chunk(_) => {}
            _ if self.full_ack(&m, true) => {}
            _ if self.agent_rate.over(now, AGENT_PER_SECOND) => return self.drop_agent(now),
            _ => {}
        }
        match &mut m {
            Body::Offer(o) if self.enabled => return self.server_offer(o, now, epoch_open),
            // Only the agent's receipt for an upload names the stored file.
            Body::Done(d) if d.id.is_multiple_of(2) => d.name = None,
            _ => {}
        }
        // Dropped outside an open epoch (local-channel §3) or with transfers off.
        if !epoch_open || !self.enabled {
            return vec![Action::Ignored];
        }
        self.step(ty, &m, false, now)
    }

    /// A client offer: an even id is `bad_message`; a refused one is answered, never
    /// forwarded, and recorded, or past `RECORDED_REFUSALS` in its minute folded. The
    /// order: `denied` (uncounted), a full quota (`quota`, uncounted), `bad_name`, `too_large` and
    /// `busy` (each counted, 0 bytes), then the size past the quota's bytes (`quota`, uncounted); a
    /// forwarded offer counts its size.
    fn offer(&mut self, o: &FileOffer, now: Instant) -> Vec<Action> {
        if o.id.is_multiple_of(2) {
            return vec![Action::BadMessage];
        }
        let counted = [
            (file_name::check(&o.name).is_err(), BAD_NAME),
            (o.size > MAX_FILE, TOO_LARGE),
            (self.upload.is_some(), BUSY),
        ];
        let refused = if !self.enabled {
            Some(DENIED)
        } else if self.quota.full(now) {
            Some(QUOTA)
        } else if let Some((_, r)) = counted.into_iter().find(|(no, _)| *no) {
            // Not full, so a 0-byte take passes.
            self.quota.take(now, 0);
            Some(r)
        } else if !self.quota.take(now, o.size) {
            Some(QUOTA)
        } else {
            None
        };
        if let Some(r) = refused {
            let (cancel, reached) = if r == QUOTA {
                self.quota_refused(o.id, o.size, now)
            } else {
                (Action::ToClient(FILE_CANCEL, cancel_body(o.id, r)), None)
            };
            let rec = self.refusal(Transfer::new(o, now), r, now);
            return [cancel].into_iter().chain(rec).chain(reached).collect();
        }
        self.upload = Some(Transfer::new(o, now));
        vec![Action::ToAgent(FILE_OFFER, o.encode())]
    }

    /// Passes `m` to the transfer it names, an upload (odd id, sent by the client) or a download (even
    /// id, sent by the agent), and carries out `Transfer`'s verdict; a forwarded message goes to the other
    /// side. A download that ends other than with its receipt withdraws its offer.
    fn step(&mut self, ty: u16, m: &Body, from_client: bool, now: Instant) -> Vec<Action> {
        let id = m.msg().id();
        let upload = !id.is_multiple_of(2);
        if !upload
            && from_client
            && let Some(out) = self.start(m, now)
        {
            return out;
        }
        let Some(mut t) = self.slot(upload).take_if(|t| t.id() == id) else {
            return self.no_transfer(m, from_client);
        };
        let v = if from_client == upload {
            t.from_sender(m.msg(), now)
        } else {
            t.from_receiver(m.msg(), now)
        };
        let to: fn(u16, Vec<u8>) -> Action = if from_client {
            Action::ToAgent
        } else {
            Action::ToClient
        };
        let c = |r: &str| cancel_body(id, r);
        let (mut out, ended) = match v {
            Verdict::Forward { .. } => (vec![to(ty, m.encode())], None),
            Verdict::Ignore => (vec![Action::Ignored], None),
            Verdict::Cancel(r) => {
                let client = Action::ToClient(FILE_CANCEL, c(r));
                (vec![client, Action::ToAgent(FILE_CANCEL, c(r))], Some(r))
            }
            Verdict::Ended(r) => (vec![to(FILE_CANCEL, c(r))], Some(r)),
            Verdict::Done => (vec![to(ty, m.encode())], Some(DONE)),
        };
        if let Some(outcome) = ended {
            let rec = t.finish(outcome, &self.session, &self.user, now);
            out.push(Action::Record(rec));
            if outcome != DONE {
                self.withdraw(id);
            }
        } else {
            *self.slot(upload) = Some(t);
        }
        out
    }

    /// Fuzzing's bounds: at most `MAX_OFFERS` live offers, and each slot empty or holding one
    /// live transfer going its own way.
    #[cfg(any(test, feature = "fuzzing"))]
    pub(crate) fn check_bounds(&self) {
        assert!(
            self.offers.len() <= MAX_OFFERS,
            "more than MAX_OFFERS offers"
        );
        for (t, d) in [
            (&self.upload, Direction::Upload),
            (&self.download, Direction::Download),
        ] {
            let live = t
                .as_ref()
                .is_none_or(|t| t.direction() == d && t.ended().is_none());
            assert!(live, "the {d} slot holds an ended or wrong-way transfer");
        }
    }

    /// Fuzzing's view of the upload, or the download, once accepted: its id, bytes sent and size.
    #[cfg(any(test, feature = "fuzzing"))]
    pub(crate) fn accepted_transfer(&self, upload: bool) -> Option<(u64, u64, u64)> {
        let t = if upload { &self.upload } else { &self.download };
        t.as_ref()
            .filter(|t| t.accepted())
            .map(|t| (t.id(), t.sent(), t.size()))
    }
}

#[cfg(test)]
mod tests;
