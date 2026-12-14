//! The agent's end of the local channel (spec/local-channel.md §1–§3).
//!
//! An [`AgentChannel`] owns the agent's socket for the whole session, never one client's. A reader
//! task frames against `jdv_proto::local_channel`: it checks the header (table, flags, length) before it
//! reads or allocates a body, decodes the body and re-encodes CBOR with unknown keys dropped. It
//! reserves the one slot of its queue *before* it reads a message, so it holds at most one body
//! and stops reading the socket while the slot is taken: a paused agent's socket just backs up.
//! A writer task drains a queue to the agent, so a partly written message is never dropped.
//!
//! The channel keeps epochs (`start`, `started`, `pause`), the 1 MiB bound on the queue to the agent and
//! the one fatal path every agent error takes: log, `shutdown`, the caller's kill hook, then
//! `error internal` and `bye shutdown` to an attached client and a close.
//!
//! It checks each `layout_report` (§3), validates media against the latest and writes the
//! client's `layout` (protocol §4) at every attach and after each change, at most 10 changes a
//! second, behind the barrier of §2 (`barrier`).
//!
//! It runs the connection's `clock_sync` probes, its 10 s deadline and `stats` during an attach.
//!
//! It relays the clipboard both ways through `clipboard`, its state reset at each attach.
//!
//! It relays the file channel both ways through a `FileRelay`, a new one at each attach that
//! keeps the session's quota and starts the rest per connection; ticks it once
//! a second (stalls) and writes its records and summaries to `jdv::file`; and detaches it when
//! the attach returns or, for a dropped one, at `pause`.
//!
//! It keeps the session's `AudioRelay`: `ready`, `start` and `pause` feed it, and a client's
//! `audio_request` on a connection whose `welcome` carried `audio` becomes `audio_on` when it
//! changes the wish. The agent's `audio` and `audio_state` go through it too, and the channel
//! writes the audio `stats` keys and the `jdv::audio` lines.

use std::collections::VecDeque;
use std::sync::Arc;
use std::time::Duration;

use jdv_proto::audio::AudioRequest;
use jdv_proto::audio_relay::{AudioRelay, AudioVerdict, StateVerdict};
use jdv_proto::control::{self, AudioCodec, Layout, SessionKind};
use jdv_proto::control::{Bye, Stats};
use jdv_proto::control::{
    ClipboardData, ClipboardOffer, ClipboardRequest, Control, Cursor, ErrorCode, ErrorMessage,
};
use jdv_proto::file::{FileAccept, FileCancel, FileChunk, FileDone, FileOffer, IO};
use jdv_proto::file_quota::{Quota, QuotaLimits};
use jdv_proto::file_relay::{self as fr, Action, FileRelay};
use jdv_proto::header::{FLAG_CBOR, encode_message};
use jdv_proto::header::{HEADER_LEN, Header, HeaderError};
use jdv_proto::local_channel::{self, Ack, AudioOn, Backpressure, LayoutReport, LocalDirection};
use jdv_proto::local_channel::{AudioState, CaptureState, InputDesktop, Start, Started};
use jdv_proto::local_channel::{LocalType, Ready, ReportedMonitor};
use jdv_proto::media::{Codec, FrameAck};
use jdv_proto::{channel, message_type};
use jdv_transport::slots::{SendVideo, SlotState};
use jdv_transport::ws::CloseReason;
use jdv_transport::{ServerConnection, Transport, TransportError};

use crate::clipboard_relay::{Clipboard, ClipboardVerdict, Who};
use crate::control_rate_window::ControlRate;
use crate::input_relay::{InputGate, InputVerdict};
use crate::liveness::{AlivePacer, Answer, Liveness, SendStamped};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tokio::time::{Instant, MissedTickBehavior, interval_at, sleep_until, timeout_at};

pub use crate::clock::monotonic_us;

/// `ready` and `layout_report` must both arrive within this long of spawn (§1).
const STARTUP: Duration = Duration::from_secs(10);
/// At most this many changed `layout`s are written in any [`LAYOUT_WINDOW`] (§2, §3).
const LAYOUT_RATE: usize = 10;
const LAYOUT_WINDOW: Duration = Duration::from_secs(1);
/// More than this many ignored `frame_ack`s and `tile_ack`s in an [`IGNORED_WINDOW`] is
/// `bad_message` (protocol §1.1).
const IGNORED_ACKS: u32 = 100;
const IGNORED_WINDOW: Duration = Duration::from_secs(1);
/// The queue to the agent is full at this many unwritten bytes (§2). A message is queued whenever
/// it is below that, and the client is not read while it is full, so at most one message (§3's
/// largest is 32 KiB) crosses it.
pub(crate) const QUEUE_LIMIT: usize = 1 << 20;
/// A queue full for this long is an agent failure (§2).
pub(crate) const QUEUE_STALL: Duration = Duration::from_secs(10);
/// `clipboard_offer`, `clipboard_request` and `clipboard_data`, on the clipboard channel (protocol §2).
const CLIP: [u16; 3] = [
    message_type::CLIPBOARD_OFFER,
    message_type::CLIPBOARD_REQUEST,
    message_type::CLIPBOARD_DATA,
];
/// `file_offer` to `file_cancel`, on the file channel (protocol §2).
const FILE: std::ops::RangeInclusive<u16> = message_type::FILE_OFFER..=message_type::FILE_CANCEL;
/// The file relay's stall timers and summaries are checked this often.
const FILE_TICK: Duration = Duration::from_secs(1);
/// `stats` goes once a second (protocol §4.2), over the last second of frames.
const STATS_PERIOD: Duration = Duration::from_secs(1);
/// What the client was sent is logged this often, and at `pause`.
const TX_PERIOD: Duration = Duration::from_secs(10);

/// Why the channel ended. The fatal path turns each into the session's end (§2, Fatal).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChannelError {
    /// Bad framing, type, flags or length.
    Frame(HeaderError),
    /// A body that does not decode.
    Body,
    /// The agent closed the channel.
    Closed,
    /// A read or write failed.
    Io(std::io::ErrorKind),
    /// `ready` and `layout_report` did not both arrive in time.
    Timeout,
    /// `ready.protocol_version` differs from jdvd's.
    ProtocolVersionMismatch { agent: u64, jdvd: u64 },
    /// A message other than the one startup expects, or a second `ready`.
    Unexpected(&'static str),
    /// A `started` for an epoch jdvd never sent, or a second one for the open epoch.
    Epoch(u64),
    /// The queue to the agent stayed full for 10 s.
    QueueFull,
    /// A `video_frame` failed a §3 check: the field that failed.
    Video(&'static str),
    /// A `tile` failed a §3 check: the field that failed.
    Tile(&'static str),
    /// A `layout_report` failed a §3 check: geometry out of range.
    Geometry,
    /// A `clipboard_offer` from the agent with an odd id (§2, Fatal).
    Clipboard,
    /// A `clip_*` body from the agent that does not decode (§2, Fatal).
    ClipboardBody,
    /// A `file_offer` from the agent with an odd id (§2, Fatal).
    File,
    /// An `audio` or `audio_state` failed the relay's checks: the field that failed.
    Audio(&'static str),
}

/// §3's `layout_report` checks. Ids are u16, so ≤ 65535, once decoded.
fn check_layout(l: &LayoutReport) -> Result<(), ChannelError> {
    let ms = &l.monitors;
    let size = |v: u32| (64..=8192).contains(&v);
    let pos = |v: i32| (-32767..=32767).contains(&v);
    let ok = (1..=16).contains(&ms.len())
        && ms.iter().enumerate().all(|(i, m)| {
            !ms[..i].iter().any(|o| o.id == m.id)
                && size(m.w)
                && size(m.h)
                && pos(m.x)
                && pos(m.y)
                && m.scale.is_finite()
                && (0.5..=4.0).contains(&m.scale)
        });
    if ok {
        Ok(())
    } else {
        Err(ChannelError::Geometry)
    }
}

/// Bytes queued to the agent and not yet written, and since when that is at the limit.
#[derive(Debug, Clone, Copy, Default)]
struct Queued {
    bytes: usize,
    full_since: Option<Instant>,
}

fn add(q: &watch::Sender<Queued>, n: usize) {
    q.send_modify(|q| {
        q.bytes += n;
        if q.bytes >= QUEUE_LIMIT {
            q.full_since.get_or_insert_with(Instant::now);
        }
    });
}

fn sub(q: &watch::Sender<Queued>, n: usize) {
    q.send_modify(|q| {
        q.bytes -= n;
        if q.bytes < QUEUE_LIMIT {
            q.full_since = None;
        }
    });
}

fn bad<E>(_: E) -> ChannelError {
    ChannelError::Body
}

fn clip_bad<E>(_: E) -> ChannelError {
    ChannelError::ClipboardBody
}

/// One checked message: its table row and its body, CBOR already re-encoded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Msg {
    pub ty: &'static LocalType,
    pub body: Vec<u8>,
}

/// Decodes and re-encodes a CBOR body, which drops unknown keys.
fn reencode(id: u16, b: &[u8]) -> Result<Vec<u8>, ChannelError> {
    Ok(match id {
        local_channel::message_type::READY => Ready::decode(b).map_err(bad)?.encode(),
        local_channel::message_type::STARTED => Started::decode(b).map_err(bad)?.encode(),
        local_channel::message_type::LAYOUT_REPORT => {
            LayoutReport::decode(b).map_err(bad)?.encode()
        }
        // Windows host only; read and checked here, not forwarded.
        local_channel::message_type::CAPTURE_STATE => {
            CaptureState::decode(b).map_err(bad)?.encode()
        }
        // Windows host only: the attention sequence's outcome.
        local_channel::message_type::INPUT_DESKTOP => {
            InputDesktop::decode(b).map_err(bad)?.encode()
        }
        // Windows host only: windows/lock.rs reads it during a leave's lock; an attach drops it.
        local_channel::message_type::LOCK_RESULT => {
            local_channel::LockResult::decode(b).map_err(bad)?.encode()
        }
        message_type::CURSOR => Cursor::decode(b).map_err(bad)?.encode(),
        message_type::CLIPBOARD_OFFER => ClipboardOffer::decode(b).map_err(clip_bad)?.encode(),
        message_type::CLIPBOARD_REQUEST => ClipboardRequest::decode(b).map_err(clip_bad)?.encode(),
        message_type::CLIPBOARD_DATA => ClipboardData::decode(b).map_err(clip_bad)?.encode(),
        message_type::FILE_OFFER => FileOffer::decode(b).map_err(bad)?.encode(),
        message_type::FILE_ACCEPT => FileAccept::decode(b).map_err(bad)?.encode(),
        message_type::FILE_CHUNK => FileChunk::decode(b).map_err(bad)?.encode(),
        message_type::FILE_DONE => FileDone::decode(b).map_err(bad)?.encode(),
        message_type::FILE_CANCEL => FileCancel::decode(b).map_err(bad)?.encode(),
        _ => return Err(ChannelError::Body),
    })
}

async fn read_exact<R: AsyncRead + Unpin>(r: &mut R, buf: &mut [u8]) -> Result<(), ChannelError> {
    r.read_exact(buf)
        .await
        .map(drop)
        .map_err(|e| match e.kind() {
            std::io::ErrorKind::UnexpectedEof => ChannelError::Closed,
            k => ChannelError::Io(k),
        })
}

async fn read_one<R: AsyncRead + Unpin>(r: &mut R) -> Result<Msg, ChannelError> {
    let mut hb = [0u8; HEADER_LEN];
    read_exact(r, &mut hb).await?;
    let h = Header::decode(&hb).map_err(ChannelError::Frame)?;
    let ty = local_channel::validate_header(LocalDirection::AgentToJdvd, &h)
        .map_err(ChannelError::Frame)?;
    // The length is within the table's limit (at most 8 MiB), so this allocation is bounded.
    let mut body = vec![0; h.length as usize];
    read_exact(r, &mut body).await?;
    if ty.cbor {
        body = reencode(ty.id, &body)?;
    }
    Ok(Msg { ty, body })
}

async fn read_loop<R: AsyncRead + Unpin>(mut r: R, tx: mpsc::Sender<Result<Msg, ChannelError>>) {
    // Reserve first: while the slot is taken the socket is not read, so one message is held.
    while let Ok(slot) = tx.reserve().await {
        let m = read_one(&mut r).await;
        let stop = m.is_err();
        slot.send(m);
        if stop {
            return;
        }
    }
}

async fn write_loop<W: AsyncWrite + Unpin>(
    mut w: W,
    mut rx: mpsc::UnboundedReceiver<Vec<u8>>,
    q: Arc<watch::Sender<Queued>>,
) {
    // A message counts until it is written, so a stalled agent keeps the queue full.
    while let Some(m) = rx.recv().await {
        if w.write_all(&m).await.is_err() {
            return;
        }
        sub(&q, m.len());
    }
}

/// Ends one client connection after a transport error: a registry failure gets `error`
/// `bad_message` first (the transport leaves the stream open for it), anything else just a close.
fn end_client<C: ServerConnection>(client: &C, e: &TransportError) {
    if matches!(
        e,
        TransportError::Header(HeaderError::LocalType | HeaderError::WrongChannelOrDir)
    ) {
        bad_message(client, "a local-only type, or a wrong channel or direction");
    }
    client.close(CloseReason::for_error(e));
}

/// False for a `resize`, `keyframe_request`, `tile_ack`, `bye`, `hello`, `session_select`,
/// `stats` or `error` body that doesn't decode: that
/// is `bad_message`, where a well-formed one the relay doesn't act on is dropped.
fn is_well_formed(message_type: u16, body: &[u8]) -> bool {
    match message_type {
        message_type::RESIZE => control::Resize::decode(body).is_ok(),
        message_type::KEYFRAME_REQUEST => control::KeyframeRequest::decode(body).is_ok(),
        message_type::TILE_ACK => control::TileAck::decode(body).is_ok(),
        message_type::BYE => Bye::decode(body).is_ok(),
        message_type::HELLO => control::Hello::decode(body).is_ok(),
        message_type::SESSION_SELECT => control::SessionSelect::decode(body).is_ok(),
        message_type::STATS => Stats::decode(body).is_ok(),
        message_type::ERROR => ErrorMessage::decode(body).is_ok(),
        _ => true,
    }
}

/// `error bad_message`, then a close; `why` goes to the log.
fn bad_message<C: ServerConnection>(client: &C, why: &'static str) {
    log::warn!(target: "jdv::relay", "bad_message: {why}");
    let body = ErrorMessage {
        code: ErrorCode::BadMessage,
        detail: None,
    };
    let _ = client.send(encode_message(
        channel::CONTROL,
        message_type::ERROR,
        FLAG_CBOR,
        &body.encode(),
    ));
    client.close(CloseReason::BadMessage);
}

/// The agent's socket for the session's whole life.
pub struct AgentChannel {
    rx: mpsc::Receiver<Result<Msg, ChannelError>>,
    tx: mpsc::UnboundedSender<Vec<u8>>,
    queued: Arc<watch::Sender<Queued>>,
    kill: Option<Box<dyn FnOnce() + Send + Sync>>,
    /// The last `start`'s epoch (0: none yet), the open one, and whether `pause` ended the last.
    epoch: u64,
    open: Option<u64>,
    paused: bool,
    #[cfg(test)]
    hooked: usize,
    spawned: Instant,
    /// The latest `layout_report` received, which media is validated against (§3).
    layout: Option<LayoutReport>,
    /// The monitors of the `layout` last written to the attached client.
    written: Vec<ReportedMonitor>,
    /// When the changed `layout`s of the last second were written.
    writes: VecDeque<Instant>,
    session: String,
    codecs: Vec<Codec>,
    video: crate::video_relay::Video,
    tiles: crate::tile_relay::Tiles,
    resizer: crate::resize_relay::Resizer,
    cursor: crate::resize_relay::CursorRelay,
    /// The next `stats`, and since the attach: frames `send_video` took (when, bytes), drops.
    stats_due: Instant,
    sent: VecDeque<(Instant, usize)>,
    drops: u64,
    /// What the attached client was sent since `tx_since`, by type.
    count: Arc<crate::sent_message_count::SentMessageCount>,
    tx_since: Instant,
    /// Whether the agent was told `backpressure` full, and the client's `drained` count seen.
    bp_full: bool,
    drained: u64,
    /// The attached client's ignored acks: when their window opened and how many.
    ignored: (Instant, u32),
    tasks: [JoinHandle<()>; 2],
    /// Whether the last `attach` ended on the client's `bye sign_out`.
    signed_out: bool,
    /// The attached client's clipboard offers and rate windows.
    clip: Clipboard,
    /// The attached client's input checks: the monitors of the `layout` it was sent and its rate
    /// window.
    gate: InputGate,
    /// The session's user, whom the file relay's records name.
    user: String,
    /// The attached client's file offers and transfers, new at each attach, and
    /// the session's quota, handed from each attach's relay to the next.
    files: FileRelay,
    /// `--file-transfer`: whether each attach's `FileRelay` is enabled.
    files_on: bool,
    /// `--clipboard`: false drops every clipboard message after its checks.
    clip_on: bool,
    /// A `file_cancel` the client's bulk queue refused, upload's then download's, sent once it
    /// has room (local-channel §2, Overflow, file); a later one replaces it.
    file_pending: [Option<Vec<u8>>; 2],
    /// The file relay's records and summaries, also written to `jdv::file`, kept for tests.
    #[cfg(test)]
    file_log: Vec<Action>,
    /// The session's audio relay, made from `--audio`.
    audio: AudioRelay,
    /// The audio dropped for the attached client besides its queue's overflow:
    /// sends its transport refused, and the relay's rate drops.
    audio_drops: u64,
    /// Whether the attached client's `welcome` carried `audio`, and whether this attach has
    /// logged its `audio on`; whether the session has logged `audio: no source`.
    client_audio: bool,
    audio_logged: bool,
    no_source_logged: bool,
    /// A Windows host's `client_alive`; a Linux host sends none.
    alive: Option<AlivePacer>,
    /// Whether the fatal path was last taken for an error of jdvd's finding, not the agent's end-of-file.
    violated: bool,
    /// A Windows console host's attention sequence.
    #[cfg(any(windows, test))]
    sas: Option<crate::windows::sas::Sequence>,
    /// A console host's `console_state`.
    console: Option<crate::windows::console::Watch>,
}

impl AgentChannel {
    /// Whether the last `attach` ended because the client sent `bye sign_out`.
    pub fn signed_out(&self) -> bool {
        self.signed_out
    }

    /// Takes the agent's socket right after spawn; `_queue` is unused (the bound is `QUEUE_LIMIT`, 1 MiB).
    pub fn new<S>(sock: S, _queue: usize) -> AgentChannel
    where
        S: AsyncRead + AsyncWrite + Send + 'static,
    {
        let (r, w) = tokio::io::split(sock);
        let (mtx, rx) = mpsc::channel(1);
        let (tx, wrx) = mpsc::unbounded_channel();
        let queued = Arc::new(watch::Sender::new(Queued::default()));
        let tasks = [
            tokio::spawn(read_loop(r, mtx)),
            tokio::spawn(write_loop(w, wrx, queued.clone())),
        ];
        AgentChannel {
            rx,
            tx,
            queued,
            kill: Some(Box::new(|| {})),
            epoch: 0,
            open: None,
            paused: false,
            #[cfg(test)]
            hooked: 0,
            spawned: Instant::now(),
            layout: None,
            written: Vec::new(),
            writes: VecDeque::new(),
            session: String::new(),
            codecs: Vec::new(),
            video: Default::default(),
            tiles: Default::default(),
            resizer: Default::default(),
            cursor: Default::default(),
            stats_due: Instant::now(),
            sent: VecDeque::new(),
            drops: 0,
            count: Default::default(),
            tx_since: Instant::now(),
            bp_full: false,
            drained: 0,
            ignored: (Instant::now(), 0),
            signed_out: false,
            clip: Clipboard::default(),
            gate: InputGate::new(&[]),
            user: String::new(),
            files: FileRelay::new("", "", true),
            files_on: true,
            clip_on: true,
            file_pending: [None, None],
            #[cfg(test)]
            file_log: Vec::new(),
            audio: AudioRelay::new(true),
            audio_drops: 0,
            client_audio: false,
            audio_logged: false,
            no_source_logged: false,
            alive: None,
            violated: false,
            #[cfg(any(windows, test))]
            sas: None,
            console: None,
            tasks,
        }
    }

    /// `kill` kills the agent on a failure (§1); `new` has none.
    pub fn with_kill(mut self, kill: impl FnOnce() + Send + Sync + 'static) -> AgentChannel {
        self.kill = Some(Box::new(kill));
        self
    }

    /// The session id the client's `layout` carries (protocol §4). The registry's create sets it; without it
    /// the id is empty.
    pub fn with_session(mut self, id: impl Into<String>) -> AgentChannel {
        self.session = id.into();
        self
    }

    /// The session's user, whom the file relay's records name.
    pub fn with_user(mut self, user: impl Into<String>) -> AgentChannel {
        self.user = user.into();
        self
    }

    /// `--file-transfer`: `false` answers every upload offer `denied` and drops the
    /// agent's file messages; `new` has it on.
    pub fn with_file_transfer(mut self, on: bool) -> AgentChannel {
        self.files_on = on;
        self
    }

    /// `--clipboard`: `false` drops each clipboard message, after its checks;
    /// `new` has it on.
    pub fn with_clipboard(mut self, on: bool) -> AgentChannel {
        self.clip_on = on;
        self
    }

    /// `--audio`: `false` never sends `audio_on`; `new` has it on.
    pub fn with_audio(mut self, on: bool) -> AgentChannel {
        self.audio = AudioRelay::new(on);
        self
    }

    /// The session's quota limits: the first relay gets `Quota::new(limits)`, which each attach
    /// hands on; `new` has `QuotaLimits::default()`.
    pub fn with_file_quota(mut self, limits: QuotaLimits) -> AgentChannel {
        self.files = FileRelay::new("", "", true).with_quota(Quota::new(limits));
        self
    }

    /// `on`: a Windows host, whose agent gets `client_alive` for the attached client's `clock_sync` echoes.
    pub fn with_client_alive(mut self, on: bool) -> AgentChannel {
        self.alive = on.then(AlivePacer::default);
        self
    }

    /// A Windows console host's channel, given the process's attention-sequence seams.
    #[cfg(any(windows, test))]
    pub fn with_sas(
        mut self,
        seams: Option<std::sync::Arc<crate::windows::sas::Seams>>,
    ) -> AgentChannel {
        self.sas = seams.map(crate::windows::sas::Sequence::new);
        self
    }

    /// A console host's channel, given the reads of the console's lock flag: it sends `console_state`.
    pub fn with_console(
        mut self,
        reads: Option<Arc<dyn crate::windows::lock::Reads>>,
    ) -> AgentChannel {
        self.console = reads.map(crate::windows::console::Watch::new);
        self
    }

    /// Whether this is a console host's channel, the one with `client_alive`: its session spans agents, so an
    /// agent's failure is its supervisor's to answer and `start` carries the bases.
    fn console(&self) -> bool {
        self.alive.is_some()
    }

    /// Whether an agent runs: its kill hook not yet taken by `shut_down` or the fatal path.
    pub fn runs(&self) -> bool {
        self.kill.is_some()
    }

    /// Whether the agent was ended for a violation (spec/local-channel.md §1.2), which its supervisor counts as a
    /// failed start, and not by its own end-of-file.
    pub fn violated(&self) -> bool {
        self.violated
    }

    /// A console host's next agent: its socket and kill hook take the last one's place, and one
    /// still running is ended. The session's epochs, `frame_seq` and `tile_seq` go on. `startup` comes next.
    pub fn replace<S>(&mut self, sock: S, kill: Box<dyn FnOnce() + Send + Sync>)
    where
        S: AsyncRead + AsyncWrite + Send + 'static,
    {
        // The last agent's ends, and its tasks, go with `last`.
        let mut last = AgentChannel::new(sock, 0);
        std::mem::swap(&mut self.rx, &mut last.rx);
        std::mem::swap(&mut self.tx, &mut last.tx);
        std::mem::swap(&mut self.queued, &mut last.queued);
        std::mem::swap(&mut self.tasks, &mut last.tasks);
        if let Some(last) = self.kill.replace(kill) {
            last();
        }
        (self.spawned, self.layout, self.open, self.violated) = (last.spawned, None, None, false);
        if let Some(c) = &mut self.console {
            c.on_agent();
        }
    }

    /// A counted `clock_sync` echo from the attached client: on a Windows host, `client_alive` at most once a second,
    /// and none once the session's agent is ended (its kill hook taken).
    async fn on_clock_echo(&mut self) {
        let runs = self.runs();
        if let Some(p) = &mut self.alive
            && p.on_echo(Instant::now(), runs)
        {
            let _ = self
                .send(local_channel::encode_message(
                    local_channel::message_type::CLIENT_ALIVE,
                    0,
                    false,
                    &[],
                ))
                .await;
        }
    }

    async fn recv(&mut self) -> Result<Msg, ChannelError> {
        self.rx.recv().await.unwrap_or(Err(ChannelError::Closed))
    }

    /// `ready` then `layout_report`, within 10 s of spawn (§1).
    pub async fn startup(&mut self) -> Result<(), ChannelError> {
        let limit = self.spawned + STARTUP;
        let r = timeout_at(limit, self.startup_inner()).await;
        self.failed(r.unwrap_or(Err(ChannelError::Timeout)))
    }

    async fn startup_inner(&mut self) -> Result<(), ChannelError> {
        let m = self.recv().await?;
        if m.ty.id != local_channel::message_type::READY {
            return Err(ChannelError::Unexpected(m.ty.name));
        }
        let ready = Ready::decode(&m.body).map_err(bad)?;
        if ready.protocol_version != local_channel::PROTOCOL_VERSION {
            eprintln!(
                "jdvd: agent ready.protocol_version {} differs from jdvd's {}",
                ready.protocol_version,
                local_channel::PROTOCOL_VERSION
            );
            return Err(ChannelError::ProtocolVersionMismatch {
                agent: ready.protocol_version,
                jdvd: local_channel::PROTOCOL_VERSION,
            });
        }
        self.codecs = ready.codecs;
        self.audio
            .set_agent(ready.audio.contains(&AudioCodec::Opus));
        let m = self.recv().await?;
        if m.ty.id != local_channel::message_type::LAYOUT_REPORT {
            return Err(ChannelError::Unexpected(m.ty.name));
        }
        self.report(&m.body)
    }

    /// A `layout_report` body: checked (§3), then the latest; the barrier writes it to the client.
    fn report(&mut self, body: &[u8]) -> Result<(), ChannelError> {
        let l = LayoutReport::decode(body).map_err(bad)?;
        check_layout(&l)?;
        self.layout = Some(l);
        Ok(())
    }

    /// The next message after startup. A `layout_report` also becomes the current layout.
    pub async fn next(&mut self) -> Result<Msg, ChannelError> {
        let m = self.recv().await?;
        match m.ty.id {
            local_channel::message_type::READY => Err(ChannelError::Unexpected(m.ty.name)),
            local_channel::message_type::LAYOUT_REPORT => self.report(&m.body).map(|()| m),
            // Kept here, so that one a lock's wait reads is not lost (#2213).
            local_channel::message_type::CAPTURE_STATE => {
                let state = CaptureState::decode(&m.body).map_err(bad)?;
                if let Some(c) = &mut self.console {
                    c.on_capture(state);
                }
                Ok(m)
            }
            local_channel::message_type::INPUT_DESKTOP => {
                self.on_input_desktop(&m.body).map(|()| m)
            }
            _ => Ok(m),
        }
    }

    /// `next` for `attach` (`--no-sign-in` keeps plain `next`): a `started` is checked
    /// against the epochs (§2), and an error takes the fatal path.
    async fn checked(&mut self) -> Result<Msg, ChannelError> {
        let r = self.next().await.and_then(|m| self.on_started(m));
        self.failed(r)
    }

    fn on_started(&mut self, m: Msg) -> Result<Msg, ChannelError> {
        if m.ty.id != local_channel::message_type::STARTED {
            return Ok(m);
        }
        let e = Started::decode(&m.body).map_err(bad)?.epoch;
        // Epochs start at 1, so jdvd never sends 0.
        if e == 0 || e > self.epoch || self.open == Some(e) {
            return Err(ChannelError::Epoch(e));
        }
        // Older than the last `start`, or ended by `pause`: dropped silently.
        if e == self.epoch && !self.paused {
            self.open = Some(e);
        }
        Ok(m)
    }

    /// Queues a whole message (header and body) for the agent; it is never dropped (§2).
    pub async fn send(&self, msg: Vec<u8>) -> Result<(), ChannelError> {
        self.count.to_agent(&msg);
        add(&self.queued, msg.len());
        self.tx.send(msg).map_err(|_| ChannelError::Closed)
    }

    /// Sends `start` for a new epoch with the configured limits and returns the epoch, or `None`
    /// before `ready` and `layout_report` (then nothing is sent). Media waits for its `started`.
    pub async fn start(&mut self, codec: Codec, max_bitrate_bps: u64, max_fps: u64) -> Option<u64> {
        self.layout.as_ref()?;
        self.epoch += 1;
        self.bp_full = false; // the agent's backpressure ends with its epoch
        (self.open, self.paused) = (None, false);
        self.on_epoch();
        self.video.start(codec);
        self.tiles.start();
        self.audio.on_start();
        // A console host's agent numbers on from the last values accepted, 0 at first.
        let console = self.console();
        let s = Start {
            epoch: self.epoch,
            codec,
            max_bitrate_bps,
            max_fps,
            frame_seq_base: console.then(|| self.video.last().map_or(0, |l| l.0)),
            tile_seq_base: console.then(|| self.tiles.last_seq().unwrap_or(0)),
            // `--file-transfer off`: the agent makes no storage folder.
            files: (!self.files_on).then_some(false),
        };
        let _ = self
            .send(local_channel::encode_message(
                local_channel::message_type::START,
                0,
                true,
                &s.encode(),
            ))
            .await;
        Some(self.epoch)
    }

    /// Sends `pause`, which ends the epoch, and logs what the client was sent since the last line.
    /// lifecycle.rs pauses after every attach, so a dropped one (a supersede, an expired token)
    /// detaches its file transfers here.
    pub async fn pause(&mut self) {
        self.log_tx();
        self.detach_files();
        (self.open, self.paused) = (None, true);
        self.on_epoch();
        self.audio.on_pause();
        let _ = self
            .send(local_channel::encode_message(
                local_channel::message_type::PAUSE,
                0,
                false,
                &[],
            ))
            .await;
    }

    /// Since when the queue to the agent has been full, if it is (the session's watcher reads it).
    pub fn queue_full_since(&self) -> Option<Instant> {
        self.queued.borrow().full_since
    }

    /// Resolves once everything queued to the agent has been written (dropping the channel
    /// stops its writer, so an ended session keeps it until its `shutdown` is out).
    pub async fn flushed(&self) {
        let _ = self.queued.subscribe().wait_for(|q| q.bytes == 0).await;
    }

    /// The fatal path on the agent's side (§2): log, `shutdown`, then the kill hook. Every agent
    /// error takes it; `attach` also ends its client (`end_fatal`).
    /// It runs once, however many errors reach it.
    pub fn fail(&mut self, e: &ChannelError) {
        let Some(kill) = self.shut_down() else {
            return;
        };
        self.violated = *e != ChannelError::Closed;
        eprintln!("jdvd: agent failure, ending the session: {e:?}");
        kill();
    }

    /// Queues `shutdown` and hands back the kill hook for the caller to run (a caller such as
    /// `sessions::stop` runs it once the agent has exited or 5 s have passed, §1); `None` if the
    /// session has already ended.
    pub fn shut_down(&mut self) -> Option<Box<dyn FnOnce() + Send + Sync>> {
        let kill = self.kill.take()?;
        let shutdown =
            local_channel::encode_message(local_channel::message_type::SHUTDOWN, 0, false, &[]);
        add(&self.queued, shutdown.len());
        let _ = self.tx.send(shutdown);
        Some(kill)
    }

    fn failed<T>(&mut self, r: Result<T, ChannelError>) -> Result<T, ChannelError> {
        if let Err(e) = &r {
            self.fail(e);
        }
        r
    }

    /// Relays one client's `session` until it detaches, then returns `Ok(())` with the channel
    /// open, in sync and ready for the next attach (no second startup). A bad client message or
    /// transport error ends only that connection. Cancel-safe: the only await points are the
    /// channel's queue, `recv` and `Liveness::next`, so dropping the future loses no message.
    /// An agent error takes the fatal path and is returned; the client gets `end_fatal` at once,
    /// except after an agent EOF (`Closed`), whose reply lifecycle.rs gives once the platform has
    /// said how the session ended. While the queue to the agent is full
    /// the client is not read, and 10 s of it is fatal.
    /// `live` is the connection's: its `clock_sync`s go out and the client's answers feed it;
    /// 10 s unanswered closes the connection, a malformed answer gets `error bad_message` first.
    /// `rate` is the connection's too, its control and skipped-message caps counted from
    /// `auth_ok`: going over either is `error bad_message` and a close.
    /// `audio` is whether the connection's `welcome` carried `audio`: without it,
    /// an `audio_request` is skipped and counted with the unknown types.
    pub async fn attach_counted<C: ServerConnection + SendStamped>(
        &mut self,
        client: &mut C,
        live: &mut Liveness,
        rate: &mut ControlRate,
        audio: bool,
    ) -> Result<(), ChannelError> {
        let r = self.relay(client, live, rate, audio).await;
        self.clip.reset(); // a detach ends both transfers
        // A console host keeps the client for the supervisor's next agent, so the ended agent's
        // transfers and offers end with the client told, not left waiting.
        if self.console() && r.is_err() {
            let acts = self.files.agent_ended(Instant::now().into_std());
            let _ = self.on_file(client, acts).await;
        }
        self.detach_files();
        let r = self.failed(r);
        // A console host's supervisor restarts the agent, and gives the reply only at its bound.
        if !self.console() && r.as_ref().is_err_and(|e| *e != ChannelError::Closed) {
            end_fatal(client);
        }
        r
    }

    /// [`Self::attach_counted`] with a fresh window, for tests of one attach.
    #[cfg(test)]
    pub async fn attach<C: ServerConnection + SendStamped>(
        &mut self,
        client: &mut C,
        live: &mut Liveness,
    ) -> Result<(), ChannelError> {
        self.attach_counted(client, live, &mut ControlRate::new(), true)
            .await
    }

    async fn relay<C: ServerConnection + SendStamped>(
        &mut self,
        client: &mut C,
        live: &mut Liveness,
        rate: &mut ControlRate,
        audio: bool,
    ) -> Result<(), ChannelError> {
        // Every send to the client is counted by type; the count starts at zero.
        self.count.take("", 0.0);
        self.tx_since = Instant::now();
        let client = &mut crate::sent_message_count::Counted::new(client, self.count.clone());
        let mut q = self.queued.subscribe();
        self.signed_out = false;
        // Here too: a supersede or an expired token drops `attach` before its own reset.
        self.clip.reset();
        // A dropped attach not yet paused detaches here at the latest.
        self.detach_files();
        #[cfg(any(windows, test))]
        if let Some(sas) = &mut self.sas {
            sas.reset(); // a detach or a supersede
        }
        // The quota is the session's; the rest is per connection.
        let quota = self.files.take_quota();
        self.files = FileRelay::new(&self.session, &self.user, self.files_on).with_quota(quota);
        self.file_pending = [None, None];
        let mut file_tick = interval_at(Instant::now() + FILE_TICK, FILE_TICK);
        file_tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
        (self.stats_due, self.drops) = (Instant::now() + STATS_PERIOD, 0);
        // `audio_drops` is per connection: the relay's drops between attaches are no one's.
        (self.audio_drops, _) = (0, self.audio.take_dropped());
        (self.client_audio, self.audio_logged) = (audio, false);
        self.ignored = (Instant::now(), 0); // the cap is per connection
        self.gate = InputGate::new(&[]); // so are the input cap and the layout it was sent
        self.sent.clear();
        self.resizer.reset();
        self.cursor.reset();
        // A new client's slots are empty: its `drained` count is the baseline.
        let mut slots = client.slot_events();
        let mut slots_open = true;
        self.drained = slots.borrow_and_update().drained;
        // The page mounts on the first `layout`, so it goes before any media.
        self.barrier(client, true).await;
        if let Some(c) = &mut self.console {
            c.attach(Instant::now().into_std());
        }
        loop {
            let due = self.barrier(client, false).await;
            self.send_console(client);
            // The pending `tile_dropped` (the barrier's purge may set it) waits outside the
            // queue to the agent until it has room.
            let room = self.queued.borrow().bytes < QUEUE_LIMIT;
            if room && let Some(m) = self.tiles.take_dropped() {
                let _ = self.send(m).await;
            }
            // So do the pending `file_cancel`s, outside the client's bulk queue.
            self.send_pending_cancels(client);
            let full = q.borrow_and_update().full_since;
            let stall = full.map_or_else(Instant::now, |t| t + QUEUE_STALL);
            tokio::select! {
                () = sleep_until(due.unwrap_or_else(Instant::now)), if due.is_some() => {}
                () = sleep_until(self.next_deadline()) => self.on_deadline(client, live),
                _ = file_tick.tick() => {
                    let acts = self.files.tick(Instant::now().into_std());
                    if !self.on_file(client, acts).await? {
                        return Ok(());
                    }
                }
                probe = live.next() => match probe {
                    Some(seq) => drop(client.send_stamped(live.clock(seq))),
                    None => {
                        client.close(CloseReason::Normal); // 10 s unanswered
                        return Ok(());
                    }
                },
                m = self.checked() => {
                    let m = m?;
                    if m.ty.id == message_type::VIDEO_FRAME {
                        // Checked whether dropped or not; outside an open epoch, dropped (§2).
                        self.on_video_frame(&m, client).await?;
                    } else if m.ty.id == message_type::TILE {
                        let ms = self.layout.as_ref().map_or(&[][..], |l| &l.monitors[..]);
                        let last = self.video.last().map(|(seq, _)| seq);
                        let open = self.open.is_some();
                        self.tiles.on_tile(&m.body, open, last, ms, &self.written, client)?;
                    } else if m.ty.id == message_type::CURSOR
                        && let Some(b) =
                            self.cursor.on_cursor(&m.body, self.open.is_some(), Instant::now())?
                    {
                        drop(client.send(encode_message(channel::CONTROL, message_type::CURSOR, FLAG_CBOR, &b)));
                    } else if CLIP.contains(&m.ty.id) {
                        self.on_agent_clip(&m, client)?;
                    } else if FILE.contains(&m.ty.id) {
                        let (now, open) = (Instant::now().into_std(), self.open.is_some());
                        let acts = self.files.from_agent(m.ty.id, &m.body, now, open);
                        if !self.on_file(client, acts).await? {
                            return Ok(());
                        }
                    } else if m.ty.id == message_type::AUDIO {
                        self.on_agent_audio(&m, client)?;
                    } else if m.ty.id == local_channel::message_type::AUDIO_STATE {
                        self.on_agent_audio_state(&m)?;
                    }
                }
                ev = slots.changed(), if slots_open => match ev {
                    Ok(()) => {
                        let state = *slots.borrow_and_update();
                        self.on_slots(state).await;
                    }
                    Err(_) => slots_open = false,
                },
                _ = q.changed(), if full.is_some() => {}
                () = sleep_until(stall), if full.is_some() => return Err(ChannelError::QueueFull),
                m = client.recv(), if full.is_none() => match m {
                    Ok(Some(m)) => {
                        let h = m.header;
                        // Without `welcome.audio`, `audio_request` is skipped.
                        let known = m.known && (audio || h.message_type != message_type::AUDIO_REQUEST);
                        if !rate.admits(h.channel, h.message_type, known) {
                            bad_message(client, "over the control or skipped-message cap");
                            return Ok(());
                        }
                        if m.header.message_type == message_type::CLOCK_SYNC {
                            match live.answered(message_type::CLOCK_SYNC, &m.body) {
                                Answer::Malformed => {
                                    bad_message(client, "a malformed clock answer");
                                    return Ok(());
                                }
                                Answer::Counted => self.on_clock_echo().await,
                                Answer::Ignored => {}
                            }
                        } else if known && !is_well_formed(h.message_type, &m.body) {
                            bad_message(client, "a malformed resize, request, ack or bye");
                            return Ok(());
                        } else if known {
                            match m.header.message_type {
                                message_type::KEYFRAME_REQUEST => {
                                    self.on_client_keyframe_request(&m.body).await
                                }
                                t @ (message_type::FRAME_ACK | message_type::TILE_ACK) => {
                                    let took = if t == message_type::FRAME_ACK {
                                        self.on_client_frame_ack(&m.body).await
                                    } else {
                                        self.tiles.on_ack(&m.body)
                                    };
                                    if !took && !self.ignored_ack() {
                                        bad_message(client, "over 100 ignored acks in a second");
                                        return Ok(());
                                    }
                                }
                                message_type::RESIZE => {
                                    let l = self.layout.as_ref();
                                    let ms = l.map_or(&[][..], |l| &l.monitors[..]);
                                    let now = Instant::now();
                                    if let Some(b) = self.resizer.on_resize(&m.body, ms, now) {
                                        let r = local_channel::encode_message(message_type::RESIZE, 0, true, &b);
                                        let _ = self.send(r).await;
                                    }
                                }
                                ty @ message_type::KEY..=message_type::TOUCH => {
                                    let now = Instant::now().into_std();
                                    match self.gate.check(now, ty, &m.body) {
                                        InputVerdict::Forward(b) => {
                                            #[cfg(any(windows, test))]
                                            if !self.sas_forwards(ty, &b, now) {
                                                continue;
                                            }
                                            let b = local_channel::encode_message(ty, channel::INPUT, false, &b);
                                            let _ = self.send(b).await;
                                        }
                                        // Before the first `layout` too: no monitor exists yet.
                                        InputVerdict::Drop => {}
                                        InputVerdict::BadMessage => {
                                            bad_message(client, "malformed input or over its rate");
                                            return Ok(());
                                        }
                                    }
                                }
                                t if CLIP.contains(&t) => {
                                    if !self.on_client_clip(client, t, &m.body).await {
                                        return Ok(());
                                    }
                                }
                                t if FILE.contains(&t) => {
                                    let now = Instant::now().into_std();
                                    let acts = self.files.from_client(t, &m.body, now);
                                    if !self.on_file(client, acts).await? {
                                        return Ok(());
                                    }
                                }
                                message_type::AUDIO_REQUEST => {
                                    if !self.on_client_audio_request(&m.body).await {
                                        bad_message(client, "a malformed audio_request");
                                        return Ok(());
                                    }
                                }
                                message_type::BYE
                                    if Bye::decode(&m.body).is_ok_and(|b| b.reason == "sign_out") =>
                                {
                                    self.signed_out = true;
                                    return Ok(());
                                }
                                _ => {}
                            }
                        }
                    }
                    Ok(None) => {
                        client.close(CloseReason::Normal);
                        return Ok(());
                    }
                    Err(e) => {
                        end_client(client, &e);
                        return Ok(());
                    }
                },
            }
        }
    }

    /// Writes the current layout through the client's layout slot and returns its monitors.
    /// Nothing is written before the first `start` (lifecycle.rs starts an epoch before it attaches),
    /// whose codec each monitor carries; no media goes out without one.
    fn write_layout<C: ServerConnection>(&self, client: &C) -> Vec<ReportedMonitor> {
        let (Some(l), Some(codec)) = (&self.layout, self.video.codec()) else {
            return Vec::new();
        };
        let monitors = l.monitors.iter().map(|m| control::LayoutMonitor {
            id: m.id.into(),
            w: m.w.into(),
            h: m.h.into(),
            scale: m.scale,
            x: m.x.into(),
            y: m.y.into(),
            codec,
        });
        let layout = Layout {
            session_id: self.session.clone(),
            kind: SessionKind::Virtual,
            monitors: monitors.collect(),
        };
        let _ = client.send(encode_message(
            channel::CONTROL,
            message_type::LAYOUT,
            FLAG_CBOR,
            &layout.encode(),
        ));
        l.monitors.clone()
    }

    /// The barrier of §2 when the latest layout differs from the one `written` to the client:
    /// each monitor whose geometry changed or that left has its unsent media discarded, each
    /// changed or new one gets a `local_keyframe_request` (coalesced, within an open epoch), then the
    /// new `layout` is written. The transport keeps later media behind it. Over the rate, nothing
    /// is done and the time the window opens is returned. A change to `x`, `y` or `scale` alone
    /// counts too, which costs a keyframe but never sends media against a stale layout. At
    /// `attach` the layout is written even unchanged, whatever the rate.
    async fn barrier<C: ServerConnection>(&mut self, client: &C, attach: bool) -> Option<Instant> {
        let l = self.layout.as_ref()?;
        if self.video.codec().is_none() || (!attach && l.monitors == self.written) {
            return None;
        }
        if !attach {
            let now = Instant::now();
            self.writes.retain(|&t| t + LAYOUT_WINDOW > now);
            if self.writes.len() >= LAYOUT_RATE {
                return self.writes.front().map(|&t| t + LAYOUT_WINDOW);
            }
            self.writes.push_back(now);
        }
        for old in self.written.iter().filter(|m| !l.monitors.contains(m)) {
            client.discard_monitor(old.id);
            self.tiles.discard(old.id);
        }
        let mut requests = Vec::new();
        for m in l.monitors.iter().filter(|m| !self.written.contains(m)) {
            if self.open.is_some() {
                requests.extend(self.video.request_keyframe(m.id));
            }
        }
        for r in requests {
            let _ = self.send(r).await;
        }
        self.written = self.write_layout(client);
        self.gate.set_layout(&self.written);
        None
    }

    /// An agent `video_frame`, open epoch or not: video_relay.rs's checks, then `send_video`.
    async fn on_video_frame<C: ServerConnection>(
        &mut self,
        m: &Msg,
        client: &C,
    ) -> Result<(), ChannelError> {
        let open = self.open.is_some();
        #[cfg(test)]
        {
            self.hooked += usize::from(open);
        }
        let monitors = self.layout.as_ref().map_or(&[][..], |l| &l.monitors[..]);
        let sent = self
            .video
            .on_frame(&m.body, open, monitors, &self.written, client)?;
        // `Replaced` took this frame and dropped the unsent one; `Full` dropped this one.
        self.drops += u64::from(matches!(sent, Some(SendVideo::Replaced | SendVideo::Full)));
        let took = matches!(sent, Some(SendVideo::Sent | SendVideo::Replaced));
        if took {
            self.sent.push_back((Instant::now(), m.body.len()));
        }
        if let Some((seq, mon)) = self.video.last() {
            let replaced = matches!(sent, Some(SendVideo::Replaced));
            self.tiles.on_frame(seq, mon, took, replaced); // the window tiles are checked against (§2)
        }
        for r in self.video.take_requests() {
            let _ = self.send(r).await;
        }
        Ok(())
    }

    /// The client's slot state changed: `backpressure` full from the first overflow, drained once
    /// every slot is empty, then the requests deferred after dropped keyframes. The watch may
    /// merge changes, so a `drained` count that moved means a full ended, seen or not.
    async fn on_slots(&mut self, state: SlotState) {
        let bp = |b: Backpressure| {
            local_channel::encode_message(
                local_channel::message_type::BACKPRESSURE,
                0,
                false,
                &b.encode(),
            )
        };
        let mut out = Vec::new();
        if state.drained != self.drained {
            self.drained = state.drained;
            if !self.bp_full {
                out.push(bp(Backpressure::Full));
            }
            out.push(bp(Backpressure::Drained));
            self.bp_full = false;
            out.extend(self.video.on_drained());
        }
        if state.full && !self.bp_full {
            self.bp_full = true;
            out.push(bp(Backpressure::Full));
        }
        for m in out {
            let _ = self.send(m).await;
        }
    }

    /// The relay loop's one timer: the earliest of `stats`, the pending `resize` and `cursor`
    /// (crate::resize_relay) and the clipboard's rate windows.
    fn next_deadline(&self) -> Instant {
        // The pending `resize` waits for room in the queue to the agent, as `tile_dropped` does.
        let room = self.queued.borrow().bytes < QUEUE_LIMIT;
        [
            room.then(|| self.resizer.due()).flatten(),
            self.cursor.due(),
            self.clip.next_deadline(),
            self.sas_deadline(),
            self.console_deadline(),
        ]
        .into_iter()
        .flatten()
        .fold(self.stats_due, Instant::min)
    }

    /// Whether a validated input event goes on to the agent: Ctrl+Alt+Del is the sequence's.
    #[cfg(any(windows, test))]
    fn sas_forwards(&mut self, ty: u16, b: &[u8], now: std::time::Instant) -> bool {
        let sas = self.sas.as_mut().filter(|_| ty == message_type::KEY);
        sas.is_none_or(|sas| sas.on_key(b, now))
    }

    /// The agent's `input_desktop`: the console's state takes it inside an open epoch and its rate, and
    /// the name taken goes to the sequence.
    fn on_input_desktop(&mut self, body: &[u8]) -> Result<(), ChannelError> {
        let name = InputDesktop::decode(body).map_err(bad)?.name;
        let (open, now) = (self.open.is_some(), Instant::now().into_std());
        let name = match &mut self.console {
            Some(c) => c.on_desktop(name, open, now),
            None => Some(name),
        };
        self.desktop_to_sas(name, now);
        Ok(())
    }

    /// A name the console's state took, to the attention sequence; its outcome goes into `console_state`.
    fn desktop_to_sas(&mut self, name: Option<String>, now: std::time::Instant) {
        #[cfg(any(windows, test))]
        if let (Some(name), Some(sas)) = (name, &mut self.sas) {
            let outcome = sas.on_desktop(&name, now);
            self.on_outcome(outcome);
        }
        #[cfg(not(any(windows, test)))]
        let _ = (name, now); // no sequence off Windows
    }

    #[cfg(any(windows, test))]
    fn on_outcome(&mut self, outcome: Option<jdv_proto::control::SasOutcome>) {
        if let (Some(o), Some(c)) = (outcome, &mut self.console) {
            c.on_outcome(o);
        }
    }

    /// `start` or `pause`: the console's state and the sequence forget the epoch's desktop.
    fn on_epoch(&mut self) {
        if let Some(c) = &mut self.console {
            c.on_epoch();
        }
        #[cfg(any(windows, test))]
        if let Some(sas) = &mut self.sas {
            sas.on_epoch();
        }
    }

    fn console_deadline(&self) -> Option<Instant> {
        let due = self.console.as_ref()?.deadline(Instant::now().into_std());
        due.map(Instant::from_std)
    }

    /// The `console_state` the attached client is owed, after its `layout`.
    fn send_console<C: ServerConnection>(&mut self, client: &C) {
        if let Some(b) = self
            .console
            .as_mut()
            .and_then(crate::windows::console::Watch::message)
        {
            drop(client.send(encode_message(
                channel::CONTROL,
                message_type::CONSOLE_STATE,
                FLAG_CBOR,
                &b,
            )));
        }
    }

    #[cfg(any(windows, test))]
    fn sas_deadline(&self) -> Option<Instant> {
        let due = self.sas.as_ref()?.deadline(Instant::now().into_std());
        due.map(Instant::from_std)
    }

    #[cfg(not(any(windows, test)))]
    fn sas_deadline(&self) -> Option<Instant> {
        None
    }

    /// Whatever [`Self::next_deadline`] made due: the clipboard's ended rate windows, a pending
    /// `resize` or `cursor` whose window opened, and `stats` (protocol §4), each key left out
    /// until it has a value.
    fn on_deadline<C: ServerConnection>(&mut self, client: &C, live: &Liveness) {
        let now = Instant::now();
        self.clip.on_deadline(now);
        #[cfg(any(windows, test))]
        if let Some(sas) = &mut self.sas {
            let outcome = sas.tick(now.into_std());
            self.on_outcome(outcome);
        }
        let name = self.console.as_mut().and_then(|c| c.tick(now.into_std()));
        self.desktop_to_sas(name, now.into_std());
        let ms = self.layout.as_ref().map_or(&[][..], |l| &l.monitors[..]);
        let room = self.queued.borrow().bytes < QUEUE_LIMIT;
        if room && let Some(b) = self.resizer.on_deadline(ms, now) {
            let m = local_channel::encode_message(message_type::RESIZE, 0, true, &b);
            add(&self.queued, m.len());
            let _ = self.tx.send(m);
        }
        if let Some(b) = self.cursor.on_deadline(now) {
            drop(client.send(encode_message(
                channel::CONTROL,
                message_type::CURSOR,
                FLAG_CBOR,
                &b,
            )));
        }
        if now < self.stats_due {
            return;
        }
        self.stats_due = now + STATS_PERIOD;
        self.sent.retain(|&(t, _)| t + STATS_PERIOD > now);
        let bytes: usize = self.sent.iter().map(|&(_, n)| n).sum();
        self.audio_drops += self.audio.take_dropped();
        if let Some(n) = self.audio.drop_line(self.now_us()) {
            log::info!(target: "jdv::audio", "[{}] audio: {n} packets over the rate dropped", self.session);
        }
        // Only on a connection whose `welcome` carried `audio`.
        let audio_drops = self.audio_drops + client.audio_dropped();
        let s = Stats {
            rtt_us: live.estimate().map(|e| e.0),
            offset_us: live.estimate().map(|e| e.1),
            fps: Some(self.sent.len() as f64),
            bitrate_bps: Some(bytes as u64 * 8),
            codec: self.video.codec(),
            drops: Some(self.drops),
            audio: self.client_audio.then(|| self.audio.stat()),
            audio_drops: self.client_audio.then_some(audio_drops),
            ..Stats::default()
        };
        let _ = client.send(encode_message(
            channel::CONTROL,
            message_type::STATS,
            FLAG_CBOR,
            &s.encode(),
        ));
        if now >= self.tx_since + TX_PERIOD {
            self.log_tx();
        }
    }

    /// Logs what the client was sent since `tx_since`, if anything, and starts a new period.
    fn log_tx(&mut self) {
        let now = Instant::now();
        let secs = (now - self.tx_since).as_secs_f64();
        self.tx_since = now;
        if let Some(l) = self.count.take(&self.session, secs) {
            log::info!(target: "jdv::tx", "{l}");
        }
    }

    /// An agent `clip_*`: checked against the open epoch and re-encoded, then sent on. A full
    /// bulk queue stops the agent's transfer (§2, Overflow, clipboard), or forgets its request;
    /// an odd offer or an undecodable body is fatal.
    fn on_agent_clip<C: ServerConnection>(
        &mut self,
        m: &Msg,
        client: &C,
    ) -> Result<(), ChannelError> {
        let (ty, open, now) = (m.ty.id, self.open.is_some(), Instant::now());
        match self.clip.handle(Who::Agent, now, open, ty, &m.body) {
            ClipboardVerdict::Forward(_) if !self.clip_on => {}
            ClipboardVerdict::Forward(b) => {
                let r = client.send(local_channel::encode_message(
                    ty,
                    channel::CLIPBOARD,
                    true,
                    &b,
                ));
                if r == Err(TransportError::Full) {
                    if ty != message_type::CLIPBOARD_REQUEST {
                        self.clip.overflow(now);
                    } else if let Ok(r) = ClipboardRequest::decode(&b) {
                        // Not part of the agent's transfer: it was never made, so a retry goes on.
                        self.clip.unrequest(r.id);
                    }
                }
            }
            // A fault drops the agent's transfer, unlogged: the agent must not fill jdvd's log.
            ClipboardVerdict::Error(_) | ClipboardVerdict::Drop => {}
            ClipboardVerdict::Fatal(e) => return Err(e),
            // Given only for the client's messages.
            ClipboardVerdict::BadMessage => return Err(ChannelError::Clipboard),
        }
        Ok(())
    }

    /// A client `clip_*`, sent on to the agent re-encoded. A fault gets `error` and keeps the
    /// connection; false when it was closed with `bad_message`.
    async fn on_client_clip<C: ServerConnection>(
        &mut self,
        client: &C,
        ty: u16,
        body: &[u8],
    ) -> bool {
        match self
            .clip
            .handle(Who::Client, Instant::now(), true, ty, body)
        {
            ClipboardVerdict::Forward(_) | ClipboardVerdict::Error(_) if !self.clip_on => {}
            ClipboardVerdict::Forward(b) => {
                let _ = self
                    .send(local_channel::encode_message(
                        ty,
                        channel::CLIPBOARD,
                        true,
                        &b,
                    ))
                    .await;
            }
            ClipboardVerdict::Error(code) => {
                let e = ErrorMessage { code, detail: None };
                let _ = client.send(encode_message(
                    channel::CONTROL,
                    message_type::ERROR,
                    FLAG_CBOR,
                    &e.encode(),
                ));
            }
            ClipboardVerdict::Drop => {}
            // `Fatal` is given only for the agent's messages.
            ClipboardVerdict::BadMessage | ClipboardVerdict::Fatal(_) => {
                bad_message(client, "a bad clipboard message");
                return false;
            }
        }
        true
    }

    /// Carries out the file relay's actions in order: client messages through the transport,
    /// agent messages through the queue to the agent, `bad_message` (then false) and the agent's
    /// fatal rule through their usual paths; records and summaries go to [`Self::file_log`]. A
    /// message the client's queue refuses is handled by [`Self::file_refused`] first.
    async fn on_file<C: ServerConnection>(
        &mut self,
        client: &C,
        acts: Vec<Action>,
    ) -> Result<bool, ChannelError> {
        let mut acts = VecDeque::from(acts);
        while let Some(a) = acts.pop_front() {
            match a {
                Action::ToClient(ty, b) => {
                    let m = local_channel::encode_message(ty, channel::FILE, true, &b);
                    if client.send(m) == Err(TransportError::Full) {
                        for a in self.file_refused(ty, &b).into_iter().rev() {
                            acts.push_front(a);
                        }
                    }
                }
                Action::ToAgent(ty, b) => {
                    let m = local_channel::encode_message(ty, channel::FILE, true, &b);
                    let _ = self.send(m).await;
                }
                Action::BadMessage => {
                    bad_message(client, "a bad file message, or over its rate");
                    return Ok(false);
                }
                Action::AgentFatal => return Err(ChannelError::File),
                Action::Ignored => {}
                a @ (Action::Record(_) | Action::Summary(_)) => self.file_log([a]),
            }
        }
        Ok(true)
    }

    /// Local-channel §2, Overflow, file: a refused `file_cancel` waits in its direction's slot, a
    /// refused offer is forgotten as if never made, and any other refused message cancels its
    /// transfer `io` both ways (the actions returned). If the relay had already ended it (an
    /// upload's receipt), only the client is left waiting, so its `file_cancel` is made pending.
    fn file_refused(&mut self, ty: u16, b: &[u8]) -> Vec<Action> {
        let id = match ty {
            message_type::FILE_OFFER => FileOffer::decode(b).map(|m| m.id),
            message_type::FILE_ACCEPT => FileAccept::decode(b).map(|m| m.id),
            message_type::FILE_CHUNK => FileChunk::decode(b).map(|m| m.id),
            message_type::FILE_DONE => FileDone::decode(b).map(|m| m.id),
            _ => FileCancel::decode(b).map(|m| m.id),
        };
        // The relay made these bodies, so they decode.
        let Ok(id) = id else { return Vec::new() };
        let upload = !id.is_multiple_of(2);
        let slot = usize::from(!upload);
        match ty {
            message_type::FILE_OFFER => self.files.forget(id),
            message_type::FILE_CANCEL => {
                let m = local_channel::encode_message(ty, channel::FILE, true, b);
                self.file_pending[slot] = Some(m);
            }
            _ => {
                let d = if upload {
                    fr::Direction::Upload
                } else {
                    fr::Direction::Download
                };
                let acts = self
                    .files
                    .cancel(d, IO, Instant::now().into_std(), Some(ty));
                if acts.is_empty() {
                    let c = FileCancel {
                        id,
                        reason: IO.into(),
                    }
                    .encode();
                    let m = local_channel::encode_message(
                        message_type::FILE_CANCEL,
                        channel::FILE,
                        true,
                        &c,
                    );
                    self.file_pending[slot] = Some(m);
                }
                return acts;
            }
        }
        Vec::new()
    }

    /// Sends each pending `file_cancel` the client's queue now takes; the rest stay pending.
    fn send_pending_cancels<C: ServerConnection>(&mut self, client: &C) {
        for slot in &mut self.file_pending {
            if let Some(m) = slot.clone()
                && client.send(m) != Err(TransportError::Full)
            {
                *slot = None;
            }
        }
    }

    /// Ends the attach's file transfers as `detached`, a Record each; none the second time.
    fn detach_files(&mut self) {
        let acts = self.files.detach(Instant::now().into_std());
        self.file_log(acts);
    }

    /// The file relay's records and summaries, one `jdv::file` line each.
    fn file_log(&mut self, acts: impl IntoIterator<Item = Action>) {
        for a in acts {
            match &a {
                Action::Record(r) => log::info!(target: "jdv::file", "{r}"),
                Action::Summary(l) => log::info!(target: "jdv::file", "{l}"),
                _ => {}
            }
            #[cfg(test)]
            self.file_log.push(a);
        }
    }

    /// The client's `keyframe_request`, converted to the local one unless coalesced or dropped.
    async fn on_client_keyframe_request(&mut self, body: &[u8]) {
        let monitors = self.layout.as_ref().map_or(&[][..], |l| &l.monitors[..]);
        if let Some(req) = self.video.on_client_request(body, monitors) {
            let _ = self.send(req).await;
        }
    }

    /// The client's `frame_ack` as the local `relayed_frame_ack`, `jdvd_recv_us` read now: once per frame sent
    /// in this epoch, within the last 256 sent. Any other is dropped silently, and false.
    async fn on_client_frame_ack(&mut self, body: &[u8]) -> bool {
        let Ok(a) = FrameAck::decode(body) else {
            return false;
        };
        let jdvd_recv_us = crate::agent_relay::monotonic_us();
        if !self.video.on_ack(a.frame_seq) {
            return false;
        }
        let ack = Ack {
            frame_seq: a.frame_seq,
            client_decoded_us: a.decoded_us,
            jdvd_recv_us,
        };
        let _ = self
            .send(local_channel::encode_message(
                local_channel::message_type::RELAYED_FRAME_ACK,
                0,
                false,
                &ack.encode(),
            ))
            .await;
        true
    }

    /// An agent `audio`, checked by the relay whether dropped or not: a
    /// `Forward` goes to the client's channel 7 queue, and a send the transport refuses is counted
    /// as a drop; a `Fatal` takes the fatal path, as a bad `frame_seq` does.
    fn on_agent_audio<C: ServerConnection>(
        &mut self,
        m: &Msg,
        client: &C,
    ) -> Result<(), ChannelError> {
        // Before the epoch's `started` (§2) media is dropped silently: only `agent_audio_early`'s checks run.
        let out = if self.open.is_some() {
            self.audio.agent_audio(&m.body, self.now_us())
        } else {
            self.audio.agent_audio_early(&m.body)
        };
        match out {
            AudioVerdict::Fatal(why) => return Err(ChannelError::Audio(why)),
            AudioVerdict::Drop => {}
            AudioVerdict::Forward(b) => {
                if client
                    .send(local_channel::encode_message(
                        message_type::AUDIO,
                        channel::AUDIO,
                        false,
                        &b,
                    ))
                    .is_err()
                {
                    self.audio_drops += 1;
                }
            }
        }
        Ok(())
    }

    /// An agent `audio_state`: fatal if it doesn't decode, dropped past 10 a second, else the
    /// latest; the session's first `no source` is logged.
    fn on_agent_audio_state(&mut self, m: &Msg) -> Result<(), ChannelError> {
        match self.audio.agent_state(&m.body, self.now_us()) {
            StateVerdict::Fatal(why) => return Err(ChannelError::Audio(why)),
            StateVerdict::Forward(AudioState::NoSource) if !self.no_source_logged => {
                self.no_source_logged = true;
                log::info!(target: "jdv::audio", "[{}] audio: no source", self.session);
            }
            StateVerdict::Forward(_) | StateVerdict::Drop => {}
        }
        Ok(())
    }

    /// The audio relay's clock: tokio's, in µs since the channel's spawn.
    fn now_us(&self) -> u64 {
        u64::try_from(self.spawned.elapsed().as_micros()).unwrap_or(u64::MAX)
    }

    /// The client's `audio_request`: `audio_on` to the agent when the relay
    /// gives a value. False for a body that doesn't decode, which is `bad_message`.
    async fn on_client_audio_request(&mut self, body: &[u8]) -> bool {
        let Ok(r) = AudioRequest::decode(body) else {
            return false;
        };
        if let Some(on) = self.audio.client_request(r.on) {
            let m = local_channel::encode_message(
                local_channel::message_type::AUDIO_ON,
                0,
                false,
                &AudioOn::encode(on),
            );
            let _ = self.send(m).await;
            if on && !self.audio_logged {
                self.audio_logged = true;
                let user = crate::sign_in::user_field(&self.user);
                log::info!(target: "jdv::audio", "[{}] audio on user={user}", self.session);
            }
        }
        true
    }

    /// Counts an ack the client sent that [`Self::on_client_frame_ack`] or `Tiles::on_ack`
    /// ignored, in one-second windows on tokio's clock; false on the 101st in a window, which is
    /// `bad_message` (protocol §1.1).
    fn ignored_ack(&mut self) -> bool {
        let now = Instant::now();
        if now >= self.ignored.0 + IGNORED_WINDOW {
            self.ignored = (now, 0);
        }
        self.ignored.1 += 1;
        self.ignored.1 <= IGNORED_ACKS
    }

    /// The latest `layout_report`, which media is validated against.
    #[cfg(test)]
    pub fn layout(&self) -> Option<&LayoutReport> {
        self.layout.as_ref()
    }

    /// What the agent can really encode, for lifecycle.rs's codec check at attach.
    pub fn codecs(&self) -> &[Codec] {
        &self.codecs
    }
}

/// The fatal path on the client's side: `error internal`, `bye shutdown`, then a close.
pub(crate) fn end_fatal<C: ServerConnection>(client: &C) {
    let e = ErrorMessage {
        code: ErrorCode::Internal,
        detail: None,
    };
    let _ = client.send(encode_message(
        channel::CONTROL,
        message_type::ERROR,
        FLAG_CBOR,
        &e.encode(),
    ));
    let bye = Bye {
        reason: "shutdown".into(),
    };
    let _ = client.send(encode_message(
        channel::CONTROL,
        message_type::BYE,
        FLAG_CBOR,
        &bye.encode(),
    ));
    client.close(CloseReason::Normal);
}

impl Drop for AgentChannel {
    fn drop(&mut self) {
        self.tasks.iter().for_each(JoinHandle::abort);
    }
}

#[cfg(test)]
pub(crate) mod tests;
