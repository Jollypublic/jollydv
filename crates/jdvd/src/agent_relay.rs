//! The agent's end of the local channel (spec/local-channel.md §1–§3).
//!
//! An [`AgentChannel`] owns the agent's socket for the whole session, never one client's. A reader
//! task frames against `jdv_proto::local`: it checks the header (table, flags, length) before it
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
//! It runs the connection's `clock` probes, its 10 s deadline and `stats` during an attach.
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
use jdv_proto::audio_relay::{AudioRelay, Outcome, StateOutcome};
use jdv_proto::control::{self as ctl, AudioCodec, Layout, SessionKind};
use jdv_proto::control::{Bye, Stats};
use jdv_proto::control::{ClipData, ClipOffer, ClipRequest, Control, Cursor, Error, ErrorCode};
use jdv_proto::file::{FileAccept, FileCancel, FileChunk, FileDone, FileOffer, IO};
use jdv_proto::file_quota::{Quota, QuotaLimits};
use jdv_proto::file_relay::{self as fr, Action, FileRelay};
use jdv_proto::frame::{FrameError, HEADER_LEN, Header};
use jdv_proto::local::{self, Ack, AudioOn, Dir, LayoutReport, LocalType, Monitor, Ready};
use jdv_proto::local::{AudioState, CaptureState, InputDesktop, Start, Started};
use jdv_proto::media::{Backpressure, Codec, FrameAck};
use jdv_transport::slots::{SendVideo, SlotState};
use jdv_transport::ws::CloseReason;
use jdv_transport::{Session, Transport, TransportError};

use crate::clipboard::{Clipboard, Out, Who};
use crate::control_rate::ControlRate;
use crate::input::{self, InputGate, Verdict};
use crate::liveness::{AlivePacer, Answer, Liveness, SendStamped, TYPE_CLOCK};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tokio::time::{Instant, MissedTickBehavior, interval_at, sleep_until, timeout_at};

pub use crate::clock::monotonic_us;

/// `ready.proto` jdvd speaks.
const PROTO: u64 = 1;
/// `ready` and `layout_report` must both arrive within this long of spawn (§1).
const STARTUP: Duration = Duration::from_secs(10);
const READY: u16 = 0x7F07;
const LAYOUT_REPORT: u16 = 0x7F10;
const VIDEO_FRAME: u16 = 0x0100;
const TILE: u16 = 0x0200;
/// Client → jdvd (protocol §2).
const KEYFRAME_REQUEST: u16 = 0x0101;
const FRAME_ACK: u16 = 0x0102;
const TILE_ACK: u16 = 0x0201;
const RESIZE: u16 = 0x0007;
const CURSOR: u16 = 0x000B;
const STARTED: u16 = 0x7F08;
const ACK: u16 = 0x7F05;
const BACKPRESSURE: u16 = local::BACKPRESSURE;
const START: u16 = 0x7F01;
const PAUSE: u16 = 0x7F02;
const SHUTDOWN: u16 = 0x7F03;
pub(crate) const CLIENT_ALIVE: u16 = 0x7F0A;
const TYPE_BYE: u16 = 0x000F;
const TYPE_HELLO: u16 = 0x0003;
const TYPE_SESSION_SELECT: u16 = 0x0005;
const TYPE_LAYOUT: u16 = 0x0006;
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
const TYPE_STATS: u16 = 0x0009;
const AUDIO: u16 = 0x0600;
const AUDIO_STATE: u16 = 0x7F12;
const AUDIO_ON: u16 = 0x7F0B;
const INPUT_DESKTOP: u16 = 0x7F13;
const CAPTURE_STATE: u16 = 0x7F11;
const AUDIO_REQUEST: u16 = 0x0601;
/// `clip_offer`, `clip_request` and `clip_data`, on the clipboard channel (protocol §2).
const CLIP: [u16; 3] = [
    crate::clipboard::OFFER,
    crate::clipboard::REQUEST,
    crate::clipboard::DATA,
];
const CLIP_CHANNEL: u8 = 4;
/// `file_offer` to `file_cancel`, on the file channel (protocol §2).
const FILE: std::ops::RangeInclusive<u16> = fr::FILE_OFFER..=fr::FILE_CANCEL;
const FILE_CHANNEL: u8 = 5;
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
    Frame(FrameError),
    /// A body that does not decode.
    Body,
    /// The agent closed the channel.
    Closed,
    /// A read or write failed.
    Io(std::io::ErrorKind),
    /// `ready` and `layout_report` did not both arrive in time.
    Timeout,
    /// `ready.proto` differs from jdvd's.
    ProtoMismatch { agent: u64, jdvd: u64 },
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
    /// A `clip_offer` from the agent with an odd id (§2, Fatal).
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

/// jdv_proto's two codec enums have no conversion.
fn control_codec(c: Codec) -> ctl::Codec {
    match c {
        Codec::H264 => ctl::Codec::H264,
        Codec::Vp9 => ctl::Codec::Vp9,
        Codec::Vp8 => ctl::Codec::Vp8,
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
        READY => Ready::decode(b).map_err(bad)?.encode(),
        0x7F08 => Started::decode(b).map_err(bad)?.encode(),
        LAYOUT_REPORT => LayoutReport::decode(b).map_err(bad)?.encode(),
        // Windows host only; read and checked here, not forwarded.
        0x7F11 => CaptureState::decode(b).map_err(bad)?.encode(),
        // Windows host only: the attention sequence's outcome.
        INPUT_DESKTOP => InputDesktop::decode(b).map_err(bad)?.encode(),
        // Windows host only: windows/lock.rs reads it during a leave's lock; an attach drops it.
        0x7F14 => local::LockResult::decode(b).map_err(bad)?.encode(),
        0x000B => Cursor::decode(b).map_err(bad)?.encode(),
        0x0400 => ClipOffer::decode(b).map_err(clip_bad)?.encode(),
        0x0401 => ClipRequest::decode(b).map_err(clip_bad)?.encode(),
        0x0402 => ClipData::decode(b).map_err(clip_bad)?.encode(),
        fr::FILE_OFFER => FileOffer::decode(b).map_err(bad)?.encode(),
        fr::FILE_ACCEPT => FileAccept::decode(b).map_err(bad)?.encode(),
        fr::FILE_CHUNK => FileChunk::decode(b).map_err(bad)?.encode(),
        fr::FILE_DONE => FileDone::decode(b).map_err(bad)?.encode(),
        fr::FILE_CANCEL => FileCancel::decode(b).map_err(bad)?.encode(),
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
    let ty = local::validate_header(Dir::AgentToJdvd, &h).map_err(ChannelError::Frame)?;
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
fn end_client<C: Session>(client: &C, e: &TransportError) {
    if matches!(
        e,
        TransportError::Header(FrameError::LocalType | FrameError::WrongChannelOrDir)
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
        RESIZE => ctl::Resize::decode(body).is_ok(),
        KEYFRAME_REQUEST => ctl::KeyframeRequest::decode(body).is_ok(),
        TILE_ACK => ctl::TileAck::decode(body).is_ok(),
        TYPE_BYE => Bye::decode(body).is_ok(),
        TYPE_HELLO => ctl::Hello::decode(body).is_ok(),
        TYPE_SESSION_SELECT => ctl::SessionSelect::decode(body).is_ok(),
        TYPE_STATS => Stats::decode(body).is_ok(),
        crate::auth::TYPE_ERROR => Error::decode(body).is_ok(),
        _ => true,
    }
}

/// `error bad_message`, then a close; `why` goes to the log.
fn bad_message<C: Session>(client: &C, why: &'static str) {
    log::warn!(target: "jdv::relay", "bad_message: {why}");
    let body = Error {
        code: ErrorCode::BadMessage,
        detail: None,
    };
    let _ = client.send(crate::auth::frame(crate::auth::TYPE_ERROR, &body.encode()));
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
    written: Vec<Monitor>,
    /// When the changed `layout`s of the last second were written.
    writes: VecDeque<Instant>,
    session: String,
    codecs: Vec<Codec>,
    video: crate::agent_video::Video,
    tiles: crate::tiles::Tiles,
    resizer: crate::resize::Resizer,
    cursor: crate::resize::CursorRelay,
    /// The next `stats`, and since the attach: frames `send_video` took (when, bytes), drops.
    stats_due: Instant,
    sent: VecDeque<(Instant, usize)>,
    drops: u64,
    /// What the attached client was sent since `tx_since`, by type.
    count: Arc<crate::tx_count::TxCount>,
    tx_since: Instant,
    /// Whether the agent was told `backpressure` full, and the client's `drained` count seen.
    bp_full: bool,
    drained: u64,
    /// The attached client's ignored acks: when their window opened and how many.
    ignored: (Instant, u32),
    tasks: [JoinHandle<()>; 2],
    /// Whether the last `attach` ended on the client's `bye logout`.
    logout: bool,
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
    sas: Option<crate::win_sas::Sequence>,
    /// A console host's `console_state`.
    console: Option<crate::win_console::Watch>,
}

impl AgentChannel {
    /// Whether the last `attach` ended because the client sent `bye logout`.
    pub fn logged_out(&self) -> bool {
        self.logout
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
            logout: false,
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

    /// `on`: a Windows host, whose agent gets `client_alive` for the attached client's `clock` echoes.
    pub fn with_client_alive(mut self, on: bool) -> AgentChannel {
        self.alive = on.then(AlivePacer::default);
        self
    }

    /// A Windows console host's channel, given the process's attention-sequence seams.
    #[cfg(any(windows, test))]
    pub fn with_sas(
        mut self,
        seams: Option<std::sync::Arc<crate::win_sas::Seams>>,
    ) -> AgentChannel {
        self.sas = seams.map(crate::win_sas::Sequence::new);
        self
    }

    /// A console host's channel, given the reads of the console's lock flag: it sends `console_state`.
    pub fn with_console(mut self, reads: Option<Arc<dyn crate::win_lock::Reads>>) -> AgentChannel {
        self.console = reads.map(crate::win_console::Watch::new);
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

    /// A counted `clock` echo from the attached client: on a Windows host, `client_alive` at most once a second,
    /// and none once the session's agent is ended (its kill hook taken).
    async fn on_clock_echo(&mut self) {
        let runs = self.runs();
        if let Some(p) = &mut self.alive
            && p.on_echo(Instant::now(), runs)
        {
            let _ = self
                .send(local::encode_message(CLIENT_ALIVE, 0, false, &[]))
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
        if m.ty.id != READY {
            return Err(ChannelError::Unexpected(m.ty.name));
        }
        let ready = Ready::decode(&m.body).map_err(bad)?;
        if ready.proto != PROTO {
            eprintln!(
                "jdvd: agent ready.proto {} differs from jdvd's {PROTO}",
                ready.proto
            );
            return Err(ChannelError::ProtoMismatch {
                agent: ready.proto,
                jdvd: PROTO,
            });
        }
        self.codecs = ready.codecs;
        self.audio
            .set_agent(ready.audio.contains(&AudioCodec::Opus));
        let m = self.recv().await?;
        if m.ty.id != LAYOUT_REPORT {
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
            READY => Err(ChannelError::Unexpected(m.ty.name)),
            LAYOUT_REPORT => self.report(&m.body).map(|()| m),
            // Kept here, so that one a lock's wait reads is not lost (#2213).
            CAPTURE_STATE => {
                let state = CaptureState::decode(&m.body).map_err(bad)?;
                if let Some(c) = &mut self.console {
                    c.on_capture(state);
                }
                Ok(m)
            }
            INPUT_DESKTOP => self.on_input_desktop(&m.body).map(|()| m),
            _ => Ok(m),
        }
    }

    /// `next` for `attach` (`--spike` keeps plain `next`): a `started` is checked
    /// against the epochs (§2), and an error takes the fatal path.
    async fn checked(&mut self) -> Result<Msg, ChannelError> {
        let r = self.next().await.and_then(|m| self.on_started(m));
        self.failed(r)
    }

    fn on_started(&mut self, m: Msg) -> Result<Msg, ChannelError> {
        if m.ty.id != STARTED {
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
            .send(local::encode_message(START, 0, true, &s.encode()))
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
        let _ = self.send(local::encode_message(PAUSE, 0, false, &[])).await;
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
        let shutdown = local::encode_message(SHUTDOWN, 0, false, &[]);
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
    /// `live` is the connection's: its `clock`s go out and the client's answers feed it;
    /// 10 s unanswered closes the connection, a malformed answer gets `error bad_message` first.
    /// `rate` is the connection's too, its control and skipped-message caps counted from
    /// `auth_ok`: going over either is `error bad_message` and a close.
    /// `audio` is whether the connection's `welcome` carried `audio`: without it,
    /// an `audio_request` is skipped and counted with the unknown types.
    pub async fn attach_counted<C: Session + SendStamped>(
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
    pub async fn attach<C: Session + SendStamped>(
        &mut self,
        client: &mut C,
        live: &mut Liveness,
    ) -> Result<(), ChannelError> {
        self.attach_counted(client, live, &mut ControlRate::new(), true)
            .await
    }

    async fn relay<C: Session + SendStamped>(
        &mut self,
        client: &mut C,
        live: &mut Liveness,
        rate: &mut ControlRate,
        audio: bool,
    ) -> Result<(), ChannelError> {
        // Every send to the client is counted by type; the count starts at zero.
        self.count.take("", 0.0);
        self.tx_since = Instant::now();
        let client = &mut crate::tx_count::Counted::new(client, self.count.clone());
        let mut q = self.queued.subscribe();
        self.logout = false;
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
                    if m.ty.id == VIDEO_FRAME {
                        // Checked whether dropped or not; outside an open epoch, dropped (§2).
                        self.on_video_frame(&m, client).await?;
                    } else if m.ty.id == TILE {
                        let ms = self.layout.as_ref().map_or(&[][..], |l| &l.monitors[..]);
                        let last = self.video.last().map(|(seq, _)| seq);
                        let open = self.open.is_some();
                        self.tiles.on_tile(&m.body, open, last, ms, &self.written, client)?;
                    } else if m.ty.id == CURSOR
                        && let Some(b) =
                            self.cursor.on_cursor(&m.body, self.open.is_some(), Instant::now())?
                    {
                        drop(client.send(crate::auth::frame(CURSOR, &b)));
                    } else if CLIP.contains(&m.ty.id) {
                        self.on_agent_clip(&m, client)?;
                    } else if FILE.contains(&m.ty.id) {
                        let (now, open) = (Instant::now().into_std(), self.open.is_some());
                        let acts = self.files.from_agent(m.ty.id, &m.body, now, open);
                        if !self.on_file(client, acts).await? {
                            return Ok(());
                        }
                    } else if m.ty.id == AUDIO {
                        self.on_agent_audio(&m, client)?;
                    } else if m.ty.id == AUDIO_STATE {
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
                        let known = m.known && (audio || h.message_type != AUDIO_REQUEST);
                        if !rate.count(h.channel, h.message_type, known) {
                            bad_message(client, "over the control or skipped-message cap");
                            return Ok(());
                        }
                        if m.header.message_type == TYPE_CLOCK {
                            match live.answered(TYPE_CLOCK, &m.body) {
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
                                KEYFRAME_REQUEST => {
                                    self.on_client_keyframe_request(&m.body).await
                                }
                                t @ (FRAME_ACK | TILE_ACK) => {
                                    let took = if t == FRAME_ACK {
                                        self.on_client_frame_ack(&m.body).await
                                    } else {
                                        self.tiles.on_ack(&m.body)
                                    };
                                    if !took && !self.ignored_ack() {
                                        bad_message(client, "over 100 ignored acks in a second");
                                        return Ok(());
                                    }
                                }
                                RESIZE => {
                                    let l = self.layout.as_ref();
                                    let ms = l.map_or(&[][..], |l| &l.monitors[..]);
                                    let now = Instant::now();
                                    if let Some(b) = self.resizer.on_resize(&m.body, ms, now) {
                                        let r = local::encode_message(RESIZE, 0, true, &b);
                                        let _ = self.send(r).await;
                                    }
                                }
                                ty @ input::KEY..=input::TOUCH => {
                                    let now = Instant::now().into_std();
                                    match self.gate.check(now, ty, &m.body) {
                                        Verdict::Forward(b) => {
                                            #[cfg(any(windows, test))]
                                            if !self.sas_forwards(ty, &b, now) {
                                                continue;
                                            }
                                            let b = local::encode_message(ty, 3, false, &b);
                                            let _ = self.send(b).await;
                                        }
                                        // Before the first `layout` too: no monitor exists yet.
                                        Verdict::Drop => {}
                                        Verdict::BadMessage => {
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
                                AUDIO_REQUEST => {
                                    if !self.on_client_audio_request(&m.body).await {
                                        bad_message(client, "a malformed audio_request");
                                        return Ok(());
                                    }
                                }
                                TYPE_BYE
                                    if Bye::decode(&m.body).is_ok_and(|b| b.reason == "logout") =>
                                {
                                    self.logout = true;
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
    fn write_layout<C: Session>(&self, client: &C) -> Vec<Monitor> {
        let (Some(l), Some(codec)) = (&self.layout, self.video.codec()) else {
            return Vec::new();
        };
        let monitors = l.monitors.iter().map(|m| ctl::Monitor {
            id: m.id.into(),
            w: m.w.into(),
            h: m.h.into(),
            scale: m.scale,
            x: m.x.into(),
            y: m.y.into(),
            codec: control_codec(codec),
        });
        let layout = Layout {
            session: self.session.clone(),
            kind: SessionKind::Virtual,
            monitors: monitors.collect(),
        };
        let _ = client.send(crate::auth::frame(TYPE_LAYOUT, &layout.encode()));
        l.monitors.clone()
    }

    /// The barrier of §2 when the latest layout differs from the one `written` to the client:
    /// each monitor whose geometry changed or that left has its unsent media discarded, each
    /// changed or new one gets a `keyframe_request` (coalesced, within an open epoch), then the
    /// new `layout` is written. The transport keeps later media behind it. Over the rate, nothing
    /// is done and the time the window opens is returned. A change to `x`, `y` or `scale` alone
    /// counts too, which costs a keyframe but never sends media against a stale layout. At
    /// `attach` the layout is written even unchanged, whatever the rate.
    async fn barrier<C: Session>(&mut self, client: &C, attach: bool) -> Option<Instant> {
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

    /// An agent `video_frame`, open epoch or not: agent_video.rs's checks, then `send_video`.
    async fn on_video_frame<C: Session>(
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
        let bp = |b: Backpressure| local::encode_message(BACKPRESSURE, 0, false, &b.encode());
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
    /// (crate::resize) and the clipboard's rate windows.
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
        let sas = self.sas.as_mut().filter(|_| ty == input::KEY);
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
    fn send_console<C: Session>(&mut self, client: &C) {
        if let Some(b) = self
            .console
            .as_mut()
            .and_then(crate::win_console::Watch::message)
        {
            drop(client.send(crate::auth::frame(crate::win_console::CONSOLE_STATE, &b)));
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
    fn on_deadline<C: Session>(&mut self, client: &C, live: &Liveness) {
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
            let m = local::encode_message(RESIZE, 0, true, &b);
            add(&self.queued, m.len());
            let _ = self.tx.send(m);
        }
        if let Some(b) = self.cursor.on_deadline(now) {
            drop(client.send(crate::auth::frame(CURSOR, &b)));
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
            codec: self.video.codec().map(control_codec),
            drops: Some(self.drops),
            audio: self.client_audio.then(|| self.audio.stat()),
            audio_drops: self.client_audio.then_some(audio_drops),
            ..Stats::default()
        };
        let _ = client.send(crate::auth::frame(TYPE_STATS, &s.encode()));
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
    fn on_agent_clip<C: Session>(&mut self, m: &Msg, client: &C) -> Result<(), ChannelError> {
        let (ty, open, now) = (m.ty.id, self.open.is_some(), Instant::now());
        match self.clip.handle(Who::Agent, now, open, ty, &m.body) {
            Out::Forward(_) if !self.clip_on => {}
            Out::Forward(b) => {
                let r = client.send(local::encode_message(ty, CLIP_CHANNEL, true, &b));
                if r == Err(TransportError::Full) {
                    if ty != crate::clipboard::REQUEST {
                        self.clip.overflow(now);
                    } else if let Ok(r) = ClipRequest::decode(&b) {
                        // Not part of the agent's transfer: it was never made, so a retry goes on.
                        self.clip.unrequest(r.id);
                    }
                }
            }
            // A fault drops the agent's transfer, unlogged: the agent must not fill jdvd's log.
            Out::Error(_) | Out::Drop => {}
            Out::Body => return Err(ChannelError::ClipboardBody),
            Out::Bad => return Err(ChannelError::Clipboard),
        }
        Ok(())
    }

    /// A client `clip_*`, sent on to the agent re-encoded. A fault gets `error` and keeps the
    /// connection; false when it was closed with `bad_message`.
    async fn on_client_clip<C: Session>(&mut self, client: &C, ty: u16, body: &[u8]) -> bool {
        match self
            .clip
            .handle(Who::Client, Instant::now(), true, ty, body)
        {
            Out::Forward(_) | Out::Error(_) if !self.clip_on => {}
            Out::Forward(b) => {
                let _ = self
                    .send(local::encode_message(ty, CLIP_CHANNEL, true, &b))
                    .await;
            }
            Out::Error(code) => {
                let e = Error { code, detail: None };
                let _ = client.send(crate::auth::frame(crate::auth::TYPE_ERROR, &e.encode()));
            }
            Out::Drop => {}
            Out::Body | Out::Bad => {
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
    async fn on_file<C: Session>(
        &mut self,
        client: &C,
        acts: Vec<Action>,
    ) -> Result<bool, ChannelError> {
        let mut acts = VecDeque::from(acts);
        while let Some(a) = acts.pop_front() {
            match a {
                Action::ToClient(ty, b) => {
                    let m = local::encode_message(ty, FILE_CHANNEL, true, &b);
                    if client.send(m) == Err(TransportError::Full) {
                        for a in self.file_refused(ty, &b).into_iter().rev() {
                            acts.push_front(a);
                        }
                    }
                }
                Action::ToAgent(ty, b) => {
                    let m = local::encode_message(ty, FILE_CHANNEL, true, &b);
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
            fr::FILE_OFFER => FileOffer::decode(b).map(|m| m.id),
            fr::FILE_ACCEPT => FileAccept::decode(b).map(|m| m.id),
            fr::FILE_CHUNK => FileChunk::decode(b).map(|m| m.id),
            fr::FILE_DONE => FileDone::decode(b).map(|m| m.id),
            _ => FileCancel::decode(b).map(|m| m.id),
        };
        // The relay made these bodies, so they decode.
        let Ok(id) = id else { return Vec::new() };
        let upload = !id.is_multiple_of(2);
        let slot = usize::from(!upload);
        match ty {
            fr::FILE_OFFER => self.files.forget(id),
            fr::FILE_CANCEL => {
                let m = local::encode_message(ty, FILE_CHANNEL, true, b);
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
                    let m = local::encode_message(fr::FILE_CANCEL, FILE_CHANNEL, true, &c);
                    self.file_pending[slot] = Some(m);
                }
                return acts;
            }
        }
        Vec::new()
    }

    /// Sends each pending `file_cancel` the client's queue now takes; the rest stay pending.
    fn send_pending_cancels<C: Session>(&mut self, client: &C) {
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

    /// The client's `frame_ack` as the local `ack`, `jdvd_recv_us` read now: once per frame sent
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
            .send(local::encode_message(ACK, 0, false, &ack.encode()))
            .await;
        true
    }

    /// An agent `audio`, checked by the relay whether dropped or not: a
    /// `Forward` goes to the client's channel 7 queue, and a send the transport refuses is counted
    /// as a drop; a `Fatal` takes the fatal path, as a bad `frame_seq` does.
    fn on_agent_audio<C: Session>(&mut self, m: &Msg, client: &C) -> Result<(), ChannelError> {
        // Before the epoch's `started` (§2) media is dropped silently: only `agent_audio_early`'s checks run.
        let out = if self.open.is_some() {
            self.audio.agent_audio(&m.body, self.now_us())
        } else {
            self.audio.agent_audio_early(&m.body)
        };
        match out {
            Outcome::Fatal(why) => return Err(ChannelError::Audio(why)),
            Outcome::Drop => {}
            Outcome::Forward(b) => {
                if client
                    .send(local::encode_message(AUDIO, 7, false, &b))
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
            StateOutcome::Fatal(why) => return Err(ChannelError::Audio(why)),
            StateOutcome::Keep(AudioState::NoSource) if !self.no_source_logged => {
                self.no_source_logged = true;
                log::info!(target: "jdv::audio", "[{}] audio: no source", self.session);
            }
            StateOutcome::Keep(_) | StateOutcome::Drop => {}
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
            let m = local::encode_message(AUDIO_ON, 0, false, &AudioOn::encode(on));
            let _ = self.send(m).await;
            if on && !self.audio_logged {
                self.audio_logged = true;
                let user = crate::login::user_field(&self.user);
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
pub(crate) fn end_fatal<C: Session>(client: &C) {
    let e = Error {
        code: ErrorCode::Internal,
        detail: None,
    };
    let _ = client.send(crate::auth::frame(crate::auth::TYPE_ERROR, &e.encode()));
    let bye = Bye {
        reason: "shutdown".into(),
    };
    let _ = client.send(crate::auth::frame(TYPE_BYE, &bye.encode()));
    client.close(CloseReason::Normal);
}

impl Drop for AgentChannel {
    fn drop(&mut self) {
        self.tasks.iter().for_each(JoinHandle::abort);
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use futures_util::{SinkExt, StreamExt};
    use jdv_proto::frame::Dir as FDir;
    use jdv_proto::local::{AGENT_TO_JDVD, Monitor, encode_message};
    use jdv_transport::Transport;
    use jdv_transport::ws::WsTransport;
    use tokio::io::{DuplexStream, duplex};
    use tokio::task::yield_now;
    use tokio::time::timeout;
    use tokio_tungstenite::WebSocketStream;
    use tokio_tungstenite::tungstenite::{Message, protocol::Role};

    /// The first filesystem spelling in `src` and its line. An identifier
    /// `fs` anywhere covers `std::fs`, `tokio::fs`, `rustix::fs`, `std::os::unix::fs` and
    /// `use std::{io, fs}`; `File::` and `OpenOptions` cover the rest (`ChannelError::File` has
    /// no `File::`).
    fn filesystem_code(src: &str) -> Option<(&'static str, &str)> {
        src.lines().find_map(|line| {
            let ident = |c: char| c.is_alphanumeric() || c == '_';
            if line.split(|c: char| !ident(c)).any(|w| w == "fs") {
                return Some(("fs", line));
            }
            ["File::", "OpenOptions"]
                .into_iter()
                .find(|n| line.contains(n))
                .map(|n| (n, line))
        })
    }

    #[test]
    fn filesystem_check_refuses_every_spelling() {
        for (src, found) in [
            ("use rustix::fs::openat;", "fs"),
            ("std::os::unix::fs::symlink(a, b)", "fs"),
            ("use std::{io, fs};", "fs"),
            ("tokio::fs::read(p)", "fs"),
            ("std::fs::read(p)", "fs"),
            ("File::open(p)", "File::"),
            ("OpenOptions::new()", "OpenOptions"),
        ] {
            let code = format!("fn relay() {{}}\n{src}\n");
            assert_eq!(filesystem_code(&code), Some((found, src)), "{src}");
        }
        assert_eq!(
            filesystem_code("Err(ChannelError::File)\nlet offs = 1;"),
            None
        );
    }

    /// The relay forwards bytes and never touches a file.
    #[test]
    fn module_has_no_filesystem_code() {
        let src = include_str!("agent_relay.rs");
        // Earlier `#[cfg(test)]` items sit above the tests module: cut at the one that opens it.
        let cut = src
            .find("#[cfg(test)]\npub(crate) mod tests {")
            .expect("the tests module opener");
        let code = &src[..cut];
        assert!(!code.contains("mod tests"), "the cut leaves the tests out");
        assert!(
            code.contains("pub(crate) fn"),
            "the cut keeps the relay code"
        );
        if let Some((found, line)) = filesystem_code(code) {
            panic!("the relay names {found}: {line}");
        }
    }

    pub(crate) fn msg(id: u16, body: &[u8]) -> Vec<u8> {
        let t = AGENT_TO_JDVD.iter().find(|t| t.id == id).unwrap();
        encode_message(id, t.channel, t.cbor, body)
    }

    pub(crate) fn ready(proto: u64) -> Vec<u8> {
        let codecs = vec![Codec::H264, Codec::Vp9];
        msg(
            READY,
            &Ready {
                proto,
                codecs,
                audio: vec![],
            }
            .encode(),
        )
    }

    fn layout() -> LayoutReport {
        let m = Monitor {
            id: 0,
            w: 1920,
            h: 1080,
            scale: 1.0,
            x: 0,
            y: 0,
        };
        LayoutReport { monitors: vec![m] }
    }

    pub(crate) fn report() -> Vec<u8> {
        msg(LAYOUT_REPORT, &layout().encode())
    }

    /// A VP9 keyframe for monitor 0 with `frame_seq` n and n payload bytes (`agent_video` checks frames).
    pub(crate) fn frame(n: usize) -> Vec<u8> {
        let payload = vec![7; n];
        let f = jdv_proto::media::VideoFrame {
            frame_seq: n as u64,
            capture_us: 0,
            monitor_id: 0,
            codec: Codec::Vp9,
            keyframe: true,
            regions: vec![],
            payload: &payload,
        };
        msg(0x0100, &f.encode().unwrap())
    }

    async fn scripted(first: &[Vec<u8>]) -> (AgentChannel, DuplexStream) {
        let (mut agent, sock) = duplex(1 << 16);
        for m in first {
            agent.write_all(m).await.unwrap();
        }
        (AgentChannel::new(sock, 4), agent)
    }

    #[tokio::test]
    async fn startup_keeps_layout_and_codecs() {
        let (mut ch, _agent) = scripted(&[ready(1), report()]).await;
        assert_eq!(ch.startup().await, Ok(()));
        assert_eq!(ch.layout(), Some(&layout()));
        assert_eq!(ch.codecs(), [Codec::H264, Codec::Vp9]);
    }

    #[tokio::test]
    async fn capture_state_after_layout_report_is_accepted() {
        let ok = msg(0x7F11, &CaptureState::Ok.encode());
        let (mut ch, _agent) = scripted(&[ready(1), report(), ok]).await;
        assert_eq!(ch.startup().await, Ok(()));
        let m = ch.next().await.expect("capture_state is not fatal");
        assert_eq!(m.ty.name, "capture_state");
        assert_eq!(m.body, CaptureState::Ok.encode());
    }

    #[tokio::test]
    async fn input_desktop_after_layout_report_is_accepted() {
        let name = InputDesktop {
            name: "Winlogon".into(),
        }
        .encode();
        let (mut ch, _agent) = scripted(&[ready(1), report(), msg(INPUT_DESKTOP, &name)]).await;
        assert_eq!(ch.startup().await, Ok(()));
        assert_eq!(ch.next().await.expect("not fatal").body, name);
    }

    #[tokio::test]
    async fn malformed_capture_state_is_a_body_error() {
        let (mut ch, _agent) = scripted(&[ready(1), report(), msg(0x7F11, &[0xFF])]).await;
        assert_eq!(ch.startup().await, Ok(()));
        assert_eq!(ch.next().await, Err(ChannelError::Body));
    }

    #[tokio::test(start_paused = true)]
    async fn startup_times_out_after_10s() {
        let (mut ch, _agent) = scripted(&[ready(1)]).await;
        assert_eq!(ch.startup().await, Err(ChannelError::Timeout));
    }

    #[tokio::test]
    async fn startup_refuses_another_proto() {
        let (mut ch, _agent) = scripted(&[ready(2), report()]).await;
        let e = ChannelError::ProtoMismatch { agent: 2, jdvd: 1 };
        assert_eq!(ch.startup().await, Err(e));
    }

    #[tokio::test]
    async fn startup_refuses_any_other_first_message() {
        for (first, name) in [(frame(4), "video_frame"), (report(), "layout_report")] {
            let (mut ch, _agent) = scripted(&[first]).await;
            assert_eq!(ch.startup().await, Err(ChannelError::Unexpected(name)));
        }
        // Media between `ready` and `layout_report` is media before startup.
        let (mut ch, _agent) = scripted(&[ready(1), frame(4)]).await;
        assert_eq!(
            ch.startup().await,
            Err(ChannelError::Unexpected("video_frame"))
        );
    }

    #[tokio::test]
    async fn each_general_fatal_row_ends_the_channel() {
        let flags = |m: &mut Vec<u8>| m[3] = 0;
        let mut no_cbor = ready(1);
        flags(&mut no_cbor);
        let mut too_long = ready(1);
        too_long[4..8].copy_from_slice(&65u32.to_le_bytes());
        too_long.truncate(HEADER_LEN); // refused before any body is read
        let unknown = encode_message(0x7F09, 0, true, &[]);
        let to_client = encode_message(0x0006, 0, true, &[]);
        let rows = [
            (unknown, ChannelError::Frame(FrameError::WrongChannelOrDir)),
            (
                to_client,
                ChannelError::Frame(FrameError::WrongChannelOrDir),
            ),
            (no_cbor, ChannelError::Frame(FrameError::FlagMismatch)),
            (too_long, ChannelError::Frame(FrameError::TooLarge)),
            (msg(READY, &[0xff, 0xff]), ChannelError::Body),
        ];
        for (bytes, want) in rows {
            let (mut ch, _agent) = scripted(&[bytes]).await;
            assert_eq!(ch.startup().await, Err(want));
        }
        let (mut ch, _agent) = scripted(&[ready(1), report(), ready(1)]).await;
        assert_eq!(ch.startup().await, Ok(()));
        assert_eq!(ch.next().await, Err(ChannelError::Unexpected("ready")));
    }

    #[tokio::test]
    async fn unknown_keys_are_dropped_and_a_split_message_is_read_whole() {
        let (mut ch, mut agent) = scripted(&[]).await;
        // ready with an extra key: {"proto": 1, "codecs": [], "x": 0}
        let body = hex_body("a3 65 70 72 6f 74 6f 01 66 63 6f 64 65 63 73 80 61 78 00");
        let (a, b) = (ready_bytes(&body), report());
        let writer = tokio::spawn(async move {
            for m in [a, b] {
                for byte in m {
                    agent.write_all(&[byte]).await.unwrap();
                    yield_now().await;
                }
            }
            agent
        });
        assert_eq!(ch.startup().await, Ok(()));
        assert!(ch.codecs().is_empty());
        writer.await.unwrap();
    }

    fn hex_body(s: &str) -> Vec<u8> {
        s.split_whitespace()
            .map(|b| u8::from_str_radix(b, 16).unwrap())
            .collect()
    }

    fn ready_bytes(body: &[u8]) -> Vec<u8> {
        msg(READY, body)
    }

    #[tokio::test]
    async fn one_message_is_held_and_the_next_is_not_read() {
        let (mut agent, sock) = duplex(64);
        let mut ch = AgentChannel::new(sock, 4);
        agent.write_all(&frame(8)).await.unwrap(); // held by the reader, nobody takes it
        let second = frame(100); // larger than the socket buffer: it only completes if read
        let w = tokio::spawn(async move {
            agent.write_all(&second).await.unwrap();
            agent
        });
        for _ in 0..20 {
            yield_now().await;
        }
        assert!(!w.is_finished());
        assert_eq!(ch.next().await.unwrap().body, frame(8)[HEADER_LEN..]);
        assert_eq!(ch.next().await.unwrap().body, frame(100)[HEADER_LEN..]);
        w.await.unwrap();
    }

    pub(crate) type Ws = WsTransport<DuplexStream>;

    async fn ws_pair() -> (Ws, Ws) {
        let (a, b) = duplex(1 << 16);
        let server = WsTransport::from_raw(a, Role::Server, FDir::ServerToClient, None).await;
        let client = WsTransport::from_raw(b, Role::Client, FDir::ClientToServer, None).await;
        (server, client)
    }

    /// A client that sends whatever it likes, unvalidated.
    async fn raw_pair() -> (Ws, WebSocketStream<DuplexStream>) {
        let (a, b) = duplex(1 << 16);
        let server = WsTransport::from_raw(a, Role::Server, FDir::ServerToClient, None).await;
        (
            server,
            WebSocketStream::from_raw_socket(b, Role::Client, None).await,
        )
    }

    fn cmsg(channel: u8, id: u16, cbor: bool, body: &[u8]) -> Vec<u8> {
        encode_message(id, channel, cbor, body)
    }

    fn layout2() -> Vec<u8> {
        let mut l = layout();
        l.monitors[0].w = 1280;
        msg(LAYOUT_REPORT, &l.encode())
    }

    async fn pump(ch: &mut AgentChannel, server: &mut Ws) -> bool {
        // True while the attach is still relaying after a moment.
        timeout(Duration::from_millis(50), ch.attach(server, &mut quiet()))
            .await
            .is_err()
    }

    /// A connection's `Liveness` that sends no `clock` and never expires.
    fn quiet() -> Liveness {
        Liveness::quiet()
    }

    pub(crate) async fn started() -> (AgentChannel, DuplexStream) {
        let (mut ch, agent) = scripted(&[ready(1), report()]).await;
        ch.startup().await.unwrap();
        (ch, agent)
    }

    #[tokio::test]
    async fn dispatch_drops_what_has_no_handler_yet() {
        let (mut ch, mut agent) = started().await;
        let (mut server, mut client) = ws_pair().await;
        // A valid tile before any epoch: dropped (its handler is crate::tiles).
        let t = crate::tiles::tests::tmsg(crate::tiles::tests::tile(1, 3, b""));
        // Agent `audio` and `audio_state` too: the relay's checks run on them,
        // but nothing is forwarded or counted outside an open epoch.
        let a = msg(
            AUDIO,
            &[&1u64.to_le_bytes()[..], &[0; 8], &[1, 0, 7]].concat(),
        );
        for m in [frame(3), t, a, msg(AUDIO_STATE, &[1]), layout2()] {
            agent.write_all(&m).await.unwrap();
        }
        let kr = ctl::KeyframeRequest { monitor: 9 };
        client.send(cmsg(0, 0x0101, true, &kr.encode())).unwrap();
        client.send(cmsg(0, 0x0102, false, &[0; 12])).unwrap();
        assert!(pump(&mut ch, &mut server).await);
        assert_eq!(ch.layout().unwrap().monitors[0].w, 1280); // all read, in order
        assert_eq!(server.close_reason(), None);
        // Nothing reached the client or the agent.
        assert!(
            timeout(Duration::from_millis(20), client.recv())
                .await
                .is_err()
        );
        let mut b = [0u8; 1];
        assert!(
            timeout(Duration::from_millis(20), agent.read(&mut b))
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn bad_client_messages_end_only_the_connection() {
        let (mut ch, mut agent) = started().await;
        // A local-only type, then a server-to-client one: `error bad_message`, then a close.
        for (id, ch_no) in [(0x7F02u16, 0u8), (0x0006, 0)] {
            let (mut server, mut client) = raw_pair().await;
            client
                .send(Message::Binary(cmsg(ch_no, id, false, &[]).into()))
                .await
                .unwrap();
            assert_eq!(ch.attach(&mut server, &mut quiet()).await, Ok(()));
            assert_eq!(server.close_reason(), Some(CloseReason::BadMessage));
            let Some(Ok(Message::Binary(b))) = client.next().await else {
                panic!("no error message")
            };
            assert_eq!(&b[1..3], &0x000Eu16.to_le_bytes());
            let e = Error::decode(&b[HEADER_LEN..]).unwrap();
            assert_eq!(e.code, ErrorCode::BadMessage);
        }
        // A text frame: a close with its own reason.
        let (mut server, mut client) = raw_pair().await;
        client.send(Message::text("hi")).await.unwrap();
        assert_eq!(ch.attach(&mut server, &mut quiet()).await, Ok(()));
        assert_eq!(server.close_reason(), Some(CloseReason::NotBinary));
        // The session lives on: the agent's stream is open and a new client attaches.
        agent.write_all(&layout2()).await.unwrap();
        let (mut server, _client) = ws_pair().await;
        assert!(pump(&mut ch, &mut server).await);
        assert_eq!(ch.layout().unwrap().monitors[0].w, 1280);
    }

    #[tokio::test]
    async fn after_a_detach_the_next_attach_needs_no_startup() {
        let (mut ch, mut agent) = started().await;
        let (mut server, client) = ws_pair().await;
        drop(client);
        assert_eq!(ch.attach(&mut server, &mut quiet()).await, Ok(()));
        // Open toward the agent and in sync from it, with no second `ready`.
        let pause = encode_message(0x7F02, 0, false, &[]);
        ch.send(pause.clone()).await.unwrap();
        let mut got = vec![0; pause.len()];
        agent.read_exact(&mut got).await.unwrap();
        assert_eq!(got, pause);
        agent.write_all(&frame(2)).await.unwrap();
        agent.write_all(&layout2()).await.unwrap();
        let (mut server, _client) = ws_pair().await;
        assert!(pump(&mut ch, &mut server).await);
        assert_eq!(ch.layout().unwrap().monitors[0].w, 1280);
    }

    #[tokio::test]
    async fn an_attach_dropped_mid_relay_loses_nothing() {
        let (mut ch, mut agent) = started().await;
        let (mut server, _client) = ws_pair().await;
        agent.write_all(&frame(3)).await.unwrap();
        assert!(pump(&mut ch, &mut server).await); // dropped while relaying
        for n in [4, 5] {
            agent.write_all(&frame(n)).await.unwrap();
        }
        let (mut server, _client) = ws_pair().await;
        assert!(pump(&mut ch, &mut server).await);
        // The frames sent while no one was attached were read in order, then the layout.
        agent.write_all(&layout2()).await.unwrap();
        agent.write_all(&frame(6)).await.unwrap();
        assert_eq!(ch.next().await.unwrap().ty.id, LAYOUT_REPORT);
        assert_eq!(ch.next().await.unwrap().body, frame(6)[HEADER_LEN..]);
    }

    #[tokio::test]
    async fn queued_messages_reach_the_agent() {
        let (mut ch, mut agent) = scripted(&[]).await;
        let pause = encode_message(0x7F02, 0, false, &[]);
        ch.send(pause.clone()).await.unwrap();
        let mut got = vec![0; pause.len()];
        agent.read_exact(&mut got).await.unwrap();
        assert_eq!(got, pause);
        drop(agent);
        assert_eq!(ch.next().await, Err(ChannelError::Closed));
    }

    // The clipboard relay's wiring. Each test authenticates its server (`authed_pair`), since
    // before `auth_done` the transport reads 78 bytes and then stays pending, which once hung a
    // test run; and every wait is bounded, on the paused clock.
    use crate::clipboard::tests::{data, offer, req};
    use crate::clipboard::{DATA, MAX_TRANSFER, OFFER, REQUEST};
    const WAIT: Duration = Duration::from_secs(5);

    async fn clip_open() -> (AgentChannel, DuplexStream) {
        let (mut ch, mut agent) = started().await;
        epoch(&mut ch, &mut agent).await;
        (ch, agent)
    }

    /// Runs `script` while one attach relays, then drops it mid-relay as a supersede does.
    async fn during(ch: &mut AgentChannel, server: &mut Ws, script: impl Future<Output = ()>) {
        let mut live = quiet();
        tokio::select! {
            r = ch.attach(server, &mut live) => panic!("the attach ended: {r:?}"),
            () = script => {}
        }
    }

    /// The client's next message other than `layout` and `stats`, if one comes in time. The
    /// deadline is on the whole wait: `stats` comes every second, so a wait on each `recv` would
    /// never end on the paused clock.
    async fn to_client(client: &mut Ws) -> Option<(u16, Vec<u8>)> {
        let next = async {
            loop {
                let m = client.recv().await.ok()??;
                if ![TYPE_LAYOUT, TYPE_STATS].contains(&m.header.message_type) {
                    return Some((m.header.message_type, m.body));
                }
            }
        };
        timeout(WAIT, next).await.ok()?
    }

    async fn to_agent(agent: &mut DuplexStream) -> Option<(u16, Vec<u8>)> {
        timeout(WAIT, read_msg(agent)).await.ok()
    }

    fn offer_id((ty, b): (u16, Vec<u8>)) -> (u16, Option<u64>) {
        (ty, ClipOffer::decode(&b).ok().map(|o| o.id))
    }

    async fn put(agent: &mut DuplexStream, ty: u16, body: &[u8]) {
        let w = timeout(WAIT, agent.write_all(&msg(ty, body))).await;
        w.expect("the relay stopped reading the agent").unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn clipboard_relays_both_ways_in_both_orders_re_encoded() {
        let (mut ch, mut agent) = clip_open().await;
        let (mut server, mut client) = authed_pair().await;
        during(&mut ch, &mut server, async {
            let mime = vec!["image/png".into(), "TEXT/plain".into()];
            put(
                &mut agent,
                OFFER,
                &ClipOffer {
                    id: 2,
                    mime,
                    size: 2,
                }
                .encode(),
            )
            .await;
            let (ty, b) = to_client(&mut client).await.unwrap();
            let utf8 = vec!["text/plain;charset=utf-8".to_string()];
            assert_eq!((ty, ClipOffer::decode(&b).unwrap().mime), (OFFER, utf8));
            // The paste path, then a request for the agent's offer.
            for (ty, body) in [
                (OFFER, offer(1, 3)),
                (DATA, data(1, 0, true, 3)),
                (REQUEST, req(2)),
            ] {
                client.send(cmsg(4, ty, true, &body)).unwrap();
                assert_eq!(to_agent(&mut agent).await.unwrap().0, ty);
            }
            put(&mut agent, DATA, &data(2, 0, true, 2)).await;
            assert_eq!(to_client(&mut client).await.unwrap().0, DATA);
        })
        .await;
        assert_eq!(server.close_reason(), None);
    }

    #[tokio::test(start_paused = true)]
    async fn an_attach_dropped_mid_relay_leaves_no_clipboard_state() {
        // A supersede or an expired token drops `attach` before it returns.
        let (mut ch, mut agent) = clip_open().await;
        let (mut server, mut client) = authed_pair().await;
        during(&mut ch, &mut server, async {
            client.send(cmsg(4, OFFER, true, &offer(1, 6))).unwrap();
            assert_eq!(to_agent(&mut agent).await.unwrap().0, OFFER);
            put(&mut agent, OFFER, &offer(2, 6)).await;
            put(&mut agent, DATA, &data(2, 0, false, 3)).await;
            for ty in [OFFER, DATA] {
                assert_eq!(to_client(&mut client).await.unwrap().0, ty);
            }
        })
        .await;
        let (mut server, mut client) = authed_pair().await;
        during(&mut ch, &mut server, async {
            // The old client's offer and the agent's transfer to it are gone, then a marker.
            client
                .send(cmsg(4, DATA, true, &data(1, 0, false, 3)))
                .unwrap();
            client.send(cmsg(4, OFFER, true, &offer(3, 1))).unwrap();
            assert_eq!(
                offer_id(to_agent(&mut agent).await.unwrap()),
                (OFFER, Some(3))
            );
            put(&mut agent, DATA, &data(2, 3, true, 3)).await;
            put(&mut agent, OFFER, &offer(4, 1)).await;
            assert_eq!(
                offer_id(to_client(&mut client).await.unwrap()),
                (OFFER, Some(4))
            );
        })
        .await;
    }

    #[tokio::test(start_paused = true)]
    async fn the_agents_clipboard_before_started_is_not_relayed() {
        // It belonged to the previous client.
        let (mut ch, mut agent) = started().await;
        ch.start(Codec::Vp9, 1, 1).await;
        assert_eq!(to_agent(&mut agent).await.unwrap().0, START);
        put(&mut agent, OFFER, &offer(2, 3)).await;
        put(&mut agent, DATA, &data(2, 0, true, 3)).await;
        agent.write_all(&started_msg(1)).await.unwrap();
        put(&mut agent, OFFER, &offer(4, 3)).await;
        let (mut server, mut client) = authed_pair().await;
        during(&mut ch, &mut server, async {
            assert_eq!(
                offer_id(to_client(&mut client).await.unwrap()),
                (OFFER, Some(4))
            );
        })
        .await;
    }

    #[tokio::test(start_paused = true)]
    async fn a_clipboard_fault_is_an_error_that_ends_neither_the_link_nor_the_session() {
        let (mut ch, mut agent) = clip_open().await;
        let (mut server, mut client) = authed_pair().await;
        let too_large = (crate::auth::TYPE_ERROR, Some(ErrorCode::TooLarge));
        let error = |(ty, b): (u16, Vec<u8>)| (ty, Error::decode(&b).ok().map(|e| e.code));
        during(&mut ch, &mut server, async {
            // Data past the size the offer declared is dropped, with `error`.
            for (ty, body) in [(OFFER, offer(1, 4)), (DATA, data(1, 0, false, 9))] {
                client.send(cmsg(4, ty, true, &body)).unwrap();
            }
            assert_eq!(error(to_client(&mut client).await.unwrap()), too_large);
            // An offer over the cap is `error` too, and the link stays up.
            for o in [offer(3, MAX_TRANSFER + 1), offer(5, 1)] {
                client.send(cmsg(4, OFFER, true, &o)).unwrap();
            }
            assert_eq!(error(to_client(&mut client).await.unwrap()), too_large);
            for id in [1, 5] {
                assert_eq!(
                    offer_id(to_agent(&mut agent).await.unwrap()),
                    (OFFER, Some(id))
                );
            }
            // The agent's: past the size, then out of sequence. Only the offers go on.
            put(&mut agent, OFFER, &offer(2, 1)).await;
            put(&mut agent, DATA, &data(2, 0, false, 2)).await;
            put(&mut agent, OFFER, &offer(4, 1)).await;
            put(&mut agent, DATA, &data(4, 1, true, 0)).await;
            put(&mut agent, OFFER, &offer(6, 1)).await;
            for id in [2, 4, 6] {
                assert_eq!(
                    offer_id(to_client(&mut client).await.unwrap()),
                    (OFFER, Some(id))
                );
            }
        })
        .await;
        assert_eq!(server.close_reason(), None);
        // A wrong parity is still `bad_message` and a close.
        client.send(cmsg(4, OFFER, true, &offer(2, 1))).unwrap();
        let r = timeout(WAIT, ch.attach(&mut server, &mut quiet())).await;
        assert_eq!(r, Ok(Ok(())));
        assert_eq!(server.close_reason(), Some(CloseReason::BadMessage));
    }

    #[tokio::test(start_paused = true)]
    async fn a_full_bulk_queue_stops_the_agents_transfer_until_its_next_offer() {
        let (mut ch, mut agent) = clip_open().await;
        let (mut server, mut client) = authed_pair().await;
        // 40 chunks of 32 KiB: more than the client's 1 MiB queue and the socket hold.
        let (n, step) = (40, 32768);
        during(&mut ch, &mut server, async {
            put(&mut agent, OFFER, &offer(2, n * step + 1)).await;
            for i in 0..n {
                put(&mut agent, DATA, &data(2, i * step, false, step as usize)).await;
            }
            let mut got = Vec::new();
            let _ = timeout(WAIT, async {
                while let Some((ty, b)) = to_client(&mut client).await {
                    got.push((
                        ty,
                        (ty == DATA).then(|| ClipData::decode(&b).unwrap().offset),
                    ));
                }
            })
            .await;
            // The offer and a prefix of the data arrived, then nothing more of it.
            let k = got.len() as u64 - 1;
            assert!(0 < k && k < n, "{k} of {n} chunks");
            let want = (0..k).map(|i| (DATA, Some(i * step)));
            assert_eq!(
                got,
                [(OFFER, None)].into_iter().chain(want).collect::<Vec<_>>()
            );
            put(&mut agent, DATA, &data(2, k * step, false, 1)).await;
            put(&mut agent, OFFER, &offer(4, 1)).await;
            put(&mut agent, DATA, &data(4, 0, true, 1)).await;
            assert_eq!(
                offer_id(to_client(&mut client).await.unwrap()),
                (OFFER, Some(4))
            );
            let (ty, b) = to_client(&mut client).await.unwrap();
            assert_eq!((ty, ClipData::decode(&b).unwrap().id), (DATA, 4));
        })
        .await;
    }

    /// A client whose queue refuses its first `n` sends, and records the rest.
    struct Refusing(std::sync::Mutex<(u32, Vec<Vec<u8>>)>);

    impl Refusing {
        fn new(n: u32) -> Self {
            Refusing(std::sync::Mutex::new((n, Vec::new())))
        }
    }

    impl Transport for Refusing {
        fn send(&self, msg: Vec<u8>) -> Result<jdv_transport::SendOutcome, TransportError> {
            let mut s = self.0.lock().unwrap();
            if s.0 > 0 {
                s.0 -= 1;
                return Err(TransportError::Full);
            }
            s.1.push(msg);
            let replaced_unsent = false;
            Ok(jdv_transport::SendOutcome { replaced_unsent })
        }
        async fn recv(&mut self) -> Result<Option<jdv_transport::Incoming>, TransportError> {
            std::future::pending().await
        }
    }

    impl Session for Refusing {
        fn send_video(&self, _: Vec<u8>) -> Result<SendVideo, TransportError> {
            unreachable!()
        }
        fn auth_done(&self) {}
        fn close(&self, _: CloseReason) {}
        fn close_reason(&self) -> Option<CloseReason> {
            None
        }
        fn control_queue_state(&self) -> watch::Receiver<jdv_transport::queues::LinkState> {
            unreachable!()
        }
        fn slot_events(&self) -> watch::Receiver<SlotState> {
            unreachable!()
        }
        fn close_events(&self) -> watch::Receiver<Option<CloseReason>> {
            unreachable!()
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_request_refused_by_a_full_queue_reaches_the_client_when_retried() {
        let (mut ch, mut agent) = clip_open().await;
        let o = ch
            .clip
            .handle(Who::Client, Instant::now(), true, OFFER, &offer(1, 3));
        assert!(matches!(o, Out::Forward(_)));
        let client = Refusing::new(1);
        for _ in 0..2 {
            put(&mut agent, REQUEST, &req(1)).await;
            let m = loop {
                let m = timeout(WAIT, ch.checked()).await.unwrap().unwrap();
                if m.ty.id == REQUEST {
                    break m;
                }
            };
            ch.on_agent_clip(&m, &client).unwrap();
        }
        let sent = &client.0.lock().unwrap().1;
        assert_eq!(sent.len(), 1, "the retry was dropped");
        let h = Header::decode(sent[0][..HEADER_LEN].try_into().unwrap()).unwrap();
        assert_eq!(h.message_type, REQUEST);
    }

    #[tokio::test(start_paused = true)]
    async fn an_agents_undecodable_clip_body_and_odd_offer_each_name_their_cause() {
        for (body, e) in [
            (vec![0xff], ChannelError::ClipboardBody),
            (offer(1, 1), ChannelError::Clipboard),
        ] {
            let (mut ch, mut agent) = clip_open().await;
            put(&mut agent, OFFER, &body).await;
            let (mut server, _client) = authed_pair().await;
            let r = timeout(WAIT, ch.attach(&mut server, &mut quiet())).await;
            assert_eq!(r, Ok(Err(e)));
        }
    }

    // Epochs, the fatal path and the queue to the agent.
    use std::sync::atomic::{AtomicBool, Ordering::SeqCst};

    fn started_msg(epoch: u64) -> Vec<u8> {
        msg(STARTED, &Started { epoch }.encode())
    }

    pub(crate) async fn read_msg(agent: &mut (impl AsyncRead + Unpin)) -> (u16, Vec<u8>) {
        let mut h = [0u8; HEADER_LEN];
        agent.read_exact(&mut h).await.unwrap();
        let h = Header::decode(&h).unwrap();
        let mut b = vec![0; h.length as usize];
        agent.read_exact(&mut b).await.unwrap();
        (h.message_type, b)
    }

    async fn killable(first: &[Vec<u8>]) -> (AgentChannel, DuplexStream, Arc<AtomicBool>) {
        let (mut agent, sock) = duplex(1 << 16);
        for m in first {
            agent.write_all(m).await.unwrap();
        }
        let killed = Arc::new(AtomicBool::new(false));
        let k = killed.clone();
        let ch = AgentChannel::new(sock, 4).with_kill(move || k.store(true, SeqCst));
        (ch, agent, killed)
    }

    async fn expect_fatal_messages(client: &mut Ws) {
        let m = client.recv().await.unwrap().unwrap();
        assert_eq!(m.header.message_type, crate::auth::TYPE_ERROR);
        assert_eq!(Error::decode(&m.body).unwrap().code, ErrorCode::Internal);
        let m = client.recv().await.unwrap().unwrap();
        assert_eq!(m.header.message_type, TYPE_BYE);
        assert_eq!(Bye::decode(&m.body).unwrap().reason, "shutdown");
        assert!(
            !matches!(client.recv().await, Ok(Some(_))),
            "then the close"
        );
    }

    #[tokio::test]
    async fn start_only_after_startup_with_the_configured_limits() {
        let (mut ch, mut agent) = scripted(&[ready(1)]).await;
        assert_eq!(ch.start(Codec::Vp9, 20_000_000, 30).await, None);
        agent.write_all(&report()).await.unwrap();
        ch.startup().await.unwrap();
        assert_eq!(ch.start(Codec::Vp9, 20_000_000, 30).await, Some(1));
        let (t, b) = read_msg(&mut agent).await; // the first thing the agent gets
        assert_eq!(t, START);
        let want = Start {
            epoch: 1,
            codec: Codec::Vp9,
            max_bitrate_bps: 20_000_000,
            max_fps: 30,
            frame_seq_base: None,
            tile_seq_base: None,
            files: None,
        };
        assert_eq!(Start::decode(&b), Ok(want));
    }

    #[tokio::test]
    async fn start_says_files_false_only_with_file_transfer_off() {
        for on in [true, false] {
            let (ch, mut agent) = scripted(&[ready(1)]).await;
            let mut ch = ch.with_file_transfer(on);
            agent.write_all(&report()).await.unwrap();
            ch.startup().await.unwrap();
            ch.start(Codec::Vp9, 1, 1).await;
            let (t, b) = read_msg(&mut agent).await;
            assert_eq!(t, START);
            assert_eq!(Start::decode(&b).unwrap().files, (!on).then_some(false));
        }
    }

    /// The epoch and the bases of the `start` the agent reads next.
    async fn start_of(agent: &mut DuplexStream) -> (u64, Option<u64>, Option<u64>) {
        let (t, b) = read_msg(agent).await;
        assert_eq!(t, START);
        let s = Start::decode(&b).unwrap();
        (s.epoch, s.frame_seq_base, s.tile_seq_base)
    }

    // A console host's channel spans its agents.
    #[tokio::test]
    async fn a_console_hosts_next_agent_numbers_on_from_the_bases() {
        let (ch, mut agent, killed) = killable(&[ready(1), report()]).await;
        let mut ch = ch.with_client_alive(true);
        ch.startup().await.unwrap();
        ch.start(Codec::Vp9, 1, 1).await;
        assert_eq!(start_of(&mut agent).await, (1, Some(0), Some(0)));
        // Frame 7 and tile 4 are accepted, and then the agent goes: its own end, not a violation.
        let (mut server, mut client) = authed_pair().await;
        let tile = crate::tiles::tests::tmsg(crate::tiles::tests::tile(4, 7, b""));
        let sent = [started_msg(1), frame(7), tile].concat();
        agent.write_all(&sent).await.unwrap();
        drop(agent);
        let r = ch.attach(&mut server, &mut quiet()).await;
        assert_eq!(r, Err(ChannelError::Closed));
        assert!(killed.load(SeqCst) && !ch.runs() && !ch.violated());
        // The next agent takes its place: a new epoch, numbered from above the last values accepted.
        let (mut agent, sock) = duplex(1 << 16);
        let startup = [ready(1), report()].concat();
        agent.write_all(&startup).await.unwrap();
        let killed = Arc::new(AtomicBool::new(false));
        let hook = killed.clone();
        ch.replace(sock, Box::new(move || hook.store(true, SeqCst)));
        ch.startup().await.unwrap();
        ch.start(Codec::Vp9, 1, 1).await;
        assert_eq!(start_of(&mut agent).await, (2, Some(7), Some(4)));
        assert!(ch.runs() && !killed.load(SeqCst));
        // A frame at the base is a violation, as one at its predecessor's number is: that agent is ended, and the
        // client gets no reply, which is the supervisor's to give.
        let sent = [started_msg(2), frame(7)].concat();
        agent.write_all(&sent).await.unwrap();
        let r = ch.attach(&mut server, &mut quiet()).await;
        assert_eq!(r, Err(ChannelError::Video("frame_seq")));
        assert!(killed.load(SeqCst) && !ch.runs() && ch.violated());
        let got = drain(&mut client).await;
        let error = |m: &jdv_transport::Incoming| m.header.message_type == crate::auth::TYPE_ERROR;
        assert!(!got.is_empty() && !got.iter().any(error));
    }

    #[tokio::test]
    async fn replace_ends_an_agent_that_still_runs() {
        let (mut ch, _agent, killed) = killable(&[]).await;
        ch.replace(duplex(64).0, Box::new(|| {}));
        assert!(killed.load(SeqCst) && ch.runs());
    }

    #[tokio::test]
    async fn stale_and_paused_started_are_dropped_and_the_matching_one_opens() {
        let (mut ch, mut agent) = started().await;
        ch.start(Codec::Vp9, 1, 1).await;
        ch.start(Codec::Vp9, 1, 1).await;
        agent.write_all(&started_msg(1)).await.unwrap(); // older than the last start
        assert!(ch.checked().await.is_ok());
        assert_eq!(ch.open, None);
        agent.write_all(&started_msg(2)).await.unwrap();
        assert!(ch.checked().await.is_ok());
        assert_eq!(ch.open, Some(2));
        ch.pause().await;
        assert_eq!(ch.open, None);
        ch.start(Codec::Vp9, 1, 1).await;
        ch.pause().await;
        agent.write_all(&started_msg(3)).await.unwrap(); // its epoch was ended by pause
        assert!(ch.checked().await.is_ok());
        assert_eq!(ch.open, None);
    }

    #[tokio::test]
    async fn started_before_any_start_is_fatal() {
        let (mut ch, mut agent) = started().await;
        agent.write_all(&started_msg(0)).await.unwrap();
        assert_eq!(ch.checked().await, Err(ChannelError::Epoch(0)));
    }

    #[tokio::test]
    async fn a_started_never_sent_or_repeated_is_fatal() {
        // (starts sent, started epochs from the agent); the last one is fatal.
        for (starts, epochs) in [(1, vec![0]), (1, vec![2]), (1, vec![1, 1]), (2, vec![2, 2])] {
            let (mut ch, mut agent) = started().await;
            for _ in 0..starts {
                ch.start(Codec::Vp9, 1, 1).await;
            }
            for e in &epochs {
                agent.write_all(&started_msg(*e)).await.unwrap();
            }
            for _ in 1..epochs.len() {
                assert!(ch.checked().await.is_ok());
            }
            let last = *epochs.last().unwrap();
            assert_eq!(ch.checked().await, Err(ChannelError::Epoch(last)));
        }
    }

    #[tokio::test]
    async fn media_outside_an_open_epoch_is_dropped() {
        let (mut ch, mut agent) = started().await;
        let (mut server, _client) = ws_pair().await;
        agent.write_all(&frame(1)).await.unwrap(); // before the first start
        ch.start(Codec::Vp9, 1, 1).await;
        agent.write_all(&frame(2)).await.unwrap(); // between start and started
        agent.write_all(&started_msg(1)).await.unwrap();
        agent.write_all(&frame(3)).await.unwrap(); // in the open epoch
        assert!(pump(&mut ch, &mut server).await);
        assert_eq!(ch.hooked, 1);
        ch.pause().await;
        agent.write_all(&frame(4)).await.unwrap(); // after pause
        assert!(pump(&mut ch, &mut server).await);
        assert_eq!(ch.hooked, 1);
        assert_eq!(server.close_reason(), None);
    }

    #[tokio::test]
    async fn the_fatal_path_shuts_down_kills_then_ends_the_client() {
        let (mut ch, mut agent, killed) = killable(&[ready(1), report()]).await;
        ch.startup().await.unwrap();
        let (mut server, mut client) = ws_pair().await;
        agent.write_all(&started_msg(7)).await.unwrap(); // never sent
        assert_eq!(
            ch.attach(&mut server, &mut quiet()).await,
            Err(ChannelError::Epoch(7))
        );
        assert!(killed.load(SeqCst));
        assert_eq!(read_msg(&mut agent).await.0, SHUTDOWN);
        expect_fatal_messages(&mut client).await;
        // A startup error takes the same path (with no client attached).
        let (mut ch, mut agent, killed) = killable(&[frame(1)]).await;
        assert!(ch.startup().await.is_err());
        assert!(killed.load(SeqCst));
        assert_eq!(read_msg(&mut agent).await.0, SHUTDOWN);
    }

    #[tokio::test(start_paused = true)]
    async fn a_full_queue_stops_reading_the_client_and_10s_of_it_is_fatal() {
        let (mut ch, _agent, killed) = killable(&[ready(1), report()]).await;
        ch.startup().await.unwrap();
        let t0 = Instant::now();
        ch.send(vec![0; QUEUE_LIMIT]).await.unwrap(); // over the socket's buffer: stays queued
        let (mut server, mut client) = raw_pair().await;
        client.send(Message::text("hi")).await.unwrap(); // a close, were it read
        let nine = Duration::from_secs(9);
        assert!(
            timeout(nine, ch.attach(&mut server, &mut quiet()))
                .await
                .is_err()
        );
        assert_eq!(server.close_reason(), None);
        assert!(!killed.load(SeqCst));
        assert_eq!(
            ch.attach(&mut server, &mut quiet()).await,
            Err(ChannelError::QueueFull)
        );
        assert_eq!(t0.elapsed(), QUEUE_STALL);
        assert!(killed.load(SeqCst));
        assert_eq!(server.close_reason(), Some(CloseReason::Normal)); // the text was never read
    }

    #[tokio::test(start_paused = true)]
    async fn a_drained_queue_resumes_reading_the_client() {
        let (mut ch, mut agent) = started().await;
        ch.send(vec![0; QUEUE_LIMIT]).await.unwrap();
        let (mut server, mut client) = raw_pair().await;
        client.send(Message::text("hi")).await.unwrap();
        let five = Duration::from_secs(5);
        assert!(
            timeout(five, ch.attach(&mut server, &mut quiet()))
                .await
                .is_err()
        );
        assert_eq!(server.close_reason(), None);
        let drain = tokio::spawn(async move {
            let mut b = vec![0; QUEUE_LIMIT];
            agent.read_exact(&mut b).await.unwrap();
            agent
        });
        assert_eq!(ch.attach(&mut server, &mut quiet()).await, Ok(()));
        assert_eq!(server.close_reason(), Some(CloseReason::NotBinary));
        drain.await.unwrap();
    }

    // The layout barrier.
    use jdv_proto::media::{KeyframeRequest, Region, VideoFrame};

    fn mon(id: u16) -> Monitor {
        Monitor { id, ..mon0() }
    }

    fn mon0() -> Monitor {
        layout().monitors[0]
    }

    fn of(monitors: Vec<Monitor>) -> LayoutReport {
        LayoutReport { monitors }
    }

    fn report_w(w: u32) -> Vec<u8> {
        let mut l = layout();
        l.monitors[0].w = w;
        msg(LAYOUT_REPORT, &l.encode())
    }

    /// Epoch 1 on VP9, its `started` written for the next attach to read.
    async fn epoch(ch: &mut AgentChannel, agent: &mut DuplexStream) {
        ch.start(Codec::Vp9, 1, 1).await;
        assert_eq!(read_msg(agent).await.0, START);
        agent.write_all(&started_msg(1)).await.unwrap();
    }

    pub(crate) async fn authed_pair() -> (Ws, Ws) {
        let (server, client) = ws_pair().await;
        server.auth_done();
        client.auth_done();
        (server, client)
    }

    /// The client's next message, `stats` skipped.
    async fn recv_media(client: &mut Ws) -> jdv_transport::Incoming {
        loop {
            let m = client.recv().await.unwrap().unwrap();
            if m.header.message_type != TYPE_STATS {
                return m;
            }
        }
    }

    async fn recv_layout(client: &mut Ws) -> Layout {
        let m = recv_media(client).await;
        assert_eq!(m.header.message_type, TYPE_LAYOUT);
        Layout::decode(&m.body).unwrap()
    }

    /// A VP9 keyframe with `n` payload bytes and one region `w` wide.
    fn key(frame_seq: u64, monitor_id: u16, n: usize, w: u16) -> Vec<u8> {
        let payload = vec![7; n];
        let f = VideoFrame {
            frame_seq,
            capture_us: 0,
            monitor_id,
            codec: Codec::Vp9,
            keyframe: true,
            regions: vec![Region {
                x: 0,
                y: 0,
                w,
                h: 1,
            }],
            payload: &payload,
        };
        msg(VIDEO_FRAME, &f.encode().unwrap())
    }

    async fn recv_seq(client: &mut Ws) -> u64 {
        let m = recv_media(client).await;
        assert_eq!(m.header.message_type, VIDEO_FRAME);
        VideoFrame::decode(&m.body).unwrap().frame_seq
    }

    #[tokio::test]
    async fn each_layout_report_check_is_fatal() {
        let with = |f: fn(&mut Monitor)| {
            let mut m = mon0();
            f(&mut m);
            m
        };
        let edge = |id| Monitor {
            id,
            ..with(|m| (m.w, m.h, m.scale, m.x, m.y) = (64, 8192, 0.5, -32767, 32767))
        };
        let with = |f| of(vec![with(f)]);
        let ok = [
            of((0..16).map(edge).collect()),
            with(|m| (m.w, m.h, m.scale, m.x, m.y) = (8192, 64, 4.0, 32767, -32767)),
        ];
        for l in &ok {
            assert_eq!(check_layout(l), Ok(()), "{l:?}");
        }
        let bad = [
            of(vec![]),
            of((0..17).map(edge).collect()),
            of(vec![mon(3), mon(3)]),
            with(|m| m.w = 63),
            with(|m| m.w = 8193),
            with(|m| m.h = 63),
            with(|m| m.h = 8193),
            with(|m| m.x = 32768),
            with(|m| m.x = -32768),
            with(|m| m.y = 32768),
            with(|m| m.y = -32768),
            with(|m| m.scale = 0.49),
            with(|m| m.scale = 4.01),
            with(|m| m.scale = f64::NAN),
            with(|m| m.scale = f64::INFINITY),
        ];
        for l in &bad {
            assert_eq!(check_layout(l), Err(ChannelError::Geometry), "{l:?}");
        }
        // At startup, and later through the fatal path; a refused report is never applied.
        let first = msg(LAYOUT_REPORT, &bad[3].encode());
        let (mut ch, _agent, killed) = killable(&[ready(1), first]).await;
        assert_eq!(ch.startup().await, Err(ChannelError::Geometry));
        assert!(killed.load(SeqCst));
        let (mut ch, mut agent, killed) = killable(&[ready(1), report()]).await;
        ch.startup().await.unwrap();
        let later = msg(LAYOUT_REPORT, &bad[0].encode());
        agent.write_all(&later).await.unwrap();
        let (mut server, mut client) = ws_pair().await;
        assert_eq!(
            ch.attach(&mut server, &mut quiet()).await,
            Err(ChannelError::Geometry)
        );
        assert!(killed.load(SeqCst));
        expect_fatal_messages(&mut client).await;
        assert_eq!(ch.layout(), Some(&layout()));
    }

    #[tokio::test]
    async fn every_attach_gets_the_layout_before_the_first_frame() {
        let (ch, mut agent) = scripted(&[ready(1), report()]).await;
        let mut ch = ch.with_session("s-1");
        ch.startup().await.unwrap();
        epoch(&mut ch, &mut agent).await;
        agent.write_all(&frame(1)).await.unwrap();
        for n in [1, 2] {
            let (mut server, mut client) = authed_pair().await;
            assert!(pump(&mut ch, &mut server).await);
            let l = recv_layout(&mut client).await;
            assert_eq!((l.session.as_str(), l.kind), ("s-1", SessionKind::Virtual));
            let [m] = &l.monitors[..] else { panic!() };
            let want = (0, 1920, 1080, 0, 0, 1.0, ctl::Codec::Vp9);
            assert_eq!((m.id, m.w, m.h, m.x, m.y, m.scale, m.codec), want);
            assert_eq!(recv_seq(&mut client).await, n);
            agent.write_all(&frame(n as usize + 1)).await.unwrap(); // for the next attach
        }
    }

    #[tokio::test]
    async fn the_barrier_discards_changed_and_removed_monitors_and_requests_keyframes() {
        let (mut agent, sock) = duplex(1 << 20);
        let three = of(vec![mon(0), mon(1), mon(2)]).encode();
        agent.write_all(&ready(1)).await.unwrap();
        agent.write_all(&msg(LAYOUT_REPORT, &three)).await.unwrap();
        let mut ch = AgentChannel::new(sock, 4);
        ch.startup().await.unwrap();
        epoch(&mut ch, &mut agent).await;
        // Monitor 2's large keyframe fills the client's socket, so the next three stay unsent.
        for (seq, id, n) in [(1, 2, 1 << 18), (2, 0, 8), (3, 1, 8), (4, 2, 8)] {
            agent.write_all(&key(seq, id, n, 1)).await.unwrap();
        }
        // Monitor 0 resized, monitor 1 gone, monitor 2 unchanged.
        let next = of(vec![Monitor { w: 1280, ..mon0() }, mon(2)]).encode();
        agent.write_all(&msg(LAYOUT_REPORT, &next)).await.unwrap();
        let (mut server, mut client) = authed_pair().await;
        assert!(pump(&mut ch, &mut server).await);
        // One request, for the changed monitor still in the layout.
        let (t, b) = read_msg(&mut agent).await;
        assert_eq!(t, local::KEYFRAME_REQUEST);
        assert_eq!(KeyframeRequest::decode(&b).unwrap().monitor_id, 0);
        let mut one = [0u8; 1];
        let idle = timeout(Duration::from_millis(20), agent.read(&mut one));
        assert!(idle.await.is_err());
        // The client: the attach's layout, the frame on the wire, the new layout, then only
        // monitor 2's frame, whose geometry didn't change.
        assert_eq!(recv_layout(&mut client).await.monitors.len(), 3);
        assert_eq!(recv_seq(&mut client).await, 1);
        let l = recv_layout(&mut client).await;
        let ids: Vec<_> = l.monitors.iter().map(|m| (m.id, m.w)).collect();
        assert_eq!(ids, [(0, 1280), (2, 1920)]);
        assert_eq!(recv_seq(&mut client).await, 4);
        let more = timeout(Duration::from_millis(20), client.recv()).await;
        assert!(more.is_err());
    }

    /// Media is validated against the latest report received (§3), even one over the rate, whose
    /// `layout` waits for the window (§2). A keyframe at that report's size is not fatal; the
    /// client gets that `layout` before the monitor's next frame.
    #[tokio::test(start_paused = true)]
    async fn a_frame_at_a_report_over_the_rate_waits_for_its_layout() {
        let (mut ch, mut agent) = started().await;
        epoch(&mut ch, &mut agent).await;
        let wide = |seq| key(seq, 0, 1, 2560);
        // Ten changes fill the second; the eleventh grows monitor 0 past every earlier one.
        for w in (1001..=1010).chain([2560]) {
            agent.write_all(&report_w(w)).await.unwrap();
        }
        agent.write_all(&wide(1)).await.unwrap();
        let (mut server, mut client) = authed_pair().await;
        let almost = LAYOUT_WINDOW - Duration::from_millis(1);
        assert!(
            timeout(almost, ch.attach(&mut server, &mut quiet()))
                .await
                .is_err()
        );
        // Within the window: layouts only, the last one the tenth change's.
        let mut last = 0;
        while let Ok(m) = timeout(Duration::from_millis(1), client.recv()).await {
            let m = m.unwrap().unwrap();
            assert_eq!(m.header.message_type, TYPE_LAYOUT);
            last = Layout::decode(&m.body).unwrap().monitors[0].w;
        }
        assert_eq!(last, 1010);
        // The first change asked for a keyframe; the one that answered it waited, so when the
        // window opens the barrier asks again, after the latest layout.
        let req = (local::KEYFRAME_REQUEST, 0u16.to_le_bytes().to_vec());
        assert_eq!(read_msg(&mut agent).await, req);
        let mut live = quiet();
        let opens = timeout(LAYOUT_WINDOW, ch.attach(&mut server, &mut live));
        assert!(opens.await.is_err());
        assert_eq!(recv_layout(&mut client).await.monitors[0].w, 2560);
        let again = timeout(Duration::from_millis(20), read_msg(&mut agent));
        assert_eq!(again.await.unwrap(), req);
        agent.write_all(&wide(2)).await.unwrap();
        assert!(pump(&mut ch, &mut server).await);
        assert_eq!(recv_layout(&mut client).await.monitors[0].w, 2560); // this attach's
        assert_eq!(recv_seq(&mut client).await, 2);
    }

    // The connection's clock and `stats` during an attach.
    use jdv_proto::control::Clock;

    /// The client's messages until none comes for 1 ms.
    pub(crate) async fn drain(client: &mut Ws) -> Vec<jdv_transport::Incoming> {
        let mut got = Vec::new();
        while let Ok(Ok(Some(m))) = timeout(Duration::from_millis(1), client.recv()).await {
            got.push(m);
        }
        got
    }

    pub(crate) fn clocks(got: &[jdv_transport::Incoming]) -> Vec<Clock> {
        let c = got.iter().filter(|m| m.header.message_type == TYPE_CLOCK);
        c.map(|m| Clock::decode(&m.body).unwrap()).collect()
    }

    /// The client's answer to `c`, received and sent at `t_us` on its clock.
    pub(crate) fn answer(client: &Ws, c: &Clock, t_us: u64) {
        let (t2_us, t3_us) = (Some(t_us), Some(t_us));
        let (seq, t1_us) = (c.seq, c.t1_us);
        let a = Clock {
            seq,
            t1_us,
            t2_us,
            t3_us,
        }
        .encode();
        client.send(cmsg(0, TYPE_CLOCK, true, &a)).unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn a_clock_every_second_and_ten_silent_seconds_close() {
        let (mut ch, _agent) = started().await;
        let (mut server, mut client) = authed_pair().await;
        let t0 = Instant::now();
        let mut live = Liveness::new(t0);
        assert_eq!(ch.attach(&mut server, &mut live).await, Ok(()));
        assert_eq!(t0.elapsed(), Duration::from_secs(10));
        assert_eq!(server.close_reason(), Some(CloseReason::Normal));
        let got = clocks(&drain(&mut client).await);
        let got: Vec<_> = got.iter().map(|c| (c.seq, c.t1_us)).collect();
        let want: Vec<_> = (0..10).map(|n| (n, n * 1_000_000)).collect();
        assert_eq!(got, want);
    }

    #[tokio::test(start_paused = true)]
    async fn answers_keep_it_open_and_a_malformed_one_gets_bad_message() {
        let (mut ch, _agent) = started().await;
        let (mut server, mut client) = authed_pair().await;
        let t0 = Instant::now();
        let mut live = Liveness::new(t0);
        while t0.elapsed() < Duration::from_secs(15) {
            let r = timeout(
                Duration::from_millis(500),
                ch.attach(&mut server, &mut live),
            );
            assert!(r.await.is_err());
            for c in clocks(&drain(&mut client).await) {
                answer(&client, &c, 0);
            }
        }
        assert_eq!(server.close_reason(), None);
        client.send(cmsg(0, TYPE_CLOCK, true, &[0xa0])).unwrap(); // {}: no seq
        assert_eq!(ch.attach(&mut server, &mut live).await, Ok(()));
        assert_eq!(server.close_reason(), Some(CloseReason::BadMessage));
        let got = drain(&mut client).await;
        let mut errors = got
            .iter()
            .filter(|m| m.header.message_type == crate::auth::TYPE_ERROR);
        let e = Error::decode(&errors.next().unwrap().body).unwrap();
        assert_eq!((e.code, errors.next()), (ErrorCode::BadMessage, None));
    }

    #[tokio::test(start_paused = true)]
    async fn stats_each_second_from_the_latest_answer_and_the_frames_sent() {
        let (mut ch, mut agent) = started().await;
        epoch(&mut ch, &mut agent).await;
        let (mut server, mut client) = authed_pair().await;
        let origin = Instant::now();
        let mut live = Liveness::new(origin);
        let r = timeout(Duration::from_millis(10), ch.attach(&mut server, &mut live));
        assert!(r.await.is_err());
        let cs = clocks(&drain(&mut client).await);
        let [c] = &cs[..] else { panic!("one clock") };
        // Answered as by a client 1 s ahead over a symmetric link; jdvd reads it at t4.
        let t4 = origin.elapsed().as_micros() as u64;
        answer(&client, c, c.t1_us + (t4 - c.t1_us) / 2 + 1_000_000);
        let frames = [key(1, 0, 100, 1), key(2, 0, 200, 1), key(3, 0, 300, 1)];
        let bytes: usize = frames.iter().map(|f| f.len() - HEADER_LEN).sum();
        let w = tokio::spawn(async move {
            for f in frames {
                tokio::time::sleep(Duration::from_millis(100)).await;
                agent.write_all(&f).await.unwrap();
            }
            agent
        });
        let r = timeout(
            Duration::from_millis(1500),
            ch.attach(&mut server, &mut live),
        );
        assert!(r.await.is_err());
        w.await.unwrap();
        let got = drain(&mut client).await;
        let stats = got.iter().filter(|m| m.header.message_type == TYPE_STATS);
        let stats: Vec<_> = stats.map(|m| Stats::decode(&m.body).unwrap()).collect();
        let want = Stats {
            rtt_us: Some(t4 - c.t1_us),
            offset_us: Some(1_000_000),
            fps: Some(3.0),
            bitrate_bps: Some(bytes as u64 * 8),
            codec: Some(ctl::Codec::Vp9),
            drops: Some(0),
            // `attach` is a connection whose `welcome` carried `audio`.
            audio: Some(AudioStat::Off),
            audio_drops: Some(0),
            ..Stats::default()
        };
        assert_eq!(stats, [want]); // once in the 1.5 s, a second after the attach
    }

    // Frame acks. These relay until the frame or `ack` they wait for arrives, never for a fixed time:
    // a timed `pump` of 300 frames, then of the acks, races a slow runner.
    fn fack(frame_seq: u64) -> Vec<u8> {
        let a = FrameAck {
            frame_seq,
            decoded_us: frame_seq * 10,
        };
        cmsg(0, FRAME_ACK, false, &a.encode())
    }

    /// Relays until `until` is done.
    async fn relay_until<T>(
        ch: &mut AgentChannel,
        server: &mut Ws,
        until: impl std::future::Future<Output = T>,
    ) -> T {
        let mut live = quiet();
        let relay = async {
            tokio::select! {
                t = until => t,
                r = ch.attach(server, &mut live) => panic!("the attach ended: {r:?}"),
            }
        };
        // A bound that fails a missing message instead of hanging, never a timing assumption.
        timeout(Duration::from_secs(30), relay)
            .await
            .expect("relayed")
    }

    /// Relays until the client has frame `last`.
    async fn relay_frames(ch: &mut AgentChannel, server: &mut Ws, client: &mut Ws, last: u64) {
        let until = async {
            loop {
                let m = recv_media(client).await;
                if m.header.message_type == VIDEO_FRAME
                    && VideoFrame::decode(&m.body).unwrap().frame_seq == last
                {
                    return;
                }
            }
        };
        relay_until(ch, server, until).await
    }

    /// This thread's `jdv::tx` lines since the last `capture::start` or `take`.
    fn tx_lines() -> Vec<String> {
        let l = crate::log::capture::take().into_iter();
        l.filter(|l| l.starts_with("INFO jdv::tx: ")).collect()
    }

    #[tokio::test(start_paused = true)]
    async fn the_10s_tx_line_holds_what_the_client_was_sent() {
        let (mut ch, mut agent) = started().await;
        ch.session = "s1".into();
        epoch(&mut ch, &mut agent).await;
        let (mut server, _client) = authed_pair().await;
        crate::log::capture::start();
        let f = key(1, 0, 100, 1);
        agent.write_all(&f).await.unwrap();
        let mut live = quiet();
        let r = timeout(
            Duration::from_millis(10_500),
            ch.attach(&mut server, &mut live),
        );
        assert!(r.await.is_err());
        let lines = tx_lines();
        let [l] = &lines[..] else { panic!("{lines:?}") };
        let head = format!(
            "INFO jdv::tx: TX [s1] 10.0s video_key=1/{} video_delta=0/0 ",
            f.len()
        );
        assert!(l.starts_with(&head), "{l}");
        assert!(l.contains(" layout=1/") && l.contains(" stats=10/"), "{l}");
        assert!(
            l.ends_with(" full=0 tile_full=0 keyframe_request=0 backpressure=0"),
            "{l}"
        );
        // The half second since sent nothing, so `pause` logs nothing.
        ch.pause().await;
        assert_eq!(tx_lines(), Vec::<String>::new());
    }

    #[tokio::test]
    async fn an_attach_dropped_mid_relay_still_logs_at_pause() {
        let (mut ch, mut agent) = started().await;
        ch.session = "s1".into();
        epoch(&mut ch, &mut agent).await;
        let (mut server, mut client) = authed_pair().await;
        crate::log::capture::start();
        let f = key(1, 0, 100, 1);
        agent.write_all(&f).await.unwrap();
        relay_frames(&mut ch, &mut server, &mut client, 1).await; // dropped as a supersede does
        assert_eq!(tx_lines(), Vec::<String>::new());
        ch.pause().await;
        let lines = tx_lines();
        let [l] = &lines[..] else { panic!("{lines:?}") };
        assert!(l.starts_with("INFO jdv::tx: TX [s1] "), "{l}");
        assert!(l.contains(&format!(" video_key=1/{} ", f.len())), "{l}");
        assert!(l.contains(" layout=1/"), "{l}");
    }

    /// Relays until the agent has the `ack` for `last`: the `ack`s up to it, as
    /// (`frame_seq`, `client_decoded_us`), and the `jdvd_recv_us`s.
    async fn relay_acks(
        ch: &mut AgentChannel,
        server: &mut Ws,
        agent: &mut DuplexStream,
        last: u64,
    ) -> (Vec<(u64, u64)>, Vec<u64>) {
        let until = async {
            let mut out = (Vec::new(), Vec::new());
            loop {
                let (t, b) = read_msg(agent).await;
                if t == ACK {
                    let a = Ack::decode(&b).unwrap();
                    out.0.push((a.frame_seq, a.client_decoded_us));
                    out.1.push(a.jdvd_recv_us);
                    if a.frame_seq == last {
                        return out;
                    }
                }
            }
        };
        relay_until(ch, server, until).await
    }

    #[tokio::test]
    async fn one_ack_per_sent_frame_a_repeat_and_a_dropped_frames_ack_dropped() {
        let (mut ch, mut agent) = started().await;
        epoch(&mut ch, &mut agent).await;
        let (mut server, mut client) = authed_pair().await;
        // Frame 1 is a delta before the epoch's first keyframe: dropped, never sent.
        let k = key(1, 0, 1, 1);
        let mut delta = VideoFrame::decode(&k[HEADER_LEN..]).unwrap();
        delta.keyframe = false;
        let delta = msg(VIDEO_FRAME, &delta.encode().unwrap());
        for f in [delta, key(2, 0, 1, 1), key(3, 0, 1, 1)] {
            agent.write_all(&f).await.unwrap();
        }
        relay_frames(&mut ch, &mut server, &mut client, 3).await;
        // A repeat, the dropped frame and one beyond the last sent, before the last ack.
        for s in [2, 2, 1, 9, 3] {
            client.send(fack(s)).unwrap();
        }
        let t0 = crate::agent_relay::monotonic_us();
        let (got, recv) = relay_acks(&mut ch, &mut server, &mut agent, 3).await;
        let t1 = crate::agent_relay::monotonic_us();
        assert_eq!(got, [(2, 20), (3, 30)]);
        assert!(
            recv.iter().all(|t| (t0..=t1).contains(t)),
            "CLOCK_MONOTONIC"
        );
    }

    #[tokio::test]
    async fn the_previous_epochs_acks_are_dropped_after_start() {
        let (mut ch, mut agent) = started().await;
        epoch(&mut ch, &mut agent).await;
        let (mut server, mut client) = authed_pair().await;
        agent.write_all(&key(1, 0, 1, 1)).await.unwrap();
        relay_frames(&mut ch, &mut server, &mut client, 1).await;
        assert_eq!(ch.start(Codec::Vp9, 1, 1).await, Some(2));
        agent.write_all(&started_msg(2)).await.unwrap();
        agent.write_all(&key(2, 0, 1, 1)).await.unwrap();
        relay_frames(&mut ch, &mut server, &mut client, 2).await;
        client.send(fack(1)).unwrap();
        client.send(fack(2)).unwrap();
        let (got, _) = relay_acks(&mut ch, &mut server, &mut agent, 2).await;
        assert_eq!(got, [(2, 20)]);
    }

    #[tokio::test]
    async fn an_ack_older_than_the_last_256_frames_is_dropped() {
        let (mut ch, mut agent) = started().await;
        epoch(&mut ch, &mut agent).await;
        let (mut server, mut client) = authed_pair().await;
        let frames: Vec<u8> = (1..=300).flat_map(|n| key(n, 0, 1, 1)).collect();
        agent.write_all(&frames).await.unwrap();
        relay_frames(&mut ch, &mut server, &mut client, 300).await;
        for s in [44, 45, 300] {
            client.send(fack(s)).unwrap();
        }
        let (got, _) = relay_acks(&mut ch, &mut server, &mut agent, 300).await;
        assert_eq!(got, [(45, 450), (300, 3000)]);
    }

    // `cursor` (0x000B) from the agent.
    fn cursor(w: u64) -> Vec<u8> {
        let rgba = jdv_proto::control::Bstr(vec![0; w as usize * 4]);
        let (h, hot_x, hot_y) = (1, 0, 0);
        Cursor {
            w,
            h,
            hot_x,
            hot_y,
            rgba,
        }
        .encode()
    }

    #[tokio::test]
    async fn a_cursor_between_start_and_started_is_dropped_but_still_checked() {
        let (mut ch, mut agent) = started().await;
        ch.start(Codec::Vp9, 1, 1).await;
        assert_eq!(read_msg(&mut agent).await.0, START);
        let (stale, fresh) = (cursor(1), cursor(2));
        for m in [msg(0x000B, &stale), started_msg(1), msg(0x000B, &fresh)] {
            agent.write_all(&m).await.unwrap();
        }
        let (mut server, mut client) = authed_pair().await;
        let until = async {
            loop {
                let m = recv_media(&mut client).await;
                if m.header.message_type == 0x000B {
                    return m.body;
                }
            }
        };
        // The first cursor the client gets is the one sent in the open epoch.
        assert_eq!(relay_until(&mut ch, &mut server, until).await, fresh);
        // Dropped or not, a bad hotspot is an agent violation (§2, Fatal).
        let (mut ch, mut agent, killed) = killable(&[ready(1), report()]).await;
        ch.startup().await.unwrap();
        ch.start(Codec::Vp9, 1, 1).await;
        let mut bad = Cursor::decode(&cursor(1)).unwrap();
        bad.hot_x = 1;
        agent.write_all(&msg(0x000B, &bad.encode())).await.unwrap();
        let (mut server, _client) = authed_pair().await;
        let r = ch.attach(&mut server, &mut quiet()).await;
        assert_eq!(r, Err(ChannelError::Body));
        assert!(killed.load(SeqCst));
    }

    // More than 100 ignored acks in a second is `bad_message` (protocol §1.1).
    fn tack(tile_seq: u64) -> Vec<u8> {
        let a = jdv_proto::control::TileAck {
            tile_seq,
            decoded_us: 0,
        };
        cmsg(0, TILE_ACK, true, &a.encode())
    }

    /// One attach, on the paused clock, while the client sends each batch 500 ms after the last;
    /// the connection must outlast all but the last. Whether the last closed it within 500 ms,
    /// checked to be with `error bad_message`.
    async fn ack_batches(
        ch: &mut AgentChannel,
        server: &mut Ws,
        client: &mut Ws,
        batches: &[Vec<Vec<u8>>],
    ) -> bool {
        let mut live = quiet();
        let mut attach = Box::pin(ch.attach(server, &mut live));
        let half = Duration::from_millis(500);
        let send = |b: &[Vec<u8>]| {
            for m in b {
                client.send(m.clone()).unwrap();
            }
        };
        let (last, early) = batches.split_last().unwrap();
        for b in early {
            send(b);
            tokio::select! {
                r = &mut attach => panic!("the attach ended early: {r:?}"),
                () = tokio::time::sleep(half) => {}
            }
        }
        send(last);
        let ended = timeout(half, &mut attach).await;
        drop(attach);
        let Ok(r) = ended else {
            assert_eq!(server.close_reason(), None);
            return false;
        };
        assert_eq!(r, Ok(()));
        assert_eq!(server.close_reason(), Some(CloseReason::BadMessage));
        let got = drain(client).await;
        let mut errors = got
            .iter()
            .filter(|m| m.header.message_type == crate::auth::TYPE_ERROR);
        let e = Error::decode(&errors.next().unwrap().body).unwrap();
        assert_eq!((e.code, errors.next()), (ErrorCode::BadMessage, None));
        true
    }

    fn n_of(n: usize, m: Vec<u8>) -> Vec<Vec<u8>> {
        vec![m; n]
    }

    #[tokio::test(start_paused = true)]
    async fn a_hundred_ignored_acks_in_a_second_keep_it_and_the_101st_closes() {
        // No frame or tile was sent, so every ack is ignored. The 101st is a tile_ack.
        let (mut ch, _agent) = started().await;
        let (mut server, mut client) = authed_pair().await;
        let batches = [n_of(100, fack(9)), vec![]];
        assert!(!ack_batches(&mut ch, &mut server, &mut client, &batches).await);
        let (mut server, mut client) = authed_pair().await;
        let batches = [n_of(100, fack(9)), vec![tack(9)]];
        assert!(ack_batches(&mut ch, &mut server, &mut client, &batches).await);
        // And the other way round: a frame_ack after 100 tile_acks.
        let (mut server, mut client) = authed_pair().await;
        let batches = [n_of(100, tack(9)), vec![fack(9)]];
        assert!(ack_batches(&mut ch, &mut server, &mut client, &batches).await);
    }

    #[tokio::test(start_paused = true)]
    async fn the_ignored_ack_count_resets_in_the_next_window() {
        let (mut ch, _agent) = started().await;
        let (mut server, mut client) = authed_pair().await;
        // 100 at 0 s, 100 at 1.5 s in the next window, then the 101st of that one at 2 s.
        let (a, b) = (n_of(100, tack(9)), n_of(100, fack(9)));
        let batches = [a, vec![], vec![], b, vec![fack(9)]];
        assert!(ack_batches(&mut ch, &mut server, &mut client, &batches).await);
    }

    #[tokio::test(start_paused = true)]
    async fn accepted_acks_do_not_count() {
        let (mut ch, mut agent) = started().await;
        epoch(&mut ch, &mut agent).await;
        let (mut server, mut client) = authed_pair().await;
        let frames: Vec<u8> = (1..=50).flat_map(|n| key(n, 0, 1, 1)).collect();
        agent.write_all(&frames).await.unwrap();
        relay_frames(&mut ch, &mut server, &mut client, 50).await;
        // 50 accepted between 100 ignored, in one window: kept; then the 101st ignored closes it.
        let mut acks = n_of(50, fack(999));
        acks.extend((1..=50).map(fack));
        acks.extend(n_of(50, fack(999)));
        let batches = [acks, vec![fack(1)]];
        assert!(ack_batches(&mut ch, &mut server, &mut client, &batches).await);
        // Each accepted one reached the agent as its `ack`.
        let mut got = Vec::new();
        while let Some((t, b)) = to_agent(&mut agent).await {
            if t == ACK {
                got.push(Ack::decode(&b).unwrap().frame_seq);
            }
        }
        assert_eq!(got, (1..=50).collect::<Vec<_>>());
    }

    // The client's input, through the gate, to the agent on channel 3.
    use crate::input::{KEY, MAX_PER_SECOND, POINTER_BUTTON, POINTER_MOVE, TOUCH};
    use jdv_proto::input::{Key as KeyEvent, PointerButton, PointerMove};

    fn key_event(code: &str) -> Vec<u8> {
        let k = KeyEvent {
            monitor_id: 0,
            pressed: true,
            mods: 0,
            code,
        };
        k.encode().unwrap()
    }

    fn button(x: i32, y: i32) -> Vec<u8> {
        let b = PointerButton {
            monitor_id: 0,
            button: 0,
            pressed: true,
            x,
            y,
        };
        b.encode().unwrap()
    }

    fn pmove(monitor_id: u16, x: i32) -> Vec<u8> {
        PointerMove {
            monitor_id,
            x,
            y: 0,
        }
        .encode()
        .unwrap()
    }

    fn input(ty: u16, body: &[u8]) -> Vec<u8> {
        cmsg(3, ty, false, body)
    }

    /// The agent's next input message as (channel, type, body), others skipped, if one comes.
    async fn input_to_agent(agent: &mut DuplexStream) -> Option<(u8, u16, Vec<u8>)> {
        let next = async {
            loop {
                let mut h = [0u8; HEADER_LEN];
                agent.read_exact(&mut h).await.ok()?;
                let h = Header::decode(&h).unwrap();
                let mut b = vec![0; h.length as usize];
                agent.read_exact(&mut b).await.ok()?;
                if (KEY..=TOUCH).contains(&h.message_type) {
                    return Some((h.channel, h.message_type, b));
                }
            }
        };
        timeout(WAIT, next).await.ok()?
    }

    #[tokio::test(start_paused = true)]
    async fn input_reaches_the_agent_on_channel_3_clamped() {
        let (mut ch, mut agent) = clip_open().await;
        let (mut server, client) = authed_pair().await;
        let k = key_event("KeyA");
        client
            .send(input(POINTER_BUTTON, &button(5000, -3)))
            .unwrap();
        client.send(input(KEY, &k)).unwrap();
        let script = async {
            let b = input_to_agent(&mut agent).await;
            assert_eq!(b, Some((3, POINTER_BUTTON, button(1919, 0))));
            assert_eq!(input_to_agent(&mut agent).await, Some((3, KEY, k)));
        };
        during(&mut ch, &mut server, script).await;
    }

    // On a console host Ctrl+Alt+Del is the attention sequence, never three keys.
    #[tokio::test(start_paused = true)]
    async fn ctrl_alt_delete_goes_to_the_sequence_not_the_agent() {
        use crate::win_sas::tests::{PRESENT, seams, settle};
        use jdv_platform_win::{sas_plan::Policy, sas_policy::Fake};
        let (seams, sender) = seams(Fake::new(Policy::Value(1)), Some("svc"), PRESENT);
        let (ch, mut agent) = clip_open().await;
        let mut ch = ch.with_sas(Some(seams.clone()));
        let (mut server, client) = authed_pair().await;
        for code in ["ControlLeft", "AltLeft", "Delete", "KeyA"] {
            client.send(input(KEY, &key_event(code))).unwrap();
        }
        let script = async {
            for code in ["ControlLeft", "AltLeft", "KeyA"] {
                assert_eq!(
                    input_to_agent(&mut agent).await,
                    Some((3, KEY, key_event(code)))
                );
            }
        };
        during(&mut ch, &mut server, script).await;
        assert_eq!(settle(&seams).await, Ok(()));
        assert_eq!(sender.sends(), 1);
    }

    // `console_state` after `layout`, with a `capture_state` read while no client was attached (#2213).
    #[tokio::test]
    async fn console_state_follows_the_layout_with_what_a_lock_wait_read() {
        use jdv_proto::control::{ConsoleCapture, ConsoleState, DesktopKind};
        use jdv_proto::local::CaptureReason::OtherDesktop;
        let (ch, mut agent) = started().await;
        let mut ch = ch.with_console(Some(crate::win_console::tests::flags(&[Some(1)])));
        put(
            &mut agent,
            CAPTURE_STATE,
            &CaptureState::Waiting(OtherDesktop).encode(),
        )
        .await;
        assert_eq!(ch.next().await.unwrap().ty.id, CAPTURE_STATE); // as a lock's wait reads it
        epoch(&mut ch, &mut agent).await;
        let name = InputDesktop {
            name: "Winlogon".into(),
        };
        put(&mut agent, INPUT_DESKTOP, &name.encode()).await;
        let (mut server, mut client) = authed_pair().await;
        let script = async {
            let first = client.recv().await.unwrap().unwrap();
            assert_eq!(first.header.message_type, TYPE_LAYOUT);
            let (ty, b) = to_client(&mut client).await.unwrap();
            let s = ConsoleState::decode(&b).unwrap();
            let want = (
                DesktopKind::Secure,
                ConsoleCapture::Waiting,
                Some(OtherDesktop),
            );
            assert_eq!((ty, (s.desktop, s.capture, s.reason)), (0x000C, want));
        };
        during(&mut ch, &mut server, script).await;
    }

    #[tokio::test(start_paused = true)]
    async fn an_unknown_monitors_event_is_dropped_and_the_connection_kept() {
        let (mut ch, mut agent) = clip_open().await;
        let (mut server, client) = authed_pair().await;
        client.send(input(POINTER_MOVE, &pmove(1, 10))).unwrap();
        client.send(input(POINTER_MOVE, &pmove(0, 10))).unwrap();
        let script = async {
            let m = input_to_agent(&mut agent).await;
            assert_eq!(m, Some((3, POINTER_MOVE, pmove(0, 10))));
        };
        during(&mut ch, &mut server, script).await;
        assert_eq!(server.close_reason(), None);
    }

    #[tokio::test(start_paused = true)]
    async fn a_smaller_layout_bounds_input_and_a_removed_monitor_drops() {
        let mut two = layout();
        let mut right = two.monitors[0];
        (right.id, right.x) = (1, 1920);
        two.monitors.push(right);
        let first = [ready(1), msg(LAYOUT_REPORT, &two.encode())];
        let (mut ch, mut agent) = scripted(&first).await;
        ch.startup().await.unwrap();
        epoch(&mut ch, &mut agent).await;
        let (mut server, mut client) = authed_pair().await;
        let mut small = layout();
        (small.monitors[0].w, small.monitors[0].h) = (640, 480);
        let script = async {
            assert_eq!(recv_layout(&mut client).await.monitors.len(), 2);
            client.send(input(POINTER_MOVE, &pmove(1, 5000))).unwrap();
            let m = input_to_agent(&mut agent).await;
            assert_eq!(m, Some((3, POINTER_MOVE, pmove(1, 1919))));
            let r = msg(LAYOUT_REPORT, &small.encode());
            agent.write_all(&r).await.unwrap();
            assert_eq!(recv_layout(&mut client).await.monitors.len(), 1);
            client.send(input(POINTER_MOVE, &pmove(1, 10))).unwrap();
            client.send(input(POINTER_MOVE, &pmove(0, 5000))).unwrap();
            let m = input_to_agent(&mut agent).await;
            assert_eq!(m, Some((3, POINTER_MOVE, pmove(0, 639))));
        };
        during(&mut ch, &mut server, script).await;
        assert_eq!(server.close_reason(), None);
    }

    #[tokio::test(start_paused = true)]
    async fn the_2001st_input_in_a_second_closes_and_the_next_attach_has_a_fresh_budget() {
        let (mut ch, _agent) = clip_open().await;
        let k = input(KEY, &key_event("KeyA"));
        let cap = MAX_PER_SECOND as usize;
        let (mut server, mut client) = authed_pair().await;
        let batches = [n_of(cap, k.clone()), vec![k.clone()]];
        assert!(ack_batches(&mut ch, &mut server, &mut client, &batches).await);
        // Within the same second as the first attach's events, the next one gets its own cap.
        let (mut server, mut client) = authed_pair().await;
        let batches = [n_of(cap, k), vec![]];
        assert!(!ack_batches(&mut ch, &mut server, &mut client, &batches).await);
    }

    // The pending `tile_dropped` waits for room in the queue to the agent.
    #[tokio::test(start_paused = true)]
    async fn the_pending_tile_dropped_waits_until_the_queue_to_the_agent_drains() {
        use crate::tiles::tests::{tile, tmsg};
        let (mut ch, mut agent) = started().await;
        epoch(&mut ch, &mut agent).await;
        let (mut server, _client) = authed_pair().await;
        // Tile 1 goes to the client unacked; the queue fills; monitor 0's change purges the tile.
        agent.write_all(&key(1, 0, 8, 1)).await.unwrap();
        agent.write_all(&tmsg(tile(1, 1, b"a"))).await.unwrap();
        ch.send(vec![0; QUEUE_LIMIT]).await.unwrap(); // over the socket's buffer: stays queued
        agent.write_all(&report_w(1280)).await.unwrap();
        let moment = Duration::from_millis(50);
        assert!(
            timeout(moment, ch.attach(&mut server, &mut quiet()))
                .await
                .is_err()
        );
        let held = ch.queued.borrow().bytes;
        // The agent drains the queue: what came before the `tile_dropped` is all `held` had.
        let drain = tokio::spawn(async move {
            let mut b = vec![0; QUEUE_LIMIT];
            agent.read_exact(&mut b).await.unwrap();
            let mut before = QUEUE_LIMIT;
            loop {
                let (ty, body) = read_msg(&mut agent).await;
                if ty == 0x7F06 {
                    return (before, body, agent);
                }
                before += HEADER_LEN + body.len();
            }
        });
        assert!(
            timeout(moment, ch.attach(&mut server, &mut quiet()))
                .await
                .is_err()
        );
        let (before, body, _agent) = timeout(moment, drain).await.unwrap().unwrap();
        assert_eq!(body, 1u64.to_le_bytes());
        assert_eq!(held, before, "the tile_dropped went into a full queue");
    }

    // The file relay's wiring, against a scripted agent and an in-memory client.
    use jdv_proto::control::Bstr;
    use jdv_proto::file::CHUNK;
    use jdv_proto::file_relay::{Direction, FILE_ACCEPT, FILE_CHUNK, FILE_DONE, FILE_OFFER};

    const C: u64 = CHUNK as u64;

    /// `m`'s body with a key no version knows, which the relay must not carry.
    fn extra(m: &impl Control) -> Vec<u8> {
        let mut b = m.encode();
        assert!((0xa0..0xb7).contains(&b[0]), "a small definite map");
        b[0] += 1;
        b.push(0x66);
        b.extend(b"future");
        b.push(0xf6);
        b
    }

    fn fo(id: u64, name: &str, size: u64) -> FileOffer {
        let name = name.into();
        FileOffer { id, name, size }
    }

    fn chunk(id: u64, offset: u64, len: usize) -> FileChunk {
        let data = Bstr(vec![0x5a; len]);
        FileChunk { id, offset, data }
    }

    fn fdone(id: u64, name: Option<&str>) -> FileDone {
        let (sha256, name) = (Bstr(vec![7; 32]), name.map(Into::into));
        FileDone { id, sha256, name }
    }

    /// A started channel with an open epoch, for session `s1` of `alice`.
    async fn files_open() -> (AgentChannel, DuplexStream) {
        let (ch, agent) = clip_open().await;
        (ch.with_session("s1").with_user("alice"), agent)
    }

    fn csend(client: &Ws, ty: u16, body: &[u8]) {
        client.send(cmsg(FILE_CHANNEL, ty, true, body)).unwrap();
    }

    /// The one Record the relay returned, which must be `dir`'s and done.
    fn one_record(ch: &AgentChannel, dir: Direction, bytes: u64) {
        let recs: Vec<_> = ch
            .file_log
            .iter()
            .filter_map(|a| match a {
                Action::Record(r) => Some(r),
                _ => None,
            })
            .collect();
        assert_eq!(recs.len(), 1, "{:?}", ch.file_log);
        let r = recs[0];
        let got = (r.session.as_str(), r.user.as_str(), r.direction);
        assert_eq!(got, ("s1", "alice", dir));
        assert_eq!((r.outcome, r.bytes), (fr::DONE, bytes));
    }

    #[tokio::test(start_paused = true)]
    async fn an_upload_is_relayed_re_encoded_to_one_record() {
        let (mut ch, mut agent) = files_open().await;
        let (mut server, mut client) = authed_pair().await;
        during(&mut ch, &mut server, async {
            let o = fo(1, "report.txt", C + 1);
            csend(&client, FILE_OFFER, &extra(&o));
            assert_eq!(to_agent(&mut agent).await, Some((FILE_OFFER, o.encode())));
            let a = FileAccept {
                id: 1,
                offset: None,
            };
            put(&mut agent, FILE_ACCEPT, &extra(&a)).await;
            assert_eq!(
                to_client(&mut client).await,
                Some((FILE_ACCEPT, a.encode()))
            );
            for c in [chunk(1, 0, CHUNK), chunk(1, C, 1)] {
                csend(&client, FILE_CHUNK, &extra(&c));
                assert_eq!(to_agent(&mut agent).await, Some((FILE_CHUNK, c.encode())));
            }
            // The client's file_done loses its name; the agent's receipt keeps it.
            csend(&client, FILE_DONE, &extra(&fdone(1, Some("x.txt"))));
            let plain = fdone(1, None).encode();
            assert_eq!(to_agent(&mut agent).await, Some((FILE_DONE, plain)));
            let receipt = fdone(1, Some("report (1).txt"));
            put(&mut agent, FILE_DONE, &extra(&receipt)).await;
            let got = to_client(&mut client).await;
            assert_eq!(got, Some((FILE_DONE, receipt.encode())));
        })
        .await;
        assert_eq!(server.close_reason(), None);
        one_record(&ch, Direction::Upload, C + 1);
    }

    #[tokio::test(start_paused = true)]
    async fn a_download_is_relayed_re_encoded_to_one_record() {
        let (mut ch, mut agent) = files_open().await;
        let (mut server, mut client) = authed_pair().await;
        during(&mut ch, &mut server, async {
            let o = fo(4, "notes.md", C + 1);
            put(&mut agent, FILE_OFFER, &extra(&o)).await;
            assert_eq!(to_client(&mut client).await, Some((FILE_OFFER, o.encode())));
            let a = FileAccept {
                id: 4,
                offset: Some(0),
            };
            csend(&client, FILE_ACCEPT, &extra(&a));
            assert_eq!(to_agent(&mut agent).await, Some((FILE_ACCEPT, a.encode())));
            for c in [chunk(4, 0, CHUNK), chunk(4, C, 1)] {
                put(&mut agent, FILE_CHUNK, &extra(&c)).await;
                assert_eq!(to_client(&mut client).await, Some((FILE_CHUNK, c.encode())));
            }
            let d = fdone(4, None);
            put(&mut agent, FILE_DONE, &extra(&d)).await;
            assert_eq!(to_client(&mut client).await, Some((FILE_DONE, d.encode())));
            // The client's receipt.
            csend(&client, FILE_DONE, &extra(&d));
            assert_eq!(to_agent(&mut agent).await, Some((FILE_DONE, d.encode())));
        })
        .await;
        assert_eq!(server.close_reason(), None);
        one_record(&ch, Direction::Download, C + 1);
    }

    /// The agent ends while a download is in flight and another offer is live. A console host keeps
    /// the client for the next agent, so it is told: `io` for the download and `gone` for the offer. A Linux host's
    /// client is not kept, and hears no `file_cancel`.
    #[tokio::test(start_paused = true)]
    async fn an_ended_agent_ends_a_console_clients_transfers_io_and_its_offers_gone() {
        for console in [true, false] {
            let (ch, mut agent) = files_open().await;
            let mut ch = ch.with_client_alive(console);
            let (mut server, mut client) = authed_pair().await;
            let script = async {
                for id in [4, 6] {
                    put(&mut agent, FILE_OFFER, &fo(id, "big.bin", 4 * C).encode()).await;
                    assert_eq!(to_client(&mut client).await.unwrap().0, FILE_OFFER);
                }
                let a = FileAccept {
                    id: 4,
                    offset: Some(0),
                };
                csend(&client, FILE_ACCEPT, &a.encode());
                assert_eq!(to_agent(&mut agent).await.unwrap().0, FILE_ACCEPT);
                put(&mut agent, FILE_CHUNK, &chunk(4, 0, CHUNK).encode()).await;
                assert_eq!(to_client(&mut client).await.unwrap().0, FILE_CHUNK);
                drop(agent); // the sign-out ends the agent with its session
            };
            let mut live = quiet();
            let (r, ()) = tokio::join!(ch.attach(&mut server, &mut live), script);
            assert_eq!(r, Err(ChannelError::Closed));
            let got = drain(&mut client).await;
            let cancels: Vec<_> = (got.iter())
                .filter(|m| m.header.message_type == FILE_CANCEL)
                .map(|m| FileCancel::decode(&m.body).unwrap())
                .map(|c| (c.id, c.reason))
                .collect();
            let want = [(4, IO.to_owned()), (6, jdv_proto::file::GONE.to_owned())];
            assert_eq!(
                cancels,
                if console { &want[..] } else { &[] },
                "console={console}"
            );
            let outcomes: Vec<_> = (ch.file_log.iter())
                .filter_map(|a| match a {
                    Action::Record(r) => Some(r.outcome),
                    _ => None,
                })
                .collect();
            assert_eq!(outcomes, [if console { IO } else { fr::DETACHED }]);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn an_agent_file_offer_before_started_is_dropped() {
        let (mut ch, mut agent) = started().await;
        ch.start(Codec::Vp9, 1, 1).await;
        assert_eq!(to_agent(&mut agent).await.unwrap().0, START);
        put(&mut agent, FILE_OFFER, &fo(2, "old.txt", 1).encode()).await;
        agent.write_all(&started_msg(1)).await.unwrap();
        let o = fo(4, "new.txt", 1);
        put(&mut agent, FILE_OFFER, &o.encode()).await;
        let (mut server, mut client) = authed_pair().await;
        during(&mut ch, &mut server, async {
            assert_eq!(to_client(&mut client).await, Some((FILE_OFFER, o.encode())));
            // The dropped offer was never live: the client's accept of it reaches no one.
            let a = FileAccept {
                id: 2,
                offset: None,
            };
            csend(&client, FILE_ACCEPT, &a.encode());
            assert_eq!(to_agent(&mut agent).await, None);
        })
        .await;
        assert_eq!(server.close_reason(), None);
    }

    #[tokio::test(start_paused = true)]
    async fn an_odd_agent_file_offer_or_a_malformed_file_body_is_fatal() {
        for (ty, body, want) in [
            (FILE_OFFER, fo(3, "a.txt", 1).encode(), ChannelError::File),
            (FILE_CHUNK, fo(2, "a.txt", 1).encode(), ChannelError::Body),
        ] {
            let (mut ch, mut agent) = files_open().await;
            let (mut server, _client) = authed_pair().await;
            put(&mut agent, ty, &body).await;
            let r = timeout(WAIT, ch.attach(&mut server, &mut quiet())).await;
            assert_eq!(r, Ok(Err(want)));
        }
    }

    // The relay's 1 s tick and its `jdv::file` lines, on the paused clock.
    use jdv_proto::file_relay::FILE_CANCEL;

    /// This thread's `jdv::file` lines since the last `capture::start` or `take`.
    fn file_lines() -> Vec<String> {
        let l = crate::log::capture::take().into_iter();
        let file = |l: String| l.strip_prefix("INFO jdv::file: ").map(String::from);
        l.filter_map(file).collect()
    }

    /// `lines` is one line per `want`, each starting with it and ending in `ms=<n>`.
    fn lines_start(lines: &[String], want: &[String]) {
        assert_eq!(lines.len(), want.len(), "{lines:?}");
        for (l, w) in lines.iter().zip(want) {
            let ms = l
                .strip_prefix(w.as_str())
                .and_then(|r| r.strip_prefix("ms="));
            assert!(
                ms.is_some_and(|n| n.parse::<u64>().is_ok()),
                "{l:?} for {w:?}"
            );
        }
    }

    fn fcancel(id: u64, reason: &str) -> Vec<u8> {
        let reason = reason.into();
        FileCancel { id, reason }.encode()
    }

    #[tokio::test(start_paused = true)]
    async fn a_silent_upload_is_cancelled_timeout_both_ways_after_60_s() {
        crate::log::capture::start();
        let (mut ch, mut agent) = files_open().await;
        let (mut server, mut client) = authed_pair().await;
        during(&mut ch, &mut server, async {
            let o = fo(1, "report.txt", C + 1);
            csend(&client, FILE_OFFER, &o.encode());
            assert_eq!(to_agent(&mut agent).await, Some((FILE_OFFER, o.encode())));
            let a = FileAccept {
                id: 1,
                offset: None,
            };
            put(&mut agent, FILE_ACCEPT, &a.encode()).await;
            assert_eq!(
                to_client(&mut client).await,
                Some((FILE_ACCEPT, a.encode()))
            );
            let silent = Instant::now();
            // Nothing for 59 s; then `timeout` to both sides, on the next tick.
            tokio::time::sleep(Duration::from_secs(58)).await;
            let early = timeout(Duration::from_secs(1), read_msg(&mut agent)).await;
            assert!(early.is_err(), "{early:?}");
            let cancel = Some((FILE_CANCEL, fcancel(1, "timeout")));
            assert_eq!(to_agent(&mut agent).await, cancel);
            assert!(silent.elapsed() >= Duration::from_secs(60));
            assert_eq!(to_client(&mut client).await, cancel);
        })
        .await;
        assert_eq!(server.close_reason(), None);
        let n = C + 1;
        let want = format!(
            "file session=s1 user=\"alice\" dir=upload name=\"report.txt\" stored=- size={n} \
             bytes=0 sha256=- relay_sha256=- outcome=timeout "
        );
        lines_start(&file_lines(), &[want]);
    }

    #[tokio::test(start_paused = true)]
    async fn each_finished_transfer_is_one_jdv_file_line() {
        crate::log::capture::start();
        let (mut ch, mut agent) = files_open().await;
        let (mut server, mut client) = authed_pair().await;
        during(&mut ch, &mut server, async {
            let o = fo(1, "report.txt", 1);
            csend(&client, FILE_OFFER, &o.encode());
            assert_eq!(to_agent(&mut agent).await, Some((FILE_OFFER, o.encode())));
            let a = FileAccept {
                id: 1,
                offset: None,
            };
            put(&mut agent, FILE_ACCEPT, &a.encode()).await;
            assert_eq!(
                to_client(&mut client).await,
                Some((FILE_ACCEPT, a.encode()))
            );
            csend(&client, FILE_CHUNK, &chunk(1, 0, 1).encode());
            assert_eq!(to_agent(&mut agent).await.unwrap().0, FILE_CHUNK);
            csend(&client, FILE_DONE, &fdone(1, None).encode());
            assert_eq!(to_agent(&mut agent).await.unwrap().0, FILE_DONE);
            put(
                &mut agent,
                FILE_DONE,
                &fdone(1, Some("report.txt")).encode(),
            )
            .await;
            assert_eq!(to_client(&mut client).await.unwrap().0, FILE_DONE);
            // A refused offer is a finished transfer too.
            csend(&client, FILE_OFFER, &fo(3, "a/b", 1).encode());
            let refused = Some((FILE_CANCEL, fcancel(3, "bad_name")));
            assert_eq!(to_client(&mut client).await, refused);
            // A minute of ticks adds no line.
            tokio::time::sleep(Duration::from_secs(61)).await;
        })
        .await;
        let s = "file session=s1 user=\"alice\" dir=upload";
        let hash = "07".repeat(32);
        // jdvd's own hash of the one byte it forwarded, 0x5a.
        let relay: String = (<sha2::Sha256 as sha2::Digest>::digest([0x5a]).iter())
            .map(|b| format!("{b:02x}"))
            .collect();
        let want = [
            format!(
                "{s} name=\"report.txt\" stored=\"report.txt\" size=1 bytes=1 sha256={hash} \
                 relay_sha256={relay} outcome=done "
            ),
            format!(
                "{s} name=\"a/b\" stored=- size=1 bytes=0 sha256=- relay_sha256=- \
                 outcome=bad_name "
            ),
        ];
        lines_start(&file_lines(), &want);
    }

    #[tokio::test(start_paused = true)]
    async fn dropped_agent_offers_are_one_summary_line_a_minute() {
        crate::log::capture::start();
        let (mut ch, mut agent) = files_open().await;
        let (mut server, mut client) = authed_pair().await;
        during(&mut ch, &mut server, async {
            for id in [2, 4, 6] {
                put(&mut agent, FILE_OFFER, &fo(id, "a/b", 1).encode()).await;
            }
            // The offer after them is relayed, so all three were read.
            let o = fo(8, "ok.txt", 1);
            put(&mut agent, FILE_OFFER, &o.encode()).await;
            assert_eq!(to_client(&mut client).await, Some((FILE_OFFER, o.encode())));
            assert_eq!(file_lines(), ["agent[s1]: 1 file messages dropped"]);
            tokio::time::sleep(Duration::from_secs(59)).await;
            assert_eq!(file_lines(), Vec::<String>::new());
            tokio::time::sleep(Duration::from_secs(2)).await;
            assert_eq!(file_lines(), ["agent[s1]: 2 file messages dropped"]);
        })
        .await;
        assert_eq!(server.close_reason(), None);
    }

    // A detach mid-upload, by an attach that returns or one that is dropped.

    /// The agent offers `notes.md` as 2; the client's upload 1 is accepted and one chunk in.
    async fn mid_upload(client: &mut Ws, agent: &mut DuplexStream) {
        let n = fo(2, "notes.md", 1);
        put(agent, FILE_OFFER, &n.encode()).await;
        assert_eq!(to_client(client).await, Some((FILE_OFFER, n.encode())));
        let o = fo(1, "report.txt", C + 1);
        csend(client, FILE_OFFER, &o.encode());
        assert_eq!(to_agent(agent).await, Some((FILE_OFFER, o.encode())));
        let a = FileAccept {
            id: 1,
            offset: None,
        };
        put(agent, FILE_ACCEPT, &a.encode()).await;
        assert_eq!(to_client(client).await, Some((FILE_ACCEPT, a.encode())));
        csend(client, FILE_CHUNK, &chunk(1, 0, CHUNK).encode());
        assert_eq!(to_agent(agent).await.unwrap().0, FILE_CHUNK);
    }

    /// Paused once: one `detached` Record and its `jdv::file` line, and nothing else was sent.
    async fn paused_detached(ch: &mut AgentChannel, agent: &mut DuplexStream) {
        ch.pause().await;
        assert_eq!(to_agent(agent).await.unwrap().0, PAUSE);
        let recs: Vec<_> = (ch.file_log.iter())
            .filter_map(|a| match a {
                Action::Record(r) => Some((r.direction, r.outcome, r.bytes)),
                _ => None,
            })
            .collect();
        assert_eq!(recs, [(Direction::Upload, fr::DETACHED, C)]);
        let n = C + 1;
        let want = format!(
            "file session=s1 user=\"alice\" dir=upload name=\"report.txt\" stored=- size={n} \
             bytes={C} sha256=- relay_sha256=- outcome=detached "
        );
        lines_start(&file_lines(), &[want]);
    }

    /// A new epoch, and the next attach relays the agent's fresh offer 2 and a new upload 1.
    async fn next_attach_is_clean(ch: &mut AgentChannel, agent: &mut DuplexStream) {
        ch.start(Codec::Vp9, 1, 1).await;
        assert_eq!(to_agent(agent).await.unwrap().0, START);
        agent.write_all(&started_msg(2)).await.unwrap();
        let (mut server, mut client) = authed_pair().await;
        during(ch, &mut server, async {
            let n = fo(2, "notes.md", 1);
            put(agent, FILE_OFFER, &n.encode()).await;
            assert_eq!(to_client(&mut client).await, Some((FILE_OFFER, n.encode())));
            let o = fo(1, "report.txt", 1);
            csend(&client, FILE_OFFER, &o.encode());
            assert_eq!(to_agent(agent).await, Some((FILE_OFFER, o.encode())));
        })
        .await;
        assert_eq!(server.close_reason(), None);
    }

    #[tokio::test(start_paused = true)]
    async fn a_closed_attach_mid_upload_detaches_and_the_next_starts_clean() {
        crate::log::capture::start();
        let (mut ch, mut agent) = files_open().await;
        let (mut server, mut client) = authed_pair().await;
        let mut live = quiet();
        let a = &mut agent;
        let script = async move {
            mid_upload(&mut client, a).await;
            drop(client); // the browser goes away
        };
        let (r, ()) = tokio::join!(ch.attach(&mut server, &mut live), script);
        assert_eq!(r, Ok(()));
        paused_detached(&mut ch, &mut agent).await;
        next_attach_is_clean(&mut ch, &mut agent).await;
    }

    #[tokio::test(start_paused = true)]
    async fn a_dropped_attach_mid_upload_detaches_the_same_way() {
        crate::log::capture::start();
        let (mut ch, mut agent) = files_open().await;
        let (mut server, mut client) = authed_pair().await;
        // `during` drops the attach mid-relay, as a supersede does; lifecycle.rs then pauses.
        during(&mut ch, &mut server, mid_upload(&mut client, &mut agent)).await;
        paused_detached(&mut ch, &mut agent).await;
        next_attach_is_clean(&mut ch, &mut agent).await;
    }

    // The client's full bulk queue (local-channel §2, Overflow, file).

    fn ack(id: u64, offset: u64) -> Vec<u8> {
        let offset = Some(offset);
        FileAccept { id, offset }.encode()
    }

    /// The relay's Records, as (direction, outcome).
    fn records(ch: &AgentChannel) -> Vec<(Direction, &'static str)> {
        (ch.file_log.iter())
            .filter_map(|a| match a {
                Action::Record(r) => Some((r.direction, r.outcome)),
                _ => None,
            })
            .collect()
    }

    #[tokio::test(start_paused = true)]
    async fn a_full_bulk_queue_cancels_the_download_io_and_the_client_hears_once_it_has_room() {
        let (mut ch, mut agent) = files_open().await;
        let (mut server, mut client) = authed_pair().await;
        // 64 chunks of 32 KiB, each acked: more than the client's 1 MiB queue and the socket hold.
        let n = 64;
        let cancel = (FILE_CANCEL, fcancel(2, "io"));
        during(&mut ch, &mut server, async {
            put(&mut agent, FILE_OFFER, &fo(2, "big.bin", n * C).encode()).await;
            assert_eq!(to_client(&mut client).await.unwrap().0, FILE_OFFER);
            csend(&client, FILE_ACCEPT, &ack(2, 0));
            assert_eq!(to_agent(&mut agent).await.unwrap().0, FILE_ACCEPT);
            // The client reads nothing; the paused clock moves on only once the relay is idle.
            let moment = Duration::from_millis(1);
            for i in 0..n {
                put(&mut agent, FILE_CHUNK, &chunk(2, i * C, CHUNK).encode()).await;
                tokio::time::sleep(moment).await;
                csend(&client, FILE_ACCEPT, &ack(2, (i + 1) * C));
                tokio::time::sleep(moment).await;
            }
            // jdvd's cancel reached the agent after the acks it forwarded.
            let got = loop {
                match to_agent(&mut agent).await.unwrap() {
                    (FILE_ACCEPT, _) => {}
                    m => break m,
                }
            };
            assert_eq!(got, cancel);
            // The client gets a prefix of the chunks, then the cancel.
            let mut k = 0;
            let got = loop {
                match to_client(&mut client).await.unwrap() {
                    (FILE_CHUNK, b) => assert_eq!(FileChunk::decode(&b).unwrap().offset, k * C),
                    m => break m,
                }
                k += 1;
            };
            assert_eq!(got, cancel);
            assert!(0 < k && k < n, "{k} of {n} chunks");
            assert_eq!(to_client(&mut client).await, None, "the cancel came twice");
        })
        .await;
        assert_eq!(server.close_reason(), None);
        assert_eq!(records(&ch), [(Direction::Download, "io")]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_refused_file_cancel_waits_in_its_slot_until_there_is_room() {
        let (mut ch, mut agent) = files_open().await;
        let client = Refusing::new(0);
        let now = || Instant::now().into_std();
        let acts = (ch.files).from_agent(FILE_OFFER, &fo(2, "a.txt", C + 1).encode(), now(), true);
        assert!(ch.on_file(&client, acts).await.unwrap());
        let acts = ch.files.from_client(FILE_ACCEPT, &ack(2, 0), now());
        assert!(ch.on_file(&client, acts).await.unwrap());
        assert_eq!(to_agent(&mut agent).await.unwrap().0, FILE_ACCEPT);
        // The queue is full: the chunk is refused, and so is the client's cancel.
        client.0.lock().unwrap().0 = u32::MAX;
        let acts = (ch.files).from_agent(FILE_CHUNK, &chunk(2, 0, CHUNK).encode(), now(), true);
        assert!(ch.on_file(&client, acts).await.unwrap());
        let cancel = fcancel(2, "io");
        assert_eq!(
            to_agent(&mut agent).await,
            Some((FILE_CANCEL, cancel.clone()))
        );
        ch.send_pending_cancels(&client);
        assert_eq!(
            client.0.lock().unwrap().1.len(),
            1,
            "only the offer was sent"
        );
        // Room: the pending cancel is sent, once.
        client.0.lock().unwrap().0 = 0;
        ch.send_pending_cancels(&client);
        ch.send_pending_cancels(&client);
        let sent = client.0.lock().unwrap().1.clone();
        assert_eq!(sent[1..], [cmsg(FILE_CHANNEL, FILE_CANCEL, true, &cancel)]);
        assert_eq!(records(&ch), [(Direction::Download, "io")]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_refused_file_offer_is_forgotten_as_if_never_made() {
        let (mut ch, _agent) = files_open().await;
        let client = Refusing::new(1);
        let now = || Instant::now().into_std();
        let o = fo(2, "a.txt", 1).encode();
        let acts = ch.files.from_agent(FILE_OFFER, &o, now(), true);
        assert!(ch.on_file(&client, acts).await.unwrap());
        // The client's accept of it starts nothing.
        let acts = ch.files.from_client(FILE_ACCEPT, &ack(2, 0), now());
        assert_eq!(acts, [Action::Ignored]);
        // The same offer again is not a live id again: it is relayed.
        let acts = ch.files.from_agent(FILE_OFFER, &o, now(), true);
        assert!(ch.on_file(&client, acts).await.unwrap());
        let sent = client.0.lock().unwrap().1.clone();
        assert_eq!(sent, [cmsg(FILE_CHANNEL, FILE_OFFER, true, &o)]);
        assert_eq!(records(&ch), []);
    }

    /// With `--file-transfer off` a client offer is answered `denied` and
    /// recorded, and nothing reaches the agent or, from the agent, the client.
    #[tokio::test(start_paused = true)]
    async fn file_transfer_off_answers_denied_and_forwards_nothing() {
        let (ch, mut agent) = files_open().await;
        let mut ch = ch.with_file_transfer(false);
        let (mut server, mut client) = authed_pair().await;
        during(&mut ch, &mut server, async {
            put(&mut agent, FILE_OFFER, &fo(4, "notes.md", 1).encode()).await;
            csend(&client, FILE_OFFER, &fo(1, "report.txt", 1).encode());
            let denied = (FILE_CANCEL, fcancel(1, jdv_proto::file::DENIED));
            assert_eq!(to_client(&mut client).await, Some(denied));
            csend(&client, FILE_CHUNK, &chunk(1, 0, 1).encode());
            put(&mut agent, FILE_CHUNK, &chunk(4, 0, 1).encode()).await;
            assert_eq!(to_agent(&mut agent).await, None);
            assert_eq!(to_client(&mut client).await, None);
        })
        .await;
        assert_eq!(server.close_reason(), None);
        let denied = [(Direction::Upload, jdv_proto::file::DENIED)];
        assert_eq!(records(&ch), denied);
    }

    /// With `--clipboard off` no client offer or data reaches the agent and no
    /// agent offer the client, with no `error`; a malformed client body is still `bad_message`.
    #[tokio::test(start_paused = true)]
    async fn clipboard_off_relays_nothing_either_way() {
        let (ch, mut agent) = clip_open().await;
        let mut ch = ch.with_clipboard(false);
        let (mut server, mut client) = authed_pair().await;
        during(&mut ch, &mut server, async {
            put(&mut agent, OFFER, &offer(2, 3)).await;
            client.send(cmsg(4, OFFER, true, &offer(1, 3))).unwrap();
            client
                .send(cmsg(4, DATA, true, &data(1, 0, true, 3)))
                .unwrap();
            assert_eq!(to_agent(&mut agent).await, None);
            assert_eq!(to_client(&mut client).await, None);
        })
        .await;
        assert_eq!(server.close_reason(), None);
        let (mut server, client) = authed_pair().await;
        client.send(cmsg(4, OFFER, true, &[0xff])).unwrap();
        let _ = timeout(WAIT, ch.attach(&mut server, &mut quiet())).await;
        assert_eq!(server.close_reason(), Some(CloseReason::BadMessage));
        assert_eq!(to_agent(&mut agent).await, None);
    }

    // The quota is the session's, kept across its attaches.
    use jdv_proto::file::QUOTA;
    use jdv_proto::file_quota::Quota;

    /// `ch`'s relay given a quota with `n` transfers held, counted at the test's now.
    fn hold(ch: &mut AgentChannel, n: usize) {
        let (mut q, now) = (Quota::default(), Instant::now().into_std());
        assert!((0..n).all(|_| q.take(now, 1)));
        let files = std::mem::replace(&mut ch.files, FileRelay::new("", "", true));
        ch.files = files.with_quota(q);
    }

    /// One attach: the client's valid offer `id` gets `file_cancel` `quota`; the agent hears nothing.
    /// The cancel is read by its id and reason, not its bytes, which may carry more (a
    /// `retry_s`).
    async fn refused_quota(ch: &mut AgentChannel, agent: &mut DuplexStream, id: u64) {
        let (mut server, mut client) = authed_pair().await;
        during(ch, &mut server, async {
            csend(&client, FILE_OFFER, &fo(id, "report.txt", 1).encode());
            let (ty, body) = to_client(&mut client).await.expect("a file_cancel");
            assert_eq!(ty, FILE_CANCEL);
            let cancel = FileCancel::decode(&body).expect("a file_cancel body");
            assert_eq!((cancel.id, cancel.reason.as_str()), (id, QUOTA));
            assert_eq!(to_agent(agent).await, None);
        })
        .await;
        assert_eq!(server.close_reason(), None);
    }

    /// One attach: the client's valid offer `id` reaches the agent.
    async fn forwarded(ch: &mut AgentChannel, agent: &mut DuplexStream, id: u64) {
        let (mut server, client) = authed_pair().await;
        during(ch, &mut server, async {
            let o = fo(id, "report.txt", 1).encode();
            csend(&client, FILE_OFFER, &o);
            assert_eq!(to_agent(agent).await, Some((FILE_OFFER, o)));
        })
        .await;
        assert_eq!(server.close_reason(), None);
    }

    #[tokio::test(start_paused = true)]
    async fn a_full_session_quota_refuses_an_offer_on_each_attach() {
        let (mut ch, mut agent) = files_open().await;
        hold(&mut ch, 1000);
        refused_quota(&mut ch, &mut agent, 1).await;
        // The client reconnects: the session's quota is still full.
        refused_quota(&mut ch, &mut agent, 1).await;
        let quota = [(Direction::Upload, QUOTA), (Direction::Upload, QUOTA)];
        assert_eq!(records(&ch)[..], quota);
    }

    #[tokio::test(start_paused = true)]
    async fn a_new_session_starts_with_an_empty_quota() {
        let (mut ch, mut agent) = files_open().await;
        forwarded(&mut ch, &mut agent, 1).await;
    }

    #[tokio::test(start_paused = true)]
    async fn an_offer_forwarded_on_one_attach_counts_on_the_next() {
        let (mut ch, mut agent) = files_open().await;
        hold(&mut ch, 999);
        forwarded(&mut ch, &mut agent, 1).await;
        refused_quota(&mut ch, &mut agent, 3).await;
    }

    // The audio relay, the client's side.

    /// A started channel, its agent's `ready` listing `opus` when `can`, `--audio` `on`, and
    /// epoch 1 open.
    async fn audio_open(can: bool, on: bool) -> (AgentChannel, DuplexStream) {
        let audio = if can { vec![AudioCodec::Opus] } else { vec![] };
        let codecs = vec![Codec::Vp9];
        let r = msg(
            READY,
            &Ready {
                proto: 1,
                codecs,
                audio,
            }
            .encode(),
        );
        let (ch, mut agent) = scripted(&[r, report()]).await;
        let mut ch = ch.with_audio(on);
        ch.startup().await.unwrap();
        epoch(&mut ch, &mut agent).await;
        (ch, agent)
    }

    fn areq(client: &Ws, on: bool) {
        let b = AudioRequest { on }.encode();
        client.send(cmsg(0, AUDIO_REQUEST, true, &b)).unwrap();
    }

    /// One attach, with `welcome.audio` when `audio`, on which the client sends `reqs` and then
    /// a clipboard offer as a marker: the `audio_on` values the agent got before the marker.
    async fn audio_ons(
        ch: &mut AgentChannel,
        agent: &mut DuplexStream,
        audio: bool,
        reqs: &[bool],
    ) -> Vec<bool> {
        let (mut server, client) = authed_pair().await;
        let mut got = vec![];
        let script = async {
            reqs.iter().for_each(|&on| areq(&client, on));
            client.send(cmsg(4, OFFER, true, &offer(1, 3))).unwrap();
            loop {
                match to_agent(agent).await.expect("the marker reached the agent") {
                    (AUDIO_ON, b) => got.push(AudioOn::decode(&b).unwrap()),
                    (ty, _) => break assert_eq!(ty, OFFER),
                }
            }
        };
        let (mut live, mut rate) = (quiet(), ControlRate::new());
        let attach = ch.attach_counted(&mut server, &mut live, &mut rate, audio);
        tokio::select! {
            r = attach => panic!("the attach ended: {r:?}"),
            () = script => {}
        }
        assert_eq!(server.close_reason(), None);
        got
    }

    #[tokio::test(start_paused = true)]
    async fn a_request_writes_one_audio_on_1_and_its_repeat_none() {
        let (mut ch, mut agent) = audio_open(true, true).await;
        assert_eq!(
            audio_ons(&mut ch, &mut agent, true, &[true, true]).await,
            [true]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn on_false_writes_audio_on_0() {
        let (mut ch, mut agent) = audio_open(true, true).await;
        let got = audio_ons(&mut ch, &mut agent, true, &[true, false, false]).await;
        assert_eq!(got, [true, false]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_reattach_starts_off_and_a_new_request_turns_it_on_again() {
        let (mut ch, mut agent) = audio_open(true, true).await;
        assert_eq!(audio_ons(&mut ch, &mut agent, true, &[true]).await, [true]);
        // lifecycle.rs pauses after each attach and starts the next.
        ch.pause().await;
        assert_eq!(to_agent(&mut agent).await.unwrap().0, PAUSE);
        ch.start(Codec::Vp9, 1, 1).await;
        assert_eq!(to_agent(&mut agent).await.unwrap().0, START);
        agent.write_all(&started_msg(2)).await.unwrap();
        // Off already, so `on: false` changes nothing.
        let got = audio_ons(&mut ch, &mut agent, true, &[false, true]).await;
        assert_eq!(got, [true]);
    }

    #[tokio::test(start_paused = true)]
    async fn with_the_switch_off_a_request_writes_nothing() {
        let (mut ch, mut agent) = audio_open(true, false).await;
        let got = audio_ons(&mut ch, &mut agent, true, &[true, false, true]).await;
        assert_eq!(got, Vec::<bool>::new());
    }

    #[tokio::test(start_paused = true)]
    async fn an_agent_whose_ready_lists_no_audio_gets_no_audio_on() {
        let (mut ch, mut agent) = audio_open(false, true).await;
        assert_eq!(
            audio_ons(&mut ch, &mut agent, true, &[true, false]).await,
            Vec::<bool>::new()
        );
    }

    #[tokio::test(start_paused = true)]
    async fn an_audio_request_without_welcome_audio_is_skipped_and_counted() {
        let (mut ch, mut agent) = audio_open(true, true).await;
        let got = audio_ons(&mut ch, &mut agent, false, &[true]).await;
        assert_eq!(got, Vec::<bool>::new());
        // Counted with the unknown types: the 101st in a second closes (protocol §1.1).
        for (n, audio, closed) in [(101, false, true), (101, true, false), (100, false, false)] {
            let (mut server, client) = authed_pair().await;
            (0..n).for_each(|_| areq(&client, true));
            let (mut live, mut rate) = (quiet(), ControlRate::new());
            let attach = ch.attach_counted(&mut server, &mut live, &mut rate, audio);
            let ended = timeout(Duration::from_millis(500), attach).await;
            assert_eq!(ended.is_ok(), closed, "{n} audio {audio}");
            let reason = closed.then_some(CloseReason::BadMessage);
            assert_eq!(server.close_reason(), reason, "{n} audio {audio}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_malformed_audio_request_is_bad_message() {
        let (mut ch, _agent) = audio_open(true, true).await;
        let (mut server, client) = authed_pair().await;
        client.send(cmsg(0, AUDIO_REQUEST, true, &[0xa0])).unwrap();
        assert_eq!(ch.attach(&mut server, &mut quiet()).await, Ok(()));
        assert_eq!(server.close_reason(), Some(CloseReason::BadMessage));
    }

    // A malformed resize, keyframe_request, tile_ack or bye body.

    /// CBOR `{key: wrong}`, a map with a wrong-typed known key, and CBOR `"a"`, a text.
    fn bad_bodies(key: &str, wrong: &[u8]) -> [Vec<u8>; 2] {
        let mut map = vec![0xa1, 0x60 + key.len() as u8];
        map.extend_from_slice(key.as_bytes());
        map.extend_from_slice(wrong);
        [map, vec![0x61, b'a']]
    }

    #[tokio::test]
    async fn a_malformed_resize_request_ack_or_bye_is_bad_message() {
        let text = [0x61, b'x']; // a text where a number goes; the integer 1 where `reason` goes
        let cases = [
            (RESIZE, "monitor", &text[..]),
            (KEYFRAME_REQUEST, "monitor", &text[..]),
            (TILE_ACK, "tile_seq", &text[..]),
            (TYPE_BYE, "reason", &[0x01][..]),
        ];
        for (ty, key, wrong) in cases {
            for body in bad_bodies(key, wrong) {
                let (mut ch, mut agent) = started().await;
                let (mut server, mut client) = authed_pair().await;
                client.send(cmsg(0, ty, true, &body)).unwrap();
                let mut live = quiet();
                let attach = ch.attach(&mut server, &mut live);
                let r = timeout(Duration::from_secs(2), attach).await;
                assert_eq!(r, Ok(Ok(())), "{ty:#x} {body:?}");
                assert_eq!(server.close_reason(), Some(CloseReason::BadMessage));
                let got = drain(&mut client).await;
                let e = got
                    .iter()
                    .find(|m| m.header.message_type == crate::auth::TYPE_ERROR)
                    .unwrap();
                assert_eq!(Error::decode(&e.body).unwrap().code, ErrorCode::BadMessage);
                let mut b = [0u8; 1];
                let read = timeout(Duration::from_millis(20), agent.read(&mut b)).await;
                assert!(read.is_err(), "{ty:#x} reached the agent");
            }
        }
    }

    #[tokio::test]
    async fn a_well_formed_resize_request_or_ack_that_is_dropped_stays_open() {
        let (mut ch, mut agent) = started().await;
        let (mut server, client) = authed_pair().await;
        let rz = ctl::Resize {
            monitor: 9,
            w: 800,
            h: 600,
        };
        let kr = ctl::KeyframeRequest { monitor: 9 };
        let bye = Bye {
            reason: "idle".into(),
        };
        client.send(cmsg(0, RESIZE, true, &rz.encode())).unwrap();
        client
            .send(cmsg(0, KEYFRAME_REQUEST, true, &kr.encode()))
            .unwrap();
        client.send(tack(9)).unwrap();
        client.send(cmsg(0, TYPE_BYE, true, &bye.encode())).unwrap();
        assert!(pump(&mut ch, &mut server).await);
        assert_eq!(server.close_reason(), None);
        let mut b = [0u8; 1];
        let read = timeout(Duration::from_millis(20), agent.read(&mut b)).await;
        assert!(read.is_err());
    }

    // Malformed hello, session_select, stats and error bodies.

    #[tokio::test]
    async fn a_malformed_hello_session_select_stats_or_error_is_bad_message() {
        let text = [0x61, b'x']; // a text where a number goes; the integer 1 where a text goes
        let cases = [
            (TYPE_HELLO, "proto", &text[..]),
            (TYPE_SESSION_SELECT, "role", &[0x01][..]),
            (TYPE_STATS, "rtt_us", &text[..]),
            (crate::auth::TYPE_ERROR, "code", &[0x01][..]),
        ];
        for (ty, key, wrong) in cases {
            for body in bad_bodies(key, wrong) {
                let (mut ch, mut agent) = started().await;
                let (mut server, mut client) = authed_pair().await;
                client.send(cmsg(0, ty, true, &body)).unwrap();
                let mut live = quiet();
                let attach = ch.attach(&mut server, &mut live);
                let r = timeout(Duration::from_secs(2), attach).await;
                assert_eq!(r, Ok(Ok(())), "{ty:#x} {body:?}");
                assert_eq!(server.close_reason(), Some(CloseReason::BadMessage));
                let got = drain(&mut client).await;
                let e = got
                    .iter()
                    .find(|m| m.header.message_type == crate::auth::TYPE_ERROR)
                    .unwrap();
                assert_eq!(Error::decode(&e.body).unwrap().code, ErrorCode::BadMessage);
                let mut b = [0u8; 1];
                let read = timeout(Duration::from_millis(20), agent.read(&mut b)).await;
                assert!(read.is_err(), "{ty:#x} reached the agent");
            }
        }
    }

    #[tokio::test]
    async fn a_well_formed_hello_session_select_stats_or_error_is_ignored() {
        let (mut ch, mut agent) = started().await;
        let (mut server, client) = authed_pair().await;
        let hello = ctl::Hello {
            proto: 1,
            codecs: vec![],
            max_res: [1920, 1080],
            transport: vec![],
            extensions: Default::default(),
            audio: vec![],
        };
        let sel = ctl::SessionSelect {
            role: ctl::Role::Owner,
            kind: None,
            session: None,
        };
        let err = Error {
            code: ErrorCode::BadMessage,
            detail: None,
        };
        let bodies = [
            (TYPE_HELLO, hello.encode()),
            (TYPE_SESSION_SELECT, sel.encode()),
            (TYPE_STATS, Stats::default().encode()),
            (crate::auth::TYPE_ERROR, err.encode()),
        ];
        for (ty, body) in bodies {
            client.send(cmsg(0, ty, true, &body)).unwrap();
        }
        assert!(pump(&mut ch, &mut server).await);
        assert_eq!(server.close_reason(), None);
        let mut b = [0u8; 1];
        let read = timeout(Duration::from_millis(20), agent.read(&mut b)).await;
        assert!(read.is_err(), "an ignored message reached the agent");
        // A later valid resize still gets through.
        let rz = ctl::Resize {
            monitor: 0,
            w: 800,
            h: 600,
        };
        client.send(cmsg(0, RESIZE, true, &rz.encode())).unwrap();
        assert!(pump(&mut ch, &mut server).await);
        assert_eq!(server.close_reason(), None);
        let read = timeout(Duration::from_millis(200), agent.read(&mut b)).await;
        assert_eq!(read.map(|r| r.unwrap()), Ok(1));
    }

    // The configured quota, across attaches and transports.
    use crate::tx_count::Counted;
    use jdv_proto::file::quota_cancel;

    /// Runs `script` while one attach relays over `server`, of any `Session` type.
    async fn during_on<C: Session + SendStamped>(
        ch: &mut AgentChannel,
        server: &mut C,
        script: impl Future<Output = ()>,
    ) {
        let mut live = quiet();
        tokio::select! {
            r = ch.attach(server, &mut live) => panic!("the attach ended: {r:?}"),
            () = script => {}
        }
    }

    /// One attach, over the WebSocket pair or, `wrapped`, that pair inside `Counted` (another
    /// `Session` type, standing for WebTransport's): the client's valid offer `id` reaches the agent.
    async fn forwarded_on(ch: &mut AgentChannel, agent: &mut DuplexStream, id: u64, wrapped: bool) {
        let (mut server, client) = authed_pair().await;
        let o = fo(id, "report.txt", 1).encode();
        let script = async {
            csend(&client, FILE_OFFER, &o);
            assert_eq!(to_agent(agent).await, Some((FILE_OFFER, o.clone())));
        };
        if wrapped {
            during_on(ch, &mut Counted::new(&mut server, Arc::default()), script).await;
        } else {
            during_on(ch, &mut server, script).await;
        }
        assert_eq!(server.close_reason(), None);
    }

    /// The quota's "reached" line for session `s1`.
    fn is_reached(a: &&Action) -> bool {
        let line = |l: &str| l.starts_with("file quota session=s1 ") && l.contains(" reached ");
        matches!(a, Action::Summary(l) if line(l))
    }

    #[tokio::test(start_paused = true)]
    async fn the_configured_quota_holds_across_attaches_over_both_session_types() {
        let limits = QuotaLimits::new(3, 2).unwrap();
        let (ch, mut agent) = files_open().await;
        let mut ch = ch.with_file_quota(limits);
        // Client ids are odd (protocol §4.4 Ids).
        for (id, wrapped) in [(1, false), (3, true), (5, false)] {
            forwarded_on(&mut ch, &mut agent, id, wrapped).await;
        }
        let (mut server, mut client) = authed_pair().await;
        let mut counted = Counted::new(&mut server, Arc::default());
        during_on(&mut ch, &mut counted, async {
            for id in (7..67).step_by(2) {
                csend(&client, FILE_OFFER, &fo(id, "report.txt", 1).encode());
                let (ty, body) = to_client(&mut client).await.expect("a file_cancel");
                assert_eq!(ty, FILE_CANCEL);
                // jdvd's own quota cancel for `id`, its `retry_s` in range.
                let ok = (1..=3600).any(|r| body == quota_cancel(id, r));
                assert!(ok, "{id}: {body:?}");
            }
            assert_eq!(to_agent(&mut agent).await, None);
        })
        .await;
        drop(counted);
        assert_eq!(server.close_reason(), None);
        // A fifth attach, over the plain pair: one more refusal, and still one "reached" line
        // (#1599).
        let (mut server, mut client) = authed_pair().await;
        during_on(&mut ch, &mut server, async {
            csend(&client, FILE_OFFER, &fo(67, "report.txt", 1).encode());
            let (ty, body) = to_client(&mut client).await.expect("a file_cancel");
            assert_eq!(ty, FILE_CANCEL);
            assert!((1..=3600).any(|r| body == quota_cancel(67, r)), "{body:?}");
            assert_eq!(to_agent(&mut agent).await, None);
        })
        .await;
        assert_eq!(server.close_reason(), None);
        let reached = ch.file_log.iter().filter(is_reached).count();
        assert_eq!(reached, 1, "{:?}", ch.file_log);
        assert_eq!(ch.files.take_quota().limits(), limits);
    }

    #[tokio::test(start_paused = true)]
    async fn a_channel_without_with_file_quota_keeps_1000_and_16_gib() {
        let (mut ch, mut agent) = files_open().await;
        forwarded_on(&mut ch, &mut agent, 1, true).await;
        let limits = ch.files.take_quota().limits();
        assert_eq!((limits.transfers(), limits.bytes()), (1000, 16 << 30));
    }

    // The audio relay, the agent's packets.
    use jdv_proto::audio::Audio;

    /// An `audio` body: `seq`, codec 1, `flags` as given, one payload byte.
    fn abody(seq: u64, flags: u8) -> Vec<u8> {
        [
            &seq.to_le_bytes()[..],
            &(seq * 20_000).to_le_bytes(),
            &[1, flags, 0x55],
        ]
        .concat()
    }

    /// Puts the agent's packets `seqs`, with `first` and every reserved flag bit set, then a
    /// clipboard offer as a marker: (channel, `audio_seq`, flags) of each packet the client got
    /// before the marker.
    async fn heard(agent: &mut DuplexStream, client: &mut Ws, seqs: &[u64]) -> Vec<(u8, u64, u8)> {
        for &s in seqs {
            put(agent, AUDIO, &abody(s, 0xFF)).await;
        }
        put(agent, OFFER, &offer(2, 1)).await;
        let mut got = vec![];
        let next = async {
            loop {
                let m = client.recv().await.ok()??;
                let (h, b) = (m.header, m.body);
                match h.message_type {
                    AUDIO => got.push((h.channel, Audio::decode(&b).unwrap().audio_seq, b[17])),
                    OFFER => return Some(()),
                    _ => {} // `layout`, `stats`
                }
            }
        };
        timeout(WAIT, next)
            .await
            .ok()
            .flatten()
            .expect("the marker");
        got
    }

    /// The client asks for audio and the agent is told.
    async fn ask(client: &Ws, agent: &mut DuplexStream, on: bool) {
        areq(client, on);
        let want = (AUDIO_ON, AudioOn::encode(on).to_vec());
        assert_eq!(to_agent(agent).await, Some(want));
    }

    fn heard_all(seqs: impl IntoIterator<Item = u64>) -> Vec<(u8, u64, u8)> {
        seqs.into_iter().map(|s| (7, s, 1)).collect()
    }

    #[tokio::test(start_paused = true)]
    async fn after_a_request_five_packets_arrive_in_order_on_channel_7_flags_clear() {
        let (mut ch, mut agent) = audio_open(true, true).await;
        let (mut server, mut client) = authed_pair().await;
        during(&mut ch, &mut server, async {
            ask(&client, &mut agent, true).await;
            let got = heard(&mut agent, &mut client, &[1, 2, 3, 4, 5]).await;
            assert_eq!(got, heard_all(1..=5));
        })
        .await;
        assert_eq!(server.close_reason(), None);
    }

    #[tokio::test(start_paused = true)]
    async fn no_packet_before_a_request_after_off_or_after_a_reattach_until_asked() {
        let (mut ch, mut agent) = audio_open(true, true).await;
        let (mut server, mut client) = authed_pair().await;
        during(&mut ch, &mut server, async {
            assert_eq!(heard(&mut agent, &mut client, &[1]).await, []);
            ask(&client, &mut agent, true).await;
            assert_eq!(heard(&mut agent, &mut client, &[2]).await, heard_all([2]));
            ask(&client, &mut agent, false).await;
            assert_eq!(heard(&mut agent, &mut client, &[3]).await, []);
            ask(&client, &mut agent, true).await;
        })
        .await;
        ch.pause().await;
        assert_eq!(to_agent(&mut agent).await.unwrap().0, PAUSE);
        ch.start(Codec::Vp9, 1, 1).await;
        assert_eq!(to_agent(&mut agent).await.unwrap().0, START);
        agent.write_all(&started_msg(2)).await.unwrap();
        let (mut server, mut client) = authed_pair().await;
        during(&mut ch, &mut server, async {
            assert_eq!(heard(&mut agent, &mut client, &[4]).await, []);
            ask(&client, &mut agent, true).await;
            assert_eq!(heard(&mut agent, &mut client, &[5]).await, heard_all([5]));
        })
        .await;
    }

    #[tokio::test(start_paused = true)]
    async fn a_non_increasing_seq_or_an_empty_payload_ends_the_session_even_while_off() {
        let empty = abody(9, 0)[..18].to_vec();
        for (bodies, why) in [
            ([abody(5, 0), abody(5, 0)], "audio_seq"),
            ([abody(5, 0), abody(4, 0)], "audio_seq"),
            ([abody(5, 0), empty], "audio"),
        ] {
            let (mut ch, mut agent) = audio_open(true, true).await;
            let (mut server, mut client) = authed_pair().await;
            for b in &bodies {
                put(&mut agent, AUDIO, b).await;
            }
            let r = timeout(WAIT, ch.attach(&mut server, &mut quiet())).await;
            assert_eq!(r, Ok(Err(ChannelError::Audio(why))), "{why}");
            assert_eq!(to_agent(&mut agent).await.unwrap().0, SHUTDOWN);
            let first = client.recv().await.unwrap().unwrap();
            assert_eq!(first.header.message_type, TYPE_LAYOUT); // the attach's, before any media
            expect_fatal_messages(&mut client).await;
        }
    }

    #[tokio::test(start_paused = true)]
    async fn with_the_switch_off_packets_are_dropped_and_the_session_lives() {
        let (mut ch, mut agent) = audio_open(true, false).await;
        let (mut server, mut client) = authed_pair().await;
        during(&mut ch, &mut server, async {
            areq(&client, true);
            assert_eq!(heard(&mut agent, &mut client, &[1, 2, 3]).await, []);
        })
        .await;
        assert_eq!(server.close_reason(), None);
    }

    #[tokio::test(start_paused = true)]
    async fn a_refused_audio_send_is_counted_as_a_drop_and_changes_nothing_else() {
        let (mut ch, mut agent) = audio_open(true, true).await;
        assert_eq!(ch.audio.client_request(true), Some(true));
        let client = Refusing::new(1);
        for s in [1, 2] {
            put(&mut agent, AUDIO, &abody(s, 0)).await;
            let m = loop {
                let m = timeout(WAIT, ch.checked()).await.unwrap().unwrap();
                if m.ty.id == AUDIO {
                    break m;
                }
            };
            assert_eq!(ch.on_agent_audio(&m, &client), Ok(()));
        }
        assert_eq!(ch.audio_drops, 1);
        let sent = &client.0.lock().unwrap().1;
        assert_eq!(
            sent[..],
            [local::encode_message(AUDIO, 7, false, &abody(2, 0))]
        );
    }

    /// Feeds agent `audio` packets `seqs` to the handler one by one, as `attach` would.
    async fn feed<C: Session>(
        ch: &mut AgentChannel,
        agent: &mut DuplexStream,
        client: &C,
        seqs: std::ops::RangeInclusive<u64>,
    ) {
        for s in seqs {
            agent.write_all(&msg(AUDIO, &abody(s, 0))).await.unwrap();
            let m = timeout(WAIT, ch.checked()).await.unwrap().unwrap();
            ch.on_agent_audio(&m, client).unwrap();
        }
    }

    #[tokio::test(start_paused = true)]
    async fn audio_before_started_reaches_no_client_and_takes_no_place_in_the_rate() {
        let (ch, mut agent) = scripted(&[
            msg(
                READY,
                &Ready {
                    proto: 1,
                    codecs: vec![Codec::Vp9],
                    audio: vec![AudioCodec::Opus],
                }
                .encode(),
            ),
            report(),
        ])
        .await;
        let mut ch = ch.with_audio(true);
        ch.startup().await.unwrap();
        ch.start(Codec::Vp9, 1, 1).await;
        assert_eq!(read_msg(&mut agent).await.0, START);
        assert_eq!(ch.audio.client_request(true), Some(true));
        let client = Refusing::new(0);
        feed(&mut ch, &mut agent, &client, 1..=150).await;
        assert_eq!(ch.audio_drops + ch.audio.take_dropped(), 0);
        assert!(client.0.lock().unwrap().1.is_empty());
        agent.write_all(&started_msg(1)).await.unwrap();
        let m = timeout(WAIT, ch.checked()).await.unwrap().unwrap();
        assert_eq!(m.ty.id, STARTED);
        feed(&mut ch, &mut agent, &client, 151..=250).await;
        assert_eq!(ch.audio_drops + ch.audio.take_dropped(), 0);
        assert_eq!(client.0.lock().unwrap().1.len(), 100);
    }

    #[tokio::test(start_paused = true)]
    async fn a_second_over_the_rate_logs_one_line_and_the_next_within_a_minute_none() {
        crate::log::capture::start();
        let (ch, mut agent) = audio_open(true, true).await;
        let mut ch = ch.with_session("s1");
        assert_eq!(ch.audio.client_request(true), Some(true));
        let (server, _client) = authed_pair().await;
        assert_eq!(
            timeout(WAIT, ch.checked()).await.unwrap().unwrap().ty.id,
            STARTED
        );
        let mut seq = 0;
        for want in [vec!["[s1] audio: 3 packets over the rate dropped"], vec![]] {
            feed(&mut ch, &mut agent, &server, seq + 1..=seq + 103).await;
            seq += 103;
            ch.stats_due = Instant::now();
            ch.on_deadline(&server, &quiet());
            assert_eq!(audio_lines_of(&["audio: "]), want);
            tokio::time::advance(Duration::from_secs(30)).await;
        }
    }

    /// The captured `jdv::audio` lines with one of `needles`.
    fn audio_lines_of(needles: &[&str]) -> Vec<String> {
        let l = crate::log::capture::take().into_iter();
        let audio = |l: String| l.strip_prefix("INFO jdv::audio: ").map(String::from);
        let l = l.filter_map(audio);
        l.filter(|l| needles.iter().any(|n| l.contains(n)))
            .collect()
    }

    #[tokio::test(start_paused = true)]
    async fn a_video_frame_and_a_control_message_queued_with_the_packets_keep_their_order() {
        let (mut ch, mut agent) = audio_open(true, true).await;
        assert_eq!(ch.audio.client_request(true), Some(true));
        // A 16-byte pipe the client doesn't read yet: the writer stalls in the `layout` and the
        // rest queue behind it. The handlers are driven directly, so nothing waits on the client.
        let (a, b) = duplex(16);
        let server = WsTransport::from_raw(a, Role::Server, FDir::ServerToClient, None).await;
        let mut client = WsTransport::from_raw(b, Role::Client, FDir::ClientToServer, None).await;
        server.auth_done();
        assert_eq!(
            timeout(WAIT, ch.checked()).await.unwrap().unwrap().ty.id,
            STARTED
        );
        ch.barrier(&server, true).await;
        let e = Error {
            code: ErrorCode::TooLarge,
            detail: None,
        };
        server
            .send(crate::auth::frame(crate::auth::TYPE_ERROR, &e.encode()))
            .unwrap();
        for m in [msg(AUDIO, &abody(1, 0)), msg(AUDIO, &abody(2, 0)), frame(3)] {
            agent.write_all(&m).await.unwrap();
        }
        agent.write_all(&msg(AUDIO, &abody(3, 0))).await.unwrap();
        for _ in 0..4 {
            let m = timeout(WAIT, ch.checked()).await.unwrap().unwrap();
            if m.ty.id == AUDIO {
                ch.on_agent_audio(&m, &server).unwrap();
            } else {
                ch.on_video_frame(&m, &server).await.unwrap();
            }
        }
        let mut got = vec![];
        while got.len() < 6 {
            let m = timeout(WAIT, client.recv())
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            got.push(m.header.message_type);
        }
        let (l, e) = (TYPE_LAYOUT, crate::auth::TYPE_ERROR);
        assert_eq!(got, [l, VIDEO_FRAME, e, AUDIO, AUDIO, AUDIO]);
        assert_eq!(server.close_reason(), None);
    }

    // `audio_state`, the stats keys and the `jdv::audio` lines.
    use jdv_proto::control::AudioStat;

    /// The client's next `stats`, other messages skipped.
    async fn next_stats(client: &mut Ws) -> Stats {
        let next = async {
            loop {
                let m = client.recv().await.ok()??;
                if m.header.message_type == TYPE_STATS {
                    return Stats::decode(&m.body).ok();
                }
            }
        };
        timeout(WAIT, next).await.ok().flatten().expect("a stats")
    }

    /// `stats.audio` once the agent's `audio_state`s before it are handled.
    async fn audio_stat(agent: &mut DuplexStream, client: &mut Ws, states: &[u8]) -> AudioStat {
        for &s in states {
            put(agent, AUDIO_STATE, &[s]).await;
        }
        assert_eq!(heard(agent, client, &[]).await, []);
        next_stats(client).await.audio.expect("stats.audio")
    }

    #[tokio::test(start_paused = true)]
    async fn stats_audio_follows_what_the_agent_reports() {
        let (mut ch, mut agent) = audio_open(true, true).await;
        let (mut server, mut client) = authed_pair().await;
        during(&mut ch, &mut server, async {
            let (a, c) = (&mut agent, &mut client);
            assert_eq!(audio_stat(a, c, &[]).await, AudioStat::Off);
            ask(c, a, true).await;
            assert_eq!(audio_stat(a, c, &[]).await, AudioStat::On);
            assert_eq!(audio_stat(a, c, &[0]).await, AudioStat::None);
            assert_eq!(audio_stat(a, c, &[2]).await, AudioStat::Shed);
            assert_eq!(audio_stat(a, c, &[1]).await, AudioStat::On);
            assert_eq!(next_stats(c).await.audio_drops, Some(0));
        })
        .await;
    }

    #[tokio::test(start_paused = true)]
    async fn stats_audio_is_none_when_the_agents_ready_lists_no_audio_and_the_client_asked() {
        let (mut ch, mut agent) = audio_open(false, true).await;
        let (mut server, mut client) = authed_pair().await;
        during(&mut ch, &mut server, async {
            areq(&client, true);
            // A client clipboard offer behind it: once the agent has it, the request is handled.
            client.send(cmsg(4, OFFER, true, &offer(1, 3))).unwrap();
            assert_eq!(to_agent(&mut agent).await.unwrap().0, OFFER);
            assert_eq!(next_stats(&mut client).await.audio, Some(AudioStat::None));
        })
        .await;
    }

    #[tokio::test(start_paused = true)]
    async fn no_audio_keys_without_welcome_audio() {
        let (mut ch, _agent) = audio_open(true, true).await;
        let (mut server, mut client) = authed_pair().await;
        let (mut live, mut rate) = (quiet(), ControlRate::new());
        let attach = ch.attach_counted(&mut server, &mut live, &mut rate, false);
        tokio::select! {
            r = attach => panic!("the attach ended: {r:?}"),
            s = next_stats(&mut client) => assert_eq!((s.audio, s.audio_drops), (None, None)),
        }
    }

    #[tokio::test(start_paused = true)]
    async fn audio_drops_counts_an_overflow_of_the_clients_queue() {
        let (mut ch, mut agent) = audio_open(true, true).await;
        assert_eq!(ch.audio.client_request(true), Some(true));
        // The writer stalls in the `layout` on a 16-byte pipe the client doesn't read yet, so
        // twelve packets overflow the queue of ten; the handlers are driven directly.
        let (a, b) = duplex(16);
        let mut server = WsTransport::from_raw(a, Role::Server, FDir::ServerToClient, None).await;
        let mut client = WsTransport::from_raw(b, Role::Client, FDir::ClientToServer, None).await;
        server.auth_done();
        let c = Counted::new(&mut server, ch.count.clone());
        assert_eq!(
            timeout(WAIT, ch.checked()).await.unwrap().unwrap().ty.id,
            STARTED
        );
        ch.barrier(&c, true).await;
        for s in 1..=12 {
            agent.write_all(&msg(AUDIO, &abody(s, 0))).await.unwrap();
            let m = timeout(WAIT, ch.checked()).await.unwrap().unwrap();
            ch.on_agent_audio(&m, &c).unwrap();
        }
        (ch.client_audio, ch.stats_due) = (true, Instant::now());
        ch.on_deadline(&c, &quiet());
        let s = next_stats(&mut client).await;
        assert_eq!((s.audio, s.audio_drops), (Some(AudioStat::On), Some(2)));
    }

    fn audio_lines() -> Vec<String> {
        let l = crate::log::capture::take().into_iter();
        let audio = |l: String| l.strip_prefix("INFO jdv::audio: ").map(String::from);
        l.filter_map(audio).collect()
    }

    #[tokio::test(start_paused = true)]
    async fn each_audio_line_once_however_often_its_event_repeats() {
        crate::log::capture::start();
        let (ch, mut agent) = audio_open(true, true).await;
        let mut ch = ch.with_session("s1").with_user("alice");
        let (mut server, mut client) = authed_pair().await;
        during(&mut ch, &mut server, async {
            for on in [true, false, true] {
                ask(&client, &mut agent, on).await;
            }
            for s in [0, 1, 0] {
                put(&mut agent, AUDIO_STATE, &[s]).await;
            }
            assert_eq!(heard(&mut agent, &mut client, &[]).await, []);
        })
        .await;
        let on = r#"[s1] audio on user="alice""#;
        assert_eq!(audio_lines(), [on, "[s1] audio: no source"]);
        // The next attach logs its own first `audio on`; `no source` is once a session.
        ch.pause().await;
        assert_eq!(to_agent(&mut agent).await.unwrap().0, PAUSE);
        ch.start(Codec::Vp9, 1, 1).await;
        assert_eq!(to_agent(&mut agent).await.unwrap().0, START);
        agent.write_all(&started_msg(2)).await.unwrap();
        let (mut server, mut client) = authed_pair().await;
        during(&mut ch, &mut server, async {
            ask(&client, &mut agent, true).await;
            put(&mut agent, AUDIO_STATE, &[0]).await;
            assert_eq!(heard(&mut agent, &mut client, &[]).await, []);
        })
        .await;
        assert_eq!(audio_lines(), [on]);
    }

    #[tokio::test(start_paused = true)]
    async fn audio_state_3_ends_the_session() {
        let (mut ch, mut agent) = audio_open(true, true).await;
        let (mut server, _client) = authed_pair().await;
        put(&mut agent, AUDIO_STATE, &[3]).await;
        let r = timeout(WAIT, ch.attach(&mut server, &mut quiet())).await;
        assert_eq!(r, Ok(Err(ChannelError::Audio("audio_state"))));
        assert_eq!(to_agent(&mut agent).await.unwrap().0, SHUTDOWN);
    }
}
