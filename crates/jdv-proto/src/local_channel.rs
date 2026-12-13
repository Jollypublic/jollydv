//! The jdvd ↔ jdv-agent local channel (spec/local-channel.md §2, §3, §5).
//!
//! Each direction has its own closed table. Nothing here goes through the client-wire
//! `Header::validate`, which would admit server-to-client types from the agent and skip
//! unknown ones. jdvd checks a header (channel/type pair, flags, length) before it reads or
//! allocates a body.

use crate::frame::{FLAG_CBOR, FrameError, HEADER_LEN, Header};

/// Body limit of every local-only type except `layout_report` and `start` (§2).
pub const LOCAL_LIMIT: u32 = 64;
/// `start`'s limit on every host: with the Windows bases and every number a full u64 it is 116
/// bytes (§1.2, §2).
pub const START_LIMIT: u32 = 128;
const BULK: u32 = 32768 + 256;

/// Which way a message travels on the local channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocalDirection {
    JdvdToAgent,
    AgentToJdvd,
}

/// One row of a direction's table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LocalType {
    pub id: u16,
    pub name: &'static str,
    pub channel: u8,
    /// Whether the body is CBOR (flag bit 0 must match).
    pub cbor: bool,
    /// Largest body accepted.
    pub limit: u32,
}

const fn e(id: u16, name: &'static str, channel: u8, cbor: bool, limit: u32) -> LocalType {
    LocalType {
        id,
        name,
        channel,
        cbor,
        limit,
    }
}

/// The local channel's version, that the agent's `ready` carries in `proto` (§3). jdvd refuses an agent whose
/// version differs.
pub const PROTOCOL_VERSION: u64 = 1;

/// The local channel's own message type numbers (§3), named as spec/local-channel.md names the type and used by
/// path (`local_channel::message_type::START`). The client types it also carries are [`crate::message_type`]'s.
pub mod message_type {
    pub const BACKPRESSURE: u16 = 0x7F00;
    pub const START: u16 = 0x7F01;
    pub const PAUSE: u16 = 0x7F02;
    pub const SHUTDOWN: u16 = 0x7F03;
    pub const LOCAL_KEYFRAME_REQUEST: u16 = 0x7F04;
    pub const RELAYED_FRAME_ACK: u16 = 0x7F05;
    pub const TILE_DROPPED: u16 = 0x7F06;
    pub const READY: u16 = 0x7F07;
    pub const STARTED: u16 = 0x7F08;
    pub const CLIENT_ALIVE: u16 = 0x7F0A;
    pub const AUDIO_ON: u16 = 0x7F0B;
    pub const LOCK: u16 = 0x7F0C;
    pub const LAYOUT_REPORT: u16 = 0x7F10;
    pub const CAPTURE_STATE: u16 = 0x7F11;
    pub const AUDIO_STATE: u16 = 0x7F12;
    pub const INPUT_DESKTOP: u16 = 0x7F13;
    pub const LOCK_RESULT: u16 = 0x7F14;
}

// The old names, kept for their users.
pub use self::{
    LocalDirection as Dir, LocalKeyframeRequest as KeyframeRequest, ReportedMonitor as Monitor,
};
pub use message_type::{BACKPRESSURE, LOCAL_KEYFRAME_REQUEST as KEYFRAME_REQUEST};

/// jdvd → agent (§3).
pub const JDVD_TO_AGENT: &[LocalType] = &[
    e(0x7F00, "backpressure", 0, false, LOCAL_LIMIT),
    e(0x7F01, "start", 0, true, START_LIMIT),
    e(0x7F02, "pause", 0, false, LOCAL_LIMIT),
    e(0x7F03, "shutdown", 0, false, LOCAL_LIMIT),
    e(0x7F04, "keyframe_request", 0, false, LOCAL_LIMIT),
    e(0x7F05, "ack", 0, false, LOCAL_LIMIT),
    e(0x7F06, "tile_dropped", 0, false, LOCAL_LIMIT),
    // Windows host only (§1.2). 0x7F09 stays unassigned.
    e(0x7F0A, "client_alive", 0, false, LOCAL_LIMIT),
    // Audio: `on` u8.
    e(0x7F0B, "audio_on", 0, false, LOCAL_LIMIT),
    // Windows host only (§1.2).
    e(0x7F0C, "lock", 0, false, LOCAL_LIMIT),
    e(0x0300, "key", 3, false, 64),
    e(0x0301, "pointer_move", 3, false, 64),
    e(0x0302, "pointer_button", 3, false, 64),
    e(0x0303, "wheel", 3, false, 64),
    e(0x0304, "touch", 3, false, 64),
    e(0x0007, "resize", 0, true, 4096),
    e(0x0400, "clip_offer", 4, true, BULK),
    e(0x0401, "clip_request", 4, true, BULK),
    e(0x0402, "clip_data", 4, true, BULK),
    e(0x0500, "file_offer", 5, true, BULK),
    e(0x0501, "file_accept", 5, true, BULK),
    e(0x0502, "file_chunk", 5, true, BULK),
    e(0x0503, "file_done", 5, true, BULK),
    e(0x0504, "file_cancel", 5, true, BULK),
];

/// agent → jdvd (§2, §3).
pub const AGENT_TO_JDVD: &[LocalType] = &[
    e(0x7F07, "ready", 0, true, LOCAL_LIMIT),
    e(0x7F08, "started", 0, true, LOCAL_LIMIT),
    e(0x7F10, "layout_report", 0, true, 4096),
    // Windows host only (§1.2).
    e(0x7F11, "capture_state", 0, true, LOCAL_LIMIT),
    // Audio: `audio` is 1293 bytes at most; `audio_state` is `state` u8.
    e(0x0600, "audio", 7, false, 1293),
    e(0x7F12, "audio_state", 0, false, LOCAL_LIMIT),
    // Windows host only (§1.2).
    e(0x7F13, "input_desktop", 0, true, LOCAL_LIMIT),
    e(0x7F14, "lock_result", 0, true, LOCAL_LIMIT),
    e(0x0100, "video_frame", 1, false, 8 << 20),
    e(0x0200, "tile", 2, false, 1 << 20),
    e(0x000B, "cursor", 0, true, 16384 + 256),
    e(0x0400, "clip_offer", 4, true, BULK),
    e(0x0401, "clip_request", 4, true, BULK),
    e(0x0402, "clip_data", 4, true, BULK),
    e(0x0500, "file_offer", 5, true, BULK),
    e(0x0501, "file_accept", 5, true, BULK),
    e(0x0502, "file_chunk", 5, true, BULK),
    e(0x0503, "file_done", 5, true, BULK),
    e(0x0504, "file_cancel", 5, true, BULK),
];

/// The table for one direction.
pub fn table(dir: LocalDirection) -> &'static [LocalType] {
    match dir {
        LocalDirection::JdvdToAgent => JDVD_TO_AGENT,
        LocalDirection::AgentToJdvd => AGENT_TO_JDVD,
    }
}

/// Checks a header received in direction `dir`: the type is in that direction's table, on its
/// channel, with matching flags and a length within its limit. Every refusal is fatal (§2).
pub fn validate_header(dir: LocalDirection, h: &Header) -> Result<&'static LocalType, FrameError> {
    let t = table(dir)
        .iter()
        .find(|t| t.id == h.message_type)
        .filter(|t| t.channel == h.channel)
        .ok_or(FrameError::WrongChannelOrDir)?;
    if h.flags != if t.cbor { FLAG_CBOR } else { 0 } {
        return Err(FrameError::FlagMismatch);
    }
    if h.length > t.limit {
        return Err(FrameError::TooLarge);
    }
    Ok(t)
}

/// Validates one whole message (header plus body) and returns its table row.
pub fn validate_message(dir: LocalDirection, msg: &[u8]) -> Result<&'static LocalType, FrameError> {
    let h = Header::decode(msg)?;
    let t = validate_header(dir, &h)?;
    h.check_ws_payload(msg.len())?;
    Ok(t)
}

/// Builds a message: header then `body`.
pub fn encode_message(id: u16, channel: u8, cbor: bool, body: &[u8]) -> Vec<u8> {
    let h = Header {
        channel,
        message_type: id,
        flags: if cbor { FLAG_CBOR } else { 0 },
        length: body.len() as u32,
    };
    let mut v = Vec::with_capacity(HEADER_LEN + body.len());
    v.extend_from_slice(&h.encode());
    v.extend_from_slice(body);
    v
}

// Typed bodies (§3). CBOR ones pass the strict profile, then a missing or wrongly typed key (even
// `null`) is `ClosedMapError::Shape`. `start`, `ready` and `started` are open (`* tstr => any`): other
// text keys are ignored whatever their value, and dropped on re-encode.

use crate::closed_map::{ClosedMapError, Fields, V, encode as encode_map, field, t};
pub use crate::control::AudioCodec;
// The old name of the error, kept for its users.
pub use crate::closed_map::ClosedMapError as CtlError;
use crate::media::Reader;
pub use crate::media::{BodyError, Codec};

fn codec(v: V) -> Result<Codec, ClosedMapError> {
    match v {
        V::T(s) => Codec::try_from(s).map_err(|_| ClosedMapError::Shape),
        _ => Err(ClosedMapError::Shape),
    }
}

fn audio_codec(v: V) -> Result<AudioCodec, ClosedMapError> {
    match v {
        V::T(s) if s == "opus" => Ok(AudioCodec::Opus),
        _ => Err(ClosedMapError::Shape),
    }
}

/// An integer that fits `T`; a value outside it is refused.
fn int<T: TryFrom<i128>>(v: V) -> Result<T, ClosedMapError> {
    let n = match v {
        V::U(n) => i128::from(n),
        V::N(n) => -1 - i128::from(n),
        _ => return Err(ClosedMapError::Shape),
    };
    T::try_from(n).map_err(|_| ClosedMapError::Shape)
}

fn int_v(n: i32) -> V {
    u64::try_from(n).map_or_else(|_| V::N((!n).unsigned_abs().into()), V::U)
}

/// Local-only `local_keyframe_request` body (type 0x7F04): the monitor as a u16.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LocalKeyframeRequest {
    pub monitor_id: u16,
}

impl LocalKeyframeRequest {
    pub fn encode(&self) -> [u8; 2] {
        self.monitor_id.to_le_bytes()
    }

    pub fn decode(body: &[u8]) -> Result<LocalKeyframeRequest, BodyError> {
        let mut r = Reader(body);
        let k = LocalKeyframeRequest {
            monitor_id: r.u16()?,
        };
        r.end()?;
        Ok(k)
    }
}

/// Local-only `backpressure` body (type 0x7F00): a u8 queue state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Backpressure {
    Drained = 0,
    Full = 1,
}

impl Backpressure {
    pub fn encode(&self) -> [u8; 1] {
        [*self as u8]
    }

    pub fn decode(body: &[u8]) -> Result<Backpressure, BodyError> {
        let mut r = Reader(body);
        let s = match r.u8()? {
            0 => Backpressure::Drained,
            1 => Backpressure::Full,
            _ => return Err(BodyError::BadValue),
        };
        r.end()?;
        Ok(s)
    }
}

/// `start` (jdvd → agent).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Start {
    pub epoch: u64,
    pub codec: Codec,
    pub max_bitrate_bps: u64,
    pub max_fps: u64,
    /// Windows host only (§1.2): the highest `frame_seq` accepted from any agent of the
    /// session. Written only when set; `None` reads as a base of 0.
    pub frame_seq_base: Option<u64>,
    /// Windows host only (§1.2): as `frame_seq_base`, for `tile_seq`.
    pub tile_seq_base: Option<u64>,
    /// `false`: file transfer is off (`jdvd --file-transfer off`); `None` reads as on.
    /// Written only when set.
    pub files: Option<bool>,
}

/// An optional bool key: absent is `None`, any other type is refused.
fn opt_bool(f: &mut Fields, key: &str) -> Result<Option<bool>, ClosedMapError> {
    match f.take(key) {
        Err(_) => Ok(None),
        Ok(V::B(b)) => Ok(Some(b)),
        Ok(_) => Err(ClosedMapError::Shape),
    }
}

/// An optional uint key: absent is `None`, any other type is refused.
fn opt_uint(f: &mut Fields, key: &str) -> Result<Option<u64>, ClosedMapError> {
    match f.take(key) {
        Err(_) => Ok(None),
        Ok(V::U(n)) => Ok(Some(n)),
        Ok(_) => Err(ClosedMapError::Shape),
    }
}

impl Start {
    pub fn encode(&self) -> Vec<u8> {
        let mut m = vec![
            ("epoch", V::U(self.epoch)),
            ("codec", t(self.codec.name())),
            ("max_bitrate_bps", V::U(self.max_bitrate_bps)),
            ("max_fps", V::U(self.max_fps)),
        ];
        let bases = [
            ("frame_seq_base", self.frame_seq_base),
            ("tile_seq_base", self.tile_seq_base),
        ];
        m.extend(bases.into_iter().filter_map(|(k, v)| Some((k, V::U(v?)))));
        m.extend(self.files.map(|b| ("files", V::B(b))));
        encode_map(m)
    }

    pub fn decode(body: &[u8]) -> Result<Start, ClosedMapError> {
        let mut f = Fields::parse(body)?;
        Ok(Start {
            epoch: field!(f, "epoch", U),
            codec: codec(f.take("codec")?)?,
            max_bitrate_bps: field!(f, "max_bitrate_bps", U),
            max_fps: field!(f, "max_fps", U),
            frame_seq_base: opt_uint(&mut f, "frame_seq_base")?,
            tile_seq_base: opt_uint(&mut f, "tile_seq_base")?,
            files: opt_bool(&mut f, "files")?,
        })
    }
}

/// `audio_on` (jdvd → agent): one byte, 0 or 1.
pub struct AudioOn;

impl AudioOn {
    pub fn encode(on: bool) -> [u8; 1] {
        [u8::from(on)]
    }

    /// `Some` for a one-byte 0 or 1; anything else is ignored by the receiver.
    pub fn decode(body: &[u8]) -> Option<bool> {
        match body {
            [0] => Some(false),
            [1] => Some(true),
            _ => None,
        }
    }
}

/// `audio_state` (agent → jdvd): one byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AudioState {
    NoSource = 0,
    Capturing = 1,
    Shed = 2,
}

impl AudioState {
    pub fn encode(&self) -> [u8; 1] {
        [*self as u8]
    }

    pub fn decode(body: &[u8]) -> Result<AudioState, BodyError> {
        match body {
            [] => Err(BodyError::Short),
            [0] => Ok(AudioState::NoSource),
            [1] => Ok(AudioState::Capturing),
            [2] => Ok(AudioState::Shed),
            [_] => Err(BodyError::BadValue),
            _ => Err(BodyError::Trailing),
        }
    }
}

/// `client_alive` (jdvd → agent, Windows host only, §1.2): an empty body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientAlive;

impl ClientAlive {
    pub fn encode(&self) -> [u8; 0] {
        []
    }

    /// Any body is refused.
    pub fn decode(body: &[u8]) -> Result<ClientAlive, BodyError> {
        if body.is_empty() {
            Ok(ClientAlive)
        } else {
            Err(BodyError::Trailing)
        }
    }
}

/// `lock` (jdvd → agent, Windows host only, §1.2): an empty body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Lock;

impl Lock {
    pub fn encode(&self) -> [u8; 0] {
        []
    }

    /// Any body is refused.
    pub fn decode(body: &[u8]) -> Result<Lock, BodyError> {
        if body.is_empty() {
            Ok(Lock)
        } else {
            Err(BodyError::Trailing)
        }
    }
}

/// The longest `input_desktop` name, in bytes of UTF-8 (§1.2).
pub const INPUT_DESKTOP_NAME_MAX: usize = 56;

/// `input_desktop` (agent → jdvd, Windows host only, §1.2), a closed map: the
/// input desktop's name, 1 to [`INPUT_DESKTOP_NAME_MAX`] bytes. The agent cuts a longer name
/// before it encodes; an empty or longer name, a non-text name or any other key is
/// `ClosedMapError::Shape`. The name is not a lock state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InputDesktop {
    pub name: String,
}

impl InputDesktop {
    pub fn encode(&self) -> Vec<u8> {
        encode_map(vec![("name", t(&self.name))])
    }

    pub fn decode(body: &[u8]) -> Result<InputDesktop, ClosedMapError> {
        let mut f = Fields::parse(body)?;
        let name = field!(f, "name", T);
        if !(1..=INPUT_DESKTOP_NAME_MAX).contains(&name.len()) {
            return Err(ClosedMapError::Shape);
        }
        f.done(InputDesktop { name })
    }
}

/// `lock_result` (agent → jdvd, Windows host only, §1.2), a closed map written
/// as `initiated`, `waited_ms`, then `code` when not initiated. A `code` with `initiated` true,
/// none with false, a number over `u32::MAX` or any other key is `ClosedMapError::Shape`. `Initiated`
/// confirms no lock: the session's lock flag does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockResult {
    /// `LockWorkStation` returned nonzero.
    Initiated { waited_ms: u32 },
    /// It returned zero; `code` is `GetLastError`'s value.
    Refused { waited_ms: u32, code: u32 },
}

impl LockResult {
    pub fn encode(&self) -> Vec<u8> {
        let ms = |w: u32| ("waited_ms", V::U(w.into()));
        encode_map(match *self {
            LockResult::Initiated { waited_ms } => vec![("initiated", V::B(true)), ms(waited_ms)],
            LockResult::Refused { waited_ms, code } => vec![
                ("initiated", V::B(false)),
                ms(waited_ms),
                ("code", V::U(code.into())),
            ],
        })
    }

    pub fn decode(body: &[u8]) -> Result<LockResult, ClosedMapError> {
        let mut f = Fields::parse(body)?;
        let initiated = field!(f, "initiated", B);
        let waited_ms = int(f.take("waited_ms")?)?;
        let r = if initiated {
            LockResult::Initiated { waited_ms }
        } else {
            let code = int(f.take("code")?)?;
            LockResult::Refused { waited_ms, code }
        };
        f.done(r)
    }
}

/// Why the agent can't capture (§1.2's `capture_reason`), in the CDDL's order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CaptureReason {
    OtherDesktop,
    AccessDenied,
    Unsupported,
    SessionDisconnected,
    Limit,
}

const REASON_NAMES: [&str; 5] = [
    "other_desktop",
    "access_denied",
    "unsupported",
    "session_disconnected",
    "limit",
];

impl CaptureReason {
    pub const ALL: [CaptureReason; 5] = [
        CaptureReason::OtherDesktop,
        CaptureReason::AccessDenied,
        CaptureReason::Unsupported,
        CaptureReason::SessionDisconnected,
        CaptureReason::Limit,
    ];

    pub fn name(self) -> &'static str {
        REASON_NAMES[self as usize]
    }
}

/// `capture_state` (agent → jdvd, Windows host only, §1.2), a closed map: `ok`, or `waiting`
/// with a reason. A reason with `ok`, `waiting` without one, an unknown state, reason or key is
/// `ClosedMapError::Shape`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CaptureState {
    Ok,
    Waiting(CaptureReason),
}

impl CaptureState {
    pub fn encode(&self) -> Vec<u8> {
        match self {
            CaptureState::Ok => encode_map(vec![("state", t("ok"))]),
            CaptureState::Waiting(r) => {
                encode_map(vec![("state", t("waiting")), ("reason", t(r.name()))])
            }
        }
    }

    pub fn decode(body: &[u8]) -> Result<CaptureState, ClosedMapError> {
        let mut f = Fields::parse(body)?;
        let s = match field!(f, "state", T).as_str() {
            "ok" => CaptureState::Ok,
            "waiting" => {
                let r = field!(f, "reason", T);
                let i = REASON_NAMES.iter().position(|n| *n == r);
                CaptureState::Waiting(CaptureReason::ALL[i.ok_or(ClosedMapError::Shape)?])
            }
            _ => return Err(ClosedMapError::Shape),
        };
        f.done(s)
    }
}

/// `ready` (agent → jdvd): the protocol version and the codecs the agent can really encode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ready {
    pub proto: u64,
    pub codecs: Vec<Codec>,
    /// Audio codecs the agent can encode; absent reads as empty, empty is not written.
    pub audio: Vec<AudioCodec>,
}

impl Ready {
    pub fn encode(&self) -> Vec<u8> {
        let codecs = self.codecs.iter().map(|c| t(c.name())).collect();
        let mut m = vec![("proto", V::U(self.proto)), ("codecs", V::A(codecs))];
        if !self.audio.is_empty() {
            let a = self.audio.iter().map(|_| t("opus")).collect();
            m.push(("audio", V::A(a)));
        }
        encode_map(m)
    }

    pub fn decode(body: &[u8]) -> Result<Ready, ClosedMapError> {
        let mut f = Fields::parse(body)?;
        let proto = field!(f, "proto", U);
        let codecs = field!(f, "codecs", A).into_iter().map(codec);
        let codecs = codecs.collect::<Result<_, _>>()?;
        let audio = match f.take("audio") {
            Err(_) => Vec::new(),
            Ok(V::A(a)) => a.into_iter().map(audio_codec).collect::<Result<_, _>>()?,
            Ok(_) => return Err(ClosedMapError::Shape),
        };
        Ok(Ready {
            proto,
            codecs,
            audio,
        })
    }
}

/// `started` (agent → jdvd).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Started {
    pub epoch: u64,
}

impl Started {
    pub fn encode(&self) -> Vec<u8> {
        encode_map(vec![("epoch", V::U(self.epoch))])
    }

    pub fn decode(body: &[u8]) -> Result<Started, ClosedMapError> {
        let mut f = Fields::parse(body)?;
        let epoch = field!(f, "epoch", U);
        Ok(Started { epoch })
    }
}

/// One monitor of a `layout_report`. `scale` is encoded as a float64.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ReportedMonitor {
    pub id: u16,
    pub w: u32,
    pub h: u32,
    pub scale: f64,
    pub x: i32,
    pub y: i32,
}

/// `layout_report` (agent → jdvd), a closed map. Decoding checks the CDDL and the integer widths
/// only. jdvd must then make §3's checks (§2: decode, then the semantic checks): 1–16 monitors
/// with unique ids, `w` and `h` in 64..8192, `x` and `y` within ±32767, `scale` finite in
/// 0.5..4. So a report with no monitors decodes here, and jdvd must refuse it.
#[derive(Debug, Clone, PartialEq)]
pub struct LayoutReport {
    pub monitors: Vec<ReportedMonitor>,
}

impl LayoutReport {
    pub fn encode(&self) -> Vec<u8> {
        let rows = self.monitors.iter().map(|m| {
            V::M(vec![
                ("id".into(), V::U(m.id.into())),
                ("w".into(), V::U(m.w.into())),
                ("h".into(), V::U(m.h.into())),
                ("scale".into(), V::F(m.scale)),
                ("x".into(), int_v(m.x)),
                ("y".into(), int_v(m.y)),
            ])
        });
        encode_map(vec![("monitors", V::A(rows.collect()))])
    }

    pub fn decode(body: &[u8]) -> Result<LayoutReport, ClosedMapError> {
        let mut f = Fields::parse(body)?;
        let rows = field!(f, "monitors", A).into_iter().map(|row| {
            let mut r = Fields::of(row)?;
            let m = ReportedMonitor {
                id: int(r.take("id")?)?,
                w: int(r.take("w")?)?,
                h: int(r.take("h")?)?,
                scale: field!(r, "scale", F),
                x: int(r.take("x")?)?,
                y: int(r.take("y")?)?,
            };
            r.done(m)
        });
        let monitors = rows.collect::<Result<_, _>>()?;
        f.done(LayoutReport { monitors })
    }
}

/// `ack` (jdvd → agent): a client `frame_ack` relayed with jdvd's receipt time. Little endian.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ack {
    pub frame_seq: u64,
    pub client_decoded_us: u64,
    pub jdvd_recv_us: u64,
}

impl Ack {
    pub const LEN: usize = 24;

    pub fn encode(&self) -> [u8; Self::LEN] {
        let mut b = [0u8; Self::LEN];
        b[..8].copy_from_slice(&self.frame_seq.to_le_bytes());
        b[8..16].copy_from_slice(&self.client_decoded_us.to_le_bytes());
        b[16..].copy_from_slice(&self.jdvd_recv_us.to_le_bytes());
        b
    }

    pub fn decode(body: &[u8]) -> Result<Ack, BodyError> {
        if body.len() != Self::LEN {
            let short = body.len() < Self::LEN;
            return Err(if short {
                BodyError::Short
            } else {
                BodyError::Trailing
            });
        }
        let w = |i: usize| u64::from_le_bytes(body[i * 8..][..8].try_into().unwrap_or_default());
        Ok(Ack {
            frame_seq: w(0),
            client_decoded_us: w(1),
            jdvd_recv_us: w(2),
        })
    }
}

#[cfg(test)]
mod tests;
