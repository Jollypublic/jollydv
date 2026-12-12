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
pub enum Dir {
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

/// `backpressure` keeps the spike's one-byte body.
pub const BACKPRESSURE: u16 = 0x7F00;
/// `keyframe_request`: `monitor_id` u16.
pub const KEYFRAME_REQUEST: u16 = 0x7F04;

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
pub fn table(dir: Dir) -> &'static [LocalType] {
    match dir {
        Dir::JdvdToAgent => JDVD_TO_AGENT,
        Dir::AgentToJdvd => AGENT_TO_JDVD,
    }
}

/// Checks a header received in direction `dir`: the type is in that direction's table, on its
/// channel, with matching flags and a length within its limit. Every refusal is fatal (§2).
pub fn validate_header(dir: Dir, h: &Header) -> Result<&'static LocalType, FrameError> {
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
pub fn validate_message(dir: Dir, msg: &[u8]) -> Result<&'static LocalType, FrameError> {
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
// `null`) is `CtlError::Shape`. `start`, `ready` and `started` are open (`* tstr => any`): other
// text keys are ignored whatever their value, and dropped on re-encode.

pub use crate::control::AudioCodec;
pub use crate::ctl::CtlError;
use crate::ctl::{Fields, V, encode as encode_map, field, t};
pub use crate::media::{Backpressure, BodyError, Codec, KeyframeRequest};

/// protocol.md §4's `codec` names, in the order of the codec IDs (1, 2, 3) of §5.
const CODEC_NAMES: [&str; 3] = ["h264", "vp9", "vp8"];

fn codec_name(c: Codec) -> &'static str {
    CODEC_NAMES[c as usize - 1]
}

fn codec(v: V) -> Result<Codec, CtlError> {
    let i = CODEC_NAMES
        .iter()
        .position(|n| matches!(&v, V::T(s) if s == n));
    i.and_then(|i| Codec::from_u8(i as u8 + 1))
        .ok_or(CtlError::Shape)
}

fn audio_codec(v: V) -> Result<AudioCodec, CtlError> {
    match v {
        V::T(s) if s == "opus" => Ok(AudioCodec::Opus),
        _ => Err(CtlError::Shape),
    }
}

/// An integer that fits `T`; a value outside it is refused.
fn int<T: TryFrom<i128>>(v: V) -> Result<T, CtlError> {
    let n = match v {
        V::U(n) => i128::from(n),
        V::N(n) => -1 - i128::from(n),
        _ => return Err(CtlError::Shape),
    };
    T::try_from(n).map_err(|_| CtlError::Shape)
}

fn int_v(n: i32) -> V {
    u64::try_from(n).map_or_else(|_| V::N((!n).unsigned_abs().into()), V::U)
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
fn opt_bool(f: &mut Fields, key: &str) -> Result<Option<bool>, CtlError> {
    match f.take(key) {
        Err(_) => Ok(None),
        Ok(V::B(b)) => Ok(Some(b)),
        Ok(_) => Err(CtlError::Shape),
    }
}

/// An optional uint key: absent is `None`, any other type is refused.
fn opt_uint(f: &mut Fields, key: &str) -> Result<Option<u64>, CtlError> {
    match f.take(key) {
        Err(_) => Ok(None),
        Ok(V::U(n)) => Ok(Some(n)),
        Ok(_) => Err(CtlError::Shape),
    }
}

impl Start {
    pub fn encode(&self) -> Vec<u8> {
        let mut m = vec![
            ("epoch", V::U(self.epoch)),
            ("codec", t(codec_name(self.codec))),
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

    pub fn decode(body: &[u8]) -> Result<Start, CtlError> {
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
/// `CtlError::Shape`. The name is not a lock state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InputDesktop {
    pub name: String,
}

impl InputDesktop {
    pub fn encode(&self) -> Vec<u8> {
        encode_map(vec![("name", t(&self.name))])
    }

    pub fn decode(body: &[u8]) -> Result<InputDesktop, CtlError> {
        let mut f = Fields::parse(body)?;
        let name = field!(f, "name", T);
        if !(1..=INPUT_DESKTOP_NAME_MAX).contains(&name.len()) {
            return Err(CtlError::Shape);
        }
        f.done(InputDesktop { name })
    }
}

/// `lock_result` (agent → jdvd, Windows host only, §1.2), a closed map written
/// as `initiated`, `waited_ms`, then `code` when not initiated. A `code` with `initiated` true,
/// none with false, a number over `u32::MAX` or any other key is `CtlError::Shape`. `Initiated`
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

    pub fn decode(body: &[u8]) -> Result<LockResult, CtlError> {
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
/// `CtlError::Shape`.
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

    pub fn decode(body: &[u8]) -> Result<CaptureState, CtlError> {
        let mut f = Fields::parse(body)?;
        let s = match field!(f, "state", T).as_str() {
            "ok" => CaptureState::Ok,
            "waiting" => {
                let r = field!(f, "reason", T);
                let i = REASON_NAMES.iter().position(|n| *n == r);
                CaptureState::Waiting(CaptureReason::ALL[i.ok_or(CtlError::Shape)?])
            }
            _ => return Err(CtlError::Shape),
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
        let codecs = self.codecs.iter().map(|c| t(codec_name(*c))).collect();
        let mut m = vec![("proto", V::U(self.proto)), ("codecs", V::A(codecs))];
        if !self.audio.is_empty() {
            let a = self.audio.iter().map(|_| t("opus")).collect();
            m.push(("audio", V::A(a)));
        }
        encode_map(m)
    }

    pub fn decode(body: &[u8]) -> Result<Ready, CtlError> {
        let mut f = Fields::parse(body)?;
        let proto = field!(f, "proto", U);
        let codecs = field!(f, "codecs", A).into_iter().map(codec);
        let codecs = codecs.collect::<Result<_, _>>()?;
        let audio = match f.take("audio") {
            Err(_) => Vec::new(),
            Ok(V::A(a)) => a.into_iter().map(audio_codec).collect::<Result<_, _>>()?,
            Ok(_) => return Err(CtlError::Shape),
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

    pub fn decode(body: &[u8]) -> Result<Started, CtlError> {
        let mut f = Fields::parse(body)?;
        let epoch = field!(f, "epoch", U);
        Ok(Started { epoch })
    }
}

/// One monitor of a `layout_report`. `scale` is encoded as a float64.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Monitor {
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
    pub monitors: Vec<Monitor>,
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

    pub fn decode(body: &[u8]) -> Result<LayoutReport, CtlError> {
        let mut f = Fields::parse(body)?;
        let rows = field!(f, "monitors", A).into_iter().map(|row| {
            let mut r = Fields::of(row)?;
            let m = Monitor {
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
mod tests {
    use super::*;
    use crate::cbor::CborError;
    use proptest::prelude::*;

    fn hex(s: &str) -> Vec<u8> {
        s.split_whitespace()
            .map(|b| u8::from_str_radix(b, 16).unwrap())
            .collect()
    }

    /// Golden vectors: header (channel, type LE, flags, length LE) plus body, per local type.
    /// The CBOR bodies are start (epoch 1, h264, 20000000, 30), ready (proto 1, one codec),
    /// started (epoch 1), layout_report (no monitors), capture_state (`ok`), input_desktop
    /// (`Default`) and lock_result (initiated, 0 ms).
    const GOLDEN: &[(Dir, &str, &str)] = &[
        (Dir::JdvdToAgent, "client_alive", "00 0a 7f 00 00 00 00 00"),
        (Dir::JdvdToAgent, "lock", "00 0c 7f 00 00 00 00 00"),
        (
            Dir::AgentToJdvd,
            "input_desktop",
            "00 13 7f 01 0e 00 00 00 a1 64 6e 61 6d 65 67 44 65 66 61 75 6c 74",
        ),
        (
            Dir::AgentToJdvd,
            "lock_result",
            "00 14 7f 01 17 00 00 00 a2 69 69 6e 69 74 69 61 74 65 64 f5 69 77 61 69 74 65 64 5f 6d 73 00",
        ),
        (Dir::JdvdToAgent, "audio_on", "00 0b 7f 00 01 00 00 00 01"),
        (
            Dir::AgentToJdvd,
            "audio_state",
            "00 12 7f 00 01 00 00 00 01",
        ),
        (
            Dir::AgentToJdvd,
            "capture_state",
            "00 11 7f 01 0a 00 00 00 a1 65 73 74 61 74 65 62 6f 6b",
        ),
        (
            Dir::JdvdToAgent,
            "backpressure",
            "00 00 7f 00 01 00 00 00 01",
        ),
        (Dir::JdvdToAgent, "pause", "00 02 7f 00 00 00 00 00"),
        (Dir::JdvdToAgent, "shutdown", "00 03 7f 00 00 00 00 00"),
        (
            Dir::JdvdToAgent,
            "keyframe_request",
            "00 04 7f 00 02 00 00 00 02 00",
        ),
        (
            Dir::JdvdToAgent,
            "ack",
            "00 05 7f 00 18 00 00 00 01 00 00 00 00 00 00 00 02 00 00 00 00 00 00 00 03 00 00 00 00 00 00 00",
        ),
        (
            Dir::JdvdToAgent,
            "tile_dropped",
            "00 06 7f 00 08 00 00 00 07 00 00 00 00 00 00 00",
        ),
        (
            Dir::JdvdToAgent,
            "start",
            "00 01 7f 01 32 00 00 00 a4 65 65 70 6f 63 68 01 65 63 6f 64 65 63 64 68 32 36 34 6f 6d 61 78 5f 62 69 74 72 61 74 65 5f 62 70 73 1a 01 31 2d 00 67 6d 61 78 5f 66 70 73 18 1e",
        ),
        (
            Dir::AgentToJdvd,
            "ready",
            "00 07 7f 01 15 00 00 00 a2 65 70 72 6f 74 6f 01 66 63 6f 64 65 63 73 81 64 68 32 36 34",
        ),
        (
            Dir::AgentToJdvd,
            "started",
            "00 08 7f 01 08 00 00 00 a1 65 65 70 6f 63 68 01",
        ),
        (
            Dir::AgentToJdvd,
            "layout_report",
            "00 10 7f 01 0b 00 00 00 a1 68 6d 6f 6e 69 74 6f 72 73 80",
        ),
    ];

    #[test]
    fn golden_vectors_round_trip() {
        for (dir, name, v) in GOLDEN {
            let msg = hex(v);
            let t = validate_message(*dir, &msg).unwrap_or_else(|e| panic!("{name}: {e:?}"));
            assert_eq!(t.name, *name);
            let re = encode_message(t.id, t.channel, t.cbor, &msg[HEADER_LEN..]);
            assert_eq!(re, msg, "{name}");
        }
        for dir in [Dir::JdvdToAgent, Dir::AgentToJdvd] {
            for t in table(dir).iter().filter(|t| t.id >= 0x7F00) {
                assert!(
                    GOLDEN.iter().any(|g| g.1 == t.name),
                    "no vector: {}",
                    t.name
                );
            }
        }
    }

    #[test]
    fn every_type_accepts_its_limit_and_refuses_one_more() {
        for dir in [Dir::JdvdToAgent, Dir::AgentToJdvd] {
            for t in table(dir) {
                let h = Header {
                    channel: t.channel,
                    message_type: t.id,
                    flags: if t.cbor { FLAG_CBOR } else { 0 },
                    length: t.limit,
                };
                assert_eq!(validate_header(dir, &h), Ok(t));
                let over = Header {
                    length: t.limit + 1,
                    ..h
                };
                assert_eq!(validate_header(dir, &over), Err(FrameError::TooLarge));
                let flags = Header {
                    flags: h.flags ^ FLAG_CBOR,
                    ..h
                };
                assert_eq!(validate_header(dir, &flags), Err(FrameError::FlagMismatch));
                let chan = Header {
                    channel: t.channel + 1,
                    ..h
                };
                assert_eq!(
                    validate_header(dir, &chan),
                    Err(FrameError::WrongChannelOrDir)
                );
            }
        }
    }

    #[test]
    fn wrong_direction_is_refused() {
        for (from, to) in [
            (Dir::JdvdToAgent, Dir::AgentToJdvd),
            (Dir::AgentToJdvd, Dir::JdvdToAgent),
        ] {
            for t in table(from)
                .iter()
                .filter(|t| !table(to).iter().any(|u| u.id == t.id))
            {
                let m = encode_message(t.id, t.channel, t.cbor, &[]);
                assert_eq!(validate_message(to, &m), Err(FrameError::WrongChannelOrDir));
            }
        }
        // Server-to-client types an agent must not send, and unknown local types.
        for id in [0x0002, 0x0006, 0x7F00, 0x7F09, 0x7FFF] {
            let m = encode_message(id, 0, true, &[]);
            assert_eq!(
                validate_message(Dir::AgentToJdvd, &m),
                Err(FrameError::WrongChannelOrDir)
            );
        }
    }

    #[test]
    fn length_must_match_payload() {
        let mut m = encode_message(KEYFRAME_REQUEST, 0, false, &[1, 0]);
        m.push(0);
        assert_eq!(
            validate_message(Dir::JdvdToAgent, &m),
            Err(FrameError::LengthMismatch)
        );
        assert_eq!(
            validate_message(Dir::JdvdToAgent, &m[..5]),
            Err(FrameError::Short)
        );
    }

    /// The body of `name`'s golden vector.
    fn body(name: &str) -> Vec<u8> {
        let g = GOLDEN.iter().find(|g| g.1 == name).unwrap();
        hex(g.2)[HEADER_LEN..].to_vec()
    }

    /// `b` with `len` bytes at `at` replaced by the hex `with`.
    fn spliced(b: &[u8], at: usize, len: usize, with: &str) -> Vec<u8> {
        let mut b = b.to_vec();
        b.splice(at..at + len, hex(with));
        b
    }

    fn mon(id: u16, x: i32) -> Monitor {
        Monitor {
            id,
            w: 1920,
            h: 1080,
            scale: 1.5,
            x,
            y: -32767,
        }
    }

    #[test]
    fn bodies_match_golden_vectors() {
        let start = Start {
            epoch: 1,
            codec: Codec::H264,
            max_bitrate_bps: 20_000_000,
            max_fps: 30,
            frame_seq_base: None,
            tile_seq_base: None,
            files: None,
        };
        assert_eq!(Start::decode(&body("start")), Ok(start));
        assert_eq!(start.encode(), body("start"));
        let ready = Ready {
            proto: 1,
            codecs: vec![Codec::H264],
            audio: vec![],
        };
        assert_eq!(Ready::decode(&body("ready")), Ok(ready.clone()));
        assert_eq!(ready.encode(), body("ready"));
        let started = Started { epoch: 1 };
        assert_eq!(Started::decode(&body("started")), Ok(started));
        assert_eq!(started.encode(), body("started"));
        let empty = LayoutReport { monitors: vec![] };
        assert_eq!(empty.encode(), body("layout_report"));
        assert_eq!(LayoutReport::decode(&body("layout_report")), Ok(empty));
        let a = Ack::decode(&body("ack")).unwrap();
        let got = (a.frame_seq, a.client_decoded_us, a.jdvd_recv_us);
        assert_eq!(got, (1, 2, 3));
        assert_eq!(a.encode().to_vec(), body("ack"));
        let k = KeyframeRequest { monitor_id: 2 };
        assert_eq!(KeyframeRequest::decode(&body("keyframe_request")), Ok(k));
        let full = Ok(Backpressure::Full);
        assert_eq!(Backpressure::decode(&body("backpressure")), full);
        // Beyond the vectors: every codec, negative integers and floats.
        let codecs = vec![Codec::Vp8, Codec::Vp9, Codec::H264];
        let r = Ready { codecs, ..ready };
        assert_eq!(Ready::decode(&r.encode()), Ok(r));
        let monitors = vec![mon(0, -1), mon(65535, 32767)];
        let l = LayoutReport { monitors };
        assert_eq!(LayoutReport::decode(&l.encode()), Ok(l));
    }

    #[test]
    fn open_bodies_ignore_unknown_keys_of_any_value() {
        // "x" => null, bytes, a map with an int key, a negative int, a half float, false.
        let extras = ["f6", "41 00", "a1 01 02", "20", "f9 3c 00", "f4"];
        // Each is inserted as the first key of a golden body, whose decode is checked above.
        for x in extras {
            let with = |n, head| spliced(&body(n), 0, 1, &format!("{head} 61 78 {x}"));
            let start = Start::decode(&body("start"));
            assert_eq!(Start::decode(&with("start", "a5")), start, "{x}");
            assert_eq!(
                Ready::decode(&with("ready", "a3")),
                Ready::decode(&body("ready"))
            );
            assert_eq!(
                Started::decode(&with("started", "a2")),
                Ok(Started { epoch: 1 })
            );
        }
    }

    #[test]
    fn malformed_bodies_are_refused() {
        let shape = Some(CtlError::Shape);
        // started: missing epoch; epoch null, negative, text, float; an int key at the top.
        for v in [
            "a0",
            "a1 65 65 70 6f 63 68 f6",
            "a1 65 65 70 6f 63 68 20",
            "a1 65 65 70 6f 63 68 61 31",
            "a1 65 65 70 6f 63 68 fb 3f f0 0 0 0 0 0 0",
            "a2 65 65 70 6f 63 68 01 01 02",
        ] {
            assert_eq!(Started::decode(&hex(v)).err(), shape, "{v}");
        }
        // The strict profile runs first: a duplicate key.
        let dup = Err(CtlError::Profile(CborError::DuplicateKey));
        assert_eq!(Started::decode(&hex("a2 61 78 01 61 78 01")), dup);
        // ready's codecs: an unknown codec, a codec that is not text, not an array; start's
        // codec outside the enum ("h265").
        let r = body("ready");
        for c in ["81 63 61 76 31", "81 01", "64 68 32 36 34", "f6"] {
            assert_eq!(Ready::decode(&spliced(&r, r.len() - 6, 6, c)).err(), shape);
        }
        let s = spliced(&body("start"), 18, 1, "35");
        assert_eq!(Start::decode(&s).err(), shape);
        // layout_report is closed: an extra "z" => 1 at the top, then in the row; an id over
        // u16; an integer scale.
        let monitors = vec![mon(1, 0)];
        let one = LayoutReport { monitors }.encode();
        let pos = |byte: u8| one.iter().position(|b| *b == byte).unwrap();
        for (at, len, with) in [
            (0, 1, "a2 61 7a 01"),
            (pos(0xa6), 1, "a7 61 7a 01"),
            (pos(0x01), 1, "1a 00 01 00 00"),
            (pos(0xfb), 9, "01"),
        ] {
            let b = spliced(&one, at, len, with);
            assert_eq!(LayoutReport::decode(&b).err(), shape, "{with}");
        }
        // ack: one byte short, one over.
        assert_eq!(Ack::decode(&[0; 23]), Err(BodyError::Short));
        assert_eq!(Ack::decode(&[0; 25]), Err(BodyError::Trailing));
    }

    /// `tests/vectors/<name>` as bytes (a `.hex` file decoded), checked against its JSON
    /// sidecar's `cbor_b64`.
    fn vector(name: &str) -> Vec<u8> {
        use base64::{Engine, engine::general_purpose::STANDARD as B64};
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors/");
        let (stem, ext) = name.rsplit_once('.').unwrap();
        let raw = std::fs::read(format!("{dir}{name}")).unwrap();
        let b = match ext {
            "hex" => hex(std::str::from_utf8(&raw).unwrap()),
            _ => raw,
        };
        let json = std::fs::read(format!("{dir}{stem}.json")).unwrap();
        let side: serde_json::Value = serde_json::from_slice(&json).unwrap();
        let b64 = side["cbor_b64"].as_str().unwrap();
        assert_eq!(B64.decode(b64).unwrap(), b, "{name}'s sidecar");
        b
    }

    #[test]
    fn ready_audio_vector_and_cuts() {
        let v = vector("local_ready_audio.hex");
        let r = Ready {
            proto: 1,
            codecs: vec![Codec::H264],
            audio: vec![AudioCodec::Opus],
        };
        assert_eq!(Ready::decode(&v), Ok(r.clone()));
        assert_eq!(r.encode(), v);
        // The old vector decodes with an empty list, and an empty list is not written.
        let old = Ready::decode(&body("ready")).unwrap();
        assert!(old.audio.is_empty());
        assert_eq!(old.encode(), body("ready"));
        // A non-list value and an unknown codec name are refused.
        let shape = Some(CtlError::Shape);
        // The last 6 bytes are the array `["opus"]`.
        let n = v.len();
        assert_eq!(
            Ready::decode(&spliced(&v, n - 6, 6, "64 6f 70 75 73")).err(),
            shape
        );
        assert_eq!(
            Ready::decode(&spliced(&v, n - 4, 4, "6f 70 75 7a")).err(),
            shape
        );
        assert_eq!(Ready::decode(&spliced(&v, n - 6, 6, "80")).err(), None);
    }

    fn with_bases(frame_seq_base: Option<u64>, tile_seq_base: Option<u64>) -> Start {
        Start {
            epoch: 3,
            codec: Codec::H264,
            max_bitrate_bps: 20_000_000,
            max_fps: 30,
            frame_seq_base,
            tile_seq_base,
            files: None,
        }
    }

    #[test]
    fn start_files_switch() {
        let s = body("start");
        let base = Start::decode(&s).unwrap();
        assert_eq!(base.files, None);
        assert_eq!(base.encode(), s);
        for b in [true, false] {
            let with = Start {
                files: Some(b),
                ..base
            };
            let mut want = spliced(&s, 0, 1, "a5");
            want.extend(hex("65 66 69 6c 65 73"));
            want.push(if b { 0xf5 } else { 0xf4 });
            assert_eq!(with.encode(), want);
            assert_eq!(Start::decode(&want), Ok(with));
        }
        // `1` and `"false"` in its place are refused.
        for val in ["01", "65 66 61 6c 73 65"] {
            let mut bad = spliced(&s, 0, 1, "a5");
            bad.extend(hex("65 66 69 6c 65 73"));
            bad.extend(hex(val));
            assert_eq!(Start::decode(&bad).err(), Some(CtlError::Shape));
        }
    }

    #[test]
    fn start_with_bases_round_trips_the_vector() {
        let v = vector("local_start_bases.cbor");
        assert_eq!(v.len(), 85);
        let s = with_bases(Some(4096), Some(512));
        assert_eq!(Start::decode(&v), Ok(s));
        assert_eq!(s.encode(), v);
        let m = encode_message(0x7F01, 0, true, &v);
        let t = validate_message(Dir::JdvdToAgent, &m).map(|t| t.name);
        assert_eq!(t, Ok("start"));
        // A base that is not a uint (here -1) is refused.
        let neg = spliced(&v, v.len() - 3, 3, "20");
        assert_eq!(Start::decode(&neg).err(), Some(CtlError::Shape));
    }

    #[test]
    fn start_without_bases_encodes_as_before() {
        let s = Start::decode(&body("start")).unwrap();
        assert_eq!((s.frame_seq_base, s.tile_seq_base), (None, None));
        assert_eq!(s.encode(), body("start"));
        // One base set: only its key is written, after `max_fps`.
        let one = Start {
            tile_seq_base: Some(7),
            ..s
        };
        let mut want = spliced(&body("start"), 0, 1, "a5");
        want.extend(hex("6d 74 69 6c 65 5f 73 65 71 5f 62 61 73 65 07"));
        assert_eq!(one.encode(), want);
        assert_eq!(Start::decode(&want), Ok(one));
    }

    #[test]
    fn a_start_of_116_bytes_passes_and_one_of_129_is_over_limit() {
        let m = u64::MAX;
        let s = Start {
            epoch: m,
            max_bitrate_bps: m,
            max_fps: m,
            ..with_bases(Some(m), Some(m))
        };
        let b = s.encode();
        assert_eq!(b.len(), 116);
        assert_eq!(Start::decode(&b), Ok(s));
        let ok = encode_message(0x7F01, 0, true, &b);
        assert!(validate_message(Dir::JdvdToAgent, &ok).is_ok());
        let over = encode_message(0x7F01, 0, true, &[0; 129]);
        let got = validate_message(Dir::JdvdToAgent, &over);
        assert_eq!(got, Err(FrameError::TooLarge));
    }

    #[test]
    fn capture_state_round_trips_each_reason() {
        let waiting = CaptureState::Waiting(CaptureReason::OtherDesktop);
        for (name, want) in [
            ("local_capture_state_ok.hex", CaptureState::Ok),
            ("local_capture_state_waiting.hex", waiting),
        ] {
            let v = vector(name);
            assert_eq!(CaptureState::decode(&v), Ok(want), "{name}");
            assert_eq!(want.encode(), v, "{name}");
        }
        assert_eq!(body("capture_state"), vector("local_capture_state_ok.hex"));
        for r in CaptureReason::ALL {
            let s = CaptureState::Waiting(r);
            assert_eq!(CaptureState::decode(&s.encode()), Ok(s));
            let m = encode_message(0x7F11, 0, true, &s.encode());
            let t = validate_message(Dir::AgentToJdvd, &m).map(|t| t.name);
            assert_eq!(t, Ok("capture_state"), "{r:?}");
        }
    }

    #[test]
    fn ok_with_a_reason_is_refused() {
        let b = CaptureState::Waiting(CaptureReason::Limit).encode();
        // "waiting" (67 …) becomes "ok" (62 6f 6b).
        let ok = spliced(&b, 7, 8, "62 6f 6b");
        assert_eq!(CaptureState::decode(&ok), Err(CtlError::Shape));
    }

    #[test]
    fn waiting_without_a_reason_is_refused() {
        let b = hex("a1 65 73 74 61 74 65 67 77 61 69 74 69 6e 67");
        assert_eq!(CaptureState::decode(&b), Err(CtlError::Shape));
    }

    #[test]
    fn an_unknown_reason_or_key_is_refused() {
        let w = vector("local_capture_state_waiting.hex");
        let ok = vector("local_capture_state_ok.hex");
        for b in [
            // reason "other" (unknown), and a reason that is not text.
            spliced(&w, w.len() - 14, 14, "65 6f 74 68 65 72"),
            spliced(&w, w.len() - 14, 14, "01"),
            // an unknown state "busy", and a state that is not text.
            spliced(&ok, ok.len() - 3, 3, "64 62 75 73 79"),
            spliced(&ok, ok.len() - 3, 3, "f5"),
            // an extra key "x" => 1, on `ok` and on `waiting`.
            spliced(&ok, 0, 1, "a2 61 78 01"),
            spliced(&w, 0, 1, "a3 61 78 01"),
            // no state at all.
            hex("a0"),
        ] {
            assert_eq!(CaptureState::decode(&b), Err(CtlError::Shape), "{b:02x?}");
        }
    }

    #[test]
    fn audio_rows_have_their_limits_and_directions() {
        let row = |dir, id| table(dir).iter().find(|t| t.id == id).copied();
        let a = row(Dir::AgentToJdvd, 0x0600).unwrap();
        assert_eq!(
            (a.name, a.channel, a.cbor, a.limit),
            ("audio", 7, false, 1293)
        );
        let s = row(Dir::AgentToJdvd, 0x7F12).unwrap();
        assert_eq!(
            (s.name, s.channel, s.cbor, s.limit),
            ("audio_state", 0, false, 64)
        );
        let o = row(Dir::JdvdToAgent, 0x7F0B).unwrap();
        assert_eq!(
            (o.name, o.channel, o.cbor, o.limit),
            ("audio_on", 0, false, 64)
        );
        // Each is refused in the other direction's table; 0x7F09 is still unassigned.
        assert!(row(Dir::JdvdToAgent, 0x0600).is_none());
        assert!(row(Dir::JdvdToAgent, 0x7F12).is_none());
        assert!(row(Dir::AgentToJdvd, 0x7F0B).is_none());
        for dir in [Dir::JdvdToAgent, Dir::AgentToJdvd] {
            assert!(row(dir, 0x7F09).is_none());
        }
        // `audio` on channel 0 is refused.
        let m = encode_message(0x0600, 0, false, &[0; 20]);
        assert_eq!(
            validate_message(Dir::AgentToJdvd, &m),
            Err(FrameError::WrongChannelOrDir)
        );
        let m = encode_message(0x0600, 7, false, &[0; 1293]);
        assert!(validate_message(Dir::AgentToJdvd, &m).is_ok());
        let m = encode_message(0x0600, 7, false, &[0; 1294]);
        assert_eq!(
            validate_message(Dir::AgentToJdvd, &m),
            Err(FrameError::TooLarge)
        );
    }

    #[test]
    fn audio_on_and_state_bodies() {
        assert_eq!(AudioOn::decode(&vector("local_audio_on.hex")), Some(true));
        assert_eq!(AudioOn::encode(true).to_vec(), vector("local_audio_on.hex"));
        assert_eq!(AudioOn::decode(&[0]), Some(false));
        for b in [&[][..], &[2], &[0xff], &[1, 0], &[0, 0]] {
            assert_eq!(AudioOn::decode(b), None, "{b:02x?}");
        }
        let v = vector("local_audio_state.hex");
        assert_eq!(AudioState::decode(&v), Ok(AudioState::Capturing));
        assert_eq!(AudioState::Capturing.encode().to_vec(), v);
        assert_eq!(AudioState::decode(&[0]), Ok(AudioState::NoSource));
        assert_eq!(AudioState::decode(&[2]), Ok(AudioState::Shed));
        assert_eq!(AudioState::decode(&[3]), Err(BodyError::BadValue));
        assert_eq!(AudioState::decode(&[]), Err(BodyError::Short));
        assert_eq!(AudioState::decode(&[1, 0]), Err(BodyError::Trailing));
    }

    #[test]
    fn client_alive_with_a_body_is_refused() {
        assert_eq!(ClientAlive::decode(&body("client_alive")), Ok(ClientAlive));
        assert!(ClientAlive.encode().is_empty());
        for b in [&[0u8][..], &[0xa0], &[0; 64]] {
            assert_eq!(ClientAlive::decode(b), Err(BodyError::Trailing));
        }
    }

    #[test]
    fn input_desktop_round_trips_the_vector() {
        let v = vector("local_input_desktop.hex");
        assert_eq!(v.len(), 14);
        let d = InputDesktop {
            name: "Default".into(),
        };
        assert_eq!(InputDesktop::decode(&v), Ok(d.clone()));
        assert_eq!(d.encode(), v);
        assert_eq!(body("input_desktop"), v);
    }

    #[test]
    fn an_empty_name_and_one_of_57_bytes_are_refused() {
        let named = |n: &str| InputDesktop { name: n.into() }.encode();
        // 56 bytes (28 two-byte characters) fit the 64-byte limit with the key; 1 byte passes.
        for n in ["é".repeat(28), "x".into()] {
            let b = named(&n);
            assert_eq!(InputDesktop::decode(&b).map(|d| d.name), Ok(n));
            let m = encode_message(0x7F13, 0, true, &b);
            assert!(validate_message(Dir::AgentToJdvd, &m).is_ok());
        }
        for n in [String::new(), "x".repeat(57)] {
            assert_eq!(InputDesktop::decode(&named(&n)), Err(CtlError::Shape));
        }
        // A name that is not text: bytes, an integer, null.
        for v in ["47 44 65 66 61 75 6c 74", "01", "f6"] {
            let b = spliced(&vector("local_input_desktop.hex"), 6, 8, v);
            assert_eq!(InputDesktop::decode(&b), Err(CtlError::Shape), "{v}");
        }
        assert_eq!(InputDesktop::decode(&hex("a0")), Err(CtlError::Shape));
    }

    #[test]
    fn lock_with_a_body_is_refused() {
        assert_eq!(Lock::decode(&body("lock")), Ok(Lock));
        assert!(Lock.encode().is_empty());
        for b in [&[0u8][..], &[0xa0], &[0; 64]] {
            assert_eq!(Lock::decode(b), Err(BodyError::Trailing));
        }
    }

    #[test]
    fn lock_result_round_trips_both_vectors() {
        for (name, len, want) in [
            (
                "local_lock_result_initiated.hex",
                23,
                LockResult::Initiated { waited_ms: 0 },
            ),
            (
                "local_lock_result_refused.hex",
                31,
                LockResult::Refused {
                    waited_ms: 5000,
                    code: 5,
                },
            ),
        ] {
            let v = vector(name);
            assert_eq!(v.len(), len, "{name}");
            assert_eq!(LockResult::decode(&v), Ok(want), "{name}");
            assert_eq!(want.encode(), v, "{name}");
        }
        assert_eq!(
            body("lock_result"),
            vector("local_lock_result_initiated.hex")
        );
        // u32::MAX in both numbers passes; one more in either is refused.
        let max = LockResult::Refused {
            waited_ms: u32::MAX,
            code: u32::MAX,
        };
        let b = max.encode();
        assert_eq!(LockResult::decode(&b), Ok(max));
        let m = encode_message(0x7F14, 0, true, &b);
        assert!(validate_message(Dir::AgentToJdvd, &m).is_ok());
        let over = "1b 00 00 00 01 00 00 00 00";
        let r = vector("local_lock_result_refused.hex");
        for (at, len) in [(22, 3), (r.len() - 1, 1)] {
            let b = spliced(&r, at, len, over);
            assert_eq!(LockResult::decode(&b), Err(CtlError::Shape), "{at}");
        }
    }

    #[test]
    fn a_code_with_initiated_true_is_refused() {
        // The refused vector with `initiated` flipped to true.
        let b = spliced(&vector("local_lock_result_refused.hex"), 11, 1, "f5");
        assert_eq!(LockResult::decode(&b), Err(CtlError::Shape));
    }

    #[test]
    fn no_code_with_initiated_false_is_refused() {
        // The initiated vector with `initiated` flipped to false.
        let b = spliced(&vector("local_lock_result_initiated.hex"), 11, 1, "f4");
        assert_eq!(LockResult::decode(&b), Err(CtlError::Shape));
    }

    #[test]
    fn an_unknown_key_is_refused() {
        let shape = Some(CtlError::Shape);
        // An extra "x" => 1 at the front of each vector.
        let x = |name, head| spliced(&vector(name), 0, 1, &format!("{head} 61 78 01"));
        let d = InputDesktop::decode(&x("local_input_desktop.hex", "a2"));
        assert_eq!(d.err(), shape);
        for (name, head) in [
            ("local_lock_result_initiated.hex", "a3"),
            ("local_lock_result_refused.hex", "a4"),
        ] {
            assert_eq!(LockResult::decode(&x(name, head)).err(), shape, "{name}");
        }
        // A key of the wrong type: `initiated` 1, `waited_ms` -1, `code` "5".
        let r = vector("local_lock_result_refused.hex");
        for (at, len, with) in [(11, 1, "01"), (22, 3, "20"), (30, 1, "61 35")] {
            let got = LockResult::decode(&spliced(&r, at, len, with));
            assert_eq!(got.err(), shape, "{with}");
        }
    }

    #[test]
    fn each_is_refused_in_the_other_direction() {
        let row = |dir, id| table(dir).iter().find(|t| t.id == id).copied();
        for (dir, id, name, cbor) in [
            (Dir::JdvdToAgent, 0x7F0C, "lock", false),
            (Dir::AgentToJdvd, 0x7F13, "input_desktop", true),
            (Dir::AgentToJdvd, 0x7F14, "lock_result", true),
        ] {
            let t = row(dir, id).unwrap();
            assert_eq!((t.name, t.channel, t.cbor, t.limit), (name, 0, cbor, 64));
            let other = match dir {
                Dir::JdvdToAgent => Dir::AgentToJdvd,
                Dir::AgentToJdvd => Dir::JdvdToAgent,
            };
            assert!(row(other, id).is_none(), "{name}");
            let m = encode_message(id, 0, cbor, &[]);
            let got = validate_message(other, &m);
            assert_eq!(got, Err(FrameError::WrongChannelOrDir), "{name}");
        }
        for dir in [Dir::JdvdToAgent, Dir::AgentToJdvd] {
            assert!(row(dir, 0x7F09).is_none());
        }
    }

    proptest! {
        #[test]
        fn body_decoders_never_panic_and_re_encode_stably(
            b in proptest::collection::vec(any::<u8>(), 0..128),
        ) {
            if let Ok(v) = Start::decode(&b) {
                prop_assert_eq!(Start::decode(&v.encode()), Ok(v));
            }
            if let Ok(v) = Ready::decode(&b) {
                prop_assert_eq!(Ready::decode(&v.encode()), Ok(v));
            }
            if let Ok(v) = Started::decode(&b) {
                prop_assert_eq!(Started::decode(&v.encode()), Ok(v));
            }
            if let Ok(v) = LayoutReport::decode(&b) {
                let e = v.encode();
                prop_assert_eq!(LayoutReport::decode(&e).map(|l| l.encode()), Ok(e));
            }
            if let Ok(v) = CaptureState::decode(&b) {
                prop_assert_eq!(CaptureState::decode(&v.encode()), Ok(v));
            }
            if let Ok(v) = InputDesktop::decode(&b) {
                prop_assert_eq!(InputDesktop::decode(&v.encode()), Ok(v));
            }
            if let Ok(v) = LockResult::decode(&b) {
                prop_assert_eq!(LockResult::decode(&v.encode()), Ok(v));
            }
            prop_assert_eq!(ClientAlive::decode(&b).is_ok(), b.is_empty());
            prop_assert_eq!(Lock::decode(&b).is_ok(), b.is_empty());
            prop_assert_eq!(Ack::decode(&b).map(|a| a.encode().to_vec()).ok(), (b.len() == 24).then_some(b));
        }
    }

    proptest! {
        #[test]
        fn validator_never_panics_and_only_accepts_table_rows(
            msg in proptest::collection::vec(any::<u8>(), 0..64),
            agent in any::<bool>(),
        ) {
            let dir = if agent { Dir::AgentToJdvd } else { Dir::JdvdToAgent };
            if let Ok(t) = validate_message(dir, &msg) {
                prop_assert!(table(dir).contains(t));
                prop_assert!(msg.len() - HEADER_LEN <= t.limit as usize);
            }
        }
    }
}
