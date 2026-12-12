//! Control-body schemas of `spec/protocol.md` §4. Every decode first runs the strict
//! CBOR walk of [`crate::cbor`], then serde. Known keys are exact: `null` is a wrong type even for an
//! optional key (the CDDL cut), enums take only their listed strings, fixed arrays only their length.
//! Unknown keys are ignored (open maps) and dropped on re-encode.

use crate::cbor::{self, CborError};
use serde::de::{DeserializeOwned, Deserializer};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Why a control body was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecodeError {
    /// The strict CBOR profile (`bad_message`).
    Profile(CborError),
    /// Valid CBOR that does not match the schema.
    Schema,
}

/// A control body: decoded through the strict walk, encoded with definite lengths in schema order.
pub trait Control: Serialize + DeserializeOwned {
    /// Validate `bytes` against the strict profile, then the schema. Never panics.
    fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        cbor::validate(bytes).map_err(DecodeError::Profile)?;
        // Every key is a tstr (`* tstr => any`): serde alone would read a bstr key as the same-named field.
        let v: ciborium::Value = ciborium::from_reader(bytes).map_err(|_| DecodeError::Schema)?;
        match &v {
            ciborium::Value::Map(m) if m.iter().all(|(k, _)| k.is_text()) => {
                let s: Self = v.deserialized().map_err(|_| DecodeError::Schema)?;
                s.valid().then_some(s).ok_or(DecodeError::Schema)
            }
            _ => Err(DecodeError::Schema),
        }
    }

    /// Rules serde cannot express (`1..64`, `.size`, `w*h*4`), checked after the schema.
    fn valid(&self) -> bool {
        true
    }

    /// Encode as CBOR; unknown keys are not carried.
    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        ciborium::into_writer(self, &mut out).expect("writing to a Vec cannot fail");
        out
    }
}

/// `role = "owner" / "viewer"`. Read from a text string only: a derived `Deserialize` would also take
/// serde's externally tagged form (`{"owner": null}`, or a variant index), which the CDDL does not allow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase", try_from = "String")]
pub enum Role {
    /// Full control.
    Owner,
    /// Not granted in v0.1.
    Viewer,
}

/// `codec = "h264" / "vp9" / "vp8"`. Read from a text string only, like [`Role`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase", try_from = "String")]
pub enum Codec {
    /// H.264.
    H264,
    /// VP9.
    Vp9,
    /// VP8.
    Vp8,
}

impl TryFrom<String> for Role {
    type Error = &'static str;
    fn try_from(s: String) -> Result<Self, Self::Error> {
        match s.as_str() {
            "owner" => Ok(Self::Owner),
            "viewer" => Ok(Self::Viewer),
            _ => Err("unknown role"),
        }
    }
}

impl TryFrom<String> for Codec {
    type Error = &'static str;
    fn try_from(s: String) -> Result<Self, Self::Error> {
        match s.as_str() {
            "h264" => Ok(Self::H264),
            "vp9" => Ok(Self::Vp9),
            "vp8" => Ok(Self::Vp8),
            _ => Err("unknown codec"),
        }
    }
}

/// `[uint, uint]`: an array of exactly two unsigned integers.
pub(crate) fn pair<'de, D: Deserializer<'de>>(d: D) -> Result<[u64; 2], D::Error> {
    let v = Vec::<u64>::deserialize(d)?;
    <[u64; 2]>::try_from(v).map_err(|_| serde::de::Error::custom("expected 2 entries"))
}

/// `auth-ok` (0x0002, S→C).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthOk {
    /// User name.
    pub user: String,
    /// Granted role.
    pub role: Role,
    /// Relative expiry in milliseconds.
    pub expires_ms: u64,
}
impl Control for AuthOk {}

/// `hello` (0x0003, C→S).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hello {
    /// Protocol version.
    pub proto: u64,
    /// Codecs the browser can decode, in preference order.
    /// Names other than `h264`, `vp9` and `vp8` are skipped.
    #[serde(deserialize_with = "known_codecs")]
    pub codecs: Vec<Codec>,
    /// Maximum resolution, width then height.
    #[serde(deserialize_with = "pair")]
    pub max_res: [u64; 2],
    /// Transports offered.
    pub transport: Vec<String>,
    /// Extension name to version.
    pub extensions: BTreeMap<String, u64>,
    /// Audio codecs the browser can decode; absent reads as empty, empty is not written.
    /// Names other than `opus` are skipped.
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "known_audio"
    )]
    pub audio: Vec<AudioCodec>,
}
impl Control for Hello {}

/// `[* tstr]`, keeping the video codecs we know; a non-text entry or a non-array fails.
fn known_codecs<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<Codec>, D::Error> {
    let names = Vec::<String>::deserialize(d)?;
    Ok(names
        .into_iter()
        .filter_map(|n| Codec::try_from(n).ok())
        .collect())
}

/// `[* tstr]`, keeping the codecs we know; a non-text entry or a non-array fails.
fn known_audio<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<AudioCodec>, D::Error> {
    let names = Vec::<String>::deserialize(d)?;
    Ok(names
        .into_iter()
        .filter_map(|n| AudioCodec::try_from(n).ok())
        .collect())
}

/// `audio-codec = "opus"`. Read from a text string only, like [`Role`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase", try_from = "String")]
pub enum AudioCodec {
    /// Opus.
    Opus,
}

impl TryFrom<String> for AudioCodec {
    type Error = &'static str;
    fn try_from(s: String) -> Result<Self, Self::Error> {
        match s.as_str() {
            "opus" => Ok(Self::Opus),
            _ => Err("unknown audio codec"),
        }
    }
}

/// `session-kind = "virtual" / "console"`. Read from a text string only, like [`Role`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase", try_from = "String")]
pub enum SessionKind {
    /// A virtual session.
    Virtual,
    /// The console session.
    Console,
}

/// `ext-decl.priority = "high" / "bulk"`. Read from a text string only, like [`Role`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase", try_from = "String")]
pub enum Priority {
    /// Scheduled with the high-priority channels.
    High,
    /// Sent only when nothing of higher priority is pending.
    Bulk,
}

impl TryFrom<String> for SessionKind {
    type Error = &'static str;
    fn try_from(s: String) -> Result<Self, Self::Error> {
        match s.as_str() {
            "virtual" => Ok(Self::Virtual),
            "console" => Ok(Self::Console),
            _ => Err("unknown session kind"),
        }
    }
}

impl TryFrom<String> for Priority {
    type Error = &'static str;
    fn try_from(s: String) -> Result<Self, Self::Error> {
        match s.as_str() {
            "high" => Ok(Self::High),
            "bulk" => Ok(Self::Bulk),
            _ => Err("unknown priority"),
        }
    }
}

/// A present optional key (`? "k" ^ => T`): `null` is a wrong type, never absence. Absent keys take
/// the field's `default` (`None`), since serde calls this only for a key that is there.
fn some<'de, D: Deserializer<'de>, T: Deserialize<'de>>(d: D) -> Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}

fn some_pair<'de, D: Deserializer<'de>>(d: D) -> Result<Option<[u64; 2]>, D::Error> {
    pair(d).map(Some)
}

/// `16..255`.
fn some_channel<'de, D: Deserializer<'de>>(d: D) -> Result<Option<u8>, D::Error> {
    match u8::deserialize(d)? {
        c @ 16..=255 => Ok(Some(c)),
        _ => Err(serde::de::Error::custom("channel outside 16..255")),
    }
}

/// `ext-decl`: one accepted extension in `welcome`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtDecl {
    /// Extension version.
    pub version: u64,
    /// Channel, 16..255.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "some_channel")]
    pub channel: Option<u8>,
    /// First and last message type.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "some_pair")]
    pub types: Option<[u64; 2]>,
    /// Scheduler priority.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "some")]
    pub priority: Option<Priority>,
    /// Largest body.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "some")]
    pub max_body: Option<u64>,
}

/// `{ * tstr => ext-decl }`. [`Control::decode`] checks only the top-level keys, so the maps nested
/// here are checked too: serde alone would read a bstr key, or a field index, as an `ext-decl` field.
fn ext_map<'de, D: Deserializer<'de>>(d: D) -> Result<BTreeMap<String, ExtDecl>, D::Error> {
    use ciborium::Value;
    use serde::de::Error;
    let Value::Map(m) = Value::deserialize(d)? else {
        return Err(D::Error::custom("expected a map"));
    };
    let mut out = BTreeMap::new();
    for (k, v) in m {
        match (k, &v) {
            (Value::Text(k), Value::Map(e)) if e.iter().all(|(k, _)| k.is_text()) => {
                out.insert(k, v.deserialized().map_err(D::Error::custom)?);
            }
            _ => return Err(D::Error::custom("bad ext-decl")),
        }
    }
    Ok(out)
}

/// `welcome` (0x0004, S→C).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Welcome {
    /// Protocol version.
    pub proto: u64,
    /// Negotiated codec set.
    pub codecs: Vec<Codec>,
    /// The codec jdvd chose.
    pub default_codec: Codec,
    /// Accepted extensions.
    #[serde(deserialize_with = "ext_map")]
    pub extensions: BTreeMap<String, ExtDecl>,
    /// The audio codec jdvd will send; absent when none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "some")]
    pub audio: Option<AudioCodec>,
    /// `false`: the host's clipboard is off; absent reads as on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "some")]
    pub clipboard: Option<bool>,
}
impl Control for Welcome {}

/// `session-select` (0x0005, C→S).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionSelect {
    /// Requested role.
    pub role: Role,
    /// Session kind.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "some")]
    pub kind: Option<SessionKind>,
    /// Session id; absent means the user's own virtual session. Declared last so the golden
    /// vector's last byte is the id's own (see the test's `session_select`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "some")]
    pub session: Option<String>,
}
impl Control for SessionSelect {}

/// `error-code`. Read from a text string only, like [`Role`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", try_from = "String")]
pub enum ErrorCode {
    /// Bad token.
    AuthFailed,
    /// Sent before `auth`.
    NotAuthenticated,
    /// Role not allowed.
    Forbidden,
    /// Body over the limit.
    TooLarge,
    /// Broke the decoding profile or schema.
    BadMessage,
    /// Not supported in v0.1.
    Unsupported,
    /// Server fault (`internal`).
    Internal,
}

impl TryFrom<String> for ErrorCode {
    type Error = &'static str;
    fn try_from(s: String) -> Result<Self, Self::Error> {
        match s.as_str() {
            "auth_failed" => Ok(Self::AuthFailed),
            "not_authenticated" => Ok(Self::NotAuthenticated),
            "forbidden" => Ok(Self::Forbidden),
            "too_large" => Ok(Self::TooLarge),
            "bad_message" => Ok(Self::BadMessage),
            "unsupported" => Ok(Self::Unsupported),
            "internal" => Ok(Self::Internal),
            _ => Err("unknown error code"),
        }
    }
}

/// `error` (0x000E, both directions).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Error {
    /// What went wrong.
    pub code: ErrorCode,
    /// Free text for people.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "some")]
    pub detail: Option<String>,
}
impl Control for Error {}

/// `bye` (0x000F, both directions). `reason` is one of "superseded", "logout", "idle", "expired",
/// "shutdown", or any other text, so it is a plain string.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Bye {
    /// Why the connection is ending.
    pub reason: String,
}
impl Control for Bye {}

/// `clock` (0x0008, both directions): the server sends `seq` and `t1_us`, the client echoes them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Clock {
    /// Probe sequence number.
    pub seq: u64,
    /// Server send time, µs.
    pub t1_us: u64,
    /// Client receive time, µs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "some")]
    pub t2_us: Option<u64>,
    /// Client send time, µs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "some")]
    pub t3_us: Option<u64>,
}
impl Control for Clock {}

/// `bstr`: a CBOR byte string only (serde would read a `Vec<u8>` from an array of integers too).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bstr(pub Vec<u8>);

impl Serialize for Bstr {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(&self.0)
    }
}

impl<'de> Deserialize<'de> for Bstr {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        match ciborium::Value::deserialize(d)? {
            ciborium::Value::Bytes(b) => Ok(Self(b)),
            _ => Err(serde::de::Error::custom("expected a byte string")),
        }
    }
}

/// `float`: a CBOR float only, never an integer.
fn float<'de, D: Deserializer<'de>>(d: D) -> Result<f64, D::Error> {
    match ciborium::Value::deserialize(d)? {
        ciborium::Value::Float(f) => Ok(f),
        _ => Err(serde::de::Error::custom("expected a float")),
    }
}

fn some_float<'de, D: Deserializer<'de>>(d: D) -> Result<Option<f64>, D::Error> {
    float(d).map(Some)
}

/// `monitor`: one entry of `layout.monitors`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Monitor {
    pub id: u64,
    pub w: u64,
    pub h: u64,
    #[serde(deserialize_with = "float")]
    pub scale: f64,
    /// Left and top edges.
    pub x: i64,
    pub y: i64,
    pub codec: Codec,
}

/// `[* monitor]`: nested maps need their keys checked as text too, like [`ext_map`].
fn monitors<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<Monitor>, D::Error> {
    use ciborium::Value;
    use serde::de::Error;
    let Value::Array(a) = Value::deserialize(d)? else {
        return Err(D::Error::custom("expected an array"));
    };
    let monitor = |v: Value| match &v {
        Value::Map(m) if m.iter().all(|(k, _)| k.is_text()) => {
            v.deserialized().map_err(D::Error::custom)
        }
        _ => Err(D::Error::custom("bad monitor")),
    };
    a.into_iter().map(monitor).collect()
}

/// `layout` (0x0006, S→C).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Layout {
    pub session: String,
    pub kind: SessionKind,
    #[serde(deserialize_with = "monitors")]
    pub monitors: Vec<Monitor>,
}
impl Control for Layout {}

/// `resize` (0x0007, C→S).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Resize {
    pub monitor: u64,
    pub w: u64,
    pub h: u64,
}
impl Control for Resize {}

/// `stats` (0x0009, both directions): every key is optional; times in µs.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Stats {
    #[serde(skip_serializing_if = "Option::is_none", deserialize_with = "some")]
    pub rtt_us: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none", deserialize_with = "some")]
    pub offset_us: Option<i64>,
    #[serde(
        skip_serializing_if = "Option::is_none",
        deserialize_with = "some_float"
    )]
    pub fps: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none", deserialize_with = "some")]
    pub bitrate_bps: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none", deserialize_with = "some")]
    pub codec: Option<Codec>,
    #[serde(skip_serializing_if = "Option::is_none", deserialize_with = "some")]
    pub encode_us_p50: Option<u64>,
    /// Dropped frames.
    #[serde(skip_serializing_if = "Option::is_none", deserialize_with = "some")]
    pub drops: Option<u64>,
    /// Audio state.
    #[serde(skip_serializing_if = "Option::is_none", deserialize_with = "some")]
    pub audio: Option<AudioStat>,
    /// Audio packets jdvd dropped for this connection.
    #[serde(skip_serializing_if = "Option::is_none", deserialize_with = "some")]
    pub audio_drops: Option<u64>,
}
impl Control for Stats {}

/// `audio = "off" / "on" / "none" / "shed"` in `stats`. Read from a text string only, like [`Role`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase", try_from = "String")]
pub enum AudioStat {
    /// Audio is off.
    Off,
    /// Audio is flowing.
    On,
    /// The host has no audio.
    None,
    /// The agent is holding audio back.
    Shed,
}

impl TryFrom<String> for AudioStat {
    type Error = &'static str;
    fn try_from(s: String) -> Result<Self, Self::Error> {
        match s.as_str() {
            "off" => Ok(Self::Off),
            "on" => Ok(Self::On),
            "none" => Ok(Self::None),
            "shed" => Ok(Self::Shed),
            _ => Err("unknown audio state"),
        }
    }
}

/// `cursor` (0x000B, S→C): `w` and `h` in 1..64, `rgba` exactly `w * h * 4` bytes, straight alpha.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cursor {
    pub w: u64,
    pub h: u64,
    pub hot_x: u64,
    pub hot_y: u64,
    pub rgba: Bstr,
}
impl Control for Cursor {
    fn valid(&self) -> bool {
        let n = (1..=64).contains(&self.w) && (1..=64).contains(&self.h);
        n && self.rgba.0.len() as u64 == self.w * self.h * 4
    }
}

/// The kind of the input desktop (`console-state.desktop`). Read from a text string only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase", try_from = "String")]
pub enum DesktopKind {
    Default,
    Secure,
    Screensaver,
    Other,
}

impl TryFrom<String> for DesktopKind {
    type Error = &'static str;
    fn try_from(s: String) -> Result<Self, Self::Error> {
        match s.as_str() {
            "default" => Ok(Self::Default),
            "secure" => Ok(Self::Secure),
            "screensaver" => Ok(Self::Screensaver),
            "other" => Ok(Self::Other),
            _ => Err("unknown desktop"),
        }
    }
}

/// `console-state.capture`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase", try_from = "String")]
pub enum ConsoleCapture {
    Ok,
    Waiting,
}

impl TryFrom<String> for ConsoleCapture {
    type Error = &'static str;
    fn try_from(s: String) -> Result<Self, Self::Error> {
        match s.as_str() {
            "ok" => Ok(Self::Ok),
            "waiting" => Ok(Self::Waiting),
            _ => Err("unknown capture state"),
        }
    }
}

/// `console-state.sas`: the outcome of the attention sequence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", try_from = "String")]
pub enum SasOutcome {
    Confirmed,
    Sent,
    NoEffect,
    Unavailable,
    Policy,
}

impl TryFrom<String> for SasOutcome {
    type Error = &'static str;
    fn try_from(s: String) -> Result<Self, Self::Error> {
        match s.as_str() {
            "confirmed" => Ok(Self::Confirmed),
            "sent" => Ok(Self::Sent),
            "no_effect" => Ok(Self::NoEffect),
            "unavailable" => Ok(Self::Unavailable),
            "policy" => Ok(Self::Policy),
            _ => Err("unknown sas outcome"),
        }
    }
}

impl Serialize for crate::local::CaptureReason {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(self.name())
    }
}

impl<'de> Deserialize<'de> for crate::local::CaptureReason {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        Self::ALL
            .into_iter()
            .find(|r| r.name() == s)
            .ok_or_else(|| serde::de::Error::custom("unknown capture reason"))
    }
}

/// `console_state` (0x000C, S→C, a Windows host only). `desktop` is the input
/// desktop's kind, not a lock state (§4). `reason` is present with `waiting` and only then.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsoleState {
    pub desktop: DesktopKind,
    pub capture: ConsoleCapture,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "some")]
    pub reason: Option<crate::local::CaptureReason>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "some")]
    pub sas: Option<SasOutcome>,
    /// The console session's lock flag as jdvd last read it (§4); it also reads locked with
    /// nobody signed in. `desktop` is still not a lock state. Written only when true.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub locked: bool,
}
impl Control for ConsoleState {
    fn valid(&self) -> bool {
        (self.capture == ConsoleCapture::Waiting) == self.reason.is_some()
    }
}

/// `keyframe-request` (0x0101, C→S).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyframeRequest {
    pub monitor: u64,
}
impl Control for KeyframeRequest {}

/// `tile-ack` (0x0201, C→S).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TileAck {
    pub tile_seq: u64,
    pub decoded_us: u64,
}
impl Control for TileAck {}

/// `clip-offer` (0x0400, both directions): ids are odd from the client, even from the server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClipOffer {
    pub id: u64,
    pub mime: Vec<String>,
    pub size: u64,
}
impl Control for ClipOffer {}

/// `clip-request` (0x0401, both directions): one MIME type of the offer `id`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClipRequest {
    pub id: u64,
    pub mime: String,
}
impl Control for ClipRequest {}

/// `clip-data` (0x0402, both directions): `offset` is the bytes sent so far, `data` ≤ 32768 bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClipData {
    pub id: u64,
    pub offset: u64,
    pub last: bool,
    pub data: Bstr,
    /// The data is a paste (ADR-004 Amendment 1); absent means false.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "some")]
    pub paste: Option<bool>,
}
impl Control for ClipData {
    fn valid(&self) -> bool {
        self.data.0.len() <= 32768
    }
}

#[cfg(test)]
mod tests;
