//! File-channel limits and the `file_offer` body.

use crate::control::{Bstr, Control};
use crate::file_name::MAX_FILE_NAME_BYTES;
use serde::{Deserialize, Serialize};

/// Largest file in bytes (1 GiB): a policy cap enforced by browser, jdvd and agent, not a schema rule.
pub const MAX_FILE_BYTES: u64 = 1_073_741_824;
/// Data bytes in every chunk but the last.
pub const CHUNK: usize = 32_768;
/// Bytes a sender may have beyond the last acknowledged offset.
pub const WINDOW: u64 = 786_432;
/// The receiver acknowledges at least this often, in bytes stored.
pub const ACK_EVERY_BYTES: u64 = 262_144;
/// Live server offers per connection.
pub const MAX_OFFERS: usize = 64;
/// Seconds without a message for a transfer before `timeout`.
pub const STALL_S: u64 = 60;
/// Longest `file-cancel` `reason` in bytes.
pub const MAX_REASON: usize = 64;

// The old names, kept for their users.
pub use self::{ACK_EVERY_BYTES as ACK_EVERY, MAX_FILE_BYTES as MAX_FILE, STALL_S as STALL_SECS};
pub use crate::file_name::MAX_FILE_NAME_BYTES as MAX_NAME;

/// `file_cancel` reasons; any other reads as `cancelled`.
pub const CANCELLED: &str = "cancelled";
pub const BAD_NAME: &str = "bad_name";
pub const TOO_LARGE: &str = "too_large";
pub const EXISTS: &str = "exists";
pub const NO_SPACE: &str = "no_space";
/// The agent's free-space floor would be crossed by the upload.
pub const SPACE_FLOOR: &str = "space_floor";
pub const BUSY: &str = "busy";
pub const SEQUENCE: &str = "sequence";
pub const BAD_HASH: &str = "bad_hash";
pub const TIMEOUT: &str = "timeout";
pub const GONE: &str = "gone";
pub const IO: &str = "io";
pub const DENIED: &str = "denied";
pub const UNAVAILABLE: &str = "unavailable";
/// The session's hourly quota of transfers or offered bytes is reached.
pub const QUOTA: &str = "quota";

/// `file-offer` (0x0500, both directions). Only the CDDL's name length is a schema rule; `size` is any
/// `uint`, so an over-cap offer still decodes and its receiver can answer `too_large` naming `id`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileOffer {
    pub id: u64,
    pub name: String,
    pub size: u64,
}

impl Control for FileOffer {
    fn valid(&self) -> bool {
        (1..=MAX_FILE_NAME_BYTES).contains(&self.name.len())
    }
}

/// `file-accept` (0x0501, both directions): `offset` is the bytes the receiver has stored; absent is 0.
/// `null` is a wrong type, not absence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileAccept {
    pub id: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "some")]
    pub offset: Option<u64>,
}

fn some<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<u64>, D::Error> {
    u64::deserialize(d).map(Some)
}

impl Control for FileAccept {}

/// `file-chunk` (0x0502, both directions): `data` is at most `CHUNK` bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileChunk {
    pub id: u64,
    pub offset: u64,
    pub data: Bstr,
}

impl Control for FileChunk {
    fn valid(&self) -> bool {
        self.data.0.len() <= CHUNK
    }
}

/// `file-done` (0x0503, both directions): `sha256` is the 32-byte digest; `name` is optional, 1-255 bytes.
/// `null` for `name` is a wrong type, not absence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileDone {
    pub id: u64,
    pub sha256: Bstr,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "some_name")]
    pub name: Option<String>,
}

fn some_name<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    String::deserialize(d).map(Some)
}

impl Control for FileDone {
    fn valid(&self) -> bool {
        self.sha256.0.len() == 32
            && self
                .name
                .as_ref()
                .is_none_or(|n| (1..=MAX_FILE_NAME_BYTES).contains(&n.len()))
    }
}

/// `file-cancel` (0x0504, both directions): `reason` is 1-64 bytes; unknown reasons read as `cancelled`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileCancel {
    pub id: u64,
    pub reason: String,
}

impl Control for FileCancel {
    fn valid(&self) -> bool {
        (1..=MAX_REASON).contains(&self.reason.len())
    }
}

/// Shortest and longest `retry_s` a `quota` cancel carries, in seconds.
const RETRY_S: std::ops::RangeInclusive<u64> = 1..=3600;

/// The body of a `quota` `file-cancel`: `id`, `reason` `quota` and `retry_s`
/// clamped to 1..=3600. `FileCancel` itself never carries `retry_s`: its decode ignores a peer's.
pub fn quota_cancel(id: u64, retry_s: u64) -> Vec<u8> {
    let v = ciborium::Value::Map(vec![
        (ciborium::Value::Text("id".into()), id.into()),
        (ciborium::Value::Text("reason".into()), QUOTA.into()),
        (
            ciborium::Value::Text("retry_s".into()),
            retry_s.clamp(*RETRY_S.start(), *RETRY_S.end()).into(),
        ),
    ]);
    let mut out = Vec::new();
    ciborium::into_writer(&v, &mut out).expect("a CBOR map writes to a Vec");
    out
}

#[cfg(test)]
mod tests;
