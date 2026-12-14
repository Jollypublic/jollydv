//! The fixed binary body of `audio`, little endian, and the
//! `audio_request` control message.

use crate::control::Control;
use serde::{Deserialize, Serialize};

/// Bytes before the payload: `audio_seq` u64, `capture_us` u64, `codec` u8, `flags` u8.
pub const AUDIO_HEADER: usize = 18;
/// Largest payload: RFC 6716's largest Opus packet.
pub const MAX_PACKET: usize = 1275;
/// Audio codec 1: one 20 ms Opus packet, 48 kHz, 2 channels.
pub const CODEC_OPUS: u8 = 1;
/// `flags` bit 0: the first packet after capture started or resumed.
pub const FLAG_FIRST: u8 = 1;

/// Why an `audio` body was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AudioError {
    /// Shorter than the 18 header bytes.
    Short,
    /// No payload bytes.
    Empty,
    /// Payload over [`MAX_PACKET`].
    TooLong,
    /// A codec other than [`CODEC_OPUS`].
    Codec,
}

/// An `audio` body; `payload` is one Opus packet (`EncodedAudioChunk` data).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Audio<'a> {
    pub audio_seq: u64,
    pub capture_us: u64,
    pub codec: u8,
    pub first: bool,
    pub payload: &'a [u8],
}

impl<'a> Audio<'a> {
    /// Writes the body; the reserved flag bits are 0.
    pub fn encode(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(AUDIO_HEADER + self.payload.len());
        b.extend_from_slice(&self.audio_seq.to_le_bytes());
        b.extend_from_slice(&self.capture_us.to_le_bytes());
        b.push(self.codec);
        b.push(if self.first { FLAG_FIRST } else { 0 });
        b.extend_from_slice(self.payload);
        b
    }

    /// Parses a body; the reserved flag bits are ignored.
    pub fn decode(b: &'a [u8]) -> Result<Audio<'a>, AudioError> {
        if b.len() < AUDIO_HEADER {
            return Err(AudioError::Short);
        }
        let payload = &b[AUDIO_HEADER..];
        if payload.is_empty() {
            return Err(AudioError::Empty);
        }
        if payload.len() > MAX_PACKET {
            return Err(AudioError::TooLong);
        }
        if b[16] != CODEC_OPUS {
            return Err(AudioError::Codec);
        }
        Ok(Audio {
            audio_seq: u64::from_le_bytes(b[0..8].try_into().unwrap()),
            capture_us: u64::from_le_bytes(b[8..16].try_into().unwrap()),
            codec: b[16],
            first: b[17] & FLAG_FIRST != 0,
            payload,
        })
    }
}

/// `audio-request` (0x0601, client to server): the page wants desktop sound on or off. `on` is a
/// bool and required; `null` or any other type fails; unknown keys are ignored.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AudioRequest {
    pub on: bool,
}

impl Control for AudioRequest {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::control::DecodeError;
    use base64::{Engine, engine::general_purpose::STANDARD as B64};
    use ciborium::Value;
    use proptest::prelude::*;

    fn vector(s: &str) -> Vec<u8> {
        s.split_whitespace()
            .map(|h| u8::from_str_radix(h, 16).unwrap())
            .collect()
    }

    fn body(codec: u8, flags: u8, n: usize) -> Vec<u8> {
        let mut b = vec![0u8; 16];
        b.push(codec);
        b.push(flags);
        b.extend(std::iter::repeat_n(7u8, n));
        b
    }

    #[test]
    fn golden_vector_round_trips() {
        let bytes = vector(include_str!("../tests/vectors/body_audio.hex"));
        let a = Audio::decode(&bytes).unwrap();
        assert_eq!(
            a,
            Audio {
                audio_seq: 3,
                capture_us: 1_000_000,
                codec: CODEC_OPUS,
                first: true,
                payload: &[0xDE, 0xAD, 0xBE, 0xEF],
            }
        );
        assert_eq!(a.encode(), bytes);
    }

    #[test]
    fn golden_header_matches() {
        use crate::header::Header;
        let h = vector(include_str!("../tests/vectors/header_audio.hex"));
        let body = vector(include_str!("../tests/vectors/body_audio.hex"));
        let want = Header {
            channel: 7,
            message_type: 0x0600,
            flags: 0,
            length: body.len() as u32,
        };
        assert_eq!(Header::decode(&h).unwrap(), want);
        assert_eq!(want.encode().to_vec(), h);
    }

    #[test]
    fn refusals() {
        assert_eq!(Audio::decode(&body(1, 0, 1)[..17]), Err(AudioError::Short));
        assert_eq!(Audio::decode(&body(1, 0, 0)), Err(AudioError::Empty));
        assert_eq!(Audio::decode(&body(1, 0, 1275)).map(|_| ()), Ok(()));
        assert_eq!(Audio::decode(&body(1, 0, 1276)), Err(AudioError::TooLong));
        assert_eq!(Audio::decode(&body(0, 0, 1)), Err(AudioError::Codec));
        assert_eq!(Audio::decode(&body(2, 0, 1)), Err(AudioError::Codec));
    }

    #[test]
    fn reserved_flag_bits_are_ignored_and_cleared() {
        for flags in [0x02, 0x7E, 0xFE, 0xFF] {
            let b = body(1, flags, 3);
            let a = Audio::decode(&b).unwrap();
            assert_eq!(a.first, flags & 1 != 0);
            assert_eq!(a.encode()[17], flags & 1);
        }
    }

    /// `{"on": v}`, plus `extra` entries.
    fn request_map(v: Value, extra: Vec<(Value, Value)>) -> Vec<u8> {
        let mut m = vec![(Value::Text("on".into()), v)];
        m.extend(extra);
        let mut out = Vec::new();
        ciborium::into_writer(&Value::Map(m), &mut out).unwrap();
        out
    }

    /// Its CBOR is all printable, so the vector is a `.hex` file as spec/local-channel.md §1.2 has
    /// for such bodies: pre-commit's `end-of-file-fixer` would append a newline to a `.cbor` one.
    #[test]
    fn request_vector_round_trips() {
        let bytes = vector(include_str!("../tests/vectors/control_audio_request.hex"));
        let side: serde_json::Value =
            serde_json::from_str(include_str!("../tests/vectors/control_audio_request.json"))
                .unwrap();
        assert_eq!(
            B64.decode(side["cbor_b64"].as_str().unwrap()).unwrap(),
            bytes
        );
        let got = AudioRequest::decode(&bytes).unwrap();
        assert_eq!(got, AudioRequest { on: true });
        assert_eq!(serde_json::to_value(&got).unwrap(), side["value"]);
        assert_eq!(got.encode(), bytes);
        let off = AudioRequest { on: false };
        assert_eq!(AudioRequest::decode(&off.encode()), Ok(off));
    }

    #[test]
    fn request_wrong_types_fail() {
        let bad = [
            Value::Integer(1.into()),
            Value::Integer(0.into()),
            Value::Null,
            Value::Float(1.0),
            Value::Text("true".into()),
            Value::Bytes(vec![1]),
            Value::Array(vec![]),
            Value::Map(vec![]),
        ];
        for b in bad {
            let r = AudioRequest::decode(&request_map(b.clone(), vec![]));
            assert_eq!(r, Err(DecodeError::Schema), "{b:?}");
        }
    }

    #[test]
    fn request_missing_on_fails() {
        let mut empty = Vec::new();
        ciborium::into_writer(&Value::Map(vec![]), &mut empty).unwrap();
        assert_eq!(AudioRequest::decode(&empty), Err(DecodeError::Schema));
        let other = vec![(Value::Text("off".into()), Value::Bool(true))];
        let mut b = Vec::new();
        ciborium::into_writer(&Value::Map(other), &mut b).unwrap();
        assert_eq!(AudioRequest::decode(&b), Err(DecodeError::Schema));
    }

    #[test]
    fn request_unknown_key_is_ignored() {
        let extra = vec![(
            Value::Text("future".into()),
            Value::Array(vec![Value::Null, Value::Integer(7.into())]),
        )];
        let b = request_map(Value::Bool(false), extra);
        let got = AudioRequest::decode(&b).unwrap();
        assert_eq!(got, AudioRequest { on: false });
        assert_eq!(got.encode(), request_map(Value::Bool(false), vec![]));
    }

    proptest! {
        #[test]
        fn arbitrary_bytes_never_panic(data in proptest::collection::vec(any::<u8>(), 0..1400)) {
            if let Ok(a) = Audio::decode(&data) {
                let once = a.encode();
                prop_assert_eq!(Audio::decode(&once), Ok(a));
            }
        }

        #[test]
        fn arbitrary_bytes_never_panic_request(data in proptest::collection::vec(any::<u8>(), 0..512)) {
            if let Ok(r) = AudioRequest::decode(&data) {
                prop_assert_eq!(AudioRequest::decode(&r.encode()), Ok(r));
            }
        }
    }
}
