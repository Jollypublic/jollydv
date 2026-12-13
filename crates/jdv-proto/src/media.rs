//! Fixed binary bodies for `video_frame` and `frame_ack` (spec/protocol.md §5). Little endian.

use serde::{Deserialize, Serialize};

// The local channel's bodies and type, under their old paths for their users.
pub use crate::local_channel::message_type::BACKPRESSURE as TYPE_BACKPRESSURE;
pub use crate::local_channel::{Backpressure, LocalKeyframeRequest as KeyframeRequest};

/// Why a body was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BodyError {
    /// Body shorter than its layout needs.
    Short,
    /// Bytes left over after the layout.
    Trailing,
    /// A field holds a value outside its range.
    BadValue,
    /// Too many regions to encode (more than `u16::MAX`).
    TooMany,
}

/// A video codec: §5's codec ID in the binary bodies, and §4's `codec = "h264" / "vp9" / "vp8"` in the CBOR ones,
/// read from a text string only, like [`crate::control::Role`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase", try_from = "String")]
pub enum Codec {
    /// H.264.
    H264 = 1,
    /// VP9.
    Vp9 = 2,
    /// VP8.
    Vp8 = 3,
}

impl Codec {
    /// The codec ID (§5).
    pub fn id(self) -> u8 {
        self as u8
    }

    /// The codec's name (§4).
    pub fn name(self) -> &'static str {
        match self {
            Codec::H264 => "h264",
            Codec::Vp9 => "vp9",
            Codec::Vp8 => "vp8",
        }
    }

    /// The codec of an ID; `None` for any other value.
    pub fn from_u8(v: u8) -> Option<Codec> {
        [Codec::H264, Codec::Vp9, Codec::Vp8]
            .into_iter()
            .find(|c| c.id() == v)
    }
}

impl TryFrom<String> for Codec {
    type Error = &'static str;
    fn try_from(s: String) -> Result<Self, Self::Error> {
        [Codec::H264, Codec::Vp9, Codec::Vp8]
            .into_iter()
            .find(|c| c.name() == s)
            .ok_or("unknown codec")
    }
}

/// A damaged rectangle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Region {
    pub x: u16,
    pub y: u16,
    pub w: u16,
    pub h: u16,
}

/// A `video_frame` body; `payload` is the codec payload (`EncodedVideoChunk` data).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VideoFrame<'a> {
    pub frame_seq: u64,
    pub capture_us: u64,
    pub monitor_id: u16,
    pub codec: Codec,
    pub keyframe: bool,
    pub regions: Vec<Region>,
    pub payload: &'a [u8],
}

const VIDEO_FIXED: usize = 8 + 8 + 2 + 1 + 1 + 2;

pub(crate) struct Reader<'a>(pub(crate) &'a [u8]);

impl<'a> Reader<'a> {
    pub(crate) fn take(&mut self, n: usize) -> Result<&'a [u8], BodyError> {
        if self.0.len() < n {
            return Err(BodyError::Short);
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Ok(a)
    }
    pub(crate) fn u8(&mut self) -> Result<u8, BodyError> {
        Ok(self.take(1)?[0])
    }
    pub(crate) fn u16(&mut self) -> Result<u16, BodyError> {
        let b = self.take(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }
    pub(crate) fn u64(&mut self) -> Result<u64, BodyError> {
        let b = self.take(8)?;
        Ok(u64::from_le_bytes(b.try_into().expect("8 bytes")))
    }
    pub(crate) fn i32(&mut self) -> Result<i32, BodyError> {
        let b = self.take(4)?;
        Ok(i32::from_le_bytes(b.try_into().expect("4 bytes")))
    }
    pub(crate) fn end(&self) -> Result<(), BodyError> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(BodyError::Trailing)
        }
    }
}

impl VideoFrame<'_> {
    pub fn encode(&self) -> Result<Vec<u8>, BodyError> {
        let count = u16::try_from(self.regions.len()).map_err(|_| BodyError::TooMany)?;
        let mut b = Vec::with_capacity(VIDEO_FIXED + self.regions.len() * 8 + self.payload.len());
        b.extend_from_slice(&self.frame_seq.to_le_bytes());
        b.extend_from_slice(&self.capture_us.to_le_bytes());
        b.extend_from_slice(&self.monitor_id.to_le_bytes());
        b.push(self.codec.id());
        b.push(u8::from(self.keyframe));
        b.extend_from_slice(&count.to_le_bytes());
        for r in &self.regions {
            for v in [r.x, r.y, r.w, r.h] {
                b.extend_from_slice(&v.to_le_bytes());
            }
        }
        b.extend_from_slice(self.payload);
        Ok(b)
    }
}

impl<'a> VideoFrame<'a> {
    pub fn decode(body: &'a [u8]) -> Result<VideoFrame<'a>, BodyError> {
        let mut r = Reader(body);
        let frame_seq = r.u64()?;
        let capture_us = r.u64()?;
        let monitor_id = r.u16()?;
        let codec = Codec::from_u8(r.u8()?).ok_or(BodyError::BadValue)?;
        let keyframe = match r.u8()? {
            0 => false,
            1 => true,
            _ => return Err(BodyError::BadValue),
        };
        let count = usize::from(r.u16()?);
        // Check the size before allocating, so a hostile count cannot force a big Vec.
        if r.0.len() < count * 8 {
            return Err(BodyError::Short);
        }
        let mut regions = Vec::with_capacity(count);
        for _ in 0..count {
            regions.push(Region {
                x: r.u16()?,
                y: r.u16()?,
                w: r.u16()?,
                h: r.u16()?,
            });
        }
        Ok(VideoFrame {
            frame_seq,
            capture_us,
            monitor_id,
            codec,
            keyframe,
            regions,
            payload: r.0,
        })
    }
}

/// A `frame_ack` body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameAck {
    pub frame_seq: u64,
    pub decoded_us: u64,
}

impl FrameAck {
    pub const LEN: usize = 16;

    pub fn encode(&self) -> [u8; Self::LEN] {
        let mut b = [0u8; Self::LEN];
        b[..8].copy_from_slice(&self.frame_seq.to_le_bytes());
        b[8..].copy_from_slice(&self.decoded_us.to_le_bytes());
        b
    }

    pub fn decode(body: &[u8]) -> Result<FrameAck, BodyError> {
        let mut r = Reader(body);
        let a = FrameAck {
            frame_seq: r.u64()?,
            decoded_us: r.u64()?,
        };
        r.end()?;
        Ok(a)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_codec_gives_what_each_old_conversion_gave() {
        // Each codec, its ID (§5) and its name (§4), as the conversions that the one type replaces gave them.
        for (c, id, name) in [
            (Codec::H264, 1, "h264"),
            (Codec::Vp9, 2, "vp9"),
            (Codec::Vp8, 3, "vp8"),
        ] {
            assert_eq!((c.id(), c.name()), (id, name));
            assert_eq!(Codec::from_u8(id), Some(c));
            assert_eq!(Codec::try_from(name.to_string()), Ok(c));
            let (mut cbor, mut text) = (Vec::new(), Vec::new());
            ciborium::into_writer(&c, &mut cbor).unwrap();
            ciborium::into_writer(name, &mut text).unwrap();
            assert_eq!(cbor, text);
        }
        assert_eq!(Codec::from_u8(0), None);
        assert_eq!(Codec::from_u8(4), None);
        assert!(Codec::try_from("H264".to_string()).is_err());
    }

    fn vector(s: &str) -> Vec<u8> {
        s.split_whitespace()
            .map(|h| u8::from_str_radix(h, 16).unwrap())
            .collect()
    }

    #[test]
    fn video_frame_golden() {
        let bytes = vector(include_str!("../tests/vectors/body_video_frame.hex"));
        let f = VideoFrame {
            frame_seq: 258,
            capture_us: 1_000_000,
            monitor_id: 1,
            codec: Codec::H264,
            keyframe: true,
            regions: vec![Region {
                x: 0x10,
                y: 0x20,
                w: 0x300,
                h: 0x200,
            }],
            payload: &[0xDE, 0xAD, 0xBE, 0xEF],
        };
        assert_eq!(VideoFrame::decode(&bytes).unwrap(), f);
        assert_eq!(f.encode().unwrap(), bytes);
    }

    #[test]
    fn video_frame_rejects() {
        let good = vector(include_str!("../tests/vectors/body_video_frame.hex"));
        for n in 0..VIDEO_FIXED + 8 {
            assert_eq!(VideoFrame::decode(&good[..n]), Err(BodyError::Short));
        }
        let mut b = good.clone();
        b[18] = 9; // codec
        assert_eq!(VideoFrame::decode(&b), Err(BodyError::BadValue));
        let mut b = good.clone();
        b[19] = 2; // keyframe
        assert_eq!(VideoFrame::decode(&b), Err(BodyError::BadValue));
        let mut b = good;
        b[20] = 0xFF;
        b[21] = 0xFF; // region_count far beyond the body
        assert_eq!(VideoFrame::decode(&b), Err(BodyError::Short));
    }

    #[test]
    fn video_frame_no_regions_empty_payload() {
        let f = VideoFrame {
            frame_seq: 0,
            capture_us: 0,
            monitor_id: 0,
            codec: Codec::Vp8,
            keyframe: false,
            regions: vec![],
            payload: &[],
        };
        let b = f.encode().unwrap();
        assert_eq!(b.len(), VIDEO_FIXED);
        assert_eq!(VideoFrame::decode(&b).unwrap(), f);
    }

    #[test]
    fn frame_ack_golden() {
        let bytes = vector(include_str!("../tests/vectors/body_frame_ack.hex"));
        let a = FrameAck {
            frame_seq: 258,
            decoded_us: 1_000_500,
        };
        assert_eq!(FrameAck::decode(&bytes).unwrap(), a);
        assert_eq!(a.encode().to_vec(), bytes);
        assert_eq!(FrameAck::decode(&bytes[..15]), Err(BodyError::Short));
        let mut long = bytes;
        long.push(0);
        assert_eq!(FrameAck::decode(&long), Err(BodyError::Trailing));
    }

    #[test]
    fn keyframe_request_golden() {
        let bytes = vector(include_str!("../tests/vectors/body_keyframe_request.hex"));
        let k = KeyframeRequest { monitor_id: 2 };
        assert_eq!(KeyframeRequest::decode(&bytes).unwrap(), k);
        assert_eq!(k.encode().to_vec(), bytes);
        assert_eq!(KeyframeRequest::decode(&[2]), Err(BodyError::Short));
        assert_eq!(
            KeyframeRequest::decode(&[2, 0, 0]),
            Err(BodyError::Trailing)
        );
    }

    #[test]
    fn backpressure_golden() {
        let bytes = vector(include_str!("../tests/vectors/body_backpressure.hex"));
        assert_eq!(Backpressure::decode(&bytes).unwrap(), Backpressure::Full);
        assert_eq!(Backpressure::Full.encode().to_vec(), bytes);
        assert_eq!(Backpressure::decode(&[0]).unwrap(), Backpressure::Drained);
        assert_eq!(Backpressure::decode(&[2]), Err(BodyError::BadValue));
        assert_eq!(Backpressure::decode(&[]), Err(BodyError::Short));
        assert_eq!(Backpressure::decode(&[1, 1]), Err(BodyError::Trailing));
    }
}
