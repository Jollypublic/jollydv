//! H.264 encoder over Cisco's OpenH264, loaded at runtime (libloading).
//!
//! The library is never linked or bundled: the caller gives the path to the
//! Cisco binary. Tests skip unless `JDV_OPENH264_LIB` points at it.

use openh264::OpenH264API;
use openh264::encoder::{BitRate, Complexity, Encoder, EncoderConfig, FrameRate, UsageType};
use openh264::formats::YUVSource;
use std::fmt;
use std::path::Path;

/// Error from the H.264 encoder.
#[derive(Debug)]
pub enum H264Error {
    /// Width/height must be even and non-zero (I420 chroma subsampling).
    BadDimensions(usize, usize),
    /// The BGRA buffer was not `width * height * 4` bytes.
    BadFrameSize { expected: usize, got: usize },
    /// OpenH264 failed to load or encode.
    Codec(String),
    /// The picture is above [`MAX_PICTURE_PIXELS`].
    PictureTooLarge { width: usize, height: usize },
}

/// The largest picture H.264 takes here, in pixels: 4096 × 2304.
pub const MAX_PICTURE_PIXELS: usize = 9_437_184;

/// Refuse a picture above [`MAX_PICTURE_PIXELS`], before OpenH264 sees the size.
pub fn check_picture(width: usize, height: usize) -> Result<(), H264Error> {
    match width.checked_mul(height) {
        Some(n) if n <= MAX_PICTURE_PIXELS => Ok(()),
        _ => Err(H264Error::PictureTooLarge { width, height }),
    }
}

/// The configured OpenH264 path if it is absolute on a local drive (`X:\...`); `None`
/// ("not present") for a relative, empty, UNC or device path. Text only, so it runs anywhere.
pub fn library_path(configured: &str) -> Option<&str> {
    let b = configured.as_bytes();
    let drive = b.len() > 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\';
    drive.then_some(configured)
}

impl fmt::Display for H264Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadDimensions(w, h) => write!(f, "bad dimensions {w}x{h}"),
            Self::BadFrameSize { expected, got } => {
                write!(f, "bad frame size: expected {expected} bytes, got {got}")
            }
            Self::Codec(e) => write!(f, "openh264: {e}"),
            Self::PictureTooLarge { width, height } => write!(
                f,
                "picture {width}x{height} is above the H.264 limit of {MAX_PICTURE_PIXELS} pixels"
            ),
        }
    }
}

impl std::error::Error for H264Error {}

/// Planar I420 frame in one contiguous Y|U|V buffer, reused across frames.
pub(crate) struct I420 {
    w: usize,
    h: usize,
    buf: Vec<u8>,
}

impl I420 {
    pub(crate) fn new(w: usize, h: usize) -> Self {
        Self {
            w,
            h,
            buf: vec![0; w * h + 2 * (w / 2) * (h / 2)],
        }
    }

    /// The whole frame as Y, then U, then V. Only vp9 and tests read it, and Windows has no vp9.
    #[cfg_attr(windows, allow(dead_code))]
    pub(crate) fn planar(&self) -> &[u8] {
        &self.buf
    }

    /// BT.601 limited-range conversion; chroma is the average of each 2x2 block.
    /// `bgra` must be `w * h * 4` bytes.
    pub(crate) fn convert(&mut self, bgra: &[u8]) {
        let (w, h) = (self.w, self.h);
        let cw = w / 2;
        let (y, uv) = self.buf.split_at_mut(w * h);
        let (u, v) = uv.split_at_mut(cw * (h / 2));
        // Luma for every row, including a trailing odd one.
        for (row, yr) in bgra.chunks_exact(w * 4).zip(y.chunks_exact_mut(w)) {
            for (px, o) in row.as_chunks::<4>().0.iter().zip(yr.iter_mut()) {
                let (b, g, r) = (px[0] as i32, px[1] as i32, px[2] as i32);
                *o = (((66 * r + 129 * g + 25 * b + 128) >> 8) + 16) as u8;
            }
        }
        if cw == 0 {
            return;
        }
        // Chroma from each pair of rows.
        let pairs = bgra.chunks_exact(w * 8);
        for ((pair, ur), vr) in pairs
            .zip(u.chunks_exact_mut(cw))
            .zip(v.chunks_exact_mut(cw))
        {
            let (r0, r1) = pair.split_at(w * 4);
            let quads = r0.as_chunks::<8>().0.iter().zip(r1.as_chunks::<8>().0);
            for (((a, b), uo), vo) in quads.zip(ur.iter_mut()).zip(vr.iter_mut()) {
                let sum = |k: usize| a[k] as i32 + a[k + 4] as i32 + b[k] as i32 + b[k + 4] as i32;
                let (bl, g, r) = (sum(0) >> 2, sum(1) >> 2, sum(2) >> 2);
                *uo = (((-38 * r - 74 * g + 112 * bl + 128) >> 8) + 128) as u8;
                *vo = (((112 * r - 94 * g - 18 * bl + 128) >> 8) + 128) as u8;
            }
        }
    }
}

impl YUVSource for I420 {
    fn dimensions(&self) -> (usize, usize) {
        (self.w, self.h)
    }
    fn strides(&self) -> (usize, usize, usize) {
        (self.w, self.w / 2, self.w / 2)
    }
    fn y(&self) -> &[u8] {
        &self.buf[..self.w * self.h]
    }
    fn u(&self) -> &[u8] {
        let s = self.w * self.h;
        &self.buf[s..s + (self.w / 2) * (self.h / 2)]
    }
    fn v(&self) -> &[u8] {
        let s = self.w * self.h + (self.w / 2) * (self.h / 2);
        &self.buf[s..]
    }
}

/// H.264 encoder: BGRA in, Annex-B out.
pub struct H264Encoder {
    width: usize,
    height: usize,
    encoder: Encoder,
    yuv: I420,
}

/// The usage profile, chosen by `bench_1080p_usage` on a desktop-like sequence
/// (a static desktop with a moving cursor) at 1080p, 4 threads, release build: camera realtime
/// encodes a frame in about 55% of screen-content's time, and screen-content's smaller frames
/// (about 750 bytes less) save well under that difference even at 10 Mbit/s.
const USAGE: UsageType = UsageType::CameraVideoRealTime;

/// Encoder threads (`multiple_thread_idc`): one per core, at most four.
fn threads() -> u16 {
    std::thread::available_parallelism().map_or(1, |n| n.get().min(4) as u16)
}

/// The thread count and slice mode the encoder asks OpenH264 for, for the start log:
/// `config` sets no `max_slice_len`, so the binding configures a single slice.
pub fn settings() -> String {
    format!("{} threads requested, single-slice mode", threads())
}

/// Low-latency settings: complexity Low, min(cores, 4) threads, the given usage, and
/// frame skipping kept on so the rate controller can still drop a frame to hold the bitrate.
fn config(fps: f32, bps: u32, usage: UsageType) -> EncoderConfig {
    EncoderConfig::new()
        .bitrate(BitRate::from_bps(bps))
        .max_frame_rate(FrameRate::from_hz(fps))
        .complexity(Complexity::Low)
        .num_threads(threads())
        .usage_type(usage)
        .skip_frames(true)
}

fn build_with(lib: &Path, cfg: EncoderConfig) -> Result<Encoder, H264Error> {
    let api = OpenH264API::from_blob_path(lib).map_err(|e| H264Error::Codec(e.to_string()))?;
    Encoder::with_api_config(api, cfg).map_err(|e| H264Error::Codec(e.to_string()))
}

fn build(lib: &Path, fps: f32, bps: u32) -> Result<Encoder, H264Error> {
    build_with(lib, config(fps, bps, USAGE))
}

impl H264Encoder {
    /// Load the Cisco library at `lib` and create an encoder.
    pub fn new(
        lib: &Path,
        width: usize,
        height: usize,
        fps: f32,
        bitrate_bps: u32,
    ) -> Result<Self, H264Error> {
        if width == 0 || height == 0 || !width.is_multiple_of(2) || !height.is_multiple_of(2) {
            return Err(H264Error::BadDimensions(width, height));
        }
        check_picture(width, height)?;
        Ok(Self {
            width,
            height,
            encoder: build(lib, fps, bitrate_bps)?,
            yuv: I420::new(width, height),
        })
    }

    /// Make the next encoded frame an IDR keyframe.
    pub fn request_keyframe(&mut self) {
        self.encoder.force_intra_frame();
    }

    /// Change the target bitrate in place: no rebuild and no forced keyframe, so
    /// the next frame is a delta frame.
    pub fn set_bitrate(&mut self, bitrate_bps: u32) -> Result<(), H264Error> {
        // A multiple of 1024 survives OpenH264's float exactly; an odd target above 2^24 came back one above
        // the maximum the binding sets equal to it, and SetOption failed.
        let bps = (bitrate_bps & !1023).max(1024);
        self.encoder
            .set_bitrate(BitRate::from_bps(bps))
            .map_err(|e| H264Error::Codec(e.to_string()))
    }

    /// Encode one tightly packed BGRA frame; returns an Annex-B bitstream
    /// (possibly empty if the rate controller skipped the frame).
    pub fn encode(&mut self, bgra: &[u8]) -> Result<Vec<u8>, H264Error> {
        let expected = self.width * self.height * 4;
        if bgra.len() != expected {
            return Err(H264Error::BadFrameSize {
                expected,
                got: bgra.len(),
            });
        }
        self.yuv.convert(bgra);
        let bits = self
            .encoder
            .encode(&self.yuv)
            .map_err(|e| H264Error::Codec(e.to_string()))?;
        Ok(bits.to_vec())
    }
}

#[cfg(test)]
mod tests;
