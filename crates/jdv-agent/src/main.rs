//! Per-session agent: capture, encode, input, clipboard
#![forbid(unsafe_code)]

mod agent_loop;
#[cfg(target_os = "linux")]
mod audio_bridge;
mod audio_frames;
mod audio_gate;
mod bitrate_control;
mod clipboard_bridge;
mod file_bridge;
mod file_download;
mod file_upload;
mod geometry;
mod io;
mod linux;
#[cfg(any(windows, test))]
mod repeat;
mod send_window;
mod tile_router;
mod windows;

// The moved modules' old names, kept for the files under `windows/` that still use them.
use agent_loop as control;
#[cfg(windows)]
use bitrate_control as rate;
#[cfg(any(windows, test))]
use clipboard_bridge as clip_bridge;
#[cfg(any(windows, test))]
use file_upload as files;
#[cfg(any(windows, test))]
use linux::file_store as storage;
#[cfg(any(windows, test))]
use linux::{cursor, input};
#[cfg(any(windows, test))]
use windows::clipboard as win_clipboard;
#[cfg(any(windows, test))]
use windows::cursor as win_cursor;
#[cfg(windows)]
use windows::file_store as win_store;
#[cfg(any(windows, test))]
use windows::input as win_input;
#[cfg(windows)]
use windows::lock as win_lock;
#[cfg(test)]
use windows::main as win_main;
#[cfg(windows)]
use windows::selftest as win_selftest;
#[cfg(any(windows, test))]
use windows::source as win_source;

use std::collections::VecDeque;
use std::path::{Path, PathBuf};

use jdv_capture::{CapturedFrame, DamageRect};
use jdv_codec::h264::H264Encoder;
#[cfg(not(windows))]
use jdv_codec::vp9::{Vp9Encoder, Vp9Frame as Packet};
use jdv_proto::local_channel::{Ack, Backpressure, Codec, LocalKeyframeRequest};
use jdv_proto::media::{Region, VideoFrame};

use bitrate_control::BitrateController;
use io::Message;
use send_window::SendControl;

const FPS: u32 = 30;
const MAX_REGIONS: usize = 256;
/// Cisco's OpenH264 where the package's `jdv-openh264` puts it; jdvd checks its hash.
const OPENH264: &str = "/usr/lib/jdv/libopenh264.so";

/// The OpenH264 to load. A release agent always loads `OPENH264`, the file whose SHA-256 jdvd's
/// capability check pinned. Only a debug build honours `JDV_OPENH264_LIB`, for tests: jdvd's
/// fixed environment never sets it, and only the test-only no-sign-in mode (`--no-sign-in`)
/// passes it through.
fn openh264_path() -> PathBuf {
    #[cfg(debug_assertions)]
    if let Some(p) = std::env::var_os("JDV_OPENH264_LIB") {
        return p.into();
    }
    PathBuf::from(OPENH264)
}

/// One face over H.264 and VP9, whose keyframe calls differ in signature.
trait Encode {
    /// H.264 has no lag, so its empty result is a dropped frame; VP9's means it is buffering.
    fn codec(&self) -> Codec;
    fn encode(&mut self, bgra: &[u8]) -> Result<Vec<Packet>, String>;
    fn request_keyframe(&mut self) -> Result<(), String>;
    /// Retargets the encoder to `bps` (the spine's `set_bitrate`). True if it was rebuilt, so
    /// the next frame is a keyframe and its buffer is lost; false if changed in place (both
    /// codecs today).
    fn set_bitrate(&mut self, bps: u32) -> Result<bool, String>;
}

/// Does the Annex-B stream hold an IDR slice (NAL type 5)? Both start-code lengths contain 00 00 01.
fn has_idr(b: &[u8]) -> bool {
    b.windows(4)
        .any(|w| w[..3] == [0, 0, 1] && w[3] & 0x1f == 5)
}

impl Encode for H264Encoder {
    fn codec(&self) -> Codec {
        Codec::H264
    }
    fn encode(&mut self, bgra: &[u8]) -> Result<Vec<Packet>, String> {
        let data = H264Encoder::encode(self, bgra).map_err(|e| e.to_string())?;
        if data.is_empty() {
            return Ok(vec![]); // rate control skipped the frame
        }
        let key = has_idr(&data);
        Ok(vec![Packet { key, data }])
    }
    fn request_keyframe(&mut self) -> Result<(), String> {
        H264Encoder::request_keyframe(self);
        Ok(())
    }
    fn set_bitrate(&mut self, bps: u32) -> Result<bool, String> {
        H264Encoder::set_bitrate(self, bps).map_err(|e| e.to_string())?;
        Ok(false) // in place: the next frame is a delta frame
    }
}

/// One encoded frame; VP9's `Vp9Frame` elsewhere, as jdv-codec builds no VP9 for Windows.
#[cfg(windows)]
struct Packet {
    key: bool,
    data: Vec<u8>,
}

#[cfg(not(windows))]
impl Encode for Vp9Encoder {
    fn codec(&self) -> Codec {
        Codec::Vp9
    }
    fn encode(&mut self, bgra: &[u8]) -> Result<Vec<Packet>, String> {
        Vp9Encoder::encode(self, bgra).map_err(|e| e.to_string())
    }
    fn request_keyframe(&mut self) -> Result<(), String> {
        // Only flags the next frame as a keyframe; nothing buffered is lost.
        Vp9Encoder::request_keyframe(self).map_err(|e| e.to_string())
    }
    fn set_bitrate(&mut self, bps: u32) -> Result<bool, String> {
        Vp9Encoder::set_bitrate(self, bps / 1000).map_err(|e| e.to_string())?;
        Ok(false) // in place: the next frame is a delta frame
    }
}

/// A `w`×`h` encoder for `codec` at `bps`, boxed so that `start` can swap it for another codec.
fn make_encoder(
    codec: Codec,
    w: usize,
    h: usize,
    bps: u32,
    openh264: &Path,
) -> Result<Box<dyn Encode>, String> {
    match codec {
        #[cfg(not(windows))]
        Codec::Vp9 => Ok(Box::new(
            Vp9Encoder::new(w, h, FPS, bps / 1000).map_err(|e| e.to_string())?,
        )),
        Codec::H264 => {
            let enc = H264Encoder::new(openh264, w, h, FPS as f32, bps);
            Ok(Box::new(enc.map_err(|e| e.to_string())?))
        }
        other => Err(format!("cannot encode {other:?}")),
    }
}

/// The codecs that can really encode here, for `ready`: 16×16 encoders, so the probe is quick.
fn probe_codecs(openh264: &Path) -> Vec<Codec> {
    [Codec::Vp9, Codec::H264]
        .into_iter()
        .filter(|&c| make_encoder(c, 16, 16, bitrate_control::START_BPS, openh264).is_ok())
        .collect()
}

fn region(x: u16, y: u16, w: u16, h: u16) -> Region {
    Region { x, y, w, h }
}

/// `(frame_seq, encode_done_us, video_frame body, keyframe)`, ready to write.
type Sent = (u64, u64, Vec<u8>, bool);
type MakeEncoder<E> = Box<dyn FnMut(Codec, u32) -> Result<Box<E>, String>>;

/// `E` is `dyn Encode` in the agent and a fake in tests.
struct Pipeline<E: Encode + ?Sized> {
    enc: Box<E>,
    make: MakeEncoder<E>,
    ctl: SendControl,
    /// Damage seen since the last encode (kept while paused or windowed out).
    carried: Vec<Region>,
    /// Too many rectangles piled up: send one full-screen region instead.
    carried_full: bool,
    /// Capture time and regions of each input the encoder still holds, oldest first.
    pending: VecDeque<(u64, Vec<Region>)>,
    rate: BitrateController,
    /// The target the encoder was built or last set for; capture is paced for it too.
    applied: u32,
    /// frame_seq of the last frame sent this epoch, which `tile` bodies cite; `None` until one is.
    last_sent: Option<u64>,
    /// The regions of the frames sent, oldest first (a keyframe's is the full screen): the last
    /// `ctl.in_flight()` are those of the frames still in flight.
    sent_regions: VecDeque<Vec<Region>>,
    /// This second's `RATE` line; the agent counts what it writes.
    counts: bitrate_control::Counts,
    /// Where the pipeline's stderr lines go (tests collect them), and whether a failed in-place
    /// bitrate change was logged this session (it is logged once).
    log: Box<dyn FnMut(&str)>,
    bitrate_failure_logged: bool,
}

impl<E: Encode + ?Sized> Pipeline<E> {
    fn new(
        mut make: MakeEncoder<E>,
        codec: Codec,
        rate: BitrateController,
    ) -> Result<Self, String> {
        Ok(Self {
            enc: make(codec, rate.encoder_bps(rate.bitrate()))?,
            make,
            ctl: SendControl::new(),
            carried: Vec::new(),
            carried_full: false,
            pending: VecDeque::new(),
            applied: rate.bitrate(),
            rate,
            last_sent: None,
            sent_regions: VecDeque::new(),
            counts: bitrate_control::Counts::default(),
            log: Box::new(|l| eprintln!("{l}")),
            bitrate_failure_logged: false,
        })
    }

    /// A new epoch (`start`): a fresh encoder, no window or backpressure, stale inputs and damage
    /// dropped, so the first frame is a full-screen keyframe. Unchanged if the encoder fails.
    fn restart(&mut self, codec: Codec, rate: BitrateController) -> Result<(), String> {
        self.enc = (self.make)(codec, rate.encoder_bps(rate.bitrate()))?;
        self.applied = rate.bitrate();
        self.rate = rate;
        self.ctl.restart();
        self.pending.clear();
        self.carried.clear();
        self.carried_full = true;
        self.last_sent = None;
        self.sent_regions.clear();
        self.counts = bitrate_control::Counts::default();
        Ok(())
    }

    /// Mid-epoch size change: same codec at the new size; send window kept; full keyframe next.
    fn resize(&mut self) -> Result<(), String> {
        // At the applied rate, so a resize neither undoes a cut nor passes `start`'s bound.
        self.enc = (self.make)(self.enc.codec(), self.rate.encoder_bps(self.applied))?;
        self.ctl.resize();
        self.pending.clear();
        self.carried.clear();
        self.carried_full = true;
        Ok(())
    }

    /// Feeds send_window.rs from `ack`, `keyframe_request` and `backpressure`; the rest is the
    /// control loop's.
    fn on_message(&mut self, m: &Message) {
        let ok = match m.ty.name {
            "ack" => Ack::decode(&m.body)
                .map(|a| {
                    if let Some((sent_us, bytes)) = self.ctl.on_ack(a.frame_seq) {
                        self.rate.on_ack(sent_us, a.jdvd_recv_us, bytes);
                    }
                })
                .is_ok(),
            "keyframe_request" => LocalKeyframeRequest::decode(&m.body)
                .map(|_| {
                    self.counts.kreq += 1;
                    self.ctl.on_keyframe_request();
                })
                .is_ok(),
            "backpressure" => Backpressure::decode(&m.body)
                .map(|b| {
                    self.counts.drained += u64::from(b == Backpressure::Drained);
                    self.ctl.on_backpressure(b == Backpressure::Full);
                    self.rate.on_backpressure(b == Backpressure::Full);
                })
                .is_ok(),
            _ => true,
        };
        if !ok {
            eprintln!("jdv-agent: bad {} body", m.ty.name);
        }
    }

    /// send_window.rs's stall check, counting the keyframes it forces.
    fn check_stall(&mut self, now_us: u64) {
        self.counts.stall_keys += u64::from(self.ctl.check_stall(now_us));
    }

    /// A lagging encoder holds inputs until later calls push them out, so it is fed while it
    /// holds a frame that carries damage, even on a static screen.
    fn holds(&self) -> bool {
        self.pending.iter().any(|p| !p.1.is_empty())
    }

    /// Would `step` encode a frame of an unchanged screen? Yes while it may send and a keyframe
    /// is owed (a request, a stall, drained backpressure), damage is carried over (a full window,
    /// a dropped frame) or the encoder holds damage. The loop captures for these without new
    /// damage.
    fn owes_frame(&self) -> bool {
        self.ctl.can_send()
            && (self.ctl.keyframe_pending()
                || self.carried_full
                || !self.carried.is_empty()
                || self.holds())
    }

    /// May damage go as lossless tiles instead of video? Only once the client
    /// has everything sent this epoch: `refine_ready`, and every frame is acked.
    fn tiles_ready(&self) -> bool {
        self.refine_ready() && self.ctl.in_flight() == 0
    }

    /// May idle refinement write tiles? A frame went out, no keyframe or damage is owed and the
    /// encoder holds none, so no video due can paint over a tile. Frames may still be in flight:
    /// the tiles avoid their `in_flight_regions`.
    fn refine_ready(&self) -> bool {
        self.last_sent.is_some()
            && self.ctl.can_send()
            && !self.ctl.keyframe_pending()
            && self.carried.is_empty()
            && !self.carried_full
            && !self.holds()
    }

    /// The regions of the frames still in flight, whose decode clears the tiles they touch.
    fn in_flight_regions(&self) -> impl Iterator<Item = &Region> {
        let n = self.sent_regions.len() - self.ctl.in_flight().min(self.sent_regions.len());
        self.sent_regions.iter().skip(n).flatten()
    }

    /// One tick. Always drains the frame's damage; encodes only when there is something to send.
    fn step(&mut self, f: &CapturedFrame, now_us: u64) -> Result<Vec<Sent>, String> {
        self.carried
            .extend(f.damage.iter().map(|r| region(r.x, r.y, r.w, r.h)));
        if self.carried.len() > MAX_REGIONS {
            self.carried.clear();
            self.carried_full = true;
        }
        self.check_stall(now_us);
        let (target, step) = self.rate.tick(now_us);
        self.counts.step = step.or(self.counts.step);
        if self.rate.should_apply(self.applied, target) {
            // A rebuilt encoder lost its buffer and starts with a keyframe: send the full screen.
            // One changed in place (VP9 and H.264) keeps both. If the in-place change
            // fails, the encoder is rebuilt at the new bitrate; only a failed rebuild ends the
            // session.
            let bps = self.rate.encoder_bps(target);
            let rebuilt = match self.enc.set_bitrate(bps) {
                Ok(rebuilt) => rebuilt,
                Err(e) => {
                    if !std::mem::replace(&mut self.bitrate_failure_logged, true) {
                        (self.log)(&format!(
                            "encoder: in-place bitrate change failed ({e}); rebuilding"
                        ));
                    }
                    self.enc = (self.make)(self.enc.codec(), bps)?;
                    true
                }
            };
            self.applied = target;
            self.counts.rebuilds += u64::from(rebuilt);
            if rebuilt {
                self.pending.clear();
                self.carried_full = true;
            }
        }
        if !self.ctl.can_send() {
            return Ok(vec![]);
        }
        let key = self.ctl.take_keyframe();
        if !key && !self.holds() && self.carried.is_empty() && !self.carried_full {
            return Ok(vec![]);
        }
        if key {
            // A keyframe clears the client's tile overlay, so it covers the full screen.
            self.enc.request_keyframe()?;
            self.carried_full = true;
        }
        let regions = if std::mem::take(&mut self.carried_full) {
            self.carried.clear();
            vec![region(0, 0, f.width, f.height)]
        } else {
            std::mem::take(&mut self.carried)
        };
        self.pending.push_back((now_us, regions));
        let packets = self.enc.encode(&f.bgra)?;
        if packets.is_empty() && self.enc.codec() == Codec::H264 {
            // Dropped, not buffered: put its damage back and ask again for a lost keyframe.
            if let Some((_, r)) = self.pending.pop_back() {
                self.carried = r;
            }
            if key {
                self.ctl.on_keyframe_request();
            }
        }
        let mut sent = Vec::new();
        for p in packets {
            let (capture_us, regions) = self.pending.pop_front().unwrap_or((now_us, vec![]));
            let encode_done_us = io::monotonic_us();
            let frame_seq = self.ctl.on_sent(encode_done_us, p.data.len() as u64);
            let full = vec![region(0, 0, f.width, f.height)];
            self.sent_regions
                .push_back(if p.key { full } else { regions.clone() });
            while self.sent_regions.len() > self.ctl.in_flight() {
                self.sent_regions.pop_front();
            }
            let body = VideoFrame {
                frame_seq,
                capture_us,
                monitor_id: 0,
                codec: self.enc.codec(),
                keyframe: p.key,
                regions,
                payload: &p.data,
            }
            .encode()
            .map_err(|e| format!("{e:?}"))?;
            self.last_sent = Some(frame_seq);
            sent.push((frame_seq, encode_done_us, body, p.key));
        }
        // Both encoders give at most one packet per call, so one check per tick keeps the window.
        debug_assert!(self.ctl.in_flight() <= send_window::WINDOW);
        Ok(sent)
    }
}

/// The display from jdvd's argv, exactly `--session <id> --display :<n>` (spec/local-channel.md
/// §1), `<n>` being 1 to 5 digits. Anything else is refused, the no-sign-in mode's `--codec`
/// included: the codec comes from `start`.
#[cfg(any(unix, test))]
fn parse_args(args: &[String]) -> Result<&str, String> {
    let is_display = |d: &str| {
        d.strip_prefix(':')
            .is_some_and(|n| (1..=5).contains(&n.len()) && n.bytes().all(|b| b.is_ascii_digit()))
    };
    match args {
        [s, _, d, display] if s == "--session" && d == "--display" && is_display(display) => {
            Ok(display)
        }
        _ => Err(format!(
            "usage: jdv-agent --session <id> --display :<n>, got {args:?}"
        )),
    }
}

/// `f` cropped to the even size at or below its own, dropping a trailing odd column or row and
/// clipping its damage to match, since both encoders refuse odd dimensions (#336 item 3).
fn crop_even(f: CapturedFrame) -> CapturedFrame {
    let (w, h) = (f.width & !1, f.height & !1);
    if (w, h) == (f.width, f.height) {
        return f;
    }
    let (row, stride) = (usize::from(w) * 4, usize::from(f.width) * 4);
    let bgra = f
        .bgra
        .chunks_exact(stride)
        .take(h.into())
        .flat_map(|r| &r[..row])
        .copied()
        .collect();
    let damage = f
        .damage
        .iter()
        .filter(|r| r.x < w && r.y < h)
        .map(|r| DamageRect {
            w: r.w.min(w - r.x),
            h: r.h.min(h - r.y),
            ..*r
        })
        .filter(|r| r.w > 0 && r.h > 0)
        .collect();
    CapturedFrame {
        width: w,
        height: h,
        bgra,
        damage,
    }
}

#[cfg(windows)]
fn main() {
    std::process::exit(windows::main::main());
}

#[cfg(unix)]
fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let display = match parse_args(&args) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("jdv-agent: {e}");
            std::process::exit(2);
        }
    };
    // `parse_args` checked that `--session <id>` comes first.
    if let Err(e) = linux::platform::start(&args[1], display) {
        eprintln!("jdv-agent: {e}");
        std::process::exit(1);
    }
}

#[path = "main/tests.rs"]
#[cfg(test)]
mod tests;
