//! The agent's side of the local channel (spec/local-channel.md §1, §3): starts paused, sends
//! `ready` then `layout_report`, then serves `start`, `pause` and `shutdown` over a
//! `CaptureSource`, so the loop is tested without X. Encoder swaps and the window are
//! `Pipeline::restart` and `SendControl`'s; damage tracking is the capturer's `pause`/`resume`.
//! Startup wiring (fd move, codec probe, encoder sizes) is main.rs's.

use std::collections::VecDeque;
use std::io::Write;
use std::sync::atomic::Ordering;
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, TrySendError};
use std::time::Duration;

use jdv_capture::{Frame, Rect as CaptureRect};
use jdv_proto::control::{ClipData, Control, Resize};
use jdv_proto::input::Key;
use jdv_proto::local::{
    CaptureState, Codec, InputDesktop, LayoutReport, Lock, LockResult, Monitor, Ready, Start,
    Started,
};
use jdv_proto::tiles::{ENCODING_ZSTD_BGRA, Tile};

#[cfg(target_os = "linux")]
use crate::audio_bridge;
#[cfg(target_os = "linux")]
use crate::audio_gate::{self, Gate};
use crate::bitrate_control::{self, BitrateController};
use crate::clipboard_bridge::Link;
use crate::file_bridge::{self, Cmd, Limiter};
use crate::io::{self, Message};
use crate::linux::cursor::CursorSource;
use crate::linux::input::{self, Injector};
use crate::linux::resize::Resizer;
use crate::tile_router::{FrameRef, Route, Router, TileOut};
use crate::{Encode, FPS, MakeEncoder, Pipeline};

const PROTO: u64 = 1;
const TYPE_CURSOR: u16 = 0x000B;
const TYPE_TILE: u16 = 0x0200;
const TYPE_READY: u16 = 0x7F07;
const TYPE_STARTED: u16 = 0x7F08;
const TYPE_LAYOUT_REPORT: u16 = 0x7F10;
const TYPE_CAPTURE_STATE: u16 = 0x7F11;
const TYPE_INPUT_DESKTOP: u16 = 0x7F13;
const TYPE_LOCK_RESULT: u16 = 0x7F14;
/// Clipboard messages to jdvd in any second, counted when written (spec/local-channel.md §3).
const CLIP_PER_SEC: usize = 50;
/// How long after injected input the next capture waits at least, so it shows the input.
const INPUT_SETTLE_US: u64 = 4_000;
/// Once a capture may follow, how often the loop looks for damage between messages.
const DAMAGE_SLICE_US: u64 = 2_000;
/// Idle tiles refined at most per period, so a keyframe's screen is spread out.
const REFINE_PER_TICK: usize = 64;
/// Idle tile payload bytes refined per period, over by at most one tile: a quarter of jdvd's
/// 1 MiB tile queue, so incompressible tiles are not dropped and re-sent every 500 ms.
const REFINE_BYTES_PER_TICK: usize = 256 * 1024;
/// The refinement credit saved up is at most this many ms of the target, so on a slow link a
/// burst of tiles delays the video and input behind it by about that much at most.
const REFINE_BURST_MS: u64 = 500;
/// Input held at most while a paste is pending (spec/local-channel.md §3.1).
const HOLD_MAX: usize = 256;
/// How long a paste waits for the bridge's outcome (§3.1).
const PASTE_US: u64 = 2_000_000;
/// The loop's longest wait while a paste is pending, so its outcome is acted on promptly.
const PASTE_POLL_US: u64 = 5_000;
/// The modifiers §3.1's keystroke looks at: the two Controls, then those it lifts, in order.
const MODS: [&str; 8] = [
    "ControlLeft",
    "ControlRight",
    "ShiftLeft",
    "ShiftRight",
    "AltLeft",
    "AltRight",
    "MetaLeft",
    "MetaRight",
];

/// A `clip_data` marked `paste` handed to the bridge, waiting for its outcome (§3.1).
struct Paste {
    id: u64,
    due_us: u64,
    /// Input that arrived since, in order.
    held: Vec<Message>,
}

/// The id of a last `clip_data` marked `paste`.
fn marked_paste(m: &Message) -> Option<u64> {
    if m.ty.name != "clip_data" {
        return None;
    }
    let d = ClipData::decode(&m.body).ok()?;
    (d.last && d.paste == Some(true)).then_some(d.id)
}

/// The agent's HOP line: `HOP agent <frame_seq> <encode_done_us> <capture_us>`,
/// `capture_us` read from the frame body. The first three fields are the spine's join key.
fn hop_line(frame_seq: u64, encode_done_us: u64, body: &[u8]) -> String {
    let capture_us = jdv_proto::media::VideoFrame::decode(body).map_or(0, |f| f.capture_us);
    format!("HOP agent {frame_seq} {encode_done_us} {capture_us}")
}

/// The loop's clock and its wait on jdvd's messages: CLOCK_MONOTONIC in the agent, a fake in tests.
pub trait Clock {
    fn now_us(&mut self) -> u64;
    /// The next message, waiting until `due_us` at most. A queued message is returned even when
    /// `due_us` has passed.
    fn recv_until(
        &mut self,
        rx: &Receiver<Message>,
        due_us: u64,
    ) -> Result<Message, RecvTimeoutError>;
    /// Waits until `due_us`; at once if it has passed.
    fn sleep_until(&mut self, due_us: u64);
}

pub struct Monotonic;

impl Clock for Monotonic {
    fn now_us(&mut self) -> u64 {
        io::monotonic_us()
    }
    fn recv_until(
        &mut self,
        rx: &Receiver<Message>,
        due_us: u64,
    ) -> Result<Message, RecvTimeoutError> {
        // A zero timeout still takes a queued message.
        rx.recv_timeout(Duration::from_micros(due_us.saturating_sub(self.now_us())))
    }
    fn sleep_until(&mut self, due_us: u64) {
        std::thread::sleep(Duration::from_micros(due_us.saturating_sub(self.now_us())));
    }
}

/// Screen capture behind the loop: the X11 capturer in the agent, a script in tests.
pub trait CaptureSource {
    fn capture(&mut self) -> Result<Frame, String>;
    /// Stop damage tracking while no client is attached.
    fn pause(&mut self) -> Result<(), String>;
    /// Start it again; the next capture is a full frame.
    fn resume(&mut self) -> Result<(), String>;
    /// Drop the capturer and make a new one, after the screen size changed; the caller re-pauses.
    fn recreate(&mut self) -> Result<(), String>;
    /// True once damage is pending for the next capture, false after `timeout` (or at once while
    /// paused). A zero timeout never blocks.
    fn wait_damage(&mut self, timeout: Duration) -> Result<bool, String>;
    /// The oldest `capture_state` not yet sent. The X11 capturer has none.
    fn state_change(&mut self) -> Result<Option<CaptureState>, String> {
        Ok(None)
    }
}

// The trait's old name, for the files under `windows/` that still use it.
pub use CaptureSource as Source;

/// The input desktop's name owed to jdvd on a Windows host: the followers'
/// `windows::source::Desktops`.
pub trait InputDesktops {
    /// A new epoch: the first name read after it is owed, whatever it is.
    fn restart(&self);
    /// The name owed at `now_us`, at most 30 a second.
    fn take(&self, now_us: u64) -> Option<String>;
}

pub struct Agent<S: CaptureSource, W: Write, E: Encode + ?Sized> {
    src: S,
    out: W,
    codecs: Vec<Codec>,
    /// Held until the first `start` builds the pipeline; frame_seq then counts across epochs.
    make: Option<MakeEncoder<E>>,
    p: Option<Pipeline<E>>,
    running: bool,
    done: bool,
    /// Size last reported in a `layout_report`.
    reported: (u16, u16),
    /// When the last report since `begin` went out; the next waits `REPORT_GAP_US` after it.
    reported_us: Option<u64>,
    /// The damage of captures held back at an unreported size inside that gap; `Some` until
    /// a capture is sent.
    held: Option<Vec<CaptureRect>>,
    /// Input injection; `None` drops input.
    input: Option<Box<dyn Injector>>,
    /// Cursor watcher; `None` sends no cursor.
    cursor: Option<Box<dyn CursorSource>>,
    /// The clipboard bridge: jdvd's clipboard messages to it, and its messages for jdvd.
    /// Its paste reports are the third (ADR-004 Amendment 1).
    clip: Option<Link>,
    /// The file bridge: jdvd's file messages to it, and its tagged messages
    /// for jdvd, written through `limiter`.
    files: Option<file_bridge::Link>,
    /// The latest `start`, `pause` or `shutdown` the bridge had no room for, sent first.
    ctl: Option<Cmd>,
    limiter: Limiter,
    /// The epoch of the last `start`; the bridge's messages tagged with another are dropped.
    epoch: u64,
    /// The paste waiting for its outcome, if any.
    paste: Option<Paste>,
    /// Which of `MODS` the injected input holds down (bit i for `MODS[i]`).
    mods: u8,
    /// Write times of the clipboard messages sent in the last second.
    clip_sent: VecDeque<u64>,
    /// RandR; `None` refuses `resize`.
    resizer: Option<Box<dyn Resizer>>,
    clock: Box<dyn Clock>,
    /// When the last frame was captured for sending: by `start`, `resize` or `tick`.
    captured_us: u64,
    /// Tiles or video per frame; one per session, so `tile_seq` keeps rising across epochs.
    router: Router,
    /// The last frame sent, kept for idle refinement, so it needs no capture.
    last: Option<Frame>,
    /// Tile bytes idle refinement may still write: grows by the per-period
    /// video budget each period, up to `REFINE_BYTES_PER_TICK`, and goes negative by at most
    /// one tile.
    refine_credit: i64,
    /// Audio; `None` lists no audio in `ready`.
    #[cfg(target_os = "linux")]
    audio: Option<Audio>,
    /// The lock thread on a Windows host; `None` makes no lock.
    lock: Option<LockLink>,
    /// The input desktop's reports on a Windows host; `None` sends none.
    desktops: Option<Box<dyn InputDesktops>>,
    /// Asked immediately before a paste's Ctrl+V on a Windows host, false pressing nothing
    /// (the clipboard's gate); `None` presses.
    press_gate: Option<Box<dyn FnMut() -> bool>>,
}

/// The lock thread's link (windows/lock.rs): one `()` per jdvd `lock`, and their `lock_result`s in order.
pub type LockLink = (Sender<()>, Receiver<LockResult>);

/// Makes the audio thread: `audio_bridge::spawn` in the agent, a fake in tests.
#[cfg(target_os = "linux")]
pub type SpawnAudio = Box<dyn FnMut() -> audio_bridge::Link>;

/// The gate and, from the session's first `audio_on` 1, the audio thread.
#[cfg(target_os = "linux")]
struct Audio {
    gate: Gate,
    spawn: SpawnAudio,
    link: Option<audio_bridge::Link>,
    /// Commands the thread's queue refused, sent again first at the next wake.
    owed: VecDeque<audio_bridge::Cmd>,
    /// `sending()` as last told to the thread.
    told: bool,
    /// When the latest `start`, `pause` or `audio_on` was handled: a packet queued before it is
    /// dropped. `queued_us` is on the loop's clock.
    cut_us: u64,
}

#[cfg(target_os = "linux")]
impl Audio {
    /// A rate controller tick: its step (a `Full` or `Rise` is a cut), target, floor and ceiling.
    fn rate(&mut self, now_us: u64, r: &BitrateController) {
        let step = r.stepped().map(|s| match s {
            bitrate_control::Step::Up => audio_gate::Step::Up,
            bitrate_control::Step::Full | bitrate_control::Step::Rise => audio_gate::Step::Cut,
        });
        let (floor, max) = r.bounds();
        self.gate.rate(now_us, step, r.bitrate(), floor, max);
    }

    /// Queues `c` once; a newer `Sending` replaces an older one still owed.
    fn tell(&mut self, c: audio_bridge::Cmd) {
        use audio_bridge::Cmd::Sending;
        if !self.owed.contains(&c) {
            self.owed
                .retain(|o| !matches!((o, c), (Sending(_), Sending(_))));
            self.owed.push_back(c);
        }
    }

    /// `try_send`s what is owed, in order, until one is refused; never waits. At most
    /// four are owed, so a thread that has gone costs nothing.
    fn flush(&mut self) {
        let Some(l) = &self.link else { return };
        while let Some(&c) = self.owed.front() {
            if l.cmd.try_send(c).is_err() {
                return;
            }
            self.owed.pop_front();
        }
    }
}

/// The longest the agent waits at exit for the audio thread to unload its sink.
#[cfg(target_os = "linux")]
const AUDIO_JOIN_US: u64 = 500_000;
/// How often that wait looks whether the thread has ended.
#[cfg(target_os = "linux")]
const AUDIO_JOIN_POLL_US: u64 = 2_000;

/// The shortest gap between two `layout_report`s: at most 10 a second (spec/local-channel.md §3).
const REPORT_GAP_US: u64 = 100_000;

/// The sizes `resize` may ask for, after rounding down to even (spec/local-channel.md §3, §4).
const SIZE_LIMITS: std::ops::RangeInclusive<u64> = 64..=8191;

fn send<W: Write>(out: &mut W, id: u16, body: &[u8]) -> Result<(), String> {
    io::write_local(out, id, body).map_err(|e| e.to_string())
}

/// A tile's rectangle; it lies inside a frame whose sides are u16.
fn capture_rect(t: &TileOut) -> CaptureRect {
    let r = t.rect;
    CaptureRect {
        x: r.x as u16,
        y: r.y as u16,
        w: r.w as u16,
        h: r.h as u16,
    }
}

/// A video frame's region as a tile rectangle.
fn tile_rect(r: &jdv_proto::media::Region) -> jdv_codec::tiles::Rect {
    let u = u32::from;
    jdv_codec::tiles::Rect {
        x: u(r.x),
        y: u(r.y),
        w: u(r.w),
        h: u(r.h),
    }
}

/// One `tile` on monitor 0, citing the last frame sent (spec/local-channel.md §3); its body's
/// length.
fn write_tile<W: Write>(out: &mut W, frame_seq: u64, t: &TileOut) -> Result<u64, String> {
    let r = capture_rect(t);
    let body = Tile {
        tile_seq: t.tile_seq,
        frame_seq,
        monitor_id: 0,
        x: r.x,
        y: r.y,
        w: r.w,
        h: r.h,
        encoding: ENCODING_ZSTD_BGRA,
        payload: &t.payload,
    }
    .encode()
    .map_err(|e| format!("tile: {e:?}"))?;
    send(out, TYPE_TILE, &body)?;
    Ok(body.len() as u64)
}

impl<S: CaptureSource, W: Write, E: Encode + ?Sized> Agent<S, W, E> {
    pub fn new(src: S, out: W, make: MakeEncoder<E>, codecs: Vec<Codec>) -> Self {
        Self {
            src,
            out,
            codecs,
            make: Some(make),
            p: None,
            running: false,
            done: false,
            reported: (0, 0),
            reported_us: None,
            held: None,
            input: None,
            cursor: None,
            clip: None,
            files: None,
            ctl: None,
            limiter: Limiter::default(),
            epoch: 0,
            paste: None,
            mods: 0,
            clip_sent: VecDeque::new(),
            resizer: None,
            clock: Box::new(Monotonic),
            captured_us: 0,
            router: Router::new(),
            last: None,
            refine_credit: 0,
            #[cfg(target_os = "linux")]
            audio: None,
            lock: None,
            desktops: None,
            press_gate: None,
        }
    }

    /// Audio on: `ready` lists `opus`; `spawn` runs at the first `audio_on` 1.
    #[cfg(target_os = "linux")]
    pub fn set_audio(&mut self, spawn: SpawnAudio) {
        self.audio = Some(Audio {
            gate: Gate::new(),
            spawn,
            link: None,
            owed: VecDeque::new(),
            told: false,
            cut_us: 0,
        });
    }

    /// jdvd's `audio_on` (spec/local-channel.md §3); a body other than 0 or 1 is ignored.
    #[cfg(target_os = "linux")]
    fn audio_on(&mut self, body: &[u8], now_us: u64) {
        let Some(a) = self.audio.as_mut() else { return };
        let Some(on) = jdv_proto::local::AudioOn::decode(body) else {
            return eprintln!("jdv-agent: bad audio_on body ignored");
        };
        if on && a.link.is_none() {
            a.link = Some((a.spawn)());
        }
        a.cut_us = now_us;
        a.gate.on_audio_on(on);
    }

    /// At every wake: `Source` results into the gate and, while it is `sending()`, each packet
    /// queued since the latest `start`, `pause` or `audio_on` written as `audio`, its wait raising
    /// the link's `waited`; any other packet is dropped. Then the commands and `audio_state` the
    /// gate asks for. Only `try_recv`, so it never waits for the thread.
    #[cfg(target_os = "linux")]
    pub fn drain_audio(&mut self, now_us: u64) -> Result<(), String> {
        let Some(a) = self.audio.as_mut() else {
            return Ok(());
        };
        let Some(l) = &a.link else { return Ok(()) };
        while let Ok(o) = l.rx.try_recv() {
            match o {
                audio_bridge::Out::Source(ok) => a.gate.source(ok),
                audio_bridge::Out::Packet { queued_us, body } => {
                    if a.gate.sending() && queued_us >= a.cut_us {
                        let wait = now_us.saturating_sub(queued_us);
                        l.waited.fetch_max(wait, Ordering::Relaxed);
                        send(&mut self.out, 0x0600, &body)?; // `audio`
                    }
                }
            }
        }
        if a.gate.want_source(now_us) {
            a.tell(audio_bridge::Cmd::Open);
        }
        let sending = a.gate.sending();
        if sending != a.told {
            a.told = sending;
            a.tell(audio_bridge::Cmd::Sending(sending));
        }
        if a.gate.take_first() {
            a.tell(audio_bridge::Cmd::First);
        }
        a.flush();
        match a.gate.take_state() {
            Some(s) => send(&mut self.out, 0x7F12, &[s]), // `audio_state`
            None => Ok(()),
        }
    }

    #[cfg(test)]
    pub fn set_clock(&mut self, c: Box<dyn Clock>) {
        self.clock = c;
    }

    pub fn set_resizer(&mut self, r: Box<dyn Resizer>) {
        self.resizer = Some(r);
    }

    pub fn set_clip(&mut self, link: Link) {
        self.clip = Some(link);
    }

    pub fn set_files(&mut self, link: file_bridge::Link) {
        self.files = Some(link);
    }

    #[cfg(any(windows, test))]
    pub fn set_lock(&mut self, link: LockLink) {
        self.lock = Some(link);
    }

    #[cfg(any(windows, test))]
    pub fn set_desktops(&mut self, desktops: Box<dyn InputDesktops>) {
        self.desktops = Some(desktops);
    }

    #[cfg(any(windows, test))]
    pub fn set_press_gate(&mut self, gate: Box<dyn FnMut() -> bool>) {
        self.press_gate = Some(gate);
    }

    /// The input desktop's name, once per change and only inside an epoch.
    fn tell_desktop(&mut self, now_us: u64) -> Result<(), String> {
        let desktops = self.desktops.as_ref().filter(|_| self.running);
        let Some(name) = desktops.and_then(|d| d.take(now_us)) else {
            return Ok(());
        };
        send(
            &mut self.out,
            TYPE_INPUT_DESKTOP,
            &InputDesktop { name }.encode(),
        )
    }

    /// Writes each `lock_result` the lock thread has given, in order; never waits for it.
    pub fn drain_lock(&mut self) -> Result<(), String> {
        let Some((_, answers)) = &self.lock else {
            return Ok(());
        };
        while let Ok(r) = answers.try_recv() {
            send(&mut self.out, TYPE_LOCK_RESULT, &r.encode())?;
        }
        Ok(())
    }

    /// Tells the file bridge `c`. Never waits on the disk: a full channel drops a file message, and
    /// the bridge's flag ends its transfers with `io`. `start`, `pause` and `shutdown` are kept
    /// instead, the latest only (each resets the bridge), and go before any file message.
    fn tell_files(&mut self, c: Cmd) {
        let m = match c {
            Cmd::Jdvd(m) => m,
            c => {
                self.ctl = Some(c);
                return self.flush_files();
            }
        };
        self.flush_files();
        let Some(l) = &self.files else { return };
        if self.ctl.is_some() || l.tx.try_send(Cmd::Jdvd(m)).is_err() {
            eprintln!("jdv-agent: file bridge busy, a message dropped");
            l.full.store(true, Ordering::SeqCst);
        }
    }

    /// Sends the kept `start`, `pause` or `shutdown` once the channel has room.
    fn flush_files(&mut self) {
        let (Some(l), Some(c)) = (&self.files, self.ctl.take()) else {
            return;
        };
        if let Err(TrySendError::Full(c)) = l.tx.try_send(c) {
            self.ctl = Some(c);
        }
    }

    /// Writes the bridge's messages through the limiter: only while running and only those
    /// tagged with the current epoch; the rest are dropped.
    pub fn drain_files(&mut self, now_us: u64) -> Result<(), String> {
        self.flush_files();
        let Some(l) = &self.files else {
            return Ok(());
        };
        let (out, running, epoch) = (&mut self.out, self.running, self.epoch);
        self.limiter.drain(&l.rx, now_us, |(e, (id, body))| {
            if running && e == epoch {
                send(out, id, &body)
            } else {
                Ok(())
            }
        })
    }

    pub fn set_cursor(&mut self, c: Box<dyn CursorSource>) {
        self.cursor = Some(c);
    }

    pub fn set_input(&mut self, inj: Box<dyn Injector>) {
        self.input = Some(inj);
    }

    /// Before the agent exits: the injector releases what it holds.
    pub fn release_keys(&mut self) {
        if let Some(inj) = self.input.as_mut() {
            inj.release_all();
        }
    }

    /// Startup: captures one frame, only for the geometry its `layout_report` needs, and pauses
    /// the source; it encodes and sends no media. `ready` first, then `layout_report`, then the
    /// capture states the source has by then.
    pub fn begin(&mut self) -> Result<(), String> {
        let f = self.src.capture()?;
        self.src.pause()?;
        #[cfg_attr(not(target_os = "linux"), expect(unused_mut))]
        let mut audio = vec![];
        #[cfg(target_os = "linux")]
        if self.audio.is_some() {
            audio.push(jdv_proto::control::AudioCodec::Opus);
        }
        let ready = Ready {
            proto: PROTO,
            codecs: self.codecs.clone(),
            audio,
        };
        send(&mut self.out, TYPE_READY, &ready.encode())?;
        self.report(&f)?;
        self.tell_states()
    }

    /// Each change of the source's capture state, once.
    fn tell_states(&mut self) -> Result<(), String> {
        while let Some(state) = self.src.state_change()? {
            send(&mut self.out, TYPE_CAPTURE_STATE, &state.encode())?;
        }
        Ok(())
    }

    fn report(&mut self, f: &Frame) -> Result<(), String> {
        let monitor = Monitor {
            id: 0,
            w: f.width.into(),
            h: f.height.into(),
            scale: 1.0,
            x: 0,
            y: 0,
        };
        let body = LayoutReport {
            monitors: vec![monitor],
        };
        send(&mut self.out, TYPE_LAYOUT_REPORT, &body.encode())?;
        self.reported = (f.width, f.height);
        Ok(())
    }

    /// When the next `layout_report` may go out.
    fn report_due_us(&self) -> u64 {
        self.reported_us.map_or(0, |t| t + REPORT_GAP_US)
    }

    /// Before `f` is sent: reports its size if that changed. Inside `REPORT_GAP_US` of the last
    /// report, `f` is held instead: `None`, its damage kept, and the loop captures again when
    /// the gap ends. Else `Some(changed)`, and `f` carries the damage held before it.
    fn reported_for(&mut self, f: &mut Frame, now_us: u64) -> Result<Option<bool>, String> {
        let changed = (f.width, f.height) != self.reported;
        if changed && now_us < self.report_due_us() {
            self.held.get_or_insert_default().append(&mut f.damage);
            return Ok(None);
        }
        if changed {
            self.report(f)?;
            self.reported_us = Some(now_us);
        }
        let (w, h) = (f.width, f.height);
        let kept = self.held.take().unwrap_or_default().into_iter();
        f.damage
            .extend(kept.filter(|r| r.x < w && r.y < h).map(|r| CaptureRect {
                w: r.w.min(w - r.x),
                h: r.h.min(h - r.y),
                ..r
            }));
        Ok(Some(changed))
    }

    /// One message from jdvd.
    pub fn handle(&mut self, m: &Message, now_us: u64) -> Result<(), String> {
        if matches!(m.ty.name, "start" | "pause") {
            self.end_paste(false);
        }
        match m.ty.name {
            "start" => {
                let s = Start::decode(&m.body).map_err(|e| format!("bad start body: {e:?}"))?;
                if [s.frame_seq_base, s.tile_seq_base].contains(&Some(u64::MAX)) {
                    return Err("bad start body: a base of 2^64 - 1 leaves no number above".into());
                }
                #[cfg(target_os = "linux")]
                if let Some(a) = self.audio.as_mut() {
                    a.cut_us = now_us;
                    a.gate.on_start();
                }
                self.start(s, now_us)
            }
            #[cfg(target_os = "linux")]
            "audio_on" => {
                self.audio_on(&m.body, now_us);
                Ok(())
            }
            "pause" => {
                #[cfg(target_os = "linux")]
                if let Some(a) = self.audio.as_mut() {
                    a.cut_us = now_us;
                    a.gate.on_pause();
                }
                self.tell_files(Cmd::Pause);
                self.release_keys(); // `pause`, which detach sends, releases held keys and buttons
                if std::mem::take(&mut self.running) {
                    self.src.pause()?;
                }
                Ok(())
            }
            "resize" => self.resize(&m.body, now_us),
            "tile_dropped" => {
                match <[u8; 8]>::try_from(&m.body[..]) {
                    Ok(b) => {
                        if let Some(p) = self.p.as_mut() {
                            p.counts.tile_dropped += 1;
                        }
                        let now = Duration::from_micros(now_us);
                        self.router.on_tile_dropped(now, u64::from_le_bytes(b));
                    }
                    Err(_) => eprintln!("jdv-agent: bad tile_dropped body ignored"),
                }
                Ok(())
            }
            "shutdown" => {
                self.tell_files(Cmd::Shutdown);
                self.done = true;
                Ok(())
            }
            "clip_offer" | "clip_request" | "clip_data" => {
                // Never waits on X: a full bridge drops the message, and with it its transfer.
                let Some((tx, ..)) = &self.clip else {
                    return Ok(());
                };
                if tx.try_send(m.clone()).is_err() {
                    eprintln!("jdv-agent: clipboard busy, {} dropped", m.ty.name);
                } else if let Some(id) = marked_paste(m) {
                    // Only a chunk handed over asks for a paste; a newer one ends the last.
                    self.end_paste(false);
                    let due_us = now_us + PASTE_US;
                    let held = Vec::new();
                    self.paste = Some(Paste { id, due_us, held });
                }
                Ok(())
            }
            "file_offer" | "file_accept" | "file_chunk" | "file_done" | "file_cancel" => {
                self.tell_files(Cmd::Jdvd(m.clone()));
                Ok(())
            }
            "lock" => {
                // Honoured in any state, paused included; nothing else changes (local-channel §1.2).
                let thread = self.lock.as_ref().map(|(ask, _)| ask);
                if Lock::decode(&m.body).is_err() {
                    eprintln!("jdv-agent: bad lock body ignored");
                } else if thread.is_none_or(|ask| ask.send(()).is_err()) {
                    eprintln!("jdv-agent: no lock thread, lock not made");
                }
                Ok(())
            }
            _ if input::is_input(m) => {
                self.on_input(m);
                Ok(())
            }
            _ => {
                if matches!(m.ty.name, "client_alive" | "ack")
                    && let Some(inj) = self.input.as_mut()
                {
                    inj.client_alive(); // a client message, for the key repeat's bound
                }
                // ack, keyframe_request, backpressure: only inside an epoch.
                if let (true, Some(p)) = (self.running, self.p.as_mut()) {
                    p.on_message(m);
                }
                Ok(())
            }
        }
    }

    /// A new epoch: a fresh capture (so the first keyframe isn't stale), a fresh encoder with the
    /// codec at that capture's size, backpressure cleared, `started`, then the capture as a keyframe.
    fn start(&mut self, s: Start, now_us: u64) -> Result<(), String> {
        if let Some(d) = &self.desktops {
            d.restart(); // before the capture's first step of the epoch
        }
        self.src.resume()?;
        let mut f = self.src.capture()?;
        let rate = BitrateController::new(s.max_bitrate_bps, s.max_fps);
        let p = match self.p.as_mut() {
            Some(p) => {
                p.restart(s.codec, rate)?;
                p
            }
            None => {
                let make = self.make.take().ok_or("start after a failed start")?;
                self.p.insert(Pipeline::new(make, s.codec, rate)?)
            }
        };
        // A Windows host's bases: number on above what jdvd last accepted.
        if let Some(base) = s.frame_seq_base {
            p.ctl.number_from(base);
        }
        if let Some(base) = s.tile_seq_base {
            self.router.number_from(base);
        }
        let send_now = self.reported_for(&mut f, now_us)?.is_some();
        send(
            &mut self.out,
            TYPE_STARTED,
            &Started { epoch: s.epoch }.encode(),
        )?;
        self.running = true;
        self.epoch = s.epoch;
        // After `started`, so nothing reaches jdvd before it; `files: false` opens no storage.
        self.tell_files(Cmd::Start(s.epoch, s.files != Some(false)));
        self.refine_credit = 0;
        if let Some(c) = self.cursor.as_mut() {
            c.reset(); // the new client gets the current cursor
        }
        if !send_now {
            return Ok(()); // held: `tick` reports, rebuilds and sends a keyframe
        }
        self.emit(f, now_us)
    }

    /// A client `resize`. A body that doesn't decode, a monitor other than 0, a size outside the
    /// limits, a missing resizer and a RandR error are logged and change nothing. On success the
    /// capturer is recreated; running, `layout_report` goes out before the first frame at the new
    /// size, a keyframe from the rebuilt encoder; paused, nothing is sent and the next `start`
    /// reports the size.
    fn resize(&mut self, body: &[u8], now_us: u64) -> Result<(), String> {
        let r = match Resize::decode(body) {
            Ok(r) => r,
            Err(e) => {
                eprintln!("jdv-agent: bad resize body ignored: {e:?}");
                return Ok(());
            }
        };
        let (w, h) = (r.w & !1, r.h & !1);
        if r.monitor != 0 || !SIZE_LIMITS.contains(&w) || !SIZE_LIMITS.contains(&h) {
            eprintln!(
                "jdv-agent: resize {}x{} of monitor {} refused",
                r.w, r.h, r.monitor
            );
            return Ok(());
        }
        let Some(rz) = self.resizer.as_mut() else {
            eprintln!("jdv-agent: resize refused: unsupported here (no resizer)");
            return Ok(());
        };
        // In range, so it fits a u16.
        if let Err(e) = rz.resize(w as u16, h as u16) {
            eprintln!("jdv-agent: resize to {w}x{h} failed: {e}");
            return Ok(());
        }
        self.src.recreate()?;
        if !self.running {
            return self.src.pause();
        }
        let mut f = self.src.capture()?;
        if self.reported_for(&mut f, now_us)?.is_none() {
            return Ok(()); // held: `tick` reports, rebuilds and sends
        }
        if let Some(p) = self.p.as_mut() {
            p.resize()?;
        }
        self.emit(f, now_us)
    }

    /// One tick: the per-period work, then capture and send what the window allows. Idle while
    /// paused.
    pub fn tick(&mut self, now_us: u64) -> Result<(), String> {
        if !self.running {
            return Ok(());
        }
        self.housekeep(now_us)?;
        let mut f = self.src.capture()?;
        match self.reported_for(&mut f, now_us)? {
            None => return Ok(()), // held until the report may go out
            Some(true) => {
                // Before any media at the new size. The window and backpressure stay (`resize`).
                if let Some(p) = self.p.as_mut() {
                    p.resize()?;
                }
            }
            Some(false) => {}
        }
        self.emit(f, now_us)
    }

    /// What runs once a period whether or not the screen changed: once a
    /// second the `RATE` line to stderr, for jdvd's agent log sink, the cursor
    /// poll, the stall check, which may owe a keyframe, and, while the pipeline's `refine_ready`
    /// and the refinement credit is positive, up to `REFINE_PER_TICK` idle tiles and about the
    /// credit's bytes from the last frame sent, citing it, clear of the frames in flight (the
    /// credit grows by the period's video budget up to `REFINE_BURST_MS` of the target, so
    /// refinement stays inside the target; `run` drains the clipboard on every wake). Idle
    /// while paused.
    fn housekeep(&mut self, now_us: u64) -> Result<(), String> {
        if !self.running {
            return Ok(());
        }
        #[cfg(target_os = "linux")]
        if let Some(a) = self.audio.as_mut() {
            a.gate.poll(now_us); // the shed's 10 s rule, on time alone
            self.drain_audio(now_us)?;
        }
        if let Some(p) = self.p.as_mut() {
            let since = *p.counts.since_us.get_or_insert(now_us);
            if now_us.saturating_sub(since) >= 1_000_000 {
                if let Some(line) = bitrate_control::rate_line(&p.counts, &p.rate, p.applied) {
                    eprintln!("{line}");
                }
                p.counts = bitrate_control::Counts {
                    since_us: Some(now_us),
                    ..bitrate_control::Counts::default()
                };
            }
            p.check_stall(now_us);
            let budget = p.rate.bitrate() / 8 / p.rate.fps_for(p.applied);
            let burst = u64::from(p.rate.bitrate()) / 8 * REFINE_BURST_MS / 1000;
            let cap = burst.min(REFINE_BYTES_PER_TICK as u64) as i64;
            self.refine_credit = (self.refine_credit + i64::from(budget)).min(cap);
        }
        if let Some(body) = self
            .cursor
            .as_mut()
            .map(|c| c.poll())
            .transpose()?
            .flatten()
        {
            send(&mut self.out, TYPE_CURSOR, &body)?;
        }
        if let (Some(p), Some(f)) = (self.p.as_mut(), self.last.as_ref())
            && self.refine_credit > 0
            && let Some(frame_seq) = p.last_sent.filter(|_| p.refine_ready())
        {
            let fr = FrameRef {
                bgra: &f.bgra,
                width: f.width.into(),
                height: f.height.into(),
            };
            let now = Duration::from_micros(now_us);
            let max_bytes = self.refine_credit as usize;
            let busy: Vec<_> = p.in_flight_regions().map(tile_rect).collect();
            let tiles = self
                .router
                .refine(now, fr, REFINE_PER_TICK, max_bytes, &busy);
            for t in tiles {
                let n = write_tile(&mut self.out, frame_seq, &t)?;
                self.refine_credit -= n as i64;
                p.counts.tile_bytes += n;
                p.counts.tiles += 1;
            }
        }
        Ok(())
    }

    /// Is a capture worth taking: damage pending, or a frame the pipeline owes on an unchanged
    /// screen (a keyframe, damage carried over, a held capture)?
    fn frame_wanted(&mut self) -> Result<bool, String> {
        if self.held.is_some() || self.p.as_ref().is_some_and(|p| p.owes_frame()) {
            return Ok(true);
        }
        self.src.wait_damage(Duration::ZERO)
    }

    /// Sends one capture: its damage is routed only while the pipeline's
    /// `tiles_ready`, else it goes to video and is noted for refinement. Tiles take the frame's
    /// damage, so `step` sends video only for what it owes; if it does send some, the tiles are
    /// noted instead of written, and a keyframe notes the full screen.
    fn emit(&mut self, mut f: Frame, now_us: u64) -> Result<(), String> {
        let Some(p) = self.p.as_mut() else {
            return Ok(());
        };
        self.captured_us = now_us;
        let now = Duration::from_micros(now_us);
        let fr = FrameRef {
            bgra: &f.bgra,
            width: f.width.into(),
            height: f.height.into(),
        };
        let mut tiles = Vec::new();
        if !p.tiles_ready() {
            self.router.note(now, fr, &f.damage);
        } else if let Route::Tiles(t) = self.router.route(now, fr, &f.damage) {
            tiles = t;
            f.damage.clear();
        }
        let sent = p.step(&f, now_us)?;
        #[cfg(target_os = "linux")]
        if let Some(a) = self.audio.as_mut() {
            a.rate(now_us, &p.rate); // `step` ticked the controller
        }
        let full = [CaptureRect {
            x: 0,
            y: 0,
            w: f.width,
            h: f.height,
        }];
        for (frame_seq, encode_done_us, body, key) in &sent {
            io::write_video_frame(&mut self.out, body).map_err(|e| e.to_string())?;
            eprintln!("{}", hop_line(*frame_seq, *encode_done_us, body));
            p.counts.frames += 1;
            p.counts.video_bytes += body.len() as u64;
            if *key {
                p.counts.keys += 1;
                self.router.note(now, fr, &full);
            }
        }
        match p.last_sent {
            Some(frame_seq) if sent.is_empty() => {
                for t in &tiles {
                    p.counts.tile_bytes += write_tile(&mut self.out, frame_seq, t)?;
                    p.counts.tiles += 1;
                }
            }
            _ => {
                let rects: Vec<CaptureRect> = tiles.iter().map(capture_rect).collect();
                self.router.note(now, fr, &rects);
            }
        }
        self.last = Some(f);
        Ok(())
    }

    /// Input: held behind a pending paste, where a 257th ends the hold, else injected.
    fn on_input(&mut self, m: &Message) {
        if let Some(p) = self.paste.as_mut() {
            if p.held.len() < HOLD_MAX {
                p.held.push(m.clone());
                return;
            }
            self.end_paste(false);
        }
        self.inject(m);
    }

    /// Injects one input message, noting which of `MODS` it presses or releases.
    fn inject(&mut self, m: &Message) {
        let Some(inj) = self.input.as_mut() else {
            return;
        };
        input::dispatch(inj.as_mut(), m);
        if m.ty.name == "key"
            && let Ok(k) = Key::decode(&m.body)
        {
            self.note(k.code, k.pressed);
        }
    }

    fn note(&mut self, code: &str, down: bool) {
        if let Some(i) = MODS.iter().position(|&c| c == code) {
            self.mods = if down {
                self.mods | 1 << i
            } else {
                self.mods & !(1 << i)
            };
        }
    }

    /// One key of the paste keystroke.
    fn press(&mut self, code: &str, down: bool) {
        let Some(inj) = self.input.as_mut() else {
            return;
        };
        if let Err(e) = inj.key(code, down) {
            eprintln!("jdv-agent: input: paste: {e}");
        }
        self.note(code, down);
    }

    /// Ends the pending paste (§3.1): its keystroke if `owned` and the press gate lets it, then
    /// the held input in order.
    fn end_paste(&mut self, owned: bool) {
        let Some(p) = self.paste.take() else {
            return;
        };
        if owned && self.press_gate.as_mut().is_none_or(|ask| ask()) {
            let down = |i: usize| self.mods & 1 << i != 0;
            let ctrl = !down(0) && !down(1);
            let lifted: Vec<&str> = (2..MODS.len())
                .filter(|&i| down(i))
                .map(|i| MODS[i])
                .collect();
            if ctrl {
                self.press("ControlLeft", true);
            }
            lifted.iter().for_each(|k| self.press(k, false));
            self.press("KeyV", true);
            self.press("KeyV", false);
            for k in lifted.iter().filter(|k| !k.starts_with("Meta")) {
                self.press(k, true); // Meta stays up
            }
            if ctrl {
                self.press("ControlLeft", false);
            }
        }
        p.held.iter().for_each(|m| self.inject(m));
    }

    /// The injector's key repeat, if one is due.
    fn repeat_keys(&mut self) {
        if let Some(inj) = self.input.as_mut() {
            inj.repeat();
        }
    }

    /// The bridge's paste reports, then the pending paste's deadline. A report for any other id,
    /// or with none pending, is dropped.
    pub(crate) fn poll_paste(&mut self, now_us: u64) {
        while let Some(r) = self.clip.as_ref().and_then(|c| c.2.try_recv().ok()) {
            if self.paste.as_ref().is_some_and(|p| p.id == r.id) {
                self.end_paste(r.owned);
            }
        }
        if self.paste.as_ref().is_some_and(|p| now_us >= p.due_us) {
            self.end_paste(false);
        }
    }

    /// Writes the bridge's messages, at most `CLIP_PER_SEC` in any second of write times.
    pub fn drain_clip(&mut self, now_us: u64) -> Result<(), String> {
        let Some((_, rx, _)) = &self.clip else {
            return Ok(());
        };
        loop {
            let sent = &mut self.clip_sent;
            while sent.front().is_some_and(|&t| t + 1_000_000 < now_us) {
                sent.pop_front();
            }
            if sent.len() >= CLIP_PER_SEC {
                return Ok(());
            }
            let Ok((id, body)) = rx.try_recv() else {
                return Ok(());
            };
            send(&mut self.out, id, &body)?;
            self.clip_sent.push_back(now_us);
        }
    }

    /// The loop's period: the rate controller's frame rate, never above the encoders' `FPS`.
    fn tick_period(&self) -> Duration {
        let fps = self.p.as_ref().map_or(FPS, |p| p.rate.fps_for(p.applied));
        Duration::from_micros(1_000_000 / u64::from(fps))
    }

    /// Serves `rx` until `shutdown` (true) or the channel closes (false), each message as it
    /// arrives. Running, a capture may follow one period after the last; the
    /// first injected input since then moves that to at least 4 ms after the input, so input
    /// never raises the frame rate. From then it captures as soon as damage is pending or the
    /// pipeline owes a frame, looking every `DAMAGE_SLICE_US`; a held capture is taken again once
    /// its `layout_report` may go out. The per-period work runs a period
    /// after the last capture or wake whatever the screen does. Paused, it blocks on
    /// `rx` a period at a time.
    pub fn run(&mut self, rx: &Receiver<Message>) -> Result<bool, String> {
        // When the per-period work (paused: the loop) last ran.
        let mut woke = self.clock.now_us();
        // The first input since a capture was last allowed, plus `INPUT_SETTLE_US`. Only the
        // first: a stream of input can't hold capture off.
        let mut settle: Option<u64> = None;
        while !self.done {
            self.tell_states()?; // within a period of each change, running or paused
            self.drain_lock()?; // likewise
            let t = self.clock.now_us();
            self.tell_desktop(t)?; // likewise, inside an epoch
            self.poll_paste(t);
            let period = self.tick_period().as_micros() as u64;
            let mut next = settle.map_or(self.captured_us + period, |s| {
                s.max(self.captured_us + period)
            });
            if self.held.is_some() {
                next = next.max(self.report_due_us());
            }
            let due = if self.running {
                let now = self.clock.now_us();
                let capture = if now < next {
                    next
                } else {
                    now + DAMAGE_SLICE_US
                };
                capture.min(woke + period)
            } else {
                woke + period
            };
            let due = match self.paste {
                Some(_) => due.min(t + PASTE_POLL_US),
                None => due,
            };
            let repeat = self.input.as_ref().and_then(|i| i.repeat_due());
            let due = repeat.map_or(due, |r| due.min(r));
            // Always asked, even past `due`: what is queued is served before every tick, so
            // ticks that overrun their period never starve `rx`.
            match self.clock.recv_until(rx, due) {
                Ok(m) => {
                    let now = self.clock.now_us();
                    let injected = self.running && self.input.is_some() && input::is_input(&m);
                    self.handle(&m, now)?;
                    self.repeat_keys(); // a stream of messages doesn't hold a repeat off
                    if injected && settle.is_none() {
                        settle = Some(now + INPUT_SETTLE_US);
                    }
                    self.drain_files(now)?;
                    #[cfg(target_os = "linux")]
                    self.drain_audio(now)?;
                    continue;
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => {
                    #[cfg(target_os = "linux")]
                    self.end_audio();
                    return Ok(false);
                }
            }
            self.repeat_keys();
            let now = self.clock.now_us();
            self.drain_clip(now)?;
            let may_capture = now >= next;
            if may_capture {
                // Passed, captured or not: on a static screen a settle kept after the input's
                // damage-free wait would spare the next input its 4 ms.
                settle = None;
            }
            if !self.running {
                woke = now;
            } else if may_capture && self.frame_wanted()? {
                self.tick(now)?;
                woke = now;
            } else if now >= woke + period {
                self.housekeep(now)?;
                woke = now;
            }
            // After the rest of the iteration. The message branch drains too, so input
            // bursts never stall files; that is bounded by the window and the channel's depth.
            let now = self.clock.now_us();
            self.drain_files(now)?;
            #[cfg(target_os = "linux")]
            self.drain_audio(now)?;
        }
        #[cfg(target_os = "linux")]
        self.end_audio();
        Ok(true)
    }

    /// At `shutdown` and at the channel's end: `Shutdown` to the audio thread, then up to
    /// `AUDIO_JOIN_US` for it to end, so its sink is unloaded before the agent exits. A thread
    /// still running then is left. No thread, nothing sent and no wait.
    #[cfg(target_os = "linux")]
    fn end_audio(&mut self) {
        let Some(link) = self.audio.as_mut().and_then(|a| a.link.take()) else {
            return;
        };
        // `rx` stays open until the wait ends; a full queue is fine, as the dropped `cmd` ends
        // the thread once it has taken what is queued.
        let audio_bridge::Link {
            cmd, rx: _rx, done, ..
        } = link;
        _ = cmd.try_send(audio_bridge::Cmd::Shutdown);
        drop(cmd);
        let end = self.clock.now_us() + AUDIO_JOIN_US;
        while !done.is_finished() {
            let now = self.clock.now_us();
            if now >= end {
                return eprintln!("jdv-agent: audio thread still running at exit, left");
            }
            self.clock.sleep_until(end.min(now + AUDIO_JOIN_POLL_US));
        }
        _ = done.join();
    }
}

#[cfg(test)]
mod tests;
