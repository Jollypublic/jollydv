//! The agent's side of the local channel (spec/local-channel.md §1, §3): starts paused, sends
//! `ready` then `layout_report`, then serves `start`, `pause` and `shutdown` over a `Source`, so
//! the loop is tested without X. Encoder swaps and the window are `Pipeline::restart` and
//! `SendControl`'s; damage tracking is the capturer's `pause`/`resume`.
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
use crate::clip_bridge::Link;
use crate::cursor::CursorSource;
use crate::file_bridge::{self, Cmd, Limiter};
use crate::input::{self, Injector};
use crate::io::{self, Message};
use crate::rate::{self, RateController};
use crate::resize::Resizer;
use crate::tiles::{FrameRef, Route, Router, TileOut};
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
pub trait Source {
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

/// The input desktop's name owed to jdvd on a Windows host: the followers'
/// `win_source::Desktops`.
pub trait InputDesktops {
    /// A new epoch: the first name read after it is owed, whatever it is.
    fn restart(&self);
    /// The name owed at `now_us`, at most 30 a second.
    fn take(&self, now_us: u64) -> Option<String>;
}

pub struct Agent<S: Source, W: Write, E: Encode + ?Sized> {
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
    fn rate(&mut self, now_us: u64, r: &RateController) {
        let step = r.stepped().map(|s| match s {
            rate::Step::Up => audio_gate::Step::Up,
            rate::Step::Full | rate::Step::Rise => audio_gate::Step::Cut,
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

impl<S: Source, W: Write, E: Encode + ?Sized> Agent<S, W, E> {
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
        let rate = RateController::new(s.max_bitrate_bps, s.max_fps);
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
                if let Some(line) = rate::rate_line(&p.counts, &p.rate, p.applied) {
                    eprintln!("{line}");
                }
                p.counts = rate::Counts {
                    since_us: Some(now_us),
                    ..rate::Counts::default()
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
mod tests {
    use super::*;
    use crate::Packet;
    use crate::resize::{Geometry, ResizeError};
    use jdv_capture::Rect;
    use jdv_proto::frame::{HEADER_LEN, Header};
    use jdv_proto::local::{self, Ack, Dir};
    use jdv_proto::media::VideoFrame;
    use std::cell::{Cell, RefCell};
    use std::rc::Rc;
    use std::time::Instant;

    #[test]
    fn hop_line_keeps_its_join_fields_and_adds_capture_time() {
        let body = VideoFrame {
            frame_seq: 7,
            capture_us: 1234,
            monitor_id: 0,
            codec: Codec::H264,
            keyframe: true,
            regions: vec![],
            payload: &[1, 2, 3],
        }
        .encode()
        .unwrap();
        let line = hop_line(7, 99, &body);
        assert_eq!(line, "HOP agent 7 99 1234");
        let f: Vec<&str> = line.split(' ').collect();
        assert_eq!(&f[..4], ["HOP", "agent", "7", "99"]);
    }

    struct Script {
        size: Rc<Cell<(u16, u16)>>,
        captures: usize,
        pauses: usize,
        resumes: usize,
        recreates: usize,
        /// The fake clock, the time each capture began on it, and how far a capture moves it.
        now: Now,
        at: Vec<u64>,
        cost_us: u64,
        /// Captures after this many fail, so a loop that never serves `rx` still ends.
        limit: usize,
        /// When the screen changes on the fake clock, oldest first; `None`: before every capture.
        damage_at: Option<VecDeque<u64>>,
        /// Set by `resume`: the next capture is damaged, as X11Capture's is in full.
        resumed: bool,
        /// A photographic screen (a smooth gradient), so damage goes to video, not tiles.
        noisy: bool,
        /// Seeded noise in all four bytes of each pixel: tiles that do not compress.
        random: bool,
        /// Changes elsewhere: each rectangle is damaged at the first capture from its time.
        once: Vec<(u64, Rect)>,
    }
    impl Script {
        /// The 4x4 rectangle at (0, 0) changed.
        fn changed(&self) -> bool {
            let now = self.now.get();
            self.damage_at
                .as_ref()
                .is_none_or(|d| d.front().is_some_and(|&t| t <= now))
        }
        fn damaged(&self) -> bool {
            self.changed() || self.once.iter().any(|o| o.0 <= self.now.get())
        }
    }
    impl Source for Script {
        fn capture(&mut self) -> Result<Frame, String> {
            if self.captures >= self.limit {
                return Err("script ended".into());
            }
            self.captures += 1;
            let damaged = std::mem::take(&mut self.resumed) || self.changed();
            let now = self.now.get();
            if let Some(d) = self.damage_at.as_mut() {
                d.retain(|&t| t > now);
            }
            self.at.push(now);
            self.now.set(now + self.cost_us);
            let (width, height) = self.size.get();
            let rect = Rect {
                x: 0,
                y: 0,
                w: 4,
                h: 4,
            };
            let mut damage = if damaged { vec![rect] } else { vec![] };
            damage.extend(self.once.iter().filter(|o| o.0 <= now).map(|o| o.1));
            self.once.retain(|o| o.0 > now);
            let mut bgra = vec![0; usize::from(width) * usize::from(height) * 4];
            if self.noisy {
                for (i, px) in bgra.as_chunks_mut::<4>().0.iter_mut().enumerate() {
                    let (x, y) = (i % usize::from(width), i / usize::from(width));
                    px[..3].copy_from_slice(&[(x * 2) as u8, (y * 2) as u8, (x + y) as u8]);
                }
            }
            if self.random {
                let mut s = 7u32;
                for b in &mut bgra {
                    s = s.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                    *b = (s >> 24) as u8;
                }
            }
            Ok(Frame {
                width,
                height,
                bgra,
                damage,
            })
        }
        fn pause(&mut self) -> Result<(), String> {
            self.pauses += 1;
            Ok(())
        }
        fn resume(&mut self) -> Result<(), String> {
            self.resumes += 1;
            self.resumed = true;
            Ok(())
        }
        fn recreate(&mut self) -> Result<(), String> {
            self.recreates += 1;
            Ok(())
        }
        fn wait_damage(&mut self, timeout: Duration) -> Result<bool, String> {
            assert_eq!(timeout, Duration::ZERO, "the loop never blocks on X");
            Ok(self.damaged())
        }
    }

    /// Sets the fake screen's size, or refuses; logs the sizes asked for.
    struct FakeResizer {
        size: Size,
        refuse: bool,
        asked: Asked,
    }
    impl Resizer for FakeResizer {
        fn resize(&mut self, w: u16, h: u16) -> Result<Geometry, ResizeError> {
            self.asked.borrow_mut().push((w, h));
            if self.refuse {
                return Err(ResizeError::NoOutput);
            }
            self.size.set((w, h));
            Ok(Geometry {
                width: w,
                height: h,
            })
        }
    }

    /// First encode after creation or a keyframe request is a keyframe.
    struct Enc {
        codec: Codec,
        started: bool,
        /// The bitrate it was built at or last set to.
        bps: u32,
    }
    impl Encode for Enc {
        fn codec(&self) -> Codec {
            self.codec
        }
        fn set_bitrate(&mut self, bps: u32) -> Result<bool, String> {
            self.bps = bps;
            self.started = false;
            Ok(true)
        }
        fn encode(&mut self, _: &[u8]) -> Result<Vec<Packet>, String> {
            let key = !std::mem::replace(&mut self.started, true);
            Ok(vec![Packet { key, data: vec![1] }])
        }
        fn request_keyframe(&mut self) -> Result<(), String> {
            self.started = false;
            Ok(())
        }
    }

    type TestAgent = Agent<Script, Vec<u8>, Enc>;

    type Size = Rc<Cell<(u16, u16)>>;
    type Now = Rc<Cell<u64>>;
    type Built = Rc<std::cell::RefCell<Vec<(Codec, u16, u16)>>>;

    fn agent() -> (TestAgent, Size, Built) {
        let size = Rc::new(Cell::new((64, 32)));
        let built = Built::default();
        let (s, b) = (size.clone(), built.clone());
        let make = move |codec, bps| {
            let (w, h) = s.get();
            b.borrow_mut().push((codec, w, h));
            Ok(Box::new(Enc {
                codec,
                started: false,
                bps,
            }))
        };
        let src = Script {
            size: size.clone(),
            captures: 0,
            pauses: 0,
            resumes: 0,
            recreates: 0,
            now: Now::default(),
            at: Vec::new(),
            cost_us: 0,
            limit: usize::MAX,
            damage_at: None,
            resumed: false,
            noisy: false,
            random: false,
            once: Vec::new(),
        };
        let a = Agent::new(src, Vec::new(), Box::new(make), vec![Codec::Vp9]);
        (a, size, built)
    }

    /// Everything written so far as `(type, body)`, then cleared.
    fn written(a: &mut TestAgent) -> Vec<(u16, Vec<u8>)> {
        let buf = std::mem::take(&mut a.out);
        let mut rest = &buf[..];
        let mut got = Vec::new();
        while !rest.is_empty() {
            let h = Header::decode(&rest[..HEADER_LEN]).unwrap();
            let end = HEADER_LEN + h.length as usize;
            got.push((h.message_type, rest[HEADER_LEN..end].to_vec()));
            rest = &rest[end..];
        }
        got
    }

    fn msg(id: u16, body: Vec<u8>) -> Message {
        let ty = local::table(Dir::JdvdToAgent).iter().find(|t| t.id == id);
        Message {
            ty: ty.unwrap(),
            body,
        }
    }
    fn start(epoch: u64, codec: Codec) -> Message {
        start_with(epoch, codec, 20_000_000, 30)
    }
    fn start_with(epoch: u64, codec: Codec, max_bitrate_bps: u64, max_fps: u64) -> Message {
        let s = Start {
            epoch,
            codec,
            max_bitrate_bps,
            max_fps,
            frame_seq_base: None,
            tile_seq_base: None,
            files: None,
        };
        msg(0x7F01, s.encode().to_vec())
    }
    fn enc_bps(a: &TestAgent) -> u32 {
        a.p.as_ref().unwrap().enc.bps
    }
    fn video(b: &[u8]) -> VideoFrame<'_> {
        VideoFrame::decode(b).unwrap()
    }
    fn layout(b: &[u8]) -> (u32, u32) {
        let l = LayoutReport::decode(b).unwrap();
        (l.monitors[0].w, l.monitors[0].h)
    }

    #[test]
    fn scripted_jdvd_ready_start_started_pause_shutdown() {
        let (mut a, size, built) = agent();

        // Starts paused: ready (proto, codecs) then layout_report, no media, even on a tick.
        a.begin().unwrap();
        a.tick(1).unwrap();
        let got = written(&mut a);
        let ids: Vec<u16> = got.iter().map(|g| g.0).collect();
        assert_eq!(ids, [0x7F07, 0x7F10]);
        let ready = Ready::decode(&got[0].1).unwrap();
        assert_eq!((ready.proto, ready.codecs), (1, vec![Codec::Vp9]));
        assert_eq!(layout(&got[1].1), (64, 32));
        assert_eq!(a.src.pauses, 1);

        // start: a fresh capture, started with the epoch, then a keyframe.
        let before = a.src.captures;
        a.handle(&start(1, Codec::H264), 10).unwrap();
        let got = written(&mut a);
        let ids: Vec<u16> = got.iter().map(|g| g.0).collect();
        assert_eq!(ids, [0x7F08, 0x0100], "no layout_report at the same size");
        assert_eq!(Started::decode(&got[0].1), Ok(Started { epoch: 1 }));
        let f = video(&got[1].1);
        assert_eq!((f.codec, f.keyframe, f.frame_seq), (Codec::H264, true, 0));
        assert_eq!((a.src.resumes, a.src.captures - before), (1, 1));

        // A delta frame, then an ack from jdvd frees the window.
        a.tick(20).unwrap();
        let got = written(&mut a);
        assert!(!video(&got[0].1).keyframe);
        let ack = Ack {
            frame_seq: 1,
            client_decoded_us: 0,
            jdvd_recv_us: 0,
        };
        a.handle(&msg(0x7F05, ack.encode().to_vec()), 30).unwrap();
        assert_eq!(a.p.as_ref().unwrap().ctl.in_flight(), 0);

        // pause: capture stops, no media; a changed size is not reported while paused.
        a.handle(&msg(0x7F02, vec![]), 40).unwrap();
        size.set((128, 64));
        let before = a.src.captures;
        a.tick(50).unwrap();
        assert!(written(&mut a).is_empty());
        assert_eq!((a.src.pauses, a.src.captures), (2, before));

        // The next start: new encoder, layout_report before started and media, frame_seq goes on.
        a.handle(&start(2, Codec::Vp9), 60).unwrap();
        let got = written(&mut a);
        let ids: Vec<u16> = got.iter().map(|g| g.0).collect();
        assert_eq!(ids, [0x7F10, 0x7F08, 0x0100]);
        assert_eq!(layout(&got[0].1), (128, 64));
        let f = video(&got[2].1);
        assert_eq!((f.codec, f.keyframe, f.frame_seq), (Codec::Vp9, true, 2));
        assert_eq!((built.borrow().len(), a.src.resumes), (2, 2));

        a.handle(&msg(0x7F03, vec![]), 70).unwrap();
        assert!(a.done);
    }

    #[test]
    fn size_change_mid_epoch_rebuilds_the_encoder_at_the_new_size() {
        let (mut a, size, built) = agent();
        a.begin().unwrap();
        a.handle(&start(1, Codec::H264), 10).unwrap();
        a.tick(20).unwrap(); // a delta frame; neither frame is acked
        written(&mut a);
        size.set((128, 64));
        a.tick(30).unwrap();
        let got = written(&mut a);
        let ids: Vec<u16> = got.iter().map(|g| g.0).collect();
        assert_eq!(ids, [0x7F10, 0x0100], "layout_report, then media");
        assert_eq!(layout(&got[0].1), (128, 64));
        let f = video(&got[1].1);
        assert_eq!((f.codec, f.keyframe, f.frame_seq), (Codec::H264, true, 2));
        assert_eq!(f.regions, vec![crate::region(0, 0, 128, 64)]);
        let h264 = Codec::H264;
        assert_eq!(*built.borrow(), [(h264, 64, 32), (h264, 128, 64)]); // one rebuild, new size
        assert_eq!(a.p.as_ref().unwrap().ctl.in_flight(), 3); // the window is kept
    }

    fn ack(seq: u64, jdvd_recv_us: u64) -> Message {
        let a = Ack {
            frame_seq: seq,
            client_decoded_us: 0,
            jdvd_recv_us,
        };
        msg(0x7F05, a.encode().to_vec())
    }

    type Asked = Rc<std::cell::RefCell<Vec<(u16, u16)>>>;

    fn with_resizer(a: &mut TestAgent, size: &Size, refuse: bool) -> Asked {
        let asked = Asked::default();
        let size = size.clone();
        let r = FakeResizer {
            size,
            refuse,
            asked: asked.clone(),
        };
        a.set_resizer(Box::new(r));
        asked
    }
    fn resize_msg(monitor: u64, w: u64, h: u64) -> Message {
        msg(0x0007, Resize { monitor, w, h }.encode().to_vec())
    }

    #[test]
    fn client_resize_reports_then_sends_a_keyframe_at_the_new_size() {
        let (mut a, size, built) = agent();
        let asked = with_resizer(&mut a, &size, false);
        a.begin().unwrap();
        a.handle(&start(1, Codec::H264), 10).unwrap();
        a.tick(20).unwrap();
        written(&mut a);
        a.handle(&resize_msg(0, 201, 101), 30).unwrap();
        assert_eq!(*asked.borrow(), [(200, 100)], "rounded down to even");
        assert_eq!(a.src.recreates, 1);
        let got = written(&mut a);
        let ids: Vec<u16> = got.iter().map(|g| g.0).collect();
        assert_eq!(ids, [0x7F10, 0x0100], "layout_report, then media");
        assert_eq!(layout(&got[0].1), (200, 100));
        let f = video(&got[1].1);
        assert!(f.keyframe);
        assert_eq!(f.regions, vec![crate::region(0, 0, 200, 100)]);
        assert_eq!(built.borrow().last(), Some(&(Codec::H264, 200, 100)));
    }

    #[test]
    fn refused_or_undecodable_resize_changes_nothing() {
        let (mut a, size, built) = agent();
        let asked = with_resizer(&mut a, &size, true);
        a.begin().unwrap();
        a.handle(&start(1, Codec::H264), 10).unwrap();
        written(&mut a);
        a.handle(&resize_msg(0, 200, 100), 20).unwrap(); // RandR refuses
        a.handle(&resize_msg(1, 200, 100), 20).unwrap(); // not a monitor
        a.handle(&resize_msg(0, 63, 100), 20).unwrap(); // too small
        a.handle(&resize_msg(0, 200, 9000), 20).unwrap(); // too large
        a.handle(&msg(0x0007, vec![0xff]), 20).unwrap(); // not a resize body
        assert_eq!(
            *asked.borrow(),
            [(200, 100)],
            "only the first reached RandR"
        );
        assert_eq!((a.src.recreates, built.borrow().len()), (0, 1));
        assert!(written(&mut a).is_empty());
        assert!(a.running);
    }

    #[test]
    fn resize_while_paused_stays_paused_and_start_reports_it() {
        let (mut a, size, _) = agent();
        with_resizer(&mut a, &size, false);
        a.begin().unwrap();
        written(&mut a);
        a.handle(&resize_msg(0, 200, 100), 20).unwrap();
        assert!(!a.running);
        assert_eq!((a.src.recreates, a.src.pauses), (1, 2), "re-paused");
        a.tick(30).unwrap();
        assert!(written(&mut a).is_empty());
        a.handle(&start(1, Codec::Vp9), 40).unwrap();
        let ids: Vec<u16> = written(&mut a).iter().map(|g| g.0).collect();
        assert_eq!(ids, [0x7F10, 0x7F08, 0x0100]);
    }

    /// A resize must rebuild at the applied rate, not at a fixed 4 Mbit/s.
    /// Times are on the real monotonic clock, as frames' send times are.
    #[test]
    fn resize_rebuilds_the_encoder_at_the_applied_bitrate() {
        let (mut a, size, built) = agent();
        a.src.noisy = true; // video after the acks, so the rate controller sees their delay
        a.begin().unwrap();
        let t0 = io::monotonic_us();
        a.handle(&start_with(1, Codec::H264, 1_000_000, 30), t0)
            .unwrap();
        assert_eq!(enc_bps(&a), 1_000_000, "built at the start bound");
        size.set((128, 64));
        a.tick(t0 + 10_000).unwrap();
        assert_eq!((built.borrow().len(), enc_bps(&a)), (2, 1_000_000));

        // Default bounds: a delay rise cuts to 2.8 Mbit/s, and a resize keeps the cut.
        a.handle(&start(2, Codec::H264), t0 + 20_000).unwrap();
        assert_eq!(enc_bps(&a), 4_000_000);
        a.handle(&ack(2, t0 + 30_000), t0 + 30_000).unwrap(); // ~30 ms: the minimum
        a.tick(t0 + 40_000).unwrap();
        a.handle(&ack(3, t0 + 400_000), t0 + 400_000).unwrap(); // a rise of over 50 ms
        a.tick(t0 + 1_100_000).unwrap();
        assert_eq!(enc_bps(&a), 2_800_000, "x0.7 reaches set_bitrate");
        size.set((64, 32));
        a.tick(t0 + 1_200_000).unwrap();
        assert_eq!((built.borrow().len(), enc_bps(&a)), (4, 2_800_000));
    }

    /// Once the keyframe is acked, small flat damage goes as one lossless tile
    /// citing it, and no video.
    #[cfg(not(feature = "tiles-off"))]
    #[test]
    fn flat_damage_after_the_keyframes_ack_is_one_tile_and_no_video() {
        let (mut a, _, _) = agent();
        a.begin().unwrap();
        a.handle(&start(1, Codec::Vp9), 10).unwrap();
        written(&mut a);
        a.handle(&ack(0, 20), 20).unwrap();
        a.tick(30).unwrap();
        let got = written(&mut a);
        let ids: Vec<u16> = got.iter().map(|g| g.0).collect();
        assert_eq!(ids, [TYPE_TILE], "one tile, no video_frame");
        let t = Tile::decode(&got[0].1).unwrap();
        assert_eq!((t.frame_seq, t.monitor_id, t.encoding), (0, 0, 1));
        assert_eq!((t.x, t.y, t.w, t.h), (0, 0, 64, 32));
        let px = jdv_codec::lossless::decode(t.payload, 64, 32).unwrap();
        assert_eq!(px, vec![0; 64 * 32 * 4], "the frame's pixels");
        assert_eq!(a.p.as_ref().unwrap().ctl.in_flight(), 0, "no frame sent");
    }

    /// A Windows host's `start` (local-channel §1.2), with `frame_seq_base` and `tile_seq_base`.
    fn start_bases(epoch: u64, frame: Option<u64>, tile: Option<u64>) -> Message {
        let mut s = Start::decode(&start(epoch, Codec::Vp9).body).unwrap();
        (s.frame_seq_base, s.tile_seq_base) = (frame, tile);
        msg(0x7F01, s.encode().to_vec())
    }

    /// One epoch at `t`: `start` (its keyframe's `frame_seq`), the keyframe's ack, then the flat
    /// damage's tile (its `tile_seq`, checking it cites the keyframe).
    #[cfg(not(feature = "tiles-off"))]
    fn epoch_numbers(a: &mut TestAgent, t: u64, start: Message) -> (u64, u64) {
        a.handle(&start, t).unwrap();
        let got = written(a);
        let key = got.iter().find(|g| g.0 == 0x0100).expect("a keyframe");
        let frame_seq = video(&key.1).frame_seq;
        a.handle(&ack(frame_seq, t + 10), t + 10).unwrap();
        a.tick(t + 20).unwrap();
        let got = written(a);
        assert_eq!(got.len(), 1, "one tile: {got:?}");
        let tile = Tile::decode(&got[0].1).unwrap();
        assert_eq!(tile.frame_seq, frame_seq);
        a.handle(&msg(0x7F02, vec![]), t + 30).unwrap(); // pause
        (frame_seq, tile.tile_seq)
    }

    /// jdvd ends an agent whose frame or tile is at or below its base.
    #[cfg(not(feature = "tiles-off"))]
    #[test]
    fn a_start_with_bases_numbers_the_first_frame_and_tile_above_them() {
        let (mut a, _, _) = agent();
        a.begin().unwrap();
        written(&mut a);
        let s = start_bases(1, Some(4096), Some(512));
        assert_eq!(epoch_numbers(&mut a, 10, s), (4097, 513));
    }

    #[cfg(not(feature = "tiles-off"))]
    #[test]
    fn a_start_without_bases_numbers_from_0() {
        let (mut a, _, _) = agent();
        a.begin().unwrap();
        written(&mut a);
        assert_eq!(epoch_numbers(&mut a, 10, start(1, Codec::Vp9)), (0, 0));
        assert_eq!(epoch_numbers(&mut a, 100, start(2, Codec::Vp9)), (1, 1));
    }

    #[cfg(not(feature = "tiles-off"))]
    #[test]
    fn a_restarted_agent_goes_on_above_the_bases_across_epochs() {
        let (mut a, _, _) = agent(); // a new agent of a session whose last agent had sent these
        a.begin().unwrap();
        written(&mut a);
        let s = start_bases(1, Some(100), Some(50));
        assert_eq!(epoch_numbers(&mut a, 10, s), (101, 51));
        // jdvd's bases are now what it accepted from this agent.
        let s = start_bases(2, Some(101), Some(51));
        assert_eq!(epoch_numbers(&mut a, 100, s), (102, 52));
        let s = start_bases(3, Some(300), None);
        assert_eq!(epoch_numbers(&mut a, 200, s), (301, 53));
    }

    #[cfg(not(feature = "tiles-off"))]
    #[test]
    fn a_lower_base_in_a_later_start_keeps_the_count() {
        let (mut a, _, _) = agent();
        a.begin().unwrap();
        written(&mut a);
        let s = start_bases(1, Some(100), Some(50));
        assert_eq!(epoch_numbers(&mut a, 10, s), (101, 51));
        let s = start_bases(2, Some(5), Some(0));
        assert_eq!(epoch_numbers(&mut a, 100, s), (102, 52));
    }

    #[test]
    fn a_base_of_u64_max_ends_the_agent_as_a_bad_start() {
        for (frame, tile) in [(Some(u64::MAX), None), (Some(3), Some(u64::MAX))] {
            let (mut a, _, _) = agent();
            a.begin().unwrap();
            written(&mut a);
            let e = a.handle(&start_bases(1, frame, tile), 10).unwrap_err();
            assert!(e.starts_with("bad start body"), "{e}");
            assert!(written(&mut a).is_empty(), "no started, no frame");
            assert!(!a.running);
        }
    }

    /// Before the keyframe's ack, and on a photographic screen after it, the
    /// damage goes as video only.
    #[cfg(not(feature = "tiles-off"))]
    #[test]
    fn damage_before_the_ack_or_on_a_noisy_screen_is_video_only() {
        let (mut a, _, _) = agent();
        a.begin().unwrap();
        a.handle(&start(1, Codec::Vp9), 10).unwrap();
        written(&mut a);
        a.tick(20).unwrap();
        let ids: Vec<u16> = written(&mut a).iter().map(|g| g.0).collect();
        assert_eq!(ids, [0x0100], "the keyframe is unacked");
        a.handle(&ack(1, 30), 30).unwrap();
        a.src.noisy = true;
        a.tick(40).unwrap();
        let ids: Vec<u16> = written(&mut a).iter().map(|g| g.0).collect();
        assert_eq!(ids, [0x0100], "photographic");
    }

    /// A second with a keyframe request, a stall and three tiles counts exactly
    /// those, and the one keyframe they owe; the next, quiet second gives no line. Frames' send
    /// times are on the real clock, so the times start there.
    #[cfg(not(feature = "tiles-off"))]
    #[test]
    fn a_seconds_counts_are_what_the_agent_did_and_a_quiet_second_has_no_line() {
        let (mut a, size, _) = agent();
        size.set((192, 64)); // three 64x64 tiles
        a.begin().unwrap();
        let t0 = io::monotonic_us();
        a.handle(&start(1, Codec::Vp9), t0).unwrap(); // keyframe 0, never acked
        a.housekeep(t0).unwrap(); // the epoch's first second
        a.housekeep(t0 + 1_100_000).unwrap(); // the next: frame 0 stalls
        written(&mut a);
        a.handle(&msg(0x7F04, vec![0, 0]), t0 + 1_150_000).unwrap();
        a.tick(t0 + 1_200_000).unwrap(); // one keyframe for both
        a.handle(&ack(1, t0 + 1_250_000), t0 + 1_250_000).unwrap();
        a.housekeep(t0 + 1_800_000).unwrap(); // its screen refined
        let got = written(&mut a);
        let ids: Vec<u16> = got.iter().map(|g| g.0).collect();
        assert_eq!(ids, [0x0100, TYPE_TILE, TYPE_TILE, TYPE_TILE]);
        let bytes = |ty| -> u64 {
            let of_ty = got.iter().filter(|g| g.0 == ty);
            of_ty.map(|g| g.1.len() as u64).sum()
        };
        let (video_bytes, tile_bytes) = (bytes(0x0100), bytes(TYPE_TILE));
        let want = rate::Counts {
            since_us: Some(t0 + 1_100_000),
            frames: 1,
            keys: 1,
            kreq: 1,
            stall_keys: 1,
            video_bytes,
            tiles: 3,
            tile_bytes,
            ..rate::Counts::default()
        };
        let line = |a: &TestAgent| {
            let p = a.p.as_ref().unwrap();
            (
                p.counts.clone(),
                rate::rate_line(&p.counts, &p.rate, p.applied),
            )
        };
        let text = format!(
            "RATE target=4000000 applied=4000000 fps=30 step=none frames=1 keys=1 kreq=1 \
             stall_keys=1 drained=0 rebuilds=0 video_bytes={video_bytes} tiles=3 \
             tile_bytes={tile_bytes} tile_dropped=0"
        );
        assert_eq!(line(&a), (want, Some(text)));

        a.housekeep(t0 + 2_100_000).unwrap(); // written, and the counts start again
        a.housekeep(t0 + 2_600_000).unwrap();
        assert!(written(&mut a).is_empty());
        let quiet = rate::Counts {
            since_us: Some(t0 + 2_100_000),
            ..rate::Counts::default()
        };
        assert_eq!(line(&a), (quiet, None));
    }

    /// A bound under the 4 Mbit/s start, by less than 25%, applies at once.
    #[test]
    fn a_start_bound_between_3_and_4_mbit_applies_at_once() {
        let (mut a, _, _) = agent();
        a.begin().unwrap();
        a.handle(&start_with(1, Codec::Vp9, 3_500_000, 30), 10)
            .unwrap();
        assert_eq!(enc_bps(&a), 3_500_000);
        a.tick(20).unwrap();
        assert_eq!(enc_bps(&a), 3_500_000);
    }

    /// Encoders budget for `FPS`, so capture never runs faster than that.
    #[test]
    fn capture_is_never_paced_faster_than_the_encoders_frame_rate() {
        let (mut a, _, _) = agent();
        a.begin().unwrap();
        a.handle(&start_with(1, Codec::Vp9, 20_000_000, 60), 10)
            .unwrap();
        let fastest = Duration::from_micros(1_000_000 / u64::from(FPS));
        assert_eq!(a.tick_period(), fastest);
        a.handle(&start_with(2, Codec::Vp9, 20_000_000, 1_000_000_000), 20)
            .unwrap();
        assert_eq!(a.tick_period(), fastest);
    }

    /// The 50/s cap holds at write time, however much the bridge
    /// has queued and however irregular the loop's drains are.
    #[test]
    fn clipboard_writes_never_pass_50_in_any_second() {
        let (mut a, _, _) = agent();
        let (to_bridge, _inbox) = std::sync::mpsc::sync_channel(1);
        let (outbox, from_bridge) = std::sync::mpsc::sync_channel(200);
        (0..200u8).for_each(|i| outbox.send((0x0402, vec![i])).unwrap());
        let (_reports, pasted) = std::sync::mpsc::sync_channel(1);
        a.set_clip((to_bridge, from_bridge, pasted));
        let (mut at, mut t) = (Vec::new(), 0);
        for step in [1_000, 7_000, 33_000, 990_000, 3, 1_000_000, 2_500].repeat(100) {
            a.drain_clip(t).unwrap();
            at.extend(written(&mut a).iter().map(|_| t));
            t += step;
        }
        assert_eq!(at.len(), 200, "all are written in the end");
        for (i, &t0) in at.iter().enumerate() {
            let n = at[i..].iter().take_while(|&&t| t <= t0 + 1_000_000).count();
            assert!(n <= CLIP_PER_SEC, "{n} written in the second from {t0}");
        }
    }

    /// Writes to the fake jdvd until one matches `done`, or for 5 s.
    #[cfg(unix)]
    fn until(a: &mut TestAgent, done: impl Fn(&(u16, Vec<u8>)) -> bool) -> Vec<(u16, Vec<u8>)> {
        let (end, mut got) = (Instant::now() + Duration::from_secs(5), Vec::new());
        while Instant::now() < end && !got.iter().any(&done) {
            a.drain_clip(io::monotonic_us()).unwrap();
            got.extend(written(a));
            std::thread::sleep(Duration::from_millis(10));
        }
        got
    }

    #[cfg(unix)]
    #[test]
    fn clipboard_both_ways_through_x() {
        use crate::clip_bridge::{CLIP_DATA, CLIP_OFFER, CLIP_REQUEST, TEXT, spawn, tests::*};
        use crate::clipboard::{Reader, tests::*};
        use jdv_proto::control::{ClipData, ClipOffer, ClipRequest, Control};
        let Some((_xvfb, name)) = start_xvfb() else {
            return;
        };
        let (mut a, _, _) = agent();
        a.set_clip(spawn(Some(&name)).unwrap());

        // A copy in X becomes an offer; a request gets data equal to the text, in order.
        let text = "copied ✓".repeat(10_000);
        let _x_app = own(&name, text.clone().into_bytes(), false, false);
        let got = until(&mut a, |g| g.0 == CLIP_OFFER);
        let o = ClipOffer::decode(&got.last().unwrap().1).unwrap();
        assert_eq!((o.id % 2, o.size), (0, 100_000));
        assert_eq!(o.mime, [TEXT]);
        a.handle(&request(o.id), 0).unwrap();
        let mut copied = Vec::new();
        for (ty, b) in until(&mut a, |g| ClipData::decode(&g.1).is_ok_and(|d| d.last)) {
            let d = ClipData::decode(&b).unwrap();
            assert_eq!((ty, d.id, d.offset), (CLIP_DATA, o.id, copied.len() as u64));
            copied.extend(d.data.0);
        }
        assert_eq!(copied, text.as_bytes());

        // A client offer, its data unsolicited, gets a request and becomes pasteable in X.
        let mut x_app = Reader::connect(Some(&name)).unwrap();
        let pasted = "pasted ✓".repeat(5000);
        a.handle(&offer(1, pasted.len() as u64), 0).unwrap();
        for (i, c) in pasted.as_bytes().chunks(32768).enumerate() {
            let last = (i + 1) * 32768 >= pasted.len();
            a.handle(&data(1, (i * 32768) as u64, last, c), 0).unwrap();
        }
        let got = until(&mut a, |g| g.0 == CLIP_REQUEST);
        let r = ClipRequest::decode(&got[0].1).unwrap();
        assert_eq!((r.id, r.mime.as_str()), (1, TEXT));
        assert_eq!(x_app.next(Duration::from_secs(5)).unwrap(), Some(pasted));
        std::thread::sleep(Duration::from_millis(300));
        a.drain_clip(io::monotonic_us()).unwrap();
        assert!(written(&mut a).is_empty(), "the paste is not offered back");
    }

    /// Fake time: jdvd's messages arrive at scripted times, and a wait jumps to the next arrival
    /// or to its deadline. The end of the script closes the channel.
    struct FakeClock {
        now: Now,
        script: VecDeque<(u64, Message)>,
        waits: Rc<Cell<usize>>,
    }
    impl Clock for FakeClock {
        fn now_us(&mut self) -> u64 {
            self.now.get()
        }
        fn recv_until(
            &mut self,
            _: &Receiver<Message>,
            due_us: u64,
        ) -> Result<Message, RecvTimeoutError> {
            self.waits.set(self.waits.get() + 1);
            let now = self.now.get();
            match self.script.front() {
                None => Err(RecvTimeoutError::Disconnected),
                Some(&(at, _)) if at <= due_us.max(now) => {
                    self.now.set(now.max(at));
                    Ok(self.script.pop_front().unwrap().1)
                }
                Some(_) => {
                    self.now.set(now.max(due_us));
                    Err(RecvTimeoutError::Timeout)
                }
            }
        }
        fn sleep_until(&mut self, due_us: u64) {
            self.now.set(self.now.get().max(due_us));
        }
    }

    /// Records the fake time of each injected pointer move.
    struct Pointer(Now, Rc<RefCell<Vec<u64>>>);
    impl Injector for Pointer {
        fn key(&mut self, _: &str, _: bool) -> Result<bool, Box<dyn std::error::Error>> {
            Ok(true)
        }
        fn motion(&mut self, _: i16, _: i16) -> Result<(), Box<dyn std::error::Error>> {
            self.1.borrow_mut().push(self.0.get());
            Ok(())
        }
        fn button(&mut self, _: u8, _: bool) -> Result<(), Box<dyn std::error::Error>> {
            Ok(())
        }
        fn wheel(
            &mut self,
            _: i32,
            _: i32,
            _: jdv_proto::input::WheelMode,
        ) -> Result<(), Box<dyn std::error::Error>> {
            Ok(())
        }
    }

    fn pointer() -> Message {
        let p = jdv_proto::input::PointerMove {
            monitor_id: 0,
            x: 1,
            y: 2,
        };
        msg(0x0301, p.encode().unwrap())
    }
    fn shutdown() -> Message {
        msg(0x7F03, vec![])
    }

    struct Timed {
        a: TestAgent,
        now: Now,
        injected: Rc<RefCell<Vec<u64>>>,
        waits: Rc<Cell<usize>>,
    }

    /// An agent on the fake clock, after `begin`, whose captures take `cost_us` each.
    fn timed(cost_us: u64, script: Vec<(u64, Message)>) -> Timed {
        let (mut a, _, _) = agent();
        let now = a.src.now.clone();
        a.src.cost_us = cost_us;
        a.src.limit = 200; // a loop that never serves `rx` fails instead of hanging
        let (injected, waits) = (Rc::default(), Rc::default());
        a.set_input(Box::new(Pointer(now.clone(), Rc::clone(&injected))));
        a.set_clock(Box::new(FakeClock {
            now: now.clone(),
            script: script.into(),
            waits: Rc::clone(&waits),
        }));
        a.begin().unwrap();
        a.src.at.clear();
        Timed {
            a,
            now,
            injected,
            waits,
        }
    }
    fn run(t: &mut Timed) -> Result<bool, String> {
        let (_tx, rx) = std::sync::mpsc::channel();
        t.a.run(&rx)
    }
    /// The shortest gap between two captures.
    fn min_gap(at: &[u64]) -> u64 {
        at.windows(2).map(|w| w[1] - w[0]).min().unwrap()
    }

    /// Ticks that overrun their period still serve every message
    /// queued meanwhile before the next capture.
    #[test]
    fn overrunning_ticks_still_serve_messages_before_the_next_capture() {
        let script = vec![
            (0, start(1, Codec::Vp9)),
            (10_000, pointer()),
            (120_000, shutdown()),
        ];
        let mut t = timed(50_000, script); // captures take 50 ms against a 33 ms period
        t.a.src.limit = 10;
        assert_eq!(run(&mut t), Ok(true), "shutdown served, not starved");
        let at = &t.a.src.at;
        let injected = t.injected.borrow()[0];
        assert!(
            at.iter().any(|&c| c > injected),
            "injected before a capture"
        );
        assert!(at.iter().all(|&c| c < 120_000), "no capture after shutdown");
    }

    #[test]
    fn a_pointer_arriving_mid_tick_is_injected_before_the_deadline() {
        let script = vec![
            (0, start(1, Codec::Vp9)),
            (10_000, pointer()),
            (100_000, shutdown()),
        ];
        let mut t = timed(0, script);
        assert_eq!(run(&mut t), Ok(true));
        assert_eq!(*t.injected.borrow(), [10_000], "on arrival");
        assert_eq!(t.a.src.at[..2], [0, 33_333], "the deadline kept");
    }

    /// The first capture after the input is at most 4 ms later, and never before 4 ms when
    /// the period allows it: 2 ms before the deadline, and while captures overrun the period.
    #[test]
    fn a_capture_follows_within_4_ms_of_input() {
        for (cost_us, input_us) in [(0, 31_333), (40_000, 45_000)] {
            let script = vec![
                (0, start(1, Codec::Vp9)),
                (input_us, pointer()),
                (300_000, shutdown()),
            ];
            let mut t = timed(cost_us, script);
            assert_eq!(run(&mut t), Ok(true));
            let injected = t.injected.borrow()[0];
            let next = t.a.src.at.iter().find(|&&c| c > injected);
            assert_eq!(next, Some(&(injected + 4_000)), "cost {cost_us}");
        }
    }

    /// Input at 1 kHz for 2 s neither raises captures above max_fps (and `FPS`) nor holds
    /// them off.
    #[test]
    fn captures_never_exceed_max_fps() {
        for (max_fps, period) in [(10, 100_000), (60, 33_333)] {
            let mut script = vec![(0, start_with(1, Codec::Vp9, 20_000_000, max_fps))];
            script.extend((1..2_000).map(|ms| (ms * 1_000, pointer())));
            script.push((2_000_000, shutdown()));
            let mut t = timed(0, script);
            assert_eq!(run(&mut t), Ok(true));
            let at = &t.a.src.at;
            assert!(min_gap(at) >= period, "max_fps {max_fps}");
            assert!(
                at.len() as u64 >= 2_000_000 / (period + 4_000),
                "not held off"
            );
        }
    }

    /// The rate controller's 5 fps floor (150 kbit/s bound) holds against input every 7 ms.
    #[test]
    fn at_a_rate_controlled_5_fps_input_never_brings_captures_within_200_ms() {
        let mut script = vec![(0, start_with(1, Codec::Vp9, 150_000, 30))];
        script.extend((1..=427).map(|i| (i * 7_000, pointer())));
        script.push((3_000_000, shutdown()));
        let mut t = timed(0, script);
        assert_eq!(run(&mut t), Ok(true));
        assert_eq!(t.a.tick_period(), Duration::from_millis(200));
        assert_eq!(t.injected.borrow().len(), 427);
        assert!(min_gap(&t.a.src.at) >= 200_000);
    }

    /// The followers' name goes out as `input_desktop` inside an epoch only,
    /// and again after each `start`, whatever it is.
    #[test]
    fn input_desktop_goes_out_inside_an_epoch_only() {
        let (mut a, _, _) = agent();
        let desktops = crate::win_source::Desktops::default();
        a.set_desktops(Box::new(desktops.clone()));
        a.begin().unwrap();
        written(&mut a);
        desktops.on_name(Ok("Default"));
        a.tell_desktop(0).unwrap();
        assert!(written(&mut a).is_empty(), "no epoch");
        a.handle(&start(1, Codec::Vp9), 10).unwrap();
        written(&mut a);
        desktops.on_name(Ok("Default"));
        a.tell_desktop(20).unwrap();
        let name = InputDesktop {
            name: "Default".into(),
        };
        assert_eq!(written(&mut a), [(0x7F13, name.encode())]);
        a.tell_desktop(30).unwrap();
        assert!(written(&mut a).is_empty(), "once");
        // After `pause`, nothing goes out, a new name included.
        a.handle(&msg(0x7F02, vec![]), 40).unwrap();
        written(&mut a);
        desktops.on_name(Ok("Winlogon"));
        a.tell_desktop(50).unwrap();
        assert!(written(&mut a).is_empty(), "paused");
    }

    /// Paused, the loop waits a period at a time for 5 s and captures nothing.
    #[test]
    fn a_paused_agent_still_blocks() {
        let mut t = timed(0, vec![(5_000_000, shutdown())]);
        assert_eq!(run(&mut t), Ok(true));
        assert!(t.a.src.at.is_empty());
        assert!(t.waits.get() <= 5_000_000 / 33_333 + 2, "{}", t.waits.get());
        assert_eq!(t.now.get(), 5_000_000);
    }

    #[test]
    fn shutdown_still_returns_at_once() {
        // Running and paused, it returns when shutdown arrives, without waiting for the deadline.
        for script in [
            vec![(0, start(1, Codec::Vp9)), (50_000, shutdown())],
            vec![(50_000, shutdown())],
        ] {
            let mut t = timed(0, script);
            assert_eq!(run(&mut t), Ok(true));
            assert_eq!(t.now.get(), 50_000);
            assert!(t.a.src.at.iter().all(|&c| c < 50_000));
        }
        // On the real clock: a queued shutdown ends a running agent before its next tick; a
        // closed channel ends it with false.
        let (mut a, _, _) = agent();
        a.begin().unwrap();
        a.handle(&start(1, Codec::Vp9), io::monotonic_us()).unwrap();
        let captures = a.src.captures;
        let (tx, rx) = std::sync::mpsc::channel();
        tx.send(shutdown()).unwrap();
        assert_eq!(a.run(&rx), Ok(true));
        assert_eq!(a.src.captures, captures);
        let (mut a, _, _) = agent();
        drop(tx);
        assert_eq!(a.run(&rx), Ok(false));
    }

    /// An agent on the fake clock from `t0`, its screen changing only at `damage`.
    fn damaged(t0: u64, damage: Option<Vec<u64>>, script: Vec<(u64, Message)>) -> Timed {
        let mut t = timed(0, script);
        t.now.set(t0);
        t.a.src.damage_at = damage.map(VecDeque::from);
        t
    }
    /// The video frames written so far.
    fn frames(a: &mut TestAgent) -> Vec<Vec<u8>> {
        let got = written(a).into_iter();
        got.filter(|g| g.0 == 0x0100).map(|g| g.1).collect()
    }

    #[test]
    fn damage_after_the_minimum_interval_is_captured_within_3_ms() {
        let damage = vec![100_000, 250_500, 401_700, 700_001, 733_400];
        let script = vec![(0, start(1, Codec::Vp9)), (1_000_000, shutdown())];
        let mut t = damaged(0, Some(damage.clone()), script);
        assert_eq!(run(&mut t), Ok(true));
        let at = &t.a.src.at;
        assert_eq!(
            at.len(),
            1 + damage.len(),
            "start, then one per change: {at:?}"
        );
        for (d, c) in damage.iter().zip(&at[1..]) {
            assert!(
                (*d..=d + 3_000).contains(c),
                "damage at {d}, captured at {c}"
            );
        }
        assert_eq!(frames(&mut t.a).len(), 1 + damage.len());
    }

    /// One capture a period, at max_fps (30) and at the rate controller's 5 fps floor.
    #[test]
    fn continuous_damage_is_captured_once_a_period() {
        for (bound, period) in [(20_000_000, 33_333), (150_000, 200_000)] {
            let script = vec![
                (0, start_with(1, Codec::Vp9, bound, 30)),
                (999_999, shutdown()),
            ];
            let mut t = damaged(0, None, script);
            assert_eq!(run(&mut t), Ok(true));
            let at = &t.a.src.at;
            assert_eq!(at.len() as u64, 999_999 / period + 1, "bound {bound}");
            assert!(at.windows(2).all(|w| w[1] - w[0] == period), "{at:?}");
        }
    }

    #[test]
    fn a_static_screen_captures_nothing_for_1_s() {
        let script = vec![(0, start(1, Codec::Vp9)), (1_000_000, shutdown())];
        let mut t = damaged(0, Some(vec![]), script);
        assert_eq!(run(&mut t), Ok(true));
        assert_eq!(t.a.src.at, [0], "only start's capture");
        assert_eq!(frames(&mut t.a).len(), 1);
    }

    /// A static screen on the fake clock, resized to `w`×`h` at each `(at, (w, h))`, until 1 s:
    /// each `layout_report`'s time (its frame's capture time) and size. Every frame fits the
    /// report before it, and a report's first frame is a keyframe of the full screen (bar the
    /// first epoch's, which carries `resume`'s damage).
    fn reports_for(changes: &[(u64, (u64, u64))]) -> Vec<(u64, (u32, u32))> {
        let mut script = vec![(0, start(1, Codec::Vp9))];
        script.extend(
            changes
                .iter()
                .map(|&(at, (w, h))| (at, resize_msg(0, w, h))),
        );
        script.push((1_000_000, shutdown()));
        let mut t = damaged(0, Some(vec![]), script);
        let size = t.a.src.size.clone();
        with_resizer(&mut t.a, &size, false);
        assert_eq!(run(&mut t), Ok(true));
        let (mut reports, mut geometry, mut fresh) = (Vec::new(), (0, 0), false);
        for (ty, body) in written(&mut t.a) {
            if ty == 0x7F10 {
                (geometry, fresh) = (layout(&body), true);
            } else if ty == 0x0100 {
                let f = video(&body);
                let (w, h) = geometry;
                let fits = |r: &jdv_proto::media::Region| {
                    u32::from(r.x) + u32::from(r.w) <= w && u32::from(r.y) + u32::from(r.h) <= h
                };
                assert!(
                    f.regions.iter().all(fits),
                    "frame {} past {w}x{h}",
                    f.frame_seq
                );
                if std::mem::take(&mut fresh) {
                    let full = crate::region(0, 0, w as u16, h as u16);
                    let key = f.keyframe && (f.frame_seq == 0 || f.regions == [full]);
                    assert!(key, "frame {} after a report: {f:?}", f.frame_seq);
                    reports.push((f.capture_us, geometry));
                }
            }
        }
        assert!(!fresh, "a report without its frame");
        reports
    }

    /// At most 10 `layout_report`s a second, and none behind its frames.
    #[test]
    fn three_size_changes_30_ms_apart_report_100_ms_apart_ending_at_the_last() {
        let changes = [
            (500_000, (200, 100)),
            (530_000, (300, 150)),
            (560_000, (128, 64)),
        ];
        let reports = reports_for(&changes);
        assert!(
            reports.windows(2).all(|w| w[1].0 - w[0].0 >= 100_000),
            "{reports:?}"
        );
        assert_eq!(reports.last().unwrap().1, (128, 64), "{reports:?}");
    }

    #[test]
    fn a_single_size_change_reports_at_once() {
        let reports = reports_for(&[(500_000, (200, 100))]);
        assert_eq!(reports, [(0, (64, 32)), (500_000, (200, 100))]);
    }

    /// A cursor that changes at `at` on the fake clock; records when `poll` returned it.
    struct FakeCursor {
        now: Now,
        at: u64,
        sent: Rc<Cell<Option<u64>>>,
    }
    impl CursorSource for FakeCursor {
        fn poll(&mut self) -> Result<Option<Vec<u8>>, String> {
            let now = self.now.get();
            if now < self.at || self.sent.get().is_some() {
                return Ok(None);
            }
            self.sent.set(Some(now));
            Ok(Some(vec![1]))
        }
        fn reset(&mut self) {}
    }

    #[test]
    fn on_a_static_screen_a_cursor_change_is_sent_within_a_period() {
        let script = vec![(0, start(1, Codec::Vp9)), (1_000_000, shutdown())];
        let mut t = damaged(0, Some(vec![]), script);
        let sent = Rc::new(Cell::new(None));
        let (now, at) = (t.now.clone(), 500_000);
        let cursor = FakeCursor {
            now,
            at,
            sent: Rc::clone(&sent),
        };
        t.a.set_cursor(Box::new(cursor));
        assert_eq!(run(&mut t), Ok(true));
        let s = sent.get().expect("cursor sent");
        assert!(
            (at..=at + 33_333).contains(&s),
            "changed at {at}, sent at {s}"
        );
        let cursors = written(&mut t.a)
            .iter()
            .filter(|g| g.0 == TYPE_CURSOR)
            .count();
        assert_eq!(cursors, 1);
        assert_eq!(t.a.src.at, [0], "no capture for the cursor");
    }

    /// Frames' send times are on the real clock, so this fake clock starts there.
    #[test]
    fn on_a_static_screen_an_unacked_frame_still_trips_the_stall_keyframe() {
        let t0 = io::monotonic_us();
        let stall = t0 + crate::send::STALL_US;
        let script = vec![(t0, start(1, Codec::Vp9)), (stall + 50_000, shutdown())];
        let mut t = damaged(t0, Some(vec![]), script);
        assert_eq!(run(&mut t), Ok(true));
        let at = &t.a.src.at;
        assert!(at.len() >= 2 && at[0] == t0, "{at:?}");
        assert!(
            (stall..stall + 50_000).contains(&at[1]),
            "{} after t0",
            at[1] - t0
        );
        let f = frames(&mut t.a);
        assert!(video(&f[1]).keyframe);
    }

    #[test]
    fn a_keyframe_request_on_a_static_screen_still_sends_one_frame() {
        let script = vec![
            (0, start(1, Codec::Vp9)),
            (500_000, msg(0x7F04, vec![0, 0])),
            (1_000_000, shutdown()),
        ];
        let mut t = damaged(0, Some(vec![]), script);
        assert_eq!(run(&mut t), Ok(true));
        let at = &t.a.src.at;
        assert_eq!(at.len(), 2, "{at:?}");
        assert!((500_000..=503_000).contains(&at[1]));
        let f = frames(&mut t.a);
        assert_eq!(f.len(), 2);
        assert!(video(&f[1]).keyframe);
    }

    /// Input that damaged nothing on a static screen
    /// leaves no stale settle behind, so later input still delays the capture of its damage by
    /// 4 ms.
    #[test]
    fn input_after_undamaging_input_on_a_static_screen_still_waits_4_ms() {
        let script = vec![
            (0, start(1, Codec::Vp9)),
            (100_000, pointer()), // damages nothing
            (500_000, pointer()), // its damage follows half a millisecond later
            (1_000_000, shutdown()),
        ];
        let mut t = damaged(0, Some(vec![500_500]), script);
        assert_eq!(run(&mut t), Ok(true));
        assert_eq!(*t.injected.borrow(), [100_000, 500_000]);
        assert_eq!(t.a.src.at, [0, 504_000], "4 ms after the second input");
    }

    /// `start` at 10 fps, so the per-period work runs every 100 ms from the start's capture.
    fn start10(epoch: u64) -> Message {
        start_with(epoch, Codec::Vp9, 20_000_000, 10)
    }
    fn tile_dropped(body: &[u8]) -> Message {
        msg(0x7F06, body.to_vec())
    }
    /// A fresh agent on the fake clock, its screen `size` (noisy or flat) changing only at
    /// `damage`, serving `script` until a shutdown at `end`: what it wrote and its capture times.
    fn run_until(
        end: u64,
        size: (u16, u16),
        noisy: bool,
        damage: Vec<u64>,
        mut script: Vec<(u64, Message)>,
    ) -> (Vec<(u16, Vec<u8>)>, Vec<u64>) {
        script.push((end, shutdown()));
        let mut t = damaged(0, Some(damage), script);
        t.a.src.size.set(size);
        t.a.src.noisy = noisy;
        assert_eq!(run(&mut t), Ok(true));
        assert_eq!(t.a.tick_period(), Duration::from_millis(100));
        (written(&mut t.a), t.a.src.at.clone())
    }
    /// The `tile`s among `got`, as `(tile_seq, frame_seq, x, y, w, h)`.
    #[cfg(not(feature = "tiles-off"))]
    fn tile_rows(got: &[(u16, Vec<u8>)]) -> Vec<(u64, u64, u16, u16, u16, u16)> {
        let row = |b: &[u8]| {
            let t = Tile::decode(b).unwrap();
            (t.tile_seq, t.frame_seq, t.x, t.y, t.w, t.h)
        };
        got.iter()
            .filter(|g| g.0 == TYPE_TILE)
            .map(|g| row(&g.1))
            .collect()
    }

    /// Noisy damage goes as video; once that is acked, its tile is refined from
    /// the kept frame 500 ms after the change, not 1 ms sooner, without another capture.
    #[cfg(not(feature = "tiles-off"))]
    #[test]
    fn noisy_damage_is_video_then_refined_500_ms_later_without_a_capture() {
        let script = || vec![(0, start10(1)), (10_000, ack(0, 0)), (110_000, ack(1, 0))];
        let (early, _) = run_until(599_999, (64, 32), true, vec![100_000], script());
        assert!(tile_rows(&early).is_empty(), "not before 500 ms");
        let (got, at) = run_until(600_001, (64, 32), true, vec![100_000], script());
        let videos = got.iter().filter(|g| g.0 == 0x0100).count();
        assert_eq!(videos, 2, "the keyframe and the noisy damage");
        assert_eq!(tile_rows(&got), [(0, 1, 0, 0, 64, 32)]);
        assert_eq!(at, [0, 100_000], "no capture for the refinement");
    }

    /// A keyframe's 10x7 tiles are refined 64 in one period, the rest in the next.
    #[cfg(not(feature = "tiles-off"))]
    #[test]
    fn a_keyframes_screen_is_refined_at_most_64_tiles_a_period() {
        let script = || vec![(0, start10(1)), (10_000, ack(0, 0))];
        let first = tile_rows(&run_until(500_001, (640, 448), false, vec![], script()).0);
        assert_eq!(first.len(), 64);
        let all = tile_rows(&run_until(600_001, (640, 448), false, vec![], script()).0);
        assert_eq!((all.len(), &all[..64]), (70, &first[..]));
        let mut rects: Vec<_> = all.iter().map(|r| (r.2, r.3, r.4, r.5)).collect();
        rects.sort_unstable();
        rects.dedup();
        assert_eq!(rects.len(), 70, "each tile once");
        assert!(all.iter().all(|r| (r.1, r.4, r.5) == (0, 64, 64)));
    }

    /// A 640x448 screen of noise is refined under the per-period byte cap: over
    /// at least four periods, none writing more than 17 tiles, each of the 70 tiles once. With
    /// the credit, a period's allowance at the 4 Mbit/s start is about 50 KB, so it takes more
    /// periods than the byte cap alone's eight.
    #[cfg(not(feature = "tiles-off"))]
    #[test]
    fn a_noise_screen_is_refined_under_the_byte_cap() {
        let tiles_by = |end: u64| {
            let script = vec![(0, start10(1)), (10_000, ack(0, 0)), (end, shutdown())];
            let mut t = damaged(0, Some(vec![]), script);
            t.a.src.size.set((640, 448));
            t.a.src.random = true;
            assert_eq!(run(&mut t), Ok(true));
            tile_rows(&written(&mut t.a))
        };
        let runs: Vec<_> = (0..24).map(|k| tiles_by(500_001 + k * 100_000)).collect();
        let mut per_tick = vec![runs[0].len()];
        per_tick.extend(runs.windows(2).map(|w| w[1].len() - w[0].len()));
        assert!(per_tick.iter().all(|&n| n <= 17), "{per_tick:?}");
        assert!(
            per_tick.iter().filter(|&&n| n > 0).count() >= 4,
            "{per_tick:?}"
        );
        let all = runs.last().unwrap();
        let mut rects: Vec<_> = all.iter().map(|r| (r.2, r.3, r.4, r.5)).collect();
        rects.sort_unstable();
        rects.dedup();
        assert_eq!((all.len(), rects.len()), (70, 70), "{per_tick:?}");
    }

    /// A static 640x448 noise screen under a start bounded at 250 kbit/s, its keyframe acked,
    /// shut down at `end`: each tile written as `((x, y, w, h), body length)`.
    fn floor_tiles(end: u64) -> Vec<((u16, u16, u16, u16), usize)> {
        let start = start_with(1, Codec::Vp9, 250_000, 30);
        let script = vec![(0, start), (10_000, ack(0, 0)), (end, shutdown())];
        let mut t = damaged(0, Some(vec![]), script);
        t.a.src.size.set((640, 448));
        t.a.src.random = true;
        assert_eq!(run(&mut t), Ok(true));
        let tile = |b: Vec<u8>| {
            let t = Tile::decode(&b).unwrap();
            ((t.x, t.y, t.w, t.h), b.len())
        };
        let got = written(&mut t.a).into_iter();
        got.filter(|g| g.0 == TYPE_TILE)
            .map(|g| tile(g.1))
            .collect()
    }

    /// At the 250 kbit/s floor a keyframe's refinement takes no more than the
    /// video's budget: 10 s of it plus one tile in 10 s, and every tile once in the end.
    #[cfg(not(feature = "tiles-off"))]
    #[test]
    fn refinement_at_the_floor_stays_inside_the_video_budget() {
        let ten = floor_tiles(10_000_000);
        let bytes: usize = ten.iter().map(|t| t.1).sum();
        let one = ten.iter().map(|t| t.1).max().unwrap();
        let n = ten.len();
        assert!(
            bytes <= 10 * 250_000 / 8 + one,
            "{bytes} bytes in {n} tiles"
        );
        let all = floor_tiles(60_000_000);
        let mut rects: Vec<_> = all.iter().map(|t| t.0).collect();
        rects.sort_unstable();
        rects.dedup();
        assert_eq!((all.len(), rects.len()), (70, 70));
    }

    /// Under a 20 Mbit/s bound, at the 4 Mbit/s start, the credit builds up to half a second of
    /// the target, 250,000 bytes, just under the byte cap's 256 KiB.
    #[cfg(not(feature = "tiles-off"))]
    #[test]
    fn at_the_4_mbit_start_the_credit_stops_at_half_a_second_of_it() {
        let script = vec![
            (0, start10(1)),
            (10_000, ack(0, 0)),
            (2_000_000, shutdown()),
        ];
        let mut t = damaged(0, Some(vec![]), script);
        assert_eq!(run(&mut t), Ok(true));
        assert_eq!(tile_rows(&written(&mut t.a)).len(), 1, "the screen refined");
        assert_eq!(t.a.refine_credit, 250_000);
    }

    /// At 250 kbit/s the credit stops at half a second of the target, 15,625 bytes, and a tile
    /// bigger than that still goes.
    #[cfg(not(feature = "tiles-off"))]
    #[test]
    fn at_the_floor_the_credit_stops_at_half_a_second_of_the_target() {
        let start = start_with(1, Codec::Vp9, 250_000, 30);
        let script = vec![(0, start), (10_000, ack(0, 0)), (3_000_000, shutdown())];
        let mut t = damaged(0, Some(vec![]), script);
        t.a.src.size.set((128, 128));
        t.a.src.random = true;
        assert_eq!(run(&mut t), Ok(true));
        assert_eq!(tile_rows(&written(&mut t.a)).len(), 4, "the screen refined");
        assert_eq!(t.a.refine_credit, 15_625);
    }

    /// The rectangle at (0, 0) changes before every capture and goes as video, each frame acked
    /// 150 ms after it is sent, so one is always in flight. A rectangle changed once elsewhere
    /// is still refined 500 ms after its change, citing the frame then in flight, and the
    /// rectangle at (0, 0) never is.
    #[cfg(not(feature = "tiles-off"))]
    #[test]
    fn a_change_is_refined_while_other_video_is_always_in_flight() {
        let mut script = vec![(0, start10(1))];
        script.extend((0..12).map(|k| (k * 100_000 + 150_000, ack(k, 0))));
        script.push((900_001, shutdown()));
        let mut t = damaged(0, None, script);
        t.a.src.size.set((640, 128));
        t.a.src.noisy = true;
        let b = Rect {
            x: 300,
            y: 70,
            w: 8,
            h: 8,
        };
        t.a.src.once = vec![(250_000, b)];
        assert_eq!(run(&mut t), Ok(true));
        let rows = tile_rows(&written(&mut t.a));
        let at = |x, y| {
            rows.iter()
                .filter(|r| (r.2, r.3) == (x, y))
                .collect::<Vec<_>>()
        };
        assert_eq!(at(256, 64), [&(rows.len() as u64 - 1, 7, 256, 64, 64, 64)]);
        assert!(at(0, 0).is_empty(), "{rows:?}");
        assert_eq!(rows.len(), 19, "the keyframe's other tiles at 500 ms");
    }

    /// A keyframe in flight covers the screen: nothing is refined until it is acked.
    #[cfg(not(feature = "tiles-off"))]
    #[test]
    fn a_keyframe_in_flight_holds_refinement_until_its_ack() {
        let script = || vec![(0, start10(1)), (700_000, ack(0, 0))];
        let (early, _) = run_until(699_999, (64, 32), false, vec![], script());
        assert!(tile_rows(&early).is_empty(), "not under the keyframe");
        let (got, _) = run_until(800_001, (64, 32), false, vec![], script());
        assert_eq!(tile_rows(&got), [(0, 0, 0, 0, 64, 32)]);
    }

    /// With `tiles-off` the floor's noise screen gets no tile.
    #[cfg(feature = "tiles-off")]
    #[test]
    fn tiles_off_refines_nothing_at_the_floor() {
        assert!(floor_tiles(10_000_000).is_empty());
    }

    /// `tile_dropped` naming a written tile re-sends its rect once, 500 ms later,
    /// under a new `tile_seq`; a 7-byte body changes nothing.
    #[cfg(not(feature = "tiles-off"))]
    #[test]
    fn a_dropped_tile_is_resent_once_500_ms_later_and_a_short_report_is_ignored() {
        let script = |body: &[u8]| {
            let drop = tile_dropped(body);
            vec![(0, start10(1)), (10_000, ack(0, 0)), (600_000, drop)]
        };
        let (seq0, first) = (0u64.to_le_bytes(), (0, 0, 0, 0, 64, 32));
        let (got, _) = run_until(1_099_999, (64, 32), false, vec![], script(&seq0));
        assert_eq!(
            tile_rows(&got),
            [first],
            "refined at 500 ms, not yet re-sent"
        );
        let (got, at) = run_until(2_000_000, (64, 32), false, vec![], script(&seq0));
        assert_eq!(tile_rows(&got), [first, (1, 0, 0, 0, 64, 32)]);
        assert_eq!(at, [0], "no capture for either");
        let (got, _) = run_until(2_000_000, (64, 32), false, vec![], script(&seq0[..7]));
        assert_eq!(tile_rows(&got), [first]);
    }

    /// `tile_seq` keeps rising across epochs; each tile cites its epoch's frame.
    #[cfg(not(feature = "tiles-off"))]
    #[test]
    fn a_second_starts_first_tile_has_a_higher_tile_seq() {
        let script = vec![
            (0, start10(1)),
            (10_000, ack(0, 0)),
            (650_000, start10(2)),
            (660_000, ack(1, 0)),
        ];
        let (got, _) = run_until(1_400_000, (64, 32), false, vec![], script);
        let seqs: Vec<_> = tile_rows(&got).iter().map(|r| (r.0, r.1)).collect();
        assert_eq!(seqs, [(0, 0), (1, 1)]);
    }

    /// With `tiles-off` nothing is refined or re-sent, and damage goes as video.
    #[cfg(feature = "tiles-off")]
    #[test]
    fn tiles_off_writes_no_tile() {
        let seq0 = 0u64.to_le_bytes();
        let script = vec![
            (0, start10(1)),
            (10_000, ack(0, 0)),
            (200_000, tile_dropped(&seq0)),
        ];
        let (got, _) = run_until(2_000_000, (64, 32), false, vec![100_000], script);
        assert!(got.iter().all(|g| g.0 != TYPE_TILE));
        assert_eq!(got.iter().filter(|g| g.0 == 0x0100).count(), 2);
    }

    type Log = Rc<RefCell<Vec<(u64, String)>>>;

    /// Records each injected key and pointer move with its fake time.
    struct Keys(Now, Log);
    impl Keys {
        fn log(&self, s: String) {
            self.1.borrow_mut().push((self.0.get(), s));
        }
    }
    impl Injector for Keys {
        fn key(&mut self, code: &str, down: bool) -> Result<bool, Box<dyn std::error::Error>> {
            self.log(format!("{code} {}", if down { "down" } else { "up" }));
            Ok(true)
        }
        fn motion(&mut self, x: i16, _: i16) -> Result<(), Box<dyn std::error::Error>> {
            self.log(format!("move {x}"));
            Ok(())
        }
        fn button(&mut self, _: u8, _: bool) -> Result<(), Box<dyn std::error::Error>> {
            Ok(())
        }
        fn wheel(
            &mut self,
            _: i32,
            _: i32,
            _: jdv_proto::input::WheelMode,
        ) -> Result<(), Box<dyn std::error::Error>> {
            Ok(())
        }
    }

    /// Records each `client_alive` and repeat with its fake time; one repeat is due at `.2`.
    struct Repeats(Now, Log, Option<u64>);
    impl Injector for Repeats {
        fn key(&mut self, _: &str, _: bool) -> Result<bool, Box<dyn std::error::Error>> {
            Ok(true)
        }
        fn motion(&mut self, _: i16, _: i16) -> Result<(), Box<dyn std::error::Error>> {
            Ok(())
        }
        fn button(&mut self, _: u8, _: bool) -> Result<(), Box<dyn std::error::Error>> {
            Ok(())
        }
        fn wheel(
            &mut self,
            _: i32,
            _: i32,
            _: jdv_proto::input::WheelMode,
        ) -> Result<(), Box<dyn std::error::Error>> {
            Ok(())
        }
        fn client_alive(&mut self) {
            self.1.borrow_mut().push((self.0.get(), "alive".into()));
        }
        fn repeat_due(&self) -> Option<u64> {
            self.2
        }
        fn repeat(&mut self) {
            if self.2.is_some_and(|due| self.0.get() >= due) {
                self.2 = None;
                self.1.borrow_mut().push((self.0.get(), "repeat".into()));
            }
        }
    }

    /// Each `client_alive` and relayed `ack` reaches the injector, and the loop
    /// wakes for a key repeat at its due time, between captures.
    #[test]
    fn the_loop_wakes_for_a_repeat_and_passes_on_client_messages() {
        let script = vec![
            (0, start(1, Codec::Vp9)),
            (10_000, ack(0, 0)),
            (12_000, msg(0x7F0A, vec![])),
            (100_000, shutdown()),
        ];
        let mut t = timed(0, script);
        let log = Log::default();
        let inj = Repeats(t.now.clone(), Rc::clone(&log), Some(20_000));
        t.a.set_input(Box::new(inj));
        assert_eq!(run(&mut t), Ok(true));
        let want = [(10_000, "alive"), (12_000, "alive"), (20_000, "repeat")];
        assert_eq!(*log.borrow(), want.map(|(t, s)| (t, s.to_string())));
    }

    use crate::clip_bridge::Pasted;
    use crate::clip_bridge::tests::{data, marked};
    use std::sync::mpsc::{SyncSender, sync_channel};

    /// An agent on the fake clock with `Keys` and a stand-in bridge: the agent, the log, the
    /// sender of its paste reports, and the bridge's inbox, kept so chunks are handed over.
    struct Pasting {
        t: Timed,
        log: Log,
        reports: SyncSender<Pasted>,
        _inbox: Receiver<Message>,
    }
    fn pasting(script: Vec<(u64, Message)>) -> Pasting {
        let mut t = timed(0, script);
        let log = Log::default();
        t.a.set_input(Box::new(Keys(t.now.clone(), Rc::clone(&log))));
        let (to_bridge, _inbox) = sync_channel(64);
        let (_, from_bridge) = sync_channel(1);
        let (reports, pasted) = sync_channel(4);
        t.a.set_clip((to_bridge, from_bridge, pasted));
        Pasting {
            t,
            log,
            reports,
            _inbox,
        }
    }
    impl Pasting {
        fn handle(&mut self, m: Message) {
            self.t.a.handle(&m, self.t.now.get()).unwrap();
        }
        /// Sends the bridge's report, then lets the agent read it.
        fn report(&mut self, id: u64, owned: bool) {
            self.reports.send(Pasted { id, owned }).unwrap();
            self.t.a.poll_paste(self.t.now.get());
        }
        /// What was injected since the last call.
        fn took(&mut self) -> Vec<String> {
            self.log.borrow_mut().drain(..).map(|e| e.1).collect()
        }
    }
    fn key(code: &str, pressed: bool) -> Message {
        let k = Key {
            monitor_id: 0,
            pressed,
            mods: 0,
            code,
        };
        msg(0x0300, k.encode().unwrap())
    }
    fn moved(x: i32) -> Message {
        let p = jdv_proto::input::PointerMove {
            monitor_id: 0,
            x,
            y: 0,
        };
        msg(0x0301, p.encode().unwrap())
    }
    const CTRL_V: [&str; 4] = ["ControlLeft down", "KeyV down", "KeyV up", "ControlLeft up"];

    /// spec/local-channel.md §3.1: input after a marked chunk waits for the outcome, then
    /// follows the keystroke; an outcome for another transfer changes nothing.
    #[test]
    fn an_owned_paste_presses_ctrl_v_then_the_held_input() {
        let mut p = pasting(vec![]);
        p.handle(marked(1, 0, true, b"hi"));
        p.handle(moved(7));
        p.report(3, true);
        assert!(p.took().is_empty(), "held, and another id ignored");
        p.report(1, true);
        assert_eq!(p.took(), [&CTRL_V[..], &["move 7"]].concat());
        p.handle(moved(8));
        assert_eq!(p.took(), ["move 8"], "no longer held");
    }

    /// §3.1: a held Control is used as is, Shift and Alt are lifted around V and pressed again,
    /// Meta stays up. Each case pastes twice, so the second shows the state the first left.
    #[test]
    fn the_keystroke_works_around_held_modifiers() {
        let v = ["KeyV down", "KeyV up"];
        let shift = [
            "ControlLeft down",
            "ShiftLeft up",
            v[0],
            v[1],
            "ShiftLeft down",
        ];
        let shift = [&shift[..], &["ControlLeft up"]].concat();
        let meta = [
            "ControlLeft down",
            "MetaLeft up",
            v[0],
            v[1],
            "ControlLeft up",
        ];
        for (held, first, second) in [
            ("ControlLeft", v.to_vec(), v.to_vec()),
            ("ShiftLeft", shift.clone(), shift),
            ("MetaLeft", meta.to_vec(), CTRL_V.to_vec()),
        ] {
            let mut p = pasting(vec![]);
            p.handle(key(held, true));
            p.took();
            for (id, want) in [(1, first), (3, second)] {
                p.handle(marked(id, 0, true, b"hi"));
                p.report(id, true);
                assert_eq!(p.took(), want, "{held} down, paste {id}");
            }
        }
    }

    /// §3.1: a newer marked chunk ends the pending paste without a keystroke.
    #[test]
    fn a_second_marked_chunk_ends_the_first_without_v() {
        let mut p = pasting(vec![]);
        p.handle(marked(1, 0, true, b"a"));
        p.handle(moved(1));
        p.handle(marked(3, 0, true, b"b"));
        assert_eq!(p.took(), ["move 1"], "the first's held input, no V");
        p.handle(moved(2));
        p.report(1, true);
        assert!(p.took().is_empty(), "the first's outcome is ignored");
        p.report(3, true);
        assert_eq!(p.took(), [&CTRL_V[..], &["move 2"]].concat());
    }

    /// §3.1: with no outcome, the held input goes 2 s after the chunk, and no V.
    #[test]
    fn without_a_report_the_input_goes_at_2_s_without_v() {
        let script = vec![
            (0, marked(1, 0, true, b"hi")),
            (1_000, moved(7)),
            (3_000_000, shutdown()),
        ];
        let mut p = pasting(script);
        assert_eq!(run(&mut p.t), Ok(true));
        let log = p.log.borrow().clone();
        assert_eq!(log.len(), 1, "{log:?}");
        assert_eq!(log[0].1, "move 7");
        assert!((2_000_000..=2_005_000).contains(&log[0].0), "{log:?}");
    }

    /// §3.1: `owned: false`, `pause` and `start` end the paste without a keystroke; a later
    /// `owned: true` is ignored.
    #[test]
    fn not_owned_pause_or_start_inject_the_input_without_v() {
        for end in ["not owned", "pause", "start"] {
            let mut p = pasting(vec![]);
            p.handle(marked(1, 0, true, b"hi"));
            p.handle(moved(7));
            match end {
                "not owned" => p.report(1, false),
                "pause" => p.handle(msg(0x7F02, vec![])),
                _ => p.handle(start(1, Codec::Vp9)),
            }
            assert_eq!(p.took(), ["move 7"], "{end}");
            p.report(1, true);
            assert!(p.took().is_empty(), "{end}: a later outcome is ignored");
        }
    }

    /// §3.1: at most 256 are held; the 257th ends the paste without V, all in order.
    #[test]
    fn a_257th_input_ends_the_hold_without_v() {
        let mut p = pasting(vec![]);
        p.handle(marked(1, 0, true, b"hi"));
        (0..256).for_each(|x| p.handle(moved(x)));
        assert!(p.took().is_empty(), "256 held");
        p.handle(moved(256));
        let want: Vec<String> = (0..=256).map(|x| format!("move {x}")).collect();
        assert_eq!(p.took(), want);
        p.report(1, true);
        assert!(p.took().is_empty());
    }

    /// §3.1: an unmarked last chunk holds nothing (a page that sends its own Ctrl+V).
    #[test]
    fn an_unmarked_chunk_holds_nothing() {
        let mut p = pasting(vec![]);
        p.handle(data(1, 0, true, b"hi"));
        p.handle(moved(7));
        assert_eq!(p.took(), ["move 7"]);
    }

    mod files {
        use super::*;
        use crate::file_bridge::{Link, Tagged};
        use crate::files::{FILE_CANCEL, FILE_OFFER};
        use crate::storage::Storage;
        use jdv_proto::file::{FileCancel, FileOffer};
        use std::sync::Arc;
        use std::sync::atomic::AtomicBool;
        use std::sync::mpsc::sync_channel;
        #[cfg(unix)]
        use {
            crate::files::{FILE_ACCEPT, FILE_CHUNK, FILE_DONE},
            jdv_proto::control::Bstr,
            jdv_proto::file::{CHUNK, FileAccept, FileChunk, FileDone},
            sha2::{Digest, Sha256},
            std::path::PathBuf,
        };

        /// A temporary `HOME` with its storage folder made.
        #[cfg(unix)]
        struct Home(PathBuf);
        #[cfg(unix)]
        impl Home {
            fn new(tag: &str) -> Home {
                let p = std::env::temp_dir().join(format!("jdv-ctl-{tag}-{}", std::process::id()));
                let _ = std::fs::remove_dir_all(&p);
                std::fs::create_dir_all(&p).unwrap();
                let h = Home(p);
                h.storage();
                h
            }
            fn storage(&self) -> Storage {
                Storage::open(&self.0, rustix::process::geteuid().as_raw()).unwrap()
            }
            fn file(&self, name: &str, body: &[u8]) {
                std::fs::write(self.0.join("jdv-files").join(name), body).unwrap();
            }
            fn partials(&self) -> usize {
                std::fs::read_dir(self.0.join("jdv-files/.partial"))
                    .unwrap()
                    .count()
            }
        }
        #[cfg(unix)]
        impl Drop for Home {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }

        /// The bridge's opener, handing it `store` (none: an open that fails).
        #[cfg(unix)]
        fn opener(store: Option<Storage>) -> file_bridge::Opener {
            Box::new(move || store.ok_or_else(|| "no storage".into()))
        }
        /// A Windows host's storage is made on the bridge's thread and never leaves it: a test
        /// can hand the opener none.
        #[cfg(windows)]
        fn opener(store: Option<Storage>) -> file_bridge::Opener {
            assert!(store.is_none(), "the Windows storage is not Send");
            Box::new(|| Err("no storage".into()))
        }
        /// A started agent over the real bridge, its startup and `start` writes taken.
        fn started(store: Option<Storage>) -> TestAgent {
            let (mut a, _, _) = agent();
            a.set_files(file_bridge::spawn(opener(store)));
            a.begin().unwrap();
            a.handle(&start(1, Codec::Vp9), 10).unwrap();
            written(&mut a);
            a
        }
        /// The file messages written to the fake jdvd until one of type `want`, waited 5 s at most.
        fn until(a: &mut TestAgent, want: u16) -> Vec<(u16, Vec<u8>)> {
            let (end, mut got) = (Instant::now() + Duration::from_secs(5), Vec::new());
            while !got.iter().any(|g: &(u16, Vec<u8>)| g.0 == want) {
                assert!(Instant::now() < end, "no {want:#x} in {got:?}");
                a.drain_files(io::monotonic_us()).unwrap();
                got.extend(written(a).into_iter().filter(|g| g.0 >> 8 == 5));
                std::thread::sleep(Duration::from_millis(5));
            }
            got
        }
        /// No file message written within 200 ms.
        #[cfg(unix)]
        fn quiet(a: &mut TestAgent) {
            let end = Instant::now() + Duration::from_millis(200);
            while Instant::now() < end {
                a.drain_files(io::monotonic_us()).unwrap();
                let got: Vec<_> = written(a).into_iter().filter(|g| g.0 >> 8 == 5).collect();
                assert!(got.is_empty(), "unexpected {got:?}");
                std::thread::sleep(Duration::from_millis(10));
            }
        }
        fn offer(id: u64, name: &str, size: u64) -> Message {
            msg(
                FILE_OFFER,
                FileOffer {
                    id,
                    name: name.into(),
                    size,
                }
                .encode(),
            )
        }
        #[cfg(unix)]
        fn chunk(id: u64, offset: u64, data: &[u8]) -> Message {
            let data = Bstr(data.to_vec());
            msg(FILE_CHUNK, FileChunk { id, offset, data }.encode())
        }
        #[cfg(unix)]
        fn done(id: u64, data: &[u8]) -> Message {
            let (sha256, name) = (Bstr(Sha256::digest(data).to_vec()), None);
            msg(FILE_DONE, FileDone { id, sha256, name }.encode())
        }

        #[cfg(unix)]
        #[test]
        fn an_upload_and_a_download_through_control() {
            let h = Home::new("both");
            let down: Vec<u8> = (0..CHUNK + 100).map(|n| (n % 251) as u8).collect();
            h.file("down.bin", &down);
            let mut a = started(Some(h.storage()));
            // The download: offered at `start`, accepted, sent in two chunks and a receipt.
            let got = until(&mut a, FILE_OFFER);
            let o = FileOffer::decode(&got.last().unwrap().1).unwrap();
            assert_eq!((o.name.as_str(), o.size), ("down.bin", down.len() as u64));
            let accept = FileAccept {
                id: o.id,
                offset: Some(0),
            };
            a.handle(&msg(FILE_ACCEPT, accept.encode()), 20).unwrap();
            let got = until(&mut a, FILE_DONE);
            let data: Vec<u8> = (got.iter().filter(|g| g.0 == FILE_CHUNK))
                .flat_map(|g| FileChunk::decode(&g.1).unwrap().data.0)
                .collect();
            assert_eq!(data, down);
            a.handle(&done(o.id, &down), 30).unwrap();
            // The upload: accepted, stored under its name, and the receipt names it.
            a.handle(&offer(1, "up.txt", 5), 40).unwrap();
            until(&mut a, FILE_ACCEPT);
            a.handle(&chunk(1, 0, b"hello"), 50).unwrap();
            a.handle(&done(1, b"hello"), 60).unwrap();
            let got = until(&mut a, FILE_DONE);
            // The receipt; the rescan's offer of the new file may follow it in the same drain.
            let r = got.iter().find(|g| g.0 == FILE_DONE).unwrap();
            let r = FileDone::decode(&r.1).unwrap();
            assert_eq!(r.name.as_deref(), Some("up.txt"));
            let stored = std::fs::read(h.0.join("jdv-files/up.txt")).unwrap();
            assert_eq!((stored.as_slice(), h.partials()), (&b"hello"[..], 0));
        }

        #[cfg(unix)]
        #[test]
        fn nothing_reaches_jdvd_before_started() {
            let h = Home::new("first");
            h.file("a.txt", b"x");
            let (mut a, _, _) = agent();
            a.set_files(file_bridge::spawn(opener(Some(h.storage()))));
            a.begin().unwrap();
            a.handle(&offer(1, "up.txt", 5), 1).unwrap(); // paused: nobody to answer
            quiet(&mut a);
            a.handle(&start(1, Codec::Vp9), 10).unwrap();
            let first = written(&mut a);
            assert_eq!(first[0].0, TYPE_STARTED);
            let got = until(&mut a, FILE_OFFER);
            assert_eq!(FileOffer::decode(&got[0].1).unwrap().name, "a.txt");
        }

        #[cfg(unix)]
        #[test]
        fn pause_mid_upload_leaves_partial_empty() {
            let h = Home::new("pause");
            let mut a = started(Some(h.storage()));
            a.handle(&offer(1, "a.bin", 2 * CHUNK as u64), 20).unwrap();
            until(&mut a, FILE_ACCEPT);
            assert_eq!(h.partials(), 1);
            a.handle(&chunk(1, 0, &[7; CHUNK]), 30).unwrap();
            a.handle(&msg(0x7F02, vec![]), 40).unwrap();
            let end = Instant::now() + Duration::from_secs(5);
            while h.partials() > 0 {
                assert!(Instant::now() < end, "the partial stays");
                std::thread::sleep(Duration::from_millis(5));
            }
            quiet(&mut a);
        }

        /// A bridge of channels the test holds: its commands, and its messages for jdvd.
        fn fake(depth: usize) -> (Link, Receiver<Cmd>, std::sync::mpsc::SyncSender<Tagged>) {
            let ((tx, cmds), (out, rx)) = (sync_channel(depth), sync_channel(8));
            let full = Arc::new(AtomicBool::new(false));
            (Link { tx, rx, full }, cmds, out)
        }
        /// A command as the tests compare them: `start`'s epoch, 0 for `pause`, 99 for jdvd's.
        fn cmd(c: Cmd) -> u64 {
            match c {
                Cmd::Start(e, _) => e,
                Cmd::Pause => 0,
                _ => 99,
            }
        }

        #[test]
        fn a_message_of_the_previous_epoch_is_dropped() {
            let (link, cmds, out) = fake(8);
            let (mut a, _, _) = agent();
            a.set_files(link);
            a.begin().unwrap();
            a.handle(&start(1, Codec::Vp9), 10).unwrap();
            a.handle(&msg(0x7F02, vec![]), 20).unwrap();
            a.handle(&start(2, Codec::Vp9), 30).unwrap();
            // `start` and `pause` reach the bridge, each `start` with its epoch.
            let got: Vec<_> = cmds.try_iter().map(cmd).collect();
            assert_eq!(got, [1, 0, 2]);
            written(&mut a);
            let cancel = |id| {
                (
                    FILE_CANCEL,
                    FileCancel {
                        id,
                        reason: "io".into(),
                    }
                    .encode(),
                )
            };
            out.send((1, cancel(2))).unwrap();
            out.send((2, cancel(4))).unwrap();
            a.drain_files(40).unwrap();
            let got: Vec<_> = written(&mut a)
                .iter()
                .map(|g| FileCancel::decode(&g.1).unwrap().id)
                .collect();
            assert_eq!(got, [4]);
        }

        /// Only a `start` whose `files` is false tells the bridge it is off.
        #[test]
        fn start_tells_the_bridge_whether_files_are_on() {
            let (link, cmds, _out) = fake(8);
            let (mut a, _, _) = agent();
            a.set_files(link);
            a.begin().unwrap();
            let mut s = Start::decode(&start(1, Codec::Vp9).body).unwrap();
            for (epoch, files) in [(1, None), (2, Some(true)), (3, Some(false))] {
                (s.epoch, s.files) = (epoch, files);
                a.handle(&msg(0x7F01, s.encode().to_vec()), 10 * epoch)
                    .unwrap();
                a.handle(&msg(0x7F02, vec![]), 10 * epoch + 5).unwrap();
            }
            let on = |c| matches!(c, Cmd::Start(_, on) if on);
            let got: Vec<_> = cmds
                .try_iter()
                .filter(|c| !matches!(c, Cmd::Pause))
                .collect();
            assert_eq!(
                got.into_iter().map(on).collect::<Vec<_>>(),
                [true, true, false]
            );
        }

        #[test]
        fn a_full_bridge_drops_the_message_and_sets_its_flag() {
            let (link, cmds, _out) = fake(1);
            let full = link.full.clone();
            let (mut a, _, _) = agent();
            a.set_files(link);
            a.handle(&offer(1, "a.txt", 1), 1).unwrap();
            assert!(!full.load(Ordering::SeqCst));
            a.handle(&offer(3, "b.txt", 1), 2).unwrap();
            assert!(full.load(Ordering::SeqCst));
            assert_eq!(cmds.try_iter().count(), 1);
        }

        /// A full channel must not lose `start` or `pause`, or the bridge stays on the old epoch
        /// (or paused) and every reply to the new client is dropped.
        #[test]
        fn a_full_bridge_still_gets_start_and_pause() {
            let (link, cmds, _out) = fake(1);
            let full = link.full.clone();
            let (mut a, _, _) = agent();
            a.set_files(link);
            a.begin().unwrap();
            a.handle(&start(1, Codec::Vp9), 10).unwrap(); // fills the channel
            a.handle(&msg(0x7F02, vec![]), 20).unwrap();
            a.handle(&start(2, Codec::Vp9), 30).unwrap();
            a.handle(&offer(1, "a.txt", 1), 40).unwrap(); // behind `start(2)`: dropped
            assert!(full.load(Ordering::SeqCst));
            // The bridge takes one command at a time; each loop iteration hands it the next.
            let mut got = Vec::new();
            let mut take = |a: &mut TestAgent, t| {
                got.extend(cmds.try_iter().map(cmd));
                a.drain_files(t).unwrap();
            };
            for t in 50..53 {
                take(&mut a, t);
            }
            a.handle(&offer(3, "b.txt", 1), 60).unwrap(); // fills it again
            a.handle(&msg(0x7F02, vec![]), 70).unwrap();
            for t in 80..83 {
                take(&mut a, t);
            }
            // `pause` then `start(2)` is `start(2)`: both reset the bridge.
            assert_eq!(got, [1, 2, 99, 0]);
        }

        #[test]
        fn without_storage_an_offer_is_answered_unavailable() {
            let mut a = started(None);
            a.handle(&offer(1, "a.txt", 5), 20).unwrap();
            let got = until(&mut a, FILE_CANCEL);
            let c = FileCancel::decode(&got.last().unwrap().1).unwrap();
            assert_eq!((c.id, c.reason.as_str()), (1, jdv_proto::file::UNAVAILABLE));
        }
    }

    /// The gate and the audio thread's commands, with a fake spawner.
    #[cfg(target_os = "linux")]
    mod audio {
        use super::*;
        use crate::audio_bridge::{Cmd as A, Link as AudioLink, Out};
        use jdv_proto::control::AudioCodec;
        use std::sync::mpsc::{SyncSender, sync_channel};

        /// The test's ends of the last fake thread, and how many were spawned.
        #[derive(Default)]
        struct Fake {
            spawned: usize,
            cmds: Option<Receiver<A>>,
            out: Option<SyncSender<Out>>,
            waited: Option<std::sync::Arc<std::sync::atomic::AtomicU64>>,
        }
        type Shared = Rc<RefCell<Fake>>;

        /// A spawner whose threads take `depth` commands and run nothing.
        fn spawner(depth: usize) -> (SpawnAudio, Shared) {
            spawner_with(depth, || std::thread::spawn(|| {}))
        }
        /// A spawner whose threads take `depth` commands and run `thread`.
        fn spawner_with(
            depth: usize,
            mut thread: impl FnMut() -> std::thread::JoinHandle<()> + 'static,
        ) -> (SpawnAudio, Shared) {
            let f = Shared::default();
            let g = f.clone();
            let spawn = Box::new(move || {
                let (cmd, cmds) = sync_channel(depth);
                let (out, rx) = sync_channel(crate::audio_bridge::PACKETS);
                let mut g = g.borrow_mut();
                (g.spawned, g.cmds, g.out) = (g.spawned + 1, Some(cmds), Some(out));
                let (waited, done) = (std::sync::Arc::default(), thread());
                g.waited = Some(std::sync::Arc::clone(&waited));
                AudioLink {
                    cmd,
                    rx,
                    waited,
                    done,
                }
            });
            (spawn, f)
        }
        /// An agent with audio after `begin` and a `start` at 0, its output cleared.
        fn started(depth: usize, max_bitrate_bps: u64) -> (TestAgent, Shared) {
            let (mut a, _, _) = agent();
            let (spawn, f) = spawner(depth);
            a.set_audio(spawn);
            a.begin().unwrap();
            a.handle(&start_with(1, Codec::Vp9, max_bitrate_bps, 30), 0)
                .unwrap();
            written(&mut a);
            (a, f)
        }
        /// The commands the fake thread got since the last call.
        fn cmds(f: &Shared) -> Vec<A> {
            f.borrow().cmds.as_ref().unwrap().try_iter().collect()
        }
        fn reply(f: &Shared, ok: bool) {
            f.borrow()
                .out
                .as_ref()
                .unwrap()
                .try_send(Out::Source(ok))
                .unwrap();
        }
        fn audio_on(on: bool) -> Message {
            msg(0x7F0B, vec![u8::from(on)])
        }
        /// One wake at `now`: the `audio_state` bytes written.
        fn wake(a: &mut TestAgent, now: u64) -> Vec<u8> {
            a.drain_audio(now).unwrap();
            let got = written(a).into_iter().filter(|w| w.0 == 0x7F12);
            got.map(|w| w.1[0]).collect()
        }
        /// Asks for audio at `now`, and answers the `Open` with `ok`.
        fn on_with(a: &mut TestAgent, f: &Shared, ok: bool, now: u64) {
            a.handle(&audio_on(true), now).unwrap();
            assert!(wake(a, now).is_empty());
            assert_eq!(cmds(f), [A::Open]);
            reply(f, ok);
        }

        #[test]
        fn ready_lists_opus() {
            let (mut a, _, _) = agent();
            a.set_audio(spawner(8).0);
            a.begin().unwrap();
            let ready = Ready::decode(&written(&mut a)[0].1).unwrap();
            assert_eq!(ready.audio, [AudioCodec::Opus]);
            let (mut a, _, _) = agent();
            a.begin().unwrap();
            let ready = Ready::decode(&written(&mut a)[0].1).unwrap();
            assert!(ready.audio.is_empty(), "no spawner, no audio");
        }

        #[test]
        fn no_thread_without_audio_on_1() {
            let (mut a, f) = started(8, 20_000_000);
            a.handle(&audio_on(false), 10).unwrap();
            a.handle(&msg(0x7F0B, vec![2]), 20).unwrap(); // ignored
            a.tick(40_000).unwrap();
            assert!(wake(&mut a, 6_000_000).is_empty());
            assert_eq!(f.borrow().spawned, 0);
            a.handle(&audio_on(true), 7_000_000).unwrap();
            a.handle(&audio_on(true), 7_000_010).unwrap();
            assert_eq!(f.borrow().spawned, 1, "once, at the first audio_on 1");
        }

        #[test]
        fn no_thread_ever_when_jdvd_never_sends_audio_on() {
            let script = vec![
                (0, start(1, Codec::Vp9)),
                (10_000, pointer()),
                (300_000, msg(0x7F02, vec![])),
                (400_000, shutdown()),
            ];
            let mut t = timed(0, script);
            let (spawn, f) = spawner(8);
            t.a.set_audio(spawn);
            assert_eq!(run(&mut t), Ok(true));
            assert_eq!(f.borrow().spawned, 0);
        }

        #[test]
        fn open_once_then_again_5_s_after_a_failed_source() {
            let (mut a, f) = started(8, 20_000_000);
            on_with(&mut a, &f, false, 10);
            assert_eq!(wake(&mut a, 1_000_000), [audio_gate::NO_SOURCE]);
            assert!(cmds(&f).is_empty(), "no Open until 5 s have passed");
            assert!(wake(&mut a, 5_000_009).is_empty());
            assert!(cmds(&f).is_empty());
            assert!(wake(&mut a, 5_000_010).is_empty());
            assert_eq!(cmds(&f), [A::Open]);
            assert!(wake(&mut a, 5_000_020).is_empty());
            assert!(cmds(&f).is_empty(), "once a try");
            assert_eq!(f.borrow().spawned, 1);
        }

        #[test]
        fn audio_state_1_after_a_good_source_and_0_after_a_failed_one() {
            let (mut a, f) = started(8, 20_000_000);
            on_with(&mut a, &f, true, 10);
            assert_eq!(wake(&mut a, 20), [audio_gate::CAPTURING]);
            assert_eq!(cmds(&f), [A::Sending(true), A::First]);
            assert!(wake(&mut a, 30).is_empty(), "once");
            reply(&f, false); // the source is lost
            assert_eq!(wake(&mut a, 40), [audio_gate::NO_SOURCE]);
            assert_eq!(cmds(&f), [A::Sending(false)]);
        }

        #[test]
        fn three_floor_cuts_send_sending_false_and_state_2() {
            // At a 100 kbit/s bound the target starts at the floor, so each cut stays there.
            let (mut a, f) = started(8, 100_000);
            on_with(&mut a, &f, true, 10);
            assert_eq!(wake(&mut a, 20), [audio_gate::CAPTURING]);
            cmds(&f);
            a.handle(&msg(0x7F00, vec![1]), 30).unwrap(); // backpressure full: each step a cut
            for s in 1..=2 {
                a.tick(s * 1_000_000).unwrap();
                assert!(wake(&mut a, s * 1_000_000).is_empty());
                assert!(cmds(&f).is_empty(), "{s} cuts don't shed");
            }
            a.tick(3_000_000).unwrap();
            assert_eq!(wake(&mut a, 3_000_000), [audio_gate::SHED]);
            assert_eq!(cmds(&f), [A::Sending(false)]);
        }

        #[test]
        fn a_full_command_queue_is_retried_at_the_next_wake() {
            let (mut a, f) = started(1, 20_000_000);
            on_with(&mut a, &f, true, 10); // the Open is taken, so the queue is free
            // Sending(true) fills the queue of one and First is refused, without waiting.
            assert_eq!(wake(&mut a, 20), [audio_gate::CAPTURING]);
            assert_eq!(cmds(&f), [A::Sending(true)]);
            assert!(wake(&mut a, 30).is_empty());
            assert_eq!(cmds(&f), [A::First], "sent again at the next wake");
            assert!(wake(&mut a, 40).is_empty());
            assert!(cmds(&f).is_empty());
        }

        #[test]
        fn a_command_queue_that_never_takes_one_never_blocks_the_loop() {
            let script = vec![
                (0, start(1, Codec::Vp9)),
                (10_000, audio_on(true)),
                (20_000, pointer()),
                (300_000, shutdown()),
            ];
            let mut t = timed(0, script);
            let (spawn, f) = spawner(0); // a rendezvous queue: every try_send is refused
            t.a.set_audio(spawn);
            assert_eq!(run(&mut t), Ok(true));
            assert_eq!(f.borrow().spawned, 1);
            assert_eq!(*t.injected.borrow(), [20_000], "input on arrival");
            assert!(t.a.src.at.iter().any(|&c| c > 20_000), "frames go on");
            let owed = &t.a.audio.as_ref().unwrap().owed;
            assert_eq!(
                owed.iter().collect::<Vec<_>>(),
                [&A::Open],
                "kept for the next wake"
            );
        }

        /// Audio shed by three floor cuts, the last at 3 s, commands taken.
        fn shed() -> (TestAgent, Shared) {
            let (mut a, f) = started(8, 100_000);
            on_with(&mut a, &f, true, 10);
            assert_eq!(wake(&mut a, 20), [audio_gate::CAPTURING]);
            a.handle(&msg(0x7F00, vec![1]), 30).unwrap(); // backpressure full: each step a cut
            for s in 1..=3 {
                a.tick(s * 1_000_000).unwrap();
            }
            assert_eq!(wake(&mut a, 3_000_000), [audio_gate::SHED]);
            assert_eq!(cmds(&f).last(), Some(&A::Sending(false)));
            (a, f)
        }

        #[test]
        fn a_still_screen_gets_audio_back_10_s_after_the_last_cut() {
            let (mut a, f) = shed();
            let captures = a.src.captures;
            // The per-period work alone, as `run` does it on a still screen: no controller tick.
            for t in [4_000_000, 12_000_000, 12_999_999] {
                a.housekeep(t).unwrap();
                assert!(wake(&mut a, t).is_empty(), "still shed at {t}");
                assert!(cmds(&f).is_empty());
            }
            a.housekeep(13_000_000).unwrap();
            assert_eq!(wake(&mut a, 13_000_000), [audio_gate::CAPTURING]);
            assert_eq!(cmds(&f), [A::Sending(true), A::First]);
            assert_eq!(a.src.captures, captures, "no capture");
        }

        #[test]
        fn nothing_is_polled_while_paused() {
            let (mut a, f) = shed();
            a.handle(&msg(0x7F02, vec![]), 3_000_010).unwrap();
            for t in [13_000_000, 20_000_000] {
                a.housekeep(t).unwrap();
                a.tick(t).unwrap();
                // A poll would end the shed and write `audio_state` 1.
                assert!(wake(&mut a, t).is_empty(), "still shed at {t}");
            }
            assert!(cmds(&f).is_empty());
        }

        /// A scripted session: `start`, `audio_on` 1 at 10 ms if `on`, and at 300 ms `end`, or a
        /// last input message and then the channel's end.
        fn session(on: bool, end: Option<Message>, spawn: SpawnAudio) -> (Timed, bool) {
            let mut script = vec![(0, start(1, Codec::Vp9))];
            if on {
                script.push((10_000, audio_on(true)));
            }
            script.push((300_000, end.unwrap_or_else(pointer)));
            let mut t = timed(0, script);
            t.a.set_audio(spawn);
            let r = run(&mut t).unwrap();
            (t, r)
        }

        #[test]
        fn shutdown_is_sent_once_at_shutdown_and_at_end_of_file() {
            for (end, by_shutdown) in [(Some(shutdown()), true), (None, false)] {
                let (spawn, f) = spawner(8);
                let (t, r) = session(true, end, spawn);
                assert_eq!(r, by_shutdown);
                assert_eq!(cmds(&f), [A::Open, A::Shutdown], "{by_shutdown}");
                assert!(t.a.audio.as_ref().unwrap().link.is_none());
            }
        }

        #[test]
        fn a_thread_that_never_ends_delays_the_exit_by_500_ms_and_no_more() {
            for (end, by_shutdown) in [(Some(shutdown()), true), (None, false)] {
                let (hold, held) = std::sync::mpsc::channel::<()>();
                let mut held = Some(held);
                let (spawn, f) = spawner_with(8, move || {
                    let held = held.take().unwrap();
                    std::thread::spawn(move || _ = held.recv())
                });
                let (t, r) = session(true, end, spawn);
                assert_eq!(r, by_shutdown);
                assert_eq!(t.now.get(), 300_000 + 500_000, "{by_shutdown}");
                assert_eq!(cmds(&f), [A::Open, A::Shutdown]);
                drop(hold); // the thread ends
            }
        }

        #[test]
        fn with_no_thread_neither_end_sends_anything_or_waits() {
            for (end, by_shutdown) in [(Some(shutdown()), true), (None, false)] {
                let (spawn, f) = spawner(8);
                let (t, r) = session(false, end, spawn);
                assert_eq!(r, by_shutdown);
                assert_eq!(f.borrow().spawned, 0);
                assert_eq!(t.now.get(), 300_000, "{by_shutdown}");
            }
        }

        /// The thread queues one packet at `queued_us`.
        fn packet(f: &Shared, queued_us: u64, body: &[u8]) {
            let out = f.borrow().out.clone().unwrap();
            let body = body.to_vec();
            out.try_send(Out::Packet { queued_us, body }).unwrap();
        }
        /// The `audio` bodies written since the last call.
        fn sent(a: &mut TestAgent) -> Vec<Vec<u8>> {
            let got = written(a).into_iter().filter(|w| w.0 == 0x0600);
            got.map(|w| w.1).collect()
        }
        /// Audio sent from 20: `audio_on` 1 at 10 and a good source; output and commands taken.
        fn sending() -> (TestAgent, Shared) {
            let (mut a, f) = started(8, 20_000_000);
            on_with(&mut a, &f, true, 10);
            assert_eq!(wake(&mut a, 20), [audio_gate::CAPTURING]);
            cmds(&f);
            (a, f)
        }
        fn pause() -> Message {
            msg(0x7F02, vec![])
        }

        #[test]
        fn packets_are_written_only_between_audio_on_1_and_the_next_pause_start_or_audio_on_0() {
            for end in [pause(), start(2, Codec::Vp9), audio_on(false)] {
                let name = end.ty.name;
                let (mut a, f) = started(8, 20_000_000);
                on_with(&mut a, &f, true, 10);
                packet(&f, 5, b"before audio_on 1");
                a.drain_audio(20).unwrap();
                packet(&f, 30, b"a");
                a.drain_audio(40).unwrap();
                assert_eq!(sent(&mut a), [b"a".to_vec()], "{name}");
                packet(&f, 50, b"b");
                a.handle(&end, 60).unwrap();
                a.drain_audio(70).unwrap();
                packet(&f, 80, b"c");
                a.handle(&audio_on(true), 90).unwrap();
                a.drain_audio(100).unwrap();
                assert!(
                    sent(&mut a).is_empty(),
                    "{name}: b after the end, c before audio_on 1"
                );
                packet(&f, 110, b"d");
                a.drain_audio(120).unwrap();
                assert_eq!(sent(&mut a), [b"d".to_vec()], "{name}");
            }
        }

        #[test]
        fn a_packet_queued_across_a_pause_is_not_written_after_the_next_start() {
            let (mut a, f) = sending();
            packet(&f, 30, b"old");
            a.handle(&pause(), 40).unwrap();
            a.handle(&start(2, Codec::Vp9), 50).unwrap();
            a.handle(&audio_on(true), 60).unwrap();
            a.drain_audio(70).unwrap();
            assert!(sent(&mut a).is_empty());
            packet(&f, 80, b"new");
            a.drain_audio(90).unwrap();
            assert_eq!(sent(&mut a), [b"new".to_vec()]);
        }

        #[test]
        fn the_bytes_written_are_the_bodies_unchanged_under_the_audio_header() {
            let (mut a, f) = sending();
            let bodies = [vec![1u8; 18], (0..=255).collect::<Vec<u8>>()];
            for b in &bodies {
                packet(&f, 30, b);
            }
            a.drain_audio(40).unwrap();
            let mut want = vec![];
            for b in &bodies {
                let length = b.len() as u32;
                let h = Header {
                    channel: 7,
                    message_type: 0x0600,
                    flags: 0,
                    length,
                };
                want.extend(h.encode());
                want.extend(b);
            }
            assert_eq!(a.out, want);
        }

        #[test]
        fn each_written_packets_wait_raises_waited_to_the_maximum() {
            let (mut a, f) = sending();
            let waited = f.borrow().waited.clone().unwrap();
            for q in [100, 400, 700] {
                packet(&f, q, b"p");
            }
            a.drain_audio(1_000).unwrap();
            assert_eq!(waited.load(Ordering::Relaxed), 900);
            packet(&f, 1_950, b"p");
            a.drain_audio(2_000).unwrap();
            assert_eq!(
                waited.load(Ordering::Relaxed),
                900,
                "a shorter wait keeps it"
            );
            waited.store(0, Ordering::Relaxed); // the thread reads and clears it
            packet(&f, 2_500, b"p");
            a.drain_audio(3_000).unwrap();
            assert_eq!(waited.load(Ordering::Relaxed), 500);
            a.handle(&audio_on(false), 3_100).unwrap();
            packet(&f, 3_200, b"p");
            a.drain_audio(9_000).unwrap();
            assert_eq!(
                waited.load(Ordering::Relaxed),
                500,
                "a dropped packet waited for nothing"
            );
            assert_eq!(sent(&mut a).len(), 5);
        }

        /// A spawner whose thread has a good source at once.
        fn ready_spawner(depth: usize) -> (SpawnAudio, Shared) {
            let (mut spawn, f) = spawner(depth);
            let g = f.clone();
            let spawn = Box::new(move || {
                let l = spawn();
                reply(&g, true);
                l
            });
            (spawn, f)
        }

        /// The fake clock, whose thread queues packets up to `n`, stamped now, as each input
        /// message arrives (`every`: at every wait), before the loop has handled it.
        struct Feed {
            clock: FakeClock,
            f: Shared,
            n: u8,
            every: bool,
        }
        impl Clock for Feed {
            fn now_us(&mut self) -> u64 {
                self.clock.now_us()
            }
            fn recv_until(
                &mut self,
                rx: &Receiver<Message>,
                due_us: u64,
            ) -> Result<Message, RecvTimeoutError> {
                let r = self.clock.recv_until(rx, due_us);
                let input = r.as_ref().is_ok_and(input::is_input);
                if let (true, Some(out)) = (input || self.every, self.f.borrow().out.clone()) {
                    let queued_us = self.clock.now_us();
                    for i in 0..self.n {
                        let body = vec![i];
                        if out.try_send(Out::Packet { queued_us, body }).is_err() {
                            break;
                        }
                    }
                }
                r
            }
            fn sleep_until(&mut self, due_us: u64) {
                self.clock.sleep_until(due_us);
            }
        }

        /// Notes at each pointer move whether the link's packet queue was still full.
        struct Probe(Shared, Rc<RefCell<Vec<bool>>>);
        impl Injector for Probe {
            fn key(&mut self, _: &str, _: bool) -> Result<bool, Box<dyn std::error::Error>> {
                Ok(true)
            }
            fn motion(&mut self, _: i16, _: i16) -> Result<(), Box<dyn std::error::Error>> {
                let out = self.0.borrow().out.clone().unwrap();
                // Not full, it takes a harmless `Source(true)`.
                let full = matches!(out.try_send(Out::Source(true)), Err(TrySendError::Full(_)));
                self.1.borrow_mut().push(full);
                Ok(())
            }
            fn button(&mut self, _: u8, _: bool) -> Result<(), Box<dyn std::error::Error>> {
                Ok(())
            }
            fn wheel(
                &mut self,
                _: i32,
                _: i32,
                _: jdv_proto::input::WheelMode,
            ) -> Result<(), Box<dyn std::error::Error>> {
                Ok(())
            }
        }

        fn script() -> Vec<(u64, Message)> {
            vec![
                (0, start(1, Codec::Vp9)),
                (10_000, audio_on(true)),
                (20_000, pointer()),
                (300_000, shutdown()),
            ]
        }
        /// [`script`] on a [`Feed`] clock, with a thread that takes `depth` commands.
        fn fed(n: u8, every: bool, depth: usize) -> (Timed, Shared) {
            let mut t = timed(0, script());
            let (spawn, f) = ready_spawner(depth);
            t.a.set_audio(spawn);
            let clock = FakeClock {
                now: t.now.clone(),
                script: script().into(),
                waits: t.waits.clone(),
            };
            let f2 = f.clone();
            t.a.set_clock(Box::new(Feed {
                clock,
                f: f2,
                n,
                every,
            }));
            (t, f)
        }

        #[test]
        fn an_input_message_queued_with_ten_packets_is_injected_before_any_is_written() {
            let (mut t, f) = fed(10, false, 8);
            let full = Rc::default();
            t.a.set_input(Box::new(Probe(f, Rc::clone(&full))));
            assert_eq!(run(&mut t), Ok(true));
            assert_eq!(
                *full.borrow(),
                [true],
                "all ten still queued at the injection"
            );
            assert_eq!(sent(&mut t.a), (0..10).map(|i| vec![i]).collect::<Vec<_>>());
        }

        #[test]
        fn a_link_that_is_full_and_never_read_delays_no_frame_and_no_input() {
            let mut base = timed(0, script()); // no audio: `audio_on` is ignored
            assert_eq!(run(&mut base), Ok(true));
            // Commands never taken, and the packet queue full again at every wait.
            let (mut t, _f) = fed(10, true, 0);
            assert_eq!(run(&mut t), Ok(true));
            assert_eq!(*t.injected.borrow(), [20_000], "input on arrival");
            assert_eq!(t.a.src.at, base.a.src.at, "frames when they were due");
            assert!(!sent(&mut t.a).is_empty());
        }
    }
}
