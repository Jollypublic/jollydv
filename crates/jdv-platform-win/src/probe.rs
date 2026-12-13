//! The Windows probe's data and the interface of its checks.
//!
//! Plain types with no OS calls, built on every target, so the probe binary judges every check from them in code that
//! is tested on Linux. The Win32 implementation of [`Probe`] is `cfg(windows)` and comes with the calls it makes.

use std::error::Error;
use std::time::Duration;
use std::{fmt, io};

use crate::desktop::Rights;
use crate::display_plan::{Decision, Layout, Mode};
#[cfg(any(windows, test))]
use crate::display_plan::{Kind, Target as DisplayTarget, decide};

#[cfg(windows)]
mod clip;
#[cfg(windows)]
mod damage;
#[cfg(windows)]
mod dxgi;
#[cfg(windows)]
mod follow;
#[cfg(windows)]
mod gdi;
#[cfg(windows)]
mod input_test;
#[cfg(windows)]
mod keys;
#[cfg(windows)]
mod lock;
#[cfg(windows)]
mod paste;
#[cfg(windows)]
mod repeat;
#[cfg(windows)]
mod session;
#[cfg(windows)]
mod switch;
#[cfg(windows)]
pub use damage::Window;
#[cfg(windows)]
pub use input_test::{KeyReader, KeyWindow, cursor};
#[cfg(windows)]
pub use session::{Win32Probe, Win32Probe as Win32};

/// A failed call: the function's name and what it returned.
///
/// Displayed as `<call> <NAME> (0x<8 hex>)` for a named code, `<call> 0x<8 hex>` for any other (upper case; an
/// `HRESULT` as its 32 bits), or `<call> unsupported`. It is an [`Error`], so an [`std::io::Error`] can carry it and
/// give it back with `downcast`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Failure {
    /// The Win32 or COM function that failed, e.g. `"DuplicateOutput"`.
    pub call: &'static str,
    pub code: Code,
}

/// What a failed call returned.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Code {
    /// A COM `HRESULT`.
    Hresult(i32),
    /// A Win32 error code, as `GetLastError` gives it.
    Win32(u32),
    /// The call isn't made on this target, or not yet.
    Unsupported,
}

/// The names for `HRESULT`s, as their 32 bits: the `DXGI_ERROR_*` codes that the enumeration and duplication calls
/// document, with the `Map` that reads the copied frame and the reasons a removed device gives (each entry names its
/// sources), and four `E_*` codes. The values are the `windows` crate's constants of the same names
/// (`Win32::Graphics::Dxgi`, `Win32::Foundation`), which a `cfg(windows)` check compares at compile time.
const HRESULT_NAMES: [(u32, &str); 18] = [
    (0x887A_0001, "DXGI_ERROR_INVALID_CALL"), // EnumAdapters1, AcquireNextFrame, ReleaseFrame
    (0x887A_0002, "DXGI_ERROR_NOT_FOUND"),    // EnumAdapters1, EnumOutputs
    (0x887A_0003, "DXGI_ERROR_MORE_DATA"),    // GetDisplayModeList
    (0x887A_0004, "DXGI_ERROR_UNSUPPORTED"),  // DuplicateOutput
    (0x887A_0005, "DXGI_ERROR_DEVICE_REMOVED"), // Map, a removed device
    (0x887A_0006, "DXGI_ERROR_DEVICE_HUNG"),  // a removed device
    (0x887A_0007, "DXGI_ERROR_DEVICE_RESET"), // a removed device
    (0x887A_000A, "DXGI_ERROR_WAS_STILL_DRAWING"), // Map
    (0x887A_0020, "DXGI_ERROR_DRIVER_INTERNAL_ERROR"), // a removed device
    (0x887A_0022, "DXGI_ERROR_NOT_CURRENTLY_AVAILABLE"), // EnumOutputs, GetDisplayModeList, DuplicateOutput
    (0x887A_0026, "DXGI_ERROR_ACCESS_LOST"),             // AcquireNextFrame, ReleaseFrame
    (0x887A_0027, "DXGI_ERROR_WAIT_TIMEOUT"),            // AcquireNextFrame
    (0x887A_0028, "DXGI_ERROR_SESSION_DISCONNECTED"),    // DuplicateOutput
    (0x887A_002D, "DXGI_ERROR_SDK_COMPONENT_MISSING"),   // D3D11CreateDevice
    (0x8007_0005, "E_ACCESSDENIED"),
    (0x8007_0057, "E_INVALIDARG"),
    (0x8007_000E, "E_OUTOFMEMORY"),
    (0x8000_4001, "E_NOTIMPL"),
];

/// The names for Win32 error codes, the last five for the display calls; the values are the
/// `windows` crate's `Win32::Foundation` constants.
const WIN32_NAMES: [(u32, &str); 12] = [
    (5, "ERROR_ACCESS_DENIED"),
    (6, "ERROR_INVALID_HANDLE"),
    (87, "ERROR_INVALID_PARAMETER"),
    (1008, "ERROR_NO_TOKEN"),
    (1314, "ERROR_PRIVILEGE_NOT_HELD"),
    (170, "ERROR_BUSY"),
    (2, "ERROR_FILE_NOT_FOUND"),
    (50, "ERROR_NOT_SUPPORTED"),
    (31, "ERROR_GEN_FAILURE"),
    (1610, "ERROR_BAD_CONFIGURATION"),
    (13, "ERROR_INVALID_DATA"),
    (122, "ERROR_INSUFFICIENT_BUFFER"),
];

/// Each table's entries are the `windows` crate's constants of the same names, in the same order.
#[cfg(windows)]
const _: () = {
    use windows::Win32::Foundation::*;
    use windows::Win32::Graphics::Dxgi::*;
    const fn same(a: &str, b: &str) -> bool {
        let (a, b, mut i) = (a.as_bytes(), b.as_bytes(), 0);
        while i < a.len() && i < b.len() && a[i] == b[i] {
            i += 1;
        }
        i == a.len() && i == b.len()
    }
    // Each constant's 32 bits: an HRESULT's i32 as they are, a WIN32_ERROR's u32 unchanged.
    macro_rules! check {
        ($table:ident: $($name:ident),+ $(,)?) => {
            let (names, values) = ([$(stringify!($name)),+], [$($name.0 as u32),+]);
            assert!(names.len() == $table.len());
            let mut i = 0;
            while i < names.len() {
                assert!(same(names[i], $table[i].1) && values[i] == $table[i].0);
                i += 1;
            }
        };
    }
    check!(HRESULT_NAMES:
        DXGI_ERROR_INVALID_CALL, DXGI_ERROR_NOT_FOUND, DXGI_ERROR_MORE_DATA, DXGI_ERROR_UNSUPPORTED,
        DXGI_ERROR_DEVICE_REMOVED, DXGI_ERROR_DEVICE_HUNG, DXGI_ERROR_DEVICE_RESET, DXGI_ERROR_WAS_STILL_DRAWING,
        DXGI_ERROR_DRIVER_INTERNAL_ERROR, DXGI_ERROR_NOT_CURRENTLY_AVAILABLE, DXGI_ERROR_ACCESS_LOST,
        DXGI_ERROR_WAIT_TIMEOUT, DXGI_ERROR_SESSION_DISCONNECTED, DXGI_ERROR_SDK_COMPONENT_MISSING,
        E_ACCESSDENIED, E_INVALIDARG, E_OUTOFMEMORY, E_NOTIMPL,
    );
    check!(WIN32_NAMES:
        ERROR_ACCESS_DENIED, ERROR_INVALID_HANDLE, ERROR_INVALID_PARAMETER, ERROR_NO_TOKEN,
        ERROR_PRIVILEGE_NOT_HELD, ERROR_BUSY, ERROR_FILE_NOT_FOUND, ERROR_NOT_SUPPORTED, ERROR_GEN_FAILURE,
        ERROR_BAD_CONFIGURATION, ERROR_INVALID_DATA, ERROR_INSUFFICIENT_BUFFER,
    );
};

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (value, names) = match self.code {
            Code::Hresult(hr) => (hr.cast_unsigned(), &HRESULT_NAMES[..]),
            Code::Win32(err) => (err, &WIN32_NAMES[..]),
            Code::Unsupported => return write!(f, "{} unsupported", self.call),
        };
        match names.iter().find(|&&(known, _)| known == value) {
            Some((_, name)) => write!(f, "{} {name} (0x{value:08X})", self.call),
            None => write!(f, "{} 0x{value:08X}", self.call),
        }
    }
}

impl Error for Failure {}

impl Failure {
    /// The failure `error` carries, as the `launch` and `desktop` seams' errors do; for any other error, `call` with
    /// its OS error code, or unsupported when it has none.
    pub fn from_io(call: &'static str, error: &io::Error) -> Self {
        let carried = error.get_ref().and_then(|e| e.downcast_ref::<Self>());
        let os = error.raw_os_error().map(i32::cast_unsigned);
        let code = os.map_or(Code::Unsupported, Code::Win32);
        carried.copied().unwrap_or(Self { call, code })
    }
}

/// Who and where the probe runs. Each value is read on its own, so a failed call fails only its own line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Identity {
    /// The process's session (`ProcessIdToSessionId`).
    pub session: Result<u32, Failure>,
    /// The console session (`WTSGetActiveConsoleSessionId`), `None` when no session is attached to the console.
    pub console: Result<Option<u32>, Failure>,
    /// The calling thread's desktop, as `<station>\<desktop>`.
    pub thread_desktop: Result<String, Failure>,
    /// The input desktop's name, as `OpenInputDesktop` gives it.
    pub input_desktop: Result<String, Failure>,
    /// The process token's user and integrity level.
    pub token: Result<Token, Failure>,
}

/// The process token's user and integrity level (the `token` line).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Token {
    /// The user's SID as a string, e.g. `S-1-5-18`.
    pub sid: String,
    /// The user's account, as `DOMAIN\name`.
    pub name: String,
    /// The last sub-authority of the token's integrity level SID, e.g. `0x4000` for system.
    pub integrity_rid: u32,
}

/// The name of an integrity level's RID (the `SECURITY_MANDATORY_*_RID` values): `untrusted`, `low`, `medium`,
/// `high` or `system`, and any other RID as `0x` and at least four hex digits, e.g. `0x2100` for medium plus.
pub fn integrity_name(rid: u32) -> String {
    match rid {
        0x0000 => "untrusted".into(),
        0x1000 => "low".into(),
        0x2000 => "medium".into(),
        0x3000 => "high".into(),
        0x4000 => "system".into(),
        _ => format!("0x{rid:04X}"),
    }
}

/// A DXGI adapter and its outputs (the `adapter.<a>` line).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Adapter {
    /// `DXGI_ADAPTER_DESC1.Description`.
    pub description: String,
    /// `DXGI_ADAPTER_DESC1.VendorId`.
    pub vendor: u32,
    /// `DXGI_ADAPTER_DESC1.DeviceId`.
    pub device: u32,
    /// `DXGI_ADAPTER_FLAG_SOFTWARE` is set.
    pub software: bool,
    /// The outputs `EnumOutputs` listed, in its order, or the failure that stopped it (an `output.<a>` FAIL line).
    pub outputs: Result<Vec<Output>, Failure>,
}

/// An adapter's output (the `output.<a>.<o>` line).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Output {
    /// `DXGI_OUTPUT_DESC.DeviceName`, e.g. `\\.\DISPLAY1`.
    pub name: String,
    /// `DXGI_OUTPUT_DESC.AttachedToDesktop`.
    pub attached: bool,
    /// Width and height of its desktop coordinates, in pixels.
    pub current: (u32, u32),
    /// Width and height of each mode `GetDisplayModeList` lists for `DXGI_FORMAT_B8G8R8A8_UNORM`, in its order.
    pub modes: Vec<(u32, u32)>,
}

/// The most acquired frames a run records for its `acquire` lines, so 4 outputs stay within the relay's 48 lines.
pub const SHOWN: usize = 3;

/// One acquired frame's `DXGI_OUTDUPL_FRAME_INFO` values.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Frame {
    /// `AccumulatedFrames`.
    pub accumulated: u32,
    /// `LastPresentTime`; zero when the desktop image did not change.
    pub present: i64,
}

impl Frame {
    /// Whether the frame updates the desktop image: frames accumulated or a present time. A frame with neither
    /// carries only pointer changes, and its image is not the desktop's.
    pub fn update(&self) -> bool {
        self.accumulated > 0 || self.present != 0
    }
}

/// One way of making the Direct3D 11 device for an output's duplication (PA-08): the feature level the device was
/// created at, as `D3D11CreateDevice` wrote it (e.g. `0xB000` for 11.0), and then `DuplicateOutput` on that device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Device {
    /// `unknown` (the output's adapter, `D3D_DRIVER_TYPE_UNKNOWN`: the duplication's device), `hardware` (no adapter,
    /// `D3D_DRIVER_TYPE_HARDWARE`) or `warp` (no adapter, `D3D_DRIVER_TYPE_WARP`).
    pub variant: &'static str,
    /// The feature level, or the creation's failure.
    pub level: Result<u32, Failure>,
    /// `DuplicateOutput` on the device, released at once; the creation's failure when there is no device.
    pub duplicated: Result<(), Failure>,
}

/// A `D3D_FEATURE_LEVEL` as `<major>.<minor>`: `0xB100` is `11.1`, `0x9300` is `9.3` (PA-08).
pub fn level_name(level: u32) -> String {
    format!("{}.{}", (level >> 12) & 0xF, (level >> 8) & 0xF)
}

/// One output's Desktop Duplication run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Duplication {
    /// `AcquireNextFrame` calls that returned a frame.
    pub acquired: u32,
    /// Acquired frames with an update ([`Frame::update`]).
    pub updates: u32,
    /// Calls that returned `DXGI_ERROR_WAIT_TIMEOUT`.
    pub timeouts: u32,
    /// Calls that returned `DXGI_ERROR_ACCESS_LOST`.
    pub lost: u32,
    /// `DXGI_OUTDUPL_DESC.DesktopImageInSystemMemory`.
    pub sysmem: bool,
    /// The first [`SHOWN`] acquired frames, ending with the copied one if it is among them.
    pub frames: Vec<Frame>,
    /// The first acquired frame with an update, read back to the CPU, and its place among the acquired frames from
    /// 1; `None` when no acquired frame had an update.
    pub copied: Option<(u32, Image)>,
    /// Milliseconds each `AcquireNextFrame` call took, in call order.
    pub ms: Vec<u32>,
}

impl Duplication {
    /// Counts an acquired frame and records it while fewer than [`SHOWN`] are, up to the copy. True when the caller
    /// is to copy it: the first frame with an update, until one has been copied.
    pub fn on_frame(&mut self, frame: Frame) -> bool {
        self.acquired += 1;
        self.updates += u32::from(frame.update());
        let copying = self.copied.is_none();
        if copying && self.frames.len() < SHOWN {
            self.frames.push(frame);
        }
        copying && frame.update()
    }
}

/// GDI grabs of the virtual screen.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Grab {
    /// The last grab.
    pub image: Image,
    /// Milliseconds each grab took, in order.
    pub ms: Vec<u32>,
}

/// The pointer check, in virtual-screen pixels.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pointer {
    /// The events `SendInput` inserted.
    pub sent: u32,
    /// The point the move aimed at.
    pub target: (i32, i32),
    /// The last point `GetCursorPos` read before the poll ended.
    pub read: (i32, i32),
}

impl Pointer {
    /// The point read is within 1 px of the target on each axis, which ends the poll early.
    pub fn reached(&self) -> bool {
        let ((tx, ty), (rx, ry)) = (self.target, self.read);
        tx.abs_diff(rx) <= 1 && ty.abs_diff(ry) <= 1
    }
}

/// A captured image: `height` rows `stride` bytes apart, each starting with `width` BGRA pixels.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Image {
    pub width: u32,
    pub height: u32,
    /// Bytes from one row's start to the next's, at least `width * 4`.
    pub stride: usize,
    /// The rows, `stride * height` bytes.
    pub bytes: Vec<u8>,
}

impl Image {
    /// The share of pixels whose blue, green or red byte is above 8, from 0 to 1; 0 when the image
    /// has no pixels. Alpha and the padding after each row are not read.
    pub fn nonblack(&self) -> f64 {
        let pixels = u64::from(self.width) * u64::from(self.height);
        if pixels == 0 {
            return 0.0;
        }
        let lit = self
            .rows()
            .flat_map(|row| row.as_chunks::<4>().0)
            .filter(|&&[b, g, r, _]| b > 8 || g > 8 || r > 8)
            .count();
        lit as f64 / pixels as f64
    }

    /// The pixels [`Image::nonblack`] counts and the brightest pixel's BT.601 luma, `(77 R + 150 G + 29 B) / 256` from
    /// 0 to 255. Alpha and the padding after each row are not read.
    pub fn lit_luma(&self) -> (u64, u32) {
        let (mut lit, mut luma) = (0u64, 0u32);
        for &[b, g, r, _] in self.rows().flat_map(|row| row.as_chunks::<4>().0) {
            lit += u64::from(b > 8 || g > 8 || r > 8);
            luma = luma.max((77 * u32::from(r) + 150 * u32::from(g) + 29 * u32::from(b)) >> 8);
        }
        (lit, luma)
    }

    /// Whether the copy isn't black as PA-06 judges it: [`NONBLACK`] or more, or at least [`LIT`] pixels lit with a
    /// luma of at least [`LUMA`] (the Ctrl+Alt+Del screen's white text on near-black).
    pub fn shows(&self) -> bool {
        let (lit, luma) = self.lit_luma();
        self.nonblack() >= NONBLACK || (lit >= LIT && luma >= LUMA)
    }

    /// The 64-bit FNV-1a hash of each row's visible bytes, row after row; the padding after each row isn't hashed.
    pub fn fnv1a64(&self) -> u64 {
        fnv1a64(self.rows().flatten())
    }

    /// Each row's `width * 4` visible bytes, read `stride` bytes apart; a row past the end of `bytes` ends the rows.
    fn rows(&self) -> impl Iterator<Item = &[u8]> {
        let visible = (self.width as usize).saturating_mul(4);
        (0..self.height as usize).map_while(move |row| {
            let start = row.checked_mul(self.stride)?;
            self.bytes.get(start..start.checked_add(visible)?)
        })
    }
}

/// The 64-bit FNV-1a hash of `bytes`.
fn fnv1a64<'a>(bytes: impl IntoIterator<Item = &'a u8>) -> u64 {
    bytes
        .into_iter()
        .fold(0xCBF2_9CE4_8422_2325, |hash, &byte| {
            (hash ^ u64::from(byte)).wrapping_mul(0x0000_0100_0000_01B3)
        })
}

/// The virtual screen in pixels, as `GetSystemMetrics` gives it (`SM_XVIRTUALSCREEN` to `SM_CYVIRTUALSCREEN`): its
/// top-left corner, negative when a monitor is left of or above the primary one, and its size.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VirtualScreen {
    pub left: i32,
    pub top: i32,
    pub width: i32,
    pub height: i32,
}

/// Maps a virtual-screen pixel to `SendInput`'s absolute coordinates under `MOUSEEVENTF_VIRTUALDESK`: 0 to
/// 65,535 on each axis, the top-left pixel at (0, 0) and the bottom-right one at (65535, 65535), as Microsoft's
/// `MOUSEINPUT` documentation has them, rounded to the nearest step. A point off the screen is clamped to its edge.
pub fn to_absolute(point: (i32, i32), screen: VirtualScreen) -> (i32, i32) {
    (
        to_absolute_axis(point.0, screen.left, screen.width),
        to_absolute_axis(point.1, screen.top, screen.height),
    )
}

/// One axis of [`to_absolute`]: `at` on the `len` pixels from `start`, as 0 to 65,535; 0 when `len` is below 2.
fn to_absolute_axis(at: i32, start: i32, len: i32) -> i32 {
    let last = i64::from(len) - 1;
    if last < 1 {
        return 0;
    }
    let offset = (i64::from(at) - i64::from(start)).clamp(0, last);
    // At most 65,535, so the conversion can't fail.
    i32::try_from((offset * 65_535 + last / 2) / last).unwrap_or(65_535)
}

/// One acquired frame's metadata, as PA-10's damage check reads it:
/// an update ([`Frame::update`]), its dirty rectangles and the sum of their areas, its move rectangles,
/// `RectsCoalesced`, a non-zero `LastMouseUpdateTime` (`pointer`) and `PointerShapeBufferSize` (`shape`), and the
/// output's area.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[rustfmt::skip]
pub struct Meta {
    pub update: bool, pub dirty: u32, pub dirty_area: i64, pub moves: u32,
    pub coalesced: bool, pub pointer: bool, pub shape: bool, pub screen: i64,
}

/// PA-10's counts over a duplication run while the probe's window moved: frames acquired and with an update; dirty
/// and move rectangles; frames whose dirty rectangles cover part of the output, and all of it; the largest share one
/// frame's cover, in thousandths (overlaps counted twice, capped at 1,000); frames with `RectsCoalesced`, with the
/// pointer's position and with a shape; and `CURSORINFO.flags` before the run (`None` until read).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[rustfmt::skip]
pub struct Damage {
    pub acquired: u32, pub updates: u32, pub dirty: u32, pub moves: u32, pub partial: u32, pub full: u32,
    pub largest: u32, pub coalesced: u32, pub pointer: u32, pub shape: u32, pub cursor: Option<Result<u32, Failure>>,
}

impl Damage {
    /// Counts one acquired frame.
    pub fn count(&mut self, m: &Meta) {
        let share = (m.dirty_area.max(0) * 1000) / m.screen.max(1);
        let share = u32::try_from(share.min(1000)).unwrap_or(1000);
        self.acquired += 1;
        self.updates += u32::from(m.update);
        self.dirty += m.dirty;
        self.moves += m.moves;
        self.partial += u32::from(m.dirty > 0 && share < 1000);
        self.full += u32::from(m.dirty > 0 && share >= 1000);
        self.largest = self.largest.max(share);
        self.coalesced += u32::from(m.coalesced);
        self.pointer += u32::from(m.pointer);
        self.shape += u32::from(m.shape);
    }
}

/// What PA-37's lock check saw: the session's `SessionFlags` before
/// the call, whether `LockWorkStation` refused, then the input desktop and the flags at the last read after it
/// ([`wait_locked`]) and the milliseconds from the call to that read. The flags are `WTS_SESSIONSTATE_LOCK` (0) when
/// locked, 1 unlocked and `WTS_SESSIONSTATE_UNKNOWN` (-1 as an `i32`) when Windows can't say.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Locked {
    /// The session's flags read just before the call.
    pub before: Result<i32, Failure>,
    /// `LockWorkStation`'s failure, when it returned zero; `None` when it returned nonzero, a lock started.
    pub refused: Option<Failure>,
    /// The input desktop's name at the last read: the first read that showed the lock, or the one when the wait ran
    /// out.
    pub desktop: Result<String, Failure>,
    pub ms: u32,
    /// The session's flags at the same read as `desktop`.
    pub flags: Result<i32, Failure>,
}

/// One read of PA-37's two signs of a lock: the input desktop's name and the session's `SessionFlags`.
pub type LockSigns = (Result<String, Failure>, Result<i32, Failure>);

/// Whether a read shows the lock: the input desktop is `Winlogon` and the flags are `WTS_SESSIONSTATE_LOCK` (0).
pub fn shows_lock(signs: &LockSigns) -> bool {
    let winlogon = signs
        .0
        .as_ref()
        .is_ok_and(|d| d.eq_ignore_ascii_case("Winlogon"));
    winlogon && signs.1 == Ok(0)
}

/// PA-37's wait after `LockWorkStation`: reads both signs every `poll` until one read [`shows_lock`] or `elapsed`
/// reaches `wait`, and returns that last read with the time it was taken. The flags are read on every turn, since
/// they may follow the desktop switch by a poll or two.
pub fn wait_locked(
    wait: Duration,
    poll: Duration,
    read: &mut dyn FnMut() -> LockSigns,
    elapsed: &mut dyn FnMut() -> Duration,
    sleep: &mut dyn FnMut(Duration),
) -> (LockSigns, Duration) {
    loop {
        let signs = read();
        let at = elapsed();
        if shows_lock(&signs) || at >= wait {
            return (signs, at);
        }
        sleep(poll);
    }
}

/// What a thread holds when PA-12's check attaches it to the input desktop.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Holder {
    /// A D3D11 device, made as the duplication makes it for output `output` of adapter `adapter`.
    Device { adapter: usize, output: usize },
    /// A window of the thread's own.
    Window,
}

/// What PA-12's check saw on one thread, new for the check: its desktop, the attach, and its desktop again.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Followed {
    /// The thread's `station\desktop` before it took what it holds.
    pub from: Result<String, Failure>,
    /// The input desktop's name when the attach succeeded; otherwise the call that failed, which is
    /// `SetThreadDesktop` when the thread rule refused it.
    pub to: Result<String, Failure>,
    /// The thread's `station\desktop` after the attach.
    pub now: Result<String, Failure>,
}

/// A point in virtual-screen pixels.
pub type Point = (i32, i32);

/// What PA-23's wrong-desktop check saw: one move sent, before anything was read, from a thread that the probe left
/// on its own desktop; in virtual-screen pixels.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Unattached {
    /// `SendInput`'s return value: the events it says it inserted.
    pub sent: u32,
    /// `GetLastError` just after the call, the last error cleared just before it.
    pub error: u32,
    /// The point the move aimed at, the pointer check's.
    pub target: (i32, i32),
    /// The pointer as a second thread, attached to the input desktop, read it: before the send, and at the end of
    /// the pointer check's poll after it. The only witness of delivery.
    pub cursor: Result<(Point, Point), Failure>,
    /// Whether a test window on the sending thread's own desktop got a mouse move at the target: the event went to
    /// the wrong desktop.
    pub window: Result<bool, Failure>,
}

/// What the display step decided, and the configuration as read after it. Displayed as the
/// `display` line's detail: `decision=<nothing|applied|no-virtual|ambiguous|no-mode> virtual=<GDI device name|none>
/// mode=<w>x<h> others=<n>`, the mode `0x0` when there is none to show.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Displayed {
    /// The display decision. An `Apply` was applied and its read-back held; no other decision changed anything.
    pub decision: Decision,
    /// The virtual output's GDI device name, e.g. `\\.\DISPLAY2`: the source of the one virtual target. `None` when
    /// no target is virtual, when several are, or when the one isn't active.
    pub name: Option<String>,
    /// That target's current mode; `None` as `name` is.
    pub mode: Option<Mode>,
    /// How many targets that aren't virtual are active (the line's `others`).
    pub others: usize,
}

impl fmt::Display for Displayed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let decision = match self.decision {
            Decision::Nothing => "nothing",
            Decision::Apply { .. } => "applied",
            Decision::NoVirtual => "no-virtual",
            Decision::Ambiguous => "ambiguous",
            Decision::NoMode => "no-mode",
        };
        let name = self.name.as_deref().unwrap_or("none");
        let (w, h) = self.mode.map_or((0, 0), |mode| (mode.width, mode.height));
        let others = self.others;
        write!(
            f,
            "decision={decision} virtual={name} mode={w}x{h} others={others}"
        )
    }
}

/// The display step with its calls as parameters, which the tests script: `read` is `display::snapshot`, `view` gives a
/// snapshot's targets and their sources' names, and `apply` is `display::apply_shown`'s snapshot. Only an `Apply` is
/// applied, so any other decision, `NoVirtual` among them, calls nothing that changes the configuration. The step
/// reads once, before the decision: after an apply the outcome is the snapshot that the apply read back and checked,
/// so no later read can fail a change that was made (#1774), else it is the one decided on.
#[cfg(any(windows, test))]
fn display_step<S>(
    (want, layout): (Mode, Layout),
    read: impl FnOnce() -> Result<S, Failure>,
    view: impl Fn(&S) -> (&[DisplayTarget], &[Option<String>]),
    apply: impl FnOnce(&S, &Decision) -> Result<S, Failure>,
) -> Result<Displayed, Failure> {
    let mut all = read()?;
    let decision = decide(view(&all).0, want, layout);
    if matches!(decision, Decision::Apply { .. }) {
        all = apply(&all, &decision)?;
    }
    let (targets, names) = view(&all);
    let is_virtual = |target: &DisplayTarget| target.kind == Kind::Virtual;
    let other = |target: &&DisplayTarget| !is_virtual(target) && target.active.is_some();
    let mut virtuals = targets.iter().zip(names).filter(|(t, _)| is_virtual(t));
    let one = virtuals.next().filter(|_| virtuals.next().is_none());
    Ok(Displayed {
        name: one.and_then(|(_, name)| name.clone()),
        mode: one.and_then(|(target, _)| Some(target.active?.mode)),
        others: targets.iter().filter(other).count(),
        decision,
    })
}

/// A desktop of `WinSta0`, to which a clipboard check sets a thread of its own by name (PA-47, PA-49).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum On {
    Default,
    Winlogon,
}

/// The token `CloseClipboard` runs under (PA-48, PA-98): SYSTEM's own, the anonymous one or the console user's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Close {
    Plain,
    Anonymous,
    User,
}

/// Whose token `GetClipboardAccessToken` gave a thread impersonating the console's user (PA-98), or the call's refusal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Whose {
    System,
    Anonymous,
    User,
    Other,
    Refused(Failure),
}

/// PA-49: each timed open's microseconds to success, `None` if it ran out of time, and the contender's opens meanwhile.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Contended {
    pub opens: Vec<Option<u32>>,
    pub contender: u32,
}

/// A window `--paste` pastes into (PA-50, PA-48): classic Notepad, Windows Terminal, the two classic
/// consoles titled `jdv-probe cmd` and `jdv-probe vt`, or whatever has the focus at the logon screen.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Target {
    Notepad,
    Terminal,
    ConhostCmd,
    ConhostVt,
    Logon,
}

impl Target {
    /// The name its `paste.<target>` line takes.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Target::Notepad => "notepad",
            Target::Terminal => "terminal",
            Target::ConhostCmd => "conhost-cmd",
            Target::ConhostVt => "conhost-vt",
            Target::Logon => "logon",
        }
    }
}

/// Whether a paste's read-back held its text: `Unknown` where there is no read-back (Terminal, the logon box), or
/// with the failure of one that failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Arrived {
    Yes,
    No,
    Unknown(Option<Failure>),
}

/// One paste: whether the target's window (the logon screen's focus) was found, `SendInput`'s count, and the
/// read-back.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pasted {
    pub found: bool,
    pub sent: u32,
    pub arrived: Arrived,
}

/// A key `--keys` sends: set 1 scan codes, `lwin` the E0 one, and `vk-capslock` and `vk-numlock` sent as virtual
/// keys; `lalt` (0x38) for `alt+<key>` (PA-39).
#[rustfmt::skip]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Key { Escape, Tab, Enter, A, Q, Y, Z, Lshift, Lctrl, Lwin, Capslock, VkCapslock, VkNumlock, Lalt }

#[rustfmt::skip]
impl Key {
    /// Every key, in the table's order.
    pub const ALL: [Key; 14] = [Key::Escape, Key::Tab, Key::Enter, Key::A, Key::Q, Key::Y, Key::Z, Key::Lshift,
        Key::Lctrl, Key::Lwin, Key::Capslock, Key::VkCapslock, Key::VkNumlock, Key::Lalt];

    /// Its name in `--keys` and in a `key.<i>.<key>` line.
    #[must_use]
    pub fn name(self) -> &'static str {
        const NAMES: [&str; 14] = ["escape", "tab", "enter", "a", "q", "y", "z", "lshift", "lctrl", "lwin", "capslock",
            "vk-capslock", "vk-numlock", "lalt"];
        NAMES[self as usize]
    }

    /// The key named `name`, if the table has it.
    #[must_use]
    pub fn named(name: &str) -> Option<Key> { Key::ALL.into_iter().find(|key| key.name() == name) }

    /// Whether it is one of the three lock keys, whose toggle a read reports.
    #[must_use]
    pub fn locks(self) -> bool { matches!(self, Key::Capslock | Key::VkCapslock | Key::VkNumlock) }
}

/// One step of `--keys`: a key pressed, released, or read.
#[rustfmt::skip]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step { Down(Key), Up(Key), Read(Key) }

/// A read: `GetAsyncKeyState`'s high bit, and for the lock keys `GetKeyState`'s low bit, `None` when it couldn't be
/// read (no foreground window, or a refused `AttachThreadInput`).
#[rustfmt::skip]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyState { pub down: bool, pub toggled: Option<bool> }

/// Which key message a test window read: `WM_KEYDOWN`, `WM_KEYUP`, `WM_SYSKEYDOWN` or `WM_SYSKEYUP`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyKind {
    Down,
    Up,
    SysDown,
    SysUp,
}

/// One key message a test window read (for the selftest's `input-key` and `input-repeat`): its kind, the
/// virtual key (`wParam`), and from `lParam` the scan code (bits 16 to 23), the extended bit (24) and whether the key
/// was down before (30); `time` is the message's, in milliseconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyMessage {
    pub kind: KeyKind,
    pub vk: u16,
    pub scan: u8,
    pub extended: bool,
    pub previous: bool,
    pub time: u32,
}

impl KeyMessage {
    /// The key message `message` with these parameters, `None` for any other message.
    #[must_use]
    pub fn decode(message: u32, wparam: usize, lparam: isize, time: u32) -> Option<Self> {
        let kind = match message {
            0x0100 => KeyKind::Down,
            0x0101 => KeyKind::Up,
            0x0104 => KeyKind::SysDown,
            0x0105 => KeyKind::SysUp,
            _ => return None,
        };
        let bit = |n: u32| lparam & (1 << n) != 0;
        Some(Self {
            kind,
            vk: (wparam & 0xFFFF) as u16,
            scan: ((lparam >> 16) & 0xFF) as u8,
            extended: bit(24),
            previous: bit(30),
            time,
        })
    }

    /// A `WM_KEYDOWN` or a `WM_SYSKEYDOWN`.
    #[must_use]
    pub fn down(&self) -> bool {
        matches!(self.kind, KeyKind::Down | KeyKind::SysDown)
    }
}

/// What `--keys` did: the foreground thread's keyboard layout before the first event (`None` with no foreground
/// window), each `Down` and `Up` step's `SendInput`, each `Read` step's state, in order, and the input desktop's name
/// after the last event.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Keyed {
    pub layout: Option<u32>,
    pub events: Vec<Result<(), Failure>>,
    pub reads: Vec<Result<KeyState, Failure>>,
    pub desktop: Result<String, Failure>,
}

/// What `--key-repeat` did (PA-43): whether the test window was the
/// foreground one after the click, nothing being injected when it wasn't; the `WM_KEYDOWN`s of `a` counted over the
/// hold and the first repeat's time after the key-down; bit 30 of the second key-down's `lParam` (`None` when that
/// message never arrived); how many of the five keys read down before their release; and the time until none read
/// down, `None` past the 200 ms poll.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Repeated {
    pub foreground: bool,
    pub downs: u32,
    pub first: Option<Duration>,
    pub previous: Option<bool>,
    pub down_before: u32,
    pub none_after: Option<Duration>,
}

/// `--switch`'s kind (PA-06): `lock` calls `LockWorkStation` after the ready
/// frame; `cad` leaves the switch to the parent's `SendSAS`, sent when it reads `switch.ready`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Switch {
    Lock,
    Cad,
}

impl Switch {
    /// The kind's name in `--switch` and in its `switch.<kind>` line.
    pub fn name(self) -> &'static str {
        match self {
            Switch::Lock => "lock",
            Switch::Cad => "cad",
        }
    }

    /// The kind named `name`, if one is.
    pub fn parse(name: &str) -> Option<Switch> {
        [Switch::Lock, Switch::Cad]
            .into_iter()
            .find(|kind| kind.name() == name)
    }
}

/// What `--switch` saw: the output duplicated and its first acquired frame
/// (the ready one); the time from that frame to the first `DXGI_ERROR_ACCESS_LOST`, `None` when none arrived (no
/// switch); the input desktop the last attempt read; the time from that `ACCESS_LOST` to the end of the recovery and
/// its attempts; and the first non-black copy, or the last attempt's copy or failure.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Switched {
    pub output: (usize, usize),
    pub ready: Frame,
    pub lost: Option<Duration>,
    pub desktop: Option<String>,
    pub recovered: Duration,
    pub attempts: u32,
    pub copied: Result<Image, Failure>,
}

/// How long `--switch` tries to recover after the first `DXGI_ERROR_ACCESS_LOST`.
pub const RECOVER: Duration = Duration::from_secs(10);
/// The time between two recovery attempts: a lock passes through `Winlogon`, where calls are denied for about 100 ms.
pub const RETRY: Duration = Duration::from_millis(100);
/// The most `AcquireNextFrame` calls of one recovery attempt.
pub const TRIES: u32 = 10;
/// The share of pixels ([`Image::nonblack`]) from which a copy isn't black: the share the probe judges by.
pub const NONBLACK: f64 = 0.01;
/// PA-06's second arm ([`Image::shows`]): the least lit pixels, and the least peak luma, of a copy under [`NONBLACK`]
/// that isn't black (the Ctrl+Alt+Del screen's white text lights thousands of pixels at luma 255).
pub const LIT: u64 = 1000;
pub const LUMA: u32 = 128;

/// One recovery attempt: the input desktop's name, when it was read, and the copied frame or the failed call.
pub type Attempt = (Option<String>, Result<Image, Failure>);

/// What [`recover`] ended with: the last attempt's desktop, the time from the first `ACCESS_LOST` to that attempt's
/// end, the attempts made, and the last attempt's copy or failure.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Recovered {
    pub desktop: Option<String>,
    pub recovered: Duration,
    pub attempts: u32,
    pub copied: Result<Image, Failure>,
}

/// `--switch`'s recovery after the first `ACCESS_LOST`: `attempt`s [`RETRY`] apart until one copies a frame
/// that isn't black ([`Image::shows`]), or `clock`, the time since that `ACCESS_LOST`, reaches [`RECOVER`]. A failed call or a black copy
/// ends that attempt only. As in [`wait_locked`], the calls, the clock and the sleep are injected.
pub fn recover(
    attempt: &mut dyn FnMut() -> Attempt,
    clock: &mut dyn FnMut() -> Duration,
    sleep: &mut dyn FnMut(Duration),
) -> Recovered {
    let mut attempts = 0u32;
    loop {
        let (desktop, copied) = attempt();
        attempts = attempts.saturating_add(1);
        let recovered = clock();
        let lit = copied.as_ref().is_ok_and(Image::shows);
        if lit || recovered >= RECOVER {
            return Recovered {
                desktop,
                recovered,
                attempts,
                copied,
            };
        }
        sleep(RETRY);
    }
}

/// The probe's checks, one method each; the probe binary calls them in order and judges them.
///
/// Every check runs on the calling thread, which [`Probe::attach`] moves to the input desktop.
pub trait Probe {
    /// Reads the identity values.
    fn identity(&mut self) -> Result<Identity, Failure>;
    /// Attaches the calling thread to the input desktop and returns that desktop's name.
    fn attach(&mut self) -> Result<String, Failure>;
    /// [`Probe::attach`], the input desktop opened with exactly `rights` (PA-44's rights half).
    /// Unsupported unless an implementation says otherwise.
    fn attach_with(&mut self, rights: Rights) -> Result<String, Failure> {
        let _ = rights;
        unsupported("OpenInputDesktop")
    }
    /// Lists the DXGI adapters with their outputs and modes.
    fn adapters(&mut self) -> Result<Vec<Adapter>, Failure>;
    /// Duplicates output `output` of adapter `adapter` (indices into [`Probe::adapters`]' list) for `frames` calls
    /// of `AcquireNextFrame`.
    fn duplicate(
        &mut self,
        adapter: usize,
        output: usize,
        frames: u32,
    ) -> Result<Duplication, Failure>;
    /// Makes each of PA-08's three devices for output `output` of adapter `adapter` and duplicates the output on it.
    /// Unsupported unless an implementation says otherwise, so the fakes of the other checks need not.
    fn devices(&mut self, adapter: usize, output: usize) -> Result<Vec<Device>, Failure> {
        let _ = (adapter, output);
        Err(Failure {
            call: "D3D11CreateDevice",
            code: Code::Unsupported,
        })
    }
    /// Grabs the virtual screen `grabs` times with GDI.
    fn gdi(&mut self, grabs: u32) -> Result<Grab, Failure>;
    /// Moves the pointer with `SendInput`, reads it back and moves it back.
    fn input(&mut self) -> Result<Pointer, Failure>;
    /// Reads the `SoftwareSASGeneration` policy value, `None` when it is absent.
    fn sas_policy(&mut self) -> Result<Option<u32>, Failure>;
    /// Sends the secure attention sequence with `SendSAS(FALSE)`.
    fn send_sas(&mut self) -> Result<(), Failure>;
    /// Writes `value` as the DWORD `SoftwareSASGeneration` under the key [`Probe::sas_policy`] reads. Unsupported
    /// unless an implementation says otherwise, as is [`Probe::sas_delete`].
    fn sas_write(&mut self, value: u32) -> Result<(), Failure> {
        let _ = value;
        unsupported("RegSetKeyValueW")
    }
    /// Deletes that value, one already absent being success.
    fn sas_delete(&mut self) -> Result<(), Failure> {
        unsupported("RegDeleteKeyValueW")
    }
    /// Duplicates output `output` of adapter `adapter` for `frames` calls while a window of the probe's moves across
    /// it, and counts the frames' metadata (PA-10). Unsupported unless an implementation says otherwise.
    fn damage(&mut self, adapter: usize, output: usize, frames: u32) -> Result<Damage, Failure> {
        let _ = (adapter, output, frames);
        Err(Failure {
            call: "AcquireNextFrame",
            code: Code::Unsupported,
        })
    }
    /// Calls `LockWorkStation` and waits up to `wait` for the input desktop to read `Winlogon` and the session's flags
    /// to read locked ([`wait_locked`], PA-37). Unsupported
    /// unless an implementation says otherwise, so the fakes of the other checks need not.
    fn lock(&mut self, wait: Duration) -> Result<Locked, Failure> {
        let _ = wait;
        Err(Failure {
            call: "LockWorkStation",
            code: Code::Unsupported,
        })
    }
    /// On a new thread: reads its desktop, takes `holder`, attaches to the input desktop as [`Probe::attach`] does
    /// and reads its desktop again (PA-12). A failure is the holder's: the device or the window couldn't be made.
    /// Unsupported unless an implementation says otherwise, so the fakes of the other checks need not.
    fn follow(&mut self, holder: Holder) -> Result<Followed, Failure> {
        let _ = holder;
        Err(Failure {
            call: "SetThreadDesktop",
            code: Code::Unsupported,
        })
    }
    /// Sends [`Probe::input`]'s move from the calling thread, which the probe has not attached, and has a second thread
    /// read the pointer on the input desktop before and after it (PA-23's wrong-desktop half). A failure is the
    /// virtual screen's. Unsupported unless an implementation says otherwise, so the fakes of the other checks need
    /// not.
    fn input_unattached(&mut self) -> Result<Unattached, Failure> {
        Err(Failure {
            call: "SendInput",
            code: Code::Unsupported,
        })
    }
    /// Writes `text` as `CF_UNICODETEXT` from a thread set to `on`, closing the clipboard under `close` (PA-47,
    /// PA-98). Unsupported unless an implementation says otherwise, as are the other `clip_` methods.
    fn clip_write(&mut self, on: On, text: &str, close: Close) -> Result<(), Failure> {
        let _ = (on, text, close);
        unsupported("OpenClipboard")
    }
    /// Reads `CF_UNICODETEXT` from a thread set to `on`, closing under `close`; `None` if the clipboard has no text.
    fn clip_read(&mut self, on: On, close: Close) -> Result<Option<String>, Failure> {
        let _ = (on, close);
        unsupported("OpenClipboard")
    }
    /// The `WM_CLIPBOARDUPDATE`s a message-only listener on Default has read; the first call starts it (PA-49).
    fn clip_heard(&mut self) -> Result<u32, Failure> {
        unsupported("AddClipboardFormatListener")
    }
    /// Times `opens` opens on Default, each retried until it succeeds or `bound` runs out, against a contender (PA-49).
    fn clip_contention(&mut self, opens: u32, bound: Duration) -> Result<Contended, Failure> {
        let _ = (opens, bound);
        unsupported("OpenClipboard")
    }
    /// Calls `GetClipboardAccessToken` from a thread on Default impersonating the console's user (PA-98).
    fn clip_token(&mut self) -> Result<Whose, Failure> {
        unsupported("GetClipboardAccessToken")
    }
    /// The same call from the probe's own SYSTEM thread, not impersonating.
    fn clip_token_self(&mut self) -> Result<Whose, Failure> {
        unsupported("GetClipboardAccessToken")
    }
    /// The image name of the process whose window has the clipboard open, read on `on`, `None` if none has; a failed
    /// `GetOpenClipboardWindow` is its failure, never `None`.
    fn clip_holder(&mut self, on: On) -> Result<Option<String>, Failure> {
        let _ = on;
        unsupported("GetOpenClipboardWindow")
    }
    /// Writes `text` closed under `close`, then pastes it into `target` and reads it back (PA-50, PA-48). Unsupported
    /// unless an implementation says otherwise.
    fn paste(&mut self, target: Target, text: &str, close: Close) -> Result<Pasted, Failure> {
        let _ = (target, text, close);
        unsupported("FindWindowExW")
    }
    /// Sends `steps`' events in order, one `SendInput` each, and reads each `Read` on a thread of its own attached to
    /// the input desktop. Unsupported unless an implementation says otherwise.
    fn keys(&mut self, steps: &[Step]) -> Result<Keyed, Failure> {
        let _ = steps;
        unsupported("SendInput")
    }
    /// On a test window of its own made the foreground one: holds `a` down for `hold` while the window's thread
    /// counts its key-downs, sends a second key-down and its key-up, then presses the five keys of PA-43's detach,
    /// reads them down, releases them in one `SendInput` and polls until none reads down. Unsupported
    /// unless an implementation says otherwise.
    fn key_repeat(&mut self, hold: Duration) -> Result<Repeated, Failure> {
        let _ = hold;
        unsupported("CreateWindowExW")
    }
    /// Duplicates the first attached output on `Default` for up to `frames` acquires, calls `ready` with that output
    /// at the first acquired frame, switches as `kind` says, and recovers on the input desktop after the first
    /// `DXGI_ERROR_ACCESS_LOST` (PA-06). Unsupported unless an implementation says
    /// otherwise.
    fn switch(
        &mut self,
        kind: Switch,
        frames: u32,
        ready: &mut dyn FnMut((usize, usize)),
    ) -> Result<Switched, Failure> {
        let _ = (kind, frames, ready);
        unsupported("DuplicateOutput")
    }
    /// Makes the virtual display the console's primary one: reads the display configuration, decides for the mode
    /// `want` and `layout` and applies an `Apply`; no other decision changes
    /// anything. A failure is the failed call's, or `display::apply`'s own. Unsupported unless an implementation
    /// says otherwise, so the fakes of the other checks need not.
    fn set_display(&mut self, want: Mode, layout: Layout) -> Result<Displayed, Failure> {
        let _ = (want, layout);
        Err(Failure {
            call: "GetDisplayConfigBufferSizes",
            code: Code::Unsupported,
        })
    }
}

/// A default method's answer: `call` isn't made by this implementation.
#[rustfmt::skip]
fn unsupported<T>(call: &'static str) -> Result<T, Failure> { Err(Failure { call, code: Code::Unsupported }) }

#[cfg(test)]
mod tests;
