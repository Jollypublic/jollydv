//! The probe's GDI grabs of the virtual screen, its pointer check and its DPI awareness, and the pointer check from
//! the wrong desktop (PA-23).
//!
//! Every GDI object is released or deleted by a guard on every path, in the reverse of the order it was made.

use std::thread;
use std::time::{Duration, Instant};

use windows::Win32::Foundation::{
    ERROR_ACCESS_DENIED, GetLastError, POINT, SetLastError, WIN32_ERROR,
};
use windows::Win32::Graphics::Gdi::*;
use windows::Win32::UI::HiDpi::{
    DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2, SetProcessDpiAwarenessContext,
};
use windows::Win32::UI::Input::KeyboardAndMouse::*;
use windows::Win32::UI::WindowsAndMessaging::*;
use windows::core::Error;

use super::damage::Window;
use super::{Code, Failure, Grab, Image, Pointer, Unattached, VirtualScreen, to_absolute};
use crate::desktop::{self, Desktop};
use crate::launch::code_of;

/// How far from the virtual screen's centre the pointer is moved.
const OFFSET: (i32, i32) = (17, 11);
/// How often and for how long `GetCursorPos` is polled after the move.
const POLL: Duration = Duration::from_millis(10);
const POLL_FOR: Duration = Duration::from_millis(200);

/// Makes the process per-monitor DPI aware (v2), so GDI, DXGI and input agree on pixels. A process whose
/// awareness is set already gets `ERROR_ACCESS_DENIED`, which is no failure.
pub(super) fn dpi_aware() -> Result<(), Failure> {
    let context = DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2;
    // SAFETY: the call takes one of the predefined contexts and no pointer.
    match unsafe { SetProcessDpiAwarenessContext(context) } {
        Err(error) if code_of(&error) != Code::Win32(ERROR_ACCESS_DENIED.0) => {
            Err(failed("SetProcessDpiAwarenessContext")(error))
        }
        _ => Ok(()),
    }
}

/// `grabs` timed copies of the virtual screen into a 32-bit top-down DIB section, the last read into an [`Image`].
pub(super) fn grab(grabs: u32) -> Result<Grab, Failure> {
    let VirtualScreen {
        left,
        top,
        width,
        height,
    } = virtual_screen()?;
    // SAFETY: no window, so the DC of the whole screen; the guard below releases it once.
    let screen = unsafe { GetDC(None) };
    if screen.is_invalid() {
        return Err(none("GetDC"));
    }
    // SAFETY: `screen` is GetDC's for no window, released here only.
    let _screen = Defer(move || unsafe {
        ReleaseDC(None, screen);
    });
    // SAFETY: `screen` is a live DC; the guard below deletes the new one once.
    let memory = unsafe { CreateCompatibleDC(Some(screen)) };
    if memory.is_invalid() {
        return Err(none("CreateCompatibleDC"));
    }
    // SAFETY: `memory` is CreateCompatibleDC's, deleted here only, after `_selected` has restored its bitmap.
    let _memory = Defer(move || unsafe {
        let _ = DeleteDC(memory);
    });
    let header = BITMAPINFOHEADER {
        biSize: size_of::<BITMAPINFOHEADER>() as u32,
        biWidth: width,
        // Negative: top-down, the first row at the lowest address.
        biHeight: -height,
        biPlanes: 1,
        biBitCount: 32,
        biCompression: BI_RGB.0,
        ..Default::default()
    };
    let info = BITMAPINFO {
        bmiHeader: header,
        ..Default::default()
    };
    let mut bits = std::ptr::null_mut();
    // SAFETY: `info` is a valid description and `bits` a live pointer the call writes; no section is given, so the
    // system allocates the pixels, which live until the bitmap is deleted.
    let bitmap =
        unsafe { CreateDIBSection(Some(screen), &info, DIB_RGB_COLORS, &mut bits, None, 0) }
            .map_err(failed("CreateDIBSection"))?;
    // SAFETY: `bitmap` is CreateDIBSection's, deleted here only, once `_selected` has taken it out of `memory`.
    let _bitmap = Defer(move || unsafe {
        let _ = DeleteObject(bitmap.into());
    });
    if bits.is_null() {
        return Err(none("CreateDIBSection"));
    }
    // SAFETY: `memory` and `bitmap` are live; the guard below selects the old bitmap back once.
    let old = unsafe { SelectObject(memory, bitmap.into()) };
    if old.is_invalid() {
        return Err(none("SelectObject"));
    }
    // SAFETY: `old` is the object `memory` held before; selecting it back frees `bitmap` for deletion.
    let _selected = Defer(move || unsafe {
        SelectObject(memory, old);
    });
    let mut ms = Vec::with_capacity(grabs as usize);
    for _ in 0..grabs {
        let start = Instant::now();
        // SAFETY: both DCs are live, and `memory` holds a bitmap of the virtual screen's size.
        unsafe {
            BitBlt(
                memory,
                0,
                0,
                width,
                height,
                Some(screen),
                left,
                top,
                SRCCOPY | CAPTUREBLT,
            )
        }
        .map_err(failed("BitBlt"))?;
        ms.push(u32::try_from(start.elapsed().as_millis()).unwrap_or(u32::MAX));
    }
    // SAFETY: takes nothing; it ends GDI's batch, so the pixels are written before they are read.
    let _ = unsafe { GdiFlush() };
    let (width, height) = (width.cast_unsigned(), height.cast_unsigned());
    let stride = width as usize * 4;
    // SAFETY: a 32-bit DIB of `width` by `height` has `height` rows of `stride` bytes (4-byte aligned already) at
    // `bits`, live until `_bitmap` deletes it on return.
    let pixels = unsafe { std::slice::from_raw_parts(bits.cast::<u8>(), stride * height as usize) };
    let image = Image {
        width,
        height,
        stride,
        bytes: pixels.to_vec(),
    };
    Ok(Grab { image, ms })
}

/// Moves the pointer to the virtual screen's centre plus [`OFFSET`], reads it back until it is there or
/// [`POLL_FOR`] has passed, then moves it back.
pub(super) fn input() -> Result<Pointer, Failure> {
    let screen = virtual_screen()?;
    let target = target(screen);
    let home = cursor()?;
    let sent = move_to(target, screen)?;
    let pointer = poll(sent, target);
    // Moved back even if a read failed; the move back is best effort, as the check is the first move.
    let _ = move_to(home, screen);
    pointer
}

/// PA-23's wrong-desktop half: [`input`]'s one move sent from the calling thread, which the probe has left on its own
/// desktop, before anything is read on it. The pointer is read, before and after, by threads attached to the input
/// desktop, the second of which moves it back if it moved; a window of this thread's, over the virtual screen, shows
/// whether the move came to this thread's desktop instead.
pub(super) fn input_unattached() -> Result<Unattached, Failure> {
    let screen = virtual_screen()?;
    let target = target(screen);
    let window = Window::over(screen);
    let before = attached(cursor);
    let (sent, error) = send_move(target, screen);
    let after = attached(move || {
        let read = poll(sent, target)?.read;
        if let Some(home) = before.ok().filter(|&home| home != read) {
            // Best effort, as in `input`.
            let _ = move_to(home, screen);
        }
        Ok(read)
    });
    Ok(Unattached {
        sent,
        error,
        target,
        cursor: before.and_then(|before| Ok((before, after?))),
        window: window.map(|window| window.saw(target, POLL_FOR)),
    })
}

/// Runs `read` on a new thread that first attaches to the input desktop, as the probe's attach does.
fn attached<T: Send + 'static>(
    read: impl FnOnce() -> Result<T, Failure> + Send + 'static,
) -> Result<T, Failure> {
    let on_input = move || {
        let attach = desktop::Win32Desktop.attach();
        attach.map_err(|e| Failure::from_io("OpenInputDesktop", &e))?;
        read()
    };
    // A thread that panicked has no result; no call failed, so no code.
    let lost = fail("thread::join", Code::Unsupported);
    thread::spawn(on_input).join().unwrap_or(Err(lost))
}

/// The pointer check's target: the virtual screen's centre plus [`OFFSET`].
fn target(screen: VirtualScreen) -> (i32, i32) {
    let (x, y) = (
        screen.left + screen.width / 2,
        screen.top + screen.height / 2,
    );
    (x + OFFSET.0, y + OFFSET.1)
}

/// Reads the pointer every [`POLL`] until it is within 1 px of `target` or [`POLL_FOR`] has passed.
fn poll(sent: u32, target: (i32, i32)) -> Result<Pointer, Failure> {
    let deadline = Instant::now() + POLL_FOR;
    let mut pointer = Pointer {
        sent,
        target,
        read: cursor()?,
    };
    while !pointer.reached() && Instant::now() < deadline {
        thread::sleep(POLL);
        pointer.read = cursor()?;
    }
    Ok(pointer)
}

/// One absolute `SendInput` move to `point` on the virtual desk; the count of events it inserted, 0 a failure.
fn move_to(point: (i32, i32), screen: VirtualScreen) -> Result<u32, Failure> {
    match send_move(point, screen) {
        (0, error) => Err(fail("SendInput", Code::Win32(error))),
        (sent, _) => Ok(sent),
    }
}

/// [`move_to`]'s call: the count `SendInput` returned and `GetLastError` just after it, the last error cleared just
/// before, so that a full count reads 0 unless the call itself set one (PA-23 prints both).
fn send_move(point: (i32, i32), screen: VirtualScreen) -> (u32, u32) {
    let (dx, dy) = to_absolute(point, screen);
    let mi = MOUSEINPUT {
        dx,
        dy,
        dwFlags: MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK,
        ..Default::default()
    };
    let input = INPUT {
        r#type: INPUT_MOUSE,
        Anonymous: INPUT_0 { mi },
    };
    // SAFETY: `SetLastError` takes a value and no pointer; `SendInput` gets one live, mouse-typed INPUT, of the size
    // given; `GetLastError` takes nothing and is read at once, before any other call.
    unsafe {
        SetLastError(WIN32_ERROR(0));
        let sent = SendInput(&[input], size_of::<INPUT>() as i32);
        (sent, GetLastError().0)
    }
}

pub(super) fn cursor() -> Result<(i32, i32), Failure> {
    let mut point = POINT::default();
    // SAFETY: `point` is a live POINT the call writes.
    unsafe { GetCursorPos(&mut point) }.map_err(failed("GetCursorPos"))?;
    Ok((point.x, point.y))
}

/// The virtual screen, as `GetSystemMetrics` gives it; a size below 1 px is its failure, which has no code.
pub(super) fn virtual_screen() -> Result<VirtualScreen, Failure> {
    // SAFETY: the call takes an index and no pointer.
    let metric = |index| unsafe { GetSystemMetrics(index) };
    let screen = VirtualScreen {
        left: metric(SM_XVIRTUALSCREEN),
        top: metric(SM_YVIRTUALSCREEN),
        width: metric(SM_CXVIRTUALSCREEN),
        height: metric(SM_CYVIRTUALSCREEN),
    };
    if screen.width < 1 || screen.height < 1 {
        return Err(none("GetSystemMetrics"));
    }
    Ok(screen)
}

/// Runs its closure when dropped, so each GDI object is released on every path.
struct Defer<F: FnMut()>(F);

impl<F: FnMut()> Drop for Defer<F> {
    fn drop(&mut self) {
        (self.0)();
    }
}

fn fail(call: &'static str, code: Code) -> Failure {
    Failure { call, code }
}

fn failed(call: &'static str) -> impl FnOnce(Error) -> Failure {
    move |error| fail(call, code_of(&error))
}

/// A call that failed without an error code: `GetDC`, `CreateCompatibleDC`, `SelectObject` and `GetSystemMetrics`
/// document none.
fn none(call: &'static str) -> Failure {
    fail(call, Code::Unsupported)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// On Windows only, on a desktop: each grab is timed, and the image is the virtual screen's size.
    #[test]
    fn a_grab_is_the_virtual_screen() {
        let screen = virtual_screen().unwrap();
        let grab = grab(2).unwrap();
        assert_eq!(grab.ms.len(), 2);
        let size = (grab.image.width, grab.image.height);
        assert_eq!(size, (screen.width as u32, screen.height as u32));
        assert_eq!(grab.image.bytes.len(), grab.image.stride * size.1 as usize);
    }

    /// On Windows only, on a desktop: PA-23's check ends on any desktop and aims where the pointer check aims.
    #[test]
    fn the_unattached_check_ends_and_aims_at_the_pointer_checks_target() {
        let seen = input_unattached().unwrap();
        assert_eq!(seen.target, target(virtual_screen().unwrap()));
    }
}
