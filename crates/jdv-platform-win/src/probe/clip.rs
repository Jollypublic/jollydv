//! The probe's clipboard checks (PA-47, PA-49 and PA-98).
//!
//! Each call runs on a thread set to its desktop of `WinSta0` by name and set back before the handle is closed. A
//! write owns the clipboard through a message-only `STATIC` window of that thread; a read opens it with no window.
//! `CloseClipboard` runs under the token [`Close`] names, and is called whatever the impersonation did.

use std::os::windows::io::{FromRawHandle, OwnedHandle};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering::SeqCst};
use std::sync::{Arc, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use windows::Win32::Foundation::{
    ERROR_INVALID_DATA, GENERIC_ALL, GlobalFree, HANDLE, HGLOBAL, HWND,
};
use windows::Win32::Foundation::{FreeLibrary, HMODULE, SetLastError, WIN32_ERROR};
use windows::Win32::Security::{
    ImpersonateAnonymousToken, RevertToSelf, TOKEN_QUERY, TOKEN_USER, TokenUser,
};
use windows::Win32::System::DataExchange::*;
use windows::Win32::System::LibraryLoader::{
    GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
};
use windows::Win32::System::Memory::{
    GMEM_MOVEABLE, GlobalAlloc, GlobalLock, GlobalSize, GlobalUnlock,
};
use windows::Win32::System::StationsAndDesktops::*;
use windows::Win32::System::Threading::QueryFullProcessImageNameW;
use windows::Win32::System::Threading::{GetCurrentThread, GetCurrentThreadId, OpenThreadToken};
use windows::Win32::System::Threading::{
    OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
};
use windows::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DestroyWindow, GetWindowThreadProcessId, HWND_MESSAGE,
};
use windows::Win32::UI::WindowsAndMessaging::{MSG, PM_REMOVE, PeekMessageW, WM_CLIPBOARDUPDATE};
use windows::core::{BOOL, Error, PCWSTR, s, w};

use super::session::{information, sid_string};
use super::{Close, Code, Contended, Failure, On, Whose};
use crate::clipboard_text::{from_clipboard, to_clipboard};
use crate::launch::code_of;
use crate::user_file::{self, TokenSource};

/// `CF_UNICODETEXT`, 13 among Microsoft's standard clipboard formats (the `Ole` feature's constant, not taken for one
/// value).
const TEXT: u32 = 13;

pub(super) fn fail(call: &'static str) -> impl FnOnce(Error) -> Failure {
    move |error| Failure {
        call,
        code: code_of(&error),
    }
}

/// `call`'s failure from the thread's last error.
pub(super) fn last(call: &'static str) -> Failure {
    fail(call)(Error::from_thread())
}

#[rustfmt::skip]
fn win32(call: &'static str, code: u32) -> Failure { Failure { call, code: Code::Win32(code) } }

/// A thread that ended without a result; no call failed, so no code.
#[rustfmt::skip]
fn lost(call: &'static str) -> Failure { Failure { call, code: Code::Unsupported } }

/// The calling thread set to `on`'s desktop until dropped, then set back to its first one before the handle is closed.
struct Entered {
    first: HDESK,
    desk: HDESK,
}

fn enter(on: On) -> Result<Entered, Failure> {
    let name = if on == On::Default {
        w!("Default")
    } else {
        w!("Winlogon")
    };
    // SAFETY: the calling thread's own id; the handle the call gives needs no closing.
    let first =
        unsafe { GetThreadDesktop(GetCurrentThreadId()) }.map_err(fail("GetThreadDesktop"))?;
    // SAFETY: `name` is a NUL-terminated literal; the handle is closed once, by `Entered` or below.
    let desk = unsafe { OpenDesktopW(name, DESKTOP_CONTROL_FLAGS(0), false, GENERIC_ALL.0) };
    let desk = desk.map_err(fail("OpenDesktopW"))?;
    // SAFETY: `desk` is open, and the thread is new, so it has no window or hook yet.
    if let Err(error) = unsafe { SetThreadDesktop(desk) } {
        // SAFETY: opened above and not in use.
        let _ = unsafe { CloseDesktop(desk) };
        return Err(fail("SetThreadDesktop")(error));
    }
    Ok(Entered { first, desk })
}

impl Drop for Entered {
    fn drop(&mut self) {
        // SAFETY: the thread's first desktop; the thread's windows on `desk` were dropped before this guard.
        let _ = unsafe { SetThreadDesktop(self.first) };
        // SAFETY: opened by `enter` and closed once, here; it fails harmlessly if the thread is still on it.
        let _ = unsafe { CloseDesktop(self.desk) };
    }
}

/// Runs `f` on a new thread set to `on`'s desktop, and waits for it.
#[rustfmt::skip]
fn on_desktop<T: Send>(on: On, f: impl FnOnce() -> Result<T, Failure> + Send) -> Result<T, Failure> {
    let run = || enter(on).and_then(|_entered| f());
    thread::scope(|scope| scope.spawn(run).join().unwrap_or(Err(lost("thread::join"))))
}

/// A message-only `STATIC` window of the calling thread, destroyed on drop.
struct Owner(HWND);

impl Owner {
    #[rustfmt::skip]
    fn new() -> Result<Self, Failure> {
        let (ex, style, parent) = (Default::default(), Default::default(), Some(HWND_MESSAGE));
        // SAFETY: a system class and no title; the parent `HWND_MESSAGE` makes it message-only; no menu or parameter.
        let made = unsafe { CreateWindowExW(ex, w!("STATIC"), PCWSTR::null(), style, 0, 0, 0, 0, parent, None, None, None) };
        made.map(Self).map_err(fail("CreateWindowExW"))
    }
}

impl Drop for Owner {
    fn drop(&mut self) {
        // SAFETY: this thread's live window, destroyed once, here.
        let _ = unsafe { DestroyWindow(self.0) };
    }
}

/// The anonymous token's impersonation, ended on drop; a failed revert ends the process, as `user_file`'s guard does.
struct Anonymous;

impl Drop for Anonymous {
    fn drop(&mut self) {
        // SAFETY: a call with no arguments; it ends this thread's impersonation.
        if unsafe { RevertToSelf() }.is_err() {
            std::process::abort();
        }
    }
}

/// The console user's token, from `WTSQueryUserToken`.
fn user() -> Result<user_file::Token, Failure> {
    user_file::Console
        .token()
        .map_err(|code| win32("WTSQueryUserToken", code))
}

/// Impersonates the console user on this thread until the guard is dropped.
fn as_user() -> Result<user_file::Guard, Failure> {
    user_file::impersonate(&user()?).map_err(|code| win32("ImpersonateLoggedOnUser", code))
}

/// Closes the clipboard this thread opened, under `close`'s token, then reverts; it is closed whatever the
/// impersonation did, and a failed impersonation is the result.
fn close(close: Close) -> Result<(), Failure> {
    let (mut anonymous, mut user) = (None, None);
    let posed = match close {
        Close::Plain => Ok(()),
        // SAFETY: the calling thread's pseudo handle, which the call makes impersonate the anonymous token.
        Close::Anonymous => unsafe { ImpersonateAnonymousToken(GetCurrentThread()) }
            .map(|()| anonymous = Some(Anonymous))
            .map_err(fail("ImpersonateAnonymousToken")),
        Close::User => as_user().map(|guard| user = Some(guard)),
    };
    // SAFETY: this thread has the clipboard open.
    let closed = unsafe { CloseClipboard() }.map_err(fail("CloseClipboard"));
    drop((anonymous, user));
    posed.and(closed)
}

/// Writes `text` as `CF_UNICODETEXT` on `on` and closes under `mode`.
pub(super) fn write(on: On, text: &str, mode: Close) -> Result<(), Failure> {
    let units = to_clipboard(text).map_err(|_| win32("to_clipboard", ERROR_INVALID_DATA.0))?;
    on_desktop(on, || {
        let owner = Owner::new()?;
        // SAFETY: `owner` is this thread's live window, which `EmptyClipboard` makes the owner.
        unsafe { OpenClipboard(Some(owner.0)) }.map_err(fail("OpenClipboard"))?;
        let set = set(&units);
        let closed = close(mode);
        set.and(closed)
    })
}

/// Empties the open clipboard and sets `units`; the memory is freed here unless the clipboard took it.
fn set(units: &[u16]) -> Result<(), Failure> {
    // SAFETY: this thread has the clipboard open with its window.
    unsafe { EmptyClipboard() }.map_err(fail("EmptyClipboard"))?;
    // SAFETY: a movable allocation of the text's bytes, which nothing else holds.
    let memory =
        unsafe { GlobalAlloc(GMEM_MOVEABLE, size_of_val(units)) }.map_err(fail("GlobalAlloc"))?;
    // SAFETY: `memory` is live; a null pointer is a failed lock.
    let at = unsafe { GlobalLock(memory) }.cast::<u16>();
    let set = if at.is_null() {
        Err(last("GlobalLock"))
    } else {
        // SAFETY: `at` points to `units.len()` writable units, locked once; no one else reads them before the unlock.
        unsafe { std::ptr::copy_nonoverlapping(units.as_ptr(), at, units.len()) };
        // SAFETY: locked once above; its result only says whether another lock remains.
        let _ = unsafe { GlobalUnlock(memory) };
        // SAFETY: the clipboard is open and owned by this thread's window; on success the system owns `memory`.
        unsafe { SetClipboardData(TEXT, Some(HANDLE(memory.0))) }
            .map(drop)
            .map_err(fail("SetClipboardData"))
    };
    if set.is_err() {
        // SAFETY: an allocation no one else owns, freed once.
        let _ = unsafe { GlobalFree(Some(memory)) };
    }
    set
}

/// Reads `CF_UNICODETEXT` on `on` and closes under `mode`; `None` when the clipboard holds no text.
pub(super) fn read(on: On, mode: Close) -> Result<Option<String>, Failure> {
    on_desktop(on, || {
        // SAFETY: no window: a read needs none.
        unsafe { OpenClipboard(None) }.map_err(fail("OpenClipboard"))?;
        let text = text();
        let closed = close(mode);
        text.and_then(|text| closed.map(|()| text))
    })
}

/// The open clipboard's text, through `clipboard_text`'s rules.
fn text() -> Result<Option<String>, Failure> {
    // SAFETY: the clipboard is open on this thread; an error means the format is absent.
    if unsafe { IsClipboardFormatAvailable(TEXT) }.is_err() {
        return Ok(None);
    }
    // SAFETY: as above; the handle is the clipboard's and is never freed here.
    let memory = HGLOBAL(
        unsafe { GetClipboardData(TEXT) }
            .map_err(fail("GetClipboardData"))?
            .0,
    );
    // SAFETY: `memory` is the clipboard's live handle while it is open.
    let (at, bytes) = unsafe { (GlobalLock(memory).cast::<u16>(), GlobalSize(memory)) };
    if at.is_null() {
        return Err(last("GlobalLock"));
    }
    // SAFETY: the lock gives `bytes` readable, aligned bytes, copied as whole units before the unlock.
    let units = unsafe { std::slice::from_raw_parts(at, bytes / 2) }.to_vec();
    // SAFETY: locked once above.
    let _ = unsafe { GlobalUnlock(memory) };
    from_clipboard(&units)
        .map(Some)
        .map_err(|_| win32("from_clipboard", ERROR_INVALID_DATA.0))
}

/// PA-49's listener: a thread on Default with a message-only window registered by `AddClipboardFormatListener`,
/// counting `WM_CLIPBOARDUPDATE` until dropped.
#[derive(Debug)]
pub(super) struct Listener {
    heard: Arc<AtomicU32>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Listener {
    /// Starts the listener, once its window is registered.
    pub(super) fn start() -> Result<Self, Failure> {
        let (heard, stop, (started, wait)) = (
            Arc::<AtomicU32>::default(),
            Arc::<AtomicBool>::default(),
            mpsc::channel(),
        );
        let (count, until) = (Arc::clone(&heard), Arc::clone(&stop));
        let thread = thread::spawn(move || {
            if let Err(failure) = listen(&started, &count, &until) {
                let _ = started.send(Err(failure));
            }
        });
        wait.recv().unwrap_or(Err(lost("thread::spawn")))?;
        Ok(Self {
            heard,
            stop,
            thread: Some(thread),
        })
    }

    pub(super) fn heard(&self) -> u32 {
        self.heard.load(SeqCst)
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        self.stop.store(true, SeqCst);
        let _ = self.thread.take().map(JoinHandle::join);
    }
}

fn listen(
    started: &mpsc::Sender<Result<(), Failure>>,
    heard: &AtomicU32,
    stop: &AtomicBool,
) -> Result<(), Failure> {
    let _entered = enter(On::Default)?;
    let owner = Owner::new()?;
    // SAFETY: `owner` is this thread's live window; destroying it ends the registration.
    unsafe { AddClipboardFormatListener(owner.0) }.map_err(fail("AddClipboardFormatListener"))?;
    let _ = started.send(Ok(()));
    let mut msg = MSG::default();
    while !stop.load(SeqCst) {
        // SAFETY: `msg` is a live MSG the call writes; only this thread's messages are read, none dispatched.
        while unsafe { PeekMessageW(&raw mut msg, None, 0, 0, PM_REMOVE) }.as_bool() {
            heard.fetch_add(u32::from(msg.message == WM_CLIPBOARDUPDATE), SeqCst);
        }
        thread::sleep(Duration::from_millis(5));
    }
    Ok(())
}

/// PA-49's contention: `opens` timed opens on Default against a thread opening and closing in a loop.
pub(super) fn contention(opens: u32, bound: Duration) -> Result<Contended, Failure> {
    let (stop, contender) = (AtomicBool::new(false), AtomicU32::new(0));
    let looping = || {
        let owner = Owner::new()?;
        while !stop.load(SeqCst) {
            // SAFETY: `owner` is this thread's live window; an open that succeeds is closed at once.
            if unsafe { OpenClipboard(Some(owner.0)) }.is_ok() {
                contender.fetch_add(1, SeqCst);
                // SAFETY: opened just now by this thread.
                let _ = unsafe { CloseClipboard() };
            }
        }
        Ok(())
    };
    let timed = || {
        let (owner, start) = (Owner::new()?, Instant::now());
        while contender.load(SeqCst) == 0 && start.elapsed() < bound {
            thread::yield_now();
        }
        Ok((0..opens).map(|_| timed_open(&owner, bound)).collect())
    };
    thread::scope(|scope| {
        let looped = scope.spawn(|| on_desktop(On::Default, looping));
        let timed = on_desktop(On::Default, timed);
        stop.store(true, SeqCst);
        looped.join().unwrap_or(Err(lost("thread::join")))?;
        Ok(Contended {
            opens: timed?,
            contender: contender.load(SeqCst),
        })
    })
}

/// One open, retried at once until it succeeds or `bound` runs out: its microseconds, or `None`.
fn timed_open(owner: &Owner, bound: Duration) -> Option<u32> {
    let start = Instant::now();
    // SAFETY: `owner` is this thread's live window; an open that succeeds is closed at once.
    while unsafe { OpenClipboard(Some(owner.0)) }.is_err() {
        if start.elapsed() >= bound {
            return None;
        }
        thread::yield_now();
    }
    let us = start.elapsed().as_micros();
    // SAFETY: opened just now by this thread.
    let _ = unsafe { CloseClipboard() };
    Some(u32::try_from(us).unwrap_or(u32::MAX))
}

/// `GetClipboardAccessToken`: in neither Microsoft's documentation nor the `windows` crate, so looked up at run time
/// with an inferred signature, `BOOL (PHANDLE, ACCESS_MASK)`.
type AccessToken = unsafe extern "system" fn(*mut HANDLE, u32) -> BOOL;

/// `user32.dll` loaded once more from the system directory, freed on drop.
struct User32(HMODULE);

impl User32 {
    fn access_token(&self) -> Result<AccessToken, Failure> {
        // SAFETY: the module is loaded while `self` lives; the name is a NUL-terminated literal.
        let found = unsafe { GetProcAddress(self.0, s!("GetClipboardAccessToken")) };
        let found = found.ok_or_else(|| last("GetProcAddress"))?;
        // SAFETY: both are `extern "system"` function pointers of one size; the signature is the inferred one.
        Ok(unsafe {
            std::mem::transmute::<unsafe extern "system" fn() -> isize, AccessToken>(found)
        })
    }
}

impl Drop for User32 {
    fn drop(&mut self) {
        // SAFETY: from a successful LoadLibraryExW, freed once; a failure leaves it loaded, which is harmless.
        let _ = unsafe { FreeLibrary(self.0) };
    }
}

/// The image name of the process whose window has the clipboard open, read from a thread on `on`, the desktop of
/// the refused call. `GetOpenClipboardWindow` gives NULL both for "none open" and for a failed call, so
/// the last error is cleared first: NULL with it still 0 is `None`, and any other code is the call's failure. A holder
/// gone before its process is opened fails as `OpenProcess`.
pub(super) fn holder(on: On) -> Result<Option<String>, Failure> {
    on_desktop(on, || {
        // SAFETY: takes a value and no pointer; it clears the last error for the call below.
        unsafe { SetLastError(WIN32_ERROR(0)) };
        // SAFETY: a call with no arguments.
        let window = match unsafe { GetOpenClipboardWindow() } {
            Ok(window) => window,
            Err(error) if error.code().is_ok() => return Ok(None),
            Err(error) => return Err(fail("GetOpenClipboardWindow")(error)),
        };
        let mut pid = 0;
        // SAFETY: `window` is a window value, possibly gone by now, which makes the call give 0; `pid` is a live u32.
        unsafe { GetWindowThreadProcessId(window, Some(&raw mut pid)) };
        // SAFETY: a query-only open of that process; the handle is owned at once and closed on drop.
        let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }
            .map_err(fail("OpenProcess"))?;
        // SAFETY: the call succeeded, so the handle is new and ours alone.
        let process = unsafe { OwnedHandle::from_raw_handle(process.0) };
        let (mut name, mut len) = (vec![0u16; 1024], 1024u32);
        let (at, raw) = (
            windows::core::PWSTR(name.as_mut_ptr()),
            HANDLE(std::os::windows::io::AsRawHandle::as_raw_handle(&process)),
        );
        // SAFETY: `name` holds `len` writable units, and `len` is a live u32 the call sets to the length written.
        unsafe { QueryFullProcessImageNameW(raw, PROCESS_NAME_WIN32, at, &raw mut len) }
            .map_err(fail("QueryFullProcessImageNameW"))?;
        let path = String::from_utf16_lossy(&name[..len as usize]);
        Ok(Some(
            path.rsplit('\\').next().unwrap_or_default().to_owned(),
        ))
    })
}

/// Whose token `GetClipboardAccessToken` gives a thread on Default impersonating the console user, or, when not
/// `impersonated`, the probe's own SYSTEM thread (PA-98); the user's SID is read either way.
pub(super) fn token(impersonated: bool) -> Result<Whose, Failure> {
    on_desktop(On::Default, || {
        // SAFETY: a NUL-terminated literal, searched for in the system directory only; no file handle.
        let user32 =
            unsafe { LoadLibraryExW(w!("user32.dll"), None, LOAD_LIBRARY_SEARCH_SYSTEM32) };
        let user32 = User32(user32.map_err(fail("LoadLibraryExW"))?);
        let get = user32.access_token()?;
        let guard = as_user()?;
        let user = account(&thread_token("OpenThreadToken")?)?;
        // Not impersonated: `then_some` drops the guard here, which reverts, so the call below is SYSTEM's.
        let _guard = impersonated.then_some(guard);
        let mut handle = HANDLE::default();
        // SAFETY: `handle` is a live HANDLE the call writes, with the signature above; the access is TOKEN_QUERY.
        let got = unsafe { get(&raw mut handle, TOKEN_QUERY.0) }.as_bool();
        if !got {
            return Ok(Whose::Refused(last("GetClipboardAccessToken")));
        }
        // SAFETY: the call succeeded, so the handle is new and ours alone.
        let token = unsafe { OwnedHandle::from_raw_handle(handle.0) };
        Ok(match account(&token)?.as_str() {
            "S-1-5-18" => Whose::System,
            "S-1-5-7" => Whose::Anonymous,
            sid if sid == user => Whose::User,
            _ => Whose::Other,
        })
    })
}

/// The impersonation token of the calling thread, opened as the process.
fn thread_token(call: &'static str) -> Result<OwnedHandle, Failure> {
    let mut handle = HANDLE::default();
    // SAFETY: the calling thread's pseudo handle; `handle` is a live HANDLE the call writes.
    unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, true, &raw mut handle) }
        .map_err(fail(call))?;
    // SAFETY: the call succeeded, so the handle is new and ours alone.
    Ok(unsafe { OwnedHandle::from_raw_handle(handle.0) })
}

/// A token's user, as a SID string.
fn account(token: &OwnedHandle) -> Result<String, Failure> {
    let user = information(token, TokenUser)?;
    // SAFETY: `user` holds the TOKEN_USER the call wrote, at the start of its pointer-aligned storage, which lives
    // until the string is made.
    sid_string(unsafe { (*user.as_ptr().cast::<TOKEN_USER>()).User.Sid })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// On Windows only: a text written on this desktop reads back, or the runner can't reach a clipboard and the
    /// failure names the call.
    #[test]
    fn a_write_then_a_read_round_trips_or_names_open_clipboard() {
        let text = "jdv-probe-clip-test";
        let _lock = crate::clipboard::TESTS.lock();
        match write(On::Default, text, Close::Plain).and_then(|()| read(On::Default, Close::Plain))
        {
            Ok(read) => assert_eq!(read.as_deref(), Some(text)),
            Err(failure) => assert!(
                ["OpenDesktopW", "OpenClipboard"].contains(&failure.call),
                "{failure}"
            ),
        }
    }
}
