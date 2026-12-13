//! The clipboard's real calls.
//!
//! The [`Clipboard`] seam and its fake build on every target; only `Win32Clipboard` is `cfg(windows)`: one thread
//! whose one message-only window listens for updates, takes only its own messages, never changes desktop and makes
//! every call.
// gate: PA-47, PA-48, PA-49, PA-50, PA-98 (PA-48's readers; PA-50 is checked later)

use std::{thread, time::Duration};

use crate::clipboard_text::{Next, Retry};

/// Why a clipboard call gave nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClipError {
    /// Every open [`Retry`] allows failed, or the thread did not start the call in 2 s: "not owned".
    NotOwned,
    /// The clipboard holds no `CF_UNICODETEXT`.
    NoText,
    /// `call` failed with `code`, `GetLastError`'s.
    Call { call: &'static str, code: u32 },
    /// The clipboard thread has ended.
    Ended,
}

/// The clipboard as the agent's bridge uses it.
pub trait Clipboard {
    /// The `CF_UNICODETEXT` units the clipboard's allocation holds, for `clipboard_text::from_clipboard`.
    fn read(&mut self) -> Result<Vec<u16>, ClipError>;
    /// Empties the clipboard and places `units`, `clipboard_text::to_clipboard`'s, kept out of history.
    fn write(&mut self, units: Vec<u16>) -> Result<(), ClipError>;
    /// Whether the clipboard's owner is the agent's own window: a change that is its own write.
    fn owner_is_self(&self) -> bool;
    /// Whether an update was heard, waiting at most `wait`; each update answers `true` once.
    fn updated(&mut self, wait: Duration) -> bool;
}

/// The clipboard's opens (PA-49: every contended open within 40 µs): `open` as [`Retry`] spaces it, then "not owned".
pub fn open_with(mut open: impl FnMut() -> bool) -> Result<(), ClipError> {
    let mut retry = Retry::new();
    while let Next::Open { after } = retry.next_open() {
        thread::sleep(after);
        if open() {
            return Ok(());
        }
    }
    Err(ClipError::NotOwned)
}

/// The seam for tests, on every target: its next `failing` opens fail, and every open tried is counted. The agent's
/// write sets `text` as its own and is one update; another program's copy is a test setting `text` and `updates`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FakeClipboard {
    pub failing: u32,
    pub opens: u32,
    /// The clipboard's text, and whether the agent placed it.
    pub text: Option<(Vec<u16>, bool)>,
    /// Updates not yet heard.
    pub updates: u32,
}

impl FakeClipboard {
    fn open(&mut self) -> Result<(), ClipError> {
        open_with(|| {
            let failed = self.failing > 0;
            (self.opens, self.failing) = (self.opens + 1, self.failing - u32::from(failed));
            !failed
        })
    }
}

impl Clipboard for FakeClipboard {
    fn read(&mut self) -> Result<Vec<u16>, ClipError> {
        self.open()?;
        let text = self.text.clone().map(|(units, _)| units);
        text.ok_or(ClipError::NoText)
    }
    fn write(&mut self, units: Vec<u16>) -> Result<(), ClipError> {
        self.open()?;
        (self.text, self.updates) = (Some((units, true)), self.updates + 1);
        Ok(())
    }
    fn owner_is_self(&self) -> bool {
        self.text.as_ref().is_some_and(|&(_, own)| own)
    }
    fn updated(&mut self, _wait: Duration) -> bool {
        let heard = self.updates > 0;
        self.updates -= u32::from(heard);
        heard
    }
}

/// Held by every Windows test that touches the session's clipboard, which every listener hears.
#[cfg(all(test, windows))]
pub(crate) static TESTS: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(windows)]
pub use win32::{Win32Clipboard, Win32Clipboard as Win32, sequence};
#[cfg(windows)]
mod win32 {
    use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
    use std::sync::mpsc::{self, Receiver, Sender};
    use std::{process::abort, sync::Arc, thread, time::Duration};
    use windows::Win32::Foundation::{GlobalFree, HANDLE, HGLOBAL, HWND, LPARAM, WPARAM};
    use windows::Win32::Security::{ImpersonateAnonymousToken, RevertToSelf};
    use windows::Win32::System::{DataExchange::*, Memory::*, Threading::GetCurrentThread};
    use windows::{Win32::UI::WindowsAndMessaging::*, core::Error, core::PCWSTR, core::w};

    use super::{ClipError, Clipboard, open_with};
    use crate::{clipboard_text::MAX_TEXT, userfile::code};

    /// `CF_UNICODETEXT`, 13 among Microsoft's standard clipboard formats.
    const TEXT: u32 = 13;
    /// Posted to the thread's window when a call is queued, and when the thread is to end.
    const WAKE: u32 = WM_APP;
    const STOP: u32 = WM_APP + 1;
    /// How long a caller waits for the thread to start its call: ADR-004 Amendment 1's 2 s, then "not owned".
    const ANSWER: Duration = Duration::from_secs(2);

    type Job = Box<dyn FnOnce(HWND) + Send>;

    /// The seam as Win32 calls, each made on the clipboard thread, which ends when this is dropped.
    pub struct Win32Clipboard {
        jobs: Sender<Job>,
        heard: Receiver<()>,
        hwnd: usize,
    }

    impl Win32Clipboard {
        /// Starts the clipboard thread on the calling process's desktop, once its window listens.
        pub fn start() -> Result<Self, ClipError> {
            let ((jobs, queue), (hear, heard), (started, wait)) =
                (mpsc::channel(), mpsc::channel(), mpsc::channel());
            thread::spawn(move || run(&started, &queue, &hear));
            let hwnd = wait.recv().unwrap_or(Err(ClipError::Ended))?;
            Ok(Self { jobs, heard, hwnd })
        }
        fn post(&self, message: u32) -> Result<(), ClipError> {
            let window = Some(HWND(std::ptr::without_provenance_mut(self.hwnd)));
            // SAFETY: a message with no pointer, posted to the thread's window; one gone fails with a code.
            unsafe { PostMessageW(window, message, WPARAM(0), LPARAM(0)) }
                .map_err(fail("PostMessageW"))
        }
        /// Runs `job` on the clipboard thread. The thread starting it and a caller given no wake-up or no answer in
        /// [`ANSWER`] race on `taken`: a job given up never starts and one started is waited for.
        fn call<T: Send + 'static>(
            &self,
            job: impl FnOnce(HWND) -> Result<T, ClipError> + Send + 'static,
        ) -> Result<T, ClipError> {
            let ((reply, answer), taken) = (mpsc::channel(), Arc::new(AtomicBool::new(false)));
            let ours = Arc::clone(&taken);
            let start = move |window| (!ours.swap(true, SeqCst)).then(|| reply.send(job(window)));
            let job: Job = Box::new(move |window| drop(start(window)));
            self.jobs.send(job).map_err(|_| ClipError::Ended)?;
            let waited = |()| answer.recv_timeout(ANSWER).map_err(|_| ClipError::NotOwned);
            match self.post(WAKE).and_then(waited) {
                Ok(answered) => answered,
                Err(given_up) if !taken.swap(true, SeqCst) => Err(given_up),
                Err(_) => answer.recv().unwrap_or(Err(ClipError::Ended)),
            }
        }
    }

    impl Clipboard for Win32Clipboard {
        fn read(&mut self) -> Result<Vec<u16>, ClipError> {
            self.call(|window| opened(window, text))
        }
        fn write(&mut self, units: Vec<u16>) -> Result<(), ClipError> {
            self.call(move |window| opened(window, || set(&units)))
        }
        fn owner_is_self(&self) -> bool {
            // SAFETY: a call with no arguments, which any thread may make.
            unsafe { GetClipboardOwner() }.is_ok_and(|owner| owner.0.addr() == self.hwnd)
        }
        fn updated(&mut self, wait: Duration) -> bool {
            self.heard.recv_timeout(wait).is_ok()
        }
    }

    impl Drop for Win32Clipboard {
        fn drop(&mut self) {
            let _ = self.post(STOP);
        }
    }

    /// The window station's clipboard sequence number, which each change of the clipboard raises (the selftest's
    /// `clipboard-secure`); 0 when the caller lacks `WINSTA_ACCESSCLIPBOARD`.
    pub fn sequence() -> u32 {
        // SAFETY: no argument and no pointer; it reads a count of the calling process's window station.
        unsafe { GetClipboardSequenceNumber() }
    }

    /// The clipboard thread: its window, then that window's messages, none dispatched, until `STOP`. The thread's
    /// end destroys the window, which ends its registration.
    fn run(started: &Sender<Result<usize, ClipError>>, queue: &Receiver<Job>, hear: &Sender<()>) {
        let window = listening();
        let _ = started.send(window.map(|window| window.0.addr()));
        let Ok(window) = window else { return };
        let mut msg = MSG::default();
        // SAFETY: `msg` is a live MSG the call writes; only `window`'s messages are taken.
        while unsafe { GetMessageW(&raw mut msg, Some(window), 0, 0) }.0 > 0 {
            match msg.message {
                WM_CLIPBOARDUPDATE => hear.send(()).unwrap_or_default(),
                WAKE => queue.try_iter().for_each(|job| job(window)),
                STOP => return,
                _ => {}
            }
        }
    }

    /// A message-only `STATIC` window of the calling thread, registered as a format listener.
    #[rustfmt::skip]
    fn listening() -> Result<HWND, ClipError> {
        let (ex, style, parent) = (Default::default(), Default::default(), Some(HWND_MESSAGE));
        // SAFETY: a system class and no title; the parent `HWND_MESSAGE` makes it message-only; no menu or parameter.
        let made = unsafe { CreateWindowExW(ex, w!("STATIC"), PCWSTR::null(), style, 0, 0, 0, 0, parent, None, None, None) };
        let window = made.map_err(fail("CreateWindowExW"))?;
        // SAFETY: `window` is this thread's live window.
        unsafe { AddClipboardFormatListener(window) }.map_err(fail("AddClipboardFormatListener"))?;
        Ok(window)
    }

    #[rustfmt::skip]
    fn fail(call: &'static str) -> impl FnOnce(Error) -> ClipError { move |e| ClipError::Call { call, code: code(&e) } }
    #[rustfmt::skip]
    fn last(call: &'static str) -> ClipError { fail(call)(Error::from_thread()) }

    /// Runs `f` with the clipboard open with `window`, as the retry allows, then closes it.
    fn opened<T>(window: HWND, f: impl FnOnce() -> Result<T, ClipError>) -> Result<T, ClipError> {
        // SAFETY: `window` is this thread's live window; an open that succeeds is closed below.
        open_with(|| unsafe { OpenClipboard(Some(window)) }.is_ok())?;
        let done = f();
        close().and(done)
    }

    /// Closes the clipboard this thread opened under the anonymous token, then reverts. A failed
    /// impersonation or revert aborts: the clipboard is never closed as SYSTEM, nor the thread left anonymous.
    fn close() -> Result<(), ClipError> {
        // SAFETY: the calling thread's pseudo handle, which the call makes impersonate the anonymous token.
        unsafe { ImpersonateAnonymousToken(GetCurrentThread()) }.unwrap_or_else(|_| abort());
        // SAFETY: this thread has the clipboard open.
        let closed = unsafe { CloseClipboard() }.map_err(fail("CloseClipboard"));
        // SAFETY: a call with no arguments; it ends this thread's impersonation.
        unsafe { RevertToSelf() }.unwrap_or_else(|_| abort());
        closed
    }

    /// Empties the open clipboard, then places the history exclusion and `units`: no text goes without it.
    fn set(units: &[u16]) -> Result<(), ClipError> {
        // SAFETY: this thread has the clipboard open with its window, which emptying makes the owner.
        unsafe { EmptyClipboard() }.map_err(fail("EmptyClipboard"))?;
        place(exclusion()?, &[0u32])?;
        place(TEXT, units)
    }

    /// The registered `ExcludeClipboardContentFromMonitorProcessing` format; any data in it is enough.
    fn exclusion() -> Result<u32, ClipError> {
        let name = w!("ExcludeClipboardContentFromMonitorProcessing");
        // SAFETY: a NUL-terminated literal.
        let format = unsafe { RegisterClipboardFormatW(name) };
        let format = (format != 0).then_some(format);
        format.ok_or_else(|| last("RegisterClipboardFormatW"))
    }

    /// Places `data` as `format` on the open clipboard; the memory is freed here unless the clipboard took it.
    fn place<T: Copy>(format: u32, data: &[T]) -> Result<(), ClipError> {
        let bytes = size_of_val(data);
        // SAFETY: a movable allocation of `bytes` bytes, which nothing else holds.
        let memory = unsafe { GlobalAlloc(GMEM_MOVEABLE, bytes) }.map_err(fail("GlobalAlloc"))?;
        // SAFETY: `memory` is live; a null pointer is a failed lock.
        let at = unsafe { GlobalLock(memory) }.cast::<u8>();
        let placed = if at.is_null() {
            Err(last("GlobalLock"))
        } else {
            // SAFETY: `at` points to `bytes` writable bytes, locked once; no one reads them before the unlock.
            unsafe { std::ptr::copy_nonoverlapping(data.as_ptr().cast::<u8>(), at, bytes) };
            // SAFETY: locked once above; its result only says whether another lock remains.
            let _ = unsafe { GlobalUnlock(memory) };
            // SAFETY: the clipboard is open and owned by this thread's window; on success the system owns `memory`.
            let set = unsafe { SetClipboardData(format, Some(HANDLE(memory.0))) };
            set.map(drop).map_err(fail("SetClipboardData"))
        };
        // SAFETY: on an error, an allocation the clipboard did not take and no one else owns, freed once.
        placed.inspect_err(|_| drop(unsafe { GlobalFree(Some(memory)) }))
    }

    /// The open clipboard's `CF_UNICODETEXT` units, as many as its allocation holds and at most 2 × 16 Mi + 1: so
    /// many units without a NUL are over the cap as UTF-8 whatever follows, two units giving at least a byte.
    fn text() -> Result<Vec<u16>, ClipError> {
        // SAFETY: the clipboard is open on this thread; an error means the format is absent.
        unsafe { IsClipboardFormatAvailable(TEXT) }.map_err(|_| ClipError::NoText)?;
        // SAFETY: as above; the handle is the clipboard's and is never freed here.
        let data = unsafe { GetClipboardData(TEXT) }.map_err(fail("GetClipboardData"))?;
        let memory = HGLOBAL(data.0);
        // SAFETY: `memory` is the clipboard's live handle while it is open.
        let (at, bytes) = unsafe { (GlobalLock(memory).cast::<u16>(), GlobalSize(memory)) };
        if at.is_null() {
            return Err(last("GlobalLock"));
        }
        let units = (bytes / 2).min(2 * MAX_TEXT + 1);
        // SAFETY: the lock gives `bytes` readable bytes, aligned for u16, copied as whole units before the unlock.
        let copy = unsafe { std::slice::from_raw_parts(at, units) }.to_vec();
        // SAFETY: locked once above.
        let _ = unsafe { GlobalUnlock(memory) };
        Ok(copy)
    }

    #[cfg(test)]
    mod tests {
        use std::sync::{MutexGuard, PoisonError};
        use windows::Win32::System::Threading::OpenThreadToken;
        use windows::Win32::{Foundation::ERROR_NO_TOKEN, Security::TOKEN_QUERY};

        use super::{super::TESTS, *};
        use crate::clipboard_text::{from_clipboard, to_clipboard};

        fn started() -> (MutexGuard<'static, ()>, Win32Clipboard) {
            let lock = TESTS.lock().unwrap_or_else(PoisonError::into_inner);
            (lock, Win32Clipboard::start().expect("the clipboard thread"))
        }
        fn units(text: &str) -> Vec<u16> {
            to_clipboard(text).expect("a text without NUL")
        }
        /// Unless `OpenThreadToken` fails with `ERROR_NO_TOKEN`: the calling thread does not impersonate.
        fn impersonating() -> bool {
            let mut handle = HANDLE::default();
            // SAFETY: the calling thread's pseudo handle; `handle` is a live HANDLE the call writes (left open).
            let opened =
                unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, true, &raw mut handle) };
            opened.map_err(|e| code(&e)) != Err(ERROR_NO_TOKEN.0)
        }
        #[test]
        fn a_write_then_a_read_round_trips() {
            let (_lock, mut clip) = started();
            let text = "jdv clipboard\né😀\r\nend\n";
            clip.write(units(text)).expect("the write");
            assert!(clip.owner_is_self());
            let read = clip.read().expect("the read");
            assert_eq!(from_clipboard(&read), Ok(text.replace("\r\n", "\n")));
        }
        #[test]
        fn the_listener_hears_one_update_per_write() {
            let (_lock, mut clip) = started();
            for text in ["one", "two", "three"] {
                clip.write(units(text)).expect("the write");
                assert!(clip.updated(Duration::from_secs(1)), "{text}: none");
                assert!(!clip.updated(Duration::from_millis(200)), "{text}: two");
            }
        }
        #[test]
        fn the_thread_reverts_after_every_close() {
            let (_lock, mut clip) = started();
            for text in ["", "revert"] {
                clip.write(units(text)).expect("the write");
                assert_eq!(clip.call(|_| Ok(impersonating())), Ok(false));
                clip.read().expect("the read");
                assert_eq!(clip.call(|_| Ok(impersonating())), Ok(false));
            }
        }
        #[test]
        fn every_write_carries_the_exclusion_format() {
            let (_lock, mut clip) = started();
            for text in ["", "excluded"] {
                clip.write(units(text)).expect("the write");
                // SAFETY: the clipboard is open on its thread while the format is asked for.
                let carried = || exclusion().map(|f| unsafe { IsClipboardFormatAvailable(f) });
                let carried = clip.call(move |window| opened(window, carried));
                assert!(matches!(carried, Ok(Ok(()))), "{text:?}");
            }
        }
        /// A write queued behind a call that holds the thread past [`ANSWER`] is given up, and
        /// never runs once the thread is free.
        #[test]
        fn a_write_given_up_never_reaches_the_clipboard() {
            let (_lock, mut clip) = started();
            clip.write(units("before")).expect("the write");
            let blocker: Job = Box::new(|_| thread::sleep(ANSWER + Duration::from_millis(500)));
            clip.jobs.send(blocker).expect("the blocker queued");
            clip.post(WAKE).expect("the blocker posted");
            assert_eq!(clip.write(units("late")), Err(ClipError::NotOwned));
            let read = clip.read().expect("the read, after the blocker");
            assert_eq!(from_clipboard(&read), Ok("before".to_owned()));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clipboard_text::OPENS;

    #[test]
    fn the_fake_fails_open_the_scripted_number_of_times() {
        let (a, mut fake) = (vec![u16::from(b'a'), 0], FakeClipboard::default());
        // Four failed opens: the fifth opens.
        fake.failing = OPENS - 1;
        assert!(fake.read() == Err(ClipError::NoText) && fake.opens == OPENS);
        // Seven: five fail and the sixth is not tried; the next write opens on its third.
        (fake.failing, fake.opens) = (OPENS + 2, 0);
        assert_eq!(fake.write(a.clone()), Err(ClipError::NotOwned));
        assert!(fake.opens == OPENS && fake.updates == 0 && !fake.owner_is_self());
        assert_eq!(fake.write(a.clone()), Ok(()));
        assert!(fake.opens == OPENS + 3 && fake.owner_is_self());
        assert!(fake.updated(Duration::ZERO) && !fake.updated(Duration::ZERO));
        assert_eq!(fake.read(), Ok(a));
    }
}
