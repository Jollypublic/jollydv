//! Following the input desktop: Default, or Winlogon for logon, lock and UAC.
//!
//! The [`Desktop`] trait, the access rights it opens the input desktop with and its [`FakeDesktop`] build on every
//! target; only `Win32Desktop`, its `windows` imports and its handle are `cfg(windows)`. It also holds the rights a
//! following thread opens it with, [`FOLLOW_RIGHTS`], and [`Desktop::follow`].

use std::io;
use std::sync::Mutex;

#[cfg(windows)]
use std::cell::Cell;

#[cfg(windows)]
use windows::Win32::Foundation::{GENERIC_ALL, HANDLE};
#[cfg(windows)]
use windows::Win32::System::StationsAndDesktops::*;
#[cfg(windows)]
use windows::Win32::System::Threading::GetCurrentThreadId;

#[cfg(windows)]
use crate::launch::{code_of, fail, failure};
use crate::probe::{Code, Failure};
#[cfg(windows)]
use crate::text;

/// The access rights the input desktop is opened with: Microsoft's `DESKTOP_*` values, and `GENERIC_ALL`.
///
/// [`FOLLOW_RIGHTS`] is the list of these a following thread needs, which [`Desktop::follow`] passes to
/// [`Desktop::attach_with`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rights(pub u32);

impl Rights {
    pub const READ_OBJECTS: Self = Self(0x0001);
    pub const CREATE_WINDOW: Self = Self(0x0002);
    pub const CREATE_MENU: Self = Self(0x0004);
    pub const HOOK_CONTROL: Self = Self(0x0008);
    pub const JOURNAL_RECORD: Self = Self(0x0010);
    pub const JOURNAL_PLAYBACK: Self = Self(0x0020);
    pub const ENUMERATE: Self = Self(0x0040);
    pub const WRITE_OBJECTS: Self = Self(0x0080);
    pub const SWITCH_DESKTOP: Self = Self(0x0100);
    /// Every desktop right, which SYSTEM holds: windows, hooks, input and reading the screen. [`Desktop::attach`]'s.
    pub const ALL: Self = Self(0x1000_0000);

    /// These rights and `other`'s.
    #[must_use]
    pub const fn with(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
}

/// The rights a thread that follows the input desktop opens it with: the probe's first sufficient set for capture
/// and input, the same on `Winlogon` (the logon screen) and on `Default` (signed in). From the probe's cells on two
/// Windows hosts:
///
/// ```text
/// CELL rights desktop=Winlogon set=read,write,switch,journal-playback dxgi=PASS gdi=PASS input=PASS key=yes->no
/// CELL rights desktop=Default set=read,write,switch,journal-playback dxgi=PASS gdi=PASS input=PASS key=yes->no
/// ```
///
/// Each larger set, up to `all`, gave the same.
pub const FOLLOW_RIGHTS: Rights = Rights::READ_OBJECTS // `read`
    .with(Rights::WRITE_OBJECTS) // `write`
    .with(Rights::SWITCH_DESKTOP) // `switch`
    // `journal-playback` (PA-23): without it the key was refused on both desktops, `CELL rights desktop=Winlogon
    // set=read,write,switch dxgi=PASS gdi=PASS input=FAIL key=no->no` (`refused=1.lctrl+ SendInput
    // ERROR_ACCESS_DENIED`), and the same on `Default`.
    .with(Rights::JOURNAL_PLAYBACK);

/// The `windows` crate's values for the same names, compared at compile time.
#[cfg(windows)]
const _: () = {
    let pairs = [
        (Rights::READ_OBJECTS, DESKTOP_READOBJECTS),
        (Rights::CREATE_WINDOW, DESKTOP_CREATEWINDOW),
        (Rights::CREATE_MENU, DESKTOP_CREATEMENU),
        (Rights::HOOK_CONTROL, DESKTOP_HOOKCONTROL),
        (Rights::JOURNAL_RECORD, DESKTOP_JOURNALRECORD),
        (Rights::JOURNAL_PLAYBACK, DESKTOP_JOURNALPLAYBACK),
        (Rights::ENUMERATE, DESKTOP_ENUMERATE),
        (Rights::WRITE_OBJECTS, DESKTOP_WRITEOBJECTS),
        (Rights::SWITCH_DESKTOP, DESKTOP_SWITCHDESKTOP),
        (Rights::ALL, DESKTOP_ACCESS_FLAGS(GENERIC_ALL.0)),
    ];
    let mut i = 0;
    while i < pairs.len() {
        assert!(pairs[i].0.0 == pairs[i].1.0);
        i += 1;
    }
};

/// Names the input desktop and attaches the calling thread to it.
///
/// Wraps [`OpenInputDesktop`], [`GetUserObjectInformationW`] with `UOI_NAME`, [`SetThreadDesktop`] and
/// [`CloseDesktop`], and [`GetProcessWindowStation`] and [`GetThreadDesktop`] for the thread's own.
///
/// [`OpenInputDesktop`]: https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-openinputdesktop
/// [`GetUserObjectInformationW`]: https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-getuserobjectinformationw
/// [`SetThreadDesktop`]: https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-setthreaddesktop
/// [`CloseDesktop`]: https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-closedesktop
/// [`GetProcessWindowStation`]: https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-getprocesswindowstation
/// [`GetThreadDesktop`]: https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-getthreaddesktop
pub trait Desktop {
    /// The name of the desktop that receives input now.
    fn input_name(&self) -> io::Result<String>;
    /// Attaches the calling thread to the input desktop, opened with exactly `rights`, and returns its name. The
    /// desktop handle the thread held before is closed only after `SetThreadDesktop` succeeded; a failure leaves the
    /// thread where it was (`SetThreadDesktop`'s `ERROR_BUSY`, 170, for a thread that owns a window, PA-12). The
    /// thread's initial desktop handle is never closed.
    fn attach_with(&self, rights: Rights) -> io::Result<String>;
    /// [`Self::attach_with`] [`Rights::ALL`].
    fn attach(&self) -> io::Result<String> {
        self.attach_with(Rights::ALL)
    }
    /// [`Self::attach_with`] [`FOLLOW_RIGHTS`]: how a capture or input thread follows the input desktop to `Winlogon`
    /// and back. The handle rule: the desktop handle the thread owned before is closed
    /// only after `SetThreadDesktop` to the new one succeeded. A refused open leaves the thread, and its handle, as
    /// they were; a refused `SetThreadDesktop` closes the new handle alone. The thread's initial desktop handle, and
    /// any from `GetThreadDesktop`, is never closed.
    fn follow(&self) -> io::Result<String> {
        self.attach_with(FOLLOW_RIGHTS)
    }
    /// The calling thread's window station and desktop, as `station\desktop`.
    fn thread_name(&self) -> io::Result<String>;
}

/// A desktop for tests, on every target: the names and the failures scripted, each attach's rights recorded. A
/// scripted failure is carried in the `io::Error`, as `Win32Desktop`'s are.
#[derive(Debug)]
pub struct FakeDesktop {
    /// The input desktop's name, or the failure that reading it (or opening it, for an attach) gives.
    pub input: Result<String, Failure>,
    /// `SetThreadDesktop`'s scripted failure; the thread then stays where it was.
    pub set_thread_desktop: Option<Code>,
    /// The calling thread's `station\desktop`, which an attach that succeeds changes.
    pub thread: Mutex<String>,
    /// The rights of each attach, in order.
    pub rights: Mutex<Vec<Rights>>,
    /// The handle the thread is on, owned since its last attach that succeeded; `None` while it is on its initial
    /// desktop. The `n`th attach (from 1) opens handle `n` when its open succeeds.
    pub owned: Mutex<Option<usize>>,
    /// The handles closed, in order.
    pub closed: Mutex<Vec<usize>>,
}

pub use FakeDesktop as Fake;

impl FakeDesktop {
    /// A thread on `thread` (`station\desktop`) while `input` receives input; no call fails.
    pub fn new(thread: &str, input: &str) -> Self {
        Self {
            input: Ok(input.to_owned()),
            set_thread_desktop: None,
            thread: Mutex::new(thread.to_owned()),
            rights: Mutex::new(Vec::new()),
            owned: Mutex::new(None),
            closed: Mutex::new(Vec::new()),
        }
    }
}

impl Desktop for FakeDesktop {
    fn input_name(&self) -> io::Result<String> {
        self.input.clone().map_err(io::Error::other)
    }

    fn attach_with(&self, rights: Rights) -> io::Result<String> {
        let handle = {
            let mut each = self.rights.lock().unwrap();
            each.push(rights);
            each.len()
        };
        let input = self.input_name()?;
        let set = |_: usize| {
            if let Some(code) = self.set_thread_desktop {
                let call = "SetThreadDesktop";
                return Err(io::Error::other(Failure { call, code }));
            }
            let mut thread = self.thread.lock().unwrap();
            let station = thread.split_once('\\').map_or("", |(station, _)| station);
            *thread = format!(r"{station}\{input}");
            Ok(input)
        };
        let close = |handle| self.closed.lock().unwrap().push(handle);
        hand_over(&mut self.owned.lock().unwrap(), handle, set, close)
    }

    fn thread_name(&self) -> io::Result<String> {
        Ok(self.thread.lock().unwrap().clone())
    }
}

/// The Win32 desktop. Each error carries a [`Failure`] naming its call, for `downcast`.
#[cfg(windows)]
#[derive(Clone, Copy, Debug, Default)]
pub struct Win32Desktop;
#[cfg(windows)]
pub use Win32Desktop as Win32;

#[cfg(windows)]
thread_local! {
    /// The desktop [`Win32Desktop::attach_with`] last attached this thread to, kept open while the thread is on it.
    static ATTACHED: Cell<Option<HDESK>> = const { Cell::new(None) };
}

#[cfg(windows)]
impl Desktop for Win32Desktop {
    fn input_name(&self) -> io::Result<String> {
        let desktop = open_input(DESKTOP_READOBJECTS)?;
        let name = name(HANDLE(desktop.0));
        close(desktop);
        name
    }

    fn attach_with(&self, rights: Rights) -> io::Result<String> {
        let desktop = open_input(DESKTOP_ACCESS_FLAGS(rights.0))?;
        let set = |desktop: HDESK| {
            let name = name(HANDLE(desktop.0))?;
            // SAFETY: `desktop` is an open desktop handle, which `hand_over` keeps open while this thread is on it.
            unsafe { SetThreadDesktop(desktop) }.map_err(|e| failure("SetThreadDesktop", &e))?;
            Ok(name)
        };
        let mut owned = ATTACHED.get();
        let attached = hand_over(&mut owned, desktop, set, close);
        ATTACHED.set(owned);
        attached
    }

    fn thread_name(&self) -> io::Result<String> {
        // SAFETY: the call takes no argument; its handle is the process's own and isn't closed.
        let station = unsafe { GetProcessWindowStation() }
            .map_err(|e| failure("GetProcessWindowStation", &e))?;
        // SAFETY: the call takes this thread's ID; its handle isn't closed, as Microsoft's documentation says.
        let desktop = unsafe { GetThreadDesktop(GetCurrentThreadId()) }
            .map_err(|e| failure("GetThreadDesktop", &e))?;
        let (station, desktop) = (name(HANDLE(station.0))?, name(HANDLE(desktop.0))?);
        Ok(format!(r"{station}\{desktop}"))
    }
}

/// The handle rule ([`Desktop::follow`]'s), kept here alone for `Win32Desktop` and [`FakeDesktop`]. `new` is the input
/// desktop, just opened, and `set` names it and puts the thread on it (`SetThreadDesktop`). Only once `set` succeeded
/// does `new` replace `owned` and the handle owned before get closed, since the thread has left it; a failure closes
/// `new` alone and leaves `owned` as it was. `owned` only ever holds a handle an attach opened, never the thread's
/// initial one, so that one is never closed.
fn hand_over<H: Copy>(
    owned: &mut Option<H>,
    new: H,
    set: impl FnOnce(H) -> io::Result<String>,
    close: impl FnOnce(H),
) -> io::Result<String> {
    let attached = set(new);
    let left = if attached.is_ok() {
        owned.replace(new)
    } else {
        Some(new)
    };
    if let Some(handle) = left {
        close(handle);
    }
    attached
}

/// Opens the input desktop with `access`, not inheritable.
#[cfg(windows)]
fn open_input(access: DESKTOP_ACCESS_FLAGS) -> io::Result<HDESK> {
    // SAFETY: the call takes no pointer; the handle it returns is closed by `close`.
    unsafe { OpenInputDesktop(DESKTOP_CONTROL_FLAGS::default(), false, access) }
        .map_err(|e| failure("OpenInputDesktop", &e))
}

/// Closes a desktop handle this module opened; a failure, ignored, leaves it open until the process ends.
#[cfg(windows)]
fn close(desktop: HDESK) {
    // SAFETY: `desktop` came from OpenInputDesktop, the calling thread isn't on it, and it is closed once, here.
    let _ = unsafe { CloseDesktop(desktop) };
}

/// A window station's or desktop's name (`UOI_NAME`).
#[cfg(windows)]
fn name(object: HANDLE) -> io::Result<String> {
    const CALL: &str = "GetUserObjectInformationW";
    let mut bytes = 0;
    // SAFETY: a size query, with no buffer; `bytes` is a live u32 the call writes. It fails as expected with
    // ERROR_INSUFFICIENT_BUFFER; a zero size means it failed for another reason.
    let query = unsafe { GetUserObjectInformationW(object, UOI_NAME, None, 0, Some(&mut bytes)) };
    if bytes == 0 {
        let code = query.err().map_or(Code::Unsupported, |e| code_of(&e));
        return Err(fail(CALL, code));
    }
    let mut buffer = vec![0u16; (bytes as usize).div_ceil(2)];
    let info = Some(buffer.as_mut_ptr().cast());
    // SAFETY: `object` is open; `info` points to at least `bytes` writable bytes, as the query asked.
    unsafe { GetUserObjectInformationW(object, UOI_NAME, info, bytes, None) }
        .map_err(|e| failure(CALL, &e))?;
    Ok(text(&buffer))
}

#[cfg(test)]
mod tests {
    use super::*;

    const BUSY: Code = Code::Win32(170);

    #[test]
    fn the_fake_fails_set_thread_desktop_when_scripted() {
        let mut fake = FakeDesktop::new(r"WinSta0\Default", "Winlogon");
        fake.set_thread_desktop = Some(BUSY);
        let rights = Rights::READ_OBJECTS.with(Rights::SWITCH_DESKTOP);
        let refused = fake.attach_with(rights).unwrap_err();
        let failure = Failure::from_io("none", &refused);
        let expected = Failure {
            call: "SetThreadDesktop",
            code: BUSY,
        };
        assert_eq!(failure, expected);
        assert_eq!(fake.thread_name().unwrap(), r"WinSta0\Default");
        fake.set_thread_desktop = None;
        assert_eq!(fake.attach().unwrap(), "Winlogon");
        assert_eq!(fake.thread_name().unwrap(), r"WinSta0\Winlogon");
        assert_eq!(*fake.rights.lock().unwrap(), [rights, Rights::ALL]);
    }

    #[test]
    fn the_fake_gives_a_scripted_open_failure_and_stays_put() {
        let mut fake = FakeDesktop::new(r"WinSta0\Default", "Default");
        let call = "OpenInputDesktop";
        let denied = Failure {
            call,
            code: Code::Win32(5),
        };
        fake.input = Err(denied);
        let refused = fake.attach().unwrap_err();
        assert_eq!(Failure::from_io("none", &refused), denied);
        let read = fake.input_name().unwrap_err();
        assert_eq!(Failure::from_io("none", &read), denied);
        assert_eq!(fake.thread_name().unwrap(), r"WinSta0\Default");
    }

    #[test]
    fn rights_combine_bit_by_bit() {
        let both = Rights::READ_OBJECTS.with(Rights::JOURNAL_PLAYBACK);
        assert_eq!(both, Rights(0x0021));
    }

    /// PA-44's first sufficient set, by the names its lines print: `read,write,switch,journal-playback`.
    #[test]
    fn the_rights_are_exactly_the_contracts_list() {
        let list = [
            Rights::READ_OBJECTS,
            Rights::WRITE_OBJECTS,
            Rights::SWITCH_DESKTOP,
            Rights::JOURNAL_PLAYBACK,
        ];
        assert_eq!(
            FOLLOW_RIGHTS,
            list.into_iter().fold(Rights(0), Rights::with)
        );
        assert_eq!(FOLLOW_RIGHTS, Rights(0x01a1));
        let fake = FakeDesktop::new(r"WinSta0\Default", "Winlogon");
        assert_eq!(fake.follow().unwrap(), "Winlogon");
        assert_eq!(*fake.rights.lock().unwrap(), [FOLLOW_RIGHTS]);
    }

    #[test]
    fn a_refused_open_leaves_the_thread_where_it_was() {
        let mut fake = FakeDesktop::new(r"WinSta0\Default", "Winlogon");
        assert_eq!(fake.follow().unwrap(), "Winlogon");
        let denied = Failure {
            call: "OpenInputDesktop",
            code: Code::Win32(5),
        };
        fake.input = Err(denied);
        let refused = fake.follow().unwrap_err();
        assert_eq!(Failure::from_io("none", &refused), denied);
        assert_eq!(fake.thread_name().unwrap(), r"WinSta0\Winlogon");
        // The first follow's handle is still the one owned, and nothing was closed: not the initial handle either.
        assert_eq!(*fake.owned.lock().unwrap(), Some(1));
        assert!(fake.closed.lock().unwrap().is_empty());
    }

    #[test]
    fn a_refused_set_thread_desktop_closes_only_the_new_handle() {
        let mut fake = FakeDesktop::new(r"WinSta0\Default", "Winlogon");
        assert_eq!(fake.follow().unwrap(), "Winlogon");
        // The thread left its initial desktop, whose handle is never closed.
        assert!(fake.closed.lock().unwrap().is_empty());
        fake.set_thread_desktop = Some(BUSY);
        fake.input = Ok("Default".into());
        let refused = fake.follow().unwrap_err();
        let busy = Failure {
            call: "SetThreadDesktop",
            code: BUSY,
        };
        assert_eq!(Failure::from_io("none", &refused), busy);
        assert_eq!(fake.thread_name().unwrap(), r"WinSta0\Winlogon");
        assert_eq!(*fake.closed.lock().unwrap(), [2]);
        assert_eq!(*fake.owned.lock().unwrap(), Some(1));
        // Once a set succeeds, the handle owned before is closed, and the new one kept.
        fake.set_thread_desktop = None;
        assert_eq!(fake.follow().unwrap(), "Default");
        assert_eq!(fake.thread_name().unwrap(), r"WinSta0\Default");
        assert_eq!(*fake.closed.lock().unwrap(), [2, 1]);
        assert_eq!(*fake.owned.lock().unwrap(), Some(3));
        assert_eq!(*fake.rights.lock().unwrap(), [FOLLOW_RIGHTS; 3]);
    }
}

#[cfg(all(test, windows))]
mod win32_tests {
    use std::{process, thread};

    use windows::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DestroyWindow, WINDOW_EX_STYLE, WS_POPUP,
    };
    use windows::core::{HSTRING, PCWSTR, w};

    use super::*;

    /// Runs `f` on a new thread that is on a new desktop of its own, `jdv-test-<tag>-<pid>`, in the process's window
    /// station; that desktop is never the input desktop. Returns its name and what `f` returned.
    fn on_own_desktop<T: Send + 'static>(
        tag: &str,
        f: impl FnOnce() -> T + Send + 'static,
    ) -> (String, T) {
        let name = format!("jdv-test-{tag}-{}", process::id());
        let wide = HSTRING::from(name.as_str());
        let run = move || {
            // SAFETY: the name is a live NUL-terminated string; no device, mode or security attributes.
            let own = unsafe {
                let flags = DESKTOP_CONTROL_FLAGS(0);
                CreateDesktopW(&wide, PCWSTR::null(), None, flags, GENERIC_ALL.0, None)
            }
            .expect("CreateDesktopW");
            // SAFETY: the call takes this thread's ID; its handle is not closed.
            let initial = unsafe { GetThreadDesktop(GetCurrentThreadId()) }.unwrap();
            // SAFETY: `own` is open, and this new thread owns no window or hook.
            unsafe { SetThreadDesktop(own) }.expect("SetThreadDesktop to its own desktop");
            let result = f();
            // SAFETY: `initial` is the thread's own desktop handle; `f` destroyed what it made, so the thread may
            // leave. `own` is closed once, after the thread left it; a failure leaves both until the process ends.
            unsafe {
                if SetThreadDesktop(initial).is_ok() {
                    let _ = CloseDesktop(own);
                }
            }
            result
        };
        let result = thread::spawn(run).join().unwrap();
        (name, result)
    }

    #[test]
    fn the_thread_name_is_the_station_and_desktop() {
        let (desktop, seen) = on_own_desktop("name", || Win32Desktop.thread_name().unwrap());
        let (station, own) = seen.split_once('\\').expect(r"station\desktop");
        assert!(!station.is_empty() && !station.contains('\\'), "{seen}");
        assert_eq!(own, desktop);
    }

    #[test]
    fn attach_on_the_current_desktop_changes_nothing() {
        two_on_the_current_desktop(|| {
            [Win32Desktop.attach_with(Rights::ALL), Win32Desktop.attach()]
        });
    }

    #[test]
    fn follow_on_the_current_desktop_changes_nothing() {
        two_on_the_current_desktop(|| [Win32Desktop.follow(), Win32Desktop.follow()]);
    }

    /// Runs `attach`'s two attaches on a new thread, which starts on its initial desktop, and checks that they
    /// leave it there.
    fn two_on_the_current_desktop(attach: fn() -> [io::Result<String>; 2]) {
        let seen = thread::spawn(move || {
            let before = Win32Desktop.thread_name().unwrap();
            let input = Win32Desktop.input_name();
            let attached = attach();
            (before, input, attached, Win32Desktop.thread_name().unwrap())
        });
        let (before, input, attached, after) = seen.join().unwrap();
        assert_eq!(after, before);
        let current = before.split_once('\\').unwrap().1;
        match input {
            // On the input desktop: both attaches name it, the second closing the first's handle.
            Ok(input) if input == current => {
                for name in attached {
                    assert_eq!(name.unwrap(), input);
                }
            }
            // Not on the input desktop (a non-interactive runner): nothing to show here.
            Ok(other) => eprintln!("thread on {before}, input on {other}: not run"),
            Err(_) => assert!(attached.iter().all(Result::is_err)),
        }
    }

    /// A thread on a desktop of its own follows the input desktop twice. The second follow closes the first's
    /// handle, and only that one: the handle the thread is on still names its desktop.
    #[test]
    fn the_thread_name_still_reads_after_two_follows() {
        let (desktop, (followed, after)) = on_own_desktop("follow", || {
            let followed = [Win32Desktop.follow(), Win32Desktop.follow()];
            (followed, Win32Desktop.thread_name())
        });
        let after = after.expect("the thread's desktop handle is open");
        if let [Err(e), Err(_)] = &followed {
            eprintln!("no follow succeeded ({e}): only staying put is shown");
        }
        // The thread is on the desktop of the last follow that succeeded, or on its own if none did.
        let last = followed.iter().rev().find_map(|f| f.as_ref().ok());
        let on = last.unwrap_or(&desktop);
        assert!(after.ends_with(&format!(r"\{on}")), "{after}");
    }

    #[test]
    fn a_thread_with_a_window_fails_and_stays_put() {
        let (desktop, (input, refused, after)) = on_own_desktop("window", || {
            // SAFETY: the class and title are NUL-terminated literals; no parent, menu, instance or parameter.
            let window = unsafe {
                let style = WINDOW_EX_STYLE(0);
                CreateWindowExW(
                    style,
                    w!("STATIC"),
                    w!("jdv"),
                    WS_POPUP,
                    0,
                    0,
                    8,
                    8,
                    None,
                    None,
                    None,
                    None,
                )
            }
            .expect("CreateWindowExW");
            let input = Win32Desktop.input_name();
            let refused = Win32Desktop.attach_with(Rights::ALL);
            let after = Win32Desktop.thread_name().unwrap();
            // SAFETY: `window` is this thread's own and is destroyed once, here.
            let _ = unsafe { DestroyWindow(window) };
            (input, refused, after)
        });
        assert!(after.ends_with(&format!(r"\{desktop}")), "{after}");
        let refused = Failure::from_io("none", &refused.unwrap_err());
        // With the input desktop readable, the refusal is SetThreadDesktop's `ERROR_BUSY` (PA-12).
        if input.is_ok() {
            let busy = Failure {
                call: "SetThreadDesktop",
                code: Code::Win32(170),
            };
            assert_eq!(refused, busy);
        }
    }
}
