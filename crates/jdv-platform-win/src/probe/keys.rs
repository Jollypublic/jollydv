//! `--keys`' Win32 half: each event is one `SendInput`,
//! and each read is made on one reader thread for the run, attached to the input desktop with every right, so
//! `--rights` limits only the thread that sends. The reader takes any virtual key, as `KeyReader` gives it
//! to the agent's selftest.

use std::sync::mpsc::{self, Receiver, Sender};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use windows::Win32::System::Threading::{AttachThreadInput, GetCurrentThreadId};
use windows::Win32::UI::Input::KeyboardAndMouse::*;
use windows::Win32::UI::WindowsAndMessaging::{
    GetForegroundWindow, GetWindowThreadProcessId, MSG, PM_NOREMOVE, PeekMessageW,
};

use super::clip::last;
use super::{Code, Failure, Key, KeyState, Keyed, Step};
use crate::desktop::{self, Desktop, Rights};

/// The probe's own pacing after each event and each read; no requirement rests on it.
const STEP: Duration = Duration::from_millis(100);

/// The key table in [`Key::ALL`]'s order: the set 1 scan code, whether it is an E0 key (sent with
/// `KEYEVENTF_EXTENDEDKEY`), and the virtual key. A read takes that virtual key, the scan code's on the US layout
/// (the checks read `a`, `lwin` and the lock keys, which the German layout maps alike); the last two keys are sent as
/// it, `vk-numlock` with its scan code and the extended flag, as Microsoft's `keybd_event` example toggles NumLock.
#[rustfmt::skip]
const TABLE: [(u16, bool, VIRTUAL_KEY); 14] = [
    (0x01, false, VK_ESCAPE), (0x0F, false, VK_TAB), (0x1C, false, VK_RETURN), (0x1E, false, VK_A),
    (0x10, false, VK_Q), (0x15, false, VK_Y), (0x2C, false, VK_Z), (0x2A, false, VK_LSHIFT),
    (0x1D, false, VK_LCONTROL), (0x5B, true, VK_LWIN), (0x3A, false, VK_CAPITAL), (0, false, VK_CAPITAL),
    (0x45, true, VK_NUMLOCK), (0x38, false, VK_LMENU),
];

/// The layout before the first event, then each step in order, [`STEP`] after each, then the input desktop's name.
pub(super) fn keys(steps: &[Step]) -> Keyed {
    let layout = layout();
    let (mut events, mut reads, mut reader) = (Vec::new(), Vec::new(), None);
    for &step in steps {
        match step {
            Step::Down(key) => events.push(send(key, false)),
            Step::Up(key) => events.push(send(key, true)),
            Step::Read(key) => {
                let vk = TABLE[key as usize].2.0;
                reads.push(reader.get_or_insert_with(Reader::start).read(vk));
            }
        }
        thread::sleep(STEP);
    }
    drop(reader);
    let desktop = desktop::Win32Desktop.input_name();
    let desktop = desktop.map_err(|e| Failure::from_io("OpenInputDesktop", &e));
    Keyed {
        layout,
        events,
        reads,
        desktop,
    }
}

/// `GetKeyboardLayout` of the foreground window's thread, its low 32 bits; `None` with no foreground window.
fn layout() -> Option<u32> {
    let thread = foreground_thread()?;
    // SAFETY: the call takes a thread ID and no pointer; the identifier it returns isn't a handle to close.
    let layout = unsafe { GetKeyboardLayout(thread) };
    // The identifier's low 32 bits are the language's and the device's, all `layout=` shows.
    (!layout.is_invalid()).then_some(layout.0 as usize as u32)
}

/// The thread of the foreground window, if there is one.
fn foreground_thread() -> Option<u32> {
    // SAFETY: the call takes no argument; the window it returns isn't owned, so nothing is released.
    let window = unsafe { GetForegroundWindow() };
    if window.is_invalid() {
        return None;
    }
    // SAFETY: a window that has gone since only makes the call return 0; no process ID is asked for.
    let thread = unsafe { GetWindowThreadProcessId(window, None) };
    (thread != 0).then_some(thread)
}

/// One `SendInput` of `key` down or up: by scan code, or by virtual key for `vk-capslock` and `vk-numlock`.
fn send(key: Key, up: bool) -> Result<(), Failure> {
    let (scan, e0, vk) = TABLE[key as usize];
    let by_vk = matches!(key, Key::VkCapslock | Key::VkNumlock);
    let mut flags = if by_vk {
        KEYBD_EVENT_FLAGS(0)
    } else {
        KEYEVENTF_SCANCODE
    };
    if e0 {
        flags |= KEYEVENTF_EXTENDEDKEY;
    }
    if up {
        flags |= KEYEVENTF_KEYUP;
    }
    let ki = KEYBDINPUT {
        wVk: if by_vk { vk } else { VIRTUAL_KEY(0) },
        wScan: scan,
        dwFlags: flags,
        ..Default::default()
    };
    let input = INPUT {
        r#type: INPUT_KEYBOARD,
        Anonymous: INPUT_0 { ki },
    };
    // SAFETY: one live INPUT, typed as the union member it fills, of the size given.
    match unsafe { SendInput(&[input], size_of::<INPUT>() as i32) } {
        0 => Err(last("SendInput")),
        _ => Ok(()),
    }
}

/// The run's reader thread: attached to the input desktop with every right and given a message queue, it answers one
/// read per virtual key asked. Dropping it closes the channel, which ends the thread, and joins it; the thread's
/// desktop goes with it.
pub(super) struct Reader {
    ask: Option<Sender<u16>>,
    answers: Receiver<Result<KeyState, Failure>>,
    thread: Option<JoinHandle<()>>,
}

impl Reader {
    pub(super) fn start() -> Self {
        let (ask, asked) = mpsc::channel::<u16>();
        let (answer, answers) = mpsc::channel();
        let thread = thread::spawn(move || {
            // A refused attach is every read's failure.
            let ready = attach();
            for vk in asked {
                if answer.send(ready.map(|()| read(vk))).is_err() {
                    break;
                }
            }
        });
        Self {
            ask: Some(ask),
            answers,
            thread: Some(thread),
        }
    }

    pub(super) fn read(&self, vk: u16) -> Result<KeyState, Failure> {
        // A thread that ended without an answer has none; no call failed, so no code.
        let lost = Failure {
            call: "thread::join",
            code: Code::Unsupported,
        };
        let asked = self.ask.as_ref().is_some_and(|ask| ask.send(vk).is_ok());
        if !asked {
            return Err(lost);
        }
        self.answers.recv().unwrap_or(Err(lost))
    }
}

impl Drop for Reader {
    fn drop(&mut self) {
        drop(self.ask.take());
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// The reader's set-up: the input desktop with [`Rights::ALL`], then its message queue, which `AttachThreadInput`
/// needs.
fn attach() -> Result<(), Failure> {
    let attached = desktop::Win32Desktop.attach_with(Rights::ALL);
    attached.map_err(|e| Failure::from_io("OpenInputDesktop", &e))?;
    let mut msg = MSG::default();
    // SAFETY: `msg` is a live MSG the call may write; `PM_NOREMOVE` leaves in the queue anything there, and the call
    // makes the queue if the thread has none.
    let _ = unsafe { PeekMessageW(&mut msg, None, 0, 0, PM_NOREMOVE) };
    Ok(())
}

/// `GetAsyncKeyState`'s high bit and, for CapsLock and NumLock, [`toggled`]: the virtual keys of the table's three
/// lock keys ([`Key::locks`]).
fn read(vk: u16) -> KeyState {
    let locks = [VK_CAPITAL, VK_NUMLOCK].contains(&VIRTUAL_KEY(vk));
    let vk = i32::from(vk);
    // SAFETY: the call takes a value; a desktop the thread may not read gives 0.
    let down = unsafe { GetAsyncKeyState(vk) } < 0;
    let toggled = if locks { toggled(vk) } else { None };
    KeyState { down, toggled }
}

/// `GetKeyState`'s low bit, read while this thread shares the foreground thread's input state, since a thread's own
/// key state changes only as it reads key messages; `None` with no foreground window or a refused attach.
fn toggled(vk: i32) -> Option<bool> {
    let foreground = foreground_thread()?;
    // SAFETY: the call takes no argument.
    let me = unsafe { GetCurrentThreadId() };
    // SAFETY: the call takes two thread IDs; an attach it makes is undone below, before any other call.
    if !unsafe { AttachThreadInput(me, foreground, true) }.as_bool() {
        return None;
    }
    // SAFETY: the call takes a value.
    let state = unsafe { GetKeyState(vk) };
    // SAFETY: the same two IDs, undoing the attach just made.
    let _ = unsafe { AttachThreadInput(me, foreground, false) };
    Some(state & 1 != 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// On Windows only, sending nothing: the reader reads `lshift`, with no toggle (it isn't a lock key), or names
    /// the call that refused its attach.
    #[test]
    fn a_read_of_lshift_gives_a_state_or_names_the_call() {
        match Reader::start().read(VK_LSHIFT.0) {
            Ok(state) => assert_eq!(state.toggled, None, "{state:?}"),
            Err(failure) => {
                let calls = [
                    "OpenInputDesktop",
                    "SetThreadDesktop",
                    "GetUserObjectInformationW",
                ];
                assert!(calls.contains(&failure.call), "{failure:?}");
            }
        }
    }
}
