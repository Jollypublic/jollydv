//! The Win32 sender: [`Win32Sender`] turns [`Record`]s into `INPUT` structures for
//! one `SendInput` call, [`screen`] reads the virtual screen and [`dpi_aware`] makes the
//! process per-monitor DPI aware (v2).

use windows::Win32::Foundation::ERROR_ACCESS_DENIED;
use windows::Win32::UI::HiDpi::{
    DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2, SetProcessDpiAwarenessContext,
};
use windows::Win32::UI::Input::KeyboardAndMouse::{
    INPUT, INPUT_0, INPUT_KEYBOARD, INPUT_MOUSE, KEYBD_EVENT_FLAGS, KEYBDINPUT, MOUSE_EVENT_FLAGS,
    MOUSEINPUT, SendInput, VIRTUAL_KEY,
};
use windows::Win32::UI::WindowsAndMessaging::{
    GetSystemMetrics, SM_CXVIRTUALSCREEN, SM_CYVIRTUALSCREEN, SM_XVIRTUALSCREEN, SM_YVIRTUALSCREEN,
};
use windows::core::Error;

use super::Sender;
use super::pointer::VirtualScreen;
use super::record::{Record, Sent};

/// The sender over `SendInput`. It holds nothing: the input goes to the calling thread's
/// desktop, which the caller compares with the input desktop before each batch.
#[derive(Debug, Default, Clone, Copy)]
pub struct Win32Sender;

impl Sender for Win32Sender {
    /// One `SendInput` call for the batch (none for an empty one). Only a short count means
    /// something; a full one proves nothing.
    fn send(&mut self, records: &[Record]) -> Sent {
        let asked = u32::try_from(records.len()).unwrap_or(u32::MAX);
        Sent::judge(asked, insert(records))
    }
}

pub use Win32Sender as Win32;

/// `SendInput`'s count for `records`, in one call: the events it inserted; 0 with no call
/// for an empty batch.
fn insert(records: &[Record]) -> u32 {
    if records.is_empty() {
        return 0;
    }
    let inputs: Vec<INPUT> = records.iter().map(|&record| input(record)).collect();
    // SAFETY: `inputs` is a live slice of initialised INPUTs, each typed for the union member
    // it sets, and the size given is INPUT's.
    unsafe { SendInput(&inputs, size_of::<INPUT>() as i32) }
}

/// One record as an `INPUT`, field for field; `time` 0 lets the system stamp it.
fn input(record: Record) -> INPUT {
    match record {
        Record::Keyboard { vk, scan, flags } => INPUT {
            r#type: INPUT_KEYBOARD,
            Anonymous: INPUT_0 {
                ki: KEYBDINPUT {
                    wVk: VIRTUAL_KEY(vk),
                    wScan: scan,
                    dwFlags: KEYBD_EVENT_FLAGS(flags),
                    ..Default::default()
                },
            },
        },
        Record::Mouse {
            dx,
            dy,
            data,
            flags,
        } => INPUT {
            r#type: INPUT_MOUSE,
            Anonymous: INPUT_0 {
                mi: MOUSEINPUT {
                    dx,
                    dy,
                    // A DWORD holding a signed wheel amount: the bits are kept.
                    mouseData: data.cast_unsigned(),
                    dwFlags: MOUSE_EVENT_FLAGS(flags),
                    ..Default::default()
                },
            },
        },
    }
}

/// The virtual screen, from `GetSystemMetrics`' four virtual-screen metrics: in
/// physical pixels once [`dpi_aware`] has run. The call has no error code; a failed metric
/// reads 0.
pub fn screen() -> VirtualScreen {
    // SAFETY: the call takes an index and no pointer.
    let metric = |index| unsafe { GetSystemMetrics(index) };
    VirtualScreen {
        left: metric(SM_XVIRTUALSCREEN),
        top: metric(SM_YVIRTUALSCREEN),
        width: metric(SM_CXVIRTUALSCREEN),
        height: metric(SM_CYVIRTUALSCREEN),
    }
}

/// What [`dpi_aware`] found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dpi {
    /// This call made the process per-monitor DPI aware (v2).
    Set,
    /// The awareness was set already, by an earlier call or the manifest.
    AlreadySet,
}

/// Makes the process per-monitor DPI aware (v2), the agent's first call.
/// `ERROR_ACCESS_DENIED` is [`Dpi::AlreadySet`]; any other failure is
/// returned unchanged.
pub fn dpi_aware() -> Result<Dpi, Error> {
    // SAFETY: the call takes one of the predefined contexts and no pointer.
    match unsafe { SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2) } {
        Ok(()) => Ok(Dpi::Set),
        Err(error) if error.code() == ERROR_ACCESS_DENIED.to_hresult() => Ok(Dpi::AlreadySet),
        Err(error) => Err(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sendinput::record::{self, MOUSEEVENTF_MOVE};
    use crate::sendinput::scancode;
    use windows::Win32::UI::Input::KeyboardAndMouse as km;
    use windows::Win32::UI::WindowsAndMessaging as wm;

    #[test]
    fn a_batch_of_two_returns_at_most_two() {
        // Two relative moves by nothing: harmless wherever the pointer is; a blocked
        // input (0) passes too.
        let still = Record::Mouse {
            dx: 0,
            dy: 0,
            data: 0,
            flags: MOUSEEVENTF_MOVE,
        };
        assert!(insert(&[still, still]) <= 2);
        assert!(matches!(
            Win32Sender.send(&[still, still]),
            Sent::Sent | Sent::Short(0 | 1)
        ));
    }

    #[test]
    fn the_flag_constants_equal_the_windows_crates() {
        macro_rules! same {
            ($($name:ident),*) => {
                $(assert_eq!(record::$name, km::$name.0, stringify!($name));)*
            };
        }
        same!(
            KEYEVENTF_EXTENDEDKEY,
            KEYEVENTF_KEYUP,
            KEYEVENTF_SCANCODE,
            MOUSEEVENTF_MOVE,
            MOUSEEVENTF_LEFTDOWN,
            MOUSEEVENTF_LEFTUP,
            MOUSEEVENTF_RIGHTDOWN,
            MOUSEEVENTF_RIGHTUP,
            MOUSEEVENTF_MIDDLEDOWN,
            MOUSEEVENTF_MIDDLEUP,
            MOUSEEVENTF_XDOWN,
            MOUSEEVENTF_XUP,
            MOUSEEVENTF_WHEEL,
            MOUSEEVENTF_HWHEEL,
            MOUSEEVENTF_VIRTUALDESK,
            MOUSEEVENTF_ABSOLUTE
        );
        assert_eq!(record::XBUTTON1.cast_unsigned(), u32::from(wm::XBUTTON1));
        assert_eq!(record::XBUTTON2.cast_unsigned(), u32::from(wm::XBUTTON2));
        assert_eq!(scancode::VK_PAUSE, km::VK_PAUSE.0);
    }

    #[test]
    fn dpi_aware_twice_is_already_set() {
        // The first call sets it, or finds it set if something did before; the second finds
        // it set.
        assert!(dpi_aware().is_ok());
        assert_eq!(dpi_aware().ok(), Some(Dpi::AlreadySet));
    }
}
