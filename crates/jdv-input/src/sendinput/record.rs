//! Input records. No OS call.
//!
//! A [`Record`] is one `INPUT` structure's content, plain: the Win32 sender (`sender::Win32Sender`) copies
//! it field for field into `KEYBDINPUT` or `MOUSEINPUT`. The flag values below are this
//! crate's own, taken from Microsoft's `KEYBDINPUT` and `MOUSEINPUT` pages; the sender's
//! Windows test pins them to the `windows` crate's.

use super::pointer::{self, VirtualScreen};
use super::scancode::InjectedKey;
use jdv_proto::input::WheelMode;

/// `KEYBDINPUT.dwFlags`: the scan code carries the 0xE0 prefix.
pub const KEYEVENTF_EXTENDEDKEY: u32 = 0x0001;
/// `KEYBDINPUT.dwFlags`: a release (no flag: a press).
pub const KEYEVENTF_KEYUP: u32 = 0x0002;
/// `KEYBDINPUT.dwFlags`: `wScan` identifies the key and `wVk` is ignored.
pub const KEYEVENTF_SCANCODE: u32 = 0x0008;

/// `MOUSEINPUT.dwFlags`: movement occurred.
pub const MOUSEEVENTF_MOVE: u32 = 0x0001;
pub const MOUSEEVENTF_LEFTDOWN: u32 = 0x0002;
pub const MOUSEEVENTF_LEFTUP: u32 = 0x0004;
pub const MOUSEEVENTF_RIGHTDOWN: u32 = 0x0008;
pub const MOUSEEVENTF_RIGHTUP: u32 = 0x0010;
pub const MOUSEEVENTF_MIDDLEDOWN: u32 = 0x0020;
pub const MOUSEEVENTF_MIDDLEUP: u32 = 0x0040;
/// `MOUSEINPUT.dwFlags`: an X button, named by `mouseData` ([`XBUTTON1`], [`XBUTTON2`]).
pub const MOUSEEVENTF_XDOWN: u32 = 0x0080;
pub const MOUSEEVENTF_XUP: u32 = 0x0100;
/// `MOUSEINPUT.dwFlags`: a vertical wheel; `mouseData` is the amount, positive forward.
pub const MOUSEEVENTF_WHEEL: u32 = 0x0800;
/// `MOUSEINPUT.dwFlags`: a horizontal wheel; `mouseData` is the amount, positive right.
pub const MOUSEEVENTF_HWHEEL: u32 = 0x1000;
/// `MOUSEINPUT.dwFlags`: absolute coordinates span the whole virtual desktop.
pub const MOUSEEVENTF_VIRTUALDESK: u32 = 0x4000;
/// `MOUSEINPUT.dwFlags`: `dx` and `dy` are normalised absolute coordinates.
pub const MOUSEEVENTF_ABSOLUTE: u32 = 0x8000;

/// `MOUSEINPUT.mouseData` for an X button: the first (back) one.
pub const XBUTTON1: i32 = 0x0001;
/// `MOUSEINPUT.mouseData` for an X button: the second (forward) one.
pub const XBUTTON2: i32 = 0x0002;

/// One `INPUT` structure's content.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Record {
    /// `INPUT_KEYBOARD`: `wVk`, `wScan`, `dwFlags`.
    Keyboard { vk: u16, scan: u16, flags: u32 },
    /// `INPUT_MOUSE`: `dx`, `dy`, `mouseData` (signed for a wheel), `dwFlags`.
    Mouse {
        dx: i32,
        dy: i32,
        data: i32,
        flags: u32,
    },
}

/// One input event, its key already looked up ([`super::scancode::lookup`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    Key {
        key: InjectedKey,
        pressed: bool,
    },
    /// A pointer move to `(x, y)` in physical pixels over `screen`.
    Move {
        x: i32,
        y: i32,
        screen: VirtualScreen,
    },
    /// A protocol button: 0 primary, 1 middle, 2 secondary, 3 back, 4 forward.
    Button {
        button: u8,
        pressed: bool,
    },
    Wheel {
        dx: i32,
        dy: i32,
        mode: WheelMode,
    },
}

/// The records for `event`, in the order they go to `SendInput`: none for a button
/// Windows has no flag for, and for a wheel that rounds to zero; the vertical wheel before
/// the horizontal one.
pub fn records(event: Event) -> Vec<Record> {
    match event {
        Event::Key { key, pressed } => {
            let up = if pressed { 0 } else { KEYEVENTF_KEYUP };
            let record = match key {
                InjectedKey::Scan { byte, extended } => Record::Keyboard {
                    vk: 0,
                    scan: u16::from(byte),
                    flags: KEYEVENTF_SCANCODE
                        | if extended { KEYEVENTF_EXTENDEDKEY } else { 0 }
                        | up,
                },
                InjectedKey::Virtual(vk) => Record::Keyboard {
                    vk,
                    scan: 0,
                    flags: up,
                },
            };
            vec![record]
        }
        Event::Move { x, y, screen } => {
            let (dx, dy) = pointer::absolute(x, y, screen);
            vec![Record::Mouse {
                dx,
                dy,
                data: 0,
                flags: MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK,
            }]
        }
        Event::Button { button, pressed } => {
            let (down, up, data) = match button {
                0 => (MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_LEFTUP, 0),
                1 => (MOUSEEVENTF_MIDDLEDOWN, MOUSEEVENTF_MIDDLEUP, 0),
                2 => (MOUSEEVENTF_RIGHTDOWN, MOUSEEVENTF_RIGHTUP, 0),
                3 => (MOUSEEVENTF_XDOWN, MOUSEEVENTF_XUP, XBUTTON1),
                4 => (MOUSEEVENTF_XDOWN, MOUSEEVENTF_XUP, XBUTTON2),
                _ => return Vec::new(),
            };
            vec![Record::Mouse {
                dx: 0,
                dy: 0,
                data,
                flags: if pressed { down } else { up },
            }]
        }
        Event::Wheel { dx, dy, mode } => {
            let (h, v) = pointer::wheel(dx, dy, mode);
            [(v, MOUSEEVENTF_WHEEL), (h, MOUSEEVENTF_HWHEEL)]
                .into_iter()
                .filter(|&(data, _)| data != 0)
                .map(|(data, flags)| Record::Mouse {
                    dx: 0,
                    dy: 0,
                    data,
                    flags,
                })
                .collect()
        }
    }
}

/// `SendInput`'s count, judged against the batch. Only a short count means something: a
/// full one proves nothing, since a UIPI block shows in neither the count nor
/// `GetLastError`, so no variant claims the input arrived.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sent {
    /// The count was the batch's size: inserted into the input stream, no more is known.
    Sent,
    /// Only `n` records were inserted (zero: another thread blocked input).
    Short(u32),
}

impl Sent {
    /// `Short(count)` when `count` is below `asked`, `Sent` otherwise.
    pub fn judge(asked: u32, count: u32) -> Sent {
        if count < asked {
            Sent::Short(count)
        } else {
            Sent::Sent
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sendinput::scancode::{VK_PAUSE, lookup};

    fn key(code: &str, pressed: bool) -> Vec<Record> {
        records(Event::Key {
            key: lookup(code).unwrap(),
            pressed,
        })
    }

    fn flags(r: &[Record]) -> u32 {
        match r {
            [Record::Keyboard { flags, .. }] | [Record::Mouse { flags, .. }] => *flags,
            _ => panic!("not one record: {r:?}"),
        }
    }

    #[test]
    fn an_extended_key_sets_the_extended_flag() {
        // Right Control is E0 1D; left Control is plain 1D.
        assert_eq!(
            key("ControlRight", true),
            vec![Record::Keyboard {
                vk: 0,
                scan: 0x1D,
                flags: KEYEVENTF_SCANCODE | KEYEVENTF_EXTENDEDKEY,
            }]
        );
        assert_eq!(flags(&key("ControlLeft", true)), KEYEVENTF_SCANCODE);
        assert_eq!(flags(&key("ShiftRight", true)), KEYEVENTF_SCANCODE);
    }

    #[test]
    fn a_key_up_sets_keyup() {
        assert_eq!(
            key("KeyA", false),
            vec![Record::Keyboard {
                vk: 0,
                scan: 0x1E,
                flags: KEYEVENTF_SCANCODE | KEYEVENTF_KEYUP,
            }]
        );
        assert_eq!(
            flags(&key("ArrowUp", false)),
            KEYEVENTF_SCANCODE | KEYEVENTF_EXTENDEDKEY | KEYEVENTF_KEYUP
        );
        assert_eq!(flags(&key("KeyA", true)) & KEYEVENTF_KEYUP, 0);
    }

    #[test]
    fn pause_goes_by_virtual_key_without_the_scancode_flag() {
        assert_eq!(
            key("Pause", true),
            vec![Record::Keyboard {
                vk: VK_PAUSE,
                scan: 0,
                flags: 0,
            }]
        );
        assert_eq!(flags(&key("Pause", false)), KEYEVENTF_KEYUP);
    }

    #[test]
    fn a_move_is_absolute_over_the_virtual_desk() {
        let screen = VirtualScreen {
            left: -1024,
            top: -768,
            width: 2049,
            height: 1537,
        };
        assert_eq!(
            records(Event::Move { x: 0, y: 0, screen }),
            vec![Record::Mouse {
                dx: 32_768,
                dy: 32_768,
                data: 0,
                flags: MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK,
            }]
        );
    }

    #[test]
    fn a_wheel_carries_its_data() {
        // One line down and one right: vertical -120 (towards the user), horizontal +120.
        let wheel = |dx, dy| {
            records(Event::Wheel {
                dx,
                dy,
                mode: WheelMode::Line,
            })
        };
        let mouse = |data, flags| Record::Mouse {
            dx: 0,
            dy: 0,
            data,
            flags,
        };
        assert_eq!(
            wheel(120, 120),
            vec![
                mouse(-120, MOUSEEVENTF_WHEEL),
                mouse(120, MOUSEEVENTF_HWHEEL)
            ]
        );
        assert_eq!(wheel(0, -240), vec![mouse(240, MOUSEEVENTF_WHEEL)]);
        assert_eq!(wheel(0, 0), vec![]);
    }

    #[test]
    fn a_button_gives_its_flags() {
        let button = |button, pressed| records(Event::Button { button, pressed });
        let mouse = |data, flags| {
            vec![Record::Mouse {
                dx: 0,
                dy: 0,
                data,
                flags,
            }]
        };
        assert_eq!(button(0, true), mouse(0, MOUSEEVENTF_LEFTDOWN));
        assert_eq!(button(0, false), mouse(0, MOUSEEVENTF_LEFTUP));
        assert_eq!(button(1, true), mouse(0, MOUSEEVENTF_MIDDLEDOWN));
        assert_eq!(button(2, false), mouse(0, MOUSEEVENTF_RIGHTUP));
        assert_eq!(button(3, true), mouse(XBUTTON1, MOUSEEVENTF_XDOWN));
        assert_eq!(button(4, false), mouse(XBUTTON2, MOUSEEVENTF_XUP));
        assert_eq!(button(5, true), vec![]);
    }

    #[test]
    fn a_count_below_the_batch_is_short() {
        assert_eq!(Sent::judge(3, 2), Sent::Short(2));
        assert_eq!(Sent::judge(3, 3), Sent::Sent);
        assert_eq!(Sent::judge(1, 1), Sent::Sent);
    }

    #[test]
    fn a_count_of_zero_is_short_zero() {
        assert_eq!(Sent::judge(2, 0), Sent::Short(0));
        assert_eq!(Sent::judge(0, 0), Sent::Sent);
    }
}
