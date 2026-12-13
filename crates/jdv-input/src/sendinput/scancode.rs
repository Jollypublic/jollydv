//! The key table: every allowed `KeyboardEvent.code`
//! (`jdv_proto::keycodes::KEY_CODES`) to the PS/2 set-1 make code
//! `SendInput` injects with `KEYEVENTF_SCANCODE`, or to a named virtual-key exception.
//! No OS call.
//!
//! Source: Microsoft's *Keyboard Input Overview*, the "Scan 1 Make" column (the
//! hardware-level values). A make code `E0 xx` is `extended: true`. An E1 code (Pause's `E1 1D 45`) has
//! no `KEYBDINPUT` form and is never written as an extended key.

/// How one key is injected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum InjectedKey {
    /// A set-1 make code, with `KEYEVENTF_EXTENDEDKEY` when it carries the 0xE0 prefix.
    Scan { byte: u8, extended: bool },
    /// A virtual key, injected with no scan-code flag (the exception list: `Pause` alone).
    Virtual(u16),
}
pub use InjectedKey as Key;

/// `VK_PAUSE`, from Microsoft's *Virtual-Key Codes* page.
pub const VK_PAUSE: u16 = 0x13;

const fn s(byte: u8) -> InjectedKey {
    InjectedKey::Scan {
        byte,
        extended: false,
    }
}

const fn e(byte: u8) -> InjectedKey {
    InjectedKey::Scan {
        byte,
        extended: true,
    }
}

/// (`code`, key), in the order of `KEY_CODES`.
const TABLE: &[(&str, InjectedKey)] = &[
    ("Escape", s(0x01)),
    ("Digit1", s(0x02)),
    ("Digit2", s(0x03)),
    ("Digit3", s(0x04)),
    ("Digit4", s(0x05)),
    ("Digit5", s(0x06)),
    ("Digit6", s(0x07)),
    ("Digit7", s(0x08)),
    ("Digit8", s(0x09)),
    ("Digit9", s(0x0A)),
    ("Digit0", s(0x0B)),
    ("Minus", s(0x0C)),
    ("Equal", s(0x0D)),
    ("Backspace", s(0x0E)),
    ("Tab", s(0x0F)),
    ("KeyQ", s(0x10)),
    ("KeyW", s(0x11)),
    ("KeyE", s(0x12)),
    ("KeyR", s(0x13)),
    ("KeyT", s(0x14)),
    ("KeyY", s(0x15)),
    ("KeyU", s(0x16)),
    ("KeyI", s(0x17)),
    ("KeyO", s(0x18)),
    ("KeyP", s(0x19)),
    ("BracketLeft", s(0x1A)),
    ("BracketRight", s(0x1B)),
    ("Enter", s(0x1C)),
    ("ControlLeft", s(0x1D)),
    ("KeyA", s(0x1E)),
    ("KeyS", s(0x1F)),
    ("KeyD", s(0x20)),
    ("KeyF", s(0x21)),
    ("KeyG", s(0x22)),
    ("KeyH", s(0x23)),
    ("KeyJ", s(0x24)),
    ("KeyK", s(0x25)),
    ("KeyL", s(0x26)),
    ("Semicolon", s(0x27)),
    ("Quote", s(0x28)),
    ("Backquote", s(0x29)),
    ("ShiftLeft", s(0x2A)),
    ("Backslash", s(0x2B)),
    ("KeyZ", s(0x2C)),
    ("KeyX", s(0x2D)),
    ("KeyC", s(0x2E)),
    ("KeyV", s(0x2F)),
    ("KeyB", s(0x30)),
    ("KeyN", s(0x31)),
    ("KeyM", s(0x32)),
    ("Comma", s(0x33)),
    ("Period", s(0x34)),
    ("Slash", s(0x35)),
    // Right Shift is not an extended key (Microsoft).
    ("ShiftRight", s(0x36)),
    ("NumpadMultiply", s(0x37)),
    ("AltLeft", s(0x38)),
    ("Space", s(0x39)),
    ("CapsLock", s(0x3A)),
    ("F1", s(0x3B)),
    ("F2", s(0x3C)),
    ("F3", s(0x3D)),
    ("F4", s(0x3E)),
    ("F5", s(0x3F)),
    ("F6", s(0x40)),
    ("F7", s(0x41)),
    ("F8", s(0x42)),
    ("F9", s(0x43)),
    ("F10", s(0x44)),
    // gate: PA-42. The hardware value, not the legacy-message E0 45.
    ("NumLock", s(0x45)),
    ("ScrollLock", s(0x46)),
    ("Numpad7", s(0x47)),
    ("Numpad8", s(0x48)),
    ("Numpad9", s(0x49)),
    ("NumpadSubtract", s(0x4A)),
    ("Numpad4", s(0x4B)),
    ("Numpad5", s(0x4C)),
    ("Numpad6", s(0x4D)),
    ("NumpadAdd", s(0x4E)),
    ("Numpad1", s(0x4F)),
    ("Numpad2", s(0x50)),
    ("Numpad3", s(0x51)),
    ("Numpad0", s(0x52)),
    ("NumpadDecimal", s(0x53)),
    ("IntlBackslash", s(0x56)),
    ("F11", s(0x57)),
    ("F12", s(0x58)),
    ("NumpadEnter", e(0x1C)),
    ("ControlRight", e(0x1D)),
    ("NumpadDivide", e(0x35)),
    // gate: PA-42. E0 37, not SysRq's 0x54 (sent with Alt held).
    ("PrintScreen", e(0x37)),
    ("AltRight", e(0x38)),
    ("Home", e(0x47)),
    ("ArrowUp", e(0x48)),
    ("PageUp", e(0x49)),
    ("ArrowLeft", e(0x4B)),
    ("ArrowRight", e(0x4D)),
    ("End", e(0x4F)),
    ("ArrowDown", e(0x50)),
    ("PageDown", e(0x51)),
    ("Insert", e(0x52)),
    ("Delete", e(0x53)),
    // gate: PA-42. The hardware value 0x59; Chromium reports it arriving as
    // VK_NUMPAD5 with NumLock on.
    ("NumpadEqual", s(0x59)),
    // gate: PA-42. The only virtual-key exception: E1 1D 45 has no scan-code form in
    // KEYBDINPUT.
    ("Pause", InjectedKey::Virtual(VK_PAUSE)),
    ("MetaLeft", e(0x5B)),
    ("MetaRight", e(0x5C)),
    ("ContextMenu", e(0x5D)),
];

/// How to inject `code`, or `None` for a code outside the allowed list.
pub fn lookup(code: &str) -> Option<InjectedKey> {
    TABLE.iter().find(|(c, _)| *c == code).map(|&(_, k)| k)
}

#[cfg(test)]
mod tests {
    use super::*;
    use jdv_proto::keycodes::KEY_CODES;
    use std::collections::{BTreeSet, HashSet};

    #[test]
    fn every_allowed_code_has_exactly_one_key() {
        for (code, _) in KEY_CODES {
            let n = TABLE.iter().filter(|(c, _)| c == code).count();
            assert_eq!(n, 1, "{code}");
            assert!(lookup(code).is_some(), "{code}");
        }
        for (code, _) in TABLE {
            assert!(
                KEY_CODES.iter().any(|(c, _)| c == code),
                "{code} not allowed"
            );
        }
    }

    #[test]
    fn no_two_codes_share_a_scan_pair() {
        let mut seen = HashSet::new();
        for (code, key) in TABLE {
            if let InjectedKey::Scan { .. } = key {
                assert!(seen.insert(*key), "{code} shares {key:?}");
            }
        }
    }

    #[test]
    fn right_shift_is_not_extended() {
        assert_eq!(
            lookup("ShiftRight"),
            Some(InjectedKey::Scan {
                byte: 0x36,
                extended: false
            })
        );
    }

    #[test]
    fn pause_is_the_only_virtual_key() {
        let virt: Vec<_> = TABLE
            .iter()
            .filter(|(_, k)| matches!(k, InjectedKey::Virtual(_)))
            .map(|(c, _)| *c)
            .collect();
        assert_eq!(virt, ["Pause"]);
        assert_eq!(lookup("Pause"), Some(InjectedKey::Virtual(VK_PAUSE)));
        assert_eq!(VK_PAUSE, 0x13);
    }

    #[test]
    fn the_extended_set_is_exactly_the_keys_microsofts_table_prefixes_with_e0() {
        // Microsoft's "Scan 1 Make" column, E0 xx rows among the allowed codes.
        let expected: BTreeSet<(&str, u8)> = [
            ("NumpadEnter", 0x1C),
            ("ControlRight", 0x1D),
            ("NumpadDivide", 0x35),
            ("PrintScreen", 0x37),
            ("AltRight", 0x38),
            ("Home", 0x47),
            ("ArrowUp", 0x48),
            ("PageUp", 0x49),
            ("ArrowLeft", 0x4B),
            ("ArrowRight", 0x4D),
            ("End", 0x4F),
            ("ArrowDown", 0x50),
            ("PageDown", 0x51),
            ("Insert", 0x52),
            ("Delete", 0x53),
            ("MetaLeft", 0x5B),
            ("MetaRight", 0x5C),
            ("ContextMenu", 0x5D),
        ]
        .into_iter()
        .collect();
        assert_eq!(expected.len(), 18, "18 extended keys are expected");
        let got: BTreeSet<(&str, u8)> = TABLE
            .iter()
            .filter_map(|(c, k)| match k {
                InjectedKey::Scan {
                    byte,
                    extended: true,
                } => Some((*c, *byte)),
                _ => None,
            })
            .collect();
        assert_eq!(got, expected);
    }

    #[test]
    fn a_plain_key_with_evdev_code_1_to_88_has_that_scan_byte() {
        // Independent of TABLE: up to KEY_F12 the evdev code is the set-1 make code.
        let mut checked = 0;
        for &(code, evdev) in KEY_CODES {
            if !(1..=88).contains(&evdev) || evdev == 0x45 {
                continue;
            }
            let byte = u8::try_from(evdev).unwrap();
            assert_eq!(
                lookup(code),
                Some(InjectedKey::Scan {
                    byte,
                    extended: false
                }),
                "{code}"
            );
            checked += 1;
        }
        assert!(checked > 80, "{checked}");
    }

    #[test]
    fn numpad_equal_is_its_hardware_value() {
        assert_eq!(
            lookup("NumpadEqual"),
            Some(InjectedKey::Scan {
                byte: 0x59,
                extended: false
            })
        );
    }

    #[test]
    fn the_five_negative_vectors_are_absent() {
        // The message-level 0x45 pair, a web client's codes for F13 and F24, and
        // Microsoft's Lang5 0x76, which collides with F24.
        let numlock = lookup("NumLock").unwrap();
        assert_ne!(numlock, e(0x45), "E0 45 for NumLock");
        assert_eq!(numlock, s(0x45));
        let pause = lookup("Pause").unwrap();
        assert_ne!(pause, s(0x45), "plain 0x45 for Pause");
        for (name, bad) in [("F13", 0x5D), ("F24", 0x6F), ("Lang5", 0x76)] {
            assert_eq!(lookup(name), None, "{name}");
            assert!(
                TABLE.iter().all(|(_, k)| *k != s(bad)),
                "plain {bad:#x} for {name}"
            );
        }
    }
}
