//! Screen and sound capture: X11 (MIT-SHM, XDamage) and PulseAudio on Linux, Desktop Duplication on Windows
// unsafe is allowed only in the capture, input and platform crates; every unsafe block needs a // SAFETY: comment.

#[cfg(target_os = "linux")]
pub mod audio_pulse;

pub mod dxgi;

#[cfg(target_os = "linux")]
pub mod x11;

/// A damaged rectangle in screen pixels.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DamageRect {
    pub x: u16,
    pub y: u16,
    pub w: u16,
    pub h: u16,
}

/// One captured frame: tightly packed BGRA (alpha forced to 255) and the damage since the last frame.
#[derive(Debug, Clone)]
pub struct CapturedFrame {
    pub width: u16,
    pub height: u16,
    pub bgra: Vec<u8>,
    /// Empty when nothing changed; the whole screen on the first frame.
    pub damage: Vec<DamageRect>,
}

pub use CapturedFrame as Frame;
pub use DamageRect as Rect;

#[cfg(test)]
mod tests {
    use super::{CapturedFrame, DamageRect};

    #[test]
    fn frame_builds_through_the_crate_root() {
        let full = DamageRect {
            x: 0,
            y: 0,
            w: 2,
            h: 1,
        };
        let f = CapturedFrame {
            width: 2,
            height: 1,
            bgra: vec![0, 0, 0, 255, 0, 0, 0, 255],
            damage: vec![full],
        };
        assert_eq!(
            f.bgra.len(),
            4 * usize::from(f.width) * usize::from(f.height)
        );
        assert_eq!(f.damage, [full]);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn x11_re_exports_the_root_types() {
        let r: crate::x11::DamageRect = DamageRect {
            x: 1,
            y: 2,
            w: 3,
            h: 4,
        };
        let f: crate::x11::CapturedFrame = CapturedFrame {
            width: 0,
            height: 0,
            bgra: Vec::new(),
            damage: vec![r],
        };
        assert_eq!(f.damage[0], r);
    }
}

#[cfg(all(test, target_os = "linux"))]
mod pulse_smoke {
    /// libpulse links (a Proplist needs no server).
    #[test]
    fn libpulse_proplist_constructs() {
        libpulse_binding::proplist::Proplist::new().expect("proplist");
    }
}
