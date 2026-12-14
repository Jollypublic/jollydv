//! Pointer and wheel mapping. No OS call.
//!
//! A pointer move goes to `SendInput` as an absolute move over the whole virtual desktop
//! (`MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK`): 0 to 65,535 on each axis, the
//! top-left pixel at 0 and the bottom-right one at 65,535. Microsoft documents only those
//! two end points, so the rounding between them is gated on PA-45, which runs the probe's
//! formula on a real host. The probe's `to_absolute` maps each axis with [`absolute_axis`]
//! too, and the shared vectors in the tests pin the two equal.

use jdv_proto::input::WheelMode;

/// The virtual screen in physical pixels (`SM_XVIRTUALSCREEN` to `SM_CYVIRTUALSCREEN`):
/// its top-left corner, negative when a monitor is left of or above the primary one, and
/// its size.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VirtualScreen {
    pub left: i32,
    pub top: i32,
    pub width: i32,
    pub height: i32,
}

/// Maps a point in physical pixels to `SendInput`'s absolute coordinates over the virtual
/// desktop: clamped to the screen, offset by its origin and normalised to 0..=65,535.
///
/// Must stay equal to `jdv_platform_win::probe::to_absolute`, the formula PA-45 validates;
/// `the_probes_vectors_hold` copies that function's test.
// gate: PA-45
pub fn absolute(x: i32, y: i32, screen: VirtualScreen) -> (i32, i32) {
    (
        absolute_axis(x, screen.left, screen.width),
        absolute_axis(y, screen.top, screen.height),
    )
}

/// One axis of [`absolute`] and of the probe's `to_absolute`: `at` on the `len` pixels from
/// `start`, as 0 to 65,535; 0 when `len` is below 2. `(offset * 65535 + last / 2) / last`.
// gate: PA-45
pub fn absolute_axis(at: i32, start: i32, len: i32) -> i32 {
    let last = i64::from(len) - 1;
    if last < 1 {
        return 0;
    }
    let offset = (i64::from(at) - i64::from(start)).clamp(0, last);
    // At most 65,535, so the conversion can't fail.
    i32::try_from((offset * 65_535 + last / 2) / last).unwrap_or(65_535)
}

/// The wheel's sign and unit, per W3C `deltaMode`: (mode, horizontal factor, vertical
/// factor, divisor), turning the protocol's delta (the mode's units times 120) into
/// Windows wheel units (`WHEEL_DELTA` = 120 per click). The units are the Linux
/// injector's (`x11.rs`): one click is 50 pixels or one line, and a page is three clicks.
/// The signs: W3C's positive `deltaX` scrolls right, as a positive `MOUSEEVENTF_HWHEEL`
/// does; W3C's positive `deltaY` scrolls down, while a positive `MOUSEEVENTF_WHEEL` is a
/// rotation forward, which scrolls up, so the vertical axis is negated.
// gate: PA-45
const WHEEL: [(WheelMode, i64, i64, i64); 3] = [
    (WheelMode::Pixel, 1, -1, 50),
    (WheelMode::Line, 1, -1, 1),
    (WheelMode::Page, 3, -3, 1),
];

/// Converts a protocol wheel delta to Windows wheel units, (horizontal, vertical), through
/// [`WHEEL`]; a fraction of a unit is dropped (towards zero) and a result past `i32` is
/// saturated.
// gate: PA-45
pub fn wheel(dx: i32, dy: i32, mode: WheelMode) -> (i32, i32) {
    let (_, fx, fy, div) = WHEEL
        .iter()
        .copied()
        .find(|row| row.0 == mode)
        .unwrap_or((mode, 0, 0, 1));
    let units = |d: i32, f: i64| {
        let v = i64::from(d) * f / div;
        i32::try_from(v).unwrap_or(if v < 0 { i32::MIN } else { i32::MAX })
    };
    (units(dx, fx), units(dy, fy))
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn screen(left: i32, top: i32, width: i32, height: i32) -> VirtualScreen {
        VirtualScreen {
            left,
            top,
            width,
            height,
        }
    }

    /// Copied as numbers from jdv-platform-win's `to_absolute_maps_the_corners_and_the_centre`.
    #[test]
    fn the_probes_vectors_hold() {
        let full_hd = screen(0, 0, 1920, 1080);
        assert_eq!(absolute(0, 0, full_hd), (0, 0));
        assert_eq!(absolute(1919, 0, full_hd), (65_535, 0));
        assert_eq!(absolute(0, 1079, full_hd), (0, 65_535));
        assert_eq!(absolute(1919, 1079, full_hd), (65_535, 65_535));
        assert_eq!(absolute(960, 540, full_hd), (32_785, 32_798));
        assert_eq!(absolute(-1, 5000, full_hd), (0, 65_535));

        assert_eq!(
            absolute(512, 384, screen(0, 0, 1025, 769)),
            (32_768, 32_768)
        );
        assert_eq!(absolute(3, 3, screen(0, 0, 1, 0)), (0, 0));

        let both = screen(-1024, -768, 2049, 1537);
        assert_eq!(absolute(-1024, -768, both), (0, 0));
        assert_eq!(absolute(1024, 768, both), (65_535, 65_535));
        assert_eq!(absolute(0, 0, both), (32_768, 32_768));
        assert_eq!(absolute(-1024, 768, both), (0, 65_535));
    }

    #[test]
    fn the_wheel_table_has_each_mode_once() {
        for mode in [WheelMode::Pixel, WheelMode::Line, WheelMode::Page] {
            assert_eq!(WHEEL.iter().filter(|r| r.0 == mode).count(), 1);
        }
        // One line down (W3C +120) is one click towards the user (Windows -120).
        assert_eq!(wheel(120, 120, WheelMode::Line), (120, -120));
        assert_eq!(wheel(0, 50 * 120, WheelMode::Pixel), (0, -120));
        assert_eq!(wheel(-120, -120, WheelMode::Page), (-360, 360));
    }

    fn any_screen() -> impl Strategy<Value = VirtualScreen> {
        (
            -100_000..100_000i32,
            -100_000..100_000i32,
            0..50_000i32,
            0..50_000i32,
        )
            .prop_map(|(l, t, w, h)| screen(l, t, w, h))
    }

    proptest! {
        #[test]
        fn the_mapping_is_monotonic(s in any_screen(), a in any::<i32>(), b in any::<i32>()) {
            let (lo, hi) = (a.min(b), a.max(b));
            prop_assert!(absolute(lo, lo, s).0 <= absolute(hi, hi, s).0);
            prop_assert!(absolute(lo, lo, s).1 <= absolute(hi, hi, s).1);
        }

        #[test]
        fn a_point_outside_is_clamped(s in any_screen(), d in 1..1_000_000i32) {
            let right = s.left.saturating_add(s.width).saturating_sub(1);
            let bottom = s.top.saturating_add(s.height).saturating_sub(1);
            prop_assert_eq!(
                absolute(s.left.saturating_sub(d), s.top.saturating_sub(d), s),
                absolute(s.left, s.top, s)
            );
            prop_assert_eq!(absolute(s.left, s.top, s), (0, 0));
            prop_assert_eq!(
                absolute(right.saturating_add(d), bottom.saturating_add(d), s),
                absolute(right, bottom, s)
            );
            let edge = |len: i32| if len < 2 { 0 } else { 65_535 };
            prop_assert_eq!(absolute(right, bottom, s), (edge(s.width), edge(s.height)));
        }

        #[test]
        fn no_input_overflows(
            x in any::<i32>(), y in any::<i32>(),
            l in any::<i32>(), t in any::<i32>(), w in any::<i32>(), h in any::<i32>(),
            mode in 0..=2u8,
        ) {
            let (ax, ay) = absolute(x, y, screen(l, t, w, h));
            prop_assert!((0..=65_535).contains(&ax) && (0..=65_535).contains(&ay));
            let mode = WheelMode::from_u8(mode).unwrap();
            let (wx, wy) = wheel(x, y, mode);
            // The sign follows the table: horizontal kept, vertical negated (or zero).
            prop_assert!(i64::from(wx) * i64::from(x) >= 0);
            prop_assert!(i64::from(wy) * i64::from(y) <= 0);
        }
    }
}
