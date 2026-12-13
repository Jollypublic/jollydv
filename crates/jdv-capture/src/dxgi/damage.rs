//! Damage from a frame's metadata. No OS call:
//! the Win32 frame reader (`frame`) copies Desktop Duplication's frame info, move rectangles and dirty
//! rectangles into the plain types here, and `damage` turns them into the crate's `DamageRect`s.

use crate::DamageRect;

/// Protocol §5's region count: more rectangles than this become one full-frame rectangle.
pub const MAX_RECTS: usize = 256;

/// A Win32 `RECT`: right and bottom are exclusive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Win32Rect {
    pub left: i32,
    pub top: i32,
    pub right: i32,
    pub bottom: i32,
}
pub use Win32Rect as RectI32;

/// A `DXGI_OUTDUPL_MOVE_RECT`: the pixels at `source` (top-left) moved to `destination`, which
/// gives the size of both.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Move {
    pub source: (i32, i32),
    pub destination: Win32Rect,
}

/// The fields of `DXGI_OUTDUPL_FRAME_INFO` that damage reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Info {
    /// Zero when only the pointer changed: the image was not updated.
    pub last_present_time: i64,
}

/// True while `first` is set and the frame has no update (`last_present_time == 0`): a caller keeps
/// this as its next `first`, so the full rectangle comes with the first frame that has an update.
/// Such a frame's image must not be used (in a test it was black).
pub fn pending(first: bool, info: &Info) -> bool {
    first && info.last_present_time == 0
}

/// The damage of one frame on a `w` x `h` output. A frame with `last_present_time == 0` has none,
/// `first` or not, and its image must not be used (see `pending`). `first` is the first frame after
/// the duplication was created: once it has an update it is fully damaged, whatever its rectangles
/// say. Otherwise each move damages its source and its destination; every
/// rectangle is clipped to the output and an empty one dropped; more than `MAX_RECTS` become one.
pub fn damage(
    info: &Info,
    moves: &[Move],
    dirty: &[Win32Rect],
    w: u16,
    h: u16,
    first: bool,
) -> Vec<DamageRect> {
    let full = || {
        clip(i64::MIN, i64::MIN, i64::MAX, i64::MAX, w, h)
            .into_iter()
            .collect()
    };
    if info.last_present_time == 0 {
        return Vec::new();
    }
    if first {
        return full();
    }
    let edges = |r: &Win32Rect| {
        (
            i64::from(r.left),
            i64::from(r.top),
            i64::from(r.right),
            i64::from(r.bottom),
        )
    };
    let mut out = Vec::new();
    for m in moves {
        let (l, t, r, b) = edges(&m.destination);
        let (sx, sy) = (i64::from(m.source.0), i64::from(m.source.1));
        out.extend(clip(sx, sy, sx + (r - l), sy + (b - t), w, h));
        out.extend(clip(l, t, r, b, w, h));
    }
    for d in dirty {
        let (l, t, r, b) = edges(d);
        out.extend(clip(l, t, r, b, w, h));
    }
    if out.len() > MAX_RECTS {
        return full();
    }
    out
}

/// The part of `[l, r) x [t, b)` inside a `w` x `h` output, or `None` when it is empty.
fn clip(l: i64, t: i64, r: i64, b: i64, w: u16, h: u16) -> Option<DamageRect> {
    let (x0, y0) = (l.max(0), t.max(0));
    let (x1, y1) = (r.min(i64::from(w)), b.min(i64::from(h)));
    if x1 <= x0 || y1 <= y0 {
        return None;
    }
    // Every value is within 0..=w or 0..=h here, so it fits a u16.
    let n = |v: i64| u16::try_from(v).unwrap_or(u16::MAX);
    Some(DamageRect {
        x: n(x0),
        y: n(y0),
        w: n(x1 - x0),
        h: n(y1 - y0),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    const W: u16 = 1920;
    const H: u16 = 1080;
    const FULL: DamageRect = DamageRect {
        x: 0,
        y: 0,
        w: W,
        h: H,
    };
    const PRESENTED: Info = Info {
        last_present_time: 1,
    };

    fn r(left: i32, top: i32, right: i32, bottom: i32) -> Win32Rect {
        Win32Rect {
            left,
            top,
            right,
            bottom,
        }
    }

    fn rect(x: u16, y: u16, w: u16, h: u16) -> DamageRect {
        DamageRect { x, y, w, h }
    }

    #[test]
    fn the_first_frame_with_an_update_is_fully_damaged() {
        assert_eq!(damage(&PRESENTED, &[], &[], W, H, true), [FULL]);
        let small = [r(10, 10, 20, 20)];
        assert_eq!(damage(&PRESENTED, &[], &small, W, H, true), [FULL]);
    }

    #[test]
    fn a_first_frame_without_an_update_has_no_damage() {
        let dirty = [r(10, 10, 20, 20)];
        assert!(damage(&Info::default(), &[], &dirty, W, H, true).is_empty());
        assert!(damage(&Info::default(), &[], &[], W, H, true).is_empty());
    }

    #[test]
    fn pending_holds_until_a_frame_with_an_update() {
        assert!(pending(true, &Info::default()));
        assert!(!pending(true, &PRESENTED));
        assert!(!pending(false, &Info::default()));
        assert!(!pending(false, &PRESENTED));
    }

    #[test]
    fn a_pointer_only_update_has_no_damage() {
        let dirty = [r(10, 10, 20, 20)];
        assert!(damage(&Info::default(), &[], &dirty, W, H, false).is_empty());
        assert!(damage(&Info::default(), &[], &[], W, H, false).is_empty());
    }

    #[test]
    fn a_move_damages_its_source_and_its_destination() {
        let m = Move {
            source: (100, 50),
            destination: r(300, 200, 340, 230),
        };
        let got = damage(&PRESENTED, &[m], &[], W, H, false);
        assert_eq!(got, [rect(100, 50, 40, 30), rect(300, 200, 40, 30)]);
    }

    #[test]
    fn a_rectangle_past_the_edge_is_clipped() {
        let dirty = [r(1900, 1070, 2000, 1200), r(-5, -7, 10, 10)];
        let got = damage(&PRESENTED, &[], &dirty, W, H, false);
        assert_eq!(got, [rect(1900, 1070, 20, 10), rect(0, 0, 10, 10)]);
    }

    #[test]
    fn a_rectangle_outside_the_output_is_dropped() {
        let dirty = [
            r(1920, 0, 2000, 10),
            r(0, 1080, 10, 1100),
            r(-20, -20, 0, 0),
            r(50, 50, 50, 60),
            r(60, 60, 40, 80),
        ];
        assert!(damage(&PRESENTED, &[], &dirty, W, H, false).is_empty());
    }

    #[test]
    fn rectangle_257_gives_one_full_rectangle() {
        let row = |n: i32| r(0, n, 10, n + 1);
        let at_limit: Vec<Win32Rect> = (0..256).map(row).collect();
        assert_eq!(damage(&PRESENTED, &[], &at_limit, W, H, false).len(), 256);
        let over: Vec<Win32Rect> = (0..257).map(row).collect();
        assert_eq!(damage(&PRESENTED, &[], &over, W, H, false), [FULL]);
    }

    fn any_rect() -> impl Strategy<Value = Win32Rect> {
        (any::<i32>(), any::<i32>(), any::<i32>(), any::<i32>())
            .prop_map(|(a, b, c, d)| r(a, b, c, d))
    }

    proptest! {
        #[test]
        fn every_output_rectangle_lies_inside_the_output(
            w in any::<u16>(),
            h in any::<u16>(),
            first in any::<bool>(),
            presented in any::<bool>(),
            dirty in proptest::collection::vec(any_rect(), 0..300),
            moves in proptest::collection::vec(
                (any::<i32>(), any::<i32>(), any_rect())
                    .prop_map(|(x, y, destination)| Move { source: (x, y), destination }),
                0..20,
            ),
        ) {
            let info = Info { last_present_time: i64::from(presented) };
            for d in damage(&info, &moves, &dirty, w, h, first) {
                prop_assert!(d.w > 0 && d.h > 0, "{d:?}");
                prop_assert!(u32::from(d.x) + u32::from(d.w) <= u32::from(w), "{d:?} in {w}");
                prop_assert!(u32::from(d.y) + u32::from(d.h) <= u32::from(h), "{d:?} in {h}");
            }
        }
    }
}
