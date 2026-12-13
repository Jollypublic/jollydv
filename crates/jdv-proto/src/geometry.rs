//! Rectangles on the screen and the tests between them: whether two regions intersect, and whether one fits within
//! another, each with its bounds written once.

/// A rectangle in a monitor's pixels, as the wire carries it (a damaged region of a `video_frame`): its left and top
/// edges and its size.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Region {
    pub x: u16,
    pub y: u16,
    pub w: u16,
    pub h: u16,
}

impl Region {
    /// Whether the two regions share a pixel. Edges that only touch share none, and an empty region meets nothing.
    pub fn intersects(&self, other: &Region) -> bool {
        let (a, b) = (self.wide(), other.wide());
        a.0 < b.0 + b.2 && b.0 < a.0 + a.2 && a.1 < b.1 + b.3 && b.1 < a.1 + a.3
    }

    /// Whether the region lies within a `width` × `height` monitor: its right and bottom edges at most at the
    /// monitor's.
    pub fn fits_within(&self, width: u32, height: u32) -> bool {
        let (x, y, w, h) = self.wide();
        x + w <= width && y + h <= height
    }

    /// The four numbers as u32, so that an edge never overflows.
    fn wide(&self) -> (u32, u32, u32, u32) {
        let u = u32::from;
        (u(self.x), u(self.y), u(self.w), u(self.h))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    /// The pixel rectangle the agent's tile router compares, as jdv-codec has it.
    struct Rect {
        x: u32,
        y: u32,
        w: u32,
        h: u32,
    }

    /// A copy of the tile router's `overlaps`.
    fn overlaps(a: &Rect, b: &Rect) -> bool {
        a.x < b.x + b.w && b.x < a.x + a.w && a.y < b.y + b.h && b.y < a.y + a.h
    }

    /// The monitor of a `layout_report`, with the two fields the checks read.
    struct Monitor {
        w: u32,
        h: u32,
    }

    /// A copy of the video relay's `inside`.
    fn inside(r: &Region, m: &Monitor) -> bool {
        let u = u32::from;
        u(r.x) + u(r.w) <= m.w && u(r.y) + u(r.h) <= m.h
    }

    /// A copy of the tile relay's inline bounds test, which refuses a tile when it holds.
    fn out_of_bounds(t: &Region, m: &Monitor) -> bool {
        let u = u32::from;
        u(t.x) + u(t.w) > m.w || u(t.y) + u(t.h) > m.h
    }

    fn rect(r: &Region) -> Rect {
        let u = u32::from;
        Rect {
            x: u(r.x),
            y: u(r.y),
            w: u(r.w),
            h: u(r.h),
        }
    }

    /// Small numbers, so that edges meet and touch often, and the extremes.
    fn number() -> impl Strategy<Value = u16> {
        prop_oneof![0..20u16, Just(u16::MAX - 1), Just(u16::MAX)]
    }

    fn region() -> impl Strategy<Value = Region> {
        (number(), number(), number(), number()).prop_map(|(x, y, w, h)| Region { x, y, w, h })
    }

    proptest! {
        #[test]
        fn intersects_is_the_tile_routers_overlaps(a in region(), b in region()) {
            prop_assert_eq!(a.intersects(&b), overlaps(&rect(&a), &rect(&b)));
        }

        #[test]
        fn fits_within_is_inside_and_not_out_of_bounds(r in region(), w in 0..40u32, h in 0..40u32) {
            let m = Monitor { w, h };
            prop_assert_eq!(r.fits_within(w, h), inside(&r, &m));
            prop_assert_eq!(r.fits_within(w, h), !out_of_bounds(&r, &m));
        }
    }

    #[test]
    fn edges_that_touch_do_not_intersect_and_a_region_fits_to_its_edge() {
        let r = |x, y, w, h| Region { x, y, w, h };
        assert!(r(0, 0, 10, 10).intersects(&r(9, 9, 10, 10)));
        assert!(!r(0, 0, 10, 10).intersects(&r(10, 0, 10, 10)));
        assert!(!r(0, 0, 0, 10).intersects(&r(0, 0, 10, 10)));
        assert!(r(10, 10, 54, 54).fits_within(64, 64));
        assert!(!r(10, 10, 55, 54).fits_within(64, 64));
        assert!(r(u16::MAX, 0, u16::MAX, 1).fits_within(131_070, 1));
        assert!(!r(u16::MAX, 0, u16::MAX, 1).fits_within(131_069, 1));
    }
}
