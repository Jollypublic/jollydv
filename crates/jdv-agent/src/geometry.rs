//! The agent's screen geometry: the conversions between captured damage rectangles, the codec's pixel rectangles and
//! the regions the protocol carries, each written once.

use jdv_capture::DamageRect;
use jdv_codec::tiles::PixelRect;
use jdv_proto::geometry::Region;

/// A damage rectangle as the codec's pixel rectangle.
pub fn pixel_rect_from_damage(r: &DamageRect) -> PixelRect {
    let u = u32::from;
    PixelRect {
        x: u(r.x),
        y: u(r.y),
        w: u(r.w),
        h: u(r.h),
    }
}

/// A pixel rectangle as a damage rectangle. The caller's rectangle lies inside a frame, whose sides are u16.
pub fn damage_from_pixel_rect(r: &PixelRect) -> DamageRect {
    DamageRect {
        x: r.x as u16,
        y: r.y as u16,
        w: r.w as u16,
        h: r.h as u16,
    }
}

/// A protocol region, as a video frame carries it, as the codec's pixel rectangle.
pub fn pixel_rect_from_region(r: &Region) -> PixelRect {
    let u = u32::from;
    PixelRect {
        x: u(r.x),
        y: u(r.y),
        w: u(r.w),
        h: u(r.h),
    }
}

/// A damage rectangle as the protocol region a video frame carries.
pub fn region_from_damage(r: &DamageRect) -> Region {
    Region {
        x: r.x,
        y: r.y,
        w: r.w,
        h: r.h,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Edges, tile edges and the extremes of each field.
    const SIDES: [u16; 7] = [0, 1, 63, 64, 65, u16::MAX - 1, u16::MAX];
    /// The same for the codec's u32 fields, past a u16 too.
    const WIDE: [u32; 7] = [0, 1, 64, 65_535, 65_536, 65_537, u32::MAX];

    /// Every rectangle whose four fields are each one of `values`.
    fn each<T: Copy>(values: &[T], mut f: impl FnMut(T, T, T, T)) {
        for &x in values {
            for &y in values {
                for &w in values {
                    for &h in values {
                        f(x, y, w, h);
                    }
                }
            }
        }
    }

    /// A copy of the tile router's `rects`, for one rectangle.
    fn old_rects(r: &DamageRect) -> PixelRect {
        PixelRect {
            x: r.x.into(),
            y: r.y.into(),
            w: r.w.into(),
            h: r.h.into(),
        }
    }

    /// A copy of the agent loop's `capture_rect`, on a tile's rectangle.
    fn old_capture_rect(r: PixelRect) -> DamageRect {
        DamageRect {
            x: r.x as u16,
            y: r.y as u16,
            w: r.w as u16,
            h: r.h as u16,
        }
    }

    /// A copy of the agent loop's `tile_rect`.
    fn old_tile_rect(r: &Region) -> PixelRect {
        let u = u32::from;
        PixelRect {
            x: u(r.x),
            y: u(r.y),
            w: u(r.w),
            h: u(r.h),
        }
    }

    /// A copy of the pipeline's damage to region, through main.rs's `region`.
    fn old_region(r: &DamageRect) -> Region {
        let region = |x, y, w, h| Region { x, y, w, h };
        region(r.x, r.y, r.w, r.h)
    }

    #[test]
    fn each_conversion_gives_what_the_code_it_replaces_gave() {
        each(&SIDES, |x, y, w, h| {
            let d = DamageRect { x, y, w, h };
            assert_eq!(pixel_rect_from_damage(&d), old_rects(&d));
            assert_eq!(region_from_damage(&d), old_region(&d));
            let r = Region { x, y, w, h };
            assert_eq!(pixel_rect_from_region(&r), old_tile_rect(&r));
        });
        each(&WIDE, |x, y, w, h| {
            let p = PixelRect { x, y, w, h };
            assert_eq!(damage_from_pixel_rect(&p), old_capture_rect(p));
        });
    }
}
