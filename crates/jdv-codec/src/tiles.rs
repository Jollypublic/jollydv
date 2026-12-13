//! 64×64 tile grid over damage rectangles and the flat/text vs photographic classifier
//! of each tile. Thresholds are compiled-in defaults.

/// Tile edge length in pixels.
pub const TILE_EDGE_PX: u32 = 64;
pub use TILE_EDGE_PX as TILE;
/// A tile with at most this many distinct colours is flat or text.
pub const FLAT_MAX_COLOURS: usize = 16;
/// A tile with more distinct colours than this is photographic.
pub const TEXT_MAX_COLOURS: usize = 256;
/// Neighbour channel difference above this makes a pixel an edge pixel.
pub const EDGE_DIFF: u8 = 32;
/// Edge pixels must exceed this percentage of the tile's pixels to count as text.
pub const EDGE_PERCENT: usize = 20;

/// A pixel rectangle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PixelRect {
    pub x: u32,
    pub y: u32,
    pub w: u32,
    pub h: u32,
}
pub use PixelRect as Rect;

impl PixelRect {
    /// Whether the two rectangles share at least one pixel; touching edges do not.
    pub fn intersects(&self, other: &PixelRect) -> bool {
        self.x < other.x + other.w
            && other.x < self.x + self.w
            && self.y < other.y + other.h
            && other.y < self.y + self.h
    }
}

/// Tile class.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TileClass {
    Flat,
    Text,
    Photographic,
}

impl TileClass {
    pub fn is_photographic(self) -> bool {
        self == TileClass::Photographic
    }
}

/// The distinct tiles (clipped to the frame) touched by the damage rectangles,
/// in row-major order. Each tile rect is at most 64×64.
pub fn tiles_for_damage(damage: &[PixelRect], width: u32, height: u32) -> Vec<PixelRect> {
    let cols = width.div_ceil(TILE_EDGE_PX) as usize;
    let rows = height.div_ceil(TILE_EDGE_PX) as usize;
    let mut hit = vec![false; cols * rows];
    for r in damage {
        if r.w == 0 || r.h == 0 || r.x >= width || r.y >= height {
            continue;
        }
        let x1 = r.x.saturating_add(r.w).min(width);
        let y1 = r.y.saturating_add(r.h).min(height);
        for ty in (r.y / TILE_EDGE_PX)..y1.div_ceil(TILE_EDGE_PX) {
            for tx in (r.x / TILE_EDGE_PX)..x1.div_ceil(TILE_EDGE_PX) {
                hit[ty as usize * cols + tx as usize] = true;
            }
        }
    }
    let mut out = Vec::new();
    for (i, h) in hit.iter().enumerate() {
        if *h {
            let (tx, ty) = ((i % cols) as u32, (i / cols) as u32);
            out.push(PixelRect {
                x: tx * TILE_EDGE_PX,
                y: ty * TILE_EDGE_PX,
                w: TILE_EDGE_PX.min(width - tx * TILE_EDGE_PX),
                h: TILE_EDGE_PX.min(height - ty * TILE_EDGE_PX),
            });
        }
    }
    out
}

/// Classify one tile of a BGRA frame (`stride` in bytes). The tile must lie inside `frame`.
pub fn classify(frame: &[u8], stride: usize, t: PixelRect) -> TileClass {
    let (w, h) = (t.w as usize, t.h as usize);
    let px = |x: usize, y: usize| -> [u8; 4] {
        let o = (t.y as usize + y) * stride + (t.x as usize + x) * 4;
        [frame[o], frame[o + 1], frame[o + 2], frame[o + 3]]
    };

    // Distinct colours (alpha ignored) in a small open-addressing set, bailing past the text limit.
    const SLOTS: usize = 1024;
    const EMPTY: u32 = u32::MAX;
    let mut set = [EMPTY; SLOTS];
    let mut distinct = 0usize;
    for y in 0..h {
        for x in 0..w {
            let p = px(x, y);
            let c = u32::from_le_bytes([p[0], p[1], p[2], 0]);
            let mut i = (c.wrapping_mul(0x9E37_79B1) >> 22) as usize;
            loop {
                if set[i] == c {
                    break;
                }
                if set[i] == EMPTY {
                    set[i] = c;
                    distinct += 1;
                    break;
                }
                i = (i + 1) % SLOTS;
            }
            if distinct > TEXT_MAX_COLOURS {
                return TileClass::Photographic;
            }
        }
    }
    if distinct <= FLAT_MAX_COLOURS {
        return TileClass::Flat;
    }

    let mut edges = 0usize;
    for y in 0..h {
        for x in 0..w {
            let p = px(x, y);
            let differs = |q: [u8; 4]| (0..3).any(|k| p[k].abs_diff(q[k]) > EDGE_DIFF);
            if (x + 1 < w && differs(px(x + 1, y))) || (y + 1 < h && differs(px(x, y + 1))) {
                edges += 1;
            }
        }
    }
    if edges * 100 > EDGE_PERCENT * w * h {
        TileClass::Text
    } else {
        TileClass::Photographic
    }
}

/// Tile and classify the damage of a BGRA frame.
pub fn classify_damage(
    frame: &[u8],
    stride: usize,
    width: u32,
    height: u32,
    damage: &[PixelRect],
) -> Vec<(PixelRect, TileClass)> {
    tiles_for_damage(damage, width, height)
        .into_iter()
        .map(|t| (t, classify(frame, stride, t)))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    const FULL: PixelRect = PixelRect {
        x: 0,
        y: 0,
        w: 64,
        h: 64,
    };

    fn build(f: impl Fn(usize, usize) -> [u8; 3]) -> Vec<u8> {
        let mut v = Vec::with_capacity(64 * 64 * 4);
        for y in 0..64 {
            for x in 0..64 {
                let c = f(x, y);
                v.extend_from_slice(&[c[0], c[1], c[2], 255]);
            }
        }
        v
    }

    /// The agent's tile router's overlap test before `PixelRect::intersects` took its place, copied as it was.
    fn overlaps(a: &PixelRect, b: &PixelRect) -> bool {
        a.x < b.x + b.w && b.x < a.x + a.w && a.y < b.y + b.h && b.y < a.y + a.h
    }

    /// Small coordinates, so that touching and overlapping edges come up often.
    fn any_rect() -> impl Strategy<Value = PixelRect> {
        (0u32..96, 0u32..96, 0u32..48, 0u32..48).prop_map(|(x, y, w, h)| PixelRect { x, y, w, h })
    }

    proptest! {
        #[test]
        fn intersects_answers_as_the_old_overlap_test(a in any_rect(), b in any_rect()) {
            prop_assert_eq!(a.intersects(&b), overlaps(&a, &b));
        }
    }

    #[test]
    fn touching_edges_do_not_intersect() {
        let a = PixelRect {
            x: 0,
            y: 0,
            w: 64,
            h: 64,
        };
        assert!(!a.intersects(&PixelRect { x: 64, ..a }));
        assert!(!a.intersects(&PixelRect { y: 64, ..a }));
        assert!(a.intersects(&PixelRect {
            x: 63,
            y: 63,
            w: 1,
            h: 1
        }));
        assert!(!a.intersects(&PixelRect { w: 0, ..a }));
    }

    #[test]
    fn grid_covers_and_clips_damage() {
        let d = [PixelRect {
            x: 60,
            y: 60,
            w: 10,
            h: 10,
        }];
        let t = tiles_for_damage(&d, 100, 100);
        assert_eq!(t.len(), 4);
        assert_eq!(
            t[3],
            PixelRect {
                x: 64,
                y: 64,
                w: 36,
                h: 36
            }
        );
        // overlapping rects do not duplicate tiles; out-of-frame ignored
        let d = [
            PixelRect {
                x: 0,
                y: 0,
                w: 10,
                h: 10,
            },
            PixelRect {
                x: 5,
                y: 5,
                w: 10,
                h: 10,
            },
            PixelRect {
                x: 500,
                y: 0,
                w: 5,
                h: 5,
            },
        ];
        assert_eq!(tiles_for_damage(&d, 100, 100).len(), 1);
    }

    #[test]
    fn one_colour_is_flat() {
        let f = build(|_, _| [10, 20, 30]);
        assert_eq!(classify(&f, 256, FULL), TileClass::Flat);
    }

    #[test]
    fn sixteen_colours_flat_seventeen_not() {
        // Gentle steps (no edges): 16 colours flat; 17 smooth colours are photographic.
        let f16 = build(|x, _| [(x / 4) as u8, 0, 0]);
        assert_eq!(classify(&f16, 256, FULL), TileClass::Flat);
        let f17 = build(|x, _| [(x * 17 / 64) as u8, 0, 0]);
        assert_eq!(classify(&f17, 256, FULL), TileClass::Photographic);
    }

    #[test]
    fn checkerboard_with_many_colours_is_text() {
        // 32 colours, high contrast on every neighbour: edge density ~100%.
        let f = build(|x, y| {
            let hi = (x + y).is_multiple_of(2);
            [if hi { 255 } else { 0 }, (x / 2) as u8, 0]
        });
        assert_eq!(classify(&f, 256, FULL), TileClass::Text);
    }

    #[test]
    fn smooth_gradient_is_photographic() {
        let f = build(|x, y| [(x * 4) as u8, (y * 4) as u8, 0]);
        assert_eq!(classify(&f, 256, FULL), TileClass::Photographic);
    }

    #[test]
    fn more_than_256_colours_is_photographic_even_with_edges() {
        let f = build(|x, y| {
            let n = (y * 64 + x) as u32;
            [
                (n & 0xff) as u8 ^ if (x + y).is_multiple_of(2) { 255 } else { 0 },
                ((n >> 8) as u8).wrapping_mul(40),
                7,
            ]
        });
        assert_eq!(classify(&f, 256, FULL), TileClass::Photographic);
    }

    #[test]
    fn edge_threshold_is_twenty_percent() {
        // Vertical stripes of width k: edge pixels are the last of each stripe (diff 255 to the next).
        // Width 4 -> 25% edges (> 20%) is text; width 6 -> ~17% is photographic. Use >16 colours
        // via a faint blue ramp (diff < 32) so the flat rule does not apply.
        let stripes = |k: usize| {
            build(move |x, y| {
                [
                    if (x / k).is_multiple_of(2) { 0 } else { 255 },
                    0,
                    (y / 4) as u8,
                ]
            })
        };
        assert_eq!(classify(&stripes(4), 256, FULL), TileClass::Text);
        assert_eq!(classify(&stripes(6), 256, FULL), TileClass::Photographic);
    }

    /// A noisy 1080p frame (a worst-ish case) and one damage rectangle covering it.
    fn noisy_1080p() -> (Vec<u8>, [PixelRect; 1]) {
        let (w, h) = (1920usize, 1080usize);
        let mut frame = vec![0u8; w * h * 4];
        for (i, b) in frame.iter_mut().enumerate() {
            *b = (i.wrapping_mul(2654435761) >> 13) as u8;
        }
        let damage = [PixelRect {
            x: 0,
            y: 0,
            w: w as u32,
            h: h as u32,
        }];
        (frame, damage)
    }

    #[test]
    fn full_damage_1080p_classifies_every_tile() {
        let (frame, damage) = noisy_1080p();
        assert_eq!(
            classify_damage(&frame, 1920 * 4, 1920, 1080, &damage).len(),
            30 * 17
        );
    }

    /// A wall-clock bound, which a shared CI runner can break at any time: run it by hand, on a quiet machine, with
    /// `cargo test -p jdv-codec --release -- --ignored bench_`.
    #[test]
    #[ignore = "bench: a wall-clock bound; run it by hand with --ignored"]
    fn bench_1080p_full_damage_under_10ms() {
        let (w, h) = (1920usize, 1080usize);
        let (frame, damage) = noisy_1080p();
        // The fastest of five runs: other load only ever adds time, so the minimum shows whether classification
        // fits the bound.
        let mut ms = f64::INFINITY;
        let mut r = Vec::new();
        for _ in 0..5 {
            let start = std::time::Instant::now();
            r = classify_damage(&frame, w * 4, w as u32, h as u32, &damage);
            ms = ms.min(start.elapsed().as_secs_f64() * 1000.0);
        }
        println!(
            "classify 1080p full-frame damage: {ms:.2} ms best of 5 ({} tiles)",
            r.len()
        );
        assert_eq!(r.len(), 30 * 17);
        assert!(ms <= 10.0, "took {ms:.2} ms");
    }
}
