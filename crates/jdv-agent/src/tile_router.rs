//! Per-frame routing between lossless tiles and video, against a budget, and idle refinement.
//!
//! Pure logic: the caller supplies the frame, the damage and a monotonic clock (`Duration`), and
//! sends what comes back. With the `tiles-off` feature everything goes to video (the baseline).
use jdv_capture::DamageRect;
use jdv_codec::lossless::{self, RefineScheduler};
use jdv_codec::tiles::{PixelRect, TILE_EDGE_PX, classify_damage, tiles_for_damage};
use std::collections::VecDeque;
use std::time::Duration;

/// Lossless-direct budget, compiled in.
pub const MAX_DIRECT_TILES: usize = 16;
pub const MAX_DIRECT_BYTES: usize = 32 * 1024;
/// How many sent tiles are remembered so that `tile_dropped` can find their regions.
const SENT_LOG: usize = 4096;

/// A lossless tile ready to be wrapped in a `tile` body.
#[derive(Debug, PartialEq, Eq)]
pub struct TileOut {
    pub tile_seq: u64,
    pub rect: PixelRect,
    /// zstd over raw BGRA (encoding 1).
    pub payload: Vec<u8>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Route {
    /// Send the damaged area through the video encoder.
    Video,
    /// Send these tiles lossless and nothing through video.
    Tiles(Vec<TileOut>),
}

/// A BGRA frame, tightly packed.
#[derive(Clone, Copy)]
pub struct FrameRef<'a> {
    pub bgra: &'a [u8],
    pub width: u32,
    pub height: u32,
}

#[derive(Default)]
pub struct Router {
    next_seq: u64,
    sched: RefineScheduler,
    /// `(tile_seq, rect)` of recent tiles, oldest first.
    sent: VecDeque<(u64, PixelRect)>,
    /// Highest `tile_seq` already covered by a `tile_dropped`.
    dropped_upto: Option<u64>,
    /// Tiles due for refinement but not yet sent, oldest first; `refine` sends a few per call.
    backlog: VecDeque<PixelRect>,
}

impl Router {
    pub fn new() -> Self {
        Self::default()
    }

    /// `start`'s `tile_seq_base` (local-channel §1.2): the next tile_seq is above it, or stays
    /// where it is if that is higher already. The caller refuses a base of `u64::MAX`.
    pub fn number_from(&mut self, base: u64) {
        self.next_seq = self.next_seq.max(base.saturating_add(1));
    }

    /// Decide one frame's route. A video route still schedules the damaged tiles for refinement.
    pub fn route(&mut self, now: Duration, f: FrameRef<'_>, damage: &[DamageRect]) -> Route {
        let damage = rects(damage);
        if cfg!(feature = "tiles-off") {
            return Route::Video;
        }
        let tiles = tiles_for_damage(&damage, f.width, f.height);
        if tiles.is_empty() {
            return Route::Video;
        }
        let direct = tiles.len() <= MAX_DIRECT_TILES
            && classify_damage(f.bgra, f.width as usize * 4, f.width, f.height, &damage)
                .iter()
                .all(|(_, c)| !c.is_photographic());
        if direct {
            let mut payloads = Vec::with_capacity(tiles.len());
            let mut total = 0;
            for t in &tiles {
                match encode_tile(f, *t) {
                    Some(p) => {
                        total += p.len();
                        payloads.push(p);
                    }
                    None => break,
                }
            }
            if payloads.len() == tiles.len() && total <= MAX_DIRECT_BYTES {
                let out = tiles
                    .into_iter()
                    .zip(payloads)
                    .map(|(rect, payload)| self.emit(rect, payload))
                    .collect();
                return Route::Tiles(out);
            }
        }
        self.schedule(now, &tiles);
        Route::Video
    }

    /// Damage sent as video without routing (a keyframe, or tiles not yet safe to send): only
    /// schedules its tiles for refinement.
    pub fn note(&mut self, now: Duration, f: FrameRef<'_>, damage: &[DamageRect]) {
        if cfg!(feature = "tiles-off") {
            return;
        }
        let tiles = tiles_for_damage(&rects(damage), f.width, f.height);
        self.schedule(now, &tiles);
    }

    /// At most `limit` tiles idle for 500 ms (or re-queued after a drop), encoded from the
    /// current frame, stopping once their payloads total `max_bytes` or more (checked after each
    /// tile, so a call goes over by at most one tile and none is encoded in vain); the rest wait
    /// in the backlog, in order, for the next call. A tile touching a `busy` rectangle (a video
    /// frame still in flight, whose decode would clear it on the client) also waits there.
    pub fn refine(
        &mut self,
        now: Duration,
        f: FrameRef<'_>,
        limit: usize,
        max_bytes: usize,
        busy: &[PixelRect],
    ) -> Vec<TileOut> {
        if cfg!(feature = "tiles-off") {
            return Vec::new();
        }
        self.backlog.extend(self.sched.due(now));
        let mut out = Vec::new();
        let mut bytes = 0;
        let mut waiting = VecDeque::new();
        for _ in 0..limit {
            let t = loop {
                match self.backlog.pop_front() {
                    Some(t) if busy.iter().any(|b| overlaps(b, &t)) => waiting.push_back(t),
                    t => break t,
                }
            };
            let Some(t) = t else {
                break;
            };
            if let Some(p) = encode_tile(f, t) {
                bytes += p.len();
                out.push(self.emit(t, p));
                if bytes >= max_bytes {
                    break;
                }
            }
        }
        waiting.append(&mut self.backlog);
        self.backlog = waiting;
        out
    }

    /// (Re)starts these tiles' 500 ms; a tile waiting in the backlog leaves it, so it is sent
    /// once, after its newest change.
    fn schedule(&mut self, now: Duration, tiles: &[PixelRect]) {
        if !self.backlog.is_empty() {
            self.backlog.retain(|r| !tiles.contains(r));
        }
        self.sched.changed(now, tiles);
    }

    /// jdvd reports tiles up to `tile_seq` may have been dropped: re-refine all of their regions.
    pub fn on_tile_dropped(&mut self, now: Duration, tile_seq: u64) {
        let from = self.dropped_upto.map_or(0, |d| d.saturating_add(1));
        let rects: Vec<PixelRect> = self
            .sent
            .iter()
            .filter(|(s, _)| (from..=tile_seq).contains(s))
            .map(|(_, r)| *r)
            .collect();
        self.schedule(now, &rects);
        self.dropped_upto = Some(self.dropped_upto.map_or(tile_seq, |d| d.max(tile_seq)));
    }

    fn emit(&mut self, rect: PixelRect, payload: Vec<u8>) -> TileOut {
        let tile_seq = self.next_seq;
        self.next_seq += 1;
        if self.sent.len() == SENT_LOG {
            self.sent.pop_front();
        }
        self.sent.push_back((tile_seq, rect));
        TileOut {
            tile_seq,
            rect,
            payload,
        }
    }
}

fn overlaps(a: &PixelRect, b: &PixelRect) -> bool {
    a.x < b.x + b.w && b.x < a.x + a.w && a.y < b.y + b.h && b.y < a.y + a.h
}

fn rects(damage: &[DamageRect]) -> Vec<PixelRect> {
    let r = |r: &DamageRect| PixelRect {
        x: r.x.into(),
        y: r.y.into(),
        w: r.w.into(),
        h: r.h.into(),
    };
    damage.iter().map(r).collect()
}

/// Copy the tile's rows out of the frame and compress them; `None` if it falls outside the frame
/// (the size changed since it was scheduled) or does not encode.
fn encode_tile(f: FrameRef<'_>, t: PixelRect) -> Option<Vec<u8>> {
    if t.w == 0
        || t.h == 0
        || t.w > TILE_EDGE_PX
        || t.h > TILE_EDGE_PX
        || t.x + t.w > f.width
        || t.y + t.h > f.height
    {
        return None;
    }
    let stride = f.width as usize * 4;
    let row = t.w as usize * 4;
    let mut raw = Vec::with_capacity(row * t.h as usize);
    for y in t.y..t.y + t.h {
        let o = y as usize * stride + t.x as usize * 4;
        raw.extend_from_slice(f.bgra.get(o..o + row)?);
    }
    lossless::encode(&raw, t.w, t.h).ok()
}

#[cfg(all(test, not(feature = "tiles-off")))]
mod tests {
    use super::*;

    const W: u32 = 256;
    const H: u32 = 128;
    const ZERO: Duration = Duration::ZERO;
    const MAX: usize = usize::MAX;

    fn ms(n: u64) -> Duration {
        Duration::from_millis(n)
    }
    fn dmg(x: u16, y: u16, w: u16, h: u16) -> DamageRect {
        DamageRect { x, y, w, h }
    }
    fn flat() -> Vec<u8> {
        vec![200; (W * H * 4) as usize]
    }
    /// Noise in the tile at (tx, ty): photographic.
    fn noisy(mut v: Vec<u8>, tx: u32, ty: u32) -> Vec<u8> {
        for y in 0..64 {
            for x in 0..64 {
                let o = (((ty * 64 + y) * W + tx * 64 + x) * 4) as usize;
                let n = (x * 7 + y * 131 + x * y) as u8;
                v[o..o + 3].copy_from_slice(&[n, (y * 4 + x / 16) as u8, (x * 4) as u8]);
            }
        }
        v
    }
    fn fr(b: &[u8]) -> FrameRef<'_> {
        FrameRef {
            bgra: b,
            width: W,
            height: H,
        }
    }

    #[test]
    fn small_flat_damage_goes_lossless_direct() {
        let b = flat();
        let mut r = Router::new();
        let Route::Tiles(t) = r.route(ZERO, fr(&b), &[dmg(3, 3, 10, 10)]) else {
            panic!("expected tiles")
        };
        assert_eq!(t.len(), 1);
        assert_eq!(
            t[0].rect,
            PixelRect {
                x: 0,
                y: 0,
                w: 64,
                h: 64
            }
        );
        assert!(
            r.refine(ms(5000), fr(&b), 64, MAX, &[]).is_empty(),
            "nothing owed"
        );
    }

    #[test]
    fn one_photographic_tile_sends_everything_to_video() {
        let b = noisy(flat(), 1, 0);
        let mut r = Router::new();
        assert_eq!(r.route(ZERO, fr(&b), &[dmg(0, 0, 128, 10)]), Route::Video);
    }

    #[test]
    fn over_sixteen_tiles_goes_to_video() {
        let b = flat();
        let mut r = Router::new();
        // 4 x 2 = 8 tiles fit; 17 tiles in a row do not.
        assert!(matches!(
            r.route(ZERO, fr(&b), &[dmg(0, 0, 256, 128)]),
            Route::Tiles(_)
        ));
        let (w, h) = (64 * 17, 64);
        let big = vec![9u8; (w * h * 4) as usize];
        let f = FrameRef {
            bgra: &big,
            width: w,
            height: h,
        };
        assert_eq!(
            r.route(ZERO, f, &[dmg(0, 0, w as u16, h as u16)]),
            Route::Video
        );
    }

    #[test]
    fn over_byte_budget_goes_to_video() {
        // 16 flat tiles (16 colours) with random pixels: within the tile count but over 32 KiB.
        let (w, h) = (64 * 16, 64);
        let mut big = vec![0u8; (w * h * 4) as usize];
        let mut s = 1u32;
        for px in big.as_chunks_mut::<4>().0 {
            s = s.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            px[..3].fill(((s >> 24) & 0x0f) as u8 * 2); // 16 colours: flat, incompressible-ish
        }
        let f = FrameRef {
            bgra: &big,
            width: w,
            height: h,
        };
        let mut r = Router::new();
        assert_eq!(
            r.route(ZERO, f, &[dmg(0, 0, w as u16, h as u16)]),
            Route::Video
        );
    }

    #[test]
    fn video_frames_are_refined_500ms_after_the_last_change() {
        let b = noisy(flat(), 0, 0);
        let mut r = Router::new();
        r.route(ms(0), fr(&b), &[dmg(0, 0, 10, 10)]);
        r.route(ms(300), fr(&b), &[dmg(0, 0, 10, 10)]);
        assert!(r.refine(ms(799), fr(&b), 64, MAX, &[]).is_empty());
        let t = r.refine(ms(800), fr(&b), 64, MAX, &[]);
        assert_eq!(t.len(), 1);
        assert_eq!(
            lossless::decode(&t[0].payload, 64, 64).unwrap().len(),
            64 * 64 * 4
        );
        assert!(r.refine(ms(5000), fr(&b), 64, MAX, &[]).is_empty());
    }

    #[test]
    fn tile_seq_increases_across_direct_and_refined_tiles() {
        let b = flat();
        let mut r = Router::new();
        let mut seqs = Vec::new();
        for i in 0..3 {
            if let Route::Tiles(t) = r.route(ms(i), fr(&b), &[dmg(0, 0, 200, 10)]) {
                seqs.extend(t.iter().map(|t| t.tile_seq));
            }
        }
        r.on_tile_dropped(ms(10), 0);
        seqs.extend(
            r.refine(ms(600), fr(&b), 64, MAX, &[])
                .iter()
                .map(|t| t.tile_seq),
        );
        assert!(seqs.windows(2).all(|w| w[0] < w[1]), "{seqs:?}");
        assert_eq!(seqs[0], 0);
    }

    #[test]
    fn dropped_tiles_are_resent_once_after_the_idle_delay() {
        let b = flat();
        let mut r = Router::new();
        r.route(ms(0), fr(&b), &[dmg(0, 0, 10, 10)]); // seq 0 at (0,0)
        r.route(ms(0), fr(&b), &[dmg(64, 0, 10, 10)]); // seq 1 at (64,0)
        r.on_tile_dropped(ms(100), 1);
        assert!(r.refine(ms(599), fr(&b), 64, MAX, &[]).is_empty());
        let rects: Vec<_> = r
            .refine(ms(600), fr(&b), 64, MAX, &[])
            .iter()
            .map(|t| t.rect.x)
            .collect();
        assert_eq!(rects, vec![0, 64]);
        // A repeat report for the same range owes nothing new.
        r.on_tile_dropped(ms(700), 1);
        assert!(r.refine(ms(2000), fr(&b), 64, MAX, &[]).is_empty());
    }

    #[test]
    fn noted_damage_is_only_scheduled_for_refinement() {
        let b = flat();
        let mut r = Router::new();
        r.note(ms(0), fr(&b), &[dmg(70, 3, 10, 10)]);
        assert!(r.refine(ms(499), fr(&b), 64, MAX, &[]).is_empty());
        let t = r.refine(ms(500), fr(&b), 64, MAX, &[]);
        assert_eq!((t.len(), t[0].rect.x, t[0].tile_seq), (1, 64, 0));
    }

    #[test]
    fn refinement_skips_tiles_outside_a_resized_frame() {
        let b = noisy(flat(), 3, 1);
        let mut r = Router::new();
        r.route(ms(0), fr(&b), &[dmg(192, 64, 10, 10)]);
        let small = vec![0u8; 64 * 64 * 4];
        let f = FrameRef {
            bgra: &small,
            width: 64,
            height: 64,
        };
        assert!(r.refine(ms(500), f, 64, MAX, &[]).is_empty());
    }

    /// `refine` sends at most `limit` a call, and a backlogged tile that changes
    /// again leaves the backlog until its new 500 ms have passed.
    #[test]
    fn refinement_is_limited_per_call_and_rescheduling_leaves_the_backlog() {
        let b = flat();
        let mut r = Router::new();
        r.note(ms(0), fr(&b), &[dmg(0, 0, 192, 10)]); // tiles at x 0, 64, 128
        let x = |t: Vec<TileOut>| t.iter().map(|t| t.rect.x).collect::<Vec<_>>();
        assert_eq!(x(r.refine(ms(500), fr(&b), 1, MAX, &[])), [0]);
        r.note(ms(600), fr(&b), &[dmg(64, 0, 10, 10)]);
        assert_eq!(x(r.refine(ms(700), fr(&b), 64, MAX, &[])), [128]);
        assert!(r.refine(ms(1099), fr(&b), 64, MAX, &[]).is_empty());
        assert_eq!(x(r.refine(ms(1100), fr(&b), 64, MAX, &[])), [64]);
    }

    /// A 640x448 frame (10x7 tiles): seeded noise in all four bytes of each pixel, or flat.
    fn screen(noise: bool) -> Vec<u8> {
        let mut s = 7u32;
        let mut v = vec![200u8; 640 * 448 * 4];
        if noise {
            for b in &mut v {
                s = s.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                *b = (s >> 24) as u8;
            }
        }
        v
    }
    /// All 70 tiles of `screen(noise)` due at 500 ms, refined with this `max_bytes` until none
    /// are left: each call's tiles, and the order an uncapped call takes them in.
    fn refine_all(noise: bool, max_bytes: usize) -> (Vec<Vec<TileOut>>, Vec<PixelRect>) {
        let b = screen(noise);
        let f = FrameRef {
            bgra: &b,
            width: 640,
            height: 448,
        };
        let mut order = Router::new();
        order.note(ZERO, f, &[dmg(0, 0, 640, 448)]);
        let order: Vec<_> = order
            .refine(ms(500), f, MAX, MAX, &[])
            .iter()
            .map(|t| t.rect)
            .collect();
        assert_eq!(order.len(), 70);
        let mut r = Router::new();
        r.note(ZERO, f, &[dmg(0, 0, 640, 448)]);
        let mut calls = Vec::new();
        loop {
            let t = r.refine(ms(500), f, 64, max_bytes, &[]);
            if t.is_empty() {
                break;
            }
            let total: usize = t.iter().map(|t| t.payload.len()).sum();
            let last = t.last().unwrap().payload.len();
            if !r.backlog.is_empty() && t.len() < 64 {
                assert!(total >= max_bytes, "{total} under the cap with more due");
            }
            let over = total - last >= max_bytes && t.len() > 1;
            assert!(!over, "{total}: over the cap by more than one tile");
            calls.push(t);
        }
        (calls, order)
    }

    /// Under a 256 KiB cap, incompressible tiles go in calls of fewer than 64,
    /// each reaching the cap while more are due and over it by at most one tile; every tile is
    /// sent once, in backlog order.
    #[test]
    fn refinement_stops_at_the_byte_cap() {
        let (calls, order) = refine_all(true, 256 * 1024);
        assert!(calls.len() >= 2);
        assert!(calls.iter().all(|c| c.len() < 64), "{:?}", calls.len());
        let sent: Vec<_> = calls.iter().flatten().map(|t| t.rect).collect();
        assert_eq!(sent, order, "each tile once, in backlog order");
        let seqs: Vec<_> = calls.iter().flatten().map(|t| t.tile_seq).collect();
        assert_eq!(seqs, (0..70).collect::<Vec<_>>());
    }

    /// Flat tiles stay under the cap, so `limit` still governs; a cap of 0 sends
    /// one tile a call.
    #[test]
    fn a_flat_frame_goes_64_a_call_and_a_zero_cap_one() {
        let (calls, order) = refine_all(false, 256 * 1024);
        let lens: Vec<_> = calls.iter().map(Vec::len).collect();
        assert_eq!(lens, [64, 6]);
        let sent: Vec<_> = calls.iter().flatten().map(|t| t.rect).collect();
        assert_eq!(sent, order);
        let (calls, order) = refine_all(true, 0);
        assert!(calls.iter().all(|c| c.len() == 1));
        let sent: Vec<_> = calls.iter().flatten().map(|t| t.rect).collect();
        assert_eq!(sent, order);
    }
}

/// With `tiles-off` every frame is video and nothing is ever refined.
#[cfg(all(test, feature = "tiles-off"))]
mod tests_off {
    use super::*;

    #[test]
    fn video_only() {
        let b = vec![1u8; 256 * 128 * 4];
        let f = FrameRef {
            bgra: &b,
            width: 256,
            height: 128,
        };
        let mut r = Router::new();
        let d = [DamageRect {
            x: 0,
            y: 0,
            w: 5,
            h: 5,
        }];
        assert_eq!(r.route(Duration::ZERO, f, &d), Route::Video);
        assert!(
            r.refine(Duration::from_secs(9), f, 64, usize::MAX, &[])
                .is_empty()
        );
    }
}
