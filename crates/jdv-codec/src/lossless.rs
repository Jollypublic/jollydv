//! Lossless tile encoder (zstd over raw BGRA, protocol §5 encoding 1) and the idle-refinement
//! scheduler.

use crate::tiles::PixelRect;
use std::collections::HashMap;
use std::io::{Error, ErrorKind};
use std::time::Duration;

/// A region is re-sent this long after its last change.
pub const REFINE_AFTER: Duration = Duration::from_millis(500);
/// Protocol §5: a tile's raw size (`w*h*4`) is at most 1 MiB.
pub const MAX_TILE_BYTES: usize = 1 << 20;
const ZSTD_LEVEL: i32 = 3;

fn invalid(msg: &'static str) -> Error {
    Error::new(ErrorKind::InvalidData, msg)
}

/// Raw size of a `w`×`h` BGRA tile, or an error if it is empty or over 1 MiB.
fn raw_len(w: u32, h: u32) -> Result<usize, Error> {
    let n = u64::from(w)
        .checked_mul(u64::from(h))
        .and_then(|n| n.checked_mul(4))
        .filter(|&n| n != 0 && n <= MAX_TILE_BYTES as u64);
    n.map(|n| n as usize)
        .ok_or_else(|| invalid("tile size is zero or over 1 MiB"))
}

/// Compress a `w`×`h` tile's raw BGRA pixels (`w*h*4` bytes, row-major, no padding).
pub fn encode(bgra: &[u8], w: u32, h: u32) -> Result<Vec<u8>, Error> {
    if raw_len(w, h)? != bgra.len() {
        return Err(invalid("pixel buffer is not w*h*4 bytes"));
    }
    zstd::bulk::compress(bgra, ZSTD_LEVEL)
}

/// Decompress a tile payload; refuses a size over 1 MiB (before allocating) and anything that
/// does not decompress to exactly `w*h*4` bytes.
pub fn decode(payload: &[u8], w: u32, h: u32) -> Result<Vec<u8>, Error> {
    let want = raw_len(w, h)?;
    // The capacity bounds the output, so a hostile payload can't expand past `want`.
    let out = zstd::bulk::decompress(payload, want)?;
    if out.len() != want {
        return Err(invalid("tile does not decompress to w*h*4 bytes"));
    }
    Ok(out)
}

/// Tracks the last change per tile. Time is a monotonic `Duration` from a single clock source,
/// supplied by the caller, so tests can use a fake clock.
#[derive(Debug, Default)]
pub struct RefineScheduler {
    last_change: HashMap<(u32, u32, u32, u32), Duration>,
}

impl RefineScheduler {
    pub fn new() -> Self {
        Self::default()
    }

    /// Record that these tiles changed at `now` (also used to re-queue a dropped tile).
    pub fn changed(&mut self, now: Duration, tiles: &[PixelRect]) {
        for t in tiles {
            self.last_change.insert((t.x, t.y, t.w, t.h), now);
        }
    }

    /// Tiles whose last change is at least 500 ms old. Each is returned once, then forgotten.
    pub fn due(&mut self, now: Duration) -> Vec<PixelRect> {
        let mut out = Vec::new();
        self.last_change.retain(|&(x, y, w, h), &mut at| {
            if now.saturating_sub(at) >= REFINE_AFTER {
                out.push(PixelRect { x, y, w, h });
                false
            } else {
                true
            }
        });
        out.sort_by_key(|r| (r.y, r.x));
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn r(x: u32) -> PixelRect {
        PixelRect {
            x,
            y: 0,
            w: 64,
            h: 64,
        }
    }

    #[test]
    fn round_trip() {
        let px: Vec<u8> = (0..64 * 64 * 4).map(|i| (i / 7) as u8).collect();
        let enc = encode(&px, 64, 64).unwrap();
        assert_eq!(decode(&enc, 64, 64).unwrap(), px);
    }

    #[test]
    fn flat_tile_compresses_small() {
        let px = vec![0xffu8; 64 * 64 * 4];
        assert!(encode(&px, 64, 64).unwrap().len() < 200);
    }

    #[test]
    fn decode_refuses_wrong_size() {
        let enc = encode(&vec![1u8; 64 * 64 * 4], 64, 64).unwrap();
        assert!(decode(&enc, 32, 32).is_err()); // bigger than the stated size
        assert!(decode(&enc, 64, 65).is_err()); // smaller than the stated size
        assert!(decode(b"garbage", 64, 64).is_err());
    }

    #[test]
    fn size_cap_is_checked_before_allocating() {
        // 512*512*4 is exactly 1 MiB: allowed. One more row is not.
        let px = vec![7u8; MAX_TILE_BYTES];
        let enc = encode(&px, 512, 512).unwrap();
        assert_eq!(decode(&enc, 512, 512).unwrap(), px);
        assert!(decode(&enc, 512, 513).is_err());
        assert!(decode(&enc, u32::MAX, u32::MAX).is_err());
        assert!(decode(&enc, 0, 64).is_err());
        assert!(decode(&enc, 64, 0).is_err());
        assert!(encode(&vec![0u8; MAX_TILE_BYTES + 4], 512, 513).is_err());
    }

    #[test]
    fn encode_refuses_mismatched_buffer() {
        assert!(encode(&[0u8; 100], 64, 64).is_err());
    }

    #[test]
    fn refines_500ms_after_last_change() {
        let mut s = RefineScheduler::new();
        let ms = Duration::from_millis;
        s.changed(ms(0), &[r(0), r(64)]);
        assert!(s.due(ms(499)).is_empty());
        s.changed(ms(300), &[r(0)]); // r(0) changed again
        assert_eq!(s.due(ms(500)), vec![r(64)]);
        assert!(s.due(ms(799)).is_empty());
        assert_eq!(s.due(ms(800)), vec![r(0)]);
        assert!(s.due(ms(5000)).is_empty()); // sent once
    }
}
