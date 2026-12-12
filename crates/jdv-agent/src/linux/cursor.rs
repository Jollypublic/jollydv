//! Cursor watcher: XFixes `CursorNotify` on the agent's own X
//! connection becomes a `cursor` body (protocol §4) only when the cursor image changed.

use jdv_proto::control::{Bstr, Control, Cursor};
#[cfg(unix)]
use x11rb::connection::Connection;
#[cfg(unix)]
use x11rb::protocol::Event;
#[cfg(unix)]
use x11rb::protocol::xfixes::{ConnectionExt as _, CursorNotifyMask};
#[cfg(unix)]
use x11rb::rust_connection::RustConnection;

/// Largest cursor side the protocol allows.
pub const MAX_SIDE: usize = 64;

/// Where `cursor` bodies come from: the X watcher in the agent, a script in tests.
pub trait CursorSource {
    /// An encoded `cursor` body if the cursor changed since the last call.
    fn poll(&mut self) -> Result<Option<Vec<u8>>, String>;
    /// Forget what was sent, so the next `poll` returns the current cursor (a new epoch).
    fn reset(&mut self);
}

/// XFixes gives premultiplied ARGB pixels; the protocol wants straight-alpha RGBA bytes.
/// Zero alpha gives zero colour. Rounds to nearest.
fn straight_rgba(argb: u32) -> [u8; 4] {
    let [b, g, r, a] = argb.to_le_bytes();
    let un = |c: u8| match a {
        0 => 0,
        255 => c,
        _ => ((u32::from(c) * 255 + u32::from(a) / 2) / u32::from(a)).min(255) as u8,
    };
    [un(r), un(g), un(b), a]
}

/// A `cursor` body from an XFixes image of `w`×`h` pixels with hotspot `(hx, hy)`. An image over
/// 64 on a side is cropped to its top-left 64×64 and the hotspot clamped inside it. `None` for an
/// empty image or fewer pixels than `w*h`.
fn convert(w: u16, h: u16, hx: u16, hy: u16, pixels: &[u32]) -> Option<Vec<u8>> {
    let (w, h) = (usize::from(w), usize::from(h));
    if w == 0 || h == 0 || pixels.len() < w * h {
        return None;
    }
    let (cw, ch) = (w.min(MAX_SIDE), h.min(MAX_SIDE));
    let mut rgba = Vec::with_capacity(cw * ch * 4);
    for row in pixels.chunks(w).take(ch) {
        for &p in &row[..cw] {
            rgba.extend(straight_rgba(p));
        }
    }
    Some(
        Cursor {
            w: cw as u64,
            h: ch as u64,
            hot_x: usize::from(hx).min(cw - 1) as u64,
            hot_y: usize::from(hy).min(ch - 1) as u64,
            rgba: Bstr(rgba),
        }
        .encode(),
    )
}

/// The agent's X connection selecting `CursorNotify` on the root window.
#[cfg(unix)]
pub struct XCursorWatcher {
    conn: RustConnection,
    /// `cursor_serial` of the image last sent.
    last: Option<u32>,
}

#[cfg(unix)]
impl XCursorWatcher {
    pub fn connect(display: Option<&str>) -> Result<Self, String> {
        let (conn, screen) = x11rb::connect(display).map_err(|e| e.to_string())?;
        let root = conn.setup().roots[screen].root;
        let q = conn.xfixes_query_version(6, 0);
        q.map_err(|e| e.to_string())?
            .reply()
            .map_err(|e| format!("XFixes: {e}"))?;
        let s = conn.xfixes_select_cursor_input(root, CursorNotifyMask::DISPLAY_CURSOR);
        s.map_err(|e| e.to_string())?
            .check()
            .map_err(|e| e.to_string())?;
        Ok(Self { conn, last: None })
    }
}

#[cfg(unix)]
impl CursorSource for XCursorWatcher {
    fn poll(&mut self) -> Result<Option<Vec<u8>>, String> {
        let mut notified = self.last.is_none(); // the first call reads the current cursor
        while let Some(ev) = self.conn.poll_for_event().map_err(|e| e.to_string())? {
            notified |= matches!(ev, Event::XfixesCursorNotify(_));
        }
        if !notified {
            return Ok(None);
        }
        let img = self.conn.xfixes_get_cursor_image();
        let img = img
            .map_err(|e| e.to_string())?
            .reply()
            .map_err(|e| e.to_string())?;
        if self.last == Some(img.cursor_serial) {
            return Ok(None);
        }
        self.last = Some(img.cursor_serial);
        Ok(convert(
            img.width,
            img.height,
            img.xhot,
            img.yhot,
            &img.cursor_image,
        ))
    }

    fn reset(&mut self) {
        self.last = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode(body: &[u8]) -> Cursor {
        Cursor::decode(body).unwrap()
    }

    #[test]
    fn premultiplied_becomes_straight_alpha() {
        assert_eq!(straight_rgba(0xFF10_2030), [0x10, 0x20, 0x30, 0xFF]);
        assert_eq!(straight_rgba(0x8040_0000), [0x80, 0, 0, 0x80]); // 64*255/128 = 127.5, rounded up
        assert_eq!(straight_rgba(0x0000_0000), [0, 0, 0, 0]);
        assert_eq!(
            straight_rgba(0x0012_3456),
            [0, 0, 0, 0],
            "zero alpha has no colour"
        );
        // A colour above its alpha (bad input) saturates instead of wrapping.
        assert_eq!(straight_rgba(0x0100_00FF), [0, 0, 255, 1]);
    }

    #[test]
    fn converts_pixels_and_hotspot() {
        let body = convert(2, 1, 1, 0, &[0xFF00_00FF, 0x8000_0080]).unwrap();
        let c = decode(&body);
        assert_eq!((c.w, c.h, c.hot_x, c.hot_y), (2, 1, 1, 0));
        assert_eq!(c.rgba.0, [0, 0, 255, 255, 0, 0, 255, 128]);
    }

    #[test]
    fn larger_than_64_is_cropped_with_the_hotspot_inside() {
        let (w, h) = (100u16, 70u16);
        let px: Vec<u32> = (0..u32::from(w) * u32::from(h))
            .map(|_| 0xFF00_0000)
            .collect();
        let c = decode(&convert(w, h, 90, 5, &px).unwrap());
        assert_eq!((c.w, c.h, c.hot_x, c.hot_y), (64, 64, 63, 5));
        assert_eq!(c.rgba.0.len(), 64 * 64 * 4);
        // Row order survives the crop: the second output row is the second input row.
        let mut px = px;
        px[usize::from(w)] = 0xFF00_00FF; // x 0, y 1
        let c = decode(&convert(w, h, 0, 0, &px).unwrap());
        assert_eq!(&c.rgba.0[64 * 4..64 * 4 + 4], [0, 0, 255, 255]);
    }

    #[test]
    fn empty_or_short_images_are_refused() {
        assert!(convert(0, 4, 0, 0, &[]).is_none());
        assert!(convert(2, 2, 0, 0, &[0; 3]).is_none());
    }

    #[test]
    fn exact_64_fits_the_local_limit() {
        let px = vec![0xFFFF_FFFFu32; 64 * 64];
        let body = convert(64, 64, 0, 0, &px).unwrap();
        assert!(body.len() <= 16384 + 256);
    }
}
