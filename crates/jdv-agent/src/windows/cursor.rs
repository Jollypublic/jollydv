//! The agent's cursor source on Windows (gate PA-10). The capture
//! thread's `Feed` runs `shape::update` over each frame's pointer info and leaves the newest
//! state in a single slot; the loop's `WinCursor` takes it and sends a `cursor` body (protocol
//! §4) only when what the client should show changed. A `cursor` body is a shape and carries no
//! position: the client draws it at its own pointer, so a position change sends nothing. A
//! pointer that is not visible, or one already drawn into the image, is sent as one transparent
//! pixel, so that the client draws no second pointer. No OS call: tested on every target.

use std::sync::{Arc, Mutex, PoisonError};

use jdv_capture::dxgi::pointer::Cursor;
use jdv_capture::dxgi::shape::{Info, Place, Pointer, update};
use jdv_proto::control::{Bstr, Control, Cursor as Body};

use crate::linux::cursor::{CursorSource, MAX_SIDE};

/// The newest pointer state, overwritten by each change: a slow reader misses the ones between.
type Slot = Arc<Mutex<Option<Pointer>>>;

/// The capture thread's end: the pointer as this duplication's frames have reported it.
pub struct Feed {
    slot: Slot,
    state: Pointer,
}

impl Feed {
    /// A frame's pointer info; a change of state goes in the slot.
    pub fn frame(&mut self, info: &Info) {
        if let Some(Err(e)) = &info.shape {
            eprintln!("jdv-agent: a pointer shape was refused, the last one kept: {e:?}");
        }
        let new = matches!(&info.shape, Some(Ok(c)) if self.state.shape.as_ref() != Some(c));
        let before = self.state.place();
        update(&mut self.state, info);
        if new || self.state.place() != before {
            self.put();
        }
    }

    /// A new duplication knows nothing of the pointer yet.
    pub fn restart(&mut self) {
        self.state = Pointer::default();
        self.put();
    }

    fn put(&self) {
        let state = Some(self.state.clone());
        *self.slot.lock().unwrap_or_else(PoisonError::into_inner) = state;
    }
}

/// What the client was last told to show.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Shown {
    Hidden,
    Shape(Cursor),
}

/// The loop's end: the `CursorSource` of the Windows agent.
pub struct WinCursor {
    slot: Slot,
    /// The newest state taken from the slot.
    now: Pointer,
    sent: Option<Shown>,
}

/// The two ends of one slot.
pub fn channel() -> (Feed, WinCursor) {
    let slot = Slot::default();
    let feed = Feed {
        slot: Arc::clone(&slot),
        state: Pointer::default(),
    };
    let reader = WinCursor {
        slot,
        now: Pointer::default(),
        sent: None,
    };
    (feed, reader)
}

impl CursorSource for WinCursor {
    fn poll(&mut self) -> Result<Option<Vec<u8>>, String> {
        let taken = self
            .slot
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        match taken {
            Some(state) => self.now = state,
            // Nothing new since a body was sent or judged: no copy of the shape every tick.
            None if self.sent.is_some() => return Ok(None),
            None => {}
        }
        let want = match self.now.place() {
            // A visible pointer whose shape has not arrived yet waits for it.
            Place::At(..) => self.now.shape.clone().map(Shown::Shape),
            // One drawn into the image has no cursor of its own either.
            Place::Hidden | Place::Drawn => Some(Shown::Hidden),
            Place::Unknown => None,
        };
        if want.is_none() || want == self.sent {
            return Ok(None);
        }
        self.sent = want;
        Ok(self.sent.as_ref().map(body))
    }

    fn reset(&mut self) {
        self.sent = None;
    }
}

/// The `cursor` body for `shown`. A shape over 64 on a side is cropped to its top-left 64x64,
/// its hot spot clamped inside, as the X watcher does.
fn body(shown: &Shown) -> Vec<u8> {
    let clear = Cursor {
        width: 1,
        height: 1,
        hot: (0, 0),
        rgba: vec![0; 4],
    };
    let c = match shown {
        Shown::Hidden => &clear,
        Shown::Shape(c) => c,
    };
    // The capturer's `shape` never gives an empty one; the clamp keeps the protocol's 1..64 regardless.
    let side = |v: u32| (v as usize).clamp(1, MAX_SIDE);
    let (w, h) = (side(c.width), side(c.height));
    let row = c.width as usize * 4;
    let mut rgba = vec![0; w * h * 4];
    for (out, src) in rgba.chunks_mut(w * 4).zip(c.rgba.chunks(row.max(1))) {
        let n = out.len().min(src.len());
        out[..n].copy_from_slice(&src[..n]);
    }
    Body {
        w: w as u64,
        h: h as u64,
        hot_x: (c.hot.0 as usize).min(w - 1) as u64,
        hot_y: (c.hot.1 as usize).min(h - 1) as u64,
        rgba: Bstr(rgba),
    }
    .encode()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn shape(fill: u8) -> Cursor {
        Cursor {
            width: 2,
            height: 1,
            hot: (1, 0),
            rgba: vec![fill; 8],
        }
    }

    /// A frame with a pointer update: the corner, the visibility and the new shape, if any.
    fn frame(top_left: (i32, i32), visible: bool, shape: Option<Cursor>) -> Info {
        Info {
            last_mouse_update_time: 1,
            top_left,
            visible,
            shape: shape.map(Ok),
        }
    }

    fn sent(c: &mut WinCursor) -> Option<Body> {
        c.poll().unwrap().map(|b| Body::decode(&b).unwrap())
    }

    #[test]
    fn a_new_shape_is_sent_once() {
        let (mut feed, mut c) = channel();
        assert_eq!(sent(&mut c), None, "nothing before the first frame");
        feed.frame(&frame((10, 10), true, Some(shape(9))));
        let b = sent(&mut c).expect("the shape");
        assert_eq!((b.w, b.h, b.hot_x, b.hot_y), (2, 1, 1, 0));
        assert_eq!(b.rgba.0, [9; 8]);
        assert_eq!(sent(&mut c), None, "sent once");
        // The same shape announced again is not news; another one is.
        feed.frame(&frame((10, 10), true, Some(shape(9))));
        assert_eq!(sent(&mut c), None);
        feed.frame(&frame((10, 10), true, Some(shape(4))));
        assert_eq!(sent(&mut c).unwrap().rgba.0, [4; 8]);
        // A new epoch gets the current shape again (`reset`), and a new duplication that
        // reports the same shape sends nothing more.
        c.reset();
        assert_eq!(sent(&mut c).unwrap().rgba.0, [4; 8]);
        feed.restart();
        feed.frame(&frame((0, 0), true, Some(shape(4))));
        assert_eq!(sent(&mut c), None);
    }

    #[test]
    fn a_position_change_keeps_the_shape() {
        let (mut feed, mut c) = channel();
        feed.frame(&frame((10, 10), true, Some(shape(9))));
        assert!(sent(&mut c).is_some());
        // The body has no position: the client draws the shape at its own pointer.
        for at in [(11, 10), (300, -4), (0, 0)] {
            feed.frame(&frame(at, true, None));
            assert_eq!(sent(&mut c), None, "{at:?}");
        }
        assert_eq!(c.now.shape, Some(shape(9)));
    }

    /// A pointer drawn into the image has no cursor of its own: the client is told "hidden",
    /// or its default arrow, or a shape sent before, is drawn over it (#1762).
    #[test]
    fn a_drawn_pointer_sends_no_cursor() {
        let hidden = |b: Option<Body>| b.map(|b| (b.w, b.h, b.rgba.0)) == Some((1, 1, vec![0; 4]));
        let (mut feed, mut c) = channel();
        // No separate pointer visible and no shape given: it is in the image.
        feed.frame(&frame((5, 5), false, None));
        assert_eq!(c.now.place(), Place::Unknown, "not taken yet");
        assert!(hidden(sent(&mut c)), "no second pointer");
        assert_eq!(c.now.place(), Place::Drawn);
        feed.frame(&frame((6, 5), false, None));
        assert_eq!(sent(&mut c), None, "once");
        c.reset();
        assert!(hidden(sent(&mut c)), "again for a new epoch");
        // A new duplication whose pointer is drawn: the last one's shape is not kept.
        feed.frame(&frame((6, 5), true, Some(shape(9))));
        assert!(sent(&mut c).is_some());
        feed.restart();
        assert_eq!(sent(&mut c), None, "nothing known yet");
        feed.frame(&frame((6, 5), false, None));
        assert!(hidden(sent(&mut c)));
    }

    #[test]
    fn a_frame_with_no_pointer_update_puts_nothing() {
        let (mut feed, c) = channel();
        feed.frame(&frame((5, 5), true, Some(shape(9))));
        c.slot.lock().unwrap().take();
        feed.frame(&Info::default());
        feed.frame(&frame((5, 5), true, Some(shape(9))));
        assert_eq!(*c.slot.lock().unwrap(), None, "no change, no copy");
    }

    #[test]
    fn an_invisible_pointer_is_hidden() {
        let (mut feed, mut c) = channel();
        feed.frame(&frame((5, 5), true, Some(shape(9))));
        assert!(sent(&mut c).is_some());
        feed.frame(&frame((5, 5), false, None));
        let hidden = sent(&mut c).expect("hidden");
        assert_eq!((hidden.w, hidden.h, hidden.rgba.0), (1, 1, vec![0; 4]));
        feed.frame(&frame((7, 5), false, None));
        assert_eq!(sent(&mut c), None, "hidden once");
        // Visible again: the shape comes back.
        feed.frame(&frame((7, 5), true, None));
        assert_eq!(sent(&mut c).unwrap().rgba.0, [9; 8]);
    }

    #[test]
    fn a_slow_reader_gets_the_newest_update_only() {
        let (mut feed, mut c) = channel();
        let writer = std::thread::spawn(move || {
            for fill in 1..=50 {
                feed.frame(&frame((fill.into(), 0), true, Some(shape(fill))));
            }
            feed
        });
        let _feed = writer.join().unwrap();
        assert_eq!(sent(&mut c).unwrap().rgba.0, [50; 8], "the newest");
        assert_eq!(sent(&mut c), None, "and nothing of the ones before");
    }

    #[test]
    fn a_shape_over_64_is_cropped_with_the_hot_spot_inside() {
        let mut big = Cursor {
            width: 70,
            height: 66,
            hot: (69, 3),
            rgba: vec![255; 70 * 66 * 4],
        };
        big.rgba[70 * 4] = 7; // x 0, y 1
        let b = Body::decode(&body(&Shown::Shape(big))).unwrap();
        assert_eq!((b.w, b.h, b.hot_x, b.hot_y), (64, 64, 63, 3));
        assert_eq!(b.rgba.0.len(), 64 * 64 * 4);
        assert_eq!(b.rgba.0[64 * 4], 7, "rows keep their order");
    }
}
