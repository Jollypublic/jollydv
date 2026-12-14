//! The resize and cursor relays (spec/local-channel.md §3).
//!
//! Both are rate-limited keep-latest windows: a message is passed on at once when its window is
//! open, otherwise it replaces the pending one, which goes when the window opens (`due` and
//! `on_deadline`, driven by agent_relay.rs's one timer). Times are passed in, so tests need no
//! clock.

use std::time::Duration;

use jdv_proto::control::{Control, Cursor, Resize};
use jdv_proto::local_channel::ReportedMonitor;
use tokio::time::Instant;

use crate::agent_relay::ChannelError;

/// The framebuffer maximum (§4: the Xorg-dummy `Virtual 3840 2160`) and the smallest size.
const FB_MAX: (u64, u64) = (3840, 2160);
const MIN: u64 = 64;
/// `resize` goes at most once a second, `cursor` at most 30 a second (rounded up, so 31 never
/// fit in one second).
const RESIZE_GAP: Duration = Duration::from_secs(1);
const CURSOR_GAP: Duration = Duration::from_nanos(1_000_000_000u64.div_ceil(30));

/// One keep-latest window over a body.
#[derive(Default)]
struct Window {
    sent: Option<Instant>,
    pending: Option<Vec<u8>>,
}

impl Window {
    /// The body to pass on now, if the window is open; otherwise it becomes the pending one.
    fn offer(&mut self, body: Vec<u8>, gap: Duration, now: Instant) -> Option<Vec<u8>> {
        if self.sent.is_none_or(|t| now >= t + gap) {
            self.sent = Some(now);
            self.pending = None;
            Some(body)
        } else {
            self.pending = Some(body);
            None
        }
    }

    fn due(&self, gap: Duration) -> Option<Instant> {
        self.pending.as_ref()?;
        self.sent.map(|t| t + gap)
    }

    fn take_due(&mut self, gap: Duration, now: Instant) -> Option<Vec<u8>> {
        if self.due(gap)? > now {
            return None;
        }
        self.sent = Some(now);
        self.pending.take()
    }
}

/// The client's `resize` on its way to the agent.
#[derive(Default)]
pub struct Resizer(Window);

impl Resizer {
    /// A new client: nothing pending. The window is kept, so reconnecting doesn't beat the rate.
    pub fn reset(&mut self) {
        self.0.pending = None;
    }

    /// The client's `resize` body: the clamped, even body to send the agent now, if any. A body
    /// that doesn't decode or names a monitor not in the layout is dropped.
    pub fn on_resize(
        &mut self,
        body: &[u8],
        monitors: &[ReportedMonitor],
        now: Instant,
    ) -> Option<Vec<u8>> {
        let r = Resize::decode(body).ok()?;
        let body = fix(r, monitors)?;
        self.0.offer(body, RESIZE_GAP, now)
    }

    pub fn due(&self) -> Option<Instant> {
        self.0.due(RESIZE_GAP)
    }

    /// The pending body once the window is open, if its monitor is still in the layout.
    pub fn on_deadline(&mut self, monitors: &[ReportedMonitor], now: Instant) -> Option<Vec<u8>> {
        let b = self.0.take_due(RESIZE_GAP, now)?;
        let r = Resize::decode(&b).ok()?;
        fix(r, monitors)
    }
}

/// Clamps to [64, framebuffer maximum] and rounds down to even; `None` for a monitor not in the layout.
fn fix(r: Resize, monitors: &[ReportedMonitor]) -> Option<Vec<u8>> {
    monitors
        .iter()
        .any(|m| u64::from(m.id) == r.monitor_id)
        .then_some(())?;
    let size = |v: u64, max: u64| v.clamp(MIN, max) & !1;
    Some(
        Resize {
            monitor_id: r.monitor_id,
            w: size(r.w, FB_MAX.0),
            h: size(r.h, FB_MAX.1),
        }
        .encode(),
    )
}

/// The agent's `cursor` on its way to the client.
#[derive(Default)]
pub struct CursorRelay(Window);

impl CursorRelay {
    /// A new client: nothing pending.
    pub fn reset(&mut self) {
        self.0.pending = None;
    }

    /// The agent's `cursor` body (already decoded once, so `w`, `h` and the length are checked
    /// again here with `hot_x` and `hot_y`): the body to send the client now, if any. A body that
    /// fails is an agent violation, open epoch or not; outside one (`open` false: before the
    /// first `start`, between `start` and `started`, after `pause`) a good one is dropped (§3).
    pub fn on_cursor(
        &mut self,
        body: &[u8],
        open: bool,
        now: Instant,
    ) -> Result<Option<Vec<u8>>, ChannelError> {
        let c = Cursor::decode(body).map_err(|_| ChannelError::Body)?;
        if c.hot_x >= c.w || c.hot_y >= c.h {
            return Err(ChannelError::Body);
        }
        Ok(open
            .then(|| self.0.offer(body.to_vec(), CURSOR_GAP, now))
            .flatten())
    }

    pub fn due(&self) -> Option<Instant> {
        self.0.due(CURSOR_GAP)
    }

    pub fn on_deadline(&mut self, now: Instant) -> Option<Vec<u8>> {
        self.0.take_due(CURSOR_GAP, now)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use jdv_proto::control::Bstr;

    fn mon(id: u16) -> ReportedMonitor {
        ReportedMonitor {
            id,
            w: 800,
            h: 600,
            x: 0,
            y: 0,
            scale: 1.0,
        }
    }

    fn rz(monitor: u64, w: u64, h: u64) -> Vec<u8> {
        Resize {
            monitor_id: monitor,
            w,
            h,
        }
        .encode()
    }

    fn got(b: Option<Vec<u8>>) -> (u64, u64) {
        let r = Resize::decode(&b.expect("a resize")).unwrap();
        (r.w, r.h)
    }

    #[test]
    fn clamps_and_rounds_down_to_even() {
        let (mut r, t) = (Resizer::default(), Instant::now());
        let ms = [mon(0)];
        assert_eq!(got(r.on_resize(&rz(0, 1, 1), &ms, t)), (64, 64));
        let t = t + Duration::from_secs(1);
        assert_eq!(got(r.on_resize(&rz(0, 9999, 9999), &ms, t)), (3840, 2160));
        let t = t + Duration::from_secs(1);
        assert_eq!(got(r.on_resize(&rz(0, 1001, 777), &ms, t)), (1000, 776));
        let t = t + Duration::from_secs(1);
        assert_eq!(got(r.on_resize(&rz(0, 65, 3839), &ms, t)), (64, 2160));
    }

    #[test]
    fn monitor_must_be_in_layout() {
        let (mut r, t) = (Resizer::default(), Instant::now());
        assert!(r.on_resize(&rz(1, 800, 600), &[mon(0)], t).is_none());
        assert!(r.due().is_none());
        assert!(r.on_resize(&[0xff], &[mon(0)], t).is_none());
    }

    #[test]
    fn at_most_one_a_second_keeping_the_latest() {
        let (mut r, t) = (Resizer::default(), Instant::now());
        let ms = [mon(0)];
        assert_eq!(got(r.on_resize(&rz(0, 800, 600), &ms, t)), (800, 600));
        let ms10 = Duration::from_millis(10);
        assert!(r.on_resize(&rz(0, 900, 700), &ms, t + ms10).is_none());
        assert!(r.on_resize(&rz(0, 1000, 800), &ms, t + ms10 * 2).is_none());
        assert_eq!(r.due(), Some(t + RESIZE_GAP));
        assert!(r.on_deadline(&ms, t + RESIZE_GAP - ms10).is_none());
        assert_eq!(got(r.on_deadline(&ms, t + RESIZE_GAP)), (1000, 800));
        assert!(r.due().is_none());
        // The next window starts when the pending one went.
        assert!(
            r.on_resize(&rz(0, 640, 480), &ms, t + RESIZE_GAP + ms10)
                .is_none()
        );
        assert_eq!(r.due(), Some(t + RESIZE_GAP * 2));
    }

    #[test]
    fn pending_resize_for_a_vanished_monitor_is_dropped() {
        let (mut r, t) = (Resizer::default(), Instant::now());
        assert!(r.on_resize(&rz(0, 800, 600), &[mon(0)], t).is_some());
        assert!(r.on_resize(&rz(0, 900, 700), &[mon(0)], t).is_none());
        assert!(r.on_deadline(&[mon(1)], t + RESIZE_GAP).is_none());
        assert!(r.due().is_none());
    }

    fn cur(w: u64, h: u64, hot_x: u64, hot_y: u64, len: u64) -> Vec<u8> {
        Cursor {
            w,
            h,
            hot_x,
            hot_y,
            rgba: Bstr(vec![0; len as usize]),
        }
        .encode()
    }

    #[test]
    fn cursor_checks() {
        let (mut c, t) = (CursorRelay::default(), Instant::now());
        let bad = [
            cur(65, 1, 0, 0, 65 * 4),
            cur(1, 65, 0, 0, 65 * 4),
            cur(0, 1, 0, 0, 0),
            cur(2, 2, 2, 0, 16),
            cur(2, 2, 0, 2, 16),
            cur(2, 2, 0, 0, 15),
            vec![0xff],
        ];
        for b in bad {
            for open in [true, false] {
                assert!(c.on_cursor(&b, open, t).is_err());
            }
        }
        let good = cur(64, 64, 63, 63, 64 * 64 * 4);
        // Outside an open epoch: checked, then dropped without touching the window.
        assert_eq!(c.on_cursor(&good, false, t).unwrap(), None);
        assert!(c.due().is_none());
        assert!(c.on_cursor(&good, true, t).unwrap().is_some());
    }

    #[test]
    fn cursor_thirty_a_second_keeping_the_latest() {
        let (mut c, t) = (CursorRelay::default(), Instant::now());
        let (a, b, d) = (cur(1, 1, 0, 0, 4), cur(2, 1, 0, 0, 8), cur(3, 1, 0, 0, 12));
        assert_eq!(c.on_cursor(&a, true, t).unwrap(), Some(a.clone()));
        let ms = Duration::from_millis(1);
        assert_eq!(c.on_cursor(&b, true, t + ms).unwrap(), None);
        assert_eq!(c.on_cursor(&d, true, t + ms * 2).unwrap(), None);
        assert_eq!(c.due(), Some(t + CURSOR_GAP));
        assert_eq!(c.on_deadline(t + ms * 20), None);
        assert_eq!(c.on_deadline(t + CURSOR_GAP), Some(d));
        assert!(c.due().is_none());
        // Always one pending, taken the moment its window opens: 30 within a second, never 31.
        let t = t + Duration::from_secs(10);
        let mut now = t;
        let mut n = usize::from(c.on_cursor(&a, true, now).unwrap().is_some());
        loop {
            assert_eq!(c.on_cursor(&a, true, now).unwrap(), None);
            now = c.due().unwrap();
            if now > t + Duration::from_secs(1) {
                break;
            }
            n += usize::from(c.on_deadline(now).is_some());
        }
        assert_eq!(n, 30);
    }
}
