//! Validation and relay of the client's input events (spec/protocol.md §1.1 caps, §5 bodies):
//! `monitor_id` exists, coordinates clamped to the monitor (never refused: §5 allows negatives
//! at the edges), `code` in `KEY_CODES`, at most 2000 events a second per connection. No I/O and
//! no clock; the caller passes `now`. The input hook of the attach relay calls
//! [`InputGate::check`] with the message type and body, and forwards an
//! [`InputVerdict::Forward`] body to the agent.

use std::time::{Duration, Instant};

use jdv_proto::input::{Key, PointerButton, PointerMove, Touch, Wheel, evdev_for};
use jdv_proto::local::Monitor;
use jdv_proto::message_type;
use jdv_proto::rate_window::RateWindow;

// The old paths, kept for agent_relay.rs.
pub use jdv_proto::message_type::{KEY, TOUCH};

/// Input events a second, per connection (protocol §1.1).
pub const MAX_PER_SECOND: u32 = 2000;
const WINDOW: Duration = Duration::from_secs(1);

#[derive(Debug, PartialEq, Eq)]
pub enum InputVerdict {
    /// Send this body (coordinates clamped) to the agent.
    Forward(Vec<u8>),
    /// Valid but not for us (unknown monitor or code): drop it, keep the connection.
    Drop,
    /// Malformed body or over the rate cap: `error bad_message`, then close.
    BadMessage,
}

// The old name, kept for agent_relay.rs.
pub use InputVerdict as Verdict;

pub struct InputGate {
    /// `(id, w, h)` of each monitor in the latest layout.
    monitors: Vec<(u16, u32, u32)>,
    rate: RateWindow<Instant>,
}

impl InputGate {
    pub fn new(monitors: &[Monitor]) -> InputGate {
        let mut g = InputGate {
            monitors: Vec::new(),
            rate: RateWindow::with_length(MAX_PER_SECOND, WINDOW),
        };
        g.set_layout(monitors);
        g
    }

    /// A new `layout_report` arrived.
    pub fn set_layout(&mut self, monitors: &[Monitor]) {
        self.monitors = monitors.iter().map(|m| (m.id, m.w, m.h)).collect();
    }

    /// Clamp a point to the monitor's `0..w`, `0..h`; `None` if the monitor doesn't exist.
    fn clamp(&self, id: u16, x: i32, y: i32) -> Option<(i32, i32)> {
        let &(_, w, h) = self.monitors.iter().find(|m| m.0 == id)?;
        let hi = |n: u32| i32::try_from(n.saturating_sub(1)).unwrap_or(i32::MAX);
        Some((x.clamp(0, hi(w)), y.clamp(0, hi(h))))
    }

    /// Check one input message (`ty` 0x0300–0x0304) and its body.
    pub fn check(&mut self, now: Instant, ty: u16, body: &[u8]) -> InputVerdict {
        if self.rate.is_over_cap(now) {
            return InputVerdict::BadMessage;
        }
        let out = match ty {
            message_type::KEY => Key::decode(body).map(|k| {
                (evdev_for(k.code).is_some() && self.has(k.monitor_id)).then(|| body.to_vec())
            }),
            message_type::POINTER_MOVE => PointerMove::decode(body).map(|m| {
                let (x, y) = self.clamp(m.monitor_id, m.x, m.y)?;
                PointerMove { x, y, ..m }.encode().ok()
            }),
            message_type::POINTER_BUTTON => PointerButton::decode(body).map(|p| {
                let (x, y) = self.clamp(p.monitor_id, p.x, p.y)?;
                PointerButton { x, y, ..p }.encode().ok()
            }),
            message_type::WHEEL => {
                Wheel::decode(body).map(|w| self.has(w.monitor_id).then(|| body.to_vec()))
            }
            message_type::TOUCH => Touch::decode(body).map(|t| {
                let (x, y) = self.clamp(t.monitor_id, t.x, t.y)?;
                Touch { x, y, ..t }.encode().ok()
            }),
            _ => return InputVerdict::BadMessage,
        };
        match out {
            Err(_) => InputVerdict::BadMessage,
            Ok(None) => InputVerdict::Drop,
            Ok(Some(b)) => InputVerdict::Forward(b),
        }
    }

    fn has(&self, id: u16) -> bool {
        self.monitors.iter().any(|m| m.0 == id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use jdv_proto::input::{MOD_SHIFT, TouchPhase, WheelMode};
    use jdv_proto::message_type::{KEY, POINTER_BUTTON, POINTER_MOVE, TOUCH, WHEEL};

    fn gate() -> InputGate {
        InputGate::new(&[Monitor {
            id: 0,
            w: 1280,
            h: 720,
            scale: 1.0,
            x: 0,
            y: 0,
        }])
    }

    fn key(monitor_id: u16, code: &str) -> Vec<u8> {
        Key {
            monitor_id,
            pressed: true,
            mods: MOD_SHIFT,
            code,
        }
        .encode()
        .unwrap()
    }

    #[test]
    fn key_code_and_monitor() {
        let (mut g, t) = (gate(), Instant::now());
        let ok = key(0, "KeyA");
        assert_eq!(g.check(t, KEY, &ok), InputVerdict::Forward(ok));
        assert_eq!(g.check(t, KEY, &key(0, "NoSuchKey")), InputVerdict::Drop);
        assert_eq!(g.check(t, KEY, &key(1, "KeyA")), InputVerdict::Drop);
    }

    #[test]
    fn pointer_is_clamped_never_refused() {
        let (mut g, t) = (gate(), Instant::now());
        let mv = |x, y| {
            PointerMove {
                monitor_id: 0,
                x,
                y,
            }
            .encode()
            .unwrap()
        };
        assert_eq!(
            g.check(t, POINTER_MOVE, &mv(-2, 5000)),
            InputVerdict::Forward(mv(0, 719))
        );
        assert_eq!(
            g.check(t, POINTER_MOVE, &mv(1280, 3)),
            InputVerdict::Forward(mv(1279, 3))
        );
        assert_eq!(
            g.check(t, POINTER_MOVE, &mv(i32::MIN, i32::MAX)),
            InputVerdict::Forward(mv(0, 719))
        );
        let b = |monitor_id, x| {
            PointerButton {
                monitor_id,
                button: 2,
                pressed: true,
                x,
                y: -1,
            }
            .encode()
            .unwrap()
        };
        let clamped = PointerButton {
            monitor_id: 0,
            button: 2,
            pressed: true,
            x: 100,
            y: 0,
        };
        let want = InputVerdict::Forward(clamped.encode().unwrap());
        assert_eq!(g.check(t, POINTER_BUTTON, &b(0, 100)), want);
        assert_eq!(g.check(t, POINTER_BUTTON, &b(4, 100)), InputVerdict::Drop);
        let moved = |monitor_id| {
            PointerMove {
                monitor_id,
                x: 1,
                y: 1,
            }
            .encode()
            .unwrap()
        };
        assert_eq!(g.check(t, POINTER_MOVE, &moved(7)), InputVerdict::Drop);
    }

    #[test]
    fn wheel_and_touch() {
        let (mut g, t) = (gate(), Instant::now());
        let w = |m| {
            Wheel {
                monitor_id: m,
                dx: 0,
                dy: -120,
                mode: WheelMode::Line,
            }
            .encode()
            .unwrap()
        };
        assert_eq!(g.check(t, WHEEL, &w(0)), InputVerdict::Forward(w(0)));
        assert_eq!(g.check(t, WHEEL, &w(3)), InputVerdict::Drop);
        let tc = |m, x| {
            Touch {
                monitor_id: m,
                id: 5,
                phase: TouchPhase::Move,
                x,
                y: 20,
            }
            .encode()
            .unwrap()
        };
        assert_eq!(
            g.check(t, TOUCH, &tc(0, 10)),
            InputVerdict::Forward(tc(0, 10))
        );
        assert_eq!(
            g.check(t, TOUCH, &tc(0, -9)),
            InputVerdict::Forward(tc(0, 0))
        );
        assert_eq!(g.check(t, TOUCH, &tc(2, 10)), InputVerdict::Drop);
    }

    #[test]
    fn malformed_and_unknown_type() {
        let (mut g, t) = (gate(), Instant::now());
        assert_eq!(g.check(t, KEY, &[0, 0]), InputVerdict::BadMessage);
        assert_eq!(g.check(t, TOUCH, &[0; 40]), InputVerdict::BadMessage);
        assert_eq!(g.check(t, 0x0305, &[]), InputVerdict::BadMessage);
    }

    #[test]
    fn rate_cap_with_fake_clock() {
        let (mut g, t0) = (gate(), Instant::now());
        let k = key(0, "KeyA");
        for _ in 0..MAX_PER_SECOND {
            assert!(matches!(g.check(t0, KEY, &k), InputVerdict::Forward(_)));
        }
        let late = t0 + Duration::from_millis(999);
        assert_eq!(g.check(late, KEY, &k), InputVerdict::BadMessage);
        // The next second starts a new window.
        let next = t0 + Duration::from_secs(1);
        assert!(matches!(g.check(next, KEY, &k), InputVerdict::Forward(_)));
    }

    #[test]
    fn layout_change_applies() {
        let (mut g, t) = (gate(), Instant::now());
        g.set_layout(&[Monitor {
            id: 0,
            w: 64,
            h: 64,
            scale: 1.0,
            x: 0,
            y: 0,
        }]);
        let mv = |x| {
            PointerMove {
                monitor_id: 0,
                x,
                y: 0,
            }
            .encode()
            .unwrap()
        };
        assert_eq!(
            g.check(t, POINTER_MOVE, &mv(500)),
            InputVerdict::Forward(mv(63))
        );
    }
}
