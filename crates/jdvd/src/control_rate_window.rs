//! Per-connection rate caps on control and skipped messages (spec/protocol.md §1.1): 200 control
//! messages a second, not counting `frame_ack` and `tile_ack` (the relay's cap on ignored acks
//! covers those), and 100 skipped (unknown-type within a known channel) messages a second. Going over
//! either is `bad_message` and a close.

use std::time::Duration;

use tokio::time::Instant;

const WINDOW: Duration = Duration::from_secs(1);
const MAX_CONTROL: u32 = 200;
const MAX_SKIPPED: u32 = 100;
const TYPE_FRAME_ACK: u16 = 0x0102;
const TYPE_TILE_ACK: u16 = 0x0201;

/// The counters of one connection, from `auth_ok`, in fixed one-second windows on tokio's clock.
pub struct ControlRate {
    start: Instant,
    control: u32,
    skipped: u32,
}

impl ControlRate {
    pub fn new() -> Self {
        Self {
            start: Instant::now(),
            control: 0,
            skipped: 0,
        }
    }

    /// Counts one received message; `false` once it is over a cap. A skipped message (`known`
    /// false) counts only as skipped; acks and messages off channel 0 count as neither.
    pub fn count(&mut self, channel: u8, message_type: u16, known: bool) -> bool {
        let now = Instant::now();
        if now.duration_since(self.start) >= WINDOW {
            (self.start, self.control, self.skipped) = (now, 0, 0);
        }
        let (n, max) = if !known {
            (&mut self.skipped, MAX_SKIPPED)
        } else if channel == 0 && message_type != TYPE_FRAME_ACK && message_type != TYPE_TILE_ACK {
            (&mut self.control, MAX_CONTROL)
        } else {
            return true;
        };
        *n = n.saturating_add(1);
        *n <= max
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const STATS: u16 = 0x0009;

    #[tokio::test(start_paused = true)]
    async fn allows_200_control_and_refuses_the_next() {
        let mut r = ControlRate::new();
        assert!((0..200).all(|_| r.count(0, STATS, true)));
        assert!(!r.count(0, STATS, true));
    }

    #[tokio::test(start_paused = true)]
    async fn allows_100_skipped_and_refuses_the_next() {
        let mut r = ControlRate::new();
        assert!((0..100).all(|_| r.count(3, 0x03F0, false)));
        assert!(!r.count(0, 0x00F0, false));
    }

    #[tokio::test(start_paused = true)]
    async fn a_new_window_starts_at_zero() {
        let mut r = ControlRate::new();
        assert!((0..200).all(|_| r.count(0, STATS, true)));
        assert!((0..100).all(|_| r.count(4, 0x04F0, false)));
        tokio::time::advance(Duration::from_millis(999)).await;
        assert!(!r.count(0, STATS, true));
        tokio::time::advance(Duration::from_millis(1)).await;
        assert!((0..200).all(|_| r.count(0, STATS, true)));
        assert!((0..100).all(|_| r.count(4, 0x04F0, false)));
        assert!(!r.count(0, STATS, true));
        assert!(!r.count(4, 0x04F0, false));
    }

    #[tokio::test(start_paused = true)]
    async fn acks_are_never_counted() {
        let mut r = ControlRate::new();
        for _ in 0..1000 {
            assert!(r.count(0, TYPE_FRAME_ACK, true));
            assert!(r.count(0, TYPE_TILE_ACK, true));
        }
        assert!((0..200).all(|_| r.count(0, STATS, true)));
        assert!(r.count(0, TYPE_FRAME_ACK, true));
        assert!(r.count(0, TYPE_TILE_ACK, true));
    }

    #[tokio::test(start_paused = true)]
    async fn input_messages_are_not_control() {
        let mut r = ControlRate::new();
        assert!((0..1000).all(|_| r.count(3, 0x0301, true)));
        assert!((0..200).all(|_| r.count(0, STATS, true)));
    }
}
