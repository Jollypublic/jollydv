//! Per-connection rate caps on control and skipped messages (spec/protocol.md §1.1): 200 control
//! messages a second, not counting `frame_ack` and `tile_ack` (the relay's cap on ignored acks
//! covers those), and 100 skipped (unknown-type within a known channel) messages a second. Going over
//! either is `bad_message` and a close.

use std::time::Instant;

use jdv_proto::message_type;
use jdv_proto::rate_window::RateWindow;

const MAX_CONTROL: u32 = 200;
const MAX_SKIPPED: u32 = 100;

/// The counters of one connection, from `auth_ok`, in fixed one-second windows on tokio's clock: the two windows
/// start together, and any message at or past their end starts the next two.
pub struct ControlRate {
    control: RateWindow<Instant>,
    skipped: RateWindow<Instant>,
}

impl ControlRate {
    pub fn new() -> Self {
        Self::starting_at(now())
    }

    fn starting_at(now: Instant) -> Self {
        Self {
            control: RateWindow::starting_at(MAX_CONTROL, now),
            skipped: RateWindow::starting_at(MAX_SKIPPED, now),
        }
    }

    /// Counts one received message; `false` once it is over a cap. A skipped message (`known`
    /// false) counts only as skipped; acks and messages off channel 0 count as neither.
    pub fn admits(&mut self, channel: u8, message_type: u16, known: bool) -> bool {
        let now = now();
        if self.control.has_ended(now) {
            *self = Self::starting_at(now);
        }
        let window = if !known {
            &mut self.skipped
        } else if channel == jdv_proto::channel::CONTROL
            && message_type != message_type::FRAME_ACK
            && message_type != message_type::TILE_ACK
        {
            &mut self.control
        } else {
            return true;
        };
        !window.is_over_cap(now)
    }
}

/// Tokio's clock, which a paused test moves.
fn now() -> Instant {
    tokio::time::Instant::now().into_std()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    const STATS: u16 = 0x0009;

    #[tokio::test(start_paused = true)]
    async fn allows_200_control_and_refuses_the_next() {
        let mut r = ControlRate::new();
        assert!((0..200).all(|_| r.admits(0, STATS, true)));
        assert!(!r.admits(0, STATS, true));
    }

    #[tokio::test(start_paused = true)]
    async fn allows_100_skipped_and_refuses_the_next() {
        let mut r = ControlRate::new();
        assert!((0..100).all(|_| r.admits(3, 0x03F0, false)));
        assert!(!r.admits(0, 0x00F0, false));
    }

    #[tokio::test(start_paused = true)]
    async fn a_new_window_starts_at_zero() {
        let mut r = ControlRate::new();
        assert!((0..200).all(|_| r.admits(0, STATS, true)));
        assert!((0..100).all(|_| r.admits(4, 0x04F0, false)));
        tokio::time::advance(Duration::from_millis(999)).await;
        assert!(!r.admits(0, STATS, true));
        tokio::time::advance(Duration::from_millis(1)).await;
        assert!((0..200).all(|_| r.admits(0, STATS, true)));
        assert!((0..100).all(|_| r.admits(4, 0x04F0, false)));
        assert!(!r.admits(0, STATS, true));
        assert!(!r.admits(4, 0x04F0, false));
    }

    #[tokio::test(start_paused = true)]
    async fn acks_are_never_counted() {
        let mut r = ControlRate::new();
        for _ in 0..1000 {
            assert!(r.admits(0, message_type::FRAME_ACK, true));
            assert!(r.admits(0, message_type::TILE_ACK, true));
        }
        assert!((0..200).all(|_| r.admits(0, STATS, true)));
        assert!(r.admits(0, message_type::FRAME_ACK, true));
        assert!(r.admits(0, message_type::TILE_ACK, true));
    }

    #[tokio::test(start_paused = true)]
    async fn input_messages_are_not_control() {
        let mut r = ControlRate::new();
        assert!((0..1000).all(|_| r.admits(3, 0x0301, true)));
        assert!((0..200).all(|_| r.admits(0, STATS, true)));
    }

    /// The skipped cap counts in the control cap's window: a control message restarts both, and the next restart
    /// is a second after it, not after the first skipped message.
    #[tokio::test(start_paused = true)]
    async fn the_two_caps_share_one_window() {
        let mut r = ControlRate::new();
        tokio::time::advance(Duration::from_millis(1000)).await;
        assert!(r.admits(0, STATS, true));
        tokio::time::advance(Duration::from_millis(500)).await;
        assert!((0..100).all(|_| r.admits(4, 0x04F0, false)));
        tokio::time::advance(Duration::from_millis(500)).await;
        assert!(r.admits(4, 0x04F0, false));
    }
}
