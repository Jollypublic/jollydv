//! Send control: in-flight window, stall write-off, backpressure and keyframe
//! requests as a pure state machine. No I/O; the caller passes the time in
//! microseconds (CLOCK_MONOTONIC). Bitrate adaptation is not here.

use std::collections::VecDeque;

/// Most frames that may be unacknowledged at once.
pub const WINDOW: usize = 8;
/// An unacknowledged frame older than this is written off.
pub const STALL_US: u64 = 1_000_000;

#[derive(Debug, Default)]
pub struct SendControl {
    /// `frame_seq`, send time and payload bytes of the frames still in flight, oldest first. The
    /// window counts frames, apart from their numbers.
    in_flight: VecDeque<(u64, u64, u64)>,
    /// The next frame_seq: from 0, or above `start`'s `frame_seq_base` (`number_from`).
    next_seq: u64,
    paused: bool,
    keyframe_pending: bool,
}

impl SendControl {
    pub fn new() -> Self {
        Self::default()
    }

    /// A new epoch, on `start` only: write off the window (late acks free nothing, frame_seq keeps
    /// counting), clear backpressure and the keyframe request (a fresh encoder starts with one).
    pub fn restart(&mut self) {
        self.in_flight.clear();
        self.paused = false;
        self.keyframe_pending = false;
    }

    /// `start`'s `frame_seq_base` (local-channel §1.2): the next frame_seq is above it, or stays
    /// where it is if that is higher already. The caller refuses a base of `u64::MAX`.
    pub fn number_from(&mut self, base: u64) {
        self.next_seq = self.next_seq.max(base.saturating_add(1));
    }

    /// A size change inside an epoch: keeps the window and backpressure, asks for one keyframe.
    pub fn resize(&mut self) {
        self.keyframe_pending = true;
    }

    /// True when the loop may encode and send a frame.
    pub fn can_send(&self) -> bool {
        !self.paused && self.in_flight.len() < WINDOW
    }

    /// Record a frame of `bytes` payload sent at `now_us`; returns its frame_seq.
    pub fn on_sent(&mut self, now_us: u64, bytes: u64) -> u64 {
        let seq = self.next_seq;
        self.in_flight.push_back((seq, now_us, bytes));
        self.next_seq += 1;
        seq
    }

    /// A cumulative ack for `frame_seq`: frees the frames in flight numbered up to it, so never
    /// one not yet sent, nor one below the first in flight. Returns the send time and payload
    /// bytes of the newest frame it freed, for rate control; `None` if it freed nothing.
    pub fn on_ack(&mut self, frame_seq: u64) -> Option<(u64, u64)> {
        let mut newest = None;
        while let Some(&(seq, sent_us, bytes)) = self.in_flight.front()
            && seq <= frame_seq
        {
            self.in_flight.pop_front();
            newest = Some((sent_us, bytes));
        }
        newest
    }

    /// Write off the window if its oldest frame has stalled for `STALL_US`,
    /// and ask for one keyframe. Returns true if it did.
    pub fn writes_off_stall(&mut self, now_us: u64) -> bool {
        match self.in_flight.front() {
            Some(&(_, t, _)) if now_us.saturating_sub(t) >= STALL_US => {
                self.in_flight.clear();
                self.keyframe_pending = true;
                true
            }
            _ => false,
        }
    }

    /// jdvd `backpressure`: full pauses sending, drained resumes it with one keyframe.
    pub fn on_backpressure(&mut self, full: bool) {
        if full {
            self.paused = true;
        } else if self.paused {
            self.paused = false;
            self.keyframe_pending = true;
        }
    }

    /// jdvd `local_keyframe_request`.
    pub fn on_keyframe_request(&mut self) {
        self.keyframe_pending = true;
    }

    /// Is a keyframe owed? Unlike `is_keyframe_due`, leaves the flag.
    pub fn keyframe_pending(&self) -> bool {
        self.keyframe_pending
    }

    /// The loop calls this before encoding: true once per need, clearing the flag.
    pub fn is_keyframe_due(&mut self) -> bool {
        std::mem::take(&mut self.keyframe_pending)
    }

    pub fn in_flight(&self) -> usize {
        self.in_flight.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fill(c: &mut SendControl, n: usize) {
        for _ in 0..n {
            c.on_sent(0, 0);
        }
    }

    #[test]
    fn window_is_eight_frames() {
        let mut c = SendControl::new();
        fill(&mut c, WINDOW - 1);
        assert!(c.can_send());
        c.on_sent(0, 0);
        assert!(!c.can_send());
        c.on_ack(0);
        assert!(c.can_send());
    }

    #[test]
    fn ack_is_cumulative_and_clamped_to_sent() {
        let mut c = SendControl::new();
        let _ = (c.on_sent(10, 100), c.on_sent(20, 200), c.on_sent(30, 300));
        assert_eq!(
            (c.on_ack(1), c.on_ack(1)),
            (Some((20, 200)), None),
            "newest frame's send time and bytes"
        );
        assert_eq!(c.in_flight(), 1);
        c.on_ack(1_000);
        assert_eq!(c.in_flight(), 0);
        // A bogus ack must not credit frames sent later.
        c.on_sent(0, 0);
        assert_eq!(c.in_flight(), 1);
        c.on_ack(u64::MAX);
        assert_eq!(c.in_flight(), 0);
        c.on_ack(0); // stale ack is harmless
        assert_eq!(c.in_flight(), 0);
    }

    #[test]
    fn stall_writes_off_window_and_asks_one_keyframe() {
        let mut c = SendControl::new();
        c.on_sent(100, 0);
        c.on_sent(200, 0);
        assert!(!c.writes_off_stall(100 + STALL_US - 1));
        assert!(!c.is_keyframe_due());
        assert!(c.writes_off_stall(100 + STALL_US));
        assert_eq!(c.in_flight(), 0);
        assert!(c.is_keyframe_due());
        assert!(!c.is_keyframe_due());
        assert!(!c.writes_off_stall(10 * STALL_US)); // empty window never stalls
        c.on_ack(1); // late ack of written-off frames changes nothing
        assert_eq!(c.in_flight(), 0);
    }

    #[test]
    fn backpressure_pauses_and_drained_resumes_with_one_keyframe() {
        let mut c = SendControl::new();
        c.on_backpressure(true);
        assert!(!c.can_send());
        assert!(!c.is_keyframe_due());
        c.on_backpressure(true);
        c.on_backpressure(false);
        assert!(c.can_send());
        assert!(c.is_keyframe_due());
        assert!(!c.is_keyframe_due());
    }

    #[test]
    fn drained_without_pause_asks_nothing() {
        let mut c = SendControl::new();
        c.on_backpressure(false);
        assert!(!c.is_keyframe_due());
    }

    #[test]
    fn restart_clears_window_and_backpressure_and_resize_keeps_them() {
        let mut c = SendControl::new();
        fill(&mut c, 3);
        c.on_backpressure(true);
        c.resize();
        let state = |c: &mut SendControl| (c.in_flight(), c.can_send(), c.is_keyframe_due());
        assert_eq!(state(&mut c), (3, false, true));
        c.restart();
        assert_eq!(state(&mut c), (0, true, false));
        assert_eq!(c.on_sent(0, 0), 3, "frame_seq keeps counting");
        c.on_ack(2); // a late ack of the old epoch frees nothing
        assert_eq!(c.in_flight(), 1);
    }

    /// The window counts frames, whatever their numbers.
    #[test]
    fn an_ack_of_a_frame_above_the_base_frees_the_window() {
        let mut c = SendControl::new();
        c.number_from(4096);
        assert_eq!(c.on_sent(10, 100), 4097);
        fill(&mut c, WINDOW - 1);
        assert!(!c.can_send());
        assert_eq!(
            c.on_ack(4096),
            None,
            "below the first numbered frame: frees nothing"
        );
        assert_eq!(c.on_ack(0), None);
        assert_eq!(c.in_flight(), WINDOW);
        assert_eq!(c.on_ack(4097), Some((10, 100)));
        assert!(c.can_send());
        c.on_ack(4096 + WINDOW as u64);
        assert_eq!(c.in_flight(), 0);
        c.number_from(5); // a lower base keeps the count
        assert_eq!(c.on_sent(0, 0), 4097 + WINDOW as u64);
    }

    #[test]
    fn keyframe_request_is_asked_once_per_need() {
        let mut c = SendControl::new();
        c.on_keyframe_request();
        c.on_keyframe_request();
        assert!(c.is_keyframe_due());
        assert!(!c.is_keyframe_due());
        c.on_keyframe_request();
        assert!(c.is_keyframe_due());
    }
}
