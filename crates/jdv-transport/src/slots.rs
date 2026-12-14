//! Per-client slots (local-channel §2): one unsent video frame per `u16` monitor under
//! an 8 MiB per-client cap, a 1 MiB tile FIFO with a per-monitor discard, and latest-value `cursor`
//! and `layout` slots outside the control queue's byte count. `layout` is an ordering barrier: no
//! video or tile leaves while a newer layout than the last one written is waiting or in flight.
//! Events are latest-value state in a watch, never an unbounded queue. Audio is a
//! FIFO of `AUDIO_CAP` whole messages that drops its oldest, outside the barrier and `SlotState`.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use jdv_proto::header::HEADER_LEN;
use tokio::sync::watch;

use crate::TransportError;

/// At most this many bytes of unsent video per client, counted as bodies so a frame at the
/// 8 MiB `video_frame` body limit fits an empty client.
pub const VIDEO_CAP: usize = 8 << 20;
/// The tile queue per client (protocol §1.1), counting the 8-byte header.
pub const TILE_CAP: usize = 1 << 20;
/// Unsent `audio` messages per client; an eleventh drops the oldest.
pub const AUDIO_CAP: usize = 10;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SendVideo {
    /// Stored in the monitor's empty slot.
    Sent,
    /// A keyframe took the place of the monitor's unsent frame.
    Replaced,
    /// Dropped; the monitor now takes only a keyframe.
    Full,
}

/// The latest slot state; a change of `drained` is the drained event, of `layout_written` the
/// written event.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SlotState {
    /// From the first video overflow until every video slot is empty (`backpressure`).
    pub full: bool,
    /// How many times `full` has ended.
    pub drained: u64,
    /// The generation (from `set_layout`) of the last layout that went to the socket.
    pub layout_written: u64,
}

pub struct Slots {
    video: BTreeMap<u16, Vec<u8>>,
    video_bytes: usize,
    /// Where the round-robin over monitors resumes.
    next_monitor: u16,
    /// Monitors that dropped a frame or were discarded, waiting for a keyframe.
    need_key: BTreeSet<u16>,
    tiles: VecDeque<(u16, Vec<u8>)>,
    tile_bytes: usize,
    cursor: Option<Vec<u8>>,
    layout: Option<(u64, Vec<u8>)>,
    layout_gen: u64,
    layout_in_flight: Option<u64>,
    audio: VecDeque<Vec<u8>>,
    audio_dropped: u64,
    state: watch::Sender<SlotState>,
}

impl Default for Slots {
    fn default() -> Self {
        Self::new()
    }
}

fn body_len(msg: &[u8]) -> usize {
    msg.len().saturating_sub(HEADER_LEN)
}

impl Slots {
    pub fn new() -> Self {
        Slots {
            video: BTreeMap::new(),
            video_bytes: 0,
            next_monitor: 0,
            need_key: BTreeSet::new(),
            tiles: VecDeque::new(),
            tile_bytes: 0,
            cursor: None,
            layout: None,
            layout_gen: 0,
            layout_in_flight: None,
            audio: VecDeque::new(),
            audio_dropped: 0,
            state: watch::channel(SlotState::default()).0,
        }
    }

    pub fn subscribe(&self) -> watch::Receiver<SlotState> {
        self.state.subscribe()
    }

    /// Offers a video frame. The 8 MiB test uses the client's total after any replacement; a
    /// failed test or a non-keyframe finding its slot full is an overflow.
    pub fn send_video(&mut self, monitor: u16, keyframe: bool, msg: Vec<u8>) -> SendVideo {
        let old = self.video.get(&monitor).map_or(0, |m| body_len(m));
        let occupied = self.video.contains_key(&monitor);
        let over_cap = self.video_bytes - old + body_len(&msg) > VIDEO_CAP;
        if over_cap || (!keyframe && occupied) {
            self.need_key.insert(monitor);
            self.state
                .send_if_modified(|s| !std::mem::replace(&mut s.full, true));
            self.check_drained(); // nothing unsent: full ends at once
            return SendVideo::Full;
        }
        if !keyframe && self.need_key.contains(&monitor) {
            return SendVideo::Full; // a later non-keyframe of a dropped run: not a new overflow
        }
        self.need_key.remove(&monitor);
        self.video_bytes = self.video_bytes - old + body_len(&msg);
        match self.video.insert(monitor, msg) {
            Some(_) => SendVideo::Replaced,
            None => SendVideo::Sent,
        }
    }

    /// True while `monitor` drops everything but a keyframe.
    pub fn needs_keyframe(&self, monitor: u16) -> bool {
        self.need_key.contains(&monitor)
    }

    /// The monitors with a frame unsent, one entry per frame.
    #[cfg(all(test, feature = "webtransport"))]
    pub(crate) fn unsent(&self) -> Vec<u16> {
        self.video.keys().copied().collect()
    }

    /// Takes the next monitor's unsent frame, round-robin by id; none behind an unwritten layout.
    pub fn pop_video(&mut self) -> Option<(u16, Vec<u8>)> {
        if self.behind_layout() {
            return None;
        }
        let id = *self
            .video
            .range(self.next_monitor..)
            .next()
            .or_else(|| self.video.iter().next())?
            .0;
        let m = self.video.remove(&id)?;
        self.video_bytes -= body_len(&m);
        self.next_monitor = id.wrapping_add(1);
        self.check_drained();
        Some((id, m))
    }

    /// Queues a tile; `Full` if it doesn't fit a non-empty queue (the caller sends `tile_dropped`).
    pub fn push_tile(&mut self, monitor: u16, msg: Vec<u8>) -> Result<(), TransportError> {
        if !self.tiles.is_empty() && msg.len() > TILE_CAP - self.tile_bytes.min(TILE_CAP) {
            return Err(TransportError::Full);
        }
        self.tile_bytes += msg.len();
        self.tiles.push_back((monitor, msg));
        Ok(())
    }

    /// The oldest tile; none behind an unwritten layout.
    pub fn pop_tile(&mut self) -> Option<(u16, Vec<u8>)> {
        if self.behind_layout() {
            return None;
        }
        let t = self.tiles.pop_front()?;
        self.tile_bytes -= t.1.len();
        Some(t)
    }

    /// Drops `monitor`'s unsent video and tiles (a geometry change); it then waits for a keyframe.
    pub fn discard_monitor(&mut self, monitor: u16) {
        if let Some(m) = self.video.remove(&monitor) {
            self.video_bytes -= body_len(&m);
        }
        let mut freed = 0;
        self.tiles.retain(|(id, m)| {
            let keep = *id != monitor;
            if !keep {
                freed += m.len();
            }
            keep
        });
        self.tile_bytes -= freed;
        self.need_key.insert(monitor);
        self.check_drained();
    }

    /// Latest-value cursor: replaces an unsent one.
    pub fn set_cursor(&mut self, msg: Vec<u8>) {
        self.cursor = Some(msg);
    }

    pub fn take_cursor(&mut self) -> Option<Vec<u8>> {
        self.cursor.take()
    }

    /// Latest-value layout: replaces an unsent one. Returns its generation, which
    /// `SlotState::layout_written` reaches once it, or a later one, has gone to the socket.
    pub fn set_layout(&mut self, msg: Vec<u8>) -> u64 {
        self.layout_gen += 1;
        self.layout = Some((self.layout_gen, msg));
        self.layout_gen
    }

    /// Takes the unsent layout for the writer, which calls `layout_written` after the socket write.
    pub fn take_layout(&mut self) -> Option<Vec<u8>> {
        let (generation, m) = self.layout.take()?;
        self.layout_in_flight = Some(generation);
        Some(m)
    }

    /// The layout last taken has gone to the socket: raises the written event.
    pub fn layout_written(&mut self) {
        if let Some(generation) = self.layout_in_flight.take() {
            self.state.send_modify(|s| s.layout_written = generation);
        }
    }

    /// Queues an `audio` message; true if that dropped the oldest. Touches no video state.
    pub fn pushes_out_oldest_audio(&mut self, msg: Vec<u8>) -> bool {
        self.audio.push_back(msg);
        if self.audio.len() <= AUDIO_CAP {
            return false;
        }
        self.audio.pop_front();
        self.audio_dropped += 1;
        true
    }

    /// The oldest `audio` message; not held behind the layout barrier.
    pub fn pop_audio(&mut self) -> Option<Vec<u8>> {
        self.audio.pop_front()
    }

    /// How many `audio` messages the queue has dropped.
    pub fn audio_dropped(&self) -> u64 {
        self.audio_dropped
    }

    fn behind_layout(&self) -> bool {
        self.state.borrow().layout_written < self.layout_gen
    }

    fn check_drained(&mut self) {
        if self.video.is_empty() {
            self.state.send_if_modified(|s| {
                let was = std::mem::replace(&mut s.full, false);
                s.drained += u64::from(was);
                was
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A message whose body is `body` bytes.
    fn m(body: usize) -> Vec<u8> {
        vec![0; HEADER_LEN + body]
    }

    #[test]
    fn outcomes_sent_replaced_full() {
        let mut s = Slots::new();
        assert_eq!(s.send_video(1, true, m(1)), SendVideo::Sent);
        assert_eq!(s.send_video(1, false, m(2)), SendVideo::Full); // slot full
        assert!(s.needs_keyframe(1) && s.subscribe().borrow().full);
        assert_eq!(s.send_video(1, true, m(3)), SendVideo::Replaced);
        assert!(!s.needs_keyframe(1));
        assert_eq!(s.pop_video(), Some((1, m(3))));
        assert_eq!(s.pop_video(), None);
    }

    #[test]
    fn monitors_above_255_have_their_own_slots() {
        let mut s = Slots::new();
        assert_eq!(s.send_video(1, true, m(1)), SendVideo::Sent);
        assert_eq!(s.send_video(257, true, m(2)), SendVideo::Sent);
        s.discard_monitor(257);
        assert!(s.needs_keyframe(257) && !s.needs_keyframe(1));
        assert_eq!(s.pop_video(), Some((1, m(1))));
        assert_eq!(s.pop_video(), None);
    }

    #[test]
    fn pop_video_round_robins_over_monitors() {
        let mut s = Slots::new();
        for id in [3, 9, 65535] {
            s.send_video(id, true, m(1));
        }
        assert_eq!(s.pop_video().unwrap().0, 3);
        s.send_video(3, true, m(1));
        assert_eq!(s.pop_video().unwrap().0, 9);
        assert_eq!(s.pop_video().unwrap().0, 65535);
        assert_eq!(s.pop_video().unwrap().0, 3); // wraps
    }

    #[test]
    fn cap_counts_the_total_after_replacement() {
        let mut s = Slots::new();
        let rx = s.subscribe();
        assert_eq!(s.send_video(0, true, m(VIDEO_CAP)), SendVideo::Sent); // the largest frame fits
        assert_eq!(s.send_video(0, true, m(VIDEO_CAP)), SendVideo::Replaced);
        assert_eq!(
            s.send_video(0, true, m(VIDEO_CAP - 10)),
            SendVideo::Replaced
        );
        assert_eq!(s.send_video(1, true, m(10)), SendVideo::Sent); // exact fit
        assert!(!rx.borrow().full);
        assert_eq!(s.send_video(2, true, m(1)), SendVideo::Full); // a keyframe over the cap
        assert!(rx.borrow().full && s.needs_keyframe(2));
        assert_eq!(s.send_video(0, true, m(VIDEO_CAP - 9)), SendVideo::Full);
        assert_eq!(s.send_video(2, false, m(1)), SendVideo::Full); // still waiting for a keyframe
    }

    #[test]
    fn drained_when_every_slot_is_empty() {
        let mut s = Slots::new();
        let mut rx = s.subscribe();
        s.send_video(0, true, m(1));
        s.send_video(1, true, m(1));
        assert_eq!(s.send_video(0, false, m(1)), SendVideo::Full);
        assert!(rx.borrow_and_update().full);
        s.pop_video();
        assert!(!rx.has_changed().unwrap()); // monitor 1 still unsent
        s.pop_video();
        assert!(rx.has_changed().unwrap());
        assert_eq!(
            *rx.borrow_and_update(),
            SlotState {
                full: false,
                drained: 1,
                layout_written: 0
            }
        );
        // a later non-keyframe of a dropped run with nothing unsent is not an overflow
        assert_eq!(s.send_video(0, false, m(1)), SendVideo::Full);
        assert!(!rx.has_changed().unwrap());
        // an overflow with nothing unsent drains at once, so a deferred request isn't stuck
        assert_eq!(s.send_video(5, true, m(VIDEO_CAP + 1)), SendVideo::Full);
        assert_eq!(rx.borrow().drained, 2);
        assert!(!rx.borrow().full);
    }

    #[test]
    fn latest_value_cursor_and_layout_replace() {
        let mut s = Slots::new();
        s.set_cursor(vec![1]);
        s.set_cursor(vec![2]);
        assert_eq!(s.take_cursor(), Some(vec![2]));
        assert_eq!(s.take_cursor(), None);
        assert_eq!(s.set_layout(vec![1]), 1);
        assert_eq!(s.set_layout(vec![2]), 2);
        assert_eq!(s.take_layout(), Some(vec![2]));
        assert_eq!(s.take_layout(), None);
        // neither counts against the video cap or the tile queue
        assert_eq!(s.send_video(0, true, m(VIDEO_CAP)), SendVideo::Sent);
        s.push_tile(0, vec![0; TILE_CAP]).unwrap();
    }

    #[test]
    fn written_event_and_layout_barrier() {
        let mut s = Slots::new();
        let mut rx = s.subscribe();
        let g = s.set_layout(vec![7]);
        s.send_video(1, true, m(1));
        s.push_tile(1, vec![9]).unwrap();
        assert_eq!(s.pop_video(), None); // layout unsent
        assert_eq!(s.take_layout(), Some(vec![7]));
        assert_eq!(s.pop_tile(), None); // layout in flight
        assert!(!rx.has_changed().unwrap());
        s.layout_written();
        assert!(rx.has_changed().unwrap());
        assert_eq!(rx.borrow_and_update().layout_written, g);
        assert_eq!(s.pop_video(), Some((1, m(1))));
        assert_eq!(s.pop_tile(), Some((1, vec![9])));
        s.layout_written(); // nothing in flight: no event
        assert!(!rx.has_changed().unwrap());
    }

    #[test]
    fn tile_cap_and_empty_queue_rule() {
        let mut s = Slots::new();
        s.push_tile(0, vec![0; TILE_CAP - 100]).unwrap();
        assert_eq!(s.push_tile(0, vec![0; 101]), Err(TransportError::Full));
        s.push_tile(1, vec![0; 100]).unwrap(); // exact fit
        assert_eq!(s.push_tile(1, vec![0]), Err(TransportError::Full));
        s.discard_monitor(0);
        s.push_tile(2, vec![0; TILE_CAP - 100]).unwrap(); // the discard freed its bytes
        let mut e = Slots::new();
        e.push_tile(0, vec![0; TILE_CAP + HEADER_LEN]).unwrap(); // empty queue accepts it
        assert_eq!(e.push_tile(0, vec![0]), Err(TransportError::Full));
    }

    #[test]
    fn discard_drops_one_monitors_video_and_tiles() {
        let mut s = Slots::new();
        let rx = s.subscribe();
        s.send_video(1, true, m(VIDEO_CAP));
        s.send_video(2, true, m(1)); // over the cap: full
        s.send_video(3, true, m(0)); // fits exactly
        for (id, b) in [(1, 1), (3, 3), (1, 4)] {
            s.push_tile(id, vec![b]).unwrap();
        }
        s.discard_monitor(1);
        assert!(s.needs_keyframe(1) && !s.needs_keyframe(3));
        assert!(rx.borrow().full); // monitor 3 still unsent
        assert_eq!(s.pop_tile(), Some((3, vec![3])));
        assert_eq!(s.pop_tile(), None);
        s.discard_monitor(3);
        assert_eq!(s.pop_video(), None);
        assert_eq!(
            *rx.borrow(),
            SlotState {
                full: false,
                drained: 1,
                layout_written: 0
            }
        );
        assert_eq!(s.send_video(1, false, m(1)), SendVideo::Full); // waits for a keyframe
        assert_eq!(s.send_video(1, true, m(1)), SendVideo::Sent);
    }

    #[test]
    fn audio_queue_is_fifo_of_ten() {
        let mut s = Slots::new();
        for i in 0..AUDIO_CAP as u8 {
            assert!(!s.pushes_out_oldest_audio(vec![i]));
        }
        for i in 0..AUDIO_CAP as u8 {
            assert_eq!(s.pop_audio(), Some(vec![i]));
        }
        assert_eq!(s.pop_audio(), None);
        assert_eq!(s.audio_dropped(), 0);
    }

    #[test]
    fn eleventh_audio_drops_the_oldest() {
        let mut s = Slots::new();
        for i in 0..AUDIO_CAP as u8 {
            s.pushes_out_oldest_audio(vec![i]);
        }
        assert!(s.pushes_out_oldest_audio(vec![10]));
        assert_eq!(s.audio_dropped(), 1);
        for i in 1..=AUDIO_CAP as u8 {
            assert_eq!(s.pop_audio(), Some(vec![i]));
        }
        assert_eq!(s.pop_audio(), None);
    }

    #[test]
    fn audio_is_not_behind_the_layout_barrier() {
        let mut s = Slots::new();
        s.set_layout(vec![7]);
        s.pushes_out_oldest_audio(vec![1]);
        assert_eq!(s.pop_audio(), Some(vec![1])); // layout unsent
        s.pushes_out_oldest_audio(vec![2]);
        s.take_layout();
        assert_eq!(s.pop_audio(), Some(vec![2])); // layout in flight
    }

    #[test]
    fn discard_monitor_keeps_audio() {
        let mut s = Slots::new();
        s.pushes_out_oldest_audio(vec![1]);
        s.send_video(0, true, m(1));
        s.discard_monitor(0);
        assert_eq!(s.pop_audio(), Some(vec![1]));
        assert_eq!(s.audio_dropped(), 0);
    }

    #[test]
    fn audio_changes_no_slot_state_or_need_key() {
        let mut s = Slots::new();
        let mut rx = s.subscribe();
        s.send_video(0, true, m(1));
        assert_eq!(s.send_video(0, false, m(1)), SendVideo::Full); // video in overflow
        let before = *rx.borrow_and_update();
        assert!(before.full);
        for i in 0..=AUDIO_CAP as u8 {
            s.pushes_out_oldest_audio(vec![i]); // the last one drops
        }
        while s.pop_audio().is_some() {}
        assert!(!rx.has_changed().unwrap());
        assert_eq!(*rx.borrow(), before);
        assert!(s.needs_keyframe(0) && !s.needs_keyframe(1));
    }
}
