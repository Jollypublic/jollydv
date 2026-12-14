//! Send queues (protocol §1.1): byte-bounded FIFOs per channel class, a
//! replace-on-send video slot, strict pop priority, and the control-queue pause/stall state.

use std::collections::VecDeque;
use std::time::Duration;

use jdv_proto::header::HEADER_LEN;
use tokio::sync::watch;
use tokio::time::Instant;

use crate::TransportError;

const CONTROL_CAP: usize = 64 << 10;
const BULK_CAP: usize = 1 << 20;
/// Control counts as full while its free bytes are under §1.1's 32768 + `HEADER_LEN`
/// (a literal: `max_body` may still say 16384).
const FULL_FREE: usize = 32768 + HEADER_LEN;
const RESUME_USED: usize = 16384;
const STALL_AFTER: Duration = Duration::from_secs(10);

/// The latest control-queue state; a watch holds this, never an event queue.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LinkState {
    pub paused: bool,
    pub stalled: bool,
}

/// What a stamped control entry runs, when the writer takes it, to make its whole message.
pub type Make = Box<dyn FnOnce() -> Vec<u8> + Send>;
/// What a stamped entry counts against the control queue's bound.
const STAMPED_LEN: usize = 64;

/// A queued message, or a control message made when the writer takes it.
pub enum Entry {
    Msg(Vec<u8>),
    Stamped(Make),
}

impl Entry {
    fn len(&self) -> usize {
        match self {
            Entry::Msg(m) => m.len(),
            Entry::Stamped(_) => STAMPED_LEN,
        }
    }

    /// The message: a stamped entry is made now, unchecked.
    fn into_bytes(self) -> Vec<u8> {
        match self {
            Entry::Msg(m) => m,
            Entry::Stamped(make) => make(),
        }
    }
}

struct Fifo {
    q: VecDeque<Entry>,
    used: usize,
    cap: usize,
}

impl Fifo {
    fn new(cap: usize) -> Self {
        Fifo {
            q: VecDeque::new(),
            used: 0,
            cap,
        }
    }

    fn push(&mut self, msg: Entry) -> Result<(), TransportError> {
        if !self.q.is_empty() && msg.len() > self.cap - self.used.min(self.cap) {
            return Err(TransportError::Full);
        }
        self.used += msg.len();
        self.q.push_back(msg);
        Ok(())
    }

    fn pop(&mut self) -> Option<Entry> {
        let m = self.q.pop_front()?;
        self.used -= m.len();
        Some(m)
    }
}

pub struct Queues {
    video: Option<Vec<u8>>,
    control: Fifo,
    tiles: Fifo,
    /// Channels 4, 5, then the shared extension queue.
    bulk: [Fifo; 3],
    next_bulk: usize,
    last_was_video: bool,
    full_since: Option<Instant>,
    state: watch::Sender<LinkState>,
}

impl Default for Queues {
    fn default() -> Self {
        Self::new()
    }
}

impl Queues {
    pub fn new() -> Self {
        Queues {
            video: None,
            control: Fifo::new(CONTROL_CAP),
            tiles: Fifo::new(BULK_CAP),
            bulk: [
                Fifo::new(BULK_CAP),
                Fifo::new(BULK_CAP),
                Fifo::new(BULK_CAP),
            ],
            next_bulk: 0,
            last_was_video: false,
            full_since: None,
            state: watch::channel(LinkState::default()).0,
        }
    }

    pub fn subscribe(&self) -> watch::Receiver<LinkState> {
        self.state.subscribe()
    }

    /// When control has been full for 10 s (the writer waits for this), if it is full.
    pub fn stall_deadline(&self) -> Option<Instant> {
        self.full_since.map(|t| t + STALL_AFTER)
    }

    /// Puts a video frame in the single slot; true if an unsent one was dropped.
    pub fn replace_video(&mut self, msg: Vec<u8>) -> bool {
        self.video.replace(msg).is_some()
    }

    /// Queues a non-video message for `channel`; `Full` if it doesn't fit a non-empty queue.
    pub fn push(&mut self, channel: u8, msg: Vec<u8>, now: Instant) -> Result<(), TransportError> {
        let msg = Entry::Msg(msg);
        match channel {
            0 | 3 => self.control.push(msg)?,
            2 => self.tiles.push(msg)?,
            4 => self.bulk[0].push(msg)?,
            5 => self.bulk[1].push(msg)?,
            _ => self.bulk[2].push(msg)?,
        }
        self.tick(now);
        Ok(())
    }

    /// Queues a stamped control entry, counted as 64 bytes; `Full` if it doesn't fit.
    pub fn push_stamped(&mut self, make: Make, now: Instant) -> Result<(), TransportError> {
        self.control.push(Entry::Stamped(make))?;
        self.tick(now);
        Ok(())
    }

    /// Video first, but a waiting control message goes before the next video frame. A stamped
    /// entry is made here, unchecked; the WebSocket writer takes control through `pop_control`.
    pub fn pop(&mut self, now: Instant) -> Option<Vec<u8>> {
        let m = self.pop_inner().map(Entry::into_bytes);
        self.tick(now);
        m
    }

    /// Pops only a control entry (the close drain sends no video, tiles or bulk).
    pub fn pop_control(&mut self, now: Instant) -> Option<Entry> {
        let m = self.control.pop();
        self.tick(now);
        m
    }

    fn pop_inner(&mut self) -> Option<Entry> {
        if self.last_was_video
            && let Some(m) = self.control.pop()
        {
            self.last_was_video = false;
            return Some(m);
        }
        if let Some(m) = self.video.take() {
            self.last_was_video = true;
            return Some(Entry::Msg(m));
        }
        self.last_was_video = false;
        if let Some(m) = self.control.pop().or_else(|| self.tiles.pop()) {
            return Some(m);
        }
        for i in 0..3 {
            let k = (self.next_bulk + i) % 3;
            if let Some(m) = self.bulk[k].pop() {
                self.next_bulk = (k + 1) % 3;
                return Some(m);
            }
        }
        None
    }

    /// Updates the full / paused / stalled state of the control queue.
    pub fn tick(&mut self, now: Instant) {
        let used = self.control.used;
        let full = CONTROL_CAP - used.min(CONTROL_CAP) < FULL_FREE;
        let mut s = *self.state.borrow();
        let mut notify = false;
        if full {
            if self.full_since.is_none() {
                self.full_since = Some(now);
                s.paused = true;
                notify = true; // every entry into full notifies, even if already paused
            }
            if let Some(t) = self.full_since
                && now.saturating_duration_since(t) >= STALL_AFTER
                && !s.stalled
            {
                s.stalled = true;
                notify = true;
            }
        } else {
            self.full_since = None;
            if s.stalled {
                s.stalled = false;
                notify = true;
            }
            if s.paused && used <= RESUME_USED {
                s.paused = false;
                notify = true;
            }
        }
        if notify {
            self.state.send_modify(|v| *v = s);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn m(len: usize) -> Vec<u8> {
        vec![0; len]
    }

    #[test]
    fn priority_video_then_control_then_bulk_and_control_not_starved() {
        let now = Instant::now();
        let mut q = Queues::new();
        q.push(5, vec![5], now).unwrap();
        q.push(0, vec![0], now).unwrap();
        q.push(3, vec![3], now).unwrap();
        q.push(2, vec![2], now).unwrap();
        q.replace_video(vec![1]);
        assert_eq!(q.pop(now), Some(vec![1]));
        q.replace_video(vec![9]);
        assert_eq!(q.pop(now), Some(vec![0])); // control before the next video
        assert_eq!(q.pop(now), Some(vec![9]));
        assert_eq!(q.pop(now), Some(vec![3]));
        assert_eq!(q.pop(now), Some(vec![2])); // tiles before bulk
        assert_eq!(q.pop(now), Some(vec![5]));
        assert_eq!(q.pop(now), None);
    }

    #[test]
    fn bulk_round_robin() {
        let now = Instant::now();
        let mut q = Queues::new();
        for (ch, b) in [(4, 1), (4, 2), (5, 3), (16, 4), (200, 5)] {
            q.push(ch, vec![b], now).unwrap();
        }
        let got: Vec<u8> = std::iter::from_fn(|| q.pop(now)).map(|v| v[0]).collect();
        assert_eq!(got, [1, 3, 4, 2, 5]);
    }

    #[test]
    fn byte_bounds_and_refused_push() {
        let now = Instant::now();
        let mut q = Queues::new();
        for (ch, cap) in [(2, 1 << 20), (4, 1 << 20), (5, 1 << 20), (16, 1 << 20)] {
            q.push(ch, m(cap - 100), now).unwrap();
            assert_eq!(q.push(ch, m(101), now), Err(TransportError::Full));
            q.push(ch, m(100), now).unwrap(); // exact fit
            assert_eq!(q.push(ch, m(1), now), Err(TransportError::Full));
        }
        // extension channels share one queue
        assert_eq!(q.push(77, m(1), now), Err(TransportError::Full));
        q.push(0, m(64 << 10), now).unwrap();
        assert_eq!(q.push(3, m(1), now), Err(TransportError::Full));
        // nothing dropped: the first message is still first out
        assert_eq!(q.pop(now).unwrap().len(), 64 << 10);
    }

    #[test]
    fn empty_queue_accepts_oversize_tile() {
        let now = Instant::now();
        let mut q = Queues::new();
        q.push(2, m((1 << 20) + 8), now).unwrap();
        assert_eq!(q.push(2, m(1), now), Err(TransportError::Full));
    }

    #[test]
    fn full_at_free_32775_not_32776() {
        let now = Instant::now();
        let mut q = Queues::new();
        q.push(0, m(CONTROL_CAP - 32776), now).unwrap();
        assert_eq!(*q.subscribe().borrow(), LinkState::default());
        assert!(q.stall_deadline().is_none());
        q.push(0, m(1), now).unwrap(); // free 32775
        assert!(q.subscribe().borrow().paused);
        assert_eq!(q.stall_deadline(), Some(now + STALL_AFTER));
    }

    #[test]
    fn pause_resume_and_refill_notifies() {
        let now = Instant::now();
        let mut q = Queues::new();
        let mut rx = q.subscribe();
        for _ in 0..3 {
            q.push(0, m(10000), now).unwrap(); // used 30000: not full
        }
        assert!(!rx.has_changed().unwrap());
        q.push(0, m(5000), now).unwrap(); // 35000: full
        assert!(rx.has_changed().unwrap() && rx.borrow_and_update().paused);
        q.pop(now); // 25000: not full, still paused (above 16384)
        assert!(!rx.has_changed().unwrap() && rx.borrow().paused);
        q.push(0, m(10000), now).unwrap(); // full again while paused: notifies
        assert!(rx.has_changed().unwrap());
        assert!(rx.borrow_and_update().paused);
        q.pop(now); // 25000
        q.pop(now); // 15000 <= 16384: resumed
        assert!(!rx.borrow_and_update().paused);
    }

    #[test]
    fn stalled_at_10s_and_reset_by_drop_below_full() {
        let t0 = Instant::now();
        let mut q = Queues::new();
        let rx = q.subscribe();
        q.push(0, m(40000), t0).unwrap();
        q.push(0, m(20000), t0).unwrap();
        q.tick(t0 + Duration::from_millis(9900));
        assert!(!rx.borrow().stalled);
        // drop below full, then refill: the clock restarts
        let t1 = t0 + Duration::from_secs(9);
        q.pop(t1);
        assert!(q.stall_deadline().is_none());
        q.push(0, m(40000), t1).unwrap();
        q.tick(t0 + Duration::from_secs(10));
        assert!(!rx.borrow().stalled);
        q.tick(t1 + Duration::from_millis(9900));
        assert!(!rx.borrow().stalled);
        q.tick(t1 + STALL_AFTER);
        assert!(rx.borrow().stalled);
    }
}
