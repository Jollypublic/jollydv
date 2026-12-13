//! The lock's confirmation.
//!
//! No OS call and no clock: every time is the caller's `now`. `LockWorkStation`'s nonzero return means only that
//! the lock was initiated, so the lock is confirmed from the console session's lock flag, read
//! every [`READ`] until [`BOUND`] after the agent's reply. The agent may itself wait up to [`BOUND`] for `Default`
//! before it calls, so with no reply the reads end `2 * BOUND` after the request. The lock is requested
//! once per leave: nothing here asks for another, and after the end no read is due.

use std::time::{Duration, Instant};

use crate::lock_plan::LockState;

/// How often the lock flag is read while the confirmation is pending.
// draft: `console_tracker::RETRY_US`'s period; PA-33
pub const READ: Duration = Duration::from_millis(300);

/// How long after the agent's reply the flag is read; also how long the agent may wait before it calls.
// draft: PA-37
pub const BOUND: Duration = Duration::from_secs(5);

/// Why the lock was not confirmed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Why {
    /// No read said locked by the end; the last value read, for the log.
    TimedOut(LockState),
    /// The agent's call returned zero, with its error code.
    Refused(u32),
}

/// The confirmation's state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Pending,
    /// A read said locked, `after` the request.
    Locked {
        after: Duration,
    },
    NotConfirmed(Why),
}

/// One lock request and its confirmation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Confirm {
    requested: Instant,
    /// When the reads end: `2 * BOUND` after the request until a reply sets it to `BOUND` after the reply.
    end: Instant,
    /// When the next read is due, before the cap at `end`.
    next: Instant,
    replied: bool,
    state: State,
}

impl Confirm {
    /// The agent was sent `lock` at `now`.
    pub fn requested(now: Instant) -> Self {
        Self {
            requested: now,
            end: now + 2 * BOUND,
            next: now + READ,
            replied: false,
            state: State::Pending,
        }
    }

    /// The agent's `lock_result` at `now`: whether `LockWorkStation` returned nonzero and, if not, its code. Zero is
    /// not confirmed at once; nonzero means "initiated" and only starts the bound. Only the first reply counts.
    pub fn on_reply(&mut self, initiated: bool, code: u32, now: Instant) -> State {
        if self.state != State::Pending || self.replied {
            return self.state;
        }
        self.replied = true;
        if initiated {
            self.end = now + BOUND;
        } else {
            self.state = State::NotConfirmed(Why::Refused(code));
        }
        self.state
    }

    /// A read of the lock flag at `now`: `Locked` at the first read that says so; at or after the end, any other
    /// value is not confirmed, carrying it.
    pub fn on_read(&mut self, lock: LockState, now: Instant) -> State {
        if self.state != State::Pending {
            return self.state;
        }
        if lock == LockState::Locked {
            self.state = State::Locked {
                after: now.saturating_duration_since(self.requested),
            };
        } else if now >= self.end {
            self.state = State::NotConfirmed(Why::TimedOut(lock));
        } else {
            self.next = now + READ;
        }
        self.state
    }

    /// When the next read is due: every [`READ`], the last one at the end; `None` once the state is final.
    pub fn next_read(&self) -> Option<Instant> {
        (self.state == State::Pending).then(|| self.next.min(self.end))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MS: Duration = Duration::from_millis(1);

    /// Reads `lock` at each due time until the state is final or `until` has passed; the times read and the state.
    fn read_until(confirm: &mut Confirm, lock: LockState, until: Instant) -> (Vec<Instant>, State) {
        let mut times = Vec::new();
        let mut state = State::Pending;
        while let Some(at) = confirm.next_read() {
            if at > until {
                break;
            }
            times.push(at);
            state = confirm.on_read(lock, at);
        }
        (times, state)
    }

    #[test]
    fn a_locked_read_confirms_with_the_time_taken() {
        let t0 = Instant::now();
        let mut confirm = Confirm::requested(t0);
        assert_eq!(confirm.on_reply(true, 0, t0 + MS * 100), State::Pending);
        assert_eq!(
            confirm.on_read(LockState::Unlocked, t0 + MS * 300),
            State::Pending
        );
        assert_eq!(
            confirm.on_read(LockState::Locked, t0 + MS * 600),
            State::Locked { after: MS * 600 }
        );
        // Final: a later read changes nothing.
        assert_eq!(
            confirm.on_read(LockState::Unlocked, t0 + MS * 900),
            State::Locked { after: MS * 600 }
        );
    }

    #[test]
    fn reads_come_every_300_ms() {
        let t0 = Instant::now();
        let mut confirm = Confirm::requested(t0);
        assert_eq!(confirm.next_read(), Some(t0 + READ));
        let (times, state) = read_until(&mut confirm, LockState::Unlocked, t0 + MS * 1500);
        assert_eq!(state, State::Pending);
        let want: Vec<Instant> = (1..=5).map(|n| t0 + READ * n).collect();
        assert_eq!(times, want);
        // A late read moves the next one to 300 ms after it.
        confirm.on_read(LockState::Unlocked, t0 + MS * 1700);
        assert_eq!(confirm.next_read(), Some(t0 + MS * 2000));
    }

    #[test]
    fn five_seconds_after_the_reply_without_a_locked_read_is_not_confirmed() {
        let t0 = Instant::now();
        let reply = t0 + MS * 1234;
        let mut confirm = Confirm::requested(t0);
        confirm.on_reply(true, 0, reply);
        let (times, state) = read_until(&mut confirm, LockState::Unlocked, t0 + BOUND * 3);
        assert_eq!(
            state,
            State::NotConfirmed(Why::TimedOut(LockState::Unlocked))
        );
        // The last read is the one at the end, 5 s after the reply.
        assert_eq!(times.last(), Some(&(reply + BOUND)));
        assert!(times.iter().rev().skip(1).all(|&t| t < reply + BOUND));
        // A second reply does not extend the bound.
        let mut again = Confirm::requested(t0);
        again.on_reply(true, 0, t0 + MS * 100);
        again.on_reply(true, 0, t0 + MS * 4000);
        assert_eq!(again.on_read(LockState::Unlocked, t0 + MS * 5100), state);
    }

    #[test]
    fn no_reply_ends_ten_seconds_after_the_request() {
        let t0 = Instant::now();
        let mut confirm = Confirm::requested(t0);
        let (times, state) = read_until(&mut confirm, LockState::Unlocked, t0 + BOUND * 3);
        assert_eq!(
            state,
            State::NotConfirmed(Why::TimedOut(LockState::Unlocked))
        );
        assert_eq!(times.last(), Some(&(t0 + Duration::from_secs(10))));
        assert_eq!(
            confirm.on_read(LockState::Unlocked, t0 + MS * 9999),
            state,
            "final"
        );
        // Before the end, an unlocked read keeps it pending.
        let mut early = Confirm::requested(t0);
        assert_eq!(
            early.on_read(LockState::Unlocked, t0 + MS * 9999),
            State::Pending
        );
    }

    #[test]
    fn a_zero_return_is_not_confirmed_at_once() {
        let t0 = Instant::now();
        let mut confirm = Confirm::requested(t0);
        let refused = State::NotConfirmed(Why::Refused(5));
        assert_eq!(confirm.on_reply(false, 5, t0 + MS * 50), refused);
        assert_eq!(confirm.next_read(), None);
        // A locked read afterwards is not taken as the confirmation.
        assert_eq!(confirm.on_read(LockState::Locked, t0 + MS * 300), refused);
        assert_eq!(confirm.on_reply(true, 0, t0 + MS * 400), refused);
    }

    #[test]
    fn a_nonzero_return_alone_confirms_nothing() {
        let t0 = Instant::now();
        let mut confirm = Confirm::requested(t0);
        assert_eq!(confirm.on_reply(true, 0, t0 + MS * 10), State::Pending);
        assert_eq!(confirm.next_read(), Some(t0 + READ));
        assert_eq!(
            confirm.on_read(LockState::Unlocked, t0 + READ),
            State::Pending
        );
    }

    #[test]
    fn unknown_reads_are_kept_for_the_log() {
        let t0 = Instant::now();
        let mut confirm = Confirm::requested(t0);
        confirm.on_reply(true, 0, t0);
        assert_eq!(
            confirm.on_read(LockState::Unlocked, t0 + READ),
            State::Pending
        );
        let (_, state) = read_until(&mut confirm, LockState::Unknown, t0 + BOUND * 3);
        assert_eq!(
            state,
            State::NotConfirmed(Why::TimedOut(LockState::Unknown))
        );
    }

    #[test]
    fn no_read_is_due_after_the_end() {
        let t0 = Instant::now();
        let mut timed_out = Confirm::requested(t0);
        timed_out.on_reply(true, 0, t0);
        assert_eq!(
            read_until(&mut timed_out, LockState::Unlocked, t0 + BOUND * 3)
                .0
                .len(),
            17
        );
        assert_eq!(timed_out.next_read(), None);

        let mut locked = Confirm::requested(t0);
        locked.on_read(LockState::Locked, t0 + READ);
        assert_eq!(locked.next_read(), None);
        // The reply that comes after the lock is seen changes nothing.
        assert_eq!(
            locked.on_reply(true, 0, t0 + READ * 2),
            State::Locked { after: READ }
        );
    }
}
