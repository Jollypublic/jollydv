//! The leave rule.
//!
//! No OS call. The caller feeds [`Leave::on`] each event about the console session's connection with its time
//! (microseconds on the caller's monotonic clock, as in [`crate::console_tracker`]), in time order, and ticks at
//! [`Leave::deadline`] while one is set. A dropped connection is leaving only when none attached again within
//! [`GRACE`]; `bye sign_out` and the token's expiry are leaving at once; a supersede is never leaving. The grace is
//! decided by the time an event carries, not by which event the caller handles first: an attach at or after the
//! deadline, reported before the tick, still gives [`Left`] (for the dropped connection) before it counts. The
//! caller must therefore feed events in time order, each with the time it happened.

/// The grace after a dropped connection: 30 s.
pub const GRACE: u64 = 30_000_000;

/// An event about the console session's connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    /// The attached connection ended without a `bye`.
    Dropped,
    /// The attached client sent `bye sign_out`.
    ByeSignOut,
    /// The attached connection's token expired.
    TokenExpired,
    /// A newer connection superseded the attached one.
    Superseded,
    /// A connection attached.
    Attached,
    /// Time passed; the time is the one given to [`Leave::on`].
    Tick,
}

/// The client has left: the agent is stopped and the lock on leave is owed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Left;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum State {
    /// Nothing attached and no grace running.
    #[default]
    Idle,
    Attached,
    /// The attached connection dropped; leaving at this time unless one attaches first.
    Grace(u64),
}

/// The leave rule's state.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Leave {
    state: State,
}

impl Leave {
    /// Nothing attached.
    pub fn new() -> Self {
        Self::default()
    }

    /// When the caller ticks next, if a grace is running.
    pub fn deadline(&self) -> Option<u64> {
        match self.state {
            State::Grace(at) => Some(at),
            _ => None,
        }
    }

    /// Feeds `event` at `now`; `Some(Left)` when the client has left.
    pub fn on(&mut self, event: Event, now: u64) -> Option<Left> {
        // The deadline first: a grace that ran out before this event is a leave, whatever the event.
        let mut left = None;
        if let State::Grace(at) = self.state
            && now >= at
        {
            self.state = State::Idle;
            left = Some(Left);
        }
        match (self.state, event) {
            // A supersede from `Idle` or a grace has no attached connection to supersede; it is tolerated as an attach.
            (_, Event::Attached | Event::Superseded) => self.state = State::Attached,
            (State::Attached, Event::Dropped) => {
                self.state = State::Grace(now.saturating_add(GRACE))
            }
            // `bye sign_out` or an expiry during a grace (tolerated: nothing is attached) ends it at once.
            (State::Attached | State::Grace(_), Event::ByeSignOut | Event::TokenExpired) => {
                self.state = State::Idle;
                left = Some(Left);
            }
            _ => {}
        }
        left
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const S: u64 = 1_000_000;

    fn attached(now: u64) -> Leave {
        let mut leave = Leave::new();
        assert_eq!(leave.on(Event::Attached, now), None);
        leave
    }

    #[test]
    fn a_drop_then_an_attach_within_30_s_is_not_leaving() {
        let mut leave = attached(0);
        assert_eq!(leave.on(Event::Dropped, S), None);
        assert_eq!(leave.on(Event::Tick, 20 * S), None);
        assert_eq!(leave.on(Event::Attached, 30 * S), None);
        assert_eq!(leave.deadline(), None);
        assert_eq!(leave.on(Event::Tick, 31 * S), None);
        assert_eq!(leave.on(Event::Tick, 100 * S), None);
    }

    #[test]
    fn a_drop_with_nothing_for_30_s_is_leaving() {
        let mut leave = attached(0);
        assert_eq!(leave.on(Event::Dropped, S), None);
        assert_eq!(leave.deadline(), Some(31 * S));
        assert_eq!(leave.on(Event::Tick, 31 * S - 1), None);
        assert_eq!(leave.on(Event::Tick, 31 * S), Some(Left));
        assert_eq!(leave.deadline(), None);
        assert_eq!(leave.on(Event::Tick, 100 * S), None);
    }

    #[test]
    fn bye_sign_out_leaves_at_once() {
        let mut leave = attached(0);
        assert_eq!(leave.on(Event::ByeSignOut, S), Some(Left));
        assert_eq!(leave.deadline(), None);
        assert_eq!(leave.on(Event::Tick, 100 * S), None);
    }

    #[test]
    fn expiry_leaves_at_once() {
        let mut leave = attached(0);
        assert_eq!(leave.on(Event::TokenExpired, S), Some(Left));
        assert_eq!(leave.deadline(), None);
        assert_eq!(leave.on(Event::Tick, 100 * S), None);
    }

    #[test]
    fn a_supersede_is_not_leaving() {
        let mut leave = attached(0);
        assert_eq!(leave.on(Event::Superseded, S), None);
        assert_eq!(leave.deadline(), None);
        assert_eq!(leave.on(Event::Tick, 100 * S), None);
        // The superseding connection is the attached one: its drop starts a grace.
        assert_eq!(leave.on(Event::Dropped, 101 * S), None);
        assert_eq!(leave.deadline(), Some(131 * S));
    }

    #[test]
    fn two_drops_keep_the_first_deadline() {
        let mut leave = attached(0);
        assert_eq!(leave.on(Event::Dropped, S), None);
        assert_eq!(leave.on(Event::Dropped, 20 * S), None);
        assert_eq!(leave.deadline(), Some(31 * S));
        assert_eq!(leave.on(Event::Tick, 31 * S), Some(Left));
        // A late drop, past the deadline with no tick yet, is the leave too, and only once.
        let mut leave = attached(0);
        assert_eq!(leave.on(Event::Dropped, S), None);
        assert_eq!(leave.on(Event::Dropped, 40 * S), Some(Left));
        assert_eq!(leave.on(Event::Tick, 41 * S), None);
    }

    // An attach past the deadline, reported before the tick, must not cancel the leave.
    #[test]
    fn an_attach_after_the_deadline_before_a_tick_is_still_a_leave() {
        let mut leave = attached(0);
        assert_eq!(leave.on(Event::Dropped, S), None);
        assert_eq!(leave.on(Event::Attached, 40 * S), Some(Left));
        // The new connection is attached: the late tick leaves nothing, and its drop starts a grace.
        assert_eq!(leave.on(Event::Tick, 41 * S), None);
        assert_eq!(leave.on(Event::Dropped, 50 * S), None);
        assert_eq!(leave.deadline(), Some(80 * S));
        // A supersede past the deadline is the dropped connection's leave as well.
        let mut leave = attached(0);
        assert_eq!(leave.on(Event::Dropped, S), None);
        assert_eq!(leave.on(Event::Superseded, 40 * S), Some(Left));
        assert_eq!(leave.deadline(), None);
    }

    // At the deadline an attach leaves, as a tick does.
    #[test]
    fn an_attach_at_the_deadline_is_a_leave_as_a_tick_is() {
        let mut leave = attached(0);
        assert_eq!(leave.on(Event::Dropped, S), None);
        assert_eq!(leave.on(Event::Attached, 31 * S), Some(Left));
        let mut leave = attached(0);
        assert_eq!(leave.on(Event::Dropped, S), None);
        assert_eq!(leave.on(Event::Attached, 31 * S - 1), None);
    }
}
