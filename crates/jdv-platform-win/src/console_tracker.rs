//! The console tracker.
//!
//! The console session is asked for, never remembered: the caller queries `WTSGetActiveConsoleSessionId` when
//! [`Tracker::next_query`] says a query is due, and feeds the answer to [`Tracker::on_query`] (`None` for
//! `0xFFFFFFFF`, "no console session yet"). A session-change control is a wake-up only: [`Tracker::wake`] makes the
//! next query due now and takes no reason code, session ID or order. No OS call here; times are microseconds on the
//! caller's monotonic clock, so the tests run on every target with a fake one.

/// The retry period while there is no console session: 300 ms. A draft:
/// `[gate: PA-33]` sets it.
pub const RETRY_US: u64 = 300_000;

/// How long "no console session yet" lasts before the attach fails: 30 s.
/// A draft: `[gate: PA-33]` sets it.
pub const GIVE_UP_US: u64 = 30_000_000;

/// The poll period with no control: 3 s.
pub const POLL_US: u64 = 3_000_000;

// The constants' old names, kept for their users.
pub use {GIVE_UP_US as GIVE_UP, POLL_US as POLL, RETRY_US as RETRY};

/// A change [`Tracker::on_query`] reports.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Seen {
    /// The first console session seen, or the same one again after a `NoneYet` (not a move).
    Console(u32),
    /// A console session that differs from the last one seen, with or without a `NoneYet` between.
    Moved { from: u32, to: u32 },
    /// No console session (`0xFFFFFFFF`) since `since`; reported once per run of `None`.
    NoneYet { since: u64 },
    /// No console session for [`GIVE_UP_US`]; reported once per run of `None`.
    GaveUp,
}

/// When to ask for the console session, and what changed between answers.
#[derive(Debug)]
pub struct Tracker {
    /// The last console session seen; kept across a run of `None`, so a new ID after it is a move.
    last: Option<u32>,
    /// The start of the current run of `None`, and whether it has given up.
    none: Option<(u64, bool)>,
    /// When the next query is due.
    due: u64,
}

impl Tracker {
    /// A tracker whose first query is due at `now`.
    pub fn new(now: u64) -> Self {
        Self {
            last: None,
            none: None,
            due: now,
        }
    }

    /// How long until the next query is due, in microseconds; 0 when it is due now.
    pub fn next_query(&self, now: u64) -> u64 {
        self.due.saturating_sub(now)
    }

    /// A wake-up (any session-change control): the next query is due now.
    pub fn wake(&mut self) {
        self.due = 0;
    }

    /// The answer to a query at `now` (`None` for `0xFFFFFFFF`): what changed, if anything.
    pub fn on_query(&mut self, now: u64, id: Option<u32>) -> Option<Seen> {
        let Some(id) = id else {
            return self.on_none(now);
        };
        let after_none = self.none.take().is_some();
        self.due = now.saturating_add(POLL_US);
        match self.last.replace(id) {
            None => Some(Seen::Console(id)),
            Some(from) if from != id => Some(Seen::Moved { from, to: id }),
            // The same console: news only when it ends a run of None.
            Some(_) => after_none.then_some(Seen::Console(id)),
        }
    }

    /// A query at `now` found no console session.
    fn on_none(&mut self, now: u64) -> Option<Seen> {
        match self.none {
            None => {
                self.none = Some((now, false));
                self.due = now.saturating_add(RETRY_US.min(GIVE_UP_US));
                Some(Seen::NoneYet { since: now })
            }
            Some((_, true)) => {
                self.due = now.saturating_add(POLL_US);
                None
            }
            Some((since, false)) => {
                let end = since.saturating_add(GIVE_UP_US);
                if now >= end {
                    self.none = Some((since, true));
                    self.due = now.saturating_add(POLL_US);
                    Some(Seen::GaveUp)
                } else {
                    self.due = now.saturating_add(RETRY_US).min(end);
                    None
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MS: u64 = 1_000;

    /// Runs the tracker from `start` to `end` against `console(now)`, querying whenever one is due and waking it at
    /// each time in `wakes`; returns every change with the time it was seen.
    fn run(
        t: &mut Tracker,
        start: u64,
        end: u64,
        wakes: &[u64],
        console: impl Fn(u64) -> Option<u32>,
    ) -> Vec<(u64, Seen)> {
        let mut seen = Vec::new();
        let mut now = start;
        while now <= end {
            if wakes.contains(&now) {
                t.wake();
            }
            if t.next_query(now) == 0
                && let Some(s) = t.on_query(now, console(now))
            {
                seen.push((now, s));
            }
            let next_wake = wakes.iter().copied().filter(|&w| w > now).min();
            let step = t.next_query(now).max(1);
            now = next_wake.map_or(now + step, |w| w.min(now + step));
        }
        seen
    }

    #[test]
    fn none_is_retried_every_300_ms_and_gives_up_at_30_s() {
        let mut t = Tracker::new(0);
        assert_eq!(t.next_query(0), 0);
        assert_eq!(t.on_query(0, None), Some(Seen::NoneYet { since: 0 }));
        let mut now = 0;
        let mut gave_up = None;
        while gave_up.is_none() && now < 2 * GIVE_UP_US {
            assert_eq!(t.next_query(now), RETRY_US, "at {now}");
            now += RETRY_US;
            assert_eq!(t.next_query(now), 0);
            match t.on_query(now, None) {
                None => {}
                Some(Seen::GaveUp) => gave_up = Some(now),
                other => panic!("{other:?} at {now}"),
            }
        }
        assert_eq!(gave_up, Some(GIVE_UP_US));
        assert_eq!(GIVE_UP_US / RETRY_US, 100);
        // Given up once; the run goes on at the poll period and reports nothing more.
        assert_eq!(t.next_query(now), POLL_US);
        assert_eq!(t.on_query(now + POLL_US, None), None);
    }

    #[test]
    fn a_new_id_after_none_is_moved_not_a_fresh_console() {
        let mut t = Tracker::new(0);
        assert_eq!(t.on_query(0, Some(1)), Some(Seen::Console(1)));
        assert_eq!(
            t.on_query(POLL_US, None),
            Some(Seen::NoneYet { since: POLL_US })
        );
        assert_eq!(t.on_query(POLL_US + RETRY_US, None), None);
        assert_eq!(
            t.on_query(POLL_US + 2 * RETRY_US, Some(2)),
            Some(Seen::Moved { from: 1, to: 2 })
        );
        // And after giving up, too.
        let mut t = Tracker::new(0);
        assert_eq!(t.on_query(0, Some(1)), Some(Seen::Console(1)));
        assert_eq!(t.on_query(1, None), Some(Seen::NoneYet { since: 1 }));
        assert_eq!(t.on_query(1 + GIVE_UP_US, None), Some(Seen::GaveUp));
        assert_eq!(
            t.on_query(1 + GIVE_UP_US + POLL_US, Some(3)),
            Some(Seen::Moved { from: 1, to: 3 })
        );
    }

    #[test]
    fn the_same_id_again_reports_nothing() {
        let mut t = Tracker::new(0);
        assert_eq!(t.on_query(0, Some(1)), Some(Seen::Console(1)));
        assert_eq!(t.next_query(0), POLL_US);
        for k in 1..=10 {
            assert_eq!(t.on_query(k * POLL_US, Some(1)), None);
        }
    }

    #[test]
    fn a_wake_makes_the_next_query_due_now() {
        let mut t = Tracker::new(0);
        assert_eq!(t.on_query(0, Some(1)), Some(Seen::Console(1)));
        assert_eq!(t.next_query(10 * MS), POLL_US - 10 * MS);
        t.wake();
        assert_eq!(t.next_query(10 * MS), 0);
        assert_eq!(
            t.on_query(10 * MS, Some(2)),
            Some(Seen::Moved { from: 1, to: 2 })
        );
        assert_eq!(t.next_query(10 * MS), POLL_US);
        // During a run of None too.
        assert_eq!(
            t.on_query(20 * MS, None),
            Some(Seen::NoneYet { since: 20 * MS })
        );
        t.wake();
        assert_eq!(t.next_query(20 * MS), 0);
    }

    #[test]
    fn with_no_wake_a_change_is_seen_within_3_s() {
        // The console moves from 1 to 2 at every offset into the poll period; no control arrives.
        for change in (0..=POLL_US)
            .step_by(250 * MS as usize)
            .map(|o| 10 * POLL_US + o)
        {
            let mut t = Tracker::new(0);
            let seen = run(&mut t, 0, change + 2 * POLL_US, &[], |now| {
                Some(if now < change { 1 } else { 2 })
            });
            assert_eq!(seen[0], (0, Seen::Console(1)));
            let (at, s) = seen[1];
            assert_eq!(s, Seen::Moved { from: 1, to: 2 });
            assert!(
                at - change <= POLL_US,
                "seen {} µs after the change",
                at - change
            );
            assert_eq!(seen.len(), 2);
        }
        // A wake is seen at once.
        let mut t = Tracker::new(0);
        let change = 10 * POLL_US + 7 * MS;
        let seen = run(&mut t, 0, change + POLL_US, &[change], |now| {
            Some(if now < change { 1 } else { 2 })
        });
        assert_eq!(seen[1], (change, Seen::Moved { from: 1, to: 2 }));
    }

    #[test]
    fn none_then_the_same_id_is_not_a_move() {
        let mut t = Tracker::new(0);
        assert_eq!(t.on_query(0, Some(4)), Some(Seen::Console(4)));
        assert_eq!(
            t.on_query(POLL_US, None),
            Some(Seen::NoneYet { since: POLL_US })
        );
        assert_eq!(
            t.on_query(POLL_US + RETRY_US, Some(4)),
            Some(Seen::Console(4))
        );
        assert_eq!(t.next_query(POLL_US + RETRY_US), POLL_US);
        assert_eq!(t.on_query(2 * POLL_US + RETRY_US, Some(4)), None);
    }
}
