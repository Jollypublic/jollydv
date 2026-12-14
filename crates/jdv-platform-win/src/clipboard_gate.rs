//! The clipboard's gate on a secure desktop and a locked console (ADR-004
//! Amendment 2 rule 1 and its lock clause, #1828).
//!
//! No OS call. Every decision takes [`At`]: the input desktop's [`Kind`] and the console's [`LockState`], the flag
//! asked at that decision, never tracked. Only `Default` with `Unlocked` lets anything cross; an `Unknown` flag, a
//! failed query among them, does not. A dropped update is gone: the gate keeps no update, so neither a
//! switch back nor an unlock offers anything. The one thing it holds is a paste accepted and not yet pressed, which
//! a switch off `Default`, or a flag read just before the press that is not `Unlocked`, ends as "not owned".
// gate: PA-47, PA-50
// If a check contradicts a reason given here, the decision is reopened before anything rests on it.
// (ADR-004 Amendment 2)

use crate::clipboard_text::is_offered;
use crate::lock_plan::LockState;
use crate::sas_plan::Kind;

/// Where a decision is taken: the input desktop's kind and the lock flag read for it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct At {
    pub kind: Kind,
    pub lock: LockState,
}

impl At {
    /// Whether anything may cross here.
    pub fn crosses(self) -> bool {
        self.kind == Kind::Default && self.lock == LockState::Unlocked
    }
}

/// What becomes of a clipboard update the agent heard.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Update {
    /// Offer it to the client.
    Offer,
    /// Drop it, for good: nothing offers it later.
    Drop,
}

/// A `clipboard_data` the agent takes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Accept;

/// A paste whose Ctrl+V may be pressed now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Press;

/// The existing "not owned" outcome: nothing taken, nothing pressed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NotOwned;

/// The gate of one agent's clipboard bridge.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Gate {
    /// A paste was accepted and its Ctrl+V not yet pressed.
    pending: bool,
}

impl Gate {
    pub fn new() -> Self {
        Self::default()
    }

    /// An update heard: offered when [`offer`] passes it (not the agent's own write, on `Default`) and
    /// the flag reads unlocked; dropped otherwise.
    pub fn on_update(&self, owner_is_self: bool, at: At) -> Update {
        // `offer` asks only whether the desktop is `Default`; no other kind's name is needed.
        let desktop = if at.kind == Kind::Default {
            "Default"
        } else {
            ""
        };
        if is_offered(owner_is_self, desktop) && at.crosses() {
            Update::Offer
        } else {
            Update::Drop
        }
    }

    /// Every arriving `clipboard_data`, a paste or not. `paste` is the chunk's `paste` key (spec/protocol.md §4.3): an
    /// accepted paste waits for [`Gate::before_press`]. A new chunk replaces any paste still waiting.
    pub fn on_data(&mut self, at: At, paste: bool) -> Result<Accept, NotOwned> {
        let crosses = at.crosses();
        self.pending = crosses && paste;
        if crosses { Ok(Accept) } else { Err(NotOwned) }
    }

    /// Asked just before Ctrl+V: pressed only for a paste still waiting, with the flag read now unlocked on
    /// `Default`. Either answer ends the paste.
    pub fn before_press(&mut self, at: At) -> Result<Press, NotOwned> {
        let pending = std::mem::take(&mut self.pending);
        if pending && at.crosses() {
            Ok(Press)
        } else {
            Err(NotOwned)
        }
    }

    /// The input desktop changed to `kind`. A switch off `Default` ends a waiting paste as "not owned"; nothing is
    /// ever offered here.
    pub fn on_switch(&mut self, kind: Kind) -> Option<NotOwned> {
        if kind == Kind::Default || !self.pending {
            return None;
        }
        self.pending = false;
        Some(NotOwned)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const OPEN: At = At {
        kind: Kind::Default,
        lock: LockState::Unlocked,
    };
    const NOT_DEFAULT: [Kind; 3] = [Kind::Secure, Kind::ScreenSaver, Kind::Other];

    fn on(kind: Kind) -> At {
        At {
            kind,
            lock: LockState::Unlocked,
        }
    }

    fn locked(lock: LockState) -> At {
        At {
            kind: Kind::Default,
            lock,
        }
    }

    /// A gate holding a paste accepted on an unlocked `Default`.
    fn accepted() -> Gate {
        let mut g = Gate::new();
        assert_eq!(g.on_data(OPEN, true), Ok(Accept));
        g
    }

    #[test]
    fn an_update_on_default_is_offered() {
        assert_eq!(Gate::new().on_update(false, OPEN), Update::Offer);
    }

    #[test]
    fn the_agents_own_write_is_not_offered() {
        assert_eq!(Gate::new().on_update(true, OPEN), Update::Drop);
    }

    #[test]
    fn an_update_heard_on_a_secure_desktop_is_dropped_for_good() {
        let mut g = Gate::new();
        assert_eq!(g.on_update(false, on(Kind::Secure)), Update::Drop);
        assert_eq!(g.on_switch(Kind::Default), None);
        // The next update is the next change, not the dropped one: the gate has nothing to give back.
        assert_eq!(g, Gate::new());
    }

    #[test]
    fn a_switch_back_to_default_offers_nothing() {
        let mut g = Gate::new();
        assert_eq!(g.on_update(false, on(Kind::Secure)), Update::Drop);
        assert_eq!(g.on_switch(Kind::Secure), None);
        assert_eq!(g.on_switch(Kind::Default), None);
        let mut g = accepted();
        assert_eq!(g.on_switch(Kind::Default), None);
    }

    #[test]
    fn data_on_a_secure_desktop_is_not_owned() {
        let mut g = Gate::new();
        for paste in [true, false] {
            assert_eq!(g.on_data(on(Kind::Secure), paste), Err(NotOwned));
            assert_eq!(g.before_press(on(Kind::Secure)), Err(NotOwned));
        }
        // Nothing was accepted, so nothing is pressed once back on `Default` either.
        assert_eq!(g.on_data(on(Kind::Secure), true), Err(NotOwned));
        assert_eq!(g.before_press(OPEN), Err(NotOwned));
        assert_eq!(g.on_data(OPEN, false), Ok(Accept));
    }

    #[test]
    fn a_paste_accepted_on_default_is_not_pressed_after_a_switch() {
        let mut g = accepted();
        assert_eq!(g.on_switch(Kind::Secure), Some(NotOwned));
        assert_eq!(g.on_switch(Kind::Default), None);
        assert_eq!(g.before_press(OPEN), Err(NotOwned));
        let mut g = accepted();
        assert_eq!(g.before_press(OPEN), Ok(Press));
        assert_eq!(g.before_press(OPEN), Err(NotOwned));
    }

    #[test]
    fn the_screen_saver_and_other_kinds_count_as_not_default() {
        for kind in NOT_DEFAULT {
            let mut g = Gate::new();
            assert_eq!(g.on_update(false, on(kind)), Update::Drop, "{kind:?}");
            assert_eq!(g.on_data(on(kind), true), Err(NotOwned), "{kind:?}");
            let mut g = accepted();
            assert_eq!(g.before_press(on(kind)), Err(NotOwned), "{kind:?}");
            let mut g = accepted();
            assert_eq!(g.on_switch(kind), Some(NotOwned), "{kind:?}");
        }
    }

    #[test]
    fn a_switch_with_no_paste_pending_reports_nothing() {
        let mut g = Gate::new();
        assert_eq!(g.on_switch(Kind::Secure), None);
        // Data that is no paste leaves nothing to end.
        assert_eq!(g.on_data(OPEN, false), Ok(Accept));
        assert_eq!(g.on_switch(Kind::Secure), None);
        // A paste already pressed neither.
        let mut g = accepted();
        assert_eq!(g.before_press(OPEN), Ok(Press));
        assert_eq!(g.on_switch(Kind::ScreenSaver), None);
    }

    #[test]
    fn a_locked_default_lets_nothing_cross() {
        let at = locked(LockState::Locked);
        let mut g = Gate::new();
        assert_eq!(g.on_update(false, at), Update::Drop);
        assert_eq!(g.on_data(at, true), Err(NotOwned));
        assert_eq!(g.on_data(at, false), Err(NotOwned));
        assert_eq!(g.before_press(at), Err(NotOwned));
        // An unlock is no clipboard change: nothing is offered and nothing pressed.
        assert_eq!(g.on_switch(Kind::Default), None);
        assert_eq!(g.before_press(OPEN), Err(NotOwned));
    }

    #[test]
    fn an_unknown_lock_state_lets_nothing_cross() {
        for kind in [Kind::Default, Kind::Secure] {
            let at = At {
                kind,
                lock: LockState::Unknown,
            };
            let mut g = Gate::new();
            assert_eq!(g.on_update(false, at), Update::Drop, "{kind:?}");
            assert_eq!(g.on_data(at, true), Err(NotOwned), "{kind:?}");
            let mut g = accepted();
            assert_eq!(g.before_press(at), Err(NotOwned), "{kind:?}");
        }
    }

    #[test]
    fn a_lock_before_the_press_ends_the_paste() {
        let mut g = accepted();
        // The lock passed through `Winlogon` unseen: no switch was heard, the flag read before the press catches it.
        assert_eq!(g.before_press(locked(LockState::Locked)), Err(NotOwned));
        // Ended, not deferred: an unlock afterwards presses nothing.
        assert_eq!(g.before_press(OPEN), Err(NotOwned));
        assert_eq!(g.on_switch(Kind::Secure), None);
    }
}
