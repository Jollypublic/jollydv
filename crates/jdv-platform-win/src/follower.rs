//! The desktop follower.
//!
//! No OS call. Before each duplication, capture attempt or input batch, the caller reads the calling thread's desktop
//! name and the input desktop's (through [`crate::desktop::Desktop`] on Windows) and feeds both to
//! [`Follower::step`], which says whether to stay, attach or wait. Names are the desktop's own (`UOI_NAME`, e.g.
//! `Default`, `Winlogon`), without the window station.
//!
//! Names compare case-sensitively. That is the harmless side: a false difference costs one
//! attach to the same desktop, while a false match would skip one. For the same reason a return to an allowed desktop
//! from another one attaches even when the thread's name already matches: the thread never left `Default` while the
//! input was on Winlogon, but the capture thread needs the cue to create its duplication again (a step precedes each
//! creation), and one attach to the same desktop costs nothing.

use crate::probe::Code;

/// Why the follower waits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Why {
    /// The input desktop is not one this follower may attach to (capture reports `other_desktop`; input is dropped).
    OtherDesktop,
    /// A desktop call failed with this code; the thread stays where it was.
    Failed(Code),
}

/// What the caller does before its next creation, attempt or batch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    /// The thread is on the input desktop already.
    Stay,
    /// Attach the thread to the input desktop.
    Attach,
    /// Neither capture nor inject; look again later (capture on its retry schedule).
    Wait(Why),
}

/// One step's result.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Step {
    pub action: Action,
    /// The input desktop differs from the last one seen: release held keys and buttons and cancel repeat.
    pub released: bool,
}

/// Follows the input desktop over the desktops it is allowed to attach to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Follower {
    allowed: Vec<String>,
    /// The input desktop the last successful read named.
    last: Option<String>,
}

impl Follower {
    /// A follower that attaches only to the desktops in `allowed`: `["Default"]`, or `followed_desktops::FOLLOWED`.
    pub fn new(allowed: &[&str]) -> Self {
        Self {
            allowed: allowed.iter().map(|&name| name.to_owned()).collect(),
            last: None,
        }
    }

    /// One step: `thread` is the calling thread's desktop name, if known; `input` the input desktop's name, or the
    /// code of the desktop call that failed.
    pub fn step(&mut self, thread: Option<&str>, input: Result<&str, Code>) -> Step {
        let input = match input {
            Ok(name) => name,
            // Nothing was seen, so nothing changed: the last desktop seen and the thread stay as they were.
            Err(code) => {
                return Step {
                    action: Action::Wait(Why::Failed(code)),
                    released: false,
                };
            }
        };
        let released = self.last.as_deref().is_some_and(|last| last != input);
        self.last = Some(input.to_owned());
        let action = if !self.allowed.iter().any(|name| name == input) {
            Action::Wait(Why::OtherDesktop)
        } else if released || thread != Some(input) {
            Action::Attach
        } else {
            Action::Stay
        };
        Step { action, released }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ACCESS_DENIED: Code = Code::Win32(5);

    fn step(action: Action, released: bool) -> Step {
        Step { action, released }
    }

    #[test]
    fn the_same_desktop_stays() {
        let mut f = Follower::new(&["Default"]);
        assert_eq!(
            f.step(Some("Default"), Ok("Default")),
            step(Action::Stay, false)
        );
        assert_eq!(
            f.step(Some("Default"), Ok("Default")),
            step(Action::Stay, false)
        );
    }

    #[test]
    fn a_different_allowed_desktop_attaches() {
        let mut f = Follower::new(&["Default"]);
        assert_eq!(f.step(None, Ok("Default")), step(Action::Attach, false));
        let mut f = Follower::new(&["Default", "Winlogon"]);
        assert_eq!(
            f.step(Some("Default"), Ok("Default")),
            step(Action::Stay, false)
        );
        assert_eq!(
            f.step(Some("Default"), Ok("Winlogon")),
            step(Action::Attach, true)
        );
        assert_eq!(
            f.step(Some("Winlogon"), Ok("Winlogon")),
            step(Action::Stay, false)
        );
    }

    #[test]
    fn winlogon_waits_as_other_desktop_and_releases_keys() {
        let mut f = Follower::new(&["Default"]);
        f.step(Some("Default"), Ok("Default"));
        let other = Action::Wait(Why::OtherDesktop);
        assert_eq!(f.step(Some("Default"), Ok("Winlogon")), step(other, true));
        // Still on Winlogon: still waiting, and nothing more to release.
        assert_eq!(f.step(Some("Default"), Ok("Winlogon")), step(other, false));
    }

    #[test]
    fn back_to_default_attaches_again() {
        let mut f = Follower::new(&["Default"]);
        f.step(Some("Default"), Ok("Default"));
        f.step(Some("Default"), Ok("Winlogon"));
        assert_eq!(
            f.step(Some("Default"), Ok("Default")),
            step(Action::Attach, true)
        );
        assert_eq!(
            f.step(Some("Default"), Ok("Default")),
            step(Action::Stay, false)
        );
    }

    #[test]
    fn a_failed_open_waits_and_keeps_the_thread_where_it_was() {
        let mut f = Follower::new(&["Default"]);
        f.step(Some("Default"), Ok("Default"));
        let failed = Action::Wait(Why::Failed(ACCESS_DENIED));
        assert_eq!(
            f.step(Some("Default"), Err(ACCESS_DENIED)),
            step(failed, false)
        );
        // The failure changed nothing: the same desktop afterwards stays and releases nothing.
        assert_eq!(
            f.step(Some("Default"), Ok("Default")),
            step(Action::Stay, false)
        );
        // A failure between two different desktops still releases once the new one is seen.
        f.step(Some("Default"), Err(ACCESS_DENIED));
        let other = Action::Wait(Why::OtherDesktop);
        assert_eq!(f.step(Some("Default"), Ok("Winlogon")), step(other, true));
    }

    #[test]
    fn names_differing_only_in_case_are_different() {
        let mut f = Follower::new(&["Default"]);
        let other = Action::Wait(Why::OtherDesktop);
        assert_eq!(f.step(Some("Default"), Ok("default")), step(other, false));
        assert_eq!(
            f.step(Some("default"), Ok("Default")),
            step(Action::Attach, true)
        );
        assert_eq!(
            f.step(Some("DEFAULT"), Ok("Default")),
            step(Action::Attach, false)
        );
    }
}
