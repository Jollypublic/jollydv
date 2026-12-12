//! The followed desktops and the input desktop's reports.
//!
//! No OS call. [`FOLLOWED`] is the set [`crate::follower::Follower`] is built with in place of
//! `["Default"]`: the three desktops Microsoft documents for `WinSta0`. [`kind_of`] maps a name to its
//! [`Kind`]; [`Reporter`] decides which follower steps the agent reports to `jdvd` as `input_desktop`. Names compare
//! case-sensitively, as the follower's do: any other spelling is `Other`.

use crate::probe::Code;
use crate::sas_plan::Kind;

const DEFAULT: &str = "Default";
const WINLOGON: &str = "Winlogon";
/// The screen saver's desktop, as Microsoft's Desktops page writes it; the name the system uses is what PA-11 prints.
// gate: PA-11: spelling unconfirmed
pub const SCREEN_SAVER: &str = "ScreenSaver";

/// The desktops the capture and input threads follow.
pub const FOLLOWED: [&str; 3] = [DEFAULT, WINLOGON, SCREEN_SAVER];

/// The kind of the desktop named `name`.
pub fn kind_of(name: &str) -> Kind {
    match name {
        DEFAULT => Kind::Default,
        WINLOGON => Kind::Secure,
        SCREEN_SAVER => Kind::ScreenSaver,
        _ => Kind::Other,
    }
}

/// Which input desktop names are reported: the first, and each that differs from the last one reported.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Reporter {
    last: Option<String>,
}

impl Reporter {
    pub fn new() -> Self {
        Self::default()
    }

    /// One follower step's read of the input desktop. A failed read reports nothing and keeps the last name.
    pub fn on_name<'a>(&mut self, name: Result<&'a str, Code>) -> Option<(Kind, &'a str)> {
        let name = name.ok()?;
        if self.last.as_deref() == Some(name) {
            return None;
        }
        self.last = Some(name.to_owned());
        Some((kind_of(name), name))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::follower::{Action, Follower, Step, Why};

    const ACCESS_DENIED: Code = Code::Win32(5);
    const OTHER: Action = Action::Wait(Why::OtherDesktop);

    /// A follower on `FOLLOWED` that has settled on `Default`.
    fn on_default() -> Follower {
        let mut f = Follower::new(&FOLLOWED);
        assert_eq!(f.step(Some(DEFAULT), Ok(DEFAULT)).action, Action::Stay);
        f
    }

    fn step(action: Action, released: bool) -> Step {
        Step { action, released }
    }

    #[test]
    fn winlogon_attaches_and_releases_keys() {
        let mut f = on_default();
        assert_eq!(
            f.step(Some(DEFAULT), Ok("Winlogon")),
            step(Action::Attach, true)
        );
        assert_eq!(
            f.step(Some("Winlogon"), Ok("Winlogon")),
            step(Action::Stay, false)
        );
        assert_eq!(kind_of("Winlogon"), Kind::Secure);
    }

    #[test]
    fn back_to_default_attaches_and_releases_keys() {
        let mut f = on_default();
        f.step(Some(DEFAULT), Ok("Winlogon"));
        assert_eq!(
            f.step(Some("Winlogon"), Ok("Default")),
            step(Action::Attach, true)
        );
        assert_eq!(
            f.step(Some("Default"), Ok("Default")),
            step(Action::Stay, false)
        );
        assert_eq!(kind_of("Default"), Kind::Default);
    }

    #[test]
    fn the_screen_saver_desktop_attaches() {
        let mut f = on_default();
        assert_eq!(
            f.step(Some(DEFAULT), Ok(SCREEN_SAVER)),
            step(Action::Attach, true)
        );
        assert_eq!(kind_of(SCREEN_SAVER), Kind::ScreenSaver);
    }

    #[test]
    fn an_unknown_name_waits_as_other_desktop() {
        let mut f = on_default();
        assert_eq!(f.step(Some(DEFAULT), Ok("Disconnect")), step(OTHER, true));
        assert_eq!(f.step(Some(DEFAULT), Ok("Disconnect")), step(OTHER, false));
        assert_eq!(kind_of("Disconnect"), Kind::Other);
        assert_eq!(kind_of(""), Kind::Other);
    }

    #[test]
    fn winlogon_in_lower_case_is_other() {
        let mut f = on_default();
        assert_eq!(f.step(Some(DEFAULT), Ok("winlogon")), step(OTHER, true));
        let screen_saver = SCREEN_SAVER.to_lowercase();
        for name in ["winlogon", "WINLOGON", "default", &screen_saver] {
            assert_eq!(kind_of(name), Kind::Other, "{name}");
        }
    }

    #[test]
    fn the_same_name_twice_reports_once() {
        let mut r = Reporter::new();
        assert_eq!(r.on_name(Ok("Default")), Some((Kind::Default, "Default")));
        assert_eq!(r.on_name(Ok("Default")), None);
        assert_eq!(r.on_name(Ok("Winlogon")), Some((Kind::Secure, "Winlogon")));
        assert_eq!(r.on_name(Ok("Winlogon")), None);
        assert_eq!(
            r.on_name(Ok("Disconnect")),
            Some((Kind::Other, "Disconnect"))
        );
        assert_eq!(r.on_name(Ok("Default")), Some((Kind::Default, "Default")));
    }

    #[test]
    fn a_failed_read_reports_nothing() {
        let mut r = Reporter::new();
        assert_eq!(r.on_name(Err(ACCESS_DENIED)), None);
        assert_eq!(r.on_name(Ok("Winlogon")), Some((Kind::Secure, "Winlogon")));
        assert_eq!(r.on_name(Err(ACCESS_DENIED)), None);
        // The failure kept the last name: the same name again is no change.
        assert_eq!(r.on_name(Ok("Winlogon")), None);
        let mut f = on_default();
        let failed = step(Action::Wait(Why::Failed(ACCESS_DENIED)), false);
        assert_eq!(f.step(Some(DEFAULT), Err(ACCESS_DENIED)), failed);
    }
}
