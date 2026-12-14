//! `--selftest uac <marker>` (gate PA-39, passed
//! with Alt+Y, #2234). With a consent prompt that the selftest's runner staged, and the path of
//! the marker file its staged program writes: the input desktop reads `Winlogon`, a frame that shows is captured
//! there through the agent's capture, and PA-39's keys, injected through its injector, bring the input desktop back to
//! `Default` with the marker file present. The detail names the step that failed. The line's state, signed in and
//! a prompt staged, is read at its start: outside it, or with no marker path, it is `FAIL not-run`.
//! A marker already present fails it before the keys, and a failure on `Winlogon` dismisses the prompt with Escape.

use std::cell::Cell;
use std::time::Duration;

use jdv_platform_win::desktop::Desktop;
use jdv_platform_win::selftest::Line;

use super::secure_lines::{WINLOGON, on, shows};
use super::{BOUND, Check, line};
use crate::linux::input::Injector;
use crate::windows::source::Dup;

/// PA-39's keys (`uac PASS ... keys=alt+y`): the prompt's "Yes" accelerator, downs then ups.
#[rustfmt::skip]
const KEYS: [(&str, bool); 4] = [("AltLeft", true), ("KeyY", true), ("KeyY", false), ("AltLeft", false)];
/// What a failure sends while the input desktop is `Winlogon`, so that no prompt is left up ("No").
const ESCAPE: [(&str, bool); 2] = [("Escape", true), ("Escape", false)];
/// How long the staged prompt may take to be the input desktop once the line starts.
// draft: the driver stages the prompt before it starts the line
const PROMPT: Duration = Duration::from_secs(5);
/// How long the input desktop may take to read `Default` again after the keys, and then the marker to appear.
// draft: PA-39 printed no time; the staged program writes its marker as it starts
const BACK: Duration = Duration::from_secs(10);
const POLL: Duration = Duration::from_millis(100);

/// The milliseconds until `ready`, polled every `POLL` within `bound`; `None` when it never was.
fn polled(
    bound: Duration,
    mut ready: impl FnMut() -> bool,
    wait: &dyn Fn(Duration),
) -> Option<u128> {
    let polls = bound.as_millis() / POLL.as_millis();
    for i in 0..=polls {
        if ready() {
            return Some(i * POLL.as_millis());
        }
        if i < polls {
            wait(POLL);
        }
    }
    None
}

/// `keys` in order, up to the first down that fails or isn't sent; then whatever is held is released, however
/// they ended. A key-up may be refused once Y's down has approved and the prompt has gone (PA-39): only
/// the downs are judged.
fn press(inj: &mut dyn Injector, keys: &[(&str, bool)]) -> Result<(), String> {
    let mut failed = None;
    for &(code, down) in keys {
        let unsent = inj.unsent();
        let way = if down { "down" } else { "up" };
        failed = match inj.key(code, down) {
            Ok(false) if down => Some(format!("{code} is not a key")),
            Err(e) if down => Some(format!("{code} {way}: {e}")),
            _ if down && inj.unsent() > unsent => Some(format!("{code} {way} was not sent")),
            _ => None,
        };
        if failed.is_some() {
            break;
        }
    }
    inj.release_all();
    failed.map_or(Ok(()), Err)
}

/// The steps over the staged prompt: each failure names its step.
fn steps<D: Desktop, G: Dup>(
    c: &mut Check<D, G>,
    inj: &mut dyn Injector,
    marker: &dyn Fn() -> bool,
    wait: &dyn Fn(Duration),
) -> Result<String, String> {
    let input = |c: &Check<D, G>| c.0.desktop().input_name().map_err(|e| e.to_string());
    if marker() {
        return Err("step marker: present before the keys".into());
    }
    if polled(PROMPT, || input(c).is_ok_and(|n| n == WINLOGON), wait).is_none() {
        let (now, ms) = (input(c).unwrap_or_else(|e| e), PROMPT.as_millis());
        return Err(format!(
            "step winlogon: the input desktop is {now} after {ms}ms"
        ));
    }
    let seen = Cell::new(false);
    let ran = c.steps(BOUND, |f| seen.set(seen.get() || shows(f)), |_| seen.get());
    match ran {
        Ok(true) if on(c) == WINLOGON => {}
        Ok(true) => return Err(format!("step frame: captured on {}", on(c))),
        Ok(false) => return Err("step frame: none that shows in the bound".into()),
        Err(e) => return Err(format!("step frame: {e}")),
    }
    press(inj, &KEYS).map_err(|e| format!("step keys: {e}"))?;
    let back = polled(BACK, || input(c).is_ok_and(|n| n == "Default"), wait);
    let Some(back) = back else {
        let (now, ms) = (input(c).unwrap_or_else(|e| e), BACK.as_millis());
        return Err(format!(
            "step default: the input desktop is {now} after {ms}ms"
        ));
    };
    let Some(after) = polled(BACK, marker, wait) else {
        let ms = BACK.as_millis();
        return Err(format!("step marker: absent {ms}ms after default={back}ms"));
    };
    Ok(format!("keys=alt+y default={back}ms marker={after}ms"))
}

/// `uac`: signed in and given the marker's path, its steps; else `not-run`. A failure that leaves the input
/// desktop on `Winlogon` sends Escape, so no prompt is left up.
fn uac<D: Desktop, G: Dup>(
    c: &mut Check<D, G>,
    signed_in: Result<bool, String>,
    inj: &mut dyn Injector,
    marker: Option<&dyn Fn() -> bool>,
    wait: &dyn Fn(Duration),
) -> Line {
    let not_run = |state: &str, why: &str| line("uac", Err(format!("not-run {state} ({why})")));
    let marker = match (signed_in, marker) {
        (Ok(true), Some(marker)) => marker,
        (Ok(true), None) => return not_run("a consent prompt", "no marker path"),
        (Ok(false), _) => return not_run("signed in", "nobody is"),
        (Err(e), _) => return not_run("signed in", &e),
    };
    let got = steps(c, inj, marker, wait).map_err(|e| {
        let up = c.0.desktop().input_name().is_ok_and(|n| n == WINLOGON);
        match up.then(|| press(inj, &ESCAPE)) {
            Some(Ok(())) => format!("{e}; escape sent"),
            Some(Err(why)) => format!("{e}; escape failed: {why}"),
            None => e,
        }
    });
    line("uac", got)
}

/// `uac` over one capture that follows the input desktop as the agent's does and the agent's injector, for the
/// agent's own session; `marker` is the path the driver gave.
#[cfg(windows)]
pub(super) fn run(marker: Option<&std::path::Path>) -> Line {
    use jdv_platform_win::console_query::{ConsoleQuery, Win32Console};
    use jdv_platform_win::session_state::{SessionState, Win32SessionState};
    let session = Win32Console.session_of(std::process::id());
    let session = session.map_err(|e| format!("the agent's session: {e}"));
    let query = |s| {
        Win32SessionState
            .query(s)
            .map_err(|code| format!("the session's state: {code}"))
    };
    let signed_in = session.and_then(query).map(|console| console.signed_in);
    let present = marker.map(|path| move || path.exists());
    let present = present.as_ref().map(|f| f as &dyn Fn() -> bool);
    let mut c = Check::new(jdv_platform_win::desktop::Win32Desktop, None);
    let inj = &mut crate::windows::input::win32();
    uac(&mut c, signed_in, inj, present, &std::thread::sleep)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    use std::io;
    use std::rc::Rc;

    use jdv_capture::dxgi::damage::{Info, Win32Rect};
    use jdv_capture::dxgi::{Failure, frame::Raw};
    use jdv_platform_win::desktop::Rights;
    use jdv_proto::input::WheelMode;

    use crate::linux::input::Res;

    /// The prompt is up once `late` reads have passed and while the cell holds true: the input desktop is then
    /// `Winlogon`, else `Default`. An attach puts the thread on the input desktop.
    struct Prompt(Rc<Cell<bool>>, Cell<&'static str>, Cell<u32>);
    #[rustfmt::skip]
    impl Desktop for Prompt {
        fn input_name(&self) -> io::Result<String> {
            let late = self.2.replace(self.2.get().saturating_sub(1));
            Ok(if self.0.get() && late == 0 { WINLOGON } else { "Default" }.into())
        }
        fn attach_with(&self, _: Rights) -> io::Result<String> {
            let name = self.input_name()?;
            self.1.set(if name == WINLOGON { WINLOGON } else { "Default" });
            Ok(name)
        }
        fn thread_name(&self) -> io::Result<String> { Ok(format!(r"WinSta0\{}", self.1.get())) }
    }

    /// What Y's down does: it approves the prompt, whose program writes the marker (`Approves`), or approves and
    /// no marker comes (`Silent`); the prompt stays open (`Ignored`); its batch is dropped, as the real injector
    /// drops one on a desktop it can't reach (`Dropped`); or the call fails (`Fails`).
    #[derive(Clone, Copy, PartialEq)]
    enum Y {
        Approves,
        Silent,
        Ignored,
        Dropped,
        Fails,
    }

    /// The keys pressed and `release_all`, in order; the prompt, the marker the program writes, and the unsent.
    struct Keys(Rc<Cell<bool>>, Rc<Cell<bool>>, Y, Vec<String>, u64);
    #[rustfmt::skip]
    impl Injector for Keys {
        fn key(&mut self, code: &str, down: bool) -> Result<bool, Box<dyn std::error::Error>> {
            self.3.push(format!("{code} {}", if down { "down" } else { "up" }));
            match (code, down, self.2) {
                ("KeyY", true, Y::Approves) => (self.0.set(false), self.1.set(true)).0,
                ("KeyY", true, Y::Silent) | ("Escape", false, _) => self.0.set(false),
                ("KeyY", true, Y::Dropped) => self.4 += 1,
                ("KeyY", true, Y::Fails) => return Err("SendInput: 5".into()),
                _ => {}
            }
            Ok(true)
        }
        fn motion(&mut self, _: i16, _: i16) -> Res { Ok(()) }
        fn button(&mut self, _: u8, _: bool) -> Res { Ok(()) }
        fn wheel(&mut self, _: i32, _: i32, _: WheelMode) -> Res { Ok(()) }
        fn release_all(&mut self) { self.3.push("release_all".into()); }
        fn unsent(&self) -> u64 { self.4 }
    }

    /// Scripted frames, then time-outs.
    struct Frames(VecDeque<Result<Option<Raw>, Failure>>);
    #[rustfmt::skip]
    impl Dup for Frames {
        fn open(&mut self) -> Result<(), Failure> { Ok(()) }
        fn close(&mut self) {}
        fn next(&mut self) -> Result<Option<Raw>, Failure> { self.0.pop_front().unwrap_or(Ok(None)) }
    }

    /// A 4 x 2 white frame with an update.
    #[rustfmt::skip]
    fn white() -> Result<Option<Raw>, Failure> {
        let (info, dirty) = (Info { last_present_time: 1 }, vec![Win32Rect { left: 0, top: 0, right: 1, bottom: 1 }]);
        Ok(Some(Raw { info, moves: vec![], dirty, width: 4, height: 2, bgra: vec![255; 32], pointer: Default::default() }))
    }

    /// `uac` over a prompt up after `late` reads, Y's down doing `y`, a marker left from before when `stale`.
    fn staged(y: Y, stale: bool, late: u32) -> (String, Vec<String>) {
        let (up, written) = (Rc::new(Cell::new(true)), Rc::new(Cell::new(stale)));
        let desktop = Prompt(Rc::clone(&up), Cell::new("Default"), Cell::new(late));
        let mut c = Check::new(desktop, Frames(vec![white()].into()));
        let mut keys = Keys(up, Rc::clone(&written), y, vec![], 0);
        let present = move || written.get();
        let got = uac(&mut c, Ok(true), &mut keys, Some(&present), &|_| {});
        (got.to_string(), keys.3)
    }

    #[rustfmt::skip]
    const ALT_Y: [&str; 5] = ["AltLeft down", "KeyY down", "KeyY up", "AltLeft up", "release_all"];
    const ESCAPE: [&str; 3] = ["Escape down", "Escape up", "release_all"];
    const PASS: &str = "SELFTEST uac PASS keys=alt+y default=0ms marker=0ms";

    #[test]
    fn a_prompt_left_open_fails_uac_and_names_the_step() {
        let (got, keys) = staged(Y::Ignored, false, 0);
        let want = "SELFTEST uac FAIL step default: the input desktop is Winlogon after 10000ms; escape sent";
        assert_eq!(got, want);
        assert_eq!(
            keys,
            [&ALT_Y[..], &ESCAPE].concat(),
            "PA-39's keys, then the prompt dismissed"
        );
        assert_eq!(
            staged(Y::Approves, false, 0),
            (PASS.into(), ALT_Y.map(String::from).to_vec())
        );
        // The prompt may come up after the line starts.
        assert_eq!(staged(Y::Approves, false, 3).0, PASS);
    }

    #[test]
    fn a_missing_marker_fails_uac() {
        let (got, _) = staged(Y::Silent, false, 0);
        assert_eq!(
            got,
            "SELFTEST uac FAIL step marker: absent 10000ms after default=0ms"
        );
    }

    /// A marker left by an earlier run would pass a prompt the keys never approved.
    #[test]
    fn a_marker_present_before_the_keys_fails_uac() {
        let (got, keys) = staged(Y::Approves, true, 0);
        let want = "SELFTEST uac FAIL step marker: present before the keys; escape sent";
        assert_eq!(
            (got.as_str(), keys),
            (want, ESCAPE.map(String::from).to_vec())
        );
    }

    /// A dropped batch still answers `Ok(true)`, and the step is `keys`, not `default`; Alt is
    /// released however the keys end.
    #[test]
    fn a_dropped_or_failed_key_fails_uac_at_keys_and_releases_alt() {
        let (got, keys) = staged(Y::Dropped, false, 0);
        assert_eq!(
            got,
            "SELFTEST uac FAIL step keys: KeyY down was not sent; escape sent"
        );
        let pressed = ["AltLeft down", "KeyY down", "release_all"];
        assert_eq!(keys, [&pressed[..], &ESCAPE].concat());
        let (got, keys) = staged(Y::Fails, false, 0);
        assert_eq!(
            got,
            "SELFTEST uac FAIL step keys: KeyY down: SendInput: 5; escape sent"
        );
        assert_eq!(keys[..3], pressed);
    }

    #[test]
    fn uac_runs_only_signed_in_with_a_marker_path_and_on_winlogon() {
        let up = Rc::new(Cell::new(false));
        let desktop = Prompt(Rc::clone(&up), Cell::new("Default"), Cell::new(0));
        let mut c = Check::new(desktop, Frames(VecDeque::new()));
        let mut keys = Keys(Rc::clone(&up), Rc::clone(&up), Y::Approves, vec![], 0);
        let (wait, never) = (|_| {}, || false);
        let got = uac(&mut c, Ok(false), &mut keys, Some(&never), &wait).to_string();
        assert_eq!(got, "SELFTEST uac FAIL not-run signed in (nobody is)");
        let got = uac(&mut c, Ok(true), &mut keys, None, &wait).to_string();
        assert_eq!(
            got,
            "SELFTEST uac FAIL not-run a consent prompt (no marker path)"
        );
        let got = uac(&mut c, Ok(true), &mut keys, Some(&never), &wait).to_string();
        let want = "SELFTEST uac FAIL step winlogon: the input desktop is Default after 5000ms";
        assert_eq!(
            (got.as_str(), keys.3.len()),
            (want, 0),
            "nothing pressed on Default"
        );
    }
}
