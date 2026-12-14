use super::*;
use jdv_input::sendinput::FakeSender;
use jdv_input::sendinput::record::{
    KEYEVENTF_KEYUP, KEYEVENTF_SCANCODE, MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_LEFTUP,
};
use jdv_platform_win::desktop::{FOLLOW_RIGHTS, FakeDesktop, Rights};

use crate::agent_loop::InputDesktops;
use std::cell::Cell;

// The fake clock, in µs: each test runs on a thread of its own.
thread_local!(static NOW: Cell<u64> = const { Cell::new(0) });

fn now() -> u64 {
    NOW.get()
}

fn at(ms: u64) {
    NOW.set(ms * 1_000);
}

/// The platform's fake, but the input desktop may switch between the follower's read and
/// the attach's open: `input_name` gives `named`; `attach` opens `inner`'s input.
struct Desk {
    named: String,
    inner: FakeDesktop,
}

impl Desktop for Desk {
    fn input_name(&self) -> std::io::Result<String> {
        Ok(self.named.clone())
    }
    fn attach_with(&self, rights: Rights) -> std::io::Result<String> {
        self.inner.attach_with(rights)
    }
    fn thread_name(&self) -> std::io::Result<String> {
        self.inner.thread_name()
    }
}

fn screen() -> VirtualScreen {
    VirtualScreen {
        left: 0,
        top: 0,
        width: 1920,
        height: 1080,
    }
}

/// The thread on Default, the input on `input`.
fn on(input: &str) -> WinInput<Desk, FakeSender> {
    let (named, inner) = (
        input.to_owned(),
        FakeDesktop::new(r"WinSta0\Default", input),
    );
    WinInput::new(Desk { named, inner }, FakeSender::default(), screen, now)
}

fn set_input(w: &mut WinInput<Desk, FakeSender>, name: &str) {
    w.desktop.named = name.to_owned();
    w.desktop.inner.input = Ok(name.to_owned());
}

fn attaches(w: &WinInput<Desk, FakeSender>) -> usize {
    w.desktop.inner.rights.lock().unwrap().len()
}

fn scan(byte: u16, up: bool) -> Record {
    let flags = KEYEVENTF_SCANCODE | if up { KEYEVENTF_KEYUP } else { 0 };
    Record::Keyboard {
        vk: 0,
        scan: byte,
        flags,
    }
}

/// Asks for the repeat each millisecond over `from..=to`: the times (ms) a batch went out.
fn repeats(w: &mut WinInput<Desk, FakeSender>, from: u64, to: u64) -> Vec<u64> {
    let mut out = vec![];
    for t in from..=to {
        at(t);
        let n = w.sender.batches.len();
        w.repeat();
        if w.sender.batches.len() > n {
            out.push(t);
        }
    }
    out
}

#[test]
fn a_held_letter_repeats_after_500_ms() {
    let mut w = on("Default");
    at(0);
    w.key("KeyA", true).unwrap();
    assert_eq!(w.repeat_due(), Some(500_000));
    assert_eq!(repeats(&mut w, 0, 600), [500, 550, 600]);
    assert!(w.sender.batches.iter().all(|b| *b == [scan(0x1E, false)]));
}

#[test]
fn a_held_shift_does_not() {
    let mut w = on("Default");
    at(0);
    w.key("ShiftLeft", true).unwrap();
    assert_eq!(w.repeat_due(), None);
    assert!(repeats(&mut w, 0, 1_000).is_empty());
}

/// The loop calls `client_alive` for each `client_alive` and each `relayed_frame_ack`.
#[test]
fn repeat_stops_3_s_after_the_last_ack_or_client_alive() {
    let mut w = on("Default");
    at(0);
    w.key("KeyA", true).unwrap();
    assert_eq!(repeats(&mut w, 0, 999).len(), 10);
    at(1_000);
    w.client_alive();
    let r = repeats(&mut w, 1_000, 5_000);
    assert_eq!((r.first(), r.last()), (Some(&1_000), Some(&4_000)));
    assert_eq!(w.repeat_due(), None);
}

#[test]
fn a_repeat_is_not_added_to_the_held_set_twice() {
    let mut w = on("Default");
    at(0);
    w.key("KeyA", true).unwrap();
    assert_eq!(repeats(&mut w, 0, 600).len(), 3);
    let n = w.sender.batches.len();
    w.release_all();
    assert_eq!(w.sender.batches[n..], [vec![scan(0x1E, true)]]);
    assert!(w.held.is_empty());
}

/// `pause`, which detach sends, calls `release_all`.
#[test]
fn pause_cancels_the_repeat() {
    let mut w = on("Default");
    at(0);
    w.key("KeyA", true).unwrap();
    at(400);
    w.release_all();
    assert_eq!(w.repeat_due(), None);
    assert!(repeats(&mut w, 400, 1_500).is_empty());
}

/// A change of input desktop that the fire's follower finds stops the repeat, and the fire
/// is not sent: a key pressed on another desktop doesn't type on Default.
#[test]
fn a_desktop_change_found_at_the_fire_stops_the_repeat() {
    let mut w = on(OTHER);
    at(0);
    w.key("KeyA", true).unwrap();
    set_input(&mut w, "Default");
    assert!(repeats(&mut w, 0, 1_500).is_empty());
    assert_eq!((w.repeat_due(), attaches(&w)), (None, 1));
}

#[test]
fn a_key_on_default_is_injected_by_scan_code() {
    let mut w = on("Default");
    assert!(w.key("KeyA", true).unwrap());
    assert!(w.key("KeyA", false).unwrap());
    let want = [vec![scan(0x1E, false)], vec![scan(0x1E, true)]];
    assert_eq!(w.sender.batches, want);
    assert!(w.held.is_empty());
    assert_eq!(attaches(&w), 0, "the thread was on Default already");
}

#[test]
fn a_key_on_winlogon_is_injected() {
    let desktops = Desktops::default();
    let mut w = on("Winlogon").reporting(desktops.clone());
    assert!(w.key("KeyA", true).unwrap());
    assert_eq!(
        desktops.take(0).as_deref(),
        Some("Winlogon"),
        "the step's read"
    );
    assert_eq!(w.sender.batches, [vec![scan(0x1E, false)]]);
    assert_eq!(*w.desktop.inner.rights.lock().unwrap(), [FOLLOW_RIGHTS]);
    let thread = w.desktop.inner.thread_name().unwrap();
    assert_eq!((thread.as_str(), w.dropped), (r"WinSta0\Winlogon", 0));
}

/// The Ctrl+Alt+Del screen, then Escape: each switch releases what is held and cancels the
/// repeat, before the step from the desktop left and after it on the new one (`Order::Both`).
#[test]
fn held_keys_are_released_into_and_out_of_winlogon() {
    let mut w = on("Default");
    at(0);
    for code in ["ShiftLeft", "KeyA"] {
        w.key(code, true).unwrap();
    }
    set_input(&mut w, "Winlogon");
    w.button(0, true).unwrap();
    let ups = vec![scan(0x1E, true), scan(0x2A, true)];
    let left = |flags| Record::Mouse {
        dx: 0,
        dy: 0,
        data: 0,
        flags,
    };
    let into = [ups.clone(), ups, vec![left(MOUSEEVENTF_LEFTDOWN)]];
    assert_eq!(w.sender.batches[2..], into);
    assert_eq!(w.repeat_due(), None, "the repeat cancelled");
    // On Winlogon a letter is held and repeats; leaving releases it and the button, and
    // cancels the repeat.
    w.key("KeyQ", true).unwrap();
    assert!(w.repeat_due().is_some());
    set_input(&mut w, "Default");
    w.motion(1, 1).unwrap();
    let out = vec![left(MOUSEEVENTF_LEFTUP), scan(0x10, true)];
    assert_eq!(w.sender.batches[6..8], [out.clone(), out]);
    assert_eq!((w.repeat_due(), w.held.is_empty()), (None, true));
    assert_eq!((attaches(&w), w.dropped, w.sender.batches.len()), (2, 0, 9));
}

/// The read says Winlogon, and the attach lands back on Default; the batch
/// is dropped, but the change's releases owed after the step go out where it landed.
#[test]
fn owed_releases_go_out_where_the_attach_lands() {
    let mut w = on("Default");
    w.key("ShiftLeft", true).unwrap();
    w.desktop.named = "Winlogon".to_owned();
    w.key("KeyC", true).unwrap();
    let up = vec![scan(0x2A, true)];
    assert_eq!(w.sender.batches[1..], [up.clone(), up], "before and after");
    assert_eq!((w.dropped, w.held.is_empty()), (1, true));
}

/// A name outside `FOLLOWED`.
const OTHER: &str = "Disconnect";

#[test]
fn input_on_another_desktop_is_dropped_and_counted() {
    let mut w = on(OTHER);
    assert!(w.key("KeyA", true).unwrap());
    w.motion(10, 10).unwrap();
    w.button(0, true).unwrap();
    assert!(w.sender.batches.is_empty());
    assert_eq!((w.dropped, attaches(&w)), (3, 0), "dropped, never attached");
    assert_eq!(w.unsent(), 3, "each counted for the selftest");
    assert!(w.held.is_empty(), "nothing went down, so nothing is held");
}

/// The input desktop switches to another between the
/// follower's read and the attach's open; nothing goes out from the thread there.
#[test]
fn a_switch_during_the_attach_sends_nothing_onto_another_desktop() {
    let mut w = on("Default");
    w.key("ShiftLeft", true).unwrap();
    // The forced re-attach after a short count lands on the other desktop: no retry.
    w.desktop.inner.input = Ok(OTHER.to_owned());
    w.sender.counts.push_back(0);
    w.key("KeyA", true).unwrap();
    // The thread is on the other desktop: Shift's release is not sent from there.
    w.desktop.named = OTHER.to_owned();
    w.key("KeyB", true).unwrap();
    // Back on Default, the attach lands on the other desktop again.
    w.desktop.named = "Default".to_owned();
    w.key("KeyC", true).unwrap();
    assert_eq!(
        w.sender.batches.len(),
        2,
        "Shift's press and KeyA's short one"
    );
    assert_eq!((attaches(&w), w.dropped), (2, 3));
    assert!(w.held.is_empty());
}

#[test]
fn a_short_count_is_retried_once() {
    let mut w = on("Default");
    w.sender.counts.extend([0, 0, 0]);
    assert!(w.key("KeyB", true).unwrap());
    // One send, one re-attach and one retry, then the drop: the key is not held.
    assert_eq!(
        (w.sender.batches.len(), attaches(&w), w.unsent()),
        (2, 1, 1)
    );
    assert!(w.held.is_empty());
    // A retry that goes out sends what was not inserted, and the key is held.
    let mut w = on("Default");
    w.sender.counts.push_back(0);
    assert!(w.key("KeyB", true).unwrap());
    assert_eq!(w.sender.batches.len(), 2);
    assert!(!w.held.is_empty());
}

#[test]
fn a_desktop_change_releases_every_held_key() {
    let mut w = on("Default");
    for code in ["ShiftLeft", "KeyA"] {
        w.key(code, true).unwrap();
    }
    set_input(&mut w, OTHER);
    w.key("KeyC", true).unwrap();
    // Both orders: the releases go out before the step; on another desktop there is no after.
    let ups = vec![scan(0x1E, true), scan(0x2A, true)];
    assert_eq!(w.sender.batches[2..], [ups]);
    assert!(w.held.is_empty());
    assert_eq!(w.dropped, 1);
    // Back on Default: nothing more to release, and the key goes out after the attach.
    set_input(&mut w, "Default");
    w.key("KeyC", true).unwrap();
    assert_eq!(w.sender.batches[3..], [vec![scan(0x2E, false)]]);
}

#[test]
fn detach_releases_buttons_too() {
    let mut w = on("Default");
    w.key("ControlLeft", true).unwrap();
    w.button(0, true).unwrap();
    w.release_all();
    let left = |flags| Record::Mouse {
        dx: 0,
        dy: 0,
        data: 0,
        flags,
    };
    assert_eq!(w.sender.batches[1], [left(MOUSEEVENTF_LEFTDOWN)]);
    let ups = [left(MOUSEEVENTF_LEFTUP), scan(0x1D, true)];
    assert_eq!(w.sender.batches[2], ups);
    assert!(w.held.is_empty());
    w.release_all();
    assert_eq!(w.sender.batches.len(), 3, "nothing held, nothing sent");
}

#[test]
fn an_unknown_code_returns_false() {
    let mut w = on("Default");
    assert!(!w.key("Bogus", true).unwrap());
    assert!(w.sender.batches.is_empty());
}
