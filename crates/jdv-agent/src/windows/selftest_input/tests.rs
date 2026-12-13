use super::*;
use crate::io::Message;
use crate::linux::input::Res;
use jdv_input::sendinput::record::{KEYEVENTF_EXTENDEDKEY, KEYEVENTF_KEYUP, Record, Sent};
use jdv_platform_win::probe::KeyKind;
use std::cell::RefCell;
use std::rc::Rc;
use std::sync::mpsc::{Receiver, RecvTimeoutError};

// The fake clock, in µs, which `wait` and `Late` move on: each test runs on a thread of its own.
thread_local!(static NOW: std::cell::Cell<u64> = const { std::cell::Cell::new(0) });

fn now() -> u64 {
    NOW.get()
}

/// The loop's clock over the fake one: each wait ends at its due time, `0` µs late.
struct Late(u64);

impl LoopClock for Late {
    fn now_us(&mut self) -> u64 {
        now()
    }
    fn recv_until(&mut self, _: &Receiver<Message>, due: u64) -> Result<Message, RecvTimeoutError> {
        self.sleep_until(due);
        Err(RecvTimeoutError::Timeout)
    }
    fn sleep_until(&mut self, due: u64) {
        NOW.set(now().max(due) + self.0);
    }
}

/// The fake box's virtual keys.
const VKS: [(&str, u16); 13] = [
    ("Pause", VK_PAUSE),
    ("NumLock", VK_NUMLOCK),
    ("NumpadEqual", 0x0C),
    ("PrintScreen", VK_SNAPSHOT),
    ("CapsLock", VK_CAPITAL),
    ("AltRight", VK_RMENU),
    ("ControlLeft", VK_LCONTROL),
    ("Escape", 0x1B),
    ("KeyA", 0x41),
    ("KeyQ", 0x51),
    ("KeyZ", 0x5A),
    ("ShiftLeft", 0xA0),
    ("MetaLeft", 0x5B),
];

/// The fake box: the keys down; the NumLock and CapsLock toggles, flipped by a key-down when
/// `locks`; with `altgr`, right Alt adds left Control, left down when `sticky`; the pointer
/// read `off` from where it was sent; and what the window read, Pause as `pause` when set. A
/// `blind` reader reads every key up, and an `away` window never takes the foreground.
#[derive(Default)]
struct State {
    down: Vec<u16>,
    toggled: [bool; 2],
    locks: bool,
    altgr: bool,
    sticky: bool,
    blind: bool,
    away: bool,
    pause: Option<u16>,
    to: (i32, i32),
    off: (i32, i32),
    log: Vec<KeyMessage>,
}

impl State {
    fn key(&mut self, vk: u16, down: bool) {
        let kind = if down { KeyKind::Down } else { KeyKind::Up };
        let (scan, extended, previous, time) = (0, false, false, 0);
        self.log.push(KeyMessage {
            kind,
            vk,
            scan,
            extended,
            previous,
            time,
        });
        self.down.retain(|&d| d != vk);
        if down {
            self.down.push(vk);
        }
    }
}

struct Inj(Rc<RefCell<State>>);
struct Desk(Rc<RefCell<State>>);

fn lock_index(vk: u16) -> Option<usize> {
    [VK_NUMLOCK, VK_CAPITAL].iter().position(|&l| l == vk)
}

impl Injector for Inj {
    fn key(&mut self, code: &str, down: bool) -> Result<bool, Box<dyn std::error::Error>> {
        let Some(&(_, vk)) = VKS.iter().find(|k| k.0 == code) else {
            return Ok(false);
        };
        let mut s = self.0.borrow_mut();
        let vk = if vk == VK_PAUSE {
            s.pause.unwrap_or(vk)
        } else {
            vk
        };
        s.key(vk, down);
        match lock_index(vk) {
            Some(i) if s.locks && down => s.toggled[i] ^= true,
            _ => {}
        }
        if vk == VK_RMENU && s.altgr && (down || !s.sticky) {
            s.key(VK_LCONTROL, down);
        }
        Ok(true)
    }
    fn motion(&mut self, x: i16, y: i16) -> Res {
        self.0.borrow_mut().to = (x.into(), y.into());
        Ok(())
    }
    fn button(&mut self, _: u8, _: bool) -> Res {
        Ok(())
    }
    fn wheel(&mut self, _: i32, _: i32, _: jdv_proto::input::WheelMode) -> Res {
        Ok(())
    }
    fn release_all(&mut self) {
        self.0.borrow_mut().down.clear();
    }
}

impl Bench for Desk {
    fn focus(&self) -> Result<bool, String> {
        Ok(!self.0.borrow().away)
    }
    fn centre(&self) -> Result<(i32, i32), String> {
        Ok((160, 200))
    }
    fn cursor(&self) -> Result<(i32, i32), String> {
        let s = self.0.borrow();
        Ok((s.to.0 + s.off.0, s.to.1 + s.off.1))
    }
    fn messages(&self) -> Vec<KeyMessage> {
        self.0.borrow().log.clone()
    }
    fn read(&self, vk: u16) -> Result<KeyState, String> {
        let s = self.0.borrow();
        let down = !s.blind && s.down.contains(&vk);
        let toggled = lock_index(vk).map(|i| s.toggled[i]);
        Ok(KeyState { down, toggled })
    }
    fn wait(&self, time: Duration) {
        NOW.set(now() + time.as_micros() as u64);
    }
}

fn rig(set: impl FnOnce(&mut State)) -> (Inj, Desk, Rc<RefCell<State>>) {
    let state = Rc::new(RefCell::new(State::default()));
    set(&mut state.borrow_mut());
    (Inj(state.clone()), Desk(state.clone()), state)
}

#[test]
fn a_two_pixel_error_fails_input_pointer() {
    let (mut inj, desk, _) = rig(|s| s.off = (1, -1));
    let got = input_pointer(&mut inj, &desk).to_string();
    let pass = "SELFTEST input-pointer PASS to=160,200 read=161,199 after=0ms";
    assert_eq!(got, pass);
    let (mut inj, desk, _) = rig(|s| s.off = (2, 0));
    let got = input_pointer(&mut inj, &desk).to_string();
    let want = "SELFTEST input-pointer FAIL not within 1 px in 200 ms: to=160,200 read=162,200";
    assert_eq!(got, want);
}

const KEYS: &str = "pause=13/00 numlock=90/00 numpadequal=0c/00 printscreen=2c/00";

#[test]
fn a_changed_lock_state_is_restored_and_reported() {
    let (mut inj, desk, state) = rig(|s| (s.locks, s.toggled) = (true, [false, true]));
    let got = input_key(&mut inj, &desk).to_string();
    let locks = "num=off>on>off caps=on>off>on ralt=alt ctrl=up";
    assert_eq!(got, format!("SELFTEST input-key PASS {KEYS} {locks}"));
    assert_eq!(state.borrow().toggled, [false, true], "put back");
    // A lock key that does not toggle fails the line, naming it.
    let (mut inj, desk, _) = rig(|_| {});
    let got = input_key(&mut inj, &desk).to_string();
    let want = "SELFTEST input-key FAIL NumLock did not toggle: off>off>off";
    assert_eq!(got, want);
}

/// A key the window reads as another virtual key fails the line.
#[test]
fn a_wrong_virtual_key_fails_input_key() {
    let (mut inj, desk, _) = rig(|s| (s.locks, s.pause) = (true, Some(0x45)));
    let got = input_key(&mut inj, &desk).to_string();
    let want = "SELFTEST input-key FAIL Pause read 45/00: pause=45/00 numlock=90/00";
    assert!(got.starts_with(want), "{got}");
}

/// A layout with AltGr adds left Control, which must read up after right
/// Alt's release; a stuck one fails the line and is released.
#[test]
fn altgrs_left_control_is_reported_and_a_stuck_one_released() {
    let (mut inj, desk, _) = rig(|s| (s.locks, s.altgr) = (true, true));
    let got = input_key(&mut inj, &desk).to_string();
    assert!(got.starts_with("SELFTEST input-key PASS"), "{got}");
    assert!(got.ends_with(" ralt=altgr ctrl=up"), "{got}");
    let (mut inj, desk, state) = rig(|s| (s.locks, s.altgr, s.sticky) = (true, true, true));
    let got = input_key(&mut inj, &desk).to_string();
    let want = "SELFTEST input-key FAIL a key stuck after right Alt: ";
    assert!(
        got.starts_with(want) && got.ends_with(" ralt=altgr ctrl=stuck"),
        "{got}"
    );
    assert!(!state.borrow().down.contains(&VK_LCONTROL), "released");
}

/// With the window not in the foreground, no line that types sends a key.
#[test]
fn a_refused_focus_sends_nothing() {
    let (mut inj, desk, state) = rig(|s| s.away = true);
    let why = "FAIL the test window is not the foreground window; no key sent";
    for got in [
        input_key(&mut inj, &desk),
        input_repeat(&mut inj, &desk, &mut Late(0)),
        input_release(&mut inj, &desk),
    ] {
        let name = &got.name;
        assert_eq!(got.to_string(), format!("SELFTEST {name} {why}"));
    }
    assert!(state.borrow().log.is_empty(), "no key sent");
}

#[test]
fn a_reader_that_never_saw_the_keys_down_fails_input_release() {
    let (mut inj, desk, _) = rig(|_| {});
    let got = input_release(&mut inj, &desk).to_string();
    assert_eq!(
        got,
        "SELFTEST input-release PASS down-before=5/5 none-after=0ms"
    );
    let (mut inj, desk, _) = rig(|s| s.blind = true);
    let got = input_release(&mut inj, &desk).to_string();
    let want = "SELFTEST input-release FAIL the reader saw 0 of 5 down: down-before=0/5";
    assert!(got.starts_with(want), "{got}");
}

#[test]
fn a_late_first_repeat_fails_input_repeat() {
    let at = |time| KeyMessage {
        kind: KeyKind::Down,
        vk: 0x41,
        scan: 0x1E,
        extended: false,
        previous: true,
        time,
    };
    let downs = |first| {
        let then = (1..=30).map(move |i| first + i * 50);
        [0, first]
            .into_iter()
            .chain(then)
            .map(at)
            .collect::<Vec<_>>()
    };
    let got = repeated(&downs(500));
    assert_eq!(got, Ok("downs=32 first=500ms rate=20.0/s".into()));
    let got = repeated(&downs(650)).unwrap_err();
    assert!(
        got.starts_with("the first repeat at 650 ms: downs=32"),
        "{got}"
    );
    assert!(repeated(&[at(0)]).is_err());
}

/// The window of the box the real injector types into: each scan-code record it sends is a
/// key message read at the fake clock's time.
struct Window(Rc<RefCell<State>>);

impl jdv_input::sendinput::Sender for Window {
    fn send(&mut self, records: &[Record]) -> Sent {
        for r in records {
            if let &Record::Keyboard { vk, scan, flags } = r {
                let up = flags & KEYEVENTF_KEYUP != 0;
                let kind = if up { KeyKind::Up } else { KeyKind::Down };
                let (scan, extended) = (scan as u8, flags & KEYEVENTF_EXTENDEDKEY != 0);
                let time = (now() / 1_000) as u32;
                self.0.borrow_mut().log.push(KeyMessage {
                    kind,
                    vk,
                    scan,
                    extended,
                    previous: false,
                    time,
                });
            }
        }
        Sent::Sent
    }
}

/// `input-repeat` over the real injector with its repeat timer, woken by the
/// loop's clock, measures the repeat's 500 ms and 20 a second.
#[test]
fn input_repeat_measures_the_real_injectors_timer() {
    let state = Rc::new(RefCell::new(State::default()));
    let desktop = jdv_platform_win::desktop::FakeDesktop::new(r"WinSta0\Default", "Default");
    let screen = || jdv_input::sendinput::pointer::VirtualScreen {
        left: 0,
        top: 0,
        width: 1920,
        height: 1080,
    };
    let sender = Window(state.clone());
    let mut inj = crate::windows::input::WinInput::new(desktop, sender, screen, now);
    let got = input_repeat(&mut inj, &Desk(state), &mut Late(0)).to_string();
    assert_eq!(
        got,
        "SELFTEST input-repeat PASS downs=32 first=500ms rate=20.0/s"
    );
}

/// jdvd relays the lines by name and in this order; an injector that never
/// repeats fails `input-repeat`, its 2 s hold passing on the fake clock; what is held is
/// released at the end, the Control and right Alt that AltGr may leave included.
#[test]
fn the_four_lines_run_in_order() {
    let (mut inj, desk, state) = rig(|s| s.locks = true);
    let got = lines(&mut inj, &desk, &mut Late(0));
    let names: Vec<&str> = got.iter().map(|l| l.name.as_str()).collect();
    assert_eq!(names, NAMES);
    let repeat = got[2].to_string();
    assert_eq!(repeat, "SELFTEST input-repeat FAIL downs=0: no repeat");
    assert!(now() >= HOLD_US, "the hold passed on the fake clock");
    let state = state.borrow();
    assert!(state.down.is_empty(), "everything released");
    let last: Vec<u16> = state.log.iter().rev().take(2).map(|m| m.vk).collect();
    assert_eq!(last, [VK_RMENU, VK_LCONTROL]);
}
