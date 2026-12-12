//! `--selftest input`: `input-pointer`, `input-key`,
//! `input-repeat` and `input-release`, sent through the agent's own injector (`WinInput`, with its
//! repeat) to a test window on a thread of its own (the probe's `KeyWindow`), and read back through
//! `GetCursorPos`, the window's key messages and a reader on the input desktop. The thread that
//! injects follows the input desktop and owns no window. On Default alone: the Winlogon
//! cases of PA-44 and PA-92 are not run here. Judged on every target over fakes.
//!
//! What it does to the console user's desktop: it moves the pointer and clicks the window's
//! caption; it taps NumLock and CapsLock and puts them back; Print Screen may put a screenshot on
//! the clipboard or open the Snipping Tool, which the Escape after it closes; the Windows key's
//! release may open the Start menu, which Escape closes too. A user who clicks elsewhere during the
//! run takes the keys away from the window, and the lines that need it fail.

use std::ops::RangeInclusive;
use std::sync::mpsc;
use std::time::Duration;

use jdv_platform_win::probe::{KeyMessage, KeyState};
use jdv_platform_win::selftest::Line;

use super::{judged, line};
use crate::control::Clock;
use crate::input::Injector;

/// The lines, in the order they run.
const NAMES: [&str; 4] = [
    "input-pointer",
    "input-key",
    "input-repeat",
    "input-release",
];
/// The pointer's poll: every 10 ms for 200 ms.
const POLL: Duration = Duration::from_millis(10);
const POLLS: u32 = 20;
/// The time given the window to read what was sent, as the probe's `--keys` gives it.
const STEP: Duration = Duration::from_millis(100);
const VK_PAUSE: u16 = 0x13;
const VK_SNAPSHOT: u16 = 0x2C;
const VK_NUMLOCK: u16 = 0x90;
const VK_CAPITAL: u16 = 0x14;
const VK_LCONTROL: u16 = 0xA2;
const VK_RMENU: u16 = 0xA5;
/// `input-release`'s keys (PA-92), the Windows key last, so that no letter is
/// pressed while it is down, which would be a Windows shortcut.
const HELD: [(&str, u16); 5] = [
    ("KeyA", 0x41),
    ("KeyQ", 0x51),
    ("KeyZ", 0x5A),
    ("ShiftLeft", 0xA0),
    ("MetaLeft", 0x5B),
];
/// `input-repeat`'s hold, in µs.
const HOLD_US: u64 = 2_000_000;
/// The repeat's first at 500 ms and 20 a second, with room for the message clock's ticks of
/// about 16 ms.
// draft: SELFTEST input-repeat
const FIRST_MS: RangeInclusive<u32> = 480..=600;
// draft: SELFTEST input-repeat
const RATE: RangeInclusive<f64> = 18.0..=22.0;

/// What the lines read: the test window, the pointer, and key state on the input desktop.
trait Bench {
    /// A click in the window's caption bar; whether it is then the foreground window.
    fn focus(&self) -> Result<bool, String>;
    /// The window's centre, in screen pixels.
    fn centre(&self) -> Result<(i32, i32), String>;
    fn cursor(&self) -> Result<(i32, i32), String>;
    /// Every key message the window has read, in order.
    fn messages(&self) -> Vec<KeyMessage>;
    fn read(&self, vk: u16) -> Result<KeyState, String>;
    fn wait(&self, time: Duration);
}

/// One key event through the injector.
fn press(inj: &mut dyn Injector, code: &str, down: bool) -> Result<(), String> {
    match inj.key(code, down) {
        Ok(true) => Ok(()),
        Ok(false) => Err(format!("{code} is not in the key table")),
        Err(e) => Err(format!("{code}: {e}")),
    }
}

/// `code` pressed and released; the key messages the window read for it.
fn tap(inj: &mut dyn Injector, bench: &dyn Bench, code: &str) -> Result<Vec<KeyMessage>, String> {
    let n = bench.messages().len();
    press(inj, code, true)?;
    press(inj, code, false)?;
    bench.wait(STEP);
    Ok(bench.messages().split_off(n))
}

/// Whether the window is the foreground one, after a click; a FAIL with no key sent when not.
fn focused(bench: &dyn Bench) -> Result<(), String> {
    match bench.focus()? {
        true => Ok(()),
        false => Err("the test window is not the foreground window; no key sent".into()),
    }
}

/// `input-pointer`: an absolute move to the window's centre, read back within 1 px.
fn input_pointer(inj: &mut dyn Injector, bench: &dyn Bench) -> Line {
    let mut run = || -> Result<String, String> {
        let (x, y) = bench.centre()?;
        let small = |v: i32| i16::try_from(v).map_err(|_| format!("the centre {x},{y}"));
        inj.motion(small(x)?, small(y)?)
            .map_err(|e| e.to_string())?;
        let mut read = (0, 0);
        for i in 0..=POLLS {
            read = bench.cursor()?;
            if x.abs_diff(read.0) <= 1 && y.abs_diff(read.1) <= 1 {
                let ms = i * 10;
                return Ok(format!(
                    "to={x},{y} read={},{} after={ms}ms",
                    read.0, read.1
                ));
            }
            bench.wait(POLL);
        }
        let (rx, ry) = read;
        Err(format!(
            "not within 1 px in 200 ms: to={x},{y} read={rx},{ry}"
        ))
    };
    line(NAMES[0], run())
}

/// The first key-down's virtual key, scan code and extended bit, or the first key-up's.
fn seen(got: &[KeyMessage]) -> String {
    let first = got.iter().find(|m| m.down());
    let Some(m) = first.or(got.first()) else {
        return "none".into();
    };
    let (up, e) = (
        if m.down() { "" } else { "up:" },
        if m.extended { "e" } else { "" },
    );
    format!("{up}{:02x}/{:02x}{e}", m.vk, m.scan)
}

/// `code` tapped, and `vk`'s toggle read before, after, and after a second tap that puts it back
/// when it changed (PA-44's lock keys by scan code). Its messages and `<before>><after>><back>`.
fn lock(
    inj: &mut dyn Injector,
    bench: &dyn Bench,
    code: &str,
    vk: u16,
) -> Result<(Vec<KeyMessage>, String), String> {
    let no = || format!("{code}'s toggle was not read");
    let toggled = || bench.read(vk)?.toggled.ok_or_else(no);
    let before = toggled()?;
    let got = tap(inj, bench, code)?;
    let left = |e: String| format!("{e}; {code} may be left toggled");
    let after = toggled().map_err(left)?;
    if after != before {
        tap(inj, bench, code).map_err(left)?;
    }
    let back = toggled().map_err(left)?;
    let word = |on: bool| if on { "on" } else { "off" };
    let said = format!("{}>{}>{}", word(before), word(after), word(back));
    if back != before {
        return Err(format!("{code} was left {}: {said}", word(back)));
    }
    if after == before {
        return Err(format!("{code} did not toggle: {said}"));
    }
    Ok((got, said))
}

/// PA-44's right Alt on Default: right Alt, Q, Q up, right Alt up, after which left Control and
/// right Alt read up. `ralt=altgr` when the layout added its left Control, and whether either is
/// stuck, then released.
fn altgr(inj: &mut dyn Injector, bench: &dyn Bench) -> Result<(String, bool), String> {
    let n = bench.messages().len();
    for (code, down) in [
        ("AltRight", true),
        ("KeyQ", true),
        ("KeyQ", false),
        ("AltRight", false),
    ] {
        press(inj, code, down)?;
    }
    bench.wait(STEP);
    let fake = bench.messages()[n..]
        .iter()
        .any(|m| [0x11, VK_LCONTROL].contains(&m.vk));
    let (ctrl, alt) = (bench.read(VK_LCONTROL)?.down, bench.read(VK_RMENU)?.down);
    for (code, _) in [("ControlLeft", ctrl), ("AltRight", alt)]
        .iter()
        .filter(|k| k.1)
    {
        press(inj, code, false)?;
    }
    let stuck = ctrl || alt;
    let layout = if fake { "altgr" } else { "alt" };
    let state = if stuck { "stuck" } else { "up" };
    Ok((format!("ralt={layout} ctrl={state}"), stuck))
}

/// `input-key` (PA-44 on Default): what the window reads for Pause, NumLock,
/// NumpadEqual and, last, Print Screen; the NumLock and CapsLock toggles, put back; and right Alt.
/// Each key must reach the window; Pause, NumLock and Print Screen as their virtual keys, while
/// NumpadEqual's, which may be `VK_NUMPAD5`, is printed only.
fn input_key(inj: &mut dyn Injector, bench: &dyn Bench) -> Line {
    let mut run = || -> Result<String, String> {
        focused(bench)?;
        let (mut said, mut wrong) = (vec![], None);
        let mut check = |code: &str, want: Option<u16>, got: &[KeyMessage]| {
            let missed = want.is_some_and(|vk| !got.iter().any(|m| m.vk == vk));
            if (got.is_empty() || missed) && wrong.is_none() {
                wrong = Some(format!("{code} read {}", seen(got)));
            }
            said.push(format!("{}={}", code.to_lowercase(), seen(got)));
        };
        check("Pause", Some(VK_PAUSE), &tap(inj, bench, "Pause")?);
        let (got, num) = lock(inj, bench, "NumLock", VK_NUMLOCK)?;
        check("NumLock", Some(VK_NUMLOCK), &got);
        check("NumpadEqual", None, &tap(inj, bench, "NumpadEqual")?);
        let (_, caps) = lock(inj, bench, "CapsLock", VK_CAPITAL)?;
        let (ralt, stuck) = altgr(inj, bench)?;
        // Last, as it may open the Snipping Tool over the window, which Escape closes.
        let print = tap(inj, bench, "PrintScreen")?;
        tap(inj, bench, "Escape")?;
        check("PrintScreen", Some(VK_SNAPSHOT), &print);
        let why = wrong.or_else(|| stuck.then(|| "a key stuck after right Alt".into()));
        let said = said.join(" ");
        judged(why, format!("{said} num={num} caps={caps} {ralt}"))
    };
    line(NAMES[1], run())
}

/// `input-repeat`'s judgement over the window's key-downs of `a`: the first repeat's delay and
/// the rate after it, within `FIRST_MS` and `RATE`.
fn repeated(downs: &[KeyMessage]) -> Result<String, String> {
    let [first, second, .., last] = downs else {
        return Err(format!("downs={}: no repeat", downs.len()));
    };
    let delay = second.time.wrapping_sub(first.time);
    let span = last.time.wrapping_sub(second.time).max(1);
    let rate = (downs.len() - 2) as f64 * 1e3 / f64::from(span);
    let detail = format!("downs={} first={delay}ms rate={rate:.1}/s", downs.len());
    let slow = (!FIRST_MS.contains(&delay)).then(|| format!("the first repeat at {delay} ms"));
    judged(
        slow.or_else(|| (!RATE.contains(&rate)).then(|| "the rate".into())),
        detail,
    )
}

/// `input-repeat`: the window clicked again, `a` held for `HOLD_US` through the injector's repeat
/// timer, woken at each due time by the agent's own `clock`, on a channel nothing is sent on, as
/// the loop waits on jdvd's: on Windows a millisecond timeout on the system tick, so a late wake
/// the loop would have shows in the rate.
fn input_repeat(inj: &mut dyn Injector, bench: &dyn Bench, clock: &mut dyn Clock) -> Line {
    let mut run = || -> Result<String, String> {
        focused(bench)?;
        let (_open, idle) = mpsc::channel();
        let n = bench.messages().len();
        press(inj, "KeyA", true)?;
        let end = clock.now_us() + HOLD_US;
        while clock.now_us() < end {
            let due = inj.repeat_due().unwrap_or(end).min(end);
            let _ = clock.recv_until(&idle, due);
            inj.repeat();
        }
        press(inj, "KeyA", false)?;
        bench.wait(STEP);
        let a = |m: &&KeyMessage| m.down() && m.scan == 0x1E && !m.extended;
        let downs: Vec<KeyMessage> = bench.messages()[n..].iter().filter(a).copied().collect();
        repeated(&downs)
    };
    line(NAMES[2], run())
}

/// `input-release` (PA-92 on Default): the window clicked again, `HELD` pressed and read
/// down, then the forced detach's `release_all`, after which none reads down within 200 ms.
/// Escape then closes the Start menu that the Windows key's release may open.
fn input_release(inj: &mut dyn Injector, bench: &dyn Bench) -> Line {
    let mut run = || -> Result<String, String> {
        focused(bench)?;
        HELD.iter()
            .try_for_each(|&(code, _)| press(inj, code, true))?;
        bench.wait(STEP);
        let downs = || -> Result<usize, String> {
            let mut n = 0;
            for (_, vk) in HELD {
                n += usize::from(bench.read(vk)?.down);
            }
            Ok(n)
        };
        let before = downs()?;
        inj.release_all();
        let mut after = None;
        for i in 0..=POLLS {
            if downs()? == 0 {
                after = Some(i * 10);
                break;
            }
            bench.wait(POLL);
        }
        press(inj, "Escape", true).and_then(|()| press(inj, "Escape", false))?;
        let none = after.map_or("none".into(), |ms| format!("{ms}ms"));
        let detail = format!("down-before={before}/5 none-after={none}");
        let why = (before < HELD.len()).then(|| format!("the reader saw {before} of 5 down"));
        let why = why.or_else(|| {
            after
                .is_none()
                .then(|| "a key read down after 200 ms".into())
        });
        judged(why, detail)
    };
    line(NAMES[3], run())
}

/// Releases what the lines hold however they end, a panic included: the injector's held set,
/// and the left Control and right Alt a layout's AltGr may leave down.
struct Released<'a>(&'a mut dyn Injector);

impl Drop for Released<'_> {
    fn drop(&mut self) {
        self.0.release_all();
        for code in ["ControlLeft", "AltRight"] {
            let _ = self.0.key(code, false);
        }
    }
}

/// The four lines over `inj`, `bench` and the loop's `clock`.
fn lines(inj: &mut dyn Injector, bench: &dyn Bench, clock: &mut dyn Clock) -> Vec<Line> {
    let held = Released(inj);
    let mut lines = vec![input_pointer(held.0, bench), input_key(held.0, bench)];
    lines.extend([
        input_repeat(held.0, bench, clock),
        input_release(held.0, bench),
    ]);
    lines
}

/// The probe's window and reader.
#[cfg(windows)]
struct Win(
    jdv_platform_win::probe::KeyWindow,
    jdv_platform_win::probe::KeyReader,
);

#[cfg(windows)]
impl Bench for Win {
    fn focus(&self) -> Result<bool, String> {
        self.0.focus().map_err(|e| e.to_string())
    }
    fn centre(&self) -> Result<(i32, i32), String> {
        self.0.centre().map_err(|e| e.to_string())
    }
    fn cursor(&self) -> Result<(i32, i32), String> {
        jdv_platform_win::probe::cursor().map_err(|e| e.to_string())
    }
    fn messages(&self) -> Vec<KeyMessage> {
        self.0.messages()
    }
    fn read(&self, vk: u16) -> Result<KeyState, String> {
        self.1.read(vk).map_err(|e| e.to_string())
    }
    fn wait(&self, time: Duration) {
        std::thread::sleep(time);
    }
}

/// The lines over the Win32 injector, from this thread attached to the input desktop, whose
/// desktop the window's thread takes; every line fails, naming why, when either can't be made.
#[cfg(windows)]
pub(super) fn run() -> Vec<Line> {
    use jdv_platform_win::desktop::Desktop;
    use jdv_platform_win::probe::{KeyReader, KeyWindow};
    let attached = jdv_platform_win::desktop::Win32.attach();
    let attached = attached.map_err(|e| format!("the input desktop: {e}"));
    let window = attached.and_then(|_| KeyWindow::start().map_err(|e| format!("the window: {e}")));
    match window {
        Ok(window) => {
            let bench = Win(window, KeyReader::start());
            let clock = &mut crate::control::Monotonic;
            lines(&mut crate::win_input::win32(), &bench, clock)
        }
        Err(e) => NAMES.map(|name| line(name, Err(e.clone()))).to_vec(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::input::Res;
    use crate::io::Message;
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

    impl Clock for Late {
        fn now_us(&mut self) -> u64 {
            now()
        }
        fn recv_until(
            &mut self,
            _: &Receiver<Message>,
            due: u64,
        ) -> Result<Message, RecvTimeoutError> {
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
        let desktop = jdv_platform_win::desktop::Fake::new(r"WinSta0\Default", "Default");
        let screen = || jdv_input::sendinput::pointer::VirtualScreen {
            left: 0,
            top: 0,
            width: 1920,
            height: 1080,
        };
        let sender = Window(state.clone());
        let mut inj = crate::win_input::WinInput::new(desktop, sender, screen, now);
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
}
