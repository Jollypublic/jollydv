//! The agent's injector on Windows. Before each batch the
//! loop's thread runs the `Follower` over the desktop seam: on Default it attaches when told
//! and sends the batch through jdv-input's `sendinput`; on any other input desktop the batch is
//! dropped and counted. A key goes through the key table and the held set, a move
//! through the pointer mapping. A short count gets one re-attach and one retry, then a logged
//! drop. A change of input desktop, `pause` (which detach sends) and end-of-file release what
//! is held, modifiers last. The loop's thread, which injects, owns no window and no
//! hook, so `SetThreadDesktop` can move it. Windows doesn't repeat an injected key-down
//! (PA-43), so the key-repeat machine times it here: the loop wakes at its due time
//! and the fired key-down takes a client key's path.
//!
//! The follower takes `FOLLOWED`'s desktops and attaches through the seam's `follow()`:
//! input reaches `Winlogon` as it reaches `Default`, and each change of the
//! input desktop releases what is held. Each step's read feeds the `input_desktop`
//! reports.

use std::time::{Duration, Instant};

use jdv_input::sendinput::Sender;
use jdv_input::sendinput::held::{Held, Input, Order, Up};
use jdv_input::sendinput::pointer::VirtualScreen;
use jdv_input::sendinput::record::{Event, Record, Sent, records};
use jdv_input::sendinput::scancode::lookup;
use jdv_platform_win::desktop::Desktop;
use jdv_platform_win::followed_desktops::FOLLOWED;
use jdv_platform_win::follower::{Action, Follower, Why};
use jdv_platform_win::probe::Failure;
use jdv_proto::input::WheelMode;

use crate::linux::input::{Injector, Res};
use crate::repeat::{self, Fire, Repeat};
use crate::windows::source::Desktops;

/// When releases go out around a desktop switch (the held set's default, `// gate: PA-92`).
const ORDER: Order = Order::Both;

/// At most one log line a second for dropped input.
const LOG_GAP: Duration = Duration::from_secs(1);

/// The injector over a desktop seam `D` and a sender `S`; `screen` reads the virtual screen.
pub struct WinInput<D, S> {
    desktop: D,
    sender: S,
    screen: fn() -> VirtualScreen,
    /// CLOCK_MONOTONIC in µs, as the agent's loop reads it.
    now: fn() -> u64,
    follower: Follower,
    held: Held,
    repeat: Repeat,
    /// Batches dropped: the input desktop was not a followed one, or could not be read.
    dropped: u64,
    /// Batches not sent, however (for the selftest's `uac`).
    unsent: u64,
    logged: Option<Instant>,
    /// Where each step's read of the input desktop goes.
    desktops: Desktops,
}

/// The injector over Win32's desktop and `SendInput`.
#[cfg(windows)]
pub fn win32()
-> WinInput<jdv_platform_win::desktop::Win32Desktop, jdv_input::sendinput::sender::Win32Sender> {
    use jdv_input::sendinput::sender;
    WinInput::new(
        jdv_platform_win::desktop::Win32Desktop,
        sender::Win32Sender,
        sender::screen,
        crate::io::monotonic_us,
    )
}

impl<D: Desktop, S: Sender> WinInput<D, S> {
    pub fn new(desktop: D, sender: S, screen: fn() -> VirtualScreen, now: fn() -> u64) -> Self {
        let (follower, held, repeat) = (Follower::new(&FOLLOWED), Held::new(), Repeat::default());
        let (dropped, unsent, logged, desktops) = (0, 0, None, Desktops::default());
        Self {
            desktop,
            sender,
            screen,
            now,
            follower,
            held,
            repeat,
            dropped,
            unsent,
            logged,
            desktops,
        }
    }

    /// Each step's read of the input desktop's name goes to `desktops`.
    pub fn reporting(mut self, desktops: Desktops) -> Self {
        self.desktops = desktops;
        self
    }

    /// Runs the follower: on a change of input desktop the held set's releases go out around
    /// the step, as `ORDER` says; an `Attach` (or a `Stay`, when `force`) attaches the thread.
    /// True when the batch may be sent.
    fn follows(&mut self, force: bool) -> bool {
        let thread = self.desktop.thread_name().ok();
        let thread = thread.as_deref().and_then(|t| t.rsplit('\\').next());
        let followed = thread.is_some_and(|t| FOLLOWED.contains(&t));
        let named = self.desktops.read(|| self.desktop.input_name());
        let code = |e: &std::io::Error| Failure::from_io("OpenInputDesktop", e).code;
        let input = named.as_deref().map_err(code);
        let step = self.follower.step(thread, input);
        let ups = ups(if step.released {
            self.repeat.on(repeat::Event::DesktopChanged, (self.now)());
            self.held.release_all()
        } else {
            vec![]
        });
        // Only from a thread on a followed desktop: one left on another would inject there.
        if !ups.is_empty() && ORDER != Order::After && followed {
            self.send_once(&ups);
        }
        // Whether the batch may go, and whether the thread is now on a followed desktop.
        let (go, landed) = match step.action {
            Action::Wait(why) => {
                self.drop_batch(why);
                (false, false)
            }
            Action::Stay if !force => (true, true),
            Action::Stay | Action::Attach => match self.desktop.follow() {
                Ok(name) if input == Ok(name.as_str()) => (true, true),
                // The input desktop switched between the read and the attach's open: the
                // thread is there now, so the batch is dropped and the next step sees
                // the change; the releases owed still go out there if it is followed.
                Ok(name) => {
                    let followed = FOLLOWED.contains(&name.as_str());
                    self.drop_batch(Why::OtherDesktop);
                    (false, followed)
                }
                Err(e) => {
                    eprintln!("jdv-agent: input: attach: {e}; dropped");
                    (false, false)
                }
            },
        };
        if !ups.is_empty() && ORDER != Order::Before && landed {
            self.send_once(&ups);
        }
        go
    }

    /// One `SendInput` call, its short count logged.
    fn send_once(&mut self, batch: &[Record]) -> Sent {
        let sent = self.sender.send(batch);
        if let Sent::Short(n) = sent {
            eprintln!(
                "jdv-agent: input: SendInput inserted {n} of {}",
                batch.len()
            );
        }
        sent
    }

    /// Counts a dropped batch, logging at most once a second.
    fn drop_batch(&mut self, why: Why) {
        self.dropped += 1;
        let now = Instant::now();
        if self.logged.is_none_or(|t| now.duration_since(t) >= LOG_GAP) {
            self.logged = Some(now);
            let n = self.dropped;
            eprintln!("jdv-agent: input: {why:?}: dropped ({n} so far)");
        }
    }

    /// The follower, then the batch; a short count gets one re-attach and one retry of what
    /// was not inserted, then a logged drop. True when the batch went out.
    fn injects(&mut self, batch: &[Record]) -> bool {
        let sent = !batch.is_empty() && self.follows(false) && self.sends(batch);
        self.unsent += u64::from(!batch.is_empty() && !sent);
        sent
    }

    /// The batch, after the follower; a short count gets one re-attach and one retry.
    fn sends(&mut self, batch: &[Record]) -> bool {
        let Sent::Short(n) = self.send_once(batch) else {
            return true;
        };
        let rest = &batch[(n as usize).min(batch.len())..];
        if self.follows(true) && self.send_once(rest) == Sent::Sent {
            return true;
        }
        eprintln!("jdv-agent: input: dropped after one re-attach and retry");
        false
    }

    /// A press is held once it went out; a release leaves the set whether or not it does.
    fn press(&mut self, input: Input, down: bool) {
        let batch = records(event(input, down));
        if !down {
            self.held.up(input);
            self.injects(&batch);
        } else if self.injects(&batch) {
            self.held.down(input);
        }
    }
}

fn event(input: Input, pressed: bool) -> Event {
    match input {
        Input::Key(key) => Event::Key { key, pressed },
        Input::Button(button) => Event::Button { button, pressed },
    }
}

/// The records of these releases, in order.
fn ups(ups: Vec<Up>) -> Vec<Record> {
    let up = |Up(input)| records(event(input, false));
    ups.into_iter().flat_map(up).collect()
}

impl<D: Desktop, S: Sender> Injector for WinInput<D, S> {
    fn unsent(&self) -> u64 {
        self.unsent
    }

    fn key(&mut self, code: &str, down: bool) -> Result<bool, Box<dyn std::error::Error>> {
        let Some(key) = lookup(code) else {
            return Ok(false);
        };
        self.press(Input::Key(key), down);
        // After the press, whose follower may stop the repeat at a change of input desktop.
        let event = if down {
            repeat::Event::Down(code)
        } else {
            repeat::Event::Up(code)
        };
        self.repeat.on(event, (self.now)());
        Ok(true)
    }

    fn motion(&mut self, x: i16, y: i16) -> Res {
        let (x, y, screen) = (x.into(), y.into(), (self.screen)());
        self.injects(&records(Event::Move { x, y, screen }));
        Ok(())
    }

    fn button(&mut self, button: u8, down: bool) -> Res {
        self.press(Input::Button(button), down);
        Ok(())
    }

    fn wheel(&mut self, dx: i32, dy: i32, mode: WheelMode) -> Res {
        self.injects(&records(Event::Wheel { dx, dy, mode }));
        Ok(())
    }

    /// Every held key and button, modifiers last, as one batch.
    fn release_all(&mut self) {
        self.repeat.on(repeat::Event::Pause, (self.now)());
        let ups = ups(self.held.release_all());
        self.injects(&ups);
    }

    fn client_alive(&mut self) {
        self.repeat.on(repeat::Event::ClientAlive, (self.now)());
    }

    fn repeat_due(&self) -> Option<u64> {
        self.repeat.next_due()
    }

    /// The fired key-down goes the way a client's does, follower first: a change of input
    /// desktop it finds stops the repeat, and the fire is not sent.
    fn repeat(&mut self) {
        let Some(Fire { code }) = self.repeat.on(repeat::Event::Tick, (self.now)()) else {
            return;
        };
        let Some(key) = lookup(&code) else {
            return;
        };
        let batch = records(event(Input::Key(key), true));
        if self.follows(false) && self.repeat.next_due().is_some() && self.sends(&batch) {
            self.held.down(Input::Key(key));
        }
    }
}

#[cfg(test)]
mod tests;
