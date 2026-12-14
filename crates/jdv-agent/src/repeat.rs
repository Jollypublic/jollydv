//! The key-repeat machine: the agent repeats a held key, and stops once the client goes quiet.
//!
//! Pure: no OS call. The caller passes host CLOCK_MONOTONIC times in microseconds, feeds every
//! client key event, `pause` (which detach sends), desktop change and `client_alive`/
//! `relayed_frame_ack`, wakes at [`Repeat::next_due`] and injects each [`Fire`] as a key-down of its code.

/// The first repeat's delay after the key-down (a draft value).
// draft: SELFTEST input-repeat
pub const FIRST_US: u64 = 500_000;
/// The period between repeats, 20 a second (a draft value).
// draft: SELFTEST input-repeat
pub const EVERY_US: u64 = 50_000;
/// No repeat more than this long after the last client message, so a lost key-up can't keep a
/// key repeating; longer than the client's once-a-second `clock_sync` echo (a draft value).
// draft: SELFTEST input-repeat
pub const SILENCE_US: u64 = 3_000_000;

/// The next due time after a fire at `now` of the one due at `due`: on the grid of `EVERY_US`, so
/// a late wake doesn't lengthen the period (the system tick made it 16 to 19 a second), but at
/// least half a period after `now`, so no slot it missed is made up in a burst.
fn next_slot(due: u64, now: u64) -> u64 {
    let next = due.saturating_add(EVERY_US);
    let floor = now.saturating_add(EVERY_US / 2);
    next + floor.saturating_sub(next).div_ceil(EVERY_US) * EVERY_US
}

/// Keys that never repeat: the modifiers and the lock keys.
const NO_REPEAT: [&str; 11] = [
    "ControlLeft",
    "ControlRight",
    "ShiftLeft",
    "ShiftRight",
    "AltLeft",
    "AltRight",
    "MetaLeft",
    "MetaRight",
    "CapsLock",
    "NumLock",
    "ScrollLock",
];

/// What the machine is told.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event<'a> {
    /// A client key-down of this `code`.
    Down(&'a str),
    /// A client key-up of this `code`.
    Up(&'a str),
    /// The input desktop changed.
    DesktopChanged,
    /// The session was paused, or the client detached: jdvd sends `pause` for both.
    Pause,
    /// A `client_alive` or a `relayed_frame_ack`.
    ClientAlive,
    /// Time passed; fires when a repeat is due.
    Tick,
}

/// A repeat to inject: a key-down of `code`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fire {
    pub code: String,
}

/// The key that repeats and when it fires next.
#[derive(Debug)]
struct Held {
    code: String,
    due_us: u64,
}

/// One key repeats at a time, the newest that may.
#[derive(Debug, Default)]
pub struct Repeat {
    held: Option<Held>,
    last_client_us: u64,
}

impl Repeat {
    /// Feeds `event` at `now` (µs); returns the repeat to inject, if one is due.
    pub fn on(&mut self, event: Event<'_>, now: u64) -> Option<Fire> {
        match event {
            Event::Down(code) => {
                self.last_client_us = now;
                self.held = (!NO_REPEAT.contains(&code)).then(|| Held {
                    code: code.to_string(),
                    due_us: now.saturating_add(FIRST_US),
                });
                None
            }
            Event::Up(code) => {
                self.last_client_us = now;
                if self.held.as_ref().is_some_and(|h| h.code == code) {
                    self.held = None;
                }
                None
            }
            Event::ClientAlive => {
                self.last_client_us = now;
                None
            }
            Event::DesktopChanged | Event::Pause => {
                self.held = None;
                None
            }
            Event::Tick => {
                if now.saturating_sub(self.last_client_us) > SILENCE_US {
                    self.held = None;
                    return None;
                }
                let held = self.held.as_mut().filter(|h| now >= h.due_us)?;
                held.due_us = next_slot(held.due_us, now);
                Some(Fire {
                    code: held.code.clone(),
                })
            }
        }
    }

    /// When the next repeat is due (µs), if a key repeats.
    pub fn next_due(&self) -> Option<u64> {
        self.held.as_ref().map(|h| h.due_us)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MS: u64 = 1_000;

    /// The times of the fires from ticking every millisecond over `from..=to` ms.
    fn fires(r: &mut Repeat, from: u64, to: u64) -> Vec<u64> {
        (from..=to)
            .map(|t| t * MS)
            .filter(|&t| r.on(Event::Tick, t).is_some())
            .collect()
    }

    #[test]
    fn the_first_repeat_is_at_500_ms_then_every_50_ms() {
        let mut r = Repeat::default();
        r.on(Event::Down("KeyA"), 0);
        assert_eq!(r.next_due(), Some(500 * MS));
        assert_eq!(fires(&mut r, 0, 650), [500, 550, 600, 650].map(|t| t * MS));
        assert_eq!(
            r.on(Event::Tick, 700 * MS),
            Some(Fire {
                code: "KeyA".into()
            })
        );
    }

    #[test]
    fn a_modifier_never_repeats() {
        let mut r = Repeat::default();
        r.on(Event::Down("ShiftLeft"), 0);
        assert_eq!(r.next_due(), None);
        assert!(fires(&mut r, 0, 1_000).is_empty());
    }

    #[test]
    fn a_lock_key_never_repeats() {
        for code in ["CapsLock", "NumLock", "ScrollLock"] {
            let mut r = Repeat::default();
            r.on(Event::Down(code), 0);
            assert!(fires(&mut r, 0, 1_000).is_empty(), "{code}");
        }
    }

    #[test]
    fn a_newer_key_takes_over() {
        let mut r = Repeat::default();
        r.on(Event::Down("KeyA"), 0);
        r.on(Event::Down("KeyB"), 300 * MS);
        assert!(fires(&mut r, 0, 799).is_empty());
        assert_eq!(
            r.on(Event::Tick, 800 * MS),
            Some(Fire {
                code: "KeyB".into()
            })
        );
    }

    #[test]
    fn the_key_up_stops_it() {
        let mut r = Repeat::default();
        r.on(Event::Down("KeyA"), 0);
        assert_eq!(fires(&mut r, 0, 520), [500 * MS]);
        r.on(Event::Up("KeyA"), 520 * MS);
        assert_eq!(r.next_due(), None);
        assert!(fires(&mut r, 521, 1_500).is_empty());
    }

    #[test]
    fn a_desktop_change_stops_it() {
        let mut r = Repeat::default();
        r.on(Event::Down("KeyA"), 0);
        r.on(Event::DesktopChanged, 400 * MS);
        assert!(fires(&mut r, 0, 1_500).is_empty());
    }

    #[test]
    fn pause_stops_it() {
        let mut r = Repeat::default();
        r.on(Event::Down("KeyA"), 0);
        r.on(Event::Pause, 400 * MS);
        assert!(fires(&mut r, 0, 1_500).is_empty());
    }

    #[test]
    fn no_repeat_more_than_3_s_after_the_last_client_message() {
        let mut r = Repeat::default();
        r.on(Event::Down("KeyA"), 0);
        r.on(Event::ClientAlive, 1_000 * MS);
        let f = fires(&mut r, 0, 5_000);
        assert_eq!(f.first(), Some(&(500 * MS)));
        assert_eq!(f.last(), Some(&(4_000 * MS)));
        assert_eq!(r.next_due(), None);
        // A later client message doesn't bring it back.
        r.on(Event::ClientAlive, 5_000 * MS);
        assert!(fires(&mut r, 5_001, 6_000).is_empty());
    }

    #[test]
    fn another_keys_up_counts_as_a_client_message() {
        let mut r = Repeat::default();
        r.on(Event::Down("KeyA"), 0);
        r.on(Event::Up("KeyB"), 2_000 * MS);
        let f = fires(&mut r, 0, 6_000);
        assert_eq!(f.last(), Some(&(5_000 * MS)));
    }

    #[test]
    fn a_newer_modifier_stops_the_old_key_and_repeats_nothing() {
        let mut r = Repeat::default();
        r.on(Event::Down("KeyA"), 0);
        r.on(Event::Down("ControlLeft"), 300 * MS);
        assert_eq!(r.next_due(), None);
        assert!(fires(&mut r, 0, 1_500).is_empty());
    }

    /// A tick more than a period late must not fire again 1 µs later. It fires once, and the
    /// slots it missed are skipped, never made up in a burst.
    #[test]
    fn a_tick_more_than_a_period_late_fires_once_and_skips_the_missed_slots() {
        let mut r = Repeat::default();
        r.on(Event::Down("KeyA"), 0);
        assert!(r.on(Event::Tick, 700 * MS).is_some());
        assert_eq!(r.next_due(), Some(750 * MS));
        assert!(r.on(Event::Tick, 700 * MS + 1).is_none());
        assert!(fires(&mut r, 701, 749).is_empty());
        assert!(r.on(Event::Tick, 750 * MS).is_some());
    }

    /// A tick less than a period late must not leave the next fire on the grid 1 µs away. The
    /// next fire stays on the grid but at least half a period away.
    #[test]
    fn a_tick_less_than_a_period_late_is_never_followed_within_half_a_period() {
        let mut r = Repeat::default();
        r.on(Event::Down("KeyA"), 0);
        assert!(r.on(Event::Tick, 549_999).is_some());
        assert!(r.on(Event::Tick, 550_000).is_none());
        assert_eq!(r.next_due(), Some(600 * MS));
        assert!(r.on(Event::Tick, 599_999).is_none());
        assert!(r.on(Event::Tick, 600 * MS).is_some());
    }

    /// When the next due time was taken from each fire, a wake late by the system
    /// tick (about 15.6 ms on Windows) made each period up to 66 ms, 16 to 19 a second. On the
    /// grid, wakes up to 16 ms late keep 20 a second.
    #[test]
    fn late_wakes_keep_20_a_second() {
        let mut r = Repeat::default();
        r.on(Event::Down("KeyA"), 0);
        let (mut fired, mut late) = (vec![], 0);
        while let Some(due) = r.next_due().filter(|&d| d < 2_500 * MS) {
            late = (late + 7 * MS) % (16 * MS);
            let woke = due + late;
            if r.on(Event::Tick, woke).is_some() {
                fired.push(woke);
            }
            r.on(Event::ClientAlive, woke);
        }
        // From the first fire at 500 ms: one each 50 ms slot up to 2.5 s, none skipped.
        assert_eq!(fired.len(), 40, "{fired:?}");
        let gaps = fired.windows(2).map(|w| w[1] - w[0]);
        assert!(
            gaps.clone().all(|g| g >= 25 * MS),
            "never within half a period"
        );
        assert!(gaps.clone().all(|g| g <= 75 * MS));
    }
}
