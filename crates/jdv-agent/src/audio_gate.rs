//! The agent's audio gate: the wish, the source, the state and shedding.
//!
//! Pure: no OS call. The control loop passes CLOCK_MONOTONIC times in microseconds, feeds every
//! `start`, `pause` and `audio_on` from jdvd, the audio thread's `Source` results and each
//! dropped packet, and asks: [`Gate::is_source_try_due`] (send `Cmd::Open`), [`Gate::sending`]
//! (`Cmd::Sending` on each change), [`Gate::is_first_due`] (`Cmd::First`) and
//! [`Gate::take_state`] (write `audio_state`). Each rate controller tick goes to
//! [`Gate::rate`], and the loop's once-a-period housekeeping calls [`Gate::poll`].
#![cfg_attr(
    not(any(test, target_os = "linux")),
    expect(dead_code, reason = "used by `agent_loop::Audio`, which is Linux only")
)]

/// The sound server is tried again this often while audio is wanted.
pub const RETRY_US: u64 = 5_000_000;

/// `audio_state` 0: no source (spec/local-channel.md §3).
pub const NO_SOURCE: u8 = 0;
/// `audio_state` 1: capturing.
pub const CAPTURING: u8 = 1;
/// `audio_state` 2: shed, held back for the link.
pub const SHED: u8 = 2;

/// Shed begins at this many cut steps in a row that each leave the target at the floor.
pub const SHED_CUTS: u8 = 3;
/// Shed ends at an `Up` to at least the lesser of this and `max_bitrate_bps`.
pub const SHED_UP_BPS: u32 = 500_000;
/// Shed ends this long after the last cut step.
pub const SHED_HOLD_US: u64 = 10_000_000;

/// The rate controller's step at a tick, as the gate sees it: a cut (`Full` or `Rise`) or an `Up`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    Cut,
    Up,
}

#[derive(Debug, Default)]
pub struct Gate {
    /// The attached client wants audio (`audio_on` 1 since the last `start` or `pause`).
    wish: bool,
    /// The last source outcome: `None` before the first, then whether a source exists.
    source: Option<bool>,
    /// When the last try was asked for.
    last_try: Option<u64>,
    /// The last `audio_state` byte yielded.
    reported: Option<u8>,
    /// An `audio_on` 1 owes a state byte once the outcome is known.
    owed: bool,
    /// `sending()` at the last change, to see it become true.
    was_sending: bool,
    /// The next packet is `first`.
    first: bool,
    /// Cut steps in a row that left the target at the floor.
    floor_cuts: u8,
    /// When the last cut step was seen.
    last_cut: Option<u64>,
    /// Audio is held back for the link.
    shed: bool,
}

impl Gate {
    pub fn new() -> Self {
        Self::default()
    }

    /// A `start`: audio is off until the next `audio_on` 1.
    pub fn on_start(&mut self) {
        self.set_wish(false);
    }

    /// A `pause`: audio is off until the next `audio_on` 1.
    pub fn on_pause(&mut self) {
        self.set_wish(false);
    }

    /// jdvd's `audio_on`. Each `audio_on` 1 owes one `audio_state`.
    pub fn on_audio_on(&mut self, on: bool) {
        if on {
            self.owed = true;
        }
        self.set_wish(on);
    }

    /// The audio thread's `Source(ok)`: a source was made (true), or failed or was lost (false).
    pub fn source(&mut self, ok: bool) {
        self.source = Some(ok);
        self.changed();
    }

    /// A packet was dropped: the next one is `first`.
    #[cfg_attr(
        all(not(test), target_os = "linux"),
        expect(
            dead_code,
            reason = "used by `tests` only: `audio_bridge` sets `first` after a drop"
        )
    )]
    pub fn dropped(&mut self) {
        self.first = true;
    }

    /// True when a try is due: the wish is on, there is no source and the last try is at least
    /// [`RETRY_US`] old. A true answer records the try.
    pub fn is_source_try_due(&mut self, now_us: u64) -> bool {
        let due = self
            .last_try
            .is_none_or(|t| now_us.saturating_sub(t) >= RETRY_US);
        if self.wish && self.source != Some(true) && due {
            self.last_try = Some(now_us);
            return true;
        }
        false
    }

    /// A rate controller tick: its step (`None` in a second that held), the target it left and
    /// the controller's floor and ceiling. Three cuts in a row at the floor shed audio; an `Up`
    /// restarts the count, and one to at least min([`SHED_UP_BPS`], `max_bps`) ends a shed.
    pub fn rate(
        &mut self,
        now_us: u64,
        step: Option<Step>,
        target_bps: u32,
        floor_bps: u32,
        max_bps: u32,
    ) {
        match step {
            Some(Step::Cut) => {
                self.last_cut = Some(now_us);
                if target_bps == floor_bps {
                    self.floor_cuts = self.floor_cuts.saturating_add(1);
                } else {
                    self.floor_cuts = 0;
                }
                if self.floor_cuts >= SHED_CUTS && !self.shed {
                    self.set_shed(true);
                }
            }
            Some(Step::Up) => {
                self.floor_cuts = 0;
                if self.shed && target_bps >= SHED_UP_BPS.min(max_bps) {
                    self.set_shed(false);
                }
            }
            None => {}
        }
    }

    /// The time rule, called once a period whatever the screen does: a shed ends
    /// [`SHED_HOLD_US`] after the last cut step.
    pub fn poll(&mut self, now_us: u64) {
        let held = self
            .last_cut
            .is_none_or(|t| now_us.saturating_sub(t) >= SHED_HOLD_US);
        if self.shed && held {
            self.set_shed(false);
        }
    }

    /// Audio is sent: the wish is on, a source exists and audio is not shed.
    pub fn sending(&self) -> bool {
        self.wish && self.source == Some(true) && !self.shed
    }

    /// The `audio_state` byte to write, once after each `audio_on` 1 when the outcome is known
    /// and once on each change.
    pub fn take_state(&mut self) -> Option<u8> {
        let now = match self.source? {
            true if self.shed => SHED,
            true => CAPTURING,
            false => NO_SOURCE,
        };
        if self.owed || self.reported != Some(now) {
            self.owed = false;
            self.reported = Some(now);
            return Some(now);
        }
        None
    }

    /// True once after each time `sending()` became true or `dropped()` was called.
    pub fn is_first_due(&mut self) -> bool {
        std::mem::take(&mut self.first)
    }

    fn set_wish(&mut self, on: bool) {
        self.wish = on;
        self.changed();
    }

    fn set_shed(&mut self, on: bool) {
        self.shed = on;
        self.floor_cuts = 0;
        self.changed();
    }

    fn changed(&mut self) {
        let now = self.sending();
        if now && !self.was_sending {
            self.first = true;
        }
        self.was_sending = now;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const S: u64 = 1_000_000;

    /// The times in `from_s..=to_s` seconds, every 100 ms, at which `is_source_try_due` said yes.
    fn tries(g: &mut Gate, from_s: u64, to_s: u64) -> Vec<u64> {
        (from_s * 10..=to_s * 10)
            .map(|t| t * S / 10)
            .filter(|&t| {
                let yes = g.is_source_try_due(t);
                if yes {
                    g.source(false);
                }
                yes
            })
            .collect()
    }

    #[test]
    fn no_try_before_the_wish() {
        let mut g = Gate::new();
        assert!(!g.is_source_try_due(0));
        assert!(!g.is_source_try_due(60 * S));
        g.on_audio_on(false);
        assert!(!g.is_source_try_due(70 * S));
        assert_eq!(g.take_state(), None);
        assert!(!g.sending());
    }

    #[test]
    fn tries_every_5_s_until_a_source() {
        let mut g = Gate::new();
        g.on_audio_on(true);
        assert_eq!(tries(&mut g, 0, 12), vec![0, 5 * S, 10 * S]);
        assert!(g.is_source_try_due(15 * S));
        g.source(true);
        assert!((15..60).all(|s| !g.is_source_try_due(s * S)));
    }

    #[test]
    fn audio_on_after_5_s_tries_at_once() {
        let mut g = Gate::new();
        g.on_audio_on(true);
        assert!(g.is_source_try_due(0));
        g.source(false);
        g.on_pause();
        assert!(!g.is_source_try_due(7 * S));
        g.on_audio_on(true);
        assert!(g.is_source_try_due(7 * S));
        assert!(!g.is_source_try_due(9 * S));
    }

    #[test]
    fn a_lost_source_is_tried_again() {
        let mut g = Gate::new();
        g.on_audio_on(true);
        assert!(g.is_source_try_due(0));
        g.source(true);
        assert!(g.sending());
        assert!(!g.is_source_try_due(20 * S));
        g.source(false);
        assert!(!g.sending());
        assert!(g.is_source_try_due(20 * S));
        g.source(true);
        assert!(g.sending());
    }

    #[test]
    fn start_and_pause_stop_sending_with_no_state() {
        let mut g = Gate::new();
        g.on_audio_on(true);
        assert!(g.is_source_try_due(0));
        g.source(true);
        assert_eq!(g.take_state(), Some(CAPTURING));
        g.on_pause();
        assert!(!g.sending());
        assert_eq!(g.take_state(), None);
        g.on_audio_on(true);
        assert!(g.sending());
        assert_eq!(
            g.take_state(),
            Some(CAPTURING),
            "owed after each audio_on 1"
        );
        g.on_start();
        assert!(!g.sending());
        assert_eq!(g.take_state(), None);
        assert!(!g.is_source_try_due(10 * S), "no try with the wish off");
    }

    #[test]
    fn state_for_no_source_and_capturing_each_once() {
        let mut g = Gate::new();
        g.on_audio_on(true);
        assert_eq!(
            g.take_state(),
            None,
            "not known before the first try's outcome"
        );
        assert!(g.is_source_try_due(0));
        assert_eq!(g.take_state(), None);
        g.source(false);
        assert_eq!(g.take_state(), Some(NO_SOURCE));
        assert_eq!(g.take_state(), None);
        assert!(g.is_source_try_due(5 * S));
        g.source(false);
        assert_eq!(g.take_state(), None, "no change, no message");
        assert!(g.is_source_try_due(10 * S));
        g.source(true);
        assert_eq!(g.take_state(), Some(CAPTURING));
        assert_eq!(g.take_state(), None);
    }

    #[test]
    fn first_after_a_resume_and_after_a_drop() {
        let mut g = Gate::new();
        assert!(!g.is_first_due());
        g.on_audio_on(true);
        assert!(!g.is_first_due(), "not sending yet");
        assert!(g.is_source_try_due(0));
        g.source(true);
        assert!(g.is_first_due());
        assert!(!g.is_first_due());
        g.on_pause();
        assert!(!g.is_first_due());
        g.on_audio_on(true);
        assert!(g.is_first_due(), "a resume");
        assert!(!g.is_first_due());
        g.on_audio_on(true);
        assert!(!g.is_first_due(), "already sending");
        g.dropped();
        assert!(g.is_first_due(), "a drop");
        assert!(!g.is_first_due());
    }

    const FLOOR: u32 = 250_000;
    const MAX: u32 = 20_000_000;

    /// A gate that is sending, its first packet and state taken.
    fn sending_gate() -> Gate {
        let mut g = Gate::new();
        g.on_audio_on(true);
        assert!(g.is_source_try_due(0));
        g.source(true);
        assert_eq!(g.take_state(), Some(CAPTURING));
        assert!(g.is_first_due());
        g
    }

    /// `n` cut steps, one a second from `from_s`, each leaving the target at `bps`.
    fn cuts(g: &mut Gate, from_s: u64, n: u64, bps: u32, floor: u32, max: u32) {
        for s in from_s..from_s + n {
            g.rate(s * S, Some(Step::Cut), bps, floor, max);
        }
    }

    #[test]
    fn three_floor_cuts_shed_and_two_do_not() {
        let mut g = sending_gate();
        cuts(&mut g, 1, 2, FLOOR, FLOOR, MAX);
        assert!(g.sending(), "two cuts");
        assert_eq!(g.take_state(), None);
        g.rate(3 * S, None, FLOOR, FLOOR, MAX);
        assert!(g.sending(), "a held second neither counts nor resets");
        cuts(&mut g, 4, 1, FLOOR, FLOOR, MAX);
        assert!(!g.sending(), "the third");
        assert!(!g.is_first_due());
    }

    #[test]
    fn a_cut_above_the_floor_never_counts() {
        let mut g = sending_gate();
        cuts(&mut g, 1, 10, FLOOR + 1, FLOOR, MAX);
        assert!(g.sending());
        cuts(&mut g, 11, 2, FLOOR, FLOOR, MAX);
        cuts(&mut g, 13, 1, FLOOR + 1, FLOOR, MAX);
        cuts(&mut g, 14, 2, FLOOR, FLOOR, MAX);
        assert!(g.sending(), "not three in a row");
        assert_eq!(g.take_state(), None);
    }

    #[test]
    fn an_up_between_cuts_restarts_the_count() {
        let mut g = sending_gate();
        cuts(&mut g, 1, 2, FLOOR, FLOOR, MAX);
        g.rate(3 * S, Some(Step::Up), FLOOR, FLOOR, MAX);
        cuts(&mut g, 4, 2, FLOOR, FLOOR, MAX);
        assert!(g.sending());
        cuts(&mut g, 6, 1, FLOOR, FLOOR, MAX);
        assert!(!g.sending());
    }

    #[test]
    fn an_up_to_500k_ends_the_shed_and_one_under_does_not() {
        let mut g = sending_gate();
        cuts(&mut g, 1, 3, FLOOR, FLOOR, MAX);
        g.rate(4 * S, Some(Step::Up), 499_999, FLOOR, MAX);
        assert!(!g.sending());
        g.rate(5 * S, Some(Step::Up), 500_000, FLOOR, MAX);
        assert!(g.sending());
    }

    #[test]
    fn a_ceiling_at_the_floor_ends_the_shed_at_one_up() {
        let mut g = sending_gate();
        let max = 200_000;
        cuts(&mut g, 1, 3, max, max, max);
        assert!(!g.sending());
        g.rate(4 * S, Some(Step::Up), max, max, max);
        assert!(g.sending());
    }

    #[test]
    fn a_ceiling_of_400k_ends_the_shed_at_an_up_to_400k() {
        let mut g = sending_gate();
        let max = 400_000;
        cuts(&mut g, 1, 3, FLOOR, FLOOR, max);
        g.rate(4 * S, Some(Step::Up), 399_999, FLOOR, max);
        assert!(!g.sending());
        g.rate(5 * S, Some(Step::Up), max, FLOOR, max);
        assert!(g.sending());
    }

    #[test]
    fn a_still_screen_gets_sound_back_10_s_after_the_last_cut() {
        let mut g = sending_gate();
        cuts(&mut g, 1, 3, FLOOR, FLOOR, MAX);
        assert!(!g.sending());
        g.poll(3 * S + 9_900_000);
        assert!(!g.sending(), "9.9 s");
        g.poll(3 * S + SHED_HOLD_US);
        assert!(g.sending(), "10 s after the last cut");
        assert!(g.is_first_due());
        g.poll(30 * S);
        cuts(&mut g, 31, 2, FLOOR, FLOOR, MAX);
        assert!(g.sending(), "the count starts again after a shed");
    }

    #[test]
    fn a_cut_while_shed_holds_it_longer() {
        let mut g = sending_gate();
        cuts(&mut g, 1, 3, FLOOR, FLOOR, MAX);
        cuts(&mut g, 8, 1, FLOOR, FLOOR, MAX);
        g.poll(13 * S);
        assert!(!g.sending());
        g.poll(18 * S);
        assert!(g.sending());
    }

    #[test]
    fn state_bytes_2_then_1_each_once_and_first_after() {
        let mut g = sending_gate();
        cuts(&mut g, 1, 3, FLOOR, FLOOR, MAX);
        assert_eq!(g.take_state(), Some(SHED));
        assert_eq!(g.take_state(), None);
        cuts(&mut g, 4, 3, FLOOR, FLOOR, MAX);
        assert_eq!(g.take_state(), None, "still shed");
        assert!(!g.is_first_due());
        g.rate(7 * S, Some(Step::Up), SHED_UP_BPS, FLOOR, MAX);
        assert_eq!(g.take_state(), Some(CAPTURING));
        assert_eq!(g.take_state(), None);
        assert!(g.is_first_due());
        assert!(!g.is_first_due());
    }
}
