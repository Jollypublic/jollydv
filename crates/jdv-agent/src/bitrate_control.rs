//! Rate control: AIMD on the `relayed_frame_ack`'s delay plus jdvd's backpressure.
//! Pure: the caller passes host CLOCK_MONOTONIC times in microseconds. The delay is
//! `jdvd_recv_us` minus the frame's send time, both on this host, so no client clock is mapped.
//!
//! Once a second the target steps: ×0.7 if backpressure went full or a frame sent since the
//! last cut came back more than 50 ms plus its size allowance above the 10 s minimum delay,
//! else +5% if an ack of a frame sent since the last cut came (a dead link isn't a clear one).
//! The allowance is the time the frame's bytes beyond the minimum's frame take at the target, so
//! a large frame's own transmit time isn't a rise. Judging only frames sent after the last cut keeps one
//! standing queue from cutting twice. `tick` says which, and `rate_line` puts
//! it in the agent's once-a-second `RATE` line beside what the agent did that second.

use std::collections::VecDeque;

use crate::FPS;

pub const START_BPS: u32 = 4_000_000;
pub const FLOOR_BPS: u32 = 250_000;
pub const FLOOR_FPS: u32 = 5;
/// From this bitrate up, capture runs at the full frame rate; below it, proportionally slower.
const FULL_FPS_BPS: u64 = 1_000_000;
const STEP_US: u64 = 1_000_000;
const RISE_US: u64 = 50_000;
const MIN_WINDOW_US: u64 = 10_000_000;

#[derive(Debug, Default)]
pub struct BitrateController {
    max_bps: u32,
    floor_bps: u32,
    max_fps: u32,
    bps: u32,
    /// `(jdvd_recv_us, delay_us, bytes)` over the last 10 s, delays increasing: the front is the
    /// minimum. On a tie the newer frame's entry stays.
    delays: VecDeque<(u64, u64, u64)>,
    rise: bool,
    acked: bool,
    full: bool,
    /// Backpressure went full since the last step, even if it has drained since.
    went_full: bool,
    last_step_us: Option<u64>,
    last_cut_us: u64,
    /// The step the last `tick` took, for the audio gate's shedding.
    stepped: Option<Step>,
}

impl BitrateController {
    /// The bounds from `start`, which win over the floors. The frame rate is also capped at the
    /// `FPS` the encoders are built for, so they never get frames faster than they budget for.
    pub fn new(max_bitrate_bps: u64, max_fps: u64) -> Self {
        let max_bps = u32::try_from(max_bitrate_bps).unwrap_or(u32::MAX).max(1);
        let max_fps = u32::try_from(max_fps).unwrap_or(u32::MAX).clamp(1, FPS);
        Self {
            max_bps,
            floor_bps: FLOOR_BPS.min(max_bps),
            max_fps,
            bps: START_BPS.min(max_bps),
            ..Self::default()
        }
    }

    pub fn bitrate(&self) -> u32 {
        self.bps
    }

    /// The floor and the ceiling of the target (the audio gate's shedding reads them).
    pub fn bounds(&self) -> (u32, u32) {
        (self.floor_bps, self.max_bps)
    }

    /// The step the last `tick` took: `None` between steps and at a step that held.
    pub fn stepped(&self) -> Option<Step> {
        self.stepped
    }

    /// Capture frame rate for a target of `bps`: full from 1 Mbit/s, proportional below, ≥ 5.
    pub fn fps_for(&self, bps: u32) -> u32 {
        let scaled = (u64::from(self.max_fps) * u64::from(bps) / FULL_FPS_BPS)
            .min(u64::from(self.max_fps)) as u32;
        scaled.max(FLOOR_FPS.min(self.max_fps))
    }

    /// The bitrate to build an encoder at for a target of `bps`. Encoders budget each frame as
    /// 1/`FPS` s, so at a lower capture rate they get proportionally more per frame.
    pub fn encoder_bps(&self, bps: u32) -> u32 {
        let fps = u64::from(self.fps_for(bps));
        (u64::from(bps) * u64::from(FPS) / fps).min(u64::from(u32::MAX)) as u32
    }

    /// Should the encoder, running at `applied`, move to `target`? Every cut does; an increase
    /// does from 25% up or when it reaches the bound, since each change rebuilds the encoder.
    pub fn should_apply(&self, applied: u32, target: u32) -> bool {
        target < applied
            || u64::from(target) >= u64::from(applied) * 5 / 4
            || (target == self.max_bps && target != applied)
    }

    /// A newly acked frame of `bytes` payload: sent at `sent_us`, its ack read by jdvd at
    /// `jdvd_recv_us`.
    pub fn on_ack(&mut self, sent_us: u64, jdvd_recv_us: u64, bytes: u64) {
        let delay = jdvd_recv_us.saturating_sub(sent_us);
        let oldest = jdvd_recv_us.saturating_sub(MIN_WINDOW_US);
        while self.delays.front().is_some_and(|&(t, _, _)| t < oldest) {
            self.delays.pop_front();
        }
        while self.delays.back().is_some_and(|&(_, d, _)| d >= delay) {
            self.delays.pop_back();
        }
        self.delays.push_back((jdvd_recv_us, delay, bytes));
        let (min, min_bytes) = self
            .delays
            .front()
            .map_or((delay, bytes), |&(_, d, b)| (d, b));
        // The time the bytes beyond the minimum's frame take at the target: bits × 10⁶ / bit/s.
        let allowance =
            bytes.saturating_sub(min_bytes).saturating_mul(8_000_000) / u64::from(self.bps.max(1));
        let limit = min.saturating_add(RISE_US).saturating_add(allowance);
        // Only a frame sent since the last cut speaks for the target since then; an older one
        // still feeds the minimum above.
        if sent_us >= self.last_cut_us {
            self.acked = true;
            self.rise |= delay > limit;
        }
    }

    /// jdvd `backpressure`: full cuts at the next step and holds increases until drained.
    pub fn on_backpressure(&mut self, full: bool) {
        self.full = full;
        self.went_full |= full;
        self.rise |= full;
    }

    /// Called every frame tick; steps the target once a second and returns it with the step
    /// taken, `None` between steps and at a step that held.
    pub fn tick(&mut self, now_us: u64) -> (u32, Option<Step>) {
        let last = *self.last_step_us.get_or_insert(now_us);
        if now_us.saturating_sub(last) < STEP_US {
            self.stepped = None;
            return (self.bps, None);
        }
        self.last_step_us = Some(now_us);
        let acked = std::mem::take(&mut self.acked);
        let full = std::mem::take(&mut self.went_full) || self.full;
        let step = if std::mem::take(&mut self.rise) || full {
            self.bps = ((u64::from(self.bps) * 7 / 10) as u32).max(self.floor_bps);
            self.last_cut_us = now_us;
            Some(if full { Step::Full } else { Step::Rise })
        } else if acked {
            self.bps = (u64::from(self.bps) * 21 / 20).min(u64::from(self.max_bps)) as u32;
            Some(Step::Up)
        } else {
            None
        };
        self.stepped = step;
        (self.bps, step)
    }
}

/// A step of the target: ×0.7 for backpressure or a delay rise, or +5%.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    Full,
    Rise,
    Up,
}

impl Step {
    fn name(self) -> &'static str {
        match self {
            Step::Full => "full",
            Step::Rise => "rise",
            Step::Up => "up",
        }
    }
}

/// What the agent did in one second of an open epoch, for `rate_line`.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Counts {
    /// When this second began; `None` until the epoch's first per-period work.
    pub since_us: Option<u64>,
    /// The last step `tick` took this second.
    pub step: Option<Step>,
    pub frames: u64,
    pub keys: u64,
    pub kreq: u64,
    pub stall_keys: u64,
    pub drained: u64,
    pub rebuilds: u64,
    pub video_bytes: u64,
    pub tiles: u64,
    pub tile_bytes: u64,
    pub tile_dropped: u64,
}

/// The agent's `RATE` line for one second, the encoder at `applied`; `None` for a second with
/// nothing sent and no step.
pub fn rate_line(c: &Counts, rate: &BitrateController, applied: u32) -> Option<String> {
    if c.frames == 0 && c.tiles == 0 && c.step.is_none() {
        return None;
    }
    Some(format!(
        "RATE target={} applied={applied} fps={} step={} frames={} keys={} kreq={} stall_keys={} \
         drained={} rebuilds={} video_bytes={} tiles={} tile_bytes={} tile_dropped={}",
        rate.bitrate(),
        rate.fps_for(applied),
        c.step.map_or("none", Step::name),
        c.frames,
        c.keys,
        c.kreq,
        c.stall_keys,
        c.drained,
        c.rebuilds,
        c.video_bytes,
        c.tiles,
        c.tile_bytes,
        c.tile_dropped,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    const S: u64 = 1_000_000;

    #[test]
    fn the_first_ticks_numbers() {
        let mut c = BitrateController::new(20_000_000, 30);
        assert_eq!((c.tick(0).0, c.tick(S).0), (START_BPS, START_BPS)); // no ack: held
        c.on_ack(S, S + 10_000, 0); // 10 ms: the minimum
        assert_eq!(
            (c.tick(2 * S - 1).0, c.tick(2 * S).0),
            (START_BPS, 4_200_000)
        ); // +5%
        c.on_ack(2 * S + 100_000, 2 * S + 160_000, 0); // 60 ms: 50 ms or less above it
        assert_eq!(c.tick(3 * S).0, 4_410_000);
        c.on_ack(3 * S, 3 * S + 61_000, 0); // 51 ms above the minimum
        assert_eq!(c.tick(4 * S).0, 3_087_000, "×0.7");
        c.on_ack(3 * S + 500_000, 4 * S + 100_000, 0); // sent before the cut: no second cut
        assert_eq!(c.tick(5 * S).0, 3_087_000, "and no +5%");
    }

    #[test]
    fn backpressure_cuts_and_holds_until_drained_then_the_floor_holds() {
        let mut c = BitrateController::new(20_000_000, 30);
        c.tick(0);
        c.on_backpressure(true);
        assert_eq!(c.tick(S).0, 2_800_000);
        assert_eq!(c.tick(2 * S).0, 1_960_000, "still full");
        c.on_backpressure(false);
        c.on_ack(2 * S, 2 * S + 10_000, 0);
        assert_eq!(c.tick(3 * S).0, 2_058_000);
        c.on_backpressure(true);
        c.on_backpressure(false); // a brief full still cuts once
        assert_eq!(c.tick(4 * S).0, 1_440_600);
        c.on_backpressure(true);
        (5..30).for_each(|i| _ = c.tick(i * S));
        assert_eq!((c.bitrate(), c.fps_for(c.bitrate())), (FLOOR_BPS, 7));
    }

    #[test]
    fn bounds_from_start_win_and_frame_rate_follows_the_bitrate() {
        let c = BitrateController::new(100_000, 3);
        assert_eq!((c.bps, c.floor_bps, c.fps_for(0)), (100_000, 100_000, 3));
        let c = BitrateController::new(20_000_000, 60);
        assert_eq!((c.fps_for(20_000_000), c.fps_for(1_000_000)), (FPS, FPS));
        assert_eq!((c.fps_for(500_000), c.fps_for(FLOOR_BPS)), (15, 7));
        // At 7 fps the encoder gets 30/7 of the target, so 7 of its 1/30 s frames make the target.
        let enc = c.encoder_bps(FLOOR_BPS);
        assert_eq!(u64::from(enc) * 7 / u64::from(FPS), 249_999);
    }

    /// `run_sized` with every frame the encoder's per-frame budget.
    fn run(
        c: &mut BitrateController,
        applied: &mut u32,
        t: &mut u64,
        cap_bps: u64,
        secs: u64,
    ) -> Log {
        run_sized(c, applied, t, cap_bps, secs, |_, budget| {
            (budget / 8) as u32
        })
    }

    /// The agent, with its send window and the encoder change rule, for `secs` from `*t` behind
    /// a `cap_bps` bottleneck on a 20 ms path. Frame `index` is `bytes(index, budget_bits)`
    /// long, and the encoder skips OpenH264-style: the budget is its bit/s over `FPS`, a frame
    /// adds its bits less one budget to a debt floored at 0, and a capture skips while the debt
    /// is at least one budget, paying one. Returns `(sent, applied bit/s, delay)` per ack.
    fn run_sized(
        c: &mut BitrateController,
        applied: &mut u32,
        t: &mut u64,
        cap_bps: u64,
        secs: u64,
        bytes: impl Fn(u64, u64) -> u32,
    ) -> Log {
        let mut acks = VecDeque::<(u64, u64, u64)>::new();
        let (mut log, mut free, end) = (Vec::new(), *t, *t + secs * S);
        let (mut index, mut debt) = (0, 0);
        while *t < end {
            while let Some(&(sent, recv, size)) = acks.front().filter(|a| a.1 <= *t) {
                acks.pop_front();
                c.on_ack(sent, recv, size);
                log.push((sent, *applied, recv - sent));
            }
            let target = c.tick(*t).0;
            if c.should_apply(*applied, target) {
                *applied = target;
            }
            let budget = u64::from(c.encoder_bps(*applied) / FPS);
            if acks.len() < crate::send_window::WINDOW && debt >= budget {
                debt -= budget;
            } else if acks.len() < crate::send_window::WINDOW {
                let size = u64::from(bytes(index, budget));
                index += 1;
                debt = (debt + size * 8).saturating_sub(budget);
                free = free.max(*t) + size * 8 * S / cap_bps;
                acks.push_back((*t, free + 20_000, size));
            }
            *t += S / u64::from(c.fps_for(*applied));
        }
        log
    }
    type Log = Vec<(u64, u32, u64)>;

    /// At the 4 Mbit/s start: an 80,000-byte frame gets 76,000 bytes' time
    /// (152 ms) over the 4,000-byte minimum's 36 ms plus 50 ms; a frame of its size gets none.
    #[test]
    fn a_frames_own_transmit_time_is_no_rise() {
        let rise = |bytes, delay: u64| {
            let mut c = BitrateController::new(20_000_000, 30);
            c.tick(0);
            c.on_ack(0, 36_000, 4_000);
            c.on_ack(100_000, 100_000 + delay, bytes);
            assert_eq!(c.bitrate(), 4_000_000);
            c.tick(S).1 == Some(Step::Rise)
        };
        assert!(!rise(80_000, 238_000));
        assert!(rise(80_000, 239_000));
        assert!(rise(4_000, 87_000));
    }

    /// Frames like a busy screen's: `big` bytes whatever the budget, every 4th `small`.
    fn every_4th_small(big: u32, small: u32) -> impl Fn(u64, u64) -> u32 {
        move |i, _| if i % 4 == 3 { small } else { big }
    }

    /// 60 s on a 2 Mbit/s link; from 30 s every ack has applied 0.8–2.6 Mbit/s and none comes
    /// more than 1 s after the one before. Returns the worst delay from 30 s.
    fn on_2_mbit(
        c: &mut BitrateController,
        applied: &mut u32,
        t: &mut u64,
        bytes: impl Fn(u64, u64) -> u32,
    ) -> u64 {
        let log = run_sized(c, applied, t, 2_000_000, 60, bytes);
        let late: Vec<_> = log.iter().filter(|l| l.0 >= 30 * S).collect();
        let off: Vec<_> = late
            .iter()
            .filter(|l| !(800_000..=2_600_000).contains(&l.1))
            .collect();
        assert!(off.is_empty(), "applied out of range: {:?}", off.first());
        let recv: Vec<_> = late.iter().map(|l| l.0 + l.2).collect();
        let gap = recv.windows(2).map(|w| w[1] - w[0]).max().unwrap();
        assert!(gap <= S, "ack gap {gap} us");
        late.iter().map(|l| l.2).max().unwrap()
    }

    #[test]
    fn large_frames_with_small_ones_hold_near_the_link() {
        let mut c = BitrateController::new(20_000_000, 30);
        let (mut applied, mut t) = (c.bitrate(), 0);
        let worst = on_2_mbit(&mut c, &mut applied, &mut t, every_4th_small(80_000, 4_000));
        assert!(worst < 700_000, "worst delay {worst} us");
    }

    #[test]
    fn large_frames_alone_hold_near_the_link() {
        let mut c = BitrateController::new(20_000_000, 30);
        let (mut applied, mut t) = (c.bitrate(), 0);
        let worst = on_2_mbit(
            &mut c,
            &mut applied,
            &mut t,
            every_4th_small(80_000, 80_000),
        );
        assert!(worst < 700_000, "worst delay {worst} us");
    }

    #[test]
    fn mid_frames_with_small_ones_hold_near_the_link_and_follow_it_down() {
        let mut c = BitrateController::new(20_000_000, 30);
        let (mut applied, mut t) = (c.bitrate(), 0);
        let worst = on_2_mbit(&mut c, &mut applied, &mut t, every_4th_small(20_000, 4_000));
        assert!(worst < 400_000, "worst delay {worst} us");
        run_sized(
            &mut c,
            &mut applied,
            &mut t,
            500_000,
            20,
            every_4th_small(20_000, 4_000),
        );
        assert!(applied < 600_000, "applied {applied} on 500 kbit/s");
    }

    /// The step beside the target; a full that drained before it is still `full`.
    #[test]
    fn tick_reports_its_step() {
        let mut c = BitrateController::new(20_000_000, 30);
        assert_eq!(c.tick(0), (START_BPS, None));
        assert_eq!(c.tick(S), (START_BPS, None), "no ack: held");
        c.on_ack(S, S + 10_000, 0);
        assert_eq!(c.tick(2 * S - 1), (START_BPS, None), "between steps");
        assert_eq!(c.tick(2 * S), (4_200_000, Some(Step::Up)));
        c.on_ack(2 * S, 2 * S + 10_000, 0);
        c.on_ack(2 * S + 1, 2 * S + 70_001, 0); // 60 ms above the minimum
        assert_eq!(c.tick(3 * S), (2_940_000, Some(Step::Rise)));
        c.on_ack(3 * S, 3 * S + 70_000, 0); // a rise too, but backpressure wins
        c.on_backpressure(true);
        c.on_backpressure(false);
        assert_eq!(c.tick(4 * S), (2_058_000, Some(Step::Full)), "drained");
        c.on_backpressure(true);
        assert_eq!(c.tick(5 * S), (1_440_600, Some(Step::Full)), "still full");
    }

    #[test]
    fn converges_on_a_2_mbit_link_and_recovers_when_it_clears() {
        let mut c = BitrateController::new(20_000_000, 30);
        let (mut applied, mut t) = (c.bitrate(), 0);
        let log = run(&mut c, &mut applied, &mut t, 2_000_000, 60);
        let late: Vec<_> = log.iter().filter(|l| l.0 >= 30 * S).collect();
        let mean = late.iter().map(|l| u64::from(l.1)).sum::<u64>() / late.len() as u64;
        let worst = late.iter().map(|l| l.2).max().unwrap();
        assert!((1_200_000..=2_200_000).contains(&mean), "mean {mean}");
        assert!(late.iter().all(|l| l.1 <= 2_600_000), "stays near the link");
        assert!(worst < 600_000, "no stall: worst delay {worst} us");

        run(&mut c, &mut applied, &mut t, 100_000_000, 70);
        assert_eq!((applied, c.fps_for(applied)), (20_000_000, FPS));
    }

    /// After a cut (#1127), an ack of a frame sent before it doesn't step +5%
    /// but still feeds the minimum; an ack of a later frame with no rise does.
    #[test]
    fn only_acks_of_frames_sent_since_the_cut_step_up() {
        let mut c = BitrateController::new(20_000_000, 30);
        c.tick(0);
        c.on_ack(0, 10_000, 0); // 10 ms: the minimum
        c.on_ack(100_000, 200_000, 0); // 90 ms above it
        assert_eq!(c.tick(S), (2_800_000, Some(Step::Rise)));
        c.on_ack(S - 1, S + 4_001, 0); // sent before the cut, a 4 ms minimum
        assert_eq!(c.tick(2 * S), (2_800_000, None), "held");
        c.on_ack(2 * S, 2 * S + 15_000, 0); // sent since the cut, no rise
        assert_eq!(c.tick(3 * S), (2_940_000, Some(Step::Up)));
        c.on_ack(3 * S, 3 * S + 56_000, 0); // 52 ms above the 4 ms minimum, 46 above 10 ms
        assert_eq!(c.tick(4 * S), (2_058_000, Some(Step::Rise)));
    }

    /// #1127's case: 80 KB frames from 2 Mbit/s on a 1 Mbit/s link. +5% on acks of the frames
    /// queued before each cut held the target at about 1 Mbit/s with seconds of queue; counting
    /// only frames sent since the cut, it falls to 500 kbit/s and the queue drains.
    #[test]
    fn large_frames_on_a_1_mbit_link_fall_and_drain() {
        let mut c = BitrateController::new(2_000_000, 30);
        let (mut applied, mut t) = (c.bitrate(), 0);
        let log = run_sized(&mut c, &mut applied, &mut t, 1_000_000, 30, |_, _| 80_000);
        let lowest = log.iter().map(|l| l.1).min().unwrap();
        assert!(lowest <= 500_000, "lowest applied {lowest}");
        let late = log.iter().filter(|l| l.0 >= 20 * S);
        let worst = late.map(|l| l.2).max().unwrap();
        assert!(worst < S, "worst delay from 20 s {worst} us");
    }
}
