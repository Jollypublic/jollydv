//! The supervisor state machine (`spec/local-channel.md` §1.2).
//!
//! No OS call. The caller feeds [`Supervisor::on`] each event with its time (microseconds on the caller's monotonic
//! clock, as in [`crate::console_tracker`]) and does what the [`Output`] says. After [`Input::Exited`] the caller
//! wakes the tracker, queries it, feeds its [`Seen`] if it reported one, then an [`Input::Tick`]: the next report or
//! tick decides the exit from the last console reported (none: wait; another: a move; the same: a failure).

use crate::console_tracker::Seen;

/// The first back-off delay: 100 ms. A draft: `[gate: PA-34]`.
pub const FIRST_DELAY: u64 = 100_000;
/// The longest back-off delay: 60 s. A draft: `[gate: PA-34]`.
pub const MAX_DELAY: u64 = 60_000_000;
/// The run after which an exit resets the back-off: 5 s. A draft: `[gate: PA-34]`.
pub const RESET_AFTER: u64 = 5_000_000;
/// Failures in a row for this long fail the attach: 30 s (as `console_tracker::GIVE_UP_US`). A draft: `[gate: PA-34]`.
pub const FAIL_AFTER: u64 = 30_000_000;

/// An event the supervisor is told of.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Input {
    /// A client attached; if the tracker has given up (after its 30 s), this fails at once.
    Attach,
    /// The attached client left (the leave rule's `Left`).
    Left,
    /// The launch asked for succeeded; the agent runs in `session`.
    Launched {
        session: u32,
    },
    LaunchFailed,
    Exited,
    /// `jdvd` ended the agent for a channel violation; fed once its process has ended, and no `Exited` follows.
    Violated,
    /// The console tracker's report.
    Console(Seen),
    /// Time passed; the time is the one given to [`Supervisor::on`].
    Tick,
}

/// What the caller does next.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Output {
    /// Launch an agent in `session`.
    Launch { session: u32 },
    /// Stop the agent (`pause`, then `shutdown`; terminated at 5 s).
    Stop,
    /// The relaunched agent runs: re-attach the client with a new epoch.
    Reattach,
    /// The attach failed: protocol §3's agent-failure reply.
    Fail,
    /// Tick again at this time.
    Wait(u64),
    /// Nothing to launch into until the tracker reports a console.
    AwaitConsole,
}

/// The console session as last reported.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Console {
    Known(u32),
    #[default]
    Absent,
    GaveUp,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum State {
    /// Nothing attached, no agent.
    #[default]
    Idle,
    /// Nothing attached; an agent (or a launch) is being stopped.
    Stopping,
    /// Attached while the last agent is being stopped: launch once it is gone.
    Relaunch,
    Launching,
    /// The agent runs in this session, since this time.
    Running(u32, u64),
    /// The agent launched in this session exited; the next console report or tick decides.
    Exited(u32),
    AwaitConsole,
    /// Launch at this time.
    Backoff(u64),
    Failed,
}

/// Starts, stops and restarts the agent; `Supervisor::default()` has nothing attached.
#[derive(Debug, Default)]
pub struct Supervisor {
    state: State,
    console: Console,
    /// Back-off delays taken since the last reset.
    delays: u32,
    /// When the current run of failures began.
    streak: Option<u64>,
    /// Whether this attach has had an agent already, so that the next one is a re-attach.
    reattach: bool,
}

/// The `n`th back-off delay: [`FIRST_DELAY`] doubling to [`MAX_DELAY`].
fn delay(n: u32) -> u64 {
    FIRST_DELAY.saturating_mul(1 << n.min(20)).min(MAX_DELAY)
}

impl Supervisor {
    /// `input` happened at `now`: what to do, if anything.
    pub fn on(&mut self, now: u64, input: Input) -> Option<Output> {
        use Input as I;
        use State::*;
        match (input, self.state) {
            // Failed has no agent: the client reconnects after the failure reply with no Left first (protocol §3).
            (I::Attach, Idle | Stopping | Failed) => {
                (self.delays, self.streak, self.reattach) = (0, None, false);
                match self.state {
                    Idle | Failed => self.start(),
                    _ => self.to(Relaunch, None),
                }
            }
            (I::Left, Running(..)) => self.to(Stopping, Some(Output::Stop)),
            (I::Left, Launching | Relaunch) => self.to(Stopping, None),
            (I::Left, Exited(_) | AwaitConsole | Backoff(_) | Failed) => self.to(Idle, None),
            (I::Launched { session }, Launching) => {
                let reattach = std::mem::replace(&mut self.reattach, true);
                self.to(Running(session, now), reattach.then_some(Output::Reattach))
            }
            (I::Launched { .. }, Stopping | Relaunch) => Some(Output::Stop),
            (I::LaunchFailed, Launching) | (I::Violated, Exited(_)) => self.fail(now),
            (I::Exited | I::Violated | I::LaunchFailed, Stopping) => self.to(Idle, None),
            (I::Exited | I::Violated | I::LaunchFailed, Relaunch) => self.start(),
            (I::Exited | I::Violated, Running(session, since)) => {
                if now.saturating_sub(since) >= RESET_AFTER {
                    (self.delays, self.streak) = (0, None);
                }
                match input {
                    I::Exited => self.to(Exited(session), None),
                    _ => self.fail(now),
                }
            }
            (I::Console(seen), state) => {
                self.console = match seen {
                    Seen::Console(id) | Seen::Moved { to: id, .. } => Console::Known(id),
                    Seen::NoneYet { .. } => Console::Absent,
                    Seen::GaveUp => Console::GaveUp,
                };
                match state {
                    Exited(session) => self.decide(now, session),
                    AwaitConsole if self.console != Console::Absent => self.start(),
                    _ => None,
                }
            }
            (I::Tick, Exited(session)) => self.decide(now, session),
            (I::Tick, Backoff(until)) if now >= until => self.start(),
            _ => None,
        }
    }

    fn to(&mut self, state: State, out: Option<Output>) -> Option<Output> {
        self.state = state;
        out
    }

    /// Launch into the console session, or wait for one.
    fn start(&mut self) -> Option<Output> {
        match self.console {
            Console::Known(session) => self.to(State::Launching, Some(Output::Launch { session })),
            Console::Absent => self.to(State::AwaitConsole, Some(Output::AwaitConsole)),
            Console::GaveUp => self.to(State::Failed, Some(Output::Fail)),
        }
    }

    /// After an exit of the agent launched in `session`: a failure if the console is still `session`.
    fn decide(&mut self, now: u64, session: u32) -> Option<Output> {
        match self.console {
            Console::Known(id) if id == session => self.fail(now),
            _ => self.start(),
        }
    }

    /// A failure at `now`: back off, or fail the attach after [`FAIL_AFTER`] of failures in a row. The last wait
    /// ends at the bound, and a failure then fails the attach.
    fn fail(&mut self, now: u64) -> Option<Output> {
        let deadline = self.streak.get_or_insert(now).saturating_add(FAIL_AFTER);
        if now >= deadline {
            return self.to(State::Failed, Some(Output::Fail));
        }
        let until = now.saturating_add(delay(self.delays)).min(deadline);
        self.delays = self.delays.saturating_add(1);
        self.to(State::Backoff(until), Some(Output::Wait(until)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use {Input::*, Output::*};

    const MS: u64 = 1_000;
    const S: u64 = 1_000_000;

    fn launch(session: u32) -> Option<Output> {
        Some(Launch { session })
    }
    fn up(session: u32) -> Input {
        Launched { session }
    }
    fn seen(id: u32) -> Input {
        Console(Seen::Console(id))
    }
    fn moved(from: u32, to: u32) -> Input {
        Console(Seen::Moved { from, to })
    }
    /// No console; the supervisor ignores `since`.
    const NONE: Input = Console(Seen::NoneYet { since: 0 });

    /// Attached at `now` with `session` on the console, its agent running there.
    fn running(now: u64, session: u32) -> Supervisor {
        let mut s = Supervisor::default();
        assert_eq!(s.on(now, seen(session)), None);
        assert_eq!(s.on(now, Attach), launch(session));
        assert_eq!(s.on(now, up(session)), None);
        s
    }

    /// The agent exits at `now` and the tracker reports nothing new: the delay the supervisor waits.
    fn crash(s: &mut Supervisor, now: u64) -> u64 {
        assert_eq!(s.on(now, Exited), None);
        match s.on(now, Tick) {
            Some(Wait(until)) => until - now,
            other => panic!("{other:?} at {now}"),
        }
    }

    /// The back-off ends at `until` and the agent is relaunched in `session`.
    fn relaunch(s: &mut Supervisor, until: u64, session: u32) {
        assert_eq!(s.on(until - 1, Tick), None);
        assert_eq!(s.on(until, Tick), launch(session));
        assert_eq!(s.on(until, up(session)), Some(Reattach));
    }

    #[test]
    fn nothing_is_launched_before_an_attach() {
        let mut s = Supervisor::default();
        for input in [seen(1), Tick, Exited, LaunchFailed, Violated, Left] {
            assert_eq!(s.on(S, input), None, "{input:?}");
        }
        assert_eq!(s.on(2 * S, Attach), launch(1));
    }

    #[test]
    fn an_exit_with_no_console_waits_and_is_not_a_failure() {
        let mut s = running(0, 1);
        assert_eq!(s.on(S, Exited), None);
        assert_eq!(s.on(S, NONE), Some(AwaitConsole));
        for t in (2..=60).map(|k| k * S) {
            assert_eq!(s.on(t, Tick), None);
        }
        // The same session after the None, as the tracker reports it, launches at once.
        assert_eq!(s.on(61 * S, seen(1)), launch(1));
        assert_eq!(s.on(61 * S, up(1)), Some(Reattach));
        // No failure was counted: the first crash gets the first delay.
        assert_eq!(crash(&mut s, 62 * S), FIRST_DELAY);
    }

    #[test]
    fn a_console_after_none_launches_at_once() {
        let mut s = Supervisor::default();
        assert_eq!(s.on(0, Attach), Some(AwaitConsole));
        assert_eq!(s.on(MS, seen(3)), launch(3));
        assert_eq!(s.on(MS, up(3)), None);
        assert_eq!(s.on(S, Exited), None);
        assert_eq!(s.on(S, NONE), Some(AwaitConsole));
        assert_eq!(s.on(2 * S, moved(3, 4)), launch(4));
    }

    #[test]
    fn a_sign_out_to_a_new_session_is_not_a_failure() {
        // A sign-out every second for two minutes, each agent running less than RESET_AFTER: none is a failure.
        let mut s = running(0, 1);
        for k in 1..=120u32 {
            let (now, to) = (u64::from(k) * S, k + 1);
            assert_eq!(s.on(now, Exited), None);
            if k % 2 == 0 {
                // Through a run of None; otherwise the move is reported straight after the exit.
                assert_eq!(s.on(now, NONE), Some(AwaitConsole));
            }
            assert_eq!(s.on(now + 300 * MS, moved(k, to)), launch(to), "at {k}");
            assert_eq!(s.on(now + 400 * MS, up(to)), Some(Reattach));
        }
        // A move reported while the agent ran: the tick after its exit decides.
        assert_eq!(s.on(121 * S, moved(121, 122)), None);
        assert_eq!(s.on(121 * S, Exited), None);
        assert_eq!(s.on(121 * S, Tick), launch(122));
        assert_eq!(s.on(121 * S, up(122)), Some(Reattach));
        assert_eq!(crash(&mut s, 122 * S), FIRST_DELAY);
    }

    #[test]
    fn a_violation_is_a_failure_even_after_a_move() {
        let mut s = running(0, 1);
        assert_eq!(s.on(S, moved(1, 2)), None);
        assert_eq!(s.on(S, Violated), Some(Wait(S + FIRST_DELAY)));
        // An Exited after the violation changes nothing.
        assert_eq!(s.on(S, Exited), None);
        relaunch(&mut s, S + FIRST_DELAY, 2);
    }

    #[test]
    fn crashes_back_off_100_200_400_ms_up_to_60_s() {
        let mut s = running(0, 1);
        let mut now = 0;
        for want in [100 * MS, 200 * MS, 400 * MS] {
            assert_eq!(crash(&mut s, now), want, "at {now}");
            now += want;
            relaunch(&mut s, now, 1);
        }
        // A failed launch takes the next delay.
        assert_eq!(crash(&mut s, now), 800 * MS);
        now += 800 * MS;
        assert_eq!(s.on(now, Tick), launch(1));
        assert_eq!(s.on(now, LaunchFailed), Some(Wait(now + 1600 * MS)));
        // The schedule doubles to MAX_DELAY and stays there (FAIL_AFTER ends an attach before it gets there).
        let delays: Vec<u64> = (5..12).map(|n| delay(n) / MS).collect();
        assert_eq!(delays, [3200, 6400, 12800, 25600, 51200, 60000, 60000]);
        assert_eq!(delay(u32::MAX), MAX_DELAY);
    }

    #[test]
    fn five_seconds_of_running_resets_the_back_off() {
        let mut s = running(0, 1);
        assert_eq!(crash(&mut s, 0), 100 * MS);
        relaunch(&mut s, 100 * MS, 1);
        // Just under RESET_AFTER: the back-off goes on.
        let now = 100 * MS + RESET_AFTER - 1;
        assert_eq!(crash(&mut s, now), 200 * MS);
        relaunch(&mut s, now + 200 * MS, 1);
        // RESET_AFTER: back to the first delay.
        assert_eq!(crash(&mut s, now + 200 * MS + RESET_AFTER), FIRST_DELAY);
    }

    #[test]
    fn thirty_seconds_of_failures_fail_the_attach() {
        // Every launch fails; the last wait ends at the bound and the failure there fails the attach.
        let (mut s, start) = (running(0, 1), 7 * S);
        let (mut out, mut fail) = (s.on(start, Violated), start);
        while let Some(Wait(until)) = out {
            fail = until;
            assert_eq!(s.on(fail, Tick), launch(1));
            out = s.on(fail, LaunchFailed);
        }
        assert_eq!((out, fail), (Some(Fail), start + FAIL_AFTER));
        // Nothing more until the client attaches again (an_attach_after_fail_launches_again).
        for input in [Tick, moved(1, 2), Exited] {
            assert_eq!(s.on(fail + S, input), None, "{input:?}");
        }
    }

    #[test]
    fn an_attach_after_fail_launches_again() {
        // Protocol §3: after the failure reply the client reconnects at once, so no Left comes before its Attach.
        let mut s = running(0, 1);
        assert_eq!(s.on(S, Exited), None);
        assert_eq!(s.on(S, Console(Seen::GaveUp)), Some(Fail));
        assert_eq!(s.on(2 * S, seen(2)), None);
        assert_eq!(s.on(2 * S, Attach), launch(2));
        assert_eq!(s.on(2 * S, up(2)), None, "a fresh attach: no re-attach");
        assert_eq!(crash(&mut s, 3 * S), FIRST_DELAY);
    }

    #[test]
    fn gave_up_fails_the_attach() {
        let mut s = running(0, 1);
        assert_eq!(s.on(S, Exited), None);
        assert_eq!(s.on(S, NONE), Some(AwaitConsole));
        assert_eq!(s.on(31 * S, Console(Seen::GaveUp)), Some(Fail));
        assert_eq!(s.on(32 * S, Tick), None);
    }

    #[test]
    fn an_exit_after_left_launches_nothing() {
        let mut s = running(0, 1);
        assert_eq!(s.on(S, Left), Some(Stop));
        for input in [Exited, moved(1, 2), Tick, Violated] {
            assert_eq!(s.on(2 * S, input), None, "{input:?}");
        }
        // Left during a back-off: the wait's end launches nothing.
        let mut s = running(0, 1);
        assert_eq!(crash(&mut s, S), FIRST_DELAY);
        assert_eq!(s.on(S, Left), None);
        assert_eq!(s.on(S + FIRST_DELAY, Tick), None);
        // Left during a launch: the agent that comes up is stopped, and its exit launches nothing.
        let mut s = Supervisor::default();
        assert_eq!(s.on(0, seen(1)), None);
        assert_eq!(s.on(0, Attach), launch(1));
        assert_eq!(s.on(0, Left), None);
        assert_eq!(s.on(0, up(1)), Some(Stop));
        assert_eq!(s.on(S, Exited), None);
    }
}
