//! The session worker's ends as a pure state machine (`spec/local-channel.md` §1.1 "Ends").
//! No I/O: the worker's poll loop (`jdv-session-worker`) feeds [`Event`]s to [`Machine::on`] and carries out the
//! [`Action`]s it returns, in order.
//!
//! The first end fixes the reason and writes `ended <reason>` once. `desktop` and `signal` start a grace of
//! [`GRACE`] and stop only at EOF on the control pipe, a child's exit or the grace's end, so jdvd can end the session
//! (and tell the client) before the agent's channel closes; every other reason stops at once. A later end never
//! changes the reason. The agent's exit is an end only after [`AGENT_WAIT`]: at a logout the agent can exit a poll
//! round before the desktop does, and the desktop's exit, or a signal, within the wait is the end instead. jdvd
//! closes the control pipe as soon as it sees the agent's EOF, so an EOF within the wait is only remembered, and the
//! end that follows stops at once. After [`Action::Exit`] the machine returns nothing.

use std::time::Duration;

/// How long the worker waits for EOF on its control pipe after `ended desktop` or `ended signal`.
pub const GRACE: Duration = Duration::from_secs(5);

/// How long the worker waits, after the agent exits, for the desktop's exit or a signal before it writes
/// `ended agent`. It must end well inside jdvd's 2 s wait after an agent EOF (`spec/local-channel.md` §1.1).
pub const AGENT_WAIT: Duration = Duration::from_secs(1);

/// One of the session's programs the worker holds a pidfd of.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Child {
    Xorg,
    Desktop,
    Agent,
}

/// What the poll loop saw.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// The PAM session is open and sits in `session-<id>.scope`; `id` is the logind session id.
    Opened(String),
    /// The PAM session, or its env or scope check, failed: nothing was launched.
    OpenFailed,
    /// A launch step failed after `Opened`.
    LaunchFailed,
    /// A child's pidfd turned readable.
    Exited(Child),
    /// EOF on fd 0, the control pipe.
    ControlEof,
    /// SIGTERM, SIGHUP or SIGINT on the signalfd.
    Signal,
    /// The grace started by [`Action::StartGrace`] is over.
    GraceOver,
}

/// What the worker must do, in the order given.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// Write this line, without its `\n`, to the status pipe.
    Write(String),
    /// Start a timer of this length that feeds [`Event::GraceOver`].
    StartGrace(Duration),
    /// Kill and reap the agent, then the desktop, then Xorg.
    Stop,
    /// `pam_close_session`, `pam_setcred(PAM_DELETE_CRED)`, `pam_end`.
    ClosePam,
    /// `loginctl terminate-session -- <id>` (`logind::terminate`).
    Terminate(String),
    /// Exit with this status.
    Exit(i32),
}

/// Why the session ended: the word after `ended`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    Desktop,
    Signal,
    Xorg,
    Agent,
    Stop,
    Error,
}

impl Reason {
    pub fn as_str(self) -> &'static str {
        match self {
            Reason::Desktop => "desktop",
            Reason::Signal => "signal",
            Reason::Xorg => "xorg",
            Reason::Agent => "agent",
            Reason::Stop => "stop",
            Reason::Error => "error",
        }
    }

    fn graced(self) -> bool {
        matches!(self, Reason::Desktop | Reason::Signal)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    Running,
    /// The agent has exited; [`AGENT_WAIT`] is running.
    AgentGone,
    Grace,
    Done,
}

/// The worker's end state; see the module docs.
#[derive(Debug)]
pub struct Machine {
    id: Option<String>,
    reason: Option<Reason>,
    phase: Phase,
    /// EOF on the control pipe came within [`AGENT_WAIT`].
    eof: bool,
}

impl Default for Machine {
    fn default() -> Self {
        Self::new()
    }
}

impl Machine {
    pub fn new() -> Self {
        Machine {
            id: None,
            reason: None,
            phase: Phase::Running,
            eof: false,
        }
    }

    /// The reason fixed by the first end, if any.
    pub fn reason(&self) -> Option<Reason> {
        self.reason
    }

    pub fn on(&mut self, event: Event) -> Vec<Action> {
        match self.phase {
            Phase::Done => Vec::new(),
            Phase::AgentGone => match event {
                Event::Exited(Child::Desktop) => self.end(Reason::Desktop),
                Event::Signal => self.end(Reason::Signal),
                Event::ControlEof => {
                    self.eof = true;
                    Vec::new()
                }
                Event::OpenFailed | Event::LaunchFailed => self.end(Reason::Error),
                // `opened` comes before the agent is launched.
                Event::Opened(_) => Vec::new(),
                Event::Exited(_) | Event::GraceOver => self.end(Reason::Agent),
            },
            Phase::Grace => match event {
                Event::ControlEof | Event::Exited(_) | Event::GraceOver => self.stop(),
                // `opened` must precede any `ended`, so a late one is only remembered for the teardown.
                Event::Opened(id) => {
                    self.id.get_or_insert(id);
                    Vec::new()
                }
                Event::OpenFailed | Event::LaunchFailed | Event::Signal => Vec::new(),
            },
            Phase::Running => match event {
                Event::Opened(id) => {
                    if self.id.is_some() {
                        return Vec::new();
                    }
                    let line = format!("opened {id}");
                    self.id = Some(id);
                    vec![Action::Write(line)]
                }
                Event::OpenFailed if self.id.is_none() => {
                    self.reason = Some(Reason::Error);
                    self.phase = Phase::Done;
                    vec![Action::Write("ended error".into()), Action::Exit(1)]
                }
                Event::OpenFailed | Event::LaunchFailed => self.end(Reason::Error),
                Event::Exited(Child::Xorg) => self.end(Reason::Xorg),
                Event::Exited(Child::Desktop) => self.end(Reason::Desktop),
                Event::Exited(Child::Agent) => {
                    self.phase = Phase::AgentGone;
                    vec![Action::StartGrace(AGENT_WAIT)]
                }
                Event::ControlEof => self.end(Reason::Stop),
                Event::Signal => self.end(Reason::Signal),
                // No grace is running: a stray timer.
                Event::GraceOver => Vec::new(),
            },
        }
    }

    fn end(&mut self, reason: Reason) -> Vec<Action> {
        self.reason = Some(reason);
        let mut actions = vec![Action::Write(format!("ended {}", reason.as_str()))];
        // After an EOF the grace has nothing left to wait for.
        if reason.graced() && !self.eof {
            self.phase = Phase::Grace;
            actions.push(Action::StartGrace(GRACE));
        } else {
            actions.extend(self.stop());
        }
        actions
    }

    fn stop(&mut self) -> Vec<Action> {
        self.phase = Phase::Done;
        let mut actions = vec![Action::Stop];
        if let Some(id) = &self.id {
            actions.push(Action::ClosePam);
            actions.push(Action::Terminate(id.clone()));
        }
        let code = if self.reason == Some(Reason::Error) {
            1
        } else {
            0
        };
        actions.push(Action::Exit(code));
        actions
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Action::*;

    fn w(s: &str) -> Action {
        Write(s.into())
    }

    fn opened() -> Machine {
        let mut m = Machine::new();
        assert_eq!(m.on(Event::Opened("c7".into())), vec![w("opened c7")]);
        m
    }

    fn run(m: &mut Machine, events: Vec<Event>) -> Vec<Action> {
        events.into_iter().flat_map(|e| m.on(e)).collect()
    }

    fn teardown(code: i32) -> Vec<Action> {
        vec![Stop, ClosePam, Terminate("c7".into()), Exit(code)]
    }

    #[test]
    fn grace_is_five_seconds() {
        assert_eq!(GRACE, Duration::from_secs(5));
    }

    #[test]
    fn immediate_reasons_stop_at_once() {
        for (event, reason, code) in [
            (Event::Exited(Child::Xorg), "xorg", 0),
            (Event::ControlEof, "stop", 0),
            (Event::LaunchFailed, "error", 1),
        ] {
            let mut m = opened();
            let mut want = vec![w(&format!("ended {reason}"))];
            want.extend(teardown(code));
            assert_eq!(m.on(event.clone()), want, "{event:?}");
            assert_eq!(m.reason().unwrap().as_str(), reason);
        }
    }

    #[test]
    fn desktop_and_signal_wait_for_eof_or_the_grace() {
        for (event, reason) in [
            (Event::Exited(Child::Desktop), "desktop"),
            (Event::Signal, "signal"),
        ] {
            for ender in [Event::ControlEof, Event::GraceOver] {
                let mut m = opened();
                assert_eq!(
                    m.on(event.clone()),
                    vec![w(&format!("ended {reason}")), StartGrace(GRACE)]
                );
                assert_eq!(m.on(ender.clone()), teardown(0), "{event:?} {ender:?}");
                assert_eq!(m.reason().unwrap().as_str(), reason);
            }
        }
    }

    #[test]
    fn a_later_end_in_the_grace_changes_no_reason() {
        let mut m = opened();
        let got = run(
            &mut m,
            vec![
                Event::Exited(Child::Desktop),
                Event::Signal,
                Event::LaunchFailed,
            ],
        );
        assert_eq!(got, vec![w("ended desktop"), StartGrace(GRACE)]);
        assert_eq!(m.on(Event::GraceOver), teardown(0));
        assert_eq!(m.reason(), Some(Reason::Desktop));
    }

    #[test]
    fn a_second_child_exit_ends_the_grace_early() {
        let mut m = opened();
        assert_eq!(
            m.on(Event::Exited(Child::Desktop)),
            vec![w("ended desktop"), StartGrace(GRACE)]
        );
        assert_eq!(m.on(Event::Exited(Child::Xorg)), teardown(0));
        assert_eq!(m.reason(), Some(Reason::Desktop));
        assert!(m.on(Event::Exited(Child::Agent)).is_empty());
    }

    #[test]
    fn signal_then_agent_exit_in_one_round_is_signal() {
        let mut m = opened();
        let got = run(&mut m, vec![Event::Signal, Event::Exited(Child::Agent)]);
        let mut want = vec![w("ended signal"), StartGrace(GRACE)];
        want.extend(teardown(0));
        assert_eq!(got, want);
        assert_eq!(m.reason(), Some(Reason::Signal));
    }

    #[test]
    fn open_failed_ends_error_without_pam_close() {
        let mut m = Machine::new();
        assert_eq!(m.on(Event::OpenFailed), vec![w("ended error"), Exit(1)]);
        assert!(m.on(Event::Opened("c7".into())).is_empty());
    }

    #[test]
    fn control_eof_before_opened_stops_without_pam() {
        let mut m = Machine::new();
        assert_eq!(
            m.on(Event::ControlEof),
            vec![w("ended stop"), Stop, Exit(0)]
        );
        assert!(m.on(Event::Opened("c7".into())).is_empty());
    }

    #[test]
    fn opened_is_written_once_and_before_any_ended() {
        let mut m = opened();
        assert!(m.on(Event::Opened("d8".into())).is_empty());
        let got = m.on(Event::ControlEof);
        assert_eq!(got[0], w("ended stop"));
        assert_eq!(got[3], Terminate("c7".into()));

        // An `Opened` after `ended` (a signal before the PAM session was reported) is not written, but its
        // session is still closed.
        let mut m = Machine::new();
        assert_eq!(
            m.on(Event::Signal),
            vec![w("ended signal"), StartGrace(GRACE)]
        );
        assert!(m.on(Event::Opened("c7".into())).is_empty());
        assert_eq!(m.on(Event::GraceOver), teardown(0));
    }

    #[test]
    fn nothing_after_exit() {
        let all = || {
            vec![
                Event::Opened("x".into()),
                Event::OpenFailed,
                Event::LaunchFailed,
                Event::Exited(Child::Xorg),
                Event::Exited(Child::Desktop),
                Event::Exited(Child::Agent),
                Event::ControlEof,
                Event::Signal,
                Event::GraceOver,
            ]
        };
        for first in all() {
            let mut m = opened();
            let mut got = m.on(first.clone());
            while matches!(got.last(), Some(StartGrace(_))) {
                got = m.on(Event::GraceOver);
            }
            if !matches!(got.last(), Some(Exit(_))) {
                continue; // `Opened` again or a stray `GraceOver`: not an end
            }
            assert!(run(&mut m, all()).is_empty(), "after {first:?}");
        }
    }

    #[test]
    fn the_agent_wait_is_one_second() {
        assert_eq!(AGENT_WAIT, Duration::from_secs(1));
    }

    /// A logout: the agent can hit an X error and exit a poll round before the desktop does.
    #[test]
    fn an_agent_exit_then_the_desktop_within_the_wait_is_desktop() {
        let mut m = opened();
        assert_eq!(
            m.on(Event::Exited(Child::Agent)),
            vec![StartGrace(AGENT_WAIT)]
        );
        assert_eq!(m.reason(), None);
        assert_eq!(
            m.on(Event::Exited(Child::Desktop)),
            vec![w("ended desktop"), StartGrace(GRACE)]
        );
        assert_eq!(m.on(Event::ControlEof), teardown(0));
        assert_eq!(m.reason(), Some(Reason::Desktop));
    }

    #[test]
    fn an_agent_exit_then_a_signal_within_the_wait_is_signal() {
        let mut m = opened();
        let got = run(&mut m, vec![Event::Exited(Child::Agent), Event::Signal]);
        assert_eq!(
            got,
            vec![StartGrace(AGENT_WAIT), w("ended signal"), StartGrace(GRACE)]
        );
        assert_eq!(m.reason(), Some(Reason::Signal));
    }

    /// The order an attached session gives: jdvd sees the agent's EOF and closes fd 0 within milliseconds,
    /// before the desktop exits. The EOF is remembered, and the desktop's end then stops at once: no grace
    /// is left to wait for.
    #[test]
    fn an_agent_exit_then_control_eof_then_the_desktop_is_desktop() {
        for (ender, reason) in [
            (Event::Exited(Child::Desktop), "desktop"),
            (Event::Signal, "signal"),
        ] {
            let mut m = opened();
            let got = run(&mut m, vec![Event::Exited(Child::Agent), Event::ControlEof]);
            assert_eq!(got, vec![StartGrace(AGENT_WAIT)]);
            let mut want = vec![w(&format!("ended {reason}"))];
            want.extend(teardown(0));
            assert_eq!(m.on(ender.clone()), want, "{ender:?}");
            assert_eq!(m.reason().unwrap().as_str(), reason);
        }
    }

    /// The desktop still running when the wait is over, with or without jdvd's EOF in it, or Xorg's exit in
    /// it: `agent`, as before.
    #[test]
    fn an_agent_exit_with_the_desktop_still_running_is_agent() {
        for enders in [
            vec![Event::GraceOver],
            vec![Event::ControlEof, Event::GraceOver],
            vec![Event::Exited(Child::Xorg)],
        ] {
            let mut m = opened();
            assert_eq!(
                m.on(Event::Exited(Child::Agent)),
                vec![StartGrace(AGENT_WAIT)]
            );
            let mut want = vec![w("ended agent")];
            want.extend(teardown(0));
            assert_eq!(run(&mut m, enders.clone()), want, "{enders:?}");
            assert_eq!(m.reason(), Some(Reason::Agent));
            assert!(m.on(Event::Exited(Child::Desktop)).is_empty(), "{enders:?}");
        }
    }

    /// A failed poll within the wait is `error`, as anywhere else.
    #[test]
    fn a_poll_error_within_the_agent_wait_is_error() {
        let mut m = opened();
        let got = run(
            &mut m,
            vec![
                Event::Exited(Child::Agent),
                Event::LaunchFailed,
                Event::GraceOver,
            ],
        );
        let mut want = vec![StartGrace(AGENT_WAIT), w("ended error")];
        want.extend(teardown(1));
        assert_eq!(got, want);
    }

    #[test]
    fn a_stray_grace_over_does_nothing() {
        let mut m = opened();
        assert!(m.on(Event::GraceOver).is_empty());
        assert_eq!(m.reason(), None);
    }
}
