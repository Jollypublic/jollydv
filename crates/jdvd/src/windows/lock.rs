//! Lock on leave wired (gate PA-37). At a leave, before `shutdown` goes to the paused agent: `lock_plan`'s
//! decision, logged; on `Lock`, one `lock` and `lock_confirm`'s confirmation from the lock flag (never the input
//! desktop), read on the blocking pool, with the agent's `lock_result`. An attach during the wait ends it and keeps
//! the agent; the lock sent is neither undone nor sent again. Run only on a console host.

use std::sync::Arc;

use jdv_platform_win::lock_confirm::{Confirm, State};
use jdv_platform_win::lock_plan::{Console, In, LockState, Owed, cad_required, owed};
use jdv_platform_win::sas_plan::{Plan, Refusal};
use jdv_proto::channel;
use jdv_proto::local_channel::message_type::{LOCK, LOCK_RESULT};
use jdv_proto::local_channel::{self, LockResult};
use tokio::time::{Instant, sleep_until};

use crate::agent_relay::AgentChannel;

/// What the decision and the confirmation read, each time anew on the blocking pool.
pub(crate) trait Reads: Send + Sync + 'static {
    /// The state of the console session of this moment (`session_state`); `None` when it can't be read.
    fn console(&self) -> Option<Console>;
    /// `DisableCAD` (`session_state`), for `lock_plan`'s `cad_required`.
    fn cad(&self) -> Option<u32>;
    /// The attention sequence's plan now: the library's availability, the policy value and whether jdvd is a
    /// service.
    fn sas(&self) -> Plan;
}

/// A console host's lock on leave: `console.lock_on_leave` (`--lock-on-leave`, default on) and its reads.
#[derive(Clone)]
pub(crate) struct LockOnLeave {
    pub(crate) enabled: bool,
    pub(crate) reads: Arc<dyn Reads>,
}

/// How a leave's lock ended.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Outcome {
    /// An attach came during the wait: the agent stays, and the leave is over.
    Kept,
    /// The stop goes on, after the confirmation's end, or at once when no lock was owed (`None`).
    Go(Option<State>),
}

/// Lock on leave at one leave, on the channel of the paused agent. `attach` resolves when a newer attach comes.
pub(crate) async fn on_leave(
    ch: &mut AgentChannel,
    lock: &LockOnLeave,
    attach: impl std::future::Future<Output = ()>,
) -> Outcome {
    let (enabled, agent_running, r) = (lock.enabled, ch.runs(), lock.reads.clone());
    let read = tokio::task::spawn_blocking(move || (r.console(), r.cad(), r.sas())).await;
    let (console, cad, sas) = read.unwrap_or((None, None, Plan::Refuse(Refusal::Unavailable)));
    let decided = owed(In {
        enabled,
        agent_running,
        console,
        cad_required: cad_required(cad),
        sas,
    });
    let Owed::Lock(_) = decided else {
        log::info!(target: "jdv::sessions", "lock on leave: no lock ({})", decided.reason());
        return Outcome::Go(None);
    };
    log::info!(target: "jdv::sessions", "lock on leave: lock ({})", decided.reason());
    let _ = ch
        .send(local_channel::encode_message(
            LOCK,
            channel::CONTROL,
            false,
            &[],
        ))
        .await;
    let mut confirm = Confirm::requested(Instant::now().into_std());
    let (mut state, mut waited_ms, mut open) = (State::Pending, None, true);
    tokio::pin!(attach);
    while let Some(due) = confirm.next_read() {
        tokio::select! {
            () = &mut attach => {
                log::info!(target: "jdv::sessions", "lock on leave: an attach during the wait keeps the agent");
                return Outcome::Kept;
            }
            m = ch.next(), if open => match m {
                Ok(m) if m.ty.id == LOCK_RESULT => {
                    let (initiated, ms, code) = match LockResult::decode(&m.body) {
                        Ok(LockResult::Initiated { waited_ms }) => (true, waited_ms, 0),
                        Ok(LockResult::Refused { waited_ms, code }) => (false, waited_ms, code),
                        Err(_) => continue, // the relay re-encoded it, so it decodes
                    };
                    waited_ms.get_or_insert(ms);
                    state = confirm.on_reply(initiated, code, Instant::now().into_std());
                }
                Ok(_) => {} // a paused agent's other messages: no client to take them
                Err(e) => {
                    ch.fail(&e);
                    open = false;
                }
            },
            () = sleep_until(Instant::from_std(due)) => {
                let r = lock.reads.clone();
                let read = tokio::task::spawn_blocking(move || r.console()).await;
                let flag = read.ok().flatten().map_or(LockState::Unknown, |c| c.lock);
                state = confirm.on_read(flag, Instant::now().into_std());
            }
        }
    }
    let line = match state {
        State::Locked { after } => format!("locked after {} ms", after.as_millis()),
        // The agent waits only while the input desktop isn't `Default`; `None` without a reply.
        _ => format!(
            "not confirmed: {state:?}, waited_ms {waited_ms:?}, secure desktop {:?}",
            waited_ms.map(|ms| ms > 0)
        ),
    };
    log::info!(target: "jdv::sessions", "lock on leave: {line}");
    Outcome::Go(Some(state))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent_relay::tests::{read_msg, started};
    use jdv_platform_win::lock_confirm::{BOUND, Why};
    use jdv_proto::local_channel::LocalDirection;
    use jdv_proto::local_channel::message_type::SHUTDOWN;
    use jdv_proto::testing::local_message;
    use std::sync::Mutex;
    use std::time::Duration;
    use tokio::io::AsyncWriteExt;

    const MS: Duration = Duration::from_millis(1);
    const UNLOCKED: Option<u32> = Some(1);
    const LOCKED: Option<u32> = Some(0);

    /// Scripted reads: the console's answers in order, the last repeated, and the plan; `DisableCAD` absent.
    struct Script(Mutex<Vec<Option<Console>>>, Plan);

    impl Reads for Script {
        fn console(&self) -> Option<Console> {
            let mut s = self.0.lock().unwrap();
            if s.len() > 1 { s.remove(0) } else { s[0] }
        }
        fn cad(&self) -> Option<u32> {
            None
        }
        fn sas(&self) -> Plan {
            self.1
        }
    }

    /// Reads of a signed-in console's flags in order (`None`: unreadable).
    fn with(enabled: bool, flags: &[Option<u32>], plan: Plan) -> LockOnLeave {
        let console = flags.iter().map(|f| f.map(|f| Console::read("user", f)));
        let reads = Arc::new(Script(Mutex::new(console.collect()), plan));
        LockOnLeave { enabled, reads }
    }

    fn reply(initiated: bool) -> Vec<u8> {
        let r = match initiated {
            true => LockResult::Initiated { waited_ms: 0 },
            false => {
                let (waited_ms, code) = (0, 5);
                LockResult::Refused { waited_ms, code }
            }
        };
        local_message(LocalDirection::AgentToJdvd, LOCK_RESULT, &r.encode())
    }

    /// One leave with the agent's reply, if any, ready at once: the outcome, the time it took, and the types the
    /// agent was sent up to the `shutdown` that follows.
    async fn leave(lock: LockOnLeave, initiated: Option<bool>) -> (Outcome, Duration, Vec<u16>) {
        let (mut ch, mut agent) = started().await;
        if let Some(i) = initiated {
            agent.write_all(&reply(i)).await.unwrap();
        }
        let t0 = Instant::now();
        let done = on_leave(&mut ch, &lock, std::future::pending()).await;
        let took = t0.elapsed();
        let _ = ch.shut_down();
        let mut sent = vec![read_msg(&mut agent).await.0];
        while sent.last() != Some(&SHUTDOWN) {
            sent.push(read_msg(&mut agent).await.0);
        }
        (done, took, sent)
    }

    #[tokio::test(start_paused = true)]
    async fn a_leave_from_an_unlocked_console_sends_one_lock() {
        let lock = with(true, &[UNLOCKED, UNLOCKED, LOCKED], Plan::Call);
        let (done, _, sent) = leave(lock, Some(true)).await;
        assert_eq!(done, Outcome::Go(Some(State::Locked { after: MS * 600 })));
        assert_eq!(sent, [LOCK, SHUTDOWN]);
    }

    #[tokio::test(start_paused = true)]
    async fn shutdown_follows_the_confirmation_or_the_bound() {
        for (reads, ends) in [(&[UNLOCKED, LOCKED][..], MS * 300), (&[UNLOCKED], BOUND)] {
            let (done, took, sent) = leave(with(true, reads, Plan::Call), Some(true)).await;
            assert!(matches!(done, Outcome::Go(Some(_))), "{done:?}");
            assert_eq!((took, sent), (ends, vec![LOCK, SHUTDOWN]));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn an_unreadable_console_is_locked() {
        let (done, _, sent) = leave(with(true, &[None, LOCKED], Plan::Call), Some(true)).await;
        assert_eq!(done, Outcome::Go(Some(State::Locked { after: MS * 300 })));
        assert_eq!(sent, [LOCK, SHUTDOWN]);
    }

    #[tokio::test(start_paused = true)]
    async fn off_and_nobody_signed_in_send_no_lock() {
        let nobody = Script(Mutex::new(vec![Some(Console::read("", 0))]), Plan::Call);
        let nobody = LockOnLeave {
            enabled: true,
            reads: Arc::new(nobody),
        };
        let none = (Outcome::Go(None), Duration::ZERO, vec![SHUTDOWN]);
        for lock in [with(false, &[UNLOCKED], Plan::Call), nobody] {
            assert_eq!(leave(lock, None).await, none);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn cannot_unlock_sends_no_lock() {
        let lock = with(true, &[UNLOCKED], Plan::Refuse(Refusal::Unavailable));
        let none = (Outcome::Go(None), Duration::ZERO, vec![SHUTDOWN]);
        assert_eq!(leave(lock, None).await, none);
    }

    #[tokio::test(start_paused = true)]
    async fn an_attach_during_the_wait_keeps_the_agent() {
        let (mut ch, mut agent) = started().await;
        let lock = with(true, &[UNLOCKED], Plan::Call);
        let attach = tokio::time::sleep(MS * 1000);
        assert_eq!(on_leave(&mut ch, &lock, attach).await, Outcome::Kept);
        assert!(ch.runs(), "no shutdown, and the agent stays");
        assert_eq!(read_msg(&mut agent).await.0, LOCK);
    }

    #[tokio::test(start_paused = true)]
    async fn a_leave_never_sends_two_locks() {
        // A refused call, and a call that never locks, each end the leave with the one `lock` sent.
        for initiated in [false, true] {
            let (done, _, sent) = leave(with(true, &[UNLOCKED], Plan::Call), Some(initiated)).await;
            assert!(
                matches!(done, Outcome::Go(Some(State::NotConfirmed(_)))),
                "{done:?}"
            );
            assert_eq!(sent, [LOCK, SHUTDOWN]);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_late_reply_starts_the_5_s() {
        let (mut ch, mut agent) = started().await;
        let t0 = Instant::now();
        let late = async {
            tokio::time::sleep(MS * 4000).await;
            agent.write_all(&reply(true)).await.unwrap();
        };
        let lock = with(true, &[UNLOCKED], Plan::Call);
        let (done, ()) = tokio::join!(on_leave(&mut ch, &lock, std::future::pending()), late);
        let timed_out = State::NotConfirmed(Why::TimedOut(LockState::Unlocked));
        assert_eq!(
            (done, t0.elapsed()),
            (Outcome::Go(Some(timed_out)), MS * 4000 + BOUND)
        );
    }
}
