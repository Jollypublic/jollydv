//! The agent's lock (gate PA-37; spec/local-channel.md §1.2, `lock` and
//! `lock_result`).
//!
//! jdvd's `lock` goes to a thread of its own, [`THREAD`], which the agent starts before its loop reads a message,
//! from its main thread while that is on the process's desktop, `Default`. It never attaches to or follows the input
//! desktop, as the capture and input threads do, so the call is never made on a thread that follows (`Locker`'s caller's
//! rule); no other thread of the agent has its name. For each `lock`, in the order they came, it reads the input
//! desktop's name through the desktop seam without attaching. While that is not `Default` (the Ctrl+Alt+Del screen or
//! a UAC prompt on an unlocked session, where the call may do nothing; a failed read has not shown
//! `Default` either), it asks again every [`POLL`] for at most [`WAIT`]. Then it calls [`Locker::request`]
//! once, whatever the desktop, and answers one `lock_result` with the reply and `waited_ms`. Nothing else happens:
//! no second call, no change to capture or input. jdvd confirms the lock from the session's lock flag, never from the
//! input desktop.

use std::io;
use std::sync::mpsc::channel;
use std::time::{Duration, Instant};

use jdv_platform_win::desktop::Desktop;
use jdv_platform_win::followed_desktops::kind_of;
use jdv_platform_win::lock::Locker;
use jdv_platform_win::sas_plan::Kind;
use jdv_proto::local_channel::LockResult;

use crate::agent_loop::LockLink;

/// How often the input desktop is read again while it is not `Default` (jdvd's lock-flag period).
// draft: PA-37
pub const POLL: Duration = Duration::from_millis(300);
/// The longest wait for `Default` before the call: jdvd's bound for the lock's confirmation.
// draft: PA-37
pub const WAIT: Duration = Duration::from_secs(5);
/// The lock thread's name, given to no other thread of the agent.
pub const THREAD: &str = "jdv-lock";

/// The lock thread's time: `Instant` and `thread::sleep` in the agent, a fake in tests.
pub trait LockClock {
    fn now(&self) -> Instant;
    fn sleep(&mut self, d: Duration);
}

/// The real clock.
#[cfg(windows)]
pub struct Win32LockClock;

#[cfg(windows)]
impl LockClock for Win32LockClock {
    fn now(&self) -> Instant {
        Instant::now()
    }
    fn sleep(&mut self, d: Duration) {
        std::thread::sleep(d);
    }
}

/// One `lock`: the wait for `Default`, then one call on the calling thread. Returns the answer and the last input
/// desktop read (its name, or the failure), for the log.
pub fn lock(
    desktop: &impl Desktop,
    locker: &impl Locker,
    clock: &mut impl LockClock,
) -> (LockResult, String) {
    let asked = clock.now();
    let (seen, waited) = loop {
        let read = desktop.input_name();
        let waited = clock.now().saturating_duration_since(asked);
        let on_default = matches!(&read, Ok(name) if kind_of(name) == Kind::Default);
        if on_default || waited >= WAIT {
            break (read.unwrap_or_else(|e| e.to_string()), waited);
        }
        clock.sleep(POLL.min(WAIT - waited));
    };
    let waited_ms = u32::try_from(waited.as_millis()).unwrap_or(u32::MAX);
    let answer = match locker.request() {
        (true, _) => LockResult::Initiated { waited_ms },
        (false, code) => LockResult::Refused { waited_ms, code },
    };
    (answer, seen)
}

/// Starts [`THREAD`] and returns the loop's end of it: each `()` sent is one `lock`, and its `lock_result` comes back
/// in the same order. The thread ends when the loop's end is dropped.
pub fn spawn<L, D, C>(locker: L, desktop: D, mut clock: C) -> io::Result<LockLink>
where
    L: Locker + Send + 'static,
    D: Desktop + Send + 'static,
    C: LockClock + Send + 'static,
{
    // Unbounded, as jdvd sends at most one `lock` per leave and each is answered (local-channel §1.2).
    let (ask, asked) = channel::<()>();
    let (answer, answers) = channel();
    std::thread::Builder::new()
        .name(THREAD.into())
        .spawn(move || {
            for () in asked {
                let (result, seen) = lock(&desktop, &locker, &mut clock);
                let on = desktop.thread_name().unwrap_or_else(|e| e.to_string());
                eprintln!("jdv-agent: lock: {result:?} from {on}, the input desktop {seen}");
                if answer.send(result).is_err() {
                    return;
                }
            }
        })?;
    Ok((ask, answers))
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::collections::VecDeque;
    use std::io::Write;
    use std::rc::Rc;
    use std::sync::{Arc, Mutex};

    use jdv_platform_win::desktop::Rights;
    use jdv_platform_win::lock::FakeLocker;
    use jdv_platform_win::probe::{Code, Failure};
    use jdv_proto::header::{HEADER_LEN, Header};
    use jdv_proto::local_channel::{LocalDirection, message_type};
    use jdv_proto::testing::local_type;

    use super::*;
    use crate::agent_loop::Agent;
    use crate::io::Message;
    use crate::windows::main::tests::Still;
    use crate::{Encode, MakeEncoder};

    /// `ERROR_ACCESS_DENIED`.
    const DENIED: u32 = 5;
    const REFUSED: LockResult = LockResult::Refused {
        waited_ms: 0,
        code: DENIED,
    };

    /// The input desktop's reads in order, the last repeated; an attach fails the test.
    #[derive(Clone)]
    struct Reads(Arc<Mutex<VecDeque<Result<&'static str, u32>>>>);

    impl Reads {
        fn new(reads: impl IntoIterator<Item = Result<&'static str, u32>>) -> Self {
            Self(Arc::new(Mutex::new(reads.into_iter().collect())))
        }
    }

    impl Desktop for Reads {
        fn input_name(&self) -> io::Result<String> {
            let mut reads = self.0.lock().unwrap();
            let read = if reads.len() > 1 {
                reads.pop_front()
            } else {
                reads.front().copied()
            };
            let fail = |code| {
                io::Error::other(Failure {
                    call: "OpenInputDesktop",
                    code: Code::Win32(code),
                })
            };
            read.unwrap().map(str::to_owned).map_err(fail)
        }
        fn attach_with(&self, _: Rights) -> io::Result<String> {
            panic!("the lock thread never attaches to the input desktop");
        }
        fn thread_name(&self) -> io::Result<String> {
            Ok(r"WinSta0\Default".into())
        }
    }

    /// Time that passes only by `sleep`, each recorded.
    struct FakeLockClock(Instant, Vec<Duration>);

    fn fake() -> FakeLockClock {
        FakeLockClock(Instant::now(), Vec::new())
    }

    impl LockClock for FakeLockClock {
        fn now(&self) -> Instant {
            self.0 + self.1.iter().sum::<Duration>()
        }
        fn sleep(&mut self, d: Duration) {
            self.1.push(d);
        }
    }

    /// A `FakeLocker` the test keeps while the lock thread calls it.
    struct Shared(Arc<FakeLocker>);

    impl Locker for Shared {
        fn request(&self) -> (bool, u32) {
            self.0.request()
        }
    }

    fn ms(n: u64) -> Duration {
        Duration::from_millis(n)
    }

    #[test]
    fn lock_on_default_calls_at_once_and_replies() {
        let (locker, mut clock) = (FakeLocker::new([Ok(())]), fake());
        let got = lock(&Reads::new([Ok("Default")]), &locker, &mut clock);
        assert_eq!(
            got,
            (LockResult::Initiated { waited_ms: 0 }, "Default".into())
        );
        assert_eq!((locker.calls().len(), clock.1.len()), (1, 0));
    }

    #[test]
    fn a_secure_desktop_is_waited_out_then_called() {
        let (locker, mut clock) = (FakeLocker::new([Ok(())]), fake());
        // A failed read has not shown `Default`: it is waited out as the secure desktop is.
        let reads = Reads::new([Ok("Winlogon"), Err(DENIED), Ok("Winlogon"), Ok("Default")]);
        let got = lock(&reads, &locker, &mut clock);
        assert_eq!(
            got,
            (LockResult::Initiated { waited_ms: 900 }, "Default".into())
        );
        assert_eq!(clock.1, [ms(300); 3]);
        assert_eq!(locker.calls().len(), 1);
    }

    #[test]
    fn five_seconds_on_a_secure_desktop_still_calls_once() {
        for reads in [Reads::new([Ok("Winlogon")]), Reads::new([Err(DENIED)])] {
            let (locker, mut clock) = (FakeLocker::new([Ok(())]), fake());
            let (got, _) = lock(&reads, &locker, &mut clock);
            assert_eq!(got, LockResult::Initiated { waited_ms: 5000 });
            // Reads at 0, 300, ... 4800 ms, then a last one at 5 s.
            let mut every = vec![ms(300); 16];
            every.push(ms(200));
            assert_eq!(clock.1, every);
            assert_eq!(locker.calls().len(), 1);
        }
    }

    #[test]
    fn a_zero_result_carries_its_code() {
        let (locker, mut clock) = (FakeLocker::new([Err(DENIED)]), fake());
        let (got, _) = lock(&Reads::new([Ok("Default")]), &locker, &mut clock);
        assert_eq!(got, REFUSED);
    }

    /// The loop's writer, read by the test.
    #[derive(Clone, Default)]
    struct Out(Rc<RefCell<Vec<u8>>>);

    impl Write for Out {
        fn write(&mut self, b: &[u8]) -> io::Result<usize> {
            self.0.borrow_mut().write(b)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn lock_is_honoured_while_paused() {
        let out = Out::default();
        let make: MakeEncoder<dyn Encode> = Box::new(|_, _| Err("no encoder".into()));
        let mut a: Agent<Still, Out, dyn Encode> = Agent::new(Still, out.clone(), make, vec![]);
        let locker = Arc::new(FakeLocker::new([Ok(())]));
        let link = spawn(Shared(locker.clone()), Reads::new([Ok("Default")]), fake());
        a.set_lock(link.unwrap());
        a.begin().unwrap(); // the agent starts paused: `ready` and `layout_report`, no `start`
        out.0.borrow_mut().clear();
        let lock = Message {
            ty: local_type(LocalDirection::JdvdToAgent, message_type::LOCK),
            body: vec![],
        };
        a.handle(&lock, 10).unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        while out.0.borrow().is_empty() && Instant::now() < deadline {
            std::thread::sleep(ms(1));
            a.drain_lock().unwrap();
        }
        // One `lock_result`, and nothing else: capture and input are as they were.
        let got = out.0.take();
        let h = Header::decode(&got[..HEADER_LEN]).unwrap();
        assert_eq!(
            (h.message_type, got.len()),
            (message_type::LOCK_RESULT, HEADER_LEN + h.length as usize)
        );
        let answer = LockResult::decode(&got[HEADER_LEN..]);
        assert_eq!(answer, Ok(LockResult::Initiated { waited_ms: 0 }));
        assert_eq!(locker.calls().len(), 1);
    }

    #[test]
    fn the_call_is_not_made_on_a_following_thread() {
        let locker = Arc::new(FakeLocker::new([Ok(()), Err(DENIED)]));
        let reads = Reads::new([Ok("Winlogon"), Ok("Default")]);
        let (ask, answers) = spawn(Shared(locker.clone()), reads, fake()).unwrap();
        ask.send(()).unwrap();
        ask.send(()).unwrap();
        assert_eq!(answers.recv(), Ok(LockResult::Initiated { waited_ms: 300 }));
        assert_eq!(answers.recv(), Ok(REFUSED));
        // Each call on the lock thread, which never attached (`Reads` fails the test on an attach).
        assert_eq!(locker.calls(), vec![Some(THREAD.to_owned()); 2]);
        // And the name is the lock thread's alone: no other thread of the agent is given it.
        let quoted = format!("{THREAD:?}");
        let mut dirs = vec![std::path::PathBuf::from(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/src"
        ))];
        let mut spelled = 0;
        while let Some(dir) = dirs.pop() {
            for entry in std::fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    dirs.push(path);
                } else if path.extension().is_some_and(|e| e == "rs") {
                    spelled += std::fs::read_to_string(&path)
                        .unwrap()
                        .matches(&quoted)
                        .count();
                }
            }
        }
        assert_eq!(
            spelled, 1,
            "only THREAD's definition spells the lock thread's name"
        );
    }
}
