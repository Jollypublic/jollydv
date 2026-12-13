//! Running as a Windows service: `jdvd.exe` is a LocalSystem service in session 0 (ADR-001 §1).
//!
//! The trait, its types, the event [`Queue`] and the [`FakeService`] build on every target; only `Win32Service` is
//! `cfg(windows)`. The control handler runs on the service control manager's thread and must never block:
//! it only pushes to the queue, which never waits for a reader.

use std::collections::VecDeque;
use std::io;
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};

/// A state the service reports to the service control manager.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    StartPending,
    Running,
    StopPending,
    Stopped,
    /// Stopped on a start error: `ERROR_SERVICE_SPECIFIC_ERROR` with this service-specific exit
    /// code, which is not 0.
    StoppedOnError(u32),
}

/// A control the service control manager sends the service.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    /// `SERVICE_CONTROL_STOP`.
    Stop,
    /// `SERVICE_CONTROL_SESSIONCHANGE`: the `WTS_*` reason code and the session it concerns.
    SessionChange { reason: u32, session: u32 },
}

/// What the service hands its reader: a control as it arrived, or a wake-up standing for one or more session
/// changes the full queue dropped (a session change is only a wake-up).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Popped {
    Event(Event),
    Wake,
}

/// Runs the process as a service, reports its state, and receives stop and session-change events.
pub trait Service {
    /// Connects the process to the service control manager as the service `name`, runs `main` on the thread it
    /// starts for the service, and returns once the service has stopped.
    fn run(&self, name: &str, main: Box<dyn FnOnce() + Send>) -> io::Result<()>;
    /// Reports `state` to the service control manager.
    fn report(&self, state: State) -> io::Result<()>;
    /// Waits for the next stop, session change or wake-up.
    fn next_event(&self) -> io::Result<Popped>;
}

/// The most events the queue holds: a design bound, not a Windows figure.
pub const QUEUE_CAPACITY: usize = 64;

#[derive(Debug)]
struct Pending {
    events: VecDeque<Event>,
    /// A stop that found the queue full: its own slot, so a stop is never lost.
    stop: bool,
    /// A session change that found the queue full was dropped.
    woken: bool,
}

/// The control handler's queue: [`push`](Queue::push) never blocks, [`pop`](Queue::pop) waits.
#[derive(Debug)]
pub struct Queue {
    pending: Mutex<Pending>,
    ready: Condvar,
}

impl Default for Queue {
    fn default() -> Self {
        Self::new()
    }
}

impl Queue {
    /// An empty queue of at most [`QUEUE_CAPACITY`] events, allocated now so a push never allocates.
    pub fn new() -> Self {
        Self {
            pending: Mutex::new(Pending {
                events: VecDeque::with_capacity(QUEUE_CAPACITY),
                stop: false,
                woken: false,
            }),
            ready: Condvar::new(),
        }
    }

    // A panic elsewhere never stops the handler pushing: the state is valid at every step, so a poison is ignored.
    fn lock(&self) -> MutexGuard<'_, Pending> {
        self.pending.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Queues `event` and returns without waiting for a reader. With the queue full, a stop takes its own slot and
    /// a session change is dropped, leaving the wake flag set.
    pub fn push(&self, event: Event) {
        let mut pending = self.lock();
        if pending.events.len() < QUEUE_CAPACITY {
            pending.events.push_back(event);
        } else if event == Event::Stop {
            pending.stop = true;
        } else {
            pending.woken = true;
        }
        drop(pending);
        self.ready.notify_one();
    }

    /// Waits until there is something: the queued events in order, then a stop that found the queue full, then one
    /// [`Popped::Wake`] for any dropped session changes (the pop clears the flag).
    pub fn pop(&self) -> Popped {
        let mut pending = self.lock();
        loop {
            if let Some(event) = pending.events.pop_front() {
                return Popped::Event(event);
            }
            if pending.stop {
                pending.stop = false;
                return Popped::Event(Event::Stop);
            }
            if pending.woken {
                pending.woken = false;
                return Popped::Wake;
            }
            pending = self
                .ready
                .wait(pending)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }
}

/// A service for tests: runs `main` on the caller's thread, records what is reported, and hands out its script of
/// events in order; an exhausted script is [`io::ErrorKind::UnexpectedEof`].
#[derive(Debug, Default)]
pub struct FakeService {
    script: Mutex<VecDeque<Popped>>,
    reported: Mutex<Vec<State>>,
    names: Mutex<Vec<String>>,
}

pub use FakeService as Fake;

impl FakeService {
    pub fn new(script: impl IntoIterator<Item = Popped>) -> Self {
        Self {
            script: Mutex::new(script.into_iter().collect()),
            ..Self::default()
        }
    }

    /// The states reported so far, in order.
    pub fn reported(&self) -> Vec<State> {
        self.reported
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// The names `run` was called with, in order.
    pub fn names(&self) -> Vec<String> {
        self.names
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

impl Service for FakeService {
    fn run(&self, name: &str, main: Box<dyn FnOnce() + Send>) -> io::Result<()> {
        self.names
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(name.to_owned());
        main();
        Ok(())
    }

    fn report(&self, state: State) -> io::Result<()> {
        self.reported
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(state);
        Ok(())
    }

    fn next_event(&self) -> io::Result<Popped> {
        self.script
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .pop_front()
            .ok_or_else(|| io::ErrorKind::UnexpectedEof.into())
    }
}

#[cfg(windows)]
pub use win32::{Win32Service, Win32Service as Win32};

#[cfg(windows)]
mod win32 {
    use std::ffi::c_void;
    use std::io;
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::sync::{LazyLock, Mutex, OnceLock, PoisonError};

    use windows::Win32::Foundation::{
        ERROR_CALL_NOT_IMPLEMENTED, ERROR_SERVICE_SPECIFIC_ERROR, NO_ERROR, WIN32_ERROR,
    };
    use windows::Win32::System::RemoteDesktop::WTSSESSION_NOTIFICATION;
    use windows::Win32::System::Services::*;
    use windows::core::{PCWSTR, PWSTR};

    use super::{Event, Popped, Queue, Service, State};

    /// The wait hint of a pending state: the draft 20 s stop bound, which `SELFTEST service`
    /// measures.
    const WAIT_HINT_MS: u32 = 20_000;

    /// What the handler pushes and [`Win32Service::next_event`] pops.
    static QUEUE: LazyLock<Queue> = LazyLock::new(Queue::new);
    /// The service's name, NUL-terminated, and its main, from `run` to the service main.
    type Starting = (Vec<u16>, Box<dyn FnOnce() + Send>);
    static STARTING: Mutex<Option<Starting>> = Mutex::new(None);
    /// What `RegisterServiceCtrlHandlerExW` returned: the status handle's value, or its OS error code.
    static REGISTERED: OnceLock<Result<usize, i32>> = OnceLock::new();
    /// The last checkpoint reported: each pending report takes the next one.
    static CHECKPOINT: AtomicU32 = AtomicU32::new(0);

    /// The Win32 service, one per process. Each failed call's error is its OS error code, as Windows gave it
    /// ([`io::Error::raw_os_error`]).
    ///
    /// Wraps [`StartServiceCtrlDispatcherW`], [`RegisterServiceCtrlHandlerExW`] and [`SetServiceStatus`]. Once
    /// running it accepts `SERVICE_ACCEPT_STOP` and `SERVICE_ACCEPT_SESSIONCHANGE` and nothing else, so neither
    /// shutdown nor pre-shutdown; a session change arrives as a [`WTSSESSION_NOTIFICATION`]. It
    /// installs no console control handler.
    ///
    /// [`StartServiceCtrlDispatcherW`]: windows::Win32::System::Services::StartServiceCtrlDispatcherW
    /// [`RegisterServiceCtrlHandlerExW`]: windows::Win32::System::Services::RegisterServiceCtrlHandlerExW
    /// [`SetServiceStatus`]: windows::Win32::System::Services::SetServiceStatus
    /// [`WTSSESSION_NOTIFICATION`]: windows::Win32::System::RemoteDesktop::WTSSESSION_NOTIFICATION
    #[derive(Clone, Copy, Debug, Default)]
    pub struct Win32Service;

    impl Service for Win32Service {
        /// Calls the dispatcher with one entry; a failure, such as 1063 for a process the service control manager
        /// did not start, is returned unchanged. `jdvd --foreground` never calls it. A panic in `main` ends the
        /// process: it cannot unwind into the dispatcher.
        fn run(&self, name: &str, main: Box<dyn FnOnce() + Send>) -> io::Result<()> {
            let mut wide: Vec<u16> = name.encode_utf16().chain([0]).collect();
            // Made now, so the handler never allocates it.
            LazyLock::force(&QUEUE);
            *lock(&STARTING) = Some((wide.clone(), main));
            let table = [
                SERVICE_TABLE_ENTRYW {
                    lpServiceName: PWSTR(wide.as_mut_ptr()),
                    lpServiceProc: Some(service_main),
                },
                SERVICE_TABLE_ENTRYW::default(),
            ];
            // SAFETY: `table` is one entry and the null entry that ends it; its name is NUL-terminated and, like
            // the table, outlives the call, which returns once the service has stopped.
            let dispatched = unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) };
            // A main the dispatcher never started is dropped here.
            lock(&STARTING).take();
            dispatched.map_err(|e| io::Error::from_raw_os_error(os_code(&e)))
        }

        /// Reports `state`, accepting stop and session change only when running; a pending state carries the wait
        /// hint and the next checkpoint. Before the handler is registered it is an error.
        fn report(&self, state: State) -> io::Result<()> {
            let handle = match REGISTERED.get() {
                Some(Ok(handle)) => SERVICE_STATUS_HANDLE(*handle as *mut c_void),
                Some(Err(code)) => return Err(io::Error::from_raw_os_error(*code)),
                None => {
                    return Err(io::Error::new(
                        io::ErrorKind::NotConnected,
                        "the service control handler is not registered",
                    ));
                }
            };
            let (current, accepted, pending) = match state {
                State::StartPending => (SERVICE_START_PENDING, 0, true),
                State::Running => (
                    SERVICE_RUNNING,
                    SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SESSIONCHANGE,
                    false,
                ),
                State::StopPending => (SERVICE_STOP_PENDING, 0, true),
                State::Stopped | State::StoppedOnError(_) => (SERVICE_STOPPED, 0, false),
            };
            let (exit, specific) = match state {
                State::StoppedOnError(code) => (ERROR_SERVICE_SPECIFIC_ERROR.0, code),
                _ => (NO_ERROR.0, 0),
            };
            let status = SERVICE_STATUS {
                dwServiceType: SERVICE_WIN32_OWN_PROCESS,
                dwCurrentState: current,
                dwControlsAccepted: accepted,
                dwWin32ExitCode: exit,
                dwServiceSpecificExitCode: specific,
                dwCheckPoint: if pending {
                    CHECKPOINT.fetch_add(1, Ordering::Relaxed) + 1
                } else {
                    0
                },
                dwWaitHint: if pending { WAIT_HINT_MS } else { 0 },
            };
            // SAFETY: `handle` is the one `RegisterServiceCtrlHandlerExW` returned, which is never closed; `status`
            // is a live SERVICE_STATUS the call only reads.
            unsafe { SetServiceStatus(handle, &status) }
                .map_err(|e| io::Error::from_raw_os_error(os_code(&e)))
        }

        fn next_event(&self) -> io::Result<Popped> {
            Ok(QUEUE.pop())
        }
    }

    // A panic elsewhere never stops the service starting: the slot is valid at every step, so a poison is ignored.
    fn lock(slot: &Mutex<Option<Starting>>) -> std::sync::MutexGuard<'_, Option<Starting>> {
        slot.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A failed call's Win32 code, as `GetLastError` gave it, or its `HRESULT` if it has none.
    fn os_code(error: &windows::core::Error) -> i32 {
        WIN32_ERROR::from_error(error).map_or(error.code().0, |code| code.0.cast_signed())
    }

    /// The service main, on the thread the dispatcher starts: registers the handler, then runs `run`'s main. A
    /// failed registration leaves its code for `report` to return.
    unsafe extern "system" fn service_main(_argc: u32, _argv: *mut PWSTR) {
        let Some((name, main)) = lock(&STARTING).take() else {
            return;
        };
        // SAFETY: `name` is NUL-terminated and outlives the call; `handler` lives as long as the process and takes
        // no context.
        let registered =
            unsafe { RegisterServiceCtrlHandlerExW(PCWSTR(name.as_ptr()), Some(handler), None) };
        let _ = REGISTERED.set(registered.map(|h| h.0 as usize).map_err(|e| os_code(&e)));
        main();
    }

    /// The control handler, on the dispatcher's thread: it only queues a stop or a session change and returns
    /// at once. `NO_ERROR` for those and for an interrogate, `ERROR_CALL_NOT_IMPLEMENTED` for any other control,
    /// as the HandlerEx page has them.
    unsafe extern "system" fn handler(
        control: u32,
        event_type: u32,
        data: *mut c_void,
        _context: *mut c_void,
    ) -> u32 {
        match control {
            SERVICE_CONTROL_STOP => QUEUE.push(Event::Stop),
            SERVICE_CONTROL_SESSIONCHANGE => {
                // SAFETY: for a session change `data` is null or a WTSSESSION_NOTIFICATION that is live for this
                // call (HandlerEx); it is read here and not kept.
                let note = unsafe { data.cast::<WTSSESSION_NOTIFICATION>().as_ref() };
                // Without one there is nothing true to queue; the tracker's 3 s re-query covers it.
                if let Some(note) = note {
                    QUEUE.push(Event::SessionChange {
                        reason: event_type,
                        session: note.dwSessionId,
                    });
                }
            }
            SERVICE_CONTROL_INTERROGATE => {}
            _ => return ERROR_CALL_NOT_IMPLEMENTED.0,
        }
        NO_ERROR.0
    }

    #[cfg(test)]
    mod tests {
        use std::ptr::null_mut;
        use std::sync::mpsc;
        use std::time::Duration;

        use super::*;

        #[test]
        fn report_before_run_is_an_error_not_a_crash() {
            for state in [
                State::StartPending,
                State::Running,
                State::StopPending,
                State::Stopped,
                State::StoppedOnError(1),
            ] {
                let error = Win32Service
                    .report(state)
                    .expect_err("no handler is registered");
                assert_eq!(error.kind(), io::ErrorKind::NotConnected);
            }
        }

        #[test]
        fn the_handler_answers_as_the_handlerex_page_has_it() {
            let mut note = WTSSESSION_NOTIFICATION {
                cbSize: size_of::<WTSSESSION_NOTIFICATION>()
                    .try_into()
                    .expect("small"),
                dwSessionId: 7,
            };
            let note: *mut c_void = (&raw mut note).cast();
            // SAFETY: the handler reads `data` only for a session change, where it is a live notification.
            let answer = |control, data| unsafe { handler(control, 5, data, null_mut()) };
            assert_eq!(answer(SERVICE_CONTROL_STOP, null_mut()), NO_ERROR.0);
            assert_eq!(answer(SERVICE_CONTROL_SESSIONCHANGE, note), NO_ERROR.0);
            assert_eq!(answer(SERVICE_CONTROL_INTERROGATE, null_mut()), NO_ERROR.0);
            for other in [
                SERVICE_CONTROL_SHUTDOWN,
                SERVICE_CONTROL_PRESHUTDOWN,
                SERVICE_CONTROL_PAUSE,
            ] {
                assert_eq!(answer(other, null_mut()), ERROR_CALL_NOT_IMPLEMENTED.0);
            }
            // Popped on a thread, so a control the handler failed to queue fails the test instead of hanging it.
            let (popped, events) = mpsc::channel();
            std::thread::spawn(move || {
                for _ in 0..2 {
                    popped
                        .send(Win32Service.next_event())
                        .expect("the test waits");
                }
            });
            let next = || {
                events
                    .recv_timeout(Duration::from_secs(5))
                    .expect("queued")
                    .expect("popped")
            };
            assert_eq!(next(), Popped::Event(Event::Stop));
            let change = Event::SessionChange {
                reason: 5,
                session: 7,
            };
            assert_eq!(next(), Popped::Event(change));
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc;
    use std::time::Duration;

    use super::*;

    fn change(session: u32) -> Event {
        Event::SessionChange { reason: 5, session }
    }

    fn fill(queue: &Queue) {
        for session in 0..QUEUE_CAPACITY {
            queue.push(change(u32::try_from(session).expect("small")));
        }
    }

    fn drain(queue: &Queue) {
        for session in 0..QUEUE_CAPACITY {
            let session = u32::try_from(session).expect("small");
            assert_eq!(queue.pop(), Popped::Event(change(session)));
        }
    }

    #[test]
    fn a_full_queue_keeps_a_stop() {
        let queue = Queue::new();
        fill(&queue);
        queue.push(Event::Stop);
        drain(&queue);
        assert_eq!(queue.pop(), Popped::Event(Event::Stop));
    }

    #[test]
    fn a_dropped_session_change_pops_as_wake_once() {
        let queue = Queue::new();
        fill(&queue);
        queue.push(change(100));
        queue.push(change(101));
        drain(&queue);
        assert_eq!(queue.pop(), Popped::Wake);
        // The pop cleared the flag: what comes out next is what is pushed next, not a second wake.
        queue.push(Event::Stop);
        assert_eq!(queue.pop(), Popped::Event(Event::Stop));
    }

    #[test]
    fn push_never_blocks_with_no_reader() {
        let (done, finished) = mpsc::channel();
        std::thread::spawn(move || {
            let queue = Queue::new();
            for session in 0..=QUEUE_CAPACITY {
                queue.push(change(u32::try_from(session).expect("small")));
            }
            done.send(()).expect("the test waits");
        });
        finished
            .recv_timeout(Duration::from_secs(5))
            .expect("65 pushes returned");
    }

    #[test]
    fn events_come_out_in_order() {
        let queue = Queue::new();
        queue.push(change(1));
        queue.push(Event::Stop);
        queue.push(change(2));
        assert_eq!(queue.pop(), Popped::Event(change(1)));
        assert_eq!(queue.pop(), Popped::Event(Event::Stop));
        assert_eq!(queue.pop(), Popped::Event(change(2)));
    }

    #[test]
    fn the_fake_replays_its_script() {
        let fake = FakeService::new([
            Popped::Event(change(3)),
            Popped::Wake,
            Popped::Event(Event::Stop),
        ]);
        let (ran, main_ran) = mpsc::channel();
        fake.run(
            "jdvd",
            Box::new(move || ran.send(()).expect("the test waits")),
        )
        .expect("the fake runs");
        main_ran.try_recv().expect("main ran");
        fake.report(State::StartPending).expect("reported");
        fake.report(State::Running).expect("reported");
        assert_eq!(fake.names(), ["jdvd"]);
        assert_eq!(fake.reported(), [State::StartPending, State::Running]);
        assert_eq!(
            fake.next_event().expect("scripted"),
            Popped::Event(change(3))
        );
        assert_eq!(fake.next_event().expect("scripted"), Popped::Wake);
        assert_eq!(
            fake.next_event().expect("scripted"),
            Popped::Event(Event::Stop)
        );
        assert_eq!(
            fake.next_event().expect_err("exhausted").kind(),
            io::ErrorKind::UnexpectedEof
        );
    }
}
