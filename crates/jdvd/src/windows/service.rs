//! `jdvd` as a Windows service.
//!
//! Once running, one thread only waits in `next_event` (it has no time-out) and forwards each control to
//! [`watch`], which turns a stop into the graceful shutdown and any other control into [`Tracker::wake`], and
//! asks the console query when the tracker says one is due. No console control handler is installed.

use std::future::{Future, pending};
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::time::Duration;

use jdv_platform_win::console::Tracker;
use jdv_platform_win::console_query::{Clock, ConsoleQuery};
use jdv_platform_win::eventlog::EventLog;
use jdv_platform_win::service::{Event, Popped, Service, State};
use tokio::sync::watch;

use crate::bundle::LoadError;
use crate::server::TlsRefused;

/// The service's name.
pub const NAME: &str = "jdvd";

/// How long the graceful shutdown may run after a stop before serving is cut: the 20 s a stop has,
/// less 2 s for reporting stopped and the process's exit. A draft: `SELFTEST service` times the stop.
pub const GRACE: Duration = Duration::from_secs(18);
const _: () = assert!(GRACE.as_secs() < 20, "a stop completes within 20 s");

/// A control as [`watch`] sees it: a stop or not, so nothing can rest on a session change's reason.
pub trait Control: Send + 'static {
    fn is_stop(&self) -> bool;
}

impl Control for Popped {
    fn is_stop(&self) -> bool {
        matches!(self, Popped::Event(Event::Stop))
    }
}

/// Resolves when the service is to stop.
pub type Stop = Pin<Box<dyn Future<Output = ()> + Send>>;
/// Called by the serving function once the bundle is loaded and the TLS configuration made: reports running.
pub type Bound = Box<dyn FnOnce() + Send>;

/// What the service main runs on.
pub struct Host<S> {
    pub service: Arc<S>,
    pub console: Arc<dyn ConsoleQuery + Send + Sync>,
    pub clock: Arc<dyn Clock + Send + Sync>,
    /// The runtime `serve` runs on, from the dispatcher's service thread.
    pub rt: tokio::runtime::Handle,
    pub grace: Duration,
    /// Where the line of a failed stop is written.
    pub log: Arc<dyn EventLog + Send + Sync>,
}

/// Writes `line` to the event log with the event ID `id`; a failed write is logged and nothing more.
pub fn write_line(log: &dyn EventLog, id: u32, line: &str) {
    if let Err(e) = log.error(id, line) {
        log::warn!("the event log write failed with {e}");
    }
}

/// Runs `serve` as the service [`NAME`] and returns what it returned; the outer error is the dispatcher's own
/// (1063 for a process the service control manager did not start). The dispatcher may return as soon as stopped
/// is reported, so the outcome is sent before that report and waited for here; a main never started drops it.
pub fn start<S, F, Fut>(host: Host<S>, serve: F) -> io::Result<io::Result<()>>
where
    S: Service + Send + Sync + 'static,
    F: FnOnce(Stop, Bound) -> Fut + Send + 'static,
    Fut: Future<Output = io::Result<()>>,
{
    let (service, (out, served)) = (host.service.clone(), mpsc::channel());
    service.run(NAME, Box::new(move || service_main(host, serve, &out)))?;
    Ok(served
        .recv()
        .unwrap_or_else(|_| Err(io::Error::other("the service main never ran"))))
}

/// Reports `state`; a failed report is logged and the service goes on.
pub fn report<S: Service>(service: &S, state: State) {
    if let Err(e) = service.report(state) {
        log::warn!("the service could not report {state:?}: {e}");
    }
}

fn service_main<S, F, Fut>(host: Host<S>, serve: F, out: &Sender<io::Result<()>>)
where
    S: Service + Send + Sync + 'static,
    F: FnOnce(Stop, Bound) -> Fut,
    Fut: Future<Output = io::Result<()>>,
{
    let (service, console, clock, grace) = (host.service, host.console, host.clock, host.grace);
    let events = host.log;
    report(&*service, State::StartPending);
    let (stopping, stop_rx) = watch::channel(false);
    let stop: Stop = Box::pin(stopped(stop_rx.clone()));
    let running = service.clone();
    // No control is accepted before running, so the threads start with it.
    let bound: Bound = Box::new(move || {
        report(&*running, State::Running);
        let (events, received) = mpsc::channel();
        let pump = running.clone();
        std::thread::spawn(move || forward(|| pump.next_event(), &events));
        std::thread::spawn(move || {
            watch(&received, &*console, &*clock);
            report(&*running, State::StopPending);
            let _ = stopping.send(true);
        });
    });
    let served = host.rt.block_on(async move {
        let cut = async move {
            stopped(stop_rx).await;
            tokio::time::sleep(grace).await;
        };
        let overran = || io::Error::new(io::ErrorKind::TimedOut, "the stop overran its grace");
        tokio::select! {
            served = serve(stop, bound) => served,
            () = cut => Err(overran()),
        }
    });
    let state = match &served {
        Ok(()) => State::Stopped,
        Err(e) => {
            let (line, code) = (format!("jdvd: {e}"), exit_code(e));
            log::error!("{line}");
            write_line(&*events, code, &line);
            State::StoppedOnError(code)
        }
    };
    drop(out.send(served));
    report(&*service, state);
}

/// Web bundle refused (a draft until `SELFTEST service-badflag` has run).
pub const EXIT_WEB_DIR: u32 = 3;
/// The TLS pair refused, unreadable or not written.
pub const EXIT_TLS: u32 = 4;
/// Anything else that ended serving: the bind after its retries, a stop that overran its grace.
pub const EXIT_SERVE: u32 = 5;

/// The service-specific exit code of a serving error.
pub fn exit_code(e: &io::Error) -> u32 {
    match e.get_ref() {
        Some(inner) if inner.is::<LoadError>() => EXIT_WEB_DIR,
        Some(inner) if inner.is::<TlsRefused>() => EXIT_TLS,
        _ => EXIT_SERVE,
    }
}

/// Resolves once a stop has been sent; never, if none will be.
async fn stopped(mut rx: watch::Receiver<bool>) {
    if rx.wait_for(|stop| *stop).await.is_err() {
        pending::<()>().await;
    }
}

/// Forwards each control `next` pops until it fails or nobody receives.
fn forward<C>(mut next: impl FnMut() -> io::Result<C>, to: &Sender<C>) {
    let failed = |e: &io::Error| log::error!("the service's controls failed: {e}; stopping");
    while let Ok(control) = next().inspect_err(failed)
        && to.send(control).is_ok()
    {}
}

/// Until a stop: queries the console whenever the tracker says one is due, and makes every other control a
/// wake-up. Controls that can no longer arrive count as a stop: a service that cannot hear its stop must not run.
fn watch<C: Control>(controls: &Receiver<C>, console: &dyn ConsoleQuery, clock: &dyn Clock) {
    let mut tracker = Tracker::new(clock.now_us());
    loop {
        let now = clock.now_us();
        if tracker.next_query(now) == 0
            && let Some(seen) = tracker.on_query(now, console.current())
        {
            // Logged only: each console session's supervisor (windows/supervise.rs) asks the console itself.
            log::info!("console session: {seen:?}");
        }
        let wait = Duration::from_micros(tracker.next_query(clock.now_us()));
        match controls.recv_timeout(wait) {
            Ok(control) if control.is_stop() => return,
            Ok(_) => tracker.wake(),
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => return,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use State::*;
    use jdv_platform_win::{console_query::FakeClock, eventlog, service::Fake};
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// An event log that keeps what the service had reported when each write came.
    struct Seen {
        fake: Arc<Fake>,
        fail: Option<u32>,
        calls: std::sync::Mutex<Vec<(u32, String, Vec<State>)>>,
    }

    impl EventLog for Seen {
        fn error(&self, id: u32, line: &str) -> Result<(), u32> {
            let seen = self.fake.reported();
            self.calls.lock().unwrap().push((id, line.to_owned(), seen));
            self.fail.map_or(Ok(()), Err)
        }
    }

    fn seen(fake: &Arc<Fake>, fail: Option<u32>) -> Arc<Seen> {
        let calls = Default::default();
        Arc::new(Seen {
            fake: fake.clone(),
            fail,
            calls,
        })
    }

    /// The line and the code are written before stopped is reported.
    #[test]
    fn an_error_s_line_is_written_with_its_code_before_stopped() {
        let fake = Arc::new(Fake::new([STOP]));
        let log = seen(&fake, None);
        let (_, served) = run_logged(&fake, GRACE, log.clone(), |_, _| async {
            Err(io::Error::other(TlsRefused("pair".into())))
        });
        let line = format!("jdvd: {}", served.unwrap_err());
        let calls = log.calls.lock().unwrap();
        assert_eq!(*calls, [(4, line, vec![StartPending])]);
        assert_eq!(fake.reported(), [StartPending, StoppedOnError(4)]);
    }

    #[test]
    fn a_clean_stop_writes_nothing() {
        let fake = Arc::new(Fake::new([STOP]));
        let log = Arc::new(eventlog::Fake::default());
        let (_, served) = run_logged(&fake, GRACE, log.clone(), serve_until_stop);
        served.expect("the stop ended serving");
        assert!(log.calls().is_empty());
    }

    #[test]
    fn a_failed_write_still_reports_the_code() {
        let fake = Arc::new(Fake::new([STOP]));
        let log = seen(&fake, Some(5));
        let (_, served) = run_logged(&fake, GRACE, log.clone(), refused);
        assert!(served.is_err());
        assert_eq!(log.calls.lock().unwrap().len(), 1);
        assert_eq!(fake.reported(), [StartPending, StoppedOnError(5)]);
    }

    /// What a service that bound, then was stopped, reports.
    const ALL: [State; 4] = [StartPending, Running, StopPending, Stopped];
    const STOP: Popped = Popped::Event(Event::Stop);

    /// A console query that counts its calls and never finds a console.
    #[derive(Default)]
    struct Counted(AtomicUsize);

    impl ConsoleQuery for Counted {
        fn current(&self) -> Option<u32> {
            self.0.fetch_add(1, Ordering::Relaxed);
            None
        }
        fn session_of(&self, _: u32) -> io::Result<u32> {
            Err(io::ErrorKind::NotFound.into())
        }
    }

    /// Runs `serve` as the service `service`, with a clock that never moves; returns the console and what it served.
    fn run<S, F, Fut>(service: &Arc<S>, grace: Duration, serve: F) -> (Arc<Counted>, io::Result<()>)
    where
        S: Service + Send + Sync + 'static,
        F: FnOnce(Stop, Bound) -> Fut + Send + 'static,
        Fut: Future<Output = io::Result<()>>,
    {
        run_logged(service, grace, Arc::new(eventlog::Fake::default()), serve)
    }

    fn run_logged<S, F, Fut>(
        service: &Arc<S>,
        grace: Duration,
        log: Arc<dyn EventLog + Send + Sync>,
        serve: F,
    ) -> (Arc<Counted>, io::Result<()>)
    where
        S: Service + Send + Sync + 'static,
        F: FnOnce(Stop, Bound) -> Fut + Send + 'static,
        Fut: Future<Output = io::Result<()>>,
    {
        let rt = tokio::runtime::Runtime::new().expect("a runtime");
        let console = Arc::new(Counted::default());
        let host = Host {
            service: service.clone(),
            console: console.clone(),
            clock: Arc::new(FakeClock::new(0)),
            rt: rt.handle().clone(),
            grace,
            log,
        };
        (console, start(host, serve).expect("the dispatcher ran"))
    }

    /// Binds, then serves until the stop, for at most 5 s.
    async fn serve_until_stop(stop: Stop, bound: Bound) -> io::Result<()> {
        bound();
        let late = |_| io::Error::other("no stop within 5 s");
        tokio::time::timeout(Duration::from_secs(5), stop)
            .await
            .map_err(late)
    }

    async fn refused(_: Stop, _: Bound) -> io::Result<()> {
        Err(io::ErrorKind::AddrInUse.into())
    }

    fn change(reason: u32) -> Popped {
        Popped::Event(Event::SessionChange { reason, session: 1 })
    }

    #[test]
    fn a_stop_event_starts_the_shutdown() {
        let fake = Arc::new(Fake::new([STOP]));
        let (_, served) = run(&fake, GRACE, serve_until_stop);
        served.expect("the stop ended serving");
        assert_eq!(fake.names(), [NAME]);
        assert_eq!(fake.reported(), ALL);
    }

    #[test]
    fn a_session_change_only_wakes_the_tracker() {
        let fake = Arc::new(Fake::new([change(5), Popped::Wake, STOP]));
        let (console, served) = run(&fake, GRACE, serve_until_stop);
        served.expect("only the stop ended serving");
        // The clock never moves, so only a wake makes a query due again: the first query, then one per wake.
        assert_eq!(console.0.load(Ordering::Relaxed), 3);
        assert_eq!(fake.reported(), ALL);
    }

    /// A control: a session change whose reason code panics when anything reads it, or with none a stop.
    struct Poisoned(Option<PoisonedReason>);

    struct PoisonedReason;

    impl std::fmt::Debug for PoisonedReason {
        fn fmt(&self, _: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            panic!("the reason code was read")
        }
    }

    impl Control for Poisoned {
        fn is_stop(&self) -> bool {
            self.0.is_none()
        }
    }

    #[test]
    fn the_reason_code_is_never_read() {
        let (to, controls) = mpsc::channel();
        let mut script = [Poisoned(Some(PoisonedReason)), Poisoned(None)].into_iter();
        let eof = || io::Error::from(io::ErrorKind::UnexpectedEof);
        forward(|| script.next().ok_or_else(eof), &to);
        let console = Counted::default();
        watch(&controls, &console, &FakeClock::new(0));
        assert_eq!(console.0.load(Ordering::Relaxed), 2, "a wake");
        // Whatever its reason, a session change is no stop.
        let stops = [0, 1, 5, 9, u32::MAX].map(|reason| change(reason).is_stop());
        assert_eq!(stops, [false; 5]);
    }

    #[test]
    fn running_is_reported_only_after_the_bind() {
        let fake = Arc::new(Fake::new([STOP]));
        let seen = fake.clone();
        let (_, served) = run(&fake, GRACE, move |stop, bound| {
            assert_eq!(seen.reported(), [StartPending]);
            serve_until_stop(stop, bound)
        });
        served.expect("the stop ended serving");
        assert_eq!(fake.reported(), ALL);
        // A bind that fails reports no running, and serving's error comes back.
        let fake = Arc::new(Fake::new([STOP]));
        let (_, served) = run(&fake, GRACE, refused);
        assert_eq!(served.unwrap_err().kind(), io::ErrorKind::AddrInUse);
        assert_eq!(fake.reported(), [StartPending, StoppedOnError(5)]);
    }

    #[test]
    fn a_stop_that_hangs_is_cut_at_the_grace() {
        let fake = Arc::new(Fake::new([STOP]));
        let (_, served) = run(&fake, Duration::from_millis(50), |_, bound| async {
            bound();
            pending().await
        });
        assert_eq!(served.unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert_eq!(
            fake.reported(),
            [StartPending, Running, StopPending, StoppedOnError(5)]
        );
    }

    /// A refused bundle stops the start with 3, and running is never reported.
    #[test]
    fn a_refused_bundle_stops_with_3_and_never_runs() {
        let fake = Arc::new(Fake::new([STOP]));
        let (_, served) = run(&fake, GRACE, |_, _| async {
            let e = LoadError {
                path: "web".into(),
                reason: "refused".into(),
            };
            Err(io::Error::other(e))
        });
        assert!(served.is_err());
        assert_eq!(fake.reported(), [StartPending, StoppedOnError(3)]);
    }

    /// An error after running stops with its code, not a plain stopped.
    #[test]
    fn an_error_after_running_stops_with_its_code() {
        let fake = Arc::new(Fake::new([STOP]));
        let (_, served) = run(&fake, GRACE, |stop, bound| async {
            bound();
            stop.await;
            Err(io::Error::other(TlsRefused("pair".into())))
        });
        assert!(served.is_err());
        let want = [StartPending, Running, StopPending, StoppedOnError(4)];
        assert_eq!(fake.reported(), want);
    }

    #[test]
    fn the_five_codes_differ_and_none_is_0() {
        let other = io::Error::from(io::ErrorKind::AddrInUse);
        let codes = [1, 2, EXIT_WEB_DIR, EXIT_TLS, exit_code(&other)];
        assert_eq!(codes, [1, 2, 3, 4, EXIT_SERVE]);
        assert_eq!(EXIT_SERVE, 5);
        let unique: std::collections::HashSet<_> = codes.into_iter().collect();
        assert_eq!(unique.len(), 5);
        assert!(!unique.contains(&0));
    }

    /// A dispatcher as `StartServiceCtrlDispatcherW` is: the service main on a thread of its own, and `run`
    /// returning once stopped is reported, while the main's thread is still in that report.
    struct Dispatcher(Fake);

    impl Service for Dispatcher {
        fn run(&self, name: &str, main: Box<dyn FnOnce() + Send>) -> io::Result<()> {
            self.0.run(name, Box::new(|| {}))?;
            std::thread::spawn(main);
            for _ in 0..500 {
                if matches!(self.0.reported().last(), Some(Stopped | StoppedOnError(_))) {
                    return Ok(());
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(io::ErrorKind::TimedOut.into())
        }

        fn report(&self, state: State) -> io::Result<()> {
            self.0.report(state)?;
            if matches!(state, Stopped | StoppedOnError(_)) {
                // The dispatcher's caller goes on while this thread is still here.
                std::thread::sleep(Duration::from_secs(1));
            }
            Ok(())
        }

        fn next_event(&self) -> io::Result<Popped> {
            self.0.next_event()
        }
    }

    /// #1664: the outcome reaches `start`'s caller though the dispatcher returns at stopped, before the
    /// service main's thread is done: a clean stop is `Ok`, and serving's error, such as a no-restart one, is kept.
    #[test]
    fn the_outcome_survives_a_dispatcher_that_returns_at_stopped() {
        let dispatcher = Arc::new(Dispatcher(Fake::new([STOP])));
        let (_, served) = run(&dispatcher, GRACE, serve_until_stop);
        served.expect("a clean stop is no error");
        assert_eq!(dispatcher.0.reported(), ALL);
        let dispatcher = Arc::new(Dispatcher(Fake::new([])));
        let (_, served) = run(&dispatcher, GRACE, refused);
        assert_eq!(served.unwrap_err().kind(), io::ErrorKind::AddrInUse);
        assert_eq!(dispatcher.0.reported(), [StartPending, StoppedOnError(5)]);
    }

    /// The service control manager sends no stop to a service whose start
    /// is pending, so a port held for ever must fail the start, rather than leave the service start-pending and
    /// unstoppable: each wait inside a stop's 20 s, all of them inside the supervisor's 30 s of failures in a row,
    /// and each try reporting start-pending again, so that its checkpoint rises.
    #[test]
    fn under_the_scm_a_port_held_for_ever_fails_the_start() {
        use crate::win_platform::{Retry, bind_retrying};
        use std::sync::Mutex;
        let fake = Arc::new(Fake::new([]));
        let (reporter, waits) = (fake.clone(), Arc::new(Mutex::new(Vec::new())));
        let slept = waits.clone();
        let (_, served) = run(&fake, GRACE, move |_, bound| async move {
            let mut tries = 0;
            let held = || {
                tries += 1;
                // Past 1,000 tries the retry is taken to be endless.
                if tries > 1000 {
                    return Err(io::Error::other("retried for ever"));
                }
                Err::<(), _>(io::ErrorKind::AddrInUse.into())
            };
            let sleep = |wait| {
                slept.lock().unwrap().push(wait);
                std::future::ready(())
            };
            let pending = || report(&*reporter, StartPending);
            bind_retrying("test", held, Retry::service(), sleep, pending).await?;
            bound();
            Ok(())
        });
        assert_eq!(served.unwrap_err().kind(), io::ErrorKind::AddrInUse);
        let waits = waits.lock().unwrap();
        assert!(
            waits.iter().all(|w| *w < Duration::from_secs(20)),
            "{waits:?}"
        );
        assert!(
            waits.iter().sum::<Duration>() <= Duration::from_secs(30),
            "{waits:?}"
        );
        let mut want = vec![StartPending; 1 + waits.len()];
        want.push(StoppedOnError(5));
        assert_eq!(fake.reported(), want);
    }
}
