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

use jdv_clock::MonotonicClock;
use jdv_platform_win::console_query::ConsoleQuery;
use jdv_platform_win::console_tracker::Tracker;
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
    pub clock: Arc<dyn MonotonicClock + Send + Sync>,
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
fn watch<C: Control>(
    controls: &Receiver<C>,
    console: &dyn ConsoleQuery,
    clock: &dyn MonotonicClock,
) {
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
mod tests;
