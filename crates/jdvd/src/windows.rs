//! jdvd's Windows modules: the service, the agent's launch, sign-in, the selftest and the console host's parts.

// On Windows, the stand-in for linux/platform.rs.
#[cfg(windows)]
pub(crate) mod platform;
// The service: on Windows, and in tests on every target against its fakes.
#[cfg(any(windows, test))]
pub(crate) mod service;
// The listener on Windows and the agent's launch and channel: the socket and the launch on
// Windows, the retry schedule and the channel's pipes tested on every target.
#[cfg(any(windows, test))]
pub(crate) mod agent_launch;
// `jdvd.exe selftest`: on Windows, and its checks in tests on every target against a scripted host.
#[cfg(any(windows, test))]
pub(crate) mod selftest;
// `/sign-in` with a Windows account: on Windows, and in tests on every target against the logon fake.
#[cfg(any(windows, test))]
pub(crate) mod sign_in;
// What jdvd serves, checked through the trusted-files seam: on Windows, and in tests on every target.
#[cfg(any(windows, test))]
pub(crate) mod files;
// jdvd's own TLS pair, judged through the same seam: on Windows, and in tests on every target.
#[cfg(any(windows, test))]
pub(crate) mod tls;
// The start path on a tree like the installer's: tests on Windows alone, on the hosted runner.
#[cfg(all(test, windows))]
pub(crate) mod start;
// `console_state`: built on every target, run only on a console host.
pub(crate) mod console;
// Lock on leave: built on every target, run only on a console host.
pub(crate) mod lock;
// A console host's agent supervision: built on every target, run only on a console host.
pub(crate) mod supervise;
// The attention sequence: on Windows, and in tests on every target against the seams' fakes.
#[cfg(any(windows, test))]
pub(crate) mod sas;
