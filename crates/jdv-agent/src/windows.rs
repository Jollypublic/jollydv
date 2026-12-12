//! The agent's Windows modules: its start, capture, input, clipboard, lock thread, file store and selftest.

#[cfg(any(windows, test))]
pub(crate) mod clipboard;
#[cfg(any(windows, test))]
pub(crate) mod cursor;
#[cfg(any(windows, test))]
pub(crate) mod file_store;
#[cfg(any(windows, test))]
pub(crate) mod input;
#[cfg(any(windows, test))]
pub(crate) mod lock;
pub(crate) mod main;
#[cfg(windows)]
pub(crate) mod platform;
#[cfg(any(windows, test))]
pub(crate) mod selftest;
#[cfg(any(windows, test))]
pub(crate) mod source;
