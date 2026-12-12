//! The agent's X11 modules (clipboard, cursor, input, resize), its file store and its platform code.

#[cfg(unix)]
pub(crate) mod clipboard;
#[cfg(unix)]
pub(crate) mod clipboard_owner;
pub(crate) mod cursor;
pub(crate) mod file_store;
pub(crate) mod input;
#[cfg(unix)]
pub(crate) mod platform;
pub(crate) mod resize;
