//! The agent's X11 modules (clipboard, cursor, input, resize) and its file store.

#[cfg(unix)]
pub(crate) mod clipboard;
#[cfg(unix)]
pub(crate) mod clipboard_owner;
pub(crate) mod cursor;
pub(crate) mod file_store;
pub(crate) mod input;
pub(crate) mod resize;
