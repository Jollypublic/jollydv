//! Linux virtual sessions (Xvfb/Xorg-dummy), RandR, PAM
//!
//! Every module is `cfg(unix)`: on Windows this crate is an empty library, so
//! `cargo check --workspace` can pass there.
// unsafe is allowed in this crate (CONTRIBUTING.md); every unsafe block needs a // SAFETY: comment.

#[cfg(unix)]
pub mod accounts;
#[cfg(unix)]
pub mod logind;
#[cfg(unix)]
pub mod pam;
#[cfg(unix)]
pub use pam::pam_session;
#[cfg(unix)]
pub mod session;
#[cfg(unix)]
pub mod session_files;
#[cfg(unix)]
pub mod session_worker;
#[cfg(unix)]
pub mod session_worker_args;
#[cfg(unix)]
pub mod session_worker_client;
#[cfg(unix)]
pub mod spawn;
#[cfg(unix)]
pub mod xorg;

// The modules' old paths, kept for their users.
#[cfg(unix)]
pub use session_worker as worker;
#[cfg(unix)]
pub use session_worker_args as worker_args;
#[cfg(unix)]
pub use session_worker_client as worker_client;
