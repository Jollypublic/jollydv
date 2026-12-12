//! Wire protocol (versioned), shared by server and tests
#![forbid(unsafe_code)]

pub mod audio;
pub mod audio_relay;
pub mod cbor;
pub mod channel;
pub mod closed_map;
pub mod control;
pub mod control_socket;
pub mod file;
pub mod file_name;
pub mod file_quota;
pub mod file_relay;
#[cfg(any(test, feature = "fuzzing"))]
pub mod fuzzing;
pub mod geometry;
pub mod header;
pub mod input;
pub mod keycodes;
pub mod line_throttle;
pub mod local_channel;
pub mod media;
pub mod message_type;
pub mod rate_window;
pub mod registry;
pub mod relay_verdict;
pub mod sign_in_body;
pub mod stream;
pub mod testing;
pub mod tiles;

// The modules' old paths, kept for their users.
pub use control_socket as ctl;
pub use local_channel as local;
pub use sign_in_body as login;
/// `header` and `registry` under the one module they were split from.
pub mod frame {
    pub use crate::header::*;
    pub use crate::registry::*;
}
