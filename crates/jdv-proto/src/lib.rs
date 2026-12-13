//! JollyDV's wire protocol (spec/protocol.md) and local channel (spec/local-channel.md): the message header, the type
//! registry, the type and channel numbers, and the bodies, shared by jdvd, the agent and the tests.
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

/// The client protocol's version, that `hello` and `welcome` carry in `proto` (spec/protocol.md §3).
pub const PROTOCOL_VERSION: u64 = 1;

pub use header::encode_message;

// The modules' old paths, kept for their users.
pub use control_socket as ctl;
pub use local_channel as local;
pub use sign_in_body as login;
/// `header` and `registry` under the one module they were split from.
pub mod frame {
    pub use crate::header::*;
    pub use crate::registry::*;
}
