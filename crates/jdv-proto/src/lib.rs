//! Wire protocol (versioned), shared by server and tests
#![forbid(unsafe_code)]

pub mod audio;
pub mod audio_relay;
pub mod cbor;
pub mod channel;
pub mod closed_map;
pub mod control;
pub mod ctl;
pub mod file;
pub mod file_name;
pub mod file_quota;
pub mod file_relay;
pub mod frame;
#[cfg(any(test, feature = "fuzzing"))]
pub mod fuzzing;
pub mod geometry;
pub mod input;
pub mod keycodes;
pub mod line_throttle;
pub mod local;
pub mod login;
pub mod media;
pub mod message_type;
pub mod rate_window;
pub mod relay_verdict;
pub mod stream;
pub mod testing;
pub mod tiles;
