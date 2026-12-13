//! The wire protocol's channel numbers: one constant for each channel, named as spec/protocol.md names it and used
//! by path (`channel::CONTROL`).

pub const CONTROL: u8 = 0;
pub const VIDEO: u8 = 1;
pub const TILES: u8 = 2;
pub const INPUT: u8 = 3;
pub const CLIPBOARD: u8 = 4;
pub const FILE: u8 = 5;
pub const AUDIO: u8 = 7;
