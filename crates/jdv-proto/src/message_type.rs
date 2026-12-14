//! The wire protocol's message type numbers: one constant for each live row of the registry, named as
//! spec/protocol.md names the type and used by path (`message_type::HELLO`).

pub const AUTH: u16 = 0x0001;
pub const AUTH_OK: u16 = 0x0002;
pub const HELLO: u16 = 0x0003;
pub const WELCOME: u16 = 0x0004;
pub const SESSION_SELECT: u16 = 0x0005;
pub const LAYOUT: u16 = 0x0006;
pub const RESIZE: u16 = 0x0007;
pub const CLOCK_SYNC: u16 = 0x0008;
pub const STATS: u16 = 0x0009;
pub const CURSOR: u16 = 0x000B;
pub const CONSOLE_STATE: u16 = 0x000C;
pub const ERROR: u16 = 0x000E;
pub const BYE: u16 = 0x000F;
pub const VIDEO_FRAME: u16 = 0x0100;
pub const KEYFRAME_REQUEST: u16 = 0x0101;
pub const FRAME_ACK: u16 = 0x0102;
pub const TILE: u16 = 0x0200;
pub const TILE_ACK: u16 = 0x0201;
pub const KEY: u16 = 0x0300;
pub const POINTER_MOVE: u16 = 0x0301;
pub const POINTER_BUTTON: u16 = 0x0302;
pub const WHEEL: u16 = 0x0303;
pub const TOUCH: u16 = 0x0304;
pub const CLIPBOARD_OFFER: u16 = 0x0400;
pub const CLIPBOARD_REQUEST: u16 = 0x0401;
pub const CLIPBOARD_DATA: u16 = 0x0402;
pub const FILE_OFFER: u16 = 0x0500;
pub const FILE_ACCEPT: u16 = 0x0501;
pub const FILE_CHUNK: u16 = 0x0502;
pub const FILE_DONE: u16 = 0x0503;
pub const FILE_CANCEL: u16 = 0x0504;
pub const AUDIO: u16 = 0x0600;
pub const AUDIO_REQUEST: u16 = 0x0601;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::channel;
    use crate::registry::{TYPES, is_core_channel, type_info};

    /// Each constant, its number as spec/protocol.md §2 writes it, and the name its registry row has on the wire.
    const ROWS: &[(u16, u16, &str)] = &[
        (AUTH, 0x0001, "auth"),
        (AUTH_OK, 0x0002, "auth_ok"),
        (HELLO, 0x0003, "hello"),
        (WELCOME, 0x0004, "welcome"),
        (SESSION_SELECT, 0x0005, "session_select"),
        (LAYOUT, 0x0006, "layout"),
        (RESIZE, 0x0007, "resize"),
        (CLOCK_SYNC, 0x0008, "clock_sync"),
        (STATS, 0x0009, "stats"),
        (CURSOR, 0x000B, "cursor"),
        (CONSOLE_STATE, 0x000C, "console_state"),
        (ERROR, 0x000E, "error"),
        (BYE, 0x000F, "bye"),
        (VIDEO_FRAME, 0x0100, "video_frame"),
        (KEYFRAME_REQUEST, 0x0101, "keyframe_request"),
        (FRAME_ACK, 0x0102, "frame_ack"),
        (TILE, 0x0200, "tile"),
        (TILE_ACK, 0x0201, "tile_ack"),
        (KEY, 0x0300, "key"),
        (POINTER_MOVE, 0x0301, "pointer_move"),
        (POINTER_BUTTON, 0x0302, "pointer_button"),
        (WHEEL, 0x0303, "wheel"),
        (TOUCH, 0x0304, "touch"),
        (CLIPBOARD_OFFER, 0x0400, "clipboard_offer"),
        (CLIPBOARD_REQUEST, 0x0401, "clipboard_request"),
        (CLIPBOARD_DATA, 0x0402, "clipboard_data"),
        (FILE_OFFER, 0x0500, "file_offer"),
        (FILE_ACCEPT, 0x0501, "file_accept"),
        (FILE_CHUNK, 0x0502, "file_chunk"),
        (FILE_DONE, 0x0503, "file_done"),
        (FILE_CANCEL, 0x0504, "file_cancel"),
        (AUDIO, 0x0600, "audio"),
        (AUDIO_REQUEST, 0x0601, "audio_request"),
    ];

    #[test]
    fn each_constant_is_its_registry_row_and_every_row_has_one() {
        for &(constant, number, name) in ROWS {
            assert_eq!(constant, number, "{name}");
            assert_eq!(type_info(constant).map(|t| t.name), Some(name));
        }
        for row in TYPES {
            assert!(
                ROWS.iter().any(|r| r.0 == row.id),
                "{} has no constant",
                row.name
            );
        }
        assert_eq!(ROWS.len(), TYPES.len());
    }

    #[test]
    fn the_channel_constants_are_the_core_channels() {
        let all = [
            channel::CONTROL,
            channel::VIDEO,
            channel::TILES,
            channel::INPUT,
            channel::CLIPBOARD,
            channel::FILE,
            channel::AUDIO,
        ];
        assert_eq!(all, [0, 1, 2, 3, 4, 5, 7]);
        for c in 0..=u8::MAX {
            assert_eq!(is_core_channel(c), all.contains(&c), "channel {c}");
        }
        for row in TYPES {
            assert!(all.contains(&row.channel), "{}", row.name);
        }
    }
}
