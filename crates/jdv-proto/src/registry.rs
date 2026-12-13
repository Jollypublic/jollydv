//! The channel and type registry, and the body limits (spec/protocol.md §1.1–§2).

/// Largest body an extension channel may declare (§1.1).
pub const MAX_EXTENSION_BODY: u32 = 1 << 20;

/// Who sends a message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    ClientToServer,
    ServerToClient,
}

// The old name, kept for its users.
pub use self::Direction as Dir;

/// Which directions a type may travel in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TypeDir {
    ClientToServer,
    ServerToClient,
    Both,
}

impl TypeDir {
    pub(crate) fn allows(self, d: Direction) -> bool {
        matches!(
            (self, d),
            (TypeDir::Both, _)
                | (TypeDir::ClientToServer, Direction::ClientToServer)
                | (TypeDir::ServerToClient, Direction::ServerToClient)
        )
    }
}

/// One row of the type registry (§2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TypeInfo {
    pub id: u16,
    pub name: &'static str,
    pub channel: u8,
    pub dir: TypeDir,
    /// Whether the body is CBOR (flag bit 0 must match) or a fixed binary layout.
    pub cbor: bool,
}

const fn t(id: u16, name: &'static str, channel: u8, dir: TypeDir, cbor: bool) -> TypeInfo {
    TypeInfo {
        id,
        name,
        channel,
        dir,
        cbor,
    }
}

use TypeDir::{Both, ClientToServer as C2S, ServerToClient as S2C};

/// The type registry, §2.
pub const TYPES: &[TypeInfo] = &[
    t(0x0001, "auth", 0, C2S, false),
    t(0x0002, "auth_ok", 0, S2C, true),
    t(0x0003, "hello", 0, C2S, true),
    t(0x0004, "welcome", 0, S2C, true),
    t(0x0005, "session_select", 0, C2S, true),
    t(0x0006, "layout", 0, S2C, true),
    t(0x0007, "resize", 0, C2S, true),
    t(0x0008, "clock", 0, Both, true),
    t(0x0009, "stats", 0, Both, true),
    t(0x000B, "cursor", 0, S2C, true),
    t(0x000C, "console_state", 0, S2C, true),
    t(0x000E, "error", 0, Both, true),
    t(0x000F, "bye", 0, Both, true),
    t(0x0100, "video_frame", 1, S2C, false),
    t(0x0101, "keyframe_request", 0, C2S, true),
    t(0x0102, "frame_ack", 0, C2S, false),
    t(0x0200, "tile", 2, S2C, false),
    t(0x0201, "tile_ack", 0, C2S, true),
    t(0x0300, "key", 3, C2S, false),
    t(0x0301, "pointer_move", 3, C2S, false),
    t(0x0302, "pointer_button", 3, C2S, false),
    t(0x0303, "wheel", 3, C2S, false),
    t(0x0304, "touch", 3, C2S, false),
    t(0x0400, "clip_offer", 4, Both, true),
    t(0x0401, "clip_request", 4, Both, true),
    t(0x0402, "clip_data", 4, Both, true),
    t(0x0500, "file_offer", 5, Both, true),
    t(0x0501, "file_accept", 5, Both, true),
    t(0x0502, "file_chunk", 5, Both, true),
    t(0x0503, "file_done", 5, Both, true),
    t(0x0504, "file_cancel", 5, Both, true),
    t(0x0600, "audio", 7, S2C, false),
    t(0x0601, "audio_request", 0, C2S, true),
];

/// Ids once assigned (`token_renew`, `codec_switch`) and now reserved: never sent, skipped
/// when received.
pub const RESERVED_TYPES: &[u16] = &[0x000A, 0x0103];

/// The local-channel type range (spec/local-channel.md): refused when a client sends it.
pub const LOCAL_TYPES: std::ops::RangeInclusive<u16> = 0x7F00..=0x7FFF;

/// Looks a type id up in the registry.
pub fn type_info(id: u16) -> Option<&'static TypeInfo> {
    TYPES.iter().find(|t| t.id == id)
}

/// Whether `channel` is one of the defined core channels (0–5 and 7).
pub fn is_core_channel(channel: u8) -> bool {
    channel <= 5 || channel == 7
}

/// Maximum body for a channel and direction (§1.1). `None` for reserved channels (6–15) and
/// for extension channels (16–255), whose limits are declared in `welcome`
/// (use [`MAX_EXTENSION_BODY`] as the ceiling).
pub fn max_body(channel: u8, dir: Direction) -> Option<u32> {
    const BULK: u32 = 32768 + 256;
    let (c2s, s2c) = match channel {
        0 => (4096, 32768),
        1 => (0, 8 << 20),
        2 => (0, 1 << 20),
        3 => (64, 0),
        4 | 5 => (BULK, BULK),
        7 => (0, 1293),
        _ => return None,
    };
    Some(match dir {
        Direction::ClientToServer => c2s,
        Direction::ServerToClient => s2c,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limits_table() {
        use Direction::*;
        assert_eq!(max_body(0, ClientToServer), Some(4096));
        assert_eq!(max_body(0, ServerToClient), Some(32768));
        assert_eq!(max_body(1, ClientToServer), Some(0));
        assert_eq!(max_body(1, ServerToClient), Some(8 << 20));
        assert_eq!(max_body(2, ServerToClient), Some(1 << 20));
        assert_eq!(max_body(3, ClientToServer), Some(64));
        assert_eq!(max_body(3, ServerToClient), Some(0));
        assert_eq!(max_body(4, ClientToServer), Some(33024));
        assert_eq!(max_body(5, ServerToClient), Some(33024));
        assert_eq!(max_body(6, ClientToServer), None);
        assert_eq!(max_body(16, ServerToClient), None);
    }

    #[test]
    fn registry_is_consistent() {
        for (i, a) in TYPES.iter().enumerate() {
            assert!(is_core_channel(a.channel));
            assert!(
                TYPES[i + 1..]
                    .iter()
                    .all(|b| b.id != a.id && b.name != a.name)
            );
        }
        assert_eq!(type_info(0x0102).unwrap().name, "frame_ack");
        assert_eq!(type_info(0x0102).unwrap().channel, 0);
        assert!(type_info(0x0999).is_none());
    }
}
