//! Message header, channel and type registry, and body limits (spec/protocol.md §1–§2).

/// Header size in bytes.
pub const HEADER_LEN: usize = 8;
/// Header flag bit 0: the body is CBOR.
pub const FLAG_CBOR: u8 = 1;
/// Largest body an extension channel may declare (§1.1).
pub const MAX_EXTENSION_BODY: u32 = 1 << 20;

/// Who sends a message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dir {
    ClientToServer,
    ServerToClient,
}

/// Which directions a type may travel in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TypeDir {
    ClientToServer,
    ServerToClient,
    Both,
}

impl TypeDir {
    fn allows(self, d: Dir) -> bool {
        matches!(
            (self, d),
            (TypeDir::Both, _)
                | (TypeDir::ClientToServer, Dir::ClientToServer)
                | (TypeDir::ServerToClient, Dir::ServerToClient)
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
pub fn max_body(channel: u8, dir: Dir) -> Option<u32> {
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
        Dir::ClientToServer => c2s,
        Dir::ServerToClient => s2c,
    })
}

/// Why a header or message was refused. All but `Short` map to `bad_message`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameError {
    /// Fewer than 8 bytes.
    Short,
    /// `length` does not equal the payload size minus 8.
    LengthMismatch,
    /// Channel is reserved, unknown or un-negotiated.
    BadChannel,
    /// Known type on the wrong channel or in the wrong direction.
    WrongChannelOrDir,
    /// Body larger than the channel's limit for that direction.
    TooLarge,
    /// CBOR flag disagrees with the type's body format.
    FlagMismatch,
    /// A client sent a type in the local range 0x7F00–0x7FFF.
    LocalType,
}

/// The 8-byte message header (§1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    pub channel: u8,
    pub message_type: u16,
    pub flags: u8,
    pub length: u32,
}

impl Header {
    pub fn encode(&self) -> [u8; HEADER_LEN] {
        let mut b = [0u8; HEADER_LEN];
        b[0] = self.channel;
        b[1..3].copy_from_slice(&self.message_type.to_le_bytes());
        b[3] = self.flags;
        b[4..8].copy_from_slice(&self.length.to_le_bytes());
        b
    }

    /// Parses the first 8 bytes; does no validation beyond length.
    pub fn decode(b: &[u8]) -> Result<Header, FrameError> {
        if b.len() < HEADER_LEN {
            return Err(FrameError::Short);
        }
        Ok(Header {
            channel: b[0],
            message_type: u16::from_le_bytes([b[1], b[2]]),
            flags: b[3],
            length: u32::from_le_bytes([b[4], b[5], b[6], b[7]]),
        })
    }

    /// Validates a header received from `sender` on a connection past `auth_ok`.
    /// `ext_limit` is the declared body limit for extension channels (capped at
    /// [`MAX_EXTENSION_BODY`]); `None` means the channel was not negotiated.
    /// Returns `Ok(Some(info))` for a known type, `Ok(None)` for an unknown type in a known
    /// channel (skip it).
    pub fn validate(
        &self,
        sender: Dir,
        ext_limit: Option<u32>,
    ) -> Result<Option<&'static TypeInfo>, FrameError> {
        let limit = match max_body(self.channel, sender) {
            Some(l) => l,
            None if self.channel >= 16 => ext_limit
                .ok_or(FrameError::BadChannel)?
                .min(MAX_EXTENSION_BODY),
            None => return Err(FrameError::BadChannel),
        };
        if sender == Dir::ClientToServer && LOCAL_TYPES.contains(&self.message_type) {
            return Err(FrameError::LocalType);
        }
        let info = type_info(self.message_type);
        if let Some(i) = info {
            if i.channel != self.channel || !i.dir.allows(sender) {
                return Err(FrameError::WrongChannelOrDir);
            }
            if (self.flags & FLAG_CBOR != 0) != i.cbor {
                return Err(FrameError::FlagMismatch);
            }
        }
        if self.length > limit {
            return Err(FrameError::TooLarge);
        }
        Ok(info)
    }

    /// Checks `length` against a WebSocket payload size (header included).
    pub fn check_ws_payload(&self, payload_len: usize) -> Result<(), FrameError> {
        if payload_len >= HEADER_LEN && (payload_len - HEADER_LEN) as u64 == u64::from(self.length)
        {
            Ok(())
        } else {
            Err(FrameError::LengthMismatch)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vector(s: &str) -> Vec<u8> {
        s.split_whitespace()
            .map(|h| u8::from_str_radix(h, 16).unwrap())
            .collect()
    }

    fn golden(s: &str, h: Header) {
        let bytes = vector(s);
        assert_eq!(Header::decode(&bytes).unwrap(), h);
        assert_eq!(h.encode().to_vec(), bytes);
    }

    #[test]
    fn golden_vectors() {
        let h = |channel, message_type, flags, length| Header {
            channel,
            message_type,
            flags,
            length,
        };
        golden(
            include_str!("../tests/vectors/header_auth.hex"),
            h(0, 1, 0, 32),
        );
        golden(
            include_str!("../tests/vectors/header_video_frame.hex"),
            h(1, 0x0100, 0, 5),
        );
        golden(
            include_str!("../tests/vectors/header_pointer_button.hex"),
            h(3, 0x0302, 0, 12),
        );
        golden(
            include_str!("../tests/vectors/header_error_cbor.hex"),
            h(0, 0x000E, 1, 10000),
        );
        golden(
            include_str!("../tests/vectors/header_extension.hex"),
            h(16, 0x8001, 0, 1 << 20),
        );
    }

    #[test]
    fn short_header() {
        assert_eq!(Header::decode(&[0; 7]), Err(FrameError::Short));
    }

    #[test]
    fn limits_table() {
        use Dir::*;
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

    fn hdr(channel: u8, message_type: u16, flags: u8, length: u32) -> Header {
        Header {
            channel,
            message_type,
            flags,
            length,
        }
    }

    #[test]
    fn validate_cases() {
        use Dir::*;
        let ok = |h: Header, d| h.validate(d, None);
        assert_eq!(
            ok(hdr(1, 0x0100, 0, 100), ServerToClient)
                .unwrap()
                .unwrap()
                .name,
            "video_frame"
        );
        // wrong direction and wrong channel
        assert_eq!(
            ok(hdr(1, 0x0100, 0, 1), ClientToServer),
            Err(FrameError::WrongChannelOrDir)
        );
        assert_eq!(
            ok(hdr(1, 0x0102, 0, 16), ClientToServer),
            Err(FrameError::WrongChannelOrDir)
        );
        // unknown type in a known channel is skipped
        assert_eq!(ok(hdr(0, 0x00F0, 0, 1), ClientToServer), Ok(None));
        // reserved / unnegotiated channels
        assert_eq!(
            ok(hdr(6, 0x7000, 0, 0), ClientToServer),
            Err(FrameError::BadChannel)
        );
        assert_eq!(
            ok(hdr(16, 0x8000, 0, 0), ClientToServer),
            Err(FrameError::BadChannel)
        );
        // body limits, per direction
        assert_eq!(
            ok(hdr(0, 0x0003, 1, 4097), ClientToServer),
            Err(FrameError::TooLarge)
        );
        assert!(ok(hdr(0, 0x0004, 1, 32768), ServerToClient).is_ok());
        assert_eq!(
            ok(hdr(3, 0x0301, 0, 65), ClientToServer),
            Err(FrameError::TooLarge)
        );
        // flag must match body format
        assert_eq!(
            ok(hdr(0, 0x0001, 1, 32), ClientToServer),
            Err(FrameError::FlagMismatch)
        );
        assert_eq!(
            ok(hdr(0, 0x0003, 0, 8), ClientToServer),
            Err(FrameError::FlagMismatch)
        );
        // reserved flag bits are ignored
        assert!(ok(hdr(0, 0x0001, 0xFE, 32), ClientToServer).is_ok());
        // negotiated extension, capped at 1 MiB
        let e = hdr(16, 0x8000, 0, (1 << 20) + 1);
        assert_eq!(
            e.validate(ClientToServer, Some(u32::MAX)),
            Err(FrameError::TooLarge)
        );
        assert_eq!(
            hdr(16, 0x8000, 0, 10).validate(ClientToServer, Some(10)),
            Ok(None)
        );
    }

    #[test]
    fn file_types_registry_and_local_tables() {
        use crate::local::{Dir as L, validate_header};
        let c = type_info(0x0504).unwrap();
        assert_eq!(
            (c.name, c.channel, c.dir, c.cbor),
            ("file_cancel", 5, Both, true)
        );
        for id in 0x0500..=0x0504u16 {
            for d in [L::JdvdToAgent, L::AgentToJdvd] {
                assert!(validate_header(d, &hdr(5, id, 1, 33024)).is_ok());
                assert_eq!(
                    validate_header(d, &hdr(5, id, 1, 33025)),
                    Err(FrameError::TooLarge)
                );
            }
        }
    }

    #[test]
    fn audio_channel_7() {
        use Dir::*;
        let a = type_info(0x0600).unwrap();
        assert_eq!((a.name, a.channel, a.dir, a.cbor), ("audio", 7, S2C, false));
        let r = type_info(0x0601).unwrap();
        assert_eq!(
            (r.name, r.channel, r.dir, r.cbor),
            ("audio_request", 0, C2S, true)
        );
        assert!(is_core_channel(7) && !is_core_channel(8));
        assert_eq!(max_body(7, ClientToServer), Some(0));
        assert_eq!(max_body(7, ServerToClient), Some(1293));
        assert_eq!(max_body(8, ServerToClient), None);
        assert!(
            hdr(7, 0x0600, 0, 1293)
                .validate(ServerToClient, None)
                .is_ok()
        );
        assert_eq!(
            hdr(7, 0x0600, 0, 1294).validate(ServerToClient, None),
            Err(FrameError::TooLarge)
        );
        assert_eq!(
            hdr(7, 0x0600, 0, 0).validate(ClientToServer, None),
            Err(FrameError::WrongChannelOrDir)
        );
        assert_eq!(
            hdr(7, 0x0600, 0, 1).validate(ClientToServer, None),
            Err(FrameError::WrongChannelOrDir)
        );
        assert_eq!(
            hdr(7, 0x00F0, 0, 1).validate(ClientToServer, None),
            Err(FrameError::TooLarge)
        );
        assert_eq!(
            hdr(7, 0x00F0, 0, 0).validate(ClientToServer, None),
            Ok(None)
        );
        assert_eq!(
            hdr(0, 0x0600, 0, 10).validate(ServerToClient, None),
            Err(FrameError::WrongChannelOrDir)
        );
        assert_eq!(
            hdr(7, 0x0601, 1, 0).validate(ServerToClient, None),
            Err(FrameError::WrongChannelOrDir)
        );
        assert!(hdr(0, 0x0601, 1, 8).validate(ClientToServer, None).is_ok());
        assert_eq!(
            hdr(8, 0x0600, 0, 0).validate(ServerToClient, None),
            Err(FrameError::BadChannel)
        );
    }

    #[test]
    fn registry_changes() {
        use Dir::*;
        for id in RESERVED_TYPES {
            assert!(type_info(*id).is_none());
            assert_eq!(hdr(0, *id, 1, 1).validate(ClientToServer, None), Ok(None));
        }
        let c = type_info(0x000B).unwrap();
        assert_eq!((c.name, c.channel, c.dir, c.cbor), ("cursor", 0, S2C, true));
        assert_eq!(
            hdr(0, 0x000B, 1, 1).validate(ClientToServer, None),
            Err(FrameError::WrongChannelOrDir)
        );
        assert!(
            hdr(0, 0x000B, 1, 32768)
                .validate(ServerToClient, None)
                .is_ok()
        );
        assert_eq!(
            hdr(0, 0x000B, 1, 32769).validate(ServerToClient, None),
            Err(FrameError::TooLarge)
        );
        assert_eq!(max_body(0, ServerToClient), Some(32768));
        let a = type_info(0x0201).unwrap();
        assert!(a.cbor && a.dir == C2S);
        assert!(hdr(0, 0x0201, 1, 8).validate(ClientToServer, None).is_ok());
        assert_eq!(
            hdr(0, 0x0201, 0, 8).validate(ClientToServer, None),
            Err(FrameError::FlagMismatch)
        );
        for id in [0x7F00, 0x7F04, 0x7FFF] {
            assert_eq!(
                hdr(0, id, 0, 1).validate(ClientToServer, None),
                Err(FrameError::LocalType)
            );
        }
        assert_eq!(
            hdr(0, 0x7EFF, 0, 1).validate(ClientToServer, None),
            Ok(None)
        );
        assert_eq!(
            hdr(0, 0x7F04, 0, 1).validate(ServerToClient, None),
            Ok(None)
        );
    }

    #[test]
    fn ws_payload_length() {
        let h = hdr(0, 1, 0, 32);
        assert!(h.check_ws_payload(40).is_ok());
        assert_eq!(h.check_ws_payload(41), Err(FrameError::LengthMismatch));
        assert_eq!(h.check_ws_payload(7), Err(FrameError::LengthMismatch));
    }
}
