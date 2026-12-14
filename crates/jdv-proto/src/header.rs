//! The 8-byte message header and its checks (spec/protocol.md §1).

use crate::registry::{Direction, LOCAL_TYPES, MAX_EXTENSION_BODY, TypeInfo, max_body, type_info};

/// Header size in bytes.
pub const HEADER_LEN: usize = 8;
/// Header flag bit 0: the body is CBOR.
pub const FLAG_CBOR: u8 = 1;

/// Why a header or message was refused. All but `Short` map to `bad_message`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeaderError {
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
    pub fn decode(b: &[u8]) -> Result<Header, HeaderError> {
        if b.len() < HEADER_LEN {
            return Err(HeaderError::Short);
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
        sender: Direction,
        ext_limit: Option<u32>,
    ) -> Result<Option<&'static TypeInfo>, HeaderError> {
        let limit = match max_body(self.channel, sender) {
            Some(l) => l,
            None if self.channel >= 16 => ext_limit
                .ok_or(HeaderError::BadChannel)?
                .min(MAX_EXTENSION_BODY),
            None => return Err(HeaderError::BadChannel),
        };
        if sender == Direction::ClientToServer && LOCAL_TYPES.contains(&self.message_type) {
            return Err(HeaderError::LocalType);
        }
        let info = type_info(self.message_type);
        if let Some(i) = info {
            if i.channel != self.channel || !i.dir.allows(sender) {
                return Err(HeaderError::WrongChannelOrDir);
            }
            if (self.flags & FLAG_CBOR != 0) != i.cbor {
                return Err(HeaderError::FlagMismatch);
            }
        }
        if self.length > limit {
            return Err(HeaderError::TooLarge);
        }
        Ok(info)
    }

    /// Checks `length` against a WebSocket payload size (header included).
    pub fn check_ws_payload(&self, payload_len: usize) -> Result<(), HeaderError> {
        if payload_len >= HEADER_LEN && (payload_len - HEADER_LEN) as u64 == u64::from(self.length)
        {
            Ok(())
        } else {
            Err(HeaderError::LengthMismatch)
        }
    }
}

/// Builds one message: the header for `channel`, `message_type` and `flags`, with `body`'s length, then `body`.
pub fn encode_message(channel: u8, message_type: u16, flags: u8, body: &[u8]) -> Vec<u8> {
    let h = Header {
        channel,
        message_type,
        flags,
        length: body.len() as u32,
    };
    let mut v = Vec::with_capacity(HEADER_LEN + body.len());
    v.extend_from_slice(&h.encode());
    v.extend_from_slice(body);
    v
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry::TypeDir::{Both, ClientToServer as C2S, ServerToClient as S2C};
    use crate::registry::is_core_channel;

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
    fn encode_message_gives_a_hand_built_header_and_body() {
        let vectors = [
            (include_str!("../tests/vectors/header_auth.hex"), (0, 1, 0)),
            (
                include_str!("../tests/vectors/header_video_frame.hex"),
                (1, 0x0100, 0),
            ),
            (
                include_str!("../tests/vectors/header_pointer_button.hex"),
                (3, 0x0302, 0),
            ),
            (
                include_str!("../tests/vectors/header_error_cbor.hex"),
                (0, 0x000E, 1),
            ),
            (
                include_str!("../tests/vectors/header_extension.hex"),
                (16, 0x8001, 0),
            ),
        ];
        for (s, (channel, message_type, flags)) in vectors {
            let header = vector(s);
            let length = Header::decode(&header).unwrap().length;
            let body: Vec<u8> = (0..length).map(|i| i as u8).collect();
            let hand_built = Header {
                channel,
                message_type,
                flags,
                length,
            };
            let m = encode_message(channel, message_type, flags, &body);
            assert_eq!(m, [&hand_built.encode()[..], &body].concat());
            assert_eq!(
                (&m[..HEADER_LEN], &m[HEADER_LEN..]),
                (&header[..], &body[..])
            );
        }
    }

    #[test]
    fn short_header() {
        assert_eq!(Header::decode(&[0; 7]), Err(HeaderError::Short));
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
        use Direction::*;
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
            Err(HeaderError::WrongChannelOrDir)
        );
        assert_eq!(
            ok(hdr(1, 0x0102, 0, 16), ClientToServer),
            Err(HeaderError::WrongChannelOrDir)
        );
        // unknown type in a known channel is skipped
        assert_eq!(ok(hdr(0, 0x00F0, 0, 1), ClientToServer), Ok(None));
        // reserved / unnegotiated channels
        assert_eq!(
            ok(hdr(6, 0x7000, 0, 0), ClientToServer),
            Err(HeaderError::BadChannel)
        );
        assert_eq!(
            ok(hdr(16, 0x8000, 0, 0), ClientToServer),
            Err(HeaderError::BadChannel)
        );
        // body limits, per direction
        assert_eq!(
            ok(hdr(0, 0x0003, 1, 4097), ClientToServer),
            Err(HeaderError::TooLarge)
        );
        assert!(ok(hdr(0, 0x0004, 1, 32768), ServerToClient).is_ok());
        assert_eq!(
            ok(hdr(3, 0x0301, 0, 65), ClientToServer),
            Err(HeaderError::TooLarge)
        );
        // flag must match body format
        assert_eq!(
            ok(hdr(0, 0x0001, 1, 32), ClientToServer),
            Err(HeaderError::FlagMismatch)
        );
        assert_eq!(
            ok(hdr(0, 0x0003, 0, 8), ClientToServer),
            Err(HeaderError::FlagMismatch)
        );
        // reserved flag bits are ignored
        assert!(ok(hdr(0, 0x0001, 0xFE, 32), ClientToServer).is_ok());
        // negotiated extension, capped at 1 MiB
        let e = hdr(16, 0x8000, 0, (1 << 20) + 1);
        assert_eq!(
            e.validate(ClientToServer, Some(u32::MAX)),
            Err(HeaderError::TooLarge)
        );
        assert_eq!(
            hdr(16, 0x8000, 0, 10).validate(ClientToServer, Some(10)),
            Ok(None)
        );
    }

    #[test]
    fn file_types_registry_and_local_tables() {
        use crate::local_channel::{LocalDirection as L, validate_header};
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
                    Err(HeaderError::TooLarge)
                );
            }
        }
    }

    #[test]
    fn audio_channel_7() {
        use Direction::*;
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
            Err(HeaderError::TooLarge)
        );
        assert_eq!(
            hdr(7, 0x0600, 0, 0).validate(ClientToServer, None),
            Err(HeaderError::WrongChannelOrDir)
        );
        assert_eq!(
            hdr(7, 0x0600, 0, 1).validate(ClientToServer, None),
            Err(HeaderError::WrongChannelOrDir)
        );
        assert_eq!(
            hdr(7, 0x00F0, 0, 1).validate(ClientToServer, None),
            Err(HeaderError::TooLarge)
        );
        assert_eq!(
            hdr(7, 0x00F0, 0, 0).validate(ClientToServer, None),
            Ok(None)
        );
        assert_eq!(
            hdr(0, 0x0600, 0, 10).validate(ServerToClient, None),
            Err(HeaderError::WrongChannelOrDir)
        );
        assert_eq!(
            hdr(7, 0x0601, 1, 0).validate(ServerToClient, None),
            Err(HeaderError::WrongChannelOrDir)
        );
        assert!(hdr(0, 0x0601, 1, 8).validate(ClientToServer, None).is_ok());
        assert_eq!(
            hdr(8, 0x0600, 0, 0).validate(ServerToClient, None),
            Err(HeaderError::BadChannel)
        );
    }

    #[test]
    fn registry_changes() {
        use Direction::*;
        // the ids that `token_renew` and `codec_switch` once had are unknown types now: skipped
        for id in [0x000A, 0x0103] {
            assert!(type_info(id).is_none());
            assert_eq!(hdr(0, id, 1, 1).validate(ClientToServer, None), Ok(None));
        }
        let c = type_info(0x000B).unwrap();
        assert_eq!((c.name, c.channel, c.dir, c.cbor), ("cursor", 0, S2C, true));
        assert_eq!(
            hdr(0, 0x000B, 1, 1).validate(ClientToServer, None),
            Err(HeaderError::WrongChannelOrDir)
        );
        assert!(
            hdr(0, 0x000B, 1, 32768)
                .validate(ServerToClient, None)
                .is_ok()
        );
        assert_eq!(
            hdr(0, 0x000B, 1, 32769).validate(ServerToClient, None),
            Err(HeaderError::TooLarge)
        );
        assert_eq!(max_body(0, ServerToClient), Some(32768));
        let a = type_info(0x0201).unwrap();
        assert!(a.cbor && a.dir == C2S);
        assert!(hdr(0, 0x0201, 1, 8).validate(ClientToServer, None).is_ok());
        assert_eq!(
            hdr(0, 0x0201, 0, 8).validate(ClientToServer, None),
            Err(HeaderError::FlagMismatch)
        );
        for id in [0x7F00, 0x7F04, 0x7FFF] {
            assert_eq!(
                hdr(0, id, 0, 1).validate(ClientToServer, None),
                Err(HeaderError::LocalType)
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
        assert_eq!(h.check_ws_payload(41), Err(HeaderError::LengthMismatch));
        assert_eq!(h.check_ws_payload(7), Err(HeaderError::LengthMismatch));
    }
}
