//! Helpers for tests, in this crate and in others: messages built with their header, ready to feed to a reader.
//! A plain public module with no Cargo feature, so that another crate's tests use it as an ordinary dependency.
//! Each helper panics on a type its table doesn't have: a test that names one has a bug.

use crate::header::{FLAG_CBOR, encode_message};
use crate::local_channel::{LocalDirection, LocalType, table};
use crate::registry::type_info;

/// A client protocol message of `message_type` with `body`, on the type's channel and with its CBOR flag, as the
/// registry gives them.
pub fn message(message_type: u16, body: &[u8]) -> Vec<u8> {
    let t = type_info(message_type).expect("a type in the registry");
    encode_message(
        t.channel,
        message_type,
        if t.cbor { FLAG_CBOR } else { 0 },
        body,
    )
}

/// The row of `message_type` in the local channel's table for `direction`.
pub fn local_type(direction: LocalDirection, message_type: u16) -> &'static LocalType {
    let row = table(direction).iter().find(|t| t.id == message_type);
    row.expect("a type in the direction's table")
}

/// A local channel message of `message_type` with `body`, on the channel and with the CBOR flag that the table for
/// `direction` gives the type.
pub fn local_message(direction: LocalDirection, message_type: u16, body: &[u8]) -> Vec<u8> {
    let t = local_type(direction, message_type);
    encode_message(
        t.channel,
        message_type,
        if t.cbor { FLAG_CBOR } else { 0 },
        body,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::header::Header;
    use crate::local_channel::{self, message_type as local};
    use crate::{channel, message_type};

    #[test]
    fn a_client_message_takes_its_channel_and_flag_from_the_registry() {
        let m = message(message_type::FRAME_ACK, &[7; 16]);
        assert_eq!(
            m,
            encode_message(channel::CONTROL, message_type::FRAME_ACK, 0, &[7; 16])
        );
        let m = message(message_type::HELLO, &[0xa0]);
        assert_eq!(
            m,
            encode_message(channel::CONTROL, message_type::HELLO, FLAG_CBOR, &[0xa0])
        );
        let h = Header::decode(&message(message_type::AUDIO, &[1, 2])).unwrap();
        assert_eq!((h.channel, h.flags, h.length), (channel::AUDIO, 0, 2));
    }

    #[test]
    fn a_local_message_takes_its_channel_and_flag_from_its_table() {
        use LocalDirection::{AgentToJdvd, JdvdToAgent};
        let m = local_message(JdvdToAgent, local::LOCAL_KEYFRAME_REQUEST, &[1, 0]);
        assert_eq!(
            m,
            local_channel::encode_message(local::LOCAL_KEYFRAME_REQUEST, 0, false, &[1, 0])
        );
        assert!(local_channel::validate_message(JdvdToAgent, &m).is_ok());
        let m = local_message(AgentToJdvd, local::STARTED, &[0xa0]);
        assert_eq!(
            m,
            local_channel::encode_message(local::STARTED, 0, true, &[0xa0])
        );
        let m = local_message(AgentToJdvd, message_type::VIDEO_FRAME, &[]);
        assert_eq!(Header::decode(&m).unwrap().channel, channel::VIDEO);
        assert_eq!(local_type(AgentToJdvd, local::READY).name, "ready");
    }

    #[test]
    #[should_panic(expected = "a type in the direction's table")]
    fn a_type_the_direction_lacks_panics() {
        local_type(LocalDirection::AgentToJdvd, local::START);
    }
}
