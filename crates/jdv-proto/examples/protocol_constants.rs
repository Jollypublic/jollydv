//! Writes `web/src/protocol_constants.ts`, the protocol's numbers for the page, from this crate's definitions:
//! `cargo run -p jdv-proto --example protocol_constants`. Its test fails when the committed file differs.

use jdv_proto::registry::{TYPES, TypeDir};
use jdv_proto::{PROTOCOL_VERSION, channel, control, file, message_type as t};
use std::fmt::Write;

/// The generated file, from the crate's root.
const PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../web/src/protocol_constants.ts"
);

/// Each message type under spec/protocol.md's name, in the registry's order.
const MESSAGE_TYPES: &[(&str, u16)] = &[
    ("auth", t::AUTH),
    ("auth_ok", t::AUTH_OK),
    ("hello", t::HELLO),
    ("welcome", t::WELCOME),
    ("session_select", t::SESSION_SELECT),
    ("layout", t::LAYOUT),
    ("resize", t::RESIZE),
    ("clock_sync", t::CLOCK_SYNC),
    ("stats", t::STATS),
    ("cursor", t::CURSOR),
    ("console_state", t::CONSOLE_STATE),
    ("error", t::ERROR),
    ("bye", t::BYE),
    ("video_frame", t::VIDEO_FRAME),
    ("keyframe_request", t::KEYFRAME_REQUEST),
    ("frame_ack", t::FRAME_ACK),
    ("tile", t::TILE),
    ("tile_ack", t::TILE_ACK),
    ("key", t::KEY),
    ("pointer_move", t::POINTER_MOVE),
    ("pointer_button", t::POINTER_BUTTON),
    ("wheel", t::WHEEL),
    ("touch", t::TOUCH),
    ("clipboard_offer", t::CLIPBOARD_OFFER),
    ("clipboard_request", t::CLIPBOARD_REQUEST),
    ("clipboard_data", t::CLIPBOARD_DATA),
    ("file_offer", t::FILE_OFFER),
    ("file_accept", t::FILE_ACCEPT),
    ("file_chunk", t::FILE_CHUNK),
    ("file_done", t::FILE_DONE),
    ("file_cancel", t::FILE_CANCEL),
    ("audio", t::AUDIO),
    ("audio_request", t::AUDIO_REQUEST),
];

/// Each channel under spec/protocol.md's name.
const CHANNELS: &[(&str, u8)] = &[
    ("control", channel::CONTROL),
    ("video", channel::VIDEO),
    ("tiles", channel::TILES),
    ("input", channel::INPUT),
    ("clipboard", channel::CLIPBOARD),
    ("file", channel::FILE),
    ("audio", channel::AUDIO),
];

/// The file's text.
fn render() -> String {
    let mut s = String::from(
        "// The protocol's numbers for the page: the message types, the channels, the protocol version, the registry's \
         rows\n// and the transfer limits, generated from jdv-proto's Rust definitions by \
         `cargo run -p jdv-proto --example\n// protocol_constants`. Never edited by hand: a Rust test fails when it \
         differs from what the example writes.\n\n/** Each message type's number, under spec/protocol.md's name. */\n\
         export const MESSAGE_TYPE = {\n",
    );
    for (name, id) in MESSAGE_TYPES {
        writeln!(s, "  {name}: 0x{id:04X},").unwrap();
    }
    s.push_str("} as const;\n\n/** Each channel's number, under spec/protocol.md's name. */\nexport const CHANNEL = {\n");
    for (name, id) in CHANNELS {
        writeln!(s, "  {name}: {id},").unwrap();
    }
    s.push_str(
        "} as const;\n\n/** The client protocol's version, that `hello` and `welcome` carry. */\n",
    );
    writeln!(s, "export const PROTOCOL_VERSION = {PROTOCOL_VERSION};\n").unwrap();
    s.push_str("/** The type registry's rows (spec/protocol.md §2), each type's name as the wire carries it. */\n");
    s.push_str("export const REGISTRY = [\n");
    for r in TYPES {
        let dir = match r.dir {
            TypeDir::ClientToServer => "c2s",
            TypeDir::ServerToClient => "s2c",
            TypeDir::Both => "both",
        };
        let (id, name, channel, cbor) = (r.id, r.name, r.channel, r.cbor);
        writeln!(s, "  {{ id: 0x{id:04X}, name: \"{name}\", channel: {channel}, dir: \"{dir}\", cbor: {cbor} }},")
            .unwrap();
    }
    s.push_str("] as const;\n\n");
    let limits: [(&str, &str, u64); 4] = [
        (
            "MAX_FILE_BYTES",
            "The largest file a transfer carries, in bytes.",
            file::MAX_FILE_BYTES,
        ),
        (
            "ACK_EVERY_BYTES",
            "A file's receiver acknowledges at least this often, in bytes stored.",
            file::ACK_EVERY_BYTES,
        ),
        (
            "STALL_S",
            "Seconds without a message before a file transfer times out.",
            file::STALL_S,
        ),
        (
            "MAX_CLIPBOARD_BYTES",
            "The most bytes one clipboard transfer carries.",
            control::MAX_CLIPBOARD_BYTES,
        ),
    ];
    for (name, doc, value) in limits {
        writeln!(s, "/** {doc} */\nexport const {name} = {value};").unwrap();
    }
    s
}

fn main() {
    std::fs::write(PATH, render()).expect("writing web/src/protocol_constants.ts");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_committed_file_is_what_the_example_writes() {
        let committed =
            std::fs::read_to_string(PATH).expect("reading web/src/protocol_constants.ts");
        assert!(
            committed == render(),
            "web/src/protocol_constants.ts differs: run `cargo run -p jdv-proto --example protocol_constants`"
        );
    }

    #[test]
    fn every_registry_row_has_its_message_type_and_every_channel_its_constant() {
        let ids: Vec<u16> = MESSAGE_TYPES.iter().map(|m| m.1).collect();
        assert_eq!(ids, TYPES.iter().map(|r| r.id).collect::<Vec<_>>());
        for r in TYPES {
            assert!(CHANNELS.iter().any(|c| c.1 == r.channel), "{}", r.name);
        }
    }
}
