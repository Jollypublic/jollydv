// The protocol's numbers for the page: the message types, the channels, the protocol version, the registry's rows
// and the transfer limits, generated from jdv-proto's Rust definitions by `cargo run -p jdv-proto --example
// protocol_constants`. Never edited by hand: a Rust test fails when it differs from what the example writes.

/** Each message type's number, under spec/protocol.md's name. */
export const MESSAGE_TYPE = {
  auth: 0x0001,
  auth_ok: 0x0002,
  hello: 0x0003,
  welcome: 0x0004,
  session_select: 0x0005,
  layout: 0x0006,
  resize: 0x0007,
  clock_sync: 0x0008,
  stats: 0x0009,
  cursor: 0x000B,
  console_state: 0x000C,
  error: 0x000E,
  bye: 0x000F,
  video_frame: 0x0100,
  keyframe_request: 0x0101,
  frame_ack: 0x0102,
  tile: 0x0200,
  tile_ack: 0x0201,
  key: 0x0300,
  pointer_move: 0x0301,
  pointer_button: 0x0302,
  wheel: 0x0303,
  touch: 0x0304,
  clipboard_offer: 0x0400,
  clipboard_request: 0x0401,
  clipboard_data: 0x0402,
  file_offer: 0x0500,
  file_accept: 0x0501,
  file_chunk: 0x0502,
  file_done: 0x0503,
  file_cancel: 0x0504,
  audio: 0x0600,
  audio_request: 0x0601,
} as const;

/** Each channel's number, under spec/protocol.md's name. */
export const CHANNEL = {
  control: 0,
  video: 1,
  tiles: 2,
  input: 3,
  clipboard: 4,
  file: 5,
  audio: 7,
} as const;

/** The client protocol's version, that `hello` and `welcome` carry. */
export const PROTOCOL_VERSION = 2;

/** The type registry's rows (spec/protocol.md §2), each type's name as the wire carries it. */
export const REGISTRY = [
  { id: 0x0001, name: "auth", channel: 0, dir: "c2s", cbor: false },
  { id: 0x0002, name: "auth_ok", channel: 0, dir: "s2c", cbor: true },
  { id: 0x0003, name: "hello", channel: 0, dir: "c2s", cbor: true },
  { id: 0x0004, name: "welcome", channel: 0, dir: "s2c", cbor: true },
  { id: 0x0005, name: "session_select", channel: 0, dir: "c2s", cbor: true },
  { id: 0x0006, name: "layout", channel: 0, dir: "s2c", cbor: true },
  { id: 0x0007, name: "resize", channel: 0, dir: "c2s", cbor: true },
  { id: 0x0008, name: "clock_sync", channel: 0, dir: "both", cbor: true },
  { id: 0x0009, name: "stats", channel: 0, dir: "both", cbor: true },
  { id: 0x000B, name: "cursor", channel: 0, dir: "s2c", cbor: true },
  { id: 0x000C, name: "console_state", channel: 0, dir: "s2c", cbor: true },
  { id: 0x000E, name: "error", channel: 0, dir: "both", cbor: true },
  { id: 0x000F, name: "bye", channel: 0, dir: "both", cbor: true },
  { id: 0x0100, name: "video_frame", channel: 1, dir: "s2c", cbor: false },
  { id: 0x0101, name: "keyframe_request", channel: 0, dir: "c2s", cbor: true },
  { id: 0x0102, name: "frame_ack", channel: 0, dir: "c2s", cbor: false },
  { id: 0x0200, name: "tile", channel: 2, dir: "s2c", cbor: false },
  { id: 0x0201, name: "tile_ack", channel: 0, dir: "c2s", cbor: true },
  { id: 0x0300, name: "key", channel: 3, dir: "c2s", cbor: false },
  { id: 0x0301, name: "pointer_move", channel: 3, dir: "c2s", cbor: false },
  { id: 0x0302, name: "pointer_button", channel: 3, dir: "c2s", cbor: false },
  { id: 0x0303, name: "wheel", channel: 3, dir: "c2s", cbor: false },
  { id: 0x0304, name: "touch", channel: 3, dir: "c2s", cbor: false },
  { id: 0x0400, name: "clipboard_offer", channel: 4, dir: "both", cbor: true },
  { id: 0x0401, name: "clipboard_request", channel: 4, dir: "both", cbor: true },
  { id: 0x0402, name: "clipboard_data", channel: 4, dir: "both", cbor: true },
  { id: 0x0500, name: "file_offer", channel: 5, dir: "both", cbor: true },
  { id: 0x0501, name: "file_accept", channel: 5, dir: "both", cbor: true },
  { id: 0x0502, name: "file_chunk", channel: 5, dir: "both", cbor: true },
  { id: 0x0503, name: "file_done", channel: 5, dir: "both", cbor: true },
  { id: 0x0504, name: "file_cancel", channel: 5, dir: "both", cbor: true },
  { id: 0x0600, name: "audio", channel: 7, dir: "s2c", cbor: false },
  { id: 0x0601, name: "audio_request", channel: 0, dir: "c2s", cbor: true },
] as const;

/** The largest file a transfer carries, in bytes. */
export const MAX_FILE_BYTES = 1073741824;
/** A file's receiver acknowledges at least this often, in bytes stored. */
export const ACK_EVERY_BYTES = 262144;
/** Seconds without a message before a file transfer times out. */
export const STALL_S = 60;
/** The most bytes one clipboard transfer carries. */
export const MAX_CLIPBOARD_BYTES = 16777216;
