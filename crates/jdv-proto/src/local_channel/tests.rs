use super::*;
use crate::cbor::CborError;
use crate::header::HEADER_LEN;
use LocalDirection::{AgentToJdvd, JdvdToAgent};
use proptest::prelude::*;

fn hex(s: &str) -> Vec<u8> {
    s.split_whitespace()
        .map(|b| u8::from_str_radix(b, 16).unwrap())
        .collect()
}

/// Golden vectors: header (channel, type LE, flags, length LE) plus body, per local type.
/// The CBOR bodies are start (epoch 1, h264, 20000000, 30), ready (protocol_version 1, one codec),
/// started (epoch 1), layout_report (no monitors), capture_state (`ok`), input_desktop
/// (`Default`) and lock_result (initiated, 0 ms).
const GOLDEN: &[(LocalDirection, &str, &str)] = &[
    (JdvdToAgent, "client_alive", "00 0a 7f 00 00 00 00 00"),
    (JdvdToAgent, "lock", "00 0c 7f 00 00 00 00 00"),
    (
        AgentToJdvd,
        "input_desktop",
        "00 13 7f 01 0e 00 00 00 a1 64 6e 61 6d 65 67 44 65 66 61 75 6c 74",
    ),
    (
        AgentToJdvd,
        "lock_result",
        "00 14 7f 01 17 00 00 00 a2 69 69 6e 69 74 69 61 74 65 64 f5 69 77 61 69 74 65 64 5f 6d 73 00",
    ),
    (JdvdToAgent, "audio_on", "00 0b 7f 00 01 00 00 00 01"),
    (AgentToJdvd, "audio_state", "00 12 7f 00 01 00 00 00 01"),
    (
        AgentToJdvd,
        "capture_state",
        "00 11 7f 01 0a 00 00 00 a1 65 73 74 61 74 65 62 6f 6b",
    ),
    (JdvdToAgent, "backpressure", "00 00 7f 00 01 00 00 00 01"),
    (JdvdToAgent, "pause", "00 02 7f 00 00 00 00 00"),
    (JdvdToAgent, "shutdown", "00 03 7f 00 00 00 00 00"),
    (
        JdvdToAgent,
        "local_keyframe_request",
        "00 04 7f 00 02 00 00 00 02 00",
    ),
    (
        JdvdToAgent,
        "relayed_frame_ack",
        "00 05 7f 00 18 00 00 00 01 00 00 00 00 00 00 00 02 00 00 00 00 00 00 00 03 00 00 00 00 00 00 00",
    ),
    (
        JdvdToAgent,
        "tile_dropped",
        "00 06 7f 00 08 00 00 00 07 00 00 00 00 00 00 00",
    ),
    (
        JdvdToAgent,
        "start",
        "00 01 7f 01 32 00 00 00 a4 65 65 70 6f 63 68 01 65 63 6f 64 65 63 64 68 32 36 34 6f 6d 61 78 5f 62 69 74 72 61 74 65 5f 62 70 73 1a 01 31 2d 00 67 6d 61 78 5f 66 70 73 18 1e",
    ),
    (
        AgentToJdvd,
        "ready",
        "00 07 7f 01 20 00 00 00 a2 70 70 72 6f 74 6f 63 6f 6c 5f 76 65 72 73 69 6f 6e 01 66 63 6f 64 65 63 73 81 64 68 32 36 34",
    ),
    (
        AgentToJdvd,
        "started",
        "00 08 7f 01 08 00 00 00 a1 65 65 70 6f 63 68 01",
    ),
    (
        AgentToJdvd,
        "layout_report",
        "00 10 7f 01 0b 00 00 00 a1 68 6d 6f 6e 69 74 6f 72 73 80",
    ),
];

#[test]
fn golden_vectors_round_trip() {
    for (dir, name, v) in GOLDEN {
        let msg = hex(v);
        let t = validate_message(*dir, &msg).unwrap_or_else(|e| panic!("{name}: {e:?}"));
        assert_eq!(t.name, *name);
        let re = encode_message(t.id, t.channel, t.cbor, &msg[HEADER_LEN..]);
        assert_eq!(re, msg, "{name}");
    }
    for dir in [JdvdToAgent, AgentToJdvd] {
        for t in table(dir).iter().filter(|t| t.id >= 0x7F00) {
            assert!(
                GOLDEN.iter().any(|g| g.1 == t.name),
                "no vector: {}",
                t.name
            );
        }
    }
}

#[test]
fn every_type_accepts_its_limit_and_refuses_one_more() {
    for dir in [JdvdToAgent, AgentToJdvd] {
        for t in table(dir) {
            let h = Header {
                channel: t.channel,
                message_type: t.id,
                flags: if t.cbor { FLAG_CBOR } else { 0 },
                length: t.limit,
            };
            assert_eq!(validate_header(dir, &h), Ok(t));
            let over = Header {
                length: t.limit + 1,
                ..h
            };
            assert_eq!(validate_header(dir, &over), Err(HeaderError::TooLarge));
            let flags = Header {
                flags: h.flags ^ FLAG_CBOR,
                ..h
            };
            assert_eq!(validate_header(dir, &flags), Err(HeaderError::FlagMismatch));
            let chan = Header {
                channel: t.channel + 1,
                ..h
            };
            assert_eq!(
                validate_header(dir, &chan),
                Err(HeaderError::WrongChannelOrDir)
            );
        }
    }
}

#[test]
fn wrong_direction_is_refused() {
    for (from, to) in [(JdvdToAgent, AgentToJdvd), (AgentToJdvd, JdvdToAgent)] {
        for t in table(from)
            .iter()
            .filter(|t| !table(to).iter().any(|u| u.id == t.id))
        {
            let m = encode_message(t.id, t.channel, t.cbor, &[]);
            assert_eq!(
                validate_message(to, &m),
                Err(HeaderError::WrongChannelOrDir)
            );
        }
    }
    // Server-to-client types an agent must not send, and unknown local types.
    for id in [0x0002, 0x0006, 0x7F00, 0x7F09, 0x7FFF] {
        let m = encode_message(id, 0, true, &[]);
        assert_eq!(
            validate_message(AgentToJdvd, &m),
            Err(HeaderError::WrongChannelOrDir)
        );
    }
}

#[test]
fn length_must_match_payload() {
    let mut m = encode_message(message_type::LOCAL_KEYFRAME_REQUEST, 0, false, &[1, 0]);
    m.push(0);
    assert_eq!(
        validate_message(JdvdToAgent, &m),
        Err(HeaderError::LengthMismatch)
    );
    assert_eq!(
        validate_message(JdvdToAgent, &m[..5]),
        Err(HeaderError::Short)
    );
}

/// The body of `name`'s golden vector.
fn body(name: &str) -> Vec<u8> {
    let g = GOLDEN.iter().find(|g| g.1 == name).unwrap();
    hex(g.2)[HEADER_LEN..].to_vec()
}

/// `b` with `len` bytes at `at` replaced by the hex `with`.
fn spliced(b: &[u8], at: usize, len: usize, with: &str) -> Vec<u8> {
    let mut b = b.to_vec();
    b.splice(at..at + len, hex(with));
    b
}

fn mon(id: u16, x: i32) -> ReportedMonitor {
    ReportedMonitor {
        id,
        w: 1920,
        h: 1080,
        scale: 1.5,
        x,
        y: -32767,
    }
}

#[test]
fn bodies_match_golden_vectors() {
    let start = Start {
        epoch: 1,
        codec: Codec::H264,
        max_bitrate_bps: 20_000_000,
        max_fps: 30,
        frame_seq_base: None,
        tile_seq_base: None,
        files: None,
    };
    assert_eq!(Start::decode(&body("start")), Ok(start));
    assert_eq!(start.encode(), body("start"));
    let ready = Ready {
        protocol_version: 1,
        codecs: vec![Codec::H264],
        audio: vec![],
    };
    assert_eq!(Ready::decode(&body("ready")), Ok(ready.clone()));
    assert_eq!(ready.encode(), body("ready"));
    let started = Started { epoch: 1 };
    assert_eq!(Started::decode(&body("started")), Ok(started));
    assert_eq!(started.encode(), body("started"));
    let empty = LayoutReport { monitors: vec![] };
    assert_eq!(empty.encode(), body("layout_report"));
    assert_eq!(LayoutReport::decode(&body("layout_report")), Ok(empty));
    let a = Ack::decode(&body("relayed_frame_ack")).unwrap();
    let got = (a.frame_seq, a.client_decoded_us, a.jdvd_recv_us);
    assert_eq!(got, (1, 2, 3));
    assert_eq!(a.encode().to_vec(), body("relayed_frame_ack"));
    let k = LocalKeyframeRequest { monitor_id: 2 };
    assert_eq!(
        LocalKeyframeRequest::decode(&body("local_keyframe_request")),
        Ok(k)
    );
    let full = Ok(Backpressure::Full);
    assert_eq!(Backpressure::decode(&body("backpressure")), full);
    // Beyond the vectors: every codec, negative integers and floats.
    let codecs = vec![Codec::Vp8, Codec::Vp9, Codec::H264];
    let r = Ready { codecs, ..ready };
    assert_eq!(Ready::decode(&r.encode()), Ok(r));
    let monitors = vec![mon(0, -1), mon(65535, 32767)];
    let l = LayoutReport { monitors };
    assert_eq!(LayoutReport::decode(&l.encode()), Ok(l));
}

#[test]
fn open_bodies_ignore_unknown_keys_of_any_value() {
    // "x" => null, bytes, a map with an int key, a negative int, a half float, false.
    let extras = ["f6", "41 00", "a1 01 02", "20", "f9 3c 00", "f4"];
    // Each is inserted as the first key of a golden body, whose decode is checked above.
    for x in extras {
        let with = |n, head| spliced(&body(n), 0, 1, &format!("{head} 61 78 {x}"));
        let start = Start::decode(&body("start"));
        assert_eq!(Start::decode(&with("start", "a5")), start, "{x}");
        assert_eq!(
            Ready::decode(&with("ready", "a3")),
            Ready::decode(&body("ready"))
        );
        assert_eq!(
            Started::decode(&with("started", "a2")),
            Ok(Started { epoch: 1 })
        );
    }
}

#[test]
fn malformed_bodies_are_refused() {
    let shape = Some(ClosedMapError::Shape);
    // started: missing epoch; epoch null, negative, text, float; an int key at the top.
    for v in [
        "a0",
        "a1 65 65 70 6f 63 68 f6",
        "a1 65 65 70 6f 63 68 20",
        "a1 65 65 70 6f 63 68 61 31",
        "a1 65 65 70 6f 63 68 fb 3f f0 0 0 0 0 0 0",
        "a2 65 65 70 6f 63 68 01 01 02",
    ] {
        assert_eq!(Started::decode(&hex(v)).err(), shape, "{v}");
    }
    // The strict profile runs first: a duplicate key.
    let dup = Err(ClosedMapError::Profile(CborError::DuplicateKey));
    assert_eq!(Started::decode(&hex("a2 61 78 01 61 78 01")), dup);
    // ready's codecs: an unknown codec, a codec that is not text, not an array; start's
    // codec outside the enum ("h265").
    let r = body("ready");
    for c in ["81 63 61 76 31", "81 01", "64 68 32 36 34", "f6"] {
        assert_eq!(Ready::decode(&spliced(&r, r.len() - 6, 6, c)).err(), shape);
    }
    let s = spliced(&body("start"), 18, 1, "35");
    assert_eq!(Start::decode(&s).err(), shape);
    // layout_report is closed: an extra "z" => 1 at the top, then in the row; an id over
    // u16; an integer scale.
    let monitors = vec![mon(1, 0)];
    let one = LayoutReport { monitors }.encode();
    let pos = |byte: u8| one.iter().position(|b| *b == byte).unwrap();
    for (at, len, with) in [
        (0, 1, "a2 61 7a 01"),
        (pos(0xa6), 1, "a7 61 7a 01"),
        (pos(0x01), 1, "1a 00 01 00 00"),
        (pos(0xfb), 9, "01"),
    ] {
        let b = spliced(&one, at, len, with);
        assert_eq!(LayoutReport::decode(&b).err(), shape, "{with}");
    }
    // ack: one byte short, one over.
    assert_eq!(Ack::decode(&[0; 23]), Err(BodyError::Short));
    assert_eq!(Ack::decode(&[0; 25]), Err(BodyError::Trailing));
}

/// `tests/vectors/<name>` as bytes (a `.hex` file decoded), checked against its JSON
/// sidecar's `cbor_b64`.
fn vector(name: &str) -> Vec<u8> {
    use base64::{Engine, engine::general_purpose::STANDARD as B64};
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors/");
    let (stem, ext) = name.rsplit_once('.').unwrap();
    let raw = std::fs::read(format!("{dir}{name}")).unwrap();
    let b = match ext {
        "hex" => hex(std::str::from_utf8(&raw).unwrap()),
        _ => raw,
    };
    let json = std::fs::read(format!("{dir}{stem}.json")).unwrap();
    let side: serde_json::Value = serde_json::from_slice(&json).unwrap();
    let b64 = side["cbor_b64"].as_str().unwrap();
    assert_eq!(B64.decode(b64).unwrap(), b, "{name}'s sidecar");
    b
}

#[test]
fn ready_audio_vector_and_cuts() {
    let v = vector("local_ready_audio.hex");
    let r = Ready {
        protocol_version: 1,
        codecs: vec![Codec::H264],
        audio: vec![AudioCodec::Opus],
    };
    assert_eq!(Ready::decode(&v), Ok(r.clone()));
    assert_eq!(r.encode(), v);
    // The old vector decodes with an empty list, and an empty list is not written.
    let old = Ready::decode(&body("ready")).unwrap();
    assert!(old.audio.is_empty());
    assert_eq!(old.encode(), body("ready"));
    // A non-list value and an unknown codec name are refused.
    let shape = Some(ClosedMapError::Shape);
    // The last 6 bytes are the array `["opus"]`.
    let n = v.len();
    assert_eq!(
        Ready::decode(&spliced(&v, n - 6, 6, "64 6f 70 75 73")).err(),
        shape
    );
    assert_eq!(
        Ready::decode(&spliced(&v, n - 4, 4, "6f 70 75 7a")).err(),
        shape
    );
    assert_eq!(Ready::decode(&spliced(&v, n - 6, 6, "80")).err(), None);
}

fn with_bases(frame_seq_base: Option<u64>, tile_seq_base: Option<u64>) -> Start {
    Start {
        epoch: 3,
        codec: Codec::H264,
        max_bitrate_bps: 20_000_000,
        max_fps: 30,
        frame_seq_base,
        tile_seq_base,
        files: None,
    }
}

#[test]
fn start_files_switch() {
    let s = body("start");
    let base = Start::decode(&s).unwrap();
    assert_eq!(base.files, None);
    assert_eq!(base.encode(), s);
    for b in [true, false] {
        let with = Start {
            files: Some(b),
            ..base
        };
        let mut want = spliced(&s, 0, 1, "a5");
        want.extend(hex("65 66 69 6c 65 73"));
        want.push(if b { 0xf5 } else { 0xf4 });
        assert_eq!(with.encode(), want);
        assert_eq!(Start::decode(&want), Ok(with));
    }
    // `1` and `"false"` in its place are refused.
    for val in ["01", "65 66 61 6c 73 65"] {
        let mut bad = spliced(&s, 0, 1, "a5");
        bad.extend(hex("65 66 69 6c 65 73"));
        bad.extend(hex(val));
        assert_eq!(Start::decode(&bad).err(), Some(ClosedMapError::Shape));
    }
}

#[test]
fn start_with_bases_round_trips_the_vector() {
    let v = vector("local_start_bases.cbor");
    assert_eq!(v.len(), 85);
    let s = with_bases(Some(4096), Some(512));
    assert_eq!(Start::decode(&v), Ok(s));
    assert_eq!(s.encode(), v);
    let m = encode_message(0x7F01, 0, true, &v);
    let t = validate_message(JdvdToAgent, &m).map(|t| t.name);
    assert_eq!(t, Ok("start"));
    // A base that is not a uint (here -1) is refused.
    let neg = spliced(&v, v.len() - 3, 3, "20");
    assert_eq!(Start::decode(&neg).err(), Some(ClosedMapError::Shape));
}

#[test]
fn start_without_bases_encodes_as_before() {
    let s = Start::decode(&body("start")).unwrap();
    assert_eq!((s.frame_seq_base, s.tile_seq_base), (None, None));
    assert_eq!(s.encode(), body("start"));
    // One base set: only its key is written, after `max_fps`.
    let one = Start {
        tile_seq_base: Some(7),
        ..s
    };
    let mut want = spliced(&body("start"), 0, 1, "a5");
    want.extend(hex("6d 74 69 6c 65 5f 73 65 71 5f 62 61 73 65 07"));
    assert_eq!(one.encode(), want);
    assert_eq!(Start::decode(&want), Ok(one));
}

#[test]
fn a_start_of_116_bytes_passes_and_one_of_129_is_over_limit() {
    let m = u64::MAX;
    let s = Start {
        epoch: m,
        max_bitrate_bps: m,
        max_fps: m,
        ..with_bases(Some(m), Some(m))
    };
    let b = s.encode();
    assert_eq!(b.len(), 116);
    assert_eq!(Start::decode(&b), Ok(s));
    let ok = encode_message(0x7F01, 0, true, &b);
    assert!(validate_message(JdvdToAgent, &ok).is_ok());
    let over = encode_message(0x7F01, 0, true, &[0; 129]);
    let got = validate_message(JdvdToAgent, &over);
    assert_eq!(got, Err(HeaderError::TooLarge));
}

#[test]
fn capture_state_round_trips_each_reason() {
    let waiting = CaptureState::Waiting(CaptureReason::OtherDesktop);
    for (name, want) in [
        ("local_capture_state_ok.hex", CaptureState::Ok),
        ("local_capture_state_waiting.hex", waiting),
    ] {
        let v = vector(name);
        assert_eq!(CaptureState::decode(&v), Ok(want), "{name}");
        assert_eq!(want.encode(), v, "{name}");
    }
    assert_eq!(body("capture_state"), vector("local_capture_state_ok.hex"));
    for r in CaptureReason::ALL {
        let s = CaptureState::Waiting(r);
        assert_eq!(CaptureState::decode(&s.encode()), Ok(s));
        let m = encode_message(0x7F11, 0, true, &s.encode());
        let t = validate_message(AgentToJdvd, &m).map(|t| t.name);
        assert_eq!(t, Ok("capture_state"), "{r:?}");
    }
}

#[test]
fn ok_with_a_reason_is_refused() {
    let b = CaptureState::Waiting(CaptureReason::Limit).encode();
    // "waiting" (67 …) becomes "ok" (62 6f 6b).
    let ok = spliced(&b, 7, 8, "62 6f 6b");
    assert_eq!(CaptureState::decode(&ok), Err(ClosedMapError::Shape));
}

#[test]
fn waiting_without_a_reason_is_refused() {
    let b = hex("a1 65 73 74 61 74 65 67 77 61 69 74 69 6e 67");
    assert_eq!(CaptureState::decode(&b), Err(ClosedMapError::Shape));
}

#[test]
fn an_unknown_reason_or_key_is_refused() {
    let w = vector("local_capture_state_waiting.hex");
    let ok = vector("local_capture_state_ok.hex");
    for b in [
        // reason "other" (unknown), and a reason that is not text.
        spliced(&w, w.len() - 14, 14, "65 6f 74 68 65 72"),
        spliced(&w, w.len() - 14, 14, "01"),
        // an unknown state "busy", and a state that is not text.
        spliced(&ok, ok.len() - 3, 3, "64 62 75 73 79"),
        spliced(&ok, ok.len() - 3, 3, "f5"),
        // an extra key "x" => 1, on `ok` and on `waiting`.
        spliced(&ok, 0, 1, "a2 61 78 01"),
        spliced(&w, 0, 1, "a3 61 78 01"),
        // no state at all.
        hex("a0"),
    ] {
        assert_eq!(
            CaptureState::decode(&b),
            Err(ClosedMapError::Shape),
            "{b:02x?}"
        );
    }
}

#[test]
fn audio_rows_have_their_limits_and_directions() {
    let row = |dir, id| table(dir).iter().find(|t| t.id == id).copied();
    let a = row(AgentToJdvd, 0x0600).unwrap();
    assert_eq!(
        (a.name, a.channel, a.cbor, a.limit),
        ("audio", 7, false, 1293)
    );
    let s = row(AgentToJdvd, 0x7F12).unwrap();
    assert_eq!(
        (s.name, s.channel, s.cbor, s.limit),
        ("audio_state", 0, false, 64)
    );
    let o = row(JdvdToAgent, 0x7F0B).unwrap();
    assert_eq!(
        (o.name, o.channel, o.cbor, o.limit),
        ("audio_on", 0, false, 64)
    );
    // Each is refused in the other direction's table; 0x7F09 is still unassigned.
    assert!(row(JdvdToAgent, 0x0600).is_none());
    assert!(row(JdvdToAgent, 0x7F12).is_none());
    assert!(row(AgentToJdvd, 0x7F0B).is_none());
    for dir in [JdvdToAgent, AgentToJdvd] {
        assert!(row(dir, 0x7F09).is_none());
    }
    // `audio` on channel 0 is refused.
    let m = encode_message(0x0600, 0, false, &[0; 20]);
    assert_eq!(
        validate_message(AgentToJdvd, &m),
        Err(HeaderError::WrongChannelOrDir)
    );
    let m = encode_message(0x0600, 7, false, &[0; 1293]);
    assert!(validate_message(AgentToJdvd, &m).is_ok());
    let m = encode_message(0x0600, 7, false, &[0; 1294]);
    assert_eq!(
        validate_message(AgentToJdvd, &m),
        Err(HeaderError::TooLarge)
    );
}

#[test]
fn audio_on_and_state_bodies() {
    assert_eq!(AudioOn::decode(&vector("local_audio_on.hex")), Some(true));
    assert_eq!(AudioOn::encode(true).to_vec(), vector("local_audio_on.hex"));
    assert_eq!(AudioOn::decode(&[0]), Some(false));
    for b in [&[][..], &[2], &[0xff], &[1, 0], &[0, 0]] {
        assert_eq!(AudioOn::decode(b), None, "{b:02x?}");
    }
    let v = vector("local_audio_state.hex");
    assert_eq!(AudioState::decode(&v), Ok(AudioState::Capturing));
    assert_eq!(AudioState::Capturing.encode().to_vec(), v);
    assert_eq!(AudioState::decode(&[0]), Ok(AudioState::NoSource));
    assert_eq!(AudioState::decode(&[2]), Ok(AudioState::Shed));
    assert_eq!(AudioState::decode(&[3]), Err(BodyError::BadValue));
    assert_eq!(AudioState::decode(&[]), Err(BodyError::Short));
    assert_eq!(AudioState::decode(&[1, 0]), Err(BodyError::Trailing));
}

#[test]
fn client_alive_with_a_body_is_refused() {
    assert_eq!(ClientAlive::decode(&body("client_alive")), Ok(ClientAlive));
    assert!(ClientAlive.encode().is_empty());
    for b in [&[0u8][..], &[0xa0], &[0; 64]] {
        assert_eq!(ClientAlive::decode(b), Err(BodyError::Trailing));
    }
}

#[test]
fn input_desktop_round_trips_the_vector() {
    let v = vector("local_input_desktop.hex");
    assert_eq!(v.len(), 14);
    let d = InputDesktop {
        name: "Default".into(),
    };
    assert_eq!(InputDesktop::decode(&v), Ok(d.clone()));
    assert_eq!(d.encode(), v);
    assert_eq!(body("input_desktop"), v);
}

#[test]
fn an_empty_name_and_one_of_57_bytes_are_refused() {
    let named = |n: &str| InputDesktop { name: n.into() }.encode();
    // 56 bytes (28 two-byte characters) fit the 64-byte limit with the key; 1 byte passes.
    for n in ["é".repeat(28), "x".into()] {
        let b = named(&n);
        assert_eq!(InputDesktop::decode(&b).map(|d| d.name), Ok(n));
        let m = encode_message(0x7F13, 0, true, &b);
        assert!(validate_message(AgentToJdvd, &m).is_ok());
    }
    for n in [String::new(), "x".repeat(57)] {
        assert_eq!(InputDesktop::decode(&named(&n)), Err(ClosedMapError::Shape));
    }
    // A name that is not text: bytes, an integer, null.
    for v in ["47 44 65 66 61 75 6c 74", "01", "f6"] {
        let b = spliced(&vector("local_input_desktop.hex"), 6, 8, v);
        assert_eq!(InputDesktop::decode(&b), Err(ClosedMapError::Shape), "{v}");
    }
    assert_eq!(InputDesktop::decode(&hex("a0")), Err(ClosedMapError::Shape));
}

#[test]
fn lock_with_a_body_is_refused() {
    assert_eq!(Lock::decode(&body("lock")), Ok(Lock));
    assert!(Lock.encode().is_empty());
    for b in [&[0u8][..], &[0xa0], &[0; 64]] {
        assert_eq!(Lock::decode(b), Err(BodyError::Trailing));
    }
}

#[test]
fn lock_result_round_trips_both_vectors() {
    for (name, len, want) in [
        (
            "local_lock_result_initiated.hex",
            23,
            LockResult::Initiated { waited_ms: 0 },
        ),
        (
            "local_lock_result_refused.hex",
            31,
            LockResult::Refused {
                waited_ms: 5000,
                code: 5,
            },
        ),
    ] {
        let v = vector(name);
        assert_eq!(v.len(), len, "{name}");
        assert_eq!(LockResult::decode(&v), Ok(want), "{name}");
        assert_eq!(want.encode(), v, "{name}");
    }
    assert_eq!(
        body("lock_result"),
        vector("local_lock_result_initiated.hex")
    );
    // u32::MAX in both numbers passes; one more in either is refused.
    let max = LockResult::Refused {
        waited_ms: u32::MAX,
        code: u32::MAX,
    };
    let b = max.encode();
    assert_eq!(LockResult::decode(&b), Ok(max));
    let m = encode_message(0x7F14, 0, true, &b);
    assert!(validate_message(AgentToJdvd, &m).is_ok());
    let over = "1b 00 00 00 01 00 00 00 00";
    let r = vector("local_lock_result_refused.hex");
    for (at, len) in [(22, 3), (r.len() - 1, 1)] {
        let b = spliced(&r, at, len, over);
        assert_eq!(LockResult::decode(&b), Err(ClosedMapError::Shape), "{at}");
    }
}

#[test]
fn a_code_with_initiated_true_is_refused() {
    // The refused vector with `initiated` flipped to true.
    let b = spliced(&vector("local_lock_result_refused.hex"), 11, 1, "f5");
    assert_eq!(LockResult::decode(&b), Err(ClosedMapError::Shape));
}

#[test]
fn no_code_with_initiated_false_is_refused() {
    // The initiated vector with `initiated` flipped to false.
    let b = spliced(&vector("local_lock_result_initiated.hex"), 11, 1, "f4");
    assert_eq!(LockResult::decode(&b), Err(ClosedMapError::Shape));
}

#[test]
fn an_unknown_key_is_refused() {
    let shape = Some(ClosedMapError::Shape);
    // An extra "x" => 1 at the front of each vector.
    let x = |name, head| spliced(&vector(name), 0, 1, &format!("{head} 61 78 01"));
    let d = InputDesktop::decode(&x("local_input_desktop.hex", "a2"));
    assert_eq!(d.err(), shape);
    for (name, head) in [
        ("local_lock_result_initiated.hex", "a3"),
        ("local_lock_result_refused.hex", "a4"),
    ] {
        assert_eq!(LockResult::decode(&x(name, head)).err(), shape, "{name}");
    }
    // A key of the wrong type: `initiated` 1, `waited_ms` -1, `code` "5".
    let r = vector("local_lock_result_refused.hex");
    for (at, len, with) in [(11, 1, "01"), (22, 3, "20"), (30, 1, "61 35")] {
        let got = LockResult::decode(&spliced(&r, at, len, with));
        assert_eq!(got.err(), shape, "{with}");
    }
}

#[test]
fn each_is_refused_in_the_other_direction() {
    let row = |dir, id| table(dir).iter().find(|t| t.id == id).copied();
    for (dir, id, name, cbor) in [
        (JdvdToAgent, 0x7F0C, "lock", false),
        (AgentToJdvd, 0x7F13, "input_desktop", true),
        (AgentToJdvd, 0x7F14, "lock_result", true),
    ] {
        let t = row(dir, id).unwrap();
        assert_eq!((t.name, t.channel, t.cbor, t.limit), (name, 0, cbor, 64));
        let other = match dir {
            JdvdToAgent => AgentToJdvd,
            AgentToJdvd => JdvdToAgent,
        };
        assert!(row(other, id).is_none(), "{name}");
        let m = encode_message(id, 0, cbor, &[]);
        let got = validate_message(other, &m);
        assert_eq!(got, Err(HeaderError::WrongChannelOrDir), "{name}");
    }
    for dir in [JdvdToAgent, AgentToJdvd] {
        assert!(row(dir, 0x7F09).is_none());
    }
}

proptest! {
    #[test]
    fn body_decoders_never_panic_and_re_encode_stably(
        b in proptest::collection::vec(any::<u8>(), 0..128),
    ) {
        if let Ok(v) = Start::decode(&b) {
            prop_assert_eq!(Start::decode(&v.encode()), Ok(v));
        }
        if let Ok(v) = Ready::decode(&b) {
            prop_assert_eq!(Ready::decode(&v.encode()), Ok(v));
        }
        if let Ok(v) = Started::decode(&b) {
            prop_assert_eq!(Started::decode(&v.encode()), Ok(v));
        }
        if let Ok(v) = LayoutReport::decode(&b) {
            let e = v.encode();
            prop_assert_eq!(LayoutReport::decode(&e).map(|l| l.encode()), Ok(e));
        }
        if let Ok(v) = CaptureState::decode(&b) {
            prop_assert_eq!(CaptureState::decode(&v.encode()), Ok(v));
        }
        if let Ok(v) = InputDesktop::decode(&b) {
            prop_assert_eq!(InputDesktop::decode(&v.encode()), Ok(v));
        }
        if let Ok(v) = LockResult::decode(&b) {
            prop_assert_eq!(LockResult::decode(&v.encode()), Ok(v));
        }
        prop_assert_eq!(ClientAlive::decode(&b).is_ok(), b.is_empty());
        prop_assert_eq!(Lock::decode(&b).is_ok(), b.is_empty());
        prop_assert_eq!(Ack::decode(&b).map(|a| a.encode().to_vec()).ok(), (b.len() == 24).then_some(b));
    }
}

proptest! {
    #[test]
    fn validator_never_panics_and_only_accepts_table_rows(
        msg in proptest::collection::vec(any::<u8>(), 0..64),
        agent in any::<bool>(),
    ) {
        let dir = if agent { AgentToJdvd } else { JdvdToAgent };
        if let Ok(t) = validate_message(dir, &msg) {
            prop_assert!(table(dir).contains(t));
            prop_assert!(msg.len() - HEADER_LEN <= t.limit as usize);
        }
    }
}

#[test]
fn each_local_constant_is_its_table_row_and_every_row_has_one() {
    use LocalDirection::{AgentToJdvd as A, JdvdToAgent as J};
    use message_type::*;
    // Each constant, its number as spec/local-channel.md §3 writes it, the direction whose table has it, and the
    // name its row has on the wire.
    let rows = [
        (BACKPRESSURE, 0x7F00, J, "backpressure"),
        (START, 0x7F01, J, "start"),
        (PAUSE, 0x7F02, J, "pause"),
        (SHUTDOWN, 0x7F03, J, "shutdown"),
        (LOCAL_KEYFRAME_REQUEST, 0x7F04, J, "local_keyframe_request"),
        (RELAYED_FRAME_ACK, 0x7F05, J, "relayed_frame_ack"),
        (TILE_DROPPED, 0x7F06, J, "tile_dropped"),
        (READY, 0x7F07, A, "ready"),
        (STARTED, 0x7F08, A, "started"),
        (CLIENT_ALIVE, 0x7F0A, J, "client_alive"),
        (AUDIO_ON, 0x7F0B, J, "audio_on"),
        (LOCK, 0x7F0C, J, "lock"),
        (LAYOUT_REPORT, 0x7F10, A, "layout_report"),
        (CAPTURE_STATE, 0x7F11, A, "capture_state"),
        (AUDIO_STATE, 0x7F12, A, "audio_state"),
        (INPUT_DESKTOP, 0x7F13, A, "input_desktop"),
        (LOCK_RESULT, 0x7F14, A, "lock_result"),
    ];
    for (constant, number, dir, name) in rows {
        assert_eq!(constant, number, "{name}");
        let row = table(dir).iter().find(|t| t.id == constant);
        assert_eq!(row.map(|t| t.name), Some(name));
    }
    for dir in [J, A] {
        for row in table(dir) {
            let local = rows.iter().any(|r| r.0 == row.id && r.2 == dir);
            // A client type the local channel carries is the registry's, with its constant there.
            let client =
                crate::registry::type_info(row.id).is_some_and(|t| t.channel == row.channel);
            assert!(local != client, "{} has no constant, or two", row.name);
        }
    }
    assert_eq!(PROTOCOL_VERSION, 1);
    assert_eq!(crate::PROTOCOL_VERSION, 2);
    // No two types share a name: across the registry and both tables, a name has one number.
    let client = crate::registry::TYPES.iter().map(|t| (t.name, t.id));
    let local = table(J).iter().chain(table(A)).map(|t| (t.name, t.id));
    let mut numbers = std::collections::BTreeMap::new();
    for (name, id) in client.chain(local) {
        assert_eq!(*numbers.entry(name).or_insert(id), id, "{name}");
    }
}
