use super::*;
use crate::file::{FileAccept, FileCancel, FileChunk, FileDone, FileOffer};
use crate::media::Codec;
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use ciborium::Value;
use proptest::prelude::*;
use std::fmt::Debug;
use std::path::PathBuf;

fn path(name: &str, ext: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/vectors")
        .join(format!("control_{name}.{ext}"))
}

fn sidecar<T: Control>(v: &T) -> serde_json::Value {
    serde_json::json!({"cbor_b64": B64.encode(v.encode()), "value": serde_json::to_value(v).unwrap()})
}

fn auth_ok() -> AuthOk {
    AuthOk {
        user: "alice".into(),
        role: Role::Owner,
        expires_in_ms: 3_600_000,
    }
}

fn hello() -> Hello {
    Hello {
        protocol_version: 2,
        codecs: vec![Codec::H264, Codec::Vp9],
        max_resolution: [1920, 1080],
        transport: vec!["ws".into()],
        extensions: BTreeMap::from([("clipboard".to_string(), 1)]),
        audio: vec![],
    }
}

fn hello_audio() -> Hello {
    Hello {
        audio: vec![AudioCodec::Opus],
        ..hello()
    }
}

fn welcome_audio() -> Welcome {
    Welcome {
        audio: Some(AudioCodec::Opus),
        ..welcome()
    }
}

fn welcome() -> Welcome {
    let ext = ExtDecl {
        version: 1,
        channel: Some(16),
        types: Some([0x1000, 0x1001]),
        priority: Some(Priority::Bulk),
        max_body: Some(65536),
    };
    Welcome {
        protocol_version: 2,
        codecs: vec![Codec::Vp9],
        default_codec: Codec::Vp9,
        extensions: BTreeMap::from([("clipboard".to_string(), ext)]),
        audio: None,
        clipboard: None,
    }
}

#[test]
fn welcome_clipboard_switch() {
    for b in [true, false] {
        let w = Welcome {
            clipboard: Some(b),
            ..welcome()
        };
        assert_eq!(Welcome::decode(&w.encode()), Ok(w));
    }
    let old = std::fs::read(path("welcome", "cbor")).unwrap();
    assert_eq!(Welcome::decode(&old).unwrap().clipboard, None);
    assert_eq!(welcome().encode(), old);
    let w = Welcome {
        clipboard: Some(false),
        ..welcome()
    };
    for bad in [Value::Integer(1.into()), text("false")] {
        assert_eq!(
            Welcome::decode(&replaced(&w, "clipboard", bad)),
            Err(DecodeError::Schema)
        );
    }
}

/// Every byte of this vector is printable, so pre-commit's `end-of-file-fixer` takes the `.cbor`
/// for text and would append a newline; the id ends in one, so the file already does.
fn session_select() -> SessionSelect {
    SessionSelect {
        session_id: Some("s1\n".into()),
        role: Role::Owner,
        kind: Some(SessionKind::Console),
    }
}

fn error() -> ErrorMessage {
    ErrorMessage {
        code: ErrorCode::Forbidden,
        detail: Some("viewer\n".into()),
    }
}

fn bye() -> Bye {
    Bye {
        reason: "sign_out\n".into(),
    }
}

fn clock_sync() -> ClockSync {
    ClockSync {
        seq: 7,
        t1_us: 1_000_000,
        t2_us: Some(1_000_500),
        t3_us: Some(1_000_600),
    }
}

/// The media schemas as one table: `name: Type = vector value`. Each gets the fixture `name()`,
/// its vector in `write_media`, the round-trip, unknown-key and wrong-type checks, and a proptest.
macro_rules! media {
    ($($name:ident: $t:ty = $v:expr;)*) => {
        $(fn $name() -> $t { $v })*

        fn write_media(w: impl Fn(&str, Vec<u8>, serde_json::Value)) {
            $(w(stringify!($name), $name().encode(), sidecar(&$name()));)*
        }

        #[test]
        fn media_vectors_and_keys() {
            $(check(stringify!($name), &$name());
            unknown_key_ignored(&$name());
            wrong_types(&$name());)*
        }

        mod never_panic {
            use super::*;
            proptest! {
                $(#[test]
                fn $name(b in proptest::collection::vec(any::<u8>(), 0..512)) {
                    let _ = <$t>::decode(&b);
                })*
            }
        }
    };
}

// Each vector holds a byte under 0x20 (a small uint), so pre-commit takes the `.cbor` for binary.
media! {
    layout: Layout = Layout {
        session_id: "s1".into(), kind: SessionKind::Virtual, monitors: vec![monitor()],
    };
    resize: Resize = Resize { monitor_id: 1, w: 1280, h: 720 };
    stats: Stats = Stats {
        rtt_us: Some(900), offset_us: Some(-40), fps: Some(59.5), bitrate_bps: Some(4_000_000),
        codec: Some(Codec::H264), encode_us_p50: Some(2500), drops: Some(3),
        audio: None, audio_drops: None,
    };
    stats_audio: Stats = Stats {
        audio: Some(AudioStat::Shed), audio_drops: Some(7), ..stats()
    };
    cursor: Cursor = Cursor { w: 1, h: 1, hot_x: 0, hot_y: 0, rgba: Bstr(vec![255, 0, 0, 128]) };
    keyframe_request: KeyframeRequest = KeyframeRequest { monitor_id: 2 };
    tile_ack: TileAck = TileAck { tile_seq: 4, decoded_us: 1234 };
    clipboard_offer: ClipboardOffer = ClipboardOffer { id: 2, mime: vec!["text/plain".into()], size: 5 };
    clipboard_request: ClipboardRequest = ClipboardRequest { id: 2, mime: "text/plain".into() };
    clipboard_data: ClipboardData = ClipboardData { id: 2, offset: 0, last: true, data: Bstr(b"hi".to_vec()), paste: None };
    file_offer: FileOffer = FileOffer { id: 2, name: "report.txt".into(), size: 5 };
    file_accept: FileAccept = FileAccept { id: 2, offset: Some(32768) };
    file_chunk: FileChunk = FileChunk { id: 2, offset: 0, data: Bstr(b"hi".to_vec()) };
    file_done: FileDone = FileDone { id: 2, sha256: Bstr(vec![7; 32]), name: Some("report.txt".into()) };
    file_cancel: FileCancel = FileCancel { id: 2, reason: "cancelled".into() };
}

/// `layout`'s monitor, checked on its own as well.
fn monitor() -> LayoutMonitor {
    let (id, w, h, scale, x, y) = (0, 1920, 1080, 1.5, -1920, 0);
    let codec = Codec::Vp9;
    LayoutMonitor {
        id,
        w,
        h,
        scale,
        x,
        y,
        codec,
    }
}

impl Control for LayoutMonitor {}

/// Shared harness: the vector files decode to `v`, re-encode to the same bytes, match the sidecar.
fn check<T: Control + Debug + PartialEq>(name: &str, v: &T) {
    let bytes = std::fs::read(path(name, "cbor")).unwrap();
    let side: serde_json::Value =
        serde_json::from_slice(&std::fs::read(path(name, "json")).unwrap()).unwrap();
    assert_eq!(
        B64.decode(side["cbor_b64"].as_str().unwrap()).unwrap(),
        bytes
    );
    let got = T::decode(&bytes).unwrap();
    assert_eq!(&got, v);
    assert_eq!(serde_json::to_value(&got).unwrap(), side["value"]);
    assert_eq!(got.encode(), bytes);
}

#[test]
#[ignore = "writes the golden vectors; run with --ignored write_vectors"]
fn write_vectors() {
    let w = |name: &str, bytes: Vec<u8>, side: serde_json::Value| {
        std::fs::write(path(name, "cbor"), bytes).unwrap();
        std::fs::write(
            path(name, "json"),
            serde_json::to_string_pretty(&side).unwrap() + "\n",
        )
        .unwrap();
    };
    w("auth_ok", auth_ok().encode(), sidecar(&auth_ok()));
    w("hello", hello().encode(), sidecar(&hello()));
    w("welcome", welcome().encode(), sidecar(&welcome()));
    w(
        "hello_audio",
        hello_audio().encode(),
        sidecar(&hello_audio()),
    );
    w(
        "welcome_audio",
        welcome_audio().encode(),
        sidecar(&welcome_audio()),
    );
    let s = session_select();
    w("session_select", s.encode(), sidecar(&s));
    w("error", error().encode(), sidecar(&error()));
    w("bye", bye().encode(), sidecar(&bye()));
    w("clock_sync", clock_sync().encode(), sidecar(&clock_sync()));
    w(
        "clipboard_data_paste",
        clipboard_paste().encode(),
        sidecar(&clipboard_paste()),
    );
    write_media(w);
}

fn clipboard_paste() -> ClipboardData {
    ClipboardData {
        id: 1,
        offset: 0,
        last: true,
        data: Bstr(b"hi".to_vec()),
        paste: Some(true),
    }
}

#[test]
fn clipboard_data_paste_vector_round_trips() {
    check("clipboard_data_paste", &clipboard_paste());
}

#[test]
fn clipboard_data_paste_key() {
    let base = clipboard_data();
    assert_eq!(ClipboardData::decode(&base.encode()).unwrap().paste, None);
    let with = ClipboardData::decode(&clipboard_paste().encode()).unwrap();
    assert_eq!(with.paste, Some(true));
    for bad in [Value::Integer(1.into()), text("yes")] {
        let mut m = map_of(&base);
        m.push((text("paste"), bad));
        assert!(matches!(
            ClipboardData::decode(&bytes_of(m)),
            Err(DecodeError::Schema)
        ));
    }
}

#[test]
fn audio_vectors_round_trip_and_old_ones_have_none() {
    check("hello_audio", &hello_audio());
    check("welcome_audio", &welcome_audio());
    let old = std::fs::read(path("hello", "cbor")).unwrap();
    assert!(Hello::decode(&old).unwrap().audio.is_empty());
    let old = std::fs::read(path("welcome", "cbor")).unwrap();
    assert_eq!(Welcome::decode(&old).unwrap().audio, None);
}

#[test]
fn stats_audio_keys() {
    let old = Stats::decode(&std::fs::read(path("stats", "cbor")).unwrap()).unwrap();
    assert_eq!((old.audio, old.audio_drops), (None, None));
    for (t, s) in [
        ("off", AudioStat::Off),
        ("on", AudioStat::On),
        ("none", AudioStat::None),
        ("shed", AudioStat::Shed),
    ] {
        let mut m = map_of(&stats());
        m.push((text("audio"), text(t)));
        assert_eq!(Stats::decode(&bytes_of(m)).unwrap().audio, Some(s));
    }
    let uint = |n: u64| Value::Integer(n.into());
    let bad = [text("mute"), text("On"), Value::Null, uint(1)];
    rejects(&stats_audio(), "audio", bad.to_vec());
    let bad = [Value::Integer((-1).into()), Value::Float(1.0), text("7")];
    rejects(&stats_audio(), "audio_drops", bad.to_vec());
}

#[test]
fn audio_keys_are_cut() {
    let bad_hello = |v| Hello::decode(&replaced(&hello_audio(), "audio", v));
    let bad_welcome = |v| Welcome::decode(&replaced(&welcome_audio(), "audio", v));
    let list = |s: &str| Value::Array(vec![text(s)]);
    assert!(bad_hello(list("opus")).is_ok());
    assert!(bad_hello(Value::Array(vec![])).is_ok());
    for v in [text("opus"), Value::Null, Value::Map(vec![])] {
        assert!(matches!(bad_hello(v), Err(DecodeError::Schema)));
    }
    let two = Value::Array(vec![text("opus"), text("aac")]);
    assert_eq!(bad_hello(two).unwrap().audio, [AudioCodec::Opus]);
    assert!(bad_hello(list("aac")).unwrap().audio.is_empty());
    let mixed = Value::Array(vec![text("opus"), Value::Integer(1.into())]);
    assert!(matches!(bad_hello(mixed), Err(DecodeError::Schema)));
    for v in [
        text("flac"),
        Value::Null,
        list("opus"),
        Value::Integer(1.into()),
    ] {
        assert!(matches!(bad_welcome(v), Err(DecodeError::Schema)));
    }
}

#[test]
fn vectors_round_trip() {
    check("auth_ok", &auth_ok());
    check("hello", &hello());
    check("welcome", &welcome());
    check("session_select", &session_select());
    check("error", &error());
    check("bye", &bye());
    check("clock_sync", &clock_sync());
}

fn text(s: &str) -> Value {
    Value::Text(s.into())
}

fn hex(s: &str) -> Vec<u8> {
    s.split_whitespace()
        .map(|h| u8::from_str_radix(h, 16).unwrap())
        .collect()
}

fn cs_bytes(kv: &[(&str, &str)]) -> Vec<u8> {
    let m = kv.iter().map(|(k, v)| (text(k), text(v))).collect();
    let mut out = Vec::new();
    ciborium::into_writer(&Value::Map(m), &mut out).unwrap();
    out
}

#[test]
fn console_state_round_trips_the_four_vectors() {
    let vs = [
        (
            include_str!("../../tests/vectors/control_console_state_default.hex"),
            include_str!("../../tests/vectors/control_console_state_default.json"),
        ),
        (
            include_str!("../../tests/vectors/control_console_state_waiting.hex"),
            include_str!("../../tests/vectors/control_console_state_waiting.json"),
        ),
        (
            include_str!("../../tests/vectors/control_console_state_sas.hex"),
            include_str!("../../tests/vectors/control_console_state_sas.json"),
        ),
        (
            include_str!("../../tests/vectors/control_console_state_locked.hex"),
            include_str!("../../tests/vectors/control_console_state_locked.json"),
        ),
    ];
    for (h, j) in vs {
        let bytes = hex(h);
        let side: serde_json::Value = serde_json::from_str(j).unwrap();
        assert_eq!(
            B64.decode(side["cbor_b64"].as_str().unwrap()).unwrap(),
            bytes
        );
        let got = ConsoleState::decode(&bytes).unwrap();
        assert_eq!(serde_json::to_value(&got).unwrap(), side["value"]);
        assert_eq!(got.encode(), bytes);
    }
}

fn cs_with_locked(v: Value, with_sas: bool) -> Vec<u8> {
    let mut m = vec![
        (text("desktop"), text("default")),
        (text("capture"), text("ok")),
    ];
    if with_sas {
        m.push((text("sas"), text("sent")));
    }
    m.push((text("locked"), v));
    let mut out = Vec::new();
    ciborium::into_writer(&Value::Map(m), &mut out).unwrap();
    out
}

#[test]
fn locked_is_written_last_and_only_when_true() {
    let mut cs = ConsoleState {
        desktop: DesktopKind::Default,
        capture: ConsoleCapture::Ok,
        reason: None,
        sas: Some(SasOutcome::Sent),
        locked: true,
    };
    assert_eq!(cs.encode(), cs_with_locked(Value::Bool(true), true));
    cs.locked = false;
    assert_eq!(
        cs.encode(),
        cs_bytes(&[("desktop", "default"), ("capture", "ok"), ("sas", "sent")])
    );
}

#[test]
fn locked_false_decodes_as_not_locked() {
    let b = cs_with_locked(Value::Bool(false), false);
    let got = ConsoleState::decode(&b).unwrap();
    assert!(!got.locked);
    assert_eq!(
        got.encode(),
        cs_bytes(&[("desktop", "default"), ("capture", "ok")])
    );
}

#[test]
fn a_locked_that_is_not_a_bool_is_refused() {
    for v in [Value::Null, Value::Integer(1.into()), text("true")] {
        let b = cs_with_locked(v, false);
        assert_eq!(ConsoleState::decode(&b), Err(DecodeError::Schema));
    }
}

#[test]
fn the_three_earlier_vectors_are_not_locked() {
    for h in [
        include_str!("../../tests/vectors/control_console_state_default.hex"),
        include_str!("../../tests/vectors/control_console_state_waiting.hex"),
        include_str!("../../tests/vectors/control_console_state_sas.hex"),
    ] {
        assert!(!ConsoleState::decode(&hex(h)).unwrap().locked);
    }
}

#[test]
fn waiting_without_a_reason_is_refused() {
    let b = cs_bytes(&[("desktop", "other"), ("capture", "waiting")]);
    assert_eq!(ConsoleState::decode(&b), Err(DecodeError::Schema));
}

#[test]
fn ok_with_a_reason_is_refused() {
    let b = cs_bytes(&[
        ("desktop", "default"),
        ("capture", "ok"),
        ("reason", "limit"),
    ]);
    assert_eq!(ConsoleState::decode(&b), Err(DecodeError::Schema));
}

#[test]
fn an_unknown_desktop_value_is_refused() {
    let b = cs_bytes(&[("desktop", "winlogon"), ("capture", "ok")]);
    assert_eq!(ConsoleState::decode(&b), Err(DecodeError::Schema));
    let b = cs_bytes(&[("desktop", "default"), ("capture", "ok"), ("sas", "maybe")]);
    assert_eq!(ConsoleState::decode(&b), Err(DecodeError::Schema));
}

#[test]
fn an_unknown_key_is_ignored() {
    let b = cs_bytes(&[("desktop", "secure"), ("capture", "ok"), ("future", "x")]);
    let got = ConsoleState::decode(&b).unwrap();
    assert_eq!(
        got.encode(),
        cs_bytes(&[("desktop", "secure"), ("capture", "ok")])
    );
}

#[test]
fn sas_is_optional() {
    for s in ["confirmed", "sent", "no_effect", "unavailable", "policy"] {
        let b = cs_bytes(&[("desktop", "secure"), ("capture", "ok"), ("sas", s)]);
        let got = ConsoleState::decode(&b).unwrap();
        assert!(got.sas.is_some());
        assert_eq!(got.encode(), b);
    }
    let b = cs_bytes(&[("desktop", "secure"), ("capture", "ok")]);
    assert_eq!(ConsoleState::decode(&b).unwrap().sas, None);
}

#[test]
fn the_registry_has_0x000c_server_to_client() {
    let r = crate::registry::type_info(0x000C).unwrap();
    assert_eq!(r.name, "console_state");
    assert_eq!(r.channel, 0);
    assert_eq!(r.dir, crate::registry::TypeDir::ServerToClient);
    assert!(r.cbor);
}

fn map_of<T: Control>(v: &T) -> Vec<(Value, Value)> {
    match ciborium::from_reader(&v.encode()[..]).unwrap() {
        Value::Map(m) => m,
        _ => unreachable!(),
    }
}

fn bytes_of(m: Vec<(Value, Value)>) -> Vec<u8> {
    let mut out = Vec::new();
    ciborium::into_writer(&Value::Map(m), &mut out).unwrap();
    out
}

/// `v` with `key` replaced by `with`.
fn replaced<T: Control>(v: &T, key: &str, with: Value) -> Vec<u8> {
    let mut m = map_of(v);
    m.iter_mut().find(|(k, _)| *k == text(key)).unwrap().1 = with;
    bytes_of(m)
}

fn unknown_key_ignored<T: Control + Debug + PartialEq>(v: &T) {
    let mut m = map_of(v);
    m.push((
        text("future"),
        Value::Array(vec![Value::Null, Value::Integer(7.into())]),
    ));
    assert_eq!(&T::decode(&bytes_of(m)).unwrap(), v);
}

/// Every known key rejects each wrong type, `null` included.
fn wrong_types<T: Control>(v: &T) {
    let bad = [
        Value::Null,
        Value::Bool(true),
        Value::Integer((-1).into()),
        Value::Float(1.5),
        Value::Bytes(vec![1]),
        text("zz"),
        Value::Array(vec![]),
        Value::Map(vec![]),
    ];
    for (k, orig) in map_of(v) {
        let Value::Text(k) = k else { unreachable!() };
        for b in &bad {
            // Valid: any text `user`; an empty list or map where `[* x]` / `{* x}` allows it.
            // Also: `mime` as `clipboard-request`'s tstr or `clipboard-offer`'s list, an `int`, a `float`,
            // `last`'s bool, and `data`'s bstr (`rgba`'s single byte breaks `w*h*4`).
            let texty = ["user", "session_id", "detail", "reason", "name"].contains(&k.as_str())
                || (k == "mime" && orig.is_text());
            let listy = matches!(k.as_str(), "codecs" | "transport" | "monitors")
                || (k == "mime" && orig.is_array());
            let ok = (texty && matches!(b, Value::Text(_)))
                || (listy && *b == Value::Array(vec![]))
                || (k == "extensions" && *b == Value::Map(vec![]))
                || (matches!(k.as_str(), "offset_us" | "x" | "y") && b.is_integer())
                || (matches!(k.as_str(), "fps" | "scale") && b.is_float())
                || (k == "last" && b.is_bool())
                || (k == "data" && b.is_bytes());
            let r = T::decode(&replaced(v, &k, b.clone()));
            assert_eq!(r.is_ok(), ok, "key {k} with {b:?} (was {orig:?})");
        }
    }
}

#[test]
fn unknown_keys_are_ignored() {
    unknown_key_ignored(&auth_ok());
    unknown_key_ignored(&hello());
    unknown_key_ignored(&welcome());
    unknown_key_ignored(&session_select());
    unknown_key_ignored(&error());
    unknown_key_ignored(&bye());
    unknown_key_ignored(&clock_sync());
    unknown_key_ignored(&monitor());
    let e = vec![
        (text("version"), Value::Integer(1.into())),
        (text("zz"), Value::Null),
    ];
    let w = Welcome::decode(&with_ext(Value::Map(e))).unwrap();
    assert_eq!(w.extensions["e"].version, 1);
}

#[test]
fn known_keys_reject_wrong_types() {
    wrong_types(&auth_ok());
    wrong_types(&hello());
    wrong_types(&welcome());
    wrong_types(&session_select());
    wrong_types(&error());
    wrong_types(&bye());
    wrong_types(&clock_sync());
    wrong_types(&monitor());
}

#[test]
fn media_rules_are_exact() {
    let (uint, arr) = (|n: u64| Value::Integer(n.into()), Value::Array);
    let mut m = map_of(&monitor());
    m.push((Value::Bytes(b"id".to_vec()), uint(0)));
    let nested = [Value::Map(m), uint(1), arr(vec![])];
    rejects(&layout(), "monitors", nested.map(|v| arr(vec![v])).to_vec());
    let tagged = Value::Map(vec![(text("vp9"), Value::Null)]);
    rejects(&monitor(), "codec", vec![text("av1"), tagged]);
    rejects(&layout(), "kind", vec![text("Virtual")]);
    rejects(&stats(), "codec", vec![text("h265")]);
    rejects(&stats(), "fps", vec![uint(60)]);
    rejects(&cursor(), "w", vec![uint(0), uint(65)]);
    rejects(&cursor(), "rgba", vec![Value::Bytes(vec![0; 3])]);
    rejects(&cursor(), "rgba", vec![arr(vec![uint(0); 4])]);
    let big = |n: usize| replaced(&clipboard_data(), "data", Value::Bytes(vec![0; n]));
    assert!(ClipboardData::decode(&big(32768)).is_ok());
    assert_eq!(ClipboardData::decode(&big(32769)), Err(DecodeError::Schema));
    let full = Cursor {
        w: 64,
        h: 64,
        rgba: Bstr(vec![1; 16384]),
        ..cursor()
    };
    assert_eq!(Cursor::decode(&full.encode()).unwrap(), full);
    assert_eq!(Stats::decode(&[0xa0]).unwrap(), Stats::default());
}

#[test]
fn error_codes_and_optional_keys() {
    for c in [
        "auth_failed",
        "not_authenticated",
        "forbidden",
        "too_large",
        "bad_message",
        "unsupported",
        "internal",
    ] {
        let e = ErrorMessage::decode(&replaced(&error(), "code", text(c))).unwrap();
        assert_eq!(serde_json::to_value(e.code).unwrap(), c);
    }
    for c in ["Forbidden", "other", ""] {
        let b = replaced(&error(), "code", text(c));
        assert_eq!(ErrorMessage::decode(&b), Err(DecodeError::Schema));
    }
    let tagged = Value::Map(vec![(text("internal"), Value::Null)]);
    let b = replaced(&error(), "code", tagged);
    assert_eq!(ErrorMessage::decode(&b), Err(DecodeError::Schema));
    let only_code = bytes_of(vec![(text("code"), text("internal"))]);
    assert_eq!(ErrorMessage::decode(&only_code).unwrap().detail, None);
    let only_t1 = bytes_of(vec![
        (text("seq"), Value::Integer(1.into())),
        (text("t1_us"), Value::Integer(2.into())),
    ]);
    let c = ClockSync::decode(&only_t1).unwrap();
    assert_eq!((c.t2_us, c.t3_us), (None, None));
    assert_eq!(
        ClockSync::decode(&bytes_of(vec![(text("seq"), Value::Integer(1.into()))])),
        Err(DecodeError::Schema)
    );
    assert!(Bye::decode(&replaced(&bye(), "reason", text("anything"))).is_ok());
}

/// `welcome` whose only extension, `e`, is declared by `e`.
fn with_ext(e: Value) -> Vec<u8> {
    replaced(&welcome(), "extensions", Value::Map(vec![(text("e"), e)]))
}

#[test]
fn ext_decl_is_exact() {
    let uint = |n: u64| Value::Integer(n.into());
    // `{"version": 1}` with `k` set to `v`.
    let with = |k: &str, v: Value| {
        let mut m = vec![(text("version"), uint(1))];
        match k {
            "version" => m[0].1 = v,
            _ => m.push((text(k), v)),
        }
        with_ext(Value::Map(m))
    };
    let minimal = with_ext(Value::Map(vec![(text("version"), uint(1))]));
    assert!(
        Welcome::decode(&minimal).unwrap().extensions["e"]
            .channel
            .is_none()
    );
    let arr = Value::Array;
    let bad = [
        ("version", Value::Null),
        ("version", text("1")),
        ("version", Value::Integer((-1).into())),
        ("channel", Value::Null),
        ("channel", uint(15)),
        ("channel", uint(256)),
        ("channel", text("16")),
        ("types", Value::Null),
        ("types", arr(vec![uint(1)])),
        ("types", arr(vec![uint(1), uint(2), uint(3)])),
        ("types", arr(vec![uint(1), Value::Null])),
        ("priority", Value::Null),
        ("priority", text("low")),
        ("priority", text("High")),
        ("priority", Value::Map(vec![(text("high"), Value::Null)])),
        ("priority", uint(0)),
        ("max_body", Value::Null),
        ("max_body", Value::Integer((-1).into())),
        ("max_body", text("1")),
    ];
    for (k, v) in bad {
        let r = Welcome::decode(&with(k, v.clone()));
        assert_eq!(r, Err(DecodeError::Schema), "{k} {v:?}");
    }
    for (k, v) in [("channel", uint(16)), ("channel", uint(255))] {
        assert!(Welcome::decode(&with(k, v)).is_ok());
    }
    let high = Welcome::decode(&with("priority", text("high"))).unwrap();
    assert_eq!(high.extensions["e"].priority, Some(Priority::High));
    let missing = with_ext(Value::Map(vec![(text("channel"), uint(16))]));
    for b in [missing, with_ext(Value::Null), with_ext(uint(1))] {
        assert_eq!(Welcome::decode(&b), Err(DecodeError::Schema));
    }
}

#[test]
fn ext_decl_keys_must_be_text() {
    // Nested maps must not take a bstr key or a field index as a known field.
    let one = Value::Integer(1.into());
    let version = (text("version"), one.clone());
    let cases = [
        vec![(Value::Bytes(b"version".to_vec()), one.clone())],
        vec![(Value::Integer(0.into()), one.clone())],
        vec![version.clone(), (Value::Bytes(b"zz".to_vec()), Value::Null)],
        vec![version.clone(), (Value::Integer(7.into()), Value::Null)],
    ];
    for c in cases {
        let r = Welcome::decode(&with_ext(Value::Map(c)));
        assert_eq!(r, Err(DecodeError::Schema));
    }
    let outer = vec![(Value::Bytes(b"e".to_vec()), Value::Map(vec![version]))];
    let b = replaced(&welcome(), "extensions", Value::Map(outer));
    assert_eq!(Welcome::decode(&b), Err(DecodeError::Schema));
}

#[test]
fn session_select_optional_keys() {
    let m = vec![(text("role"), text("owner"))];
    let s = SessionSelect::decode(&bytes_of(m)).unwrap();
    assert_eq!((s.session_id, s.kind), (None, None));
    let no_role = vec![(text("kind"), text("virtual"))];
    assert_eq!(
        SessionSelect::decode(&bytes_of(no_role)),
        Err(DecodeError::Schema)
    );
}

/// `v` with `key` set to any of `bad` fails the schema.
fn rejects<T: Control + Debug + PartialEq>(v: &T, key: &str, bad: Vec<Value>) {
    for b in bad {
        assert_eq!(T::decode(&replaced(v, key, b)), Err(DecodeError::Schema));
    }
}

#[test]
fn enums_and_arrays_are_exact() {
    let (a, h) = (auth_ok(), hello());
    let roles = ["Owner", "OWNER", "root", "", "owner "];
    rejects(&a, "role", roles.map(text).to_vec());
    // serde's externally tagged enum forms must not decode as a text string would.
    let tagged = |k: &str| Value::Map(vec![(text(k), Value::Null)]);
    rejects(
        &a,
        "role",
        vec![tagged("owner"), tagged("viewer"), Value::Integer(0.into())],
    );
    let viewer = AuthOk::decode(&replaced(&a, "role", text("viewer"))).unwrap();
    assert_eq!(viewer.role, Role::Viewer);
    let (uint, arr) = (|n: u64| Value::Integer(n.into()), Value::Array);
    rejects(&h, "codecs", vec![arr(vec![Value::Null])]);
    // A name we don't know is skipped, not refused; another case is another name.
    for name in ["h265", "H264"] {
        let b = replaced(&h, "codecs", arr(vec![text(name)]));
        assert_eq!(Hello::decode(&b).unwrap().codecs, vec![]);
    }
    let skip = |names: &[&str]| {
        let list = names.iter().map(|n| text(n)).collect();
        Hello::decode(&replaced(&h, "codecs", arr(list)))
            .unwrap()
            .codecs
    };
    assert_eq!(skip(&["vp9", "av1"]), vec![Codec::Vp9]);
    assert_eq!(skip(&["av1"]), vec![]);
    assert_eq!(skip(&["h264", "x", "vp8"]), vec![Codec::H264, Codec::Vp8]);
    let mixed = arr(vec![text("vp9"), uint(1)]);
    rejects(&h, "codecs", vec![mixed, text("vp9")]);
    let tagged_codecs = [tagged("h264"), tagged("vp9"), Value::Integer(1.into())];
    rejects(&h, "codecs", tagged_codecs.map(|c| arr(vec![c])).to_vec());
    let vp8 = Hello::decode(&replaced(&h, "codecs", arr(vec![text("vp8")]))).unwrap();
    assert_eq!(vp8.codecs, vec![Codec::Vp8]);
    let max_resolution = [
        vec![],
        vec![uint(1)],
        vec![uint(1), uint(2), uint(3)],
        vec![uint(1), Value::Integer((-2).into())],
        vec![uint(1), Value::Null],
        vec![uint(1), Value::Float(2.0)],
    ];
    rejects(&h, "max_resolution", max_resolution.map(arr).to_vec());
    let ext = [
        vec![(text("a"), text("b"))],
        vec![(uint(1), uint(1))],
        vec![(Value::Bytes(b"a".to_vec()), uint(1))],
    ];
    rejects(&h, "extensions", ext.map(Value::Map).to_vec());
    rejects(&h, "transport", vec![arr(vec![text("ws"), Value::Null])]);
    let (w, s) = (welcome(), session_select());
    let codec_names = ["h265", "H264", "", "vp9 "];
    rejects(&w, "default_codec", codec_names.map(text).to_vec());
    rejects(&w, "default_codec", vec![tagged("vp9"), uint(1)]);
    rejects(
        &w,
        "codecs",
        vec![arr(vec![tagged("vp9")]), arr(vec![text("av1")])],
    );
    let kinds = ["Virtual", "x", "", "console "];
    rejects(&s, "kind", kinds.map(text).to_vec());
    rejects(
        &s,
        "kind",
        vec![tagged("virtual"), tagged("console"), uint(0)],
    );
    let virt = SessionSelect::decode(&replaced(&s, "kind", text("virtual"))).unwrap();
    assert_eq!(virt.kind, Some(SessionKind::Virtual));
    rejects(&s, "role", roles.map(text).to_vec());
    rejects(&s, "role", vec![tagged("owner"), uint(0)]);
}

#[test]
fn non_text_keys_fail() {
    // `user` keyed by bstr or by its serde field index, and non-text unknown keys.
    for k in [Value::Bytes(b"user".to_vec()), Value::Integer(0.into())] {
        let mut m = map_of(&auth_ok());
        m[0].0 = k;
        assert_eq!(AuthOk::decode(&bytes_of(m)), Err(DecodeError::Schema));
    }
    for k in [Value::Bytes(b"zz".to_vec()), Value::Integer(7.into())] {
        let mut m = map_of(&hello());
        m.push((k, text("y")));
        assert_eq!(Hello::decode(&bytes_of(m)), Err(DecodeError::Schema));
    }
}

#[test]
fn profile_errors_come_first() {
    let mut b = auth_ok().encode();
    b.push(0);
    assert_eq!(
        AuthOk::decode(&b),
        Err(DecodeError::Profile(CborError::Trailing))
    );
    let dup = [0xa2, 0x61, b'a', 0x01, 0x61, b'a', 0x02];
    assert_eq!(
        Hello::decode(&dup),
        Err(DecodeError::Profile(CborError::DuplicateKey))
    );
}

#[test]
fn gitattributes_marks_cbor_binary() {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(".gitattributes");
    let s = std::fs::read_to_string(p).unwrap();
    assert!(s.lines().any(|l| l.trim() == "*.cbor binary"));
}

/// Decodes `bytes` as `T`: no panic, and whatever decodes re-encodes to bytes that decode to
/// the same value (compared through `Debug`, since a mutated float may be NaN).
fn mutant_is_stable<T: Control + Debug>(bytes: &[u8]) {
    if let Ok(v) = T::decode(bytes) {
        let e = v.encode();
        let again = T::decode(&e).expect("re-encoded bytes must decode");
        assert_eq!(format!("{v:?}"), format!("{again:?}"));
    }
}

fn mutated_vector(name: &str, idx: usize, val: u8) {
    let mut b = std::fs::read(path(name, "cbor")).unwrap();
    let i = idx % b.len();
    b[i] = val;
    match name {
        "auth_ok" => mutant_is_stable::<AuthOk>(&b),
        "hello" => mutant_is_stable::<Hello>(&b),
        "welcome" => mutant_is_stable::<Welcome>(&b),
        "session_select" => mutant_is_stable::<SessionSelect>(&b),
        "error" => mutant_is_stable::<ErrorMessage>(&b),
        "bye" => mutant_is_stable::<Bye>(&b),
        "clock_sync" => mutant_is_stable::<ClockSync>(&b),
        "clipboard_data_paste" => mutant_is_stable::<ClipboardData>(&b),
        "layout" => mutant_is_stable::<Layout>(&b),
        "resize" => mutant_is_stable::<Resize>(&b),
        "stats" | "stats_audio" => mutant_is_stable::<Stats>(&b),
        "cursor" => mutant_is_stable::<Cursor>(&b),
        "keyframe_request" => mutant_is_stable::<KeyframeRequest>(&b),
        "tile_ack" => mutant_is_stable::<TileAck>(&b),
        "clipboard_offer" => mutant_is_stable::<ClipboardOffer>(&b),
        "clipboard_request" => mutant_is_stable::<ClipboardRequest>(&b),
        "clipboard_data" => mutant_is_stable::<ClipboardData>(&b),
        "file_offer" => mutant_is_stable::<FileOffer>(&b),
        "file_accept" => mutant_is_stable::<FileAccept>(&b),
        "file_chunk" => mutant_is_stable::<FileChunk>(&b),
        "file_done" => mutant_is_stable::<FileDone>(&b),
        "file_cancel" => mutant_is_stable::<FileCancel>(&b),
        _ => unreachable!("{name}"),
    }
}

const VECTORS: [&str; 23] = [
    "stats_audio",
    "auth_ok",
    "hello",
    "welcome",
    "session_select",
    "error",
    "bye",
    "clock_sync",
    "clipboard_data_paste",
    "layout",
    "resize",
    "stats",
    "cursor",
    "keyframe_request",
    "tile_ack",
    "clipboard_offer",
    "clipboard_request",
    "clipboard_data",
    "file_offer",
    "file_accept",
    "file_chunk",
    "file_done",
    "file_cancel",
];

proptest! {
    #[test]
    fn one_byte_mutants_are_stable(
        n in 0..VECTORS.len(), idx in any::<usize>(), val in any::<u8>(),
    ) {
        mutated_vector(VECTORS[n], idx, val);
    }

    #[test]
    fn arbitrary_bytes_never_panic(b in proptest::collection::vec(any::<u8>(), 0..512)) {
        let _ = AuthOk::decode(&b);
        let _ = Hello::decode(&b);
    }

    #[test]
    fn arbitrary_bytes_never_panic_welcome(b in proptest::collection::vec(any::<u8>(), 0..512)) {
        let _ = Welcome::decode(&b);
    }

    #[test]
    fn arbitrary_bytes_never_panic_session_select(b in proptest::collection::vec(any::<u8>(), 0..512)) {
        let _ = SessionSelect::decode(&b);
    }

    #[test]
    fn arbitrary_bytes_never_panic_error(b in proptest::collection::vec(any::<u8>(), 0..512)) {
        let _ = ErrorMessage::decode(&b);
    }

    #[test]
    fn arbitrary_bytes_never_panic_bye(b in proptest::collection::vec(any::<u8>(), 0..512)) {
        let _ = Bye::decode(&b);
    }

    #[test]
    fn arbitrary_bytes_never_panic_clock(b in proptest::collection::vec(any::<u8>(), 0..512)) {
        let _ = ClockSync::decode(&b);
    }
}
