use super::*;
use crate::control::DecodeError;
use ciborium::Value;
use proptest::prelude::*;

fn retry_of(b: &[u8]) -> Option<u64> {
    let Value::Map(m) = ciborium::from_reader::<Value, _>(b).unwrap() else {
        panic!("not a map")
    };
    m.into_iter()
        .find(|(k, _)| k.as_text() == Some("retry_after_s"))
        .map(|(_, v)| u64::try_from(v.as_integer().unwrap()).unwrap())
}

#[test]
fn quota_cancel_matches_vector() {
    let p = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/vectors/control_file_cancel_quota.cbor"
    );
    let bytes = std::fs::read(p).unwrap();
    assert_eq!(bytes, quota_cancel(3, 754));
    let c = FileCancel::decode(&bytes).unwrap();
    assert_eq!((c.id, c.reason.as_str()), (3, QUOTA));
    assert_eq!(retry_of(&c.encode()), None);
}

#[test]
fn quota_cancel_clamps_retry() {
    assert_eq!(retry_of(&quota_cancel(3, 0)), Some(1));
    assert_eq!(retry_of(&quota_cancel(3, 5000)), Some(3600));
    assert_eq!(retry_of(&quota_cancel(3, 754)), Some(754));
}

fn offer(size: u64) -> FileOffer {
    FileOffer {
        id: 2,
        name: "report.txt".into(),
        size,
    }
}

/// An over-cap offer must decode so jdvd can cancel it `too_large`.
#[test]
fn over_cap_offer_decodes() {
    let o = offer(MAX_FILE_BYTES + 1);
    assert_eq!(FileOffer::decode(&o.encode()), Ok(o));
}

fn map_with(f: impl Fn(&str, Value) -> Value) -> Vec<u8> {
    let v = Value::Map(vec![
        (Value::Text("id".into()), f("id", 2.into())),
        (Value::Text("name".into()), f("name", "report.txt".into())),
        (Value::Text("size".into()), f("size", 5.into())),
    ]);
    let mut out = Vec::new();
    ciborium::into_writer(&v, &mut out).unwrap();
    out
}

#[test]
fn vector_round_trips() {
    let p = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/vectors/control_file_offer.cbor"
    );
    let bytes = std::fs::read(p).unwrap();
    let got = FileOffer::decode(&bytes).unwrap();
    assert_eq!(got, offer(5));
    assert_eq!(got.encode(), bytes);
}

#[test]
fn unknown_key_is_ignored_and_dropped() {
    let mut m = match ciborium::from_reader(&offer(5).encode()[..]).unwrap() {
        Value::Map(m) => m,
        _ => unreachable!(),
    };
    m.push((Value::Text("future".into()), Value::Null));
    let mut b = Vec::new();
    ciborium::into_writer(&Value::Map(m), &mut b).unwrap();
    assert_eq!(FileOffer::decode(&b), Ok(offer(5)));
    assert_eq!(FileOffer::decode(&b).unwrap().encode(), offer(5).encode());
}

#[test]
fn wrong_types_fail() {
    let bad = [
        Value::Null,
        Value::Bool(true),
        Value::Integer((-1).into()),
        Value::Float(1.5),
        Value::Bytes(vec![1]),
        Value::Array(vec![]),
        Value::Map(vec![]),
    ];
    for key in ["id", "name", "size"] {
        for b in &bad {
            let bytes = map_with(|k, v| if k == key { b.clone() } else { v });
            assert_eq!(
                FileOffer::decode(&bytes),
                Err(DecodeError::Schema),
                "{key} {b:?}"
            );
        }
    }
    let text = map_with(|k, v| if k == "id" { "x".into() } else { v });
    assert_eq!(FileOffer::decode(&text), Err(DecodeError::Schema));
}

#[test]
fn name_length_is_checked() {
    let mut o = offer(5);
    o.name = String::new();
    assert_eq!(FileOffer::decode(&o.encode()), Err(DecodeError::Schema));
    o.name = "a".repeat(MAX_FILE_NAME_BYTES + 1);
    assert_eq!(FileOffer::decode(&o.encode()), Err(DecodeError::Schema));
    o.name = "a".repeat(MAX_FILE_NAME_BYTES);
    assert!(FileOffer::decode(&o.encode()).is_ok());
}

fn accept() -> FileAccept {
    FileAccept {
        id: 2,
        offset: Some(CHUNK as u64),
    }
}

fn accept_map(f: impl Fn(&str, Value) -> Value) -> Vec<u8> {
    let v = Value::Map(vec![
        (Value::Text("id".into()), f("id", 2.into())),
        (Value::Text("offset".into()), f("offset", 32768.into())),
    ]);
    let mut out = Vec::new();
    ciborium::into_writer(&v, &mut out).unwrap();
    out
}

#[test]
fn accept_vector_round_trips() {
    let p = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/vectors/control_file_accept.cbor"
    );
    let bytes = std::fs::read(p).unwrap();
    let got = FileAccept::decode(&bytes).unwrap();
    assert_eq!(got, accept());
    assert_eq!(got.encode(), bytes);
}

#[test]
fn accept_unknown_key_is_ignored() {
    let mut m = match ciborium::from_reader(&accept().encode()[..]).unwrap() {
        Value::Map(m) => m,
        _ => unreachable!(),
    };
    m.push((Value::Text("future".into()), Value::Null));
    let mut b = Vec::new();
    ciborium::into_writer(&Value::Map(m), &mut b).unwrap();
    assert_eq!(FileAccept::decode(&b), Ok(accept()));
}

#[test]
fn accept_wrong_types_fail_and_offset_is_optional() {
    let bad = [
        Value::Null,
        Value::Bool(true),
        Value::Integer((-1).into()),
        Value::Float(1.5),
        Value::Bytes(vec![1]),
        Value::Text("x".into()),
        Value::Array(vec![]),
        Value::Map(vec![]),
    ];
    for key in ["id", "offset"] {
        for b in &bad {
            let bytes = accept_map(|k, v| if k == key { b.clone() } else { v });
            assert_eq!(
                FileAccept::decode(&bytes),
                Err(DecodeError::Schema),
                "{key} {b:?}"
            );
        }
    }
    let bare = FileAccept {
        id: 2,
        offset: None,
    };
    assert_eq!(FileAccept::decode(&bare.encode()), Ok(bare));
}

fn chunk() -> FileChunk {
    FileChunk {
        id: 2,
        offset: 0,
        data: Bstr(b"hi".to_vec()),
    }
}

fn chunk_map(f: impl Fn(&str, Value) -> Value) -> Vec<u8> {
    let v = Value::Map(vec![
        (Value::Text("id".into()), f("id", 2.into())),
        (Value::Text("offset".into()), f("offset", 0.into())),
        (Value::Text("data".into()), f("data", Value::Bytes(vec![1]))),
    ]);
    let mut out = Vec::new();
    ciborium::into_writer(&v, &mut out).unwrap();
    out
}

#[test]
fn chunk_vector_round_trips() {
    let p = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/vectors/control_file_chunk.cbor"
    );
    let bytes = std::fs::read(p).unwrap();
    let got = FileChunk::decode(&bytes).unwrap();
    assert_eq!(got, chunk());
    assert_eq!(got.encode(), bytes);
}

#[test]
fn chunk_unknown_key_is_ignored() {
    let mut m = match ciborium::from_reader(&chunk().encode()[..]).unwrap() {
        Value::Map(m) => m,
        _ => unreachable!(),
    };
    m.push((Value::Text("future".into()), Value::Null));
    let mut b = Vec::new();
    ciborium::into_writer(&Value::Map(m), &mut b).unwrap();
    assert_eq!(FileChunk::decode(&b), Ok(chunk()));
}

#[test]
fn chunk_wrong_types_fail() {
    let bad = [
        Value::Null,
        Value::Bool(true),
        Value::Integer((-1).into()),
        Value::Float(1.5),
        Value::Text("x".into()),
        Value::Array(vec![1.into()]),
        Value::Map(vec![]),
    ];
    for key in ["id", "offset", "data"] {
        for b in &bad {
            let bytes = chunk_map(|k, v| if k == key { b.clone() } else { v });
            assert_eq!(
                FileChunk::decode(&bytes),
                Err(DecodeError::Schema),
                "{key} {b:?}"
            );
        }
    }
    let bytes = chunk_map(|k, v| if k == "id" { Value::Bytes(vec![1]) } else { v });
    assert_eq!(FileChunk::decode(&bytes), Err(DecodeError::Schema));
    let bytes = chunk_map(|k, v| {
        if k == "offset" {
            Value::Bytes(vec![1])
        } else {
            v
        }
    });
    assert_eq!(FileChunk::decode(&bytes), Err(DecodeError::Schema));
}

#[test]
fn chunk_data_is_bounded() {
    let mut c = chunk();
    c.data = Bstr(vec![7; CHUNK]);
    assert_eq!(FileChunk::decode(&c.encode()), Ok(c.clone()));
    c.data = Bstr(vec![7; CHUNK + 1]);
    assert_eq!(FileChunk::decode(&c.encode()), Err(DecodeError::Schema));
}

fn done() -> FileDone {
    FileDone {
        id: 2,
        sha256: Bstr(vec![7; 32]),
        name: Some("report.txt".into()),
    }
}

fn done_map(f: impl Fn(&str, Value) -> Value) -> Vec<u8> {
    let v = Value::Map(vec![
        (Value::Text("id".into()), f("id", 2.into())),
        (
            Value::Text("sha256".into()),
            f("sha256", Value::Bytes(vec![7; 32])),
        ),
        (Value::Text("name".into()), f("name", "report.txt".into())),
    ]);
    let mut out = Vec::new();
    ciborium::into_writer(&v, &mut out).unwrap();
    out
}

#[test]
fn done_vector_round_trips() {
    let p = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/vectors/control_file_done.cbor"
    );
    let bytes = std::fs::read(p).unwrap();
    let got = FileDone::decode(&bytes).unwrap();
    assert_eq!(got, done());
    assert_eq!(got.encode(), bytes);
}

#[test]
fn done_unknown_key_is_ignored() {
    let mut m = match ciborium::from_reader(&done().encode()[..]).unwrap() {
        Value::Map(m) => m,
        _ => unreachable!(),
    };
    m.push((Value::Text("future".into()), Value::Null));
    let mut b = Vec::new();
    ciborium::into_writer(&Value::Map(m), &mut b).unwrap();
    assert_eq!(FileDone::decode(&b), Ok(done()));
}

#[test]
fn done_wrong_types_fail() {
    let bad = [
        Value::Null,
        Value::Bool(true),
        Value::Integer((-1).into()),
        Value::Float(1.5),
        Value::Array(vec![1.into()]),
        Value::Map(vec![]),
    ];
    for key in ["id", "sha256", "name"] {
        for b in &bad {
            let bytes = done_map(|k, v| if k == key { b.clone() } else { v });
            assert_eq!(
                FileDone::decode(&bytes),
                Err(DecodeError::Schema),
                "{key} {b:?}"
            );
        }
    }
    for (key, b) in [
        ("id", Value::Text("x".into())),
        ("id", Value::Bytes(vec![1])),
        ("sha256", Value::Text("x".into())),
        ("name", Value::Bytes(vec![1])),
    ] {
        let bytes = done_map(|k, v| if k == key { b.clone() } else { v });
        assert_eq!(
            FileDone::decode(&bytes),
            Err(DecodeError::Schema),
            "{key} {b:?}"
        );
    }
}

#[test]
fn done_lengths_are_checked() {
    let mut d = done();
    for n in [31, 33] {
        d.sha256 = Bstr(vec![7; n]);
        assert_eq!(FileDone::decode(&d.encode()), Err(DecodeError::Schema));
    }
    d.sha256 = Bstr(vec![7; 32]);
    d.name = Some(String::new());
    assert_eq!(FileDone::decode(&d.encode()), Err(DecodeError::Schema));
    d.name = Some("a".repeat(MAX_FILE_NAME_BYTES + 1));
    assert_eq!(FileDone::decode(&d.encode()), Err(DecodeError::Schema));
    d.name = Some("a".repeat(MAX_FILE_NAME_BYTES));
    assert!(FileDone::decode(&d.encode()).is_ok());
    d.name = None;
    assert_eq!(FileDone::decode(&d.encode()), Ok(d.clone()));
}

#[test]
fn cancel_reason_length_is_checked() {
    let mut c = FileCancel {
        id: 2,
        reason: String::new(),
    };
    assert_eq!(FileCancel::decode(&c.encode()), Err(DecodeError::Schema));
    c.reason = "a".repeat(MAX_REASON + 1);
    assert_eq!(FileCancel::decode(&c.encode()), Err(DecodeError::Schema));
    c.reason = "a".repeat(MAX_REASON);
    assert_eq!(FileCancel::decode(&c.encode()), Ok(c));
}

proptest! {
    #[test]
    fn done_arbitrary_bytes_never_panic(b in proptest::collection::vec(any::<u8>(), 0..512)) {
        let _ = FileDone::decode(&b);
    }

    #[test]
    fn chunk_arbitrary_bytes_never_panic(b in proptest::collection::vec(any::<u8>(), 0..512)) {
        let _ = FileChunk::decode(&b);
    }

    #[test]
    fn arbitrary_bytes_never_panic(b in proptest::collection::vec(any::<u8>(), 0..512)) {
        let _ = FileOffer::decode(&b);
    }

    #[test]
    fn accept_arbitrary_bytes_never_panic(b in proptest::collection::vec(any::<u8>(), 0..512)) {
        let _ = FileAccept::decode(&b);
    }
}
