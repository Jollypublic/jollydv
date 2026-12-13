//! Strict CBOR profile: a pre-decode walk over the raw bytes, run before serde
//! ever sees a control body. Definite lengths only, no tags, no duplicate map keys, depth <= 4,
//! <= 256 entries per array or map, text <= 4096 bytes, valid UTF-8, no trailing bytes.
//!
//! Duplicate keys are compared on a normalised form of the decoded key, not on its raw bytes, so
//! non-canonical encodings of the same key (`0x01` vs `0x18 0x01`, or a text key whose length
//! header is wider than needed) are still caught.

use ciborium_ll::{Decoder, Header};
use std::collections::HashSet;

/// Maximum container nesting.
pub const MAX_DEPTH: usize = 4;
/// Maximum entries in one array or map.
pub const MAX_ITEMS: usize = 256;
/// Maximum text string length in bytes.
pub const MAX_TEXT_BYTES: usize = 4096;
// The old name, kept for its users.
pub use self::MAX_TEXT_BYTES as MAX_TEXT;

/// Why a body was rejected by the profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CborError {
    /// Input ended early, or the header is malformed.
    Truncated,
    /// Bytes remain after the single top-level item.
    Trailing,
    /// Indefinite-length string, array or map, or a stray break.
    Indefinite,
    /// A tag (major type 6).
    Tag,
    /// Containers nested deeper than [`MAX_DEPTH`].
    TooDeep,
    /// More than [`MAX_ITEMS`] entries in an array or map.
    TooManyItems,
    /// Text longer than [`MAX_TEXT_BYTES`] bytes.
    TextTooLong,
    /// Text that is not valid UTF-8.
    BadUtf8,
    /// A map key that appears twice.
    DuplicateKey,
    /// A simple value other than the one-byte false, true, null and undefined (`f4`–`f7`).
    Simple,
}

/// Check `bytes` against the strict profile. Never panics.
pub fn validate(bytes: &[u8]) -> Result<(), CborError> {
    let mut pos = 0;
    let mut norm = Vec::new();
    item(bytes, &mut pos, 0, &mut norm)?;
    if pos != bytes.len() {
        return Err(CborError::Trailing);
    }
    Ok(())
}

fn pull(bytes: &[u8], pos: &mut usize) -> Result<Header, CborError> {
    let mut d = Decoder::from(&bytes[*pos..]);
    let h = d.pull().map_err(|_| CborError::Truncated)?;
    *pos += d.offset();
    Ok(h)
}

fn take<'a>(bytes: &'a [u8], pos: &mut usize, len: usize) -> Result<&'a [u8], CborError> {
    let end = pos.checked_add(len).ok_or(CborError::Truncated)?;
    let s = bytes.get(*pos..end).ok_or(CborError::Truncated)?;
    *pos = end;
    Ok(s)
}

/// Walk one item, appending its normalised form to `norm` (used for key comparison).
fn item(bytes: &[u8], pos: &mut usize, depth: usize, norm: &mut Vec<u8>) -> Result<(), CborError> {
    // Simple values are checked on the raw byte: the decoder reads `f8 14` as false, like `f4`.
    if let Some(&b) = bytes.get(*pos)
        && (0xe0..=0xf8).contains(&b)
        && !(0xf4..=0xf7).contains(&b)
    {
        return Err(CborError::Simple);
    }
    match pull(bytes, pos)? {
        Header::Positive(n) => {
            norm.push(0);
            norm.extend_from_slice(&n.to_be_bytes());
        }
        Header::Negative(n) => {
            norm.push(1);
            norm.extend_from_slice(&n.to_be_bytes());
        }
        Header::Float(f) => {
            norm.push(2);
            let bits = if f.is_nan() {
                f64::NAN.to_bits()
            } else {
                f.to_bits()
            };
            norm.extend_from_slice(&bits.to_be_bytes());
        }
        // Undefined (23) compares as null (22): ciborium and the browser both decode it as null.
        Header::Simple(s) => norm.extend_from_slice(&[3, if s == 23 { 22 } else { s }]),
        Header::Tag(_) => return Err(CborError::Tag),
        Header::Break | Header::Bytes(None) | Header::Text(None) => {
            return Err(CborError::Indefinite);
        }
        Header::Array(None) | Header::Map(None) => return Err(CborError::Indefinite),
        Header::Bytes(Some(len)) => {
            let b = take(bytes, pos, len)?;
            norm.push(4);
            norm.extend_from_slice(&(len as u64).to_be_bytes());
            norm.extend_from_slice(b);
        }
        Header::Text(Some(len)) => {
            if len > MAX_TEXT_BYTES {
                return Err(CborError::TextTooLong);
            }
            let b = take(bytes, pos, len)?;
            std::str::from_utf8(b).map_err(|_| CborError::BadUtf8)?;
            norm.push(5);
            norm.extend_from_slice(&(len as u64).to_be_bytes());
            norm.extend_from_slice(b);
        }
        Header::Array(Some(n)) => {
            container(bytes, pos, depth, n, 1, 6, norm)?;
        }
        Header::Map(Some(n)) => {
            container(bytes, pos, depth, n, 2, 7, norm)?;
        }
    }
    Ok(())
}

/// Walk `n` entries; `width` is 1 for an array, 2 for a map (key then value).
fn container(
    bytes: &[u8],
    pos: &mut usize,
    depth: usize,
    n: usize,
    width: usize,
    kind: u8,
    norm: &mut Vec<u8>,
) -> Result<(), CborError> {
    if depth + 1 > MAX_DEPTH {
        return Err(CborError::TooDeep);
    }
    if n > MAX_ITEMS {
        return Err(CborError::TooManyItems);
    }
    norm.push(kind);
    norm.extend_from_slice(&(n as u64).to_be_bytes());
    let mut keys = HashSet::new();
    for _ in 0..n {
        let mut k = Vec::new();
        item(bytes, pos, depth + 1, &mut k)?;
        if width == 2 {
            if !keys.insert(k.clone()) {
                return Err(CborError::DuplicateKey);
            }
            norm.extend_from_slice(&k);
            item(bytes, pos, depth + 1, norm)?;
        } else {
            norm.extend_from_slice(&k);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn err(b: &[u8]) -> CborError {
        validate(b).unwrap_err()
    }

    #[test]
    fn accepts_plain_map() {
        // {"a": 1, "b": [true, null]}
        assert_eq!(
            validate(&[0xa2, 0x61, b'a', 0x01, 0x61, b'b', 0x82, 0xf5, 0xf6]),
            Ok(())
        );
    }

    #[test]
    fn rejects_empty_and_truncated() {
        assert_eq!(err(&[]), CborError::Truncated);
        assert_eq!(err(&[0x82, 0x01]), CborError::Truncated);
        assert_eq!(err(&[0x65, b'a']), CborError::Truncated);
        assert_eq!(
            err(&[0x5b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]),
            CborError::Truncated
        );
    }

    #[test]
    fn rejects_trailing() {
        assert_eq!(err(&[0x01, 0x02]), CborError::Trailing);
    }

    #[test]
    fn rejects_indefinite() {
        assert_eq!(err(&[0x9f, 0xff]), CborError::Indefinite);
        assert_eq!(err(&[0xbf, 0xff]), CborError::Indefinite);
        assert_eq!(err(&[0x7f, 0xff]), CborError::Indefinite);
        assert_eq!(err(&[0x5f, 0xff]), CborError::Indefinite);
        assert_eq!(err(&[0xff]), CborError::Indefinite);
    }

    #[test]
    fn rejects_tag() {
        assert_eq!(err(&[0xc1, 0x01]), CborError::Tag);
    }

    #[test]
    fn depth_limit() {
        assert_eq!(validate(&[0x81, 0x81, 0x81, 0x81, 0x01]), Ok(()));
        assert_eq!(
            err(&[0x81, 0x81, 0x81, 0x81, 0x81, 0x01]),
            CborError::TooDeep
        );
    }

    #[test]
    fn item_limit() {
        let mut ok = vec![0x99, 0x01, 0x00];
        ok.extend(std::iter::repeat_n(0x00, 256));
        assert_eq!(validate(&ok), Ok(()));
        let mut bad = vec![0x99, 0x01, 0x01];
        bad.extend(std::iter::repeat_n(0x00, 257));
        assert_eq!(err(&bad), CborError::TooManyItems);
        assert_eq!(err(&[0xb9, 0x01, 0x01]), CborError::TooManyItems);
    }

    #[test]
    fn text_limit() {
        let mut ok = vec![0x79, 0x10, 0x00];
        ok.extend(std::iter::repeat_n(b'a', 4096));
        assert_eq!(validate(&ok), Ok(()));
        let mut bad = vec![0x79, 0x10, 0x01];
        bad.extend(std::iter::repeat_n(b'a', 4097));
        assert_eq!(err(&bad), CborError::TextTooLong);
    }

    #[test]
    fn rejects_bad_utf8() {
        assert_eq!(err(&[0x62, 0xc3, 0x28]), CborError::BadUtf8);
    }

    #[test]
    fn rejects_duplicate_keys() {
        assert_eq!(
            err(&[0xa2, 0x61, b'a', 0x01, 0x61, b'a', 0x02]),
            CborError::DuplicateKey
        );
        assert_eq!(
            err(&[0xa2, 0x01, 0x00, 0x01, 0x00]),
            CborError::DuplicateKey
        );
    }

    #[test]
    fn rejects_duplicate_keys_in_nested_map() {
        assert_eq!(
            err(&[0xa1, 0x01, 0xa2, 0x02, 0x00, 0x02, 0x00]),
            CborError::DuplicateKey
        );
    }

    #[test]
    fn rejects_duplicate_keys_with_non_canonical_encoding() {
        // 1 and 0x18 0x01; "a" and 0x78 0x01 'a'; same key with a 2-byte int header.
        assert_eq!(
            err(&[0xa2, 0x01, 0x00, 0x18, 0x01, 0x00]),
            CborError::DuplicateKey
        );
        assert_eq!(
            err(&[0xa2, 0x61, b'a', 0x00, 0x78, 0x01, b'a', 0x00]),
            CborError::DuplicateKey
        );
        assert_eq!(
            err(&[0xa2, 0x01, 0x00, 0x19, 0x00, 0x01, 0x00]),
            CborError::DuplicateKey
        );
    }

    #[test]
    fn simple_values() {
        // Only the one-byte false, true, null and undefined.
        for b in [&[0xf0][..], &[0xf8, 0x10], &[0xf8, 0x20], &[0xf8, 0x14]] {
            assert_eq!(err(b), CborError::Simple, "{b:02x?}");
        }
        for b in 0xf4..=0xf7 {
            assert_eq!(validate(&[b]), Ok(()), "{b:02x}");
        }
        // {null: 1, undefined: 2}: undefined counts as null.
        assert_eq!(
            err(&[0xa2, 0xf6, 0x01, 0xf7, 0x02]),
            CborError::DuplicateKey
        );
        // {0.0: 1, -0.0: 2}: floats compare by their bits.
        assert_eq!(
            validate(&[0xa2, 0xf9, 0x00, 0x00, 0x01, 0xf9, 0x80, 0x00, 0x02]),
            Ok(())
        );
    }

    proptest! {
        #[test]
        fn arbitrary_bytes_never_panic(b in proptest::collection::vec(any::<u8>(), 0..512)) {
            let _ = validate(&b);
        }
    }
}
