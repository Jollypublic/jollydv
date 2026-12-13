//! The closed-map CBOR codec that the control socket and the local channel share: a map whose keys are a fixed set,
//! read and written in one order, with any other key refused, and the error it gives.

use crate::cbor::{self, CborError};
use ciborium_ll::{Decoder, Header};

/// Why a closed map was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClosedMapError {
    /// The bytes break the strict CBOR profile.
    Profile(CborError),
    /// Valid CBOR, but not the map that was asked for: a key missing, unknown or of the wrong type.
    Shape,
}

/// One decoded CBOR item.
pub(crate) enum V {
    U(u64),
    /// A negative integer, `-1 - n`.
    N(u64),
    F(f64),
    T(String),
    B(bool),
    A(Vec<V>),
    M(Vec<(String, V)>),
    /// Bytes, null, other simple values, a map with a non-text key: no `field!` accepts it.
    Other,
}

pub(crate) fn t(s: &str) -> V {
    V::T(s.to_owned())
}

fn write(v: &V, out: &mut Vec<u8>) {
    match v {
        V::U(n) => head(out, 0, *n),
        V::N(n) => head(out, 1, *n),
        V::F(f) => out.extend(std::iter::once(0xfb).chain(f.to_be_bytes())),
        V::Other => out.push(0xf6),
        V::T(s) => {
            head(out, 3, s.len() as u64);
            out.extend_from_slice(s.as_bytes());
        }
        V::B(b) => out.push(if *b { 0xf5 } else { 0xf4 }),
        V::A(items) => {
            head(out, 4, items.len() as u64);
            items.iter().for_each(|i| write(i, out));
        }
        V::M(entries) => {
            head(out, 5, entries.len() as u64);
            for (k, v) in entries {
                write(&t(k), out);
                write(v, out);
            }
        }
    }
}

/// A shortest-form CBOR head.
fn head(out: &mut Vec<u8>, major: u8, n: u64) {
    let (info, len) = match n {
        0..=23 => (n as u8, 0),
        24..=0xff => (24, 1),
        0x100..=0xffff => (25, 2),
        0x1_0000..=0xffff_ffff => (26, 4),
        _ => (27, 8),
    };
    out.push(major << 5 | info);
    out.extend_from_slice(&n.to_be_bytes()[8 - len..]);
}

/// Read one item. Only called on bytes that passed the profile, so lengths are bounded.
fn read(b: &[u8], pos: &mut usize) -> Result<V, ClosedMapError> {
    let mut d = Decoder::from(b.get(*pos..).ok_or(ClosedMapError::Shape)?);
    let h = d.pull().map_err(|_| ClosedMapError::Shape)?;
    *pos += d.offset();
    Ok(match h {
        Header::Positive(n) => V::U(n),
        Header::Negative(n) => V::N(n),
        Header::Float(f) => V::F(f),
        Header::Simple(20) => V::B(false),
        Header::Simple(21) => V::B(true),
        Header::Simple(_) => V::Other,
        Header::Bytes(Some(n)) => {
            *pos = pos.saturating_add(n); // past the end, the next `get` refuses it
            V::Other
        }
        Header::Text(Some(n)) => {
            let end = pos.checked_add(n).ok_or(ClosedMapError::Shape)?;
            let s = b.get(*pos..end).ok_or(ClosedMapError::Shape)?;
            *pos = end;
            V::T(String::from_utf8(s.to_vec()).map_err(|_| ClosedMapError::Shape)?)
        }
        Header::Array(Some(n)) => V::A((0..n).map(|_| read(b, pos)).collect::<Result<_, _>>()?),
        Header::Map(Some(n)) => {
            let (mut m, mut text) = (Vec::new(), true);
            for _ in 0..n {
                match (read(b, pos)?, read(b, pos)?) {
                    (V::T(k), v) => m.push((k, v)),
                    _ => text = false,
                }
            }
            if text { V::M(m) } else { V::Other }
        }
        _ => return Err(ClosedMapError::Shape),
    })
}

/// A decoded map whose keys are taken one by one; [`Fields::done`] refuses any left over.
pub(crate) struct Fields(Vec<(String, V)>);

/// Take `key` from a [`Fields`] as the given [`V`] variant, or return [`ClosedMapError::Shape`].
macro_rules! field {
    ($f:expr, $key:literal, $variant:ident) => {
        match $f.take($key)? {
            $crate::closed_map::V::$variant(x) => x,
            _ => return Err($crate::closed_map::ClosedMapError::Shape),
        }
    };
}
pub(crate) use field;

impl Fields {
    pub(crate) fn parse(b: &[u8]) -> Result<Self, ClosedMapError> {
        cbor::validate(b).map_err(ClosedMapError::Profile)?;
        Self::of(read(b, &mut 0)?)
    }
    pub(crate) fn of(v: V) -> Result<Self, ClosedMapError> {
        match v {
            V::M(m) => Ok(Fields(m)),
            _ => Err(ClosedMapError::Shape),
        }
    }
    pub(crate) fn take(&mut self, key: &str) -> Result<V, ClosedMapError> {
        self.take_opt(key).ok_or(ClosedMapError::Shape)
    }
    /// `key`'s value, when the map holds the key.
    pub(crate) fn take_opt(&mut self, key: &str) -> Option<V> {
        let i = self.0.iter().position(|(k, _)| k == key)?;
        Some(self.0.swap_remove(i).1)
    }
    pub(crate) fn done<T>(self, value: T) -> Result<T, ClosedMapError> {
        self.0
            .is_empty()
            .then_some(value)
            .ok_or(ClosedMapError::Shape)
    }
}

pub(crate) fn encode(entries: Vec<(&str, V)>) -> Vec<u8> {
    let mut out = Vec::new();
    let m = entries.into_iter().map(|(k, v)| (k.to_owned(), v));
    write(&V::M(m.collect()), &mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cbor::CborError;

    /// A closed map of two keys, `name` (text) and `n` (an unsigned integer).
    fn decode(b: &[u8]) -> Result<(String, u64), ClosedMapError> {
        let mut f = Fields::parse(b)?;
        let name = field!(f, "name", T);
        let n = field!(f, "n", U);
        f.done((name, n))
    }

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    // {"name": "x", "n": 1}
    const GOOD: &str = "a2646e616d65617861 6e01";

    #[test]
    fn a_map_of_its_keys_reads_and_writes_in_one_order() {
        let good = hex(&GOOD.replace(' ', ""));
        assert_eq!(decode(&good), Ok(("x".into(), 1)));
        assert_eq!(encode(vec![("name", t("x")), ("n", V::U(1))]), good);
        // The keys in another order read the same.
        assert_eq!(decode(&hex("a2616e01646e616d656178")), Ok(("x".into(), 1)));
    }

    #[test]
    fn each_refusal_gives_its_error() {
        let shape = Err(ClosedMapError::Shape);
        // An unknown key: {"name": "x", "n": 1, "z": 0}.
        assert_eq!(decode(&hex("a3646e616d656178616e01617a00")), shape);
        // A duplicate key: {"name": "x", "name": "y", "n": 1}.
        let duplicate = Err(ClosedMapError::Profile(CborError::DuplicateKey));
        assert_eq!(
            decode(&hex("a3646e616d656178646e616d656179616e01")),
            duplicate
        );
        // A missing key: {"name": "x"}.
        assert_eq!(decode(&hex("a1646e616d656178")), shape);
        // A wrong type: {"name": 1, "n": 1}.
        assert_eq!(decode(&hex("a2646e616d6501616e01")), shape);
        // Trailing bytes: {"name": "x", "n": 1} then 0x00.
        let trailing = Err(ClosedMapError::Profile(CborError::Trailing));
        assert_eq!(decode(&hex("a2646e616d656178616e0100")), trailing);
        // Not a map: "x".
        assert_eq!(decode(&hex("6178")), shape);
        // A map with a key that isn't text: {1: 1}.
        assert_eq!(decode(&hex("a10101")), shape);
    }
}
