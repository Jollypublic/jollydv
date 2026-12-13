//! Control-socket messages between jdvd and the `jdv` CLI. Each message is
//! one CBOR map, checked against the strict profile ([`crate::cbor::validate`]) before it is read.
//! The maps are closed: jdvd and the CLI ship together, so an unknown key, a missing key or a wrong
//! type is refused. Framing on the socket is jdvd's.
//!
//! Requests: `{"op": "status"}`, `{"op": "session_list"}`, `{"op": "session_close", "id": tstr}`,
//! `{"op": "unlock", "name": tstr}` (1 to 256 bytes; a jdvd from before it existed answers `error`).
//! Responses: `{"op": "status", "version": tstr, "uptime_s": uint, "sessions": uint}`, which may also hold
//! `"cert_sha256": tstr`, the serving certificate's SHA-256 as 64 lowercase hexadecimal digits (a jdvd from
//! before it existed sends none),
//! `{"op": "session_list", "sessions": [{"id": tstr, "user": tstr, "kind": tstr, "attached": bool}]}`
//! (at most 256 rows, the profile's limit), `{"op": "session_close"}`, `{"op": "unlock"}` and
//! `{"op": "error", "message": tstr}`.

use crate::cbor::{self, CborError};
use ciborium_ll::{Decoder, Header};

/// The longest name `unlock` carries, in bytes.
pub const MAX_ACCOUNT_NAME_BYTES: usize = 256;
// The old name, kept for its users.
pub use self::MAX_ACCOUNT_NAME_BYTES as MAX_NAME;

/// Why a control-socket message was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CtlError {
    /// The bytes break the strict CBOR profile.
    Profile(CborError),
    /// Valid CBOR, but not one of the messages above.
    Shape,
}

/// A request from the CLI to jdvd.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Request {
    Status,
    SessionList,
    SessionClose {
        id: String,
    },
    /// Clear the sign-in failure budget of `name`, 1 to 256 bytes.
    Unlock {
        name: String,
    },
}

/// One row of a session list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionInfo {
    pub id: String,
    pub user: String,
    /// `virtual` for a virtual session.
    pub kind: String,
    /// Whether a connection is attached.
    pub attached: bool,
}

/// A response from jdvd to the CLI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Response {
    Status {
        version: String,
        uptime_s: u64,
        sessions: u64,
        /// The serving certificate's SHA-256, 64 lowercase hexadecimal digits; `None` from a jdvd that
        /// doesn't send it.
        cert_sha256: Option<String>,
    },
    Sessions(Vec<SessionInfo>),
    Closed,
    Unlocked,
    Error {
        message: String,
    },
}

/// One decoded CBOR item, shared with [`crate::local`]'s bodies.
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
fn read(b: &[u8], pos: &mut usize) -> Result<V, CtlError> {
    let mut d = Decoder::from(b.get(*pos..).ok_or(CtlError::Shape)?);
    let h = d.pull().map_err(|_| CtlError::Shape)?;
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
            let end = pos.checked_add(n).ok_or(CtlError::Shape)?;
            let s = b.get(*pos..end).ok_or(CtlError::Shape)?;
            *pos = end;
            V::T(String::from_utf8(s.to_vec()).map_err(|_| CtlError::Shape)?)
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
        _ => return Err(CtlError::Shape),
    })
}

/// A decoded map whose keys are taken one by one; [`Fields::done`] refuses any left over.
pub(crate) struct Fields(Vec<(String, V)>);

/// Take `key` from a [`Fields`] as the given [`V`] variant, or return [`CtlError::Shape`].
macro_rules! field {
    ($f:expr, $key:literal, $variant:ident) => {
        match $f.take($key)? {
            V::$variant(x) => x,
            _ => return Err(CtlError::Shape),
        }
    };
}
pub(crate) use field;

impl Fields {
    pub(crate) fn parse(b: &[u8]) -> Result<Self, CtlError> {
        cbor::validate(b).map_err(CtlError::Profile)?;
        Self::of(read(b, &mut 0)?)
    }
    pub(crate) fn of(v: V) -> Result<Self, CtlError> {
        match v {
            V::M(m) => Ok(Fields(m)),
            _ => Err(CtlError::Shape),
        }
    }
    pub(crate) fn take(&mut self, key: &str) -> Result<V, CtlError> {
        self.take_opt(key).ok_or(CtlError::Shape)
    }
    /// `key`'s value, when the map holds the key.
    pub(crate) fn take_opt(&mut self, key: &str) -> Option<V> {
        let i = self.0.iter().position(|(k, _)| k == key)?;
        Some(self.0.swap_remove(i).1)
    }
    pub(crate) fn done<T>(self, value: T) -> Result<T, CtlError> {
        self.0.is_empty().then_some(value).ok_or(CtlError::Shape)
    }
}

pub(crate) fn encode(entries: Vec<(&str, V)>) -> Vec<u8> {
    let mut out = Vec::new();
    let m = entries.into_iter().map(|(k, v)| (k.to_owned(), v));
    write(&V::M(m.collect()), &mut out);
    out
}

impl Request {
    pub fn encode(&self) -> Vec<u8> {
        encode(match self {
            Request::Status => vec![("op", t("status"))],
            Request::SessionList => vec![("op", t("session_list"))],
            Request::SessionClose { id } => vec![("op", t("session_close")), ("id", t(id))],
            Request::Unlock { name } => vec![("op", t("unlock")), ("name", t(name))],
        })
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, CtlError> {
        let mut f = Fields::parse(bytes)?;
        let r = match field!(f, "op", T).as_str() {
            "status" => Request::Status,
            "session_list" => Request::SessionList,
            "session_close" => Request::SessionClose {
                id: field!(f, "id", T),
            },
            "unlock" => match field!(f, "name", T) {
                name if (1..=MAX_ACCOUNT_NAME_BYTES).contains(&name.len()) => {
                    Request::Unlock { name }
                }
                _ => return Err(CtlError::Shape),
            },
            _ => return Err(CtlError::Shape),
        };
        f.done(r)
    }
}

/// Whether `s` is a SHA-256 as the status answer carries it: exactly 64 lowercase hexadecimal digits.
fn is_sha256(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

impl Response {
    pub fn encode(&self) -> Vec<u8> {
        encode(match self {
            Response::Status {
                version,
                uptime_s,
                sessions,
                cert_sha256,
            } => {
                let mut entries = vec![
                    ("op", t("status")),
                    ("version", t(version)),
                    ("uptime_s", V::U(*uptime_s)),
                    ("sessions", V::U(*sessions)),
                ];
                entries.extend(cert_sha256.iter().map(|c| ("cert_sha256", t(c))));
                entries
            }
            Response::Sessions(rows) => {
                let rows = rows.iter().map(|s| {
                    V::M(vec![
                        ("id".into(), t(&s.id)),
                        ("user".into(), t(&s.user)),
                        ("kind".into(), t(&s.kind)),
                        ("attached".into(), V::B(s.attached)),
                    ])
                });
                let rows = V::A(rows.collect());
                vec![("op", t("session_list")), ("sessions", rows)]
            }
            Response::Closed => vec![("op", t("session_close"))],
            Response::Unlocked => vec![("op", t("unlock"))],
            Response::Error { message } => vec![("op", t("error")), ("message", t(message))],
        })
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, CtlError> {
        let mut f = Fields::parse(bytes)?;
        let r = match field!(f, "op", T).as_str() {
            "status" => Response::Status {
                version: field!(f, "version", T),
                uptime_s: field!(f, "uptime_s", U),
                sessions: field!(f, "sessions", U),
                cert_sha256: match f.take_opt("cert_sha256") {
                    None => None,
                    Some(V::T(c)) if is_sha256(&c) => Some(c),
                    Some(_) => return Err(CtlError::Shape),
                },
            },
            "session_list" => {
                let rows = field!(f, "sessions", A).into_iter().map(|row| {
                    let mut s = Fields::of(row)?;
                    let info = SessionInfo {
                        id: field!(s, "id", T),
                        user: field!(s, "user", T),
                        kind: field!(s, "kind", T),
                        attached: field!(s, "attached", B),
                    };
                    s.done(info)
                });
                Response::Sessions(rows.collect::<Result<_, _>>()?)
            }
            "session_close" => Response::Closed,
            "unlock" => Response::Unlocked,
            "error" => Response::Error {
                message: field!(f, "message", T),
            },
            _ => return Err(CtlError::Shape),
        };
        f.done(r)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn hex(s: &str) -> Vec<u8> {
        s.split_whitespace()
            .map(|b| u8::from_str_radix(b, 16).unwrap())
            .collect()
    }

    fn alice() -> SessionInfo {
        SessionInfo {
            id: "s1".into(),
            user: "alice".into(),
            kind: "virtual".into(),
            attached: true,
        }
    }

    /// Golden vectors for status, session_list and session_close (id "s1").
    const REQUESTS: [&str; 3] = [
        "a1 62 6f 70 66 73 74 61 74 75 73",
        "a1 62 6f 70 6c 73 65 73 73 69 6f 6e 5f 6c 69 73 74",
        "a2 62 6f 70 6d 73 65 73 73 69 6f 6e 5f 63 6c 6f 73 65 62 69 64 62 73 31",
    ];

    /// Golden vectors for status ("0.1.0", 90000 s, 300 sessions: 1-, 2- and 4-byte uint heads),
    /// session_list with [`alice`], session_close and error ("no such session").
    const RESPONSES: [&str; 4] = [
        "a4 62 6f 70 66 73 74 61 74 75 73 67 76 65 72 73 69 6f 6e 65 30 2e 31 2e 30 \
         68 75 70 74 69 6d 65 5f 73 1a 00 01 5f 90 68 73 65 73 73 69 6f 6e 73 19 01 2c",
        "a2 62 6f 70 6c 73 65 73 73 69 6f 6e 5f 6c 69 73 74 68 73 65 73 73 69 6f 6e 73 \
         81 a4 62 69 64 62 73 31 64 75 73 65 72 65 61 6c 69 63 65 64 6b 69 6e 64 \
         67 76 69 72 74 75 61 6c 68 61 74 74 61 63 68 65 64 f5",
        "a1 62 6f 70 6d 73 65 73 73 69 6f 6e 5f 63 6c 6f 73 65",
        "a2 62 6f 70 65 65 72 72 6f 72 67 6d 65 73 73 61 67 65 6f \
         6e 6f 20 73 75 63 68 20 73 65 73 73 69 6f 6e",
    ];

    #[test]
    fn vectors() {
        let close = Request::SessionClose { id: "s1".into() };
        let requests = [Request::Status, Request::SessionList, close];
        for (req, v) in requests.into_iter().zip(REQUESTS) {
            assert_eq!(req.encode(), hex(v), "{req:?}");
            assert_eq!(Request::decode(&hex(v)), Ok(req));
        }
        let status = Response::Status {
            version: "0.1.0".into(),
            uptime_s: 90000,
            sessions: 300,
            cert_sha256: None,
        };
        let list = Response::Sessions(vec![alice()]);
        let error = Response::Error {
            message: "no such session".into(),
        };
        let responses = [status, list, Response::Closed, error];
        for (resp, v) in responses.into_iter().zip(RESPONSES) {
            assert_eq!(resp.encode(), hex(v), "{resp:?}");
            assert_eq!(Response::decode(&hex(v)), Ok(resp));
        }
    }

    #[test]
    fn round_trips() {
        let idle = SessionInfo {
            id: "é".repeat(40),
            attached: false,
            ..alice()
        };
        let status = Response::Status {
            version: String::new(),
            uptime_s: u64::MAX,
            sessions: 300,
            cert_sha256: None,
        };
        let (empty, two) = (vec![], vec![alice(), idle]);
        let digits = "fedcba9876543210".repeat(4);
        let with = status_with(Some(&digits));
        for resp in [
            Response::Sessions(empty),
            Response::Sessions(two),
            status,
            with,
        ] {
            assert_eq!(Response::decode(&resp.encode()), Ok(resp));
        }
    }

    fn status_with(cert_sha256: Option<&str>) -> Response {
        Response::Status {
            version: "0.1.0".into(),
            uptime_s: 90000,
            sessions: 300,
            cert_sha256: cert_sha256.map(str::to_owned),
        }
    }

    /// A status with the fingerprint is the older map with one more entry, `cert_sha256`, last; without it the
    /// encoding is the older one, which still decodes.
    #[test]
    fn status_carries_the_fingerprint_when_there_is_one() {
        let digits = "0123456789abcdef".repeat(4);
        let with = status_with(Some(&digits));
        let mut want = hex(RESPONSES[0]);
        want[0] = 0xa5;
        want.extend(hex("6b 63 65 72 74 5f 73 68 61 32 35 36 78 40"));
        want.extend(digits.bytes());
        assert_eq!(with.encode(), want);
        assert_eq!(Response::decode(&want), Ok(with));
        let without = status_with(None);
        assert_eq!(without.encode(), hex(RESPONSES[0]));
        assert_eq!(Response::decode(&hex(RESPONSES[0])), Ok(without));
    }

    /// The fingerprint is a text of exactly 64 lowercase hexadecimal digits, or the message is refused.
    #[test]
    fn a_fingerprint_of_another_shape_is_refused() {
        let good = "0123456789abcdef".repeat(4);
        let upper = good.replacen('a', "A", 1);
        let other = good.replacen('0', "g", 1);
        for bad in [&good[1..], &format!("{good}0"), &upper, &other, ""] {
            let sent = status_with(Some(bad)).encode();
            assert_eq!(Response::decode(&sent), Err(CtlError::Shape), "{bad:?}");
        }
        // Not a text: an integer in its place.
        let mut sent = hex(RESPONSES[0]);
        sent[0] = 0xa5;
        sent.extend(hex("6b 63 65 72 74 5f 73 68 61 32 35 36 01"));
        assert_eq!(Response::decode(&sent), Err(CtlError::Shape));
    }

    #[test]
    fn refuses_bad_shapes() {
        let req = |s| Request::decode(&hex(s)).err();
        let resp = |b: &[u8]| Response::decode(b).err();
        let shape = Some(CtlError::Shape);
        // Not a map; unknown op; missing op; op not text; extra key; missing id; id not text;
        // a non-text key.
        assert_eq!(req("01"), shape);
        assert_eq!(req("a1 62 6f 70 61 78"), shape);
        assert_eq!(req("a0"), shape);
        assert_eq!(req("a1 62 6f 70 01"), shape);
        assert_eq!(req("a2 62 6f 70 66 73 74 61 74 75 73 61 78 01"), shape);
        let no_id = "a1 62 6f 70 6d 73 65 73 73 69 6f 6e 5f 63 6c 6f 73 65";
        assert_eq!(req(no_id), shape);
        let id_int = "a2 62 6f 70 6d 73 65 73 73 69 6f 6e 5f 63 6c 6f 73 65 62 69 64 01";
        assert_eq!(req(id_int), shape);
        assert_eq!(req("a2 62 6f 70 66 73 74 61 74 75 73 01 01"), shape);
        // A request is not a response: status lacks its fields, session_list its rows.
        assert_eq!(resp(&Request::Status.encode()), shape);
        assert_eq!(resp(&Request::SessionList.encode()), shape);
        // A row with attached as an integer, and a row with an extra key.
        let mut row = Response::Sessions(vec![alice()]).encode();
        let n = row.len();
        row[n - 1] = 0x01;
        assert_eq!(resp(&row), shape);
        row[n - 1] = 0xf5;
        let a4 = row.iter().position(|b| *b == 0xa4).unwrap();
        row[a4] = 0xa5;
        row.extend(hex("61 78 01"));
        assert_eq!(resp(&row), shape);
    }

    /// `unlock` with a name of 1 to 256 bytes, and its answer.
    #[test]
    fn unlock_round_trips_and_its_name_is_1_to_256_bytes() {
        let alice = Request::Unlock {
            name: "alice".into(),
        };
        let sent = hex("a2 62 6f 70 66 75 6e 6c 6f 63 6b 64 6e 61 6d 65 65 61 6c 69 63 65");
        assert_eq!(alice.encode(), sent);
        assert_eq!(Request::decode(&sent), Ok(alice));
        let done = hex("a1 62 6f 70 66 75 6e 6c 6f 63 6b");
        assert_eq!(Response::Unlocked.encode(), done);
        assert_eq!(Response::decode(&done), Ok(Response::Unlocked));
        let unlock = |name: String| Request::Unlock { name };
        for name in ["a".to_owned(), "x".repeat(256), "é".repeat(128)] {
            let req = unlock(name);
            assert_eq!(Request::decode(&req.encode()), Ok(req));
        }
        for name in [String::new(), "x".repeat(257), "é".repeat(128) + "a"] {
            let sent = unlock(name).encode();
            assert_eq!(Request::decode(&sent), Err(CtlError::Shape));
        }
        // No name; a name that isn't text; an extra key, in the request and in the answer.
        let req = |s| Request::decode(&hex(s)).err();
        let shape = Some(CtlError::Shape);
        assert_eq!(req("a1 62 6f 70 66 75 6e 6c 6f 63 6b"), shape);
        assert_eq!(
            req("a2 62 6f 70 66 75 6e 6c 6f 63 6b 64 6e 61 6d 65 01"),
            shape
        );
        let extra = "a3 62 6f 70 66 75 6e 6c 6f 63 6b 64 6e 61 6d 65 61 61 61 78 01";
        assert_eq!(req(extra), shape);
        let extra = hex("a2 62 6f 70 66 75 6e 6c 6f 63 6b 61 78 01");
        assert_eq!(Response::decode(&extra), Err(CtlError::Shape));
    }

    #[test]
    fn refuses_profile_errors() {
        for (v, e) in [
            ("bf 62 6f 70 66 73 74 61 74 75 73 ff", CborError::Indefinite),
            ("a2 62 6f 70 61 78 62 6f 70 61 78", CborError::DuplicateKey),
            ("a1 62 6f 70 66 73 74 61 74 75 73 00", CborError::Trailing),
        ] {
            assert_eq!(Request::decode(&hex(v)), Err(CtlError::Profile(e)));
            assert_eq!(Response::decode(&hex(v)), Err(CtlError::Profile(e)));
        }
    }

    proptest! {
        #[test]
        fn arbitrary_bytes_never_panic(b in proptest::collection::vec(any::<u8>(), 0..512)) {
            let _ = Request::decode(&b);
            let _ = Response::decode(&b);
        }
    }
}
