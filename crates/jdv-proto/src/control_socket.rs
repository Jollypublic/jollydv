//! Control-socket messages between jdvd and the `jdv` CLI. Each message is
//! one CBOR map, checked against the strict profile ([`crate::cbor::validate`]) before it is read.
//! The maps are closed: jdvd and the CLI ship together, so an unknown key, a missing key or a wrong
//! type is refused. Framing on the socket is jdvd's.
//!
//! Requests: `{"op": "status"}`, `{"op": "session_list"}`, `{"op": "session_close", "id": tstr}`,
//! `{"op": "sign_in_reset", "name": tstr}` (1 to 256 bytes; a jdvd from before it existed answers `error`).
//! Responses: `{"op": "status", "version": tstr, "uptime_s": uint, "sessions": uint}`, which may also hold
//! `"cert_sha256": tstr`, the serving certificate's SHA-256 as 64 lowercase hexadecimal digits (a jdvd from
//! before it existed sends none),
//! `{"op": "session_list", "sessions": [{"id": tstr, "user": tstr, "kind": tstr, "attached": bool}]}`
//! (at most 256 rows, the profile's limit), `{"op": "session_close"}`, `{"op": "sign_in_reset"}` and
//! `{"op": "error", "message": tstr}`.

use crate::closed_map::{Fields, V, encode, field, t};

/// The longest name `sign_in_reset` carries, in bytes.
pub const MAX_ACCOUNT_NAME_BYTES: usize = 256;

/// Why a control-socket message was refused: each message is a closed map, so the closed map's refusals.
pub use crate::closed_map::ClosedMapError as ControlSocketError;

/// A request from the CLI to jdvd.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Request {
    Status,
    SessionList,
    SessionClose {
        id: String,
    },
    /// Clear the sign-in failure budget of `name`, 1 to 256 bytes.
    SignInReset {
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
    SignInReset,
    Error {
        message: String,
    },
}

impl Request {
    pub fn encode(&self) -> Vec<u8> {
        encode(match self {
            Request::Status => vec![("op", t("status"))],
            Request::SessionList => vec![("op", t("session_list"))],
            Request::SessionClose { id } => vec![("op", t("session_close")), ("id", t(id))],
            Request::SignInReset { name } => vec![("op", t("sign_in_reset")), ("name", t(name))],
        })
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ControlSocketError> {
        let mut f = Fields::parse(bytes)?;
        let r = match field!(f, "op", T).as_str() {
            "status" => Request::Status,
            "session_list" => Request::SessionList,
            "session_close" => Request::SessionClose {
                id: field!(f, "id", T),
            },
            "sign_in_reset" => match field!(f, "name", T) {
                name if (1..=MAX_ACCOUNT_NAME_BYTES).contains(&name.len()) => {
                    Request::SignInReset { name }
                }
                _ => return Err(ControlSocketError::Shape),
            },
            _ => return Err(ControlSocketError::Shape),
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
            Response::SignInReset => vec![("op", t("sign_in_reset"))],
            Response::Error { message } => vec![("op", t("error")), ("message", t(message))],
        })
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ControlSocketError> {
        let mut f = Fields::parse(bytes)?;
        let r = match field!(f, "op", T).as_str() {
            "status" => Response::Status {
                version: field!(f, "version", T),
                uptime_s: field!(f, "uptime_s", U),
                sessions: field!(f, "sessions", U),
                cert_sha256: match f.take_opt("cert_sha256") {
                    None => None,
                    Some(V::T(c)) if is_sha256(&c) => Some(c),
                    Some(_) => return Err(ControlSocketError::Shape),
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
            "sign_in_reset" => Response::SignInReset,
            "error" => Response::Error {
                message: field!(f, "message", T),
            },
            _ => return Err(ControlSocketError::Shape),
        };
        f.done(r)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cbor::CborError;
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
            assert_eq!(
                Response::decode(&sent),
                Err(ControlSocketError::Shape),
                "{bad:?}"
            );
        }
        // Not a text: an integer in its place.
        let mut sent = hex(RESPONSES[0]);
        sent[0] = 0xa5;
        sent.extend(hex("6b 63 65 72 74 5f 73 68 61 32 35 36 01"));
        assert_eq!(Response::decode(&sent), Err(ControlSocketError::Shape));
    }

    #[test]
    fn refuses_bad_shapes() {
        let req = |s| Request::decode(&hex(s)).err();
        let resp = |b: &[u8]| Response::decode(b).err();
        let shape = Some(ControlSocketError::Shape);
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

    /// `sign_in_reset` with a name of 1 to 256 bytes, and its answer; the operation's old name is refused.
    #[test]
    fn sign_in_reset_round_trips_and_its_name_is_1_to_256_bytes() {
        let alice = Request::SignInReset {
            name: "alice".into(),
        };
        let sent = hex(
            "a2 62 6f 70 6d 73 69 67 6e 5f 69 6e 5f 72 65 73 65 74 64 6e 61 6d 65 65 61 6c 69 63 65",
        );
        assert_eq!(alice.encode(), sent);
        assert_eq!(Request::decode(&sent), Ok(alice));
        let done = hex("a1 62 6f 70 6d 73 69 67 6e 5f 69 6e 5f 72 65 73 65 74");
        assert_eq!(Response::SignInReset.encode(), done);
        assert_eq!(Response::decode(&done), Ok(Response::SignInReset));
        let reset = |name: String| Request::SignInReset { name };
        for name in ["a".to_owned(), "x".repeat(256), "é".repeat(128)] {
            let req = reset(name);
            assert_eq!(Request::decode(&req.encode()), Ok(req));
        }
        for name in [String::new(), "x".repeat(257), "é".repeat(128) + "a"] {
            let sent = reset(name).encode();
            assert_eq!(Request::decode(&sent), Err(ControlSocketError::Shape));
        }
        // No name; a name that isn't text; an extra key, in the request and in the answer.
        let req = |s| Request::decode(&hex(s)).err();
        let shape = Some(ControlSocketError::Shape);
        assert_eq!(
            req("a1 62 6f 70 6d 73 69 67 6e 5f 69 6e 5f 72 65 73 65 74"),
            shape
        );
        assert_eq!(
            req("a2 62 6f 70 6d 73 69 67 6e 5f 69 6e 5f 72 65 73 65 74 64 6e 61 6d 65 01"),
            shape
        );
        let extra =
            "a3 62 6f 70 6d 73 69 67 6e 5f 69 6e 5f 72 65 73 65 74 64 6e 61 6d 65 61 61 61 78 01";
        assert_eq!(req(extra), shape);
        let extra = hex("a2 62 6f 70 6d 73 69 67 6e 5f 69 6e 5f 72 65 73 65 74 61 78 01");
        assert_eq!(Response::decode(&extra), Err(ControlSocketError::Shape));
        // retired-name-kept: the operation's old name, refused
        // `{"op": "unlock", "name": "alice"}` and its answer `{"op": "unlock"}`: no alias takes them.
        let old = hex("a2 62 6f 70 66 75 6e 6c 6f 63 6b 64 6e 61 6d 65 65 61 6c 69 63 65");
        assert_eq!(Request::decode(&old), Err(ControlSocketError::Shape));
        let old = hex("a1 62 6f 70 66 75 6e 6c 6f 63 6b");
        assert_eq!(Response::decode(&old), Err(ControlSocketError::Shape));
    }

    #[test]
    fn refuses_profile_errors() {
        for (v, e) in [
            ("bf 62 6f 70 66 73 74 61 74 75 73 ff", CborError::Indefinite),
            ("a2 62 6f 70 61 78 62 6f 70 61 78", CborError::DuplicateKey),
            ("a1 62 6f 70 66 73 74 61 74 75 73 00", CborError::Trailing),
        ] {
            assert_eq!(
                Request::decode(&hex(v)),
                Err(ControlSocketError::Profile(e))
            );
            assert_eq!(
                Response::decode(&hex(v)),
                Err(ControlSocketError::Profile(e))
            );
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
