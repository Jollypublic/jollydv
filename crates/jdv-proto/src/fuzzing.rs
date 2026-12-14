//! Fuzz properties, run by the cargo-fuzz targets in `fuzz/` and, on
//! stable, by the tests below. A property never panics except through an `assert!` of an invariant.

use crate::audio::AudioRequest;
use crate::audio_relay::{AudioRelay, AudioVerdict, StateVerdict};
use crate::cbor;
use crate::control::Bstr;
use crate::control::{
    AuthOk, Bye, ClipboardData, ClipboardOffer, ClipboardRequest, ClockSync, ConsoleState, Control,
    Cursor, ErrorMessage, Hello, KeyframeRequest, Layout, Resize, SessionSelect, Stats, TileAck,
    Welcome,
};
use crate::control_socket::{Request, Response};
use crate::file::CHUNK;
use crate::file::{FileAccept, FileCancel, FileChunk, FileDone, FileOffer};
use crate::file_relay::{Action, FileRelay};
use crate::header::{HEADER_LEN, Header, HeaderError};
use crate::local_channel::{LocalDirection, table, validate_message};
use crate::message_type::{FILE_ACCEPT, FILE_CHUNK, FILE_OFFER};
use crate::registry::{Direction as FrameDir, LOCAL_TYPES, MAX_EXTENSION_BODY, TypeDir, max_body};
use crate::stream::{PRE_AUTH_BYTES, StreamFramer, StreamMode};

/// agent → jdvd: a message accepted by `validate_message` is in the table and within its limit.
pub fn agent_to_jdvd(data: &[u8]) {
    if let Ok(t) = validate_message(LocalDirection::AgentToJdvd, data) {
        assert!(table(LocalDirection::AgentToJdvd).contains(t));
        assert!(data.len() - 8 <= t.limit as usize);
    }
}

/// client → server: a header accepted by `Header::validate` matches its type's channel and
/// direction, is within its limit and is not a local type; `check_ws_payload` accepts exactly
/// when `length == data.len() - 8`.
pub fn client_header(data: &[u8]) {
    let Ok(h) = Header::decode(data) else {
        return;
    };
    for ext in [None, Some(MAX_EXTENSION_BODY)] {
        if let Ok(info) = h.validate(FrameDir::ClientToServer, ext) {
            assert!(!LOCAL_TYPES.contains(&h.message_type));
            if let Some(i) = info {
                assert_eq!(i.channel, h.channel);
                assert!(matches!(i.dir, TypeDir::ClientToServer | TypeDir::Both));
            }
            let limit = max_body(h.channel, FrameDir::ClientToServer).unwrap_or(MAX_EXTENSION_BODY);
            assert!(h.length <= limit);
        }
    }
    assert_eq!(
        h.check_ws_payload(data.len()).is_ok(),
        u64::from(h.length) == (data.len() - 8) as u64
    );
}

/// A map key under the profile's rule: integers by value, floats by f64 bits (every NaN equal),
/// undefined equal to null. Never `Value`'s `==`.
#[derive(PartialEq, Eq, Hash)]
enum Key {
    Int(i128),
    Float(u64),
    Bytes(Vec<u8>),
    Text(String),
    Bool(bool),
    Null,
    Array(Vec<Key>),
    Map(Vec<(Key, Key)>),
}

fn key(v: &ciborium::Value) -> Key {
    use ciborium::Value as V;
    match v {
        V::Integer(i) => Key::Int(i128::from(*i)),
        V::Float(f) => Key::Float(if f.is_nan() {
            f64::NAN.to_bits()
        } else {
            f.to_bits()
        }),
        V::Bytes(b) => Key::Bytes(b.clone()),
        V::Text(t) => Key::Text(t.clone()),
        V::Bool(b) => Key::Bool(*b),
        V::Null => Key::Null,
        V::Array(a) => Key::Array(a.iter().map(key).collect()),
        V::Map(m) => Key::Map(m.iter().map(|(k, v)| (key(k), key(v))).collect()),
        other => panic!("tag in an accepted body: {other:?}"),
    }
}

/// `depth` is the number of containers around `v`.
fn check_profile(v: &ciborium::Value, depth: usize) {
    use ciborium::Value as V;
    match v {
        V::Text(t) => assert!(t.len() <= cbor::MAX_TEXT_BYTES),
        V::Array(a) => {
            assert!(depth < cbor::MAX_DEPTH && a.len() <= cbor::MAX_ITEMS);
            a.iter().for_each(|x| check_profile(x, depth + 1));
        }
        V::Map(m) => {
            assert!(depth < cbor::MAX_DEPTH && m.len() <= cbor::MAX_ITEMS);
            let mut seen = std::collections::HashSet::new();
            for (k, x) in m {
                assert!(seen.insert(key(k)), "duplicate key in an accepted map");
                check_profile(k, depth + 1);
                check_profile(x, depth + 1);
            }
        }
        V::Tag(..) => panic!("tag in an accepted body"),
        _ => {}
    }
}

/// CBOR profile: a body accepted by `cbor::validate` decodes, whole, into one tag-free `Value`
/// within the depth, item and text limits, with no duplicate map keys.
pub fn cbor_profile(data: &[u8]) {
    if cbor::validate(data).is_ok() {
        let mut rest = data;
        let v: ciborium::Value =
            ciborium::from_reader(&mut rest).expect("accepted body must decode");
        assert!(rest.is_empty(), "accepted body must decode whole");
        check_profile(&v, 0);
    }
}

/// Fixed point of one decoder: if `data` decodes, its encoding decodes again and re-encodes to the
/// same bytes. Bytes are compared, never values, so a NaN cannot fail it.
fn fixed_point<T, E>(
    data: &[u8],
    decode: impl Fn(&[u8]) -> Result<T, E>,
    encode: impl Fn(&T) -> Vec<u8>,
) {
    if let Ok(v) = decode(data) {
        let once = encode(&v);
        let Ok(v2) = decode(&once) else {
            panic!("an encoding must decode again");
        };
        assert_eq!(encode(&v2), once, "re-encoding must be a fixed point");
    }
}

fn control_fixed_point<T: Control>(data: &[u8]) {
    fixed_point(data, T::decode, T::encode);
}

/// Control bodies: every control type, and ctl's `Request` and `Response`, that decodes `data`
/// reaches a fixed point under encode → decode → encode.
pub fn control_bodies(data: &[u8]) {
    control_fixed_point::<AuthOk>(data);
    control_fixed_point::<Hello>(data);
    control_fixed_point::<Welcome>(data);
    control_fixed_point::<SessionSelect>(data);
    control_fixed_point::<ErrorMessage>(data);
    control_fixed_point::<Bye>(data);
    control_fixed_point::<ClockSync>(data);
    control_fixed_point::<Layout>(data);
    control_fixed_point::<Resize>(data);
    control_fixed_point::<Stats>(data);
    control_fixed_point::<Cursor>(data);
    control_fixed_point::<ConsoleState>(data);
    control_fixed_point::<KeyframeRequest>(data);
    control_fixed_point::<TileAck>(data);
    control_fixed_point::<ClipboardOffer>(data);
    control_fixed_point::<ClipboardRequest>(data);
    control_fixed_point::<ClipboardData>(data);
    control_fixed_point::<FileOffer>(data);
    control_fixed_point::<FileAccept>(data);
    control_fixed_point::<FileChunk>(data);
    control_fixed_point::<FileDone>(data);
    control_fixed_point::<FileCancel>(data);
    control_fixed_point::<AudioRequest>(data);
    fixed_point(data, Request::decode, Request::encode);
    fixed_point(data, Response::decode, Response::encode);
}

/// Fixed point for a body type that may borrow from its input: `$enc` turns the decoded value
/// `$v` into bytes (`Vec<u8>`).
macro_rules! body_fixed_point {
    ($data:expr, $ty:ty, |$v:ident| $enc:expr) => {
        if let Ok($v) = <$ty>::decode($data) {
            let once: Vec<u8> = $enc;
            let Ok($v) = <$ty>::decode(&once) else {
                panic!("an encoding must decode again");
            };
            let twice: Vec<u8> = $enc;
            assert_eq!(twice, once, "re-encoding must be a fixed point");
        }
    };
}

/// Binary bodies: every input, media and tiles body type that decodes `data` reaches a fixed
/// point under encode → decode → encode.
pub fn binary_bodies(data: &[u8]) {
    use crate::{audio, input, local_channel, media, tiles};
    let ok = "encode of a decoded value must succeed";
    body_fixed_point!(data, input::Key, |v| v.encode().expect(ok));
    body_fixed_point!(data, input::PointerMove, |v| v.encode().expect(ok));
    body_fixed_point!(data, input::PointerButton, |v| v.encode().expect(ok));
    body_fixed_point!(data, input::Wheel, |v| v.encode().expect(ok));
    body_fixed_point!(data, input::Touch, |v| v.encode().expect(ok));
    body_fixed_point!(data, media::VideoFrame, |v| v.encode().expect(ok));
    body_fixed_point!(data, media::FrameAck, |v| v.encode().to_vec());
    body_fixed_point!(data, local_channel::LocalKeyframeRequest, |v| v
        .encode()
        .to_vec());
    body_fixed_point!(data, local_channel::Backpressure, |v| v.encode().to_vec());
    body_fixed_point!(data, tiles::Tile, |v| v.encode().expect(ok));
    body_fixed_point!(data, audio::Audio, |v| v.encode());
}

/// Local bodies: every typed local body that decodes `data` reaches a fixed point under
/// encode → decode → encode.
pub fn local_bodies(data: &[u8]) {
    use crate::local_channel::{
        Ack, AudioOn, AudioState, CaptureState, ClientAlive, InputDesktop, LayoutReport, Lock,
        LockResult, Ready, Start, Started,
    };
    fixed_point(
        data,
        |b| AudioOn::decode(b).ok_or(()),
        |&o| AudioOn::encode(o).to_vec(),
    );
    fixed_point(data, AudioState::decode, |s| s.encode().to_vec());
    fixed_point(data, Start::decode, Start::encode);
    fixed_point(data, CaptureState::decode, CaptureState::encode);
    fixed_point(data, ClientAlive::decode, |c| c.encode().to_vec());
    fixed_point(data, Lock::decode, |l| l.encode().to_vec());
    fixed_point(data, InputDesktop::decode, InputDesktop::encode);
    fixed_point(data, LockResult::decode, LockResult::encode);
    fixed_point(data, Ready::decode, Ready::encode);
    fixed_point(data, Started::decode, Started::encode);
    fixed_point(data, LayoutReport::decode, LayoutReport::encode);
    fixed_point(data, Ack::decode, |a| a.encode().to_vec());
}

/// `/sign-in` body: when `parse_creds` accepts, `user` and `password` are UTF-8 of at most 1024 bytes
/// each, and serde_json reads the body as an object with exactly those two keys, holding the same
/// strings. The converse isn't required: jdv's parser also refuses duplicate and other keys.
pub fn sign_in_body(data: &[u8]) {
    let Some((user, password)) = crate::sign_in_body::parse_creds(data) else {
        return;
    };
    let password = std::str::from_utf8(&password).expect("an accepted password must be UTF-8");
    assert!(user.len() <= 1024 && password.len() <= 1024);
    let v: serde_json::Value =
        serde_json::from_slice(data).expect("serde_json must parse an accepted body");
    let o = v.as_object().expect("an accepted body must be an object");
    assert_eq!(o.len(), 2);
    assert_eq!(o.get("user").and_then(|v| v.as_str()), Some(user.as_str()));
    assert_eq!(o.get("password").and_then(|v| v.as_str()), Some(password));
}

/// File names: the first byte gives `n` in 1–99, the rest is the name (UTF-8).
/// `check` never accepts a name with `/`, `\`, `..` or a control character, and `suffixed(name, n)`
/// of an accepted name is `None` or an accepted name of at most 255 bytes.
pub fn file_name(data: &[u8]) {
    use crate::file_name::{check, suffixed};
    let Some((&b, rest)) = data.split_first() else {
        return;
    };
    let Ok(name) = std::str::from_utf8(rest) else {
        return;
    };
    if check(name).is_err() {
        return;
    }
    assert!(!name.contains(['/', '\\']) && !name.contains(".."));
    assert!(!name.chars().any(char::is_control));
    if let Some(s) = suffixed(name, u32::from(b % 99) + 1) {
        assert!(s.len() <= 255, "suffixed name over 255 bytes");
        assert!(check(&s).is_ok(), "suffixed name refused: {s:?}");
    }
}

const UNDECODED: &str = "a sent body doesn't decode as its type";
const OFFER_NAME: &str = "an offer forwarded with a name check refuses";
const OFFER_SIZE: &str = "an offer forwarded over MAX_FILE_BYTES";
const AGENT_OFFER_EVEN: &str = "an offer to the agent with an even id";
const CLIENT_OFFER_ODD: &str = "an offer to the client with an odd id";
const AGENT_DONE_NAME: &str = "a file_done to the agent with a name";
const CLIENT_DONE_EVEN: &str = "a file_done to the client with a name and an even id";
const CLIENT_DONE_NAME: &str = "a file_done to the client with a name check refuses";
const OFF: &str = "with transfers off, sent other than file_cancel to the client";

/// The relay's policy over the actions of one op: every sent body
/// decodes as its type (chunk data within `CHUNK` included); a forwarded offer has a name `file_name::check`
/// allows, is within `MAX_FILE_BYTES`, and has an odd id to the agent and an even one to the client; only a
/// `file_done` to the client with an odd id (the agent's receipt for an upload) names a file, and with
/// a name `file_name::check` allows; with transfers off nothing goes to the agent and only `file_cancel` to the
/// client.
fn relay_policy(enabled: bool, actions: &[Action]) -> Result<(), &'static str> {
    use crate::file::MAX_FILE_BYTES;
    use crate::file_name::check;
    use crate::message_type::{FILE_CANCEL, FILE_DONE};
    let refuse = |bad: bool, why| if bad { Err(why) } else { Ok(()) };
    for a in actions {
        let (to_agent, ty, b) = match a {
            Action::ToAgent(t, b) => (true, *t, b.as_slice()),
            Action::ToClient(t, b) => (false, *t, b.as_slice()),
            _ => continue,
        };
        match ty {
            FILE_OFFER => {
                let o = FileOffer::decode(b).map_err(|_| UNDECODED)?;
                refuse(check(&o.name).is_err(), OFFER_NAME)?;
                refuse(o.size > MAX_FILE_BYTES, OFFER_SIZE)?;
                let even = o.id.is_multiple_of(2);
                refuse(to_agent && even, AGENT_OFFER_EVEN)?;
                refuse(!to_agent && !even, CLIENT_OFFER_ODD)?;
            }
            FILE_DONE => {
                let d = FileDone::decode(b).map_err(|_| UNDECODED)?;
                if let Some(n) = &d.name {
                    refuse(to_agent, AGENT_DONE_NAME)?;
                    refuse(d.id.is_multiple_of(2), CLIENT_DONE_EVEN)?;
                    refuse(check(n).is_err(), CLIENT_DONE_NAME)?;
                }
            }
            FILE_ACCEPT => refuse(FileAccept::decode(b).is_err(), UNDECODED)?,
            FILE_CHUNK => refuse(FileChunk::decode(b).is_err(), UNDECODED)?,
            FILE_CANCEL => refuse(FileCancel::decode(b).is_err(), UNDECODED)?,
            _ => return Err(UNDECODED),
        }
        refuse(!enabled && (to_agent || ty != FILE_CANCEL), OFF)?;
    }
    Ok(())
}

const CANCEL_SHAPE: &str = "a file_cancel in a shape the relay never sends";
const CANCEL_NOTHING: &str = "a file_cancel naming nothing it may end";
const OFFER_BUSY: &str = "an offer to the agent while an upload is pending or in flight";
const OFFER_LIVE: &str = "an offer to the client for an id already live";
const NO_TRANSFER: &str =
    "an accept, chunk or file_done for an id with nothing pending or in flight";
const WRONG_WAY: &str = "a chunk or an accept going the wrong way for its id";
const BEFORE_ACCEPT: &str = "a chunk or the sender's file_done before the transfer's accept";
const FIRST_ACCEPT: &str = "a first accept with an offset other than none or 0";
const CHUNK_OFFSET: &str = "a chunk whose offset isn't the bytes forwarded";
const CHUNK_SHORT: &str = "a chunk short of CHUNK that doesn't end at size";
const CHUNK_PAST: &str = "a chunk past size";
const CHUNK_WINDOW: &str = "a chunk ending more than WINDOW past the last ack";
const ACK_STILL: &str = "a progress ack that doesn't advance";
const ACK_PAST: &str = "a progress ack past the bytes forwarded";
const DONE_EARLY: &str = "the sender's file_done before size bytes";
const DONE_TWICE: &str = "a second file_done from the sender";
const RECEIPT_EARLY: &str = "a receipt before the sender's file_done";

/// Where one [`relay_ops`] op came from: the client or the agent and the type it sent, a tick or a
/// detach.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Origin {
    Client(u16),
    Agent(u16),
    Tick,
    Detach,
}

/// The id of a sent body that [`relay_policy`] passed.
fn sent_id(ty: u16, b: &[u8]) -> Option<u64> {
    use crate::message_type::{FILE_CANCEL, FILE_DONE};
    match ty {
        FILE_OFFER => FileOffer::decode(b).ok().map(|m| m.id),
        FILE_ACCEPT => FileAccept::decode(b).ok().map(|m| m.id),
        FILE_CHUNK => FileChunk::decode(b).ok().map(|m| m.id),
        FILE_DONE => FileDone::decode(b).ok().map(|m| m.id),
        FILE_CANCEL => FileCancel::decode(b).ok().map(|m| m.id),
        _ => None,
    }
}

/// Each transfer's life, from what the relay sent (protocol §4.4 Offers and Cancel):
/// the upload, pending until its accept is forwarded to the client; the agent's live offers; the
/// download in flight from the client's accept of one. A cancel, checked per id, comes in one of three
/// shapes: one to each side, ending what its id names; one to the side the op didn't come from, for a
/// pending or in-flight transfer or, from the agent, a live offer, ending it; one back to the client in
/// a client `file_offer` op, a refusal that ends nothing. Every other message names the transfer it
/// belongs to ([`Sequence::forwarded`]). A forwarded receipt ends its transfer (a download's offer
/// stays live); a detach ends everything.
#[derive(Debug, Default)]
struct Sequence {
    upload: Option<Flow>,
    /// The agent's live offers: id → `size`.
    offers: std::collections::BTreeMap<u64, u64>,
    download: Option<Flow>,
}

/// One transfer, from its decoded bodies (protocol §4.4 Order and Window): its offer's `size`,
/// whether its accept was forwarded, the bytes forwarded, the last ack forwarded to the sender (0 at
/// the accept) and whether the sender's `file_done` was forwarded.
#[derive(Debug, Default)]
struct Flow {
    id: u64,
    size: u64,
    accepted: bool,
    sent: u64,
    acked: u64,
    done: bool,
}

impl Flow {
    fn new(id: u64, size: u64) -> Self {
        let f = Flow::default();
        Flow { id, size, ..f }
    }

    /// A forwarded accept, chunk or `file_done` (`sender_done`: the sender's, else the receipt) going
    /// its way: the first accept at offset 0; each chunk at the bytes forwarded, `CHUNK` bytes or
    /// ending at `size`, within `size` and `WINDOW` past the last ack; a progress ack advancing, never
    /// past the bytes forwarded; the sender's `file_done` once, at `size`; the receipt after it.
    /// Returns whether it was the receipt.
    fn progress(&mut self, ty: u16, sender_done: bool, b: &[u8]) -> Result<bool, &'static str> {
        use crate::file::WINDOW;
        use crate::message_type::FILE_DONE;
        let refuse = |bad: bool, why| if bad { Err(why) } else { Ok(()) };
        match ty {
            FILE_ACCEPT => {
                let a = FileAccept::decode(b).map_err(|_| UNDECODED)?;
                let offset = a.offset.unwrap_or(0);
                if self.accepted {
                    refuse(offset <= self.acked, ACK_STILL)?;
                    refuse(offset > self.sent, ACK_PAST)?;
                    self.acked = offset;
                } else {
                    refuse(offset != 0, FIRST_ACCEPT)?;
                    self.accepted = true;
                }
            }
            FILE_CHUNK => {
                let c = FileChunk::decode(b).map_err(|_| UNDECODED)?;
                let len = c.data.0.len();
                let end = c.offset.saturating_add(len as u64);
                refuse(c.offset != self.sent, CHUNK_OFFSET)?;
                refuse(end > self.size, CHUNK_PAST)?;
                refuse(len < CHUNK && end != self.size, CHUNK_SHORT)?;
                refuse(end > self.acked.saturating_add(WINDOW), CHUNK_WINDOW)?;
                self.sent = end;
            }
            FILE_DONE if sender_done => {
                refuse(self.done, DONE_TWICE)?;
                refuse(self.sent < self.size, DONE_EARLY)?;
                self.done = true;
            }
            FILE_DONE => {
                refuse(!self.done, RECEIPT_EARLY)?;
                return Ok(true);
            }
            _ => {}
        }
        Ok(false)
    }
}

impl Sequence {
    /// One op's actions, after [`relay_policy`]: its cancels against what was live before it, then
    /// what it forwarded.
    fn op(&mut self, origin: Origin, actions: &[Action]) -> Result<(), &'static str> {
        use crate::message_type::FILE_CANCEL;
        let sent = actions.iter().filter_map(|a| match a {
            Action::ToAgent(t, b) => Some((true, *t, sent_id(*t, b)?, b.as_slice())),
            Action::ToClient(t, b) => Some((false, *t, sent_id(*t, b)?, b.as_slice())),
            _ => None,
        });
        // Per id: cancels to the client, to the agent.
        let mut cancels = std::collections::BTreeMap::<u64, (u32, u32)>::new();
        for (to_agent, _, id, _) in sent.clone().filter(|s| s.1 == FILE_CANCEL) {
            let n = cancels.entry(id).or_default();
            if to_agent { n.1 += 1 } else { n.0 += 1 }
        }
        for (id, n) in cancels {
            self.cancel(origin, id, n)?;
        }
        for (to_agent, ty, id, b) in sent {
            self.forwarded(to_agent, ty, id, b)?;
        }
        if origin == Origin::Detach {
            *self = Sequence::default();
        }
        Ok(())
    }

    /// One forwarded message other than a cancel (protocol §4.4 Ids, Offers and Order): an offer to
    /// the agent with no upload, one to the client for an id not live; any other for the upload or the
    /// download its id names, or an accept to the agent of a live offer with no download, which starts
    /// it. An upload's chunks go to the agent and its accepts to the client, a download's the other
    /// way; a chunk or the sender's `file_done` only after the accept, and each in order and within the
    /// window ([`Flow::progress`]); the receipt ends the transfer.
    fn forwarded(
        &mut self,
        to_agent: bool,
        ty: u16,
        id: u64,
        b: &[u8],
    ) -> Result<(), &'static str> {
        use crate::message_type::{FILE_CANCEL, FILE_DONE};
        let refuse = |bad: bool, why| if bad { Err(why) } else { Ok(()) };
        let size = || FileOffer::decode(b).map(|o| o.size).map_err(|_| UNDECODED);
        match (to_agent, ty) {
            (_, FILE_CANCEL) => return Ok(()),
            (true, FILE_OFFER) => {
                refuse(self.upload.is_some(), OFFER_BUSY)?;
                self.upload = Some(Flow::new(id, size()?));
                return Ok(());
            }
            (false, FILE_OFFER) => {
                refuse(self.offers.contains_key(&id), OFFER_LIVE)?;
                self.offers.insert(id, size()?);
                return Ok(());
            }
            (true, FILE_ACCEPT) if self.download.is_none() && self.offers.contains_key(&id) => {
                self.download = Some(Flow::new(id, self.offers[&id]));
            }
            _ => {}
        }
        let (upload, f) = match (&mut self.upload, &mut self.download) {
            (Some(f), _) if f.id == id => (true, f),
            (_, Some(f)) if f.id == id => (false, f),
            _ => return Err(NO_TRANSFER),
        };
        let chunk = ty == FILE_CHUNK;
        refuse(
            (chunk || ty == FILE_ACCEPT) && to_agent != (upload == chunk),
            WRONG_WAY,
        )?;
        let sender_done = ty == FILE_DONE && to_agent == upload;
        refuse((chunk || sender_done) && !f.accepted, BEFORE_ACCEPT)?;
        // The receipt goes to the sender: the client's upload, the agent's download.
        if f.progress(ty, sender_done, b)? {
            if upload {
                self.upload = None;
            } else {
                self.download = None;
            }
        }
        Ok(())
    }

    /// The cancels of one op for `id`, `n` to the client and to the agent.
    fn cancel(&mut self, origin: Origin, id: u64, n: (u32, u32)) -> Result<(), &'static str> {
        let upload = self.upload.as_ref().is_some_and(|f| f.id == id);
        let transfer = upload || self.download.as_ref().is_some_and(|f| f.id == id);
        let live = self.offers.contains_key(&id);
        let names = match (n, origin) {
            ((1, 1), _) => transfer || live,
            ((0, 1), Origin::Client(_)) => transfer,
            ((1, 0), Origin::Agent(_)) => transfer || live,
            ((1, 0), Origin::Client(FILE_OFFER)) => return Ok(()),
            _ => return Err(CANCEL_SHAPE),
        };
        if !names {
            return Err(CANCEL_NOTHING);
        }
        if upload {
            self.upload = None;
        }
        self.download.take_if(|d| d.id == id);
        self.offers.remove(&id);
        Ok(())
    }
}

/// Runs `data` over one `FileRelay`, transfers on when the first byte is odd, as at most 256 ops,
/// asserting its bounds, [`relay_policy`] and [`Sequence`] after each op; returns every action (none for an empty
/// input). An op is an op byte (`% 7`: client, agent in an epoch, agent out of one, tick, detach,
/// next chunk, full ack), a type byte (0x0500 + b % 6), a u16 LE length and that many body bytes, then
/// a time step of b × 250 ms. A short op ends the run. Ops 5 and 6 ignore the body and act on the
/// accepted transfer the type byte's parity picks (even: the upload, odd: the download), if any: 5
/// sends its sender's next chunk, `CHUNK` bytes or the rest of `size`, whatever the window; 6 its
/// receiver's ack of all the bytes sent. Inputs this short could never carry a full chunk.
fn relay_ops(data: &[u8]) -> Vec<Action> {
    let Some((&first, mut data)) = data.split_first() else {
        return Vec::new();
    };
    let enabled = first & 1 == 1;
    let mut r = FileRelay::new("s", "u", enabled);
    let mut now = std::time::Instant::now();
    let mut all = Vec::new();
    let mut seq = Sequence::default();
    for _ in 0..256 {
        let [op, ty, lo, hi, rest @ ..] = data else {
            break;
        };
        let len = usize::from(u16::from_le_bytes([*lo, *hi]));
        let (Some(body), Some(&step)) = (rest.get(..len), rest.get(len)) else {
            break;
        };
        data = &rest[len + 1..];
        let upload = ty.is_multiple_of(2);
        let ty = FILE_OFFER + u16::from(*ty % 6);
        let origin = match op % 7 {
            0 => Origin::Client(ty),
            1 | 2 => Origin::Agent(ty),
            3 => Origin::Tick,
            4 => Origin::Detach,
            5 if upload => Origin::Client(FILE_CHUNK),
            5 => Origin::Agent(FILE_CHUNK),
            _ if upload => Origin::Agent(FILE_ACCEPT),
            _ => Origin::Client(FILE_ACCEPT),
        };
        let out = match (op % 7, r.accepted_transfer(upload)) {
            (0, _) => r.from_client(ty, body, now),
            (1, _) => r.from_agent(ty, body, now, true),
            (2, _) => r.from_agent(ty, body, now, false),
            (3, _) => r.tick(now),
            (4, _) => r.detach(now),
            (_, None) => Vec::new(),
            (5, Some((id, sent, size))) => {
                let n = usize::try_from((size - sent).min(CHUNK as u64)).unwrap();
                let data = Bstr(vec![0; n]);
                let c = FileChunk {
                    id,
                    offset: sent,
                    data,
                }
                .encode();
                if upload {
                    r.from_client(FILE_CHUNK, &c, now)
                } else {
                    r.from_agent(FILE_CHUNK, &c, now, true)
                }
            }
            (_, Some((id, sent, _))) => {
                let offset = Some(sent);
                let a = FileAccept { id, offset }.encode();
                if upload {
                    r.from_agent(FILE_ACCEPT, &a, now, true)
                } else {
                    r.from_client(FILE_ACCEPT, &a, now)
                }
            }
        };
        r.check_bounds();
        if let Err(why) = relay_policy(enabled, &out).and_then(|()| seq.op(origin, &out)) {
            panic!("{why}: {out:?}");
        }
        all.extend(out);
        now += std::time::Duration::from_millis(u64::from(step) * 250);
    }
    all
}

/// File relay: see [`relay_ops`].
pub fn file_relay(data: &[u8]) {
    relay_ops(data);
}

/// Runs `data` over one `AudioRelay` and returns the outcome of
/// each `agent_audio` call (none for an empty input). Byte 0: bit 0 the host's switch, bit 1 an agent
/// that can (`set_agent`). Then ops, each an op byte, a u16 LE length, that many body bytes and a
/// time step of b × 10 ms, so the clock only moves forward; a short op ends the run. The op byte
/// `% 7`: `on_start`, `on_pause`, `client_request` off, on, `agent_audio` and `agent_state` of the
/// body, and the next packet: `agent_audio` of a 1-byte payload at the seq after the last accepted,
/// the body ignored. A fatal doesn't end the run. Asserts that a packet is fatal exactly when it
/// doesn't decode or its seq isn't above the last accepted, and a state exactly when it doesn't
/// decode; that a forward comes only with the switch on, an agent that can, an open epoch and the
/// wish on, and decodes with its reserved flag bits clear and its payload as sent; and that no
/// second holds more than 100 forwards. A second is counted as the relay counts it: it starts at
/// the first forward a second or more after the last one started (so a sliding second may hold
/// two seconds' 100).
fn audio_ops(data: &[u8]) -> Vec<AudioVerdict> {
    use crate::audio::{AUDIO_HEADER, Audio, CODEC_OPUS, FLAG_FIRST};
    use crate::local_channel::AudioState;
    let Some((&first, mut data)) = data.split_first() else {
        return Vec::new();
    };
    let (enabled, can) = (first & 1 == 1, first & 2 == 2);
    let mut r = AudioRelay::new(enabled);
    r.set_agent(can);
    let (mut epoch, mut wish, mut now) = (false, false, 0u64);
    // The last accepted seq; the current second's start and its forwards.
    let (mut last, mut second) = (None::<u64>, None::<(u64, u32)>);
    let mut all = Vec::new();
    while let [op, lo, hi, rest @ ..] = data {
        let len = usize::from(u16::from_le_bytes([*lo, *hi]));
        let (Some(body), Some(&step)) = (rest.get(..len), rest.get(len)) else {
            break;
        };
        data = &rest[len + 1..];
        match op % 7 {
            0 | 1 => {
                if op % 7 == 0 {
                    r.on_start();
                } else {
                    r.on_pause();
                }
                (epoch, wish) = (op % 7 == 0, false);
            }
            k @ (2 | 3) => {
                r.client_request(k == 3);
                wish = if enabled && epoch { k == 3 } else { wish };
            }
            5 => {
                let fatal = matches!(r.agent_state(body, now), StateVerdict::Fatal(_));
                assert_eq!(fatal, AudioState::decode(body).is_err(), "{body:?}");
            }
            k => {
                let next;
                let body = if k == 4 {
                    body
                } else {
                    next = Audio {
                        audio_seq: last.map_or(1, |s| s.saturating_add(1)),
                        capture_us: now,
                        codec: CODEC_OPUS,
                        first: false,
                        payload: &[0],
                    }
                    .encode();
                    &next
                };
                let out = r.agent_audio(body, now);
                let fatal = match Audio::decode(body) {
                    Err(_) => Some("audio"),
                    Ok(a) if last.is_some_and(|s| a.audio_seq <= s) => Some("audio_seq"),
                    Ok(a) => {
                        last = Some(a.audio_seq);
                        None
                    }
                };
                match (&out, fatal) {
                    (AudioVerdict::Fatal(why), Some(want)) => assert_eq!(*why, want),
                    (AudioVerdict::Fatal(_), None) | (_, Some(_)) => panic!("{fatal:?}: {out:?}"),
                    _ => {}
                }
                if let AudioVerdict::Forward(f) = &out {
                    assert!(enabled && can && epoch && wish, "forwarded while off");
                    let a = Audio::decode(f).expect("a forwarded body must decode");
                    assert_eq!(f[AUDIO_HEADER - 1] & !FLAG_FIRST, 0, "reserved flag bits");
                    assert_eq!(a.payload, &body[AUDIO_HEADER..]);
                    match &mut second {
                        Some((t, n)) if now - *t < 1_000_000 => {
                            *n += 1;
                            assert!(*n <= 100, "over 100 forwards in a second");
                        }
                        _ => second = Some((now, 1)),
                    }
                }
                all.push(out);
            }
        }
        now += u64::from(step) * 10_000;
    }
    r.stat();
    r.take_dropped();
    all
}

/// Audio relay: see [`audio_ops`].
pub fn audio_relay(data: &[u8]) {
    audio_ops(data);
}

/// Whole messages (header and body, known flag) and the error, if one came.
type Framed = (Vec<(Vec<u8>, bool)>, Option<HeaderError>);

/// Feeds `rest` to `f` in chunks of `chunk` bytes, checking after every push that the framer
/// holds exactly the bytes taken and not yet given out, at most one header and the channel's
/// limit, and in pre-auth mode at most 64 bytes in all; and that a refusal is final.
fn feed_framer(
    f: &mut StreamFramer,
    recv: FrameDir,
    pre_auth: bool,
    rest: &[u8],
    chunk: usize,
) -> Framed {
    let (mut out, mut taken, mut start) = (Vec::new(), Vec::new(), 0);
    for mut c in rest.chunks(chunk) {
        loop {
            let n = match f.push(c) {
                Ok(n) => n,
                Err(e) => {
                    assert_eq!(f.push(c), Err(e), "a refusal is final");
                    return (out, Some(e));
                }
            };
            taken.extend_from_slice(&c[..n]);
            c = &c[n..];
            let held = f.held();
            assert_eq!(held, taken.len() - start);
            if held >= HEADER_LEN {
                let h = Header::decode(&taken[start..]).unwrap();
                let limit =
                    max_body(h.channel, recv).expect("a held header is on channels 0 to 5 or 7");
                assert!(
                    held <= limit as usize + HEADER_LEN,
                    "{held} held on channel {}",
                    h.channel
                );
            }
            if pre_auth {
                assert!(taken.len() <= PRE_AUTH_BYTES && held <= PRE_AUTH_BYTES);
            }
            let Some((h, known, body)) = f.take() else {
                // Nothing whole: the chunk is used up, or the pre-auth cap holds the rest.
                assert!(c.is_empty() || (pre_auth && taken.len() == PRE_AUTH_BYTES));
                break;
            };
            let m = [&h.encode()[..], &body].concat();
            assert_eq!(m, taken[start..], "a message is the bytes taken");
            start = taken.len();
            out.push((m, known));
        }
    }
    (out, None)
}

/// `StreamFramer`: byte 0 picks the direction (bit 0: server to client),
/// the mode (bit 1: bulk) and pre-auth (bit 2); byte 1 a chunk size from 1 to 64; the rest is
/// fed in chunks of that size, then in one piece, and both give the same messages or error.
pub fn stream_framer(data: &[u8]) {
    let [b0, b1, rest @ ..] = data else {
        return;
    };
    let recv = if b0 & 1 == 0 {
        FrameDir::ClientToServer
    } else {
        FrameDir::ServerToClient
    };
    let mode = if b0 & 2 == 0 {
        StreamMode::Live
    } else {
        StreamMode::Bulk
    };
    let pre_auth = b0 & 4 != 0;
    let chunk = usize::from(b1 % 64) + 1;
    let mut f = StreamFramer::new(recv, mode, pre_auth);
    let chunked = feed_framer(&mut f, recv, pre_auth, rest, chunk);
    let whole = feed_framer(
        &mut StreamFramer::new(recv, mode, pre_auth),
        recv,
        pre_auth,
        rest,
        rest.len().max(1),
    );
    assert_eq!(chunked, whole, "chunk size {chunk}");
    if mode == StreamMode::Bulk {
        let first = chunked.0.first().map(|(m, _)| m[0]);
        assert!(chunked.0.iter().all(|(m, _)| Some(m[0]) == first));
        assert_eq!(
            f.channel().is_some(),
            first.is_some() || f.held() >= HEADER_LEN
        );
    }
}

/// One property: `fn(&[u8])`.
pub type Property = fn(&[u8]);

/// Every property, by the name of its cargo-fuzz target.
pub const TARGETS: &[(&str, Property)] = &[
    ("agent_to_jdvd", agent_to_jdvd),
    ("client_header", client_header),
    ("cbor_profile", cbor_profile),
    ("control_bodies", control_bodies),
    ("binary_bodies", binary_bodies),
    ("local_bodies", local_bodies),
    ("sign_in_body", sign_in_body),
    ("file_name", file_name),
    ("file_relay", file_relay),
    ("stream_framer", stream_framer),
    ("audio_relay", audio_relay),
];

#[cfg(test)]
mod tests;
