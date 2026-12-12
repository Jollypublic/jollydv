//! Fuzz properties, run by the cargo-fuzz targets in `fuzz/` and, on
//! stable, by the tests below. A property never panics except through an `assert!` of an invariant.

use crate::audio::AudioRequest;
use crate::audio_relay::{AudioRelay, Outcome, StateOutcome};
use crate::cbor;
use crate::control::Bstr;
use crate::control::{
    AuthOk, Bye, ClipData, ClipOffer, ClipRequest, Clock, ConsoleState, Control, Cursor, Error,
    Hello, KeyframeRequest, Layout, Resize, SessionSelect, Stats, TileAck, Welcome,
};
use crate::ctl::{Request, Response};
use crate::file::CHUNK;
use crate::file::{FileAccept, FileCancel, FileChunk, FileDone, FileOffer};
use crate::file_relay::{Action, FILE_ACCEPT, FILE_CHUNK, FileRelay};
use crate::frame::{
    Dir as FrameDir, FrameError, HEADER_LEN, Header, LOCAL_TYPES, MAX_EXTENSION_BODY, TypeDir,
    max_body,
};
use crate::local::{Dir, table, validate_message};
use crate::stream::{PRE_AUTH_BYTES, StreamFramer, StreamMode};

/// agent → jdvd: a message accepted by `validate_message` is in the table and within its limit.
pub fn agent_to_jdvd(data: &[u8]) {
    if let Ok(t) = validate_message(Dir::AgentToJdvd, data) {
        assert!(table(Dir::AgentToJdvd).contains(t));
        assert!(data.len() - 8 <= t.limit as usize);
    }
}

/// client → server: a header accepted by `Header::validate` matches its type's channel and
/// direction, is within its limit and is not a local type; `check_ws_payload` accepts exactly
/// when `length == data.len() - 8`.
pub fn client_frame(data: &[u8]) {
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
        V::Text(t) => assert!(t.len() <= cbor::MAX_TEXT),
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
    control_fixed_point::<Error>(data);
    control_fixed_point::<Bye>(data);
    control_fixed_point::<Clock>(data);
    control_fixed_point::<Layout>(data);
    control_fixed_point::<Resize>(data);
    control_fixed_point::<Stats>(data);
    control_fixed_point::<Cursor>(data);
    control_fixed_point::<ConsoleState>(data);
    control_fixed_point::<KeyframeRequest>(data);
    control_fixed_point::<TileAck>(data);
    control_fixed_point::<ClipOffer>(data);
    control_fixed_point::<ClipRequest>(data);
    control_fixed_point::<ClipData>(data);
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
    use crate::{audio, input, media, tiles};
    let ok = "encode of a decoded value must succeed";
    body_fixed_point!(data, input::Key, |v| v.encode().expect(ok));
    body_fixed_point!(data, input::PointerMove, |v| v.encode().expect(ok));
    body_fixed_point!(data, input::PointerButton, |v| v.encode().expect(ok));
    body_fixed_point!(data, input::Wheel, |v| v.encode().expect(ok));
    body_fixed_point!(data, input::Touch, |v| v.encode().expect(ok));
    body_fixed_point!(data, media::VideoFrame, |v| v.encode().expect(ok));
    body_fixed_point!(data, media::FrameAck, |v| v.encode().to_vec());
    body_fixed_point!(data, media::KeyframeRequest, |v| v.encode().to_vec());
    body_fixed_point!(data, media::Backpressure, |v| v.encode().to_vec());
    body_fixed_point!(data, tiles::Tile, |v| v.encode().expect(ok));
    body_fixed_point!(data, audio::Audio, |v| v.encode());
}

/// Local bodies: every typed local body that decodes `data` reaches a fixed point under
/// encode → decode → encode.
pub fn local_bodies(data: &[u8]) {
    use crate::local::{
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

/// `/login` body: when `parse_creds` accepts, `user` and `password` are UTF-8 of at most 1024 bytes
/// each, and serde_json reads the body as an object with exactly those two keys, holding the same
/// strings. The converse isn't required: jdv's parser also refuses duplicate and other keys.
pub fn login_body(data: &[u8]) {
    let Some((user, password)) = crate::login::parse_creds(data) else {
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
const OFFER_SIZE: &str = "an offer forwarded over MAX_FILE";
const AGENT_OFFER_EVEN: &str = "an offer to the agent with an even id";
const CLIENT_OFFER_ODD: &str = "an offer to the client with an odd id";
const AGENT_DONE_NAME: &str = "a file_done to the agent with a name";
const CLIENT_DONE_EVEN: &str = "a file_done to the client with a name and an even id";
const CLIENT_DONE_NAME: &str = "a file_done to the client with a name check refuses";
const OFF: &str = "with transfers off, sent other than file_cancel to the client";

/// The relay's policy over the actions of one op: every sent body
/// decodes as its type (chunk data within `CHUNK` included); a forwarded offer has a name `file_name::check`
/// allows, is within `MAX_FILE`, and has an odd id to the agent and an even one to the client; only a
/// `file_done` to the client with an odd id (the agent's receipt for an upload) names a file, and with
/// a name `file_name::check` allows; with transfers off nothing goes to the agent and only `file_cancel` to the
/// client.
fn relay_policy(enabled: bool, actions: &[Action]) -> Result<(), &'static str> {
    use crate::file::MAX_FILE;
    use crate::file_name::check;
    use crate::file_relay::{FILE_ACCEPT, FILE_CANCEL, FILE_CHUNK, FILE_DONE, FILE_OFFER};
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
                refuse(o.size > MAX_FILE, OFFER_SIZE)?;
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
    use crate::file_relay::{FILE_CANCEL, FILE_DONE, FILE_OFFER};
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
        use crate::file_relay::FILE_DONE;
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
        use crate::file_relay::FILE_CANCEL;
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
        use crate::file_relay::{FILE_CANCEL, FILE_DONE, FILE_OFFER};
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
        use crate::file_relay::FILE_OFFER;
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
        let ty = 0x0500 + u16::from(*ty % 6);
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
fn audio_ops(data: &[u8]) -> Vec<Outcome> {
    use crate::audio::{AUDIO_HEADER, Audio, CODEC_OPUS, FLAG_FIRST};
    use crate::local::AudioState;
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
                let fatal = matches!(r.agent_state(body, now), StateOutcome::Fatal(_));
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
                    (Outcome::Fatal(why), Some(want)) => assert_eq!(*why, want),
                    (Outcome::Fatal(_), None) | (_, Some(_)) => panic!("{fatal:?}: {out:?}"),
                    _ => {}
                }
                if let Outcome::Forward(f) = &out {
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
type Framed = (Vec<(Vec<u8>, bool)>, Option<FrameError>);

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
    ("client_frame", client_frame),
    ("cbor_profile", cbor_profile),
    ("control_bodies", control_bodies),
    ("binary_bodies", binary_bodies),
    ("local_bodies", local_bodies),
    ("login_body", login_body),
    ("file_name", file_name),
    ("file_relay", file_relay),
    ("stream_framer", stream_framer),
    ("audio_relay", audio_relay),
];

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use std::fs;
    use std::path::Path;

    fn decode_hex(s: &str) -> Vec<u8> {
        s.lines()
            .map(|l| l.split('#').next().unwrap())
            .flat_map(str::split_whitespace)
            .map(|b| u8::from_str_radix(b, 16).unwrap())
            .collect()
    }

    #[test]
    fn properties_hold_on_every_golden_vector() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vectors");
        let mut n = 0;
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            let bytes = match path.extension().and_then(|e| e.to_str()) {
                Some("hex") => decode_hex(&fs::read_to_string(&path).unwrap()),
                Some("cbor") => fs::read(&path).unwrap(),
                _ => continue,
            };
            for (_, prop) in TARGETS {
                prop(&bytes);
            }
            n += 1;
        }
        assert!(n > 0, "no vectors found");
    }

    proptest! {
        #[test]
        fn properties_hold_on_arbitrary_bytes(data in proptest::collection::vec(any::<u8>(), 0..=4096)) {
            for (_, prop) in TARGETS {
                prop(&data);
            }
        }
    }

    #[test]
    fn agent_to_jdvd_reaches_its_accepted_path() {
        // `started` (epoch 1), from local.rs's golden vectors.
        let msg = decode_hex("00 08 7f 01 08 00 00 00 a1 65 65 70 6f 63 68 01");
        assert!(validate_message(Dir::AgentToJdvd, &msg).is_ok());
        agent_to_jdvd(&msg);
    }

    #[test]
    fn client_frame_reaches_its_accepted_path() {
        // pointer_button: channel 3, type 0x0302, no flags, 4-byte body.
        let msg = decode_hex("03 02 03 00 04 00 00 00 01 02 03 04");
        let h = Header::decode(&msg).unwrap();
        assert!(
            h.validate(FrameDir::ClientToServer, None)
                .unwrap()
                .is_some()
        );
        assert!(h.check_ws_payload(msg.len()).is_ok());
        client_frame(&msg);
    }

    #[test]
    fn cbor_profile_reaches_its_accepted_path() {
        // {"a": 1, "b": [true, null]}
        let b = decode_hex("a2 61 61 01 61 62 82 f5 f6");
        assert!(cbor::validate(&b).is_ok());
        cbor_profile(&b);
    }

    #[test]
    fn cbor_profile_signed_zeros_are_distinct_keys() {
        // {0.0: 1, -0.0: 2}
        let b = decode_hex("a2 f9 00 00 01 f9 80 00 02");
        assert!(cbor::validate(&b).is_ok());
        cbor_profile(&b);
    }

    fn vector(name: &str) -> Vec<u8> {
        fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("tests/vectors/{name}.cbor")))
            .unwrap()
    }

    fn reaches<T: Control>(name: &str) {
        let b = vector(name);
        assert!(T::decode(&b).is_ok(), "{name} must decode");
        control_bodies(&b);
    }

    #[test]
    fn control_bodies_reach_every_fixed_point_path() {
        reaches::<AuthOk>("control_auth_ok");
        reaches::<Hello>("control_hello");
        reaches::<Welcome>("control_welcome");
        reaches::<SessionSelect>("control_session_select");
        reaches::<Error>("control_error");
        reaches::<Bye>("control_bye");
        reaches::<Clock>("control_clock");
        reaches::<Layout>("control_layout");
        reaches::<Resize>("control_resize");
        reaches::<Stats>("control_stats");
        reaches::<Cursor>("control_cursor");
        reaches::<KeyframeRequest>("control_keyframe_request");
        reaches::<TileAck>("control_tile_ack");
        reaches::<ClipOffer>("control_clip_offer");
        reaches::<ClipRequest>("control_clip_request");
        reaches::<ClipData>("control_clip_data");
        reaches::<FileOffer>("control_file_offer");
        reaches::<FileAccept>("control_file_accept");
        reaches::<FileChunk>("control_file_chunk");
        reaches::<FileDone>("control_file_done");
        reaches::<FileCancel>("control_file_cancel");
        reaches::<FileCancel>("control_file_cancel_quota");
        // All printable, so a `.hex` file (audio.rs's `request_vector_round_trips`); smoke.sh seeds it.
        let b = decode_hex(include_str!("../tests/vectors/control_audio_request.hex"));
        assert!(AudioRequest::decode(&b).is_ok());
        control_bodies(&b);
    }

    #[test]
    fn file_name_reaches_its_accepted_path() {
        assert!(crate::file_name::suffixed("a.txt", 2).is_some());
        file_name(b"\x01a.txt");
    }

    /// One `relay_ops` op of kind `kind` with no time step.
    fn op(kind: u8, ty: u16, body: &[u8]) -> Vec<u8> {
        let mut v = vec![kind, (ty - 0x0500) as u8];
        v.extend(u16::try_from(body.len()).unwrap().to_le_bytes());
        v.extend(body);
        v.push(0);
        v
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// smoke.sh's seed `name` in `case` (e.g. `file_relay)`): the hex lines after the previous
    /// seed's `>"$corpus/…"` line, up to its own, joined.
    fn smoke_seed(case: &str, name: &str) -> String {
        let mut hex = String::new();
        let lines = include_str!("../fuzz/smoke.sh")
            .lines()
            .map(str::trim)
            .skip_while(|l| *l != case)
            .take_while(|l| *l != ";;");
        for l in lines {
            if l.contains(">\"$corpus/") {
                if l.ends_with(&format!(">\"$corpus/{name}\"")) {
                    return hex;
                }
                hex.clear();
            } else if !l.is_empty() && l.bytes().all(|b| b.is_ascii_hexdigit()) {
                hex.push_str(l);
            }
        }
        panic!("smoke.sh has no {case} seed {name}");
    }

    #[test]
    fn file_relay_reaches_the_window_and_a_full_ack() {
        use crate::file::{CHUNK, WINDOW};
        use crate::file_relay::{FILE_ACCEPT, FILE_CANCEL, FILE_CHUNK, FILE_OFFER};
        let id = 1;
        let offer = FileOffer {
            id,
            name: "a.txt".into(),
            size: 4 * WINDOW,
        };
        let start = [
            vec![1],
            op(0, FILE_OFFER, &offer.encode()),
            op(1, FILE_ACCEPT, &FileAccept { id, offset: None }.encode()),
        ]
        .concat();
        // Op 5 with an even type byte: the upload's next chunk, from the client; op 6: the agent's ack.
        let next = op(5, FILE_OFFER, &[]);
        let ack = op(6, FILE_OFFER, &[]);
        let full = usize::try_from(WINDOW).unwrap() / CHUNK;
        assert_eq!(full, 24);
        let chunks = |a: &[Action]| {
            a.iter()
                .filter(|a| matches!(a, Action::ToAgent(FILE_CHUNK, _)))
                .count()
        };
        let cancel = |to_client: bool| {
            let b = FileCancel {
                id,
                reason: crate::file::SEQUENCE.into(),
            }
            .encode();
            if to_client {
                Action::ToClient(FILE_CANCEL, b)
            } else {
                Action::ToAgent(FILE_CANCEL, b)
            }
        };
        // 24 chunks fill the window; the 25th is past it.
        let window = [start.clone(), next.repeat(full + 1)].concat();
        let seed = smoke_seed("file_relay)", "window");
        assert_eq!(seed, hex(&window), "smoke.sh's window seed");
        let a = relay_ops(&window);
        assert_eq!(chunks(&a), full, "{a:?}");
        assert!(
            a.contains(&cancel(true)) && a.contains(&cancel(false)),
            "{a:?}"
        );
        // An ack of all 24 chunks reaches the client and opens the window for 24 more.
        let acked = [start, next.repeat(full), ack, next.repeat(full)].concat();
        let a = relay_ops(&acked);
        let offset = Some(WINDOW);
        let to_client = FileAccept { id, offset }.encode();
        assert!(
            a.contains(&Action::ToClient(FILE_ACCEPT, to_client)),
            "{a:?}"
        );
        assert_eq!(chunks(&a), 2 * full, "{a:?}");
        assert!(
            !a.iter()
                .any(|a| matches!(a, Action::ToClient(FILE_CANCEL, _)))
        );
    }

    #[test]
    fn file_relay_runs_an_upload_to_done() {
        use crate::control::Bstr;
        use crate::file_relay::{DONE, FILE_ACCEPT, FILE_CHUNK, FILE_DONE, FILE_OFFER};
        let sha256 = Bstr(vec![7; 32]);
        let (id, name) = (1, "a.txt".to_string());
        let offer = FileOffer {
            id,
            name: name.clone(),
            size: 1,
        };
        let chunk = FileChunk {
            id,
            offset: 0,
            data: Bstr(b"x".to_vec()),
        };
        let done = |name| FileDone {
            id,
            sha256: sha256.clone(),
            name,
        };
        // Offer, accept, a 1-byte chunk and done from the client; the receipt from the agent.
        let ops = [
            op(0, FILE_OFFER, &offer.encode()),
            op(1, FILE_ACCEPT, &FileAccept { id, offset: None }.encode()),
            op(0, FILE_CHUNK, &chunk.encode()),
            op(0, FILE_DONE, &done(None).encode()),
            op(1, FILE_DONE, &done(Some(name)).encode()),
        ];
        let ops = ops.concat();
        let on = [&[1][..], &ops].concat();
        let seed = smoke_seed("file_relay)", "upload");
        assert_eq!(seed, hex(&on), "smoke.sh's upload seed");
        let actions = relay_ops(&on);
        assert!(
            actions
                .iter()
                .any(|a| matches!(a, Action::Record(r) if r.outcome == DONE)),
            "{actions:?}"
        );
        // Transfers off: the same ops send nothing to the agent.
        let actions = relay_ops(&[&[0][..], &ops].concat());
        assert!(
            !actions.iter().any(|a| matches!(a, Action::ToAgent(..))),
            "{actions:?}"
        );
    }

    /// One `audio_ops` op of kind `kind`, with a time step of `step` × 10 ms.
    fn audio_op(kind: u8, body: &[u8], step: u8) -> Vec<u8> {
        let mut v = vec![kind];
        v.extend(u16::try_from(body.len()).unwrap().to_le_bytes());
        v.extend(body);
        v.push(step);
        v
    }

    /// An `audio` body at `seq` with the flags byte `flags` and a 3-byte payload.
    fn audio_body(seq: u64, flags: u8) -> Vec<u8> {
        let mut b = crate::audio::Audio {
            audio_seq: seq,
            capture_us: 1_000,
            codec: crate::audio::CODEC_OPUS,
            first: false,
            payload: &[1, 2, 3],
        }
        .encode();
        b[crate::audio::AUDIO_HEADER - 1] = flags;
        b
    }

    /// Switch on, an agent that can, an open epoch and the wish on, then `ops`.
    fn audio_run(ops: &[Vec<u8>]) -> Vec<u8> {
        [
            vec![3],
            audio_op(0, &[], 0),
            audio_op(3, &[], 0),
            ops.concat(),
        ]
        .concat()
    }

    #[test]
    fn audio_relay_runs_over_an_empty_input() {
        assert!(audio_ops(&[]).is_empty());
        audio_relay(&[]);
    }

    #[test]
    fn audio_relay_forwards_a_valid_run_within_the_rate() {
        use crate::audio::FLAG_FIRST;
        let next = audio_op(6, &[], 0);
        // A packet with every flag bit set, `audio_state` shed, 100 next packets in the same
        // second, `audio_state` capturing and a second's step, one more, a pause, one more.
        let run = audio_run(&[
            audio_op(4, &audio_body(1, 0xFF), 0),
            audio_op(5, &[2], 0),
            next.repeat(100),
            audio_op(5, &[1], 100),
            next.clone(),
            audio_op(1, &[], 0),
            next,
        ]);
        assert_eq!(
            smoke_seed("audio_relay)", "run"),
            hex(&run),
            "smoke.sh's run seed"
        );
        let out = audio_ops(&run);
        assert_eq!(out.len(), 103);
        assert_eq!(out[0], Outcome::Forward(audio_body(1, FLAG_FIRST)));
        assert!(out[1..100].iter().all(|o| matches!(o, Outcome::Forward(_))));
        // The 101st in the second; the next second; paused.
        assert_eq!(out[100], Outcome::Drop);
        assert!(matches!(out[101], Outcome::Forward(_)), "{:?}", out[101]);
        assert_eq!(out[102], Outcome::Drop);
        // The switch off, the agent still able: nothing forwards.
        let off = [&[2][..], &run[1..]].concat();
        let out = audio_ops(&off);
        assert_eq!(out.len(), 103);
        assert!(!out.iter().any(|o| matches!(o, Outcome::Forward(_))));
    }

    #[test]
    fn audio_relay_ends_on_a_non_increasing_seq() {
        let seq = audio_run(&[
            audio_op(4, &audio_body(5, 0), 0),
            audio_op(4, &audio_body(5, 0), 0),
        ]);
        assert_eq!(
            smoke_seed("audio_relay)", "seq"),
            hex(&seq),
            "smoke.sh's seq seed"
        );
        let out = audio_ops(&seq);
        let want = [
            Outcome::Forward(audio_body(5, 0)),
            Outcome::Fatal("audio_seq"),
        ];
        assert_eq!(out, want);
    }

    fn offer_body(id: u64, name: &str, size: u64) -> Vec<u8> {
        let name = name.into();
        FileOffer { id, name, size }.encode()
    }

    fn done_body(id: u64, name: Option<&str>) -> Vec<u8> {
        let sha256 = crate::control::Bstr(vec![7; 32]);
        let name = name.map(Into::into);
        FileDone { id, sha256, name }.encode()
    }

    #[test]
    fn relay_policy_allows_a_forwarded_upload() {
        use crate::file_relay::{FILE_DONE, FILE_OFFER};
        let sent = [
            Action::ToAgent(FILE_OFFER, offer_body(1, "a.txt", 1)),
            Action::ToAgent(FILE_DONE, done_body(1, None)),
            Action::ToClient(FILE_DONE, done_body(1, Some("a.txt"))),
            Action::ToClient(FILE_OFFER, offer_body(2, "b.txt", 1)),
        ];
        assert_eq!(relay_policy(true, &sent), Ok(()));
    }

    #[test]
    fn relay_policy_refuses_a_body_that_doesnt_decode() {
        use crate::file::CHUNK;
        use crate::file_relay::FILE_CHUNK;
        let data = crate::control::Bstr(vec![0; CHUNK + 1]);
        let big = FileChunk {
            id: 1,
            offset: 0,
            data,
        };
        let sent = [Action::ToAgent(FILE_CHUNK, big.encode())];
        assert_eq!(relay_policy(true, &sent), Err(UNDECODED));
        let sent = [Action::ToClient(0x0505, Vec::new())];
        assert_eq!(relay_policy(true, &sent), Err(UNDECODED));
    }

    #[test]
    fn relay_policy_refuses_an_offer_with_a_name_check_refuses() {
        use crate::file_relay::FILE_OFFER;
        let sent = [Action::ToAgent(FILE_OFFER, offer_body(1, "../a", 1))];
        assert_eq!(relay_policy(true, &sent), Err(OFFER_NAME));
    }

    #[test]
    fn relay_policy_refuses_an_offer_over_max_file() {
        use crate::file::MAX_FILE;
        use crate::file_relay::FILE_OFFER;
        let sent = [Action::ToClient(
            FILE_OFFER,
            offer_body(2, "a", MAX_FILE + 1),
        )];
        assert_eq!(relay_policy(true, &sent), Err(OFFER_SIZE));
    }

    #[test]
    fn relay_policy_refuses_an_even_offer_to_the_agent() {
        use crate::file_relay::FILE_OFFER;
        let sent = [Action::ToAgent(FILE_OFFER, offer_body(2, "a", 1))];
        assert_eq!(relay_policy(true, &sent), Err(AGENT_OFFER_EVEN));
    }

    #[test]
    fn relay_policy_refuses_an_odd_offer_to_the_client() {
        use crate::file_relay::FILE_OFFER;
        let sent = [Action::ToClient(FILE_OFFER, offer_body(1, "a", 1))];
        assert_eq!(relay_policy(true, &sent), Err(CLIENT_OFFER_ODD));
    }

    #[test]
    fn relay_policy_refuses_a_named_done_to_the_agent() {
        use crate::file_relay::FILE_DONE;
        let sent = [Action::ToAgent(FILE_DONE, done_body(1, Some("a")))];
        assert_eq!(relay_policy(true, &sent), Err(AGENT_DONE_NAME));
    }

    #[test]
    fn relay_policy_refuses_a_named_even_done_to_the_client() {
        use crate::file_relay::FILE_DONE;
        let sent = [Action::ToClient(FILE_DONE, done_body(2, Some("a")))];
        assert_eq!(relay_policy(true, &sent), Err(CLIENT_DONE_EVEN));
    }

    #[test]
    fn relay_policy_refuses_a_done_to_the_client_with_a_name_check_refuses() {
        use crate::file_relay::FILE_DONE;
        let sent = [Action::ToClient(FILE_DONE, done_body(1, Some("a/b")))];
        assert_eq!(relay_policy(true, &sent), Err(CLIENT_DONE_NAME));
    }

    #[test]
    fn relay_policy_refuses_all_but_cancel_to_the_client_with_transfers_off() {
        use crate::file_relay::{FILE_ACCEPT, FILE_CANCEL};
        let cancel = FileCancel {
            id: 1,
            reason: "denied".into(),
        }
        .encode();
        let accept = FileAccept {
            id: 2,
            offset: None,
        }
        .encode();
        let ok = [Action::ToClient(FILE_CANCEL, cancel.clone())];
        assert_eq!(relay_policy(false, &ok), Ok(()));
        let sent = [Action::ToAgent(FILE_CANCEL, cancel)];
        assert_eq!(relay_policy(false, &sent), Err(OFF));
        let sent = [Action::ToClient(FILE_ACCEPT, accept)];
        assert_eq!(relay_policy(false, &sent), Err(OFF));
    }

    fn cancel_to(to_client: bool, id: u64, reason: &str) -> Action {
        use crate::file_relay::FILE_CANCEL;
        let reason = reason.into();
        let b = FileCancel { id, reason }.encode();
        if to_client {
            Action::ToClient(FILE_CANCEL, b)
        } else {
            Action::ToAgent(FILE_CANCEL, b)
        }
    }

    #[test]
    fn sequence_refuses_another_cancel_shape() {
        use crate::file_relay::{FILE_CANCEL, FILE_OFFER};
        let mut s = Sequence::default();
        let offer = [Action::ToAgent(FILE_OFFER, offer_body(1, "a", 1))];
        assert_eq!(s.op(Origin::Client(FILE_OFFER), &offer), Ok(()));
        // Back to the client in a client op other than an offer.
        let back = [cancel_to(true, 1, "sequence")];
        assert_eq!(s.op(Origin::Client(FILE_CHUNK), &back), Err(CANCEL_SHAPE));
        // To one side only in a tick, and two to one side.
        let one = [cancel_to(false, 1, "timeout")];
        assert_eq!(s.op(Origin::Tick, &one), Err(CANCEL_SHAPE));
        let two = [cancel_to(false, 1, "io"), cancel_to(false, 1, "io")];
        assert_eq!(s.op(Origin::Client(FILE_CANCEL), &two), Err(CANCEL_SHAPE));
        // The agent's cancel goes on to the client, not back to the agent.
        let to_agent = [cancel_to(false, 1, "exists")];
        assert_eq!(
            s.op(Origin::Agent(FILE_CANCEL), &to_agent),
            Err(CANCEL_SHAPE)
        );
    }

    #[test]
    fn sequence_refuses_a_cancel_naming_nothing() {
        use crate::file_relay::{FILE_CANCEL, FILE_DONE, FILE_OFFER};
        let mut s = Sequence::default();
        let both = [cancel_to(true, 2, "busy"), cancel_to(false, 2, "busy")];
        assert_eq!(s.op(Origin::Tick, &both), Err(CANCEL_NOTHING));
        // A live offer the client hasn't accepted: its cancel isn't forwarded.
        let offer = [Action::ToClient(FILE_OFFER, offer_body(2, "a", 0))];
        assert_eq!(s.op(Origin::Agent(FILE_OFFER), &offer), Ok(()));
        let to_agent = [cancel_to(false, 2, "cancelled")];
        assert_eq!(
            s.op(Origin::Client(FILE_CANCEL), &to_agent),
            Err(CANCEL_NOTHING)
        );
        // A download's receipt leaves its offer live, for the agent to withdraw once.
        let accept = FileAccept {
            id: 2,
            offset: None,
        }
        .encode();
        let down = [
            Action::ToAgent(FILE_ACCEPT, accept),
            Action::ToClient(FILE_DONE, done_body(2, None)),
            Action::ToAgent(FILE_DONE, done_body(2, None)),
        ];
        assert_eq!(s.op(Origin::Client(FILE_ACCEPT), &down), Ok(()));
        let withdraw = [cancel_to(true, 2, "gone")];
        assert_eq!(s.op(Origin::Agent(FILE_CANCEL), &withdraw), Ok(()));
        assert_eq!(
            s.op(Origin::Agent(FILE_CANCEL), &withdraw),
            Err(CANCEL_NOTHING)
        );
        // An upload's receipt ends it, as a detach ends a pending one.
        let up = [Action::ToAgent(FILE_OFFER, offer_body(1, "a", 0))];
        assert_eq!(s.op(Origin::Client(FILE_OFFER), &up), Ok(()));
        assert_eq!(fwd(&mut s, false, FILE_ACCEPT, accept_body(1)), Ok(()));
        assert_eq!(fwd(&mut s, true, FILE_DONE, done_body(1, None)), Ok(()));
        let receipt = [Action::ToClient(FILE_DONE, done_body(1, Some("a")))];
        assert_eq!(s.op(Origin::Agent(FILE_DONE), &receipt), Ok(()));
        let refused = [cancel_to(true, 1, "exists")];
        assert_eq!(
            s.op(Origin::Agent(FILE_CANCEL), &refused),
            Err(CANCEL_NOTHING)
        );
        assert_eq!(s.op(Origin::Client(FILE_OFFER), &up), Ok(()));
        assert_eq!(s.op(Origin::Detach, &[]), Ok(()));
        assert_eq!(
            s.op(Origin::Agent(FILE_CANCEL), &refused),
            Err(CANCEL_NOTHING)
        );
    }

    /// One op forwarding `ty` with `body` one way, as its other side's message.
    fn fwd(s: &mut Sequence, to_agent: bool, ty: u16, body: Vec<u8>) -> Result<(), &'static str> {
        if to_agent {
            s.op(Origin::Client(ty), &[Action::ToAgent(ty, body)])
        } else {
            s.op(Origin::Agent(ty), &[Action::ToClient(ty, body)])
        }
    }

    fn accept_body(id: u64) -> Vec<u8> {
        FileAccept { id, offset: None }.encode()
    }

    fn chunk_body(id: u64) -> Vec<u8> {
        let data = Bstr(vec![0; 1]);
        FileChunk {
            id,
            offset: 0,
            data,
        }
        .encode()
    }

    /// The upload 1, accepted, and the download of the live offer 2, in flight.
    fn both_in_flight() -> Sequence {
        use crate::file_relay::FILE_OFFER;
        let mut s = Sequence::default();
        let ops = [
            (true, FILE_OFFER, offer_body(1, "a", 1)),
            (false, FILE_ACCEPT, accept_body(1)),
            (false, FILE_OFFER, offer_body(2, "b", 1)),
            (true, FILE_ACCEPT, accept_body(2)),
        ];
        for (to_agent, ty, b) in ops {
            assert_eq!(fwd(&mut s, to_agent, ty, b), Ok(()));
        }
        s
    }

    #[test]
    fn sequence_refuses_an_offer_to_the_agent_while_an_upload_is_live() {
        use crate::file_relay::FILE_OFFER;
        let mut s = Sequence::default();
        assert_eq!(fwd(&mut s, true, FILE_OFFER, offer_body(1, "a", 1)), Ok(()));
        // Pending, then in flight.
        let second = || offer_body(3, "b", 1);
        assert_eq!(fwd(&mut s, true, FILE_OFFER, second()), Err(OFFER_BUSY));
        assert_eq!(fwd(&mut s, false, FILE_ACCEPT, accept_body(1)), Ok(()));
        assert_eq!(fwd(&mut s, true, FILE_OFFER, second()), Err(OFFER_BUSY));
    }

    #[test]
    fn sequence_refuses_an_offer_to_the_client_for_a_live_id() {
        use crate::file_relay::FILE_OFFER;
        let mut s = Sequence::default();
        let offer = || offer_body(2, "a", 1);
        assert_eq!(fwd(&mut s, false, FILE_OFFER, offer()), Ok(()));
        assert_eq!(fwd(&mut s, false, FILE_OFFER, offer()), Err(OFFER_LIVE));
        // Downloading it, it is still live.
        assert_eq!(fwd(&mut s, true, FILE_ACCEPT, accept_body(2)), Ok(()));
        assert_eq!(fwd(&mut s, false, FILE_OFFER, offer()), Err(OFFER_LIVE));
    }

    #[test]
    fn sequence_refuses_a_message_for_no_transfer() {
        use crate::file_relay::{FILE_DONE, FILE_OFFER};
        let mut s = Sequence::default();
        let none = [
            (false, FILE_ACCEPT, accept_body(1)),
            (true, FILE_CHUNK, chunk_body(1)),
            (true, FILE_DONE, done_body(1, None)),
            (false, FILE_CHUNK, chunk_body(2)),
            (false, FILE_DONE, done_body(2, None)),
            // An accept to the agent names no live offer.
            (true, FILE_ACCEPT, accept_body(2)),
        ];
        for (to_agent, ty, b) in none.clone() {
            assert_eq!(fwd(&mut s, to_agent, ty, b), Err(NO_TRANSFER), "{ty:#x}");
        }
        // A live offer, not accepted, has nothing in flight.
        assert_eq!(
            fwd(&mut s, false, FILE_OFFER, offer_body(2, "a", 1)),
            Ok(())
        );
        let chunk = || chunk_body(2);
        assert_eq!(fwd(&mut s, false, FILE_CHUNK, chunk()), Err(NO_TRANSFER));
        // A second live offer can't start while the first downloads.
        assert_eq!(
            fwd(&mut s, false, FILE_OFFER, offer_body(4, "b", 1)),
            Ok(())
        );
        assert_eq!(fwd(&mut s, true, FILE_ACCEPT, accept_body(2)), Ok(()));
        let busy = fwd(&mut s, true, FILE_ACCEPT, accept_body(4));
        assert_eq!(busy, Err(NO_TRANSFER));
        // After a cancel, nothing names either id until a new offer or accept starts it.
        let mut s = both_in_flight();
        let cancels = [1, 2].map(|id| {
            [
                cancel_to(true, id, "timeout"),
                cancel_to(false, id, "timeout"),
            ]
        });
        assert_eq!(s.op(Origin::Tick, &cancels.concat()), Ok(()));
        for (to_agent, ty, b) in none.into_iter().take(5) {
            assert_eq!(fwd(&mut s, to_agent, ty, b), Err(NO_TRANSFER), "{ty:#x}");
        }
    }

    #[test]
    fn sequence_refuses_a_chunk_or_accept_the_wrong_way() {
        let mut s = both_in_flight();
        // The upload's chunks go to the agent and its accepts to the client; the download's the
        // other way.
        let wrong = [
            (false, FILE_CHUNK, chunk_body(1)),
            (true, FILE_ACCEPT, accept_body(1)),
            (true, FILE_CHUNK, chunk_body(2)),
            (false, FILE_ACCEPT, accept_body(2)),
        ];
        for (to_agent, ty, b) in wrong {
            assert_eq!(fwd(&mut s, to_agent, ty, b), Err(WRONG_WAY), "{ty:#x}");
        }
    }

    #[test]
    fn sequence_refuses_a_chunk_or_done_before_the_accept() {
        use crate::file_relay::{FILE_DONE, FILE_OFFER};
        let mut s = Sequence::default();
        assert_eq!(fwd(&mut s, true, FILE_OFFER, offer_body(1, "a", 1)), Ok(()));
        let chunk = fwd(&mut s, true, FILE_CHUNK, chunk_body(1));
        assert_eq!(chunk, Err(BEFORE_ACCEPT));
        let done = fwd(&mut s, true, FILE_DONE, done_body(1, None));
        assert_eq!(done, Err(BEFORE_ACCEPT));
    }

    #[test]
    fn sequence_passes_a_second_upload_and_a_live_offer_downloaded_twice() {
        use crate::file_relay::{FILE_DONE, FILE_OFFER};
        let mut s = Sequence::default();
        let upload = [
            (true, FILE_OFFER, offer_body(1, "a", 1)),
            (false, FILE_ACCEPT, accept_body(1)),
            (true, FILE_CHUNK, chunk_body(1)),
            (true, FILE_DONE, done_body(1, None)),
            (false, FILE_DONE, done_body(1, Some("a"))),
        ];
        let download = [
            (true, FILE_ACCEPT, accept_body(2)),
            (false, FILE_CHUNK, chunk_body(2)),
            (false, FILE_DONE, done_body(2, None)),
            (true, FILE_DONE, done_body(2, None)),
        ];
        assert_eq!(
            fwd(&mut s, false, FILE_OFFER, offer_body(2, "b", 1)),
            Ok(())
        );
        for (to_agent, ty, b) in [upload.clone(), upload].concat() {
            assert_eq!(fwd(&mut s, to_agent, ty, b), Ok(()), "{ty:#x}");
        }
        for (to_agent, ty, b) in [download.clone(), download].concat() {
            assert_eq!(fwd(&mut s, to_agent, ty, b), Ok(()), "{ty:#x}");
        }
    }

    fn ack_body(id: u64, offset: u64) -> Vec<u8> {
        let offset = Some(offset);
        FileAccept { id, offset }.encode()
    }

    fn chunk_at(id: u64, offset: u64, len: usize) -> Vec<u8> {
        let data = Bstr(vec![0; len]);
        FileChunk { id, offset, data }.encode()
    }

    /// The upload 1 of `size` bytes, offered and accepted.
    fn accepted_upload(size: u64) -> Sequence {
        use crate::file_relay::FILE_OFFER;
        let mut s = Sequence::default();
        let offer = offer_body(1, "a", size);
        assert_eq!(fwd(&mut s, true, FILE_OFFER, offer), Ok(()));
        assert_eq!(fwd(&mut s, false, FILE_ACCEPT, accept_body(1)), Ok(()));
        s
    }

    #[test]
    fn sequence_refuses_a_first_accept_with_an_offset() {
        use crate::file_relay::FILE_OFFER;
        let mut s = Sequence::default();
        assert_eq!(fwd(&mut s, true, FILE_OFFER, offer_body(1, "a", 9)), Ok(()));
        let accept = fwd(&mut s, false, FILE_ACCEPT, ack_body(1, 1));
        assert_eq!(accept, Err(FIRST_ACCEPT));
        // A download's first accept, and an offset 0 passes.
        let mut s = Sequence::default();
        assert_eq!(
            fwd(&mut s, false, FILE_OFFER, offer_body(2, "a", 9)),
            Ok(())
        );
        let accept = fwd(&mut s, true, FILE_ACCEPT, ack_body(2, 1));
        assert_eq!(accept, Err(FIRST_ACCEPT));
        let mut s = Sequence::default();
        assert_eq!(
            fwd(&mut s, false, FILE_OFFER, offer_body(2, "a", 9)),
            Ok(())
        );
        assert_eq!(fwd(&mut s, true, FILE_ACCEPT, ack_body(2, 0)), Ok(()));
    }

    #[test]
    fn sequence_refuses_a_chunk_at_another_offset() {
        let mut s = accepted_upload(2 * CHUNK as u64);
        let chunk = fwd(&mut s, true, FILE_CHUNK, chunk_at(1, 1, CHUNK));
        assert_eq!(chunk, Err(CHUNK_OFFSET));
        assert_eq!(fwd(&mut s, true, FILE_CHUNK, chunk_at(1, 0, CHUNK)), Ok(()));
        let again = fwd(&mut s, true, FILE_CHUNK, chunk_at(1, 0, CHUNK));
        assert_eq!(again, Err(CHUNK_OFFSET));
    }

    #[test]
    fn sequence_refuses_a_short_chunk_not_ending_at_size() {
        let mut s = accepted_upload(2);
        let chunk = fwd(&mut s, true, FILE_CHUNK, chunk_at(1, 0, 1));
        assert_eq!(chunk, Err(CHUNK_SHORT));
        assert_eq!(fwd(&mut s, true, FILE_CHUNK, chunk_at(1, 0, 2)), Ok(()));
    }

    #[test]
    fn sequence_refuses_a_chunk_past_size() {
        let mut s = accepted_upload(1);
        let chunk = fwd(&mut s, true, FILE_CHUNK, chunk_at(1, 0, CHUNK));
        assert_eq!(chunk, Err(CHUNK_PAST));
    }

    #[test]
    fn sequence_refuses_a_chunk_past_the_window() {
        use crate::file::WINDOW;
        let mut s = accepted_upload(2 * WINDOW);
        let chunk = |s: &mut Sequence, offset| fwd(s, true, FILE_CHUNK, chunk_at(1, offset, CHUNK));
        let full = WINDOW / CHUNK as u64;
        for n in 0..full {
            assert_eq!(chunk(&mut s, n * CHUNK as u64), Ok(()), "{n}");
        }
        assert_eq!(chunk(&mut s, WINDOW), Err(CHUNK_WINDOW));
        // The agent's ack, forwarded to the client, opens the window.
        let ack = ack_body(1, CHUNK as u64);
        assert_eq!(fwd(&mut s, false, FILE_ACCEPT, ack), Ok(()));
        assert_eq!(chunk(&mut s, WINDOW), Ok(()));
    }

    #[test]
    fn sequence_refuses_an_ack_that_doesnt_advance_or_passes_the_bytes_sent() {
        use crate::file_relay::FILE_OFFER;
        // A download: the client's acks go to the agent.
        let mut s = Sequence::default();
        let size = 2 * CHUNK as u64;
        assert_eq!(
            fwd(&mut s, false, FILE_OFFER, offer_body(2, "a", size)),
            Ok(())
        );
        assert_eq!(fwd(&mut s, true, FILE_ACCEPT, accept_body(2)), Ok(()));
        assert_eq!(
            fwd(&mut s, false, FILE_CHUNK, chunk_at(2, 0, CHUNK)),
            Ok(())
        );
        let ack = |s: &mut Sequence, offset| fwd(s, true, FILE_ACCEPT, ack_body(2, offset));
        assert_eq!(ack(&mut s, 0), Err(ACK_STILL));
        assert_eq!(ack(&mut s, CHUNK as u64 + 1), Err(ACK_PAST));
        assert_eq!(ack(&mut s, CHUNK as u64), Ok(()));
        assert_eq!(ack(&mut s, CHUNK as u64), Err(ACK_STILL));
    }

    #[test]
    fn sequence_refuses_a_file_done_before_size_or_twice() {
        use crate::file_relay::FILE_DONE;
        let mut s = accepted_upload(1);
        let done = |s: &mut Sequence| fwd(s, true, FILE_DONE, done_body(1, None));
        assert_eq!(done(&mut s), Err(DONE_EARLY));
        assert_eq!(fwd(&mut s, true, FILE_CHUNK, chunk_at(1, 0, 1)), Ok(()));
        assert_eq!(done(&mut s), Ok(()));
        assert_eq!(done(&mut s), Err(DONE_TWICE));
    }

    #[test]
    fn sequence_refuses_a_receipt_before_the_senders_file_done() {
        use crate::file_relay::FILE_DONE;
        let mut s = accepted_upload(1);
        assert_eq!(fwd(&mut s, true, FILE_CHUNK, chunk_at(1, 0, 1)), Ok(()));
        let receipt = fwd(&mut s, false, FILE_DONE, done_body(1, Some("a")));
        assert_eq!(receipt, Err(RECEIPT_EARLY));
    }

    #[test]
    fn sequence_passes_a_0_byte_upload() {
        use crate::file_relay::FILE_DONE;
        let mut s = accepted_upload(0);
        assert_eq!(fwd(&mut s, true, FILE_DONE, done_body(1, None)), Ok(()));
        let receipt = fwd(&mut s, false, FILE_DONE, done_body(1, Some("a")));
        assert_eq!(receipt, Ok(()));
    }

    #[test]
    fn relay_ops_holds_the_sequence_over_every_cancel_shape() {
        use crate::file::{BAD_NAME, BUSY, CANCELLED, DENIED, EXISTS, MAX_FILE};
        use crate::file::{SEQUENCE, TIMEOUT, TOO_LARGE};
        use crate::file_relay::{FILE_CANCEL, FILE_OFFER};
        let run =
            |on: u8, ops: &[&[Vec<u8>]]| relay_ops(&[vec![on], ops.concat().concat()].concat());
        let accept = |id| FileAccept { id, offset: None }.encode();
        let cancel = |id, r: &str| {
            let reason = r.into();
            FileCancel { id, reason }.encode()
        };
        let size = 2 * CHUNK as u64;
        let up = [
            op(0, FILE_OFFER, &offer_body(1, "a.txt", size)),
            op(1, FILE_ACCEPT, &accept(1)),
        ];
        let offers = [
            op(1, FILE_OFFER, &offer_body(2, "b.txt", 1)),
            op(1, FILE_OFFER, &offer_body(4, "c.txt", 1)),
        ];
        let both = |a: &[Action], id, r| {
            let ok = a.contains(&cancel_to(true, id, r)) && a.contains(&cancel_to(false, id, r));
            assert!(ok, "{id} {r}: {a:?}");
        };
        let only = |a: &[Action], to_client, id, r| {
            let ok = a.contains(&cancel_to(to_client, id, r))
                && !a.contains(&cancel_to(!to_client, id, r));
            assert!(ok, "{id} {r}: {a:?}");
        };
        // A chunk short of CHUNK that doesn't end at `size`: `sequence` to both sides.
        let data = Bstr(vec![0; 1]);
        let short = FileChunk {
            id: 1,
            offset: 0,
            data,
        }
        .encode();
        both(&run(1, &[&up, &[op(0, FILE_CHUNK, &short)]]), 1, SEQUENCE);
        // A duplicate client offer is refused `busy` back to the client; the upload goes on.
        let dup = op(0, FILE_OFFER, &offer_body(1, "a.txt", size));
        let a = run(1, &[&up, &[dup, op(5, FILE_OFFER, &[])]]);
        only(&a, true, 1, BUSY);
        let chunk = a
            .iter()
            .position(|a| matches!(a, Action::ToAgent(FILE_CHUNK, _)));
        assert!(
            chunk > a.iter().position(|a| *a == cancel_to(true, 1, BUSY)),
            "{a:?}"
        );
        // Offers refused back to the client.
        let bad = op(0, FILE_OFFER, &offer_body(3, "../a", 1));
        let big = op(0, FILE_OFFER, &offer_body(5, "a.txt", MAX_FILE + 1));
        let a = run(1, &[&[bad, big]]);
        only(&a, true, 3, BAD_NAME);
        only(&a, true, 5, TOO_LARGE);
        only(&run(0, &[&up]), true, 1, DENIED);
        // A client accept of a second live offer while the first downloads: `busy` to both sides.
        let accepts = [
            op(0, FILE_ACCEPT, &accept(2)),
            op(0, FILE_ACCEPT, &accept(4)),
        ];
        both(&run(1, &[&offers, &accepts]), 4, BUSY);
        // The agent withdraws one offer, then cancels the other's download.
        let a = run(
            1,
            &[
                &offers,
                &[op(1, FILE_CANCEL, &cancel(4, CANCELLED))],
                &[op(0, FILE_ACCEPT, &accept(2))],
                &[op(1, FILE_CANCEL, &cancel(2, CANCELLED))],
            ],
        );
        only(&a, true, 4, CANCELLED);
        only(&a, true, 2, CANCELLED);
        // An upload and a download stall: one tick, then 60 s, then a tick that cancels both.
        let mut wait = op(3, FILE_OFFER, &[]);
        *wait.last_mut().unwrap() = 240;
        let tick = op(3, FILE_OFFER, &[]);
        let a = run(1, &[&up, &offers[..1], &accepts[..1], &[wait, tick]]);
        both(&a, 1, TIMEOUT);
        both(&a, 2, TIMEOUT);
        // After a detach the ids are free again: the offers are forwarded, the upload refused.
        let detach = op(4, FILE_OFFER, &[]);
        let refuse = op(1, FILE_CANCEL, &cancel(1, EXISTS));
        let a = run(
            1,
            &[
                &up[..1],
                &offers[..1],
                &[detach],
                &up[..1],
                &offers[..1],
                &[refuse],
            ],
        );
        let n = |to_agent: bool| {
            let o = |a: &&Action| match a {
                Action::ToAgent(FILE_OFFER, _) => to_agent,
                Action::ToClient(FILE_OFFER, _) => !to_agent,
                _ => false,
            };
            a.iter().filter(o).count()
        };
        assert_eq!((n(true), n(false)), (2, 2), "{a:?}");
        only(&a, true, 1, EXISTS);
    }

    #[test]
    fn control_bodies_call_every_control_type() {
        let me = include_str!("fuzzing.rs");
        let missing: Vec<&str> = [
            include_str!("control.rs"),
            include_str!("file.rs"),
            include_str!("audio.rs"),
        ]
        .iter()
        .flat_map(|src| src.lines())
        .filter_map(|l| l.strip_prefix("impl Control for "))
        .map(|l| l.split([' ', '{']).next().unwrap())
        .filter(|t| !me.contains(&format!("control_fixed_point::<{t}>(data)")))
        .collect();
        assert!(
            missing.is_empty(),
            "control_bodies doesn't call {missing:?}"
        );
    }

    #[test]
    fn control_bodies_reach_ctl_fixed_points() {
        // ctl.rs's golden vectors: status request, and the error response.
        let req = decode_hex("a1 62 6f 70 66 73 74 61 74 75 73");
        assert!(Request::decode(&req).is_ok());
        control_bodies(&req);
        let resp = decode_hex(
            "a2 62 6f 70 65 65 72 72 6f 72 67 6d 65 73 73 61 67 65 6f \
             6e 6f 20 73 75 63 68 20 73 65 73 73 69 6f 6e",
        );
        assert!(Response::decode(&resp).is_ok());
        control_bodies(&resp);
    }

    fn body_vector(name: &str) -> Vec<u8> {
        decode_hex(
            &fs::read_to_string(
                Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("tests/vectors/{name}.hex")),
            )
            .unwrap(),
        )
    }

    #[test]
    fn binary_bodies_reach_every_fixed_point_path() {
        use crate::{input, media, tiles};
        let v = body_vector("body_key");
        assert!(input::Key::decode(&v).is_ok());
        binary_bodies(&v);
        let v = body_vector("body_pointer_move");
        assert!(input::PointerMove::decode(&v).is_ok());
        binary_bodies(&v);
        let v = body_vector("body_pointer_button");
        assert!(input::PointerButton::decode(&v).is_ok());
        binary_bodies(&v);
        let v = body_vector("body_wheel");
        assert!(input::Wheel::decode(&v).is_ok());
        binary_bodies(&v);
        let v = body_vector("body_touch");
        assert!(input::Touch::decode(&v).is_ok());
        binary_bodies(&v);
        let v = body_vector("body_video_frame");
        assert!(media::VideoFrame::decode(&v).is_ok());
        binary_bodies(&v);
        let v = body_vector("body_frame_ack");
        assert!(media::FrameAck::decode(&v).is_ok());
        binary_bodies(&v);
        let v = body_vector("body_keyframe_request");
        assert!(media::KeyframeRequest::decode(&v).is_ok());
        binary_bodies(&v);
        let v = body_vector("body_backpressure");
        assert!(media::Backpressure::decode(&v).is_ok());
        binary_bodies(&v);
        let v = body_vector("body_tile");
        assert!(tiles::Tile::decode(&v).is_ok());
        binary_bodies(&v);
        let v = body_vector("body_audio");
        assert!(crate::audio::Audio::decode(&v).is_ok());
        binary_bodies(&v);
    }

    #[test]
    fn local_bodies_reach_every_fixed_point_path() {
        use crate::local::{
            Ack, CaptureReason, CaptureState, ClientAlive, LayoutReport, Monitor, Ready, Start,
            Started,
        };
        use crate::media::Codec;
        for base in [None, Some(4096)] {
            let start = Start {
                epoch: 1,
                codec: Codec::H264,
                max_bitrate_bps: 8_000_000,
                max_fps: 60,
                frame_seq_base: base,
                tile_seq_base: base,
                files: None,
            }
            .encode();
            assert!(Start::decode(&start).is_ok());
            local_bodies(&start);
        }
        for s in [
            CaptureState::Ok,
            CaptureState::Waiting(CaptureReason::Limit),
        ] {
            assert!(CaptureState::decode(&s.encode()).is_ok());
            local_bodies(&s.encode());
        }
        assert!(ClientAlive::decode(&[]).is_ok());
        local_bodies(&[]);
        let ready = Ready {
            proto: 1,
            codecs: vec![Codec::H264],
            audio: vec![],
        }
        .encode();
        assert!(Ready::decode(&ready).is_ok());
        local_bodies(&ready);
        let started = Started { epoch: 1 }.encode();
        assert!(Started::decode(&started).is_ok());
        local_bodies(&started);
        let monitors = vec![Monitor {
            id: 0,
            w: 1920,
            h: 1080,
            scale: 1.0,
            x: -5,
            y: 0,
        }];
        let layout = LayoutReport { monitors }.encode();
        assert!(LayoutReport::decode(&layout).is_ok());
        local_bodies(&layout);
        let ack = Ack {
            frame_seq: 1,
            client_decoded_us: 2,
            jdvd_recv_us: 3,
        }
        .encode();
        assert!(Ack::decode(&ack).is_ok());
        local_bodies(&ack);
    }

    /// smoke.sh's `stream_framer)` seeds, one a case of `stream_framing.json`: the flags byte,
    /// the first chunk's length less one (mod 64), then the chunks; each gives the case's result.
    #[test]
    fn stream_framer_seeds_give_the_shared_vectors() {
        use base64::{Engine, engine::general_purpose::STANDARD as B64};
        let v = include_str!("../tests/vectors/stream_framing.json");
        let v: serde_json::Value = serde_json::from_str(v).unwrap();
        let b64 = |s: &serde_json::Value| B64.decode(s.as_str().unwrap()).unwrap();
        let cases = v["cases"].as_array().unwrap();
        assert!(cases.len() >= 12);
        for c in cases {
            let name = c["name"].as_str().unwrap();
            let chunks: Vec<Vec<u8>> = c["chunks"].as_array().unwrap().iter().map(b64).collect();
            let flags = u8::from(c["dir"] == "server_to_client")
                | u8::from(c["mode"] == "bulk") << 1
                | u8::from(c["pre_auth"] == true) << 2;
            let seed = [
                vec![flags, ((chunks[0].len() + 63) % 64) as u8],
                chunks.concat(),
            ]
            .concat();
            stream_framer(&seed);
            let recv = if flags & 1 == 0 {
                FrameDir::ClientToServer
            } else {
                FrameDir::ServerToClient
            };
            let mode = if flags & 2 == 0 {
                StreamMode::Live
            } else {
                StreamMode::Bulk
            };
            let pre_auth = flags & 4 != 0;
            let mut f = StreamFramer::new(recv, mode, pre_auth);
            let chunk = usize::from(seed[1] % 64) + 1;
            let (out, err) = feed_framer(&mut f, recv, pre_auth, &seed[2..], chunk);
            let want: Vec<(Vec<u8>, bool)> = c["messages"]
                .as_array()
                .unwrap()
                .iter()
                .map(|m| (b64(&m["bytes"]), m["known"].as_bool().unwrap()))
                .collect();
            assert_eq!(out, want, "{name}");
            let err = err.map(|e| format!("{e:?}"));
            assert_eq!(err.as_deref(), c["error"].as_str(), "{name}");
        }
    }

    #[test]
    fn targets_match_fuzz_crate_bins() {
        let toml =
            fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/Cargo.toml"))
                .unwrap();
        let mut bins = Vec::new();
        let mut in_bin = false;
        for line in toml.lines().map(str::trim) {
            if line.starts_with('[') {
                in_bin = line == "[[bin]]";
            } else if in_bin && line.starts_with("name") {
                bins.push(line.split('"').nth(1).unwrap().to_string());
            }
        }
        let names: Vec<String> = TARGETS.iter().map(|(n, _)| n.to_string()).collect();
        assert_eq!(names, bins);
    }
}
