//! Clipboard bridge (spec/protocol.md §4.1, §4.3): a thread of its own
//! runs the `Reader` and the `Owner` and talks to agent_loop.rs through bounded channels only.

use std::collections::VecDeque;
use std::sync::mpsc::{Receiver, SyncSender, TryRecvError, TrySendError, sync_channel};
use std::time::Duration;

use jdv_proto::control::{Bstr, ClipData, ClipOffer, ClipRequest, Control};
use jdv_proto::message_type::{CLIPBOARD_DATA, CLIPBOARD_OFFER, CLIPBOARD_REQUEST};

use crate::io::Message;
#[cfg(unix)]
use crate::linux::clipboard::Reader;
#[cfg(unix)]
use crate::linux::clipboard_owner::Owner;

/// Largest clipboard text, in bytes (spec/protocol.md §4.1).
pub const MAX_TEXT: usize = 16 * 1024 * 1024;
pub const TEXT: &str = "text/plain;charset=utf-8";
// The type numbers' old names, for the files under `windows/` that still use them.
#[cfg(any(windows, test))]
pub use jdv_proto::message_type::{CLIPBOARD_DATA as CLIP_DATA, CLIPBOARD_OFFER as CLIP_OFFER};
/// Bytes of `data` in one `clip_data` (protocol §4's CDDL).
const CHUNK: usize = 32768;
/// Depth of each channel to and from agent_loop.rs.
pub(crate) const DEPTH: usize = 64;
/// Depth of the paste reports' channel (ADR-004 Amendment 1).
pub(crate) const REPORTS: usize = 4;
/// How long each X wait in the bridge loop may block.
pub(crate) const POLL: Duration = Duration::from_millis(10);

/// One message for jdvd: its type and body.
pub type Out = (u16, Vec<u8>);

/// The outcome of a `clip_data` marked `paste` (ADR-004 Amendment 1, local-channel §3.1): `owned`
/// once the agent owns CLIPBOARD with exactly that transfer's text.
#[derive(Clone, Copy, Debug)]
pub struct Pasted {
    pub id: u64,
    pub owned: bool,
}

/// The sender for jdvd's clipboard messages, the receiver of the bridge's, and its paste reports.
pub type Link = (SyncSender<Message>, Receiver<Out>, Receiver<Pasted>);

/// The protocol side, without X: offers, requests and data in both directions.
#[derive(Default)]
pub struct Clip {
    /// The last even id the agent used.
    last_id: u64,
    /// The agent's live offer and its text.
    local: Option<(u64, Vec<u8>)>,
    /// The offset to send next of the live offer, while its data is being sent.
    serving: Option<usize>,
    /// The client's live offer: id, declared size, bytes so far.
    remote: Option<(u64, u64, Vec<u8>)>,
    /// The id of the `clip_data` marked `paste` that the last `on_jdvd` handled.
    marked: Option<u64>,
    out: VecDeque<Out>,
}

impl Clip {
    /// A local copy: a new even id, which replaces the previous offer and ends its data.
    pub fn copy(&mut self, text: String) {
        self.last_id += 2;
        let (id, size) = (self.last_id, text.len() as u64);
        let mime = vec![TEXT.into()];
        self.out
            .push_back((CLIPBOARD_OFFER, ClipOffer { id, mime, size }.encode()));
        (self.local, self.serving) = (Some((id, text.into_bytes())), None);
    }

    /// One message from jdvd; the client's complete text, to be owned in X, on its `last`.
    pub fn on_jdvd(&mut self, m: &Message) -> Option<Vec<u8>> {
        self.marked = None;
        match m.ty.id {
            CLIPBOARD_OFFER => {
                let o = ClipOffer::decode(&m.body).ok().filter(|o| o.id % 2 == 1)?;
                self.remote = None; // a new offer replaces the previous one, text or not
                if o.mime.iter().any(|t| t == TEXT) && o.size <= MAX_TEXT as u64 {
                    let (id, mime) = (o.id, TEXT.into());
                    self.remote = Some((id, o.size, Vec::new()));
                    (self.out).push_back((CLIPBOARD_REQUEST, ClipRequest { id, mime }.encode()));
                }
            }
            CLIPBOARD_REQUEST => {
                let r = ClipRequest::decode(&m.body).ok()?;
                // One transfer in flight: a request while its data is being sent is ignored.
                let live = self.local.as_ref().is_some_and(|l| l.0 == r.id);
                if live && r.mime == TEXT && self.serving.is_none() {
                    self.serving = Some(0);
                }
            }
            CLIPBOARD_DATA => {
                let d = ClipData::decode(&m.body).ok()?;
                self.marked = (d.paste == Some(true)).then_some(d.id);
                // Data for another offer is dropped; the live transfer goes on.
                let (_, size, buf) = self.remote.as_mut().filter(|r| r.0 == d.id)?;
                let end = buf.len() as u64 + d.data.0.len() as u64;
                if d.offset != buf.len() as u64 || end > *size {
                    self.remote = None; // out of sequence or over the cap: dropped
                    return None;
                }
                buf.extend_from_slice(&d.data.0);
                if d.last {
                    return self.remote.take().map(|r| r.2);
                }
            }
            _ => {}
        }
        None
    }

    /// `on_jdvd`, with the text it completes handed to `own` (true once owned); a marked chunk
    /// gets its report, `owned: false` when it ends no transfer or `own` fails.
    pub(crate) fn deliver(
        &mut self,
        m: &Message,
        own: impl FnOnce(&[u8]) -> bool,
    ) -> Option<Pasted> {
        let owned = self.on_jdvd(m).is_some_and(|text| own(&text));
        self.marked.take().map(|id| Pasted { id, owned })
    }

    /// While nothing may cross (ADR-004 Amendment 2 rule 1): `m` is not taken, both transfers
    /// end, and a marked chunk is reported not owned.
    #[cfg(any(windows, test))]
    pub(crate) fn refuse(&mut self, m: Option<&Message>) -> Option<Pasted> {
        (self.remote, self.serving) = (None, None);
        let m = m.filter(|m| m.ty.id == CLIPBOARD_DATA)?;
        let d = ClipData::decode(&m.body).ok()?;
        (d.paste == Some(true)).then_some(Pasted {
            id: d.id,
            owned: false,
        })
    }

    /// Whether the live offer's data is being sent.
    #[cfg(any(windows, test))]
    pub(crate) fn serving(&self) -> bool {
        self.serving.is_some()
    }

    /// The next message for jdvd: offers and requests first, then the live offer's next chunk.
    fn next_out(&mut self) -> Option<Out> {
        if let Some(m) = self.out.pop_front() {
            return Some(m);
        }
        let ((id, text), at) = (self.local.as_ref()?, self.serving?);
        let end = text.len().min(at + CHUNK);
        let last = end == text.len();
        self.serving = (!last).then_some(end);
        Some((CLIPBOARD_DATA, chunk(*id, at as u64, last, &text[at..end])))
    }

    /// Hands messages to `tx` until it is full; false once agent_loop.rs has gone.
    pub(crate) fn feed(&mut self, tx: &SyncSender<Out>) -> bool {
        while let Some(m) = self.next_out() {
            match tx.try_send(m) {
                Ok(()) => {}
                Err(TrySendError::Full(m)) => {
                    self.out.push_front(m);
                    return true;
                }
                Err(TrySendError::Disconnected(_)) => return false,
            }
        }
        true
    }
}

/// A `clip_data` body.
fn chunk(id: u64, offset: u64, last: bool, data: &[u8]) -> Vec<u8> {
    let data = Bstr(data.to_vec());
    ClipData {
        id,
        offset,
        last,
        data,
        paste: None,
    }
    .encode()
}

/// Connects the `Reader` and `Owner` to `display` and starts the bridge thread.
#[cfg(unix)]
pub fn spawn(display: Option<&str>) -> Result<Link, String> {
    let (reader, owner) = (Reader::connect(display)?, Owner::connect(display)?);
    let (to_bridge, inbox) = sync_channel(DEPTH);
    let (outbox, from_bridge) = sync_channel(DEPTH);
    let (reports, pasted) = sync_channel(REPORTS);
    std::thread::spawn(move || {
        if let Err(e) = run(reader, owner, &inbox, &outbox, &reports) {
            eprintln!("jdv-agent: clipboard stopped: {e}");
        }
    });
    Ok((to_bridge, from_bridge, pasted))
}

#[cfg(unix)]
fn run(
    mut reader: Reader,
    mut owner: Owner,
    inbox: &Receiver<Message>,
    outbox: &SyncSender<Out>,
    reports: &SyncSender<Pasted>,
) -> Result<(), String> {
    let mut clip = Clip::default();
    loop {
        loop {
            let m = match inbox.try_recv() {
                Ok(m) => m,
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => return Ok(()),
            };
            let report = clip.deliver(&m, |text| match owner.own(text) {
                Ok(own) => {
                    reader.set_own(Some(own)); // so the paste is not offered back
                    true
                }
                Err(e) => {
                    eprintln!("jdv-agent: client clipboard not owned: {e}");
                    false
                }
            });
            if let Some(p) = report {
                // Full or gone: dropped, never waited for; agent_loop.rs's 2 s ends the hold.
                let _ = reports.try_send(p);
            }
        }
        owner.pump(POLL)?;
        if let Some(text) = reader.next(POLL)? {
            clip.copy(text);
        }
        if !clip.feed(outbox) {
            return Ok(());
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use jdv_proto::local_channel::{self, LocalDirection};

    fn msg(id: u16, body: Vec<u8>) -> Message {
        let ty = local_channel::table(LocalDirection::JdvdToAgent)
            .iter()
            .find(|t| t.id == id);
        Message {
            ty: ty.unwrap(),
            body,
        }
    }
    pub(crate) fn offer(id: u64, size: u64) -> Message {
        let mime = vec!["text/html".into(), TEXT.into()];
        msg(CLIPBOARD_OFFER, ClipOffer { id, mime, size }.encode())
    }
    pub(crate) fn request(id: u64) -> Message {
        let mime = TEXT.into();
        msg(CLIPBOARD_REQUEST, ClipRequest { id, mime }.encode())
    }
    pub(crate) fn data(id: u64, offset: u64, last: bool, d: &[u8]) -> Message {
        msg(CLIPBOARD_DATA, chunk(id, offset, last, d))
    }
    /// A `clip_data` marked `paste` (ADR-004 Amendment 1).
    pub(crate) fn marked(id: u64, offset: u64, last: bool, d: &[u8]) -> Message {
        let (data, paste) = (Bstr(d.to_vec()), Some(true));
        let d = ClipData {
            id,
            offset,
            last,
            data,
            paste,
        };
        msg(CLIPBOARD_DATA, d.encode())
    }
    fn drain(c: &mut Clip) -> Vec<Out> {
        std::iter::from_fn(|| c.next_out()).collect()
    }

    /// A repeated `clip_request` must not queue a second copy from offset 0.
    #[test]
    fn a_repeated_request_never_restarts_the_transfer() {
        let mut c = Clip::default();
        let text = "copied ✓".repeat(10_000);
        c.copy(text.clone());
        let got = drain(&mut c);
        let o = ClipOffer::decode(&got[0].1).unwrap();
        assert_eq!((got.len(), o.id % 2, o.size), (1, 0, 100_000));
        assert_eq!(o.mime, [TEXT]);
        c.on_jdvd(&request(o.id));
        let mut chunks = vec![c.next_out().unwrap()];
        c.on_jdvd(&request(o.id));
        chunks.extend(drain(&mut c));
        let mut got = Vec::new();
        for (i, (ty, b)) in chunks.iter().enumerate() {
            let d = ClipData::decode(b).unwrap();
            let want = (
                CLIPBOARD_DATA,
                o.id,
                got.len() as u64,
                i == chunks.len() - 1,
            );
            assert_eq!((*ty, d.id, d.offset, d.last), want);
            got.extend(d.data.0);
        }
        assert_eq!((chunks.len(), &got[..]), (4, text.as_bytes()));
        // A request for a replaced offer gets nothing.
        c.copy("new".into());
        c.on_jdvd(&request(o.id));
        assert_eq!(drain(&mut c).len(), 1, "the new offer only");
    }

    #[test]
    fn wrong_parity_replaced_out_of_sequence_and_over_cap_are_dropped() {
        let mut c = Clip::default();
        // An even id from jdvd is ignored: no request, and its data is not taken.
        c.on_jdvd(&offer(2, 2));
        assert!(drain(&mut c).is_empty());
        assert_eq!(c.on_jdvd(&data(2, 0, true, b"hi")), None);
        // A replaced offer's data is dropped; the new one's is taken, unsolicited from offset 0.
        c.on_jdvd(&offer(1, 2));
        c.on_jdvd(&offer(3, 2));
        assert_eq!(drain(&mut c).len(), 2, "a request for each");
        assert_eq!(c.on_jdvd(&data(1, 0, true, b"hi")), None);
        assert_eq!(c.on_jdvd(&data(3, 0, true, b"ok")), Some(b"ok".to_vec()));
        // An out-of-sequence offset drops the transfer, and the right one after it too.
        c.on_jdvd(&offer(5, 4));
        assert_eq!(c.on_jdvd(&data(5, 0, false, b"ab")), None);
        assert_eq!(c.on_jdvd(&data(5, 3, true, b"cd")), None);
        assert_eq!(c.on_jdvd(&data(5, 2, true, b"cd")), None);
        // Over 16 MiB: an offer that says so gets no request, and data past the cap is dropped.
        drain(&mut c);
        c.on_jdvd(&offer(7, MAX_TEXT as u64 + 1));
        assert!(drain(&mut c).is_empty());
        c.on_jdvd(&offer(9, MAX_TEXT as u64));
        let chunk = vec![b'x'; CHUNK];
        for at in (0..MAX_TEXT).step_by(CHUNK) {
            assert_eq!(c.on_jdvd(&data(9, at as u64, false, &chunk)), None);
        }
        assert_eq!(c.on_jdvd(&data(9, MAX_TEXT as u64, true, b"x")), None);
        assert!(c.remote.is_none(), "the transfer is dropped");
    }

    /// A marked last chunk is reported owned only when `own` takes its text.
    #[test]
    fn a_marked_last_chunk_reports_whether_it_was_owned() {
        let mut c = Clip::default();
        for ok in [true, false] {
            c.on_jdvd(&offer(1, 4));
            assert!(c.deliver(&data(1, 0, false, b"ab"), |_| panic!()).is_none());
            let mut got = Vec::new();
            let p = c.deliver(&marked(1, 2, true, b"cd"), |t| {
                got.extend(t);
                ok
            });
            let p = p.unwrap();
            assert_eq!((p.id, p.owned, &got[..]), (1, ok, &b"abcd"[..]));
        }
    }

    #[test]
    fn an_unmarked_last_chunk_reports_nothing() {
        let mut c = Clip::default();
        c.on_jdvd(&offer(3, 2));
        let mut owned: Vec<u8> = Vec::new();
        let own = |t: &[u8]| {
            owned.extend(t);
            true
        };
        assert!(c.deliver(&data(3, 0, true, b"ok"), own).is_none());
        assert_eq!(owned, b"ok", "its text is still owned");
    }

    /// A marked chunk that ends no transfer is reported not owned, and nothing is owned.
    #[test]
    fn a_marked_chunk_ending_no_transfer_reports_not_owned() {
        let mut c = Clip::default();
        let not_owned = |c: &mut Clip, m: &Message| {
            let p = c.deliver(m, |_| panic!("owned")).unwrap();
            assert_eq!((p.id, p.owned), (5, false));
        };
        c.on_jdvd(&offer(5, 4));
        c.on_jdvd(&data(5, 0, false, b"ab"));
        not_owned(&mut c, &marked(5, 3, true, b"cd")); // out of sequence
        not_owned(&mut c, &marked(5, 2, true, b"cd")); // no live offer any more
        c.on_jdvd(&offer(5, 4));
        not_owned(&mut c, &marked(5, 0, true, b"abcde")); // past the size
    }

    /// On a private Xvfb: the report comes once a plain X client can paste the text.
    #[cfg(unix)]
    #[test]
    fn a_marked_paste_is_reported_once_owned_in_x() {
        use crate::linux::clipboard::{Reader, tests::start_xvfb, window};
        use x11rb::protocol::Event;
        use x11rb::protocol::xproto::{AtomEnum, ConnectionExt as _, EventMask};
        let Some((_xvfb, name)) = start_xvfb() else {
            return;
        };
        let (to_bridge, _from_bridge, pasted) = spawn(Some(&name)).unwrap();
        let text = "pasted ✓";
        to_bridge.send(offer(1, text.len() as u64)).unwrap();
        to_bridge.send(marked(1, 0, true, text.as_bytes())).unwrap();
        let p = pasted.recv_timeout(Duration::from_secs(1)).unwrap();
        assert_eq!((p.id, p.owned), (1, true));

        let (conn, screen) = x11rb::connect(Some(&name)).unwrap();
        let (win, [clipboard, utf8, _, prop]) = window(&conn, screen, EventMask::NO_EVENT).unwrap();
        let c = conn.convert_selection(win, clipboard, utf8, prop, x11rb::CURRENT_TIME);
        c.unwrap();
        let end = std::time::Instant::now() + Duration::from_secs(2);
        let n = loop {
            match Reader::wait_event(&conn, end).unwrap() {
                Some(Event::SelectionNotify(n)) => break n,
                Some(_) => {}
                None => panic!("no SelectionNotify"),
            }
        };
        assert_ne!(n.property, x11rb::NONE, "refused");
        let g = conn.get_property(true, win, prop, AtomEnum::ANY, 0, 1 << 16);
        let r = g.unwrap().reply().unwrap();
        assert_eq!((r.type_, &r.value[..]), (utf8, text.as_bytes()));
    }
}
