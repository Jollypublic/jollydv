//! The clipboard relay's checks (spec/protocol.md §4.1, §4.3; spec/local-channel.md §2, §3). No
//! I/O: the attach relay passes each message with `now` and whether the
//! agent's epoch is open, sends a [`Out::Forward`] body on, runs the rate windows on its
//! `next_deadline` and `on_deadline`, and calls `overflow` and `reset` (at each attach and detach).

use std::time::Duration;

use jdv_proto::control::{ClipData, ClipOffer, ClipRequest, Control, ErrorCode};
use tokio::time::Instant;

pub const OFFER: u16 = 0x0400;
pub const REQUEST: u16 = 0x0401;
pub const DATA: u16 = 0x0402;

/// The one MIME type v0.1 relays, and the form it is re-encoded to (protocol §4.3).
const MIME: &str = "text/plain;charset=utf-8";
/// The policy maximum for one clipboard transfer (protocol §4.1).
pub const MAX_TRANSFER: u64 = 16 << 20;
/// Messages a second, each direction (protocol §1.1).
pub const MAX_PER_SECOND: u32 = 50;
const WINDOW: Duration = Duration::from_secs(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Who {
    Client,
    Agent,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Out {
    /// Send this re-encoded body on.
    Forward(Vec<u8>),
    /// Stale, unrequested or not text: nothing is sent and nothing ends (local-channel §2).
    Drop,
    /// A body that does not decode: `bad_message` and close, or fatal (`ClipboardBody`).
    Body,
    /// Wrong parity, or a client over the rate: `bad_message` and close, or fatal (`Clipboard`).
    Bad,
    /// Over a cap or out of sequence (§4.1): the transfer is dropped; the client gets `error`.
    Error(ErrorCode),
}

/// A sender's live offer.
#[derive(Debug, Default)]
struct Live {
    id: u64,
    size: u64,
    /// Bytes relayed so far, the next `offset`.
    next: u64,
    requested: bool,
    done: bool,
}

/// One sender's live offer and its rate window (start, messages in it).
#[derive(Debug, Default)]
struct Side {
    live: Option<Live>,
    window: Option<(Instant, u32)>,
}

impl Side {
    /// Counts one message; true when it is over the cap.
    fn over_cap(&mut self, now: Instant) -> bool {
        self.expire(now);
        let (_, n) = self.window.get_or_insert((now, 0));
        *n += 1;
        *n > MAX_PER_SECOND
    }

    fn expire(&mut self, now: Instant) {
        if self.window.is_some_and(|(t, _)| now >= t + WINDOW) {
            self.window = None;
        }
    }
}

enum Msg {
    Offer(ClipOffer),
    Request(ClipRequest),
    Data(ClipData),
}

fn parse(ty: u16, body: &[u8]) -> Option<Msg> {
    match ty {
        OFFER => ClipOffer::decode(body).ok().map(Msg::Offer),
        REQUEST => ClipRequest::decode(body).ok().map(Msg::Request),
        DATA => ClipData::decode(body).ok().map(Msg::Data),
        _ => None,
    }
}

/// `text/plain`, any case or spacing, with the UTF-8 charset (quoted or not) or bare (US-ASCII,
/// a subset).
fn text(m: &str) -> bool {
    let m: String = m.chars().filter(|c| !c.is_whitespace()).collect();
    [MIME, "text/plain;charset=\"utf-8\"", "text/plain"]
        .iter()
        .any(|t| m.eq_ignore_ascii_case(t))
}

/// When `overflow` last printed its line, and how many it has not printed since.
#[derive(Debug, Default)]
struct Log {
    last: Option<Instant>,
    suppressed: u32,
}

#[derive(Debug, Default)]
pub struct Clipboard {
    client: Side,
    agent: Side,
    log: Log,
}

impl Clipboard {
    /// Forgets both offers and both rate windows: a new client starts with nothing in flight.
    /// The log's rate limit stays.
    pub fn reset(&mut self) {
        let log = std::mem::take(&mut self.log);
        *self = Clipboard {
            log,
            ..Clipboard::default()
        };
    }

    /// The client's bulk queue is full: the agent's transfer stops, its remaining messages find
    /// no live offer and are dropped, and the next offer replaces it (local-channel §2).
    pub fn overflow(&mut self, now: Instant) {
        if let Some(l) = self.dropped(now) {
            eprintln!("{l}");
        }
    }

    /// `overflow`'s work: its line, at most one a second; the next says how many were not.
    fn dropped(&mut self, now: Instant) -> Option<String> {
        self.agent.live.take()?;
        let log = &mut self.log;
        if log.last.is_some_and(|t| now < t + WINDOW) {
            log.suppressed += 1;
            return None;
        }
        log.last = Some(now);
        let more = match std::mem::take(&mut log.suppressed) {
            0 => String::new(),
            n => format!("; {n} more since the last line"),
        };
        Some(format!(
            "jdvd: clipboard transfer dropped (client queue full or agent over rate){more}"
        ))
    }

    /// The agent's request for the client's offer `id` was not sent on (the client's queue was
    /// full): it was never made, so the agent's retry is forwarded.
    pub fn unrequest(&mut self, id: u64) {
        if let Some(l) = self.client.live.as_mut().filter(|l| l.id == id) {
            l.requested = false;
        }
    }

    /// When the earliest rate window ends, if one is open (for the relay's `next_deadline`).
    pub fn next_deadline(&self) -> Option<Instant> {
        let ends = [&self.client, &self.agent].map(|s| s.window.map(|(t, _)| t + WINDOW));
        ends.into_iter().flatten().min()
    }

    /// Closes the rate windows that have ended (for the relay's `on_deadline`).
    pub fn on_deadline(&mut self, now: Instant) {
        self.client.expire(now);
        self.agent.expire(now);
    }

    fn side(&mut self, who: Who) -> &mut Side {
        match who {
            Who::Client => &mut self.client,
            Who::Agent => &mut self.agent,
        }
    }

    /// One clipboard message of type `ty` from `who`. `open` is whether the agent's epoch is
    /// open: the agent's messages outside it belonged to a client that has gone (local-channel
    /// §3), so after the fatal checks they are dropped without touching any state.
    pub fn handle(&mut self, who: Who, now: Instant, open: bool, ty: u16, body: &[u8]) -> Out {
        let Some(m) = parse(ty, body) else {
            return Out::Body;
        };
        // Parity first: an agent's odd offer is fatal whatever its rate or epoch.
        if let Msg::Offer(o) = &m
            && (o.id % 2 == 1) != (who == Who::Client)
        {
            return Out::Bad;
        }
        if who == Who::Agent && !open {
            return Out::Drop;
        }
        if self.side(who).over_cap(now) {
            if who == Who::Client {
                return Out::Bad; // protocol §1.1: `bad_message` and a close
            }
            self.overflow(now); // local-channel §2: dropped as in Overflow, clipboard
            return Out::Drop;
        }
        match m {
            Msg::Offer(o) => self.offer(who, o),
            Msg::Request(r) => self.request(who, r),
            Msg::Data(d) => self.data(who, d),
        }
    }

    /// A new offer replaces the sender's previous one, even one that is refused or not text.
    fn offer(&mut self, who: Who, o: ClipOffer) -> Out {
        let side = self.side(who);
        side.live = None;
        if !o.mime.iter().any(|m| text(m)) {
            return Out::Drop; // other types are ignored (protocol §4.3)
        }
        if o.size > MAX_TRANSFER {
            return Out::Error(ErrorCode::TooLarge);
        }
        side.live = Some(Live {
            id: o.id,
            size: o.size,
            ..Live::default()
        });
        let mime = vec![MIME.into()];
        Out::Forward(ClipOffer { mime, ..o }.encode())
    }

    /// A request names the other side's live offer, once, while it is still sending.
    fn request(&mut self, who: Who, r: ClipRequest) -> Out {
        let other = match who {
            Who::Client => &mut self.agent,
            Who::Agent => &mut self.client,
        };
        let Some(l) = other.live.as_mut().filter(|l| l.id == r.id) else {
            return Out::Drop;
        };
        if l.done || l.requested || !text(&r.mime) {
            return Out::Drop;
        }
        l.requested = true;
        let mime = MIME.into();
        Out::Forward(ClipRequest { mime, ..r }.encode())
    }

    /// Data names the sender's own live offer, from offset 0 and in sequence, within its `size`;
    /// `last` ends it at exactly `size`. A fault drops the transfer.
    fn data(&mut self, who: Who, d: ClipData) -> Out {
        let side = self.side(who);
        let Some(l) = side.live.as_mut().filter(|l| l.id == d.id && !l.done) else {
            return Out::Drop;
        };
        let end = d.offset.saturating_add(d.data.0.len() as u64);
        let fault = if d.offset != l.next {
            Some(ErrorCode::BadMessage) // out of sequence
        } else if end > l.size {
            Some(ErrorCode::TooLarge) // past the offer, whose size is within the cap
        } else if d.last && end != l.size {
            Some(ErrorCode::BadMessage) // ended short of the offer
        } else {
            None
        };
        if let Some(code) = fault {
            side.live = None;
            return Out::Error(code);
        }
        (l.next, l.done) = (end, d.last);
        // `paste` survives only on a client's last chunk (ADR-004 Amendment 1).
        let paste = d.paste.filter(|_| who == Who::Client && d.last);
        Out::Forward(ClipData { paste, ..d }.encode())
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use jdv_proto::control::Bstr;

    const C: Who = Who::Client;
    const A: Who = Who::Agent;

    pub(crate) fn offer(id: u64, size: u64) -> Vec<u8> {
        let mime = vec![MIME.to_string()];
        ClipOffer { id, mime, size }.encode()
    }
    pub(crate) fn req(id: u64) -> Vec<u8> {
        let mime = "text/plain".into();
        ClipRequest { id, mime }.encode()
    }
    pub(crate) fn data(id: u64, offset: u64, last: bool, n: usize) -> Vec<u8> {
        let data = Bstr(vec![b'x'; n]);
        ClipData {
            id,
            offset,
            last,
            data,
            paste: None,
        }
        .encode()
    }
    fn go(cb: &mut Clipboard, who: Who, ty: u16, body: &[u8]) -> Out {
        cb.handle(who, Instant::now(), true, ty, body)
    }
    fn ok(cb: &mut Clipboard, who: Who, ty: u16, body: &[u8]) {
        assert!(matches!(go(cb, who, ty, body), Out::Forward(_)));
    }
    fn no(cb: &mut Clipboard, who: Who, ty: u16, body: &[u8]) {
        assert_eq!(go(cb, who, ty, body), Out::Drop);
    }

    #[test]
    fn both_orders_both_ways_and_stale_messages_are_dropped() {
        for (who, other, id) in [(C, A, 1), (A, C, 2)] {
            let cb = &mut Clipboard::default();
            ok(cb, who, OFFER, &offer(id, 6));
            no(cb, who, REQUEST, &req(id)); // a request names the other side's offer
            no(cb, other, REQUEST, &req(id + 2)); // not live
            no(cb, other, DATA, &data(id, 0, false, 1)); // data names its sender's own
            ok(cb, other, REQUEST, &req(id));
            no(cb, other, REQUEST, &req(id)); // once: a second would restart it
            ok(cb, who, DATA, &data(id, 0, false, 4));
            ok(cb, who, DATA, &data(id, 4, true, 2));
            no(cb, who, DATA, &data(id, 6, true, 0)); // finished
        }
        // Unsolicited data, then a request for that finished transfer.
        let cb = &mut Clipboard::default();
        ok(cb, C, OFFER, &offer(1, 3));
        ok(cb, C, DATA, &data(1, 0, true, 3));
        no(cb, A, REQUEST, &req(1));
    }

    fn pasted(id: u64, offset: u64, last: bool, n: usize) -> Vec<u8> {
        let data = Bstr(vec![b'x'; n]);
        let paste = Some(true);
        let d = ClipData {
            id,
            offset,
            last,
            data,
            paste,
        };
        d.encode()
    }
    fn forwarded(out: Out) -> Option<bool> {
        let Out::Forward(b) = out else {
            panic!("not forwarded: {out:?}");
        };
        ClipData::decode(&b).unwrap().paste
    }

    #[test]
    fn paste_survives_only_on_a_clients_last_chunk() {
        let cb = &mut Clipboard::default();
        ok(cb, C, OFFER, &offer(1, 3));
        assert_eq!(
            forwarded(go(cb, C, DATA, &pasted(1, 0, true, 3))),
            Some(true)
        );
        ok(cb, C, OFFER, &offer(3, 4));
        assert_eq!(forwarded(go(cb, C, DATA, &pasted(3, 0, false, 2))), None);
        assert_eq!(
            forwarded(go(cb, C, DATA, &pasted(3, 2, true, 2))),
            Some(true)
        );
        ok(cb, A, OFFER, &offer(2, 2));
        assert_eq!(forwarded(go(cb, A, DATA, &pasted(2, 0, true, 2))), None);
    }

    #[test]
    fn a_non_boolean_paste_from_the_client_is_bad() {
        let cb = &mut Clipboard::default();
        ok(cb, C, OFFER, &offer(1, 1));
        let mut body = pasted(1, 0, true, 1);
        assert_eq!(body.pop(), Some(0xf5)); // `paste` is the last key; true -> integer 1
        body.push(0x01);
        assert_eq!(go(cb, C, DATA, &body), Out::Body);
    }

    #[test]
    fn a_new_offer_replaces_the_previous_transfer() {
        let cb = &mut Clipboard::default();
        ok(cb, C, OFFER, &offer(1, 10));
        ok(cb, C, DATA, &data(1, 0, false, 4));
        ok(cb, C, OFFER, &offer(3, 10));
        no(cb, C, DATA, &data(1, 4, false, 1));
        no(cb, A, REQUEST, &req(1));
        ok(cb, A, REQUEST, &req(3));
        ok(cb, C, DATA, &data(3, 0, false, 1));
        // An offer with no text replaces it too, and is not relayed.
        let png = ClipOffer {
            id: 5,
            mime: vec!["image/png".into()],
            size: 1,
        };
        no(cb, C, OFFER, &png.encode());
        no(cb, C, DATA, &data(3, 1, false, 1));
    }

    #[test]
    fn parity_is_checked_first_odd_from_the_client_even_from_the_agent() {
        let (cb, now) = (&mut Clipboard::default(), Instant::now());
        assert_eq!(go(cb, C, OFFER, &offer(2, 1)), Out::Bad);
        assert_eq!(go(cb, A, OFFER, &offer(1, 1)), Out::Bad);
        ok(cb, C, OFFER, &offer(1, 1));
        ok(cb, A, OFFER, &offer(2, 1));
        // Over the rate, an agent's odd offer is still fatal.
        for _ in 0..MAX_PER_SECOND {
            cb.handle(A, now, true, REQUEST, &req(9));
        }
        assert_eq!(cb.handle(A, now, true, OFFER, &offer(3, 1)), Out::Bad);
    }

    #[test]
    fn a_fault_is_an_error_that_drops_the_transfer_not_a_violation() {
        // Each fault, from either sender, is an `error`; the transfer is dropped and a new offer is taken.
        for (who, id) in [(C, 1), (A, 2)] {
            for (offset, n, last, code) in [
                (1, 1, false, ErrorCode::BadMessage), // a gap
                (0, 11, false, ErrorCode::TooLarge),  // past the size the offer declared
                (0, 9, true, ErrorCode::BadMessage),  // ended short of it
            ] {
                let cb = &mut Clipboard::default();
                ok(cb, who, OFFER, &offer(id, 10));
                let out = go(cb, who, DATA, &data(id, offset, last, n));
                assert_eq!(out, Out::Error(code));
                no(cb, who, DATA, &data(id, 0, false, 1)); // the transfer is gone
                ok(cb, who, OFFER, &offer(id + 2, 1));
            }
        }
    }

    #[test]
    fn the_cap_is_16_mib_and_an_offer_over_it_is_an_error_that_replaces() {
        let cb = &mut Clipboard::default();
        ok(cb, C, OFFER, &offer(1, MAX_TRANSFER));
        let big = offer(3, MAX_TRANSFER + 1);
        assert_eq!(go(cb, C, OFFER, &big), Out::Error(ErrorCode::TooLarge));
        no(cb, C, DATA, &data(1, 0, false, 1));
        // Exactly the cap goes through, 32 KiB at a time, a new second every 40 messages.
        let (t, step) = (Instant::now(), 32768u64);
        ok(cb, C, OFFER, &offer(5, MAX_TRANSFER));
        for i in 0..MAX_TRANSFER / step {
            let now = t + Duration::from_secs(i / 40);
            let d = data(5, i * step, (i + 1) * step == MAX_TRANSFER, step as usize);
            assert!(matches!(cb.handle(C, now, true, DATA, &d), Out::Forward(_)));
        }
    }

    #[test]
    fn only_text_plain_is_relayed_and_bodies_are_re_encoded() {
        let cb = &mut Clipboard::default();
        let mime = vec!["image/png".into(), "Text/Plain; charset=UTF-8".into()];
        let o = ClipOffer {
            id: 1,
            mime,
            size: 1,
        }
        .encode();
        let Out::Forward(b) = go(cb, C, OFFER, &o) else {
            panic!("a text offer is relayed");
        };
        assert_eq!(ClipOffer::decode(&b).unwrap().mime, [MIME]);
        let Out::Forward(b) = go(cb, A, REQUEST, &req(1)) else {
            panic!("the request is relayed");
        };
        assert_eq!(ClipRequest::decode(&b).unwrap().mime, MIME);
        for (ty, body) in [(OFFER, &[0xff][..]), (DATA, &[0xa0]), (0x0403, &[0xa0])] {
            assert_eq!(go(cb, C, ty, body), Out::Body);
        }
    }

    #[test]
    fn a_quoted_charset_in_any_case_is_text() {
        let cb = &mut Clipboard::default();
        let mime = vec!["text/plain; charset=\"UTF-8\"".into()];
        ok(
            cb,
            C,
            OFFER,
            &ClipOffer {
                id: 1,
                mime,
                size: 1,
            }
            .encode(),
        );
        let mime = "Text/Plain;Charset=\"utf-8\"".into();
        ok(cb, A, REQUEST, &ClipRequest { id: 1, mime }.encode());
    }

    #[test]
    fn a_request_not_sent_on_is_forgotten_and_its_retry_forwarded() {
        let cb = &mut Clipboard::default();
        ok(cb, C, OFFER, &offer(1, 3));
        ok(cb, A, REQUEST, &req(1));
        cb.unrequest(3); // another offer's: nothing changes
        no(cb, A, REQUEST, &req(1));
        cb.unrequest(1);
        ok(cb, A, REQUEST, &req(1));
        no(cb, A, REQUEST, &req(1));
    }

    #[test]
    fn the_overflow_line_is_printed_at_most_once_a_second_with_the_count() {
        let (cb, now) = (&mut Clipboard::default(), Instant::now());
        let mut lines = Vec::new();
        for i in 0..25 {
            cb.handle(A, now, true, OFFER, &offer(2 * i + 2, 1));
            lines.extend(cb.dropped(now));
        }
        assert_eq!(lines.len(), 1);
        assert!(!lines[0].contains("more"), "{}", lines[0]);
        cb.reset(); // an attach does not reopen the log
        let next = now + WINDOW;
        cb.handle(A, next, true, OFFER, &offer(60, 1));
        let line = cb.dropped(next).unwrap();
        assert!(line.ends_with("; 24 more since the last line"), "{line}");
        cb.handle(A, next, true, OFFER, &offer(62, 1));
        assert_eq!(cb.dropped(next), None);
    }

    #[test]
    fn the_agents_messages_outside_an_open_epoch_are_dropped_untouched() {
        // They belonged to a client that has gone.
        let (cb, now) = (&mut Clipboard::default(), Instant::now());
        ok(cb, A, OFFER, &offer(2, 10));
        ok(cb, C, OFFER, &offer(1, 10));
        for (ty, body) in [
            (OFFER, offer(4, 10)),
            (DATA, data(2, 0, false, 4)),
            (REQUEST, req(1)),
        ] {
            assert_eq!(cb.handle(A, now, false, ty, &body), Out::Drop);
        }
        // Nothing changed: offer 2 is live at offset 0, and offer 1 not yet requested.
        ok(cb, A, DATA, &data(2, 0, false, 4));
        ok(cb, A, REQUEST, &req(1));
        // The fatal checks still apply.
        assert_eq!(cb.handle(A, now, false, OFFER, &offer(3, 1)), Out::Bad);
        assert_eq!(cb.handle(A, now, false, DATA, &[0xff]), Out::Body);
    }

    #[test]
    fn the_rate_cap_per_direction_on_the_deadline() {
        let (cb, now) = (&mut Clipboard::default(), Instant::now());
        cb.handle(C, now, true, OFFER, &offer(1, 1000));
        for _ in 1..MAX_PER_SECOND {
            assert_eq!(cb.handle(C, now, true, REQUEST, &req(2)), Out::Drop);
        }
        // The agent's own window, opened a little later.
        let later = now + Duration::from_millis(1);
        let out = cb.handle(A, later, true, OFFER, &offer(2, 1));
        assert!(matches!(out, Out::Forward(_)));
        assert_eq!(cb.handle(C, now, true, REQUEST, &req(2)), Out::Bad);
        assert_eq!(cb.next_deadline(), Some(now + WINDOW));
        cb.on_deadline(now + WINDOW);
        assert_eq!(cb.next_deadline(), Some(later + WINDOW));
        ok(cb, C, DATA, &data(1, 0, false, 1));
        // The agent over the cap: its transfer is dropped as in Overflow, clipboard.
        let cb = &mut Clipboard::default();
        cb.handle(A, now, true, OFFER, &offer(2, 1000));
        for _ in 1..MAX_PER_SECOND {
            cb.handle(A, now, true, REQUEST, &req(9));
        }
        let d = data(2, 0, false, 1);
        assert_eq!(cb.handle(A, now, true, DATA, &d), Out::Drop);
        assert_eq!(cb.handle(A, now + WINDOW, true, DATA, &d), Out::Drop);
    }

    #[test]
    fn reset_and_overflow() {
        let cb = &mut Clipboard::default();
        ok(cb, C, OFFER, &offer(1, 10));
        ok(cb, A, OFFER, &offer(2, 10));
        ok(cb, A, DATA, &data(2, 0, false, 4));
        // Overflow stops the agent's transfer until its next offer; the client's is untouched.
        cb.overflow(Instant::now());
        no(cb, A, DATA, &data(2, 4, false, 4));
        ok(cb, C, DATA, &data(1, 0, false, 4));
        ok(cb, A, OFFER, &offer(4, 10));
        cb.reset();
        assert_eq!(cb.next_deadline(), None);
        no(cb, C, DATA, &data(1, 4, false, 1));
        no(cb, A, DATA, &data(4, 0, false, 1));
        no(cb, C, REQUEST, &req(4));
    }
}
