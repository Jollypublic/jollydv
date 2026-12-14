//! The clipboard relay's checks (spec/protocol.md §4.1, §4.3; spec/local-channel.md §2, §3). No
//! I/O: the attach relay passes each message with `now` and whether the agent's epoch is open,
//! sends a [`ClipboardVerdict::Forward`] body on, runs the rate windows on its `next_deadline`
//! and `on_deadline`, and calls `overflow` and `reset` (at each attach and detach).

use std::time::Duration;

use jdv_proto::control::{ClipboardData, ClipboardOffer, ClipboardRequest, Control, ErrorCode};
use jdv_proto::line_throttle::LineThrottle;
use jdv_proto::message_type;
use jdv_proto::rate_window::RateWindow;
use tokio::time::Instant;

use crate::agent_relay::ChannelError;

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
pub enum ClipboardVerdict {
    /// Send this re-encoded body on.
    Forward(Vec<u8>),
    /// Stale, unrequested or not text: nothing is sent and nothing ends (local-channel §2).
    Drop,
    /// The client's body does not decode, its offer has the wrong parity, or it is over the rate: `bad_message`
    /// and close.
    BadMessage,
    /// The agent's body does not decode (`ChannelError::ClipboardBody`) or its offer has the wrong parity
    /// (`ChannelError::Clipboard`): fatal.
    Fatal(ChannelError),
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

/// One sender's live offer and its rate window.
#[derive(Debug)]
struct Side {
    live: Option<Live>,
    window: RateWindow<std::time::Instant>,
}

impl Default for Side {
    fn default() -> Self {
        Side {
            live: None,
            window: RateWindow::with_length(MAX_PER_SECOND, WINDOW),
        }
    }
}

impl Side {
    /// Counts one message; true when it is over the cap.
    fn over_cap(&mut self, now: Instant) -> bool {
        self.window.is_over_cap(now.into_std())
    }

    /// Closes the rate window if it has ended at `now`.
    fn expire(&mut self, now: Instant) {
        if self.window.has_ended(now.into_std()) {
            self.window = RateWindow::with_length(MAX_PER_SECOND, WINDOW);
        }
    }
}

enum Msg {
    Offer(ClipboardOffer),
    Request(ClipboardRequest),
    Data(ClipboardData),
}

fn parse(ty: u16, body: &[u8]) -> Option<Msg> {
    match ty {
        message_type::CLIPBOARD_OFFER => ClipboardOffer::decode(body).ok().map(Msg::Offer),
        message_type::CLIPBOARD_REQUEST => ClipboardRequest::decode(body).ok().map(Msg::Request),
        message_type::CLIPBOARD_DATA => ClipboardData::decode(body).ok().map(Msg::Data),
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

#[derive(Debug)]
pub struct Clipboard {
    client: Side,
    agent: Side,
    /// `overflow`'s line, at most one a second, and how many it has not printed since.
    log: LineThrottle<std::time::Instant>,
}

impl Default for Clipboard {
    fn default() -> Self {
        Clipboard {
            client: Side::default(),
            agent: Side::default(),
            log: LineThrottle::new(WINDOW),
        }
    }
}

impl Clipboard {
    /// Forgets both offers and both rate windows: a new client starts with nothing in flight.
    /// The log's rate limit stays.
    pub fn reset(&mut self) {
        *self = Clipboard {
            log: self.log,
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
        let more = match self.log.first_then_count(now.into_std())? {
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
        let ends = [&self.client, &self.agent].map(|s| s.window.ends_at().map(Instant::from_std));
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
    pub fn handle(
        &mut self,
        who: Who,
        now: Instant,
        open: bool,
        ty: u16,
        body: &[u8],
    ) -> ClipboardVerdict {
        // The client's fault is `bad_message`; the agent's is fatal, and says which check failed.
        let refused = |fatal| match who {
            Who::Client => ClipboardVerdict::BadMessage,
            Who::Agent => ClipboardVerdict::Fatal(fatal),
        };
        let Some(m) = parse(ty, body) else {
            return refused(ChannelError::ClipboardBody);
        };
        // Parity first: an agent's odd offer is fatal whatever its rate or epoch.
        if let Msg::Offer(o) = &m
            && (o.id % 2 == 1) != (who == Who::Client)
        {
            return refused(ChannelError::Clipboard);
        }
        if who == Who::Agent && !open {
            return ClipboardVerdict::Drop;
        }
        if self.side(who).over_cap(now) {
            if who == Who::Client {
                return ClipboardVerdict::BadMessage; // protocol §1.1: `bad_message` and a close
            }
            self.overflow(now); // local-channel §2: dropped as in Overflow, clipboard
            return ClipboardVerdict::Drop;
        }
        match m {
            Msg::Offer(o) => self.offer(who, o),
            Msg::Request(r) => self.request(who, r),
            Msg::Data(d) => self.data(who, d),
        }
    }

    /// A new offer replaces the sender's previous one, even one that is refused or not text.
    fn offer(&mut self, who: Who, o: ClipboardOffer) -> ClipboardVerdict {
        let side = self.side(who);
        side.live = None;
        if !o.mime.iter().any(|m| text(m)) {
            return ClipboardVerdict::Drop; // other types are ignored (protocol §4.3)
        }
        if o.size > MAX_TRANSFER {
            return ClipboardVerdict::Error(ErrorCode::TooLarge);
        }
        side.live = Some(Live {
            id: o.id,
            size: o.size,
            ..Live::default()
        });
        let mime = vec![MIME.into()];
        ClipboardVerdict::Forward(ClipboardOffer { mime, ..o }.encode())
    }

    /// A request names the other side's live offer, once, while it is still sending.
    fn request(&mut self, who: Who, r: ClipboardRequest) -> ClipboardVerdict {
        let other = match who {
            Who::Client => &mut self.agent,
            Who::Agent => &mut self.client,
        };
        let Some(l) = other.live.as_mut().filter(|l| l.id == r.id) else {
            return ClipboardVerdict::Drop;
        };
        if l.done || l.requested || !text(&r.mime) {
            return ClipboardVerdict::Drop;
        }
        l.requested = true;
        let mime = MIME.into();
        ClipboardVerdict::Forward(ClipboardRequest { mime, ..r }.encode())
    }

    /// Data names the sender's own live offer, from offset 0 and in sequence, within its `size`;
    /// `last` ends it at exactly `size`. A fault drops the transfer.
    fn data(&mut self, who: Who, d: ClipboardData) -> ClipboardVerdict {
        let side = self.side(who);
        let Some(l) = side.live.as_mut().filter(|l| l.id == d.id && !l.done) else {
            return ClipboardVerdict::Drop;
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
            return ClipboardVerdict::Error(code);
        }
        (l.next, l.done) = (end, d.last);
        // `paste` survives only on a client's last chunk (ADR-004 Amendment 1).
        let paste = d.paste.filter(|_| who == Who::Client && d.last);
        ClipboardVerdict::Forward(ClipboardData { paste, ..d }.encode())
    }
}

#[cfg(test)]
pub(crate) mod tests;
