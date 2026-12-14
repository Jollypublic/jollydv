//! Framed messages out of a stream's bytes, for WebTransport (spec/protocol.md §1 "On
//! WebTransport"). Pure: the caller feeds what it read and
//! takes whole messages. The browser's framer passes the same `tests/vectors/stream_framing.json`.

use crate::header::{HEADER_LEN, Header, HeaderError};
use crate::registry::Direction;

/// Most bytes a framer takes in all before `auth_done` (protocol §1).
pub const PRE_AUTH_BYTES: usize = 64;
/// Largest first `length` before `auth_done`: one header and its body fit in 64 bytes.
pub const PRE_AUTH_FIRST_LEN: u32 = (PRE_AUTH_BYTES - HEADER_LEN) as u32;

/// Which channels a stream carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamMode {
    /// The live stream: channels 0 to 3 and 7, in any mix.
    Live,
    /// A bulk stream: its first message binds it to channel 4 or 5, and every later one must
    /// be on that channel.
    Bulk,
}

/// Reassembles one stream's messages, holding at most one header and one body within the
/// channel's limit (64 bytes in all before `auth_done`). A refusal is final.
#[derive(Debug)]
pub struct StreamFramer {
    recv: Direction,
    mode: StreamMode,
    pre_auth: bool,
    /// Bytes taken in all.
    taken: usize,
    bound: Option<u8>,
    hdr: [u8; HEADER_LEN],
    hdr_len: usize,
    /// The accepted header, whether its type is known, and the body so far.
    msg: Option<(Header, bool, Vec<u8>)>,
    failed: Option<HeaderError>,
}

impl StreamFramer {
    /// A framer for messages sent in direction `recv` (on jdvd, `Direction::ClientToServer`).
    pub fn new(recv: Direction, mode: StreamMode, pre_auth: bool) -> Self {
        StreamFramer {
            recv,
            mode,
            pre_auth,
            taken: 0,
            bound: None,
            hdr: [0; HEADER_LEN],
            hdr_len: 0,
            msg: None,
            failed: None,
        }
    }

    /// Takes bytes from `data` and returns how many. It stops after one whole message, takes
    /// nothing while that message waits for `take`, and before `auth_done` never takes past
    /// 64 bytes in all. A header is checked before any byte of its body is buffered.
    pub fn push(&mut self, data: &[u8]) -> Result<usize, HeaderError> {
        if let Some(e) = self.failed {
            return Err(e);
        }
        let mut used = 0;
        while !self.ready() {
            let want = match &self.msg {
                None => HEADER_LEN - self.hdr_len,
                Some((h, _, body)) => h.length as usize - body.len(),
            };
            let room = if self.pre_auth {
                PRE_AUTH_BYTES - self.taken
            } else {
                usize::MAX
            };
            let n = want.min(data.len() - used).min(room);
            if n == 0 {
                break;
            }
            let bytes = &data[used..used + n];
            used += n;
            self.taken = self.taken.saturating_add(n);
            match &mut self.msg {
                Some((_, _, body)) => body.extend_from_slice(bytes),
                None => {
                    self.hdr[self.hdr_len..self.hdr_len + n].copy_from_slice(bytes);
                    self.hdr_len += n;
                    if self.hdr_len == HEADER_LEN {
                        self.hdr_len = 0;
                        self.accept().inspect_err(|&e| self.failed = Some(e))?;
                    }
                }
            }
        }
        Ok(used)
    }

    /// Checks a whole header against the stream's channels and protocol §1.1, then makes room
    /// for its body.
    fn accept(&mut self) -> Result<(), HeaderError> {
        let h = Header::decode(&self.hdr)?;
        let on_stream = match (self.mode, self.bound) {
            // Channel 7 from a client meets its body limit of 0 in `validate`.
            (StreamMode::Live, _) => matches!(h.channel, 0..=3 | 7),
            (StreamMode::Bulk, None) => matches!(h.channel, 4 | 5),
            (StreamMode::Bulk, Some(c)) => h.channel == c,
        };
        if !on_stream {
            return Err(HeaderError::BadChannel);
        }
        // The stream's first header is the one that ends at its byte 8.
        if self.pre_auth && self.taken == HEADER_LEN && h.length > PRE_AUTH_FIRST_LEN {
            return Err(HeaderError::TooLarge);
        }
        // No extension is negotiated on WebTransport, so channels 16 to 255 are refused.
        let known = h.validate(self.recv, None)?.is_some();
        if self.mode == StreamMode::Bulk {
            self.bound = Some(h.channel);
        }
        let mut cap = h.length as usize;
        if self.pre_auth {
            cap = cap.min(PRE_AUTH_BYTES - self.taken);
        }
        self.msg = Some((h, known, Vec::with_capacity(cap)));
        Ok(())
    }

    fn ready(&self) -> bool {
        matches!(&self.msg, Some((h, _, body)) if body.len() == h.length as usize)
    }

    /// The whole message, if there is one: its header, whether its type is known, its body.
    pub fn take(&mut self) -> Option<(Header, bool, Vec<u8>)> {
        if self.ready() { self.msg.take() } else { None }
    }

    /// Lifts the 64-byte pre-auth cap.
    pub fn auth_done(&mut self) {
        self.pre_auth = false;
        if let Some((h, _, body)) = &mut self.msg {
            body.reserve_exact(h.length as usize - body.len());
        }
    }

    /// The channel a bulk framer is bound to, once its first header is accepted.
    pub fn channel(&self) -> Option<u8> {
        self.bound
    }

    /// The bytes held: a partial header, or a whole header and the body so far.
    pub fn held(&self) -> usize {
        self.msg
            .as_ref()
            .map_or(self.hdr_len, |(_, _, b)| HEADER_LEN + b.len())
    }
}

#[cfg(test)]
mod tests;
