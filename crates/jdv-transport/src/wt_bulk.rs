//! WebTransport transport: the bulk streams' reader and the stream rules.
//! `wt.rs`'s `recv` polls the live stream first, then these, only after
//! `auth_done`, and under its pause rule.

use std::future::pending;

use jdv_proto::registry::Direction;
use jdv_proto::stream::{StreamFramer, StreamMode};
use wtransport::error::StreamReadError;
use wtransport::{Connection, RecvStream};

use crate::wt::READ_BUF;
use crate::{Incoming, TransportError};

/// WebTransport unidirectional streams a client may open: one per bulk channel, 4 and 5
/// (2 in all). quinn's limit of 6 also counts HTTP/3's control and QPACK streams, which
/// `wtransport` consumes, so the transport counts its own.
pub const BULK_STREAMS: usize = 2;

/// One bulk stream: its framer, and the bytes read from it that the framer has not taken yet
/// (`buf[start..end]`).
pub(crate) struct Reader {
    stream: RecvStream,
    pub(crate) framer: StreamFramer,
    buf: Box<[u8]>,
    pub(crate) start: usize,
    pub(crate) end: usize,
}

/// The bulk streams of one session: a fixed array of two readers, never a map.
#[derive(Default)]
pub(crate) struct Bulk {
    pub(crate) readers: [Option<Reader>; BULK_STREAMS],
    /// The reader looked at first next time, so the two take turns.
    turn: usize,
}

/// A stream rule broken: the connection ends as `BadMessage`.
fn violation(what: &str) -> TransportError {
    TransportError::WebSocket(what.into())
}

impl Bulk {
    /// The next whole message among the bytes already read, the two streams taking turns.
    /// A stream that binds to the channel the other is bound to is refused at its header.
    pub(crate) fn take(&mut self) -> Result<Option<Incoming>, TransportError> {
        for k in 0..BULK_STREAMS {
            let i = (self.turn + k) % BULK_STREAMS;
            let [a, b] = &mut self.readers;
            let (Some(r), other) = (if i == 0 { (a, b) } else { (b, a) }) else {
                continue;
            };
            if r.start == r.end {
                continue;
            }
            r.start += r.framer.push(&r.buf[r.start..r.end])?;
            let bound = r.framer.channel();
            if bound.is_some() && other.as_ref().and_then(|o| o.framer.channel()) == bound {
                return Err(violation("second stream for a bulk channel"));
            }
            if let Some((header, known, body)) = r.framer.take() {
                self.turn = (i + 1) % BULK_STREAMS;
                return Ok(Some(Incoming {
                    header,
                    known,
                    body,
                }));
            }
        }
        Ok(None)
    }

    /// Waits for a new unidirectional stream or for bytes on one; `Ok(false)` when the
    /// connection is gone. Cancel-safe: what it accepted or read is stored before it returns.
    pub(crate) async fn wait(&mut self, conn: &Connection) -> Result<bool, TransportError> {
        let [a, b] = &mut self.readers;
        let stream = tokio::select! {
            s = conn.accept_uni() => s,
            r = fill(a) => return r,
            r = fill(b) => return r,
        };
        let Ok(stream) = stream else {
            return Ok(false);
        };
        let Some(slot) = self.readers.iter_mut().find(|r| r.is_none()) else {
            return Err(violation("third unidirectional stream"));
        };
        *slot = Some(Reader {
            stream,
            framer: StreamFramer::new(Direction::ClientToServer, StreamMode::Bulk, false),
            buf: vec![0; READ_BUF].into_boxed_slice(),
            start: 0,
            end: 0,
        });
        Ok(true)
    }
}

/// Reads into an empty reader's buffer; waits forever for no reader or one still holding bytes.
async fn fill(slot: &mut Option<Reader>) -> Result<bool, TransportError> {
    let Some(r) = slot.as_mut().filter(|r| r.start == r.end) else {
        return pending().await;
    };
    match r.stream.read(&mut r.buf).await {
        Ok(Some(n)) => {
            (r.start, r.end) = (0, n);
            Ok(true)
        }
        // A client never ends a bulk stream while the session is open.
        Ok(None) => Err(violation("bulk stream finished")),
        Err(StreamReadError::Reset(_)) => Err(violation("bulk stream reset")),
        Err(StreamReadError::NotConnected) => Ok(false),
        Err(e) => Err(TransportError::WebSocket(e.to_string())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::CloseReason;
    use crate::wt::WtTransport;
    use crate::wt::tests::{LONG, Live, WAIT, auth, fill_control, key, live, next, next_msg};
    use jdv_proto::header::HeaderError;
    use jdv_proto::testing::message;
    use tokio::time::{Instant, sleep, timeout};
    use wtransport::{SendStream, VarInt};

    fn clip(n: usize) -> Vec<u8> {
        message(0x0400, &vec![0xa0; n])
    }

    fn file(n: usize) -> Vec<u8> {
        message(0x0502, &vec![0xa0; n])
    }

    /// A transport past `auth_done`.
    async fn authed() -> Live {
        let mut l = live(&auth()).await;
        assert_eq!(next_msg(&mut l.t).await, auth());
        l.t.auth_done();
        l
    }

    /// A unidirectional stream from the client, with `first` written on it.
    async fn uni(c: &Connection, first: &[u8]) -> SendStream {
        let mut s = timeout(LONG, async { c.open_uni().await.unwrap().await })
            .await
            .unwrap()
            .unwrap();
        s.write_all(first).await.unwrap();
        s
    }

    fn bad(r: Result<Option<Incoming>, TransportError>, t: &WtTransport) {
        assert!(matches!(r, Err(TransportError::WebSocket(_))), "{r:?}");
        assert_eq!(t.close_reason(), Some(CloseReason::BadMessage));
    }

    #[tokio::test]
    async fn bulk_stream_binds_to_its_channel() {
        let mut l = authed().await;
        let mut s4 = uni(&l.c, &clip(1)).await;
        assert_eq!(next_msg(&mut l.t).await, clip(1));
        let _s5 = uni(&l.c, &file(2)).await;
        assert_eq!(next_msg(&mut l.t).await, file(2));
        s4.write_all(&clip(3)).await.unwrap();
        assert_eq!(next_msg(&mut l.t).await, clip(3));
        let bound =
            l.t.bulk
                .readers
                .each_ref()
                .map(|r| r.as_ref()?.framer.channel());
        assert_eq!(bound, [Some(4), Some(5)]);
        assert_eq!(l.t.close_reason(), None);
    }

    #[tokio::test]
    async fn live_is_polled_first() {
        let mut l = authed().await;
        let mut s4 = uni(&l.c, &clip(1)).await;
        assert_eq!(next_msg(&mut l.t).await, clip(1));
        s4.write_all(&clip(2)).await.unwrap();
        l.tx.write_all(&key()).await.unwrap();
        sleep(WAIT).await; // both have arrived
        assert_eq!(next_msg(&mut l.t).await, key());
        assert_eq!(next_msg(&mut l.t).await, clip(2));
    }

    #[tokio::test]
    async fn second_stream_for_a_channel_is_bad_message() {
        let mut l = authed().await;
        let _a = uni(&l.c, &clip(1)).await;
        assert_eq!(next_msg(&mut l.t).await, clip(1));
        let _b = uni(&l.c, &clip(2)).await;
        bad(next(&mut l.t).await, &l.t);
    }

    #[tokio::test]
    async fn third_uni_stream_is_bad_message() {
        let mut l = authed().await;
        let _a = uni(&l.c, &clip(1)).await;
        assert_eq!(next_msg(&mut l.t).await, clip(1));
        let _b = uni(&l.c, &file(1)).await;
        assert_eq!(next_msg(&mut l.t).await, file(1));
        let _c = uni(&l.c, &file(2)).await;
        bad(next(&mut l.t).await, &l.t);
        // Opened before `auth_done`: not read then, and the violation once reading starts.
        let mut l = live(&auth()).await;
        let mut early = Vec::new();
        for m in [clip(1), file(1), file(2)] {
            early.push(uni(&l.c, &m).await);
        }
        assert_eq!(next_msg(&mut l.t).await, auth());
        assert!(
            timeout(WAIT, l.t.recv()).await.is_err(),
            "nothing before auth"
        );
        assert!(l.t.bulk.readers.iter().all(Option::is_none));
        l.t.auth_done();
        let mut r = next(&mut l.t).await;
        for _ in 0..2 {
            if r.is_err() {
                break;
            }
            r = next(&mut l.t).await;
        }
        bad(r, &l.t);
    }

    #[tokio::test]
    async fn second_bidi_stream_is_bad_message() {
        let mut l = authed().await;
        // quinn's limit of 2 (CONNECT and live) holds a client back first; the transport also
        // counts, so the limit is raised here to reach that rule.
        let q = l.t.conn.quic_connection();
        q.set_max_concurrent_bi_streams(wtransport::quinn::VarInt::from_u32(3));
        let (mut tx, _rx) = timeout(LONG, async { l.c.open_bi().await.unwrap().await })
            .await
            .unwrap()
            .unwrap();
        tx.write_all(&key()).await.unwrap();
        bad(next(&mut l.t).await, &l.t);
    }

    #[tokio::test]
    async fn bulk_first_message_on_channel_0_is_bad_message() {
        let mut l = authed().await;
        let _s = uni(&l.c, &message(0x0003, &[0xa0])).await;
        let bad_channel = TransportError::Header(HeaderError::BadChannel);
        assert_eq!(next(&mut l.t).await, Err(bad_channel));
        assert_eq!(l.t.close_reason(), Some(CloseReason::BadMessage));
    }

    #[tokio::test]
    async fn bulk_stream_reset_is_bad_message() {
        for reset in [false, true] {
            let mut l = authed().await;
            let mut s = uni(&l.c, &clip(1)).await;
            assert_eq!(next_msg(&mut l.t).await, clip(1));
            if reset {
                s.reset(VarInt::from_u32(0)).unwrap();
            } else {
                s.finish().await.unwrap();
            }
            bad(next(&mut l.t).await, &l.t);
        }
    }

    #[tokio::test]
    async fn bulk_reads_pause_with_control_full() {
        let mut l = authed().await;
        let mut s4 = uni(&l.c, &clip(1)).await;
        assert_eq!(next_msg(&mut l.t).await, clip(1));
        fill_control(&l.t);
        s4.write_all(&clip(2)).await.unwrap();
        let _s5 = uni(&l.c, &file(1)).await;
        assert!(timeout(WAIT, l.t.recv()).await.is_err(), "paused");
        let r = l.t.bulk.readers[0].as_ref().unwrap();
        assert_eq!((r.end - r.start, r.framer.held()), (0, 0), "nothing read");
        assert!(l.t.bulk.readers[1].is_none(), "no stream accepted");
        l.t.shared.q.lock().unwrap().pop_control(Instant::now());
        let got = [next_msg(&mut l.t).await, next_msg(&mut l.t).await];
        assert!(got.contains(&clip(2)) && got.contains(&file(1)), "{got:?}");
    }
}
