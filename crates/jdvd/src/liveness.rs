//! Server clock and liveness (spec/protocol.md §4.2). A connection creates a
//! [`Liveness`] when it queues `auth_ok` and polls [`Liveness::next`] in its `select!` loop beside
//! `recv`. It holds no transport: the caller sends the frames and turns `None` into a close.

use std::time::Duration;

use jdv_proto::control::{ClockSync, Control, DecodeError};
use jdv_proto::frame::FLAG_CBOR;
use jdv_proto::{channel, encode_message, message_type};
use jdv_transport::queues::Make;
use jdv_transport::ws::WsTransport;
use jdv_transport::{ServerConnection, TransportError};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::time::{Instant, Interval, MissedTickBehavior, interval_at};

/// A client connection that sends a message made when it is written (`send_stamped`).
pub trait SendStamped {
    fn send_stamped(&self, make: Make) -> Result<(), TransportError>;
}

impl<S> SendStamped for WsTransport<S> {
    fn send_stamped(&self, make: Make) -> Result<(), TransportError> {
        WsTransport::send_stamped(self, make)
    }
}

/// A client connection as jdvd's connection code takes it, whatever carries it. No
/// `'static` bound: [`crate::tx_count::Counted`] borrows its client.
pub(crate) trait Client: ServerConnection + SendStamped + Send {
    /// The transport's name for audit lines: `websocket` or `webtransport`.
    fn transport(&self) -> &'static str;
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send + 'static> Client for WsTransport<S> {
    fn transport(&self) -> &'static str {
        "websocket"
    }
}

// The old name, kept for the agent relay's files, the lifecycle and the Windows agent launch's tests.
pub use jdv_proto::message_type::CLOCK_SYNC as TYPE_CLOCK;
const PERIOD: Duration = Duration::from_secs(1);
/// Silence after which the connection is dead.
const TIMEOUT: Duration = Duration::from_secs(10);

/// What [`Liveness::answered`] made of an incoming message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answer {
    /// A `clock` echoing a sent `seq`: the deadline moved.
    Counted,
    /// Not a `clock`, or an echo of a `seq` never sent: nothing changed.
    Ignored,
    /// A `clock` body that fails the strict CBOR profile or schema: send `error` `bad_message`.
    Malformed,
}

/// jdvd's one server-monotonic origin, taken once at start (never per connection): the `Instant`
/// and the clock `capture_us` uses read at the same moment, in microseconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Origin {
    pub at: Instant,
    base_us: u64,
}

impl Origin {
    /// Now. The base is the agent's clock for `capture_us`: CLOCK_MONOTONIC on unix,
    /// `QueryPerformanceCounter` on Windows.
    pub fn now() -> Self {
        Self {
            at: Instant::now(),
            base_us: crate::clock::monotonic_us(),
        }
    }

    /// The base plus the time since `at`: a reading of the clock `capture_us` uses.
    fn now_us(&self) -> u64 {
        let elapsed = u64::try_from(self.at.elapsed().as_micros()).unwrap_or(u64::MAX);
        self.base_us.saturating_add(elapsed)
    }
}

/// Base 0: time since the `Instant` alone (tests that need no base).
impl From<Instant> for Origin {
    fn from(at: Instant) -> Self {
        Self { at, base_us: 0 }
    }
}

/// Periodic `clock` probes and the 10 s answer deadline for one connection.
pub struct Liveness {
    origin: Origin,
    ticker: Interval,
    next_seq: u64,
    deadline: Instant,
    /// `(rtt_us, offset_us)` from the latest answer carrying `t2_us` and `t3_us`.
    estimate: Option<(u64, i64)>,
}

impl Liveness {
    /// Never probes and never expires: relay tests about anything else.
    #[cfg(test)]
    pub fn quiet() -> Self {
        let mut l = Self::new(Instant::now());
        let never = Instant::now() + Duration::from_secs(86400 * 365 * 30);
        (l.ticker, l.deadline) = (interval_at(never, PERIOD), never);
        l
    }

    /// `(rtt_us, offset_us)` from the latest answered `clock`, for `stats`.
    pub fn estimate(&self) -> Option<(u64, i64)> {
        self.estimate
    }

    /// `origin` is jdvd's one [`Origin`], so on unix `t1_us` and `t4` are on the clock protocol
    /// §5's `capture_us` uses, and `offset_us` maps `capture_us` to the browser's clock.
    pub fn new(origin: impl Into<Origin>) -> Self {
        let now = Instant::now();
        let mut ticker = interval_at(now, PERIOD);
        ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
        Self {
            origin: origin.into(),
            ticker,
            next_seq: 0,
            deadline: now + TIMEOUT,
            estimate: None,
        }
    }

    /// The `seq` of the next `clock` to send, or `None` once 10 s passed without an answer. The
    /// caller sends [`Self::clock`] of it through `send_stamped`. Cancel-safe.
    pub async fn next(&mut self) -> Option<u64> {
        tokio::select! {
            biased;
            () = tokio::time::sleep_until(self.deadline) => None,
            _ = self.ticker.tick() => {
                self.next_seq += 1;
                Some(self.next_seq - 1)
            }
        }
    }

    /// The framed `clock` `seq`, made when the writer takes it: `t1_us` is read from the origin
    /// then, when the message is written rather than queued (protocol §4.2).
    pub fn clock(&self, seq: u64) -> Make {
        let origin = self.origin;
        Box::new(move || {
            let t1_us = origin.now_us();
            let body = ClockSync {
                seq,
                t1_us,
                t2_us: None,
                t3_us: None,
            }
            .encode();
            encode_message(channel::CONTROL, message_type::CLOCK_SYNC, FLAG_CBOR, &body)
        })
    }

    /// Feed a received control message. Only a decodable `clock` echoing an already sent `seq`
    /// counts as an answer.
    pub fn answered(&mut self, message_type: u16, body: &[u8]) -> Answer {
        if message_type != message_type::CLOCK_SYNC {
            return Answer::Ignored;
        }
        match ClockSync::decode(body) {
            Ok(c) if c.seq < self.next_seq => {
                self.deadline = Instant::now() + TIMEOUT;
                if let (Some(t2), Some(t3)) = (c.t2_us, c.t3_us) {
                    // t4 is now; i128, since the client's stamps are any u64.
                    let t4 = i128::from(self.origin.now_us());
                    let (t1, t2, t3) = (i128::from(c.t1_us), i128::from(t2), i128::from(t3));
                    let rtt = ((t4 - t1) - (t3 - t2)).clamp(0, u64::MAX.into()) as u64;
                    let offset = ((t2 - t1) + (t3 - t4)) / 2;
                    let offset = offset.clamp(i64::MIN.into(), i64::MAX.into()) as i64;
                    self.estimate = Some((rtt, offset));
                }
                Answer::Counted
            }
            Ok(_) => Answer::Ignored,
            Err(DecodeError::Profile(_) | DecodeError::Schema) => Answer::Malformed,
        }
    }
}

/// When a Windows host sends the agent `client_alive` (spec/local-channel.md §1.2): one for each
/// counted `clock` echo of the attached client, at most one a second, and none while no agent runs.
#[derive(Debug, Default)]
pub struct AlivePacer {
    last: Option<Instant>,
}

impl AlivePacer {
    /// A counted echo at `now`: whether one `client_alive` goes to the agent for it.
    pub fn on_echo(&mut self, now: Instant, agent_runs: bool) -> bool {
        if !agent_runs || self.last.is_some_and(|last| now < last + PERIOD) {
            return false;
        }
        self.last = Some(now);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use jdv_proto::frame::{HEADER_LEN, Header};

    fn parse(frame: &[u8]) -> ClockSync {
        let h = Header::decode(frame).unwrap();
        assert_eq!(
            (h.channel, h.message_type, h.flags),
            (channel::CONTROL, message_type::CLOCK_SYNC, FLAG_CBOR)
        );
        assert_eq!(h.length as usize, frame.len() - HEADER_LEN);
        ClockSync::decode(&frame[HEADER_LEN..]).unwrap()
    }

    /// The next `clock`, made as soon as it is due.
    async fn made_at_once(l: &mut Liveness) -> ClockSync {
        let seq = l.next().await.unwrap();
        parse(&l.clock(seq)())
    }

    fn echo(seq: u64) -> Vec<u8> {
        ClockSync {
            seq,
            t1_us: 0,
            t2_us: Some(1),
            t3_us: Some(2),
        }
        .encode()
    }

    #[tokio::test(start_paused = true)]
    async fn seq_n_at_n_seconds_with_its_t1() {
        let origin = Instant::now();
        let mut l = Liveness::new(origin);
        for n in 0..5u64 {
            let c = made_at_once(&mut l).await;
            assert_eq!(c.seq, n);
            assert_eq!(c.t1_us, n * 1_000_000);
            assert_eq!(origin.elapsed(), Duration::from_secs(n));
        }
    }

    /// A `clock` the writer takes late carries the time it is written, not the time it was due.
    #[tokio::test(start_paused = true)]
    async fn t1_is_stamped_when_the_clock_is_written() {
        use futures_util::StreamExt;
        use jdv_proto::frame::Dir;
        use jdv_proto::media::{Codec, VideoFrame};
        use jdv_transport::Transport;
        use tokio_tungstenite::WebSocketStream;
        use tokio_tungstenite::tungstenite::{Message, protocol::Role};

        let (a, b) = tokio::io::duplex(64 * 1024);
        let ws = WsTransport::from_raw(a, Role::Server, Dir::ServerToClient, None).await;
        ws.auth_done();
        let mut peer = WebSocketStream::from_raw_socket(b, Role::Client, None).await;
        let origin = Instant::now();
        let mut l = Liveness::new(origin);
        // A video frame far over the pipe's 64 KiB: the writer blocks in it until the peer reads.
        let payload = vec![0; 1 << 20];
        let f = VideoFrame {
            frame_seq: 0,
            capture_us: 0,
            monitor_id: 0,
            codec: Codec::Vp9,
            keyframe: true,
            regions: vec![],
            payload: &payload,
        };
        let video = encode_message(
            channel::VIDEO,
            message_type::VIDEO_FRAME,
            0,
            &f.encode().unwrap(),
        );
        ws.send(video).unwrap();
        let seq = l.next().await.unwrap();
        let due = origin.elapsed().as_micros() as u64;
        ws.send_stamped(l.clock(seq)).unwrap();
        tokio::time::sleep(Duration::from_millis(300)).await; // the peer isn't reading
        let c = loop {
            match peer.next().await.unwrap().unwrap() {
                Message::Binary(b) if Header::decode(&b).unwrap().channel == 0 => break parse(&b),
                Message::Binary(_) => {} // the video frame
                m => panic!("{m:?}"),
            }
        };
        assert_eq!(c.seq, seq);
        assert!(c.t1_us >= due + 300_000, "t1 {} due {due}", c.t1_us);
    }

    #[tokio::test(start_paused = true)]
    async fn none_at_exactly_ten_seconds_unanswered() {
        let start = Instant::now();
        let mut l = Liveness::new(start);
        let mut sent = 0;
        while l.next().await.is_some() {
            sent += 1;
        }
        assert_eq!(sent, 10);
        assert_eq!(start.elapsed(), Duration::from_secs(10));
    }

    #[tokio::test(start_paused = true)]
    async fn answers_keep_it_alive() {
        let start = Instant::now();
        let mut l = Liveness::new(start);
        while start.elapsed() < Duration::from_secs(30) {
            let seq = l.next().await.expect("alive");
            assert_eq!(
                l.answered(message_type::CLOCK_SYNC, &echo(seq)),
                Answer::Counted
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn unsent_seq_does_not_count() {
        let start = Instant::now();
        let mut l = Liveness::new(start);
        l.next().await.unwrap(); // seq 0 at 0 s
        tokio::time::sleep(Duration::from_secs(9)).await;
        assert_eq!(
            l.answered(message_type::CLOCK_SYNC, &echo(500)),
            Answer::Ignored
        );
        while l.next().await.is_some() {}
        assert_eq!(start.elapsed(), Duration::from_secs(10));
    }

    #[tokio::test(start_paused = true)]
    async fn an_answer_keeps_rtt_and_offset() {
        let mut l = Liveness::new(Instant::now());
        l.next().await.unwrap(); // seq 0, t1 0
        assert_eq!(l.estimate(), None);
        tokio::time::sleep(Duration::from_millis(40)).await; // t4: 40 ms
        let c = ClockSync {
            seq: 0,
            t1_us: 0,
            t2_us: Some(1_010_000),
            t3_us: Some(1_030_000),
        };
        assert_eq!(
            l.answered(message_type::CLOCK_SYNC, &c.encode()),
            Answer::Counted
        );
        assert_eq!(l.estimate(), Some((20_000, 1_000_000)));
    }

    #[tokio::test(start_paused = true)]
    async fn malformed_reply_is_reported() {
        let mut l = Liveness::new(Instant::now());
        l.next().await.unwrap();
        assert_eq!(
            l.answered(message_type::CLOCK_SYNC, &[0xff, 0x00]),
            Answer::Malformed
        );
        assert_eq!(
            l.answered(message_type::CLOCK_SYNC, &[0xa0]),
            Answer::Malformed
        ); // {}: missing keys
    }

    #[tokio::test(start_paused = true)]
    async fn one_shared_origin_stamps_alike() {
        let origin = based(Instant::now());
        let mut a = Liveness::new(origin);
        let first = made_at_once(&mut a).await; // seq 0 at 0 s
        assert_eq!(first.t1_us, BASE);
        tokio::time::sleep(Duration::from_secs(1)).await;
        let mut b = Liveness::new(origin);
        a.next().await.unwrap_or_default(); // seq 1 at 1 s
        let from_b = made_at_once(&mut b).await; // b's seq 0 at 1 s
        assert_eq!((from_b.seq, from_b.t1_us), (0, BASE + 1_000_000));
    }

    /// A clock reading at the origin, as CLOCK_MONOTONIC gives one on a host up for 5 s.
    const BASE: u64 = 5_000_000;

    fn based(at: Instant) -> Origin {
        Origin { at, base_us: BASE }
    }

    #[tokio::test(start_paused = true)]
    async fn t1_counts_from_the_base() {
        let mut l = Liveness::new(based(Instant::now()));
        for n in 0..4u64 {
            let c = made_at_once(&mut l).await;
            assert_eq!(c.t1_us, BASE + n * 1_000_000, "probe {n}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn the_base_moves_offset_and_keeps_rtt() {
        // The scripted answer of an_answer_keeps_rtt_and_offset, to a probe stamped at the base.
        let mut l = Liveness::new(based(Instant::now()));
        let first = made_at_once(&mut l).await;
        tokio::time::sleep(Duration::from_millis(40)).await;
        let c = ClockSync {
            seq: 0,
            t1_us: first.t1_us,
            t2_us: Some(1_010_000),
            t3_us: Some(1_030_000),
        };
        assert_eq!(
            l.answered(message_type::CLOCK_SYNC, &c.encode()),
            Answer::Counted
        );
        let base = i64::try_from(BASE).unwrap();
        assert_eq!(l.estimate(), Some((20_000, 1_000_000 - base)));
    }

    #[test]
    fn an_instant_alone_has_base_zero() {
        let at = Instant::now();
        let o = Origin::from(at);
        assert_eq!((o.at, o.base_us), (at, 0));
    }

    #[test]
    fn now_reads_the_monotonic_clock() {
        let before = crate::clock::monotonic_us();
        let o = Origin::now();
        assert!(o.base_us >= before && o.base_us <= crate::clock::monotonic_us());
    }
}
