//! The send-side state both transports use: the queues, the slots, the close, and the writer's
//! loop.

use std::sync::Mutex;
use std::time::Duration;

use jdv_proto::frame::{Dir, FrameError, HEADER_LEN, Header};
use jdv_proto::media::VideoFrame;
use jdv_proto::tiles::Tile;
use tokio::sync::{Notify, watch};
use tokio::time::Instant;

use crate::queues::{Entry, LinkState, Make, Queues};
use crate::slots::{SendVideo, Slots};
use crate::ws::{TYPE_CURSOR, TYPE_LAYOUT};
use crate::{Incoming, SendOutcome, TransportError};

/// The whole close, from the `close` call (or the stall or error) to the socket being released.
pub(crate) const CLOSE_TIMEOUT: Duration = Duration::from_secs(2);

/// The WebSocket close code to send for a transport error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CloseReason {
    Normal,
    BadMessage,
    NotBinary,
    ControlStall,
    TooLarge,
}

impl CloseReason {
    pub fn code(self) -> u16 {
        match self {
            Self::Normal => 1000,
            Self::BadMessage => 1002,
            Self::NotBinary => 1003,
            Self::ControlStall => 1008,
            Self::TooLarge => 1009,
        }
    }

    pub fn for_error(e: &TransportError) -> Self {
        match e {
            TransportError::Closed => Self::Normal,
            TransportError::Full => Self::ControlStall,
            TransportError::NotBinary => Self::NotBinary,
            TransportError::Header(FrameError::TooLarge) => Self::TooLarge,
            TransportError::Header(_) | TransportError::WebSocket(_) => Self::BadMessage,
        }
    }
}

/// Why and when the connection is ending locally. `drain`: send what control holds first.
#[derive(Clone, Copy)]
pub(crate) struct Closing {
    pub(crate) reason: CloseReason,
    pub(crate) at: Instant,
    pub(crate) drain: bool,
}

/// Where the writer is in its turn after a video message: one waiting control entry,
/// then every queued audio message, before the next video.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum Turn {
    #[default]
    Open,
    Control,
    Audio,
}

pub struct Shared {
    /// Lock order: `q`, then `slots`.
    pub(crate) q: Mutex<Queues>,
    pub(crate) slots: Mutex<Slots>,
    /// The connection event: the reason, once the connection is ending locally.
    pub(crate) ended: watch::Sender<Option<CloseReason>>,
    pub(crate) wake: Notify,
    /// Set once, by whoever ends the connection first; the first reason and time win.
    pub(crate) close: watch::Sender<Option<Closing>>,
    pub(crate) own: Dir,
    pub(crate) ext_limit: Option<u32>,
}

/// A transport whose send side is a [`Shared`], as both are. [`Transport`](crate::Transport) and
/// [`ServerConnection`](crate::ServerConnection) are written once, in lib.rs, for every such
/// transport, over `shared()`; this is what each transport does its own way. Public in a private
/// module, so no other crate can name or implement it.
pub trait SharedTransport: Send {
    fn shared(&self) -> &Shared;
    /// The reader's receiver of the control-queue state.
    fn control_queue_receiver(&self) -> &watch::Receiver<LinkState>;
    /// Lifts the pre-auth read cap (`auth_done`).
    fn lift_pre_auth_cap(&self);
    /// `recv` ended the connection itself by returning an error.
    fn set_failed(&mut self);
    /// The next message as read, before `recv` acts on an error.
    fn read_one(&mut self)
    -> impl Future<Output = Result<Option<Incoming>, TransportError>> + Send;
}

impl Shared {
    /// What `send` checks of a whole message we send.
    pub(crate) fn check(&self, msg: &[u8]) -> Result<Header, TransportError> {
        let h = Header::decode(msg)?;
        h.validate(self.own, self.ext_limit)?;
        h.check_ws_payload(msg.len())?;
        Ok(h)
    }

    /// The bytes to write for `e`. A stamped entry is made now, outside the locks, and must pass
    /// `check` as a message `send` would put in the control queue; `None` if it doesn't.
    pub(crate) fn build(&self, e: Entry) -> Option<Vec<u8>> {
        let make = match e {
            Entry::Msg(m) => return Some(m),
            Entry::Stamped(make) => make,
        };
        let m = make();
        let h = self.check(&m).ok()?;
        let queued = h.channel == 3
            || (h.channel == 0 && !matches!(h.message_type, TYPE_LAYOUT | TYPE_CURSOR));
        queued.then_some(m)
    }

    /// The body of every transport's `send_stamped`, documented on `WsTransport`.
    pub(crate) fn send_stamped(&self, make: Make) -> Result<(), TransportError> {
        let mut q = self.q.lock().unwrap();
        if self.close.borrow().is_some() {
            return Err(TransportError::Closed);
        }
        q.push_stamped(make, Instant::now())?;
        drop(q);
        self.wake.notify_one();
        Ok(())
    }

    /// Offers a `video_frame` to its monitor's slot; the monitor and keyframe flag come from the
    /// body, never from the caller. The caller holds the `q` lock.
    fn put_video(&self, msg: Vec<u8>) -> Result<SendVideo, TransportError> {
        let f = VideoFrame::decode(&msg[HEADER_LEN..])
            .map_err(|_| TransportError::Header(FrameError::Short))?;
        let (monitor, keyframe) = (f.monitor_id, f.keyframe);
        Ok(self
            .slots
            .lock()
            .unwrap()
            .send_video(monitor, keyframe, msg))
    }

    pub(crate) fn send_video(&self, msg: Vec<u8>) -> Result<SendVideo, TransportError> {
        let h = self.check(&msg)?;
        if h.channel != 1 {
            return Err(TransportError::Header(FrameError::BadChannel));
        }
        let q = self.q.lock().unwrap();
        if self.close.borrow().is_some() {
            return Err(TransportError::Closed);
        }
        let out = self.put_video(msg)?;
        drop(q);
        self.wake.notify_one();
        Ok(out)
    }

    pub(crate) fn send(&self, msg: Vec<u8>) -> Result<SendOutcome, TransportError> {
        let h = self.check(&msg)?;
        let mut q = self.q.lock().unwrap();
        if self.close.borrow().is_some() {
            return Err(TransportError::Closed);
        }
        let replaced_unsent = match (h.channel, h.message_type) {
            // A dropped frame tells the caller the client can't keep up, as a replaced one does.
            (1, _) => self.put_video(msg)? != SendVideo::Sent,
            (0, TYPE_LAYOUT) => {
                self.slots.lock().unwrap().set_layout(msg);
                false
            }
            (0, TYPE_CURSOR) => {
                self.slots.lock().unwrap().set_cursor(msg);
                false
            }
            // Audio drops its own oldest and is never `replaced_unsent`.
            (7, _) => {
                self.slots.lock().unwrap().push_audio(msg);
                false
            }
            (2, _) => {
                let monitor = Tile::decode(&msg[HEADER_LEN..])
                    .map_err(|_| TransportError::Header(FrameError::Short))?
                    .monitor_id;
                self.slots.lock().unwrap().push_tile(monitor, msg)?;
                false
            }
            (ch, _) => {
                q.push(ch, msg, Instant::now())?;
                false
            }
        };
        drop(q);
        self.wake.notify_one();
        Ok(SendOutcome { replaced_unsent })
    }

    pub(crate) fn end(&self, reason: CloseReason, drain: bool) {
        let _q = self.q.lock().unwrap(); // `send` checks under this lock, so none slips past
        let first = self.close.send_if_modified(|c| {
            if c.is_some() {
                return false;
            }
            *c = Some(Closing {
                reason,
                at: Instant::now(),
                drain,
            });
            true
        });
        if first {
            self.ended.send_replace(Some(reason));
        }
    }

    /// How many `audio` messages the queue has dropped.
    pub(crate) fn audio_dropped(&self) -> u64 {
        self.slots.lock().unwrap().audio_dropped()
    }

    /// The next message to write, in this order: a layout (the ordering barrier); after
    /// a video message, one waiting control entry and then every queued audio message; video;
    /// the cursor; control; audio; tiles; bulk. `true` marks a layout.
    pub(crate) fn next(&self, turn: &mut Turn, now: Instant) -> Option<(Entry, bool)> {
        let mut q = self.q.lock().unwrap();
        let mut sl = self.slots.lock().unwrap();
        if let Some(m) = sl.take_layout() {
            return Some((Entry::Msg(m), true));
        }
        if *turn == Turn::Control {
            *turn = Turn::Audio;
            if let Some(e) = q.pop_control(now) {
                return Some((e, false));
            }
        }
        if *turn == Turn::Audio {
            if let Some(m) = sl.pop_audio() {
                return Some((Entry::Msg(m), false));
            }
            *turn = Turn::Open;
        }
        if let Some((_, m)) = sl.pop_video() {
            *turn = Turn::Control;
            return Some((Entry::Msg(m), false));
        }
        if let Some(m) = sl.take_cursor() {
            return Some((Entry::Msg(m), false));
        }
        if let Some(e) = q.pop_control(now) {
            return Some((e, false));
        }
        sl.pop_audio()
            .or_else(|| sl.pop_tile().map(|(_, m)| m))
            .or_else(|| q.pop(now))
            .map(|m| (Entry::Msg(m), false))
    }
}

enum Step {
    Sent,
    Failed,
    Stalled,
    /// The close was started without a drain, or its 2 s have run out.
    Abort,
}

async fn sleep_opt(t: Option<Instant>) {
    match t {
        Some(t) => tokio::time::sleep_until(t).await,
        None => std::future::pending().await,
    }
}

/// One write (`send`: true once written whole), raced against the control stall deadline and
/// the close deadline, so neither a full control queue nor a `close` waits for a peer that has
/// stopped reading.
async fn send_one(
    s: &Shared,
    link: &mut watch::Receiver<LinkState>,
    close: &mut watch::Receiver<Option<Closing>>,
    send: impl Future<Output = bool>,
) -> Step {
    tokio::pin!(send);
    loop {
        let stall = s.q.lock().unwrap().stall_deadline();
        let c = *close.borrow();
        if c.is_some_and(|c| !c.drain) {
            return Step::Abort;
        }
        tokio::select! {
            r = &mut send => return if r { Step::Sent } else { Step::Failed },
            () = sleep_opt(stall) => {}
            _ = link.changed() => {}
            () = sleep_opt(c.map(|c| c.at + CLOSE_TIMEOUT)) => return Step::Abort,
            _ = close.changed() => {}
        }
        s.q.lock().unwrap().tick(Instant::now());
        if link.borrow().stalled {
            return Step::Stalled;
        }
    }
}

/// Where a writer puts one whole message; the future is true once it is written.
pub(crate) trait WriteMsg {
    fn write(&mut self, m: Vec<u8>) -> impl Future<Output = bool> + Send;
}

/// The writer's loop, both transports': it takes [`Shared::next`] and hands each whole message
/// to `write` until a close reason is set, and returns that reason.
pub(crate) async fn write_loop(s: &Shared, write: &mut impl WriteMsg) -> Closing {
    let mut link = s.q.lock().unwrap().subscribe();
    let mut close = s.close.subscribe();
    let mut turn = Turn::default();
    loop {
        let c = *close.borrow();
        if let Some(c) = c {
            return c;
        }
        let next = s.next(&mut turn, Instant::now());
        match next {
            Some((e, is_layout)) => {
                let step = match s.build(e) {
                    Some(m) => send_one(s, &mut link, &mut close, write.write(m)).await,
                    None => Step::Failed, // a stamped message failing `check`: as a bad write
                };
                match step {
                    Step::Sent => {
                        if is_layout {
                            s.slots.lock().unwrap().layout_written();
                        }
                    }
                    Step::Abort => {}
                    Step::Failed => s.end(CloseReason::BadMessage, false),
                    Step::Stalled => s.end(CloseReason::ControlStall, false),
                }
            }
            None => tokio::select! {
                () = s.wake.notified() => {}
                _ = close.changed() => {}
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bare() -> Shared {
        Shared {
            q: Mutex::new(Queues::new()),
            slots: Mutex::new(Slots::new()),
            ended: watch::channel(None).0,
            wake: Notify::new(),
            close: watch::channel(None).0,
            own: Dir::ServerToClient,
            ext_limit: None,
        }
    }

    fn msg(channel: u8, message_type: u16, body: &[u8]) -> Vec<u8> {
        let h = Header {
            channel,
            message_type,
            flags: 1,
            length: body.len() as u32,
        };
        let mut v = h.encode().to_vec();
        v.extend_from_slice(body);
        v
    }

    #[test]
    fn next_orders_video_control_bulk() {
        let s = bare();
        let now = Instant::now();
        let bulk = msg(4, 0x0400, b"\xa0");
        let control = msg(0, 0x0004, b"\xa0");
        let video = crate::video_msg(0, true, b"v");
        // queued bulk first, video last: the order out is `next`'s, not the order in
        s.q.lock().unwrap().push(4, bulk.clone(), now).unwrap();
        s.q.lock().unwrap().push(0, control.clone(), now).unwrap();
        s.slots.lock().unwrap().send_video(0, true, video.clone());
        let mut turn = Turn::default();
        let mut out = Vec::new();
        while let Some((e, is_layout)) = s.next(&mut turn, now) {
            assert!(!is_layout);
            out.push(s.build(e).unwrap());
        }
        assert_eq!(out, [video, control, bulk]);
    }

    // Audio in `next`'s order.
    fn audio(n: u8) -> Vec<u8> {
        let mut m = msg(7, 0x0600, &[n; 20]);
        m[3] = 0; // a binary body: flags 0
        m
    }

    /// A video frame, two control messages, three audio packets, a tile and a file chunk, sent
    /// in an order unlike `next`'s, and the order `next` gives them.
    fn audio_mix() -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
        let video = crate::video_msg(0, true, b"v");
        let (c1, c2) = (msg(0, 0x0004, b"\xa0"), msg(0, 0x0009, b"\xa0"));
        let tile = crate::ws::tests::tile_for(0, 100);
        let chunk = msg(5, 0x0502, b"\xa0");
        let a: Vec<_> = (1..=3).map(audio).collect();
        let sent = [&chunk, &tile, &a[0], &c1, &a[1], &c2, &a[2], &video];
        let sent = sent.into_iter().cloned().collect();
        let want = [&video, &c1, &a[0], &a[1], &a[2], &c2, &tile, &chunk];
        (sent, want.into_iter().cloned().collect())
    }

    fn drain(s: &Shared, turn: &mut Turn) -> Vec<Vec<u8>> {
        let now = Instant::now();
        let mut out = Vec::new();
        while let Some((e, _)) = s.next(turn, now) {
            out.push(s.build(e).unwrap());
        }
        out
    }

    #[test]
    fn next_orders_audio() {
        let s = bare();
        let (sent, want) = audio_mix();
        for m in sent {
            assert!(!s.send(m).unwrap().replaced_unsent);
        }
        assert_eq!(drain(&s, &mut Turn::default()), want);
    }

    #[test]
    fn eleven_audio_sends_deliver_the_newest_ten() {
        let s = bare();
        for n in 0..=10 {
            assert!(!s.send(audio(n)).unwrap().replaced_unsent);
        }
        assert_eq!(s.audio_dropped(), 1);
        let want: Vec<_> = (1..=10).map(audio).collect();
        assert_eq!(drain(&s, &mut Turn::default()), want);
    }

    #[test]
    fn audio_behind_an_unwritten_layout_is_returned_first() {
        let s = bare();
        let now = Instant::now();
        let (video, tile) = (
            crate::video_msg(0, true, b"v"),
            crate::ws::tests::tile_for(0, 100),
        );
        let layout = msg(0, TYPE_LAYOUT, b"\xa0");
        for m in [video.clone(), tile.clone(), layout.clone(), audio(1)] {
            s.send(m).unwrap();
        }
        let mut turn = Turn::default();
        let (e, is_layout) = s.next(&mut turn, now).unwrap();
        assert!(is_layout);
        assert_eq!(s.build(e).unwrap(), layout);
        // the layout is in flight: audio goes, video and tiles wait
        assert_eq!(drain(&s, &mut turn), [audio(1)]);
        s.slots.lock().unwrap().layout_written();
        assert_eq!(drain(&s, &mut turn), [video, tile]);
    }

    #[test]
    fn audio_changes_no_link_or_slot_state() {
        let s = bare();
        let link = s.q.lock().unwrap().subscribe();
        let slots = s.slots.lock().unwrap().subscribe();
        let (l0, s0) = (*link.borrow(), *slots.borrow());
        for n in 0..=10 {
            s.send(audio(n)).unwrap();
        }
        assert_eq!(drain(&s, &mut Turn::default()).len(), 10);
        assert!(!link.has_changed().unwrap() && !slots.has_changed().unwrap());
        assert_eq!((*link.borrow(), *slots.borrow()), (l0, s0));
    }

    mod ws_pair {
        use super::*;
        use crate::ws::WsTransport;
        use crate::{ServerConnection, Transport};
        use futures_util::SinkExt;
        use tokio::io::duplex;
        use tokio_tungstenite::WebSocketStream;
        use tokio_tungstenite::tungstenite::{Message, protocol::Role};

        #[tokio::test]
        async fn ws_delivers_audio_in_next_order() {
            let (a, b) = duplex(1 << 16);
            let server = WsTransport::from_raw(a, Role::Server, Dir::ServerToClient, None).await;
            let mut client =
                WsTransport::from_raw(b, Role::Client, Dir::ClientToServer, None).await;
            assert!(server.carries_audio());
            let (sent, want) = audio_mix();
            // every send lands before the writer runs (single-threaded runtime)
            for m in sent {
                server.send(m).unwrap();
            }
            let mut out = Vec::new();
            for _ in 0..want.len() {
                let got = client.recv().await.unwrap().unwrap();
                let mut m = got.header.encode().to_vec();
                m.extend_from_slice(&got.body);
                out.push(m);
            }
            assert_eq!(out, want);
            assert_eq!(ServerConnection::audio_dropped(&server), 0);
            assert_eq!(
                client.send(audio(1)),
                Err(TransportError::Header(FrameError::WrongChannelOrDir))
            );
        }

        #[tokio::test]
        async fn server_refuses_a_clients_channel_7_before_and_after_auth() {
            let (a, b) = duplex(1 << 16);
            let mut server =
                WsTransport::from_raw(a, Role::Server, Dir::ServerToClient, None).await;
            let mut peer = WebSocketStream::from_raw_socket(b, Role::Client, None).await;
            let wrong = Err(TransportError::Header(FrameError::WrongChannelOrDir));
            peer.send(Message::Binary(audio(1).into())).await.unwrap();
            assert_eq!(server.recv().await, wrong);
            server.auth_done();
            peer.send(Message::Binary(audio(2).into())).await.unwrap();
            assert_eq!(server.recv().await, wrong);
            // an unknown type on channel 7 from a client has a body limit of 0
            let unknown = msg(7, 0x00F0, b"x");
            peer.send(Message::Binary(unknown.into())).await.unwrap();
            let too_large = Err(TransportError::Header(FrameError::TooLarge));
            assert_eq!(server.recv().await, too_large);
        }
    }

    #[test]
    fn send_after_close_is_closed() {
        let s = bare();
        s.send(msg(0, 0x0004, b"\xa0")).unwrap();
        s.end(CloseReason::Normal, true);
        let closed = TransportError::Closed;
        assert_eq!(s.send(msg(0, 0x0004, b"\xa0")).unwrap_err(), closed);
        let video = crate::video_msg(0, true, b"v");
        assert_eq!(s.send_video(video).unwrap_err(), closed);
        assert_eq!(s.send_stamped(Box::new(Vec::new)).unwrap_err(), closed);
    }

    #[test]
    fn stamped_counts_64_bytes() {
        const CONTROL_CAP: usize = 64 << 10;
        let now = Instant::now();
        let make = || -> Make { Box::new(Vec::new) };
        // 64 bytes left: one stamped entry fits exactly, the next doesn't
        let s = bare();
        s.q.lock()
            .unwrap()
            .push(0, vec![0; CONTROL_CAP - 64], now)
            .unwrap();
        assert_eq!(s.send_stamped(make()), Ok(()));
        assert_eq!(s.send_stamped(make()), Err(TransportError::Full));
        // 63 bytes left: it doesn't fit
        let s = bare();
        s.q.lock()
            .unwrap()
            .push(0, vec![0; CONTROL_CAP - 63], now)
            .unwrap();
        assert_eq!(s.send_stamped(make()), Err(TransportError::Full));
    }

    #[test]
    fn video_goes_to_its_monitors_slot() {
        let s = bare();
        let (a, b) = (
            crate::video_msg(3, true, b"a"),
            crate::video_msg(5, true, b"b"),
        );
        assert!(!s.send(a.clone()).unwrap().replaced_unsent);
        assert_eq!(s.send_video(b.clone()), Ok(SendVideo::Sent));
        assert_eq!(
            s.send_video(msg(0, 0x0004, b"\xa0")),
            Err(TransportError::Header(FrameError::BadChannel))
        );
        let mut out = Vec::new();
        while let Some(v) = s.slots.lock().unwrap().pop_video() {
            out.push(v);
        }
        out.sort();
        assert_eq!(out, [(3, a), (5, b)]);
    }
}
