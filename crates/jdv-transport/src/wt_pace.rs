//! The send window follows the congestion window. quinn
//! blocks a stream write once the bytes written and not yet acknowledged reach the connection's
//! send window; keeping that window at the path's `cwnd` plus [`NOTSENT_LOWAT`] makes a frame
//! leave its slot only when the path can take it, as `TCP_NOTSENT_LOWAT` does on TCP.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::time::Duration;

use wtransport::Connection;

use crate::socket::NOTSENT_LOWAT;

/// How often the window is set again while a write waits.
pub const PACE_INTERVAL: Duration = Duration::from_millis(100);

/// The send window for a congestion window of `cwnd` bytes: `cwnd` plus 16 KiB, saturating.
pub fn window(cwnd: u64) -> u64 {
    cwnd.saturating_add(NOTSENT_LOWAT.into())
}

/// Sets the connection's send window from the path's `cwnd`, before each message the writer
/// sends and every [`PACE_INTERVAL`] while its write waits.
pub(crate) struct Pacer {
    conn: Arc<Connection>,
    /// The window last set.
    last: AtomicU64,
    /// Bytes of the messages whose write has completed.
    written: AtomicU64,
}

impl Pacer {
    pub(crate) fn new(conn: Arc<Connection>) -> Self {
        Pacer {
            conn,
            last: AtomicU64::new(0),
            written: AtomicU64::new(0),
        }
    }

    /// The window last set; 0 before the first write.
    pub(crate) fn last(&self) -> u64 {
        self.last.load(Relaxed)
    }

    fn set(&self) {
        let q = self.conn.quic_connection();
        let w = window(q.stats().path.cwnd);
        q.set_send_window(w);
        self.last.store(w, Relaxed);
    }

    /// Runs `write`, of a message of `len` bytes, with the window set before it and again
    /// every [`PACE_INTERVAL`] until it completes.
    pub(crate) async fn paced<T, E>(
        &self,
        len: usize,
        write: impl Future<Output = Result<T, E>>,
    ) -> Result<T, E> {
        self.set();
        tokio::pin!(write);
        let r = loop {
            tokio::select! {
                r = &mut write => break r,
                () = tokio::time::sleep(PACE_INTERVAL) => self.set(),
            }
        };
        if r.is_ok() {
            self.written.fetch_add(len as u64, Relaxed);
        }
        r
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ServerConnection;
    use crate::slots::SendVideo;
    use crate::video_msg;
    use crate::wt::tests::{LONG, auth, live_with, next_msg};
    use tokio::time::{sleep, timeout};
    use wtransport::ClientConfig;
    use wtransport::quinn::{TransportConfig, VarInt};

    #[test]
    fn window_is_cwnd_plus_16k() {
        assert_eq!(window(0), 16 * 1024);
        assert_eq!(window(14_720), 14_720 + 16 * 1024);
        assert_eq!(window(u64::MAX), u64::MAX);
    }

    /// The client's stream receive window. A client that doesn't read still acknowledges what
    /// arrives, so its buffer is the only place unacknowledged-or-unread bytes can pile up on
    /// loopback; this keeps it small enough to measure against the window.
    const CLIENT_WINDOW: u32 = 16 * 1024;

    fn small_window(c: &mut ClientConfig) {
        let mut t = TransportConfig::default();
        t.stream_receive_window(VarInt::from_u32(CLIENT_WINDOW));
        c.quic_config_mut().transport_config(Arc::new(t));
    }

    #[tokio::test]
    async fn slots_fill_when_the_peer_stops() {
        let mut l = live_with(&auth(), small_window).await;
        assert_eq!(next_msg(&mut l.t).await, auth());
        l.t.auth_done();
        let ev = l.t.slot_events();
        let frame = |m, key| video_msg(m, key, &[0; 4096]);
        let one = frame(0, true).len() as u64;
        // The client reads nothing from here: every byte written is unread.
        for i in 0..100 {
            for m in 0..2 {
                l.t.send_video(frame(m, i == 0)).unwrap();
            }
            sleep(Duration::from_millis(10)).await;
            let (written, w) = (l.t.pacer.written.load(Relaxed), l.t.send_window());
            assert!(w >= window(0), "a window was set: {w}");
            assert!(written <= w + one, "{written} written, window {w}");
        }
        assert!(ev.borrow().full, "the slots overflowed");
        let unsent = l.t.shared.slots.lock().unwrap().unsent();
        assert!(
            !unsent.is_empty() && unsent.iter().all(|m| *m < 2),
            "{unsent:?}"
        );
        let drained = ev.borrow().drained;
        let mut rx = l.rx;
        tokio::spawn(async move {
            let mut buf = vec![0; 64 << 10];
            while let Ok(Some(_)) = rx.read(&mut buf).await {}
        });
        let mut ev = ev;
        timeout(LONG, ev.wait_for(|s| s.drained > drained))
            .await
            .expect("drained once the client reads")
            .unwrap();
        assert_eq!(l.t.send_video(frame(0, true)), Ok(SendVideo::Sent));
        assert_eq!(l.t.close_reason(), None);
    }
}
