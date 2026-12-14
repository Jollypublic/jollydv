//! WebTransport's orderly close. `Connection::close` is quinn's: it closes at
//! once and drops stream data not yet sent, so a `bye` or `error` queued just before it would be
//! lost. The writer calls [`close`] once a close reason is set.

use tokio::time::{Instant, timeout_at};
use wtransport::VarInt;

use crate::shared::{CLOSE_TIMEOUT, Closing, Shared, WriteMsg};
use crate::wt_send::Streams;

/// (1) Writes what control holds when `end` asks for a drain, (2) finishes the live stream and
/// waits until the client has acknowledged every byte of it, (3) closes the connection with
/// `end.reason.code()` and an empty reason. One deadline, [`CLOSE_TIMEOUT`] from the reason
/// being set, bounds the first two; at it, step 3 runs whatever is outstanding.
pub(crate) async fn close(s: &Shared, st: &mut Streams, end: Closing) {
    let _ = timeout_at(end.at + CLOSE_TIMEOUT, async {
        let pop = || s.q.lock().unwrap().pop_control(Instant::now());
        while let Some(m) = end.drain.then(pop).flatten().and_then(|e| s.build(e)) {
            if !st.writes(m).await {
                return;
            }
        }
        // Completes when the client has acknowledged all of it, or fails if it can't.
        let _ = st.live.finish().await;
    })
    .await;
    st.conn
        .close(VarInt::from_u32(end.reason.code().into()), b"");
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wt::tests::{LONG, WAIT};
    use crate::wt_send::tests::{authed, big_video, read_msg};
    use crate::{CloseReason, Transport, TransportError};
    use futures_util::FutureExt;
    use jdv_proto::testing::message;
    use std::time::Duration;
    use tokio::time::{sleep, timeout};
    use wtransport::Connection;
    use wtransport::error::ConnectionError;

    fn bye() -> Vec<u8> {
        message(0x000F, b"\xa1\x66reason\x6asuperseded")
    }

    fn bad_message() -> Vec<u8> {
        message(0x000E, b"\xa1\x64code\x6bbad_message")
    }

    /// The application close code the client's connection ended with; the reason is empty.
    async fn close_code(c: &Connection) -> u64 {
        match timeout(LONG, c.closed())
            .await
            .expect("the connection ends")
        {
            ConnectionError::ApplicationClosed(a) => {
                assert!(a.reason().is_empty(), "{a:?}");
                a.code().into_inner()
            }
            e => panic!("{e:?}"),
        }
    }

    /// `m` queued, then `close(reason)`: the client reads the whole of `m`, then the end of the
    /// live stream, then the connection error carrying `code`.
    async fn arrives_before_the_close(m: Vec<u8>, reason: CloseReason, code: u64) {
        let mut l = authed().await;
        l.t.send(m.clone()).unwrap();
        l.t.close(reason);
        assert_eq!(read_msg(&mut l.rx).await, m);
        let end = timeout(LONG, l.rx.read(&mut [0; 1])).await.unwrap();
        assert!(
            matches!(end, Ok(None)),
            "then the live stream's end: {end:?}"
        );
        assert_eq!(close_code(&l.c).await, code);
    }

    #[tokio::test]
    async fn bye_arrives_before_the_close() {
        arrives_before_the_close(bye(), CloseReason::Normal, 1000).await;
    }

    #[tokio::test]
    async fn error_arrives_before_the_close() {
        arrives_before_the_close(bad_message(), CloseReason::BadMessage, 1002).await;
    }

    #[tokio::test]
    async fn close_code_reaches_the_peer() {
        use CloseReason::*;
        for reason in [Normal, BadMessage, NotBinary, ControlStall, TooLarge] {
            let l = authed().await;
            l.t.close(reason);
            assert_eq!(close_code(&l.c).await, reason.code().into(), "{reason:?}");
        }
    }

    #[tokio::test]
    async fn close_to_a_peer_that_stopped_reading_ends_within_2s() {
        let l = authed().await;
        l.t.send(big_video()).unwrap();
        sleep(WAIT).await; // the writer blocks in the video: the client reads nothing
        l.t.send(bye()).unwrap();
        tokio::time::pause();
        l.t.close(CloseReason::Normal);
        sleep(CLOSE_TIMEOUT - Duration::from_millis(100)).await;
        let closed = |c: &Connection| c.closed().now_or_never().is_some();
        assert!(!closed(&l.t.conn), "still waiting for the client");
        sleep(Duration::from_millis(200)).await;
        assert!(closed(&l.t.conn), "closed at the deadline");
        tokio::time::resume();
        assert_eq!(close_code(&l.c).await, 1000);
    }

    #[tokio::test]
    async fn a_waiting_recv_is_woken_by_close() {
        let l = authed().await;
        let mut t = l.t;
        let sh = t.shared.clone();
        let h = tokio::spawn(async move { t.recv().await });
        sleep(WAIT).await;
        assert!(!h.is_finished());
        sh.end(CloseReason::Normal, true); // what `close` does; `recv` holds `&mut`
        let r = timeout(LONG, h).await.expect("woken").unwrap();
        assert_eq!(r, Err(TransportError::Closed));
        assert_eq!(close_code(&l.c).await, 1000);
    }
}
