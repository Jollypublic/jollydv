use super::*;
use crate::agent_relay::tests::{frame, read_msg, ready, report};
use crate::sessions::tests::serving::{self, Client, next_answering, select, start_as};
use crate::sessions::tests::{ip, own};
use crate::sessions::{Attached, End, Gone};
use crate::tile_relay::tests::{tile, tmsg};
use futures_util::SinkExt;
use jdv_platform_win::console_tracker::RETRY_US;
use jdv_platform_win::leave::GRACE;
use jdv_platform_win::membership::Recheck;
use jdv_platform_win::supervisor::{FAIL_AFTER, FIRST_DELAY};
use jdv_proto::control::{Bye, Control, ErrorCode, ErrorMessage};
use jdv_proto::header::FLAG_CBOR;
use jdv_proto::local_channel::Start;
use jdv_proto::local_channel::message_type::{CLIENT_ALIVE, PAUSE, SHUTDOWN, START};
use jdv_proto::media::Codec;
use jdv_proto::message_type;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::sync::oneshot;

#[cfg(unix)]
type Far = tokio::net::UnixStream;
#[cfg(windows)]
type Far = DuplexStream;
/// A launched agent's end of the channel and its process: dropping both is its exit.
type Agent<S = Far> = (S, oneshot::Sender<()>);

/// The channel's ends, the agent's holding `ready` and `layout_report`; a create runs on a blocking thread.
#[cfg(unix)]
fn ends() -> (crate::platform::AgentEnd, Far) {
    use std::io::Write;
    let (jdvd, mut agent) = std::os::unix::net::UnixStream::pair().unwrap();
    agent.write_all(&[ready(1), report()].concat()).unwrap();
    agent.set_nonblocking(true).unwrap();
    (jdvd, Far::from_std(agent).unwrap())
}

#[cfg(windows)]
fn ends() -> (crate::platform::AgentEnd, Far) {
    let (jdvd, mut agent) = tokio::io::duplex(1 << 16);
    let startup = [ready(1), report()].concat();
    let rt = tokio::runtime::Handle::current();
    rt.block_on(agent.write_all(&startup)).unwrap();
    (jdvd, agent)
}

/// A console host whose creates launch agents, or fail while `fail` is set; on console session 1, or none
/// while `no_console` is set. A create waits for `gate`'s go, if one is set.
#[derive(Default)]
struct Host {
    launches: AtomicUsize,
    kills: Arc<AtomicUsize>,
    fail: AtomicBool,
    no_console: AtomicBool,
    agents: std::sync::Mutex<Vec<Agent>>,
    gate: std::sync::Mutex<Option<std::sync::mpsc::Receiver<()>>>,
}

impl Platform for Arc<Host> {
    fn account(&self, user: &str) -> std::io::Result<(String, u32)> {
        Ok((user.into(), 1000))
    }

    fn recheck(&self, _: Option<crate::tokens::WinAccount>) -> Recheck {
        Recheck::Ok
    }

    fn create(
        &self,
        _: &str,
        _: u32,
        _: &str,
        _: &std::path::Path,
        _: std::net::IpAddr,
    ) -> std::io::Result<Created> {
        self.launches.fetch_add(1, SeqCst);
        let gate = self.gate.lock().unwrap().take();
        if let Some(go) = gate {
            let _ = go.recv();
        }
        if self.fail.load(SeqCst) {
            return Err(std::io::ErrorKind::Other.into());
        }
        let ((agent, far), (tx, rx)) = (ends(), oneshot::channel());
        self.agents.lock().unwrap().push((far, tx));
        let kills = self.kills.clone();
        let kill = Box::new(move || _ = kills.fetch_add(1, SeqCst));
        let exited = Box::pin(async move {
            let _ = rx.await;
            End::Failed
        });
        Ok(Created {
            agent,
            kill,
            exited,
        })
    }

    fn console(&self) -> bool {
        true
    }

    fn console_session(&self) -> Option<u32> {
        (!self.no_console.load(SeqCst)).then_some(1)
    }
}

type Reg = Arc<Registry<Arc<Host>>>;

fn host() -> (Reg, Arc<Host>) {
    let host = Arc::new(Host::default());
    let r = Registry::new(host.clone(), "jdv-agent.exe".into());
    (Arc::new(r), host)
}

/// The agent the host launched last.
async fn launched(host: &Host) -> Agent {
    loop {
        if let Some(a) = host.agents.lock().unwrap().pop() {
            return a;
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
}

/// alice's select on `r`, as the registry attaches it: no connection.
async fn selected(r: &Reg) -> Attached {
    r.select("alice", ip(), &own()).await.unwrap()
}

// The registry's seams for the supervisor: a create into the console session, the console session now, and the
// holder let go with the agent-failure reply while the session stays.
#[tokio::test]
async fn the_registry_launches_and_lets_a_holder_go_with_the_failure_reply() {
    let (r, host) = host();
    let mut attach = selected(&r).await;
    let _first = launched(&host).await;
    let reg = r.clone();
    let next = tokio::task::spawn_blocking(move || reg.launch())
        .await
        .unwrap();
    assert!(next.is_ok());
    assert_eq!(count(&host.launches), 2);
    assert_eq!(r.console_session(), Some(1));
    host.no_console.store(true, SeqCst);
    assert_eq!(r.console_session(), None);
    // Another attach's failure (here a newer one's) keeps this holder; its own lets it go.
    r.fail_holder(CONSOLE, 2);
    assert!(attach.superseded.try_recv().is_err());
    r.fail_holder(CONSOLE, 1);
    assert!(matches!(attach.superseded.await, Ok(Gone::Failed)));
    assert_eq!(r.count(), 1, "the session stays");
    host.fail.store(true, SeqCst);
    let reg = r.clone();
    let failed = tokio::task::spawn_blocking(move || reg.launch())
        .await
        .unwrap();
    assert!(failed.is_err());
}

/// A console session as its create leaves it, without the registry's record: its supervisor's handle, and its
/// first agent, which runs.
fn supervised() -> (
    Reg,
    Arc<Host>,
    Events,
    Arc<Mutex<AgentChannel>>,
    Agent<DuplexStream>,
) {
    let (r, host) = host();
    let ((agent, sock), (exit, exited)) = (tokio::io::duplex(1 << 16), oneshot::channel());
    let kills = host.kills.clone();
    let ch = AgentChannel::new(sock, 0).with_kill(move || _ = kills.fetch_add(1, SeqCst));
    let channel = Arc::new(Mutex::new(ch));
    let exited = Box::pin(async move {
        let _ = exited.await;
        End::Failed
    });
    let events = spawn(&r, channel.clone(), exited);
    (r, host, events, channel, (agent, exit))
}

/// The agent's next message but `client_alive`.
async fn msg(a: &mut (impl AsyncRead + Unpin)) -> (u16, Vec<u8>) {
    loop {
        let m = read_msg(a).await;
        if m.0 != CLIENT_ALIVE {
            return m;
        }
    }
}

/// The types of the agent's messages of the next `us` microseconds.
async fn within(a: &mut (impl AsyncRead + Unpin), us: u64) -> Vec<u16> {
    let (mut got, end) = (Vec::new(), Instant::now() + Duration::from_micros(us));
    while let Ok(m) = tokio::time::timeout_at(end, msg(a)).await {
        got.push(m.0);
    }
    got
}

fn count(n: &AtomicUsize) -> usize {
    n.load(SeqCst)
}

#[tokio::test(start_paused = true)]
async fn a_supersede_keeps_the_agent() {
    let (_r, host, events, _, (mut a, _exit)) = supervised();
    let (old, mut new) = (Leaving::new(&events, 1), Leaving::new(&events, 2));
    // The superseded attach ends after the newer one came, whatever its connection saw: no leave.
    drop(old);
    assert!(within(&mut a, 2 * GRACE).await.is_empty());
    // The newer one's `bye sign_out` is a leave at once.
    new.why = Event::ByeSignOut;
    drop(new);
    assert_eq!(within(&mut a, 1).await, [PAUSE, SHUTDOWN]);
    assert_eq!(count(&host.kills), 0);
}

#[tokio::test(start_paused = true)]
async fn a_stopped_agent_is_killed_at_its_exit_or_at_5_s() {
    for exits in [true, false] {
        let (_r, host, events, _, (mut a, exit)) = supervised();
        // No attach comes in the grace of the select that created the session: a leave.
        assert_eq!(within(&mut a, GRACE + 1).await, [PAUSE, SHUTDOWN]);
        // Its exit runs the kill; without one the kill comes at 5 s, even though the session ends before.
        let mut held = (Some(events), Some(exit));
        match exits {
            true => held.1 = None,
            false => held.0 = None,
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
        assert_eq!(count(&host.kills), usize::from(exits));
        tokio::time::sleep(SHUTDOWN_GRACE).await;
        assert_eq!(count(&host.kills), 1);
    }
}

#[tokio::test(start_paused = true)]
async fn an_attach_as_the_grace_runs_out_keeps_the_agent() {
    let (_r, host, events, channel, (mut a, _exit)) = supervised();
    // The next attach has the channel as the grace runs out, and the supervisor hears of it only after.
    let held = channel.lock().await;
    tokio::time::sleep(Duration::from_micros(GRACE + 1)).await;
    let attach = Leaving::new(&events, 1);
    drop(held);
    assert!(within(&mut a, 2 * GRACE).await.is_empty());
    drop(attach);
    assert_eq!(within(&mut a, GRACE + 1).await, [PAUSE, SHUTDOWN]);
    assert_eq!((count(&host.launches), count(&host.kills)), (0, 0));
}

#[tokio::test(start_paused = true)]
async fn an_exit_is_restarted_after_the_back_off_and_a_leave_stops_the_next_agent() {
    let (_r, host, events, _, (a, exit)) = supervised();
    let attach = Leaving::new(&events, 1);
    let exited = Instant::now();
    drop((a, exit));
    let mut b = launched(&host).await;
    assert!(exited.elapsed() >= Duration::from_micros(FIRST_DELAY));
    assert_eq!((count(&host.launches), count(&host.kills)), (1, 1));
    drop(attach);
    assert_eq!(within(&mut b.0, GRACE + 1).await, [PAUSE, SHUTDOWN]);
    // With no agent running, an attach launches.
    drop(b);
    let _attach = Leaving::new(&events, 2);
    launched(&host).await;
    assert_eq!(count(&host.launches), 2);
}

#[tokio::test(start_paused = true)]
async fn a_session_the_registry_let_go_of_launches_nothing() {
    let (_r, host, events, _, (a, exit)) = supervised();
    let attach = Leaving::new(&events, 1);
    // As at `jdv session close`: the registry lets go, the holder's attach goes on for now, the agent exits.
    drop(events);
    drop((a, exit));
    tokio::time::sleep(Duration::from_secs(60)).await;
    assert_eq!(count(&host.launches), 0);
    drop(attach);
}

#[tokio::test(start_paused = true)]
async fn an_attach_launches_and_a_leave_stops_after_30_s() {
    let (r, host) = host();
    let attach = selected(&r).await;
    let mut a = launched(&host).await;
    assert_eq!(count(&host.launches), 1);
    let left = Instant::now();
    drop(attach);
    assert_eq!(within(&mut a.0, GRACE + 1).await, [PAUSE, SHUTDOWN]);
    assert!(left.elapsed() >= Duration::from_micros(GRACE));
    tokio::time::sleep(SHUTDOWN_GRACE - Duration::from_millis(1)).await;
    assert_eq!(count(&host.kills), 0);
    tokio::time::sleep(Duration::from_millis(2)).await;
    assert_eq!(count(&host.kills), 1, "terminated at 5 s");
}

#[tokio::test(start_paused = true)]
async fn the_session_survives_its_agent() {
    let (r, host) = host();
    drop(selected(&r).await);
    let mut a = launched(&host).await;
    assert_eq!(within(&mut a.0, GRACE + 1).await, [PAUSE, SHUTDOWN]);
    drop(a);
    tokio::time::sleep(Duration::from_secs(1)).await;
    let rows: Vec<_> = r.list().into_iter().map(|s| (s.id, s.attached)).collect();
    assert_eq!(rows, [(CONSOLE.to_owned(), false)]);
    // The next attach is to the same session, and launches its next agent.
    let again = selected(&r).await;
    launched(&host).await;
    assert_eq!((r.count(), count(&host.launches)), (1, 2));
    assert!(again.leaving.is_some());
}

#[tokio::test(start_paused = true)]
async fn an_exit_with_no_console_waits_and_is_not_a_failure() {
    let (r, host) = host();
    let _attach = selected(&r).await;
    let a = launched(&host).await;
    // As at a sign-out: the console session goes, and then the agent.
    host.no_console.store(true, SeqCst);
    drop(a);
    tokio::time::sleep(Duration::from_secs(10)).await;
    assert_eq!(count(&host.launches), 1, "nothing to launch into");
    // The next console session gets its agent at the tracker's next look, with no back-off.
    host.no_console.store(false, SeqCst);
    let back = Instant::now();
    launched(&host).await;
    assert!(back.elapsed() <= Duration::from_micros(RETRY_US));
    assert_eq!(count(&host.launches), 2);
}

/// A new connection of alice's, its select sent.
async fn connect(r: &Reg) -> Client {
    let tokens = Arc::new(std::sync::Mutex::new(crate::tokens::Tokens::default()));
    let tok = crate::sign_in::lock(&tokens).issue("alice", 1000, std::time::Instant::now());
    let (_, mut c) = start_as(r.clone(), Codec::Vp9, tokens, tok.unwrap(), 0).await;
    c.send(select("owner")).await.unwrap();
    c
}

/// The next agent launched, once it is sent `start`, with that `start`.
async fn started(host: &Host) -> (Agent, Start) {
    let mut a = launched(host).await;
    loop {
        let (ty, body) = msg(&mut a.0).await;
        if ty == START {
            return (a, Start::decode(&body).unwrap());
        }
    }
}

/// Attached, its `clock_sync`s answered; the first agent sends frame 7 and tile 4, then exits: the second agent and
/// its `start`.
async fn reattached() -> (Reg, Arc<Host>, Agent, Start) {
    let (r, host) = host();
    let mut c = connect(&r).await;
    tokio::spawn(async move { while next_answering(&mut c).await.is_some() {} });
    let (mut a, start) = started(&host).await;
    let bases = (start.frame_seq_base, start.tile_seq_base);
    assert_eq!((start.epoch, bases), (1, (Some(0), Some(0))));
    let sent = [frame(7), tmsg(tile(4, 7, b""))].concat();
    a.0.write_all(&sent).await.unwrap();
    drop(a);
    let (b, start) = started(&host).await;
    (r, host, b, start)
}

#[tokio::test(start_paused = true)]
async fn an_agent_exit_while_attached_reattaches_with_a_new_epoch_and_the_bases() {
    let (_r, host, _b, start) = reattached().await;
    let bases = (start.frame_seq_base, start.tile_seq_base);
    assert_eq!((start.epoch, bases), (2, (Some(7), Some(4))));
    assert_eq!(count(&host.launches), 2);
}

#[tokio::test(start_paused = true)]
async fn a_frame_at_or_below_the_base_is_a_violation() {
    let (_r, host, mut b, _) = reattached().await;
    b.0.write_all(&frame(7)).await.unwrap();
    // That agent is ended at once (the first one's kill ran at its exit), and the next numbers on from the base.
    assert_eq!(msg(&mut b.0).await.0, SHUTDOWN);
    assert_eq!(count(&host.kills), 2);
    drop(b);
    let (_c, start) = started(&host).await;
    let got = (start.epoch, start.frame_seq_base, count(&host.launches));
    assert_eq!(got, (3, Some(7), 3));
}

#[tokio::test(start_paused = true)]
async fn thirty_seconds_of_failed_restarts_send_the_failure_reply() {
    let (r, host) = host();
    let mut c = connect(&r).await;
    let (a, _) = started(&host).await;
    host.fail.store(true, SeqCst);
    let exited = Instant::now();
    drop(a);
    let error = loop {
        if let (message_type::ERROR, body) = next_answering(&mut c).await.unwrap() {
            break ErrorMessage::decode(&body).unwrap().code;
        }
    };
    assert_eq!(error, ErrorCode::Internal);
    assert!(exited.elapsed() >= Duration::from_micros(FAIL_AFTER));
    let bye = next_answering(&mut c).await.unwrap();
    assert_eq!(Bye::decode(&bye.1).unwrap().reason, "shutdown");
    assert!(count(&host.launches) > 5, "restarts were tried");
    assert_eq!(r.count(), 1, "the session stays");
}

#[tokio::test(start_paused = true)]
async fn bye_logout_while_no_agent_runs_signs_out() {
    let (r, host) = host();
    let mut c = connect(&r).await;
    let (a, _) = started(&host).await;
    host.fail.store(true, SeqCst);
    drop(a);
    tokio::time::sleep(Duration::from_secs(1)).await;
    let bye = Bye {
        reason: "sign_out".into(),
    };
    c.send(serving::msg(message_type::BYE, FLAG_CBOR, &bye.encode()))
        .await
        .unwrap();
    assert!(
        next_answering(&mut c).await.is_none(),
        "closed with no reply, long before the bound"
    );
}

// A real clock: the create runs on a blocking thread, which a paused clock doesn't wait for.
#[tokio::test]
async fn a_launch_in_flight_as_the_registry_lets_go_is_killed() {
    let (_r, host, events, _, (a, exit)) = supervised();
    let (go, gate) = std::sync::mpsc::channel();
    *host.gate.lock().unwrap() = Some(gate);
    let _attach = Leaving::new(&events, 1);
    drop((a, exit));
    // The restart's create has begun when the registry lets go (`jdv session close`), and then it returns.
    while count(&host.launches) == 0 {
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    drop(events);
    go.send(()).unwrap();
    let mut b = launched(&host).await;
    // That agent is killed, not put in the channel: its end closes (or resets, with its startup unread), and
    // both agents' kills have run.
    let mut buf = [0; 1];
    let read = tokio::time::timeout(Duration::from_secs(5), b.0.read(&mut buf)).await;
    assert!(matches!(read.expect("the end closes"), Ok(0) | Err(_)));
    let killed = async {
        while count(&host.kills) < 2 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(5), killed)
        .await
        .expect("both kills");
    assert_eq!(count(&host.launches), 1);
}

// A real clock, as above: the create has returned, and its `put` waits for the channel when the registry lets go.
#[tokio::test]
async fn a_launch_put_as_the_registry_lets_go_is_killed() {
    let (_r, host, events, channel, (a, exit)) = supervised();
    let (go, gate) = std::sync::mpsc::channel();
    *host.gate.lock().unwrap() = Some(gate);
    let _attach = Leaving::new(&events, 1);
    drop((a, exit));
    while count(&host.launches) == 0 {
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    // The exit is handled and the create has begun: the channel is held until after the registry lets go.
    let held = channel.lock().await;
    go.send(()).unwrap();
    let mut b = launched(&host).await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    drop(events);
    drop(held);
    let mut buf = [0; 1];
    let read = tokio::time::timeout(Duration::from_secs(5), b.0.read(&mut buf)).await;
    assert!(matches!(read.expect("the end closes"), Ok(0) | Err(_)));
    assert_eq!((count(&host.launches), count(&host.kills)), (1, 2));
    assert!(!channel.lock().await.runs(), "never put in the channel");
}

#[tokio::test(start_paused = true)]
async fn a_leave_while_an_older_holder_lets_go_is_not_lost() {
    let (_r, _host, events, channel, (mut a, _exit)) = supervised();
    let old = Leaving::new(&events, 1);
    // The superseded holder is still pausing when the newer attach's token dies.
    let held = channel.lock().await;
    let mut new = Leaving::new(&events, 2);
    drop(old);
    new.why = Event::TokenExpired;
    drop(new);
    tokio::time::sleep(Duration::from_secs(1)).await;
    drop(held);
    assert_eq!(within(&mut a, 1_000_000).await, [PAUSE, SHUTDOWN]);
}
