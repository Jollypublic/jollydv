//! Spike relay: spawns `jdv-agent` on one end of a socketpair (its stdin and
//! stdout, so no `unsafe`) with spec/local-channel.md §1's argv, drives its startup over the
//! `AgentChannel` (`ready`, `layout_report`, then `start` epoch 1 and `started`), relays
//! `video_frame` to the client and each client `frame_ack` back as the local `ack` (§3), and
//! tells the agent when the client's video slot is full. The one epoch never ends (no `pause`).
//! Spike-only.

use std::ffi::OsString;
use std::io;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream as StdUnixStream;
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use jdv_proto::frame::Header;
use jdv_proto::local::{self, Ack, Start, Started};
use jdv_proto::media::{Backpressure, Codec, FrameAck, TYPE_BACKPRESSURE, VideoFrame};
use jdv_transport::Transport;
use tokio::net::UnixStream;
use tokio::process::{Child, Command};

use crate::agent_relay::{AgentChannel, ChannelError};

const TYPE_VIDEO_FRAME: u16 = 0x0100;
const TYPE_FRAME_ACK: u16 = 0x0102;
/// The local `ack`, jdvd → agent.
const TYPE_ACK: u16 = 0x7F05;
const TYPE_START: u16 = 0x7F01;
const TYPE_STARTED: u16 = 0x7F08;
/// The spike's one session and epoch, and `start`'s defaults (10 Mbit/s, 30 fps, §3).
const SESSION: &str = "spike";
const EPOCH: u64 = 1;
const MAX_BITRATE_BPS: u64 = 10_000_000;
const MAX_FPS: u64 = 30;
/// What the agent gets of jdvd's environment, where set: §1's list plus the OpenH264 override.
const AGENT_ENV: &str = "HOME USER LOGNAME SHELL PATH LANG DISPLAY XAUTHORITY XDG_RUNTIME_DIR \
                         RUST_LOG JDV_OPENH264_LIB";

fn bad(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.into())
}

fn chan(e: ChannelError) -> io::Error {
    match e {
        ChannelError::Timeout => {
            io::Error::new(io::ErrorKind::TimedOut, "agent: startup timed out")
        }
        e => bad(format!("agent: {e:?}")),
    }
}

/// The line jdvd logs when it queues a frame for the WebSocket.
pub fn hop_line(frame_seq: u64, ws_send_us: u64) -> String {
    format!("HOP jdvd {frame_seq} {ws_send_us}")
}

/// The agent's display: jdvd's own `DISPLAY`, which must be set, as `:<n>` (§1).
pub fn display(v: Option<OsString>) -> io::Result<String> {
    let d = v
        .and_then(|d| d.into_string().ok())
        .filter(|d| d.starts_with(':'));
    let e = "DISPLAY must be set to the X display to capture, as :<n>";
    d.ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, e))
}

/// `AGENT_ENV` as `get` (`std::env::var_os` in production) finds it.
pub fn agent_env(get: impl Fn(&str) -> Option<OsString>) -> Vec<(&'static str, OsString)> {
    let keys = AGENT_ENV.split_whitespace();
    keys.filter_map(|k| Some((k, get(k)?))).collect()
}

/// Starts `program --session spike --display <display>` with only `env`, and one end of a
/// socketpair as both stdin and stdout; returns the child and our end. The agent's stderr (its
/// HOP lines) is inherited.
pub fn spawn_agent(
    program: &Path,
    display: &str,
    env: Vec<(&'static str, OsString)>,
) -> io::Result<(Child, UnixStream)> {
    let (ours, theirs) = StdUnixStream::pair()?;
    ours.set_nonblocking(true)?;
    let stdin = Stdio::from(OwnedFd::from(theirs.try_clone()?));
    let stdout = Stdio::from(OwnedFd::from(theirs));
    let child = Command::new(program)
        .args(["--session", SESSION, "--display", display])
        .env_clear()
        .envs(env)
        .stdin(stdin)
        .stdout(stdout)
        .kill_on_drop(true)
        .spawn()?;
    Ok((child, UnixStream::from_std(ours)?))
}

/// §1 and §3's startup: `ready` then `layout_report` within 10 s of spawn, then `start` (epoch 1,
/// `codec`, which `ready.codecs` must hold, and the defaults) and its `started` within 10 s.
/// Anything else before `started` is dropped (§3).
pub async fn start_agent(agent: &mut AgentChannel, codec: Codec) -> io::Result<()> {
    agent.startup().await.map_err(chan)?;
    if !agent.codecs().contains(&codec) {
        let offered = agent.codecs();
        return Err(bad(format!(
            "agent cannot encode {codec:?}, only {offered:?}"
        )));
    }
    let (max_bitrate_bps, max_fps) = (MAX_BITRATE_BPS, MAX_FPS);
    let start = Start {
        epoch: EPOCH,
        codec,
        max_bitrate_bps,
        max_fps,
        frame_seq_base: None,
        tile_seq_base: None,
        files: None,
    }
    .encode();
    agent
        .send(local::encode_message(TYPE_START, 0, true, &start))
        .await
        .map_err(chan)?;
    let started = async {
        loop {
            let m = agent.next().await.map_err(chan)?;
            if m.ty.id == TYPE_STARTED {
                let s = Started::decode(&m.body).map_err(|e| bad(format!("started: {e:?}")))?;
                return match s.epoch {
                    EPOCH => Ok(()),
                    n => Err(bad(format!("agent started epoch {n}"))),
                };
            }
        }
    };
    let late = |_| chan(ChannelError::Timeout);
    tokio::time::timeout(Duration::from_secs(10), started)
        .await
        .map_err(late)?
}

/// The next `video_frame` from the agent as `(frame_seq, header + body)`; the spike drops the
/// rest (tiles, cursor, layout, clipboard). `None` once the agent has closed. Cancel-safe.
async fn next_frame(agent: &mut AgentChannel) -> Option<io::Result<(u64, Vec<u8>)>> {
    loop {
        let m = match agent.next().await {
            Err(ChannelError::Closed) => return None,
            Err(e) => return Some(Err(chan(e))),
            Ok(m) if m.ty.id != TYPE_VIDEO_FRAME => continue,
            Ok(m) => m,
        };
        let f = VideoFrame::decode(&m.body).map_err(|e| bad(format!("agent video_frame: {e:?}")));
        let msg = local::encode_message(TYPE_VIDEO_FRAME, 1, false, &m.body);
        return Some(f.map(|f| (f.frame_seq, msg)));
    }
}

fn backpressure_msg(state: Backpressure) -> Vec<u8> {
    let body = state.encode();
    let h = Header {
        channel: 0,
        message_type: TYPE_BACKPRESSURE,
        flags: 0,
        length: body.len() as u32,
    };
    [h.encode().as_slice(), body.as_slice()].concat()
}

/// Relays between the started agent and the client until either side ends.
/// Returns `Ok` on a clean close from either side and `Err` on a protocol or I/O error.
/// `now_us` supplies the `ws_send_us` stamp (CLOCK_MONOTONIC in production).
pub async fn relay<T: Transport>(
    mut agent: AgentChannel,
    mut client: T,
    now_us: impl Fn() -> u64,
) -> io::Result<()> {
    let mut full = false;
    loop {
        let mut set = None; // a backpressure state to tell the agent
        tokio::select! {
            m = next_frame(&mut agent) => match m {
                None => return Ok(()),
                Some(Err(e)) => return Err(e),
                Some(Ok((frame_seq, msg))) => match client.send(msg) {
                    Ok(out) => {
                        eprintln!("{}", hop_line(frame_seq, now_us()));
                        // A frame still unsent was replaced: the client cannot keep up.
                        if out.replaced_unsent && !full {
                            set = Some(Backpressure::Full);
                        } else if !out.replaced_unsent && full {
                            set = Some(Backpressure::Drained);
                        }
                    }
                    Err(jdv_transport::TransportError::Closed) => return Ok(()),
                    Err(e) => return Err(bad(format!("client send: {e}"))),
                },
            },
            c = client.recv() => match c.map_err(|e| bad(format!("client: {e}")))? {
                None => return Ok(()),
                // The client is decoding again, so let the agent resume.
                Some(inc) if inc.known && inc.header.message_type == TYPE_FRAME_ACK => {
                    let a = FrameAck::decode(&inc.body);
                    let a = a.map_err(|e| bad(format!("frame_ack: {e:?}")))?;
                    let ack = Ack {
                        frame_seq: a.frame_seq,
                        client_decoded_us: a.decoded_us,
                        jdvd_recv_us: now_us(),
                    };
                    let msg = local::encode_message(TYPE_ACK, 0, false, &ack.encode());
                    agent.send(msg).await.map_err(chan)?;
                    if full {
                        set = Some(Backpressure::Drained);
                    }
                }
                Some(_) => {} // the spike has no other client traffic
            },
        }
        if let Some(state) = set {
            full = state == Backpressure::Full;
            agent.send(backpressure_msg(state)).await.map_err(chan)?;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use jdv_proto::frame::HEADER_LEN;
    use jdv_proto::local::{LayoutReport, Monitor, Ready};
    use jdv_proto::media::Codec;
    use jdv_transport::{Incoming, SendOutcome, TransportError};
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::sync::mpsc;
    use tokio::time::timeout;

    fn frame_msg(seq: u64) -> Vec<u8> {
        let body = VideoFrame {
            frame_seq: seq,
            capture_us: 1,
            monitor_id: 0,
            codec: Codec::Vp9,
            keyframe: false,
            regions: vec![],
            payload: &[7; 5],
        }
        .encode()
        .unwrap();
        let h = Header {
            channel: 1,
            message_type: TYPE_VIDEO_FRAME,
            flags: 0,
            length: body.len() as u32,
        };
        [h.encode().as_slice(), &body].concat()
    }

    fn ack_incoming(seq: u64) -> Incoming {
        let body = FrameAck {
            frame_seq: seq,
            decoded_us: 9,
        }
        .encode()
        .to_vec();
        Incoming {
            header: Header {
                channel: 0,
                message_type: TYPE_FRAME_ACK,
                flags: 0,
                length: body.len() as u32,
            },
            known: true,
            body,
        }
    }

    struct Fake {
        sent: Arc<Mutex<Vec<Vec<u8>>>>,
        /// `replaced_unsent` for each successive send (false once exhausted).
        replaced: Mutex<Vec<bool>>,
        inbox: mpsc::UnboundedReceiver<Incoming>,
    }

    impl Transport for Fake {
        fn send(&self, msg: Vec<u8>) -> Result<SendOutcome, TransportError> {
            self.sent.lock().unwrap().push(msg);
            let mut r = self.replaced.lock().unwrap();
            let replaced_unsent = if r.is_empty() { false } else { r.remove(0) };
            Ok(SendOutcome { replaced_unsent })
        }
        async fn recv(&mut self) -> Result<Option<Incoming>, TransportError> {
            Ok(self.inbox.recv().await)
        }
    }

    type Sent = Arc<Mutex<Vec<Vec<u8>>>>;

    fn fake(replaced: Vec<bool>) -> (Fake, mpsc::UnboundedSender<Incoming>, Sent) {
        let (tx, inbox) = mpsc::unbounded_channel();
        let sent = Sent::default();
        let f = Fake {
            sent: sent.clone(),
            replaced: Mutex::new(replaced),
            inbox,
        };
        (f, tx, sent)
    }

    fn agent_msg(id: u16, body: &[u8]) -> Vec<u8> {
        let t = local::AGENT_TO_JDVD.iter().find(|t| t.id == id).unwrap();
        local::encode_message(id, t.channel, t.cbor, body)
    }

    fn ready(codecs: Vec<Codec>) -> Vec<u8> {
        agent_msg(
            0x7F07,
            &Ready {
                proto: 1,
                codecs,
                audio: vec![],
            }
            .encode(),
        )
    }

    fn report() -> Vec<u8> {
        let (w, h, scale) = (1920, 1080, 1.0);
        let m = Monitor {
            id: 0,
            w,
            h,
            scale,
            x: 0,
            y: 0,
        };
        agent_msg(0x7F10, &LayoutReport { monitors: vec![m] }.encode())
    }

    fn started(epoch: u64) -> Vec<u8> {
        agent_msg(TYPE_STARTED, &Started { epoch }.encode())
    }

    /// jdvd's channel and a scripted agent's end of a socketpair.
    fn pair() -> (AgentChannel, UnixStream) {
        let (agent, ours) = UnixStream::pair().unwrap();
        (AgentChannel::new(ours, 8), agent)
    }

    /// One jdvd → agent message, checked against the local table: its name and body.
    async fn read_msg(s: &mut UnixStream) -> (&'static str, Vec<u8>) {
        let mut m = vec![0u8; HEADER_LEN];
        s.read_exact(&mut m).await.unwrap();
        m.resize(HEADER_LEN + Header::decode(&m).unwrap().length as usize, 0);
        s.read_exact(&mut m[HEADER_LEN..]).await.unwrap();
        let t = local::validate_message(local::Dir::JdvdToAgent, &m).unwrap();
        (t.name, m.split_off(HEADER_LEN))
    }

    /// The startup against a scripted agent, which sends frame 0 before `started`.
    async fn started_pair() -> (AgentChannel, UnixStream) {
        let (mut ch, mut agent) = pair();
        let jdvd = tokio::spawn(async move { start_agent(&mut ch, Codec::Vp9).await.map(|_| ch) });
        agent
            .write_all(&ready(vec![Codec::H264, Codec::Vp9]))
            .await
            .unwrap();
        // Nothing reaches the agent before its `layout_report`.
        let early = timeout(Duration::from_millis(50), agent.read(&mut [0u8; 1])).await;
        assert!(early.is_err());
        agent.write_all(&report()).await.unwrap();
        let (name, body) = read_msg(&mut agent).await;
        let (max_bitrate_bps, max_fps) = (10_000_000, 30);
        let want = Start {
            epoch: 1,
            codec: Codec::Vp9,
            max_bitrate_bps,
            max_fps,
            frame_seq_base: None,
            tile_seq_base: None,
            files: None,
        };
        assert_eq!((name, Start::decode(&body).unwrap()), ("start", want));
        agent.write_all(&frame_msg(0)).await.unwrap(); // dropped
        agent.write_all(&started(1)).await.unwrap();
        (jdvd.await.unwrap().unwrap(), agent)
    }

    #[test]
    fn hop_line_format() {
        assert_eq!(hop_line(42, 1000), "HOP jdvd 42 1000");
    }

    #[test]
    fn display_comes_from_jdvds_environment() {
        assert_eq!(display(Some(":3".into())).unwrap(), ":3");
        for d in [None, Some("".into()), Some("localhost:10.0".into())] {
            let e = display(d).unwrap_err();
            assert!(e.to_string().contains("DISPLAY must be set"));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn startup_times_out_after_10s() {
        // `ready` without `layout_report`.
        let (mut ch, mut agent) = pair();
        agent.write_all(&ready(vec![Codec::Vp9])).await.unwrap();
        let e = start_agent(&mut ch, Codec::Vp9).await.unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::TimedOut);
        // `start` sent, no `started`.
        let (mut ch, mut agent) = pair();
        let jdvd = tokio::spawn(async move { start_agent(&mut ch, Codec::Vp9).await });
        agent.write_all(&ready(vec![Codec::Vp9])).await.unwrap();
        agent.write_all(&report()).await.unwrap();
        assert_eq!(read_msg(&mut agent).await.0, "start");
        let e = jdvd.await.unwrap().unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::TimedOut);
    }

    #[tokio::test]
    async fn a_codec_the_agent_lacks_or_another_epoch_is_refused() {
        let (mut ch, mut agent) = pair();
        agent.write_all(&ready(vec![Codec::Vp9])).await.unwrap();
        agent.write_all(&report()).await.unwrap();
        let e = start_agent(&mut ch, Codec::H264).await.unwrap_err();
        assert!(e.to_string().contains("cannot encode H264"), "{e}");
        drop(ch);
        let mut rest = Vec::new();
        agent.read_to_end(&mut rest).await.unwrap();
        assert!(rest.is_empty()); // no `start`
        let (mut ch, mut agent) = pair();
        for m in [ready(vec![Codec::Vp9]), report(), started(2)] {
            agent.write_all(&m).await.unwrap();
        }
        let e = start_agent(&mut ch, Codec::Vp9).await.unwrap_err();
        assert!(e.to_string().contains("epoch 2"), "{e}");
    }

    #[tokio::test]
    async fn relays_frames_acks_and_backpressure() {
        let (ch, agent_far) = started_pair().await;
        let (mut agent_far_r, mut agent_far_w) = tokio::io::split(agent_far);
        let (client, client_tx, sent) = fake(vec![false, true, true, false]);
        let task = tokio::spawn(relay(ch, client, || 5));

        // frame 1 is fine; frame 2 replaces an unsent one, so the agent hears `Full` once.
        // A layout_report is not relayed, nor was frame 0, sent before `started`.
        agent_far_w.write_all(&report()).await.unwrap();
        for seq in 1..=3 {
            agent_far_w.write_all(&frame_msg(seq)).await.unwrap();
        }
        let mut got = vec![0u8; HEADER_LEN + 1];
        agent_far_r.read_exact(&mut got).await.unwrap();
        let h = Header::decode(&got).unwrap();
        assert_eq!(
            (h.channel, h.message_type, got[HEADER_LEN]),
            (0, TYPE_BACKPRESSURE, 1)
        );

        // an ack goes back to the agent as the local `ack`, then `Drained` since we were full
        client_tx.send(ack_incoming(1)).unwrap();
        let mut ack = vec![0u8; HEADER_LEN + Ack::LEN];
        agent_far_r.read_exact(&mut ack).await.unwrap();
        let t = local::validate_message(local::Dir::JdvdToAgent, &ack).unwrap();
        let a = Ack::decode(&ack[HEADER_LEN..]).unwrap();
        let fields = (t.name, a.frame_seq, a.client_decoded_us, a.jdvd_recv_us);
        assert_eq!(fields, ("ack", 1, 9, 5));
        agent_far_r.read_exact(&mut got).await.unwrap();
        assert_eq!(got[HEADER_LEN], 0);

        assert_eq!(sent.lock().unwrap().len(), 3);
        assert_eq!(sent.lock().unwrap()[0], frame_msg(1));
        drop(client_tx);
        task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn invalid_agent_data_ends_the_relay_with_an_error() {
        let (ch, mut far) = started_pair().await;
        let (client, _tx, sent) = fake(vec![]);
        let task = tokio::spawn(relay(ch, client, || 0));
        far.write_all(&[9; 16]).await.unwrap();
        assert!(task.await.unwrap().is_err());
        assert!(sent.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn spawns_the_agent_with_the_local_channel_argv_and_env() {
        let dir = std::env::temp_dir().join(format!("jdvd-spike-agent-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let script = dir.join("agent.sh");
        // Echoes a line from stdin, its argv and three variables, all over the socketpair.
        let body = "#!/bin/sh\nread -r l\nprintf '%s|' \"$l\" \"$@\" \"$DISPLAY\" \
                    \"$JDV_OPENH264_LIB\" \"${HOME-unset}\"\n";
        std::fs::write(&script, body).unwrap();
        let mode = std::os::unix::fs::PermissionsExt::from_mode(0o700);
        std::fs::set_permissions(&script, mode).unwrap();
        let env = agent_env(|k| match k {
            "DISPLAY" => Some(":7".into()),
            "JDV_OPENH264_LIB" => Some("/x.so".into()),
            _ => None,
        });
        let (mut child, mut s) = spawn_agent(&script, ":7", env).unwrap();
        s.write_all(b"in\n").await.unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).await.unwrap();
        // jdvd's own HOME is not passed: the agent gets only the listed variables jdvd has.
        assert_eq!(out, "in|--session|spike|--display|:7|:7|/x.so|unset|");
        assert!(child.wait().await.unwrap().success());
        assert_eq!(agent_env(|k| Some(k.into())).len(), 11); // all of §1 and the override
    }
}
