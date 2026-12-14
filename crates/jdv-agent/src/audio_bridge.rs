//! The agent's audio thread: its commands, its source and its packets. The control loop spawns
//! it at the session's first `audio_on` 1 and talks to
//! it through bounded channels only: [`Cmd`]s in, [`Out`]s back. The thread owns the encoder and
//! the sound-server source, both made on it at the first [`Cmd::Open`], so neither exists before.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, TryRecvError, sync_channel};
use std::thread::JoinHandle;
use std::time::Duration;

use jdv_capture::audio_pulse::{Chunk, Sink};
use jdv_codec::opus::OpusEncoder;
use jdv_proto::audio::{Audio, CODEC_OPUS};

use crate::audio_frames::{Frame, Reframer};

/// Commands to the audio thread; the agent never waits for audio, so every queue is bounded.
pub const CMDS: usize = 8;
/// Chunks from the capture thread.
pub const CHUNKS: usize = 16;
/// Packets to the control loop.
pub const PACKETS: usize = 10;
/// The longest the thread waits for a chunk or a command before it looks at the other.
const POLL: Duration = Duration::from_millis(10);
/// The `AUDIO` line's period.
const SECOND_US: u64 = 1_000_000;

/// What the control loop tells the thread.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cmd {
    /// Make the source (and, the first time, the encoder) unless there is one.
    Open,
    /// Whether a client is listening: the source is corked while not.
    Sending(bool),
    /// The next packet is `first`, and the encoder is reset for it.
    First,
    /// Drop the source, unloading its sink, and end.
    Shutdown,
}

/// What the thread tells the control loop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Out {
    /// One `audio` body and when it was queued.
    Packet { queued_us: u64, body: Vec<u8> },
    /// The outcome of an `Open`, or `false` once when a source is lost.
    Source(bool),
}

/// The control loop's ends of the thread.
pub struct Link {
    pub cmd: SyncSender<Cmd>,
    pub rx: Receiver<Out>,
    /// The longest a packet waited for the control loop, stored there and read and cleared
    /// here once a second.
    pub waited: Arc<AtomicU64>,
    pub done: JoinHandle<()>,
}

/// The sound-server source, as the thread uses it.
pub trait AudioSource {
    fn cork(&mut self, cork: bool);
}

/// The audio encoder, as the thread uses it.
pub trait Encoder {
    fn encode(&mut self, pcm: &[f32; 1920]) -> Result<Vec<u8>, String>;
    fn reset(&mut self);
}

impl AudioSource for Sink {
    fn cork(&mut self, cork: bool) {
        Sink::cork(self, cork);
    }
}

impl Encoder for OpusEncoder {
    fn encode(&mut self, pcm: &[f32; 1920]) -> Result<Vec<u8>, String> {
        OpusEncoder::encode(self, pcm)
    }
    fn reset(&mut self) {
        OpusEncoder::reset(self);
    }
}

/// Starts the thread. `make_source` gets the session id and the sending end of a chunk queue of
/// [`CHUNKS`] (the real one is `Sink::open`); `make_encoder`'s real one is `OpusEncoder::new`;
/// `clock` gives CLOCK_MONOTONIC µs. The `AUDIO` line goes to stderr.
pub fn spawn<S, E, MS, ME, C>(session: String, make_source: MS, make_encoder: ME, clock: C) -> Link
where
    S: AudioSource,
    E: Encoder,
    MS: FnMut(&str, SyncSender<Chunk>) -> Result<S, String> + Send + 'static,
    ME: FnMut() -> Result<E, String> + Send + 'static,
    C: Fn() -> u64 + Send + 'static,
{
    spawn_logged(session, make_source, make_encoder, clock, |l: &str| {
        eprintln!("{l}")
    })
}

/// [`spawn`], with the `AUDIO` line given to `log`.
fn spawn_logged<S, E, MS, ME, C, L>(
    session: String,
    make_source: MS,
    make_encoder: ME,
    clock: C,
    log: L,
) -> Link
where
    S: AudioSource,
    E: Encoder,
    MS: FnMut(&str, SyncSender<Chunk>) -> Result<S, String> + Send + 'static,
    ME: FnMut() -> Result<E, String> + Send + 'static,
    C: Fn() -> u64 + Send + 'static,
    L: FnMut(&str) + Send + 'static,
{
    let (cmd, cmds) = sync_channel(CMDS);
    let (out, rx) = sync_channel(PACKETS);
    let waited = Arc::<AtomicU64>::default();
    let w = waited.clone();
    let done = std::thread::spawn(move || {
        let mut t = Thread {
            source: None,
            session,
            make_source,
            make_encoder,
            clock,
            out,
            encoder: None,
            sending: false,
            report: None,
            reframer: Reframer::new(),
            seq: 0,
            first: true,
            waited: w,
            log,
            stats: Stats::default(),
        };
        t.run(&cmds);
    });
    Link {
        cmd,
        rx,
        waited,
        done,
    }
}

/// One second's counts for the `AUDIO` line.
#[derive(Default)]
struct Stats {
    since_us: u64,
    sent: u64,
    dropped: u64,
    encode_us_max: u64,
}

struct Thread<S, E, MS, ME, C, L> {
    /// Dropped first, which unloads its sink.
    source: Option<(S, Receiver<Chunk>)>,
    session: String,
    make_source: MS,
    make_encoder: ME,
    clock: C,
    out: SyncSender<Out>,
    encoder: Option<E>,
    sending: bool,
    /// A `Source` report the full packet queue has not taken yet.
    report: Option<bool>,
    reframer: Reframer,
    /// The next `audio_seq`, for the life of the thread.
    seq: u64,
    /// The next packet is `first`, and the encoder is reset for it.
    first: bool,
    waited: Arc<AtomicU64>,
    log: L,
    stats: Stats,
}

impl<S, E, MS, ME, C, L> Thread<S, E, MS, ME, C, L>
where
    S: AudioSource,
    E: Encoder,
    MS: FnMut(&str, SyncSender<Chunk>) -> Result<S, String>,
    ME: FnMut() -> Result<E, String>,
    C: Fn() -> u64,
    L: FnMut(&str),
{
    /// Until `Shutdown` or a closed `cmd`.
    fn run(&mut self, cmds: &Receiver<Cmd>) {
        loop {
            if let Some(ok) = self.report
                && self.out.try_send(Out::Source(ok)).is_ok()
            {
                self.report = None;
            }
            self.second();
            // With a source, the wait is for its chunks; without, for a command.
            let Some((_, chunks)) = &self.source else {
                match cmds.recv_timeout(POLL) {
                    Ok(Cmd::Shutdown) | Err(RecvTimeoutError::Disconnected) => return,
                    Ok(c) => self.command(c),
                    Err(RecvTimeoutError::Timeout) => {}
                }
                continue;
            };
            let got = chunks.recv_timeout(POLL);
            // The commands sent before the chunk arrived apply to it.
            loop {
                match cmds.try_recv() {
                    Ok(Cmd::Shutdown) | Err(TryRecvError::Disconnected) => return,
                    Ok(c) => self.command(c),
                    Err(TryRecvError::Empty) => break,
                }
            }
            match got {
                // Encoded while sending, else discarded.
                Ok(chunk) if self.sending => self.chunk(&chunk),
                Ok(_) | Err(RecvTimeoutError::Timeout) => {}
                // The stream failed or the server went.
                Err(RecvTimeoutError::Disconnected) => {
                    self.source = None;
                    self.fail("the stream closed");
                }
            }
        }
    }

    /// Frames, encodes and queues one chunk.
    fn chunk(&mut self, chunk: &Chunk) {
        let mut frames = Vec::new();
        self.reframer
            .push(&chunk.samples, chunk.time_us, &mut |f| frames.push(f));
        for f in frames {
            self.packet(&f);
        }
    }

    /// Encodes one frame and offers it to the control loop; a full queue drops it.
    fn packet(&mut self, f: &Frame) {
        let Some(enc) = &mut self.encoder else { return };
        let first = self.first || f.first;
        if first {
            enc.reset();
        }
        let t0 = (self.clock)();
        let payload = enc.encode(&f.pcm);
        let queued_us = (self.clock)();
        let s = &mut self.stats;
        s.encode_us_max = s.encode_us_max.max(queued_us.saturating_sub(t0));
        let audio_seq = self.seq;
        self.seq += 1;
        // A failed encode is a dropped packet, as a full queue is.
        let sent = payload.is_ok_and(|payload| {
            let body = Audio {
                audio_seq,
                capture_us: f.capture_us,
                codec: CODEC_OPUS,
                first,
                payload: &payload,
            }
            .encode();
            self.out.try_send(Out::Packet { queued_us, body }).is_ok()
        });
        if sent {
            s.sent += 1;
        } else {
            s.dropped += 1;
        }
        self.first = !sent;
    }

    /// Prints the `AUDIO` line once a second while sending.
    fn second(&mut self) {
        if !self.sending {
            return;
        }
        let now = (self.clock)();
        if now < self.stats.since_us.saturating_add(SECOND_US) {
            return;
        }
        let s = std::mem::replace(
            &mut self.stats,
            Stats {
                since_us: now,
                ..Stats::default()
            },
        );
        let wait = self.waited.swap(0, Ordering::Relaxed);
        let state = u8::from(self.source.is_some());
        (self.log)(&format!(
            "AUDIO sent={} dropped={} encode_us_max={} wait_us_max={wait} state={state}",
            s.sent, s.dropped, s.encode_us_max
        ));
    }

    fn command(&mut self, c: Cmd) {
        match c {
            Cmd::Open if self.source.is_none() => self.open(),
            Cmd::Sending(on) => {
                if on && !self.sending {
                    // A start: a new run, and a new second for the `AUDIO` line.
                    self.reframer.gap();
                    self.first = true;
                    self.stats = Stats {
                        since_us: (self.clock)(),
                        ..Stats::default()
                    };
                    self.waited.store(0, Ordering::Relaxed);
                }
                self.sending = on;
                if let Some((s, _)) = &mut self.source {
                    s.cork(!on);
                }
            }
            Cmd::First => self.first = true,
            Cmd::Open | Cmd::Shutdown => {}
        }
    }

    /// Makes the encoder once and a source, and reports the outcome.
    fn open(&mut self) {
        if self.encoder.is_none() {
            match (self.make_encoder)() {
                Ok(e) => self.encoder = Some(e),
                Err(e) => return self.fail(&e),
            }
        }
        let (tx, chunks) = sync_channel(CHUNKS);
        match (self.make_source)(&self.session, tx) {
            Ok(mut s) => {
                s.cork(!self.sending);
                self.source = Some((s, chunks));
                // A new source: a new run.
                self.reframer.gap();
                self.first = true;
                self.report = Some(true);
            }
            Err(e) => self.fail(&e),
        }
    }

    fn fail(&mut self, e: &str) {
        eprintln!("audio: no source: {e}");
        self.report = Some(false);
    }
}

#[cfg(test)]
mod tests;
