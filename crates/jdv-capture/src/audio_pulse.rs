//! The sound-server client: what the agent asks the session
//! user's PulseAudio-compatible server for, and how a recorded buffer becomes a chunk for the audio thread.
//! The pure half is tested without a server; [`Sink`] is the connection over `libpulse-binding`.

use std::cell::RefCell;
use std::rc::Rc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, Sender, SyncSender, TrySendError};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use jdv_clock::monotonic_us;

use libpulse_binding::callbacks::ListResult;
use libpulse_binding::context::{Context, FlagSet, State as ContextState};
use libpulse_binding::def::{BufferAttr, INVALID_INDEX};
use libpulse_binding::mainloop::threaded::Mainloop;
use libpulse_binding::sample::{Format, Spec};
use libpulse_binding::stream::{FlagSet as StreamFlags, PeekResult, State as StreamState, Stream};

/// 48000 Hz.
pub const RATE: u32 = 48_000;
/// Stereo.
pub const CHANNELS: u8 = 2;
/// A 20 ms fragment, 960 frames of 2 channels of 4-byte floats.
pub const FRAGMENT_BYTES: u32 = 7680;
/// A chunk handed to the audio thread holds at most this many samples.
pub const CHUNK_MAX_SAMPLES: usize = 16_384;
/// The one module the client loads.
pub const MODULE: &str = "module-null-sink";
/// The prefix of every JollyDV sink's name.
pub const SINK_PREFIX: &str = "jdv-";
/// PulseAudio's placeholder sink on a host with no sound card.
pub const PLACEHOLDER_SINK: &str = "auto_null";

/// What the client asks the server for, for one session, and nothing else.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Requests {
    /// `jdv-<session id>`.
    pub sink: String,
    /// Always [`MODULE`].
    pub module: &'static str,
    /// The module's argument string.
    pub module_args: String,
    /// The one source recorded: the sink's monitor.
    pub source: String,
    /// The record stream's sample spec.
    pub spec: Spec,
    /// The record stream's fragment size in bytes.
    pub fragsize: u32,
}

impl Requests {
    /// Refuses an id outside `[A-Za-z0-9_-]{1,64}`, so it can't add a module argument.
    pub fn for_session(id: &str) -> Result<Requests, String> {
        let valid = (1..=64).contains(&id.len())
            && id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
        if !valid {
            return Err(format!(
                "audio: session id {id:?} is not [A-Za-z0-9_-]{{1,64}}"
            ));
        }
        let sink = format!("{SINK_PREFIX}{id}");
        Ok(Requests {
            module_args: format!(
                "sink_name={sink} rate={RATE} channels={CHANNELS} sink_properties=device.description=JollyDV"
            ),
            source: format!("{sink}.monitor"),
            sink,
            module: MODULE,
            spec: Spec {
                format: Format::F32le,
                rate: RATE,
                channels: CHANNELS,
            },
            fragsize: FRAGMENT_BYTES,
        })
    }
}

/// The context's connect flags: no autospawn, so a host with no running sound server gets none started.
pub fn connect_flags() -> FlagSet {
    FlagSet::NOAUTOSPAWN
}

/// Whether to make the session's sink the default, given the server's current default sink.
pub fn should_set_default(current: Option<&str>) -> bool {
    match current {
        None => true,
        Some(name) => name == PLACEHOLDER_SINK || name.starts_with(SINK_PREFIX),
    }
}

/// The module that owns a sink, from the server's module list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Owner {
    pub index: u32,
    pub name: String,
}

/// A sink as the server lists it, with the fields the clean-up (`stale`) reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListedSink {
    pub name: String,
    /// `None` for a sink no module owns.
    pub owner: Option<Owner>,
}

/// The clean-up: the modules to unload, those of the null sinks named `jdv-*` other than the session's own. A sink is a
/// null sink when its owner module is [`MODULE`] (PulseAudio and `pipewire-pulse` both say so in the module
/// list), so no other kind of sink is ever unloaded.
pub fn stale(sinks: &[ListedSink], id: &str) -> Vec<u32> {
    let own = format!("{SINK_PREFIX}{id}");
    sinks
        .iter()
        .filter(|s| s.name.starts_with(SINK_PREFIX) && s.name != own)
        .filter_map(|s| s.owner.as_ref())
        .filter(|o| o.name == MODULE)
        .map(|o| o.index)
        .collect()
}

/// One buffer from the record stream: interleaved stereo, left first.
#[derive(Debug, Clone, PartialEq)]
pub struct Chunk {
    /// CLOCK_MONOTONIC µs of the first sample.
    pub time_us: u64,
    pub samples: Vec<f32>,
}

/// Turns one buffer of little-endian f32 stereo, whose first sample is at `time_us`, into a chunk and offers it
/// to the audio thread without waiting. A partial frame at the end is dropped; past
/// [`CHUNK_MAX_SAMPLES`] the oldest frames are, and `time_us` moves to the first one kept. A full queue drops the
/// chunk and counts it in `dropped`; a closed one drops it uncounted (the audio thread has gone). Less than one
/// frame sends nothing.
pub fn deliver(bytes: &[u8], time_us: u64, tx: &SyncSender<Chunk>, dropped: &AtomicU64) {
    const FRAME_BYTES: usize = 4 * CHANNELS as usize;
    let frames = bytes.len() / FRAME_BYTES;
    let kept = frames.min(CHUNK_MAX_SAMPLES / usize::from(CHANNELS));
    if kept == 0 {
        return;
    }
    let skipped = frames - kept;
    let samples = bytes[skipped * FRAME_BYTES..frames * FRAME_BYTES]
        .as_chunks::<4>()
        .0
        .iter()
        .map(|b| f32::from_le_bytes(*b))
        .collect();
    let chunk = Chunk {
        time_us: time_us + skipped as u64 * 1_000_000 / u64::from(RATE),
        samples,
    };
    if let Err(TrySendError::Full(_)) = tx.try_send(chunk) {
        dropped.fetch_add(1, Ordering::Relaxed);
    }
}

/// One server operation of [`Sink::open`], in [`Requests::plan`]'s order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// Unload a stale sink's module.
    Unload(u32),
    /// Load [`MODULE`] with [`Requests::module_args`].
    Load,
    /// Make the session's sink the default.
    SetDefault,
}

impl Requests {
    /// What `open` does, given the server's sinks and its default sink: the [`stale`] sinks' modules unloaded
    /// first, then the module loaded only if no sink has the session's name, then the default set only when
    /// [`set_default`] says so. The record stream follows.
    pub fn plan(&self, sinks: &[ListedSink], default: Option<&str>) -> Vec<Step> {
        let id = &self.sink[SINK_PREFIX.len()..];
        let absent = sinks.iter().all(|s| s.name != self.sink);
        let load = absent.then_some(Step::Load);
        let default = should_set_default(default).then_some(Step::SetDefault);
        let unload = stale(sinks, id).into_iter().map(Step::Unload);
        unload.chain(load).chain(default).collect()
    }
}

/// How long `open` waits for the server, to connect and then for the rest.
const OPEN_WAIT: Duration = Duration::from_secs(2);
/// How long dropping a [`Sink`] waits for its module's unload.
const UNLOAD_WAIT: Duration = Duration::from_millis(500);

/// A callback that sends its one answer on `tx`.
fn answer<T: 'static>(tx: Sender<T>) -> impl FnMut(T) + 'static {
    move |v| {
        let _ = tx.send(v);
    }
}

/// The session's sink and its one record stream, on a threaded mainloop of its own. Every call into
/// the binding holds the loop's lock, and the loop's thread runs the callbacks with it held, so the stream they
/// share through `Rc<RefCell<_>>` is never used by both threads at once.
pub struct Sink {
    // Dropped in this order, once `drop` has stopped the loop.
    stream: Option<Rc<RefCell<Stream>>>,
    /// The module of `jdv-<id>`, loaded or found, unloaded on drop.
    module: Option<u32>,
    ctx: Context,
    ml: Mainloop,
}

impl Sink {
    /// Connects to the session user's own server (no server name) with [`connect_flags`], does the plan's steps
    /// and opens the record stream, whose buffers go to `tx` through [`deliver`]. `tx` is closed if this fails,
    /// if the stream fails or the server is lost later, and when the `Sink` is dropped.
    pub fn open(id: &str, tx: SyncSender<Chunk>) -> Result<Sink, String> {
        Sink::open_at(None, id, tx)
    }

    fn open_at(server: Option<&str>, id: &str, tx: SyncSender<Chunk>) -> Result<Sink, String> {
        let req = Requests::for_session(id)?;
        let mut sink = Sink::connect(server)?;
        sink.locked(|sink| sink.start(&req, tx)).map(|()| sink)
    }

    /// Corks (true) or uncorks the record stream, unless it has failed (the binding would panic).
    pub fn cork(&mut self, cork: bool) {
        self.locked(|sink| {
            let Some(mut s) = sink.stream.as_ref().map(|s| s.borrow_mut()) else {
                return;
            };
            if matches!(s.get_state(), StreamState::Ready) {
                drop(if cork { s.cork(None) } else { s.uncork(None) });
            }
        })
    }

    fn locked<R>(&mut self, f: impl FnOnce(&mut Sink) -> R) -> R {
        self.ml.lock();
        let r = f(self);
        self.ml.unlock();
        r
    }

    /// A ready context, with the loop running.
    fn connect(server: Option<&str>) -> Result<Sink, String> {
        let ml = Mainloop::new().ok_or("audio: no mainloop")?;
        let ctx = Context::new(&ml, "JollyDV").ok_or("audio: no context")?;
        let mut sink = Sink {
            stream: None,
            module: None,
            ctx,
            ml,
        };
        let (ping, pinged) = mpsc::channel();
        sink.ctx.set_state_callback(Some(Box::new(move || {
            let _ = ping.send(());
        })));
        let connected = sink.ctx.connect(server, connect_flags(), None);
        connected.map_err(|e| format!("audio: no sound server: {e}"))?;
        let started = sink.ml.start();
        started.map_err(|e| format!("audio: no mainloop: {e}"))?;
        let deadline = Instant::now() + OPEN_WAIT;
        sink.locked(|sink| -> Result<(), String> {
            loop {
                match sink.ctx.get_state() {
                    ContextState::Ready => return Ok(()),
                    s if !s.is_good() => return Err(format!("audio: {}", sink.ctx.errno())),
                    _ => sink.recv(&pinged, deadline)?,
                }
            }
        })?;
        Ok(sink)
    }

    /// Waits for a callback's answer with the loop unlocked, so its thread can run the callback.
    fn recv<T>(&mut self, rx: &Receiver<T>, deadline: Instant) -> Result<T, String> {
        self.ml.unlock();
        let got = rx.recv_timeout(deadline.saturating_duration_since(Instant::now()));
        self.ml.lock();
        got.map_err(|_| "audio: the sound server did not answer".to_owned())
    }

    /// Starts one operation, whose callback answers on the channel, on a ready context (else the binding panics).
    fn ask<T>(&mut self, op: impl FnOnce(&mut Context, Sender<T>)) -> Result<Receiver<T>, String> {
        if !matches!(self.ctx.get_state(), ContextState::Ready) {
            return Err("audio: lost the sound server".to_owned());
        }
        let (tx, rx) = mpsc::channel();
        op(&mut self.ctx, tx);
        Ok(rx)
    }

    fn list<T>(&mut self, rx: Receiver<Option<T>>, deadline: Instant) -> Result<Vec<T>, String> {
        let mut items = Vec::new();
        while let Some(item) = self.recv(&rx, deadline)? {
            items.push(item);
        }
        Ok(items)
    }

    /// The server's sinks with their owner modules, and its default sink.
    fn listed(&mut self, deadline: Instant) -> Result<(Vec<ListedSink>, Option<String>), String> {
        let rx = self.ask(|ctx, tx| {
            drop(ctx.introspect().get_module_info_list(move |r| {
                let _ = tx.send(match r {
                    ListResult::Item(m) => Some(Owner {
                        index: m.index,
                        name: m.name.as_deref().unwrap_or_default().to_owned(),
                    }),
                    ListResult::End => None,
                    ListResult::Error => return,
                });
            }))
        })?;
        let modules = self.list(rx, deadline)?;
        let owner = move |i| modules.iter().find(|m: &&Owner| m.index == i).cloned();
        let rx = self.ask(|ctx, tx| {
            drop(ctx.introspect().get_sink_info_list(move |r| {
                let _ = tx.send(match r {
                    ListResult::Item(s) => Some(ListedSink {
                        name: s.name.as_deref().unwrap_or_default().to_owned(),
                        owner: s.owner_module.and_then(&owner),
                    }),
                    ListResult::End => None,
                    ListResult::Error => return,
                });
            }))
        })?;
        let sinks = self.list(rx, deadline)?;
        let rx = self.ask(|ctx, tx| {
            drop(ctx.introspect().get_server_info(move |i| {
                let _ = tx.send(i.default_sink_name.as_deref().map(str::to_owned));
            }))
        })?;
        Ok((sinks, self.recv(&rx, deadline)?))
    }

    fn unload(&mut self, index: u32, deadline: Instant) -> Result<(), String> {
        let rx = self.ask(|ctx, tx| drop(ctx.introspect().unload_module(index, answer(tx))))?;
        self.recv(&rx, deadline).map(|_| ())
    }

    /// With the loop locked: the plan's steps, then the one record stream, on the sink's monitor. `DONT_MOVE`:
    /// if the monitor goes, the stream fails rather than move to another source.
    fn start(&mut self, req: &Requests, tx: SyncSender<Chunk>) -> Result<(), String> {
        let deadline = Instant::now() + OPEN_WAIT;
        let (sinks, default) = self.listed(deadline)?;
        if let Some(ListedSink { owner: Some(o), .. }) = sinks.iter().find(|s| s.name == req.sink) {
            self.module = (o.name == MODULE).then_some(o.index);
        }
        for step in req.plan(&sinks, default.as_deref()) {
            match step {
                Step::Unload(index) => self.unload(index, deadline)?,
                Step::Load => {
                    let args = &req.module_args;
                    let rx = self.ask(|ctx, tx| {
                        drop(ctx.introspect().load_module(MODULE, args, answer(tx)))
                    })?;
                    match self.recv(&rx, deadline)? {
                        INVALID_INDEX => return Err(format!("audio: could not load {MODULE}")),
                        index => self.module = Some(index),
                    }
                }
                Step::SetDefault => {
                    let rx =
                        self.ask(|ctx, tx| drop(ctx.set_default_sink(&req.sink, answer(tx))))?;
                    self.recv(&rx, deadline)?;
                }
            }
        }
        let stream = Stream::new(&mut self.ctx, "JollyDV", &req.spec, None);
        let stream = Rc::new(RefCell::new(stream.ok_or("audio: no record stream")?));
        self.stream = Some(Rc::clone(&stream));
        let slot = Arc::new(Mutex::new(Some(tx)));
        let (ping, pinged) = mpsc::channel();
        let (me, closer, spec) = (Rc::clone(&stream), Arc::clone(&slot), req.spec);
        let mut s = stream.borrow_mut();
        // A failed stream, and a lost server (which fails its streams), closes `tx`. `try_borrow`: the one call
        // made inside a borrow, `connect_record`'s move to Creating below, is skipped.
        s.set_state_callback(Some(Box::new(move || {
            let _ = ping.send(());
            let failed = me.try_borrow().is_ok_and(|s| !s.get_state().is_good());
            if let (true, Ok(mut tx)) = (failed, closer.lock()) {
                tx.take();
            }
        })));
        let (me, dropped) = (Rc::clone(&stream), AtomicU64::new(0));
        s.set_read_callback(Some(Box::new(move |_: usize| {
            let Ok(mut s) = me.try_borrow_mut() else {
                return;
            };
            let tx = slot.lock().ok().and_then(|tx| tx.clone());
            while let Ok(peeked) = s.peek() {
                match peeked {
                    PeekResult::Empty => break,
                    PeekResult::Hole(_) => {}
                    PeekResult::Data(bytes) => {
                        let span = spec.bytes_to_usec(bytes.len() as u64).0;
                        if let Some(tx) = &tx {
                            deliver(bytes, monotonic_us().saturating_sub(span), tx, &dropped);
                        }
                    }
                }
                if s.discard().is_err() {
                    break;
                }
            }
        })));
        let attr = BufferAttr {
            maxlength: u32::MAX,
            tlength: u32::MAX,
            prebuf: u32::MAX,
            minreq: u32::MAX,
            fragsize: req.fragsize,
        };
        let flags = StreamFlags::ADJUST_LATENCY | StreamFlags::DONT_MOVE;
        let connected = s.connect_record(Some(&req.source), Some(&attr), flags);
        drop(s);
        connected.map_err(|e| format!("audio: no record stream: {e}"))?;
        loop {
            let state = stream.borrow().get_state();
            match state {
                StreamState::Ready => return Ok(()),
                s if !s.is_good() => return Err(format!("audio: no stream: {}", self.ctx.errno())),
                _ => self.recv(&pinged, deadline)?,
            }
        }
    }
}

impl Drop for Sink {
    /// Unloads the sink's module within [`UNLOAD_WAIT`], disconnects (the callbacks held the last `tx`), stops.
    fn drop(&mut self) {
        let deadline = Instant::now() + UNLOAD_WAIT;
        self.ml.lock();
        if let Some(stream) = &self.stream {
            let mut s = stream.borrow_mut();
            s.set_read_callback(None);
            s.set_state_callback(None);
            let _ = s.disconnect();
        }
        if let Some(index) = self.module {
            let _ = self.unload(index, deadline);
        }
        self.ctx.disconnect();
        self.ml.unlock();
        self.ml.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::Step::{Load, SetDefault, Unload};
    use super::*;
    use jdv_clock::{FakeClock, MonotonicClock};
    use libpulse_binding::time::MicroSeconds;
    use std::sync::mpsc::{RecvTimeoutError, TryRecvError, sync_channel};

    fn le(samples: &[f32]) -> Vec<u8> {
        samples.iter().flat_map(|s| s.to_le_bytes()).collect()
    }

    fn sink(name: &str, owner: Option<(u32, &str)>) -> ListedSink {
        ListedSink {
            name: name.into(),
            owner: owner.map(|(index, name)| Owner {
                index,
                name: name.into(),
            }),
        }
    }

    #[test]
    fn requests_for_a_session() {
        let r = Requests::for_session("s-1_a").expect("valid id");
        let want = Requests {
            sink: "jdv-s-1_a".into(),
            module: "module-null-sink",
            module_args:
                "sink_name=jdv-s-1_a rate=48000 channels=2 sink_properties=device.description=JollyDV"
                    .into(),
            source: "jdv-s-1_a.monitor".into(),
            spec: Spec {
                format: Format::F32le,
                rate: 48000,
                channels: 2,
            },
            fragsize: 7680,
        };
        assert_eq!(r, want);
        assert!(r.spec.is_valid());
        // 20 ms of the spec, as `FRAGMENT_BYTES` says.
        assert_eq!(r.spec.usec_to_bytes(MicroSeconds(20_000)), 7680);
    }

    #[test]
    fn requests_name_no_other_source_or_module() {
        let r = Requests::for_session("abc").expect("valid id");
        let keys: Vec<&str> = r
            .module_args
            .split(' ')
            .map(|a| a.split_once('=').expect("key=value").0)
            .collect();
        assert_eq!(keys, ["sink_name", "rate", "channels", "sink_properties"]);
        assert_eq!(r.module, MODULE);
        assert_eq!(r.source, format!("{}.monitor", r.sink));
        assert!(!r.module_args.contains("source"));
        assert!(!r.module_args.contains("module"));
    }

    #[test]
    fn an_id_that_could_add_an_argument_is_refused() {
        for bad in [
            "a b",
            "a=b",
            "a rate=8000",
            "",
            "a.b",
            "a/b",
            "a\tb",
            "é",
            &"a".repeat(65),
        ] {
            assert!(Requests::for_session(bad).is_err(), "{bad:?} accepted");
        }
        for good in ["a", "A-z_09", &"a".repeat(64)] {
            assert!(Requests::for_session(good).is_ok(), "{good:?} refused");
        }
    }

    #[test]
    fn connect_flags_are_exactly_noautospawn() {
        // `FlagSet` has no `PartialEq`: compare its bits.
        assert_eq!(connect_flags().bits(), FlagSet::NOAUTOSPAWN.bits());
        assert_ne!(FlagSet::NOAUTOSPAWN.bits(), 0);
    }

    #[test]
    fn default_is_taken_only_from_none_the_placeholder_or_a_jdv_sink() {
        assert!(should_set_default(None));
        assert!(should_set_default(Some("auto_null")));
        assert!(should_set_default(Some("jdv-old")));
        assert!(!should_set_default(Some(
            "alsa_output.pci-0000_00_1f.3.analog-stereo"
        )));
        assert!(!should_set_default(Some("jdv")));
        assert!(!should_set_default(Some("auto_null.monitor")));
        assert!(!should_set_default(Some("")));
    }

    #[test]
    fn stale_leaves_the_sessions_own_sink_and_every_other_sink() {
        let sinks = [
            sink("jdv-me", Some((1, "module-null-sink"))),
            sink("jdv-old", Some((2, "module-null-sink"))),
            sink("auto_null", Some((3, "module-null-sink"))),
            sink("alsa_output.analog-stereo", Some((4, "module-alsa-card"))),
            sink("jdv-combined", Some((5, "module-combine-sink"))),
            sink("jdv-orphan", None),
            sink("jdv-older", Some((7, "module-null-sink"))),
            sink("jdvx", Some((8, "module-null-sink"))),
        ];
        assert_eq!(stale(&sinks, "me"), [2, 7]);
        assert_eq!(stale(&sinks[..1], "me"), [] as [u32; 0]);
        assert_eq!(stale(&[], "me"), [] as [u32; 0]);
    }

    #[test]
    fn deliver_sends_one_chunk_of_the_buffer() {
        let (tx, rx) = sync_channel(16);
        let dropped = AtomicU64::new(0);
        let clock = FakeClock::new(42);
        deliver(&le(&[0.5, -0.25, 1.0, -1.0]), clock.now_us(), &tx, &dropped);
        assert_eq!(
            rx.try_recv().expect("chunk"),
            Chunk {
                time_us: 42,
                samples: vec![0.5, -0.25, 1.0, -1.0],
            }
        );
        assert!(rx.try_recv().is_err());
        assert_eq!(dropped.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn deliver_to_a_full_queue_counts_and_does_not_block() {
        let (tx, rx) = sync_channel(1);
        let dropped = AtomicU64::new(0);
        let buf = le(&[0.1, 0.2]);
        let clock = FakeClock::new(1);
        deliver(&buf, clock.now_us(), &tx, &dropped);
        clock.advance(1);
        deliver(&buf, clock.now_us(), &tx, &dropped);
        clock.advance(1);
        deliver(&buf, clock.now_us(), &tx, &dropped);
        assert_eq!(dropped.load(Ordering::Relaxed), 2);
        assert_eq!(rx.try_recv().expect("first").time_us, 1);
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn deliver_to_a_closed_queue_does_not_count() {
        let (tx, rx) = sync_channel(1);
        drop(rx);
        let dropped = AtomicU64::new(0);
        deliver(&le(&[0.1, 0.2]), 1, &tx, &dropped);
        assert_eq!(dropped.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn a_partial_frame_at_the_end_is_dropped() {
        let (tx, rx) = sync_channel(16);
        let dropped = AtomicU64::new(0);
        let mut buf = le(&[0.5, -0.5, 0.25]);
        buf.push(7);
        assert_eq!(buf.len() % 8, 5);
        deliver(&buf, 9, &tx, &dropped);
        assert_eq!(rx.try_recv().expect("chunk").samples, [0.5, -0.5]);
        // Less than one frame sends nothing.
        deliver(&buf[..7], 9, &tx, &dropped);
        deliver(&[], 9, &tx, &dropped);
        assert!(rx.try_recv().is_err());
        assert_eq!(dropped.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn an_over_long_buffer_keeps_the_newest_samples() {
        let (tx, rx) = sync_channel(16);
        let dropped = AtomicU64::new(0);
        // 480 frames (10 ms at 48 kHz) more than a chunk holds.
        let extra = 960;
        let all: Vec<f32> = (0..CHUNK_MAX_SAMPLES + extra).map(|i| i as f32).collect();
        let clock = FakeClock::new(1_000_000);
        deliver(&le(&all), clock.now_us(), &tx, &dropped);
        let c = rx.try_recv().expect("chunk");
        assert_eq!(c.samples.len(), CHUNK_MAX_SAMPLES);
        assert_eq!(c.samples[..], all[extra..]);
        // Its first sample is 10 ms after the buffer's.
        assert_eq!(c.time_us, 1_010_000);
        assert_eq!(dropped.load(Ordering::Relaxed), 0);
    }

    const NONE: [Step; 0] = [];

    #[test]
    fn plan_unloads_the_stale_sinks_first() {
        let r = Requests::for_session("me").expect("valid id");
        let sinks = [
            sink("auto_null", Some((3, MODULE))),
            sink("jdv-old", Some((2, MODULE))),
            sink("alsa_output.analog-stereo", Some((4, "module-alsa-card"))),
            sink("jdv-older", Some((7, MODULE))),
        ];
        let want = [Unload(2), Unload(7), Load, SetDefault];
        assert_eq!(r.plan(&sinks, Some("auto_null")), want);
        // A default left by a crashed agent is replaced, though its sink is unloaded first.
        assert_eq!(r.plan(&sinks, Some("jdv-old")), want);
    }

    #[test]
    fn plan_loads_the_module_only_if_the_sessions_sink_is_absent() {
        let r = Requests::for_session("me").expect("valid id");
        assert_eq!(r.plan(&[], None), [Load, SetDefault]);
        let mine = [sink("jdv-me", Some((1, MODULE))), sink("jdv-x", None)];
        assert_eq!(r.plan(&mine, Some("jdv-me")), [SetDefault]);
        // Whoever owns it, a sink of that name is never loaded twice.
        assert_eq!(r.plan(&[sink("jdv-me", None)], Some("x")), NONE);
    }

    #[test]
    fn plan_sets_the_default_only_where_the_rule_allows() {
        let r = Requests::for_session("me").expect("valid id");
        let real = "alsa_output.analog-stereo";
        assert_eq!(r.plan(&[sink(real, Some((4, "x")))], Some(real)), [Load]);
        let mine = [sink("jdv-me", Some((1, MODULE)))];
        assert_eq!(r.plan(&mine, Some(real)), NONE);
        assert_eq!(r.plan(&mine, None), [SetDefault]);
    }

    /// `open` itself, at an address where no server runs, so the test needs no sound server and finds none.
    #[test]
    fn open_against_no_server_fails_and_closes_tx() {
        let (tx, rx) = sync_channel(16);
        let err = Sink::open_at(Some("unix:/nonexistent/jdv-test/native"), "no-server", tx).err();
        assert!(err.is_some_and(|e| e.starts_with("audio: ")));
        assert_eq!(rx.try_recv(), Err(TryRecvError::Disconnected));
    }

    /// The session user's server's sinks, through a connection of the test's own.
    fn live_sinks() -> Vec<ListedSink> {
        let mut probe = Sink::connect(None).expect("connect");
        let listed = probe.locked(|p| p.listed(Instant::now() + OPEN_WAIT));
        listed.expect("sinks").0
    }

    #[test]
    #[ignore = "needs the session user's sound server; run it by hand in a desktop session"]
    fn a_live_server_records_a_second_of_silence_and_unloads_the_sink() {
        let (tx, rx) = sync_channel(64);
        let mut sink = Sink::open("live-test", tx).expect("open");
        let own = live_sinks().into_iter().find(|s| s.name == "jdv-live-test");
        assert_eq!(
            own.and_then(|s| s.owner).map(|o| o.name),
            Some(MODULE.into())
        );
        sink.cork(true);
        sink.cork(false);
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut samples = Vec::new();
        while samples.len() < 2 * RATE as usize {
            let left = deadline.saturating_duration_since(Instant::now());
            samples.extend(rx.recv_timeout(left).expect("a chunk").samples);
        }
        assert!(samples.iter().all(|s| *s == 0.0), "not silent");
        drop(sink);
        // What was queued, then the closed queue: nothing is sent after the drop.
        let closed = loop {
            if let Err(e) = rx.recv_timeout(Duration::from_secs(1)) {
                break e;
            }
        };
        assert_eq!(closed, RecvTimeoutError::Disconnected, "tx still open");
        assert!(live_sinks().iter().all(|s| s.name != "jdv-live-test"));
    }
}
