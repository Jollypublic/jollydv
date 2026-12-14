use super::*;
use std::sync::Mutex;
use std::sync::atomic::Ordering;
use std::time::Instant;

const WAIT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ev {
    Encoder,
    Source,
    Cork(bool),
    Dropped,
    Encode,
    Reset,
}

#[derive(Default)]
struct Shared {
    log: Mutex<Vec<Ev>>,
    /// The last source's chunk sender, for the test to close.
    tx: Mutex<Option<SyncSender<Chunk>>>,
    /// The fake CLOCK_MONOTONIC, in µs.
    clock: AtomicU64,
    /// The `AUDIO` lines.
    lines: Mutex<Vec<String>>,
}

impl Shared {
    fn log(&self) -> Vec<Ev> {
        self.log.lock().unwrap().clone()
    }
    fn push(&self, e: Ev) {
        self.log.lock().unwrap().push(e);
    }
}

struct FakeSource(Arc<Shared>);
impl AudioSource for FakeSource {
    fn cork(&mut self, cork: bool) {
        self.0.push(Ev::Cork(cork));
    }
}
impl Drop for FakeSource {
    fn drop(&mut self) {
        self.0.push(Ev::Dropped);
    }
}

/// What one encode takes on the fake clock.
const ENCODE_US: u64 = 300;

struct FakeEncoder(Arc<Shared>);
impl Encoder for FakeEncoder {
    fn encode(&mut self, _: &[f32; 1920]) -> Result<Vec<u8>, String> {
        self.0.push(Ev::Encode);
        self.0.clock.fetch_add(ENCODE_US, Ordering::Relaxed);
        Ok(vec![0])
    }
    fn reset(&mut self) {
        self.0.push(Ev::Reset);
    }
}

/// A thread whose first `fails` sources fail.
fn start(fails: usize) -> (Link, Arc<Shared>) {
    let shared = Arc::new(Shared::default());
    let mut tries = 0;
    let (s1, s2) = (shared.clone(), shared.clone());
    let make_source = move |id: &str, tx: SyncSender<Chunk>| {
        assert_eq!(id, "7");
        s1.push(Ev::Source);
        tries += 1;
        if tries <= fails {
            return Err("no server".to_string());
        }
        *s1.tx.lock().unwrap() = Some(tx);
        Ok(FakeSource(s1.clone()))
    };
    let make_encoder = move || {
        s2.push(Ev::Encoder);
        Ok::<_, String>(FakeEncoder(s2.clone()))
    };
    let (s3, s4) = (shared.clone(), shared.clone());
    let clock = move || s3.clock.load(Ordering::Relaxed);
    let log = move |l: &str| s4.lines.lock().unwrap().push(l.to_string());
    let link = spawn_logged("7".into(), make_source, make_encoder, clock, log);
    (link, shared)
}

/// A thread with a source, and the source's chunk sender.
fn opened() -> (Link, Arc<Shared>, SyncSender<Chunk>) {
    let (link, shared) = start(0);
    link.cmd.send(Cmd::Open).unwrap();
    assert_eq!(report(&link), Out::Source(true));
    let tx = shared.tx.lock().unwrap().clone().unwrap();
    (link, shared, tx)
}

/// `frames` frames of sound whose first sample was delivered at `time_us`.
fn sound(tx: &SyncSender<Chunk>, frames: usize, time_us: u64) {
    let samples = vec![0.25; frames * 1920];
    tx.send(Chunk { time_us, samples }).unwrap();
}

/// Returns once the thread has handled every chunk sent before: the last of `CHUNKS + 1`
/// empty chunks is queued only when the first has been taken, after all before it.
fn flush(tx: &SyncSender<Chunk>) {
    for _ in 0..=CHUNKS {
        let samples = Vec::new();
        tx.send(Chunk {
            time_us: 0,
            samples,
        })
        .unwrap();
    }
}

/// The next packet's `audio_seq`, `first`, `capture_us` and `queued_us`.
fn packet(link: &Link) -> (u64, bool, u64, u64) {
    match link.rx.recv_timeout(WAIT) {
        Ok(Out::Packet { queued_us, body }) => {
            let a = Audio::decode(&body).unwrap();
            assert_eq!((a.codec, a.payload), (CODEC_OPUS, &[0][..]));
            (a.audio_seq, a.first, a.capture_us, queued_us)
        }
        other => panic!("not a packet: {other:?}"),
    }
}

/// The next packet's `audio_seq` and `first`.
fn seq(link: &Link) -> (u64, bool) {
    let (s, first, ..) = packet(link);
    (s, first)
}

fn report(link: &Link) -> Out {
    link.rx.recv_timeout(WAIT).expect("a report")
}

fn count(shared: &Shared, ev: Ev) -> usize {
    shared.log().iter().filter(|e| **e == ev).count()
}

/// Waits, at most `WAIT`, until `p` holds, and says whether it did.
fn until(p: impl Fn() -> bool) -> bool {
    let end = Instant::now() + WAIT;
    while !p() && Instant::now() < end {
        std::thread::sleep(Duration::from_millis(1));
    }
    p()
}

/// Waits, at most `WAIT`, for the thread to end, and joins it.
fn ended(done: JoinHandle<()>) -> bool {
    until(|| done.is_finished()) && done.join().is_ok()
}

/// The real factories fit `spawn` (compiled, never run: it would touch the sound server).
#[test]
fn the_real_factories_fit() {
    let _real = || spawn("x".into(), Sink::open, OpusEncoder::new, || 0);
}

#[test]
fn no_factory_before_open() {
    let (link, shared) = start(0);
    link.cmd.send(Cmd::Sending(true)).unwrap();
    link.cmd.send(Cmd::First).unwrap();
    link.cmd.send(Cmd::Shutdown).unwrap();
    assert!(ended(link.done));
    assert_eq!(shared.log(), vec![]);
    assert!(link.rx.try_recv().is_err());
}

#[test]
fn open_after_failed_source_keeps_the_encoder() {
    let (link, shared) = start(1);
    link.cmd.send(Cmd::Open).unwrap();
    assert_eq!(report(&link), Out::Source(false));
    link.cmd.send(Cmd::Open).unwrap();
    assert_eq!(report(&link), Out::Source(true));
    assert_eq!(count(&shared, Ev::Encoder), 1);
    assert_eq!(count(&shared, Ev::Source), 2);
}

#[test]
fn cork_follows_sending() {
    let (link, shared) = start(0);
    link.cmd.send(Cmd::Open).unwrap();
    assert_eq!(report(&link), Out::Source(true));
    // A chunk while corked is discarded.
    let tx = shared.tx.lock().unwrap().clone().unwrap();
    tx.send(Chunk {
        time_us: 0,
        samples: vec![0.0; 2],
    })
    .unwrap();
    link.cmd.send(Cmd::Sending(true)).unwrap();
    link.cmd.send(Cmd::Sending(false)).unwrap();
    assert!(until(|| shared.log().len() >= 5));
    let corks = [Ev::Cork(true), Ev::Cork(false), Ev::Cork(true)];
    assert_eq!(shared.log()[2..], corks);
    assert!(link.rx.try_recv().is_err());
}

#[test]
fn a_closed_source_reports_once() {
    let (link, shared) = start(0);
    link.cmd.send(Cmd::Open).unwrap();
    assert_eq!(report(&link), Out::Source(true));
    drop(shared.tx.lock().unwrap().take());
    assert_eq!(report(&link), Out::Source(false));
    assert_eq!(*shared.log().last().unwrap(), Ev::Dropped);
    // A later `Open` makes another source with the same encoder.
    link.cmd.send(Cmd::Open).unwrap();
    assert_eq!(report(&link), Out::Source(true));
    link.cmd.send(Cmd::Shutdown).unwrap();
    assert!(ended(link.done));
    assert!(link.rx.try_recv().is_err());
    assert_eq!(count(&shared, Ev::Encoder), 1);
    assert_eq!(count(&shared, Ev::Dropped), 2);
}

#[test]
fn shutdown_and_a_dropped_cmd_drop_the_source_and_end() {
    for shutdown in [true, false] {
        let (link, shared) = start(0);
        link.cmd.send(Cmd::Open).unwrap();
        assert_eq!(report(&link), Out::Source(true));
        let Link { cmd, done, .. } = link;
        if shutdown {
            cmd.send(Cmd::Shutdown).unwrap();
        } else {
            drop(cmd);
        }
        assert!(ended(done), "shutdown {shutdown}");
        assert_eq!(*shared.log().last().unwrap(), Ev::Dropped);
    }
}

#[test]
fn frames_are_encoded_only_while_sending() {
    let (link, shared, tx) = opened();
    sound(&tx, 1, 1000);
    flush(&tx);
    assert_eq!(count(&shared, Ev::Encode), 0);
    link.cmd.send(Cmd::Sending(true)).unwrap();
    sound(&tx, 1, 2000);
    assert_eq!(packet(&link), (0, true, 2000, ENCODE_US));
    link.cmd.send(Cmd::Sending(false)).unwrap();
    sound(&tx, 1, 3000);
    flush(&tx);
    assert_eq!(count(&shared, Ev::Encode), 1);
    assert!(link.rx.try_recv().is_err());
}

#[test]
fn audio_seq_counts_across_a_stop_and_a_start() {
    let (link, _shared, tx) = opened();
    link.cmd.send(Cmd::Sending(true)).unwrap();
    sound(&tx, 2, 0);
    assert_eq!(seq(&link), (0, true));
    assert_eq!(seq(&link), (1, false));
    link.cmd.send(Cmd::Sending(false)).unwrap();
    link.cmd.send(Cmd::Sending(true)).unwrap();
    sound(&tx, 1, 100_000);
    assert_eq!(packet(&link), (2, true, 100_000, 3 * ENCODE_US));
}

#[test]
fn the_eleventh_undrained_packet_is_dropped_and_the_next_is_first() {
    let (link, shared, tx) = opened();
    link.cmd.send(Cmd::Sending(true)).unwrap();
    sound(&tx, PACKETS + 1, 0);
    flush(&tx);
    for n in 0..PACKETS as u64 {
        assert_eq!(seq(&link), (n, n == 0));
    }
    assert!(link.rx.try_recv().is_err());
    sound(&tx, 1, 1_000_000);
    // The dropped packet had its `audio_seq`, so the browser sees the gap.
    assert_eq!(seq(&link), (PACKETS as u64 + 1, true));
    assert_eq!(count(&shared, Ev::Reset), 2);
}

#[test]
fn cmd_first_marks_the_next_packet_and_resets_the_encoder() {
    let (link, shared, tx) = opened();
    link.cmd.send(Cmd::Sending(true)).unwrap();
    sound(&tx, 1, 0);
    assert_eq!(seq(&link), (0, true));
    sound(&tx, 1, 20_000);
    assert_eq!(seq(&link), (1, false));
    assert_eq!(count(&shared, Ev::Reset), 1);
    link.cmd.send(Cmd::First).unwrap();
    sound(&tx, 1, 40_000);
    assert_eq!(seq(&link), (2, true));
    assert_eq!(
        shared.log()[shared.log().len() - 2..],
        [Ev::Reset, Ev::Encode]
    );
    assert_eq!(count(&shared, Ev::Reset), 2);
}

#[test]
fn the_audio_line_after_a_scripted_second() {
    let (link, shared, tx) = opened();
    link.cmd.send(Cmd::Sending(true)).unwrap();
    sound(&tx, PACKETS + 1, 0);
    flush(&tx);
    // The control loop's longest wait this second.
    link.waited.fetch_max(1234, Ordering::Relaxed);
    shared.clock.store(SECOND_US, Ordering::Relaxed);
    assert!(until(|| !shared.lines.lock().unwrap().is_empty()));
    let line = "AUDIO sent=10 dropped=1 encode_us_max=300 wait_us_max=1234 state=1";
    assert_eq!(*shared.lines.lock().unwrap(), [line]);
    assert_eq!(link.waited.load(Ordering::Relaxed), 0);
    // The next second starts from the line.
    shared.clock.store(2 * SECOND_US - 1, Ordering::Relaxed);
    flush(&tx);
    assert_eq!(shared.lines.lock().unwrap().len(), 1);
}

#[test]
fn no_line_while_not_sending() {
    let (link, shared, tx) = opened();
    shared.clock.store(5 * SECOND_US, Ordering::Relaxed);
    flush(&tx);
    link.cmd.send(Cmd::Sending(true)).unwrap();
    link.cmd.send(Cmd::Sending(false)).unwrap();
    flush(&tx);
    shared.clock.store(7 * SECOND_US, Ordering::Relaxed);
    flush(&tx);
    assert!(shared.lines.lock().unwrap().is_empty());
}
