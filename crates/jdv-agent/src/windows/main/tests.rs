use super::*;
use std::cell::Cell;
use std::rc::Rc;
use std::sync::{Arc, Mutex, atomic::AtomicUsize, atomic::Ordering::SeqCst};
use std::time::Instant;

use jdv_capture::CapturedFrame;
use jdv_proto::control::{Control, Resize};
use jdv_proto::header::{HEADER_LEN, Header};
use jdv_proto::input::WheelMode;
use jdv_proto::local_channel::{self, LocalDirection::JdvdToAgent, message_type as local};
use jdv_proto::message_type;
use jdv_proto::testing::local_message;

use crate::linux::input::{Injector, Res};

/// A 64×32 screen that never changes; recreating it is an error, which ends `serve`.
pub(crate) struct Still;
impl CaptureSource for Still {
    fn capture(&mut self) -> Result<CapturedFrame, String> {
        Ok(CapturedFrame {
            width: 64,
            height: 32,
            bgra: vec![0; 64 * 32 * 4],
            damage: vec![],
        })
    }
    fn pause(&mut self) -> Result<(), String> {
        Ok(())
    }
    fn resume(&mut self) -> Result<(), String> {
        Ok(())
    }
    fn recreate(&mut self) -> Result<(), String> {
        Err("the screen was recreated".into())
    }
    fn wait_damage(&mut self, _: Duration) -> Result<bool, String> {
        Ok(false)
    }
}

/// An injector that counts its `release_all` calls.
struct Keys(Rc<Cell<u32>>);
impl Injector for Keys {
    fn key(&mut self, _: &str, _: bool) -> Result<bool, Box<dyn std::error::Error>> {
        Ok(true)
    }
    fn motion(&mut self, _: i16, _: i16) -> Res {
        Ok(())
    }
    fn button(&mut self, _: u8, _: bool) -> Res {
        Ok(())
    }
    fn wheel(&mut self, _: i32, _: i32, _: WheelMode) -> Res {
        Ok(())
    }
    fn release_all(&mut self) {
        self.0.set(self.0.get() + 1);
    }
}

/// jdvd's side over two pipes: it sends `sent` and closes its write end. Returns what
/// `serve` did, the injector's count of releases, and what jdvd read up to end-of-file.
fn served(sent: &[u8]) -> (Result<(), String>, u32, Vec<u8>) {
    let (read, mut theirs) = std::io::pipe().unwrap();
    let (mut back, write) = std::io::pipe().unwrap();
    theirs.write_all(sent).unwrap();
    drop(theirs);
    let released = Rc::new(Cell::new(0));
    let keys = Box::new(Keys(released.clone()));
    let make: MakeEncoder<dyn Encode> = Box::new(|_, _| Err("no encoder".into()));
    let ran = serve(read, write, Still, make, vec![], |a| a.set_input(keys));
    let mut got = Vec::new();
    back.read_to_end(&mut got).unwrap();
    (ran, released.get(), got)
}

#[test]
fn eof_on_the_read_end_releases_keys_and_exits() {
    let (ran, released, got) = served(&[]);
    assert_eq!((ran, released), (Ok(()), 1));
    // `ready` came first, and `served` read to end-of-file: the agent closed its write end.
    let first = Header::decode(&got[..HEADER_LEN]).unwrap();
    assert_eq!(first.message_type, local::READY);
}

/// `pause`, which detach sends, releases what the injector holds, as end-of-file does.
#[test]
fn pause_releases_held_keys() {
    let (ran, released, _) = served(&local_message(JdvdToAgent, local::PAUSE, &[]));
    assert_eq!((ran, released), (Ok(()), 2));
}

#[test]
fn a_missing_handle_argument_refuses_to_start() {
    let args = |s: &str| s.split(' ').map(String::from).collect::<Vec<_>>();
    let plan = r"--read 428 --write 432 --openh264-path C:\jdv\openh264.dll";
    let lib = PathBuf::from(r"C:\jdv\openh264.dll");
    assert_eq!(parse(&args(plan)), Ok((428, 432, lib.clone(), None, None)));
    // The launch plan's longest form, and its "not present" library: an empty argument.
    let long = parse(&args(&format!(
        "{plan} --display-mode 1920x1080 --selftest handles"
    )));
    let (mode, name) = (Mode::parse("1920x1080"), Some(vec!["handles".into()]));
    assert_eq!(long, Ok((428, 432, lib, mode, name)));
    // `uac` alone takes the marker's path.
    let uac = parse(&args(&format!(r"{plan} --selftest uac C:\jdv\marker.txt")));
    let marker = vec!["uac".into(), r"C:\jdv\marker.txt".into()];
    assert_eq!(uac.map(|a| a.4), Ok(Some(marker)));
    let absent = "--read 428 --write 432 --openh264-path ";
    let none = (428, 432, PathBuf::new(), None, None);
    assert_eq!(parse(&args(absent)), Ok(none));
    for bad in [
        "--write 432 --openh264-path x",
        "--read 428 --openh264-path x",
        "--read --write 432 --openh264-path x",
        "--read 428 --write 428 --openh264-path x",
        "--read 0 --write 432 --openh264-path x",
        "--read 428 --write +432 --openh264-path x",
        "--write 432 --read 428 --openh264-path x",
        "--read 428 --write 432 --openh264-path x --codec h264",
        "--read 428 --write 432 --openh264-path x --selftest capture y",
        "--session s --display :1",
    ] {
        assert!(parse(&args(bad)).is_err(), "{bad}");
    }
}

#[test]
fn a_bad_display_mode_refuses_to_start() {
    // The mode's bounds, as `Mode::parse` has them; and a mode with no value.
    let plan = "--read 428 --write 432 --openh264-path x --display-mode";
    let args = |mode: &str| -> Vec<String> {
        let line = format!("{plan} {mode}");
        line.split(' ').map(String::from).collect()
    };
    let mode = Mode::parse("3840x2160");
    assert_eq!(parse(&args("3840x2160")).map(|a| a.3), Ok(mode));
    for bad in [
        "1920x",
        "0640x480",
        "+1920x1080",
        "7681x480",
        "4096x2400",
        "1920x1080x60",
        "--selftest handles",
        "1920x1080 1280x720",
    ] {
        assert!(parse(&args(bad)).is_err(), "{bad}");
    }
    assert!(parse(&args("")[..7]).is_err(), "no value");
}

#[test]
fn the_launch_plans_command_line_parses() {
    use jdv_platform_win::display_plan::Mode;
    use jdv_platform_win::launch_plan::{Host, Pipes, plan};

    let lib = r"C:\jdv\openh264.dll";
    let pipes = Pipes {
        read: 428,
        write: 432,
        stderr: 436,
    };
    let line = |mode, selftest: Option<&str>| {
        let p = plan(
            r"C:\jdv\jdv-agent.exe",
            pipes,
            1,
            &Host::default(),
            lib,
            mode,
        )
        .unwrap();
        let p = match selftest {
            Some(name) => p.selftest(name).unwrap(),
            None => p,
        };
        let text = String::from_utf16(&p.command_line[..p.command_line.len() - 1]).unwrap();
        // The paths have no spaces, so splitting at them is the arguments; their quotes go.
        let args: Vec<String> = text.split(' ').map(|a| a.replace('"', "")).collect();
        parse(&args[1..]) // the first is the agent's own path
    };
    let lib = PathBuf::from(lib);
    let mode = Mode {
        width: 1920,
        height: 1080,
    };
    // The mode jdvd was given is the mode the agent reads, and none is none.
    for mode in [None, Some(mode)] {
        let parsed =
            |name: Option<&str>| (428, 432, lib.clone(), mode, name.map(|n| vec![n.into()]));
        assert_eq!(line(mode, None), Ok(parsed(None)));
        assert_eq!(line(mode, Some("handles")), Ok(parsed(Some("handles"))));
    }
}

#[test]
fn a_resize_is_answered_unsupported() {
    // Nothing is resized or recreated and the agent serves on to end-of-file,
    // having sent what it sends without the request: no second `layout_report`.
    let (monitor, w, h) = (0, 800, 600);
    let resize = Resize {
        monitor_id: monitor,
        w,
        h,
    }
    .encode();
    let (ran, _, got) = served(&local_message(JdvdToAgent, message_type::RESIZE, &resize));
    assert_eq!(ran, Ok(()));
    assert_eq!(got, served(&[]).2);
}

#[test]
fn a_full_writer_queue_applies_the_existing_backpressure() {
    // Each message is larger than a pipe's buffer and jdvd reads nothing: the thread
    // blocks inside the first, the queue takes `OUTBOX_DEPTH` more, and the loop's next
    // write blocks, as its write to a full socket does on Linux. Nothing is dropped.
    const BODY: usize = 256 * 1024;
    let (total, held) = (OUTBOX_DEPTH + 4, OUTBOX_DEPTH + 1);
    let (mut theirs, ours) = std::io::pipe().unwrap();
    let (mut out, _) = spawn_writer(ours);
    let done = Arc::new(AtomicUsize::new(0));
    let count = done.clone();
    let looped = std::thread::spawn(move || {
        for i in 0..total {
            io::write_video_frame(&mut out, &vec![i as u8; BODY]).unwrap();
            count.fetch_add(1, SeqCst);
        }
    });
    let wait = |ms| std::thread::sleep(Duration::from_millis(ms));
    let short = |_: &u32| done.load(SeqCst) < held;
    (0..2000).take_while(short).for_each(|_| wait(5));
    wait(100);
    assert_eq!(done.load(SeqCst), held, "the loop is blocked");
    for i in 0..total {
        let mut m = vec![0; HEADER_LEN + BODY];
        theirs.read_exact(&mut m).unwrap();
        assert_eq!(
            Header::decode(&m[..HEADER_LEN]).unwrap().message_type,
            message_type::VIDEO_FRAME
        );
        assert!(m[HEADER_LEN..].iter().all(|&b| b == i as u8), "frame {i}");
    }
    looped.join().unwrap();
}

/// An injector that stamps when it released its keys.
struct Stamp(Rc<Cell<Option<Instant>>>);
impl Injector for Stamp {
    fn key(&mut self, _: &str, _: bool) -> Result<bool, Box<dyn std::error::Error>> {
        Ok(true)
    }
    fn motion(&mut self, _: i16, _: i16) -> Res {
        Ok(())
    }
    fn button(&mut self, _: u8, _: bool) -> Res {
        Ok(())
    }
    fn wheel(&mut self, _: i32, _: i32, _: WheelMode) -> Res {
        Ok(())
    }
    fn release_all(&mut self) {
        self.0.set(Some(Instant::now()));
    }
}

/// A write end whose every message takes 20 ms to reach its sink.
struct Slow(Arc<Mutex<Vec<u8>>>);
impl Write for Slow {
    fn write(&mut self, b: &[u8]) -> stdio::Result<usize> {
        std::thread::sleep(Duration::from_millis(20));
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> stdio::Result<()> {
        Ok(())
    }
}

/// A write end that never returns while the test holds the sender.
struct Stuck(Receiver<()>);
impl Write for Stuck {
    fn write(&mut self, _: &[u8]) -> stdio::Result<usize> {
        let _ = self.0.recv();
        Err(stdio::ErrorKind::BrokenPipe.into())
    }
    fn flush(&mut self) -> stdio::Result<()> {
        Ok(())
    }
}

const BOUND: Duration = Duration::from_millis(200);

fn shutdown() -> Vec<u8> {
    local_message(JdvdToAgent, local::SHUTDOWN, &[])
}

#[test]
fn queued_messages_are_written_before_serve_returns() {
    // `ready` and `layout_report` are queued, and `shutdown` is read, long before the
    // writer has written the first: both are in the sink when `serve` returns.
    let sink = Arc::new(Mutex::new(Vec::new()));
    let make: MakeEncoder<dyn Encode> = Box::new(|_, _| Err("no encoder".into()));
    let read = stdio::Cursor::new(shutdown());
    let write = Slow(sink.clone());
    let ran = serve_draining(BOUND, read, write, Still, make, vec![], |_| {});
    let got = sink.lock().unwrap().clone();
    assert_eq!(ran, Ok(()));
    // All the agent ever writes at `shutdown`, read to the write end's close over a pipe.
    let all = served(&shutdown()).2;
    assert_eq!(
        Header::decode(&all[..HEADER_LEN]).unwrap().message_type,
        local::READY
    );
    assert!(all.len() > HEADER_LEN);
    assert_eq!(got, all);
}

#[test]
fn a_stuck_writer_holds_the_exit_for_the_bound_only() {
    let (free, stuck) = channel();
    let released = Rc::new(Cell::new(None));
    let keys = Box::new(Stamp(released.clone()));
    let make: MakeEncoder<dyn Encode> = Box::new(|_, _| Err("no encoder".into()));
    let read = stdio::Cursor::new(shutdown());
    let began = Instant::now();
    let ran = serve_draining(BOUND, read, Stuck(stuck), Still, make, vec![], |a| {
        a.set_input(keys)
    });
    let returned = Instant::now();
    assert_eq!(ran, Ok(()));
    assert!(
        returned - began < BOUND + Duration::from_secs(1),
        "{:?}",
        returned - began
    );
    // The keys were released, and the wait for the writer came after.
    let released = released.get().expect("the keys were released");
    assert!(returned - released >= BOUND, "{:?}", returned - released);
    drop(free); // the stuck write returns, and the writer thread ends
}

#[test]
fn the_channel_selftest_echoes_16_bytes_and_no_more() {
    let mut back = Vec::new();
    echo(&[7u8; 20][..], &mut back).unwrap();
    assert_eq!(back, [7; 16]);
    // jdvd gone before its whole nonce: an error, and nothing more is written.
    assert!(echo(&[7u8; 15][..], &mut back).is_err());
    assert_eq!(back.len(), 16);
}

const LIB: &str = r"C:\Program Files\jdv\openh264.dll";

/// The encoder fake: `build` records the size it was asked for and makes nothing else.
fn built(
    codec: Codec,
    size: (usize, usize),
    lib: Option<&Path>,
) -> Result<Box<(usize, usize)>, String> {
    make_h264(codec, size, lib, |l, w, h| {
        assert_eq!(l, Path::new(LIB));
        Ok(Box::new((w, h)))
    })
}

#[test]
fn a_relative_path_offers_no_h264() {
    for lib in [
        r"jdv\openh264.dll",
        "openh264.dll",
        "",
        r"\\server\jdv\openh264.dll",
        r"\\.\C:\openh264.dll",
    ] {
        let loads = Cell::new(0);
        let load = |_: &Path| {
            loads.set(loads.get() + 1);
            Ok(())
        };
        assert_eq!(h264_library(Path::new(lib), load), None, "{lib}");
        assert_eq!(loads.get(), 0, "{lib}: nothing is loaded from it");
    }
    let lib = h264_library(Path::new(LIB), |_| Ok(()));
    assert_eq!(lib, Some(Path::new(LIB)));
    assert_eq!(ready_codecs(lib), [Codec::H264]);
}

#[test]
fn vp9_is_never_offered() {
    let lib = h264_library(Path::new(LIB), |_| Ok(()));
    assert!(!ready_codecs(lib).contains(&Codec::Vp9));
    // A `start` naming VP9 makes no encoder, though the library is there.
    let vp9 = built(Codec::Vp9, (1920, 1080), lib);
    assert!(vp9.is_err_and(|e| e.contains("H.264 only")));
    assert_eq!(
        built(Codec::H264, (1920, 1080), lib),
        Ok(Box::new((1920, 1080)))
    );
}

#[test]
fn without_the_library_ready_lists_no_codec() {
    let lib = h264_library(Path::new(LIB), |_| Err("LoadLibraryExW: 126".into()));
    assert_eq!(lib, None);
    assert_eq!(ready_codecs(lib), []);
    assert!(built(Codec::H264, (1920, 1080), lib).is_err());
    // `ready` carries the empty list, so jdvd gives its no-common-codec answer.
    let (read, theirs) = std::io::pipe().unwrap();
    let (mut back, write) = std::io::pipe().unwrap();
    drop(theirs); // end-of-file at once
    let make: MakeEncoder<dyn Encode> = Box::new(|_, _| Err("no encoder".into()));
    assert_eq!(
        serve(read, write, Still, make, ready_codecs(lib), |_| {}),
        Ok(())
    );
    let mut got = Vec::new();
    back.read_to_end(&mut got).unwrap();
    let header = Header::decode(&got[..HEADER_LEN]).unwrap();
    let body = &got[HEADER_LEN..HEADER_LEN + header.length as usize];
    assert_eq!(local_channel::Ready::decode(body).unwrap().codecs, []);
}

#[test]
fn a_picture_above_the_limit_is_refused_for_h264() {
    let lib = Some(Path::new(LIB));
    // 9,437,184 pixels is the limit itself; 4096 x 2306 is above it, and `build` never runs.
    assert_eq!(
        built(Codec::H264, (4096, 2304), lib),
        Ok(Box::new((4096, 2304)))
    );
    let refused = make_h264::<()>(Codec::H264, (4096, 2306), lib, |_, _, _| panic!("built"));
    assert!(refused.is_err_and(|e| e.contains("4096x2306") && e.contains("H.264 limit")));
}

#[test]
fn the_encoder_is_made_at_the_last_captures_size() {
    let size = Rc::new(Cell::new((0, 0)));
    let mut src = Even(Still, size.clone());
    assert_eq!(src.capture().map(|f| (f.width, f.height)), Ok((64, 32)));
    let lib = Some(Path::new(LIB));
    assert_eq!(built(Codec::H264, size.get(), lib), Ok(Box::new((64, 32))));
}

#[cfg(windows)]
#[test]
fn the_handles_line_reads_this_process() {
    let line = selftest_line("handles", 3).unwrap();
    assert!(line.starts_with("SELFTEST handles PASS session="), "{line}");
    assert!(line.contains(" user=S-1-"), "{line}");
    assert!(line.ends_with(" inherited=3"), "{line}");
    assert!(selftest_line("capture", 3).is_err());
}
