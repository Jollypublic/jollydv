use std::io;

/// NumLock's key-down as a keyboard gives it, scan 0x45 with the extended bit, and a repeat of it.
#[test]
fn a_key_message_decodes_its_scan_code_and_bits() {
    let lparam = 1 | (0x45 << 16) | (1 << 24) | (1 << 30);
    let got = KeyMessage::decode(0x0100, 0x90, lparam, 7).unwrap();
    let want = KeyMessage {
        kind: KeyKind::Down,
        vk: 0x90,
        scan: 0x45,
        extended: true,
        previous: true,
        time: 7,
    };
    assert_eq!(got, want);
    assert!(got.down());
    let up = KeyMessage::decode(0x0105, 0xA5, 0x38 << 16, 9).unwrap();
    assert_eq!(
        (up.kind, up.scan, up.extended, up.down()),
        (KeyKind::SysUp, 0x38, false, false)
    );
}

#[test]
fn a_char_message_is_not_a_key_message() {
    assert_eq!(KeyMessage::decode(0x0102, 0x61, 0x1E << 16, 0), None);
}

use super::*;
use crate::display_plan::{Active, Key};

/// PA-37's wait against a fake reader and clock: `reads` gives each turn's signs, the last one repeating.
fn wait_with(reads: &[LockSigns]) -> (LockSigns, Duration, usize) {
    let now = std::cell::Cell::new(Duration::ZERO);
    let mut n = 0;
    let mut read = || {
        n += 1;
        reads[(n - 1).min(reads.len() - 1)].clone()
    };
    let (signs, at) = wait_locked(
        Duration::from_secs(5),
        Duration::from_millis(100),
        &mut read,
        &mut || now.get(),
        &mut |d| now.set(now.get() + d),
    );
    (signs, at, n)
}

#[test]
fn the_lock_wait_reads_the_flags_every_turn_and_stops_at_5_s() {
    let desktop = |d: &str| Ok(d.to_owned());
    let default = (desktop("Default"), Ok(1));
    let switched = (desktop("Winlogon"), Ok(1));
    let locked = (desktop("Winlogon"), Ok(0));
    // The flags lagging the desktop by one poll, then two: still a lock, seen at the read that has both.
    let lag_one = [default.clone(), switched.clone(), locked.clone()];
    assert_eq!(
        wait_with(&lag_one),
        (locked.clone(), Duration::from_millis(200), 3)
    );
    let lag_two = [
        default.clone(),
        switched.clone(),
        switched.clone(),
        locked.clone(),
    ];
    assert_eq!(
        wait_with(&lag_two),
        (locked.clone(), Duration::from_millis(300), 4)
    );
    assert_eq!(
        wait_with(std::slice::from_ref(&locked)),
        (locked, Duration::ZERO, 1)
    );
    // Never locked, or the desktop switched but the flags never followed: the wait ends at 5 s, after 51 reads.
    let five = Duration::from_secs(5);
    assert_eq!(
        wait_with(std::slice::from_ref(&default)),
        (default, five, 51)
    );
    assert_eq!(
        wait_with(std::slice::from_ref(&switched)),
        (switched, five, 51)
    );
    // A failed read is no lock either.
    let failed = Failure {
        call: "OpenInputDesktop",
        code: Code::Win32(5),
    };
    let unread = (Err(failed), Ok(0));
    assert_eq!(wait_with(std::slice::from_ref(&unread)), (unread, five, 51));
}

#[test]
fn failure_shows_the_call_and_its_code() {
    let cases = [
        // E_UNEXPECTED, negative as an i32, shown as its 32 bits.
        (
            Code::Hresult(0x8000_FFFF_u32.cast_signed()),
            "GetDesc 0x8000FFFF",
        ),
        (Code::Hresult(1), "GetDesc 0x00000001"),
        // A Win32 code that the table doesn't name.
        (Code::Win32(0x1234), "GetDesc 0x00001234"),
        (Code::Unsupported, "GetDesc unsupported"),
    ];
    for (code, shown) in cases {
        let failure = Failure {
            call: "GetDesc",
            code,
        };
        assert_eq!(failure.to_string(), shown);
    }
}

#[test]
fn an_io_error_carries_a_failure_and_gives_it_back() {
    let failure = Failure {
        call: "CreateProcessAsUserW",
        code: Code::Win32(0x1234),
    };
    let err = io::Error::other(failure);
    assert_eq!(err.to_string(), "CreateProcessAsUserW 0x00001234");
    let inner = err.into_inner().expect("an inner error");
    assert_eq!(*inner.downcast::<Failure>().expect("a Failure"), failure);
}

#[test]
fn from_io_gives_the_carried_failure_or_names_the_call() {
    let carried = failure("SetThreadDesktop", Code::Win32(5));
    assert_eq!(Failure::from_io("X", &io::Error::other(carried)), carried);
    let (os, stub) = (
        io::Error::from_raw_os_error(5),
        io::ErrorKind::Unsupported.into(),
    );
    let (denied, unsupported) = (Code::Win32(5), Code::Unsupported);
    assert_eq!(Failure::from_io("SendSAS", &os), failure("SendSAS", denied));
    assert_eq!(
        Failure::from_io("SendSAS", &stub),
        failure("SendSAS", unsupported)
    );
}

fn failure(call: &'static str, code: Code) -> Failure {
    Failure { call, code }
}

fn shown(call: &'static str, code: Code) -> String {
    Failure { call, code }.to_string()
}

fn hr(bits: u32) -> Code {
    Code::Hresult(bits.cast_signed())
}

#[test]
fn every_named_code_shows_its_name_and_value() {
    for (value, name) in HRESULT_NAMES {
        assert_eq!(shown("C", hr(value)), format!("C {name} (0x{value:08X})"));
    }
    for (value, name) in WIN32_NAMES {
        let text = format!("C {name} (0x{value:08X})");
        assert_eq!(shown("C", Code::Win32(value)), text);
    }
    let prefixed = |p| {
        HRESULT_NAMES
            .iter()
            .filter(|(_, n)| n.starts_with(p))
            .count()
    };
    assert_eq!((prefixed("DXGI_ERROR_"), prefixed("E_")), (14, 4));
    assert!(WIN32_NAMES.iter().all(|(_, n)| n.starts_with("ERROR_")));

    let access = "DuplicateOutput E_ACCESSDENIED (0x80070005)";
    assert_eq!(shown("DuplicateOutput", hr(0x8007_0005)), access);
    let session0 = "EnumOutputs DXGI_ERROR_NOT_CURRENTLY_AVAILABLE (0x887A0022)";
    assert_eq!(shown("EnumOutputs", hr(0x887A_0022)), session0);
    let privilege = "SetTokenInformation ERROR_PRIVILEGE_NOT_HELD (0x00000522)";
    assert_eq!(shown("SetTokenInformation", Code::Win32(1314)), privilege);
    // `SetDisplayConfig`'s five documented failures, and the two more that the display snapshot returns.
    let display = [
        (5, "ERROR_ACCESS_DENIED"),
        (50, "ERROR_NOT_SUPPORTED"),
        (1610, "ERROR_BAD_CONFIGURATION"),
        (87, "ERROR_INVALID_PARAMETER"),
        (31, "ERROR_GEN_FAILURE"),
        (13, "ERROR_INVALID_DATA"),
        (122, "ERROR_INSUFFICIENT_BUFFER"),
    ];
    for (value, name) in display {
        let text = format!("SetDisplayConfig {name} (0x{value:08X})");
        assert_eq!(shown("SetDisplayConfig", Code::Win32(value)), text);
    }
}

#[test]
fn a_code_without_a_name_shows_its_value_only() {
    let cases = [
        // A Win32 code as an HRESULT, and an HRESULT's bits as a Win32 code: each table names its own kind only.
        (hr(5), "C 0x00000005"),
        (Code::Win32(0x8007_0005), "C 0x80070005"),
        // HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND), and a DXGI code the table doesn't list.
        (hr(0x8007_0002), "C 0x80070002"),
        (hr(0x887A_0021), "C 0x887A0021"),
        (Code::Win32(0), "C 0x00000000"),
    ];
    for (code, text) in cases {
        assert_eq!(shown("C", code), text);
    }
}

#[test]
fn integrity_levels_have_their_names() {
    let cases = [
        (0x0000, "untrusted"),
        (0x1000, "low"),
        (0x2000, "medium"),
        (0x3000, "high"),
        (0x4000, "system"),
        (0x2100, "0x2100"),
        (0x5000, "0x5000"),
        (0x7, "0x0007"),
        (0x1_0000, "0x10000"),
    ];
    for (rid, name) in cases {
        assert_eq!(integrity_name(rid), name);
    }
}

/// An image of `rows` of BGRA pixels, each row followed by `pad` bytes of `fill`.
fn image(rows: &[&[[u8; 4]]], pad: usize, fill: u8) -> Image {
    let width = rows.first().map_or(0, |r| r.len());
    let mut bytes = Vec::new();
    for row in rows {
        assert_eq!(row.len(), width);
        bytes.extend(row.iter().flatten());
        bytes.extend(std::iter::repeat_n(fill, pad));
    }
    Image {
        width: u32::try_from(width).unwrap(),
        height: u32::try_from(rows.len()).unwrap(),
        stride: width * 4 + pad,
        bytes,
    }
}

const BLACK: [u8; 4] = [0, 0, 0, 255];
const WHITE: [u8; 4] = [255; 4];

#[test]
fn nonblack_counts_pixels_with_a_colour_above_8() {
    // Padding of 255s, which must not be read as pixels.
    let black = image(&[&[BLACK; 3], &[BLACK; 3]], 4, 255);
    assert_eq!(black.nonblack(), 0.0);
    let white = image(&[&[WHITE; 3], &[WHITE; 3]], 4, 0);
    assert_eq!(white.nonblack(), 1.0);

    // Blue, green and red at 9 each count; 8 in all three doesn't, nor does alpha.
    let some = image(
        &[
            &[[9, 0, 0, 0], [0, 9, 0, 0], [0, 0, 9, 0], [8, 8, 8, 255]],
            &[BLACK, BLACK, [0, 0, 0, 0], BLACK],
        ],
        12,
        255,
    );
    assert_eq!(some.nonblack(), 3.0 / 8.0);

    assert_eq!(image(&[], 0, 0).nonblack(), 0.0);
    // Rows missing from `bytes` count as black.
    let mut short = white.clone();
    short.bytes.truncate(short.stride);
    assert_eq!(short.nonblack(), 0.5);
}

#[test]
fn fnv1a64_matches_its_reference_values() {
    assert_eq!(fnv1a64(b""), 0xCBF2_9CE4_8422_2325);
    assert_eq!(fnv1a64(b"a"), 0xAF63_DC4C_8601_EC8C);
    assert_eq!(fnv1a64(b"foobar"), 0x8594_4171_F739_67E8);
}

#[test]
fn the_hash_reads_visible_bytes_only() {
    let rows: [&[[u8; 4]]; 2] = [&[[1, 2, 3, 4], [5, 6, 7, 8]], &[[9, 10, 11, 12], WHITE]];
    let tight = image(&rows, 0, 0);
    assert_eq!(tight.fnv1a64(), fnv1a64(&tight.bytes));
    assert_eq!(image(&rows, 8, 0xAB).fnv1a64(), tight.fnv1a64());
    assert_eq!(image(&rows, 3, 0x00).fnv1a64(), tight.fnv1a64());

    let mut changed = image(&rows, 8, 0xAB);
    changed.bytes[12] ^= 1; // padding after row 0's 8 bytes of pixels
    assert_eq!(changed.fnv1a64(), tight.fnv1a64());
    changed.bytes[16] ^= 1; // row 1's first byte
    assert_ne!(changed.fnv1a64(), tight.fnv1a64());
}

fn screen(left: i32, top: i32, width: i32, height: i32) -> VirtualScreen {
    VirtualScreen {
        left,
        top,
        width,
        height,
    }
}

#[test]
fn to_absolute_maps_the_corners_and_the_centre() {
    let full_hd = screen(0, 0, 1920, 1080);
    assert_eq!(to_absolute((0, 0), full_hd), (0, 0));
    assert_eq!(to_absolute((1919, 0), full_hd), (65_535, 0));
    assert_eq!(to_absolute((0, 1079), full_hd), (0, 65_535));
    assert_eq!(to_absolute((1919, 1079), full_hd), (65_535, 65_535));
    // 960 * 65535 / 1919 = 32784.6 and 540 * 65535 / 1079 = 32797.9, rounded.
    assert_eq!(to_absolute((960, 540), full_hd), (32_785, 32_798));
    // Off the screen: clamped to its edges.
    assert_eq!(to_absolute((-1, 5000), full_hd), (0, 65_535));

    // 1025 by 769 pixels: the centre pixel is half way, 32767.5, rounded up.
    assert_eq!(
        to_absolute((512, 384), screen(0, 0, 1025, 769)),
        (32_768, 32_768)
    );
    // Degenerate sizes don't divide by zero.
    assert_eq!(to_absolute((3, 3), screen(0, 0, 1, 0)), (0, 0));

    // A second monitor left of and above the primary one, whose top-left pixel is (0, 0).
    let both = screen(-1024, -768, 2049, 1537);
    assert_eq!(to_absolute((-1024, -768), both), (0, 0));
    assert_eq!(to_absolute((1024, 768), both), (65_535, 65_535));
    assert_eq!(to_absolute((0, 0), both), (32_768, 32_768));
    assert_eq!(to_absolute((-1024, 768), both), (0, 65_535));
}

#[test]
fn a_read_point_within_1_px_on_each_axis_is_reached() {
    let at = |read| Pointer {
        sent: 1,
        target: (-3, 7),
        read,
    };
    for read in [(-3, 7), (-4, 6), (-2, 8), (-4, 8)] {
        assert!(at(read).reached(), "{read:?}");
    }
    for read in [(-5, 7), (-3, 9), (-1, 5), (i32::MAX, i32::MIN)] {
        assert!(!at(read).reached(), "{read:?}");
    }
}

fn unsupported(call: &'static str) -> Failure {
    Failure {
        call,
        code: Code::Unsupported,
    }
}

/// Records each call with its arguments, and answers with fixed values.
#[derive(Default)]
struct Fake(Vec<String>);

impl Probe for Fake {
    fn identity(&mut self) -> Result<Identity, Failure> {
        self.0.push("identity".into());
        Ok(Identity {
            session: Ok(1),
            console: Ok(None),
            thread_desktop: Ok(r"WinSta0\Default".into()),
            input_desktop: Err(unsupported("OpenInputDesktop")),
            token: Err(unsupported("GetTokenInformation")),
        })
    }

    fn attach(&mut self) -> Result<String, Failure> {
        self.0.push("attach".into());
        Ok("Winlogon".into())
    }

    fn adapters(&mut self) -> Result<Vec<Adapter>, Failure> {
        self.0.push("adapters".into());
        Ok(Vec::new())
    }

    fn duplicate(
        &mut self,
        adapter: usize,
        output: usize,
        frames: u32,
    ) -> Result<Duplication, Failure> {
        self.0
            .push(format!("duplicate {adapter} {output} {frames}"));
        Err(unsupported("DuplicateOutput"))
    }

    fn gdi(&mut self, grabs: u32) -> Result<Grab, Failure> {
        self.0.push(format!("gdi {grabs}"));
        Err(unsupported("BitBlt"))
    }

    fn input(&mut self) -> Result<Pointer, Failure> {
        self.0.push("input".into());
        Ok(Pointer {
            sent: 1,
            target: (529, 395),
            read: (530, 395),
        })
    }

    fn sas_policy(&mut self) -> Result<Option<u32>, Failure> {
        self.0.push("sas_policy".into());
        Ok(Some(3))
    }

    fn send_sas(&mut self) -> Result<(), Failure> {
        self.0.push("send_sas".into());
        Ok(())
    }
}

/// A target for the display step: its kind and, when it is active, its source's GDI name, x and mode.
type Screen = (Kind, Option<(&'static str, i32, &'static str)>);
/// A snapshot as the step sees one: the targets, and their sources' names.
type Shot = (Vec<DisplayTarget>, Vec<Option<String>>);
/// A step: what it is asked for, what each read gives, its line's detail, and its reads and applies.
type Case<'a> = ((Mode, Layout), &'a [&'a [Screen]], &'a str, (usize, usize));

fn mode(size: &str) -> Mode {
    Mode::parse(size).unwrap()
}

fn shot(screens: &[Screen]) -> Shot {
    let placed = |(_, x, size)| (x, 0, mode(size));
    let active = |(x, y, mode)| Active { x, y, mode };
    let target = |(adapter, screen): (i64, &Screen)| DisplayTarget {
        key: Key { adapter, target: 0 },
        kind: screen.0,
        active: screen.1.map(placed).map(active),
        offered: ["800x600", "1920x1080", "2560x1440"].map(mode).to_vec(),
    };
    let name = |screen: &Screen| screen.1.map(|(name, ..)| name.to_owned());
    let targets = (0..).zip(screens).map(target).collect();
    (targets, screens.iter().map(name).collect())
}

/// The display step over scripted snapshots: the first of `shots` is its one read, a read past it failing; the
/// second, when there is one, is what an apply that succeeds gives back. The detail that the line shows, and how
/// many reads and applies the step made.
fn step(
    want: (Mode, Layout),
    shots: &[&[Screen]],
    applied: Result<(), Failure>,
) -> (String, usize, usize) {
    let (mut read, mut applies) = (0, 0);
    let denied = failure("QueryDisplayConfig", Code::Win32(5));
    let next = || {
        read += 1;
        shots.first().copied().map(shot).ok_or(denied)
    };
    let apply = |_: &Shot, decision: &Decision| {
        applies += 1;
        assert!(matches!(decision, Decision::Apply { .. }));
        applied?;
        Ok(shot(shots[1]))
    };
    let done = display_step(want, next, |shot| (&shot.0[..], &shot.1[..]), apply);
    let detail = done.map_or_else(|failure| failure.to_string(), |shown| shown.to_string());
    (detail, read, applies)
}

/// The display step, on every target: the outcome as the `display` line's detail, read after the step, and a
/// failure as its call and code by name. Only an `Apply` is applied: `no-virtual`, which a run with the virtual
/// display's device disabled relies on, and every other decision call nothing that changes the configuration.
#[rustfmt::skip] // a table: one step, one line
#[test]
fn the_display_step_formats_as_the_lines_detail_and_applies_only_an_apply() {
    use Kind::{Basic, Other, Virtual};
    let (fhd, d1, d2) = (mode("1920x1080"), r"\\.\DISPLAY1", r"\\.\DISPLAY2");
    let (only, beside, small) = ((fhd, Layout::Only), (fhd, Layout::Beside), (mode("640x480"), Layout::Only));
    let (basic, gpu) = ((Basic, Some((d1, 0, "800x600"))), (Other, Some((r"\\.\DISPLAY3", -1920, "1920x1080"))));
    let (unset, set) = ((Virtual, Some((d2, 800, "800x600"))), (Virtual, Some((d2, 0, "1920x1080"))));
    // Basic primary at 800x600, the virtual output to its right, and what `Only` and `Beside` make of it.
    let (w5c, alone, right) = ([basic, unset], [(Basic, None), set], [(Basic, Some((d1, 1920, "800x600"))), set]);
    let cases: &[Case] = &[
        (only, &[&w5c, &alone], r"decision=applied virtual=\\.\DISPLAY2 mode=1920x1080 others=0", (1, 1)),
        (beside, &[&w5c, &right], r"decision=applied virtual=\\.\DISPLAY2 mode=1920x1080 others=1", (1, 1)),
        // A virtual target that isn't active has no name until the apply; another adapter's output is counted.
        (only, &[&[gpu, basic, (Virtual, None)], &[gpu, (Basic, None), set]],
            r"decision=applied virtual=\\.\DISPLAY2 mode=1920x1080 others=1", (1, 1)),
        // In place already: the virtual output keeps the mode that it has, not the wanted one.
        (only, &[&[(Virtual, Some((d2, 0, "2560x1440")))]],
            r"decision=nothing virtual=\\.\DISPLAY2 mode=2560x1440 others=0", (1, 0)),
        (beside, &[&right], r"decision=nothing virtual=\\.\DISPLAY2 mode=1920x1080 others=1", (1, 0)),
        (only, &[&[basic]], "decision=no-virtual virtual=none mode=0x0 others=1", (1, 0)),
        (only, &[&[basic, unset, (Virtual, None)]], "decision=ambiguous virtual=none mode=0x0 others=1", (1, 0)),
        (small, &[&w5c], r"decision=no-mode virtual=\\.\DISPLAY2 mode=800x600 others=1", (1, 0)),
        (small, &[&[basic, (Virtual, None)]], "decision=no-mode virtual=none mode=0x0 others=1", (1, 0)),
        // A failed snapshot, before the decision: the step's only read, none follows an apply (#1774).
        (only, &[], "QueryDisplayConfig ERROR_ACCESS_DENIED (0x00000005)", (1, 0)),
    ];
    for &(want, reads, detail, (read, applies)) in cases {
        assert_eq!(step(want, reads, Ok(())), (detail.to_owned(), read, applies), "{reads:?}");
    }
    // A failed or refused apply is the step's failure, with no read after it.
    let refused = failure("display::apply", Code::Win32(1610));
    let shown = "display::apply ERROR_BAD_CONFIGURATION (0x0000064A)".to_owned();
    assert_eq!(step(only, &[&w5c], Err(refused)), (shown, 1, 1));
    // Without an implementation the step is unsupported, naming the first call that it would make.
    let unmade = Fake::default().set_display(fhd, Layout::Only).unwrap_err();
    assert_eq!(unmade.to_string(), "GetDisplayConfigBufferSizes unsupported");
}

fn run() -> Duplication {
    let (frames, copied, ms) = (Vec::new(), None, Vec::new());
    Duplication {
        acquired: 0,
        updates: 0,
        timeouts: 0,
        lost: 0,
        sysmem: false,
        frames,
        copied,
        ms,
    }
}

const POINTER_ONLY: Frame = Frame {
    accumulated: 0,
    present: 0,
};
const UPDATE: Frame = Frame {
    accumulated: 1,
    present: 7,
};

#[test]
fn a_frame_with_frames_accumulated_or_a_present_time_is_an_update() {
    assert!(!POINTER_ONLY.updates_image());
    assert!(
        Frame {
            accumulated: 0,
            present: 7
        }
        .updates_image()
    );
    assert!(
        Frame {
            accumulated: 2,
            present: 0
        }
        .updates_image()
    );
    assert!(UPDATE.updates_image());
}

/// A black line came from one acquired frame with no update, copied because it came first.
#[test]
fn the_first_frame_with_an_update_is_copied_not_the_first_acquired() {
    let mut d = run();
    assert!(!d.on_frame(POINTER_ONLY));
    assert!(d.on_frame(UPDATE));
    d.copied = Some((
        d.acquired,
        Image {
            width: 0,
            height: 0,
            stride: 0,
            bytes: Vec::new(),
        },
    ));
    // Later updates are counted, not copied, and not recorded after the copied one.
    assert!(!d.on_frame(UPDATE));
    assert_eq!((d.acquired, d.updates), (3, 2));
    assert_eq!(d.frames, [POINTER_ONLY, UPDATE]);
}

#[test]
fn an_update_not_copied_leaves_the_next_one_to_copy() {
    // The caller copies only when the frame had a resource; until something is copied, each update asks again.
    let mut d = run();
    assert!(d.on_frame(UPDATE));
    assert!(d.on_frame(UPDATE));
}

#[test]
fn at_most_3_frames_are_recorded_and_no_update_copies_nothing() {
    let mut d = run();
    for _ in 0..5 {
        assert!(!d.on_frame(POINTER_ONLY));
    }
    assert_eq!((d.acquired, d.updates, d.frames.len()), (5, 0, SHOWN));
    // An update after the recorded frames is still the one to copy.
    assert!(d.on_frame(UPDATE));
    assert_eq!(d.frames.len(), SHOWN);
}

#[test]
fn a_fake_runs_as_a_dyn_probe() {
    let mut fake = Fake::default();
    let probe: &mut dyn Probe = &mut fake;

    let identity = probe.identity().unwrap();
    assert_eq!((identity.session, identity.console), (Ok(1), Ok(None)));
    assert_eq!(identity.token, Err(unsupported("GetTokenInformation")));
    assert_eq!(probe.attach().as_deref(), Ok("Winlogon"));
    assert_eq!(probe.adapters(), Ok(Vec::new()));
    assert_eq!(
        probe.duplicate(1, 2, 120),
        Err(unsupported("DuplicateOutput"))
    );
    assert_eq!(probe.gdi(30).unwrap_err().to_string(), "BitBlt unsupported");
    assert_eq!(probe.input().map(|p| p.read), Ok((530, 395)));
    assert_eq!(probe.sas_policy(), Ok(Some(3)));
    assert_eq!(probe.send_sas(), Ok(()));

    let calls = [
        "identity",
        "attach",
        "adapters",
        "duplicate 1 2 120",
        "gdi 30",
        "input",
        "sas_policy",
        "send_sas",
    ];
    assert_eq!(fake.0, calls);
}

#[test]
fn feature_levels_show_as_major_dot_minor() {
    let shown: Vec<String> = [0xC100, 0xB100, 0xB000, 0xA100, 0xA000, 0x9300, 0x9100]
        .into_iter()
        .map(level_name)
        .collect();
    assert_eq!(
        shown,
        ["12.1", "11.1", "11.0", "10.1", "10.0", "9.3", "9.1"]
    );
}

#[rustfmt::skip]
#[test]
fn damage_counts_partial_and_full_frames_and_the_largest_share() {
    let mut d = Damage::default();
    let frame = |dirty, dirty_area| Meta { update: true, dirty, dirty_area, screen: 1000, ..Meta::default() };
    d.count(&frame(2, 120));
    d.count(&frame(1, 1000));
    d.count(&frame(3, 2500)); // overlapping rectangles: capped at the whole output
    d.count(&Meta { pointer: true, shape: true, coalesced: true, moves: 1, ..frame(0, 0) });
    d.count(&Meta::default()); // no update, and a zero screen counts nothing as a share
    assert_eq!((d.acquired, d.updates, d.dirty, d.moves, d.partial, d.full, d.largest), (5, 4, 6, 1, 1, 2, 1000));
    assert_eq!((d.coalesced, d.pointer, d.shape, d.cursor), (1, 1, 1, None));
}

/// The key table's names, each found by its name, and the three lock keys.
#[rustfmt::skip]
#[test]
fn each_key_has_the_tables_name_and_the_lock_keys_are_three() {
    use super::Key; // not the display plan's
    let names: Vec<&str> = Key::ALL.into_iter().map(Key::name).collect();
    assert_eq!(names.join(" "), "escape tab enter a q y z lshift lctrl lwin capslock vk-capslock vk-numlock lalt");
    assert!(Key::ALL.into_iter().all(|k| Key::named(k.name()) == Some(k)));
    assert_eq!((Key::named("A"), Key::named("numlock")), (None, None));
    let locks: Vec<&str> = Key::ALL.into_iter().filter(|k| k.locks()).map(Key::name).collect();
    assert_eq!(locks, ["capslock", "vk-capslock", "vk-numlock"]);
    assert_eq!(Fake::default().keys(&[Step::Read(Key::A)]), Err(unsupported("SendInput")));
}

/// The policy value's write and delete are unsupported unless an implementation says otherwise.
#[test]
fn the_sas_writes_are_unsupported_by_default() {
    let mut fake = Fake::default();
    assert_eq!(fake.sas_write(3), Err(unsupported("RegSetKeyValueW")));
    assert_eq!(fake.sas_delete(), Err(unsupported("RegDeleteKeyValueW")));
}

/// The key-repeat check is unsupported unless an implementation says otherwise.
#[test]
fn the_key_repeat_is_unsupported_by_default() {
    let hold = Duration::from_secs(2);
    assert_eq!(
        Fake::default().key_repeat(hold),
        Err(unsupported("CreateWindowExW"))
    );
}

/// The attach with chosen rights is unsupported unless an implementation says otherwise.
#[test]
fn the_attach_with_rights_is_unsupported_by_default() {
    let rights = Rights::READ_OBJECTS.with(Rights::SWITCH_DESKTOP);
    assert_eq!(
        Fake::default().attach_with(rights),
        Err(unsupported("OpenInputDesktop"))
    );
}

/// The switch is unsupported unless an implementation says otherwise, and calls nothing back; each
/// kind's name parses back to it.
#[test]
fn the_switch_is_unsupported_by_default_and_its_kinds_parse() {
    let mut readied = 0;
    let switched = Fake::default().switch(Switch::Cad, 1, &mut |_| readied += 1);
    assert_eq!(
        (switched, readied),
        (Err(unsupported("DuplicateOutput")), 0)
    );
    for kind in [Switch::Lock, Switch::Cad] {
        assert_eq!(Switch::parse(kind.name()), Some(kind));
    }
    assert_eq!(Switch::parse("sas"), None);
}

/// The recovery loop against fakes: `attempts` gives each attempt's result, the last one repeating; each attempt
/// takes no time, so the clock moves by the sleeps only. Returns what it ended with and the sleeps.
fn recover_with(attempts: &[Attempt]) -> (Recovered, Vec<Duration>) {
    let now = std::cell::Cell::new(Duration::ZERO);
    let (mut n, mut sleeps) = (0, Vec::new());
    let mut attempt = || {
        n += 1;
        attempts[(n - 1).min(attempts.len() - 1)].clone()
    };
    let mut sleep = |d| {
        sleeps.push(d);
        now.set(now.get() + d);
    };
    let recovered = recover(&mut attempt, &mut || now.get(), &mut sleep);
    (recovered, sleeps)
}

fn on(desktop: &str, copied: Result<Image, Failure>) -> Attempt {
    (Some(desktop.to_owned()), copied)
}

/// A lock passes through `Winlogon`, where calls are denied for about 100 ms: a denied attempt ends
/// that attempt, and the next one, 100 ms later, recovers.
#[rustfmt::skip]
#[test]
fn a_denied_attempt_is_retried() {
    let (denied, white) = (failure("OpenInputDesktop", Code::Win32(5)), image(&[&[WHITE; 2]], 0, 0));
    let (recovered, sleeps) = recover_with(&[(None, Err(denied)), on("Winlogon", Ok(white.clone()))]);
    let want = Recovered { desktop: Some("Winlogon".into()), recovered: RETRY, attempts: 2, copied: Ok(white) };
    assert_eq!((recovered, sleeps), (want, vec![RETRY]));
}

/// A black copy ends its attempt, not the loop; at `RECOVER` the loop gives the last copy, black.
#[rustfmt::skip]
#[test]
fn a_black_copy_is_retried_until_recover() {
    let black = image(&[&[BLACK; 2]], 0, 0);
    let (recovered, sleeps) = recover_with(&[on("Winlogon", Ok(black.clone()))]);
    let want = Recovered { desktop: Some("Winlogon".into()), recovered: RECOVER, attempts: 101, copied: Ok(black) };
    assert_eq!((recovered, sleeps), (want, vec![Duration::from_millis(100); 100]));
}

/// `width` by `height` pixels, the first `lit` grey at `level` and the rest black, rows unpadded.
fn lit_image(width: u32, height: u32, lit: usize, level: u8) -> Image {
    let mut bytes = vec![0u8; width as usize * height as usize * 4];
    for pixel in bytes.as_chunks_mut::<4>().0.iter_mut().take(lit) {
        *pixel = [level, level, level, 255];
    }
    Image {
        width,
        height,
        stride: width as usize * 4,
        bytes,
    }
}

/// PA-06's rule: a copy shows when `nonblack` is at least 1 %, or when at least
/// 1,000 pixels are lit and the brightest has a luma of at least 128; `lit_luma` gives both, the padding unread.
#[rustfmt::skip]
#[test]
fn a_copy_shows_by_its_share_or_by_lit_and_luma() {
    let cases = [((100, 100, 100, 9), (100, 9), true), ((2000, 100, 1000, 128), (1000, 128), true),
        ((2000, 100, 999, 255), (999, 255), false), ((2000, 100, 1500, 127), (1500, 127), false),
        ((2000, 100, 0, 0), (0, 0), false)];
    for ((w, h, lit, level), want, shows) in cases {
        let image = lit_image(w, h, lit, level);
        assert_eq!((image.lit_luma(), image.shows()), (want, shows), "{w}x{h} {lit} at {level}");
    }
    let padded = Image { width: 1, height: 2, stride: 8, bytes: vec![0, 0, 255, 0, 255, 255, 255, 255, 9, 9, 9, 0, 0, 0, 0, 0] };
    assert_eq!(padded.lit_luma(), (2, 76)); // red is 76; the padding's 255s are not read
}

/// A probe run printed `recovered=10056ms attempts=86 ... nonblack=0.00 lit=6411 luma=255` at 1920x1080: a
/// near-black copy with text ends the loop as a non-black one does, so `recovered` is its time, not `RECOVER`.
#[rustfmt::skip]
#[test]
fn a_near_black_copy_with_text_ends_it() {
    let (black, text) = (image(&[&[BLACK; 2]], 0, 0), lit_image(2000, 100, 1500, 255));
    assert!(text.nonblack() < NONBLACK);
    let (recovered, sleeps) = recover_with(&[on("Winlogon", Ok(black)), on("Winlogon", Ok(text.clone()))]);
    let want = Recovered { desktop: Some("Winlogon".into()), recovered: RETRY, attempts: 2, copied: Ok(text) };
    assert_eq!((recovered, sleeps), (want, vec![RETRY]));
}

/// The first copy that isn't black ends the loop at once.
#[rustfmt::skip]
#[test]
fn the_first_non_black_copy_ends_it() {
    let (black, white) = (image(&[&[BLACK; 2]], 0, 0), image(&[&[WHITE; 2]], 0, 0));
    let attempts = [on("Winlogon", Ok(black.clone())), on("Winlogon", Ok(white.clone())), on("Winlogon", Ok(black))];
    let (recovered, sleeps) = recover_with(&attempts);
    assert_eq!((recovered.attempts, recovered.copied, sleeps.len()), (2, Ok(white), 1));
}

/// At `RECOVER` the loop gives the last attempt's failure, not an earlier one or an earlier black copy.
#[rustfmt::skip]
#[test]
fn recover_gives_the_last_failure() {
    let black = image(&[&[BLACK; 2]], 0, 0);
    let (first, last) = (failure("DuplicateOutput", hr(0x887A_0022)), failure("AcquireNextFrame", hr(0x887A_0027)));
    let (recovered, _) = recover_with(&[on("Winlogon", Ok(black)), on("Winlogon", Err(first)), (None, Err(last))]);
    let want = Recovered { desktop: None, recovered: RECOVER, attempts: 101, copied: Err(last) };
    assert_eq!(recovered, want);
}
