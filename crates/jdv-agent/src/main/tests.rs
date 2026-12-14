use super::*;
use std::cell::RefCell;
use std::rc::Rc;

/// True when `line`'s `reason = "…"` names the code that uses the item: the words `used by`,
/// then right after them a name in backticks, Rust identifiers joined by `::`, as in
/// ``reason = "used by `control::Agent` on Linux only"``. False for a missing or empty
/// reason, one that names no code (`"wired in later"`, `"used by a later change"`), and an
/// empty name or a broken one such as `` `control::` ``.
fn names_a_user(line: &str) -> bool {
    let ident = |s: &str| {
        s.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
            && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
    };
    let reason = line
        .split_once("reason")
        .and_then(|(_, r)| r.split('"').nth(1));
    reason.is_some_and(|r| {
        r.match_indices("used by `").any(|(i, m)| {
            let name = r[i + m.len()..].split_once('`').map(|(n, _)| n);
            name.is_some_and(|n| n.split("::").all(ident))
        })
    })
}

/// Why a source line outside a test module is a forbidden dead-code allowance, if it is one.
fn allowance_fault(line: &str) -> Option<&'static str> {
    let test_only = line.contains("cfg_attr(test,");
    if (line.contains("allow(dead_code)") || line.contains("allow(unused")) && !test_only {
        return Some("allow outside cfg_attr(test, …): use expect, its reason naming its user");
    }
    if line.contains("expect(dead_code") && !test_only && !names_a_user(line) {
        return Some("expect(dead_code) whose reason names no user (used by `name`)");
    }
    None
}

fn rs_files(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            rs_files(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push(p);
        }
    }
}

#[test]
fn allowance_fault_line_check() {
    assert!(allowance_fault("#![allow(dead_code)] // until later").is_some());
    assert!(allowance_fault("#![cfg_attr(test, allow(dead_code))]").is_none());
    assert!(allowance_fault("#![cfg_attr(not(test), allow(unused_imports))]").is_some());
    let named = "#![cfg_attr(not(test), expect(dead_code, reason = \"used by `control::Agent`\"))]";
    assert!(allowance_fault(named).is_none());
    // A missing or empty reason, one without `used by` and a name, an empty or broken name, and
    // a name in a trailing comment, outside the quoted reason.
    for bad in [
        "#[expect(dead_code)]",
        "#[expect(dead_code, reason = \"\")]",
        "#[expect(dead_code, reason = \"wired in later\")] // used by `control::Agent`",
        "#[expect(dead_code, reason = \"wired in later\")]",
        "#[expect(dead_code, reason = \"used by a later change\")]",
        "#[expect(dead_code, reason = \"wired into `control` later\")]",
        "#[expect(dead_code, reason = \"used by `` soon\")]",
        "#[expect(dead_code, reason = \"used by `control::` soon\")]",
    ] {
        assert!(allowance_fault(bad).is_some(), "{bad}");
    }
}

/// Every dead-code allowance outside the tests is an expectation whose reason names its user.
#[test]
fn no_dead_code_allowance() {
    let mut files = Vec::new();
    rs_files(
        &std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
        &mut files,
    );
    assert!(files.len() > 1, "no sources found");
    let mut faults = Vec::new();
    // A `tests.rs` is a module's test module, moved out of its file.
    for f in files.iter().filter(|f| !f.ends_with("tests.rs")) {
        let text = std::fs::read_to_string(f).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        // The closing line of the `#[cfg(test)]` module we are in, if any (rustfmt's indent).
        let mut test_end: Option<String> = None;
        let mut joined_to = 0;
        for (n, &line) in lines.iter().enumerate() {
            if n < joined_to {
                continue;
            }
            if let Some(end) = &test_end {
                if line == end {
                    test_end = None;
                }
                continue;
            }
            if line.trim() == "#[cfg(test)]" {
                let next = lines.get(n + 1).copied().unwrap_or("");
                let t = next.trim_start();
                if t.split_whitespace().any(|w| w == "mod") && t.ends_with('{') {
                    test_end = Some(format!("{}}}", &next[..next.len() - t.len()]));
                    continue;
                }
            }
            // An attribute rustfmt wrapped over several lines is checked as one line.
            let mut attr = line.trim().to_string();
            joined_to = n + 1;
            while attr.starts_with('#') && !attr.ends_with(']') && joined_to < lines.len() {
                attr.push_str(lines[joined_to].trim());
                joined_to += 1;
            }
            if let Some(why) = allowance_fault(&attr) {
                faults.push(format!("{}:{}: {why}", f.display(), n + 1));
            }
        }
    }
    assert!(
        faults.is_empty(),
        "dead-code allowances:\n{}",
        faults.join("\n")
    );
}

/// `text` up to its first top-level test module (`#[cfg(…test…)]` then `mod …`), which in
/// these files is where the tests start.
fn before_tests(text: &str) -> &str {
    let lines: Vec<&str> = text.split_inclusive('\n').collect();
    let at = lines.windows(2).position(|w| {
        w[0].starts_with("#[cfg(") && w[0].contains("test") && w[1].starts_with("mod ")
    });
    &text[..lines[..at.unwrap_or(lines.len())].concat().len()]
}

/// The platform code lives in `platform`, so these files
/// name no X11, Unix socket or rustix outside their tests.
#[test]
fn portable_files_name_no_platform_code() {
    assert_eq!(
        before_tests("a\n#[cfg(test)]\nmod tests {\nx11\n}\n"),
        "a\n"
    );
    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut faults = Vec::new();
    for file in [
        "main.rs",
        "agent_loop.rs",
        "tile_router.rs",
        "linux/input.rs",
        "io.rs",
    ] {
        let text = std::fs::read_to_string(src.join(file)).unwrap();
        let body = before_tests(&text);
        assert!(body.len() < text.len(), "{file}: no test module found");
        for (n, line) in body.lines().enumerate() {
            for word in ["x11", "UnixStream", "rustix"] {
                if line.contains(word) {
                    faults.push(format!("{file}:{}: names {word}", n + 1));
                }
            }
        }
    }
    assert!(faults.is_empty(), "platform code:\n{}", faults.join("\n"));
}

/// Fake encoder that holds `lag` inputs back, like libvpx; a keyframe request drops its buffer.
#[derive(Default)]
struct Fake {
    lag: usize,
    queue: VecDeque<bool>,
    /// False until the first input after (re)creation, which is the keyframe.
    started: bool,
    kf_calls: usize,
    skip: bool,
    /// The bitrate it was built or last set for, and whether `set_bitrate` fails.
    bps: u32,
    fail_bitrate: bool,
}
impl Encode for Fake {
    fn codec(&self) -> Codec {
        if self.lag > 0 {
            Codec::Vp9
        } else {
            Codec::H264
        }
    }
    fn encode(&mut self, _: &[u8]) -> Result<Vec<Packet>, String> {
        if self.skip {
            return Ok(vec![]);
        }
        self.queue
            .push_back(!std::mem::replace(&mut self.started, true));
        if self.queue.len() <= self.lag {
            return Ok(vec![]);
        }
        let key = self.queue.pop_front().unwrap();
        Ok(vec![Packet { key, data: vec![1] }])
    }
    fn request_keyframe(&mut self) -> Result<(), String> {
        // Like both real encoders now: the next input is a keyframe, nothing is dropped.
        self.kf_calls += 1;
        self.started = false;
        Ok(())
    }
    fn set_bitrate(&mut self, bps: u32) -> Result<bool, String> {
        if self.fail_bitrate {
            return Err("rejected".into());
        }
        self.bps = bps;
        Ok(false) // both codecs change in place
    }
}

fn fake(lag: usize) -> Pipeline<Fake> {
    let make = move |c, bps| {
        let lag = if c == Codec::Vp9 { lag } else { 0 };
        Ok(Box::new(Fake {
            lag,
            bps,
            ..Default::default()
        }))
    };
    let codec = if lag > 0 { Codec::Vp9 } else { Codec::H264 };
    Pipeline::new(
        Box::new(make),
        codec,
        BitrateController::new(20_000_000, 30),
    )
    .unwrap()
}
/// A `w`×`h` frame whose pixel at (x, y) holds its own coordinates, so a moved pixel shows.
fn coded(w: u16, h: u16, damage: Vec<DamageRect>) -> CapturedFrame {
    let px = |x: u16, y: u16| {
        [
            (x & 0xff) as u8,
            (x >> 8) as u8,
            (y & 0xff) as u8,
            (y >> 8) as u8,
        ]
    };
    let bgra = (0..h)
        .flat_map(|y| (0..w).flat_map(move |x| px(x, y)))
        .collect();
    CapturedFrame {
        width: w,
        height: h,
        bgra,
        damage,
    }
}

#[test]
fn crop_even_drops_the_odd_column_and_row_and_keeps_every_other_pixel() {
    let c = crop_even(coded(1023, 767, vec![]));
    assert_eq!((c.width, c.height), (1022, 766));
    assert_eq!(
        c.bgra,
        coded(1022, 766, vec![]).bgra,
        "re-packed at 1022, pixels unchanged"
    );
}

#[test]
fn crop_even_clips_damage_to_the_new_size_and_drops_damage_outside_it() {
    let r = |x, y, w, h| DamageRect { x, y, w, h };
    let damage = vec![
        r(0, 0, 1023, 767), // the whole screen
        r(1000, 10, 23, 5), // reaches the last column
        r(10, 760, 4, 7),   // reaches the last row
        r(1022, 0, 1, 767), // only the last column
        r(0, 766, 1023, 1), // only the last row
        r(5, 6, 7, 8),      // inside
    ];
    let c = crop_even(coded(1023, 767, damage));
    let want = [
        r(0, 0, 1022, 766),
        r(1000, 10, 22, 5),
        r(10, 760, 4, 6),
        r(5, 6, 7, 8),
    ];
    assert_eq!(c.damage, want);
}

#[test]
fn crop_even_returns_an_even_frame_unchanged() {
    let damage = vec![DamageRect {
        x: 0,
        y: 0,
        w: 1024,
        h: 768,
    }];
    let f = coded(1024, 768, damage.clone());
    let c = crop_even(f.clone());
    assert_eq!((c.width, c.height), (1024, 768));
    assert_eq!(c.bgra, f.bgra);
    assert_eq!(c.damage, damage);
}

fn frame(damage: &[DamageRect]) -> CapturedFrame {
    CapturedFrame {
        width: 64,
        height: 32,
        bgra: vec![0; 64 * 32 * 4],
        damage: damage.to_vec(),
    }
}
const R: DamageRect = DamageRect {
    x: 1,
    y: 2,
    w: 3,
    h: 4,
};
fn decode(s: &Sent) -> VideoFrame<'_> {
    VideoFrame::decode(&s.2).unwrap()
}

#[test]
fn lagging_encoder_is_flushed_on_a_static_screen() {
    let mut p = fake(3);
    let mut got = p.step(&frame(&[R]), 10).unwrap();
    for t in 1..10 {
        got.extend(p.step(&frame(&[]), 10 + t).unwrap());
    }
    assert_eq!(got.len(), 1, "the one damaged frame comes out, then idle");
    let f = decode(&got[0]);
    assert_eq!((f.capture_us, f.keyframe), (10, true));
    assert_eq!(f.regions, vec![region(1, 2, 3, 4)]);
}

/// Cuts the rate at t = 1 s; returns the frames sent by that step.
fn cut_step(p: &mut Pipeline<Fake>, damage: &[DamageRect]) -> Vec<Sent> {
    p.rate.on_backpressure(true);
    p.step(&frame(&[]), 0).unwrap();
    p.rate.on_backpressure(false);
    p.step(&frame(damage), 1_000_000).unwrap()
}

#[test]
fn vp9_bitrate_step_sends_a_delta_frame_with_only_the_damage() {
    let mut p = fake(1);
    p.step(&frame(&[R]), 0).unwrap(); // held
    let before = p.applied;
    let mut got = cut_step(&mut p, &[R]);
    assert!(p.applied < before, "the step happened");
    got.extend(p.step(&frame(&[]), 1_000_001).unwrap());
    got.extend(p.step(&frame(&[]), 1_000_002).unwrap());
    assert!(!got.is_empty());
    for s in &got {
        assert!(!decode(s).regions.contains(&region(0, 0, 64, 32)));
    }
    assert_eq!(p.enc.kf_calls, 0);
    assert_eq!(p.counts.rebuilds, 0);
}

/// H.264 changes in place too, so its step is a delta frame like VP9's.
#[test]
fn h264_bitrate_step_sends_a_delta_frame_with_only_the_damage() {
    let mut p = fake(0);
    p.step(&frame(&[R]), 0).unwrap(); // the first frame, the keyframe
    let before = p.applied;
    let got = cut_step(&mut p, &[R]);
    assert!(p.applied < before, "the step happened");
    assert_eq!(got.len(), 1);
    let f = decode(&got[0]);
    assert!(!f.keyframe);
    assert_eq!(f.regions, vec![region(1, 2, 3, 4)]);
    assert_eq!(p.enc.kf_calls, 0);
    assert_eq!(p.counts.rebuilds, 0);
}

/// The pipeline's stderr lines, collected.
fn log_lines(p: &mut Pipeline<Fake>) -> Rc<RefCell<Vec<String>>> {
    let lines = Rc::new(RefCell::new(Vec::new()));
    let l = lines.clone();
    p.log = Box::new(move |s| l.borrow_mut().push(s.to_string()));
    lines
}

/// A failed in-place change rebuilds the encoder at the new bitrate.
#[test]
fn failed_bitrate_change_rebuilds_and_sends_a_full_keyframe() {
    let mut p = fake(0);
    p.step(&frame(&[R]), 0).unwrap(); // the first frame, the keyframe
    let before = p.applied;
    p.enc.fail_bitrate = true;
    let lines = log_lines(&mut p);
    let got = cut_step(&mut p, &[R]);
    assert!(p.applied < before, "the step happened");
    assert!(!p.enc.fail_bitrate, "a new encoder");
    assert_eq!(p.enc.bps, p.rate.encoder_bps(p.applied));
    assert_eq!(p.counts.rebuilds, 1);
    assert!(p.pending.is_empty());
    assert_eq!(got.len(), 1);
    let f = decode(&got[0]);
    assert!(f.keyframe);
    assert_eq!(f.regions, vec![region(0, 0, 64, 32)]);
    assert_eq!(
        *lines.borrow(),
        ["encoder: in-place bitrate change failed (rejected); rebuilding"]
    );
}

#[test]
fn failed_bitrate_change_is_logged_once_per_session() {
    let mut p = fake(1);
    let lines = log_lines(&mut p);
    p.enc.fail_bitrate = true;
    cut_step(&mut p, &[R]);
    p.enc.fail_bitrate = true;
    let before = p.applied;
    p.rate.on_backpressure(true);
    p.step(&frame(&[R]), 2_000_000).unwrap();
    assert!(p.applied < before, "the second step happened");
    assert_eq!(p.counts.rebuilds, 2);
    assert_eq!(lines.borrow().len(), 1);
}

#[test]
fn failed_rebuild_after_a_failed_bitrate_change_ends_the_step() {
    let mut p = fake(0);
    p.step(&frame(&[R]), 0).unwrap();
    p.enc.fail_bitrate = true;
    p.make = Box::new(|_, _| Err("no encoder".into()));
    p.rate.on_backpressure(true);
    p.step(&frame(&[]), 0).unwrap();
    let err = p.step(&frame(&[R]), 1_000_000).err();
    assert_eq!(err.as_deref(), Some("no encoder"));
}

#[test]
fn vp9_keyframe_request_keeps_pending_damage() {
    let mut p = fake(1);
    p.step(&frame(&[R]), 0).unwrap(); // first input, held
    p.ctl.on_keyframe_request();
    let mut got = p.step(&frame(&[]), 1).unwrap();
    assert_eq!(p.enc.kf_calls, 1);
    got.extend(p.step(&frame(&[]), 2).unwrap());
    got.extend(p.step(&frame(&[]), 3).unwrap());
    assert_eq!(got.len(), 2);
    assert_eq!(decode(&got[0]).regions, vec![region(1, 2, 3, 4)]);
    let f = decode(&got[1]);
    assert!(f.keyframe);
    assert_eq!(f.regions, vec![region(0, 0, 64, 32)]);
}

#[test]
fn keyframe_request_on_a_static_screen_asks_once_and_arrives() {
    let mut p = fake(3);
    for t in 0..10 {
        p.step(&frame(if t == 0 { &[R] } else { &[] }), t).unwrap();
    }
    p.ctl.on_keyframe_request();
    let mut got = Vec::new();
    for t in 10..30 {
        got.extend(p.step(&frame(&[]), t).unwrap());
    }
    assert_eq!(p.enc.kf_calls, 1);
    // The request no longer drops the lagging fake's buffer, so its stale inputs come out
    // first; the keyframe is last.
    let f = decode(got.last().unwrap());
    assert!(f.keyframe);
    assert_eq!(f.regions, vec![region(0, 0, 64, 32)]);
    assert!(got[..got.len() - 1].iter().all(|s| !decode(s).keyframe));
}

#[test]
fn damage_is_drained_while_paused_and_capped() {
    let mut p = fake(0);
    p.ctl.on_backpressure(true);
    assert!(p.step(&frame(&[R; 300]), 1).unwrap().is_empty());
    assert!(p.step(&frame(&[R]), 2).unwrap().is_empty());
    p.ctl.on_backpressure(false);
    let got = p.step(&frame(&[]), 3).unwrap();
    let f = decode(&got[0]);
    assert_eq!(f.regions, vec![region(0, 0, 64, 32)]);
    assert!(f.keyframe);
    assert_eq!(p.enc.kf_calls, 1);
}

#[test]
fn regions_over_the_cap_become_one_full_screen_region() {
    let mut p = fake(0);
    p.step(&frame(&[R]), 0).unwrap(); // first frame
    let f = p.step(&frame(&[R; MAX_REGIONS]), 1).unwrap();
    assert_eq!(decode(&f[0]).regions.len(), MAX_REGIONS);
    let f = p.step(&frame(&[R; MAX_REGIONS + 1]), 2).unwrap();
    assert_eq!(decode(&f[0]).regions, vec![region(0, 0, 64, 32)]);
    assert_eq!(p.enc.kf_calls, 0, "no keyframe without a request");
}

#[test]
fn skipped_frame_keeps_its_damage_and_leaves_no_stale_entry() {
    let mut p = fake(0);
    p.enc.skip = true;
    assert!(p.step(&frame(&[R]), 1).unwrap().is_empty());
    assert!(p.pending.is_empty());
    p.enc.skip = false;
    let got = p.step(&frame(&[]), 2).unwrap();
    let f = decode(&got[0]);
    assert_eq!((f.capture_us, f.regions.len()), (2, 1));
}

#[test]
fn restart_swaps_the_encoder_and_starts_a_clean_epoch() {
    let mut p = fake(3);
    p.step(&frame(&[R]), 0).unwrap(); // held by the lagging VP9 encoder
    p.ctl.on_backpressure(true);
    p.restart(Codec::H264, BitrateController::new(20_000_000, 30))
        .unwrap();
    assert!(p.pending.is_empty());
    let got = p.step(&frame(&[]), 1).unwrap();
    let f = decode(&got[0]);
    assert_eq!((f.codec, f.keyframe, f.frame_seq), (Codec::H264, true, 0));
    assert_eq!(f.regions, vec![region(0, 0, 64, 32)]);
    assert_eq!(p.enc.kf_calls, 0, "a fresh encoder needs no request");
}

/// Frames in flight no longer hold refinement back, only their regions do (a keyframe's is
/// the full screen); an owed keyframe still does. Acks and a stall free the regions.
#[test]
fn refinement_waits_for_owed_video_and_avoids_frames_in_flight() {
    let mut p = fake(0);
    let regions = |p: &Pipeline<Fake>| p.in_flight_regions().copied().collect::<Vec<_>>();
    let full = region(0, 0, 64, 32);
    assert!(!p.refine_ready(), "nothing sent yet");
    p.step(&frame(&[R]), 10).unwrap(); // frame 0, the keyframe
    assert!(p.refine_ready() && !p.tiles_ready());
    assert_eq!(regions(&p), [full]);
    p.step(&frame(&[R]), 20).unwrap();
    assert_eq!(regions(&p), [full, region(1, 2, 3, 4)]);
    p.ctl.on_ack(0);
    assert_eq!(regions(&p), [region(1, 2, 3, 4)]);
    p.ctl.on_keyframe_request();
    assert!(!p.refine_ready(), "a keyframe owed");
    p.step(&frame(&[]), 30).unwrap(); // frame 2, a keyframe
    assert!(p.refine_ready());
    assert_eq!(regions(&p), [region(1, 2, 3, 4), full]);
    p.ctl.on_ack(2);
    assert!(p.tiles_ready() && regions(&p).is_empty());
    p.step(&frame(&[R]), 40).unwrap();
    p.check_stall(io::monotonic_us() + send_window::STALL_US);
    assert!(regions(&p).is_empty() && !p.refine_ready(), "written off");
}

#[test]
fn full_window_stops_encoding() {
    let mut p = fake(0);
    let mut n = 0;
    for t in 0..20 {
        n += p.step(&frame(&[R]), t).unwrap().len();
    }
    assert_eq!(n, send_window::WINDOW);
}

#[test]
fn codec_probe_without_and_with_openh264() {
    // No libvpx on Windows yet, so H.264 is all there is.
    let vp9: &[Codec] = if cfg!(windows) { &[] } else { &[Codec::Vp9] };
    let absent = Path::new("/nonexistent/libopenh264.so");
    assert_eq!(probe_codecs(absent), vp9);
    let Some(lib) = std::env::var_os("JDV_OPENH264_LIB") else {
        eprintln!("skipped: JDV_OPENH264_LIB not set");
        return;
    };
    assert_eq!(
        probe_codecs(Path::new(&lib)),
        [vp9, &[Codec::H264]].concat()
    );
}

#[test]
fn only_jdvds_argv_is_accepted() {
    let args = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    let jdvd = args(&["--session", "s1", "--display", ":7"]);
    assert_eq!(parse_args(&jdvd), Ok(":7"));
    let with = |d: &str| args(&["--session", "s1", "--display", d]);
    for good in [":0", ":99", ":12345"] {
        assert_eq!(parse_args(&with(good)), Ok(good));
    }
    for d in [
        ":x", ":", ":1a", ":123456", ":-1", ":+1", ": 1", ":1.0", ":٣",
    ] {
        assert!(parse_args(&with(d)).is_err(), "{d:?}");
    }
    for bad in [
        &["--codec", "vp9"][..],
        &["--session", "s1", "--display", ":7", "--codec", "h264"],
        &["--codec", "vp9", "--session", "s1", "--display", ":7"],
        &["--session", "s1", "--display", "7"],
        &[],
    ] {
        assert!(parse_args(&args(bad)).is_err(), "{bad:?}");
    }
}
