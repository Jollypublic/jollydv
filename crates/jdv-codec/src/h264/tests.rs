use super::*;
use proptest::prelude::Strategy;
use std::path::PathBuf;

fn lib() -> Option<PathBuf> {
    let p = PathBuf::from(std::env::var_os("JDV_OPENH264_LIB")?);
    p.exists().then_some(p)
}

/// Does the Annex-B stream contain an IDR slice (NAL type 5)?
fn has_idr(b: &[u8]) -> bool {
    b.windows(4).enumerate().any(|(i, w)| {
        w[..3] == [0, 0, 1] && w[3] & 0x1f == 5
            || (i + 4 < b.len() && w == [0, 0, 0, 1] && b[i + 4] & 0x1f == 5)
    })
}

fn frame(w: usize, h: usize, shade: u8) -> Vec<u8> {
    (0..w * h)
        .flat_map(|_| [shade, shade / 2, 255 - shade, 255])
        .collect()
}

/// The old conversion, kept as the reference (Y, U, V concatenated).
fn old_from_bgra(bgra: &[u8], w: usize, h: usize) -> Vec<u8> {
    let mut y = vec![0u8; w * h];
    let mut u = vec![0u8; (w / 2) * (h / 2)];
    let mut v = vec![0u8; (w / 2) * (h / 2)];
    let px = |x: usize, yy: usize| {
        let i = (yy * w + x) * 4;
        (bgra[i + 2] as i32, bgra[i + 1] as i32, bgra[i] as i32)
    };
    for yy in 0..h {
        for x in 0..w {
            let (r, g, b) = px(x, yy);
            y[yy * w + x] = (((66 * r + 129 * g + 25 * b + 128) >> 8) + 16) as u8;
        }
    }
    for cy in 0..h / 2 {
        for cx in 0..w / 2 {
            let (mut r, mut g, mut b) = (0, 0, 0);
            for (dx, dy) in [(0, 0), (1, 0), (0, 1), (1, 1)] {
                let (pr, pg, pb) = px(cx * 2 + dx, cy * 2 + dy);
                r += pr;
                g += pg;
                b += pb;
            }
            let (r, g, b) = (r / 4, g / 4, b / 4);
            let i = cy * (w / 2) + cx;
            u[i] = (((-38 * r - 74 * g + 112 * b + 128) >> 8) + 128) as u8;
            v[i] = (((112 * r - 94 * g - 18 * b + 128) >> 8) + 128) as u8;
        }
    }
    [y, u, v].concat()
}

fn new_planar(bgra: &[u8], w: usize, h: usize) -> Vec<u8> {
    let mut f = I420::new(w, h);
    f.convert(bgra);
    f.planar().to_vec()
}

#[test]
fn i420_known_values() {
    let w = new_planar(&[0, 0, 0, 255].repeat(4), 2, 2);
    assert_eq!(w, [16, 16, 16, 16, 128, 128]);
    let w = new_planar(&[255, 255, 255, 255].repeat(4), 2, 2);
    assert_eq!(w, [235, 235, 235, 235, 128, 128]);
}

#[test]
fn matches_old_on_edge_sizes() {
    for (w, h) in [
        (2, 2),
        (3, 2),
        (2, 3),
        (3, 3),
        (1, 1),
        (1, 4),
        (5, 7),
        (16, 2),
    ] {
        let bgra: Vec<u8> = (0..w * h * 4).map(|i| (i * 37 + 11) as u8).collect();
        assert_eq!(
            new_planar(&bgra, w, h),
            old_from_bgra(&bgra, w, h),
            "{w}x{h}"
        );
    }
}

proptest::proptest! {
    #[test]
    fn matches_old_on_random_frames(
        (w, h, bgra) in (1usize..20, 1usize..20).prop_flat_map(|(w, h)| {
            proptest::collection::vec(proptest::num::u8::ANY, w * h * 4)
                .prop_map(move |d| (w, h, d))
        })
    ) {
        proptest::prop_assert_eq!(new_planar(&bgra, w, h), old_from_bgra(&bgra, w, h));
    }
}

/// 1080p: the new p50 must not be slower than the old p50 in the same run.
#[test]
#[cfg_attr(debug_assertions, ignore = "timing needs an optimised build")]
fn bench_1080p_not_slower_than_old() {
    use std::hint::black_box;
    let (w, h) = (1920, 1080);
    let bgra: Vec<u8> = (0..w * h * 4).map(|i| ((i * 31) >> 3) as u8).collect();
    let mut f = I420::new(w, h);
    let p50 = |run: &mut dyn FnMut()| {
        let mut t: Vec<f64> = (0..21)
            .map(|_| {
                let s = std::time::Instant::now();
                run();
                s.elapsed().as_secs_f64() * 1e3
            })
            .collect();
        t.sort_by(f64::total_cmp);
        t[t.len() / 2]
    };
    let old = p50(&mut || {
        black_box(old_from_bgra(black_box(&bgra), w, h));
    });
    let new = p50(&mut || {
        f.convert(black_box(&bgra));
        black_box(f.planar());
    });
    println!(
        "i420 1080p p50 old {old:.2} ms new {new:.2} ms ratio {:.2}",
        new / old
    );
    assert!(new <= old, "new {new:.2} ms slower than old {old:.2} ms");
}

#[test]
fn a_3840_by_2160_picture_passes() {
    assert!(check_picture(3840, 2160).is_ok());
}

#[test]
fn a_picture_of_9437185_pixels_is_refused_by_name() {
    // 9,437,185 = 5 * 1,887,437
    match check_picture(5, 1_887_437) {
        Err(H264Error::PictureTooLarge { width, height }) => {
            assert_eq!((width, height), (5, 1_887_437));
        }
        other => panic!("{other:?}"),
    }
    let msg = check_picture(5, 1_887_437).unwrap_err().to_string();
    assert!(msg.contains('5') && msg.contains("1887437"), "{msg}");
}

#[test]
fn the_limit_itself_passes() {
    assert!(check_picture(4096, 2304).is_ok()); // 9,437,184
}

#[test]
fn a_relative_path_is_not_present() {
    for p in [
        "",
        "openh264.dll",
        r"lib\openh264.dll",
        r"C:openh264.dll",
        r"\x.dll",
    ] {
        assert_eq!(library_path(p), None, "{p}");
    }
}

#[test]
fn a_unc_path_is_not_present() {
    for p in [
        r"\\server\share\openh264.dll",
        r"\\?\UNC\server\share\x.dll",
    ] {
        assert_eq!(library_path(p), None, "{p}");
    }
}

#[test]
fn a_device_path_is_not_present() {
    for p in [r"\\.\pipe\x", r"\\.\C:\x.dll", r"\\?\C:\x.dll"] {
        assert_eq!(library_path(p), None, "{p}");
    }
}

#[test]
fn a_drive_path_is_kept_unchanged() {
    let p = r"C:\Program Files\jdv\openh264.dll";
    assert_eq!(library_path(p), Some(p));
}

#[test]
fn rejects_bad_dimensions() {
    let r = H264Encoder::new(Path::new("/nonexistent"), 15, 16, 30.0, 1_000_000);
    assert!(matches!(r, Err(H264Error::BadDimensions(15, 16))));
}

#[test]
fn missing_library_is_an_error() {
    let r = H264Encoder::new(
        Path::new("/nonexistent/libopenh264.so"),
        16,
        16,
        30.0,
        1_000_000,
    );
    assert!(matches!(r, Err(H264Error::Codec(_))));
}

#[test]
fn encodes_keyframe_on_request_and_changes_bitrate() {
    let Some(lib) = lib() else {
        eprintln!("skipped: JDV_OPENH264_LIB not set");
        return;
    };
    let (w, h) = (64, 64);
    let mut e = H264Encoder::new(&lib, w, h, 30.0, 500_000).unwrap();
    let first = e.encode(&frame(w, h, 10)).unwrap();
    assert!(has_idr(&first), "first frame should be IDR");
    let _ = e.encode(&frame(w, h, 20)).unwrap();
    e.request_keyframe();
    let k = e.encode(&frame(w, h, 30)).unwrap();
    assert!(has_idr(&k), "requested keyframe should be IDR");
    e.set_bitrate(200_000).unwrap();
    assert!(!e.encode(&frame(w, h, 40)).unwrap().is_empty());
    assert!(matches!(
        e.encode(&[0u8; 4]),
        Err(H264Error::BadFrameSize { .. })
    ));
}

/// A slowly changing sequence of `frames` BGRA frames: one seeded noise image,
/// `w + frames` wide, seen through a `w`-wide window that moves one pixel a frame.
fn shifted_noise(w: usize, h: usize, frames: usize) -> Vec<Vec<u8>> {
    let wide = w + frames;
    let mut s: u64 = 0x9e37_79b9_7f4a_7c15;
    let noise: Vec<u8> = (0..wide * h * 4)
        .map(|_| {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            (s >> 56) as u8
        })
        .collect();
    (0..frames)
        .map(|x0| {
            noise
                .chunks_exact(wide * 4)
                .flat_map(|row| &row[x0 * 4..(x0 + w) * 4])
                .copied()
                .collect()
        })
        .collect()
}

/// The in-place bitrate change (#879) on the real library: with scene-change detection off, only a bitrate
/// step could cause an IDR. A cut from 4 Mbit/s to 250 kbit/s and a rise back give none,
/// and the 30 frames after the cut total under half the bytes of the 30 before it.
#[test]
fn bitrate_step_in_place_gives_no_idr_and_fewer_bytes() {
    let Some(lib) = lib() else {
        eprintln!("skipped: JDV_OPENH264_LIB not set");
        return;
    };
    let (w, h) = (320, 240);
    let cfg = config(30.0, 4_000_000, USAGE).scene_change_detect(false);
    let mut e = H264Encoder {
        width: w,
        height: h,
        encoder: build_with(&lib, cfg).unwrap(),
        yuv: I420::new(w, h),
    };
    let seq = shifted_noise(w, h, 121);
    let mut frames = seq.iter().enumerate();
    let mut run = |e: &mut H264Encoder, count: usize, what: &str| {
        let mut bytes = 0;
        for (n, f) in frames.by_ref().take(count) {
            let out = e.encode(f).unwrap();
            assert!(n == 0 || !has_idr(&out), "frame {n} ({what}) is an IDR");
            bytes += out.len();
        }
        bytes
    };
    // The first frame (the IDR) and a warm-up, so the IDR's skipped frames stay out of
    // the window before the cut.
    run(&mut e, 31, "warm-up");
    let before = run(&mut e, 30, "before the cut");
    e.set_bitrate(250_000).unwrap();
    let after = run(&mut e, 30, "after the cut");
    e.set_bitrate(4_000_000).unwrap();
    let risen = run(&mut e, 30, "after the rise");
    eprintln!("bytes: before {before}, after the cut {after}, after the rise {risen}");
    assert!(
        after * 2 < before,
        "after the cut {after} B, before {before} B"
    );
}

/// A rise above the bitrate the encoder was built with must succeed in
/// place. OpenH264 keeps layer 0's maximum at the build bitrate, so an earlier version's first rise past
/// it failed `SetOption`, and the agent exited.
#[test]
fn bitrate_rise_above_the_build_bitrate_succeeds_with_no_idr() {
    let Some(lib) = lib() else {
        eprintln!("skipped: JDV_OPENH264_LIB not set");
        return;
    };
    let (w, h) = (320, 240);
    let cfg = config(30.0, 4_000_000, USAGE).scene_change_detect(false);
    let mut e = H264Encoder {
        width: w,
        height: h,
        encoder: build_with(&lib, cfg).unwrap(),
        yuv: I420::new(w, h),
    };
    let seq = shifted_noise(w, h, 80);
    let mut frames = seq.iter().enumerate();
    let mut run = |e: &mut H264Encoder, count: usize, what: &str| {
        for (n, f) in frames.by_ref().take(count) {
            let out = e.encode(f).unwrap();
            assert!(n == 0 || !has_idr(&out), "frame {n} ({what}) is an IDR");
        }
    };
    run(&mut e, 10, "warm-up");
    for (bps, what) in [
        (5_105_000, "a rise past the build"),
        (20_000_000, "a large rise"),
        (250_000, "a cut"),
        (6_000_000, "a rise after a cut"),
        // OpenH264 holds the target as a float: above 2^24 an odd one comes back one higher than its equal
        // maximum, SetOption fails and the agent exits (the sixth +5% rise from 4 Mbit/s)
        (13_545_407, "the fifth rise"),
        (17_287_751, "the sixth rise, odd and above 2^24"),
        (13_545_407, "a cut from there"),
    ] {
        e.set_bitrate(bps)
            .unwrap_or_else(|err| panic!("set_bitrate({bps}) ({what}): {err:?}"));
        run(&mut e, 15, what);
    }
}

#[test]
fn threads_are_one_per_core_up_to_four() {
    let t = threads();
    assert!((1..=4).contains(&t), "{t}");
}

#[test]
fn the_settings_name_the_thread_count_and_the_slice_mode() {
    let line = format!("{} threads requested, single-slice mode", threads());
    assert_eq!(settings(), line);
}

/// A desktop-like 1080p frame: a flat desktop, a panel with text-like stripes, and a 16x24
/// cursor at `(cx, cy)`.
fn desktop(w: usize, h: usize, cx: usize, cy: usize) -> Vec<u8> {
    let mut f = vec![0u8; w * h * 4];
    for y in 0..h {
        for x in 0..w {
            let i = (y * w + x) * 4;
            let px = if x < 16 + cx.min(w - 16)
                && x >= cx.min(w - 16)
                && y >= cy.min(h - 24)
                && y < 24 + cy.min(h - 24)
            {
                [255, 255, 255]
            } else if (200..900).contains(&x) && (150..700).contains(&y) {
                if y % 18 < 10 && (x * 7 + y) % 11 < 6 {
                    [30, 30, 30]
                } else {
                    [245, 245, 245]
                }
            } else if y > h - 40 {
                [60, 50, 40]
            } else {
                [120, 80, 40]
            };
            f[i..i + 4].copy_from_slice(&[px[0], px[1], px[2], 255]);
        }
    }
    f
}

#[test]
fn one_frame_in_gives_one_bitstream_out() {
    let Some(lib) = lib() else {
        eprintln!("skipped: JDV_OPENH264_LIB not set");
        return;
    };
    let (w, h) = (320, 192);
    let mut e = H264Encoder::new(&lib, w, h, 60.0, 2_000_000).unwrap();
    for n in 0..10 {
        let out = e.encode(&desktop(w, h, 10 + n * 7, 20 + n * 3)).unwrap();
        assert!(!out.is_empty(), "frame {n} gave no bitstream");
        if n == 0 {
            assert!(has_idr(&out), "first frame should be IDR");
        }
    }
}

/// 1080p desktop-like sequence (moving cursor over a static desktop): p50 encode time per usage,
/// reported; the chosen `USAGE` must be at most 10 ms.
#[test]
#[cfg_attr(debug_assertions, ignore = "timing needs an optimised build")]
fn bench_1080p_usage() {
    let Some(lib) = lib() else {
        eprintln!("skipped: JDV_OPENH264_LIB not set");
        return;
    };
    let (w, h) = (1920, 1080);
    let frames: Vec<I420> = (0..60)
        .map(|n| {
            let mut f = I420::new(w, h);
            f.convert(&desktop(w, h, 400 + n * 9, 300 + n * 5));
            f
        })
        .collect();
    // (p50 ms, mean bytes) over the sequence after the first keyframe.
    let run = |usage: UsageType| {
        let mut e = build_with(&lib, config(60.0, 8_000_000, usage)).unwrap();
        let _ = e.encode(&frames[0]).unwrap();
        let mut bytes = 0;
        let mut t: Vec<f64> = frames[1..]
            .iter()
            .map(|f| {
                let s = std::time::Instant::now();
                let out = std::hint::black_box(e.encode(f).unwrap().to_vec());
                let ms = s.elapsed().as_secs_f64() * 1e3;
                bytes += out.len();
                ms
            })
            .collect();
        t.sort_by(f64::total_cmp);
        (t[t.len() / 2], bytes / (frames.len() - 1))
    };
    let (camera, camera_b) = run(UsageType::CameraVideoRealTime);
    let (screen, screen_b) = run(UsageType::ScreenContentRealTime);
    let (chosen, _) = run(USAGE);
    println!(
        "openh264 1080p desktop-like p50: camera {camera:.2} ms {camera_b} B/frame, screen \
         {screen:.2} ms {screen_b} B/frame, chosen {USAGE:?} {chosen:.2} ms, threads {}",
        threads()
    );
    assert!(chosen <= 10.0, "chosen usage p50 {chosen:.2} ms > 10 ms");
}
