//! Frames from the duplication.
//!
//! `Raw`, `pack` and `list` make no OS call and are tested on every target. The Win32 part,
//! `win`, releases every COM object, every map and the frame itself on every path, and returns
//! a failing call's `HRESULT` as it is, with the call, for the recovery table (`recovery::on`).

use super::damage::{Info, Move, Win32Rect};
#[cfg(any(windows, test))]
use super::{Failure, recovery::*};

/// `AcquireNextFrame`'s time-out in milliseconds.
pub const TIMEOUT_MS: u32 = 100;

/// One frame of the duplication, copied out before the frame was released.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Raw {
    /// The frame info fields `damage` reads. The capture timestamp is the caller's.
    pub info: Info,
    pub moves: Vec<Move>,
    pub dirty: Vec<Win32Rect>,
    /// The image's size in pixels, as the acquired surface describes itself.
    pub width: u32,
    pub height: u32,
    /// `width` x `height` tightly packed BGRA pixels, copied whether or not the frame updated
    /// the image: one with no update may not hold the picture yet (#1628).
    pub bgra: Vec<u8>,
    /// What the frame says about the pointer, for `shape::update`.
    pub pointer: super::shape::Info,
}

/// `h` rows of `w` BGRA pixels, `pitch` bytes apart in `src`, as tightly packed BGRA with alpha
/// forced to 255, which is how the crate's `CapturedFrame` holds an image. It panics when `src` is
/// shorter than `pitch * (h - 1) + 4 * w` bytes: the last row needs no padding.
pub fn pack(src: &[u8], pitch: usize, w: usize, h: usize) -> Vec<u8> {
    let row = 4 * w;
    let mut out = Vec::with_capacity(row * h);
    for y in 0..h {
        out.extend_from_slice(&src[y * pitch..y * pitch + row]);
    }
    for pixel in out.as_chunks_mut::<4>().0 {
        pixel[3] = 255;
    }
    out
}

/// One list of a held frame's metadata, or its new pointer shape's bytes. `get` is `call`:
/// `GetFrameMoveRects`, `GetFrameDirtyRects` or `GetFramePointerShape`, given a size in bytes, a
/// buffer that holds at least that many, and where to write the size the list needs. The buffer
/// is grown to `total`: the frame's `TotalMetadataBufferSize`, which covers both lists,
/// or its `PointerShapeBufferSize`. `MORE_DATA` gets one retry with the size the call reported
/// back. With `cut` the list ends at the size the call wrote (the two rectangle lists); without
/// it the buffer comes whole, at the size of the last call, for a caller that checks the length
/// itself (the shape: nothing yet says `GetFramePointerShape` writes its size on success).
#[cfg(any(windows, test))]
pub(super) fn list<T: Clone + Default>(
    call: Call,
    total: u32,
    cut: bool,
    mut get: impl FnMut(u32, *mut T, &mut u32) -> Result<(), i32>,
) -> Result<Vec<T>, Failure> {
    let (mut size, mut need, mut buffer) = (total, 0, Vec::new());
    // A frame with no metadata (a pointer-only update) or no new shape gets no call.
    for retry in [true, false].into_iter().filter(|_| total != 0) {
        // Whole `T`s, rounded up: at least `size` bytes.
        buffer.resize((size as usize).div_ceil(size_of::<T>()), T::default());
        match get(size, buffer.as_mut_ptr(), &mut need) {
            Ok(()) => break,
            Err(hr) if retry && on(call, hr) == Action::RetryWithSize => size = need,
            Err(hr) => return Err((call, hr)),
        }
    }
    // Never more than the buffer holds, whatever size the call reported.
    if cut {
        buffer.truncate(need as usize / size_of::<T>());
    }
    Ok(buffer)
}

#[cfg(windows)]
mod win {
    use windows::Win32::Foundation::{E_POINTER, RECT};
    use windows::Win32::Graphics::Direct3D11::*;
    use windows::Win32::Graphics::Dxgi::Common::DXGI_FORMAT_B8G8R8A8_UNORM;
    use windows::Win32::Graphics::Dxgi::*;
    use windows::core::{Error, Interface};

    use super::*;
    use crate::dxgi::device::Duplication;

    /// A success with no image to read: no resource, no staging texture, a surface that is not
    /// BGRA, or a map that cannot hold the image. Undocumented, and reported as "any other code".
    const NO_IMAGE: Failure = (Call::Any, E_POINTER.0);

    impl Duplication {
        /// The next frame: `AcquireNextFrame` with `timeout_ms` ([`TIMEOUT_MS`]), the frame's
        /// rectangles and image copied out, and `ReleaseFrame` before this returns, on every
        /// path. A time-out is `Ok(None)`. Of two failures, the first is returned.
        pub fn next(&mut self, timeout_ms: u32) -> Result<Option<Raw>, Failure> {
            let (mut info, mut frame, dupl) = (Default::default(), None, &self.dupl);
            // SAFETY: `dupl` is live; `info` and `frame` are live values the call writes.
            let acquired = unsafe { dupl.AcquireNextFrame(timeout_ms, &mut info, &mut frame) };
            // A failed acquire holds no frame, so there is none to release.
            if let Err(error) = acquired {
                let failure = hr(Call::AcquireNextFrame)(error);
                let timed_out = on(failure.0, failure.1) == Action::Again;
                return if timed_out { Ok(None) } else { Err(failure) };
            }
            let raw = held(self, &info, frame);
            // SAFETY: `dupl` is live and holds the frame acquired above; `held` has released
            // the frame's image and undone whatever map it made.
            let released = unsafe { dupl.ReleaseFrame() }.map_err(hr(Call::ReleaseFrame));
            raw.and_then(|raw| released.map(|()| Some(raw)))
        }
    }

    /// Everything read from a frame while `dup` holds it; `frame`, its image, is released here.
    fn held(
        dup: &Duplication,
        info: &DXGI_OUTDUPL_FRAME_INFO,
        frame: Option<IDXGIResource>,
    ) -> Result<Raw, Failure> {
        let (total, code) = (info.TotalMetadataBufferSize, |error: Error| error.code().0);
        let moves = list(Call::GetFrameRects, total, true, |size, buffer, need| {
            // SAFETY: `dupl` is live and holds a frame; `list` gives a buffer of at least `size`
            // writable bytes, aligned for the rectangles, and a live `need`.
            unsafe { dup.dupl.GetFrameMoveRects(size, buffer, need) }.map_err(code)
        })?;
        let dirty = list(Call::GetFrameRects, total, true, |size, buffer, need| {
            // SAFETY: as for the move rectangles.
            unsafe { dup.dupl.GetFrameDirtyRects(size, buffer, need) }.map_err(code)
        })?;
        let pointer = dup.pointer(info)?;
        let (width, height, bgra) = image(dup, frame.ok_or(NO_IMAGE)?)?;
        let rect = |r: &RECT| Win32Rect {
            left: r.left,
            top: r.top,
            right: r.right,
            bottom: r.bottom,
        };
        let moved = |m: &DXGI_OUTDUPL_MOVE_RECT| Move {
            source: (m.SourcePoint.x, m.SourcePoint.y),
            destination: rect(&m.DestinationRect),
        };
        Ok(Raw {
            info: Info {
                last_present_time: info.LastPresentTime,
            },
            moves: moves.iter().map(moved).collect(),
            dirty: dirty.iter().map(rect).collect(),
            width,
            height,
            bgra,
            pointer,
        })
    }

    /// The held frame's size and its image, packed: through `MapDesktopSurface` when the
    /// description says the image is in system memory, and through a staging texture otherwise,
    /// or when the table answers the map with `Staging`. Each map is undone before this returns.
    fn image(dup: &Duplication, frame: IDXGIResource) -> Result<(u32, u32, Vec<u8>), Failure> {
        let texture: ID3D11Texture2D = frame.cast().map_err(hr(Call::Any))?;
        let mut desc = D3D11_TEXTURE2D_DESC::default();
        // SAFETY: `texture` is live; `desc` is a live struct the call writes.
        unsafe { texture.GetDesc(&mut desc) };
        // Documented as always this format: 4 bytes a pixel, which the rows read below rely on.
        if desc.Format != DXGI_FORMAT_B8G8R8A8_UNORM {
            return Err(NO_IMAGE);
        }
        let (w, h) = (desc.Width as usize, desc.Height as usize);
        let sized = |bgra: Option<Vec<u8>>| Ok((desc.Width, desc.Height, bgra.ok_or(NO_IMAGE)?));
        if dup.desc.DesktopImageInSystemMemory.as_bool() {
            // SAFETY: `dupl` is live and holds a frame; the map is undone below.
            match unsafe { dup.dupl.MapDesktopSurface() } {
                Ok(map) => {
                    let pitch = usize::try_from(map.Pitch).unwrap_or(0);
                    // SAFETY: the map succeeded, so `pBits`, when not null, is the frame's image,
                    // one block of `h` rows of `w` BGRA pixels `Pitch` apart, until the unmap.
                    let bgra = unsafe { packed(map.pBits, pitch, w, h) };
                    // SAFETY: the surface was mapped above; nothing reads `map` after this.
                    let unmapped = unsafe { dup.dupl.UnMapDesktopSurface() };
                    unmapped.map_err(hr(Call::MapDesktopSurface))?;
                    return sized(bgra);
                }
                Err(e) if on(Call::MapDesktopSurface, e.code().0) == Action::Staging => {}
                Err(error) => return Err(hr(Call::MapDesktopSurface)(error)),
            }
        }
        // The frame's own description, as a staging texture the CPU reads.
        let staging = D3D11_TEXTURE2D_DESC {
            Usage: D3D11_USAGE_STAGING,
            BindFlags: 0,
            CPUAccessFlags: D3D11_CPU_ACCESS_READ.0.cast_unsigned(),
            MiscFlags: 0,
            ..desc
        };
        let (d3d, mut copy) = (&dup.device.d3d, None);
        // SAFETY: `d3d` is live, `staging` a valid description, `copy` a live `Option` it writes.
        unsafe { d3d.CreateTexture2D(&staging, None, Some(&mut copy)) }.map_err(hr(Call::Any))?;
        let copy = copy.ok_or(NO_IMAGE)?;
        // SAFETY: `d3d` is live; the context it gives is released on return.
        let context = unsafe { d3d.GetImmediateContext() }.map_err(hr(Call::Any))?;
        let mut map = D3D11_MAPPED_SUBRESOURCE::default();
        // SAFETY: both textures are live, of one description but for the usage, on `context`'s
        // device; `map` is a live struct `Map` writes.
        unsafe {
            context.CopyResource(&copy, &texture);
            context.Map(&copy, 0, D3D11_MAP_READ, 0, Some(&mut map))
        }
        .map_err(hr(Call::Any))?;
        // SAFETY: the map succeeded, so `pData`, when not null, is the copy's image, one block of
        // `h` rows of `w` BGRA pixels `RowPitch` bytes apart, readable until the unmap below.
        let bgra = unsafe { packed(map.pData.cast(), map.RowPitch as usize, w, h) };
        // SAFETY: `copy` was mapped above; nothing reads `map` after this.
        unsafe { context.Unmap(&copy, 0) };
        sized(bgra)
    }

    /// [`pack`] over a mapped image, or `None` for a map that cannot hold one: a null pointer,
    /// no pixels, or a pitch under one row of BGRA. Safety: a `bits` that is not null points to
    /// one readable block of `h` rows of `w` BGRA pixels, `pitch` bytes apart.
    unsafe fn packed(bits: *const u8, pitch: usize, w: usize, h: usize) -> Option<Vec<u8>> {
        if bits.is_null() || w == 0 || h == 0 || pitch < 4 * w {
            return None;
        }
        // SAFETY: the caller's block; `pitch >= 4 * w`, so its last row ends `4 * w` bytes in.
        let rows = unsafe { std::slice::from_raw_parts(bits, pitch * (h - 1) + 4 * w) };
        Some(pack(rows, pitch, w, h))
    }

    /// `call`'s failure, its `HRESULT` unchanged.
    fn hr(call: Call) -> impl FnOnce(Error) -> Failure {
        move |error| (call, error.code().0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rows_are_packed_without_the_pitch_padding() {
        // Two rows of one pixel, 6 bytes apart: no padding after the last, as a map may end.
        let src = [1, 2, 3, 255, 0xEE, 0xEE, 4, 5, 6, 255];
        assert_eq!(pack(&src, 6, 1, 2), [1, 2, 3, 255, 4, 5, 6, 255]);
        assert!(pack(&[], 0, 0, 0).is_empty());
    }

    #[test]
    fn alpha_is_forced_to_255() {
        let src = [1, 2, 3, 0, 4, 5, 6, 0x7F, 0xEE, 7, 8, 9, 254];
        assert_eq!(pack(&src, 9, 1, 2), [1, 2, 3, 255, 7, 8, 9, 255]);
        assert_eq!(pack(&src, 8, 2, 1), [1, 2, 3, 255, 4, 5, 6, 255]);
    }

    /// `list` over a fake that reports `need` bytes and fails with `hr` while its buffer is under
    /// `enough` (a `u64` stands for a rectangle of 8 bytes), and the sizes it was called with.
    fn read(total: u32, need: u32, enough: u32, hr: i32) -> (Result<Vec<u64>, Failure>, Vec<u32>) {
        let mut sizes = Vec::new();
        let got = list(Call::GetFrameRects, total, true, |size, _, needed| {
            sizes.push(size);
            *needed = need;
            if size < enough { Err(hr) } else { Ok(()) }
        });
        (got, sizes)
    }

    #[test]
    fn more_data_is_retried_once_with_the_reported_size() {
        let (more, lost) = (MORE_DATA, ACCESS_LOST);
        let failed = |hr| Err((Call::GetFrameRects, hr));
        assert_eq!(read(16, 24, 24, more), (Ok(vec![0; 3]), vec![16, 24]));
        // A second `MORE_DATA` is the failure, and no other code is tried again.
        assert_eq!(read(16, 24, 99, more), (failed(more), vec![16, 24]));
        assert_eq!(read(16, 24, 99, lost), (failed(lost), vec![16]));
        // A list ends at its reported size, and never past the buffer: 20 bytes make three.
        assert_eq!(read(20, 16, 0, 0), (Ok(vec![0; 2]), vec![20]));
        assert_eq!(read(20, 800, 0, 0), (Ok(vec![0; 3]), vec![20]));
        assert_eq!(read(0, 0, 99, more), (Ok(Vec::new()), Vec::new()));
        // A pointer shape's bytes are read the same way, by its own call's row and name.
        let mut sizes = Vec::new();
        let mut shape = |enough, cut| {
            list::<u8>(Call::GetFramePointerShape, 4, cut, |size, _, need| {
                sizes.push(size);
                *need = 6;
                if size < enough { Err(more) } else { Ok(()) }
            })
        };
        for cut in [true, false] {
            assert_eq!(shape(6, cut), Ok(vec![0; 6]));
            assert_eq!(shape(99, cut), Err((Call::GetFramePointerShape, more)));
        }
        assert_eq!(sizes, [4, 6, 4, 6, 4, 6, 4, 6]);
    }

    #[test]
    fn an_uncut_list_is_the_whole_buffer() {
        let whole = |cut, need| {
            list::<u8>(Call::GetFramePointerShape, 20, cut, |_, _, n| {
                *n = need;
                Ok(())
            })
        };
        // A success that leaves `need` 0, or reports less than the buffer: whole when not cut.
        assert_eq!(whole(false, 0), Ok(vec![0; 20]));
        assert_eq!(whole(false, 7), Ok(vec![0; 20]));
        // Cut, a `need` of 0 is an empty list, as before.
        assert_eq!(whole(true, 0), Ok(Vec::new()));
        assert_eq!(whole(true, 7), Ok(vec![0; 7]));
    }

    #[cfg(windows)]
    #[test]
    fn a_frame_is_released_before_the_next_acquire() {
        use crate::dxgi::device::{DUPLICATING, Device};
        let _turn = DUPLICATING.lock().unwrap_or_else(|e| e.into_inner());
        let Ok(Ok(mut held)) = Device::for_primary().map(Device::duplicate) else {
            return eprintln!("skipped: the runner has no output to duplicate");
        };
        // A frame still held makes the next acquire `INVALID_CALL`, which the table reads as
        // fatal: each of two calls in a row gives a frame, a time-out or a re-creation.
        for _ in 0..2 {
            match held.next(TIMEOUT_MS) {
                Ok(None) => eprintln!("no frame within {TIMEOUT_MS} ms"),
                Ok(Some(raw)) => {
                    assert_eq!(raw.bgra.len(), 4 * raw.width as usize * raw.height as usize);
                    assert!(raw.bgra.as_chunks::<4>().0.iter().all(|p| p[3] == 255));
                }
                Err((call, hr)) => assert!(!matches!(on(call, hr), Action::Fatal(_)), "{hr:#010x}"),
            }
        }
    }
}
