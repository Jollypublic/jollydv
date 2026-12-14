//! `--switch`'s Win32 half (PA-06): the first attached output
//! duplicated on the thread's desktop until a desktop switch takes the duplication away (`DXGI_ERROR_ACCESS_LOST`),
//! then [`recover`]'s attempts, each on the input desktop of its moment. Every COM object is made and released within
//! the step that needs it, so none outlives the call, and none is held when an attempt attaches.

use std::time::{Duration, Instant};

use windows::Win32::Graphics::Dxgi::*;
use windows::Win32::System::Shutdown::LockWorkStation;

use super::dxgi::{self, TIMEOUT_MS, hr};
use super::{Attempt, Code, Failure, Frame, Image, Recovered, Switch, Switched, TRIES, recover};
use crate::desktop::{self, Desktop, Rights};
use crate::launch::code_of;

/// Duplicates the first attached output for up to `frames` acquires of 100 ms, calls `ready` at the first acquired
/// frame (and `LockWorkStation` after it under `lock`), and after the first `ACCESS_LOST` recovers ([`recover`]).
pub(super) fn switch(
    kind: Switch,
    frames: u32,
    ready: &mut dyn FnMut((usize, usize)),
) -> Result<Switched, Failure> {
    let output = first_attached()?;
    let (frame, readied, lost) = watch(kind, output, frames, ready)?;
    // No switch, no attempt, which the copy's failure says.
    let unsupported = Err(Failure {
        call: "recover",
        code: Code::Unsupported,
    });
    #[rustfmt::skip]
    let none = Recovered { desktop: None, recovered: Duration::ZERO, attempts: 0, copied: unsupported };
    let r = lost.map_or(none, |lost| {
        recover(
            &mut || attempt(output),
            &mut || lost.elapsed(),
            &mut std::thread::sleep,
        )
    });
    Ok(Switched {
        output,
        ready: frame,
        lost: lost.map(|at| at.duration_since(readied)),
        desktop: r.desktop,
        recovered: r.recovered,
        attempts: r.attempts,
        copied: r.copied,
    })
}

/// The first output attached to the desktop, as (adapter, output) in the adapter list's order.
fn first_attached() -> Result<(usize, usize), Failure> {
    let all = dxgi::adapters()?;
    let attached = |(a, adapter): (usize, &super::Adapter)| {
        let outputs = adapter.outputs.as_ref().ok()?;
        outputs.iter().position(|o| o.attached).map(|o| (a, o))
    };
    all.iter().enumerate().find_map(attached).ok_or(Failure {
        call: "EnumOutputs",
        code: Code::Hresult(DXGI_ERROR_NOT_FOUND.0),
    })
}

/// Acquires up to `frames` frames until the first `ACCESS_LOST`: the ready frame and when it came, and when that
/// `ACCESS_LOST` came, `None` for none. With no frame acquired, the timeout's failure; any failure other than a
/// timeout ends the call, and so does an `ACCESS_LOST` before the ready frame, which no switch of this call caused.
fn watch(
    kind: Switch,
    (a, o): (usize, usize),
    frames: u32,
    ready: &mut dyn FnMut((usize, usize)),
) -> Result<(Frame, Instant, Option<Instant>), Failure> {
    // Every object below is released on return, before any recovery attempt.
    let (adapter, output) = dxgi::find(a, o)?;
    let (device, _context) = dxgi::device(&adapter)?;
    // SAFETY: `output` and `device` are live.
    let dupl = unsafe { output.DuplicateOutput(&device) }.map_err(hr("DuplicateOutput"))?;
    let mut shown = None;
    for _ in 0..frames {
        let (mut info, mut resource) = (DXGI_OUTDUPL_FRAME_INFO::default(), None);
        // SAFETY: `dupl` is live; `info` and `resource` are live values the call writes.
        let acquired = unsafe { dupl.AcquireNextFrame(TIMEOUT_MS, &mut info, &mut resource) };
        let (call, error) = match acquired {
            Ok(()) => {
                drop(resource);
                // SAFETY: `dupl` is live and holds the frame acquired above, whose resource is released already.
                match unsafe { dupl.ReleaseFrame() } {
                    Ok(()) if shown.is_some() => continue,
                    Ok(()) => {
                        let (accumulated, present) = (info.AccumulatedFrames, info.LastPresentTime);
                        shown = Some((
                            Frame {
                                accumulated,
                                present,
                            },
                            Instant::now(),
                        ));
                        ready((a, o));
                        if kind == Switch::Lock {
                            // SAFETY: the call takes no argument; it locks from this thread, as PA-37's check does.
                            unsafe { LockWorkStation() }.map_err(|e| Failure {
                                call: "LockWorkStation",
                                code: code_of(&e),
                            })?;
                        }
                        continue;
                    }
                    Err(error) => ("ReleaseFrame", error),
                }
            }
            Err(error) => ("AcquireNextFrame", error),
        };
        let code = error.code();
        match shown {
            Some((frame, at)) if code == DXGI_ERROR_ACCESS_LOST => {
                return Ok((frame, at, Some(Instant::now())));
            }
            _ if code == DXGI_ERROR_WAIT_TIMEOUT => {}
            _ => return Err(hr(call)(error)),
        }
    }
    shown
        .map(|(frame, at)| (frame, at, None))
        .ok_or_else(timeout)
}

/// One recovery attempt: reads the input desktop's name, attaches this thread to it with every right, and copies the
/// first frame with an update ([`first_copy`]). A failure ends the attempt with the failed call.
fn attempt((a, o): (usize, usize)) -> Attempt {
    let seam = |e: std::io::Error| Failure::from_io("OpenInputDesktop", &e);
    let name = match desktop::Win32Desktop.input_name() {
        Ok(name) => name,
        Err(e) => return (None, Err(seam(e))),
    };
    match desktop::Win32Desktop.attach_with(Rights::ALL) {
        Ok(now) => (Some(now), first_copy(a, o)),
        Err(e) => (Some(name), Err(seam(e))),
    }
}

/// A new device and duplication of the output, and at most [`TRIES`] acquires of 100 ms, stopping at the first frame
/// with an update, which is copied. With no copy, the timeout's failure, also when frames came but none
/// had an update; every object is released on return.
fn first_copy(a: usize, o: usize) -> Result<Image, Failure> {
    let (adapter, output) = dxgi::find(a, o)?;
    let (device, context) = dxgi::device(&adapter)?;
    // SAFETY: `output` and `device` are live.
    let dupl = unsafe { output.DuplicateOutput(&device) }.map_err(hr("DuplicateOutput"))?;
    for _ in 0..TRIES {
        let (mut info, mut resource) = (DXGI_OUTDUPL_FRAME_INFO::default(), None);
        // SAFETY: `dupl` is live; `info` and `resource` are live values the call writes.
        match unsafe { dupl.AcquireNextFrame(TIMEOUT_MS, &mut info, &mut resource) } {
            Ok(()) => {
                let frame = Frame {
                    accumulated: info.AccumulatedFrames,
                    present: info.LastPresentTime,
                };
                let copied = resource
                    .filter(|_| frame.updates_image())
                    .map(|frame| dxgi::copy(&device, &context, &frame));
                // SAFETY: `dupl` is live and holds the frame acquired above, whose resource is released already.
                let released = unsafe { dupl.ReleaseFrame() }.map_err(hr("ReleaseFrame"));
                if let Some(copied) = copied {
                    return copied;
                }
                released?;
            }
            Err(error) if error.code() == DXGI_ERROR_WAIT_TIMEOUT => {}
            Err(error) => return Err(hr("AcquireNextFrame")(error)),
        }
    }
    Err(timeout())
}

/// `AcquireNextFrame`'s timeout as a failure.
fn timeout() -> Failure {
    Failure {
        call: "AcquireNextFrame",
        code: Code::Hresult(DXGI_ERROR_WAIT_TIMEOUT.0),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// On Windows only, locking nothing and sending no SAS: one acquire sees no switch, so no attempt is made; or the
    /// failure names its call. The ready callback runs at most once, with the output the switch names.
    #[test]
    fn a_cad_switch_with_no_sas_is_no_switch_or_names_the_call() {
        let mut readied = Vec::new();
        let switched = switch(Switch::Cad, 1, &mut |output| readied.push(output));
        match switched {
            Ok(s) => assert_eq!((s.lost, s.attempts, readied), (None, 0, vec![s.output])),
            Err(failure) => assert!(!failure.call.is_empty() && readied.len() <= 1, "{failure}"),
        }
    }
}
