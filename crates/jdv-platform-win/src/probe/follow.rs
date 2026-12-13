//! The probe's thread-rule check (PA-12):
//! `SetThreadDesktop` to the input desktop from a thread that holds a D3D11 device, and from one that owns a window.
//!
//! Each case runs on a thread made for it, so nothing the probe's own thread did bears on the result, and what the
//! thread holds is made before the attach and released after it.

use std::thread;

use windows::Win32::Graphics::Direct3D::D3D_DRIVER_TYPE_UNKNOWN;

use super::damage::Window;
use super::dxgi::{create, find};
use super::{Code, Failure, Followed, Holder};
use crate::desktop::{self, Desktop};

/// Runs [`on_thread`] on a new thread and waits for it.
pub(super) fn follow(holder: Holder) -> Result<Followed, Failure> {
    // A thread that panicked has no result; no call failed, so no code.
    let lost = Failure {
        call: "thread::join",
        code: Code::Unsupported,
    };
    let thread = thread::spawn(move || on_thread(holder));
    thread.join().unwrap_or(Err(lost))
}

/// The calling thread's desktop, what it holds, the attach to the input desktop (`desktop::Win32Desktop::attach`, as
/// the probe's), and its desktop again. The device or the window is released only after that second read.
fn on_thread(holder: Holder) -> Result<Followed, Failure> {
    let desk = desktop::Win32Desktop;
    let name = || {
        let name = desk.thread_name();
        name.map_err(|e| Failure::from_io("GetThreadDesktop", &e))
    };
    let from = name();
    let held = match holder {
        Holder::Device { adapter, output } => {
            let (adapter, _) = find(adapter, output)?;
            let (device, _) = create(Some(&adapter), D3D_DRIVER_TYPE_UNKNOWN)?;
            (Some(device), None)
        }
        Holder::Window => (None, Some(Window::new(40, 40)?)),
    };
    let to = desk.attach();
    let to = to.map_err(|e| Failure::from_io("OpenInputDesktop", &e));
    let now = name();
    drop(held);
    Ok(Followed { from, to, now })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// On Windows only: a thread that owns a window is refused, or is on the input desktop already; either way its
    /// desktop reads the same after the call.
    #[test]
    fn a_thread_that_owns_a_window_stays_on_its_desktop() {
        match follow(Holder::Window) {
            Ok(seen) => assert_eq!(seen.now, seen.from, "{seen:?}"),
            Err(failure) => assert_eq!(failure.call, "CreateWindowExW"),
        }
    }
}
