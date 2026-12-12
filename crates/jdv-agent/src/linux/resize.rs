//! RandR resize on the agent's own X connection.
//!
//! A size outside `GetScreenSizeRange` is an error, never a clamp, and leaves the screen as it
//! was. Otherwise: reuse or create a mode of that size, add it to the connected output, disable
//! the CRTC, set the screen size, enable the CRTC in the new mode. That order is the only one valid
//! when one dimension grows and the other shrinks: `SetScreenSize` refuses a size the enabled CRTC
//! doesn't fit in, and `SetCrtcConfig` refuses a mode the screen doesn't fit.

use std::fmt;

#[cfg(unix)]
use x11rb::connection::Connection;
#[cfg(unix)]
use x11rb::protocol::randr::{self, ConnectionExt as _};
#[cfg(unix)]
use x11rb::protocol::xproto::Window;
#[cfg(unix)]
use x11rb::rust_connection::RustConnection;
#[cfg(unix)]
use x11rb::{CURRENT_TIME, NONE};

/// The screen geometry in effect, in pixels.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Geometry {
    pub width: u16,
    pub height: u16,
}

#[derive(Debug)]
pub enum ResizeError {
    /// Outside the server's framebuffer range (min and max as width, height).
    OutOfRange { min: (u16, u16), max: (u16, u16) },
    /// No connected output with a CRTC.
    NoOutput,
    /// A request failed, or `SetCrtcConfig` answered with a status other than success.
    X(String),
}

impl fmt::Display for ResizeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OutOfRange { min, max } => write!(
                f,
                "size outside the screen range {}x{}..{}x{}",
                min.0, min.1, max.0, max.1
            ),
            Self::NoOutput => f.write_str("no connected RandR output"),
            Self::X(e) => write!(f, "RandR: {e}"),
        }
    }
}

impl std::error::Error for ResizeError {}

#[cfg(unix)]
fn x<E: fmt::Display>(e: E) -> ResizeError {
    ResizeError::X(e.to_string())
}

pub trait Resizer {
    /// Make the screen `width`×`height`; returns the geometry now in effect.
    fn resize(&mut self, width: u16, height: u16) -> Result<Geometry, ResizeError>;
}

/// RandR 1.2+ resizer on its own connection (never the capture or input one).
#[cfg(unix)]
pub struct RandrResizer {
    conn: RustConnection,
    root: Window,
}

#[cfg(unix)]
impl RandrResizer {
    /// Connect to `display` (None: `$DISPLAY`).
    pub fn connect(display: Option<&str>) -> Result<Self, ResizeError> {
        let (conn, screen) = x11rb::connect(display).map_err(x)?;
        let root = conn.setup().roots[screen].root;
        let v = conn
            .randr_query_version(1, 2)
            .map_err(x)?
            .reply()
            .map_err(x)?;
        if (v.major_version, v.minor_version) < (1, 2) {
            return Err(ResizeError::X("RandR 1.2 or later is required".into()));
        }
        Ok(Self { conn, root })
    }

    /// The config timestamp `SetCrtcConfig` must quote; `AddOutputMode` and each CRTC change move it.
    fn config_time(&self) -> Result<u32, ResizeError> {
        let res = self.conn.randr_get_screen_resources_current(self.root);
        Ok(res.map_err(x)?.reply().map_err(x)?.config_timestamp)
    }

    fn set_crtc(
        &self,
        crtc: randr::Crtc,
        mode: randr::Mode,
        outputs: &[randr::Output],
    ) -> Result<(), ResizeError> {
        let (c, rot) = (&self.conn, randr::Rotation::ROTATE0);
        let req = c.randr_set_crtc_config(
            crtc,
            CURRENT_TIME,
            self.config_time()?,
            0,
            0,
            mode,
            rot,
            outputs,
        );
        let status = req.map_err(x)?.reply().map_err(x)?.status;
        if status != randr::SetConfig::SUCCESS {
            return Err(ResizeError::X(format!("SetCrtcConfig status {status:?}")));
        }
        Ok(())
    }
}

#[cfg(unix)]
impl Resizer for RandrResizer {
    fn resize(&mut self, width: u16, height: u16) -> Result<Geometry, ResizeError> {
        let (c, root) = (&self.conn, self.root);
        let r = c
            .randr_get_screen_size_range(root)
            .map_err(x)?
            .reply()
            .map_err(x)?;
        if !(r.min_width..=r.max_width).contains(&width)
            || !(r.min_height..=r.max_height).contains(&height)
        {
            return Err(ResizeError::OutOfRange {
                min: (r.min_width, r.min_height),
                max: (r.max_width, r.max_height),
            });
        }

        let res = c
            .randr_get_screen_resources_current(root)
            .map_err(x)?
            .reply()
            .map_err(x)?;
        let mut found = None;
        for &o in &res.outputs {
            let info = c
                .randr_get_output_info(o, res.config_timestamp)
                .map_err(x)?
                .reply()
                .map_err(x)?;
            let crtc = if info.crtc != NONE {
                Some(info.crtc)
            } else {
                info.crtcs.first().copied()
            };
            if let (randr::Connection::CONNECTED, Some(crtc)) = (info.connection, crtc) {
                found = Some((o, crtc, info.modes));
                break;
            }
        }
        let (output, crtc, output_modes) = found.ok_or(ResizeError::NoOutput)?;

        let mode = match res
            .modes
            .iter()
            .find(|m| (m.width, m.height) == (width, height))
        {
            Some(m) => m.id,
            None => {
                let name = format!("{width}x{height}");
                // Nominal 60 Hz timings; a virtual output ignores them.
                let (htotal, vtotal) = (width.saturating_add(160), height.saturating_add(40));
                let info = randr::ModeInfo {
                    width,
                    height,
                    dot_clock: u32::from(htotal) * u32::from(vtotal) * 60,
                    hsync_start: width.saturating_add(48),
                    hsync_end: width.saturating_add(80),
                    htotal,
                    vsync_start: height.saturating_add(3),
                    vsync_end: height.saturating_add(8),
                    vtotal,
                    // x11rb sends this field as given: with 0 the server reads an empty name, and
                    // the second mode so created is refused with BadName.
                    name_len: name.len() as u16,
                    ..Default::default()
                };
                let created = c.randr_create_mode(root, info, name.as_bytes());
                created.map_err(x)?.reply().map_err(x)?.mode
            }
        };
        if !output_modes.contains(&mode) {
            c.randr_add_output_mode(output, mode)
                .map_err(x)?
                .check()
                .map_err(x)?;
        }

        self.set_crtc(crtc, NONE, &[])?;
        let mm = |px: u16| (u32::from(px) * 254 / 960).max(1); // 96 dpi; the server refuses 0 mm
        let size = c.randr_set_screen_size(root, width, height, mm(width), mm(height));
        size.map_err(x)?.check().map_err(x)?;
        self.set_crtc(crtc, mode, &[output])?;

        let info = c
            .randr_get_crtc_info(crtc, self.config_time()?)
            .map_err(x)?
            .reply()
            .map_err(x)?;
        Ok(Geometry {
            width: info.width,
            height: info.height,
        })
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::process::{Child, Command, Stdio};
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::time::{Duration, Instant};
    use x11rb::protocol::xproto::ConnectionExt as _;

    struct Xvfb(Child);
    impl Drop for Xvfb {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    static NEXT: AtomicU32 = AtomicU32::new(0);

    /// A private 1280×1024 Xvfb (its RandR range ends at the size it starts with), or None (test
    /// skipped). Clients reach it over loopback TCP: some sandboxes refuse Unix sockets.
    fn start_xvfb() -> Option<(Xvfb, String)> {
        let base = 2000 + std::process::id() % 300 + NEXT.fetch_add(10, Ordering::Relaxed);
        for n in base..base + 5 {
            let mut cmd = Command::new("Xvfb");
            cmd.args([
                &format!(":{n}"),
                "-noreset",
                "-listen",
                "tcp",
                "-screen",
                "0",
                "1280x1024x24",
            ]);
            let spawned = cmd
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn();
            let mut guard = Xvfb(spawned.ok()?);
            let name = format!("localhost:{n}");
            let deadline = Instant::now() + Duration::from_secs(5);
            while Instant::now() < deadline && guard.0.try_wait().ok()?.is_none() {
                if x11rb::connect(Some(&name)).is_ok() {
                    return Some((guard, name));
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        }
        None
    }

    /// A server, a resizer on it and a second client for read-back; None (skipped) without Xvfb,
    /// RandR or RandR outputs.
    fn setup() -> Option<(Xvfb, RandrResizer, RandrResizer)> {
        let Some((xvfb, d)) = start_xvfb() else {
            eprintln!("skipped: could not start Xvfb");
            return None;
        };
        let (Ok(r), Ok(probe)) = (
            RandrResizer::connect(Some(&d)),
            RandrResizer::connect(Some(&d)),
        ) else {
            eprintln!("skipped: no RandR 1.2");
            return None;
        };
        let res = probe
            .conn
            .randr_get_screen_resources_current(probe.root)
            .unwrap()
            .reply()
            .unwrap();
        if res.outputs.is_empty() {
            eprintln!("skipped: no RandR outputs");
            return None;
        }
        Some((xvfb, r, probe))
    }

    /// (root window size, enabled CRTC's size) as another client sees them.
    fn read_back(p: &RandrResizer) -> (Geometry, Geometry) {
        let g = p.conn.get_geometry(p.root).unwrap().reply().unwrap();
        let res = p
            .conn
            .randr_get_screen_resources_current(p.root)
            .unwrap()
            .reply()
            .unwrap();
        let crtc = res.crtcs.iter().find_map(|&k| {
            let i = p
                .conn
                .randr_get_crtc_info(k, res.config_timestamp)
                .unwrap()
                .reply()
                .unwrap();
            (i.mode != NONE).then_some(Geometry {
                width: i.width,
                height: i.height,
            })
        });
        (
            Geometry {
                width: g.width,
                height: g.height,
            },
            crtc.expect("an enabled CRTC"),
        )
    }

    #[test]
    fn two_successive_sizes_take_effect() {
        let Some((_xvfb, mut r, probe)) = setup() else {
            return;
        };
        // The second grows the height and shrinks the width.
        for (width, height) in [(1200, 700), (900, 1000)] {
            let want = Geometry { width, height };
            assert_eq!(r.resize(width, height).unwrap(), want);
            assert_eq!(read_back(&probe), (want, want));
        }
    }

    #[test]
    fn size_outside_range_is_refused_and_screen_unchanged() {
        let Some((_xvfb, mut r, probe)) = setup() else {
            return;
        };
        r.resize(1000, 800).unwrap();
        let before = read_back(&probe);
        let range = probe
            .conn
            .randr_get_screen_size_range(probe.root)
            .unwrap()
            .reply()
            .unwrap();
        let refused = [
            range.min_width.checked_sub(1).map(|w| (w, 800)),
            range.min_height.checked_sub(1).map(|h| (1000, h)),
            range.max_width.checked_add(1).map(|w| (w, 800)),
            range.max_height.checked_add(1).map(|h| (1000, h)),
        ];
        for (w, h) in refused.into_iter().flatten() {
            let got = r.resize(w, h);
            assert!(
                matches!(got, Err(ResizeError::OutOfRange { .. })),
                "{w}x{h}: {got:?}"
            );
            assert_eq!(read_back(&probe), before);
        }
    }
}
