//! X11 screen capture: MIT-SHM image grabs of the root window plus XDamage regions.

use std::error::Error;
use std::os::fd::{AsRawFd, RawFd};
use std::time::{Duration, Instant};

use x11rb::connection::Connection;
use x11rb::protocol::Event;
use x11rb::protocol::damage::{self, ConnectionExt as _};
use x11rb::protocol::shm::{self, ConnectionExt as _};
use x11rb::protocol::xfixes::ConnectionExt as _;
use x11rb::protocol::xproto::{ConnectionExt as _, ImageFormat};
use x11rb::rust_connection::RustConnection;

pub use crate::{CapturedFrame, DamageRect, Frame, Rect};

pub type Result<T> = std::result::Result<T, Box<dyn Error + Send + Sync>>;

/// The slice of the X connection that damage tracking needs; a seam so tests can fake it.
trait DamageConn {
    fn new_id(&self) -> Result<u32>;
    /// Create a damage object on `root` and wait until the server has processed it.
    fn create(&self, id: damage::Damage, root: u32) -> Result<()>;
    fn destroy(&self, id: damage::Damage) -> Result<()>;
    fn subtract(&self, id: damage::Damage) -> Result<()>;
    /// Drain queued events, returning the rectangles reported for damage object `id`.
    fn poll_rects(&self, id: damage::Damage) -> Result<Vec<DamageRect>>;
}

impl DamageConn for RustConnection {
    fn new_id(&self) -> Result<u32> {
        Ok(self.generate_id()?)
    }
    fn create(&self, id: damage::Damage, root: u32) -> Result<()> {
        self.damage_create(id, root, damage::ReportLevel::RAW_RECTANGLES)?;
        // The server reports the whole window as damaged when the object is created. A round trip
        // queues that event now, so the next poll drains it instead of a later capture seeing it.
        self.get_input_focus()?.reply()?;
        Ok(())
    }
    fn destroy(&self, id: damage::Damage) -> Result<()> {
        self.damage_destroy(id)?;
        self.flush()?;
        Ok(())
    }
    fn subtract(&self, id: damage::Damage) -> Result<()> {
        self.damage_subtract(id, x11rb::NONE, x11rb::NONE)?;
        Ok(())
    }
    fn poll_rects(&self, id: damage::Damage) -> Result<Vec<DamageRect>> {
        let mut out = Vec::new();
        while let Some(ev) = self.poll_for_event()? {
            if let Event::DamageNotify(d) = ev
                && d.damage == id
            {
                out.push(DamageRect {
                    x: d.area.x.max(0) as u16,
                    y: d.area.y.max(0) as u16,
                    w: d.area.width,
                    h: d.area.height,
                });
            }
        }
        Ok(out)
    }
}

/// Owns the XDamage object; while paused there is none, so no events queue.
struct DamageTracker {
    id: Option<damage::Damage>,
    root: u32,
    full: DamageRect,
    force_full: bool,
    /// Rectangles read by `wait_damage` and not yet handed out by `take`.
    kept: Vec<DamageRect>,
}

impl DamageTracker {
    fn start(conn: &impl DamageConn, root: u32, full: DamageRect) -> Result<Self> {
        let mut t = Self {
            id: None,
            root,
            full,
            force_full: true,
            kept: Vec::new(),
        };
        t.resume(conn)?;
        Ok(t)
    }

    /// Destroy the damage object. Idempotent.
    fn pause(&mut self, conn: &impl DamageConn) -> Result<()> {
        if let Some(id) = self.id.take() {
            conn.destroy(id)?;
        }
        self.kept.clear();
        Ok(())
    }

    /// Read what is queued; true if a DamageNotify for our object is waiting for the next `take`.
    fn drain(&mut self, conn: &impl DamageConn) -> Result<bool> {
        let Some(id) = self.id else {
            return Ok(false);
        };
        let rects = conn.poll_rects(id)?;
        self.kept.extend(rects);
        Ok(!self.kept.is_empty())
    }

    /// Recreate the damage object (if paused) and mark the whole screen damaged.
    fn resume(&mut self, conn: &impl DamageConn) -> Result<()> {
        if self.id.is_none() {
            let id = conn.new_id()?;
            conn.create(id, self.root)?;
            self.id = Some(id);
        }
        self.force_full = true;
        Ok(())
    }

    /// Damage since the last call: the whole screen once after start or resume, and while
    /// paused, when no events are read.
    fn take(&mut self, conn: &impl DamageConn) -> Result<Vec<DamageRect>> {
        let Some(id) = self.id else {
            return Ok(vec![self.full]);
        };
        let mut rects = std::mem::take(&mut self.kept);
        rects.extend(conn.poll_rects(id)?);
        // Reset the server-side region before grabbing so later changes raise new events.
        conn.subtract(id)?;
        if std::mem::take(&mut self.force_full) {
            return Ok(vec![self.full]);
        }
        Ok(rects)
    }
}

/// Like `x11rb::connect`, but also returns the socket's fd (owned by the connection) for poll(2).
fn connect_with_fd(display: Option<&str>) -> Result<(RustConnection, usize, RawFd)> {
    use x11rb::reexports::x11rb_protocol::parse_display::parse_display;
    use x11rb::reexports::x11rb_protocol::xauth::get_auth;
    use x11rb::rust_connection::DefaultStream;
    let parsed = parse_display(display)?;
    let mut last: Option<Box<dyn Error + Send + Sync>> = None;
    for addr in parsed.connect_instruction() {
        match DefaultStream::connect(&addr) {
            Ok((stream, (family, address))) => {
                let fd = stream.as_raw_fd();
                let screen = usize::from(parsed.screen);
                // The cookie, looked up as `x11rb::connect` does: a session's Xorg runs with `-auth`, and
                // `connect_to_stream` alone sent no authorization (a real Xorg answered "Authorization required").
                let (name, data) = get_auth(family, &address, parsed.display)
                    .unwrap_or(None)
                    .unwrap_or_default();
                let conn =
                    RustConnection::connect_to_stream_with_auth_info(stream, screen, name, data)?;
                return Ok((conn, screen, fd));
            }
            Err(e) => last = Some(e.into()),
        }
    }
    Err(last.unwrap_or_else(|| "no usable display address".into()))
}

pub struct X11Capture {
    conn: RustConnection,
    fd: RawFd,
    root: u32,
    width: u16,
    height: u16,
    damage: DamageTracker,
    seg: shm::Seg,
    ptr: *mut u8,
    len: usize,
}

// SAFETY: `ptr` is a private SysV shm mapping owned exclusively by this struct.
unsafe impl Send for X11Capture {}

impl X11Capture {
    /// Connect to `display` (None = $DISPLAY) and set up SHM and damage tracking on the root window.
    pub fn connect(display: Option<&str>) -> Result<Self> {
        let (conn, screen_num, fd) = connect_with_fd(display)?;
        let screen = &conn.setup().roots[screen_num];
        let (root, width, height, depth) = (
            screen.root,
            screen.width_in_pixels,
            screen.height_in_pixels,
            screen.root_depth,
        );
        let bpp = conn
            .setup()
            .pixmap_formats
            .iter()
            .find(|f| f.depth == depth)
            .map(|f| f.bits_per_pixel);
        if bpp != Some(32)
            || conn.setup().image_byte_order != x11rb::protocol::xproto::ImageOrder::LSB_FIRST
        {
            return Err("unsupported root pixel format (need 32bpp little-endian)".into());
        }
        conn.shm_query_version()?.reply()?;
        conn.xfixes_query_version(5, 0)?.reply()?;
        conn.damage_query_version(1, 1)?.reply()?;

        let len = usize::from(width) * usize::from(height) * 4;
        // SAFETY: plain libc calls; results are checked before use.
        let (shmid, ptr) = unsafe {
            let id = libc::shmget(libc::IPC_PRIVATE, len, libc::IPC_CREAT | 0o600);
            if id < 0 {
                return Err(std::io::Error::last_os_error().into());
            }
            let p = libc::shmat(id, std::ptr::null(), 0);
            if p as isize == -1 {
                let e = std::io::Error::last_os_error();
                libc::shmctl(id, libc::IPC_RMID, std::ptr::null_mut());
                return Err(e.into());
            }
            (id, p.cast::<u8>())
        };
        let seg = conn.generate_id()?;
        let attached: Result<()> = (|| {
            conn.shm_attach(seg, shmid as u32, false)?.check()?;
            Ok(())
        })();
        // SAFETY: marks the segment for removal once all attachments (ours and the server's) go away.
        unsafe { libc::shmctl(shmid, libc::IPC_RMID, std::ptr::null_mut()) };
        if let Err(e) = attached {
            // SAFETY: `ptr` came from a successful shmat above.
            unsafe { libc::shmdt(ptr.cast()) };
            return Err(e);
        }

        let full = DamageRect {
            x: 0,
            y: 0,
            w: width,
            h: height,
        };
        let damage = DamageTracker::start(&conn, root, full)?;
        Ok(Self {
            conn,
            fd,
            root,
            width,
            height,
            damage,
            seg,
            ptr,
            len,
        })
    }

    /// Stop damage tracking (destroy the XDamage object) so no events queue while the agent is
    /// paused. Idempotent.
    pub fn pause(&mut self) -> Result<()> {
        self.damage.pause(&self.conn)
    }

    /// Restart damage tracking; the next capture reports the whole screen as damaged.
    pub fn resume(&mut self) -> Result<()> {
        self.damage.resume(&self.conn)
    }

    /// Block until a DamageNotify for our damage object is queued (true) or `timeout` passes
    /// (false). Returns false at once while paused; a zero timeout never blocks. Events read here
    /// are kept for the next `capture`.
    pub fn wait_damage(&mut self, timeout: Duration) -> Result<bool> {
        // Drain first: a reply wait (e.g. in `capture`) can queue events that poll(2) never reports.
        if self.damage.drain(&self.conn)? {
            return Ok(true);
        }
        if self.damage.id.is_none() || timeout.is_zero() {
            return Ok(false);
        }
        let deadline = Instant::now() + timeout;
        let mut pfd = libc::pollfd {
            fd: self.fd,
            events: libc::POLLIN,
            revents: 0,
        };
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Ok(false);
            }
            // Round up so a sub-millisecond remainder doesn't spin.
            let ms = left.as_micros().div_ceil(1000).min(i32::MAX as u128) as libc::c_int;
            // SAFETY: `pfd` is a valid pollfd and we pass a count of 1.
            let n = unsafe { libc::poll(&mut pfd, 1, ms) };
            if n < 0 {
                let e = std::io::Error::last_os_error();
                if e.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(e.into());
            }
            if n > 0 && self.damage.drain(&self.conn)? {
                return Ok(true);
            }
        }
    }

    /// Grab the screen now. Does not block waiting for changes; `damage` lists what changed since
    /// the previous call (clipped to the screen, possibly overlapping).
    pub fn capture(&mut self) -> Result<CapturedFrame> {
        let damage = self.damage.take(&self.conn)?;
        self.conn
            .shm_get_image(
                self.root,
                0,
                0,
                self.width,
                self.height,
                !0,
                ImageFormat::Z_PIXMAP.into(),
                self.seg,
                0,
            )?
            .reply()?;
        let mut bgra = vec![0u8; self.len];
        // SAFETY: `ptr` maps `len` bytes for the life of `self`; the server finished writing when
        // the reply arrived and `bgra` is a separate allocation of the same length.
        unsafe { std::ptr::copy_nonoverlapping(self.ptr, bgra.as_mut_ptr(), self.len) };
        bgra.as_chunks_mut::<4>()
            .0
            .iter_mut()
            .for_each(|p| p[3] = 255);
        Ok(CapturedFrame {
            width: self.width,
            height: self.height,
            bgra,
            damage,
        })
    }
}

impl Drop for X11Capture {
    fn drop(&mut self) {
        let _ = self.conn.shm_detach(self.seg);
        let _ = self.damage.pause(&self.conn);
        let _ = self.conn.flush();
        // SAFETY: `ptr` came from a successful shmat and is not used after this.
        unsafe { libc::shmdt(self.ptr.cast()) };
    }
}

#[cfg(test)]
mod tests;
