use super::*;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
use x11rb::protocol::xproto::{CreateGCAux, Rectangle};

use std::cell::{Cell, RefCell};

/// Fake connection: tracks live damage objects and counts the damage events read.
#[derive(Default)]
struct Fake {
    next: Cell<u32>,
    live: RefCell<Vec<u32>>,
    queued: RefCell<Vec<DamageRect>>,
    read: Cell<usize>,
}
impl DamageConn for Fake {
    fn new_id(&self) -> Result<u32> {
        self.next.set(self.next.get() + 1);
        Ok(self.next.get())
    }
    fn create(&self, id: u32, _root: u32) -> Result<()> {
        self.live.borrow_mut().push(id);
        Ok(())
    }
    fn destroy(&self, id: u32) -> Result<()> {
        self.live.borrow_mut().retain(|i| *i != id);
        Ok(())
    }
    fn subtract(&self, _id: u32) -> Result<()> {
        Ok(())
    }
    fn poll_rects(&self, _id: u32) -> Result<Vec<DamageRect>> {
        let out = std::mem::take(&mut *self.queued.borrow_mut());
        self.read.set(self.read.get() + out.len());
        Ok(out)
    }
}

const FULL: DamageRect = DamageRect {
    x: 0,
    y: 0,
    w: 320,
    h: 200,
};
const SMALL: DamageRect = DamageRect {
    x: 1,
    y: 2,
    w: 3,
    h: 4,
};

#[test]
fn pause_then_resume_yields_one_full_region() {
    let c = Fake::default();
    let mut t = DamageTracker::start(&c, 1, FULL).unwrap();
    assert_eq!(t.take(&c).unwrap(), vec![FULL]);
    c.queued.borrow_mut().push(SMALL);
    assert_eq!(t.take(&c).unwrap(), vec![SMALL]);
    t.pause(&c).unwrap();
    t.pause(&c).unwrap();
    assert!(c.live.borrow().is_empty());
    t.resume(&c).unwrap();
    assert_eq!(c.live.borrow().len(), 1);
    c.queued.borrow_mut().push(SMALL);
    assert_eq!(t.take(&c).unwrap(), vec![FULL]);
    assert!(t.take(&c).unwrap().is_empty());
}

#[test]
fn no_damage_events_read_while_paused() {
    let c = Fake::default();
    let mut t = DamageTracker::start(&c, 1, FULL).unwrap();
    t.take(&c).unwrap();
    t.pause(&c).unwrap();
    c.queued.borrow_mut().push(SMALL);
    t.take(&c).unwrap();
    t.take(&c).unwrap();
    assert_eq!(c.read.get(), 0);
    assert_eq!(c.queued.borrow().len(), 1);
}

#[test]
fn capture_works_after_pause_resume_cycles() {
    let Some((_xvfb, name)) = start_xvfb() else {
        eprintln!("skipped: could not start Xvfb");
        return;
    };
    let mut cap = X11Capture::connect(Some(&name)).expect("connect");
    assert_eq!(cap.capture().unwrap().damage, vec![FULL]);
    assert!(cap.capture().unwrap().damage.is_empty());
    for _ in 0..5 {
        cap.pause().unwrap();
        cap.resume().unwrap();
        let f = cap.capture().unwrap();
        assert_eq!(f.damage, vec![FULL]);
        assert_eq!(f.bgra.len(), 320 * 200 * 4);
        // The server's whole-window report on create must not leak into later frames.
        assert!(cap.capture().unwrap().damage.is_empty());
    }
}

struct Xvfb(Child);
impl Drop for Xvfb {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Each call gets display numbers of its own: tests in one process run in parallel, and a shared
/// display makes one test's drawing the other's damage (and a restarted display resets connections).
static NEXT_DISPLAY: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

/// Start a private Xvfb; None (test skipped) if it cannot be started.
fn start_xvfb() -> Option<(Xvfb, String)> {
    let base = 600
        + std::process::id() % 300
        + NEXT_DISPLAY.fetch_add(10, std::sync::atomic::Ordering::Relaxed);
    for n in base..base + 5 {
        let name = format!(":{n}");
        let child = Command::new("Xvfb")
            // -noreset: without it Xvfb resets when the readiness probe disconnects (its last client), and the
            // test's own connect can land mid-reset and fail with UnexpectedEof.
            .args([
                &name,
                "-noreset",
                "-nolisten",
                "tcp",
                "-screen",
                "0",
                "320x200x24",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .ok()?;
        let mut guard = Xvfb(child);
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if guard.0.try_wait().ok()?.is_some() {
                break; // display number taken or Xvfb failed; try the next one
            }
            if x11rb::connect(Some(&name)).is_ok() {
                return Some((guard, name));
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
    None
}

/// A second connection that fills a rectangle on the root; returns after the server drew it.
struct Painter(RustConnection, u32, u32);
impl Painter {
    fn new(name: &str) -> Self {
        let (c, n) = x11rb::connect(Some(name)).unwrap();
        let root = c.setup().roots[n].root;
        let gc = c.generate_id().unwrap();
        c.create_gc(gc, root, &CreateGCAux::new().foreground(0x00ff_0000))
            .unwrap();
        Self(c, root, gc)
    }
    fn fill(&self, x: i16) {
        let r = Rectangle {
            x,
            y: 5,
            width: 10,
            height: 10,
        };
        self.0.poly_fill_rectangle(self.1, self.2, &[r]).unwrap();
        // A round trip, so the server has drawn it (and sent the DamageNotify) before this returns: a flush
        // alone let a loaded CI runner draw it late, and `wait_damage_sees_event_queued_by_round_trip`
        // then saw no event.
        self.0.get_input_focus().unwrap().reply().unwrap();
    }
}

fn quiet_capture(name: &str) -> X11Capture {
    let mut cap = X11Capture::connect(Some(name)).expect("connect");
    cap.capture().unwrap();
    assert!(cap.capture().unwrap().damage.is_empty());
    cap
}

#[test]
fn wait_damage_wakes_on_fill_and_keeps_damage() {
    let Some((_xvfb, name)) = start_xvfb() else {
        eprintln!("skipped: could not start Xvfb");
        return;
    };
    let mut cap = quiet_capture(&name);
    let p = Painter::new(&name);
    let t0 = Instant::now();
    let h = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(100));
        p.fill(20);
        p
    });
    assert!(cap.wait_damage(Duration::from_secs(2)).unwrap());
    // Woke on the event: after the fill (100 ms in) and well before the 2 s timeout. A 105 ms bound failed
    // 28 of 100 runs under load on 4 vCPUs, so it measured the runner, not the wake.
    let woke = t0.elapsed();
    assert!(
        woke >= Duration::from_millis(90) && woke < Duration::from_secs(1),
        "{woke:?}"
    );
    h.join().unwrap();
    assert!(!cap.capture().unwrap().damage.is_empty());
}

#[test]
fn wait_damage_sees_event_queued_by_round_trip() {
    let Some((_xvfb, name)) = start_xvfb() else {
        eprintln!("skipped: could not start Xvfb");
        return;
    };
    let mut cap = quiet_capture(&name);
    Painter::new(&name).fill(30);
    std::thread::sleep(Duration::from_millis(100));
    cap.conn.get_input_focus().unwrap().reply().unwrap();
    let t0 = Instant::now();
    assert!(cap.wait_damage(Duration::from_secs(1)).unwrap());
    assert!(t0.elapsed() < Duration::from_millis(5));
    assert!(!cap.capture().unwrap().damage.is_empty());
}

#[test]
fn wait_damage_times_out_when_quiet_and_zero_never_blocks() {
    let Some((_xvfb, name)) = start_xvfb() else {
        eprintln!("skipped: could not start Xvfb");
        return;
    };
    let mut cap = quiet_capture(&name);
    let t0 = Instant::now();
    assert!(!cap.wait_damage(Duration::from_millis(100)).unwrap());
    assert!(t0.elapsed() >= Duration::from_millis(95));
    let t0 = Instant::now();
    assert!(!cap.wait_damage(Duration::ZERO).unwrap());
    assert!(t0.elapsed() < Duration::from_millis(5));
}

#[test]
fn wait_damage_false_at_once_when_paused() {
    let Some((_xvfb, name)) = start_xvfb() else {
        eprintln!("skipped: could not start Xvfb");
        return;
    };
    let mut cap = quiet_capture(&name);
    cap.pause().unwrap();
    let t0 = Instant::now();
    assert!(!cap.wait_damage(Duration::from_secs(1)).unwrap());
    assert!(t0.elapsed() < Duration::from_millis(50));
}

#[test]
fn captures_pixels_and_damage() {
    let Some((_xvfb, name)) = start_xvfb() else {
        eprintln!("skipped: could not start Xvfb");
        return;
    };
    let mut cap = X11Capture::connect(Some(&name)).expect("connect");
    let first = cap.capture().expect("first capture");
    assert_eq!((first.width, first.height), (320, 200));
    assert_eq!(first.bgra.len(), 320 * 200 * 4);
    assert_eq!(
        first.damage,
        vec![DamageRect {
            x: 0,
            y: 0,
            w: 320,
            h: 200
        }]
    );

    // Paint a red rectangle on the root from a second connection.
    let (c2, n) = x11rb::connect(Some(&name)).unwrap();
    let root = c2.setup().roots[n].root;
    let gc = c2.generate_id().unwrap();
    c2.create_gc(gc, root, &CreateGCAux::new().foreground(0x00ff_0000))
        .unwrap();
    c2.poly_fill_rectangle(
        root,
        gc,
        &[Rectangle {
            x: 10,
            y: 20,
            width: 30,
            height: 40,
        }],
    )
    .unwrap();
    c2.get_input_focus().unwrap().reply().unwrap(); // round trip: drawing is done

    let mut frame = cap.capture().expect("second capture");
    for _ in 0..20 {
        if !frame.damage.is_empty() {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
        frame = cap.capture().unwrap();
    }
    let px = (25 * 320 + 15) * 4;
    assert_eq!(&frame.bgra[px..px + 4], &[0, 0, 255, 255]);
    assert!(
        frame
            .damage
            .iter()
            .any(|r| r.x <= 10 && r.y <= 20 && r.x + r.w >= 40 && r.y + r.h >= 60)
    );
}
