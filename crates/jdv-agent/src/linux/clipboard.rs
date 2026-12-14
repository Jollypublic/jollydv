//! Clipboard read side: a `Reader` on its own X connection and
//! unmapped window watches CLIPBOARD through XFixes and fetches the new owner's text as
//! UTF8_STRING, directly or by INCR, within 5 s and at most 16 MiB (spec/protocol.md §4.1).

use std::time::{Duration, Instant};

use rustix::event::{PollFd, PollFlags};
use x11rb::connection::Connection;
use x11rb::protocol::Event;
use x11rb::protocol::xfixes::SelectionNotifyEvent as OwnerChange;
use x11rb::protocol::xfixes::{ConnectionExt as _, SelectionEvent, SelectionEventMask};
use x11rb::protocol::xproto::{Atom, AtomEnum, ConnectionExt as _, CreateWindowAux, EventMask};
use x11rb::protocol::xproto::{Property, Timestamp, Window, WindowClass};
use x11rb::rust_connection::RustConnection;

pub use crate::clipboard_bridge::MAX_TEXT;
/// Limit for one fetch, from `ConvertSelection` to the last INCR chunk.
const FETCH_TIMEOUT: Duration = Duration::from_secs(5);

/// The agent's own CLIPBOARD owner, the `Owner`: its window and the time it took ownership.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OwnSelection {
    pub window: Window,
    pub time: Timestamp,
}

pub struct Reader {
    conn: RustConnection,
    win: Window,
    /// CLIPBOARD, UTF8_STRING, INCR and the property the text is converted into.
    atoms: [Atom; 4],
    own: Option<OwnSelection>,
    /// An owner change that arrived during a fetch, handled by the next `next`.
    pending: Option<OwnerChange>,
}

pub(crate) fn err(e: impl std::fmt::Display) -> String {
    e.to_string()
}

/// An unmapped 1×1 InputOnly window selecting `mask`, and the atoms `Reader` uses.
pub(crate) fn window(
    conn: &RustConnection,
    screen: usize,
    mask: EventMask,
) -> Result<(Window, [Atom; 4]), String> {
    let (win, root) = (
        conn.generate_id().map_err(err)?,
        conn.setup().roots[screen].root,
    );
    let (aux, class) = (
        CreateWindowAux::new().event_mask(mask),
        WindowClass::INPUT_ONLY,
    );
    let c = conn.create_window(0, win, root, 0, 0, 1, 1, 0, class, 0, &aux);
    c.map_err(err)?.check().map_err(err)?;
    let mut atoms = [0; 4];
    let names: [&[u8]; 4] = [b"CLIPBOARD", b"UTF8_STRING", b"INCR", b"JDV_CLIPBOARD"];
    for (atom, name) in atoms.iter_mut().zip(names) {
        let r = conn.intern_atom(false, name).map_err(err)?.reply();
        *atom = r.map_err(err)?.atom;
    }
    Ok((win, atoms))
}

impl Reader {
    pub fn connect(display: Option<&str>) -> Result<Self, String> {
        let (conn, screen) = x11rb::connect(display).map_err(err)?;
        let (win, atoms) = window(&conn, screen, EventMask::PROPERTY_CHANGE)?;
        let q = conn.xfixes_query_version(5, 0).map_err(err)?.reply();
        q.map_err(|e| format!("XFixes: {e}"))?;
        let mask = SelectionEventMask::SET_SELECTION_OWNER;
        let s = conn.xfixes_select_selection_input(win, atoms[0], mask);
        s.map_err(err)?.check().map_err(err)?;
        let (own, pending) = (None, None);
        Ok(Self {
            conn,
            win,
            atoms,
            own,
            pending,
        })
    }

    /// The agent's own owner, whose ownership is never fetched (no echo of a client paste).
    pub fn set_own(&mut self, own: Option<OwnSelection>) {
        self.own = own;
    }

    /// Wait up to `timeout` for a CLIPBOARD owner change and fetch its text. `Ok(None)` when
    /// nothing changed, the owner is the agent's own, or the text was refused or not delivered.
    pub fn next(&mut self, timeout: Duration) -> Result<Option<String>, String> {
        let deadline = Instant::now() + timeout;
        loop {
            let e = match self.pending.take() {
                Some(e) => e,
                None => match Self::wait_event(&self.conn, deadline)? {
                    Some(Event::XfixesSelectionNotify(e)) => e,
                    Some(_) => continue,
                    None => return Ok(None),
                },
            };
            let own = self.own;
            if e.selection != self.atoms[0]
                || e.subtype != SelectionEvent::SET_SELECTION_OWNER
                || e.owner == x11rb::NONE
                || own.is_some_and(|o| e.owner == o.window || e.selection_timestamp < o.time)
            {
                continue;
            }
            return self.fetch(e.timestamp);
        }
    }

    /// The next event, or `None` at `deadline`: polls the connection's fd, never sleeps.
    pub(crate) fn wait_event(
        conn: &RustConnection,
        deadline: Instant,
    ) -> Result<Option<Event>, String> {
        conn.flush().map_err(err)?;
        loop {
            if let Some(e) = conn.poll_for_event().map_err(err)? {
                return Ok(Some(e));
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Ok(None);
            }
            let t = rustix::time::Timespec {
                tv_sec: left.as_secs() as _,
                tv_nsec: left.subsec_nanos() as _,
            };
            let mut fds = [PollFd::new(conn.stream(), PollFlags::IN)];
            match rustix::event::poll(&mut fds, Some(&t)) {
                Ok(_) | Err(rustix::io::Errno::INTR) => {}
                Err(e) => return Err(err(e)),
            }
        }
    }

    /// The first event that `want` accepts, or `None` at `deadline`; owner changes are kept.
    fn wait_for(
        &mut self,
        deadline: Instant,
        want: impl Fn(&Self, &Event) -> bool,
    ) -> Result<Option<Event>, String> {
        loop {
            match Self::wait_event(&self.conn, deadline)? {
                None => return Ok(None),
                Some(Event::XfixesSelectionNotify(e)) => self.pending = Some(e),
                Some(e) if want(self, &e) => return Ok(Some(e)),
                Some(_) => {}
            }
        }
    }

    /// Read and delete our property, with room for `room` bytes and one more unit: its type,
    /// format, value, and whether anything remained (then deleted as well).
    fn take_property(&self, room: usize) -> Result<(Atom, u8, Vec<u8>, bool), String> {
        let (win, prop, units) = (self.win, self.atoms[3], (room / 4 + 1) as u32);
        let g = self
            .conn
            .get_property(true, win, prop, AtomEnum::ANY, 0, units);
        let r = g.map_err(err)?.reply().map_err(err)?;
        if r.bytes_after > 0 {
            self.conn.delete_property(win, prop).map_err(err)?;
        }
        Ok((r.type_, r.format, r.value, r.bytes_after > 0))
    }

    fn fetch(&mut self, time: Timestamp) -> Result<Option<String>, String> {
        let deadline = Instant::now() + FETCH_TIMEOUT;
        let [clipboard, utf8, incr, prop] = self.atoms;
        self.conn.delete_property(self.win, prop).map_err(err)?;
        let c = self
            .conn
            .convert_selection(self.win, clipboard, utf8, prop, time);
        c.map_err(err)?;
        // Only the reply to this request: a late one for an earlier request has another time.
        let reply = |s: &Self, e: &Event| {
            matches!(e, Event::SelectionNotify(n) if n.requestor == s.win
            && n.selection == clipboard && n.target == utf8 && n.time == time)
        };
        match self.wait_for(deadline, reply)? {
            Some(Event::SelectionNotify(n)) if n.property != x11rb::NONE => {}
            _ => return Ok(None),
        }
        let (ty, format, value, more) = self.take_property(MAX_TEXT)?;
        let text = if ty == incr {
            // take_property deleted the INCR property: the owner now sends chunks.
            let new_chunk = |s: &Self, e: &Event| {
                matches!(e, Event::PropertyNotify(p) if p.window == s.win
                && p.atom == prop && p.state == Property::NEW_VALUE)
            };
            let mut text = Vec::new();
            loop {
                if self.wait_for(deadline, new_chunk)?.is_none() {
                    return Ok(None);
                }
                let (_, format, chunk, more) = self.take_property(MAX_TEXT - text.len())?;
                if chunk.is_empty() {
                    break text;
                }
                text.extend_from_slice(&chunk);
                if more || format != 8 || text.len() > MAX_TEXT {
                    return Ok(None);
                }
            }
        } else if ty != utf8 || format != 8 || more || value.len() > MAX_TEXT {
            return Ok(None);
        } else {
            value
        };
        Ok(String::from_utf8(text).ok())
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::process::{Child, Command, Stdio};
    use std::sync::mpsc::{Receiver, channel};
    use x11rb::protocol::xproto::{ChangeWindowAttributesAux as Attrs, PropMode};
    use x11rb::protocol::xproto::{SELECTION_NOTIFY_EVENT, SelectionNotifyEvent as Notify};
    use x11rb::wrapper::ConnectionExt as _;

    pub(crate) struct Xvfb(Child);
    impl Drop for Xvfb {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    static NEXT_DISPLAY: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

    /// A private Xvfb, as in jdv-capture's tests; None (test skipped) if it cannot be started.
    pub(crate) fn start_xvfb() -> Option<(Xvfb, String)> {
        let next = NEXT_DISPLAY.fetch_add(10, std::sync::atomic::Ordering::Relaxed);
        let base = 1200 + std::process::id() % 300 + next;
        for n in base..base + 5 {
            let name = format!(":{n}");
            let mut xvfb = Command::new("Xvfb");
            xvfb.args([&name, "-noreset", "-nolisten", "tcp"])
                .stderr(Stdio::null());
            let mut guard = Xvfb(
                xvfb.stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .spawn()
                    .ok()?,
            );
            let deadline = Instant::now() + Duration::from_secs(5);
            while Instant::now() < deadline && guard.0.try_wait().ok()?.is_none() {
                if x11rb::connect(Some(&name)).is_ok() {
                    return Some((guard, name));
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        }
        eprintln!("skipped: could not start Xvfb");
        None
    }

    /// A plain X client owning CLIPBOARD with `data` as UTF8_STRING, in 64 KiB appends or by
    /// INCR; with `stale` it first answers with a `SelectionNotify` for an earlier time and no
    /// property yet. Returns its window and a receiver that gets one `()` per request.
    pub(crate) fn own(d: &str, data: Vec<u8>, incr: bool, stale: bool) -> (Window, Receiver<()>) {
        let (conn, screen) = x11rb::connect(Some(d)).unwrap();
        let (win, [clipboard, utf8, incr_atom, _]) =
            window(&conn, screen, EventMask::NO_EVENT).unwrap();
        conn.set_selection_owner(win, clipboard, x11rb::CURRENT_TIME)
            .unwrap();
        conn.sync().unwrap();
        let (tx, rx) = channel();
        std::thread::spawn(move || {
            while let Ok(ev) = conn.wait_for_event() {
                let Event::SelectionRequest(r) = ev else {
                    continue;
                };
                let _ = tx.send(());
                let (w, p) = (r.requestor, r.property);
                let send = |time| {
                    let (response_type, sequence, selection, target) =
                        (SELECTION_NOTIFY_EVENT, 0, r.selection, r.target);
                    let n = Notify {
                        response_type,
                        sequence,
                        time,
                        requestor: w,
                        selection,
                        target,
                        property: p,
                    };
                    conn.send_event(false, w, EventMask::NO_EVENT, n).unwrap();
                    conn.flush().unwrap();
                };
                if stale {
                    send(r.time.wrapping_sub(1));
                    std::thread::sleep(Duration::from_millis(200));
                }
                let put = |mode, b: &[u8]| {
                    conn.change_property8(mode, w, p, utf8, b).unwrap();
                };
                if !incr {
                    put(PropMode::REPLACE, &[]);
                    data.chunks(65536).for_each(|c| put(PropMode::APPEND, c));
                    send(r.time);
                    continue;
                }
                let attrs = Attrs::new().event_mask(EventMask::PROPERTY_CHANGE);
                conn.change_window_attributes(w, &attrs).unwrap();
                let len = [data.len() as u32];
                conn.change_property32(PropMode::REPLACE, w, p, incr_atom, &len)
                    .unwrap();
                send(r.time);
                for c in data.chunks(65536).chain([&[][..]]) {
                    // Each chunk after the reader deletes the previous one.
                    loop {
                        let Ok(e) = conn.wait_for_event() else { return };
                        if matches!(e, Event::PropertyNotify(e)
                            if e.window == w && e.atom == p && e.state == Property::DELETE)
                        {
                            break;
                        }
                    }
                    put(PropMode::REPLACE, c);
                    conn.flush().unwrap();
                }
            }
        });
        (win, rx)
    }

    fn read(data: Vec<u8>, incr: bool, stale: bool) -> Option<Option<String>> {
        let (_xvfb, name) = start_xvfb()?;
        let mut reader = Reader::connect(Some(&name)).unwrap();
        let _owner = own(&name, data, incr, stale);
        Some(reader.next(Duration::from_secs(10)).unwrap())
    }

    #[test]
    fn short_and_incr_texts_arrive_intact() {
        let short = "héllo ✓".to_string();
        let Some(got) = read(short.clone().into_bytes(), false, false) else {
            return;
        };
        assert_eq!(got, Some(short));
        let big: String = (0..1 << 20)
            .map(|i| char::from(b'a' + (i % 26) as u8))
            .collect();
        assert_eq!(read(big.clone().into_bytes(), true, false), Some(Some(big)));
    }

    #[test]
    fn over_16_mib_and_invalid_utf8_give_none() {
        for incr in [false, true] {
            let Some(got) = read(vec![b'x'; MAX_TEXT + 1], incr, false) else {
                return;
            };
            assert_eq!(got, None, "incr {incr}");
        }
        assert_eq!(read(vec![b'a', 0xff, 0xfe], false, false), Some(None));
        let at_cap = read(vec![b'x'; MAX_TEXT], false, false);
        assert_eq!(at_cap.flatten().map(|t| t.len()), Some(MAX_TEXT));
    }

    #[test]
    fn stale_selection_notify_is_ignored() {
        let Some(got) = read(b"fresh".to_vec(), false, true) else {
            return;
        };
        assert_eq!(got.as_deref(), Some("fresh"));
    }

    #[test]
    fn own_ownership_triggers_no_fetch() {
        let Some((_xvfb, name)) = start_xvfb() else {
            return;
        };
        let mut reader = Reader::connect(Some(&name)).unwrap();
        let mut skipped = |same: bool, text: &[u8]| {
            let (win, requests) = own(&name, text.to_vec(), false, false);
            let (window, time) = if same { (win, 0) } else { (1, u32::MAX) };
            reader.set_own(Some(OwnSelection { window, time }));
            assert_eq!(reader.next(Duration::from_millis(500)).unwrap(), None);
            assert!(requests.try_recv().is_err(), "fetched {text:?}");
        };
        // Owned by the agent's window; then by another, but before the agent's ownership.
        skipped(true, b"echo");
        skipped(false, b"older");
    }
}
