//! Clipboard owner side: an `Owner` on its own X connection and
//! unmapped window holds CLIPBOARD for text from the client, serving it by INCR above 256 KiB.

use std::time::{Duration, Instant};

use x11rb::connection::Connection;
use x11rb::protocol::Event;
use x11rb::protocol::xproto::{Atom, AtomEnum, ChangeWindowAttributesAux, ConnectionExt as _};
use x11rb::protocol::xproto::{EventMask, PropMode, Property, SELECTION_NOTIFY_EVENT};
use x11rb::protocol::xproto::{SelectionNotifyEvent, SelectionRequestEvent, Timestamp, Window};
use x11rb::rust_connection::RustConnection;

use super::clipboard::{MAX_TEXT, OwnSelection, Reader, err, window};

/// Replies above this go by INCR; fixed, not `maximum_request_bytes()` (16 MiB with BIG-REQUESTS).
const INCR_ABOVE: usize = 256 * 1024;
const CHUNK: usize = 64 * 1024;
/// A transfer without progress this long is dropped.
const STALL: Duration = Duration::from_secs(10);

struct Transfer {
    requestor: Window,
    prop: Atom,
    ty: Atom,
    data: Vec<u8>,
    pos: usize,
    last: Instant,
}

pub struct Owner {
    conn: RustConnection,
    win: Window,
    /// CLIPBOARD, UTF8_STRING, INCR, our scratch property, TARGETS, TIMESTAMP, STRING.
    atoms: [Atom; 7],
    /// The text held, `None` while not owning.
    text: Option<String>,
    time: Timestamp,
    transfers: Vec<Transfer>,
}

fn intern(conn: &RustConnection, name: &[u8]) -> Result<Atom, String> {
    let r = conn.intern_atom(false, name).map_err(err)?.reply();
    Ok(r.map_err(err)?.atom)
}

impl Owner {
    pub fn connect(display: Option<&str>) -> Result<Self, String> {
        let (conn, screen) = x11rb::connect(display).map_err(err)?;
        let mask = EventMask::PROPERTY_CHANGE;
        let (win, [clipboard, utf8, incr, prop]) = window(&conn, screen, mask)?;
        let (targets, stamp) = (intern(&conn, b"TARGETS")?, intern(&conn, b"TIMESTAMP")?);
        let string = intern(&conn, b"STRING")?;
        let atoms = [clipboard, utf8, incr, prop, targets, stamp, string];
        Ok(Self {
            conn,
            win,
            atoms,
            text: None,
            time: 0,
            transfers: Vec::new(),
        })
    }

    /// Take CLIPBOARD for `text`, dropping transfers of the previous text. Refuses text that is
    /// not UTF-8 or is over 16 MiB. The time is the server's, from a zero-length property append.
    pub fn own(&mut self, text: &[u8]) -> Result<OwnSelection, String> {
        let text = std::str::from_utf8(text).map_err(err)?;
        if text.len() > MAX_TEXT {
            return Err("text over 16 MiB".into());
        }
        self.text = None;
        self.drop_where(|_| true);
        let (win, clipboard, prop) = (self.win, self.atoms[0], self.atoms[3]);
        self.put(PropMode::APPEND, (win, prop), (self.atoms[6], 8), &[])?;
        let deadline = Instant::now() + STALL;
        let time = loop {
            match Reader::wait_event(&self.conn, deadline)? {
                None => return Err("no server time".into()),
                Some(Event::PropertyNotify(p)) if p.window == win && p.atom == prop => {
                    break p.time;
                }
                Some(e) => self.handle(e)?,
            }
        };
        let c = self.conn.set_selection_owner(win, clipboard, time);
        c.map_err(err)?;
        let o = self.conn.get_selection_owner(clipboard).map_err(err)?;
        if o.reply().map_err(err)?.owner != win {
            return Err("CLIPBOARD was taken by another client".into());
        }
        (self.text, self.time) = (Some(text.to_owned()), time);
        Ok(OwnSelection { window: win, time })
    }

    /// Serve events for up to `timeout`, then drop stalled transfers. Call it regularly.
    pub fn pump(&mut self, timeout: Duration) -> Result<(), String> {
        let deadline = Instant::now() + timeout;
        while let Some(e) = Reader::wait_event(&self.conn, deadline)? {
            self.handle(e)?;
        }
        self.drop_where(|t| t.last.elapsed() >= STALL);
        Ok(())
    }

    fn put(&self, m: PropMode, at: (Window, Atom), t: (Atom, u8), d: &[u8]) -> Result<(), String> {
        let n = (d.len() / usize::from(t.1 / 8)) as u32;
        let c = self.conn.change_property(m, at.0, at.1, t.0, t.1, n, d);
        c.map(drop).map_err(err)
    }

    fn handle(&mut self, ev: Event) -> Result<(), String> {
        let (win, t0) = (self.win, self.time);
        match ev {
            Event::SelectionRequest(r) => self.request(r)?,
            // A clear older than our ownership is for a previous one (server times wrap).
            Event::SelectionClear(c) if c.owner == win && c.time.wrapping_sub(t0) as i32 >= 0 => {
                self.text = None;
                self.drop_where(|_| true);
            }
            Event::PropertyNotify(p) if p.state == Property::DELETE => {
                self.advance(p.window, p.atom)?;
            }
            _ => {}
        }
        Ok(())
    }

    fn request(&mut self, r: SelectionRequestEvent) -> Result<(), String> {
        let [clipboard, utf8, incr, _, targets, stamp, string] = self.atoms;
        let ints = |v: &[u32]| v.iter().flat_map(|a| a.to_ne_bytes()).collect::<Vec<u8>>();
        let list = ints(&[targets, stamp, utf8, string]);
        let live = r.selection == clipboard && r.property != x11rb::NONE && r.requestor != self.win;
        let body = match &self.text {
            Some(t) if live => match r.target {
                x if x == targets => Some((AtomEnum::ATOM.into(), list)),
                x if x == stamp => Some((AtomEnum::INTEGER.into(), ints(&[self.time]))),
                x if x == utf8 => Some((utf8, t.as_bytes().to_vec())),
                x if x == string => {
                    let latin1 = t.chars().map(|c| u8::try_from(c as u32).ok());
                    latin1.collect::<Option<Vec<u8>>>().map(|b| (string, b))
                }
                _ => None,
            },
            _ => None,
        };
        let (win, prop, mut sent) = (r.requestor, r.property, x11rb::NONE);
        // A new request on a window and property ends the transfer there: its client gave up.
        self.drop_where(|t| t.requestor == win && t.prop == prop);
        if let Some((ty, data)) = body {
            sent = prop;
            let fmt = if ty == utf8 || ty == string { 8 } else { 32 };
            if data.len() > INCR_ABOVE {
                let on = ChangeWindowAttributesAux::new().event_mask(EventMask::PROPERTY_CHANGE);
                self.conn.change_window_attributes(win, &on).map_err(err)?;
                let len = (data.len() as u32).to_ne_bytes();
                self.put(PropMode::REPLACE, (win, prop), (incr, 32), &len)?;
                self.transfers.push(Transfer {
                    requestor: win,
                    prop,
                    ty,
                    data,
                    pos: 0,
                    last: Instant::now(),
                });
            } else {
                self.put(PropMode::REPLACE, (win, prop), (ty, fmt), &data)?;
            }
        }
        let n = SelectionNotifyEvent {
            response_type: SELECTION_NOTIFY_EVENT,
            sequence: 0,
            time: r.time,
            requestor: win,
            selection: r.selection,
            target: r.target,
            property: sent,
        };
        let s = self.conn.send_event(false, win, EventMask::NO_EVENT, n);
        s.map_err(err)?;
        self.conn.flush().map_err(err)
    }

    /// The requestor deleted `prop` on `window`: write the next chunk, or end the transfer.
    fn advance(&mut self, window: Window, prop: Atom) -> Result<(), String> {
        let hit = |t: &Transfer| t.requestor == window && t.prop == prop;
        let Some(i) = self.transfers.iter().position(hit) else {
            return Ok(());
        };
        let t = &self.transfers[i];
        let end = (t.pos + CHUNK).min(t.data.len());
        let (ty, chunk) = (t.ty, &t.data[t.pos..end]);
        self.put(PropMode::REPLACE, (window, prop), (ty, 8), chunk)?;
        if t.pos == end {
            self.transfers.remove(i);
            self.release(window);
        } else {
            (self.transfers[i].pos, self.transfers[i].last) = (end, Instant::now());
        }
        self.conn.flush().map_err(err)
    }

    fn drop_where(&mut self, f: impl FnMut(&mut Transfer) -> bool) {
        let gone: Vec<_> = self.transfers.extract_if(.., f).collect();
        gone.iter().for_each(|t| self.release(t.requestor));
    }

    /// Stop watching `requestor`, unless another transfer still needs it.
    fn release(&self, requestor: Window) {
        if !self.transfers.iter().any(|t| t.requestor == requestor) {
            let off = ChangeWindowAttributesAux::new().event_mask(EventMask::NO_EVENT);
            let _ = self.conn.change_window_attributes(requestor, &off);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::linux::clipboard::tests::{Xvfb, start_xvfb};
    use std::sync::{Arc, Mutex};
    use x11rb::protocol::xproto::{SELECTION_CLEAR_EVENT, SelectionClearEvent};

    /// (text, came by INCR, ended with the empty chunk)
    type Got = (Vec<u8>, bool, bool);

    /// A private Xvfb, an `Owner` served by a thread, and a plain client window.
    #[expect(dead_code, reason = "keeps the Xvfb alive")]
    struct Fixture(Xvfb, Arc<Mutex<Owner>>, RustConnection, Window);

    fn fixture() -> Option<Fixture> {
        let (xvfb, name) = start_xvfb()?;
        let owner = Arc::new(Mutex::new(Owner::connect(Some(&name)).unwrap()));
        let o = owner.clone();
        std::thread::spawn(move || {
            while o.lock().unwrap().pump(Duration::from_millis(20)).is_ok() {
                std::thread::sleep(Duration::from_millis(1));
            }
        });
        let (conn, screen) = x11rb::connect(Some(&name)).unwrap();
        let (win, _) = window(&conn, screen, EventMask::PROPERTY_CHANGE).unwrap();
        Some(Fixture(xvfb, owner, conn, win))
    }

    impl Fixture {
        fn own(&self, text: &[u8]) -> OwnSelection {
            self.1.lock().unwrap().own(text).unwrap()
        }

        /// Paste `target` as a plain client would; `between(n)` runs after chunk `n` and
        /// returns false to abandon the paste there.
        fn paste(&self, target: &str, mut between: impl FnMut(usize) -> bool) -> Option<Got> {
            let Self(_, _, conn, win) = self;
            let a = |n: &str| intern(conn, n.as_bytes()).unwrap();
            let (clip, target, incr, prop) = (a("CLIPBOARD"), a(target), a("INCR"), a("PASTE"));
            let wait = |want: &dyn Fn(&Event) -> bool| {
                let end = Instant::now() + Duration::from_secs(2);
                while let Some(e) = Reader::wait_event(conn, end).unwrap() {
                    if want(&e) {
                        return Some(e);
                    }
                }
                None
            };
            let take = || {
                let g = conn.get_property(true, *win, prop, AtomEnum::ANY, 0, 1 << 22);
                g.unwrap().reply().unwrap()
            };
            let c = conn.convert_selection(*win, clip, target, prop, x11rb::CURRENT_TIME);
            c.unwrap();
            let n = wait(&|e| matches!(e, Event::SelectionNotify(_)));
            if !matches!(n, Some(Event::SelectionNotify(n)) if n.property != x11rb::NONE) {
                return None;
            }
            let first = take();
            if first.type_ != incr {
                return Some((first.value, false, true));
            }
            let new = |e: &Event| matches!(e, Event::PropertyNotify(p) if p.atom == prop && p.state == Property::NEW_VALUE);
            let mut data = Vec::new();
            for n in 0.. {
                let chunk = wait(&new).map(|_| take().value);
                if chunk.as_ref().is_none_or(|c| c.is_empty()) {
                    return Some((data, true, chunk.is_some()));
                }
                data.extend(chunk.unwrap());
                if !between(n) {
                    return Some((data, true, false));
                }
            }
            unreachable!()
        }
    }

    #[test]
    fn short_and_incr_texts_paste_intact() {
        let Some(f) = fixture() else { return };
        f.own("héllo ✓".as_bytes());
        let short = f.paste("UTF8_STRING", |_| true);
        assert_eq!(short, Some(("héllo ✓".into(), false, true)));
        let big: Vec<u8> = (0..1 << 20).map(|i| b'a' + (i % 26) as u8).collect();
        f.own(&big);
        assert!(f.paste("UTF8_STRING", |_| true) == Some((big, true, true)));
    }

    #[test]
    fn string_target_is_latin1_and_refusals() {
        let Some(f) = fixture() else { return };
        f.own("café".as_bytes());
        assert_eq!(f.paste("STRING", |_| true).unwrap().0, b"caf\xe9");
        assert!(f.paste("BOGUS", |_| true).is_none());
        f.own("✓".as_bytes());
        assert!(f.paste("STRING", |_| true).is_none());
        let mut o = f.1.lock().unwrap();
        assert!(o.own(&[0xff, 0xfe]).is_err());
        assert!(o.own(&vec![b'x'; MAX_TEXT + 1]).is_err());
    }

    #[test]
    fn stale_selection_clear_keeps_ownership() {
        let Some(f) = fixture() else { return };
        let sel = f.own(b"mine");
        let selection = intern(&f.2, b"CLIPBOARD").unwrap();
        let clear = |time| {
            let (response_type, sequence, owner) = (SELECTION_CLEAR_EVENT, 0, sel.window);
            let e = SelectionClearEvent {
                response_type,
                sequence,
                time,
                owner,
                selection,
            };
            f.2.send_event(false, owner, EventMask::NO_EVENT, e)
                .unwrap();
        };
        clear(sel.time.wrapping_sub(1));
        assert_eq!(f.paste("UTF8_STRING", |_| true).unwrap().0, b"mine");
        clear(sel.time); // current: ownership ends
        assert!(f.paste("UTF8_STRING", |_| true).is_none());
    }

    #[test]
    fn own_during_incr_never_mixes_texts() {
        let Some(f) = fixture() else { return };
        f.own(&[b'a'; 1 << 20]);
        let got = f.paste("UTF8_STRING", |n| {
            if n == 2 {
                f.own(&[b'b'; 1 << 10]);
            }
            true
        });
        let (data, _, complete) = got.unwrap();
        assert!(!complete && data.iter().all(|&b| b == b'a'));
        assert_eq!(f.paste("UTF8_STRING", |_| true).unwrap().0, [b'b'; 1 << 10]);
    }

    /// A paste abandoned mid-INCR and asked again on the same property restarts.
    #[test]
    fn rerequest_mid_incr_gets_full_text() {
        let Some(f) = fixture() else { return };
        let big: Vec<u8> = (0..1 << 20).map(|i| b'a' + (i % 26) as u8).collect();
        f.own(&big);
        assert!(f.paste("UTF8_STRING", |n| n < 2).is_some_and(|g| !g.2));
        assert!(f.paste("UTF8_STRING", |_| true) == Some((big, true, true)));
    }
}
