//! The clipboard bridge on Windows (ADR-004 Amendments 1 and 2): clip_bridge's
//! `Clip` over the platform's [`Clipboard`] seam, on a thread of its own that talks to control.rs through the bounded
//! channels Linux uses. A paste takes ownership through `write`; control.rs then presses Ctrl+V through the injector
//! on the "owned" report, inside Amendment 1's 2 s. Every write carries the history exclusion: there is no switch.
//! Every decision is the platform's [`Gate`]'s. Only `spawn` is `cfg(windows)`; the bridge
//! is tested on every target with the platform's fakes.
// gate: PA-47, PA-50, PA-98 (PA-50 is checked later)

use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::sync::mpsc::{Receiver, SyncSender, TryRecvError, sync_channel};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::Duration;

use jdv_platform_win::clip_gate::{At, Gate, Update};
use jdv_platform_win::clip_text::{from_clipboard, to_clipboard};
use jdv_platform_win::clipboard::{ClipError, Clipboard};
use jdv_platform_win::desktop::Desktop;
use jdv_platform_win::desktops::kind_of;
use jdv_platform_win::lock_plan::LockState;
use jdv_platform_win::sas_plan::Kind;
use jdv_platform_win::session_state::SessionState;
use jdv_proto::control::{ClipData, Control};

use crate::clip_bridge::{CLIP_DATA, Clip, DEPTH, Link, Out, POLL, Pasted, REPORTS};
use crate::io::Message;
use crate::win_source::Desktops;

/// Where the gate is asked: the input desktop's kind and the lock flag the session-state query reads at that
/// moment for the agent's own session, a failed read being `Unknown`. The kind is `Default` only when a fresh read
/// of the input desktop and the followers' reports (`Desktops`) both say
/// so; a failed or empty read is `Other`. The bridge thread and the loop's press share it, and every change of kind
/// a read makes is told to its gate, which ends a paste not yet pressed.
pub struct Ask<D, S> {
    desktops: Desktops,
    desktop: D,
    state: S,
    /// The agent's own session.
    session: u32,
    gate: Mutex<Gate>,
    /// A switch ended a paste not yet pressed, which the bridge reports "not owned" at once.
    ended: AtomicBool,
}

impl<D: Desktop + Send + Sync + 'static, S: SessionState + Send + Sync + 'static> Ask<D, S> {
    pub fn new(desktops: Desktops, desktop: D, state: S, session: u32) -> Arc<Self> {
        Arc::new_cyclic(|me: &Weak<Self>| {
            let me = me.clone();
            let told = move |kind| me.upgrade().into_iter().for_each(|ask| ask.switched(kind));
            desktops.gating(Arc::new(told));
            let (gate, ended) = (Mutex::new(Gate::new()), AtomicBool::new(false));
            Self {
                desktops,
                desktop,
                state,
                session,
                gate,
                ended,
            }
        })
    }

    fn switched(&self, kind: Kind) {
        if self.gate().on_switch(kind).is_some() {
            self.ended.store(true, SeqCst);
        }
    }

    /// Read before the gate's lock is taken, so no thread holds it and the reports. The fresh read is fed to the
    /// reports as a follower's is, so a change it sees is told to the gate first.
    fn at(&self) -> At {
        let read = self.desktops.read(|| self.desktop.input_name());
        let fresh = read.ok().filter(|n| !n.is_empty());
        let fresh = fresh.map_or(Kind::Other, |n| kind_of(&n));
        let reported = self.desktops.kind();
        let kind = if reported == Kind::Default {
            fresh
        } else {
            reported
        };
        let lock = self.state.query(self.session).map(|c| c.lock);
        let lock = lock.unwrap_or(LockState::Unknown);
        At { kind, lock }
    }

    fn gate(&self) -> MutexGuard<'_, Gate> {
        self.gate.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Asked immediately before the loop injects a paste's Ctrl+V: false presses nothing.
    pub fn before_press(&self) -> bool {
        let at = self.at();
        let pressed = self.gate().before_press(at).is_ok();
        if !pressed {
            eprintln!("jdv-agent: paste not pressed: not owned ({at:?})");
        }
        pressed
    }
}

/// The bridge: the protocol side, the clipboard and where the gate is asked.
pub struct WinClip<C, D, S> {
    clip: Clip,
    board: C,
    ask: Arc<Ask<D, S>>,
    /// The id of the paste the gate last accepted, for the report a switch makes.
    pasting: Option<u64>,
}

impl<C, D, S> WinClip<C, D, S>
where
    C: Clipboard,
    D: Desktop + Send + Sync + 'static,
    S: SessionState + Send + Sync + 'static,
{
    pub fn new(board: C, ask: Arc<Ask<D, S>>) -> Self {
        let clip = Clip::default();
        Self {
            clip,
            board,
            ask,
            pasting: None,
        }
    }

    /// One message from jdvd, and a marked chunk's report. Every `clip_data` asks the gate's `on_data`, and an offer
    /// or a request whether anything crosses: when not, nothing is taken and a paste is "not owned"; a
    /// transfer's complete text is placed with `write`, which takes ownership, once asked again just before it.
    fn on_jdvd(&mut self, m: &Message) -> Option<Pasted> {
        let at = self.ask.at();
        let open = if m.ty.id == CLIP_DATA {
            let d = ClipData::decode(&m.body).ok();
            let paste = d.filter(|d| d.paste == Some(true)).map(|d| d.id);
            let open = self.ask.gate().on_data(at, paste.is_some()).is_ok();
            self.pasting = paste.filter(|_| open);
            open
        } else {
            at.crosses()
        };
        if !open {
            return self.clip.refuse(Some(m));
        }
        let (board, ask) = (&mut self.board, &self.ask);
        self.clip
            .deliver(m, |text| ask.at().crosses() && place(board, text))
    }

    /// The "not owned" report of a paste a switch ended, once.
    fn ended(&mut self) -> Option<Pasted> {
        let ended = self.ask.ended.swap(false, SeqCst);
        let id = self.pasting.take_if(|_| ended)?;
        Some(Pasted { id, owned: false })
    }

    /// Waits for an update at most `wait`; one the gate offers is read and offered, once. A dropped one is gone.
    fn poll(&mut self, wait: Duration) {
        if !self.board.updated(wait) {
            return;
        }
        let at = self.ask.at();
        if self.ask.gate().on_update(self.board.owner_is_self(), at) == Update::Drop {
            return;
        }
        match self.board.read().map(|units| from_clipboard(&units)) {
            Ok(Ok(text)) => self.clip.copy(text),
            Ok(Err(e)) => eprintln!("jdv-agent: clipboard text not offered: {e:?}"),
            Err(ClipError::NoText) => {}
            Err(e) => eprintln!("jdv-agent: clipboard not read: {e:?}"),
        }
    }

    /// Hands messages to `outbox`, the live offer's data only while anything crosses; false once control.rs has gone.
    fn feed(&mut self, outbox: &SyncSender<Out>) -> bool {
        if self.clip.serving() && !self.ask.at().crosses() {
            self.clip.refuse(None);
        }
        self.clip.feed(outbox)
    }

    /// The bridge loop, until control.rs has gone. A report that finds its channel full is dropped, as on Linux:
    /// control.rs's 2 s ends the hold.
    fn run(
        &mut self,
        inbox: &Receiver<Message>,
        outbox: &SyncSender<Out>,
        reports: &SyncSender<Pasted>,
    ) {
        loop {
            loop {
                match inbox.try_recv() {
                    Ok(m) => drop(self.on_jdvd(&m).map(|p| reports.try_send(p))),
                    Err(TryRecvError::Empty) => break,
                    Err(TryRecvError::Disconnected) => return,
                }
            }
            if let Some(p) = self.ended() {
                let _ = reports.try_send(p);
            }
            self.poll(POLL);
            if !self.feed(outbox) {
                return;
            }
        }
    }
}

/// Places the client's text: refused when it is not UTF-8 or holds a NUL, and "not owned" when every
/// open the platform's `Retry` allows failed. True once the agent owns the clipboard with it.
fn place(board: &mut impl Clipboard, text: &[u8]) -> bool {
    let units = std::str::from_utf8(text).map_err(|_| "not UTF-8".to_owned());
    let units = units.and_then(|t| to_clipboard(t).map_err(|e| format!("{e:?}")));
    let placed = units.and_then(|u| board.write(u).map_err(|e| format!("{e:?}")));
    let placed = placed.inspect_err(|e| eprintln!("jdv-agent: client clipboard not owned: {e}"));
    placed.is_ok()
}

/// Starts the bridge thread over `bridge`.
pub fn spawn_with<C, D, S>(mut bridge: WinClip<C, D, S>) -> Link
where
    C: Clipboard + Send + 'static,
    D: Desktop + Send + Sync + 'static,
    S: SessionState + Send + Sync + 'static,
{
    let (to_bridge, inbox) = sync_channel(DEPTH);
    let (outbox, from_bridge) = sync_channel(DEPTH);
    let (reports, pasted) = sync_channel(REPORTS);
    std::thread::spawn(move || bridge.run(&inbox, &outbox, &reports));
    (to_bridge, from_bridge, pasted)
}

/// The press gate the loop asks before a paste's Ctrl+V (control.rs's `set_press_gate`).
pub type Press = Box<dyn FnMut() -> bool>;

/// The bridge over Win32's clipboard thread, input desktop and session state, for the agent's own session, gated
/// with the kind `desktops` reports as well; and its press gate.
#[cfg(windows)]
pub fn spawn(desktops: Desktops) -> Result<(Link, Press), String> {
    use jdv_platform_win::console_query::{ConsoleQuery, Win32Console};
    use jdv_platform_win::{clipboard, desktop, session_state};
    let session = Win32Console.session_of(std::process::id());
    let session = session.map_err(|e| format!("the agent's session: {e}"))?;
    let board = clipboard::Win32::start().map_err(|e| format!("the clipboard thread: {e:?}"))?;
    let ask = Ask::new(desktops, desktop::Win32, session_state::Win32, session);
    let press = Arc::clone(&ask);
    let press: Press = Box::new(move || press.before_press());
    Ok((spawn_with(WinClip::new(board, ask)), press))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::rc::Rc;

    use jdv_platform_win::clip_text::OPENS;
    use jdv_platform_win::clipboard::FakeClipboard;
    use jdv_platform_win::desktop::Rights;
    use jdv_platform_win::lock_plan::Console;
    use jdv_platform_win::probe::Code;
    use jdv_platform_win::session_state::FakeSessionState;
    use jdv_proto::control::ClipOffer;
    use jdv_proto::input::WheelMode;

    use crate::clip_bridge::CLIP_OFFER;
    use crate::clip_bridge::tests::{data, marked, offer, request};
    use crate::control::{Agent, InputDesktops};
    use crate::input::{Injector, Res};
    use crate::win_main::tests::Still;
    use crate::{Encode, MakeEncoder};

    type Bridge = WinClip<FakeClipboard, Input, FakeSessionState>;

    /// The input desktop a fresh read gives, `None` for a failed read; the follower's calls aren't the bridge's.
    struct Input(Mutex<Option<String>>);
    impl Desktop for Input {
        fn input_name(&self) -> std::io::Result<String> {
            let name = self.0.lock().unwrap().clone();
            name.ok_or_else(|| std::io::Error::other("ERROR_ACCESS_DENIED"))
        }
        fn attach_with(&self, _: Rights) -> std::io::Result<String> {
            unreachable!("the bridge never attaches")
        }
        fn thread_name(&self) -> std::io::Result<String> {
            unreachable!("the bridge never asks")
        }
    }

    /// The agent's session, which every lock query must name.
    const SESSION: u32 = 3;

    /// The bridge with the input desktop `input` reported and the session's flag query giving `flags`.
    fn bridge(input: &str, flags: Result<u32, u32>) -> Bridge {
        reads(input, [flags])
    }

    /// As `bridge`, the flag queries giving `flags` in order, then the last again.
    fn reads(input: &str, flags: impl IntoIterator<Item = Result<u32, u32>>) -> Bridge {
        let desktops = Desktops::default();
        desktops.on_name(Ok(input));
        let flags = flags
            .into_iter()
            .map(|f| f.map(|f| Console::read("alice", f)));
        let input = Input(Mutex::new(Some(input.to_owned())));
        let ask = Ask::new(desktops, input, FakeSessionState::new(flags, None), SESSION);
        WinClip::new(FakeClipboard::default(), ask)
    }

    /// The input desktop changes to `name` (`None`: it can't be read) unseen by the followers.
    fn unseen(b: &Bridge, name: Option<&str>) {
        *b.ask.desktop.0.lock().unwrap() = name.map(str::to_owned);
    }

    /// The input desktop changes to `name`, and a follower reads it.
    fn switch(b: &Bridge, name: &str) {
        unseen(b, Some(name));
        b.ask.desktops.on_name(Ok(name));
    }

    /// Another program's copy of `text`: the clipboard holds it, and one update is pending.
    fn copied(b: &mut Bridge, text: &str) {
        b.board.text = Some((to_clipboard(text).unwrap(), false));
        b.board.updates += 1;
    }

    /// What the bridge has for jdvd now.
    fn out(b: &mut Bridge) -> Vec<Out> {
        let (tx, rx) = sync_channel(64);
        assert!(b.feed(&tx));
        rx.try_iter().collect()
    }

    /// The client's paste of `text`: its offer, then one chunk marked `paste`; that chunk's report.
    fn paste(b: &mut Bridge, text: &[u8]) -> Option<bool> {
        b.on_jdvd(&offer(1, text.len() as u64));
        b.on_jdvd(&marked(1, 0, true, text)).map(|p| p.owned)
    }

    /// Records each key the agent presses.
    struct Keys(Rc<RefCell<Vec<String>>>);
    impl Injector for Keys {
        fn key(&mut self, code: &str, down: bool) -> Result<bool, Box<dyn std::error::Error>> {
            let way = if down { "down" } else { "up" };
            self.0.borrow_mut().push(format!("{code} {way}"));
            Ok(true)
        }
        fn motion(&mut self, _: i16, _: i16) -> Res {
            Ok(())
        }
        fn button(&mut self, _: u8, _: bool) -> Res {
            Ok(())
        }
        fn wheel(&mut self, _: i32, _: i32, _: WheelMode) -> Res {
            Ok(())
        }
    }

    /// The client pastes `text` through an agent whose bridge is `b`, each message handed over in turn; the keys
    /// the agent pressed once it read the report, 1 µs before Amendment 1's 2 s run out.
    fn pressed(b: &mut Bridge, text: &str) -> Vec<String> {
        pressed_after(b, text, |_| {})
    }

    /// As `pressed`, with `between` run after the report and before the agent reads it.
    fn pressed_after(b: &mut Bridge, text: &str, between: impl FnOnce(&Bridge)) -> Vec<String> {
        let keys = Rc::new(RefCell::new(Vec::new()));
        let make: MakeEncoder<dyn Encode> = Box::new(|_, _| Err("no encoder".into()));
        let mut a = Agent::new(Still, Vec::new(), make, vec![]);
        a.set_input(Box::new(Keys(Rc::clone(&keys))));
        let ((to_bridge, inbox), (_outbox, from_bridge)) = (sync_channel(4), sync_channel(4));
        let (reports, pasted) = sync_channel(4);
        a.set_clip((to_bridge, from_bridge, pasted));
        let ask = Arc::clone(&b.ask);
        let press: Press = Box::new(move || ask.before_press());
        a.set_press_gate(press);
        let sent = [
            offer(1, text.len() as u64),
            marked(1, 0, true, text.as_bytes()),
        ];
        for m in sent {
            a.handle(&m, 0).unwrap();
            let report = b.on_jdvd(&inbox.try_recv().expect("handed to the bridge"));
            report.into_iter().for_each(|p| reports.send(p).unwrap());
        }
        assert!(keys.borrow().is_empty(), "nothing before the report");
        between(b);
        a.poll_paste(1_999_999);
        keys.take()
    }

    /// Nothing crosses through `b`: another program's copy is not offered, a paste is not owned, and nothing is
    /// requested, read or written.
    fn nothing_crosses(mut b: Bridge) {
        copied(&mut b, "secret");
        b.poll(Duration::ZERO);
        assert_eq!(paste(&mut b, b"typed"), Some(false));
        assert!(out(&mut b).is_empty(), "no offer and no request");
        let secret = Some((to_clipboard("secret").unwrap(), false));
        assert_eq!((b.board.opens, &b.board.text), (0, &secret));
        assert!(b.ask.state.asked().iter().all(|&s| s == SESSION));
    }

    #[test]
    fn a_paste_writes_then_presses_ctrl_v() {
        let mut b = bridge("Default", Ok(1));
        let keys = pressed(&mut b, "line\nnext");
        assert_eq!(
            keys,
            ["ControlLeft down", "KeyV down", "KeyV up", "ControlLeft up"]
        );
        let placed = to_clipboard("line\nnext").unwrap();
        assert_eq!(b.board.text, Some((placed, true)), "placed before the keys");
        // Asked at each decision: the offer, the marked chunk, the write and the press.
        assert_eq!(b.ask.state.asked(), [SESSION; 4]);
    }

    #[test]
    fn the_agents_own_write_is_not_offered_back() {
        let mut b = bridge("Default", Ok(1));
        assert_eq!(paste(&mut b, b"mine"), Some(true));
        assert_eq!(b.board.updates, 1, "the write is an update");
        b.poll(Duration::ZERO);
        assert_eq!(b.board.updates, 0, "heard");
        assert!(out(&mut b).iter().all(|o| o.0 != CLIP_OFFER), "not offered");
    }

    #[test]
    fn a_copy_is_offered_exactly_once() {
        let mut b = bridge("Default", Ok(1));
        copied(&mut b, "copied\nhere");
        let (to_bridge, from_bridge, _pasted) = spawn_with(b);
        let next = |ms| from_bridge.recv_timeout(Duration::from_millis(ms));
        let got = next(5_000).expect("an offer");
        let o = ClipOffer::decode(&got.1).unwrap();
        assert_eq!((got.0, o.size), (CLIP_OFFER, 11));
        to_bridge.send(request(o.id)).unwrap();
        let got = next(5_000).expect("its data");
        let d = ClipData::decode(&got.1).unwrap();
        assert_eq!(
            (got.0, d.last, &d.data.0[..]),
            (CLIP_DATA, true, &b"copied\nhere"[..])
        );
        assert!(next(200).is_err(), "once");
    }

    #[test]
    fn nothing_crosses_on_winlogon() {
        nothing_crosses(bridge("Winlogon", Ok(1)));
    }

    #[test]
    fn nothing_crosses_while_locked_on_default() {
        nothing_crosses(bridge("Default", Ok(0)));
    }

    /// A failed query (`ERROR_ACCESS_DENIED`) and a flag that is neither value are not unlocked (#1828).
    #[test]
    fn an_unreadable_flag_lets_nothing_cross() {
        nothing_crosses(bridge("Default", Err(5)));
        nothing_crosses(bridge("Default", Ok(u32::MAX)));
    }

    #[test]
    fn a_paste_on_winlogon_is_not_owned_and_presses_nothing() {
        let mut b = bridge("Winlogon", Ok(1));
        assert!(pressed(&mut b, "typed").is_empty());
        assert_eq!((b.board.opens, &b.board.text), (0, &None));
    }

    /// A transfer that locks mid-way sends no more of its data.
    #[test]
    fn a_lock_stops_the_live_offers_data() {
        // The update, the request, then the data, which reads locked.
        let mut b = reads("Default", [Ok(1), Ok(1), Ok(0)]);
        copied(&mut b, &"x".repeat(100_000));
        b.poll(Duration::ZERO);
        let id = ClipOffer::decode(&out(&mut b)[0].1).unwrap().id;
        b.on_jdvd(&request(id));
        assert!(out(&mut b).is_empty());
    }

    #[test]
    fn six_failed_opens_report_not_owned() {
        let mut b = bridge("Default", Ok(1));
        b.board.failing = OPENS + 1;
        assert_eq!(paste(&mut b, b"contended"), Some(false));
        // The sixth is not tried.
        assert_eq!((b.board.opens, &b.board.text), (OPENS, &None));
    }

    #[test]
    fn a_nul_in_the_text_refuses_the_paste() {
        let mut b = bridge("Default", Ok(1));
        assert_eq!(paste(&mut b, b"a\0b"), Some(false));
        assert_eq!((b.board.opens, &b.board.text), (0, &None));
    }

    #[test]
    fn an_update_heard_on_winlogon_is_not_offered_after_the_unlock() {
        let mut b = reads("Winlogon", [Ok(0), Ok(1)]);
        copied(&mut b, "secret");
        b.poll(Duration::ZERO);
        switch(&b, "Default");
        b.poll(Duration::ZERO);
        assert!(out(&mut b).is_empty(), "dropped for good");
        assert_eq!(b.board.opens, 0);
        // The gate is not stuck: the next copy is offered.
        copied(&mut b, "next");
        b.poll(Duration::ZERO);
        assert_eq!(out(&mut b)[0].0, CLIP_OFFER);
    }

    #[test]
    fn an_update_heard_while_locked_on_default_is_not_offered() {
        let mut b = reads("Default", [Ok(0), Ok(1)]);
        copied(&mut b, "secret");
        b.poll(Duration::ZERO);
        b.poll(Duration::ZERO);
        assert!(out(&mut b).is_empty(), "nothing at the unlock");
        assert_eq!(b.board.opens, 0);
    }

    /// The switch alone ends it: the press is asked back on an unlocked `Default`.
    #[test]
    fn a_pending_paste_ended_by_a_switch_presses_nothing() {
        let mut b = bridge("Default", Ok(1));
        let keys = pressed_after(&mut b, "typed", |b| {
            switch(b, "Winlogon");
            switch(b, "Default");
        });
        assert!(keys.is_empty(), "{keys:?}");
    }

    #[test]
    fn data_on_winlogon_is_not_owned() {
        let mut b = bridge("Winlogon", Ok(1));
        assert_eq!(paste(&mut b, b"typed"), Some(false));
        b.on_jdvd(&offer(3, 5));
        assert_eq!(
            b.on_jdvd(&data(3, 0, true, b"plain")).map(|p| p.owned),
            None
        );
        assert!(out(&mut b).is_empty(), "no request");
        assert_eq!((b.board.opens, &b.board.text), (0, &None));
    }

    #[test]
    fn a_paste_on_a_locked_default_is_not_owned() {
        let mut b = bridge("Default", Ok(0));
        assert!(pressed(&mut b, "typed").is_empty());
        assert_eq!((b.board.opens, &b.board.text), (0, &None));
        // Locked just before the write, then just before the press.
        let mut b = reads("Default", [Ok(1), Ok(1), Ok(0)]);
        assert!(pressed(&mut b, "typed").is_empty());
        assert_eq!(b.board.text, None, "not written");
        let mut b = reads("Default", [Ok(1), Ok(1), Ok(1), Ok(0)]);
        assert!(pressed(&mut b, "typed").is_empty());
    }

    #[test]
    fn a_failed_flag_read_lets_nothing_cross() {
        nothing_crosses(bridge("Default", Err(5)));
        // ERROR_ACCESS_DENIED from the query just before the press.
        let mut b = reads("Default", [Ok(1), Ok(1), Ok(1), Err(5)]);
        assert!(pressed(&mut b, "typed").is_empty());
    }

    #[test]
    fn a_switch_writes_nothing_to_the_clipboard() {
        let mut b = bridge("Default", Ok(1));
        assert_eq!(paste(&mut b, b"placed"), Some(true));
        b.poll(Duration::ZERO);
        out(&mut b); // the offer's request
        let before = b.board.clone();
        for name in ["Winlogon", "Default", "Winlogon"] {
            switch(&b, name);
            b.poll(Duration::ZERO);
            assert!(out(&mut b).is_empty());
        }
        assert_eq!(b.board, before, "neither emptied nor rewritten");
    }

    /// An attach (the loop's `restart` at `start`) whose first report is `Winlogon`.
    #[test]
    fn an_attach_on_winlogon_offers_nothing() {
        let mut b = bridge("Default", Ok(1));
        copied(&mut b, "secret");
        switch(&b, "Winlogon");
        b.ask.desktops.restart();
        switch(&b, "Winlogon");
        b.poll(Duration::ZERO);
        assert!(out(&mut b).is_empty());
        assert_eq!(b.board.opens, 0);
    }

    /// A read that fails, or an empty name, is not `Default`, though the last name was: nothing crosses.
    #[test]
    fn a_failed_read_of_the_desktop_lets_nothing_cross() {
        for name in [None, Some("")] {
            let b = bridge("Default", Ok(1));
            unseen(&b, name);
            nothing_crosses(b);
        }
        // A follower's failed read alone: its kind is `Other` until a read gives a name.
        let b = bridge("Default", Ok(1));
        for name in [Err(Code::Win32(5)), Ok("")] {
            b.ask.desktops.on_name(Ok("Default"));
            b.ask.desktops.on_name(name);
            assert_eq!(b.ask.desktops.kind(), Kind::Other, "{name:?}");
        }
    }

    /// Changed to `Winlogon` after the report, before the press, and no follower has stepped: no press.
    #[test]
    fn a_switch_unseen_by_the_followers_presses_nothing() {
        let mut b = bridge("Default", Ok(1));
        let keys = pressed_after(&mut b, "typed", |b| unseen(b, Some("Winlogon")));
        assert!(keys.is_empty(), "{keys:?}");
    }

    #[test]
    fn the_kind_is_other_before_any_read_and_after_an_attach() {
        let desktops = Desktops::default();
        assert_eq!(desktops.kind(), Kind::Other);
        desktops.on_name(Ok("Default"));
        assert_eq!(desktops.kind(), Kind::Default);
        desktops.restart();
        assert_eq!(desktops.kind(), Kind::Other);
    }

    /// The report goes at the switch, not at the press or the 2 s.
    #[test]
    fn a_switch_reports_the_waiting_paste_not_owned_at_once() {
        let mut b = bridge("Default", Ok(1));
        assert_eq!(paste(&mut b, b"typed"), Some(true));
        assert!(b.ended().is_none(), "nothing ended yet");
        switch(&b, "Winlogon");
        let report = b.ended().map(|p| (p.id, p.owned));
        assert_eq!(report, Some((1, false)));
        assert!(b.ended().is_none(), "once");
    }
}
