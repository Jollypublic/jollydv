use super::*;
use std::cell::RefCell;
use std::rc::Rc;

use jdv_platform_win::clipboard::FakeClipboard;
use jdv_platform_win::clipboard_text::OPENS;
use jdv_platform_win::desktop::Rights;
use jdv_platform_win::lock_plan::Console;
use jdv_platform_win::probe::Code;
use jdv_platform_win::session_state::FakeSessionState;
use jdv_proto::control::ClipboardOffer;
use jdv_proto::input::WheelMode;
use jdv_proto::message_type::CLIPBOARD_OFFER;

use crate::agent_loop::{Agent, InputDesktops};
use crate::clipboard_bridge::tests::{data, marked, offer, request};
use crate::linux::input::{Injector, Res};
use crate::windows::main::tests::Still;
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
    assert!(b.feeds_loop(&tx));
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
    assert!(
        out(&mut b).iter().all(|o| o.0 != CLIPBOARD_OFFER),
        "not offered"
    );
}

#[test]
fn a_copy_is_offered_exactly_once() {
    let mut b = bridge("Default", Ok(1));
    copied(&mut b, "copied\nhere");
    let (to_bridge, from_bridge, _pasted) = spawn_with(b);
    let next = |ms| from_bridge.recv_timeout(Duration::from_millis(ms));
    let got = next(5_000).expect("an offer");
    let o = ClipboardOffer::decode(&got.1).unwrap();
    assert_eq!((got.0, o.size), (CLIPBOARD_OFFER, 11));
    to_bridge.send(request(o.id)).unwrap();
    let got = next(5_000).expect("its data");
    let d = ClipboardData::decode(&got.1).unwrap();
    assert_eq!(
        (got.0, d.last, &d.data.0[..]),
        (CLIPBOARD_DATA, true, &b"copied\nhere"[..])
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
    let id = ClipboardOffer::decode(&out(&mut b)[0].1).unwrap().id;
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
    assert_eq!(out(&mut b)[0].0, CLIPBOARD_OFFER);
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
