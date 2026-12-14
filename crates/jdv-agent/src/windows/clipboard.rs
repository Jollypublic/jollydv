//! The clipboard bridge on Windows (ADR-004 Amendments 1 and 2): clipboard_bridge's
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

use jdv_platform_win::clipboard::{ClipError, Clipboard};
use jdv_platform_win::clipboard_gate::{At, Gate, Update};
use jdv_platform_win::clipboard_text::{from_clipboard, to_clipboard};
use jdv_platform_win::desktop::Desktop;
use jdv_platform_win::followed_desktops::kind_of;
use jdv_platform_win::lock_plan::LockState;
use jdv_platform_win::sas_plan::Kind;
use jdv_platform_win::session_state::SessionState;
use jdv_proto::control::{ClipboardData, Control};
use jdv_proto::message_type::CLIPBOARD_DATA;

use crate::clipboard_bridge::{Clip, DEPTH, Link, Out, POLL, Pasted, REPORTS};
use crate::io::Message;
use crate::windows::source::Desktops;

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

    /// One message from jdvd, and a marked chunk's report. Every `clipboard_data` asks the gate's `on_data`, and an offer
    /// or a request whether anything crosses: when not, nothing is taken and a paste is "not owned"; a
    /// transfer's complete text is placed with `write`, which takes ownership, once asked again just before it.
    fn on_jdvd(&mut self, m: &Message) -> Option<Pasted> {
        let at = self.ask.at();
        let open = if m.ty.id == CLIPBOARD_DATA {
            let d = ClipboardData::decode(&m.body).ok();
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
            .deliver(m, |text| ask.at().crosses() && places(board, text))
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
    fn feeds_loop(&mut self, outbox: &SyncSender<Out>) -> bool {
        if self.clip.serving() && !self.ask.at().crosses() {
            self.clip.refuse(None);
        }
        self.clip.feeds_loop(outbox)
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
            if !self.feeds_loop(outbox) {
                return;
            }
        }
    }
}

/// Places the client's text: refused when it is not UTF-8 or holds a NUL, and "not owned" when every
/// open the platform's `Retry` allows failed. True once the agent owns the clipboard with it.
fn places(board: &mut impl Clipboard, text: &[u8]) -> bool {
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
    use jdv_platform_win::clipboard::Win32Clipboard;
    use jdv_platform_win::console_query::{ConsoleQuery, Win32Console};
    use jdv_platform_win::{desktop::Win32Desktop, session_state::Win32SessionState};
    let session = Win32Console.session_of(std::process::id());
    let session = session.map_err(|e| format!("the agent's session: {e}"))?;
    let board = Win32Clipboard::start().map_err(|e| format!("the clipboard thread: {e:?}"))?;
    let ask = Ask::new(desktops, Win32Desktop, Win32SessionState, session);
    let press = Arc::clone(&ask);
    let press: Press = Box::new(move || press.before_press());
    Ok((spawn_with(WinClip::new(board, ask)), press))
}

#[cfg(test)]
mod tests;
