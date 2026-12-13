//! The audio relay's per-session state. No I/O and no
//! clock: jdvd passes each event here, with the time in microseconds for the agent's packets, writes
//! `audio_on` to the agent only when [`AudioRelay::client_request`] returns a value, and forwards an
//! agent `audio` body only on [`AudioVerdict::Forward`]. An agent `audio_state` goes through
//! [`AudioRelay::agent_state`], and `stats.audio` is [`AudioRelay::stat`]. A packet before its
//! epoch's `started` goes through [`AudioRelay::agent_audio_early`].

use std::time::Duration;

use crate::audio::Audio;
use crate::control::AudioStat;
use crate::line_throttle::LineThrottle;
use crate::local_channel::AudioState;
use crate::rate_window::RateWindow;

/// The agent's `audio` messages a second; past it, dropped and counted.
pub const AUDIO_PER_SECOND: u32 = 100;

/// The agent's `audio_state` messages a second; past it, dropped without being counted.
pub const STATE_PER_SECOND: u32 = 10;

/// What jdvd does with one agent `audio_state` body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StateVerdict {
    /// Fatal: the field that failed; jdvd ends the agent's session.
    Fatal(&'static str),
    /// Dropped by the rate, uncounted.
    Drop,
    /// Accepted: now the latest report.
    Forward(AudioState),
}

// The old name, kept for its users.
pub use self::StateVerdict as StateOutcome;

/// One second in the monotonic clock's microseconds, as the tests count time.
#[cfg(test)]
const SECOND_US: u64 = 1_000_000;

/// At most one `jdv::audio` drop line a minute per session.
pub const LINE_EVERY_US: u64 = 60_000_000;

/// What jdvd does with one agent `audio` body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AudioVerdict {
    /// Fatal: the field that failed; jdvd ends the agent's session.
    Fatal(&'static str),
    /// Dropped silently.
    Drop,
    /// The body re-encoded: the 18 header bytes rebuilt with the reserved flag bits 0, the payload
    /// as it came.
    Forward(Vec<u8>),
}

// The old name, kept for its users.
pub use self::AudioVerdict as Outcome;

/// One session's audio relay: the host's switch, what the agent can, the epoch, the attached
/// client's wish and the agent's packets.
#[derive(Debug)]
pub struct AudioRelay {
    /// The host's switch.
    enabled: bool,
    /// `ready.audio` lists `opus`.
    can: bool,
    /// Between an `on_start` and the next `on_pause`.
    epoch: bool,
    /// The attached client's wish.
    wish: bool,
    /// The last `audio_seq` seen, kept for the session.
    last_seq: Option<u64>,
    rate: RateWindow<u64>,
    /// The agent's `audio_state` rate.
    state_rate: RateWindow<u64>,
    /// The latest `audio_state` accepted since the last `on_start`.
    state: Option<AudioState>,
    /// `audio` packets dropped by the rate, for `stats.audio_drops`.
    dropped: u64,
    /// `audio` packets dropped by the rate since the last drop line, and when it was.
    drop_lines: LineThrottle<u64>,
}

impl AudioRelay {
    /// A relay for the session; `enabled` is the host's switch.
    pub fn new(enabled: bool) -> Self {
        Self {
            enabled,
            can: false,
            epoch: false,
            wish: false,
            last_seq: None,
            rate: RateWindow::new(AUDIO_PER_SECOND),
            state_rate: RateWindow::new(STATE_PER_SECOND),
            state: None,
            dropped: 0,
            drop_lines: LineThrottle::new(Duration::from_micros(LINE_EVERY_US)),
        }
    }

    /// From `ready`: whether its `audio` lists `opus`.
    pub fn set_agent(&mut self, can: bool) {
        self.can = can;
    }

    /// A `start`: the epoch opens, the agent's audio is off and its last report is forgotten.
    pub fn on_start(&mut self) {
        self.epoch = true;
        self.wish = false;
        self.state = None;
    }

    /// A `pause`: the epoch closes and the agent's audio is off.
    pub fn on_pause(&mut self) {
        self.epoch = false;
        self.wish = false;
    }

    /// A client's `audio_request`: the value for `audio_on`, only when the wish changed and the
    /// agent can. Ignored when the switch is off or outside an open epoch.
    pub fn client_request(&mut self, on: bool) -> Option<bool> {
        if !self.enabled || !self.epoch || self.wish == on {
            return None;
        }
        self.wish = on;
        self.can.then_some(on)
    }

    /// One agent `audio` body at `now_us`.
    pub fn agent_audio(&mut self, body: &[u8], now_us: u64) -> AudioVerdict {
        let a = match self.checked(body) {
            Ok(a) => a,
            Err(fatal) => return fatal,
        };
        // `can` too: an agent that can't was never sent `audio_on` 1, so its audio is off.
        if !self.enabled || !self.epoch || !self.wish || !self.can {
            return AudioVerdict::Drop;
        }
        if self.rate.is_over_cap(now_us) {
            self.dropped = self.dropped.saturating_add(1);
            self.drop_lines.add();
            return AudioVerdict::Drop;
        }
        AudioVerdict::Forward(a.encode())
    }

    /// One agent `audio` body before its epoch's `started`: the body checks alone (`checked`), else
    /// dropped, uncounted and without a place in the rate's second.
    pub fn agent_audio_early(&mut self, body: &[u8]) -> AudioVerdict {
        match self.checked(body) {
            Ok(_) => AudioVerdict::Drop,
            Err(fatal) => fatal,
        }
    }

    /// The body checks: the body decodes and its `audio_seq` increases; kept as the last seen.
    fn checked<'a>(&mut self, body: &'a [u8]) -> Result<Audio<'a>, AudioVerdict> {
        let a = Audio::decode(body).map_err(|_| AudioVerdict::Fatal("audio"))?;
        if self.last_seq.is_some_and(|s| a.audio_seq <= s) {
            return Err(AudioVerdict::Fatal("audio_seq"));
        }
        self.last_seq = Some(a.audio_seq);
        Ok(a)
    }

    /// One agent `audio_state` body at `now_us`: fatal if it doesn't decode, dropped past
    /// [`STATE_PER_SECOND`] in its second, else kept as the latest.
    pub fn agent_state(&mut self, body: &[u8], now_us: u64) -> StateVerdict {
        let Ok(s) = AudioState::decode(body) else {
            return StateVerdict::Fatal("audio_state");
        };
        if self.state_rate.is_over_cap(now_us) {
            return StateVerdict::Drop;
        }
        self.state = Some(s);
        StateVerdict::Forward(s)
    }

    /// `stats.audio`: `Off` with no wish; `None` when the agent can't or last reported no
    /// source; `Shed` when it last reported shed; else `On`.
    pub fn stat(&self) -> AudioStat {
        if !self.wish {
            AudioStat::Off
        } else if !self.can || self.state == Some(AudioState::NoSource) {
            AudioStat::None
        } else if self.state == Some(AudioState::Shed) {
            AudioStat::Shed
        } else {
            AudioStat::On
        }
    }

    /// The `audio` packets dropped by the rate since the last call (part of `stats.audio_drops`).
    pub fn take_dropped(&mut self) -> u64 {
        std::mem::take(&mut self.dropped)
    }

    /// The drop line at `now_us`: the `audio` packets the rate dropped since the last line,
    /// cleared, when there are any and no line was due in the last [`LINE_EVERY_US`].
    pub fn drop_line(&mut self, now_us: u64) -> Option<u64> {
        self.drop_lines.summary(now_us, false)
    }
}

#[cfg(test)]
mod tests;
