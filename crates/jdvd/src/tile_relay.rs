//! The agent's `tile`s and the client's `tile_ack`s (spec/local-channel.md §2–§3).
//! Every tile is checked, dropped or not (the body, `tile_seq`, `frame_seq`; within an open epoch
//! the monitor and rectangle too), each failure fatal. Tiles of dropped or too old frames are
//! dropped silently. The rest go to the client's 1 MiB tile slots on channel 2; one that doesn't
//! fit, or whose monitor's layout the client hasn't taken yet, becomes the pending `tile_dropped`.
//! When the layout barrier purges a monitor, the highest tile sent unacked becomes pending.

use std::collections::VecDeque;

use jdv_proto::control::{Control, TileAck};
use jdv_proto::geometry::Region;
use jdv_proto::local_channel::ReportedMonitor;
use jdv_proto::tiles::Tile;
use jdv_proto::{channel, local_channel, message_type};
use jdv_transport::{ServerConnection, TransportError};

use crate::agent_relay::ChannelError;

/// The last this many frames received keep a sent bit, and tiles sent an acked bit (§2).
const WINDOW: usize = 256;

/// The session's tile state, kept by the `AgentChannel` across attaches.
#[derive(Debug, Default)]
pub struct Tiles {
    /// The last `tile_seq` received, dropped or not.
    last_seq: Option<u64>,
    /// The last [`WINDOW`] frames received and whether `send_video` took each (sorted).
    frames: VecDeque<(u64, bool)>,
    /// Per monitor, the last frame `send_video` took (at most one unsent frame each).
    taken: Vec<(u16, u64)>,
    /// The last [`WINDOW`] tiles sent in this epoch and whether each was acked.
    sent: VecDeque<(u64, bool)>,
    /// The tiles that left `sent` unacked in this epoch: acks for them still count.
    late: u64,
    /// The highest dropped `tile_seq` not yet reported to the agent.
    pending: Option<u64>,
}

fn push(w: &mut VecDeque<(u64, bool)>, seq: u64, bit: bool) {
    if w.len() == WINDOW {
        w.pop_front();
    }
    w.push_back((seq, bit));
}

impl Tiles {
    /// The last `tile_seq` received, dropped or not.
    pub fn last_seq(&self) -> Option<u64> {
        self.last_seq
    }

    /// A `start`: the last client's tiles can't be acked, and no frame it was sent counts.
    pub fn start(&mut self) {
        self.sent.clear();
        self.late = 0;
        self.taken.clear();
        self.frames.iter_mut().for_each(|f| f.1 = false);
    }

    /// A `video_frame` of `monitor` received, whether the client's `send_video` took it, and
    /// whether it replaced the monitor's unsent frame (which jdvd then dropped).
    pub fn on_frame(&mut self, frame_seq: u64, monitor: u16, sent: bool, replaced: bool) {
        if replaced {
            self.untake(monitor);
        }
        if sent {
            self.taken.retain(|t| t.0 != monitor);
            self.taken.push((monitor, frame_seq));
        }
        push(&mut self.frames, frame_seq, sent);
    }

    /// The layout barrier purged the monitor's queued media (`discard_monitor`): its last taken
    /// frame's tiles are dropped from now on, and the highest tile sent unacked becomes pending so
    /// the agent refines it again. `sent` has no monitors, so this may over-report.
    pub fn discard(&mut self, monitor: u16) {
        self.untake(monitor);
        if let Some(&(seq, _)) = self.sent.iter().rev().find(|s| !s.1) {
            self.pending = self.pending.max(Some(seq));
        }
    }

    /// The monitor's last taken frame may be unsent or stale: its tiles are dropped from now on.
    fn untake(&mut self, monitor: u16) {
        let Some(i) = self.taken.iter().position(|t| t.0 == monitor) else {
            return;
        };
        let seq = self.taken.remove(i).1;
        if let Ok(i) = self.frames.binary_search_by_key(&seq, |f| f.0) {
            self.frames[i].1 = false;
        }
    }

    /// Whether the tiles of `frame_seq` are dropped: jdvd dropped that frame, or it is older
    /// than the window. A `frame_seq` that never came as a frame (tiles only) passes.
    fn frame_dropped(&self, frame_seq: u64) -> bool {
        let found = self.frames.binary_search_by_key(&frame_seq, |f| f.0);
        let old = self.frames.len() == WINDOW && self.frames[0].0 > frame_seq;
        old || found.is_ok_and(|i| !self.frames[i].1)
    }

    /// Checks one agent `tile` body against the last `frame_seq` received, the latest layout and
    /// the client's (`written`); returns whether it went into `client`'s tile queue.
    pub fn on_tile<C: ServerConnection>(
        &mut self,
        body: &[u8],
        open: bool,
        last_frame: Option<u64>,
        monitors: &[ReportedMonitor],
        written: &[ReportedMonitor],
        client: &C,
    ) -> Result<bool, ChannelError> {
        let t = Tile::decode(body).map_err(|_| ChannelError::Body)?;
        if self.last_seq.is_some_and(|s| t.tile_seq <= s) {
            return Err(ChannelError::Tile("tile_seq"));
        }
        self.last_seq = Some(t.tile_seq);
        if last_frame.is_none_or(|f| t.frame_seq > f) {
            return Err(ChannelError::Tile("frame_seq"));
        }
        if !open {
            return Ok(false); // outside an open epoch: dropped silently (§2)
        }
        let m = monitors
            .iter()
            .find(|m| m.id == t.monitor_id)
            .ok_or(ChannelError::Tile("monitor_id"))?;
        let rect = Region {
            x: t.x,
            y: t.y,
            w: t.w,
            h: t.h,
        };
        if !rect.fits_within(m.w, m.h) {
            return Err(ChannelError::Tile("rect"));
        }
        if self.frame_dropped(t.frame_seq) {
            return Ok(false);
        }
        if !written.contains(m) {
            // The client hasn't taken this monitor's layout yet (it waits for the rate): the tile
            // is reported as an overflow is, since the barrier's keyframe won't refine it.
            self.pending = Some(t.tile_seq);
            return Ok(false);
        }
        let r = client.send(local_channel::encode_message(
            message_type::TILE,
            channel::TILES,
            false,
            body,
        ));
        match r {
            Ok(_) => {
                if self.sent.len() == WINDOW && !self.sent[0].1 {
                    self.late += 1; // its push evicts an unacked tile
                }
                push(&mut self.sent, t.tile_seq, false);
            }
            Err(TransportError::Full) => self.pending = Some(t.tile_seq), // the highest (§2)
            Err(_) => {}
        }
        Ok(r.is_ok())
    }

    /// A `tile_ack` body: true, once, for one of the last [`WINDOW`] tiles sent in this epoch, and
    /// for one below them while a tile left the window unacked.
    pub fn on_ack(&mut self, body: &[u8]) -> bool {
        let Ok(a) = TileAck::decode(body) else {
            return false;
        };
        if self.late > 0 && self.sent.front().is_some_and(|s| a.tile_seq < s.0) {
            self.late -= 1;
            return true;
        }
        let found = self.sent.binary_search_by_key(&a.tile_seq, |s| s.0);
        found.is_ok_and(|i| !std::mem::replace(&mut self.sent[i].1, true))
    }

    /// The pending `tile_dropped` message, taken once.
    pub fn take_dropped(&mut self) -> Option<Vec<u8>> {
        let seq = self.pending.take()?.to_le_bytes();
        Some(local_channel::encode_message(
            local_channel::message_type::TILE_DROPPED,
            0,
            false,
            &seq,
        ))
    }
}

#[cfg(test)]
pub(crate) mod tests;
