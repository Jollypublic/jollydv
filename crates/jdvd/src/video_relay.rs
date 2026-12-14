//! The agent's `video_frame`s and the client's `keyframe_request`s (spec/local-channel.md §2–§3).
//! Every agent frame is checked here, dropped or not: `frame_seq` first, then,
//! within an open epoch, the monitor, its regions, `region_count` and the epoch's codec, each
//! failure fatal (§2) and returned for `attach`'s fatal path. A monitor's frames are dropped until
//! its first keyframe of the epoch; the rest go to the client's `send_video`. A client's
//! `keyframe_request` becomes `local_keyframe_request` (0x7F04), at most one outstanding per monitor.

use std::collections::VecDeque;

use jdv_proto::control::{Control, KeyframeRequest as ClientRequest};
use jdv_proto::geometry::Region;
use jdv_proto::local_channel::{LocalKeyframeRequest, ReportedMonitor};
use jdv_proto::media::{Codec, VideoFrame};
use jdv_proto::{channel, local_channel, message_type};
use jdv_transport::ServerConnection;
use jdv_transport::slots::SendVideo;

use crate::agent_relay::ChannelError;

/// §3's `region_count` limit.
const MAX_REGIONS: usize = 256;

/// The session's video state, kept by the `AgentChannel` across attaches.
#[derive(Debug, Default)]
pub struct Video {
    /// The last frame received, dropped or not: its `frame_seq` and `monitor_id`.
    last: Option<(u64, u16)>,
    /// The epoch's codec, from its `start`.
    codec: Option<Codec>,
    /// Monitors that have had their first keyframe of the epoch.
    keyed: Vec<u16>,
    /// Monitors with a `keyframe_request` outstanding.
    outstanding: Vec<u16>,
    /// Outstanding requests for dropped keyframes, sent at the next `backpressure` drained.
    deferred: Vec<u16>,
    /// Requests `on_frame` made, for `take_requests`.
    ready: Vec<Vec<u8>>,
    /// The last [`ACK_WINDOW`] frames `send_video` took in this epoch, and whether each was acked
    /// by the client. `frame_seq` only grows, so it is sorted.
    sent: VecDeque<(u64, bool)>,
}

/// A client's `frame_ack` is relayed only for one of the last this many frames sent.
const ACK_WINDOW: usize = 256;

impl Video {
    /// A `start` with `codec`: every monitor waits for a keyframe and every request ends.
    pub fn start(&mut self, codec: Codec) {
        self.codec = Some(codec);
        self.keyed.clear();
        self.outstanding.clear();
        self.deferred.clear();
        self.ready.clear();
        self.sent.clear();
    }

    /// Checks one agent `video_frame` body against `monitors` (the latest layout); `open` is
    /// whether an epoch is open. An accepted frame is offered to `client` if its monitor is as in
    /// `written`, the client's layout; otherwise it is dropped until the barrier writes the latest.
    /// Returns what `send_video` did with it, for `stats`, or `None` if it wasn't offered.
    pub fn on_frame<C: ServerConnection>(
        &mut self,
        body: &[u8],
        open: bool,
        monitors: &[ReportedMonitor],
        written: &[ReportedMonitor],
        client: &C,
    ) -> Result<Option<SendVideo>, ChannelError> {
        let f = VideoFrame::decode(body).map_err(|_| ChannelError::Body)?;
        if self.last.is_some_and(|(s, _)| f.frame_seq <= s) {
            return Err(ChannelError::Video("frame_seq"));
        }
        // Outside an open epoch a frame is dropped silently, its monitor unchecked (§2).
        let find = || monitors.iter().find(|m| m.id == f.monitor_id);
        let m = if open {
            Some(find().ok_or(ChannelError::Video("monitor_id"))?)
        } else {
            None
        };
        self.last = Some((f.frame_seq, f.monitor_id));
        let Some(m) = m else {
            return Ok(None);
        };
        if f.regions.len() > MAX_REGIONS {
            return Err(ChannelError::Video("region_count"));
        }
        if !f.regions.iter().all(|r| Region::fits_within(r, m.w, m.h)) {
            return Err(ChannelError::Video("region"));
        }
        if Some(f.codec) != self.codec {
            return Err(ChannelError::Video("codec"));
        }
        if !written.contains(m) {
            // Its layout waits for the window; the barrier asks again for a keyframe.
            self.keyed.retain(|&id| id != f.monitor_id);
            let ends = |&id: &u16| !f.keyframe || id != f.monitor_id;
            self.outstanding.retain(ends);
            self.deferred.retain(ends);
            return Ok(None);
        }
        if f.keyframe {
            self.outstanding.retain(|&id| id != f.monitor_id);
            self.deferred.retain(|&id| id != f.monitor_id);
            if !self.keyed.contains(&f.monitor_id) {
                self.keyed.push(f.monitor_id);
            }
        } else if !self.keyed.contains(&f.monitor_id) {
            return Ok(None); // until its first keyframe of the epoch: dropped silently (§2)
        }
        let sent = client
            .send_video(local_channel::encode_message(
                message_type::VIDEO_FRAME,
                channel::VIDEO,
                false,
                body,
            ))
            .ok();
        if matches!(sent, Some(SendVideo::Sent | SendVideo::Replaced)) {
            if self.sent.len() == ACK_WINDOW {
                self.sent.pop_front();
            }
            self.sent.push_back((f.frame_seq, false));
        }
        // `Full` is an overflow (§2): a later non-keyframe of a dropped run finds its request
        // outstanding and sends nothing. A dropped keyframe's request waits for `drained`.
        if sent == Some(SendVideo::Full) {
            if f.keyframe {
                if !self.outstanding.contains(&f.monitor_id) {
                    self.outstanding.push(f.monitor_id);
                    self.deferred.push(f.monitor_id);
                }
            } else {
                let r = self.request_keyframe(f.monitor_id);
                self.ready.extend(r);
            }
        }
        Ok(sent)
    }

    /// A client `keyframe_request` body: the `local_keyframe_request` to queue for the agent, or
    /// `None` when it doesn't decode, names a monitor not in `monitors`, or one is outstanding.
    pub fn on_client_request(
        &mut self,
        body: &[u8],
        monitors: &[ReportedMonitor],
    ) -> Option<Vec<u8>> {
        let r = ClientRequest::decode(body).ok()?;
        let id = u16::try_from(r.monitor_id).ok()?;
        if !monitors.iter().any(|m| m.id == id) {
            return None;
        }
        self.request_keyframe(id)
    }

    /// A client's `frame_ack` for `frame_seq`: true, once, if it is one of the last
    /// [`ACK_WINDOW`] frames sent in this epoch. Any other ack is to be dropped silently.
    pub fn on_ack(&mut self, frame_seq: u64) -> bool {
        match self.sent.binary_search_by_key(&frame_seq, |&(s, _)| s) {
            Ok(i) => !std::mem::replace(&mut self.sent[i].1, true),
            Err(_) => false,
        }
    }

    /// The last frame received, dropped or not: `(frame_seq, monitor_id)`.
    pub fn last(&self) -> Option<(u64, u16)> {
        self.last
    }

    /// The epoch's codec, from the last `start`.
    pub fn codec(&self) -> Option<Codec> {
        self.codec
    }

    /// The requests deferred after dropped keyframes, to send at a `backpressure` drained.
    pub fn on_drained(&mut self) -> Vec<Vec<u8>> {
        let ids = std::mem::take(&mut self.deferred);
        let request = |id: u16| {
            let body = LocalKeyframeRequest { monitor_id: id }.encode();
            local_channel::encode_message(
                local_channel::message_type::LOCAL_KEYFRAME_REQUEST,
                0,
                false,
                &body,
            )
        };
        ids.into_iter().map(request).collect()
    }

    /// The requests the last `on_frame`s made for non-keyframe overflows.
    pub fn take_requests(&mut self) -> Vec<Vec<u8>> {
        std::mem::take(&mut self.ready)
    }

    /// A `local_keyframe_request` for `id`, or `None` if one is outstanding (coalesced).
    pub fn request_keyframe(&mut self, id: u16) -> Option<Vec<u8>> {
        if self.outstanding.contains(&id) {
            return None;
        }
        self.outstanding.push(id);
        let body = LocalKeyframeRequest { monitor_id: id }.encode();
        Some(local_channel::encode_message(
            local_channel::message_type::LOCAL_KEYFRAME_REQUEST,
            0,
            false,
            &body,
        ))
    }
}

#[cfg(test)]
mod tests;
