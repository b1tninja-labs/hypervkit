use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use super::{MAX_INJECT_FRAME, MAX_INJECT_QUEUE, SharedSink};
use hypervkit_netvsc_protocol::MIN_FRAME;

#[cfg(doc)]
use super::NetVspStats;

/// Why [`NetVspLink::inject_frame`] refused a frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InjectRefused {
    /// Under [`MIN_FRAME`] bytes.
    TooShort,
    /// Over [`MAX_INJECT_FRAME`] bytes.
    TooLong,
    /// [`MAX_INJECT_QUEUE`] frames are already waiting.
    QueueFull,
}

#[derive(Debug, Default)]
struct Inbound {
    frames: VecDeque<Vec<u8>>,
    queued: u64,
    refused_full: u64,
    refused_size: u64,
    /// Bumped by every [`NetVspLink::pop_injected`]: a frame the responder read before it is no longer the front.
    epoch: u64,
    /// Frames removed from the queue, by the responder or by [`NetVspLink::pop_injected`]; `queued` is
    /// `popped` plus the frames still waiting.
    popped: u64,
    /// The media state the host wants the guest told about and has not yet published: `Some(true)` up. Latest wins.
    media: Option<bool>,
    media_requested: u64,
    media_superseded: u64,
    /// The longest frame `inject_frame` takes; set by the responder's profile (0 until then means `MAX_INJECT_FRAME`).
    max_frame: usize,
}

/// The two ends a test or a host needs besides the responder itself: the sink the guest's frames reach and the queue
/// of frames to deliver to the guest. Cloneable; every clone sees the same state.
#[derive(Clone, Debug, Default)]
pub struct NetVspLink {
    pub(super) sink: SharedSink,
    inbound: Arc<Mutex<Inbound>>,
}

impl NetVspLink {
    /// A link with an empty sink and queue.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the longest frame `inject_frame` takes (the profile's limit).
    pub(super) fn set_max_frame(&self, n: usize) {
        self.inbound
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .max_frame = n;
    }

    /// The default sink, for [`SharedSink::snapshot`].
    #[must_use]
    pub fn sink(&self) -> &SharedSink {
        &self.sink
    }

    /// Queues one Ethernet frame (no FCS) for delivery to the guest; the responder publishes it at the next poll that
    /// finds a receive section free.
    ///
    /// # Errors
    /// [`InjectRefused`], counted in [`NetVspStats`], if the frame is under [`MIN_FRAME`] or over [`MAX_INJECT_FRAME`]
    /// bytes (or [`crate::MAX_INJECT_FRAME_WINDOWS`] under the Windows profile) or [`MAX_INJECT_QUEUE`] frames already wait.
    pub fn inject_frame(&self, frame: &[u8]) -> Result<(), InjectRefused> {
        let mut q = self
            .inbound
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let max = if q.max_frame == 0 {
            MAX_INJECT_FRAME
        } else {
            q.max_frame
        };
        if frame.len() < MIN_FRAME || frame.len() > max {
            q.refused_size = q.refused_size.saturating_add(1);
            return Err(if frame.len() < MIN_FRAME {
                InjectRefused::TooShort
            } else {
                InjectRefused::TooLong
            });
        }
        if q.frames.len() >= MAX_INJECT_QUEUE {
            q.refused_full = q.refused_full.saturating_add(1);
            return Err(InjectRefused::QueueFull);
        }
        q.frames.push_back(frame.to_vec());
        q.queued = q.queued.saturating_add(1);
        Ok(())
    }

    /// Asks for a media-state indication to be sent to the guest: `up` is a media connect, `!up` a media disconnect.
    /// Only a [`NetProfile::WindowsShaped`](crate::NetProfile) responder publishes it (at the next poll that finds a
    /// receive section free, before any queued frame); under the other profile it is discarded and counted in
    /// [`NetVspStats::media_refused_profile`]. One request is held: a second one before the first was published
    /// replaces it (counted in [`NetVspStats::media_superseded`] if the state differs), so the guest is told the latest
    /// state.
    pub fn set_link(&self, up: bool) {
        let mut q = self
            .inbound
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        q.media_requested = q.media_requested.saturating_add(1);
        if q.media.is_some_and(|old| old != up) {
            q.media_superseded = q.media_superseded.saturating_add(1);
        }
        q.media = Some(up);
    }

    /// The media state asked for and not yet published, if any.
    #[must_use]
    pub fn pending_media(&self) -> Option<bool> {
        self.inbound
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .media
    }

    /// Forgets the pending media request if it is still `up` (a newer, different request stays). `true` if it was
    /// forgotten.
    pub(super) fn clear_media(&self, up: bool) -> bool {
        let mut q = self
            .inbound
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if q.media == Some(up) {
            q.media = None;
            true
        } else {
            false
        }
    }

    pub(super) fn media_counters(&self) -> (u64, u64) {
        let q = self
            .inbound
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        (q.media_requested, q.media_superseded)
    }

    /// Frames waiting for a section.
    #[must_use]
    pub fn queue_len(&self) -> usize {
        self.inbound
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .frames
            .len()
    }

    /// Takes back the oldest frame still waiting for the guest. For a host that resets a session, or a test that
    /// stands in for the guest; the responder uses the same queue, so a frame taken here is never delivered.
    #[must_use]
    pub fn pop_injected(&self) -> Option<Vec<u8>> {
        let mut q = self
            .inbound
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        q.epoch = q.epoch.wrapping_add(1);
        let f = q.frames.pop_front();
        q.popped = q.popped.saturating_add(u64::from(f.is_some()));
        f
    }

    /// Frames removed from the queue so far, by the responder and by [`NetVspLink::pop_injected`]. For
    /// reconciliation: frames accepted by `inject_frame` equal `popped` plus [`NetVspLink::queue_len`].
    #[must_use]
    pub fn popped(&self) -> u64 {
        self.inbound
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .popped
    }

    /// The oldest waiting frame and the epoch it was read at; pass the epoch to `pop_claimed`.
    pub(super) fn front(&self) -> Option<(Vec<u8>, u64)> {
        let q = self
            .inbound
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        q.frames.front().cloned().map(|f| (f, q.epoch))
    }

    /// Remove the front frame if no [`NetVspLink::pop_injected`] ran since `front` returned `epoch`. `false`
    /// means a reset took the frame (and possibly more) meanwhile: the caller must discard its copy, and the
    /// frame now at the front, which it never read, stays queued.
    pub(super) fn pop_claimed(&self, epoch: u64) -> bool {
        let mut q = self
            .inbound
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if q.epoch != epoch || q.frames.pop_front().is_none() {
            return false;
        }
        q.popped = q.popped.saturating_add(1);
        true
    }

    pub(super) fn counters(&self) -> (u64, u64, u64) {
        let q = self
            .inbound
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        (q.queued, q.refused_full, q.refused_size)
    }
}
