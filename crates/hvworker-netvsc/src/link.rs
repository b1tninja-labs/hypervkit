use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use super::{MAX_INJECT_FRAME, MAX_INJECT_QUEUE, MIN_FRAME, SharedSink};

#[cfg(doc)]
use super::NetvscStats;

/// Why [`NetvscLink::inject_frame`] refused a frame.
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
    /// Bumped by every [`NetvscLink::pop_injected`]: a frame the responder read before it is no longer the front.
    epoch: u64,
    /// Frames removed from the queue, by the responder or by [`NetvscLink::pop_injected`]; `queued` is
    /// `popped` plus the frames still waiting.
    popped: u64,
}

/// The two ends a test or a host needs besides the responder itself: the sink the guest's frames reach and the queue
/// of frames to deliver to the guest. Cloneable; every clone sees the same state.
#[derive(Clone, Debug, Default)]
pub struct NetvscLink {
    pub(super) sink: SharedSink,
    inbound: Arc<Mutex<Inbound>>,
}

impl NetvscLink {
    /// A link with an empty sink and queue.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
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
    /// [`InjectRefused`], counted in [`NetvscStats`], if the frame is under [`MIN_FRAME`] or over [`MAX_INJECT_FRAME`]
    /// bytes or [`MAX_INJECT_QUEUE`] frames already wait.
    pub fn inject_frame(&self, frame: &[u8]) -> Result<(), InjectRefused> {
        let mut q = self
            .inbound
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if frame.len() < MIN_FRAME || frame.len() > MAX_INJECT_FRAME {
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

    /// Frames removed from the queue so far, by the responder and by [`NetvscLink::pop_injected`]. For
    /// reconciliation: frames accepted by `inject_frame` equal `popped` plus [`NetvscLink::queue_len`].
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

    /// Remove the front frame if no [`NetvscLink::pop_injected`] ran since `front` returned `epoch`. `false`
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
