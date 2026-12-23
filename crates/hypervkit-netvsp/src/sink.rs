use std::collections::VecDeque;
use std::fmt;
use std::sync::{Arc, Mutex};

use super::RECENT_FRAMES;
use hypervkit_netvsc_protocol::MIN_FRAME;

#[cfg(doc)]
use hypervkit_netvsc_protocol::MAX_FRAME;

/// What a [`FrameSink`] is told about a frame the guest sent: the two MACs, the EtherType and the length. Never the
/// payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrameSummary {
    /// Destination MAC.
    pub dst: [u8; 6],
    /// Source MAC.
    pub src: [u8; 6],
    /// EtherType, host order (the two bytes at offset 12, big-endian on the wire).
    pub ethertype: u16,
    /// Length of the whole frame in bytes.
    pub len: usize,
}

impl FrameSummary {
    /// The summary of `frame`, `None` if it is under [`MIN_FRAME`] bytes.
    #[must_use]
    pub fn of(frame: &[u8]) -> Option<Self> {
        let header = frame.get(..MIN_FRAME)?;
        Some(Self {
            dst: header[0..6].try_into().ok()?,
            src: header[6..12].try_into().ok()?,
            ethertype: u16::from_be_bytes([header[12], header[13]]),
            len: frame.len(),
        })
    }
}

/// Where the frames the guest sends go. Called with a frame of [`MIN_FRAME`]..=[`MAX_FRAME`] bytes. An implementation
/// must not log the payload; it runs while the poll's responder lock is held, so it must not block.
pub trait FrameSink: Send + fmt::Debug {
    /// One Ethernet frame (no FCS) the guest sent.
    fn on_frame(&mut self, frame: &[u8]);
}

/// The default sink: counts frames and bytes and keeps the [`FrameSummary`] of the last [`RECENT_FRAMES`] frames.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CountingSink {
    /// Frames seen.
    pub frames: u64,
    /// Bytes of those frames.
    pub bytes: u64,
    /// The last [`RECENT_FRAMES`] frames, oldest first.
    pub recent: VecDeque<FrameSummary>,
}

impl FrameSink for CountingSink {
    fn on_frame(&mut self, frame: &[u8]) {
        self.frames = self.frames.saturating_add(1);
        self.bytes = self
            .bytes
            .saturating_add(u64::try_from(frame.len()).unwrap_or(u64::MAX));
        if let Some(summary) = FrameSummary::of(frame) {
            if self.recent.len() >= RECENT_FRAMES {
                self.recent.pop_front();
            }
            self.recent.push_back(summary);
        }
    }
}

/// A [`CountingSink`] that can be read from outside the responder (the probe owns the responder).
#[derive(Clone, Debug, Default)]
pub struct SharedSink(Arc<Mutex<CountingSink>>);

impl SharedSink {
    /// A copy of the sink's state now.
    #[must_use]
    pub fn snapshot(&self) -> CountingSink {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

impl FrameSink for SharedSink {
    fn on_frame(&mut self, frame: &[u8]) {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .on_frame(frame);
    }
}
