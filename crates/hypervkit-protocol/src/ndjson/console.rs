//! Console output kept for replay and handed to viewers.
//!
//! One ring of [`MAX_SCROLLBACK`] bytes serves every viewer: a viewer is a position in the stream, so its queue
//! costs no memory of its own. A viewer that leaves more than [`MAX_VIEWER_QUEUE`] bytes of live output unread is
//! dropped, so a stalled reader never holds up the machine. Replay is not part of that queue; replay bytes that the
//! ring overwrites before they are read are skipped and counted.

use std::collections::VecDeque;

use crate::ndjson::limits::{MAX_SCROLLBACK, MAX_VIEWER_QUEUE, MAX_VIEWERS, bump};

/// Saturating counts of what was lost or refused.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ConsoleCounters {
    /// Bytes that have left the scrollback ring.
    pub scrollback_dropped: u64,
    /// Attaches refused because [`MAX_VIEWERS`] were attached.
    pub viewers_refused: u64,
    /// Viewers dropped for not reading.
    pub viewers_dropped: u64,
    /// Bytes a viewer asked for or was owed and will not get.
    pub viewer_bytes_dropped: u64,
}

#[derive(Debug)]
struct Viewer {
    id: u64,
    /// Stream offset of the next byte to hand out.
    cursor: u64,
    /// Offset where live output began for this viewer.
    live_from: u64,
}

/// The result of an attach.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Attached {
    /// The viewer's number; never reused.
    pub viewer: u64,
    /// Scrollback bytes it will receive first.
    pub replayed: u64,
    /// Earlier bytes of the stream it will not receive.
    pub dropped_before: u64,
}

/// The ring and its viewers.
#[derive(Debug, Default)]
pub struct Console {
    ring: VecDeque<u8>,
    /// Bytes ever written.
    total: u64,
    viewers: Vec<Viewer>,
    last_id: u64,
    pub(crate) counters: ConsoleCounters,
}

impl Console {
    /// The counts.
    #[must_use]
    pub fn counters(&self) -> ConsoleCounters {
        self.counters
    }

    /// Add a viewer, or `None` when [`MAX_VIEWERS`] are attached.
    pub fn attach(&mut self, replay: bool, max_replay: Option<u64>) -> Option<Attached> {
        if self.viewers.len() >= MAX_VIEWERS {
            bump(&mut self.counters.viewers_refused, 1);
            return None;
        }
        let replayed = if replay {
            (self.ring.len() as u64).min(max_replay.unwrap_or(u64::MAX))
        } else {
            0
        };
        self.last_id = self.last_id.saturating_add(1);
        self.viewers.push(Viewer {
            id: self.last_id,
            cursor: self.total - replayed,
            live_from: self.total,
        });
        Some(Attached {
            viewer: self.last_id,
            replayed,
            dropped_before: self.total - replayed,
        })
    }

    /// Remove a viewer; false when there is none by that number.
    pub fn detach(&mut self, viewer: u64) -> bool {
        let before = self.viewers.len();
        self.viewers.retain(|v| v.id != viewer);
        self.viewers.len() != before
    }

    /// Add output, returning the viewers it caused to be dropped.
    pub fn write(&mut self, bytes: &[u8]) -> Vec<u64> {
        self.total = self.total.saturating_add(bytes.len() as u64);
        let keep = &bytes[bytes.len().saturating_sub(MAX_SCROLLBACK)..];
        let over = (self.ring.len() + keep.len()).saturating_sub(MAX_SCROLLBACK);
        self.ring.drain(..over);
        self.ring.extend(keep);
        bump(
            &mut self.counters.scrollback_dropped,
            (over + bytes.len() - keep.len()) as u64,
        );
        let total = self.total;
        let counters = &mut self.counters;
        let mut gone = Vec::new();
        self.viewers.retain(|v| {
            if total - v.cursor.max(v.live_from) <= MAX_VIEWER_QUEUE as u64 {
                return true;
            }
            bump(&mut counters.viewers_dropped, 1);
            bump(&mut counters.viewer_bytes_dropped, total - v.cursor);
            gone.push(v.id);
            false
        });
        gone
    }

    /// Take up to `max` bytes owed to a viewer, or `None` when it is not attached.
    pub fn read(&mut self, viewer: u64, max: usize) -> Option<Vec<u8>> {
        let start = self.total - self.ring.len() as u64;
        let v = self.viewers.iter_mut().find(|v| v.id == viewer)?;
        if v.cursor < start {
            bump(&mut self.counters.viewer_bytes_dropped, start - v.cursor);
            v.cursor = start;
        }
        // At most the ring's length, so it fits.
        let from = usize::try_from(v.cursor - start).unwrap_or(self.ring.len());
        let out: Vec<u8> = self.ring.range(from..).take(max).copied().collect();
        v.cursor += out.len() as u64;
        Some(out)
    }
}
