//! The two bounded logs the monitor keeps for a report: the VMBus and IC log, and the probe log.

use super::MAX_VMBUS_LOG_LINES;
use hypervkit_vmbus::probe::{
    MAX_PROBE_BYTES, MAX_PROBE_EVENTS, MAX_PROBE_PACKETS, ProbeEvent, ProbeRecord,
};

/// The VMBus and IC log of a run: at most [`MAX_VMBUS_LOG_LINES`] lines, the last of them a note that the log is full,
/// and a count of the lines past that. Guest actions cause lines, so the bound is on the host's side.
#[derive(Debug, Default)]
pub(crate) struct VmbusLog {
    pub(crate) lines: Vec<String>,
    pub(crate) dropped: u64,
}

impl VmbusLog {
    pub(crate) fn push(&mut self, line: String) {
        if self.lines.len() + 1 < MAX_VMBUS_LOG_LINES {
            self.lines.push(line);
            return;
        }
        if self.lines.len() + 1 == MAX_VMBUS_LOG_LINES {
            self.lines.push(format!(
                "vmbus log full at {MAX_VMBUS_LOG_LINES} lines; later lines are counted, not kept"
            ));
        }
        self.dropped += 1;
    }
}

impl std::ops::Deref for VmbusLog {
    type Target = [String];

    fn deref(&self) -> &[String] {
        &self.lines
    }
}

/// The probe records of a run, capped across the whole run.
#[derive(Debug, Default)]
pub(crate) struct ProbeLog {
    pub(crate) records: Vec<ProbeRecord>,
    packets: usize,
    events: usize,
    bytes: usize,
    pub(crate) dropped: u64,
}

impl ProbeLog {
    /// The bytes a record holds beyond its fixed fields, as the probe counts them.
    fn cost(event: &ProbeEvent) -> usize {
        match event {
            ProbeEvent::Opened { user_data, .. } => user_data.len(),
            ProbeEvent::Packet(packet) => packet.bytes.len(),
            ProbeEvent::Stalled { bytes, .. } => bytes.len(),
            ProbeEvent::Reply { reply, .. } => reply.payload.len(),
            ProbeEvent::Closed | ProbeEvent::Gpadl { .. } => 0,
        }
    }

    pub(crate) fn push(&mut self, record: ProbeRecord) {
        let cost = Self::cost(&record.event);
        let is_packet = matches!(record.event, ProbeEvent::Packet(_));
        let room = if is_packet {
            self.packets < MAX_PROBE_PACKETS
        } else {
            self.events < MAX_PROBE_EVENTS
        } && self.bytes.saturating_add(cost) <= MAX_PROBE_BYTES;
        if !room {
            self.dropped += 1;
            return;
        }
        self.bytes += cost;
        if is_packet {
            self.packets += 1;
        } else {
            self.events += 1;
        }
        self.records.push(record);
    }
}
