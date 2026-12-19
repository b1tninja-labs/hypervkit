//! A pure, in-process learning Ethernet switch.
//!
//! No sockets, no clock, no threads, no partitions. The caller injects a monotonic `now` tick into
//! [`Switch::poll`]; aging and eviction are therefore deterministic. See `README.md` for the bounds table.
//!
//! Data path: [`Switch::send`] validates a frame and copies it once into the ingress queue of a port;
//! [`Switch::poll`] forwards up to [`POLL_BUDGET`] ingress frames, round-robin across ports; the
//! receiver of a port calls [`Switch::take`] to read what was delivered to it.

use std::collections::VecDeque;
use std::sync::Arc;

/// Maximum number of ports on one switch.
pub const MAX_PORTS: usize = 8;
/// Shortest accepted frame: destination, source and `EtherType` (no FCS).
pub const MIN_FRAME: usize = 14;
/// Longest accepted frame: a 9000-byte payload, 14-byte header and one 802.1Q tag with margin.
pub const MAX_FRAME: usize = 9014;
/// Frames per port queue (ingress and egress each).
pub const QUEUE_FRAMES: usize = 256;
/// Bytes per port queue (ingress and egress each).
pub const QUEUE_BYTES: usize = 1024 * 1024;
/// Entries in the MAC learning table.
pub const MAC_TABLE_CAP: usize = 256;
/// Ingress frames forwarded by one [`Switch::poll`] at most.
pub const POLL_BUDGET: usize = 64;
/// Default age, in ticks, after which a learned entry is no longer used.
pub const DEFAULT_AGE_TICKS: u64 = 300;
/// Upper bound on queued frame bytes over the whole switch (8 ports, ingress plus egress, 1 MiB each).
pub const TOTAL_MEMORY_CAP: usize = MAX_PORTS * QUEUE_BYTES * 2;

/// Handle of a port. Slot numbers are reused after [`Switch::remove_port`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PortId(u8);

impl PortId {
    /// The slot number, `0..MAX_PORTS`.
    #[must_use]
    pub fn index(self) -> usize {
        usize::from(self.0)
    }
}

/// Why a frame was dropped at ingress.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DropReason {
    /// Length zero.
    Empty,
    /// Length from 1 to 13.
    Runt,
    /// Length above [`MAX_FRAME`].
    Oversize,
    /// Source MAC has the group (multicast or broadcast) bit set.
    BadSource,
    /// The port's ingress queue was full (frames or bytes).
    QueueFull,
}

/// Error from [`Switch::add_port`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SwitchError {
    /// All [`MAX_PORTS`] slots are in use.
    PortLimit,
    /// The port is not present.
    NoSuchPort,
}

/// Error from [`Switch::send`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SendError {
    /// The port is not present.
    NoSuchPort,
    /// The frame was refused and counted.
    Dropped(DropReason),
}

/// One frame placed on a port's egress queue by [`Switch::poll`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Delivery {
    /// Port that received the frame (read it with [`Switch::take`]).
    pub to: PortId,
    /// Port the frame came in on.
    pub from: PortId,
    /// Frame length in bytes.
    pub len: usize,
}

/// Counters of one port (and, summed, of the switch).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counters {
    /// Frames accepted into the ingress queue.
    pub rx: u64,
    /// Bytes accepted into the ingress queue.
    pub rx_bytes: u64,
    /// Frames placed on the egress queue.
    pub tx: u64,
    /// Bytes placed on the egress queue.
    pub tx_bytes: u64,
    /// Ingress frames of this port that were flooded.
    pub flooded: u64,
    /// Dropped: length zero.
    pub dropped_empty: u64,
    /// Dropped: shorter than [`MIN_FRAME`].
    pub dropped_runt: u64,
    /// Dropped: longer than [`MAX_FRAME`].
    pub dropped_oversize: u64,
    /// Dropped: multicast or broadcast source.
    pub dropped_bad_source: u64,
    /// Dropped at ingress because the ingress queue was full.
    pub queue_full: u64,
    /// Not delivered because the destination's egress queue was full.
    pub egress_full: u64,
    /// Not delivered because the learned destination is the ingress port.
    pub filtered: u64,
    /// Source addresses newly learned on this port.
    pub learned: u64,
}

impl Counters {
    /// Sum of every drop reason at ingress.
    #[must_use]
    pub fn dropped_total(&self) -> u64 {
        self.dropped_empty
            .saturating_add(self.dropped_runt)
            .saturating_add(self.dropped_oversize)
            .saturating_add(self.dropped_bad_source)
            .saturating_add(self.queue_full)
    }

    fn add(&mut self, o: &Counters) {
        self.rx = self.rx.saturating_add(o.rx);
        self.rx_bytes = self.rx_bytes.saturating_add(o.rx_bytes);
        self.tx = self.tx.saturating_add(o.tx);
        self.tx_bytes = self.tx_bytes.saturating_add(o.tx_bytes);
        self.flooded = self.flooded.saturating_add(o.flooded);
        self.dropped_empty = self.dropped_empty.saturating_add(o.dropped_empty);
        self.dropped_runt = self.dropped_runt.saturating_add(o.dropped_runt);
        self.dropped_oversize = self.dropped_oversize.saturating_add(o.dropped_oversize);
        self.dropped_bad_source = self.dropped_bad_source.saturating_add(o.dropped_bad_source);
        self.queue_full = self.queue_full.saturating_add(o.queue_full);
        self.egress_full = self.egress_full.saturating_add(o.egress_full);
        self.filtered = self.filtered.saturating_add(o.filtered);
        self.learned = self.learned.saturating_add(o.learned);
    }
}

/// Switch-wide counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SwitchCounters {
    /// Sum over the ports present (removed ports' counts are kept in `retired`).
    pub totals: Counters,
    /// Table entries removed to make room for a new address.
    pub evicted: u64,
    /// Table entries found expired and removed.
    pub aged: u64,
    /// Addresses seen on a different port than the table said.
    pub moved: u64,
    /// Polls run.
    pub polls: u64,
}

#[derive(Debug, Default)]
struct Queue {
    frames: VecDeque<Arc<[u8]>>,
    bytes: usize,
}

impl Queue {
    fn fits(&self, len: usize) -> bool {
        self.frames.len() < QUEUE_FRAMES
            && self
                .bytes
                .checked_add(len)
                .is_some_and(|b| b <= QUEUE_BYTES)
    }

    fn push(&mut self, f: Arc<[u8]>) {
        self.bytes = self.bytes.saturating_add(f.len());
        self.frames.push_back(f);
    }

    fn pop(&mut self) -> Option<Arc<[u8]>> {
        let f = self.frames.pop_front()?;
        self.bytes = self.bytes.saturating_sub(f.len());
        Some(f)
    }
}

#[derive(Debug, Default)]
struct Port {
    ingress: Queue,
    egress: Queue,
    counters: Counters,
}

#[derive(Clone, Copy, Debug)]
struct Entry {
    mac: [u8; 6],
    port: u8,
    last_seen: u64,
}

/// The switch. All state is owned; memory is bounded by [`TOTAL_MEMORY_CAP`] plus the MAC table.
#[derive(Debug)]
pub struct Switch {
    ports: [Option<Port>; MAX_PORTS],
    table: Vec<Entry>,
    age_ticks: u64,
    cursor: usize,
    counters: SwitchCounters,
    retired: Counters,
}

impl Default for Switch {
    fn default() -> Self {
        Self::new()
    }
}

impl Switch {
    /// A switch with no ports and [`DEFAULT_AGE_TICKS`].
    #[must_use]
    pub fn new() -> Self {
        Self::with_age_ticks(DEFAULT_AGE_TICKS)
    }

    /// A switch whose entries expire when `now - last_seen > age_ticks`.
    #[must_use]
    pub fn with_age_ticks(age_ticks: u64) -> Self {
        Switch {
            ports: Default::default(),
            table: Vec::new(),
            age_ticks,
            cursor: 0,
            counters: SwitchCounters::default(),
            retired: Counters::default(),
        }
    }

    /// Add a port in the lowest free slot.
    ///
    /// # Errors
    /// [`SwitchError::PortLimit`] when all [`MAX_PORTS`] slots are used.
    pub fn add_port(&mut self) -> Result<PortId, SwitchError> {
        for (i, slot) in self.ports.iter_mut().enumerate() {
            if slot.is_none() {
                *slot = Some(Port::default());
                // i < MAX_PORTS = 8, so the cast cannot truncate.
                return Ok(PortId(u8::try_from(i).map_err(|_| SwitchError::PortLimit)?));
            }
        }
        Err(SwitchError::PortLimit)
    }

    /// Remove a port: its queued frames are discarded and its learned addresses forgotten.
    /// Returns `false` if it was not present.
    pub fn remove_port(&mut self, port: PortId) -> bool {
        let Some(slot) = self.ports.get_mut(port.index()) else {
            return false;
        };
        let Some(p) = slot.take() else {
            return false;
        };
        self.retired.add(&p.counters);
        self.table.retain(|e| e.port != port.0);
        true
    }

    /// Number of ports present.
    #[must_use]
    pub fn port_count(&self) -> usize {
        self.ports.iter().flatten().count()
    }

    /// Queue a frame for forwarding. The bytes are copied once.
    ///
    /// # Errors
    /// [`SendError::NoSuchPort`], or [`SendError::Dropped`] with the reason (counted on the port).
    pub fn send(&mut self, port: PortId, frame: &[u8]) -> Result<(), SendError> {
        let p = self
            .ports
            .get_mut(port.index())
            .and_then(Option::as_mut)
            .ok_or(SendError::NoSuchPort)?;
        let reason = if frame.is_empty() {
            Some(DropReason::Empty)
        } else if frame.len() < MIN_FRAME {
            Some(DropReason::Runt)
        } else if frame.len() > MAX_FRAME {
            Some(DropReason::Oversize)
        } else if frame[6] & 1 != 0 {
            Some(DropReason::BadSource)
        } else if !p.ingress.fits(frame.len()) {
            Some(DropReason::QueueFull)
        } else {
            None
        };
        if let Some(r) = reason {
            let c = &mut p.counters;
            let n = match r {
                DropReason::Empty => &mut c.dropped_empty,
                DropReason::Runt => &mut c.dropped_runt,
                DropReason::Oversize => &mut c.dropped_oversize,
                DropReason::BadSource => &mut c.dropped_bad_source,
                DropReason::QueueFull => &mut c.queue_full,
            };
            *n = n.saturating_add(1);
            return Err(SendError::Dropped(r));
        }
        p.counters.rx = p.counters.rx.saturating_add(1);
        p.counters.rx_bytes = p.counters.rx_bytes.saturating_add(frame.len() as u64);
        p.ingress.push(Arc::from(frame));
        Ok(())
    }

    /// Forward at most `budget` (capped at [`POLL_BUDGET`]) ingress frames at tick `now`.
    ///
    /// Ports are served one frame at a time in round-robin order starting from a cursor that advances
    /// on every poll, so a port with a full queue cannot starve the others. Returns what was placed on
    /// egress queues.
    pub fn poll(&mut self, now: u64, budget: usize) -> Vec<Delivery> {
        self.counters.polls = self.counters.polls.saturating_add(1);
        let budget = budget.min(POLL_BUDGET);
        let mut out = Vec::new();
        let mut done = 0usize;
        'outer: loop {
            let mut progressed = false;
            for k in 0..MAX_PORTS {
                if done >= budget {
                    break 'outer;
                }
                let i = (self.cursor + k) % MAX_PORTS;
                let Some(frame) = self.ports[i].as_mut().and_then(|p| p.ingress.pop()) else {
                    continue;
                };
                progressed = true;
                done += 1;
                self.forward(i, &frame, now, &mut out);
            }
            if !progressed {
                break;
            }
        }
        self.cursor = (self.cursor + 1) % MAX_PORTS;
        out
    }

    /// Remove and return the oldest frame delivered to `port`.
    pub fn take(&mut self, port: PortId) -> Option<Vec<u8>> {
        let f = self.ports.get_mut(port.index())?.as_mut()?.egress.pop()?;
        Some(f.to_vec())
    }

    /// Frames waiting in the egress queue of `port`.
    #[must_use]
    pub fn pending(&self, port: PortId) -> usize {
        self.port(port).map_or(0, |p| p.egress.frames.len())
    }

    /// Frames waiting in the ingress queue of `port`.
    #[must_use]
    pub fn ingress_pending(&self, port: PortId) -> usize {
        self.port(port).map_or(0, |p| p.ingress.frames.len())
    }

    /// Counters of one port, if present.
    #[must_use]
    pub fn port_counters(&self, port: PortId) -> Option<Counters> {
        self.port(port).map(|p| p.counters)
    }

    /// Switch-wide counters, with `totals` summed over present ports and removed ones.
    #[must_use]
    pub fn counters(&self) -> SwitchCounters {
        let mut c = self.counters;
        c.totals = self.retired;
        for p in self.ports.iter().flatten() {
            c.totals.add(&p.counters);
        }
        c
    }

    /// Entries in the MAC table (expired ones count until they are looked up or replaced).
    #[must_use]
    pub fn table_len(&self) -> usize {
        self.table.len()
    }

    /// The port a live (not expired at `now`) entry maps `mac` to.
    #[must_use]
    pub fn lookup(&self, mac: [u8; 6], now: u64) -> Option<PortId> {
        self.table
            .iter()
            .find(|e| e.mac == mac && !self.expired(e, now))
            .map(|e| PortId(e.port))
    }

    /// Total queued frame bytes over all ports (never above [`TOTAL_MEMORY_CAP`]).
    #[must_use]
    pub fn queued_bytes(&self) -> usize {
        self.ports.iter().flatten().fold(0usize, |a, p| {
            a.saturating_add(p.ingress.bytes)
                .saturating_add(p.egress.bytes)
        })
    }

    fn port(&self, port: PortId) -> Option<&Port> {
        self.ports.get(port.index())?.as_ref()
    }

    fn expired(&self, e: &Entry, now: u64) -> bool {
        now.saturating_sub(e.last_seen) > self.age_ticks
    }

    /// Learn `src` on `port` at `now`.
    ///
    /// Eviction rule: when the table is full and `src` is new, expired entries are removed first
    /// (counted as `aged`); if none expired, the entry with the smallest `last_seen` is evicted, ties
    /// going to the earliest-inserted one (counted as `evicted`). Learning therefore never fails.
    fn learn(&mut self, src: [u8; 6], port: usize, now: u64) {
        let port_u8 = u8::try_from(port).unwrap_or(0);
        if let Some(e) = self.table.iter_mut().find(|e| e.mac == src) {
            if e.port != port_u8 {
                e.port = port_u8;
                self.counters.moved = self.counters.moved.saturating_add(1);
            }
            e.last_seen = now.max(e.last_seen);
            return;
        }
        if self.table.len() >= MAC_TABLE_CAP {
            let before = self.table.len();
            let age = self.age_ticks;
            self.table
                .retain(|e| now.saturating_sub(e.last_seen) <= age);
            let removed = (before - self.table.len()) as u64;
            self.counters.aged = self.counters.aged.saturating_add(removed);
        }
        if self.table.len() >= MAC_TABLE_CAP {
            let mut victim = 0usize;
            let mut oldest = u64::MAX;
            for (i, e) in self.table.iter().enumerate() {
                if e.last_seen < oldest {
                    oldest = e.last_seen;
                    victim = i;
                }
            }
            self.table.remove(victim);
            self.counters.evicted = self.counters.evicted.saturating_add(1);
        }
        self.table.push(Entry {
            mac: src,
            port: port_u8,
            last_seen: now,
        });
        if let Some(p) = self.ports[port].as_mut() {
            p.counters.learned = p.counters.learned.saturating_add(1);
        }
    }

    fn forward(&mut self, from: usize, frame: &Arc<[u8]>, now: u64, out: &mut Vec<Delivery>) {
        let mut dst = [0u8; 6];
        let mut src = [0u8; 6];
        dst.copy_from_slice(&frame[0..6]);
        src.copy_from_slice(&frame[6..12]);
        self.learn(src, from, now);
        let group = dst[0] & 1 != 0;
        let target = if group { None } else { self.lookup(dst, now) };
        match target {
            Some(t) if t.index() == from => {
                if let Some(p) = self.ports[from].as_mut() {
                    p.counters.filtered = p.counters.filtered.saturating_add(1);
                }
            }
            Some(t) => self.enqueue(from, t.index(), frame, out),
            None => {
                if let Some(p) = self.ports[from].as_mut() {
                    p.counters.flooded = p.counters.flooded.saturating_add(1);
                }
                for to in 0..MAX_PORTS {
                    if to != from {
                        self.enqueue(from, to, frame, out);
                    }
                }
            }
        }
    }

    fn enqueue(&mut self, from: usize, to: usize, frame: &Arc<[u8]>, out: &mut Vec<Delivery>) {
        let Some(p) = self.ports[to].as_mut() else {
            return;
        };
        if !p.egress.fits(frame.len()) {
            p.counters.egress_full = p.counters.egress_full.saturating_add(1);
            return;
        }
        p.egress.push(Arc::clone(frame));
        p.counters.tx = p.counters.tx.saturating_add(1);
        p.counters.tx_bytes = p.counters.tx_bytes.saturating_add(frame.len() as u64);
        // Indices are below MAX_PORTS = 8.
        out.push(Delivery {
            to: PortId(u8::try_from(to).unwrap_or(0)),
            from: PortId(u8::try_from(from).unwrap_or(0)),
            len: frame.len(),
        });
    }
}

#[cfg(test)]
mod tests;
