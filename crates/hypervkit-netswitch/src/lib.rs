//! A pure, in-process learning Ethernet switch.
//!
//! No sockets, no clock, no threads, no partitions. The caller injects a monotonic `now` tick into
//! [`Switch::poll`]; aging and eviction are therefore deterministic. See `README.md` for the bounds table.
//!
//! Data path: [`Switch::send`] validates a frame and copies it once into the ingress queue of a port;
//! [`Switch::poll`] forwards up to [`POLL_BUDGET`] ingress frames, round-robin across ports; the
//! receiver of a port calls [`Switch::take`] to read what was delivered to it.

mod handle;
pub use handle::{HostPort, MAX_TICK_STEP, PortStats, PumpReport, SwitchHandle, SwitchPort};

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
/// Entries one port may own in the MAC table (**chosen**, not observed): 8 ports times 32 is the global cap, so one port
/// can fill only its share and over quota it evicts its own oldest entry.
pub const PORT_MAC_QUOTA: usize = 32;
/// Default hold-down, in ticks (**chosen**): an entry refreshed on one port less than this many ticks ago is not moved
/// to another port; the move is refused and counted (`move_refused`). 0 turns the hold-down off.
pub const DEFAULT_MOVE_HOLD_TICKS: u64 = 10;
/// Group-addressed frames (broadcast, multicast, unknown-unicast flood) one egress queue holds at most (**chosen**): a
/// storm of them cannot fill the 256-frame queue against known unicast.
pub const EGRESS_GROUP_FRAMES: usize = 64;
/// Pinned (static) addresses one port may own (**chosen**, not observed). A pin is never moved, aged or evicted by
/// learning; the cap keeps the static table at 8 ports times 4 entries.
pub const PORT_PIN_MAX: usize = 4;
/// Upper bound on queued frame bytes over the whole switch (8 ports, ingress plus egress, 1 MiB each).
pub const TOTAL_MEMORY_CAP: usize = MAX_PORTS * QUEUE_BYTES * 2;

/// Handle of a port. Slot numbers are reused after [`Switch::remove_port`], but every added port gets a new
/// generation, so a handle kept past its port's removal never reaches the port that took the slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PortId {
    slot: u8,
    generation: u32,
}

impl PortId {
    /// The slot number, `0..MAX_PORTS`.
    #[must_use]
    pub fn index(self) -> usize {
        usize::from(self.slot)
    }
}

/// Whether `dst` is one of the link-local group addresses 01-80-C2-00-00-00 to 01-80-C2-00-00-0F, which a bridge does
/// not relay. The range 00..=0F is the implementer's reading of IEEE 802.1Q Table 8-1, **unconfirmed**: 802.1Q is not
/// imported in `primarysource`; 802.1X-2020 Table 11-1 confirms 00, 03 and 0B as filtered by bridges.
#[must_use]
pub fn is_link_local_group(dst: &[u8]) -> bool {
    dst.len() >= 6 && dst[..5] == [0x01, 0x80, 0xC2, 0x00, 0x00] && dst[5] <= 0x0F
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
    /// Destination is a link-local group address (01-80-C2-00-00-00 to 0F): never relayed.
    LinkLocalGroup,
    /// Source MAC is all zero.
    ZeroSource,
    /// Source MAC is pinned to another port ([`Switch::pin_mac`]): a spoof of a static address.
    PinnedSource,
}

/// Error from [`Switch::pin_mac`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PinError {
    /// The port is not present.
    NoSuchPort,
    /// The address is a group address or all zero.
    BadMac,
    /// The address is already pinned to another port.
    PinnedElsewhere,
    /// The port already owns [`PORT_PIN_MAX`] pins.
    PortLimit,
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
    /// Dropped: link-local group destination (01-80-C2-00-00-00 to 0F).
    pub dropped_link_local: u64,
    /// Dropped: all-zero source.
    pub dropped_zero_source: u64,
    /// Dropped: source address pinned to another port.
    pub dropped_pinned_source: u64,
    /// Group-addressed frame not delivered because the egress queue already held [`EGRESS_GROUP_FRAMES`] of them.
    pub storm_dropped: u64,
    /// Not delivered because the destination's egress queue was full.
    pub egress_full: u64,
    /// Not delivered because the learned destination is the ingress port.
    pub filtered: u64,
    /// Source addresses newly learned on this port.
    pub learned: u64,
    /// Frames this port had already queued (counted in `rx`) that were dropped at forwarding because their source
    /// was pinned to another port in the meantime. Not part of [`Counters::dropped_total`]: those are refusals at
    /// ingress, whose frames are not in `rx`.
    pub dropped_pinned_late: u64,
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
            .saturating_add(self.dropped_link_local)
            .saturating_add(self.dropped_zero_source)
            .saturating_add(self.dropped_pinned_source)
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
        self.dropped_link_local = self.dropped_link_local.saturating_add(o.dropped_link_local);
        self.dropped_zero_source = self
            .dropped_zero_source
            .saturating_add(o.dropped_zero_source);
        self.dropped_pinned_source = self
            .dropped_pinned_source
            .saturating_add(o.dropped_pinned_source);
        self.storm_dropped = self.storm_dropped.saturating_add(o.storm_dropped);
        self.egress_full = self.egress_full.saturating_add(o.egress_full);
        self.filtered = self.filtered.saturating_add(o.filtered);
        self.learned = self.learned.saturating_add(o.learned);
        self.dropped_pinned_late = self
            .dropped_pinned_late
            .saturating_add(o.dropped_pinned_late);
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
    /// Moves refused by the hold-down: a frame claimed an address another port refreshed recently.
    pub move_refused: u64,
    /// Entries a port evicted of its own because it was over [`PORT_MAC_QUOTA`].
    pub quota_evicted: u64,
    /// Polls run.
    pub polls: u64,
    /// [`Switch::pin_mac`] calls refused (counted, never silent).
    pub pin_refused: u64,
    /// Frames that were queued before their source was pinned to another port and were dropped at forwarding.
    pub pinned_late_dropped: u64,
}

#[derive(Debug, Default)]
struct Queue {
    /// The flag marks a group-addressed frame (counted against [`EGRESS_GROUP_FRAMES`] on egress queues); the
    /// [`PortId`] is the port the frame came in on.
    frames: VecDeque<(Arc<[u8]>, bool, PortId)>,
    bytes: usize,
    group_frames: usize,
}

impl Queue {
    fn fits(&self, len: usize) -> bool {
        self.frames.len() < QUEUE_FRAMES
            && self
                .bytes
                .checked_add(len)
                .is_some_and(|b| b <= QUEUE_BYTES)
    }

    fn push(&mut self, f: Arc<[u8]>, group: bool, from: PortId) {
        self.bytes = self.bytes.saturating_add(f.len());
        self.group_frames += usize::from(group);
        self.frames.push_back((f, group, from));
    }

    fn pop(&mut self) -> Option<(Arc<[u8]>, PortId)> {
        let (f, group, from) = self.frames.pop_front()?;
        self.bytes = self.bytes.saturating_sub(f.len());
        self.group_frames -= usize::from(group);
        Some((f, from))
    }

    fn clear(&mut self) -> usize {
        let n = self.frames.len();
        *self = Queue::default();
        n
    }
}

#[derive(Debug, Default)]
struct Port {
    generation: u32,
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

#[derive(Clone, Copy, Debug)]
struct Pin {
    mac: [u8; 6],
    port: u8,
}

/// The switch. All state is owned; memory is bounded by [`TOTAL_MEMORY_CAP`] plus the MAC table.
#[derive(Debug)]
pub struct Switch {
    ports: [Option<Port>; MAX_PORTS],
    table: Vec<Entry>,
    pins: Vec<Pin>,
    age_ticks: u64,
    cursor: usize,
    counters: SwitchCounters,
    retired: Counters,
    next_generation: u32,
    move_hold_ticks: u64,
    port_quota: usize,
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
            pins: Vec::new(),
            age_ticks,
            cursor: 0,
            counters: SwitchCounters::default(),
            retired: Counters::default(),
            next_generation: 0,
            move_hold_ticks: DEFAULT_MOVE_HOLD_TICKS,
            port_quota: PORT_MAC_QUOTA,
        }
    }

    /// Set the move hold-down (see [`DEFAULT_MOVE_HOLD_TICKS`]); 0 allows every move at once.
    pub fn set_move_hold_ticks(&mut self, ticks: u64) {
        self.move_hold_ticks = ticks;
    }

    /// Set the per-port MAC table quota (at least 1; see [`PORT_MAC_QUOTA`]).
    pub fn set_port_mac_quota(&mut self, entries: usize) {
        self.port_quota = entries.max(1);
    }

    /// Add a port in the lowest free slot.
    ///
    /// # Errors
    /// [`SwitchError::PortLimit`] when all [`MAX_PORTS`] slots are used.
    pub fn add_port(&mut self) -> Result<PortId, SwitchError> {
        for (i, slot) in self.ports.iter_mut().enumerate() {
            if slot.is_none() {
                self.next_generation = self.next_generation.wrapping_add(1);
                let generation = self.next_generation;
                *slot = Some(Port {
                    generation,
                    ..Port::default()
                });
                // i < MAX_PORTS = 8, so the cast cannot truncate.
                return Ok(PortId {
                    slot: u8::try_from(i).map_err(|_| SwitchError::PortLimit)?,
                    generation,
                });
            }
        }
        Err(SwitchError::PortLimit)
    }

    /// Remove a port: its queued frames are discarded and its learned addresses forgotten.
    /// Returns `false` if it was not present.
    pub fn remove_port(&mut self, port: PortId) -> bool {
        if self.port(port).is_none() {
            return false;
        }
        let Some(p) = self.ports[port.index()].take() else {
            return false;
        };
        self.retired.add(&p.counters);
        self.table.retain(|e| e.port != port.slot);
        self.pins.retain(|p| p.port != port.slot);
        true
    }

    /// Pin `mac` to `port`: a static entry that learning never moves, ages or evicts. A frame that arrives on any
    /// other port with `mac` as its source is dropped at [`Switch::send`] ([`DropReason::PinnedSource`], counted
    /// as `dropped_pinned_source`); a frame queued before the pin is dropped at forwarding and counted in
    /// `pinned_late_dropped` and, on the sending port, `dropped_pinned_late`. Pinning the same address on the same port again is accepted. A pin goes with its
    /// port. At most [`PORT_PIN_MAX`] per port.
    ///
    /// # Errors
    /// [`PinError`]; every refusal except `NoSuchPort` is counted in `pin_refused`.
    pub fn pin_mac(&mut self, port: PortId, mac: [u8; 6]) -> Result<(), PinError> {
        if self.port(port).is_none() {
            return Err(PinError::NoSuchPort);
        }
        let slot = port.slot;
        let refuse = |s: &mut Self, e: PinError| {
            s.counters.pin_refused = s.counters.pin_refused.saturating_add(1);
            Err(e)
        };
        if mac[0] & 1 != 0 || mac == [0u8; 6] {
            return refuse(self, PinError::BadMac);
        }
        if let Some(p) = self.pins.iter().find(|p| p.mac == mac) {
            return if p.port == slot {
                Ok(())
            } else {
                refuse(self, PinError::PinnedElsewhere)
            };
        }
        if self.pins.iter().filter(|p| p.port == slot).count() >= PORT_PIN_MAX {
            return refuse(self, PinError::PortLimit);
        }
        // The address may have been learned on some port already: the pin replaces that entry.
        self.table.retain(|e| e.mac != mac);
        self.pins.push(Pin { mac, port: slot });
        Ok(())
    }

    /// The port `mac` is pinned to, if any.
    #[must_use]
    pub fn pinned(&self, mac: [u8; 6]) -> Option<PortId> {
        self.pins
            .iter()
            .find(|p| p.mac == mac)
            .map(|p| self.id_of(usize::from(p.port)))
    }

    fn pin_owner(&self, mac: &[u8]) -> Option<u8> {
        self.pins.iter().find(|p| p.mac == mac).map(|p| p.port)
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
        let spoof = frame.len() >= MIN_FRAME
            && self
                .pins
                .iter()
                .any(|n| n.mac == frame[6..12] && n.port != port.slot);
        let p = self.port_mut(port).ok_or(SendError::NoSuchPort)?;
        let reason = if frame.is_empty() {
            Some(DropReason::Empty)
        } else if frame.len() < MIN_FRAME {
            Some(DropReason::Runt)
        } else if frame.len() > MAX_FRAME {
            Some(DropReason::Oversize)
        } else if frame[6] & 1 != 0 {
            Some(DropReason::BadSource)
        } else if frame[6..12] == [0u8; 6] {
            Some(DropReason::ZeroSource)
        } else if is_link_local_group(&frame[0..6]) {
            Some(DropReason::LinkLocalGroup)
        } else if spoof {
            Some(DropReason::PinnedSource)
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
                DropReason::LinkLocalGroup => &mut c.dropped_link_local,
                DropReason::ZeroSource => &mut c.dropped_zero_source,
                DropReason::PinnedSource => &mut c.dropped_pinned_source,
            };
            *n = n.saturating_add(1);
            return Err(SendError::Dropped(r));
        }
        p.counters.rx = p.counters.rx.saturating_add(1);
        p.counters.rx_bytes = p.counters.rx_bytes.saturating_add(frame.len() as u64);
        p.ingress.push(Arc::from(frame), false, port);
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
                let Some((frame, _)) = self.ports[i].as_mut().and_then(|p| p.ingress.pop()) else {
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
        self.take_with_source(port).map(|(f, _)| f)
    }

    /// [`Switch::take`] and the port the frame came in on. The id may be stale if that port was removed after the
    /// frame was queued: it then reaches no port, but it still tells two sources apart.
    pub fn take_with_source(&mut self, port: PortId) -> Option<(Vec<u8>, PortId)> {
        let (f, from) = self.port_mut(port)?.egress.pop()?;
        Some((f.to_vec(), from))
    }

    /// Discard every frame waiting in the egress queue of `port` without copying it; returns how many.
    pub fn clear_egress(&mut self, port: PortId) -> usize {
        self.port_mut(port).map_or(0, |p| p.egress.clear())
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
        if let Some(p) = self.pinned(mac) {
            return Some(p);
        }
        self.table
            .iter()
            .find(|e| e.mac == mac && !self.expired(e, now))
            .map(|e| self.id_of(usize::from(e.port)))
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
        self.ports
            .get(port.index())?
            .as_ref()
            .filter(|p| p.generation == port.generation)
    }

    fn port_mut(&mut self, port: PortId) -> Option<&mut Port> {
        self.ports
            .get_mut(port.index())?
            .as_mut()
            .filter(|p| p.generation == port.generation)
    }

    fn id_of(&self, slot: usize) -> PortId {
        PortId {
            // Indices are below MAX_PORTS = 8.
            slot: u8::try_from(slot).unwrap_or(0),
            generation: self.ports[slot].as_ref().map_or(0, |p| p.generation),
        }
    }

    fn expired(&self, e: &Entry, now: u64) -> bool {
        now.saturating_sub(e.last_seen) > self.age_ticks
    }

    /// Learn `src` on `port` at `now`.
    ///
    /// A known address seen on another port moves only if its entry was last refreshed `move_hold_ticks` or more
    /// ago (or is expired); otherwise the move is refused and counted (`move_refused`) and the frame is still
    /// forwarded. A port that owns [`PORT_MAC_QUOTA`] entries evicts its own oldest before adding another
    /// (`quota_evicted`), so it cannot push out another port's entries.
    ///
    /// Eviction rule at the global cap: when the table is full and `src` is new, expired entries are removed first
    /// (counted as `aged`); if none expired, the entry with the smallest `last_seen` is evicted, ties
    /// going to the earliest-inserted one (counted as `evicted`). Learning therefore never fails.
    fn learn(&mut self, src: [u8; 6], port: usize, now: u64) {
        let port_u8 = u8::try_from(port).unwrap_or(0);
        if let Some(i) = self.table.iter().position(|e| e.mac == src) {
            let e = self.table[i];
            if e.port != port_u8 {
                let held = !self.expired(&e, now)
                    && now.saturating_sub(e.last_seen) < self.move_hold_ticks;
                if held {
                    self.counters.move_refused = self.counters.move_refused.saturating_add(1);
                    return;
                }
                self.table[i].port = port_u8;
                self.counters.moved = self.counters.moved.saturating_add(1);
            }
            self.table[i].last_seen = now.max(e.last_seen);
            return;
        }
        let owned = self.table.iter().filter(|e| e.port == port_u8).count();
        if owned >= self.port_quota {
            let mut victim = None;
            let mut oldest = u64::MAX;
            for (i, e) in self.table.iter().enumerate() {
                if e.port == port_u8 && e.last_seen < oldest {
                    oldest = e.last_seen;
                    victim = Some(i);
                }
            }
            if let Some(v) = victim {
                self.table.remove(v);
                self.counters.quota_evicted = self.counters.quota_evicted.saturating_add(1);
            }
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
        match self.pin_owner(&src) {
            // A frame queued before its source was pinned elsewhere: dropped, counted.
            Some(owner) if usize::from(owner) != from => {
                self.counters.pinned_late_dropped =
                    self.counters.pinned_late_dropped.saturating_add(1);
                if let Some(p) = self.ports[from].as_mut() {
                    p.counters.dropped_pinned_late =
                        p.counters.dropped_pinned_late.saturating_add(1);
                }
                return;
            }
            // The pinned owner's own frame: the static entry is already right, nothing to learn.
            Some(_) => {}
            None => self.learn(src, from, now),
        }
        let group = dst[0] & 1 != 0;
        let target = if group { None } else { self.lookup(dst, now) };
        match target {
            Some(t) if t.index() == from => {
                if let Some(p) = self.ports[from].as_mut() {
                    p.counters.filtered = p.counters.filtered.saturating_add(1);
                }
            }
            Some(t) => self.enqueue(from, t.index(), frame, false, out),
            None => {
                if let Some(p) = self.ports[from].as_mut() {
                    p.counters.flooded = p.counters.flooded.saturating_add(1);
                }
                for to in 0..MAX_PORTS {
                    if to != from {
                        self.enqueue(from, to, frame, true, out);
                    }
                }
            }
        }
    }

    fn enqueue(
        &mut self,
        from: usize,
        to: usize,
        frame: &Arc<[u8]>,
        group: bool,
        out: &mut Vec<Delivery>,
    ) {
        let (to_id, from_id) = (self.id_of(to), self.id_of(from));
        let Some(p) = self.ports[to].as_mut() else {
            return;
        };
        if group && p.egress.group_frames >= EGRESS_GROUP_FRAMES {
            p.counters.storm_dropped = p.counters.storm_dropped.saturating_add(1);
            return;
        }
        if !p.egress.fits(frame.len()) {
            p.counters.egress_full = p.counters.egress_full.saturating_add(1);
            return;
        }
        p.egress.push(Arc::clone(frame), group, from_id);
        p.counters.tx = p.counters.tx.saturating_add(1);
        p.counters.tx_bytes = p.counters.tx_bytes.saturating_add(frame.len() as u64);
        out.push(Delivery {
            to: to_id,
            from: from_id,
            len: frame.len(),
        });
    }
}

#[cfg(test)]
mod tests;
