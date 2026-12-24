//! A switch shared between devices: [`SwitchHandle`] clones share one [`Switch`], [`SwitchPort`] is one attached
//! device's port, and [`HostPort`] is the one kind that may pin a MAC address. Locks only; no thread and no clock.
//!
//! **Lock order.** A port's delivery slot, then the switch lock; the per-port statistics lock is a leaf, held for no
//! other acquisition.

use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, TryLockError};

use crate::{Counters, Delivery, PinError, PortId, SendError, Switch, SwitchCounters, SwitchError};

/// The largest forward step of the tick one pump accepts (2^32, **chosen**). A caller's first tick is taken as it is;
/// after that a larger jump is applied only as far as this step and counted in [`SwitchHandle::tick_jumps`], so one
/// bogus tick cannot expire the whole MAC table at once.
pub const MAX_TICK_STEP: u64 = 1 << 32;

struct Inner {
    switch: Switch,
    primed: bool,
    last_tick: u64,
    tick_regressions: u64,
    tick_jumps: u64,
}

/// A shared switch. Cloning shares it.
#[derive(Clone)]
pub struct SwitchHandle {
    inner: Arc<Mutex<Inner>>,
}

impl fmt::Debug for SwitchHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SwitchHandle").finish_non_exhaustive()
    }
}

impl Default for SwitchHandle {
    fn default() -> Self {
        Self::new()
    }
}

/// What one [`SwitchHandle::pump`] did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PumpReport {
    /// Frames the switch placed on egress queues.
    pub deliveries: usize,
    /// The tick the switch ran at (the caller's, or the last one if it went backwards).
    pub tick: u64,
}

impl SwitchHandle {
    /// A handle on a new empty switch with the default MAC age.
    #[must_use]
    pub fn new() -> Self {
        Self::wrap(Switch::new())
    }

    /// A handle on `switch`.
    #[must_use]
    pub fn wrap(switch: Switch) -> Self {
        Self {
            inner: Arc::new(Mutex::new(Inner {
                switch,
                primed: false,
                last_tick: 0,
                tick_regressions: 0,
                tick_jumps: 0,
            })),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Attach a device: a new port.
    ///
    /// # Errors
    /// [`SwitchError::PortLimit`] when the switch has no free port.
    pub fn attach(&self) -> Result<SwitchPort, SwitchError> {
        let id = self.lock().switch.add_port()?;
        Ok(SwitchPort(Arc::new(PortInner {
            handle: self.clone(),
            id,
            stats: Mutex::new(PortStats::default()),
            deliver: Mutex::new(None),
        })))
    }

    /// Attach a host-owned device (a protocol peer): a new port that can pin addresses.
    ///
    /// # Errors
    /// [`SwitchError::PortLimit`] when the switch has no free port.
    pub fn attach_host(&self) -> Result<HostPort, SwitchError> {
        self.attach().map(HostPort)
    }

    /// Run [`Switch::poll`] at tick `now` for at most `budget` ingress frames.
    ///
    /// `now` should never go backwards. If it does, the switch is run at the last tick instead and
    /// [`SwitchHandle::tick_regressions`] counts it, so MAC ageing cannot be rewound. A step forward of more than
    /// [`MAX_TICK_STEP`] is applied as that step and counted in [`SwitchHandle::tick_jumps`]; the first tick ever
    /// given is taken as it is.
    #[must_use]
    pub fn pump(&self, now: u64, budget: usize) -> PumpReport {
        let mut g = self.lock();
        let tick = if !g.primed {
            g.primed = true;
            g.last_tick = now;
            now
        } else if now < g.last_tick {
            g.tick_regressions = g.tick_regressions.saturating_add(1);
            g.last_tick
        } else if now - g.last_tick > MAX_TICK_STEP {
            g.tick_jumps = g.tick_jumps.saturating_add(1);
            g.last_tick += MAX_TICK_STEP;
            g.last_tick
        } else {
            g.last_tick = now;
            now
        };
        let deliveries: Vec<Delivery> = g.switch.poll(tick, budget);
        PumpReport {
            deliveries: deliveries.len(),
            tick,
        }
    }

    /// Switch-wide counters.
    #[must_use]
    pub fn counters(&self) -> SwitchCounters {
        self.lock().switch.counters()
    }

    /// How often [`SwitchHandle::pump`] was given a tick below the last one.
    #[must_use]
    pub fn tick_regressions(&self) -> u64 {
        self.lock().tick_regressions
    }

    /// How often [`SwitchHandle::pump`] was given a tick more than [`MAX_TICK_STEP`] ahead of the last one.
    #[must_use]
    pub fn tick_jumps(&self) -> u64 {
        self.lock().tick_jumps
    }

    /// Frame bytes queued in the switch (never above `TOTAL_MEMORY_CAP`).
    #[must_use]
    pub fn queued_bytes(&self) -> usize {
        self.lock().switch.queued_bytes()
    }

    /// Ports present.
    #[must_use]
    pub fn port_count(&self) -> usize {
        self.lock().switch.port_count()
    }

    /// The port a live MAC entry maps `mac` to at tick `now`.
    #[must_use]
    pub fn lookup(&self, mac: [u8; 6], now: u64) -> Option<PortId> {
        self.lock().switch.lookup(mac, now)
    }

    /// Entries in the MAC table.
    #[must_use]
    pub fn table_len(&self) -> usize {
        self.lock().switch.table_len()
    }
}

/// What the wiring itself counts per port, beside the switch's own [`Counters`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PortStats {
    /// Frames the device sent that the switch accepted.
    pub tx_frames: u64,
    /// Bytes of those frames.
    pub tx_bytes: u64,
    /// Frames the device sent that the switch refused (runt, oversize, bad source, ingress queue full).
    pub tx_refused: u64,
    /// Frames handed to the device (virtio `poll_receive`, or netvsc injection).
    pub rx_frames: u64,
    /// Bytes of those frames.
    pub rx_bytes: u64,
    /// Frames discarded by a reset.
    pub flushed: u64,
    /// Resets.
    pub resets: u64,
    /// netvsc: times delivery stopped because the guest's inject queue was full; the frame stayed queued.
    pub rx_deferred: u64,
    /// netvsc: frames the inject queue refused for size and that were dropped.
    pub inject_refused: u64,
}

struct PortInner {
    handle: SwitchHandle,
    id: PortId,
    stats: Mutex<PortStats>,
    /// Serialises an adapter's deliveries and resets; holds a frame it took but could not place yet
    /// ([`SwitchPort::delivery_slot`]).
    deliver: Mutex<Option<Vec<u8>>>,
}

impl Drop for PortInner {
    fn drop(&mut self) {
        self.handle.lock().switch.remove_port(self.id);
    }
}

/// One attached device's port. Cloning shares it; dropping the last clone detaches it (its queued frames and
/// learned addresses go).
#[derive(Clone)]
pub struct SwitchPort(Arc<PortInner>);

impl fmt::Debug for SwitchPort {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SwitchPort")
            .field("id", &self.0.id)
            .finish_non_exhaustive()
    }
}

impl SwitchPort {
    fn stats_mut(&self) -> MutexGuard<'_, PortStats> {
        self.0.stats.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Adds to the wiring's counters, for an adapter that moves frames itself.
    pub fn count(&self, add: impl FnOnce(&mut PortStats)) {
        add(&mut self.stats_mut());
    }

    /// Whether someone holds [`SwitchPort::delivery_slot`] now.
    #[must_use]
    pub fn delivery_held(&self) -> bool {
        matches!(self.0.deliver.try_lock(), Err(TryLockError::WouldBlock))
    }

    /// The port's delivery slot, locked: the frame an adapter took but could not place. An adapter holds the guard
    /// across a whole delivery or reset, so the two cannot interleave. It is a leaf lock above the switch's: taking
    /// frames while holding it is allowed.
    pub fn delivery_slot(&self) -> MutexGuard<'_, Option<Vec<u8>>> {
        self.0
            .deliver
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// The switch port number.
    #[must_use]
    pub fn id(&self) -> PortId {
        self.0.id
    }

    /// The switch this port is on.
    #[must_use]
    pub fn handle(&self) -> &SwitchHandle {
        &self.0.handle
    }

    /// The device sent `frame`: queue it on the switch (it is forwarded at the next pump).
    ///
    /// # Errors
    /// What the switch said; counted in [`PortStats::tx_refused`].
    pub fn send(&self, frame: &[u8]) -> Result<(), SendError> {
        let r = self.0.handle.lock().switch.send(self.0.id, frame);
        let mut s = self.stats_mut();
        match r {
            Ok(()) => {
                s.tx_frames = s.tx_frames.saturating_add(1);
                s.tx_bytes = s.tx_bytes.saturating_add(frame.len() as u64);
            }
            Err(_) => s.tx_refused = s.tx_refused.saturating_add(1),
        }
        r
    }

    fn pin_mac(&self, mac: [u8; 6]) -> Result<(), PinError> {
        self.0.handle.lock().switch.pin_mac(self.0.id, mac)
    }

    /// The oldest frame the switch delivered to this port.
    #[must_use]
    pub fn take(&self) -> Option<Vec<u8>> {
        self.take_with_source().map(|(f, _)| f)
    }

    /// [`SwitchPort::take`] and the switch port the frame came in on, which a protocol peer uses to budget per
    /// source. The id may name a port that has since been removed.
    #[must_use]
    pub fn take_with_source(&self) -> Option<(Vec<u8>, PortId)> {
        let (f, from) = self.0.handle.lock().switch.take_with_source(self.0.id)?;
        let mut s = self.stats_mut();
        s.rx_frames = s.rx_frames.saturating_add(1);
        s.rx_bytes = s.rx_bytes.saturating_add(f.len() as u64);
        Some((f, from))
    }

    /// Frames waiting for the device.
    #[must_use]
    pub fn pending(&self) -> usize {
        self.0.handle.lock().switch.pending(self.0.id)
    }

    /// Frames the device sent that the switch has not forwarded yet.
    #[must_use]
    pub fn ingress_pending(&self) -> usize {
        self.0.handle.lock().switch.ingress_pending(self.0.id)
    }

    /// The switch's counters for this port.
    #[must_use]
    pub fn switch_counters(&self) -> Counters {
        self.0
            .handle
            .lock()
            .switch
            .port_counters(self.0.id)
            .unwrap_or_default()
    }

    /// The wiring's counters for this port.
    #[must_use]
    pub fn stats(&self) -> PortStats {
        *self.stats_mut()
    }

    /// Discard every frame waiting for the device (counted in [`PortStats::flushed`]) and count a reset.
    /// Frames the device already sent stay queued on the switch: they were sent.
    #[must_use]
    pub fn reset(&self) -> usize {
        let n = self.0.handle.lock().switch.clear_egress(self.0.id);
        let mut s = self.stats_mut();
        s.flushed = s.flushed.saturating_add(n as u64);
        s.resets = s.resets.saturating_add(1);
        n
    }
}

/// The host-owned attachment of the switch: a [`SwitchPort`] that may also pin a MAC address. Only
/// [`SwitchHandle::attach_host`] makes one, and a guest NIC is built from a plain [`SwitchPort`], which has no way to
/// pin, so a guest-facing backend cannot take an address from the host by construction.
///
/// ```compile_fail
/// use hypervkit_netswitch::SwitchHandle;
/// let guest_port = SwitchHandle::new().attach().unwrap();
/// // A plain port has no `pin_mac`: only `HostPort` does.
/// let _ = guest_port.pin_mac([2, 0, 0, 0, 0, 1]);
/// ```
#[derive(Clone, Debug)]
pub struct HostPort(SwitchPort);

impl HostPort {
    /// Pin `mac` to this port (see [`Switch::pin_mac`]): learning cannot move it, and a frame with it as source from
    /// any other port is dropped.
    ///
    /// # Errors
    /// What the switch said.
    pub fn pin_mac(&self, mac: [u8; 6]) -> Result<(), PinError> {
        self.0.pin_mac(mac)
    }

    /// The port, for sending, taking and counters. It cannot pin.
    #[must_use]
    pub fn port(&self) -> &SwitchPort {
        &self.0
    }
}
