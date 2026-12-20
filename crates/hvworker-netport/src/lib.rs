//! Connects [`hvworker_netswitch::Switch`] to the two guest NIC models without a partition.
//!
//! * [`SwitchHandle`] shares one switch between devices; [`SwitchPort`] is one attached device's port
//!   (`send`, `take`, counters). Dropping the last clone of a port detaches it.
//! * [`SwitchBackend`] is the virtio-net [`hvworker_virtio::net::NetBackend`] of a port.
//! * [`NetvscPort`] gives the netvsc responder a [`SwitchSink`] (guest frames go to the switch) and moves frames
//!   the switch delivered into [`hvworker_vm::netvsc::NetvscLink::inject_frame`].
//! * [`Pump`] drives [`Switch::poll`] with a tick the caller supplies (a counter, never a clock read here) and
//!   moves deliveries to the netvsc ports. virtio ports need no move: the device pulls with `poll_receive`.
//!
//! Bounds are the switch's (`hvworker-netswitch`: 256 frames and 1 MiB per queue, 256 MAC entries, 64 frames per
//! poll, frames of 14..=9014 bytes), all **chosen**, none observed. A frame the switch refuses is counted on the
//! port ([`PortStats::tx_refused`], and the switch's own per-reason counters); a frame a netvsc guest cannot take
//! (over [`hvworker_vm::netvsc::MAX_INJECT_FRAME`]) is counted in [`PortStats::inject_refused`]; a full netvsc
//! inject queue leaves the frame in the port's egress queue ([`PortStats::rx_deferred`]), where the switch bounds
//! it and counts `egress_full`. Nothing is dropped silently.
//!
//! **Lock order.** A netvsc responder calls [`SwitchSink::on_frame`] while it holds its own lock, so the order is
//! responder, then switch. Nothing here takes a responder lock while holding the switch lock. [`NetvscPort::deliver`]
//! and [`NetvscPort::reset`] take the port's delivery lock first, then the switch lock (released before the link's
//! queue lock is taken); the link's queue lock and the per-port statistics lock are leaves, held for no other
//! acquisition. The delivery lock is what keeps a reset from interleaving with a delivery between taking a frame
//! from the port and injecting it.

use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use hvworker_netswitch::Delivery;
pub use hvworker_netswitch::PortId;
use hvworker_netswitch::{Counters, PinError, SendError, Switch, SwitchCounters, SwitchError};
use hvworker_virtio::net::NetBackend;
use hvworker_vm::netvsc::{FrameSink, InjectRefused, MAX_INJECT_QUEUE, NetvscLink};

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
    /// Serialises [`NetvscPort::deliver`] and [`NetvscPort::reset`]; holds the frame a delivery took but the
    /// guest's inject queue could not accept yet.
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
/// use hvworker_netport::SwitchHandle;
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

/// The virtio-net host side of a [`SwitchPort`].
///
/// `transmit` sends to the switch; `poll_receive` takes what the last pump delivered. The receive queue is the
/// port's bounded egress queue, so nothing is copied twice and nothing grows without bound.
#[derive(Debug)]
pub struct SwitchBackend {
    port: SwitchPort,
}

impl SwitchBackend {
    /// A backend on `port`.
    #[must_use]
    pub fn new(port: SwitchPort) -> Self {
        Self { port }
    }

    /// The port, for counters and pumping.
    #[must_use]
    pub fn port(&self) -> &SwitchPort {
        &self.port
    }
}

impl NetBackend for SwitchBackend {
    fn transmit(&mut self, frame: &[u8]) {
        // The refusal is counted on the port and in the switch; the guest's frame is gone either way.
        let _ = self.port.send(frame);
    }

    fn poll_receive(&mut self) -> Option<Vec<u8>> {
        self.port.take()
    }

    fn reset(&mut self) {
        let _ = self.port.reset();
    }

    fn dropped_tx(&self) -> u64 {
        self.port.stats().tx_refused
    }
}

/// The netvsc [`FrameSink`]: frames the guest sends go to the switch.
#[derive(Debug)]
pub struct SwitchSink {
    port: SwitchPort,
}

impl FrameSink for SwitchSink {
    fn on_frame(&mut self, frame: &[u8]) {
        let _ = self.port.send(frame);
    }
}

/// A netvsc responder's attachment: the port, and the responder's [`NetvscLink`] that feeds the guest.
#[derive(Clone, Debug)]
pub struct NetvscPort {
    port: SwitchPort,
    link: NetvscLink,
}

impl NetvscPort {
    /// Attach `link` (the one given to `NetvscResponder::with_link`) to `port`.
    #[must_use]
    pub fn new(port: SwitchPort, link: NetvscLink) -> Self {
        Self { port, link }
    }

    /// The sink to give the responder with `NetvscResponder::with_sink`.
    #[must_use]
    pub fn sink(&self) -> SwitchSink {
        SwitchSink {
            port: self.port.clone(),
        }
    }

    /// The port.
    #[must_use]
    pub fn port(&self) -> &SwitchPort {
        &self.port
    }

    /// Move up to `budget` delivered frames into the guest's inject queue; returns how many were injected.
    ///
    /// Stops, with the frame still on the port, when the inject queue holds [`MAX_INJECT_QUEUE`] frames. If the
    /// queue fills between that check and the injection (another injector), the frame is kept in the port's
    /// deferred slot and tried first at the next call; only a refusal for size drops a frame, counted in
    /// [`PortStats::inject_refused`]. A reset cannot interleave with a delivery: both hold the port's delivery lock.
    #[must_use]
    pub fn deliver(&self, budget: usize) -> usize {
        self.deliver_with(budget, &mut || {})
    }

    /// [`NetvscPort::deliver`] with a hook run after a frame was taken and before it is injected (tests).
    fn deliver_with(&self, budget: usize, between: &mut dyn FnMut()) -> usize {
        let mut deferred = self
            .port
            .0
            .deliver
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let mut injected = 0usize;
        for _ in 0..budget {
            if self.link.queue_len() >= MAX_INJECT_QUEUE {
                if deferred.is_some() || self.port.pending() > 0 {
                    let mut s = self.port.stats_mut();
                    s.rx_deferred = s.rx_deferred.saturating_add(1);
                }
                break;
            }
            let Some(frame) = deferred.take().or_else(|| self.port.take()) else {
                break;
            };
            between();
            match self.link.inject_frame(&frame) {
                Ok(()) => injected += 1,
                Err(InjectRefused::QueueFull) => {
                    // Someone else filled the queue meanwhile: keep the frame, in order, for the next call.
                    *deferred = Some(frame);
                    let mut s = self.port.stats_mut();
                    s.rx_deferred = s.rx_deferred.saturating_add(1);
                    break;
                }
                Err(InjectRefused::TooShort | InjectRefused::TooLong) => {
                    // Too short cannot happen (the switch took only 14 bytes or more), so this is a frame over
                    // `MAX_INJECT_FRAME`: counted, not silent.
                    let mut s = self.port.stats_mut();
                    s.inject_refused = s.inject_refused.saturating_add(1);
                }
            }
        }
        injected
    }

    /// The guest session was reset: drop what waits for it, on the port, in the deferred slot and in the inject
    /// queue. Returns the number of frames dropped.
    #[must_use]
    pub fn reset(&self) -> usize {
        let mut deferred = self
            .port
            .0
            .deliver
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let mut n = self.port.reset();
        if deferred.take().is_some() {
            n += 1;
            let mut s = self.port.stats_mut();
            s.flushed = s.flushed.saturating_add(1);
        }
        while self.link.pop_injected().is_some() {
            n += 1;
        }
        n
    }
}

/// What one [`Pump::pump`] did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PumpOutcome {
    /// The switch's part.
    pub switch: PumpReport,
    /// Frames moved into netvsc inject queues.
    pub injected: usize,
}

/// Drives a switch and the netvsc ports on it. The caller supplies the tick (a counter it increments; the
/// monitor will drive it later).
#[derive(Debug)]
pub struct Pump {
    handle: SwitchHandle,
    netvsc: Vec<NetvscPort>,
}

impl Pump {
    /// A pump for `handle` with no netvsc ports.
    #[must_use]
    pub fn new(handle: SwitchHandle) -> Self {
        Self {
            handle,
            netvsc: Vec::new(),
        }
    }

    /// Also move deliveries for `port`.
    pub fn add_netvsc(&mut self, port: NetvscPort) {
        self.netvsc.push(port);
    }

    /// Stop moving deliveries for `port` and drop the pump's clone of its [`NetvscPort`], so the slot is freed once
    /// the owner's clones are gone too. Returns whether the port was registered.
    pub fn remove_netvsc(&mut self, port: PortId) -> bool {
        let before = self.netvsc.len();
        self.netvsc.retain(|p| p.port.id() != port);
        self.netvsc.len() != before
    }

    /// Poll the switch at `now` (at most `budget` ingress frames), then move deliveries into every netvsc port,
    /// at most `budget` frames each.
    #[must_use]
    pub fn pump(&self, now: u64, budget: usize) -> PumpOutcome {
        let switch = self.handle.pump(now, budget);
        let injected = self.netvsc.iter().map(|p| p.deliver(budget)).sum();
        PumpOutcome { switch, injected }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::TryLockError;

    use super::*;

    fn eth(dst: [u8; 6], src: [u8; 6], tag: u8) -> Vec<u8> {
        let mut f = vec![0u8; 60];
        f[0..6].copy_from_slice(&dst);
        f[6..12].copy_from_slice(&src);
        f[12] = 0x08;
        f[14] = tag;
        f
    }

    const A: [u8; 6] = [2, 0, 0, 0, 0, 1];
    const B: [u8; 6] = [2, 0, 0, 0, 0, 2];

    /// A netvsc port `B` that has `n` frames (tags `0..n`) waiting in its egress queue from a sender port.
    fn netvsc_with_waiting(n: u8) -> (SwitchHandle, NetvscPort, SwitchPort, NetvscLink) {
        let h = SwitchHandle::new();
        let sender = h.attach().unwrap();
        let link = NetvscLink::new();
        let np = NetvscPort::new(h.attach().unwrap(), link.clone());
        // Teach the switch where B is, then send known unicast.
        np.port().send(&eth([0xff; 6], B, 0)).unwrap();
        let _ = h.pump(0, 64);
        while sender.take().is_some() {}
        for t in 0..n {
            sender.send(&eth(B, A, t)).unwrap();
        }
        let _ = h.pump(1, 64);
        (h, np, sender, link)
    }

    #[test]
    fn a_delivery_holds_the_port_delivery_lock_between_taking_and_injecting() {
        let (_h, np, _s, link) = netvsc_with_waiting(3);
        let mut calls = 0;
        let injected = np.deliver_with(8, &mut || {
            calls += 1;
            // A reset (or a second delivery) would block here: the lock is held across the window.
            assert!(
                matches!(
                    np.port().0.deliver.try_lock().map(|_| ()),
                    Err(TryLockError::WouldBlock)
                ),
                "a reset could interleave between take and inject"
            );
        });
        assert_eq!((injected, calls), (3, 3));
        assert_eq!(link.queue_len(), 3);
    }

    #[test]
    fn a_frame_refused_because_the_queue_filled_meanwhile_is_kept_in_order_not_lost() {
        let (_h, np, _s, link) = netvsc_with_waiting(3);
        let mut filled = false;
        let injected = np.deliver_with(8, &mut || {
            if !filled {
                filled = true;
                // Another injector fills the guest's queue after the length check and before this injection.
                for _ in 0..MAX_INJECT_QUEUE {
                    link.inject_frame(&eth(A, B, 0xee)).unwrap();
                }
            }
        });
        assert_eq!(injected, 0);
        let st = np.port().stats();
        assert_eq!(st.inject_refused, 0, "a full queue is not a size refusal");
        assert_eq!(st.rx_deferred, 1);
        // The guest drains; the kept frame (tag 0) goes first, then 1 and 2: nothing lost, order kept.
        while link.pop_injected().is_some() {}
        assert_eq!(np.deliver(8), 3);
        let tags: Vec<u8> = std::iter::from_fn(|| link.pop_injected())
            .map(|f| f[14])
            .collect();
        assert_eq!(tags, [0, 1, 2]);
    }

    #[test]
    fn a_reset_drops_the_kept_frame_too() {
        let (_h, np, _s, link) = netvsc_with_waiting(2);
        let mut filled = false;
        let _ = np.deliver_with(8, &mut || {
            if !filled {
                filled = true;
                for _ in 0..MAX_INJECT_QUEUE {
                    link.inject_frame(&eth(A, B, 0xee)).unwrap();
                }
            }
        });
        // 1 kept + 1 still on the port + 64 in the link.
        assert_eq!(np.reset(), 1 + 1 + MAX_INJECT_QUEUE);
        assert_eq!(np.deliver(8), 0);
        assert_eq!(link.queue_len(), 0);
    }

    #[test]
    fn the_wiring_and_the_link_reconcile_after_a_run() {
        let (_h, np, _s, link) = netvsc_with_waiting(10);
        assert_eq!(np.deliver(4), 4);
        assert_eq!(np.reset(), 4 + 6);
        let st = np.port().stats();
        // 4 were handed to the guest, 6 were flushed from the port; the 4 handed over were taken back by the reset.
        assert_eq!((st.rx_frames, st.flushed), (4, 6));
        assert_eq!(link.popped(), 4);
        assert_eq!(link.queue_len(), 0);
    }
}
