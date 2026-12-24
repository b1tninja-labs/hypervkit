//! Connects [`hypervkit_netswitch::Switch`] to the two guest NIC models without a partition.
//!
//! * [`SwitchHandle`] shares one switch between devices; [`SwitchPort`] is one attached device's port
//!   (`send`, `take`, counters). Dropping the last clone of a port detaches it. Both are `hypervkit-netswitch`'s.
//! * [`SwitchBackend`] is the virtio-net [`hypervkit_virtio::net::NetBackend`] of a port.
//! * [`NetVspPort`] gives the netvsc responder a [`SwitchSink`] (guest frames go to the switch) and moves frames
//!   the switch delivered into [`hypervkit_netvsp::NetVspLink::inject_frame`].
//! * [`Pump`] drives [`hypervkit_netswitch::Switch::poll`] with a tick the caller supplies (a counter, never a clock read here) and
//!   moves deliveries to the netvsc ports. virtio ports need no move: the device pulls with `poll_receive`.
//!
//! Bounds are the switch's (`hypervkit-netswitch`: 256 frames and 1 MiB per queue, 256 MAC entries, 64 frames per
//! poll, frames of 14..=9014 bytes), all **chosen**, none observed. A frame the switch refuses is counted on the
//! port ([`PortStats::tx_refused`], and the switch's own per-reason counters); a frame a netvsc guest cannot take
//! (over [`hypervkit_netvsp::MAX_INJECT_FRAME`]) is counted in [`PortStats::inject_refused`]; a full netvsc
//! inject queue leaves the frame in the port's egress queue ([`PortStats::rx_deferred`]), where the switch bounds
//! it and counts `egress_full`. Nothing is dropped silently.
//!
//! **Lock order.** A netvsc responder calls [`SwitchSink::on_frame`] while it holds its own lock, so the order is
//! responder, then switch. Nothing here takes a responder lock while holding the switch lock. [`NetVspPort::deliver`]
//! and [`NetVspPort::reset`] take the port's delivery lock first, then the switch lock (released before the link's
//! queue lock is taken); the link's queue lock and the per-port statistics lock are leaves, held for no other
//! acquisition. The delivery lock is what keeps a reset from interleaving with a delivery between taking a frame
//! from the port and injecting it.

pub use hypervkit_netswitch::{
    HostPort, MAX_TICK_STEP, PortId, PortStats, PumpReport, SwitchHandle, SwitchPort,
};
use hypervkit_netvsp::{FrameSink, InjectRefused, MAX_INJECT_QUEUE, NetVspLink};
use hypervkit_virtio::net::NetBackend;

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

/// A netvsc responder's attachment: the port, and the responder's [`NetVspLink`] that feeds the guest.
#[derive(Clone, Debug)]
pub struct NetVspPort {
    port: SwitchPort,
    link: NetVspLink,
}

impl NetVspPort {
    /// Attach `link` (the one given to `NetVspResponder::with_link`) to `port`.
    #[must_use]
    pub fn new(port: SwitchPort, link: NetVspLink) -> Self {
        Self { port, link }
    }

    /// The sink to give the responder with `NetVspResponder::with_sink`.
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

    /// [`NetVspPort::deliver`] with a hook run after a frame was taken and before it is injected (tests).
    fn deliver_with(&self, budget: usize, between: &mut dyn FnMut()) -> usize {
        let mut deferred = self.port.delivery_slot();
        let mut injected = 0usize;
        for _ in 0..budget {
            if self.link.queue_len() >= MAX_INJECT_QUEUE {
                if deferred.is_some() || self.port.pending() > 0 {
                    self.port
                        .count(|s| s.rx_deferred = s.rx_deferred.saturating_add(1));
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
                    self.port
                        .count(|s| s.rx_deferred = s.rx_deferred.saturating_add(1));
                    break;
                }
                Err(InjectRefused::TooShort | InjectRefused::TooLong) => {
                    // Too short cannot happen (the switch took only 14 bytes or more), so this is a frame over
                    // `MAX_INJECT_FRAME`: counted, not silent.
                    self.port
                        .count(|s| s.inject_refused = s.inject_refused.saturating_add(1));
                }
            }
        }
        injected
    }

    /// The guest session was reset: drop what waits for it, on the port, in the deferred slot and in the inject
    /// queue. Returns the number of frames dropped.
    #[must_use]
    pub fn reset(&self) -> usize {
        let mut deferred = self.port.delivery_slot();
        let mut n = self.port.reset();
        if deferred.take().is_some() {
            n += 1;
            self.port.count(|s| s.flushed = s.flushed.saturating_add(1));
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
    netvsc: Vec<NetVspPort>,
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
    pub fn add_netvsc(&mut self, port: NetVspPort) {
        self.netvsc.push(port);
    }

    /// Stop moving deliveries for `port` and drop the pump's clone of its [`NetVspPort`], so the slot is freed once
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
    fn netvsc_with_waiting(n: u8) -> (SwitchHandle, NetVspPort, SwitchPort, NetVspLink) {
        let h = SwitchHandle::new();
        let sender = h.attach().unwrap();
        let link = NetVspLink::new();
        let np = NetVspPort::new(h.attach().unwrap(), link.clone());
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
                np.port().delivery_held(),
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
