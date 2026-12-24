//! Connects [`hypervkit_netswitch::Switch`] to the two guest NIC models without a partition.
//!
//! * [`SwitchHandle`] shares one switch between devices; [`SwitchPort`] is one attached device's port
//!   (`send`, `take`, counters). Dropping the last clone of a port detaches it. Both are `hypervkit-netswitch`'s.
//! * `SwitchBackend` (feature `virtio`) is the virtio-net `hypervkit_virtio::net::NetBackend` of a port.
//! * `NetVspPort` (feature `netvsp`) gives the netvsc responder a `SwitchSink` (guest frames go to the switch) and moves frames
//!   the switch delivered into `hypervkit_netvsp::NetVspLink::inject_frame`.
//! * `Pump` drives [`hypervkit_netswitch::Switch::poll`] with a tick the caller supplies (a counter, never a clock read here) and
//!   moves deliveries to the netvsc ports. virtio ports need no move: the device pulls with `poll_receive`.
//!
//! Bounds are the switch's (`hypervkit-netswitch`: 256 frames and 1 MiB per queue, 256 MAC entries, 64 frames per
//! poll, frames of 14..=9014 bytes), all **chosen**, none observed. A frame the switch refuses is counted on the
//! port ([`PortStats::tx_refused`], and the switch's own per-reason counters); a frame a netvsc guest cannot take
//! (over `hypervkit_netvsp::MAX_INJECT_FRAME`) is counted in [`PortStats::inject_refused`]; a full netvsc
//! inject queue leaves the frame in the port's egress queue ([`PortStats::rx_deferred`]), where the switch bounds
//! it and counts `egress_full`. Nothing is dropped silently.
//!
//! **Lock order.** A netvsc responder calls `SwitchSink::on_frame` while it holds its own lock, so the order is
//! responder, then switch. Nothing here takes a responder lock while holding the switch lock. `NetVspPort::deliver`
//! and `NetVspPort::reset` take the port's delivery lock first, then the switch lock (released before the link's
//! queue lock is taken); the link's queue lock and the per-port statistics lock are leaves, held for no other
//! acquisition. The delivery lock is what keeps a reset from interleaving with a delivery between taking a frame
//! from the port and injecting it.

pub use hypervkit_netswitch::{
    HostPort, MAX_TICK_STEP, PortId, PortStats, PumpReport, SwitchHandle, SwitchPort,
};

#[cfg(feature = "virtio")]
mod virtio;
#[cfg(feature = "virtio")]
pub use virtio::SwitchBackend;

#[cfg(feature = "netvsp")]
mod vsp;
#[cfg(feature = "netvsp")]
pub use vsp::{NetVspPort, Pump, PumpOutcome, SwitchSink};
