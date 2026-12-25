//! A user-mode NAT for the in-process Ethernet switch (option C of `docs/ethernet-nic-plan.md`).
//!
//! The NAT is one more port on a [`hypervkit_netswitch::SwitchHandle`] and gives a guest outbound networking through
//! ordinary host sockets: no driver, no administrator rights, no change to any host adapter. Nothing listens: there
//! are no inbound connections.
//!
//! * [`Nat`] is the protocol core: bytes in, bytes out, time supplied by the caller, sockets behind the [`Sockets`]
//!   trait. It does not touch the network itself and is tested with a fake.
//! * [`StdSockets`] is the socket layer over `std::net` (non-blocking sockets; connect and name resolution run on
//!   short-lived threads because `std` has no non-blocking form of either).
//! * [`NatPort`] joins a [`Nat`] to a switch port.
//!
//! # What the guest sees
//!
//! | | |
//! |---|---|
//! | subnet | 10.0.2.0/24 |
//! | gateway | 10.0.2.2 (answers ARP and ICMP echo) |
//! | name server | 10.0.2.3 (UDP 53; TCP 53 only when forwarding, see [`Dns`]) |
//! | DHCP pool | 10.0.2.15 to 10.0.2.22, by client MAC |
//!
//! # What is refused
//!
//! Destinations are judged by [`Policy`]. By default the host's loopback, link-local, multicast, broadcast, reserved
//! and own addresses are refused, and so are private and shared address space. A refused TCP connection is reset; a
//! refused datagram is dropped and counted.
//!
//! # Protocol limits
//!
//! IPv4 only, no fragments, no IP options forwarded. ICMP is answered for the gateway only. TCP toward the guest is
//! minimal: it takes segments in order only (RFC 9293 section 3.10.7.4 says later ones SHOULD be held; here they are
//! dropped and acknowledged, the link being an ordered in-process queue), and negotiates MSS (section 3.7.1) and window
//! scale (RFC 7323 section 2.2). Toward the guest it has slow start, congestion avoidance, fast retransmit and fast
//! recovery (RFC 5681 sections 3.1 and 3.2) with limited transmit, the `NewReno` response to partial acknowledgments
//! (RFC 6582 section 3.2), and a cap of [`limits::FLIGHT_SEGMENTS`] segments in flight. A third duplicate
//! acknowledgment or a timeout resends the oldest unacknowledged segment; after a timeout the rest follows in slow
//! start. It has no SACK, timestamps, urgent data, ECN, round-trip time estimate (the first timeout is fixed,
//! [`limits::RTO_MS`], and the backoff ends at any new acknowledgment) or restart window after an idle period
//! (RFC 5681 section 4.1).
//!
//! All guest input is hostile: every table, buffer and per-poll amount is bounded (the constants of [`limits`]) and
//! every frame or request that is not served is counted in [`Counters`].

mod dhcp;
mod dns;
pub mod limits;
mod nat;
mod policy;
mod port;
mod sockets;
mod tcp;
mod wire;

pub use nat::{Counters, DNS_IP, Dns, GATEWAY_IP, GATEWAY_MAC, Nat, NatConfig, POOL_FIRST};
pub use policy::{Policy, Refusal};
pub use port::{AttachError, NatPort};
pub use sockets::{ReadStatus, ResolveStatus, SocketId, Sockets, StdSockets, TcpStatus};

#[cfg(test)]
mod tests;
