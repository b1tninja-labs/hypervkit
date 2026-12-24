//! The in-process switch of `--net-switch`: one switch, the guest's port, and optionally a protocol peer (ARP, ICMP echo,
//! DHCP) on a second port. `hypervkit-monitor` cannot depend on the switch crates, so this module builds the pieces and hands the
//! monitor a [`hypervkit_monitor::NetBackendFactory`] and a [`hypervkit_monitor::NetPump`] hook; the monitor calls the hook from its own thread (no thread is
//! started here).
//!
//! **Units.** The monitor gives the hook milliseconds. The switch ages MACs after 300 ticks and holds a moved address for
//! 10, both meant as seconds, so the hook converts: the switch and the peer see `millis / 1000`.

/// The most leases, and so the most addresses of a `--net-dhcp` pool (the peer's `MAX_LEASES`).
pub const MAX_LEASES: usize = 16;

/// The MAC of the peer (locally administered, unicast; the guest's is `hypervkit_monitor::pci_host::NET_MAC`, ending in 1).
pub const PEER_MAC: [u8; 6] = [0x02, 0, 0, 0, 0, 0x02];
/// Ingress frames the switch forwards per pump call, and so per call of the hook (the peer reads at most 64 more).
pub const PUMP_BUDGET: usize = 64;
/// Default DHCP pool: first address (last octet) and size.
pub const DEFAULT_POOL: (u8, u8) = (15, 4);
/// Lease time the peer hands out, in seconds.
pub const LEASE_SECS: u32 = 3600;

/// What `--net-peer` asked for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeerOption {
    /// The peer's IPv4 address.
    pub ip: [u8; 4],
    /// The DHCP pool as (first last-octet, size), or none.
    pub dhcp: Option<(u8, u8)>,
}

#[cfg(feature = "test-net")]
mod sim;
#[cfg(feature = "test-net")]
pub use sim::{NetSim, build, build_with_guest_mac};

#[cfg(not(feature = "test-net"))]
mod absent;
#[cfg(not(feature = "test-net"))]
pub use absent::{NetSim, build, build_with_guest_mac};
