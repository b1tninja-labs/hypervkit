//! Every bound of the NAT. All are the host's **chosen** values, none observed.

/// Frames taken from the switch port by one poll (the plan's "64 per poll").
pub const INPUT_FRAMES: usize = 64;
/// Frames of data, datagrams and resets one tick queues for the guest.
pub const OUTPUT_PER_TICK: usize = 64;
/// Frames waiting to be taken from the NAT; further ones are dropped and counted (TCP retransmits).
pub const OUTPUT_QUEUE: usize = 192;
/// TCP connections, the ones still closing included.
pub const TCP_FLOWS: usize = 64;
/// UDP flows.
pub const UDP_FLOWS: usize = 64;
/// DNS queries waiting for the host resolver.
pub const DNS_PENDING: usize = 16;
/// Addresses in one DNS answer.
pub const DNS_ANSWERS: usize = 8;
/// Host connects running at once (each holds a thread).
pub const CONNECT_THREADS: usize = 32;
/// Host name resolutions running at once (each holds a thread).
pub const RESOLVE_THREADS: usize = 16;
/// DHCP leases, one per client MAC; the least recently used one makes room.
pub const LEASES: usize = 8;
/// Bytes from the guest not yet written to the host, per connection (also the receive window).
pub const TO_HOST_BYTES: usize = 128 * 1024;
/// Bytes from the host not yet acknowledged by the guest, per connection.
pub const TO_GUEST_BYTES: usize = 128 * 1024;
/// Datagrams read from one UDP flow in one tick.
pub const UDP_READS_PER_TICK: usize = 4;
/// Largest UDP payload carried either way (1500 MTU less the IPv4 and UDP headers; nothing is fragmented).
pub const UDP_PAYLOAD: usize = 1472;
/// TCP maximum segment size on the guest side.
pub const MSS: u16 = 1460;
/// Segments toward the guest sent and not yet acknowledged, over all connections together: the guest's receive path may
/// hold only a few frames (4 to 20 by a reading of driver source, not measured), and the NAT sends much faster than it
/// drains. A connection alone gets all of them. So that none is shut out by another's, each may always have
/// [`FLIGHT_SEGMENTS_MIN`] of its own (two, so that a guest that acknowledges every second segment does not wait for its
/// delayed acknowledgment), and up to two more while duplicate acknowledgments say that segments have arrived; the
/// total can therefore pass this with several connections busy.
pub const FLIGHT_SEGMENTS: usize = 8;
/// Segments one connection may have in flight whatever the others hold (see [`FLIGHT_SEGMENTS`]).
pub const FLIGHT_SEGMENTS_MIN: usize = 2;
/// Retransmissions before a connection is reset.
pub const RETRIES: u32 = 8;
/// First retransmission timeout, in milliseconds; it doubles up to [`RTO_MAX_MS`].
pub const RTO_MS: u64 = 1_000;
/// Largest retransmission timeout, also the longest interval between probes of a closed window. A maximum may be no less
/// than 60 s (RFC 6298 section 2, rule 2.5). With [`RETRIES`] a silent guest is reset after about four minutes, over the
/// 100 s of RFC 9293 section 3.8.3.
pub const RTO_MAX_MS: u64 = 60_000;
/// A UDP flow with no datagram for this long is closed.
pub const UDP_IDLE_MS: u64 = 60_000;
/// An open TCP connection with no segment and no host data for this long is reset.
pub const TCP_IDLE_MS: u64 = 15 * 60_000;
/// A connection that has not completed its handshake with the guest after this long is dropped.
pub const HANDSHAKE_MS: u64 = 30_000;
/// How long a closed connection is remembered to acknowledge a repeated FIN.
pub const TIME_WAIT_MS: u64 = 5_000;
/// A name resolution not answered after this long is reported to the guest as a server failure.
pub const DNS_WAIT_MS: u64 = 10_000;
/// Timeout of one host connect.
pub const CONNECT_TIMEOUT_MS: u64 = 15_000;
