//! `hypervkit-guestlink`: a byte relay between the guest's virtio-vsock connections and local clients
//! (`docs/vsock-hyperward.md` sections 2.2 to 2.5).
//!
//! The monitor thread is the only owner of a [`hypervkit_virtio::vsock::VsockBackend`]. This crate never shares it:
//! other threads talk to a [`Relay`] through bounded per-connection buffers, and the monitor moves bytes between
//! those buffers and the backend by calling [`Relay::pump`], which never blocks and never does socket I/O. A
//! [`LinkHandle`] (cloneable, like the monitor's `ConsoleInput`) wakes the monitor through a caller-supplied
//! [`Waker`] whenever a thread leaves work for it.
//!
//! * [`GuestChannel`] and [`GuestLink`] are the in-process view: open a channel to a guest port, read, write,
//!   shut down, all non-blocking.
//! * [`LinkHandle::serve_loopback`] adds a listener on `127.0.0.1`: each local client becomes one vsock connection
//!   to a guest port, with two threads per client moving bytes between its `TcpStream` and the buffers.
//!
//! A local FIN is a half close: the relay sends SHUTDOWN with only the send flag after the request drains, the
//! guest's reply keeps flowing to the client, and the relay completes the clean disconnect when the guest ends
//! its side (`virtio:virtio-1.4§5.10.6.5`).
//!
//! The relay moves bytes and never parses frames.
//!
//! [`hvsock`] and [`HvSockLink`] are the Hyper-V socket carrier for Windows guests (rungs R6 and R7 of
//! `docs/windows-guest-services-plan.md`): a pure service-id and state-machine module, and a [`GuestLink`] over it
//! with an in-process peer ([`HvSockPeer`]) standing where the `VMBus` side will stand. `hypervkit-agent-protocol` is hyperward's
//! length-framed protocol. None of it starts a partition. [`hvsock_wire`] joins the link to the `VMBus` connect request and result
//! messages (types 21 and 23, codecs in `hypervkit-vmbus`) without opening a channel.
//!
//! # Security boundary
//!
//! A loopback TCP port has **no access control**: any local process can connect and, through the guest agent,
//! reach whatever the agent offers. It is a carrier for a proof on a development host. A production carrier must
//! be access controlled (a named pipe with an ACL, for instance) and is not part of this crate. The listener
//! binds `127.0.0.1` only, never an unspecified address; the number of relay connections and the bytes buffered
//! per connection are capped ([`RelayConfig`]).

mod channel;
mod clock;
pub mod hvsock;
mod hvsock_link;
mod hvsock_relay;
pub mod hvsock_wire;
mod pipe;
mod relay;
mod waker;

pub use channel::{CarrierEnd, ChannelState, CloseCause, GuestChannel, GuestLink};
pub use clock::Clock;
pub use hvsock_link::{
    ConnId, DEFAULT_HVSOCK_CONNECTIONS, HVSOCK_TOTAL_MEMORY_CAP, HvSockError, HvSockLink,
    HvSockPeer, HvSockStats, MAX_HVSOCK_CONNECTIONS, PeerEvent, close_cause,
};
pub use hvsock_relay::{
    DEFAULT_HV_CONNECT_TIMEOUT, DEFAULT_HV_IDLE_TIMEOUT, DEFAULT_RELAY_CONNECTIONS, HvSockRelay,
    HvSockRelayConfig, HvSockRelayStats, MIN_LINK_BYTES_PER_CONNECTION, RELAY_TOTAL_MEMORY_CAP,
};
pub use relay::{
    DEFAULT_CONN_BUFFER, DEFAULT_CONNECT_TIMEOUT, DEFAULT_MAX_CONNECTIONS, LinkHandle,
    MAX_CONN_BUFFER, MAX_CONNECT_TIMEOUT, MAX_RELAY_CONNECTIONS, MIN_CONN_BUFFER,
    MIN_CONNECT_TIMEOUT, PumpReport, RELAY_TOTAL_BUFFER_CAP, Relay, RelayConfig, RelayStats,
};
pub use waker::{NoopWaker, Waker};
