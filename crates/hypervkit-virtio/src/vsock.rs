//! The socket device (`virtio:virtio-1.4§5.10`): device ID 19, three queues (`rx` 0, `tx` 1, `event` 2), one
//! configuration field (`guest_cid`), stream sockets only.
//!
//! The host end is a [`VsockBackend`]: the connection table of the host's well-known CID 2
//! (`virtio:virtio-1.4§5.10.4`) with a listener API ([`VsockBackend::listen`], [`VsockBackend::accept`]),
//! host-initiated connections ([`VsockBackend::connect`]) and per-connection byte streams
//! ([`VsockBackend::send`], [`VsockBackend::recv`]). [`VsockDevice`] is the virtqueue plumbing around it.
//!
//! The device never talks to a real socket: a caller (a relay, a test) drives the backend. The transport only
//! serves the queue the driver kicked, so after the host changes the backend (a `send`, a `connect`, a `recv`
//! that frees credit) or after the guest sent a packet that provokes a reply (REQUEST, CREDIT_REQUEST, ...), the
//! caller must `VirtioPciDevice::pump` so the replies reach the `rx` queue.
//!
//! # Flow control
//!
//! Each direction of each connection is credit based (`virtio:virtio-1.4§5.10.6.3`). The host advertises
//! `buf_alloc` (its receive buffer, [`DEFAULT_BUF_ALLOC`] unless changed) and a `fwd_cnt` that counts the bytes
//! the host application consumed with `recv`. The guest may therefore have at most `buf_alloc` bytes in flight;
//! more is a credit violation and the connection is reset (unconfirmed: the specification forbids sending
//! without space, `virtio:virtio-1.4§5.10.6.3.1`, but names no device reaction). The host sends RW packets only
//! while `peer_buf_alloc - (tx_cnt - peer_fwd_cnt)` is positive, asks with CREDIT_REQUEST when it is not, and
//! answers CREDIT_REQUEST with CREDIT_UPDATE. When `recv` frees at least half of `buf_alloc` the host also sends
//! a CREDIT_UPDATE unasked, and it always does when the guest had seen the buffer as full (the timing is policy:
//! the specification only says an unasked CREDIT_UPDATE is valid).
//!
//! # Not confirmed
//!
//! Marked "unconfirmed" where they occur: the feature handling (stream is always served), the reaction to a
//! credit violation, to a packet for a CID other than the host, to an unknown operation and to a reserved
//! upper-CID bit, the 64 KiB payload cap, and the PCI class code.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};

use crate::device::{Budget, Served, VirtioDevice};
use crate::mmio::{F_EVENT_IDX, F_INDIRECT_DESC};
use crate::queue::Queue;
use hypervkit_mem::GuestMemory;

/// Socket device ID (`virtio:virtio-1.4§5.10.1`).
pub const DEVICE_ID: u32 = 19;
/// `rx` queue (`virtio:virtio-1.4§5.10.2`).
pub const RXQ: u16 = 0;
/// `tx` queue (`virtio:virtio-1.4§5.10.2`).
pub const TXQ: u16 = 1;
/// `event` queue (`virtio:virtio-1.4§5.10.2`).
pub const EVENTQ: u16 = 2;
/// VIRTIO_VSOCK_F_STREAM (`virtio:virtio-1.4§5.10.3`, bit 0).
pub const F_STREAM: u64 = 1 << 0;
/// VIRTIO_VSOCK_F_NO_IMPLIED_STREAM (`virtio:virtio-1.4§5.10.3`, bit 2). The device SHOULD offer it
/// (`virtio:virtio-1.4§5.10.3.2`). VIRTIO_VSOCK_F_SEQPACKET (bit 1) is never offered.
pub const F_NO_IMPLIED_STREAM: u64 = 1 << 2;
/// Length of `struct virtio_vsock_config`: `le64 guest_cid` (`virtio:virtio-1.4§5.10.4`).
pub const CONFIG_LEN: usize = 8;
/// The well-known CID of the host (`virtio:virtio-1.4§5.10.4`).
pub const HOST_CID: u64 = 2;
/// Length of `struct virtio_vsock_hdr` (`virtio:virtio-1.4§5.10.6`): 8 + 8 + 4 + 4 + 4 + 2 + 2 + 4 + 4 + 4.
pub const HDR_LEN: usize = 44;
/// VIRTIO_VSOCK_TYPE_STREAM (`virtio:virtio-1.4§5.10.6.2`).
pub const TYPE_STREAM: u16 = 1;
/// VIRTIO_VSOCK_TYPE_SEQPACKET (`virtio:virtio-1.4§5.10.6.2`); not served.
pub const TYPE_SEQPACKET: u16 = 2;
/// VIRTIO_VSOCK_OP_INVALID (`virtio:virtio-1.4§5.10.6`).
pub const OP_INVALID: u16 = 0;
/// VIRTIO_VSOCK_OP_REQUEST.
pub const OP_REQUEST: u16 = 1;
/// VIRTIO_VSOCK_OP_RESPONSE.
pub const OP_RESPONSE: u16 = 2;
/// VIRTIO_VSOCK_OP_RST.
pub const OP_RST: u16 = 3;
/// VIRTIO_VSOCK_OP_SHUTDOWN.
pub const OP_SHUTDOWN: u16 = 4;
/// VIRTIO_VSOCK_OP_RW.
pub const OP_RW: u16 = 5;
/// VIRTIO_VSOCK_OP_CREDIT_UPDATE.
pub const OP_CREDIT_UPDATE: u16 = 6;
/// VIRTIO_VSOCK_OP_CREDIT_REQUEST.
pub const OP_CREDIT_REQUEST: u16 = 7;
/// Shutdown flag "the peer will not receive any more data" (`virtio:virtio-1.4§5.10.6.5`, "bit 0"; the
/// `#define` there gives the bit number 0, the mask is 1).
pub const SHUTDOWN_RECEIVE: u32 = 1;
/// Shutdown flag "the peer will not send any more data" (`virtio:virtio-1.4§5.10.6.5`, bit 1, mask 2).
pub const SHUTDOWN_SEND: u32 = 2;
/// VIRTIO_VSOCK_EVENT_TRANSPORT_RESET (`virtio:virtio-1.4§5.10.6.7`).
pub const EVENT_TRANSPORT_RESET: u32 = 0;
/// Size of `struct virtio_vsock_event`: `le32 id`.
pub const EVENT_LEN: usize = 4;
/// Largest payload accepted from the guest or put in one RW packet (unconfirmed: the specification names no
/// limit; 64 KiB is what the Linux driver uses, from the author's knowledge).
pub const MAX_PAYLOAD: usize = 65536;
/// The receive buffer the host advertises for a connection unless [`VsockBackend::set_buf_alloc`] changed it.
pub const DEFAULT_BUF_ALLOC: u32 = 65536;
/// Most bytes [`VsockBackend::send`] holds for one connection while the guest has no credit or no buffer.
pub const MAX_OUTBOX: usize = 1 << 20;
/// Most connections (live or closed and not yet released) the backend keeps.
pub const MAX_CONNECTIONS: usize = 1024;
/// Most accepted-but-not-taken connections per listener; one more is answered with RST
/// (`virtio:virtio-1.4§5.10.6.5`: "insufficient resources").
pub const MAX_BACKLOG: usize = 128;
/// Most control packets (RST, RESPONSE, credit updates, ...) the backend queues for the guest. A guest that posts
/// no `rx` buffers while it floods packets for unknown tuples or duplicate REQUESTs cannot grow the queue past
/// this: beyond it an RST *answering a guest packet* is dropped (the guest learns nothing about that tuple, which
/// is what a lost RST would do anyway). RSTs for connections the host itself ends, credit updates and the replies
/// of a live handshake are not guest-flood replies and are not dropped, so the queue can exceed this by what the
/// connection table (at most [`MAX_CONNECTIONS`]) can legitimately queue.
pub const MAX_PENDING_CTL: usize = 4096;
/// First port of the range [`VsockBackend::connect`] draws its local port from.
pub const EPHEMERAL_BASE: u32 = 0x4000_0000;

/// A decoded `struct virtio_vsock_hdr` (`virtio:virtio-1.4§5.10.6`), fields in their natural order.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VsockHdr {
    /// Source CID.
    pub src_cid: u64,
    /// Destination CID.
    pub dst_cid: u64,
    /// Source port.
    pub src_port: u32,
    /// Destination port.
    pub dst_port: u32,
    /// Payload length in bytes.
    pub len: u32,
    /// Socket type ([`TYPE_STREAM`]).
    pub ty: u16,
    /// Operation (`OP_*`).
    pub op: u16,
    /// Operation flags (SHUTDOWN flags).
    pub flags: u32,
    /// The sender's receive buffer for this connection.
    pub buf_alloc: u32,
    /// The sender's free-running count of bytes it consumed.
    pub fwd_cnt: u32,
}

impl VsockHdr {
    /// Decode the 44 little-endian bytes.
    pub fn parse(b: &[u8; HDR_LEN]) -> Self {
        let u16_at = |i: usize| u16::from_le_bytes([b[i], b[i + 1]]);
        let u32_at = |i: usize| u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]);
        let u64_at = |i: usize| u64::from(u32_at(i)) | u64::from(u32_at(i + 4)) << 32;
        Self {
            src_cid: u64_at(0),
            dst_cid: u64_at(8),
            src_port: u32_at(16),
            dst_port: u32_at(20),
            len: u32_at(24),
            ty: u16_at(28),
            op: u16_at(30),
            flags: u32_at(32),
            buf_alloc: u32_at(36),
            fwd_cnt: u32_at(40),
        }
    }

    /// Encode as 44 little-endian bytes.
    pub fn to_bytes(&self) -> [u8; HDR_LEN] {
        let mut b = [0u8; HDR_LEN];
        b[0..8].copy_from_slice(&self.src_cid.to_le_bytes());
        b[8..16].copy_from_slice(&self.dst_cid.to_le_bytes());
        b[16..20].copy_from_slice(&self.src_port.to_le_bytes());
        b[20..24].copy_from_slice(&self.dst_port.to_le_bytes());
        b[24..28].copy_from_slice(&self.len.to_le_bytes());
        b[28..30].copy_from_slice(&self.ty.to_le_bytes());
        b[30..32].copy_from_slice(&self.op.to_le_bytes());
        b[32..36].copy_from_slice(&self.flags.to_le_bytes());
        b[36..40].copy_from_slice(&self.buf_alloc.to_le_bytes());
        b[40..44].copy_from_slice(&self.fwd_cnt.to_le_bytes());
        b
    }
}

/// Handle of one connection in a [`VsockBackend`]; never reused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ConnId(pub u64);

/// Where a connection is in its life.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConnState {
    /// The host sent REQUEST and waits for RESPONSE.
    Connecting,
    /// Data flows both ways.
    Established,
    /// The host asked for a clean disconnect: queued data drains, then SHUTDOWN goes out and the host waits for
    /// the guest's RST (`virtio:virtio-1.4§5.10.6.5`). No more `send`.
    Closing,
    /// Over; see [`CloseReason`]. Data received before the end can still be read with `recv`.
    Closed,
}

/// Why a connection is [`ConnState::Closed`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CloseReason {
    /// The guest answered a REQUEST with RST (no listener there).
    Refused,
    /// The guest reset the connection.
    Reset,
    /// Both sides shut down and the host answered with RST (clean disconnect).
    Shutdown,
    /// The guest sent more than the advertised buffer allows; the host reset it (unconfirmed policy).
    CreditViolation,
    /// The guest sent RW before the connection was established or after it said it would not send (unconfirmed
    /// policy).
    Protocol,
    /// The transport was reset (event queue, a driver reset or a guest CID change,
    /// `virtio:virtio-1.4§5.10.6.7.1`).
    TransportReset,
}

/// Why a [`VsockBackend`] call was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VsockError {
    /// The CID is one of the reserved ones (`virtio:virtio-1.4§5.10.4`).
    ReservedCid,
    /// `listen` on a port that already has a listener.
    PortInUse,
    /// `connect` to a CID that is not the guest.
    NoRoute,
    /// No such connection.
    UnknownConn,
    /// The connection is not established (still connecting or closed).
    NotConnected,
    /// The connection no longer takes data in this direction.
    Shutdown,
    /// Too many connections.
    TooMany,
}

impl std::fmt::Display for VsockError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::ReservedCid => "reserved CID",
            Self::PortInUse => "port already has a listener",
            Self::NoRoute => "no route to that CID",
            Self::UnknownConn => "unknown connection",
            Self::NotConnected => "connection not established",
            Self::Shutdown => "connection shut down",
            Self::TooMany => "too many connections",
        })
    }
}

impl std::error::Error for VsockError {}

/// A snapshot of one connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConnInfo {
    /// The guest's port.
    pub guest_port: u32,
    /// The host's port.
    pub host_port: u32,
    /// Life stage.
    pub state: ConnState,
    /// Set once the connection is closed.
    pub reason: Option<CloseReason>,
    /// The guest said it will send no more (SHUTDOWN with the send flag).
    pub peer_send_shutdown: bool,
    /// The guest said it will receive no more.
    pub peer_receive_shutdown: bool,
    /// Bytes received and not yet consumed with `recv`.
    pub readable: usize,
    /// Bytes handed to `send` and not yet delivered to the guest.
    pub unsent: usize,
    /// Guest-granted credit right now: how many payload bytes the host may send.
    pub peer_free: u32,
    /// The host's `fwd_cnt` (bytes consumed with `recv`).
    pub fwd_cnt: u32,
    /// Bytes of RW payload the host has put on the wire.
    pub tx_cnt: u32,
}

#[derive(Debug)]
#[allow(clippy::struct_excessive_bools)] // independent protocol flags, each set and cleared on its own
struct Conn {
    guest_port: u32,
    host_port: u32,
    state: ConnState,
    reason: Option<CloseReason>,
    inbox: VecDeque<u8>,
    outbox: VecDeque<u8>,
    buf_alloc: u32,
    fwd_cnt: u32,
    last_fwd_sent: u32,
    tx_cnt: u32,
    peer_buf_alloc: u32,
    peer_fwd_cnt: u32,
    peer_send_shut: bool,
    peer_recv_shut: bool,
    credit_requested: bool,
    credit_update_queued: bool,
    shutdown_pending: bool,
    /// The host said it will send no more (SHUTDOWN with the send flag, `shutdown_send`).
    host_send_shut: bool,
    /// A send-only SHUTDOWN is waiting to go out once the outbox has drained.
    send_shut_pending: bool,
}

impl Conn {
    fn new(guest_port: u32, host_port: u32, state: ConnState, buf_alloc: u32) -> Self {
        Self {
            guest_port,
            host_port,
            state,
            reason: None,
            inbox: VecDeque::new(),
            outbox: VecDeque::new(),
            buf_alloc,
            fwd_cnt: 0,
            last_fwd_sent: 0,
            tx_cnt: 0,
            peer_buf_alloc: 0,
            peer_fwd_cnt: 0,
            peer_send_shut: false,
            peer_recv_shut: false,
            credit_requested: false,
            credit_update_queued: false,
            shutdown_pending: false,
            host_send_shut: false,
            send_shut_pending: false,
        }
    }

    fn live(&self) -> bool {
        self.state != ConnState::Closed
    }

    /// `peer_buf_alloc - (tx_cnt - peer_fwd_cnt)` (`virtio:virtio-1.4§5.10.6.3`), floored at zero when the
    /// arithmetic would wrap (a peer that shrank its buffer).
    fn peer_free(&self) -> u32 {
        let in_flight = self.tx_cnt.wrapping_sub(self.peer_fwd_cnt);
        self.peer_buf_alloc.saturating_sub(in_flight)
    }

    fn wants_to_send(&self) -> bool {
        match self.state {
            ConnState::Established | ConnState::Closing => {
                if self.outbox.is_empty() {
                    self.shutdown_pending || self.send_shut_pending
                } else {
                    self.peer_free() > 0 || !self.credit_requested
                }
            }
            _ => false,
        }
    }

    fn close(&mut self, reason: CloseReason) {
        self.state = ConnState::Closed;
        self.reason = Some(reason);
        self.outbox.clear();
        self.shutdown_pending = false;
        self.send_shut_pending = false;
    }
}

/// A control packet waiting for an `rx` buffer. Credit fields are taken from the connection when it goes out.
#[derive(Clone, Copy, Debug)]
struct Ctl {
    guest_port: u32,
    host_port: u32,
    ty: u16,
    op: u16,
    flags: u32,
}

/// The host end of the socket device: connection table, listeners, flow control.
#[derive(Debug)]
pub struct VsockBackend {
    guest_cid: u64,
    buf_alloc: u32,
    listeners: HashMap<u32, VecDeque<ConnId>>,
    conns: BTreeMap<ConnId, Conn>,
    tuples: HashMap<(u32, u32), ConnId>,
    ctl: VecDeque<Ctl>,
    next_id: u64,
    next_port: u32,
    rr: u64,
    misaddressed: u64,
    requests_dropped: u64,
    unaccepted: HashSet<ConnId>,
}

fn reserved_cid(cid: u64) -> bool {
    matches!(cid, 0..=2 | 0xffff_ffff | u64::MAX) || cid >> 32 != 0
}

impl VsockBackend {
    /// A backend for a guest with CID `guest_cid` (not a reserved one, `virtio:virtio-1.4§5.10.4`).
    pub fn new(guest_cid: u64) -> Result<Self, VsockError> {
        if reserved_cid(guest_cid) {
            return Err(VsockError::ReservedCid);
        }
        Ok(Self {
            guest_cid,
            buf_alloc: DEFAULT_BUF_ALLOC,
            listeners: HashMap::new(),
            conns: BTreeMap::new(),
            tuples: HashMap::new(),
            ctl: VecDeque::new(),
            next_id: 1,
            next_port: EPHEMERAL_BASE,
            rr: 0,
            misaddressed: 0,
            requests_dropped: 0,
            unaccepted: HashSet::new(),
        })
    }

    /// The guest's CID.
    pub fn guest_cid(&self) -> u64 {
        self.guest_cid
    }

    /// Receive buffer advertised by connections created from now on (existing ones keep theirs).
    pub fn set_buf_alloc(&mut self, bytes: u32) {
        self.buf_alloc = bytes;
    }

    /// Packets dropped because the guest addressed them to another CID or used a source CID that is not its
    /// own (unconfirmed policy: the specification does not say what a device does with them).
    pub fn misaddressed(&self) -> u64 {
        self.misaddressed
    }

    /// Connection requests ignored because [`MAX_PENDING_CTL`] control packets were already waiting for receive
    /// buffers, so that not even the refusal could be queued.
    pub fn requests_dropped(&self) -> u64 {
        self.requests_dropped
    }

    /// Start listening on host `port`.
    pub fn listen(&mut self, port: u32) -> Result<(), VsockError> {
        if self.listeners.contains_key(&port) {
            return Err(VsockError::PortInUse);
        }
        self.listeners.insert(port, VecDeque::new());
        Ok(())
    }

    /// Stop listening; connections already accepted or waiting stay.
    pub fn unlisten(&mut self, port: u32) {
        if let Some(q) = self.listeners.remove(&port) {
            for id in q {
                self.unaccepted.remove(&id);
            }
        }
    }

    /// Take the next connection the guest opened to `port`. The RESPONSE is already on its way.
    pub fn accept(&mut self, port: u32) -> Option<ConnId> {
        let id = self.listeners.get_mut(&port)?.pop_front()?;
        self.unaccepted.remove(&id);
        Some(id)
    }

    /// Open a connection to `port` on the guest `cid`: queues REQUEST from a fresh local port. The connection
    /// is [`ConnState::Connecting`] until the guest answers.
    pub fn connect(&mut self, cid: u64, port: u32) -> Result<ConnId, VsockError> {
        if cid != self.guest_cid {
            return Err(VsockError::NoRoute);
        }
        if self.conns.len() >= MAX_CONNECTIONS {
            return Err(VsockError::TooMany);
        }
        let mut local = self.next_port;
        while self.tuples.contains_key(&(port, local)) || self.listeners.contains_key(&local) {
            local = local.wrapping_add(1).max(EPHEMERAL_BASE);
        }
        self.next_port = local.wrapping_add(1).max(EPHEMERAL_BASE);
        let id = self.insert(Conn::new(
            port,
            local,
            ConnState::Connecting,
            self.buf_alloc,
        ));
        self.ctl.push_back(Ctl {
            guest_port: port,
            host_port: local,
            ty: TYPE_STREAM,
            op: OP_REQUEST,
            flags: 0,
        });
        Ok(id)
    }

    fn insert(&mut self, c: Conn) -> ConnId {
        let id = ConnId(self.next_id);
        self.next_id += 1;
        self.tuples.insert((c.guest_port, c.host_port), id);
        self.conns.insert(id, c);
        id
    }

    /// Queue `data` for the guest. Returns how many bytes were taken (at most [`MAX_OUTBOX`] are held per
    /// connection). Bytes go out as RW packets as credit and `rx` buffers allow.
    pub fn send(&mut self, id: ConnId, data: &[u8]) -> Result<usize, VsockError> {
        let c = self.conns.get_mut(&id).ok_or(VsockError::UnknownConn)?;
        match c.state {
            ConnState::Established => {}
            ConnState::Connecting => return Err(VsockError::NotConnected),
            ConnState::Closing | ConnState::Closed => return Err(VsockError::Shutdown),
        }
        if c.peer_recv_shut || c.host_send_shut {
            return Err(VsockError::Shutdown);
        }
        let n = MAX_OUTBOX.saturating_sub(c.outbox.len()).min(data.len());
        c.outbox.extend(&data[..n]);
        Ok(n)
    }

    /// Take every byte received and not yet consumed. Consuming advances `fwd_cnt`, which may queue a
    /// CREDIT_UPDATE (see the module documentation); `pump` the transport afterwards.
    pub fn recv(&mut self, id: ConnId) -> Result<Vec<u8>, VsockError> {
        self.recv_up_to(id, usize::MAX)
    }

    /// Like [`Self::recv`] but at most `max` bytes.
    pub fn recv_up_to(&mut self, id: ConnId, max: usize) -> Result<Vec<u8>, VsockError> {
        let c = self.conns.get_mut(&id).ok_or(VsockError::UnknownConn)?;
        let n = c.inbox.len().min(max);
        if n == 0 {
            return Ok(Vec::new());
        }
        let stalled = c
            .fwd_cnt
            .wrapping_add(u32::try_from(c.inbox.len()).unwrap_or(u32::MAX))
            .wrapping_sub(c.last_fwd_sent)
            >= c.buf_alloc;
        let data: Vec<u8> = c.inbox.drain(..n).collect();
        c.fwd_cnt = c.fwd_cnt.wrapping_add(u32::try_from(n).unwrap_or(u32::MAX));
        let unannounced = c.fwd_cnt.wrapping_sub(c.last_fwd_sent);
        if c.live()
            && !c.credit_update_queued
            && (stalled || u64::from(unannounced) * 2 >= u64::from(c.buf_alloc))
        {
            c.credit_update_queued = true;
            self.ctl.push_back(Ctl {
                guest_port: c.guest_port,
                host_port: c.host_port,
                ty: TYPE_STREAM,
                op: OP_CREDIT_UPDATE,
                flags: 0,
            });
        }
        Ok(data)
    }

    /// True when `recv` would return nothing more, ever: the connection is closed or the guest said it will send
    /// no more, and everything received has been consumed.
    pub fn eof(&self, id: ConnId) -> bool {
        self.conns.get(&id).is_some_and(|c| {
            c.inbox.is_empty() && (c.state == ConnState::Closed || c.peer_send_shut)
        })
    }

    /// A snapshot of the connection.
    pub fn info(&self, id: ConnId) -> Option<ConnInfo> {
        let c = self.conns.get(&id)?;
        Some(ConnInfo {
            guest_port: c.guest_port,
            host_port: c.host_port,
            state: c.state,
            reason: c.reason,
            peer_send_shutdown: c.peer_send_shut,
            peer_receive_shutdown: c.peer_recv_shut,
            readable: c.inbox.len(),
            unsent: c.outbox.len(),
            peer_free: c.peer_free(),
            fwd_cnt: c.fwd_cnt,
            tx_cnt: c.tx_cnt,
        })
    }

    /// The connection's state.
    pub fn state(&self, id: ConnId) -> Option<ConnState> {
        self.conns.get(&id).map(|c| c.state)
    }

    /// Clean disconnect (`virtio:virtio-1.4§5.10.6.5`): queued data drains, then SHUTDOWN with both flags goes
    /// out and the guest is expected to answer RST. A connection still connecting is reset instead.
    pub fn shutdown(&mut self, id: ConnId) -> Result<(), VsockError> {
        let c = self.conns.get_mut(&id).ok_or(VsockError::UnknownConn)?;
        match c.state {
            ConnState::Established => {
                c.state = ConnState::Closing;
                c.shutdown_pending = true;
                Ok(())
            }
            ConnState::Closing => Ok(()),
            ConnState::Connecting => self.close(id),
            ConnState::Closed => Err(VsockError::Shutdown),
        }
    }

    /// Send-only half close (`virtio:virtio-1.4§5.10.6.5`): queued data drains, then SHUTDOWN with only
    /// `VIRTIO_VSOCK_SHUTDOWN_F_SEND` goes out ("the peer will not send any more data"). The receive side stays
    /// open: the guest's data keeps arriving and `recv` keeps returning it until the guest closes (SHUTDOWN with
    /// both flags, answered by the host with RST) or resets. Further `send` is refused with
    /// [`VsockError::Shutdown`]. Idempotent; a no-op on a connection already in [`ConnState::Closing`] (the full
    /// [`Self::shutdown`] subsumes it). Finish with [`Self::shutdown`] to complete a clean disconnect.
    pub fn shutdown_send(&mut self, id: ConnId) -> Result<(), VsockError> {
        let c = self.conns.get_mut(&id).ok_or(VsockError::UnknownConn)?;
        match c.state {
            ConnState::Established => {
                if !c.host_send_shut {
                    c.host_send_shut = true;
                    c.send_shut_pending = true;
                }
                Ok(())
            }
            ConnState::Closing => Ok(()),
            ConnState::Connecting => Err(VsockError::NotConnected),
            ConnState::Closed => Err(VsockError::Shutdown),
        }
    }

    /// True once [`Self::shutdown_send`] was called (whether or not the SHUTDOWN has gone out yet).
    pub fn send_shut(&self, id: ConnId) -> bool {
        self.conns.get(&id).is_some_and(|c| c.host_send_shut)
    }

    /// Forcibly end the connection: RST goes to the guest if it was live, and the handle is released (a stale
    /// handle then reads as [`VsockError::UnknownConn`]). Unread data is lost.
    pub fn close(&mut self, id: ConnId) -> Result<(), VsockError> {
        let c = self.conns.remove(&id).ok_or(VsockError::UnknownConn)?;
        self.unaccepted.remove(&id);
        for q in self.listeners.values_mut() {
            q.retain(|&x| x != id);
        }
        if c.live() {
            self.tuples.remove(&(c.guest_port, c.host_port));
            self.ctl.push_back(Ctl {
                guest_port: c.guest_port,
                host_port: c.host_port,
                ty: TYPE_STREAM,
                op: OP_RST,
                flags: 0,
            });
        }
        Ok(())
    }

    /// Mark every connection closed with [`CloseReason::TransportReset`] and forget queued packets; listeners
    /// remain (`virtio:virtio-1.4§5.10.6.7.1`).
    pub fn reset_connections(&mut self) {
        self.ctl.clear();
        self.tuples.clear();
        for c in self.conns.values_mut() {
            if c.live() {
                c.close(CloseReason::TransportReset);
            }
        }
    }

    /// Change the guest's CID after a transport reset. Connections are reset first.
    pub fn set_guest_cid(&mut self, cid: u64) -> Result<(), VsockError> {
        if reserved_cid(cid) {
            return Err(VsockError::ReservedCid);
        }
        self.reset_connections();
        self.guest_cid = cid;
        Ok(())
    }

    // ---- guest to host --------------------------------------------------------------------------------------

    /// RST answering a guest packet for a tuple we do not know (or a duplicate or a packet on a closing
    /// connection). Dropped when [`MAX_PENDING_CTL`] packets already wait, so a flood cannot grow the queue.
    fn rst_for(&mut self, hdr: &VsockHdr) {
        if hdr.op != OP_RST && self.ctl.len() < MAX_PENDING_CTL {
            self.push_rst(hdr);
        }
    }

    fn push_rst(&mut self, hdr: &VsockHdr) {
        if hdr.op != OP_RST {
            self.ctl.push_back(Ctl {
                guest_port: hdr.src_port,
                host_port: hdr.dst_port,
                ty: hdr.ty,
                op: OP_RST,
                flags: 0,
            });
        }
    }

    /// Process one packet the guest transmitted. `payload` is exactly `hdr.len` bytes.
    pub fn guest_packet(&mut self, hdr: &VsockHdr, payload: &[u8]) {
        if hdr.src_cid != self.guest_cid || hdr.dst_cid != HOST_CID {
            self.misaddressed += 1;
            return;
        }
        // "A VIRTIO_VSOCK_OP_RST reply MUST be sent if a packet is received with an unknown type value"
        // (`virtio:virtio-1.4§5.10.6.4.2`). Seqpacket is not offered, so it is unknown here.
        if hdr.ty != TYPE_STREAM {
            self.rst_for(hdr);
            return;
        }
        let key = (hdr.src_port, hdr.dst_port);
        if hdr.op == OP_REQUEST {
            self.on_request(hdr, key);
            return;
        }
        let Some(&id) = self.tuples.get(&key) else {
            self.rst_for(hdr);
            return;
        };
        let Some(c) = self.conns.get_mut(&id) else {
            return;
        };
        c.peer_buf_alloc = hdr.buf_alloc;
        c.peer_fwd_cnt = hdr.fwd_cnt;
        c.credit_requested = false;
        match hdr.op {
            OP_RESPONSE => {
                if c.state == ConnState::Connecting {
                    c.state = ConnState::Established;
                } else {
                    self.protocol_error(id, hdr);
                }
            }
            OP_RST => {
                let reason = if c.state == ConnState::Connecting {
                    CloseReason::Refused
                } else {
                    CloseReason::Reset
                };
                // A reply to our own SHUTDOWN is the end of a clean disconnect.
                let reason = if c.state == ConnState::Closing && !c.shutdown_pending {
                    CloseReason::Shutdown
                } else {
                    reason
                };
                c.close(reason);
                self.tuples.remove(&key);
            }
            OP_SHUTDOWN => {
                if hdr.flags & SHUTDOWN_RECEIVE != 0 {
                    c.peer_recv_shut = true;
                }
                if hdr.flags & SHUTDOWN_SEND != 0 {
                    c.peer_send_shut = true;
                }
                if c.peer_recv_shut && c.peer_send_shut {
                    c.close(CloseReason::Shutdown);
                    self.tuples.remove(&key);
                    self.ctl.push_back(Ctl {
                        guest_port: hdr.src_port,
                        host_port: hdr.dst_port,
                        ty: TYPE_STREAM,
                        op: OP_RST,
                        flags: 0,
                    });
                }
            }
            OP_RW => self.on_rw(id, hdr, payload),
            OP_CREDIT_UPDATE => {}
            OP_CREDIT_REQUEST => {
                if !c.credit_update_queued && c.live() {
                    c.credit_update_queued = true;
                    self.ctl.push_back(Ctl {
                        guest_port: c.guest_port,
                        host_port: c.host_port,
                        ty: TYPE_STREAM,
                        op: OP_CREDIT_UPDATE,
                        flags: 0,
                    });
                }
            }
            // OP_INVALID or an operation beyond the table: reset the connection (unconfirmed policy).
            _ => self.protocol_error(id, hdr),
        }
    }

    fn protocol_error(&mut self, id: ConnId, hdr: &VsockHdr) {
        if let Some(c) = self.conns.get_mut(&id) {
            c.close(CloseReason::Protocol);
        }
        self.tuples.remove(&(hdr.src_port, hdr.dst_port));
        // Once per connection (it is closed now), so bounded by the table; not subject to the flood cap.
        self.push_rst(hdr);
    }

    fn on_request(&mut self, hdr: &VsockHdr, key: (u32, u32)) {
        // Each connection a request makes queues packets (the RESPONSE, and an RST when the host closes it), so a
        // guest that connects without ever posting a receive buffer must stop being answered.
        if self.ctl.len() >= MAX_PENDING_CTL {
            self.requests_dropped = self.requests_dropped.saturating_add(1);
            return;
        }
        // A request on a tuple that is alive is a duplicate: refuse it and leave the connection alone.
        let refuse = self.tuples.contains_key(&key)
            || self.conns.len() >= MAX_CONNECTIONS
            || self
                .listeners
                .get(&hdr.dst_port)
                .is_none_or(|q| q.len() >= MAX_BACKLOG);
        if refuse {
            self.rst_for(hdr);
            return;
        }
        let mut c = Conn::new(
            hdr.src_port,
            hdr.dst_port,
            ConnState::Established,
            self.buf_alloc,
        );
        c.peer_buf_alloc = hdr.buf_alloc;
        c.peer_fwd_cnt = hdr.fwd_cnt;
        let id = self.insert(c);
        self.unaccepted.insert(id);
        if let Some(q) = self.listeners.get_mut(&hdr.dst_port) {
            q.push_back(id);
        }
        self.ctl.push_back(Ctl {
            guest_port: hdr.src_port,
            host_port: hdr.dst_port,
            ty: TYPE_STREAM,
            op: OP_RESPONSE,
            flags: 0,
        });
    }

    fn on_rw(&mut self, id: ConnId, hdr: &VsockHdr, payload: &[u8]) {
        let Some(c) = self.conns.get_mut(&id) else {
            return;
        };
        if c.state == ConnState::Connecting || c.peer_send_shut {
            self.protocol_error(id, hdr);
            return;
        }
        if c.state == ConnState::Closing {
            // The host said it will not receive: count the bytes as consumed so the credit stays right.
            c.fwd_cnt = c
                .fwd_cnt
                .wrapping_add(u32::try_from(payload.len()).unwrap_or(u32::MAX));
            return;
        }
        if c.inbox.len() + payload.len() > c.buf_alloc as usize {
            c.close(CloseReason::CreditViolation);
            self.tuples.remove(&(hdr.src_port, hdr.dst_port));
            self.rst_for(hdr);
            return;
        }
        c.inbox.extend(payload);
    }

    // ---- host to guest --------------------------------------------------------------------------------------

    /// True when [`Self::next_packet`] has something to emit.
    pub fn has_packet(&self) -> bool {
        self.ctl.iter().any(|c| !self.stale(c)) || self.conns.values().any(Conn::wants_to_send)
    }

    /// A queued credit update whose connection has since ended: it is never sent.
    fn stale(&self, ctl: &Ctl) -> bool {
        ctl.op == OP_CREDIT_UPDATE
            && !self
                .tuples
                .get(&(ctl.guest_port, ctl.host_port))
                .is_some_and(|id| self.conns.get(id).is_some_and(Conn::live))
    }

    fn host_hdr(&self, guest_port: u32, host_port: u32, ty: u16, op: u16) -> VsockHdr {
        let (buf_alloc, fwd_cnt) = self
            .tuples
            .get(&(guest_port, host_port))
            .and_then(|id| self.conns.get(id))
            .map_or((self.buf_alloc, 0), |c| (c.buf_alloc, c.fwd_cnt));
        VsockHdr {
            src_cid: HOST_CID,
            dst_cid: self.guest_cid,
            src_port: host_port,
            dst_port: guest_port,
            len: 0,
            ty,
            op,
            flags: 0,
            buf_alloc,
            fwd_cnt,
        }
    }

    fn note_sent(&mut self, guest_port: u32, host_port: u32, op: u16) {
        if let Some(c) = self
            .tuples
            .get(&(guest_port, host_port))
            .and_then(|id| self.conns.get_mut(id))
        {
            c.last_fwd_sent = c.fwd_cnt;
            if op == OP_CREDIT_UPDATE {
                c.credit_update_queued = false;
            }
        }
    }

    /// The next packet for the guest, given room for `room` payload bytes after the header: control packets
    /// first (in the order they were queued), then, round robin over connections, SHUTDOWN once a closing
    /// connection has drained, CREDIT_REQUEST for a connection with data but no credit (once, until the guest
    /// sends anything on it), and RW with `min(unsent, credit, room, MAX_PAYLOAD)` bytes.
    pub fn next_packet(&mut self, room: usize) -> Option<(VsockHdr, Vec<u8>)> {
        while let Some(ctl) = self.ctl.pop_front() {
            if self.stale(&ctl) {
                continue;
            }
            let mut h = self.host_hdr(ctl.guest_port, ctl.host_port, ctl.ty, ctl.op);
            h.flags = ctl.flags;
            self.note_sent(ctl.guest_port, ctl.host_port, ctl.op);
            return Some((h, Vec::new()));
        }
        let ids: Vec<ConnId> = self
            .conns
            .range(ConnId(self.rr + 1)..)
            .chain(self.conns.range(..=ConnId(self.rr)))
            .filter(|(_, c)| c.wants_to_send())
            .map(|(id, _)| *id)
            .collect();
        for id in ids {
            let Some(c) = self.conns.get_mut(&id) else {
                continue;
            };
            let (gp, hp) = (c.guest_port, c.host_port);
            if c.outbox.is_empty() {
                // Drained and closing: SHUTDOWN with both flags; a send-only half close: SHUTDOWN with the send
                // flag alone.
                let flags = if c.shutdown_pending {
                    SHUTDOWN_RECEIVE | SHUTDOWN_SEND
                } else {
                    SHUTDOWN_SEND
                };
                c.shutdown_pending = false;
                c.send_shut_pending = false;
                self.rr = id.0;
                let mut h = self.host_hdr(gp, hp, TYPE_STREAM, OP_SHUTDOWN);
                h.flags = flags;
                self.note_sent(gp, hp, OP_SHUTDOWN);
                return Some((h, Vec::new()));
            }
            let free = c.peer_free() as usize;
            if free == 0 {
                c.credit_requested = true;
                self.rr = id.0;
                let h = self.host_hdr(gp, hp, TYPE_STREAM, OP_CREDIT_REQUEST);
                self.note_sent(gp, hp, OP_CREDIT_REQUEST);
                return Some((h, Vec::new()));
            }
            let n = free.min(room).min(MAX_PAYLOAD).min(c.outbox.len());
            if n == 0 {
                continue;
            }
            let data: Vec<u8> = c.outbox.drain(..n).collect();
            c.tx_cnt = c.tx_cnt.wrapping_add(u32::try_from(n).unwrap_or(u32::MAX));
            self.rr = id.0;
            let mut h = self.host_hdr(gp, hp, TYPE_STREAM, OP_RW);
            h.len = u32::try_from(n).unwrap_or(u32::MAX);
            self.note_sent(gp, hp, OP_RW);
            return Some((h, data));
        }
        None
    }
}

/// A virtio socket device over a [`VsockBackend`].
#[derive(Debug)]
pub struct VsockDevice {
    queue_size_max: u16,
    backend: VsockBackend,
    events: VecDeque<u32>,
    dropped: u64,
}

impl VsockDevice {
    /// A device whose three queues hold at most `queue_size_max` entries (a power of two, at most 32768) for a
    /// guest with CID `guest_cid`.
    pub fn new(queue_size_max: u16, guest_cid: u64) -> Result<Self, VsockError> {
        Ok(Self {
            queue_size_max,
            backend: VsockBackend::new(guest_cid)?,
            events: VecDeque::new(),
            dropped: 0,
        })
    }

    /// The host end.
    pub fn backend(&self) -> &VsockBackend {
        &self.backend
    }

    /// The host end, mutably. Call `VirtioPciDevice::pump` after changing it.
    pub fn backend_mut(&mut self) -> &mut VsockBackend {
        &mut self.backend
    }

    /// Tell the guest that communication was interrupted (`virtio:virtio-1.4§5.10.6.7`): every connection is
    /// reset and a TRANSPORT_RESET event is queued for the `event` queue. Pump the transport afterwards.
    pub fn transport_reset(&mut self) {
        self.backend.reset_connections();
        self.events.push_back(EVENT_TRANSPORT_RESET);
    }

    /// Give the guest a new CID, as after a migration: a transport reset plus the new `guest_cid`. The caller
    /// also tells the transport (`VirtioPciDevice::config_changed`) so the driver rereads it.
    pub fn set_guest_cid(&mut self, cid: u64) -> Result<(), VsockError> {
        self.backend.set_guest_cid(cid)?;
        self.events.push_back(EVENT_TRANSPORT_RESET);
        Ok(())
    }

    /// Events waiting for an `event` buffer.
    pub fn pending_events(&self) -> usize {
        self.events.len()
    }

    /// Guest packets dropped because they were misaddressed (also in [`VsockBackend::misaddressed`]).
    pub fn dropped(&self) -> u64 {
        self.dropped
    }

    /// Guest to host. Each chain is one packet: device-readable only, header first, `len` payload bytes behind
    /// it (the buffers may be longer, `virtio:virtio-1.4§5.10.6`). A chain with a device-writable buffer, shorter
    /// than the header, with `len` beyond the bytes present or beyond [`MAX_PAYLOAD`], longer than header plus
    /// [`MAX_PAYLOAD`], or with a reserved upper CID bit sets `needs_reset` and the packet is not processed
    /// (unconfirmed: the chapter has no sentence for malformed packets; this is the console convention,
    /// `virtio:virtio-1.4§5.3.6.1`). The used length is 0 (`virtio:virtio-1.4§2.7.8.2`).
    fn transmit(&mut self, q: &mut Queue, mem: &mut dyn GuestMemory) -> Served {
        let mut out = Served::default();
        let mut budget = Budget::chains(q);
        loop {
            if budget.spent(q, &*mem, &mut out) {
                break;
            }
            let chain = match q.pop(&*mem) {
                Ok(Some(c)) => c,
                Ok(None) => break,
                Err(_) => {
                    out.needs_reset = true;
                    break;
                }
            };
            let readable = chain.readable_len();
            let parsed = if chain.buffers.iter().any(|b| b.write)
                || readable < HDR_LEN as u64
                || readable > (HDR_LEN + MAX_PAYLOAD) as u64
            {
                None
            } else {
                chain.read_all(&*mem).ok().and_then(|data| {
                    let hdr = VsockHdr::parse(data[..HDR_LEN].try_into().ok()?);
                    let len = usize::try_from(hdr.len).ok()?;
                    let ok = len <= MAX_PAYLOAD
                        && len <= data.len() - HDR_LEN
                        && hdr.src_cid >> 32 == 0
                        && hdr.dst_cid >> 32 == 0;
                    ok.then(|| (hdr, data[HDR_LEN..HDR_LEN + len].to_vec()))
                })
            };
            if let Some((hdr, payload)) = &parsed {
                self.backend.guest_packet(hdr, payload);
            } else {
                out.needs_reset = true;
            }
            if let Ok(n) = q.push_used(mem, chain.head, 0) {
                out.notify |= n;
            } else {
                out.needs_reset = true;
            }
            if parsed.is_none() {
                break;
            }
        }
        self.dropped = self.backend.misaddressed();
        out
    }

    /// Host to guest. A buffer is taken from the queue only while the backend has a packet for it. Buffers must
    /// be device-writable only (`virtio:virtio-1.4§5.10.6.4`: "Virtqueue buffers for incoming packets are
    /// write-only"); one with a readable part, one shorter than the header, or (for an RW packet) one with no
    /// room for payload sets `needs_reset`. Packets are never split across buffers.
    fn receive(&mut self, q: &mut Queue, mem: &mut dyn GuestMemory) -> Served {
        let mut out = Served::default();
        let mut budget = Budget::chains(q);
        while self.backend.has_packet() {
            if budget.spent(q, &*mem, &mut out) {
                break;
            }
            let chain = match q.pop(&*mem) {
                Ok(Some(c)) => c,
                Ok(None) => break,
                Err(_) => {
                    out.needs_reset = true;
                    break;
                }
            };
            let writable = chain.writable_len();
            let room = usize::try_from(writable)
                .unwrap_or(usize::MAX)
                .saturating_sub(HDR_LEN);
            let packet = if chain.buffers.iter().any(|b| !b.write) || writable < HDR_LEN as u64 {
                None
            } else {
                self.backend.next_packet(room)
            };
            let Some((hdr, payload)) = packet else {
                out.notify |= q.push_used(mem, chain.head, 0).unwrap_or(false);
                out.needs_reset = true;
                break;
            };
            let mut bytes = hdr.to_bytes().to_vec();
            bytes.extend_from_slice(&payload);
            let result = chain
                .write_all(mem, &bytes)
                .and_then(|n| q.push_used(mem, chain.head, n));
            if let Ok(n) = result {
                out.notify |= n;
            } else {
                out.needs_reset = true;
                break;
            }
        }
        out
    }

    /// Events to the guest, one per buffer: `le32 id` (`virtio:virtio-1.4§5.10.6.7`). A buffer that is not
    /// device-writable or is shorter than 4 bytes sets `needs_reset` (unconfirmed convention).
    fn event(&mut self, q: &mut Queue, mem: &mut dyn GuestMemory) -> Served {
        let mut out = Served::default();
        while let Some(&id) = self.events.front() {
            let chain = match q.pop(&*mem) {
                Ok(Some(c)) => c,
                Ok(None) => break,
                Err(_) => {
                    out.needs_reset = true;
                    break;
                }
            };
            if chain.buffers.iter().any(|b| !b.write) || chain.writable_len() < EVENT_LEN as u64 {
                out.notify |= q.push_used(mem, chain.head, 0).unwrap_or(false);
                out.needs_reset = true;
                break;
            }
            let result = chain
                .write_all(mem, &id.to_le_bytes())
                .and_then(|n| q.push_used(mem, chain.head, n));
            if let Ok(n) = result {
                out.notify |= n;
                self.events.pop_front();
            } else {
                out.needs_reset = true;
                break;
            }
        }
        out
    }
}

impl VirtioDevice for VsockDevice {
    fn device_id(&self) -> u32 {
        DEVICE_ID
    }

    /// STREAM and NO_IMPLIED_STREAM besides INDIRECT_DESC and EVENT_IDX. Stream sockets are served whatever the
    /// driver accepts (unconfirmed: `virtio:virtio-1.4§5.10.3.2` lets a device act as if STREAM were
    /// negotiated when no feature is; a driver that accepts only NO_IMPLIED_STREAM gets stream anyway).
    fn device_features(&self) -> u64 {
        F_STREAM | F_NO_IMPLIED_STREAM | F_INDIRECT_DESC | F_EVENT_IDX
    }

    fn queue_max(&self) -> Vec<u16> {
        vec![self.queue_size_max; 3]
    }

    /// Base class 0x07 (simple communication), sub class 0x80 (other); unconfirmed, the PCI class code tables
    /// were not read.
    fn pci_class(&self) -> (u8, u8, u8) {
        (0x07, 0x80, 0x00)
    }

    /// `guest_cid` (`virtio:virtio-1.4§5.10.4`).
    fn config(&self, _negotiated: u64) -> Vec<u8> {
        self.backend.guest_cid().to_le_bytes().to_vec()
    }

    /// The driver reset the device: connections are dropped (listeners stay) and pending events forgotten.
    fn reset(&mut self) {
        self.backend.reset_connections();
        self.events.clear();
    }

    fn service(&mut self, queue: u16, q: &mut Queue, mem: &mut dyn GuestMemory) -> Served {
        match queue {
            RXQ => self.receive(q, mem),
            TXQ => self.transmit(q, mem),
            EVENTQ => self.event(q, mem),
            _ => Served::default(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hdr(op: u16, sp: u32, dp: u32) -> VsockHdr {
        VsockHdr {
            src_cid: 3,
            dst_cid: HOST_CID,
            src_port: sp,
            dst_port: dp,
            ty: TYPE_STREAM,
            op,
            buf_alloc: 1000,
            ..VsockHdr::default()
        }
    }

    #[test]
    fn header_round_trips_and_is_44_bytes() {
        let h = VsockHdr {
            src_cid: 3,
            dst_cid: 2,
            src_port: 0x1122_3344,
            dst_port: 5,
            len: 9,
            ty: 1,
            op: 5,
            flags: 7,
            buf_alloc: 0xAABB_CCDD,
            fwd_cnt: 1,
        };
        let b = h.to_bytes();
        assert_eq!(b.len(), 44);
        assert_eq!(&b[16..20], &[0x44, 0x33, 0x22, 0x11]);
        assert_eq!(VsockHdr::parse(&b), h);
    }

    #[test]
    fn reserved_guest_cids_are_refused() {
        for cid in [0, 1, 2, 0xffff_ffff, u64::MAX, 1 << 32] {
            assert_eq!(VsockBackend::new(cid).unwrap_err(), VsockError::ReservedCid);
        }
        assert!(VsockBackend::new(3).is_ok());
    }

    #[test]
    fn peer_free_follows_the_specification_formula_and_never_wraps_negative() {
        let mut b = VsockBackend::new(3).unwrap();
        b.listen(1).unwrap();
        b.guest_packet(&hdr(OP_REQUEST, 9, 1), &[]);
        let id = b.accept(1).unwrap();
        assert_eq!(b.info(id).unwrap().peer_free, 1000);
        b.send(id, &[0u8; 300]).unwrap();
        let (_, _) = b.next_packet(4096).unwrap(); // RESPONSE
        let (h, d) = b.next_packet(4096).unwrap();
        assert_eq!((h.op, d.len()), (OP_RW, 300));
        assert_eq!(b.info(id).unwrap().peer_free, 700);
        let mut upd = hdr(OP_CREDIT_UPDATE, 9, 1);
        upd.buf_alloc = 100; // the guest shrank its buffer below what is in flight
        b.guest_packet(&upd, &[]);
        assert_eq!(b.info(id).unwrap().peer_free, 0);
    }
    /// An accepted connection (guest port 9, host port 1) with its RESPONSE already taken.
    fn established() -> (VsockBackend, ConnId) {
        let mut b = VsockBackend::new(3).unwrap();
        b.listen(1).unwrap();
        b.guest_packet(&hdr(OP_REQUEST, 9, 1), &[]);
        let id = b.accept(1).unwrap();
        assert_eq!(b.next_packet(4096).unwrap().0.op, OP_RESPONSE);
        (b, id)
    }

    #[test]
    fn shutdown_send_drains_then_sends_only_the_send_flag() {
        let (mut b, id) = established();
        b.send(id, b"request").unwrap();
        b.shutdown_send(id).unwrap();
        assert!(b.send_shut(id));
        // Queued data first, then SHUTDOWN with exactly bit 1 (mask 2) set.
        let (h, d) = b.next_packet(4096).unwrap();
        assert_eq!((h.op, d.as_slice()), (OP_RW, b"request".as_slice()));
        let (h, d) = b.next_packet(4096).unwrap();
        assert_eq!((h.op, h.flags, d.len()), (OP_SHUTDOWN, SHUTDOWN_SEND, 0));
        assert_eq!(h.flags & SHUTDOWN_RECEIVE, 0, "the receive side stays open");
        assert!(b.next_packet(4096).is_none(), "sent once");
        // Still established, not closing.
        assert_eq!(b.state(id), Some(ConnState::Established));
        // Idempotent.
        b.shutdown_send(id).unwrap();
        assert!(b.next_packet(4096).is_none());
    }

    #[test]
    fn after_shutdown_send_the_guest_can_still_deliver_and_send_is_refused() {
        let (mut b, id) = established();
        b.shutdown_send(id).unwrap();
        assert_eq!(b.next_packet(4096).unwrap().0.flags, SHUTDOWN_SEND);
        assert_eq!(b.send(id, b"more"), Err(VsockError::Shutdown));
        // The guest's reply and its own close still arrive.
        let mut rw = hdr(OP_RW, 9, 1);
        rw.len = 5;
        b.guest_packet(&rw, b"reply");
        assert_eq!(b.recv(id).unwrap(), b"reply");
        assert!(!b.eof(id));
        let mut sd = hdr(OP_SHUTDOWN, 9, 1);
        sd.flags = SHUTDOWN_RECEIVE | SHUTDOWN_SEND;
        b.guest_packet(&sd, &[]);
        assert_eq!(b.state(id), Some(ConnState::Closed));
        assert_eq!(b.info(id).unwrap().reason, Some(CloseReason::Shutdown));
        assert_eq!(b.next_packet(4096).unwrap().0.op, OP_RST);
    }

    #[test]
    fn full_shutdown_after_a_half_close_sends_both_flags() {
        let (mut b, id) = established();
        b.shutdown_send(id).unwrap();
        assert_eq!(b.next_packet(4096).unwrap().0.flags, SHUTDOWN_SEND);
        b.shutdown(id).unwrap();
        let (h, _) = b.next_packet(4096).unwrap();
        assert_eq!(
            (h.op, h.flags),
            (OP_SHUTDOWN, SHUTDOWN_RECEIVE | SHUTDOWN_SEND)
        );
    }

    #[test]
    fn shutdown_send_on_a_connection_that_is_not_established_is_refused() {
        let mut b = VsockBackend::new(3).unwrap();
        assert_eq!(b.shutdown_send(ConnId(99)), Err(VsockError::UnknownConn));
        let (mut b, id) = established();
        b.guest_packet(&hdr(OP_RST, 9, 1), &[]);
        assert_eq!(b.shutdown_send(id), Err(VsockError::Shutdown));
    }

    #[test]
    fn a_flood_for_unknown_tuples_cannot_grow_the_control_queue_without_bound() {
        let (mut b, id) = established();
        let live = b.info(id).unwrap();
        // The guest posts no rx buffers: nothing drains `ctl` while it floods.
        for i in 0..100_000u32 {
            b.guest_packet(&hdr(OP_RW, 1000 + i % 60_000, 77), &[]);
            // Duplicate REQUESTs on the live tuple are refused with an RST too.
            b.guest_packet(&hdr(OP_REQUEST, live.guest_port, live.host_port), &[]);
        }
        // The host's own needs are not capped: closing the live connection still queues its RST.
        b.close(id).unwrap();
        let mut n = 0usize;
        let mut last_rst_for_live = false;
        while let Some((h, _)) = b.next_packet(MAX_PAYLOAD) {
            n += 1;
            last_rst_for_live =
                h.op == OP_RST && h.dst_port == live.guest_port && h.src_port == live.host_port;
        }
        assert!(
            n <= MAX_PENDING_CTL + 8,
            "{n} control packets queued from a flood"
        );
        assert!(n >= MAX_PENDING_CTL, "the cap should have been reached");
        assert!(last_rst_for_live, "the host's own RST was dropped");
    }
}
