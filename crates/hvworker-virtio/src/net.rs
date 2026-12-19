//! The network device (`virtio:virtio-1.4§5.1`): device ID 1, one receive and one transmit queue, no control
//! queue, no multiqueue, no offloads. Offered feature bits: `VIRTIO_NET_F_MAC` and `VIRTIO_NET_F_STATUS`
//! (`virtio:virtio-1.4§5.1.3`) besides the transport's. `VIRTIO_NET_F_MRG_RXBUF` is not offered, so every
//! received packet occupies exactly one used buffer and `num_buffers` is 1 (`virtio:virtio-1.4§5.1.9.4.1`).
//!
//! Every packet in either direction is preceded by the 12-byte `struct virtio_net_hdr` (`virtio:virtio-1.4§5.1.9`;
//! `num_buffers` is part of the structure in this specification, whose only interface is the non-legacy one, and
//! the header is 12 bytes whenever none of HASH_REPORT, the UDP tunnel features, OUT_NET_HEADER or IPSEC is
//! negotiated, `virtio:virtio-1.4§5.1.9.3.1`; none is offered here). The device strips the header from guest
//! frames and prepends an all-zero one (except `num_buffers` = 1) to host frames.
//!
//! The host side is a [`NetBackend`]: [`NetBackend::transmit`] receives each guest frame, and
//! [`NetBackend::poll_receive`] is asked for a frame only when the driver has a receive buffer for it, so no
//! frame is lost for want of one. [`LoopbackBackend`] and [`EchoBackend`] are in-memory backends for tests.

use std::collections::VecDeque;

use crate::device::{Served, VirtioDevice};
use crate::memory::GuestMemory;
use crate::mmio::{F_EVENT_IDX, F_INDIRECT_DESC};
use crate::queue::Queue;

/// Network device ID (`virtio:virtio-1.4§5.1.1`).
pub const DEVICE_ID: u32 = 1;
/// `receiveq1` (`virtio:virtio-1.4§5.1.2`).
pub const RECEIVEQ: u16 = 0;
/// `transmitq1` (`virtio:virtio-1.4§5.1.2`).
pub const TRANSMITQ: u16 = 1;
/// VIRTIO_NET_F_MAC (`virtio:virtio-1.4§5.1.3`, bit 5): the device has a given MAC address.
pub const F_MAC: u64 = 1 << 5;
/// VIRTIO_NET_F_STATUS (`virtio:virtio-1.4§5.1.3`, bit 16): the configuration `status` field is available.
pub const F_STATUS: u64 = 1 << 16;
/// VIRTIO_NET_F_MRG_RXBUF (`virtio:virtio-1.4§5.1.3`, bit 15). Never offered by this device.
pub const F_MRG_RXBUF: u64 = 1 << 15;
/// VIRTIO_NET_S_LINK_UP (`virtio:virtio-1.4§5.1.4`).
pub const S_LINK_UP: u16 = 1;
/// Size of `struct virtio_net_hdr` with no optional field negotiated (`virtio:virtio-1.4§5.1.9.3.1`).
pub const HDR_LEN: usize = 12;
/// Byte offset of `num_buffers` in the header (`virtio:virtio-1.4§5.1.9`).
pub const NUM_BUFFERS_OFFSET: usize = 10;
/// Length of the configuration space this device reports: `mac[6]`, `status`, `max_virtqueue_pairs`
/// (`virtio:virtio-1.4§5.1.4`; the fields after `max_virtqueue_pairs` only exist with features not offered).
pub const CONFIG_LEN: usize = 10;
/// Shortest Ethernet frame the device accepts or delivers: the 14-byte header (destination, source, type).
pub const MIN_FRAME: usize = 14;
/// Longest frame accepted from the guest or the backend, without the virtio header: the largest GSO packet
/// (`virtio:virtio-1.4§5.1.9.3`: 14 + 40 + 65535). Offloads are not offered, so real frames are far shorter.
pub const MAX_FRAME: usize = 65589;

/// The host end of the virtual Ethernet link.
pub trait NetBackend {
    /// The guest sent `frame` (an Ethernet frame, virtio header already removed).
    fn transmit(&mut self, frame: &[u8]);
    /// The next frame for the guest, if any. Called only while the driver has a receive buffer available.
    fn poll_receive(&mut self) -> Option<Vec<u8>>;
}

/// Hands every transmitted frame back unchanged as a received frame.
#[derive(Debug, Default)]
pub struct LoopbackBackend {
    queue: VecDeque<Vec<u8>>,
}

impl LoopbackBackend {
    /// An empty loopback.
    pub fn new() -> Self {
        Self::default()
    }

    /// Frames waiting to be delivered to the guest.
    pub fn pending(&self) -> usize {
        self.queue.len()
    }

    /// Queue a frame for the guest as if it came from the link.
    pub fn inject(&mut self, frame: Vec<u8>) {
        self.queue.push_back(frame);
    }
}

impl NetBackend for LoopbackBackend {
    fn transmit(&mut self, frame: &[u8]) {
        self.queue.push_back(frame.to_vec());
    }
    fn poll_receive(&mut self) -> Option<Vec<u8>> {
        self.queue.pop_front()
    }
}

/// Answers every transmitted frame with the same frame whose destination and source MAC addresses are swapped:
/// a stand-in for a peer that replies to a ping-like exchange at the link layer.
#[derive(Debug, Default)]
pub struct EchoBackend {
    queue: VecDeque<Vec<u8>>,
    seen: Vec<Vec<u8>>,
}

impl EchoBackend {
    /// An empty echo peer.
    pub fn new() -> Self {
        Self::default()
    }

    /// Every frame the guest sent, in order.
    pub fn seen(&self) -> &[Vec<u8>] {
        &self.seen
    }
}

impl NetBackend for EchoBackend {
    fn transmit(&mut self, frame: &[u8]) {
        self.seen.push(frame.to_vec());
        let mut reply = frame.to_vec();
        if reply.len() >= 12 {
            let (dst, rest) = reply.split_at_mut(6);
            dst.swap_with_slice(&mut rest[..6]);
        }
        self.queue.push_back(reply);
    }
    fn poll_receive(&mut self) -> Option<Vec<u8>> {
        self.queue.pop_front()
    }
}

/// A virtio network device over a [`NetBackend`].
#[derive(Debug)]
pub struct NetDevice<B> {
    queue_size_max: u16,
    mac: [u8; 6],
    link_up: bool,
    backend: B,
    /// A frame taken from the backend that no receive buffer has taken yet.
    stash: Option<Vec<u8>>,
    dropped_rx: u64,
    transmitted: u64,
    received: u64,
}

impl<B: NetBackend> NetDevice<B> {
    /// A device whose two queues hold at most `queue_size_max` entries (a power of two, at most 32768), with
    /// the given MAC address and the link up.
    pub fn new(queue_size_max: u16, mac: [u8; 6], backend: B) -> Self {
        Self {
            queue_size_max,
            mac,
            link_up: true,
            backend,
            stash: None,
            dropped_rx: 0,
            transmitted: 0,
            received: 0,
        }
    }

    /// The host backend.
    pub fn backend(&self) -> &B {
        &self.backend
    }

    /// The host backend, mutably. Call `VirtioPciDevice::pump` after feeding it.
    pub fn backend_mut(&mut self) -> &mut B {
        &mut self.backend
    }

    /// The device's MAC address.
    pub fn mac(&self) -> [u8; 6] {
        self.mac
    }

    /// Change the link state; the caller then tells the transport (`VirtioPciDevice::config_changed`)
    /// (`virtio:virtio-1.4§5.1.4`: `status` is a configuration field).
    pub fn set_link_up(&mut self, up: bool) {
        self.link_up = up;
    }

    /// Host frames dropped because the driver's buffer was too small or the frame was malformed.
    pub fn dropped_rx(&self) -> u64 {
        self.dropped_rx
    }

    /// Frames passed to the backend.
    pub fn transmitted(&self) -> u64 {
        self.transmitted
    }

    /// Frames delivered into guest buffers.
    pub fn received(&self) -> u64 {
        self.received
    }

    /// Guest to host. Every chain must be device-readable only and begin with the header ("the header and
    /// packet are added as one output descriptor", `virtio:virtio-1.4§5.1.9.2`; the driver MUST use the size of
    /// the header structure, `virtio:virtio-1.4§5.1.9.2.1`). A chain shorter than header plus Ethernet header,
    /// longer than [`MAX_FRAME`], or with a device-writable buffer sets `needs_reset` (the packet is not
    /// forwarded). The used length is 0: nothing was written to the chain (`virtio:virtio-1.4§2.7.8.2`).
    fn transmit(&mut self, q: &mut Queue, mem: &mut dyn GuestMemory) -> Served {
        let mut out = Served::default();
        loop {
            let chain = match q.pop(&*mem) {
                Ok(Some(c)) => c,
                Ok(None) => break,
                Err(_) => {
                    out.needs_reset = true;
                    break;
                }
            };
            let bad = chain.buffers.iter().any(|b| b.write)
                || chain.readable_len() < (HDR_LEN + MIN_FRAME) as u64
                || chain.readable_len() > (HDR_LEN + MAX_FRAME) as u64;
            let data = if bad {
                None
            } else {
                chain.read_all(&*mem).ok()
            };
            if let Some(data) = &data {
                self.backend.transmit(&data[HDR_LEN..]);
                self.transmitted += 1;
            } else {
                out.needs_reset = true;
            }
            if let Ok(n) = q.push_used(mem, chain.head, 0) {
                out.notify |= n;
            } else {
                out.needs_reset = true;
            }
            if data.is_none() {
                break;
            }
        }
        out
    }

    /// Host to guest. A buffer is taken from the queue only while the backend has a frame for it. A chain with
    /// a device-readable buffer sets `needs_reset` ("the driver MUST NOT put a device-readable buffer in a
    /// receiveq" is the console rule `virtio:virtio-1.4§5.3.6.1`; the network chapter has no such sentence, so
    /// this is the same convention, unconfirmed for 5.1). A chain too small for header plus frame is returned
    /// with used length 0 and the frame is dropped and counted (unconfirmed: the specification only says the
    /// driver SHOULD supply 1526-byte buffers, `virtio:virtio-1.4§5.1.9.3.1`). Without MRG_RXBUF the packet
    /// uses one chain and `num_buffers` is 1 (`virtio:virtio-1.4§5.1.9.3.2`).
    fn receive(&mut self, q: &mut Queue, mem: &mut dyn GuestMemory) -> Served {
        let mut out = Served::default();
        loop {
            if self.stash.is_none() {
                self.stash = self.backend.poll_receive();
            }
            let Some(frame) = self.stash.as_ref() else {
                break;
            };
            if frame.len() < MIN_FRAME || frame.len() > MAX_FRAME {
                self.stash = None;
                self.dropped_rx += 1;
                continue;
            }
            let chain = match q.pop(&*mem) {
                Ok(Some(c)) => c,
                Ok(None) => break,
                Err(_) => {
                    out.needs_reset = true;
                    break;
                }
            };
            if chain.buffers.iter().any(|b| !b.write) {
                out.notify |= q.push_used(mem, chain.head, 0).unwrap_or(false);
                out.needs_reset = true;
                break;
            }
            let total = HDR_LEN + frame.len();
            if chain.writable_len() < total as u64 {
                self.stash = None;
                self.dropped_rx += 1;
                if let Ok(n) = q.push_used(mem, chain.head, 0) {
                    out.notify |= n;
                } else {
                    out.needs_reset = true;
                    break;
                }
                continue;
            }
            let mut pkt = vec![0u8; HDR_LEN];
            pkt[NUM_BUFFERS_OFFSET..HDR_LEN].copy_from_slice(&1u16.to_le_bytes());
            pkt.extend_from_slice(frame);
            let result = chain
                .write_all(mem, &pkt)
                .and_then(|n| q.push_used(mem, chain.head, n));
            if let Ok(n) = result {
                out.notify |= n;
                self.stash = None;
                self.received += 1;
            } else {
                out.needs_reset = true;
                break;
            }
        }
        out
    }
}

impl<B: NetBackend> VirtioDevice for NetDevice<B> {
    fn device_id(&self) -> u32 {
        DEVICE_ID
    }

    fn device_features(&self) -> u64 {
        F_MAC | F_STATUS | F_INDIRECT_DESC | F_EVENT_IDX
    }

    fn queue_max(&self) -> Vec<u16> {
        vec![self.queue_size_max; 2]
    }

    /// Base class 0x02 (network controller), sub class 0x00 (Ethernet); unconfirmed, the PCI class code tables
    /// were not read.
    fn pci_class(&self) -> (u8, u8, u8) {
        (0x02, 0x00, 0x00)
    }

    /// `mac` always; `status` reads zero unless F_STATUS was activated; `max_virtqueue_pairs` reads 1 (the field
    /// only exists with MQ or RSS, which are not offered, so a driver does not read it; the slot is kept so the
    /// layout matches `struct virtio_net_config`, `virtio:virtio-1.4§5.1.4`).
    fn config(&self, negotiated: u64) -> Vec<u8> {
        let mut c = vec![0u8; CONFIG_LEN];
        c[..6].copy_from_slice(&self.mac);
        if negotiated & F_STATUS != 0 && self.link_up {
            c[6..8].copy_from_slice(&S_LINK_UP.to_le_bytes());
        }
        c[8..10].copy_from_slice(&1u16.to_le_bytes());
        c
    }

    fn reset(&mut self) {
        self.stash = None;
    }

    fn service(&mut self, queue: u16, q: &mut Queue, mem: &mut dyn GuestMemory) -> Served {
        match queue {
            RECEIVEQ => self.receive(q, mem),
            TRANSMITQ => self.transmit(q, mem),
            _ => Served::default(),
        }
    }
}
