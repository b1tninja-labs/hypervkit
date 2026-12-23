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
use crate::mmio::{F_EVENT_IDX, F_INDIRECT_DESC};
use crate::queue::Queue;
use hypervkit_mem::GuestMemory;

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
/// Frames [`EchoBackend::seen`] keeps: the most recent ones. A guest that sends forever must not grow it.
pub const MAX_SEEN_FRAMES: usize = 64;
/// Frames an in-memory backend ([`EchoBackend`], [`LoopbackBackend`]) holds for the guest before it refuses more
/// from `transmit`. The host's choice, not an observed value.
pub const MAX_BACKEND_QUEUE_FRAMES: usize = 256;
/// Bytes an in-memory backend holds for the guest before it refuses more from `transmit` (4 MiB).
pub const MAX_BACKEND_QUEUE_BYTES: usize = 4 << 20;

/// The host end of the virtual Ethernet link.
pub trait NetBackend {
    /// The guest sent `frame` (an Ethernet frame, virtio header already removed).
    fn transmit(&mut self, frame: &[u8]);
    /// The next frame for the guest, if any. Called only while the driver has a receive buffer available.
    fn poll_receive(&mut self) -> Option<Vec<u8>>;
    /// The driver reset the device: drop every frame still queued for the guest, so nothing reaches the next
    /// session. Default: nothing queued.
    fn reset(&mut self) {}
    /// Guest frames the backend could not hold and dropped (a full queue). Default: never.
    fn dropped_tx(&self) -> u64 {
        0
    }
}

/// Frames waiting for the guest, bounded in count and bytes for what the guest sends.
#[derive(Debug, Default)]
struct FrameQueue {
    frames: VecDeque<Vec<u8>>,
    bytes: usize,
    dropped: u64,
}

impl FrameQueue {
    /// Queue a guest frame unless that would pass either cap; the refusal is counted.
    fn push_capped(&mut self, frame: Vec<u8>) {
        if self.frames.len() >= MAX_BACKEND_QUEUE_FRAMES
            || self.bytes.saturating_add(frame.len()) > MAX_BACKEND_QUEUE_BYTES
        {
            self.dropped += 1;
            return;
        }
        self.push(frame);
    }

    /// Queue a frame the host itself produced (not bounded by the caps).
    fn push(&mut self, frame: Vec<u8>) {
        self.bytes += frame.len();
        self.frames.push_back(frame);
    }

    fn pop(&mut self) -> Option<Vec<u8>> {
        let frame = self.frames.pop_front()?;
        self.bytes -= frame.len();
        Some(frame)
    }

    fn clear(&mut self) {
        self.frames.clear();
        self.bytes = 0;
    }
}

/// Hands every transmitted frame back unchanged as a received frame.
#[derive(Debug, Default)]
pub struct LoopbackBackend {
    queue: FrameQueue,
}

impl LoopbackBackend {
    /// An empty loopback.
    pub fn new() -> Self {
        Self::default()
    }

    /// Frames waiting to be delivered to the guest.
    pub fn pending(&self) -> usize {
        self.queue.frames.len()
    }

    /// Queue a frame for the guest as if it came from the link (the host's own frame: not subject to the cap
    /// that bounds what the guest's transmissions can queue).
    pub fn inject(&mut self, frame: Vec<u8>) {
        self.queue.push(frame);
    }
}

impl NetBackend for LoopbackBackend {
    fn transmit(&mut self, frame: &[u8]) {
        self.queue.push_capped(frame.to_vec());
    }
    fn poll_receive(&mut self) -> Option<Vec<u8>> {
        self.queue.pop()
    }
    fn reset(&mut self) {
        self.queue.clear();
    }
    fn dropped_tx(&self) -> u64 {
        self.queue.dropped
    }
}

/// Answers every transmitted frame with the same frame whose destination and source MAC addresses are swapped:
/// a stand-in for a peer that replies to a ping-like exchange at the link layer.
#[derive(Debug, Default)]
pub struct EchoBackend {
    queue: FrameQueue,
    seen: Vec<Vec<u8>>,
    seen_evicted: u64,
}

impl EchoBackend {
    /// An empty echo peer.
    pub fn new() -> Self {
        Self::default()
    }

    /// The most recent frames the guest sent (at most [`MAX_SEEN_FRAMES`]), oldest first. The reset of the
    /// device does not clear it: it is the record of the run.
    pub fn seen(&self) -> &[Vec<u8>] {
        &self.seen
    }

    /// Frames that fell off the front of [`EchoBackend::seen`] to keep it at [`MAX_SEEN_FRAMES`].
    pub fn seen_evicted(&self) -> u64 {
        self.seen_evicted
    }
}

impl NetBackend for EchoBackend {
    fn transmit(&mut self, frame: &[u8]) {
        if self.seen.len() >= MAX_SEEN_FRAMES {
            self.seen.remove(0);
            self.seen_evicted += 1;
        }
        self.seen.push(frame.to_vec());
        let mut reply = frame.to_vec();
        if reply.len() >= 12 {
            let (dst, rest) = reply.split_at_mut(6);
            dst.swap_with_slice(&mut rest[..6]);
        }
        self.queue.push_capped(reply);
    }
    fn poll_receive(&mut self) -> Option<Vec<u8>> {
        self.queue.pop()
    }
    fn reset(&mut self) {
        self.queue.clear();
    }
    fn dropped_tx(&self) -> u64 {
        self.queue.dropped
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
    rejected_tx: u64,
    work_left_over: u64,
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
            rejected_tx: 0,
            work_left_over: 0,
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

    /// Guest frames the backend could not hold and dropped (a full echo or loopback queue).
    pub fn dropped_tx_backend(&self) -> u64 {
        self.backend.dropped_tx()
    }

    /// Transmit chains refused: malformed, a device-writable buffer, too short or too long, or unreadable.
    pub fn rejected_tx(&self) -> u64 {
        self.rejected_tx
    }

    /// Service calls that stopped at the per-call budget (one queue's worth of chains) with work still waiting.
    pub fn work_left_over(&self) -> u64 {
        self.work_left_over
    }

    /// Guest to host. Every chain must be device-readable only and begin with the header ("the header and
    /// packet are added as one output descriptor", `virtio:virtio-1.4§5.1.9.2`; the driver MUST use the size of
    /// the header structure, `virtio:virtio-1.4§5.1.9.2.1`). A chain shorter than header plus Ethernet header,
    /// longer than [`MAX_FRAME`], or with a device-writable buffer sets `needs_reset` (the packet is not
    /// forwarded). The used length is 0: nothing was written to the chain (`virtio:virtio-1.4§2.7.8.2`).
    fn transmit(&mut self, q: &mut Queue, mem: &mut dyn GuestMemory) -> Served {
        let mut out = Served::default();
        // One queue's worth of chains per call: a guest that keeps the ring full cannot hold the vCPU in here.
        let mut budget = usize::from(q.layout().size);
        loop {
            if budget == 0 {
                if q.has_avail(&*mem) {
                    out.more_work = true;
                    self.work_left_over += 1;
                }
                break;
            }
            budget -= 1;
            let chain = match q.pop(&*mem) {
                Ok(Some(c)) => c,
                Ok(None) => break,
                Err(_) => {
                    self.rejected_tx += 1;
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
                self.rejected_tx += 1;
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
        // One queue's worth of iterations per call, frames dropped without a buffer included: a backend that
        // never runs dry cannot hold the vCPU in here.
        let mut budget = usize::from(q.layout().size);
        loop {
            if budget == 0 {
                let waiting = self.stash.is_some() || {
                    self.stash = self.backend.poll_receive();
                    self.stash.is_some()
                };
                if waiting && q.has_avail(&*mem) {
                    out.more_work = true;
                    self.work_left_over += 1;
                }
                break;
            }
            budget -= 1;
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
        self.backend.reset();
    }

    fn service(&mut self, queue: u16, q: &mut Queue, mem: &mut dyn GuestMemory) -> Served {
        match queue {
            RECEIVEQ => self.receive(q, mem),
            TRANSMITQ => self.transmit(q, mem),
            _ => Served::default(),
        }
    }
}

#[cfg(test)]
#[allow(clippy::cast_possible_truncation)]
mod tests {
    use super::*;
    use crate::queue::{DESC_F_WRITE, QueueLayout};
    use hypervkit_mem::VecMemory;

    const MAC: [u8; 6] = [2, 0, 0, 0, 0, 1];
    const AVAIL: u64 = 0x100;
    const USED: u64 = 0x200;
    const BUF: u64 = 0x1000;

    fn frame(fill: u8, len: usize) -> Vec<u8> {
        vec![fill; len]
    }

    // ---- finding 1: bounded `seen` and bounded echo / loopback queues -------------------------------------------

    #[test]
    fn echo_keeps_only_the_most_recent_frames_it_saw() {
        let mut b = EchoBackend::new();
        for i in 0..100u8 {
            b.transmit(&frame(i, 20));
        }
        assert_eq!(b.seen().len(), MAX_SEEN_FRAMES);
        assert_eq!(b.seen()[0], frame(100 - MAX_SEEN_FRAMES as u8, 20));
        assert_eq!(b.seen()[MAX_SEEN_FRAMES - 1], frame(99, 20));
        assert_eq!(b.seen_evicted(), 100 - MAX_SEEN_FRAMES as u64);
    }

    #[test]
    fn echo_holds_at_most_a_bounded_number_of_replies_and_counts_the_rest() {
        let mut b = EchoBackend::new();
        let sent = MAX_BACKEND_QUEUE_FRAMES + 44;
        for _ in 0..sent {
            b.transmit(&frame(1, 20));
        }
        assert_eq!(b.dropped_tx(), 44);
        let mut got = 0;
        while b.poll_receive().is_some() {
            got += 1;
        }
        assert_eq!(got, MAX_BACKEND_QUEUE_FRAMES);
        b.transmit(&frame(1, 20));
        assert!(b.poll_receive().is_some(), "room again once drained");
        assert_eq!(b.dropped_tx(), 44);
    }

    #[test]
    fn loopback_queue_is_bounded_in_frames_and_in_bytes() {
        let mut b = LoopbackBackend::new();
        for _ in 0..MAX_BACKEND_QUEUE_FRAMES + 3 {
            b.transmit(&frame(1, 20));
        }
        assert_eq!(b.pending(), MAX_BACKEND_QUEUE_FRAMES);
        assert_eq!(b.dropped_tx(), 3);

        let mut b = LoopbackBackend::new();
        let big = 65_000;
        let fit = MAX_BACKEND_QUEUE_BYTES / big;
        for _ in 0..fit + 6 {
            b.transmit(&frame(2, big));
        }
        assert_eq!(b.pending(), fit);
        assert_eq!(b.dropped_tx(), 6);
        // The host's own frames are not subject to the cap that bounds the guest.
        for _ in 0..MAX_BACKEND_QUEUE_FRAMES {
            b.inject(frame(3, 20));
        }
        assert_eq!(b.pending(), fit + MAX_BACKEND_QUEUE_FRAMES);
    }

    // ---- finding 5: the device reset reaches the backend ----------------------------------------------------------

    #[test]
    fn a_device_reset_drops_the_frames_the_backend_still_holds() {
        let mut dev = NetDevice::new(4, MAC, LoopbackBackend::new());
        dev.backend_mut().transmit(&frame(1, 20));
        dev.backend_mut().inject(frame(2, 20));
        assert_eq!(dev.backend().pending(), 2);
        VirtioDevice::reset(&mut dev);
        assert_eq!(dev.backend().pending(), 0);
        assert!(dev.backend_mut().poll_receive().is_none());

        let mut dev = NetDevice::new(4, MAC, EchoBackend::new());
        dev.backend_mut().transmit(&frame(1, 20));
        VirtioDevice::reset(&mut dev);
        assert!(dev.backend_mut().poll_receive().is_none());
        assert_eq!(dev.backend().seen().len(), 1, "the record of the run stays");
    }

    // ---- a guest that keeps its ring full -------------------------------------------------------------------------

    /// Guest memory whose "driver" makes one more buffer available (descriptor 0 again) every time the device
    /// publishes a used element, up to `left` times: a guest that never lets its ring run empty.
    struct Refill {
        mem: VecMemory,
        left: u32,
    }

    impl GuestMemory for Refill {
        fn read(&self, gpa: u64, buf: &mut [u8]) -> bool {
            self.mem.read(gpa, buf)
        }
        fn write(&mut self, gpa: u64, buf: &[u8]) -> bool {
            let ok = self.mem.write(gpa, buf);
            if ok && gpa == USED + 2 && self.left > 0 {
                self.left -= 1;
                let mut b = [0u8; 2];
                assert!(self.mem.read(AVAIL + 2, &mut b));
                let idx = u16::from_le_bytes(b).wrapping_add(1);
                assert!(self.mem.write(AVAIL + 2, &idx.to_le_bytes()));
            }
            ok
        }
    }

    fn queue(size: u16, event_idx: bool) -> Queue {
        Queue::new(
            QueueLayout {
                size,
                desc: 0,
                driver: AVAIL,
                device: USED,
            },
            false,
            event_idx,
        )
        .unwrap()
    }

    fn put_desc(m: &mut VecMemory, i: u64, addr: u64, len: u32, flags: u16) {
        let mut b = [0u8; 16];
        b[0..8].copy_from_slice(&addr.to_le_bytes());
        b[8..12].copy_from_slice(&len.to_le_bytes());
        b[12..14].copy_from_slice(&flags.to_le_bytes());
        assert!(m.write(i * 16, &b));
    }

    fn used_idx(m: &VecMemory) -> u16 {
        let mut b = [0u8; 2];
        assert!(m.read(USED + 2, &mut b));
        u16::from_le_bytes(b)
    }

    #[test]
    fn a_transmit_call_serves_one_queue_of_chains_then_asks_to_be_served_again() {
        let mut mem = VecMemory::new(0x4000);
        put_desc(&mut mem, 0, BUF, (HDR_LEN + MIN_FRAME) as u32, 0);
        assert!(mem.write(AVAIL + 2, &1u16.to_le_bytes()));
        let mut mem = Refill { mem, left: 100 };
        let mut q = queue(4, false);
        let mut dev = NetDevice::new(4, MAC, LoopbackBackend::new());
        let out = dev.service(TRANSMITQ, &mut q, &mut mem);
        assert_eq!(
            dev.transmitted(),
            4,
            "one queue of chains, not the guest's whole supply"
        );
        assert!(out.more_work);
        assert!(!out.needs_reset);
        assert_eq!(dev.work_left_over(), 1);
        assert_eq!(used_idx(&mem.mem), 4);
        // Served again until the supply is gone: every chain is served, none is lost.
        let mut calls = 1;
        while dev.service(TRANSMITQ, &mut q, &mut mem).more_work {
            calls += 1;
        }
        assert_eq!(dev.transmitted(), 101);
        assert_eq!(calls + 1, 26, "ceil(101 / 4) calls");
    }

    #[test]
    fn a_receive_call_delivers_one_queue_of_frames_then_asks_to_be_served_again() {
        let mut mem = VecMemory::new(0x4000);
        put_desc(&mut mem, 0, BUF, 2048, DESC_F_WRITE);
        assert!(mem.write(AVAIL + 2, &1u16.to_le_bytes()));
        let mut mem = Refill { mem, left: 100 };
        let mut q = queue(4, false);
        let mut dev = NetDevice::new(4, MAC, LoopbackBackend::new());
        for _ in 0..200 {
            dev.backend_mut().inject(frame(7, 20));
        }
        let out = dev.service(RECEIVEQ, &mut q, &mut mem);
        assert_eq!(dev.received(), 4);
        assert!(out.more_work);
        assert_eq!(dev.work_left_over(), 1);
        while dev.service(RECEIVEQ, &mut q, &mut mem).more_work {}
        assert_eq!(
            dev.received(),
            101,
            "every buffer the guest offered was used"
        );
        assert_eq!(
            dev.backend().pending(),
            98,
            "and one more waits in the stash"
        );
    }

    #[test]
    fn a_backend_that_only_makes_runts_cannot_hold_the_receive_loop() {
        let mut mem = VecMemory::new(0x4000);
        put_desc(&mut mem, 0, BUF, 2048, DESC_F_WRITE);
        assert!(mem.write(AVAIL + 2, &1u16.to_le_bytes()));
        let mut q = queue(4, false);
        let mut dev = NetDevice::new(4, MAC, LoopbackBackend::new());
        for _ in 0..100 {
            dev.backend_mut().inject(frame(0, 5));
        }
        let out = dev.service(RECEIVEQ, &mut q, &mut mem);
        assert_eq!(dev.dropped_rx(), 4, "four iterations, then it stops");
        assert!(out.more_work);
        assert_eq!(dev.work_left_over(), 1);
        while dev.service(RECEIVEQ, &mut q, &mut mem).more_work {}
        assert_eq!(dev.dropped_rx(), 100);
    }

    #[test]
    fn with_nothing_left_the_budget_does_not_ask_for_more() {
        let mut mem = VecMemory::new(0x4000);
        put_desc(&mut mem, 0, BUF, (HDR_LEN + MIN_FRAME) as u32, 0);
        // Exactly one queue of chains (4), all different slots of the same descriptor.
        assert!(mem.write(AVAIL + 2, &4u16.to_le_bytes()));
        let mut q = queue(4, false);
        let mut dev = NetDevice::new(4, MAC, LoopbackBackend::new());
        let out = dev.service(TRANSMITQ, &mut q, &mut mem);
        assert_eq!(dev.transmitted(), 4);
        assert!(!out.more_work, "the ring is empty: nothing is left over");
        assert_eq!(dev.work_left_over(), 0);
    }

    // ---- finding 4: the notification bookkeeping after the used index ----------------------------------------------

    /// A queue of 4 whose used ring ends where the memory does, so the `avail_event` word cannot be written.
    fn memory_ending_at_avail_event() -> (VecMemory, Queue) {
        let size = 0x2000u64;
        let used = size - (4 + 8 * 4);
        let mem = VecMemory::new(usize::try_from(size).unwrap());
        let q = Queue::new(
            QueueLayout {
                size: 4,
                desc: 0,
                driver: AVAIL,
                device: used,
            },
            false,
            true,
        )
        .unwrap();
        (mem, q)
    }

    #[test]
    fn a_failed_avail_event_store_does_not_unmake_a_delivered_frame() {
        let (mut mem, mut q) = memory_ending_at_avail_event();
        put_desc(&mut mem, 0, BUF, 2048, DESC_F_WRITE);
        put_desc(&mut mem, 1, BUF + 0x800, 2048, DESC_F_WRITE);
        assert!(mem.write(AVAIL + 4, &0u16.to_le_bytes()));
        assert!(mem.write(AVAIL + 6, &1u16.to_le_bytes()));
        assert!(mem.write(AVAIL + 2, &1u16.to_le_bytes()));
        let mut dev = NetDevice::new(4, MAC, LoopbackBackend::new());
        dev.backend_mut().inject(frame(0xa1, 20));
        dev.backend_mut().inject(frame(0xb2, 20));
        let out = dev.service(RECEIVEQ, &mut q, &mut mem);
        assert!(
            out.notify,
            "the buffer is returned: the driver must be told"
        );
        assert!(q.faulted(), "and the transport must be told to reset");
        assert_eq!(dev.received(), 1);
        assert_eq!(
            dev.backend().pending(),
            0,
            "the second frame waits in the stash"
        );
        // The next buffer gets the next frame, not the first one again.
        assert!(mem.write(AVAIL + 2, &2u16.to_le_bytes()));
        dev.service(RECEIVEQ, &mut q, &mut mem);
        let mut got = [0u8; 1];
        assert!(mem.read(BUF + 0x800 + HDR_LEN as u64, &mut got));
        assert_eq!(got, [0xb2]);
        assert_eq!(dev.received(), 2);
    }

    #[test]
    fn a_failed_avail_event_store_after_a_transmit_still_notifies() {
        let (mut mem, mut q) = memory_ending_at_avail_event();
        put_desc(&mut mem, 0, BUF, (HDR_LEN + MIN_FRAME) as u32, 0);
        assert!(mem.write(AVAIL + 2, &1u16.to_le_bytes()));
        let mut dev = NetDevice::new(4, MAC, LoopbackBackend::new());
        let out = dev.service(TRANSMITQ, &mut q, &mut mem);
        assert!(out.notify);
        assert!(q.faulted());
        assert_eq!(dev.transmitted(), 1);
        assert_eq!(dev.rejected_tx(), 0);
    }

    // ---- finding 6: rejected transmit chains are counted -----------------------------------------------------------

    #[test]
    fn every_refused_transmit_chain_is_counted() {
        let mut mem = VecMemory::new(0x4000);
        put_desc(&mut mem, 0, BUF, (HDR_LEN + MIN_FRAME - 1) as u32, 0);
        assert!(mem.write(AVAIL + 2, &1u16.to_le_bytes()));
        let mut q = queue(4, false);
        let mut dev = NetDevice::new(4, MAC, LoopbackBackend::new());
        let out = dev.service(TRANSMITQ, &mut q, &mut mem);
        assert!(out.needs_reset);
        assert_eq!(dev.rejected_tx(), 1);
        assert_eq!(dev.transmitted(), 0);
    }
}
