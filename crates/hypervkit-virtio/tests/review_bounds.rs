//! What one notification may cost and what a guest may make the host keep: per-call work budgets on every queue (a
//! second vCPU can refill a ring while the device drains it), caps on console output, balloon page set and vsock
//! control packets, and the stale vsock control packet that used to reset a well-behaved device.
#![allow(clippy::cast_possible_truncation, clippy::missing_panics_doc)]

use hypervkit_mem::{GuestMemory, VecMemory};
use hypervkit_testkit::{World, q_avail, q_used};
use hypervkit_virtio::mmio::{F_VERSION_1, status};
use hypervkit_virtio::pci::layout;
use hypervkit_virtio::queue::{DESC_F_NEXT, DESC_F_WRITE};
use hypervkit_virtio::vsock::{self, VsockBackend, VsockDevice, VsockHdr};
use hypervkit_virtio::{
    BalloonDevice, BlkDevice, ConsoleDevice, EntropyDevice, MemBackend, VirtioDevice, balloon,
    console,
};

/// How often the racing guest refills before it gives up, so that a device without a budget still returns.
const REFILLS: u32 = 200;

/// Guest memory with a second vCPU in it: every time the device publishes a used index, the available index moves on
/// by one. The ring slots all name whatever the test published (descriptor 0 by default).
struct Racing<'a> {
    mem: &'a mut VecMemory,
    avail_idx: u64,
    used_idx: u64,
    left: u32,
}

impl GuestMemory for Racing<'_> {
    fn read(&self, gpa: u64, buf: &mut [u8]) -> bool {
        self.mem.read(gpa, buf)
    }
    fn write(&mut self, gpa: u64, buf: &[u8]) -> bool {
        let ok = self.mem.write(gpa, buf);
        if ok && gpa == self.used_idx && self.left > 0 {
            self.left -= 1;
            let mut b = [0u8; 2];
            assert!(self.mem.read(self.avail_idx, &mut b));
            let next = u16::from_le_bytes(b).wrapping_add(1);
            assert!(self.mem.write(self.avail_idx, &next.to_le_bytes()));
        }
        ok
    }
}

fn used_idx(w: &World<impl VirtioDevice>, q: usize) -> u16 {
    let b = w.mem_bytes(q_used(q) + 2, 2);
    u16::from_le_bytes([b[0], b[1]])
}

/// Kick queue `q` with a racing guest; the call must stop after one queue's worth and report the rest.
fn assert_bounded<D: VirtioDevice>(w: &mut World<D>, q: usize) {
    let before = used_idx(w, q);
    let mut racing = Racing {
        mem: &mut w.mem,
        avail_idx: q_avail(q) + 2,
        used_idx: q_used(q) + 2,
        left: REFILLS,
    };
    let at = layout::NOTIFY + q as u64 * u64::from(layout::NOTIFY_OFF_MULTIPLIER);
    w.dev.bar_write(at, 2, q as u64, &mut racing);
    let done = used_idx(w, q).wrapping_sub(before);
    assert!(
        done <= w.qsize,
        "one notification completed {done} chains on a queue of {}",
        w.qsize
    );
    assert!(w.dev.more_work(), "what is left must be reported");
}

fn world<D: VirtioDevice>(d: D, id: u16, nqueues: usize) -> World<D> {
    let mut w = World::new(d);
    w.enumerate(0x1040 + id);
    w.enable_msix();
    w.bring_up(F_VERSION_1, nqueues);
    w
}

#[test]
fn console_transmit_stops_after_one_queue_of_chains() {
    let mut w = world(ConsoleDevice::new(8), console::DEVICE_ID as u16, 2);
    let q = usize::from(console::TRANSMITQ);
    w.put_desc(q, 0, 0x10000, 1, 0, 0);
    w.publish(q, 0);
    assert_bounded(&mut w, q);
}

#[test]
fn console_receive_stops_after_one_queue_of_chains() {
    let mut w = world(ConsoleDevice::new(8), console::DEVICE_ID as u16, 2);
    let q = usize::from(console::RECEIVEQ);
    w.dev.device_mut().push_input(&[b'x'; 4096]);
    w.put_desc(q, 0, 0x10000, 1, DESC_F_WRITE, 0);
    w.publish(q, 0);
    assert_bounded(&mut w, q);
}

#[test]
fn entropy_stops_after_one_queue_of_chains() {
    let rng = EntropyDevice::new(|b: &mut [u8]| b.fill(7), 8);
    let mut w = world(rng, 4, 1);
    w.put_desc(0, 0, 0x10000, 16, DESC_F_WRITE, 0);
    w.publish(0, 0);
    assert_bounded(&mut w, 0);
}

#[test]
fn block_stops_after_one_queue_of_chains() {
    let mut w = world(BlkDevice::new(8, MemBackend::new(4)), 2, 1);
    // A flush: header, then status.
    assert!(w.mem.write(0x10000, &4u32.to_le_bytes()));
    w.put_desc(0, 0, 0x10000, 16, DESC_F_NEXT, 1);
    w.put_desc(0, 1, 0x11000, 1, DESC_F_WRITE, 0);
    w.publish(0, 0);
    assert_bounded(&mut w, 0);
}

#[test]
fn balloon_inflate_stops_after_one_queue_of_chains() {
    let mut w = world(BalloonDevice::new(8), balloon::DEVICE_ID as u16, 3);
    let q = usize::from(balloon::INFLATEQ);
    w.put_desc(q, 0, 0x10000, 4, 0, 0);
    w.publish(q, 0);
    assert_bounded(&mut w, q);
}

fn guest_hdr(op: u16, sp: u32) -> VsockHdr {
    VsockHdr {
        src_cid: 3,
        dst_cid: vsock::HOST_CID,
        src_port: sp,
        dst_port: 99,
        ty: vsock::TYPE_STREAM,
        op,
        buf_alloc: 4096,
        ..VsockHdr::default()
    }
}

fn vsock_world() -> World<VsockDevice> {
    let dev = VsockDevice::new(8, 3).unwrap();
    let mut w = world(dev, vsock::DEVICE_ID as u16, 3);
    w.dev.device_mut().backend_mut().listen(99).unwrap();
    w
}

#[test]
fn vsock_transmit_stops_after_one_queue_of_chains() {
    let mut w = vsock_world();
    let q = usize::from(vsock::TXQ);
    let hdr = guest_hdr(vsock::OP_RST, 1);
    assert!(w.mem.write(0x10000, &hdr.to_bytes()));
    w.put_desc(q, 0, 0x10000, 44, 0, 0);
    w.publish(q, 0);
    assert_bounded(&mut w, q);
}

#[test]
fn vsock_receive_stops_after_one_queue_of_chains() {
    let mut w = vsock_world();
    for port in 0..64 {
        let hdr = guest_hdr(vsock::OP_REQUEST, port);
        w.dev.device_mut().backend_mut().guest_packet(&hdr, &[]);
    }
    let q = usize::from(vsock::RXQ);
    w.put_desc(q, 0, 0x10000, 4096, DESC_F_WRITE, 0);
    w.publish(q, 0);
    assert_bounded(&mut w, q);
}

#[test]
fn block_stops_when_one_call_has_moved_its_byte_budget() {
    const MIB: u32 = 1 << 20;
    let disk = MemBackend::new(16 * 2048);
    let mut w = World::with_geometry(BlkDevice::new(32, disk), 32, 0x20_0000);
    w.enumerate(0x1042);
    w.enable_msix();
    w.bring_up(F_VERSION_1, 1);
    // A 16 MiB read: header, sixteen 1 MiB buffers (all the same memory), status.
    w.put_desc(0, 0, 0x10000, 16, DESC_F_NEXT, 1);
    for i in 1..=16u16 {
        w.put_desc(
            0,
            u64::from(i),
            0x10_0000,
            MIB,
            DESC_F_WRITE | DESC_F_NEXT,
            i + 1,
        );
    }
    w.put_desc(0, 17, 0x11000, 1, DESC_F_WRITE, 0);
    for _ in 0..12 {
        w.publish(0, 0);
    }
    w.kick(0);
    assert_eq!(used_idx(&w, 0), 8, "128 MiB is one call's worth");
    assert!(w.dev.more_work());
    w.pump();
    assert_eq!(used_idx(&w, 0), 12, "the rest follows");
    assert!(!w.dev.more_work());
}

#[test]
fn console_transmit_output_is_capped() {
    const MIB: u32 = 1 << 20;
    let mut w = World::with_geometry(ConsoleDevice::new(32), 32, 0x20_0000);
    w.enumerate(0x1043);
    w.enable_msix();
    w.bring_up(F_VERSION_1, 2);
    let q = usize::from(console::TRANSMITQ);
    w.put_desc(q, 0, 0x10_0000, MIB, 0, 0);
    for _ in 0..24 {
        w.publish(q, 0);
    }
    w.kick(q);
    while w.dev.more_work() {
        w.pump();
    }
    assert_eq!(used_idx(&w, q), 24, "every buffer is still returned");
    assert!(
        w.dev.device().output().len() <= 16 << 20,
        "kept {} bytes",
        w.dev.device().output().len()
    );
    assert_eq!(w.get_status() & status::DEVICE_NEEDS_RESET, 0);
}

#[test]
fn balloon_page_set_is_capped() {
    const PER_CHAIN: u32 = 1 << 18; // 1 MiB of page numbers
    let mut w = World::with_geometry(BalloonDevice::new(8), 8, 0x20_0000);
    w.enumerate(0x1040 + balloon::DEVICE_ID as u16);
    w.enable_msix();
    w.bring_up(F_VERSION_1, 3);
    let q = usize::from(balloon::INFLATEQ);
    w.put_desc(q, 0, 0x10_0000, PER_CHAIN * 4, 0, 0);
    for round in 0..17u32 {
        let pfns: Vec<u8> = (0..PER_CHAIN)
            .flat_map(|i| (round * PER_CHAIN + i).to_le_bytes())
            .collect();
        assert!(w.mem.write(0x10_0000, &pfns));
        w.publish(q, 0);
        w.kick(q);
    }
    assert_eq!(used_idx(&w, q), 17);
    let n = w.dev.device().inflated_pages().len();
    assert!(n <= 1 << 22, "the host keeps {n} page numbers");
}

#[test]
fn vsock_control_queue_is_bounded_when_the_guest_never_receives() {
    let mut b = VsockBackend::new(3).unwrap();
    b.listen(99).unwrap();
    for _ in 0..3 * vsock::MAX_PENDING_CTL {
        b.guest_packet(&guest_hdr(vsock::OP_REQUEST, 1), &[]);
        if let Some(id) = b.accept(99) {
            b.close(id).unwrap();
        }
    }
    let mut n = 0usize;
    while b.next_packet(4096).is_some() {
        n += 1;
    }
    assert!(
        n <= vsock::MAX_PENDING_CTL + 2,
        "{n} control packets queued"
    );
}

#[test]
fn a_credit_update_overtaken_by_a_reset_does_not_reset_the_device() {
    let mut w = vsock_world();
    let b = w.dev.device_mut().backend_mut();
    b.guest_packet(&guest_hdr(vsock::OP_REQUEST, 1), &[]);
    assert!(b.next_packet(4096).is_some(), "the RESPONSE");
    // Both are what a well-behaved driver sends: ask for credit, then abort the socket.
    b.guest_packet(&guest_hdr(vsock::OP_CREDIT_REQUEST, 1), &[]);
    b.guest_packet(&guest_hdr(vsock::OP_RST, 1), &[]);
    let q = usize::from(vsock::RXQ);
    w.put_desc(q, 0, 0x10000, 4096, DESC_F_WRITE, 0);
    w.publish(q, 0);
    w.pump();
    assert_eq!(w.get_status() & status::DEVICE_NEEDS_RESET, 0);
    assert_eq!(used_idx(&w, q), 0, "there is nothing to deliver");
}
