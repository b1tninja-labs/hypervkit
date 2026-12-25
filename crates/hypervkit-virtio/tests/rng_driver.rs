//! A test-only "driver" that brings the entropy device up the way a Linux virtio-mmio driver does
//! (`virtio:virtio-1.4§3.1.1`, `virtio:virtio-1.4§4.2.3.2`), against a `VecMemory` guest.

use hypervkit_mem::{GuestMemory, VecMemory};
use hypervkit_virtio::mmio::{F_EVENT_IDX, F_INDIRECT_DESC, F_VERSION_1, reg, status};
use hypervkit_virtio::queue::{DESC_F_INDIRECT, DESC_F_NEXT, DESC_F_WRITE};
use hypervkit_virtio::{MmioEvent, RngDevice};

const DESC: u64 = 0x1000;
const AVAIL: u64 = 0x2000;
const USED: u64 = 0x3000;
const QSIZE: u16 = 8;

type Rng = RngDevice<fn(&mut [u8])>;

/// A counting "random" source: byte n of the stream is n modulo 251. The counter is per test thread, so tests
/// running in parallel do not interleave their runs.
fn counter(buf: &mut [u8]) {
    use std::cell::Cell;
    thread_local!(static NEXT: Cell<u32> = const { Cell::new(0) });
    for b in buf {
        *b = NEXT.with(|n| {
            let v = n.get();
            n.set(v.wrapping_add(1));
            u8::try_from(v % 251).unwrap()
        });
    }
}

struct Driver {
    dev: Rng,
    mem: VecMemory,
    avail_idx: u16,
    last_used: u16,
}

impl Driver {
    fn new() -> Self {
        Self {
            dev: RngDevice::new(counter as fn(&mut [u8]), QSIZE),
            mem: VecMemory::new(0x10000),
            avail_idx: 0,
            last_used: 0,
        }
    }

    fn rd(&self, off: u64) -> u32 {
        u32::try_from(self.dev.read(off, 4)).unwrap()
    }

    fn wr(&mut self, off: u64, v: u32) -> MmioEvent {
        self.dev.write(off, 4, u64::from(v), &mut self.mem)
    }

    fn put_desc(&mut self, base: u64, i: u64, addr: u64, len: u32, flags: u16, next: u16) {
        let mut b = [0u8; 16];
        b[0..8].copy_from_slice(&addr.to_le_bytes());
        b[8..12].copy_from_slice(&len.to_le_bytes());
        b[12..14].copy_from_slice(&flags.to_le_bytes());
        b[14..16].copy_from_slice(&next.to_le_bytes());
        assert!(self.mem.write(base + i * 16, &b));
    }

    /// Steps 1-6 of the initialization sequence; `want` is the feature set the driver understands.
    /// Returns whether the device kept `FEATURES_OK`.
    fn negotiate(&mut self, want: u64) -> bool {
        self.wr(reg::STATUS, 0); // reset
        assert_eq!(self.rd(reg::STATUS), 0);
        assert_eq!(self.rd(reg::MAGIC_VALUE), 0x7472_6976);
        assert_eq!(self.rd(reg::VERSION), 2);
        assert_eq!(self.rd(reg::DEVICE_ID), 4);
        self.wr(reg::STATUS, status::ACKNOWLEDGE);
        self.wr(reg::STATUS, status::ACKNOWLEDGE | status::DRIVER);
        let mut offered = 0u64;
        for sel in 0..2u32 {
            self.wr(reg::DEVICE_FEATURES_SEL, sel);
            offered |= u64::from(self.rd(reg::DEVICE_FEATURES)) << (32 * sel);
        }
        assert_ne!(offered & F_VERSION_1, 0, "a device MUST offer VERSION_1");
        let features = offered & want;
        for sel in 0..2u32 {
            self.wr(reg::DRIVER_FEATURES_SEL, sel);
            let word = u32::try_from((features >> (32 * sel)) & 0xffff_ffff).unwrap();
            self.wr(reg::DRIVER_FEATURES, word);
        }
        self.wr(
            reg::STATUS,
            status::ACKNOWLEDGE | status::DRIVER | status::FEATURES_OK,
        );
        self.rd(reg::STATUS) & status::FEATURES_OK != 0
    }

    /// Step 7: set up queue 0 as `virtio:virtio-1.4§4.2.3.2` lists it.
    fn setup_queue(&mut self) {
        self.wr(reg::QUEUE_SEL, 0);
        assert_eq!(self.rd(reg::QUEUE_READY), 0);
        let max = self.rd(reg::QUEUE_SIZE_MAX);
        assert_eq!(max, u32::from(QSIZE));
        self.wr(reg::QUEUE_SIZE, max);
        self.wr(reg::QUEUE_DESC_LOW, u32::try_from(DESC).unwrap());
        self.wr(reg::QUEUE_DESC_HIGH, 0);
        self.wr(reg::QUEUE_DRIVER_LOW, u32::try_from(AVAIL).unwrap());
        self.wr(reg::QUEUE_DRIVER_HIGH, 0);
        self.wr(reg::QUEUE_DEVICE_LOW, u32::try_from(USED).unwrap());
        self.wr(reg::QUEUE_DEVICE_HIGH, 0);
        assert_eq!(
            self.wr(reg::QUEUE_READY, 1),
            MmioEvent::QueueReady {
                queue: 0,
                ready: true
            }
        );
    }

    /// Step 8.
    fn driver_ok(&mut self) {
        self.wr(
            reg::STATUS,
            status::ACKNOWLEDGE | status::DRIVER | status::FEATURES_OK | status::DRIVER_OK,
        );
    }

    fn driver_ok_after_features_ok(&mut self) {
        self.wr(
            reg::STATUS,
            status::ACKNOWLEDGE | status::DRIVER | status::FEATURES_OK,
        );
        self.driver_ok();
    }

    fn bring_up(&mut self, want: u64) {
        assert!(self.negotiate(want));
        self.setup_queue();
        self.driver_ok();
    }

    /// Publish `head` and notify.
    fn offer(&mut self, head: u16) -> MmioEvent {
        let slot = u64::from(self.avail_idx % QSIZE);
        assert!(self.mem.write(AVAIL + 4 + 2 * slot, &head.to_le_bytes()));
        self.avail_idx = self.avail_idx.wrapping_add(1);
        assert!(self.mem.write(AVAIL + 2, &self.avail_idx.to_le_bytes()));
        self.wr(reg::QUEUE_NOTIFY, 0)
    }

    fn used_idx(&self) -> u16 {
        let mut b = [0u8; 2];
        assert!(self.mem.read(USED + 2, &mut b));
        u16::from_le_bytes(b)
    }

    /// Take the next used entry as `(id, len)`.
    fn take_used(&mut self) -> Option<(u32, u32)> {
        if self.last_used == self.used_idx() {
            return None;
        }
        let slot = u64::from(self.last_used % QSIZE);
        let mut b = [0u8; 8];
        assert!(self.mem.read(USED + 4 + 8 * slot, &mut b));
        self.last_used = self.last_used.wrapping_add(1);
        Some((
            u32::from_le_bytes(b[..4].try_into().unwrap()),
            u32::from_le_bytes(b[4..].try_into().unwrap()),
        ))
    }

    fn ack_interrupt(&mut self) -> u32 {
        let s = self.rd(reg::INTERRUPT_STATUS);
        self.wr(reg::INTERRUPT_ACK, s);
        s
    }
}

#[test]
fn a_driver_gets_random_bytes_in_one_buffer_and_an_interrupt() {
    let mut d = Driver::new();
    d.bring_up(F_VERSION_1);
    d.put_desc(DESC, 0, 0x8000, 32, DESC_F_WRITE, 0);
    assert_eq!(d.offer(0), MmioEvent::QueueNotify(0));
    assert_eq!(d.take_used(), Some((0, 32)));
    assert_eq!(d.take_used(), None);
    let mut buf = [0u8; 32];
    assert!(d.mem.read(0x8000, &mut buf));
    assert!(buf.iter().any(|&b| b != 0), "buffer was filled");
    assert!(d.dev.mmio().interrupt_pending());
    assert_eq!(d.ack_interrupt(), 1);
    assert!(!d.dev.mmio().interrupt_pending());
}

#[test]
fn a_chain_of_three_writable_buffers_is_filled_in_order() {
    let mut d = Driver::new();
    d.bring_up(F_VERSION_1);
    d.put_desc(DESC, 0, 0x8000, 4, DESC_F_WRITE | DESC_F_NEXT, 1);
    d.put_desc(DESC, 1, 0x8100, 4, DESC_F_WRITE | DESC_F_NEXT, 2);
    d.put_desc(DESC, 2, 0x8200, 4, DESC_F_WRITE, 0);
    d.offer(0);
    assert_eq!(d.take_used(), Some((0, 12)));
    let mut all = Vec::new();
    for a in [0x8000u64, 0x8100, 0x8200] {
        let mut b = [0u8; 4];
        assert!(d.mem.read(a, &mut b));
        all.extend_from_slice(&b);
    }
    // the counter source hands out consecutive values, so the three buffers hold one run
    let first = i32::from(all[0]);
    for (i, &b) in all.iter().enumerate() {
        assert_eq!(i32::from(b), (first + i32::try_from(i).unwrap()) % 251);
    }
}

#[test]
fn an_indirect_table_works_when_negotiated() {
    let mut d = Driver::new();
    d.bring_up(F_VERSION_1 | F_INDIRECT_DESC);
    assert!(d.dev.mmio().negotiated(F_INDIRECT_DESC));
    d.put_desc(0x9000, 0, 0x8000, 8, DESC_F_WRITE | DESC_F_NEXT, 1);
    d.put_desc(0x9000, 1, 0x8100, 8, DESC_F_WRITE, 0);
    d.put_desc(DESC, 3, 0x9000, 32, DESC_F_INDIRECT, 0);
    d.offer(3);
    assert_eq!(d.take_used(), Some((3, 16)));
}

#[test]
fn an_indirect_descriptor_without_the_feature_breaks_the_device() {
    let mut d = Driver::new();
    d.bring_up(F_VERSION_1);
    d.put_desc(0x9000, 0, 0x8000, 8, DESC_F_WRITE, 0);
    d.put_desc(DESC, 0, 0x9000, 16, DESC_F_INDIRECT, 0);
    d.offer(0);
    assert_eq!(d.take_used(), None);
    assert_ne!(d.rd(reg::STATUS) & status::DEVICE_NEEDS_RESET, 0);
    assert_eq!(d.ack_interrupt(), 2, "configuration change notification");
}

#[test]
fn a_device_readable_buffer_is_a_driver_error() {
    let mut d = Driver::new();
    d.bring_up(F_VERSION_1);
    d.put_desc(DESC, 0, 0x8000, 8, 0, 0);
    d.offer(0);
    assert_eq!(d.take_used(), Some((0, 0)), "returned empty");
    assert_ne!(d.rd(reg::STATUS) & status::DEVICE_NEEDS_RESET, 0);
}

#[test]
fn a_big_buffer_is_filled_up_to_the_cap() {
    let mut d = Driver::new();
    d.bring_up(F_VERSION_1);
    d.put_desc(DESC, 0, 0x4000, 0x8000, DESC_F_WRITE, 0);
    d.offer(0);
    let (_, len) = d.take_used().unwrap();
    assert_eq!(len, 0x8000, "fits under the per-request cap");
}

#[test]
fn many_requests_wrap_the_rings_and_the_u16_indices() {
    let mut d = Driver::new();
    d.bring_up(F_VERSION_1);
    // 70000 requests: both free-running indices pass 65535 and wrap for real.
    d.put_desc(DESC, 0, 0x8000, 1, DESC_F_WRITE, 0);
    for n in 0u32..70_000 {
        assert_eq!(d.offer(0), MmioEvent::QueueNotify(0), "request {n}");
        assert_eq!(d.take_used(), Some((0, 1)), "request {n}");
    }
    assert_eq!(d.avail_idx, u16::try_from(70_000u32 % 65_536).unwrap());
    assert_eq!(d.used_idx(), d.avail_idx);
    d.ack_interrupt();
}

#[test]
fn no_interrupt_flag_suppresses_the_used_buffer_interrupt() {
    let mut d = Driver::new();
    d.bring_up(F_VERSION_1);
    assert!(d.mem.write(AVAIL, &1u16.to_le_bytes()));
    d.put_desc(DESC, 0, 0x8000, 4, DESC_F_WRITE, 0);
    d.offer(0);
    assert_eq!(d.take_used(), Some((0, 4)), "still used");
    assert!(!d.dev.mmio().interrupt_pending());
}

#[test]
fn event_idx_defers_the_interrupt_until_used_event_is_reached() {
    let mut d = Driver::new();
    d.bring_up(F_VERSION_1 | F_EVENT_IDX);
    // used_event = 1: interrupt only when the second buffer is used
    assert!(
        d.mem
            .write(AVAIL + 4 + 2 * u64::from(QSIZE), &1u16.to_le_bytes())
    );
    d.put_desc(DESC, 0, 0x8000, 4, DESC_F_WRITE, 0);
    d.offer(0);
    assert!(!d.dev.mmio().interrupt_pending());
    d.offer(0);
    assert!(d.dev.mmio().interrupt_pending());
}

#[test]
fn a_driver_that_skips_features_ok_is_refused() {
    let mut d = Driver::new();
    d.wr(reg::STATUS, status::ACKNOWLEDGE | status::DRIVER);
    d.setup_queue();
    let ev = d.wr(
        reg::STATUS,
        status::ACKNOWLEDGE | status::DRIVER | status::DRIVER_OK,
    );
    assert_eq!(ev, MmioEvent::DriverOkRefused);
    d.put_desc(DESC, 0, 0x8000, 4, DESC_F_WRITE, 0);
    assert_eq!(d.offer(0), MmioEvent::Ignored);
    assert_eq!(d.take_used(), None, "the device consumed nothing");
    assert_eq!(d.rd(reg::STATUS) & status::DRIVER_OK, 0);
}

#[test]
fn a_driver_that_does_not_accept_version_1_loses_features_ok() {
    let mut d = Driver::new();
    assert!(!d.negotiate(F_INDIRECT_DESC));
}

#[test]
fn reset_drops_the_queue_and_a_second_bring_up_works() {
    let mut d = Driver::new();
    d.bring_up(F_VERSION_1);
    d.put_desc(DESC, 0, 0x8000, 4, DESC_F_WRITE, 0);
    d.offer(0);
    assert!(d.take_used().is_some());
    d.wr(reg::STATUS, 0);
    assert_eq!(d.rd(reg::STATUS), 0);
    d.wr(reg::QUEUE_SEL, 0);
    assert_eq!(d.rd(reg::QUEUE_READY), 0);
    // a fresh device-side queue starts its indices at 0, so the driver re-zeroes its rings too
    d.mem = VecMemory::new(0x10000);
    d.avail_idx = 0;
    d.last_used = 0;
    d.put_desc(DESC, 0, 0x8000, 4, DESC_F_WRITE, 0);
    d.bring_up(F_VERSION_1);
    d.offer(0);
    assert_eq!(d.take_used(), Some((0, 4)));
}

#[test]
fn notifying_before_driver_ok_is_ignored_and_nothing_is_consumed() {
    let mut d = Driver::new();
    assert!(d.negotiate(F_VERSION_1));
    d.setup_queue();
    d.put_desc(DESC, 0, 0x8000, 4, DESC_F_WRITE, 0);
    assert_eq!(d.offer(0), MmioEvent::Ignored);
    assert_eq!(d.used_idx(), 0);
    d.driver_ok();
    assert_eq!(d.wr(reg::QUEUE_NOTIFY, 0), MmioEvent::QueueNotify(0));
    assert_eq!(d.take_used(), Some((0, 4)));
}

/// `virtio:virtio-1.4§2.1.2`: the device MUST NOT consume buffers before `DRIVER_OK`. `pump` is a second way in,
/// beside the notification, and is held to the same rule.
#[test]
fn a_pump_before_driver_ok_consumes_nothing() {
    let mut d = Driver::new();
    assert!(d.negotiate(F_VERSION_1));
    d.setup_queue();
    d.put_desc(DESC, 0, 0x8000, 4, DESC_F_WRITE, 0);
    d.offer(0);
    d.dev.pump(&mut d.mem);
    assert_eq!(d.used_idx(), 0);
    d.driver_ok();
    d.dev.pump(&mut d.mem);
    assert_eq!(d.take_used(), Some((0, 4)));
}

/// A broken queue stays stopped until the reset: `pump` does not go on past `DEVICE_NEEDS_RESET`.
#[test]
fn a_pump_after_needs_reset_consumes_nothing() {
    let mut d = Driver::new();
    d.bring_up(F_VERSION_1);
    d.put_desc(DESC, 0, 0x8000, 8, 0, 0); // device-readable: a driver error
    d.put_desc(DESC, 1, 0x8100, 4, DESC_F_WRITE, 0);
    assert!(d.mem.write(AVAIL + 4 + 2, &1u16.to_le_bytes()));
    d.avail_idx = 1; // slot 1 is published with slot 0
    d.offer(0);
    assert_ne!(d.rd(reg::STATUS) & status::DEVICE_NEEDS_RESET, 0);
    assert_eq!(d.used_idx(), 1);
    d.dev.pump(&mut d.mem);
    assert_eq!(d.used_idx(), 1);
}

/// The queue follows the feature set `FEATURES_OK` froze, not what the driver had written when it made the queue
/// ready.
#[test]
fn a_feature_dropped_after_queue_ready_is_not_in_force() {
    let mut d = Driver::new();
    d.wr(reg::STATUS, status::ACKNOWLEDGE | status::DRIVER);
    d.wr(reg::DRIVER_FEATURES_SEL, 1);
    d.wr(
        reg::DRIVER_FEATURES,
        u32::try_from(F_VERSION_1 >> 32).unwrap(),
    );
    d.wr(reg::DRIVER_FEATURES_SEL, 0);
    d.wr(
        reg::DRIVER_FEATURES,
        u32::try_from(F_INDIRECT_DESC).unwrap(),
    );
    d.setup_queue();
    d.wr(reg::DRIVER_FEATURES, 0);
    d.driver_ok_after_features_ok();
    d.put_desc(0x9000, 0, 0x8000, 8, DESC_F_WRITE, 0);
    d.put_desc(DESC, 0, 0x9000, 16, DESC_F_INDIRECT, 0);
    d.offer(0);
    assert_eq!(d.take_used(), None);
    assert_ne!(d.rd(reg::STATUS) & status::DEVICE_NEEDS_RESET, 0);
}
