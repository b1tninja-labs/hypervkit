//! Seeded hostile-driver tests for the virtio device models, driven through the virtio-pci transport the way a
//! malicious guest would: descriptor tables with loops, out-of-range indices, huge lengths, over-long chains and
//! nested indirect tables; random available and used indices; common-configuration writes in any order with any
//! width; queue addresses that are unaligned or outside memory; any device-status transition.
//!
//! Asserted for every device: no panic, bounded work (a count of guest-memory accesses per step), and every access
//! the device makes to guest memory is a range that does not wrap the address space.
//!
//! No third-party dependencies: a xorshift generator with fixed seeds, and bounded iteration counts.
//!
//! Two kinds of address are generated. "Safe" ones may be unaligned, zero or far beyond memory but leave room for
//! the device's own offset arithmetic; "extreme" ones sit within a few bytes of `u64::MAX`. The extreme ones expose
//! overflow panics in `queue.rs` and `blk.rs` (see the `#[ignore]`d tests at the end, which state the minimal
//! reproducing inputs); until those are fixed they are kept out of the always-run tests.
#![allow(clippy::cast_possible_truncation, clippy::missing_panics_doc)]
#![allow(clippy::doc_markdown, clippy::similar_names, clippy::too_many_lines)]
#![allow(clippy::many_single_char_names)]

use hvworker_pci::PciBus;
use hvworker_virtio::mmio::{F_EVENT_IDX, F_INDIRECT_DESC, F_VERSION_1, status};
use hvworker_virtio::pci::{NO_VECTOR, VirtioPciDevice, common, layout};
use hvworker_virtio::{
    BalloonDevice, BlkDevice, ConsoleDevice, EntropyDevice, GuestMemory, MemBackend, NetDevice,
    VecMemory, VirtioDevice, VsockDevice, net::LoopbackBackend,
};

const MEM: usize = 0x40000;
/// Guest memory accesses one driver step may cost the device. A step is one register access, one notify or one pump;
/// queues are at most 64 entries here, so even the worst chain-of-chains is far below this.
const STEP_BUDGET: u64 = 400_000;

/// xorshift64*: small, fixed-seed, good enough to wander the input space.
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed | 1)
    }
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n.max(1)
    }
    fn byte(&mut self) -> u8 {
        (self.next() >> 24) as u8
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.byte()).collect()
    }
    fn chance(&mut self, percent: u64) -> bool {
        self.below(100) < percent
    }
    fn edge32(&mut self) -> u32 {
        match self.below(8) {
            0 => 0,
            1 => 1,
            2 => u32::MAX,
            3 => 0x8000_0000,
            4 => self.below(64) as u32,
            _ => self.next() as u32,
        }
    }
    fn edge64(&mut self) -> u64 {
        match self.below(5) {
            0 => 0,
            1 => u64::MAX,
            2 => u64::from(self.edge32()),
            _ => self.next(),
        }
    }
}

/// Guest memory that counts and vets every access the device makes.
mod counted {
    use super::{GuestMemory, MEM, VecMemory};
    use std::cell::Cell;

    pub struct Counted {
        pub inner: VecMemory,
        pub reads: Cell<u64>,
        pub writes: u64,
    }

    impl Counted {
        pub fn new() -> Self {
            Self {
                inner: VecMemory::new(MEM),
                reads: Cell::new(0),
                writes: 0,
            }
        }
        pub fn total(&self) -> u64 {
            self.reads.get() + self.writes
        }
    }

    impl GuestMemory for Counted {
        fn read(&self, gpa: u64, buf: &mut [u8]) -> bool {
            self.reads.set(self.reads.get() + 1);
            assert!(
                gpa.checked_add(buf.len() as u64).is_some(),
                "read wraps: {gpa:#x}+{}",
                buf.len()
            );
            self.inner.read(gpa, buf)
        }
        fn write(&mut self, gpa: u64, buf: &[u8]) -> bool {
            self.writes += 1;
            assert!(
                gpa.checked_add(buf.len() as u64).is_some(),
                "write wraps: {gpa:#x}+{}",
                buf.len()
            );
            self.inner.write(gpa, buf)
        }
    }
}
use counted::Counted;

#[derive(Clone, Copy, Default)]
struct Plan {
    size: u16,
    desc: u64,
    driver: u64,
    device: u64,
}

struct Driver<D: VirtioDevice> {
    dev: VirtioPciDevice<D>,
    func: hvworker_pci::Function,
    mem: Counted,
    rng: Rng,
    plans: Vec<Plan>,
    extreme: bool,
    /// Largest descriptor length to generate (console reads whole buffers before it checks them; see the report).
    max_len: u32,
    steps: u64,
}

impl<D: VirtioDevice> Driver<D> {
    fn new(dev: D, seed: u64, extreme: bool, max_len: u32) -> Self {
        let dev = VirtioPciDevice::new(dev).unwrap();
        let func = dev.function().unwrap();
        let n = dev.vector_count() - 1;
        let mut d = Self {
            dev,
            func,
            mem: Counted::new(),
            rng: Rng::new(seed),
            plans: vec![Plan::default(); n],
            extreme,
            max_len,
            steps: 0,
        };
        d.fill_protocol_area();
        d
    }

    /// The area descriptors most often point into: slots of small values, so request headers parse past the first
    /// check now and then.
    fn fill_protocol_area(&mut self) {
        let mut area = vec![0u8; 0x4000];
        for slot in area.chunks_exact_mut(16) {
            match self.rng.below(4) {
                0 => {}
                1 => {
                    slot[..4].copy_from_slice(
                        &[0u32, 1, 4, 8][self.rng.below(4) as usize].to_le_bytes(),
                    );
                    slot[8..16].copy_from_slice(&self.rng.below(100).to_le_bytes());
                }
                2 => slot.copy_from_slice(&self.rng.bytes(16)),
                _ => slot[..4].copy_from_slice(&self.rng.edge32().to_le_bytes()),
            }
        }
        assert!(self.mem.inner.write(0x10000, &area));
    }

    fn after_step(&mut self, what: &str, before: u64) {
        let cost = self.mem.total() - before;
        assert!(
            cost <= STEP_BUDGET,
            "{what}: {cost} guest memory accesses in one step"
        );
        self.steps += 1;
        // Interrupt resolution is part of every step a VMM takes.
        let ints = self.dev.take_interrupts(&mut self.func);
        assert!(ints.messages.len() < self.dev.vector_count());
    }

    fn write(&mut self, off: u64, size: usize, value: u64) {
        let before = self.mem.total();
        let _ = self.dev.bar_write(off, size, value, &mut self.mem);
        self.after_step("bar_write", before);
    }

    fn read(&mut self, off: u64, size: usize) -> u64 {
        let before = self.mem.total();
        let v = self.dev.bar_read(off, size);
        self.after_step("bar_read", before);
        v
    }

    fn common_write(&mut self, field: u64, size: usize, value: u64) {
        self.write(layout::COMMON + field, size, value);
    }

    fn pump(&mut self) {
        let before = self.mem.total();
        self.dev.pump(&mut self.mem);
        self.after_step("pump", before);
    }

    fn addr(&mut self, align: u64) -> u64 {
        match self.rng.below(10) {
            0..=4 => (self.rng.below(0x2f000) & !(align - 1)).max(0x1000),
            5 => (self.rng.below(0x2f000) & !(align - 1)) | 1,
            6 => 0x40000 + self.rng.below(1 << 40),
            7 => self.rng.below(64),
            8 => (MEM as u64 - self.rng.below(48)) & !(align - 1),
            _ if self.extreme => u64::MAX - self.rng.below(48),
            _ => (1 << 40) + self.rng.below(1 << 20),
        }
    }

    /// Selects `q` and gives it hostile geometry, then enables it (sometimes twice, sometimes not at all).
    fn set_up_queue(&mut self, q: usize) {
        // Most queues get a clean layout so the device really serves them; the rest get hostile geometry.
        let clean = self.rng.chance(70);
        let size = if clean {
            1 << (2 + self.rng.below(5))
        } else {
            match self.rng.below(6) {
                0 => 0,
                1 => self.rng.below(65536) as u16,
                2 => 1 << self.rng.below(16),
                _ => 1 << (1 + self.rng.below(6)),
            }
        };
        let (d, a, u) = if clean {
            let base = 0x1000 + 0x3000 * (q as u64 % 8);
            (base, base + 0x1000, base + 0x2000)
        } else {
            (self.addr(16), self.addr(2), self.addr(4))
        };
        self.common_write(common::QUEUE_SELECT, 2, q as u64);
        self.common_write(common::QUEUE_SIZE, 2, u64::from(size));
        if self.rng.chance(70) {
            self.common_write(common::QUEUE_DESC, 8, d);
            self.common_write(common::QUEUE_DRIVER, 8, a);
            self.common_write(common::QUEUE_DEVICE, 8, u);
        } else {
            // 32-bit halves, in either order, with stray high bits in the value.
            for (f, v) in [
                (common::QUEUE_DESC, d),
                (common::QUEUE_DRIVER, a),
                (common::QUEUE_DEVICE, u),
            ] {
                let (lo, hi) = if self.rng.chance(50) { (0, 4) } else { (4, 0) };
                let junk = if self.rng.chance(20) {
                    self.rng.next() << 32
                } else {
                    0
                };
                self.common_write(f + lo, 4, (v & 0xffff_ffff) | junk);
                self.common_write(f + hi, 4, v >> 32);
            }
        }
        if self.rng.chance(40) {
            let v = self.rng.below(40);
            self.common_write(common::QUEUE_MSIX_VECTOR, 2, v);
        }
        let enable = if self.rng.chance(90) {
            1
        } else {
            self.rng.below(4)
        };
        self.common_write(common::QUEUE_ENABLE, 2, enable);
        // Record what a sane driver of this model would believe about the queue, for the scribbler.
        if q < self.plans.len() {
            self.plans[q] = Plan {
                size,
                desc: d,
                driver: a,
                device: u,
            };
        }
    }

    /// Brings the device up the way a driver does, with hostile parameters at every step.
    fn bring_up(&mut self) {
        if self.rng.chance(80) {
            self.common_write(common::DEVICE_STATUS, 1, 0);
        }
        let features = match self.rng.below(4) {
            0 => F_VERSION_1,
            1 => F_VERSION_1 | F_INDIRECT_DESC | F_EVENT_IDX,
            2 => self.rng.next(),
            _ => F_VERSION_1 | F_INDIRECT_DESC,
        };
        self.common_write(common::DEVICE_STATUS, 1, u64::from(status::ACKNOWLEDGE));
        self.common_write(
            common::DEVICE_STATUS,
            1,
            u64::from(status::ACKNOWLEDGE | status::DRIVER),
        );
        for (sel, half) in [(0u64, features & 0xffff_ffff), (1, features >> 32)] {
            self.common_write(common::DRIVER_FEATURE_SELECT, 4, sel);
            self.common_write(common::DRIVER_FEATURE, 4, half);
        }
        let ok = u64::from(status::ACKNOWLEDGE | status::DRIVER | status::FEATURES_OK);
        self.common_write(common::DEVICE_STATUS, 1, ok);
        for q in 0..self.plans.len() {
            if self.rng.chance(85) {
                self.set_up_queue(q);
            }
        }
        if self.rng.chance(90) {
            self.common_write(common::DEVICE_STATUS, 1, ok | u64::from(status::DRIVER_OK));
        }
    }

    fn descriptor(&mut self, size: u16, table: u64) -> [u8; 16] {
        let addr = match self.rng.below(10) {
            0..=4 => 0x10000 + self.rng.below(0x4000),
            5 => self.rng.below(MEM as u64),
            6 => MEM as u64 - self.rng.below(16),
            7 => 0x40000 + self.rng.below(1 << 36),
            8 => table,
            _ if self.extreme => u64::MAX - self.rng.below(64),
            _ => 0,
        };
        let len = match self.rng.below(10) {
            0..=2 => 0,
            3..=5 => self.rng.below(64) as u32,
            6 => 4096,
            7 => self.rng.below(0x10_0000) as u32,
            8 => self.max_len.min(self.rng.edge32()),
            _ => self.max_len,
        }
        .min(self.max_len);
        let flags = match self.rng.below(8) {
            0 => 0,
            1 => 1,
            2 => 2,
            3 => 1 | 2,
            4 => 4,
            5 => 4 | 2,
            6 => 4 | 1,
            _ => self.rng.below(16) as u16,
        };
        let next = if self.rng.chance(70) {
            self.rng.below(u64::from(size.max(1))) as u16
        } else {
            self.rng.next() as u16
        };
        let mut d = [0u8; 16];
        d[0..8].copy_from_slice(&addr.to_le_bytes());
        d[8..12].copy_from_slice(&len.to_le_bytes());
        d[12..14].copy_from_slice(&flags.to_le_bytes());
        d[14..16].copy_from_slice(&next.to_le_bytes());
        d
    }

    /// Writes random descriptors, an available ring and a used ring into guest memory at the queue's addresses
    /// (ignoring writes that fall outside memory, as a real guest's stores would never reach).
    fn scribble(&mut self, q: usize) {
        let p = self.plans[q];
        let n = usize::from(p.size.min(256));
        let indirect_table = 0x20000 + 0x400 * self.rng.below(8);
        // An indirect table somewhere fixed: some entries plain, some nested indirect, some looping.
        let mut table = Vec::new();
        for _ in 0..16 {
            table.extend_from_slice(&self.descriptor(16, indirect_table));
        }
        let _ = self.mem.inner.write(indirect_table, &table);
        let mut descs = Vec::with_capacity(n * 16);
        for _ in 0..n {
            descs.extend_from_slice(&self.descriptor(p.size, indirect_table));
        }
        let _ = self.mem.inner.write(p.desc, &descs);
        let idx = match self.rng.below(5) {
            0 => 0,
            1 => 0xffff,
            2 => self.rng.below(u64::from(p.size) + 3) as u16,
            3 => self.rng.next() as u16,
            _ => (self.rng.below(u64::from(p.size).max(1))) as u16,
        };
        let mut avail = Vec::new();
        avail.extend_from_slice(&(self.rng.below(2) as u16).to_le_bytes());
        avail.extend_from_slice(&idx.to_le_bytes());
        for _ in 0..=n {
            let head = if self.rng.chance(80) {
                self.rng.below(u64::from(p.size).max(1)) as u16
            } else {
                self.rng.next() as u16
            };
            avail.extend_from_slice(&head.to_le_bytes());
        }
        let _ = self.mem.inner.write(p.driver, &avail);
        if self.rng.chance(30) {
            let junk = self.rng.bytes(6);
            let _ = self.mem.inner.write(p.device, &junk);
        }
    }

    /// One random step.
    fn step(&mut self) {
        match self.rng.below(100) {
            0..=14 => {
                // Any common-configuration field at any width, aligned or not.
                let off = if self.rng.chance(70) {
                    [
                        0x00, 0x04, 0x08, 0x0c, 0x10, 0x12, 0x14, 0x15, 0x16, 0x18, 0x1a, 0x1c,
                        0x1e, 0x20, 0x24, 0x28, 0x2c, 0x30, 0x34, 0x38, 0x3a, 0x3c, 0x3e,
                    ][self.rng.below(23) as usize]
                } else {
                    self.rng.below(0x48)
                };
                let size = [1usize, 2, 4, 8, 3, 0, 16][self.rng.below(7) as usize];
                let v = self.rng.edge64();
                if size <= 8 {
                    self.common_write(off, size, v);
                }
            }
            15..=24 => {
                let off = self.rng.below(0x48);
                let size = [1usize, 2, 4, 8][self.rng.below(4) as usize];
                self.read(layout::COMMON + off, size);
            }
            25..=34 => {
                let q = self.rng.below(self.plans.len() as u64 + 2) as usize;
                self.set_up_queue(q);
            }
            35..=39 => {
                let s = self.rng.below(256);
                self.common_write(common::DEVICE_STATUS, 1, s);
            }
            40..=44 => self.bring_up(),
            45..=64 => {
                let q = self.rng.below(self.plans.len() as u64) as usize;
                self.scribble(q);
            }
            65..=84 => {
                // A notify: any queue's address, any width, any value, plus the odd misaligned or out-of-range one.
                let q = self.rng.below(self.plans.len() as u64 + 2);
                let off = layout::NOTIFY
                    + q * 4
                    + if self.rng.chance(10) {
                        self.rng.below(4)
                    } else {
                        0
                    };
                let size = [2usize, 4, 1, 8][self.rng.below(4) as usize];
                let v = self.rng.edge64();
                self.write(off, size, v);
            }
            85..=89 => self.pump(),
            90..=93 => {
                let off = [
                    layout::ISR,
                    layout::DEVICE + self.rng.below(0x110),
                    layout::NOTIFY,
                    self.rng.next() & 0xffff,
                ][self.rng.below(4) as usize];
                let size = [1usize, 2, 4, 8, 3][self.rng.below(5) as usize];
                self.read(off, size);
            }
            94..=96 => {
                // Device-specific configuration writes (console emergency write, balloon target, blk, ...).
                let off = layout::DEVICE + self.rng.below(0x110);
                let size = [1usize, 2, 4, 8][self.rng.below(4) as usize];
                let v = self.rng.edge64();
                self.write(off, size, v);
            }
            _ => {
                self.dev.config_changed();
                // Vectors the guest never mapped, mapped past the table, and the NO_VECTOR sentinel.
                let v = [u64::from(NO_VECTOR), 0, 1, 99][self.rng.below(4) as usize];
                self.common_write(common::CONFIG_MSIX_VECTOR, 2, v);
            }
        }
    }
}

/// Drives one device through `sessions` hostile sessions of `steps` steps each.
fn hammer<D: VirtioDevice>(
    make: impl Fn() -> D,
    seed: u64,
    sessions: u64,
    steps: u64,
    extreme: bool,
    max_len: u32,
    feed: impl Fn(&mut D, &mut Rng),
) -> (u64, u64) {
    let (mut reads, mut writes) = (0, 0);
    for s in 0..sessions {
        let mut d = Driver::new(
            make(),
            seed ^ (s.wrapping_mul(0x9e37_79b9_7f4a_7c15)),
            extreme,
            max_len,
        );
        d.bring_up();
        for _ in 0..steps {
            if d.rng.chance(10) {
                let mut rng = Rng::new(d.rng.next());
                feed(d.dev.device_mut(), &mut rng);
            }
            d.step();
        }
        // A reset at the end always works, and the device is usable again afterwards.
        d.common_write(common::DEVICE_STATUS, 1, 0);
        assert_eq!(d.read(layout::COMMON + common::DEVICE_STATUS, 1), 0);
        d.bring_up();
        d.pump();
        reads += d.mem.reads.get();
        writes += d.mem.writes;
    }
    (reads, writes)
}

fn no_feed<D>(_: &mut D, _: &mut Rng) {}

#[test]
fn console_under_a_hostile_driver() {
    // Console buffers are read whole before they are checked, so descriptor lengths stay small here.
    let (reads, writes) = hammer(
        || ConsoleDevice::new(64),
        0xc0_50,
        300,
        200,
        false,
        0x10_0000,
        |d, r| {
            let n = r.below(300) as usize;
            let b = r.bytes(n);
            let _ = d.push_input(&b);
        },
    );
    assert!(
        reads > 500 && writes > 100,
        "the driver never got the device to work: {reads} reads, {writes} writes"
    );
}

#[test]
fn rng_under_a_hostile_driver() {
    let (reads, writes) = hammer(
        || EntropyDevice::new(|b: &mut [u8]| b.fill(0x5a), 64),
        0x51,
        300,
        200,
        false,
        u32::MAX,
        no_feed,
    );
    assert!(
        reads > 500 && writes > 100,
        "the driver never got the device to work: {reads} reads, {writes} writes"
    );
}

#[test]
fn balloon_under_a_hostile_driver() {
    let (reads, writes) = hammer(
        || BalloonDevice::new(64),
        0xba,
        300,
        200,
        false,
        u32::MAX,
        no_feed,
    );
    assert!(
        reads > 500 && writes > 100,
        "the driver never got the device to work: {reads} reads, {writes} writes"
    );
}

#[test]
fn net_under_a_hostile_driver() {
    let (reads, writes) = hammer(
        || NetDevice::new(64, [2, 0, 0, 0, 0, 1], LoopbackBackend::new()),
        0x4e7,
        300,
        200,
        false,
        u32::MAX,
        |d, r| {
            let n = r.below(1600) as usize;
            let frame = r.bytes(n);
            d.backend_mut().inject(frame);
        },
    );
    assert!(
        reads > 500 && writes > 100,
        "the driver never got the device to work: {reads} reads, {writes} writes"
    );
}

#[test]
fn blk_under_a_hostile_driver() {
    let (reads, writes) = hammer(
        || BlkDevice::new(64, MemBackend::new(256)),
        0xb1c,
        300,
        200,
        false,
        u32::MAX,
        no_feed,
    );
    assert!(
        reads > 500 && writes > 100,
        "the driver never got the device to work: {reads} reads, {writes} writes"
    );
}

#[test]
fn vsock_under_a_hostile_driver() {
    let (reads, writes) = hammer(
        || VsockDevice::new(64, 3).unwrap(),
        0x75c,
        300,
        200,
        false,
        u32::MAX,
        |d, r| {
            let port = r.below(8) as u32;
            let _ = d.backend_mut().listen(port);
            if let Ok(id) = d.backend_mut().connect(3, port) {
                let n = r.below(3000) as usize;
                let b = r.bytes(n);
                let _ = d.backend_mut().send(id, &b);
            }
        },
    );
    assert!(
        reads > 500 && writes > 100,
        "the driver never got the device to work: {reads} reads, {writes} writes"
    );
}

/// The same hostile driver through a real `PciBus`: configuration cycles, BAR programming, MSI-X enable, then BAR
/// accesses decoded by the bus.
#[test]
fn a_hostile_driver_through_the_pci_bus() {
    use hvworker_pci::{BarHandler, BarHit, Space};
    struct H<'a, D> {
        dev: &'a mut VirtioPciDevice<D>,
        mem: &'a mut Counted,
    }
    impl<D: VirtioDevice> BarHandler for H<'_, D> {
        fn read(&mut self, hit: BarHit, data: &mut [u8]) {
            let v = self.dev.bar_read(hit.offset, data.len());
            let n = data.len().min(8);
            data[..n].copy_from_slice(&v.to_le_bytes()[..n]);
        }
        fn write(&mut self, hit: BarHit, data: &[u8]) {
            let mut b = [0u8; 8];
            let n = data.len().min(8);
            b[..n].copy_from_slice(&data[..n]);
            let _ = self
                .dev
                .bar_write(hit.offset, data.len(), u64::from_le_bytes(b), self.mem);
        }
    }
    let mut rng = Rng::new(0xb05);
    let mut dev = VirtioPciDevice::new(BlkDevice::new(64, MemBackend::new(64))).unwrap();
    let mut bus = PciBus::new();
    bus.add(4, dev.function().unwrap()).unwrap();
    let mut mem = Counted::new();
    let _ = mem.inner.write(0x10000, &[0u8; 64]);
    for _ in 0..6000 {
        match rng.below(4) {
            0 => {
                let off = rng.below(0x40) as u16;
                let size = [1usize, 2, 4, 3, 0][rng.below(5) as usize];
                let v = rng.edge32();
                bus.config_write(0, 4, 0, off, size, v);
            }
            1 => {
                // Program BAR 0 anywhere (including unaligned junk) and turn memory decoding on or off.
                let lo = rng.edge32();
                bus.config_write(0, 4, 0, 0x10, 4, lo);
                bus.config_write(0, 4, 0, 0x14, 4, rng.edge32());
                bus.config_write(0, 4, 0, 0x04, 2, rng.below(8) as u32);
            }
            _ => {
                let f = bus.function(4).unwrap();
                let base = f.bar_range(0).map_or(0x1_8000_0000, |r| r.base);
                let off = rng.below(0x8200);
                let len = [1usize, 2, 4, 8, 3, 16][rng.below(6) as usize];
                let mut h = H {
                    dev: &mut dev,
                    mem: &mut mem,
                };
                let before = h.mem.total();
                if rng.chance(50) {
                    let data = rng.bytes(len);
                    let _ = bus.bar_write(Space::Memory, base.wrapping_add(off), &data, &mut h);
                } else {
                    let mut data = vec![0u8; len];
                    let _ = bus.bar_read(Space::Memory, base.wrapping_add(off), &mut data, &mut h);
                }
                assert!(mem.total() - before <= STEP_BUDGET);
                let f = bus.function_mut(4).unwrap();
                let _ = dev.take_interrupts(f);
                let _ = f.msix_drain_pending();
            }
        }
    }
}

/// Descriptor chains the drivers of the specification never build, against every device, with the work counted:
/// a chain as long as the queue, a self-loop, a loop through two descriptors, an indirect table of one entry that
/// points at itself, an indirect table of nested indirect descriptors, and a zero-length buffer everywhere.
#[test]
fn classic_malformed_chains_cost_bounded_work_on_every_device() {
    fn put(m: &mut Counted, base: u64, i: u64, addr: u64, len: u32, flags: u16, next: u16) {
        let mut d = [0u8; 16];
        d[0..8].copy_from_slice(&addr.to_le_bytes());
        d[8..12].copy_from_slice(&len.to_le_bytes());
        d[12..14].copy_from_slice(&flags.to_le_bytes());
        d[14..16].copy_from_slice(&next.to_le_bytes());
        assert!(m.inner.write(base + i * 16, &d));
    }
    fn run<D: VirtioDevice>(dev: D, shape: u32) {
        let mut d = Driver::new(dev, 99 + u64::from(shape), false, 0x1000);
        d.bring_up();
        // Replace whatever queue 0 got with a known geometry at known addresses.
        d.common_write(common::DEVICE_STATUS, 1, 0);
        let features = F_VERSION_1 | F_INDIRECT_DESC;
        d.common_write(common::DRIVER_FEATURE_SELECT, 4, 0);
        d.common_write(common::DRIVER_FEATURE, 4, features & 0xffff_ffff);
        d.common_write(common::DRIVER_FEATURE_SELECT, 4, 1);
        d.common_write(common::DRIVER_FEATURE, 4, features >> 32);
        for s in [1u64, 3, 7, 15] {
            d.common_write(common::DEVICE_STATUS, 1, s);
        }
        let n = d.plans.len();
        for q in 0..n {
            let (desc, avail, used) = (
                0x1000 + 0x3000 * q as u64,
                0x2000 + 0x3000 * q as u64,
                0x3000 + 0x3000 * q as u64,
            );
            d.common_write(common::QUEUE_SELECT, 2, q as u64);
            d.common_write(common::QUEUE_SIZE, 2, 8);
            d.common_write(common::QUEUE_DESC, 8, desc);
            d.common_write(common::QUEUE_DRIVER, 8, avail);
            d.common_write(common::QUEUE_DEVICE, 8, used);
            d.common_write(common::QUEUE_ENABLE, 2, 1);
            match shape {
                0 => (0..8)
                    .for_each(|i| put(&mut d.mem, desc, i, 0x10000, 16, 1, ((i + 1) % 8) as u16)), // ring of 8, no end
                1 => put(&mut d.mem, desc, 0, 0x10000, 0, 1, 0), // self loop
                2 => {
                    put(&mut d.mem, desc, 0, 0x10000, 4096, 1 | 2, 1);
                    put(&mut d.mem, desc, 1, 0, 0, 1, 0);
                }
                3 => {
                    put(&mut d.mem, desc, 0, 0x20000, 16, 4, 0); // indirect, one entry, which points at itself
                    put(&mut d.mem, 0x20000, 0, 0x10000, 16, 1, 0);
                }
                4 => {
                    put(&mut d.mem, desc, 0, 0x20000, 64, 4, 0); // indirect holding indirect
                    (0..4).for_each(|i| put(&mut d.mem, 0x20000, i, 0x20000, 64, 4, 0));
                }
                _ => (0..8).for_each(|i| {
                    put(
                        &mut d.mem,
                        desc,
                        i,
                        0x10000 + 16 * i,
                        0,
                        2,
                        ((i + 1) % 8) as u16,
                    );
                }), // all zero-length, write-only
            }
            let mut a = vec![0u8; 4 + 2 * 9];
            a[2..4].copy_from_slice(&8u16.to_le_bytes()); // eight chains available...
            assert!(d.mem.inner.write(avail, &a)); // ...all with head 0
        }
        d.common_write(common::DEVICE_STATUS, 1, 15);
        for q in 0..n as u64 {
            d.write(layout::NOTIFY + 4 * q, 2, q);
        }
        d.pump();
        d.pump();
    }
    for shape in 0..6 {
        run(ConsoleDevice::new(8), shape);
        run(EntropyDevice::new(|b: &mut [u8]| b.fill(1), 8), shape);
        run(BalloonDevice::new(8), shape);
        run(
            NetDevice::new(8, [2, 0, 0, 0, 0, 2], LoopbackBackend::new()),
            shape,
        );
        run(BlkDevice::new(8, MemBackend::new(16)), shape);
        run(VsockDevice::new(8, 3).unwrap(), shape);
    }
}

// ---- known findings: overflow panics on extreme addresses -----------------------------------------------------------

/// A queue layout (or a descriptor, or an indirect table) within a few bytes of the top of the address space makes the
/// device's own `addr + offset` arithmetic overflow. Minimal inputs, each a panic in debug builds today:
///
/// - `queue.rs` `Queue::pop`: `QUEUE_DRIVER = 0xFFFF_FFFF_FFFF_FFFE`, then notify: `avail + 2` overflows.
/// - `queue.rs` `Queue::walk`: `QUEUE_DESC = 0xFFFF_FFFF_FFFF_FFF0`, avail idx 1, head 1: `desc + 1 * 16` overflows.
/// - `queue.rs` `Queue::walk_indirect`: an indirect descriptor with `addr = u64::MAX - 7`, `len = 32`, two entries
///   chained: `table.addr + idx * 16` overflows.
/// - `queue.rs` `Queue::push_used`: `QUEUE_DEVICE = 0xFFFF_FFFF_FFFF_FFFC` with a completed chain: `used + 4 + ...`.
/// - `blk.rs` `region`: a request whose first readable buffer sits at `addr = u64::MAX - 5`, `len = 64`:
///   `b.addr + skip` overflows when the data region is skipped past the 16-byte header.
///
/// Un-ignore when `queue.rs` and `blk.rs` use checked arithmetic on guest addresses.
fn extreme(make_seed: u64) {
    let _ = hammer(
        || BlkDevice::new(64, MemBackend::new(256)),
        make_seed,
        150,
        200,
        true,
        u32::MAX,
        no_feed,
    );
    let _ = hammer(
        || VsockDevice::new(64, 3).unwrap(),
        make_seed,
        60,
        200,
        true,
        u32::MAX,
        no_feed,
    );
    let _ = hammer(
        || NetDevice::new(64, [2, 0, 0, 0, 0, 1], LoopbackBackend::new()),
        make_seed,
        60,
        200,
        true,
        u32::MAX,
        no_feed,
    );
    let _ = hammer(
        || BalloonDevice::new(64),
        make_seed,
        60,
        200,
        true,
        u32::MAX,
        no_feed,
    );
    let _ = hammer(
        || EntropyDevice::new(|b: &mut [u8]| b.fill(0), 64),
        make_seed,
        60,
        200,
        true,
        u32::MAX,
        no_feed,
    );
    let _ = hammer(
        || ConsoleDevice::new(64),
        make_seed,
        60,
        200,
        true,
        0x10_0000,
        no_feed,
    );
}

#[test]
#[ignore = "known bug: queue.rs and blk.rs add guest addresses without checked arithmetic (see the doc comment on `extreme`)"]
fn extreme_guest_addresses_do_not_overflow_the_device_arithmetic() {
    extreme(0xe77);
}
