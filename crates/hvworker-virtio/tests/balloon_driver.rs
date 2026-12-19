//! A test-only balloon "driver" that finds a virtio-pci device the way Linux does and brings it up
//! (`virtio:virtio-1.4§3.1.1`, `virtio:virtio-1.4§4.1`), against a `PciBus` reached through configuration
//! mechanism #1 (ports 0xCF8/0xCFC) and a `VecMemory` guest. The PCI-level steps (BAR sizing, capability walk,
//! MSI-X programming) follow what the Linux PCI core and `virtio_pci_modern` do, from the author's knowledge of
//! the kernel: that part is unconfirmed, the kernel source is not in the catalogue.
#![allow(clippy::cast_possible_truncation, clippy::missing_panics_doc)]
#![allow(clippy::assert_is_empty, clippy::doc_markdown, clippy::unused_self)]

use hvworker_pci::{BarHandler, BarHit, MsixMessage, PciBus, Space};
use hvworker_virtio::balloon::{self, BalloonDevice, stat};
use hvworker_virtio::mmio::{F_EVENT_IDX, F_INDIRECT_DESC, F_VERSION_1, status};
use hvworker_virtio::pci::{NO_VECTOR, VirtioPciDevice, cfg_type, common, layout};
use hvworker_virtio::queue::DESC_F_WRITE;
use hvworker_virtio::{GuestMemory, VecMemory, VirtioDevice};

const SLOT: u8 = 3;
const BAR_BASE: u64 = 0x1_8000_0000;
const QSIZE: u16 = 8;
const MSI_ADDR: u64 = 0xFEE0_0000;

fn q_desc(q: usize) -> u64 {
    0x1000 + 0x3000 * q as u64
}
fn q_avail(q: usize) -> u64 {
    q_desc(q) + 0x1000
}
fn q_used(q: usize) -> u64 {
    q_desc(q) + 0x2000
}

struct Handler<'a, D> {
    dev: &'a mut VirtioPciDevice<D>,
    mem: &'a mut VecMemory,
}

impl<D: VirtioDevice> BarHandler for Handler<'_, D> {
    fn read(&mut self, hit: BarHit, data: &mut [u8]) {
        assert_eq!(hit.bar, 0);
        let v = self.dev.bar_read(hit.offset, data.len());
        data.copy_from_slice(&v.to_le_bytes()[..data.len()]);
    }
    fn write(&mut self, hit: BarHit, data: &[u8]) {
        assert_eq!(hit.bar, 0);
        let mut b = [0u8; 8];
        b[..data.len()].copy_from_slice(data);
        self.dev
            .bar_write(hit.offset, data.len(), u64::from_le_bytes(b), self.mem);
    }
}

/// What the capability walk found.
#[derive(Default, Debug)]
struct Caps {
    common: u64,
    notify: u64,
    notify_mult: u64,
    isr: u64,
    device: u64,
    msix: u16,
    msix_table: (u8, u64),
    msix_pba: (u8, u64),
    msix_size: usize,
}

struct World<D> {
    bus: PciBus,
    dev: VirtioPciDevice<D>,
    mem: VecMemory,
    caps: Caps,
    irqs: Vec<MsixMessage>,
    intx: bool,
    avail_idx: [u16; 8],
    last_used: [u16; 8],
    queue_notify_off: [u16; 8],
}

impl<D: VirtioDevice> World<D> {
    fn new(d: D) -> Self {
        let dev = VirtioPciDevice::new(d).unwrap();
        let mut bus = PciBus::new();
        bus.add(SLOT, dev.function().unwrap()).unwrap();
        Self {
            bus,
            dev,
            mem: VecMemory::new(0x20000),
            caps: Caps::default(),
            irqs: Vec::new(),
            intx: false,
            avail_idx: [0; 8],
            last_used: [0; 8],
            queue_notify_off: [0; 8],
        }
    }

    // ---- configuration mechanism #1 -------------------------------------------------------------------------

    fn cfg_read(&mut self, off: u16, size: usize) -> u32 {
        let addr = 0x8000_0000 | u32::from(SLOT) << 11 | u32::from(off & 0xfc);
        assert!(self.bus.io_write(0xCF8, 4, addr));
        self.bus.io_read(0xCFC + (off & 3), size).unwrap()
    }

    fn cfg_write(&mut self, off: u16, size: usize, v: u32) {
        let addr = 0x8000_0000 | u32::from(SLOT) << 11 | u32::from(off & 0xfc);
        assert!(self.bus.io_write(0xCF8, 4, addr));
        assert!(self.bus.io_write(0xCFC + (off & 3), size, v));
    }

    // ---- memory space ---------------------------------------------------------------------------------------

    fn bar_write(&mut self, off: u64, size: usize, v: u64) {
        let mut h = Handler {
            dev: &mut self.dev,
            mem: &mut self.mem,
        };
        assert!(self.bus.bar_write(
            Space::Memory,
            BAR_BASE + off,
            &v.to_le_bytes()[..size],
            &mut h
        ));
        self.collect();
    }

    fn bar_read(&mut self, off: u64, size: usize) -> u64 {
        let mut h = Handler {
            dev: &mut self.dev,
            mem: &mut self.mem,
        };
        let mut b = [0u8; 8];
        assert!(
            self.bus
                .bar_read(Space::Memory, BAR_BASE + off, &mut b[..size], &mut h)
        );
        u64::from_le_bytes(b)
    }

    /// What the VMM does after every access: resolve the device's interrupt requests against the function and
    /// deliver whatever the guest's unmasking made deliverable.
    fn collect(&mut self) {
        let f = self.bus.function_mut(SLOT).unwrap();
        let i = self.dev.take_interrupts(f);
        self.irqs.extend(i.messages);
        self.intx |= i.intx;
        let f = self.bus.function_mut(SLOT).unwrap();
        self.irqs
            .extend(f.msix_drain_pending().into_iter().map(|p| p.1));
    }

    /// The host pumps the device (it produced data on its own).
    fn pump(&mut self) {
        self.dev.pump(&mut self.mem);
        self.collect();
    }

    // ---- the Linux PCI steps --------------------------------------------------------------------------------

    /// Scan the bus, size and program BAR 0, walk the capability list, enable memory and bus mastering.
    fn enumerate(&mut self, expect_device_id: u16) {
        let found: Vec<u8> = (0..32u8)
            .filter(|&d| {
                let a = 0x8000_0000 | u32::from(d) << 11;
                self.bus.io_write(0xCF8, 4, a);
                self.bus.io_read(0xCFC, 2) != Some(0xFFFF)
            })
            .collect();
        assert_eq!(found, [SLOT]);
        assert_eq!(self.cfg_read(0, 2), 0x1AF4, "vendor id");
        assert_eq!(
            self.cfg_read(2, 2),
            u32::from(expect_device_id),
            "0x1040 + id"
        );
        assert!(self.cfg_read(0x08, 1) >= 1, "revision id 1 or higher");
        assert!(
            self.cfg_read(0x2e, 2) >= 0x40,
            "subsystem device id 0x40 or higher"
        );

        // BAR sizing, 64-bit memory BAR in slots 0 and 1.
        let lo = self.cfg_read(0x10, 4);
        assert_eq!(lo & 0xf, 0x4, "memory, 64-bit, not prefetchable");
        self.cfg_write(0x10, 4, 0xffff_ffff);
        self.cfg_write(0x14, 4, 0xffff_ffff);
        let mask =
            u64::from(self.cfg_read(0x14, 4)) << 32 | u64::from(self.cfg_read(0x10, 4) & !0xf);
        assert_eq!(!mask + 1, layout::BAR_SIZE);
        self.cfg_write(0x10, 4, (BAR_BASE as u32) | (lo & 0xf));
        self.cfg_write(0x14, 4, (BAR_BASE >> 32) as u32);
        self.cfg_write(0x04, 2, 0x0006); // memory space and bus master

        // Capability walk, as virtio_pci_modern_probe: the list starts at the pointer in 0x34 if status bit 4.
        assert_ne!(self.cfg_read(0x06, 2) & 0x10, 0, "capability list present");
        let mut pos = (self.cfg_read(0x34, 1) & 0xfc) as u16;
        let mut found = Vec::new();
        let mut guard = 0;
        while pos != 0 {
            guard += 1;
            assert!(guard < 48, "capability loop");
            let id = self.cfg_read(pos, 1);
            let next = (self.cfg_read(pos + 1, 1) & 0xfc) as u16;
            match id {
                0x09 => {
                    let len = self.cfg_read(pos + 2, 1);
                    let ty = self.cfg_read(pos + 3, 1) as u8;
                    let bar = self.cfg_read(pos + 4, 1);
                    let off = u64::from(self.cfg_read(pos + 8, 4));
                    let length = u64::from(self.cfg_read(pos + 12, 4));
                    assert!(len >= 16);
                    assert_eq!(bar, 0);
                    assert!(off + length <= layout::BAR_SIZE);
                    found.push(ty);
                    match ty {
                        cfg_type::COMMON => {
                            assert_eq!(off % 4, 0);
                            assert!(length >= 0x38);
                            self.caps.common = off;
                        }
                        cfg_type::NOTIFY => {
                            assert_eq!(len, 20, "virtio_pci_notify_cap");
                            assert_eq!(off % 2, 0);
                            self.caps.notify = off;
                            self.caps.notify_mult = u64::from(self.cfg_read(pos + 16, 4));
                            assert!(
                                self.caps.notify_mult == 0
                                    || self.caps.notify_mult.is_power_of_two()
                            );
                            assert!(length >= 2);
                        }
                        cfg_type::ISR => self.caps.isr = off,
                        cfg_type::DEVICE => {
                            assert_eq!(off % 4, 0);
                            self.caps.device = off;
                        }
                        _ => {}
                    }
                }
                0x11 => {
                    self.caps.msix = pos;
                    let ctl = self.cfg_read(pos + 2, 2);
                    self.caps.msix_size = (ctl & 0x7ff) as usize + 1;
                    let t = self.cfg_read(pos + 4, 4);
                    let p = self.cfg_read(pos + 8, 4);
                    self.caps.msix_table = ((t & 7) as u8, u64::from(t & !7));
                    self.caps.msix_pba = ((p & 7) as u8, u64::from(p & !7));
                }
                other => panic!("unexpected capability {other:#x}"),
            }
            pos = next;
        }
        assert_eq!(
            found,
            [
                cfg_type::COMMON,
                cfg_type::NOTIFY,
                cfg_type::ISR,
                cfg_type::DEVICE
            ]
        );
        assert_ne!(self.caps.msix, 0);
        assert_eq!(self.caps.msix_table.0, 0);
    }

    /// Program MSI-X table entry `n` for `cpu` with vector number `data` (unmasked).
    fn msix_entry(&mut self, n: u64, data: u32, masked: bool) {
        let at = self.caps.msix_table.1 + 16 * n;
        self.bar_write(at, 4, MSI_ADDR);
        self.bar_write(at + 4, 4, 0);
        self.bar_write(at + 8, 4, u64::from(data));
        self.bar_write(at + 12, 4, u64::from(masked));
    }

    /// Enable MSI-X the way `pci_enable_msix`: enable with all vectors masked, program the table, unmask.
    fn enable_msix(&mut self) {
        let c = self.caps.msix;
        self.cfg_write(c + 2, 2, 0xC000);
        for n in 0..self.caps.msix_size as u64 {
            self.msix_entry(n, 0x40 + n as u32, false);
        }
        self.cfg_write(c + 2, 2, 0x8000);
    }

    // ---- the virtio steps -----------------------------------------------------------------------------------

    fn c_read(&mut self, off: u64, size: usize) -> u64 {
        self.bar_read(self.caps.common + off, size)
    }

    fn c_write(&mut self, off: u64, size: usize, v: u64) {
        self.bar_write(self.caps.common + off, size, v);
    }

    fn set_status(&mut self, s: u32) {
        self.c_write(common::DEVICE_STATUS, 1, u64::from(s));
    }

    fn get_status(&mut self) -> u32 {
        self.c_read(common::DEVICE_STATUS, 1) as u32
    }

    fn offered(&mut self) -> u64 {
        let mut f = 0;
        for sel in 0..2u64 {
            self.c_write(common::DEVICE_FEATURE_SELECT, 4, sel);
            assert_eq!(self.c_read(common::DEVICE_FEATURE_SELECT, 4), sel);
            f |= self.c_read(common::DEVICE_FEATURE, 4) << (32 * sel);
        }
        f
    }

    /// Reset, ACKNOWLEDGE, DRIVER, accept `want & offered`, FEATURES_OK. Returns the features written.
    fn negotiate(&mut self, want: u64) -> u64 {
        self.set_status(0);
        assert_eq!(self.get_status(), 0);
        self.set_status(status::ACKNOWLEDGE);
        self.set_status(status::ACKNOWLEDGE | status::DRIVER);
        let offered = self.offered();
        assert_ne!(offered & F_VERSION_1, 0);
        let f = offered & want;
        for sel in 0..2u64 {
            self.c_write(common::DRIVER_FEATURE_SELECT, 4, sel);
            self.c_write(common::DRIVER_FEATURE, 4, (f >> (32 * sel)) & 0xffff_ffff);
            assert_eq!(
                self.c_read(common::DRIVER_FEATURE, 4),
                (f >> (32 * sel)) & 0xffff_ffff
            );
        }
        self.set_status(status::ACKNOWLEDGE | status::DRIVER | status::FEATURES_OK);
        assert_ne!(
            self.get_status() & status::FEATURES_OK,
            0,
            "FEATURES_OK kept"
        );
        f
    }

    /// `vp_find_vqs` for queue `q` with MSI-X vector `vector` (`NO_VECTOR` to leave it unmapped).
    fn setup_queue(&mut self, q: usize, vector: u16) {
        self.c_write(common::QUEUE_SELECT, 2, q as u64);
        assert_eq!(self.c_read(common::QUEUE_SELECT, 2), q as u64);
        assert_eq!(self.c_read(common::QUEUE_ENABLE, 2), 0);
        let max = self.c_read(common::QUEUE_SIZE, 2);
        assert_eq!(max, u64::from(QSIZE), "queue_size on reset is the maximum");
        self.c_write(common::QUEUE_SIZE, 2, max);
        self.queue_notify_off[q] = self.c_read(common::QUEUE_NOTIFY_OFF, 2) as u16;
        for (reg, addr) in [
            (common::QUEUE_DESC, q_desc(q)),
            (common::QUEUE_DRIVER, q_avail(q)),
            (common::QUEUE_DEVICE, q_used(q)),
        ] {
            // lo_hi_writeq: two 32-bit writes
            self.c_write(reg, 4, addr & 0xffff_ffff);
            self.c_write(reg + 4, 4, addr >> 32);
            assert_eq!(self.c_read(reg, 4), addr & 0xffff_ffff);
        }
        self.c_write(common::QUEUE_MSIX_VECTOR, 2, u64::from(vector));
        if vector != NO_VECTOR {
            assert_eq!(
                self.c_read(common::QUEUE_MSIX_VECTOR, 2),
                u64::from(vector),
                "the mapping must read back"
            );
        }
        self.c_write(common::QUEUE_ENABLE, 2, 1);
        assert_eq!(self.c_read(common::QUEUE_ENABLE, 2), 1);
    }

    fn map_config_vector(&mut self, vector: u16) {
        self.c_write(common::CONFIG_MSIX_VECTOR, 2, u64::from(vector));
        assert_eq!(
            self.c_read(common::CONFIG_MSIX_VECTOR, 2),
            u64::from(vector)
        );
    }

    fn driver_ok(&mut self) {
        self.set_status(
            status::ACKNOWLEDGE | status::DRIVER | status::FEATURES_OK | status::DRIVER_OK,
        );
    }

    /// Full bring-up with every queue on its own vector `1 + q` and configuration changes on vector 0.
    fn bring_up(&mut self, want: u64, nqueues: usize) {
        self.negotiate(want);
        self.map_config_vector(0);
        for q in 0..nqueues {
            self.setup_queue(q, 1 + q as u16);
        }
        self.driver_ok();
    }

    fn put_desc(&mut self, q: usize, i: u64, addr: u64, len: u32, flags: u16, next: u16) {
        let mut b = [0u8; 16];
        b[0..8].copy_from_slice(&addr.to_le_bytes());
        b[8..12].copy_from_slice(&len.to_le_bytes());
        b[12..14].copy_from_slice(&flags.to_le_bytes());
        b[14..16].copy_from_slice(&next.to_le_bytes());
        assert!(self.mem.write(q_desc(q) + i * 16, &b));
    }

    /// Publish `head` on queue `q` without notifying.
    fn publish(&mut self, q: usize, head: u16) {
        let slot = u64::from(self.avail_idx[q] % QSIZE);
        assert!(
            self.mem
                .write(q_avail(q) + 4 + 2 * slot, &head.to_le_bytes())
        );
        self.avail_idx[q] = self.avail_idx[q].wrapping_add(1);
        assert!(
            self.mem
                .write(q_avail(q) + 2, &self.avail_idx[q].to_le_bytes())
        );
    }

    /// Write the queue's notify address (`cap.offset + queue_notify_off * notify_off_multiplier`), 16 bits wide.
    fn kick(&mut self, q: usize) {
        let at = self.caps.notify + u64::from(self.queue_notify_off[q]) * self.caps.notify_mult;
        self.bar_write(at, 2, q as u64);
    }

    fn take_used(&mut self, q: usize) -> Option<(u32, u32)> {
        let mut b = [0u8; 2];
        assert!(self.mem.read(q_used(q) + 2, &mut b));
        if u16::from_le_bytes(b) == self.last_used[q] {
            return None;
        }
        let slot = u64::from(self.last_used[q] % QSIZE);
        let mut e = [0u8; 8];
        assert!(self.mem.read(q_used(q) + 4 + 8 * slot, &mut e));
        self.last_used[q] = self.last_used[q].wrapping_add(1);
        Some((
            u32::from_le_bytes(e[..4].try_into().unwrap()),
            u32::from_le_bytes(e[4..].try_into().unwrap()),
        ))
    }

    fn msg(&self, vector: u32) -> MsixMessage {
        MsixMessage {
            address: MSI_ADDR,
            data: 0x40 + vector,
        }
    }
}

const INFLATE: usize = balloon::INFLATEQ as usize;
const DEFLATE: usize = balloon::DEFLATEQ as usize;
const STATS: usize = balloon::STATSQ as usize;
const WANT: u64 = F_VERSION_1 | balloon::F_STATS_VQ | balloon::F_DEFLATE_ON_OOM;

fn balloon_world() -> World<BalloonDevice> {
    let mut w = World::new(BalloonDevice::new(QSIZE));
    w.enumerate(0x1045);
    w
}

fn pfns(list: &[u32]) -> Vec<u8> {
    list.iter().flat_map(|p| p.to_le_bytes()).collect()
}

fn stat_entries(list: &[(u16, u64)]) -> Vec<u8> {
    list.iter()
        .flat_map(|(t, v)| {
            let mut e = t.to_le_bytes().to_vec();
            e.extend_from_slice(&v.to_le_bytes());
            e
        })
        .collect()
}

impl World<BalloonDevice> {
    /// The driver adds a device-readable buffer holding `data` at `at` as descriptor `desc` and kicks `q`.
    fn submit(&mut self, q: usize, desc: u16, at: u64, data: &[u8]) {
        assert!(self.mem.write(at, data));
        self.put_desc(q, u64::from(desc), at, data.len() as u32, 0, 0);
        self.publish(q, desc);
        self.kick(q);
    }
}

#[test]
fn the_driver_finds_the_balloon_and_negotiates_its_features() {
    let mut w = balloon_world();
    assert_eq!(w.caps.msix_size, 4, "config + inflateq, deflateq, statsq");
    w.set_status(0);
    w.set_status(status::ACKNOWLEDGE | status::DRIVER);
    assert_eq!(
        w.offered(),
        F_VERSION_1
            | F_INDIRECT_DESC
            | F_EVENT_IDX
            | balloon::F_STATS_VQ
            | balloon::F_DEFLATE_ON_OOM
    );
    assert_eq!(w.c_read(common::NUM_QUEUES, 2), 3);
    // Without the stats feature offered there are two queues.
    let mut w = World::new(
        BalloonDevice::new(QSIZE)
            .without_stats_vq()
            .without_deflate_on_oom(),
    );
    w.enumerate(0x1045);
    w.set_status(0);
    w.set_status(status::ACKNOWLEDGE | status::DRIVER);
    assert_eq!(w.offered(), F_VERSION_1 | F_INDIRECT_DESC | F_EVENT_IDX);
    assert_eq!(w.c_read(common::NUM_QUEUES, 2), 2);
}

#[test]
fn inflate_records_the_pages_and_acknowledges_with_an_interrupt_on_the_queue_vector() {
    let mut w = balloon_world();
    w.enable_msix();
    w.bring_up(WANT, 3);
    w.submit(INFLATE, 0, 0x8000, &pfns(&[0x100, 0x101, 0x7_ffff]));
    assert_eq!(w.take_used(INFLATE), Some((0, 0)));
    assert_eq!(
        w.dev
            .device()
            .inflated_pages()
            .iter()
            .copied()
            .collect::<Vec<_>>(),
        [0x100, 0x101, 0x7_ffff]
    );
    assert_eq!(w.irqs, [w.msg(1)], "inflateq is mapped to vector 1");
    w.irqs.clear();
    // A second inflate, scattered over two descriptors, and a repeated PFN.
    assert!(w.mem.write(0x8100, &pfns(&[0x200])));
    assert!(w.mem.write(0x8200, &pfns(&[0x200, 0x201])));
    w.put_desc(INFLATE, 1, 0x8100, 4, 1, 2);
    w.put_desc(INFLATE, 2, 0x8200, 8, 0, 0);
    w.publish(INFLATE, 1);
    w.kick(INFLATE);
    assert_eq!(w.take_used(INFLATE), Some((1, 0)));
    assert_eq!(w.dev.device().inflated_pages().len(), 5);
    // The driver then reports its new balloon size with a 4-byte write to actual.
    w.bar_write(w.caps.device + 4, 4, 5);
    assert_eq!(w.dev.device().actual_pages(), 5);
    assert_eq!(w.bar_read(w.caps.device + 4, 4), 5);
    assert_eq!(w.get_status() & status::DEVICE_NEEDS_RESET, 0);
}

#[test]
fn deflate_removes_pages_and_counts_pages_that_were_never_inflated() {
    let mut w = balloon_world();
    w.enable_msix();
    w.bring_up(WANT, 3);
    w.submit(INFLATE, 0, 0x8000, &pfns(&[1, 2, 3, 4]));
    w.irqs.clear();
    w.submit(DEFLATE, 0, 0x9000, &pfns(&[2, 4, 99]));
    assert_eq!(w.take_used(DEFLATE), Some((0, 0)));
    assert_eq!(w.irqs, [w.msg(2)], "deflateq is mapped to vector 2");
    assert_eq!(
        w.dev
            .device()
            .inflated_pages()
            .iter()
            .copied()
            .collect::<Vec<_>>(),
        [1, 3]
    );
    assert_eq!(w.dev.device().unknown_deflates(), 1);
    // An empty buffer is acknowledged and changes nothing.
    w.submit(DEFLATE, 1, 0x9100, &[]);
    assert_eq!(w.take_used(DEFLATE), Some((1, 0)));
    assert_eq!(w.get_status() & status::DEVICE_NEEDS_RESET, 0);
}

#[test]
fn a_new_target_is_read_through_the_config_space_and_raises_the_config_vector() {
    let mut w = balloon_world();
    w.enable_msix();
    w.bring_up(WANT, 3);
    assert_eq!(w.bar_read(w.caps.device, 4), 0);
    let gen0 = w.c_read(common::CONFIG_GENERATION, 1);
    assert!(w.dev.device_mut().set_target_pages(0x4000));
    assert!(!w.dev.device_mut().set_target_pages(0x4000), "no change");
    w.dev.config_changed();
    w.collect();
    assert_eq!(w.irqs, [w.msg(0)], "configuration changes use vector 0");
    assert_ne!(w.c_read(common::CONFIG_GENERATION, 1), gen0);
    assert_eq!(w.bar_read(w.caps.device, 4), 0x4000, "num_pages");
    assert_eq!(w.dev.device().target_pages(), 0x4000);
    // The driver cannot change num_pages; actual is writable a byte at a time.
    w.bar_write(w.caps.device, 4, 7);
    assert_eq!(w.bar_read(w.caps.device, 4), 0x4000);
    w.bar_write(w.caps.device + 4, 1, 0x34);
    w.bar_write(w.caps.device + 5, 1, 0x12);
    assert_eq!(w.dev.device().actual_pages(), 0x1234);
    assert_eq!(w.bar_read(w.caps.device + 4, 4), 0x1234);
}

#[test]
fn a_statistics_round_trip_follows_the_device_driven_protocol() {
    let mut w = balloon_world();
    w.enable_msix();
    w.bring_up(WANT, 3);
    // Initialisation: the driver adds a buffer and notifies; the device retains it, no interrupt.
    w.submit(
        STATS,
        0,
        0xA000,
        &stat_entries(&[(stat::MEMTOT, 1 << 30), (stat::MEMFREE, 1 << 20)]),
    );
    assert_eq!(w.take_used(STATS), None, "the device holds the buffer");
    assert!(w.irqs.is_empty());
    assert_eq!(w.dev.device().stats().get(&stat::MEMTOT), Some(&(1 << 30)));

    // The host asks; a pump returns the held buffer and interrupts on the statsq vector.
    w.dev.device_mut().request_stats();
    assert!(w.dev.device().stats_pending());
    w.pump();
    assert_eq!(w.take_used(STATS), Some((0, 0)));
    assert_eq!(w.irqs, [w.msg(3)], "statsq is mapped to vector 3");
    assert!(!w.dev.device().stats_pending());
    w.irqs.clear();

    // The driver collects fresh statistics (any order, unknown tag) and adds the buffer again.
    w.submit(
        STATS,
        1,
        0xA100,
        &stat_entries(&[
            (stat::AVAIL, 777),
            (0x77, 5),
            (stat::MEMFREE, 4096),
            (stat::MAJFLT, 3),
        ]),
    );
    assert_eq!(w.take_used(STATS), None);
    let s = w.dev.device().stats();
    assert_eq!(s.get(&stat::AVAIL), Some(&777));
    assert_eq!(s.get(&stat::MEMFREE), Some(&4096), "newer value wins");
    assert_eq!(s.get(&stat::MAJFLT), Some(&3));
    assert_eq!(s.get(&0x77), Some(&5), "unknown tags are kept as sent");
    assert_eq!(w.dev.device().stats_updates(), 2);
    assert_eq!(w.get_status() & status::DEVICE_NEEDS_RESET, 0);

    // A second request completes the same way, with descriptor 1.
    w.dev.device_mut().request_stats();
    w.pump();
    assert_eq!(w.take_used(STATS), Some((1, 0)));
}

#[test]
fn a_stats_request_made_before_the_first_buffer_waits_for_it() {
    let mut w = balloon_world();
    w.enable_msix();
    w.bring_up(WANT, 3);
    w.dev.device_mut().request_stats();
    w.pump();
    assert_eq!(w.take_used(STATS), None);
    assert!(w.dev.device().stats_pending());
    w.submit(STATS, 0, 0xA000, &[]);
    assert_eq!(w.take_used(STATS), Some((0, 0)), "returned at once");
    assert!(!w.dev.device().stats_pending());
}

fn assert_needs_reset(w: &mut World<BalloonDevice>) {
    assert_ne!(w.get_status() & status::DEVICE_NEEDS_RESET, 0);
}

#[test]
fn a_buffer_that_is_not_a_whole_number_of_pfns_needs_a_reset() {
    for q in [INFLATE, DEFLATE] {
        let mut w = balloon_world();
        w.enable_msix();
        w.bring_up(WANT, 3);
        w.submit(q, 0, 0x8000, &[1, 0, 0, 0, 2, 0]);
        assert_needs_reset(&mut w);
        assert!(
            w.dev.device().inflated_pages().is_empty(),
            "nothing recorded"
        );
    }
}

#[test]
fn a_device_writable_buffer_on_a_page_queue_needs_a_reset() {
    for q in [INFLATE, DEFLATE] {
        let mut w = balloon_world();
        w.enable_msix();
        w.bring_up(WANT, 3);
        w.put_desc(q, 0, 0x8000, 4, DESC_F_WRITE, 0);
        w.publish(q, 0);
        w.kick(q);
        assert_needs_reset(&mut w);
        assert!(w.dev.device().inflated_pages().is_empty());
    }
}

#[test]
fn a_malformed_stats_buffer_or_a_second_buffer_needs_a_reset() {
    // length not a multiple of 10
    let mut w = balloon_world();
    w.bring_up(WANT, 3);
    w.submit(STATS, 0, 0xA000, &[0u8; 12]);
    assert_needs_reset(&mut w);

    // device-writable
    let mut w = balloon_world();
    w.bring_up(WANT, 3);
    w.put_desc(STATS, 0, 0xA000, 10, DESC_F_WRITE, 0);
    w.publish(STATS, 0);
    w.kick(STATS);
    assert_needs_reset(&mut w);

    // two buffers at once
    let mut w = balloon_world();
    w.bring_up(WANT, 3);
    w.submit(STATS, 0, 0xA000, &stat_entries(&[(stat::MEMTOT, 1)]));
    assert_eq!(w.get_status() & status::DEVICE_NEEDS_RESET, 0);
    w.submit(STATS, 1, 0xA100, &stat_entries(&[(stat::MEMTOT, 2)]));
    assert_needs_reset(&mut w);
    assert_eq!(w.dev.device().stats().get(&stat::MEMTOT), Some(&1));
}

#[test]
fn a_device_reset_empties_the_balloon_but_keeps_the_host_target() {
    let mut w = balloon_world();
    w.enable_msix();
    w.bring_up(WANT, 3);
    w.dev.device_mut().set_target_pages(10);
    w.submit(INFLATE, 0, 0x8000, &pfns(&[1, 2]));
    w.bar_write(w.caps.device + 4, 4, 2);
    w.submit(STATS, 0, 0xA000, &stat_entries(&[(stat::MEMTOT, 9)]));
    w.set_status(0);
    assert!(w.dev.device().inflated_pages().is_empty());
    assert_eq!(w.dev.device().actual_pages(), 0);
    assert!(w.dev.device().stats().is_empty());
    assert_eq!(w.dev.device().target_pages(), 10);
}
