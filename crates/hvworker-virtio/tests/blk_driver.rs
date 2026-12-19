//! A test-only "driver" that finds a virtio-blk device the way Linux does (the PCI harness is the one of
//! `net_driver.rs`: configuration mechanism #1, BAR sizing, capability walk, MSI-X; PCI-level steps unconfirmed,
//! the kernel source is not in the catalogue) and issues block requests over `VecMemory` queues
//! (`virtio:virtio-1.4§5.2.6`).
#![allow(clippy::cast_possible_truncation, clippy::missing_panics_doc)]
#![allow(clippy::assert_is_empty, clippy::doc_markdown, clippy::unused_self)]

use hvworker_pci::{BarHandler, BarHit, MsixMessage, PciBus, Space};
use hvworker_virtio::blk::{self, BlkDevice, BlockBackend, MemBackend, ReadOnlyMemBackend};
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
    #[allow(dead_code)]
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

    fn mem_bytes(&self, at: u64, n: usize) -> Vec<u8> {
        let mut b = vec![0u8; n];
        assert!(self.mem.read(at, &mut b));
        b
    }

    fn msg(&self, vector: u32) -> MsixMessage {
        MsixMessage {
            address: MSI_ADDR,
            data: 0x40 + vector,
        }
    }
}

const Q: usize = blk::REQUESTQ as usize;
const CAP: u64 = 64;
const WANT: u64 = F_VERSION_1 | blk::F_SIZE_MAX | blk::F_SEG_MAX | blk::F_BLK_SIZE | blk::F_FLUSH;
const HDR: u64 = 0x8000;
const STATUS: u64 = 0x8100;
const DATA: u64 = 0xA000;

type W = World<BlkDevice<MemBackend>>;

fn pattern(sectors: usize, seed: u8) -> Vec<u8> {
    (0..sectors * 512)
        .map(|i| (i as u8).wrapping_mul(7).wrapping_add(seed))
        .collect()
}

fn world() -> W {
    let mut w =
        World::new(BlkDevice::new(QSIZE, MemBackend::new(CAP)).with_serial("hvworker-disk-0001"));
    w.enumerate(0x1042);
    w
}

fn up(w: &mut W) {
    w.enable_msix();
    w.bring_up(WANT | F_INDIRECT_DESC | F_EVENT_IDX, 1);
}

/// Chain description: (address, length, device-writable).
type Part = (u64, u32, bool);

/// Publish one chain made of `parts` as descriptors starting at `first`, and kick.
fn submit<D: VirtioDevice>(w: &mut World<D>, first: u16, parts: &[Part]) {
    for (i, &(addr, len, wr)) in parts.iter().enumerate() {
        let last = i + 1 == parts.len();
        let flags = (if wr { DESC_F_WRITE } else { 0 }) | u16::from(!last);
        w.put_desc(
            Q,
            u64::from(first) + i as u64,
            addr,
            len,
            flags,
            first + i as u16 + 1,
        );
    }
    w.publish(Q, first);
    w.kick(Q);
}

fn header<D: VirtioDevice>(w: &mut World<D>, ty: u32, sector: u64) {
    let mut h = [0u8; 16];
    h[0..4].copy_from_slice(&ty.to_le_bytes());
    h[8..16].copy_from_slice(&sector.to_le_bytes());
    assert!(w.mem.write(HDR, &h));
}

fn status<D: VirtioDevice>(w: &World<D>) -> u8 {
    w.mem_bytes(STATUS, 1)[0]
}

/// Write `data` at `sector`, one descriptor per sector.
fn write_sectors(w: &mut W, head: u16, sector: u64, data: &[u8]) {
    header(w, blk::T_OUT, sector);
    assert!(w.mem.write(DATA, data));
    let mut parts: Vec<Part> = vec![(HDR, 16, false)];
    for i in 0..data.len() / 512 {
        parts.push((DATA + 512 * i as u64, 512, false));
    }
    parts.push((STATUS, 1, true));
    assert!(w.mem.write(STATUS, &[0xEE]));
    submit(w, head, &parts);
}

fn needs_reset<D: VirtioDevice>(w: &mut World<D>) -> bool {
    w.get_status() & status::DEVICE_NEEDS_RESET != 0
}

#[test]
fn the_driver_finds_the_block_device_and_reads_its_configuration() {
    let mut w = world();
    assert_eq!(w.caps.msix_size, 2, "config + one queue");
    assert_eq!(w.cfg_read(0x08, 4) >> 8, 0x01_80_00);
    w.set_status(0);
    w.set_status(status::ACKNOWLEDGE | status::DRIVER);
    assert_eq!(
        w.offered(),
        F_VERSION_1
            | blk::F_SIZE_MAX
            | blk::F_SEG_MAX
            | blk::F_BLK_SIZE
            | blk::F_FLUSH
            | F_INDIRECT_DESC
            | F_EVENT_IDX,
        "no RO, GEOMETRY, MQ, DISCARD, WRITE_ZEROES, ZONED"
    );
    assert_eq!(w.c_read(common::NUM_QUEUES, 2), 1);
    w.bring_up(WANT, 1);
    let d = w.caps.device;
    assert_eq!(w.bar_read(d, 4), CAP);
    assert_eq!(w.bar_read(d + 4, 4), 0);
    assert_eq!(w.bar_read(d + 8, 4), u64::from(blk::DEFAULT_SIZE_MAX));
    assert_eq!(w.bar_read(d + 12, 4), 6, "126 clamped to queue size 8 - 2");
    assert_eq!(w.bar_read(d + 16, 4), 0, "geometry");
    assert_eq!(w.bar_read(d + 20, 4), 512);
}

#[test]
fn limit_fields_read_zero_when_their_feature_was_not_accepted() {
    let mut w = world();
    w.bring_up(F_VERSION_1, 1);
    let d = w.caps.device;
    assert_eq!(w.bar_read(d, 4), CAP, "capacity is always present");
    assert_eq!(w.bar_read(d + 8, 4), 0);
    assert_eq!(w.bar_read(d + 12, 4), 0);
    assert_eq!(w.bar_read(d + 20, 4), 0);
}

#[test]
fn a_write_then_a_read_round_trips_across_several_descriptors() {
    let mut w = world();
    up(&mut w);
    let data = pattern(3, 1);
    write_sectors(&mut w, 0, 4, &data);
    assert_eq!(
        w.take_used(Q),
        Some((0, 1)),
        "only the status byte was written"
    );
    assert_eq!(status(&w), blk::S_OK);
    assert_eq!(
        &w.dev.device().backend().as_bytes()[4 * 512..7 * 512],
        &data[..]
    );
    assert_eq!(w.irqs, [w.msg(1)], "request queue on vector 1");

    // Read it back with a different split: 700 + 836 bytes, status after.
    header(&mut w, blk::T_IN, 4);
    submit(
        &mut w,
        2,
        &[
            (HDR, 16, false),
            (0xC000, 512, true),
            (0xD000, 1024, true),
            (STATUS, 1, true),
        ],
    );
    assert_eq!(w.take_used(Q), Some((2, 1536 + 1)));
    assert_eq!(status(&w), blk::S_OK);
    let mut got = w.mem_bytes(0xC000, 512);
    got.extend(w.mem_bytes(0xD000, 1024));
    assert_eq!(got, data);
    assert_eq!((w.dev.device().writes(), w.dev.device().reads()), (1, 1));
}

#[test]
fn the_header_and_status_may_share_descriptors_with_the_data() {
    let mut w = world();
    w.bring_up(WANT, 1);
    // Header split 6 + 10 bytes, the second part followed by nothing; data and status in one writable buffer.
    let data = pattern(1, 9);
    assert!(w.dev.device_mut().backend_mut().write(1, &data).is_ok());
    header(&mut w, blk::T_IN, 1);
    submit(
        &mut w,
        0,
        &[(HDR, 6, false), (HDR + 6, 10, false), (0xC000, 513, true)],
    );
    assert_eq!(w.take_used(Q), Some((0, 513)));
    assert_eq!(w.mem_bytes(0xC000, 512), data);
    assert_eq!(w.mem_bytes(0xC000 + 512, 1), [blk::S_OK]);
}

#[test]
fn flush_is_counted_and_reaches_the_backend() {
    let mut w = world();
    w.bring_up(WANT, 1);
    header(&mut w, blk::T_FLUSH, 0);
    assert!(w.mem.write(STATUS, &[0xEE]));
    submit(&mut w, 0, &[(HDR, 16, false), (STATUS, 1, true)]);
    assert_eq!(w.take_used(Q), Some((0, 1)));
    assert_eq!(status(&w), blk::S_OK);
    assert_eq!(w.dev.device().backend().flushes(), 1);
    assert_eq!(w.dev.device().flushes(), 1);
}

#[test]
fn get_id_returns_the_nul_padded_serial() {
    let mut w = world();
    w.bring_up(WANT, 1);
    header(&mut w, blk::T_GET_ID, 0);
    assert!(w.mem.write(0xC000, &[0xFFu8; 20]));
    submit(
        &mut w,
        0,
        &[(HDR, 16, false), (0xC000, 20, true), (STATUS, 1, true)],
    );
    assert_eq!(w.take_used(Q), Some((0, 21)));
    assert_eq!(status(&w), blk::S_OK);
    let mut expect = b"hvworker-disk-0001".to_vec();
    expect.resize(20, 0);
    assert_eq!(w.mem_bytes(0xC000, 20), expect);
}

#[test]
fn a_get_id_buffer_that_is_not_20_bytes_needs_a_reset() {
    let mut w = world();
    w.bring_up(WANT, 1);
    header(&mut w, blk::T_GET_ID, 0);
    submit(
        &mut w,
        0,
        &[(HDR, 16, false), (0xC000, 19, true), (STATUS, 1, true)],
    );
    assert!(needs_reset(&mut w));
    assert_eq!(status(&w), blk::S_IOERR);
}

#[test]
fn out_of_range_requests_fail_with_ioerr_and_change_nothing() {
    let mut w = world();
    w.bring_up(WANT, 1);
    let before = w.dev.device().backend().as_bytes().to_vec();
    // Last sector is fine, one past is not; a sector number that overflows when the length is added is not.
    for (i, (sector, sectors, expect)) in [
        (CAP - 1, 1u32, blk::S_OK),
        (CAP - 1, 2, blk::S_IOERR),
        (CAP, 1, blk::S_IOERR),
        (u64::MAX, 1, blk::S_IOERR),
        (u64::MAX - 1, 2, blk::S_IOERR),
    ]
    .into_iter()
    .enumerate()
    {
        header(&mut w, blk::T_IN, sector);
        assert!(w.mem.write(STATUS, &[0xEE]));
        let head = (i as u16 % 2) * 4;
        submit(
            &mut w,
            head,
            &[
                (HDR, 16, false),
                (DATA, 512 * sectors, true),
                (STATUS, 1, true),
            ],
        );
        let used = w.take_used(Q).unwrap();
        assert_eq!(status(&w), expect, "read of {sectors} at {sector}");
        let want_len = if expect == blk::S_OK { 513 } else { 1 };
        assert_eq!(used, (u32::from(head), want_len));
    }
    // A write past the end.
    write_sectors(&mut w, 0, CAP, &pattern(1, 3));
    assert_eq!(w.take_used(Q), Some((0, 1)));
    assert_eq!(status(&w), blk::S_IOERR);
    assert_eq!(w.dev.device().backend().as_bytes(), &before[..]);
    assert!(
        !needs_reset(&mut w),
        "a range error is the driver's I/O error, not a protocol error"
    );
}

#[test]
fn a_read_only_disk_offers_ro_and_refuses_writes() {
    let image = pattern(8, 5);
    let mut w = World::new(BlkDevice::new(
        QSIZE,
        ReadOnlyMemBackend::from_bytes(image.clone()),
    ));
    w.enumerate(0x1042);
    w.set_status(0);
    w.set_status(status::ACKNOWLEDGE | status::DRIVER);
    assert_ne!(w.offered() & blk::F_RO, 0);
    w.bring_up(WANT | blk::F_RO, 1);

    header(&mut w, blk::T_OUT, 0);
    assert!(w.mem.write(DATA, &[0xAA; 512]));
    assert!(w.mem.write(STATUS, &[0xEE]));
    submit(
        &mut w,
        0,
        &[(HDR, 16, false), (DATA, 512, false), (STATUS, 1, true)],
    );
    assert_eq!(w.take_used(Q), Some((0, 1)));
    assert_eq!(w.mem_bytes(STATUS, 1), [blk::S_IOERR]);
    assert_eq!(w.dev.device().backend().as_bytes(), &image[..]);

    header(&mut w, blk::T_IN, 2);
    submit(
        &mut w,
        4,
        &[(HDR, 16, false), (0xC000, 512, true), (STATUS, 1, true)],
    );
    assert_eq!(w.take_used(Q), Some((4, 513)));
    assert_eq!(w.mem_bytes(0xC000, 512), &image[1024..1536]);
    assert!(!needs_reset(&mut w));
}

#[test]
fn an_unknown_request_type_is_unsupported() {
    let mut w = world();
    w.bring_up(WANT, 1);
    for ty in [11u32, 13, 14, 10, 0x1234_5678] {
        header(&mut w, ty, 0);
        assert!(w.mem.write(STATUS, &[0xEE]));
        submit(&mut w, 0, &[(HDR, 16, false), (STATUS, 1, true)]);
        let (id, len) = w.take_used(Q).unwrap();
        assert_eq!((id, len), (0, 1));
        assert_eq!(status(&w), blk::S_UNSUPP, "type {ty}");
    }
    assert!(!needs_reset(&mut w));
}

#[test]
fn a_short_header_or_a_missing_status_needs_a_reset() {
    // Header of 8 bytes.
    let mut w = world();
    w.bring_up(WANT, 1);
    submit(&mut w, 0, &[(HDR, 8, false), (STATUS, 1, true)]);
    assert!(needs_reset(&mut w));
    assert_eq!(
        w.take_used(Q),
        Some((0, 1)),
        "returned with the status written"
    );
    assert_eq!(status(&w), blk::S_IOERR);

    // No writable buffer at all: nowhere to put a status.
    let mut w = world();
    w.bring_up(WANT, 1);
    header(&mut w, blk::T_FLUSH, 0);
    submit(&mut w, 0, &[(HDR, 16, false)]);
    assert!(needs_reset(&mut w));
    assert_eq!(w.take_used(Q), Some((0, 0)));
}

#[test]
fn a_data_length_that_is_not_a_multiple_of_512_needs_a_reset() {
    let mut w = world();
    w.bring_up(WANT, 1);
    header(&mut w, blk::T_IN, 0);
    submit(
        &mut w,
        0,
        &[(HDR, 16, false), (DATA, 513, true), (STATUS, 1, true)],
    );
    assert!(needs_reset(&mut w));
    assert_eq!(status(&w), blk::S_IOERR);

    let mut w = world();
    w.bring_up(WANT, 1);
    header(&mut w, blk::T_OUT, 0);
    submit(
        &mut w,
        0,
        &[(HDR, 16, false), (DATA, 100, false), (STATUS, 1, true)],
    );
    assert!(needs_reset(&mut w));
    assert_eq!(
        w.dev.device().backend().as_bytes(),
        &vec![0u8; 64 * 512][..]
    );
}

#[test]
fn data_in_the_wrong_direction_needs_a_reset() {
    // A read with device-readable data after the header.
    let mut w = world();
    w.bring_up(WANT, 1);
    header(&mut w, blk::T_IN, 0);
    submit(
        &mut w,
        0,
        &[
            (HDR, 16, false),
            (DATA, 512, false),
            (0xC000, 512, true),
            (STATUS, 1, true),
        ],
    );
    assert!(needs_reset(&mut w));

    // A write with a device-writable data buffer.
    let mut w = world();
    w.bring_up(WANT, 1);
    header(&mut w, blk::T_OUT, 0);
    submit(
        &mut w,
        0,
        &[(HDR, 16, false), (DATA, 512, true), (STATUS, 1, true)],
    );
    assert!(needs_reset(&mut w));
    assert_eq!(
        w.dev.device().backend().as_bytes(),
        &vec![0u8; 64 * 512][..]
    );

    // A readable buffer after a writable one.
    let mut w = world();
    w.bring_up(WANT, 1);
    header(&mut w, blk::T_FLUSH, 0);
    submit(
        &mut w,
        0,
        &[(HDR, 16, false), (STATUS, 1, true), (DATA, 4, false)],
    );
    assert!(needs_reset(&mut w));
}

#[test]
fn seg_max_and_size_max_are_enforced() {
    let mut w = World::new(BlkDevice::new(QSIZE, MemBackend::new(CAP)).with_limits(1024, 2));
    w.enumerate(0x1042);
    w.bring_up(WANT, 1);
    let d = w.caps.device;
    assert_eq!(w.bar_read(d + 8, 4), 1024);
    assert_eq!(w.bar_read(d + 12, 4), 2);

    // Two segments of 1024: fine.
    header(&mut w, blk::T_IN, 0);
    submit(
        &mut w,
        0,
        &[
            (HDR, 16, false),
            (0xC000, 1024, true),
            (0xD000, 1024, true),
            (STATUS, 1, true),
        ],
    );
    assert_eq!(w.take_used(Q), Some((0, 2049)));
    assert_eq!(status(&w), blk::S_OK);

    // Three segments: too many.
    assert!(w.mem.write(STATUS, &[0xEE]));
    submit(
        &mut w,
        0,
        &[
            (HDR, 16, false),
            (0xC000, 512, true),
            (0xD000, 512, true),
            (0xE000, 512, true),
            (STATUS, 1, true),
        ],
    );
    assert_eq!(w.take_used(Q), Some((0, 1)));
    assert_eq!(status(&w), blk::S_IOERR);

    // One segment above size_max.
    assert!(w.mem.write(STATUS, &[0xEE]));
    submit(
        &mut w,
        0,
        &[(HDR, 16, false), (0xC000, 1536, true), (STATUS, 1, true)],
    );
    assert_eq!(w.take_used(Q), Some((0, 1)));
    assert_eq!(status(&w), blk::S_IOERR);
    assert!(!needs_reset(&mut w));
}

#[test]
fn an_indirect_chain_is_served_like_a_direct_one() {
    let mut w = world();
    up(&mut w);
    let data = pattern(2, 0x42);
    assert!(w.mem.write(0xC000, &data));
    header(&mut w, blk::T_OUT, 10);
    assert!(w.mem.write(STATUS, &[0xEE]));
    // Table at 0x6000: header, two data buffers, status.
    let table = 0x6000u64;
    let parts: [Part; 4] = [
        (HDR, 16, false),
        (0xC000, 512, false),
        (0xC200, 512, false),
        (STATUS, 1, true),
    ];
    for (i, &(addr, len, wr)) in parts.iter().enumerate() {
        let last = i + 1 == parts.len();
        let flags = (if wr { DESC_F_WRITE } else { 0 }) | u16::from(!last);
        let mut b = [0u8; 16];
        b[0..8].copy_from_slice(&addr.to_le_bytes());
        b[8..12].copy_from_slice(&len.to_le_bytes());
        b[12..14].copy_from_slice(&flags.to_le_bytes());
        b[14..16].copy_from_slice(&(i as u16 + 1).to_le_bytes());
        assert!(w.mem.write(table + 16 * i as u64, &b));
    }
    w.put_desc(Q, 0, table, 64, 4, 0); // VIRTQ_DESC_F_INDIRECT
    w.publish(Q, 0);
    w.kick(Q);
    assert_eq!(w.take_used(Q), Some((0, 1)));
    assert_eq!(status(&w), blk::S_OK);
    assert_eq!(
        &w.dev.device().backend().as_bytes()[10 * 512..12 * 512],
        &data[..]
    );
}

#[test]
fn several_requests_in_one_kick_are_all_completed_in_order() {
    let mut w = world();
    w.bring_up(WANT, 1);
    let a = pattern(1, 1);
    let b = pattern(1, 2);
    header(&mut w, blk::T_OUT, 0);
    assert!(w.mem.write(DATA, &a));
    assert!(w.mem.write(DATA + 0x1000, &b));
    // Second request's header lives elsewhere.
    let mut h2 = [0u8; 16];
    h2[0..4].copy_from_slice(&blk::T_OUT.to_le_bytes());
    h2[8..16].copy_from_slice(&1u64.to_le_bytes());
    assert!(w.mem.write(HDR + 0x200, &h2));
    for (head, hdr, data, st) in [
        (0u16, HDR, DATA, STATUS),
        (4, HDR + 0x200, DATA + 0x1000, STATUS + 1),
    ] {
        w.put_desc(Q, u64::from(head), hdr, 16, 1, head + 1);
        w.put_desc(Q, u64::from(head) + 1, data, 512, 1, head + 2);
        w.put_desc(Q, u64::from(head) + 2, st, 1, DESC_F_WRITE, 0);
        // chain: header -> data -> status (3 descriptors)
        w.publish(Q, head);
    }
    w.kick(Q);
    assert_eq!(w.take_used(Q).map(|u| u.0), Some(0));
    assert_eq!(w.take_used(Q).map(|u| u.0), Some(4));
    assert_eq!(&w.dev.device().backend().as_bytes()[..512], &a[..]);
    assert_eq!(&w.dev.device().backend().as_bytes()[512..1024], &b[..]);
}
