//! The test-only virtio-pci "driver" shared by the integration tests of `hypervkit-virtio`, `hypervkit-netport` and
//! `hypervkit-netpeer`: it finds a virtio-pci device the way Linux does and brings it up
//! (`virtio:virtio-1.4§3.1.1`, `virtio:virtio-1.4§4.1`), against a `PciBus` reached through configuration
//! mechanism #1 (ports 0xCF8/0xCFC) and a `VecMemory` guest. The PCI-level steps (BAR sizing, capability walk,
//! MSI-X programming) follow what the Linux PCI core and `virtio_pci_modern` do, from the author's knowledge of
//! the kernel: that part is unconfirmed, the kernel source is not in the catalogue.
//!
//! This crate is a dev-dependency only (`publish = false`). It is a driver for tests: it asserts on every
//! step and panics on a device that misbehaves, so the panic and cast lints of a library do not apply to it.
#![allow(
    clippy::cast_possible_truncation,
    clippy::missing_panics_doc,
    clippy::must_use_candidate,
    clippy::return_self_not_must_use
)]

use hypervkit_mem::{GuestMemory, VecMemory};
use hypervkit_pci::{BarHandler, BarHit, MsixMessage, PciBus, Space};
use hypervkit_virtio::VirtioDevice;
use hypervkit_virtio::mmio::{F_VERSION_1, status};
use hypervkit_virtio::pci::{NO_VECTOR, VirtioPciDevice, cfg_type, common, layout};

/// PCI device (slot) number the device under test is attached at.
pub const SLOT: u8 = 3;
/// Guest-physical address BAR 0 is programmed to by `World::enumerate`.
pub const BAR_BASE: u64 = 0x1_8000_0000;
/// Default queue size of every queue (`World::new`).
pub const QSIZE: u16 = 8;
/// MSI-X message address every table entry is programmed with.
pub const MSI_ADDR: u64 = 0xFEE0_0000;

/// Guest address of queue `q`'s descriptor table.
pub fn q_desc(q: usize) -> u64 {
    0x1000 + 0x3000 * q as u64
}
/// Guest address of queue `q`'s available ring.
pub fn q_avail(q: usize) -> u64 {
    q_desc(q) + 0x1000
}
/// Guest address of queue `q`'s used ring.
pub fn q_used(q: usize) -> u64 {
    q_desc(q) + 0x2000
}

/// A `BarHandler` that forwards BAR 0 accesses to the device, with the guest memory it may touch.
pub struct Handler<'a, D> {
    /// The device the accesses go to.
    pub dev: &'a mut VirtioPciDevice<D>,
    /// The guest memory the device reads and writes.
    pub mem: &'a mut VecMemory,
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
pub struct Caps {
    /// BAR offset of the common configuration structure.
    pub common: u64,
    /// BAR offset of the notification structure.
    pub notify: u64,
    /// `notify_off_multiplier` of the notification capability.
    pub notify_mult: u64,
    /// BAR offset of the ISR status structure.
    pub isr: u64,
    /// BAR offset of the device-specific configuration.
    pub device: u64,
    /// Config-space offset of the MSI-X capability (0 if none).
    pub msix: u16,
    /// MSI-X table location: BAR index and offset.
    pub msix_table: (u8, u64),
    /// MSI-X pending-bit-array location: BAR index and offset.
    pub msix_pba: (u8, u64),
    /// Number of MSI-X table entries.
    pub msix_size: usize,
}

/// A guest, a `PciBus` carrying one virtio-pci device, and the driver-side state (ring indices, captured interrupts).
pub struct World<D> {
    /// The bus the device sits on, reached through configuration mechanism #1 and the memory space.
    pub bus: PciBus,
    /// The device the accesses go to.
    pub dev: VirtioPciDevice<D>,
    /// The guest memory the device reads and writes.
    pub mem: VecMemory,
    /// What `enumerate` found.
    pub caps: Caps,
    /// Every MSI-X message delivered so far.
    pub irqs: Vec<MsixMessage>,
    /// Whether a legacy interrupt was raised at any point.
    pub intx: bool,
    /// Driver-side available-ring index per queue.
    pub avail_idx: [u16; 8],
    /// Driver-side last-seen used-ring index per queue.
    pub last_used: [u16; 8],
    /// `queue_notify_off` read back per queue by `setup_queue`.
    pub queue_notify_off: [u16; 8],
    /// Queue size every queue is set up with (`QSIZE` unless `with_geometry` says otherwise).
    pub qsize: u16,
}

impl<D: VirtioDevice> World<D> {
    /// A world around `d` with `QSIZE` queue entries and a 128 KiB guest.
    pub fn new(d: D) -> Self {
        Self::with_geometry(d, QSIZE, 0x20000)
    }

    /// Like `new`, for a device whose queues have `qsize` entries and a guest of `mem_len` bytes.
    pub fn with_geometry(d: D, qsize: u16, mem_len: usize) -> Self {
        let dev = VirtioPciDevice::new(d).unwrap();
        let mut bus = PciBus::new();
        bus.add(SLOT, dev.function().unwrap()).unwrap();
        Self {
            bus,
            dev,
            mem: VecMemory::new(mem_len),
            caps: Caps::default(),
            irqs: Vec::new(),
            intx: false,
            avail_idx: [0; 8],
            last_used: [0; 8],
            queue_notify_off: [0; 8],
            qsize,
        }
    }

    // ---- configuration mechanism #1 -------------------------------------------------------------------------

    /// Read `size` bytes of the device's configuration space at `off`.
    pub fn cfg_read(&mut self, off: u16, size: usize) -> u32 {
        let addr = 0x8000_0000 | u32::from(SLOT) << 11 | u32::from(off & 0xfc);
        assert!(self.bus.io_write(0xCF8, 4, addr));
        self.bus.io_read(0xCFC + (off & 3), size).unwrap()
    }

    /// Write `size` bytes of the device's configuration space at `off`.
    pub fn cfg_write(&mut self, off: u16, size: usize, v: u32) {
        let addr = 0x8000_0000 | u32::from(SLOT) << 11 | u32::from(off & 0xfc);
        assert!(self.bus.io_write(0xCF8, 4, addr));
        assert!(self.bus.io_write(0xCFC + (off & 3), size, v));
    }

    // ---- memory space ---------------------------------------------------------------------------------------

    /// Write `size` bytes at BAR 0 offset `off`, then collect interrupts.
    pub fn bar_write(&mut self, off: u64, size: usize, v: u64) {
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

    /// Read `size` bytes at BAR 0 offset `off`.
    pub fn bar_read(&mut self, off: u64, size: usize) -> u64 {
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
    pub fn collect(&mut self) {
        let f = self.bus.function_mut(SLOT).unwrap();
        let i = self.dev.take_interrupts(f);
        self.irqs.extend(i.messages);
        self.intx |= i.intx;
        let f = self.bus.function_mut(SLOT).unwrap();
        self.irqs
            .extend(f.msix_drain_pending().into_iter().map(|p| p.1));
    }

    /// The host pumps the device (it produced data on its own).
    pub fn pump(&mut self) {
        self.dev.pump(&mut self.mem);
        self.collect();
    }

    // ---- the Linux PCI steps --------------------------------------------------------------------------------

    /// Scan the bus, size and program BAR 0, walk the capability list, enable memory and bus mastering.
    pub fn enumerate(&mut self, expect_device_id: u16) {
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
    pub fn msix_entry(&mut self, n: u64, data: u32, masked: bool) {
        let at = self.caps.msix_table.1 + 16 * n;
        self.bar_write(at, 4, MSI_ADDR);
        self.bar_write(at + 4, 4, 0);
        self.bar_write(at + 8, 4, u64::from(data));
        self.bar_write(at + 12, 4, u64::from(masked));
    }

    /// Enable MSI-X the way `pci_enable_msix`: enable with all vectors masked, program the table, unmask.
    pub fn enable_msix(&mut self) {
        let c = self.caps.msix;
        self.cfg_write(c + 2, 2, 0xC000);
        for n in 0..self.caps.msix_size as u64 {
            self.msix_entry(n, 0x40 + n as u32, false);
        }
        self.cfg_write(c + 2, 2, 0x8000);
    }

    // ---- the virtio steps -----------------------------------------------------------------------------------

    /// Read `size` bytes of the common configuration structure at `off`.
    pub fn c_read(&mut self, off: u64, size: usize) -> u64 {
        self.bar_read(self.caps.common + off, size)
    }

    /// Write `size` bytes of the common configuration structure at `off`.
    pub fn c_write(&mut self, off: u64, size: usize, v: u64) {
        self.bar_write(self.caps.common + off, size, v);
    }

    /// Write `device_status`.
    pub fn set_status(&mut self, s: u32) {
        self.c_write(common::DEVICE_STATUS, 1, u64::from(s));
    }

    /// Read `device_status`.
    pub fn get_status(&mut self) -> u32 {
        self.c_read(common::DEVICE_STATUS, 1) as u32
    }

    /// Both words of the device features, read through `DEVICE_FEATURE_SELECT`.
    pub fn offered(&mut self) -> u64 {
        let mut f = 0;
        for sel in 0..2u64 {
            self.c_write(common::DEVICE_FEATURE_SELECT, 4, sel);
            assert_eq!(self.c_read(common::DEVICE_FEATURE_SELECT, 4), sel);
            f |= self.c_read(common::DEVICE_FEATURE, 4) << (32 * sel);
        }
        f
    }

    /// Reset, `ACKNOWLEDGE`, `DRIVER`, accept `want & offered`, `FEATURES_OK`. Returns the features written.
    pub fn negotiate(&mut self, want: u64) -> u64 {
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
    pub fn setup_queue(&mut self, q: usize, vector: u16) {
        self.c_write(common::QUEUE_SELECT, 2, q as u64);
        assert_eq!(self.c_read(common::QUEUE_SELECT, 2), q as u64);
        assert_eq!(self.c_read(common::QUEUE_ENABLE, 2), 0);
        let max = self.c_read(common::QUEUE_SIZE, 2);
        assert_eq!(
            max,
            u64::from(self.qsize),
            "queue_size on reset is the maximum"
        );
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

    /// Map configuration-change interrupts to MSI-X vector `vector` and check it reads back.
    pub fn map_config_vector(&mut self, vector: u16) {
        self.c_write(common::CONFIG_MSIX_VECTOR, 2, u64::from(vector));
        assert_eq!(
            self.c_read(common::CONFIG_MSIX_VECTOR, 2),
            u64::from(vector)
        );
    }

    /// Write the final status, `DRIVER_OK` included.
    pub fn driver_ok(&mut self) {
        self.set_status(
            status::ACKNOWLEDGE | status::DRIVER | status::FEATURES_OK | status::DRIVER_OK,
        );
    }

    /// Full bring-up with every queue on its own vector `1 + q` and configuration changes on vector 0.
    pub fn bring_up(&mut self, want: u64, nqueues: usize) {
        self.negotiate(want);
        self.map_config_vector(0);
        for q in 0..nqueues {
            self.setup_queue(q, 1 + q as u16);
        }
        self.driver_ok();
    }

    /// Write descriptor `i` of queue `q`.
    pub fn put_desc(&mut self, q: usize, i: u64, addr: u64, len: u32, flags: u16, next: u16) {
        let mut b = [0u8; 16];
        b[0..8].copy_from_slice(&addr.to_le_bytes());
        b[8..12].copy_from_slice(&len.to_le_bytes());
        b[12..14].copy_from_slice(&flags.to_le_bytes());
        b[14..16].copy_from_slice(&next.to_le_bytes());
        assert!(self.mem.write(q_desc(q) + i * 16, &b));
    }

    /// The driver adds a device-readable buffer holding `data` at `at` as descriptor `desc` and kicks `q`.
    pub fn submit(&mut self, q: usize, desc: u16, at: u64, data: &[u8]) {
        assert!(self.mem.write(at, data));
        self.put_desc(q, u64::from(desc), at, data.len() as u32, 0, 0);
        self.publish(q, desc);
        self.kick(q);
    }

    /// Publish `head` on queue `q` without notifying.
    pub fn publish(&mut self, q: usize, head: u16) {
        let slot = u64::from(self.avail_idx[q] % self.qsize);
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
    pub fn kick(&mut self, q: usize) {
        let at = self.caps.notify + u64::from(self.queue_notify_off[q]) * self.caps.notify_mult;
        self.bar_write(at, 2, q as u64);
    }

    /// The next unseen used-ring entry of queue `q` as `(id, len)`, if the device has completed one.
    pub fn take_used(&mut self, q: usize) -> Option<(u32, u32)> {
        let mut b = [0u8; 2];
        assert!(self.mem.read(q_used(q) + 2, &mut b));
        if u16::from_le_bytes(b) == self.last_used[q] {
            return None;
        }
        let slot = u64::from(self.last_used[q] % self.qsize);
        let mut e = [0u8; 8];
        assert!(self.mem.read(q_used(q) + 4 + 8 * slot, &mut e));
        self.last_used[q] = self.last_used[q].wrapping_add(1);
        Some((
            u32::from_le_bytes(e[..4].try_into().unwrap()),
            u32::from_le_bytes(e[4..].try_into().unwrap()),
        ))
    }

    /// `n` bytes of guest memory at `at`.
    pub fn mem_bytes(&self, at: u64, n: usize) -> Vec<u8> {
        let mut b = vec![0u8; n];
        assert!(self.mem.read(at, &mut b));
        b
    }

    /// The MSI-X message the table entry for `vector` produces (`enable_msix` programs data `0x40 + n`).
    pub fn msg(&self, vector: u32) -> MsixMessage {
        MsixMessage {
            address: MSI_ADDR,
            data: 0x40 + vector,
        }
    }
}
