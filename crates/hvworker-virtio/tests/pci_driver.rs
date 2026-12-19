//! A test-only "driver" that finds a virtio-pci device the way Linux does and brings it up
//! (`virtio:virtio-1.4§3.1.1`, `virtio:virtio-1.4§4.1`), against a `PciBus` reached through configuration
//! mechanism #1 (ports 0xCF8/0xCFC) and a `VecMemory` guest. The PCI-level steps (BAR sizing, capability walk,
//! MSI-X programming) follow what the Linux PCI core and `virtio_pci_modern` do, from the author's knowledge of
//! the kernel: that part is unconfirmed, the kernel source is not in the catalogue.
#![allow(clippy::cast_possible_truncation, clippy::missing_panics_doc)]
#![allow(clippy::assert_is_empty, clippy::doc_markdown, clippy::unused_self)]

use hvworker_pci::{BarHandler, BarHit, MsixMessage, PciBus, Space};
use hvworker_virtio::console::{self, ConsoleDevice};
use hvworker_virtio::mmio::{F_EVENT_IDX, F_INDIRECT_DESC, F_VERSION_1, status};
use hvworker_virtio::pci::{NO_VECTOR, PciEvent, VirtioPciDevice, cfg_type, common, layout};
use hvworker_virtio::queue::DESC_F_WRITE;
use hvworker_virtio::{EntropyDevice, GuestMemory, VecMemory, VirtioDevice};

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

const TX: usize = console::TRANSMITQ as usize;
const RX: usize = console::RECEIVEQ as usize;

fn console_world() -> World<ConsoleDevice> {
    let mut w = World::new(ConsoleDevice::new(QSIZE));
    w.enumerate(0x1043);
    w
}

#[test]
fn the_driver_finds_the_console_and_its_structures_through_mechanism_1() {
    let w = console_world();
    assert_eq!(w.caps.common, layout::COMMON);
    assert_eq!(w.caps.notify, layout::NOTIFY);
    assert_eq!(w.caps.notify_mult, u64::from(layout::NOTIFY_OFF_MULTIPLIER));
    assert_eq!(w.caps.isr, layout::ISR);
    assert_eq!(w.caps.device, layout::DEVICE);
    assert_eq!(w.caps.msix_size, 3, "config + two queues");
    assert_eq!(w.caps.msix_table, (0, layout::MSIX_TABLE));
    assert_eq!(w.caps.msix_pba, (0, layout::MSIX_PBA));
    // class 07:80:00 from the device
    let mut w = w;
    assert_eq!(w.cfg_read(0x08, 4) >> 8, 0x07_80_00);
}

#[test]
fn feature_negotiation_follows_the_common_configuration_rules() {
    let mut w = console_world();
    w.set_status(0);
    w.set_status(status::ACKNOWLEDGE | status::DRIVER);
    let offered = w.offered();
    assert_eq!(offered, F_VERSION_1 | F_INDIRECT_DESC | F_EVENT_IDX);
    assert_eq!(w.c_read(common::NUM_QUEUES, 2), 2);
    w.c_write(common::DEVICE_FEATURE_SELECT, 4, 2);
    assert_eq!(
        w.c_read(common::DEVICE_FEATURE, 4),
        0,
        "select 2 presents zero"
    );
    // A driver without VERSION_1: FEATURES_OK does not stick.
    w.c_write(common::DRIVER_FEATURE_SELECT, 4, 0);
    w.c_write(common::DRIVER_FEATURE, 4, F_INDIRECT_DESC);
    w.set_status(status::ACKNOWLEDGE | status::DRIVER | status::FEATURES_OK);
    assert_eq!(w.get_status() & status::FEATURES_OK, 0);
}

#[test]
fn transmitted_bytes_reach_the_host_and_the_used_interrupt_arrives_as_msix() {
    let mut w = console_world();
    w.enable_msix();
    w.bring_up(F_VERSION_1, 2);
    assert!(w.irqs.is_empty());

    assert!(w.mem.write(0x8000, b"hello "));
    assert!(w.mem.write(0x8100, b"console"));
    w.put_desc(TX, 0, 0x8000, 6, 1, 1); // NEXT
    w.put_desc(TX, 1, 0x8100, 7, 0, 0);
    w.publish(TX, 0);
    w.kick(TX);

    assert_eq!(w.dev.device().output(), b"hello console");
    assert_eq!(w.take_used(TX), Some((0, 0)));
    assert_eq!(w.irqs, [w.msg(2)], "transmitq is mapped to vector 2");
    assert!(!w.intx);
    assert_eq!(w.dev.isr_status(), 0, "the ISR is unused with MSI-X");
    assert_eq!(w.dev.device_mut().take_output(), b"hello console");
    assert_eq!(w.dev.device().output(), b"");
}

#[test]
fn host_input_fills_receive_buffers_the_driver_supplied() {
    let mut w = console_world();
    w.enable_msix();
    w.bring_up(F_VERSION_1, 2);

    // Input with no buffer waits.
    assert_eq!(w.dev.device_mut().push_input(b"early"), 5);
    w.pump();
    assert_eq!(w.dev.device().pending_input(), 5);
    assert!(w.irqs.is_empty());

    // The driver supplies a 3-byte buffer and notifies the receiveq: it gets the first three bytes.
    w.put_desc(RX, 0, 0x9000, 3, DESC_F_WRITE, 0);
    w.publish(RX, 0);
    w.kick(RX);
    assert_eq!(w.take_used(RX), Some((0, 3)));
    assert_eq!(w.mem_bytes(0x9000, 3), b"ear");
    assert_eq!(w.irqs, [w.msg(1)], "receiveq is mapped to vector 1");
    w.irqs.clear();

    // A big buffer then takes the rest, and later input is pumped into a waiting buffer with no kick.
    w.put_desc(RX, 1, 0xA000, 64, DESC_F_WRITE, 0);
    w.publish(RX, 1);
    w.kick(RX);
    assert_eq!(w.take_used(RX), Some((1, 2)));
    assert_eq!(w.mem_bytes(0xA000, 2), b"ly");
    w.irqs.clear();
    w.put_desc(RX, 2, 0xB000, 64, DESC_F_WRITE, 0);
    w.publish(RX, 2);
    w.kick(RX); // nothing pending: the buffer stays with the device, no used entry
    assert_eq!(w.take_used(RX), None);
    assert!(w.irqs.is_empty());
    w.dev.device_mut().push_input(b"late!");
    w.pump();
    assert_eq!(w.take_used(RX), Some((2, 5)));
    assert_eq!(w.mem_bytes(0xB000, 5), b"late!");
    assert_eq!(w.irqs, [w.msg(1)]);
}

#[test]
fn without_msix_the_isr_byte_and_intx_are_used_and_a_read_clears_it() {
    let mut w = console_world();
    // MSI-X stays disabled.
    w.bring_up(F_VERSION_1, 2);
    assert!(w.mem.write(0x8000, b"x"));
    w.put_desc(TX, 0, 0x8000, 1, 0, 0);
    w.publish(TX, 0);
    w.kick(TX);
    assert!(w.irqs.is_empty());
    assert!(w.intx, "INT#x asserted");
    assert!(w.dev.intx_level());
    assert_eq!(w.bar_read(w.caps.isr, 1), 1, "queue interrupt");
    assert_eq!(w.bar_read(w.caps.isr, 1), 0, "a read clears it");
    assert!(!w.dev.intx_level());
}

#[test]
fn an_event_mapped_to_no_vector_delivers_nothing() {
    let mut w = console_world();
    w.enable_msix();
    w.negotiate(F_VERSION_1);
    w.setup_queue(RX, 1);
    w.setup_queue(TX, NO_VECTOR);
    w.driver_ok();
    assert!(w.mem.write(0x8000, b"q"));
    w.put_desc(TX, 0, 0x8000, 1, 0, 0);
    w.publish(TX, 0);
    w.kick(TX);
    assert_eq!(
        w.dev.device().output(),
        b"q",
        "the buffer was still consumed"
    );
    assert!(w.irqs.is_empty());
    assert!(!w.intx);
}

#[test]
fn a_vector_outside_the_table_reads_back_no_vector() {
    let mut w = console_world();
    w.enable_msix();
    w.negotiate(F_VERSION_1);
    w.c_write(common::CONFIG_MSIX_VECTOR, 2, 3); // the table has 3 entries: 0..=2
    assert_eq!(
        w.c_read(common::CONFIG_MSIX_VECTOR, 2),
        u64::from(NO_VECTOR)
    );
    w.c_write(common::CONFIG_MSIX_VECTOR, 2, 2);
    assert_eq!(w.c_read(common::CONFIG_MSIX_VECTOR, 2), 2);
}

#[test]
fn a_masked_vector_becomes_pending_and_is_delivered_when_unmasked() {
    let mut w = console_world();
    w.enable_msix();
    w.bring_up(F_VERSION_1, 2);
    w.msix_entry(2, 0x42, true); // mask vector 2
    assert!(w.mem.write(0x8000, b"m"));
    w.put_desc(TX, 0, 0x8000, 1, 0, 0);
    w.publish(TX, 0);
    w.kick(TX);
    assert!(w.irqs.is_empty());
    assert!(
        w.bus
            .function(SLOT)
            .unwrap()
            .msix_table()
            .unwrap()
            .is_pending(2)
    );
    assert_eq!(
        w.bar_read(w.caps.msix_pba.1, 8) & 4,
        4,
        "the PBA bit is visible to the guest"
    );
    w.msix_entry(2, 0x42, false); // unmask
    assert_eq!(w.irqs, [w.msg(2)]);
}

#[test]
fn configuration_space_follows_the_negotiated_features_and_a_change_raises_the_config_vector() {
    let mut w = World::new(ConsoleDevice::new(QSIZE).with_size(80, 25));
    w.enumerate(0x1043);
    w.enable_msix();
    // Before negotiation of F_SIZE the dimensions read as zero.
    w.set_status(0);
    w.set_status(status::ACKNOWLEDGE | status::DRIVER);
    assert_eq!(w.bar_read(w.caps.device, 2), 0);
    w.bring_up(F_VERSION_1 | console::F_SIZE, 2);
    assert_eq!(w.bar_read(w.caps.device, 2), 80, "cols");
    assert_eq!(w.bar_read(w.caps.device + 2, 2), 25, "rows");
    assert_eq!(
        w.bar_read(w.caps.device + 4, 4),
        0,
        "max_nr_ports without MULTIPORT"
    );
    let gen0 = w.c_read(common::CONFIG_GENERATION, 1);

    w.dev.device_mut().set_size(132, 50);
    w.dev.config_changed();
    w.collect();
    assert_eq!(
        w.irqs,
        [w.msg(0)],
        "configuration changes use config_msix_vector"
    );
    assert_ne!(w.c_read(common::CONFIG_GENERATION, 1), gen0);
    assert_eq!(w.bar_read(w.caps.device, 2), 132);
    assert_eq!(w.bar_read(w.caps.device + 2, 2), 50);
}

#[test]
fn emergency_write_works_on_an_unconfigured_device_and_only_when_offered() {
    let mut w = World::new(ConsoleDevice::new(QSIZE).with_emergency_write());
    w.enumerate(0x1043);
    // no reset, no status, nothing: "can be written at any time"
    w.bar_write(w.caps.device + 8, 4, u64::from(b'A') | 0xAB00);
    w.bar_write(w.caps.device + 8, 1, u64::from(b'B'));
    assert_eq!(w.dev.device().output(), b"AB");
    let mut w = console_world();
    w.bar_write(w.caps.device + 8, 4, u64::from(b'A'));
    assert_eq!(w.dev.device().output(), b"");
}

#[test]
fn a_zero_status_write_resets_vectors_queues_and_features() {
    let mut w = console_world();
    w.enable_msix();
    w.bring_up(F_VERSION_1, 2);
    w.set_status(0);
    assert_eq!(w.get_status(), 0);
    assert_eq!(
        w.c_read(common::CONFIG_MSIX_VECTOR, 2),
        u64::from(NO_VECTOR)
    );
    w.c_write(common::QUEUE_SELECT, 2, 1);
    assert_eq!(w.c_read(common::QUEUE_MSIX_VECTOR, 2), u64::from(NO_VECTOR));
    assert_eq!(w.c_read(common::QUEUE_ENABLE, 2), 0);
    assert_eq!(w.c_read(common::QUEUE_SIZE, 2), u64::from(QSIZE));
    assert_eq!(w.c_read(common::QUEUE_DESC, 4), 0);
    w.c_write(common::DRIVER_FEATURE_SELECT, 4, 1);
    assert_eq!(w.c_read(common::DRIVER_FEATURE, 4), 0);
    // A kick now is ignored.
    assert!(w.mem.write(0x8000, b"z"));
    w.put_desc(TX, 0, 0x8000, 1, 0, 0);
    w.publish(TX, 0);
    w.kick(TX);
    assert_eq!(w.dev.device().output(), b"");
    // And the device can be brought up again.
    w.bring_up(F_VERSION_1, 2);
    w.kick(TX);
    assert_eq!(w.dev.device().output(), b"z");
}

#[test]
fn a_device_writable_buffer_in_the_transmitq_sets_needs_reset_and_signals_the_config_vector() {
    let mut w = console_world();
    w.enable_msix();
    w.bring_up(F_VERSION_1, 2);
    w.put_desc(TX, 0, 0x8000, 4, DESC_F_WRITE, 0);
    w.publish(TX, 0);
    w.kick(TX);
    assert_ne!(w.get_status() & status::DEVICE_NEEDS_RESET, 0);
    assert!(
        w.irqs.contains(&w.msg(0)),
        "configuration change notification"
    );
    assert_eq!(w.dev.device().output(), b"");
}

#[test]
fn an_event_idx_and_indirect_negotiation_is_visible_to_the_queues() {
    let mut w = console_world();
    w.enable_msix();
    w.bring_up(F_VERSION_1 | F_EVENT_IDX | F_INDIRECT_DESC, 2);
    assert!(w.dev.mmio().negotiated(F_EVENT_IDX | F_INDIRECT_DESC));
    // an indirect table of two buffers
    assert!(w.mem.write(0x8000, b"ab"));
    assert!(w.mem.write(0x8100, b"cd"));
    let mut t = [0u8; 32];
    t[0..8].copy_from_slice(&0x8000u64.to_le_bytes());
    t[8..12].copy_from_slice(&2u32.to_le_bytes());
    t[12..14].copy_from_slice(&1u16.to_le_bytes());
    t[14..16].copy_from_slice(&1u16.to_le_bytes());
    t[16..24].copy_from_slice(&0x8100u64.to_le_bytes());
    t[24..28].copy_from_slice(&2u32.to_le_bytes());
    assert!(w.mem.write(0x9000, &t));
    w.put_desc(TX, 0, 0x9000, 32, 4, 0); // INDIRECT
    w.publish(TX, 0);
    // used_event = 0 so the first used entry crosses it
    assert!(
        w.mem
            .write(q_avail(TX) + 4 + 2 * u64::from(QSIZE), &0u16.to_le_bytes())
    );
    w.kick(TX);
    assert_eq!(w.dev.device().output(), b"abcd");
    assert_eq!(w.irqs, [w.msg(2)]);
}

#[test]
fn the_same_transport_serves_the_entropy_device() {
    fn counter(buf: &mut [u8]) {
        for (i, b) in buf.iter_mut().enumerate() {
            *b = i as u8 + 1;
        }
    }
    let mut w = World::new(EntropyDevice::new(counter as fn(&mut [u8]), QSIZE));
    w.enumerate(0x1044);
    assert_eq!(w.cfg_read(0x08, 4) >> 8, 0xff_00_00, "default class");
    w.enable_msix();
    assert_eq!(w.caps.msix_size, 2, "config + one queue");
    w.bring_up(F_VERSION_1, 1);
    w.put_desc(0, 0, 0x8000, 16, DESC_F_WRITE, 0);
    w.publish(0, 0);
    w.kick(0);
    assert_eq!(w.take_used(0), Some((0, 16)));
    assert_eq!(w.mem_bytes(0x8000, 4), [1, 2, 3, 4]);
    assert_eq!(w.irqs, [w.msg(1)]);
}

#[test]
fn bar_decoding_stops_when_memory_space_is_disabled() {
    let mut w = console_world();
    w.cfg_write(0x04, 2, 0x0000);
    let mut h = Handler {
        dev: &mut w.dev,
        mem: &mut w.mem,
    };
    let mut b = [0u8; 4];
    assert!(!w.bus.bar_read(Space::Memory, BAR_BASE, &mut b, &mut h));
}

#[test]
fn queue_events_are_reported_to_the_caller() {
    let mut w = console_world();
    w.bring_up(F_VERSION_1, 2);
    w.put_desc(TX, 0, 0x8000, 0, 0, 0);
    w.publish(TX, 0);
    let at = w.caps.notify + u64::from(w.queue_notify_off[TX]) * w.caps.notify_mult;
    let ev = w.dev.bar_write(at, 2, TX as u64, &mut w.mem);
    assert_eq!(ev, PciEvent::QueueNotify(1));
    // 1-byte and 8-byte notifications are not 16-bit writes
    assert_eq!(w.dev.bar_write(at, 1, 1, &mut w.mem), PciEvent::Ignored);
}
