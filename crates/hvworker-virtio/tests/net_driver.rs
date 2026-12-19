//! A test-only "driver" that finds a virtio-pci device the way Linux does and brings it up
//! (`virtio:virtio-1.4§3.1.1`, `virtio:virtio-1.4§4.1`), against a `PciBus` reached through configuration
//! mechanism #1 (ports 0xCF8/0xCFC) and a `VecMemory` guest. The PCI-level steps (BAR sizing, capability walk,
//! MSI-X programming) follow what the Linux PCI core and `virtio_pci_modern` do, from the author's knowledge of
//! the kernel: that part is unconfirmed, the kernel source is not in the catalogue.
#![allow(clippy::cast_possible_truncation, clippy::missing_panics_doc)]
#![allow(clippy::assert_is_empty, clippy::doc_markdown, clippy::unused_self)]

use hvworker_pci::{BarHandler, BarHit, MsixMessage, PciBus, Space};
use hvworker_virtio::mmio::{F_EVENT_IDX, F_INDIRECT_DESC, F_VERSION_1, status};
use hvworker_virtio::net::{self, EchoBackend, LoopbackBackend, NetDevice};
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

const RX: usize = net::RECEIVEQ as usize;
const TX: usize = net::TRANSMITQ as usize;
const MAC: [u8; 6] = [0x02, 0x00, 0x5e, 0x10, 0x20, 0x30];
const PEER: [u8; 6] = [0x02, 0x00, 0x5e, 0xaa, 0xbb, 0xcc];
const WANT: u64 = F_VERSION_1 | net::F_MAC | net::F_STATUS;

fn frame(dst: [u8; 6], src: [u8; 6], payload: &[u8]) -> Vec<u8> {
    let mut f = Vec::new();
    f.extend_from_slice(&dst);
    f.extend_from_slice(&src);
    f.extend_from_slice(&[0x08, 0x00]);
    f.extend_from_slice(payload);
    f
}

fn loop_world() -> World<NetDevice<LoopbackBackend>> {
    let mut w = World::new(NetDevice::new(QSIZE, MAC, LoopbackBackend::new()));
    w.enumerate(0x1041);
    w
}

fn echo_world() -> World<NetDevice<EchoBackend>> {
    let mut w = World::new(NetDevice::new(QSIZE, MAC, EchoBackend::new()));
    w.enumerate(0x1041);
    w
}

/// Give the device a writable receive buffer of `len` bytes at `at` as descriptor `i`.
fn give_rx<D: VirtioDevice>(w: &mut World<D>, i: u16, at: u64, len: u32) {
    w.put_desc(RX, u64::from(i), at, len, DESC_F_WRITE, 0);
    w.publish(RX, i);
}

/// Transmit `pkt` behind a zero header as one two-descriptor chain (header, then frame) starting at `i`.
fn send<D: VirtioDevice>(w: &mut World<D>, i: u16, hdr_at: u64, pkt_at: u64, pkt: &[u8]) {
    assert!(w.mem.write(hdr_at, &[0u8; net::HDR_LEN]));
    assert!(w.mem.write(pkt_at, pkt));
    w.put_desc(TX, u64::from(i), hdr_at, 12, 1, i + 1);
    w.put_desc(TX, u64::from(i) + 1, pkt_at, pkt.len() as u32, 0, 0);
    w.publish(TX, i);
    w.kick(TX);
}

#[test]
fn the_driver_finds_the_network_device_through_mechanism_1() {
    let mut w = loop_world();
    assert_eq!(w.caps.msix_size, 3, "config + two queues");
    assert_eq!(w.cfg_read(0x08, 4) >> 8, 0x02_00_00);
    w.set_status(0);
    w.set_status(status::ACKNOWLEDGE | status::DRIVER);
    assert_eq!(
        w.offered(),
        F_VERSION_1 | net::F_MAC | net::F_STATUS | F_INDIRECT_DESC | F_EVENT_IDX,
        "MRG_RXBUF, CTRL_VQ, MQ and offloads are not offered"
    );
    assert_eq!(w.c_read(common::NUM_QUEUES, 2), 2);
}

#[test]
fn mac_and_link_status_are_read_from_device_configuration() {
    let mut w = loop_world();
    w.enable_msix();
    w.bring_up(WANT, 2);
    let d = w.caps.device;
    let mut mac = [0u8; 6];
    for (i, b) in mac.iter_mut().enumerate() {
        *b = w.bar_read(d + i as u64, 1) as u8;
    }
    assert_eq!(mac, MAC);
    assert_eq!(w.bar_read(d + 6, 2), u64::from(net::S_LINK_UP));
    assert_eq!(w.bar_read(d + 8, 2), 1, "max_virtqueue_pairs");

    // Link down, then the configuration change interrupt on vector 0.
    w.dev.device_mut().set_link_up(false);
    w.dev.config_changed();
    w.collect();
    assert_eq!(w.bar_read(d + 6, 2), 0);
    assert_eq!(w.irqs, [w.msg(0)]);
}

#[test]
fn status_reads_zero_when_the_driver_did_not_accept_the_feature() {
    let mut w = loop_world();
    w.bring_up(F_VERSION_1 | net::F_MAC, 2);
    assert_eq!(w.bar_read(w.caps.device + 6, 2), 0);
}

#[test]
fn a_transmitted_frame_reaches_the_backend_without_its_header() {
    let mut w = echo_world();
    w.enable_msix();
    w.bring_up(WANT, 2);
    let f = frame(PEER, MAC, b"ping");
    send(&mut w, 0, 0x8000, 0x8100, &f);
    assert_eq!(w.dev.device().backend().seen(), [f]);
    assert_eq!(w.take_used(TX), Some((0, 0)));
    assert_eq!(w.irqs, [w.msg(2)], "transmitq is on vector 2");
    assert_eq!(w.dev.device().transmitted(), 1);
}

#[test]
fn header_and_frame_in_one_descriptor_work_too() {
    let mut w = loop_world();
    w.bring_up(WANT, 2);
    let f = frame(PEER, MAC, b"one buffer");
    let mut buf = vec![0u8; net::HDR_LEN];
    buf.extend_from_slice(&f);
    assert!(w.mem.write(0x8000, &buf));
    w.put_desc(TX, 0, 0x8000, buf.len() as u32, 0, 0);
    w.publish(TX, 0);
    w.kick(TX);
    assert_eq!(w.take_used(TX), Some((0, 0)));
    assert_eq!(w.dev.device().backend().pending(), 1);
}

#[test]
fn a_host_frame_gets_a_header_with_one_buffer_and_the_used_length() {
    let mut w = loop_world();
    w.enable_msix();
    w.bring_up(WANT, 2);
    give_rx(&mut w, 0, 0x9000, 1526);
    w.kick(RX);
    assert_eq!(w.take_used(RX), None, "nothing to deliver yet");
    let f = frame(MAC, PEER, b"hello guest");
    w.dev.device_mut().backend_mut().inject(f.clone());
    w.pump();
    assert_eq!(w.take_used(RX), Some((0, (net::HDR_LEN + f.len()) as u32)));
    let got = w.mem_bytes(0x9000, net::HDR_LEN + f.len());
    assert_eq!(&got[..10], &[0u8; 10], "flags, gso, lengths, csum all zero");
    assert_eq!(&got[10..12], &1u16.to_le_bytes(), "num_buffers is 1");
    assert_eq!(&got[12..], &f[..]);
    assert_eq!(w.irqs, [w.msg(1)], "receiveq is on vector 1");
}

#[test]
fn a_frame_may_spread_over_several_descriptors_of_one_buffer() {
    let mut w = loop_world();
    w.bring_up(WANT, 2);
    // Header split across the first two descriptors, frame across the second and third.
    w.put_desc(RX, 0, 0x9000, 5, DESC_F_WRITE | 1, 1);
    w.put_desc(RX, 1, 0xA000, 20, DESC_F_WRITE | 1, 2);
    w.put_desc(RX, 2, 0xB000, 100, DESC_F_WRITE, 0);
    w.publish(RX, 0);
    let f = frame(MAC, PEER, &[7u8; 30]);
    w.dev.device_mut().backend_mut().inject(f.clone());
    w.kick(RX);
    let total = (net::HDR_LEN + f.len()) as u32;
    assert_eq!(w.take_used(RX), Some((0, total)));
    let mut all = w.mem_bytes(0x9000, 5);
    all.extend(w.mem_bytes(0xA000, 20));
    all.extend(w.mem_bytes(0xB000, total as usize - 25));
    assert_eq!(&all[10..12], &1u16.to_le_bytes());
    assert_eq!(&all[12..], &f[..]);
}

#[test]
fn a_ping_like_exchange_comes_back_with_the_addresses_swapped() {
    let mut w = echo_world();
    w.enable_msix();
    w.bring_up(WANT, 2);
    give_rx(&mut w, 0, 0x9000, 1526);
    w.kick(RX);
    let f = frame(PEER, MAC, b"echo request");
    send(&mut w, 0, 0x8000, 0x8100, &f);
    w.pump();
    let (id, len) = w.take_used(RX).expect("the reply arrived");
    assert_eq!((id, len as usize), (0, net::HDR_LEN + f.len()));
    let reply = w.mem_bytes(0x9000 + 12, f.len());
    assert_eq!(&reply[..6], &MAC, "now addressed to the guest");
    assert_eq!(&reply[6..12], &PEER, "from the peer");
    assert_eq!(&reply[12..], &f[12..]);
}

#[test]
fn loopback_round_trip_returns_the_same_frame_in_order() {
    let mut w = loop_world();
    w.bring_up(WANT, 2);
    let a = frame(MAC, MAC, b"first");
    let b = frame(MAC, MAC, b"second frame");
    send(&mut w, 0, 0x8000, 0x8100, &a);
    send(&mut w, 2, 0x8200, 0x8300, &b);
    assert_eq!(w.dev.device().backend().pending(), 2);
    give_rx(&mut w, 0, 0x9000, 256);
    give_rx(&mut w, 1, 0xA000, 256);
    w.kick(RX);
    assert_eq!(w.take_used(RX), Some((0, (12 + a.len()) as u32)));
    assert_eq!(w.take_used(RX), Some((1, (12 + b.len()) as u32)));
    assert_eq!(w.mem_bytes(0x9000 + 12, a.len()), a);
    assert_eq!(w.mem_bytes(0xA000 + 12, b.len()), b);
    assert_eq!(
        (w.dev.device().transmitted(), w.dev.device().received()),
        (2, 2)
    );
}

#[test]
fn a_receive_buffer_too_small_drops_the_frame_and_returns_the_buffer_empty() {
    let mut w = loop_world();
    w.bring_up(WANT, 2);
    give_rx(&mut w, 0, 0x9000, 20);
    w.dev
        .device_mut()
        .backend_mut()
        .inject(frame(MAC, PEER, &[1u8; 40]));
    w.kick(RX);
    assert_eq!(w.take_used(RX), Some((0, 0)));
    assert_eq!(w.dev.device().dropped_rx(), 1);
    assert_eq!(w.get_status() & status::DEVICE_NEEDS_RESET, 0);
}

#[test]
fn a_runt_or_giant_host_frame_is_dropped_before_it_costs_a_buffer() {
    let mut w = loop_world();
    w.bring_up(WANT, 2);
    give_rx(&mut w, 0, 0x9000, 256);
    let b = w.dev.device_mut().backend_mut();
    b.inject(vec![0u8; 5]);
    b.inject(vec![0u8; net::MAX_FRAME + 1]);
    b.inject(frame(MAC, PEER, b"ok"));
    w.kick(RX);
    assert_eq!(w.dev.device().dropped_rx(), 2);
    assert_eq!(w.take_used(RX), Some((0, 12 + 16)));
}

#[test]
fn a_readable_buffer_in_the_receive_queue_needs_a_reset() {
    let mut w = loop_world();
    w.bring_up(WANT, 2);
    w.dev
        .device_mut()
        .backend_mut()
        .inject(frame(MAC, PEER, b"x"));
    w.put_desc(RX, 0, 0x9000, 256, 0, 0); // no WRITE flag
    w.publish(RX, 0);
    w.kick(RX);
    assert_ne!(w.get_status() & status::DEVICE_NEEDS_RESET, 0);
}

#[test]
fn a_writable_or_headerless_transmit_buffer_needs_a_reset() {
    let mut w = loop_world();
    w.bring_up(WANT, 2);
    w.put_desc(TX, 0, 0x8000, 64, DESC_F_WRITE, 0);
    w.publish(TX, 0);
    w.kick(TX);
    assert_ne!(w.get_status() & status::DEVICE_NEEDS_RESET, 0);
    assert_eq!(w.dev.device().backend().pending(), 0);

    let mut w = loop_world();
    w.bring_up(WANT, 2);
    w.put_desc(TX, 0, 0x8000, 8, 0, 0); // shorter than the header
    w.publish(TX, 0);
    w.kick(TX);
    assert_ne!(w.get_status() & status::DEVICE_NEEDS_RESET, 0);
    assert_eq!(w.dev.device().backend().pending(), 0);
}

#[test]
fn an_undersize_or_oversize_transmit_needs_a_reset_and_is_not_forwarded() {
    let mut w = loop_world();
    w.bring_up(WANT, 2);
    w.put_desc(
        TX,
        0,
        0x8000,
        (net::HDR_LEN + net::MIN_FRAME - 1) as u32,
        0,
        0,
    );
    w.publish(TX, 0);
    w.kick(TX);
    assert_ne!(w.get_status() & status::DEVICE_NEEDS_RESET, 0);
    assert_eq!(w.dev.device().backend().pending(), 0);
    assert_eq!(w.dev.device().transmitted(), 0);

    let mut w = loop_world();
    w.bring_up(WANT, 2);
    w.put_desc(
        TX,
        0,
        0x8000,
        (net::HDR_LEN + net::MAX_FRAME + 1) as u32,
        0,
        0,
    );
    w.publish(TX, 0);
    w.kick(TX);
    assert_ne!(w.get_status() & status::DEVICE_NEEDS_RESET, 0);
    assert_eq!(w.dev.device().backend().pending(), 0);
}

#[test]
fn reset_forgets_a_frame_held_for_a_missing_buffer() {
    let mut w = loop_world();
    w.bring_up(WANT, 2);
    w.dev
        .device_mut()
        .backend_mut()
        .inject(frame(MAC, PEER, b"stale"));
    w.kick(RX); // taken from the backend, no buffer: held
    w.negotiate(WANT); // reset and renegotiate
    w.setup_queue(RX, 1);
    w.setup_queue(TX, 2);
    w.driver_ok();
    give_rx(&mut w, 0, 0x9000, 256);
    w.avail_idx[RX] = 1;
    w.kick(RX);
    assert_eq!(w.take_used(RX), None);
}

// ---- review fixes: the virtio-net review (docs/ethernet-nic-plan.md, "virtio-net review fixes") ---------------

const NEXT: u16 = 1;
const INDIRECT: u16 = 4;

/// Write the 64-bit feature word as the driver does, both halves.
fn write_features<D: VirtioDevice>(w: &mut World<D>, f: u64) {
    for sel in 0..2u64 {
        w.c_write(common::DRIVER_FEATURE_SELECT, 4, sel);
        w.c_write(common::DRIVER_FEATURE, 4, (f >> (32 * sel)) & 0xffff_ffff);
    }
}

/// Reset, ACKNOWLEDGE, DRIVER: the state in which the driver may still write features.
fn start<D: VirtioDevice>(w: &mut World<D>) {
    w.set_status(0);
    w.set_status(status::ACKNOWLEDGE);
    w.set_status(status::ACKNOWLEDGE | status::DRIVER);
}

#[test]
fn config_does_not_show_a_feature_the_device_has_not_accepted_yet() {
    let mut w = loop_world();
    start(&mut w);
    write_features(&mut w, F_VERSION_1 | net::F_MAC | net::F_STATUS);
    let d = w.caps.device;
    assert_eq!(
        w.bar_read(d + 6, 2),
        0,
        "FEATURES_OK is not set: the feature bits are not settled"
    );
    w.set_status(status::ACKNOWLEDGE | status::DRIVER | status::FEATURES_OK);
    assert_eq!(w.bar_read(d + 6, 2), u64::from(net::S_LINK_UP));
}

#[test]
fn a_feature_set_the_device_refused_does_not_shape_the_configuration_either() {
    let mut w = loop_world();
    start(&mut w);
    // No VERSION_1: FEATURES_OK is refused.
    write_features(&mut w, net::F_MAC | net::F_STATUS);
    w.set_status(status::ACKNOWLEDGE | status::DRIVER | status::FEATURES_OK);
    assert_eq!(w.get_status() & status::FEATURES_OK, 0);
    assert_eq!(w.bar_read(w.caps.device + 6, 2), 0);
}

#[test]
fn a_queue_enabled_before_features_ok_is_built_from_the_features_the_device_accepted() {
    let mut w = loop_world();
    w.enable_msix();
    start(&mut w);
    // The driver offers EVENT_IDX, sets up and enables both queues, then drops EVENT_IDX before FEATURES_OK.
    write_features(&mut w, F_VERSION_1 | net::F_MAC | F_EVENT_IDX);
    w.map_config_vector(0);
    w.setup_queue(RX, 1);
    w.setup_queue(TX, 2);
    write_features(&mut w, F_VERSION_1 | net::F_MAC);
    w.set_status(status::ACKNOWLEDGE | status::DRIVER | status::FEATURES_OK);
    assert_ne!(w.get_status() & status::FEATURES_OK, 0);
    w.driver_ok();
    // With EVENT_IDX, used_event 100 would keep the device silent; without it the (zero) flags say "notify".
    let used_event = q_avail(TX) + 4 + 2 * u64::from(QSIZE);
    assert!(w.mem.write(used_event, &100u16.to_le_bytes()));
    send(&mut w, 0, 0x8000, 0x8100, &frame(PEER, MAC, b"ping"));
    assert_eq!(w.irqs, [w.msg(2)]);
    assert_eq!(
        w.mem_bytes(q_used(TX) + 4 + 8 * u64::from(QSIZE), 2),
        [0, 0],
        "no avail_event: the queue is not an EVENT_IDX queue"
    );
}

#[test]
fn features_written_after_features_ok_or_driver_ok_change_nothing() {
    let mut w = loop_world();
    w.enable_msix();
    w.bring_up(F_VERSION_1 | net::F_MAC, 2);
    let d = w.caps.device;
    // After DRIVER_OK the driver adds STATUS and EVENT_IDX anyway.
    w.c_write(common::DRIVER_FEATURE_SELECT, 4, 0);
    let before = w.c_read(common::DRIVER_FEATURE, 4);
    write_features(
        &mut w,
        F_VERSION_1 | net::F_MAC | net::F_STATUS | F_EVENT_IDX | F_INDIRECT_DESC,
    );
    w.c_write(common::DRIVER_FEATURE_SELECT, 4, 0);
    assert_eq!(w.c_read(common::DRIVER_FEATURE, 4), before);
    assert_eq!(w.bar_read(d + 6, 2), 0, "STATUS was never accepted");
    // The queue still decides on the available flags, not on used_event: suppressed by flag, quiet at once.
    assert!(w.mem.write(q_avail(TX), &1u16.to_le_bytes()));
    let used_event = q_avail(TX) + 4 + 2 * u64::from(QSIZE);
    assert!(w.mem.write(used_event, &0u16.to_le_bytes()));
    send(&mut w, 0, 0x8000, 0x8100, &frame(PEER, MAC, b"quiet"));
    assert_eq!(w.take_used(TX), Some((0, 0)));
    assert!(w.irqs.is_empty(), "{:?}", w.irqs);
    // An indirect head was not negotiated either.
    w.put_desc(TX, 2, 0x7000, 32, INDIRECT, 0);
    w.publish(TX, 2);
    w.kick(TX);
    assert_ne!(w.get_status() & status::DEVICE_NEEDS_RESET, 0);
}

#[test]
fn a_write_of_zero_to_queue_enable_is_ignored_and_counted() {
    let mut w = loop_world();
    w.bring_up(WANT, 2);
    assert_eq!(w.dev.queue_enable_zero_ignored(), 0);
    w.c_write(common::QUEUE_SELECT, 2, TX as u64);
    w.c_write(common::QUEUE_ENABLE, 2, 0);
    assert_eq!(w.c_read(common::QUEUE_ENABLE, 2), 1, "still enabled");
    w.c_write(common::QUEUE_SELECT, 2, RX as u64);
    w.c_write(common::QUEUE_ENABLE, 2, 2); // bit 0 clear: a zero in all but name
    assert_eq!(w.c_read(common::QUEUE_ENABLE, 2), 1);
    assert_eq!(w.dev.queue_enable_zero_ignored(), 2);
    // The queue still works.
    send(&mut w, 0, 0x8000, 0x8100, &frame(PEER, MAC, b"still here"));
    assert_eq!(w.take_used(TX), Some((0, 0)));
    assert_eq!(w.dev.device().transmitted(), 1);
    assert_eq!(w.get_status() & status::DEVICE_NEEDS_RESET, 0);
}

#[test]
fn a_reset_drops_the_frames_the_backend_was_holding_for_the_guest() {
    let mut w = loop_world();
    w.bring_up(WANT, 2);
    send(&mut w, 0, 0x8000, 0x8100, &frame(MAC, MAC, b"first"));
    send(&mut w, 2, 0x8200, 0x8300, &frame(MAC, MAC, b"second"));
    w.dev
        .device_mut()
        .backend_mut()
        .inject(frame(MAC, PEER, b"from the link"));
    assert_eq!(w.dev.device().backend().pending(), 3);
    w.negotiate(WANT); // reset, then a new session
    assert_eq!(w.dev.device().backend().pending(), 0);
    w.setup_queue(RX, 1);
    w.setup_queue(TX, 2);
    w.driver_ok();
    give_rx(&mut w, 0, 0x9000, 256);
    w.kick(RX);
    assert_eq!(w.take_used(RX), None, "nothing of the old session arrives");
}

#[test]
fn an_echo_peer_forgets_pending_replies_at_reset_but_keeps_the_record() {
    let mut w = echo_world();
    w.bring_up(WANT, 2);
    send(&mut w, 0, 0x8000, 0x8100, &frame(PEER, MAC, b"ping"));
    w.negotiate(WANT);
    w.setup_queue(RX, 1);
    w.setup_queue(TX, 2);
    w.driver_ok();
    give_rx(&mut w, 0, 0x9000, 256);
    w.kick(RX);
    assert_eq!(w.take_used(RX), None);
    assert_eq!(w.dev.device().backend().seen().len(), 1);
}

#[test]
fn a_guest_that_sends_without_end_cannot_grow_the_echo_peer() {
    let mut w = echo_world();
    w.bring_up(WANT, 2);
    let sent = net::MAX_BACKEND_QUEUE_FRAMES + 44;
    for i in 0..sent {
        let f = frame(PEER, MAC, &(i as u32).to_le_bytes());
        let head = (2 * (i % 4)) as u16;
        send(&mut w, head, 0x8000, 0x8100, &f);
        assert_eq!(w.take_used(TX), Some((u32::from(head), 0)));
    }
    let b = w.dev.device().backend();
    assert_eq!(b.seen().len(), net::MAX_SEEN_FRAMES);
    assert_eq!(b.seen_evicted(), (sent - net::MAX_SEEN_FRAMES) as u64);
    assert_eq!(w.dev.device().dropped_tx_backend(), 44);
    assert_eq!(w.dev.device().transmitted(), sent as u64);
    assert_eq!(w.get_status() & status::DEVICE_NEEDS_RESET, 0);
}

#[test]
fn frames_of_exactly_the_largest_and_smallest_size_go_through_in_both_directions() {
    // Guest to host.
    let mut w = loop_world();
    w.bring_up(WANT, 2);
    for (i, len) in [net::HDR_LEN + net::MAX_FRAME, net::HDR_LEN + net::MIN_FRAME]
        .into_iter()
        .enumerate()
    {
        w.put_desc(TX, i as u64, 0x8000, len as u32, 0, 0);
        w.publish(TX, i as u16);
        w.kick(TX);
        assert_eq!(w.take_used(TX), Some((i as u32, 0)), "{len}");
    }
    assert_eq!(w.get_status() & status::DEVICE_NEEDS_RESET, 0);
    assert_eq!(w.dev.device().transmitted(), 2);
    assert_eq!(w.dev.device().rejected_tx(), 0);

    // One byte over the largest, and one under the smallest: refused, counted, not forwarded.
    for len in [
        net::HDR_LEN + net::MAX_FRAME + 1,
        net::HDR_LEN + net::MIN_FRAME - 1,
    ] {
        let mut w = loop_world();
        w.bring_up(WANT, 2);
        w.put_desc(TX, 0, 0x8000, len as u32, 0, 0);
        w.publish(TX, 0);
        w.kick(TX);
        assert_ne!(w.get_status() & status::DEVICE_NEEDS_RESET, 0, "{len}");
        assert_eq!(w.dev.device().transmitted(), 0);
        assert_eq!(w.dev.device().rejected_tx(), 1);
        assert_eq!(w.dev.resets_requested(), 1);
    }

    // Host to guest: a buffer that fits the largest frame exactly takes it; the frame one byte longer is
    // dropped before it costs a buffer.
    let mut w = loop_world();
    w.bring_up(WANT, 2);
    give_rx(&mut w, 0, 0x8000, (net::HDR_LEN + net::MAX_FRAME) as u32);
    let b = w.dev.device_mut().backend_mut();
    b.inject(vec![0x11; net::MAX_FRAME + 1]);
    b.inject(vec![0x22; net::MAX_FRAME]);
    w.kick(RX);
    assert_eq!(w.dev.device().dropped_rx(), 1);
    assert_eq!(
        w.take_used(RX),
        Some((0, (net::HDR_LEN + net::MAX_FRAME) as u32))
    );
    assert_eq!(w.mem_bytes(0x8000 + 12, 1), [0x22]);
    assert_eq!(
        w.mem_bytes(0x8000 + 12 + net::MAX_FRAME as u64 - 1, 1),
        [0x22]
    );
    // The smallest frame in the smallest buffer; one byte less buffer drops it and returns the buffer empty.
    give_rx(&mut w, 1, 0x1A000, (net::HDR_LEN + net::MIN_FRAME) as u32);
    give_rx(
        &mut w,
        2,
        0x1B000,
        (net::HDR_LEN + net::MIN_FRAME - 1) as u32,
    );
    w.dev
        .device_mut()
        .backend_mut()
        .inject(vec![0x33; net::MIN_FRAME]);
    w.dev
        .device_mut()
        .backend_mut()
        .inject(vec![0x44; net::MIN_FRAME]);
    w.kick(RX);
    assert_eq!(
        w.take_used(RX),
        Some((1, (net::HDR_LEN + net::MIN_FRAME) as u32))
    );
    assert_eq!(w.take_used(RX), Some((2, 0)));
    assert_eq!(w.dev.device().dropped_rx(), 2);
    assert_eq!(w.get_status() & status::DEVICE_NEEDS_RESET, 0);
}

#[test]
fn a_transmit_header_split_across_three_descriptors_is_reassembled() {
    let mut w = echo_world();
    w.bring_up(WANT, 2);
    let f = frame(PEER, MAC, &[9u8; 20]);
    // 5 + 5 + 2 bytes of header, then 10 bytes of frame in the same descriptor as the last 2, the rest after.
    assert!(w.mem.write(0x8000, &[0u8; 5]));
    assert!(w.mem.write(0x8100, &[0u8; 5]));
    let mut third = vec![0u8; 2];
    third.extend_from_slice(&f[..10]);
    assert!(w.mem.write(0x8200, &third));
    assert!(w.mem.write(0x8300, &f[10..]));
    w.put_desc(TX, 0, 0x8000, 5, NEXT, 1);
    w.put_desc(TX, 1, 0x8100, 5, NEXT, 2);
    w.put_desc(TX, 2, 0x8200, third.len() as u32, NEXT, 3);
    w.put_desc(TX, 3, 0x8300, (f.len() - 10) as u32, 0, 0);
    w.publish(TX, 0);
    w.kick(TX);
    assert_eq!(w.take_used(TX), Some((0, 0)));
    assert_eq!(w.dev.device().backend().seen(), [f]);
    assert_eq!(w.get_status() & status::DEVICE_NEEDS_RESET, 0);
}

#[test]
fn a_receive_header_split_across_three_descriptors_is_filled_in_order() {
    let mut w = loop_world();
    w.bring_up(WANT, 2);
    w.put_desc(RX, 0, 0x9000, 5, DESC_F_WRITE | NEXT, 1);
    w.put_desc(RX, 1, 0xA000, 5, DESC_F_WRITE | NEXT, 2);
    w.put_desc(RX, 2, 0xB000, 100, DESC_F_WRITE, 0);
    w.publish(RX, 0);
    let f = frame(MAC, PEER, &[5u8; 30]);
    w.dev.device_mut().backend_mut().inject(f.clone());
    w.kick(RX);
    let total = (net::HDR_LEN + f.len()) as u32;
    assert_eq!(w.take_used(RX), Some((0, total)));
    let mut all = w.mem_bytes(0x9000, 5);
    all.extend(w.mem_bytes(0xA000, 5));
    all.extend(w.mem_bytes(0xB000, total as usize - 10));
    assert_eq!(&all[10..12], &1u16.to_le_bytes());
    assert_eq!(&all[12..], &f[..]);
}

#[test]
fn a_transmit_chain_that_is_one_indirect_descriptor_is_served() {
    let mut w = echo_world();
    w.bring_up(WANT | F_INDIRECT_DESC, 2);
    let f = frame(PEER, MAC, b"through a table");
    assert!(w.mem.write(0x8000, &[0u8; net::HDR_LEN]));
    assert!(w.mem.write(0x8100, &f));
    // The table: header (NEXT), frame.
    let mut table = [0u8; 32];
    table[0..8].copy_from_slice(&0x8000u64.to_le_bytes());
    table[8..12].copy_from_slice(&(net::HDR_LEN as u32).to_le_bytes());
    table[12..14].copy_from_slice(&NEXT.to_le_bytes());
    table[14..16].copy_from_slice(&1u16.to_le_bytes());
    table[16..24].copy_from_slice(&0x8100u64.to_le_bytes());
    table[24..28].copy_from_slice(&(f.len() as u32).to_le_bytes());
    assert!(w.mem.write(0x7000, &table));
    w.put_desc(TX, 0, 0x7000, 32, INDIRECT, 0);
    w.publish(TX, 0);
    w.kick(TX);
    assert_eq!(w.take_used(TX), Some((0, 0)));
    assert_eq!(w.dev.device().backend().seen(), [f]);
    assert_eq!(w.get_status() & status::DEVICE_NEEDS_RESET, 0);
}

#[test]
fn a_zero_length_first_descriptor_is_skipped_over_in_both_directions() {
    // Pinned as the current, lenient behaviour: the chain is read as one byte stream, so an empty descriptor
    // in front of the header costs nothing and is not an error.
    let mut w = echo_world();
    w.bring_up(WANT, 2);
    let f = frame(PEER, MAC, b"after an empty one");
    assert!(w.mem.write(0x8100, &[0u8; net::HDR_LEN]));
    assert!(w.mem.write(0x8200, &f));
    w.put_desc(TX, 0, 0x8000, 0, NEXT, 1);
    w.put_desc(TX, 1, 0x8100, net::HDR_LEN as u32, NEXT, 2);
    w.put_desc(TX, 2, 0x8200, f.len() as u32, 0, 0);
    w.publish(TX, 0);
    w.kick(TX);
    assert_eq!(w.take_used(TX), Some((0, 0)));
    assert_eq!(w.dev.device().backend().seen(), std::slice::from_ref(&f));

    w.put_desc(RX, 0, 0x9000, 0, DESC_F_WRITE | NEXT, 1);
    w.put_desc(RX, 1, 0xA000, 256, DESC_F_WRITE, 0);
    w.publish(RX, 0);
    w.kick(RX);
    w.pump();
    let total = (net::HDR_LEN + f.len()) as u32;
    assert_eq!(w.take_used(RX), Some((0, total)));
    assert_eq!(&w.mem_bytes(0xA000 + 12, f.len())[12..], &f[12..]);
    assert_eq!(w.get_status() & status::DEVICE_NEEDS_RESET, 0);
}

#[test]
fn counters_say_how_often_the_driver_was_refused_and_the_device_reset() {
    let mut w = loop_world();
    w.bring_up(WANT, 2);
    assert_eq!(
        (w.dev.device().rejected_tx(), w.dev.resets_requested()),
        (0, 0)
    );
    w.put_desc(TX, 0, 0x8000, 64, DESC_F_WRITE, 0);
    w.publish(TX, 0);
    w.kick(TX);
    assert_eq!(w.dev.device().rejected_tx(), 1);
    assert_eq!(w.dev.resets_requested(), 1);
}

/// A device that always has more to do for its first `left` service calls.
struct Greedy {
    left: u32,
}

impl VirtioDevice for Greedy {
    fn device_id(&self) -> u32 {
        1
    }
    fn device_features(&self) -> u64 {
        0
    }
    fn queue_max(&self) -> Vec<u16> {
        vec![QSIZE]
    }
    fn config(&self, _: u64) -> Vec<u8> {
        vec![0; 4]
    }
    fn service(
        &mut self,
        _: u16,
        _: &mut hvworker_virtio::Queue,
        _: &mut dyn GuestMemory,
    ) -> hvworker_virtio::Served {
        let more_work = self.left > 0;
        self.left = self.left.saturating_sub(1);
        hvworker_virtio::Served {
            more_work,
            ..hvworker_virtio::Served::default()
        }
    }
}

#[test]
fn the_transport_remembers_that_a_queue_stopped_at_its_budget_until_the_next_pump() {
    let mut w = World::new(Greedy { left: 2 });
    w.enumerate(0x1041);
    w.negotiate(F_VERSION_1);
    w.setup_queue(0, NO_VECTOR);
    w.driver_ok();
    assert!(!w.dev.more_work());
    w.kick(0);
    assert!(
        w.dev.more_work(),
        "the notification was served and left work"
    );
    w.pump();
    assert!(w.dev.more_work(), "still work after the pump");
    w.pump();
    assert!(!w.dev.more_work(), "the flag is recomputed by every pump");
}
