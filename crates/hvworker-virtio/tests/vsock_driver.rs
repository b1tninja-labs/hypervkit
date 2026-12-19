//! A test-only "driver" that finds a virtio-pci device the way Linux does and brings it up
//! (`virtio:virtio-1.4§3.1.1`, `virtio:virtio-1.4§4.1`), against a `PciBus` reached through configuration
//! mechanism #1 (ports 0xCF8/0xCFC) and a `VecMemory` guest. The PCI-level steps (BAR sizing, capability walk,
//! MSI-X programming) follow what the Linux PCI core and `virtio_pci_modern` do, from the author's knowledge of
//! the kernel: that part is unconfirmed, the kernel source is not in the catalogue.
#![allow(clippy::cast_possible_truncation, clippy::missing_panics_doc)]
#![allow(clippy::assert_is_empty, clippy::doc_markdown, clippy::unused_self)]

use hvworker_pci::{BarHandler, BarHit, MsixMessage, PciBus, Space};
use hvworker_virtio::mmio::{F_EVENT_IDX, F_INDIRECT_DESC, F_VERSION_1, status};
use hvworker_virtio::pci::{NO_VECTOR, VirtioPciDevice, cfg_type, common, layout};
use hvworker_virtio::queue::DESC_F_WRITE;
use hvworker_virtio::vsock::{self, CloseReason, ConnId, ConnState, VsockDevice, VsockHdr};
use hvworker_virtio::{GuestMemory, VecMemory, VirtioDevice};

const SLOT: u8 = 3;
const BAR_BASE: u64 = 0x1_8000_0000;
const QSIZE: u16 = 16;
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
            mem: VecMemory::new(0x40000),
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

const RX: usize = vsock::RXQ as usize;
const TX: usize = vsock::TXQ as usize;
const EV: usize = vsock::EVENTQ as usize;
const GCID: u64 = 3;
const GBUF: u32 = 4096;
const WANT: u64 = F_VERSION_1 | vsock::F_STREAM | vsock::F_NO_IMPLIED_STREAM;
const RXBUF: u32 = 4096;
const TX_AT: u64 = 0x20000;

type Pkt = (VsockHdr, Vec<u8>);

/// A guest header towards the host (`src_cid` the guest, `dst_cid` the host, stream type, 4096-byte buffer).
fn ghdr(op: u16, sp: u32, dp: u32) -> VsockHdr {
    VsockHdr {
        src_cid: GCID,
        dst_cid: vsock::HOST_CID,
        src_port: sp,
        dst_port: dp,
        ty: vsock::TYPE_STREAM,
        op,
        buf_alloc: GBUF,
        ..VsockHdr::default()
    }
}

/// The test "guest": a vsock driver over a [`World`].
struct G {
    w: World<VsockDevice>,
    tx_n: usize,
    rx_n: usize,
    ev_n: usize,
}

impl G {
    /// Enumerate, bring up with MSI-X (vector 0 config, 1 rx, 2 tx, 3 event) and give the device `rx` receive
    /// buffers of 4096 bytes.
    fn new(rx: usize) -> Self {
        let mut w = World::new(VsockDevice::new(QSIZE, GCID).unwrap());
        w.enumerate(0x1040 + vsock::DEVICE_ID as u16);
        w.enable_msix();
        w.bring_up(WANT, 3);
        let mut g = Self {
            w,
            tx_n: 0,
            rx_n: 0,
            ev_n: 0,
        };
        g.post_rx(rx);
        g
    }

    fn host(&mut self) -> &mut vsock::VsockBackend {
        self.w.dev.device_mut().backend_mut()
    }

    fn post_rx(&mut self, n: usize) {
        for _ in 0..n {
            let i = (self.rx_n % usize::from(QSIZE)) as u16;
            self.w.put_desc(
                RX,
                u64::from(i),
                0x10000 + u64::from(i) * 0x1000,
                RXBUF,
                DESC_F_WRITE,
                0,
            );
            self.w.publish(RX, i);
            self.rx_n += 1;
        }
    }

    /// Pump the device and take every packet it delivered, reposting each buffer afterwards.
    fn collect(&mut self) -> Vec<Pkt> {
        self.w.pump();
        let mut out = Vec::new();
        while let Some((id, len)) = self.w.take_used(RX) {
            let at = 0x10000 + u64::from(id) * 0x1000;
            let hdr = VsockHdr::parse(&self.w.mem_bytes(at, vsock::HDR_LEN).try_into().unwrap());
            assert_eq!(len as usize, vsock::HDR_LEN + hdr.len as usize);
            let data = self
                .w
                .mem_bytes(at + vsock::HDR_LEN as u64, hdr.len as usize);
            out.push((hdr, data));
            self.w
                .put_desc(RX, u64::from(id), at, RXBUF, DESC_F_WRITE, 0);
            self.w.publish(RX, id as u16);
        }
        out
    }

    /// Transmit one packet: header in one descriptor, payload in a second.
    fn tx(&mut self, mut hdr: VsockHdr, payload: &[u8]) {
        hdr.len = payload.len() as u32;
        let slot = (self.tx_n % 8) as u64;
        let at = TX_AT + slot * 0x1000;
        assert!(self.w.mem.write(at, &hdr.to_bytes()));
        let head = (slot * 2) as u16;
        if payload.is_empty() {
            self.w.put_desc(TX, u64::from(head), at, 44, 0, 0);
        } else {
            assert!(self.w.mem.write(at + 0x100, payload));
            self.w.put_desc(TX, u64::from(head), at, 44, 1, head + 1);
            self.w.put_desc(
                TX,
                u64::from(head) + 1,
                at + 0x100,
                payload.len() as u32,
                0,
                0,
            );
        }
        self.w.publish(TX, head);
        self.w.kick(TX);
        assert_eq!(self.w.take_used(TX), Some((u32::from(head), 0)));
        self.tx_n += 1;
    }

    /// Transmit and return what the device sent back as a consequence.
    fn tx_collect(&mut self, hdr: VsockHdr, payload: &[u8]) -> Vec<Pkt> {
        self.tx(hdr, payload);
        self.collect()
    }

    /// One raw single-descriptor transmit, for malformed packets.
    fn raw_tx(&mut self, bytes: &[u8], len: u32, write: bool) {
        assert!(self.w.mem.write(TX_AT, bytes));
        let flags = if write { DESC_F_WRITE } else { 0 };
        self.w.put_desc(TX, 0, TX_AT, len, flags, 0);
        self.w.publish(TX, 0);
        self.w.kick(TX);
    }

    fn needs_reset(&mut self) -> bool {
        self.w.get_status() & status::DEVICE_NEEDS_RESET != 0
    }

    /// Open a connection from guest port `gp` to host port `hp` (a listener must exist) and accept it.
    fn connect(&mut self, gp: u32, hp: u32) -> ConnId {
        let r = self.tx_collect(ghdr(vsock::OP_REQUEST, gp, hp), &[]);
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].0.op, vsock::OP_RESPONSE);
        self.host().accept(hp).unwrap()
    }

    /// A connection whose RESPONSE went out in a header-sized buffer (descriptor 0).
    fn connect_with_small_rx(&mut self) -> ConnId {
        self.tx(ghdr(vsock::OP_REQUEST, GUEST_PORT, HOST_PORT), &[]);
        self.w.put_desc(RX, 0, 0x10000, 44, DESC_F_WRITE, 0);
        self.w.publish(RX, 0);
        self.w.pump();
        assert!(!self.needs_reset(), "44 bytes carry a control packet");
        assert_eq!(self.w.take_used(RX), Some((0, 44)));
        self.host().accept(HOST_PORT).unwrap()
    }

    fn post_event(&mut self, len: u32) {
        let i = (self.ev_n % usize::from(QSIZE)) as u16;
        self.w.put_desc(
            EV,
            u64::from(i),
            0x30000 + u64::from(i) * 16,
            len,
            DESC_F_WRITE,
            0,
        );
        self.w.publish(EV, i);
        self.ev_n += 1;
        self.w.kick(EV);
    }

    fn take_event(&mut self) -> Option<u32> {
        let (id, len) = self.w.take_used(EV)?;
        assert_eq!(len, 4);
        let b = self.w.mem_bytes(0x30000 + u64::from(id) * 16, 4);
        Some(u32::from_le_bytes(b.try_into().unwrap()))
    }
}

fn ops(p: &[Pkt]) -> Vec<u16> {
    p.iter().map(|(h, _)| h.op).collect()
}

const HOST_PORT: u32 = 1234;
const GUEST_PORT: u32 = 5000;

#[test]
fn the_driver_finds_the_socket_device_and_reads_the_guest_cid() {
    let mut w = World::new(VsockDevice::new(QSIZE, GCID).unwrap());
    w.enumerate(0x1053);
    assert_eq!(w.caps.msix_size, 4, "config + rx, tx, event");
    assert_eq!(w.cfg_read(0x08, 4) >> 8, 0x07_80_00);
    w.set_status(0);
    w.set_status(status::ACKNOWLEDGE | status::DRIVER);
    assert_eq!(
        w.offered(),
        F_VERSION_1 | vsock::F_STREAM | vsock::F_NO_IMPLIED_STREAM | F_INDIRECT_DESC | F_EVENT_IDX,
        "SEQPACKET is not offered"
    );
    assert_eq!(w.c_read(common::NUM_QUEUES, 2), 3);
    w.bring_up(WANT, 3);
    let d = w.caps.device;
    let cid = w.bar_read(d, 4) | w.bar_read(d + 4, 4) << 32;
    assert_eq!(cid, GCID);
}

#[test]
fn a_guest_connects_to_a_host_listener_sends_data_both_ways_and_disconnects_cleanly() {
    let mut g = G::new(8);
    g.host().listen(HOST_PORT).unwrap();
    assert_eq!(
        g.host().listen(HOST_PORT).unwrap_err(),
        vsock::VsockError::PortInUse
    );

    // REQUEST, RESPONSE.
    let r = g.tx_collect(ghdr(vsock::OP_REQUEST, GUEST_PORT, HOST_PORT), &[]);
    assert_eq!(r.len(), 1);
    let h = r[0].0;
    assert_eq!(
        (h.op, h.ty, h.src_cid, h.dst_cid, h.src_port, h.dst_port),
        (
            vsock::OP_RESPONSE,
            vsock::TYPE_STREAM,
            2,
            GCID,
            HOST_PORT,
            GUEST_PORT
        )
    );
    assert_eq!((h.len, h.flags), (0, 0));
    assert_eq!((h.buf_alloc, h.fwd_cnt), (vsock::DEFAULT_BUF_ALLOC, 0));
    assert_eq!(
        g.w.irqs,
        [g.w.msg(2), g.w.msg(1)],
        "the tx buffer returns on vector 2, the RESPONSE arrives on rx vector 1"
    );
    let id = g.host().accept(HOST_PORT).expect("accept queue");
    assert_eq!(g.host().accept(HOST_PORT), None);
    assert_eq!(g.host().state(id), Some(ConnState::Established));
    let info = g.host().info(id).unwrap();
    assert_eq!((info.guest_port, info.host_port), (GUEST_PORT, HOST_PORT));
    assert_eq!(
        info.peer_free, GBUF,
        "the guest's REQUEST carried its credit"
    );

    // Guest to host.
    let r = g.tx_collect(ghdr(vsock::OP_RW, GUEST_PORT, HOST_PORT), b"hello");
    assert!(
        r.is_empty(),
        "no reply to data, no credit update for 5 bytes"
    );
    assert_eq!(g.host().recv(id).unwrap(), b"hello");
    assert_eq!(g.host().recv(id).unwrap(), b"");

    // Host to guest; the header carries the host's fwd_cnt (5 consumed).
    assert_eq!(g.host().send(id, b"world!").unwrap(), 6);
    let r = g.collect();
    assert_eq!(r.len(), 1);
    assert_eq!((r[0].0.op, r[0].0.len), (vsock::OP_RW, 6));
    assert_eq!(r[0].1, b"world!");
    assert_eq!(
        (r[0].0.buf_alloc, r[0].0.fwd_cnt),
        (vsock::DEFAULT_BUF_ALLOC, 5)
    );
    assert_eq!(g.host().info(id).unwrap().tx_cnt, 6);

    // Guest closes: SHUTDOWN(both), the host answers RST.
    let mut sh = ghdr(vsock::OP_SHUTDOWN, GUEST_PORT, HOST_PORT);
    sh.flags = vsock::SHUTDOWN_RECEIVE | vsock::SHUTDOWN_SEND;
    sh.fwd_cnt = 6;
    let r = g.tx_collect(sh, &[]);
    assert_eq!(ops(&r), [vsock::OP_RST]);
    assert_eq!((r[0].0.src_port, r[0].0.dst_port), (HOST_PORT, GUEST_PORT));
    let info = g.host().info(id).unwrap();
    assert_eq!(info.state, ConnState::Closed);
    assert_eq!(info.reason, Some(CloseReason::Shutdown));
    assert!(g.host().eof(id));
    assert_eq!(
        g.host().send(id, b"x").unwrap_err(),
        vsock::VsockError::Shutdown
    );
    g.host().close(id).unwrap();
    assert_eq!(g.host().state(id), None);
    assert!(
        g.collect().is_empty(),
        "closing a closed connection sends nothing"
    );

    // The tuple can be used again.
    let id2 = g.connect(GUEST_PORT, HOST_PORT);
    assert_ne!(id, id2);
}

#[test]
fn data_received_before_the_shutdown_is_still_readable() {
    let mut g = G::new(4);
    g.host().listen(HOST_PORT).unwrap();
    let id = g.connect(GUEST_PORT, HOST_PORT);
    g.tx(ghdr(vsock::OP_RW, GUEST_PORT, HOST_PORT), b"last words");
    // Half close first: the guest will send no more, but still receives.
    let mut sh = ghdr(vsock::OP_SHUTDOWN, GUEST_PORT, HOST_PORT);
    sh.flags = vsock::SHUTDOWN_SEND;
    assert!(g.tx_collect(sh, &[]).is_empty());
    let info = g.host().info(id).unwrap();
    assert!(info.peer_send_shutdown && !info.peer_receive_shutdown);
    assert_eq!(info.state, ConnState::Established);
    assert!(!g.host().eof(id), "data is still unread");
    assert_eq!(g.host().recv(id).unwrap(), b"last words");
    assert!(g.host().eof(id));
    assert_eq!(
        g.host().send(id, b"reply").unwrap(),
        5,
        "the other direction is open"
    );
    assert_eq!(ops(&g.collect()), [vsock::OP_RW]);
    // More data after the guest said it would send none is a protocol error.
    let r = g.tx_collect(ghdr(vsock::OP_RW, GUEST_PORT, HOST_PORT), b"x");
    assert_eq!(ops(&r), [vsock::OP_RST]);
    assert_eq!(
        g.host().info(id).unwrap().reason,
        Some(CloseReason::Protocol)
    );
}

#[test]
fn a_host_initiated_clean_disconnect_drains_then_shuts_down_and_ends_on_rst() {
    let mut g = G::new(8);
    g.host().listen(HOST_PORT).unwrap();
    let id = g.connect(GUEST_PORT, HOST_PORT);
    g.host().send(id, b"tail").unwrap();
    g.host().shutdown(id).unwrap();
    assert_eq!(g.host().state(id), Some(ConnState::Closing));
    assert_eq!(
        g.host().send(id, b"more").unwrap_err(),
        vsock::VsockError::Shutdown
    );
    let r = g.collect();
    assert_eq!(ops(&r), [vsock::OP_RW, vsock::OP_SHUTDOWN], "data first");
    assert_eq!(r[1].0.flags, vsock::SHUTDOWN_RECEIVE | vsock::SHUTDOWN_SEND);
    assert_eq!(
        g.host().state(id),
        Some(ConnState::Closing),
        "waits for the RST"
    );
    // The guest's reply.
    let r = g.tx_collect(ghdr(vsock::OP_RST, GUEST_PORT, HOST_PORT), &[]);
    assert!(r.is_empty(), "no RST in answer to an RST");
    let info = g.host().info(id).unwrap();
    assert_eq!(info.state, ConnState::Closed);
    assert_eq!(info.reason, Some(CloseReason::Shutdown));
}

#[test]
fn a_host_initiated_connect_reaches_a_guest_listener() {
    let mut g = G::new(8);
    assert_eq!(
        g.host().connect(GCID + 1, 7000).unwrap_err(),
        vsock::VsockError::NoRoute
    );
    let id = g.host().connect(GCID, 7000).unwrap();
    assert_eq!(g.host().state(id), Some(ConnState::Connecting));
    assert_eq!(
        g.host().send(id, b"early").unwrap_err(),
        vsock::VsockError::NotConnected
    );
    let r = g.collect();
    assert_eq!(r.len(), 1);
    let h = r[0].0;
    assert_eq!(
        (
            h.op,
            h.src_cid,
            h.dst_cid,
            h.dst_port,
            h.buf_alloc,
            h.fwd_cnt
        ),
        (
            vsock::OP_REQUEST,
            2,
            GCID,
            7000,
            vsock::DEFAULT_BUF_ALLOC,
            0
        )
    );
    let local = h.src_port;
    assert!(local >= vsock::EPHEMERAL_BASE);

    // The guest accepts.
    let r = g.tx_collect(ghdr(vsock::OP_RESPONSE, 7000, local), &[]);
    assert!(r.is_empty());
    assert_eq!(g.host().state(id), Some(ConnState::Established));
    g.host().send(id, b"ping").unwrap();
    let r = g.collect();
    assert_eq!(ops(&r), [vsock::OP_RW]);
    assert_eq!(r[0].1, b"ping");
    assert_eq!((r[0].0.src_port, r[0].0.dst_port), (local, 7000));
    g.tx(ghdr(vsock::OP_RW, 7000, local), b"pong");
    assert_eq!(g.host().recv(id).unwrap(), b"pong");

    // A second connect draws another local port.
    let id2 = g.host().connect(GCID, 7000).unwrap();
    let r = g.collect();
    assert_ne!(r[0].0.src_port, local);
    // The guest refuses the second one.
    let local2 = r[0].0.src_port;
    assert!(
        g.tx_collect(ghdr(vsock::OP_RST, 7000, local2), &[])
            .is_empty()
    );
    assert_eq!(
        g.host().info(id2).unwrap().reason,
        Some(CloseReason::Refused)
    );
    assert_eq!(g.host().state(id), Some(ConnState::Established));
}

#[test]
fn a_response_nobody_asked_for_is_answered_with_rst() {
    let mut g = G::new(4);
    let r = g.tx_collect(ghdr(vsock::OP_RESPONSE, 7000, 99), &[]);
    assert_eq!(ops(&r), [vsock::OP_RST]);
}

#[test]
fn the_host_stops_at_the_guests_credit_asks_once_and_resumes_on_credit_update() {
    let mut g = G::new(8);
    g.host().listen(HOST_PORT).unwrap();
    // The guest grants only 100 bytes.
    let mut req = ghdr(vsock::OP_REQUEST, GUEST_PORT, HOST_PORT);
    req.buf_alloc = 100;
    let r = g.tx_collect(req, &[]);
    assert_eq!(ops(&r), [vsock::OP_RESPONSE]);
    let id = g.host().accept(HOST_PORT).unwrap();

    let data: Vec<u8> = (0..250u32).map(|i| i as u8).collect();
    assert_eq!(g.host().send(id, &data).unwrap(), 250);
    let r = g.collect();
    assert_eq!(ops(&r), [vsock::OP_RW, vsock::OP_CREDIT_REQUEST]);
    assert_eq!(r[0].1, data[..100]);
    assert_eq!(g.host().info(id).unwrap().peer_free, 0);
    assert_eq!(g.host().info(id).unwrap().unsent, 150);
    assert!(g.collect().is_empty(), "the request is not repeated");
    assert!(g.collect().is_empty());

    // The guest consumed everything and says so: peer_free = 100 - (100 - 100).
    let mut up = ghdr(vsock::OP_CREDIT_UPDATE, GUEST_PORT, HOST_PORT);
    up.buf_alloc = 100;
    up.fwd_cnt = 100;
    let r = g.tx_collect(up, &[]);
    assert_eq!(ops(&r), [vsock::OP_RW, vsock::OP_CREDIT_REQUEST]);
    assert_eq!(r[0].1, data[100..200]);

    // It consumed 100 more: the last 50 bytes go out.
    up.fwd_cnt = 200;
    let r = g.tx_collect(up, &[]);
    assert_eq!(ops(&r), [vsock::OP_RW]);
    assert_eq!(r[0].1, data[200..]);
    let info = g.host().info(id).unwrap();
    assert_eq!((info.tx_cnt, info.unsent, info.peer_free), (250, 0, 50));
}

#[test]
fn the_host_never_sends_more_than_the_free_space_even_when_the_guest_shrinks_its_buffer() {
    let mut g = G::new(8);
    g.host().listen(HOST_PORT).unwrap();
    let id = g.connect(GUEST_PORT, HOST_PORT);
    g.host().send(id, &[1u8; 3000]).unwrap();
    assert_eq!(g.collect().len(), 1);
    let mut up = ghdr(vsock::OP_CREDIT_UPDATE, GUEST_PORT, HOST_PORT);
    up.buf_alloc = 1000; // less than what is in flight
    up.fwd_cnt = 0;
    g.tx(up, &[]);
    assert_eq!(g.host().info(id).unwrap().peer_free, 0);
    g.host().send(id, &[2u8; 10]).unwrap();
    assert_eq!(ops(&g.collect()), [vsock::OP_CREDIT_REQUEST]);
}

#[test]
fn the_host_refuses_to_be_overrun_and_advertises_freed_space() {
    let mut g = G::new(8);
    g.host().set_buf_alloc(100);
    g.host().listen(HOST_PORT).unwrap();
    let id = g.connect(GUEST_PORT, HOST_PORT);

    // Fill the buffer: the guest's view of the free space is now 0.
    assert!(
        g.tx_collect(ghdr(vsock::OP_RW, GUEST_PORT, HOST_PORT), &[7u8; 100])
            .is_empty()
    );
    assert_eq!(g.host().info(id).unwrap().readable, 100);

    // Consuming a little frees space the guest does not know of; it was stalled, so tell it at once.
    assert_eq!(g.host().recv_up_to(id, 10).unwrap().len(), 10);
    let r = g.collect();
    assert_eq!(ops(&r), [vsock::OP_CREDIT_UPDATE]);
    assert_eq!((r[0].0.buf_alloc, r[0].0.fwd_cnt), (100, 10));
    // Not a second time for the same bytes.
    assert!(g.collect().is_empty());

    // The guest refills to 100 in the host's buffer (90 held + 10 sent).
    g.tx(ghdr(vsock::OP_RW, GUEST_PORT, HOST_PORT), &[8u8; 10]);
    assert_eq!(g.host().info(id).unwrap().readable, 100);
    assert_eq!(g.host().recv_up_to(id, 20).unwrap().len(), 20);
    assert_eq!(
        ops(&g.collect()),
        [vsock::OP_CREDIT_UPDATE],
        "20 unannounced of 100 but the guest's view was full"
    );
    // 10 more consumed: the guest knows of 30, has room, and 10 of 100 is under the threshold.
    assert_eq!(g.host().recv_up_to(id, 10).unwrap().len(), 10);
    assert!(
        g.collect().is_empty(),
        "10 of 100 unannounced and the guest has room"
    );
    // CREDIT_REQUEST is always answered.
    let r = g.tx_collect(ghdr(vsock::OP_CREDIT_REQUEST, GUEST_PORT, HOST_PORT), &[]);
    assert_eq!(ops(&r), [vsock::OP_CREDIT_UPDATE]);
    assert_eq!(r[0].0.fwd_cnt, 40);

    // Overrun: 70 bytes are in the buffer (100 - 30 consumed), another 31 do not fit.
    assert_eq!(g.host().info(id).unwrap().readable, 70);
    assert!(
        g.tx_collect(ghdr(vsock::OP_RW, GUEST_PORT, HOST_PORT), &[1u8; 30])
            .is_empty()
    );
    let r = g.tx_collect(ghdr(vsock::OP_RW, GUEST_PORT, HOST_PORT), &[1u8; 1]);
    assert_eq!(ops(&r), [vsock::OP_RST]);
    let info = g.host().info(id).unwrap();
    assert_eq!(info.state, ConnState::Closed);
    assert_eq!(info.reason, Some(CloseReason::CreditViolation));
    assert_eq!(info.readable, 100, "what fitted before is kept");
}

#[test]
fn a_request_for_a_port_nobody_listens_on_gets_rst_and_so_does_other_unknown_traffic() {
    let mut g = G::new(8);
    g.host().listen(HOST_PORT).unwrap();
    let r = g.tx_collect(ghdr(vsock::OP_REQUEST, GUEST_PORT, 9), &[]);
    assert_eq!(r.len(), 1);
    let h = r[0].0;
    assert_eq!(
        (h.op, h.src_cid, h.dst_cid, h.src_port, h.dst_port, h.ty),
        (vsock::OP_RST, 2, GCID, 9, GUEST_PORT, vsock::TYPE_STREAM)
    );

    // Data, credit traffic and shutdown on a tuple that does not exist.
    for op in [
        vsock::OP_RW,
        vsock::OP_SHUTDOWN,
        vsock::OP_CREDIT_UPDATE,
        vsock::OP_CREDIT_REQUEST,
    ] {
        let r = g.tx_collect(ghdr(op, GUEST_PORT, HOST_PORT), &[]);
        assert_eq!(ops(&r), [vsock::OP_RST], "op {op}");
    }
    // An RST on an unknown tuple is never answered.
    assert!(
        g.tx_collect(ghdr(vsock::OP_RST, GUEST_PORT, HOST_PORT), &[])
            .is_empty()
    );

    // Unknown type values are answered with RST (`virtio:virtio-1.4§5.10.6.4.2`), seqpacket included.
    for ty in [0u16, 3, 0xffff, vsock::TYPE_SEQPACKET] {
        let mut h = ghdr(vsock::OP_REQUEST, GUEST_PORT, HOST_PORT);
        h.ty = ty;
        let r = g.tx_collect(h, &[]);
        assert_eq!(ops(&r), [vsock::OP_RST], "type {ty}");
        assert_eq!(r[0].0.ty, ty);
    }
    assert_eq!(g.host().accept(HOST_PORT), None);
    assert!(!g.needs_reset());
}

#[test]
fn a_duplicate_request_is_refused_without_disturbing_the_connection() {
    let mut g = G::new(8);
    g.host().listen(HOST_PORT).unwrap();
    let id = g.connect(GUEST_PORT, HOST_PORT);
    let r = g.tx_collect(ghdr(vsock::OP_REQUEST, GUEST_PORT, HOST_PORT), &[]);
    assert_eq!(ops(&r), [vsock::OP_RST]);
    assert_eq!(g.host().state(id), Some(ConnState::Established));
}

#[test]
fn an_unknown_operation_resets_the_connection() {
    for op in [vsock::OP_INVALID, 99] {
        let mut g = G::new(8);
        g.host().listen(HOST_PORT).unwrap();
        let id = g.connect(GUEST_PORT, HOST_PORT);
        let r = g.tx_collect(ghdr(op, GUEST_PORT, HOST_PORT), &[]);
        assert_eq!(ops(&r), [vsock::OP_RST]);
        assert_eq!(
            g.host().info(id).unwrap().reason,
            Some(CloseReason::Protocol)
        );
    }
}

#[test]
fn packets_for_another_cid_or_from_a_forged_source_are_dropped_and_counted() {
    let mut g = G::new(8);
    g.host().listen(HOST_PORT).unwrap();
    let mut h = ghdr(vsock::OP_REQUEST, GUEST_PORT, HOST_PORT);
    h.dst_cid = 5;
    assert!(g.tx_collect(h, &[]).is_empty());
    let mut h = ghdr(vsock::OP_REQUEST, GUEST_PORT, HOST_PORT);
    h.src_cid = 7;
    assert!(g.tx_collect(h, &[]).is_empty());
    assert_eq!(g.host().misaddressed(), 2);
    assert_eq!(g.host().accept(HOST_PORT), None);
    assert!(!g.needs_reset());
}

#[test]
fn the_accept_queue_is_bounded() {
    let mut g = G::new(16);
    g.host().listen(HOST_PORT).unwrap();
    for i in 0..vsock::MAX_BACKLOG as u32 {
        g.tx(ghdr(vsock::OP_REQUEST, 6000 + i, HOST_PORT), &[]);
        if i % 8 == 7 {
            assert_eq!(g.collect().len(), 8);
        }
    }
    let r = g.tx_collect(ghdr(vsock::OP_REQUEST, 9999, HOST_PORT), &[]);
    assert_eq!(ops(&r), [vsock::OP_RST], "insufficient resources");
    // Taking one makes room.
    assert!(g.host().accept(HOST_PORT).is_some());
    assert_eq!(
        ops(&g.tx_collect(ghdr(vsock::OP_REQUEST, 9999, HOST_PORT), &[])),
        [vsock::OP_RESPONSE]
    );
}

#[test]
fn large_host_data_is_split_to_fit_the_receive_buffers_and_waits_for_buffers() {
    let mut g = G::new(0);
    g.host().listen(HOST_PORT).unwrap();
    // No rx buffer yet: the RESPONSE is held.
    g.tx(ghdr(vsock::OP_REQUEST, GUEST_PORT, HOST_PORT), &[]);
    assert!(g.collect().is_empty());
    assert!(g.host().has_packet());
    g.post_rx(1);
    assert_eq!(ops(&g.collect()), [vsock::OP_RESPONSE]);
    let id = g.host().accept(HOST_PORT).unwrap();
    // The guest has room for everything.
    let mut up = ghdr(vsock::OP_CREDIT_UPDATE, GUEST_PORT, HOST_PORT);
    up.buf_alloc = 100_000;
    g.tx(up, &[]);
    let data: Vec<u8> = (0..9000u32).map(|i| (i % 251) as u8).collect();
    g.host().send(id, &data).unwrap();
    g.post_rx(2);
    let mut got = Vec::new();
    let r = g.collect();
    assert_eq!(r.len(), 3, "the recycled buffer and two new ones");
    for (h, d) in &r {
        assert_eq!(h.op, vsock::OP_RW);
        assert!(d.len() <= 4096 - vsock::HDR_LEN);
        got.extend_from_slice(d);
    }
    assert_eq!(r[0].1.len(), 4096 - vsock::HDR_LEN, "filled to the buffer");
    while got.len() < data.len() {
        let r = g.collect();
        assert!(!r.is_empty(), "the device keeps going on recycled buffers");
        for (_, d) in r {
            got.extend_from_slice(&d);
        }
    }
    assert_eq!(got, data);
}

#[test]
fn a_header_split_over_descriptors_and_trailing_slack_in_the_buffer_are_accepted() {
    let mut g = G::new(4);
    g.host().listen(HOST_PORT).unwrap();
    let id = g.connect(GUEST_PORT, HOST_PORT);
    let mut h = ghdr(vsock::OP_RW, GUEST_PORT, HOST_PORT);
    h.len = 3;
    let b = h.to_bytes();
    assert!(g.w.mem.write(TX_AT, &b[..20]));
    assert!(g.w.mem.write(TX_AT + 0x100, &b[20..]));
    assert!(g.w.mem.write(TX_AT + 0x200, b"abcXXXXXXXX")); // 11 bytes behind a len of 3
    g.w.put_desc(TX, 0, TX_AT, 20, 1, 1);
    g.w.put_desc(TX, 1, TX_AT + 0x100, 24, 1, 2);
    g.w.put_desc(TX, 2, TX_AT + 0x200, 11, 0, 0);
    g.w.publish(TX, 0);
    g.w.kick(TX);
    assert!(!g.needs_reset());
    assert_eq!(g.host().recv(id).unwrap(), b"abc");
}

#[test]
fn malformed_transmit_chains_set_needs_reset_and_are_not_processed() {
    let h = ghdr(vsock::OP_REQUEST, GUEST_PORT, HOST_PORT).to_bytes();

    // Shorter than the header.
    let mut g = G::new(4);
    g.host().listen(HOST_PORT).unwrap();
    g.raw_tx(&h[..43], 43, false);
    assert!(g.needs_reset());
    assert_eq!(g.host().accept(HOST_PORT), None);
    assert!(!g.host().has_packet());

    // A device-writable buffer in the tx queue.
    let mut g = G::new(4);
    g.host().listen(HOST_PORT).unwrap();
    g.raw_tx(&h, 44, true);
    assert!(g.needs_reset());
    assert_eq!(g.host().accept(HOST_PORT), None);

    // `len` claims more than the chain holds.
    let mut g = G::new(4);
    g.host().listen(HOST_PORT).unwrap();
    let mut bad = ghdr(vsock::OP_REQUEST, GUEST_PORT, HOST_PORT);
    bad.len = 1;
    g.raw_tx(&bad.to_bytes(), 44, false);
    assert!(g.needs_reset());
    assert_eq!(g.host().accept(HOST_PORT), None);

    // A chain longer than header plus the maximum payload.
    let mut g = G::new(4);
    let mut bad = ghdr(vsock::OP_RW, GUEST_PORT, HOST_PORT);
    bad.len = vsock::MAX_PAYLOAD as u32 + 1;
    let mut bytes = bad.to_bytes().to_vec();
    bytes.resize(vsock::HDR_LEN + vsock::MAX_PAYLOAD + 1, 0);
    g.raw_tx(&bytes, bytes.len() as u32, false);
    assert!(g.needs_reset());

    // A reserved upper CID bit.
    let mut g = G::new(4);
    let mut bad = ghdr(vsock::OP_REQUEST, GUEST_PORT, HOST_PORT);
    bad.src_cid = GCID | 1 << 40;
    g.raw_tx(&bad.to_bytes(), 44, false);
    assert!(g.needs_reset());

    // A good packet is not mistaken for any of these.
    let mut g = G::new(4);
    g.host().listen(HOST_PORT).unwrap();
    g.tx(ghdr(vsock::OP_REQUEST, GUEST_PORT, HOST_PORT), &[]);
    assert!(g.host().accept(HOST_PORT).is_some());
    assert!(!g.needs_reset());
}

#[test]
fn a_bad_receive_buffer_needs_a_reset() {
    // Readable buffer in the rx queue.
    let mut g = G::new(0);
    g.host().listen(HOST_PORT).unwrap();
    g.tx(ghdr(vsock::OP_REQUEST, GUEST_PORT, HOST_PORT), &[]);
    g.w.put_desc(RX, 0, 0x10000, 4096, 0, 0);
    g.w.publish(RX, 0);
    g.w.pump();
    assert!(g.needs_reset());

    // Shorter than the header.
    let mut g = G::new(0);
    g.host().listen(HOST_PORT).unwrap();
    g.tx(ghdr(vsock::OP_REQUEST, GUEST_PORT, HOST_PORT), &[]);
    g.w.put_desc(RX, 0, 0x10000, 43, DESC_F_WRITE, 0);
    g.w.publish(RX, 0);
    g.w.pump();
    assert!(g.needs_reset());

    // Exactly the header is fine for a control packet but leaves no room for payload.
    let mut g = G::new(0);
    g.host().listen(HOST_PORT).unwrap();
    let id = g.connect_with_small_rx();
    g.host().send(id, b"data").unwrap();
    g.w.put_desc(RX, 1, 0x11000, 44, DESC_F_WRITE, 0);
    g.w.publish(RX, 1);
    g.w.pump();
    assert!(g.needs_reset());
}

#[test]
fn a_transport_reset_event_resets_connections_but_keeps_listeners() {
    let mut g = G::new(8);
    g.host().listen(HOST_PORT).unwrap();
    let id = g.connect(GUEST_PORT, HOST_PORT);
    g.host().send(id, b"queued").unwrap();

    // The event waits for a buffer.
    g.w.dev.device_mut().transport_reset();
    assert_eq!(g.w.dev.device().pending_events(), 1);
    assert!(
        g.collect().is_empty(),
        "queued data and control packets are dropped"
    );
    assert_eq!(g.take_event(), None);
    g.w.irqs.clear();
    g.post_event(4);
    g.w.pump();
    g.w.collect();
    assert_eq!(g.take_event(), Some(vsock::EVENT_TRANSPORT_RESET));
    assert_eq!(g.w.dev.device().pending_events(), 0);
    assert_eq!(g.w.irqs, [g.w.msg(3)], "the event queue is on vector 3");

    let info = g.host().info(id).unwrap();
    assert_eq!(info.state, ConnState::Closed);
    assert_eq!(info.reason, Some(CloseReason::TransportReset));
    assert_eq!(
        g.host().send(id, b"x").unwrap_err(),
        vsock::VsockError::Shutdown
    );
    // A packet of the old connection is now unknown.
    assert_eq!(
        ops(&g.tx_collect(ghdr(vsock::OP_RW, GUEST_PORT, HOST_PORT), b"x")),
        [vsock::OP_RST]
    );
    // The listener survived.
    let id2 = g.connect(GUEST_PORT, HOST_PORT);
    assert_eq!(g.host().state(id2), Some(ConnState::Established));
}

#[test]
fn a_new_guest_cid_is_a_transport_reset_and_changes_the_configuration() {
    let mut g = G::new(8);
    g.host().listen(HOST_PORT).unwrap();
    let id = g.connect(GUEST_PORT, HOST_PORT);
    g.post_event(4);
    assert_eq!(
        g.w.dev.device_mut().set_guest_cid(2).unwrap_err(),
        vsock::VsockError::ReservedCid
    );
    g.w.dev.device_mut().set_guest_cid(9).unwrap();
    g.w.dev.config_changed();
    g.w.collect();
    g.w.pump();
    g.w.collect();
    assert_eq!(g.take_event(), Some(vsock::EVENT_TRANSPORT_RESET));
    let d = g.w.caps.device;
    assert_eq!(g.w.bar_read(d, 4), 9);
    assert_eq!(
        g.host().info(id).unwrap().reason,
        Some(CloseReason::TransportReset)
    );
    // The old CID is now somebody else's.
    g.tx(ghdr(vsock::OP_REQUEST, GUEST_PORT, HOST_PORT), &[]);
    assert_eq!(g.host().misaddressed(), 1);
    let mut h = ghdr(vsock::OP_REQUEST, GUEST_PORT, HOST_PORT);
    h.src_cid = 9;
    assert_eq!(ops(&g.tx_collect(h, &[])), [vsock::OP_RESPONSE]);
    assert_eq!(
        g.host().connect(3, 1).unwrap_err(),
        vsock::VsockError::NoRoute
    );
    assert!(g.host().connect(9, 1).is_ok());
}

#[test]
fn a_bad_event_buffer_needs_a_reset() {
    let mut g = G::new(2);
    g.w.dev.device_mut().transport_reset();
    g.post_event(2); // too small for le32 id
    assert!(g.needs_reset());
}

#[test]
fn a_driver_reset_drops_connections_and_events_but_not_listeners() {
    let mut g = G::new(8);
    g.host().listen(HOST_PORT).unwrap();
    let id = g.connect(GUEST_PORT, HOST_PORT);
    g.w.dev.device_mut().transport_reset();
    g.w.set_status(0);
    assert_eq!(g.w.dev.device().pending_events(), 0);
    assert_eq!(
        g.host().info(id).unwrap().reason,
        Some(CloseReason::TransportReset)
    );
    assert!(g.host().accept(HOST_PORT).is_none());
    assert_eq!(
        g.host().listen(HOST_PORT).unwrap_err(),
        vsock::VsockError::PortInUse
    );
}

#[test]
fn unlisten_makes_the_port_refuse_again() {
    let mut g = G::new(8);
    g.host().listen(HOST_PORT).unwrap();
    g.host().unlisten(HOST_PORT);
    assert_eq!(
        ops(&g.tx_collect(ghdr(vsock::OP_REQUEST, GUEST_PORT, HOST_PORT), &[])),
        [vsock::OP_RST]
    );
    g.host().listen(HOST_PORT).unwrap();
    assert_eq!(
        ops(&g.tx_collect(ghdr(vsock::OP_REQUEST, GUEST_PORT, HOST_PORT), &[])),
        [vsock::OP_RESPONSE]
    );
}

#[test]
fn closing_a_live_connection_sends_rst_and_forgets_it() {
    let mut g = G::new(8);
    g.host().listen(HOST_PORT).unwrap();
    let id = g.connect(GUEST_PORT, HOST_PORT);
    g.host().close(id).unwrap();
    let r = g.collect();
    assert_eq!(ops(&r), [vsock::OP_RST]);
    assert_eq!((r[0].0.src_port, r[0].0.dst_port), (HOST_PORT, GUEST_PORT));
    assert_eq!(
        g.host().close(id).unwrap_err(),
        vsock::VsockError::UnknownConn
    );
    assert_eq!(
        g.host().send(id, b"x").unwrap_err(),
        vsock::VsockError::UnknownConn
    );
    assert_eq!(
        g.host().recv(id).unwrap_err(),
        vsock::VsockError::UnknownConn
    );
}

#[test]
fn many_connections_share_the_receive_queue_fairly() {
    let mut g = G::new(16);
    g.host().listen(HOST_PORT).unwrap();
    let ids: Vec<ConnId> = (0..3)
        .map(|i| g.connect(GUEST_PORT + i, HOST_PORT))
        .collect();
    for (i, id) in ids.iter().enumerate() {
        let mut up = ghdr(vsock::OP_CREDIT_UPDATE, GUEST_PORT + i as u32, HOST_PORT);
        up.buf_alloc = 100_000;
        g.tx(up, &[]);
        g.host().send(*id, &[i as u8; 9000]).unwrap();
    }
    let mut per = [0usize; 3];
    let mut order = Vec::new();
    for _ in 0..8 {
        for (h, d) in g.collect() {
            if h.op == vsock::OP_RW {
                per[(h.dst_port - GUEST_PORT) as usize] += d.len();
                order.push(h.dst_port - GUEST_PORT);
            }
        }
    }
    assert_eq!(per, [9000; 3]);
    assert_eq!(
        &order[..6],
        [0, 1, 2, 0, 1, 2],
        "round robin, not one connection at a time"
    );
}
