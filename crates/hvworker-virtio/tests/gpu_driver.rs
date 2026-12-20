//! Copied from `net_driver.rs` (the helper pattern, nothing shared), then adapted for the GPU device: a test-only
//! "driver" that finds a virtio-pci device the way Linux does and brings it up
//! (`virtio:virtio-1.4§3.1.1`, `virtio:virtio-1.4§4.1`), against a `PciBus` reached through configuration
//! mechanism #1 (ports 0xCF8/0xCFC) and a `VecMemory` guest. The PCI-level steps (BAR sizing, capability walk,
//! MSI-X programming) follow what the Linux PCI core and `virtio_pci_modern` do, from the author's knowledge of
//! the kernel: that part is unconfirmed, the kernel source is not in the catalogue.
#![allow(clippy::cast_possible_truncation, clippy::missing_panics_doc)]
#![allow(clippy::assert_is_empty, clippy::doc_markdown, clippy::unused_self)]
#![allow(clippy::many_single_char_names, clippy::too_many_lines)]
#![allow(dead_code)] // the copied harness has MSI-X helpers this device's tests do not use

use hvworker_pci::{BarHandler, BarHit, MsixMessage, PciBus, Space};
use hvworker_virtio::gpu::{self, GpuDevice};
use hvworker_virtio::mmio::{F_EVENT_IDX, F_INDIRECT_DESC, F_VERSION_1, status};
use hvworker_virtio::pci::{NO_VECTOR, VirtioPciDevice, cfg_type, common, layout};
use hvworker_virtio::queue::DESC_F_WRITE;
use hvworker_virtio::{GuestMemory, VecMemory, VirtioDevice};

const SLOT: u8 = 3;
const BAR_BASE: u64 = 0x1_8000_0000;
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
    qsize: u16,
}

impl<D: VirtioDevice> World<D> {
    fn new(d: D, qsize: u16, mem_len: usize) -> Self {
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
        let slot = u64::from(self.last_used[q] % self.qsize);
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
const CTRL: usize = gpu::CONTROLQ as usize;
const CUR: usize = gpu::CURSORQ as usize;
const WANT: u64 = F_VERSION_1;
const MEM_LEN: usize = 0x20_0000;
const REQ_AT: u64 = 0x10000;
const RESP_AT: u64 = 0x30000;
const RESP_LEN: u32 = 0x1000;
const BACK_AT: u64 = 0x40000;
const SLOT_REQ: u64 = 0x14000;
const SLOT_RESP: u64 = 0x31000;

fn le32(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().unwrap())
}
fn le64(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().unwrap())
}

fn world_with(qsize: u16, mem_len: usize) -> World<GpuDevice> {
    let mut w = World::new(GpuDevice::new(qsize, 1024, 768).unwrap(), qsize, mem_len);
    w.enumerate(0x1050);
    w.bring_up(WANT, 2);
    w
}

fn world() -> World<GpuDevice> {
    world_with(8, MEM_LEN)
}

// ---- request builders -------------------------------------------------------------------------------------------

fn hdr(ty: u32) -> Vec<u8> {
    let mut v = vec![0u8; gpu::HDR_LEN];
    v[0..4].copy_from_slice(&ty.to_le_bytes());
    v
}

fn fenced(mut r: Vec<u8>, fence_id: u64) -> Vec<u8> {
    r[4..8].copy_from_slice(&gpu::FLAG_FENCE.to_le_bytes());
    r[8..16].copy_from_slice(&fence_id.to_le_bytes());
    r
}

fn words(ty: u32, ws: &[u32]) -> Vec<u8> {
    let mut v = hdr(ty);
    for x in ws {
        v.extend_from_slice(&x.to_le_bytes());
    }
    v
}

fn display_info() -> Vec<u8> {
    hdr(gpu::CMD_GET_DISPLAY_INFO)
}
fn create(id: u32, fmt: u32, w: u32, h: u32) -> Vec<u8> {
    words(gpu::CMD_RESOURCE_CREATE_2D, &[id, fmt, w, h])
}
fn unref(id: u32) -> Vec<u8> {
    words(gpu::CMD_RESOURCE_UNREF, &[id, 0])
}
fn set_scanout(r: [u32; 4], scanout: u32, id: u32) -> Vec<u8> {
    words(gpu::CMD_SET_SCANOUT, &[r[0], r[1], r[2], r[3], scanout, id])
}
fn flush(r: [u32; 4], id: u32) -> Vec<u8> {
    words(gpu::CMD_RESOURCE_FLUSH, &[r[0], r[1], r[2], r[3], id, 0])
}
fn transfer(r: [u32; 4], offset: u64, id: u32) -> Vec<u8> {
    let mut v = words(gpu::CMD_TRANSFER_TO_HOST_2D, &r);
    v.extend_from_slice(&offset.to_le_bytes());
    v.extend_from_slice(&id.to_le_bytes());
    v.extend_from_slice(&0u32.to_le_bytes());
    v
}
fn attach_n(id: u32, nr_entries: u32, entries: &[(u64, u32)]) -> Vec<u8> {
    let mut v = words(gpu::CMD_RESOURCE_ATTACH_BACKING, &[id, nr_entries]);
    for (a, l) in entries {
        v.extend_from_slice(&a.to_le_bytes());
        v.extend_from_slice(&l.to_le_bytes());
        v.extend_from_slice(&0u32.to_le_bytes());
    }
    v
}
fn attach(id: u32, entries: &[(u64, u32)]) -> Vec<u8> {
    attach_n(id, entries.len() as u32, entries)
}
fn detach(id: u32) -> Vec<u8> {
    words(gpu::CMD_RESOURCE_DETACH_BACKING, &[id, 0])
}
fn cursor(ty: u32) -> Vec<u8> {
    words(ty, &[0, 10, 20, 0, 5, 1, 2, 0])
}

// ---- submitting -------------------------------------------------------------------------------------------------

/// One command alone on `q`: the request in a readable descriptor, a 4 KiB writable one for the response. Returns
/// the response bytes the device wrote (the used length).
fn submit_on(w: &mut World<GpuDevice>, q: usize, req: &[u8]) -> Vec<u8> {
    assert!(w.mem.write(REQ_AT, req));
    assert!(w.mem.write(RESP_AT, &[0xAA; RESP_LEN as usize]));
    w.put_desc(q, 0, REQ_AT, req.len() as u32, 1, 1);
    w.put_desc(q, 1, RESP_AT, RESP_LEN, DESC_F_WRITE, 0);
    w.publish(q, 0);
    w.kick(q);
    let (id, len) = w.take_used(q).expect("the command was answered");
    assert_eq!(id, 0);
    assert!(len <= RESP_LEN);
    let r = w.mem_bytes(RESP_AT, len as usize);
    let tail = w.mem_bytes(RESP_AT + u64::from(len), RESP_LEN as usize - len as usize);
    assert!(
        tail.iter().all(|&b| b == 0xAA),
        "nothing written past the used length"
    );
    r
}

fn submit(w: &mut World<GpuDevice>, req: &[u8]) -> Vec<u8> {
    submit_on(w, CTRL, req)
}

fn ty(r: &[u8]) -> u32 {
    assert!(r.len() >= gpu::HDR_LEN, "a response has its header");
    le32(r, 0)
}

/// Submit and expect the plain success response (a bare header).
fn ok(w: &mut World<GpuDevice>, req: &[u8]) {
    let r = submit(w, req);
    assert_eq!(ty(&r), gpu::RESP_OK_NODATA, "request {req:02x?}");
    assert_eq!(r.len(), gpu::HDR_LEN);
}

fn err(w: &mut World<GpuDevice>, req: &[u8], code: u32) {
    let r = submit(w, req);
    assert_eq!(ty(&r), code, "request {:02x?}", &req[..req.len().min(64)]);
    assert_eq!(r.len(), gpu::HDR_LEN, "an error is a bare header");
}

/// A `w` x `h` B8G8R8X8 pixel pattern: `[x, y, x + y, 0]`.
fn pattern(w: u32, h: u32) -> Vec<u8> {
    let mut v = Vec::new();
    for y in 0..h {
        for x in 0..w {
            v.extend_from_slice(&[x as u8, y as u8, (x + y) as u8, 0]);
        }
    }
    v
}

/// The usual bring-up of resource `id` (64 x 48, B8G8R8X8) with the pattern in guest memory at `BACK_AT` as one
/// entry, displayed on scanout 0, not yet transferred.
fn show(w: &mut World<GpuDevice>, id: u32) {
    ok(w, &create(id, gpu::FORMAT_B8G8R8X8, 64, 48));
    assert!(w.mem.write(BACK_AT, &pattern(64, 48)));
    ok(w, &attach(id, &[(BACK_AT, 64 * 48 * 4)]));
    ok(w, &set_scanout([0, 0, 64, 48], 0, id));
}

/// True when every pixel of a BGRA frame has zero blue, green and red (an X format shows alpha 0xff).
fn rgb_black(f: &[u8]) -> bool {
    f.chunks(4).all(|p| p[..3] == [0, 0, 0])
}

fn expected_frame() -> Vec<u8> {
    let mut v = Vec::new();
    for y in 0..48u32 {
        for x in 0..64u32 {
            v.extend_from_slice(&[x as u8, y as u8, (x + y) as u8, 0xff]);
        }
    }
    v
}

// ---- identity, features, configuration --------------------------------------------------------------------------

#[test]
fn the_driver_finds_the_gpu_and_sees_no_3d_edid_or_blob_feature() {
    let mut w = World::new(GpuDevice::new(8, 1024, 768).unwrap(), 8, MEM_LEN);
    w.enumerate(0x1050);
    assert_eq!(w.caps.msix_size, 3, "config + two queues");
    assert_eq!(w.cfg_read(0x08, 4) >> 8, 0x03_80_00, "display controller");
    w.set_status(0);
    w.set_status(status::ACKNOWLEDGE | status::DRIVER);
    assert_eq!(
        w.offered(),
        F_VERSION_1 | F_INDIRECT_DESC | F_EVENT_IDX,
        "none of VIRGL, EDID, UUID, BLOB, CONTEXT_INIT, BLOB_ALIGNMENT"
    );
    assert_eq!(w.offered() & 0x3f, 0);
}

#[test]
fn configuration_space_reports_one_scanout_no_capsets_and_the_display_event() {
    let mut w = world();
    let c = w.caps.device;
    assert_eq!(w.bar_read(c, 4), 0, "events_read");
    assert_eq!(w.bar_read(c + 4, 4), 0, "events_clear");
    assert_eq!(w.bar_read(c + 8, 4), 1, "num_scanouts");
    assert_eq!(w.bar_read(c + 12, 4), 0, "num_capsets");
    w.dev.device_mut().set_display_size(800, 600).unwrap();
    w.dev.config_changed();
    w.collect();
    assert_eq!(w.bar_read(c, 4), 1, "VIRTIO_GPU_EVENT_DISPLAY");
    w.bar_write(c + 4, 4, 1); // write-to-clear
    assert_eq!(w.bar_read(c, 4), 0);
    // events_read and num_scanouts are not writable.
    w.dev.device_mut().set_display_size(800, 600).unwrap();
    w.bar_write(c, 4, 0);
    w.bar_write(c + 8, 4, 7);
    assert_eq!(w.bar_read(c, 4), 1);
    assert_eq!(w.bar_read(c + 8, 4), 1);
    let info = submit(&mut w, &display_info());
    assert_eq!(le32(&info, 24 + 8), 800);
    assert_eq!(le32(&info, 24 + 12), 600);
}

#[test]
fn display_info_reports_scanout_zero_enabled_and_fifteen_empty_ones() {
    let mut w = world();
    let r = submit(&mut w, &display_info());
    assert_eq!(r.len(), gpu::DISPLAY_INFO_LEN);
    assert_eq!(ty(&r), gpu::RESP_OK_DISPLAY_INFO);
    let p = &r[24..];
    assert_eq!(
        [
            le32(p, 0),
            le32(p, 4),
            le32(p, 8),
            le32(p, 12),
            le32(p, 16),
            le32(p, 20)
        ],
        [0, 0, 1024, 768, 1, 0]
    );
    assert!(p[24..].iter().all(|&b| b == 0));
}

// ---- the happy path ---------------------------------------------------------------------------------------------

#[test]
fn create_attach_set_scanout_transfer_flush_and_read_the_pixels() {
    let mut w = world();
    show(&mut w, 7);
    let d = w.dev.device();
    assert_eq!(d.scanout_info().unwrap().0, 7);
    let (fw, fh, black) = d.scanout_frame().unwrap();
    assert_eq!((fw, fh), (64, 48));
    assert!(black.iter().all(|&b| b == 0), "black until the first flush");
    // A flush before the transfer shows the host resource, which is still zero.
    ok(&mut w, &flush([0, 0, 64, 48], 7));
    assert!(rgb_black(&w.dev.device().scanout_frame().unwrap().2));
    ok(&mut w, &transfer([0, 0, 64, 48], 0, 7));
    assert!(
        rgb_black(&w.dev.device().scanout_frame().unwrap().2),
        "a transfer alone does not reach the screen"
    );
    ok(&mut w, &flush([0, 0, 64, 48], 7));
    let d = w.dev.device_mut();
    assert_eq!(d.scanout_frame().unwrap().2, expected_frame());
    assert_eq!(d.frame_serial(), 2);
    let full = gpu::Rect {
        x: 0,
        y: 0,
        width: 64,
        height: 48,
    };
    assert_eq!(d.take_damage(), vec![full; 2]);
    assert!(d.take_damage().is_empty(), "taken");
    assert_eq!(d.stats().errors, 0);
    assert_eq!(d.stats().commands, 6);
}

#[test]
fn a_backing_scattered_over_several_entries_is_read_in_order() {
    let mut w = world();
    ok(&mut w, &create(1, gpu::FORMAT_B8G8R8X8, 64, 48));
    let pat = pattern(64, 48);
    // Three entries of unequal size, out of address order, one boundary in the middle of a row.
    let cuts = [0usize, 1000, 5000, pat.len()];
    let homes = [BACK_AT + 0x20000, BACK_AT, BACK_AT + 0x10000];
    let mut entries = Vec::new();
    for i in 0..3 {
        assert!(w.mem.write(homes[i], &pat[cuts[i]..cuts[i + 1]]));
        entries.push((homes[i], (cuts[i + 1] - cuts[i]) as u32));
    }
    ok(&mut w, &attach(1, &entries));
    ok(&mut w, &set_scanout([0, 0, 64, 48], 0, 1));
    ok(&mut w, &transfer([0, 0, 64, 48], 0, 1));
    ok(&mut w, &flush([0, 0, 64, 48], 1));
    assert_eq!(w.dev.device().scanout_frame().unwrap().2, expected_frame());
}

#[test]
fn a_partial_update_changes_only_its_rectangle_and_reports_it_as_damage() {
    let mut w = world();
    show(&mut w, 1);
    ok(&mut w, &transfer([0, 0, 64, 48], 0, 1));
    ok(&mut w, &flush([0, 0, 64, 48], 1));
    w.dev.device_mut().take_damage();
    // The guest changes the pixel (11, 12) and one outside the rectangle it will transfer, (40, 40).
    let px = |x: u64, y: u64| BACK_AT + (y * 64 + x) * 4;
    assert!(w.mem.write(px(11, 12), &[1, 2, 3, 4]));
    assert!(w.mem.write(px(40, 40), &[9, 9, 9, 9]));
    // offset = the first pixel of the rectangle in the backing.
    ok(&mut w, &transfer([10, 10, 4, 4], (10 * 64 + 10) * 4, 1));
    ok(&mut w, &flush([10, 10, 4, 4], 1));
    let d = w.dev.device_mut();
    let f = d.scanout_frame().unwrap().2;
    let at = |x: usize, y: usize| &f[(y * 64 + x) * 4..(y * 64 + x) * 4 + 4];
    assert_eq!(at(11, 12), [1, 2, 3, 0xff]);
    assert_eq!(at(40, 40), [40, 40, 80, 0xff], "not transferred: unchanged");
    assert_eq!(at(10, 10), [10, 10, 20, 0xff]);
    assert_eq!(
        d.take_damage(),
        vec![gpu::Rect {
            x: 10,
            y: 10,
            width: 4,
            height: 4
        }]
    );
}

#[test]
fn a_scanout_that_shows_a_part_of_the_resource_gets_a_frame_of_that_size() {
    let mut w = world();
    ok(&mut w, &create(1, gpu::FORMAT_B8G8R8A8, 64, 48));
    assert!(w.mem.write(BACK_AT, &pattern(64, 48)));
    ok(&mut w, &attach(1, &[(BACK_AT, 64 * 48 * 4)]));
    ok(&mut w, &set_scanout([16, 8, 32, 24], 0, 1));
    ok(&mut w, &transfer([0, 0, 64, 48], 0, 1));
    ok(&mut w, &flush([0, 0, 20, 10], 1));
    let d = w.dev.device_mut();
    let (fw, fh, f) = d.scanout_frame().unwrap();
    assert_eq!((fw, fh, f.len()), (32, 24, 32 * 24 * 4));
    // The flush rectangle (0,0,20,10) meets the scanout rectangle in (16,8,4,2).
    assert_eq!(
        d.take_damage(),
        vec![gpu::Rect {
            x: 0,
            y: 0,
            width: 4,
            height: 2
        }]
    );
    let at = |x: usize, y: usize| f[(y * 32 + x) * 4..(y * 32 + x) * 4 + 4].to_vec();
    assert_eq!(
        at(0, 0),
        [16, 8, 24, 0xff],
        "alpha is forced opaque in an A format too (review fix: it used to come from the guest, here 0)"
    );
    assert_eq!(at(3, 1), [19, 9, 28, 0xff]);
    assert_eq!(
        at(4, 0),
        [0, 0, 0, 0],
        "outside the flushed part: still black"
    );
    assert_eq!(at(0, 2), [0, 0, 0, 0]);
    // A flush that misses the scanout rectangle changes nothing and reports nothing.
    ok(&mut w, &flush([0, 30, 8, 8], 1));
    assert!(w.dev.device_mut().take_damage().is_empty());
}

#[test]
fn every_listed_format_is_accepted_and_displayed_as_bgra() {
    // The frame is opaque for every format: an A format's alpha (here 40) is not carried (review fix).
    let formats = [
        (
            gpu::FORMAT_B8G8R8A8,
            [10u8, 20, 30, 40],
            [10u8, 20, 30, 0xff],
        ),
        (gpu::FORMAT_B8G8R8X8, [10, 20, 30, 40], [10, 20, 30, 0xff]),
        (gpu::FORMAT_A8R8G8B8, [10, 20, 30, 40], [40, 30, 20, 0xff]),
        (gpu::FORMAT_X8R8G8B8, [10, 20, 30, 40], [40, 30, 20, 0xff]),
        (gpu::FORMAT_R8G8B8A8, [10, 20, 30, 40], [30, 20, 10, 0xff]),
        (gpu::FORMAT_X8B8G8R8, [10, 20, 30, 40], [20, 30, 40, 0xff]),
        (gpu::FORMAT_A8B8G8R8, [10, 20, 30, 40], [20, 30, 40, 0xff]),
        (gpu::FORMAT_R8G8B8X8, [10, 20, 30, 40], [30, 20, 10, 0xff]),
    ];
    for (fmt, px, want) in formats {
        let mut w = world();
        ok(&mut w, &create(1, fmt, 2, 1));
        assert!(w.mem.write(BACK_AT, &px));
        assert!(w.mem.write(BACK_AT + 4, &px));
        ok(&mut w, &attach(1, &[(BACK_AT, 8)]));
        ok(&mut w, &set_scanout([0, 0, 2, 1], 0, 1));
        ok(&mut w, &transfer([0, 0, 2, 1], 0, 1));
        ok(&mut w, &flush([0, 0, 2, 1], 1));
        let f = w.dev.device().scanout_frame().unwrap().2;
        assert_eq!(&f[..4], want, "format {fmt}");
        assert_eq!(&f[4..], want, "format {fmt}, second pixel");
    }
}

#[test]
fn a_fence_is_echoed_in_every_kind_of_response() {
    let mut w = world();
    let r = submit(
        &mut w,
        &fenced(create(1, gpu::FORMAT_B8G8R8X8, 8, 8), 0x1122_3344_5566_7788),
    );
    assert_eq!(ty(&r), gpu::RESP_OK_NODATA);
    assert_eq!(le32(&r, 4) & gpu::FLAG_FENCE, gpu::FLAG_FENCE);
    assert_eq!(le64(&r, 8), 0x1122_3344_5566_7788);
    let r = submit(&mut w, &fenced(create(0, gpu::FORMAT_B8G8R8X8, 8, 8), 42));
    assert_eq!(ty(&r), gpu::RESP_ERR_INVALID_RESOURCE_ID);
    assert_eq!((le32(&r, 4), le64(&r, 8)), (gpu::FLAG_FENCE, 42));
    let r = submit(&mut w, &fenced(display_info(), 43));
    assert_eq!(ty(&r), gpu::RESP_OK_DISPLAY_INFO);
    assert_eq!((le32(&r, 4), le64(&r, 8)), (gpu::FLAG_FENCE, 43));
    let r = submit(&mut w, &fenced(hdr(0x0200), 44));
    assert_eq!(ty(&r), gpu::RESP_ERR_UNSPEC);
    assert_eq!(le64(&r, 8), 44);
    // No fence flag, no fence in the response (the id in the request is not copied).
    let mut q = display_info();
    q[8..16].copy_from_slice(&99u64.to_le_bytes());
    let r = submit(&mut w, &q);
    assert_eq!((le32(&r, 4), le64(&r, 8)), (0, 0));
    assert_eq!(w.dev.device().stats().fences_echoed, 4);
}

#[test]
fn cursor_commands_are_accepted_ignored_and_counted_on_the_cursor_queue_only() {
    let mut w = world();
    let r = submit_on(&mut w, CUR, &cursor(gpu::CMD_UPDATE_CURSOR));
    assert_eq!(ty(&r), gpu::RESP_OK_NODATA);
    let r = submit_on(&mut w, CUR, &cursor(gpu::CMD_MOVE_CURSOR));
    assert_eq!(ty(&r), gpu::RESP_OK_NODATA);
    let r = submit_on(&mut w, CUR, &cursor(gpu::CMD_MOVE_CURSOR)[..40]);
    assert_eq!(ty(&r), gpu::RESP_ERR_INVALID_PARAMETER, "short");
    let r = submit_on(&mut w, CUR, &display_info());
    assert_eq!(
        ty(&r),
        gpu::RESP_ERR_UNSPEC,
        "a control command on the cursor queue"
    );
    let r = submit_on(&mut w, CUR, &fenced(cursor(gpu::CMD_UPDATE_CURSOR), 5));
    assert_eq!(le64(&r, 8), 5);
    let r = submit(&mut w, &cursor(gpu::CMD_UPDATE_CURSOR));
    assert_eq!(
        ty(&r),
        gpu::RESP_ERR_UNSPEC,
        "a cursor command on the control queue"
    );
    let s = *w.dev.device().stats();
    assert_eq!((s.cursor_updates, s.cursor_moves), (2, 1));
    assert_eq!(s.short_requests, 1);
    assert_eq!(s.unsupported, 2);
    assert_eq!(w.dev.device().resource_count(), 0, "no state kept");
}

// ---- every error response ---------------------------------------------------------------------------------------

#[test]
fn unknown_and_unoffered_commands_get_err_unspec_and_change_nothing() {
    let mut w = world();
    for t in [
        0u32,
        0x0108,
        0x0109,
        0x010a,
        0x010b,
        0x010c,
        0x010d,
        0x010e,
        0x0200,
        0x0201,
        0x0207,
        0x0209,
        0x0300,
        0x0301,
        0x1100,
        0x1200,
        0xffff_ffff,
    ] {
        err(&mut w, &hdr(t), gpu::RESP_ERR_UNSPEC);
        err(
            &mut w,
            &words(t, &[1, 2, 3, 4, 5, 6, 7, 8, 9]),
            gpu::RESP_ERR_UNSPEC,
        );
    }
    let s = w.dev.device().stats();
    assert_eq!(s.unsupported, 34);
    assert_eq!(s.errors, 34);
    assert_eq!(w.dev.device().resource_count(), 0);
}

#[test]
fn a_request_shorter_than_its_structure_is_invalid_parameter_for_every_command() {
    let mut w = world();
    // Resource 1 exists, so an attach is refused for its length and not for its id.
    ok(&mut w, &create(1, 2, 8, 8));
    for full in [
        create(1, 2, 8, 8),
        unref(1),
        set_scanout([0, 0, 1, 1], 0, 1),
        flush([0, 0, 1, 1], 1),
        transfer([0, 0, 1, 1], 0, 1),
        attach(1, &[(BACK_AT, 16)]),
        detach(1),
    ] {
        // The header alone, and one byte short of the whole.
        err(
            &mut w,
            &full[..gpu::HDR_LEN],
            gpu::RESP_ERR_INVALID_PARAMETER,
        );
        err(
            &mut w,
            &full[..full.len() - 1],
            gpu::RESP_ERR_INVALID_PARAMETER,
        );
    }
    assert_eq!(w.dev.device().stats().short_requests, 14);
    assert_eq!(w.dev.device().resource_count(), 1);
}

#[test]
fn create_refuses_every_bad_value_and_allocates_nothing() {
    let mut w = world();
    let b = gpu::FORMAT_B8G8R8X8;
    err(
        &mut w,
        &create(0, b, 8, 8),
        gpu::RESP_ERR_INVALID_RESOURCE_ID,
    );
    for f in [0u32, 5, 66, 69, 120, 135, 0xffff_ffff] {
        err(&mut w, &create(1, f, 8, 8), gpu::RESP_ERR_INVALID_PARAMETER);
    }
    for (x, y) in [
        (0, 8),
        (8, 0),
        (0, 0),
        (1921, 8),
        (8, 1201),
        (1921, 1201),
        (u32::MAX, u32::MAX),
        (65536, 65536), // the product wraps 32 bits to 0
        (1 << 31, 2),
        (0x4000_0001, 1),
        (u32::MAX, 1),
        (1, u32::MAX),
    ] {
        err(&mut w, &create(1, b, x, y), gpu::RESP_ERR_INVALID_PARAMETER);
    }
    let s = *w.dev.device().stats();
    assert_eq!((s.bad_resource_id, s.bad_format, s.bad_size), (1, 7, 12));
    assert_eq!(w.dev.device().resource_count(), 0);
    assert_eq!(w.dev.device().total_bytes(), 0);
    // The largest size is accepted.
    ok(&mut w, &create(1, b, 1920, 1200));
    assert_eq!(w.dev.device().total_bytes(), 1920 * 1200 * 4);
    err(
        &mut w,
        &create(1, b, 8, 8),
        gpu::RESP_ERR_INVALID_RESOURCE_ID,
    );
    assert_eq!(w.dev.device().stats().resource_exists, 1);
}

#[test]
fn the_ninth_resource_and_the_total_byte_cap_are_out_of_memory() {
    let mut w = world();
    let b = gpu::FORMAT_B8G8R8X8;
    for id in 1..=8 {
        ok(&mut w, &create(id, b, 16, 16));
    }
    err(&mut w, &create(9, b, 16, 16), gpu::RESP_ERR_OUT_OF_MEMORY);
    assert_eq!(w.dev.device().stats().too_many_resources, 1);
    ok(&mut w, &unref(3));
    ok(&mut w, &create(9, b, 16, 16));
    assert_eq!(w.dev.device().resource_count(), 8);

    let mut w = world();
    ok(&mut w, &create(1, b, 1920, 1200)); // 9,216,000 of 16,777,216
    err(
        &mut w,
        &create(2, b, 1920, 1200),
        gpu::RESP_ERR_OUT_OF_MEMORY,
    );
    err(
        &mut w,
        &create(2, b, 1920, 1000),
        gpu::RESP_ERR_OUT_OF_MEMORY,
    ); // 16,896,000 in all
    assert_eq!(w.dev.device().stats().over_memory_cap, 2);
    assert_eq!(w.dev.device().resource_count(), 1);
    ok(&mut w, &create(2, b, 1920, 984)); // 7,557,120: 16,773,120 in all, under the cap
    assert!(w.dev.device().total_bytes() <= gpu::MAX_TOTAL_BYTES);
    ok(&mut w, &create(3, b, 32, 32)); // 4,096 more reaches 16 MiB exactly
    err(&mut w, &create(4, b, 1, 1), gpu::RESP_ERR_OUT_OF_MEMORY); // 4 bytes past it
    ok(&mut w, &unref(1));
    ok(&mut w, &create(5, b, 1920, 1200));
}

#[test]
fn attach_refuses_every_bad_value_and_keeps_no_backing() {
    let mut w = world();
    let b = gpu::FORMAT_B8G8R8X8;
    ok(&mut w, &create(1, b, 64, 48));
    err(
        &mut w,
        &attach(0, &[(BACK_AT, 16)]),
        gpu::RESP_ERR_INVALID_RESOURCE_ID,
    );
    err(
        &mut w,
        &attach(2, &[(BACK_AT, 16)]),
        gpu::RESP_ERR_INVALID_RESOURCE_ID,
    );
    err(&mut w, &attach(1, &[]), gpu::RESP_ERR_INVALID_PARAMETER);
    // nr_entries says 2, one entry is there.
    err(
        &mut w,
        &attach_n(1, 2, &[(BACK_AT, 16)]),
        gpu::RESP_ERR_INVALID_PARAMETER,
    );
    // nr_entries far above what the request holds: the count is not used to allocate.
    err(
        &mut w,
        &attach_n(1, 4096, &[(BACK_AT, 16)]),
        gpu::RESP_ERR_INVALID_PARAMETER,
    );
    err(
        &mut w,
        &attach_n(1, 4097, &[(BACK_AT, 16)]),
        gpu::RESP_ERR_OUT_OF_MEMORY,
    );
    err(
        &mut w,
        &attach_n(1, u32::MAX, &[(BACK_AT, 16)]),
        gpu::RESP_ERR_OUT_OF_MEMORY,
    );
    err(
        &mut w,
        &attach(1, &[(BACK_AT, 0)]),
        gpu::RESP_ERR_INVALID_PARAMETER,
    );
    let ram = MEM_LEN as u64;
    for (a, l) in [
        (ram, 16),           // first byte outside
        (ram - 8, 16),       // last byte outside
        (ram - 1, 2),        // last byte outside by one
        (u64::MAX, 1 << 12), // wraps
        (u64::MAX - 1, 2),   // wraps by one
        (1 << 40, 4096),     // far outside
        (BACK_AT, u32::MAX), // 4 GiB from inside RAM to far outside
    ] {
        err(
            &mut w,
            &attach(1, &[(BACK_AT, 16), (a, l)]),
            gpu::RESP_ERR_INVALID_PARAMETER,
        );
    }
    // After all of those the resource still has no backing.
    err(&mut w, &transfer([0, 0, 1, 1], 0, 1), gpu::RESP_ERR_UNSPEC);
    assert_eq!(w.dev.device().stats().bad_backing_entry, 8);
    // A good attach, then a second one is refused and the first stays in force.
    assert!(w.mem.write(BACK_AT, &pattern(64, 48)));
    ok(&mut w, &attach(1, &[(BACK_AT, 64 * 48 * 4)]));
    err(
        &mut w,
        &attach(1, &[(BACK_AT + 0x1000, 16)]),
        gpu::RESP_ERR_UNSPEC,
    );
    assert_eq!(w.dev.device().stats().already_attached, 1);
    ok(&mut w, &set_scanout([0, 0, 64, 48], 0, 1));
    ok(&mut w, &transfer([0, 0, 64, 48], 0, 1));
    ok(&mut w, &flush([0, 0, 64, 48], 1));
    assert_eq!(w.dev.device().scanout_frame().unwrap().2, expected_frame());
}

#[test]
fn five_thousand_entries_are_refused_without_reading_them_all() {
    let mut w = world();
    ok(&mut w, &create(1, gpu::FORMAT_B8G8R8X8, 64, 48));
    let entries: Vec<(u64, u32)> = (0..5000).map(|_| (BACK_AT, 16)).collect();
    let req = attach(1, &entries);
    assert_eq!(req.len(), 32 + 16 * 5000);
    err(&mut w, &req, gpu::RESP_ERR_OUT_OF_MEMORY);
    let s = *w.dev.device().stats();
    assert_eq!(s.bad_entry_count, 1);
    assert_eq!(
        s.oversize_requests, 0,
        "the count, not the length, is the reason"
    );
    // Exactly the cap is accepted (a request of exactly 65,568 bytes).
    let entries: Vec<(u64, u32)> = (0..4096).map(|_| (BACK_AT, 16)).collect();
    assert_eq!(attach(1, &entries).len(), gpu::MAX_REQUEST_BYTES);
    ok(&mut w, &attach(1, &entries));
    // A huge request of another command is refused as oversize with the same cap.
    let mut big = display_info();
    big.resize(100_000, 0);
    err(&mut w, &big, gpu::RESP_ERR_INVALID_PARAMETER);
    assert_eq!(w.dev.device().stats().oversize_requests, 1);
}

#[test]
fn set_scanout_refuses_every_bad_value() {
    let mut w = world();
    show(&mut w, 1);
    for sid in [1u32, 2, 15, 16, u32::MAX] {
        err(
            &mut w,
            &set_scanout([0, 0, 64, 48], sid, 1),
            gpu::RESP_ERR_INVALID_SCANOUT_ID,
        );
        err(
            &mut w,
            &set_scanout([0, 0, 64, 48], sid, 0),
            gpu::RESP_ERR_INVALID_SCANOUT_ID,
        );
    }
    err(
        &mut w,
        &set_scanout([0, 0, 64, 48], 0, 2),
        gpu::RESP_ERR_INVALID_RESOURCE_ID,
    );
    for r in [
        [0, 0, 65, 48],
        [0, 0, 64, 49],
        [1, 0, 64, 48],
        [0, 1, 64, 48],
        [64, 0, 1, 1],
        [u32::MAX, 0, 2, 1],
        [0, u32::MAX, 1, 2],
        [1, 1, u32::MAX, u32::MAX],
        [0, 0, 0, 48],
        [0, 0, 64, 0],
        [0, 0, 0, 0],
    ] {
        err(
            &mut w,
            &set_scanout(r, 0, 1),
            gpu::RESP_ERR_INVALID_PARAMETER,
        );
    }
    assert_eq!(w.dev.device().stats().bad_scanout_id, 10);
    assert_eq!(w.dev.device().stats().bad_rect, 11);
    // The earlier scanout is still in force after every refusal.
    assert_eq!(w.dev.device().scanout_info().unwrap().0, 1);
    // Resource 0 disables it, whatever the rectangle says.
    ok(&mut w, &set_scanout([7, 7, 7, 7], 0, 0));
    assert!(w.dev.device().scanout_info().is_none());
    assert!(w.dev.device().scanout_frame().is_none());
}

#[test]
fn transfer_flush_and_detach_refuse_every_bad_value() {
    let mut w = world();
    show(&mut w, 1);
    let bad_rects = [
        [0, 0, 65, 48],
        [0, 0, 64, 49],
        [60, 0, 5, 1],
        [0, 47, 1, 2],
        [u32::MAX, 0, 2, 1],
        [0, 0, u32::MAX, u32::MAX],
        [u32::MAX, u32::MAX, u32::MAX, u32::MAX],
        [64, 48, 1, 1],
    ];
    for r in bad_rects {
        err(&mut w, &transfer(r, 0, 1), gpu::RESP_ERR_INVALID_PARAMETER);
        err(&mut w, &flush(r, 1), gpu::RESP_ERR_INVALID_PARAMETER);
    }
    for id in [0u32, 2, u32::MAX] {
        let dead = gpu::RESP_ERR_INVALID_RESOURCE_ID;
        err(&mut w, &transfer([0, 0, 1, 1], 0, id), dead);
        err(&mut w, &flush([0, 0, 1, 1], id), dead);
        err(&mut w, &detach(id), dead);
        err(&mut w, &unref(id), dead);
    }
    // offset and rows must lie inside the backing (exactly 64 * 48 * 4 bytes).
    let total = 64 * 48 * 4u64;
    for off in [
        1u64,
        64 * 4,
        total,
        total + 1,
        u64::MAX,
        u64::MAX - 100,
        1 << 63,
    ] {
        err(
            &mut w,
            &transfer([0, 0, 64, 48], off, 1),
            gpu::RESP_ERR_INVALID_PARAMETER,
        );
    }
    // One row at the very end of the backing: offset total - 255 reaches one byte past it, total - 256 fits.
    err(
        &mut w,
        &transfer([0, 47, 64, 1], total - 255, 1),
        gpu::RESP_ERR_INVALID_PARAMETER,
    );
    ok(&mut w, &transfer([0, 47, 64, 1], total - 256, 1));
    // Zero-area rectangles are no-ops.
    ok(&mut w, &transfer([5, 5, 0, 9], 0, 1));
    ok(&mut w, &flush([5, 5, 9, 0], 1));
    // Detach: allowed twice (the second is counted), and a transfer after it has no backing.
    ok(&mut w, &detach(1));
    ok(&mut w, &detach(1));
    assert_eq!(w.dev.device().stats().detach_without_backing, 1);
    err(&mut w, &transfer([0, 0, 1, 1], 0, 1), gpu::RESP_ERR_UNSPEC);
    // ... and the resource can be given backing again.
    ok(&mut w, &attach(1, &[(BACK_AT, 64 * 48 * 4)]));
    ok(&mut w, &transfer([0, 0, 64, 48], 0, 1));
    let s = *w.dev.device().stats();
    assert_eq!(s.transfer_out_of_backing, 8);
    assert_eq!(s.no_backing, 1);
    assert_eq!(s.internal_errors, 0);
}

#[test]
fn flush_with_no_scanout_or_for_a_resource_not_shown_does_nothing() {
    let mut w = world();
    ok(&mut w, &create(1, gpu::FORMAT_B8G8R8X8, 8, 8));
    ok(&mut w, &flush([0, 0, 8, 8], 1));
    ok(&mut w, &create(2, gpu::FORMAT_B8G8R8X8, 8, 8));
    ok(&mut w, &set_scanout([0, 0, 8, 8], 0, 2));
    ok(&mut w, &flush([0, 0, 8, 8], 1));
    assert_eq!(w.dev.device().stats().flushes_not_displayed, 2);
    assert_eq!(w.dev.device().frame_serial(), 0);
    assert!(w.dev.device_mut().take_damage().is_empty());
}

#[test]
fn unref_while_the_scanout_shows_it_disables_the_scanout_and_the_id_is_dead() {
    let mut w = world();
    show(&mut w, 7);
    ok(&mut w, &transfer([0, 0, 64, 48], 0, 7));
    ok(&mut w, &flush([0, 0, 64, 48], 7));
    ok(&mut w, &unref(7));
    let d = w.dev.device_mut();
    assert!(d.scanout_info().is_none());
    assert!(d.scanout_frame().is_none());
    assert!(d.take_damage().is_empty());
    assert_eq!((d.resource_count(), d.total_bytes()), (0, 0));
    assert_eq!(d.stats().scanout_cleared_by_unref, 1);
    let dead = gpu::RESP_ERR_INVALID_RESOURCE_ID;
    err(&mut w, &unref(7), dead);
    err(&mut w, &flush([0, 0, 1, 1], 7), dead);
    err(&mut w, &transfer([0, 0, 1, 1], 0, 7), dead);
    err(&mut w, &attach(7, &[(BACK_AT, 16)]), dead);
    err(&mut w, &detach(7), dead);
    err(&mut w, &set_scanout([0, 0, 1, 1], 0, 7), dead);
    // The same id can be created again and is a fresh, black, backing-less resource.
    ok(&mut w, &create(7, gpu::FORMAT_B8G8R8X8, 64, 48));
    err(&mut w, &transfer([0, 0, 1, 1], 0, 7), gpu::RESP_ERR_UNSPEC);
    ok(&mut w, &set_scanout([0, 0, 64, 48], 0, 7));
    assert!(
        w.dev
            .device()
            .scanout_frame()
            .unwrap()
            .2
            .iter()
            .all(|&b| b == 0)
    );
}

#[test]
fn unref_of_a_resource_other_than_the_displayed_one_leaves_the_scanout() {
    let mut w = world();
    show(&mut w, 1);
    ok(&mut w, &create(2, gpu::FORMAT_B8G8R8X8, 8, 8));
    ok(&mut w, &unref(2));
    assert_eq!(w.dev.device().scanout_info().unwrap().0, 1);
    assert_eq!(w.dev.device().stats().scanout_cleared_by_unref, 0);
}

// ---- descriptor layouts -----------------------------------------------------------------------------------------

/// Put `req` in readable pieces of the sizes `req_parts` and take the response in writable pieces of the sizes
/// `resp_parts`, as one chain starting at descriptor 0. Returns the response gathered from its pieces and the
/// used length.
fn submit_split(
    w: &mut World<GpuDevice>,
    q: usize,
    req: &[u8],
    req_parts: &[usize],
    resp_parts: &[u32],
) -> (Vec<u8>, u32) {
    assert_eq!(req_parts.iter().sum::<usize>(), req.len());
    assert!(w.mem.write(RESP_AT, &[0xAA; RESP_LEN as usize]));
    let n = req_parts.len() + resp_parts.len();
    let mut at = 0usize;
    for (i, len) in req_parts.iter().enumerate() {
        // Pieces are scattered, not adjacent: 0x100 apart.
        let a = REQ_AT + 0x100 * i as u64;
        assert!(w.mem.write(a, &req[at..at + len]));
        w.put_desc(q, i as u64, a, *len as u32, 1, i as u16 + 1);
        at += len;
    }
    let mut ra = RESP_AT;
    for (j, len) in resp_parts.iter().enumerate() {
        let i = req_parts.len() + j;
        let last = i + 1 == n;
        w.put_desc(
            q,
            i as u64,
            ra,
            *len,
            DESC_F_WRITE | u16::from(!last),
            if last { 0 } else { i as u16 + 1 },
        );
        ra += u64::from(*len) + 0x20; // gaps between the response pieces
    }
    w.publish(q, 0);
    w.kick(q);
    let (id, used) = w.take_used(q).expect("answered");
    assert_eq!(id, 0);
    // Gather the response from its pieces.
    let mut out = Vec::new();
    let mut ra = RESP_AT;
    let mut left = used;
    for len in resp_parts {
        let take = left.min(*len);
        out.extend(w.mem_bytes(ra, take as usize));
        left -= take;
        ra += u64::from(*len) + 0x20;
    }
    (out, used)
}

#[test]
fn a_header_split_over_three_descriptors_and_a_response_split_over_two_work() {
    let mut w = world();
    let req = create(5, gpu::FORMAT_B8G8R8X8, 32, 32);
    // 10 + 14 bytes of header (the split is inside the fence_id field), then the body in two more pieces.
    let (resp, used) = submit_split(&mut w, CTRL, &req, &[10, 14, 3, 13], &[7, 17]);
    assert_eq!(used, 24);
    assert_eq!(le32(&resp, 0), gpu::RESP_OK_NODATA);
    assert!(w.dev.device().has_resource(5));

    // Display info through a response of three pieces, the middle one tiny.
    let (resp, used) = submit_split(&mut w, CTRL, &display_info(), &[24], &[100, 1, 400]);
    assert_eq!(used as usize, gpu::DISPLAY_INFO_LEN);
    assert_eq!(le32(&resp, 0), gpu::RESP_OK_DISPLAY_INFO);
    assert_eq!(le32(&resp, 24 + 8), 1024);

    // An attach whose entry array is split across the entry boundary.
    let req = attach(5, &[(BACK_AT, 2048), (BACK_AT + 0x4000, 2048)]);
    let (resp, _) = submit_split(&mut w, CTRL, &req, &[32, 16, 8, 8], &[24]);
    assert_eq!(le32(&resp, 0), gpu::RESP_OK_NODATA);
    assert_eq!(w.dev.device().stats().errors, 0);
}

#[test]
fn a_chain_without_a_writable_buffer_cannot_be_answered_and_needs_a_reset() {
    let mut w = world();
    assert!(w.mem.write(REQ_AT, &create(1, 2, 8, 8)));
    w.put_desc(CTRL, 0, REQ_AT, 40, 0, 0);
    w.publish(CTRL, 0);
    w.kick(CTRL);
    assert_eq!(w.take_used(CTRL), Some((0, 0)), "returned, empty");
    assert_ne!(w.get_status() & status::DEVICE_NEEDS_RESET, 0);
    assert!(!w.dev.device().has_resource(1), "not executed");
    assert_eq!(w.dev.device().stats().no_response_buffer, 1);
}

#[test]
fn a_response_buffer_that_is_too_small_gets_an_error_header_or_nothing() {
    let mut w = world();
    // Display info (408 bytes) into 100: an ERR_UNSPEC header instead.
    let (resp, used) = submit_split(&mut w, CTRL, &display_info(), &[24], &[100]);
    assert_eq!((used, le32(&resp, 0)), (24, gpu::RESP_ERR_UNSPEC));
    // A 20-byte buffer cannot hold even a header: nothing is written, used is 0, and the device lives on.
    let (resp, used) = submit_split(&mut w, CTRL, &unref(1), &[32], &[20]);
    assert_eq!((used, resp.len()), (0, 0));
    assert_eq!(w.get_status() & status::DEVICE_NEEDS_RESET, 0);
    assert_eq!(w.dev.device().stats().response_too_small, 2);
    // A fence survives the downgrade.
    let (resp, used) = submit_split(&mut w, CTRL, &fenced(display_info(), 77), &[24], &[24]);
    assert_eq!(used, 24);
    assert_eq!(le32(&resp, 0), gpu::RESP_ERR_UNSPEC);
    assert_eq!(le64(&resp, 8), 77);
}

#[test]
fn a_request_with_no_readable_bytes_or_less_than_a_header_is_answered_not_executed() {
    let mut w = world();
    let (resp, used) = submit_split(&mut w, CTRL, &[0u8; 23], &[23], &[64]);
    assert_eq!(
        (used, le32(&resp, 0)),
        (24, gpu::RESP_ERR_INVALID_PARAMETER)
    );
    let (resp, used) = submit_split(&mut w, CTRL, &[], &[], &[64]);
    assert_eq!(
        (used, le32(&resp, 0)),
        (24, gpu::RESP_ERR_INVALID_PARAMETER)
    );
    assert_eq!(w.get_status() & status::DEVICE_NEEDS_RESET, 0);
    assert_eq!(w.dev.device().stats().short_requests, 2);
}

#[test]
fn a_chain_with_too_many_buffers_is_refused() {
    let mut w = world_with(128, MEM_LEN);
    let req = display_info();
    let mut parts = vec![1usize; 24];
    let (resp, _) = submit_split(&mut w, CTRL, &req, &parts, &[1024]);
    assert_eq!(le32(&resp, 0), gpu::RESP_OK_DISPLAY_INFO);
    // 24 + 39 readable + 1 writable = 64 buffers, the cap (zero-length pieces add nothing to read).
    parts.extend(std::iter::repeat_n(0usize, 39));
    let (resp, _) = submit_split(&mut w, CTRL, &req, &parts, &[1024]);
    assert_eq!(le32(&resp, 0), gpu::RESP_OK_DISPLAY_INFO);
    parts.push(0);
    let (resp, used) = submit_split(&mut w, CTRL, &req, &parts, &[1024]);
    assert_eq!(
        (used, le32(&resp, 0)),
        (24, gpu::RESP_ERR_INVALID_PARAMETER)
    );
    assert_eq!(w.dev.device().stats().chain_too_long, 1);
}

#[test]
fn a_request_in_an_unbacked_buffer_needs_a_reset() {
    let mut w = world();
    w.put_desc(CTRL, 0, MEM_LEN as u64, 32, 1, 1);
    w.put_desc(CTRL, 1, RESP_AT, 64, DESC_F_WRITE, 0);
    w.publish(CTRL, 0);
    w.kick(CTRL);
    assert!(w.take_used(CTRL).is_some());
    assert_ne!(w.get_status() & status::DEVICE_NEEDS_RESET, 0);
    assert_eq!(w.dev.device().stats().request_unreadable, 1);
}

// ---- bounded work -----------------------------------------------------------------------------------------------

/// Publish command `i` as its own two-descriptor chain (descriptors `2i`, `2i + 1`) without kicking.
fn queue_cmd(w: &mut World<GpuDevice>, q: usize, i: u64, req: &[u8], resp_len: u32) {
    let ra = SLOT_REQ + i * 0x100;
    assert!(w.mem.write(ra, req));
    w.put_desc(q, 2 * i, ra, req.len() as u32, 1, 2 * i as u16 + 1);
    w.put_desc(
        q,
        2 * i + 1,
        SLOT_RESP + i * 0x200,
        resp_len,
        DESC_F_WRITE,
        0,
    );
    w.publish(q, 2 * i as u16);
}

fn drain(w: &mut World<GpuDevice>, q: usize) -> usize {
    let mut n = 0;
    while w.take_used(q).is_some() {
        n += 1;
    }
    n
}

#[test]
fn a_service_call_takes_at_most_sixty_four_commands_and_the_pump_serves_the_rest() {
    let mut w = world_with(256, MEM_LEN);
    for i in 0..100 {
        queue_cmd(&mut w, CTRL, i, &display_info(), 512);
    }
    w.kick(CTRL);
    assert_eq!(drain(&mut w, CTRL), 64, "one call, 64 commands");
    assert!(w.dev.more_work());
    assert_eq!(w.dev.device().stats().calls_command_limited, 1);
    w.pump();
    assert_eq!(drain(&mut w, CTRL), 36);
    assert!(!w.dev.more_work());
    assert_eq!(w.dev.device().stats().commands, 100);
    // Exactly 64 is not "more work".
    for i in 0..64 {
        queue_cmd(&mut w, CTRL, i, &display_info(), 512);
    }
    w.kick(CTRL);
    assert_eq!(drain(&mut w, CTRL), 64);
    assert!(!w.dev.more_work());
    assert_eq!(w.dev.device().stats().calls_command_limited, 1);
}

#[test]
fn a_service_call_stops_after_about_one_resources_worth_of_copying() {
    let mem_len = 0x40000 + 9_300_000;
    let mut w = world_with(16, mem_len);
    let b = gpu::FORMAT_B8G8R8X8;
    ok(&mut w, &create(1, b, 1920, 1200));
    ok(&mut w, &attach(1, &[(BACK_AT, 1920 * 1200 * 4)]));
    let t = transfer([0, 0, 1920, 1200], 0, 1);
    for i in 0..3 {
        queue_cmd(&mut w, CTRL, i, &t, 64);
    }
    w.kick(CTRL);
    // 9,216,000 per transfer: two reach 18.4 MB, past 16 MiB (16,777,216), so the third waits.
    assert_eq!(drain(&mut w, CTRL), 2);
    assert!(w.dev.more_work());
    assert_eq!(w.dev.device().stats().calls_byte_limited, 1);
    assert_eq!(w.dev.device().stats().calls_command_limited, 0);
    w.pump();
    assert_eq!(drain(&mut w, CTRL), 1);
    assert!(!w.dev.more_work());
    assert_eq!(w.dev.device().stats().transfers, 3);
    assert_eq!(w.dev.device().stats().errors, 0);
}

/// Queue 64 maximal commands (`make(i)` is command `i`), kick once, and check the call stopped on the byte budget
/// after `served` of them, with the rest left for the pump (review fix: every kind of host work is counted, not just
/// transfers).
fn a_chain_of_64_stops_on_the_byte_budget(
    w: &mut World<GpuDevice>,
    served: usize,
    make: impl Fn(u64) -> Vec<u8>,
) {
    for i in 0..64 {
        queue_cmd(w, CTRL, i, &make(i), 64);
    }
    w.kick(CTRL);
    assert_eq!(
        drain(w, CTRL),
        served,
        "the call stopped on the byte budget"
    );
    assert!(w.dev.more_work());
    assert_eq!(w.dev.device().stats().calls_byte_limited, 1);
    assert_eq!(w.dev.device().stats().calls_command_limited, 0);
    // The rest is not lost: the pump serves it, a call at a time.
    let mut left = 64 - served;
    let mut rounds = 0;
    while w.dev.more_work() {
        w.pump();
        left -= drain(w, CTRL);
        rounds += 1;
        assert!(rounds < 64);
    }
    assert_eq!(left, 0);
}

#[test]
fn sixty_four_maximal_creates_are_stopped_by_the_byte_budget() {
    let mut w = world_with(256, MEM_LEN);
    let f = gpu::FORMAT_B8G8R8A8;
    // create, unref, create ...: each create zero-fills 9,216,000 bytes. The second passes 16 MiB: three commands.
    a_chain_of_64_stops_on_the_byte_budget(&mut w, 3, |i| {
        if i % 2 == 0 {
            create(1, f, 1920, 1200)
        } else {
            unref(1)
        }
    });
}

#[test]
fn sixty_four_maximal_set_scanouts_are_stopped_by_the_byte_budget() {
    let mut w = world_with(256, MEM_LEN);
    ok(&mut w, &create(1, gpu::FORMAT_B8G8R8A8, 1920, 1200));
    a_chain_of_64_stops_on_the_byte_budget(&mut w, 2, |_| set_scanout([0, 0, 1920, 1200], 0, 1));
}

#[test]
fn sixty_four_maximal_flushes_are_stopped_by_the_byte_budget() {
    let mut w = world_with(256, MEM_LEN);
    ok(&mut w, &create(1, gpu::FORMAT_B8G8R8A8, 1920, 1200));
    ok(&mut w, &set_scanout([0, 0, 1920, 1200], 0, 1));
    a_chain_of_64_stops_on_the_byte_budget(&mut w, 2, |_| flush([0, 0, 1920, 1200], 1));
}

#[test]
fn damage_is_bounded_and_the_overflow_is_merged_into_the_last_rectangle() {
    let mut w = world();
    show(&mut w, 1);
    ok(&mut w, &transfer([0, 0, 64, 48], 0, 1));
    for i in 0..70u32 {
        ok(&mut w, &flush([i % 60, 0, 2, 2], 1));
    }
    let d = w.dev.device_mut();
    let dm = d.take_damage();
    assert_eq!(dm.len(), gpu::MAX_DAMAGE_RECTS);
    assert_eq!(d.stats().damage_merged, 6);
    // Entry 63 is flush 63 (x = 3); flushes 64..=69 (x = 4..=9) merged into it.
    assert_eq!(
        dm[63],
        gpu::Rect {
            x: 3,
            y: 0,
            width: 8,
            height: 2
        }
    );
    assert_eq!(d.frame_serial(), 70);
}

// ---- reset ------------------------------------------------------------------------------------------------------

#[test]
fn a_device_reset_frees_every_resource_the_scanout_and_the_frame_but_keeps_the_counters() {
    let mut w = world();
    show(&mut w, 1);
    ok(&mut w, &create(2, gpu::FORMAT_B8G8R8A8, 100, 100));
    ok(&mut w, &transfer([0, 0, 64, 48], 0, 1));
    ok(&mut w, &flush([0, 0, 64, 48], 1));
    err(
        &mut w,
        &create(0, 1, 1, 1),
        gpu::RESP_ERR_INVALID_RESOURCE_ID,
    );
    w.dev.device_mut().set_display_size(640, 480).unwrap();
    let before = *w.dev.device().stats();
    w.set_status(0);
    let d = w.dev.device_mut();
    assert_eq!((d.resource_count(), d.total_bytes()), (0, 0));
    assert!(d.scanout_info().is_none() && d.scanout_frame().is_none());
    assert!(d.take_damage().is_empty());
    assert_eq!(d.events_read(), 0);
    let s = *d.stats();
    assert_eq!(s.resets, before.resets + 1);
    assert_eq!(s.commands, before.commands, "the record of the run stays");
    assert_eq!(s.bad_resource_id, 1);
    // A fresh session: ids are free again and nothing of the old backing survives.
    w.negotiate(WANT);
    w.setup_queue(CTRL, 1);
    w.setup_queue(CUR, 2);
    w.driver_ok();
    err(
        &mut w,
        &flush([0, 0, 1, 1], 1),
        gpu::RESP_ERR_INVALID_RESOURCE_ID,
    );
    ok(&mut w, &create(1, gpu::FORMAT_B8G8R8X8, 64, 48));
    err(&mut w, &transfer([0, 0, 1, 1], 0, 1), gpu::RESP_ERR_UNSPEC);
    let info = submit(&mut w, &display_info());
    assert_eq!(
        le32(&info, 24 + 8),
        640,
        "the host's preferred size outlives the reset"
    );
}

// ---- fixed-seed random command streams -----------------------------------------------------------------------------

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        // xorshift64*
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    fn pick<T: Copy>(&mut self, xs: &[T]) -> T {
        xs[self.below(xs.len() as u64) as usize]
    }
}

fn fuzz_u32(r: &mut Rng) -> u32 {
    match r.below(8) {
        0..=3 => r.pick(&[0u32, 1, 2, 3, 4, 7, 8, 9, 16, 32, 64, 65, 100]),
        4 => r.pick(&[1919u32, 1920, 1921, 1199, 1200, 1201, 4095, 4096, 4097]),
        5 => r.pick(&[
            0xffff_ffffu32,
            0x8000_0000,
            0x7fff_ffff,
            0x1_0000,
            0xffff,
            0x4000_0001,
        ]),
        _ => r.next() as u32,
    }
}

fn fuzz_u64(r: &mut Rng) -> u64 {
    match r.below(6) {
        0..=2 => r.pick(&[0u64, 1, 4, 16, 4096, 9216, 12288]),
        3 => r.pick(&[u64::MAX, u64::MAX - 1, 1 << 63, 1 << 32, 0xffff_ffff]),
        4 => r.below(0x40000),
        _ => r.next(),
    }
}

fn fuzz_addr(r: &mut Rng) -> u64 {
    match r.below(6) {
        0..=2 => BACK_AT + r.below(0x1000) * 16,
        3 => r.pick(&[
            0u64,
            0x1000,
            MEM_LEN as u64 - 1,
            MEM_LEN as u64,
            MEM_LEN as u64 - 16,
        ]),
        4 => r.pick(&[u64::MAX, u64::MAX - 7, 1 << 40]),
        _ => r.next(),
    }
}

fn fuzz_command(r: &mut Rng) -> (usize, Vec<u8>) {
    let tys = [
        gpu::CMD_GET_DISPLAY_INFO,
        gpu::CMD_RESOURCE_CREATE_2D,
        gpu::CMD_RESOURCE_CREATE_2D,
        gpu::CMD_RESOURCE_UNREF,
        gpu::CMD_SET_SCANOUT,
        gpu::CMD_SET_SCANOUT,
        gpu::CMD_RESOURCE_FLUSH,
        gpu::CMD_RESOURCE_FLUSH,
        gpu::CMD_TRANSFER_TO_HOST_2D,
        gpu::CMD_TRANSFER_TO_HOST_2D,
        gpu::CMD_RESOURCE_ATTACH_BACKING,
        gpu::CMD_RESOURCE_ATTACH_BACKING,
        gpu::CMD_RESOURCE_DETACH_BACKING,
        gpu::CMD_UPDATE_CURSOR,
        gpu::CMD_MOVE_CURSOR,
    ];
    let t = if r.below(12) == 0 {
        fuzz_u32(r)
    } else {
        r.pick(&tys)
    };
    let id = |r: &mut Rng| {
        if r.below(4) == 0 {
            fuzz_u32(r)
        } else {
            1 + r.below(10) as u32
        }
    };
    let fmt = |r: &mut Rng| {
        if r.below(4) == 0 {
            fuzz_u32(r)
        } else {
            r.pick(&[1u32, 2, 3, 4, 67, 68, 121, 134])
        }
    };
    let dim = |r: &mut Rng| {
        if r.below(3) == 0 {
            fuzz_u32(r)
        } else {
            1 + r.below(70) as u32
        }
    };
    let mut v = match t {
        gpu::CMD_RESOURCE_CREATE_2D => words(t, &[id(r), fmt(r), dim(r), dim(r)]),
        gpu::CMD_RESOURCE_UNREF | gpu::CMD_RESOURCE_DETACH_BACKING => words(t, &[id(r), 0]),
        gpu::CMD_SET_SCANOUT => {
            let sid = if r.below(5) == 0 { fuzz_u32(r) } else { 0 };
            words(
                t,
                &[
                    fuzz_u32(r) % 70,
                    fuzz_u32(r) % 50,
                    dim(r),
                    dim(r),
                    sid,
                    id(r),
                ],
            )
        }
        gpu::CMD_RESOURCE_FLUSH => words(
            t,
            &[fuzz_u32(r) % 70, fuzz_u32(r) % 50, dim(r), dim(r), id(r), 0],
        ),
        gpu::CMD_TRANSFER_TO_HOST_2D => {
            let mut v = words(t, &[fuzz_u32(r) % 70, fuzz_u32(r) % 50, dim(r), dim(r)]);
            v.extend_from_slice(&fuzz_u64(r).to_le_bytes());
            v.extend_from_slice(&id(r).to_le_bytes());
            v.extend_from_slice(&0u32.to_le_bytes());
            v
        }
        gpu::CMD_RESOURCE_ATTACH_BACKING => {
            let n = r.below(5) as usize;
            let claimed = if r.below(5) == 0 {
                fuzz_u32(r)
            } else {
                n as u32
            };
            let entries: Vec<(u64, u32)> = (0..n)
                .map(|_| {
                    let len = if r.below(3) == 0 {
                        fuzz_u32(r)
                    } else {
                        1 + r.below(20_000) as u32
                    };
                    (fuzz_addr(r), len)
                })
                .collect();
            attach_n(id(r), claimed, &entries)
        }
        _ => {
            let n = r.below(40) as usize;
            let mut v = hdr(t);
            v.extend((0..n).map(|_| r.next() as u8));
            v
        }
    };
    if r.below(8) == 0 {
        let keep = r.below(v.len() as u64 + 1) as usize;
        v.truncate(keep.max(gpu::HDR_LEN.min(v.len())));
    }
    if r.below(5) == 0 {
        v = fenced(v, r.next());
    }
    let q = if r.below(10) == 0 { CUR } else { CTRL };
    (q, v)
}

fn fuzz(seed: u64, n: usize) {
    let mut w = world();
    // Give guest memory something to read, so some transfers succeed.
    assert!(w.mem.write(BACK_AT, &pattern(64, 48)));
    let backing_before = w.mem_bytes(BACK_AT, MEM_LEN - BACK_AT as usize);
    let mut r = Rng(seed);
    let (mut errors, mut fences) = (0u64, 0u64);
    for i in 0..n {
        let (q, req) = fuzz_command(&mut r);
        let fence =
            (req.len() >= 24 && le32(&req, 4) & gpu::FLAG_FENCE != 0).then(|| le64(&req, 8));
        let resp = submit_on(&mut w, q, &req);
        let t = ty(&resp);
        assert!(
            t == gpu::RESP_OK_NODATA
                || t == gpu::RESP_OK_DISPLAY_INFO
                || (gpu::RESP_ERR_UNSPEC..=gpu::RESP_ERR_INVALID_PARAMETER).contains(&t),
            "command {i}: response type {t:#x} for {req:02x?}"
        );
        match t {
            gpu::RESP_OK_DISPLAY_INFO => assert_eq!(resp.len(), gpu::DISPLAY_INFO_LEN),
            _ => assert_eq!(resp.len(), gpu::HDR_LEN),
        }
        if t >= gpu::RESP_ERR_UNSPEC {
            errors += 1;
        }
        if let Some(f) = fence {
            fences += 1;
            assert_eq!(
                (le32(&resp, 4), le64(&resp, 8)),
                (gpu::FLAG_FENCE, f),
                "command {i}"
            );
        } else {
            assert_eq!((le32(&resp, 4), le64(&resp, 8)), (0, 0), "command {i}");
        }
        let d = w.dev.device();
        assert!(d.resource_count() <= gpu::MAX_RESOURCES);
        assert!(d.total_bytes() <= gpu::MAX_TOTAL_BYTES);
        if let Some((id, rect)) = d.scanout_info() {
            assert!(
                d.has_resource(id),
                "command {i}: scanout of a dead resource"
            );
            assert!(rect.width <= gpu::MAX_WIDTH && rect.height <= gpu::MAX_HEIGHT);
            let (fw, fh, f) = d.scanout_frame().unwrap();
            assert_eq!((fw, fh), (rect.width, rect.height));
            assert_eq!(f.len() as u64, u64::from(fw) * u64::from(fh) * 4);
        } else {
            assert!(d.scanout_frame().is_none());
        }
        assert!(w.dev.device_mut().take_damage().len() <= gpu::MAX_DAMAGE_RECTS);
        assert_eq!(
            w.get_status() & status::DEVICE_NEEDS_RESET,
            0,
            "command {i}"
        );
    }
    let s = *w.dev.device().stats();
    assert_eq!(s.commands, n as u64);
    assert_eq!(s.errors, errors, "every error response is counted once");
    assert_eq!(s.fences_echoed, fences);
    assert_eq!(s.internal_errors, 0);
    assert_eq!(
        w.mem_bytes(BACK_AT, MEM_LEN - BACK_AT as usize),
        backing_before,
        "the device never wrote guest memory outside the ring and the response buffers"
    );
}

#[test]
fn random_command_streams_keep_every_invariant_seed_1() {
    fuzz(0x0123_4567_89ab_cdef, 20_000);
}

#[test]
fn random_command_streams_keep_every_invariant_seed_2() {
    fuzz(0xdead_beef_cafe_f00d, 20_000);
}

#[test]
fn random_command_streams_keep_every_invariant_seed_3() {
    fuzz(7, 20_000);
}
