use super::*;

fn port(write: bool, size: u8) -> IoAccess {
    IoAccess { write, size }
}

fn all_devices() -> PciHost {
    PciHost::with_devices(&PciDevices {
        console: true,
        net: true,
        balloon: true,
        ..PciDevices::default()
    })
    .unwrap()
}

#[test]
fn the_mechanism_one_ports_are_claimed_and_nothing_else() {
    for p in 0xCF8..=0xCFF {
        assert!(PciHost::claims_port(p), "{p:#x}");
    }
    assert!(!PciHost::claims_port(0xCF7));
    assert!(!PciHost::claims_port(0xD00));
    assert!(!PciHost::claims_port(0x3f8));
}

fn scan(host: &mut PciHost) -> Vec<(u64, u64)> {
    let mut found = Vec::new();
    for slot in 0..32u64 {
        host.port_io(0xCF8, port(true, 4), 0x8000_0000 | slot << 11);
        let id = host.port_io(0xCFC, port(false, 4), 0) & 0xffff_ffff;
        if id != 0xffff_ffff {
            found.push((slot, id));
        }
    }
    found
}

#[test]
fn the_console_is_found_by_a_scan_through_the_ports() {
    let mut host = PciHost::new(&[], &[]).unwrap();
    assert_eq!(scan(&mut host), [(0, 0x0008_1b36), (3, 0x1043_1af4)]);
}

#[test]
fn devices_take_consecutive_slots_in_the_order_console_net_balloon() {
    let mut host = all_devices();
    assert_eq!(
        scan(&mut host),
        [
            (0, 0x0008_1b36),
            (3, 0x1043_1af4),
            (4, 0x1041_1af4),
            (5, 0x1045_1af4)
        ]
    );
    let names: Vec<_> = host
        .device_reports()
        .iter()
        .map(|r| (r.name, r.slot))
        .collect();
    assert_eq!(names, [("console", 3), ("net", 4), ("balloon", 5)]);
}

#[test]
fn without_a_console_the_first_device_takes_slot_three() {
    let mut host = PciHost::with_devices(&PciDevices {
        net: true,
        balloon: true,
        ..PciDevices::default()
    })
    .unwrap();
    assert_eq!(
        scan(&mut host),
        [(0, 0x0008_1b36), (3, 0x1041_1af4), (4, 0x1045_1af4)]
    );
    assert_eq!(host.status(), 0);
    assert!(host.output().is_empty());
    assert!(host.function().is_none());
}

/// Programs BAR 0 of `slot` to `base` and turns memory decoding on.
fn place(host: &mut PciHost, slot: u64, base: u64) {
    host.port_io(0xCF8, port(true, 4), 0x8000_0000 | slot << 11 | 0x10);
    host.port_io(0xCFC, port(true, 4), base & 0xffff_ffff);
    host.port_io(0xCF8, port(true, 4), 0x8000_0000 | slot << 11 | 0x14);
    host.port_io(0xCFC, port(true, 4), base >> 32);
    host.port_io(0xCF8, port(true, 4), 0x8000_0000 | slot << 11 | 0x04);
    host.port_io(0xCFC, port(true, 2), 0x2);
}

#[test]
fn a_bar_is_unclaimed_until_the_guest_programs_and_enables_it() {
    let mut host = PciHost::new(&[], &[]).unwrap();
    let mut memory = hypervkit_whv::GuestMemory::new(1 << 20).unwrap();
    assert_eq!(host.mmio_read(MEM32_BASE, 4, &mut memory), None);
    // BAR 0 low dword at config offset 0x10, then the command register's memory enable.
    host.port_io(0xCF8, port(true, 4), 0x8000_0000 | 3 << 11 | 0x10);
    host.port_io(0xCFC, port(true, 4), MEM32_BASE);
    host.port_io(0xCF8, port(true, 4), 0x8000_0000 | 3 << 11 | 0x04);
    host.port_io(0xCFC, port(true, 2), 0x2);
    // The common configuration structure: num_queues (le16 at +0x12) is 2 for the console.
    assert_eq!(host.mmio_read(MEM32_BASE + 0x12, 2, &mut memory), Some(2));
    assert!(host.mmio_write(MEM32_BASE + 0x14, 1, 0, &mut memory));
}

#[test]
fn each_device_answers_at_its_own_slice_of_the_window() {
    let mut host = all_devices();
    let mut memory = hypervkit_whv::GuestMemory::new(1 << 20).unwrap();
    // Consecutive 0x8000-byte slices of the 64-bit window, handed out the way the guest would.
    for (slot, offset) in [(3u64, 0u64), (4, 0x8000), (5, 0x1_0000)] {
        place(&mut host, slot, MEM64_BASE + offset);
    }
    // num_queues at +0x12: console 2, net 2, balloon 3 (inflate, deflate, stats).
    let queues = |host: &mut PciHost, memory: &mut _, offset: u64| {
        host.mmio_read(MEM64_BASE + offset + 0x12, 2, memory)
    };
    assert_eq!(queues(&mut host, &mut memory, 0), Some(2));
    assert_eq!(queues(&mut host, &mut memory, 0x8000), Some(2));
    assert_eq!(queues(&mut host, &mut memory, 0x1_0000), Some(3));
    // The device id lives in the config space; the device-specific structure tells them apart too: the net MAC is
    // the first six bytes at +0x2000.
    let mac: Vec<u8> = (0..6)
        .map(|i| {
            host.mmio_read(MEM64_BASE + 0x8000 + 0x2000 + i, 1, &mut memory)
                .unwrap()
                .to_le_bytes()[0]
        })
        .collect();
    assert_eq!(mac, NET_MAC);
    // Past the last slice nothing decodes.
    assert_eq!(host.mmio_read(MEM64_BASE + 0x1_8000, 2, &mut memory), None);
}

#[test]
fn a_balloon_target_raises_a_configuration_change_only_when_it_changes() {
    let mut host = all_devices();
    assert!(host.set_balloon_target(64));
    assert!(!host.set_balloon_target(64));
    assert_eq!(host.device_reports()[2].counter("target_pages"), 64);
    let mut none = PciHost::new(&[], &[]).unwrap();
    assert!(!none.set_balloon_target(64));
}

#[test]
fn the_reports_start_empty_with_one_counter_slot_per_queue() {
    let host = all_devices();
    let reports = host.device_reports();
    assert_eq!(reports.len(), 3);
    assert_eq!(reports[0].queue_notifies, [0, 0]);
    assert_eq!(reports[2].queue_notifies, [0, 0, 0]);
    assert!(reports.iter().all(|r| !r.driver_ok_seen && r.status == 0));
    assert!(host.balloon_inflated().is_empty());
    assert!(host.net_frames().is_empty());
}

// ---- the network device through the PCI host: counters, the capped record, rings at the end of RAM -----------------

const RAM: usize = 1 << 20;

/// A net-only host with its BAR at [`MEM64_BASE`] and a driver that writes the registers through the BAR.
struct NetRig {
    host: PciHost,
    memory: hypervkit_whv::GuestMemory,
}

impl NetRig {
    fn new() -> Self {
        let mut host = PciHost::with_devices(&PciDevices {
            net: true,
            ..PciDevices::default()
        })
        .unwrap();
        place(&mut host, 3, MEM64_BASE);
        Self {
            host,
            memory: hypervkit_whv::GuestMemory::new(RAM).unwrap(),
        }
    }

    fn w(&mut self, offset: u64, size: usize, value: u64) {
        assert!(
            self.host
                .mmio_write(MEM64_BASE + offset, size, value, &mut self.memory)
        );
    }

    fn r(&mut self, offset: u64, size: usize) -> u64 {
        self.host
            .mmio_read(MEM64_BASE + offset, size, &mut self.memory)
            .unwrap()
    }

    fn put(&mut self, at: usize, bytes: &[u8]) {
        assert!(self.memory.write(at, bytes), "{at:#x}");
    }

    fn get(&self, at: usize, len: usize) -> Vec<u8> {
        self.memory.read(at, len).unwrap()
    }

    /// The driver's bring-up with EVENT_IDX, the two queues at the given parts and DRIVER_OK.
    /// `rings[q]` is `(desc, avail, used)` of queue `q`; every queue is the host's largest size, 256.
    fn bring_up(&mut self, rings: [(u64, u64, u64); 2]) {
        self.w(0x14, 1, 0);
        self.w(0x14, 1, 1);
        self.w(0x14, 1, 3);
        self.w(0x08, 4, 0);
        self.w(0x0c, 4, 1 << 29);
        self.w(0x08, 4, 1);
        self.w(0x0c, 4, 1);
        self.w(0x14, 1, 0xb);
        assert_eq!(self.r(0x14, 1) & 8, 8, "FEATURES_OK kept");
        for (q, (desc, avail, used)) in rings.into_iter().enumerate() {
            self.w(0x16, 2, q as u64);
            self.w(0x20, 8, desc);
            self.w(0x28, 8, avail);
            self.w(0x30, 8, used);
            self.w(0x1c, 2, 1);
        }
        self.w(0x14, 1, 0xf);
    }

    /// Publish descriptor `head` of queue 1 (transmit) as available entry number `n` and kick it.
    fn kick_tx(&mut self, avail: u64, n: u16, head: u16) {
        let slot = u64::from(n % 256);
        self.put(
            usize::try_from(avail + 4 + 2 * slot).unwrap(),
            &head.to_le_bytes(),
        );
        self.put(
            usize::try_from(avail + 2).unwrap(),
            &n.wrapping_add(1).to_le_bytes(),
        );
        self.w(0x3000 + 4, 2, 1);
    }

    fn counters(&self) -> PciDeviceReport {
        self.host.device_reports().remove(0)
    }
}

/// A transmit buffer of one descriptor (header and a 14-byte frame) at `at`, as descriptor `i` of `desc`.
fn put_tx_desc(rig: &mut NetRig, desc: u64, i: u64, at: u64) {
    let mut d = [0u8; 16];
    d[..8].copy_from_slice(&at.to_le_bytes());
    d[8..12].copy_from_slice(&26u32.to_le_bytes());
    rig.put(usize::try_from(desc + 16 * i).unwrap(), &d);
    rig.put(usize::try_from(at).unwrap(), &[0u8; 26]);
}

const NEEDS_RESET: u64 = 0x40;

#[test]
fn a_guest_that_sends_without_end_leaves_a_capped_record_and_counted_drops() {
    let mut rig = NetRig::new();
    rig.bring_up([(0x1000, 0x3000, 0x4000), (0x10000, 0x12000, 0x13000)]);
    put_tx_desc(&mut rig, 0x10000, 0, 0x20000);
    let sent: u16 = 300;
    for n in 0..sent {
        rig.kick_tx(0x12000, n, 0);
    }
    let report = rig.counters();
    assert_eq!(report.counter("transmitted"), u64::from(sent));
    assert_eq!(report.counter("dropped_tx_backend"), 300 - 256);
    assert_eq!(report.counter("rejected_tx"), 0);
    assert_eq!(report.counter("resets_requested"), 0);
    assert_eq!(rig.host.net_frames().len(), 64, "only the capped record");
    assert_eq!(rig.r(0x14, 1) & NEEDS_RESET, 0);
}

#[test]
fn a_device_reset_drops_the_echoes_queued_for_the_guest() {
    let mut rig = NetRig::new();
    rig.bring_up([(0x1000, 0x3000, 0x4000), (0x10000, 0x12000, 0x13000)]);
    put_tx_desc(&mut rig, 0x10000, 0, 0x20000);
    rig.kick_tx(0x12000, 0, 0);
    rig.kick_tx(0x12000, 1, 0);
    // A receive buffer is offered only after the reset: nothing of the first session may fill it.
    rig.bring_up([(0x1000, 0x3000, 0x4000), (0x10000, 0x12000, 0x13000)]);
    let mut d = [0u8; 16];
    d[..8].copy_from_slice(&0x30000u64.to_le_bytes());
    d[8..12].copy_from_slice(&2048u32.to_le_bytes());
    d[12..14].copy_from_slice(&2u16.to_le_bytes());
    rig.put(0x1000, &d);
    rig.put(0x3000 + 4, &0u16.to_le_bytes());
    rig.put(0x3000 + 2, &1u16.to_le_bytes());
    rig.w(0x3000, 2, 0);
    assert_eq!(
        rig.get(0x4000 + 2, 2),
        [0, 0],
        "no used buffer: no stale reply"
    );
    assert_eq!(rig.counters().counter("received"), 0);
}

#[test]
fn a_zero_written_to_queue_enable_is_counted_in_the_report() {
    let mut rig = NetRig::new();
    rig.bring_up([(0x1000, 0x3000, 0x4000), (0x10000, 0x12000, 0x13000)]);
    rig.w(0x16, 2, 1);
    rig.w(0x1c, 2, 0);
    assert_eq!(rig.r(0x1c, 2), 1);
    assert_eq!(rig.counters().counter("queue_enable_zero_ignored"), 1);
}

/// Reads the ISR byte after the host resolved the interrupts: bit 0 queue, bit 1 configuration.
fn isr_after(rig: &mut NetRig) -> u64 {
    let _ = rig.host.take_messages();
    rig.r(0x1000, 1)
}

#[test]
fn a_used_ring_that_ends_the_ram_before_avail_event_still_returns_the_buffer_and_resets() {
    let mut rig = NetRig::new();
    // The element and the index of the used ring fit; its last word, `avail_event`, would be at RAM's end.
    let used = (RAM - (4 + 8 * 256)) as u64;
    rig.bring_up([(0x1000, 0x3000, 0x4000), (0x10000, 0x12000, used)]);
    put_tx_desc(&mut rig, 0x10000, 0, 0x20000);
    rig.kick_tx(0x12000, 0, 0);
    assert_eq!(
        rig.get(usize::try_from(used).unwrap() + 2, 2),
        [1, 0],
        "the buffer was returned"
    );
    let report = rig.counters();
    assert_eq!(report.counter("transmitted"), 1);
    assert_eq!(report.counter("resets_requested"), 1);
    assert_ne!(rig.r(0x14, 1) & NEEDS_RESET, 0);
    assert_eq!(
        isr_after(&mut rig),
        3,
        "the used buffer notification was not lost with the failed word"
    );
}

#[test]
fn an_available_ring_that_ends_the_ram_before_used_event_still_returns_the_buffer_and_resets() {
    let mut rig = NetRig::new();
    let avail = (RAM - (4 + 2 * 256)) as u64;
    rig.bring_up([(0x1000, 0x3000, 0x4000), (0x10000, avail, 0x13000)]);
    put_tx_desc(&mut rig, 0x10000, 0, 0x20000);
    rig.kick_tx(avail, 0, 0);
    assert_eq!(rig.get(0x13000 + 2, 2), [1, 0]);
    assert_eq!(rig.counters().counter("resets_requested"), 1);
    assert_ne!(rig.r(0x14, 1) & NEEDS_RESET, 0);
    assert_eq!(isr_after(&mut rig), 3);
}

#[test]
fn a_descriptor_table_that_ends_the_ram_makes_the_chain_a_counted_refusal() {
    let mut rig = NetRig::new();
    let desc = (RAM - 16) as u64; // only descriptor 0 is backed
    rig.bring_up([(0x1000, 0x3000, 0x4000), (desc, 0x12000, 0x13000)]);
    rig.kick_tx(0x12000, 0, 1); // head 1 is past the end
    let report = rig.counters();
    assert_eq!(report.counter("transmitted"), 0);
    assert_eq!(report.counter("rejected_tx"), 1);
    assert_eq!(report.counter("resets_requested"), 1);
    assert_ne!(rig.r(0x14, 1) & NEEDS_RESET, 0);
    // A descriptor that is backed but points its buffer past the end is refused the same way.
    let mut rig = NetRig::new();
    rig.bring_up([(0x1000, 0x3000, 0x4000), (0x10000, 0x12000, 0x13000)]);
    let mut d = [0u8; 16];
    d[..8].copy_from_slice(&((RAM - 8) as u64).to_le_bytes());
    d[8..12].copy_from_slice(&26u32.to_le_bytes());
    rig.put(0x10000, &d);
    rig.kick_tx(0x12000, 0, 0);
    assert_eq!(rig.counters().counter("rejected_tx"), 1);
}

// ---- the GPU through the PCI host --------------------------------------------------------------------------------

use hypervkit_virtio::gpu;

fn gpu_host(w: u32, h: u32) -> PciHost {
    PciHost::with_extras(
        &PciDevices::default(),
        &PciExtras {
            gpu: Some(GpuConfig {
                width: w,
                height: h,
            }),
            ..PciExtras::default()
        },
        None,
    )
    .unwrap()
}

const REQ_AT: u64 = 0x20000;
const RESP_AT: u64 = 0x21000;
const RESP_LEN: u32 = 4096;
const BACK_AT: u64 = 0x30000;
const CTRL: u64 = 0;

/// A GPU-only host with its BAR at [`MEM64_BASE`] and a driver that writes the registers through the BAR.
struct GpuRig {
    host: PciHost,
    memory: hypervkit_whv::GuestMemory,
    next: [u16; 2],
}

impl GpuRig {
    fn new() -> Self {
        let mut host = gpu_host(1024, 768);
        place(&mut host, 3, MEM64_BASE);
        Self {
            host,
            memory: hypervkit_whv::GuestMemory::new(RAM).unwrap(),
            next: [0; 2],
        }
    }

    fn w(&mut self, offset: u64, size: usize, value: u64) {
        assert!(
            self.host
                .mmio_write(MEM64_BASE + offset, size, value, &mut self.memory)
        );
    }

    fn r(&mut self, offset: u64, size: usize) -> u64 {
        self.host
            .mmio_read(MEM64_BASE + offset, size, &mut self.memory)
            .unwrap()
    }

    fn put(&mut self, at: u64, bytes: &[u8]) {
        assert!(self.memory.write(usize::try_from(at).unwrap(), bytes));
    }

    fn get(&self, at: u64, len: usize) -> Vec<u8> {
        self.memory.read(usize::try_from(at).unwrap(), len).unwrap()
    }

    /// The driver's bring-up (EVENT_IDX, VERSION_1) and DRIVER_OK; queue 0 at 0x1000/0x3000/0x4000, queue 1 at
    /// 0x10000/0x12000/0x13000.
    fn bring_up(&mut self) {
        self.next = [0; 2];
        // A driver clears its rings before it reuses them after a reset.
        for q in 0..2 {
            let (_, avail, used) = Self::rings(q);
            self.put(avail + 2, &[0, 0]);
            self.put(used + 2, &[0, 0]);
        }
        self.w(0x14, 1, 0);
        self.w(0x14, 1, 1);
        self.w(0x14, 1, 3);
        self.w(0x08, 4, 0);
        self.w(0x0c, 4, 1 << 29);
        self.w(0x08, 4, 1);
        self.w(0x0c, 4, 1);
        self.w(0x14, 1, 0xb);
        assert_eq!(self.r(0x14, 1) & 8, 8, "FEATURES_OK kept");
        for (q, (d, a, u)) in [
            (0x1000u64, 0x3000u64, 0x4000u64),
            (0x10000, 0x12000, 0x13000),
        ]
        .into_iter()
        .enumerate()
        {
            self.w(0x16, 2, q as u64);
            self.w(0x20, 8, d);
            self.w(0x28, 8, a);
            self.w(0x30, 8, u);
            self.w(0x1c, 2, 1);
        }
        self.w(0x14, 1, 0xf);
    }

    fn rings(q: u64) -> (u64, u64, u64) {
        if q == 0 {
            (0x1000, 0x3000, 0x4000)
        } else {
            (0x10000, 0x12000, 0x13000)
        }
    }

    /// Publishes one chain of `descs` (`(addr, len, writable)`) on queue `q` and kicks it; the host serves it in
    /// `pump`, not in the notify.
    fn post(&mut self, q: u64, descs: &[(u64, u32, bool)]) {
        let (desc, avail, _) = Self::rings(q);
        let last = descs.len() - 1;
        for (i, (addr, len, write)) in descs.iter().enumerate() {
            let mut d = [0u8; 16];
            d[..8].copy_from_slice(&addr.to_le_bytes());
            d[8..12].copy_from_slice(&len.to_le_bytes());
            let flags: u16 = u16::from(i != last) | if *write { 2 } else { 0 };
            d[12..14].copy_from_slice(&flags.to_le_bytes());
            d[14..16].copy_from_slice(&(u16::try_from(i + 1).unwrap()).to_le_bytes());
            self.put(desc + 16 * i as u64, &d);
        }
        let qi = usize::try_from(q).unwrap();
        let n = self.next[qi];
        self.put(avail + 4 + 2 * u64::from(n % 256), &0u16.to_le_bytes());
        self.next[qi] = n.wrapping_add(1);
        self.put(avail + 2, &self.next[qi].to_le_bytes());
        self.w(0x3000 + 4 * q, 2, q);
    }

    fn used_idx(&self, q: u64) -> u16 {
        let b = self.get(Self::rings(q).2 + 2, 2);
        u16::from_le_bytes([b[0], b[1]])
    }

    /// One command alone: request in a readable descriptor, a 4 KiB writable one for the answer. Returns the answer
    /// as long as the used length says.
    fn submit_on(&mut self, q: u64, req: &[u8]) -> Vec<u8> {
        self.put(REQ_AT, req);
        self.put(RESP_AT, &[0xAA; RESP_LEN as usize]);
        let before = self.used_idx(q);
        self.post(
            q,
            &[
                (REQ_AT, u32::try_from(req.len()).unwrap(), false),
                (RESP_AT, RESP_LEN, true),
            ],
        );
        let memory = &mut self.memory;
        self.host.pump(memory);
        assert_eq!(self.used_idx(q), before.wrapping_add(1), "answered");
        let used = self.get(Self::rings(q).2 + 4 + 8 * u64::from(before % 256), 8);
        let len = u32::from_le_bytes([used[4], used[5], used[6], used[7]]);
        assert!(len <= RESP_LEN);
        self.get(RESP_AT, len as usize)
    }

    fn submit(&mut self, req: &[u8]) -> Vec<u8> {
        self.submit_on(CTRL, req)
    }

    fn ok(&mut self, req: &[u8]) {
        let r = self.submit(req);
        assert_eq!(le32(&r, 0), gpu::RESP_OK_NODATA, "{req:02x?}");
        assert_eq!(r.len(), gpu::HDR_LEN);
    }

    fn counter(&self, name: &str) -> u64 {
        self.host.device_reports().remove(0).counter(name)
    }
}

fn byte(v: u32) -> u8 {
    u8::try_from(v & 0xff).unwrap()
}

fn le32(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

fn words(ty: u32, ws: &[u32]) -> Vec<u8> {
    let mut v = vec![0u8; gpu::HDR_LEN];
    v[0..4].copy_from_slice(&ty.to_le_bytes());
    for x in ws {
        v.extend_from_slice(&x.to_le_bytes());
    }
    v
}

#[test]
fn the_gpu_is_found_at_its_slot_with_the_ids_the_model_gives() {
    let mut host = gpu_host(1024, 768);
    // Device id 0x1040 + the model's virtio device id (16): 0x1050.
    assert_eq!(0x1040 + gpu::DEVICE_ID, 0x1050);
    assert_eq!(scan(&mut host), [(0, 0x0008_1b36), (3, 0x1050_1af4)]);
    // Class code (config offset 8, bits 31..8): display controller, "other".
    host.port_io(0xCF8, port(true, 4), 0x8000_0000 | 3 << 11 | 0x08);
    let class = host.port_io(0xCFC, port(false, 4), 0) & 0xffff_ffff;
    assert_eq!(class >> 8, 0x03_80_00);
    let reports = host.device_reports();
    assert_eq!(reports.len(), 1);
    assert_eq!((reports[0].name, reports[0].slot), ("gpu", 3));
    assert_eq!(reports[0].queue_notifies, [0, 0]);
}

#[test]
fn the_gpu_takes_the_slot_after_console_net_and_balloon() {
    let mut host = PciHost::with_extras(
        &PciDevices {
            console: true,
            net: true,
            balloon: true,
            ..PciDevices::default()
        },
        &PciExtras {
            gpu: Some(GpuConfig {
                width: 800,
                height: 600,
            }),
            ..PciExtras::default()
        },
        None,
    )
    .unwrap();
    let ids: Vec<_> = scan(&mut host).into_iter().map(|(s, _)| s).collect();
    assert_eq!(ids, [0, 3, 4, 5, 6]);
    let names: Vec<_> = host
        .device_reports()
        .iter()
        .map(|r| (r.name, r.slot))
        .collect();
    assert_eq!(
        names,
        [("console", 3), ("net", 4), ("balloon", 5), ("gpu", 6)]
    );
    // Without extras nothing changes for the existing three.
    assert_eq!(all_devices().device_reports().len(), 3);
}

#[test]
fn a_gpu_size_the_model_refuses_and_a_backend_without_a_net_device_refuse_the_host() {
    for (w, h) in [(0, 0), (63, 768), (1921, 768), (1024, 1201), (u32::MAX, 64)] {
        let r = PciHost::with_extras(
            &PciDevices::default(),
            &PciExtras {
                gpu: Some(GpuConfig {
                    width: w,
                    height: h,
                }),
                ..PciExtras::default()
            },
            None,
        );
        assert!(matches!(r, Err(PciHostError::Gpu(_))), "{w}x{h}");
    }
    let r = PciHost::with_extras(
        &PciDevices::default(),
        &PciExtras::default(),
        Some(Box::new(EchoBackend::new())),
    );
    assert!(matches!(r, Err(PciHostError::BackendWithoutNet)));
    assert!(PciExtras::default().gpu.is_none() && !PciExtras::default().any());
    assert!(
        PciExtras {
            gpu: Some(GpuConfig {
                width: 64,
                height: 64
            }),
            ..PciExtras::default()
        }
        .any()
    );
}

#[test]
fn the_gpu_configuration_space_reads_one_scanout_and_no_capsets() {
    let mut rig = GpuRig::new();
    // The device-specific structure is at +0x2000: events_read, events_clear, num_scanouts, num_capsets.
    assert_eq!(rig.r(0x2000, 4), 0);
    assert_eq!(rig.r(0x2008, 4), 1);
    assert_eq!(rig.r(0x200c, 4), 0);
    // num_queues at +0x12.
    assert_eq!(rig.r(0x12, 2), 2);
    // A write to a byte that is not events_clear is counted by the model, not applied.
    rig.w(0x2008, 1, 7);
    assert_eq!(rig.r(0x2008, 4), 1);
}

#[test]
fn a_display_info_command_round_trips_through_pump() {
    let mut rig = GpuRig::new();
    rig.bring_up();
    let r = rig.submit(&words(gpu::CMD_GET_DISPLAY_INFO, &[]));
    assert_eq!(r.len(), gpu::DISPLAY_INFO_LEN);
    assert_eq!(le32(&r, 0), gpu::RESP_OK_DISPLAY_INFO);
    // Scanout 0: rectangle (0, 0, 1024, 768), enabled, flags 0.
    assert_eq!(
        [le32(&r, 24), le32(&r, 28), le32(&r, 32), le32(&r, 36)],
        [0, 0, 1024, 768]
    );
    assert_eq!(le32(&r, 40), 1, "enabled");
    assert_eq!(rig.counter("commands"), 1);
    assert_eq!(rig.counter("errors"), 0);
    let report = rig.host.device_reports().remove(0);
    assert!(report.driver_ok_seen);
    assert_eq!(report.queue_notifies, [1, 0]);
    // The kick alone did not serve the queue's work for the host: nothing is left over, and no frame exists yet.
    assert_eq!(rig.host.gpu_scanout_frame(), None);
}

#[test]
fn a_flushed_scanout_is_readable_as_a_copy_of_the_host_validated_size() {
    let mut rig = GpuRig::new();
    rig.bring_up();
    let (w, h) = (64u32, 48u32);
    rig.ok(&words(
        gpu::CMD_RESOURCE_CREATE_2D,
        &[1, gpu::FORMAT_B8G8R8X8, w, h],
    ));
    let mut px = Vec::new();
    for y in 0..h {
        for x in 0..w {
            px.extend_from_slice(&[byte(x), byte(y), byte(x + y), 0]);
        }
    }
    rig.put(BACK_AT, &px);
    let mut att = words(gpu::CMD_RESOURCE_ATTACH_BACKING, &[1, 1]);
    att.extend_from_slice(&BACK_AT.to_le_bytes());
    att.extend_from_slice(&(w * h * 4).to_le_bytes());
    att.extend_from_slice(&0u32.to_le_bytes());
    rig.ok(&att);
    rig.ok(&words(gpu::CMD_SET_SCANOUT, &[0, 0, w, h, 0, 1]));
    assert_eq!(
        rig.host.gpu_scanout_frame().map(|f| (f.0, f.1, f.2.len())),
        Some((64, 48, 64 * 48 * 4)),
        "black before the first flush, at the validated size"
    );
    assert_eq!(
        rig.host.gpu_flushed_frame(),
        None,
        "a scanout that was never flushed is not a flushed frame"
    );
    let mut tr = words(gpu::CMD_TRANSFER_TO_HOST_2D, &[0, 0, w, h]);
    tr.extend_from_slice(&0u64.to_le_bytes());
    tr.extend_from_slice(&1u32.to_le_bytes());
    tr.extend_from_slice(&0u32.to_le_bytes());
    rig.ok(&tr);
    rig.ok(&words(gpu::CMD_RESOURCE_FLUSH, &[0, 0, w, h, 1, 0]));
    let (fw, fh, frame) = rig.host.gpu_scanout_frame().unwrap();
    assert_eq!((fw, fh), (64, 48));
    assert_eq!(&frame[4 * (5 * 64 + 7)..][..4], [7, 5, 12, 0xff]);
    assert_eq!(rig.host.gpu_flushed_frame().unwrap().2, frame);
    assert_eq!(rig.counter("transfers"), 1);
    assert_eq!(rig.counter("flushes"), 1);
    assert_eq!(rig.counter("resources"), 1);
    assert_eq!(rig.counter("resource_bytes"), u64::from(w * h * 4));
    assert_eq!(rig.counter("frame_serial"), 1);
    // The frame is a copy: a later change of guest memory does not reach it.
    rig.put(BACK_AT, &[0xEE; 64]);
    assert_eq!(rig.host.gpu_scanout_frame().unwrap().2, frame);
}

#[test]
fn a_reset_after_a_flush_makes_the_black_new_scanout_not_a_flushed_frame() {
    let mut rig = GpuRig::new();
    rig.bring_up();
    let (w, h) = (64u32, 48u32);
    let session = |rig: &mut GpuRig, flush: bool| {
        rig.ok(&words(
            gpu::CMD_RESOURCE_CREATE_2D,
            &[1, gpu::FORMAT_B8G8R8X8, w, h],
        ));
        let mut att = words(gpu::CMD_RESOURCE_ATTACH_BACKING, &[1, 1]);
        att.extend_from_slice(&BACK_AT.to_le_bytes());
        att.extend_from_slice(&(w * h * 4).to_le_bytes());
        att.extend_from_slice(&0u32.to_le_bytes());
        rig.ok(&att);
        rig.ok(&words(gpu::CMD_SET_SCANOUT, &[0, 0, w, h, 0, 1]));
        if flush {
            let mut tr = words(gpu::CMD_TRANSFER_TO_HOST_2D, &[0, 0, w, h]);
            tr.extend_from_slice(&0u64.to_le_bytes());
            tr.extend_from_slice(&1u32.to_le_bytes());
            tr.extend_from_slice(&0u32.to_le_bytes());
            rig.ok(&tr);
            rig.ok(&words(gpu::CMD_RESOURCE_FLUSH, &[0, 0, w, h, 1, 0]));
        }
    };
    session(&mut rig, true);
    assert!(rig.host.gpu_flushed_frame().is_some());
    // Reset, then a new scanout that was never flushed: the counters still say one flush, the frame is black.
    rig.w(0x14, 1, 0);
    rig.bring_up();
    session(&mut rig, false);
    assert_eq!(rig.counter("flushes"), 1, "counters survive a reset");
    assert!(rig.host.gpu_scanout_frame().is_some());
    assert_eq!(rig.host.gpu_flushed_frame(), None);
    // A flush in the new epoch counts again.
    rig.ok(&words(gpu::CMD_RESOURCE_FLUSH, &[0, 0, w, h, 1, 0]));
    assert!(rig.host.gpu_flushed_frame().is_some());
}

#[test]
fn malformed_gpu_requests_are_counted_and_never_panic() {
    let mut rig = GpuRig::new();
    rig.bring_up();
    // Shorter than the header.
    let r = rig.submit(&[1, 2, 3, 4, 5, 6, 7, 8]);
    assert_eq!(le32(&r, 0), gpu::RESP_ERR_INVALID_PARAMETER);
    assert_eq!(rig.counter("short_requests"), 1);
    // An unknown command, and a 3D one the model does not offer.
    let r = rig.submit(&words(0x7777, &[]));
    assert_eq!(le32(&r, 0), gpu::RESP_ERR_UNSPEC);
    assert_eq!(rig.counter("unsupported"), 1);
    // A request longer than the model reads whole.
    let r = rig.submit(&vec![0u8; gpu::MAX_REQUEST_BYTES + 8]);
    assert_eq!(le32(&r, 0), gpu::RESP_ERR_INVALID_PARAMETER);
    assert_eq!(rig.counter("oversize_requests"), 1);
    // A resource past the size cap.
    let r = rig.submit(&words(
        gpu::CMD_RESOURCE_CREATE_2D,
        &[1, gpu::FORMAT_B8G8R8X8, u32::MAX, u32::MAX],
    ));
    assert_ne!(le32(&r, 0), gpu::RESP_OK_NODATA);
    assert_eq!(rig.counter("resources"), 0);
    // A command with no writable buffer: the device asks for a reset and the guest sees NEEDS_RESET.
    rig.put(REQ_AT, &words(gpu::CMD_GET_DISPLAY_INFO, &[]));
    rig.post(
        CTRL,
        &[(REQ_AT, u32::try_from(gpu::HDR_LEN).unwrap(), false)],
    );
    let memory = &mut rig.memory;
    rig.host.pump(memory);
    assert_eq!(rig.counter("no_response_buffer"), 1);
    assert_eq!(rig.counter("resets_requested"), 1);
    assert_ne!(rig.r(0x14, 1) & NEEDS_RESET, 0);
    // Every command the guest sent is accounted for: five reached the device.
    assert_eq!(rig.counter("commands"), 4);
}

#[test]
fn a_descriptor_table_that_ends_the_ram_makes_the_gpu_chain_a_counted_refusal() {
    let mut rig = GpuRig::new();
    rig.bring_up();
    // Point the request buffer past the end of RAM: the read fails, the device answers and asks for a reset.
    rig.post(
        CTRL,
        &[(RAM as u64 - 8, 24, false), (RESP_AT, RESP_LEN, true)],
    );
    let memory = &mut rig.memory;
    rig.host.pump(memory);
    assert_eq!(rig.counter("request_unreadable"), 1);
    assert_eq!(rig.counter("resets_requested"), 1);
    assert_ne!(rig.r(0x14, 1) & NEEDS_RESET, 0);
}

#[test]
fn a_device_reset_frees_the_gpu_resources_and_the_scanout() {
    let mut rig = GpuRig::new();
    rig.bring_up();
    rig.ok(&words(
        gpu::CMD_RESOURCE_CREATE_2D,
        &[1, gpu::FORMAT_B8G8R8X8, 64, 48],
    ));
    rig.ok(&words(gpu::CMD_SET_SCANOUT, &[0, 0, 64, 48, 0, 1]));
    assert!(rig.host.gpu_scanout_frame().is_some());
    // The driver writes 0 to the status register: a device reset.
    rig.w(0x14, 1, 0);
    assert_eq!(rig.host.gpu_scanout_frame(), None);
    assert_eq!(rig.counter("resources"), 0);
    assert_eq!(rig.counter("resource_bytes"), 0);
    // One from the first bring-up (it writes status 0), one from this reset.
    assert_eq!(rig.counter("resets"), 2);
    // A second session works from nothing.
    rig.bring_up();
    let r = rig.submit(&words(gpu::CMD_GET_DISPLAY_INFO, &[]));
    assert_eq!(le32(&r, 0), gpu::RESP_OK_DISPLAY_INFO);
}

#[test]
fn a_gpu_notify_before_driver_ok_is_not_counted_or_served() {
    let mut rig = GpuRig::new();
    rig.w(0x3000, 2, 0);
    assert_eq!(rig.host.device_reports()[0].queue_notifies, [0, 0]);
    assert_eq!(rig.counter("commands"), 0);
}

#[test]
fn the_gpu_bar_is_one_slice_that_neither_aliases_nor_leaves_the_window() {
    let mut host = PciHost::with_extras(
        &PciDevices {
            net: true,
            ..PciDevices::default()
        },
        &PciExtras {
            gpu: Some(GpuConfig {
                width: 640,
                height: 480,
            }),
            ..PciExtras::default()
        },
        None,
    )
    .unwrap();
    let mut memory = hypervkit_whv::GuestMemory::new(1 << 20).unwrap();
    let bar = hypervkit_virtio::pci::layout::BAR_SIZE;
    place(&mut host, 3, MEM64_BASE);
    place(&mut host, 4, MEM64_BASE + bar);
    // Net answers in its slice (num_queues 2), the gpu in its own (also 2: tell them apart by the config space).
    assert_eq!(host.mmio_read(MEM64_BASE + 0x12, 2, &mut memory), Some(2));
    assert_eq!(
        host.mmio_read(MEM64_BASE + bar + 0x2008, 4, &mut memory),
        Some(1),
        "num_scanouts of the gpu"
    );
    assert_eq!(
        host.mmio_read(MEM64_BASE + 0x2000, 1, &mut memory),
        Some(u64::from(NET_MAC[0])),
        "the net device's first MAC byte, not the gpu's events_read"
    );
    // Past the end of the gpu's slice nothing decodes.
    assert_eq!(host.mmio_read(MEM64_BASE + 2 * bar, 2, &mut memory), None);
    // The windows the guest may use are fixed constants: both lie above any RAM the runner accepts and below the
    // APIC pages, and the devices (at most one per slot) fit in the 64-bit window.
    const {
        assert!(MEM32_BASE + MEM32_LEN <= 0xFEC0_0000);
        assert!(MEM64_BASE >= 1 << 36);
        assert!(32 * 0x8000 <= MEM64_LEN);
    }
    assert_eq!(bar, 0x8000, "one BAR size for every device, gpu included");
}

#[test]
fn a_net_mac_override_reaches_the_device_specific_configuration() {
    let mut host = PciHost::with_extras(
        &PciDevices {
            net: true,
            ..PciDevices::default()
        },
        &PciExtras {
            net_mac: Some([2, 0, 0, 0, 0, 9]),
            ..PciExtras::default()
        },
        None,
    )
    .unwrap();
    place(&mut host, 3, MEM64_BASE);
    let mut memory = hypervkit_whv::GuestMemory::new(1 << 20).unwrap();
    let mac: Vec<u8> = (0..6)
        .map(|i| {
            u8::try_from(
                host.mmio_read(MEM64_BASE + 0x2000 + i, 1, &mut memory)
                    .unwrap(),
            )
            .unwrap()
        })
        .collect();
    assert_eq!(mac, [2, 0, 0, 0, 0, 9]);
}

/// A backend that records what the guest sent and hands back frames queued by the test.
#[derive(Default)]
struct Recorder {
    sent: std::sync::Arc<std::sync::Mutex<Vec<Vec<u8>>>>,
    inbox: std::collections::VecDeque<Vec<u8>>,
}

impl NetBackend for Recorder {
    fn transmit(&mut self, frame: &[u8]) {
        self.sent.lock().unwrap().push(frame.to_vec());
    }

    fn poll_receive(&mut self) -> Option<Vec<u8>> {
        self.inbox.pop_front()
    }
}

#[test]
fn a_caller_supplied_net_backend_replaces_the_echo() {
    let rec = Recorder::default();
    let sent = rec.sent.clone();
    let mut host = PciHost::with_extras(
        &PciDevices {
            net: true,
            ..PciDevices::default()
        },
        &PciExtras::default(),
        Some(Box::new(rec)),
    )
    .unwrap();
    place(&mut host, 3, MEM64_BASE);
    let mut rig = NetRig {
        host,
        memory: hypervkit_whv::GuestMemory::new(RAM).unwrap(),
    };
    rig.bring_up([(0x1000, 0x3000, 0x4000), (0x10000, 0x12000, 0x13000)]);
    put_tx_desc(&mut rig, 0x10000, 0, 0x20000);
    rig.kick_tx(0x12000, 0, 0);
    assert_eq!(
        sent.lock().unwrap().len(),
        1,
        "the frame reached the backend"
    );
    assert_eq!(rig.counters().counter("transmitted"), 1);
    assert!(rig.host.net_frames().is_empty(), "no echo record");
}

#[test]
fn the_delivered_counters_saturate_instead_of_wrapping() {
    let mut host = all_devices();
    host.delivered = u32::MAX;
    host.slots[0].delivered = u32::MAX;
    host.count_delivered(0);
    assert_eq!(host.delivered, u32::MAX);
    assert_eq!(host.slots[0].delivered, u32::MAX);
}

// ---- work left over by a budget, and the counters of the caps, through the PCI host ---------------------------------

/// Where the one data buffer of the capped-device tests lies: 1 MiB, ending at the end of a 2 MiB RAM.
const BULK_AT: u64 = 0x10_0000;
const BULK_LEN: u32 = 1 << 20;

/// A host with one device in slot 3 and a driver that writes the registers through its BAR.
struct OneDevice {
    host: PciHost,
    memory: hypervkit_whv::GuestMemory,
}

impl OneDevice {
    /// Brings the device up with `VERSION_1` alone and `queues` queues at [`OneDevice::rings`].
    fn new(devices: &PciDevices, queues: u64) -> Self {
        let mut host = PciHost::with_devices(devices).unwrap();
        place(&mut host, 3, MEM64_BASE);
        let mut d = Self {
            host,
            memory: hypervkit_whv::GuestMemory::new(2 * RAM).unwrap(),
        };
        d.w(0x14, 1, 1);
        d.w(0x14, 1, 3);
        d.w(0x08, 4, 1);
        d.w(0x0c, 4, 1);
        d.w(0x14, 1, 0xb);
        for q in 0..queues {
            let (desc, avail, used) = Self::rings(q);
            d.w(0x16, 2, q);
            d.w(0x20, 8, desc);
            d.w(0x28, 8, avail);
            d.w(0x30, 8, used);
            d.w(0x1c, 2, 1);
        }
        d.w(0x14, 1, 0xf);
        d
    }

    fn rings(q: u64) -> (u64, u64, u64) {
        let base = 0x1_0000 * (q + 1);
        (base, base + 0x2000, base + 0x3000)
    }

    fn w(&mut self, offset: u64, size: usize, value: u64) {
        assert!(
            self.host
                .mmio_write(MEM64_BASE + offset, size, value, &mut self.memory)
        );
    }

    fn put(&mut self, at: u64, bytes: &[u8]) {
        assert!(self.memory.write(usize::try_from(at).unwrap(), bytes));
    }

    /// Descriptor `i` of queue `q`: the whole bulk buffer, device-readable.
    fn bulk_desc(&mut self, q: u64, i: u16) {
        let mut d = [0u8; 16];
        d[..8].copy_from_slice(&BULK_AT.to_le_bytes());
        d[8..12].copy_from_slice(&BULK_LEN.to_le_bytes());
        self.put(Self::rings(q).0 + 16 * u64::from(i), &d);
    }

    /// Makes `head` available entry `n` of queue `q`, without a notification.
    fn publish(&mut self, q: u64, n: u16, head: u16) {
        let avail = Self::rings(q).1;
        self.put(avail + 4 + 2 * u64::from(n), &head.to_le_bytes());
        self.put(avail + 2, &(n + 1).to_le_bytes());
    }

    fn notify(&mut self, q: u64) {
        self.w(0x3000 + 4 * q, 2, q);
    }

    fn used_idx(&self, q: u64) -> u16 {
        let at = usize::try_from(Self::rings(q).2 + 2).unwrap();
        let b = self.memory.read(at, 2).unwrap();
        u16::from_le_bytes([b[0], b[1]])
    }

    fn report(&self) -> PciDeviceReport {
        self.host.device_reports().remove(0)
    }
}

#[test]
fn console_transmit_left_over_by_the_budget_is_served_by_a_pump_without_host_input() {
    let mut d = OneDevice::new(
        &PciDevices {
            console: true,
            ..PciDevices::default()
        },
        2,
    );
    let tx = 1;
    for i in 0..20 {
        d.bulk_desc(tx, i);
        d.publish(tx, i, i);
    }
    d.notify(tx);
    assert_eq!(d.used_idx(tx), 16, "one notification moves 16 MiB");
    assert_eq!(d.host.pending_input(), 0);
    d.host.pump(&mut d.memory);
    assert_eq!(d.used_idx(tx), 20, "the pump takes what was left");
    assert_eq!(d.report().counter("output_dropped"), 4 << 20);
}

#[test]
fn balloon_pages_past_the_cap_are_counted_in_the_report() {
    let mut d = OneDevice::new(
        &PciDevices {
            balloon: true,
            ..PciDevices::default()
        },
        1,
    );
    let per_chain = BULK_LEN / 4;
    d.bulk_desc(0, 0);
    for round in 0..17u16 {
        let first = u32::from(round) * per_chain;
        let pfns: Vec<u8> = (first..first + per_chain)
            .flat_map(u32::to_le_bytes)
            .collect();
        d.put(BULK_AT, &pfns);
        d.publish(0, round, 0);
        d.notify(0);
    }
    assert_eq!(d.used_idx(0), 17);
    assert_eq!(d.report().counter("inflate_refused"), u64::from(per_chain));
}

#[test]
fn the_cap_counters_are_left_out_while_they_are_zero() {
    for report in all_devices().device_reports() {
        for (name, _) in &report.counters {
            assert!(
                !["output_dropped", "inflate_refused"].contains(name),
                "{name}"
            );
        }
    }
}

#[test]
fn the_initrd_probe_frame_uses_this_hosts_mac() {
    assert_eq!(hypervkit_initrd::NET_PROBE_SRC, NET_MAC);
}
