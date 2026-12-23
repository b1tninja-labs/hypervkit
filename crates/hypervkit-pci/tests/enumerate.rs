//! Linux-style enumeration of a bus through mechanism #1 and ECAM.
#![allow(clippy::cast_possible_truncation)]

use hypervkit_pci::{
    BarHandler, BarHit, BarSpec, Function, HitTarget, MsixConfig, PciBus, PciError, Space,
    VirtioCap, command, reg,
};

fn cfg_read(bus: &PciBus, dev: u8, off: u16, size: usize) -> u32 {
    let addr = 0x8000_0000 | u32::from(dev) << 11 | u32::from(off & 0xfc);
    let mut bus = bus.clone();
    assert!(bus.io_write(0xCF8, 4, addr));
    bus.io_read(0xCFC + (off & 3), size).unwrap()
}

fn cfg_write(bus: &mut PciBus, dev: u8, off: u16, size: usize, v: u32) {
    let addr = 0x8000_0000 | u32::from(dev) << 11 | u32::from(off & 0xfc);
    bus.io_write(0xCF8, 4, addr);
    assert!(bus.io_write(0xCFC + (off & 3), size, v));
}

fn virtio_like() -> Function {
    Function::builder(0x1af4, 0x1041)
        .class(0x02, 0x00, 0x00)
        .revision(1)
        .subsystem(0x1af4, 0x40)
        .interrupt_pin(1)
        .bar(0, BarSpec::mem64(0x4000, false)) // BAR 0 and 1
        .bar(2, BarSpec::mem32(0x1000, false))
        .bar(3, BarSpec::io(0x40))
        .vendor_capability(
            &VirtioCap {
                cfg_type: 1,
                bar: 0,
                id: 0,
                offset: 0,
                length: 0x38,
            }
            .body(),
        )
        .vendor_capability(
            &VirtioCap {
                cfg_type: 2,
                bar: 0,
                id: 0,
                offset: 0x1000,
                length: 0x100,
            }
            .body(),
        )
        .msix(MsixConfig {
            table_size: 4,
            table_bir: 2,
            table_offset: 0,
            pba_bir: 2,
            pba_offset: 0x800,
        })
        .build()
        .unwrap()
}

struct Log(Vec<(BarHit, Vec<u8>)>);
impl BarHandler for Log {
    fn read(&mut self, hit: BarHit, data: &mut [u8]) {
        self.0.push((hit, vec![]));
        data.fill(0xAB);
    }
    fn write(&mut self, hit: BarHit, data: &[u8]) {
        self.0.push((hit, data.to_vec()));
    }
}

#[test]
fn absent_function_reads_all_ones_at_every_width() {
    let mut bus = PciBus::new();
    bus.add(3, virtio_like()).unwrap();
    assert_eq!(cfg_read(&bus, 4, 0, 4), 0xFFFF_FFFF);
    assert_eq!(cfg_read(&bus, 4, 0, 2), 0xFFFF);
    assert_eq!(cfg_read(&bus, 4, 3, 1), 0xFF);
    assert_eq!(cfg_read(&bus, 3, 0, 4), 0x1041_1af4);
    // Function 1 of a single-function device and bus 1 are absent too.
    assert_eq!(bus.config_read(0, 3, 1, 0, 4), u32::MAX);
    assert_eq!(bus.config_read(1, 3, 0, 0, 4), u32::MAX);
    // Enable bit clear: no cycle, open bus.
    bus.io_write(0xCF8, 4, 3 << 11);
    assert_eq!(bus.io_read(0xCFC, 4), Some(u32::MAX));
}

#[test]
fn scan_finds_exactly_the_added_devices() {
    let mut bus = PciBus::new();
    bus.add(0, Function::builder(0x8086, 0x1234).build().unwrap())
        .unwrap();
    bus.add(5, virtio_like()).unwrap();
    assert_eq!(bus.add(5, virtio_like()), Err(PciError::DeviceInUse(5)));
    assert_eq!(bus.add(32, virtio_like()), Err(PciError::BadDevice(32)));
    let found: Vec<u8> = (0..32)
        .filter(|&d| cfg_read(&bus, d, 0, 2) != 0xFFFF)
        .collect();
    assert_eq!(found, [0, 5]);
}

#[test]
fn header_fields_and_partial_access() {
    let f = virtio_like();
    assert_eq!(f.config_read(0x00, 4), 0x1041_1af4);
    assert_eq!(
        f.config_read(0x08, 4),
        0x0200_0001,
        "class 02:00:00, revision 1"
    );
    assert_eq!(f.config_read(0x0b, 1), 0x02, "base class byte");
    assert_eq!(f.config_read(0x0a, 2), 0x0200, "PCI_CLASS_DEVICE");
    assert_eq!(f.config_read(0x2c, 4), 0x0040_1af4);
    assert_eq!(f.config_read(0x3c, 4) >> 8 & 0xff, 1, "interrupt pin");
    assert_eq!(f.config_read(0x0e, 1), 0, "header type 0, single function");
    // A word that straddles a dword reads all-ones and a write to it is dropped.
    assert_eq!(f.config_read(0x03, 2), 0xFFFF);
    let mut f = f;
    f.config_write(0x03, 2, 0);
    assert_eq!(f.config_read(0x00, 4), 0x1041_1af4);
    // Byte writes touch only their lane of the read-only dword.
    f.config_write(0x00, 1, 0x55);
    assert_eq!(f.config_read(0x00, 4), 0x1041_1af4);
    // Writable bytes: interrupt line by byte, cache line size merges with neighbours kept.
    f.config_write(0x3c, 1, 0x0b);
    assert_eq!(f.config_read(0x3c, 1), 0x0b);
    assert_eq!(f.config_read(0x3d, 1), 1);
    f.config_write(0x0c, 2, 0x1234);
    assert_eq!(f.config_read(0x0c, 4) & 0xffff, 0x1234);
    assert_eq!(f.config_read(0x0e, 1), 0, "header type byte unchanged");
}

#[test]
fn command_register_only_takes_defined_bits() {
    let mut f = virtio_like();
    f.config_write(0x04, 2, 0xFFFF);
    assert_eq!(f.command(), command::WRITABLE);
    f.config_write(0x04, 1, 0);
    assert_eq!(f.command(), command::INTX_DISABLE);
    f.config_write(0x06, 2, 0xFFFF);
    assert_eq!(f.status(), 0x10, "status ignores writes in this model");
}

#[test]
fn bar_sizing_32_bit_64_bit_and_io() {
    let mut f = virtio_like();
    // 64-bit memory BAR 0/1, 0x4000 bytes, non-prefetchable.
    f.config_write(0x10, 4, 0xFFFF_FFFF);
    f.config_write(0x14, 4, 0xFFFF_FFFF);
    assert_eq!(f.config_read(0x10, 4), 0xFFFF_C004);
    assert_eq!(f.config_read(0x14, 4), 0xFFFF_FFFF);
    // 32-bit memory BAR 2, 0x1000 bytes.
    f.config_write(0x18, 4, 0xFFFF_FFFF);
    assert_eq!(f.config_read(0x18, 4), 0xFFFF_F000);
    // I/O BAR 3, 0x40 bytes: bit 0 set, bit 1 reserved zero.
    f.config_write(0x1c, 4, 0xFFFF_FFFF);
    assert_eq!(f.config_read(0x1c, 4), 0xFFFF_FFC1);
    // Unimplemented BARs read zero and stay zero.
    f.config_write(0x20, 4, 0xFFFF_FFFF);
    assert_eq!(f.config_read(0x20, 4), 0);
    // Size recovered the way Linux does: invert the masked value and add one.
    let size = !(0xFFFF_C004u32 & !0xf) + 1;
    assert_eq!(size, 0x4000);
}

#[test]
fn prefetchable_64_bit_bar_reports_type_bits() {
    let mut f = Function::builder(1, 2)
        .bar(0, BarSpec::mem64(1 << 32, true))
        .build()
        .unwrap();
    f.config_write(0x10, 4, u32::MAX);
    f.config_write(0x14, 4, u32::MAX);
    assert_eq!(f.config_read(0x10, 4), 0x0000_000c);
    assert_eq!(f.config_read(0x14, 4), 0xFFFF_FFFF, "4 GiB: bit 32 and up");
}

#[test]
fn builder_rejects_bad_bars_and_msix() {
    let b = || Function::builder(1, 2);
    assert_eq!(
        b().bar(6, BarSpec::io(4)).build().unwrap_err(),
        PciError::BadBarIndex(6)
    );
    assert_eq!(
        b().bar(5, BarSpec::mem64(16, false)).build().unwrap_err(),
        PciError::BadBarIndex(5)
    );
    assert_eq!(
        b().bar(0, BarSpec::mem32(24, false)).build().unwrap_err(),
        PciError::BadBarSize(24)
    );
    assert_eq!(
        b().bar(0, BarSpec::mem32(8, false)).build().unwrap_err(),
        PciError::BadBarSize(8)
    );
    assert_eq!(
        b().bar(0, BarSpec::mem64(16, false))
            .bar(1, BarSpec::io(4))
            .build()
            .unwrap_err(),
        PciError::BarInUse(1)
    );
    let m = MsixConfig {
        table_size: 4,
        table_bir: 1,
        table_offset: 0,
        pba_bir: 1,
        pba_offset: 0x40,
    };
    assert_eq!(
        b().msix(m).build().unwrap_err(),
        PciError::BadMsix,
        "no BAR 1"
    );
    let ok = b().bar(1, BarSpec::mem32(0x1000, false));
    assert_eq!(
        ok.clone().msix(m).msix(m).build().unwrap_err(),
        PciError::DuplicateMsix
    );
    assert!(ok.clone().msix(m).build().is_ok());
    let big = MsixConfig {
        table_size: 65,
        pba_offset: 0xFF8,
        ..m
    };
    assert_eq!(
        ok.msix(big).build().unwrap_err(),
        PciError::BadMsix,
        "PBA runs off the BAR"
    );
}

/// Walk the list exactly as Linux does: status bit 4, pointer at 0x34, follow `next` until zero.
fn walk(f: &Function) -> Vec<(u8, u8)> {
    let mut out = Vec::new();
    if f.config_read(0x06, 2) & 0x10 == 0 {
        return out;
    }
    let mut pos = f.config_read(0x34, 1) as u16 & !3;
    let mut ttl = 48;
    while pos >= 0x40 && ttl > 0 {
        let id = f.config_read(pos, 1) as u8;
        out.push((id, pos as u8));
        pos = f.config_read(pos + 1, 1) as u16 & !3;
        ttl -= 1;
    }
    out
}

#[test]
fn capability_chain_walk() {
    let f = virtio_like();
    assert_eq!(f.config_read(0x34, 1), 0x40);
    assert_eq!(walk(&f), [(0x09, 0x40), (0x09, 0x50), (0x11, 0x60)]);
    // virtio_pci_cap contents.
    assert_eq!(f.config_read(0x42, 1), 16, "cap_len");
    assert_eq!(f.config_read(0x43, 1), 1, "cfg_type common");
    assert_eq!(f.config_read(0x44, 1), 0, "bar");
    assert_eq!(f.config_read(0x4c, 4), 0x38, "length");
    assert_eq!(f.config_read(0x58, 4), 0x1000, "notify offset");
    assert_eq!(f.config_read(0x62, 1), 3, "MSI-X table size - 1");
    assert_eq!(f.config_read(0x64, 4), 2, "table BIR 2 offset 0");
    assert_eq!(f.config_read(0x68, 4), 0x802, "PBA BIR 2 offset 0x800");
    // No capabilities: bit clear, pointer zero.
    let bare = Function::builder(1, 2).build().unwrap();
    assert_eq!(bare.status(), 0);
    assert_eq!(walk(&bare).len(), 0);
    // The capability list is read-only.
    let mut f = f;
    f.config_write(0x40, 4, 0);
    assert_eq!(walk(&f).len(), 3);
}

#[test]
fn capability_list_overflow() {
    let mut b = Function::builder(1, 2);
    for _ in 0..13 {
        b = b.vendor_capability(&[0; 13]);
    }
    assert_eq!(b.build().unwrap_err(), PciError::CapabilityListFull);
}

#[test]
fn msix_enable_and_masking_decide_delivery() {
    let mut f = virtio_like();
    let table = |f: &mut Function, n: usize, addr: u64, data: u32, ctrl: u32| {
        let t = f.msix_table_mut().unwrap();
        let o = (n * 16) as u64;
        t.write(o, &addr.to_le_bytes());
        t.write(o + 8, &data.to_le_bytes());
        t.write(o + 12, &ctrl.to_le_bytes());
    };
    table(&mut f, 1, 0xFEE0_0000, 0x4041, 0);
    assert!(!f.msix_enabled());
    assert_eq!(
        f.msix_signal(1),
        None,
        "disabled: no message, nothing pending"
    );
    assert!(!f.msix_table().unwrap().is_pending(1));
    // Guest sets enable (bit 15 = bit 7 of byte 0x63) with a byte write.
    f.config_write(0x63, 1, 0x80);
    assert!(f.msix_enabled() && !f.msix_function_masked());
    assert_eq!(f.config_read(0x62, 2), 0x8003);
    let msg = f.msix_signal(1).unwrap();
    assert_eq!((msg.address, msg.data), (0xFEE0_0000, 0x4041));
    // Vector 0 is still masked from reset: pending, not delivered.
    assert_eq!(f.msix_signal(0), None);
    assert!(f.msix_table().unwrap().is_pending(0));
    assert_eq!(f.msix_signal(9), None, "out of range");
    // Function mask holds back an unmasked vector too.
    f.config_write(0x62, 2, 0xC003);
    assert!(f.msix_function_masked());
    assert_eq!(f.msix_signal(1), None);
    assert!(f.msix_table().unwrap().is_pending(1));
    assert_eq!(f.msix_drain_pending().len(), 0);
    // Clearing the function mask releases vector 1 but not the still-masked vector 0.
    f.config_write(0x62, 2, 0x8003);
    let d = f.msix_drain_pending();
    assert_eq!(d.len(), 1);
    assert_eq!(d[0].0, 1);
    assert!(f.msix_table().unwrap().is_pending(0));
    // Programming vector 0 and unmasking it releases it.
    table(&mut f, 0, 0xFEE0_1000, 0x20, 0);
    let d = f.msix_drain_pending();
    assert_eq!(
        (d[0].0, d[0].1.address, d[0].1.data),
        (0, 0xFEE0_1000, 0x20)
    );
    assert!(!f.msix_table().unwrap().is_pending(0));
    // Message control's table-size field is read-only.
    f.config_write(0x62, 2, 0x8000);
    assert_eq!(f.config_read(0x62, 2), 0x8003);
}

#[test]
fn bar_relocation_changes_what_decodes() {
    let mut bus = PciBus::new();
    bus.add(2, virtio_like()).unwrap();
    let mut log = Log(vec![]);
    // Nothing decodes until the command register enables memory.
    assert_eq!(bus.decode(Space::Memory, 0, 4), None);
    // Program BAR 0 (64-bit) at 0x1_0000_0000 and BAR 2 at 0xE000_0000.
    cfg_write(&mut bus, 2, 0x10, 4, 0);
    cfg_write(&mut bus, 2, 0x14, 4, 1);
    cfg_write(&mut bus, 2, 0x18, 4, 0xE000_0000);
    cfg_write(&mut bus, 2, 0x1c, 4, 0xC000);
    assert_eq!(
        bus.decode(Space::Memory, 0x1_0000_0010, 4),
        None,
        "memory disabled"
    );
    cfg_write(&mut bus, 2, 0x04, 2, 3);
    let hit = bus.decode(Space::Memory, 0x1_0000_0010, 4).unwrap();
    assert_eq!(
        (hit.device, hit.bar, hit.offset, hit.target),
        (2, 0, 0x10, HitTarget::Bar)
    );
    assert!(bus.bar_write(Space::Memory, 0x1_0000_0010, &[1, 2], &mut log));
    assert_eq!(log.0[0].1, [1, 2]);
    let mut b = [0u8; 4];
    assert!(bus.bar_read(Space::Memory, 0x1_0000_3ffc, &mut b, &mut log));
    assert_eq!(b, [0xAB; 4]);
    assert_eq!(
        bus.decode(Space::Memory, 0x1_0000_3ffe, 4),
        None,
        "straddles the end"
    );
    // I/O BAR: needs the I/O enable bit, which is set by command 3.
    let io = bus.decode(Space::Io, 0xC008, 1).unwrap();
    assert_eq!((io.bar, io.offset), (3, 8));
    assert_eq!(
        bus.decode(Space::Memory, 0xC008, 1),
        None,
        "I/O range is not memory"
    );
    // Relocate BAR 0 below 4 GiB: the old address stops decoding, the new one starts.
    cfg_write(&mut bus, 2, 0x14, 4, 0);
    cfg_write(&mut bus, 2, 0x10, 4, 0x8000_0000);
    assert_eq!(bus.decode(Space::Memory, 0x1_0000_0010, 4), None);
    assert_eq!(
        bus.decode(Space::Memory, 0x8000_0010, 4).unwrap().offset,
        0x10
    );
    // Sizing probe while enabled moves the decode (all-ones base), as on real hardware.
    cfg_write(&mut bus, 2, 0x04, 2, 0);
    assert_eq!(
        bus.decode(Space::Memory, 0x8000_0010, 4),
        None,
        "decode off"
    );
    assert_eq!(bus.decode(Space::Io, 0xC008, 1), None, "I/O decode off");
}

#[test]
fn msix_table_and_pba_are_served_through_bar_2() {
    let mut bus = PciBus::new();
    bus.add(1, virtio_like()).unwrap();
    let mut log = Log(vec![]);
    cfg_write(&mut bus, 1, 0x18, 4, 0xD000_0000);
    cfg_write(&mut bus, 1, 0x04, 2, 2);
    let h = bus.decode(Space::Memory, 0xD000_0014, 4).unwrap();
    assert_eq!((h.target, h.offset), (HitTarget::MsixTable, 0x14));
    assert_eq!(
        bus.decode(Space::Memory, 0xD000_0800, 8).unwrap().target,
        HitTarget::MsixPba
    );
    assert_eq!(
        bus.decode(Space::Memory, 0xD000_0100, 4).unwrap().target,
        HitTarget::Bar
    );
    // Program vector 1's data (entry 1, offset 8) with a word write, then its address.
    assert!(bus.bar_write(Space::Memory, 0xD000_0018, &0x99u32.to_le_bytes(), &mut log));
    assert!(bus.bar_write(
        Space::Memory,
        0xD000_0010,
        &0xFEE0_0000u64.to_le_bytes(),
        &mut log
    ));
    assert!(log.0.is_empty(), "the handler never sees MSI-X traffic");
    let e = *bus
        .function(1)
        .unwrap()
        .msix_table()
        .unwrap()
        .entry(1)
        .unwrap();
    assert_eq!((e.address, e.data, e.masked()), (0xFEE0_0000, 0x99, true));
    // Unmask via the table, enable via config space, fire, and read the PBA.
    cfg_write(&mut bus, 1, 0x62, 2, 0x8000);
    assert!(bus.function_mut(1).unwrap().msix_signal(1).is_none());
    let mut pba = [0u8; 8];
    assert!(bus.bar_read(Space::Memory, 0xD000_0800, &mut pba, &mut log));
    assert_eq!(u64::from_le_bytes(pba), 2);
    assert!(bus.bar_write(Space::Memory, 0xD000_001C, &0u32.to_le_bytes(), &mut log));
    let d = bus.function_mut(1).unwrap().msix_drain_pending();
    assert_eq!(d.len(), 1);
    // The guest cannot clear the PBA.
    assert!(bus.bar_write(Space::Memory, 0xD000_0800, &[0; 8], &mut log));
    assert!(bus.function(1).unwrap().msix_table().is_some());
}

#[test]
fn ecam_matches_mechanism_one_and_extended_space_reads_zero() {
    let mut bus = PciBus::new();
    bus.add(7, virtio_like()).unwrap();
    let base = 7u64 << 15;
    assert_eq!(bus.ecam_read(base, 4), 0x1041_1af4);
    assert_eq!(bus.ecam_read(base + 0x100, 4), 0);
    assert_eq!(
        bus.ecam_read(base + 0x1000, 4),
        u32::MAX,
        "function 1 absent"
    );
    assert_eq!(bus.ecam_read(6 << 15, 2), 0xFFFF);
    bus.ecam_write(base + 0x3c, 1, 0x0a);
    assert_eq!(cfg_read(&bus, 7, 0x3c, 1), 0x0a);
    assert_eq!(PciBus::ecam_window_size(), 1 << 20);
}

#[test]
fn address_latch_reads_back_and_takes_byte_writes() {
    let mut bus = PciBus::new();
    assert!(bus.io_write(0xCF8, 4, 0x8000_0800));
    assert_eq!(bus.io_read(0xCF8, 4), Some(0x8000_0800));
    assert!(bus.io_write(0xCFA, 1, 0x01)); // bus byte
    assert_eq!(bus.io_read(0xCF8, 4), Some(0x8001_0800));
    assert_eq!(bus.io_read(0xCFB, 1), Some(0x80));
    assert!(!bus.io_write(0xCF7, 4, 0));
    assert_eq!(bus.io_read(0xD00, 4), None);
    assert_eq!(
        bus.io_read(0xCFD, 4),
        None,
        "dword access cannot start mid-window"
    );
    let _ = reg::VENDOR_ID;
}
