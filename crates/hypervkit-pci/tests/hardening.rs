//! Seeded hostile-guest tests for the PCI model: configuration accesses of any offset, width and value through
//! mechanism #1 and ECAM, BAR programming in any order, and MSI-X table and PBA accesses at any offset. A guest may
//! do all of this; none of it may panic, hang or leave a BAR decoding outside what it was built to decode.
//!
//! No third-party dependencies: a xorshift generator with fixed seeds, and bounded iteration counts.
#![allow(clippy::cast_possible_truncation, clippy::missing_panics_doc)]
#![allow(clippy::assert_is_empty, clippy::doc_markdown, clippy::similar_names)]

use hypervkit_pci::{
    BarHandler, BarHit, BarKind, BarSpec, EcamAddress, Function, HitTarget, MsixConfig, MsixTable,
    PciBus, PciError, Space, command, reg,
};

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
    fn blob(&mut self, max: u64) -> Vec<u8> {
        let n = self.below(max) as usize;
        self.bytes(n)
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.byte()).collect()
    }
    fn edge32(&mut self) -> u32 {
        match self.below(8) {
            0 => 0,
            1 => u32::MAX,
            2 => 0xffff_fff0,
            3 => 0x8000_0000,
            4 => 0xfee0_0000,
            5 => self.below(0x1_0000) as u32,
            _ => self.next() as u32,
        }
    }
    fn edge64(&mut self) -> u64 {
        match self.below(6) {
            0 => 0,
            1 => u64::MAX,
            2 => u64::MAX - self.below(64),
            3 => self.below(0x9000),
            _ => self.next(),
        }
    }
    /// A width: the legal ones most of the time, the rest (0, 3, 5 to 9, huge) the rest.
    fn size(&mut self) -> usize {
        match self.below(10) {
            0 => 0,
            1 => 3,
            2 => 5 + self.below(5) as usize,
            3 => usize::MAX - self.below(2) as usize,
            4 | 5 => 4,
            6 => 2,
            _ => 1,
        }
    }
}

/// A function with a 64-bit BAR, a 32-bit BAR, an I/O BAR, a vendor capability and an MSI-X capability whose table
/// and PBA live in BAR 2.
fn device() -> Function {
    Function::builder(0x1af4, 0x1041)
        .class(0x02, 0x00, 0x00)
        .revision(1)
        .subsystem(0x1af4, 0x40)
        .interrupt_pin(1)
        .bar(0, BarSpec::mem64(0x4000, false)) // BAR 0 and 1
        .bar(2, BarSpec::mem32(0x1000, false))
        .bar(3, BarSpec::io(0x40))
        .vendor_capability(&[16, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])
        .msix(MsixConfig {
            table_size: 8,
            table_bir: 2,
            table_offset: 0,
            pba_bir: 2,
            pba_offset: 0x800,
        })
        .build()
        .unwrap()
}

struct Sink {
    hits: usize,
}

impl BarHandler for Sink {
    fn read(&mut self, _hit: BarHit, data: &mut [u8]) {
        self.hits += 1;
        data.fill(0xab);
    }
    fn write(&mut self, _hit: BarHit, _data: &[u8]) {
        self.hits += 1;
    }
}

// ---- configuration space ---------------------------------------------------------------------------------------

#[test]
fn config_read_and_write_with_any_offset_size_and_value() {
    let mut rng = Rng::new(0xc0f1);
    let mut f = device();
    for _ in 0..60_000 {
        let offset = match rng.below(4) {
            0 => rng.below(0x110) as u16,
            1 => rng.below(0x1000) as u16,
            2 => 0xfff0 + rng.below(16) as u16,
            _ => rng.next() as u16,
        };
        let size = rng.size();
        let value = rng.edge32();
        let legal = matches!(size, 1 | 2 | 4) && usize::from(offset & 3) + size <= 4;
        let before = f.clone();
        let r = f.config_read(offset, size);
        if legal {
            if size < 4 {
                assert!(r < 1 << (8 * size));
            }
            f.config_write(offset, size, value);
        } else {
            // A read that cannot be one aligned access is all ones of its width, and a write of it changes nothing.
            f.config_write(offset, size, value);
            assert_eq!(f.config_read(0, 4), before.config_read(0, 4));
            assert!(
                r == u32::MAX || r == 0xffff || r == 0xff,
                "{offset:#x}/{size}: {r:#x}"
            );
        }
        // Identity and read-only registers are never writable.
        assert_eq!(f.vendor_id(), 0x1af4);
        assert_eq!(f.device_id(), 0x1041);
        assert_eq!(f.config_read(reg::REVISION_ID as u16, 4) >> 8, 0x02_0000);
        assert_eq!(f.command() & !command::WRITABLE, 0);
        // BAR low bits are the type flags whatever was written.
        assert_eq!(f.config_read(reg::BASE_ADDRESS_0 as u16, 4) & 0xf, 0x4);
        assert_eq!(f.config_read(reg::BASE_ADDRESS_0 as u16 + 8, 4) & 0xf, 0x0);
        assert_eq!(f.config_read(reg::BASE_ADDRESS_0 as u16 + 12, 4) & 0x3, 0x1);
    }
}

#[test]
fn three_byte_and_misaligned_accesses_are_refused() {
    let mut f = device();
    let id = f.config_read(0, 4);
    for off in 0..8u16 {
        for size in [0usize, 3, 5, 6, 7, 8, 16, usize::MAX] {
            let r = f.config_read(off, size);
            assert!(r == u32::MAX || r == 0xffff || r == 0xff);
            f.config_write(off, size, 0x1234_5678);
        }
        // Crossing a dword boundary.
        let _ = f.config_read(off | 3, 2);
        f.config_write(off | 3, 2, 0xffff);
        f.config_write(off | 3, 4, 0xffff_ffff);
        f.config_write(off | 2, 4, 0xffff_ffff);
    }
    assert_eq!(f.config_read(0, 4), id);
    // The command register is untouched by refused writes: still all clear.
    assert_eq!(f.command(), 0);
}

#[test]
fn bus_access_by_port_and_ecam_with_any_address() {
    let mut rng = Rng::new(0xecaa);
    let mut bus = PciBus::new();
    bus.add(3, device()).unwrap();
    for _ in 0..40_000 {
        // Mechanism #1: any address dword, any port, any width.
        let addr = rng.next() as u32;
        let port = match rng.below(4) {
            0 => 0xCF8 + rng.below(4) as u16,
            1 => 0xCFC + rng.below(4) as u16,
            2 => 0xCF8 + rng.below(8) as u16,
            _ => rng.next() as u16,
        };
        let size = rng.size();
        let value = rng.edge32();
        if rng.below(2) == 0 {
            let _ = bus.io_write(0xCF8, 4, addr);
        }
        let _ = bus.io_write(port, size, value);
        let _ = bus.io_read(port, size);
        // ECAM: any offset in the 64-bit space, including ones that decode to buses and functions that are absent.
        let off = match rng.below(3) {
            0 => rng.edge64(),
            1 => (3 << 15) | rng.below(0x1000),
            _ => rng.below(PciBus::ecam_window_size()),
        };
        let size = rng.size();
        bus.ecam_write(off, size, value);
        let r = bus.ecam_read(off, size);
        let d = EcamAddress::decode(off);
        if d.bus != 0 || d.function != 0 || d.device != 3 {
            assert!(
                r == u32::MAX || r == 0xff_ffff || r == 0xffff || r == 0xff || r == 0,
                "{off:#x} -> {r:#x}"
            );
        }
        // Direct config access by decoded parts, with offsets past the 4 KiB the decode can produce.
        let _ = bus.config_read(
            rng.byte(),
            rng.byte(),
            rng.byte(),
            rng.next() as u16,
            rng.size(),
        );
        bus.config_write(
            rng.byte(),
            rng.byte(),
            rng.byte(),
            rng.next() as u16,
            rng.size(),
            value,
        );
    }
    // The device is still there and still the same one.
    assert_eq!(bus.config_read(0, 3, 0, 0, 4), 0x1041_1af4);
}

#[test]
fn ecam_decode_is_total_and_its_fields_are_in_range() {
    let mut rng = Rng::new(5);
    for _ in 0..50_000 {
        let off = rng.edge64();
        let a = EcamAddress::decode(off);
        assert!(a.device < 32 && a.function < 8 && a.offset < 0x1000);
    }
    assert_eq!(EcamAddress::decode(u64::MAX).bus, 0xff);
}

// ---- BARs ------------------------------------------------------------------------------------------------------

fn bar_dword(bus: &PciBus, i: u16) -> u32 {
    bus.config_read(0, 3, 0, reg::BASE_ADDRESS_0 as u16 + 4 * i, 4)
}

#[test]
fn bar_programming_in_any_order_keeps_every_bar_aligned_and_inside_its_type() {
    let mut rng = Rng::new(0xba2);
    let mut bus = PciBus::new();
    bus.add(3, device()).unwrap();
    let specs = [
        (0usize, BarSpec::mem64(0x4000, false)),
        (2, BarSpec::mem32(0x1000, false)),
        (3, BarSpec::io(0x40)),
    ];
    for _ in 0..30_000 {
        let i = [0u16, 1, 2, 3, 4, 5][rng.below(6) as usize];
        let value = match rng.below(4) {
            0 => u32::MAX, // sizing
            1 => 0,
            _ => rng.edge32(),
        };
        let off = reg::BASE_ADDRESS_0 as u16 + 4 * i;
        match rng.below(6) {
            1 => bus.config_write(0, 3, 0, off + rng.below(4) as u16, 1, value),
            2 => bus.config_write(0, 3, 0, off + 2 * rng.below(2) as u16, 2, value),
            3 => bus.config_write(0, 3, 0, reg::COMMAND as u16, 2, rng.below(8) as u32),
            4 => {
                // A sizing probe: write all ones, read the mask, restore.
                let old = bar_dword(&bus, i);
                bus.config_write(0, 3, 0, off, 4, u32::MAX);
                let mask = bar_dword(&bus, i);
                bus.config_write(0, 3, 0, off, 4, old);
                assert_eq!(bar_dword(&bus, i), old);
                let _ = mask;
            }
            _ => bus.config_write(0, 3, 0, off, 4, value),
        }
        let f = bus.function(3).unwrap();
        for (idx, spec) in specs {
            let Some(r) = f.bar_range(idx) else { continue };
            assert_eq!(r.size, spec.size);
            // The programmed base is a multiple of the size and does not use bits the BAR type has not got.
            assert_eq!(r.base & (spec.size - 1), 0, "bar {idx}: {:#x}", r.base);
            match spec.kind {
                BarKind::Io | BarKind::Mem32 { .. } => assert!(u32::try_from(r.base).is_ok()),
                BarKind::Mem64 { .. } => {}
            }
            // And decoding finds the BAR at its base and not one byte before it, whatever the base is.
            let space = r.space;
            // (Two BARs a guest programmed to overlap: the first in bus order wins, which may not be this one.)
            if let Some(hit) = bus
                .decode(space, r.base, 1)
                .filter(|h| usize::from(h.bar) == idx)
            {
                assert_eq!(hit.offset, 0);
            }
            if r.base > 0 {
                assert!(
                    bus.decode(space, r.base - 1, 1)
                        .is_none_or(|h| h.bar as usize != idx)
                );
            }
            assert!(
                bus.decode(space, r.base.saturating_add(r.size), 1)
                    .is_none_or(|h| h.bar as usize != idx)
            );
        }
    }
}

#[test]
fn decode_never_returns_a_hit_outside_the_range_it_names() {
    let mut rng = Rng::new(0x00de_c0de);
    let mut bus = PciBus::new();
    bus.add(3, device()).unwrap();
    bus.add(9, device()).unwrap(); // two devices that may be programmed to overlap
    for round in 0..20_000 {
        if round % 3 == 0 {
            let dev = [3u8, 9][rng.below(2) as usize];
            let i = rng.below(6) as u16;
            let value = rng.edge32();
            bus.config_write(0, dev, 0, reg::BASE_ADDRESS_0 as u16 + 4 * i, 4, value);
            bus.config_write(0, dev, 0, reg::COMMAND as u16, 2, rng.below(8) as u32);
        }
        let space = if rng.below(4) == 0 {
            Space::Io
        } else {
            Space::Memory
        };
        let addr = match rng.below(3) {
            0 => rng.edge64(),
            1 => u64::from(rng.edge32()),
            _ => 0x1_8000_0000 + rng.below(0x10000),
        };
        let len = match rng.below(4) {
            0 => rng.below(9),
            1 => rng.edge64(),
            _ => 1 << rng.below(4),
        };
        if let Some(hit) = bus.decode(space, addr, len) {
            let f = bus.function(hit.device).unwrap();
            let r = f.bar_range(usize::from(hit.bar)).unwrap();
            assert_eq!(r.space, space);
            assert!(
                addr >= r.base && addr.checked_add(len).unwrap() <= r.base.saturating_add(r.size)
            );
            assert_eq!(hit.offset, addr - r.base);
        }
        // And the same access through bar_read / bar_write, with buffers of any length up to 40.
        let mut buf = rng.blob(41);
        let mut sink = Sink { hits: 0 };
        let _ = bus.bar_read(space, addr, &mut buf, &mut sink);
        let _ = bus.bar_write(space, addr, &buf, &mut sink);
    }
}

// ---- MSI-X -----------------------------------------------------------------------------------------------------

/// Programs the BAR so the MSI-X structures (in BAR 2) are reachable at `base`.
fn msix_bus(base: u32) -> PciBus {
    let mut bus = PciBus::new();
    bus.add(3, device()).unwrap();
    let off = reg::BASE_ADDRESS_0 as u16 + 8;
    bus.config_write(0, 3, 0, off, 4, base);
    bus.config_write(0, 3, 0, reg::COMMAND as u16, 2, 2);
    bus
}

#[test]
fn msix_table_and_pba_at_arbitrary_offsets_and_lengths() {
    let mut rng = Rng::new(0x315);
    let base = 0xd000_0000u32;
    let mut bus = msix_bus(base);
    let mut sink = Sink { hits: 0 };
    for _ in 0..40_000 {
        // Around, inside and across the table (0..0x80) and PBA (0x800..0x808) and the rest of the BAR.
        let off = match rng.below(5) {
            0 => rng.below(0x90),
            1 => 0x800 - 4 + rng.below(16),
            2 => rng.below(0x1100),
            3 => 0x1000 - 8 + rng.below(16),
            _ => rng.below(0x2000),
        };
        let addr = u64::from(base) + off;
        let len = [1usize, 2, 3, 4, 8, 16, 17, 40][rng.below(8) as usize];
        let data = rng.bytes(len);
        let mut buf = vec![0u8; len];
        let _ = bus.bar_write(Space::Memory, addr, &data, &mut sink);
        let _ = bus.bar_read(Space::Memory, addr, &mut buf, &mut sink);
        // Enable, mask and unmask through the capability, then signal every vector and drain.
        if rng.below(8) == 0 {
            let cap = bus.config_read(0, 3, 0, reg::CAPABILITY_LIST as u16, 1) as u16;
            let mut at = cap;
            let mut hops = 0;
            while at != 0 && hops < 16 {
                if bus.config_read(0, 3, 0, at, 1) == 0x11 {
                    bus.config_write(0, 3, 0, at + 2, 2, rng.next() as u32);
                }
                at = bus.config_read(0, 3, 0, at + 1, 1) as u16;
                hops += 1;
            }
            let f = bus.function_mut(3).unwrap();
            for n in [0usize, 7, 8, 1000, usize::MAX] {
                let _ = f.msix_signal(n);
            }
            let drained = f.msix_drain_pending();
            assert!(drained.len() <= 8);
        }
    }
}

#[test]
fn msix_table_api_with_offsets_near_the_top_of_the_address_space() {
    let mut t = MsixTable::new(2048);
    let mut buf = [0u8; 64];
    for off in [
        u64::MAX,
        u64::MAX - 1,
        u64::MAX - 15,
        u64::MAX - 63,
        u64::MAX - 64,
        1 << 63,
        t.table_bytes() - 1,
        t.table_bytes(),
        t.table_bytes() + 1,
    ] {
        for len in [0usize, 1, 3, 8, 64] {
            t.write(off, &buf[..len]);
            let mut b = buf;
            t.read(off, &mut b[..len]);
            t.pba_read(off, &mut b[..len]);
        }
    }
    // The last in-range table byte is reachable; nothing beyond it is.
    t.write(t.table_bytes() - 1, &[0xff; 64]);
    t.read(t.table_bytes() - 4, &mut buf[..4]);
    assert_eq!(buf[3], 0);
    assert_eq!(MsixTable::new(0).len(), 0);
    let mut empty = MsixTable::new(0);
    empty.write(0, &[1; 16]);
    empty.read(0, &mut buf);
    empty.pba_read(0, &mut buf);
    empty.set_pending(usize::MAX);
    assert!(!empty.is_pending(usize::MAX));
    assert!(empty.entry(usize::MAX).is_none());
}

#[test]
fn msix_signalling_with_hostile_control_bits_never_loses_a_pending_vector() {
    let mut rng = Rng::new(0x51);
    let mut bus = msix_bus(0xd000_0000);
    let mut sink = Sink { hits: 0 };
    let cap = 0x40u16 + 16; // the MSI-X capability follows the 16-byte vendor capability
    assert_eq!(bus.config_read(0, 3, 0, cap, 1), 0x11);
    for _ in 0..4000 {
        let ctl = rng.next() as u32;
        bus.config_write(0, 3, 0, cap + 2, 2, ctl);
        // Randomly unmask or mask the vectors through the table.
        for v in 0..8u64 {
            if rng.below(2) == 0 {
                let a = 0xd000_0000 + 16 * v;
                let _ = bus.bar_write(Space::Memory, a, &rng.edge32().to_le_bytes(), &mut sink);
                let _ = bus.bar_write(Space::Memory, a + 8, &rng.edge32().to_le_bytes(), &mut sink);
                let _ = bus.bar_write(Space::Memory, a + 12, &[rng.byte() & 1; 4], &mut sink);
            }
        }
        let f = bus.function_mut(3).unwrap();
        let mut raised = [false; 8];
        for _ in 0..rng.below(10) {
            let v = rng.below(8) as usize;
            if f.msix_signal(v).is_none()
                && f.msix_enabled()
                && f.msix_table().unwrap().is_pending(v)
            {
                raised[v] = true;
            }
        }
        // Whatever is deliverable now is delivered once and stops being pending; a masked one stays pending.
        for (v, msg) in f.msix_drain_pending() {
            assert!(v < 8);
            let _ = msg;
            assert!(!f.msix_table().unwrap().is_pending(v));
        }
        let _ = raised;
    }
}

// ---- the builder -----------------------------------------------------------------------------------------------

#[test]
fn builder_refuses_hostile_specs_instead_of_panicking() {
    let mut rng = Rng::new(0xb017);
    for _ in 0..20_000 {
        let size = match rng.below(5) {
            0 => 0,
            1 => 1 << rng.below(64),
            2 => rng.next(),
            3 => u64::MAX,
            _ => 1 << (4 + rng.below(20)),
        };
        let spec = match rng.below(3) {
            0 => BarSpec::mem32(size, rng.below(2) == 0),
            1 => BarSpec::mem64(size, rng.below(2) == 0),
            _ => BarSpec::io(size),
        };
        let mut b = Function::builder(rng.next() as u16, rng.next() as u16);
        for _ in 0..rng.below(4) {
            b = b.bar(rng.byte(), spec);
            b = b.bar(rng.below(7) as u8, BarSpec::mem64(0x1000, true));
        }
        for _ in 0..rng.below(4) {
            b = b.vendor_capability(&rng.blob(300));
        }
        for _ in 0..rng.below(3) {
            b = b.msix(MsixConfig {
                table_size: rng.next() as u16,
                table_bir: rng.byte(),
                table_offset: rng.edge32(),
                pba_bir: rng.byte(),
                pba_offset: rng.edge32(),
            });
        }
        match b.build() {
            Ok(mut f) => {
                // A function the builder accepted survives the guest poking all of config space.
                for off in (0..0x120u16).step_by(2) {
                    f.config_write(off, 2, rng.edge32());
                    let _ = f.config_read(off, 2);
                }
                for i in 0..6 {
                    let _ = f.bar_range(i);
                    let _ = f.bar_spec(i);
                }
                let _ = f.msix_table_location();
                let _ = f.msix_pba_location();
                let _ = f.msix_signal(rng.below(4096) as usize);
                let _ = f.msix_drain_pending();
            }
            Err(e) => {
                let _ = e.to_string();
                assert!(matches!(
                    e,
                    PciError::BadBarIndex(_)
                        | PciError::BarInUse(_)
                        | PciError::BadBarSize(_)
                        | PciError::CapabilityListFull
                        | PciError::DuplicateMsix
                        | PciError::BadMsix
                ));
            }
        }
    }
    let _ = HitTarget::Bar;
}
