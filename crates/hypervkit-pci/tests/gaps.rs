//! Test-gap pass over `hypervkit-pci`: BAR decode at the top of the 64-bit address space, MSI-X table and PBA
//! accesses that straddle a structure boundary, and the mechanism #1 port window checked against a small model
//! (latch lanes, data lanes, enable bit, widths) over a fixed-seed sequence of port accesses.
#![allow(clippy::cast_possible_truncation, clippy::missing_panics_doc)]

use hypervkit_pci::{
    BarHandler, BarHit, BarSpec, Function, HitTarget, MsixConfig, PciBus, Space, reg,
};

struct Sink(Vec<(HitTarget, u64, usize)>);
impl BarHandler for Sink {
    fn read(&mut self, hit: BarHit, data: &mut [u8]) {
        self.0.push((hit.target, hit.offset, data.len()));
        data.fill(0xCD);
    }
    fn write(&mut self, hit: BarHit, data: &[u8]) {
        self.0.push((hit.target, hit.offset, data.len()));
    }
}

/// BAR 0 (64-bit, 0x4000 bytes, slots 0 and 1) and BAR 2 (32-bit, 0x1000 bytes) carrying a four-vector MSI-X table at
/// 0x100 (64 bytes) and its PBA at 0x200 (8 bytes).
fn device() -> Function {
    Function::builder(0x1234, 0x5678)
        .bar(0, BarSpec::mem64(0x4000, false))
        .bar(2, BarSpec::mem32(0x1000, false))
        .msix(MsixConfig {
            table_size: 4,
            table_bir: 2,
            table_offset: 0x100,
            pba_bir: 2,
            pba_offset: 0x200,
        })
        .build()
        .unwrap()
}

fn bar_reg(i: u16) -> u16 {
    reg::BASE_ADDRESS_0 as u16 + 4 * i
}

fn bus_with_bars(bar0: u64, bar2: u32) -> PciBus {
    let mut bus = PciBus::new();
    bus.add(1, device()).unwrap();
    bus.config_write(0, 1, 0, bar_reg(0), 4, bar0 as u32);
    bus.config_write(0, 1, 0, bar_reg(1), 4, (bar0 >> 32) as u32);
    bus.config_write(0, 1, 0, bar_reg(2), 4, bar2);
    bus.config_write(0, 1, 0, reg::COMMAND as u16, 2, 2);
    bus
}

#[test]
fn a_bar_at_the_top_of_the_address_space_never_decodes_an_access_that_would_wrap() {
    let base = 0xFFFF_FFFF_FFFF_C000u64;
    let bus = bus_with_bars(base, 0xD000_0000);
    // Inside, below the very top: decodes with the right offset.
    let h = bus.decode(Space::Memory, u64::MAX - 0x10, 1).unwrap();
    assert_eq!((h.bar, h.offset), (0, u64::MAX - 0x10 - base));
    assert!(bus.decode(Space::Memory, base, 0x3FFF).is_some());
    // The access that ends exactly at 2^64 cannot be named by a u64 end, so it is not claimed; and an access that
    // would wrap past 2^64 must never be taken for one near zero.
    assert_eq!(bus.decode(Space::Memory, u64::MAX - 3, 4), None);
    assert_eq!(bus.decode(Space::Memory, u64::MAX - 1, 4), None);
    assert_eq!(bus.decode(Space::Memory, u64::MAX, 2), None);
    assert_eq!(bus.decode(Space::Memory, u64::MAX, u64::MAX), None);
    // A wrapped end of 1 or 2 would sit "inside" a BAR placed at 0; make sure no BAR is there to be hit by it.
    assert_eq!(bus.decode(Space::Memory, 0x10, u64::MAX), None);
    // Every hit, for a spread of addresses and lengths around both ends, lies wholly inside its BAR.
    for addr in [
        0,
        1,
        0xCFFF_FFFF,
        0xD000_0000,
        0xD000_0FFF,
        0xD000_1000,
        base - 1,
        base,
        base + 1,
        u64::MAX - 8,
        u64::MAX - 1,
        u64::MAX,
    ] {
        for len in [0u64, 1, 2, 4, 8, 0x1000, 0x4000, u64::MAX - 1, u64::MAX] {
            if let Some(h) = bus.decode(Space::Memory, addr, len) {
                let (b, size) = if h.bar == 0 {
                    (base, 0x4000u64)
                } else {
                    (0xD000_0000, 0x1000)
                };
                let end = addr.checked_add(len).expect("a hit never wraps");
                assert!(
                    addr >= b && end <= b.saturating_add(size),
                    "{addr:#x}+{len:#x}"
                );
                assert_eq!(h.offset, addr - b);
            }
        }
    }
}

#[test]
fn an_msix_access_that_leaves_the_table_or_the_pba_goes_to_the_bar_handler() {
    let bus = bus_with_bars(0x1_0000_0000, 0xD000_0000);
    let t = |off: u64, len: u64| {
        bus.decode(Space::Memory, 0xD000_0000 + off, len)
            .unwrap()
            .target
    };
    // Table: 0x100..0x140.
    assert_eq!(t(0x100, 4), HitTarget::MsixTable);
    assert_eq!(t(0x13C, 4), HitTarget::MsixTable);
    assert_eq!(t(0x138, 8), HitTarget::MsixTable);
    assert_eq!(t(0x13C, 8), HitTarget::Bar, "ends 4 bytes past the table");
    assert_eq!(t(0x13F, 2), HitTarget::Bar);
    assert_eq!(t(0x140, 4), HitTarget::Bar);
    assert_eq!(
        t(0x0FC, 8),
        HitTarget::Bar,
        "starts 4 bytes before the table"
    );
    assert_eq!(t(0x0FF, 2), HitTarget::Bar);
    assert_eq!(t(0x0FC, 4), HitTarget::Bar);
    // One access spanning the whole table is one access to the table region only if it fits it.
    assert_eq!(t(0x100, 0x40), HitTarget::MsixTable);
    assert_eq!(t(0x100, 0x41), HitTarget::Bar);
    // PBA: 0x200..0x208.
    assert_eq!(t(0x200, 8), HitTarget::MsixPba);
    assert_eq!(t(0x207, 1), HitTarget::MsixPba);
    assert_eq!(t(0x204, 8), HitTarget::Bar);
    assert_eq!(t(0x208, 1), HitTarget::Bar);
    assert_eq!(t(0x1FF, 2), HitTarget::Bar);
    // The straddling accesses reach the handler and leave the table alone.
    let mut bus = bus;
    let mut sink = Sink(vec![]);
    assert!(bus.bar_write(Space::Memory, 0xD000_0000 + 0x13C, &[0xFF; 8], &mut sink));
    assert_eq!(sink.0, [(HitTarget::Bar, 0x13C, 8)]);
    for i in 0..4 {
        let e = bus
            .function(1)
            .unwrap()
            .msix_table()
            .unwrap()
            .entry(i)
            .unwrap();
        assert_eq!((e.address, e.data, e.masked()), (0, 0, true), "entry {i}");
    }
    // A store to the PBA is dropped without reaching the handler or changing the bits.
    sink.0.clear();
    bus.function_mut(1)
        .unwrap()
        .msix_table_mut()
        .unwrap()
        .set_pending(2);
    assert!(bus.bar_write(Space::Memory, 0xD000_0000 + 0x200, &[0; 8], &mut sink));
    assert_eq!(sink.0.len(), 0);
    let pending = |bus: &PciBus| -> Vec<bool> {
        (0..4)
            .map(|i| bus.function(1).unwrap().msix_table().unwrap().is_pending(i))
            .collect()
    };
    assert_eq!(pending(&bus), [false, false, true, false]);
    for at in [0x200u64, 0x204] {
        assert!(bus.bar_write(Space::Memory, 0xD000_0000 + at, &[0xFF; 4], &mut sink));
    }
    assert_eq!(pending(&bus), [false, false, true, false]);
    let mut b = [0u8; 8];
    assert!(bus.bar_read(Space::Memory, 0xD000_0000 + 0x200, &mut b, &mut sink));
    assert_eq!(u64::from_le_bytes(b), 4);
}

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

fn ones(size: usize) -> u32 {
    if size == 4 {
        u32::MAX
    } else {
        (1u32 << (8 * size)) - 1
    }
}

#[test]
fn the_mechanism_one_port_window_follows_a_model_for_every_port_width_and_value() {
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    let mut bus = PciBus::new();
    bus.add(1, device()).unwrap();
    bus.add(31, device()).unwrap();
    // The model: the 32-bit latch, and a reference bus that only sees config writes the model decides to make.
    let mut latch = 0u32;
    let mut reference = bus.clone();
    let mut claimed_reads = 0;
    let mut data_reads = 0;
    for step in 0..40_000 {
        let port = 0xCF0 + rng.below(0x14) as u16; // 0xCF0..=0xD03
        let size = [1usize, 2, 4, 3, 0, 8][rng.below(6) as usize];
        let value = match rng.below(4) {
            0 => 0,
            1 => u32::MAX,
            _ => rng.next() as u32,
        };
        let in_addr = (0xCF8..=0xCFB).contains(&port);
        let in_data = (0xCFC..=0xCFF).contains(&port);
        let lane = if in_addr {
            usize::from(port - 0xCF8)
        } else if in_data {
            usize::from(port - 0xCFC)
        } else {
            9
        };
        let fits = matches!(size, 1 | 2 | 4) && lane + size <= 4;
        let claimed = (in_addr || in_data) && fits;
        if rng.below(2) == 0 {
            // OUT
            assert_eq!(
                bus.io_write(port, size, value),
                claimed,
                "step {step} port {port:#x} size {size}"
            );
            if !claimed {
                continue;
            }
            if in_addr {
                let m = ones(size) << (8 * lane);
                latch = (latch & !m) | ((value << (8 * lane)) & m);
            } else if latch >> 31 != 0 {
                let (b, d, f, r) = (
                    (latch >> 16) as u8,
                    ((latch >> 11) & 0x1f) as u8,
                    ((latch >> 8) & 7) as u8,
                    (latch & 0xfc) as u16 + lane as u16,
                );
                reference.config_write(b, d, f, r, size, value);
            }
        } else {
            // IN
            let got = bus.io_read(port, size);
            if !claimed {
                assert_eq!(got, None, "step {step} port {port:#x} size {size}");
                continue;
            }
            claimed_reads += 1;
            let want = if in_addr {
                (latch >> (8 * lane)) & ones(size)
            } else if latch >> 31 == 0 {
                ones(size)
            } else {
                data_reads += 1;
                let (b, d, f, r) = (
                    (latch >> 16) as u8,
                    ((latch >> 11) & 0x1f) as u8,
                    ((latch >> 8) & 7) as u8,
                    (latch & 0xfc) as u16 + lane as u16,
                );
                reference.config_read(b, d, f, r, size)
            };
            assert_eq!(
                got,
                Some(want),
                "step {step} port {port:#x} size {size} latch {latch:#x}"
            );
        }
        // Bias the latch toward addresses that hit a device so the data window is exercised.
        if step % 7 == 0 {
            let dev = [1u32, 31, 2][rng.below(3) as usize];
            let l = 0x8000_0000 | dev << 11 | (rng.below(0x40) as u32) << 2;
            assert!(bus.io_write(0xCF8, 4, l));
            latch = l;
        }
    }
    assert!(
        claimed_reads > 2000 && data_reads > 500,
        "{claimed_reads} {data_reads}"
    );
}
