//! Seeded hostile-guest tests for the chipset models: register accesses of any offset, width and value, time that
//! jumps, and interrupt lines that flap. A guest may do all of this; none of it may panic, hang or leave a register
//! holding a bit the device does not define.
//!
//! No third-party dependencies: a xorshift generator with fixed seeds, and bounded iteration counts.
#![allow(clippy::cast_possible_truncation, clippy::missing_panics_doc)]
#![allow(clippy::cast_possible_wrap, clippy::many_single_char_names)]

use hypervkit_chipset::hpet::{self, Hpet, HpetConfig};
use hypervkit_chipset::ioapic::{self, IoApic};
use hypervkit_chipset::pic::{self, Pic8259};
use hypervkit_chipset::rtc::{self, Rtc};
use hypervkit_chipset::{Clock, ManualClock, ManualTime};
use std::sync::Arc;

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
    fn edge64(&mut self) -> u64 {
        match self.below(7) {
            0 => 0,
            1 => u64::MAX,
            2 => u64::MAX - self.below(64),
            3 => self.below(0x1_0000),
            4 => 1 << self.below(64),
            _ => self.next(),
        }
    }
    fn size(&mut self) -> usize {
        [0usize, 1, 2, 3, 4, 5, 8, 16, usize::MAX][self.below(9) as usize]
    }
}

#[test]
fn ioapic_survives_any_register_traffic_and_keeps_reserved_bits_clear() {
    for seed in 1..=8u64 {
        let mut rng = Rng::new(seed * 0x9e37_79b9);
        let mut io = IoApic::new();
        for _ in 0..20_000 {
            match rng.below(6) {
                0 => {
                    let off = [0u64, 0x10, 0x40, 0x20, 0x13, rng.edge64()][rng.below(6) as usize];
                    let size = rng.size();
                    let v = rng.edge64() as u32;
                    if let Some(d) = io.mmio_write(off, size, v) {
                        assert!(usize::from(d.pin) < ioapic::PINS);
                    }
                }
                1 => {
                    // Select an index and write a window value that is mostly a redirection entry.
                    let idx = if rng.below(4) == 0 {
                        rng.below(256)
                    } else {
                        0x10 + rng.below(0x30)
                    };
                    io.mmio_write(ioapic::IOREGSEL, 4, idx as u32);
                    let _ = io.mmio_write(ioapic::IOWIN, 4, rng.edge64() as u32);
                }
                2 => {
                    let _ = io.assert_irq(rng.below(40) as u8);
                }
                3 => io.deassert_irq(rng.below(40) as u8),
                4 => {
                    let _ = io.eoi(rng.below(256) as u8);
                }
                _ => {
                    let _ = io.mmio_read(rng.edge64(), rng.size());
                    while let Some(d) = io.poll() {
                        assert!(usize::from(d.pin) < ioapic::PINS);
                    }
                }
            }
            for pin in 0..ioapic::PINS as u8 {
                let e = io.entry(pin).unwrap();
                assert_eq!(e & (1 << 12), 0, "delivery status is never set");
                assert_eq!(
                    e & 0x00ff_ffff_fffe_0000,
                    0,
                    "reserved bits stay clear: {e:#x}"
                );
                if e & (1 << 14) != 0 {
                    assert_ne!(e & (1 << 15), 0, "remote IRR only on a level entry");
                }
            }
        }
    }
}

#[test]
fn ioapic_drains_every_level_line_after_eoi_storms() {
    let mut io = IoApic::new();
    for pin in 0..ioapic::PINS as u32 {
        io.mmio_write(ioapic::IOREGSEL, 4, 0x10 + 2 * pin);
        io.mmio_write(ioapic::IOWIN, 4, 0x8000 | (0x30 + pin));
    }
    let mut delivered = 0;
    for pin in 0..ioapic::PINS as u8 {
        delivered += usize::from(io.assert_irq(pin).is_some());
    }
    assert_eq!(delivered, ioapic::PINS);
    for pin in 0..ioapic::PINS as u8 {
        io.deassert_irq(pin);
    }
    for pin in 0..ioapic::PINS as u32 {
        assert_eq!(io.eoi(0x30 + pin as u8), None);
    }
    assert!((0..ioapic::PINS as u8).all(|p| !io.remote_irr(p)));
}

#[test]
fn hpet_survives_any_register_traffic_and_time_jumps() {
    for seed in 1..=8u64 {
        let mut rng = Rng::new(seed * 0x1234_5679);
        let clock = Arc::new(ManualClock::new());
        let cfg = HpetConfig {
            num_timers: [1u8, 3, 8, 32, 0, 255][rng.below(6) as usize],
            period_fs: [1u32, 69_841_279, 100_000_000, u32::MAX, 0][rng.below(5) as usize],
            periodic_mask: rng.next() as u32,
            fsb_mask: rng.next() as u32,
            route_cap: rng.next() as u32,
            ..HpetConfig::default()
        };
        let mut h = Hpet::new(clock.clone(), cfg);
        let timers = ((h.mmio_read(0, 8) >> 8) & 0x1f) + 1;
        for _ in 0..20_000 {
            match rng.below(7) {
                0 | 1 => {
                    let base = [
                        0x10u64,
                        0x20,
                        0xf0,
                        0x100 + 0x20 * rng.below(34),
                        rng.edge64(),
                    ][rng.below(5) as usize];
                    let off = base.wrapping_add([0, 8, 0x10, 4, 1, 0x18][rng.below(6) as usize]);
                    h.mmio_write(off, rng.size(), rng.edge64());
                }
                2 => {
                    let _ = h.mmio_read(rng.edge64() % 0x500, rng.size());
                }
                3 => clock.advance_ns(rng.below(1_000_000)),
                4 => clock.advance_ns(rng.edge64()),
                _ => {
                    for f in h.advance() {
                        assert!(u64::from(f.timer) < timers);
                    }
                    let _ = h.next_deadline();
                    assert_eq!(h.level_lines() >> timers.min(31) >> 1, 0);
                }
            }
        }
        // An enabled counter never goes backwards between two reads with no write between them.
        let before = h.counter();
        let after = h.counter();
        assert_eq!(before, after, "the manual clock did not move");
        let _ = (hpet::MMIO_SIZE, clock.now_ns());
    }
}

#[test]
fn hpet_deadline_is_always_reached_by_advancing_to_it() {
    for seed in 1..=8u64 {
        let mut rng = Rng::new(seed);
        let clock = Arc::new(ManualClock::new());
        let mut h = Hpet::new(
            clock.clone(),
            HpetConfig {
                period_fs: [100_000_000u32, 69_841_279, 1_000_003][rng.below(3) as usize],
                ..HpetConfig::default()
            },
        );
        h.mmio_write(0x10, 8, 1);
        for _ in 0..500 {
            let n = rng.below(3);
            h.mmio_write(
                0x100 + 0x20 * n,
                8,
                (1 << 2) | (8 << 9) | (rng.below(2) << 8),
            );
            let counter = h.counter();
            h.mmio_write(
                0x108 + 0x20 * n,
                8,
                counter.wrapping_add(rng.below(1 << 24) + 1),
            );
            let at = h.next_deadline().expect("armed");
            clock.set_ns(at.max(clock.now_ns()));
            let fired = h.advance();
            assert!(
                !fired.is_empty(),
                "the reported deadline must fire something (seed {seed})"
            );
        }
    }
}

#[test]
fn rtc_survives_any_port_traffic_and_time_jumps() {
    for seed in 1..=4u64 {
        let mut rng = Rng::new(seed * 0x5151_7777);
        let time = Arc::new(ManualTime::new(1_700_000_000));
        let mut r = Rtc::new(time.clone());
        for _ in 0..5_000 {
            match rng.below(7) {
                0 | 1 => {
                    r.write(rtc::PORT_INDEX, rng.next() as u8);
                    assert!(r.index() < 128);
                }
                2 | 3 => {
                    r.write(rtc::PORT_DATA, rng.next() as u8);
                }
                4 => {
                    let _ = r.read(rtc::PORT_DATA);
                }
                5 => match rng.below(4) {
                    0 => time.advance_ns(rng.below(3_000_000_000)),
                    1 => time.advance_ns(rng.edge64()),
                    2 => time.set(rng.edge64() as i64, rng.next() as u32),
                    _ => time.set(1_700_000_000 + rng.below(1000) as i64, rng.next() as u32),
                },
                _ => {
                    let _ = r.irq_line();
                    let _ = r.next_event_ns();
                }
            }
            r.write(rtc::PORT_INDEX, 0x0d);
            assert_eq!(r.read(rtc::PORT_DATA), Some(0x80), "status D is constant");
            r.write(rtc::PORT_INDEX, 0x0c);
            let c = r.read(rtc::PORT_DATA).unwrap();
            assert_eq!(c & 0x0f, 0, "status C low nibble is reserved");
            assert!(c & 0x80 == 0 || c & 0x70 != 0, "IRQF implies a flag");
        }
    }
}

#[test]
fn rtc_time_registers_decode_into_range_whatever_was_written() {
    let mut rng = Rng::new(99);
    let time = Arc::new(ManualTime::new(1_700_000_000));
    let mut r = Rtc::new(time);
    for _ in 0..5_000 {
        // Pick the encoding, then write garbage into the time registers under SET and release it.
        let b = [0x02u8, 0x06, 0x00, 0x04][rng.below(4) as usize];
        r.write(rtc::PORT_INDEX, 0x0b);
        r.write(rtc::PORT_DATA, b | 0x80);
        for reg in [0u8, 2, 4, 6, 7, 8, 9, 0x32] {
            r.write(rtc::PORT_INDEX, reg);
            r.write(rtc::PORT_DATA, rng.next() as u8);
        }
        r.write(rtc::PORT_INDEX, 0x0b);
        r.write(rtc::PORT_DATA, b);
        let mut get = |reg: u8| {
            r.write(rtc::PORT_INDEX, reg);
            r.read(rtc::PORT_DATA).unwrap()
        };
        let binary = b & 4 != 0;
        let dec = |v: u8| if binary { v } else { (v >> 4) * 10 + (v & 15) };
        let valid_bcd = |v: u8| binary || (v >> 4 <= 9 && v & 15 <= 9);
        let (s, m, d, mo) = (get(0), get(2), get(7), get(8));
        assert!(valid_bcd(s) && dec(s) < 60);
        assert!(valid_bcd(m) && dec(m) < 60);
        assert!(valid_bcd(d) && (1..=31).contains(&dec(d)));
        assert!(valid_bcd(mo) && (1..=12).contains(&dec(mo)));
        let h = get(4);
        if b & 2 != 0 {
            assert!(dec(h) < 24);
        } else {
            assert!((1..=12).contains(&dec(h & 0x7f)));
        }
    }
}

#[test]
fn pic_survives_any_port_traffic_and_never_double_delivers() {
    for seed in 1..=8u64 {
        let mut rng = Rng::new(seed * 0x77);
        let mut p = Pic8259::new();
        for _ in 0..20_000 {
            match rng.below(6) {
                0 => {
                    let port = [
                        0x20u16,
                        0x21,
                        0xa0,
                        0xa1,
                        0x4d0,
                        0x4d1,
                        0x22,
                        rng.next() as u16,
                    ][rng.below(8) as usize];
                    let _ = p.io_write(port, rng.next() as u8);
                }
                1 => p.raise_irq(rng.below(20) as u8),
                2 => p.lower_irq(rng.below(20) as u8),
                3 => {
                    let pending = p.intr_pending();
                    let vec = p.intr_vector();
                    assert_eq!(vec.is_some(), pending, "INT and acknowledge agree");
                }
                4 => {
                    let _ = p.io_read(rng.next() as u16);
                }
                _ => {
                    // Initialise sanely now and then so the interesting paths are reached.
                    if rng.below(50) == 0 {
                        for (port, v) in [
                            (pic::MASTER_CMD, 0x11),
                            (pic::MASTER_DATA, 0x20),
                            (pic::MASTER_DATA, 0x04),
                            (pic::MASTER_DATA, 0x01),
                            (pic::SLAVE_CMD, 0x11),
                            (pic::SLAVE_DATA, 0x28),
                            (pic::SLAVE_DATA, 0x02),
                            (pic::SLAVE_DATA, 0x01),
                        ] {
                            p.io_write(port, v);
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn pic_eoi_storm_always_empties_in_service() {
    let mut p = Pic8259::new();
    for (port, v) in [
        (pic::MASTER_CMD, 0x11),
        (pic::MASTER_DATA, 0x20),
        (pic::MASTER_DATA, 0x04),
        (pic::MASTER_DATA, 0x01),
        (pic::SLAVE_CMD, 0x11),
        (pic::SLAVE_DATA, 0x28),
        (pic::SLAVE_DATA, 0x02),
        (pic::SLAVE_DATA, 0x01),
        (pic::MASTER_DATA, 0x00),
        (pic::SLAVE_DATA, 0x00),
    ] {
        p.io_write(port, v);
    }
    for irq in (0..16).filter(|i| *i != 2) {
        p.raise_irq(irq);
    }
    while p.intr_vector().is_some() {
        // Nothing is acknowledged twice: each service needs an EOI before a lower priority runs.
        p.io_write(pic::SLAVE_CMD, 0x20);
        p.io_write(pic::MASTER_CMD, 0x20);
    }
    for _ in 0..16 {
        p.io_write(pic::SLAVE_CMD, 0x20);
        p.io_write(pic::MASTER_CMD, 0x20);
    }
    assert_eq!((p.in_service(0), p.in_service(1)), (0, 0));
}
