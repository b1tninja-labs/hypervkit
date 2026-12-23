//! Test-gap pass over `hypervkit-chipset`: the manual clocks (they had no test of their own), the HPET comparator
//! arming boundary at exactly half the counter range in both 32-bit and 64-bit mode, and every byte value written to
//! every RTC time register in every data mode against an oracle.
#![allow(clippy::cast_possible_truncation, clippy::missing_panics_doc)]

use std::sync::Arc;

use hypervkit_chipset::hpet::{Hpet, HpetConfig};
use hypervkit_chipset::rtc::{self, PORT_DATA, PORT_INDEX, Rtc};
use hypervkit_chipset::{Clock, ManualClock, ManualTime, TimeSource};

#[test]
fn the_manual_clock_saturates_never_goes_back_and_loses_no_concurrent_advance() {
    let c = ManualClock::new();
    assert_eq!(c.now_ns(), 0);
    c.advance_ns(0);
    assert_eq!(c.now_ns(), 0);
    c.advance_ns(u64::MAX - 5);
    assert_eq!(c.now_ns(), u64::MAX - 5);
    c.advance_ns(5);
    assert_eq!(c.now_ns(), u64::MAX);
    c.advance_ns(1);
    assert_eq!(c.now_ns(), u64::MAX, "saturates, does not wrap to zero");
    c.advance_ns(u64::MAX);
    assert_eq!(c.now_ns(), u64::MAX);
    // set_ns only moves forward.
    let c = ManualClock::new();
    c.set_ns(100);
    c.set_ns(99);
    assert_eq!(c.now_ns(), 100);
    c.set_ns(0);
    assert_eq!(c.now_ns(), 100);
    c.set_ns(100);
    assert_eq!(c.now_ns(), 100);
    c.set_ns(u64::MAX);
    assert_eq!(c.now_ns(), u64::MAX);
    // Eight threads, 5000 one-nanosecond advances each: none is lost.
    let c = Arc::new(ManualClock::new());
    let handles: Vec<_> = (0..8)
        .map(|_| {
            let c = c.clone();
            std::thread::spawn(move || {
                let mut last = 0;
                for _ in 0..5000 {
                    c.advance_ns(1);
                    let now = c.now_ns();
                    assert!(now >= last, "time went backwards");
                    last = now;
                }
            })
        })
        .collect();
    for h in handles {
        h.join().unwrap();
    }
    assert_eq!(c.now_ns(), 40_000);
}

#[test]
fn the_manual_wall_clock_carries_into_seconds_clamps_the_fraction_and_saturates() {
    let t = ManualTime::new(10);
    assert_eq!((t.unix_seconds(), t.subsec_nanos()), (10, 0));
    t.set(5, 999_999_999);
    t.advance_ns(1);
    assert_eq!((t.unix_seconds(), t.subsec_nanos()), (6, 0));
    t.advance_ns(0);
    assert_eq!((t.unix_seconds(), t.subsec_nanos()), (6, 0));
    t.set(0, 500_000_000);
    t.advance_ns(2_500_000_000);
    assert_eq!((t.unix_seconds(), t.subsec_nanos()), (3, 0));
    // A fraction of a second or more is clamped, never stored out of range.
    for frac in [1_000_000_000u32, 1_000_000_001, u32::MAX] {
        t.set(7, frac);
        assert_eq!(
            (t.unix_seconds(), t.subsec_nanos()),
            (7, 999_999_999),
            "{frac}"
        );
    }
    // Negative times and the largest advance.
    t.set(-1, 0);
    t.advance_ns(1_000_000_000);
    assert_eq!(t.unix_seconds(), 0);
    t.set(0, 0);
    t.advance_ns(u64::MAX);
    assert_eq!(
        t.unix_seconds(),
        i64::try_from(u64::MAX / 1_000_000_000).unwrap()
    );
    assert_eq!(t.subsec_nanos(), (u64::MAX % 1_000_000_000) as u32);
    // Seconds saturate at i64::MAX rather than wrapping negative.
    t.set(i64::MAX - 1, 0);
    t.advance_ns(5_000_000_000);
    assert_eq!(t.unix_seconds(), i64::MAX);
    assert!(t.subsec_nanos() < 1_000_000_000);
}

// ---- HPET ---------------------------------------------------------------------------------------------------------

const CONF: u64 = 0x10;
const CNT: u64 = 0xF0;
fn tcfg(n: u64) -> u64 {
    0x100 + 0x20 * n
}
fn tcmp(n: u64) -> u64 {
    tcfg(n) + 8
}

/// A halted counter at `counter`, timer 1 one-shot with its interrupt on I/O APIC pin 8, enabled, then the
/// comparator written: the one order in which the comparator is armed against a known counter.
fn armed(counter: u64, cmp: u64, mode32: bool) -> Hpet {
    let clock = Arc::new(ManualClock::new());
    let mut h = Hpet::new(clock, HpetConfig::default());
    h.mmio_write(tcfg(1), 8, (1 << 2) | (u64::from(mode32) << 8) | (8 << 9));
    h.mmio_write(CNT, 8, counter);
    h.mmio_write(CONF, 8, 1);
    h.mmio_write(tcmp(1), 8, cmp);
    h
}

#[test]
fn a_32_bit_comparator_behind_the_counter_by_less_than_half_the_range_is_due_at_once_and_by_half_it_waits()
 {
    let c = 0x9000_0000u64;
    // Equal, and behind by 1 and by 2^31 - 1: already reached.
    for cmp in [c, c - 1, c - 0x7FFF_FFFF] {
        let mut h = armed(c, cmp, true);
        assert_eq!(h.next_deadline(), Some(0), "cmp {cmp:#x}");
        assert_eq!(h.advance_to(0).len(), 1, "cmp {cmp:#x}");
    }
    // Behind by exactly 2^31: the comparator is taken as ahead, across the 32-bit wrap.
    let mut h = armed(c, c - 0x8000_0000, true);
    let due = 0x8000_0000u64 * 100;
    assert_eq!(h.next_deadline(), Some(due));
    assert_eq!(h.advance_to(due - 100).len(), 0);
    assert_eq!(h.advance_to(due).len(), 1);
    // One tick ahead waits for exactly one tick.
    let mut h = armed(c, c + 1, true);
    assert_eq!(h.next_deadline(), Some(100));
    assert_eq!(h.advance_to(99).len(), 0);
    assert_eq!(h.advance_to(100).len(), 1);
    // The high half of the counter does not matter in 32-bit mode.
    let mut h = armed(0x7_0000_0000 + c, c - 0x7FFF_FFFF, true);
    assert_eq!(h.advance_to(0).len(), 1);
}

#[test]
fn a_64_bit_comparator_behind_the_counter_by_less_than_half_the_range_is_due_at_once_and_by_half_it_waits()
 {
    let c = 0x9000_0000_0000_0000u64;
    for cmp in [c, c - 1, c - 0x7FFF_FFFF_FFFF_FFFF] {
        let mut h = armed(c, cmp, false);
        assert_eq!(h.next_deadline(), Some(0), "cmp {cmp:#x}");
        assert_eq!(h.advance_to(0).len(), 1, "cmp {cmp:#x}");
    }
    // Exactly half a range behind: ahead by 2^63 ticks, which is more nanoseconds than a u64 holds: the deadline
    // saturates and nothing fires in a long but representable time.
    let mut h = armed(c, c - 0x8000_0000_0000_0000, false);
    assert_eq!(h.next_deadline(), Some(u64::MAX));
    assert_eq!(h.advance_to(1 << 50).len(), 0);
    // Ahead across the 2^64 wrap of the counter by a representable amount.
    let near_top = u64::MAX - 9;
    let mut h = armed(near_top, 5, false);
    assert_eq!(
        h.next_deadline(),
        Some(1500),
        "15 ticks to wrap past zero to 5"
    );
    assert_eq!(h.advance_to(1499).len(), 0);
    assert_eq!(h.advance_to(1500).len(), 1);
}

// ---- RTC ----------------------------------------------------------------------------------------------------------

const REG_B_24H: u8 = 0x02;
const REG_B_BIN: u8 = 0x04;
/// 2024-06-15 12:34:56 UTC.
fn base_seconds() -> i64 {
    rtc::days_from_civil(2024, 6, 15) * 86_400 + 12 * 3600 + 34 * 60 + 56
}

fn rtc_in(reg_b: u8) -> (Rtc, Arc<ManualTime>) {
    let t = Arc::new(ManualTime::new(base_seconds()));
    let mut r = Rtc::new(t.clone());
    r.write(PORT_INDEX, 0x0b);
    r.write(PORT_DATA, reg_b);
    (r, t)
}

fn rd(r: &mut Rtc, reg: u8) -> u8 {
    r.write(PORT_INDEX, reg);
    r.read(PORT_DATA).unwrap()
}

fn wr(r: &mut Rtc, reg: u8, v: u8) {
    r.write(PORT_INDEX, reg);
    r.write(PORT_DATA, v);
}

/// What the registers should decode to after writing `v` to `reg`, or `None` when the write must be refused.
fn oracle(reg: u8, v: u8, binary: bool, h24: bool, set_mode: bool) -> Option<u8> {
    let dec = |x: u8| -> Option<u8> {
        if binary {
            Some(x)
        } else {
            (x >> 4 <= 9 && x & 15 <= 9).then_some((x >> 4) * 10 + (x & 15))
        }
    };
    match reg {
        0x00 | 0x02 => dec(v).filter(|x| *x < 60),
        0x04 if h24 => dec(v).filter(|x| *x < 24),
        0x04 => {
            let h12 = dec(v & 0x7f)?;
            (1..=12)
                .contains(&h12)
                .then(|| h12 % 12 + if v & 0x80 != 0 { 12 } else { 0 })
        }
        // Outside SET mode the clock moves at once, so June 31 would be an impossible date and is refused; in SET
        // mode the field is held until the commit and any day 1 to 31 is shown meanwhile.
        0x07 => dec(v).filter(|x| (1..=if set_mode { 31 } else { 30 }).contains(x)),
        0x08 => dec(v).filter(|x| (1..=12).contains(x)),
        0x09 | 0x32 => dec(v).filter(|x| *x < 100),
        _ => unreachable!(),
    }
}

fn decoded(r: &mut Rtc, reg: u8, binary: bool, h24: bool) -> u8 {
    let v = rd(r, reg);
    let dec = |x: u8| if binary { x } else { (x >> 4) * 10 + (x & 15) };
    match reg {
        0x04 if !h24 => {
            let h12 = dec(v & 0x7f);
            h12 % 12 + if v & 0x80 != 0 { 12 } else { 0 }
        }
        _ => dec(v),
    }
}

#[test]
fn every_byte_written_to_every_time_register_is_accepted_or_refused_exactly_as_the_data_mode_says()
{
    let mut accepted = 0u32;
    for (reg_b, set_mode) in [0u8, REG_B_24H, REG_B_BIN, REG_B_24H | REG_B_BIN]
        .into_iter()
        .flat_map(|b| [(b, false), (b | 0x80, true)])
    {
        let (binary, h24) = (reg_b & REG_B_BIN != 0, reg_b & REG_B_24H != 0);
        for reg in [0x00u8, 0x02, 0x04, 0x07, 0x08, 0x09, 0x32] {
            for v in 0..=255u8 {
                let (mut r, _t) = rtc_in(reg_b);
                // 2024-06-15 12:34:56 as the registers see it, before the write.
                let before: Vec<u8> = [0x00u8, 0x02, 0x04, 0x07, 0x08, 0x09, 0x32]
                    .iter()
                    .map(|&x| decoded(&mut r, x, binary, h24))
                    .collect();
                assert_eq!(before, [56, 34, 12, 15, 6, 24, 20]);
                wr(&mut r, reg, v);
                let after: Vec<u8> = [0x00u8, 0x02, 0x04, 0x07, 0x08, 0x09, 0x32]
                    .iter()
                    .map(|&x| decoded(&mut r, x, binary, h24))
                    .collect();
                let mut want = before.clone();
                let idx = [0x00u8, 0x02, 0x04, 0x07, 0x08, 0x09, 0x32]
                    .iter()
                    .position(|&x| x == reg)
                    .unwrap();
                if let Some(x) = oracle(reg, v, binary, h24, set_mode) {
                    want[idx] = x;
                    accepted += 1;
                }
                assert_eq!(after, want, "mode {reg_b:#x} reg {reg:#x} value {v:#x}");
            }
        }
    }
    assert!(accepted > 1000, "{accepted}");
}

// ---- PIC ----------------------------------------------------------------------------------------------------------

use hypervkit_chipset::pic::{MASTER_CMD, MASTER_DATA, Pic8259};

#[test]
fn a_new_icw1_restarts_the_sequence_and_operation_words_do_not_advance_it() {
    let mut p = Pic8259::new();
    // ICW1 (needs ICW4, cascade), then command-port operation words in the middle of the sequence.
    assert!(p.io_write(MASTER_CMD, 0x11));
    assert!(p.io_write(MASTER_CMD, 0x0A)); // OCW3: read IRR
    assert!(p.io_write(MASTER_CMD, 0x20)); // OCW2: non-specific EOI
    // The next data write is still ICW2: it sets the vector base (low three bits dropped), not the mask.
    assert!(p.io_write(MASTER_DATA, 0x2F));
    assert_eq!(p.vector_base(0), 0x28);
    // ICW1 again in the middle of the sequence restarts it: the next data byte is ICW2 again.
    assert!(p.io_write(MASTER_CMD, 0x11));
    assert!(p.io_write(MASTER_DATA, 0x40));
    assert_eq!(p.vector_base(0), 0x40);
    assert!(p.io_write(MASTER_DATA, 0x04)); // ICW3
    // Not complete yet: ICW4 is still owed, so nothing is served even with a request raised and unmasked.
    p.raise_irq(1);
    assert!(!p.intr_pending());
    assert_eq!(p.intr_vector(), None);
    assert!(p.io_write(MASTER_DATA, 0x01)); // ICW4
    assert_eq!(p.mask(0), 0, "ICW1 cleared the mask");
    assert!(p.intr_pending());
    assert_eq!(p.intr_vector(), Some(0x41));
    assert_eq!(p.in_service(0), 0b10);
    // After initialisation a data write is the mask again.
    assert!(p.io_write(MASTER_DATA, 0xA5));
    assert_eq!(p.mask(0), 0xA5);
    // A fresh ICW1 while an interrupt is in service forgets it.
    assert!(p.io_write(MASTER_CMD, 0x11));
    assert_eq!(p.in_service(0), 0);
    assert!(!p.intr_pending());
}
