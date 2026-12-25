//! HPET cases from a review of guest-chosen timer programming, checked against IA-PC HPET 1.0a §2.3.6, §2.3.8 and §2.3.9.2.2
//! (read through `primarysource`, `hpet-1.0a`).

#![allow(clippy::assert_is_empty)]

use std::sync::Arc;

use hypervkit_chipset::ManualClock;
use hypervkit_chipset::hpet::{Hpet, HpetConfig};

const CONF: u64 = 0x10;
const STA: u64 = 0x20;
const T0_CFG: u64 = 0x100;
const T0_CMP: u64 = 0x108;

const LEVEL: u64 = 1 << 1;
const INT_ENB: u64 = 1 << 2;
const PERIODIC: u64 = 1 << 3;
const VAL_SET: u64 = 1 << 6;
const MODE32: u64 = 1 << 8;
const ROUTE8: u64 = 8 << 9;

fn hpet() -> (Hpet, Arc<ManualClock>) {
    let clock = Arc::new(ManualClock::new());
    (Hpet::new(clock.clone(), HpetConfig::default()), clock)
}

/// The next match of a periodic timer is one period after the last, however long the period is: a period above half the
/// counter width must not leave the new comparator looking "just passed", which made the timer due again at once, about
/// 2^31 times in a row for an all-ones period.
#[test]
fn a_periodic_timer_with_a_huge_period_is_not_due_again_at_once() {
    for (mode32, size, period) in [
        (MODE32, 4, 0xC000_0000_u64),
        (MODE32, 4, 0xFFFF_FFFF),
        (0, 8, u64::MAX),
        (0, 8, (1 << 63) + 5),
    ] {
        let (mut h, clock) = hpet();
        h.mmio_write(T0_CFG, 8, INT_ENB | PERIODIC | VAL_SET | ROUTE8 | mode32);
        h.mmio_write(CONF, 8, 1);
        h.mmio_write(T0_CMP, size, 10);
        h.mmio_write(T0_CMP, size, period);
        clock.set_ns(1_000);
        assert_eq!(h.advance().len(), 1, "period {period:#x}");
        for step in 0..8u64 {
            clock.set_ns(1_100 + step * 100);
            assert!(h.advance().is_empty(), "period {period:#x}, step {step}");
        }
        assert!(h.next_deadline().unwrap() > 1_800, "period {period:#x}");
        let mask = if mode32 == 0 { u64::MAX } else { 0xFFFF_FFFF };
        assert_eq!(
            h.mmio_read(T0_CMP, 8),
            10_u64.wrapping_add(period) & mask,
            "period {period:#x}"
        );
    }
}

/// §2.3.9.2.2: the hardware adds "the last value written" to the comparator, and the usage model there is one comparator
/// write with value-set.
#[test]
fn one_value_set_write_gives_a_repeating_timer() {
    let (mut h, clock) = hpet();
    h.mmio_write(T0_CFG, 8, INT_ENB | PERIODIC | VAL_SET | ROUTE8);
    h.mmio_write(T0_CMP, 8, 1_000);
    h.mmio_write(CONF, 8, 1);
    for n in 1..=3u64 {
        clock.set_ns(n * 100_000);
        assert_eq!(h.advance().len(), 1, "tick {n}");
    }
}

/// §2.3.8, `Tn_INT_ENB_CNF`: with the bit clear the timer "will still operate and generate appropriate status bits, but
/// will not cause an interrupt".
#[test]
fn a_level_timer_with_its_interrupt_disabled_still_sets_status() {
    let (mut h, clock) = hpet();
    h.mmio_write(T0_CFG, 8, LEVEL | ROUTE8);
    h.mmio_write(CONF, 8, 1);
    h.mmio_write(T0_CMP, 8, 10);
    clock.set_ns(1_000);
    assert!(h.advance().is_empty());
    assert_eq!(h.mmio_read(STA, 8), 1);
    assert_eq!(h.level_lines(), 0, "no interrupt is asserted");
    h.mmio_write(T0_CFG, 8, LEVEL | INT_ENB | ROUTE8);
    assert_eq!(h.level_lines(), 1, "enabling asserts the pending status");
    h.mmio_write(STA, 8, 1);
    assert_eq!((h.mmio_read(STA, 8), h.level_lines()), (0, 0));
}
