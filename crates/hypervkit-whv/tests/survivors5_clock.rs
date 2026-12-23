//! Round 5 survivors, row 11 (docs/mutation-audit-round5-2026-12-20.md): `clock_frequency.rs:30` and `:32`, the interrupt
//! clock limits, pinned by literal values and not by the constants.

use hypervkit_whv::{interrupt_clock_hz_is_valid, processor_clock_hz_is_valid};

#[test]
fn the_interrupt_clock_limits_are_1_mhz_and_10_ghz() {
    for (hz, ok) in [
        (0, false),
        (999_999, false),
        (1_000_000, true),
        (1_000_001, true),
        (3_000_000_000, true),
        (9_999_999_999, true),
        (10_000_000_000, true),
        (10_000_000_001, false),
        (u64::MAX, false),
    ] {
        assert_eq!(interrupt_clock_hz_is_valid(hz), ok, "{hz}");
    }
}

#[test]
fn the_processor_clock_limits_are_100_mhz_and_10_ghz() {
    for (hz, ok) in [
        (0, false),
        (99_999_999, false),
        (100_000_000, true),
        (100_000_001, true),
        (3_000_000_000, true),
        (9_999_999_999, true),
        (10_000_000_000, true),
        (10_000_000_001, false),
        (u64::MAX, false),
    ] {
        assert_eq!(processor_clock_hz_is_valid(hz), ok, "{hz}");
    }
}
