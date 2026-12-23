//! Tests that kill the surviving mutants of `docs/mutation-audit-round2-2026-12-19.md` for `hypervkit-chipset`
//! (the 16550 receiver and the 8254 channel 0). Public API only. Line numbers are those of audit base `4f875d9`.
#![allow(clippy::missing_panics_doc, clippy::cast_possible_truncation)]

use std::sync::Arc;

use hypervkit_chipset::ManualClock;
use hypervkit_chipset::pit::{CHANNEL0_DATA, CONTROL, INPUT_HZ, Pit8254};
use hypervkit_chipset::uart::Uart16550Rx;

const BASE: u16 = Uart16550Rx::BASE;
const IER: u16 = BASE + 1;
const IIR_FCR: u16 = BASE + 2;
const MCR: u16 = BASE + 4;

/// A UART with OUT2 set (the line to the PIC is gated by it), the FIFO enabled with `fcr` and `ier` written.
fn uart(fcr: u8, ier: u8) -> Uart16550Rx {
    let mut u = Uart16550Rx::new();
    u.io_write(MCR, 0x08);
    u.io_write(IIR_FCR, fcr);
    u.io_write(IER, ier);
    u
}

fn iir(u: &mut Uart16550Rx) -> u8 {
    u.io_read(IIR_FCR).unwrap()
}

// uart.rs:216 `rx.len() >= trigger` -> `>`: at exactly the trigger level the receive-data interrupt (0xC4) is due; one
// byte earlier only the character timeout (0xCC) is.
#[test]
fn fifo_rx_interrupt_fires_at_exactly_the_trigger_level() {
    for (fcr, trigger) in [(0x01u8, 1usize), (0x41, 4), (0x81, 8), (0xC1, 14)] {
        let mut u = uart(fcr, 0x01);
        for n in 1..trigger {
            u.push_input(n as u8);
            assert_eq!(iir(&mut u), 0xCC, "trigger {trigger}, {n} byte(s): timeout");
        }
        u.push_input(0x55);
        assert_eq!(iir(&mut u), 0xC4, "trigger {trigger}: receive data");
        assert!(u.irq_level(), "trigger {trigger}");
        u.push_input(0x66);
        assert_eq!(iir(&mut u), 0xC4, "trigger {trigger} plus one");
    }
}

// uart.rs:282 `was & THRE == 0 && ier & THRE != 0` -> `||`: rewriting IER with THRE already set, or writing 0 while it
// is clear, must not raise a transmitter-empty interrupt the guest already acknowledged.
#[test]
fn rewriting_ier_without_a_thre_edge_does_not_reraise() {
    let mut u = Uart16550Rx::new();
    u.io_write(IER, 0x02);
    assert_eq!(iir(&mut u), 0x02, "enable raises it");
    assert_eq!(iir(&mut u), 0x01, "the IIR read acknowledged it");
    u.io_write(IER, 0x02);
    assert_eq!(iir(&mut u), 0x01, "same IER again: no edge");
    u.io_write(IER, 0x03);
    assert_eq!(
        iir(&mut u),
        0x01,
        "THRE stays set while RX is added: no edge"
    );
    // From clear to clear: nothing raised either.
    let mut u = Uart16550Rx::new();
    u.io_write(IER, 0x00);
    u.io_write(IER, 0x01);
    u.io_write(IER, 0x0A);
    assert_eq!(
        iir(&mut u),
        0x02,
        "an edge from clear to set raises exactly once"
    );
    assert_eq!(iir(&mut u), 0x01);
}

// uart.rs:223 `fifo_enabled && !rx.is_empty() && len < trigger` -> `fifo_enabled || ...`: the character timeout needs
// a non-empty queue below the trigger level.
#[test]
fn character_timeout_needs_a_non_empty_queue_below_the_trigger() {
    let mut u = uart(0x81, 0x01);
    assert_eq!(iir(&mut u), 0xC1, "empty queue: nothing pending");
    assert!(!u.irq_level());
    for _ in 0..3 {
        u.push_input(1);
    }
    assert_eq!(iir(&mut u), 0xCC, "three of eight: timeout");
    for _ in 0..5 {
        u.push_input(1);
    }
    assert_eq!(
        iir(&mut u),
        0xC4,
        "eight of eight: receive data, not timeout"
    );
    for _ in 0..8 {
        u.io_read(BASE);
    }
    assert_eq!(iir(&mut u), 0xC1, "drained: nothing pending again");
    // With the FIFO off a timeout never exists.
    let mut u = uart(0x00, 0x01);
    assert_eq!(iir(&mut u), 0x01);
}

// uart.rs:79 `INPUT_CAP 4096` -> `4097`: the figure itself, and the 4097th queued byte (the receiver holds one more).
#[test]
fn input_cap_is_4096_and_one_more_byte_than_that_is_held() {
    assert_eq!(Uart16550Rx::INPUT_CAP, 4096);
    let mut u = Uart16550Rx::new();
    let accepted = u.push_input_slice(&[0xAA; 4098]);
    assert_eq!(accepted, 4097, "4096 queued plus one in the receiver");
    assert_eq!(u.queued_input(), 4096);
    assert_eq!(u.receiver_len(), 1);
    assert_eq!(u.input_dropped(), 1);
}

fn pit() -> (Pit8254, Arc<ManualClock>) {
    let clock = Arc::new(ManualClock::new());
    (Pit8254::new(clock.clone()), clock)
}

/// Nanoseconds that reach `ticks` input ticks (rounded up).
fn ns(ticks: u64) -> u64 {
    (u128::from(ticks) * 1_000_000_000).div_ceil(u128::from(INPUT_HZ)) as u64
}

/// A control word for channel 0, lo/hi access, `mode`, with no count written (the channel stays unarmed).
fn control_only(p: &mut Pit8254, mode: u8) {
    p.io_write(CONTROL, 0x30 | (mode << 1));
}

// pit.rs:164 `mode == 3 || mode == 2` -> `mode != 3 || mode == 2`: an unarmed channel idles high in modes 2 and 3 and
// low in the others (mode 0 and the refused modes 1, 4, 5).
#[test]
fn an_unarmed_channel_idles_high_in_modes_2_and_3_and_low_otherwise() {
    for (mode, high) in [
        (0u8, false),
        (1, false),
        (2, true),
        (3, true),
        (4, false),
        (5, false),
    ] {
        let (mut p, _clock) = pit();
        control_only(&mut p, mode);
        assert_eq!(p.output(), high, "mode {mode}");
    }
    // The power-on state is mode 3, unarmed.
    let (p, _clock) = pit();
    assert!(p.output());
}

// pit.rs:170 `e % n != n - 1` -> `n - 2`: in mode 2 the output is low for exactly the last input tick of each period.
#[test]
fn mode_2_output_is_low_for_exactly_the_last_tick_of_each_period() {
    let (mut p, clock) = pit();
    p.io_write(CONTROL, 0x30 | (2 << 1));
    p.io_write(CHANNEL0_DATA, 5);
    p.io_write(CHANNEL0_DATA, 0);
    let mut seen = String::new();
    for t in 0..10u64 {
        clock.set_ns(ns(t));
        seen.push(if p.output() { 'H' } else { 'L' });
    }
    assert_eq!(seen, "HHHHLHHHHL");
}

// pit.rs:179 removed `return 0` when unarmed: a counter that has a reload value but no armed count reads zero, whatever
// the clock does.
#[test]
fn an_unarmed_counter_reads_zero() {
    for mode in [0u8, 2, 3] {
        let (mut p, clock) = pit();
        p.io_write(CONTROL, 0x30 | (mode << 1));
        p.io_write(CHANNEL0_DATA, 100);
        p.io_write(CHANNEL0_DATA, 0);
        // A new control word un-arms the channel and keeps the reload value.
        control_only(&mut p, mode);
        clock.set_ns(ns(30));
        p.io_write(CONTROL, 0x00); // latch
        let lo = p.io_read(CHANNEL0_DATA).unwrap();
        let hi = p.io_read(CHANNEL0_DATA).unwrap();
        assert_eq!((lo, hi), (0, 0), "mode {mode}");
    }
}
