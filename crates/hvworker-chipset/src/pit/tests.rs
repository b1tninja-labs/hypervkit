use super::*;
use crate::ManualClock;

fn pit() -> (Pit8254, Arc<ManualClock>) {
    let clock = Arc::new(ManualClock::new());
    (Pit8254::new(clock.clone()), clock)
}

/// Control word for channel 0, lo/hi access, `mode`.
fn program(p: &mut Pit8254, mode: u8, count: u16) {
    p.io_write(CONTROL, 0x30 | (mode << 1));
    p.io_write(CHANNEL0_DATA, count as u8);
    p.io_write(CHANNEL0_DATA, (count >> 8) as u8);
}

/// Nanoseconds for `n` input ticks, rounded up so the tick has certainly passed.
fn ns(n: u64) -> u64 {
    ticks_to_ns_ceil(n)
}

#[test]
fn a_stopped_channel_never_fires() {
    let (mut p, clock) = pit();
    clock.advance_ns(10_000_000_000);
    assert!(!p.poll());
    assert_eq!(p.next_deadline_ns(), None);
}

#[test]
fn mode_2_gives_one_edge_per_period() {
    let (mut p, clock) = pit();
    program(&mut p, 2, 1000);
    clock.advance_ns(ns(999));
    assert!(!p.poll());
    clock.advance_ns(ns(1000) - ns(999));
    assert!(p.poll());
    assert!(!p.poll(), "the edge is reported once");
    clock.advance_ns(ns(1000));
    assert!(p.poll());
    assert_eq!(p.edges(), 2);
    assert_eq!(p.coalesced(), 0);
}

#[test]
fn mode_3_has_the_same_period_and_a_square_output() {
    let (mut p, clock) = pit();
    program(&mut p, 3, 100);
    assert!(p.output());
    clock.advance_ns(ns(49));
    assert!(p.output());
    clock.advance_ns(ns(60) - ns(49));
    assert!(!p.output(), "low in the second half");
    clock.advance_ns(ns(100) - ns(60));
    assert!(p.poll());
    assert!(p.output());
}

#[test]
fn mode_0_is_one_shot() {
    let (mut p, clock) = pit();
    program(&mut p, 0, 500);
    assert!(!p.output());
    clock.advance_ns(ns(500));
    assert!(p.poll());
    assert!(p.output());
    clock.advance_ns(ns(100_000));
    assert!(!p.poll(), "no second edge");
    assert_eq!(p.next_deadline_ns(), None);
    program(&mut p, 0, 10);
    assert!(!p.output(), "reloading drops the output again");
    clock.advance_ns(ns(10));
    assert!(p.poll());
}

#[test]
fn a_long_gap_coalesces_and_counts_instead_of_looping() {
    let (mut p, clock) = pit();
    program(&mut p, 2, 2);
    clock.advance_ns(1_000_000_000);
    assert!(p.poll());
    assert!(!p.poll());
    let ticks = INPUT_HZ / 2;
    assert!(p.coalesced() >= ticks - 2 && p.coalesced() <= ticks);
}

#[test]
fn a_reload_of_zero_is_65536_and_one_is_raised_to_two() {
    let (mut p, clock) = pit();
    program(&mut p, 2, 0);
    clock.advance_ns(ns(65535));
    assert!(!p.poll());
    clock.advance_ns(ns(65536) - ns(65535));
    assert!(p.poll());
    program(&mut p, 2, 1);
    clock.advance_ns(ns(2));
    assert!(p.poll());
    assert_eq!(p.coalesced(), 0);
}

#[test]
fn the_deadline_is_the_next_edge_and_moves_after_each_one() {
    let (mut p, clock) = pit();
    clock.advance_ns(5_000);
    program(&mut p, 2, 1193);
    let first = p.next_deadline_ns().unwrap();
    assert!(
        (5_000 + 999_000..=5_000 + 1_001_000).contains(&first),
        "{first}"
    );
    clock.advance_ns(first - 5_000);
    assert!(p.poll());
    let second = p.next_deadline_ns().unwrap();
    assert!(second > first && second - first >= 999_000 && second - first <= 1_001_000);
}

#[test]
fn a_period_end_that_passed_unpolled_is_due_now_not_one_period_later() {
    // The host sleeps until the deadline and wakes late (a timer wait overshoots): the edge that ended while it slept must
    // still be due, or the host that wakes only at the deadline never polls (docs/multiboot-cli-real-run-2026-12-20.md).
    for mode in [2u8, 3] {
        let (mut p, clock) = pit();
        program(&mut p, mode, 1193);
        let due = p.next_deadline_ns().unwrap();
        clock.advance_ns(due + 400_000); // overshoot by 0.4 ms
        let late = p.next_deadline_ns().unwrap();
        assert!(late <= clock.now_ns(), "mode {mode}: {late} is past {due}");
        assert!(p.poll(), "mode {mode}: the edge is still there");
        let next = p.next_deadline_ns().unwrap();
        assert!(
            next > clock.now_ns() && next - due >= 999_000 && next - due <= 1_001_000 + 1_000_000,
            "mode {mode}: {next}"
        );
    }
}

#[test]
fn a_mode_0_edge_that_passed_unpolled_is_due_now_and_gone_after_the_poll() {
    let (mut p, clock) = pit();
    program(&mut p, 0, 1000);
    let due = p.next_deadline_ns().unwrap();
    clock.advance_ns(due + 5_000_000);
    let late = p.next_deadline_ns().expect("the edge is not reported yet");
    assert!(late <= clock.now_ns(), "{late}");
    assert!(p.poll());
    assert_eq!(p.next_deadline_ns(), None, "a one-shot is spent");
}

#[test]
fn latch_and_read_back_return_the_count_low_then_high() {
    let (mut p, clock) = pit();
    program(&mut p, 2, 0x4000);
    clock.advance_ns(ns(100));
    p.io_write(CONTROL, 0x00);
    clock.advance_ns(ns(5000));
    let lo = p.io_read(CHANNEL0_DATA).unwrap();
    let hi = p.io_read(CHANNEL0_DATA).unwrap();
    let v = u16::from(lo) | u16::from(hi) << 8;
    assert!(
        (0x4000 - 101..=0x4000 - 99).contains(&v),
        "latched at 100 ticks, got {v:#x}"
    );
    // Unlatched read follows the clock.
    let lo = p.io_read(CHANNEL0_DATA).unwrap();
    let hi = p.io_read(CHANNEL0_DATA).unwrap();
    let live = u16::from(lo) | u16::from(hi) << 8;
    assert!(live < v);
}

#[test]
fn a_status_readback_reports_output_access_and_mode() {
    let (mut p, _clock) = pit();
    program(&mut p, 2, 100);
    p.io_write(CONTROL, 0xe2); // read-back, latch status only, channel 0
    let s = p.io_read(CHANNEL0_DATA).unwrap();
    assert_eq!(s & 0x3f, 0x30 | 2 << 1);
    assert_eq!(s >> 7, 1);
}

#[test]
fn commands_for_other_channels_are_counted_and_ignored() {
    let (mut p, clock) = pit();
    program(&mut p, 2, 100);
    p.io_write(CONTROL, 0xb6); // channel 2, mode 3
    p.io_write(CONTROL, 0x70); // channel 1
    p.io_write(CONTROL, 0xc4); // read-back of channel 1 (not channel 0)
    assert_eq!(p.foreign_commands(), 3);
    clock.advance_ns(ns(100));
    assert!(p.poll(), "channel 0 kept running");
}

#[test]
fn unsupported_modes_and_bcd_stop_or_are_counted() {
    let (mut p, clock) = pit();
    p.io_write(CONTROL, 0x30 | 4 << 1); // mode 4
    p.io_write(CHANNEL0_DATA, 10);
    p.io_write(CHANNEL0_DATA, 0);
    clock.advance_ns(ns(1000));
    assert!(!p.poll());
    assert_eq!(p.unsupported_modes(), 1);
    p.io_write(CONTROL, 0x30 | 2 << 1 | 1); // mode 2, BCD
    assert_eq!(p.bcd_refused(), 1);
    p.io_write(CHANNEL0_DATA, 4);
    p.io_write(CHANNEL0_DATA, 0);
    clock.advance_ns(ns(4));
    assert!(p.poll(), "counts in binary");
}

#[test]
fn poll_into_latches_one_edge_on_irq0_and_the_pic_answers_the_vector() {
    let (mut p, clock) = pit();
    let mut pic = Pic8259::new();
    for (c, d, v) in [(0x20, 0x21, 0x20), (0xa0, 0xa1, 0x28)] {
        pic.io_write(c, 0x11);
        pic.io_write(d, v);
        pic.io_write(d, if c == 0x20 { 4 } else { 2 });
        pic.io_write(d, 1);
        pic.io_write(d, 0);
    }
    program(&mut p, 2, 11932);
    clock.advance_ns(ns(11932) * 3);
    assert!(p.poll_into(&mut pic));
    assert_eq!(pic.acknowledge(), Some(0x20));
    pic.io_write(0x20, 0x20);
    assert_eq!(pic.acknowledge(), None, "three periods, one edge");
}

#[test]
fn half_programmed_counts_and_foreign_ports_do_nothing() {
    let (mut p, clock) = pit();
    p.io_write(CONTROL, 0x34);
    p.io_write(CHANNEL0_DATA, 0x10); // the high byte never comes
    clock.advance_ns(1_000_000_000);
    assert!(!p.poll());
    assert!(!p.io_write(0x42, 1));
    assert_eq!(p.io_read(0x42), None);
    assert_eq!(p.io_read(CONTROL), Some(0xff));
    assert!(Pit8254::claims(0x40) && Pit8254::claims(0x43) && !Pit8254::claims(0x42));
}
