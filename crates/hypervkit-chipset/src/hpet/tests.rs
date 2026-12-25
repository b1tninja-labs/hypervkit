use super::*;
use crate::clock::ManualClock;

const CONF: u64 = REG_CONF;
fn tcfg(n: u64) -> u64 {
    TIMER_BASE + TIMER_STRIDE * n
}
fn tcmp(n: u64) -> u64 {
    tcfg(n) + 8
}
fn tfsb(n: u64) -> u64 {
    tcfg(n) + 0x10
}

fn hpet() -> (Hpet, Arc<ManualClock>) {
    let clock = Arc::new(ManualClock::new());
    (Hpet::new(clock.clone(), HpetConfig::default()), clock)
}

fn enable(h: &mut Hpet) {
    h.mmio_write(CONF, 8, 1);
}

/// Interrupt enabled, edge, I/O APIC route `route` (must be inside the default capability mask).
fn config_one_shot(h: &mut Hpet, n: u64, route: u64) {
    h.mmio_write(tcfg(n), 8, (1 << 2) | (route << 9));
}

#[test]
fn capabilities_describe_three_ten_megahertz_timers() {
    let (h, _) = hpet();
    let cap = h.mmio_read(REG_CAP, 8);
    assert_eq!(cap & 0xff, 1, "revision");
    assert_eq!((cap >> 8) & 0x1f, 2, "last timer index");
    assert_eq!((cap >> 13) & 1, 1, "64-bit counter");
    assert_eq!((cap >> 15) & 1, 1, "legacy route capable");
    assert_eq!((cap >> 16) & 0xffff, 0x8086);
    assert_eq!(cap >> 32, 100_000_000, "100 ns in femtoseconds");
    assert_eq!(h.mmio_read(REG_CAP + 4, 4), 100_000_000);
    assert_eq!(h.mmio_read(REG_CAP, 4), cap & 0xffff_ffff);
}

#[test]
fn capabilities_are_read_only() {
    let (mut h, _) = hpet();
    let before = h.mmio_read(REG_CAP, 8);
    h.mmio_write(REG_CAP, 8, 0);
    h.mmio_write(REG_CAP + 4, 4, 1);
    assert_eq!(h.mmio_read(REG_CAP, 8), before);
}

#[test]
fn config_clamps_hostile_capabilities() {
    let clock = Arc::new(ManualClock::new());
    let h = Hpet::new(
        clock.clone(),
        HpetConfig {
            num_timers: 200,
            period_fs: u32::MAX,
            ..HpetConfig::default()
        },
    );
    assert_eq!(
        (h.mmio_read(REG_CAP, 8) >> 8) & 0x1f,
        u64::from(MAX_TIMERS) - 1
    );
    assert_eq!(h.mmio_read(REG_CAP, 8) >> 32, u64::from(MAX_PERIOD_FS));
    let h = Hpet::new(
        clock,
        HpetConfig {
            num_timers: 0,
            period_fs: 0,
            ..HpetConfig::default()
        },
    );
    assert_eq!((h.mmio_read(REG_CAP, 8) >> 8) & 0x1f, 0);
    assert_eq!(h.mmio_read(REG_CAP, 8) >> 32, 1);
}

#[test]
fn reset_values() {
    let (h, _) = hpet();
    assert_eq!(h.mmio_read(CONF, 8), 0);
    assert_eq!(h.mmio_read(REG_STA, 8), 0);
    assert_eq!(h.mmio_read(REG_CNT, 8), 0);
    let cfg = h.mmio_read(tcfg(0), 8);
    assert_eq!(
        cfg & 0xffff_ffff,
        (1 << 4) | (1 << 5) | (1 << 15),
        "capabilities only"
    );
    assert_eq!(cfg >> 32, 0x00F0_0F00);
    let cfg1 = h.mmio_read(tcfg(1), 8);
    assert_eq!((cfg1 >> 4) & 1, 0, "timer 1 is not periodic capable");
    assert_eq!(h.mmio_read(tcmp(0), 8), u64::MAX);
    assert_eq!(h.next_deadline(), None);
}

#[test]
fn counter_is_halted_until_enabled_then_counts_at_ten_megahertz() {
    let (mut h, clock) = hpet();
    clock.advance_ns(1_000_000);
    assert_eq!(h.counter(), 0, "halted");
    enable(&mut h);
    assert_eq!(h.counter(), 0, "starts from the enable instant");
    clock.advance_ns(1_000);
    assert_eq!(h.counter(), 10);
    assert_eq!(h.mmio_read(REG_CNT, 8), 10);
    clock.advance_ns(150);
    assert_eq!(h.counter(), 11);
    h.mmio_write(CONF, 8, 0);
    clock.advance_ns(5_000);
    assert_eq!(h.counter(), 11, "disabling freezes it");
    enable(&mut h);
    clock.advance_ns(100);
    assert_eq!(h.counter(), 12, "resumes from the frozen value");
}

#[test]
fn counter_is_writable_only_while_halted() {
    let (mut h, clock) = hpet();
    h.mmio_write(REG_CNT, 8, 1000);
    assert_eq!(h.counter(), 1000);
    enable(&mut h);
    h.mmio_write(REG_CNT, 8, 5);
    clock.advance_ns(100);
    assert_eq!(h.counter(), 1001, "write while running was ignored");
    h.mmio_write(REG_CNT, 4, 0xdead);
    assert_eq!(h.counter(), 1001);
}

#[test]
fn counter_wraps_at_sixty_four_bits() {
    let (mut h, clock) = hpet();
    h.mmio_write(REG_CNT, 8, u64::MAX - 4);
    enable(&mut h);
    clock.advance_ns(1_000);
    assert_eq!(h.counter(), 5, "u64::MAX - 4 + 10 wraps");
}

#[test]
fn counter_halves_read_and_write() {
    let (mut h, _) = hpet();
    h.mmio_write(REG_CNT, 4, 0x1111_2222);
    h.mmio_write(REG_CNT + 4, 4, 0x3333_4444);
    assert_eq!(h.mmio_read(REG_CNT, 8), 0x3333_4444_1111_2222);
    assert_eq!(h.mmio_read(REG_CNT + 4, 4), 0x3333_4444);
    assert_eq!(h.mmio_read(REG_CNT + 1, 1), 0x22);
    assert_eq!(h.mmio_read(REG_CNT + 2, 2), 0x1111);
}

#[test]
fn a_non_decimal_period_is_exact_over_long_spans() {
    let clock = Arc::new(ManualClock::new());
    let mut h = Hpet::new(
        clock.clone(),
        HpetConfig {
            period_fs: 69_841_279, // 14.318180 MHz
            ..HpetConfig::default()
        },
    );
    h.mmio_write(CONF, 8, 1);
    clock.advance_ns(1_000_000_000);
    assert_eq!(h.counter(), 14_318_179, "floor(1e15 / 69841279)");
    clock.advance_ns(u64::MAX / 2);
    let _ = h.counter(); // no overflow at huge spans
}

#[test]
fn a_one_shot_fires_once_on_its_comparator() {
    let (mut h, clock) = hpet();
    config_one_shot(&mut h, 1, 10);
    enable(&mut h);
    h.mmio_write(tcmp(1), 8, 100);
    assert_eq!(h.next_deadline(), Some(10_000));
    assert!(h.advance().is_empty());
    clock.advance_ns(9_999);
    assert!(h.advance().is_empty());
    clock.advance_ns(1);
    assert_eq!(
        h.advance(),
        vec![Fire {
            timer: 1,
            route: Route::IoApicPin(10),
            level: false
        }]
    );
    assert!(h.advance().is_empty(), "one-shot disarms");
    assert_eq!(h.next_deadline(), None);
}

#[test]
fn deadline_matches_the_counter_exactly() {
    let (mut h, clock) = hpet();
    config_one_shot(&mut h, 1, 8);
    enable(&mut h);
    clock.advance_ns(37);
    h.mmio_write(tcmp(1), 8, h.counter() + 12_345);
    let at = h.next_deadline().expect("armed");
    assert!(h.advance_to(at - 1).is_empty());
    assert_eq!(h.advance_to(at).len(), 1);
}

#[test]
fn a_comparator_in_the_past_fires_at_once() {
    let (mut h, clock) = hpet();
    config_one_shot(&mut h, 2, 9);
    enable(&mut h);
    clock.advance_ns(10_000); // counter = 100
    h.mmio_write(tcmp(2), 8, 50);
    assert!(h.next_deadline().unwrap() <= clock.now_ns());
    assert_eq!(h.advance().len(), 1);
}

#[test]
fn interrupt_disabled_timer_still_disarms_but_stays_silent() {
    let (mut h, clock) = hpet();
    h.mmio_write(tcfg(1), 8, 10 << 9); // no enable bit
    enable(&mut h);
    h.mmio_write(tcmp(1), 8, 10);
    clock.advance_ns(1_000);
    assert!(h.advance().is_empty());
    assert_eq!(h.next_deadline(), None);
}

#[test]
fn nothing_fires_while_the_counter_is_halted() {
    let (mut h, clock) = hpet();
    config_one_shot(&mut h, 1, 8);
    h.mmio_write(tcmp(1), 8, 1);
    clock.advance_ns(1_000_000);
    assert!(h.advance().is_empty());
    assert_eq!(h.next_deadline(), None);
    enable(&mut h);
    assert!(h.advance().is_empty(), "counter 0 has not reached 1");
    clock.advance_ns(100);
    assert_eq!(h.advance().len(), 1);
}

#[test]
fn thirty_two_bit_mode_compares_the_low_half_with_wrap() {
    let (mut h, clock) = hpet();
    h.mmio_write(tcfg(1), 8, (1 << 2) | (1 << 8) | (8 << 9));
    h.mmio_write(REG_CNT, 8, 0x1_FFFF_FFF0);
    enable(&mut h);
    h.mmio_write(tcmp(1), 4, 0x10); // wraps past 2^32
    let at = h.next_deadline().expect("armed");
    assert_eq!(at, 3_200, "32 ticks of 100 ns away");
    assert!(h.advance_to(at - 100).is_empty());
    assert_eq!(h.advance_to(at).len(), 1);
    clock.set_ns(at);
    assert_eq!(h.counter() as u32, 0x10);
    assert!(
        h.counter() > u64::from(u32::MAX),
        "the full counter keeps its high half"
    );
}

#[test]
fn thirty_two_bit_mode_ignores_the_comparator_high_half() {
    let (mut h, _) = hpet();
    h.mmio_write(tcfg(1), 8, (1 << 2) | (1 << 8) | (8 << 9));
    enable(&mut h);
    h.mmio_write(tcmp(1), 8, 0xdead_beef_0000_0005);
    assert_eq!((h.mmio_read(tcfg(1), 8) >> 8) & 1, 1);
    assert_eq!(h.next_deadline(), Some(500));
}

#[test]
fn periodic_follows_the_value_set_protocol_and_repeats() {
    let (mut h, clock) = hpet();
    h.mmio_write(tcfg(0), 8, (1 << 2) | (1 << 3) | (1 << 6) | (8 << 9));
    enable(&mut h);
    h.mmio_write(tcmp(0), 8, 1000); // accumulator
    assert_eq!(
        (h.mmio_read(tcfg(0), 8) >> 6) & 1,
        0,
        "value-set clears itself"
    );
    h.mmio_write(tcmp(0), 8, 500); // period
    assert_eq!(h.mmio_read(tcmp(0), 8), 1000);
    let mut times = Vec::new();
    for _ in 0..4 {
        let at = h.next_deadline().unwrap();
        clock.set_ns(at);
        assert_eq!(h.advance().len(), 1);
        times.push(at);
    }
    assert_eq!(times, vec![100_000, 150_000, 200_000, 250_000]);
    assert_eq!(h.mmio_read(tcmp(0), 8), 3000);
}

#[test]
fn periodic_is_not_available_on_timers_without_the_capability() {
    let (mut h, _) = hpet();
    h.mmio_write(tcfg(1), 8, 1 << 3);
    assert_eq!((h.mmio_read(tcfg(1), 8) >> 3) & 1, 0);
    h.mmio_write(tcfg(0), 8, 1 << 3);
    assert_eq!((h.mmio_read(tcfg(0), 8) >> 3) & 1, 1);
}

#[test]
fn a_late_periodic_timer_fires_once_and_skips_ahead() {
    let (mut h, clock) = hpet();
    h.mmio_write(tcfg(0), 8, (1 << 2) | (1 << 3) | (1 << 6) | (8 << 9));
    enable(&mut h);
    h.mmio_write(tcmp(0), 8, 100);
    h.mmio_write(tcmp(0), 8, 100);
    clock.advance_ns(1_000_000); // counter 10_000: 99 periods late
    assert_eq!(h.advance().len(), 1);
    assert_eq!(h.mmio_read(tcmp(0), 8), 10_100);
    assert!(h.advance().is_empty());
}

#[test]
fn periodic_with_zero_period_fires_once_and_stops() {
    let (mut h, clock) = hpet();
    h.mmio_write(tcfg(0), 8, (1 << 2) | (1 << 3) | (1 << 6) | (8 << 9));
    enable(&mut h);
    h.mmio_write(tcmp(0), 8, 10);
    h.mmio_write(tcmp(0), 8, 0); // the period
    clock.advance_ns(10_000);
    assert_eq!(h.advance().len(), 1);
    assert_eq!(h.next_deadline(), None);
}

#[test]
fn level_timers_set_status_and_wait_for_the_clear() {
    let (mut h, clock) = hpet();
    h.mmio_write(tcfg(1), 8, (1 << 1) | (1 << 2) | (11 << 9));
    enable(&mut h);
    h.mmio_write(tcmp(1), 8, 10);
    clock.advance_ns(1_000);
    assert_eq!(
        h.advance(),
        vec![Fire {
            timer: 1,
            route: Route::IoApicPin(11),
            level: true
        }]
    );
    assert_eq!(h.mmio_read(REG_STA, 8), 0b10);
    assert_eq!(h.level_lines(), 0b10);
    h.mmio_write(tcmp(1), 8, 20);
    clock.advance_ns(1_000);
    assert!(h.advance().is_empty(), "the line is still asserted");
    h.mmio_write(REG_STA, 8, 0b10);
    assert_eq!(h.mmio_read(REG_STA, 8), 0);
    h.mmio_write(tcmp(1), 8, 30);
    clock.advance_ns(1_000);
    assert_eq!(h.advance().len(), 1, "a new status after the clear");
}

#[test]
fn status_write_ignores_zero_bits_and_partial_widths() {
    let (mut h, clock) = hpet();
    for n in 0..3 {
        h.mmio_write(tcfg(n), 8, (1 << 1) | (1 << 2) | (8 << 9));
        h.mmio_write(tcmp(n), 8, 1);
    }
    enable(&mut h);
    clock.advance_ns(1_000);
    assert_eq!(h.advance().len(), 3);
    assert_eq!(h.mmio_read(REG_STA, 8), 0b111);
    h.mmio_write(REG_STA, 8, 0);
    assert_eq!(h.mmio_read(REG_STA, 8), 0b111);
    h.mmio_write(REG_STA, 1, 0b001);
    assert_eq!(h.mmio_read(REG_STA, 8), 0b110);
    h.mmio_write(REG_STA + 4, 4, 0xffff_ffff);
    assert_eq!(
        h.mmio_read(REG_STA, 8),
        0b110,
        "the upper half holds no timers"
    );
}

#[test]
fn switching_a_timer_to_edge_drops_its_level_line() {
    let (mut h, clock) = hpet();
    h.mmio_write(tcfg(1), 8, (1 << 1) | (1 << 2) | (8 << 9));
    enable(&mut h);
    h.mmio_write(tcmp(1), 8, 1);
    clock.advance_ns(1_000);
    h.advance();
    assert_eq!(h.level_lines(), 0b10);
    h.mmio_write(tcfg(1), 8, (1 << 2) | (8 << 9));
    assert_eq!(h.level_lines(), 0);
}

#[test]
fn route_field_obeys_the_capability_mask() {
    let (mut h, _) = hpet();
    h.mmio_write(tcfg(1), 8, 10 << 9);
    assert_eq!(h.route(1), Some(Route::IoApicPin(10)));
    h.mmio_write(tcfg(1), 8, 3 << 9); // pin 3 is not allowed
    assert_eq!(h.route(1), Some(Route::IoApicPin(10)), "unchanged");
    assert_eq!((h.mmio_read(tcfg(1), 8) >> 9) & 0x1f, 10);
    assert_eq!(h.route(3), None);
}

#[test]
fn fsb_delivery_uses_the_message_registers() {
    let (mut h, clock) = hpet();
    h.mmio_write(tfsb(2), 8, (0xfee0_1000u64 << 32) | 0x4041);
    h.mmio_write(tcfg(2), 8, (1 << 2) | (1 << 14));
    enable(&mut h);
    h.mmio_write(tcmp(2), 8, 5);
    clock.advance_ns(500);
    assert_eq!(
        h.advance(),
        vec![Fire {
            timer: 2,
            route: Route::Fsb {
                address: 0xfee0_1000,
                data: 0x4041
            },
            level: false
        }]
    );
    assert_eq!(h.level_lines(), 0, "an FSB message has no level line");
    assert_eq!(h.mmio_read(tfsb(2), 4), 0x4041);
}

#[test]
fn fsb_enable_needs_the_capability() {
    let clock = Arc::new(ManualClock::new());
    let mut h = Hpet::new(
        clock,
        HpetConfig {
            fsb_mask: 0,
            ..HpetConfig::default()
        },
    );
    h.mmio_write(tcfg(0), 8, 1 << 14);
    h.mmio_write(tfsb(0), 8, 0x1234);
    assert_eq!((h.mmio_read(tcfg(0), 8) >> 14) & 1, 0);
    assert_eq!(h.mmio_read(tfsb(0), 8), 0);
}

#[test]
fn legacy_routing_sends_timers_zero_and_one_to_irq_zero_and_eight() {
    let (mut h, clock) = hpet();
    h.mmio_write(CONF, 8, 3);
    h.mmio_write(tcfg(0), 8, (1 << 2) | (8 << 9));
    h.mmio_write(tcfg(1), 8, (1 << 2) | (9 << 9));
    h.mmio_write(tcfg(2), 8, (1 << 2) | (10 << 9));
    for n in 0..3 {
        h.mmio_write(tcmp(n), 8, 1);
    }
    clock.advance_ns(1_000);
    let routes: Vec<_> = h.advance().into_iter().map(|f| f.route).collect();
    assert_eq!(
        routes,
        vec![Route::Legacy(0), Route::Legacy(8), Route::IoApicPin(10)]
    );
    assert_eq!(h.mmio_read(CONF, 8), 3);
}

#[test]
fn timers_beyond_the_count_read_zero_and_ignore_writes() {
    let (mut h, _) = hpet();
    h.mmio_write(tcfg(5), 8, u64::MAX);
    h.mmio_write(tcmp(5), 8, u64::MAX);
    assert_eq!(h.mmio_read(tcfg(5), 8), 0);
    assert_eq!(h.mmio_read(tcmp(5), 8), 0);
    assert_eq!(h.mmio_read(0x38, 8), 0, "reserved registers read zero");
}

#[test]
fn bad_access_shapes_are_inert() {
    let (mut h, _) = hpet();
    assert_eq!(h.mmio_read(REG_CAP + 1, 2), u64::MAX, "misaligned");
    assert_eq!(h.mmio_read(REG_CAP, 3), u64::MAX);
    assert_eq!(h.mmio_read(REG_CAP, 0), u64::MAX);
    assert_eq!(h.mmio_read(REG_CAP, 16), u64::MAX);
    assert_eq!(h.mmio_read(MMIO_SIZE, 8), u64::MAX);
    assert_eq!(h.mmio_read(u64::MAX, 8), u64::MAX);
    h.mmio_write(CONF + 1, 2, 1);
    h.mmio_write(CONF, 3, 1);
    h.mmio_write(u64::MAX, 8, 1);
    h.mmio_write(MMIO_SIZE, 8, 1);
    assert_eq!(h.mmio_read(CONF, 8), 0);
}

#[test]
fn config_register_keeps_only_its_two_defined_bits() {
    let (mut h, _) = hpet();
    h.mmio_write(CONF, 8, u64::MAX);
    assert_eq!(h.mmio_read(CONF, 8), 3);
}

#[test]
fn a_low_dword_write_to_a_64_bit_comparator_does_not_arm_it() {
    let (mut h, clock) = hpet();
    config_one_shot(&mut h, 1, 10);
    enable(&mut h);
    h.mmio_write(tcmp(1), 4, 100); // reset high dword is all ones: half-written value is huge
    clock.advance_ns(1_000);
    assert!(h.advance().is_empty(), "half a comparator never fires");
    assert_eq!(h.next_deadline(), None);
    h.mmio_write(tcmp(1) + 4, 4, 0); // completes it: 100
    assert_eq!(h.next_deadline(), Some(10_000));
    clock.advance_ns(9_000);
    assert_eq!(h.advance().len(), 1);
}

#[test]
fn a_partial_write_disarms_a_running_comparator_until_completed() {
    let (mut h, clock) = hpet();
    config_one_shot(&mut h, 1, 10);
    enable(&mut h);
    h.mmio_write(tcmp(1), 8, 1_000_000);
    h.mmio_write(tcmp(1), 4, 5);
    assert_eq!(h.next_deadline(), None);
    h.mmio_write(tcmp(1) + 4, 4, 0);
    assert_eq!(h.next_deadline(), Some(500));
    clock.advance_ns(500);
    assert_eq!(h.advance().len(), 1);
}

#[test]
fn a_thirty_two_bit_comparator_arms_on_its_low_dword() {
    let (mut h, _) = hpet();
    h.mmio_write(tcfg(1), 8, (1 << 2) | (1 << 8) | (8 << 9));
    enable(&mut h);
    h.mmio_write(tcmp(1), 4, 7);
    assert_eq!(h.next_deadline(), Some(700));
    h.mmio_write(tcmp(1) + 4, 4, 0xffff); // ignored high half changes nothing
    assert_eq!(h.next_deadline(), Some(700));
}

#[test]
fn periodic_two_dword_comparator_write_keeps_period_and_comparator_apart() {
    let (mut h, clock) = hpet();
    h.mmio_write(tcfg(0), 8, (1 << 2) | (1 << 3) | (1 << 6) | (8 << 9));
    enable(&mut h);
    h.mmio_write(tcmp(0), 4, 1000); // value-set: first dword of the comparator
    assert_eq!(
        (h.mmio_read(tcfg(0), 8) >> 6) & 1,
        1,
        "still waiting for the high dword"
    );
    assert_eq!(h.next_deadline(), None);
    h.mmio_write(tcmp(0) + 4, 4, 0); // completes the comparator, not the period
    assert_eq!((h.mmio_read(tcfg(0), 8) >> 6) & 1, 0);
    assert_eq!(h.mmio_read(tcmp(0), 8), 1000);
    // Period written as two dwords: merges with the period (0x0000_0001_0000_0000 | 500), not the comparator.
    h.mmio_write(tcmp(0), 4, 500);
    h.mmio_write(tcmp(0) + 4, 4, 0);
    assert_eq!(h.mmio_read(tcmp(0), 8), 1000, "the comparator is untouched");
    let mut times = Vec::new();
    for _ in 0..3 {
        let at = h.next_deadline().unwrap();
        clock.set_ns(at);
        assert_eq!(h.advance().len(), 1);
        times.push(at);
    }
    assert_eq!(times, vec![100_000, 150_000, 200_000]);
}

#[test]
fn a_comparator_far_ahead_waits_instead_of_firing_at_once() {
    let (mut h, clock) = hpet();
    h.mmio_write(tcfg(1), 8, (1 << 2) | (1 << 8) | (8 << 9));
    enable(&mut h);
    h.mmio_write(tcmp(1), 4, 0xC000_0000);
    assert!(h.advance().is_empty(), "not at t = 0");
    let at = h.next_deadline().expect("armed");
    assert_eq!(at, 0xC000_0000u64 * 100, "3 * 2^30 ticks of 100 ns");
    clock.set_ns(at - 100);
    assert!(h.advance().is_empty());
    clock.set_ns(at);
    assert_eq!(h.advance().len(), 1);
    // 64-bit: the reset-style all-ones comparator is far ahead of counter 0.
    h.mmio_write(tcfg(2), 8, (1 << 2) | (8 << 9));
    h.mmio_write(tcmp(2), 8, u64::MAX - 5);
    clock.advance_ns(1_000_000);
    assert!(h.advance().is_empty());
}

#[test]
fn rewriting_the_halted_counter_re_evaluates_armed_comparators() {
    let (mut h, clock) = hpet();
    config_one_shot(&mut h, 1, 10);
    h.mmio_write(tcmp(1), 8, 100);
    h.mmio_write(REG_CNT, 8, 150); // comparator now in the past
    enable(&mut h);
    assert_eq!(h.advance().len(), 1);
    h.mmio_write(CONF, 8, 0);
    h.mmio_write(tcmp(1), 8, 1_000);
    h.mmio_write(REG_CNT, 8, 900);
    enable(&mut h);
    clock.advance_ns(9_999);
    assert!(h.advance().is_empty());
    clock.advance_ns(1);
    assert_eq!(h.advance().len(), 1);
}

#[test]
fn advertised_timers_are_all_reachable() {
    let clock = Arc::new(ManualClock::new());
    let mut h = Hpet::new(
        clock,
        HpetConfig {
            num_timers: 31,
            fsb_mask: u32::MAX,
            ..HpetConfig::default()
        },
    );
    let last = (h.mmio_read(REG_CAP, 8) >> 8) & 0x1f;
    assert_eq!(last, u64::from(MAX_TIMERS) - 1);
    assert!(tcfg(last) + 0x18 <= MMIO_SIZE, "last timer fits the window");
    h.mmio_write(tfsb(last), 8, 0x55);
    assert_eq!(h.mmio_read(tfsb(last), 8), 0x55);
    h.mmio_write(tcmp(last), 8, 9);
    assert_eq!(h.mmio_read(tcmp(last), 8), 9);
    assert!(h.route(MAX_TIMERS - 1).is_some());
    assert!(h.route(MAX_TIMERS).is_none());
}

#[test]
fn claims_handles_overflow() {
    assert!(Hpet::claims(MMIO_BASE, MMIO_BASE + 0x3ff));
    assert!(!Hpet::claims(MMIO_BASE, MMIO_BASE + 0x400));
    assert!(!Hpet::claims(u64::MAX, 3));
}
