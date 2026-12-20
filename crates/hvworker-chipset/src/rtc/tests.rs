use super::*;
use crate::clock::ManualTime;

const T2024_02_28: i64 = 1_709_078_400; // 2024-02-28 00:00:00 UTC

fn rtc_at(secs: i64) -> (Rtc, Arc<ManualTime>) {
    let t = Arc::new(ManualTime::new(secs));
    (Rtc::new(t.clone()), t)
}

/// A clock with the periodic rate switched off, so that only the flags a test names can set.
fn quiet_at(secs: i64) -> (Rtc, Arc<ManualTime>) {
    let (mut r, t) = rtc_at(secs);
    wr(&mut r, 0x0a, 0x20);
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

#[test]
fn calendar_helpers_agree_with_known_dates() {
    assert_eq!(days_from_civil(1970, 1, 1), 0);
    assert_eq!(days_from_civil(2000, 3, 1), 11_017);
    assert_eq!(civil_from_days(0), (1970, 1, 1));
    assert_eq!(civil_from_days(-1), (1969, 12, 31));
    assert_eq!(civil_from_days(11_016), (2000, 2, 29));
    assert_eq!(Civil::from_unix(T2024_02_28).weekday(), 4, "Wednesday");
    assert_eq!(Civil::from_unix(0).weekday(), 5, "Thursday");
    for y in [1900, 2000, 2023, 2024, 2100, 2400] {
        assert_eq!(days_in_month(y, 2), if is_leap(y) { 29 } else { 28 });
    }
    assert!(!is_leap(1900) && is_leap(2000) && !is_leap(2100) && is_leap(2400));
    // Round trip over a span that crosses several leap days.
    for d in (-800_000..800_000).step_by(997) {
        let (y, m, dd) = civil_from_days(d);
        assert_eq!(days_from_civil(y, m, dd), d);
    }
}

#[test]
fn reset_registers() {
    let (mut r, _) = rtc_at(T2024_02_28);
    assert_eq!(rd(&mut r, 0x0a), 0x26);
    assert_eq!(rd(&mut r, 0x0b), 0x02);
    assert_eq!(rd(&mut r, 0x0c), 0);
    assert_eq!(rd(&mut r, 0x0d), 0x80);
    assert_eq!(rd(&mut r, 0x40), 0);
}

#[test]
fn time_registers_read_bcd_by_default() {
    let (mut r, _) = rtc_at(T2024_02_28 + 13 * 3600 + 45 * 60 + 9);
    assert_eq!(rd(&mut r, 0x00), 0x09);
    assert_eq!(rd(&mut r, 0x02), 0x45);
    assert_eq!(rd(&mut r, 0x04), 0x13);
    assert_eq!(rd(&mut r, 0x06), 0x04);
    assert_eq!(rd(&mut r, 0x07), 0x28);
    assert_eq!(rd(&mut r, 0x08), 0x02);
    assert_eq!(rd(&mut r, 0x09), 0x24);
    assert_eq!(rd(&mut r, REG_CENTURY), 0x20);
}

#[test]
fn binary_mode_and_twelve_hour_mode() {
    let (mut r, _) = rtc_at(T2024_02_28 + 13 * 3600 + 45 * 60 + 9);
    wr(&mut r, 0x0b, B_DM); // binary, 12-hour
    assert_eq!(rd(&mut r, 0x00), 9);
    assert_eq!(rd(&mut r, 0x04), 0x80 | 1, "1 PM");
    assert_eq!(rd(&mut r, 0x09), 24);
    wr(&mut r, 0x0b, 0); // BCD, 12-hour
    assert_eq!(rd(&mut r, 0x04), 0x81);
    assert_eq!(rd(&mut r, 0x02), 0x45);
}

#[test]
fn twelve_hour_clock_has_no_hour_zero() {
    let (mut r, t) = rtc_at(T2024_02_28); // midnight
    wr(&mut r, 0x0b, 0);
    assert_eq!(rd(&mut r, 0x04), 0x12, "12 AM");
    t.set(T2024_02_28 + 12 * 3600, 0);
    assert_eq!(rd(&mut r, 0x04), 0x92, "12 PM");
    t.set(T2024_02_28 + 23 * 3600, 0);
    assert_eq!(rd(&mut r, 0x04), 0x91, "11 PM");
}

#[test]
fn rollover_across_a_leap_day_year_and_century() {
    let (mut r, t) = rtc_at(T2024_02_28 + 86_399);
    t.advance_ns(NS_PER_SEC as u64);
    assert_eq!(
        (rd(&mut r, 0x08), rd(&mut r, 0x07)),
        (0x02, 0x29),
        "2024 has a 29 February"
    );
    t.advance_ns(86_400 * NS_PER_SEC as u64);
    assert_eq!((rd(&mut r, 0x08), rd(&mut r, 0x07)), (0x03, 0x01));
    // 1999-12-31 23:59:59 -> 2000-01-01 00:00:00
    t.set(946_684_799, 0);
    assert_eq!((rd(&mut r, 0x09), rd(&mut r, REG_CENTURY)), (0x99, 0x19));
    assert_eq!(
        (rd(&mut r, 0x04), rd(&mut r, 0x02), rd(&mut r, 0x00)),
        (0x23, 0x59, 0x59)
    );
    t.advance_ns(NS_PER_SEC as u64);
    assert_eq!((rd(&mut r, 0x09), rd(&mut r, REG_CENTURY)), (0x00, 0x20));
    assert_eq!((rd(&mut r, 0x08), rd(&mut r, 0x07)), (0x01, 0x01));
    // 1900 was not a leap year, 2000 was.
    t.set(days_from_civil(1900, 2, 28) * 86_400, 0);
    t.advance_ns(86_400 * NS_PER_SEC as u64);
    assert_eq!((rd(&mut r, 0x08), rd(&mut r, 0x07)), (0x03, 0x01));
    t.set(days_from_civil(2000, 2, 28) * 86_400, 0);
    t.advance_ns(86_400 * NS_PER_SEC as u64);
    assert_eq!((rd(&mut r, 0x08), rd(&mut r, 0x07)), (0x02, 0x29));
}

#[test]
fn set_bit_freezes_the_registers_and_commits_on_clear() {
    let (mut r, t) = rtc_at(T2024_02_28);
    wr(&mut r, 0x0b, B_SET | B_24H);
    wr(&mut r, 0x09, 0x23);
    wr(&mut r, 0x08, 0x12);
    wr(&mut r, 0x07, 0x31);
    wr(&mut r, 0x04, 0x23);
    wr(&mut r, 0x02, 0x59);
    wr(&mut r, 0x00, 0x58);
    t.advance_ns(10 * NS_PER_SEC as u64);
    assert_eq!(rd(&mut r, 0x00), 0x58, "frozen while SET is one");
    assert_eq!(
        rd(&mut r, 0x0a) & 0x80,
        0,
        "no update in progress while SET"
    );
    wr(&mut r, 0x0b, B_24H);
    assert_eq!(
        rd(&mut r, 0x00),
        0x58,
        "starts counting from the written time"
    );
    t.advance_ns(2 * NS_PER_SEC as u64);
    assert_eq!(rd(&mut r, 0x00), 0x00);
    assert_eq!(rd(&mut r, 0x09), 0x24);
    assert_eq!((rd(&mut r, 0x08), rd(&mut r, 0x07)), (0x01, 0x01));
    assert_eq!(rd(&mut r, 0x06), 0x02, "Monday 2024-01-01");
}

#[test]
fn invalid_values_are_dropped() {
    let (mut r, _) = rtc_at(T2024_02_28);
    wr(&mut r, 0x0b, B_SET | B_24H);
    wr(&mut r, 0x00, 0x7a); // not BCD
    wr(&mut r, 0x00, 0x60); // 60 seconds
    wr(&mut r, 0x02, 0x99);
    wr(&mut r, 0x04, 0x24);
    wr(&mut r, 0x07, 0x00);
    wr(&mut r, 0x08, 0x13);
    wr(&mut r, 0x09, 0xff);
    wr(&mut r, REG_CENTURY, 0xa0);
    wr(&mut r, 0x0b, B_24H);
    assert_eq!(rd(&mut r, 0x07), 0x28);
    assert_eq!(rd(&mut r, 0x08), 0x02);
    assert_eq!(rd(&mut r, 0x09), 0x24);
    assert_eq!(rd(&mut r, 0x00), 0x00);
}

#[test]
fn an_impossible_date_commit_changes_nothing() {
    let (mut r, _) = rtc_at(T2024_02_28);
    wr(&mut r, 0x0b, B_SET | B_24H);
    wr(&mut r, 0x07, 0x31);
    wr(&mut r, 0x08, 0x04); // 31 April
    wr(&mut r, 0x0b, B_24H);
    assert_eq!((rd(&mut r, 0x08), rd(&mut r, 0x07)), (0x02, 0x28));
}

#[test]
fn a_write_without_set_moves_the_clock_at_once() {
    let (mut r, _) = rtc_at(T2024_02_28);
    wr(&mut r, 0x04, 0x07);
    assert_eq!(rd(&mut r, 0x04), 0x07);
    wr(&mut r, 0x06, 0x01); // weekday is derived: ignored
    assert_eq!(rd(&mut r, 0x06), 0x04);
}

#[test]
fn twelve_hour_writes_decode_the_pm_bit() {
    let (mut r, _) = rtc_at(T2024_02_28);
    wr(&mut r, 0x0b, B_SET); // BCD, 12-hour
    wr(&mut r, 0x04, 0x85);
    wr(&mut r, 0x0b, 0);
    assert_eq!(rd(&mut r, 0x04), 0x85);
    wr(&mut r, 0x0b, B_24H);
    assert_eq!(rd(&mut r, 0x04), 0x17);
    wr(&mut r, 0x0b, 0);
    wr(&mut r, 0x04, 0x00); // hour 0 does not exist in 12-hour mode
    wr(&mut r, 0x04, 0x0d);
    assert_eq!(rd(&mut r, 0x04), 0x85);
}

#[test]
fn update_in_progress_is_high_just_before_the_second() {
    let (mut r, t) = rtc_at(T2024_02_28);
    t.set(T2024_02_28, 500_000_000);
    assert_eq!(rd(&mut r, 0x0a) & 0x80, 0);
    t.set(T2024_02_28, 1_000_000_000 - 244_000);
    assert_eq!(rd(&mut r, 0x0a) & 0x80, 0x80);
    t.set(T2024_02_28, 999_999_999);
    assert_eq!(rd(&mut r, 0x0a) & 0x80, 0x80);
    t.set(T2024_02_28 + 1, 0);
    assert_eq!(rd(&mut r, 0x0a) & 0x80, 0);
    wr(&mut r, 0x0a, 0xff);
    assert_eq!(
        rd(&mut r, 0x0a) & 0x7f,
        0x7f,
        "the low seven bits are plain storage"
    );
}

#[test]
fn update_ended_flag_sets_each_second_and_clears_on_read() {
    let (mut r, t) = quiet_at(T2024_02_28);
    wr(&mut r, 0x0b, B_24H | B_UIE);
    assert!(!r.irq_line());
    t.advance_ns(NS_PER_SEC as u64);
    assert!(r.irq_line());
    assert_eq!(rd(&mut r, 0x0c), C_IRQF | C_UF);
    assert_eq!(rd(&mut r, 0x0c), 0, "cleared by the read");
    assert!(!r.irq_line());
    t.advance_ns(5 * NS_PER_SEC as u64);
    assert_eq!(
        rd(&mut r, 0x0c),
        C_IRQF | C_UF,
        "one flag however many seconds passed"
    );
}

#[test]
fn flags_set_without_enables_but_the_line_stays_low() {
    let (mut r, t) = quiet_at(T2024_02_28);
    let _ = rd(&mut r, 0x0c);
    t.advance_ns(NS_PER_SEC as u64);
    assert!(!r.irq_line());
    assert_eq!(rd(&mut r, 0x0c), C_UF, "no IRQF without UIE");
}

#[test]
fn periodic_flag_follows_the_rate_select() {
    let (mut r, t) = rtc_at(0);
    wr(&mut r, 0x0b, B_24H | B_PIE);
    wr(&mut r, 0x0a, 0x26); // 1024 Hz: 976 562.5 ns
    let _ = rd(&mut r, 0x0c);
    t.advance_ns(500_000);
    assert_eq!(
        rd(&mut r, 0x0c) & C_PF,
        0,
        "less than one period (phase aside)"
    );
    t.advance_ns(1_000_000);
    let c = rd(&mut r, 0x0c);
    assert_eq!(c, C_IRQF | C_PF);
    wr(&mut r, 0x0a, 0x20); // rate off
    t.advance_ns(NS_PER_SEC as u64);
    assert_eq!(rd(&mut r, 0x0c) & C_PF, 0);
    // Rate table end points.
    wr(&mut r, 0x0a, 0x23);
    assert_eq!(r.period_ns(), Some(122_070)); // 8192 Hz
    wr(&mut r, 0x0a, 0x2f);
    assert_eq!(r.period_ns(), Some(500_000_000)); // 2 Hz
    wr(&mut r, 0x0a, 0x21);
    assert_eq!(r.period_ns(), Some(3_906_250)); // 256 Hz
    wr(&mut r, 0x0a, 0x22);
    assert_eq!(r.period_ns(), Some(7_812_500)); // 128 Hz
}

#[test]
fn alarm_matches_exact_and_wildcard_fields() {
    let (mut r, t) = quiet_at(T2024_02_28 + 10 * 3600 + 30 * 60);
    wr(&mut r, 0x0b, B_24H | B_AIE);
    wr(&mut r, 0x05, 0x10);
    wr(&mut r, 0x03, 0x30);
    wr(&mut r, 0x01, 0x05);
    let _ = rd(&mut r, 0x0c);
    t.advance_ns(4 * NS_PER_SEC as u64);
    assert_eq!(rd(&mut r, 0x0c) & (C_IRQF | C_AF), 0, "10:30:04");
    t.advance_ns(NS_PER_SEC as u64);
    assert_eq!(
        rd(&mut r, 0x0c) & (C_IRQF | C_AF),
        C_IRQF | C_AF,
        "10:30:05"
    );
    // Wildcards: every minute at second 05.
    wr(&mut r, 0x03, 0xff);
    wr(&mut r, 0x05, 0xc0);
    t.advance_ns(60 * NS_PER_SEC as u64);
    assert_eq!(rd(&mut r, 0x0c) & C_AF, C_AF);
}

#[test]
fn alarm_is_noticed_even_if_the_exact_second_was_skipped_over() {
    let (mut r, t) = quiet_at(T2024_02_28);
    wr(&mut r, 0x0b, B_24H);
    wr(&mut r, 0x05, 0x00);
    wr(&mut r, 0x03, 0x00);
    wr(&mut r, 0x01, 0x07);
    let _ = rd(&mut r, 0x0c);
    t.advance_ns(20 * NS_PER_SEC as u64); // jumps over 00:00:07
    assert_eq!(rd(&mut r, 0x0c), C_AF | C_UF);
    // A jump of years scans at most a day of seconds and still ends.
    t.advance_ns(u64::MAX / 2);
    let _ = rd(&mut r, 0x0c);
}

#[test]
fn set_mode_suppresses_update_and_alarm_flags_and_clears_uie() {
    let (mut r, t) = quiet_at(T2024_02_28);
    wr(&mut r, 0x0b, B_24H | B_UIE);
    let _ = rd(&mut r, 0x0c);
    wr(&mut r, 0x0b, B_SET | B_UIE | B_24H);
    assert_eq!(rd(&mut r, 0x0b), B_SET | B_24H, "UIE reads back clear");
    t.advance_ns(30 * NS_PER_SEC as u64);
    assert_eq!(rd(&mut r, 0x0c), 0);
    wr(&mut r, 0x0b, B_24H);
    t.advance_ns(NS_PER_SEC as u64);
    assert_eq!(
        rd(&mut r, 0x0c),
        C_UF,
        "elapsed time in SET mode is not counted"
    );
}

#[test]
fn status_c_and_d_are_read_only() {
    let (mut r, _) = rtc_at(T2024_02_28);
    wr(&mut r, 0x0c, 0xff);
    wr(&mut r, 0x0d, 0x00);
    assert_eq!(rd(&mut r, 0x0c), 0);
    assert_eq!(rd(&mut r, 0x0d), 0x80);
}

#[test]
fn next_event_reports_the_nearest_enabled_source() {
    let (mut r, t) = rtc_at(T2024_02_28);
    assert_eq!(r.next_event_ns(), None);
    t.set(T2024_02_28, 250_000_000);
    wr(&mut r, 0x0b, B_24H | B_UIE);
    assert_eq!(r.next_event_ns(), Some(750_000_000));
    wr(&mut r, 0x0b, B_24H | B_UIE | B_PIE);
    wr(&mut r, 0x0a, 0x2f); // 2 Hz
    let next = r.next_event_ns().unwrap();
    assert!(next <= 750_000_000);
    wr(&mut r, 0x0b, B_24H | B_AIE);
    wr(&mut r, 0x05, 0x00);
    wr(&mut r, 0x03, 0x00);
    wr(&mut r, 0x01, 0x02);
    assert_eq!(
        r.next_event_ns(),
        Some(750_000_000 + 1_000_000_000),
        "00:00:02 is the second after the next"
    );
    wr(&mut r, 0x01, 0x99); // can never match
    assert_eq!(r.next_event_ns(), None);
    wr(&mut r, 0x0b, B_24H | B_AIE | B_SET);
    assert_eq!(r.next_event_ns(), None, "nothing runs in SET mode");
}

#[test]
fn ram_stores_bytes_and_the_clock_registers_are_not_ram() {
    let (mut r, _) = rtc_at(T2024_02_28);
    for i in 0x0e..=0x7fu8 {
        if i != REG_CENTURY {
            wr(&mut r, i, i ^ 0x5a);
        }
    }
    for i in 0x0e..=0x7fu8 {
        if i != REG_CENTURY {
            assert_eq!(rd(&mut r, i), i ^ 0x5a);
        }
    }
    assert_eq!(
        rd(&mut r, REG_CENTURY),
        0x20,
        "the century register is the clock"
    );
    r.load_nvram(&[0xaa; 200]);
    assert_eq!(r.nvram()[0x10], 0xaa);
    assert_eq!(
        r.nvram()[0x00],
        0,
        "clock registers are not loaded from an image"
    );
}

#[test]
fn index_port_masks_bit_seven_into_the_nmi_flag() {
    let (mut r, _) = rtc_at(T2024_02_28);
    assert!(!r.nmi_disabled());
    r.write(PORT_INDEX, 0x8f);
    assert!(r.nmi_disabled());
    assert_eq!(r.index(), 0x0f);
    wr(&mut r, 0x0f, 0x77);
    assert_eq!(
        rd(&mut r, 0x0f),
        0x77,
        "bit 7 never selects a register above 0x7f"
    );
    assert!(!r.nmi_disabled(), "rd() wrote index 0x0f without the bit");
    assert_eq!(r.read(PORT_INDEX), None);
    assert_eq!(r.read(0x72), None);
    assert!(!r.write(0x72, 1));
    assert!(Rtc::claims(0x70) && Rtc::claims(0x71) && !Rtc::claims(0x72));
}

#[test]
fn pre_epoch_and_extreme_times_do_not_panic() {
    for secs in [i64::MIN, i64::MAX, -1, -86_400 * 365 * 100, 253_402_300_800] {
        let (mut r, _) = rtc_at(secs);
        for reg in 0..CMOS_SIZE as u8 {
            let _ = rd(&mut r, reg);
        }
        wr(&mut r, 0x0b, B_SET);
        wr(&mut r, 0x00, 0x00);
        wr(&mut r, 0x0b, 0);
        let _ = r.next_event_ns();
        let _ = r.irq_line();
    }
    let c = Civil::from_unix(-1);
    assert_eq!(
        (c.year, c.month, c.day, c.hour, c.minute, c.second),
        (1969, 12, 31, 23, 59, 59)
    );
    assert_eq!(Civil { year: 10_000, ..c }.to_unix(), None);
}
