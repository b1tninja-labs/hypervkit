use super::*;

/// Deterministic xorshift64*, so the random cases are the same on every run.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
}

#[test]
fn counter_starts_at_zero_and_follows_the_clock() {
    let c = FakeClock::new(5_000);
    let mut r = ReferenceCounter::new(&c);
    assert_eq!(r.read(), 0);
    c.advance(42);
    assert_eq!(r.read(), 42);
}

#[test]
fn counter_stalls_without_going_back() {
    let c = FakeClock::new(100);
    let mut r = ReferenceCounter::new(&c);
    c.advance(10);
    assert_eq!(r.read(), 10);
    assert_eq!(r.read(), 10);
}

#[test]
fn counter_saturates_on_a_backwards_step_and_resumes() {
    let c = FakeClock::new(1_000);
    let mut r = ReferenceCounter::new(&c);
    c.set(1_500);
    assert_eq!(r.read(), 500);
    c.set(1_200);
    assert_eq!(r.read(), 500);
    c.set(900); // before the origin
    assert_eq!(r.read(), 500);
    c.set(1_501);
    assert_eq!(r.read(), 501);
}

#[test]
fn counter_is_monotonic_over_a_random_walk() {
    let mut rng = Rng(7);
    let c = FakeClock::new(u64::MAX / 2);
    let mut r = ReferenceCounter::new(&c);
    let mut prev = 0;
    for _ in 0..10_000 {
        c.set(rng.next());
        let v = r.read();
        assert!(v >= prev);
        prev = v;
    }
}

#[test]
fn zero_tsc_frequency_is_refused_everywhere() {
    assert_eq!(scale_for(0), Err(RefTimeError::ZeroFrequency));
    assert_eq!(
        ReferenceTscPage::build(0, 0, 0, 1),
        Err(RefTimeError::ZeroFrequency)
    );
    assert_eq!(tsc_frequency_msr_value(0), Err(RefTimeError::ZeroFrequency));
    assert_eq!(
        apic_frequency_msr_value(0),
        Err(RefTimeError::ZeroFrequency)
    );
}

#[test]
fn scale_overflows_at_10_mhz_and_below() {
    assert_eq!(scale_for(REFERENCE_HZ), Err(RefTimeError::ScaleOverflow));
    assert_eq!(scale_for(1), Err(RefTimeError::ScaleOverflow));
    assert!(scale_for(REFERENCE_HZ + 1).is_ok());
    assert!(scale_for(u64::MAX).is_ok());
}

#[test]
fn a_3_ghz_tsc_gives_one_tick_per_300_cycles() {
    let p = ReferenceTscPage::build(3_000_000_000, 0, 0, 1).unwrap();
    let t = p.read(3_000_000_000).unwrap().unwrap();
    assert!((9_999_999..=10_000_000).contains(&t), "{t}");
    assert_eq!(p.read(0).unwrap(), Some(0));
}

#[test]
fn build_anchors_the_reference_time_at_the_chosen_point() {
    let p = ReferenceTscPage::build(2_500_000_000, 1_000_000_000_000, 77_000, 3).unwrap();
    assert_eq!(p.read(1_000_000_000_000).unwrap(), Some(77_000));
}

#[test]
fn offset_may_be_negative() {
    let p = ReferenceTscPage::build(2_000_000_000, 4_000_000_000, 10, 1).unwrap();
    assert!(p.offset < 0);
    assert_eq!(p.read(4_000_000_000).unwrap(), Some(10));
    // a TSC far below the anchor would give a negative time
    assert_eq!(p.read(0), Err(RefTimeError::Overflow));
}

#[test]
fn offset_that_does_not_fit_is_refused() {
    assert_eq!(
        ReferenceTscPage::build(11_000_000, 0, u64::MAX, 1),
        Err(RefTimeError::Overflow)
    );
}

#[test]
fn sum_overflow_is_an_error_not_a_wrap() {
    let p = ReferenceTscPage {
        sequence: 1,
        scale: u64::MAX,
        offset: i64::MAX,
    };
    assert_eq!(p.read(u64::MAX), Err(RefTimeError::Overflow));
}

#[test]
fn sequence_zero_invalidates() {
    let p = ReferenceTscPage::build(3_000_000_000, 0, 0, 5).unwrap();
    assert!(p.is_valid());
    let q = p.invalidated();
    assert!(!q.is_valid());
    assert_eq!(q.read(123), Ok(None));
    let mut buf = [0u8; PAGE_SIZE];
    q.write_to(&mut buf).unwrap();
    assert_eq!(read_reference_time(&buf, 123), Ok(None));
}

#[test]
fn build_never_produces_sequence_zero() {
    assert_eq!(
        ReferenceTscPage::build(3_000_000_000, 0, 0, 0)
            .unwrap()
            .sequence,
        1
    );
    assert_eq!(next_sequence(0), 1);
    assert_eq!(next_sequence(1), 2);
    assert_eq!(next_sequence(u32::MAX), 1);
}

#[test]
fn page_layout_round_trips_and_is_zero_elsewhere() {
    let p = ReferenceTscPage {
        sequence: 0xAABB_CCDD,
        scale: 0x1122_3344_5566_7788,
        offset: -2,
    };
    let mut buf = [0xFFu8; PAGE_SIZE];
    p.write_to(&mut buf).unwrap();
    assert_eq!(
        &buf[OFFSET_SEQUENCE..OFFSET_SEQUENCE + 4],
        &0xAABB_CCDDu32.to_le_bytes()
    );
    assert_eq!(&buf[OFFSET_RESERVED..OFFSET_RESERVED + 4], &[0; 4]);
    assert_eq!(
        &buf[OFFSET_SCALE..OFFSET_SCALE + 8],
        &0x1122_3344_5566_7788u64.to_le_bytes()
    );
    assert_eq!(
        &buf[OFFSET_OFFSET..OFFSET_OFFSET + 8],
        &(-2i64).to_le_bytes()
    );
    assert!(buf[24..].iter().all(|&b| b == 0));
    assert_eq!(ReferenceTscPage::parse(&buf), Ok(p));
}

#[test]
fn short_buffers_are_refused() {
    let p = ReferenceTscPage {
        sequence: 1,
        scale: 1,
        offset: 0,
    };
    let mut short = [0u8; PAGE_SIZE - 1];
    assert_eq!(p.write_to(&mut short), Err(RefTimeError::ShortBuffer));
    assert_eq!(
        ReferenceTscPage::parse(&short),
        Err(RefTimeError::ShortBuffer)
    );
}

#[test]
fn tsc_wraparound_of_the_scaled_value() {
    // the scaled value saturates the u64 range only at the extremes; the maximum TSC and scale still fit
    assert_eq!(scale_tsc(u64::MAX, u64::MAX), u64::MAX - 1);
    assert_eq!(scale_tsc(0, u64::MAX), 0);
    assert_eq!(scale_tsc(u64::MAX, 0), 0);
    let p = ReferenceTscPage {
        sequence: 1,
        scale: 1 << 63,
        offset: 0,
    };
    assert_eq!(p.read(u64::MAX).unwrap(), Some(u64::MAX / 2));
}

#[test]
fn reference_time_is_monotonic_in_tsc() {
    let p = ReferenceTscPage::build(2_999_999_999, 0, 0, 1).unwrap();
    let mut rng = Rng(99);
    let mut tsc = 0u64;
    let mut prev = 0;
    for _ in 0..10_000 {
        tsc += rng.next() % 1_000_000_000;
        let t = p.read(tsc).unwrap().unwrap();
        assert!(t >= prev);
        prev = t;
    }
}

#[test]
fn ten_thousand_seeded_cases_match_the_u128_reference_within_one_tick() {
    let mut rng = Rng(0x00C0_FFEE);
    for _ in 0..10_000 {
        let hz = REFERENCE_HZ + 1 + rng.next() % 10_000_000_000;
        let tsc_at = rng.next() % (1 << 50);
        let ref_at = rng.next() % (1 << 50);
        let tsc = tsc_at + rng.next() % (1 << 50);
        let p = ReferenceTscPage::build(hz, tsc_at, ref_at, 1).unwrap();
        let got = p.read(tsc).unwrap().unwrap();
        // exact: ref_at + (tsc - tsc_at) * 10^7 / hz
        let exact = u128::from(ref_at)
            + u128::from(tsc - tsc_at) * u128::from(REFERENCE_HZ) / u128::from(hz);
        let diff = u128::from(got).abs_diff(exact);
        assert!(
            diff <= 1,
            "hz {hz} tsc_at {tsc_at} tsc {tsc}: got {got}, exact {exact}"
        );
    }
}

#[test]
fn frequency_msr_values_pass_the_frequency_through() {
    assert_eq!(tsc_frequency_msr_value(2_994_000_000), Ok(2_994_000_000));
    assert_eq!(apic_frequency_msr_value(200_000_000), Ok(200_000_000));
    assert_eq!(TSC_FREQUENCY_MSR + 1, APIC_FREQUENCY_MSR);
    assert_eq!(REFERENCE_TSC_MSR + 1, TSC_FREQUENCY_MSR);
}

#[test]
fn reference_tsc_msr_round_trips() {
    let v = reference_tsc_msr_value(0x1234_5000, true).unwrap();
    assert_eq!(v, 0x1234_5001);
    assert_eq!(decode_reference_tsc_msr(v), (0x1234_5000, true));
    assert_eq!(
        decode_reference_tsc_msr(reference_tsc_msr_value(0x1000, false).unwrap()),
        (0x1000, false)
    );
    assert_eq!(
        reference_tsc_msr_value(0x1234_5800, true),
        Err(RefTimeError::BadAddress)
    );
}
