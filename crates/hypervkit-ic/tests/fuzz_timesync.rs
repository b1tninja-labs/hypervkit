//! Deterministic fuzz of `ic::timesync`, after `fuzz.rs`: a fixed-seed xorshift generator, bounded iteration counts, no
//! third-party dependencies. Properties: builders and parsers round-trip over random valid samples, every single-bit flip
//! of a valid packet is survived (parsed or refused, never a panic) and a payload parses exactly when it is the right size
//! with zero reserved bytes, random bytes never panic, and a run twice from one seed gives one digest. Unconfirmed layout
//! (U3, U4); the properties are about the codec only.
#![allow(
    clippy::cast_possible_truncation,
    clippy::missing_panics_doc,
    clippy::doc_markdown
)]

use hypervkit_ic::proto::timesync::{self, FixedClock, PAYLOAD_SIZE, TimeSample, build_sample};
use hypervkit_ic::proto::{HEADER_SIZE, IcHeader, parse_packet};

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
    fn byte(&mut self) -> u8 {
        (self.next() >> 24) as u8
    }
}

fn digest(h: &mut u64, bytes: &[u8]) {
    for &b in bytes {
        *h = (*h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3);
    }
}

fn run(seed: u64) -> u64 {
    let mut rng = Rng::new(seed);
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    for _ in 0..2000 {
        let clock = FixedClock {
            host_utc: rng.next(),
            reference_time: rng.next(),
        };
        let flags = rng.byte();
        let tid = rng.byte();
        let sample = build_sample(&clock, flags);
        let packet = sample.to_packet(tid);
        let (header, body) = parse_packet(&packet, None).unwrap();
        assert_eq!(header.transaction_id, tid);
        assert_eq!(TimeSample::from_payload(body), Ok(sample));
        digest(&mut h, &packet);

        // One bit flipped anywhere: survived, and a payload flip outside the reserved bytes still parses.
        let bit = (rng.next() as usize) % (packet.len() * 8);
        let mut flipped = packet.clone();
        flipped[bit / 8] ^= 1 << (bit % 8);
        let parsed = parse_packet(&flipped, None);
        if let Ok((_, body)) = parsed {
            let reserved = bit / 8 >= HEADER_SIZE + 19;
            assert_eq!(TimeSample::from_payload(body).is_err(), reserved);
        }
        digest(&mut h, &flipped);

        // Random bytes of a random length, 0 to 40.
        let n = (rng.next() % 41) as usize;
        let junk: Vec<u8> = (0..n).map(|_| rng.byte()).collect();
        let r = TimeSample::from_payload(&junk);
        let expect_ok = n == PAYLOAD_SIZE && junk[19..].iter().all(|&b| b == 0);
        assert_eq!(r.is_ok(), expect_ok);
        let _ = parse_packet(&junk, None);
        let _ = IcHeader::parse_prefix(&junk);
        let _ = timesync::parse_negotiate_reply(&junk);
        digest(&mut h, &junk);
    }
    h
}

#[test]
fn round_trips_bit_flips_and_junk_hold_and_the_run_is_deterministic() {
    assert_eq!(run(0x7133_0c0f_fee1), run(0x7133_0c0f_fee1));
    assert_ne!(run(1), run(2));
}
