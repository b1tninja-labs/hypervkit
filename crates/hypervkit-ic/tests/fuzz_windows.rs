//! Deterministic fuzz of the Windows-shaped parsers of `hypervkit_ic::proto` (`IcProfile::WindowsShaped`), after `fuzz.rs`: a
//! fixed-seed xorshift generator, bounded iteration counts, no third-party dependencies. Properties: builders and parsers
//! round-trip over random valid values, random and bit-flipped bytes never panic and are accepted exactly when the
//! documented rule says (heartbeat 16 bytes or more, time sync 24 bytes with flags 1 or 2, shutdown 0x80c bytes with
//! flags below 6 and a terminated UTF-16 message, negotiation reply with two zero counts as `NoCommonVersion`), and one
//! seed gives one digest. The rules are the decompile's (`docs/ghidra-icsvc-findings.md` sections 3 to 6); no Windows guest
//! has run.
#![allow(
    clippy::cast_possible_truncation,
    clippy::missing_panics_doc,
    clippy::doc_markdown
)]

use hypervkit_ic::proto::timesync::{self, TimeSample, WINDOWS_PAYLOAD_SIZE};
use hypervkit_ic::proto::{IcError, IcProfile, MAX_PAYLOAD, heartbeat, negotiate, shutdown};

const WIN: IcProfile = IcProfile::WindowsShaped;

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
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.byte()).collect()
    }
}

fn digest(h: &mut u64, bytes: &[u8]) {
    for &b in bytes {
        *h = (*h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3);
    }
}

fn run(seed: u64) -> u64 {
    let mut rng = Rng::new(seed);
    let mut acc = 0xcbf2_9ce4_8422_2325u64;
    for _ in 0..1500 {
        // Heartbeat: any length of random bytes is read exactly when it is 16 to MAX_PAYLOAD bytes.
        let n = (rng.next() % 80) as usize;
        let junk = rng.bytes(n);
        let r = heartbeat::seq_for(WIN, &junk);
        assert_eq!(r.is_ok(), n >= 16, "heartbeat len {n}");
        if let Ok(s) = r {
            assert_eq!(s.to_le_bytes(), junk[..8]);
            let valid = s != 0 && u32::from_le_bytes([junk[8], junk[9], junk[10], junk[11]]) <= 3;
            assert_eq!(heartbeat::is_valid_request_for(WIN, &junk), valid);
        } else {
            assert!(!heartbeat::is_valid_request_for(WIN, &junk));
        }
        digest(&mut acc, &junk);

        // Time sync: round trip of a random valid sample, then random bytes of 0 to 40 bytes.
        let flags = [1u8, 2][(rng.next() % 2) as usize];
        let sample = TimeSample {
            parent_time: rng.next(),
            reference_time: rng.next(),
            flags,
            leap: rng.byte(),
            stratum: rng.byte(),
        };
        let built = sample.to_payload_for(WIN).unwrap();
        assert_eq!(built.len(), WINDOWS_PAYLOAD_SIZE);
        assert_eq!(TimeSample::from_payload_for(WIN, &built), Ok(sample));
        let bit = (rng.next() % (built.len() as u64 * 8)) as usize;
        let mut flipped = built.clone();
        flipped[bit / 8] ^= 1 << (bit % 8);
        // A flip of the flags byte is refused exactly when it leaves 1 or 2; everything else is read.
        let got = TimeSample::from_payload_for(WIN, &flipped);
        let flags_ok = matches!(flipped[16], 1 | 2);
        assert_eq!(got.is_ok(), flags_ok, "bit {bit}");
        digest(&mut acc, &flipped);
        let n = (rng.next() % 41) as usize;
        let junk = rng.bytes(n);
        let r = TimeSample::from_payload_for(WIN, &junk);
        assert_eq!(
            r.is_ok(),
            n == WINDOWS_PAYLOAD_SIZE && matches!(junk[16], 1 | 2)
        );
        digest(&mut acc, &junk);

        // Negotiation replies: random bytes never panic; two zero counts in 8 bytes is NoCommonVersion.
        let n = (rng.next() % 40) as usize;
        let junk = rng.bytes(n);
        let r = negotiate::parse_reply(&junk);
        if n == 8 && junk[..4] == [0; 4] {
            assert_eq!(r, Err(IcError::NoCommonVersion));
        } else {
            assert_ne!(r, Err(IcError::NoCommonVersion));
        }
        let _ = timesync::parse_negotiate_reply_for(WIN, &junk);
        digest(&mut acc, &junk);

        // Shutdown: random valid requests round trip; flags 6 or more are never built nor read.
        let len = (rng.next() % 40) as usize;
        let message: String = (0..len)
            .map(|_| char::from_u32(0x20 + (rng.next() % 0x2000) as u32).unwrap_or('x'))
            .collect();
        let request = shutdown::ShutdownRequest {
            reason_code: rng.next() as u32,
            timeout_seconds: rng.next() as u32,
            flags: (rng.next() % 12) as u32,
            message,
        };
        match request.to_payload_for(WIN) {
            Ok(payload) => {
                assert!(request.flags < 6);
                assert_eq!(
                    shutdown::ShutdownRequest::from_payload_for(WIN, &payload),
                    Ok(request)
                );
                let mut bad = payload;
                digest(&mut acc, &bad);
                bad[8..12].copy_from_slice(&(6 + (rng.next() % 1000) as u32).to_le_bytes());
                assert_eq!(
                    shutdown::ShutdownRequest::from_payload_for(WIN, &bad),
                    Err(IcError::Invalid)
                );
            }
            Err(e) => {
                assert_eq!(e, IcError::Invalid);
                assert!(request.flags >= 6);
            }
        }
        // Random payload of the exact shutdown size: never a panic; the result is Ok only for flags below 6.
        let junk = rng.bytes(shutdown::PAYLOAD_SIZE);
        if let Ok(r) = shutdown::ShutdownRequest::from_payload_for(WIN, &junk) {
            assert!(r.flags < 6);
        }
        digest(&mut acc, &junk[..32]);
    }
    // The extremes of the heartbeat length rule.
    assert!(heartbeat::seq_for(WIN, &vec![0u8; MAX_PAYLOAD]).is_ok());
    assert_eq!(
        heartbeat::seq_for(WIN, &vec![0u8; MAX_PAYLOAD + 1]),
        Err(IcError::TooLong)
    );
    acc
}

#[test]
fn windows_shaped_parsers_hold_over_random_and_flipped_bytes_and_the_run_is_deterministic() {
    assert_eq!(run(0x1c_5eed_0001), run(0x1c_5eed_0001));
    assert_ne!(run(1), run(2));
}
