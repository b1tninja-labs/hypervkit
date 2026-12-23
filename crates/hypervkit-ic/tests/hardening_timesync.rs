//! Hostile-input tests for `ic::timesync`, in the style of `hardening2.rs`: every length, every truncation of a valid
//! packet, wrong versions and types, reserved bytes, oversized and short negotiation replies. Layout and flag meanings
//! are unconfirmed (plan items U3 and U4 of `docs/windows-guest-services-plan.md`); these tests pin what the codec
//! does, not what any guest does.
#![allow(clippy::doc_markdown, clippy::missing_panics_doc)]

use hypervkit_ic::proto::timesync::{
    self, FLAG_SAMPLE, FLAG_SYNC, FixedClock, PAYLOAD_SIZE, TimeSample, build_sample,
};
use hypervkit_ic::proto::{
    HEADER_SIZE, IcError, IcHeader, IcVersion, IcVersions, MAX_PACKET, MAX_PAYLOAD, negotiate,
    parse_packet,
};

fn good() -> Vec<u8> {
    build_sample(&FixedClock::LEGACY, FLAG_SYNC).to_packet(7)
}

#[test]
fn every_truncation_of_a_valid_packet_is_refused() {
    let p = good();
    assert_eq!(p.len(), HEADER_SIZE + PAYLOAD_SIZE);
    for n in 0..p.len() {
        assert!(parse_packet(&p[..n], None).is_err(), "prefix {n}");
    }
    assert!(parse_packet(&p, None).is_ok());
}

#[test]
fn a_packet_padded_or_oversized_is_refused() {
    let mut p = good();
    p.push(0);
    assert_eq!(parse_packet(&p, None), Err(IcError::SizeMismatch));
    let big = vec![0u8; MAX_PACKET + 1];
    assert_eq!(parse_packet(&big, None), Err(IcError::TooLong));
    let payload = vec![0u8; MAX_PAYLOAD];
    assert_eq!(
        TimeSample::from_payload(&payload),
        Err(IcError::SizeMismatch)
    );
    assert_eq!(
        TimeSample::from_payload(&vec![0u8; MAX_PAYLOAD + 1]),
        Err(IcError::TooLong)
    );
}

#[test]
fn a_header_that_lies_about_the_payload_size_is_refused() {
    for lie in [0u16, 1, 21, 23, 0x3400, u16::MAX] {
        let mut h = IcHeader::parse_prefix(&good()).unwrap();
        h.payload_size = lie;
        let mut bytes = h.to_bytes().to_vec();
        bytes.extend_from_slice(&[0u8; PAYLOAD_SIZE]);
        assert!(parse_packet(&bytes, None).is_err(), "size {lie}");
    }
}

#[test]
fn wrong_versions_are_refused_once_a_pair_is_negotiated() {
    let agreed = IcVersions {
        frame: timesync::FRAME_VERSION,
        message: timesync::MESSAGE_VERSION,
    };
    assert!(parse_packet(&good(), Some(&agreed)).is_ok());
    for (f, m) in [
        ((3, 1), (4, 0)),
        ((1, 0), (4, 0)),
        ((3, 0), (3, 0)),
        ((3, 0), (4, 1)),
    ] {
        let p = TimeSample::LEGACY.to_packet_versions(
            IcVersion::new(f.0, f.1),
            IcVersion::new(m.0, m.1),
            1,
        );
        assert_eq!(
            parse_packet(&p, Some(&agreed)),
            Err(IcError::VersionMismatch),
            "{f:?} {m:?}"
        );
    }
}

#[test]
fn the_message_type_is_the_callers_to_check_and_a_wrong_one_is_visible() {
    for t in [0u16, 1, 2, 3, 5, 7, u16::MAX] {
        let mut b = good();
        b[4..6].copy_from_slice(&t.to_le_bytes());
        let (h, body) = parse_packet(&b, None).unwrap();
        assert_ne!(h.msg_type, timesync::MESSAGE_TYPE);
        // The payload codec does not look at the header, so a wrong type is the dispatcher's refusal; it still parses.
        assert!(TimeSample::from_payload(body).is_ok());
    }
}

#[test]
fn reserved_bytes_and_unknown_flags() {
    for i in 19..PAYLOAD_SIZE {
        for v in [1u8, 0x80, 0xff] {
            let mut p = TimeSample::LEGACY.to_payload();
            p[i] = v;
            assert_eq!(TimeSample::from_payload(&p), Err(IcError::Invalid));
        }
    }
    for flags in 0..=255u8 {
        let mut p = TimeSample::LEGACY.to_payload();
        p[16] = flags;
        let s = TimeSample::from_payload(&p).unwrap();
        assert_eq!(s.flags, flags);
        assert_eq!(
            s.has_unknown_flags(),
            flags & !(FLAG_SYNC | FLAG_SAMPLE) != 0
        );
        assert_eq!(s.to_payload(), p);
    }
}

#[test]
fn negotiation_replies_that_are_short_empty_oversized_or_unoffered() {
    for n in 0..8 {
        assert_eq!(
            timesync::parse_negotiate_reply(&vec![0u8; n]),
            Err(IcError::Truncated)
        );
    }
    // Both counts zero in 8 bytes is the guest's "no common version" answer, not a malformed packet (confirmed by
    // decompile, docs/ghidra-icsvc-findings.md section 3). A count past the cap and a length that disagrees with the
    // counts stay Invalid, and so does one zero count.
    let mut p = vec![0u8; 8];
    assert_eq!(
        timesync::parse_negotiate_reply(&p),
        Err(IcError::NoCommonVersion)
    );
    p[4] = 1;
    assert_eq!(
        timesync::parse_negotiate_reply(&p),
        Err(IcError::NoCommonVersion),
        "reserved bytes are not examined"
    );
    p[4] = 0;
    assert_eq!(
        timesync::parse_negotiate_reply(&[0u8; 12]),
        Err(IcError::Invalid)
    );
    p[0] = 65;
    p[2] = 1;
    assert_eq!(timesync::parse_negotiate_reply(&p), Err(IcError::Invalid));
    let v = IcVersion::new;
    let ok = negotiate::build(&[v(3, 0)], &[v(4, 0)]).unwrap();
    assert!(timesync::parse_negotiate_reply(&ok).is_ok());
    assert_eq!(
        timesync::parse_negotiate_reply(&ok[..ok.len() - 1]),
        Err(IcError::Invalid)
    );
    let mut long = ok.clone();
    long.extend_from_slice(&[0; 4]);
    assert_eq!(
        timesync::parse_negotiate_reply(&long),
        Err(IcError::Invalid)
    );
    for bad in [
        negotiate::build(&[v(2, 0)], &[v(4, 0)]).unwrap(),
        negotiate::build(&[v(3, 0)], &[v(5, 0)]).unwrap(),
        negotiate::build(&[v(3, 0)], &[v(0, 0)]).unwrap(),
    ] {
        assert_eq!(
            timesync::parse_negotiate_reply(&bad),
            Err(IcError::VersionMismatch)
        );
    }
}

#[test]
fn extreme_clock_values_round_trip() {
    for (a, b) in [(0, 0), (u64::MAX, u64::MAX), (1, u64::MAX), (u64::MAX, 0)] {
        let s = build_sample(
            &FixedClock {
                host_utc: a,
                reference_time: b,
            },
            FLAG_SAMPLE,
        );
        let packet = s.to_packet(255);
        let (_, body) = parse_packet(&packet, None).unwrap();
        assert_eq!(TimeSample::from_payload(body), Ok(s));
    }
}
