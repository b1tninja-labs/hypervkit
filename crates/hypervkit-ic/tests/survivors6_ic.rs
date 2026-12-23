//! Tests that kill the survivors of `docs/mutation-audit-round6-2026-12-20.md` for the strict paths of the IC codecs of
//! `hypervkit-hv`: the 28-byte time-sync payload reader and the host-shaped request packet. Public API only.
#![allow(clippy::missing_panics_doc)]

use hypervkit_ic::proto::timesync::{BELOW4_PAYLOAD_SIZE, TimeSample};
use hypervkit_ic::proto::{IcError, IcProfile, IcVersion, IcVersions, MAX_PAYLOAD};

fn sample() -> TimeSample {
    TimeSample {
        parent_time: 0x0102_0304_0506_0708,
        reference_time: 0x1112_1314_1516_1718,
        flags: 1,
        leap: 0,
        stratum: 0,
    }
}

#[test]
fn the_28_byte_reader_names_the_length_error_at_each_boundary() {
    assert_eq!(BELOW4_PAYLOAD_SIZE, 28);
    let ok = sample().to_payload_below4(9).unwrap();
    assert_eq!(TimeSample::from_payload_below4(&ok).unwrap().1, 9);
    assert_eq!(
        TimeSample::from_payload_below4(&ok[..27]),
        Err(IcError::Truncated)
    );
    assert_eq!(
        TimeSample::from_payload_below4(&[]),
        Err(IcError::Truncated)
    );
    let mut longer = ok.to_vec();
    longer.push(0);
    assert_eq!(
        TimeSample::from_payload_below4(&longer),
        Err(IcError::SizeMismatch)
    );
    // exactly the cap is a size mismatch; one past it is too long
    assert_eq!(
        TimeSample::from_payload_below4(&vec![0u8; MAX_PAYLOAD]),
        Err(IcError::SizeMismatch)
    );
    assert_eq!(
        TimeSample::from_payload_below4(&vec![0u8; MAX_PAYLOAD + 1]),
        Err(IcError::TooLong)
    );
}

fn versions(frame: (u16, u16), message: (u16, u16)) -> IcVersions {
    IcVersions {
        frame: IcVersion::new(frame.0, frame.1),
        message: IcVersion::new(message.0, message.1),
    }
}

#[test]
fn a_host_shaped_request_below_message_4_needs_both_versions_nonzero() {
    let s = sample();
    let p = IcProfile::WindowsShaped;
    // either version zero, the other not: refused (a zero pair was already tested)
    assert_eq!(
        s.to_packet_host(p, &versions((0, 0), (3, 0)), 1),
        Err(IcError::VersionMismatch)
    );
    assert_eq!(
        s.to_packet_host(p, &versions((3, 0), (0, 0)), 1),
        Err(IcError::VersionMismatch)
    );
    assert_eq!(
        s.to_packet_host(p, &versions((0, 0), (0, 0)), 1),
        Err(IcError::VersionMismatch)
    );
    // both set: the 28-byte form, with the versions in the header
    let pkt = s.to_packet_host(p, &versions((3, 0), (3, 0)), 7).unwrap();
    assert!(pkt.len() > BELOW4_PAYLOAD_SIZE);
}
