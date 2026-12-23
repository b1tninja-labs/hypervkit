//! Tests that kill the surviving mutants of `docs/mutation-audit-round2-2026-12-19.md` for `hypervkit-hv`.
//! Public API only. Line numbers are those of audit base `4f875d9`.
#![allow(clippy::missing_panics_doc)]

use hypervkit_hv::reftime::{self, PAGE_SIZE, RefTimeError, ReferenceTscPage};
use hypervkit_ic::proto::IcProfile;
use hypervkit_ic::proto::heartbeat::{self, PAYLOAD_SIZE};

// heartbeat.rs:87 `LinuxObserved => len == PAYLOAD_SIZE` -> `!=`: the Linux profile accepts exactly PAYLOAD_SIZE bytes.
#[test]
fn the_linux_profile_requires_exactly_the_payload_size() {
    assert_eq!(PAYLOAD_SIZE, 40);
    for len in [0, 1, PAYLOAD_SIZE - 1, PAYLOAD_SIZE, PAYLOAD_SIZE + 1, 64] {
        let payload = vec![0u8; len];
        assert_eq!(
            heartbeat::is_valid_request_for(IcProfile::LinuxObserved, &payload),
            len == PAYLOAD_SIZE,
            "length {len}"
        );
    }
}

// reftime.rs:306 mask `(1 << 12) - 1` -> `- 2`: an address with only bit 0 set is not 4 KiB aligned; so is bit 11.
#[test]
fn reference_tsc_msr_value_refuses_an_address_with_only_bit_0_set() {
    assert_eq!(
        reftime::reference_tsc_msr_value(0x1001, true),
        Err(RefTimeError::BadAddress)
    );
    assert_eq!(
        reftime::reference_tsc_msr_value(0x1, false),
        Err(RefTimeError::BadAddress)
    );
    assert_eq!(
        reftime::reference_tsc_msr_value(0x1800, true),
        Err(RefTimeError::BadAddress)
    );
    assert_eq!(reftime::reference_tsc_msr_value(0x1000, true), Ok(0x1001));
    assert_eq!(reftime::reference_tsc_msr_value(0x1000, false), Ok(0x1000));
}

// reftime.rs:22 `PAGE_SIZE 4096` -> `4097`: the figure, and a buffer of exactly 4096 bytes accepted where 4095 is not.
#[test]
fn the_reference_tsc_page_is_exactly_4096_bytes() {
    assert_eq!(PAGE_SIZE, 4096);
    let page = ReferenceTscPage::build(2_000_000_000, 0, 0, 1).unwrap();
    let mut buf = vec![0u8; 4096];
    assert_eq!(page.write_to(&mut buf), Ok(()));
    assert_eq!(ReferenceTscPage::parse(&buf), Ok(page));
    assert_eq!(
        page.write_to(&mut buf[..4095]),
        Err(RefTimeError::ShortBuffer)
    );
    assert_eq!(
        ReferenceTscPage::parse(&buf[..4095]),
        Err(RefTimeError::ShortBuffer)
    );
}
