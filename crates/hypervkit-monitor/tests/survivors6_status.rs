//! Test that kills the one survivor of `docs/mutation-audit-round6-2026-12-20.md` in `hypercall::status`: the NTSTATUS
//! base is OR-ed with a status, and the in-crate test ORs it with `0x13`, which already has bit 0 set, so a base of
//! `0xC0350001` gave the same answer. The values are from a decompile (**unconfirmed (from memory)** for the guest).
#![allow(clippy::missing_panics_doc)]

use hypervkit_monitor::hypercall::status::{NT_HV_STATUS_BASE, NT_STATUS_UNSUCCESSFUL};

#[test]
fn the_nt_status_bases_are_exact_and_the_hypervisor_base_has_a_zero_low_word() {
    assert_eq!(NT_HV_STATUS_BASE, 0xC035_0000);
    assert_eq!(NT_HV_STATUS_BASE & 0xFFFF, 0);
    assert_eq!(NT_HV_STATUS_BASE | 0x0002, 0xC035_0002);
    assert_eq!(NT_STATUS_UNSUCCESSFUL, 0xC000_0001);
}
