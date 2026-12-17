//! CPUID discovery of the Hyper-V interface.

/// CPUID leaf 1, ECX bit 31: the hypervisor-present bit. It lives in leaf 1, not in the 0x4000_00xx leaves
/// (TLFS 6.0b 2.2, p.4; HVREQ "Detecting the Presence of a Hypervisor").
pub const HYPERVISOR_PRESENT_LEAF: u32 = 1;
/// Bit index of the hypervisor-present bit in ECX of [`HYPERVISOR_PRESENT_LEAF`] (same sources).
pub const HYPERVISOR_PRESENT_ECX_BIT: u32 = 31;

/// Leaf 0x4000_0000: EAX is the maximum hypervisor leaf, EBX, ECX, EDX the vendor signature (TLFS 6.0b 2.2-2.3,
/// pp.4-5; HVREQ leaf 0x40000000 table).
pub const LEAF_MAX_AND_VENDOR: u32 = 0x4000_0000;
/// Leaf 0x4000_0001: EAX is the vendor-neutral interface signature (TLFS 6.0b 2.3-2.4, pp.5-6; HVREQ).
pub const LEAF_INTERFACE_SIGNATURE: u32 = 0x4000_0001;
/// Leaf 0x4000_0002: system identity, zero until the guest OS ID MSR is set (TLFS 6.0b 2.4, pp.6-11).
pub const LEAF_SYSTEM_IDENTITY: u32 = 0x4000_0002;
/// Leaf 0x4000_0003: feature identification; EAX is bits 31-0 and EBX bits 63-32 of the partition privilege mask
/// (TLFS 6.0b 2.4, p.6; 4.2.2, pp.30-34).
pub const LEAF_FEATURES: u32 = 0x4000_0003;
/// Leaf 0x4000_0004: implementation recommendations (TLFS 6.0b 2.4, pp.6-11).
pub const LEAF_RECOMMENDATIONS: u32 = 0x4000_0004;
/// Leaf 0x4000_0005: implementation limits (TLFS 6.0b 2.4, pp.6-11).
pub const LEAF_LIMITS: u32 = 0x4000_0005;
/// Leaf 0x4000_0006: hardware features (TLFS 6.0b 2.4, pp.6-11). Not part of the minimal Hv#1 set (HVREQ).
pub const LEAF_HARDWARE_FEATURES: u32 = 0x4000_0006;
// TODO(src): leaves 0x40000007 to 0x4000000A are root-only or nested features per the TLFS; their layouts are not in
// the notes.

/// The interface signature "Hv#1" as read from EAX of leaf 0x4000_0001: 0x31237648 (TLFS 6.0b 2.4, pp.5-6; HVREQ
/// "Hypervisor Vendor-Neutral Interface Identification").
pub const SIGNATURE_HV1: u32 = 0x3123_7648;

/// Vendor string "Microsoft Hv": EBX, ECX, EDX of leaf 0x4000_0000 hold "Micr", "osof", "t Hv" (TLFS 6.0b 2.4,
/// pp.5-6). Each register holds its four ASCII characters in memory order, as CPUID vendor strings do by convention.
pub const VENDOR_EBX: u32 = u32::from_le_bytes(*b"Micr");
/// See [`VENDOR_EBX`].
pub const VENDOR_ECX: u32 = u32::from_le_bytes(*b"osof");
/// See [`VENDOR_EBX`].
pub const VENDOR_EDX: u32 = u32::from_le_bytes(*b"t Hv");

/// The smallest maximum leaf a Microsoft hypervisor reports: at least 0x4000_0005 (TLFS 6.0b 2.4, pp.5-6); the minimal
/// Hv#1 interface is leaves 0x4000_0000 to 0x4000_0005 (HVREQ "Requirements for a Minimal HV#1 Interface").
pub const MINIMAL_MAX_LEAF: u32 = LEAF_LIMITS;

/// The four registers a CPUID leaf returns.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CpuidResult {
    /// EAX.
    pub eax: u32,
    /// EBX.
    pub ebx: u32,
    /// ECX.
    pub ecx: u32,
    /// EDX.
    pub edx: u32,
}

/// Partition privilege mask bits, as bit values in the 64-bit mask whose low half is EAX and high half EBX of leaf
/// 0x4000_0003 (TLFS 6.0b 2.4, p.6). Names and EAX positions are HVREQ's (leaf 0x40000003 tables); HVREQ gives the
/// EBX positions below within EBX, so the mask bit is 32 plus that.
pub mod privilege {
    /// `VpRunTimeMsr`, EAX bit 0 (optional, HVREQ).
    pub const VP_RUN_TIME_MSR: u64 = 1 << 0;
    /// `PartitionReferenceCounter`, EAX bit 1 (optional, HVREQ).
    pub const PARTITION_REFERENCE_COUNTER: u64 = 1 << 1;
    /// `SynicMsrs` (TLFS name AccessSynicRegs: SCONTROL through EOM and SINT0 to SINT15), EAX bit 2 (optional, HVREQ;
    /// TLFS 6.0b 4.2.2, pp.31-33).
    pub const SYNIC_MSRS: u64 = 1 << 2;
    /// `SyntheticTimerMsrs` (TLFS name AccessSyntheticTimerRegs: STIMER0_CONFIG through STIMER3_COUNT), EAX bit 3
    /// (optional, HVREQ).
    pub const SYNTHETIC_TIMER_MSRS: u64 = 1 << 3;
    /// `ApicMsrs`, EAX bit 4 (optional, HVREQ).
    pub const APIC_MSRS: u64 = 1 << 4;
    /// `AccessHypercallMsrs`: GUEST_OS_ID and HYPERCALL. EAX bit 5; "must be set" (HVREQ; TLFS 6.0b 4.2.2).
    pub const HYPERCALL_MSRS: u64 = 1 << 5;
    /// `AccessVpIndex`: the VP_INDEX MSR. EAX bit 6; "must be set" (HVREQ; TLFS 6.0b 4.2.2).
    pub const VP_INDEX: u64 = 1 << 6;
    /// `ResetMsr`, EAX bit 7 (optional, HVREQ).
    pub const RESET_MSR: u64 = 1 << 7;
    /// `StatsMsr`, EAX bit 8 (optional, HVREQ).
    pub const STATS_MSR: u64 = 1 << 8;
    /// `PartitionReferenceTsc`, EAX bit 9 (optional, HVREQ).
    pub const PARTITION_REFERENCE_TSC: u64 = 1 << 9;
    /// `GuestIdleMsr`, EAX bit 10 (optional, HVREQ).
    pub const GUEST_IDLE_MSR: u64 = 1 << 10;
    /// `FrequencyMsrs`, EAX bit 11 (optional, HVREQ).
    pub const FREQUENCY_MSRS: u64 = 1 << 11;
    /// `PostMessages`: may invoke HvPostMessage. EBX bit 4, mask bit 36 (optional, HVREQ).
    pub const POST_MESSAGES: u64 = 1 << (32 + 4);
    /// `SignalEvents`: may invoke HvSignalEvent. EBX bit 5, mask bit 37 (optional, HVREQ).
    pub const SIGNAL_EVENTS: u64 = 1 << (32 + 5);
    /// `ConnectPort`: may invoke HvConnectPort. EBX bit 7, mask bit 39 (optional, HVREQ).
    pub const CONNECT_PORT: u64 = 1 << (32 + 7);
    /// `Debugging`, EBX bit 11, mask bit 43 (optional, HVREQ).
    pub const DEBUGGING: u64 = 1 << (32 + 11);
    // TODO(src): the EBX positions of CreatePartitions, AccessPartitionId, AccessMemoryPool, AdjustMessageBuffers,
    // CreatePort, AccessStats, CpuManagement and ConfigureProfiler are not in the notes. HVREQ says all eight must be
    // clear, so a mask validator cannot be written yet.
    // TODO(src): the notes give no bit table for TLFS 6.0b's own names (AccessSynicRegs and so on).

    /// The privileges HVREQ says "must be set" for the minimal Hv#1 interface: AccessHypercallMsrs and AccessVpIndex
    /// (HVREQ "Requirements for a Minimal HV#1 Interface"; leaf 0x40000003 tables).
    pub const MINIMAL: u64 = HYPERCALL_MSRS | VP_INDEX;
}

/// Builds the result of a hypervisor CPUID leaf for the minimal Hv#1 interface, or `None` when `leaf` is outside
/// [`LEAF_MAX_AND_VENDOR`] to [`MINIMAL_MAX_LEAF`].
///
/// `privileges` is the 64-bit partition privilege mask returned in leaf 0x4000_0003 (EAX low half, EBX high half; it
/// must be the same on every virtual processor, HVREQ). Leaves 0x4000_0002, 0x4000_0004 and 0x4000_0005 return zero:
/// HVREQ says they are not required and may be zero, and to return 0 for anything not implemented. This function does
/// not set the hypervisor-present bit in leaf 1.
#[must_use]
pub fn minimal_leaf(leaf: u32, privileges: u64) -> Option<CpuidResult> {
    let zero = CpuidResult::default();
    match leaf {
        LEAF_MAX_AND_VENDOR => Some(CpuidResult {
            eax: MINIMAL_MAX_LEAF,
            ebx: VENDOR_EBX,
            ecx: VENDOR_ECX,
            edx: VENDOR_EDX,
        }),
        LEAF_INTERFACE_SIGNATURE => Some(CpuidResult {
            eax: SIGNATURE_HV1,
            ..zero
        }),
        LEAF_FEATURES => Some(CpuidResult {
            eax: u32::try_from(privileges & 0xFFFF_FFFF).unwrap_or(0),
            ebx: u32::try_from(privileges >> 32).unwrap_or(0),
            ..zero
        }),
        LEAF_SYSTEM_IDENTITY | LEAF_RECOMMENDATIONS | LEAF_LIMITS => Some(zero),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Each assertion restates a number from the notes (hvworker-src-tlfs.md, hvworker-src-hvif.md).
    #[test]
    fn leaf_numbers_match_the_notes() {
        assert_eq!(LEAF_MAX_AND_VENDOR, 0x4000_0000);
        assert_eq!(LEAF_INTERFACE_SIGNATURE, 0x4000_0001);
        assert_eq!(LEAF_SYSTEM_IDENTITY, 0x4000_0002);
        assert_eq!(LEAF_FEATURES, 0x4000_0003);
        assert_eq!(LEAF_RECOMMENDATIONS, 0x4000_0004);
        assert_eq!(LEAF_LIMITS, 0x4000_0005);
        assert_eq!(LEAF_HARDWARE_FEATURES, 0x4000_0006);
        assert_eq!(HYPERVISOR_PRESENT_LEAF, 1);
        assert_eq!(HYPERVISOR_PRESENT_ECX_BIT, 31);
    }

    #[test]
    fn signature_is_hv_hash_1() {
        assert_eq!(SIGNATURE_HV1, 0x3123_7648);
        assert_eq!(&SIGNATURE_HV1.to_le_bytes(), b"Hv#1");
    }

    #[test]
    fn vendor_is_microsoft_hv() {
        let mut bytes = Vec::new();
        for r in [VENDOR_EBX, VENDOR_ECX, VENDOR_EDX] {
            bytes.extend_from_slice(&r.to_le_bytes());
        }
        assert_eq!(bytes, b"Microsoft Hv");
    }

    #[test]
    fn privilege_bits_match_hvreq() {
        assert_eq!(privilege::HYPERCALL_MSRS, 1 << 5);
        assert_eq!(privilege::VP_INDEX, 1 << 6);
        assert_eq!(privilege::SYNIC_MSRS, 1 << 2);
        assert_eq!(privilege::SYNTHETIC_TIMER_MSRS, 1 << 3);
        assert_eq!(privilege::POST_MESSAGES, 1 << 36);
        assert_eq!(privilege::SIGNAL_EVENTS, 1 << 37);
        assert_eq!(privilege::CONNECT_PORT, 1 << 39);
        assert_eq!(privilege::MINIMAL, 0x60);
    }

    #[test]
    fn minimal_leaves_follow_the_requirements_paper() {
        let l0 = minimal_leaf(0x4000_0000, 0).unwrap();
        assert_eq!(l0.eax, 0x4000_0005);
        assert_eq!(
            (l0.ebx, l0.ecx, l0.edx),
            (VENDOR_EBX, VENDOR_ECX, VENDOR_EDX)
        );
        assert_eq!(minimal_leaf(0x4000_0001, 0).unwrap().eax, 0x3123_7648);
        for leaf in [0x4000_0002, 0x4000_0004, 0x4000_0005] {
            assert_eq!(minimal_leaf(leaf, u64::MAX), Some(CpuidResult::default()));
        }
        assert_eq!(minimal_leaf(0x3FFF_FFFF, 0), None);
        assert_eq!(minimal_leaf(0x4000_0006, 0), None);
    }

    #[test]
    fn privileges_split_into_eax_and_ebx() {
        let mask = privilege::MINIMAL | privilege::POST_MESSAGES | privilege::SIGNAL_EVENTS;
        let r = minimal_leaf(LEAF_FEATURES, mask).unwrap();
        assert_eq!(r.eax, 0x60);
        assert_eq!(r.ebx, (1 << 4) | (1 << 5));
        assert_eq!((r.ecx, r.edx), (0, 0));
    }
}
