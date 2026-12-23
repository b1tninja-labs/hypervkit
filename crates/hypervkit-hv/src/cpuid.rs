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

/// `WHV_X64_CPUID_RESULT2_FLAGS` `SubleafSpecific` (`WinHvPlatformDefs.h:2624-2627`).
pub const RESULT2_SUBLEAF_SPECIFIC: u32 = 1;
/// `WHV_X64_CPUID_RESULT2_FLAGS` `VpSpecific` (`WinHvPlatformDefs.h:2624-2627`).
pub const RESULT2_VP_SPECIFIC: u32 = 2;
/// Size of one encoded `WHV_X64_CPUID_RESULT2` (`WinHvPlatformDefs.h:2645-2655`).
pub const RESULT2_SIZE: usize = 48;

/// One `WHV_X64_CPUID_RESULT2` list element (`WinHvPlatformDefs.h:2645-2655`). What `mask` means is not documented in
/// the header; the builder below sets it to the bits of `output` that are meant to replace WHP's default
/// (`docs/apic-id-notes.md`, section 10).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CpuidResult2 {
    /// The leaf (EAX of the CPUID instruction).
    pub function: u32,
    /// The sub-leaf (ECX), used when [`RESULT2_SUBLEAF_SPECIFIC`] is set.
    pub index: u32,
    /// The virtual processor, used when [`RESULT2_VP_SPECIFIC`] is set.
    pub vp_index: u32,
    /// [`RESULT2_SUBLEAF_SPECIFIC`] and [`RESULT2_VP_SPECIFIC`].
    pub flags: u32,
    /// The replacement values.
    pub output: CpuidResult,
    /// Which bits of `output` apply.
    pub mask: CpuidResult,
}

impl CpuidResult2 {
    /// The 48-byte little-endian encoding the platform reads.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; RESULT2_SIZE] {
        let words = [
            self.function,
            self.index,
            self.vp_index,
            self.flags,
            self.output.eax,
            self.output.ebx,
            self.output.ecx,
            self.output.edx,
            self.mask.eax,
            self.mask.ebx,
            self.mask.ecx,
            self.mask.edx,
        ];
        let mut out = [0u8; RESULT2_SIZE];
        for (chunk, word) in out.chunks_exact_mut(4).zip(words) {
            chunk.copy_from_slice(&word.to_le_bytes());
        }
        out
    }
}

/// `ceil(log2(n))` for `n >= 1` (0 for 1 and 0).
fn ceil_log2(n: u32) -> u32 {
    // Above 2^31 the next power of two does not fit; 32 is the honest answer for such a count.
    n.checked_next_power_of_two()
        .map_or(32, u32::trailing_zeros)
}

/// The topology overrides that make `cpus` virtual processors look like cores of one package on an AMD-style host.
///
/// Measured on 2026-12-19 (`docs/apic-id-notes.md`, section 10): WHP answers leaf 1 with the right initial APIC id in
/// `EBX[31:24]` but HTT clear and `EBX[23:16]` = 0, leaf 0x8000_0008 with NC = 0 and ApicIdSize = 0, and leaf 0x8000_001E with
/// core id 0 on every processor, so a guest derives package id = APIC id. The list sets, for `cpus >= 2`:
///
/// - leaf 1: EDX bit 28 (HTT), `EBX[23:16]` = `cpus` rounded up to a power of two (same on every processor);
/// - leaf 0x8000_0008: `ECX[7:0]` = NC = `cpus - 1`, `ECX[15:12]` = ApicIdSize = `ceil(log2(cpus))` (same on every
///   processor);
///
/// Leaf 0x8000_001E (core id = processor index) is not set: a `VpSpecific` entry makes `WHvSetupPartition` fail with
/// 0xC035000E on this build (`docs/apic-id-notes.md`, section 10). For `cpus < 2` the list is empty. Every field saturates
/// at its width (`EBX[23:16]` and NC at 255, ApicIdSize at 15), so no output bit lies outside its mask. The APIC ids
/// themselves are left to the platform, which reports processor `v` as id `v`.
#[must_use]
pub fn topology_overrides(cpus: u32) -> Vec<CpuidResult2> {
    if cpus < 2 {
        return Vec::new();
    }
    let zero = CpuidResult::default();
    // Each field is narrower than a u32 count: EBX[23:16] and ECX[7:0] hold 8 bits, ECX[15:12] holds 4. Saturate rather
    // than let a large count spill into a neighbouring field or outside the mask.
    let bits = ceil_log2(cpus).min(0xf);
    let logical = cpus
        .checked_next_power_of_two()
        .map_or(0xff, |p| p.min(0xff));
    let nc = (cpus - 1).min(0xff);
    vec![
        CpuidResult2 {
            function: 1,
            index: 0,
            vp_index: 0,
            flags: 0,
            output: CpuidResult {
                ebx: logical << 16,
                edx: 1 << 28,
                ..zero
            },
            mask: CpuidResult {
                ebx: 0x00ff_0000,
                edx: 1 << 28,
                ..zero
            },
        },
        CpuidResult2 {
            function: 0x8000_0008,
            index: 0,
            vp_index: 0,
            flags: 0,
            output: CpuidResult {
                ecx: nc | (bits << 12),
                ..zero
            },
            mask: CpuidResult {
                ecx: 0x0000_f0ff,
                ..zero
            },
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    // Each assertion restates a number from the notes (hypervkit-src-tlfs.md, hypervkit-src-hvif.md).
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

    #[test]
    fn one_processor_gets_no_overrides() {
        assert_eq!(topology_overrides(0).len(), 0);
        assert_eq!(topology_overrides(1).len(), 0);
    }

    #[test]
    fn two_processors_topology_arithmetic() {
        let list = topology_overrides(2);
        assert_eq!(list.len(), 2);
        let leaf1 = list[0];
        assert_eq!(leaf1.function, 1);
        assert_eq!(leaf1.output.edx, 1 << 28);
        assert_eq!(leaf1.output.ebx >> 16, 2);
        assert_eq!(leaf1.mask.ebx, 0x00ff_0000);
        let leaf8 = list[1];
        assert_eq!(leaf8.function, 0x8000_0008);
        assert_eq!(leaf8.output.ecx & 0xff, 1, "NC = cpus - 1");
        assert_eq!((leaf8.output.ecx >> 12) & 0xf, 1, "ApicIdSize = log2(2)");
    }

    #[test]
    fn three_processors_round_up_to_a_power_of_two() {
        let list = topology_overrides(3);
        assert_eq!(list[0].output.ebx >> 16, 4);
        assert_eq!(list[1].output.ecx & 0xff, 2);
        assert_eq!((list[1].output.ecx >> 12) & 0xf, 2);
        assert_eq!(ceil_log2(1), 0);
        assert_eq!(ceil_log2(4), 2);
        assert_eq!(ceil_log2(5), 3);
    }

    #[test]
    fn entries_encode_to_the_header_layout() {
        let bytes = topology_overrides(2)[1].to_bytes();
        assert_eq!(bytes.len(), 48);
        let word = |at: usize| u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap());
        assert_eq!(word(0), 0x8000_0008, "Function");
        assert_eq!(word(12), 0, "Flags");
        assert_eq!(word(24), 0x1001, "Output.Ecx");
        assert_eq!(word(40), 0xf0ff, "Mask.Ecx");
    }
}
