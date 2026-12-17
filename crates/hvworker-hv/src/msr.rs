//! Synthetic MSR indices with a recorded source. Per-processor or partition-wide scope is noted on each.

/// `HV_X64_MSR_GUEST_OS_ID`, 0x4000_0000; partition-wide, initially zero; a non-zero value must be written before the
/// hypercall page can be enabled (TLFS 6.0b 2.6, pp.13-14; HVREQ "Hypervisor Synthetic MSRs").
pub const GUEST_OS_ID: u32 = 0x4000_0000;
/// `HV_X64_MSR_HYPERCALL`, 0x4000_0001; partition-wide (TLFS 6.0b 3.13, pp.26-27; HVREQ).
pub const HYPERCALL: u32 = 0x4000_0001;
/// `HV_X64_MSR_VP_INDEX`, 0x4000_0002; unique per virtual processor (HVREQ "Virtual Processor Index"; TLFS 6.0b 4.2.2).
pub const VP_INDEX: u32 = 0x4000_0002;
/// `HV_X64_MSR_TIME_REF_COUNT`, 0x4000_0020; read-only, 100 ns units, partition-wide (TLFS 6.0b 12.4, p.135; observed
/// in binary, not catalogue-backed: `winhvr.sys` maps register 0x90004 to this MSR).
pub const TIME_REF_COUNT: u32 = 0x4000_0020;
/// `SCONTROL`, 0x4000_0080; per virtual processor; bit 0 enables (TLFS 6.0b 11.8, p.115).
pub const SCONTROL: u32 = 0x4000_0080;
/// `SVERSION`, 0x4000_0081; read-only, value 1, a write is #GP (TLFS 6.0b 11.8, p.115).
pub const SVERSION: u32 = 0x4000_0081;
/// `SIEFP`, 0x4000_0082; per virtual processor (TLFS 6.0b 11.8, pp.115-116).
pub const SIEFP: u32 = 0x4000_0082;
/// `SIMP`, 0x4000_0083; per virtual processor (TLFS 6.0b 11.8, pp.115-116).
pub const SIMP: u32 = 0x4000_0083;
/// `EOM`, 0x4000_0084; a write makes the hypervisor rescan that VP's queues, reads as zero (TLFS 6.0b 11.8, p.117).
pub const EOM: u32 = 0x4000_0084;
/// `SINT0`, 0x4000_0090; SINTn is `SINT0 + n` for n in 0 to 15, per virtual processor (TLFS 6.0b 11.8, pp.116-117;
/// observed in binary, not catalogue-backed: `winhvr.sys` writes SINT n at 0x40000090 + n).
pub const SINT0: u32 = 0x4000_0090;
/// The number of SINTs (TLFS 6.0b 11.8-11.9, pp.114-118).
pub const SINT_COUNT: u32 = 16;
/// `STIMER0_CONFIG`, 0x4000_00B0; timer n's config is `STIMER0_CONFIG + 2 * n` and its count the next number, for n in
/// 0 to 3 (TLFS 6.0b 12.1-12.5, pp.133-138).
pub const STIMER0_CONFIG: u32 = 0x4000_00B0;
// TODO(src): the APIC enlightenment MSRs (EOI, ICR, TPR) are only said to be "at 0x40000070 and following"; no index
// per register is in the notes. REFERENCE_TSC, GUEST_IDLE, the reset and frequency MSRs have no number in the notes.

/// The MSR index of SINT `n`, or `None` when `n` is 16 or more.
#[must_use]
pub fn sint(n: u32) -> Option<u32> {
    (n < SINT_COUNT).then(|| SINT0 + n)
}

/// The MSR index of synthetic timer `n`'s config register, or `None` when `n` is 4 or more.
#[must_use]
pub fn stimer_config(n: u32) -> Option<u32> {
    (n < 4).then(|| STIMER0_CONFIG + 2 * n)
}

/// The MSR index of synthetic timer `n`'s count register (the number after its config), or `None` when `n` is 4 or
/// more.
#[must_use]
pub fn stimer_count(n: u32) -> Option<u32> {
    stimer_config(n).map(|c| c + 1)
}

/// Register bits recorded in the notes.
pub mod bits {
    /// SCONTROL, SIMP and SIEFP bit 0: enable (TLFS 6.0b 11.8, pp.115-116).
    pub const ENABLE: u64 = 1;
    /// SIMP, SIEFP and HYPERCALL: the page frame number sits in bits 63:12 (TLFS 6.0b 11.8, pp.115-116; 3.13, p.26).
    pub const PAGE_BASE_MASK: u64 = !0xFFF;
    /// HYPERCALL bit 1: Locked, cleared only by a system reset (TLFS 6.0b 3.13, pp.26-27).
    pub const HYPERCALL_LOCKED: u64 = 1 << 1;
    /// SINTx bits 7:0: vector; 16 to 255 are valid, else #GP (TLFS 6.0b 11.8, pp.116-117).
    pub const SINT_VECTOR_MASK: u64 = 0xFF;
    /// The lowest valid SINT vector (same source).
    pub const SINT_VECTOR_MIN: u64 = 16;
    /// SINTx bit 16: mask (same source).
    pub const SINT_MASKED: u64 = 1 << 16;
    /// SINTx bit 17: AutoEOI (same source).
    pub const SINT_AUTO_EOI: u64 = 1 << 17;
    /// SINTx bit 18: polling (same source).
    pub const SINT_POLLING: u64 = 1 << 18;
    /// SINTx reset value 0x10000, so every SINT starts masked (same source).
    pub const SINT_RESET: u64 = 0x10000;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn indices_match_the_notes() {
        assert_eq!(GUEST_OS_ID, 0x4000_0000);
        assert_eq!(HYPERCALL, 0x4000_0001);
        assert_eq!(VP_INDEX, 0x4000_0002);
        assert_eq!(TIME_REF_COUNT, 0x4000_0020);
        assert_eq!(SCONTROL, 0x4000_0080);
        assert_eq!(SVERSION, 0x4000_0081);
        assert_eq!(SIEFP, 0x4000_0082);
        assert_eq!(SIMP, 0x4000_0083);
        assert_eq!(EOM, 0x4000_0084);
        assert_eq!(SINT0, 0x4000_0090);
        assert_eq!(STIMER0_CONFIG, 0x4000_00B0);
    }

    #[test]
    fn sint_runs_0x90_to_0x9f() {
        assert_eq!(sint(0), Some(0x4000_0090));
        assert_eq!(sint(15), Some(0x4000_009F));
        assert_eq!(sint(16), None);
    }

    #[test]
    fn timers_are_pairs_from_0xb0() {
        assert_eq!(stimer_config(0), Some(0x4000_00B0));
        assert_eq!(stimer_count(0), Some(0x4000_00B1));
        assert_eq!(stimer_config(3), Some(0x4000_00B6));
        assert_eq!(stimer_count(3), Some(0x4000_00B7));
        assert_eq!(stimer_config(4), None);
    }

    #[test]
    fn sint_bits_match_the_notes() {
        assert_eq!(bits::SINT_MASKED, 0x10000);
        assert_eq!(bits::SINT_RESET, bits::SINT_MASKED);
        assert_eq!(bits::SINT_AUTO_EOI, 0x20000);
        assert_eq!(bits::SINT_POLLING, 0x40000);
        assert_eq!(bits::PAGE_BASE_MASK, 0xFFFF_FFFF_FFFF_F000);
    }
}
