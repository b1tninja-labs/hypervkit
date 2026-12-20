//! The synthetic processor feature mask of the partition, and the two Windows clock opt-ins that add one bit each.
//!
//! [`synthetic_mask`] is the only place the mask is decided; `Vm` setup passes its result to the platform call, so
//! `hvworker-sys` never sees a [`VmConfig`]. With neither opt-in set the result is [`DEFAULT_MASK`], the constant
//! the prototype settled on, and a Linux boot is byte-identical to the one before this module existed.
//!
//! **Provenance of the bit meanings.** Bit 9 (`AccessPartitionReferenceTsc`) and bit 11 (`AccessFrequencyRegs`) are named
//! in `WinHvPlatformDefs.h` (`docs/enlightenment-matrix.md` rows C14 and C16, tag `[hdr]`). What a Windows kernel does with
//! them is **from decompile** (`docs/ghidra-ntoskrnl-hv-findings.md` K20 to K22) and is **unconfirmed against a running
//! partition**:
//!
//! - K20: the kernel enables the reference TSC page (MSR `0x4000_0021`) only if leaf `0x4000_0003` EAX bits 1 and 9 are
//!   both set. Without it Windows reads the reference counter MSR and boots.
//! - K22: the frequency MSRs (`0x4000_0022`, `0x4000_0023`) are read only if leaf `0x4000_0003` **EDX bit 8** is set; the
//!   kernel does not test the privilege bit 11 itself. That setting mask bit 11 makes WHP set EDX bit 8, and that WHP then
//!   serves non-zero values, are **predictions**: the ignored test `the_windows_mask_leaf_values_are_recorded` in
//!   `hvworker-sys/tests/cpuid.rs` would record them, and has not been run.

use super::VmConfig;

/// The mask of a Linux boot (and of a Windows one with neither opt-in): present (bit 0), `Hv#1` (1), run time (2),
/// reference counter (3), `SynIC` (4), timers (5), interrupt control (6), hypercall MSRs (7), VP index (8), guest idle
/// (10) and bit 22 (synthetic timer direct mode, as the matrix records it).
pub const DEFAULT_MASK: u64 = 0x0040_05ff;
/// `AccessPartitionReferenceTsc`: [`VmConfig::windows_reference_tsc`] sets it.
pub const REFERENCE_TSC_BIT: u64 = 1 << 9;
/// `AccessFrequencyRegs`: [`VmConfig::windows_frequency_msrs`] sets it.
pub const FREQUENCY_REGS_BIT: u64 = 1 << 11;

/// The synthetic feature mask for `config`: [`DEFAULT_MASK`] plus [`FREQUENCY_REGS_BIT`] when
/// [`VmConfig::windows_frequency_msrs`] and [`REFERENCE_TSC_BIT`] when [`VmConfig::windows_reference_tsc`]. Pure: it does
/// not check the dialect ([`VmConfig::check_windows`] does, before any partition exists).
#[must_use]
pub fn synthetic_mask(config: &VmConfig) -> u64 {
    let mut mask = DEFAULT_MASK;
    if config.windows_frequency_msrs {
        mask |= FREQUENCY_REGS_BIT;
    }
    if config.windows_reference_tsc {
        mask |= REFERENCE_TSC_BIT;
    }
    mask
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vm::GuestDialect;

    fn config(frequency: bool, tsc: bool) -> VmConfig {
        VmConfig {
            dialect: GuestDialect::Windows,
            windows_frequency_msrs: frequency,
            windows_reference_tsc: tsc,
            ..VmConfig::default()
        }
    }

    #[test]
    fn the_default_mask_is_the_constant_the_prototype_settled_on() {
        assert_eq!(DEFAULT_MASK, 0x0040_05ff);
        assert_eq!(synthetic_mask(&VmConfig::default()), 0x0040_05ff);
        assert_eq!(synthetic_mask(&config(false, false)), 0x0040_05ff);
    }

    #[test]
    fn each_opt_in_adds_exactly_its_own_bit() {
        let table = [
            (false, false, 0x0040_05ff),
            (true, false, 0x0040_05ff | (1 << 11)),
            (false, true, 0x0040_05ff | (1 << 9)),
            (true, true, 0x0040_05ff | (1 << 11) | (1 << 9)),
        ];
        for (frequency, tsc, want) in table {
            let got = synthetic_mask(&config(frequency, tsc));
            assert_eq!(got, want, "frequency {frequency} tsc {tsc}");
            assert_eq!(got & DEFAULT_MASK, DEFAULT_MASK, "no default bit is lost");
        }
        assert_eq!(0x0040_05ff & (REFERENCE_TSC_BIT | FREQUENCY_REGS_BIT), 0);
    }

    #[test]
    fn the_opt_ins_are_refused_under_the_linux_dialect() {
        for (frequency, tsc, name) in [
            (true, false, "windows_frequency_msrs"),
            (false, true, "windows_reference_tsc"),
            (true, true, "windows_frequency_msrs"),
        ] {
            let linux = VmConfig {
                windows_frequency_msrs: frequency,
                windows_reference_tsc: tsc,
                ..VmConfig::default()
            };
            let error = linux.check_windows().unwrap_err();
            assert!(
                error.contains(&format!("{name} needs dialect Windows")),
                "{error}"
            );
            assert!(
                linux.check_legacy().is_err(),
                "the boot's check refuses it too"
            );
            assert!(config(frequency, tsc).check_windows().is_ok());
        }
        assert!(VmConfig::default().check_windows().is_ok());
    }
}
