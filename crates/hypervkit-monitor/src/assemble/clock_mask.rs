//! The synthetic processor feature mask of the partition, and the two Windows clock opt-ins that add one bit each.
//!
//! [`synthetic_mask`] is the only place the mask is decided; `Vm` setup passes its result to the platform call, so
//! `hypervkit-whv` never sees a [`VmConfig`]. With neither opt-in set the result is [`DEFAULT_MASK`], the constant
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
//!   `hypervkit-whv/tests/cpuid.rs` would record them, and has not been run.
//!
//! **Recorded 2026-12-20** (`docs/partition-run-2026-12-20.md`): WHP does set EDX bit 8. The first recording said `rdmsr`
//! `0x4000_0022` returned 0 with the mask alone; **that was a defect of the recording** (the test never stepped over its
//! first port write, so the `rdmsr` never ran). Corrected in the last section of that document: with the mask alone WHP serves
//! the host's own values (processor 4299903646 Hz, interrupt 200000000 Hz on the recording host) with no MSR exit and no
//! property, and the properties of [`resolve_frequencies`] (`ProcessorClockFrequency` 0x1007 and `InterruptClockFrequency`
//! 0x1008, set before setup) override them: 3000000000 and 1000000000 were read back as 0xb2d05e00 and 0x3b9aca00, so the unit is Hz.
//! No monitor-side MSR handler is needed (or possible: the accesses are never returned as exits).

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

/// The two frequencies set as partition properties (`ProcessorClockFrequency` 0x1007 and `InterruptClockFrequency` 0x1008)
/// when [`VmConfig::windows_frequency_msrs`] is set. Hz is **unconfirmed** by the header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClockFrequencies {
    /// The processor (TSC) clock.
    pub tsc_hz: u64,
    /// The interrupt (APIC bus) clock.
    pub apic_hz: u64,
}

/// Decides the frequency properties for `config`: `None` unless [`VmConfig::windows_frequency_msrs`] (then nothing is set and
/// the partition is as it always was). The TSC value is [`VmConfig::tsc_hz`] or else `host_tsc` (the host's
/// `ProcessorClockFrequency` capability); the APIC value is always `host_apic` (the `InterruptClockFrequency` capability),
/// there being no source here for a fixed one. Both are validated against the ranges of `hypervkit-whv`.
///
/// # Errors
///
/// A text naming which value could not be read (with its `HRESULT`) or lies outside the accepted range; a value of 0 is out
/// of range.
pub fn resolve_frequencies(
    config: &VmConfig,
    host_tsc: impl FnOnce() -> Result<u64, hypervkit_whv::HResult>,
    host_apic: impl FnOnce() -> Result<u64, hypervkit_whv::HResult>,
) -> Result<Option<ClockFrequencies>, String> {
    if !config.windows_frequency_msrs {
        return Ok(None);
    }
    let tsc_hz = match config.tsc_hz {
        Some(hz) => hz,
        None => host_tsc().map_err(|e| {
            format!(
                "the host's processor clock frequency could not be read ({e:?}); give tsc_hz (--tsc-hz)"
            )
        })?,
    };
    if !hypervkit_whv::processor_clock_hz_is_valid(tsc_hz) {
        return Err(format!(
            "processor clock {tsc_hz} Hz is outside {} to {}; give tsc_hz (--tsc-hz)",
            hypervkit_whv::MIN_PROCESSOR_CLOCK_HZ,
            hypervkit_whv::MAX_PROCESSOR_CLOCK_HZ
        ));
    }
    let apic_hz = host_apic()
        .map_err(|e| format!("the host's interrupt clock frequency could not be read ({e:?})"))?;
    if !hypervkit_whv::interrupt_clock_hz_is_valid(apic_hz) {
        return Err(format!(
            "interrupt clock {apic_hz} Hz is outside {} to {}",
            hypervkit_whv::MIN_INTERRUPT_CLOCK_HZ,
            hypervkit_whv::MAX_INTERRUPT_CLOCK_HZ
        ));
    }
    Ok(Some(ClockFrequencies { tsc_hz, apic_hz }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::assemble::GuestDialect;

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

    fn ok(hz: u64) -> impl FnOnce() -> Result<u64, hypervkit_whv::HResult> {
        move || Ok(hz)
    }

    fn fail() -> Result<u64, hypervkit_whv::HResult> {
        Err(hypervkit_whv::HResult(-1))
    }

    #[test]
    fn no_frequencies_are_decided_without_the_opt_in() {
        let none = resolve_frequencies(&config(false, true), || panic!("read"), || panic!("read"));
        assert_eq!(none, Ok(None));
        let default =
            resolve_frequencies(&VmConfig::default(), || panic!("read"), || panic!("read"));
        assert_eq!(default, Ok(None));
    }

    #[test]
    fn the_host_values_are_used_unless_tsc_hz_is_given() {
        let c = config(true, false);
        assert_eq!(
            resolve_frequencies(&c, ok(2_900_000_000), ok(1_000_000_000)),
            Ok(Some(ClockFrequencies {
                tsc_hz: 2_900_000_000,
                apic_hz: 1_000_000_000
            }))
        );
        let given = VmConfig {
            tsc_hz: Some(3_000_000_000),
            ..c
        };
        assert_eq!(
            resolve_frequencies(&given, || panic!("not asked"), ok(1_000_000_000)),
            Ok(Some(ClockFrequencies {
                tsc_hz: 3_000_000_000,
                apic_hz: 1_000_000_000
            }))
        );
    }

    #[test]
    fn an_unreadable_zero_or_out_of_range_value_is_refused_with_a_clear_error() {
        let c = config(true, false);
        assert!(
            resolve_frequencies(&c, fail, ok(1_000_000_000))
                .unwrap_err()
                .contains("--tsc-hz")
        );
        assert!(
            resolve_frequencies(&c, ok(0), ok(1_000_000_000))
                .unwrap_err()
                .contains("processor clock 0 Hz")
        );
        assert!(
            resolve_frequencies(&c, ok(3_000_000_000), fail)
                .unwrap_err()
                .contains("interrupt clock")
        );
        assert!(
            resolve_frequencies(&c, ok(3_000_000_000), ok(0))
                .unwrap_err()
                .contains("interrupt clock 0 Hz")
        );
        let low = VmConfig {
            tsc_hz: Some(3_000),
            ..c
        };
        assert!(
            resolve_frequencies(&low, fail, ok(1_000_000_000))
                .unwrap_err()
                .contains("processor clock 3000 Hz")
        );
    }

    #[test]
    fn tsc_hz_needs_the_frequency_opt_in_and_a_sane_range() {
        let base = config(true, false);
        let with = |hz: u64, frequency: bool| VmConfig {
            tsc_hz: Some(hz),
            windows_frequency_msrs: frequency,
            ..base.clone()
        };
        assert!(with(3_000_000_000, true).check_windows().is_ok());
        let e = with(3_000_000_000, false).check_windows().unwrap_err();
        assert!(e.contains("tsc_hz needs windows_frequency_msrs"), "{e}");
        let e = with(0, true).check_windows().unwrap_err();
        assert!(e.contains("tsc_hz 0 is outside"), "{e}");
        let linux = VmConfig {
            tsc_hz: Some(3_000_000_000),
            ..VmConfig::default()
        };
        assert!(linux.check_windows().is_err());
        assert_eq!(VmConfig::default().tsc_hz, None);
    }
}
