//! The two clock-frequency partition properties: the processor (TSC) clock and the interrupt (APIC bus) clock.
//!
//! `WinHvPlatformDefs.h` (SDK 10.0.26100.0, read raw as `docs/sources.md` S9 does) names
//! `WHvPartitionPropertyCodeProcessorClockFrequency` = `0x00001007` (line 2231) and
//! `WHvPartitionPropertyCodeInterruptClockFrequency` = `0x00001008` (line 2233, x64 only); in `WHV_PARTITION_PROPERTY`
//! the members are `UINT64 ProcessorClockFrequency` and `UINT64 InterruptClockFrequency`. The unit is **not** stated in the
//! header: this module takes Hz, which is **unconfirmed** until a recorded run shows the guest's frequency MSRs.
//!
//! The same quantities are readable as capabilities (`WHvCapabilityCodeProcessorClockFrequency` 0x1004 and
//! `WHvCapabilityCodeInterruptClockFrequency` 0x1005, [`Capabilities::processor_clock_frequency`] and
//! [`Capabilities::interrupt_clock_frequency`]); the header has `WHvGetPartitionProperty` for the properties too, which
//! this crate does not bind.
//!
//! [`Capabilities::processor_clock_frequency`]: crate::Capabilities::processor_clock_frequency
//! [`Capabilities::interrupt_clock_frequency`]: crate::Capabilities::interrupt_clock_frequency

use crate::{E_INVALIDARG, HResult, Partition};

/// `WHvPartitionPropertyCodeProcessorClockFrequency` (`WinHvPlatformDefs.h:2231`); the buffer is a `UINT64`.
pub const PROPERTY_PROCESSOR_CLOCK_FREQUENCY: u32 = 0x0000_1007;
/// `WHvPartitionPropertyCodeInterruptClockFrequency` (`WinHvPlatformDefs.h:2233`, x64); the buffer is a `UINT64`.
pub const PROPERTY_INTERRUPT_CLOCK_FREQUENCY: u32 = 0x0000_1008;

/// The lowest processor clock accepted, in Hz: 100 MHz. **The host's choice** (a guard against a value in kHz or MHz), not a
/// platform limit.
pub const MIN_PROCESSOR_CLOCK_HZ: u64 = 100_000_000;
/// The highest processor clock accepted, in Hz: 10 GHz. **The host's choice**, not a platform limit.
pub const MAX_PROCESSOR_CLOCK_HZ: u64 = 10_000_000_000;
/// The lowest interrupt clock accepted, in Hz: 1 MHz. **The host's choice**.
pub const MIN_INTERRUPT_CLOCK_HZ: u64 = 1_000_000;
/// The highest interrupt clock accepted, in Hz: 10 GHz. **The host's choice**.
pub const MAX_INTERRUPT_CLOCK_HZ: u64 = 10_000_000_000;

/// Whether `hz` is a processor clock this crate will set: [`MIN_PROCESSOR_CLOCK_HZ`] to [`MAX_PROCESSOR_CLOCK_HZ`].
#[must_use]
pub fn processor_clock_hz_is_valid(hz: u64) -> bool {
    (MIN_PROCESSOR_CLOCK_HZ..=MAX_PROCESSOR_CLOCK_HZ).contains(&hz)
}

/// Whether `hz` is an interrupt clock this crate will set: [`MIN_INTERRUPT_CLOCK_HZ`] to [`MAX_INTERRUPT_CLOCK_HZ`].
#[must_use]
pub fn interrupt_clock_hz_is_valid(hz: u64) -> bool {
    (MIN_INTERRUPT_CLOCK_HZ..=MAX_INTERRUPT_CLOCK_HZ).contains(&hz)
}

/// The 8-byte property buffer for a processor clock of `hz`, or `E_INVALIDARG` when it is out of range. The setter is this
/// plus one platform call, so the refusal is testable without a partition.
fn processor_clock_bytes(hz: u64) -> Result<[u8; 8], HResult> {
    if processor_clock_hz_is_valid(hz) {
        Ok(hz.to_le_bytes())
    } else {
        Err(E_INVALIDARG)
    }
}

/// As [`processor_clock_bytes`], for the interrupt clock.
fn interrupt_clock_bytes(hz: u64) -> Result<[u8; 8], HResult> {
    if interrupt_clock_hz_is_valid(hz) {
        Ok(hz.to_le_bytes())
    } else {
        Err(E_INVALIDARG)
    }
}

impl Partition {
    /// Sets the processor (TSC) clock frequency in Hz (`ProcessorClockFrequency`, 0x1007). Must be called before
    /// [`Partition::setup`].
    ///
    /// # Errors
    ///
    /// `E_INVALIDARG` without calling the platform if `hz` is outside [`MIN_PROCESSOR_CLOCK_HZ`] to
    /// [`MAX_PROCESSOR_CLOCK_HZ`]; otherwise the failed `HRESULT`.
    pub fn set_processor_clock_frequency(&self, hz: u64) -> Result<(), HResult> {
        let bytes = processor_clock_bytes(hz)?;
        self.set_property_raw(PROPERTY_PROCESSOR_CLOCK_FREQUENCY, &bytes)
    }

    /// Sets the interrupt (APIC bus) clock frequency in Hz (`InterruptClockFrequency`, 0x1008). Must be called before
    /// [`Partition::setup`].
    ///
    /// # Errors
    ///
    /// `E_INVALIDARG` without calling the platform if `hz` is outside [`MIN_INTERRUPT_CLOCK_HZ`] to
    /// [`MAX_INTERRUPT_CLOCK_HZ`]; otherwise the failed `HRESULT`.
    pub fn set_interrupt_clock_frequency(&self, hz: u64) -> Result<(), HResult> {
        let bytes = interrupt_clock_bytes(hz)?;
        self.set_property_raw(PROPERTY_INTERRUPT_CLOCK_FREQUENCY, &bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_property_codes_are_the_headers() {
        assert_eq!(PROPERTY_PROCESSOR_CLOCK_FREQUENCY, 0x1007);
        assert_eq!(PROPERTY_INTERRUPT_CLOCK_FREQUENCY, 0x1008);
    }

    #[test]
    fn the_processor_clock_range_has_inclusive_edges() {
        for (hz, ok) in [
            (0, false),
            (1, false),
            (3_000_000, false),
            (MIN_PROCESSOR_CLOCK_HZ - 1, false),
            (MIN_PROCESSOR_CLOCK_HZ, true),
            (3_000_000_000, true),
            (MAX_PROCESSOR_CLOCK_HZ, true),
            (MAX_PROCESSOR_CLOCK_HZ + 1, false),
            (u64::MAX, false),
        ] {
            assert_eq!(processor_clock_hz_is_valid(hz), ok, "{hz}");
        }
    }

    #[test]
    fn the_interrupt_clock_range_has_inclusive_edges() {
        for (hz, ok) in [
            (0, false),
            (MIN_INTERRUPT_CLOCK_HZ - 1, false),
            (MIN_INTERRUPT_CLOCK_HZ, true),
            (1_000_000_000, true),
            (MAX_INTERRUPT_CLOCK_HZ, true),
            (MAX_INTERRUPT_CLOCK_HZ + 1, false),
            (u64::MAX, false),
        ] {
            assert_eq!(interrupt_clock_hz_is_valid(hz), ok, "{hz}");
        }
    }

    #[test]
    fn an_invalid_value_is_refused_and_a_valid_one_is_little_endian() {
        assert_eq!(processor_clock_bytes(0), Err(E_INVALIDARG));
        assert_eq!(
            processor_clock_bytes(MAX_PROCESSOR_CLOCK_HZ + 1),
            Err(E_INVALIDARG)
        );
        assert_eq!(interrupt_clock_bytes(0), Err(E_INVALIDARG));
        assert_eq!(
            processor_clock_bytes(3_000_000_000),
            Ok(3_000_000_000u64.to_le_bytes())
        );
        assert_eq!(
            interrupt_clock_bytes(1_000_000_000),
            Ok(1_000_000_000u64.to_le_bytes())
        );
    }
}
