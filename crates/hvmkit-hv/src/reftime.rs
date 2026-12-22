//! A pure model of the Hyper-V partition reference time: the 100 ns reference counter, the reference TSC page and the
//! frequency MSR values.
//!
//! Nothing here is wired into the monitor or the CPUID mask, and nothing calls the OS. **Every MSR index, bit position
//! and page field offset in this module is unconfirmed (from memory) of the TLFS**: the `primarysource` catalogue has no
//! TLFS reference and `docs/enlightenment-matrix.md` (M07, M08, M09, C14, C16) marks the same values the same way. Each
//! constant says so and must be read from the TLFS copy before anything uses it. The formula
//! `ref_time = ((tsc * scale) >> 64) + offset` and the rule that a sequence of 0 means "the page is not valid, read the
//! reference counter MSR instead" are likewise unconfirmed (from memory).
//!
//! The use: a Windows guest rejects an IC time sample unless the sample's reference time is below its own
//! (`docs/ghidra-icsvc-findings.md`), so the reference time the host reports must come from one monotonic source that
//! the counter, the TSC page and the IC sample all share.

use core::cell::Cell;

/// The reference counter ticks at 10 MHz (100 ns units). `TIME_REF_COUNT` in `msr.rs` records 100 ns units with a
/// source; the exact 10 MHz figure follows from it.
pub const REFERENCE_HZ: u64 = 10_000_000;

/// Size of the reference TSC page in bytes (one 4 KiB page).
pub const PAGE_SIZE: usize = 4096;

/// `HV_X64_MSR_REFERENCE_TSC`, 0x4000_0021. **Unconfirmed (from memory)**; matrix row M07.
pub const REFERENCE_TSC_MSR: u32 = 0x4000_0021;
/// `HV_X64_MSR_TSC_FREQUENCY`, 0x4000_0022. **Unconfirmed (from memory)**; matrix row M08.
pub const TSC_FREQUENCY_MSR: u32 = 0x4000_0022;
/// `HV_X64_MSR_APIC_FREQUENCY`, 0x4000_0023. **Unconfirmed (from memory)**; matrix row M09.
pub const APIC_FREQUENCY_MSR: u32 = 0x4000_0023;

/// Partition privilege mask bit `AccessPartitionReferenceTsc`. The bit number is from `docs/enlightenment-matrix.md`
/// (C14: clear today); the name and number are **unconfirmed (from memory)**.
pub const PRIVILEGE_ACCESS_REFERENCE_TSC_BIT: u32 = 9;
/// Partition privilege mask bit `AccessFrequencyRegs` (matrix C16: clear today). **Unconfirmed (from memory)**.
pub const PRIVILEGE_ACCESS_FREQUENCY_REGS_BIT: u32 = 11;
/// CPUID leaf 0x4000_0003 EDX bit announcing the frequency MSRs (matrix C06, M08). **Unconfirmed (from memory)**.
pub const CPUID3_EDX_FREQUENCY_MSRS_BIT: u32 = 8;

/// Bit 0 of the reference TSC MSR value: the page is enabled. **Unconfirmed (from memory)**.
pub const REFERENCE_TSC_MSR_ENABLE_BIT: u32 = 0;
/// The reference TSC MSR value holds the page's guest frame number from this bit up. **Unconfirmed (from memory)**.
pub const REFERENCE_TSC_MSR_GPA_SHIFT: u32 = 12;

/// Byte offset of the `u32` sequence in the page. **Unconfirmed (from memory)**.
pub const OFFSET_SEQUENCE: usize = 0;
/// Byte offset of the `u32` reserved field (written as zero). **Unconfirmed (from memory)**.
pub const OFFSET_RESERVED: usize = 4;
/// Byte offset of the `u64` scale in the page. **Unconfirmed (from memory)**.
pub const OFFSET_SCALE: usize = 8;
/// Byte offset of the `i64` offset in the page. **Unconfirmed (from memory)**.
pub const OFFSET_OFFSET: usize = 16;
/// The sequence value that marks the page invalid; a reader must fall back to the reference counter MSR.
/// **Unconfirmed (from memory)**.
pub const SEQUENCE_INVALID: u32 = 0;

/// Why a value could not be modelled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefTimeError {
    /// A frequency of zero.
    ZeroFrequency,
    /// The scale `(10^7 << 64) / hz` does not fit 64 bits: the frequency is 10 MHz or less.
    ScaleOverflow,
    /// A result or an intermediate value does not fit.
    Overflow,
    /// A buffer is shorter than a page.
    ShortBuffer,
    /// A guest physical address that is not page aligned or does not fit the MSR encoding.
    BadAddress,
}

/// A monotonic source of 100 ns ticks. The origin is the clock's own; the model only uses differences.
pub trait RefClock {
    /// The current raw tick count. May stall or, for a hostile source, step back.
    fn now_100ns(&self) -> u64;
}

/// A clock a test steps by hand.
#[derive(Debug, Default)]
pub struct FakeClock(Cell<u64>);

impl FakeClock {
    /// A clock showing `ticks`.
    #[must_use]
    pub fn new(ticks: u64) -> Self {
        Self(Cell::new(ticks))
    }

    /// Sets the reading, forwards or backwards.
    pub fn set(&self, ticks: u64) {
        self.0.set(ticks);
    }

    /// Adds `ticks`, saturating.
    pub fn advance(&self, ticks: u64) {
        self.0.set(self.0.get().saturating_add(ticks));
    }
}

impl RefClock for FakeClock {
    fn now_100ns(&self) -> u64 {
        self.0.get()
    }
}

impl<T: RefClock + ?Sized> RefClock for &T {
    fn now_100ns(&self) -> u64 {
        (**self).now_100ns()
    }
}

/// The partition reference counter: ticks since creation, never decreasing whatever the source does.
#[derive(Debug)]
pub struct ReferenceCounter<C: RefClock> {
    clock: C,
    base: u64,
    last: u64,
}

impl<C: RefClock> ReferenceCounter<C> {
    /// A counter that reads 0 now.
    pub fn new(clock: C) -> Self {
        let base = clock.now_100ns();
        Self {
            clock,
            base,
            last: 0,
        }
    }

    /// The counter value. A source that steps backwards saturates at the previous reading rather than going down; a
    /// reading before the origin is 0.
    pub fn read(&mut self) -> u64 {
        let raw = self.clock.now_100ns().saturating_sub(self.base);
        self.last = self.last.max(raw);
        self.last
    }
}

/// The reference TSC page content: sequence, scale and offset.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReferenceTscPage {
    /// Update counter; [`SEQUENCE_INVALID`] means the page must not be used.
    pub sequence: u32,
    /// 64.64 fixed-point ticks of the reference counter per TSC tick.
    pub scale: u64,
    /// Added after scaling.
    pub offset: i64,
}

/// The scale for a TSC of `tsc_hz`: `(10^7 << 64) / tsc_hz`, rounded down.
///
/// # Errors
/// [`RefTimeError::ZeroFrequency`] for 0, [`RefTimeError::ScaleOverflow`] when `tsc_hz <= 10 MHz`.
pub fn scale_for(tsc_hz: u64) -> Result<u64, RefTimeError> {
    if tsc_hz == 0 {
        return Err(RefTimeError::ZeroFrequency);
    }
    let q = (u128::from(REFERENCE_HZ) << 64) / u128::from(tsc_hz);
    u64::try_from(q).map_err(|_| RefTimeError::ScaleOverflow)
}

/// `(tsc * scale) >> 64`; the product of two `u64` shifted right 64 always fits a `u64`.
#[must_use]
pub fn scale_tsc(tsc: u64, scale: u64) -> u64 {
    u64::try_from((u128::from(tsc) * u128::from(scale)) >> 64).unwrap_or(u64::MAX)
}

/// The next sequence number: wraps, and never lands on [`SEQUENCE_INVALID`].
#[must_use]
pub fn next_sequence(sequence: u32) -> u32 {
    match sequence.wrapping_add(1) {
        SEQUENCE_INVALID => 1,
        n => n,
    }
}

impl ReferenceTscPage {
    /// Builds a valid page for a TSC of `tsc_hz` that reads `ref_at` reference ticks when the TSC reads `tsc_at`.
    ///
    /// # Errors
    /// The errors of [`scale_for`], or [`RefTimeError::Overflow`] when the offset does not fit an `i64`.
    pub fn build(
        tsc_hz: u64,
        tsc_at: u64,
        ref_at: u64,
        sequence: u32,
    ) -> Result<Self, RefTimeError> {
        let scale = scale_for(tsc_hz)?;
        let scaled = i128::from(scale_tsc(tsc_at, scale));
        let offset =
            i64::try_from(i128::from(ref_at) - scaled).map_err(|_| RefTimeError::Overflow)?;
        let sequence = if sequence == SEQUENCE_INVALID {
            1
        } else {
            sequence
        };
        Ok(Self {
            sequence,
            scale,
            offset,
        })
    }

    /// The same page with the sequence set to [`SEQUENCE_INVALID`].
    #[must_use]
    pub fn invalidated(self) -> Self {
        Self {
            sequence: SEQUENCE_INVALID,
            ..self
        }
    }

    /// `true` when a reader may use the formula.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        self.sequence != SEQUENCE_INVALID
    }

    /// The reference time at `tsc`, or `Ok(None)` when the page is invalid (read the MSR instead).
    ///
    /// # Errors
    /// [`RefTimeError::Overflow`] when adding the offset leaves the `u64` range.
    pub fn read(&self, tsc: u64) -> Result<Option<u64>, RefTimeError> {
        if !self.is_valid() {
            return Ok(None);
        }
        let high = scale_tsc(tsc, self.scale);
        let sum = i128::from(high) + i128::from(self.offset);
        u64::try_from(sum)
            .map(Some)
            .map_err(|_| RefTimeError::Overflow)
    }

    /// Fills `buf` with the page: zeroes, then the three fields at their offsets.
    ///
    /// # Errors
    /// [`RefTimeError::ShortBuffer`] when `buf` is under [`PAGE_SIZE`] bytes.
    pub fn write_to(&self, buf: &mut [u8]) -> Result<(), RefTimeError> {
        let page = buf.get_mut(..PAGE_SIZE).ok_or(RefTimeError::ShortBuffer)?;
        page.fill(0);
        page[OFFSET_SEQUENCE..OFFSET_SEQUENCE + 4].copy_from_slice(&self.sequence.to_le_bytes());
        page[OFFSET_SCALE..OFFSET_SCALE + 8].copy_from_slice(&self.scale.to_le_bytes());
        page[OFFSET_OFFSET..OFFSET_OFFSET + 8].copy_from_slice(&self.offset.to_le_bytes());
        Ok(())
    }

    /// Reads the three fields from a page buffer, as a guest would.
    ///
    /// # Errors
    /// [`RefTimeError::ShortBuffer`] when `buf` is under [`PAGE_SIZE`] bytes.
    pub fn parse(buf: &[u8]) -> Result<Self, RefTimeError> {
        let page = buf.get(..PAGE_SIZE).ok_or(RefTimeError::ShortBuffer)?;
        let mut four = [0u8; 4];
        four.copy_from_slice(&page[OFFSET_SEQUENCE..OFFSET_SEQUENCE + 4]);
        let sequence = u32::from_le_bytes(four);
        let mut eight = [0u8; 8];
        eight.copy_from_slice(&page[OFFSET_SCALE..OFFSET_SCALE + 8]);
        let scale = u64::from_le_bytes(eight);
        eight.copy_from_slice(&page[OFFSET_OFFSET..OFFSET_OFFSET + 8]);
        let offset = i64::from_le_bytes(eight);
        Ok(Self {
            sequence,
            scale,
            offset,
        })
    }
}

/// The reference time a guest computes from a raw page buffer and a TSC reading; `Ok(None)` when the page is invalid.
///
/// # Errors
/// [`RefTimeError::ShortBuffer`] or [`RefTimeError::Overflow`].
pub fn read_reference_time(page: &[u8], tsc: u64) -> Result<Option<u64>, RefTimeError> {
    ReferenceTscPage::parse(page)?.read(tsc)
}

/// The value a read of [`TSC_FREQUENCY_MSR`] returns: the TSC frequency in Hz.
///
/// # Errors
/// [`RefTimeError::ZeroFrequency`] for 0, which a guest would divide by.
pub fn tsc_frequency_msr_value(tsc_hz: u64) -> Result<u64, RefTimeError> {
    if tsc_hz == 0 {
        Err(RefTimeError::ZeroFrequency)
    } else {
        Ok(tsc_hz)
    }
}

/// The value a read of [`APIC_FREQUENCY_MSR`] returns: the APIC timer frequency in Hz.
///
/// # Errors
/// [`RefTimeError::ZeroFrequency`] for 0.
pub fn apic_frequency_msr_value(apic_hz: u64) -> Result<u64, RefTimeError> {
    if apic_hz == 0 {
        Err(RefTimeError::ZeroFrequency)
    } else {
        Ok(apic_hz)
    }
}

/// The value written to [`REFERENCE_TSC_MSR`]: the page's address with the enable bit.
///
/// # Errors
/// [`RefTimeError::BadAddress`] when `gpa` is not 4 KiB aligned.
pub fn reference_tsc_msr_value(gpa: u64, enable: bool) -> Result<u64, RefTimeError> {
    if gpa & ((1 << REFERENCE_TSC_MSR_GPA_SHIFT) - 1) != 0 {
        return Err(RefTimeError::BadAddress);
    }
    Ok(gpa | (u64::from(enable) << REFERENCE_TSC_MSR_ENABLE_BIT))
}

/// Splits a [`REFERENCE_TSC_MSR`] value into `(page address, enabled)`.
#[must_use]
pub fn decode_reference_tsc_msr(value: u64) -> (u64, bool) {
    let gpa = (value >> REFERENCE_TSC_MSR_GPA_SHIFT) << REFERENCE_TSC_MSR_GPA_SHIFT;
    (gpa, value >> REFERENCE_TSC_MSR_ENABLE_BIT & 1 == 1)
}

#[cfg(test)]
mod tests;
