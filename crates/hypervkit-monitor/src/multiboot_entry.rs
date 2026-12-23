//! The join between the Multiboot loader's [`Placement`] and the 32-bit entry registers of `hypervkit-sys`.
//!
//! Pure: nothing here starts a partition, and nothing in the monitor calls it yet (no Multiboot run exists). The machine
//! state it implements is the **second-hand, unconfirmed by this session** reading of Multiboot 0.6.96 section 3.2:
//! flat 32-bit `CS` and data segments with base 0 and limit `0xFFFF_FFFF`, `CR0` `PG` clear and `PE` set, `EFLAGS` `IF`
//! and `VM` clear, interrupts off. Whether WHP accepts the resulting register set is **unconfirmed**: no run has set it.
//!
//! Two jobs. [`entry32`] builds [`Entry32`] from the loader's [`EntryState`] and refuses a state that `Entry32::registers`
//! (which writes fixed selectors, attributes and `CR0`) could not honour, so the two crates cannot drift apart silently.
//! [`place_gdt`] writes [`flat_gdt`] into guest memory at `gdt_base`, which nothing else does.

use hypervkit_boot::bootinfo::{RamKind, RamRegion};
use hypervkit_boot::elf::GuestMemory;
use hypervkit_boot::loader::{EntryState, Placement, flat_gdt};
use hypervkit_sys::{
    CODE_SELECTOR, CODE32_ATTRIBUTES, CR0_PROTECTED, DATA_SELECTOR, DATA32_ATTRIBUTES, Entry32,
    FLAT_LIMIT,
};

/// Where the loader's GDT goes by default: guest-physical `0x7000`, 8-byte aligned, in conventional low memory below
/// 1 MiB. The Linux path puts its GDT at `0x9000`; a Multiboot kernel is linked at 1 MiB or above in practice, so this
/// range is free. That is a habit, not a guarantee: [`place_gdt`] checks it against the kernel, every module and the
/// information block and refuses on any overlap, so the address is safe because it is checked, not because it is chosen.
pub const DEFAULT_GDT_BASE: u32 = 0x7000;

/// Size of the flat GDT in bytes (`GDT_LIMIT + 1`; a test compares them).
pub const GDT_BYTES: u32 = 32;

/// Why the entry could not be built or the GDT not written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryError {
    /// The [`EntryState`] differs from what `Entry32::registers` writes in the named field.
    StateMismatch(&'static str),
    /// `gdt_base` is not 8-byte aligned.
    GdtUnaligned,
    /// The 32 bytes do not lie wholly inside one `Available` region of the layout (this includes wrapping past 4 GiB).
    GdtOutsideRam,
    /// The 32 bytes overlap the kernel's loaded range.
    GdtOverlapsKernel,
    /// The 32 bytes overlap module `index`.
    GdtOverlapsModule {
        /// Index into the placement's modules.
        index: usize,
    },
    /// The 32 bytes overlap the information block.
    GdtOverlapsBootInfo,
    /// The guest memory refused the write.
    MemoryRefused,
}

/// [`Entry32`] from the loader's state, with `gdt_base` where [`place_gdt`] writes the table.
///
/// # Errors
/// [`EntryError::StateMismatch`] if the state's `CS`, data segments, `CR0`, `EFLAGS` or `GDTR` selectors, attributes,
/// base, limit or value differ from the fixed values `Entry32::registers` writes. The `GDTR` of the state is the empty
/// table the specification allows and is deliberately replaced by `gdt_base`.
pub fn entry32(state: &EntryState, gdt_base: u32) -> Result<Entry32, EntryError> {
    let seg_ok = |s: &hypervkit_boot::loader::SegmentState, sel: u16, attr: u16| {
        s.selector == sel && s.attributes == attr && s.base == 0 && s.limit == FLAT_LIMIT
    };
    if !seg_ok(&state.cs, CODE_SELECTOR, CODE32_ATTRIBUTES) {
        return Err(EntryError::StateMismatch("cs"));
    }
    if !seg_ok(&state.data, DATA_SELECTOR, DATA32_ATTRIBUTES) {
        return Err(EntryError::StateMismatch("data"));
    }
    if u64::from(state.cr0) != CR0_PROTECTED {
        return Err(EntryError::StateMismatch("cr0"));
    }
    if state.eflags != 2 {
        return Err(EntryError::StateMismatch("eflags"));
    }
    Ok(Entry32 {
        eip: state.eip,
        esp: state.esp,
        eax: state.eax,
        ebx: state.ebx,
        gdt_base,
    })
}

fn overlaps(a: u64, a_end: u64, b: u64, b_end: u64) -> bool {
    a < b_end && b < a_end
}

/// Write [`flat_gdt`] at `gdt_base`.
///
/// Nothing is written unless the 32 bytes are 8-byte aligned, inside one `Available` region of `layout`, and overlap
/// neither the kernel (`kernel_low..kernel_high`), nor any module, nor the information block of `placement`.
///
/// # Errors
/// [`EntryError`]; on any error but [`EntryError::MemoryRefused`] nothing was written.
pub fn place_gdt<M: GuestMemory + ?Sized>(
    mem: &mut M,
    placement: &Placement,
    layout: &[RamRegion],
    gdt_base: u32,
) -> Result<(), EntryError> {
    if gdt_base % 8 != 0 {
        return Err(EntryError::GdtUnaligned);
    }
    let start = u64::from(gdt_base);
    let end = start + u64::from(GDT_BYTES);
    let inside = layout.iter().any(|r| {
        r.kind == RamKind::Available
            && start >= r.base
            && r.base.checked_add(r.len).is_some_and(|e| end <= e)
    });
    if !inside || end > mem.size() {
        return Err(EntryError::GdtOutsideRam);
    }
    if overlaps(start, end, placement.kernel_low, placement.kernel_high) {
        return Err(EntryError::GdtOverlapsKernel);
    }
    for (index, (s, e)) in placement.modules.iter().enumerate() {
        if overlaps(start, end, u64::from(*s), u64::from(*e)) {
            return Err(EntryError::GdtOverlapsModule { index });
        }
    }
    if overlaps(
        start,
        end,
        u64::from(placement.bootinfo_addr),
        u64::from(placement.bootinfo_end),
    ) {
        return Err(EntryError::GdtOverlapsBootInfo);
    }
    if mem.write(start, &flat_gdt()) {
        Ok(())
    } else {
        Err(EntryError::MemoryRefused)
    }
}

#[cfg(test)]
mod tests;
