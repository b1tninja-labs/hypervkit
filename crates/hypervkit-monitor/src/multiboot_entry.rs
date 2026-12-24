//! The join between the Multiboot loader's state and the 32-bit entry registers of `hypervkit-whv`.
//!
//! Pure: nothing here starts a partition; [`crate::assemble`]'s Multiboot boot calls [`entry32`]. The machine
//! state it implements is the **second-hand, unconfirmed by this session** reading of Multiboot 0.6.96 section 3.2:
//! flat 32-bit `CS` and data segments with base 0 and limit `0xFFFF_FFFF`, `CR0` `PG` clear and `PE` set, `EFLAGS` `IF`
//! and `VM` clear, interrupts off. WHP accepted the resulting register set on a real partition, where a test kernel read
//! back `CR0`, `EFLAGS`, `CS`, `DS`, `SS`, `EAX` and `EBX`; the other fields were not read back
//! (`docs/multiboot-real-run-2026-12-20.md`).
//!
//! [`entry32`] builds [`Entry32`] from the loader's [`EntryState`] and refuses a state that `Entry32::registers` (which
//! writes fixed selectors, attributes and `CR0`) could not honour, so the two crates cannot drift apart silently.
//! [`hypervkit_boot::multiboot_layout::place_gdt`] writes the GDT that `gdt_base` names.

use hypervkit_boot::loader::EntryState;
pub use hypervkit_boot::multiboot_layout::EntryError;
use hypervkit_whv::{
    CODE_SELECTOR, CODE32_ATTRIBUTES, CR0_PROTECTED, DATA_SELECTOR, DATA32_ATTRIBUTES, Entry32,
    FLAT_LIMIT,
};

/// [`Entry32`] from the loader's state, with `gdt_base` where [`hypervkit_boot::multiboot_layout::place_gdt`] writes the table.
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

#[cfg(test)]
mod tests;
