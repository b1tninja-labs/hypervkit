//! A Multiboot (version 1) information structure, built as bytes for a given guest-physical base address.
//!
//! **Status 2026-12-20: checked against a second-hand reading, not yet read by this session's own tools.** The
//! `primarysource` `multiboot` collection (Multiboot Specification 0.6.96, `doc/multiboot.texi` at gnu-grub/grub
//! commit `45f169e6`, section `multiboot§3.3`) was read by another session, which reported the field offsets,
//! flag bits, the 16-byte module entry, and the memory-map entry (size field before the entry, not counting itself,
//! fields at 0/8/16, minimum 20 bytes, step by `size + 4`). Every offset and flag bit below that this module uses
//! matches that report: offsets 4, 8, 12, 16, 20, 24, 28, 44, 48, 52, 56, 60, 64 and 68, and flag bits 0, 1, 2, 3
//! and 6, and the `EAX` magic. Two differences are deliberate: the spec's full structure is 116 bytes, with the
//! framebuffer fields at 88 onward behind flag bit 12, while this module builds 88 bytes and never sets bit 11 or 12;
//! and the spec names memory-map types 1, 3, 4 and 5 and calls other values reserved, while this module's
//! [`MMAP_TYPE_RESERVED`] is 2, which the spec does not name. The per-constant "Unconfirmed" notes below stay until
//! this session reads `multiboot§3.3¶5`, `¶14` to `¶16` and `¶24` to `¶27` through the collection itself. The first
//! real kernel that boots settles whether a guest accepts it.
//!
//! The block this module builds is position-dependent: it holds absolute guest-physical pointers (command line,
//! module table, memory map, loader name, module strings), so the caller says where the block will be written.
//! Layout of the block: the 88-byte information structure, the module entries, the memory-map entries, then the
//! NUL-terminated strings. Nothing here touches memory or the OS, and nothing panics: every size is checked.

// Counts are capped far below 2^32.
#![allow(clippy::cast_possible_truncation)]

use core::fmt;

/// Unconfirmed: the value a loader passes in `EAX`.
pub const BOOTLOADER_MAGIC: u32 = 0x2BAD_B002;

/// Unconfirmed: size of the information structure through the VBE fields (22 words).
pub const INFO_SIZE: usize = 88;
/// Unconfirmed: offset of `flags`.
pub const OFF_FLAGS: usize = 0;
/// Unconfirmed: offset of `mem_lower` (KiB).
pub const OFF_MEM_LOWER: usize = 4;
/// Unconfirmed: offset of `mem_upper` (KiB).
pub const OFF_MEM_UPPER: usize = 8;
/// Unconfirmed: offset of `boot_device`.
pub const OFF_BOOT_DEVICE: usize = 12;
/// Unconfirmed: offset of the command line pointer.
pub const OFF_CMDLINE: usize = 16;
/// Unconfirmed: offset of `mods_count`.
pub const OFF_MODS_COUNT: usize = 20;
/// Unconfirmed: offset of `mods_addr`.
pub const OFF_MODS_ADDR: usize = 24;
/// Unconfirmed: offset of the four symbol-table words (a.out or ELF section header table; left zero).
pub const OFF_SYMS: usize = 28;
/// Unconfirmed: offset of `mmap_length` (bytes).
pub const OFF_MMAP_LENGTH: usize = 44;
/// Unconfirmed: offset of `mmap_addr`.
pub const OFF_MMAP_ADDR: usize = 48;
/// Unconfirmed: offset of `drives_length` (left zero).
pub const OFF_DRIVES_LENGTH: usize = 52;
/// Unconfirmed: offset of `drives_addr` (left zero).
pub const OFF_DRIVES_ADDR: usize = 56;
/// Unconfirmed: offset of `config_table` (left zero).
pub const OFF_CONFIG_TABLE: usize = 60;
/// Unconfirmed: offset of the boot loader name pointer.
pub const OFF_LOADER_NAME: usize = 64;
/// Unconfirmed: offset of `apm_table` (left zero).
pub const OFF_APM_TABLE: usize = 68;

/// Unconfirmed: flag bit 0, `mem_lower` and `mem_upper` valid.
pub const INFO_MEMORY: u32 = 1 << 0;
/// Unconfirmed: flag bit 1, `boot_device` valid (never set here: no boot device).
pub const INFO_BOOT_DEVICE: u32 = 1 << 1;
/// Unconfirmed: flag bit 2, the command line is valid.
pub const INFO_CMDLINE: u32 = 1 << 2;
/// Unconfirmed: flag bit 3, `mods_count` and `mods_addr` valid.
pub const INFO_MODS: u32 = 1 << 3;
/// Unconfirmed: flag bit 6, `mmap_length` and `mmap_addr` valid.
pub const INFO_MEM_MAP: u32 = 1 << 6;
/// Unconfirmed: flag bit 9, the boot loader name is valid.
pub const INFO_LOADER_NAME: u32 = 1 << 9;

/// Unconfirmed: size of one module entry (`mod_start`, `mod_end`, string pointer, reserved word).
pub const MODULE_ENTRY_SIZE: usize = 16;
/// Unconfirmed: size of one memory-map entry including its leading `size` word.
pub const MMAP_ENTRY_SIZE: usize = 24;
/// Unconfirmed: the value of an entry's `size` word: the bytes after it (base 8, length 8, type 4).
pub const MMAP_ENTRY_PAYLOAD: u32 = 20;
/// Unconfirmed: memory-map type of usable RAM.
pub const MMAP_TYPE_AVAILABLE: u32 = 1;
/// Unconfirmed: memory-map type of reserved memory. **The specification does not name type 2** (second-hand 0.6.96
/// reading: it names 1, 3, 4 and 5 and calls other values reserved); 2 is the host's choice, as in the BIOS e820 convention (from memory).
pub const MMAP_TYPE_RESERVED: u32 = 2;
/// Unconfirmed: memory-map type of ACPI reclaimable memory.
pub const MMAP_TYPE_ACPI_RECLAIMABLE: u32 = 3;

/// The most modules (the host's choice).
pub const MAX_MODULES: usize = 64;
/// The most memory-map entries (the host's choice).
pub const MAX_MMAP_ENTRIES: usize = 128;
/// The longest kernel command line in bytes, without its NUL (the host's choice).
pub const MAX_CMDLINE: usize = 4095;
/// The longest module string in bytes, without its NUL (the host's choice).
pub const MAX_MODULE_STRING: usize = 255;
/// The longest boot loader name in bytes, without its NUL (the host's choice).
pub const MAX_LOADER_NAME: usize = 63;
/// The boot loader name this crate reports.
pub const LOADER_NAME: &str = "hvworker";
/// Unconfirmed: end of conventional memory, the cap of `mem_lower`, in bytes.
pub const LOWER_LIMIT: u64 = 640 * 1024;
/// Unconfirmed: where `mem_upper` starts counting, in bytes.
pub const UPPER_START: u64 = 1024 * 1024;

/// Info flag bit 4: a.out symbol table. Never set here.
pub const INFO_AOUT_SYMS: u32 = 1 << 4;
/// Info flag bit 5: ELF section header table. Never set here.
pub const INFO_ELF_SHDR: u32 = 1 << 5;
/// Info flag bit 7: drives. Never set here.
pub const INFO_DRIVES: u32 = 1 << 7;
/// Info flag bit 8: configuration table. Never set here.
pub const INFO_CONFIG_TABLE: u32 = 1 << 8;
/// Info flag bit 10: APM table. Never set here.
pub const INFO_APM: u32 = 1 << 10;
/// Info flag bit 11: VBE information. Not built; refused by [`check_info_flags`].
pub const INFO_VBE: u32 = 1 << 11;
/// Info flag bit 12: framebuffer information. Not built; refused by [`check_info_flags`].
pub const INFO_FRAMEBUFFER: u32 = 1 << 12;
/// The flag bits [`BootInfo::build`] can set.
pub const SUPPORTED_INFO_FLAGS: u32 =
    INFO_MEMORY | INFO_CMDLINE | INFO_MODS | INFO_MEM_MAP | INFO_LOADER_NAME;

/// Why an info flags word was refused by [`check_info_flags`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InfoFlagsError {
    /// Bits 13 to 31 are not defined by the specification and must be zero (second-hand reading); the offending bits.
    UnknownBits(u32),
    /// Defined bits this builder does not provide (`boot_device`, symbols, drives, config table, APM, VBE,
    /// framebuffer); the offending bits. Bits 11 and 12 need the 116-byte structure, which is not built.
    UnsupportedBits(u32),
    /// Bits 4 and 5 are mutually exclusive (second-hand reading).
    SymsBothSet,
}

/// Check an info flags word against what this builder supports. A word [`BootInfo::build`] produces always passes.
///
/// Order: unknown bits first, then the 4-and-5 conflict, then unsupported bits.
///
/// # Errors
/// [`InfoFlagsError`].
pub fn check_info_flags(flags: u32) -> Result<(), InfoFlagsError> {
    let unknown = flags & !0x1FFF;
    if unknown != 0 {
        return Err(InfoFlagsError::UnknownBits(unknown));
    }
    if flags & (INFO_AOUT_SYMS | INFO_ELF_SHDR) == INFO_AOUT_SYMS | INFO_ELF_SHDR {
        return Err(InfoFlagsError::SymsBothSet);
    }
    let unsupported = flags & !SUPPORTED_INFO_FLAGS;
    if unsupported != 0 {
        return Err(InfoFlagsError::UnsupportedBits(unsupported));
    }
    Ok(())
}

/// What a region of the guest-physical address space is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RamKind {
    /// Usable RAM ([`MMAP_TYPE_AVAILABLE`]).
    Available,
    /// Reserved ([`MMAP_TYPE_RESERVED`]).
    Reserved,
    /// ACPI reclaimable ([`MMAP_TYPE_ACPI_RECLAIMABLE`]).
    AcpiReclaimable,
}

impl RamKind {
    /// The memory-map type word.
    #[must_use]
    pub const fn type_word(self) -> u32 {
        match self {
            Self::Available => MMAP_TYPE_AVAILABLE,
            Self::Reserved => MMAP_TYPE_RESERVED,
            Self::AcpiReclaimable => MMAP_TYPE_ACPI_RECLAIMABLE,
        }
    }
}

/// One region of the caller's RAM layout.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RamRegion {
    /// Guest-physical start.
    pub base: u64,
    /// Length in bytes; not zero.
    pub len: u64,
    /// What it is.
    pub kind: RamKind,
}

/// Why a RAM layout was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LayoutError {
    /// No regions.
    Empty,
    /// More than [`MAX_MMAP_ENTRIES`].
    TooManyRegions,
    /// A region has length zero.
    ZeroLength {
        /// Index of the region.
        index: usize,
    },
    /// A region's end overflows 64 bits.
    Overflow {
        /// Index of the region.
        index: usize,
    },
    /// A region starts before the previous one ends (the list must be ascending and disjoint).
    OutOfOrderOrOverlapping {
        /// Index of the region.
        index: usize,
    },
}

/// Why a block was not built.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootInfoError {
    /// The RAM layout was refused.
    Layout(LayoutError),
    /// More than [`MAX_MODULES`] modules.
    TooManyModules,
    /// The command line is longer than [`MAX_CMDLINE`].
    CmdlineTooLong,
    /// A module string is longer than [`MAX_MODULE_STRING`].
    ModuleStringTooLong {
        /// Index of the module.
        index: usize,
    },
    /// The loader name is longer than [`MAX_LOADER_NAME`].
    LoaderNameTooLong,
    /// A string holds a NUL byte, which would end it early.
    InteriorNul,
    /// A module has `end <= start`.
    EmptyModule {
        /// Index of the module.
        index: usize,
    },
    /// The block would reach past the 32-bit address space.
    AddressOverflow,
}

impl fmt::Display for BootInfoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "multiboot information refused: {self:?}")
    }
}

impl std::error::Error for BootInfoError {}

/// Check a RAM layout: not empty, at most [`MAX_MMAP_ENTRIES`], no zero length, no overflow, ascending and disjoint.
///
/// # Errors
/// [`LayoutError`].
pub fn validate_layout(layout: &[RamRegion]) -> Result<(), LayoutError> {
    if layout.is_empty() {
        return Err(LayoutError::Empty);
    }
    if layout.len() > MAX_MMAP_ENTRIES {
        return Err(LayoutError::TooManyRegions);
    }
    let mut prev_end = 0u64;
    for (index, r) in layout.iter().enumerate() {
        if r.len == 0 {
            return Err(LayoutError::ZeroLength { index });
        }
        let end = r
            .base
            .checked_add(r.len)
            .ok_or(LayoutError::Overflow { index })?;
        if r.base < prev_end {
            return Err(LayoutError::OutOfOrderOrOverlapping { index });
        }
        prev_end = end;
    }
    Ok(())
}

/// One past the last byte of the run of adjacent [`RamKind::Available`] regions that holds `addr`, or `None` if
/// `addr` is not in available RAM. The layout must be valid.
#[must_use]
pub fn available_end_from(layout: &[RamRegion], addr: u64) -> Option<u64> {
    let mut i = layout
        .iter()
        .position(|r| r.kind == RamKind::Available && r.base <= addr && addr - r.base < r.len)?;
    let mut end = layout[i].base + layout[i].len;
    while let Some(next) = layout.get(i + 1) {
        if next.kind == RamKind::Available && next.base == end {
            end += next.len;
            i += 1;
        } else {
            break;
        }
    }
    Some(end)
}

/// A module as the information structure records it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ModuleEntry<'a> {
    /// Guest-physical start.
    pub start: u32,
    /// Guest-physical end (one past the last byte).
    pub end: u32,
    /// The module's string (conventionally its command line).
    pub string: &'a str,
}

/// What goes into the information structure.
#[derive(Debug, Clone, Copy)]
pub struct BootInfo<'a> {
    /// The kernel command line.
    pub cmdline: &'a str,
    /// The boot loader name.
    pub loader_name: &'a str,
    /// The modules, in order.
    pub modules: &'a [ModuleEntry<'a>],
    /// The RAM layout the memory map and `mem_lower` and `mem_upper` come from.
    pub layout: &'a [RamRegion],
}

fn put32(b: &mut [u8], off: usize, v: u32) {
    if let Some(s) = b.get_mut(off..off + 4) {
        s.copy_from_slice(&v.to_le_bytes());
    }
}

fn put64(b: &mut [u8], off: usize, v: u64) {
    if let Some(s) = b.get_mut(off..off + 8) {
        s.copy_from_slice(&v.to_le_bytes());
    }
}

fn check_str(s: &str, cap: usize, too_long: BootInfoError) -> Result<(), BootInfoError> {
    if s.len() > cap {
        return Err(too_long);
    }
    if s.bytes().any(|c| c == 0) {
        return Err(BootInfoError::InteriorNul);
    }
    Ok(())
}

/// KiB of available RAM in the run that holds `from`, counted from `from`, capped at `cap_bytes`.
fn kib_from(layout: &[RamRegion], from: u64, cap_bytes: u64) -> u32 {
    let Some(end) = available_end_from(layout, from) else {
        return 0;
    };
    let bytes = end.min(from.saturating_add(cap_bytes)) - from;
    u32::try_from(bytes / 1024).unwrap_or(u32::MAX)
}

impl BootInfo<'_> {
    /// The block's length in bytes (checks everything [`BootInfo::build`] checks except the base address).
    ///
    /// # Errors
    /// [`BootInfoError`].
    pub fn byte_len(&self) -> Result<usize, BootInfoError> {
        self.build(0).map(|b| b.len())
    }

    /// Build the block as it will sit at guest-physical `base`: every pointer in it is `base` plus an offset.
    ///
    /// Flags set: memory, command line, mods (only when there is at least one module), memory map, loader name.
    /// `boot_device` is not set. `mem_lower` counts the available RAM run that holds address 0, up to 640 KiB;
    /// `mem_upper` the run that holds 1 MiB, counted from 1 MiB (both 0 if the layout has no such run).
    ///
    /// # Errors
    /// [`BootInfoError`].
    pub fn build(&self, base: u32) -> Result<Vec<u8>, BootInfoError> {
        validate_layout(self.layout).map_err(BootInfoError::Layout)?;
        if self.modules.len() > MAX_MODULES {
            return Err(BootInfoError::TooManyModules);
        }
        check_str(self.cmdline, MAX_CMDLINE, BootInfoError::CmdlineTooLong)?;
        check_str(
            self.loader_name,
            MAX_LOADER_NAME,
            BootInfoError::LoaderNameTooLong,
        )?;
        for (index, m) in self.modules.iter().enumerate() {
            if m.end <= m.start {
                return Err(BootInfoError::EmptyModule { index });
            }
            check_str(
                m.string,
                MAX_MODULE_STRING,
                BootInfoError::ModuleStringTooLong { index },
            )?;
        }
        let mods_off = INFO_SIZE;
        let mmap_off = mods_off + self.modules.len() * MODULE_ENTRY_SIZE;
        let mut str_off = mmap_off + self.layout.len() * MMAP_ENTRY_SIZE;
        let total_strings: usize = self.cmdline.len()
            + 1
            + self.loader_name.len()
            + 1
            + self
                .modules
                .iter()
                .map(|m| m.string.len() + 1)
                .sum::<usize>();
        let total = str_off + total_strings;
        let at = |off: usize| -> Result<u32, BootInfoError> {
            let a = u64::from(base) + off as u64;
            u32::try_from(a).map_err(|_| BootInfoError::AddressOverflow)
        };
        // The last byte of the block must be addressable too.
        at(total)?;
        let mut b = vec![0u8; total];
        let mut put_str = |b: &mut Vec<u8>, s: &str| -> Result<u32, BootInfoError> {
            let p = at(str_off)?;
            b[str_off..str_off + s.len()].copy_from_slice(s.as_bytes());
            str_off += s.len() + 1;
            Ok(p)
        };
        let cmdline_ptr = put_str(&mut b, self.cmdline)?;
        let name_ptr = put_str(&mut b, self.loader_name)?;
        for (i, m) in self.modules.iter().enumerate() {
            let sp = put_str(&mut b, m.string)?;
            let e = mods_off + i * MODULE_ENTRY_SIZE;
            put32(&mut b, e, m.start);
            put32(&mut b, e + 4, m.end);
            put32(&mut b, e + 8, sp);
        }
        for (i, r) in self.layout.iter().enumerate() {
            let e = mmap_off + i * MMAP_ENTRY_SIZE;
            put32(&mut b, e, MMAP_ENTRY_PAYLOAD);
            put64(&mut b, e + 4, r.base);
            put64(&mut b, e + 12, r.len);
            put32(&mut b, e + 20, r.kind.type_word());
        }
        let mut flags = INFO_MEMORY | INFO_CMDLINE | INFO_MEM_MAP | INFO_LOADER_NAME;
        if !self.modules.is_empty() {
            flags |= INFO_MODS;
        }
        put32(&mut b, OFF_FLAGS, flags);
        put32(&mut b, OFF_MEM_LOWER, kib_from(self.layout, 0, LOWER_LIMIT));
        put32(
            &mut b,
            OFF_MEM_UPPER,
            kib_from(self.layout, UPPER_START, u64::MAX / 2),
        );
        put32(&mut b, OFF_CMDLINE, cmdline_ptr);
        put32(&mut b, OFF_MODS_COUNT, self.modules.len() as u32);
        put32(
            &mut b,
            OFF_MODS_ADDR,
            if self.modules.is_empty() {
                0
            } else {
                at(mods_off)?
            },
        );
        put32(
            &mut b,
            OFF_MMAP_LENGTH,
            (self.layout.len() * MMAP_ENTRY_SIZE) as u32,
        );
        put32(&mut b, OFF_MMAP_ADDR, at(mmap_off)?);
        put32(&mut b, OFF_LOADER_NAME, name_ptr);
        Ok(b)
    }
}

#[cfg(test)]
mod tests;
