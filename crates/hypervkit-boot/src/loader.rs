//! Boot path (b) of `docs/hurd-plan.md`: place a Multiboot kernel (ELF32), N modules and the information structure in
//! guest memory, and say what the registers must hold at entry.
//!
//! **Multiboot facts used here are unconfirmed by this session** (a second-hand 0.6.96 reading by another session
//! agrees; see [`crate::bootinfo`]). The entry state is plain data ([`EntryState`]) so this crate does not depend on
//! `hypervkit-whv`; the caller copies it into `regs::Entry32`.
//!
//! The header's address fields (flag bit 16) are parsed by [`crate::multiboot`] but this loader does not use them: it
//! loads the ELF `PT_LOAD` segments and enters at the ELF entry point. A kernel that sets bit 16 and has an ELF image
//! whose entry differs from `entry_addr` is entered at the ELF entry (the second-hand reading says the address fields
//! then take precedence; that is **not implemented** and pinned by a test).
//!
//! Placement: the kernel's `PT_LOAD` segments go where their `p_paddr` says ([`crate::elf`]). Each module follows
//! at the next 4 KiB boundary at or after the previous end (the first after the kernel's highest address), and
//! the information block after the last module, again page aligned. Everything must lie in the run of adjacent
//! available RAM regions that holds the kernel's last byte, below 4 GiB, and below the guest memory size; nothing
//! is placed past a hole. The whole plan is checked by a dry run before the first byte is written, so a refusal
//! leaves guest memory untouched. Every write also goes through a guard that refuses an address outside available RAM.

use core::fmt;

use crate::bootinfo::{
    BOOTLOADER_MAGIC, BootInfo, BootInfoError, LOADER_NAME, LayoutError, MAX_MODULES, ModuleEntry,
    RamKind, RamRegion, available_end_from, validate_layout,
};
use crate::elf::{self, BootMemory, ElfError};
use crate::multiboot::{self, MultibootError};
use hypervkit_mem::GuestMemory;

/// The alignment of each module and of the information block.
pub const PAGE: u64 = 4096;
/// The most bytes of modules in total (the host's choice): 1 GiB.
pub const MAX_MODULE_BYTES: u64 = 1 << 30;

/// One module to place.
#[derive(Debug, Clone, Copy)]
pub struct ModuleImage<'a> {
    /// The module's bytes; not empty.
    pub data: &'a [u8],
    /// Its string.
    pub string: &'a str,
}

/// What to load.
#[derive(Debug, Clone, Copy)]
pub struct LoadRequest<'a> {
    /// The kernel image: ELF32 with a Multiboot header in its first 8 KiB.
    pub kernel: &'a [u8],
    /// The kernel command line.
    pub cmdline: &'a str,
    /// The modules, in order.
    pub modules: &'a [ModuleImage<'a>],
    /// The RAM layout (ascending, disjoint).
    pub layout: &'a [RamRegion],
}

/// Selector of the flat 32-bit code segment (index 2 of [`flat_gdt`]). Same value as `hypervkit_whv::regs::CODE_SELECTOR`.
pub const CODE_SELECTOR: u16 = 0x10;
/// Selector of the flat 32-bit data segment (index 3 of [`flat_gdt`]). Same value as `hypervkit_whv::regs::DATA_SELECTOR`.
pub const DATA_SELECTOR: u16 = 0x18;
/// Limit of a flat 4 GiB segment (page granular).
pub const FLAT_LIMIT: u32 = 0xFFFF_FFFF;
/// Segment attributes in the `WHV_X64_SEGMENT_REGISTER` layout of a flat 32-bit read/execute code segment: type 0xB,
/// non-system, DPL 0, present, default operand size 32, 4 KiB granularity (second-hand 0.6.96 reading, `multiboot` 3.2 `¶4`).
pub const CODE_ATTRIBUTES: u16 = 0xC09B;
/// As [`CODE_ATTRIBUTES`] for a flat 32-bit read/write data segment (type 0x3; second-hand reading, `3.2` `¶5`).
pub const DATA_ATTRIBUTES: u16 = 0xC093;
/// `CR0` at entry: `PE` only. `PG` clear and `PE` set are required (second-hand reading, `3.2` `¶7`); the other bits are
/// undefined there. `ET` (bit 4) is left clear: on current processors it reads as 1 whatever is written (from memory,
/// **unconfirmed**), so the platform decides; `hypervkit_whv::CR0_PROTECTED` is the same `0x1`.
pub const ENTRY_CR0: u32 = 0x1;
/// `EFLAGS` at entry: only the always-one bit 1. `VM` and `IF` are clear (second-hand reading, `3.2` `¶8`).
pub const ENTRY_EFLAGS: u32 = 0x2;

/// One segment register at entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SegmentState {
    /// The visible selector. The specification leaves the exact values undefined (second-hand reading, `¶5`).
    pub selector: u16,
    /// Base: 0.
    pub base: u32,
    /// Limit: [`FLAT_LIMIT`].
    pub limit: u32,
    /// Attributes in the `WHV_X64_SEGMENT_REGISTER` layout.
    pub attributes: u16,
}

/// A descriptor-table register at entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TableState {
    /// Linear base.
    pub base: u32,
    /// Limit in bytes minus one.
    pub limit: u16,
}

/// The register state at entry, as plain data. Decisions that the specification leaves open are documented per field.
///
/// Source of the required values: the **second-hand, unconfirmed by this session** reading of Multiboot 0.6.96 section
/// 3.2 (`primarysource` `multiboot` collection, commit `45f169e6`, read by another session): `EAX` magic (`¶2`), `EBX`
/// the information address (`¶3`), `CS` 32-bit read/execute with offset 0 and limit `0xFFFF_FFFF` (`¶4`), the other
/// segments 32-bit read/write likewise (`¶5`), A20 enabled (`¶6`), `CR0` `PG` clear and `PE` set (`¶7`), `EFLAGS` `VM`
/// and `IF` clear (`¶8`), `ESP` undefined (`¶10`), `GDTR` possibly invalid (`¶11`), `IDTR` undefined and interrupts off
/// (`¶12`), everything else as the BIOS left it (`¶13`), which a guest without a BIOS cannot honour.
///
/// **A20:** WHP has no A20 gate; guest-physical memory above 1 MiB is addressable from the start, so the requirement
/// holds trivially and nothing is set for it. **Segment registers other than `CS` and `SS`:** `FS` and `GS` hold the data
/// state too.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EntryState {
    /// `EIP`: the ELF entry point (the header's `entry_addr` is not used; see [`load`]).
    pub eip: u32,
    /// `EAX`: [`BOOTLOADER_MAGIC`].
    pub eax: u32,
    /// `EBX`: the guest-physical address of the information structure.
    pub ebx: u32,
    /// `ESP`: undefined by the specification (`¶10`). The host's choice: the top of the run of available RAM that holds
    /// the kernel, rounded down to 16 bytes and at most `0xFFFF_FFF0`; it grows down from there, and the kernel is
    /// expected to make its own stack at once. If the run is nearly full the first words below it can overlap the
    /// information block; nothing is checked, as the loader does not rely on the stack.
    pub esp: u32,
    /// `EFLAGS`: [`ENTRY_EFLAGS`].
    pub eflags: u32,
    /// `CR0`: [`ENTRY_CR0`].
    pub cr0: u32,
    /// `CS`: flat code, selector [`CODE_SELECTOR`], attributes [`CODE_ATTRIBUTES`].
    pub cs: SegmentState,
    /// `DS`, `ES`, `FS`, `GS` and `SS`: flat data, selector [`DATA_SELECTOR`], attributes [`DATA_ATTRIBUTES`].
    pub data: SegmentState,
    /// `GDTR`: base 0, limit 0, the empty (invalid) table the specification allows (`¶11`); the kernel must load its own
    /// before it loads any segment register. [`flat_gdt`] gives the four entries matching the selectors above, for a
    /// caller that wants a usable table.
    pub gdtr: TableState,
    /// `IDTR`: base 0, limit 0; undefined by the specification (`¶12`), interrupts are off (`EFLAGS.IF` clear).
    pub idtr: TableState,
}

/// The 32-byte flat GDT matching [`CODE_SELECTOR`] and [`DATA_SELECTOR`]: entries 0 and 1 null, entry 2 code (access
/// `0x9B`, flags `0xC`), entry 3 data (access `0x93`, flags `0xC`), both base 0, limit `0xFFFFF` in 4 KiB units, DPL 0.
/// Its limit field is 31, which is `hypervkit_whv::GDT_LIMIT`.
#[must_use]
pub const fn flat_gdt() -> [u8; 32] {
    let mut g = [0u8; 32];
    let code = [0xFF, 0xFF, 0, 0, 0, 0x9B, 0xCF, 0];
    let data = [0xFF, 0xFF, 0, 0, 0, 0x93, 0xCF, 0];
    let mut i = 0;
    while i < 8 {
        g[16 + i] = code[i];
        g[24 + i] = data[i];
        i += 1;
    }
    g
}

impl EntryState {
    /// The state for a kernel entered at `eip` with the information structure at `ebx` and a stack at `esp`.
    #[must_use]
    pub const fn new(eip: u32, ebx: u32, esp: u32) -> Self {
        Self {
            eip,
            eax: BOOTLOADER_MAGIC,
            ebx,
            esp,
            eflags: ENTRY_EFLAGS,
            cr0: ENTRY_CR0,
            cs: SegmentState {
                selector: CODE_SELECTOR,
                base: 0,
                limit: FLAT_LIMIT,
                attributes: CODE_ATTRIBUTES,
            },
            data: SegmentState {
                selector: DATA_SELECTOR,
                base: 0,
                limit: FLAT_LIMIT,
                attributes: DATA_ATTRIBUTES,
            },
            gdtr: TableState { base: 0, limit: 0 },
            idtr: TableState { base: 0, limit: 0 },
        }
    }
}

/// Where everything went.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Placement {
    /// What to put in the registers.
    pub entry: EntryState,
    /// The lowest address the kernel wrote.
    pub kernel_low: u64,
    /// One past the highest address the kernel wrote.
    pub kernel_high: u64,
    /// Each module as `(start, end)`.
    pub modules: Vec<(u32, u32)>,
    /// Address of the information block (page aligned).
    pub bootinfo_addr: u32,
    /// One past the information block's last byte.
    pub bootinfo_end: u32,
}

/// Why a load was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoadError {
    /// The RAM layout was refused.
    Layout(LayoutError),
    /// An available region reaches past the guest memory.
    RegionOutsideMemory {
        /// Index of the region.
        index: usize,
    },
    /// The information structure was refused.
    BootInfo(BootInfoError),
    /// No Multiboot header in the kernel image.
    Header(MultibootError),
    /// The header sets required flag bits this loader does not know.
    UnknownRequiredBits(u32),
    /// The ELF image was refused.
    Elf(ElfError),
    /// A segment of the kernel lies outside available RAM.
    KernelOutsideRam,
    /// The kernel's entry point or high address does not fit in 32 bits.
    KernelAbove4Gib,
    /// More than [`MAX_MODULES`] modules.
    TooManyModules,
    /// A module has no bytes.
    EmptyModule {
        /// Index of the module.
        index: usize,
    },
    /// The modules together exceed [`MAX_MODULE_BYTES`].
    ModulesTooLarge,
    /// A module does not fit between the kernel and the end of its available RAM run, or passes 4 GiB.
    ModuleOutsideRam {
        /// Index of the module.
        index: usize,
    },
    /// The information block does not fit after the last module.
    BootInfoOutsideRam,
    /// The memory refused a write the guard had allowed (a broken [`GuestMemory`]).
    MemoryRefused,
}

impl fmt::Display for LoadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "multiboot load refused: {self:?}")
    }
}

impl std::error::Error for LoadError {}

/// Checks every write against the available RAM of the layout; with no inner memory it is a dry run.
struct Guard<'a, M: BootMemory + ?Sized> {
    layout: &'a [RamRegion],
    size: u64,
    inner: Option<&'a mut M>,
}

impl<M: BootMemory + ?Sized> Guard<'_, M> {
    fn allowed(&self, addr: u64, len: u64) -> bool {
        let Some(end) = addr.checked_add(len) else {
            return false;
        };
        if len == 0 {
            return true;
        }
        available_end_from(self.layout, addr).is_some_and(|run_end| end <= run_end)
    }
}

impl<M: BootMemory + ?Sized> GuestMemory for Guard<'_, M> {
    fn read(&self, addr: u64, buf: &mut [u8]) -> bool {
        self.inner.as_ref().is_some_and(|m| m.read(addr, buf))
    }
    fn write(&mut self, addr: u64, data: &[u8]) -> bool {
        if !self.allowed(addr, data.len() as u64) {
            return false;
        }
        match &mut self.inner {
            Some(m) => m.write(addr, data),
            None => true,
        }
    }
}

impl<M: BootMemory + ?Sized> BootMemory for Guard<'_, M> {
    fn size(&self) -> u64 {
        self.size
    }
    fn zero(&mut self, addr: u64, len: u64) -> bool {
        if !self.allowed(addr, len) {
            return false;
        }
        match &mut self.inner {
            Some(m) => m.zero(addr, len),
            None => true,
        }
    }
}

fn align_up(v: u64) -> Option<u64> {
    v.checked_add(PAGE - 1).map(|x| x & !(PAGE - 1))
}

/// Place the kernel, the modules and the information block, and return the entry state.
///
/// # Errors
/// [`LoadError`]; on any error before [`LoadError::MemoryRefused`] nothing was written.
#[allow(clippy::too_many_lines)]
pub fn load<M: BootMemory + ?Sized>(
    req: &LoadRequest<'_>,
    mem: &mut M,
) -> Result<Placement, LoadError> {
    validate_layout(req.layout).map_err(LoadError::Layout)?;
    let size = mem.size();
    for (index, r) in req.layout.iter().enumerate() {
        // The sum was checked by `validate_layout`.
        if r.kind == RamKind::Available && r.base + r.len > size {
            return Err(LoadError::RegionOutsideMemory { index });
        }
    }
    if req.modules.len() > MAX_MODULES {
        return Err(LoadError::TooManyModules);
    }
    let mut module_bytes = 0u64;
    for (index, m) in req.modules.iter().enumerate() {
        if m.data.is_empty() {
            return Err(LoadError::EmptyModule { index });
        }
        module_bytes = module_bytes.saturating_add(m.data.len() as u64);
    }
    if module_bytes > MAX_MODULE_BYTES {
        return Err(LoadError::ModulesTooLarge);
    }
    // Strings, counts and the layout, with placeholder addresses; the length does not depend on them.
    let placeholder: Vec<ModuleEntry<'_>> = req
        .modules
        .iter()
        .map(|m| ModuleEntry {
            start: 0,
            end: 1,
            string: m.string,
        })
        .collect();
    let info_len = BootInfo {
        cmdline: req.cmdline,
        loader_name: LOADER_NAME,
        modules: &placeholder,
        layout: req.layout,
    }
    .byte_len()
    .map_err(LoadError::BootInfo)? as u64;

    let header = multiboot::find_header(req.kernel).map_err(LoadError::Header)?;
    let unknown = header.unknown_required_bits();
    if unknown != 0 {
        return Err(LoadError::UnknownRequiredBits(unknown));
    }

    // Dry run: the same checks, no writes.
    let loaded = {
        let mut dry: Guard<'_, M> = Guard {
            layout: req.layout,
            size,
            inner: None,
        };
        elf::load(req.kernel, &mut dry).map_err(|e| match e {
            ElfError::MemoryRefused => LoadError::KernelOutsideRam,
            other => LoadError::Elf(other),
        })?
    };
    if loaded.high > u64::from(u32::MAX) + 1 {
        return Err(LoadError::KernelAbove4Gib);
    }
    // The kernel has at least one non-empty segment, so `high` is at least 1.
    let run_end = available_end_from(req.layout, loaded.high - 1)
        .ok_or(LoadError::KernelOutsideRam)?
        .min(size)
        .min(u64::from(u32::MAX) + 1);

    // The stack top: see `EntryState::esp`. `run_end` is at most 4 GiB.
    let esp =
        u32::try_from(run_end.min(0xFFFF_FFF0) & !0xF).map_err(|_| LoadError::KernelAbove4Gib)?;
    let mut cursor = align_up(loaded.high).ok_or(LoadError::BootInfoOutsideRam)?;
    let mut spans: Vec<(u32, u32)> = Vec::with_capacity(req.modules.len());
    for (index, m) in req.modules.iter().enumerate() {
        let end = cursor
            .checked_add(m.data.len() as u64)
            .filter(|e| *e <= run_end)
            .ok_or(LoadError::ModuleOutsideRam { index })?;
        let (Ok(s32), Ok(e32)) = (u32::try_from(cursor), u32::try_from(end)) else {
            return Err(LoadError::ModuleOutsideRam { index });
        };
        spans.push((s32, e32));
        cursor = align_up(end).ok_or(LoadError::ModuleOutsideRam { index })?;
    }
    let info_end = cursor
        .checked_add(info_len)
        .filter(|e| *e <= run_end)
        .ok_or(LoadError::BootInfoOutsideRam)?;
    let info_addr = u32::try_from(cursor).map_err(|_| LoadError::BootInfoOutsideRam)?;
    let info_end32 = u32::try_from(info_end).map_err(|_| LoadError::BootInfoOutsideRam)?;
    let entries: Vec<ModuleEntry<'_>> = req
        .modules
        .iter()
        .zip(&spans)
        .map(|(m, s)| ModuleEntry {
            start: s.0,
            end: s.1,
            string: m.string,
        })
        .collect();
    let block = BootInfo {
        cmdline: req.cmdline,
        loader_name: LOADER_NAME,
        modules: &entries,
        layout: req.layout,
    }
    .build(info_addr)
    .map_err(LoadError::BootInfo)?;
    if block.len() as u64 != info_len {
        return Err(LoadError::BootInfoOutsideRam);
    }

    // Real writes, still through the guard.
    let mut g = Guard {
        layout: req.layout,
        size,
        inner: Some(mem),
    };
    elf::load(req.kernel, &mut g).map_err(|_| LoadError::MemoryRefused)?;
    for (m, s) in req.modules.iter().zip(&spans) {
        if !g.write(u64::from(s.0), m.data) {
            return Err(LoadError::MemoryRefused);
        }
    }
    if !g.write(u64::from(info_addr), &block) {
        return Err(LoadError::MemoryRefused);
    }
    Ok(Placement {
        entry: EntryState::new(loaded.entry, info_addr, esp),
        kernel_low: loaded.low,
        kernel_high: loaded.high,
        modules: spans,
        bootinfo_addr: info_addr,
        bootinfo_end: info_end32,
    })
}

#[cfg(test)]
mod tests;
