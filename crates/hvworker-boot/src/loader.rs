//! Boot path (b) of `docs/hurd-plan.md`: place a Multiboot kernel (ELF32), N modules and the information structure in
//! guest memory, and say what the registers must hold at entry.
//!
//! **Every Multiboot fact used here is unconfirmed (from memory)**; see [`crate::bootinfo`] for why. The entry state
//! is plain data ([`EntryState`]) so this crate does not depend on `hvworker-sys`; the caller copies it into
//! `regs::Entry32`.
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
use crate::elf::{self, ElfError, GuestMemory};
use crate::multiboot::{self, MultibootError};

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

/// The register state at entry, as plain data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EntryState {
    /// `EIP`: the ELF entry point.
    pub eip: u32,
    /// `EAX`: [`BOOTLOADER_MAGIC`] (unconfirmed).
    pub eax: u32,
    /// `EBX`: the guest-physical address of the information structure.
    pub ebx: u32,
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
struct Guard<'a, M: GuestMemory + ?Sized> {
    layout: &'a [RamRegion],
    size: u64,
    inner: Option<&'a mut M>,
}

impl<M: GuestMemory + ?Sized> Guard<'_, M> {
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

impl<M: GuestMemory + ?Sized> GuestMemory for Guard<'_, M> {
    fn size(&self) -> u64 {
        self.size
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
pub fn load<M: GuestMemory + ?Sized>(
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
        entry: EntryState {
            eip: loaded.entry,
            eax: BOOTLOADER_MAGIC,
            ebx: info_addr,
        },
        kernel_low: loaded.low,
        kernel_high: loaded.high,
        modules: spans,
        bootinfo_addr: info_addr,
        bootinfo_end: info_end32,
    })
}

#[cfg(test)]
mod tests;
