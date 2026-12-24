//! The pure half of a Multiboot boot: what to boot, the memory map, the load, the GDT, the processor-discovery tables
//! and the report of what went where. Nothing here touches a partition or a file.
//!
//! [`prepare`] checks the request ([`MultibootBoot::validate`]), runs [`crate::loader::load`] into guest memory and writes
//! the flat GDT ([`place_gdt`]). It returns the loader's [`EntryState`]; turning that into registers is the monitor's job.
//!
//! **Unverified: no partition has run this.** The Multiboot facts used are the second-hand reading described in
//! [`crate::loader`], unconfirmed by this session.

use crate::bootinfo::{BOOTLOADER_MAGIC, MAX_CMDLINE, MAX_MODULE_STRING, RamKind, RamRegion};
use crate::elf::{BootMemory, MAX_LOAD_BYTES};
use crate::loader::{
    self, EntryState, LoadError, LoadRequest, MAX_MODULE_BYTES, ModuleImage, Placement, flat_gdt,
};
use crate::multiboot::{self, MultibootError};
use crate::smp_tables::{self, AcpiAt, Layout, MpAt, SmpError, SmpParams};
use std::fmt;
use std::sync::Arc;

/// The most modules a [`MultibootBoot`] takes (the host's choice; the loader's own limit is 64).
pub const MAX_BOOT_MODULES: usize = 16;
/// The largest kernel file, in bytes: the loader's cap on what an ELF image may place ([`MAX_LOAD_BYTES`], 1 GiB).
pub const MAX_KERNEL_FILE_BYTES: u64 = MAX_LOAD_BYTES;
/// The largest single module file, in bytes: the loader's cap on all modules together ([`MAX_MODULE_BYTES`], 1 GiB).
pub const MAX_MODULE_FILE_BYTES: u64 = MAX_MODULE_BYTES;
/// The longest command line, in bytes (the information structure's cap, [`MAX_CMDLINE`]).
pub const MAX_BOOT_CMDLINE: usize = MAX_CMDLINE;
/// The longest module string, in bytes (the information structure's cap, [`MAX_MODULE_STRING`]).
pub const MAX_BOOT_MODULE_STRING: usize = MAX_MODULE_STRING;
/// The least guest memory, in MiB: the layout needs the 1 MiB hole and room above it.
pub const MIN_BOOT_RAM_MIB: u64 = 2;
/// The most guest memory, in MiB: the loader works below 4 GiB. A monitor may have a lower limit, for its device windows.
pub const MAX_BOOT_RAM_MIB: u64 = 4095;
/// End of the low available region of the layout (the conventional-memory convention, 0x9F000).
const LOW_END: u64 = 0x9_F000;
/// Start of the high available region: 1 MiB.
const HIGH_START: u64 = 0x10_0000;

/// What to boot: the kernel, its modules and its command line, all as bytes already read.
///
/// `Clone` shares the bytes (they are behind an [`Arc`]), so a configuration clone does not copy a gigabyte.
#[derive(Clone)]
pub struct MultibootBoot {
    /// The kernel image: ELF32 with a Multiboot header in its first 8 KiB.
    pub kernel: Arc<[u8]>,
    /// The modules in order, each with the string the information structure carries for it.
    pub modules: Vec<(String, Arc<[u8]>)>,
    /// The kernel command line; may be empty.
    pub cmdline: String,
    /// Guest memory in MiB.
    pub ram_mib: u64,
}

impl fmt::Debug for MultibootBoot {
    /// Sizes only: never the image bytes, never a module string or the command line.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MultibootBoot")
            .field("kernel_bytes", &self.kernel.len())
            .field("modules", &self.modules.len())
            .field("cmdline_bytes", &self.cmdline.len())
            .field("ram_mib", &self.ram_mib)
            .finish()
    }
}

/// Why a Multiboot boot was refused. No variant carries a path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MultibootBootError {
    /// Guest memory outside [`MIN_BOOT_RAM_MIB`] to [`MAX_BOOT_RAM_MIB`].
    RamMib(u64),
    /// The memory handed to [`prepare`] is not `ram_mib` MiB.
    MemorySize {
        /// What the configuration says, in bytes.
        want: u64,
        /// What the memory has, in bytes.
        have: u64,
    },
    /// The kernel file has no bytes.
    EmptyKernel,
    /// The kernel file is longer than the cap.
    KernelTooLarge {
        /// The cap, in bytes.
        cap: u64,
    },
    /// No Multiboot header in the kernel.
    NoHeader(MultibootError),
    /// More than [`MAX_BOOT_MODULES`] modules.
    TooManyModules {
        /// How many were given.
        count: usize,
    },
    /// A module file has no bytes.
    EmptyModule {
        /// Index of the module.
        index: usize,
    },
    /// A module file is longer than the cap.
    ModuleTooLarge {
        /// Index of the module.
        index: usize,
        /// The cap, in bytes.
        cap: u64,
    },
    /// The module files together are longer than the cap.
    ModulesTooLarge {
        /// The cap, in bytes.
        cap: u64,
    },
    /// A module string is longer than [`MAX_MODULE_STRING`] or holds a NUL.
    ModuleString {
        /// Index of the module.
        index: usize,
    },
    /// The command line is longer than [`MAX_CMDLINE`] or holds a NUL.
    Cmdline,
    /// The loader refused the placement (the kernel or a module overlaps what it must not, passes the end of RAM, ...).
    Load(LoadError),
    /// The GDT or the entry registers were refused.
    Entry(EntryError),
    /// The processor-discovery tables were asked for with fewer than two processors.
    SmpCpus(u8),
    /// The processor-discovery tables were refused by the builder.
    SmpTables(SmpError),
    /// The processor-discovery tables would overlap the named placement.
    SmpOverlap(&'static str),
    /// The guest memory refused a write of the processor-discovery tables.
    SmpMemoryRefused,
}

impl fmt::Display for MultibootBootError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RamMib(n) => write!(
                f,
                "multiboot: {n} MiB of guest memory is outside {MIN_BOOT_RAM_MIB} to {MAX_BOOT_RAM_MIB} MiB"
            ),
            Self::MemorySize { want, have } => write!(
                f,
                "multiboot: the guest memory is {have} bytes, the configuration says {want}"
            ),
            Self::EmptyKernel => f.write_str("multiboot: the kernel file is empty"),
            Self::KernelTooLarge { cap } => {
                write!(f, "multiboot: the kernel file is larger than {cap} bytes")
            }
            Self::NoHeader(e) => write!(f, "multiboot: the kernel has no usable header ({e})"),
            Self::TooManyModules { count } => write!(
                f,
                "multiboot: {count} modules given, at most {MAX_BOOT_MODULES}"
            ),
            Self::EmptyModule { index } => write!(f, "multiboot: module {index} is empty"),
            Self::ModuleTooLarge { index, cap } => {
                write!(f, "multiboot: module {index} is larger than {cap} bytes")
            }
            Self::ModulesTooLarge { cap } => {
                write!(
                    f,
                    "multiboot: the modules together are larger than {cap} bytes"
                )
            }
            Self::ModuleString { index } => write!(
                f,
                "multiboot: the string of module {index} is longer than {MAX_MODULE_STRING} bytes or holds a NUL"
            ),
            Self::Cmdline => write!(
                f,
                "multiboot: the command line is longer than {MAX_CMDLINE} bytes or holds a NUL"
            ),
            Self::Load(e) => write!(f, "multiboot: {e}"),
            Self::Entry(e) => write!(f, "multiboot: entry state refused ({e:?})"),
            Self::SmpCpus(n) => write!(
                f,
                "multiboot: the SMP tables need at least 2 processors, not {n}"
            ),
            Self::SmpTables(e) => write!(f, "multiboot: the SMP tables were refused ({e})"),
            Self::SmpOverlap(what) => {
                write!(f, "multiboot: the SMP tables would overlap the {what}")
            }
            Self::SmpMemoryRefused => {
                f.write_str("multiboot: the guest memory refused the SMP tables")
            }
        }
    }
}

impl std::error::Error for MultibootBootError {}

impl MultibootBoot {
    /// Guest memory in bytes.
    #[must_use]
    pub fn ram_bytes(&self) -> u64 {
        self.ram_mib << 20
    }

    /// The RAM layout the loader is given: 0 to 0x9F000 available, up to 1 MiB reserved (the legacy hole), then available
    /// to the end of memory. The same layout goes to the guest as its memory map.
    #[must_use]
    pub fn layout(&self) -> Vec<RamRegion> {
        vec![
            RamRegion {
                base: 0,
                len: LOW_END,
                kind: RamKind::Available,
            },
            RamRegion {
                base: LOW_END,
                len: HIGH_START - LOW_END,
                kind: RamKind::Reserved,
            },
            RamRegion {
                base: HIGH_START,
                len: self.ram_bytes() - HIGH_START,
                kind: RamKind::Available,
            },
        ]
    }

    /// Every check that needs no memory, with the file caps of [`MAX_KERNEL_FILE_BYTES`] and [`MAX_MODULE_FILE_BYTES`].
    ///
    /// # Errors
    ///
    /// [`MultibootBootError`].
    pub fn validate(&self) -> Result<(), MultibootBootError> {
        self.validate_with_caps(MAX_KERNEL_FILE_BYTES, MAX_MODULE_FILE_BYTES)
    }

    /// [`MultibootBoot::validate`] with the caps given (the tests use small ones: the real ones are a gigabyte).
    ///
    /// # Errors
    ///
    /// [`MultibootBootError`].
    pub fn validate_with_caps(
        &self,
        kernel_cap: u64,
        module_cap: u64,
    ) -> Result<(), MultibootBootError> {
        if !(MIN_BOOT_RAM_MIB..=MAX_BOOT_RAM_MIB).contains(&self.ram_mib) {
            return Err(MultibootBootError::RamMib(self.ram_mib));
        }
        if self.kernel.is_empty() {
            return Err(MultibootBootError::EmptyKernel);
        }
        if self.kernel.len() as u64 > kernel_cap {
            return Err(MultibootBootError::KernelTooLarge { cap: kernel_cap });
        }
        if self.modules.len() > MAX_BOOT_MODULES {
            return Err(MultibootBootError::TooManyModules {
                count: self.modules.len(),
            });
        }
        let mut total = 0u64;
        for (index, (string, data)) in self.modules.iter().enumerate() {
            if data.is_empty() {
                return Err(MultibootBootError::EmptyModule { index });
            }
            if data.len() as u64 > module_cap {
                return Err(MultibootBootError::ModuleTooLarge {
                    index,
                    cap: module_cap,
                });
            }
            if string.len() > MAX_MODULE_STRING || string.contains('\0') {
                return Err(MultibootBootError::ModuleString { index });
            }
            total = total.saturating_add(data.len() as u64);
        }
        if total > module_cap {
            return Err(MultibootBootError::ModulesTooLarge { cap: module_cap });
        }
        if self.cmdline.len() > MAX_CMDLINE || self.cmdline.contains('\0') {
            return Err(MultibootBootError::Cmdline);
        }
        multiboot::find_header(&self.kernel).map_err(MultibootBootError::NoHeader)?;
        Ok(())
    }
}

/// One module as the report records it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ModuleReport {
    /// Guest-physical start.
    pub start: u32,
    /// One past the last byte.
    pub end: u32,
    /// Bytes in the module's string (the string itself is not reported).
    pub string_bytes: usize,
}

/// Where the processor-discovery tables went ([`MultibootReport::smp_tables`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SmpTablesReport {
    /// Processors the tables describe.
    pub cpus: u8,
    /// First byte of the placed tables ([`SMP_TABLES_BASE`]; the RSDP).
    pub base: u32,
    /// One past the last byte of the placed tables.
    pub end: u32,
    /// The MP floating pointer.
    pub fps: u32,
    /// The MP configuration table.
    pub mpc: u32,
    /// The RSDP.
    pub rsdp: u32,
    /// The MADT.
    pub madt: u32,
}

/// What a Multiboot boot loaded where, and the counters of it. Plain data; no path, no string, no image byte.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MultibootReport {
    /// Guest memory in MiB.
    pub ram_mib: u64,
    /// Bytes in the kernel file.
    pub kernel_file_bytes: usize,
    /// The lowest guest-physical address the kernel wrote.
    pub kernel_low: u64,
    /// One past the highest address the kernel wrote.
    pub kernel_high: u64,
    /// The modules, in order.
    pub modules: Vec<ModuleReport>,
    /// Bytes in the module files together.
    pub module_bytes: u64,
    /// Bytes in the command line.
    pub cmdline_bytes: usize,
    /// Guest-physical address of the information structure (`EBX`).
    pub info_addr: u32,
    /// One past the last byte of the information structure.
    pub info_end: u32,
    /// Where the flat GDT was written.
    pub gdt_base: u32,
    /// `EIP`.
    pub entry_eip: u32,
    /// `ESP`.
    pub entry_esp: u32,
    /// Registers written to processor 0 by whoever applies the entry state; 0 until then.
    pub registers_set: usize,
    /// The processor-discovery tables, when they were asked for ([`prepare_with_smp`]); `None` otherwise.
    pub smp_tables: Option<SmpTablesReport>,
}

impl MultibootReport {
    /// The report as text, for stderr. Golden-tested.
    #[must_use]
    pub fn text(&self) -> String {
        use fmt::Write as _;
        let mut out = String::new();
        let _ = writeln!(out, "multiboot boot ({} MiB):", self.ram_mib);
        let _ = writeln!(
            out,
            "  kernel: {:#010x}..{:#010x} ({} bytes in memory, file {} bytes)",
            self.kernel_low,
            self.kernel_high,
            self.kernel_high - self.kernel_low,
            self.kernel_file_bytes
        );
        let _ = writeln!(
            out,
            "  modules: {} ({} bytes)",
            self.modules.len(),
            self.module_bytes
        );
        for (i, m) in self.modules.iter().enumerate() {
            let _ = writeln!(
                out,
                "    module {i}: {:#010x}..{:#010x} ({} bytes, string {} bytes)",
                m.start,
                m.end,
                m.end - m.start,
                m.string_bytes
            );
        }
        let _ = writeln!(
            out,
            "  info block: {:#010x}..{:#010x} ({} bytes), command line {} bytes",
            self.info_addr,
            self.info_end,
            self.info_end - self.info_addr,
            self.cmdline_bytes
        );
        let _ = writeln!(out, "  gdt: {:#010x} ({GDT_BYTES} bytes)", self.gdt_base);
        let _ = writeln!(
            out,
            "  entry: eip {:#010x} esp {:#010x} eax {BOOTLOADER_MAGIC:#010x} ebx {:#010x}",
            self.entry_eip, self.entry_esp, self.info_addr
        );
        let _ = writeln!(
            out,
            "  registers set on processor 0: {}",
            self.registers_set
        );
        if let Some(t) = &self.smp_tables {
            let _ = writeln!(
                out,
                "multiboot smp tables: {} cpus at {:#010x}",
                t.cpus, t.base
            );
        }
        out
    }
}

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
pub fn place_gdt<M: BootMemory + ?Sized>(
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

/// Which processor-discovery tables to write ([`prepare_with_smp`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Smp {
    /// Processors the tables describe.
    pub cpus: u8,
    /// Guest-physical base of the I/O APIC the tables name.
    pub ioapic_base: u32,
}

/// What [`prepare`] left in memory: the registers to enter with are built from `entry` and `gdt_base`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Loaded {
    /// The loader's entry state.
    pub entry: EntryState,
    /// Where the flat GDT was written.
    pub gdt_base: u32,
    /// What was loaded where.
    pub report: MultibootReport,
}

/// Loads the kernel, the modules and the information structure into `mem` and writes the GDT.
///
/// `mem` must be exactly [`MultibootBoot::ram_bytes`] long. A refusal by the loader leaves memory untouched; a refusal of the
/// GDT (a kernel linked over [`DEFAULT_GDT_BASE`]) comes after the load, so memory then holds a boot that will not run.
///
/// # Errors
///
/// [`MultibootBootError`].
pub fn prepare<M: BootMemory + ?Sized>(
    boot: &MultibootBoot,
    mem: &mut M,
) -> Result<Loaded, MultibootBootError> {
    prepare_with_smp(boot, mem, None)
}

/// First byte of the processor-discovery tables: the start of the BIOS area, 0xE0000.
pub const SMP_TABLES_BASE: u32 = 0xE_0000;
/// One past the last byte of the BIOS area, 1 MiB.
pub const SMP_TABLES_LIMIT: u32 = 0x10_0000;
/// Where the MP floating pointer goes: the start of the range the MP scan covers, 0xF0000.
const SMP_FPS_AT: u64 = 0xF_0000;

fn align16(n: u64) -> u64 {
    (n + 15) & !15
}

/// The addresses and parameters of the tables for `cpus` processors: ACPI (RSDP, RSDT, XSDT, MADT) from 0xE0000, the MP
/// floating pointer at 0xF0000 and its configuration table right after it; local APIC at 0xFEE00000 and I/O APIC at
/// `ioapic_base` with the id `cpus`; no ISA override, so ISA interrupt n has to be wired to pin n.
///
/// # Errors
///
/// [`MultibootBootError::SmpCpus`] below two processors, [`MultibootBootError::SmpTables`] from the builder.
pub fn smp_plan(cpus: u8, ioapic_base: u32) -> Result<(SmpParams, Layout), MultibootBootError> {
    if cpus < 2 {
        return Err(MultibootBootError::SmpCpus(cpus));
    }
    let mut params = SmpParams::new(u16::from(cpus));
    params.ioapic_base = ioapic_base;
    params.overrides.clear();
    let sz = smp_tables::sizes(&params).map_err(MultibootBootError::SmpTables)?;
    let start = u64::from(SMP_TABLES_BASE);
    let root32 = align16(start + sz.rsdp as u64);
    let root64 = align16(root32 + sz.rsdt as u64);
    let madt = align16(root64 + sz.xsdt as u64);
    let layout = Layout {
        area: smp_tables::Area::Bios,
        mp: Some(MpAt {
            fps: SMP_FPS_AT,
            mpc: SMP_FPS_AT + align16(sz.fps as u64),
        }),
        acpi: Some(AcpiAt {
            rsdp: start,
            rsdt: params.include_rsdt.then_some(root32),
            xsdt: root64,
            madt,
        }),
    };
    Ok((params, layout))
}

/// [`prepare`], and when `smp` is given also writes the processor-discovery tables for its processors into the
/// BIOS area ([`smp_plan`]). The BIOS area is inside the layout's reserved range 0x9F000 to 1 MiB, so a kernel that
/// reads the memory map never treats it as free; it is checked against the kernel, the modules, the information block
/// and the GDT as well, and a refusal leaves the tables unwritten.
///
/// # Errors
///
/// As [`prepare`], and the `Smp*` variants of [`MultibootBootError`].
pub fn prepare_with_smp<M: BootMemory + ?Sized>(
    boot: &MultibootBoot,
    mem: &mut M,
    smp: Option<Smp>,
) -> Result<Loaded, MultibootBootError> {
    boot.validate()?;
    if mem.size() != boot.ram_bytes() {
        return Err(MultibootBootError::MemorySize {
            want: boot.ram_bytes(),
            have: mem.size(),
        });
    }
    let layout = boot.layout();
    let images: Vec<ModuleImage<'_>> = boot
        .modules
        .iter()
        .map(|(string, data)| ModuleImage {
            data,
            string: string.as_str(),
        })
        .collect();
    let placement = loader::load(
        &LoadRequest {
            kernel: &boot.kernel,
            cmdline: &boot.cmdline,
            modules: &images,
            layout: &layout,
        },
        mem,
    )
    .map_err(MultibootBootError::Load)?;
    place_gdt(mem, &placement, &layout, DEFAULT_GDT_BASE).map_err(MultibootBootError::Entry)?;
    let entry = placement.entry;
    let mut report = MultibootReport {
        ram_mib: boot.ram_mib,
        kernel_file_bytes: boot.kernel.len(),
        kernel_low: placement.kernel_low,
        kernel_high: placement.kernel_high,
        modules: placement
            .modules
            .iter()
            .zip(&boot.modules)
            .map(|(&(start, end), (string, _))| ModuleReport {
                start,
                end,
                string_bytes: string.len(),
            })
            .collect(),
        module_bytes: boot.modules.iter().map(|(_, d)| d.len() as u64).sum(),
        cmdline_bytes: boot.cmdline.len(),
        info_addr: placement.bootinfo_addr,
        info_end: placement.bootinfo_end,
        gdt_base: DEFAULT_GDT_BASE,
        entry_eip: entry.eip,
        entry_esp: entry.esp,
        registers_set: 0,
        smp_tables: None,
    };
    if let Some(smp) = smp {
        report.smp_tables = Some(place_smp_tables(&placement, &layout, smp, mem)?);
    }
    Ok(Loaded {
        entry,
        gdt_base: DEFAULT_GDT_BASE,
        report,
    })
}

/// Builds and writes the tables, after checking their span against every other placement.
fn place_smp_tables<M: BootMemory + ?Sized>(
    placement: &Placement,
    layout: &[RamRegion],
    smp: Smp,
    mem: &mut M,
) -> Result<SmpTablesReport, MultibootBootError> {
    let cpus = smp.cpus;
    let (params, tl) = smp_plan(cpus, smp.ioapic_base)?;
    let blocks = smp_tables::build(&params, &tl).map_err(MultibootBootError::SmpTables)?;
    let base = u64::from(SMP_TABLES_BASE);
    let limit = u64::from(SMP_TABLES_LIMIT);
    let end = blocks
        .iter()
        .map(|(a, b)| a + b.len() as u64)
        .max()
        .unwrap_or(base);
    // The span must lie in one Reserved region of the memory map (so no kernel treats it as free).
    let reserved = layout
        .iter()
        .any(|r| r.kind == RamKind::Reserved && r.base <= base && limit <= r.base + r.len);
    if !reserved || end > limit {
        return Err(MultibootBootError::SmpOverlap("memory map"));
    }
    let hits = |lo: u64, hi: u64| lo < limit && base < hi;
    if hits(placement.kernel_low, placement.kernel_high) {
        return Err(MultibootBootError::SmpOverlap("kernel"));
    }
    if placement
        .modules
        .iter()
        .any(|&(s, e)| hits(u64::from(s), u64::from(e)))
    {
        return Err(MultibootBootError::SmpOverlap("modules"));
    }
    if hits(
        u64::from(placement.bootinfo_addr),
        u64::from(placement.bootinfo_end),
    ) {
        return Err(MultibootBootError::SmpOverlap("information block"));
    }
    let gdt = u64::from(DEFAULT_GDT_BASE);
    if hits(gdt, gdt + u64::from(GDT_BYTES)) {
        return Err(MultibootBootError::SmpOverlap("GDT"));
    }
    for (addr, bytes) in &blocks {
        if !mem.write(*addr, bytes) {
            return Err(MultibootBootError::SmpMemoryRefused);
        }
    }
    let mp = tl.mp.ok_or(MultibootBootError::SmpOverlap("memory map"))?;
    let acpi = tl
        .acpi
        .ok_or(MultibootBootError::SmpOverlap("memory map"))?;
    let at = |a: u64| u32::try_from(a).unwrap_or(u32::MAX);
    Ok(SmpTablesReport {
        cpus,
        base: SMP_TABLES_BASE,
        end: at(end),
        fps: at(mp.fps),
        mpc: at(mp.mpc),
        rsdp: at(acpi.rsdp),
        madt: at(acpi.madt),
    })
}

#[cfg(test)]
mod tests;
