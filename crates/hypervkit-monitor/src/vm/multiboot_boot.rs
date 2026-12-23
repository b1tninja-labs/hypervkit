//! The opt-in Multiboot boot mode ([`VmConfig::multiboot`]): a gnumach-style kernel plus modules, placed by the loader of
//! `hypervkit-boot` and entered in 32-bit protected mode (`docs/hurd-plan.md`, boot path (b)).
//!
//! The mode is split in two so that every step but the last is pure and runs under `cargo test`:
//!
//! 1. [`prepare`] (before the partition exists) checks the request ([`MultibootBoot::validate`]), runs
//!    [`hypervkit_boot::loader::load`] into guest memory, writes the flat GDT ([`crate::multiboot_entry::place_gdt`]) and
//!    builds [`hypervkit_whv::Entry32`] ([`crate::multiboot_entry::entry32`]). It returns the register image and the
//!    [`MultibootReport`] of what went where.
//! 2. [`Prepared::apply`] (after the virtual processor exists) writes that image to processor 0 through a
//!    [`RegisterWriter`], which the partition implements and a test fakes.
//!
//! **Unverified: no partition has run this.** Whether WHP accepts the register image (`CR0` with `PE` only, flat 32-bit
//! segments with `CS` 0x10 and the data selectors 0x18, `GDTR` at [`crate::multiboot_entry::DEFAULT_GDT_BASE`], paging and
//! long mode off) is the open question recorded in `hypervkit_whv::regs`; the first run settles it. The Multiboot facts
//! used are the second-hand reading described in `hypervkit_boot::loader`, unconfirmed by this session. The default
//! (no [`VmConfig::multiboot`]) leaves the Linux boot path as it was, byte for byte.
//!
//! **Paths:** nothing here knows a host path. The files are read by the program, the error messages and the report name
//! an index and a size, never a path.

use crate::multiboot_entry::{DEFAULT_GDT_BASE, EntryError, GDT_BYTES, entry32, place_gdt};
use hypervkit_boot::bootinfo::{
    BOOTLOADER_MAGIC, MAX_CMDLINE, MAX_MODULE_STRING, RamKind, RamRegion,
};
use hypervkit_boot::elf::{BootMemory, MAX_LOAD_BYTES};
use hypervkit_boot::loader::{self, LoadError, LoadRequest, MAX_MODULE_BYTES, ModuleImage};
use hypervkit_boot::multiboot::{self, MultibootError};
use hypervkit_boot::smp_tables::{self, AcpiAt, Layout, MpAt, SmpError, SmpParams};
use hypervkit_mem::GuestMemory;
use hypervkit_virtio::blk::{BlkError, BlockBackend};
use hypervkit_whv::{Entry32, HResult, Partition, RegisterValue};
use std::fmt;
use std::io::Read;
use std::path::Path;
use std::sync::Arc;

#[cfg(doc)]
use super::VmConfig;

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
/// The most guest memory, in MiB: the loader works below 4 GiB, and RAM may not reach the device windows anyway
/// ([`super::ram_limit`]).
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
    /// Registers written to processor 0 by [`Prepared::apply`]; 0 until then.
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

/// The result of [`prepare`]: the register image and the report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Prepared {
    /// The 32-bit entry state; its registers are [`Entry32::registers`].
    pub entry: Entry32,
    /// What was loaded where.
    pub report: MultibootReport,
}

/// Where the entry registers go: a partition, or a fake.
pub trait RegisterWriter {
    /// Sets `registers` on virtual processor `vp`.
    ///
    /// # Errors
    ///
    /// The failed `HRESULT`.
    fn set_registers(&self, vp: u32, registers: &[(u32, RegisterValue)]) -> Result<(), HResult>;
}

impl RegisterWriter for Partition {
    fn set_registers(&self, vp: u32, registers: &[(u32, RegisterValue)]) -> Result<(), HResult> {
        Partition::set_registers(self, vp, registers)
    }
}

impl Prepared {
    /// Writes the register image to processor 0 and counts the registers in the report. Nothing is counted on failure.
    ///
    /// # Errors
    ///
    /// The failed `HRESULT` of the writer.
    pub fn apply<W: RegisterWriter + ?Sized>(&mut self, writer: &W) -> Result<(), HResult> {
        let registers = self.entry.registers();
        writer.set_registers(0, &registers)?;
        self.report.registers_set = registers.len();
        Ok(())
    }
}

/// Loads the kernel, the modules and the information structure into `mem`, writes the GDT and builds the entry registers.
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
) -> Result<Prepared, MultibootBootError> {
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
/// floating pointer at 0xF0000 and its configuration table right after it; local APIC at 0xFEE00000 and I/O APIC at the
/// chipset's base with the id `cpus`; no ISA override, because the chipset wires ISA interrupt n to pin n.
///
/// # Errors
///
/// [`MultibootBootError::SmpCpus`] below two processors, [`MultibootBootError::SmpTables`] from the builder.
pub fn smp_plan(cpus: u8) -> Result<(SmpParams, Layout), MultibootBootError> {
    if cpus < 2 {
        return Err(MultibootBootError::SmpCpus(cpus));
    }
    let mut params = SmpParams::new(u16::from(cpus));
    params.ioapic_base = u32::try_from(crate::chipset_host::IOAPIC_BASE)
        .map_err(|_| MultibootBootError::SmpTables(SmpError::BadApicBase))?;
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

/// [`prepare`], and when `smp_cpus` is `Some(n)` also writes the processor-discovery tables for `n` processors into the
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
    smp_cpus: Option<u8>,
) -> Result<Prepared, MultibootBootError> {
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
    let entry = entry32(&placement.entry, DEFAULT_GDT_BASE).map_err(MultibootBootError::Entry)?;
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
    if let Some(cpus) = smp_cpus {
        report.smp_tables = Some(place_smp_tables(&placement, &layout, cpus, mem)?);
    }
    Ok(Prepared { entry, report })
}

/// Builds and writes the tables, after checking their span against every other placement.
fn place_smp_tables<M: BootMemory + ?Sized>(
    placement: &loader::Placement,
    layout: &[RamRegion],
    cpus: u8,
    mem: &mut M,
) -> Result<SmpTablesReport, MultibootBootError> {
    let (params, tl) = smp_plan(cpus)?;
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

/// [`prepare`] then [`Prepared::apply`], for a caller that has the processor already.
///
/// # Errors
///
/// [`MultibootBootError`] from [`prepare`]; the writer's `HRESULT` is returned in the second position of the pair.
pub fn boot_into<M: BootMemory + ?Sized, W: RegisterWriter + ?Sized>(
    boot: &MultibootBoot,
    mem: &mut M,
    writer: &W,
) -> Result<Result<Prepared, (Prepared, HResult)>, MultibootBootError> {
    let mut prepared = prepare(boot, mem)?;
    Ok(match prepared.apply(writer) {
        Ok(()) => Ok(prepared),
        Err(hr) => Err((prepared, hr)),
    })
}

/// The host's guest memory as the loader's [`BootMemory`]. `size` is the bytes the partition maps.
pub struct SysMemory<'a> {
    mem: &'a mut hypervkit_whv::GuestMemory,
    size: u64,
}

impl<'a> SysMemory<'a> {
    /// Wraps `mem`, which is `size` bytes long.
    pub fn new(mem: &'a mut hypervkit_whv::GuestMemory, size: u64) -> Self {
        Self { mem, size }
    }
}

impl GuestMemory for SysMemory<'_> {
    fn read(&self, addr: u64, buf: &mut [u8]) -> bool {
        let inside = addr
            .checked_add(buf.len() as u64)
            .is_some_and(|end| end <= self.size);
        let at = usize::try_from(addr).ok().filter(|_| inside);
        let Some(bytes) = at.and_then(|at| self.mem.read(at, buf.len())) else {
            return false;
        };
        buf.copy_from_slice(&bytes);
        true
    }
    fn write(&mut self, addr: u64, data: &[u8]) -> bool {
        let Some(end) = addr.checked_add(data.len() as u64) else {
            return false;
        };
        if end > self.size {
            return false;
        }
        usize::try_from(addr).is_ok_and(|a| self.mem.write(a, data))
    }
}

impl BootMemory for SysMemory<'_> {
    fn size(&self) -> u64 {
        self.size
    }
    fn zero(&mut self, addr: u64, len: u64) -> bool {
        const CHUNK: usize = 1 << 13;
        let Some(end) = addr.checked_add(len) else {
            return false;
        };
        if end > self.size {
            return false;
        }
        let zeros = [0u8; CHUNK];
        let mut at = addr;
        while at < end {
            let n = usize::try_from((end - at).min(CHUNK as u64)).unwrap_or(CHUNK);
            if !self.write(at, &zeros[..n]) {
                return false;
            }
            at += n as u64;
        }
        true
    }
}

/// Why a file could not be read under a cap.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadCapError {
    /// More than `cap` bytes.
    TooLarge,
    /// The reader failed; the kind, never a path.
    Io(std::io::ErrorKind),
    /// The path names a network share (or resolves to one): refused so that opening a file never makes Windows
    /// authenticate to another machine.
    NetworkPath,
    /// The path names a device or a stream rather than a file.
    DevicePath,
}

impl From<super::WindowsDiskError> for ReadCapError {
    fn from(e: super::WindowsDiskError) -> Self {
        use super::WindowsDiskError as W;
        match e {
            W::NetworkPath => Self::NetworkPath,
            W::DevicePath => Self::DevicePath,
            W::NotAFile => Self::Io(std::io::ErrorKind::InvalidInput),
            W::Io(kind) => Self::Io(kind),
            W::Empty | W::NotWholeSectors(_) => Self::Io(std::io::ErrorKind::InvalidData),
        }
    }
}

impl fmt::Display for ReadCapError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge => f.write_str("larger than the cap"),
            Self::Io(kind) => write!(f, "cannot be read: {kind}"),
            Self::NetworkPath => f.write_str("is on a network path, which is refused"),
            Self::DevicePath => f.write_str("names a device or a stream, which is refused"),
        }
    }
}

/// Reads `reader` to its end, refusing more than `cap` bytes (it reads at most `cap + 1`, so a huge or endless input is
/// never held).
///
/// # Errors
///
/// [`ReadCapError`].
pub fn read_capped(reader: impl Read, cap: u64) -> Result<Vec<u8>, ReadCapError> {
    let mut out = Vec::new();
    reader
        .take(cap.saturating_add(1))
        .read_to_end(&mut out)
        .map_err(|e| ReadCapError::Io(e.kind()))?;
    if out.len() as u64 > cap {
        return Err(ReadCapError::TooLarge);
    }
    Ok(out)
}

/// Opens `path` read-only (never created, truncated or written; only ever read) and reads it under `cap`. The path is
/// not kept and not in the error.
///
/// The path is held to the policy of [`super::WindowsDisk::from_file`]: a network or device path is refused by its text
/// before the file system is touched, the file is opened with the share mode `FILE_SHARE_READ` (no writer can change it
/// while it is read), and the final path of the open handle is judged too, so a link to a share or a device is refused.
///
/// # Errors
///
/// [`ReadCapError`]; a directory is [`ReadCapError::Io`] and an empty file is the caller's to refuse.
pub fn read_file_capped(path: &Path, cap: u64) -> Result<Vec<u8>, ReadCapError> {
    let mut file = open_input(path)?;
    let len = file
        .metadata()
        .map_err(|e| ReadCapError::Io(e.kind()))?
        .len();
    if len > cap {
        return Err(ReadCapError::TooLarge);
    }
    // One allocation of the measured length (as `read_files_within`), read exactly; a file that grew while it was read is
    // refused by the one-byte probe, one that shrank fails `read_exact`.
    let len = usize::try_from(len).map_err(|_| ReadCapError::TooLarge)?;
    let mut data = vec![0u8; len];
    file.read_exact(&mut data)
        .map_err(|e| ReadCapError::Io(e.kind()))?;
    let mut extra = [0u8; 1];
    match file.read(&mut extra) {
        Ok(0) => Ok(data),
        Ok(_) => Err(ReadCapError::TooLarge),
        Err(e) => Err(ReadCapError::Io(e.kind())),
    }
}

/// The syntactic policy of an input file path alone (no file system access): a network path is
/// [`ReadCapError::NetworkPath`], a device or stream path [`ReadCapError::DevicePath`]. [`read_file_capped`] and
/// [`read_files_within`] apply it themselves; a caller that probes a path first (for existence) calls this before the probe.
///
/// # Errors
///
/// As above.
pub fn check_input_path(path: &Path) -> Result<(), ReadCapError> {
    super::config::path_policy(path).map_err(ReadCapError::from)
}

/// Opens the input file `path` under the policy of [`read_file_capped`].
///
/// A link whose own data names a network path is refused **before** the open that would follow it, so that Windows never
/// contacts that server ([`hypervkit_whv::link_points_to_network`]: the link is read, not followed). Anything that check
/// cannot answer (a missing file, no right to read the link) is left to the open, which reports it as before.
fn open_input(path: &Path) -> Result<std::fs::File, ReadCapError> {
    super::config::path_policy(path).map_err(ReadCapError::from)?;
    if hypervkit_whv::link_points_to_network(path).unwrap_or(false) {
        return Err(ReadCapError::NetworkPath);
    }
    super::config::open_judged(path).map_err(ReadCapError::from)
}

/// Reads the files at `paths` (the Multiboot modules) whose lengths together may not pass `total_cap`, each also within
/// `per_file_cap`. Every file is opened and measured **before any is read**, so a set that is too large is refused having
/// read nothing; each is then read with exactly its measured length (one allocation, no growth by doubling and no second
/// copy into the shared slice). The error carries the index of the file that went over the cap or failed.
///
/// # Errors
///
/// `(index, ReadCapError)`: [`ReadCapError::TooLarge`] for the file that takes the total or its own size over a cap.
pub fn read_files_within(
    paths: &[&Path],
    per_file_cap: u64,
    total_cap: u64,
) -> Result<Vec<Arc<[u8]>>, (usize, ReadCapError)> {
    let mut open = Vec::with_capacity(paths.len());
    let mut total = 0u64;
    for (i, path) in paths.iter().enumerate() {
        let file = open_input(path).map_err(|e| (i, e))?;
        let len = file
            .metadata()
            .map_err(|e| (i, ReadCapError::Io(e.kind())))?
            .len();
        total = total.saturating_add(len);
        if len > per_file_cap || total > total_cap {
            return Err((i, ReadCapError::TooLarge));
        }
        open.push((file, len));
    }
    let mut out = Vec::with_capacity(open.len());
    for (i, (mut file, len)) in open.into_iter().enumerate() {
        let len = usize::try_from(len).map_err(|_| (i, ReadCapError::TooLarge))?;
        let mut data: Arc<[u8]> = std::iter::repeat_n(0u8, len).collect();
        let buf =
            Arc::get_mut(&mut data).ok_or((i, ReadCapError::Io(std::io::ErrorKind::Other)))?;
        file.read_exact(buf)
            .map_err(|e| (i, ReadCapError::Io(e.kind())))?;
        // The share mode keeps writers out; a file that grew anyway is not the file that was measured.
        let mut extra = [0u8; 1];
        match file.read(&mut extra) {
            Ok(0) => {}
            Ok(_) => return Err((i, ReadCapError::TooLarge)),
            Err(e) => return Err((i, ReadCapError::Io(e.kind()))),
        }
        out.push(data);
    }
    Ok(out)
}

/// A boxed backend as a [`BlockBackend`].
struct Boxed(Box<dyn BlockBackend + Send>);

impl BlockBackend for Boxed {
    fn len_sectors(&self) -> u64 {
        self.0.len_sectors()
    }
    fn read(&mut self, sector: u64, buf: &mut [u8]) -> Result<(), BlkError> {
        self.0.read(sector, buf)
    }
    fn write(&mut self, sector: u64, data: &[u8]) -> Result<(), BlkError> {
        self.0.write(sector, data)
    }
    fn flush(&mut self) -> Result<(), BlkError> {
        self.0.flush()
    }
    fn read_only(&self) -> bool {
        self.0.read_only()
    }
}

/// An IDE disk factory over the file at `path`, under the policy of [`super::WindowsDisk::from_file`]: a regular file, not
/// empty, a whole number of 512-byte sectors, opened read-only, never written (a write is refused by the backend), the path
/// not kept and not in the error.
///
/// # Errors
///
/// [`super::WindowsDiskError`].
pub fn ide_factory_from_file(
    path: &Path,
) -> Result<crate::chipset_host::IdeFactory, super::WindowsDiskError> {
    let disk = super::WindowsDisk::from_file(path)?;
    Ok(crate::chipset_host::IdeFactory::new(move || {
        crate::chipset_host::IdeBackend::new(Boxed(disk.backend()))
    }))
}

#[cfg(test)]
mod tests;
