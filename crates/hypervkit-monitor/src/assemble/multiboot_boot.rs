//! The opt-in Multiboot boot mode ([`VmConfig::multiboot`]): a gnumach-style kernel plus modules, placed by the loader of
//! `hypervkit-boot` and entered in 32-bit protected mode (`docs/hurd-plan.md`, boot path (b)).
//!
//! The mode is split in two so that every step but the last is pure and runs under `cargo test`:
//!
//! 1. [`prepare`] (before the partition exists) runs [`hypervkit_boot::multiboot_layout::prepare`] (the checks, the load,
//!    the flat GDT and the [`MultibootReport`]) and builds [`hypervkit_whv::Entry32`]
//!    ([`crate::multiboot_entry::entry32`]).
//! 2. [`Prepared::apply`] (after the virtual processor exists) writes that image to processor 0 through a
//!    [`RegisterWriter`], which the partition implements and a test fakes.
//!
//! **Unverified: no partition has run this.** Whether WHP accepts the register image (`CR0` with `PE` only, flat 32-bit
//! segments with `CS` 0x10 and the data selectors 0x18, `GDTR` at [`hypervkit_boot::multiboot_layout::DEFAULT_GDT_BASE`], paging and
//! long mode off) is the open question recorded in `hypervkit_whv::regs`; the first run settles it. The Multiboot facts
//! used are the second-hand reading described in `hypervkit_boot::loader`, unconfirmed by this session. The default
//! (no [`VmConfig::multiboot`]) leaves the Linux boot path as it was, byte for byte.
//!
//! **Paths:** nothing here knows a host path. The files are read by the program, the error messages and the report name
//! an index and a size, never a path.

use crate::multiboot_entry::entry32;
pub use hypervkit_blk::file::{
    ReadCapError, check_input_path, read_capped, read_file_capped, read_files_within,
};
use hypervkit_blk::file::{ReadOnlyFile, ReadWriteFile};
use hypervkit_blk::overlay::OverlayBackend;
pub use hypervkit_blk::overlay::OverlayCounters;
use hypervkit_blk::{BlkError, BlockBackend};
use hypervkit_boot::elf::BootMemory;
use hypervkit_boot::multiboot_layout as pure;
pub use hypervkit_boot::multiboot_layout::{
    MAX_BOOT_CMDLINE, MAX_BOOT_MODULE_STRING, MAX_BOOT_MODULES, MAX_BOOT_RAM_MIB,
    MAX_KERNEL_FILE_BYTES, MAX_MODULE_FILE_BYTES, MIN_BOOT_RAM_MIB, ModuleReport, MultibootBoot,
    MultibootBootError, MultibootReport, SMP_TABLES_BASE, SMP_TABLES_LIMIT, SmpTablesReport,
};
use hypervkit_boot::smp_tables::{Layout, SmpError, SmpParams};
use hypervkit_mem::GuestMemory;
use hypervkit_whv::{Entry32, HResult, Partition, RegisterValue};
use std::path::Path;
use std::sync::Arc;

#[cfg(doc)]
use super::VmConfig;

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

/// [`hypervkit_boot::multiboot_layout::prepare`], then the entry registers.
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

fn ioapic_base() -> Result<u32, MultibootBootError> {
    u32::try_from(crate::chipset_host::IOAPIC_BASE)
        .map_err(|_| MultibootBootError::SmpTables(SmpError::BadApicBase))
}

/// [`hypervkit_boot::multiboot_layout::smp_plan`] with the chipset's I/O APIC base: the chipset wires ISA interrupt n to
/// pin n.
///
/// # Errors
///
/// As [`hypervkit_boot::multiboot_layout::smp_plan`].
pub fn smp_plan(cpus: u8) -> Result<(SmpParams, Layout), MultibootBootError> {
    pure::smp_plan(cpus, ioapic_base()?)
}

/// [`prepare`], and when `smp_cpus` is `Some(n)` also the processor-discovery tables for `n` processors
/// ([`hypervkit_boot::multiboot_layout::prepare_with_smp`]).
///
/// # Errors
///
/// As [`prepare`], and the `Smp*` variants of [`MultibootBootError`].
pub fn prepare_with_smp<M: BootMemory + ?Sized>(
    boot: &MultibootBoot,
    mem: &mut M,
    smp_cpus: Option<u8>,
) -> Result<Prepared, MultibootBootError> {
    let smp = match smp_cpus {
        Some(cpus) => Some(pure::Smp {
            cpus,
            ioapic_base: ioapic_base()?,
        }),
        None => None,
    };
    let loaded = pure::prepare_with_smp(boot, mem, smp)?;
    let entry = entry32(&loaded.entry, loaded.gdt_base).map_err(MultibootBootError::Entry)?;
    Ok(Prepared {
        entry,
        report: loaded.report,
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

/// A CD-ROM factory over the image at `path`, on the read-only file backend: the same path policy as the disks, opened
/// read-only, never written, the path not kept and not in the error. The image must be a whole number of 512-byte
/// sectors. Every CD-ROM the factory makes shares the one open handle.
///
/// # Errors
///
/// [`super::WindowsDiskError`].
pub fn ide_cdrom_factory_from_file(
    path: &Path,
) -> Result<crate::chipset_host::IdeFactory, super::WindowsDiskError> {
    let image = ReadOnlyFile::open(path)?;
    Ok(crate::chipset_host::IdeFactory::new(move || {
        crate::chipset_host::IdeBackend::new(image.clone())
    }))
}

/// Makes what was written to a disk of [`ide_factory_from_file_writable`] stable. It holds the same open file.
#[derive(Clone, Debug)]
pub struct IdeFlush(ReadWriteFile);

impl IdeFlush {
    /// Flushes the host file. Nothing flushes on drop, and a guest may never ask (with `AtaCompat::Strict` FLUSH CACHE
    /// is aborted), so whoever ran the guest calls this when the run has ended.
    ///
    /// # Errors
    ///
    /// The backend's [`BlkError`].
    pub fn flush(&mut self) -> Result<(), BlkError> {
        self.0.flush()
    }
}

/// An IDE disk factory over the file at `path` whose writes **change the file** ([`ReadWriteFile`]: the path policy of
/// the read-only disk, never created, truncated or grown), and the handle that flushes it. Every disk the factory makes
/// shares the one open file.
///
/// # Errors
///
/// [`super::WindowsDiskError`].
pub fn ide_factory_from_file_writable(
    path: &Path,
) -> Result<(crate::chipset_host::IdeFactory, IdeFlush), super::WindowsDiskError> {
    let file = ReadWriteFile::open(path)?;
    let flush = IdeFlush(file.clone());
    let factory = crate::chipset_host::IdeFactory::new(move || {
        crate::chipset_host::IdeBackend::new(file.clone())
    });
    Ok((factory, flush))
}

/// The disk of [`ide_factory_from_file`], writable: writes are kept in at most `cap_sectors` sectors of memory
/// ([`OverlayBackend`]) and the file is still only read. Every disk the factory makes starts from the file again and
/// reports into the returned counters.
///
/// # Errors
///
/// [`super::WindowsDiskError`].
pub fn ide_factory_from_file_with_overlay(
    path: &Path,
    cap_sectors: u64,
) -> Result<(crate::chipset_host::IdeFactory, Arc<OverlayCounters>), super::WindowsDiskError> {
    let disk = super::WindowsDisk::from_file(path)?;
    let counters = Arc::new(OverlayCounters::default());
    let shared = counters.clone();
    let factory = crate::chipset_host::IdeFactory::new(move || {
        crate::chipset_host::IdeBackend::new(OverlayBackend::new(
            Boxed(disk.backend()),
            cap_sectors,
            shared.clone(),
        ))
    });
    Ok((factory, counters))
}

#[cfg(test)]
mod tests;
