//! A boot plan: where each part of the guest goes in memory, and the CPU state to start it in.
//!
//! Sources, read 2026-12-17 from the files the owner approved fetching (kernel.org, tag `v6.6`, the same series as the host's
//! 6.6.87.2 kernel): `Documentation/arch/x86/boot.rst` (the 64-bit boot protocol: entry at the load address plus 0x200, CPU
//! in 64-bit mode with paging, the kernel, zero page and command line identity mapped, a GDT with `__BOOT_CS` 0x10 and
//! `__BOOT_DS` 0x18 as 4 GiB flat segments, interrupts off, `%rsi` the zero page; header fields `type_of_loader` 0x210,
//! `ramdisk_image` 0x218, `ramdisk_size` 0x21c, `cmd_line_ptr` 0x228), `arch/x86/include/uapi/asm/bootparam.h` (`struct
//! boot_params`: `acpi_rsdp_addr` 0x070, `e820_entries` 0x1e8, header at 0x1f1, `e820_table` 0x2d0 of 20-byte packed
//! entries, at most 128) and `arch/x86/include/asm/e820/types.h` (RAM 1, reserved 2, ACPI 3). Those copies live outside the
//! repository (the scratchpad); this module is checked against them by its tests, not against a running kernel.
//!
//! Nothing here has booted a kernel. The descriptor and page-table encodings are the architecture's, written from the
//! x86-64 manuals' layouts (a long-mode code descriptor `0x00AF9A000000FFFF`, a flat data descriptor
//! `0x00CF92000000FFFF`, present+writable entries `0x3`, and the 2 MiB page bit `0x80`); the manuals are not in the local
//! sources, so those constants are unverified until a guest runs on them.

// Offsets and sizes here are small constants and a bounded memory size, never near the width of a pointer.
#![allow(clippy::cast_possible_truncation)]

use crate::acpi;
use crate::setup::SetupHeader;

/// 4 KiB.
const PAGE: u64 = 0x1000;
const ZERO_PAGE: u64 = 0x7000;
const COMMAND_LINE: u64 = 0x8000;
const COMMAND_LINE_MAX: usize = 0x800;
const GDT: u64 = 0x9000;
const PML4: u64 = 0xA000;
const PDPT: u64 = 0xB000;
/// First of four page-directory pages (one per GiB), `0xC000` to `0xFFFF`.
const PD: u64 = 0xC000;
const ACPI_BASE: u64 = 0xE0000;
const E820_RAM: u32 = 1;
const E820_RESERVED: u32 = 2;
const E820_ACPI: u32 = 3;

/// `__BOOT_CS`.
pub const BOOT_CS: u16 = 0x10;
/// `__BOOT_DS`.
pub const BOOT_DS: u16 = 0x18;

/// Why a plan could not be made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootError {
    /// The image is not a bzImage this code can read.
    Setup(crate::setup::SetupError),
    /// The kernel needs 64-bit entry, which `xloadflags` bit 0 must say it has.
    NoSixtyFourBitEntry,
    /// The command line is longer than the room reserved for it.
    CommandLineTooLong,
    /// The kernel, its init area and the initramfs do not fit in the memory given.
    OutOfMemory,
    /// The PCI host bridge description was refused.
    Pci(acpi::PciError),
    /// The I/O APIC description was refused.
    Chipset(acpi::ChipsetError),
}

impl From<acpi::BuildError> for BootError {
    fn from(error: acpi::BuildError) -> Self {
        match error {
            acpi::BuildError::Pci(e) => Self::Pci(e),
            acpi::BuildError::Chipset(e) => Self::Chipset(e),
        }
    }
}

/// A run of bytes to copy to a guest-physical address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Segment {
    /// Guest-physical address.
    pub gpa: u64,
    /// The bytes.
    pub bytes: Vec<u8>,
}

/// The CPU state the 64-bit boot protocol asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EntryState {
    /// Instruction pointer: load address plus 0x200.
    pub rip: u64,
    /// `%rsi`: guest-physical address of the zero page.
    pub rsi: u64,
    /// `CR0`: protection, extension type, paging.
    pub cr0: u64,
    /// `CR3`: the PML4.
    pub cr3: u64,
    /// `CR4`: physical address extension.
    pub cr4: u64,
    /// `EFER`: long mode enabled and active.
    pub efer: u64,
    /// GDT base.
    pub gdt_base: u64,
    /// GDT limit (size minus one).
    pub gdt_limit: u16,
}

/// Everything needed to start the guest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootPlan {
    /// Memory to fill before the first instruction.
    pub segments: Vec<Segment>,
    /// The state to start in.
    pub entry: EntryState,
    /// Guest-physical address and bytes of the ACPI tables' RSDP.
    pub rsdp: u64,
}

fn put(page: &mut [u8], at: usize, bytes: &[u8]) {
    page[at..at + bytes.len()].copy_from_slice(bytes);
}

fn gdt() -> Vec<u8> {
    let mut table = vec![0u8; 0x20];
    // Selector 0x10: 64-bit code, present, readable (0x00AF9A000000FFFF). Selector 0x18: flat data, writable
    // (0x00CF92000000FFFF). Entries 0 and 1 stay null.
    table[0x10..0x18].copy_from_slice(&0x00AF_9A00_0000_FFFFu64.to_le_bytes());
    table[0x18..0x20].copy_from_slice(&0x00CF_9200_0000_FFFFu64.to_le_bytes());
    table
}

/// Page tables that identity-map the first 4 GiB with 2 MiB pages, as one segment starting at `PML4`.
fn page_tables() -> Vec<u8> {
    let mut bytes = vec![0u8; 6 * PAGE as usize];
    let at = |page: u64| (page - PML4) as usize;
    put(&mut bytes, at(PML4), &(PDPT | 0x3).to_le_bytes());
    for gib in 0..4u64 {
        let pd = PD + gib * PAGE;
        put(
            &mut bytes,
            at(PDPT) + 8 * gib as usize,
            &(pd | 0x3).to_le_bytes(),
        );
        for slot in 0..512u64 {
            let address = (gib << 30) | (slot << 21);
            put(
                &mut bytes,
                at(pd) + 8 * slot as usize,
                &(address | 0x83).to_le_bytes(),
            );
        }
    }
    bytes
}

/// Plans the memory and CPU state for a 64-bit boot of `kernel` with `initrd` and `command_line` in `ram` bytes of memory
/// (starting at guest-physical 0) and `cpus` processors.
///
/// # Errors
///
/// [`BootError`] when the kernel cannot be read, has no 64-bit entry, the command line is too long, or memory is too small.
pub fn plan(
    kernel: &[u8],
    initrd: &[u8],
    command_line: &str,
    ram: u64,
    cpus: u8,
) -> Result<BootPlan, BootError> {
    plan_inner(kernel, initrd, command_line, ram, cpus, None, None, None)
}

/// Like [`plan`], and when `pci` is given the ACPI tables declare a PCI host bridge (and an MCFG table if asked); see
/// [`acpi::build_with_pci`]. The window addresses are the caller's and are not added to the e820 map: they must lie outside
/// RAM.
///
/// # Errors
///
/// [`BootError`] as for [`plan`], plus [`BootError::Pci`] for a bridge description that is refused, and
/// [`BootError::OutOfMemory`] when the tables no longer fit the 128 KiB ACPI region below 1 MiB.
pub fn plan_with_pci(
    kernel: &[u8],
    initrd: &[u8],
    command_line: &str,
    ram: u64,
    cpus: u8,
    pci: Option<acpi::PciBridge>,
) -> Result<BootPlan, BootError> {
    plan_inner(kernel, initrd, command_line, ram, cpus, pci, None, None)
}

/// Like [`plan_with_pci`], and when `pm` is given the ACPI tables describe PM1a power-management registers and an `_S5_`
/// object so that the guest can power off with a port write; see [`acpi::build_with_pm`].
///
/// # Errors
///
/// [`BootError`] as for [`plan_with_pci`].
pub fn plan_with_pm(
    kernel: &[u8],
    initrd: &[u8],
    command_line: &str,
    ram: u64,
    cpus: u8,
    pci: Option<acpi::PciBridge>,
    pm: Option<acpi::PowerManagement>,
) -> Result<BootPlan, BootError> {
    plan_inner(kernel, initrd, command_line, ram, cpus, pci, pm, None)
}

/// Like [`plan_with_pm`], and when `chipset` is given the MADT carries an I/O APIC structure and the listed interrupt source
/// overrides; see [`acpi::build_with_chipset`]. With `None` the plan equals [`plan_with_pm`]'s.
///
/// # Errors
///
/// [`BootError`] as for [`plan_with_pm`], plus [`BootError::Chipset`] for a refused I/O APIC description.
#[allow(clippy::too_many_arguments)]
pub fn plan_with_chipset(
    kernel: &[u8],
    initrd: &[u8],
    command_line: &str,
    ram: u64,
    cpus: u8,
    pci: Option<acpi::PciBridge>,
    pm: Option<acpi::PowerManagement>,
    chipset: Option<&acpi::Chipset>,
) -> Result<BootPlan, BootError> {
    plan_inner(kernel, initrd, command_line, ram, cpus, pci, pm, chipset)
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn plan_inner(
    kernel: &[u8],
    initrd: &[u8],
    command_line: &str,
    ram: u64,
    cpus: u8,
    pci: Option<acpi::PciBridge>,
    pm: Option<acpi::PowerManagement>,
    chipset: Option<&acpi::Chipset>,
) -> Result<BootPlan, BootError> {
    let header = SetupHeader::parse(kernel).map_err(BootError::Setup)?;
    if header.xloadflags & 1 == 0 {
        return Err(BootError::NoSixtyFourBitEntry);
    }
    if command_line.len() >= COMMAND_LINE_MAX {
        return Err(BootError::CommandLineTooLong);
    }
    // The setup header is copied up to `0x202 + kernel[0x201]`; an image that claims a header longer than itself is
    // truncated, not something to slice past the end of.
    let header_end = 0x202 + usize::from(kernel[0x201]);
    if kernel.len() < header_end {
        return Err(BootError::Setup(crate::setup::SetupError::TooShort));
    }
    let protected = &kernel[header.protected_mode_offset().min(kernel.len())..];
    let load = header.pref_address;
    // Every address below comes from the image or the caller; none of it may wrap.
    let initrd_at = load
        .checked_add(u64::from(header.init_size).max(protected.len() as u64))
        .and_then(|kernel_end| kernel_end.checked_next_multiple_of(0x20_0000));
    let initrd_end = initrd_at.and_then(|at| at.checked_add(initrd.len() as u64));
    let (Some(initrd_at), Some(initrd_end)) = (initrd_at, initrd_end) else {
        return Err(BootError::OutOfMemory);
    };
    // The memory map below starts RAM at 1 MiB, so a guest with less has no map to describe.
    // A kernel loaded below 1 MiB would land on the zero page, command line, GDT, page tables or ACPI tables.
    if load < 0x10_0000 || initrd_end > ram || !(0x10_0000..=4 << 30).contains(&ram) {
        return Err(BootError::OutOfMemory);
    }

    let tables = acpi::build_with_chipset(ACPI_BASE, cpus, pci, pm, chipset)?;
    let acpi_len = (tables.bytes.len() as u64).div_ceil(PAGE) * PAGE;
    if acpi_len > 0x10_0000 - ACPI_BASE {
        return Err(BootError::OutOfMemory);
    }

    // The zero page: the setup header copied from the image (0x1f1 up to 0x202 plus the byte at 0x201), then the fields the
    // loader writes.
    let mut zero = vec![0u8; PAGE as usize];
    zero[0x1f1..header_end].copy_from_slice(&kernel[0x1f1..header_end]);
    zero[0x210] = 0xFF; // type_of_loader: undefined
    // The setup header has 32-bit fields for both; a value that does not fit is a refusal, not a truncation.
    let initrd_at_32 = u32::try_from(initrd_at).map_err(|_| BootError::OutOfMemory)?;
    let initrd_len_32 = u32::try_from(initrd.len()).map_err(|_| BootError::OutOfMemory)?;
    put(&mut zero, 0x218, &initrd_at_32.to_le_bytes());
    put(&mut zero, 0x21c, &initrd_len_32.to_le_bytes());
    put(&mut zero, 0x228, &(COMMAND_LINE as u32).to_le_bytes());
    put(&mut zero, 0x70, &tables.rsdp.to_le_bytes());
    let map = [
        (0x1000u64, 0x9F000 - 0x1000, E820_RAM),
        (0xA0000, ACPI_BASE - 0xA0000, E820_RESERVED),
        (ACPI_BASE, acpi_len, E820_ACPI),
        (
            ACPI_BASE + acpi_len,
            0x10_0000 - ACPI_BASE - acpi_len,
            E820_RESERVED,
        ),
        (0x10_0000, ram - 0x10_0000, E820_RAM),
    ];
    zero[0x1e8] = map.len() as u8;
    for (i, (addr, size, kind)) in map.iter().enumerate() {
        let at = 0x2d0 + 20 * i;
        put(&mut zero, at, &addr.to_le_bytes());
        put(&mut zero, at + 8, &size.to_le_bytes());
        put(&mut zero, at + 16, &kind.to_le_bytes());
    }

    let mut line = command_line.as_bytes().to_vec();
    line.push(0);
    let segments = vec![
        Segment {
            gpa: ZERO_PAGE,
            bytes: zero,
        },
        Segment {
            gpa: COMMAND_LINE,
            bytes: line,
        },
        Segment {
            gpa: GDT,
            bytes: gdt(),
        },
        Segment {
            gpa: PML4,
            bytes: page_tables(),
        },
        Segment {
            gpa: tables.base,
            bytes: tables.bytes,
        },
        Segment {
            gpa: load,
            bytes: protected.to_vec(),
        },
        Segment {
            gpa: initrd_at,
            bytes: initrd.to_vec(),
        },
    ];
    Ok(BootPlan {
        segments,
        entry: EntryState {
            rip: load + 0x200,
            rsi: ZERO_PAGE,
            cr0: 0x8000_0011,
            cr3: PML4,
            cr4: 0x20,
            efer: 0x500,
            gdt_base: GDT,
            gdt_limit: 0x1f,
        },
        rsdp: tables.rsdp,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const RAM: u64 = 256 << 20;

    /// A fake image carrying the header values observed in the host kernel, with a recognisable protected-mode image.
    fn kernel() -> Vec<u8> {
        let mut image = vec![0u8; 0x4000 + 0x400];
        image[0x1f1] = 31;
        image[0x201] = 0x6a; // jump byte: header end = 0x202 + 0x6a
        image[0x202..0x206].copy_from_slice(b"HdrS");
        image[0x206..0x208].copy_from_slice(&0x020fu16.to_le_bytes());
        image[0x211] = 0x01;
        image[0x236..0x238].copy_from_slice(&0x003bu16.to_le_bytes());
        image[0x248..0x24c].copy_from_slice(&0x2ccu32.to_le_bytes());
        image[0x24c..0x250].copy_from_slice(&0x0000_0100u32.to_le_bytes());
        image[0x258..0x260].copy_from_slice(&0x0100_0000u64.to_le_bytes());
        image[0x260..0x264].copy_from_slice(&0x03bd_b000u32.to_le_bytes());
        image[0x264..0x268].copy_from_slice(&0x00f1_378bu32.to_le_bytes());
        image[0x4000] = 0xAB;
        image
    }

    fn word32(bytes: &[u8], at: usize) -> u32 {
        u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())
    }

    fn word64(bytes: &[u8], at: usize) -> u64 {
        u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap())
    }

    fn segment(plan: &BootPlan, gpa: u64) -> &Segment {
        plan.segments.iter().find(|s| s.gpa == gpa).unwrap()
    }

    #[test]
    fn the_entry_state_is_the_documented_sixty_four_bit_one() {
        let plan = plan(&kernel(), &[1, 2, 3], "console=ttyS0", RAM, 2).unwrap();
        assert_eq!(plan.entry.rip, 0x0100_0200);
        assert_eq!(plan.entry.rsi, ZERO_PAGE);
        assert_eq!(plan.entry.cr3, PML4);
        assert_eq!(
            plan.entry.cr0 & 0x8000_0001,
            0x8000_0001,
            "paging and protection"
        );
        assert_eq!(
            plan.entry.efer & 0x500,
            0x500,
            "long mode enabled and active"
        );
    }

    #[test]
    fn an_initramfs_address_that_does_not_fit_32_bits_is_refused_not_truncated() {
        // A kernel whose init area ends at 4 GiB puts an empty initramfs at 4 GiB, which `initrd_end <= ram` accepts and
        // which `as u32` would write to the zero page as 0.
        let mut image = kernel();
        image[0x258..0x260].copy_from_slice(&0xFFE0_0000u64.to_le_bytes());
        image[0x260..0x264].copy_from_slice(&0x1000u32.to_le_bytes());
        let error = plan(&image, &[], "", 4 << 30, 1).unwrap_err();
        assert_eq!(error, BootError::OutOfMemory);
    }

    #[test]
    fn the_gdt_has_flat_boot_segments_at_0x10_and_0x18() {
        let plan = plan(&kernel(), &[], "", RAM, 1).unwrap();
        let gdt = &segment(&plan, GDT).bytes;
        assert_eq!(usize::from(BOOT_CS), 0x10);
        assert_eq!(usize::from(BOOT_DS), 0x18);
        assert_eq!(word64(gdt, 0x10), 0x00AF_9A00_0000_FFFF);
        assert_eq!(word64(gdt, 0x18), 0x00CF_9200_0000_FFFF);
        assert_eq!(plan.entry.gdt_limit, 0x1f);
    }

    #[test]
    fn the_page_tables_identity_map_four_gib() {
        let plan = plan(&kernel(), &[], "", RAM, 1).unwrap();
        let tables = &segment(&plan, PML4).bytes;
        let entry = |page: u64, index: usize| word64(tables, (page - PML4) as usize + 8 * index);
        assert_eq!(entry(PML4, 0), PDPT | 3);
        for gib in 0..4u64 {
            assert_eq!(entry(PDPT, gib as usize), (PD + gib * PAGE) | 3);
        }
        // An address near the kernel, and one in the last gibibyte.
        assert_eq!(entry(PD, 8), (8 << 21) | 0x83);
        assert_eq!(entry(PD + 3 * PAGE, 511), (3 << 30 | 511 << 21) | 0x83);
        assert_eq!(entry(PML4, 1), 0);
    }

    #[test]
    fn the_zero_page_carries_the_loader_fields_and_the_memory_map() {
        let initrd = vec![9u8; 5000];
        let plan = plan(&kernel(), &initrd, "console=ttyS0 earlyprintk", RAM, 1).unwrap();
        let zero = &segment(&plan, ZERO_PAGE).bytes;
        assert_eq!(zero.len(), 4096);
        assert_eq!(
            &zero[0x202..0x206],
            b"HdrS",
            "the setup header was copied in"
        );
        assert_eq!(zero[0x210], 0xFF);
        assert_eq!(word32(zero, 0x228), COMMAND_LINE as u32);
        assert_eq!(word32(zero, 0x21c), 5000);
        let initrd_at = u64::from(word32(zero, 0x218));
        assert_eq!(initrd_at % 0x20_0000, 0);
        assert!(initrd_at >= 0x0100_0000 + 0x03bd_b000);
        assert_eq!(segment(&plan, initrd_at).bytes.len(), 5000);
        assert_eq!(word64(zero, 0x70), plan.rsdp);
        assert_eq!(zero[0x1e8], 5);
        // The last entry is the RAM above 1 MiB; the third is the ACPI region.
        let e820 = |i: usize| {
            (
                word64(zero, 0x2d0 + 20 * i),
                word64(zero, 0x2d0 + 20 * i + 8),
                word32(zero, 0x2d0 + 20 * i + 16),
            )
        };
        assert_eq!(e820(4), (0x10_0000, RAM - 0x10_0000, 1));
        assert_eq!(e820(2).0, ACPI_BASE);
        assert_eq!(e820(2).2, 3);
        assert_eq!(e820(0).2, 1);
    }

    #[test]
    fn the_kernel_and_command_line_land_where_the_header_points() {
        let plan = plan(&kernel(), &[], "quiet", RAM, 1).unwrap();
        let load = segment(&plan, 0x0100_0000);
        assert_eq!(
            load.bytes[0], 0xAB,
            "the protected-mode image starts after the setup sectors"
        );
        assert_eq!(segment(&plan, COMMAND_LINE).bytes, b"quiet\0");
    }

    #[test]
    fn no_two_segments_overlap_and_all_fit_in_memory() {
        let plan = plan(&kernel(), &vec![7u8; 70_000], "x", RAM, 4).unwrap();
        let mut spans: Vec<(u64, u64)> = plan
            .segments
            .iter()
            .map(|s| (s.gpa, s.gpa + s.bytes.len() as u64))
            .collect();
        spans.sort_unstable();
        for pair in spans.windows(2) {
            assert!(pair[0].1 <= pair[1].0, "{pair:?} overlap");
        }
        assert!(spans.last().unwrap().1 <= RAM);
    }

    #[test]
    fn refuses_what_it_cannot_boot() {
        assert_eq!(
            plan(&[0; 8], &[], "", RAM, 1),
            Err(BootError::Setup(crate::setup::SetupError::TooShort))
        );
        let mut no64 = kernel();
        no64[0x236] = 0;
        assert_eq!(
            plan(&no64, &[], "", RAM, 1),
            Err(BootError::NoSixtyFourBitEntry)
        );
        assert_eq!(
            plan(&kernel(), &[], &"a".repeat(0x800), RAM, 1),
            Err(BootError::CommandLineTooLong)
        );
        assert_eq!(
            plan(&kernel(), &[], "", 32 << 20, 1),
            Err(BootError::OutOfMemory)
        );
    }

    fn bridge() -> acpi::PciBridge {
        acpi::PciBridge::new(acpi::PciWindows {
            mem32: (0xC000_0000, 0x1000_0000),
            mem64: Some((0x40_0000_0000, 0x10_0000_0000)),
        })
        .with_mcfg(0xB000_0000)
    }

    #[test]
    fn plan_with_no_bridge_equals_plan() {
        assert_eq!(
            plan_with_pci(&kernel(), &[1, 2, 3], "x", RAM, 2, None),
            plan(&kernel(), &[1, 2, 3], "x", RAM, 2)
        );
    }

    #[test]
    fn a_bridge_grows_the_acpi_region_but_it_still_fits_below_one_mib() {
        let base = plan(&kernel(), &[], "", RAM, 2).unwrap();
        let with = plan_with_pci(&kernel(), &[], "", RAM, 2, Some(bridge())).unwrap();
        let tables = segment(&with, ACPI_BASE);
        assert!(tables.bytes.len() > segment(&base, ACPI_BASE).bytes.len());
        // The e820 ACPI entry covers the whole table segment and the next entry still starts at or below 1 MiB.
        let zero = &segment(&with, ZERO_PAGE).bytes;
        let entry = |i: usize| {
            (
                word64(zero, 0x2d0 + 20 * i),
                word64(zero, 0x2d0 + 20 * i + 8),
                word32(zero, 0x2d0 + 20 * i + 16),
            )
        };
        let acpi = entry(2);
        assert_eq!((acpi.0, acpi.2), (ACPI_BASE, 3));
        assert!(acpi.1 >= tables.bytes.len() as u64);
        assert_eq!(
            acpi.0 + acpi.1,
            entry(3).0,
            "the reserved gap follows without a hole"
        );
        assert_eq!(entry(3).0 + entry(3).1, 0x10_0000);
        assert_eq!(entry(4).0, 0x10_0000);
        // The RSDP and the segment are where the zero page says.
        assert_eq!(word64(zero, 0x70), with.rsdp);
        assert_eq!(&tables.bytes[..8], b"RSD PTR ");
        // No other segment overlaps.
        let mut spans: Vec<(u64, u64)> = with
            .segments
            .iter()
            .map(|s| (s.gpa, s.gpa + s.bytes.len() as u64))
            .collect();
        spans.sort_unstable();
        for pair in spans.windows(2) {
            assert!(pair[0].1 <= pair[1].0, "{pair:?} overlap");
        }
    }

    #[test]
    fn a_refused_bridge_is_a_boot_error() {
        let mut b = bridge();
        b.bus_range = (5, 1);
        assert_eq!(
            plan_with_pci(&kernel(), &[], "", RAM, 1, Some(b)),
            Err(BootError::Pci(acpi::PciError::BusRange))
        );
    }
}
