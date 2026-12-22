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

/// Widest framebuffer, in pixels (the host's choice, `docs/graphics-plan.md` section 6).
pub const FB_MAX_WIDTH: u32 = 1920;
/// Tallest framebuffer, in pixels (the host's choice, `docs/graphics-plan.md` section 6).
pub const FB_MAX_HEIGHT: u32 = 1200;
/// Narrowest and shortest framebuffer, in pixels (the host's choice: below this the console has no room for a line).
pub const FB_MIN_DIMENSION: u32 = 64;
/// Bytes per pixel: 32 bits per pixel only (blue in the low byte, then green, then red, then an unused byte).
pub const FB_BYTES_PER_PIXEL: u32 = 4;
/// Most framebuffer bytes the host reserves (the host's choice; 1920 x 1200 x 4 = 9,216,000 fits).
pub const FB_MAX_BYTES: u64 = 16 << 20;
/// `screen_info.orig_video_isVGA` for the EFI framebuffer (`VIDEO_TYPE_EFI`): read as `cmp al, 0x70` in the WSL kernel image's
/// `sysfb_init` and `efifb_probe` (`docs/graphics-plan.md`, "Milestone 1 result").
pub const VIDEO_TYPE_EFI: u8 = 0x70;

/// Why a framebuffer size was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FbError {
    /// A dimension is outside [`FB_MIN_DIMENSION`] to [`FB_MAX_WIDTH`] or [`FB_MAX_HEIGHT`].
    Dimensions {
        /// The width asked for.
        width: u32,
        /// The height asked for.
        height: u32,
    },
}

impl std::fmt::Display for FbError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Dimensions { width, height } => write!(
                f,
                "framebuffer {width}x{height} is outside {FB_MIN_DIMENSION}x{FB_MIN_DIMENSION} to {FB_MAX_WIDTH}x{FB_MAX_HEIGHT}"
            ),
        }
    }
}

impl std::error::Error for FbError {}

/// A host-reserved linear framebuffer the guest finds through `screen_info`: 32 bits per pixel, no padding between rows. The
/// guest cannot change the mode, so every size here is the host's own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FbConfig {
    width: u32,
    height: u32,
}

impl FbConfig {
    /// A framebuffer of `width` x `height` pixels.
    ///
    /// # Errors
    ///
    /// [`FbError::Dimensions`] when either dimension is outside the caps.
    pub const fn new(width: u32, height: u32) -> Result<Self, FbError> {
        if width < FB_MIN_DIMENSION
            || height < FB_MIN_DIMENSION
            || width > FB_MAX_WIDTH
            || height > FB_MAX_HEIGHT
        {
            return Err(FbError::Dimensions { width, height });
        }
        Ok(Self { width, height })
    }

    /// Width in pixels.
    #[must_use]
    pub const fn width(&self) -> u32 {
        self.width
    }

    /// Height in pixels.
    #[must_use]
    pub const fn height(&self) -> u32 {
        self.height
    }

    /// Bytes from one row to the next.
    #[must_use]
    pub const fn stride(&self) -> u32 {
        self.width * FB_BYTES_PER_PIXEL
    }

    /// Bytes the guest may draw in (stride times height), at most [`FB_MAX_BYTES`].
    #[must_use]
    pub const fn size(&self) -> u64 {
        self.stride() as u64 * self.height as u64
    }

    /// Bytes reserved in the memory map: [`FbConfig::size`] rounded up to a page.
    #[must_use]
    pub const fn reserved(&self) -> u64 {
        self.size().next_multiple_of(PAGE)
    }

    /// Where the framebuffer sits in `ram` bytes of guest memory: the reserved bytes at the very top, so that the host can
    /// read it from the one memory block. `None` when `ram` is not larger than the reservation by at least 1 MiB.
    #[must_use]
    pub const fn base_in(&self, ram: u64) -> Option<u64> {
        match ram.checked_sub(self.reserved()) {
            Some(base) if base >= 0x10_0000 => Some(base),
            _ => None,
        }
    }

    /// The 64 bytes of `struct screen_info` (zero page offset 0x000) that make the guest's EFI framebuffer driver bind this
    /// framebuffer at `base`. Offsets are those of the WSL kernel image's own BTF (`docs/graphics-plan.md`, "Milestone 1
    /// result"): `orig_video_isVGA` 0x0f, `lfb_width` 0x12, `lfb_height` 0x14, `lfb_depth` 0x16, `lfb_base` 0x18,
    /// `lfb_size` 0x1c, `lfb_linelength` 0x24, the red, green, blue and reserved size and position bytes 0x26 to 0x2d,
    /// `pages` 0x32, `capabilities` 0x36, `ext_lfb_base` 0x3a.
    #[must_use]
    pub fn screen_info(&self, base: u64) -> [u8; 64] {
        let mut info = [0u8; 64];
        let mut put = |at: usize, bytes: &[u8]| info[at..at + bytes.len()].copy_from_slice(bytes);
        // The base is below 4 GiB (RAM is at most 4 GiB), so the 32-bit field is enough and the 64-bit capability stays off.
        let base_low = u32::try_from(base).unwrap_or(0);
        put(0x0f, &[VIDEO_TYPE_EFI]);
        put(0x12, &(self.width as u16).to_le_bytes());
        put(0x14, &(self.height as u16).to_le_bytes());
        put(0x16, &32u16.to_le_bytes());
        put(0x18, &base_low.to_le_bytes());
        put(0x1c, &(self.size() as u32).to_le_bytes());
        put(0x24, &(self.stride() as u16).to_le_bytes());
        // Blue in the low byte: red 8 bits at 16, green 8 at 8, blue 8 at 0, the unused byte 8 at 24.
        put(0x26, &[8, 16, 8, 8, 8, 0, 8, 24]);
        put(0x32, &1u16.to_le_bytes());
        info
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

/// Like [`plan_with_chipset`], and when `framebuffer` is given the top of RAM is reserved for it (a `RESERVED` e820 entry
/// and the RAM entry ending where it starts) and `screen_info` at zero page offset 0 describes it, so that the guest's
/// firmware-framebuffer driver draws into it. With `None` the plan equals [`plan_with_chipset`]'s.
///
/// # Errors
///
/// [`BootError`] as for [`plan_with_chipset`]; [`BootError::OutOfMemory`] also when the reservation leaves no room for the
/// kernel and initramfs below it.
#[allow(clippy::too_many_arguments)]
pub fn plan_with_framebuffer(
    kernel: &[u8],
    initrd: &[u8],
    command_line: &str,
    ram: u64,
    cpus: u8,
    pci: Option<acpi::PciBridge>,
    pm: Option<acpi::PowerManagement>,
    chipset: Option<&acpi::Chipset>,
    framebuffer: Option<FbConfig>,
) -> Result<BootPlan, BootError> {
    plan_core(
        kernel,
        initrd,
        command_line,
        ram,
        cpus,
        pci,
        pm,
        chipset,
        framebuffer,
    )
}

#[allow(clippy::too_many_arguments)]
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
    plan_core(
        kernel,
        initrd,
        command_line,
        ram,
        cpus,
        pci,
        pm,
        chipset,
        None,
    )
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn plan_core(
    kernel: &[u8],
    initrd: &[u8],
    command_line: &str,
    ram: u64,
    cpus: u8,
    pci: Option<acpi::PciBridge>,
    pm: Option<acpi::PowerManagement>,
    chipset: Option<&acpi::Chipset>,
    framebuffer: Option<FbConfig>,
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
    // The entry point is 0x200 past the load address. An image whose code and init area both end at or before it has
    // nothing there: `rip` would be outside the kernel, in the initramfs or past the end of RAM.
    if u64::from(header.init_size).max(protected.len() as u64) <= 0x200 {
        return Err(BootError::Setup(crate::setup::SetupError::TooShort));
    }
    // The framebuffer takes the top of RAM; the kernel and the initramfs must end below it.
    let fb_base = match framebuffer {
        None => None,
        Some(fb) => match fb.base_in(ram) {
            Some(base) if initrd_end <= base => Some((fb, base)),
            _ => return Err(BootError::OutOfMemory),
        },
    };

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
    let ram_top = fb_base.map_or(ram, |(_, base)| base);
    let mut map = vec![
        (0x1000u64, 0x9F000 - 0x1000, E820_RAM),
        (0xA0000, ACPI_BASE - 0xA0000, E820_RESERVED),
        (ACPI_BASE, acpi_len, E820_ACPI),
        (
            ACPI_BASE + acpi_len,
            0x10_0000 - ACPI_BASE - acpi_len,
            E820_RESERVED,
        ),
        (0x10_0000, ram_top - 0x10_0000, E820_RAM),
    ];
    if let Some((fb, base)) = fb_base {
        map.push((base, ram - base, E820_RESERVED));
        put(&mut zero, 0, &fb.screen_info(base));
    }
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
mod tests;
