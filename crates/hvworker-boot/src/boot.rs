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
    fn e820_entry(zero: &[u8], i: usize) -> (u64, u64, u32) {
        (
            word64(zero, 0x2d0 + 20 * i),
            word64(zero, 0x2d0 + 20 * i + 8),
            word32(zero, 0x2d0 + 20 * i + 16),
        )
    }

    fn framebuffer_plan(fb: FbConfig, ram: u64) -> Result<BootPlan, BootError> {
        plan_with_framebuffer(
            &kernel(),
            &[1, 2, 3],
            "x",
            ram,
            1,
            None,
            None,
            None,
            Some(fb),
        )
    }

    #[test]
    fn framebuffer_caps_are_accepted_at_the_cap_and_refused_one_past_it() {
        assert!(FbConfig::new(FB_MAX_WIDTH, FB_MAX_HEIGHT).is_ok());
        assert!(FbConfig::new(FB_MIN_DIMENSION, FB_MIN_DIMENSION).is_ok());
        for (w, h) in [
            (FB_MAX_WIDTH + 1, 768),
            (1024, FB_MAX_HEIGHT + 1),
            (FB_MIN_DIMENSION - 1, 768),
            (1024, FB_MIN_DIMENSION - 1),
            (0, 0),
            (u32::MAX, u32::MAX),
        ] {
            assert_eq!(
                FbConfig::new(w, h),
                Err(FbError::Dimensions {
                    width: w,
                    height: h
                })
            );
        }
        let biggest = FbConfig::new(FB_MAX_WIDTH, FB_MAX_HEIGHT).unwrap();
        assert_eq!(biggest.size(), 9_216_000);
        assert!(biggest.reserved() <= FB_MAX_BYTES);
        assert_eq!(biggest.reserved() % PAGE, 0);
    }

    #[test]
    fn the_screen_info_bytes_are_exactly_the_efi_framebuffer_description() {
        let fb = FbConfig::new(1024, 768).unwrap();
        assert_eq!(
            (fb.stride(), fb.size(), fb.reserved()),
            (4096, 3 << 20, 3 << 20)
        );
        let plan = framebuffer_plan(fb, RAM).unwrap();
        let zero = &segment(&plan, ZERO_PAGE).bytes;
        let base = RAM - (3 << 20);
        let mut want = [0u8; 64];
        want[0x0f] = 0x70;
        want[0x12..0x14].copy_from_slice(&1024u16.to_le_bytes());
        want[0x14..0x16].copy_from_slice(&768u16.to_le_bytes());
        want[0x16..0x18].copy_from_slice(&32u16.to_le_bytes());
        want[0x18..0x1c].copy_from_slice(&(base as u32).to_le_bytes());
        want[0x1c..0x20].copy_from_slice(&(3u32 << 20).to_le_bytes());
        want[0x24..0x26].copy_from_slice(&4096u16.to_le_bytes());
        want[0x26..0x2e].copy_from_slice(&[8, 16, 8, 8, 8, 0, 8, 24]);
        want[0x32..0x34].copy_from_slice(&1u16.to_le_bytes());
        assert_eq!(&zero[..64], &want[..]);
        // The 64-bit-base capability and the high base word stay zero.
        assert_eq!(&zero[0x36..0x3e], &[0u8; 8]);
        // The setup header and the loader fields are still where they were.
        assert_eq!(&zero[0x202..0x206], b"HdrS");
        assert_eq!(word32(zero, 0x21c), 3);
    }

    #[test]
    fn the_framebuffer_is_reserved_in_e820_and_the_ram_entry_ends_where_it_starts() {
        let fb = FbConfig::new(1024, 768).unwrap();
        let plan = framebuffer_plan(fb, RAM).unwrap();
        let zero = &segment(&plan, ZERO_PAGE).bytes;
        let without =
            plan_with_framebuffer(&kernel(), &[1, 2, 3], "x", RAM, 1, None, None, None, None)
                .unwrap();
        let without_zero = &segment(&without, ZERO_PAGE).bytes;
        assert_eq!(zero[0x1e8], 6);
        assert_eq!(without_zero[0x1e8], 5);
        let base = RAM - fb.reserved();
        assert_eq!(e820_entry(zero, 4), (0x10_0000, base - 0x10_0000, 1));
        assert_eq!(e820_entry(zero, 5), (base, fb.reserved(), 2));
        // Entries 0 to 3 are the same as without a framebuffer, and so is every other segment.
        for i in 0..4 {
            assert_eq!(e820_entry(zero, i), e820_entry(without_zero, i));
        }
        assert_eq!(plan.segments.len(), without.segments.len());
        // Nothing the plan loads reaches the reserved region.
        for seg in &plan.segments {
            assert!(seg.gpa + seg.bytes.len() as u64 <= base, "{:#x}", seg.gpa);
        }
        // Without a framebuffer the screen_info block is all zero, the "no video" state.
        assert_eq!(&without_zero[..64], &[0u8; 64][..]);
        assert_eq!(
            without,
            plan_with_chipset(&kernel(), &[1, 2, 3], "x", RAM, 1, None, None, None).unwrap()
        );
    }

    #[test]
    fn a_framebuffer_that_leaves_no_room_for_the_guest_is_refused() {
        let fb = FbConfig::new(1024, 768).unwrap();
        // 3 MiB of framebuffer needs more than 4 MiB of RAM to leave the 1 MiB below it.
        assert_eq!(fb.base_in(4 << 20), Some(0x10_0000));
        assert_eq!(fb.base_in((4 << 20) - 1), None);
        assert_eq!(fb.base_in(2 << 20), None);
        assert_eq!(fb.base_in(0), None);
        // The kernel and the initramfs end below the reservation or the plan is refused: with 36 MiB the framebuffer starts
        // at 33 MiB and the initramfs, at 0x0200_0000 plus its length, would cross it.
        let big = FbConfig::new(1920, 1200).unwrap();
        assert_eq!(
            plan_with_framebuffer(
                &kernel(),
                &vec![0u8; 3 << 20],
                "",
                36 << 20,
                1,
                None,
                None,
                None,
                Some(fb)
            ),
            Err(BootError::OutOfMemory)
        );
        assert_eq!(framebuffer_plan(big, 40 << 20), Err(BootError::OutOfMemory));
        assert!(framebuffer_plan(big, RAM).is_ok());
    }
}
