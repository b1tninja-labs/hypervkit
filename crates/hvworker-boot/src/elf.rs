//! A bounds-checked ELF32 (little-endian, i386) `PT_LOAD` loader for a guest-memory buffer.
//!
//! Layouts: System V gABI ELF header (`primarysource` `elf` ref `gabi§4.eheader`; the 32-bit field order was also read
//! in `elf-tis-1-2§p56`, status superseded) and program header (`gabi§5.pheader`: `p_type`, `p_offset`, `p_vaddr`,
//! `p_paddr`, `p_filesz`, `p_memsz`, `p_flags`, `p_align`; a `PT_LOAD` is described by `p_filesz` and `p_memsz`, and the
//! `p_memsz > p_filesz` tail is zero-filled), read 2026-12-19. The gABI is a draft; the status is the catalogue's.
//!
//! The loader treats `p_paddr` as the guest-physical load address. Whether the kernel to be loaded (gnumach) is linked
//! so that `p_paddr` is the right address, and which entry it expects, is **unconfirmed** (`docs/hurd-plan.md` 3.2).
//!
//! The image is validated completely before the first byte is written, so a refusal leaves guest memory untouched.
//! Nothing here panics: every offset and size is checked arithmetic on `u64`.

use core::fmt;

/// The most program headers read (guest-image-chosen count; the host's choice).
pub const MAX_PHNUM: usize = 64;
/// The most bytes of memory the loadable segments may claim in total (the host's choice): 1 GiB.
pub const MAX_LOAD_BYTES: u64 = 1 << 30;
/// The size of an ELF32 header.
pub const EHDR_SIZE: usize = 52;
/// The size of an ELF32 program header.
pub const PHDR_SIZE: usize = 32;
/// `p_type` of a loadable segment (`gabi§5.pheader`).
pub const PT_LOAD: u32 = 1;
/// `e_type` of an executable file.
pub const ET_EXEC: u16 = 2;
/// `e_machine` of Intel 80386.
pub const EM_386: u16 = 3;

/// Why an image was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ElfError {
    /// The image ends before the ELF header does.
    TruncatedHeader,
    /// The first four bytes are not `0x7F 'E' 'L' 'F'`.
    BadMagic,
    /// `EI_CLASS` is not `ELFCLASS32`.
    NotClass32,
    /// `EI_DATA` is not `ELFDATA2LSB`.
    NotLittleEndian,
    /// `EI_VERSION` or `e_version` is not 1.
    BadVersion,
    /// `e_type` is not `ET_EXEC`.
    NotExecutable,
    /// `e_machine` is not `EM_386`.
    NotI386,
    /// `e_phentsize` is not 32.
    BadPhentsize(u16),
    /// `e_phnum` is zero or over [`MAX_PHNUM`].
    BadPhnum(u16),
    /// The program header table is not inside the image.
    PhdrTableOutsideImage,
    /// No `PT_LOAD` segment with a non-zero size.
    NoLoadSegments,
    /// A segment has `p_filesz > p_memsz`.
    FileSizeExceedsMemSize {
        /// Index of the program header.
        index: usize,
    },
    /// A segment's file bytes are not inside the image.
    SegmentOutsideImage {
        /// Index of the program header.
        index: usize,
    },
    /// A segment does not fit inside guest memory (or its end overflows).
    SegmentOutsideMemory {
        /// Index of the program header.
        index: usize,
    },
    /// `p_align` is not 0, 1 or a power of two, or `p_paddr` and `p_offset` differ modulo it.
    Misaligned {
        /// Index of the program header.
        index: usize,
    },
    /// Two loadable segments overlap in guest memory.
    Overlap {
        /// Index of the first program header.
        a: usize,
        /// Index of the second program header.
        b: usize,
    },
    /// The loadable segments claim more than [`MAX_LOAD_BYTES`] together.
    TooLarge,
    /// The memory refused a write it had said it could take (a broken [`GuestMemory`]).
    MemoryRefused,
}

impl fmt::Display for ElfError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "elf image refused: {self:?}")
    }
}

impl std::error::Error for ElfError {}

/// Guest physical memory as the loader sees it. Addresses are guest-physical, from 0.
pub trait GuestMemory {
    /// The number of bytes of RAM, from address 0.
    fn size(&self) -> u64;
    /// Copy `data` to `addr`; false if any byte would fall outside memory.
    fn write(&mut self, addr: u64, data: &[u8]) -> bool;
    /// Zero `len` bytes at `addr`; false if any byte would fall outside memory.
    fn zero(&mut self, addr: u64, len: u64) -> bool;
}

impl GuestMemory for [u8] {
    fn size(&self) -> u64 {
        self.len() as u64
    }
    fn write(&mut self, addr: u64, data: &[u8]) -> bool {
        let Some(end) = addr.checked_add(data.len() as u64) else {
            return false;
        };
        let (Ok(a), Ok(e)) = (usize::try_from(addr), usize::try_from(end)) else {
            return false;
        };
        match self.get_mut(a..e) {
            Some(dst) => {
                dst.copy_from_slice(data);
                true
            }
            None => false,
        }
    }
    fn zero(&mut self, addr: u64, len: u64) -> bool {
        let Some(end) = addr.checked_add(len) else {
            return false;
        };
        let (Ok(a), Ok(e)) = (usize::try_from(addr), usize::try_from(end)) else {
            return false;
        };
        match self.get_mut(a..e) {
            Some(dst) => {
                dst.fill(0);
                true
            }
            None => false,
        }
    }
}

/// What a successful load placed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Loaded {
    /// The entry point as a guest-physical address: `e_entry`, translated by the `p_paddr - p_vaddr` offset of the
    /// `PT_LOAD` segment whose virtual range holds it, and unchanged when no segment holds it. A kernel linked
    /// above the load address (gnumach: `e_entry` 0xC1000000, `p_paddr` 0x01000000) is entered where a
    /// boot loader enters it. The translation is a loader's convention, **unconfirmed** against the Multiboot text.
    pub entry: u32,
    /// The number of segments placed.
    pub segments: usize,
    /// The lowest guest-physical address written.
    pub low: u64,
    /// One past the highest guest-physical address written (including the zero tail).
    pub high: u64,
}

#[derive(Clone, Copy)]
struct Seg {
    index: usize,
    offset: u64,
    vaddr: u64,
    paddr: u64,
    filesz: u64,
    memsz: u64,
}

fn u16_at(b: &[u8], off: usize) -> Option<u16> {
    let s = b.get(off..off.checked_add(2)?)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

fn u32_at(b: &[u8], off: usize) -> Option<u32> {
    let s = b.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn check_overlap(segs: &[Seg]) -> Result<(), ElfError> {
    for (i, a) in segs.iter().enumerate() {
        for b in &segs[i + 1..] {
            // Both ends were checked not to overflow above.
            if a.paddr < b.paddr + b.memsz && b.paddr < a.paddr + a.memsz {
                return Err(ElfError::Overlap {
                    a: a.index,
                    b: b.index,
                });
            }
        }
    }
    Ok(())
}

fn validate(image: &[u8], mem_size: u64) -> Result<(u32, Vec<Seg>), ElfError> {
    if image.len() < EHDR_SIZE {
        return Err(ElfError::TruncatedHeader);
    }
    if image[0..4] != [0x7F, b'E', b'L', b'F'] {
        return Err(ElfError::BadMagic);
    }
    if image[4] != 1 {
        return Err(ElfError::NotClass32);
    }
    if image[5] != 1 {
        return Err(ElfError::NotLittleEndian);
    }
    if image[6] != 1 {
        return Err(ElfError::BadVersion);
    }
    // The header fields below were checked to be inside the first 52 bytes.
    let rd16 = |o| u16_at(image, o).ok_or(ElfError::TruncatedHeader);
    let rd32 = |o| u32_at(image, o).ok_or(ElfError::TruncatedHeader);
    if rd16(16)? != ET_EXEC {
        return Err(ElfError::NotExecutable);
    }
    if rd16(18)? != EM_386 {
        return Err(ElfError::NotI386);
    }
    if rd32(20)? != 1 {
        return Err(ElfError::BadVersion);
    }
    let entry = rd32(24)?;
    let phoff = u64::from(rd32(28)?);
    let phentsize = rd16(42)?;
    let phnum = rd16(44)?;
    if usize::from(phentsize) != PHDR_SIZE {
        return Err(ElfError::BadPhentsize(phentsize));
    }
    if phnum == 0 || usize::from(phnum) > MAX_PHNUM {
        return Err(ElfError::BadPhnum(phnum));
    }
    let table_len = u64::from(phnum) * PHDR_SIZE as u64;
    let table_end = phoff
        .checked_add(table_len)
        .ok_or(ElfError::PhdrTableOutsideImage)?;
    if table_end > image.len() as u64 {
        return Err(ElfError::PhdrTableOutsideImage);
    }
    let mut segs: Vec<Seg> = Vec::new();
    let mut total: u64 = 0;
    for index in 0..usize::from(phnum) {
        let base = usize::try_from(phoff).map_err(|_| ElfError::PhdrTableOutsideImage)?
            + index * PHDR_SIZE;
        let rd = |o: usize| u32_at(image, base + o).ok_or(ElfError::PhdrTableOutsideImage);
        if rd(0)? != PT_LOAD {
            continue;
        }
        let offset = u64::from(rd(4)?);
        let vaddr = u64::from(rd(8)?);
        let paddr = u64::from(rd(12)?);
        let filesz = u64::from(rd(16)?);
        let memsz = u64::from(rd(20)?);
        let align = u64::from(rd(28)?);
        if filesz > memsz {
            return Err(ElfError::FileSizeExceedsMemSize { index });
        }
        if memsz == 0 {
            continue;
        }
        if align > 1 && (!align.is_power_of_two() || paddr % align != offset % align) {
            return Err(ElfError::Misaligned { index });
        }
        let file_end = offset
            .checked_add(filesz)
            .ok_or(ElfError::SegmentOutsideImage { index })?;
        if file_end > image.len() as u64 {
            return Err(ElfError::SegmentOutsideImage { index });
        }
        let mem_end = paddr
            .checked_add(memsz)
            .ok_or(ElfError::SegmentOutsideMemory { index })?;
        if mem_end > mem_size {
            return Err(ElfError::SegmentOutsideMemory { index });
        }
        total = total.checked_add(memsz).ok_or(ElfError::TooLarge)?;
        if total > MAX_LOAD_BYTES {
            return Err(ElfError::TooLarge);
        }
        segs.push(Seg {
            index,
            offset,
            vaddr,
            paddr,
            filesz,
            memsz,
        });
    }
    if segs.is_empty() {
        return Err(ElfError::NoLoadSegments);
    }
    check_overlap(&segs)?;
    Ok((translate_entry(entry, &segs), segs))
}

/// `e_entry` as a physical address: shifted by the segment's `p_paddr - p_vaddr` when a segment's virtual range holds it.
fn translate_entry(entry: u32, segs: &[Seg]) -> u32 {
    let e = u64::from(entry);
    for s in segs {
        if e >= s.vaddr && e - s.vaddr < s.memsz {
            // `paddr + memsz` was checked against the memory size, so the sum fits in 32 bits.
            return u32::try_from(s.paddr + (e - s.vaddr)).unwrap_or(entry);
        }
    }
    entry
}

/// Validate `image` and place its `PT_LOAD` segments in `mem`: file bytes copied, the `p_memsz` tail zeroed.
///
/// # Errors
/// An [`ElfError`]; on any error before `MemoryRefused` nothing was written.
pub fn load<M: GuestMemory + ?Sized>(image: &[u8], mem: &mut M) -> Result<Loaded, ElfError> {
    let (entry, segs) = validate(image, mem.size())?;
    let mut low = u64::MAX;
    let mut high = 0u64;
    for s in &segs {
        // Offsets and sizes were validated against the image length.
        let o = usize::try_from(s.offset).map_err(|_| ElfError::MemoryRefused)?;
        let n = usize::try_from(s.filesz).map_err(|_| ElfError::MemoryRefused)?;
        let data = image.get(o..o + n).ok_or(ElfError::MemoryRefused)?;
        if !mem.write(s.paddr, data) {
            return Err(ElfError::MemoryRefused);
        }
        if s.memsz > s.filesz && !mem.zero(s.paddr + s.filesz, s.memsz - s.filesz) {
            return Err(ElfError::MemoryRefused);
        }
        low = low.min(s.paddr);
        high = high.max(s.paddr + s.memsz);
    }
    Ok(Loaded {
        entry,
        segments: segs.len(),
        low,
        high,
    })
}
