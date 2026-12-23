//! Tests that kill the surviving mutants of `docs/mutation-audit-round3-2026-12-20.md` for `hypervkit-boot`.
//! Public API only. Line numbers are those of audit base `420ce88`. The Multiboot numbers (4, 28, 48, 56, 64 and the
//! rest) are those of the reading recorded in the module documentation of `bootinfo.rs`.
#![allow(clippy::missing_panics_doc, clippy::cast_possible_truncation)]

use hypervkit_boot::bootinfo::{
    self, BootInfo, BootInfoError, LOADER_NAME, ModuleEntry, RamKind, RamRegion,
};
use hypervkit_boot::elf::BootMemory;
use hypervkit_boot::loader::{self, LoadError, LoadRequest, MAX_MODULE_BYTES, ModuleImage};
use hypervkit_boot::multiboot::{HEADER_MAGIC, checksum_for};
use hypervkit_mem::GuestMemory;

const MIB: u64 = 1 << 20;
const GIB4: u64 = 1 << 32;

fn ram(base: u64, len: u64) -> RamRegion {
    RamRegion {
        base,
        len,
        kind: RamKind::Available,
    }
}

/// The usual layout: low memory, a hole, then everything from 1 MiB up to `size`.
fn flat(size: u64) -> Vec<RamRegion> {
    vec![ram(0, 0x9_F000), ram(MIB, size - MIB)]
}

/// A memory that takes every write the loader's guard lets through and keeps nothing: sizes above 4 GiB without
/// the allocation.
struct Sparse(u64);

impl GuestMemory for Sparse {
    fn read(&self, _: u64, _: &mut [u8]) -> bool {
        false
    }
    fn write(&mut self, addr: u64, data: &[u8]) -> bool {
        addr.checked_add(data.len() as u64)
            .is_some_and(|e| e <= self.0)
    }
}

impl BootMemory for Sparse {
    fn size(&self) -> u64 {
        self.0
    }
    fn zero(&mut self, addr: u64, len: u64) -> bool {
        addr.checked_add(len).is_some_and(|e| e <= self.0)
    }
}

/// An ELF32 kernel with one `PT_LOAD` segment at `paddr`: `filesz` bytes of file at offset 96 and `memsz` in memory,
/// entered at `paddr`, with a Multiboot header at file offset 84.
fn kernel(paddr: u32, filesz: u32, memsz: u32) -> Vec<u8> {
    let mut v = vec![0u8; 96 + filesz as usize];
    v[0..4].copy_from_slice(&[0x7F, b'E', b'L', b'F']);
    v[4] = 1;
    v[5] = 1;
    v[6] = 1;
    v[16..18].copy_from_slice(&2u16.to_le_bytes());
    v[18..20].copy_from_slice(&3u16.to_le_bytes());
    v[20..24].copy_from_slice(&1u32.to_le_bytes());
    v[24..28].copy_from_slice(&paddr.to_le_bytes());
    v[28..32].copy_from_slice(&52u32.to_le_bytes());
    v[40..42].copy_from_slice(&52u16.to_le_bytes());
    v[42..44].copy_from_slice(&32u16.to_le_bytes());
    v[44..46].copy_from_slice(&1u16.to_le_bytes());
    let ph = [1u32, 96, paddr, paddr, filesz, memsz, 5, 1];
    for (j, w) in ph.iter().enumerate() {
        v[52 + 4 * j..56 + 4 * j].copy_from_slice(&w.to_le_bytes());
    }
    v[84..88].copy_from_slice(&HEADER_MAGIC.to_le_bytes());
    v[88..92].copy_from_slice(&3u32.to_le_bytes());
    v[92..96].copy_from_slice(&checksum_for(3).to_le_bytes());
    v
}

fn load(
    k: &[u8],
    mods: &[ModuleImage<'_>],
    layout: &[RamRegion],
    size: u64,
) -> Result<loader::Placement, LoadError> {
    loader::load(
        &LoadRequest {
            kernel: k,
            cmdline: "console=com0",
            modules: mods,
            layout,
        },
        &mut Sparse(size),
    )
}

// loader.rs:257 `.filter(|e| *e <= run_end)` -> `<`: a module that ends exactly at the end of its RAM run is placed (the
// information block then has no room: BootInfoOutsideRam, not ModuleOutsideRam); one byte more is outside the run.
#[test]
fn a_module_ending_exactly_at_the_end_of_its_ram_run_is_placed() {
    let size = 16 * MIB;
    let layout = flat(size);
    let k = kernel(0x10_0000, 0x1234, 0x1300);
    // The kernel ends at 0x100000 + 0x1300; modules start at the next page.
    let cursor = (0x10_0000u64 + 0x1300).div_ceil(4096) * 4096;
    let fits = (size - cursor) as usize;
    let data = vec![0x5Au8; fits + 1];
    let exact = [ModuleImage {
        data: &data[..fits],
        string: "m",
    }];
    assert_eq!(
        load(&k, &exact, &layout, size).unwrap_err(),
        LoadError::BootInfoOutsideRam,
        "the module fits to the last byte; the block after it does not"
    );
    let over = [ModuleImage {
        data: &data,
        string: "m",
    }];
    assert_eq!(
        load(&k, &over, &layout, size).unwrap_err(),
        LoadError::ModuleOutsideRam { index: 0 }
    );
    // One byte less leaves room only for part of the block: still the block that does not fit.
    let less = [ModuleImage {
        data: &data[..fits - 1],
        string: "m",
    }];
    assert_eq!(
        load(&k, &less, &layout, size).unwrap_err(),
        LoadError::BootInfoOutsideRam
    );
}

// loader.rs:243 `loaded.high > u32::MAX + 1` -> `>=` and `+ 0`: a kernel whose end is exactly 4 GiB passes the check
// (and then finds no room for the block); one byte more is KernelAbove4Gib.
#[test]
fn a_kernel_ending_exactly_at_4_gib_is_accepted_and_one_byte_more_is_not() {
    let size = GIB4 + 0x2000;
    let layout = flat(size);
    let exact = kernel(0xFFFF_F000, 0x1000, 0x1000);
    assert_eq!(
        load(&exact, &[], &layout, size).unwrap_err(),
        LoadError::BootInfoOutsideRam,
        "high == 4 GiB is not above it; the block has no room"
    );
    let over = kernel(0xFFFF_F000, 0x1000, 0x1001);
    assert_eq!(
        load(&over, &[], &layout, size).unwrap_err(),
        LoadError::KernelAbove4Gib
    );
    // A kernel ending a page earlier has room for its block in the same run.
    let ok = kernel(0xFFFF_E000, 0x1000, 0x1000);
    let p = load(&ok, &[], &layout, size).unwrap();
    assert_eq!(p.kernel_high, GIB4 - 0x1000);
    assert_eq!(u64::from(p.bootinfo_addr), GIB4 - 0x1000);
}

// loader.rs:247 `loaded.high - 1` -> `- 2`: the run is that of the kernel's last byte. A one-byte kernel at the very
// start of a run has nothing before it in RAM.
#[test]
fn the_run_of_the_last_kernel_byte_is_the_one_used() {
    let size = 16 * MIB;
    let layout = flat(size);
    let k = kernel(0x10_0000, 1, 1);
    let p = load(&k, &[], &layout, size).unwrap();
    assert_eq!((p.kernel_low, p.kernel_high), (0x10_0000, 0x10_0001));
    assert_eq!(p.bootinfo_addr, 0x10_1000);
}

// loader.rs:203 `module_bytes > MAX_MODULE_BYTES` -> `>=`: modules totalling exactly 1 GiB are placed, one byte more are
// refused. Sixteen modules share one 64 MiB buffer.
#[test]
fn modules_totalling_exactly_the_cap_are_accepted() {
    assert_eq!(MAX_MODULE_BYTES, 1_073_741_824);
    let size = 2 * (1 << 30);
    let layout = flat(size);
    let k = kernel(0x10_0000, 0x100, 0x100);
    let part = 64 * MIB as usize;
    let big = vec![0xC3u8; part + 1];
    let exact: Vec<ModuleImage<'_>> = (0..16)
        .map(|_| ModuleImage {
            data: &big[..part],
            string: "m",
        })
        .collect();
    let p = load(&k, &exact, &layout, size).unwrap();
    assert_eq!(p.modules.len(), 16);
    let mut over: Vec<ModuleImage<'_>> = exact[..15].to_vec();
    over.push(ModuleImage {
        data: &big,
        string: "m",
    });
    assert_eq!(
        load(&k, &over, &layout, size).unwrap_err(),
        LoadError::ModulesTooLarge
    );
}

fn info_with(cmdline: &str, name: &str) -> Result<Vec<u8>, BootInfoError> {
    let layout = [ram(0, 0x9_F000), ram(MIB, 3 * MIB)];
    let mods = [ModuleEntry {
        start: 0x20_0000,
        end: 0x20_1000,
        string: "m",
    }];
    BootInfo {
        cmdline,
        loader_name: name,
        modules: &mods,
        layout: &layout,
    }
    .build(0x2_0000)
}

fn w32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(b[off..off + 4].try_into().unwrap())
}

// bootinfo.rs:34, :46, :50, :54, :58 OFF_MEM_LOWER 4, OFF_SYMS 28, OFF_MMAP_ADDR 48, OFF_DRIVES_ADDR 56,
// OFF_LOADER_NAME 64 each plus one: the constants and the bytes at the literal Multiboot offsets.
#[test]
fn the_information_structure_is_laid_out_at_the_multiboot_offsets() {
    use bootinfo::{
        INFO_SIZE, OFF_APM_TABLE, OFF_BOOT_DEVICE, OFF_CMDLINE, OFF_CONFIG_TABLE, OFF_DRIVES_ADDR,
        OFF_DRIVES_LENGTH, OFF_FLAGS, OFF_LOADER_NAME, OFF_MEM_LOWER, OFF_MEM_UPPER, OFF_MMAP_ADDR,
        OFF_MMAP_LENGTH, OFF_MODS_ADDR, OFF_MODS_COUNT, OFF_SYMS,
    };
    assert_eq!(
        [
            OFF_FLAGS,
            OFF_MEM_LOWER,
            OFF_MEM_UPPER,
            OFF_BOOT_DEVICE,
            OFF_CMDLINE,
            OFF_MODS_COUNT,
            OFF_MODS_ADDR,
            OFF_SYMS,
            OFF_MMAP_LENGTH,
            OFF_MMAP_ADDR,
            OFF_DRIVES_LENGTH,
            OFF_DRIVES_ADDR,
            OFF_CONFIG_TABLE,
            OFF_LOADER_NAME,
            OFF_APM_TABLE,
            INFO_SIZE,
        ],
        [0, 4, 8, 12, 16, 20, 24, 28, 44, 48, 52, 56, 60, 64, 68, 88]
    );
    let base = 0x2_0000u32;
    let b = info_with("c", LOADER_NAME).unwrap();
    // One module entry at 88, two memory-map entries (24 bytes each) at 104, the strings at 152.
    assert_eq!(w32(&b, 0), 1 | 4 | 8 | 64 | 512, "flags");
    assert_eq!(w32(&b, 4), 636, "mem_lower in KiB");
    assert_eq!(w32(&b, 8), 3072, "mem_upper in KiB");
    assert_eq!(w32(&b, 12), 0, "boot_device");
    assert_eq!(w32(&b, 16), base + 152, "cmdline");
    assert_eq!(w32(&b, 20), 1, "mods_count");
    assert_eq!(w32(&b, 24), base + 88, "mods_addr");
    assert!(b[28..44].iter().all(|&x| x == 0), "symbol table words");
    assert_eq!(w32(&b, 44), 48, "mmap_length");
    assert_eq!(w32(&b, 48), base + 104, "mmap_addr");
    assert_eq!(w32(&b, 52), 0, "drives_length");
    assert_eq!(w32(&b, 56), 0, "drives_addr");
    assert_eq!(w32(&b, 60), 0, "config_table");
    assert_eq!(w32(&b, 64), base + 154, "boot_loader_name");
    assert!(b[68..88].iter().all(|&x| x == 0), "apm and the rest");
    assert_eq!(&b[152..154], b"c\0");
    assert_eq!(&b[154..161], b"hvmkit\0");
}

// bootinfo.rs:93, :97 MAX_CMDLINE 4095 -> 4096, MAX_LOADER_NAME 63 -> 64: the figures, and a string of exactly the cap is
// kept where one byte more is refused (the module string and the counts alongside).
#[test]
fn the_string_caps_are_exact() {
    assert_eq!(bootinfo::MAX_CMDLINE, 4095);
    assert_eq!(bootinfo::MAX_LOADER_NAME, 63);
    assert_eq!(bootinfo::MAX_MODULE_STRING, 255);
    assert_eq!(bootinfo::MAX_MODULES, 64);
    assert_eq!(bootinfo::MAX_MMAP_ENTRIES, 128);
    assert!(info_with(&"a".repeat(4095), "n").is_ok());
    assert_eq!(
        info_with(&"a".repeat(4096), "n"),
        Err(BootInfoError::CmdlineTooLong)
    );
    assert!(info_with("c", &"n".repeat(63)).is_ok());
    assert_eq!(
        info_with("c", &"n".repeat(64)),
        Err(BootInfoError::LoaderNameTooLong)
    );
}
