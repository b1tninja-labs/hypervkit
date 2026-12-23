// Test sizes and seeds are small constants.
#![allow(clippy::cast_possible_truncation)]

use super::*;
use crate::bootinfo::{INFO_MODS, MAX_CMDLINE, OFF_FLAGS, OFF_MMAP_ADDR};
use crate::multiboot::{HEADER_MAGIC, checksum_for};

const MIB: u64 = 1 << 20;

fn ram(base: u64, len: u64) -> RamRegion {
    RamRegion {
        base,
        len,
        kind: RamKind::Available,
    }
}

fn flat(size: u64) -> Vec<RamRegion> {
    vec![ram(0, 0x9_F000), ram(MIB, size - MIB)]
}

/// An ELF32 kernel at `paddr` with a Multiboot header at file offset 84 and `body` bytes of payload.
fn kernel(paddr: u32, body: usize, bss: u32, mb_flags: u32) -> Vec<u8> {
    let total = 96 + body;
    let mut v = vec![0u8; total];
    v[0..4].copy_from_slice(&[0x7F, b'E', b'L', b'F']);
    v[4] = 1;
    v[5] = 1;
    v[6] = 1;
    v[16..18].copy_from_slice(&2u16.to_le_bytes());
    v[18..20].copy_from_slice(&3u16.to_le_bytes());
    v[20..24].copy_from_slice(&1u32.to_le_bytes());
    v[24..28].copy_from_slice(&(paddr + 0x60).to_le_bytes());
    v[28..32].copy_from_slice(&52u32.to_le_bytes());
    v[40..42].copy_from_slice(&52u16.to_le_bytes());
    v[42..44].copy_from_slice(&32u16.to_le_bytes());
    v[44..46].copy_from_slice(&1u16.to_le_bytes());
    let ph = [
        1u32,
        0,
        paddr,
        paddr,
        total as u32,
        total as u32 + bss,
        5,
        0x1000,
    ];
    for (j, w) in ph.iter().enumerate() {
        v[52 + 4 * j..56 + 4 * j].copy_from_slice(&w.to_le_bytes());
    }
    v[84..88].copy_from_slice(&HEADER_MAGIC.to_le_bytes());
    v[88..92].copy_from_slice(&mb_flags.to_le_bytes());
    v[92..96].copy_from_slice(&checksum_for(mb_flags).to_le_bytes());
    for (i, b) in v[96..].iter_mut().enumerate() {
        *b = 0x40 + (i % 16) as u8;
    }
    v
}

struct Tracked {
    mem: Vec<u8>,
    writes: Vec<(u64, u64)>,
}

impl Tracked {
    fn new(size: usize) -> Self {
        Self {
            mem: vec![0xEE; size],
            writes: Vec::new(),
        }
    }
    fn total(&self) -> u64 {
        self.writes.iter().map(|w| w.1).sum()
    }
}

impl GuestMemory for Tracked {
    fn read(&self, addr: u64, buf: &mut [u8]) -> bool {
        self.mem.as_slice().read(addr, buf)
    }
    fn write(&mut self, addr: u64, data: &[u8]) -> bool {
        self.writes.push((addr, data.len() as u64));
        self.mem.as_mut_slice().write(addr, data)
    }
}

impl BootMemory for Tracked {
    fn size(&self) -> u64 {
        self.mem.len() as u64
    }
    fn zero(&mut self, addr: u64, len: u64) -> bool {
        self.writes.push((addr, len));
        self.mem.as_mut_slice().zero(addr, len)
    }
}

fn req<'a>(k: &'a [u8], mods: &'a [ModuleImage<'a>], layout: &'a [RamRegion]) -> LoadRequest<'a> {
    LoadRequest {
        kernel: k,
        cmdline: "console=com0",
        modules: mods,
        layout,
    }
}

fn w32(b: &[u8], off: u64) -> u32 {
    let o = off as usize;
    u32::from_le_bytes(b[o..o + 4].try_into().unwrap())
}

#[test]
fn a_kernel_and_two_modules_are_placed_page_aligned_after_the_kernel() {
    let k = kernel(0x10_0000, 0x1234, 0x100, 3);
    let m1 = vec![0xA1u8; 0x2001];
    let m2 = vec![0xB2u8; 0x10];
    let mods = [
        ModuleImage {
            data: &m1,
            string: "ext2fs",
        },
        ModuleImage {
            data: &m2,
            string: "exec",
        },
    ];
    let layout = flat(16 * MIB);
    let mut mem = Tracked::new(16 * MIB as usize);
    let p = load(&req(&k, &mods, &layout), &mut mem).unwrap();
    // 0x100000 + 96 + 0x1234 + 0x100 = 0x101394 -> next page 0x102000.
    assert_eq!(p.kernel_high, 0x10_0000 + 96 + 0x1234 + 0x100);
    assert_eq!(
        p.modules,
        vec![(0x10_2000, 0x10_4001), (0x10_5000, 0x10_5010)]
    );
    assert_eq!(p.bootinfo_addr, 0x10_6000);
    assert_eq!(p.entry.eip, 0x10_0060);
    assert_eq!(p.entry.eax, 0x2BAD_B002);
    assert_eq!(p.entry.ebx, p.bootinfo_addr);
    assert_eq!(mem.mem[0x10_2000], 0xA1);
    assert_eq!(mem.mem[0x10_4000], 0xA1);
    assert_eq!(mem.mem[0x10_5000], 0xB2);
    // The information block is in memory and points at the modules.
    assert_ne!(
        w32(&mem.mem, u64::from(p.entry.ebx) + OFF_FLAGS as u64) & INFO_MODS,
        0
    );
    let mods_addr = w32(&mem.mem, u64::from(p.entry.ebx) + 24);
    assert_eq!(w32(&mem.mem, u64::from(mods_addr)), 0x10_2000);
    assert_eq!(w32(&mem.mem, u64::from(mods_addr) + 16 + 4), 0x10_5010);
    assert!(w32(&mem.mem, u64::from(p.entry.ebx) + OFF_MMAP_ADDR as u64) > p.entry.ebx);
    assert!(u64::from(p.bootinfo_end) <= mem.size());
}

#[test]
fn zero_modules_places_only_the_kernel_and_the_block() {
    let k = kernel(0x10_0000, 0x100, 0, 3);
    let layout = flat(8 * MIB);
    let mut mem = Tracked::new(8 * MIB as usize);
    let p = load(&req(&k, &[], &layout), &mut mem).unwrap();
    assert_eq!(p.modules, []);
    assert_eq!(p.bootinfo_addr % 0x1000, 0);
    assert_eq!(w32(&mem.mem, u64::from(p.entry.ebx)) & INFO_MODS, 0);
}

#[test]
fn a_module_larger_than_ram_is_refused_and_nothing_is_written() {
    let k = kernel(0x10_0000, 0x100, 0, 3);
    let huge = vec![1u8; 9 * MIB as usize];
    let mods = [ModuleImage {
        data: &huge,
        string: "x",
    }];
    let layout = flat(8 * MIB);
    let mut mem = Tracked::new(8 * MIB as usize);
    assert_eq!(
        load(&req(&k, &mods, &layout), &mut mem),
        Err(LoadError::ModuleOutsideRam { index: 0 })
    );
    assert_eq!(mem.writes, []);
}

#[test]
fn the_last_byte_of_ram_is_usable_and_one_more_is_not() {
    // Kernel ends at 0x100000 + 96 + 0x20 -> modules from 0x101000; block needs room too.
    let k = kernel(0x10_0000, 0x20, 0, 3);
    let one = [ModuleImage {
        data: &[7u8; 1],
        string: "",
    }];
    let probe_layout = flat(8 * MIB);
    let mut mem = Tracked::new(8 * MIB as usize);
    let p = load(&req(&k, &one, &probe_layout), &mut mem).unwrap();
    let exact = u64::from(p.bootinfo_end);
    let layout = flat(exact);
    let mut mem = Tracked::new(exact as usize);
    assert!(load(&req(&k, &one, &layout), &mut mem).is_ok());
    let layout = flat(exact - 1);
    let mut mem = Tracked::new(exact as usize - 1);
    assert_eq!(
        load(&req(&k, &one, &layout), &mut mem),
        Err(LoadError::BootInfoOutsideRam)
    );
    assert_eq!(mem.writes, []);
}

#[test]
fn module_count_cap_and_empty_modules() {
    let k = kernel(0x10_0000, 0x20, 0, 3);
    let layout = flat(16 * MIB);
    let data = [9u8; 4];
    let m = ModuleImage {
        data: &data,
        string: "m",
    };
    let sixty_four = vec![m; 64];
    let mut mem = Tracked::new(16 * MIB as usize);
    let p = load(&req(&k, &sixty_four, &layout), &mut mem).unwrap();
    assert_eq!(p.modules.len(), 64);
    for w in p.modules.windows(2) {
        assert!(w[0].1 <= w[1].0, "modules overlap");
        assert_eq!(w[1].0 % 0x1000, 0);
    }
    let sixty_five = vec![m; 65];
    let mut mem = Tracked::new(16 * MIB as usize);
    assert_eq!(
        load(&req(&k, &sixty_five, &layout), &mut mem),
        Err(LoadError::TooManyModules)
    );
    assert_eq!(mem.writes, []);
    let empty = [ModuleImage {
        data: &[],
        string: "",
    }];
    assert_eq!(
        load(&req(&k, &empty, &layout), &mut mem),
        Err(LoadError::EmptyModule { index: 0 })
    );
}

#[test]
fn a_command_line_over_the_cap_is_refused_before_any_write() {
    let k = kernel(0x10_0000, 0x20, 0, 3);
    let layout = flat(8 * MIB);
    let long = "c".repeat(MAX_CMDLINE + 1);
    let mut mem = Tracked::new(8 * MIB as usize);
    let mut r = req(&k, &[], &layout);
    r.cmdline = &long;
    assert_eq!(
        load(&r, &mut mem),
        Err(LoadError::BootInfo(BootInfoError::CmdlineTooLong))
    );
    assert_eq!(mem.writes, []);
    let ok = "c".repeat(MAX_CMDLINE);
    r.cmdline = &ok;
    assert!(load(&r, &mut mem).is_ok());
}

#[test]
fn overlapping_kernel_segments_are_refused() {
    let mut k = kernel(0x10_0000, 0x100, 0, 3);
    // A second program header that overlaps the first.
    k.resize(k.len().max(116 + 32), 0);
    // Move the table: put header 2 inside the file body, reuse phoff 52 with phnum 2 needs contiguity.
    let ph2 = [1u32, 0, 0x10_0040, 0x10_0040, 0x40, 0x40, 5, 0x40];
    // Header 2 sits at 84, where the Multiboot header was; rebuild the Multiboot header after the table.
    for (j, w) in ph2.iter().enumerate() {
        k[84 + 4 * j..88 + 4 * j].copy_from_slice(&w.to_le_bytes());
    }
    k[44..46].copy_from_slice(&2u16.to_le_bytes());
    k[116..120].copy_from_slice(&HEADER_MAGIC.to_le_bytes());
    k[120..124].copy_from_slice(&3u32.to_le_bytes());
    k[124..128].copy_from_slice(&checksum_for(3).to_le_bytes());
    let layout = flat(8 * MIB);
    let mut mem = Tracked::new(8 * MIB as usize);
    assert!(matches!(
        load(&req(&k, &[], &layout), &mut mem),
        Err(LoadError::Elf(ElfError::Overlap { .. }))
    ));
    assert_eq!(mem.writes, []);
}

#[test]
fn a_kernel_in_a_hole_or_a_reserved_region_is_refused() {
    let k = kernel(0x10_0000, 0x100, 0, 3);
    let mut mem = Tracked::new(8 * MIB as usize);
    // Hole at the kernel.
    let layout = [ram(0, 0x9_F000), ram(2 * MIB, 6 * MIB)];
    assert_eq!(
        load(&req(&k, &[], &layout), &mut mem),
        Err(LoadError::KernelOutsideRam)
    );
    // Reserved at the kernel.
    let layout = [
        ram(0, 0x9_F000),
        RamRegion {
            base: MIB,
            len: MIB,
            kind: RamKind::Reserved,
        },
        ram(2 * MIB, 6 * MIB),
    ];
    assert_eq!(
        load(&req(&k, &[], &layout), &mut mem),
        Err(LoadError::KernelOutsideRam)
    );
    assert_eq!(mem.writes, []);
}

#[test]
fn modules_never_straddle_a_hole() {
    // RAM 1..3 MiB, hole to 4 MiB, RAM 4..8 MiB. A module that does not fit before the hole is refused, not skipped over it.
    let k = kernel(0x10_0000, 0x100, 0, 3);
    let layout = [ram(0, 0x9_F000), ram(MIB, 2 * MIB), ram(4 * MIB, 4 * MIB)];
    let big = vec![5u8; 2 * MIB as usize];
    let mods = [ModuleImage {
        data: &big,
        string: "",
    }];
    let mut mem = Tracked::new(8 * MIB as usize);
    assert_eq!(
        load(&req(&k, &mods, &layout), &mut mem),
        Err(LoadError::ModuleOutsideRam { index: 0 })
    );
    let small = vec![5u8; MIB as usize / 2];
    let mods = [ModuleImage {
        data: &small,
        string: "",
    }];
    let p = load(&req(&k, &mods, &layout), &mut mem).unwrap();
    assert!(u64::from(p.bootinfo_end) <= 3 * MIB);
    // The map carries the hole.
    assert_eq!(w32(&mem.mem, u64::from(p.entry.ebx) + 44), 3 * 24);
}

#[test]
fn a_region_past_the_memory_and_bad_layouts_are_refused() {
    let k = kernel(0x10_0000, 0x20, 0, 3);
    let mut mem = Tracked::new(8 * MIB as usize);
    let layout = flat(9 * MIB);
    assert_eq!(
        load(&req(&k, &[], &layout), &mut mem),
        Err(LoadError::RegionOutsideMemory { index: 1 })
    );
    assert_eq!(
        load(&req(&k, &[], &[]), &mut mem),
        Err(LoadError::Layout(LayoutError::Empty))
    );
}

#[test]
fn a_kernel_without_a_header_or_with_unknown_required_bits_is_refused() {
    let layout = flat(8 * MIB);
    let mut mem = Tracked::new(8 * MIB as usize);
    let mut k = kernel(0x10_0000, 0x20, 0, 3);
    k[84] ^= 0xFF;
    assert_eq!(
        load(&req(&k, &[], &layout), &mut mem),
        Err(LoadError::Header(MultibootError::NotFound))
    );
    let k = kernel(0x10_0000, 0x20, 0, 0x8);
    assert_eq!(
        load(&req(&k, &[], &layout), &mut mem),
        Err(LoadError::UnknownRequiredBits(0x8))
    );
    assert_eq!(mem.writes, []);
}

fn xorshift(s: &mut u64) -> u64 {
    let mut x = *s;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    *s = x;
    x.wrapping_mul(0x2545_F491_4F6C_DD1D)
}

/// Seeded fuzz of the kernel header region: mutated ELF and Multiboot headers, a RAM layout with a hole.
#[test]
fn five_thousand_random_headers_never_panic_or_write_outside_ram() {
    let size = 5 * MIB;
    let layout = [ram(0, 0x9_F000), ram(MIB, 2 * MIB), ram(4 * MIB, MIB)];
    let base_img = kernel(0x10_0000, 0x300, 0x40, 3);
    let m = [3u8; 0x1800];
    let mods = [
        ModuleImage {
            data: &m,
            string: "a",
        },
        ModuleImage {
            data: &m,
            string: "b",
        },
    ];
    let mut seed = 0x9E37_79B9_7F4A_7C15u64;
    let (mut accepted, mut refused) = (0u32, 0u32);
    for _ in 0..5000 {
        let mut img = base_img.clone();
        let flips = 1 + xorshift(&mut seed) % 6;
        for _ in 0..flips {
            let at = (xorshift(&mut seed) % 128) as usize;
            if at < img.len() {
                img[at] = xorshift(&mut seed) as u8;
            }
        }
        match xorshift(&mut seed) % 8 {
            0 => img.truncate((xorshift(&mut seed) % 140) as usize),
            1 => {
                // Fresh random program-header words, valid magic and checksum kept.
                for j in 0..8 {
                    let w = xorshift(&mut seed) as u32;
                    img[56 + 4 * j - 4..56 + 4 * j].copy_from_slice(&w.to_le_bytes());
                }
            }
            _ => {}
        }
        let mut mem = Tracked::new(size as usize);
        let n_mods = (xorshift(&mut seed) % 3) as usize;
        let r = LoadRequest {
            kernel: &img,
            cmdline: "k",
            modules: &mods[..n_mods.min(2)],
            layout: &layout,
        };
        match load(&r, &mut mem) {
            Ok(p) => {
                accepted += 1;
                assert!(u64::from(p.bootinfo_end) <= size);
                assert_eq!(p.bootinfo_addr % 0x1000, 0);
                let mut prev = p.kernel_high;
                for s in &p.modules {
                    assert!(u64::from(s.0) >= prev && s.0 < s.1);
                    prev = u64::from(s.1);
                }
                assert!(u64::from(p.bootinfo_addr) >= prev);
            }
            Err(_) => refused += 1,
        }
        for &(a, l) in &mem.writes {
            assert!(a + l <= size, "write {a:#x}+{l:#x} outside RAM");
            let end = available_end_from(&layout, a).expect("write outside available RAM");
            assert!(a + l <= end, "write {a:#x}+{l:#x} crosses a hole");
        }
        // Bounded: kernel (at most the memory size, 1 file + tail) plus modules plus block.
        assert!(mem.total() <= size + 0x2_0000);
    }
    assert!(accepted > 100, "the fuzz accepted only {accepted}");
    assert!(refused > 100, "the fuzz refused only {refused}");
}
