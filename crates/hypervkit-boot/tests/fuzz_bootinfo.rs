//! Seeded, deterministic, dependency-free fuzz of the Multiboot information builder
//! (`hypervkit_boot::bootinfo::BootInfo::build`) and the layout helpers.
//!
//! Random layouts (valid and hostile), module tables, strings (with NUL bytes and over-long ones) and base
//! addresses (including ones near 2^32). Each case must not panic; an accepted block must be no larger than the
//! documented caps allow and must parse back to exactly what was put in (pointers inside the block, strings
//! NUL-terminated, memory-map entries equal to the layout); a refusal must be the error the inputs call for.
#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    clippy::too_many_lines,
    clippy::many_single_char_names,
    clippy::similar_names,
    clippy::items_after_statements,
    clippy::doc_markdown
)]

use hypervkit_boot::bootinfo::{
    BootInfo, BootInfoError, INFO_CMDLINE, INFO_LOADER_NAME, INFO_MEM_MAP, INFO_MEMORY, INFO_MODS,
    INFO_SIZE, LayoutError, MAX_CMDLINE, MAX_LOADER_NAME, MAX_MMAP_ENTRIES, MAX_MODULE_STRING,
    MAX_MODULES, MMAP_ENTRY_PAYLOAD, MMAP_ENTRY_SIZE, MODULE_ENTRY_SIZE, ModuleEntry, OFF_CMDLINE,
    OFF_FLAGS, OFF_LOADER_NAME, OFF_MEM_LOWER, OFF_MEM_UPPER, OFF_MMAP_ADDR, OFF_MMAP_LENGTH,
    OFF_MODS_ADDR, OFF_MODS_COUNT, RamKind, RamRegion, available_end_from, validate_layout,
};

struct Rng(u64);
impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed | 1)
    }
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    fn len(&mut self, n: usize) -> usize {
        usize::try_from(self.below(n as u64)).unwrap()
    }
}

fn le32(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().unwrap())
}
fn le64(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().unwrap())
}

fn kind(rng: &mut Rng) -> RamKind {
    match rng.below(3) {
        0 => RamKind::Available,
        1 => RamKind::Reserved,
        _ => RamKind::AcpiReclaimable,
    }
}

/// A layout that is usually ascending and disjoint, sometimes touching, sometimes broken.
fn layout(rng: &mut Rng) -> Vec<RamRegion> {
    let n = match rng.below(40) {
        0 => 0,
        1 => MAX_MMAP_ENTRIES + 1,
        2 => MAX_MMAP_ENTRIES,
        _ => 1 + rng.len(8),
    };
    let mut v = Vec::with_capacity(n);
    let mut at = if rng.below(2) == 0 {
        0
    } else {
        rng.below(1 << 21)
    };
    for _ in 0..n {
        let len = match rng.below(30) {
            0 => 0,
            1 => u64::MAX - at.min(u64::MAX - 1), // may overflow
            2 => 1 << 40,
            _ => 1 + rng.below(1 << 28),
        };
        v.push(RamRegion {
            base: at,
            len,
            kind: kind(rng),
        });
        let gap = match rng.below(6) {
            0 => 0,
            1 => 1 + rng.below(1 << 20),
            2 => 0u64.wrapping_sub(1 + rng.below(1 << 12)), // steps backwards: overlap
            _ => rng.below(1 << 24),
        };
        at = at.wrapping_add(len).wrapping_add(gap);
    }
    v
}

fn text(rng: &mut Rng, cap: usize) -> String {
    let n = match rng.below(20) {
        0 => cap + 1 + rng.len(8),
        1 => cap,
        _ => rng.len(24),
    };
    let mut s = String::new();
    for _ in 0..n {
        let c = match rng.below(40) {
            0 => '\0',
            1 => 'é',
            _ => char::from(b'a' + u8::try_from(rng.below(26)).unwrap()),
        };
        // `n` counts chars, the cap counts bytes: both are checked against the bytes below.
        s.push(c);
    }
    s
}

fn cstr(b: &[u8], at: u32, base: u32) -> &str {
    let off = (at - base) as usize;
    let end = off
        + b[off..]
            .iter()
            .position(|&c| c == 0)
            .expect("NUL terminated");
    std::str::from_utf8(&b[off..end]).unwrap()
}

#[test]
fn random_boot_info_inputs_never_panic_and_accepted_blocks_parse_back_exactly() {
    let mut rng = Rng::new(0xB007_0001);
    let (mut ok, mut refused) = (0u32, 0u32);
    for iter in 0..30_000u32 {
        let lay = layout(&mut rng);
        let cmdline = text(&mut rng, MAX_CMDLINE);
        let loader = text(&mut rng, MAX_LOADER_NAME);
        let nmods = match rng.below(30) {
            0 => MAX_MODULES + 1,
            1 => MAX_MODULES,
            _ => rng.len(4),
        };
        let strings: Vec<String> = (0..nmods)
            .map(|_| text(&mut rng, MAX_MODULE_STRING))
            .collect();
        let mods: Vec<ModuleEntry<'_>> = strings
            .iter()
            .map(|s| {
                let start = rng.next() as u32;
                let end = match rng.below(8) {
                    0 => start,
                    1 => start.wrapping_sub(1),
                    _ => start.saturating_add(1 + rng.below(1 << 20) as u32),
                };
                ModuleEntry {
                    start,
                    end,
                    string: s,
                }
            })
            .collect();
        let base = match rng.below(6) {
            0 => u32::MAX - rng.below(4096) as u32,
            1 => 0,
            2 => (u32::MAX / 2).wrapping_add(rng.below(1 << 16) as u32),
            _ => (rng.below(1 << 20) as u32) & !0xf,
        };
        let info = BootInfo {
            cmdline: &cmdline,
            loader_name: &loader,
            modules: &mods,
            layout: &lay,
        };
        let res = info.build(base);
        // `byte_len` builds at base 0, so it can only differ by an address overflow at `base`.
        if let Ok(b) = &res {
            assert_eq!(info.byte_len(), Ok(b.len()), "iteration {iter}");
        }
        // The error the inputs call for (checked in the builder's order).
        let expect = if let Err(e) = validate_layout(&lay) {
            Some(BootInfoError::Layout(e))
        } else if mods.len() > MAX_MODULES {
            Some(BootInfoError::TooManyModules)
        } else if cmdline.len() > MAX_CMDLINE {
            Some(BootInfoError::CmdlineTooLong)
        } else if cmdline.contains('\0') {
            Some(BootInfoError::InteriorNul)
        } else if loader.len() > MAX_LOADER_NAME {
            Some(BootInfoError::LoaderNameTooLong)
        } else if loader.contains('\0') {
            Some(BootInfoError::InteriorNul)
        } else {
            let mut e = None;
            for (index, m) in mods.iter().enumerate() {
                if m.end <= m.start {
                    e = Some(BootInfoError::EmptyModule { index });
                    break;
                }
                if m.string.len() > MAX_MODULE_STRING {
                    e = Some(BootInfoError::ModuleStringTooLong { index });
                    break;
                }
                if m.string.contains('\0') {
                    e = Some(BootInfoError::InteriorNul);
                    break;
                }
            }
            e
        };
        match (&res, expect) {
            (Err(got), Some(want)) => {
                assert_eq!(*got, want, "iteration {iter}");
                refused += 1;
                continue;
            }
            (Err(BootInfoError::AddressOverflow), None) => {
                refused += 1;
                continue;
            }
            (Err(e), None) => panic!("iteration {iter}: unexpected refusal {e:?}"),
            (Ok(_), Some(want)) => panic!("iteration {iter}: accepted what {want:?} refuses"),
            (Ok(_), None) => {}
        }
        let b = res.unwrap();
        ok += 1;
        // Bounded: the block is the structure, the tables and the strings, nothing else.
        let strings_len = cmdline.len()
            + 1
            + loader.len()
            + 1
            + mods.iter().map(|m| m.string.len() + 1).sum::<usize>();
        assert_eq!(
            b.len(),
            INFO_SIZE + mods.len() * MODULE_ENTRY_SIZE + lay.len() * MMAP_ENTRY_SIZE + strings_len
        );
        assert!(
            b.len()
                <= INFO_SIZE
                    + MAX_MODULES * (MODULE_ENTRY_SIZE + MAX_MODULE_STRING + 1)
                    + MAX_MMAP_ENTRIES * MMAP_ENTRY_SIZE
                    + MAX_CMDLINE
                    + MAX_LOADER_NAME
                    + 2
        );
        assert!(u64::from(base) + b.len() as u64 <= 1 << 32);
        let inside = |p: u32, n: usize| {
            p >= base && u64::from(p) + n as u64 <= u64::from(base) + b.len() as u64
        };
        // Flags.
        let mut want = INFO_MEMORY | INFO_CMDLINE | INFO_MEM_MAP | INFO_LOADER_NAME;
        if !mods.is_empty() {
            want |= INFO_MODS;
        }
        assert_eq!(le32(&b, OFF_FLAGS), want);
        // Memory map equals the layout.
        let mm = le32(&b, OFF_MMAP_ADDR);
        assert_eq!(
            le32(&b, OFF_MMAP_LENGTH) as usize,
            lay.len() * MMAP_ENTRY_SIZE
        );
        assert!(inside(mm, lay.len() * MMAP_ENTRY_SIZE));
        for (i, r) in lay.iter().enumerate() {
            let e = (mm - base) as usize + i * MMAP_ENTRY_SIZE;
            assert_eq!(le32(&b, e), MMAP_ENTRY_PAYLOAD);
            assert_eq!(le64(&b, e + 4), r.base);
            assert_eq!(le64(&b, e + 12), r.len);
            assert_eq!(le32(&b, e + 20), r.kind.type_word());
        }
        // Modules.
        assert_eq!(le32(&b, OFF_MODS_COUNT) as usize, mods.len());
        let ma = le32(&b, OFF_MODS_ADDR);
        if mods.is_empty() {
            assert_eq!(ma, 0);
        } else {
            assert!(inside(ma, mods.len() * MODULE_ENTRY_SIZE));
            for (i, m) in mods.iter().enumerate() {
                let e = (ma - base) as usize + i * MODULE_ENTRY_SIZE;
                assert_eq!((le32(&b, e), le32(&b, e + 4)), (m.start, m.end));
                assert!(inside(le32(&b, e + 8), m.string.len() + 1));
                assert_eq!(cstr(&b, le32(&b, e + 8), base), m.string);
            }
        }
        // Strings.
        assert_eq!(cstr(&b, le32(&b, OFF_CMDLINE), base), cmdline);
        assert_eq!(cstr(&b, le32(&b, OFF_LOADER_NAME), base), loader);
        // mem_lower / mem_upper agree with the layout.
        let lower = available_end_from(&lay, 0).map_or(0, |e| e.min(640 * 1024) / 1024);
        assert_eq!(u64::from(le32(&b, OFF_MEM_LOWER)), lower);
        let upper = available_end_from(&lay, 1 << 20).map_or(0, |e| (e - (1 << 20)) / 1024);
        assert_eq!(
            u64::from(le32(&b, OFF_MEM_UPPER)),
            upper.min(u64::from(u32::MAX))
        );
    }
    assert!(ok > 2_000, "only {ok} accepted");
    assert!(refused > 2_000, "only {refused} refused");
}

#[test]
fn layout_validation_and_available_run_agree_with_a_naive_model() {
    let mut rng = Rng::new(0xB007_0002);
    for _ in 0..30_000 {
        let lay = layout(&mut rng);
        let naive = naive_validate(&lay);
        assert_eq!(validate_layout(&lay), naive, "{lay:?}");
        if naive.is_err() {
            continue;
        }
        let addr = match rng.below(4) {
            0 => 0,
            1 => 1 << 20,
            2 => lay[rng.len(lay.len())].base,
            _ => rng.next() >> rng.below(40),
        };
        let got = available_end_from(&lay, addr);
        // Naive: the region holding addr must be Available; extend while the next is adjacent and Available.
        let want = lay
            .iter()
            .position(|r| addr >= r.base && addr - r.base < r.len)
            .filter(|&i| lay[i].kind == RamKind::Available)
            .map(|mut i| {
                while i + 1 < lay.len()
                    && lay[i + 1].kind == RamKind::Available
                    && lay[i + 1].base == lay[i].base + lay[i].len
                {
                    i += 1;
                }
                lay[i].base + lay[i].len
            });
        assert_eq!(got, want, "{addr:#x} in {lay:?}");
        if let Some(end) = got {
            assert!(end > addr);
        }
    }
}

fn naive_validate(lay: &[RamRegion]) -> Result<(), LayoutError> {
    if lay.is_empty() {
        return Err(LayoutError::Empty);
    }
    if lay.len() > MAX_MMAP_ENTRIES {
        return Err(LayoutError::TooManyRegions);
    }
    let mut prev = 0u128;
    for (index, r) in lay.iter().enumerate() {
        if r.len == 0 {
            return Err(LayoutError::ZeroLength { index });
        }
        let end = u128::from(r.base) + u128::from(r.len);
        if end > u128::from(u64::MAX) {
            return Err(LayoutError::Overflow { index });
        }
        if u128::from(r.base) < prev {
            return Err(LayoutError::OutOfOrderOrOverlapping { index });
        }
        prev = end;
    }
    Ok(())
}
