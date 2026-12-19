//! Hardening round two for the PCI model: the BAR sizing protocol for every kind and size, command-register toggles,
//! the capability chain a guest walks, MSI-X table and PBA accesses of any offset and width checked against a byte
//! model, builder refusals checked against an oracle, and enumeration with a host bridge in slot 0.
//!
//! No third-party dependencies: a xorshift generator with fixed seeds, bounded iteration counts, and each scenario run
//! twice with a digest of everything it read to prove it is deterministic.
//!
//! Caps asserted: 6 BARs, a capability list that lies in 0x40..0x100 and ends within 48 hops, 2048 MSI-X vectors
//! (`table_size` 1..=2048), a vendor capability body of at most 252 bytes, device numbers 0..=31.
#![allow(clippy::cast_possible_truncation, clippy::missing_panics_doc)]
#![allow(clippy::doc_markdown, clippy::similar_names, clippy::too_many_lines)]
#![allow(
    clippy::unreadable_literal,
    clippy::verbose_bit_mask,
    clippy::assert_is_empty
)]
#![allow(
    clippy::items_after_statements,
    clippy::int_plus_one,
    clippy::single_match_else
)]

use hvworker_pci::{
    BarHandler, BarHit, BarKind, BarSpec, ConfigAddress, EcamAddress, Function, FunctionBuilder,
    HitTarget, MsixConfig, PciBus, PciError, Space, command, reg,
};

/// xorshift64*: small, fixed-seed, good enough to wander the input space.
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
        self.next() % n.max(1)
    }
    fn byte(&mut self) -> u8 {
        (self.next() >> 24) as u8
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.byte()).collect()
    }
    fn coin(&mut self) -> bool {
        self.below(2) == 0
    }
    fn edge32(&mut self) -> u32 {
        match self.below(7) {
            0 => 0,
            1 => u32::MAX,
            2 => 0xffff_fff0,
            3 => 0x8000_0000,
            4 => self.below(0x1_0000) as u32,
            5 => 1 << self.below(32),
            _ => self.next() as u32,
        }
    }
    /// 1, 2 or 4 most of the time; 0, 3, 5..9 and huge now and then.
    fn size(&mut self) -> usize {
        match self.below(12) {
            0 => 0,
            1 => 3,
            2 => 5 + self.below(5) as usize,
            3 => usize::MAX - self.below(2) as usize,
            4..=6 => 4,
            7 | 8 => 2,
            _ => 1,
        }
    }
    /// An offset from the whole u16 range, weighted to the interesting places.
    fn offset(&mut self) -> u16 {
        match self.below(6) {
            0 => self.below(0x110) as u16,
            1 => self.below(0x1000) as u16,
            2 => 0xfff0 + self.below(16) as u16,
            3 => 0x00f0 + self.below(32) as u16,
            _ => self.next() as u16,
        }
    }
}

/// FNV-1a over everything a scenario observed.
struct Digest(u64);

impl Digest {
    fn new() -> Self {
        Self(0xcbf2_9ce4_8422_2325)
    }
    fn word(&mut self, v: u64) {
        for b in v.to_le_bytes() {
            self.0 = (self.0 ^ u64::from(b)).wrapping_mul(0x0000_0100_0000_01b3);
        }
    }
}

fn deterministic(run: impl Fn() -> u64) -> u64 {
    let a = run();
    let b = run();
    assert_eq!(a, b, "the scenario is not deterministic");
    assert_ne!(a, Digest::new().0, "the scenario produced nothing");
    a
}

fn legal(offset: u16, size: usize) -> bool {
    matches!(size, 1 | 2 | 4) && usize::from(offset & 3) + size <= 4
}

struct Sink {
    hits: usize,
}

impl BarHandler for Sink {
    fn read(&mut self, _hit: BarHit, data: &mut [u8]) {
        self.hits += 1;
        data.fill(0xab);
    }
    fn write(&mut self, _hit: BarHit, _data: &[u8]) {
        self.hits += 1;
    }
}

// ---- BAR sizing --------------------------------------------------------------------------------------------------

/// The flags a BAR register must show in its low bits.
fn flags_of(kind: BarKind) -> u32 {
    match kind {
        BarKind::Io => 1,
        BarKind::Mem32 { prefetchable } => u32::from(prefetchable) << 3,
        BarKind::Mem64 { prefetchable } => 4 | (u32::from(prefetchable) << 3),
    }
}

fn flag_mask(kind: BarKind) -> u32 {
    match kind {
        BarKind::Io => 3,
        _ => 0xf,
    }
}

/// What a guest reads from BAR `idx` of `f` (and the next dword for a 64-bit BAR), as one 64-bit value.
fn bar_value(f: &Function, idx: usize, wide: bool) -> u64 {
    let at = (reg::BASE_ADDRESS_0 + 4 * idx) as u16;
    let lo = u64::from(f.config_read(at, 4));
    if wide {
        lo | u64::from(f.config_read(at + 4, 4)) << 32
    } else {
        lo
    }
}

/// The standard sizing protocol: save, write all ones, read, restore. Returns the size the guest computes.
fn size_bar(f: &mut Function, idx: usize, kind: BarKind) -> u64 {
    let wide = matches!(kind, BarKind::Mem64 { .. });
    let at = (reg::BASE_ADDRESS_0 + 4 * idx) as u16;
    let saved = bar_value(f, idx, wide);
    f.config_write(at, 4, u32::MAX);
    if wide {
        f.config_write(at + 4, 4, u32::MAX);
    }
    let rb = bar_value(f, idx, wide);
    f.config_write(at, 4, saved as u32);
    if wide {
        f.config_write(at + 4, 4, (saved >> 32) as u32);
    }
    assert_eq!(bar_value(f, idx, wide), saved, "the BAR was not restored");
    assert_eq!(
        rb & u64::from(flag_mask(kind)),
        u64::from(flags_of(kind)),
        "type bits read back wrong"
    );
    let mask = rb & !u64::from(flag_mask(kind));
    if wide {
        (!mask).wrapping_add(1)
    } else {
        // A 32-bit BAR's register has 32 bits: the computation is done in that width and a zero result means 2^32.
        u64::from((!(mask as u32)).wrapping_add(1)).max(if mask as u32 == 0 { 1 << 32 } else { 0 })
    }
}

fn one_bar(kind_size: BarSpec) -> Function {
    Function::builder(0x1234, 0x5678)
        .bar(1, kind_size)
        .build()
        .unwrap()
}

fn all_specs() -> Vec<BarSpec> {
    let mut v = Vec::new();
    for shift in 2..=32 {
        v.push(BarSpec::io(1 << shift));
    }
    for shift in 4..=32 {
        v.push(BarSpec::mem32(1 << shift, false));
        v.push(BarSpec::mem32(1 << shift, true));
    }
    for shift in 4..=63 {
        v.push(BarSpec::mem64(1 << shift, shift % 2 == 0));
    }
    v
}

#[test]
fn sizing_reads_back_exactly_the_declared_size_for_every_kind_and_size() {
    for spec in all_specs() {
        let mut f = one_bar(spec);
        assert_eq!(size_bar(&mut f, 1, spec.kind), spec.size, "{spec:?}");
        // The probe works the same with the command register set either way, and twice in a row.
        for cmd in [0u32, 1, 2, 3, 7, 0x407] {
            f.config_write(reg::COMMAND as u16, 2, cmd);
            assert_eq!(
                size_bar(&mut f, 1, spec.kind),
                spec.size,
                "{spec:?} cmd {cmd:#x}"
            );
        }
        // Everything outside the BAR's slot reads zero after the probe: no neighbour was touched.
        for other in [0usize, 2, 3, 4, 5] {
            if !matches!(spec.kind, BarKind::Mem64 { .. }) || other != 2 {
                assert_eq!(bar_value(&f, other, false), 0, "{spec:?} bar {other}");
            }
        }
    }
}

#[test]
fn programming_a_bar_aligns_it_down_and_keeps_type_bits_and_reserved_bits_clear() {
    let mut rng = Rng::new(0xba9);
    for spec in all_specs() {
        let mut f = one_bar(spec);
        let wide = matches!(spec.kind, BarKind::Mem64 { .. });
        for _ in 0..40 {
            let want = rng.next();
            let at = (reg::BASE_ADDRESS_0 + 4) as u16;
            f.config_write(at, 4, want as u32);
            if wide {
                f.config_write(at + 4, 4, (want >> 32) as u32);
            }
            let limit = if wide { u64::MAX } else { u64::from(u32::MAX) };
            let expect = want & limit & !(spec.size - 1) & !u64::from(flag_mask(spec.kind));
            let got = bar_value(&f, 1, wide);
            assert_eq!(
                got & !u64::from(flag_mask(spec.kind)),
                expect,
                "{spec:?} {want:#x}"
            );
            assert_eq!(
                got & u64::from(flag_mask(spec.kind)),
                u64::from(flags_of(spec.kind))
            );
            if matches!(spec.kind, BarKind::Io) {
                assert_eq!(got & 2, 0, "I/O BAR bit 1 is reserved");
            }
            // The decode range follows the register once the right command bit is set.
            f.config_write(reg::COMMAND as u16, 2, 0);
            assert!(f.bar_range(1).is_none());
            let enable = if matches!(spec.kind, BarKind::Io) {
                command::IO
            } else {
                command::MEMORY
            };
            f.config_write(reg::COMMAND as u16, 2, u32::from(0x7 & !enable));
            assert!(
                f.bar_range(1).is_none(),
                "the other space's enable does not turn this one on"
            );
            f.config_write(reg::COMMAND as u16, 2, u32::from(enable));
            let range = f.bar_range(1).expect("enabled");
            assert_eq!(range.base, expect);
            assert_eq!(range.size, spec.size);
            assert_eq!(
                range.space,
                if matches!(spec.kind, BarKind::Io) {
                    Space::Io
                } else {
                    Space::Memory
                }
            );
        }
    }
}

#[test]
fn sizing_with_byte_and_word_writes_and_split_dwords_matches_a_dword_probe() {
    let mut rng = Rng::new(0xb17e);
    for _ in 0..3000 {
        let specs = all_specs();
        let spec = specs[rng.below(specs.len() as u64) as usize];
        let wide = matches!(spec.kind, BarKind::Mem64 { .. });
        let mut a = one_bar(spec);
        let mut b = one_bar(spec);
        let at = (reg::BASE_ADDRESS_0 + 4) as u16;
        let words = if wide { 2 } else { 1 };
        for w in 0..words {
            let value = rng.next() as u32;
            a.config_write(at + 4 * w, 4, value);
            match rng.below(3) {
                0 => {
                    for lane in 0..4u16 {
                        b.config_write(at + 4 * w + lane, 1, value >> (8 * lane));
                    }
                }
                1 => {
                    b.config_write(at + 4 * w + 2, 2, value >> 16);
                    b.config_write(at + 4 * w, 2, value);
                }
                _ => b.config_write(at + 4 * w, 4, value),
            }
        }
        assert_eq!(bar_value(&a, 1, wide), bar_value(&b, 1, wide), "{spec:?}");
        // Straddling writes change nothing.
        let before = bar_value(&b, 1, wide);
        b.config_write(at + 1, 4, u32::MAX);
        b.config_write(at + 3, 2, u32::MAX);
        b.config_write(at + 2, 4, u32::MAX);
        assert_eq!(bar_value(&b, 1, wide), before);
    }
}

#[test]
fn bars_beside_a_64_bit_bar_and_the_upper_half_behave() {
    let mut f = Function::builder(1, 2)
        .bar(0, BarSpec::mem32(0x1000, false))
        .bar(1, BarSpec::mem64(1 << 40, true))
        .bar(3, BarSpec::mem64(0x2000, false))
        .bar(5, BarSpec::io(0x20))
        .build()
        .unwrap();
    // Upper halves of the two 64-bit BARs: sizing sees the high mask, a small BAR's upper half is all ones.
    assert_eq!(
        size_bar(&mut f, 1, BarKind::Mem64 { prefetchable: true }),
        1 << 40
    );
    assert_eq!(
        size_bar(
            &mut f,
            3,
            BarKind::Mem64 {
                prefetchable: false
            }
        ),
        0x2000
    );
    f.config_write(0x20, 4, u32::MAX); // BAR 4: the upper half of BAR 3
    assert_eq!(f.config_read(0x20, 4), u32::MAX);
    f.config_write(0x20, 4, 0x7);
    assert_eq!(f.config_read(0x20, 4), 0x7);
    // BAR 2 is the upper half of BAR 1 (a 1 TiB BAR keeps 24 address bits there).
    f.config_write(0x18, 4, u32::MAX);
    assert_eq!(f.config_read(0x18, 4), 0xffff_ff00);
    // Empty slot: BAR 2's neighbour. Not declared, so it reads zero and ignores writes. (Slot 2 is the upper half.)
    // I/O BAR 5.
    f.config_write(0x24, 4, u32::MAX);
    assert_eq!(f.config_read(0x24, 4), 0xffff_ffe1);
    // The header type reads 0 and the 0x28..0x30 and 0x30 (expansion ROM) registers are inert.
    assert_eq!(f.config_read(0x0e, 1), 0);
    for off in [0x28_u16, 0x2c, 0x30] {
        let before = f.config_read(off, 4);
        f.config_write(off, 4, u32::MAX);
        assert_eq!(f.config_read(off, 4), before, "{off:#x}");
    }
    assert_eq!(f.config_read(0x30, 4), 0);
}

#[test]
fn overlapping_assignments_decode_to_the_lowest_device_then_lowest_bar() {
    let mut rng = Rng::new(0x0a11_0ca7);
    fn devices() -> Vec<Function> {
        (0..3)
            .map(|i| {
                Function::builder(0x1111 + i, 0x2222)
                    .bar(0, BarSpec::mem32(0x1000, false))
                    .bar(1, BarSpec::mem64(0x4000, true))
                    .bar(3, BarSpec::io(0x40))
                    .build()
                    .unwrap()
            })
            .collect()
    }
    let mut bus = PciBus::new();
    let slots = [4u8, 7, 30];
    for (slot, f) in slots.iter().zip(devices()) {
        bus.add(*slot, f).unwrap();
    }
    let mut digest = 0u64;
    for _ in 0..20_000 {
        let slot = slots[rng.below(3) as usize];
        match rng.below(4) {
            0 => bus.config_write(0, slot, 0, reg::COMMAND as u16, 2, rng.below(8) as u32),
            _ => {
                // Programmed values drawn from a small set of bases so that BARs of different devices collide often.
                let bases = [
                    0u32,
                    0x1000,
                    0x2000,
                    0x4000,
                    0x8000,
                    0xfee0_0000,
                    0xffff_f000,
                ];
                let at = reg::BASE_ADDRESS_0 as u16 + 4 * [0u16, 1, 2, 3, 4][rng.below(5) as usize];
                let v = bases[rng.below(bases.len() as u64) as usize];
                bus.config_write(0, slot, 0, at, 4, v);
            }
        }
        for space in [Space::Memory, Space::Io] {
            let addr = match rng.below(3) {
                0 => [
                    0u64,
                    0x1000,
                    0x1fff,
                    0x2000,
                    0x4000,
                    0x5000,
                    0x8000,
                    0xfee0_0000,
                    0xffff_f000,
                ][rng.below(9) as usize],
                1 => rng.below(0x1_0000),
                _ => rng.next(),
            };
            let len = [1u64, 2, 4, 8, 0x1000][rng.below(5) as usize];
            // Independent oracle: scan every declared BAR in (device, bar) order.
            let mut want = None;
            'scan: for slot in slots {
                let f = bus.function(slot).unwrap();
                for bar in 0..6 {
                    let Some(r) = f.bar_range(bar) else { continue };
                    let end = addr.checked_add(len);
                    if r.space == space
                        && end.is_some_and(|e| addr >= r.base && e <= r.base.saturating_add(r.size))
                    {
                        want = Some((slot, bar as u8, addr - r.base));
                        break 'scan;
                    }
                }
            }
            let got = bus
                .decode(space, addr, len)
                .map(|h| (h.device, h.bar, h.offset));
            assert_eq!(got, want, "{space:?} {addr:#x}+{len}");
            digest = digest
                .wrapping_mul(31)
                .wrapping_add(got.map_or(0, |g| u64::from(g.0) + 1));
        }
    }
    assert_ne!(digest, 0);
}

// ---- command register, status, reserved bits ---------------------------------------------------------------------

/// Bytes a guest may change in the type 0 header: command, cache line size, latency timer, interrupt line and the BARs.
fn writable(off: usize) -> u8 {
    match off {
        0x04 => command::WRITABLE.to_le_bytes()[0],
        0x05 => command::WRITABLE.to_le_bytes()[1],
        0x0c | 0x0d | 0x3c | 0x10..=0x27 => 0xff,
        _ => 0,
    }
}

fn snapshot(f: &Function) -> Vec<u8> {
    (0..256u16).map(|o| f.config_read(o, 1) as u8).collect()
}

fn random_function(rng: &mut Rng) -> Function {
    loop {
        let mut b = Function::builder(rng.next() as u16, rng.next() as u16);
        b = b
            .class(rng.byte(), rng.byte(), rng.byte())
            .revision(rng.byte())
            .interrupt_pin(rng.byte() & 3);
        if rng.coin() {
            b = b.bar(0, BarSpec::mem64(1 << (4 + rng.below(40)), rng.coin()));
        }
        if rng.coin() {
            b = b.bar(2, BarSpec::mem32(1 << (12 + rng.below(8)), rng.coin()));
        }
        if rng.coin() {
            b = b.bar(3, BarSpec::io(1 << (2 + rng.below(10))));
        }
        for _ in 0..rng.below(5) {
            let n = [0usize, 1, 13, 40, 120, 252][rng.below(6) as usize];
            b = b.vendor_capability(&rng.bytes(n));
        }
        if rng.coin() {
            b = b.bar(4, BarSpec::mem32(0x10000, false)).msix(MsixConfig {
                table_size: 1 + rng.below(2048) as u16,
                table_bir: 4,
                table_offset: 0,
                pba_bir: 4,
                pba_offset: 0x8000,
            });
        }
        if let Ok(f) = b.build() {
            return f;
        }
    }
}

#[test]
fn config_space_changes_only_where_documented_and_reserved_bits_stay_zero() {
    let run = |seed: u64| {
        let mut rng = Rng::new(seed);
        let mut digest = Digest::new();
        for _ in 0..120 {
            let mut f = random_function(&mut rng);
            let first = snapshot(&f);
            let has_msix = f.msix_table().is_some();
            let cap_status = f.status();
            let mut msix_cap = None;
            if has_msix {
                // The MSI-X capability: walk to it.
                let mut at = u16::from(first[reg::CAPABILITY_LIST]);
                while at != 0 {
                    if first[usize::from(at)] == 0x11 {
                        msix_cap = Some(usize::from(at));
                    }
                    at = u16::from(first[usize::from(at) + 1]);
                }
            }
            for _ in 0..400 {
                let (off, size, value) = (rng.offset(), rng.size(), rng.edge32());
                let r = f.config_read(off, size);
                if legal(off, size) && size < 4 {
                    assert!(r < 1 << (8 * size));
                }
                digest.word(u64::from(r));
                f.config_write(off, size, value);
            }
            let now = snapshot(&f);
            for (off, (a, b)) in first.iter().zip(&now).enumerate() {
                let mut mask = writable(off);
                if let Some(cap) = msix_cap
                    && off == cap + 3
                {
                    mask = 0xc0;
                }
                assert_eq!(
                    a & !mask,
                    b & !mask,
                    "byte {off:#x} changed outside its writable bits"
                );
            }
            // Reserved bits of the command register stay zero; the status register never changes.
            assert_eq!(f.command() & !command::WRITABLE, 0);
            assert_eq!(f.status(), cap_status);
            // Header type 0 (single function, no multifunction bit), the ROM register and the cardbus pointer are 0.
            assert_eq!(f.config_read(reg::HEADER_TYPE as u16, 1), 0);
            assert_eq!(f.config_read(reg::ROM_ADDRESS as u16, 4), 0);
            assert_eq!(f.config_read(reg::CARDBUS_CIS as u16, 4), 0);
            // MSI-X message control: only enable and function mask moved; the table size field did not.
            if let Some(cap) = msix_cap {
                let ctl = f.config_read((cap + 2) as u16, 2) as u16;
                let before = u16::from_le_bytes([first[cap + 2], first[cap + 3]]);
                assert_eq!(
                    ctl & 0x3fff,
                    before & 0x3fff,
                    "QSIZE or reserved bits moved"
                );
                assert_eq!(f.msix_enabled(), ctl & 0x8000 != 0);
                assert_eq!(f.msix_function_masked(), ctl & 0x4000 != 0);
            }
            digest.word(u64::from(f.command()));
        }
        digest.0
    };
    deterministic(|| run(0xc0de));
    deterministic(|| run(0xfeed));
}

#[test]
fn command_register_toggles_follow_the_write_mask_for_every_width_and_lane() {
    let mut rng = Rng::new(0xc3d);
    let mut f = Function::builder(1, 2)
        .bar(0, BarSpec::mem32(0x1000, false))
        .bar(1, BarSpec::io(0x10))
        .build()
        .unwrap();
    let mut model = 0u16;
    for _ in 0..40_000 {
        let off = rng.offset() & 0x7; // around the command and status registers
        let (size, value) = (rng.size(), rng.edge32());
        f.config_write(off, size, value);
        if legal(off, size) {
            for lane in 0..size {
                let at = usize::from(off) + lane;
                if at == 4 || at == 5 {
                    let byte = (value >> (8 * lane)) as u8;
                    let w = command::WRITABLE.to_le_bytes()[at - 4];
                    let mut b = model.to_le_bytes();
                    b[at - 4] = (b[at - 4] & !w) | (byte & w);
                    model = u16::from_le_bytes(b);
                }
            }
        }
        assert_eq!(f.command(), model);
        assert_eq!(f.command() & !command::WRITABLE, 0);
        assert_eq!(f.bar_range(0).is_some(), model & command::MEMORY != 0);
        assert_eq!(f.bar_range(1).is_some(), model & command::IO != 0);
        assert_eq!(
            f.status(),
            0,
            "no capability list, and the status bits are read-only"
        );
    }
}

// ---- capability chain --------------------------------------------------------------------------------------------

/// A guest-style walk: bounded to 48 hops, refusing pointers outside the capability area or not dword aligned, and
/// reporting `None` if the bound was hit (a chain that did not terminate).
fn walk(f: &Function, rng: &mut Rng) -> Option<Vec<(u8, u8)>> {
    let mut out = Vec::new();
    if f.config_read(reg::STATUS as u16, 2) & 0x10 == 0 {
        assert_eq!(f.config_read(reg::CAPABILITY_LIST as u16, 1), 0);
        return Some(out);
    }
    let mut at = f.config_read(reg::CAPABILITY_LIST as u16, 1) as u16;
    for _ in 0..48 {
        if at == 0 {
            return Some(out);
        }
        assert!(
            (0x40..0x100).contains(&at) && at % 4 == 0,
            "pointer {at:#x}"
        );
        // Read the id and next with a random but legal access pattern.
        let (id, next) = if rng.coin() {
            let w = f.config_read(at, 2);
            (w as u8, (w >> 8) as u8)
        } else {
            (f.config_read(at, 1) as u8, f.config_read(at + 1, 1) as u8)
        };
        out.push((at as u8, id));
        at = u16::from(next);
    }
    None
}

#[test]
fn the_capability_chain_always_terminates_in_order_and_cannot_be_rewritten_by_the_guest() {
    let run = |seed: u64| {
        let mut rng = Rng::new(seed);
        let mut digest = Digest::new();
        let mut longest = 0;
        for _ in 0..300 {
            let mut f = random_function(&mut rng);
            let before = walk(&f, &mut rng).expect("chain terminates");
            // Hostile writes aimed at the chain: the pointer, every `next` byte, every id byte, and random places.
            for (at, _) in &before {
                for lane in 0..4u16 {
                    f.config_write(u16::from(*at) + lane, 1, rng.edge32());
                }
                f.config_write(u16::from(*at), 4, u32::MAX);
                f.config_write(u16::from(*at) + 1, 1, 0x40);
            }
            f.config_write(reg::CAPABILITY_LIST as u16, 1, 0x40);
            f.config_write(reg::CAPABILITY_LIST as u16, 4, rng.edge32());
            f.config_write(reg::STATUS as u16, 2, 0);
            for _ in 0..200 {
                f.config_write(rng.offset(), rng.size(), rng.edge32());
            }
            let after = walk(&f, &mut rng).expect("chain still terminates");
            assert_eq!(before, after, "the guest rewrote the capability chain");
            // The list is in ascending address order inside the area, ends within the 192 bytes available.
            let mut prev = 0;
            for (at, _) in &after {
                assert!(*at > prev || prev == 0);
                prev = *at;
            }
            longest = longest.max(after.len());
            digest.word(after.len() as u64);
            for (at, id) in after {
                digest.word(u64::from(at) << 8 | u64::from(id));
            }
        }
        assert!(
            longest >= 3,
            "the generator never built a chain of {longest}"
        );
        digest.0
    };
    deterministic(|| run(0xcab));
}

#[test]
fn a_capability_list_that_does_not_fit_is_refused_not_wrapped_or_truncated() {
    // 12 vendor capabilities of 16 bytes fill 0x40..0x100 exactly; the 13th does not fit.
    let mut b = Function::builder(1, 1);
    for i in 0..12 {
        b = b.vendor_capability(&[i; 13]);
    }
    let f = b.clone().build().unwrap();
    let mut rng = Rng::new(1);
    let chain = walk(&f, &mut rng).unwrap();
    assert_eq!(chain.len(), 12);
    assert_eq!(chain.last().unwrap().0, 0xf0);
    assert_eq!(
        b.clone().vendor_capability(&[0]).build().unwrap_err(),
        PciError::CapabilityListFull
    );
    // A body of 252 bytes is the longest cap_len can express; 253 is refused at once.
    assert!(
        Function::builder(1, 1)
            .vendor_capability(&[0; 252])
            .build()
            .is_err(),
        "256 bytes cannot sit before 0x100"
    );
    assert_eq!(
        Function::builder(1, 1)
            .vendor_capability(&[0; 253])
            .build()
            .unwrap_err(),
        PciError::CapabilityListFull
    );
    assert_eq!(
        Function::builder(1, 1)
            .vendor_capability(&vec![0; 100_000])
            .build()
            .unwrap_err(),
        PciError::CapabilityListFull
    );
    // 188 bytes of body (cap 192 with padding) is the biggest that fits at 0x40.
    let f = Function::builder(1, 1)
        .vendor_capability(&[7; 189])
        .build()
        .unwrap();
    assert_eq!(walk(&f, &mut rng).unwrap(), vec![(0x40, 9)]);
    assert_eq!(f.config_read(0x42, 1), 192);
}

// ---- MSI-X -------------------------------------------------------------------------------------------------------

#[test]
fn msix_builder_agrees_with_an_oracle_including_overlap_of_the_table_and_the_pba() {
    let mut rng = Rng::new(0x51e);
    let (mut ok, mut bad) = (0, 0);
    for _ in 0..30_000 {
        let bar_size: u64 = 1 << (4 + rng.below(18));
        let cfg = MsixConfig {
            table_size: match rng.below(6) {
                0 => 0,
                1 => 2048,
                2 => 2049,
                3 => u16::MAX,
                _ => 1 + rng.below(300) as u16,
            },
            table_bir: [2, 2, 2, 0, 5, 6, 7, 255][rng.below(8) as usize],
            table_offset: match rng.below(4) {
                0 => (rng.below(bar_size + 8) & !7) as u32,
                1 => rng.below(0x100) as u32,
                2 => rng.edge32(),
                _ => 0,
            },
            pba_bir: [2, 2, 2, 0, 5, 6, 7, 255][rng.below(8) as usize],
            pba_offset: match rng.below(4) {
                0 => (rng.below(bar_size + 8) & !7) as u32,
                1 => rng.below(0x2000) as u32 & !7,
                2 => rng.edge32(),
                _ => 0x4000,
            },
        };
        // BAR 2 is a memory BAR of `bar_size`; BAR 0 is an I/O BAR; BAR 5 does not exist.
        let b: FunctionBuilder = Function::builder(1, 2)
            .bar(0, BarSpec::io(0x100))
            .bar(2, BarSpec::mem32(bar_size.max(16), false))
            .msix(cfg);
        let spec_size = bar_size.max(16);
        let table_bytes = u64::from(cfg.table_size) * 16;
        let pba_bytes = u64::from(cfg.table_size).div_ceil(64) * 8;
        let in_bar =
            |bir: u8, off: u32, bytes: u64| bir == 2 && u64::from(off) + bytes <= spec_size;
        let overlap = cfg.table_bir == cfg.pba_bir
            && u64::from(cfg.table_offset) < u64::from(cfg.pba_offset) + pba_bytes
            && u64::from(cfg.pba_offset) < u64::from(cfg.table_offset) + table_bytes;
        let expect_ok = cfg.table_size != 0
            && cfg.table_size <= 2048
            && cfg.table_offset & 7 == 0
            && cfg.pba_offset & 7 == 0
            && in_bar(cfg.table_bir, cfg.table_offset, table_bytes)
            && in_bar(cfg.pba_bir, cfg.pba_offset, pba_bytes)
            && !overlap;
        match b.build() {
            Ok(f) => {
                ok += 1;
                assert!(expect_ok, "accepted {cfg:?} in a {spec_size:#x} BAR");
                assert_eq!(f.msix_table().unwrap().len(), usize::from(cfg.table_size));
                assert_eq!(
                    f.msix_table_location(),
                    Some((cfg.table_bir, cfg.table_offset))
                );
                assert_eq!(f.msix_pba_location(), Some((cfg.pba_bir, cfg.pba_offset)));
            }
            Err(e) => {
                bad += 1;
                assert!(!expect_ok, "refused {cfg:?} in a {spec_size:#x} BAR: {e}");
                assert_eq!(e, PciError::BadMsix);
            }
        }
    }
    assert!(ok > 200 && bad > 200, "{ok} accepted, {bad} refused");
}

/// A byte model of the MSI-X table: address and data bytes are stored as written, only bit 0 of vector control is.
struct TableModel {
    bytes: Vec<u8>,
}

impl TableModel {
    fn new(vectors: usize) -> Self {
        let mut bytes = vec![0; vectors * 16];
        for v in 0..vectors {
            bytes[v * 16 + 12] = 1; // every vector resets masked
        }
        Self { bytes }
    }
    fn write(&mut self, offset: u64, data: &[u8]) {
        for (i, b) in data.iter().enumerate() {
            let o = offset.saturating_add(i as u64);
            if o >= self.bytes.len() as u64 {
                continue;
            }
            let o = o as usize;
            match o % 16 {
                12 => self.bytes[o] = b & 1,
                13..=15 => {}
                _ => self.bytes[o] = *b,
            }
        }
    }
}

#[test]
fn msix_table_and_pba_accesses_of_any_offset_width_and_alignment_match_a_byte_model() {
    let run = |seed: u64| {
        let mut rng = Rng::new(seed);
        let mut digest = Digest::new();
        for _ in 0..40 {
            let vectors = [1usize, 2, 7, 64, 65, 200, 2048][rng.below(7) as usize];
            let (table_off, pba_off) = (
                0x100u32,
                0x100 + (vectors as u32 * 16).next_multiple_of(8) + 8 * rng.below(3) as u32,
            );
            let f = Function::builder(1, 2)
                .bar(2, BarSpec::mem32(0x1_0000 * 4, false))
                .msix(MsixConfig {
                    table_size: vectors as u16,
                    table_bir: 2,
                    table_offset: table_off,
                    pba_bir: 2,
                    pba_offset: pba_off,
                })
                .build()
                .unwrap();
            let mut bus = PciBus::new();
            bus.add(0, f).unwrap();
            let base = 0xe000_0000u32;
            bus.config_write(0, 0, 0, 0x18, 4, base);
            bus.config_write(0, 0, 0, reg::COMMAND as u16, 2, 2);
            let mut model = TableModel::new(vectors);
            let mut sink = Sink { hits: 0 };
            let table_bytes = vectors as u64 * 16;
            let pba_bytes = (vectors as u64).div_ceil(64) * 8;
            for _ in 0..2500 {
                let len = [1usize, 2, 4, 8, 3, 16, 0][rng.below(7) as usize];
                let region = rng.below(4);
                let rel = match region {
                    0 => u64::from(table_off) + rng.below(table_bytes + 24),
                    1 => u64::from(pba_off) + rng.below(pba_bytes + 24),
                    2 => rng.below(0x4_0000 + 64),
                    _ => u64::from(table_off) + table_bytes - rng.below(20).min(table_bytes),
                };
                let addr = u64::from(base) + rel;
                let hit = bus.decode(Space::Memory, addr, len as u64);
                if rng.below(3) == 0 {
                    let data = rng.bytes(len);
                    let ok = bus.bar_write(Space::Memory, addr, &data, &mut sink);
                    assert_eq!(ok, hit.is_some());
                    if let Some(h) = hit {
                        match h.target {
                            HitTarget::MsixTable => {
                                assert!(h.offset >= u64::from(table_off));
                                model.write(h.offset - u64::from(table_off), &data);
                            }
                            HitTarget::MsixPba | HitTarget::Bar => {}
                        }
                    }
                } else {
                    let mut data = rng.bytes(len);
                    let ok = bus.bar_read(Space::Memory, addr, &mut data, &mut sink);
                    assert_eq!(ok, hit.is_some());
                    digest.word(
                        data.iter()
                            .fold(7u64, |a, b| a.wrapping_mul(131).wrapping_add(u64::from(*b))),
                    );
                    if let Some(h) = hit {
                        let rel = h.offset;
                        match h.target {
                            HitTarget::MsixTable => {
                                let at = (rel - u64::from(table_off)) as usize;
                                assert_eq!(
                                    data,
                                    &model.bytes[at..at + len],
                                    "table read at {at:#x}"
                                );
                            }
                            HitTarget::MsixPba => {
                                assert!(data.iter().all(|b| *b == 0), "nothing is pending");
                            }
                            HitTarget::Bar => assert!(data.iter().all(|b| *b == 0xab)),
                        }
                    }
                }
                // Classification is consistent with where the access lies.
                if let Some(h) = hit {
                    let t_end = u64::from(table_off) + table_bytes;
                    let p_end = u64::from(pba_off) + pba_bytes;
                    let in_table =
                        h.offset >= u64::from(table_off) && h.offset + len as u64 <= t_end;
                    let in_pba = h.offset >= u64::from(pba_off) && h.offset + len as u64 <= p_end;
                    assert_eq!(h.target == HitTarget::MsixTable, in_table);
                    assert_eq!(h.target == HitTarget::MsixPba, in_pba && !in_table);
                }
            }
            // The whole table equals the model, and the PBA read does not depend on the table writes.
            let mut dump = vec![0u8; vectors * 16];
            bus.function(0)
                .unwrap()
                .msix_table()
                .unwrap()
                .read(0, &mut dump);
            assert_eq!(dump, model.bytes);
            let mut pba = vec![0u8; pba_bytes as usize + 16];
            bus.function(0)
                .unwrap()
                .msix_table()
                .unwrap()
                .pba_read(0, &mut pba);
            assert!(pba.iter().all(|b| *b == 0));
            digest.word(sink.hits as u64);
        }
        digest.0
    };
    deterministic(|| run(0x3517));
}

#[test]
fn msix_signalling_with_pending_bits_far_past_the_table_never_corrupts_the_pba() {
    let mut rng = Rng::new(0x9ba);
    let mut f = Function::builder(1, 2)
        .bar(2, BarSpec::mem32(0x1_0000, false))
        .msix(MsixConfig {
            table_size: 70,
            table_bir: 2,
            table_offset: 0,
            pba_bir: 2,
            pba_offset: 0x800,
        })
        .build()
        .unwrap();
    let mut pending = [false; 70];
    for _ in 0..30_000 {
        match rng.below(5) {
            0 => {
                let n = if rng.coin() {
                    rng.below(80) as usize
                } else {
                    rng.next() as usize
                };
                let before = f.msix_enabled() && !f.msix_function_masked();
                let masked = f
                    .msix_table()
                    .unwrap()
                    .entry(n)
                    .is_none_or(hvworker_pci::MsixEntry::masked);
                let got = f.msix_signal(n);
                if n < 70 && f.msix_enabled() {
                    if before && !masked {
                        assert!(got.is_some());
                    } else {
                        assert!(got.is_none());
                        pending[n] = true;
                    }
                } else {
                    assert!(got.is_none());
                }
            }
            1 => {
                let enable = rng.below(4) as u32;
                let cap = 0x40u16;
                f.config_write(cap + 2, 2, enable << 14 | rng.below(0x4000) as u32);
            }
            2 => {
                let t = f.msix_table_mut().unwrap();
                let n = rng.below(70);
                t.write(n * 16 + 12, &[rng.byte()]);
            }
            3 => {
                let drained = f.msix_drain_pending();
                if f.msix_enabled() && !f.msix_function_masked() {
                    for (n, _) in &drained {
                        assert!(pending[*n]);
                        pending[*n] = false;
                    }
                    // What remains pending is exactly the masked vectors.
                    for (n, p) in pending.iter().enumerate() {
                        assert_eq!(*p, f.msix_table().unwrap().is_pending(n));
                        if *p {
                            assert!(f.msix_table().unwrap().entry(n).unwrap().masked());
                        }
                    }
                } else {
                    assert!(drained.is_empty());
                }
            }
            _ => {
                let t = f.msix_table_mut().unwrap();
                t.write(rng.next(), &rng.bytes(8));
                let mut b = [0u8; 8];
                t.pba_read(rng.next(), &mut b);
                t.set_pending(rng.next() as usize);
                // Vectors past the last one, in the PBA word that holds the last vectors.
                t.set_pending(70 + rng.below(58) as usize);
                t.clear_pending(rng.next() as usize);
            }
        }
        // Reserved bits stay zero: the PBA's padding bits (vectors 70..128) never read as pending.
        let mut raw = [0u8; 16];
        f.msix_table().unwrap().pba_read(0, &mut raw);
        let words = [
            u64::from_le_bytes(raw[..8].try_into().unwrap()),
            u64::from_le_bytes(raw[8..].try_into().unwrap()),
        ];
        assert_eq!(
            words[1] >> (70 - 64),
            0,
            "a pending bit past the last vector"
        );
        // The two unmodelled arms above poke random pending bits; resynchronise the model with the table.
        for (n, p) in pending.iter_mut().enumerate() {
            *p = f.msix_table().unwrap().is_pending(n);
        }
    }
}

// ---- host bridge and enumeration --------------------------------------------------------------------------------

fn host_bridge() -> Function {
    Function::builder(0x8086, 0x1237)
        .class(0x06, 0x00, 0x00)
        .build()
        .unwrap()
}

fn pci_pci_bridge() -> Function {
    Function::builder(0x1b36, 0x000c)
        .class(0x06, 0x04, 0x00)
        .bar(0, BarSpec::mem64(0x1000, false))
        .build()
        .unwrap()
}

fn cf8(bus: &mut PciBus, address: u32) {
    assert!(bus.io_write(0xcf8, 4, address));
}

#[test]
fn a_bridge_in_slot_zero_enumerates_alone_and_every_other_address_reads_all_ones() {
    let mut rng = Rng::new(0xb91d);
    for bridge in [host_bridge(), pci_pci_bridge()] {
        let class = bridge.config_read(0x08, 4) >> 8;
        let mut bus = PciBus::new();
        bus.add(0, bridge).unwrap();
        assert_eq!(
            bus.add(0, host_bridge()).unwrap_err(),
            PciError::DeviceInUse(0)
        );
        assert_eq!(
            bus.add(32, host_bridge()).unwrap_err(),
            PciError::BadDevice(32)
        );
        assert_eq!(
            bus.add(255, host_bridge()).unwrap_err(),
            PciError::BadDevice(255)
        );
        let mut found = Vec::new();
        for b in 0..=255u8 {
            for d in 0..32u8 {
                for f in 0..8u8 {
                    cf8(&mut bus, ConfigAddress::new(b, d, f, 0).raw());
                    let id = bus.io_read(0xcfc, 4).unwrap();
                    if id != u32::MAX {
                        found.push((b, d, f, id));
                    }
                    // Only the vendor id of an absent function may be all ones; the device id too, as a dword.
                    let ecam = bus.ecam_read(
                        (u64::from(b) << 20) | (u64::from(d) << 15) | (u64::from(f) << 12),
                        4,
                    );
                    assert_eq!(ecam, id, "{b}:{d}.{f}");
                }
            }
        }
        assert_eq!(found.len(), 1);
        assert_eq!((found[0].0, found[0].1, found[0].2), (0, 0, 0));
        assert_eq!(bus.config_read(0, 0, 0, 0x08, 4) >> 8, class);
        // Random raw CF8 values (reserved bits 30:24, low bits 1:0 set) and random data-port accesses never panic and
        // never reach beyond slot 0 / register 0xff.
        let mut digest = Digest::new();
        for _ in 0..30_000 {
            let raw = rng.next() as u32;
            cf8(&mut bus, raw);
            assert_eq!(bus.io_read(0xcf8, 4), Some(raw));
            let port = 0xcf8 + rng.below(10) as u16;
            let size = rng.size();
            if rng.coin() {
                digest.word(u64::from(bus.io_read(port, size).unwrap_or(0xdead)));
            } else {
                let _ = bus.io_write(port, size, rng.edge32());
            }
            let ecam = rng.next();
            digest.word(u64::from(bus.ecam_read(ecam, rng.size())));
            bus.ecam_write(ecam, rng.size(), rng.edge32());
            let a = EcamAddress::decode(ecam);
            assert!(a.device < 32 && a.function < 8 && a.offset < 0x1000);
        }
        // The device survived the barrage with its identity intact.
        assert_eq!(
            bus.config_read(0, 0, 0, 0, 2),
            u32::from(bus.function(0).unwrap().vendor_id())
        );
        assert_eq!(bus.function(0).unwrap().command() & !command::WRITABLE, 0);
    }
}
