//! Property fuzz tests for the PCI model, written after `hardening.rs`, `hardening2.rs` and `gaps.rs`. Those feed
//! hostile offsets, widths and values; this file adds properties over *random devices* rather than the one fixed
//! device they use: width consistency, lane isolation and read-back idempotence of configuration space, an
//! independent oracle for BAR decoding across several devices, equality of the three configuration access paths
//! (direct, mechanism #1 ports, ECAM), and an exact state-machine model of MSI-X (message control, table writes of any
//! width and alignment, signalling, the pending bit array and draining).
//!
//! No third-party dependencies: a xorshift generator with fixed seeds and bounded iteration counts.
#![allow(
    clippy::too_many_lines,
    clippy::similar_names,
    clippy::many_single_char_names,
    clippy::doc_markdown,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    clippy::cast_possible_truncation,
    clippy::unused_self,
    clippy::assert_is_empty,
    clippy::missing_panics_doc,
    clippy::unreadable_literal
)]

use hypervkit_pci::{
    BarHandler, BarHit, BarKind, BarSpec, Function, HitTarget, MsixConfig, MsixMessage, PciBus,
    Space, command,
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
        self.next() % n.max(1)
    }
    fn chance(&mut self, n: u64) -> bool {
        self.below(n) == 0
    }
    /// A 32-bit value that is often a BAR-programming-shaped one (all ones, high bits, a round address).
    fn word(&mut self) -> u32 {
        match self.below(6) {
            0 => u32::MAX,
            1 => 0,
            2 => (self.next() as u32) & 0xffff_f000,
            3 => (self.next() as u32) & 0xfff0_0000,
            _ => self.next() as u32,
        }
    }
}

/// The index of the BAR that holds the MSI-X table and PBA when a function has them.
const MSIX_BAR: u8 = 5;

/// A random function: BARs 0 to 4 of random kinds and sizes (a 64-bit one takes two slots), and, when `msix`, BAR 5
/// as a 4 KiB memory BAR holding an MSI-X table of 1 to 64 vectors at offset 0 and the PBA at 0x800.
fn random_function(rng: &mut Rng, msix: bool) -> (Function, u16) {
    let mut b = Function::builder(0x1234, rng.below(0x10000) as u16)
        .class(2, 0, 0)
        .interrupt_pin(1);
    let mut i = 0u8;
    while i < 5 {
        match rng.below(5) {
            0 => i += 1,
            1 | 2 => {
                b = b.bar(i, BarSpec::mem32(1 << (4 + rng.below(24)), rng.chance(2)));
                i += 1;
            }
            3 if i <= 3 => {
                b = b.bar(i, BarSpec::mem64(1 << (4 + rng.below(40)), rng.chance(2)));
                i += 2;
            }
            _ => {
                b = b.bar(i, BarSpec::io(1 << (2 + rng.below(8))));
                i += 1;
            }
        }
    }
    let table = 1 + rng.below(64) as u16;
    if msix {
        b = b
            .bar(MSIX_BAR, BarSpec::mem32(0x1000, false))
            .msix(MsixConfig {
                table_size: table,
                table_bir: MSIX_BAR,
                table_offset: 0,
                pba_bir: MSIX_BAR,
                pba_offset: 0x800,
            });
    }
    (
        b.build().expect("the generator only makes valid functions"),
        table,
    )
}

fn random_function_any(rng: &mut Rng) -> (Function, u16) {
    let msix = rng.chance(2);
    random_function(rng, msix)
}

/// Program every BAR dword with a random value in a random order, then a random command register.
fn program(rng: &mut Rng, f: &mut Function) {
    let mut order: Vec<u16> = (0..6).map(|i| 0x10 + 4 * i).collect();
    for i in (1..order.len()).rev() {
        order.swap(i, rng.below(i as u64 + 1) as usize);
    }
    for at in order {
        let v = rng.word();
        f.config_write(at, 4, v);
    }
    f.config_write(0x04, 2, rng.below(8) as u32);
}

fn image(f: &Function) -> Vec<u8> {
    (0..256u16).map(|o| f.config_read(o, 1) as u8).collect()
}

/// For random functions in any programmed state: the byte, word and dword views of every dword agree; a write of
/// width `s` at `o` changes no byte outside `o..o+s` of the readable image (an unsupported width or a cross-dword
/// access changes none); writing back exactly what was just read changes nothing; and repeating a write changes
/// nothing further.
#[test]
fn config_space_views_agree_writes_stay_in_their_lanes_and_read_back_is_idempotent() {
    let mut rng = Rng::new(0x0C0F_1600);
    let mut writes = 0u32;
    for case in 0..150u32 {
        let (mut f, _) = random_function(&mut rng, case % 2 == 0);
        program(&mut rng, &mut f);
        for step in 0..60u32 {
            let before = image(&f);
            let size = [1usize, 2, 4, 4, 2, 1, 3, 8][rng.below(8) as usize];
            let offset = if rng.chance(4) {
                rng.below(0x1000) as u16
            } else {
                rng.below(0x100) as u16
            };
            let value = rng.word();
            f.config_write(offset, size, value);
            writes += 1;
            let after = image(&f);
            let legal =
                matches!(size, 1 | 2 | 4) && usize::from(offset & 3) + size <= 4 && offset < 256;
            for (i, (a, b)) in before.iter().zip(&after).enumerate() {
                let inside = legal && i >= usize::from(offset) && i < usize::from(offset) + size;
                assert!(
                    inside || a == b,
                    "case {case} step {step}: byte {i:#x} changed by a {size}-byte write at {offset:#x}"
                );
            }
            // The write is idempotent.
            f.config_write(offset, size, value);
            assert_eq!(
                image(&f),
                after,
                "case {case} step {step}: a repeated write changed state"
            );

            // Views agree on every dword.
            for d in (0..256u16).step_by(4) {
                let dw = f.config_read(d, 4);
                let lo = f.config_read(d, 2) | f.config_read(d + 2, 2) << 16;
                let by = (0..4).fold(0u32, |acc, k| acc | f.config_read(d + k, 1) << (8 * k));
                assert_eq!((dw, dw), (lo, by), "case {case}: dword {d:#x} views differ");
            }
            // Read, write back: nothing changes (a BAR dword reads as address plus flags and keeps only address bits).
            let ro = (rng.below(64) * 4) as u16;
            let v = f.config_read(ro, 4);
            let snap = image(&f);
            f.config_write(ro, 4, v);
            assert_eq!(
                image(&f),
                snap,
                "case {case}: writing back {v:#x} at {ro:#x} changed state"
            );
        }
    }
    assert!(writes >= 9_000);
}

/// A device and bus slot of random functions, programmed at random, answers `decode` exactly as an independent oracle
/// built from each function's `bar_range`: the lowest device, then lowest BAR, that wholly contains the access wins.
/// Every programmed range is aligned to its size and a 32-bit or I/O BAR ends at or below 4 GiB. The hit target is
/// the MSI-X table or PBA only when the access lies wholly inside that structure. `bar_read` and `bar_write` claim an
/// access exactly when `decode` does, and call the handler exactly for `HitTarget::Bar`.
#[test]
fn bar_decoding_across_random_devices_matches_an_independent_oracle() {
    struct Counter(u32);
    impl BarHandler for Counter {
        fn read(&mut self, _: BarHit, d: &mut [u8]) {
            self.0 += 1;
            d.fill(0x5a);
        }
        fn write(&mut self, _: BarHit, _: &[u8]) {
            self.0 += 1;
        }
    }
    let mut rng = Rng::new(0xDEC0_DE01);
    let (mut hits, mut table_hits, mut pba_hits) = (0u32, 0u32, 0u32);
    for case in 0..120u32 {
        let mut bus = PciBus::new();
        let n = 1 + rng.below(5) as usize;
        let mut slots: Vec<u8> = (0..32).collect();
        for _ in 0..n {
            let slot = slots.swap_remove(rng.below(slots.len() as u64) as usize);
            let (mut f, _) = random_function_any(&mut rng);
            program(&mut rng, &mut f);
            // Half the time place BARs at addresses the oracle will find interesting: overlapping and adjacent ones.
            if rng.chance(2) {
                for at in (0x10..0x28).step_by(4) {
                    f.config_write(at, 4, (rng.below(8) as u32) << 28);
                }
            }
            bus.add(slot, f).unwrap();
        }
        let mut ranges = Vec::new();
        for dev in 0..32u8 {
            let Some(f) = bus.function(dev) else { continue };
            for bar in 0..6usize {
                if let Some(r) = f.bar_range(bar) {
                    assert!(r.size.is_power_of_two());
                    assert_eq!(
                        r.base % r.size,
                        0,
                        "case {case}: BAR {bar} of {dev} is not aligned to its size"
                    );
                    if !matches!(f.bar_spec(bar).unwrap().kind, BarKind::Mem64 { .. }) {
                        assert!(
                            r.base + r.size <= 1 << 32,
                            "case {case}: a 32-bit BAR ends above 4 GiB"
                        );
                    }
                    ranges.push((dev, bar as u8, r));
                }
            }
        }
        let mut handler = Counter(0);
        for probe in 0..1_500u32 {
            let (space, addr, len) = if !ranges.is_empty() && rng.chance(3) {
                let (_, _, r) = ranges[rng.below(ranges.len() as u64) as usize];
                let len = [0u64, 1, 2, 4, 8, 16, 4096][rng.below(7) as usize];
                let addr = match rng.below(7) {
                    5 => r.base.wrapping_add(0x800 + rng.below(10)),
                    6 => r.base.wrapping_add(rng.below(0x300)),
                    0 => r.base.wrapping_sub(rng.below(3)),
                    1 => r
                        .base
                        .wrapping_add(r.size)
                        .wrapping_sub(len)
                        .wrapping_add(rng.below(3)),
                    2 => r.base + rng.below(r.size.min(1 << 20)),
                    3 => r.base.wrapping_add(r.size).wrapping_sub(rng.below(3)),
                    _ => r.base,
                };
                (r.space, addr, len)
            } else {
                let space = if rng.chance(2) {
                    Space::Memory
                } else {
                    Space::Io
                };
                (
                    space,
                    rng.next() >> rng.below(64),
                    [1u64, 2, 4, 8, u64::MAX][rng.below(5) as usize],
                )
            };
            let oracle = addr.checked_add(len).and_then(|end| {
                ranges
                    .iter()
                    .find(|(_, _, r)| {
                        r.space == space && addr >= r.base && end <= r.base.saturating_add(r.size)
                    })
                    .map(|&(d, b, r)| (d, b, addr - r.base))
            });
            let got = bus.decode(space, addr, len);
            assert_eq!(
                got.map(|h| (h.device, h.bar, h.offset)),
                oracle,
                "case {case} probe {probe}: {space:?} {addr:#x}+{len:#x}"
            );
            if let Some(h) = got {
                hits += 1;
                let f = bus.function(h.device).unwrap();
                let inside = |loc: Option<(u8, u32)>, bytes: u64| {
                    loc.is_some_and(|(b, o)| {
                        b == h.bar
                            && h.offset >= u64::from(o)
                            && h.offset + len <= u64::from(o) + bytes
                    })
                };
                let (table_bytes, pba_bytes) = f
                    .msix_table()
                    .map_or((0, 0), |t| (t.table_bytes(), t.pba_bytes()));
                match h.target {
                    HitTarget::MsixTable => {
                        table_hits += 1;
                        assert!(inside(f.msix_table_location(), table_bytes));
                    }
                    HitTarget::MsixPba => {
                        pba_hits += 1;
                        assert!(inside(f.msix_pba_location(), pba_bytes));
                    }
                    HitTarget::Bar => {
                        assert!(
                            !inside(f.msix_table_location(), table_bytes)
                                && !inside(f.msix_pba_location(), pba_bytes)
                        );
                    }
                }
                // bar_read/bar_write claim it, and reach the handler only for plain BAR hits. Keep lengths sane.
                if len <= 64 {
                    let before = handler.0;
                    let mut buf = vec![0u8; len as usize];
                    assert!(bus.bar_read(space, addr, &mut buf, &mut handler));
                    assert!(bus.bar_write(space, addr, &buf, &mut handler));
                    assert_eq!(
                        handler.0 - before,
                        if h.target == HitTarget::Bar { 2 } else { 0 }
                    );
                }
            } else if len <= 64 {
                let mut buf = vec![0u8; len as usize];
                assert!(!bus.bar_read(space, addr, &mut buf, &mut handler));
                assert!(!bus.bar_write(space, addr, &buf, &mut handler));
            }
        }
    }
    assert!(
        hits > 3_000 && table_hits > 20 && pba_hits > 20,
        "hits {hits}, table {table_hits}, pba {pba_hits}"
    );
}

/// The same random configuration writes made through the direct API, through mechanism #1 (`0xCF8` latch then the
/// `0xCFC` window at the right byte lane) and through ECAM leave three buses with identical configuration space in
/// every slot, and the three paths read back the same bytes for random reads (empty slots, bus 1 and function 1 read
/// all-ones on all of them).
#[test]
fn direct_mechanism_one_and_ecam_access_paths_stay_identical() {
    let mut rng = Rng::new(0x3A7_u64 ^ 0xAC_CE55);
    for case in 0..60u32 {
        let mut direct = PciBus::new();
        for slot in 0..4u8 {
            if rng.chance(4) {
                continue;
            }
            let (mut f, _) = random_function_any(&mut rng);
            program(&mut rng, &mut f);
            direct.add(slot * 5, f).unwrap();
        }
        let mut mech = direct.clone();
        let mut ecam = direct.clone();
        for step in 0..400u32 {
            let bus = u8::from(rng.chance(8));
            let dev = if rng.chance(2) {
                (rng.below(4) * 5) as u8
            } else {
                rng.below(32) as u8
            };
            let func = u8::from(rng.chance(8));
            let size = [1usize, 2, 4][rng.below(3) as usize];
            let offset = rng.below(0x100) as u16;
            let value = rng.word();
            let write = rng.chance(2);
            // Mechanism #1: the latch holds the dword, the port holds the lane.
            let latch = 0x8000_0000
                | u32::from(bus) << 16
                | u32::from(dev) << 11
                | u32::from(func) << 8
                | u32::from(offset & 0xfc);
            let port = 0xCFC + (offset & 3);
            let ecam_off = u64::from(bus) << 20
                | u64::from(dev) << 15
                | u64::from(func) << 12
                | u64::from(offset);
            if write {
                direct.config_write(bus, dev, func, offset, size, value);
                assert!(mech.io_write(0xCF8, 4, latch));
                if usize::from(offset & 3) + size <= 4 {
                    assert!(mech.io_write(port, size, value));
                }
                ecam.ecam_write(ecam_off, size, value);
            } else {
                let a = direct.config_read(bus, dev, func, offset, size);
                assert!(mech.io_write(0xCF8, 4, latch));
                let b = mech.io_read(port, size);
                let c = ecam.ecam_read(ecam_off, size);
                let fits = usize::from(offset & 3) + size <= 4;
                if fits {
                    assert_eq!(
                        (Some(a), c),
                        (b, a),
                        "case {case} step {step}: {bus}:{dev}.{func} {offset:#x}/{size}"
                    );
                } else {
                    // Across a dword: mechanism #1 cannot express it (the port window is 4 bytes); direct and ECAM agree.
                    assert_eq!(a, c);
                }
            }
        }
        for dev in 0..32u8 {
            for off in (0..256u16).step_by(4) {
                let a = direct.config_read(0, dev, 0, off, 4);
                assert_eq!(
                    a,
                    mech.config_read(0, dev, 0, off, 4),
                    "case {case}: mechanism #1 diverged at {dev}:{off:#x}"
                );
                assert_eq!(
                    a,
                    ecam.config_read(0, dev, 0, off, 4),
                    "case {case}: ECAM diverged at {dev}:{off:#x}"
                );
            }
        }
    }
}

/// An exact model of MSI-X: random message-control writes, table writes of 1 to 8 bytes at any offset (past the end
/// included), PBA writes (ignored), signals of in-range and out-of-range vectors, and drains. After every step the
/// delivered messages equal the model's, the PBA bytes equal the model's pending bitmap, and the table bytes read back
/// equal the model's, with the vector-control reserved bits always zero.
#[test]
fn msix_follows_an_exact_state_machine_model() {
    struct Nop;
    impl BarHandler for Nop {
        fn read(&mut self, _: BarHit, _: &mut [u8]) {}
        fn write(&mut self, _: BarHit, _: &[u8]) {}
    }
    #[derive(Clone, Copy)]
    struct Entry {
        addr: u64,
        data: u32,
        masked: bool,
    }
    let mut rng = Rng::new(0x51_5C0DE);
    let mut delivered = 0u32;
    let mut pended = 0u32;
    for case in 0..40u32 {
        // Only BAR 5: another BAR at address 0 could overlap it, and the lowest BAR index wins a decode.
        let size = 1 + rng.below(64) as u16;
        let f = Function::builder(0x1234, 1)
            .bar(MSIX_BAR, BarSpec::mem32(0x1000, false))
            .msix(MsixConfig {
                table_size: size,
                table_bir: MSIX_BAR,
                table_offset: 0,
                pba_bir: MSIX_BAR,
                pba_offset: 0x800,
            })
            .build()
            .unwrap();
        let size = usize::from(size);
        let mut bus = PciBus::new();
        bus.add(3, f).unwrap();
        // Map BAR 5 at a random aligned address and enable memory decoding.
        let base = (u64::from(rng.below(0x1000) as u32) + 1) << 12;
        bus.config_write(0, 3, 0, 0x10 + 4 * u16::from(MSIX_BAR), 4, base as u32);
        bus.config_write(0, 3, 0, 0x04, 2, u32::from(command::MEMORY));
        // Find the capability.
        let mut cap = bus.config_read(0, 3, 0, 0x34, 1) as u16;
        while cap != 0 && bus.config_read(0, 3, 0, cap, 1) != 0x11 {
            cap = bus.config_read(0, 3, 0, cap + 1, 1) as u16;
        }
        assert_ne!(cap, 0, "MSI-X capability not found");

        let mut model = vec![
            Entry {
                addr: 0,
                data: 0,
                masked: true
            };
            size
        ];
        let mut pending = vec![false; size];
        let (mut enabled, mut fmask) = (false, false);
        for step in 0..500u32 {
            let mut expect: Vec<(usize, MsixMessage)> = Vec::new();
            let mut got: Vec<(usize, MsixMessage)> = Vec::new();
            match rng.below(6) {
                0 => {
                    let v = rng.next() as u16;
                    bus.config_write(0, 3, 0, cap + 2, 2, u32::from(v));
                    enabled = v & 0x8000 != 0;
                    fmask = v & 0x4000 != 0;
                }
                1 | 2 => {
                    let len = [1usize, 2, 4, 8][rng.below(4) as usize];
                    let off = if rng.chance(8) {
                        rng.below(0x900)
                    } else {
                        rng.below(size as u64 * 16 + 8)
                    };
                    let data: Vec<u8> = (0..len)
                        .map(|_| {
                            if rng.chance(3) {
                                0
                            } else {
                                (rng.next() >> 20) as u8
                            }
                        })
                        .collect();
                    // Writes are applied to the model byte by byte, as the hardware-visible result of the table's
                    // dword merge: the vector-control dword keeps only bit 0, and bytes 1 to 3 of it are dropped.
                    if off >= 0x800 {
                        // PBA region (read-only) or the gap after the table: no table byte changes.
                    }
                    for (k, &b) in data.iter().enumerate() {
                        let o = off + k as u64;
                        // An access that is not wholly inside the table is not the table's: it goes to the BAR handler.
                        if off + len as u64 > size as u64 * 16 {
                            continue;
                        }
                        let (e, within) = (&mut model[o as usize / 16], o as usize % 16);
                        match within {
                            0..=7 => {
                                let sh = 8 * within;
                                e.addr = e.addr & !(0xffu64 << sh) | u64::from(b) << sh;
                            }
                            8..=11 => {
                                let sh = 8 * (within - 8);
                                e.data = e.data & !(0xffu32 << sh) | u32::from(b) << sh;
                            }
                            12 => e.masked = b & 1 != 0,
                            _ => {}
                        }
                    }
                    assert!(
                        bus.bar_write(Space::Memory, base + off, &data, &mut Nop)
                            || off + len as u64 > 0x1000
                    );
                }
                3 => {
                    // A write into the PBA must change nothing.
                    let off = 0x800 + rng.below(16);
                    bus.bar_write(Space::Memory, base + off, &[0xff; 4], &mut Nop);
                }
                4 => {
                    let n = rng.below(size as u64 + 4) as usize;
                    let r = bus.function_mut(3).unwrap().msix_signal(n);
                    if n < size && enabled {
                        let e = model[n];
                        if fmask || e.masked {
                            if !pending[n] {
                                pended += 1;
                            }
                            pending[n] = true;
                        } else {
                            expect.push((
                                n,
                                MsixMessage {
                                    address: e.addr,
                                    data: e.data,
                                },
                            ));
                        }
                    }
                    got.extend(r.map(|m| (n, m)));
                }
                _ => {
                    got = bus.function_mut(3).unwrap().msix_drain_pending();
                    if enabled && !fmask {
                        for n in 0..size {
                            if pending[n] && !model[n].masked {
                                pending[n] = false;
                                expect.push((
                                    n,
                                    MsixMessage {
                                        address: model[n].addr,
                                        data: model[n].data,
                                    },
                                ));
                            }
                        }
                    }
                }
            }
            delivered += got.len() as u32;
            assert_eq!(got, expect, "case {case} step {step}");
            // The PBA and the table read back as the model says.
            let mut pba = vec![0u8; size.div_ceil(64) * 8];
            assert!(bus.bar_read(Space::Memory, base + 0x800, &mut pba, &mut Nop));
            let mut want = vec![0u8; pba.len()];
            for (n, p) in pending.iter().enumerate() {
                if *p {
                    want[n / 8] |= 1 << (n % 8);
                }
            }
            assert_eq!(pba, want, "case {case} step {step}: PBA");
            if step % 25 == 0 {
                let mut t = vec![0u8; size * 16];
                assert!(bus.bar_read(Space::Memory, base, &mut t, &mut Nop));
                for (n, e) in model.iter().enumerate() {
                    let c = &t[n * 16..n * 16 + 16];
                    assert_eq!(
                        u64::from_le_bytes(c[0..8].try_into().unwrap()),
                        e.addr,
                        "case {case} entry {n}"
                    );
                    assert_eq!(u32::from_le_bytes(c[8..12].try_into().unwrap()), e.data);
                    assert_eq!(
                        u32::from_le_bytes(c[12..16].try_into().unwrap()),
                        u32::from(e.masked)
                    );
                }
            }
        }
    }
    assert!(
        delivered > 200 && pended > 100,
        "delivered {delivered}, pended {pended}"
    );
}
