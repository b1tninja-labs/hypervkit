//! Hardening round two for the boot crate: the power-management, chipset (I/O APIC, source overrides, RTC) and PCI window
//! builders with random and hostile parameters, and the boot plan's layout. Every table a builder returns is parsed back
//! from its bytes and checked against the ACPI structure rules it is meant to obey (length fields equal the real lengths,
//! every checksum sums to zero, the XSDT and FADT pointers land on tables inside the buffer, no two tables overlap, every
//! AML PkgLength re-decodes to the content length); every refusal is compared with an independent oracle.
//!
//! No third-party dependencies: a xorshift generator with fixed seeds, bounded iteration counts, and each scenario run
//! twice with a digest of everything it produced to prove it is deterministic.
//!
//! Caps asserted: at most `MAX_SOURCE_OVERRIDES` (16) overrides, a command line below 0x800 bytes, tables below 64 KiB and
//! inside the 128 KiB ACPI region, RAM of 1 MiB to 4 GiB. The CPU count is a `u8`, so 0..=255 is the whole domain.
#![allow(clippy::type_complexity)]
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

use hypervkit_boot::acpi::{
    self, BuildError, Chipset, ChipsetError, IoApicEntry, LOCAL_APIC_ADDRESS, MAX_SOURCE_OVERRIDES,
    PciBridge, PciError, PciWindows, PowerManagement, SourceOverride, Tables,
};
use hypervkit_boot::boot::{self, BootError, BootPlan};
use hypervkit_boot::setup::SetupError;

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
            2 => u32::MAX - self.below(0x2000) as u32,
            3 => self.below(0x2000) as u32,
            4 => 1 << self.below(32),
            5 => LOCAL_APIC_ADDRESS,
            _ => self.next() as u32,
        }
    }
    fn edge64(&mut self) -> u64 {
        match self.below(9) {
            0 => 0,
            1 => 1,
            2 => u64::MAX,
            3 => u64::MAX - self.below(0x2000),
            4 => u64::from(u32::MAX) + self.below(3),
            5 => 1 << self.below(64),
            6 => self.below(0x1_0000_0000),
            7 => 0x1_0000_0000 + self.below(1 << 40),
            _ => self.next(),
        }
    }
    fn edge16(&mut self) -> u16 {
        match self.below(5) {
            0 => 0,
            1 => u16::MAX,
            2 => 0x0cf8,
            3 => self.below(0x100) as u16,
            _ => self.next() as u16,
        }
    }
}

/// FNV-1a, folded over everything a scenario produces.
struct Digest(u64);

impl Digest {
    fn new() -> Self {
        Self(0xcbf2_9ce4_8422_2325)
    }
    fn put(&mut self, bytes: &[u8]) {
        for b in bytes {
            self.0 = (self.0 ^ u64::from(*b)).wrapping_mul(0x0000_0100_0000_01b3);
        }
    }
    fn word(&mut self, v: u64) {
        self.put(&v.to_le_bytes());
    }
}

/// Runs a scenario twice from the same seed and requires identical digests, then returns the digest.
fn deterministic(run: impl Fn() -> u64) -> u64 {
    let a = run();
    let b = run();
    assert_eq!(a, b, "the scenario is not deterministic");
    assert_ne!(a, Digest::new().0, "the scenario produced nothing");
    a
}

fn le16(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes(b[at..at + 2].try_into().unwrap())
}
fn le32(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().unwrap())
}
fn le64(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().unwrap())
}
fn sums_to_zero(b: &[u8]) -> bool {
    b.iter().fold(0u8, |a, x| a.wrapping_add(*x)) == 0
}
fn align8(n: usize) -> usize {
    n.div_ceil(8) * 8
}

// ---- AML ---------------------------------------------------------------------------------------------------------

/// Decodes a PkgLength at `at`: `(value, bytes used)`. The value counts the PkgLength bytes themselves. Also checks that
/// the encoding is the shortest one and that the reserved bits 5:4 of a multi-byte lead are zero.
fn decode_pkg(b: &[u8], at: usize) -> (usize, usize) {
    let lead = b[at];
    let following = usize::from(lead >> 6);
    if following == 0 {
        return (usize::from(lead & 0x3f), 1);
    }
    assert_eq!(lead & 0x30, 0, "reserved PkgLength bits set");
    let mut v = usize::from(lead & 0x0f);
    for i in 0..following {
        v |= usize::from(b[at + 1 + i]) << (4 + 8 * i);
    }
    let min = if following == 1 {
        64
    } else {
        1 << (4 + 8 * (following - 1))
    };
    assert!(v >= min, "PkgLength {v} not in its shortest form");
    (v, following + 1)
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Obj {
    Int(u64),
    Str(Vec<u8>),
    Buf(Vec<u8>),
    Pkg(Vec<u64>),
}

/// An integer constant at `at`, shortest encoding enforced; returns the value and the bytes used.
fn parse_int(b: &[u8], at: usize, end: usize) -> (u64, usize) {
    assert!(at < end, "integer past the container");
    let (v, n) = match b[at] {
        0x00 => (0, 1),
        0x01 => (1, 1),
        0x0A => (u64::from(b[at + 1]), 2),
        0x0B => (u64::from(le16(b, at + 1)), 3),
        0x0C => (u64::from(le32(b, at + 1)), 5),
        0x0E => (le64(b, at + 1), 9),
        op => panic!("not an integer constant: {op:#x}"),
    };
    assert!(at + n <= end, "integer runs past its container");
    (v, n)
}

/// A data object at `at` inside `[at, end)`; returns it and the bytes used. Every PkgLength must stay inside `end`.
fn parse_obj(b: &[u8], at: usize, end: usize) -> (Obj, usize) {
    match b[at] {
        0x0D => {
            let nul = b[at + 1..end].iter().position(|c| *c == 0).expect("NUL");
            (Obj::Str(b[at + 1..at + 1 + nul].to_vec()), nul + 2)
        }
        0x11 => {
            let (len, used) = decode_pkg(b, at + 1);
            let content_end = at + 1 + len;
            assert!(content_end <= end, "Buffer overruns its container");
            let (size, n) = parse_int(b, at + 1 + used, content_end);
            let data = &b[at + 1 + used + n..content_end];
            assert_eq!(data.len() as u64, size, "Buffer size integer != its bytes");
            (Obj::Buf(data.to_vec()), content_end - at)
        }
        0x12 => {
            let (len, used) = decode_pkg(b, at + 1);
            let content_end = at + 1 + len;
            assert!(content_end <= end, "Package overruns its container");
            let count = usize::from(b[at + 1 + used]);
            let mut p = at + 2 + used;
            let mut elements = Vec::new();
            while p < content_end {
                let (v, n) = parse_int(b, p, content_end);
                elements.push(v);
                p += n;
            }
            assert_eq!(p, content_end);
            assert_eq!(elements.len(), count, "NumElements != element count");
            (Obj::Pkg(elements), content_end - at)
        }
        _ => {
            let (v, n) = parse_int(b, at, end);
            (Obj::Int(v), n)
        }
    }
}

#[derive(Default, Debug)]
struct Aml {
    /// Device name and its `Name` objects.
    devices: Vec<([u8; 4], Vec<([u8; 4], Obj)>)>,
    /// Root-scope `Name(_S5_, Package)`.
    s5: Option<Vec<u64>>,
}

fn parse_terms(b: &[u8], mut at: usize, end: usize, aml: &mut Aml, dev: Option<usize>) {
    while at < end {
        match b[at] {
            0x10 => {
                let (len, used) = decode_pkg(b, at + 1);
                let content_end = at + 1 + len;
                assert!(content_end <= end, "Scope PkgLength overruns its container");
                let name = at + 1 + used;
                assert_eq!(&b[name..name + 5], b"\\_SB_");
                parse_terms(b, name + 5, content_end, aml, dev);
                at = content_end;
            }
            0x5B => {
                assert_eq!(b[at + 1], 0x82, "only Device is emitted under ExtOp");
                let (len, used) = decode_pkg(b, at + 2);
                let content_end = at + 2 + len;
                assert!(
                    content_end <= end,
                    "Device PkgLength overruns its container"
                );
                let name = at + 2 + used;
                aml.devices
                    .push((b[name..name + 4].try_into().unwrap(), Vec::new()));
                let idx = aml.devices.len() - 1;
                parse_terms(b, name + 4, content_end, aml, Some(idx));
                at = content_end;
            }
            0x08 => {
                let name: [u8; 4] = b[at + 1..at + 5].try_into().unwrap();
                let (obj, n) = parse_obj(b, at + 5, end);
                match dev {
                    Some(d) => aml.devices[d].1.push((name, obj)),
                    None => {
                        assert_eq!(&name, b"_S5_");
                        let Obj::Pkg(p) = obj else {
                            panic!("_S5_ is not a Package")
                        };
                        assert!(aml.s5.replace(p).is_none(), "two _S5_");
                    }
                }
                at += 5 + n;
            }
            op => panic!("unknown AML opcode {op:#x} at {at:#x}"),
        }
    }
    assert_eq!(at, end, "terms do not end on their container's end");
}

/// One resource descriptor decoded back.
#[derive(Debug, PartialEq, Eq)]
enum Res {
    Bus(u16, u16, u16),
    Io(u16, u16, u8, u8),
    Mem32(u32, u32, u32),
    Mem64(u64, u64, u64),
    Irq(u16),
}

fn parse_resources(b: &[u8]) -> Vec<Res> {
    let mut out = Vec::new();
    let mut at = 0;
    loop {
        let tag = b[at];
        if tag & 0x80 == 0 {
            let len = usize::from(tag & 7);
            match tag >> 3 {
                0x0F => {
                    assert_eq!((len, at + 1 + len), (1, b.len()), "End Tag must be last");
                    assert!(sums_to_zero(&b[at..]) || b[at + 1] == 0, "End Tag checksum");
                    return out;
                }
                0x08 => {
                    assert_eq!(len, 7);
                    out.push(Res::Io(
                        le16(b, at + 2),
                        le16(b, at + 4),
                        b[at + 6],
                        b[at + 7],
                    ));
                }
                0x04 => {
                    assert_eq!(len, 2);
                    out.push(Res::Irq(le16(b, at + 1)));
                }
                n => panic!("unexpected small item {n:#x}"),
            }
            at += 1 + len;
        } else {
            let len = usize::from(le16(b, at + 1));
            let d = &b[at + 3..at + 3 + len];
            match tag {
                0x88 => {
                    assert_eq!(len, 13);
                    assert_eq!(d[0], 2, "bus number range type");
                    out.push(Res::Bus(le16(d, 5), le16(d, 7), le16(d, 11)));
                }
                0x87 => {
                    assert_eq!(len, 23);
                    assert_eq!(d[0], 0, "memory range type");
                    out.push(Res::Mem32(le32(d, 7), le32(d, 11), le32(d, 19)));
                }
                0x8A => {
                    assert_eq!(len, 43);
                    assert_eq!(d[0], 0, "memory range type");
                    out.push(Res::Mem64(le64(d, 11), le64(d, 19), le64(d, 35)));
                }
                t => panic!("unexpected large item {t:#x}"),
            }
            at += 3 + len;
        }
        assert!(at < b.len(), "no End Tag");
    }
}

// ---- table structure ---------------------------------------------------------------------------------------------

/// What `validate_tables` found.
struct Layout {
    madt: Vec<u8>,
    fadt: Vec<u8>,
    dsdt: Vec<u8>,
    mcfg: Option<Vec<u8>>,
    pointers: usize,
}

fn header_at(b: &[u8], off: usize) -> (String, usize) {
    assert!(off + 36 <= b.len(), "table header outside the buffer");
    let sig = &b[off..off + 4];
    assert!(sig.iter().all(u8::is_ascii_uppercase), "signature {sig:?}");
    let len = le32(b, off + 4) as usize;
    assert!(len >= 36, "table shorter than its header");
    assert!(off + len <= b.len(), "length field runs past the buffer");
    assert!(sums_to_zero(&b[off..off + len]), "checksum of {sig:?}");
    (String::from_utf8(sig.to_vec()).unwrap(), len)
}

/// Parses the whole buffer from the RSDP and asserts every structural rule. The base must not make a pointer wrap.
fn validate_tables(t: &Tables) -> Layout {
    let b = &t.bytes;
    assert!(b.len() < 0x10000, "{} bytes", b.len());
    assert_eq!(t.rsdp, t.base);
    assert!(
        t.base.checked_add(b.len() as u64).is_some(),
        "caller must not use a wrapping base"
    );
    assert_eq!(&b[..8], b"RSD PTR ");
    assert!(sums_to_zero(&b[..20]) && sums_to_zero(&b[..36]));
    assert_eq!(b[15], 2);
    assert_eq!(le32(b, 20), 36, "RSDP length field");
    let in_range = |gpa: u64, min: usize| {
        let off = gpa.checked_sub(t.base).expect("pointer below the base");
        let off = usize::try_from(off).expect("pointer far above the base");
        assert!(off + min <= b.len(), "pointer {gpa:#x} outside the tables");
        off
    };
    let mut spans = vec![("RSDP".to_string(), 0usize, 36usize)];
    let xsdt_off = in_range(le64(b, 24), 36);
    let (sig, xsdt_len) = header_at(b, xsdt_off);
    assert_eq!(sig, "XSDT");
    assert_eq!((xsdt_len - 36) % 8, 0);
    spans.push((sig, xsdt_off, xsdt_len));
    let mut layout = Layout {
        madt: Vec::new(),
        fadt: Vec::new(),
        dsdt: Vec::new(),
        mcfg: None,
        pointers: (xsdt_len - 36) / 8,
    };
    for i in 0..layout.pointers {
        let off = in_range(le64(b, xsdt_off + 36 + 8 * i), 36);
        let (sig, len) = header_at(b, off);
        let body = b[off..off + len].to_vec();
        match sig.as_str() {
            "FACP" => layout.fadt = body,
            "APIC" => layout.madt = body,
            "MCFG" => layout.mcfg = Some(body),
            other => panic!("unexpected table {other} in the XSDT"),
        }
        spans.push((sig, off, len));
    }
    assert!(!layout.fadt.is_empty() && !layout.madt.is_empty());
    assert_eq!(layout.fadt.len(), 276);
    let dsdt_off = in_range(le64(&layout.fadt, 140), 36);
    let (sig, len) = header_at(b, dsdt_off);
    assert_eq!(sig, "DSDT");
    if let Ok(low) = u32::try_from(le64(&layout.fadt, 140)) {
        assert_eq!(le32(&layout.fadt, 40), low, "32-bit DSDT pointer");
    }
    layout.dsdt = b[dsdt_off..dsdt_off + len].to_vec();
    spans.push((sig, dsdt_off, len));
    // No two tables overlap, each starts 8-aligned, and only zero padding lies between and after them.
    spans.sort_by_key(|s| s.1);
    let mut cursor = 0;
    for (name, off, len) in &spans {
        assert!(*off >= cursor, "{name} overlaps the table before it");
        assert_eq!(off % 8, 0, "{name} is not 8-aligned");
        assert!(
            b[cursor..*off].iter().all(|x| *x == 0),
            "non-zero padding before {name}"
        );
        cursor = off + len;
    }
    assert_eq!(
        b.len(),
        align8(cursor),
        "the buffer ends with the last table"
    );
    assert!(b[cursor..].iter().all(|x| *x == 0));
    let unique: std::collections::BTreeSet<_> = spans.iter().map(|s| s.1).collect();
    assert_eq!(unique.len(), spans.len(), "two tables at one address");
    layout
}

type IoApics = Vec<(u8, u32, u32)>;
type Overrides = Vec<(u8, u32, u16)>;

/// Walks the MADT's interrupt controller structures; the lengths must add up exactly.
fn parse_madt(madt: &[u8], cpus: u8) -> (IoApics, Overrides) {
    assert_eq!(le32(madt, 36), LOCAL_APIC_ADDRESS);
    let (mut lapics, mut ioapics, mut overrides) = (0usize, Vec::new(), Vec::new());
    let mut at = 44;
    while at < madt.len() {
        let (kind, len) = (madt[at], usize::from(madt[at + 1]));
        assert!(at + len <= madt.len(), "structure runs past the MADT");
        match (kind, len) {
            (0, 8) => {
                assert_eq!(usize::from(madt[at + 2]), lapics, "ACPI processor uid");
                assert_eq!(madt[at + 3], madt[at + 2], "APIC id");
                assert_eq!(le32(madt, at + 4), 1, "enabled");
                lapics += 1;
            }
            (1, 12) => ioapics.push((madt[at + 2], le32(madt, at + 4), le32(madt, at + 8))),
            (2, 10) => {
                assert_eq!(madt[at + 2], 0, "bus is always ISA");
                overrides.push((madt[at + 3], le32(madt, at + 4), le16(madt, at + 8)));
            }
            other => panic!("unexpected MADT structure {other:?}"),
        }
        at += len;
    }
    assert_eq!(at, madt.len(), "MADT structures end exactly at its length");
    assert_eq!(lapics, usize::from(cpus));
    (ioapics, overrides)
}

fn check_fadt(fadt: &[u8], pm: Option<&PowerManagement>) {
    let flags = le32(fadt, 112);
    let gas = |at: usize| {
        (
            fadt[at],
            fadt[at + 1],
            fadt[at + 2],
            fadt[at + 3],
            le64(fadt, at + 4),
        )
    };
    match pm {
        None => {
            assert_eq!(flags, 1 | (1 << 20));
            assert!(fadt[244..268].iter().all(|x| *x == 0));
            assert_eq!(le32(fadt, 56), 0);
            assert_eq!(le32(fadt, 64), 0);
        }
        Some(pm) if pm.hw_reduced => {
            assert_eq!(flags, 1 | (1 << 20), "HW_REDUCED_ACPI stays set");
            assert_eq!(gas(244), (1, 8, 0, 1, u64::from(pm.sleep_control)));
            assert_eq!(gas(256), (1, 8, 0, 1, u64::from(pm.sleep_status)));
            assert_eq!(le32(fadt, 56), 0, "no PM1a block when hardware-reduced");
        }
        Some(pm) => {
            assert_eq!(flags & (1 << 20), 0, "HW_REDUCED_ACPI is cleared");
            assert_eq!(le16(fadt, 46), pm.sci_int);
            assert_eq!(le32(fadt, 56), u32::from(pm.pm1a_evt_blk));
            assert_eq!(le32(fadt, 64), u32::from(pm.pm1a_cnt_blk));
            assert_eq!(fadt[88], PowerManagement::EVT_LEN);
            assert_eq!(fadt[89], PowerManagement::CNT_LEN);
            assert_eq!(gas(148), (1, 32, 0, 2, u64::from(pm.pm1a_evt_blk)));
            assert_eq!(gas(172), (1, 16, 0, 2, u64::from(pm.pm1a_cnt_blk)));
        }
    }
    assert_eq!(&fadt[268..276], b"hvmkit  ");
}

fn check_dsdt(dsdt: &[u8], pci: Option<&PciBridge>, pm: Option<&PowerManagement>, rtc: Option<u8>) {
    let mut aml = Aml::default();
    parse_terms(dsdt, 36, dsdt.len(), &mut aml, None);
    let names: Vec<&[u8; 4]> = aml.devices.iter().map(|d| &d.0).collect();
    assert_eq!(names[0], b"VMBS");
    assert_eq!(
        names.len(),
        1 + usize::from(pci.is_some()) + usize::from(rtc.is_some())
    );
    assert_eq!(aml.s5.is_some(), pm.is_some());
    if let Some(pm) = pm {
        assert_eq!(
            aml.s5.unwrap(),
            [u64::from(pm.slp_typ_s5), 0, 0, 0],
            "_S5_ package"
        );
    }
    let crs = |dev: &[u8; 4]| -> Vec<Res> {
        let (_, objs) = aml.devices.iter().find(|d| &d.0 == dev).unwrap();
        let Some((_, Obj::Buf(b))) = objs.iter().find(|o| &o.0 == b"_CRS") else {
            panic!("no _CRS on {dev:?}")
        };
        parse_resources(b)
    };
    assert!(crs(b"VMBS").is_empty());
    if let Some(bridge) = pci {
        let res = crs(b"PCI0");
        let (first, last) = bridge.bus_range;
        let (b32, l32) = bridge.windows.mem32;
        let mut want = vec![
            Res::Bus(
                u16::from(first),
                u16::from(last),
                u16::from(last) - u16::from(first) + 1,
            ),
            Res::Io(0x0cf8, 0x0cf8, 1, 8),
            Res::Mem32(b32 as u32, (b32 + l32 - 1) as u32, l32 as u32),
        ];
        if let Some((b64, l64)) = bridge.windows.mem64 {
            want.push(Res::Mem64(b64, b64 + (l64 - 1), l64));
        }
        assert_eq!(res, want);
        let (_, objs) = aml.devices.iter().find(|d| &d.0 == b"PCI0").unwrap();
        let bbn = objs.iter().find(|o| &o.0 == b"_BBN").unwrap();
        assert_eq!(bbn.1, Obj::Int(u64::from(first)));
    }
    if let Some(irq) = rtc {
        assert_eq!(
            crs(b"RTC_"),
            [Res::Io(0x70, 0x70, 1, 2), Res::Irq(1 << irq)]
        );
    }
}

// ---- generators --------------------------------------------------------------------------------------------------

/// A base that never makes a pointer wrap.
fn safe_base(rng: &mut Rng) -> u64 {
    let base = match rng.below(5) {
        0 => 0,
        1 => 0xE0000,
        2 => u64::MAX - 0x10_0000,
        3 => 1 << 32,
        _ => rng.edge64(),
    } & !7;
    if base.checked_add(0x2_0000).is_some() {
        base
    } else {
        0xE0000
    }
}

fn windows(rng: &mut Rng) -> PciWindows {
    let mem32 = match rng.below(5) {
        0 => (rng.edge64(), rng.edge64()),
        1 => {
            let base = u64::from(rng.edge32());
            (base, rng.below((1 << 32) - base + 2))
        }
        2 => (0xC000_0000, 0x2000_0000),
        3 => (u64::from(rng.edge32()), u64::from(rng.edge32())),
        _ => (0xE000_0000, 1 << rng.below(30)),
    };
    let mem64 = match rng.below(5) {
        0 => None,
        1 => Some((rng.edge64(), rng.edge64())),
        2 => Some((0x40_0000_0000, 0x10_0000_0000)),
        3 => Some((mem32.0, mem32.1)),
        _ => Some((mem32.0.wrapping_add(rng.below(0x1000)), rng.below(1 << 33))),
    };
    PciWindows { mem32, mem64 }
}

fn bridge(rng: &mut Rng) -> PciBridge {
    let mut b = PciBridge::new(windows(rng));
    if rng.coin() {
        b = b.with_mcfg(rng.edge64());
    }
    if rng.below(3) == 0 {
        b.bus_range = (rng.byte(), rng.byte());
    }
    b
}

fn pm(rng: &mut Rng) -> PowerManagement {
    PowerManagement {
        pm1a_evt_blk: rng.edge16(),
        pm1a_cnt_blk: rng.edge16(),
        sci_int: rng.edge16(),
        // Above 7 is refused (the oracle in `acpi_scenario` says so); about one in four draws is out of range.
        slp_typ_s5: if rng.below(4) == 0 {
            rng.byte()
        } else {
            rng.below(8) as u8
        },
        hw_reduced: rng.coin(),
        sleep_control: rng.edge16(),
        sleep_status: rng.edge16(),
    }
}

fn chipset(rng: &mut Rng) -> Chipset {
    let count = match rng.below(4) {
        0 => 0,
        1 => MAX_SOURCE_OVERRIDES + rng.below(8) as usize,
        _ => rng.below(MAX_SOURCE_OVERRIDES as u64 + 1) as usize,
    };
    let overrides = (0..count)
        .map(|i| SourceOverride {
            // Mostly distinct sources so that the happy path is reached; sometimes a repeat or an out-of-ISA value.
            source: match rng.below(10) {
                0 => rng.byte(),
                1 if i > 0 => (i - 1) as u8,
                _ => i as u8,
            },
            gsi: rng.edge32(),
            flags: match rng.below(8) {
                0 => rng.next() as u16,
                1 => 2,
                2 => 8,
                3 => 1 << 4,
                _ => {
                    let polarity = [0u16, 1, 3][rng.below(3) as usize];
                    polarity | ([0u16, 1, 3][rng.below(3) as usize] << 2)
                }
            },
        })
        .collect();
    Chipset {
        ioapic: IoApicEntry {
            id: rng.byte(),
            address: rng.edge32(),
            gsi_base: rng.edge32(),
        },
        overrides,
        rtc_irq: match rng.below(4) {
            0 => None,
            1 => Some(rng.byte()),
            _ => Some(rng.below(16) as u8),
        },
        com1: false,
    }
}

fn chipset_oracle(c: &Chipset) -> Result<(), ChipsetError> {
    if c.overrides.len() > MAX_SOURCE_OVERRIDES {
        return Err(ChipsetError::TooManyOverrides);
    }
    if matches!(c.rtc_irq, Some(i) if i > 15) {
        return Err(ChipsetError::RtcIrq);
    }
    for (i, o) in c.overrides.iter().enumerate() {
        if o.flags & 3 == 2 || (o.flags >> 2) & 3 == 2 || o.flags >> 4 != 0 {
            return Err(ChipsetError::ReservedFlags);
        }
        if c.overrides[..i].iter().any(|p| p.source == o.source) {
            return Err(ChipsetError::DuplicateSource);
        }
    }
    Ok(())
}

fn pci_oracle(b: &PciBridge) -> Result<(), PciError> {
    let (base, len) = b.windows.mem32;
    if len == 0
        || len > u64::from(u32::MAX)
        || base
            .checked_add(len - 1)
            .is_none_or(|e| e > u64::from(u32::MAX))
    {
        return Err(PciError::Mem32);
    }
    if let Some((base, len)) = b.windows.mem64 {
        if len == 0 || base.checked_add(len - 1).is_none() {
            return Err(PciError::Mem64);
        }
        // The two memory windows describe distinct address space: a QWord range that covers any of the DWord range
        // would declare the same addresses to the guest twice.
        if base <= b.windows.mem32.0 + b.windows.mem32.1 - 1
            && b.windows.mem32.0 <= base + (len - 1)
        {
            return Err(PciError::Mem64);
        }
    }
    if b.bus_range.0 > b.bus_range.1 {
        return Err(PciError::BusRange);
    }
    Ok(())
}

// ---- scenarios ---------------------------------------------------------------------------------------------------

fn acpi_scenario(seed: u64) -> u64 {
    let mut rng = Rng::new(seed);
    let mut digest = Digest::new();
    let (mut accepted, mut refused) = (0, 0);
    for _ in 0..3000 {
        let base = safe_base(&mut rng);
        let cpus = match rng.below(4) {
            0 => 0,
            1 => 255,
            _ => rng.byte(),
        };
        let pci = rng.coin().then(|| bridge(&mut rng));
        let power = rng.coin().then(|| pm(&mut rng));
        let chip = rng.coin().then(|| chipset(&mut rng));
        let expected = pci
            .as_ref()
            .map_or(Ok(()), pci_oracle)
            .map_err(BuildError::Pci)
            .and_then(|()| {
                chip.as_ref()
                    .map_or(Ok(()), chipset_oracle)
                    .map_err(BuildError::Chipset)
            })
            .and_then(|()| {
                if power.is_some_and(|p| p.slp_typ_s5 > 7) {
                    Err(BuildError::Chipset(ChipsetError::SleepType))
                } else {
                    Ok(())
                }
            });
        let got = acpi::build_with_chipset(base, cpus, pci, power, chip.as_ref());
        match (&got, &expected) {
            (Ok(_), Ok(())) => {}
            (Err(g), Err(e)) => assert_eq!(g, e, "{pci:?} {chip:?}"),
            _ => panic!(
                "builder says ok={}, oracle says {expected:?}: {pci:?} {chip:?}",
                got.is_ok()
            ),
        }
        digest.word(u64::from(got.is_ok()));
        let Ok(tables) = got else {
            refused += 1;
            continue;
        };
        accepted += 1;
        digest.put(&tables.bytes);
        let layout = validate_tables(&tables);
        assert_eq!(
            layout.pointers,
            2 + usize::from(pci.is_some_and(|b| b.with_mcfg))
        );
        let (ioapics, overrides) = parse_madt(&layout.madt, cpus);
        match &chip {
            None => assert!(ioapics.is_empty() && overrides.is_empty()),
            Some(c) => {
                assert_eq!(
                    ioapics,
                    [(c.ioapic.id, c.ioapic.address, c.ioapic.gsi_base)]
                );
                let want: Vec<_> = c
                    .overrides
                    .iter()
                    .map(|o| (o.source, o.gsi, o.flags))
                    .collect();
                assert_eq!(overrides, want);
            }
        }
        check_fadt(&layout.fadt, power.as_ref());
        check_dsdt(
            &layout.dsdt,
            pci.as_ref(),
            power.as_ref(),
            chip.as_ref().and_then(|c| c.rtc_irq),
        );
        match (layout.mcfg, pci.filter(|b| b.with_mcfg)) {
            (None, None) => {}
            (Some(m), Some(b)) => {
                assert_eq!(m.len(), 60);
                assert_eq!(le64(&m, 44), b.ecam_base);
                assert_eq!(
                    (le16(&m, 52), m[54], m[55]),
                    (0, b.bus_range.0, b.bus_range.1)
                );
            }
            other => panic!("MCFG presence mismatch {other:?}"),
        }
        // The same inputs build the same bytes.
        let again = acpi::build_with_chipset(base, cpus, pci, power, chip.as_ref()).unwrap();
        assert_eq!(again, tables);
    }
    assert!(
        accepted > 300 && refused > 300,
        "{accepted} accepted, {refused} refused"
    );
    digest.0
}

#[test]
fn builders_with_random_pm_chipset_and_windows_make_valid_tables_or_refuse() {
    deterministic(|| acpi_scenario(0x7ab1e5));
    deterministic(|| acpi_scenario(0x51_ee9));
}

#[test]
fn builders_never_panic_on_unaligned_or_wrapping_bases() {
    let mut rng = Rng::new(0xba5e);
    let mut digest = Digest::new();
    for _ in 0..1500 {
        let base = rng.edge64();
        let cpus = rng.byte();
        let c = chipset(&mut rng);
        let r = acpi::build_with_chipset(
            base,
            cpus,
            rng.coin().then(|| bridge(&mut rng)),
            rng.coin().then(|| pm(&mut rng)),
            Some(&c),
        );
        if let Ok(t) = r {
            assert_eq!(t.rsdp, base);
            assert!(t.bytes.len() < 0x10000);
            digest.put(&t.bytes);
        }
        let t = acpi::build(base, cpus);
        assert!(sums_to_zero(&t.bytes[..20]));
    }
    assert_ne!(digest.0, Digest::new().0);
}

#[test]
fn every_cpu_count_with_and_without_chipset_is_well_formed() {
    let c = Chipset {
        ioapic: IoApicEntry {
            id: 255,
            address: u32::MAX,
            gsi_base: u32::MAX,
        },
        overrides: (0..MAX_SOURCE_OVERRIDES as u8)
            .map(|i| SourceOverride {
                source: i,
                gsi: u32::from(i) | 0x8000_0000,
                flags: 0b1111,
            })
            .collect(),
        rtc_irq: Some(15),
        com1: false,
    };
    for cpus in 0..=255u8 {
        for chip in [None, Some(&c)] {
            let t = acpi::build_with_chipset(0xE0000, cpus, None, None, chip).unwrap();
            let layout = validate_tables(&t);
            let (ioapics, overrides) = parse_madt(&layout.madt, cpus);
            assert_eq!(
                (ioapics.len(), overrides.len()),
                if chip.is_some() { (1, 16) } else { (0, 0) }
            );
            check_dsdt(&layout.dsdt, None, None, chip.and(Some(15)));
        }
    }
}

#[test]
fn the_override_list_is_capped_at_sixteen_and_a_duplicate_or_reserved_flag_is_refused() {
    let over = |n: usize| Chipset {
        ioapic: IoApicEntry {
            id: 0,
            address: 0xFEC0_0000,
            gsi_base: 0,
        },
        overrides: (0..n)
            .map(|i| SourceOverride {
                source: i as u8,
                gsi: i as u32,
                flags: 0,
            })
            .collect(),
        rtc_irq: None,
        com1: false,
    };
    for n in 0..=MAX_SOURCE_OVERRIDES {
        assert!(
            acpi::build_with_chipset(0, 1, None, None, Some(&over(n))).is_ok(),
            "{n}"
        );
    }
    for n in [MAX_SOURCE_OVERRIDES + 1, 17, 256, 1000, 5000] {
        assert_eq!(
            acpi::build_with_chipset(0, 1, None, None, Some(&over(n))).unwrap_err(),
            BuildError::Chipset(ChipsetError::TooManyOverrides)
        );
    }
    for flags in [0x2u16, 0x8, 0xA, 0x10, 0x8000, 0xFFFF, 0x0F | 0x10] {
        let mut c = over(1);
        c.overrides[0].flags = flags;
        assert_eq!(
            acpi::build_with_chipset(0, 1, None, None, Some(&c)).unwrap_err(),
            BuildError::Chipset(ChipsetError::ReservedFlags),
            "{flags:#x}"
        );
    }
    let mut dup = over(3);
    dup.overrides[2].source = 0;
    assert_eq!(
        acpi::build_with_chipset(0, 1, None, None, Some(&dup)).unwrap_err(),
        BuildError::Chipset(ChipsetError::DuplicateSource)
    );
    for irq in [16u8, 17, 128, 255] {
        let mut c = over(0);
        c.rtc_irq = Some(irq);
        assert_eq!(
            acpi::build_with_chipset(0, 1, None, None, Some(&c)).unwrap_err(),
            BuildError::Chipset(ChipsetError::RtcIrq)
        );
    }
    // A bad bridge is reported before a bad chipset.
    let mut bad = over(17);
    bad.rtc_irq = Some(99);
    let bridge = PciBridge::new(PciWindows {
        mem32: (0, 0),
        mem64: None,
    });
    assert_eq!(
        acpi::build_with_chipset(0, 1, Some(bridge), None, Some(&bad)).unwrap_err(),
        BuildError::Pci(PciError::Mem32)
    );
}

#[test]
fn pci_window_edges_are_accepted_or_refused_exactly() {
    let b =
        |mem32: (u64, u64), mem64: Option<(u64, u64)>| PciBridge::new(PciWindows { mem32, mem64 });
    let ok = |br: PciBridge| acpi::build_with_pci(0xE0000, 1, Some(br));
    // The top 32-bit byte is addressable; one more is not; the whole space does not fit a descriptor length.
    assert!(ok(b((u64::from(u32::MAX), 1), None)).is_ok());
    assert!(ok(b((u64::from(u32::MAX) + 1, 1), None)).is_err());
    assert!(ok(b((0, u64::from(u32::MAX)), None)).is_ok());
    assert!(ok(b((0, 1 << 32), None)).is_err());
    assert!(ok(b((1, u64::from(u32::MAX)), None)).is_ok());
    assert!(ok(b((2, u64::from(u32::MAX)), None)).is_err());
    assert!(ok(b((u64::MAX, 2), None)).is_err());
    assert!(ok(b((0, 0), None)).is_err());
    // A 64-bit window may touch the top of the address space but not wrap, and may not be empty.
    let m32 = (0xC000_0000, 0x1000_0000);
    assert!(ok(b(m32, Some((u64::MAX, 1)))).is_ok());
    assert!(ok(b(m32, Some((u64::MAX, 2)))).is_err());
    assert!(ok(b(m32, Some((1 << 32, u64::MAX - (1 << 32) + 1)))).is_ok());
    assert!(ok(b(m32, Some((1 << 32, 0)))).is_err());
    // Overlapping windows: the 64-bit range that contains, touches the edge of, or sits inside the 32-bit one.
    for m64 in [
        (0, u64::MAX),
        (0xC000_0000, 0x1000_0000),
        (0xC800_0000, 0x1000),
        (0xB000_0000, 0x1000_0001),
        (0xCFFF_FFFF, 0x2000_0000),
    ] {
        assert_eq!(
            ok(b(m32, Some(m64))).unwrap_err(),
            PciError::Mem64,
            "{m64:x?}"
        );
    }
    // Adjacent but disjoint is fine.
    assert!(ok(b(m32, Some((0xD000_0000, 0x1000)))).is_ok());
    assert!(ok(b(m32, Some((0xB000_0000, 0x1000_0000)))).is_ok());
    // Bus ranges: every first/last pair is accepted exactly when ordered, and the descriptor length never overflows.
    for first in [0u8, 1, 127, 128, 254, 255] {
        for last in [0u8, 1, 127, 128, 254, 255] {
            let mut br = b(m32, None);
            br.bus_range = (first, last);
            let r = ok(br);
            assert_eq!(r.is_ok(), first <= last, "{first}..{last}");
            if let Ok(t) = r {
                check_dsdt(&validate_tables(&t).dsdt, Some(&br), None, None);
            }
        }
    }
}

#[test]
fn power_management_registers_round_trip_for_every_sleep_type_and_port() {
    for slp in 0..=7u8 {
        for hw_reduced in [false, true] {
            let p = PowerManagement {
                pm1a_evt_blk: u16::from(slp) * 257,
                pm1a_cnt_blk: !(u16::from(slp) * 257),
                sci_int: u16::MAX - u16::from(slp),
                slp_typ_s5: slp,
                hw_reduced,
                sleep_control: u16::from(slp) << 8,
                sleep_status: 0xFFFF,
            };
            let t = acpi::build_with_pm(0xE0000, 4, None, Some(p)).unwrap();
            let layout = validate_tables(&t);
            check_fadt(&layout.fadt, Some(&p));
            check_dsdt(&layout.dsdt, None, Some(&p), None);
        }
    }
}

#[test]
fn a_sleep_type_wider_than_three_bits_is_refused_with_every_port_value() {
    for slp in 8..=255u8 {
        for hw_reduced in [false, true] {
            let p = PowerManagement {
                pm1a_evt_blk: u16::from(slp) * 257,
                pm1a_cnt_blk: !(u16::from(slp) * 257),
                sci_int: u16::MAX - u16::from(slp),
                slp_typ_s5: slp,
                hw_reduced,
                sleep_control: u16::from(slp) << 8,
                sleep_status: 0xFFFF,
            };
            assert_eq!(
                acpi::build_with_pm(0xE0000, 4, None, Some(p)).unwrap_err(),
                BuildError::Chipset(ChipsetError::SleepType),
                "{slp}"
            );
            assert_eq!(
                acpi::build_with_chipset(0xE0000, 4, None, Some(p), None).unwrap_err(),
                BuildError::Chipset(ChipsetError::SleepType),
                "{slp}"
            );
        }
    }
}

#[test]
fn pkg_length_encodings_decode_to_the_content_length() {
    let mut rng = Rng::new(0x9c9);
    let mut lens: Vec<usize> = vec![
        0, 1, 2, 60, 61, 62, 63, 64, 65, 4090, 4091, 4092, 4093, 4094, 4095, 4096,
    ];
    lens.extend([
        (1 << 20) - 6,
        (1 << 20) - 5,
        (1 << 20) - 4,
        (1 << 20) - 3,
        1 << 20,
    ]);
    lens.extend([(1 << 28) - 8, (1 << 28) - 7, (1 << 28) - 6, (1 << 28) - 5]);
    for _ in 0..4000 {
        let bits = 1 + rng.below(28);
        lens.push(rng.below(1 << bits) as usize);
    }
    for body in lens {
        let p = acpi::pkg_length(body);
        assert!((1..=4).contains(&p.len()), "{body}: {} bytes", p.len());
        let (value, used) = decode_pkg(&p, 0);
        assert_eq!(used, p.len(), "{body}");
        assert_eq!(value, body + p.len(), "{body}: PkgLength counts itself");
    }
    // The shortest form: the next smaller encoding must not have held the total.
    assert_eq!(acpi::pkg_length(62).len(), 1);
    assert_eq!(acpi::pkg_length(63).len(), 2);
    assert_eq!(acpi::pkg_length(4093).len(), 2);
    assert_eq!(acpi::pkg_length(4094).len(), 3);
}

// ---- boot plan ---------------------------------------------------------------------------------------------------

/// A bzImage-shaped buffer with `pref` and `init_size` as given.
fn image(pref: u64, init_size: u32, len: usize, header_len: u8, rng: &mut Rng) -> Vec<u8> {
    let mut k = rng.bytes(len.max(0x268));
    k[0x202..0x206].copy_from_slice(b"HdrS");
    k[0x236] |= 1;
    k[0x201] = header_len;
    k[0x258..0x260].copy_from_slice(&pref.to_le_bytes());
    k[0x260..0x264].copy_from_slice(&init_size.to_le_bytes());
    k
}

fn plan_checks(plan: &BootPlan, ram: u64, initrd: usize, cmdline: &str, cpus: u8) {
    // Segments: no wrap, inside RAM, pairwise disjoint.
    let mut spans: Vec<(u64, u64, usize)> = Vec::new();
    for (i, s) in plan.segments.iter().enumerate() {
        if s.bytes.is_empty() {
            continue;
        }
        let end = s
            .gpa
            .checked_add(s.bytes.len() as u64)
            .expect("segment wraps");
        assert!(
            end <= ram,
            "segment {i} at {:#x} ends beyond RAM {ram:#x}",
            s.gpa
        );
        spans.push((s.gpa, end, i));
    }
    spans.sort_unstable();
    for pair in spans.windows(2) {
        assert!(
            pair[0].1 <= pair[1].0,
            "segments {} and {} overlap: {:#x?} {:#x?}",
            pair[0].2,
            pair[1].2,
            pair[0],
            pair[1]
        );
    }
    // Segment order is zero page, command line, GDT, page tables, ACPI, kernel, initrd (the loader depends on it).
    let g: Vec<u64> = plan.segments.iter().map(|s| s.gpa).collect();
    assert_eq!(&g[..4], [0x7000, 0x8000, 0x9000, 0xA000]);
    let (kernel, init) = (&plan.segments[5], &plan.segments[6]);
    // The kernel and the initramfs live in RAM that the memory map says is RAM, never below 1 MiB.
    assert!(kernel.gpa >= 0x10_0000, "kernel at {:#x}", kernel.gpa);
    assert!(
        init.bytes.len() == initrd
            && (initrd == 0 || init.gpa >= kernel.gpa + kernel.bytes.len() as u64)
    );
    // The command line is NUL-terminated inside its 2 KiB page region.
    let line = &plan.segments[1];
    assert!(line.bytes.len() <= 0x800);
    assert_eq!(line.bytes.last(), Some(&0));
    assert_eq!(&line.bytes[..line.bytes.len() - 1], cmdline.as_bytes());
    // The zero page agrees with the segments.
    let zero = &plan.segments[0].bytes;
    assert_eq!(zero.len(), 0x1000);
    assert_eq!(u64::from(le32(zero, 0x218)), init.gpa);
    assert_eq!(le32(zero, 0x21c) as usize, initrd);
    assert_eq!(le32(zero, 0x228), 0x8000);
    assert_eq!(le64(zero, 0x70), plan.rsdp);
    // The memory map: five entries, ascending, disjoint, the last RAM entry reaching exactly `ram`.
    assert_eq!(zero[0x1e8], 5);
    let mut prev_end = 0u64;
    for i in 0..5 {
        let at = 0x2d0 + 20 * i;
        let (addr, size, kind) = (le64(zero, at), le64(zero, at + 8), le32(zero, at + 16));
        assert!(size > 0 && addr >= prev_end, "e820 entry {i}");
        prev_end = addr.checked_add(size).expect("e820 wraps");
        assert!((1..=3).contains(&kind));
    }
    assert_eq!(prev_end, ram);
    // The ACPI segment is exactly the tables the map calls ACPI, and they parse.
    let acpi_seg = &plan.segments[4];
    assert_eq!(acpi_seg.gpa, plan.rsdp);
    let tables = Tables {
        bytes: acpi_seg.bytes.clone(),
        base: acpi_seg.gpa,
        rsdp: plan.rsdp,
    };
    let layout = validate_tables(&tables);
    let (_, _) = parse_madt(&layout.madt, cpus);
    assert!(acpi_seg.bytes.len() as u64 <= 0x10_0000 - 0xE0000);
}

fn plan_scenario(seed: u64) -> u64 {
    let mut rng = Rng::new(seed);
    let mut digest = Digest::new();
    let mut oks = 0;
    let mut errors = [0u32; 6];
    for _ in 0..2500 {
        let pref = match rng.below(8) {
            0 => rng.edge64(),
            1 => rng.below(0x20_0000),
            2 => 0x10_0000,
            3 => 0x7000 + rng.below(0x9_9000),
            _ => 0x100_0000 + (rng.below(64) << 21),
        };
        let init_size = match rng.below(4) {
            0 => rng.next() as u32,
            1 => 0,
            _ => rng.below(0x400_0000) as u32,
        };
        let header_len = match rng.below(3) {
            0 => rng.byte(),
            _ => 0x6a,
        };
        let klen = 0x200 + rng.below(0x3000) as usize;
        let k = image(pref, init_size, klen, header_len, &mut rng);
        let initrd_len = match rng.below(4) {
            0 => 0,
            1 => rng.below(0x2_0000) as usize,
            _ => rng.below(0x400) as usize,
        };
        let initrd = rng.bytes(initrd_len);
        let cmdline: String = match rng.below(7) {
            0 => "x".repeat(0x7ff + rng.below(3) as usize),
            1 => "é".repeat(rng.below(1100) as usize),
            2 => "a\0b".to_string(),
            3 => "日本語 \u{10348}\u{0}".repeat(rng.below(300) as usize),
            4 => String::new(),
            5 => "q".repeat(0x1000 + rng.below(0x3000) as usize),
            _ => "console=ttyS0 quiet".to_string(),
        };
        let ram = match rng.below(7) {
            0 => rng.edge64(),
            1 => 0x10_0000 + rng.below(0x1000),
            2 => 4 << 30,
            3 => (4 << 30) + rng.below(3),
            4 => 0x10_0000 - 1 + rng.below(3),
            _ => 0x10_0000 + rng.below(1 << 31),
        };
        let cpus = rng.byte();
        let pci = rng.below(3) == 0;
        let power = rng.coin().then(|| pm(&mut rng));
        let chip = rng.coin().then(|| chipset(&mut rng));
        let r = boot::plan_with_chipset(
            &k,
            &initrd,
            &cmdline,
            ram,
            cpus,
            pci.then(|| {
                PciBridge::new(PciWindows {
                    mem32: (0xC000_0000, 0x1000_0000),
                    mem64: None,
                })
            }),
            power,
            chip.as_ref(),
        );
        match r {
            Ok(plan) => {
                oks += 1;
                assert!(cmdline.len() < 0x800);
                plan_checks(&plan, ram, initrd.len(), &cmdline, cpus);
                for s in &plan.segments {
                    digest.word(s.gpa);
                    digest.put(&s.bytes);
                }
                digest.word(plan.entry.rip);
            }
            Err(e) => {
                let slot = match e {
                    BootError::Setup(SetupError::TooShort) => 0,
                    BootError::Setup(SetupError::BadMagic) => 1,
                    BootError::NoSixtyFourBitEntry => 2,
                    BootError::CommandLineTooLong => 3,
                    BootError::OutOfMemory => 4,
                    BootError::Pci(_) | BootError::Chipset(_) => 5,
                };
                errors[slot] += 1;
                digest.word(slot as u64 + 1000);
            }
        }
    }
    assert!(oks > 50, "only {oks} plans succeeded; errors {errors:?}");
    assert!(
        errors[0] > 0 && errors[3] > 0 && errors[4] > 0,
        "{errors:?}"
    );
    digest.0
}

#[test]
fn plans_from_random_kernels_rams_and_command_lines_lay_out_disjointly_or_fail() {
    deterministic(|| plan_scenario(0x91a7));
    deterministic(|| plan_scenario(0xfeed_f00d));
}

#[test]
fn a_load_address_below_one_mib_is_refused_rather_than_overlapping_the_boot_structures() {
    let mut rng = Rng::new(7);
    for pref in [
        0u64, 0x1000, 0x7000, 0x8000, 0x9000, 0xA000, 0xE0000, 0xF_F000, 0xF_FFFF,
    ] {
        let k = image(pref, 0x1000, 0x400, 0x6a, &mut rng);
        let r = boot::plan(&k, &[], "", 64 << 20, 1);
        assert_eq!(r.unwrap_err(), BootError::OutOfMemory, "load at {pref:#x}");
    }
    // At 1 MiB itself it is fine.
    let k = image(0x10_0000, 0x1000, 0x400, 0x6a, &mut rng);
    assert!(boot::plan(&k, &[], "", 64 << 20, 1).is_ok());
}

#[test]
fn command_line_length_is_counted_in_bytes_and_stops_at_2047() {
    let mut rng = Rng::new(8);
    let k = image(0x100_0000, 0x1000, 0x400, 0x6a, &mut rng);
    let plan = |c: &str| boot::plan(&k, &[], c, 64 << 20, 1);
    assert!(plan(&"a".repeat(2046)).is_ok());
    assert!(plan(&"a".repeat(2047)).is_ok());
    assert_eq!(
        plan(&"a".repeat(2048)).unwrap_err(),
        BootError::CommandLineTooLong
    );
    assert_eq!(
        plan(&"a".repeat(1 << 20)).unwrap_err(),
        BootError::CommandLineTooLong
    );
    // 1023 two-byte characters are 2046 bytes; 1024 are 2048.
    assert!(plan(&"é".repeat(1023)).is_ok());
    assert_eq!(
        plan(&"é".repeat(1024)).unwrap_err(),
        BootError::CommandLineTooLong
    );
    // Four-byte characters: 511 are 2044 bytes, 512 are 2048.
    assert!(plan(&"\u{10348}".repeat(511)).is_ok());
    assert_eq!(
        plan(&"\u{10348}".repeat(512)).unwrap_err(),
        BootError::CommandLineTooLong
    );
    // An embedded NUL is carried through; the loader's terminator still follows the last byte.
    let p = plan("a\0b").unwrap();
    assert_eq!(p.segments[1].bytes, b"a\0b\0");
    // The longest accepted line ends inside its region, below the GDT.
    let p = plan(&"a".repeat(2047)).unwrap();
    let line = &p.segments[1];
    assert!(line.gpa + line.bytes.len() as u64 <= p.segments[2].gpa);
}

#[test]
fn memory_sizes_from_zero_to_u64_max_are_errors_or_consistent_plans() {
    let mut rng = Rng::new(9);
    let k = image(0x100_0000, 0x40_0000, 0x1000, 0x6a, &mut rng);
    let mut rams = vec![
        0u64,
        1,
        0xF_FFFF,
        0x10_0000,
        0x10_0001,
        0x100_0000,
        0x1000_0000,
        u64::MAX,
        u64::MAX - 1,
        1 << 63,
    ];
    rams.extend([
        (4 << 30) - 1,
        4 << 30,
        (4 << 30) + 1,
        u64::from(u32::MAX),
        u64::from(u32::MAX) + 1,
    ]);
    for ram in rams {
        for initrd in [0usize, 1, 0x1000, 0x10_0000] {
            let blob = vec![0xA5; initrd];
            let r = boot::plan(&k, &blob, "", ram, 2);
            match r {
                Ok(p) => {
                    assert!((0x10_0000..=4 << 30).contains(&ram));
                    plan_checks(&p, ram, initrd, "", 2);
                }
                Err(e) => assert_eq!(e, BootError::OutOfMemory, "ram {ram:#x}"),
            }
        }
    }
    // The exact boundary: the initramfs ends on the last byte of RAM, or one byte past it.
    let tight = boot::plan(&k, &[1; 16], "", 1 << 30, 1).unwrap();
    let initrd_at = tight.segments[6].gpa;
    assert!(boot::plan(&k, &[1; 16], "", initrd_at + 16, 1).is_ok());
    assert_eq!(
        boot::plan(&k, &[1; 16], "", initrd_at + 15, 1).unwrap_err(),
        BootError::OutOfMemory
    );
}
