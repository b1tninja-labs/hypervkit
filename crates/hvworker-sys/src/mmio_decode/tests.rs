use super::*;

use CodeMode::{Bits16 as B16, Bits32 as B32, Bits64 as B64};

/// What a golden row expects.
#[derive(Clone, Copy)]
struct Want {
    len: u8,
    direction: Direction,
    access: u8,
    reg_size: u8,
    extend: Extend,
    reg: Option<Gpr>,
    imm: Option<u64>,
    addr: u8,
    moffs: bool,
    rip: bool,
    segment: Option<Segment>,
}

#[allow(clippy::unnecessary_wraps)]
fn r(id: u8) -> Option<Gpr> {
    Some(Gpr {
        id,
        high_byte: false,
    })
}

#[allow(clippy::unnecessary_wraps)]
fn h(id: u8) -> Option<Gpr> {
    Some(Gpr {
        id,
        high_byte: true,
    })
}

/// A store of register `reg`, `size` bytes.
fn st(len: u8, size: u8, reg: Option<Gpr>, addr: u8) -> Want {
    Want {
        len,
        direction: Direction::Store,
        access: size,
        reg_size: size,
        extend: Extend::None,
        reg,
        imm: None,
        addr,
        moffs: false,
        rip: false,
        segment: None,
    }
}

/// A store of an immediate.
fn sti(len: u8, size: u8, imm: u64, addr: u8) -> Want {
    Want {
        imm: Some(imm),
        ..st(len, size, None, addr)
    }
}

/// A plain `mov` load.
fn ld(len: u8, size: u8, reg: Option<Gpr>, addr: u8) -> Want {
    Want {
        direction: Direction::Load,
        ..st(len, size, reg, addr)
    }
}

/// A `movzx`/`movsx` load of `access` bytes into a `reg_size` register.
fn lx(len: u8, access: u8, reg_size: u8, extend: Extend, reg: Option<Gpr>, addr: u8) -> Want {
    Want {
        access,
        reg_size,
        extend,
        ..ld(len, access, reg, addr)
    }
}

impl Want {
    fn rip(self) -> Self {
        Self { rip: true, ..self }
    }
    fn moffs(self) -> Self {
        Self {
            moffs: true,
            ..self
        }
    }
    fn seg(self, s: Segment) -> Self {
        Self {
            segment: Some(s),
            ..self
        }
    }
}

fn check(bytes: &[u8], mode: CodeMode, w: Want) {
    let got =
        MmioInsn::decode(bytes, mode).unwrap_or_else(|e| panic!("{bytes:02x?} {mode:?}: {e}"));
    let expect = MmioInsn {
        len: w.len,
        direction: w.direction,
        access_size: w.access,
        reg_size: w.reg_size,
        extend: w.extend,
        reg: w.reg,
        imm: w.imm,
        addr_size: w.addr,
        moffs: w.moffs,
        rip_relative: w.rip,
        segment: w.segment,
    };
    assert_eq!(got, expect, "{bytes:02x?} in {mode:?}");
}

/// The golden table: hand-assembled encodings and what each means.
#[allow(clippy::too_many_lines)]
fn golden() -> Vec<(Vec<u8>, CodeMode, Want)> {
    use self::Extend::{Sign as S, Zero as Z};
    let v = |b: &[u8], m, w| (b.to_vec(), m, w);
    vec![
        // 64-bit mode: byte, word, dword, qword stores and loads, REX forms.
        v(&[0x88, 0x07], B64, st(2, 1, r(0), 8)),
        v(&[0x88, 0x27], B64, st(2, 1, h(0), 8)),
        v(&[0x40, 0x88, 0x27], B64, st(3, 1, r(4), 8)),
        v(&[0x41, 0x88, 0x27], B64, st(3, 1, r(4), 8)),
        v(&[0x44, 0x88, 0x07], B64, st(3, 1, r(8), 8)),
        v(&[0x89, 0x07], B64, st(2, 4, r(0), 8)),
        v(&[0x66, 0x89, 0x07], B64, st(3, 2, r(0), 8)),
        v(&[0x48, 0x89, 0x4f, 0x10], B64, st(4, 8, r(1), 8)),
        v(&[0x4c, 0x89, 0x0f], B64, st(3, 8, r(9), 8)),
        v(&[0x66, 0x48, 0x89, 0x07], B64, st(4, 8, r(0), 8)),
        v(&[0x8a, 0x07], B64, ld(2, 1, r(0), 8)),
        v(&[0x8a, 0x27], B64, ld(2, 1, h(0), 8)),
        v(&[0x8b, 0x07], B64, ld(2, 4, r(0), 8)),
        v(&[0x66, 0x8b, 0x07], B64, ld(3, 2, r(0), 8)),
        v(&[0x48, 0x8b, 0x07], B64, ld(3, 8, r(0), 8)),
        v(&[0x8b, 0x05, 0x10, 0, 0, 0], B64, ld(6, 4, r(0), 8).rip()),
        v(&[0x8b, 0x04, 0x25, 0, 0, 0, 0xfe], B64, ld(7, 4, r(0), 8)),
        v(&[0x8b, 0x04, 0x24], B64, ld(3, 4, r(0), 8)),
        v(&[0x8b, 0x44, 0x24, 0x08], B64, ld(4, 4, r(0), 8)),
        v(&[0x8b, 0x84, 0x24, 0, 1, 0, 0], B64, ld(7, 4, r(0), 8)),
        v(&[0x8b, 0x40, 0x10], B64, ld(3, 4, r(0), 8)),
        v(
            &[0x8b, 0x80, 0x78, 0x56, 0x34, 0x12],
            B64,
            ld(6, 4, r(0), 8),
        ),
        v(&[0x67, 0x8b, 0x07], B64, ld(3, 4, r(0), 4)),
        v(
            &[0x67, 0x8b, 0x05, 0, 0, 0, 0],
            B64,
            ld(7, 4, r(0), 4).rip(),
        ),
        v(&[0xc6, 0x07, 0x5a], B64, sti(3, 1, 0x5a, 8)),
        v(
            &[0xc7, 0x07, 0x78, 0x56, 0x34, 0x12],
            B64,
            sti(6, 4, 0x1234_5678, 8),
        ),
        v(&[0x66, 0xc7, 0x07, 0x34, 0x12], B64, sti(5, 2, 0x1234, 8)),
        v(
            &[0x48, 0xc7, 0x07, 0xff, 0xff, 0xff, 0xff],
            B64,
            sti(7, 8, u64::MAX, 8),
        ),
        v(
            &[0x48, 0xc7, 0x07, 0, 0, 0, 0x80],
            B64,
            sti(7, 8, 0xffff_ffff_8000_0000, 8),
        ),
        v(&[0x48, 0xc7, 0x07, 1, 0, 0, 0], B64, sti(7, 8, 1, 8)),
        v(&[0x0f, 0xb6, 0x07], B64, lx(3, 1, 4, Z, r(0), 8)),
        v(&[0x0f, 0xb7, 0x07], B64, lx(3, 2, 4, Z, r(0), 8)),
        v(&[0x48, 0x0f, 0xb6, 0x07], B64, lx(4, 1, 8, Z, r(0), 8)),
        v(&[0x66, 0x0f, 0xb6, 0x07], B64, lx(4, 1, 2, Z, r(0), 8)),
        v(&[0x0f, 0xbe, 0x07], B64, lx(3, 1, 4, S, r(0), 8)),
        v(&[0x0f, 0xbf, 0x07], B64, lx(3, 2, 4, S, r(0), 8)),
        v(&[0x48, 0x0f, 0xbe, 0x07], B64, lx(4, 1, 8, S, r(0), 8)),
        v(&[0x48, 0x0f, 0xbf, 0x07], B64, lx(4, 2, 8, S, r(0), 8)),
        v(&[0x66, 0x0f, 0xbe, 0x07], B64, lx(4, 1, 2, S, r(0), 8)),
        v(&[0x4c, 0x0f, 0xb7, 0x0f], B64, lx(4, 2, 8, Z, r(9), 8)),
        v(&[0x48, 0x63, 0x07], B64, lx(3, 4, 8, S, r(0), 8)),
        v(&[0x2e, 0x8b, 0x07], B64, ld(3, 4, r(0), 8).seg(Segment::Cs)),
        v(&[0x64, 0x8b, 0x07], B64, ld(3, 4, r(0), 8).seg(Segment::Fs)),
        v(
            &[0x65, 0x48, 0x8b, 0x07],
            B64,
            ld(4, 8, r(0), 8).seg(Segment::Gs),
        ),
        v(
            &[0x26, 0x3e, 0x8b, 0x07],
            B64,
            ld(4, 4, r(0), 8).seg(Segment::Ds),
        ),
        v(
            &[0xa1, 1, 2, 3, 4, 5, 6, 7, 8],
            B64,
            ld(9, 4, r(0), 8).moffs(),
        ),
        v(&[0x67, 0xa1, 1, 2, 3, 4], B64, ld(6, 4, r(0), 4).moffs()),
        v(
            &[0xa0, 1, 2, 3, 4, 5, 6, 7, 8],
            B64,
            ld(9, 1, r(0), 8).moffs(),
        ),
        v(
            &[0xa2, 1, 2, 3, 4, 5, 6, 7, 8],
            B64,
            st(9, 1, r(0), 8).moffs(),
        ),
        v(
            &[0x48, 0xa3, 1, 2, 3, 4, 5, 6, 7, 8],
            B64,
            st(10, 8, r(0), 8).moffs(),
        ),
        // 32-bit code: no REX, 32-bit addressing, 0x67 selects 16-bit addressing.
        v(&[0x89, 0x07], B32, st(2, 4, r(0), 4)),
        v(&[0x88, 0x27], B32, st(2, 1, h(0), 4)),
        v(&[0x8b, 0x05, 0, 0, 0, 0xfe], B32, ld(6, 4, r(0), 4)),
        v(&[0x66, 0x8b, 0x07], B32, ld(3, 2, r(0), 4)),
        v(&[0x67, 0x8b, 0x07], B32, ld(3, 4, r(0), 2)),
        v(&[0x67, 0x8b, 0x06, 0x34, 0x12], B32, ld(5, 4, r(0), 2)),
        v(&[0x67, 0x8b, 0x47, 0x10], B32, ld(4, 4, r(0), 2)),
        v(&[0x67, 0x8b, 0x87, 0x34, 0x12], B32, ld(5, 4, r(0), 2)),
        v(&[0xa1, 0, 0, 0, 0xfe], B32, ld(5, 4, r(0), 4).moffs()),
        v(&[0x67, 0xa1, 0x34, 0x12], B32, ld(4, 4, r(0), 2).moffs()),
        v(&[0x66, 0xa3, 0, 0, 0, 0xfe], B32, st(6, 2, r(0), 4).moffs()),
        v(&[0xa2, 0, 0, 0, 0xfe], B32, st(5, 1, r(0), 4).moffs()),
        v(&[0x0f, 0xb7, 0x07], B32, lx(3, 2, 4, Z, r(0), 4)),
        v(&[0x0f, 0xbe, 0x07], B32, lx(3, 1, 4, S, r(0), 4)),
        v(&[0x66, 0x0f, 0xbf, 0x07], B32, lx(4, 2, 2, S, r(0), 4)),
        v(
            &[0xc7, 0x05, 0, 0, 0, 0xfe, 0x78, 0x56, 0x34, 0x12],
            B32,
            sti(10, 4, 0x1234_5678, 4),
        ),
        v(&[0xc6, 0x05, 0, 0, 0, 0xfe, 0x01], B32, sti(7, 1, 1, 4)),
        v(
            &[0x66, 0xc7, 0x05, 0, 0, 0, 0xfe, 0x34, 0x12],
            B32,
            sti(9, 2, 0x1234, 4),
        ),
        v(&[0x8b, 0x04, 0x8d, 0, 0, 0, 0xfe], B32, ld(7, 4, r(0), 4)),
        v(&[0x8b, 0x44, 0xb0, 0x04], B32, ld(4, 4, r(0), 4)),
        v(
            &[0x36, 0x8b, 0x45, 0x00],
            B32,
            ld(4, 4, r(0), 4).seg(Segment::Ss),
        ),
        // 16-bit code: 16-bit operands and addresses, 0x66 and 0x67 widen them.
        v(&[0x8b, 0x07], B16, ld(2, 2, r(0), 2)),
        v(&[0x66, 0x8b, 0x07], B16, ld(3, 4, r(0), 2)),
        v(&[0x67, 0x8b, 0x07], B16, ld(3, 2, r(0), 4)),
        v(
            &[0x67, 0x8b, 0x04, 0x25, 0, 0, 0, 0xfe],
            B16,
            ld(8, 2, r(0), 4),
        ),
        v(&[0x8b, 0x06, 0x34, 0x12], B16, ld(4, 2, r(0), 2)),
        v(
            &[0x66, 0x67, 0x8b, 0x04, 0x25, 0, 0, 0, 0xfe],
            B16,
            ld(9, 4, r(0), 4),
        ),
        v(&[0xa1, 0x34, 0x12], B16, ld(3, 2, r(0), 2).moffs()),
        v(&[0x66, 0xa1, 0x34, 0x12], B16, ld(4, 4, r(0), 2).moffs()),
        v(&[0x67, 0xa1, 0, 0, 0, 0xfe], B16, ld(6, 2, r(0), 4).moffs()),
        v(
            &[0xc7, 0x06, 0x34, 0x12, 0x78, 0x56],
            B16,
            sti(6, 2, 0x5678, 2),
        ),
        v(
            &[0x66, 0xc7, 0x06, 0x34, 0x12, 0x78, 0x56, 0x34, 0x12],
            B16,
            sti(9, 4, 0x1234_5678, 2),
        ),
        v(&[0x0f, 0xb6, 0x07], B16, lx(3, 1, 2, Z, r(0), 2)),
        v(&[0x66, 0x0f, 0xb6, 0x07], B16, lx(4, 1, 4, Z, r(0), 2)),
        v(&[0x0f, 0xbf, 0x07], B16, lx(3, 2, 2, S, r(0), 2)),
        v(&[0x88, 0x27], B16, st(2, 1, h(0), 2)),
        v(&[0x89, 0x4f, 0x10], B16, st(3, 2, r(1), 2)),
        v(&[0x89, 0x8f, 0x34, 0x12], B16, st(4, 2, r(1), 2)),
        // 0x40-0x4f outside 64-bit mode is not a prefix: the byte is not an opcode we handle, so see the refusal table.
        // Operand-size and REX.W interplay.
        v(&[0x66, 0x48, 0x8b, 0x07], B64, ld(4, 8, r(0), 8)),
        v(&[0x66, 0x8b, 0x07], B64, ld(3, 2, r(0), 8)),
    ]
}

#[test]
fn golden_encodings() {
    let table = golden();
    assert!(table.len() >= 60, "{} rows", table.len());
    for (bytes, mode, want) in table {
        check(&bytes, mode, want);
    }
}

#[test]
fn every_golden_row_is_truncated_at_every_shorter_length_and_ignores_trailing_bytes() {
    for (bytes, mode, want) in golden() {
        for cut in 0..bytes.len() {
            assert_eq!(
                MmioInsn::decode(&bytes[..cut], mode),
                Err(Refusal::Truncated),
                "{bytes:02x?} in {mode:?} cut to {cut}"
            );
        }
        let mut longer = bytes.clone();
        longer.extend_from_slice(&[0x90, 0xcc, 0x8b, 0x07]);
        check(&longer, mode, want);
    }
}

#[test]
fn sixteen_byte_exit_buffers_with_padding_decode_the_same() {
    let mut buf = [0xccu8; 16];
    buf[..3].copy_from_slice(&[0x8b, 0x07, 0x90]);
    assert_eq!(MmioInsn::decode(&buf, B64).unwrap().len, 2);
}

#[test]
fn prefix_combinations_and_orders() {
    // 0x66, 0x67 and one segment override, in every order and subset, in front of `mov r, [m]` (8b 07).
    let prefixes = [0x66u8, 0x67, 0x2e];
    for mode in [B16, B32, B64] {
        for subset in 0..8u8 {
            let chosen: Vec<u8> = prefixes
                .iter()
                .enumerate()
                .filter(|(i, _)| subset & (1 << i) != 0)
                .map(|(_, p)| *p)
                .collect();
            let mut orders: Vec<Vec<u8>> = vec![chosen.clone()];
            let mut rev = chosen.clone();
            rev.reverse();
            orders.push(rev);
            if chosen.len() == 3 {
                orders.push(vec![chosen[1], chosen[2], chosen[0]]);
                orders.push(vec![chosen[2], chosen[0], chosen[1]]);
            }
            for order in orders {
                let mut bytes = order.clone();
                bytes.extend_from_slice(&[0x8b, 0x07]);
                let op_toggle = subset & 1 != 0;
                let addr_toggle = subset & 2 != 0;
                let (opsize, addr) = match mode {
                    B16 => (
                        if op_toggle { 4 } else { 2 },
                        if addr_toggle { 4 } else { 2 },
                    ),
                    B32 => (
                        if op_toggle { 2 } else { 4 },
                        if addr_toggle { 2 } else { 4 },
                    ),
                    B64 => (
                        if op_toggle { 2 } else { 4 },
                        if addr_toggle { 4 } else { 8 },
                    ),
                };
                let got = MmioInsn::decode(&bytes, mode).unwrap();
                assert_eq!(got.access_size, opsize, "{bytes:02x?} {mode:?}");
                assert_eq!(got.addr_size, addr, "{bytes:02x?} {mode:?}");
                assert_eq!(usize::from(got.len), bytes.len());
                assert_eq!(
                    got.segment,
                    (subset & 4 != 0).then_some(Segment::Cs),
                    "{bytes:02x?} {mode:?}"
                );
            }
        }
    }
}

#[test]
fn repeated_prefixes_are_idempotent_and_the_last_segment_wins() {
    let got = MmioInsn::decode(&[0x66, 0x66, 0x67, 0x67, 0x2e, 0x64, 0x8b, 0x07], B32).unwrap();
    assert_eq!((got.access_size, got.addr_size), (2, 2));
    assert_eq!(got.segment, Some(Segment::Fs));
    assert_eq!(got.len, 8);
}

#[test]
fn rex_w_overrides_the_operand_size_prefix_and_high_byte_registers_need_no_rex() {
    let got = MmioInsn::decode(&[0x66, 0x48, 0x89, 0x07], B64).unwrap();
    assert_eq!(got.access_size, 8);
    // With a REX (even a bare 0x40) register 4-7 of a byte operand is SPL..DIL, not AH..BH.
    for (bytes, reg) in [
        (vec![0x88, 0x07 | 4 << 3], h(0)),
        (vec![0x88, 0x07 | 5 << 3], h(1)),
        (vec![0x88, 0x07 | 6 << 3], h(2)),
        (vec![0x88, 0x07 | 7 << 3], h(3)),
        (vec![0x40, 0x88, 0x07 | 4 << 3], r(4)),
        (vec![0x40, 0x88, 0x07 | 7 << 3], r(7)),
        (vec![0x44, 0x8a, 0x07 | 4 << 3], r(12)),
    ] {
        assert_eq!(
            MmioInsn::decode(&bytes, B64).unwrap().reg,
            reg,
            "{bytes:02x?}"
        );
    }
    // Outside 64-bit mode the high-byte registers are always AH..BH.
    assert_eq!(
        MmioInsn::decode(&[0x8a, 0x07 | 5 << 3], B32).unwrap().reg,
        h(1)
    );
}

#[test]
fn the_mode_changes_the_meaning_of_the_same_bytes() {
    // 8b 04 25 d32 is a SIB form in 32- and 64-bit code (7 bytes) and, in 16-bit code with no 0x67, [si]+... disp8-less: 2 bytes.
    let bytes = [0x8b, 0x04, 0x25, 0, 0, 0, 0xfe];
    assert_eq!(MmioInsn::decode(&bytes, B64).unwrap().len, 7);
    assert_eq!(MmioInsn::decode(&bytes, B32).unwrap().len, 7);
    assert_eq!(MmioInsn::decode(&bytes, B16).unwrap().len, 2);
    // RIP-relative is a 64-bit notion: the same bytes are an absolute disp32 in 32-bit code.
    let rip = [0x8b, 0x05, 1, 0, 0, 0];
    assert!(MmioInsn::decode(&rip, B64).unwrap().rip_relative);
    assert!(!MmioInsn::decode(&rip, B32).unwrap().rip_relative);
    // 0x40-0x4f is REX in 64-bit code and dec/inc elsewhere.
    assert!(MmioInsn::decode(&[0x48, 0x8b, 0x07], B64).is_ok());
    assert_eq!(
        MmioInsn::decode(&[0x48, 0x8b, 0x07], B32),
        Err(Refusal::Opcode(0x48))
    );
    assert_eq!(
        MmioInsn::decode(&[0x48, 0x8b, 0x07], B16),
        Err(Refusal::Opcode(0x48))
    );
}

#[test]
fn refusal_table() {
    let t: &[(&[u8], CodeMode, Refusal)] = &[
        (&[], B64, Refusal::Truncated),
        (&[0xf0, 0x89, 0x07], B64, Refusal::Lock),
        (&[0xf0, 0x87, 0x07], B64, Refusal::Lock),
        (&[0xf3, 0xa5], B64, Refusal::StringOperation(0xa5)),
        (&[0xf3, 0xa4], B32, Refusal::StringOperation(0xa4)),
        (&[0xf2, 0xa5], B16, Refusal::StringOperation(0xa5)),
        (&[0x66, 0xf3, 0xa5], B32, Refusal::StringOperation(0xa5)),
        (&[0xf3, 0x48, 0xa5], B64, Refusal::StringOperation(0xa5)),
        (&[0xa4], B64, Refusal::StringOperation(0xa4)),
        (&[0xa5], B32, Refusal::StringOperation(0xa5)),
        (&[0xaa], B64, Refusal::StringOperation(0xaa)),
        (&[0xab], B64, Refusal::StringOperation(0xab)),
        (&[0xac], B64, Refusal::StringOperation(0xac)),
        (&[0xa6], B64, Refusal::StringOperation(0xa6)),
        (&[0xae], B64, Refusal::StringOperation(0xae)),
        (&[0x6c], B64, Refusal::StringOperation(0x6c)),
        (&[0xf3, 0x6f], B32, Refusal::StringOperation(0x6f)),
        (&[0xf3, 0x89, 0x07], B64, Refusal::RepPrefix),
        (&[0xf2, 0x8b, 0x07], B32, Refusal::RepPrefix),
        (&[0xf3, 0x0f, 0xb6, 0x07], B64, Refusal::RepPrefix),
        (&[0x0f, 0x38, 0x00], B64, Refusal::ThreeByteOpcode(0x38)),
        (&[0x0f, 0x3a, 0x0f], B64, Refusal::ThreeByteOpcode(0x3a)),
        (
            &[0x66, 0x0f, 0x38, 0xf0, 0x07],
            B32,
            Refusal::ThreeByteOpcode(0x38),
        ),
        (&[0x0f, 0x10, 0x07], B64, Refusal::TwoByteOpcode(0x10)),
        (&[0x0f, 0x2b, 0x07], B64, Refusal::TwoByteOpcode(0x2b)),
        (&[0x0f, 0xc3, 0x07], B64, Refusal::TwoByteOpcode(0xc3)),
        (&[0x0f, 0x6f, 0x07], B32, Refusal::TwoByteOpcode(0x6f)),
        (&[0x0f, 0xb0, 0x07], B64, Refusal::TwoByteOpcode(0xb0)),
        (&[0x0f, 0xb1, 0x07], B64, Refusal::TwoByteOpcode(0xb1)),
        (&[0x0f, 0xa3, 0x07], B64, Refusal::TwoByteOpcode(0xa3)),
        (&[0x0f, 0xaf, 0x07], B64, Refusal::TwoByteOpcode(0xaf)),
        (&[0x89, 0xc0], B64, Refusal::RegisterOperand),
        (&[0x8b, 0xc8], B32, Refusal::RegisterOperand),
        (&[0x88, 0xe0], B16, Refusal::RegisterOperand),
        (&[0xc6, 0xc0, 0x00], B64, Refusal::RegisterOperand),
        (&[0x0f, 0xb6, 0xc0], B64, Refusal::RegisterOperand),
        (
            &[0xc6, 0x0f, 0x00],
            B64,
            Refusal::OpcodeExtension {
                opcode: 0xc6,
                extension: 1,
            },
        ),
        (
            &[0xc7, 0x3f, 0, 0, 0, 0],
            B32,
            Refusal::OpcodeExtension {
                opcode: 0xc7,
                extension: 7,
            },
        ),
        (&[0x8c, 0x07], B64, Refusal::SegmentRegisterMove(0x8c)),
        (&[0x8e, 0x07], B32, Refusal::SegmentRegisterMove(0x8e)),
        (&[0x01, 0x07], B64, Refusal::Opcode(0x01)),
        (&[0x87, 0x07], B64, Refusal::Opcode(0x87)),
        (&[0x86, 0x07], B64, Refusal::Opcode(0x86)),
        (&[0x80, 0x07, 0x01], B64, Refusal::Opcode(0x80)),
        (&[0x81, 0x07, 1, 0, 0, 0], B64, Refusal::Opcode(0x81)),
        (&[0x85, 0x07], B64, Refusal::Opcode(0x85)),
        (&[0x8d, 0x07], B64, Refusal::Opcode(0x8d)),
        (&[0xff, 0x07], B64, Refusal::Opcode(0xff)),
        (&[0xc4, 0xe2, 0x79, 0x18, 0x07], B64, Refusal::Opcode(0xc4)),
        (&[0xc5, 0xf8, 0x10, 0x07], B64, Refusal::Opcode(0xc5)),
        (
            &[0x62, 0xf1, 0x7c, 0x48, 0x10, 0x07],
            B64,
            Refusal::Opcode(0x62),
        ),
        (&[0x90], B64, Refusal::Opcode(0x90)),
        (&[0xd9, 0x07], B64, Refusal::Opcode(0xd9)),
        (&[0x40, 0x8b, 0x07], B32, Refusal::Opcode(0x40)),
        (&[0x4f, 0x8b, 0x07], B16, Refusal::Opcode(0x4f)),
        (&[0x48, 0x66, 0x8b, 0x07], B64, Refusal::RexNotAdjacent),
        (&[0x48, 0x48, 0x8b, 0x07], B64, Refusal::RexNotAdjacent),
        (&[0x48, 0x2e, 0x8b, 0x07], B64, Refusal::RexNotAdjacent),
        (&[0x48, 0xf3, 0xa5], B64, Refusal::RexNotAdjacent),
        (&[0x63, 0x07], B64, Refusal::MovsxdWithoutRexW),
        (&[0x44, 0x63, 0x07], B64, Refusal::MovsxdWithoutRexW),
        (&[0x63, 0x07], B32, Refusal::Opcode(0x63)),
        (&[0x63, 0x07], B16, Refusal::Opcode(0x63)),
        (&[0x8b], B64, Refusal::Truncated),
        (&[0x48], B64, Refusal::Truncated),
        (&[0x0f], B64, Refusal::Truncated),
        (&[0xa1, 1, 2, 3], B32, Refusal::Truncated),
    ];
    assert!(t.len() >= 60);
    for (bytes, mode, want) in t {
        assert_eq!(
            MmioInsn::decode(bytes, *mode),
            Err(*want),
            "{bytes:02x?} in {mode:?}"
        );
    }
}

#[test]
fn an_instruction_over_fifteen_bytes_is_refused_not_truncated() {
    // Fifteen prefixes leave no room for the opcode.
    let mut bytes = vec![0x66u8; 15];
    bytes.extend_from_slice(&[0x8b, 0x07]);
    assert_eq!(MmioInsn::decode(&bytes, B32), Err(Refusal::TooLong));
    // Even with nothing after them.
    assert_eq!(MmioInsn::decode(&[0x66; 15], B32), Err(Refusal::TooLong));
    // Fourteen prefixes plus a two-byte instruction is exactly 16.
    let mut bytes = vec![0x66u8; 14];
    bytes.extend_from_slice(&[0x8b, 0x07]);
    assert_eq!(MmioInsn::decode(&bytes, B32), Err(Refusal::TooLong));
    // Thirteen plus two is 15: allowed.
    let mut bytes = vec![0x66u8; 13];
    bytes.extend_from_slice(&[0x8b, 0x07]);
    assert_eq!(MmioInsn::decode(&bytes, B32).unwrap().len, 15);
    // A displacement that crosses the limit, with the buffer long enough.
    let mut bytes = vec![0x2eu8; 10];
    bytes.extend_from_slice(&[0x8b, 0x84, 0x24, 0, 0, 0, 0]);
    assert_eq!(MmioInsn::decode(&bytes, B64), Err(Refusal::TooLong));
}

#[test]
fn display_names_every_refusal() {
    let all = [
        Refusal::Truncated,
        Refusal::TooLong,
        Refusal::Lock,
        Refusal::RepPrefix,
        Refusal::StringOperation(0xa5),
        Refusal::Opcode(0x01),
        Refusal::TwoByteOpcode(0x10),
        Refusal::ThreeByteOpcode(0x38),
        Refusal::SegmentRegisterMove(0x8e),
        Refusal::RegisterOperand,
        Refusal::OpcodeExtension {
            opcode: 0xc7,
            extension: 3,
        },
        Refusal::RexNotAdjacent,
        Refusal::MovsxdWithoutRexW,
    ];
    let texts: Vec<String> = all.iter().map(ToString::to_string).collect();
    for (i, a) in texts.iter().enumerate() {
        assert_ne!(a, "");
        for b in &texts[i + 1..] {
            assert_ne!(a, b);
        }
    }
}

fn regs() -> [u64; 16] {
    let mut r = [0u64; 16];
    for (i, v) in r.iter_mut().enumerate() {
        *v = 0x1111_1111_1111_1100 + (i as u64) * 0x0101_0101_0101_0101 + 0x80;
    }
    r[0] = 0x1122_3344_5566_7788;
    r[1] = 0xaabb_ccdd_eeff_0011;
    r
}

#[test]
fn store_values_come_from_the_register_or_the_immediate() {
    let regs = regs();
    let value = |bytes: &[u8], mode| MmioInsn::decode(bytes, mode).unwrap().store_value(&regs);
    assert_eq!(value(&[0x89, 0x07], B64), Some(0x5566_7788));
    assert_eq!(value(&[0x66, 0x89, 0x07], B64), Some(0x7788));
    assert_eq!(value(&[0x88, 0x07], B64), Some(0x88));
    assert_eq!(value(&[0x88, 0x27], B64), Some(0x77)); // AH
    assert_eq!(
        value(&[0x48, 0x89, 0x4f, 0x10], B64),
        Some(0xaabb_ccdd_eeff_0011)
    );
    assert_eq!(value(&[0xc6, 0x07, 0xff], B64), Some(0xff));
    assert_eq!(
        value(&[0x48, 0xc7, 0x07, 0, 0, 0, 0x80], B64),
        Some(0xffff_ffff_8000_0000)
    );
    assert_eq!(value(&[0xa3, 0, 0, 0, 0], B32), Some(0x5566_7788));
    assert_eq!(value(&[0x8b, 0x07], B64), None);
}

#[test]
fn load_results_follow_the_register_width_rules() {
    let old = 0xffff_ffff_ffff_ffffu64;
    let load = |bytes: &[u8], mode, loaded| {
        MmioInsn::decode(bytes, mode)
            .unwrap()
            .load_result(old, loaded)
    };
    // mov r32 clears the upper half; mov r16 and mov r8 keep it.
    assert_eq!(load(&[0x8b, 0x07], B64, 0x1234_5678), 0x1234_5678);
    assert_eq!(
        load(&[0x66, 0x8b, 0x07], B64, 0x1234),
        0xffff_ffff_ffff_1234
    );
    assert_eq!(load(&[0x8a, 0x07], B64, 0x12), 0xffff_ffff_ffff_ff12);
    assert_eq!(load(&[0x8a, 0x27], B64, 0x12), 0xffff_ffff_ffff_12ff); // AH
    assert_eq!(
        load(&[0x48, 0x8b, 0x07], B64, 0x1122_3344_5566_7788),
        0x1122_3344_5566_7788
    );
    // Only the low access_size bytes of the device value count.
    assert_eq!(load(&[0x8b, 0x07], B64, 0xdead_beef_1234_5678), 0x1234_5678);
    // movzx
    assert_eq!(load(&[0x0f, 0xb6, 0x07], B64, 0xf1), 0xf1);
    assert_eq!(load(&[0x0f, 0xb7, 0x07], B64, 0xf123), 0xf123);
    assert_eq!(load(&[0x48, 0x0f, 0xb6, 0x07], B64, 0xf1), 0xf1);
    assert_eq!(
        load(&[0x66, 0x0f, 0xb6, 0x07], B64, 0xf1),
        0xffff_ffff_ffff_00f1
    );
    // movsx
    assert_eq!(load(&[0x0f, 0xbe, 0x07], B64, 0xf1), 0xffff_fff1);
    assert_eq!(load(&[0x0f, 0xbe, 0x07], B64, 0x71), 0x71);
    assert_eq!(load(&[0x0f, 0xbf, 0x07], B64, 0x8000), 0xffff_8000);
    assert_eq!(
        load(&[0x48, 0x0f, 0xbf, 0x07], B64, 0x8000),
        0xffff_ffff_ffff_8000
    );
    assert_eq!(
        load(&[0x48, 0x0f, 0xbe, 0x07], B64, 0x80),
        0xffff_ffff_ffff_ff80
    );
    assert_eq!(
        load(&[0x66, 0x0f, 0xbe, 0x07], B64, 0x80),
        0xffff_ffff_ffff_ff80
    );
    assert_eq!(
        load(&[0x66, 0x0f, 0xbe, 0x07], B64, 0x7f),
        0xffff_ffff_ffff_007f
    );
    // movsxd
    assert_eq!(
        load(&[0x48, 0x63, 0x07], B64, 0x8000_0000),
        0xffff_ffff_8000_0000
    );
    assert_eq!(load(&[0x48, 0x63, 0x07], B64, 0x7fff_ffff), 0x7fff_ffff);
    // A store leaves the register alone.
    let store = MmioInsn::decode(&[0x89, 0x07], B64).unwrap();
    assert_eq!(store.load_result(5, 9), 5);
}

/// A seeded xorshift64*.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
}

#[test]
fn seeded_fuzz_never_panics_and_every_success_is_self_consistent() {
    // Bytes drawn half from the ones that matter (prefixes, opcodes, ModRM shapes) and half uniformly.
    const HOT: [u8; 40] = [
        0x66, 0x67, 0x2e, 0x64, 0x65, 0xf0, 0xf2, 0xf3, 0x40, 0x44, 0x48, 0x4c, 0x0f, 0x38, 0x3a,
        0x88, 0x89, 0x8a, 0x8b, 0xc6, 0xc7, 0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xb6, 0xb7, 0xbe,
        0xbf, 0x63, 0x00, 0x04, 0x05, 0x25, 0x07, 0x44, 0x84, 0xc0,
    ];
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    let mut ok = 0u32;
    let mut refused = 0u32;
    for _ in 0..20_000 {
        let n = usize::try_from(rng.next() % 21).unwrap();
        let bytes: Vec<u8> = (0..n)
            .map(|_| {
                let x = rng.next();
                if x & 1 == 0 {
                    HOT[usize::try_from((x >> 8) % 40).unwrap()]
                } else {
                    u8::try_from((x >> 16) & 0xff).unwrap()
                }
            })
            .collect();
        for mode in [B16, B32, B64] {
            match MmioInsn::decode(&bytes, mode) {
                Ok(i) => {
                    ok += 1;
                    let len = usize::from(i.len);
                    assert!(
                        (1..=MAX_INSN_LEN).contains(&len) && len <= bytes.len(),
                        "{bytes:02x?}"
                    );
                    assert!(matches!(i.access_size, 1 | 2 | 4 | 8));
                    assert!(matches!(i.reg_size, 1 | 2 | 4 | 8));
                    assert!(matches!(i.addr_size, 2 | 4 | 8));
                    assert!(i.access_size <= i.reg_size);
                    assert_eq!(i.reg.is_none(), i.imm.is_some());
                    assert!(i.reg.is_none_or(
                        |g| g.id < 16 && (!g.high_byte || (g.id < 4 && i.reg_size == 1))
                    ));
                    assert!(
                        i.imm
                            .is_none_or(|v| i.access_size == 8 || v <= mask(i.access_size))
                    );
                    assert!(i.addr_size != 8 || mode == B64);
                    // Exactly the bytes it used decode the same; one fewer is truncated.
                    assert_eq!(MmioInsn::decode(&bytes[..len], mode), Ok(i));
                    assert_eq!(
                        MmioInsn::decode(&bytes[..len - 1], mode),
                        Err(Refusal::Truncated)
                    );
                }
                Err(_) => refused += 1,
            }
        }
    }
    // The generator reaches both outcomes in volume (so the assertions above ran).
    assert!(ok > 500, "{ok} successes");
    assert!(refused > 10_000, "{refused} refusals");
}

#[test]
fn exhaustive_two_and_three_byte_inputs_never_panic() {
    for a in 0..=255u8 {
        for b in 0..=255u8 {
            for mode in [B16, B32, B64] {
                let _ = MmioInsn::decode(&[a, b], mode);
                let _ = MmioInsn::decode(&[a, b, 0x07], mode);
                let _ = MmioInsn::decode(&[0x0f, a, b], mode);
            }
        }
    }
}
