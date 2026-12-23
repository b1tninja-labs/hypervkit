//! Round 5 survivors (docs/mutation-audit-round5-2026-12-20.md, rows 1 to 3): the REX and prefix byte tables of
//! `StringInsn::decode`. Encodings are from memory and unconfirmed, as in the decoder's own documentation.

use hypervkit_whv::mmio_decode::{CodeMode, Refusal, StringInsn, StringOp};

const AFTER_REX: [u8; 11] = [
    0x66, 0x67, 0xf0, 0xf2, 0xf3, 0x26, 0x2e, 0x36, 0x3e, 0x64, 0x65,
];

#[test]
fn rex_0x4f_is_a_rex_prefix_with_w() {
    let i = StringInsn::decode(&[0x4f, 0xa5], CodeMode::Bits64).unwrap();
    assert_eq!(i.op, StringOp::Movs);
    assert_eq!(i.elem_size, 8);
    assert_eq!(i.len, 2);
    // 0x4f is also a REX byte in the second position, so a second REX is refused.
    assert_eq!(
        StringInsn::decode(&[0x48, 0x4f, 0xa5], CodeMode::Bits64),
        Err(Refusal::RexNotAdjacent)
    );
    assert_eq!(
        StringInsn::decode(&[0x4f, 0x4f, 0xa5], CodeMode::Bits64),
        Err(Refusal::RexNotAdjacent)
    );
    assert_eq!(
        StringInsn::decode(&[0x48, 0x40, 0xa5], CodeMode::Bits64),
        Err(Refusal::RexNotAdjacent)
    );
}

#[test]
fn the_byte_below_the_rex_range_is_not_a_rex_prefix() {
    assert_eq!(
        StringInsn::decode(&[0x3f, 0xa5], CodeMode::Bits64),
        Err(Refusal::Opcode(0x3f))
    );
    assert_eq!(
        StringInsn::decode(&[0x48, 0x3f, 0xa5], CodeMode::Bits64),
        Err(Refusal::Opcode(0x3f))
    );
    // 0x50 is one above the range.
    assert_eq!(
        StringInsn::decode(&[0x50, 0xa5], CodeMode::Bits64),
        Err(Refusal::Opcode(0x50))
    );
    assert_eq!(
        StringInsn::decode(&[0x48, 0x50, 0xa5], CodeMode::Bits64),
        Err(Refusal::Opcode(0x50))
    );
    // Outside 64-bit code 0x4f is no prefix at all.
    assert_eq!(
        StringInsn::decode(&[0x4f, 0xa5], CodeMode::Bits32),
        Err(Refusal::Opcode(0x4f))
    );
}

#[test]
fn a_rex_prefix_without_w_keeps_the_32_bit_element() {
    for rex in [0x40u8, 0x41, 0x44, 0x47] {
        let i = StringInsn::decode(&[rex, 0xa5], CodeMode::Bits64).unwrap();
        assert_eq!(i.elem_size, 4, "rex {rex:#x}");
        let i = StringInsn::decode(&[rex, 0xab], CodeMode::Bits64).unwrap();
        assert_eq!((i.op, i.elem_size), (StringOp::Stos, 4), "rex {rex:#x}");
        let i = StringInsn::decode(&[0x66, rex, 0xa5], CodeMode::Bits64).unwrap();
        assert_eq!(i.elem_size, 2, "66 + rex {rex:#x}");
        let i = StringInsn::decode(&[rex, 0xa4], CodeMode::Bits64).unwrap();
        assert_eq!(i.elem_size, 1, "byte form, rex {rex:#x}");
        assert_eq!(i.len, 2);
    }
    // With W (bit 3) the element is 8, whatever the other bits are.
    for rex in [0x48u8, 0x49, 0x4c, 0x4f] {
        assert_eq!(
            StringInsn::decode(&[rex, 0xa5], CodeMode::Bits64)
                .unwrap()
                .elem_size,
            8,
            "rex {rex:#x}"
        );
    }
}

#[test]
fn every_legacy_prefix_after_a_rex_is_refused() {
    for byte in AFTER_REX {
        for rex in [0x40u8, 0x48, 0x4f] {
            assert_eq!(
                StringInsn::decode(&[rex, byte, 0xa5], CodeMode::Bits64),
                Err(Refusal::RexNotAdjacent),
                "rex {rex:#x} then {byte:#x}"
            );
        }
        // The same byte before the REX decodes (a lock is refused later, for its own reason).
        let r = StringInsn::decode(&[byte, 0x48, 0xa5], CodeMode::Bits64);
        if byte == 0xf0 {
            assert_eq!(r, Err(Refusal::Lock));
        } else {
            assert_eq!(r.unwrap().elem_size, 8, "{byte:#x} then rex");
        }
    }
    // The byte just below each table entry is no prefix and gives the opcode refusal.
    for byte in [0x3fu8, 0xef, 0xf1, 0x25, 0x2d, 0x35, 0x63, 0x6f] {
        let r = StringInsn::decode(&[0x48, byte, 0xa5], CodeMode::Bits64);
        assert_ne!(r, Err(Refusal::RexNotAdjacent), "{byte:#x}");
    }
}
