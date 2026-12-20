use super::*;

fn regs() -> [u64; 16] {
    let mut r = [0u64; 16];
    for (i, v) in r.iter_mut().enumerate() {
        *v = 0x1111_1111_1111_1100 + i as u64 * 0x0101_0101_0101_0101 + 0x80;
    }
    r[0] = 0x1122_3344_5566_7788; // RAX
    r[1] = 0xaabb_ccdd_eeff_0011; // RCX
    r[9] = 0x0102_0304_0506_0708; // R9
    r
}

fn dec(bytes: &[u8]) -> Result<MmioOp, DecodeError> {
    decode(bytes, &regs())
}

#[test]
fn mov_store_32_from_eax() {
    // mov [rdi], eax
    let op = dec(&[0x89, 0x07]).unwrap();
    assert_eq!(op.length, 2);
    assert_eq!(
        op.kind,
        MmioKind::Write {
            value: 0x5566_7788,
            size: 4
        }
    );
}

#[test]
fn mov_store_64_with_rex_w_and_disp8() {
    // mov [rdi+0x10], rcx  = 48 89 4f 10
    let op = dec(&[0x48, 0x89, 0x4f, 0x10]).unwrap();
    assert_eq!(op.length, 4);
    assert_eq!(
        op.kind,
        MmioKind::Write {
            value: 0xaabb_ccdd_eeff_0011,
            size: 8
        }
    );
}

#[test]
fn mov_store_16_with_operand_size_prefix() {
    // mov [rdi], ax = 66 89 07
    let op = dec(&[0x66, 0x89, 0x07]).unwrap();
    assert_eq!(op.length, 3);
    assert_eq!(
        op.kind,
        MmioKind::Write {
            value: 0x7788,
            size: 2
        }
    );
}

#[test]
fn mov_store_8_from_r9b_uses_rex_r() {
    // mov [rsi], r9b = 44 88 0e
    let op = dec(&[0x44, 0x88, 0x0e]).unwrap();
    assert_eq!(op.length, 3);
    assert_eq!(
        op.kind,
        MmioKind::Write {
            value: 0x08,
            size: 1
        }
    );
}

#[test]
fn mov_store_8_from_ah_without_rex() {
    // mov [rdi], ah = 88 27 (reg field 4 = AH without REX)
    let op = dec(&[0x88, 0x27]).unwrap();
    assert_eq!(
        op.kind,
        MmioKind::Write {
            value: 0x77,
            size: 1
        }
    );
}

#[test]
fn mov_load_32_zero_extends() {
    // mov eax, [rdi] = 8b 07
    let op = dec(&[0x8b, 0x07]).unwrap();
    assert_eq!(op.length, 2);
    let MmioKind::Read {
        dest_reg,
        size,
        dest_size,
        zero_extend,
    } = op.kind
    else {
        panic!("not a read");
    };
    assert_eq!((dest_reg, size, dest_size, zero_extend), (0, 4, 4, true));
    assert_eq!(op.kind.apply_read(u64::MAX, 0xdead_beef), 0xdead_beef);
}

#[test]
fn mov_load_16_and_8_preserve_upper_bits() {
    // mov ax, [rdi] = 66 8b 07 ; mov al, [rdi] = 8a 07
    let w = dec(&[0x66, 0x8b, 0x07]).unwrap();
    assert_eq!(w.length, 3);
    assert_eq!(
        w.kind.apply_read(0xffff_ffff_ffff_ffff, 0x1234),
        0xffff_ffff_ffff_1234
    );
    let b = dec(&[0x8a, 0x07]).unwrap();
    assert_eq!(
        b.kind.apply_read(0xffff_ffff_ffff_ffff, 0x5a),
        0xffff_ffff_ffff_ff5a
    );
}

#[test]
fn mov_load_64_into_r10_with_sib() {
    // mov r10, [rax+rcx*4+0x20] = 4c 8b 54 88 20
    let op = dec(&[0x4c, 0x8b, 0x54, 0x88, 0x20]).unwrap();
    assert_eq!(op.length, 5);
    assert!(matches!(
        op.kind,
        MmioKind::Read {
            dest_reg: 10,
            size: 8,
            zero_extend: true,
            ..
        }
    ));
}

#[test]
fn rip_relative_and_disp32() {
    // mov eax, [rip+0x1000] = 8b 05 00 10 00 00
    assert_eq!(dec(&[0x8b, 0x05, 0, 0x10, 0, 0]).unwrap().length, 6);
    // mov [rdi+0x12345678], eax = 89 87 78 56 34 12
    assert_eq!(
        dec(&[0x89, 0x87, 0x78, 0x56, 0x34, 0x12]).unwrap().length,
        6
    );
    // mov [rax*8+0x1000], eax with SIB base=5, mod 0 = 89 04 c5 00 10 00 00
    assert_eq!(dec(&[0x89, 0x04, 0xc5, 0, 0x10, 0, 0]).unwrap().length, 7);
}

#[test]
fn mov_imm_forms() {
    // mov byte [rdi], 0x5a = c6 07 5a
    let b = dec(&[0xc6, 0x07, 0x5a]).unwrap();
    assert_eq!(
        (b.length, b.kind),
        (
            3,
            MmioKind::Write {
                value: 0x5a,
                size: 1
            }
        )
    );
    // mov dword [rdi], 0x01020304 = c7 07 04 03 02 01
    let d = dec(&[0xc7, 0x07, 4, 3, 2, 1]).unwrap();
    assert_eq!(
        (d.length, d.kind),
        (
            6,
            MmioKind::Write {
                value: 0x0102_0304,
                size: 4
            }
        )
    );
    // mov word [rdi], 0xbeef = 66 c7 07 ef be
    let w = dec(&[0x66, 0xc7, 0x07, 0xef, 0xbe]).unwrap();
    assert_eq!(
        (w.length, w.kind),
        (
            5,
            MmioKind::Write {
                value: 0xbeef,
                size: 2
            }
        )
    );
    // mov qword [rdi], -1 = 48 c7 07 ff ff ff ff (sign-extended)
    let q = dec(&[0x48, 0xc7, 0x07, 0xff, 0xff, 0xff, 0xff]).unwrap();
    assert_eq!(
        (q.length, q.kind),
        (
            7,
            MmioKind::Write {
                value: u64::MAX,
                size: 8
            }
        )
    );
}

#[test]
fn movzx_loads() {
    // movzx eax, byte [rdi] = 0f b6 07
    let a = dec(&[0x0f, 0xb6, 0x07]).unwrap();
    assert_eq!(a.length, 3);
    assert_eq!(a.kind.apply_read(u64::MAX, 0x1ff), 0xff);
    // movzx eax, word [rdi] = 0f b7 07
    let b = dec(&[0x0f, 0xb7, 0x07]).unwrap();
    assert_eq!(b.kind.apply_read(u64::MAX, 0x1_2345), 0x2345);
    // movzx rax, word [rdi] = 48 0f b7 07
    let c = dec(&[0x48, 0x0f, 0xb7, 0x07]).unwrap();
    assert_eq!(c.length, 4);
    assert!(matches!(
        c.kind,
        MmioKind::Read {
            size: 2,
            dest_size: 8,
            zero_extend: true,
            ..
        }
    ));
    // movzx ax, byte [rdi] = 66 0f b6 07: 16-bit destination keeps the upper bits
    let d = dec(&[0x66, 0x0f, 0xb6, 0x07]).unwrap();
    assert_eq!(
        d.kind.apply_read(0xffff_ffff_ffff_0000, 0x41),
        0xffff_ffff_ffff_0041
    );
}

#[test]
fn segment_prefix_is_skipped() {
    // mov eax, gs:[rdi] = 65 8b 07
    assert_eq!(dec(&[0x65, 0x8b, 0x07]).unwrap().length, 3);
}

#[test]
fn rejections() {
    assert_eq!(dec(&[0x8b]), Err(DecodeError::Truncated));
    assert_eq!(dec(&[0x89, 0x87, 0x78]), Err(DecodeError::Truncated));
    assert_eq!(dec(&[0x89, 0xc1]), Err(DecodeError::NotMemoryOperand));
    assert_eq!(
        dec(&[0x0f, 0xbe, 0x07]),
        Err(DecodeError::Unsupported(0xbe))
    );
    assert_eq!(dec(&[0xf3, 0xa5]), Err(DecodeError::Unsupported(0xf3)));
    assert_eq!(
        dec(&[0x67, 0x89, 0x07]),
        Err(DecodeError::Unsupported(0x67))
    );
    assert_eq!(
        dec(&[0xa1, 0, 0, 0, 0, 0, 0, 0, 0]),
        Err(DecodeError::Unsupported(0xa1))
    );
    assert_eq!(dec(&[0x8a, 0x27]), Err(DecodeError::HighByteDestination));
    // C6 with a non-zero /r extension is not mov
    assert_eq!(
        dec(&[0xc6, 0x0f, 0x01]),
        Err(DecodeError::Unsupported(0xc6))
    );
}
