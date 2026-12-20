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

// ---- operating modes (hurd-plan R2). The expected bytes are hand-assembled from memory; unconfirmed. ----

fn d32(bytes: &[u8]) -> Result<MmioOp, DecodeError> {
    decode_in(DecodeMode::Protected32, bytes, &regs())
}

#[test]
fn default_mode_is_long64_and_decode_is_decode_in_long64() {
    assert_eq!(DecodeMode::default(), DecodeMode::Long64);
    for bytes in [
        &[0x89u8, 0x07][..],
        &[0x48, 0x89, 0x4f, 0x10],
        &[0x40, 0x88, 0x27],
        &[0x67, 0x89, 0x07],
        &[0xa1, 0, 0, 0, 0],
        &[],
    ] {
        assert_eq!(
            decode(bytes, &regs()),
            decode_in(DecodeMode::Long64, bytes, &regs())
        );
    }
}

#[test]
fn rex_range_is_inc_dec_in_protected32_and_refused() {
    for b in 0x40..=0x4fu8 {
        // inc/dec r32 alone, and in front of what would be a mov: never an MMIO access in 32-bit mode.
        assert_eq!(d32(&[b]), Err(DecodeError::Unsupported(b)));
        assert_eq!(d32(&[b, 0x89, 0x07]), Err(DecodeError::Unsupported(b)));
    }
    // The same bytes are a REX prefix in 64-bit mode.
    assert_eq!(dec(&[0x48, 0x89, 0x4f, 0x10]).unwrap().length, 4);
    // After a 0x66 the REX range is still not a prefix in 32-bit mode.
    assert_eq!(d32(&[0x66, 0x48]), Err(DecodeError::Unsupported(0x48)));
}

#[test]
fn protected32_basic_forms() {
    // mov [edi], eax
    let op = d32(&[0x89, 0x07]).unwrap();
    assert_eq!(op.length, 2);
    assert_eq!(
        op.kind,
        MmioKind::Write {
            value: 0x5566_7788,
            size: 4
        }
    );
    // mov [edi], ax = 66 89 07
    assert_eq!(
        d32(&[0x66, 0x89, 0x07]).unwrap().kind,
        MmioKind::Write {
            value: 0x7788,
            size: 2
        }
    );
    // mov ecx, [disp32] = 8b 0d 78 56 34 12 (absolute, not RIP-relative)
    let op = d32(&[0x8b, 0x0d, 0x78, 0x56, 0x34, 0x12]).unwrap();
    assert_eq!(op.length, 6);
    assert_eq!(
        op.kind,
        MmioKind::Read {
            dest_reg: 1,
            size: 4,
            dest_size: 4,
            zero_extend: true
        }
    );
    // mov byte [esp+eax], imm8 = c6 04 04 7f (SIB)
    assert_eq!(d32(&[0xc6, 0x04, 0x04, 0x7f]).unwrap().length, 4);
    // mov dword [ebx], imm32 = c7 03 78 56 34 12; with 66 the immediate is 16 bits.
    assert_eq!(
        d32(&[0xc7, 0x03, 0x78, 0x56, 0x34, 0x12]).unwrap().length,
        6
    );
    assert_eq!(
        d32(&[0x66, 0xc7, 0x03, 0x78, 0x56]).unwrap().kind,
        MmioKind::Write {
            value: 0x5678,
            size: 2
        }
    );
    // movzx eax, byte [esi] = 0f b6 06
    assert_eq!(d32(&[0x0f, 0xb6, 0x06]).unwrap().length, 3);
}

#[test]
fn protected32_high_byte_registers_are_always_legacy() {
    // mov [ebx], ah = 88 23 : reg field 4 is AH (no REX in this mode)
    assert_eq!(
        d32(&[0x88, 0x23]).unwrap().kind,
        MmioKind::Write {
            value: 0x77,
            size: 1
        }
    );
    // mov ah, [ebx] is refused as a read destination.
    assert_eq!(d32(&[0x8a, 0x23]), Err(DecodeError::HighByteDestination));
}

#[test]
fn address_size_prefix_selects_16_bit_addressing_in_protected32() {
    // mov [bx], eax = 67 89 07 (no SIB, no displacement)
    assert_eq!(d32(&[0x67, 0x89, 0x07]).unwrap().length, 3);
    // mov [disp16], eax = 67 89 06 34 12 (mod 0 rm 6)
    assert_eq!(d32(&[0x67, 0x89, 0x06, 0x34, 0x12]).unwrap().length, 5);
    // rm 4 is [si] with 16-bit addressing, not a SIB: 67 89 04 is complete at 3 bytes.
    assert_eq!(d32(&[0x67, 0x89, 0x04]).unwrap().length, 3);
    // mod 1 disp8, mod 2 disp16
    assert_eq!(d32(&[0x67, 0x89, 0x47, 0x10]).unwrap().length, 4);
    assert_eq!(d32(&[0x67, 0x89, 0x87, 0x10, 0x20]).unwrap().length, 5);
    // The same bytes without the prefix are 32-bit addressing with a SIB.
    assert_eq!(d32(&[0x89, 0x04, 0x24]).unwrap().length, 3);
    assert_eq!(d32(&[0x89, 0x06,]).unwrap().length, 2);
    // Cut short inside a 16-bit displacement.
    assert_eq!(d32(&[0x67, 0x89, 0x06, 0x34]), Err(DecodeError::Truncated));
    // Prefix order does not matter, and 66 + 67 combine.
    assert_eq!(
        d32(&[0x66, 0x67, 0x89, 0x07]).unwrap().kind,
        MmioKind::Write {
            value: 0x7788,
            size: 2
        }
    );
}

#[test]
fn moffs_forms_in_protected32() {
    // mov al, [moffs32] = a0 + 4
    let op = d32(&[0xa0, 1, 2, 3, 4]).unwrap();
    assert_eq!(op.length, 5);
    assert_eq!(
        op.kind,
        MmioKind::Read {
            dest_reg: 0,
            size: 1,
            dest_size: 1,
            zero_extend: false
        }
    );
    // mov eax, [moffs32] = a1 + 4 ; mov ax, [moffs32] = 66 a1 + 4
    assert_eq!(
        d32(&[0xa1, 1, 2, 3, 4]).unwrap().kind,
        MmioKind::Read {
            dest_reg: 0,
            size: 4,
            dest_size: 4,
            zero_extend: true
        }
    );
    assert_eq!(
        d32(&[0x66, 0xa1, 1, 2, 3, 4]).unwrap().kind,
        MmioKind::Read {
            dest_reg: 0,
            size: 2,
            dest_size: 2,
            zero_extend: false
        }
    );
    // mov [moffs32], al ; mov [moffs32], eax ; mov [moffs16], ax (66 67 a3 + 2)
    assert_eq!(
        d32(&[0xa2, 1, 2, 3, 4]).unwrap().kind,
        MmioKind::Write {
            value: 0x88,
            size: 1
        }
    );
    assert_eq!(
        d32(&[0xa3, 1, 2, 3, 4]).unwrap().kind,
        MmioKind::Write {
            value: 0x5566_7788,
            size: 4
        }
    );
    let op = d32(&[0x66, 0x67, 0xa3, 1, 2]).unwrap();
    assert_eq!(op.length, 5);
    assert_eq!(
        op.kind,
        MmioKind::Write {
            value: 0x7788,
            size: 2
        }
    );
    // 0x67 shortens the offset to 2 bytes.
    assert_eq!(d32(&[0x67, 0xa1, 1, 2]).unwrap().length, 4);
    // Truncated offsets.
    assert_eq!(d32(&[0xa1, 1, 2, 3]), Err(DecodeError::Truncated));
    assert_eq!(d32(&[0x67, 0xa1, 1]), Err(DecodeError::Truncated));
    // Still refused in 64-bit mode.
    assert_eq!(
        dec(&[0xa3, 1, 2, 3, 4, 5, 6, 7, 8]),
        Err(DecodeError::Unsupported(0xa3))
    );
}

#[test]
fn protected32_refuses_what_it_does_not_model() {
    // string moves, rep, lock, xchg, movsx, mov to segment register, register-direct, VEX-ish bytes
    for (bytes, err) in [
        (&[0xa4u8][..], DecodeError::Unsupported(0xa4)),
        (&[0xa5], DecodeError::Unsupported(0xa5)),
        (&[0xf3, 0xa5], DecodeError::Unsupported(0xf3)),
        (&[0xf2, 0xa4], DecodeError::Unsupported(0xf2)),
        (&[0xf0, 0x89, 0x07], DecodeError::Unsupported(0xf0)),
        (&[0x87, 0x07], DecodeError::Unsupported(0x87)),
        (&[0x0f, 0xbe, 0x07], DecodeError::Unsupported(0xbe)),
        (&[0x8e, 0x07], DecodeError::Unsupported(0x8e)),
        (&[0x89, 0xc1], DecodeError::NotMemoryOperand),
        (&[0xc4, 0x01], DecodeError::Unsupported(0xc4)),
        (&[0x63, 0x07], DecodeError::Unsupported(0x63)),
        (&[], DecodeError::Truncated),
        (&[0x66], DecodeError::Truncated),
        (&[0x67], DecodeError::Truncated),
    ] {
        assert_eq!(d32(bytes), Err(err), "{bytes:02x?}");
    }
}

#[test]
fn real16_refuses_everything() {
    assert_eq!(
        decode_in(DecodeMode::Real16, &[], &regs()),
        Err(DecodeError::Truncated)
    );
    for b in 0..=255u8 {
        assert_eq!(
            decode_in(DecodeMode::Real16, &[b, 0x07, 0, 0, 0, 0, 0, 0], &regs()),
            Err(DecodeError::Unsupported(b))
        );
    }
}

/// A small deterministic generator (xorshift64*), so the fuzz runs are reproducible.
fn next(state: &mut u64) -> u64 {
    *state ^= *state >> 12;
    *state ^= *state << 25;
    *state ^= *state >> 27;
    state.wrapping_mul(0x2545_f491_4f6c_dd1d)
}

#[test]
fn fuzz_random_bytes_in_every_mode_never_panic_and_keep_lengths_sane() {
    let regs = regs();
    let mut s = 0x9e37_79b9_7f4a_7c15u64;
    let interesting = [
        0x66u8, 0x67, 0x40, 0x48, 0x4f, 0x88, 0x89, 0x8a, 0x8b, 0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5,
        0xc6, 0xc7, 0x0f, 0xb6, 0xb7, 0xf3, 0x2e, 0x04, 0x05, 0x06,
    ];
    for _ in 0..100_000 {
        let n = (next(&mut s) % 24) as usize;
        let mut bytes: Vec<u8> = (0..n)
            .map(|_| {
                let r = next(&mut s);
                if r.trailing_zeros() >= 2 {
                    ((r >> 8) & 0xff) as u8
                } else {
                    interesting[(r >> 8) as usize % interesting.len()]
                }
            })
            .collect();
        for mode in [
            DecodeMode::Long64,
            DecodeMode::Protected32,
            DecodeMode::Real16,
        ] {
            if let Ok(op) = decode_in(mode, &bytes, &regs) {
                {
                    assert_ne!(mode, DecodeMode::Real16);
                    assert!(op.length >= 1 && usize::from(op.length) <= bytes.len());
                    let (MmioKind::Read { size, .. } | MmioKind::Write { size, .. }) = op.kind;
                    assert!(matches!(size, 1 | 2 | 4 | 8));
                    if mode == DecodeMode::Protected32 {
                        assert!(size <= 4, "{bytes:02x?}");
                    }
                    // The decoder reads only the bytes it reports: appending garbage changes nothing.
                    let mut longer = bytes.clone();
                    longer.extend([0xff; 8]);
                    assert_eq!(decode_in(mode, &longer, &regs), Ok(op));
                    // And every strict prefix is an error, never a different success.
                    let cut = usize::from(op.length) - 1;
                    assert!(decode_in(mode, &bytes[..cut], &regs).is_err());
                }
            }
        }
        bytes.clear();
    }
    // A long run of one prefix byte in each mode: linear work, a typed error or a length that fits.
    for mode in [DecodeMode::Long64, DecodeMode::Protected32] {
        for p in [0x66u8, 0x67, 0x2e, 0x40] {
            let b = vec![p; 100_000];
            let r = decode_in(mode, &b, &regs);
            assert!(r.is_err(), "{mode:?} {p:#x}");
        }
    }
}
