//! Seeded hostile-input tests for the MMIO instruction decoder: the bytes come from a guest-controlled instruction
//! stream, so `decode` must return an error or a sane operation for every input, and never panic or loop.
//!
//! No third-party dependencies: a xorshift generator with fixed seeds, and bounded iteration counts. Nothing here
//! touches the hypervisor platform.
#![allow(clippy::cast_possible_truncation, clippy::missing_panics_doc)]
#![allow(clippy::doc_markdown, clippy::similar_names)]

use hypervkit_whv::mmio::{DecodeError, MmioKind, MmioOp, Regs, decode};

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
}

/// Registers that answer anything, for any index (including ones a well-behaved decoder never asks for).
struct AnyRegs(u64);

impl Regs for AnyRegs {
    fn reg(&self, index: u8) -> u64 {
        self.0 ^ u64::from(index).wrapping_mul(0x0101_0101_0101_0101)
    }
}

fn check(bytes: &[u8], r: Result<MmioOp, DecodeError>) {
    match r {
        Ok(op) => {
            assert!(
                usize::from(op.length) >= 1 && usize::from(op.length) <= bytes.len(),
                "{bytes:02x?} -> length {}",
                op.length
            );
            match op.kind {
                MmioKind::Read {
                    dest_reg,
                    size,
                    dest_size,
                    zero_extend,
                } => {
                    assert!(dest_reg < 16);
                    assert!(matches!(size, 1 | 2 | 4 | 8) && matches!(dest_size, 1 | 2 | 4 | 8));
                    assert!(dest_size >= size);
                    // Whatever the register held and the device answered, applying it is total.
                    for (old, loaded) in
                        [(0u64, u64::MAX), (u64::MAX, 0), (0x1234, 0xffff_ffff_ffff)]
                    {
                        let v = op.kind.apply_read(old, loaded);
                        if zero_extend {
                            assert_eq!(v >> (8 * u32::from(size.min(7))) >> 8, 0);
                        }
                    }
                }
                MmioKind::Write { value, size } => {
                    assert!(matches!(size, 1 | 2 | 4 | 8));
                    if size < 8 {
                        assert!(value < 1 << (8 * u32::from(size)));
                    }
                }
            }
        }
        Err(
            DecodeError::Truncated
            | DecodeError::Unsupported(_)
            | DecodeError::NotMemoryOperand
            | DecodeError::HighByteDestination,
        ) => {}
    }
}

#[test]
fn random_instruction_bytes_never_panic() {
    let mut rng = Rng::new(0x1de_c0de);
    let regs: [u64; 16] = std::array::from_fn(|_| rng.next());
    for _ in 0..200_000 {
        let n = rng.below(20) as usize;
        let mut b: Vec<u8> = (0..n).map(|_| rng.byte()).collect();
        // Steer into the handled opcodes, prefixes and REX so the deeper paths run.
        if !b.is_empty() && rng.below(3) != 0 {
            let at = rng.below(b.len().min(4) as u64) as usize;
            b[at] = [
                0x88, 0x89, 0x8a, 0x8b, 0xc6, 0xc7, 0x0f, 0x66, 0x48, 0x44, 0x40, 0x2e,
            ][rng.below(12) as usize];
            if b[at] == 0x0f && at + 1 < b.len() {
                b[at + 1] = [0xb6, 0xb7, 0xbe][rng.below(3) as usize];
            }
        }
        check(&b, decode(&b, &regs));
        check(&b, decode(&b, &AnyRegs(rng.next())));
    }
}

#[test]
fn every_short_prefix_of_every_opcode_form_is_total() {
    // All 3-byte inputs whose last byte is one of 16 sampled values: 1,048,576 decodes.
    let regs = [0x1122_3344_5566_7788u64; 16];
    let tails: [u8; 16] = [
        0x00, 0x04, 0x05, 0x24, 0x25, 0x40, 0x44, 0x80, 0x84, 0xc0, 0xc7, 0xff, 0x07, 0x45, 0x85,
        0x65,
    ];
    for a in 0..=255u8 {
        for b in 0..=255u8 {
            for c in tails {
                let bytes = [a, b, c];
                check(&bytes, decode(&bytes, &regs));
                check(&bytes[..2], decode(&bytes[..2], &regs));
            }
        }
        check(&[a], decode(&[a], &regs));
    }
    assert_eq!(decode(&[], &regs), Err(DecodeError::Truncated));
}

#[test]
fn long_prefix_chains_end_in_an_error_not_a_loop_or_a_wrapped_length() {
    let regs = [0u64; 16];
    for n in [1usize, 10, 100, 250, 253, 254, 255, 256, 257, 1000, 100_000] {
        for prefix in [0x66u8, 0x2e, 0x65, 0x66 ^ 0x40] {
            // Only legal prefixes repeat; a REX in the chain ends it, which is itself a legal ending.
            let mut b = vec![prefix; n];
            b.extend([0x89, 0x07]);
            let r = decode(&b, &regs);
            check(&b, r);
            if matches!(prefix, 0x66 | 0x2e | 0x65) {
                match r {
                    Ok(op) => assert_eq!(usize::from(op.length), n + 2),
                    Err(_) => assert!(n + 2 > 255 || r == Err(DecodeError::Unsupported(0))),
                }
            }
        }
        // A prefix chain that never ends.
        let b = vec![0x66u8; n];
        assert_eq!(decode(&b, &regs), Err(DecodeError::Truncated));
    }
}

#[test]
fn truncating_every_handled_instruction_at_every_byte_is_an_error() {
    let regs = [0xaau64; 16];
    let forms: [&[u8]; 9] = [
        &[0x89, 0x07],
        &[0x48, 0x89, 0x4f, 0x10],
        &[0x66, 0x89, 0x84, 0x91, 0x00, 0x10, 0x00, 0x00],
        &[0x8b, 0x05, 0x10, 0x00, 0x00, 0x00],
        &[0xc7, 0x07, 0x78, 0x56, 0x34, 0x12],
        &[
            0x48, 0xc7, 0x87, 0x00, 0x01, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff,
        ],
        &[0xc6, 0x04, 0x25, 0x00, 0x00, 0x00, 0x00, 0x7f],
        &[0x0f, 0xb6, 0x07],
        &[0x66, 0x0f, 0xb7, 0x84, 0x24, 0x80, 0x00, 0x00, 0x00],
    ];
    for form in forms {
        assert!(decode(form, &regs).is_ok(), "{form:02x?}");
        for cut in 0..form.len() {
            let r = decode(&form[..cut], &regs);
            assert_eq!(r, Err(DecodeError::Truncated), "{:02x?}", &form[..cut]);
        }
        // Trailing bytes after the instruction are not part of it.
        let mut longer = form.to_vec();
        longer.extend([0xff; 20]);
        assert_eq!(
            decode(&longer, &regs).unwrap().length as usize,
            decode(form, &regs).unwrap().length as usize
        );
    }
}

#[test]
fn register_files_of_any_content_and_apply_read_on_every_width() {
    let mut rng = Rng::new(77);
    for _ in 0..20_000 {
        let regs: [u64; 16] = std::array::from_fn(|_| rng.next());
        let b = [
            0x48 | (rng.byte() & 7),
            [0x88, 0x89][rng.below(2) as usize],
            rng.byte() & 0x3f,
        ];
        check(&b, decode(&b, &regs));
    }
    for size in [1u8, 2, 4, 8] {
        for dest_size in [1u8, 2, 4, 8] {
            for zero_extend in [false, true] {
                let k = MmioKind::Read {
                    dest_reg: 15,
                    size,
                    dest_size,
                    zero_extend,
                };
                let _ = k.apply_read(u64::MAX, u64::MAX);
                let _ = k.apply_read(0, u64::MAX);
            }
        }
    }
    // Sizes the decoder never produces must not make apply_read overflow a shift either.
    for size in [0u8, 3, 7, 9, 64, 255] {
        let k = MmioKind::Read {
            dest_reg: 0,
            size,
            dest_size: size,
            zero_extend: false,
        };
        let _ = k.apply_read(u64::MAX, u64::MAX);
        let w = MmioKind::Write { value: 1, size };
        assert_eq!(w.apply_read(5, 6), 5);
    }
}
