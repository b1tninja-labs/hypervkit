//! A small x86-64 decoder for the `mov` forms a Linux driver uses to touch a memory-mapped device register.
//!
//! Pure and safe: it reads instruction bytes (from a memory-access exit, see `MemoryAccess::instruction`) and a register
//! file, and says what the access was and how long the instruction is, so the caller can complete it and advance `Rip`.
//! It does not compute the address (the exit already carries the guest-physical address).
//!
//! # Handled
//!
//! - Legacy prefix `0x66` (operand size) and the segment overrides `0x26 0x2e 0x36 0x3e 0x64 0x65` (skipped); one `REX`
//!   prefix (`0x40-0x4f`) directly before the opcode.
//! - `88 /r` `mov r/m8, r8`, `89 /r` `mov r/m16|32|64, r`: [`MmioKind::Write`].
//! - `8A /r` `mov r8, r/m8`, `8B /r` `mov r16|32|64, r/m`: [`MmioKind::Read`].
//! - `C6 /0 ib` `mov r/m8, imm8`, `C7 /0 iz` `mov r/m16|32|64, imm` (imm32 sign-extended for 64-bit): write.
//! - `0F B6 /r` `movzx r, r/m8`, `0F B7 /r` `movzx r, r/m16`: read with zero extension.
//! - `ModRM` with SIB, `disp8`, `disp32`, and RIP-relative addressing: they only matter for the length.
//!
//! # NOT handled (each returns a [`DecodeError`])
//!
//! `movsx` / `movsxd` (`0F BE`, `0F BF`, `63`), the `moffs` forms (`A0-A3`), `mov` with a segment register, string
//! moves (`A4/A5`, `rep movs`), `xchg`, `cmpxchg`, any `lock`/`rep` prefix (`F0`, `F2`, `F3`), the address-size prefix
//! `0x67` (16/32-bit addressing changes the `ModRM` length), `VEX`/`EVEX`, SSE/AVX moves (`movups`, `movdqa`, `movnti`),
//! read-modify-write ALU forms (`add [mem], r`, `or [mem], imm`, `test`...), a register-direct `ModRM` (no memory operand,
//! so no exit), and the legacy high-byte registers `AH CH DH BH` as a **read** destination (a write source is handled).
//! Whether Linux's accessors stay inside the handled set is unconfirmed: `docs/virtio-transport-plan.md` U12.
//!
//! The encodings are the author's recollection of the Intel/AMD manuals and are not confirmed from a primary source
//! here; the tests check only this decoder's own arithmetic against hand-assembled bytes.

/// A register file: general-purpose registers by their x86 encoding number
/// (0 `RAX`, 1 `RCX`, 2 `RDX`, 3 `RBX`, 4 `RSP`, 5 `RBP`, 6 `RSI`, 7 `RDI`, 8-15 `R8`-`R15`).
pub trait Regs {
    /// The 64-bit value of general-purpose register `index` (0-15).
    fn reg(&self, index: u8) -> u64;
}

impl Regs for [u64; 16] {
    fn reg(&self, index: u8) -> u64 {
        self[usize::from(index & 15)]
    }
}

/// What the instruction does to the device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MmioKind {
    /// The instruction loads `size` bytes from the device into register `dest_reg`.
    Read {
        /// Destination register, x86 encoding number 0-15.
        dest_reg: u8,
        /// Bytes read from the device: 1, 2, 4 or 8.
        size: u8,
        /// The destination operand size in bytes (for `movzx` wider than `size`).
        dest_size: u8,
        /// True if the instruction clears every register bit above the loaded value (a 32- or 64-bit destination);
        /// false if the upper bits are preserved (an 8- or 16-bit destination). See [`MmioKind::apply_read`].
        zero_extend: bool,
    },
    /// The instruction stores the low `size` bytes of `value` to the device.
    Write {
        /// The value, already masked to `size` bytes.
        value: u64,
        /// Bytes written: 1, 2, 4 or 8.
        size: u8,
    },
}

impl MmioKind {
    /// For a read: the new value of the destination register, given its `old` value and the `loaded` device value.
    /// Returns `old` for a write.
    #[must_use]
    pub fn apply_read(&self, old: u64, loaded: u64) -> u64 {
        match *self {
            Self::Read {
                size,
                dest_size,
                zero_extend,
                ..
            } => {
                let loaded = loaded & mask(size);
                if zero_extend {
                    loaded
                } else {
                    (old & !mask(dest_size)) | loaded
                }
            }
            Self::Write { .. } => old,
        }
    }
}

/// A decoded access.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MmioOp {
    /// What it does.
    pub kind: MmioKind,
    /// Instruction length in bytes, to be added to `Rip` once the access is complete.
    pub length: u8,
}

/// Why [`decode`] gave up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecodeError {
    /// The bytes end inside the instruction.
    Truncated,
    /// An opcode or prefix outside the handled set (the first byte that was not understood).
    Unsupported(u8),
    /// The `ModRM` byte names a register, not memory.
    NotMemoryOperand,
    /// A legacy high-byte register (`AH`..`BH`) as a read destination.
    HighByteDestination,
}

fn mask(size: u8) -> u64 {
    if size >= 8 {
        u64::MAX
    } else {
        (1u64 << (u32::from(size) * 8)) - 1
    }
}

struct Cursor<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl Cursor<'_> {
    fn next(&mut self) -> Result<u8, DecodeError> {
        let b = *self.bytes.get(self.at).ok_or(DecodeError::Truncated)?;
        self.at += 1;
        Ok(b)
    }

    fn skip(&mut self, n: usize) -> Result<(), DecodeError> {
        if self.at + n > self.bytes.len() {
            return Err(DecodeError::Truncated);
        }
        self.at += n;
        Ok(())
    }

    fn imm(&mut self, n: usize) -> Result<u64, DecodeError> {
        let end = self.at + n;
        let slice = self.bytes.get(self.at..end).ok_or(DecodeError::Truncated)?;
        let mut v = 0u64;
        for (i, b) in slice.iter().enumerate() {
            v |= u64::from(*b) << (8 * i);
        }
        self.at = end;
        Ok(v)
    }
}

/// Reads `ModRM` (and SIB and displacement) and returns the `reg` field (REX.R applied); errors on a register operand.
fn modrm(cur: &mut Cursor<'_>, rex_r: u8) -> Result<(u8, u8), DecodeError> {
    let m = cur.next()?;
    let md = m >> 6;
    let reg = ((m >> 3) & 7) | rex_r;
    let rm = m & 7;
    if md == 3 {
        return Err(DecodeError::NotMemoryOperand);
    }
    let mut disp = match md {
        1 => 1,
        2 => 4,
        _ => 0,
    };
    if rm == 4 {
        let sib = cur.next()?;
        if md == 0 && sib & 7 == 5 {
            disp = 4;
        }
    } else if md == 0 && rm == 5 {
        disp = 4; // RIP-relative
    }
    cur.skip(disp)?;
    Ok((reg, m))
}

/// Decodes one instruction from `bytes` (the instruction bytes of a memory-access exit).
///
/// `regs` supplies the value of a source register for a write.
///
/// # Errors
///
/// [`DecodeError`] when the bytes are cut short or use a form outside the handled set (see the module docs).
pub fn decode(bytes: &[u8], regs: &impl Regs) -> Result<MmioOp, DecodeError> {
    let mut cur = Cursor { bytes, at: 0 };
    let mut opsize16 = false;
    let mut b = cur.next()?;
    loop {
        match b {
            0x66 => opsize16 = true,
            0x26 | 0x2e | 0x36 | 0x3e | 0x64 | 0x65 => {}
            _ => break,
        }
        b = cur.next()?;
    }
    let mut rex = 0u8;
    if (0x40..=0x4f).contains(&b) {
        rex = b;
        b = cur.next()?;
    }
    let rex_w = rex & 8 != 0;
    let op_size: u8 = if rex_w {
        8
    } else if opsize16 {
        2
    } else {
        4
    };
    let rex_r = if rex & 4 != 0 { 8 } else { 0 };
    let kind = decode_body(&mut cur, b, op_size, rex, rex_r, regs)?;
    Ok(MmioOp {
        kind,
        length: u8::try_from(cur.at).map_err(|_| DecodeError::Unsupported(0))?,
    })
}

/// The part after the prefixes: `b` is the opcode byte already read; `rex_r` is 8 if `REX.R` was set.
fn decode_body(
    cur: &mut Cursor<'_>,
    b: u8,
    op_size: u8,
    rex: u8,
    rex_r: u8,
    regs: &impl Regs,
) -> Result<MmioKind, DecodeError> {
    let reg_value = |reg: u8, size: u8| -> u64 {
        if size == 1 && rex == 0 && (4..8).contains(&reg) {
            (regs.reg(reg - 4) >> 8) & 0xff
        } else {
            regs.reg(reg) & mask(size)
        }
    };
    match b {
        0x88 | 0x89 => {
            let size = if b == 0x88 { 1 } else { op_size };
            let (reg, _) = modrm(cur, rex_r)?;
            Ok(MmioKind::Write {
                value: reg_value(reg, size),
                size,
            })
        }
        0x8a | 0x8b => {
            let size = if b == 0x8a { 1 } else { op_size };
            let (reg, _) = modrm(cur, rex_r)?;
            if size == 1 && rex == 0 && (4..8).contains(&reg) {
                return Err(DecodeError::HighByteDestination);
            }
            Ok(MmioKind::Read {
                dest_reg: reg,
                size,
                dest_size: size,
                zero_extend: size >= 4,
            })
        }
        0xc6 | 0xc7 => {
            let size = if b == 0xc6 { 1 } else { op_size };
            let (ext, _) = modrm(cur, 0)?;
            if ext != 0 {
                return Err(DecodeError::Unsupported(b));
            }
            let raw = cur.imm(usize::from(size.min(4)))?;
            let value = if size == 8 && raw & 0x8000_0000 != 0 {
                raw | 0xffff_ffff_0000_0000
            } else {
                raw
            };
            Ok(MmioKind::Write { value, size })
        }
        0x0f => {
            let second = cur.next()?;
            let size = match second {
                0xb6 => 1,
                0xb7 => 2,
                _ => return Err(DecodeError::Unsupported(second)),
            };
            let (reg, _) = modrm(cur, rex_r)?;
            Ok(MmioKind::Read {
                dest_reg: reg,
                size,
                dest_size: op_size,
                zero_extend: op_size >= 4,
            })
        }
        other => Err(DecodeError::Unsupported(other)),
    }
}

#[cfg(test)]
mod tests;
