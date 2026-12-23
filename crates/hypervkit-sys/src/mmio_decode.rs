//! A bounded decoder for the integer `mov`, `movzx` and `movsx` forms through which a 16-, 32- or 64-bit guest touches a
//! memory-mapped device register (IOAPIC, LAPIC, HPET, AHCI, `NVMe` windows, virtio-mmio).
//!
//! Pure and safe: it reads the instruction bytes of a memory-access exit and says what the access is (direction,
//! sizes, register, immediate, address size, instruction length). It reads no memory and no register file, never
//! computes an address (the exit already carries the guest-physical one) and never guesses: anything outside the forms
//! below is a [`Refusal`] that names the reason. It reads each byte at most once, looks at no more than 15 bytes (the
//! x86 instruction length limit) and never panics.
//!
//! This is a second, wider decoder next to [`crate::mmio`], which stays what the monitor uses today. The differences:
//! the mode is explicit and three-valued ([`CodeMode`], so a 16-bit code segment is modelled), `0x67` is honoured in
//! every mode, `movsx`, `movsxd` and the high-byte registers as a load destination are decoded, and a segment override is
//! reported instead of dropped.
//!
//! # Handled
//!
//! | Opcode | Form | [`Direction`] |
//! |---|---|---|
//! | `88 /r`, `89 /r` | `mov r/m8, r8`, `mov r/m16\|32\|64, r` | store |
//! | `8A /r`, `8B /r` | `mov r8, r/m8`, `mov r, r/m16\|32\|64` | load |
//! | `A0`, `A1` | `mov AL\|AX\|EAX\|RAX, moffs` | load |
//! | `A2`, `A3` | `mov moffs, AL\|AX\|EAX\|RAX` | store |
//! | `C6 /0 ib`, `C7 /0 iz` | `mov r/m, imm` (`imm32` sign-extended to 64 bits) | store |
//! | `0F B6`, `0F B7` | `movzx r, r/m8`, `movzx r, r/m16` | load, [`Extend::Zero`] |
//! | `0F BE`, `0F BF` | `movsx r, r/m8`, `movsx r, r/m16` | load, [`Extend::Sign`] |
//! | `63 /r` with `REX.W` (64-bit mode) | `movsxd r64, r/m32` | load, [`Extend::Sign`] |
//!
//! Prefixes: `0x66` (operand size), `0x67` (address size), the six segment overrides (the last one is reported), and in
//! 64-bit mode one `REX` directly before the opcode. `ModRM` with `SIB`, `disp8`, `disp32`, `disp16` and RIP-relative
//! addressing are decoded for their length; 16-bit addressing (no `SIB`) is used when the effective address size is 2.
//!
//! # Refused, each with its own [`Refusal`]
//!
//! `lock` (`F0`), `rep`/`repne` (`F2`, `F3`) on any handled form, every string instruction (`A4-A7`, `AA-AF`, `6C-6F`:
//! `rep movs` against device memory needs the count, the direction flag and a translation per element, none of which is
//! in the exit), the three-byte escapes `0F 38` and `0F 3A`, `mov` to or from a segment register, a register-direct
//! `ModRM` (no memory operand), `C6`/`C7` with a nonzero `reg` field, a `REX` that is not directly before the opcode,
//! `movsxd` without `REX.W`, `VEX`/`EVEX`, SSE/AVX moves, `xchg`, `cmpxchg`, read-modify-write ALU forms, and a prefix
//! run that pushes the instruction past 15 bytes. In 32- and 16-bit code `0x40-0x4F` is `inc`/`dec`, so it is an
//! unsupported opcode, not a prefix.
//!
//! # Sources
//!
//! The Intel SDM was not served to this work: no `sdm` tool was in the tool list (2026-12-20), and `primarysource`'s `rfc_*`
//! tools do not carry it. **Every encoding detail below is from memory and unconfirmed** against the SDM sections the
//! earlier work identified (`sdm§vol2.2.1.5` for the 16/32-bit `ModRM` and `SIB` tables, `sdm§vol2.2.1.3` for the
//! prefixes and `REX`, `sdm§vol3.30.2.5` for the instruction bytes of an EPT exit): operand-size and address-size
//! toggling by `0x66`/`0x67`, `REX.W` overriding `0x66`, the high-byte registers `AH`-`BH` only when no `REX` is present,
//! the `moffs` width equal to the address size, and the 15-byte limit. The exit layout itself is read from
//! `WinHvPlatformDefs.h` (`crate::MemoryAccess`). The tests check this decoder against hand-assembled bytes, which
//! proves consistency with the author's memory and nothing more.

use crate::mmio::Regs;

/// The longest x86 instruction, in bytes (from memory, unconfirmed).
pub const MAX_INSN_LEN: usize = 15;

/// The code size the bytes are decoded in. The same bytes mean different things in each, so the caller, which knows the
/// guest's `CS` attributes, `CR0.PE` and `EFER.LMA`, must say which.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CodeMode {
    /// Real mode, virtual-8086 mode, or a 16-bit code segment (`CS.D` clear): operands and addresses default to 16 bits.
    Bits16,
    /// A 32-bit code segment (`CS.D` set, protected or compatibility mode): operands and addresses default to 32 bits.
    Bits32,
    /// 64-bit mode (`CS.L` set with `EFER.LMA`): operands default to 32 bits, addresses to 64, `REX` is a prefix.
    Bits64,
}

/// Which way the data goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    /// The device is read and a register is written.
    Load,
    /// A register or an immediate is written to the device.
    Store,
}

/// How a load fills a destination register wider than the loaded value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Extend {
    /// The loaded value is as wide as the register (`mov`), or the instruction is a store.
    None,
    /// `movzx`.
    Zero,
    /// `movsx` and `movsxd`.
    Sign,
}

/// A segment override prefix.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Segment {
    /// `0x26`.
    Es,
    /// `0x2E`.
    Cs,
    /// `0x36`.
    Ss,
    /// `0x3E`.
    Ds,
    /// `0x64`.
    Fs,
    /// `0x65`.
    Gs,
}

/// A general-purpose register operand.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Gpr {
    /// Encoding number 0-15 (0 `RAX`, 1 `RCX`, 2 `RDX`, 3 `RBX`, 4 `RSP`, 5 `RBP`, 6 `RSI`, 7 `RDI`, 8-15 `R8`-`R15`).
    /// For a high-byte register this is the number of the full register (`AH` is 0, `BH` is 3).
    pub id: u8,
    /// The operand is `AH`, `CH`, `DH` or `BH`: bits 8-15 of register `id`. Only a 1-byte operand with no `REX` prefix.
    pub high_byte: bool,
}

/// Why the decoder declined. A refusal is a statement about the bytes, never a guess about the guest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// The bytes end inside the instruction.
    Truncated,
    /// The instruction would be longer than [`MAX_INSN_LEN`] bytes.
    TooLong,
    /// A `lock` prefix (`F0`).
    Lock,
    /// A `rep`, `repe` or `repne` prefix (`F3`, `F2`) in front of a form that is handled without one.
    RepPrefix,
    /// A string instruction (`movs`, `cmps`, `stos`, `lods`, `scas`, `ins`, `outs`); the byte is the opcode.
    StringOperation(u8),
    /// An opcode byte outside the handled set (also `0x40-0x4F` outside 64-bit mode, which is `inc`/`dec`).
    Opcode(u8),
    /// An opcode `0F xx` outside the handled set; the byte is `xx`.
    TwoByteOpcode(u8),
    /// The three-byte escapes `0F 38` and `0F 3A`; the byte is the third escape byte (`0x38` or `0x3A`).
    ThreeByteOpcode(u8),
    /// `8C` or `8E`: a move to or from a segment register.
    SegmentRegisterMove(u8),
    /// The `ModRM` byte names a register, so the instruction has no memory operand.
    RegisterOperand,
    /// `C6` or `C7` whose `reg` field is not 0.
    OpcodeExtension {
        /// The opcode byte.
        opcode: u8,
        /// The `reg` field of its `ModRM`.
        extension: u8,
    },
    /// A `REX` prefix followed by another prefix or `REX` (the processor ignores such a `REX`; refused, not guessed).
    RexNotAdjacent,
    /// `63` in 64-bit mode without `REX.W` (a 32-bit `movsxd`, which no driver emits).
    MovsxdWithoutRexW,
}

impl core::fmt::Display for Refusal {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match *self {
            Self::Truncated => write!(f, "the instruction bytes end inside the instruction"),
            Self::TooLong => write!(f, "the instruction would exceed {MAX_INSN_LEN} bytes"),
            Self::Lock => write!(f, "lock prefix"),
            Self::RepPrefix => write!(f, "rep/repne prefix on a non-string instruction"),
            Self::StringOperation(op) => write!(f, "string instruction {op:#04x}"),
            Self::Opcode(op) => write!(f, "opcode {op:#04x} is not a handled mov"),
            Self::TwoByteOpcode(op) => write!(f, "opcode 0f {op:02x} is not a handled mov"),
            Self::ThreeByteOpcode(op) => write!(f, "three-byte opcode 0f {op:02x}"),
            Self::SegmentRegisterMove(op) => {
                write!(f, "move to or from a segment register ({op:#04x})")
            }
            Self::RegisterOperand => write!(f, "register operand, no memory access"),
            Self::OpcodeExtension { opcode, extension } => {
                write!(f, "opcode {opcode:#04x} /{extension} is not a mov")
            }
            Self::RexNotAdjacent => write!(f, "REX prefix not directly before the opcode"),
            Self::MovsxdWithoutRexW => write!(f, "movsxd without REX.W"),
        }
    }
}

impl std::error::Error for Refusal {}

/// A decoded memory access of one instruction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MmioInsn {
    /// The instruction length in bytes, to be added to the instruction pointer once the access is complete.
    pub len: u8,
    /// Load or store.
    pub direction: Direction,
    /// Bytes transferred to or from the device: 1, 2, 4 or 8.
    pub access_size: u8,
    /// The width in bytes of the register operand (the destination of a load, the source of a store): 1, 2, 4 or 8. For
    /// a store of an immediate it equals `access_size`.
    pub reg_size: u8,
    /// How a load fills the register when `access_size < reg_size`.
    pub extend: Extend,
    /// The register operand; `None` for a store of an immediate.
    pub reg: Option<Gpr>,
    /// The immediate of a store, masked to `access_size` bytes (an 8-byte store sign-extends its `imm32`).
    pub imm: Option<u64>,
    /// The effective address size in bytes: 2, 4 or 8. It decides the `ModRM` form and the `moffs` width.
    pub addr_size: u8,
    /// The address is a `moffs` (`A0-A3`), not a `ModRM` operand.
    pub moffs: bool,
    /// The address is RIP-relative (`mod 0 rm 5` in 64-bit mode). The exit's guest-physical address already accounts for it.
    pub rip_relative: bool,
    /// The last segment override prefix, if any.
    pub segment: Option<Segment>,
}

struct Cursor<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl Cursor<'_> {
    fn next(&mut self) -> Result<u8, Refusal> {
        if self.at >= MAX_INSN_LEN {
            return Err(Refusal::TooLong);
        }
        let b = *self.bytes.get(self.at).ok_or(Refusal::Truncated)?;
        self.at += 1;
        Ok(b)
    }

    fn skip(&mut self, n: usize) -> Result<(), Refusal> {
        if self.at + n > MAX_INSN_LEN {
            return Err(Refusal::TooLong);
        }
        if self.at + n > self.bytes.len() {
            return Err(Refusal::Truncated);
        }
        self.at += n;
        Ok(())
    }

    fn imm(&mut self, n: usize) -> Result<u64, Refusal> {
        let start = self.at;
        self.skip(n)?;
        let mut v = 0u64;
        for (i, b) in self.bytes[start..self.at].iter().enumerate() {
            v |= u64::from(*b) << (8 * i);
        }
        Ok(v)
    }
}

fn mask(size: u8) -> u64 {
    if size >= 8 {
        u64::MAX
    } else {
        (1u64 << (u32::from(size) * 8)) - 1
    }
}

/// The result of reading a `ModRM` operand: its `reg` field (3 bits, no `REX`) and whether it was RIP-relative.
struct ModRm {
    reg: u8,
    rip_relative: bool,
}

fn modrm(cur: &mut Cursor<'_>, addr_size: u8, mode: CodeMode) -> Result<ModRm, Refusal> {
    let m = cur.next()?;
    let md = m >> 6;
    let reg = (m >> 3) & 7;
    let rm = m & 7;
    if md == 3 {
        return Err(Refusal::RegisterOperand);
    }
    if addr_size == 2 {
        let disp = match md {
            1 => 1,
            2 => 2,
            _ if rm == 6 => 2,
            _ => 0,
        };
        cur.skip(disp)?;
        return Ok(ModRm {
            reg,
            rip_relative: false,
        });
    }
    let mut disp = match md {
        1 => 1,
        2 => 4,
        _ => 0,
    };
    let mut rip_relative = false;
    if rm == 4 {
        let sib = cur.next()?;
        if md == 0 && sib & 7 == 5 {
            disp = 4;
        }
    } else if md == 0 && rm == 5 {
        disp = 4;
        rip_relative = mode == CodeMode::Bits64;
    }
    cur.skip(disp)?;
    Ok(ModRm { reg, rip_relative })
}

fn is_string_opcode(b: u8) -> bool {
    matches!(b, 0x6c..=0x6f | 0xa4..=0xa7 | 0xaa..=0xaf)
}

impl MmioInsn {
    /// Decodes one instruction from the start of `bytes` as code of the given `mode`. Bytes after the instruction are
    /// ignored (an exit carries up to 16 bytes, whatever the instruction length). Total and bounded: at most
    /// [`MAX_INSN_LEN`] bytes are read.
    ///
    /// # Errors
    ///
    /// A [`Refusal`] naming why the bytes are not one of the handled forms.
    #[allow(clippy::too_many_lines)]
    pub fn decode(bytes: &[u8], mode: CodeMode) -> Result<Self, Refusal> {
        let mut cur = Cursor { bytes, at: 0 };
        let mut opsize_prefix = false;
        let mut addrsize_prefix = false;
        let mut lock = false;
        let mut rep = false;
        let mut segment = None;
        let mut b = cur.next()?;
        loop {
            match b {
                0x66 => opsize_prefix = true,
                0x67 => addrsize_prefix = true,
                0xf0 => lock = true,
                0xf2 | 0xf3 => rep = true,
                0x26 => segment = Some(Segment::Es),
                0x2e => segment = Some(Segment::Cs),
                0x36 => segment = Some(Segment::Ss),
                0x3e => segment = Some(Segment::Ds),
                0x64 => segment = Some(Segment::Fs),
                0x65 => segment = Some(Segment::Gs),
                _ => break,
            }
            b = cur.next()?;
        }
        let mut rex = None;
        if mode == CodeMode::Bits64 && (0x40..=0x4f).contains(&b) {
            rex = Some(b);
            b = cur.next()?;
            if matches!(
                b,
                0x40..=0x4f
                    | 0x66
                    | 0x67
                    | 0xf0
                    | 0xf2
                    | 0xf3
                    | 0x26
                    | 0x2e
                    | 0x36
                    | 0x3e
                    | 0x64
                    | 0x65
            ) {
                return Err(Refusal::RexNotAdjacent);
            }
        }
        let rex_w = rex.is_some_and(|r| r & 8 != 0);
        let rex_r = if rex.is_some_and(|r| r & 4 != 0) {
            8
        } else {
            0
        };
        let opsize: u8 = match mode {
            _ if rex_w => 8,
            CodeMode::Bits16 => {
                if opsize_prefix {
                    4
                } else {
                    2
                }
            }
            CodeMode::Bits32 | CodeMode::Bits64 => {
                if opsize_prefix {
                    2
                } else {
                    4
                }
            }
        };
        let addr_size: u8 = match (mode, addrsize_prefix) {
            (CodeMode::Bits16, false) | (CodeMode::Bits32, true) => 2,
            (CodeMode::Bits16 | CodeMode::Bits64, true) | (CodeMode::Bits32, false) => 4,
            (CodeMode::Bits64, false) => 8,
        };

        if is_string_opcode(b) {
            return Err(Refusal::StringOperation(b));
        }
        if lock {
            return Err(Refusal::Lock);
        }
        if rep {
            return Err(Refusal::RepPrefix);
        }

        let gpr = |field: u8, size: u8| -> Gpr {
            let id = field | rex_r;
            if size == 1 && rex.is_none() && (4..8).contains(&id) {
                Gpr {
                    id: id - 4,
                    high_byte: true,
                }
            } else {
                Gpr {
                    id,
                    high_byte: false,
                }
            }
        };
        let finish = |cur: &Cursor<'_>,
                      direction,
                      access_size,
                      reg_size,
                      extend,
                      reg,
                      imm,
                      moffs,
                      rip_relative|
         -> Result<Self, Refusal> {
            Ok(Self {
                len: u8::try_from(cur.at).map_err(|_| Refusal::TooLong)?,
                direction,
                access_size,
                reg_size,
                extend,
                reg,
                imm,
                addr_size,
                moffs,
                rip_relative,
                segment,
            })
        };

        match b {
            0x88..=0x8b => {
                let size = if b & 1 == 0 { 1 } else { opsize };
                let m = modrm(&mut cur, addr_size, mode)?;
                let direction = if b < 0x8a {
                    Direction::Store
                } else {
                    Direction::Load
                };
                finish(
                    &cur,
                    direction,
                    size,
                    size,
                    Extend::None,
                    Some(gpr(m.reg, size)),
                    None,
                    false,
                    m.rip_relative,
                )
            }
            0x8c | 0x8e => Err(Refusal::SegmentRegisterMove(b)),
            0xa0..=0xa3 => {
                cur.skip(usize::from(addr_size))?;
                let size = if b & 1 == 0 { 1 } else { opsize };
                let direction = if b < 0xa2 {
                    Direction::Load
                } else {
                    Direction::Store
                };
                finish(
                    &cur,
                    direction,
                    size,
                    size,
                    Extend::None,
                    Some(Gpr {
                        id: 0,
                        high_byte: false,
                    }),
                    None,
                    true,
                    false,
                )
            }
            0xc6 | 0xc7 => {
                let size = if b == 0xc6 { 1 } else { opsize };
                let m = modrm(&mut cur, addr_size, mode)?;
                if m.reg != 0 {
                    return Err(Refusal::OpcodeExtension {
                        opcode: b,
                        extension: m.reg,
                    });
                }
                let raw = cur.imm(usize::from(size.min(4)))?;
                let imm = if size == 8 && raw & 0x8000_0000 != 0 {
                    raw | 0xffff_ffff_0000_0000
                } else {
                    raw & mask(size)
                };
                finish(
                    &cur,
                    Direction::Store,
                    size,
                    size,
                    Extend::None,
                    None,
                    Some(imm),
                    false,
                    m.rip_relative,
                )
            }
            0x63 if mode == CodeMode::Bits64 => {
                if !rex_w {
                    return Err(Refusal::MovsxdWithoutRexW);
                }
                let m = modrm(&mut cur, addr_size, mode)?;
                finish(
                    &cur,
                    Direction::Load,
                    4,
                    8,
                    Extend::Sign,
                    Some(gpr(m.reg, 8)),
                    None,
                    false,
                    m.rip_relative,
                )
            }
            0x0f => {
                let second = cur.next()?;
                let (access, extend) = match second {
                    0xb6 => (1, Extend::Zero),
                    0xb7 => (2, Extend::Zero),
                    0xbe => (1, Extend::Sign),
                    0xbf => (2, Extend::Sign),
                    0x38 | 0x3a => return Err(Refusal::ThreeByteOpcode(second)),
                    other => return Err(Refusal::TwoByteOpcode(other)),
                };
                let m = modrm(&mut cur, addr_size, mode)?;
                finish(
                    &cur,
                    Direction::Load,
                    access,
                    opsize,
                    extend,
                    Some(gpr(m.reg, opsize)),
                    None,
                    false,
                    m.rip_relative,
                )
            }
            other => Err(Refusal::Opcode(other)),
        }
    }

    /// For a store: the value written to the device, masked to `access_size` bytes. `None` for a load.
    #[must_use]
    pub fn store_value(&self, regs: &impl Regs) -> Option<u64> {
        if self.direction != Direction::Store {
            return None;
        }
        let value = match (self.imm, self.reg) {
            (Some(imm), _) => imm,
            (None, Some(reg)) => {
                let full = regs.reg(reg.id & 15);
                if reg.high_byte { full >> 8 } else { full }
            }
            (None, None) => return None,
        };
        Some(value & mask(self.access_size))
    }

    /// For a load: the new value of the destination register, given its `old` value and the value `loaded` from the
    /// device (only its low `access_size` bytes are used). A 4-byte destination clears the upper 32 bits, a 1- or
    /// 2-byte one keeps the bits above it, a high-byte one replaces bits 8-15 only. Returns `old` for a store.
    #[must_use]
    pub fn load_result(&self, old: u64, loaded: u64) -> u64 {
        if self.direction != Direction::Load {
            return old;
        }
        let mut v = loaded & mask(self.access_size);
        if self.extend == Extend::Sign && self.access_size < self.reg_size {
            let bits = u32::from(self.access_size) * 8;
            if (v >> (bits - 1)) & 1 == 1 {
                v |= !mask(self.access_size);
            }
        }
        v &= mask(self.reg_size);
        let high = self.reg.is_some_and(|r| r.high_byte);
        match self.reg_size {
            8 | 4 => v,
            _ if high => (old & !0xff00) | ((v & 0xff) << 8),
            size => (old & !mask(size)) | v,
        }
    }
}

/// The string instructions [`StringInsn`] decodes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StringOp {
    /// `A4`, `A5`: `movs`, a copy from `DS:rSI` (or the override segment) to `ES:rDI`.
    Movs,
    /// `AA`, `AB`: `stos`, a store of `AL`/`AX`/`EAX`/`RAX` to `ES:rDI`.
    Stos,
}

/// A `movs` or `stos` with its prefixes: what a string-MMIO emulation needs from the bytes. Additive: [`MmioInsn::decode`]
/// still refuses every string opcode.
///
/// Every encoding fact is from memory and **unconfirmed** (no Intel SDM tool was available): `A4`/`AA` are byte forms,
/// `A5`/`AB` take the operand size (`0x66`, `REX.W`), `F2` and `F3` both mean "repeat" for `movs` and `stos` (neither
/// reads `ZF`; the `F2` form is treated as `rep`), and `0x67` selects the address size.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StringInsn {
    /// Which instruction.
    pub op: StringOp,
    /// The element size in bytes: 1, 2, 4 or 8.
    pub elem_size: u8,
    /// An `F2` or `F3` prefix: `RCX` elements, not one.
    pub rep: bool,
    /// The address size in bytes: 2, 4 or 8 (`rCX`, `rSI` and `rDI` are used at this width).
    pub addr_size: u8,
    /// The last segment override prefix, if any.
    pub segment: Option<Segment>,
    /// The instruction length in bytes.
    pub len: u8,
}

impl StringInsn {
    /// Decodes a `movs` or `stos` from the start of `bytes` as code of `mode`. Bounded at [`MAX_INSN_LEN`] bytes.
    ///
    /// # Errors
    ///
    /// [`Refusal::StringOperation`] for any other string opcode (`cmps`, `lods`, `scas`, `ins`, `outs`),
    /// [`Refusal::Opcode`] for a byte that is not a string opcode, [`Refusal::Lock`] for a `lock` prefix, and the
    /// byte-level refusals of [`MmioInsn::decode`].
    pub fn decode(bytes: &[u8], mode: CodeMode) -> Result<Self, Refusal> {
        let mut cur = Cursor { bytes, at: 0 };
        let (mut opsize_prefix, mut addrsize_prefix, mut lock, mut rep) =
            (false, false, false, false);
        let mut segment = None;
        let mut b = cur.next()?;
        loop {
            match b {
                0x66 => opsize_prefix = true,
                0x67 => addrsize_prefix = true,
                0xf0 => lock = true,
                0xf2 | 0xf3 => rep = true,
                0x26 => segment = Some(Segment::Es),
                0x2e => segment = Some(Segment::Cs),
                0x36 => segment = Some(Segment::Ss),
                0x3e => segment = Some(Segment::Ds),
                0x64 => segment = Some(Segment::Fs),
                0x65 => segment = Some(Segment::Gs),
                _ => break,
            }
            b = cur.next()?;
        }
        let mut rex_w = false;
        if mode == CodeMode::Bits64 && (0x40..=0x4f).contains(&b) {
            rex_w = b & 8 != 0;
            b = cur.next()?;
            if matches!(
                b,
                0x40..=0x4f
                    | 0x66
                    | 0x67
                    | 0xf0
                    | 0xf2
                    | 0xf3
                    | 0x26
                    | 0x2e
                    | 0x36
                    | 0x3e
                    | 0x64
                    | 0x65
            ) {
                return Err(Refusal::RexNotAdjacent);
            }
        }
        let op = match b {
            0xa4 | 0xa5 => StringOp::Movs,
            0xaa | 0xab => StringOp::Stos,
            _ if is_string_opcode(b) => return Err(Refusal::StringOperation(b)),
            _ => return Err(Refusal::Opcode(b)),
        };
        if lock {
            return Err(Refusal::Lock);
        }
        let opsize: u8 = match mode {
            _ if rex_w => 8,
            CodeMode::Bits16 => {
                if opsize_prefix {
                    4
                } else {
                    2
                }
            }
            CodeMode::Bits32 | CodeMode::Bits64 => {
                if opsize_prefix {
                    2
                } else {
                    4
                }
            }
        };
        let addr_size: u8 = match (mode, addrsize_prefix) {
            (CodeMode::Bits16, false) | (CodeMode::Bits32, true) => 2,
            (CodeMode::Bits16 | CodeMode::Bits64, true) | (CodeMode::Bits32, false) => 4,
            (CodeMode::Bits64, false) => 8,
        };
        Ok(Self {
            op,
            elem_size: if b & 1 == 0 { 1 } else { opsize },
            rep,
            addr_size,
            segment,
            len: u8::try_from(cur.at).map_err(|_| Refusal::TooLong)?,
        })
    }
}

#[cfg(test)]
mod tests;
