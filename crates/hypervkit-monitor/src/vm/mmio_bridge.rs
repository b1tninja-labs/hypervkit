//! The bridge from a memory-access exit to the wide MMIO decoder, [`hypervkit_whv::mmio_decode`].
//!
//! `WHV_MEMORY_ACCESS_CONTEXT` carries the instruction bytes, the access type, the guest-physical address and the `CS` and
//! execution-state words, and nothing decoded (`hypervkit_whv::MemoryAccess`; `WinHvPlatformDefs.h:2927-2939`): the
//! hypervisor never hands over an operand size, a register number or an immediate. So the only question this module
//! answers about "did WHP decode it" is whether it handed over instruction bytes at all ([`BridgeError::NoInstructionBytes`]).
//!
//! The memory arm of `exits.rs` calls [`emulate`] for every memory-access exit, in every code size: [`code_mode`] reads `CS`
//! and `EFER.LMA`, so a 32- or 16-bit guest decodes as such (`A0-A3`, `0x67`, `movsx`, a high-byte destination, a segment
//! override).
//!
//! **There is no fallback to the old decoder, [`hypervkit_whv::mmio::decode`].** A fallback would be sound only for a refusal
//! of the new decoder that the old one can serve. A differential run (every `0x00-0xff` first and second byte with fifteen
//! third bytes and each prefix length, plus two million seeded strings, all as 64-bit code, 2026-12-20) found no input
//! that the old decoder serves and the new one refuses, except one that no processor produces: an instruction of more than
//! 15 bytes ([`hypervkit_whv::mmio_decode::Refusal::TooLong`]). Where both serve, they agree on direction, size, register,
//! value and length. Serving a 16-byte "instruction" would answer something that cannot have faulted, so the rule is: the new
//! decoder's refusal stands, it is counted by name ([`BridgeError::reason`], `RunReport::mmio_refusals`) and the run ends as
//! it did when the old decoder refused. The test `the_old_decoder_serves_nothing_the_bridge_refuses` in `exits/tests.rs`
//! repeats the differential on a bounded sample.
//!
//! It owns no device and no register file: [`emulate`] takes the registers it needs through [`Regs`] and the device
//! through [`MmioDevice`], and returns what to write back ([`Completion`]).

use hypervkit_whv::mmio::Regs;
use hypervkit_whv::mmio_decode::{CodeMode, Direction, MmioInsn, Refusal};
use hypervkit_whv::{AccessType, MemoryAccess};

/// `WHV_X64_SEGMENT_REGISTER.Attributes` bit 13 (`Long`), `WinHvPlatformDefs.h:925-946`.
const ATTR_LONG: u16 = 1 << 13;
/// `WHV_X64_SEGMENT_REGISTER.Attributes` bit 14 (`Default`, the `D/B` bit).
const ATTR_DEFAULT: u16 = 1 << 14;

/// Why an access was not emulated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BridgeError {
    /// The exit carried no instruction bytes.
    NoInstructionBytes,
    /// The exit reported more instruction bytes than its 16-byte buffer holds.
    CountOutOfRange(u8),
    /// An access type other than read or write (an execute fault, or a value the header does not name).
    NotReadOrWrite,
    /// The decoder refused the bytes.
    Refused(Refusal),
    /// The instruction loads but the exit says write, or the other way round: the bytes are not the faulting instruction.
    DirectionMismatch,
    /// The device did not claim a load of `size` bytes at `gpa`.
    NoDeviceForLoad { gpa: u64, size: u8 },
    /// The device did not claim a store of `size` bytes at `gpa`.
    NoDeviceForStore { gpa: u64, size: u8 },
    /// In 64-bit code the next instruction pointer would pass 2^64: no processor could have run that instruction.
    RipOverflow,
}

impl BridgeError {
    /// A short fixed name for the reason, the key of `RunReport::mmio_refusals`.
    pub(crate) fn reason(self) -> &'static str {
        match self {
            Self::NoInstructionBytes => "no instruction bytes",
            Self::CountOutOfRange(_) => "instruction byte count out of range",
            Self::NotReadOrWrite => "not a read or write",
            Self::Refused(why) => match why {
                Refusal::Truncated => "truncated",
                Refusal::TooLong => "longer than 15 bytes",
                Refusal::Lock => "lock prefix",
                Refusal::RepPrefix => "rep prefix",
                Refusal::StringOperation(_) => "string operation",
                Refusal::Opcode(_) => "unsupported opcode",
                Refusal::TwoByteOpcode(_) => "unsupported two-byte opcode",
                Refusal::ThreeByteOpcode(_) => "three-byte opcode",
                Refusal::SegmentRegisterMove(_) => "segment register move",
                Refusal::RegisterOperand => "register operand",
                Refusal::OpcodeExtension { .. } => "opcode extension",
                Refusal::RexNotAdjacent => "rex not adjacent",
                Refusal::MovsxdWithoutRexW => "movsxd without rex.w",
            },
            Self::DirectionMismatch => "direction mismatch",
            Self::NoDeviceForLoad { .. } => "no device for load",
            Self::NoDeviceForStore { .. } => "no device for store",
            Self::RipOverflow => "instruction pointer overflow",
        }
    }
}

/// A device window: what [`emulate`] calls to complete the access.
pub(crate) trait MmioDevice {
    /// A load of `size` bytes at `gpa`; `None` when nothing claims it.
    fn load(&mut self, gpa: u64, size: usize) -> Option<u64>;
    /// A store of the low `size` bytes of `value` at `gpa`; false when nothing claims it.
    fn store(&mut self, gpa: u64, size: usize, value: u64) -> bool;
}

/// What to write back once the access is complete.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Completion {
    /// A load's destination register (x86 encoding number) and its new 64-bit value.
    pub register: Option<(u8, u64)>,
    /// The new instruction pointer, wrapped to the code size.
    pub next_rip: u64,
}

/// The code size of the faulting instruction, from `CS.Long`, `CS.Default`, `CR0.PE` and `EFER.LMA`.
///
/// Real mode and a 16-bit code segment are [`CodeMode::Bits16`]; virtual-8086 mode has `CS.D` clear too, so it lands there.
pub(crate) fn code_mode(access: &MemoryAccess) -> CodeMode {
    let attributes = access.cs.attributes;
    if access.efer_lma() && attributes & ATTR_LONG != 0 {
        CodeMode::Bits64
    } else if access.cr0_pe() && attributes & ATTR_DEFAULT != 0 {
        CodeMode::Bits32
    } else {
        CodeMode::Bits16
    }
}

/// Whether the exit can be given to the decoder at all: it is a read or write and carries instruction bytes.
pub(crate) fn check(access: &MemoryAccess) -> Result<(), BridgeError> {
    match access.access_type {
        AccessType::Read | AccessType::Write => {}
        AccessType::Execute | AccessType::Unknown(_) => return Err(BridgeError::NotReadOrWrite),
    }
    if access.instruction_byte_count == 0 {
        return Err(BridgeError::NoInstructionBytes);
    }
    if access.instruction_byte_count > 16 {
        return Err(BridgeError::CountOutOfRange(access.instruction_byte_count));
    }
    Ok(())
}

/// Decodes the access with the wide decoder, in the mode the exit's `CS` says.
pub(crate) fn decode(access: &MemoryAccess) -> Result<MmioInsn, BridgeError> {
    check(access)?;
    let insn =
        MmioInsn::decode(access.instruction(), code_mode(access)).map_err(BridgeError::Refused)?;
    let wants_write = access.access_type == AccessType::Write;
    if (insn.direction == Direction::Store) != wants_write {
        return Err(BridgeError::DirectionMismatch);
    }
    Ok(insn)
}

/// Decodes the access, performs it on `device` and says what to write back. `rip` is the guest's instruction pointer at
/// the exit and `regs` its general-purpose registers.
///
/// # Errors
///
/// A [`BridgeError`]. Nothing has been written to the device unless the error is [`BridgeError::NoDeviceForStore`] or
/// [`BridgeError::RipOverflow`] (the access was performed, and the run ends).
pub(crate) fn emulate(
    access: &MemoryAccess,
    rip: u64,
    regs: &impl Regs,
    device: &mut impl MmioDevice,
) -> Result<Completion, BridgeError> {
    let insn = decode(access)?;
    let size = insn.access_size;
    let register = match insn.direction {
        Direction::Load => {
            let loaded =
                device
                    .load(access.gpa, usize::from(size))
                    .ok_or(BridgeError::NoDeviceForLoad {
                        gpa: access.gpa,
                        size,
                    })?;
            let dest = insn.reg.map_or(0, |g| g.id & 15);
            Some((dest, insn.load_result(regs.reg(dest), loaded)))
        }
        Direction::Store => {
            // A store always has a value; `None` cannot happen for a store, and is refused as a direction mismatch.
            let value = insn
                .store_value(regs)
                .ok_or(BridgeError::DirectionMismatch)?;
            if !device.store(access.gpa, usize::from(size), value) {
                return Err(BridgeError::NoDeviceForStore {
                    gpa: access.gpa,
                    size,
                });
            }
            None
        }
    };
    // 64-bit code does not wrap: a sum past 2^64 is refused (finding F3), the narrower modes wrap at their size.
    let next_rip = match code_mode(access) {
        CodeMode::Bits64 => rip
            .checked_add(u64::from(insn.len))
            .ok_or(BridgeError::RipOverflow)?,
        CodeMode::Bits32 => rip.wrapping_add(u64::from(insn.len)) & 0xffff_ffff,
        CodeMode::Bits16 => rip.wrapping_add(u64::from(insn.len)) & 0xffff,
    };
    Ok(Completion { register, next_rip })
}

#[cfg(test)]
mod tests;
