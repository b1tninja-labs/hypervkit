//! The bridge from a memory-access exit to the wide MMIO decoder, [`hvworker_sys::mmio_decode`].
//!
//! `WHV_MEMORY_ACCESS_CONTEXT` carries the instruction bytes, the access type, the guest-physical address and the `CS` and
//! execution-state words, and nothing decoded (`hvworker_sys::MemoryAccess`; `WinHvPlatformDefs.h:2927-2939`): the
//! hypervisor never hands over an operand size, a register number or an immediate. So the only question this module
//! answers about "did WHP decode it" is whether it handed over instruction bytes at all ([`BridgeError::NoInstructionBytes`]),
//! and a memory arm that decodes with [`hvworker_sys::mmio::decode`] keeps doing so; this bridge is for the accesses that
//! decoder cannot serve: a 16- or 32-bit code segment ([`code_mode`] reads `CS` and `EFER.LMA`), `movsx`, `0x67`, a
//! high-byte destination, a segment override.
//!
//! It owns no device and no register file: [`emulate`] takes the registers it needs through [`Regs`] and the device
//! through [`MmioDevice`], and returns what to write back ([`Completion`]). Nothing calls it yet; the wiring into the
//! memory arm of `exits.rs` is a later task, so the module is allowed to be dead code until then.

use hvworker_sys::mmio::Regs;
use hvworker_sys::mmio_decode::{CodeMode, Direction, MmioInsn, Refusal};
use hvworker_sys::{AccessType, MemoryAccess};

/// `WHV_X64_SEGMENT_REGISTER.Attributes` bit 13 (`Long`), `WinHvPlatformDefs.h:925-946`.
const ATTR_LONG: u16 = 1 << 13;
/// `WHV_X64_SEGMENT_REGISTER.Attributes` bit 14 (`Default`, the `D/B` bit).
const ATTR_DEFAULT: u16 = 1 << 14;

/// Why an access was not emulated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum BridgeError {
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
}

/// A device window: what [`emulate`] calls to complete the access.
pub(super) trait MmioDevice {
    /// A load of `size` bytes at `gpa`; `None` when nothing claims it.
    fn load(&mut self, gpa: u64, size: usize) -> Option<u64>;
    /// A store of the low `size` bytes of `value` at `gpa`; false when nothing claims it.
    fn store(&mut self, gpa: u64, size: usize, value: u64) -> bool;
}

/// What to write back once the access is complete.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Completion {
    /// A load's destination register (x86 encoding number) and its new 64-bit value.
    pub register: Option<(u8, u64)>,
    /// The new instruction pointer, wrapped to the code size.
    pub next_rip: u64,
}

/// The code size of the faulting instruction, from `CS.Long`, `CS.Default`, `CR0.PE` and `EFER.LMA`.
///
/// Real mode and a 16-bit code segment are [`CodeMode::Bits16`]; virtual-8086 mode has `CS.D` clear too, so it lands there.
pub(super) fn code_mode(access: &MemoryAccess) -> CodeMode {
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
pub(super) fn check(access: &MemoryAccess) -> Result<(), BridgeError> {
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
pub(super) fn decode(access: &MemoryAccess) -> Result<MmioInsn, BridgeError> {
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
/// A [`BridgeError`]; nothing has been written to the device unless the error is [`BridgeError::NoDeviceForStore`].
pub(super) fn emulate(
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
    let next = rip.wrapping_add(u64::from(insn.len));
    let next_rip = match code_mode(access) {
        CodeMode::Bits64 => next,
        CodeMode::Bits32 => next & 0xffff_ffff,
        CodeMode::Bits16 => next & 0xffff,
    };
    Ok(Completion { register, next_rip })
}

#[cfg(test)]
mod tests;
