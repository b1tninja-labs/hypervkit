//! String memory-mapped I/O: `movs` and `stos` (with or without `rep`) where exactly one side is a device window and the
//! other is guest RAM, emulated one element at a time. Before this module the memory arm refused every string opcode
//! (`Refusal::StringOperation`, finding 9 of `docs/mmio-decode-audit-2026-12-20.md`) and the refusal ended the run.
//!
//! The pure part is [`run_mmio_string`]: it takes the registers and segment bases as a [`StringMmioRequest`] and a
//! [`StringMmioEnv`] (RAM and the device window) and returns the registers to write back. [`Monitor::mmio_string_exit`]
//! is the adapter the memory arm of `exits.rs` calls, **only** for an exit the bridge refused as a string operation; an
//! ordinary access never reaches this module.
//!
//! # Contract
//!
//! * **Which instructions.** `movs` (`A4`, `A5`) and `stos` (`AA`, `AB`), byte, word, dword and qword, with `0x66`,
//!   `REX.W`, `0x67` and a segment override for the source. `F2` and `F3` both repeat `rCX` times and neither reads `ZF`
//!   (from memory, **unconfirmed**: the SDM was not available). `cmps`, `lods`, `scas`, `ins` and `outs` are not handled
//!   here: they keep the bridge's refusal `string operation`, unchanged.
//! * **One side is the device.** The exit says which: a read exit of `movs` means the source is the device, a write exit
//!   means the destination is, and `stos` must be a write exit. The other side must be guest RAM. A device on both sides,
//!   or a RAM side that leaves guest memory, is [`StringMmioRefusal::OtherSideNotRam`] (the RAM side is probed with a
//!   read before the device is touched, so a refused element never loses a device read).
//! * **No paging translation.** An address is `segment base + offset` and is used as a guest-physical address, which is
//!   true only with `CR0.PG` clear; with paging on the exit is refused ([`StringMmioRefusal::PagingOn`]). The exit's
//!   `GVA` is not used to prove identity: it covers the faulting side's first byte only, not the other side and not the
//!   next page of either, so no identity mapping is provable from the exit context. Long mode always has paging on, so a
//!   64-bit exit is never served: [`Monitor::mmio_string_exit`] leaves it to the bridge's refusal. The pure function
//!   still models the 64-bit linear address, for the day a translation exists.
//! * **The first element is cross-checked.** The first element's linear address on the device side must equal the exit's
//!   `GPA`, else [`StringMmioRefusal::AddressMismatch`] (a segment base or a register the monitor misread would otherwise
//!   touch the wrong device register).
//! * **Offsets are bounded by the address width.** An element whose offset would pass the top of the width (or below zero
//!   with `DF` set) is [`StringMmioRefusal::OffsetWrap`], not wrapped. The linear address wraps at 4 GiB outside 64-bit
//!   mode.
//! * **At most [`MAX_MMIO_STRING_ELEMENTS`] elements per exit** (`string_io::MAX_STRING_ELEMENTS`, the host's choice).
//!   Past it the status is [`StringMmioStatus::CapReached`]: the registers are written back and `RIP` is left on the
//!   instruction, so the guest re-executes it with the remaining count (as for string port I/O; whether WHP accepts that
//!   is **unconfirmed**).
//! * **A failure after progress is a stop, not a refusal.** An element that cannot be done after at least one was
//!   ([`StringMmioStatus::Stopped`]) is handled like the cap: the registers describe the elements done and `RIP` stays, so
//!   the next exit is for the failing element and is refused with no progress and counted by reason.

use super::Monitor;
use super::mmio_bridge::{self, BridgeError};
use super::string_io::{AddrWidth, MAX_STRING_ELEMENTS};
use hypervkit_whv::mmio_decode::{CodeMode, Refusal, Segment, StringInsn, StringOp};
use hypervkit_whv::{AccessType, HResult, MemoryAccess, RegisterValue, reg};

/// The most elements one exit moves: the cap of string port I/O, reused (the host's choice, not an observed value).
pub(crate) const MAX_MMIO_STRING_ELEMENTS: u64 = MAX_STRING_ELEMENTS;

/// `RFLAGS.DF` (bit 10).
const RFLAGS_DF: u64 = 1 << 10;
/// `CR0.PG` (bit 31).
const CR0_PG: u64 = 1 << 31;

/// Why a string access was not emulated. The text of [`StringMmioRefusal::reason`] is the key in
/// `RunReport::mmio_refusals`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StringMmioRefusal {
    /// `CR0.PG` is set: linear addresses are not translated.
    PagingOn,
    /// The element size is not 1, 2, 4 or 8.
    BadSize,
    /// The exit's access type does not match the instruction (a `stos` that reads, or no side that can be the device).
    DirectionMismatch,
    /// The first element's linear address on the device side is not the exit's guest-physical address.
    AddressMismatch,
    /// The other side is not guest RAM (a device on both sides, or an address outside guest memory).
    OtherSideNotRam,
    /// The device side is not claimed by any device.
    NoDevice,
    /// An element's offset would pass the top (or bottom) of the address width.
    OffsetWrap,
    /// The registers or segment bases could not be read.
    RegistersUnavailable,
    /// In 64-bit code the next instruction pointer would pass 2^64.
    RipOverflow,
}

impl StringMmioRefusal {
    /// A short fixed name, the key of `RunReport::mmio_refusals`.
    pub(crate) fn reason(self) -> &'static str {
        match self {
            Self::PagingOn => "string mmio: paging on",
            Self::BadSize => "string mmio: bad element size",
            Self::DirectionMismatch => "string mmio: direction mismatch",
            Self::AddressMismatch => "string mmio: address mismatch",
            Self::OtherSideNotRam => "string mmio: other side not guest ram",
            Self::NoDevice => "string mmio: no device",
            Self::OffsetWrap => "string mmio: offset wraps address width",
            Self::RegistersUnavailable => "string mmio: registers unavailable",
            Self::RipOverflow => "string mmio: instruction pointer overflow",
        }
    }
}

/// RAM and the device window behind one string instruction.
pub(crate) trait StringMmioEnv {
    /// Reads `out.len()` bytes of guest RAM at guest-physical `addr`; false when any byte is outside guest RAM.
    fn ram_read(&mut self, addr: u64, out: &mut [u8]) -> bool;
    /// Writes `data` to guest RAM at `addr`; false when any byte is outside guest RAM (nothing is written).
    fn ram_write(&mut self, addr: u64, data: &[u8]) -> bool;
    /// A device load of `size` bytes at `gpa`; `None` when nothing claims it.
    fn dev_load(&mut self, gpa: u64, size: usize) -> Option<u64>;
    /// A device store of the low `size` bytes of `value` at `gpa`; false when nothing claims it.
    fn dev_store(&mut self, gpa: u64, size: usize, value: u64) -> bool;
}

/// One string exit: what the instruction, the registers and the exit give. The flags are independent facts of the exit.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct StringMmioRequest {
    /// `movs` or `stos`.
    pub op: StringOp,
    /// Element size in bytes: 1, 2, 4 or 8.
    pub size: u8,
    /// `F2` or `F3`: `rCX` elements. Without it one element moves and `rCX` is neither read nor written.
    pub rep: bool,
    /// `RFLAGS.DF`: the index registers step down.
    pub df: bool,
    /// The address width (`rCX`, `rSI` and `rDI` are used at this width).
    pub width: AddrWidth,
    /// The code is 64-bit: the linear address does not wrap at 4 GiB.
    pub mode64: bool,
    /// `CR0.PG`.
    pub paging: bool,
    /// The exit is a write: the destination is the device. A read exit makes the source the device.
    pub device_is_dest: bool,
    /// The exit's guest-physical address.
    pub gpa: u64,
    /// `RAX`, the `stos` value (the low `size` bytes are stored).
    pub rax: u64,
    /// `RCX`, `RSI` and `RDI` as the exit left them.
    pub rcx: u64,
    /// See `rcx`.
    pub rsi: u64,
    /// See `rcx`.
    pub rdi: u64,
    /// The base of the source segment (`DS` or the override), added to `rSI`.
    pub src_base: u64,
    /// The base of `ES`, added to `rDI`.
    pub dst_base: u64,
}

/// How a call that did something ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StringMmioStatus {
    /// The instruction is finished: advance `RIP`.
    Complete,
    /// [`MAX_MMIO_STRING_ELEMENTS`] moved and more remain: write the registers back, leave `RIP`.
    CapReached,
    /// An element after the first `done` could not be done: write the registers back, leave `RIP`; the guest re-executes
    /// the instruction and the failing element is refused with no progress.
    Stopped(StringMmioRefusal),
}

/// The registers to write back and how many elements moved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct StringMmioOutcome {
    /// New `rCX` (unchanged without `rep`).
    pub rcx: u64,
    /// New `rSI` (unchanged for `stos`).
    pub rsi: u64,
    /// New `rDI`.
    pub rdi: u64,
    /// Elements moved.
    pub done: u64,
    /// How the call ended.
    pub status: StringMmioStatus,
}

fn width_mask(width: AddrWidth) -> u64 {
    match width {
        AddrWidth::Bits16 => 0xffff,
        AddrWidth::Bits32 => 0xffff_ffff,
        AddrWidth::Bits64 => u64::MAX,
    }
}

/// The register after a write of `value` at `width`: 16 bits merge, 32 bits zero-extend, 64 bits replace.
fn merge(width: AddrWidth, old: u64, value: u64) -> u64 {
    match width {
        AddrWidth::Bits16 => (old & !0xffff) | (value & 0xffff),
        AddrWidth::Bits32 | AddrWidth::Bits64 => value & width_mask(width),
    }
}

/// One index register: an offset inside the address width that steps by the element size.
struct Index {
    offset: u64,
    /// A step left the width: the next element is refused.
    wrapped: bool,
}

impl Index {
    fn new(register: u64, width: AddrWidth) -> Self {
        Self {
            offset: register & width_mask(width),
            wrapped: false,
        }
    }

    /// The linear address of the element at the current offset, or `None` when it may not be used (a previous step
    /// wrapped, or the element passes the top of the width).
    fn linear(&self, base: u64, size: u64, width: AddrWidth, mode64: bool) -> Option<u64> {
        let end_ok = self
            .offset
            .checked_add(size - 1)
            .is_some_and(|end| end <= width_mask(width));
        if self.wrapped || !end_ok {
            return None;
        }
        let sum = base.wrapping_add(self.offset);
        Some(if mode64 { sum } else { sum & 0xffff_ffff })
    }

    fn step(&mut self, size: u64, df: bool, width: AddrWidth) {
        let mask = width_mask(width);
        let next = if df {
            self.offset.checked_sub(size)
        } else {
            self.offset.checked_add(size).filter(|n| *n <= mask)
        };
        if let Some(n) = next {
            self.offset = n;
        } else {
            self.wrapped = true;
            self.offset = if df {
                self.offset.wrapping_sub(size)
            } else {
                self.offset.wrapping_add(size)
            } & mask;
        }
    }
}

/// Performs one string MMIO exit; see the module contract. Never loops more than [`MAX_MMIO_STRING_ELEMENTS`] times and
/// never panics, whatever the guest put in the registers.
///
/// # Errors
///
/// A [`StringMmioRefusal`] when nothing could be done: no register or device has been touched.
pub(crate) fn run_mmio_string(
    req: &StringMmioRequest,
    env: &mut impl StringMmioEnv,
) -> Result<StringMmioOutcome, StringMmioRefusal> {
    if req.paging {
        return Err(StringMmioRefusal::PagingOn);
    }
    if !matches!(req.size, 1 | 2 | 4 | 8) {
        return Err(StringMmioRefusal::BadSize);
    }
    if req.op == StringOp::Stos && !req.device_is_dest {
        return Err(StringMmioRefusal::DirectionMismatch);
    }
    let width = req.width;
    let size = u64::from(req.size);
    let n = usize::from(req.size);
    let wanted = if req.rep {
        req.rcx & width_mask(width)
    } else {
        1
    };
    let take = wanted.min(MAX_MMIO_STRING_ELEMENTS);
    let mut src = Index::new(req.rsi, width);
    let mut dst = Index::new(req.rdi, width);
    if wanted > 0 {
        // The first element's device side must be where the exit says it is.
        let (index, base) = if req.device_is_dest {
            (&dst, req.dst_base)
        } else {
            (&src, req.src_base)
        };
        match index.linear(base, size, width, req.mode64) {
            Some(lin) if lin == req.gpa => {}
            Some(_) => return Err(StringMmioRefusal::AddressMismatch),
            None => return Err(StringMmioRefusal::OffsetWrap),
        }
    }
    let value = req.rax & mask_of(req.size);
    let mut done = 0u64;
    let mut stopped = None;
    while done < take {
        match one_element(req, env, &src, &dst, value, n) {
            Ok(()) => {}
            Err(why) => {
                stopped = Some(why);
                break;
            }
        }
        done += 1;
        dst.step(size, req.df, width);
        if req.op == StringOp::Movs {
            src.step(size, req.df, width);
        }
    }
    let status = match stopped {
        Some(why) if done == 0 => return Err(why),
        Some(why) => StringMmioStatus::Stopped(why),
        None if take < wanted => StringMmioStatus::CapReached,
        None => StringMmioStatus::Complete,
    };
    Ok(StringMmioOutcome {
        rcx: if req.rep {
            merge(width, req.rcx, wanted - done)
        } else {
            req.rcx
        },
        rsi: if req.op == StringOp::Movs {
            merge(width, req.rsi, src.offset)
        } else {
            req.rsi
        },
        rdi: merge(width, req.rdi, dst.offset),
        done,
        status,
    })
}

fn mask_of(size: u8) -> u64 {
    if size >= 8 {
        u64::MAX
    } else {
        (1u64 << (u32::from(size) * 8)) - 1
    }
}

/// One element at the current offsets.
fn one_element(
    req: &StringMmioRequest,
    env: &mut impl StringMmioEnv,
    src: &Index,
    dst: &Index,
    stos_value: u64,
    n: usize,
) -> Result<(), StringMmioRefusal> {
    let size = u64::from(req.size);
    let width = req.width;
    let dst_lin = dst
        .linear(req.dst_base, size, width, req.mode64)
        .ok_or(StringMmioRefusal::OffsetWrap)?;
    let mut buf = [0u8; 8];
    if req.op == StringOp::Stos {
        return if env.dev_store(dst_lin, n, stos_value) {
            Ok(())
        } else {
            Err(StringMmioRefusal::NoDevice)
        };
    }
    let src_lin = src
        .linear(req.src_base, size, width, req.mode64)
        .ok_or(StringMmioRefusal::OffsetWrap)?;
    if req.device_is_dest {
        // RAM to device: the RAM read comes first, the device is touched only with a value in hand.
        if !env.ram_read(src_lin, &mut buf[..n]) {
            return Err(StringMmioRefusal::OtherSideNotRam);
        }
        let value = u64::from_le_bytes(buf);
        if env.dev_store(dst_lin, n, value) {
            Ok(())
        } else {
            Err(StringMmioRefusal::NoDevice)
        }
    } else {
        // Device to RAM: probe the destination with a read before the device is read, so a refused element does not lose
        // a device value (a read can have side effects).
        if !env.ram_read(dst_lin, &mut buf[..n]) {
            return Err(StringMmioRefusal::OtherSideNotRam);
        }
        let value = env
            .dev_load(src_lin, n)
            .ok_or(StringMmioRefusal::NoDevice)?;
        let bytes = value.to_le_bytes();
        if env.ram_write(dst_lin, &bytes[..n]) {
            Ok(())
        } else {
            Err(StringMmioRefusal::OtherSideNotRam)
        }
    }
}

/// The next instruction pointer after an instruction of `len` bytes at `rip`: refused past 2^64 in 64-bit code, wrapped at
/// the code size otherwise (as `mmio_bridge::emulate` does).
pub(crate) fn next_rip(mode: CodeMode, rip: u64, len: u8) -> Result<u64, StringMmioRefusal> {
    match mode {
        CodeMode::Bits64 => rip
            .checked_add(u64::from(len))
            .ok_or(StringMmioRefusal::RipOverflow),
        CodeMode::Bits32 => Ok(rip.wrapping_add(u64::from(len)) & 0xffff_ffff),
        CodeMode::Bits16 => Ok(rip.wrapping_add(u64::from(len)) & 0xffff),
    }
}

/// Whether the bridge refused the exit as a string operation, the one case the memory arm hands to this module.
pub(crate) fn is_string_refusal(why: &BridgeError) -> bool {
    matches!(why, BridgeError::Refused(Refusal::StringOperation(_)))
}

/// What [`Monitor::mmio_string_exit`] made of an exit.
#[derive(Debug)]
pub(crate) enum StringExit {
    /// Not ours (an instruction this module does not handle, or 64-bit code): the bridge's refusal stands, unchanged.
    NotApplicable,
    /// Answered: the result of writing the registers.
    Answered(Result<(), HResult>),
    /// Refused and counted by reason; the text ends the run.
    Refused(String),
}

/// RAM and the device window of the monitor, for one string instruction.
struct MonitorStringEnv<'a>(&'a mut Monitor);

impl StringMmioEnv for MonitorStringEnv<'_> {
    fn ram_read(&mut self, addr: u64, out: &mut [u8]) -> bool {
        let Ok(at) = usize::try_from(addr) else {
            return false;
        };
        match self.0.memory.read(at, out.len()) {
            Some(bytes) if bytes.len() == out.len() => {
                out.copy_from_slice(&bytes);
                true
            }
            _ => false,
        }
    }

    fn ram_write(&mut self, addr: u64, data: &[u8]) -> bool {
        usize::try_from(addr).is_ok_and(|at| self.0.memory.write(at, data))
    }

    fn dev_load(&mut self, gpa: u64, size: usize) -> Option<u64> {
        self.0.mmio_load(gpa, size)
    }

    fn dev_store(&mut self, gpa: u64, size: usize, value: u64) -> bool {
        self.0.mmio_store(gpa, size, value)
    }
}

/// The segment register's base from a `WHV_X64_SEGMENT_REGISTER` value (`Base` is the low 8 bytes).
fn segment_base(value: &RegisterValue) -> u64 {
    u64::from_le_bytes([
        value.0[0], value.0[1], value.0[2], value.0[3], value.0[4], value.0[5], value.0[6],
        value.0[7],
    ])
}

impl Monitor {
    fn count_string_refusal(&mut self, why: StringMmioRefusal) {
        let count = self.mmio_refusals.entry(why.reason()).or_default();
        *count = count.saturating_add(1);
    }

    /// Emulates a `movs` or `stos` memory-access exit the bridge refused as a string operation; see the module contract.
    /// `file` is the general-purpose register file read for the decoder, `rip` the exit's instruction pointer.
    pub(crate) fn mmio_string_exit(
        &mut self,
        hv: &impl super::Hypervisor,
        vp: u32,
        access: &MemoryAccess,
        rip: u64,
        file: &[u64; 16],
    ) -> StringExit {
        let mode = mmio_bridge::code_mode(access);
        if mode == CodeMode::Bits64 {
            return StringExit::NotApplicable;
        }
        let Ok(insn) = StringInsn::decode(access.instruction(), mode) else {
            return StringExit::NotApplicable;
        };
        let refuse = |this: &mut Self, why: StringMmioRefusal| {
            this.count_string_refusal(why);
            StringExit::Refused(format!(
                "string instruction {:02x?} at {rip:#x} not emulated ({why:?}), access at {:#x}",
                access.instruction(),
                access.gpa
            ))
        };
        let device_is_dest = match access.access_type {
            AccessType::Read => false,
            AccessType::Write => true,
            AccessType::Execute | AccessType::Unknown(_) => {
                return refuse(self, StringMmioRefusal::DirectionMismatch);
            }
        };
        let names = [
            reg::RFLAGS,
            reg::CR0,
            reg::ES,
            reg::DS,
            reg::CS,
            reg::SS,
            reg::FS,
            reg::GS,
        ];
        let Ok(values) = hv.get_registers(vp, &names) else {
            return refuse(self, StringMmioRefusal::RegistersUnavailable);
        };
        let [rflags, cr0, es, ds, cs, ss, fs, gs] = values.as_slice() else {
            return refuse(self, StringMmioRefusal::RegistersUnavailable);
        };
        let src_base = match insn.segment {
            None | Some(Segment::Ds) => segment_base(ds),
            Some(Segment::Es) => segment_base(es),
            Some(Segment::Cs) => segment_base(cs),
            Some(Segment::Ss) => segment_base(ss),
            Some(Segment::Fs) => segment_base(fs),
            Some(Segment::Gs) => segment_base(gs),
        };
        let req = StringMmioRequest {
            op: insn.op,
            size: insn.elem_size,
            rep: insn.rep,
            df: rflags.as_u64() & RFLAGS_DF != 0,
            width: match insn.addr_size {
                2 => AddrWidth::Bits16,
                4 => AddrWidth::Bits32,
                _ => AddrWidth::Bits64,
            },
            mode64: false,
            paging: cr0.as_u64() & CR0_PG != 0,
            device_is_dest,
            gpa: access.gpa,
            rax: file[0],
            rcx: file[1],
            rsi: file[6],
            rdi: file[7],
            src_base,
            dst_base: segment_base(es),
        };
        let outcome = match run_mmio_string(&req, &mut MonitorStringEnv(self)) {
            Ok(outcome) => outcome,
            Err(why) => return refuse(self, why),
        };
        let finished = outcome.status == StringMmioStatus::Complete;
        let mut writes = Vec::with_capacity(4);
        if req.rep {
            writes.push((reg::RCX, RegisterValue::from_u64(outcome.rcx)));
        }
        if req.op == StringOp::Movs {
            writes.push((reg::RSI, RegisterValue::from_u64(outcome.rsi)));
        }
        writes.push((reg::RDI, RegisterValue::from_u64(outcome.rdi)));
        if finished {
            match next_rip(mode, rip, insn.len) {
                Ok(next) => writes.push((reg::RIP, RegisterValue::from_u64(next))),
                Err(why) => return refuse(self, why),
            }
        }
        self.mmio_string_elements = self.mmio_string_elements.saturating_add(outcome.done);
        StringExit::Answered(hv.set_registers(vp, &writes))
    }
}

#[cfg(test)]
mod tests;
