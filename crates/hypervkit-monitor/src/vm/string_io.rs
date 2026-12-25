//! String port I/O (`ins`, `outs`, with or without `rep`), as a pure function over a memory trait and a port-device trait.
//!
//! The WHP exit context for a port access carries the instruction's decoded form: `WHV_X64_IO_PORT_ACCESS_INFO` has
//! `IsWrite` (bit 0), `AccessSize` (bits 1 to 3), `StringOp` (bit 4) and `RepPrefix` (bit 5)
//! `[sdk: WinHvPlatformDefs.h:2945-2954]`, and `WHV_X64_IO_PORT_ACCESS_CONTEXT` carries `PortNumber`, `Rax`, `Rcx`,
//! `Rsi`, `Rdi` and the `Ds` and `Es` segment registers `[sdk: WinHvPlatformDefs.h:2963-2980]`. Windows SDK
//! 10.0.26100.0, read in place 2026-12-19 (`docs/sources.md` S9). The direction flag is not in that context: it is
//! `RFLAGS` bit 10, which the caller reads from the register file.
//!
//! [`run_string_io`] is the arithmetic only. [`request_from_context`] and `answer_string_io` adapt it to the exit
//! context and the register file, and `exits.rs` calls them for a port exit whose `StringOp` bit is set and for no other;
//! see `docs/hurd-plan.md` R3. No partition has produced a string exit yet, so the context offsets are **unconfirmed**
//! against a real exit.
//!
//! # Contract
//!
//! * `ins` stores the port's value at `Es:rdi + ...`, `outs` loads from `Ds:rsi + ...` (the caller may substitute a
//!   segment override for `outs` and passes the resulting base). The caller supplies the segment **base** and the
//!   address width in effect; limits and access rights are not checked here.
//! * Addresses handed to the memory trait are `base + offset` as given, so for [`run_string_io`] they are whatever
//!   the trait takes. `answer_string_io` gives it guest-physical memory: with paging off the address is used as is;
//!   with paging on (`CR0.PG`) it is a linear address (cut to 32 bits outside 64-bit mode) and each 4 KiB page of it
//!   is translated through the processor's page tables (`WHvTranslateGva`, validating the access and asking for the
//!   accessed and dirty bits to be set; that WHP sets them is **unconfirmed**). gnumach's IDE driver needs this
//!   (`docs/targets/legacy.md` 16.12). A page that is not present, or that the access may not use, is the guest's to
//!   handle: the elements already moved stay moved, `Rcx` and `Rsi` or `Rdi` say what is left, `Rip` stays on the
//!   instruction and a page fault is injected (`CR2` and the error code; the layout of the pending event and what WHP
//!   reports for these cases are **unconfirmed** against a partition). Any other translation failure ends the run.
//! * An element is refused with [`StringIoStatus::OffsetWrap`] when its offset would pass the top of the address width
//!   (or below zero with the direction flag set) instead of wrapping silently.
//! * At most [`MAX_STRING_ELEMENTS`] elements move per call. A larger `rep` count ends in
//!   [`StringIoStatus::CapReached`] with `rcx` holding what remains; the caller leaves `RIP` where it is and the
//!   guest re-executes the instruction, which is how the hardware itself resumes an interrupted `rep`. Whether WHP
//!   accepts a partial completion that way (registers written, `RIP` unchanged) is **unconfirmed**.
//! * Elements completed before a fault stay completed and the returned registers reflect them.

use super::hypervisor::Hypervisor;
use hypervkit_whv::{
    HResult, IoPortContext, REG_PENDING_EVENT, RegisterValue, SegmentOverride, TranslateFlags,
    TranslateResult, pending_page_fault, reg,
};

/// The most elements one call moves. The host's choice, not an observed value: 4096 elements of at most 4 bytes is
/// 16 KiB per exit. The caller should count each [`StringIoStatus::CapReached`] in the run report.
pub const MAX_STRING_ELEMENTS: u64 = 4096;

/// The width of the address used by the string instruction (the `0x67` prefix and the code segment's default size
/// decide it). It also decides how much of `rcx`, `rsi` and `rdi` is read and written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AddrWidth {
    /// `cx`, `si`, `di`: the upper 48 bits of each register are left alone.
    Bits16,
    /// `ecx`, `esi`, `edi`: a write zero-extends into the 64-bit register.
    Bits32,
    /// `rcx`, `rsi`, `rdi`.
    Bits64,
}

impl AddrWidth {
    fn mask(self) -> u64 {
        match self {
            Self::Bits16 => 0xffff,
            Self::Bits32 => 0xffff_ffff,
            Self::Bits64 => u64::MAX,
        }
    }

    /// The register after the instruction wrote `value` (already masked) into the low part of `old`.
    fn merge(self, old: u64, value: u64) -> u64 {
        match self {
            Self::Bits16 => (old & !0xffff) | (value & 0xffff),
            Self::Bits32 | Self::Bits64 => value & self.mask(),
        }
    }
}

/// One string I/O exit, as the context and the register file give it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StringIoRequest {
    /// The port (`PortNumber`).
    pub port: u16,
    /// `outs` when true (`IsWrite`), `ins` when false.
    pub write: bool,
    /// Element width in bytes: 1, 2 or 4 (`AccessSize`).
    pub size: u8,
    /// `RepPrefix`. Without it exactly one element moves and `rcx` is neither read nor written.
    pub rep: bool,
    /// `RFLAGS.DF`: the index registers step down when set.
    pub df: bool,
    /// The address width in effect.
    pub addr_width: AddrWidth,
    /// `Rcx` as the exit reported it.
    pub rcx: u64,
    /// `Rsi` as the exit reported it.
    pub rsi: u64,
    /// `Rdi` as the exit reported it.
    pub rdi: u64,
    /// The base of `Ds` (or the override segment) for `outs`, of `Es` for `ins`.
    pub seg_base: u64,
}

/// Why a string I/O call stopped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StringIoStatus {
    /// The instruction is finished: advance `RIP`.
    Complete,
    /// [`MAX_STRING_ELEMENTS`] moved and more remain: write the registers back and do **not** advance `RIP`.
    CapReached,
    /// The next element's offset would wrap the address width; nothing at that element was touched. The caller
    /// should treat it as a general-protection fault (the processor would fault on a segment limit) or end the run.
    OffsetWrap,
    /// Guest memory refused the access at `addr`. The caller should inject a page fault or end the run. When an `ins`
    /// passed [`StringMemory::probe_write`] and its write still failed, `device_read_lost` is true and that value is gone.
    MemoryFault {
        /// The address handed to the memory trait.
        addr: u64,
        /// True for `ins` (the device read had happened).
        device_read_lost: bool,
    },
    /// The element size is not 1, 2 or 4; nothing was done.
    BadSize,
}

/// The result of a string I/O call: the registers to write back and how many elements moved.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StringIoOutcome {
    /// New `Rcx` (unchanged without `rep`).
    pub rcx: u64,
    /// New `Rsi` (unchanged for `ins`).
    pub rsi: u64,
    /// New `Rdi` (unchanged for `outs`).
    pub rdi: u64,
    /// Elements moved by this call.
    pub done: u64,
    /// Why the call stopped.
    pub status: StringIoStatus,
}

/// A refused guest-memory access.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemFault;

/// Guest memory as the string instruction sees it.
pub trait StringMemory {
    /// Reads `out.len()` bytes at `addr`.
    ///
    /// # Errors
    /// [`MemFault`] when any byte is outside guest memory.
    fn read(&mut self, addr: u64, out: &mut [u8]) -> Result<(), MemFault>;
    /// Writes `data` at `addr`.
    ///
    /// # Errors
    /// [`MemFault`] when any byte is outside guest memory; nothing is written.
    fn write(&mut self, addr: u64, data: &[u8]) -> Result<(), MemFault>;
    /// Whether a write of `len` bytes at `addr` can go ahead, asked before an `ins` reads the port so that a fault loses
    /// nothing. The default says yes and leaves [`StringMemory::write`] to refuse.
    ///
    /// # Errors
    /// [`MemFault`] when the write would be refused.
    fn probe_write(&mut self, _addr: u64, _len: usize) -> Result<(), MemFault> {
        Ok(())
    }
}

/// The device behind the port.
pub trait StringPort {
    /// An `in` of `size` bytes from `port`.
    fn port_in(&mut self, port: u16, size: u8) -> u32;
    /// An `out` of `size` bytes (the low bytes of `value`) to `port`.
    fn port_out(&mut self, port: u16, size: u8, value: u32);
}

/// Performs one string I/O exit; see the module contract. Never loops more than [`MAX_STRING_ELEMENTS`] times and
/// never panics, whatever the guest put in the registers.
pub fn run_string_io(
    req: &StringIoRequest,
    mem: &mut dyn StringMemory,
    dev: &mut dyn StringPort,
) -> StringIoOutcome {
    let width = req.addr_width;
    let mask = width.mask();
    let mut out = StringIoOutcome {
        rcx: req.rcx,
        rsi: req.rsi,
        rdi: req.rdi,
        done: 0,
        status: StringIoStatus::Complete,
    };
    if !matches!(req.size, 1 | 2 | 4) {
        out.status = StringIoStatus::BadSize;
        return out;
    }
    let size = u64::from(req.size);
    let wanted = if req.rep { req.rcx & mask } else { 1 };
    let take = wanted.min(MAX_STRING_ELEMENTS);
    // The index register in use, as an offset within the address width.
    let mut offset = (if req.write { req.rsi } else { req.rdi }) & mask;
    let mut wrapped = false;
    let mut done = 0u64;
    let mut status = StringIoStatus::Complete;
    while done < take {
        // The element occupies offset..offset + size and must lie inside the address width.
        let end_ok = offset.checked_add(size - 1).is_some_and(|e| e <= mask);
        let addr = req.seg_base.checked_add(offset);
        let addr = match addr {
            Some(a) if !wrapped && end_ok && a.checked_add(size - 1).is_some() => a,
            _ => {
                status = StringIoStatus::OffsetWrap;
                break;
            }
        };
        let mut buf = [0u8; 4];
        let bytes = &mut buf[..usize::from(req.size)];
        if req.write {
            if mem.read(addr, bytes).is_err() {
                status = StringIoStatus::MemoryFault {
                    addr,
                    device_read_lost: false,
                };
                break;
            }
            let value = u32::from_le_bytes(buf);
            dev.port_out(req.port, req.size, value);
        } else {
            if mem.probe_write(addr, usize::from(req.size)).is_err() {
                status = StringIoStatus::MemoryFault {
                    addr,
                    device_read_lost: false,
                };
                break;
            }
            let value = dev.port_in(req.port, req.size);
            let all = value.to_le_bytes();
            let bytes = &all[..usize::from(req.size)];
            if mem.write(addr, bytes).is_err() {
                status = StringIoStatus::MemoryFault {
                    addr,
                    device_read_lost: true,
                };
                break;
            }
        }
        done += 1;
        let next = if req.df {
            offset.checked_sub(size)
        } else {
            offset.checked_add(size).filter(|n| *n <= mask)
        };
        if let Some(n) = next {
            offset = n;
        } else {
            wrapped = true;
            offset = if req.df {
                offset.wrapping_sub(size)
            } else {
                offset.wrapping_add(size)
            } & mask;
        }
    }
    if status == StringIoStatus::Complete && take < wanted {
        status = StringIoStatus::CapReached;
    }
    if req.write {
        out.rsi = width.merge(req.rsi, offset);
    } else {
        out.rdi = width.merge(req.rdi, offset);
    }
    if req.rep {
        out.rcx = width.merge(req.rcx, wanted - done);
    }
    out.done = done;
    out.status = status;
    out
}

/// Why a string I/O exit cannot be answered; the run ends with the text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StringIoRefusal {
    /// `StringOp` is not set: the caller took the wrong path.
    NotString,
    /// `AccessSize` is not 1, 2 or 4 (the raw 3-bit value).
    BadSize(u8),
    /// A segment override this adapter does not have the base of (the context carries `Ds` and `Es` only).
    SegmentOverride(SegmentOverride),
}

impl std::fmt::Display for StringIoRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotString => write!(f, "not a string I/O exit"),
            Self::BadSize(raw) => write!(f, "string I/O with access size {raw}"),
            Self::SegmentOverride(s) => {
                write!(
                    f,
                    "string I/O with a {s:?} segment override (only Ds and Es are known)"
                )
            }
        }
    }
}

/// Builds the request for [`run_string_io`] from the exit context and `RFLAGS.DF`.
///
/// The segment base is that of `Es` for `ins` and of `Ds` for `outs`, or of `Es` for an `outs` with the `0x26` prefix;
/// in 64-bit mode both bases are zero (the processor ignores them there). The address width comes from
/// [`IoPortContext::address_bits`]. Any other segment override is refused rather than guessed.
///
/// # Errors
/// [`StringIoRefusal`] when the context is not a string operation, has an element size other than 1, 2 or 4, or carries
/// an override whose base the context does not have.
pub fn request_from_context(
    ctx: &IoPortContext,
    df: bool,
) -> Result<StringIoRequest, StringIoRefusal> {
    if !ctx.string_op {
        return Err(StringIoRefusal::NotString);
    }
    let size = ctx
        .size_bytes()
        .ok_or(StringIoRefusal::BadSize(ctx.access_size))?;
    let addr_width = match ctx.address_bits() {
        16 => AddrWidth::Bits16,
        32 => AddrWidth::Bits32,
        _ => AddrWidth::Bits64,
    };
    let (_, over) = ctx.prefixes();
    let seg_base = if ctx.is_write {
        match over {
            None | Some(SegmentOverride::Ds) => ctx.ds.base,
            Some(SegmentOverride::Es) => ctx.es.base,
            // In 64-bit mode the processor ignores these overrides (and every base but `Fs` and `Gs`).
            Some(SegmentOverride::Cs | SegmentOverride::Ss) if ctx.mode_64() => ctx.ds.base,
            Some(other) => return Err(StringIoRefusal::SegmentOverride(other)),
        }
    } else {
        // `ins` always stores through `Es`; an override prefix does not apply to it.
        ctx.es.base
    };
    Ok(StringIoRequest {
        port: ctx.port,
        write: ctx.is_write,
        size,
        rep: ctx.rep_prefix,
        df,
        addr_width,
        rcx: ctx.rcx,
        rsi: ctx.rsi,
        rdi: ctx.rdi,
        seg_base: if ctx.mode_64() { 0 } else { seg_base },
    })
}

/// What one answered string exit did, for the caller's counters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StringIoSummary {
    /// Elements moved.
    pub elements: u64,
    /// [`MAX_STRING_ELEMENTS`] moved and more remain: `RIP` was left on the instruction.
    pub cap_reached: bool,
    /// A page fault was injected: `RIP` was left on the instruction.
    pub page_fault: bool,
}

/// `RFLAGS.DF` (bit 10).
const RFLAGS_DF: u64 = 1 << 10;
/// `CR0.PG` (bit 31).
const CR0_PG: u64 = 1 << 31;

/// Answers one string I/O exit of processor `vp`: reads `RFLAGS` and `CR0`, builds the request, runs it against `mem` and
/// `dev`, then writes back `Rcx` (with `rep`), `Rsi` or `Rdi`, and `Rip` (advanced to `next_rip` only when the
/// instruction finished; left alone after a [`StringIoStatus::CapReached`] so the guest re-executes it with the
/// remaining count, **unconfirmed** against WHP). A page the guest's tables do not allow writes back the same registers,
/// `CR2` and a pending `#PF`.
///
/// `Ok(Err(_))` is a failed register read or write; `Err(text)` is an exit that cannot be answered (a refused request,
/// an offset wrap, a memory fault or, with paging on, a translation failure that is not the guest's page fault) and ends
/// the run. Nothing is written back in that case: the guest state is not resumed.
///
/// # Errors
/// As above, the `Err` text.
pub(crate) fn answer_string_io(
    hv: &impl Hypervisor,
    vp: u32,
    next_rip: u64,
    ctx: &IoPortContext,
    mem: &mut dyn StringMemory,
    dev: &mut dyn StringPort,
) -> Result<Result<StringIoSummary, HResult>, String> {
    let regs = hv
        .get_registers(vp, &[reg::RFLAGS, reg::CR0])
        .map_err(|e| format!("reading RFLAGS and CR0 for a string I/O exit: {e:?}"))?;
    let (Some(rflags), Some(cr0)) = (regs.first(), regs.get(1)) else {
        return Err("RFLAGS and CR0 not returned for a string I/O exit".to_string());
    };
    let req = request_from_context(ctx, rflags.as_u64() & RFLAGS_DF != 0)
        .map_err(|why| why.to_string())?;
    let mut failed = None;
    let out = if cr0.as_u64() & CR0_PG == 0 {
        run_string_io(&req, mem, dev)
    } else {
        let access = if req.write {
            TranslateFlags::VALIDATE_READ
        } else {
            TranslateFlags::VALIDATE_WRITE
        };
        let mut paged = Paged {
            hv,
            vp,
            flags: access.union(TranslateFlags::SET_PAGE_TABLE_BITS),
            linear_mask: if ctx.mode_64() { u64::MAX } else { 0xffff_ffff },
            physical: mem,
            last: None,
            failed: &mut failed,
        };
        run_string_io(&req, &mut paged, dev)
    };
    let mut fault = None;
    let finished = match out.status {
        StringIoStatus::Complete => true,
        StringIoStatus::CapReached => false,
        StringIoStatus::MemoryFault { .. } if failed.as_ref().is_some_and(|f| f.page.is_some()) => {
            fault = failed.and_then(|f| f.page);
            false
        }
        stopped => {
            let why = failed.map_or_else(String::new, |f| format!(" ({})", f.why));
            return Err(format!(
                "string I/O on port {:#x} stopped after {} of {} elements: {stopped:?}{why}",
                req.port,
                out.done,
                if req.rep { req.rcx } else { 1 },
            ));
        }
    };
    let mut writes = Vec::with_capacity(3);
    if req.rep {
        writes.push((reg::RCX, RegisterValue::from_u64(out.rcx)));
    }
    if req.write {
        writes.push((reg::RSI, RegisterValue::from_u64(out.rsi)));
    } else {
        writes.push((reg::RDI, RegisterValue::from_u64(out.rdi)));
    }
    if finished {
        writes.push((reg::RIP, RegisterValue::from_u64(next_rip)));
    }
    if let Some(page) = fault {
        // Error code: bit 0 the page was present, bit 1 a write, bit 2 from ring 3.
        let code = u32::from(page.present)
            | (u32::from(!req.write) << 1)
            | (u32::from(ctx.execution_state & 3 == 3) << 2);
        writes.push((reg::CR2, RegisterValue::from_u64(page.linear)));
        writes.push((REG_PENDING_EVENT, pending_page_fault(code, page.linear)));
    }
    Ok(hv.set_registers(vp, &writes).map(|()| StringIoSummary {
        elements: out.done,
        cap_reached: out.status == StringIoStatus::CapReached,
        page_fault: fault.is_some(),
    }))
}

/// Guest memory reached through the processor's page tables: the addresses given to it are linear.
struct Paged<'a, H: Hypervisor> {
    hv: &'a H,
    vp: u32,
    flags: TranslateFlags,
    linear_mask: u64,
    physical: &'a mut dyn StringMemory,
    /// The last page translated (linear page, physical page), so a `rep` costs one translation per page.
    last: Option<(u64, u64)>,
    /// Why the last translation failed.
    failed: &'a mut Option<Failed>,
}

/// A failed translation: the text that ends the run, or the page fault the guest is to take.
struct Failed {
    why: String,
    page: Option<PageFault>,
}

#[derive(Clone, Copy)]
struct PageFault {
    linear: u64,
    /// The page is mapped but the access is not allowed.
    present: bool,
}

/// The pieces of one element: its physical address and length, the second only when it straddles a page.
type Pieces = [(u64, usize); 2];

impl<H: Hypervisor> Paged<'_, H> {
    fn page(&mut self, linear: u64) -> Result<u64, MemFault> {
        let page = linear & !0xfff;
        match self.last {
            Some((from, to)) if from == page => return Ok(to | (linear & 0xfff)),
            _ => {}
        }
        let mut fault = None;
        let why = match self.hv.translate_gva(self.vp, linear, self.flags) {
            Ok(t) if t.result == TranslateResult::Success => {
                let to = t.gpa & !0xfff;
                self.last = Some((page, to));
                return Ok(to | (linear & 0xfff));
            }
            Ok(t) => {
                if matches!(
                    t.result,
                    TranslateResult::PageNotPresent | TranslateResult::PrivilegeViolation
                ) {
                    fault = Some(PageFault {
                        linear,
                        present: t.result == TranslateResult::PrivilegeViolation,
                    });
                }
                format!("linear {linear:#x} did not translate: {:?}", t.result)
            }
            Err(e) => format!("translating linear {linear:#x}: {e:?}"),
        };
        *self.failed = Some(Failed { why, page: fault });
        Err(MemFault)
    }

    /// Translates the whole of `addr..addr + len` (at most 4 bytes) before any of it is used.
    fn pieces(&mut self, addr: u64, len: usize) -> Result<Pieces, MemFault> {
        let linear = addr & self.linear_mask;
        let room = usize::try_from(0x1000 - (linear & 0xfff)).map_err(|_| MemFault)?;
        let first = len.min(room);
        let at = self.page(linear)?;
        let rest = if first < len {
            let next = linear.wrapping_add(first as u64) & self.linear_mask;
            (self.page(next)?, len - first)
        } else {
            (0, 0)
        };
        Ok([(at, first), rest])
    }
}

impl<H: Hypervisor> StringMemory for Paged<'_, H> {
    fn read(&mut self, addr: u64, out: &mut [u8]) -> Result<(), MemFault> {
        let [(at, first), (next, rest)] = self.pieces(addr, out.len())?;
        let (head, tail) = out.split_at_mut(first);
        self.physical.read(at, head)?;
        if rest > 0 {
            self.physical.read(next, tail)?;
        }
        Ok(())
    }

    fn write(&mut self, addr: u64, data: &[u8]) -> Result<(), MemFault> {
        let [(at, first), (next, rest)] = self.pieces(addr, data.len())?;
        let (head, tail) = data.split_at(first);
        if rest > 0 {
            // Both halves must be inside guest memory before either is written.
            let mut probe = [0u8; 4];
            self.physical.read(at, &mut probe[..first])?;
            self.physical.read(next, &mut probe[..rest])?;
        }
        self.physical.write(at, head)?;
        if rest > 0 {
            self.physical.write(next, tail)?;
        }
        Ok(())
    }

    fn probe_write(&mut self, addr: u64, len: usize) -> Result<(), MemFault> {
        self.pieces(addr, len).map(drop)
    }
}

#[cfg(test)]
mod tests;
