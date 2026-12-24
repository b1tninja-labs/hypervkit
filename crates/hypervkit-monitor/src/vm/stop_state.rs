//! Where processor 0 was when a run ended: its registers, the code bytes there, the top of its stack and the return
//! addresses reachable through the frame-pointer chain. A diagnostic for a Multiboot kernel that goes quiet; it reads the
//! processor and guest memory and changes neither.
//!
//! It is one sample, taken after the run stopped, so it can land in an interrupt handler or an idle loop. The frame chain
//! means something only for code that keeps frame pointers, which nothing here checks.

use hypervkit_whv::{RegisterName, RegisterValue};
use std::fmt::Write as _;

/// Code bytes read at the instruction pointer.
const CODE_BYTES: usize = 16;
/// 32-bit words read from the top of the stack.
const STACK_WORDS: u32 = 32;
/// Most frames followed, so that a chain the guest made circular ends.
const MAX_FRAMES: usize = 16;

const NAMES: [RegisterName; 10] = [
    RegisterName::Rip,
    RegisterName::Rsp,
    RegisterName::Rbp,
    RegisterName::Rflags,
    RegisterName::Cs,
    RegisterName::Ss,
    RegisterName::Cr0,
    RegisterName::Cr2,
    RegisterName::Cr3,
    RegisterName::Efer,
];

/// A segment register's base, selector and long-mode bit (`WHV_X64_SEGMENT_REGISTER`).
fn segment(value: &RegisterValue) -> (u64, u16, bool) {
    let b = value.0;
    let base = u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
    let selector = u16::from_le_bytes([b[12], b[13]]);
    let long = u16::from_le_bytes([b[14], b[15]]) & (1 << 13) != 0;
    (base, selector, long)
}

/// The text, or `None` if the registers cannot be read.
///
/// `registers` reads processor 0, `translate` turns a linear address into a guest-physical one through the guest's page
/// tables (asked only while `CR0.PG` is set) and `read` reads guest RAM at a guest-physical address.
pub(crate) fn text(
    registers: impl Fn(&[u32]) -> Option<Vec<RegisterValue>>,
    translate: impl Fn(u64) -> Option<u64>,
    read: impl Fn(u64, usize) -> Option<Vec<u8>>,
) -> Option<String> {
    let names = NAMES.map(|n| n as u32);
    let values = registers(&names)?;
    let [rip, rsp, rbp, rflags, cs, ss, cr0, cr2, cr3, efer] = values.as_slice() else {
        return None;
    };
    let (rip, rsp, rbp) = (rip.as_u64(), rsp.as_u64(), rbp.as_u64());
    let (rflags, cr0, cr2, cr3) = (rflags.as_u64(), cr0.as_u64(), cr2.as_u64(), cr3.as_u64());
    let (cs_base, cs_selector, cs_long) = segment(cs);
    let (ss_base, ss_selector, _) = segment(ss);
    let paging = cr0 & (1 << 31) != 0;
    // One byte at a time would be a translation per byte; a range is translated page by page instead.
    let read_linear = |linear: u64, len: usize| -> Option<Vec<u8>> {
        let mut out = Vec::with_capacity(len);
        while out.len() < len {
            let at = linear.checked_add(out.len() as u64)?;
            let gpa = if paging { translate(at)? } else { at };
            let in_page = 0x1000 - (at & 0xfff) as usize;
            out.extend(read(gpa, in_page.min(len - out.len()))?);
        }
        Some(out)
    };
    let word = |linear: u64| -> Option<u32> {
        let b = read_linear(linear, 4)?;
        Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    };

    let mut out = String::from("stop state (processor 0, one sample at the end of the run):\n");
    let _ = writeln!(
        out,
        "  eip {rip:#010x} cs {cs_selector:#06x} (cpl {}) base {cs_base:#x}; esp {rsp:#010x} ss {ss_selector:#06x} base {ss_base:#x}; ebp {rbp:#010x}",
        cs_selector & 3
    );
    let _ = writeln!(
        out,
        "  eflags {rflags:#x} (if {}); cr0 {cr0:#x} (pg {}) cr2 {cr2:#x} cr3 {cr3:#x}; efer {:#x}",
        u8::from(rflags & (1 << 9) != 0),
        u8::from(paging),
        efer.as_u64()
    );
    if cs_long {
        out.push_str("  64-bit code: the code, stack and frames are not read\n");
        return Some(out);
    }
    match read_linear(cs_base.wrapping_add(rip) & 0xffff_ffff, CODE_BYTES) {
        Some(bytes) => {
            out.push_str("  code at eip:");
            for b in bytes {
                let _ = write!(out, " {b:02x}");
            }
            out.push('\n');
        }
        None => out.push_str("  code at eip: not readable\n"),
    }
    out.push_str("  stack:");
    let mut shown = 0;
    for i in 0..STACK_WORDS {
        let Some(w) = word(ss_base.wrapping_add(rsp + u64::from(i) * 4) & 0xffff_ffff) else {
            break;
        };
        let _ = write!(out, " {w:08x}");
        shown += 1;
    }
    out.push_str(if shown == 0 { " not readable\n" } else { "\n" });
    out.push_str("  return addresses by ebp chain:");
    let mut frame = rbp;
    for _ in 0..MAX_FRAMES {
        if frame == 0 {
            break;
        }
        let linear = ss_base.wrapping_add(frame) & 0xffff_ffff;
        let (Some(next), Some(ret)) = (word(linear), word(linear + 4)) else {
            break;
        };
        let _ = write!(out, " {ret:08x}");
        // A caller's frame is higher on the stack; anything else is not a chain.
        if u64::from(next) <= frame {
            break;
        }
        frame = u64::from(next);
    }
    out.push('\n');
    Some(out)
}

#[cfg(test)]
mod tests;
