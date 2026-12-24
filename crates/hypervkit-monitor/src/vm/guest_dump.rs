//! A copy of the guest after a run: its RAM as a raw file and every processor's registers as text. For reading a guest
//! that went quiet (what a thread is blocked on, where its stack is) without booting it again. It reads the processors
//! and guest RAM after the run has stopped and changes neither.
//!
//! The RAM file is the guest's RAM from guest-physical 0, byte for byte, so a file offset is a guest-physical address. It
//! holds only RAM, not device windows, and its contents are guest data, untrusted. The register text lists, per
//! processor, the registers `WHvGetVirtualProcessorRegisters` returned; a segment is decoded from the layout
//! `stop_state` already uses (base, limit, selector, attributes), a table register is shown raw because its layout here is
//! **unconfirmed (from memory)**.

use hypervkit_whv::{RegisterName, RegisterValue};
use std::fmt::Write as _;
use std::io::{self, Write};

/// RAM is written in pieces of this size, so that a large guest is never held twice in host memory.
const CHUNK: usize = 1 << 20;

/// What a dump wrote.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuestDump {
    /// Bytes of RAM written (the guest's RAM size).
    pub ram_bytes: u64,
    /// The register text, one block per processor.
    pub registers: String,
}

const fn label(name: RegisterName) -> &'static str {
    match name {
        RegisterName::Rax => "rax",
        RegisterName::Rcx => "rcx",
        RegisterName::Rdx => "rdx",
        RegisterName::Rbx => "rbx",
        RegisterName::Rsp => "rsp",
        RegisterName::Rbp => "rbp",
        RegisterName::Rsi => "rsi",
        RegisterName::Rdi => "rdi",
        RegisterName::R8 => "r8",
        RegisterName::R9 => "r9",
        RegisterName::R10 => "r10",
        RegisterName::R11 => "r11",
        RegisterName::R12 => "r12",
        RegisterName::R13 => "r13",
        RegisterName::R14 => "r14",
        RegisterName::R15 => "r15",
        RegisterName::Rip => "rip",
        RegisterName::Rflags => "rflags",
        RegisterName::Es => "es",
        RegisterName::Cs => "cs",
        RegisterName::Ss => "ss",
        RegisterName::Ds => "ds",
        RegisterName::Fs => "fs",
        RegisterName::Gs => "gs",
        RegisterName::Ldtr => "ldtr",
        RegisterName::Tr => "tr",
        RegisterName::Idtr => "idtr",
        RegisterName::Gdtr => "gdtr",
        RegisterName::Cr0 => "cr0",
        RegisterName::Cr2 => "cr2",
        RegisterName::Cr3 => "cr3",
        RegisterName::Cr4 => "cr4",
        RegisterName::Cr8 => "cr8",
        RegisterName::Efer => "efer",
    }
}

/// Whether the register is a segment register (decoded) rather than a 64-bit value.
const fn is_segment(name: RegisterName) -> bool {
    matches!(
        name,
        RegisterName::Es
            | RegisterName::Cs
            | RegisterName::Ss
            | RegisterName::Ds
            | RegisterName::Fs
            | RegisterName::Gs
            | RegisterName::Ldtr
            | RegisterName::Tr
    )
}

/// Whether the register is a descriptor-table register (shown raw).
const fn is_table(name: RegisterName) -> bool {
    matches!(name, RegisterName::Idtr | RegisterName::Gdtr)
}

fn hex(bytes: &[u8; 16]) -> String {
    bytes.iter().fold(String::with_capacity(32), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// The text for `cpus` processors. `registers(vp, names)` reads one processor's registers; a processor it cannot read
/// gets a line saying so, not a guess.
pub(crate) fn registers_text(
    cpus: u32,
    registers: impl Fn(u32, &[u32]) -> Option<Vec<RegisterValue>>,
) -> String {
    let names: Vec<u32> = RegisterName::ALL.iter().map(|n| n.value()).collect();
    let mut out = String::new();
    for vp in 0..cpus {
        let _ = writeln!(out, "processor {vp}:");
        let Some(values) = registers(vp, &names).filter(|v| v.len() == names.len()) else {
            let _ = writeln!(out, "  registers could not be read");
            continue;
        };
        for (name, value) in RegisterName::ALL.iter().copied().zip(&values) {
            let b = &value.0;
            if is_segment(name) {
                let base = u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
                let limit = u32::from_le_bytes([b[8], b[9], b[10], b[11]]);
                let selector = u16::from_le_bytes([b[12], b[13]]);
                let attributes = u16::from_le_bytes([b[14], b[15]]);
                let _ = writeln!(
                    out,
                    "  {:<6} base {base:#x} limit {limit:#x} selector {selector:#06x} attributes {attributes:#06x}",
                    label(name)
                );
            } else if is_table(name) {
                let _ = writeln!(
                    out,
                    "  {:<6} raw {} (layout unconfirmed)",
                    label(name),
                    hex(b)
                );
            } else {
                let _ = writeln!(out, "  {:<6} {:#x}", label(name), value.as_u64());
            }
        }
    }
    out
}

/// Writes `len` bytes of guest RAM from guest-physical 0 to `out` in pieces. `read(offset, len)` is guest RAM; a piece it
/// cannot return ends the dump with an error, so a short file never passes for a whole one.
pub(crate) fn write_ram(
    len: usize,
    read: impl Fn(usize, usize) -> Option<Vec<u8>>,
    out: &mut dyn Write,
) -> io::Result<u64> {
    let mut at = 0usize;
    while at < len {
        let take = CHUNK.min(len - at);
        let piece = read(at, take).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::UnexpectedEof,
                format!("guest RAM could not be read at offset {at:#x}"),
            )
        })?;
        out.write_all(&piece)?;
        at += take;
    }
    out.flush()?;
    Ok(len as u64)
}

#[cfg(test)]
mod tests;
