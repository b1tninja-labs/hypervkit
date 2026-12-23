//! The I/O port exit context, decoded: the string-instruction fields `IoAccess::decode` in `hypervkit-monitor` leaves out.
//!
//! `WHV_X64_IO_PORT_ACCESS_CONTEXT` is 96 bytes (`WinHvPlatformDefs.h:2963-2980`, `C_ASSERT` at `:2982`): `InstructionByteCount`
//! u8 at +0, three reserved bytes, `InstructionBytes[16]` at +4, `AccessInfo` u32 at +20, `PortNumber` u16 at +24,
//! `Reserved2[3]` at +26, `Rax` at +32, `Rcx` at +40, `Rsi` at +48, `Rdi` at +56, `Ds` (a 16-byte
//! `WHV_X64_SEGMENT_REGISTER`, `:924-947`) at +64 and `Es` at +80. `WHV_X64_IO_PORT_ACCESS_INFO` (`:2947-2959`) has
//! `IsWrite` bit 0, `AccessSize` bits 1 to 3, `StringOp` bit 4 and `RepPrefix` bit 5. Windows SDK 10.0.26100.0, read in
//! place 2026-12-19 (`docs/sources.md` S9). The union starts at byte 48 of the 224-byte exit context, so the whole
//! context is words 6 to 17 of it; [`ExitContext`](crate::ExitContext) keeps only the first eight union words, which is
//! why this decode takes the longer slice itself.
//!
//! Pure: nothing here calls the platform, and nothing is `unsafe`.

use crate::SegmentInfo;

/// Words (u64) of the union a full decode needs: 96 bytes.
pub const IO_CONTEXT_WORDS: usize = 12;

/// `WHV_X64_SEGMENT_REGISTER.Attributes` bit 13 (`Long`) and bit 14 (`Default`), `WinHvPlatformDefs.h:940-941`.
const SEG_LONG: u16 = 1 << 13;
const SEG_DEFAULT: u16 = 1 << 14;

/// The segment named by a segment-override prefix byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SegmentOverride {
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

/// A decoded `WHV_X64_IO_PORT_ACCESS_CONTEXT`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IoPortContext {
    /// `InstructionByteCount`, as reported (at most 16 is meaningful).
    pub instruction_byte_count: u8,
    /// `InstructionBytes`; only the first `instruction_byte_count` are valid.
    pub instruction_bytes: [u8; 16],
    /// `AccessInfo.IsWrite`: `out`/`outs` when set.
    pub is_write: bool,
    /// `AccessInfo.AccessSize`, the raw 3 bits (the width in bytes for 1, 2 and 4; see [`IoPortContext::size_bytes`]).
    pub access_size: u8,
    /// `AccessInfo.StringOp`: `ins` or `outs`.
    pub string_op: bool,
    /// `AccessInfo.RepPrefix`.
    pub rep_prefix: bool,
    /// `PortNumber`.
    pub port: u16,
    /// `Rax`.
    pub rax: u64,
    /// `Rcx`.
    pub rcx: u64,
    /// `Rsi`.
    pub rsi: u64,
    /// `Rdi`.
    pub rdi: u64,
    /// `Ds`.
    pub ds: SegmentInfo,
    /// `Es`.
    pub es: SegmentInfo,
    /// `WHV_VP_EXIT_CONTEXT.ExecutionState` (`Cpl` bits 0-1, `Cr0Pe` bit 2, `EferLma` bit 4). Zero from
    /// [`IoPortContext::decode`], which sees only the union; [`ExitContext`](crate::ExitContext) fills it in.
    pub execution_state: u16,
    /// `WHV_VP_EXIT_CONTEXT.Cs`. Empty from [`IoPortContext::decode`] for the same reason.
    pub cs: SegmentInfo,
}

const EMPTY_SEGMENT: SegmentInfo = SegmentInfo {
    base: 0,
    limit: 0,
    selector: 0,
    attributes: 0,
};

/// A segment register from its two words (`Base`; `Limit` | `Selector` << 32 | `Attributes` << 48).
fn segment(base: u64, rest: u64) -> SegmentInfo {
    SegmentInfo {
        base,
        limit: u32::try_from(rest & 0xffff_ffff).unwrap_or(0),
        selector: u16::try_from((rest >> 32) & 0xffff).unwrap_or(0),
        attributes: u16::try_from(rest >> 48).unwrap_or(0),
    }
}

impl IoPortContext {
    /// Decodes the exit union (`words[0]` is the first word of the union, byte 48 of the exit context). `None` when
    /// fewer than [`IO_CONTEXT_WORDS`] words are given; extra words are ignored. Every bit pattern of the right
    /// length decodes.
    #[must_use]
    pub fn decode(words: &[u64]) -> Option<Self> {
        let w = words.get(..IO_CONTEXT_WORDS)?;
        let byte = |offset: usize| w[offset / 8].to_le_bytes()[offset % 8];
        let mut instruction_bytes = [0u8; 16];
        for (i, b) in instruction_bytes.iter_mut().enumerate() {
            *b = byte(4 + i);
        }
        let info = u32::try_from(w[2] >> 32).unwrap_or(0);
        Some(Self {
            instruction_byte_count: byte(0),
            instruction_bytes,
            is_write: info & 1 != 0,
            access_size: u8::try_from((info >> 1) & 7).unwrap_or(0),
            string_op: info & (1 << 4) != 0,
            rep_prefix: info & (1 << 5) != 0,
            port: u16::try_from(w[3] & 0xffff).unwrap_or(0),
            rax: w[4],
            rcx: w[5],
            rsi: w[6],
            rdi: w[7],
            ds: segment(w[8], w[9]),
            es: segment(w[10], w[11]),
            execution_state: 0,
            cs: EMPTY_SEGMENT,
        })
    }

    /// The same context with the code segment and execution state of the `WHV_VP_EXIT_CONTEXT` ahead of the union.
    #[must_use]
    pub fn with_vp_context(mut self, execution_state: u16, cs: SegmentInfo) -> Self {
        self.execution_state = execution_state;
        self.cs = cs;
        self
    }

    /// The element width in bytes: 1, 2 or 4, and `None` for any other value of the 3-bit field.
    #[must_use]
    pub fn size_bytes(&self) -> Option<u8> {
        matches!(self.access_size, 1 | 2 | 4).then_some(self.access_size)
    }

    /// The valid instruction bytes (at most 16, whatever the reported count).
    #[must_use]
    pub fn instruction(&self) -> &[u8] {
        &self.instruction_bytes[..usize::from(self.instruction_byte_count).min(16)]
    }

    /// `ExecutionState.Cr0Pe`.
    #[must_use]
    pub fn cr0_pe(&self) -> bool {
        self.execution_state & 4 != 0
    }

    /// `ExecutionState.EferLma`.
    #[must_use]
    pub fn efer_lma(&self) -> bool {
        self.execution_state & 0x10 != 0
    }

    /// 64-bit mode: long mode active and the code segment's `Long` bit set. The processor ignores the `Ds` and `Es`
    /// bases there.
    #[must_use]
    pub fn mode_64(&self) -> bool {
        self.efer_lma() && self.cs.attributes & SEG_LONG != 0
    }

    /// The legacy prefixes at the front of the instruction bytes: whether `0x67` (address size) is among them and the
    /// last segment override. Scanning stops at the first byte that is not a legacy prefix; with no instruction bytes
    /// reported nothing is seen, so a prefix the platform did not report is **unconfirmed** absent.
    #[must_use]
    pub fn prefixes(&self) -> (bool, Option<SegmentOverride>) {
        let mut addr = false;
        let mut seg = None;
        for &b in self.instruction() {
            match b {
                0x26 => seg = Some(SegmentOverride::Es),
                0x2e => seg = Some(SegmentOverride::Cs),
                0x36 => seg = Some(SegmentOverride::Ss),
                0x3e => seg = Some(SegmentOverride::Ds),
                0x64 => seg = Some(SegmentOverride::Fs),
                0x65 => seg = Some(SegmentOverride::Gs),
                0x67 => addr = true,
                0x66 | 0xf2 | 0xf3 => {}
                _ => break,
            }
        }
        (addr, seg)
    }

    /// The address width of the string instruction: 16, 32 or 64. The mode's default (64 in 64-bit mode; in protected
    /// mode the code segment's `Default` bit, 32 or 16; 16 in real mode), flipped by a `0x67` prefix (64 to 32, 32 to
    /// 16, 16 to 32). Virtual-8086 mode is not recognised (**unconfirmed**; it needs `RFLAGS.VM`).
    #[must_use]
    pub fn address_bits(&self) -> u8 {
        let default = if self.mode_64() {
            64
        } else if !self.cr0_pe() {
            16
        } else if self.cs.attributes & SEG_DEFAULT != 0 {
            32
        } else {
            16
        };
        if self.prefixes().0 {
            if default == 32 { 16 } else { 32 }
        } else {
            default
        }
    }
}

#[cfg(test)]
mod tests;
