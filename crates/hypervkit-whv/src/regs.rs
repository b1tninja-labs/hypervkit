//! Register names and the 32-bit protected-mode entry state.
//!
//! The values are those of `WHV_REGISTER_NAME` in the Windows SDK 10.0.26100.0 header `WinHvPlatformDefs.h`
//! (`docs/sources.md`, S9), read in place at `C:\Program Files (x86)\Windows Kits\10\Include\10.0.26100.0\um`; the
//! header lines are cited beside each group. Nothing here calls the platform and nothing here is `unsafe`.

use crate::{HResult, Partition, RegisterValue, reg};

/// A `WHV_REGISTER_NAME` this crate can name: the general-purpose registers, `Rip`, `Rflags`, the segment, table and
/// control registers and `Efer` (the vector, floating-point and other MSR names of the header are not listed).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u32)]
pub enum RegisterName {
    /// `WHvX64RegisterRax` (header line 35).
    Rax = 0x0000_0000,
    /// `WHvX64RegisterRcx` (line 36).
    Rcx = 0x0000_0001,
    /// `WHvX64RegisterRdx` (line 37).
    Rdx = 0x0000_0002,
    /// `WHvX64RegisterRbx` (line 38).
    Rbx = 0x0000_0003,
    /// `WHvX64RegisterRsp` (line 39).
    Rsp = 0x0000_0004,
    /// `WHvX64RegisterRbp` (line 40).
    Rbp = 0x0000_0005,
    /// `WHvX64RegisterRsi` (line 41).
    Rsi = 0x0000_0006,
    /// `WHvX64RegisterRdi` (line 42).
    Rdi = 0x0000_0007,
    /// `WHvX64RegisterR8` (line 43).
    R8 = 0x0000_0008,
    /// `WHvX64RegisterR9` (line 44).
    R9 = 0x0000_0009,
    /// `WHvX64RegisterR10` (line 45).
    R10 = 0x0000_000A,
    /// `WHvX64RegisterR11` (line 46).
    R11 = 0x0000_000B,
    /// `WHvX64RegisterR12` (line 47).
    R12 = 0x0000_000C,
    /// `WHvX64RegisterR13` (line 48).
    R13 = 0x0000_000D,
    /// `WHvX64RegisterR14` (line 49).
    R14 = 0x0000_000E,
    /// `WHvX64RegisterR15` (line 50).
    R15 = 0x0000_000F,
    /// `WHvX64RegisterRip` (line 51).
    Rip = 0x0000_0010,
    /// `WHvX64RegisterRflags` (line 52).
    Rflags = 0x0000_0011,
    /// `WHvX64RegisterEs` (line 55).
    Es = 0x0000_0012,
    /// `WHvX64RegisterCs` (line 56).
    Cs = 0x0000_0013,
    /// `WHvX64RegisterSs` (line 57).
    Ss = 0x0000_0014,
    /// `WHvX64RegisterDs` (line 58).
    Ds = 0x0000_0015,
    /// `WHvX64RegisterFs` (line 59).
    Fs = 0x0000_0016,
    /// `WHvX64RegisterGs` (line 60).
    Gs = 0x0000_0017,
    /// `WHvX64RegisterLdtr` (line 61).
    Ldtr = 0x0000_0018,
    /// `WHvX64RegisterTr` (line 62).
    Tr = 0x0000_0019,
    /// `WHvX64RegisterIdtr` (line 65).
    Idtr = 0x0000_001A,
    /// `WHvX64RegisterGdtr` (line 66).
    Gdtr = 0x0000_001B,
    /// `WHvX64RegisterCr0` (line 69).
    Cr0 = 0x0000_001C,
    /// `WHvX64RegisterCr2` (line 70).
    Cr2 = 0x0000_001D,
    /// `WHvX64RegisterCr3` (line 71).
    Cr3 = 0x0000_001E,
    /// `WHvX64RegisterCr4` (line 72).
    Cr4 = 0x0000_001F,
    /// `WHvX64RegisterCr8` (line 73).
    Cr8 = 0x0000_0020,
    /// `WHvX64RegisterEfer` (line 122).
    Efer = 0x0000_2001,
}

impl RegisterName {
    /// Every name, in header order.
    pub const ALL: [RegisterName; 34] = [
        Self::Rax,
        Self::Rcx,
        Self::Rdx,
        Self::Rbx,
        Self::Rsp,
        Self::Rbp,
        Self::Rsi,
        Self::Rdi,
        Self::R8,
        Self::R9,
        Self::R10,
        Self::R11,
        Self::R12,
        Self::R13,
        Self::R14,
        Self::R15,
        Self::Rip,
        Self::Rflags,
        Self::Es,
        Self::Cs,
        Self::Ss,
        Self::Ds,
        Self::Fs,
        Self::Gs,
        Self::Ldtr,
        Self::Tr,
        Self::Idtr,
        Self::Gdtr,
        Self::Cr0,
        Self::Cr2,
        Self::Cr3,
        Self::Cr4,
        Self::Cr8,
        Self::Efer,
    ];

    /// The `WHV_REGISTER_NAME` value to pass to the platform.
    #[must_use]
    pub const fn value(self) -> u32 {
        self as u32
    }

    /// The name with this `WHV_REGISTER_NAME` value, or `None` if this crate does not list it.
    #[must_use]
    pub fn from_value(value: u32) -> Option<Self> {
        Self::ALL.iter().copied().find(|n| n.value() == value)
    }
}

impl From<RegisterName> for u32 {
    fn from(name: RegisterName) -> u32 {
        name.value()
    }
}

impl Partition {
    /// [`Partition::set_registers`] with typed names.
    ///
    /// # Errors
    ///
    /// As [`Partition::set_registers`].
    pub fn set_named_registers(
        &self,
        index: u32,
        registers: &[(RegisterName, RegisterValue)],
    ) -> Result<(), HResult> {
        let raw: Vec<(u32, RegisterValue)> =
            registers.iter().map(|(n, v)| (n.value(), *v)).collect();
        self.set_registers(index, &raw)
    }

    /// [`Partition::get_registers`] with typed names.
    ///
    /// # Errors
    ///
    /// As [`Partition::get_registers`].
    pub fn get_named_registers(
        &self,
        index: u32,
        names: &[RegisterName],
    ) -> Result<Vec<RegisterValue>, HResult> {
        let raw: Vec<u32> = names.iter().map(|n| n.value()).collect();
        self.get_registers(index, &raw)
    }
}

/// Selector of the flat 32-bit code segment: index 2 of the loader's four-entry GDT (`docs/hurd-plan.md` section 4, unconfirmed).
pub const CODE_SELECTOR: u16 = 0x10;
/// Selector of the flat 32-bit data segment: index 3 of the same table (bytes 24 to 31).
pub const DATA_SELECTOR: u16 = 0x18;
/// Segment attributes of a flat 32-bit code segment: type 0xB, non-system, present, `Default`, 4 KiB granularity. The
/// bit layout is `WHV_X64_SEGMENT_REGISTER` (header lines 924 to 947).
pub const CODE32_ATTRIBUTES: u16 = 0xC09B;
/// Segment attributes of a flat 32-bit read/write data segment (type 0x3).
pub const DATA32_ATTRIBUTES: u16 = 0xC093;
/// `CR0` with only `PE` (bit 0) set: protected mode, paging off. Same value as `hypervkit_boot::loader::ENTRY_CR0`
/// (a test compares them). The Multiboot reading (second-hand 0.6.96, unconfirmed by this session) requires `PG` clear
/// and `PE` set and says nothing of `ET`; `ET` (bit 4) is believed to be hardwired to 1 on current cores whatever is
/// written (from memory, **unconfirmed**), so it is left clear and the platform decides. Until a run shows WHP
/// refusing this value, the two crates agree on `0x1`; it used to be `0x11` here.
pub const CR0_PROTECTED: u64 = 0x1;
/// The limit of a 4 GiB flat segment as a page-granular `WHV_X64_SEGMENT_REGISTER::Limit`.
pub const FLAT_LIMIT: u32 = 0xFFFF_FFFF;
/// Limit of the loader's four-entry GDT (4 * 8 - 1 = 31): entries 0 and 1 null, entry 2 code (selector 0x10), entry 3
/// data (selector 0x18), so the last selector's descriptor ends at byte 31. Equal to `flat_gdt().len() - 1` in
/// `hypervkit_boot::loader` (a test compares them and decodes the selectors against it).
pub const GDT_LIMIT: u16 = 31;

/// What a 32-bit protected-mode entry takes from the loader.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Entry32 {
    /// `EIP`.
    pub eip: u32,
    /// `ESP`.
    pub esp: u32,
    /// `EAX` (a Multiboot loader passes its magic here).
    pub eax: u32,
    /// `EBX` (a Multiboot loader passes the information structure's address here).
    pub ebx: u32,
    /// Guest-physical address of the 32-byte flat GDT. Nothing in this crate writes it: the Multiboot
    /// layout of `hypervkit-boot` chooses the address, checks that it overlaps nothing and writes `flat_gdt()` there before the
    /// registers are set.
    pub gdt_base: u32,
}

impl Entry32 {
    /// The registers of a 32-bit protected-mode entry: `EFER` 0 (long mode off), `CR0` `PE` ([`CR0_PROTECTED`]), `CR3` and `CR4` 0
    /// (paging off), `RFLAGS` 2, flat 4 GiB code (`CS` 0x10, attributes 0xC09B) and data (`DS ES FS GS SS` 0x18,
    /// attributes 0xC093) segments with base 0, `GDTR` at [`Entry32::gdt_base`], `IDTR` empty, and the four arguments.
    ///
    /// Pure: nothing is sent to a partition. Whether WHP accepts this combination is **unconfirmed**: no run has set it.
    #[must_use]
    pub fn registers(&self) -> Vec<(u32, RegisterValue)> {
        let code = RegisterValue::segment(0, FLAT_LIMIT, CODE_SELECTOR, CODE32_ATTRIBUTES);
        let data = RegisterValue::segment(0, FLAT_LIMIT, DATA_SELECTOR, DATA32_ATTRIBUTES);
        vec![
            (reg::RAX, RegisterValue::from_u64(u64::from(self.eax))),
            (reg::RBX, RegisterValue::from_u64(u64::from(self.ebx))),
            (reg::RSP, RegisterValue::from_u64(u64::from(self.esp))),
            (reg::RIP, RegisterValue::from_u64(u64::from(self.eip))),
            (reg::RFLAGS, RegisterValue::from_u64(2)),
            (reg::CS, code),
            (reg::SS, data),
            (reg::DS, data),
            (reg::ES, data),
            (reg::FS, data),
            (reg::GS, data),
            (
                reg::GDTR,
                RegisterValue::table(u64::from(self.gdt_base), GDT_LIMIT),
            ),
            (reg::IDTR, RegisterValue::table(0, 0)),
            (reg::CR0, RegisterValue::from_u64(CR0_PROTECTED)),
            (reg::CR3, RegisterValue::from_u64(0)),
            (reg::CR4, RegisterValue::from_u64(0)),
            (reg::EFER, RegisterValue::from_u64(0)),
        ]
    }
}

#[cfg(test)]
mod tests;
