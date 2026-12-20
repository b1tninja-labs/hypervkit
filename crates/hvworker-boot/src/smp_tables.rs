//! Processor-discovery tables for a Multiboot kernel that finds its application processors by scanning the BIOS area: an
//! Intel MultiProcessor Specification floating pointer with its configuration table, and a minimal ACPI set (RSDP revision
//! 2, an optional RSDT, an XSDT and a MADT). Pure: [`build`] returns `(guest-physical address, bytes)` pairs and touches
//! nothing.
//!
//! # Source status
//!
//! - **ACPI part: confirmed.** Read through `primarysource` `uefi_read` on 2026-12-20 (ACPI Specification 6.6): RSDP Table
//!   5.3 (§5.2.5.3: signature `"RSD PTR "`, checksum over bytes 0 to 19 at offset 8, revision 2 at 15, `RsdtAddress` at 16,
//!   `Length` at 20, `XsdtAddress` at 24, extended checksum over the whole table at 32); the RSDP search ranges (§5.2.5.1:
//!   16-byte boundaries in the first 1 KiB of the EBDA and in 0xE0000 to 0xFFFFF); the MADT (§5.2.12, Table 5.19: 36-byte
//!   header, local interrupt controller address at 36, flags at 40 with `PCAT_COMPAT` bit 0, structures from 44, revision 7);
//!   Processor Local APIC (§5.2.12.2, Table 5.22: type 0, length 8, UID, APIC id, flags with `Enabled` bit 0); I/O APIC
//!   (§5.2.12.3, Table 5.24: type 1, length 12, id, reserved, address, GSI base); Interrupt Source Override (§5.2.12.5,
//!   Tables 5.25 and 5.26: type 2, length 10, bus 0, source, GSI, MPS INTI flags, with the PIT example IRQ 0 to GSI 2).
//!   The XSDT and description header layouts (§5.2.6, §5.2.8) are the ones [`crate::acpi`] already cites.
//! - **MP part: unconfirmed (from memory).** The Intel MultiProcessor Specification is not in any served `primarysource`
//!   collection (`primarysource_collections`, 2026-12-20). Every MP layout fact below is **unconfirmed (from memory)** of
//!   version 1.4: the floating pointer, the configuration table header and the entry types 0 to 4. The one cross-check
//!   is indirect: ACPI Table 5.26 says its INTI flags "are identical to the flags used in the MPS version 1.4
//!   specification, Table 4-10", polarity in bits 1:0 and trigger in bits 3:2, which agrees with the flags written here.
//!
//! See `docs/smp-tables-2026-12-20.md` for every field, its status and what a kernel reads. Nothing here touches the VM;
//! the Multiboot boot mode places the result behind `--multiboot-smp-tables`. Whether gnumach finds its processors through
//! these tables is **unknown** until a guest boots.

// Counts are capped at 255 and lengths far below 2^32.
#![allow(clippy::cast_possible_truncation)]

use core::fmt;

/// Most vCPUs accepted (APIC ids 0 to 254; 255 is the xAPIC broadcast id).
pub const MAX_VCPUS: u16 = 255;
/// Highest usable xAPIC id.
pub const MAX_APIC_ID: u8 = 254;
/// First byte of the BIOS area.
pub const BIOS_AREA_START: u64 = 0xE_0000;
/// One past the last byte of the BIOS area.
pub const BIOS_AREA_END: u64 = 0x10_0000;
/// Start of the 64 KiB range where the MP floating pointer is searched on a BIOS-area layout (unconfirmed, from memory:
/// the specification names the first KiB of the EBDA, the last KiB of base memory and 0xF0000 to 0xFFFFF).
pub const MP_SCAN_START: u64 = 0xF_0000;
/// Number of bytes of an EBDA in which the floating pointer and the RSDP must start (ACPI §5.2.5.1: "the first 1 KB").
pub const EBDA_SCAN_LEN: u64 = 1024;
/// Required alignment of every placed structure (the scan step; also used for the others, stricter than they need).
pub const ALIGN: u64 = 16;
/// Default local APIC base (ACPI MADT field; also the architectural reset value of the APIC base).
pub const DEFAULT_LAPIC_BASE: u32 = 0xFEE0_0000;
/// Default I/O APIC base.
pub const DEFAULT_IOAPIC_BASE: u32 = 0xFEC0_0000;
/// Most ISA overrides a parameter set may carry (the 16 legacy interrupts).
pub const MAX_ISA_OVERRIDES: usize = 16;

/// Unconfirmed (from memory): MP floating pointer length, one paragraph.
pub const FPS_LEN: usize = 16;
/// Unconfirmed (from memory): MP configuration table header length.
pub const MPC_HEADER_LEN: usize = 44;
/// Unconfirmed (from memory): processor entry length (type 0).
pub const MP_CPU_ENTRY_LEN: usize = 20;
/// Unconfirmed (from memory): bus, I/O APIC, I/O interrupt and local interrupt entry length (types 1 to 4).
pub const MP_SMALL_ENTRY_LEN: usize = 8;
/// Unconfirmed (from memory): MP specification revision byte for version 1.4.
pub const MP_SPEC_REV: u8 = 4;
/// Unconfirmed (from memory): local APIC version byte written into processor entries (integrated APIC, 0x10 range).
pub const LAPIC_VERSION: u8 = 0x14;
/// Unconfirmed (from memory): I/O APIC version byte written into the I/O APIC entry.
pub const IOAPIC_VERSION: u8 = 0x11;
/// Unconfirmed (from memory): default CPU signature (family 6) for processor entries.
pub const DEFAULT_CPU_SIGNATURE: u32 = 0x0000_0600;
/// Unconfirmed (from memory): default CPU feature flags (FPU, bit 0, and APIC, bit 9).
pub const DEFAULT_CPU_FEATURES: u32 = 0x0000_0201;

/// RSDP revision-2 length (ACPI §5.2.5.3).
pub const RSDP_LEN: usize = 36;
const SDT_HEADER_LEN: usize = 36;
const MADT_FIXED_LEN: usize = 44;
const MADT_LAPIC_LEN: usize = 8;
const MADT_IOAPIC_LEN: usize = 12;
const MADT_ISO_LEN: usize = 10;
/// MADT revision as printed in Table 5.19.
pub const MADT_REVISION: u8 = 7;
const OEM_ID6: &[u8; 6] = b"HVWRKR";
const OEM_ID8: &[u8; 8] = b"HVWORKER";
const OEM_TABLE_ID: &[u8; 8] = b"HVWSMP  ";
const MP_PRODUCT_ID: &[u8; 12] = b"HVWORKER-SMP";
const CREATOR_ID: &[u8; 4] = b"HVWR";

/// An ISA interrupt that does not sit on the I/O APIC input of the same number.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IsaOverride {
    /// ISA IRQ, 0 to 15.
    pub irq: u8,
    /// I/O APIC input (the MADT calls it the Global System Interrupt; the GSI base is 0), 0 to 255.
    pub pin: u32,
    /// MPS INTI flags: polarity bits 1:0 (00 conforms, 01 high, 11 low), trigger bits 3:2 (00 conforms, 01 edge, 11
    /// level); `10` in either field and bits 15:4 are refused.
    pub flags: u16,
}

/// What the tables describe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SmpParams {
    /// Number of vCPUs, 1 to [`MAX_VCPUS`].
    pub vcpus: u16,
    /// APIC id of the first (boot) processor; the others follow in steps of one.
    pub first_apic_id: u8,
    /// Local APIC base address; 4 KiB aligned.
    pub local_apic_base: u32,
    /// I/O APIC id; not required to differ from a processor's id, but the specification says ids are unique, so the
    /// default is the first id past the processors (saturating at [`MAX_APIC_ID`]).
    pub ioapic_id: u8,
    /// I/O APIC base address; 4 KiB aligned, a different page from the local APIC.
    pub ioapic_base: u32,
    /// ISA overrides; the default is IRQ 0 to input 2.
    pub overrides: Vec<IsaOverride>,
    /// Processor signature for the MP processor entries.
    pub cpu_signature: u32,
    /// Feature flags for the MP processor entries.
    pub cpu_features: u32,
    /// Also build an RSDT (32-bit pointers) next to the XSDT, for a kernel that reads only the older root table.
    pub include_rsdt: bool,
}

impl SmpParams {
    /// The defaults for `vcpus` processors: APIC ids from 0, local APIC at 0xFEE00000, I/O APIC at 0xFEC00000 with the
    /// id after the processors, IRQ 0 on input 2, and an RSDT as well.
    #[must_use]
    pub fn new(vcpus: u16) -> Self {
        Self {
            vcpus,
            first_apic_id: 0,
            local_apic_base: DEFAULT_LAPIC_BASE,
            ioapic_id: u8::try_from(vcpus).unwrap_or(MAX_APIC_ID).min(MAX_APIC_ID),
            ioapic_base: DEFAULT_IOAPIC_BASE,
            overrides: vec![IsaOverride {
                irq: 0,
                pin: 2,
                flags: 0,
            }],
            cpu_signature: DEFAULT_CPU_SIGNATURE,
            cpu_features: DEFAULT_CPU_FEATURES,
            include_rsdt: true,
        }
    }
}

/// Where the MP structures go.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MpAt {
    /// Floating pointer (16 bytes).
    pub fps: u64,
    /// Configuration table.
    pub mpc: u64,
}

/// Where the ACPI structures go.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AcpiAt {
    /// RSDP (36 bytes).
    pub rsdp: u64,
    /// RSDT; required exactly when [`SmpParams::include_rsdt`] is set.
    pub rsdt: Option<u64>,
    /// XSDT.
    pub xsdt: u64,
    /// MADT.
    pub madt: u64,
}

/// The memory the structures may occupy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Area {
    /// 0xE0000 to 0xFFFFF. The floating pointer must lie in 0xF0000 to 0xFFFFF, the RSDP anywhere in the area.
    Bios,
    /// An extended BIOS data area `[base, base + len)` below 0xA0000 and at or above 0x80000. The floating pointer and the
    /// RSDP must lie within its first 1024 bytes; the other structures anywhere inside.
    Ebda {
        /// First byte; 16-byte aligned.
        base: u64,
        /// Length in bytes.
        len: u64,
    },
}

/// Which structures go where.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Layout {
    /// The area every structure must be inside.
    pub area: Area,
    /// The MP tables, or none.
    pub mp: Option<MpAt>,
    /// The ACPI tables, or none.
    pub acpi: Option<AcpiAt>,
}

/// The size of each structure for a parameter set, so a caller can choose addresses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sizes {
    /// MP floating pointer.
    pub fps: usize,
    /// MP configuration table.
    pub mpc: usize,
    /// RSDP.
    pub rsdp: usize,
    /// RSDT (0 when not built).
    pub rsdt: usize,
    /// XSDT.
    pub xsdt: usize,
    /// MADT.
    pub madt: usize,
}

/// Why a parameter set or a layout was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SmpError {
    /// `vcpus` is 0 or above [`MAX_VCPUS`].
    BadVcpuCount(u16),
    /// The APIC ids `first..first + vcpus` do not fit 0 to [`MAX_APIC_ID`].
    ApicIdRange,
    /// The I/O APIC id is 255.
    BadIoApicId,
    /// An APIC base is not 4 KiB aligned, is 0, or both are in the same page.
    BadApicBase,
    /// More than [`MAX_ISA_OVERRIDES`] overrides, a duplicate IRQ, an IRQ above 15 or a pin above 255.
    BadOverride,
    /// An override's flags use a reserved encoding.
    BadOverrideFlags,
    /// The layout names no structure.
    NothingToBuild,
    /// An RSDT address is missing or given although the parameters say otherwise.
    RsdtMismatch,
    /// The EBDA area is malformed (unaligned, empty, or outside 0x80000 to 0xA0000).
    BadArea,
    /// An address is not 16-byte aligned.
    Misaligned(&'static str),
    /// A structure is not wholly inside the area.
    OutOfArea(&'static str),
    /// The floating pointer or the RSDP is outside the range an OS scans.
    OutsideScanRange(&'static str),
    /// Two structures overlap.
    Overlap(&'static str, &'static str),
}

impl fmt::Display for SmpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadVcpuCount(n) => write!(f, "vcpu count {n} is outside 1 to {MAX_VCPUS}"),
            Self::ApicIdRange => write!(f, "APIC ids do not fit 0 to {MAX_APIC_ID}"),
            Self::BadIoApicId => write!(f, "I/O APIC id 255 is the broadcast id"),
            Self::BadApicBase => write!(f, "APIC base zero, unaligned, or both in one page"),
            Self::BadOverride => write!(f, "ISA override out of range, duplicated or too many"),
            Self::BadOverrideFlags => write!(f, "ISA override flags use a reserved encoding"),
            Self::NothingToBuild => write!(f, "layout names neither MP nor ACPI tables"),
            Self::RsdtMismatch => write!(f, "RSDT address and include_rsdt disagree"),
            Self::BadArea => write!(f, "EBDA area malformed"),
            Self::Misaligned(w) => write!(f, "{w} is not 16-byte aligned"),
            Self::OutOfArea(w) => write!(f, "{w} is not inside the area"),
            Self::OutsideScanRange(w) => write!(f, "{w} is outside the range an OS scans"),
            Self::Overlap(a, b) => write!(f, "{a} overlaps {b}"),
        }
    }
}

impl std::error::Error for SmpError {}

fn validate(p: &SmpParams) -> Result<(), SmpError> {
    if p.vcpus == 0 || p.vcpus > MAX_VCPUS {
        return Err(SmpError::BadVcpuCount(p.vcpus));
    }
    if u16::from(p.first_apic_id) + p.vcpus - 1 > u16::from(MAX_APIC_ID) {
        return Err(SmpError::ApicIdRange);
    }
    if p.ioapic_id == 0xFF {
        return Err(SmpError::BadIoApicId);
    }
    if p.local_apic_base == 0
        || p.ioapic_base == 0
        || p.local_apic_base & 0xFFF != 0
        || p.ioapic_base & 0xFFF != 0
        || p.local_apic_base == p.ioapic_base
    {
        return Err(SmpError::BadApicBase);
    }
    if p.overrides.len() > MAX_ISA_OVERRIDES {
        return Err(SmpError::BadOverride);
    }
    let mut seen = 0u16;
    for o in &p.overrides {
        if o.irq > 15 || o.pin > 255 || seen & (1 << o.irq) != 0 {
            return Err(SmpError::BadOverride);
        }
        seen |= 1 << o.irq;
        if o.flags & 0xFFF0 != 0 || o.flags & 3 == 2 || (o.flags >> 2) & 3 == 2 {
            return Err(SmpError::BadOverrideFlags);
        }
    }
    Ok(())
}

/// The I/O interrupt entries of the MP table, as `(irq, pin, flags)`: every ISA IRQ on its own input unless overridden,
/// except an IRQ whose input an earlier IRQ already took (with the default IRQ 0 on input 2 that drops IRQ 2, the cascade).
fn irq_routes(p: &SmpParams) -> Vec<(u8, u8, u16)> {
    let mut taken = [false; 256];
    let mut routes = Vec::new();
    for irq in 0u8..16 {
        let (pin, flags) = p
            .overrides
            .iter()
            .find(|o| o.irq == irq)
            .map_or((u32::from(irq), 0), |o| (o.pin, o.flags));
        let pin = pin as u8;
        if taken[usize::from(pin)] {
            continue;
        }
        taken[usize::from(pin)] = true;
        routes.push((irq, pin, flags));
    }
    routes
}

/// Whether an ExtINT entry for input 0 is emitted (only when no IRQ took input 0).
fn extint_pin0(routes: &[(u8, u8, u16)]) -> bool {
    routes.iter().all(|r| r.1 != 0)
}

/// The size of every structure, after validating `params`.
///
/// # Errors
/// Any [`SmpError`] that [`build`] gives for the parameters alone.
pub fn sizes(params: &SmpParams) -> Result<Sizes, SmpError> {
    validate(params)?;
    let n = usize::from(params.vcpus);
    let routes = irq_routes(params);
    let mpc = MPC_HEADER_LEN
        + n * MP_CPU_ENTRY_LEN
        + MP_SMALL_ENTRY_LEN * (1 + 1 + routes.len() + usize::from(extint_pin0(&routes)) + 2);
    let madt = MADT_FIXED_LEN
        + n * MADT_LAPIC_LEN
        + MADT_IOAPIC_LEN
        + params.overrides.len() * MADT_ISO_LEN;
    Ok(Sizes {
        fps: FPS_LEN,
        mpc,
        rsdp: RSDP_LEN,
        rsdt: if params.include_rsdt {
            SDT_HEADER_LEN + 4
        } else {
            0
        },
        xsdt: SDT_HEADER_LEN + 8,
        madt,
    })
}

fn fix_checksum(bytes: &mut [u8], at: usize, over: usize) {
    bytes[at] = 0;
    let sum = bytes[..over].iter().fold(0u8, |a, b| a.wrapping_add(*b));
    bytes[at] = 0u8.wrapping_sub(sum);
}

fn mp_table(p: &SmpParams) -> Vec<u8> {
    let routes = irq_routes(p);
    let mut t = vec![0u8; MPC_HEADER_LEN];
    t[0..4].copy_from_slice(b"PCMP");
    t[6] = MP_SPEC_REV;
    t[8..16].copy_from_slice(OEM_ID8);
    t[16..28].copy_from_slice(MP_PRODUCT_ID);
    t[36..40].copy_from_slice(&p.local_apic_base.to_le_bytes());
    let mut count = 0u16;
    for i in 0..p.vcpus {
        let mut e = [0u8; MP_CPU_ENTRY_LEN];
        e[0] = 0;
        e[1] = p.first_apic_id + i as u8;
        e[2] = LAPIC_VERSION;
        // Bit 0 enabled, bit 1 bootstrap processor.
        e[3] = if i == 0 { 0b11 } else { 0b01 };
        e[4..8].copy_from_slice(&p.cpu_signature.to_le_bytes());
        e[8..12].copy_from_slice(&p.cpu_features.to_le_bytes());
        t.extend_from_slice(&e);
        count += 1;
    }
    // Bus 0, "ISA   ".
    t.extend_from_slice(&[1, 0, b'I', b'S', b'A', b' ', b' ', b' ']);
    count += 1;
    // I/O APIC, enabled.
    let mut io = [2, p.ioapic_id, IOAPIC_VERSION, 1, 0, 0, 0, 0];
    io[4..8].copy_from_slice(&p.ioapic_base.to_le_bytes());
    t.extend_from_slice(&io);
    count += 1;
    // I/O interrupt entries: type 3, interrupt type (0 INT, 3 ExtINT), flags, source bus, source irq, I/O APIC, input.
    for (irq, pin, flags) in &routes {
        let f = flags.to_le_bytes();
        t.extend_from_slice(&[3, 0, f[0], f[1], 0, *irq, p.ioapic_id, *pin]);
        count += 1;
    }
    if extint_pin0(&routes) {
        t.extend_from_slice(&[3, 3, 0, 0, 0, 0, p.ioapic_id, 0]);
        count += 1;
    }
    // Local interrupt entries: type 4, interrupt type, flags, bus, irq, local APIC id (0xFF all), input (LINT0, LINT1).
    t.extend_from_slice(&[4, 3, 0, 0, 0, 0, 0xFF, 0]);
    t.extend_from_slice(&[4, 1, 0, 0, 0, 0, 0xFF, 1]);
    count += 2;
    t[34..36].copy_from_slice(&count.to_le_bytes());
    let len = t.len() as u16;
    t[4..6].copy_from_slice(&len.to_le_bytes());
    let len = t.len();
    fix_checksum(&mut t, 7, len);
    t
}

fn floating_pointer(mpc: u64) -> Vec<u8> {
    let mut t = vec![0u8; FPS_LEN];
    t[0..4].copy_from_slice(b"_MP_");
    t[4..8].copy_from_slice(&(mpc as u32).to_le_bytes());
    t[8] = 1;
    t[9] = MP_SPEC_REV;
    // Bytes 11 (default configuration number, 0 = a table follows) and 12 (bit 7: IMCR present, left clear) stay zero.
    fix_checksum(&mut t, 10, FPS_LEN);
    t
}

fn sdt_header(signature: [u8; 4], length: usize, revision: u8) -> Vec<u8> {
    let mut t = vec![0u8; length];
    t[0..4].copy_from_slice(&signature);
    t[4..8].copy_from_slice(&(length as u32).to_le_bytes());
    t[8] = revision;
    t[10..16].copy_from_slice(OEM_ID6);
    t[16..24].copy_from_slice(OEM_TABLE_ID);
    t[24..28].copy_from_slice(&1u32.to_le_bytes());
    t[28..32].copy_from_slice(CREATOR_ID);
    t[32..36].copy_from_slice(&1u32.to_le_bytes());
    t
}

fn madt(p: &SmpParams) -> Vec<u8> {
    let mut t = sdt_header(*b"APIC", MADT_FIXED_LEN, MADT_REVISION);
    t[36..40].copy_from_slice(&p.local_apic_base.to_le_bytes());
    // PCAT_COMPAT: a dual 8259 exists.
    t[40..44].copy_from_slice(&1u32.to_le_bytes());
    for i in 0..p.vcpus {
        let mut e = [0u8; MADT_LAPIC_LEN];
        e[1] = MADT_LAPIC_LEN as u8;
        e[2] = i as u8;
        e[3] = p.first_apic_id + i as u8;
        e[4..8].copy_from_slice(&1u32.to_le_bytes());
        t.extend_from_slice(&e);
    }
    let mut io = [0u8; MADT_IOAPIC_LEN];
    io[0] = 1;
    io[1] = MADT_IOAPIC_LEN as u8;
    io[2] = p.ioapic_id;
    io[4..8].copy_from_slice(&p.ioapic_base.to_le_bytes());
    t.extend_from_slice(&io);
    for o in &p.overrides {
        let mut e = [0u8; MADT_ISO_LEN];
        e[0] = 2;
        e[1] = MADT_ISO_LEN as u8;
        e[3] = o.irq;
        e[4..8].copy_from_slice(&o.pin.to_le_bytes());
        e[8..10].copy_from_slice(&o.flags.to_le_bytes());
        t.extend_from_slice(&e);
    }
    let len = t.len();
    t[4..8].copy_from_slice(&(len as u32).to_le_bytes());
    fix_checksum(&mut t, 9, len);
    t
}

fn root_table(signature: [u8; 4], revision: u8, pointers: &[u64], wide: bool) -> Vec<u8> {
    let width = if wide { 8 } else { 4 };
    let mut t = sdt_header(signature, SDT_HEADER_LEN + width * pointers.len(), revision);
    for (i, ptr) in pointers.iter().enumerate() {
        let at = SDT_HEADER_LEN + width * i;
        if wide {
            t[at..at + 8].copy_from_slice(&ptr.to_le_bytes());
        } else {
            t[at..at + 4].copy_from_slice(&(*ptr as u32).to_le_bytes());
        }
    }
    let len = t.len();
    fix_checksum(&mut t, 9, len);
    t
}

fn rsdp(rsdt: u64, xsdt: u64) -> Vec<u8> {
    let mut t = vec![0u8; RSDP_LEN];
    t[0..8].copy_from_slice(b"RSD PTR ");
    t[9..15].copy_from_slice(OEM_ID6);
    t[15] = 2;
    t[16..20].copy_from_slice(&(rsdt as u32).to_le_bytes());
    t[20..24].copy_from_slice(&(RSDP_LEN as u32).to_le_bytes());
    t[24..32].copy_from_slice(&xsdt.to_le_bytes());
    fix_checksum(&mut t, 8, 20);
    fix_checksum(&mut t, 32, RSDP_LEN);
    t
}

/// One placed structure, for the checks.
struct Piece {
    name: &'static str,
    at: u64,
    len: usize,
    /// Must start inside the range an OS scans for it.
    scanned: bool,
}

fn check_layout(layout: &Layout, params: &SmpParams, sz: &Sizes) -> Result<(), SmpError> {
    if layout.mp.is_none() && layout.acpi.is_none() {
        return Err(SmpError::NothingToBuild);
    }
    let (start, end, scan_mp, scan_acpi) = match layout.area {
        Area::Bios => (
            BIOS_AREA_START,
            BIOS_AREA_END,
            (MP_SCAN_START, BIOS_AREA_END),
            (BIOS_AREA_START, BIOS_AREA_END),
        ),
        Area::Ebda { base, len } => {
            let end = base.checked_add(len).ok_or(SmpError::BadArea)?;
            if len == 0 || base % ALIGN != 0 || base < 0x8_0000 || end > 0xA_0000 {
                return Err(SmpError::BadArea);
            }
            let scan = (base, base + EBDA_SCAN_LEN.min(len));
            (base, end, scan, scan)
        }
    };
    let mut pieces: Vec<Piece> = Vec::new();
    if let Some(mp) = &layout.mp {
        pieces.push(Piece {
            name: "MP floating pointer",
            at: mp.fps,
            len: sz.fps,
            scanned: true,
        });
        pieces.push(Piece {
            name: "MP configuration table",
            at: mp.mpc,
            len: sz.mpc,
            scanned: false,
        });
    }
    if let Some(a) = &layout.acpi {
        if a.rsdt.is_some() != params.include_rsdt {
            return Err(SmpError::RsdtMismatch);
        }
        pieces.push(Piece {
            name: "RSDP",
            at: a.rsdp,
            len: sz.rsdp,
            scanned: true,
        });
        if let Some(r) = a.rsdt {
            pieces.push(Piece {
                name: "RSDT",
                at: r,
                len: sz.rsdt,
                scanned: false,
            });
        }
        pieces.push(Piece {
            name: "XSDT",
            at: a.xsdt,
            len: sz.xsdt,
            scanned: false,
        });
        pieces.push(Piece {
            name: "MADT",
            at: a.madt,
            len: sz.madt,
            scanned: false,
        });
    }
    for p in &pieces {
        if p.at % ALIGN != 0 {
            return Err(SmpError::Misaligned(p.name));
        }
        let last =
            p.at.checked_add(p.len as u64)
                .ok_or(SmpError::OutOfArea(p.name))?;
        if p.at < start || last > end {
            return Err(SmpError::OutOfArea(p.name));
        }
        if p.scanned {
            let (lo, hi) = if p.name == "RSDP" { scan_acpi } else { scan_mp };
            if p.at < lo || last > hi {
                return Err(SmpError::OutsideScanRange(p.name));
            }
        }
    }
    for (i, a) in pieces.iter().enumerate() {
        for b in &pieces[i + 1..] {
            if a.at < b.at + b.len as u64 && b.at < a.at + a.len as u64 {
                return Err(SmpError::Overlap(a.name, b.name));
            }
        }
    }
    Ok(())
}

/// Builds the structures named by `layout`, as `(guest-physical address, bytes)` in the order floating pointer,
/// configuration table, RSDP, RSDT, XSDT, MADT (those that are asked for).
///
/// FADT and DSDT are **not** built: a MADT reachable from an RSDP is all that processor discovery reads (from memory,
/// unconfirmed for gnumach). A kernel that wants ACPI power management or a namespace needs [`crate::acpi`]'s set instead.
///
/// # Errors
/// An [`SmpError`] for bad parameters, an unaligned or out-of-area address, a structure outside the range an OS scans, or
/// two structures that overlap.
pub fn build(params: &SmpParams, layout: &Layout) -> Result<Vec<(u64, Vec<u8>)>, SmpError> {
    let sz = sizes(params)?;
    check_layout(layout, params, &sz)?;
    let mut out = Vec::new();
    if let Some(mp) = &layout.mp {
        out.push((mp.fps, floating_pointer(mp.mpc)));
        out.push((mp.mpc, mp_table(params)));
    }
    if let Some(a) = &layout.acpi {
        out.push((a.rsdp, rsdp(a.rsdt.unwrap_or(0), a.xsdt)));
        if let Some(r) = a.rsdt {
            out.push((r, root_table(*b"RSDT", 1, &[a.madt], false)));
        }
        out.push((a.xsdt, root_table(*b"XSDT", 1, &[a.madt], true)));
        out.push((a.madt, madt(params)));
    }
    Ok(out)
}

#[cfg(test)]
mod tests;
