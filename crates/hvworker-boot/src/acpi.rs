//! ACPI tables for a guest: RSDP, XSDT, FADT, MADT and a DSDT that declares the VMBus device.
//!
//! Layouts: ACPI Specification 6.6 §5.2.5.3 (RSDP, revision 2, 36 bytes), §5.2.6 (36-byte description header, checksum
//! over the whole table), §5.2.8 (XSDT: header and 64-bit pointers), §5.2.9 (FADT revision 6, 276 bytes; `HW_REDUCED_ACPI`
//! is flag bit 20, so the OS ignores the legacy hardware register fields), §5.2.12 (MADT: local APIC address, flags,
//! then 8-byte Processor Local APIC structures of type 0). Read through `primarysource` `uefi_read` on 2026-12-17.
//!
//! The VMBus device is `Device(VMBS)` under `\_SB_` with `_HID` "VMBus", `_UID` 0 and an empty `_CRS`. The id string
//! comes from the WSL2 kernel image on this host, whose ACPI id table holds both "VMBUS" and "VMBus" (observed in
//! binary, not catalogue-backed). The AML is assembled by hand and checked here only for its lengths and checksums; the
//! kernel decides whether it binds. Whether an empty `_CRS` is enough is **unknown** until a guest boots.
//!
//! # PCI host bridge (optional)
//!
//! [`build_with_pci`] adds `Device(PCI0)` under `\_SB_` and, on request, an MCFG table. Sources, all read through
//! `primarysource` `uefi_read` on 2026-12-19 (ACPI Specification 6.6):
//!
//! - §20.2.4 Package Length Encoding: [`pkg_length`]. The lead byte's bits 7-6 count the bytes that follow (0 to 3); with
//!   no following byte bits 5-0 hold the length (0 to 63); otherwise bits 5-4 are reserved zero and bits 3-0 are the least
//!   significant nybble, then each following byte supplies the next 8 bits, least significant first. The length counts the
//!   PkgLength bytes themselves. Maximum 2^28 - 1.
//! - §20.2.3 Data Objects Encoding (ByteConst 0x0A, WordConst 0x0B, DWordConst 0x0C, QWordConst 0x0E, ZeroOp 0x00, OneOp
//!   0x01, StringPrefix 0x0D); §20.2.5.1 (NameOp 0x08, ScopeOp 0x10); §20.2.5.4 (BufferOp 0x11, `DefBuffer := BufferOp
//!   PkgLength BufferSize ByteList`). DeviceOp `0x5B 0x82` is carried over from the existing builder and was **not**
//!   re-read in this pass.
//! - §19.3.4 `EISAID`: the 7-character id compresses to a DWordConst; for `PNP0A08` the bytes are `41 D0 0A 08`, for
//!   `PNP0A03` `41 D0 0A 03`.
//! - §6.5.6 `_SEG` (omitted means segment 0; the lower 16 bits are the group) and its example host bridge (`_HID
//!   EISAID("PNP0A03")`, `_ADR`, `_SEG`, `_BBN` as `Name` objects); §6.5.5 `_BBN` is cited by `docs/virtio-transport-plan.md`.
//! - §6.4.2.5 I/O Port Descriptor (`0x47`, 7 bytes of body: information with bit 0 = 16-bit decode, min, max, alignment,
//!   length): emitted as fixed `0xCF8` length 8, the legacy configuration-mechanism #1 ports.
//! - §6.4.3.5.3 Word Address Space Descriptor (`0x88`, length 13) with resource type 2 (bus number range) and §6.4.3.5.5
//!   Table 6.51 (type specific flags all zero); §6.4.3.5.2 DWord (`0x87`, length 23) and §6.4.3.5.1 QWord (`0x8A`, length
//!   43) with resource type 0 (memory) and §6.4.3.5.5 Table 6.49 (bit 0 = read/write).
//! - §6.4.2.9 End Tag (`0x79`, checksum 0 means "treat as passed").
//!
//! **Not confirmed from any source read**: the general-flags value 0x0C (min and max fixed, positive decode) is the
//! meaning of bits 3-2 and 1 in §6.4.3.5.2, but whether the Linux ACPI PCI root driver wants the windows marked as
//! bridge-produced is not stated there; the MCFG layout (36-byte header, 8 reserved bytes, 16-byte allocation structures:
//! base u64, segment u16, start bus u8, end bus u8, 4 reserved) comes from the PCI Firmware Specification, which is not in the
//! catalogue (ACPI 6.6 §21.1 only says MCFG is defined elsewhere), so it is **from memory and unconfirmed**; `PNP0A08`
//! semantics and any `_OSC` method are PCI Firmware territory and **not read**; no `_PRT` is emitted.

//! # ACPI power management and soft-off (optional)
//!
//! [`build_with_pm`] gives the FADT a PM1a register block and the DSDT an `\_S5_` object, so that a guest kernel can power
//! the machine off with a port write. Sources, all read through `primarysource` `uefi_read` on 2026-12-19 (ACPI 6.6):
//!
//! - §5.2.9 Table 5.9 (FADT): `SCI_INT` at 46 (u16), `SMI_CMD` 48 (u32), `ACPI_ENABLE` 52, `ACPI_DISABLE` 53, `PM1a_EVT_BLK` 56,
//!   `PM1a_CNT_BLK` 64 (u32 system port addresses), `PM1_EVT_LEN` 88 (>= 4), `PM1_CNT_LEN` 89 (>= 2), `X_PM1a_EVT_BLK` 148 and
//!   `X_PM1a_CNT_BLK` 172 (12-byte Generic Address Structures; when non-zero they win over the 32-bit fields), `SLEEP_CONTROL_REG`
//!   244 and `SLEEP_STATUS_REG` 256. With `HW_REDUCED_ACPI` (flag bit 20) the OS ignores offsets 46 to 108 and 148 to 232, so
//!   power management needs the flag clear. Table 5.10: `PWR_BUTTON` bit 4 and `SLP_BUTTON` bit 5 set mean "no fixed-feature
//!   button", `FIX_RTC` bit 6 set means no RTC wake status in fixed registers.
//! - §4.8.3.2.1 Table 4.13 (PM1 control register, byte or word accesses, read/write): `SCI_EN` bit 0 (hardware sets it; "for ACPI
//!   only platforms ... SCI_EN is always set", §4.8.3.1.1), `SLP_TYPx` bits 12:10, `SLP_EN` bit 13 (write-only, reads zero).
//!   §4.8.3.1.1 Table 4.11 (PM1 status register at `PM1a_EVT_BLK`, bits cleared by writing 1; the enable register follows it,
//!   `PM1_EVT_LEN / 2` bytes each).
//! - §7.4.2 Table 7.11 (`\_Sx` returns a Package whose first byte-sized element is the `PM1a_CNT.SLP_TYP` value, the second
//!   `PM1b_CNT.SLP_TYP`, then two reserved); the text says S0 and S5 "must always be supported regardless of the presence of
//!   `_S5`". §20.2.5.4: `DefPackage := PackageOp(0x12) PkgLength NumElements(ByteData) PackageElementList`; `NameOp` 0x08 as
//!   before.
//!
//! **Not confirmed from any source read**: that the Linux kernel's legacy (non-reduced) sleep path wants `SCI_INT`, `SMI_CMD`
//! or `ACPI_ENABLE` set to anything for a platform whose `SCI_EN` already reads 1 (from memory it skips the enable handshake
//! when `SCI_EN` is set), and how it treats an `SCI_INT` for which no interrupt controller exists: see
//! `docs/vmbus-observed.md` for what a guest did.

// Every cast narrows a value that the match arm or the validated range has already bounded.
#![allow(clippy::cast_possible_truncation)]

const OEM_ID: &[u8; 6] = b"HVWKR ";
const OEM_TABLE_ID: &[u8; 8] = b"HVWORKER";
const CREATOR_ID: &[u8; 4] = b"HVWK";
const HEADER_LEN: usize = 36;
const FADT_LEN: usize = 276;
const RSDP_LEN: usize = 36;

/// The physical address ACPI expects each processor's local APIC at (MADT field "Local Interrupt Controller Address").
pub const LOCAL_APIC_ADDRESS: u32 = 0xFEE0_0000;

const IOAPIC_STRUCT_LEN: usize = 12;
const ISO_STRUCT_LEN: usize = 10;
/// Most interrupt source overrides a [`Chipset`] may list (the ISA interrupts are 16; ACPI allows one per source).
pub const MAX_SOURCE_OVERRIDES: usize = 16;

/// The I/O APIC structure of the MADT (type 1, length 12), ACPI 6.6 §5.2.12.3, Table 5.24, read through `primarysource`
/// `uefi_read` on 2026-12-19.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IoApicEntry {
    /// The I/O APIC's ID (one byte).
    pub id: u8,
    /// The 32-bit physical address at which the I/O APIC is accessed.
    pub address: u32,
    /// The Global System Interrupt number where its inputs start.
    pub gsi_base: u32,
}

/// An Interrupt Source Override structure (type 2, length 10), ACPI 6.6 §5.2.12.5, Tables 5.25 and 5.26, read through
/// `primarysource` `uefi_read` on 2026-12-19. The bus is always 0 (ISA): "This specification only supports overriding ISA
/// interrupt sources." The text also says the ISA interrupts are assumed to be identity-mapped onto the first I/O APIC's
/// inputs, so an override is needed only for a source that is not, or whose polarity or trigger is not the bus's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SourceOverride {
    /// The bus-relative interrupt source (ISA IRQ).
    pub source: u8,
    /// The Global System Interrupt the source signals.
    pub gsi: u32,
    /// MPS INTI flags: polarity in bits 1:0 (00 conforms, 01 active high, 11 active low), trigger mode in bits 3:2 (00
    /// conforms, 01 edge, 11 level); `10` in either field and bits 15:4 are reserved and refused.
    pub flags: u16,
}

/// What the MADT says about the I/O APIC (see [`build_with_chipset`]). No HPET table is described: the layout of the
/// `HPET` table is defined by the IA-PC HPET specification, which is not in the `primarysource` catalogue (ACPI 6.6 §5.2.6,
/// Table 5.6 only reserves the signature), so it is **not built**.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Chipset {
    /// The I/O APIC.
    pub ioapic: IoApicEntry,
    /// The interrupt source overrides, in order (none by default: identity mapping).
    pub overrides: Vec<SourceOverride>,
    /// When set, the DSDT also declares `Device(RTC_)` with `_HID` `PNP0B00` (ACPI 6.6 §9.14.1, the PC/AT-compatible
    /// RTC/CMOS device) and a `_CRS` of the I/O ports 0x70 and 0x71 and this ISA interrupt, so that a guest has a device
    /// to bind its RTC driver to and an interrupt resource that maps through the I/O APIC. The IRQ descriptor is §6.4.2.1
    /// (small item 0x22, a 16-bit mask, no information byte: edge, active high, exclusive). Values above 15 are refused.
    pub rtc_irq: Option<u8>,
}

/// Why a [`Chipset`] was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChipsetError {
    /// More than [`MAX_SOURCE_OVERRIDES`] overrides.
    TooManyOverrides,
    /// An override's flags have a reserved polarity or trigger encoding, or a reserved bit set.
    ReservedFlags,
    /// Two overrides name the same ISA source.
    DuplicateSource,
    /// The RTC's interrupt is not an ISA interrupt (0 to 15).
    RtcIrq,
    /// [`PowerManagement::slp_typ_s5`] is above 7: `SLP_TYP` is 3 bits wide, and a wider value written into the control
    /// register would run into `SLP_EN`.
    SleepType,
}

impl Chipset {
    fn validate(&self) -> Result<(), ChipsetError> {
        if self.overrides.len() > MAX_SOURCE_OVERRIDES {
            return Err(ChipsetError::TooManyOverrides);
        }
        if self.rtc_irq.is_some_and(|irq| irq > 15) {
            return Err(ChipsetError::RtcIrq);
        }
        for (i, over) in self.overrides.iter().enumerate() {
            let polarity = over.flags & 3;
            let trigger = (over.flags >> 2) & 3;
            if polarity == 2 || trigger == 2 || over.flags >> 4 != 0 {
                return Err(ChipsetError::ReservedFlags);
            }
            if self.overrides[..i].iter().any(|o| o.source == over.source) {
                return Err(ChipsetError::DuplicateSource);
            }
        }
        Ok(())
    }
}

/// A set of tables laid out contiguously from `base`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tables {
    /// The bytes to copy to guest-physical address `base`.
    pub bytes: Vec<u8>,
    /// Guest-physical address of the first byte.
    pub base: u64,
    /// Guest-physical address of the RSDP (hand it to the kernel in `boot_params`, or place the RSDP where the guest scans).
    pub rsdp: u64,
}

fn checksum_fix(table: &mut [u8], checksum_at: usize) {
    table[checksum_at] = 0;
    let sum = table.iter().fold(0u8, |a, b| a.wrapping_add(*b));
    table[checksum_at] = 0u8.wrapping_sub(sum);
}

fn header(signature: [u8; 4], length: usize, revision: u8) -> Vec<u8> {
    let mut table = vec![0u8; length];
    table[0..4].copy_from_slice(&signature);
    table[4..8].copy_from_slice(&u32::try_from(length).unwrap_or(u32::MAX).to_le_bytes());
    table[8] = revision;
    table[10..16].copy_from_slice(OEM_ID);
    table[16..24].copy_from_slice(OEM_TABLE_ID);
    table[24..28].copy_from_slice(&1u32.to_le_bytes());
    table[28..32].copy_from_slice(CREATOR_ID);
    table[32..36].copy_from_slice(&1u32.to_le_bytes());
    table
}

/// Encodes an AML PkgLength for a body of `body_len` bytes (ACPI 6.6 §20.2.4). The encoded value counts the PkgLength
/// bytes themselves, so the smallest form that holds `body_len` plus its own size is chosen: one byte up to a total of 63,
/// two up to 4095, three up to 2^20 - 1, four up to 2^28 - 1.
///
/// # Panics
///
/// When the total does not fit in 28 bits, which no table here can reach.
#[must_use]
pub fn pkg_length(body_len: usize) -> Vec<u8> {
    for count in 1..=4usize {
        let total = body_len + count;
        let limit = if count == 1 {
            1usize << 6
        } else {
            1usize << (4 + 8 * (count - 1))
        };
        if total < limit {
            let mut out = Vec::with_capacity(count);
            if count == 1 {
                out.push(u8::try_from(total).unwrap_or(0));
            } else {
                // The count of following bytes in bits 7-6, the low nybble of the length in bits 3-0.
                out.push(u8::try_from(((count - 1) << 6) | (total & 0x0F)).unwrap_or(0));
                for i in 0..count - 1 {
                    out.push(u8::try_from((total >> (4 + 8 * i)) & 0xFF).unwrap_or(0));
                }
            }
            return out;
        }
    }
    panic!("AML package of {body_len} bytes does not fit a 4-byte PkgLength");
}

/// A PkgLength, then the body: the tail of every AML object that carries one.
fn with_pkg_length(op: &[u8], name_and_body: &[u8]) -> Vec<u8> {
    let mut out = op.to_vec();
    out.extend(pkg_length(name_and_body.len()));
    out.extend(name_and_body);
    out
}

/// The shortest integer constant: ZeroOp, OneOp, then Byte, Word, DWord or QWord constants (§20.2.3).
fn integer(value: u64) -> Vec<u8> {
    match value {
        0 => vec![0x00],
        1 => vec![0x01],
        2..=0xFF => vec![0x0A, value as u8],
        0x100..=0xFFFF => [&[0x0B][..], &(value as u16).to_le_bytes()].concat(),
        0x1_0000..=0xFFFF_FFFF => [&[0x0C][..], &(value as u32).to_le_bytes()].concat(),
        _ => [&[0x0E][..], &value.to_le_bytes()].concat(),
    }
}

/// `Name(<name>, <integer>)`.
fn name_integer(name: [u8; 4], value: u64) -> Vec<u8> {
    [&[0x08][..], &name, &integer(value)].concat()
}

/// `Name(<name>, <DWordConst of an EISAID>)`; the id is the already-compressed 4 bytes (§19.3.4).
fn name_eisa(name: [u8; 4], id: [u8; 4]) -> Vec<u8> {
    [&[0x08][..], &name, &[0x0C], &id].concat()
}

/// `Buffer(<size>) { resources }` where `resources` already ends with the End Tag.
fn name_crs_body(resources: &[u8]) -> Vec<u8> {
    let mut buffer_body = integer(resources.len() as u64);
    buffer_body.extend(resources);
    with_pkg_length(&[0x11], &buffer_body)
}

/// `Name(_CRS, Buffer(<size>) { resources })`.
fn name_crs(resources: &[u8]) -> Vec<u8> {
    let mut out = vec![0x08];
    out.extend(b"_CRS");
    out.extend(name_crs_body(resources));
    out
}

/// `Device(<name>) { body }`: ExtOpPrefix, DeviceOp, PkgLength, NameSeg, body.
fn device(name: [u8; 4], body: &[u8]) -> Vec<u8> {
    with_pkg_length(&[0x5B, 0x82], &[&name[..], body].concat())
}

/// `Scope(\_SB_) { devices }`.
fn scope_sb(devices: &[Vec<u8>]) -> Vec<u8> {
    let mut body = b"\\_SB_".to_vec();
    for d in devices {
        body.extend(d);
    }
    with_pkg_length(&[0x10], &body)
}

/// The `Device(VMBS)` object: `Name(_HID,"VMBus") Name(_UID,0) Name(_CRS,Buffer(){0x79,0x00})`.
///
/// `legacy_crs` keeps the bytes the builder has always emitted when no bridge is requested, whose `_CRS` Buffer PkgLength is
/// 6 although the PkgLength, the size and the two data bytes add up to 5 (a one-byte over-count: a strict AML parser takes the
/// buffer to end one byte past its device). With a bridge present the next device follows, so the correct 5 is emitted
/// there. Whether a guest kernel tolerates the old form is **unobserved**; the old bytes stay only because the existing test
/// pins them.
fn vmbus_device(legacy_crs: bool) -> Vec<u8> {
    let mut device_body = Vec::new();
    device_body.extend([0x08]); // NameOp
    device_body.extend(b"_HID");
    device_body.push(0x0D); // StringPrefix
    device_body.extend(b"VMBus");
    device_body.push(0x00);
    device_body.push(0x08);
    device_body.extend(b"_UID");
    device_body.push(0x00); // ZeroOp
    device_body.push(0x08);
    device_body.extend(b"_CRS");
    if legacy_crs {
        device_body.extend([0x11, 0x05, 0x0A, 0x02, 0x79, 0x00]); // BufferOp, PkgLength 5, size 2 (ByteConst), EndTag
    } else {
        device_body.extend(name_crs_body(&[0x79, 0x00]));
    }
    device(*b"VMBS", &device_body)
}

/// The AML for `Scope(\_SB_) { Device(VMBS) { Name(_HID,"VMBus") Name(_UID,0) Name(_CRS,Buffer(){0x79,0x00}) } }`.
#[cfg(test)]
fn vmbus_aml() -> Vec<u8> {
    scope_sb(&[vmbus_device(true)])
}

/// Why a PCI host bridge description was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PciError {
    /// The 32-bit memory window is empty or ends above 4 GiB.
    Mem32,
    /// The 64-bit memory window is empty, wraps past 2^64, or overlaps the 32-bit window.
    Mem64,
    /// The first bus number is above the last.
    BusRange,
}

/// The memory apertures the guest may place BARs in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PciWindows {
    /// 32-bit window: guest-physical base and length in bytes.
    pub mem32: (u64, u64),
    /// Optional 64-bit window: guest-physical base and length in bytes.
    pub mem64: Option<(u64, u64)>,
}

/// A PCI host bridge to declare in the DSDT, and optionally in an MCFG table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PciBridge {
    /// The memory windows for BARs.
    pub windows: PciWindows,
    /// First and last bus number below the bridge (`_BBN` is the first). `(0, 0)` without MCFG, `(0, 255)` with it, by
    /// the constructors; a caller may set any range with the first not above the last.
    pub bus_range: (u8, u8),
    /// Emit an MCFG table with one allocation structure for segment 0 at [`PciBridge::ecam_base`].
    pub with_mcfg: bool,
    /// ECAM base address for the MCFG structure; ignored unless `with_mcfg`.
    pub ecam_base: u64,
}

impl PciBridge {
    /// A bridge on bus 0 only, with configuration mechanism #1 and no MCFG.
    #[must_use]
    pub fn new(windows: PciWindows) -> Self {
        Self {
            windows,
            bus_range: (0, 0),
            with_mcfg: false,
            ecam_base: 0,
        }
    }

    /// The same bridge with an MCFG table at `ecam_base` and buses 0 to 255.
    #[must_use]
    pub fn with_mcfg(mut self, ecam_base: u64) -> Self {
        self.with_mcfg = true;
        self.ecam_base = ecam_base;
        self.bus_range = (0, 255);
        self
    }

    fn validate(&self) -> Result<(), PciError> {
        let (base, len) = self.windows.mem32;
        if len == 0
            || len > u64::from(u32::MAX)
            || base
                .checked_add(len - 1)
                .is_none_or(|end| end > u64::from(u32::MAX))
        {
            return Err(PciError::Mem32);
        }
        if let Some((base64, len64)) = self.windows.mem64 {
            let Some(end64) = len64.checked_sub(1).and_then(|n| base64.checked_add(n)) else {
                return Err(PciError::Mem64);
            };
            // The two windows are declared to the guest as separate resources; a 64-bit range that covers any of the
            // 32-bit one would hand the same addresses out twice.
            if base64 <= base + (len - 1) && base <= end64 {
                return Err(PciError::Mem64);
            }
        }
        if self.bus_range.0 > self.bus_range.1 {
            return Err(PciError::BusRange);
        }
        Ok(())
    }
}

/// The fixed-hardware power-management registers to declare (see the module docs): a PM1a event block (status and enable
/// registers, 4 bytes) and a PM1a control block (2 bytes) in I/O space, and the `\_S5_` sleep type the control block must
/// be given with `SLP_EN` to power off.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PowerManagement {
    /// `PM1a_EVT_BLK`: the port of the 2-byte status register; the 2-byte enable register follows it.
    pub pm1a_evt_blk: u16,
    /// `PM1a_CNT_BLK`: the port of the 2-byte control register.
    pub pm1a_cnt_blk: u16,
    /// `SCI_INT`: the interrupt the SCI is wired to. The guest model never raises it.
    pub sci_int: u16,
    /// The `SLP_TYPa` value in `\_S5_` (3 bits; [`build_with_pm`] and [`build_with_chipset`] refuse a value above 7 with
    /// [`ChipsetError::SleepType`]).
    pub slp_typ_s5: u8,
    /// Describe the hardware-reduced sleep registers instead of PM1a: `HW_REDUCED_ACPI` stays set (so the guest installs no
    /// SCI handler, which it cannot do without an interrupt controller), `SLEEP_CONTROL_REG` is `sleep_control` and
    /// `SLEEP_STATUS_REG` is `sleep_status`, both 8-bit I/O registers (§4.8.3.7: `SLP_TYP` bits 4:2, `SLP_EN` bit 5).
    pub hw_reduced: bool,
    /// `SLEEP_CONTROL_REG` port (hardware-reduced only).
    pub sleep_control: u16,
    /// `SLEEP_STATUS_REG` port (hardware-reduced only).
    pub sleep_status: u16,
}

impl PowerManagement {
    /// Length of the event block in bytes (`PM1_EVT_LEN`, which must be at least 4).
    pub const EVT_LEN: u8 = 4;
    /// Length of the control block in bytes (`PM1_CNT_LEN`, which must be at least 2).
    pub const CNT_LEN: u8 = 2;
    /// Largest `SLP_TYP` value: the field is 3 bits wide (PM1 control register bits 12:10, sleep control register bits 4:2).
    pub const MAX_SLP_TYP: u8 = 7;

    fn validate(&self) -> Result<(), ChipsetError> {
        if self.slp_typ_s5 > Self::MAX_SLP_TYP {
            return Err(ChipsetError::SleepType);
        }
        Ok(())
    }
}

/// A Generic Address Structure for a register in system I/O space (address space id 1), 16 bits wide, access size word
/// (ACPI 6.6 §5.2.3.2; read through the FADT's field list only, so the layout is **from memory and unconfirmed**: space id,
/// bit width, bit offset, access size, 64-bit address).
fn io_gas(port: u16, bits: u8, access_size: u8) -> [u8; 12] {
    let mut gas = [0u8; 12];
    gas[0] = 1;
    gas[1] = bits;
    gas[3] = access_size;
    gas[4..12].copy_from_slice(&u64::from(port).to_le_bytes());
    gas
}

/// ACPI 6.6 §6.4.3.5 general flags: Min Address Fixed (bit 2) and Max Address Fixed (bit 3), positive decode.
const FIXED_RANGE: u8 = 0x0C;

/// A Word Address Space Descriptor for the bus number range (resource type 2).
fn bus_number_descriptor(first: u8, last: u8) -> Vec<u8> {
    let mut d = vec![0x88, 13, 0, 2, FIXED_RANGE, 0];
    d.extend(0u16.to_le_bytes()); // granularity
    d.extend(u16::from(first).to_le_bytes());
    d.extend(u16::from(last).to_le_bytes());
    d.extend(0u16.to_le_bytes()); // translation
    d.extend((u16::from(last) - u16::from(first) + 1).to_le_bytes());
    d
}

/// A DWord Address Space Descriptor for a read/write memory range (resource type 0, flags bit 0).
fn dword_memory_descriptor(base: u32, len: u32) -> Vec<u8> {
    let mut d = vec![0x87, 23, 0, 0, FIXED_RANGE, 0x01];
    d.extend(0u32.to_le_bytes());
    d.extend(base.to_le_bytes());
    d.extend((base + (len - 1)).to_le_bytes());
    d.extend(0u32.to_le_bytes());
    d.extend(len.to_le_bytes());
    d
}

/// A QWord Address Space Descriptor for a read/write memory range.
fn qword_memory_descriptor(base: u64, len: u64) -> Vec<u8> {
    let mut d = vec![0x8A, 43, 0, 0, FIXED_RANGE, 0x01];
    d.extend(0u64.to_le_bytes());
    d.extend(base.to_le_bytes());
    d.extend((base + (len - 1)).to_le_bytes());
    d.extend(0u64.to_le_bytes());
    d.extend(len.to_le_bytes());
    d
}

/// The `_CRS` resource bytes of the bridge, ending with the End Tag. Call only after [`PciBridge::validate`].
fn pci_resources(bridge: &PciBridge) -> Vec<u8> {
    let mut r = bus_number_descriptor(bridge.bus_range.0, bridge.bus_range.1);
    // I/O Port Descriptor: 16-bit decode, fixed 0xCF8, alignment 1, length 8.
    r.extend([0x47, 0x01, 0xF8, 0x0C, 0xF8, 0x0C, 0x01, 0x08]);
    let (base, len) = bridge.windows.mem32;
    r.extend(dword_memory_descriptor(base as u32, len as u32));
    if let Some((base, len)) = bridge.windows.mem64 {
        r.extend(qword_memory_descriptor(base, len));
    }
    r.extend([0x79, 0x00]);
    r
}

/// `Device(PCI0)` with `_HID PNP0A08`, `_CID PNP0A03`, `_UID 0`, `_SEG 0`, `_BBN` and `_CRS`.
fn pci_device(bridge: &PciBridge) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend(name_eisa(*b"_HID", [0x41, 0xD0, 0x0A, 0x08]));
    body.extend(name_eisa(*b"_CID", [0x41, 0xD0, 0x0A, 0x03]));
    body.extend(name_integer(*b"_UID", 0));
    body.extend(name_integer(*b"_SEG", 0));
    body.extend(name_integer(*b"_BBN", u64::from(bridge.bus_range.0)));
    body.extend(name_crs(&pci_resources(bridge)));
    device(*b"PCI0", &body)
}

/// `Name(_S5_, Package(){SLP_TYPa, 0, 0, 0})` in the root scope (§7.4.2 Table 7.11, §20.2.5.4).
fn name_s5(slp_typ_a: u8) -> Vec<u8> {
    let mut elements = Vec::new();
    elements.extend(integer(u64::from(slp_typ_a)));
    elements.extend(integer(0)); // SLP_TYPb: no PM1b
    elements.extend(integer(0)); // reserved
    elements.extend(integer(0)); // reserved
    let mut body = vec![4u8]; // NumElements
    body.extend(elements);
    let mut package = with_pkg_length(&[0x12], &body);
    let mut out = vec![0x08];
    out.extend(b"_S5_");
    out.append(&mut package);
    out
}

/// `Device(RTC_)`: `_HID` `PNP0B00` (EISAID `41 D0 0B 00`), `_CRS` = `IO(Decode16, 0x70, 0x70, 1, 2)` (§6.4.2.5) and`n/// `IRQNoFlags(){irq}` (§6.4.2.1: `0x22`, mask low byte, mask high byte), End Tag. `irq` is at most 15.
fn rtc_device(irq: u8) -> Vec<u8> {
    let mask = 1u16 << (irq & 15);
    let mut r = vec![0x47, 0x01, 0x70, 0x00, 0x70, 0x00, 0x01, 0x02];
    r.push(0x22);
    r.extend(mask.to_le_bytes());
    r.extend([0x79, 0x00]);
    let mut body = name_eisa(*b"_HID", [0x41, 0xD0, 0x0B, 0x00]);
    body.extend(name_crs(&r));
    device(*b"RTC_", &body)
}

fn dsdt(
    pci: Option<&PciBridge>,
    pm: Option<&PowerManagement>,
    chipset: Option<&Chipset>,
) -> Vec<u8> {
    let rtc = chipset.and_then(|c| c.rtc_irq);
    let mut devices = vec![vmbus_device(pci.is_none() && rtc.is_none())];
    devices.extend(pci.map(pci_device));
    devices.extend(rtc.map(rtc_device));
    let mut aml = scope_sb(&devices);
    if let Some(pm) = pm {
        aml.extend(name_s5(pm.slp_typ_s5));
    }
    let mut table = header(*b"DSDT", HEADER_LEN + aml.len(), 2);
    table[HEADER_LEN..].copy_from_slice(&aml);
    checksum_fix(&mut table, 9);
    table
}

/// MCFG: header, 8 reserved bytes, one allocation structure (see the module docs: layout unconfirmed).
fn mcfg(bridge: &PciBridge) -> Vec<u8> {
    let mut table = header(*b"MCFG", HEADER_LEN + 8 + 16, 1);
    let at = HEADER_LEN + 8;
    table[at..at + 8].copy_from_slice(&bridge.ecam_base.to_le_bytes());
    table[at + 8..at + 10].copy_from_slice(&0u16.to_le_bytes()); // segment group
    table[at + 10] = bridge.bus_range.0;
    table[at + 11] = bridge.bus_range.1;
    checksum_fix(&mut table, 9);
    table
}

fn fadt(dsdt_address: u64, pm: Option<&PowerManagement>) -> Vec<u8> {
    let mut table = header(*b"FACP", FADT_LEN, 6);
    // DSDT (32-bit) at 40 and X_DSDT at 140: the 64-bit field wins when non-zero.
    let low = u32::try_from(dsdt_address).unwrap_or(0);
    table[40..44].copy_from_slice(&low.to_le_bytes());
    table[140..148].copy_from_slice(&dsdt_address.to_le_bytes());
    // Flags (offset 112): WBINVD (bit 0) and HW_REDUCED_ACPI (bit 20).
    table[112..116].copy_from_slice(&((1u32 << 0) | (1u32 << 20)).to_le_bytes());
    table[131] = 3; // FADT minor version
    if let Some(pm) = pm.filter(|pm| pm.hw_reduced) {
        table[244..256].copy_from_slice(&io_gas(pm.sleep_control, 8, 1));
        table[256..268].copy_from_slice(&io_gas(pm.sleep_status, 8, 1));
    } else if let Some(pm) = pm {
        // Legacy hardware registers: HW_REDUCED_ACPI off, no fixed power or sleep button, no fixed RTC wake status.
        table[112..116]
            .copy_from_slice(&((1u32 << 0) | (1 << 4) | (1 << 5) | (1 << 6)).to_le_bytes());
        table[46..48].copy_from_slice(&pm.sci_int.to_le_bytes());
        // SMI_CMD, ACPI_ENABLE and ACPI_DISABLE stay zero: no System Management Mode, and SCI_EN always reads 1.
        table[56..60].copy_from_slice(&u32::from(pm.pm1a_evt_blk).to_le_bytes());
        table[64..68].copy_from_slice(&u32::from(pm.pm1a_cnt_blk).to_le_bytes());
        table[88] = PowerManagement::EVT_LEN;
        table[89] = PowerManagement::CNT_LEN;
        table[148..160].copy_from_slice(&io_gas(pm.pm1a_evt_blk, 32, 2));
        table[172..184].copy_from_slice(&io_gas(pm.pm1a_cnt_blk, 16, 2));
    }
    table[268..276].copy_from_slice(b"hvworker"); // Hypervisor Vendor Identity
    checksum_fix(&mut table, 9);
    table
}

fn madt(cpus: u8, chipset: Option<&Chipset>) -> Vec<u8> {
    let extra = chipset.map_or(0, |c| {
        IOAPIC_STRUCT_LEN + ISO_STRUCT_LEN * c.overrides.len()
    });
    let length = 44 + 8 * usize::from(cpus) + extra;
    let mut table = header(*b"APIC", length, 7);
    table[36..40].copy_from_slice(&LOCAL_APIC_ADDRESS.to_le_bytes());
    // Flags (offset 40) stay 0: no dual-8259 setup.
    for cpu in 0..cpus {
        let at = 44 + 8 * usize::from(cpu);
        table[at] = 0; // Processor Local APIC
        table[at + 1] = 8;
        table[at + 2] = cpu; // ACPI Processor UID
        table[at + 3] = cpu; // APIC ID
        table[at + 4..at + 8].copy_from_slice(&1u32.to_le_bytes()); // Enabled
    }
    if let Some(chipset) = chipset {
        // Table 5.24: type 1, length 12, ID, reserved, 32-bit address, Global System Interrupt Base.
        let at = 44 + 8 * usize::from(cpus);
        table[at] = 1;
        table[at + 1] = IOAPIC_STRUCT_LEN as u8;
        table[at + 2] = chipset.ioapic.id;
        table[at + 4..at + 8].copy_from_slice(&chipset.ioapic.address.to_le_bytes());
        table[at + 8..at + 12].copy_from_slice(&chipset.ioapic.gsi_base.to_le_bytes());
        // Table 5.25: type 2, length 10, bus 0 (ISA), source, Global System Interrupt, MPS INTI flags.
        for (i, over) in chipset.overrides.iter().enumerate() {
            let at = at + IOAPIC_STRUCT_LEN + ISO_STRUCT_LEN * i;
            table[at] = 2;
            table[at + 1] = ISO_STRUCT_LEN as u8;
            table[at + 2] = 0;
            table[at + 3] = over.source;
            table[at + 4..at + 8].copy_from_slice(&over.gsi.to_le_bytes());
            table[at + 8..at + 10].copy_from_slice(&over.flags.to_le_bytes());
        }
    }
    checksum_fix(&mut table, 9);
    table
}

fn xsdt(pointers: &[u64]) -> Vec<u8> {
    let mut table = header(*b"XSDT", HEADER_LEN + 8 * pointers.len(), 1);
    for (i, pointer) in pointers.iter().enumerate() {
        table[HEADER_LEN + 8 * i..HEADER_LEN + 8 * i + 8].copy_from_slice(&pointer.to_le_bytes());
    }
    checksum_fix(&mut table, 9);
    table
}

fn rsdp(xsdt_address: u64) -> Vec<u8> {
    let mut table = vec![0u8; RSDP_LEN];
    table[0..8].copy_from_slice(b"RSD PTR ");
    table[9..15].copy_from_slice(OEM_ID);
    table[15] = 2; // revision
    table[20..24].copy_from_slice(&u32::try_from(RSDP_LEN).unwrap_or(36).to_le_bytes());
    table[24..32].copy_from_slice(&xsdt_address.to_le_bytes());
    // The first checksum covers bytes 0 to 19; the extended one covers the whole structure.
    let sum = table[..20].iter().fold(0u8, |a, b| a.wrapping_add(*b));
    table[8] = 0u8.wrapping_sub(sum);
    let sum = table.iter().fold(0u8, |a, b| a.wrapping_add(*b));
    table[32] = 0u8.wrapping_sub(sum);
    table
}

fn align8(len: usize) -> usize {
    len.div_ceil(8) * 8
}

/// Builds RSDP, XSDT, FADT, MADT and DSDT for `cpus` processors, each 8-byte aligned, starting at guest-physical `base`.
///
/// `base` must be 8-byte aligned. Returns the bytes to place at `base` and the RSDP address (which is `base`).
#[must_use]
pub fn build(base: u64, cpus: u8) -> Tables {
    assemble(base, cpus, None, None, None)
}

/// Like [`build`], and when `pci` is given also declares `Device(PCI0)` in the DSDT and, if the bridge asks for it, adds an
/// MCFG table (listed third in the XSDT, stored after the DSDT). With `None` the bytes equal [`build`]'s.
///
/// # Errors
///
/// [`PciError`] when a window is empty or does not fit its address width, or the bus range is reversed.
pub fn build_with_pci(base: u64, cpus: u8, pci: Option<PciBridge>) -> Result<Tables, PciError> {
    if let Some(bridge) = &pci {
        bridge.validate()?;
    }
    Ok(assemble(base, cpus, pci, None, None))
}

/// Like [`build_with_pci`], and when `pm` is given the FADT drops `HW_REDUCED_ACPI` and describes a PM1a register block, and
/// the DSDT defines `\_S5_` (see [`PowerManagement`]). With `None` the bytes equal [`build_with_pci`]'s.
///
/// # Errors
///
/// [`BuildError::Pci`] as for [`build_with_pci`], or [`BuildError::Chipset`] with [`ChipsetError::SleepType`] when
/// `slp_typ_s5` is above 7.
pub fn build_with_pm(
    base: u64,
    cpus: u8,
    pci: Option<PciBridge>,
    pm: Option<PowerManagement>,
) -> Result<Tables, BuildError> {
    if let Some(bridge) = &pci {
        bridge.validate().map_err(BuildError::Pci)?;
    }
    if let Some(pm) = &pm {
        pm.validate().map_err(BuildError::Chipset)?;
    }
    Ok(assemble(base, cpus, pci, pm, None))
}

/// Why [`build_with_chipset`] refused a description.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BuildError {
    /// The PCI host bridge description was refused.
    Pci(PciError),
    /// The chipset description was refused.
    Chipset(ChipsetError),
}

/// Like [`build_with_pm`], and when `chipset` is given the MADT also carries an I/O APIC structure and the interrupt source
/// overrides it lists (see [`Chipset`]). With `None` the bytes equal [`build_with_pm`]'s.
///
/// # Errors
///
/// [`BuildError`]: [`PciError`] as for [`build_with_pci`], or a [`ChipsetError`].
pub fn build_with_chipset(
    base: u64,
    cpus: u8,
    pci: Option<PciBridge>,
    pm: Option<PowerManagement>,
    chipset: Option<&Chipset>,
) -> Result<Tables, BuildError> {
    if let Some(bridge) = &pci {
        bridge.validate().map_err(BuildError::Pci)?;
    }
    if let Some(chipset) = chipset {
        chipset.validate().map_err(BuildError::Chipset)?;
    }
    if let Some(pm) = &pm {
        pm.validate().map_err(BuildError::Chipset)?;
    }
    Ok(assemble(base, cpus, pci, pm, chipset))
}

/// Builds the tables. `pci` and `chipset` must already be validated.
fn assemble(
    base: u64,
    cpus: u8,
    pci: Option<PciBridge>,
    pm: Option<PowerManagement>,
    chipset: Option<&Chipset>,
) -> Tables {
    let dsdt = dsdt(pci.as_ref(), pm.as_ref(), chipset);
    let madt = madt(cpus, chipset);
    let mcfg = pci.filter(|b| b.with_mcfg).map(|b| mcfg(&b));
    let fadt_len = align8(FADT_LEN);
    let rsdp_len = align8(RSDP_LEN);
    let xsdt_len = align8(HEADER_LEN + 8 * (2 + usize::from(mcfg.is_some())));
    // A base near the top of the address space makes the table pointers wrap; no caller places tables there, and the
    // result is only ever a pointer a guest would find unmapped.
    let fadt_at = base.wrapping_add((rsdp_len + xsdt_len) as u64);
    let madt_at = fadt_at.wrapping_add(fadt_len as u64);
    let dsdt_at = madt_at.wrapping_add(align8(madt.len()) as u64);
    let mcfg_at = dsdt_at.wrapping_add(align8(dsdt.len()) as u64);
    let xsdt_at = base.wrapping_add(rsdp_len as u64);
    let mut pointers = vec![fadt_at, madt_at];
    if mcfg.is_some() {
        pointers.push(mcfg_at);
    }
    let mut parts = vec![
        (rsdp(xsdt_at), rsdp_len),
        (xsdt(&pointers), xsdt_len),
        (fadt(dsdt_at, pm.as_ref()), fadt_len),
        (madt.clone(), align8(madt.len())),
        (dsdt.clone(), align8(dsdt.len())),
    ];
    if let Some(mcfg) = mcfg {
        let padded = align8(mcfg.len());
        parts.push((mcfg, padded));
    }
    let mut bytes = Vec::new();
    for (table, padded) in parts {
        let start = bytes.len();
        bytes.extend(table);
        bytes.resize(start + padded, 0);
    }
    Tables {
        bytes,
        base,
        rsdp: base,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: u64 = 0x000E_0000;

    fn sums_to_zero(bytes: &[u8]) -> bool {
        bytes.iter().fold(0u8, |a, b| a.wrapping_add(*b)) == 0
    }

    fn u32_at(bytes: &[u8], at: usize) -> u32 {
        u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())
    }

    fn u64_at(bytes: &[u8], at: usize) -> u64 {
        u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap())
    }

    /// The table that starts at guest-physical `address`, cut to its own length.
    fn table_at(tables: &Tables, address: u64) -> &[u8] {
        let start = usize::try_from(address - tables.base).unwrap();
        let length = u32_at(&tables.bytes, start + 4) as usize;
        &tables.bytes[start..start + length]
    }

    #[test]
    fn the_rsdp_has_both_checksums_and_points_at_an_xsdt() {
        let tables = build(BASE, 2);
        let rsdp = &tables.bytes[..RSDP_LEN];
        assert_eq!(&rsdp[0..8], b"RSD PTR ");
        assert_eq!(rsdp[15], 2);
        assert!(sums_to_zero(&rsdp[..20]));
        assert!(sums_to_zero(rsdp));
        assert_eq!(u32_at(rsdp, 20), 36);
        let xsdt = table_at(&tables, u64_at(rsdp, 24));
        assert_eq!(&xsdt[0..4], b"XSDT");
    }

    #[test]
    fn every_table_is_checksummed_and_the_xsdt_reaches_fadt_and_madt() {
        let tables = build(BASE, 4);
        let xsdt = table_at(&tables, u64_at(&tables.bytes, 24));
        assert!(sums_to_zero(xsdt));
        assert_eq!((xsdt.len() - HEADER_LEN) / 8, 2);
        let signatures: Vec<&[u8]> = (0..2)
            .map(|i| table_at(&tables, u64_at(xsdt, HEADER_LEN + 8 * i)))
            .map(|t| &t[0..4])
            .collect();
        assert_eq!(signatures, [b"FACP".as_slice(), b"APIC".as_slice()]);
        for i in 0..2 {
            assert!(sums_to_zero(table_at(
                &tables,
                u64_at(xsdt, HEADER_LEN + 8 * i)
            )));
        }
    }

    #[test]
    fn the_fadt_is_reduced_hardware_and_points_at_a_valid_dsdt() {
        let tables = build(BASE, 1);
        let xsdt = table_at(&tables, u64_at(&tables.bytes, 24));
        let fadt = table_at(&tables, u64_at(xsdt, HEADER_LEN));
        assert_eq!(fadt.len(), 276);
        assert_eq!(fadt[8], 6);
        assert_ne!(u32_at(fadt, 112) & (1 << 20), 0, "HW_REDUCED_ACPI");
        let dsdt = table_at(&tables, u64_at(fadt, 140));
        assert_eq!(&dsdt[0..4], b"DSDT");
        assert!(sums_to_zero(dsdt));
        assert_eq!(u64::from(u32_at(fadt, 40)), u64_at(fadt, 140));
    }

    #[test]
    fn the_madt_lists_each_processor_as_an_enabled_local_apic() {
        let tables = build(BASE, 3);
        let xsdt = table_at(&tables, u64_at(&tables.bytes, 24));
        let madt = table_at(&tables, u64_at(xsdt, HEADER_LEN + 8));
        assert_eq!(madt.len(), 44 + 3 * 8);
        assert_eq!(u32_at(madt, 36), LOCAL_APIC_ADDRESS);
        for cpu in 0..3usize {
            let entry = &madt[44 + 8 * cpu..52 + 8 * cpu];
            assert_eq!(entry[0], 0);
            assert_eq!(entry[1], 8);
            assert_eq!(usize::from(entry[2]), cpu);
            assert_eq!(usize::from(entry[3]), cpu);
            assert_eq!(u32_at(entry, 4) & 1, 1);
        }
    }

    #[test]
    fn the_aml_declares_the_vmbus_device_with_consistent_package_lengths() {
        let aml = vmbus_aml();
        assert_eq!(aml[0], 0x10, "ScopeOp");
        assert_eq!(
            usize::from(aml[1]),
            aml.len() - 1,
            "scope PkgLength counts itself and the body"
        );
        assert_eq!(&aml[2..7], b"\\_SB_");
        assert_eq!(&aml[7..9], &[0x5B, 0x82]);
        assert_eq!(usize::from(aml[9]), aml.len() - 9, "device PkgLength");
        assert_eq!(&aml[10..14], b"VMBS");
        let text = String::from_utf8_lossy(&aml);
        assert!(
            text.contains("_HID\u{d}VMBus\u{0}"),
            "_HID is the string VMBus"
        );
        assert!(aml.windows(4).any(|w| w == b"_CRS"));
        assert_eq!(&aml[aml.len() - 6..], &[0x11, 0x05, 0x0A, 0x02, 0x79, 0x00]);
    }

    #[test]
    fn tables_are_eight_byte_aligned_from_an_aligned_base() {
        let tables = build(BASE, 5);
        assert_eq!(tables.rsdp, BASE);
        assert_eq!(tables.bytes.len() % 8, 0);
        let xsdt = u64_at(&tables.bytes, 24);
        assert_eq!(xsdt % 8, 0);
    }

    // ---- PkgLength ----

    #[test]
    fn pkg_length_matches_hand_computed_encodings() {
        // body 0: total 1.
        assert_eq!(pkg_length(0), [0x01]);
        // body 62: total 63, the largest one-byte form.
        assert_eq!(pkg_length(62), [0x3F]);
        // body 63: one byte would be 64, so two: total 65 = 0x41, lead = 01<<6 | 1, next = 0x41 >> 4.
        assert_eq!(pkg_length(63), [0x41, 0x04]);
        // body 100: total 102 = 0x66.
        assert_eq!(pkg_length(100), [0x46, 0x06]);
        // body 4093: total 4095 = 0xFFF, the largest two-byte form.
        assert_eq!(pkg_length(4093), [0x4F, 0xFF]);
        // body 4094: total 4097 = 0x1001, three bytes: lead = 10<<6 | 1, then bits 4..12 = 0x00, bits 12..20 = 0x01.
        assert_eq!(pkg_length(4094), [0x81, 0x00, 0x01]);
        // body 0xF_FFFD: total 0xF_FFFF + 0 ... three bytes hold up to 0xF_FFFF: total 0xF_FFFF = body + 3.
        assert_eq!(pkg_length(0xF_FFFC), [0x8F, 0xFF, 0xFF]);
        // body 0xF_FFFD: total 0x10_0001 needs four bytes: lead = 11<<6 | 1, then 0x00, 0x00, 0x01.
        assert_eq!(pkg_length(0xF_FFFD), [0xC1, 0x00, 0x00, 0x01]);
    }

    /// Decodes a PkgLength at `at`: (value counting the PkgLength bytes, number of bytes used).
    fn read_pkg_length(bytes: &[u8], at: usize) -> (usize, usize) {
        let lead = bytes[at];
        let follow = usize::from(lead >> 6);
        if follow == 0 {
            return (usize::from(lead & 0x3F), 1);
        }
        assert_eq!(
            lead & 0x30,
            0,
            "bits 5-4 are reserved when more bytes follow"
        );
        let mut value = usize::from(lead & 0x0F);
        for i in 0..follow {
            value |= usize::from(bytes[at + 1 + i]) << (4 + 8 * i);
        }
        (value, 1 + follow)
    }

    #[test]
    fn pkg_length_round_trips_across_every_size_boundary() {
        for body in [
            0usize,
            1,
            61,
            62,
            63,
            64,
            4090,
            4093,
            4094,
            4095,
            1 << 16,
            0xF_FFFC,
            0xF_FFFD,
            1 << 24,
        ] {
            let encoded = pkg_length(body);
            let (value, used) = read_pkg_length(&encoded, 0);
            assert_eq!(used, encoded.len());
            assert_eq!(value, body + used, "body {body}");
        }
    }

    // ---- A walker for the AML subset emitted here ----

    #[derive(Debug, PartialEq, Eq, Clone)]
    enum Value {
        Int(u64),
        Str(String),
        Buffer(Vec<u8>),
    }

    #[derive(Debug)]
    struct Dev {
        name: String,
        names: Vec<(String, Value)>,
    }

    /// Parses `Scope(\_SB_) { Device... }` of the DSDT body into its devices; panics on anything outside the subset or on
    /// an inconsistent length, which is the point.
    fn walk(aml: &[u8]) -> Vec<Dev> {
        assert_eq!(aml[0], 0x10, "ScopeOp");
        let (len, used) = read_pkg_length(aml, 1);
        assert_eq!(1 + len, aml.len(), "scope length covers the whole AML");
        assert_eq!(&aml[1 + used..1 + used + 5], b"\\_SB_");
        let mut at = 1 + used + 5;
        let mut devices = Vec::new();
        while at < aml.len() {
            assert_eq!(&aml[at..at + 2], &[0x5B, 0x82], "DeviceOp");
            let (len, used) = read_pkg_length(aml, at + 2);
            let end = at + 2 + len;
            let name = String::from_utf8(aml[at + 2 + used..at + 6 + used].to_vec()).unwrap();
            let mut p = at + 6 + used;
            let mut names = Vec::new();
            while p < end {
                assert_eq!(aml[p], 0x08, "NameOp");
                let key = String::from_utf8(aml[p + 1..p + 5].to_vec()).unwrap();
                p += 5;
                let (value, size) = read_value(&aml[p..end]);
                names.push((key, value));
                p += size;
            }
            assert_eq!(p, end);
            devices.push(Dev { name, names });
            at = end;
        }
        devices
    }

    fn read_value(b: &[u8]) -> (Value, usize) {
        match b[0] {
            0x00 => (Value::Int(0), 1),
            0x01 => (Value::Int(1), 1),
            0x0A => (Value::Int(u64::from(b[1])), 2),
            0x0B => (Value::Int(u64::from(u16::from_le_bytes([b[1], b[2]]))), 3),
            0x0C => (
                Value::Int(u64::from(u32::from_le_bytes(b[1..5].try_into().unwrap()))),
                5,
            ),
            0x0E => (
                Value::Int(u64::from_le_bytes(b[1..9].try_into().unwrap())),
                9,
            ),
            0x0D => {
                let end = b.iter().skip(1).position(|c| *c == 0).unwrap() + 1;
                (
                    Value::Str(String::from_utf8(b[1..end].to_vec()).unwrap()),
                    end + 1,
                )
            }
            0x11 => {
                let (len, used) = read_pkg_length(b, 1);
                let (size, size_len) = read_value(&b[1 + used..]);
                let Value::Int(size) = size else {
                    panic!("BufferSize")
                };
                let data = &b[(1 + used + size_len)..=len];
                assert_eq!(data.len() as u64, size, "BufferSize equals the byte list");
                (Value::Buffer(data.to_vec()), 1 + len)
            }
            other => panic!("opcode {other:#x} is outside the subset"),
        }
    }

    #[derive(Debug, PartialEq, Eq)]
    enum Resource {
        Io {
            min: u16,
            max: u16,
            align: u8,
            len: u8,
        },
        Bus {
            flags: u8,
            min: u16,
            max: u16,
            len: u16,
        },
        Memory {
            wide: bool,
            flags: u8,
            min: u64,
            max: u64,
            len: u64,
        },
        End,
    }

    fn le(bytes: &[u8]) -> u64 {
        bytes.iter().rev().fold(0, |a, b| (a << 8) | u64::from(*b))
    }

    fn resources(mut b: &[u8]) -> Vec<Resource> {
        let mut out = Vec::new();
        while !b.is_empty() {
            let (r, used) = match b[0] {
                0x47 => {
                    assert_eq!(b[1], 1, "16-bit decode");
                    (
                        Resource::Io {
                            min: le(&b[2..4]) as u16,
                            max: le(&b[4..6]) as u16,
                            align: b[6],
                            len: b[7],
                        },
                        8,
                    )
                }
                0x79 => (Resource::End, 2),
                tag @ (0x87 | 0x88 | 0x8A) => {
                    let length = usize::from(u16::from_le_bytes([b[1], b[2]]));
                    let width = match tag {
                        0x88 => 2,
                        0x87 => 4,
                        _ => 8,
                    };
                    assert_eq!(length, 3 + 5 * width, "descriptor length field");
                    let body = &b[3..3 + length];
                    let field = |i: usize| le(&body[3 + i * width..3 + (i + 1) * width]);
                    let (kind, flags, tflags) = (body[0], body[1], body[2]);
                    assert_eq!(field(0), 0, "granularity");
                    assert_eq!(field(3), 0, "translation");
                    let r = if kind == 2 {
                        assert_eq!(tflags, 0);
                        Resource::Bus {
                            flags,
                            min: field(1) as u16,
                            max: field(2) as u16,
                            len: field(4) as u16,
                        }
                    } else {
                        assert_eq!(kind, 0);
                        Resource::Memory {
                            wide: tag == 0x8A,
                            flags: tflags,
                            min: field(1),
                            max: field(2),
                            len: field(4),
                        }
                    };
                    (r, 3 + length)
                }
                other => panic!("descriptor {other:#x} is outside the subset"),
            };
            out.push(r);
            b = &b[used..];
        }
        out
    }

    fn dsdt_aml(tables: &Tables) -> Vec<u8> {
        let xsdt = table_at(tables, u64_at(&tables.bytes, 24));
        let fadt = table_at(tables, u64_at(xsdt, HEADER_LEN));
        table_at(tables, u64_at(fadt, 140))[HEADER_LEN..].to_vec()
    }

    fn bridge() -> PciBridge {
        PciBridge::new(PciWindows {
            mem32: (0xC000_0000, 0x1000_0000),
            mem64: Some((0x40_0000_0000, 0x10_0000_0000)),
        })
    }

    fn int(dev: &Dev, name: &str) -> u64 {
        match dev.names.iter().find(|(n, _)| n == name).map(|(_, v)| v) {
            Some(Value::Int(v)) => *v,
            other => panic!("{name}: {other:?}"),
        }
    }

    fn pm() -> PowerManagement {
        PowerManagement {
            pm1a_evt_blk: 0x600,
            pm1a_cnt_blk: 0x604,
            sci_int: 9,
            slp_typ_s5: 5,
            hw_reduced: false,
            sleep_control: 0x608,
            sleep_status: 0x609,
        }
    }

    #[test]
    fn without_power_management_nothing_changes() {
        for pci in [None, Some(bridge())] {
            assert_eq!(
                build_with_pm(BASE, 2, pci, None).unwrap(),
                build_with_pci(BASE, 2, pci).unwrap()
            );
        }
    }

    #[test]
    fn power_management_describes_pm1a_and_drops_hw_reduced() {
        let tables = build_with_pm(BASE, 1, None, Some(pm())).unwrap();
        let xsdt = table_at(&tables, u64_at(&tables.bytes, 24));
        let fadt = table_at(&tables, u64_at(xsdt, HEADER_LEN));
        assert!(sums_to_zero(fadt));
        let flags = u32_at(fadt, 112);
        assert_eq!(flags & (1 << 20), 0, "HW_REDUCED_ACPI must be clear");
        assert_eq!(
            flags & 0b111_0001,
            0b111_0001,
            "WBINVD, no fixed buttons, no fixed RTC"
        );
        assert_eq!(u16::from_le_bytes([fadt[46], fadt[47]]), 9);
        assert_eq!(u32_at(fadt, 48), 0, "no SMI command port");
        assert_eq!(u32_at(fadt, 56), 0x600);
        assert_eq!(u32_at(fadt, 64), 0x604);
        assert_eq!((fadt[88], fadt[89]), (4, 2));
        // The extended fields agree: I/O space (1), 16 bits, word access, the same port.
        for (at, port) in [(148, 0x600u64), (172, 0x604)] {
            assert_eq!(
                &fadt[at..at + 4],
                &[1, if at == 148 { 32 } else { 16 }, 0, 2]
            );
            assert_eq!(u64_at(fadt, at + 4), port);
        }
        // The legacy path leaves the hardware-reduced sleep registers empty.
        assert!(fadt[244..268].iter().all(|b| *b == 0));
    }

    #[test]
    fn hardware_reduced_power_management_keeps_the_flag_and_names_the_sleep_registers() {
        let pm = PowerManagement {
            hw_reduced: true,
            ..pm()
        };
        let tables = build_with_pm(BASE, 1, None, Some(pm)).unwrap();
        let xsdt = table_at(&tables, u64_at(&tables.bytes, 24));
        let fadt = table_at(&tables, u64_at(xsdt, HEADER_LEN));
        assert!(sums_to_zero(fadt));
        assert_ne!(u32_at(fadt, 112) & (1 << 20), 0);
        assert_eq!(&fadt[244..248], &[1, 8, 0, 1]);
        assert_eq!(u64_at(fadt, 248), 0x608);
        assert_eq!(&fadt[256..260], &[1, 8, 0, 1]);
        assert_eq!(u64_at(fadt, 260), 0x609);
        assert!(fadt[56..68].iter().all(|b| *b == 0), "no PM1 blocks");
    }

    #[test]
    fn the_dsdt_defines_s5_as_a_four_element_package_after_the_scope() {
        let tables = build_with_pm(BASE, 1, None, Some(pm())).unwrap();
        let aml = dsdt_aml(&tables);
        let scope = vmbus_aml();
        assert_eq!(&aml[..scope.len()], &scope[..]);
        // NameOp, "_S5_", PackageOp, PkgLength 7 (itself, NumElements, ByteConst 5 and three ZeroOps), 4 elements.
        assert_eq!(
            &aml[scope.len()..],
            [
                0x08, b'_', b'S', b'5', b'_', 0x12, 0x07, 0x04, 0x0A, 0x05, 0x00, 0x00, 0x00
            ]
        );
    }

    #[test]
    fn no_bridge_leaves_the_tables_byte_identical() {
        for cpus in [1u8, 4] {
            assert_eq!(build_with_pci(BASE, cpus, None).unwrap(), build(BASE, cpus));
        }
        // Without a bridge the DSDT body is exactly the legacy one-device scope (its _CRS length is the old over-count).
        assert_eq!(dsdt_aml(&build(BASE, 1)), vmbus_aml());
    }

    #[test]
    fn the_host_bridge_is_declared_next_to_vmbus_and_parses_back() {
        let tables = build_with_pci(BASE, 2, Some(bridge())).unwrap();
        let devices = walk(&dsdt_aml(&tables));
        assert_eq!(
            devices.iter().map(|d| d.name.as_str()).collect::<Vec<_>>(),
            ["VMBS", "PCI0"]
        );
        let pci = &devices[1];
        assert_eq!(int(pci, "_HID"), 0x080A_D041, "EISAID PNP0A08");
        assert_eq!(int(pci, "_CID"), 0x030A_D041, "EISAID PNP0A03");
        assert_eq!(int(pci, "_UID"), 0);
        assert_eq!(int(pci, "_SEG"), 0);
        assert_eq!(int(pci, "_BBN"), 0);
        let Some((_, Value::Buffer(crs))) = pci.names.iter().find(|(n, _)| n == "_CRS") else {
            panic!("no _CRS");
        };
        assert_eq!(
            resources(crs),
            [
                Resource::Bus {
                    flags: 0x0C,
                    min: 0,
                    max: 0,
                    len: 1
                },
                Resource::Io {
                    min: 0xCF8,
                    max: 0xCF8,
                    align: 1,
                    len: 8
                },
                Resource::Memory {
                    wide: false,
                    flags: 1,
                    min: 0xC000_0000,
                    max: 0xCFFF_FFFF,
                    len: 0x1000_0000
                },
                Resource::Memory {
                    wide: true,
                    flags: 1,
                    min: 0x40_0000_0000,
                    max: 0x4F_FFFF_FFFF,
                    len: 0x10_0000_0000
                },
                Resource::End,
            ]
        );
        // The scope is now longer than 63 bytes and used the two-byte PkgLength form.
        let aml = dsdt_aml(&tables);
        assert_eq!(aml[1] >> 6, 1);
    }

    #[test]
    fn the_64_bit_window_is_optional_and_the_bus_range_a_parameter() {
        let mut b = bridge();
        b.windows.mem64 = None;
        b.bus_range = (0, 255);
        let tables = build_with_pci(BASE, 1, Some(b)).unwrap();
        let devices = walk(&dsdt_aml(&tables));
        let Some((_, Value::Buffer(crs))) = devices[1].names.iter().find(|(n, _)| n == "_CRS")
        else {
            panic!("no _CRS");
        };
        let found = resources(crs);
        assert_eq!(found.len(), 4);
        assert_eq!(
            found[0],
            Resource::Bus {
                flags: 0x0C,
                min: 0,
                max: 255,
                len: 256
            }
        );
    }

    #[test]
    fn a_nonzero_first_bus_becomes_bbn() {
        let mut b = bridge();
        b.bus_range = (4, 9);
        let devices = walk(&dsdt_aml(&build_with_pci(BASE, 1, Some(b)).unwrap()));
        assert_eq!(int(&devices[1], "_BBN"), 4);
    }

    #[test]
    fn refused_descriptions() {
        let mut b = bridge();
        b.windows.mem32 = (0xF000_0000, 0x2000_0000); // ends above 4 GiB
        assert_eq!(
            build_with_pci(BASE, 1, Some(b)).unwrap_err(),
            PciError::Mem32
        );
        b.windows.mem32 = (0xC000_0000, 0);
        assert_eq!(
            build_with_pci(BASE, 1, Some(b)).unwrap_err(),
            PciError::Mem32
        );
        let mut b = bridge();
        b.windows.mem64 = Some((u64::MAX, 2));
        assert_eq!(
            build_with_pci(BASE, 1, Some(b)).unwrap_err(),
            PciError::Mem64
        );
        let mut b = bridge();
        b.bus_range = (3, 2);
        assert_eq!(
            build_with_pci(BASE, 1, Some(b)).unwrap_err(),
            PciError::BusRange
        );
    }

    #[test]
    fn the_mcfg_table_is_reachable_from_the_xsdt_and_checksummed() {
        let tables = build_with_pci(BASE, 2, Some(bridge().with_mcfg(0xB000_0000))).unwrap();
        let xsdt = table_at(&tables, u64_at(&tables.bytes, 24));
        assert_eq!((xsdt.len() - HEADER_LEN) / 8, 3);
        let mut signatures = Vec::new();
        for i in 0..3 {
            let table = table_at(&tables, u64_at(xsdt, HEADER_LEN + 8 * i));
            assert!(sums_to_zero(table), "table {i}");
            signatures.push(table[0..4].to_vec());
        }
        assert_eq!(
            signatures,
            [b"FACP".to_vec(), b"APIC".to_vec(), b"MCFG".to_vec()]
        );
        let mcfg = table_at(&tables, u64_at(xsdt, HEADER_LEN + 16));
        assert_eq!(mcfg.len(), 60);
        assert_eq!(u64_at(mcfg, 44), 0xB000_0000);
        assert_eq!(&mcfg[52..56], &[0, 0, 0, 255], "segment 0, buses 0 to 255");
        assert!(sums_to_zero(&tables.bytes[..RSDP_LEN]));
        assert_eq!(tables.bytes.len() % 8, 0);
        // The bridge's bus range follows the MCFG constructor.
        let devices = walk(&dsdt_aml(&tables));
        let Some((_, Value::Buffer(crs))) = devices[1].names.iter().find(|(n, _)| n == "_CRS")
        else {
            panic!("no _CRS");
        };
        assert_eq!(
            resources(crs)[0],
            Resource::Bus {
                flags: 0x0C,
                min: 0,
                max: 255,
                len: 256
            }
        );
    }

    #[test]
    fn every_table_with_a_bridge_checksums_and_all_pointers_resolve() {
        let tables = build_with_pci(BASE, 8, Some(bridge().with_mcfg(0xB000_0000))).unwrap();
        let xsdt = table_at(&tables, u64_at(&tables.bytes, 24));
        let fadt = table_at(&tables, u64_at(xsdt, HEADER_LEN));
        let dsdt = table_at(&tables, u64_at(fadt, 140));
        assert!(sums_to_zero(fadt) && sums_to_zero(dsdt) && sums_to_zero(xsdt));
        assert_eq!(&dsdt[0..4], b"DSDT");
        // Every table lies inside the buffer and none overlaps the next.
        let mut spans: Vec<(u64, u64)> = vec![(tables.base, tables.base + RSDP_LEN as u64)];
        for i in 0..3 {
            let at = u64_at(xsdt, HEADER_LEN + 8 * i);
            spans.push((at, at + u64::from(u32_at(table_at(&tables, at), 4))));
        }
        let dsdt_at = u64_at(fadt, 140);
        spans.push((dsdt_at, dsdt_at + dsdt.len() as u64));
        spans.sort_unstable();
        for pair in spans.windows(2) {
            assert!(pair[0].1 <= pair[1].0, "{pair:?}");
        }
        assert!(spans.last().unwrap().1 <= tables.base + tables.bytes.len() as u64);
    }

    fn chipset() -> Chipset {
        Chipset {
            ioapic: IoApicEntry {
                id: 1,
                address: 0xFEC0_0000,
                gsi_base: 0,
            },
            overrides: vec![SourceOverride {
                source: 0,
                gsi: 2,
                flags: 0,
            }],
            rtc_irq: None,
        }
    }

    #[test]
    fn without_a_chipset_every_builder_gives_the_same_bytes() {
        for cpus in [1, 2, 8] {
            let plain = build(BASE, cpus);
            let via = build_with_chipset(BASE, cpus, None, None, None).unwrap();
            assert_eq!(plain, via);
            let pm = PowerManagement {
                pm1a_evt_blk: 0x600,
                pm1a_cnt_blk: 0x604,
                sci_int: 9,
                slp_typ_s5: 5,
                hw_reduced: true,
                sleep_control: 0x608,
                sleep_status: 0x609,
            };
            assert_eq!(
                build_with_pm(BASE, cpus, Some(bridge()), Some(pm)).unwrap(),
                build_with_chipset(BASE, cpus, Some(bridge()), Some(pm), None).unwrap()
            );
        }
    }

    #[test]
    fn the_madt_lists_the_io_apic_and_the_overrides_after_the_processors() {
        let tables = build_with_chipset(BASE, 2, None, None, Some(&chipset())).unwrap();
        let xsdt = table_at(&tables, u64_at(&tables.bytes, 24));
        let madt = table_at(&tables, u64_at(xsdt, HEADER_LEN + 8));
        assert_eq!(&madt[0..4], b"APIC");
        assert!(sums_to_zero(madt));
        assert_eq!(madt.len(), 44 + 2 * 8 + 12 + 10);
        // Table 5.24: type 1, length 12, ID, reserved, address, GSI base.
        let io = &madt[44 + 16..44 + 28];
        assert_eq!(io[..4], [1, 12, 1, 0]);
        assert_eq!(u32_at(io, 4), 0xFEC0_0000);
        assert_eq!(u32_at(io, 8), 0);
        // Table 5.25: type 2, length 10, bus 0, source, GSI, flags.
        let iso = &madt[44 + 28..44 + 38];
        assert_eq!(iso[..4], [2, 10, 0, 0]);
        assert_eq!(u32_at(iso, 4), 2);
        assert_eq!(iso[8..10], [0, 0]);
        // The processors are untouched.
        assert_eq!(madt[44], 0);
        assert_eq!(madt[44 + 8], 0);
        // Every other table is the table the plain builder makes (the tables sit at the same offsets only up to the MADT).
        assert_eq!(&tables.bytes[..40], &build(BASE, 2).bytes[..40]);
    }

    #[test]
    fn a_chipset_with_reserved_flags_or_repeated_sources_is_refused() {
        let with = |overrides: Vec<SourceOverride>| Chipset {
            overrides,
            ..chipset()
        };
        let one = |flags| SourceOverride {
            source: 9,
            gsi: 9,
            flags,
        };
        for bad in [0b10, 0b1000, 0x10, 0x8000] {
            assert_eq!(
                build_with_chipset(BASE, 1, None, None, Some(&with(vec![one(bad)]))).unwrap_err(),
                BuildError::Chipset(ChipsetError::ReservedFlags),
                "{bad:#x}"
            );
        }
        for good in [0, 0b0101, 0b1111, 0b1101] {
            build_with_chipset(BASE, 1, None, None, Some(&with(vec![one(good)]))).unwrap();
        }
        assert_eq!(
            build_with_chipset(BASE, 1, None, None, Some(&with(vec![one(0), one(5)]))).unwrap_err(),
            BuildError::Chipset(ChipsetError::DuplicateSource)
        );
        let many: Vec<_> = (0..=MAX_SOURCE_OVERRIDES as u8)
            .map(|source| SourceOverride {
                source,
                gsi: 0,
                flags: 0,
            })
            .collect();
        assert_eq!(
            build_with_chipset(BASE, 1, None, None, Some(&with(many))).unwrap_err(),
            BuildError::Chipset(ChipsetError::TooManyOverrides)
        );
    }

    #[test]
    fn the_rtc_device_is_declared_with_its_ports_and_interrupt() {
        let with = |rtc_irq| Chipset {
            rtc_irq,
            ..chipset()
        };
        let plain = build_with_chipset(BASE, 1, None, None, Some(&with(None))).unwrap();
        let tables = build_with_chipset(BASE, 1, None, None, Some(&with(Some(8)))).unwrap();
        assert_ne!(plain, tables);
        let devices = walk(&dsdt_aml(&tables));
        assert_eq!(
            devices.iter().map(|d| d.name.as_str()).collect::<Vec<_>>(),
            ["VMBS", "RTC_"]
        );
        // EISAID("PNP0B00") compresses to 41 D0 0B 00, read back as a big-endian-packed DWord by `read_value`.
        assert_eq!(
            int(&devices[1], "_HID"),
            u64::from(u32::from_le_bytes([0x41, 0xD0, 0x0B, 0x00]))
        );
        let Some((_, Value::Buffer(crs))) = devices[1].names.iter().find(|(n, _)| n == "_CRS")
        else {
            panic!("no _CRS");
        };
        assert_eq!(
            crs[..],
            [
                0x47, 0x01, 0x70, 0x00, 0x70, 0x00, 0x01,
                0x02, // IO(Decode16, 0x70, 0x70, 1, 2)
                0x22, 0x00, 0x01, // IRQNoFlags(){8}
                0x79, 0x00
            ]
        );
        // The VMBus device keeps its legacy bytes only when nothing follows it.
        assert_eq!(
            build_with_chipset(BASE, 1, None, None, Some(&with(Some(15))))
                .unwrap()
                .bytes
                .len()
                % 8,
            0
        );
        for bad in [16, 255] {
            assert_eq!(
                build_with_chipset(BASE, 1, None, None, Some(&with(Some(bad)))).unwrap_err(),
                BuildError::Chipset(ChipsetError::RtcIrq)
            );
        }
        // The I/O APIC alone leaves the DSDT as it was.
        assert_eq!(dsdt_aml(&plain), dsdt_aml(&build(BASE, 1)));
    }
}
