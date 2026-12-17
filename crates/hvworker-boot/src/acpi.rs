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

const OEM_ID: &[u8; 6] = b"HVWKR ";
const OEM_TABLE_ID: &[u8; 8] = b"HVWORKER";
const CREATOR_ID: &[u8; 4] = b"HVWK";
const HEADER_LEN: usize = 36;
const FADT_LEN: usize = 276;
const RSDP_LEN: usize = 36;

/// The physical address ACPI expects each processor's local APIC at (MADT field "Local Interrupt Controller Address").
pub const LOCAL_APIC_ADDRESS: u32 = 0xFEE0_0000;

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

/// The AML for `Scope(\_SB_) { Device(VMBS) { Name(_HID,"VMBus") Name(_UID,0) Name(_CRS,Buffer(){0x79,0x00}) } }`.
///
/// Every package length here is below 64, so each is the one-byte form that counts itself and what follows it.
fn vmbus_aml() -> Vec<u8> {
    let mut device_body = Vec::new();
    device_body.extend(b"VMBS");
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
    device_body.extend([0x11, 0x06, 0x0A, 0x02, 0x79, 0x00]); // BufferOp, PkgLength 6, size 2 (ByteConst), EndTag
    let device_len = u8::try_from(device_body.len() + 1).unwrap_or(u8::MAX);
    let mut scope_body = Vec::new();
    scope_body.extend(b"\\_SB_");
    scope_body.extend([0x5B, 0x82, device_len]); // ExtOpPrefix, DeviceOp, PkgLength
    scope_body.extend(device_body);
    let scope_len = u8::try_from(scope_body.len() + 1).unwrap_or(u8::MAX);
    let mut aml = vec![0x10, scope_len]; // ScopeOp, PkgLength
    aml.extend(scope_body);
    aml
}

fn dsdt() -> Vec<u8> {
    let aml = vmbus_aml();
    let mut table = header(*b"DSDT", HEADER_LEN + aml.len(), 2);
    table[HEADER_LEN..].copy_from_slice(&aml);
    checksum_fix(&mut table, 9);
    table
}

fn fadt(dsdt_address: u64) -> Vec<u8> {
    let mut table = header(*b"FACP", FADT_LEN, 6);
    // DSDT (32-bit) at 40 and X_DSDT at 140: the 64-bit field wins when non-zero.
    let low = u32::try_from(dsdt_address).unwrap_or(0);
    table[40..44].copy_from_slice(&low.to_le_bytes());
    table[140..148].copy_from_slice(&dsdt_address.to_le_bytes());
    // Flags (offset 112): WBINVD (bit 0) and HW_REDUCED_ACPI (bit 20).
    table[112..116].copy_from_slice(&((1u32 << 0) | (1u32 << 20)).to_le_bytes());
    table[131] = 3; // FADT minor version
    table[268..276].copy_from_slice(b"hvworker"); // Hypervisor Vendor Identity
    checksum_fix(&mut table, 9);
    table
}

fn madt(cpus: u8) -> Vec<u8> {
    let length = 44 + 8 * usize::from(cpus);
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
    let dsdt = dsdt();
    let madt = madt(cpus);
    let fadt_len = align8(FADT_LEN);
    let rsdp_len = align8(RSDP_LEN);
    let xsdt_len = align8(HEADER_LEN + 16);
    let fadt_at = base + (rsdp_len + xsdt_len) as u64;
    let madt_at = fadt_at + fadt_len as u64;
    let dsdt_at = madt_at + align8(madt.len()) as u64;
    let xsdt_at = base + rsdp_len as u64;
    let mut bytes = Vec::new();
    for (table, padded) in [
        (rsdp(xsdt_at), rsdp_len),
        (xsdt(&[fadt_at, madt_at]), xsdt_len),
        (fadt(dsdt_at), fadt_len),
        (madt.clone(), align8(madt.len())),
        (dsdt.clone(), align8(dsdt.len())),
    ] {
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
        assert_eq!(&aml[aml.len() - 6..], &[0x11, 0x06, 0x0A, 0x02, 0x79, 0x00]);
    }

    #[test]
    fn tables_are_eight_byte_aligned_from_an_aligned_base() {
        let tables = build(BASE, 5);
        assert_eq!(tables.rsdp, BASE);
        assert_eq!(tables.bytes.len() % 8, 0);
        let xsdt = u64_at(&tables.bytes, 24);
        assert_eq!(xsdt % 8, 0);
    }
}
