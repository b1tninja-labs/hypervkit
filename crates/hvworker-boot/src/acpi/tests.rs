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
    let Some((_, Value::Buffer(crs))) = devices[1].names.iter().find(|(n, _)| n == "_CRS") else {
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
    let Some((_, Value::Buffer(crs))) = devices[1].names.iter().find(|(n, _)| n == "_CRS") else {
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
        com1: false,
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
    let Some((_, Value::Buffer(crs))) = devices[1].names.iter().find(|(n, _)| n == "_CRS") else {
        panic!("no _CRS");
    };
    assert_eq!(
        crs[..],
        [
            0x47, 0x01, 0x70, 0x00, 0x70, 0x00, 0x01, 0x02, // IO(Decode16, 0x70, 0x70, 1, 2)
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

#[test]
fn com1_adds_a_pnp0501_device_and_nothing_else() {
    let dsdt = |chipset: &Chipset| {
        let tables = build_with_chipset(BASE, 1, None, None, Some(chipset)).unwrap();
        tables.bytes
    };
    let without = chipset();
    let with = Chipset {
        com1: true,
        ..chipset()
    };
    // _HID PNP0501, IO(0x3F8, 8 ports), IRQNoFlags(){4}, End Tag.
    let needles: [&[u8]; 3] = [
        b"COM1\x08_HID\x0c\x41\xd0\x05\x01",
        &[0x47, 0x01, 0xf8, 0x03, 0xf8, 0x03, 0x01, 0x08],
        &[0x22, 0x10, 0x00, 0x79, 0x00],
    ];
    let (with, without) = (dsdt(&with), dsdt(&without));
    for needle in needles {
        assert!(
            with.windows(needle.len()).any(|w| w == needle),
            "{needle:x?}"
        );
        assert!(!without.windows(needle.len()).any(|w| w == needle));
    }
}
