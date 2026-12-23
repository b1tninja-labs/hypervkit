//! GUIDs as their wire bytes, and the class identifiers that belong to no one device.

/// The mixed-endian wire bytes of the GUID `d1-d2-d3-d4[0..2]-d4[2..8]`: the first three fields little-endian, the rest as
/// written.
#[must_use]
pub const fn guid(d1: u32, d2: u16, d3: u16, d4: [u8; 8]) -> [u8; 16] {
    let a = d1.to_le_bytes();
    let b = d2.to_le_bytes();
    let c = d3.to_le_bytes();
    [
        a[0], a[1], a[2], a[3], b[0], b[1], c[0], c[1], d4[0], d4[1], d4[2], d4[3], d4[4], d4[5],
        d4[6], d4[7],
    ]
}

/// The class GUID of the remote-desktop-virtualization (RDV) pipe offer: `276aacf4-ac15-426c-98dd-7521ad3f01fe`
/// (`docs/ghidra-icsvc-findings.md` section 2, type 6; `docs/ghidra-vmrdvcore-findings.md`).
pub const RDV_CLASS: [u8; 16] = guid(
    0x276a_acf4,
    0xac15,
    0x426c,
    [0x98, 0xdd, 0x75, 0x21, 0xad, 0x3f, 0x01, 0xfe],
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_rdv_class_has_the_wire_bytes_of_its_guid() {
        assert_eq!(
            RDV_CLASS,
            [
                0xf4, 0xac, 0x6a, 0x27, 0x15, 0xac, 0x6c, 0x42, 0x98, 0xdd, 0x75, 0x21, 0xad, 0x3f,
                0x01, 0xfe,
            ]
        );
    }
}
