//! What the two ends of the synthetic SCSI device agree on: the class GUID, the `vstor_packet` operations, sizes and
//! statuses, and the completion payloads (`docs/storvsc-from-kernel-image.md`, `docs/ghidra-storvsc-findings.md`). No I/O
//! and no side: the host is `hypervkit-storvsp` and the guest driver is `hypervkit-storvsc`.

#![no_std]

extern crate alloc;

use alloc::vec;
use alloc::vec::Vec;

use hypervkit_vmbus_protocol::guid::guid;

/// The synthetic SCSI device class `ba6163d9-04a1-4d29-b605-72e2ffb1dc7f` as the mixed-endian bytes of an offer. The
/// guest bound it (`docs/vmbus-observed.md`, 2026-12-19), so its role is observed.
pub const SCSI_CLASS: [u8; 16] = guid(
    0xba61_63d9,
    0x04a1,
    0x4d29,
    [0xb6, 0x05, 0x72, 0xe2, 0xff, 0xb1, 0xdc, 0x7f],
);

/// Size of a `vstor_packet`, which is also the exact payload size accepted.
pub const VSTOR_PACKET_LEN: usize = 64;

/// `vstor_packet.operation` values used here (`docs/storvsc-from-kernel-image.md` section 3).
pub mod op {
    /// `COMPLETE_IO`: the operation of every reply.
    pub const COMPLETE_IO: u32 = 1;
    /// `EXECUTE_SRB`.
    pub const EXECUTE_SRB: u32 = 3;
    /// `BEGIN_INITIALIZATION`.
    pub const BEGIN_INITIALIZATION: u32 = 7;
    /// `END_INITIALIZATION`.
    pub const END_INITIALIZATION: u32 = 8;
    /// `QUERY_PROTOCOL_VERSION`.
    pub const QUERY_PROTOCOL_VERSION: u32 = 9;
    /// `QUERY_PROPERTIES`.
    pub const QUERY_PROPERTIES: u32 = 10;
    /// `ENUMERATE_BUS`: host to guest, "rescan" (from the Windows driver's packet callback).
    pub const ENUMERATE_BUS: u32 = 0xB;
}

/// The status of a refused protocol version (`STATUS_REVISION_MISMATCH` by memory of the NTSTATUS list; the value is
/// from the decompile). The Windows guest then offers its next version.
pub const STATUS_REVISION_MISMATCH: u32 = 0xC000_0059;

/// The channel's maximum packet size a Windows guest asks for (`VmbChannelInitSetMaximumPacketSize`, F15 of
/// `docs/ghidra-vmbkmcl-findings.md`; read from a decompile): the guest rejects a host packet whose payload, padding
/// included, is larger.
pub const MAX_PACKET_LEN: usize = 0x40;

/// The packet size before a version is accepted (Windows: the oldest layout).
pub const INITIAL_PACKET_LEN: usize = 48;

/// Largest `max_transfer_bytes` the Windows guest accepts; larger values are a fast-fail there.
pub const MAX_TRANSFER_BYTES_LIMIT: u32 = 0x80_0000;

/// `srb_status` of an error with valid autosense data.
pub const SRB_ERROR_AUTOSENSE: u8 = 0x84;
/// `scsi_status` CHECK CONDITION.
pub const SCSI_CHECK_CONDITION: u8 = 2;
/// Length of the fixed-format sense data built here (the guest allows at most 0x14).
pub const SENSE_LEN: u8 = 18;

/// `srb_status` of a command to a LUN that does not exist (section 10.3; the guest removes the LUN).
pub const SRB_INVALID_LUN: u8 = 0x20;
/// `srb_status` of success.
pub const SRB_SUCCESS: u8 = 1;

/// The completion payload of section 10.7: operation 1, `vm_srb.length` 0x34 (not read by the guest), `srb_status`,
/// `data_transfer_length`; every other byte zero (`scsi_status` 0).
#[must_use]
pub fn completion(srb_status: u8, data_transfer_length: u32) -> Vec<u8> {
    let mut p = vec![0u8; VSTOR_PACKET_LEN];
    p[0..4].copy_from_slice(&op::COMPLETE_IO.to_le_bytes());
    p[12..14].copy_from_slice(&0x34u16.to_le_bytes());
    p[14] = srb_status;
    p[24..28].copy_from_slice(&data_transfer_length.to_le_bytes());
    p
}

/// The completion payload of a CHECK CONDITION: `srb_status` 0x84, `scsi_status` 2, `sense_info_length` 18 and
/// fixed-format sense (response code 0x70, additional length 10) at offset 28. Transfers no data. The sense key is
/// masked to four bits. **Not produced by any command of the host**; a builder for a later stage.
#[must_use]
pub fn check_condition_completion(sense_key: u8, asc: u8, ascq: u8) -> Vec<u8> {
    let mut p = completion(SRB_ERROR_AUTOSENSE, 0);
    p[15] = SCSI_CHECK_CONDITION;
    p[21] = SENSE_LEN;
    p[28] = 0x70;
    p[30] = sense_key & 0x0f;
    p[35] = 10;
    p[40] = asc;
    p[41] = ascq;
    p
}

/// The payload of the unsolicited `ENUMERATE_BUS` packet that makes a Windows guest rescan (add a disk after boot): a
/// 64-byte `vstor_packet`, operation 0xB, every other byte zero.
#[must_use]
pub fn enumerate_bus_payload() -> Vec<u8> {
    let mut p = vec![0u8; VSTOR_PACKET_LEN];
    p[0..4].copy_from_slice(&op::ENUMERATE_BUS.to_le_bytes());
    p
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_class_guid_and_the_payloads_are_these_bytes() {
        assert_eq!(
            SCSI_CLASS,
            [
                0xd9, 0x63, 0x61, 0xba, 0xa1, 0x04, 0x29, 0x4d, 0xb6, 0x05, 0x72, 0xe2, 0xff, 0xb1,
                0xdc, 0x7f
            ]
        );
        let mut done = [0u8; 64];
        done[0] = 1;
        done[12] = 0x34;
        done[14] = SRB_SUCCESS;
        done[24..28].copy_from_slice(&0x0102_0304u32.to_le_bytes());
        assert_eq!(completion(SRB_SUCCESS, 0x0102_0304), done);
        let mut bus = [0u8; 64];
        bus[0] = 0xb;
        assert_eq!(enumerate_bus_payload(), bus);
        let cc = check_condition_completion(0xf5, 0x24, 1);
        assert_eq!(
            [
                cc[14], cc[15], cc[21], cc[28], cc[30], cc[35], cc[40], cc[41]
            ],
            [0x84, 2, 18, 0x70, 5, 10, 0x24, 1]
        );
    }
}
