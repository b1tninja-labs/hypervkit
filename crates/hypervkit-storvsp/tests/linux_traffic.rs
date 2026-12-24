//! A Linux guest's traffic, built byte for byte from what is recorded about `hv_storvsc` and not from our own guest
//! driver: the 64-byte handshake of `docs/storvsc-from-kernel-image.md` section 4 (transaction id -3), the type-9 packet
//! of section 10.1 (the first of which was observed: id 0xc1, pfn 0x48ee, offset 0xe00) and the commands of the scan of
//! section 10.5. The CDBs of the later commands of that scan are the standard forms and have not been captured from a
//! guest. One real run had a Linux guest read a disk's partition table (`docs/linux-disk-real-run-2026-12-23.md`); it
//! recorded the guest's console, not the commands.

use std::collections::BTreeMap;

use hypervkit_blk::ReadOnlyMemBackend;
use hypervkit_storvsp::disk::{ReadOnlyDisk, VENDOR};
use hypervkit_storvsp::{StorProfile, StorVsp};
use hypervkit_vmbus::probe::{ProbeMemory, ProbeResponder, Reply};
use hypervkit_vmbus_protocol::SparseMemory;
use hypervkit_vmbus_protocol::packet::Packet;

const PFN: u64 = 0x48ee;
const OFFSET: u32 = 0xe00;
const DATA: u64 = PFN * 4096 + OFFSET as u64;
const INIT_TXID: u64 = u64::MAX - 2;

/// Sector `n` holds the byte `n + 1`.
fn disk() -> ReadOnlyDisk {
    let data = (0..64u8).flat_map(|n| [n + 1; 512]).collect();
    ReadOnlyDisk::new(Box::new(ReadOnlyMemBackend::from_bytes(data)), [7; 16]).unwrap()
}

/// The default profile with a disk for a Linux guest.
fn responder() -> StorVsp {
    StorVsp::new().with_linux_disk(disk())
}

fn packet(kind: u16, offset8: u16, txid: u64, body: &[u8], vstor: &[u8]) -> Packet {
    let mut b = vec![0u8; 16];
    b.extend_from_slice(body);
    b.extend_from_slice(vstor);
    b[0..2].copy_from_slice(&kind.to_le_bytes());
    b[2..4].copy_from_slice(&offset8.to_le_bytes());
    let length8 = u16::try_from(b.len() / 8).unwrap();
    b[4..6].copy_from_slice(&length8.to_le_bytes());
    b[6..8].copy_from_slice(&1u16.to_le_bytes());
    b[8..16].copy_from_slice(&txid.to_le_bytes());
    Packet::from_bytes(0, b).unwrap()
}

fn vstor(operation: u32) -> [u8; 64] {
    let mut p = [0u8; 64];
    p[0..4].copy_from_slice(&operation.to_le_bytes());
    p[4..8].copy_from_slice(&1u32.to_le_bytes());
    p
}

/// `vm_srb` of section 7 for `path`/`target` 0, LUN 0.
fn srb(path: u8, target: u8, cdb: &[u8], data_in: u8, length: u32) -> [u8; 64] {
    let mut p = vstor(3);
    p[12] = 0x34;
    p[18] = target;
    p[17] = path;
    p[20] = u8::try_from(cdb.len()).unwrap();
    p[21] = 0x14;
    p[22] = data_in;
    p[24..28].copy_from_slice(&length.to_le_bytes());
    p[28..28 + cdb.len()].copy_from_slice(cdb);
    p[52] = if length == 0 { 0x08 } else { 0x48 };
    p[56] = 60;
    p
}

struct Guest {
    host: StorVsp,
    ram: SparseMemory,
    next: u64,
}

impl Guest {
    fn new(host: StorVsp) -> Self {
        let mut ram = SparseMemory::new();
        for pfn in PFN..PFN + 3 {
            ram.map_page(pfn);
        }
        Self {
            host,
            ram,
            next: 0xc1,
        }
    }

    fn post(&mut self, packet: &Packet) -> Vec<Reply> {
        let gpadls: BTreeMap<u32, Vec<u64>> = BTreeMap::new();
        let mut access = ProbeMemory::new(&mut self.ram, &gpadls);
        self.host.on_packet_with_memory(packet, &mut access)
    }

    /// One init request; returns the 64 bytes the guest's waiting code tests (operation 1, status 0).
    fn init(&mut self, operation: u32, version: u16) -> Vec<u8> {
        let mut p = vstor(operation);
        p[12..14].copy_from_slice(&version.to_le_bytes());
        let replies = self.post(&packet(6, 2, INIT_TXID, &[], &p));
        assert_eq!(replies.len(), 1, "operation {operation} is not answered");
        let reply = &replies[0];
        assert_eq!(reply.transaction_id, INIT_TXID);
        assert_eq!(reply.payload.len(), 64);
        assert_eq!(reply.payload[..4], [1, 0, 0, 0]);
        assert_eq!(reply.payload[8..12], [0; 4]);
        reply.payload.clone()
    }

    fn handshake(&mut self) {
        self.init(7, 0);
        self.init(9, 0x0602);
        let properties = self.init(10, 0);
        assert_ne!(properties[24..28], [0; 4], "max_transfer_bytes");
        self.init(8, 0);
    }

    /// One command; returns the completion (`srb_status`, `data_transfer_length`, sense key) and the data.
    fn command(&mut self, path: u8, target: u8, cdb: &[u8], length: u32) -> (u8, u32, u8, Vec<u8>) {
        let txid = self.next;
        self.next += 1;
        assert!(self.ram_fill(0xee));
        let vstor = srb(path, target, cdb, if length == 0 { 2 } else { 1 }, length);
        let p = if length == 0 {
            packet(6, 2, txid, &[], &vstor)
        } else {
            let pages = u64::from(length + OFFSET).div_ceil(4096);
            let mut body = vec![0u8; 16];
            body[4..8].copy_from_slice(&1u32.to_le_bytes());
            body[8..12].copy_from_slice(&length.to_le_bytes());
            body[12..16].copy_from_slice(&OFFSET.to_le_bytes());
            for pfn in PFN..PFN + pages {
                body.extend_from_slice(&pfn.to_le_bytes());
            }
            let offset8 = u16::try_from(4 + pages).unwrap();
            packet(9, offset8, txid, &body, &vstor)
        };
        let replies = self.post(&p);
        // Section 10.3: the guest's command timer never expires, so every command has to be completed.
        assert_eq!(replies.len(), 1, "CDB {cdb:02x?} is not completed");
        let r = &replies[0];
        assert_eq!((r.transaction_id, r.payload.len()), (txid, 64));
        assert_eq!(r.payload[..4], [1, 0, 0, 0]);
        let moved = u32::from_le_bytes(r.payload[24..28].try_into().unwrap());
        let data = self.ram_read(moved);
        (r.payload[14], moved, r.payload[30], data)
    }

    fn ram_fill(&mut self, byte: u8) -> bool {
        hypervkit_mem::GuestMemory::write(&mut self.ram, DATA, &[byte; 4096])
    }

    fn ram_read(&self, len: u32) -> Vec<u8> {
        self.ram.read(DATA, len as usize).unwrap()
    }
}

#[test]
fn a_linux_guest_finds_the_disk_and_reads_it() {
    let mut g = Guest::new(responder());
    g.handshake();

    // The first packet, as observed: 104 bytes, data offset 5, INQUIRY of 36 bytes.
    let (status, moved, _, data) = g.command(0, 0, &[0x12, 0, 0, 0, 0x24, 0], 36);
    assert_eq!((status, moved), (1, 36));
    assert_eq!(data[0], 0x00, "a disk, not an absent target");
    assert_eq!(&data[8..16], &VENDOR);
    assert_eq!(data[2], 5, "REPORT LUNS, VPD and READ CAPACITY(16) follow");

    let luns = [0xa0, 0, 0, 0, 0, 0, 0, 0, 0x10, 0, 0, 0];
    let (status, moved, _, data) = g.command(0, 0, &luns, 4096);
    assert_eq!((status, moved), (1, 16));
    assert_eq!(data[..4], [0, 0, 0, 8]);

    let (status, _, _, data) = g.command(0, 0, &[0x12, 1, 0, 0, 0xff, 0], 255);
    assert_eq!((status, data[1]), (1, 0x00));
    assert_eq!(g.command(0, 0, &[0; 6], 0).0, 1, "TEST UNIT READY");

    let mut capacity = [0u8; 16];
    capacity[..2].copy_from_slice(&[0x9e, 0x10]);
    capacity[13] = 32;
    let (status, moved, _, data) = g.command(0, 0, &capacity, 32);
    assert_eq!((status, moved), (1, 32));
    assert_eq!(data[..12], [0, 0, 0, 0, 0, 0, 0, 63, 0, 0, 2, 0]);

    // MODE SENSE(6), all pages: write protect.
    let (status, _, _, data) = g.command(0, 0, &[0x1a, 0, 0x3f, 0, 4, 0], 4);
    assert_eq!((status, data[2] & 0x80), (1, 0x80));

    // READ(10) of eight sectors from sector 3, across two pages.
    let (status, moved, _, data) = g.command(0, 0, &[0x28, 0, 0, 0, 0, 3, 0, 0, 8, 0], 4096);
    assert_eq!((status, moved), (1, 4096));
    assert_eq!((data[0], data[511], data[4095]), (4, 4, 11));

    // A write is refused with sense: DATA PROTECT.
    let (status, moved, key, _) = g.command(0, 0, &[0x2a, 0, 0, 0, 0, 3, 0, 0, 1, 0], 512);
    assert_eq!((status, moved, key), (0x84, 0, 7));

    // What `sd` may also ask and the disk does not have is still completed, with sense.
    let caching = [0x1a, 0, 0x08, 0, 0xc0, 0];
    assert_eq!(g.command(0, 0, &caching, 192).0, 0x84);
    let opcodes = [0xa3, 0x0c, 0x01, 0x12, 0, 0, 0, 0, 0x02, 0, 0, 0];
    assert_eq!(g.command(0, 0, &opcodes, 512).0, 0x84);

    // The other fifteen targets of the scan are absent.
    let (status, moved, _, data) = g.command(0, 1, &[0x12, 0, 0, 0, 0x24, 0], 36);
    assert_eq!((status, moved, data[0], data[4]), (1, 36, 0x7f, 0x1f));
    let (status, moved, _, data) = g.command(7, 0, &luns, 4096);
    assert_eq!((status, moved), (1, 8));
    assert_eq!(data, [0; 8]);
    assert_eq!(g.command(0, 1, &[0; 6], 0).0, 0x20, "no such LUN");
}

#[test]
fn the_windows_shape_does_not_answer_a_linux_guests_first_packet() {
    let host = StorVsp::new()
        .with_profile(StorProfile::WindowsShaped)
        .with_read_only_disk(disk());
    let mut g = Guest::new(host);
    let replies = g.post(&packet(6, 2, INIT_TXID, &[], &vstor(7)));
    assert_eq!(replies.len(), 0);
}
