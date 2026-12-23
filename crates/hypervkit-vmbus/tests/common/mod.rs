//! A scripted fake guest for the probe tests: it negotiates, creates the ring GPADL, opens the channel and then
//! writes packets to its send ring and reads its receive ring through the same [`Ring`] type the host uses.
#![allow(dead_code, clippy::missing_panics_doc, clippy::doc_markdown)]

use hypervkit_vmbus::{ChannelId, Host};
use hypervkit_vmbus_protocol::message::{self, InitiateContact, Offer, Open, gpadl_messages};
use hypervkit_vmbus_protocol::{Ring, SparseMemory};

pub const SCSI_LIKE: [u8; 16] = [
    0xd9, 0xbd, 0x4a, 0xba, 0x01, 0x5b, 0x5d, 0x4c, 0xb9, 0x05, 0x51, 0x2e, 0x4a, 0x3b, 0x9e, 0x01,
];
pub const INSTANCE: [u8; 16] = [0x42; 16];
pub const IC_CLASS: [u8; 16] = [
    0x39, 0x4f, 0x16, 0x57, 0x15, 0x91, 0x78, 0x4e, 0xab, 0x55, 0x38, 0x2f, 0x3b, 0xd5, 0x42, 0x2d,
];

pub struct Guest {
    pub host: Host,
    pub mem: SparseMemory,
    pub id: ChannelId,
    /// The guest's send ring (the host reads it) and receive ring (the host writes it).
    pub send: Ring,
    pub recv: Ring,
}

/// A host with one IC offer (relid 1) and a probe, a guest that has negotiated, created a GPADL of `pages` pages
/// (half each way) and opened the probe channel.
pub fn guest(pages: u64) -> Guest {
    let mut host = Host::new(vec![Offer::new(IC_CLASS, [0x11; 16], 1)]);
    let id = host.offer_probe(SCSI_LIKE, INSTANCE, "scsi-probe");
    let mut mem = SparseMemory::new();
    let pfns: Vec<u64> = (0x8000..0x8000 + pages).collect();
    for p in &pfns {
        mem.map_page(*p);
    }
    host.handle(
        &InitiateContact {
            version: 5 << 16 | 3,
            ..InitiateContact::default()
        }
        .to_message(),
    );
    host.handle(&message::request_offers());
    for m in gpadl_messages(id.0, 0xe100, &pfns).unwrap() {
        host.handle(&m);
    }
    let out = host.handle(
        &Open {
            relid: id.0,
            open_id: 7,
            ring_gpadl: 0xe100,
            target_vcpu: 0,
            downstream_offset: u32::try_from(pages / 2).unwrap(),
            user_data: vec![0xab; 8],
        }
        .to_message(),
    );
    assert_eq!(out[0].payload, message::open_result(id.0, 7, 0));
    let (send, recv) = host.rings(id.0).unwrap();
    Guest {
        host,
        mem,
        id,
        send,
        recv,
    }
}

impl Guest {
    /// The guest writes one packet; `false` if its ring is full.
    pub fn put(&mut self, ty: u16, txid: u64, flags: u16, payload: &[u8]) -> bool {
        self.send
            .write_packet(&mut self.mem, ty, txid, flags, payload)
    }

    pub fn poll(&mut self) -> usize {
        self.host.poll_probes(&mut self.mem)
    }
}
