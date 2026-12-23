//! The virtio-net specific helpers of the netport tests, built on the shared guest driver of `hypervkit-testkit`.
#![allow(clippy::cast_possible_truncation, dead_code)]

use hypervkit_mem::GuestMemory;
use hypervkit_testkit::World;
use hypervkit_virtio::VirtioDevice;
use hypervkit_virtio::mmio::F_VERSION_1;
use hypervkit_virtio::net;
use hypervkit_virtio::queue::DESC_F_WRITE;

pub const RX: usize = net::RECEIVEQ as usize;
pub const TX: usize = net::TRANSMITQ as usize;
pub const MAC: [u8; 6] = [0x02, 0x00, 0x5e, 0x10, 0x20, 0x30];
pub const PEER: [u8; 6] = [0x02, 0x00, 0x5e, 0xaa, 0xbb, 0xcc];
pub const WANT: u64 = F_VERSION_1 | net::F_MAC | net::F_STATUS;

pub fn frame(dst: [u8; 6], src: [u8; 6], payload: &[u8]) -> Vec<u8> {
    let mut f = Vec::new();
    f.extend_from_slice(&dst);
    f.extend_from_slice(&src);
    f.extend_from_slice(&[0x08, 0x00]);
    f.extend_from_slice(payload);
    f
}

/// Give the device a writable receive buffer of `len` bytes at `at` as descriptor `i`.
pub fn give_rx<D: VirtioDevice>(w: &mut World<D>, i: u16, at: u64, len: u32) {
    w.put_desc(RX, u64::from(i), at, len, DESC_F_WRITE, 0);
    w.publish(RX, i);
}

/// Transmit `pkt` behind a zero header as one two-descriptor chain (header, then frame) starting at `i`.
pub fn send<D: VirtioDevice>(w: &mut World<D>, i: u16, hdr_at: u64, pkt_at: u64, pkt: &[u8]) {
    assert!(w.mem.write(hdr_at, &[0u8; net::HDR_LEN]));
    assert!(w.mem.write(pkt_at, pkt));
    w.put_desc(TX, u64::from(i), hdr_at, 12, 1, i + 1);
    w.put_desc(TX, u64::from(i) + 1, pkt_at, pkt.len() as u32, 0, 0);
    w.publish(TX, i);
    w.kick(TX);
}
