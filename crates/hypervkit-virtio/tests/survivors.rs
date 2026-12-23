//! Tests written for the mutants of `docs/mutation-audit-2026-12-19.md` that survived every test of this crate.
//!
//! Each test carries a line `file:line mutation` for every mutant it kills (line numbers are those of the audit's
//! base commit `7fff5c6`). The boundary on both sides is asserted: the exact limit is accepted and one past it is
//! refused, so a `>=` / `>` flip fails on the first and a limit moved the other way on the second.
//!
//! The queue tests drive a [`Queue`] over a [`VecMemory`] directly; the device tests call
//! [`VirtioDevice::service`] with such a queue, so no PCI transport is involved.
#![allow(clippy::cast_possible_truncation, clippy::missing_panics_doc)]
#![allow(clippy::doc_markdown, clippy::too_many_lines, clippy::assert_is_empty)]

use std::cell::Cell;

use hypervkit_mem::{GuestMemory, VecMemory};
use hypervkit_virtio::blk::{self, BlkDevice, BlkError, BlockBackend};
use hypervkit_virtio::net::{
    LoopbackBackend, MAX_BACKEND_QUEUE_BYTES, MAX_BACKEND_QUEUE_FRAMES, NetBackend,
};
use hypervkit_virtio::queue::{DESC_F_INDIRECT, DESC_F_NEXT, DESC_F_WRITE, DESC_SIZE};
use hypervkit_virtio::vsock::{
    self, ConnState, HOST_CID, MAX_CONNECTIONS, MAX_PAYLOAD, OP_REQUEST, OP_RW, VsockBackend,
    VsockDevice, VsockError, VsockHdr,
};
use hypervkit_virtio::{Queue, QueueError, QueueLayout, VirtioDevice};

const DESC: u64 = 0x0;
const AVAIL: u64 = 0x1000;
const USED: u64 = 0x2000;

/// A queue of `size` entries at fixed addresses (descriptor table at 0, available ring at 0x1000, used ring at
/// 0x2000: room for 256 entries) over guest memory `M`.
struct Rig<M: GuestMemory> {
    mem: M,
    q: Queue,
    size: u16,
    avail_idx: u16,
}

impl<M: GuestMemory> Rig<M> {
    fn with_memory(mem: M, size: u16, indirect: bool) -> Self {
        let q = Queue::new(
            QueueLayout {
                size,
                desc: DESC,
                driver: AVAIL,
                device: USED,
            },
            indirect,
            false,
        )
        .unwrap();
        Self {
            mem,
            q,
            size,
            avail_idx: 0,
        }
    }

    fn poke(&mut self, at: u64, bytes: &[u8]) {
        assert!(self.mem.write(at, bytes));
    }

    fn put(&mut self, table: u64, i: u64, addr: u64, len: u32, flags: u16, next: u16) {
        let mut d = [0u8; 16];
        d[0..8].copy_from_slice(&addr.to_le_bytes());
        d[8..12].copy_from_slice(&len.to_le_bytes());
        d[12..14].copy_from_slice(&flags.to_le_bytes());
        d[14..16].copy_from_slice(&next.to_le_bytes());
        self.poke(table + i * DESC_SIZE, &d);
    }

    fn desc(&mut self, i: u64, addr: u64, len: u32, flags: u16, next: u16) {
        self.put(DESC, i, addr, len, flags, next);
    }

    /// Put `head` in the next available slot and publish the index.
    fn publish(&mut self, head: u16) {
        let slot = u64::from(self.avail_idx % self.size);
        self.poke(AVAIL + 4 + 2 * slot, &head.to_le_bytes());
        self.avail_idx = self.avail_idx.wrapping_add(1);
        self.poke(AVAIL + 2, &self.avail_idx.to_le_bytes());
    }

    fn pop(&mut self) -> Result<Option<hypervkit_virtio::Chain>, QueueError> {
        self.q.pop(&self.mem)
    }
}

impl Rig<VecMemory> {
    fn new(size: u16, indirect: bool) -> Self {
        Self::with_memory(VecMemory::new(0x10000), size, indirect)
    }
}

/// Guest memory that counts the reads of the descriptor table (16-byte reads below the available ring).
struct CountingMemory {
    inner: VecMemory,
    desc_reads: Cell<u32>,
}

impl GuestMemory for CountingMemory {
    fn read(&self, gpa: u64, buf: &mut [u8]) -> bool {
        if gpa < AVAIL && buf.len() == 16 {
            self.desc_reads.set(self.desc_reads.get() + 1);
        }
        self.inner.read(gpa, buf)
    }
    fn write(&mut self, gpa: u64, buf: &[u8]) -> bool {
        self.inner.write(gpa, buf)
    }
}

// queue.rs:388 `idx >= size -> idx > size` (a head equal to the queue size reads descriptor `size`, one past the table)
#[test]
fn a_head_index_equal_to_the_queue_size_is_out_of_range() {
    let mut r = Rig::new(8, false);
    // A valid-looking descriptor just past the table: the mutant would read it and pop an `Ok` chain.
    r.desc(8, 0x8000, 4, 0, 0);
    r.publish(8);
    assert_eq!(r.pop(), Err(QueueError::DescriptorOutOfRange(8)));

    // The last valid head is still served.
    let mut r = Rig::new(8, false);
    r.desc(7, 0x8000, 4, 0, 0);
    r.publish(7);
    let chain = r.pop().unwrap().unwrap();
    assert_eq!((chain.head, chain.buffers.len()), (7, 1));
}

// queue.rs:388 `idx >= size -> idx > size` (the same check on a `next` link equal to the queue size)
#[test]
fn a_next_link_equal_to_the_queue_size_is_out_of_range() {
    let mut r = Rig::new(8, false);
    r.desc(0, 0x8000, 4, DESC_F_NEXT, 8);
    r.desc(8, 0x8100, 4, 0, 0);
    r.publish(0);
    assert_eq!(r.pop(), Err(QueueError::DescriptorOutOfRange(8)));
}

// queue.rs:391 `buffers.len() >= size -> buffers.len() > size` (a self-looping chain is cut after exactly `size`
// descriptor reads, not `size + 1`)
#[test]
fn a_looping_chain_is_cut_after_exactly_queue_size_descriptor_reads() {
    let mut r = Rig::with_memory(
        CountingMemory {
            inner: VecMemory::new(0x10000),
            desc_reads: Cell::new(0),
        },
        8,
        false,
    );
    r.desc(0, 0x8000, 4, DESC_F_NEXT, 0);
    r.publish(0);
    assert_eq!(r.pop(), Err(QueueError::ChainTooLong));
    assert_eq!(r.mem.desc_reads.get(), 8);
}

#[test]
fn a_linear_chain_of_exactly_queue_size_descriptors_is_served() {
    let mut r = Rig::new(8, false);
    for i in 0..8u16 {
        let flags = if i == 7 { 0 } else { DESC_F_NEXT };
        r.desc(u64::from(i), 0x8000 + u64::from(i) * 16, 4, flags, i + 1);
    }
    r.publish(0);
    let chain = r.pop().unwrap().unwrap();
    assert_eq!(chain.buffers.len(), 8);
}

/// An indirect table of `entries` chained descriptors at 0x4000, referenced by descriptor 0.
fn indirect_chain(entries: u64) -> Rig<VecMemory> {
    let mut r = Rig::new(8, true);
    r.desc(0, 0x4000, (entries * DESC_SIZE) as u32, DESC_F_INDIRECT, 0);
    for i in 0..entries {
        let last = i + 1 == entries;
        r.put(
            0x4000,
            i,
            0x8000 + i * 16,
            4,
            if last { 0 } else { DESC_F_NEXT },
            (i + 1) as u16,
        );
    }
    r.publish(0);
    r
}

// queue.rs:436 `buffers.len() >= limit -> buffers.len() > limit` (an indirect table of queue-size + 1 entries)
#[test]
fn an_indirect_table_of_queue_size_entries_is_served_and_one_more_is_too_long() {
    let chain = indirect_chain(8).pop().unwrap().unwrap();
    assert_eq!(chain.buffers.len(), 8);
    assert_eq!(indirect_chain(9).pop(), Err(QueueError::ChainTooLong));
}

// queue.rs:453 `idx >= entries -> idx > entries` (an indirect `next` equal to the entry count)
#[test]
fn an_indirect_next_equal_to_the_entry_count_is_out_of_range() {
    let mut r = Rig::new(8, true);
    r.desc(0, 0x4000, 4 * 16, DESC_F_INDIRECT, 0);
    for i in 0..3u64 {
        r.put(0x4000, i, 0x8000, 4, DESC_F_NEXT, (i + 1) as u16);
    }
    // Entry 3 is the last of the four and points at entry 4, which lies past the table; a decoy sits there.
    r.put(0x4000, 3, 0x8000, 4, DESC_F_NEXT, 4);
    r.put(0x4000, 4, 0x8100, 4, 0, 0);
    r.publish(0);
    assert_eq!(r.pop(), Err(QueueError::DescriptorOutOfRange(4)));
}

/// A backend with `sectors` sectors that stores nothing: reads give zeros, writes are accepted.
struct Sink(u64);

impl BlockBackend for Sink {
    fn len_sectors(&self) -> u64 {
        self.0
    }
    fn read(&mut self, _sector: u64, _buf: &mut [u8]) -> Result<(), BlkError> {
        Ok(())
    }
    fn write(&mut self, _sector: u64, _data: &[u8]) -> Result<(), BlkError> {
        Ok(())
    }
    fn flush(&mut self) -> Result<(), BlkError> {
        Ok(())
    }
}

const HDR_AT: u64 = 0x3000;
const STATUS_AT: u64 = 0x3100;
const DATA_AT: u64 = 0x10000;
const MIB: u32 = 1 << 20;

/// Read request of `megabytes` MiB (128 segments of 1 MiB all pointing at the same 1 MiB, so the guest needs
/// little memory) plus `extra` bytes in a last data segment; returns the status byte.
fn read_request(megabytes: u64, extra: u32) -> (u8, u64) {
    let mut r = Rig::with_memory(VecMemory::new(0x10000 + MIB as usize), 256, false);
    let mut header = [0u8; 16];
    header[0..4].copy_from_slice(&blk::T_IN.to_le_bytes());
    r.poke(HDR_AT, &header);
    r.poke(STATUS_AT, &[0xff]);
    r.desc(0, HDR_AT, 16, DESC_F_NEXT, 1);
    let mut next = 1u64;
    for _ in 0..megabytes {
        r.desc(
            next,
            DATA_AT,
            MIB,
            DESC_F_WRITE | DESC_F_NEXT,
            (next + 1) as u16,
        );
        next += 1;
    }
    if extra != 0 {
        r.desc(
            next,
            DATA_AT,
            extra,
            DESC_F_WRITE | DESC_F_NEXT,
            (next + 1) as u16,
        );
        next += 1;
    }
    r.desc(next, STATUS_AT, 1, DESC_F_WRITE, 0);
    r.publish(0);
    let mut dev = BlkDevice::new(256, Sink(1 << 20)).with_limits(MIB, 256);
    let served = dev.service(blk::REQUESTQ, &mut r.q, &mut r.mem);
    assert!(!served.needs_reset);
    let mut status = [0u8; 1];
    assert!(r.mem.read(STATUS_AT, &mut status));
    (status[0], dev.reads())
}

// blk.rs:371 `<= MAX_REQUEST_BYTES -> < MAX_REQUEST_BYTES` (a request of exactly 128 MiB, through the device)
#[test]
fn a_request_of_exactly_max_request_bytes_is_served_and_one_sector_more_is_an_io_error() {
    assert_eq!(blk::MAX_REQUEST_BYTES, 128 << 20);
    assert_eq!(read_request(128, 0), (blk::S_OK, 1));
    assert_eq!(read_request(128, 512), (blk::S_IOERR, 0));
}

// net.rs:84 `> MAX_BACKEND_QUEUE_BYTES -> >= MAX_BACKEND_QUEUE_BYTES` (frames filling the byte cap exactly)
#[test]
fn a_backend_queue_filled_to_exactly_the_byte_cap_drops_nothing() {
    let frame_len = 64 * 1024;
    let fit = MAX_BACKEND_QUEUE_BYTES / frame_len;
    assert!(fit < MAX_BACKEND_QUEUE_FRAMES);
    assert_eq!(fit * frame_len, MAX_BACKEND_QUEUE_BYTES);
    let mut b = LoopbackBackend::new();
    for _ in 0..fit {
        b.transmit(&vec![0u8; frame_len]);
    }
    assert_eq!((b.pending(), b.dropped_tx()), (fit, 0));
    b.transmit(&[0u8; 14]);
    assert_eq!((b.pending(), b.dropped_tx()), (fit, 1));
}

// vsock.rs:452 `>= MAX_CONNECTIONS -> > MAX_CONNECTIONS` (the 1025th host-initiated connection)
#[test]
fn connect_fails_with_too_many_at_exactly_max_connections() {
    let mut b = VsockBackend::new(3).unwrap();
    for _ in 0..MAX_CONNECTIONS {
        b.connect(3, 1000).unwrap();
    }
    assert_eq!(b.connect(3, 1000), Err(VsockError::TooMany));
}

fn guest_hdr(op: u16, src_port: u32, dst_port: u32, len: u32) -> VsockHdr {
    VsockHdr {
        src_cid: 3,
        dst_cid: HOST_CID,
        src_port,
        dst_port,
        ty: vsock::TYPE_STREAM,
        op,
        len,
        buf_alloc: 65536,
        ..VsockHdr::default()
    }
}

// vsock.rs:777 `>= MAX_CONNECTIONS -> > MAX_CONNECTIONS` (a guest REQUEST arriving with 1024 connections live)
#[test]
fn an_inbound_request_at_the_connection_cap_is_refused() {
    let mut b = VsockBackend::new(3).unwrap();
    b.listen(1000).unwrap();
    for _ in 0..MAX_CONNECTIONS {
        b.connect(3, 2000).unwrap();
    }
    b.guest_packet(&guest_hdr(OP_REQUEST, 5000, 1000, 0), &[]);
    assert_eq!(
        b.accept(1000),
        None,
        "the request must not make a connection"
    );
}

#[test]
fn an_inbound_request_below_the_connection_cap_is_accepted() {
    let mut b = VsockBackend::new(3).unwrap();
    b.listen(1000).unwrap();
    for _ in 0..MAX_CONNECTIONS - 1 {
        b.connect(3, 2000).unwrap();
    }
    b.guest_packet(&guest_hdr(OP_REQUEST, 5000, 1000, 0), &[]);
    assert!(b.accept(1000).is_some());
}

/// Run one guest-to-host chain made of a single readable buffer `packet` through the device's transmit queue.
fn transmit(dev: &mut VsockDevice, packet: &[u8]) -> bool {
    let mut r = Rig::with_memory(VecMemory::new(0x30000), 16, false);
    r.poke(0x10000, packet);
    r.desc(0, 0x10000, packet.len() as u32, 0, 0);
    r.publish(0);
    dev.service(vsock::TXQ, &mut r.q, &mut r.mem).needs_reset
}

// vsock.rs:1019 `> (HDR_LEN + MAX_PAYLOAD) -> >= (HDR_LEN + MAX_PAYLOAD)` (a chain of header plus MAX_PAYLOAD)
// vsock.rs:1026 `len <= MAX_PAYLOAD -> len < MAX_PAYLOAD` (a header whose `len` is MAX_PAYLOAD)
#[test]
fn a_tx_packet_of_exactly_header_plus_max_payload_is_processed_and_one_byte_more_is_not() {
    let mut dev = VsockDevice::new(16, 3).unwrap();
    dev.backend_mut().listen(1000).unwrap();
    dev.backend_mut()
        .guest_packet(&guest_hdr(OP_REQUEST, 5000, 1000, 0), &[]);
    let id = dev.backend_mut().accept(1000).unwrap();
    assert_eq!(dev.backend().state(id), Some(ConnState::Established));

    let mut packet = guest_hdr(OP_RW, 5000, 1000, MAX_PAYLOAD as u32)
        .to_bytes()
        .to_vec();
    packet.extend(std::iter::repeat_n(0x5a, MAX_PAYLOAD));
    assert_eq!(packet.len(), vsock::HDR_LEN + MAX_PAYLOAD);
    assert!(!transmit(&mut dev, &packet), "the largest packet is valid");
    assert_eq!(dev.backend_mut().recv(id).unwrap().len(), MAX_PAYLOAD);

    // One byte more, both in the header's `len` and in the chain, is refused and nothing is delivered.
    let mut packet = guest_hdr(OP_RW, 5000, 1000, MAX_PAYLOAD as u32 + 1)
        .to_bytes()
        .to_vec();
    packet.extend(std::iter::repeat_n(0x5a, MAX_PAYLOAD + 1));
    assert!(transmit(&mut dev, &packet), "one byte past the limit");
    assert!(dev.backend_mut().recv(id).unwrap().is_empty());
}
