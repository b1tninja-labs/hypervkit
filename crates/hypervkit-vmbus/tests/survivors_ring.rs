//! Tests that kill the surviving mutants of `docs/mutation-audit-2026-12-19.md` for `hypervkit-vmbus/src/ring.rs`.
//!
//! Line numbers are those of the audit's commit; the mutated condition is named in each comment.

use std::cell::RefCell;
use std::collections::VecDeque;

use hypervkit_mem::GuestMemory;
use hypervkit_vmbus_protocol::ring::{Ring, SparseMemory, WriteOutcome};

const HEAD_PFN: u64 = 0x100;

/// A ring of one header page and two data pages (8192 bytes) over zeroed memory.
fn ring() -> (Ring, SparseMemory) {
    let mut mem = SparseMemory::new();
    let pfns = vec![HEAD_PFN, HEAD_PFN + 3, HEAD_PFN + 7];
    for pfn in &pfns {
        mem.map_page(*pfn);
    }
    (Ring::new(pfns).unwrap(), mem)
}

fn set_indices(mem: &mut SparseMemory, write: u32, read: u32) {
    let mut h = [0u8; 8];
    h[..4].copy_from_slice(&write.to_le_bytes());
    h[4..].copy_from_slice(&read.to_le_bytes());
    assert!(mem.write(HEAD_PFN << 12, &h));
}

fn header(mem: &SparseMemory) -> Vec<u8> {
    mem.read(HEAD_PFN << 12, 8).unwrap()
}

/// A memory that answers the first reads of the header page from a script, as a guest changing its indices between
/// two reads of the host would, then falls through to the real memory.
struct Scripted {
    inner: SparseMemory,
    script: RefCell<VecDeque<[u8; 8]>>,
}

impl GuestMemory for Scripted {
    fn read(&self, gpa: u64, buf: &mut [u8]) -> bool {
        if gpa == HEAD_PFN << 12 && buf.len() == 8 {
            if let Some(h) = self.script.borrow_mut().pop_front() {
                buf.copy_from_slice(&h);
                return true;
            }
        }
        GuestMemory::read(&self.inner, gpa, buf)
    }

    fn write(&mut self, gpa: u64, bytes: &[u8]) -> bool {
        self.inner.write(gpa, bytes)
    }
}

fn idx(write: u32, read: u32) -> [u8; 8] {
    let mut h = [0u8; 8];
    h[..4].copy_from_slice(&write.to_le_bytes());
    h[4..].copy_from_slice(&read.to_le_bytes());
    h
}

/// A memory holding two 32-byte packets (8-byte payloads) with the real indices write = 64, read = 0.
fn two_packets() -> (Ring, SparseMemory) {
    let (ring, mut mem) = ring();
    assert!(ring.write(&mut mem, &[1; 8]));
    assert!(ring.write(&mut mem, &[2; 8]));
    assert_eq!(&header(&mem)[..4], &64u32.to_le_bytes());
    (ring, mem)
}

// ring.rs:247 `* 8 > 16 + ... -> * 8 > 24 + ...`: a data offset one qword past the padded payload end
#[test]
fn try_write_refuses_a_data_offset_past_the_payload_end() {
    let (ring, mut mem) = ring();
    let payload = [7u8; 8];
    // 16 header bytes + 8 payload bytes: offset 3 (24 bytes) is the end of the packet, offset 4 is one qword past it.
    assert_eq!(
        ring.try_write_packet_at(&mut mem, 6, 1, 0, 4, &payload),
        WriteOutcome::Refused
    );
    assert_eq!(header(&mem), [0; 8], "nothing written, index unmoved");
    assert_eq!(
        ring.try_write_packet_at(&mut mem, 6, 1, 0, 3, &payload),
        WriteOutcome::Written
    );
}

// ring.rs:254 `write >= size -> write > size` in try_write_packet_at
#[test]
fn try_write_refuses_a_write_index_equal_to_the_data_size() {
    let (ring, mut mem) = ring();
    let size = u32::try_from(ring.data_size()).unwrap();
    set_indices(&mut mem, size, 0);
    assert_eq!(
        ring.try_write_packet_at(&mut mem, 6, 1, 0, 2, &[9; 8]),
        WriteOutcome::Refused
    );
    assert_eq!(header(&mem), idx(size, 0), "index unmoved");
    assert_eq!(
        mem.read(ring.byte_gpa(0), 32).unwrap(),
        [0; 32],
        "nothing written at the wrapped position"
    );
}

// ring.rs:254 `read >= size -> read > size` in try_write_packet_at
#[test]
fn try_write_refuses_a_read_index_equal_to_the_data_size() {
    let (ring, mut mem) = ring();
    let size = u32::try_from(ring.data_size()).unwrap();
    set_indices(&mut mem, 0, size);
    assert_eq!(
        ring.try_write_packet_at(&mut mem, 6, 1, 0, 2, &[9; 8]),
        WriteOutcome::Refused
    );
    assert_eq!(header(&mem), idx(0, size), "index unmoved");
    assert_eq!(mem.read(ring.byte_gpa(0), 32).unwrap(), [0; 32]);
}

// ring.rs:327 `len < 16 -> len < 8`: a length field of one qword is shorter than the 16-byte header
#[test]
fn read_stops_at_a_packet_whose_length_field_is_one_qword() {
    let (ring, mut mem) = ring();
    // type 6, data offset 0, length 1 (8 bytes), flags 0, at index 0; 8 bytes pending, so len + 8 = 16 fits exactly
    // in the 16 pending bytes of write index 16.
    assert!(mem.write(ring.byte_gpa(0), &[6, 0, 0, 0, 1, 0, 0, 0]));
    set_indices(&mut mem, 16, 0);
    assert_eq!(ring.read(&mut mem), Vec::<Vec<u8>>::new());
    assert_eq!(header(&mem), idx(16, 0), "read index unmoved");
}

// ring.rs:321 `write >= size -> write > size` in the read loop (the guest moves the write index to the data size
// between the pending count and the loop's own read of the indices)
#[test]
fn read_stops_when_the_write_index_becomes_the_data_size() {
    let (ring, mem) = two_packets();
    let size = u32::try_from(ring.data_size()).unwrap();
    let mut s = Scripted {
        inner: mem,
        script: RefCell::new(VecDeque::from([idx(64, 0), idx(size, 0)])),
    };
    assert_eq!(ring.read(&mut s), Vec::<Vec<u8>>::new());
    assert_eq!(header(&s.inner), idx(64, 0), "read index unmoved");
}

// ring.rs:321 `read >= size -> read > size` in the read loop (the read index becomes the data size)
#[test]
fn read_stops_when_the_read_index_becomes_the_data_size() {
    let (ring, mem) = two_packets();
    let size = u32::try_from(ring.data_size()).unwrap();
    let mut s = Scripted {
        inner: mem,
        script: RefCell::new(VecDeque::from([idx(64, 0), idx(64, size)])),
    };
    assert_eq!(ring.read(&mut s), Vec::<Vec<u8>>::new());
    assert_eq!(header(&s.inner), idx(64, 0), "read index unmoved");
}

// ring.rs:314 `write < size -> write <= size` in the pending count (the first read of the indices is out of range)
#[test]
fn read_counts_nothing_pending_when_the_write_index_is_the_data_size() {
    let (ring, mem) = two_packets();
    let size = u32::try_from(ring.data_size()).unwrap();
    // First read: write == size with a read index that would leave `size - 32` bytes pending under the mutant; the
    // loop's read then shows the real indices.
    let mut s = Scripted {
        inner: mem,
        script: RefCell::new(VecDeque::from([idx(size, 32)])),
    };
    assert_eq!(ring.read(&mut s), Vec::<Vec<u8>>::new());
    assert_eq!(header(&s.inner), idx(64, 0));
}

// ring.rs:314 `read < size -> read <= size` in the pending count
#[test]
fn read_counts_nothing_pending_when_the_read_index_is_the_data_size() {
    let (ring, mem) = two_packets();
    let size = u32::try_from(ring.data_size()).unwrap();
    let mut s = Scripted {
        inner: mem,
        script: RefCell::new(VecDeque::from([idx(64, size)])),
    };
    assert_eq!(ring.read(&mut s), Vec::<Vec<u8>>::new());
    assert_eq!(header(&s.inner), idx(64, 0));
}
