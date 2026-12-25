//! A VMBus ring buffer over guest memory the caller provides.
//!
//! The ring is the page frame numbers of half a GPADL: page 0 is the header (write index u32 at +0, read index u32 at
//! +4), the remaining pages are the data area. Indices are byte offsets into the data area. A packet is 16 header
//! bytes (type u16, data offset u16 and length u16 in 8-byte units, flags u16, transaction id u64), the payload padded
//! to 8 bytes and an 8-byte trailer holding the old write index shifted left by 32.

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::sync::atomic::{Ordering, fence};

use hypervkit_mem::GuestMemory;

/// A sparse in-memory [`GuestMemory`] of 4 KiB pages, created on first write; reading an unwritten page fails.
#[derive(Clone, Debug, Default)]
pub struct SparseMemory {
    pages: BTreeMap<u64, Box<[u8; 4096]>>,
}

impl SparseMemory {
    /// An empty memory.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Backs the page with this frame number with zeros, if it is not backed yet.
    pub fn map_page(&mut self, pfn: u64) {
        self.pages.entry(pfn).or_insert_with(|| Box::new([0; 4096]));
    }

    /// `len` bytes at `gpa`, or `None` if any of them is not backed.
    #[must_use]
    pub fn read(&self, gpa: u64, len: usize) -> Option<Vec<u8>> {
        let mut out = Vec::with_capacity(len);
        let mut at = gpa;
        while out.len() < len {
            let page = self.pages.get(&(at >> 12))?;
            let inside = usize::try_from(at & 0xfff).ok()?;
            let n = (4096 - inside).min(len - out.len());
            out.extend_from_slice(&page[inside..inside + n]);
            // A read that ends exactly at the top of the address space is complete; one that would go on is not.
            match at.checked_add(u64::try_from(n).ok()?) {
                Some(next) => at = next,
                None if out.len() < len => return None,
                None => {}
            }
        }
        Some(out)
    }
}

impl GuestMemory for SparseMemory {
    fn read(&self, gpa: u64, buf: &mut [u8]) -> bool {
        let Some(bytes) = SparseMemory::read(self, gpa, buf.len()) else {
            return false;
        };
        buf.copy_from_slice(&bytes);
        true
    }

    fn read_vec(&self, gpa: u64, len: usize) -> Option<Vec<u8>> {
        SparseMemory::read(self, gpa, len)
    }

    fn write(&mut self, gpa: u64, bytes: &[u8]) -> bool {
        let mut at = gpa;
        let mut rest = bytes;
        while !rest.is_empty() {
            let Some(page) = self.pages.get_mut(&(at >> 12)) else {
                return false;
            };
            let inside = usize::try_from(at & 0xfff).unwrap_or(0);
            let n = (4096 - inside).min(rest.len());
            page[inside..inside + n].copy_from_slice(&rest[..n]);
            rest = &rest[n..];
            match at.checked_add(u64::try_from(n).unwrap_or(0)) {
                Some(next) => at = next,
                None if !rest.is_empty() => return false,
                None => {}
            }
        }
        true
    }
}

/// Splits a GPADL's page frame numbers into the guest's send ring and receive ring at `downstream_offset` pages, the
/// value the guest put in its OPEN. The host reads the first and writes the second. `None` unless the offset leaves
/// both rings at least a header page and one data page.
#[must_use]
pub fn split_gpadl(pfns: &[u64], downstream_offset: u32) -> Option<(Ring, Ring)> {
    let offset = usize::try_from(downstream_offset).ok()?;
    if offset == 0 || offset >= pfns.len() {
        return None;
    }
    Some((
        Ring::new(pfns[..offset].to_vec())?,
        Ring::new(pfns[offset..].to_vec())?,
    ))
}

/// What [`Ring::try_write_packet_at`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WriteOutcome {
    /// The packet is in the ring and the write index published.
    Written,
    /// No room right now; the same packet may fit after the guest reads.
    Full,
    /// Nothing was written and retrying will not help (unreadable or inconsistent header, bad data offset, a packet
    /// that cannot fit the ring at all, an unbacked data page).
    Refused,
}

/// One ring: the page frame numbers of its header page followed by its data pages.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ring {
    pages: Vec<u64>,
}

impl Ring {
    /// A ring over `pages` (header page first); `None` with fewer than two pages or if any page frame number is
    /// `2^52` or more (the guest chose it, and `pfn << 12` would not be an address: such a ring is refused, not
    /// wrapped).
    #[must_use]
    pub fn new(pages: Vec<u64>) -> Option<Self> {
        (pages.len() >= 2 && pages.iter().all(|pfn| pfn.checked_mul(4096).is_some()))
            .then_some(Self { pages })
    }

    /// The page frame numbers, header first.
    #[must_use]
    pub fn pages(&self) -> &[u64] {
        &self.pages
    }

    /// Size of the data area in bytes.
    #[must_use]
    pub fn data_size(&self) -> usize {
        (self.pages.len() - 1) * 4096
    }

    fn head(&self) -> u64 {
        // `Ring::new` refused any frame number whose address does not fit.
        self.pages[0].wrapping_mul(4096)
    }

    /// The guest physical address of byte `offset` of the data area.
    #[must_use]
    pub fn byte_gpa(&self, offset: usize) -> u64 {
        // `Ring::new` refused any frame number whose address does not fit, and the in-page offset is below 4096, so the
        // sum cannot wrap either (the highest frame leaves exactly 4095 bytes of headroom).
        self.pages[1 + offset / 4096]
            .wrapping_mul(4096)
            .wrapping_add((offset % 4096) as u64)
    }

    /// The (write, read) indices in the ring's header page, as the guest left them and without checking them against
    /// [`Ring::data_size`]. `None` if the header page is not backed.
    #[must_use]
    pub fn indices(&self, memory: &impl GuestMemory) -> Option<(usize, usize)> {
        // Into the stack: every servicing pass reads the indices of every open ring, empty or not.
        let mut h = [0; 8];
        if !memory.read(self.head(), &mut h) {
            return None;
        }
        // The peer's index was read above; everything the peer wrote before publishing it is read after this fence.
        fence(Ordering::Acquire);
        let write = u32::from_le_bytes([h[0], h[1], h[2], h[3]]);
        let read = u32::from_le_bytes([h[4], h[5], h[6], h[7]]);
        Some((usize::try_from(write).ok()?, usize::try_from(read).ok()?))
    }

    /// For the reader of this ring, after it took `taken` bytes (each packet and its 8-byte trailer): whether the
    /// writer was waiting for that room, so the reader signals it. The writer says so with feature bit 0 at +0x40 and
    /// the bytes it waits for at +0xc; 0 there means it waits for nothing. True only when the free space has just gone
    /// from no more than that size to more than it, so a writer is signalled once and not at every read
    /// (`docs/sources.md` S13). The interrupt mask plays no part.
    #[must_use]
    pub fn reader_made_room(&self, memory: &impl GuestMemory, taken: usize) -> bool {
        // The read index is published before the pending size is read, so a writer that sets the size after this look
        // sees the new index when it checks for room again.
        fence(Ordering::SeqCst);
        let word = |offset: u64| {
            let mut bytes = [0; 4];
            memory
                .read(self.head() + offset, &mut bytes)
                .then(|| u32::from_le_bytes(bytes))
        };
        if word(0x40).is_none_or(|bits| bits & 1 == 0) {
            return false;
        }
        let pending = word(0xc).and_then(|size| usize::try_from(size).ok());
        let (Some(pending @ 1..), Some((write, read))) = (pending, self.indices(memory)) else {
            return false;
        };
        let size = self.data_size();
        if write >= size || read >= size {
            return false;
        }
        let free = size - (write + size - read) % size;
        free > pending && free.saturating_sub(taken) <= pending
    }

    /// Bytes `at..at + len` of the data area, wrapping; an unbacked page reads as zeros. `len` is the caller's to
    /// bound.
    #[must_use]
    pub fn peek(&self, memory: &impl GuestMemory, at: usize, len: usize) -> Vec<u8> {
        self.read_wrapped(memory, at, len)
    }

    /// Bytes `at..at + len` of the data area, wrapping; an unbacked page reads as zeros.
    fn read_wrapped(&self, memory: &impl GuestMemory, at: usize, len: usize) -> Vec<u8> {
        let size = self.data_size();
        let mut out = Vec::with_capacity(len);
        while out.len() < len {
            let pos = (at + out.len()) % size;
            let n = (4096 - pos % 4096).min(len - out.len());
            match memory.read_vec(self.byte_gpa(pos), n) {
                Some(bytes) => out.extend_from_slice(&bytes),
                None => out.resize(out.len() + n, 0),
            }
        }
        out
    }

    fn write_wrapped(&self, memory: &mut impl GuestMemory, at: usize, bytes: &[u8]) -> bool {
        let size = self.data_size();
        let mut done = 0;
        let mut ok = true;
        while done < bytes.len() {
            let pos = (at + done) % size;
            let n = (4096 - pos % 4096).min(bytes.len() - done);
            ok &= memory.write(self.byte_gpa(pos), &bytes[done..done + n]);
            done += n;
        }
        ok
    }

    /// Writes one inband packet (type 6, transaction id 1, no flags). Returns `false`, writing nothing, when the
    /// header is unreadable, the payload is too long for the length field, a data page is unbacked or fewer than
    /// `total + 1` bytes are free (8 bytes always stay free).
    pub fn write(&self, memory: &mut impl GuestMemory, payload: &[u8]) -> bool {
        self.write_packet(memory, 6, 1, 0, payload)
    }

    /// Writes one packet of any type, transaction id and flags; otherwise as [`Ring::write`].
    pub fn write_packet(
        &self,
        memory: &mut impl GuestMemory,
        packet_type: u16,
        transaction_id: u64,
        flags: u16,
        payload: &[u8],
    ) -> bool {
        self.write_packet_at(memory, packet_type, transaction_id, flags, 2, payload)
    }

    /// As [`Ring::write_packet`], with the descriptor's data offset (in 8-byte units) given; it must be at least 2 and
    /// no further than the padded payload, else nothing is written and `false` is returned.
    pub fn write_packet_at(
        &self,
        memory: &mut impl GuestMemory,
        packet_type: u16,
        transaction_id: u64,
        flags: u16,
        data_offset8: u16,
        payload: &[u8],
    ) -> bool {
        self.try_write_packet_at(
            memory,
            packet_type,
            transaction_id,
            flags,
            data_offset8,
            payload,
        ) == WriteOutcome::Written
    }

    /// As [`Ring::write_packet_at`], saying why nothing was written: [`WriteOutcome::Full`] only when the ring is
    /// readable and well formed but has no room *now* for a packet that would fit an empty ring, so a caller may try
    /// again after the guest has read; every other refusal is [`WriteOutcome::Refused`] and will not change.
    pub fn try_write_packet_at(
        &self,
        memory: &mut impl GuestMemory,
        packet_type: u16,
        transaction_id: u64,
        flags: u16,
        data_offset8: u16,
        payload: &[u8],
    ) -> WriteOutcome {
        if data_offset8 < 2 || usize::from(data_offset8) * 8 > 16 + payload.len().div_ceil(8) * 8 {
            return WriteOutcome::Refused;
        }
        let Some((write, read)) = self.indices(memory) else {
            return WriteOutcome::Refused;
        };
        let size = self.data_size();
        if write >= size || read >= size {
            return WriteOutcome::Refused;
        }
        let padded = payload.len().div_ceil(8) * 8;
        let total = 16 + padded + 8;
        let Ok(length) = u16::try_from((16 + padded) / 8) else {
            return WriteOutcome::Refused;
        };
        // 8 bytes always stay free, so a packet of `size` bytes or more can never be written, however empty the ring.
        if total >= size {
            return WriteOutcome::Refused;
        }
        let used = (write + size - read) % size;
        if size - used <= total {
            return WriteOutcome::Full;
        }
        let mut packet = Vec::with_capacity(total);
        packet.extend_from_slice(&packet_type.to_le_bytes());
        packet.extend_from_slice(&data_offset8.to_le_bytes());
        packet.extend_from_slice(&length.to_le_bytes());
        packet.extend_from_slice(&flags.to_le_bytes());
        packet.extend_from_slice(&transaction_id.to_le_bytes());
        packet.extend_from_slice(payload);
        packet.resize(16 + padded, 0);
        packet.extend_from_slice(&((write as u64) << 32).to_le_bytes());
        if !self.write_wrapped(memory, write, &packet) {
            return WriteOutcome::Refused;
        }
        let Ok(next) = u32::try_from((write + total) % size) else {
            return WriteOutcome::Refused;
        };
        // The packet bytes must be visible to the guest before the index that announces them.
        fence(Ordering::Release);
        if memory.write(self.head(), &next.to_le_bytes()) {
            WriteOutcome::Written
        } else {
            WriteOutcome::Refused
        }
    }

    /// Reads every packet between the read and write indices, advancing the read index past each (packet length plus
    /// the 8-byte trailer). Each result is the whole packet, header included. Stops on equal or out-of-range indices
    /// or a packet whose length is under 16, over the ring size or short of its own data offset.
    pub fn read(&self, memory: &mut impl GuestMemory) -> Vec<Vec<u8>> {
        self.read_limited(memory, usize::MAX, usize::MAX)
    }

    /// As [`Ring::read`], but returns at most `max_packets` packets and stops at a packet longer than `max_len`
    /// bytes (header included), leaving it and everything after it unread.
    pub fn read_limited(
        &self,
        memory: &mut impl GuestMemory,
        max_packets: usize,
        max_len: usize,
    ) -> Vec<Vec<u8>> {
        let size = self.data_size();
        let mut out = Vec::new();
        // The bytes the indices say are pending, taken once: a guest that lays packets so the read index steps past the
        // write index without ever equalling it would otherwise keep this loop (and `out`) growing for ever.
        let mut pending = match self.indices(memory) {
            Some((write, read)) if write < size && read < size => (write + size - read) % size,
            _ => return out,
        };
        while out.len() < max_packets {
            let Some((write, read)) = self.indices(memory) else {
                break;
            };
            if write == read || write >= size || read >= size {
                break;
            }
            let header = self.read_wrapped(memory, read, 8);
            let off = (usize::from(header[2]) | usize::from(header[3]) << 8) * 8;
            let len = (usize::from(header[4]) | usize::from(header[5]) << 8) * 8;
            // The data offset must leave room for the 16-byte descriptor (a Windows guest refuses one below 0x10 from the
            // host, and neither guest writes one) and must not pass the packet's length.
            if len < 16
                || len > size
                || len > max_len
                || !(16..=len).contains(&off)
                || len + 8 > pending
            {
                break;
            }
            pending -= len + 8;
            out.push(self.read_wrapped(memory, read, len));
            let Ok(next) = u32::try_from((read + len + 8) % size) else {
                break;
            };
            // The packet was copied out above; the guest may reuse its space once it sees the new read index.
            fence(Ordering::Release);
            if !memory.write(self.head() + 4, &next.to_le_bytes()) {
                break;
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ring(pages: u64, base: u64) -> (Ring, SparseMemory) {
        let mut mem = SparseMemory::new();
        let pfns: Vec<u64> = (0..pages).map(|i| base + i * 3).collect(); // deliberately discontiguous
        for pfn in &pfns {
            mem.map_page(*pfn);
        }
        (Ring::new(pfns).unwrap(), mem)
    }

    #[test]
    fn sparse_memory_reads_across_pages_and_refuses_unbacked() {
        let mut m = SparseMemory::new();
        m.map_page(1);
        m.map_page(2);
        assert!(m.write(0x1ffe, &[1, 2, 3, 4]));
        assert_eq!(m.read(0x1ffe, 4), Some(vec![1, 2, 3, 4]));
        assert!(m.read(0x2ffe, 4).is_none());
        assert!(!m.write(0x2ffe, &[0; 4]));
    }

    /// Whether a reader that takes one of the two 1528-byte packets of a one-page ring is to signal its writer, for
    /// these feature bits, pending send size and interrupt mask.
    fn signal_after_one(feature: u32, pending: u32, mask: u32) -> [bool; 2] {
        let (ring, mut mem) = ring(2, 0x500);
        for _ in 0..2 {
            assert!(ring.write(&mut mem, &[1; 1500]));
        }
        for (offset, value) in [(0x40, feature), (0xc, pending), (8, mask)] {
            assert!(mem.write((0x500 << 12) + offset, &value.to_le_bytes()));
        }
        [(); 2].map(|()| {
            let taken = ring.read_limited(&mut mem, 1, usize::MAX)[0].len() + 8;
            ring.reader_made_room(&mem, taken)
        })
    }

    #[test]
    fn the_reader_signals_a_waiting_writer_once_when_the_room_it_wants_appears() {
        // 1040 bytes are free with both packets in the ring, 2568 after one read and all 4096 after the second.
        assert_eq!(signal_after_one(1, 1040, 0), [true, false]);
        assert_eq!(signal_after_one(1, 2567, 0), [true, false]);
        assert_eq!(signal_after_one(1, 2568, 0), [false, true]);
        assert_eq!(signal_after_one(1, 4096, 0), [false, false]);
        assert_eq!(
            signal_after_one(1, 1039, 0),
            [false, false],
            "there was room already"
        );
        assert_eq!(
            signal_after_one(1, 1600, 1),
            [true, false],
            "the mask plays no part"
        );
        assert_eq!(signal_after_one(1, 0, 0), [false, false], "nobody waits");
        assert_eq!(
            signal_after_one(0, 1600, 0),
            [false, false],
            "the writer does not use the size"
        );
    }

    #[test]
    fn write_produces_the_prototype_packet() {
        let (ring, mut mem) = ring(3, 0x100);
        assert!(ring.write(&mut mem, &[0xaa; 12]));
        // 16 header + 16 padded payload + 8 trailer = 40 bytes; write index advanced to 40.
        assert_eq!(mem.read(0x100 << 12, 8).unwrap(), [40, 0, 0, 0, 0, 0, 0, 0]);
        let data = mem.read(0x103 << 12, 40).unwrap();
        assert_eq!(data[0..2], 6u16.to_le_bytes());
        assert_eq!(data[2..4], 2u16.to_le_bytes());
        assert_eq!(data[4..6], 4u16.to_le_bytes()); // (16 + 16) / 8
        assert_eq!(data[6..8], [0, 0]);
        assert_eq!(data[8..16], 1u64.to_le_bytes());
        assert_eq!(data[16..28], [0xaa; 12]);
        assert_eq!(data[28..32], [0; 4]);
        assert_eq!(data[32..40], 0u64.to_le_bytes()); // old write index 0 << 32
        // The next packet's trailer carries the old write index 40 shifted left by 32.
        assert!(ring.write(&mut mem, &[1; 8]));
        let data = mem.read((0x103 << 12) + 40, 32).unwrap();
        assert_eq!(data[24..32], (40u64 << 32).to_le_bytes());
    }

    #[test]
    fn read_returns_whole_packets_and_advances_the_read_index() {
        let (ring, mut mem) = ring(3, 0x200);
        assert!(ring.read(&mut mem).is_empty());
        assert!(ring.write(&mut mem, b"hello"));
        assert!(ring.write(&mut mem, b"world!!!!"));
        let packets = ring.read(&mut mem);
        assert_eq!(packets.len(), 2);
        assert_eq!(packets[0].len(), 24);
        assert_eq!(&packets[0][16..21], b"hello");
        assert_eq!(&packets[1][16..25], b"world!!!!");
        let head = mem.read(0x200 << 12, 8).unwrap();
        assert_eq!(head[0..4], head[4..8]);
        assert_eq!(u32::from_le_bytes(head[4..8].try_into().unwrap()), 32 + 40);
        assert!(ring.read(&mut mem).is_empty());
    }

    #[test]
    fn packets_wrap_around_the_end_of_the_data_area() {
        // Two data pages: 8192 bytes. 1000-byte payloads make 1024-byte packets, so the ninth wraps.
        let (ring, mut mem) = ring(3, 0x300);
        let mut seen = 0u8;
        for round in 0..40u8 {
            let payload = vec![round; 1000];
            assert!(ring.write(&mut mem, &payload), "write {round}");
            let packets = ring.read(&mut mem);
            assert_eq!(packets.len(), 1, "read {round}");
            assert_eq!(packets[0].len(), 16 + 1000);
            assert_eq!(&packets[0][16..], &payload[..]);
            seen += 1;
        }
        assert_eq!(seen, 40);
        let head = mem.read(0x300 << 12, 8).unwrap();
        let write = u32::from_le_bytes(head[0..4].try_into().unwrap());
        assert_eq!(write, 40 * 1024 % 8192);
        assert_eq!(head[0..4], head[4..8]);
    }

    #[test]
    fn a_packet_straddling_the_wrap_and_a_page_boundary_reads_back_intact() {
        let (ring, mut mem) = ring(3, 0x400);
        // Park both indices 100 bytes before the end of the data area.
        let near_end = 8192u32 - 100;
        let mut head = [0u8; 8];
        head[0..4].copy_from_slice(&near_end.to_le_bytes());
        head[4..8].copy_from_slice(&near_end.to_le_bytes());
        assert!(mem.write(0x400 << 12, &head));
        let payload: Vec<u8> = (0..=199u8).collect();
        assert!(ring.write(&mut mem, &payload));
        let packets = ring.read(&mut mem);
        assert_eq!(packets.len(), 1);
        assert_eq!(&packets[0][16..216], &payload[..]);
        // 16 + 200 + 8 = 224 bytes from 8092 wraps to 124.
        let head = mem.read(0x400 << 12, 8).unwrap();
        assert_eq!(u32::from_le_bytes(head[0..4].try_into().unwrap()), 124);
        assert_eq!(head[0..4], head[4..8]);
    }

    #[test]
    fn a_full_ring_refuses_and_keeps_eight_bytes_free() {
        let (ring, mut mem) = ring(2, 0x500); // 4096 data bytes
        // A packet of 4096 bytes would leave nothing free; 4088 leaves 8.
        assert!(!ring.write(&mut mem, &vec![0; 4072]));
        assert!(ring.write(&mut mem, &vec![0; 4064]));
        assert!(!ring.write(&mut mem, &[]));
        assert_eq!(ring.read(&mut mem).len(), 1);
        assert!(ring.write(&mut mem, &[0; 8]));
    }

    #[test]
    fn unreadable_headers_and_garbage_indices_stop_cleanly() {
        let ring = Ring::new(vec![0x600, 0x601]).unwrap();
        let mut mem = SparseMemory::new();
        assert!(!ring.write(&mut mem, &[0; 8]));
        assert!(ring.read(&mut mem).is_empty());
        mem.map_page(0x600);
        mem.map_page(0x601);
        let mut head = [0u8; 8];
        head[0..4].copy_from_slice(&5000u32.to_le_bytes());
        assert!(mem.write(0x600 << 12, &head));
        assert!(ring.read(&mut mem).is_empty());
        assert!(!ring.write(&mut mem, &[0; 8]));
        assert!(Ring::new(vec![1]).is_none());
    }

    #[test]
    fn split_gpadl_takes_the_downstream_offset() {
        let pfns: Vec<u64> = (10..18).collect();
        let (send, recv) = split_gpadl(&pfns, 4).unwrap();
        assert_eq!(send.pages(), &[10, 11, 12, 13]);
        assert_eq!(recv.pages(), &[14, 15, 16, 17]);
        assert!(split_gpadl(&pfns, 0).is_none());
        assert!(split_gpadl(&pfns, 8).is_none());
        assert!(split_gpadl(&pfns, 1).is_none());
        assert_eq!(send.byte_gpa(4097), (12 << 12) + 1);
    }

    #[test]
    fn a_frame_number_that_is_not_an_address_refuses_the_ring() {
        // pfn << 12 would wrap for 2^52 and above (the old code truncated silently).
        assert!(Ring::new(vec![1 << 52, 2]).is_none());
        assert!(Ring::new(vec![2, u64::MAX]).is_none());
        assert!(Ring::new(vec![0x10, 0x11, 1 << 60]).is_none());
        let top = (1u64 << 52) - 1;
        // The highest frame is still an address, and its last byte is the last address there is.
        let ring = Ring::new(vec![top - 1, top]).unwrap();
        assert_eq!(ring.byte_gpa(4095), u64::MAX);
        assert!(split_gpadl(&[1, 2, 3, u64::MAX], 2).is_none());
        assert!(split_gpadl(&[1, 2, 1 << 52, 4], 2).is_none());
        assert!(split_gpadl(&[1, 2, 3, 4], 2).is_some());
    }

    #[test]
    fn try_write_says_full_apart_from_refused() {
        use super::WriteOutcome::{Full, Refused, Written};
        let (ring, mut mem) = ring(2, 0x700); // 4096 data bytes
        let put = |ring: &Ring, mem: &mut SparseMemory, n: usize| {
            ring.try_write_packet_at(mem, 6, 1, 0, 2, &vec![0; n])
        };
        // A packet that can never fit is refused, not "full".
        assert_eq!(put(&ring, &mut mem, 4072), Refused);
        assert_eq!(put(&ring, &mut mem, 100_000), Refused);
        assert_eq!(
            ring.try_write_packet_at(&mut mem, 6, 1, 0, 1, &[0; 8]),
            Refused
        );
        assert_eq!(put(&ring, &mut mem, 4064), Written);
        // The same small packet is merely full now, and fits after the reader has read.
        assert_eq!(put(&ring, &mut mem, 8), Full);
        assert_eq!(ring.read(&mut mem).len(), 1);
        assert_eq!(put(&ring, &mut mem, 8), Written);
        // An unreadable header is refused.
        let blind = Ring::new(vec![0x900, 0x901]).unwrap();
        assert_eq!(put(&blind, &mut mem, 8), Refused);
    }
}
