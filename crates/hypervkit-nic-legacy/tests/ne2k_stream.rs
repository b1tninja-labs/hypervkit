//! Many back-to-back frames of varied lengths, read as gnumach's `8390.c` and `ne2k-pci` read them (the header
//! check, nine frames an interrupt, the acknowledgment after the loop; the driver's shape is from memory, the
//! boundary write is as read in `docs/targets/legacy.md` 16.72), with frames arriving and frames being sent while a
//! remote read is half done. Every byte and every header is checked, at each data-port width.
#![allow(clippy::cast_possible_truncation)]
mod ne2k_common;
use hypervkit_nic_legacy::ne2k::Counters;
use ne2k_common::{Driver, MAC, RX_START, RX_STOP, frame};
use std::collections::VecDeque;

/// Frames offered to the card in one run.
const FRAMES: u32 = 4000;

struct Rng(u64);

impl Rng {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % n as u64) as usize
    }
}

/// A frame no other sequence number shares, of any length the receiver takes.
fn numbered(seq: u32, len: usize) -> Vec<u8> {
    let mut f = frame(MAC, len);
    for (i, b) in f.iter_mut().enumerate().skip(14) {
        *b = (seq as usize * 31 + i * 7 + (i >> 8)) as u8;
    }
    f
}

struct Stream {
    d: Driver,
    rng: Rng,
    /// Accepted by the card and not yet read, as the card stores them (padded).
    waiting: VecDeque<Vec<u8>>,
    seq: u32,
    /// Frames that ran past PSTOP.
    wraps: u32,
}

impl Stream {
    fn arrive(&mut self) {
        if self.seq == FRAMES {
            return;
        }
        let len = match self.rng.below(4) {
            // Around the lengths where the page count changes: 4 bytes of header make 252 fill a page.
            0 => (1 + self.rng.below(5)) * 256 - 8 + self.rng.below(9),
            1 => 1514,
            2 => 14 + self.rng.below(80),
            _ => 14 + self.rng.below(1505),
        };
        let mut f = numbered(self.seq, len);
        self.seq += 1;
        if !self.d.nic.rx_would_overflow(f.len()) {
            assert!(self.d.nic.receive(&f));
            f.resize(len.max(60), 0);
            self.waiting.push_back(f);
        }
    }

    /// Block input of `count` bytes from `addr` in accesses of at most `width` bytes, the tail as `ne2k-pci` does it.
    fn read(&mut self, addr: u16, count: usize, width: usize, busy: bool) -> Vec<u8> {
        let d = &mut self.d;
        d.out(0, 0x22);
        d.out(0x0a, count as u8);
        d.out(0x0b, (count >> 8) as u8);
        d.out(8, addr as u8);
        d.out(9, (addr >> 8) as u8);
        d.out(0, 0x0a);
        let mut v = Vec::with_capacity(count);
        while v.len() < count {
            let left = count - v.len();
            let n = if left >= width {
                width
            } else if left >= 2 {
                2
            } else {
                1
            };
            let word = self.d.nic.io_read(0x10, n).to_le_bytes();
            v.extend_from_slice(&word[..n]);
            // The local DMA of an arriving frame runs beside the remote one, about as often per byte at every width.
            if busy && self.rng.below(600) < width {
                self.arrive();
            }
        }
        self.d.out(7, 0x40);
        v
    }

    fn interrupt(&mut self, width: usize) {
        for _ in 0..9 {
            self.d.out(0, 0x62);
            let curr = self.d.inb(7);
            self.d.out(0, 0x22);
            let mut this = self.d.inb(3).wrapping_add(1);
            if this >= RX_STOP {
                this = RX_START;
            }
            if this == curr {
                assert!(self.waiting.is_empty(), "the card says the ring is empty");
                break;
            }
            let at = u16::from(this) << 8;
            let h = self.read(at, 4, width, true);
            let want = self.waiting.pop_front().expect("a header for no frame");
            let len = usize::from(u16::from_le_bytes([h[2], h[3]])) - 4;
            assert_eq!((h[0] & 0x0f, len), (1, want.len()));
            let mut next = usize::from(this) + 1 + ((len + 4) >> 8);
            if next >= usize::from(RX_STOP) {
                next -= usize::from(RX_STOP - RX_START);
            }
            assert_eq!(usize::from(h[1]), next);
            assert_eq!(self.read(at + 4, len, width, true), want, "page {this:#x}");
            // The card's own writes and reads wrap alike, so the part past PSTOP is also read from where it must be.
            let before = usize::from(RX_STOP - this) * 256 - 4;
            if len > before {
                let tail = self.read(u16::from(RX_START) << 8, len - before, width, false);
                assert_eq!(tail, want[before..]);
                self.wraps += 1;
            }
            self.d.out(3, h[1] - 1);
            // A transmit between two receives uses the same remote DMA engine.
            if self.rng.below(5) == 0 {
                let out = numbered(!self.seq, 14 + self.rng.below(1505));
                self.d.xmit(&out);
                assert_eq!(self.d.nic.take_tx(), Some(out));
            }
        }
        self.d.out(7, 0x05);
    }
}

#[test]
fn every_byte_of_a_long_stream_reads_back_at_every_port_width() {
    for width in [4, 2, 1] {
        let mut d = Driver::new();
        d.probe();
        d.ei_init(true, 0x04, [0; 8]);
        let mut s = Stream {
            d,
            rng: Rng(0x9e37_79b9_7f4a_7c15 + width as u64),
            waiting: VecDeque::new(),
            seq: 0,
            wraps: 0,
        };
        while s.seq < FRAMES {
            for _ in 0..=s.rng.below(12) {
                s.arrive();
            }
            s.interrupt(width);
        }
        while !s.waiting.is_empty() {
            s.interrupt(width);
        }
        // Frames were read, not only refused for want of room.
        assert!(s.wraps > 20, "width {width}: {}", s.wraps);
        let accepted = s.d.nic.counters().rx_frames;
        assert!(
            accepted > u64::from(FRAMES) / 4,
            "width {width}: {accepted}"
        );
        let c: &Counters = s.d.nic.counters();
        assert_eq!(
            (c.rx_overflow, c.rx_bad_ring, c.rdma_excess_bytes),
            (0, 0, 0)
        );
        assert_eq!((c.data_port_idle_reads, c.rdma_oob_bytes), (0, 0));
    }
}
