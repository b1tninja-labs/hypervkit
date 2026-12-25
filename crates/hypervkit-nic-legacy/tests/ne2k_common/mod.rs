//! A test driver that replays what `netdde`'s `ne2k-pci` and 8390 core do (`docs/targets/legacy.md` 16.28 and the
//! decompile of `FUN_080548a0` and `FUN_08054760`), against the model through its public port interface.
#![allow(dead_code, clippy::doc_markdown, clippy::cast_possible_truncation)]

use hypervkit_nic_legacy::ne2k::{Ne2k, multicast_crc};

pub const MAC: [u8; 6] = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];
pub const TX_START: u8 = 0x40;
pub const RX_START: u8 = 0x4c;
pub const RX_STOP: u8 = 0x80;

pub struct Driver {
    pub nic: Ne2k,
}

impl Driver {
    pub fn new() -> Self {
        Self {
            nic: Ne2k::new(MAC),
        }
    }

    pub fn out(&mut self, off: u32, v: u8) {
        self.nic.io_write(off, 1, u32::from(v));
    }

    pub fn inb(&mut self, off: u32) -> u8 {
        self.nic.io_read(off, 1) as u8
    }

    /// Probe steps 1 to 5 of 16.28. Returns the 32 PROM bytes.
    pub fn probe(&mut self) -> Vec<u8> {
        assert_ne!(self.inb(0), 0xff, "step 1: a card answers");
        // step 2
        self.out(0, 0x61);
        let saved = self.inb(0x0d);
        self.out(0x0d, 0xff);
        self.out(0, 0x20);
        let _ = self.inb(0x0d);
        assert_eq!(self.inb(0x0d), 0, "step 2: the counter clears on read");
        self.out(0, 0x61);
        self.out(0x0d, saved);
        self.out(0, 0x20);
        // step 3
        let x = self.inb(0x1f);
        self.out(0x1f, x);
        assert_ne!(self.inb(7) & 0x80, 0, "step 3: reset ack");
        self.out(7, 0xff);
        // step 4
        for (v, o) in [
            (0x21, 0x00),
            (0x49, 0x0e),
            (0x00, 0x0a),
            (0x00, 0x0b),
            (0x00, 0x0f),
            (0xff, 0x07),
            (0x20, 0x0c),
            (0x02, 0x0d),
            (0x20, 0x0a),
            (0x00, 0x0b),
            (0x00, 0x08),
            (0x00, 0x09),
            (0x0a, 0x00),
        ] {
            self.out(o, v);
        }
        // step 5: four dword reads
        let mut prom = Vec::new();
        for _ in 0..8 {
            prom.extend_from_slice(&self.nic.io_read(0x10, 4).to_le_bytes());
        }
        self.out(0x0e, 0x49);
        prom
    }

    /// `FUN_080548a0` (NS8390_init) with `startp`, then `FUN_08054760` (multicast list, `rcr`).
    pub fn ei_init(&mut self, startp: bool, rcr: u8, mar: [u8; 8]) {
        self.out(0, 0x21);
        self.out(0x0e, 0x49);
        self.out(0x0a, 0);
        self.out(0x0b, 0);
        self.out(0x0c, 0x20);
        self.out(0x0d, 2);
        self.out(4, TX_START);
        self.out(1, RX_START);
        self.out(3, RX_STOP - 1);
        self.out(2, RX_STOP);
        self.out(7, 0xff);
        self.out(0x0f, 0);
        self.out(0, 0x61);
        for (i, b) in MAC.iter().enumerate() {
            self.out(1 + i as u32, *b);
        }
        self.out(7, RX_START);
        self.out(0, 0x21);
        if startp {
            self.out(7, 0xff);
            self.out(0x0f, 0x3f);
            self.out(0, 0x22);
            self.out(0x0d, 0);
            self.out(0x0c, 4);
            self.set_multicast(rcr, mar);
        }
    }

    pub fn set_multicast(&mut self, rcr: u8, mar: [u8; 8]) {
        self.out(0, 0x60);
        for (i, b) in mar.iter().enumerate() {
            self.out(8 + i as u32, *b);
        }
        self.out(0, 0x20);
        self.out(0x0c, rcr);
    }

    /// `FUN_080d3ea0`: block input of `count` bytes from card address `addr`.
    pub fn block_input(&mut self, addr: u16, count: usize) -> Vec<u8> {
        self.out(0, 0x22);
        self.out(0x0a, count as u8);
        self.out(0x0b, (count >> 8) as u8);
        self.out(8, addr as u8);
        self.out(9, (addr >> 8) as u8);
        self.out(0, 0x0a);
        let mut v = Vec::new();
        for _ in 0..count >> 2 {
            v.extend_from_slice(&self.nic.io_read(0x10, 4).to_le_bytes());
        }
        let rest = count & 3;
        if rest & 2 != 0 {
            v.extend_from_slice(&(self.nic.io_read(0x10, 2) as u16).to_le_bytes());
        }
        if rest & 1 != 0 {
            v.push(self.inb(0x10));
        }
        self.out(7, 0x40);
        v
    }

    /// `FUN_080d4060`: block output. Returns whether Tx RDC was seen.
    pub fn block_output(&mut self, addr: u16, data: &[u8]) -> bool {
        self.out(0, 0x22);
        self.out(7, 0x40);
        self.out(0x0a, data.len() as u8);
        self.out(0x0b, (data.len() >> 8) as u8);
        self.out(8, addr as u8);
        self.out(9, (addr >> 8) as u8);
        self.out(0, 0x12);
        let mut chunks = data.chunks_exact(4);
        for c in &mut chunks {
            self.nic
                .io_write(0x10, 4, u32::from_le_bytes([c[0], c[1], c[2], c[3]]));
        }
        let r = chunks.remainder();
        let mut r = r;
        if r.len() >= 2 {
            self.nic
                .io_write(0x10, 2, u32::from(u16::from_le_bytes([r[0], r[1]])));
            r = &r[2..];
        }
        if let Some(b) = r.first() {
            self.out(0x10, *b);
        }
        self.inb(7) & 0x40 != 0
    }

    /// `ei_start_xmit` and `NS8390_trigger_send`.
    pub fn xmit(&mut self, frame: &[u8]) {
        assert!(self.block_output(u16::from(TX_START) << 8, frame));
        self.out(0, 0x22);
        self.out(5, frame.len() as u8);
        self.out(6, (frame.len() >> 8) as u8);
        self.out(4, TX_START);
        self.out(0, 0x26);
    }

    /// `get_8390_hdr`: (status, next, count).
    pub fn get_hdr(&mut self, page: u8) -> (u8, u8, u16) {
        let h = self.block_input(u16::from(page) << 8, 4);
        (h[0], h[1], u16::from_le_bytes([h[2], h[3]]))
    }

    /// `ei_receive`: drain every frame in the ring, return them.
    pub fn rx_poll(&mut self) -> Vec<Vec<u8>> {
        self.rx_poll_at_most(64)
    }

    /// The same walk, stopping after `max` frames: netdde's `FUN_08054b70` stops after 9.
    pub fn rx_poll_at_most(&mut self, max: usize) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        for _ in 0..max {
            self.out(0, 0x62);
            let curr = self.inb(7);
            self.out(0, 0x22);
            let mut this = self.inb(3).wrapping_add(1);
            if this >= RX_STOP {
                this = RX_START;
            }
            if this == curr {
                break;
            }
            let (_status, next, count) = self.get_hdr(this);
            let len = usize::from(count) - 4;
            let data = self.block_input((u16::from(this) << 8) + 4, len);
            out.push(data);
            // No wrap check: the 8390 driver's `ei_receive` writes `next_frame - 1` as it is, so a frame that ends at PSTOP
            // leaves BNRY one page under the ring.
            self.out(3, next - 1);
        }
        out
    }
}

/// A frame to `dst` from a fixed source, `len` bytes, payload counting up.
pub fn frame(dst: [u8; 6], len: usize) -> Vec<u8> {
    let mut f = Vec::with_capacity(len);
    f.extend_from_slice(&dst);
    f.extend_from_slice(&[0x02, 0, 0, 0, 0, 1]);
    f.extend_from_slice(&[0x08, 0x00]);
    while f.len() < len {
        f.push((f.len() & 0xff) as u8);
    }
    f
}

/// MAR bytes with the bit for `addr` set.
pub fn mar_for(addr: [u8; 6]) -> [u8; 8] {
    let crc = multicast_crc(&addr);
    let mut m = [0u8; 8];
    m[(crc >> 29) as usize] |= 1 << ((crc >> 26) & 7);
    m
}
