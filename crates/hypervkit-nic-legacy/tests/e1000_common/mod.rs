//! A test "driver": the register sequences `netdde`'s Linux 2.6 e1000 driver performs (`docs/targets/legacy.md`
//! 16.29, 16.30 and the second reading of `src/e1000.rs`), written against the public API of the model.
#![allow(
    dead_code,
    clippy::missing_panics_doc,
    clippy::cast_possible_truncation
)]

use hypervkit_nic_legacy::VecMemory;
use hypervkit_nic_legacy::e1000::{self as e, E1000};

pub const MAC: [u8; 6] = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];

/// Where the tests put things in guest memory.
pub const TX_RING: u64 = 0x1000;
pub const RX_RING: u64 = 0x2000;
pub const TX_BUF: u64 = 0x1_0000;
pub const RX_BUF: u64 = 0x2_0000;
pub const RING_DESCS: u32 = 8;
pub const MEM_SIZE: usize = 0x10_0000;

pub struct Rig {
    pub dev: E1000,
    pub mem: VecMemory,
}

impl Rig {
    pub fn new() -> Self {
        Self {
            dev: E1000::new(MAC),
            mem: VecMemory::new(MEM_SIZE),
        }
    }

    pub fn rd(&mut self, reg: u32) -> u32 {
        self.dev.mmio_read(u64::from(reg), 4)
    }

    pub fn wr(&mut self, reg: u32, v: u32) {
        self.dev.mmio_write(&mut self.mem, u64::from(reg), 4, v);
    }

    /// `FUN_08089840`: IMC all, RCTL 0, TCTL 8, then CTRL.RST.
    pub fn reset(&mut self) {
        self.wr(e::IMC, 0xffff_ffff);
        self.wr(e::RCTL, 0);
        self.wr(e::TCTL, 8);
        let c = self.rd(e::CTRL);
        self.wr(e::CTRL, c | e::CTRL_RST);
    }

    fn eecd_set(&mut self, f: impl Fn(u32) -> u32) {
        let v = self.rd(e::EECD);
        self.wr(e::EECD, f(v));
    }

    /// `FUN_080884c0`: request, wait for grant, clear SK and DI, set CS.
    pub fn eeprom_acquire(&mut self) {
        self.eecd_set(|v| v | 0x40);
        assert!(self.rd(e::EECD) & 0x80 != 0, "grant");
        self.eecd_set(|v| (v & !(0x1 | 0x4)) | 0x2);
    }

    /// `FUN_08088570`: shift `count` bits of `value` out, MSB first: DI, raise SK, lower SK.
    pub fn eeprom_shift_out(&mut self, value: u32, count: u32) {
        for i in (0..count).rev() {
            let bit = (value >> i) & 1;
            self.eecd_set(|v| if bit != 0 { v | 0x4 } else { v & !0x4 });
            self.eecd_set(|v| v | 0x1);
            self.eecd_set(|v| v & !0x1);
        }
    }

    /// `FUN_080887a0`: 16 times raise SK, sample DO, lower SK.
    pub fn eeprom_shift_in(&mut self) -> u16 {
        let mut w = 0u16;
        for _ in 0..16 {
            self.eecd_set(|v| v | 0x1);
            let bit = (self.rd(e::EECD) >> 3) & 1;
            self.eecd_set(|v| v & !0x1);
            w = w << 1 | bit as u16;
        }
        w
    }

    /// `FUN_08088630`: a chip-select pulse between words.
    pub fn eeprom_standby(&mut self) {
        self.eecd_set(|v| v & !0x2);
        self.eecd_set(|v| v | 0x2);
    }

    /// `FUN_08088700`: clear SK, CS and DI, then the request.
    pub fn eeprom_release(&mut self) {
        self.eecd_set(|v| v & !(0x1 | 0x2 | 0x4));
        self.eecd_set(|v| v & !0x40);
    }

    /// One word as the driver reads it (the caller holds the request).
    pub fn eeprom_word(&mut self, addr: u32) -> u16 {
        self.eeprom_shift_out(0b110, 3);
        self.eeprom_shift_out(addr, 6);
        let w = self.eeprom_shift_in();
        self.eeprom_standby();
        w
    }

    pub fn eeprom_all(&mut self) -> Vec<u16> {
        self.eeprom_acquire();
        let words = (0..64).map(|a| self.eeprom_word(a)).collect();
        self.eeprom_release();
        words
    }

    /// `FUN_08088c10`: write `reg << 16 | 0x08200000`, read back READY (bit 28), error (bit 30), data.
    pub fn phy_read(&mut self, reg: u32) -> u16 {
        self.wr(e::MDIC, reg << 16 | 0x0820_0000);
        let v = self.rd(e::MDIC);
        assert!(v & 0x1000_0000 != 0, "ready");
        assert!(v & 0x4000_0000 == 0, "error");
        (v & 0xffff) as u16
    }

    /// `FUN_08088930`: `reg << 16 | data | 0x04200000`.
    pub fn phy_write(&mut self, reg: u32, data: u16) {
        self.wr(e::MDIC, reg << 16 | u32::from(data) | 0x0420_0000);
        let v = self.rd(e::MDIC);
        assert!(v & 0x1000_0000 != 0 && v & 0x4000_0000 == 0);
    }

    /// `e1000_configure` transmit half for a ring of `descs` descriptors at `base`.
    pub fn setup_tx(&mut self, base: u64, descs: u32) {
        self.wr(e::TDBAL, base as u32);
        self.wr(e::TDBAH, (base >> 32) as u32);
        self.wr(e::TDLEN, descs << 4);
        self.wr(e::TDH, 0);
        self.wr(e::TDT, 0);
        self.wr(e::TIPG, 0x0060_2008);
        let t = self.rd(e::TCTL);
        self.wr(e::TCTL, (t & 0xffff_f00f) | 0x0100_00f8);
    }

    /// `FUN_0808d910`: RCTL as the driver builds it (EN, BAM, size bits), ring registers, then RDT.
    pub fn setup_rx(&mut self, base: u64, descs: u32, rctl_extra: u32) {
        self.wr(e::RCTL, rctl_extra | e::RCTL_BAM);
        self.wr(e::RDTR, 0);
        self.wr(e::RADV, 0);
        self.wr(e::RDLEN, descs << 4);
        self.wr(e::RDBAH, (base >> 32) as u32);
        self.wr(e::RDBAL, base as u32);
        self.wr(e::RDH, 0);
        self.wr(e::RDT, 0);
        self.wr(e::RCTL, rctl_extra | e::RCTL_BAM | e::RCTL_EN);
    }

    /// Post `count` receive buffers of 2048 bytes at `RX_BUF + i * 0x800` (descriptor `i`) and write RDT.
    pub fn post_rx(&mut self, count: u32) {
        let n = self.rd(e::RDLEN) / 16;
        let first = self.rd(e::RDT);
        for k in 0..count {
            let i = (first + k) % n;
            let at = (RX_RING + u64::from(i) * 16) as usize;
            let buf = RX_BUF + u64::from(i) * 0x800;
            let d = &mut self.mem.as_mut_slice()[at..at + 16];
            d.fill(0);
            d[..8].copy_from_slice(&buf.to_le_bytes());
        }
        self.wr(e::RDT, (first + count) % n);
    }

    /// Write legacy transmit descriptor `i` of the ring at `TX_RING`.
    pub fn put_tx_desc(&mut self, i: u32, addr: u64, len: u16, cmd: u8) {
        let at = (TX_RING + u64::from(i) * 16) as usize;
        let d = &mut self.mem.as_mut_slice()[at..at + 16];
        d.fill(0);
        d[..8].copy_from_slice(&addr.to_le_bytes());
        d[8..10].copy_from_slice(&len.to_le_bytes());
        d[11] = cmd;
    }

    pub fn put_bytes(&mut self, at: u64, data: &[u8]) {
        let at = at as usize;
        self.mem.as_mut_slice()[at..at + data.len()].copy_from_slice(data);
    }

    pub fn get_bytes(&self, at: u64, len: usize) -> Vec<u8> {
        let at = at as usize;
        self.mem.as_slice()[at..at + len].to_vec()
    }

    pub fn tx_status(&self, i: u32) -> u8 {
        self.mem.as_slice()[(TX_RING + u64::from(i) * 16 + 12) as usize]
    }

    /// The driver's whole probe and open as far as it was read: reset, EEPROM, PHY, rings, interrupts, link.
    /// Returns the MAC read from the EEPROM.
    pub fn driver_up(&mut self) -> [u8; 6] {
        self.reset();
        let words = self.eeprom_all();
        let sum = words.iter().fold(0u16, |a, &w| a.wrapping_add(w));
        assert_eq!(sum, 0xbaba);
        let mut mac = [0u8; 6];
        for i in 0..3 {
            mac[2 * i..2 * i + 2].copy_from_slice(&words[i].to_le_bytes());
        }
        // open: PHY power-down cleared, rings, interrupts
        let ctrl = self.phy_read(0);
        self.phy_write(0, ctrl & !0x0800);
        self.setup_tx(TX_RING, RING_DESCS);
        self.setup_rx(RX_RING, RING_DESCS, 0);
        self.post_rx(RING_DESCS - 1);
        self.wr(e::IMS, 0x9d);
        self.wr(e::ICS, 0x4);
        // watchdog: link up, then TCTL.EN
        assert!(self.phy_read(1) & 4 != 0);
        let st = self.rd(e::STATUS);
        assert!(st & e::STATUS_SPEED_1000 != 0 && st & 1 != 0);
        let t = self.rd(e::TCTL);
        self.wr(e::TCTL, t | 2);
        mac
    }
}

/// A seeded xorshift generator.
pub struct Rng(pub u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        Self(seed | 1)
    }
    pub fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    pub fn below(&mut self, n: u64) -> u64 {
        self.next() % n.max(1)
    }
    pub fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| (self.next() >> 24) as u8).collect()
    }
}

/// A broadcast frame of `len` bytes.
pub fn frame_to(dst: [u8; 6], len: usize) -> Vec<u8> {
    let mut f = vec![0u8; len];
    f[..6].copy_from_slice(&dst);
    f[6..12].copy_from_slice(&[0x02, 0, 0, 0, 0, 1]);
    f[12] = 0x08;
    for (i, b) in f.iter_mut().enumerate().skip(14) {
        *b = i as u8;
    }
    f
}
