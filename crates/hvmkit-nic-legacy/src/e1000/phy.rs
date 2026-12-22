//! The PHY behind MDIC: a 32-register file of an Intel/Marvell M88-style gigabit copper PHY at address 1.
//!
//! `netdde` facts: reads and writes go through MDIC with PHY address 1 (16.30, `0x08088930`); `check_for_link`
//! (`0x0808a460`) reads register 1 twice and takes bit 2 as link up, autonegotiation complete (bit 5) leads to
//! flow control resolution from registers 4 and 5 (`FUN_080891b0`, not decompiled here); the ethtool helper
//! (`0x0808aa50`) reads registers 0x10, 0x11, 10 and 9; `e1000_open` reads register 0 and writes it with bit 11
//! (power down) cleared (16.30).
//!
//! Unconfirmed (from memory), tested by `e1000_probe`'s PHY detection and by `check_for_link`: the id registers
//! `0x0141` and `0x0c20` (M88E1011, the id the 82540 branch of the driver compares), the register values below,
//! the specific status register `0x11` (`0xac00`: 1000 Mb/s, full duplex, resolved, link), which registers are
//! read-only, and that bit 15 (reset) and bit 9 (restart autonegotiation) of register 0 self-clear.

/// PHY registers.
const REGS: usize = 32;
/// Read-only registers (status, ids, link partner, expansion, 1000BASE-T status, specific status).
const READ_ONLY: [usize; 7] = [1, 2, 3, 5, 6, 10, 0x11];

#[derive(Debug, Clone)]
pub(super) struct Phy {
    regs: [u16; REGS],
    link: bool,
}

impl Phy {
    pub(super) fn new(link: bool) -> Self {
        let mut p = Self {
            regs: [0; REGS],
            link,
        };
        p.reset(link);
        p
    }

    pub(super) fn reset(&mut self, link: bool) {
        self.link = link;
        self.regs = [0; REGS];
        self.regs[0] = 0x1140; // autonegotiation enable, 1000 Mb/s, full duplex
        self.regs[2] = 0x0141;
        self.regs[3] = 0x0c20;
        self.regs[4] = 0x01e1; // advertisement
        self.regs[6] = 0x0005; // expansion
        self.regs[9] = 0x0300; // 1000BASE-T control
        self.regs[0x10] = 0x0360; // specific control
        self.apply_link();
    }

    pub(super) fn set_link(&mut self, link: bool) {
        self.link = link;
        self.apply_link();
    }

    fn apply_link(&mut self) {
        // status: 100/10 capabilities, autoneg able, extended status; link and autoneg-complete when up
        self.regs[1] = if self.link { 0x796d } else { 0x7949 };
        self.regs[5] = if self.link { 0x45e1 } else { 0 };
        self.regs[10] = if self.link { 0x3c00 } else { 0 };
        self.regs[0x11] = if self.link { 0xac00 } else { 0x2000 };
    }

    pub(super) fn read(&self, reg: usize) -> u16 {
        self.regs.get(reg).copied().unwrap_or(0)
    }

    /// Returns `false` when `reg` is read-only (the write is dropped).
    pub(super) fn write(&mut self, reg: usize, value: u16) -> bool {
        if reg >= REGS || READ_ONLY.contains(&reg) {
            return false;
        }
        if reg == 0 {
            if value & 0x8000 != 0 {
                let link = self.link;
                self.reset(link);
                return true;
            }
            self.regs[0] = value & !0x0200;
            return true;
        }
        self.regs[reg] = value;
        true
    }
}
