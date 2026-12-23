//! Register stubs for the two 8237 DMA controllers and the page registers: no transfer ever happens, the registers only
//! remember what a probing kernel wrote so that a write-then-read-back test passes.
//!
//! **Every register fact is unconfirmed (from memory)**; the 8237 datasheet is not in the `primarysource` catalogue.
//!
//! - Ports 0x00 to 0x0F are the first controller (channels 0 to 3), ports 0xC0 to 0xDF the second (channels 4 to 7, register
//!   *n* at port 0xC0 + 2*n*; the odd ports are unmapped); ports 0x80 to 0x8F are the page registers, 16 bytes that read back
//!   what was written (port 0x80 is the conventional POST and delay port, so a write to it is only remembered).
//! - Per controller, register 0 to 7 are the address and count of its four channels (even address, odd count), 16 bits
//!   moved through a byte pointer flip-flop that every access toggles; register 8 is the command (write) and status (read,
//!   always 0: no terminal count is ever reached), 9 the software request (ignored), 0xA the single mask (bit 2 set masks the
//!   channel in bits 1:0), 0xB the mode, 0xC clears the flip-flop, 0xD is the master clear (flip-flop, command and status
//!   cleared, all channels masked), 0xE clears the mask and 0xF writes all four mask bits.
//! - A read of registers 9 to 0xE answers 0; register 0xF reads back the mask in its low four bits.
//! - Both controllers start with every channel masked.

/// First port of the first controller (also the lowest port this device claims).
pub const FIRST_BASE: u16 = 0x00;
/// First port of the page registers.
pub const PAGE_BASE: u16 = 0x80;
/// First port of the second controller.
pub const SECOND_BASE: u16 = 0xC0;

#[derive(Clone, Copy, Debug, Default)]
struct Controller {
    address: [u16; 4],
    count: [u16; 4],
    mode: [u8; 4],
    command: u8,
    mask: u8,
    high: bool,
}

impl Controller {
    fn new() -> Self {
        Self {
            mask: 0x0F,
            ..Self::default()
        }
    }

    fn read(&mut self, reg: u8) -> u8 {
        match reg {
            0..=7 => {
                let ch = usize::from(reg >> 1);
                let word = if reg & 1 == 0 {
                    self.address[ch]
                } else {
                    self.count[ch]
                };
                let byte = if self.high { word >> 8 } else { word } as u8;
                self.high = !self.high;
                byte
            }
            0xF => self.mask,
            _ => 0,
        }
    }

    fn write(&mut self, reg: u8, v: u8) {
        match reg {
            0..=7 => {
                let ch = usize::from(reg >> 1);
                let slot = if reg & 1 == 0 {
                    &mut self.address[ch]
                } else {
                    &mut self.count[ch]
                };
                *slot = if self.high {
                    (*slot & 0x00FF) | (u16::from(v) << 8)
                } else {
                    (*slot & 0xFF00) | u16::from(v)
                };
                self.high = !self.high;
            }
            8 => self.command = v,
            0xA => {
                let bit = 1 << (v & 3);
                if v & 4 != 0 {
                    self.mask |= bit;
                } else {
                    self.mask &= !bit;
                }
            }
            0xB => self.mode[usize::from(v & 3)] = v,
            0xC => self.high = false,
            0xD => *self = Self::new(),
            0xE => self.mask = 0,
            0xF => self.mask = v & 0x0F,
            _ => {}
        }
    }
}

/// Both controllers and the page registers.
#[derive(Debug)]
pub struct Dma {
    ctl: [Controller; 2],
    page: [u8; 16],
}

impl Default for Dma {
    fn default() -> Self {
        Self::new()
    }
}

impl Dma {
    /// All channels masked, all registers zero.
    #[must_use]
    pub fn new() -> Self {
        Self {
            ctl: [Controller::new(), Controller::new()],
            page: [0; 16],
        }
    }

    /// Whether `port` is one of the registers this device answers: 0x00 to 0x0F, 0x80 to 0x8F, and the even ports 0xC0 to 0xDE
    /// (the odd ports of the second controller are not claimed).
    #[must_use]
    pub fn claims(port: u16) -> bool {
        matches!(port, 0x00..=0x0F | 0x80..=0x8F) || (matches!(port, 0xC0..=0xDF) && port & 1 == 0)
    }

    fn decode(port: u16) -> Option<(usize, u8)> {
        match port {
            0x00..=0x0F => Some((0, port as u8)),
            0xC0..=0xDF if port & 1 == 0 => Some((1, ((port - SECOND_BASE) >> 1) as u8)),
            _ => None,
        }
    }

    /// An `IN`: `None` when the port is not claimed.
    pub fn read(&mut self, port: u16) -> Option<u8> {
        if let 0x80..=0x8F = port {
            return Some(self.page[usize::from(port - PAGE_BASE)]);
        }
        let (c, reg) = Self::decode(port)?;
        Some(self.ctl[c].read(reg))
    }

    /// An `OUT`; false when the port is not claimed.
    pub fn write(&mut self, port: u16, value: u8) -> bool {
        if let 0x80..=0x8F = port {
            self.page[usize::from(port - PAGE_BASE)] = value;
            return true;
        }
        let Some((c, reg)) = Self::decode(port) else {
            return false;
        };
        self.ctl[c].write(reg, value);
        true
    }

    /// The mask register of controller `c` (0 or 1); 0x0F when `c` is out of range.
    #[must_use]
    pub fn mask(&self, c: usize) -> u8 {
        self.ctl.get(c).map_or(0x0F, |k| k.mask)
    }
}

#[cfg(test)]
mod tests;
