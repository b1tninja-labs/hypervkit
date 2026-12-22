//! The Microwire EEPROM behind EECD (and the EERD shortcut), a read-only 64-word image.
//!
//! `netdde` 16.30 (`FUN_080884c0`, `FUN_08088570`, `FUN_080887a0`, `FUN_08088630`, `FUN_08088700`): EECD bit `0x1`
//! clock (SK), `0x2` chip select (CS), `0x4` data in (DI, to the EEPROM), `0x8` data out (DO), `0x40` request,
//! `0x80` grant; the size bit `0x200` clear means 64 words and 6 address bits. Per word the driver shifts out a
//! 3-bit opcode and a 6-bit address (MSB first, DI set, SK raised and lowered) and shifts in 16 bits (SK raised,
//! DO sampled, SK lowered).
//!
//! Unconfirmed (from memory), tested by the same driver sequence: the opcode value `110` (start bit and READ), that
//! DO shows a dummy 0 once the last address bit is clocked in and then the data bits MSB first on each following
//! rising edge, that reading continues with the next word while CS stays high, that CS low resets the command
//! state, and that EECD bit `0x100` reads as EEPROM present. The words other than the MAC and the checksum are
//! zero (the probe reads them only for options, 16.29); the checksum word makes the 64 words sum to `0xBABA`
//! (`netdde` 16.29: the error text computes `0xBABA - sum`).

/// EECD clock.
pub(super) const SK: u32 = 0x1;
/// EECD chip select.
pub(super) const CS: u32 = 0x2;
/// EECD data in.
pub(super) const DI: u32 = 0x4;
/// EECD data out.
pub(super) const DO: u32 = 0x8;
/// EECD request.
pub(super) const REQ: u32 = 0x40;
/// EECD grant.
pub(super) const GNT: u32 = 0x80;
/// EECD EEPROM present. Unconfirmed (from memory).
const PRES: u32 = 0x100;
/// Words in the image.
pub(super) const WORDS: usize = 64;
/// Address bits of a 64-word Microwire part (16.30).
const ADDR_BITS: u32 = 6;
/// Opcode bits.
const OP_BITS: u32 = 3;
/// READ: start bit and opcode `10`.
const OP_READ: u32 = 0b110;
/// The checksum every valid image sums to (16.29).
pub(super) const CHECKSUM: u16 = 0xbaba;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    /// Collecting `n` command bits in `val`.
    Command { n: u32, val: u32 },
    /// Shifting out `word`, `left` bits to go (the first edge after the dummy bit emits bit 15).
    Out { addr: usize, left: u32 },
    /// An unsupported command: ignore edges until CS drops.
    Ignore,
}

#[derive(Debug, Clone)]
pub(super) struct Eeprom {
    words: [u16; WORDS],
    eecd: u32,
    state: State,
    dout: bool,
    eerd: u32,
    unsupported_ops: u64,
    out_of_range: u64,
}

impl Eeprom {
    pub(super) fn new(mac: [u8; 6]) -> Self {
        let mut words = [0u16; WORDS];
        for i in 0..3 {
            words[i] = u16::from_le_bytes([mac[2 * i], mac[2 * i + 1]]);
        }
        let sum = words[..WORDS - 1]
            .iter()
            .fold(0u16, |a, &w| a.wrapping_add(w));
        words[WORDS - 1] = CHECKSUM.wrapping_sub(sum);
        Self {
            words,
            eecd: 0,
            state: State::Command { n: 0, val: 0 },
            dout: false,
            eerd: 0,
            unsupported_ops: 0,
            out_of_range: 0,
        }
    }

    pub(super) fn reset(&mut self) {
        self.eecd = 0;
        self.state = State::Command { n: 0, val: 0 };
        self.dout = false;
        self.eerd = 0;
    }

    pub(super) fn word(&self, i: usize) -> Option<u16> {
        self.words.get(i).copied()
    }

    /// EECD as read: the stored control bits, grant while requested, DO, present.
    pub(super) fn eecd(&self) -> u32 {
        let mut v = self.eecd & (SK | CS | DI | REQ) | PRES;
        if self.eecd & REQ != 0 {
            v |= GNT;
        }
        if self.dout {
            v |= DO;
        }
        v
    }

    pub(super) fn eerd(&self) -> u32 {
        self.eerd
    }

    /// Returns the refusal counts since the last call: (unsupported opcodes, EERD out of range).
    pub(super) fn take_refusals(&mut self) -> (u64, u64) {
        let r = (self.unsupported_ops, self.out_of_range);
        self.unsupported_ops = 0;
        self.out_of_range = 0;
        r
    }

    /// An EECD write. Returns `false` when bit-bang lines were driven without the request bit (nothing happens).
    pub(super) fn write_eecd(&mut self, v: u32) -> bool {
        if v & REQ == 0 {
            self.eecd = 0;
            self.state = State::Command { n: 0, val: 0 };
            self.dout = false;
            return v & (SK | CS | DI) == 0;
        }
        let prev = self.eecd;
        self.eecd = v & (SK | CS | DI | REQ);
        if v & CS == 0 {
            self.state = State::Command { n: 0, val: 0 };
            self.dout = false;
            return true;
        }
        let rising = prev & SK == 0 && v & SK != 0 && prev & CS != 0;
        if rising {
            self.clock(v & DI != 0);
        }
        true
    }

    fn clock(&mut self, di: bool) {
        match self.state {
            State::Command { n, val } => {
                let val = val << 1 | u32::from(di);
                let n = n + 1;
                if n < OP_BITS + ADDR_BITS {
                    self.state = State::Command { n, val };
                    return;
                }
                let op = val >> ADDR_BITS;
                if op == OP_READ {
                    let addr = (val & ((1 << ADDR_BITS) - 1)) as usize;
                    self.state = State::Out { addr, left: 16 };
                    self.dout = false; // the dummy zero
                } else {
                    self.unsupported_ops = self.unsupported_ops.saturating_add(1);
                    self.state = State::Ignore;
                    self.dout = false;
                }
            }
            State::Out { addr, left } => {
                let word = self.words[addr % WORDS];
                self.dout = word >> (left - 1) & 1 != 0;
                if left == 1 {
                    self.state = State::Out {
                        addr: (addr + 1) % WORDS,
                        left: 16,
                    };
                } else {
                    self.state = State::Out {
                        addr,
                        left: left - 1,
                    };
                }
            }
            State::Ignore => {}
        }
    }

    /// An EERD write: START (bit 0) with the word address in bits 15:8 completes at once with DONE (bit 4) and
    /// the data in bits 31:16. Unconfirmed (from memory).
    pub(super) fn write_eerd(&mut self, v: u32) {
        if v & 1 == 0 {
            self.eerd = v & 0xff00;
            return;
        }
        let addr = ((v >> 8) & 0xff) as usize;
        let data = if let Some(&w) = self.words.get(addr) {
            w
        } else {
            self.out_of_range = self.out_of_range.saturating_add(1);
            0
        };
        self.eerd = u32::from(data) << 16 | (v & 0xff00) | 0x10;
    }
}
