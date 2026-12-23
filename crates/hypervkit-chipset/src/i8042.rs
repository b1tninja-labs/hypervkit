//! An 8042-style keyboard controller on ports 0x60 (data) and 0x64 (status on a read, command on a write), with a keyboard
//! that never presses a key and no mouse.
//!
//! **Every register fact is unconfirmed (from memory)**; the 8042 datasheet and the PC/AT keyboard documentation are not in
//! the `primarysource` catalogue. What a legacy kernel does with this controller and what is modelled:
//!
//! - **A20 gate**: command 0xDD disables, 0xDF enables, 0xD1 followed by a data byte sets the gate from bit 1 of the byte, and
//!   0xD0 reads the output port (bit 0 set, bit 1 the gate). The gate starts **enabled**, as a Multiboot loader leaves it. The
//!   state is only a flag ([`I8042::a20_enabled`]): the partition's memory is never aliased, so a kernel's wrap-around test
//!   always sees an enabled gate.
//! - **Self-test and interface tests**: 0xAA answers 0x55, 0xAB and 0xA9 answer 0x00, 0xC0 and 0xE0 answer 0x00.
//! - **Reset**: a command 0xF0 to 0xFF with bit 0 clear (0xFE is the usual one) pulses the reset line; this model counts the
//!   request ([`I8042::reset_requests`]) and does nothing else, the host decides what a reset means.
//! - **Command byte**: 0x20 reads it, 0x60 writes the next data byte into it. It starts as 0x45 (keyboard interrupt enable
//!   bit set, system flag, translation). **No interrupt is ever raised**: there is no input.
//! - **Status** (0x64): bit 0 output buffer full, bit 1 input buffer full (never: commands complete at once), bit 2 the
//!   command byte's system flag, bit 3 the last write was to 0x64, bit 4 not inhibited (always), bit 5 the byte at the head of
//!   the buffer came from the auxiliary device (never). A read of 0x60 with an empty buffer returns the last byte read.
//! - **The keyboard**: reset (0xFF) answers ACK 0xFA then 0xAA, identify (0xF2) ACK 0xAB 0x83, echo (0xEE) 0xEE, the commands
//!   with an argument (0xED, 0xF0, 0xF3) ACK twice, enable, disable and defaults (0xF4, 0xF5, 0xF6) ACK, anything else 0xFE
//!   (resend).
//! - **The mouse**: absent. A byte written after command 0xD4 is dropped and no reply comes.
//!
//! The output buffer holds at most [`OUTPUT_CAP`] bytes; the rest are counted in [`I8042::dropped`].

use std::collections::VecDeque;

/// The data port.
pub const PORT_DATA: u16 = 0x60;
/// The status (read) and command (write) port.
pub const PORT_STATUS: u16 = 0x64;
/// Most bytes the output buffer holds.
pub const OUTPUT_CAP: usize = 16;

const ST_OBF: u8 = 0x01;
const ST_CMD: u8 = 0x08;
const ST_UNLOCKED: u8 = 0x10;
const ACK: u8 = 0xFA;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Pending {
    None,
    CommandByte,
    OutputPort,
    AuxByte,
    KeyboardArg,
}

/// The controller and its keyboard.
#[derive(Debug)]
pub struct I8042 {
    command_byte: u8,
    out: VecDeque<u8>,
    last: u8,
    pending: Pending,
    after_command: bool,
    a20: bool,
    resets: u32,
    dropped: u64,
}

impl Default for I8042 {
    fn default() -> Self {
        Self::new()
    }
}

impl I8042 {
    /// A controller with the gate enabled, command byte 0x45 and an empty buffer.
    #[must_use]
    pub fn new() -> Self {
        Self {
            command_byte: 0x45,
            out: VecDeque::new(),
            last: 0,
            pending: Pending::None,
            after_command: false,
            a20: true,
            resets: 0,
            dropped: 0,
        }
    }

    /// Whether `port` is the controller's (0x60 and 0x64).
    #[must_use]
    pub fn claims(port: u16) -> bool {
        matches!(port, PORT_DATA | PORT_STATUS)
    }

    /// The A20 gate, as the last command or the system control port left it.
    #[must_use]
    pub fn a20_enabled(&self) -> bool {
        self.a20
    }

    /// Sets the gate (the system control port 0x92 shares it).
    pub fn set_a20(&mut self, enabled: bool) {
        self.a20 = enabled;
    }

    /// Reset pulses the guest asked for.
    #[must_use]
    pub fn reset_requests(&self) -> u32 {
        self.resets
    }

    /// Output bytes dropped because the buffer was full.
    #[must_use]
    pub fn dropped(&self) -> u64 {
        self.dropped
    }

    /// The command byte.
    #[must_use]
    pub fn command_byte(&self) -> u8 {
        self.command_byte
    }

    /// Bytes waiting in the output buffer.
    #[must_use]
    pub fn pending_output(&self) -> usize {
        self.out.len()
    }

    fn push(&mut self, byte: u8) {
        if self.out.len() < OUTPUT_CAP {
            self.out.push_back(byte);
        } else {
            self.dropped = self.dropped.saturating_add(1);
        }
    }

    fn status(&self) -> u8 {
        let obf = if self.out.is_empty() { 0 } else { ST_OBF };
        let cmd = if self.after_command { ST_CMD } else { 0 };
        obf | (self.command_byte & 0x04) | cmd | ST_UNLOCKED
    }

    fn output_port(&self) -> u8 {
        0x01 | (u8::from(self.a20) << 1)
    }

    /// An `IN` from `port`: `None` for a port that is not the controller's.
    pub fn read(&mut self, port: u16) -> Option<u8> {
        match port {
            PORT_STATUS => Some(self.status()),
            PORT_DATA => {
                if let Some(b) = self.out.pop_front() {
                    self.last = b;
                }
                Some(self.last)
            }
            _ => None,
        }
    }

    /// An `OUT` to `port`; false when the port is not the controller's.
    pub fn write(&mut self, port: u16, value: u8) -> bool {
        match port {
            PORT_STATUS => {
                self.after_command = true;
                self.command(value);
                true
            }
            PORT_DATA => {
                self.after_command = false;
                self.data(value);
                true
            }
            _ => false,
        }
    }

    fn command(&mut self, cmd: u8) {
        self.pending = Pending::None;
        match cmd {
            0x20 => self.push(self.command_byte),
            0x60 => self.pending = Pending::CommandByte,
            0xA7 => self.command_byte |= 0x20,
            0xA8 => self.command_byte &= !0x20,
            0xA9 | 0xAB | 0xC0 | 0xE0 => self.push(0x00),
            0xAA => self.push(0x55),
            0xAD => self.command_byte |= 0x10,
            0xAE => self.command_byte &= !0x10,
            0xD0 => self.push(self.output_port()),
            0xD1 => self.pending = Pending::OutputPort,
            0xD4 => self.pending = Pending::AuxByte,
            0xDD => self.a20 = false,
            0xDF => self.a20 = true,
            0xF0..=0xFF if cmd & 1 == 0 => self.resets = self.resets.saturating_add(1),
            _ => {}
        }
    }

    fn data(&mut self, value: u8) {
        match std::mem::replace(&mut self.pending, Pending::None) {
            Pending::CommandByte => self.command_byte = value,
            Pending::OutputPort => self.a20 = value & 0x02 != 0,
            Pending::AuxByte => {}
            Pending::KeyboardArg => self.push(ACK),
            Pending::None => self.keyboard(value),
        }
    }

    fn keyboard(&mut self, cmd: u8) {
        match cmd {
            0xFF => {
                self.push(ACK);
                self.push(0xAA);
            }
            0xF2 => {
                self.push(ACK);
                self.push(0xAB);
                self.push(0x83);
            }
            0xEE => self.push(0xEE),
            0xED | 0xF0 | 0xF3 => {
                self.push(ACK);
                self.pending = Pending::KeyboardArg;
            }
            0xF4..=0xF6 => self.push(ACK),
            _ => self.push(0xFE),
        }
    }
}

#[cfg(test)]
mod tests;
