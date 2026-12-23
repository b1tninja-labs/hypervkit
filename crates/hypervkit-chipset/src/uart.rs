//! A 16550 UART with a receive path: the model `hurd.serial.rx` asks for. `hypervkit-monitor::devices::Uart16550` is
//! transmit-only (the transmitter is always empty and it never interrupts); this one adds the receiver, the interrupt
//! identification logic and the IRQ 4 line, with nothing unbounded.
//!
//! Sources. None read: **no 16550 or 8250 datasheet is in the `primarysource` catalogue** (`primarysource_collections`,
//! 2026-12-19). Every register, bit and priority below is `(unconfirmed, from memory)`: the register offsets 0 to 7
//! from base 0x3F8, DLAB (line control bit 7) switching offsets 0 and 1 to the divisor latch, the IER bits (1 receive
//! data, 2 transmitter empty, 4 line status, 8 modem status), the IIR codes (0x01 none, 0x06 line status, 0x04 data
//! available, 0x0C character timeout, 0x02 transmitter empty, 0x00 modem status) and their priority in that order, the
//! FCR bits (0 enable, 1 clear receive, 2 clear transmit, 7:6 trigger 1/4/8/14), the LSR bits (0 data ready, 1 overrun,
//! 5 THR empty, 6 transmitter empty) and OUT2 (MCR bit 3) gating the interrupt line on a PC.
//!
//! Input path. The host calls [`Uart16550Rx::push_input`]. Bytes wait in a host-side queue of at most
//! [`Uart16550Rx::INPUT_CAP`] bytes; a byte that does not fit is dropped, counted in
//! [`Uart16550Rx::input_dropped`] and sets the overrun bit of the line status (cleared by reading it), which is the
//! same condition a real receiver reports when software is too slow. The queue feeds the receiver, which holds one
//! byte with the FIFO off and [`Uart16550Rx::FIFO_DEPTH`] with it on, so the guest sees the usual depths and the
//! queue behind them absorbs a burst up to its cap.
//!
//! Simplifications (model choices): the transmitter is infinitely fast (THR is always empty again at once, output
//! goes to a bounded buffer of [`Uart16550Rx::TX_CAP`] bytes drained by [`Uart16550Rx::take_output`], the excess
//! counted in [`Uart16550Rx::tx_dropped`]); the character timeout interrupt is raised as soon as the FIFO holds bytes
//! below the trigger level, with no four-character wait; parity, framing and break errors are never produced;
//! loopback (MCR bit 4) feeds the transmitted byte to the input queue and wires the modem outputs to the modem status
//! inputs, and the interrupt line is low in loopback.
//!
//! The line to vector path: [`Uart16550Rx::sync_irq`] raises or lowers IRQ 4 of the [`Pic8259`]; the PIC maps it to the
//! master base plus 4, 0x24 after the usual programming ([`Pic8259::vector_for_irq`]).

use std::collections::VecDeque;

use crate::pic::Pic8259;

const IER_RX: u8 = 0x01;
const IER_THRE: u8 = 0x02;
const IER_LINE: u8 = 0x04;
const LSR_DR: u8 = 0x01;
const LSR_OE: u8 = 0x02;
const MCR_OUT2: u8 = 0x08;
const MCR_LOOP: u8 = 0x10;

/// A 16550-style UART at the COM1 ports with a receive queue.
#[derive(Debug, Clone)]
pub struct Uart16550Rx {
    ier: u8,
    lcr: u8,
    mcr: u8,
    scr: u8,
    divisor: u16,
    fifo_enabled: bool,
    trigger: usize,
    /// The receiver: holding register or FIFO.
    rx: VecDeque<u8>,
    /// The host-side queue behind it.
    input: VecDeque<u8>,
    tx: Vec<u8>,
    overrun: bool,
    thre_pending: bool,
    input_accepted: u64,
    input_dropped: u64,
    overruns: u64,
    tx_total: u64,
    tx_dropped: u64,
    bad_accesses: u64,
}

impl Default for Uart16550Rx {
    fn default() -> Self {
        Self::new()
    }
}

impl Uart16550Rx {
    /// First port (COM1).
    pub const BASE: u16 = 0x3f8;
    /// The PIC line the UART drives.
    pub const IRQ: u8 = 4;
    /// Most bytes waiting in the host-side input queue.
    pub const INPUT_CAP: usize = 4096;
    /// Depth of the receive FIFO when enabled.
    pub const FIFO_DEPTH: usize = 16;
    /// Most transmitted bytes held until [`take_output`](Uart16550Rx::take_output).
    pub const TX_CAP: usize = 64 * 1024;

    /// A UART in its reset state: interrupts off, FIFO off, empty.
    #[must_use]
    pub fn new() -> Self {
        Self {
            ier: 0,
            lcr: 0x03,
            mcr: 0,
            scr: 0,
            divisor: 1,
            fifo_enabled: false,
            trigger: 1,
            rx: VecDeque::new(),
            input: VecDeque::new(),
            tx: Vec::new(),
            overrun: false,
            thre_pending: false,
            input_accepted: 0,
            input_dropped: 0,
            overruns: 0,
            tx_total: 0,
            tx_dropped: 0,
            bad_accesses: 0,
        }
    }

    /// Whether `port` is one of the eight registers.
    #[must_use]
    pub fn claims(port: u16) -> bool {
        (Self::BASE..Self::BASE + 8).contains(&port)
    }

    fn depth(&self) -> usize {
        if self.fifo_enabled {
            Self::FIFO_DEPTH
        } else {
            1
        }
    }

    fn dlab(&self) -> bool {
        self.lcr & 0x80 != 0
    }

    fn refill(&mut self) {
        while self.rx.len() < self.depth() {
            match self.input.pop_front() {
                Some(b) => self.rx.push_back(b),
                None => break,
            }
        }
    }

    /// Offers one byte from the host. `true` when it was queued, `false` when the queue was full (the byte is dropped,
    /// counted, and the overrun bit set).
    pub fn push_input(&mut self, byte: u8) -> bool {
        if self.input.len() >= Self::INPUT_CAP {
            self.input_dropped = self.input_dropped.saturating_add(1);
            self.overruns = self.overruns.saturating_add(1);
            self.overrun = true;
            return false;
        }
        self.input.push_back(byte);
        self.input_accepted = self.input_accepted.saturating_add(1);
        self.refill();
        true
    }

    /// Offers a slice; returns how many bytes were queued (the rest were dropped and counted).
    pub fn push_input_slice(&mut self, bytes: &[u8]) -> usize {
        bytes.iter().filter(|&&b| self.push_input(b)).count()
    }

    /// Bytes waiting in the host-side queue (not yet in the receiver).
    #[must_use]
    pub fn queued_input(&self) -> usize {
        self.input.len()
    }

    /// Bytes in the receiver (what the guest can read now).
    #[must_use]
    pub fn receiver_len(&self) -> usize {
        self.rx.len()
    }

    /// Bytes accepted into the queue so far.
    #[must_use]
    pub fn input_accepted(&self) -> u64 {
        self.input_accepted
    }

    /// Bytes dropped because the queue was full.
    #[must_use]
    pub fn input_dropped(&self) -> u64 {
        self.input_dropped
    }

    /// Overrun events (one per dropped byte).
    #[must_use]
    pub fn overruns(&self) -> u64 {
        self.overruns
    }

    /// Transmitted bytes in total, kept or not.
    #[must_use]
    pub fn tx_total(&self) -> u64 {
        self.tx_total
    }

    /// Transmitted bytes dropped because the output buffer was full.
    #[must_use]
    pub fn tx_dropped(&self) -> u64 {
        self.tx_dropped
    }

    /// Accesses outside the eight registers.
    #[must_use]
    pub fn bad_accesses(&self) -> u64 {
        self.bad_accesses
    }

    /// Takes the transmitted bytes held so far.
    pub fn take_output(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.tx)
    }

    fn line_status_pending(&self) -> bool {
        self.overrun
    }

    fn rx_available(&self) -> bool {
        if self.fifo_enabled {
            self.rx.len() >= self.trigger
        } else {
            !self.rx.is_empty()
        }
    }

    fn timeout_pending(&self) -> bool {
        self.fifo_enabled && !self.rx.is_empty() && self.rx.len() < self.trigger
    }

    /// The IIR code of the highest priority pending, enabled interrupt, or 0x01 for none.
    fn iir_code(&self) -> u8 {
        if self.ier & IER_LINE != 0 && self.line_status_pending() {
            0x06
        } else if self.ier & IER_RX != 0 && self.rx_available() {
            0x04
        } else if self.ier & IER_RX != 0 && self.timeout_pending() {
            0x0c
        } else if self.ier & IER_THRE != 0 && self.thre_pending {
            0x02
        } else {
            0x01
        }
    }

    /// The level of the interrupt line to the PIC: an enabled interrupt pending and OUT2 set (and not in loopback).
    #[must_use]
    pub fn irq_level(&self) -> bool {
        self.mcr & MCR_OUT2 != 0 && self.mcr & MCR_LOOP == 0 && self.iir_code() != 0x01
    }

    /// Drives IRQ 4 of `pic` to [`irq_level`](Uart16550Rx::irq_level).
    pub fn sync_irq(&self, pic: &mut Pic8259) {
        if self.irq_level() {
            pic.raise_irq(Self::IRQ);
        } else {
            pic.lower_irq(Self::IRQ);
        }
    }

    fn msr(&self) -> u8 {
        if self.mcr & MCR_LOOP == 0 {
            return 0;
        }
        // Loopback: CTS=RTS, DSR=DTR, RI=OUT1, DCD=OUT2.
        let m = self.mcr;
        (u8::from(m & 0x02 != 0) << 4)
            | (u8::from(m & 0x01 != 0) << 5)
            | (u8::from(m & 0x04 != 0) << 6)
            | (u8::from(m & 0x08 != 0) << 7)
    }

    /// An `OUT` to `port`; `false` (and counted) when the port is outside the eight registers.
    pub fn io_write(&mut self, port: u16, value: u8) -> bool {
        if !Self::claims(port) {
            self.bad_accesses = self.bad_accesses.saturating_add(1);
            return false;
        }
        match (port - Self::BASE, self.dlab()) {
            (0, true) => self.divisor = self.divisor & 0xff00 | u16::from(value),
            (1, true) => self.divisor = self.divisor & 0x00ff | u16::from(value) << 8,
            (0, false) => self.transmit(value),
            (1, false) => {
                let was = self.ier;
                self.ier = value & 0x0f;
                // Enabling the transmitter-empty interrupt while THR is empty raises it.
                if was & IER_THRE == 0 && self.ier & IER_THRE != 0 {
                    self.thre_pending = true;
                }
            }
            (2, _) => self.write_fcr(value),
            (3, _) => self.lcr = value,
            (4, _) => self.mcr = value & 0x1f,
            (7, _) => self.scr = value,
            _ => {} // LSR and MSR are read-only
        }
        true
    }

    fn transmit(&mut self, byte: u8) {
        self.thre_pending = true;
        if self.mcr & MCR_LOOP != 0 {
            self.push_input(byte);
            return;
        }
        self.tx_total = self.tx_total.saturating_add(1);
        if self.tx.len() < Self::TX_CAP {
            self.tx.push(byte);
        } else {
            self.tx_dropped = self.tx_dropped.saturating_add(1);
        }
    }

    fn write_fcr(&mut self, v: u8) {
        let enable = v & 1 != 0;
        if enable != self.fifo_enabled {
            // Changing the FIFO enable bit clears both FIFOs; the host queue is not the chip's and is kept.
            self.rx.clear();
            self.fifo_enabled = enable;
        }
        if enable {
            if v & 2 != 0 {
                self.rx.clear();
            }
            self.trigger = [1, 4, 8, 14][usize::from(v >> 6)];
        } else {
            self.trigger = 1;
        }
        self.refill();
    }

    /// An `IN` from `port`; `None` (and counted) when the port is outside the eight registers. Reading changes state
    /// (the receiver, IIR's transmitter-empty source, the overrun bit), so it takes `&mut self`.
    pub fn io_read(&mut self, port: u16) -> Option<u8> {
        if !Self::claims(port) {
            self.bad_accesses = self.bad_accesses.saturating_add(1);
            return None;
        }
        Some(match (port - Self::BASE, self.dlab()) {
            (0, true) => self.divisor as u8,
            (1, true) => (self.divisor >> 8) as u8,
            (0, false) => {
                let b = self.rx.pop_front().unwrap_or(0);
                self.refill();
                b
            }
            (1, false) => self.ier,
            (2, _) => {
                let code = self.iir_code();
                if code == 0x02 {
                    self.thre_pending = false;
                }
                code | if self.fifo_enabled { 0xc0 } else { 0 }
            }
            (3, _) => self.lcr,
            (4, _) => self.mcr,
            (5, _) => {
                let mut lsr = 0x60;
                if !self.rx.is_empty() {
                    lsr |= LSR_DR;
                }
                if self.overrun {
                    lsr |= LSR_OE;
                    self.overrun = false;
                }
                lsr
            }
            (6, _) => self.msr(),
            _ => self.scr,
        })
    }
}

#[cfg(test)]
mod tests;
