//! A pair of Intel 8259A programmable interrupt controllers in the PC/AT arrangement: a master and a slave cascaded on
//! the master's input 2, the slave's output feeding it.
//!
//! Sources. Of the 8259A datasheet (`x86platform:8259a`, Intel 231468-003) **only the interrupt sequence has been read for
//! this model** (`§interrupt-sequence`, 2026-12-25): at the processor's acknowledge (INTA) the highest priority ISR bit is
//! set and its IRR bit reset, automatic EOI resets the ISR bit at the end of the last INTA pulse, and a request gone by
//! then gives input 7. ACPI 6.6
//! says a system with a dual-8259 setup sets the `PCAT_COMPAT` flag of the MADT and that "the 8259 vectors must be
//! disabled (that is, masked) when enabling the ACPI APIC operation" (`uefi:acpi-6.6§5.2.12`, Table 5.20), which is the
//! other fact here with a source. Every other register and protocol fact below is `(unconfirmed)`, from the author's memory.
//!
//! Ports (unconfirmed): master command/data 0x20/0x21, slave 0xA0/0xA1, edge/level control registers 0x4D0/0x4D1.
//! Command port: bit 4 set = ICW1; otherwise bit 3 set = OCW3; otherwise OCW2. Data port: ICW2 (vector base, low three
//! bits ignored), ICW3, ICW4 in turn after an ICW1, otherwise OCW1 (the mask).
//!
//! Not modelled: poll mode, special mask mode, special fully nested mode, buffered mode, the 8080/85 mode. They are
//! accepted and have no effect.

/// Master command port.
pub const MASTER_CMD: u16 = 0x20;
/// Master data port.
pub const MASTER_DATA: u16 = 0x21;
/// Slave command port.
pub const SLAVE_CMD: u16 = 0xA0;
/// Slave data port.
pub const SLAVE_DATA: u16 = 0xA1;
/// Master edge/level control register.
pub const ELCR_MASTER: u16 = 0x4D0;
/// Slave edge/level control register.
pub const ELCR_SLAVE: u16 = 0x4D1;

/// Which ELCR bits software may change: IRQ 0, 1, 2, 8 and 13 are fixed edge (unconfirmed).
const ELCR_WRITABLE: [u8; 2] = [0xf8, 0xde];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InitStep {
    Ready,
    Icw2,
    Icw3,
    Icw4,
}

#[derive(Debug, Clone)]
struct Chip {
    irr_edge: u8,
    line: u8,
    isr: u8,
    imr: u8,
    elcr: u8,
    /// Inputs always treated as level (the master's cascade input).
    force_level: u8,
    vector_base: u8,
    step: InitStep,
    need_icw4: bool,
    single: bool,
    auto_eoi: bool,
    rotate_on_auto_eoi: bool,
    /// Input number with the lowest priority (the highest is the one after it).
    lowest: u8,
    read_isr: bool,
    initialized: bool,
}

impl Chip {
    fn new() -> Self {
        Self {
            irr_edge: 0,
            line: 0,
            isr: 0,
            imr: 0xff,
            elcr: 0,
            force_level: 0,
            vector_base: 0,
            step: InitStep::Ready,
            need_icw4: false,
            single: false,
            auto_eoi: false,
            rotate_on_auto_eoi: false,
            lowest: 7,
            read_isr: false,
            initialized: false,
        }
    }

    fn irr(&self) -> u8 {
        self.irr_edge | (self.line & (self.elcr | self.force_level))
    }

    fn raise(&mut self, n: u8) {
        let bit = 1u8 << n;
        if self.line & bit == 0 && (self.elcr | self.force_level) & bit == 0 {
            self.irr_edge |= bit;
        }
        self.line |= bit;
    }

    fn lower(&mut self, n: u8) {
        self.line &= !(1u8 << n);
    }

    /// The input that would be served now: the highest priority unmasked request not blocked by an in-service input of
    /// equal or higher priority.
    fn pending(&self) -> Option<u8> {
        if !self.initialized {
            return None;
        }
        let req = self.irr() & !self.imr;
        for p in 1..=8u8 {
            let i = (self.lowest + p) & 7;
            if self.isr & (1 << i) != 0 {
                return None;
            }
            if req & (1 << i) != 0 {
                return Some(i);
            }
        }
        None
    }

    /// Whether input `i` itself could be served now: requested, unmasked and not blocked by an in-service input of equal or
    /// higher priority. A higher priority request does not count against it.
    fn servable(&self, i: u8) -> bool {
        self.initialized
            && (self.irr() & !self.imr) & (1 << i) != 0
            && (1..=8u8)
                .map(|p| (self.lowest + p) & 7)
                .take_while(|&j| j != i)
                .chain([i])
                .all(|j| self.isr & (1 << j) == 0)
    }

    /// Takes the interrupt: moves it from request to in-service (or, with auto-EOI, straight through).
    fn accept(&mut self, i: u8) {
        let bit = 1u8 << i;
        self.irr_edge &= !bit;
        if self.auto_eoi {
            if self.rotate_on_auto_eoi {
                self.lowest = i;
            }
        } else {
            self.isr |= bit;
        }
    }

    fn highest_in_service(&self) -> Option<u8> {
        (1..=8u8)
            .map(|p| (self.lowest + p) & 7)
            .find(|i| self.isr & (1 << i) != 0)
    }

    fn write_command(&mut self, v: u8) {
        if v & 0x10 != 0 {
            // ICW1: edge-sense reset, mask cleared, lowest priority input 7, status read selects IRR.
            self.irr_edge = 0;
            self.isr = 0;
            self.imr = 0;
            self.lowest = 7;
            self.read_isr = false;
            self.auto_eoi = false;
            self.rotate_on_auto_eoi = false;
            self.need_icw4 = v & 1 != 0;
            self.single = v & 2 != 0;
            self.initialized = false;
            self.step = InitStep::Icw2;
        } else if v & 0x08 != 0 {
            // OCW3.
            if v & 0x02 != 0 {
                self.read_isr = v & 1 != 0;
            }
        } else {
            // OCW2.
            let level = v & 7;
            match v >> 5 {
                0b001 => {
                    if let Some(i) = self.highest_in_service() {
                        self.isr &= !(1 << i);
                    }
                }
                0b011 => self.isr &= !(1 << level),
                0b101 => {
                    if let Some(i) = self.highest_in_service() {
                        self.isr &= !(1 << i);
                        self.lowest = i;
                    }
                }
                0b111 => {
                    self.isr &= !(1 << level);
                    self.lowest = level;
                }
                0b110 => self.lowest = level,
                0b100 => self.rotate_on_auto_eoi = true,
                0b000 => self.rotate_on_auto_eoi = false,
                _ => {}
            }
        }
    }

    fn write_data(&mut self, v: u8) {
        match self.step {
            InitStep::Ready => self.imr = v,
            InitStep::Icw2 => {
                self.vector_base = v & 0xf8;
                self.step = if self.single {
                    if self.need_icw4 {
                        InitStep::Icw4
                    } else {
                        InitStep::Ready
                    }
                } else {
                    InitStep::Icw3
                };
                self.finish_if_ready();
            }
            InitStep::Icw3 => {
                self.step = if self.need_icw4 {
                    InitStep::Icw4
                } else {
                    InitStep::Ready
                };
                self.finish_if_ready();
            }
            InitStep::Icw4 => {
                self.auto_eoi = v & 2 != 0;
                self.step = InitStep::Ready;
                self.finish_if_ready();
            }
        }
    }

    fn finish_if_ready(&mut self) {
        if self.step == InitStep::Ready {
            self.initialized = true;
        }
    }

    fn read_command(&self) -> u8 {
        if self.read_isr { self.isr } else { self.irr() }
    }
}

/// The master and slave 8259A.
#[derive(Debug, Clone)]
pub struct Pic8259 {
    chips: [Chip; 2],
}

impl Default for Pic8259 {
    fn default() -> Self {
        Self::new()
    }
}

impl Pic8259 {
    /// A pair that has not been initialised: every input masked, no interrupt pending, vector bases zero.
    #[must_use]
    pub fn new() -> Self {
        let mut master = Chip::new();
        master.force_level = 0x04;
        Self {
            chips: [master, Chip::new()],
        }
    }

    /// Whether `port` belongs to the pair (including the two ELCR ports).
    #[must_use]
    pub fn claims(port: u16) -> bool {
        matches!(
            port,
            MASTER_CMD | MASTER_DATA | SLAVE_CMD | SLAVE_DATA | ELCR_MASTER | ELCR_SLAVE
        )
    }

    fn sync_cascade(&mut self) {
        let slave_int = self.chips[1].pending().is_some();
        if slave_int {
            self.chips[0].raise(2);
        } else {
            self.chips[0].lower(2);
        }
    }

    /// Raises interrupt request line `irq` (0 to 15). Line 2 is the cascade and cannot be driven from outside; other
    /// values are ignored.
    pub fn raise_irq(&mut self, irq: u8) {
        match irq {
            2 | 16.. => {}
            0..=7 => self.chips[0].raise(irq),
            _ => self.chips[1].raise(irq - 8),
        }
        self.sync_cascade();
    }

    /// Makes input `irq` level-triggered whatever the guest writes to the edge/level control registers: the request stays
    /// while the line is high, as for a PCI device (the host's choice for a card whose interrupt is a level; the guest
    /// never programs the ELCR for it). Line 2 and values from 16 are ignored.
    pub fn set_level_triggered(&mut self, irq: u8) {
        match irq {
            2 | 16.. => {}
            0..=7 => self.chips[0].force_level |= 1 << irq,
            _ => self.chips[1].force_level |= 1 << (irq - 8),
        }
    }

    /// Lowers request line `irq`. An edge already latched stays latched until acknowledged.
    pub fn lower_irq(&mut self, irq: u8) {
        match irq {
            2 | 16.. => {}
            0..=7 => self.chips[0].lower(irq),
            _ => self.chips[1].lower(irq - 8),
        }
        self.sync_cascade();
    }

    /// The state of the INT output: an interrupt is waiting for the processor.
    #[must_use]
    pub fn intr_pending(&self) -> bool {
        let slave = self.chips[1].pending().is_some();
        let mut master = self.chips[0].clone();
        if slave {
            master.raise(2);
        } else {
            master.lower(2);
        }
        master.pending().is_some()
    }

    /// The interrupt acknowledge cycle (what an ExtINT delivery asks): returns the vector of the interrupt served, or
    /// the spurious vector (input 7 of the chip concerned) if the request went away, and `None` when INT is not
    /// asserted.
    pub fn intr_vector(&mut self) -> Option<u8> {
        self.sync_cascade();
        let i = self.chips[0].pending()?;
        if i == 2 && !self.chips[0].single {
            let vec = if let Some(j) = self.chips[1].pending() {
                self.chips[1].accept(j);
                self.chips[1].vector_base + j
            } else {
                self.chips[1].vector_base + 7
            };
            self.chips[0].accept(2);
            self.sync_cascade();
            return Some(vec);
        }
        let vec = self.chips[0].vector_base + i;
        self.chips[0].accept(i);
        self.sync_cascade();
        Some(vec)
    }

    /// The interrupt acknowledge cycle, by the name a delivery path uses; the same as
    /// [`intr_vector`](Pic8259::intr_vector). It returns the vector of the highest priority unmasked pending line
    /// (moving it from IRR to ISR, or straight through with auto-EOI) and `None` when INT is not asserted. Real
    /// hardware answers an acknowledge with nothing pending with the spurious vector (input 7); this model reports
    /// `None` instead because the caller only acknowledges after seeing [`intr_pending`](Pic8259::intr_pending).
    pub fn acknowledge(&mut self) -> Option<u8> {
        self.intr_vector()
    }

    /// The line (0 to 15) the next [`acknowledge`](Pic8259::acknowledge) would serve; `None` when INT is not asserted.
    #[must_use]
    pub fn next_irq(&self) -> Option<u8> {
        let mut pair = self.clone();
        pair.sync_cascade();
        let i = pair.chips[0].pending()?;
        if i == 2 && !pair.chips[0].single {
            pair.chips[1].pending().map(|j| j + 8)
        } else {
            Some(i)
        }
    }

    /// The vector [`acknowledge_irq`](Pic8259::acknowledge_irq) would return for line `irq` (0 to 15), with nothing changed:
    /// `Some` when that line is requested, unmasked (through the cascade, for the slave's) and not blocked by an in-service
    /// input, whether or not a higher priority request has come since.
    #[must_use]
    pub fn servable_vector(&self, irq: u8) -> Option<u8> {
        let (chip, n) = match irq {
            2 | 16.. => return None,
            0..=7 => (0, irq),
            _ => (1, irq - 8),
        };
        let c = &self.chips[chip];
        (c.servable(n) && (chip == 0 || self.chips[0].servable(2)))
            .then(|| c.vector_base.wrapping_add(n))
    }

    /// The interrupt acknowledge cycle for a processor that took line `irq` before a higher priority request arrived. A host
    /// that reaches its processor late uses it to keep the order a real one would have seen. `None`, with nothing changed,
    /// when [`servable_vector`](Pic8259::servable_vector) is.
    pub fn acknowledge_irq(&mut self, irq: u8) -> Option<u8> {
        self.sync_cascade();
        let vector = self.servable_vector(irq)?;
        if irq < 8 {
            self.chips[0].accept(irq);
        } else {
            self.chips[1].accept(irq - 8);
            self.chips[0].accept(2);
        }
        self.sync_cascade();
        Some(vector)
    }

    /// The vector an acknowledge would return for line `irq` (0 to 15): the chip's ICW2 base plus the input number.
    /// `None` before that chip's initialisation completed, for line 2 (the cascade, which resolves to the slave's
    /// line) and for `irq` of 16 or more. The path of the two lines the console needs, with the usual PC/AT
    /// programming (master base 0x20, slave base 0x28): IRQ 0 (PIT channel 0) is vector 0x20 and IRQ 4 (COM1) is
    /// vector 0x24 (unconfirmed, from the datasheet recalled from memory; the sum is the model's own rule).
    #[must_use]
    pub fn vector_for_irq(&self, irq: u8) -> Option<u8> {
        let (chip, n) = match irq {
            2 | 16.. => return None,
            0..=7 => (&self.chips[0], irq),
            _ => (&self.chips[1], irq - 8),
        };
        chip.initialized.then(|| chip.vector_base.wrapping_add(n))
    }

    /// The vector base programmed into the master (`0` or `1`) or slave chip.
    #[must_use]
    pub fn vector_base(&self, chip: usize) -> u8 {
        self.chips.get(chip).map_or(0, |c| c.vector_base)
    }

    /// The in-service register of the master (`0`) or slave (`1`).
    #[must_use]
    pub fn in_service(&self, chip: usize) -> u8 {
        self.chips.get(chip).map_or(0, |c| c.isr)
    }

    /// The mask register of the master (`0`) or slave (`1`).
    #[must_use]
    pub fn mask(&self, chip: usize) -> u8 {
        self.chips.get(chip).map_or(0, |c| c.imr)
    }

    /// An `OUT` to `port`; `false` when the port is not the pair's. Writes may change what is pending: ask
    /// [`intr_pending`](Pic8259::intr_pending) afterwards.
    pub fn io_write(&mut self, port: u16, value: u8) -> bool {
        match port {
            MASTER_CMD => self.chips[0].write_command(value),
            MASTER_DATA => self.chips[0].write_data(value),
            SLAVE_CMD => self.chips[1].write_command(value),
            SLAVE_DATA => self.chips[1].write_data(value),
            ELCR_MASTER => self.chips[0].elcr = value & ELCR_WRITABLE[0],
            ELCR_SLAVE => self.chips[1].elcr = value & ELCR_WRITABLE[1],
            _ => return false,
        }
        self.sync_cascade();
        true
    }

    /// An `IN` from `port`; `None` when the port is not the pair's.
    #[must_use]
    pub fn io_read(&self, port: u16) -> Option<u8> {
        Some(match port {
            MASTER_CMD => self.chips[0].read_command(),
            MASTER_DATA => self.chips[0].imr,
            SLAVE_CMD => self.chips[1].read_command(),
            SLAVE_DATA => self.chips[1].imr,
            ELCR_MASTER => self.chips[0].elcr,
            ELCR_SLAVE => self.chips[1].elcr,
            _ => return None,
        })
    }
}

#[cfg(test)]
mod tests;
