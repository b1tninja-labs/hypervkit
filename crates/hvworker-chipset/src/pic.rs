//! A pair of Intel 8259A programmable interrupt controllers in the PC/AT arrangement: a master and a slave cascaded on
//! the master's input 2, the slave's output feeding it.
//!
//! Sources. None read: **the 8259A datasheet is not in the `primarysource` catalogue** (checked 2026-12-19). ACPI 6.6
//! says a system with a dual-8259 setup sets the `PCAT_COMPAT` flag of the MADT and that "the 8259 vectors must be
//! disabled (that is, masked) when enabling the ACPI APIC operation" (`uefi:acpi-6.6§5.2.12`, Table 5.20), which is the
//! only fact here with a source. Every register and protocol fact below is `(unconfirmed)`, from the author's memory.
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
mod tests {
    use super::*;

    /// The sequence Linux and firmware use: master vectors 0x20, slave 0x28, cascade on 2, 8086 mode.
    fn init(p: &mut Pic8259, master: u8, slave: u8) {
        p.io_write(MASTER_CMD, 0x11);
        p.io_write(MASTER_DATA, master);
        p.io_write(MASTER_DATA, 0x04);
        p.io_write(MASTER_DATA, 0x01);
        p.io_write(SLAVE_CMD, 0x11);
        p.io_write(SLAVE_DATA, slave);
        p.io_write(SLAVE_DATA, 0x02);
        p.io_write(SLAVE_DATA, 0x01);
        p.io_write(MASTER_DATA, 0x00);
        p.io_write(SLAVE_DATA, 0x00);
    }

    fn ready() -> Pic8259 {
        let mut p = Pic8259::new();
        init(&mut p, 0x20, 0x28);
        p
    }

    #[test]
    fn uninitialised_pair_masks_everything_and_serves_nothing() {
        let mut p = Pic8259::new();
        assert_eq!(p.io_read(MASTER_DATA), Some(0xff));
        p.raise_irq(1);
        assert!(!p.intr_pending());
        assert_eq!(p.intr_vector(), None);
    }

    #[test]
    fn icw_sequence_sets_bases_and_clears_masks() {
        let mut p = Pic8259::new();
        p.io_write(MASTER_DATA, 0xaa);
        assert_eq!(p.io_read(MASTER_DATA), Some(0xaa), "OCW1 before init");
        init(&mut p, 0x23, 0x2f);
        assert_eq!(p.vector_base(0), 0x20, "low three bits of ICW2 are ignored");
        assert_eq!(p.vector_base(1), 0x28);
        assert_eq!(p.mask(0), 0);
        assert_eq!(p.vector_base(2), 0);
    }

    #[test]
    fn a_single_chip_init_without_icw4_skips_icw3_and_icw4() {
        let mut p = Pic8259::new();
        p.io_write(MASTER_CMD, 0x12); // ICW1: single, no ICW4
        p.io_write(MASTER_DATA, 0x40);
        p.io_write(MASTER_DATA, 0xfe); // this is OCW1
        assert_eq!(p.io_read(MASTER_DATA), Some(0xfe));
        p.raise_irq(1);
        assert!(!p.intr_pending(), "IRQ 1 is masked");
        p.lower_irq(1);
        p.io_write(MASTER_DATA, 0x00);
        p.raise_irq(1);
        assert_eq!(p.intr_vector(), Some(0x41));
    }

    #[test]
    fn edge_interrupt_is_acknowledged_once_and_blocks_until_eoi() {
        let mut p = ready();
        p.raise_irq(1);
        assert!(p.intr_pending());
        assert_eq!(p.in_service(0), 0);
        assert_eq!(p.intr_vector(), Some(0x21));
        assert_eq!(p.in_service(0), 0b10);
        assert!(!p.intr_pending(), "the edge was consumed");
        p.lower_irq(1);
        p.raise_irq(1);
        assert!(!p.intr_pending(), "IRQ 1 is still in service");
        p.io_write(MASTER_CMD, 0x20);
        assert!(p.intr_pending(), "a second edge was latched meanwhile");
        assert_eq!(p.intr_vector(), Some(0x21));
    }

    #[test]
    fn priority_is_fixed_with_irq_zero_highest() {
        let mut p = ready();
        p.raise_irq(5);
        p.raise_irq(3);
        p.raise_irq(6);
        assert_eq!(p.intr_vector(), Some(0x23));
        assert_eq!(p.intr_vector(), None, "IRQ 3 blocks the lower priorities");
        p.raise_irq(0);
        assert_eq!(p.intr_vector(), Some(0x20), "a higher priority nests");
        p.io_write(MASTER_CMD, 0x20); // EOI IRQ 0
        p.io_write(MASTER_CMD, 0x20); // EOI IRQ 3
        assert_eq!(p.intr_vector(), Some(0x25));
        p.io_write(MASTER_CMD, 0x20);
        assert_eq!(p.intr_vector(), Some(0x26));
    }

    #[test]
    fn mask_register_holds_requests_back() {
        let mut p = ready();
        p.io_write(MASTER_DATA, 0b0000_1000);
        p.raise_irq(3);
        assert!(!p.intr_pending());
        assert_eq!(p.io_read(MASTER_CMD), Some(0b1000), "IRR shows it");
        p.io_write(MASTER_DATA, 0);
        assert_eq!(p.intr_vector(), Some(0x23));
    }

    #[test]
    fn ocw3_selects_irr_or_isr_for_command_port_reads() {
        let mut p = ready();
        p.raise_irq(4);
        assert_eq!(p.io_read(MASTER_CMD), Some(0x10));
        p.io_write(MASTER_CMD, 0x0b); // read ISR
        assert_eq!(p.io_read(MASTER_CMD), Some(0));
        p.intr_vector();
        assert_eq!(p.io_read(MASTER_CMD), Some(0x10));
        p.io_write(MASTER_CMD, 0x0a); // back to IRR
        assert_eq!(p.io_read(MASTER_CMD), Some(0));
        p.io_write(MASTER_CMD, 0x08); // no read-register change
        assert_eq!(p.io_read(MASTER_CMD), Some(0));
    }

    #[test]
    fn specific_eoi_clears_the_named_input_only() {
        let mut p = ready();
        p.raise_irq(5);
        p.intr_vector();
        p.raise_irq(1);
        p.intr_vector();
        assert_eq!(p.in_service(0), 0b10_0010);
        p.io_write(MASTER_CMD, 0x60 | 5);
        assert_eq!(p.in_service(0), 0b10);
        p.io_write(MASTER_CMD, 0x60 | 6);
        assert_eq!(
            p.in_service(0),
            0b10,
            "clearing a bit that is not set does nothing"
        );
        p.io_write(MASTER_CMD, 0x20);
        assert_eq!(p.in_service(0), 0);
    }

    #[test]
    fn nonspecific_eoi_clears_the_highest_priority_in_service() {
        let mut p = ready();
        p.raise_irq(6);
        p.intr_vector();
        p.raise_irq(2 + 1);
        p.intr_vector();
        assert_eq!(p.in_service(0), 0b100_1000);
        p.io_write(MASTER_CMD, 0x20);
        assert_eq!(p.in_service(0), 0b100_0000);
    }

    #[test]
    fn rotation_changes_the_priority_order() {
        let mut p = ready();
        p.raise_irq(3);
        p.intr_vector();
        p.lower_irq(3);
        p.io_write(MASTER_CMD, 0xa0); // rotate on non-specific EOI: IRQ 3 becomes the lowest
        assert_eq!(p.in_service(0), 0);
        p.raise_irq(3);
        p.raise_irq(4);
        assert_eq!(p.intr_vector(), Some(0x24), "IRQ 4 is now the highest");
        p.io_write(MASTER_CMD, 0xc0 | 7); // set priority: lowest = 7, so IRQ 0 is highest again
        p.io_write(MASTER_CMD, 0x60 | 4);
        assert_eq!(p.intr_vector(), Some(0x23));
    }

    #[test]
    fn auto_eoi_never_sets_in_service() {
        let mut p = Pic8259::new();
        p.io_write(MASTER_CMD, 0x13);
        p.io_write(MASTER_DATA, 0x20);
        p.io_write(MASTER_DATA, 0x03); // 8086 mode, auto EOI (single chip)
        p.raise_irq(4);
        assert_eq!(p.intr_vector(), Some(0x24));
        assert_eq!(p.in_service(0), 0);
        p.lower_irq(4);
        p.raise_irq(6);
        assert_eq!(p.intr_vector(), Some(0x26));
    }

    #[test]
    fn slave_interrupts_go_through_the_cascade() {
        let mut p = ready();
        p.raise_irq(12);
        assert!(p.intr_pending());
        assert_eq!(p.intr_vector(), Some(0x2c));
        assert_eq!(
            p.in_service(0),
            0b100,
            "cascade input in service on the master"
        );
        assert_eq!(p.in_service(1), 0b1_0000);
        assert!(!p.intr_pending());
        p.lower_irq(12);
        p.io_write(SLAVE_CMD, 0x20);
        p.io_write(MASTER_CMD, 0x20);
        assert_eq!(p.in_service(0) | p.in_service(1), 0);
        // A slave request does not get through while its mask bit is set.
        p.io_write(SLAVE_DATA, 0x01);
        p.raise_irq(8);
        assert!(!p.intr_pending());
        p.io_write(SLAVE_DATA, 0x00);
        assert_eq!(p.intr_vector(), Some(0x28));
    }

    #[test]
    fn master_mask_of_the_cascade_input_hides_the_slave() {
        let mut p = ready();
        p.io_write(MASTER_DATA, 0b100);
        p.raise_irq(9);
        assert!(!p.intr_pending());
    }

    #[test]
    fn a_slave_request_masked_before_the_acknowledge_drops_int() {
        let mut p = ready();
        p.raise_irq(11);
        assert!(p.intr_pending());
        p.io_write(SLAVE_DATA, 0xff); // mask it between INT and INTA
        // INT dropped, so no acknowledge cycle happens.
        assert_eq!(p.intr_vector(), None);
    }

    #[test]
    fn level_inputs_follow_the_line_after_eoi() {
        let mut p = ready();
        p.io_write(ELCR_MASTER, 0x20); // IRQ 5 level
        p.raise_irq(5);
        assert_eq!(p.intr_vector(), Some(0x25));
        p.io_write(MASTER_CMD, 0x20);
        assert!(p.intr_pending(), "the line is still high");
        assert_eq!(p.intr_vector(), Some(0x25));
        p.lower_irq(5);
        p.io_write(MASTER_CMD, 0x20);
        assert!(!p.intr_pending());
        // A pulse that ends before the acknowledge is lost for a level input.
        p.raise_irq(5);
        p.lower_irq(5);
        assert!(!p.intr_pending());
    }

    #[test]
    fn an_edge_pulse_is_remembered_after_the_line_drops() {
        let mut p = ready();
        p.raise_irq(7);
        p.lower_irq(7);
        assert!(p.intr_pending());
        assert_eq!(p.intr_vector(), Some(0x27));
    }

    #[test]
    fn elcr_ports_keep_only_programmable_bits() {
        let mut p = Pic8259::new();
        p.io_write(ELCR_MASTER, 0xff);
        p.io_write(ELCR_SLAVE, 0xff);
        assert_eq!(p.io_read(ELCR_MASTER), Some(0xf8));
        assert_eq!(p.io_read(ELCR_SLAVE), Some(0xde));
    }

    #[test]
    fn irq_two_and_out_of_range_lines_are_ignored() {
        let mut p = ready();
        p.raise_irq(2);
        p.raise_irq(16);
        p.raise_irq(255);
        assert!(!p.intr_pending());
        p.lower_irq(2);
        p.lower_irq(200);
    }

    #[test]
    fn foreign_ports_are_not_claimed() {
        let mut p = Pic8259::new();
        assert!(!p.io_write(0x22, 1));
        assert_eq!(p.io_read(0x22), None);
        assert!(Pic8259::claims(0x4d0) && Pic8259::claims(0xa1) && !Pic8259::claims(0x60));
    }

    #[test]
    fn reinitialisation_clears_pending_state() {
        let mut p = ready();
        p.raise_irq(1);
        p.intr_vector();
        assert_eq!(p.in_service(0), 0b10);
        init(&mut p, 0x30, 0x38);
        assert_eq!(p.in_service(0), 0);
        assert_eq!(p.vector_base(0), 0x30);
        assert!(!p.intr_pending());
    }
}
