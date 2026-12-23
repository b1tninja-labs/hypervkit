//! An Intel 82093AA-style I/O APIC: 24 inputs, an indirect register window and a redirection table.
//!
//! Sources. The ACPI 6.6 I/O APIC structure (type 1, length 12: ID, 32-bit address, Global System Interrupt Base) and the
//! Interrupt Source Override structure (type 2, with the MPS INTI polarity and trigger flags) were read through
//! `uefi_read` as `uefi:acpi-6.6§5.2.12.3` and `uefi:acpi-6.6§5.2.12.5`. **Every register fact below is unconfirmed**: the
//! Intel 82093AA datasheet is not in the `primarysource` catalogue (checked 2026-12-19, `primarysource_collections`,
//! `info_search`, `uefi_search`). Items marked `(unconfirmed)` come from the author's memory of that datasheet and of
//! common guest behaviour.
//!
//! Register map (unconfirmed): `IOREGSEL` at byte 0x00 (index in the low 8 bits), `IOWIN` at 0x10 (32-bit), an optional
//! `EOI` register at 0x40 (version 0x20 parts). Indirect registers: 0x00 ID (bits 27:24), 0x01 VER (bits 7:0 version,
//! 23:16 highest redirection entry index), 0x02 ARB (bits 27:24), 0x10 + 2n low and 0x11 + 2n high dword of entry n.
//!
//! Redirection entry (unconfirmed): bits 7:0 vector, 10:8 delivery mode, 11 destination mode, 12 delivery status
//! (read-only, always 0 here: delivery is immediate), 13 polarity, 14 remote IRR (read-only), 15 trigger mode
//! (1 = level), 16 mask, 63:56 destination.

/// Number of interrupt inputs (redirection entries).
pub const PINS: usize = 24;
/// Conventional MMIO base (unconfirmed; the MADT structure carries the real one).
pub const MMIO_BASE: u64 = 0xFEC0_0000;
/// Size of the window this model decodes, in bytes.
pub const MMIO_SIZE: u64 = 0x100;
/// `IOREGSEL` offset.
pub const IOREGSEL: u64 = 0x00;
/// `IOWIN` offset.
pub const IOWIN: u64 = 0x10;
/// `EOI` register offset (version 0x20 and later, unconfirmed).
pub const EOI_REG: u64 = 0x40;
/// Version reported in register 0x01 (unconfirmed: 0x11 for the 82093AA, 0x20 for later parts with an EOI register).
pub const VERSION: u32 = 0x20;

const LO_WRITABLE: u64 = 0x1_AFFF;
const BIT_DELIVERY_STATUS: u64 = 1 << 12;
const BIT_REMOTE_IRR: u64 = 1 << 14;
const BIT_LEVEL: u64 = 1 << 15;
const BIT_MASK: u64 = 1 << 16;
const RESET_ENTRY: u64 = BIT_MASK;

/// Destination mode (bit 11).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DestMode {
    /// The destination field is an APIC id.
    Physical,
    /// The destination field is a logical destination.
    Logical,
}

/// Trigger mode (bit 15).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Trigger {
    /// Edge sensitive.
    Edge,
    /// Level sensitive.
    Level,
}

/// Delivery mode (bits 10:8).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeliveryMode {
    /// 000.
    Fixed,
    /// 001.
    LowestPriority,
    /// 010.
    Smi,
    /// 100.
    Nmi,
    /// 101.
    Init,
    /// 111: an 8259-style interrupt acknowledge.
    ExtInt,
    /// 011 and 110: reserved encodings, carried as written.
    Reserved(u8),
}

impl DeliveryMode {
    fn decode(bits: u8) -> Self {
        match bits & 7 {
            0 => Self::Fixed,
            1 => Self::LowestPriority,
            2 => Self::Smi,
            4 => Self::Nmi,
            5 => Self::Init,
            7 => Self::ExtInt,
            other => Self::Reserved(other),
        }
    }
}

/// One interrupt message the I/O APIC sends to the local APICs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Delivery {
    /// The input pin that caused it.
    pub pin: u8,
    /// Vector, from the entry.
    pub vector: u8,
    /// Destination field (bits 63:56).
    pub dest: u8,
    /// Destination mode.
    pub dest_mode: DestMode,
    /// Delivery mode.
    pub delivery_mode: DeliveryMode,
    /// Trigger mode.
    pub trigger: Trigger,
}

/// The I/O APIC.
#[derive(Debug, Clone)]
pub struct IoApic {
    id: u8,
    regsel: u8,
    redir: [u64; PINS],
    /// Logical input level (true = the source device is requesting service).
    line: u32,
    /// Latched edges not yet delivered (masked at the time, or held back).
    edge_pending: u32,
}

impl Default for IoApic {
    fn default() -> Self {
        Self::new()
    }
}

impl IoApic {
    /// A reset I/O APIC: ID 0, every entry masked, every other bit zero (unconfirmed reset value).
    #[must_use]
    pub fn new() -> Self {
        Self {
            id: 0,
            regsel: 0,
            redir: [RESET_ENTRY; PINS],
            line: 0,
            edge_pending: 0,
        }
    }

    /// Whether `addr` lies inside the window when the device sits at `base`.
    #[must_use]
    pub fn claims(base: u64, addr: u64) -> bool {
        addr.checked_sub(base).is_some_and(|off| off < MMIO_SIZE)
    }

    /// The raw 64-bit redirection entry of `pin`, if it exists.
    #[must_use]
    pub fn entry(&self, pin: u8) -> Option<u64> {
        self.redir.get(usize::from(pin)).copied()
    }

    /// The logical level of input `pin`.
    #[must_use]
    pub fn line_level(&self, pin: u8) -> bool {
        pin < 32 && self.line & (1 << pin) != 0
    }

    /// Whether entry `pin` has its remote IRR bit set (a level interrupt delivered and not yet acknowledged).
    #[must_use]
    pub fn remote_irr(&self, pin: u8) -> bool {
        self.entry(pin).is_some_and(|e| e & BIT_REMOTE_IRR != 0)
    }

    /// The ID register value (bits 27:24).
    #[must_use]
    pub fn id(&self) -> u8 {
        self.id
    }

    fn decode(&self, pin: usize) -> Delivery {
        let e = self.redir[pin];
        Delivery {
            pin: pin as u8,
            vector: (e & 0xff) as u8,
            dest: (e >> 56) as u8,
            dest_mode: if e & (1 << 11) != 0 {
                DestMode::Logical
            } else {
                DestMode::Physical
            },
            delivery_mode: DeliveryMode::decode(((e >> 8) & 7) as u8),
            trigger: if e & BIT_LEVEL != 0 {
                Trigger::Level
            } else {
                Trigger::Edge
            },
        }
    }

    /// Delivers `pin` if the entry says it may go out now.
    fn try_deliver(&mut self, pin: usize) -> Option<Delivery> {
        let e = *self.redir.get(pin)?;
        if e & BIT_MASK != 0 {
            return None;
        }
        let bit = 1u32 << pin;
        if e & BIT_LEVEL != 0 {
            if self.line & bit != 0 && e & BIT_REMOTE_IRR == 0 {
                self.redir[pin] |= BIT_REMOTE_IRR;
                return Some(self.decode(pin));
            }
        } else if self.edge_pending & bit != 0 {
            self.edge_pending &= !bit;
            return Some(self.decode(pin));
        }
        None
    }

    /// Raises input `pin` (the device starts requesting service). A rising edge latches an edge-triggered request; a
    /// level-triggered entry delivers while the line is high and its remote IRR is clear. `pin` of 24 or more is
    /// ignored. Polarity (bit 13) is stored but not applied: the caller passes the logical, already-decoded level.
    pub fn assert_irq(&mut self, pin: u8) -> Option<Delivery> {
        let p = usize::from(pin);
        if p >= PINS {
            return None;
        }
        let bit = 1u32 << p;
        if self.line & bit == 0 && self.redir[p] & BIT_LEVEL == 0 {
            self.edge_pending |= bit;
        }
        self.line |= bit;
        self.try_deliver(p)
    }

    /// Lowers input `pin`. A level interrupt already delivered keeps its remote IRR until the end of interrupt.
    pub fn deassert_irq(&mut self, pin: u8) {
        if usize::from(pin) < PINS {
            self.line &= !(1u32 << pin);
        }
    }

    /// End of interrupt for `vector`: clears the remote IRR of every level-triggered entry holding that vector, then
    /// re-delivers the first (lowest pin) whose line is still high. Further pending entries are returned by [`poll`].
    ///
    /// [`poll`]: IoApic::poll
    pub fn eoi(&mut self, vector: u8) -> Option<Delivery> {
        for e in &mut self.redir {
            if *e & BIT_LEVEL != 0 && *e & BIT_REMOTE_IRR != 0 && (*e & 0xff) as u8 == vector {
                *e &= !BIT_REMOTE_IRR;
            }
        }
        self.poll()
    }

    /// Delivers the lowest-numbered pin that is deliverable now (a held-back edge or a high level line with a clear
    /// remote IRR). Call until it returns `None` after an [`eoi`](IoApic::eoi).
    pub fn poll(&mut self) -> Option<Delivery> {
        (0..PINS).find_map(|p| self.try_deliver(p))
    }

    /// Reads `size` bytes (1, 2 or 4) at `offset` from the window base. Unmapped offsets and bad sizes read all ones.
    #[must_use]
    pub fn mmio_read(&self, offset: u64, size: usize) -> u32 {
        if !(1..=4).contains(&size) {
            return u32::MAX;
        }
        match offset {
            o if o < IOREGSEL + 4 => {
                let shift = (o - IOREGSEL) * 8;
                let mask = if size == 4 {
                    u32::MAX
                } else {
                    (1u32 << (size * 8)) - 1
                };
                if o - IOREGSEL + size as u64 > 4 {
                    return u32::MAX;
                }
                (u32::from(self.regsel) >> shift) & mask
            }
            IOWIN if size == 4 => self.read_indirect(self.regsel),
            EOI_REG if size <= 4 => 0,
            _ => u32::MAX,
        }
    }

    /// Writes `size` bytes (1, 2 or 4) at `offset`. Returns the interrupt the write released, if any (unmasking a
    /// pending entry, switching it to level while its line is high, or the EOI register). Bad sizes and unmapped
    /// offsets are ignored.
    pub fn mmio_write(&mut self, offset: u64, size: usize, value: u32) -> Option<Delivery> {
        if !(1..=4).contains(&size) {
            return None;
        }
        match offset {
            IOREGSEL => {
                self.regsel = (value & 0xff) as u8;
                None
            }
            IOWIN if size == 4 => self.write_indirect(self.regsel, value),
            EOI_REG => self.eoi((value & 0xff) as u8),
            _ => None,
        }
    }

    fn read_indirect(&self, reg: u8) -> u32 {
        match reg {
            0x00 | 0x02 => u32::from(self.id) << 24,
            0x01 => VERSION | (((PINS - 1) as u32) << 16),
            0x10..=0x3f => {
                let n = usize::from(reg - 0x10) / 2;
                let e = self.redir[n] & !BIT_DELIVERY_STATUS;
                if reg & 1 == 0 {
                    (e & 0xffff_ffff) as u32
                } else {
                    (e >> 32) as u32
                }
            }
            _ => 0,
        }
    }

    fn write_indirect(&mut self, reg: u8, value: u32) -> Option<Delivery> {
        match reg {
            0x00 => {
                self.id = ((value >> 24) & 0x0f) as u8;
                None
            }
            0x10..=0x3f => {
                let n = usize::from(reg - 0x10) / 2;
                if reg & 1 == 0 {
                    let old = self.redir[n];
                    let mut new = (old & !LO_WRITABLE) | (u64::from(value) & LO_WRITABLE);
                    if new & BIT_LEVEL == 0 {
                        // Switching to edge clears the remote IRR (unconfirmed).
                        new &= !BIT_REMOTE_IRR;
                    }
                    if new & BIT_LEVEL != 0 || old & BIT_LEVEL != 0 {
                        // A latched edge means nothing to a level entry, and a line that was high while the entry
                        // was level never produced an edge: neither may be delivered as one after a reprogram.
                        self.edge_pending &= !(1u32 << n);
                    }
                    self.redir[n] = new;
                } else {
                    self.redir[n] =
                        (self.redir[n] & 0x00ff_ffff_ffff_ffff) | (u64::from(value >> 24) << 56);
                }
                self.try_deliver(n)
            }
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests;
