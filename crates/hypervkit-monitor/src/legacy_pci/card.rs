//! [`LegacyPci`] with its card: the half of this module that needs `hypervkit-nic-legacy` (feature `legacy-nic`).

use super::{
    BRIDGE_DEVICE, BRIDGE_VENDOR, CARD_IRQ, CARD_SLOT, ConfigAccess, E1000_IO_BASE, E1000_MEM_BASE,
    LegacyLink, LegacyNicKind, LegacyPciCounters, MAX_CONFIG_TRACE, MAX_PUMP_FRAMES,
    MIN_CLAIMED_PORT, NE2K_IO_BASE,
};
use crate::bus::IoAccess;
use crate::pci_host::{HOST_BRIDGE_SLOT, PciHost};
use hypervkit_mem::{GuestMemory as NicMemory, VecMemory};
use hypervkit_nic_legacy::{e1000::E1000, ne2k::Ne2k};
use hypervkit_pci::{Function, PciBus, PciError, Space};

pub(super) enum Nic {
    Ne2k(Box<Ne2k>),
    E1000(Box<E1000>),
}

/// The bus and the card.
pub struct LegacyPci {
    pub(super) bus: PciBus,
    pub(super) nic: Nic,
    pub(super) counters: LegacyPciCounters,
    pub(super) link: Option<Box<dyn LegacyLink>>,
    /// A frame taken from the link that the card had no room for yet. While it waits no other is taken, so the rest
    /// stay queued at the link (whose queue is bounded).
    held: Option<Vec<u8>>,
    /// The guest's last write to the configuration address port, kept to tell which function a data access addresses.
    pub(super) cf8: u32,
    /// The first [`MAX_CONFIG_TRACE`] configuration accesses to the card's slot.
    pub(super) trace: Vec<ConfigAccess>,
}

impl LegacyPci {
    /// A bus with a host bridge at slot 0 and the card at [`CARD_SLOT`], its BARs placed and enabled.
    ///
    /// # Errors
    ///
    /// The card's PCI function does not build (not expected: the models build their own constants).
    pub fn new(kind: LegacyNicKind, mac: [u8; 6]) -> Result<Self, PciError> {
        let mut bus = PciBus::new();
        bus.add(
            HOST_BRIDGE_SLOT,
            Function::builder(BRIDGE_VENDOR, BRIDGE_DEVICE)
                .class(0x06, 0x00, 0x00)
                .build()?,
        )?;
        let (nic, function) = match kind {
            LegacyNicKind::Ne2000 => {
                let n = Ne2k::new(mac);
                let f = n.pci_function()?;
                (Nic::Ne2k(Box::new(n)), f)
            }
            LegacyNicKind::E1000 => (
                Nic::E1000(Box::new(E1000::new(mac))),
                E1000::pci_function()?,
            ),
        };
        bus.add(CARD_SLOT, function)?;
        let mut me = Self {
            bus,
            nic,
            counters: LegacyPciCounters::default(),
            link: None,
            held: None,
            cf8: 0,
            trace: Vec::new(),
        };
        me.place_bars();
        Ok(me)
    }

    /// What a BIOS would do: program the BARs, then enable I/O, memory and bus mastering, and set the interrupt line.
    fn place_bars(&mut self) {
        let dev = CARD_SLOT;
        let cfg = |bus: &mut PciBus, off: u16, size: usize, value: u32| {
            bus.config_write(0, dev, 0, off, size, value);
        };
        match self.nic {
            Nic::Ne2k(_) => cfg(&mut self.bus, 0x10, 4, u32::from(NE2K_IO_BASE) | 1),
            Nic::E1000(_) => {
                cfg(
                    &mut self.bus,
                    0x10,
                    4,
                    u32::try_from(E1000_MEM_BASE).unwrap_or(0),
                );
                cfg(&mut self.bus, 0x18, 4, u32::from(E1000_IO_BASE) | 1);
            }
        }
        cfg(&mut self.bus, 0x04, 2, 0x7);
        cfg(&mut self.bus, 0x3c, 1, u32::from(CARD_IRQ));
    }

    /// Whether `port` is one this bus answers: mechanism #1, or a port the card's I/O BAR currently decodes (the BAR is
    /// where the guest has put it now). A port below [`MIN_CLAIMED_PORT`], the legacy serial range or the configuration
    /// ports is never taken by a BAR, whatever the guest wrote.
    pub fn claims(&mut self, port: u16) -> bool {
        if PciHost::claims_port(port) {
            return true;
        }
        if self.bus.decode(Space::Io, u64::from(port), 1).is_none() {
            return false;
        }
        if port < MIN_CLAIMED_PORT || (0x3F8..=0x3FF).contains(&port) {
            self.counters.refused_claims = self.counters.refused_claims.saturating_add(1);
            return false;
        }
        true
    }

    /// The configuration register a data-port access at `port` addresses, when the latched address selects the card.
    fn card_data_register(&self, port: u16) -> Option<u16> {
        if port < 0xCFC || self.cf8 & 0x8000_0000 == 0 {
            return None;
        }
        let bus = (self.cf8 >> 16) & 0xff;
        let dev = (self.cf8 >> 11) & 0x1f;
        let function = (self.cf8 >> 8) & 0x7;
        if bus != 0 || dev != u32::from(CARD_SLOT) || function != 0 {
            return None;
        }
        Some(u16::try_from(self.cf8 & 0xfc).unwrap_or(0) + (port - 0xCFC))
    }

    fn record(&mut self, write: bool, register: u16, size: u8, value: u32) {
        if self.trace.len() < MAX_CONFIG_TRACE {
            self.trace.push(ConfigAccess {
                write,
                register,
                size,
                value,
            });
        } else {
            let c = &mut self.counters;
            c.config_trace_dropped = c.config_trace_dropped.saturating_add(1);
        }
    }

    /// The kept configuration accesses to the card's slot, oldest first.
    #[must_use]
    pub fn config_trace(&self) -> &[ConfigAccess] {
        &self.trace
    }

    /// One report line with the kept configuration accesses: `r04:2=0x0007` is a read of 2 bytes at 0x04, `w` a write.
    #[must_use]
    pub fn trace_line(&self) -> String {
        use std::fmt::Write as _;
        let mut out = String::from("legacy nic trace:");
        for a in &self.trace {
            let _ = write!(
                out,
                " {}{:02x}:{}={:#x}",
                if a.write { 'w' } else { 'r' },
                a.register,
                a.size,
                a.value
            );
        }
        let _ = write!(
            out,
            " (kept {}, not kept {})",
            self.trace.len(),
            self.counters.config_trace_dropped
        );
        out
    }

    /// One report line: what the guest did to the card. The monitor prints it only when a card is configured.
    #[must_use]
    pub fn report_line(&self) -> String {
        let c = &self.counters;
        // The card's command register as it stands (bit 0 I/O enable, bit 1 memory enable, bit 2 bus master).
        let command = self.bus.config_read(0, CARD_SLOT, 0, 4, 2) & 0xffff;
        format!(
            "legacy nic: command {command:#06x}, config reads {} writes {} (bar {} command {}) io {} mmio {} refused claims {} tx {} (dropped {}) rx {} (dropped {}) pump budget hits {} irq {}",
            c.card_config_reads,
            c.card_config_writes,
            c.card_bar_writes,
            c.card_command_writes,
            c.card_io_accesses,
            c.mmio_accesses,
            c.refused_claims,
            c.tx_frames,
            c.tx_dropped,
            c.rx_frames,
            c.rx_dropped,
            c.pump_budget_hits,
            if self.irq_asserted() {
                "asserted"
            } else {
                "low"
            },
        )
    }

    /// One report line with what the card model itself counted, so that a refused or lost frame has a named reason.
    #[must_use]
    pub fn card_line(&self) -> String {
        let held = self.counters.frames_held;
        match &self.nic {
            Nic::Ne2k(n) => format!("legacy nic card: frames held {held}, {:?}", n.counters()),
            Nic::E1000(_) => format!("legacy nic card: frames held {held}"),
        }
    }

    /// An `in`: all ones of the width for a port the bus does not decode.
    pub fn read(&mut self, port: u16, access: IoAccess) -> u32 {
        let size = usize::from(access.size);
        if PciHost::claims_port(port) {
            self.counters.config_accesses = self.counters.config_accesses.saturating_add(1);
            let reg = self.card_data_register(port);
            if reg.is_some() {
                self.counters.card_config_reads = self.counters.card_config_reads.saturating_add(1);
            }
            let value = self.bus.io_read(port, size).unwrap_or(access.mask());
            if let Some(register) = reg {
                self.record(false, register, access.size, value);
            }
            return value;
        }
        let Some(hit) = self
            .bus
            .decode(Space::Io, u64::from(port), u64::from(access.size))
        else {
            return access.mask();
        };
        self.counters.card_io_accesses = self.counters.card_io_accesses.saturating_add(1);
        let off = u32::try_from(hit.offset).unwrap_or(u32::MAX);
        match &mut self.nic {
            Nic::Ne2k(n) => n.io_read(off, size) & access.mask(),
            Nic::E1000(n) => n.io_read(u64::from(off), size) & access.mask(),
        }
    }

    /// An `out`.
    pub fn write(&mut self, port: u16, access: IoAccess, value: u32) {
        let size = usize::from(access.size);
        let value = value & access.mask();
        if PciHost::claims_port(port) {
            self.counters.config_accesses = self.counters.config_accesses.saturating_add(1);
            if port < 0xCFC {
                // The address port: merge the written bytes as the bus does.
                let lane = u32::from(port - 0xCF8);
                if lane + u32::try_from(size).unwrap_or(4) <= 4 {
                    let mask = if size >= 4 {
                        u32::MAX
                    } else {
                        (1u32 << (8 * size)) - 1
                    };
                    let m = mask << (8 * lane);
                    self.cf8 = (self.cf8 & !m) | ((value << (8 * lane)) & m);
                }
            } else if let Some(reg) = self.card_data_register(port) {
                self.record(true, reg, access.size, value);
                let c = &mut self.counters;
                c.card_config_writes = c.card_config_writes.saturating_add(1);
                match reg {
                    0x10..=0x27 => c.card_bar_writes = c.card_bar_writes.saturating_add(1),
                    0x04..=0x05 => c.card_command_writes = c.card_command_writes.saturating_add(1),
                    _ => {}
                }
            }
            self.bus.io_write(port, size, value);
            return;
        }
        let Some(hit) = self
            .bus
            .decode(Space::Io, u64::from(port), u64::from(access.size))
        else {
            return;
        };
        self.counters.card_io_accesses = self.counters.card_io_accesses.saturating_add(1);
        let off = u32::try_from(hit.offset).unwrap_or(u32::MAX);
        match &mut self.nic {
            Nic::Ne2k(n) => n.io_write(off, size, value),
            // The I/O window of the e1000 can reach a ring-kicking register; this path has no guest memory, so such a kick
            // is counted by the model as a memory fault (the register BAR, which has memory, is the driver's usual path).
            Nic::E1000(n) => n.io_write(&mut VecMemory::new(0), u64::from(off), size, value),
        }
    }

    /// A load of `size` bytes from guest-physical `gpa`: `None` when no memory BAR of the card decodes it (the NE2000 has none).
    pub fn mmio_read(&mut self, gpa: u64, size: usize) -> Option<u64> {
        if !matches!(size, 1 | 2 | 4) {
            return None;
        }
        let hit = self.bus.decode(Space::Memory, gpa, size as u64)?;
        let Nic::E1000(n) = &mut self.nic else {
            return None;
        };
        if hit.bar != 0 {
            return None;
        }
        self.counters.mmio_accesses = self.counters.mmio_accesses.saturating_add(1);
        Some(u64::from(n.mmio_read(hit.offset, size)))
    }

    /// A store of the low `size` bytes of `value`: false when no memory BAR decodes it. `mem` is what a tail-pointer write
    /// reads its descriptors from.
    pub fn mmio_write<M: NicMemory + ?Sized>(
        &mut self,
        gpa: u64,
        size: usize,
        value: u64,
        mem: &mut M,
    ) -> bool {
        if !matches!(size, 1 | 2 | 4) {
            return false;
        }
        let Some(hit) = self.bus.decode(Space::Memory, gpa, size as u64) else {
            return false;
        };
        let Nic::E1000(n) = &mut self.nic else {
            return false;
        };
        if hit.bar != 0 {
            return false;
        }
        self.counters.mmio_accesses = self.counters.mmio_accesses.saturating_add(1);
        n.mmio_write(mem, hit.offset, size, (value & 0xffff_ffff) as u32);
        true
    }

    /// Connects the card to a link; frames it transmits go there and frames the link has are given to it by [`LegacyPci::pump`].
    pub fn attach_link(&mut self, link: Box<dyn LegacyLink>) {
        self.link = Some(link);
    }

    /// Moves frames: resumes a transmit ring the model stopped (the e1000), hands up to [`MAX_PUMP_FRAMES`] transmitted frames
    /// to the link (dropping and counting them when there is none), then gives the card up to [`MAX_PUMP_FRAMES`] frames the
    /// link has. The monitor calls it before it reads [`LegacyPci::irq_asserted`].
    pub fn pump<M: NicMemory + ?Sized>(&mut self, mem: &mut M) {
        if let Nic::E1000(n) = &mut self.nic {
            n.poll_tx(mem);
        }
        let mut budget = MAX_PUMP_FRAMES;
        while budget > 0 {
            let frame = match &mut self.nic {
                Nic::Ne2k(n) => n.take_tx(),
                Nic::E1000(n) => n.take_tx(),
            };
            let Some(frame) = frame else { break };
            budget -= 1;
            let sent = self.link.as_mut().is_some_and(|l| l.send(&frame));
            if sent {
                self.counters.tx_frames = self.counters.tx_frames.saturating_add(1);
            } else {
                self.counters.tx_dropped = self.counters.tx_dropped.saturating_add(1);
            }
        }
        if budget == 0 {
            self.counters.pump_budget_hits = self.counters.pump_budget_hits.saturating_add(1);
        }
        let mut budget = MAX_PUMP_FRAMES;
        // A frame held by an earlier pass is not counted again.
        let mut was_held = self.held.is_some();
        while budget > 0 {
            let next = self
                .held
                .take()
                .or_else(|| self.link.as_mut().and_then(|l| l.take()));
            let Some(frame) = next else {
                break;
            };
            let no_room = match &mut self.nic {
                Nic::Ne2k(n) => {
                    let full = n.rx_would_overflow(frame.len());
                    if full {
                        n.rx_remind();
                    }
                    full
                }
                Nic::E1000(n) => n.rx_full(),
            };
            if no_room {
                if !was_held {
                    self.counters.frames_held = self.counters.frames_held.saturating_add(1);
                }
                self.held = Some(frame);
                break;
            }
            was_held = false;
            budget -= 1;
            let taken = match &mut self.nic {
                Nic::Ne2k(n) => n.receive(&frame),
                Nic::E1000(n) => n.receive(mem, &frame),
            };
            if taken {
                self.counters.rx_frames = self.counters.rx_frames.saturating_add(1);
            } else {
                self.counters.rx_dropped = self.counters.rx_dropped.saturating_add(1);
            }
        }
        if budget == 0 {
            self.counters.pump_budget_hits = self.counters.pump_budget_hits.saturating_add(1);
        }
    }

    /// The card's interrupt line: asserted while the model says so. The monitor gives it to `ChipsetHost::set_nic_line`.
    #[must_use]
    pub fn irq_asserted(&self) -> bool {
        match &self.nic {
            Nic::Ne2k(n) => n.irq_asserted(),
            Nic::E1000(n) => n.irq_asserted(),
        }
    }

    /// The bus counters.
    #[must_use]
    pub fn counters(&self) -> LegacyPciCounters {
        self.counters
    }

    /// The bus, for a test that reads the configuration space.
    #[must_use]
    pub fn bus(&self) -> &PciBus {
        &self.bus
    }
}
