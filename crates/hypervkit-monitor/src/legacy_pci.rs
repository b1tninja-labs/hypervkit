//! The PCI bus of a legacy (Multiboot) run that carries one network card: a host bridge at slot 0 and the card at
//! [`CARD_SLOT`], answering configuration mechanism #1 and the card's I/O BARs.
//!
//! A Multiboot guest is given no firmware, so nothing has placed the card's BARs. This type does what a BIOS would, at
//! construction: it writes each BAR, the command register (I/O, memory, bus master) and the interrupt line through the
//! bus's own configuration writes. **Inferred, not read:** that the Hurd's `pci-arbiter` and `netdde` take the BARs they
//! find and do not assign them (`docs/targets/legacy.md` 16.32). It replaces [`crate::empty_pci::EmptyPci`] on the port
//! bus ([`crate::PortBus::set_legacy_pci`]); with no card configured nothing here exists and every byte is as before.
//!
//! Port I/O (the NE2000's whole register file, and the e1000's I/O window), the e1000's memory BAR
//! ([`LegacyPci::mmio_read`], [`LegacyPci::mmio_write`], which hand the model guest memory so that a tail write can read its
//! ring), the interrupt line ([`LegacyPci::irq_asserted`], which the monitor gives to `ChipsetHost::set_nic_line`) and the
//! frame pump ([`LegacyPci::pump`], between the model and a [`LegacyLink`]) are what 16.32 steps 3 to 5 added. Nothing
//! constructs this type in a run yet (step 6).

use crate::bus::IoAccess;
use crate::pci_host::{FIRST_DEVICE_SLOT, HOST_BRIDGE_SLOT, MEM32_BASE, PciHost};
use hypervkit_nic_legacy::{GuestMemory as NicMemory, VecMemory, e1000::E1000, ne2k::Ne2k};
use hypervkit_pci::{Function, PciBus, PciError, Space};
use std::sync::Arc;

/// Vendor and device id of the host bridge, as in [`crate::empty_pci`].
const BRIDGE_VENDOR: u16 = 0x1B36;
const BRIDGE_DEVICE: u16 = 0x0008;

/// The card's slot: the first device slot, as the virtio host uses.
pub const CARD_SLOT: u8 = FIRST_DEVICE_SLOT;
/// Where the host places the NE2000's I/O BAR (0x20 bytes). The host's choice, not an observed value.
pub const NE2K_IO_BASE: u16 = 0xC000;
/// Where the host places the e1000's register BAR (128 KiB, 32-bit memory). The host's choice.
pub const E1000_MEM_BASE: u64 = MEM32_BASE;
/// Where the host places the e1000's I/O BAR (32 bytes). The host's choice.
pub const E1000_IO_BASE: u16 = 0xC100;
/// The MAC address of the card on the command line (locally administered, unicast; the net peer's ends in 2). The host's choice.
pub const CARD_MAC: [u8; 6] = [0x02, 0, 0, 0, 0, 0x01];
/// The PC interrupt line written to the card's interrupt-line register (IRQ 11). The host's choice.
pub const CARD_IRQ: u8 = 11;
/// A BAR below this port is never claimed (the legacy devices live there); the host's choice.
pub const MIN_CLAIMED_PORT: u16 = 0x100;

/// Frames moved in each direction by one [`LegacyPci::pump`]; the host's choice, not an observed value. What is left waits
/// for the next pump and is counted in [`LegacyPciCounters::pump_budget_hits`].
pub const MAX_PUMP_FRAMES: usize = 64;
/// The configuration accesses to the card's slot that are kept for the report, oldest first; later ones are counted in
/// [`LegacyPciCounters::config_trace_dropped`]. The host's choice, not an observed value.
pub const MAX_CONFIG_TRACE: usize = 64;

/// One configuration access to the card's slot, as the guest made it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConfigAccess {
    /// `true` for a write.
    pub write: bool,
    /// The byte offset in configuration space (the latched register plus the data port's byte lane).
    pub register: u16,
    /// The width in bytes.
    pub size: u8,
    /// The value read or written.
    pub value: u32,
}

/// The other end of the card: where the frames it transmits go and where the frames it receives come from (a port of the
/// in-process switch, in a run). `Send` so that the monitor stays movable between threads.
pub trait LegacyLink: Send {
    /// Hands the link one transmitted frame; false when it refuses it.
    fn send(&mut self, frame: &[u8]) -> bool;
    /// The next frame for the card, if any.
    fn take(&mut self) -> Option<Vec<u8>>;
}

/// The partition's memory block as the NIC models' guest-memory trait.
pub struct LegacyMem<'a>(pub &'a mut hypervkit_sys::GuestMemory);

impl NicMemory for LegacyMem<'_> {
    fn read(&self, gpa: u64, buf: &mut [u8]) -> bool {
        let Ok(at) = usize::try_from(gpa) else {
            return false;
        };
        match self.0.read(at, buf.len()) {
            Some(bytes) => {
                buf.copy_from_slice(&bytes);
                true
            }
            None => false,
        }
    }

    fn write(&mut self, gpa: u64, buf: &[u8]) -> bool {
        usize::try_from(gpa).is_ok_and(|at| self.0.write(at, buf))
    }
}

/// Makes the card's link when the [`crate::Vm`] is created: a factory rather than the link so that the configuration stays
/// `Clone`, as [`crate::vm::NetBackendFactory`] does for the virtio device.
#[derive(Clone)]
pub struct LegacyLinkFactory(Arc<dyn Fn() -> Box<dyn LegacyLink> + Send + Sync>);

impl LegacyLinkFactory {
    /// A factory from a closure that makes a fresh link each time.
    pub fn new(make: impl Fn() -> Box<dyn LegacyLink> + Send + Sync + 'static) -> Self {
        Self(Arc::new(make))
    }

    fn make(&self) -> Box<dyn LegacyLink> {
        (self.0)()
    }
}

impl std::fmt::Debug for LegacyLinkFactory {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("LegacyLinkFactory")
    }
}

/// A network card for a legacy (Multiboot) run: [`crate::vm::VmConfig::legacy_nic`]. `None` by default; with it set the run
/// has the PCI bus of [`LegacyPci`] and nothing else about it changes.
#[derive(Clone, Debug)]
pub struct LegacyNic {
    /// Which card.
    pub kind: LegacyNicKind,
    /// Its MAC address.
    pub mac: [u8; 6],
    /// Where its frames go; without one a transmitted frame is dropped and counted.
    pub link: Option<LegacyLinkFactory>,
}

impl LegacyNic {
    /// The PCI bus for this card, link attached.
    ///
    /// # Errors
    ///
    /// The card's PCI function does not build (not expected: the models build their own constants).
    pub fn build(&self) -> Result<LegacyPci, PciError> {
        let mut pci = LegacyPci::new(self.kind, self.mac)?;
        if let Some(link) = &self.link {
            pci.attach_link(link.make());
        }
        Ok(pci)
    }
}

/// Which card the bus carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LegacyNicKind {
    /// An NE2000-compatible PCI card (RealTek RTL-8029).
    Ne2000,
    /// An Intel 82540EM e1000.
    E1000,
}

enum Nic {
    Ne2k(Box<Ne2k>),
    E1000(Box<E1000>),
}

/// Counters of what the bus saw, all saturating.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LegacyPciCounters {
    /// Accesses to ports 0xCF8 to 0xCFF.
    pub config_accesses: u64,
    /// Accesses that reached the card's I/O BAR.
    pub card_io_accesses: u64,
    /// Accesses to a port the card's BAR covers but that the bus refuses to claim (a BAR moved onto the legacy ports or
    /// onto the configuration ports).
    pub refused_claims: u64,
    /// Accesses that reached the e1000's register BAR.
    pub mmio_accesses: u64,
    /// Configuration reads (ports 0xCFC to 0xCFF) addressed to the card's slot ([`CARD_SLOT`], function 0, bus 0).
    pub card_config_reads: u64,
    /// Configuration writes addressed to the card's slot.
    pub card_config_writes: u64,
    /// Of those writes, the ones to a BAR (registers 0x10 to 0x24): a guest moving the card.
    pub card_bar_writes: u64,
    /// Of those writes, the ones to the command register (0x04).
    pub card_command_writes: u64,
    /// Accesses to the card's slot that did not fit in the trace of [`MAX_CONFIG_TRACE`].
    pub config_trace_dropped: u64,
    /// Frames the card transmitted that went to the link.
    pub tx_frames: u64,
    /// Frames the card transmitted that had no link to go to, or that the link refused.
    pub tx_dropped: u64,
    /// Frames the link gave and the card accepted.
    pub rx_frames: u64,
    /// Frames the link gave and the card refused (filter, no buffer, ring off).
    pub rx_dropped: u64,
    /// Pumps that stopped at [`MAX_PUMP_FRAMES`] in a direction with work left.
    pub pump_budget_hits: u64,
}

/// The bus and the card.
pub struct LegacyPci {
    bus: PciBus,
    nic: Nic,
    counters: LegacyPciCounters,
    link: Option<Box<dyn LegacyLink>>,
    /// The guest's last write to the configuration address port, kept to tell which function a data access addresses.
    cf8: u32,
    /// The first [`MAX_CONFIG_TRACE`] configuration accesses to the card's slot.
    trace: Vec<ConfigAccess>,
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
        while budget > 0 {
            let Some(frame) = self.link.as_mut().and_then(|l| l.take()) else {
                break;
            };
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

#[cfg(test)]
mod tests;
