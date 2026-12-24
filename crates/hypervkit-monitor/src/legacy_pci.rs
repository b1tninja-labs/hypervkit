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

use crate::pci_host::{FIRST_DEVICE_SLOT, MEM32_BASE};
use hypervkit_pci::PciError;
use std::sync::Arc;

/// Vendor and device id of the host bridge, as in [`crate::empty_pci`].
#[cfg(feature = "legacy-nic")]
const BRIDGE_VENDOR: u16 = 0x1B36;
#[cfg(feature = "legacy-nic")]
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

/// Makes the card's link when the [`crate::Vm`] is created: a factory rather than the link so that the configuration stays
/// `Clone`, as [`crate::assemble::NetBackendFactory`] does for the virtio device.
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

/// A network card for a legacy (Multiboot) run: [`crate::assemble::VmConfig::legacy_nic`]. `None` by default; with it set the run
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
    /// Frames taken from the link that had to wait because the card had no room.
    pub frames_held: u64,
    /// Pumps that stopped at [`MAX_PUMP_FRAMES`] in a direction with work left.
    pub pump_budget_hits: u64,
}

#[cfg(feature = "legacy-nic")]
mod card;
#[cfg(feature = "legacy-nic")]
pub use card::LegacyPci;

#[cfg(not(feature = "legacy-nic"))]
mod absent;
#[cfg(not(feature = "legacy-nic"))]
pub use absent::LegacyPci;

#[cfg(all(test, feature = "legacy-nic"))]
mod tests;
