//! The configuration of a [`Vm`]: [`VmConfig`], the factories it carries, and the limit on guest memory it implies.

#[cfg(doc)]
use super::Vm;
use super::VmError;
use crate::msr::UnknownMsrPolicy;
#[cfg(doc)]
use crate::pci_host::PciHost;
use crate::pci_host::{BoxedNetBackend, PciDevices, PciExtras};
use hvworker_vmbus::probe::ProbeResponder;
use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// The lowest address of the I/O APIC page (`0xFEC0_0000`; the HPET at `0xFED0_0000` and the local APIC page at
/// `0xFEE0_0000` are above it): guest memory may not reach it.
pub const LOWEST_CHIPSET_MMIO: u64 = 0xFEC0_0000;

/// The most guest memory `config` allows: up to the 32-bit PCI window at [`crate::pci_host::MEM32_BASE`] (`0xC000_0000`)
/// when the configuration has a PCI device (one of [`PciDevices`] or one of [`PciExtras`], such as a GPU), else up to [`LOWEST_CHIPSET_MMIO`]. The boot plan alone accepts up to
/// 4 GiB, which would put RAM under those windows (the e820 map would claim memory the monitor answers as MMIO).
#[must_use]
pub fn ram_limit(config: &VmConfig) -> u64 {
    if config.pci_devices().any() || config.extras.any() {
        crate::pci_host::MEM32_BASE
    } else {
        LOWEST_CHIPSET_MMIO
    }
}

pub(super) fn check_ram(ram: u64, config: &VmConfig) -> Result<(), VmError> {
    let limit = ram_limit(config);
    if ram > limit {
        return Err(VmError::RamOverlapsMmio { ram, limit });
    }
    Ok(())
}

/// The devices a [`Vm`] is built with, beyond the always-present serial port, PIT, CMOS and `VMBus` services.
#[derive(Clone, Debug, Default)]
#[allow(clippy::struct_excessive_bools)] // independent on/off switches for independent devices, not a state machine
pub struct VmConfig {
    /// Declare a PCI host bridge and put one virtio console (modern virtio-pci, MSI-X) on it. The PCI devices
    /// (console, `net`, `balloon`) take consecutive slots from [`crate::pci_host::FIRST_DEVICE_SLOT`] in that order.
    pub console: bool,
    /// Bytes the console hands the guest as input, from the first receive buffer it supplies.
    pub console_input: Vec<u8>,
    /// Bytes the console hands the guest only after the guest has written something to it: a port nobody has opened
    /// discards its input, so a host that wants a reply read (or echoed) sends it once the guest is demonstrably there.
    pub console_reply: Vec<u8>,
    /// Put a virtio network device on the PCI host (declaring the bridge): an echo peer behind it, MAC address
    /// [`crate::pci_host::NET_MAC`]. Every frame the guest sends comes back with source and destination swapped.
    pub net: bool,
    /// Put a virtio memory balloon on the PCI host (declaring the bridge). Its target starts at zero pages.
    pub balloon: bool,
    /// A balloon target the monitor sets the moment the balloon driver reaches DRIVER_OK, so that the driver learns of
    /// it through a configuration-change interrupt after probe. Needs `balloon`.
    pub balloon_target_pages: Option<u32>,
    /// Offer the shutdown integration component (relid 3). Once its channel is negotiated the host sends one shutdown
    /// request (flags 0, reason 0) when [`Vm::request_shutdown`]'s handle is used or [`VmConfig::shutdown_after`] has passed.
    pub shutdown: bool,
    /// Send the shutdown request this long after the shutdown channel opened (or at negotiation, if later). Implies
    /// `shutdown`.
    pub shutdown_after: Option<Duration>,
    /// Offer the data-exchange (KVP) integration component (relid 4) and negotiate it. No daemon answers for the guest:
    /// see `docs/vmbus-observed.md`.
    pub kvp: bool,
    /// Send one KVP enumerate request (pool 0, index 0) once the KVP channel is negotiated, and record the answer or its
    /// absence. Implies `kvp`.
    pub kvp_probe: bool,
    /// Attach an I/O APIC (MMIO `0xFEC0_0000`), an HPET (`0xFED0_0000`) and a CMOS RTC (ports 0x70 and 0x71, replacing the
    /// stub that reads zero). The MADT then carries an I/O APIC structure (ID = the processor count, GSI base 0, no source
    /// override: the ISA interrupts are identity-mapped) and the DSDT a `PNP0B00` RTC device with IRQ 8. **No `HPET` ACPI table is built**: its layout is in the IA-PC HPET
    /// specification, which is not in the `primarysource` catalogue, so a guest does not discover the HPET (see
    /// [`crate::chipset_host`]). Off by default; with it off the ACPI bytes and every device are as before.
    pub chipset: bool,
    /// VMBus probe channels to offer, after the integration components (relids from the next free one up, in this order).
    /// Each is a channel the host accepts and records and, without a responder, never writes to
    /// (`hvworker_vmbus::probe`). Empty by default; empty, the offers and every other behaviour are as before.
    pub probe: Vec<ProbeSpec>,
    /// Receives the serial port's and the console's output as it arrives, while [`Vm::run`] is running. The report holds
    /// the same bytes afterwards and its caps are unchanged. `None` by default.
    pub follow: Option<crate::follow::FollowHandle>,
    /// Reserve the top of guest RAM as a linear framebuffer and describe it to the guest through `screen_info`
    /// (`docs/graphics-plan.md`, milestone 1); [`Vm::framebuffer`] copies what the guest drew. `None` by default: the
    /// guest has no display and the boot plan is as before.
    pub framebuffer: Option<crate::fb::FbConfig>,
    /// PCI devices beyond [`PciDevices`]: a virtio-gpu and the network device's MAC address. They count for [`ram_limit`]
    /// like any PCI device. Empty by default.
    pub extras: PciExtras,
    /// Makes the network device's backend (called once, at boot) instead of the echo peer; needs `net`. `None` by default.
    pub net_backend: Option<NetBackendFactory>,
    /// A hook the monitor calls to move frames through whatever the backend is attached to (see [`NetPump`]). `None` by
    /// default.
    pub net_pump: Option<NetPump>,
    /// What the monitor does with an MSR access its table does not cover: [`UnknownMsrPolicy::Fault`] (inject `#GP`, the
    /// default) or [`UnknownMsrPolicy::ReadZeroWriteIgnore`] (an experiment: the guest sees the MSR as present and zero).
    pub unknown_msr: UnknownMsrPolicy,
}

/// Makes the [`BoxedNetBackend`] of a [`VmConfig`] when the [`Vm`] is created: a factory rather than the backend so that
/// [`VmConfig`] stays `Clone` (every clone builds its own port).
#[derive(Clone)]
pub struct NetBackendFactory(pub(super) Arc<dyn Fn() -> BoxedNetBackend + Send + Sync>);

impl NetBackendFactory {
    /// A factory from a closure that makes a fresh backend each time.
    pub fn new(make: impl Fn() -> BoxedNetBackend + Send + Sync + 'static) -> Self {
        Self(Arc::new(make))
    }
}

impl fmt::Debug for NetBackendFactory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NetBackendFactory")
    }
}

/// The hook that drives what a network backend is attached to, from the monitor's own thread and on its existing wake
/// cadence (no thread is started for it). `hvworker-vm` cannot depend on the switch crate, so the caller closes over its own
/// `SwitchHandle` and peer and does the work in the closure: typically `handle.pump(secs, budget)`, `peer.poll(secs)`,
/// `handle.pump(secs, budget)`.
///
/// **Unit.** The closure is given *milliseconds*. The switch's ageing (300 ticks) and move hold-down (10 ticks) are tuned for
/// seconds, so a closure that passes the argument to `SwitchHandle::pump` unchanged ages a MAC out after 300 ms: convert
/// with `millis / 1000` first (`hvworker::netsim` does).
///
/// The closure gets the monitor clock in milliseconds since the [`Vm`] was created (the clock of [`Vm::boot_linux_with_clock`], monotonic). It is
/// called once per servicing pass (a wake-up with no exit, which with a hook installed happens at least every 50 ms) and once
/// per memory-access exit, never in a loop, so the work per pass is the closure's own bound. Clones share the one closure.
#[derive(Clone)]
pub struct NetPump(Arc<Mutex<PumpFn>>);

type PumpFn = Box<dyn FnMut(u64) + Send>;

impl NetPump {
    /// A pump hook from a closure.
    pub fn new(hook: impl FnMut(u64) + Send + 'static) -> Self {
        Self(Arc::new(Mutex::new(Box::new(hook))))
    }

    /// Calls the hook once with `millis`. The monitor does this; a test or another driver may too.
    pub fn call(&self, millis: u64) {
        let mut hook = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        (*hook)(millis);
    }
}

impl fmt::Debug for NetPump {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NetPump")
    }
}

/// Builds the [`ProbeResponder`] of one probe when the [`Vm`] is created. A factory rather than the responder itself so
/// that [`VmConfig`] stays `Clone`: every clone of the config builds its own responder.
#[derive(Clone)]
pub struct ProbeResponderFactory(
    pub(super) Arc<dyn Fn() -> Box<dyn ProbeResponder + Send> + Send + Sync>,
);

impl ProbeResponderFactory {
    /// A factory from a closure that makes a fresh responder each time.
    pub fn new(make: impl Fn() -> Box<dyn ProbeResponder + Send> + Send + Sync + 'static) -> Self {
        Self(Arc::new(make))
    }
}

impl fmt::Debug for ProbeResponderFactory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ProbeResponderFactory")
    }
}

/// One probe channel to offer: any class and instance GUID (mixed-endian bytes, as in `hvworker_vmbus::message::Offer`), a
/// name for the log, and optionally scripted replies.
#[derive(Clone, Debug)]
pub struct ProbeSpec {
    /// Device class GUID bytes.
    pub class: [u8; 16],
    /// Device instance GUID bytes.
    pub instance: [u8; 16],
    /// A name for the monitor's log.
    pub name: String,
    /// Makes the responder; `None` means the probe says nothing to the guest.
    pub responder: Option<ProbeResponderFactory>,
}

impl ProbeSpec {
    /// A silent probe.
    #[must_use]
    pub fn new(class: [u8; 16], instance: [u8; 16], name: &str) -> Self {
        Self {
            class,
            instance,
            name: name.to_owned(),
            responder: None,
        }
    }

    /// The same probe with a responder made by `factory`.
    #[must_use]
    pub fn with_responder(mut self, factory: ProbeResponderFactory) -> Self {
        self.responder = Some(factory);
        self
    }
}

impl VmConfig {
    /// The PCI devices this configuration asks for (the console, the network device and the balloon; the GPU is in
    /// [`VmConfig::extras`]). [`Vm::boot_linux_with_config`] builds its [`PciHost`] from this and `extras`.
    #[must_use]
    pub fn pci_devices(&self) -> PciDevices {
        PciDevices {
            console: self.console,
            console_input: self.console_input.clone(),
            console_reply: self.console_reply.clone(),
            net: self.net,
            balloon: self.balloon,
            balloon_target_pages: self.balloon_target_pages,
        }
    }
}
