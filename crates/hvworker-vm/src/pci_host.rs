//! The PCI host the monitor drives: a [`PciBus`] with a list of virtio devices on it (a console, a network device, a
//! balloon, in that order, at consecutive slots from [`FIRST_DEVICE_SLOT`]), the port I/O of configuration mechanism #1,
//! the BAR memory accesses and the MSI-X messages the devices ask for. Plain data and logic, no partition: the unit tests
//! drive it the way the monitor does.
//!
//! The windows the guest may place BARs in are the constants below; [`PciHost::bridge`] is the ACPI description of them.
//! The guest (not this host) assigns each device's BAR a slice of the mem64 window, 0x8000 bytes each, and
//! [`PciBus::decode`] routes an access to the device whose BAR holds it. RAM is at guest-physical 0 and the runner's usual
//! 256 MiB ends far below [`MEM32_BASE`], and `MEM64_BASE` is above any RAM this runner allocates (the memory is one block
//! starting at 0 and sized by the caller), so neither window overlaps RAM or the I/O APIC / local APIC pages
//! (`0xFEC0_0000`, `0xFEE0_0000`).

use crate::bus::{IoAccess, merge_read};
use hvworker_boot::acpi::{PciBridge, PciWindows};
use hvworker_pci::{
    BarHandler, BarHit, CONFIG_ADDRESS_PORT, CONFIG_DATA_PORT, Function, MsixMessage, PciBus,
    PciError, Space,
};
use hvworker_virtio::balloon::BalloonDevice;
use hvworker_virtio::console::ConsoleDevice;
use hvworker_virtio::gpu::{GpuDevice, GpuError};
use hvworker_virtio::mmio::{MmioEvent, status};
use hvworker_virtio::net::{EchoBackend, NetBackend, NetDevice};
use hvworker_virtio::pci::PciSetupError;
use hvworker_virtio::{GuestMemory, VirtioPciDevice};
use std::fmt;

/// The slot of the host bridge function on bus 0 (class 0x0600, "host bridge").
pub const HOST_BRIDGE_SLOT: u8 = 0;
/// Vendor id of the host bridge function: 0x1B36 (Red Hat, Inc.), unconfirmed from the author's memory.
const HOST_BRIDGE_VENDOR: u16 = 0x1B36;
/// Device id of the host bridge function: 0x0008 (the QEMU PCIe host bridge), unconfirmed from memory.
const HOST_BRIDGE_DEVICE: u16 = 0x0008;
/// The slot of the first virtio device on bus 0; the next ones take the slots after it.
pub const FIRST_DEVICE_SLOT: u8 = 3;
/// The slot of the console function on bus 0 when the host has one (it is always the first device).
pub const CONSOLE_SLOT: u8 = FIRST_DEVICE_SLOT;
/// The MAC address of the network device: locally administered (bit 1 of the first octet), unicast.
pub const NET_MAC: [u8; 6] = [0x02, 0, 0, 0, 0, 0x01];
/// Base of the 32-bit window the guest may place BARs in (outside RAM, below the APIC pages).
pub const MEM32_BASE: u64 = 0xC000_0000;
/// Length of the 32-bit window: 256 MiB, ending at `0xD000_0000`.
pub const MEM32_LEN: u64 = 0x1000_0000;
/// Base of the 64-bit window: 256 GiB.
pub const MEM64_BASE: u64 = 0x40_0000_0000;
/// Length of the 64-bit window: 64 GiB.
pub const MEM64_LEN: u64 = 0x10_0000_0000;
/// Largest queue the devices offer.
const QUEUE_SIZE_MAX: u16 = 256;
/// Most lines kept in the PCI log.
const LOG_LIMIT: usize = 200;

/// Which devices the PCI host carries and what they start with.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PciDevices {
    /// A virtio console.
    pub console: bool,
    /// Bytes the console hands the guest as input from the first receive buffer.
    pub console_input: Vec<u8>,
    /// Bytes the console hands the guest only after the guest has written something to it.
    pub console_reply: Vec<u8>,
    /// A virtio network device with an [`EchoBackend`] and the MAC address [`NET_MAC`].
    pub net: bool,
    /// A virtio memory balloon.
    pub balloon: bool,
    /// A balloon target set the moment the balloon driver reaches DRIVER_OK (a configuration change after probe).
    pub balloon_target_pages: Option<u32>,
}

impl PciDevices {
    /// Whether any device is asked for.
    #[must_use]
    pub fn any(&self) -> bool {
        self.console || self.net || self.balloon
    }
}

/// The smallest display width or height the GPU model accepts (`hvworker_virtio::gpu::MIN_DISPLAY_DIMENSION`).
pub const GPU_MIN_DIMENSION: u32 = hvworker_virtio::gpu::MIN_DISPLAY_DIMENSION;
/// The largest display width the GPU model accepts.
pub const GPU_MAX_WIDTH: u32 = hvworker_virtio::gpu::MAX_WIDTH;
/// The largest display height the GPU model accepts.
pub const GPU_MAX_HEIGHT: u32 = hvworker_virtio::gpu::MAX_HEIGHT;

/// The preferred display mode of a virtio-gpu device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GpuConfig {
    /// Width in pixels (the model accepts 64 to 1920).
    pub width: u32,
    /// Height in pixels (the model accepts 64 to 1200).
    pub height: u32,
}

/// Devices and options added after [`PciDevices`], in a second struct so that the existing struct literal of
/// [`PciDevices`] elsewhere keeps compiling. [`PciHost::with_extras`] takes both. A caller that sizes guest RAM must
/// treat [`PciExtras::any`] like [`PciDevices::any`]: a GPU is a PCI device, and RAM may not reach [`MEM32_BASE`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PciExtras {
    /// A virtio-gpu (2D) device, after the other devices in slot order.
    pub gpu: Option<GpuConfig>,
    /// The MAC address of the network device; `None` is [`NET_MAC`]. Two hosts on one switch need different ones.
    pub net_mac: Option<[u8; 6]>,
}

impl PciExtras {
    /// Whether any device is asked for.
    #[must_use]
    pub fn any(&self) -> bool {
        self.gpu.is_some()
    }
}

/// A network backend the caller supplies (for example `hvworker_netport::SwitchBackend`). `Send` so that the host stays
/// movable between threads.
pub type BoxedNetBackend = Box<dyn NetBackend + Send>;

/// The network device's peer: the built-in echo, or a backend the caller supplied.
enum HostNetBackend {
    Echo(Box<EchoBackend>),
    External(BoxedNetBackend),
}

impl NetBackend for HostNetBackend {
    fn transmit(&mut self, frame: &[u8]) {
        match self {
            Self::Echo(b) => b.transmit(frame),
            Self::External(b) => b.transmit(frame),
        }
    }

    fn poll_receive(&mut self) -> Option<Vec<u8>> {
        match self {
            Self::Echo(b) => b.poll_receive(),
            Self::External(b) => b.poll_receive(),
        }
    }

    fn reset(&mut self) {
        match self {
            Self::Echo(b) => b.reset(),
            Self::External(b) => b.reset(),
        }
    }

    fn dropped_tx(&self) -> u64 {
        match self {
            Self::Echo(b) => b.dropped_tx(),
            Self::External(b) => b.dropped_tx(),
        }
    }
}

/// Why the PCI host could not be built.
#[derive(Debug)]
pub enum PciHostError {
    /// A device could not be put behind the transport.
    Setup(PciSetupError),
    /// The function could not be put on the bus.
    Bus(PciError),
    /// The GPU model refused its configuration.
    Gpu(GpuError),
    /// A network backend was supplied but [`PciDevices::net`] is false.
    BackendWithoutNet,
}

impl fmt::Display for PciHostError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Setup(e) => write!(f, "virtio device: {e}"),
            Self::Bus(e) => write!(f, "pci bus: {e}"),
            Self::Gpu(e) => write!(f, "virtio-gpu: {e}"),
            Self::BackendWithoutNet => {
                f.write_str("a network backend was given without a network device")
            }
        }
    }
}

impl std::error::Error for PciHostError {}

/// Adapts the partition's memory block to the virtio crate's memory trait.
pub struct VirtioMem<'a>(pub &'a mut hvworker_sys::GuestMemory);

impl GuestMemory for VirtioMem<'_> {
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

type Net = NetDevice<HostNetBackend>;

/// How many times one [`PciHost::pump`] serves a device whose queues stopped at their work budget with work
/// left. The host's choice: it bounds what one pump costs however full the guest keeps its rings.
pub const MAX_PUMP_ROUNDS: usize = 4;

/// One of the devices behind the transport.
enum Kind {
    Console(VirtioPciDevice<ConsoleDevice>),
    Net(VirtioPciDevice<Net>),
    Balloon(VirtioPciDevice<BalloonDevice>),
    Gpu(Box<VirtioPciDevice<GpuDevice>>),
}

/// Applies the same expression to whichever device `$kind` holds.
macro_rules! each {
    ($kind:expr, $d:ident => $e:expr) => {
        match $kind {
            Kind::Console($d) => $e,
            Kind::Net($d) => $e,
            Kind::Balloon($d) => $e,
            Kind::Gpu($d) => $e,
        }
    };
}

/// A device and what the host has seen it do.
struct Device {
    slot: u8,
    name: &'static str,
    kind: Kind,
    driver_ok_seen: bool,
    /// Accepted queue notifications, by queue index.
    notifies: Vec<u64>,
    /// MSI-X messages injected for this device.
    delivered: u32,
    /// For a GPU: the device's reset count when `gpu_flush_base` was taken (see [`PciHost::gpu_flushed_frame`]).
    gpu_resets_seen: u64,
    /// For a GPU: its flush count at its last reset. A frame is "flushed" only by a flush after that, because a reset
    /// clears the scanout and the counters do not restart.
    gpu_flush_base: u64,
}

impl Device {
    fn new(slot: u8, name: &'static str, kind: Kind) -> Result<(Self, Function), PciHostError> {
        let function = each!(&kind, d => d.function()).map_err(PciHostError::Setup)?;
        let queues = each!(&kind, d => d.vector_count()) - 1;
        Ok((
            Self {
                slot,
                name,
                kind,
                driver_ok_seen: false,
                notifies: vec![0; queues],
                delivered: 0,
                gpu_resets_seen: 0,
                gpu_flush_base: 0,
            },
            function,
        ))
    }

    fn status(&self) -> u32 {
        each!(&self.kind, d => d.mmio().status())
    }

    fn bar_read(&mut self, offset: u64, size: usize) -> u64 {
        each!(&mut self.kind, d => d.bar_read(offset, size))
    }

    fn bar_write(
        &mut self,
        offset: u64,
        size: usize,
        value: u64,
        mem: &mut dyn GuestMemory,
    ) -> MmioEvent {
        let event = each!(&mut self.kind, d => d.bar_write(offset, size, value, mem));
        if let MmioEvent::QueueNotify(q) = event {
            if let Some(count) = self.notifies.get_mut(usize::from(q)) {
                *count += 1;
            }
        }
        event
    }

    /// Serves every queue, and again (up to [`MAX_PUMP_ROUNDS`] times in all) while a queue stopped at its
    /// per-call work budget with work waiting. What is still left after that waits for the next pump.
    fn pump(&mut self, mem: &mut dyn GuestMemory) {
        for _ in 0..MAX_PUMP_ROUNDS {
            each!(&mut self.kind, d => d.pump(mem));
            if !each!(&self.kind, d => d.more_work()) {
                break;
            }
        }
    }

    fn take_interrupts(&mut self, function: &mut Function) -> hvworker_virtio::pci::Interrupts {
        each!(&mut self.kind, d => d.take_interrupts(function))
    }
}

struct Handler<'a, 'm> {
    slots: &'a mut [Device],
    mem: &'a mut VirtioMem<'m>,
}

impl BarHandler for Handler<'_, '_> {
    fn read(&mut self, hit: BarHit, data: &mut [u8]) {
        let Some(slot) = self.slots.iter_mut().find(|s| s.slot == hit.device) else {
            data.fill(0);
            return;
        };
        let value = slot.bar_read(hit.offset, data.len());
        data.copy_from_slice(&value.to_le_bytes()[..data.len()]);
    }

    fn write(&mut self, hit: BarHit, data: &[u8]) {
        let Some(slot) = self.slots.iter_mut().find(|s| s.slot == hit.device) else {
            return;
        };
        let mut bytes = [0u8; 8];
        let n = data.len().min(8);
        bytes[..n].copy_from_slice(&data[..n]);
        slot.bar_write(hit.offset, n, u64::from_le_bytes(bytes), self.mem);
    }
}

/// What the host saw one device do.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PciDeviceReport {
    /// "console", "net", "balloon" or "gpu".
    pub name: &'static str,
    /// The slot on bus 0.
    pub slot: u8,
    /// The device status register as the driver left it.
    pub status: u32,
    /// Whether the driver set DRIVER_OK at any time.
    pub driver_ok_seen: bool,
    /// Accepted queue notifications, by queue index (a notification is accepted only after DRIVER_OK).
    pub queue_notifies: Vec<u64>,
    /// MSI-X messages injected for this device.
    pub msi_delivered: u32,
    /// Device counters by name (frames, pages, ...).
    pub counters: Vec<(&'static str, u64)>,
}

impl PciDeviceReport {
    /// The counter `name`, 0 when absent.
    #[must_use]
    pub fn counter(&self, name: &str) -> u64 {
        self.counters
            .iter()
            .find(|(n, _)| *n == name)
            .map_or(0, |(_, v)| *v)
    }
}

/// The PCI bus with its virtio devices on it.
pub struct PciHost {
    bus: PciBus,
    slots: Vec<Device>,
    /// Input held back until the guest has written to the console (an unopened `hvc` port discards what it receives).
    reply: Vec<u8>,
    /// A balloon target to apply when the balloon driver first reaches DRIVER_OK.
    balloon_deferred: Option<u32>,
    log: Vec<String>,
    /// MSI-X messages delivered, over the life of the host.
    pub delivered: u32,
    /// Interrupts that could not be delivered (an undecodable message, or INTx).
    pub dropped: u32,
}

impl PciHost {
    /// The bridge description for the ACPI tables: the windows above, buses 0 only, no MCFG.
    #[must_use]
    pub fn bridge() -> PciBridge {
        PciBridge::new(PciWindows {
            mem32: (MEM32_BASE, MEM32_LEN),
            mem64: Some((MEM64_BASE, MEM64_LEN)),
        })
    }

    /// A bus with one console (with the size and emergency-write features off) in [`CONSOLE_SLOT`].
    ///
    /// # Errors
    ///
    /// [`PciHostError`] when the device or the function is refused.
    pub fn new(input: &[u8], reply: &[u8]) -> Result<Self, PciHostError> {
        Self::with_devices(&PciDevices {
            console: true,
            console_input: input.to_vec(),
            console_reply: reply.to_vec(),
            ..PciDevices::default()
        })
    }

    /// A bus with the devices of `devices`, in the order console, net, balloon, at consecutive slots from
    /// [`FIRST_DEVICE_SLOT`] (and no GPU: see [`PciHost::with_extras`]).
    ///
    /// # Errors
    ///
    /// [`PciHostError`] when a device or a function is refused.
    pub fn with_devices(devices: &PciDevices) -> Result<Self, PciHostError> {
        Self::with_extras(devices, &PciExtras::default(), None)
    }

    /// As [`PciHost::with_devices`], then the devices of `extras` (a GPU takes the slot after the last of `devices`),
    /// with the network device on `backend` instead of the echo when one is given. The caller keeps what it needs to
    /// drive the backend (for a switch, a clone of its `SwitchHandle`, pumped between [`PciHost::pump`] calls); the host
    /// starts no thread.
    ///
    /// # Errors
    ///
    /// [`PciHostError`] when a device or a function is refused, the GPU size is outside the model's range, or a
    /// backend is given without [`PciDevices::net`].
    pub fn with_extras(
        devices: &PciDevices,
        extras: &PciExtras,
        backend: Option<BoxedNetBackend>,
    ) -> Result<Self, PciHostError> {
        if backend.is_some() && !devices.net {
            return Err(PciHostError::BackendWithoutNet);
        }
        let mut backend = backend;
        let mut bus = PciBus::new();
        // Linux's mechanism #1 probe accepts the bus only if device 0 is a host bridge (or a VGA controller): without
        // this function it logs "PCI: Fatal: No config space access function found" (first run, 2026-12-19).
        let bridge = Function::builder(HOST_BRIDGE_VENDOR, HOST_BRIDGE_DEVICE)
            .class(0x06, 0x00, 0x00)
            .build()
            .map_err(PciHostError::Bus)?;
        bus.add(HOST_BRIDGE_SLOT, bridge)
            .map_err(PciHostError::Bus)?;
        let mut kinds: Vec<(&'static str, Kind)> = Vec::new();
        let mut reply = Vec::new();
        if devices.console {
            let mut dev = ConsoleDevice::new(QUEUE_SIZE_MAX);
            dev.push_input(&devices.console_input);
            reply.clone_from(&devices.console_reply);
            kinds.push((
                "console",
                Kind::Console(VirtioPciDevice::new(dev).map_err(PciHostError::Setup)?),
            ));
        }
        if devices.net {
            let peer = backend.take().map_or_else(
                || HostNetBackend::Echo(Box::default()),
                HostNetBackend::External,
            );
            let dev = NetDevice::new(QUEUE_SIZE_MAX, extras.net_mac.unwrap_or(NET_MAC), peer);
            kinds.push((
                "net",
                Kind::Net(VirtioPciDevice::new(dev).map_err(PciHostError::Setup)?),
            ));
        }
        if devices.balloon {
            let dev = BalloonDevice::new(QUEUE_SIZE_MAX);
            kinds.push((
                "balloon",
                Kind::Balloon(VirtioPciDevice::new(dev).map_err(PciHostError::Setup)?),
            ));
        }
        if let Some(g) = extras.gpu {
            let dev =
                GpuDevice::new(QUEUE_SIZE_MAX, g.width, g.height).map_err(PciHostError::Gpu)?;
            kinds.push((
                "gpu",
                Kind::Gpu(Box::new(
                    VirtioPciDevice::new(dev).map_err(PciHostError::Setup)?,
                )),
            ));
        }
        let mut slots = Vec::new();
        for (index, (name, kind)) in kinds.into_iter().enumerate() {
            let number = u8::try_from(index)
                .ok()
                .and_then(|i| FIRST_DEVICE_SLOT.checked_add(i))
                .ok_or(PciHostError::Bus(PciError::BadDevice(u8::MAX)))?;
            let (slot, function) = Device::new(number, name, kind)?;
            bus.add(number, function).map_err(PciHostError::Bus)?;
            slots.push(slot);
        }
        Ok(Self {
            bus,
            slots,
            reply,
            balloon_deferred: devices.balloon_target_pages,
            log: Vec::new(),
            delivered: 0,
            dropped: 0,
        })
    }

    /// Whether `port` belongs to configuration mechanism #1.
    #[must_use]
    pub fn claims_port(port: u16) -> bool {
        (CONFIG_ADDRESS_PORT..CONFIG_DATA_PORT + 4).contains(&port)
    }

    /// Performs an `in` or `out` on mechanism #1 against `rax` and returns the new `rax`.
    pub fn port_io(&mut self, port: u16, access: IoAccess, rax: u64) -> u64 {
        let size = usize::from(access.size);
        if access.write {
            let value = u32::try_from(rax & u64::from(access.mask())).unwrap_or(0);
            self.bus.io_write(port, size, value);
            self.after_access();
            rax
        } else {
            let value = self.bus.io_read(port, size).unwrap_or(access.mask());
            merge_read(rax, value, access)
        }
    }

    /// A load of `size` bytes from guest-physical `gpa`: `None` when no BAR decodes it.
    pub fn mmio_read(
        &mut self,
        gpa: u64,
        size: usize,
        memory: &mut hvworker_sys::GuestMemory,
    ) -> Option<u64> {
        let mut data = [0u8; 8];
        let data = data.get_mut(..size)?;
        let mut mem = VirtioMem(memory);
        let mut handler = Handler {
            slots: &mut self.slots,
            mem: &mut mem,
        };
        if !self.bus.bar_read(Space::Memory, gpa, data, &mut handler) {
            return None;
        }
        let mut bytes = [0u8; 8];
        bytes[..size].copy_from_slice(data);
        Some(u64::from_le_bytes(bytes))
    }

    /// A store of the low `size` bytes of `value` to guest-physical `gpa`: false when no BAR decodes it.
    pub fn mmio_write(
        &mut self,
        gpa: u64,
        size: usize,
        value: u64,
        memory: &mut hvworker_sys::GuestMemory,
    ) -> bool {
        let bytes = value.to_le_bytes();
        let Some(data) = bytes.get(..size) else {
            return false;
        };
        let before = self.output().len();
        let mut mem = VirtioMem(memory);
        let mut handler = Handler {
            slots: &mut self.slots,
            mem: &mut mem,
        };
        let hit = self.bus.bar_write(Space::Memory, gpa, data, &mut handler);
        if hit {
            self.after_access();
            let after = self.output().len();
            if after != before {
                let text = String::from_utf8_lossy(&self.output()[before..]).into_owned();
                self.note(format!(
                    "guest wrote {} console bytes (write of {size} bytes at {gpa:#x}): {text:?}",
                    after - before,
                ));
            }
        }
        hit
    }

    /// Serves the queues for host-produced work (console input, frames the network backend has queued). Input held
    /// back for "after the guest wrote" is released here once the console has output.
    pub fn pump(&mut self, memory: &mut hvworker_sys::GuestMemory) {
        if !self.reply.is_empty() && !self.output().is_empty() {
            let reply = std::mem::take(&mut self.reply);
            let taken = self.push_input(&reply);
            self.note(format!("reply of {taken} bytes released to the guest"));
        }
        let pending = self.pending_input();
        let mut mem = VirtioMem(memory);
        for slot in &mut self.slots {
            match &mut slot.kind {
                Kind::Console(_) if pending == 0 => {}
                _ => slot.pump(&mut mem),
            }
        }
        self.after_access();
        let left = self.pending_input();
        if left != pending {
            self.note(format!(
                "{} input bytes delivered to receive buffers ({left} still waiting)",
                pending - left
            ));
        }
    }

    /// Notes the device statuses and records transitions in the log; applies a deferred balloon target.
    fn after_access(&mut self) {
        let mut lines = Vec::new();
        let mut balloon_ready = false;
        for slot in &mut self.slots {
            if let Kind::Gpu(d) = &slot.kind {
                let stats = d.device().stats();
                if stats.resets != slot.gpu_resets_seen {
                    slot.gpu_resets_seen = stats.resets;
                    slot.gpu_flush_base = stats.flushes;
                }
            }
            let status = slot.status();
            if status & status::DRIVER_OK != 0 && !slot.driver_ok_seen {
                slot.driver_ok_seen = true;
                lines.push(format!("virtio {} reached DRIVER_OK", slot.name));
                balloon_ready |= matches!(slot.kind, Kind::Balloon(_));
            }
        }
        for line in lines {
            self.note(line);
        }
        if balloon_ready {
            if let Some(pages) = self.balloon_deferred.take() {
                let changed = self.set_balloon_target(pages);
                self.note(format!(
                    "balloon target set to {pages} pages after DRIVER_OK (changed: {changed})"
                ));
            }
        }
    }

    /// Asks the guest's balloon driver for `pages` pages (4 KiB units): sets the target and raises a configuration
    /// change. Returns whether the target changed; false also when there is no balloon.
    pub fn set_balloon_target(&mut self, pages: u32) -> bool {
        for slot in &mut self.slots {
            if let Kind::Balloon(d) = &mut slot.kind {
                let changed = d.device_mut().set_target_pages(pages);
                if changed {
                    d.config_changed();
                }
                return changed;
            }
        }
        false
    }

    /// The MSI-X messages to inject now, each with the index (in [`PciHost::device_reports`]) of the device that raised
    /// it: what the devices raised since the last call, and the vectors the guest has just unmasked.
    pub fn take_messages(&mut self) -> Vec<(usize, MsixMessage)> {
        let mut out = Vec::new();
        let mut intx = 0;
        for (index, slot) in self.slots.iter_mut().enumerate() {
            let Some(function) = self.bus.function_mut(slot.slot) else {
                continue;
            };
            let interrupts = slot.take_interrupts(function);
            out.extend(interrupts.messages.into_iter().map(|m| (index, m)));
            if let Some(function) = self.bus.function_mut(slot.slot) {
                out.extend(
                    function
                        .msix_drain_pending()
                        .into_iter()
                        .map(|p| (index, p.1)),
                );
            }
            if interrupts.intx {
                intx += 1;
            }
        }
        for _ in 0..intx {
            self.dropped += 1;
            self.note("INTx requested (not delivered: no I/O APIC)".to_string());
        }
        out
    }

    /// Counts a delivered message against the device with index `device`.
    pub fn count_delivered(&mut self, device: usize) {
        self.delivered += 1;
        if let Some(slot) = self.slots.get_mut(device) {
            slot.delivered += 1;
        }
    }

    /// The console function on the bus.
    #[must_use]
    pub fn function(&self) -> Option<&Function> {
        self.bus.function(self.console_slot()?)
    }

    fn console_slot(&self) -> Option<u8> {
        self.console().map(|(slot, _)| slot.slot)
    }

    fn console(&self) -> Option<(&Device, &VirtioPciDevice<ConsoleDevice>)> {
        self.slots.iter().find_map(|s| match &s.kind {
            Kind::Console(d) => Some((s, d)),
            _ => None,
        })
    }

    fn console_mut(&mut self) -> Option<&mut VirtioPciDevice<ConsoleDevice>> {
        self.slots.iter_mut().find_map(|s| match &mut s.kind {
            Kind::Console(d) => Some(d),
            _ => None,
        })
    }

    /// The console's device status register as the driver left it (0 without a console).
    #[must_use]
    pub fn status(&self) -> u32 {
        self.console().map_or(0, |(s, _)| s.status())
    }

    /// Whether the console driver has set DRIVER_OK at any time.
    #[must_use]
    pub fn driver_ok_seen(&self) -> bool {
        self.console().is_some_and(|(s, _)| s.driver_ok_seen)
    }

    /// Everything the guest has written to the console.
    #[must_use]
    pub fn output(&self) -> &[u8] {
        self.console().map_or(&[], |(_, d)| d.device().output())
    }

    /// Bytes of host input the console has not yet handed to the guest.
    #[must_use]
    pub fn pending_input(&self) -> usize {
        self.console()
            .map_or(0, |(_, d)| d.device().pending_input())
    }

    /// Queues host input for the console.
    pub fn push_input(&mut self, bytes: &[u8]) -> usize {
        self.console_mut()
            .map_or(0, |d| d.device_mut().push_input(bytes))
    }

    /// What the host saw each device do, in slot order.
    #[must_use]
    pub fn device_reports(&self) -> Vec<PciDeviceReport> {
        self.slots
            .iter()
            .map(|slot| {
                let counters = match &slot.kind {
                    Kind::Console(d) => vec![
                        ("output_bytes", d.device().output().len() as u64),
                        ("pending_input", d.device().pending_input() as u64),
                    ],
                    Kind::Net(d) => vec![
                        ("transmitted", d.device().transmitted()),
                        ("received", d.device().received()),
                        ("dropped_rx", d.device().dropped_rx()),
                        ("dropped_tx_backend", d.device().dropped_tx_backend()),
                        ("rejected_tx", d.device().rejected_tx()),
                        ("resets_requested", d.resets_requested()),
                        ("work_left_over", d.device().work_left_over()),
                        ("queue_enable_zero_ignored", d.queue_enable_zero_ignored()),
                    ],
                    Kind::Balloon(d) => vec![
                        ("target_pages", u64::from(d.device().target_pages())),
                        ("actual_pages", u64::from(d.device().actual_pages())),
                        ("inflated", d.device().inflated_pages().len() as u64),
                        ("unknown_deflates", d.device().unknown_deflates()),
                        ("stats_updates", d.device().stats_updates()),
                    ],
                    Kind::Gpu(d) => {
                        let g = d.device();
                        let s = g.stats();
                        vec![
                            ("commands", s.commands),
                            ("errors", s.errors),
                            ("transfers", s.transfers),
                            ("flushes", s.flushes),
                            ("resets", s.resets),
                            ("unsupported", s.unsupported),
                            ("short_requests", s.short_requests),
                            ("oversize_requests", s.oversize_requests),
                            ("chain_too_long", s.chain_too_long),
                            ("no_response_buffer", s.no_response_buffer),
                            ("request_unreadable", s.request_unreadable),
                            ("queue_errors", s.queue_errors),
                            ("backing_fault", s.backing_fault),
                            ("config_writes_ignored", s.config_writes_ignored),
                            ("internal_errors", s.internal_errors),
                            ("calls_command_limited", s.calls_command_limited),
                            ("calls_byte_limited", s.calls_byte_limited),
                            ("resources", g.resource_count() as u64),
                            ("resource_bytes", g.total_bytes()),
                            ("frame_serial", g.frame_serial()),
                            ("resets_requested", d.resets_requested()),
                            ("queue_enable_zero_ignored", d.queue_enable_zero_ignored()),
                        ]
                    }
                };
                PciDeviceReport {
                    name: slot.name,
                    slot: slot.slot,
                    status: slot.status(),
                    driver_ok_seen: slot.driver_ok_seen,
                    queue_notifies: slot.notifies.clone(),
                    msi_delivered: slot.delivered,
                    counters,
                }
            })
            .collect()
    }

    /// Every page frame number the balloon driver has inflated and not deflated (empty without a balloon).
    #[must_use]
    pub fn balloon_inflated(&self) -> Vec<u32> {
        self.slots
            .iter()
            .find_map(|s| match &s.kind {
                Kind::Balloon(d) => Some(d.device().inflated_pages().iter().copied().collect()),
                _ => None,
            })
            .unwrap_or_default()
    }

    /// The Ethernet frames the guest has sent through the network device, in order (empty without one, and empty on a
    /// caller-supplied backend: that backend is the record).
    #[must_use]
    pub fn net_frames(&self) -> Vec<Vec<u8>> {
        self.slots
            .iter()
            .find_map(|s| match &s.kind {
                Kind::Net(d) => Some(match d.device().backend() {
                    HostNetBackend::Echo(b) => b.seen().to_vec(),
                    HostNetBackend::External(_) => Vec::new(),
                }),
                _ => None,
            })
            .unwrap_or_default()
    }

    /// A copy of the GPU's scanout frame: width, height and `width * height * 4` BGRA bytes as of the last flush
    /// (`None` without a GPU or before a scanout is set). The size is the model's host-validated scanout rectangle;
    /// the pixels are guest output and untrusted.
    #[must_use]
    pub fn gpu_scanout_frame(&self) -> Option<(u32, u32, Vec<u8>)> {
        self.slots.iter().find_map(|s| match &s.kind {
            Kind::Gpu(d) => d.device().scanout_frame(),
            _ => None,
        })
    }

    /// As [`PciHost::gpu_scanout_frame`], but only once the guest has flushed (`RESOURCE_FLUSH`) since the device's last
    /// reset: before that the scanout frame is black and says nothing about the guest, and a reset clears the scanout
    /// without clearing the counters, so the count is taken from the flushes at the reset. `None` otherwise.
    #[must_use]
    pub fn gpu_flushed_frame(&self) -> Option<(u32, u32, Vec<u8>)> {
        self.slots.iter().find_map(|s| match &s.kind {
            Kind::Gpu(d) if d.device().stats().flushes > s.gpu_flush_base => {
                d.device().scanout_frame()
            }
            _ => None,
        })
    }

    /// The log lines so far.
    #[must_use]
    pub fn log(&self) -> &[String] {
        &self.log
    }

    /// Adds a line to the log, up to a limit.
    pub fn note(&mut self, line: String) {
        if self.log.len() < LOG_LIMIT {
            self.log.push(line);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn port(write: bool, size: u8) -> IoAccess {
        IoAccess { write, size }
    }

    fn all_devices() -> PciHost {
        PciHost::with_devices(&PciDevices {
            console: true,
            net: true,
            balloon: true,
            ..PciDevices::default()
        })
        .unwrap()
    }

    #[test]
    fn the_mechanism_one_ports_are_claimed_and_nothing_else() {
        for p in 0xCF8..=0xCFF {
            assert!(PciHost::claims_port(p), "{p:#x}");
        }
        assert!(!PciHost::claims_port(0xCF7));
        assert!(!PciHost::claims_port(0xD00));
        assert!(!PciHost::claims_port(0x3f8));
    }

    fn scan(host: &mut PciHost) -> Vec<(u64, u64)> {
        let mut found = Vec::new();
        for slot in 0..32u64 {
            host.port_io(0xCF8, port(true, 4), 0x8000_0000 | slot << 11);
            let id = host.port_io(0xCFC, port(false, 4), 0) & 0xffff_ffff;
            if id != 0xffff_ffff {
                found.push((slot, id));
            }
        }
        found
    }

    #[test]
    fn the_console_is_found_by_a_scan_through_the_ports() {
        let mut host = PciHost::new(&[], &[]).unwrap();
        assert_eq!(scan(&mut host), [(0, 0x0008_1b36), (3, 0x1043_1af4)]);
    }

    #[test]
    fn devices_take_consecutive_slots_in_the_order_console_net_balloon() {
        let mut host = all_devices();
        assert_eq!(
            scan(&mut host),
            [
                (0, 0x0008_1b36),
                (3, 0x1043_1af4),
                (4, 0x1041_1af4),
                (5, 0x1045_1af4)
            ]
        );
        let names: Vec<_> = host
            .device_reports()
            .iter()
            .map(|r| (r.name, r.slot))
            .collect();
        assert_eq!(names, [("console", 3), ("net", 4), ("balloon", 5)]);
    }

    #[test]
    fn without_a_console_the_first_device_takes_slot_three() {
        let mut host = PciHost::with_devices(&PciDevices {
            net: true,
            balloon: true,
            ..PciDevices::default()
        })
        .unwrap();
        assert_eq!(
            scan(&mut host),
            [(0, 0x0008_1b36), (3, 0x1041_1af4), (4, 0x1045_1af4)]
        );
        assert_eq!(host.status(), 0);
        assert!(host.output().is_empty());
        assert!(host.function().is_none());
    }

    /// Programs BAR 0 of `slot` to `base` and turns memory decoding on.
    fn place(host: &mut PciHost, slot: u64, base: u64) {
        host.port_io(0xCF8, port(true, 4), 0x8000_0000 | slot << 11 | 0x10);
        host.port_io(0xCFC, port(true, 4), base & 0xffff_ffff);
        host.port_io(0xCF8, port(true, 4), 0x8000_0000 | slot << 11 | 0x14);
        host.port_io(0xCFC, port(true, 4), base >> 32);
        host.port_io(0xCF8, port(true, 4), 0x8000_0000 | slot << 11 | 0x04);
        host.port_io(0xCFC, port(true, 2), 0x2);
    }

    #[test]
    fn a_bar_is_unclaimed_until_the_guest_programs_and_enables_it() {
        let mut host = PciHost::new(&[], &[]).unwrap();
        let mut memory = hvworker_sys::GuestMemory::new(1 << 20).unwrap();
        assert_eq!(host.mmio_read(MEM32_BASE, 4, &mut memory), None);
        // BAR 0 low dword at config offset 0x10, then the command register's memory enable.
        host.port_io(0xCF8, port(true, 4), 0x8000_0000 | 3 << 11 | 0x10);
        host.port_io(0xCFC, port(true, 4), MEM32_BASE);
        host.port_io(0xCF8, port(true, 4), 0x8000_0000 | 3 << 11 | 0x04);
        host.port_io(0xCFC, port(true, 2), 0x2);
        // The common configuration structure: num_queues (le16 at +0x12) is 2 for the console.
        assert_eq!(host.mmio_read(MEM32_BASE + 0x12, 2, &mut memory), Some(2));
        assert!(host.mmio_write(MEM32_BASE + 0x14, 1, 0, &mut memory));
    }

    #[test]
    fn each_device_answers_at_its_own_slice_of_the_window() {
        let mut host = all_devices();
        let mut memory = hvworker_sys::GuestMemory::new(1 << 20).unwrap();
        // Consecutive 0x8000-byte slices of the 64-bit window, handed out the way the guest would.
        for (slot, offset) in [(3u64, 0u64), (4, 0x8000), (5, 0x1_0000)] {
            place(&mut host, slot, MEM64_BASE + offset);
        }
        // num_queues at +0x12: console 2, net 2, balloon 3 (inflate, deflate, stats).
        let queues = |host: &mut PciHost, memory: &mut _, offset: u64| {
            host.mmio_read(MEM64_BASE + offset + 0x12, 2, memory)
        };
        assert_eq!(queues(&mut host, &mut memory, 0), Some(2));
        assert_eq!(queues(&mut host, &mut memory, 0x8000), Some(2));
        assert_eq!(queues(&mut host, &mut memory, 0x1_0000), Some(3));
        // The device id lives in the config space; the device-specific structure tells them apart too: the net MAC is
        // the first six bytes at +0x2000.
        let mac: Vec<u8> = (0..6)
            .map(|i| {
                host.mmio_read(MEM64_BASE + 0x8000 + 0x2000 + i, 1, &mut memory)
                    .unwrap()
                    .to_le_bytes()[0]
            })
            .collect();
        assert_eq!(mac, NET_MAC);
        // Past the last slice nothing decodes.
        assert_eq!(host.mmio_read(MEM64_BASE + 0x1_8000, 2, &mut memory), None);
    }

    #[test]
    fn a_balloon_target_raises_a_configuration_change_only_when_it_changes() {
        let mut host = all_devices();
        assert!(host.set_balloon_target(64));
        assert!(!host.set_balloon_target(64));
        assert_eq!(host.device_reports()[2].counter("target_pages"), 64);
        let mut none = PciHost::new(&[], &[]).unwrap();
        assert!(!none.set_balloon_target(64));
    }

    #[test]
    fn the_reports_start_empty_with_one_counter_slot_per_queue() {
        let host = all_devices();
        let reports = host.device_reports();
        assert_eq!(reports.len(), 3);
        assert_eq!(reports[0].queue_notifies, [0, 0]);
        assert_eq!(reports[2].queue_notifies, [0, 0, 0]);
        assert!(reports.iter().all(|r| !r.driver_ok_seen && r.status == 0));
        assert!(host.balloon_inflated().is_empty());
        assert!(host.net_frames().is_empty());
    }

    // ---- the network device through the PCI host: counters, the capped record, rings at the end of RAM -----------------

    const RAM: usize = 1 << 20;

    /// A net-only host with its BAR at [`MEM64_BASE`] and a driver that writes the registers through the BAR.
    struct NetRig {
        host: PciHost,
        memory: hvworker_sys::GuestMemory,
    }

    impl NetRig {
        fn new() -> Self {
            let mut host = PciHost::with_devices(&PciDevices {
                net: true,
                ..PciDevices::default()
            })
            .unwrap();
            place(&mut host, 3, MEM64_BASE);
            Self {
                host,
                memory: hvworker_sys::GuestMemory::new(RAM).unwrap(),
            }
        }

        fn w(&mut self, offset: u64, size: usize, value: u64) {
            assert!(
                self.host
                    .mmio_write(MEM64_BASE + offset, size, value, &mut self.memory)
            );
        }

        fn r(&mut self, offset: u64, size: usize) -> u64 {
            self.host
                .mmio_read(MEM64_BASE + offset, size, &mut self.memory)
                .unwrap()
        }

        fn put(&mut self, at: usize, bytes: &[u8]) {
            assert!(self.memory.write(at, bytes), "{at:#x}");
        }

        fn get(&self, at: usize, len: usize) -> Vec<u8> {
            self.memory.read(at, len).unwrap()
        }

        /// The driver's bring-up with EVENT_IDX, the two queues at the given parts and DRIVER_OK.
        /// `rings[q]` is `(desc, avail, used)` of queue `q`; every queue is the host's largest size, 256.
        fn bring_up(&mut self, rings: [(u64, u64, u64); 2]) {
            self.w(0x14, 1, 0);
            self.w(0x14, 1, 1);
            self.w(0x14, 1, 3);
            self.w(0x08, 4, 0);
            self.w(0x0c, 4, 1 << 29);
            self.w(0x08, 4, 1);
            self.w(0x0c, 4, 1);
            self.w(0x14, 1, 0xb);
            assert_eq!(self.r(0x14, 1) & 8, 8, "FEATURES_OK kept");
            for (q, (desc, avail, used)) in rings.into_iter().enumerate() {
                self.w(0x16, 2, q as u64);
                self.w(0x20, 8, desc);
                self.w(0x28, 8, avail);
                self.w(0x30, 8, used);
                self.w(0x1c, 2, 1);
            }
            self.w(0x14, 1, 0xf);
        }

        /// Publish descriptor `head` of queue 1 (transmit) as available entry number `n` and kick it.
        fn kick_tx(&mut self, avail: u64, n: u16, head: u16) {
            let slot = u64::from(n % 256);
            self.put(
                usize::try_from(avail + 4 + 2 * slot).unwrap(),
                &head.to_le_bytes(),
            );
            self.put(
                usize::try_from(avail + 2).unwrap(),
                &n.wrapping_add(1).to_le_bytes(),
            );
            self.w(0x3000 + 4, 2, 1);
        }

        fn counters(&self) -> PciDeviceReport {
            self.host.device_reports().remove(0)
        }
    }

    /// A transmit buffer of one descriptor (header and a 14-byte frame) at `at`, as descriptor `i` of `desc`.
    fn put_tx_desc(rig: &mut NetRig, desc: u64, i: u64, at: u64) {
        let mut d = [0u8; 16];
        d[..8].copy_from_slice(&at.to_le_bytes());
        d[8..12].copy_from_slice(&26u32.to_le_bytes());
        rig.put(usize::try_from(desc + 16 * i).unwrap(), &d);
        rig.put(usize::try_from(at).unwrap(), &[0u8; 26]);
    }

    const NEEDS_RESET: u64 = 0x40;

    #[test]
    fn a_guest_that_sends_without_end_leaves_a_capped_record_and_counted_drops() {
        let mut rig = NetRig::new();
        rig.bring_up([(0x1000, 0x3000, 0x4000), (0x10000, 0x12000, 0x13000)]);
        put_tx_desc(&mut rig, 0x10000, 0, 0x20000);
        let sent: u16 = 300;
        for n in 0..sent {
            rig.kick_tx(0x12000, n, 0);
        }
        let report = rig.counters();
        assert_eq!(report.counter("transmitted"), u64::from(sent));
        assert_eq!(report.counter("dropped_tx_backend"), 300 - 256);
        assert_eq!(report.counter("rejected_tx"), 0);
        assert_eq!(report.counter("resets_requested"), 0);
        assert_eq!(rig.host.net_frames().len(), 64, "only the capped record");
        assert_eq!(rig.r(0x14, 1) & NEEDS_RESET, 0);
    }

    #[test]
    fn a_device_reset_drops_the_echoes_queued_for_the_guest() {
        let mut rig = NetRig::new();
        rig.bring_up([(0x1000, 0x3000, 0x4000), (0x10000, 0x12000, 0x13000)]);
        put_tx_desc(&mut rig, 0x10000, 0, 0x20000);
        rig.kick_tx(0x12000, 0, 0);
        rig.kick_tx(0x12000, 1, 0);
        // A receive buffer is offered only after the reset: nothing of the first session may fill it.
        rig.bring_up([(0x1000, 0x3000, 0x4000), (0x10000, 0x12000, 0x13000)]);
        let mut d = [0u8; 16];
        d[..8].copy_from_slice(&0x30000u64.to_le_bytes());
        d[8..12].copy_from_slice(&2048u32.to_le_bytes());
        d[12..14].copy_from_slice(&2u16.to_le_bytes());
        rig.put(0x1000, &d);
        rig.put(0x3000 + 4, &0u16.to_le_bytes());
        rig.put(0x3000 + 2, &1u16.to_le_bytes());
        rig.w(0x3000, 2, 0);
        assert_eq!(
            rig.get(0x4000 + 2, 2),
            [0, 0],
            "no used buffer: no stale reply"
        );
        assert_eq!(rig.counters().counter("received"), 0);
    }

    #[test]
    fn a_zero_written_to_queue_enable_is_counted_in_the_report() {
        let mut rig = NetRig::new();
        rig.bring_up([(0x1000, 0x3000, 0x4000), (0x10000, 0x12000, 0x13000)]);
        rig.w(0x16, 2, 1);
        rig.w(0x1c, 2, 0);
        assert_eq!(rig.r(0x1c, 2), 1);
        assert_eq!(rig.counters().counter("queue_enable_zero_ignored"), 1);
    }

    /// Reads the ISR byte after the host resolved the interrupts: bit 0 queue, bit 1 configuration.
    fn isr_after(rig: &mut NetRig) -> u64 {
        let _ = rig.host.take_messages();
        rig.r(0x1000, 1)
    }

    #[test]
    fn a_used_ring_that_ends_the_ram_before_avail_event_still_returns_the_buffer_and_resets() {
        let mut rig = NetRig::new();
        // The element and the index of the used ring fit; its last word, `avail_event`, would be at RAM's end.
        let used = (RAM - (4 + 8 * 256)) as u64;
        rig.bring_up([(0x1000, 0x3000, 0x4000), (0x10000, 0x12000, used)]);
        put_tx_desc(&mut rig, 0x10000, 0, 0x20000);
        rig.kick_tx(0x12000, 0, 0);
        assert_eq!(
            rig.get(usize::try_from(used).unwrap() + 2, 2),
            [1, 0],
            "the buffer was returned"
        );
        let report = rig.counters();
        assert_eq!(report.counter("transmitted"), 1);
        assert_eq!(report.counter("resets_requested"), 1);
        assert_ne!(rig.r(0x14, 1) & NEEDS_RESET, 0);
        assert_eq!(
            isr_after(&mut rig),
            3,
            "the used buffer notification was not lost with the failed word"
        );
    }

    #[test]
    fn an_available_ring_that_ends_the_ram_before_used_event_still_returns_the_buffer_and_resets() {
        let mut rig = NetRig::new();
        let avail = (RAM - (4 + 2 * 256)) as u64;
        rig.bring_up([(0x1000, 0x3000, 0x4000), (0x10000, avail, 0x13000)]);
        put_tx_desc(&mut rig, 0x10000, 0, 0x20000);
        rig.kick_tx(avail, 0, 0);
        assert_eq!(rig.get(0x13000 + 2, 2), [1, 0]);
        assert_eq!(rig.counters().counter("resets_requested"), 1);
        assert_ne!(rig.r(0x14, 1) & NEEDS_RESET, 0);
        assert_eq!(isr_after(&mut rig), 3);
    }

    #[test]
    fn a_descriptor_table_that_ends_the_ram_makes_the_chain_a_counted_refusal() {
        let mut rig = NetRig::new();
        let desc = (RAM - 16) as u64; // only descriptor 0 is backed
        rig.bring_up([(0x1000, 0x3000, 0x4000), (desc, 0x12000, 0x13000)]);
        rig.kick_tx(0x12000, 0, 1); // head 1 is past the end
        let report = rig.counters();
        assert_eq!(report.counter("transmitted"), 0);
        assert_eq!(report.counter("rejected_tx"), 1);
        assert_eq!(report.counter("resets_requested"), 1);
        assert_ne!(rig.r(0x14, 1) & NEEDS_RESET, 0);
        // A descriptor that is backed but points its buffer past the end is refused the same way.
        let mut rig = NetRig::new();
        rig.bring_up([(0x1000, 0x3000, 0x4000), (0x10000, 0x12000, 0x13000)]);
        let mut d = [0u8; 16];
        d[..8].copy_from_slice(&((RAM - 8) as u64).to_le_bytes());
        d[8..12].copy_from_slice(&26u32.to_le_bytes());
        rig.put(0x10000, &d);
        rig.kick_tx(0x12000, 0, 0);
        assert_eq!(rig.counters().counter("rejected_tx"), 1);
    }

    // ---- the GPU through the PCI host --------------------------------------------------------------------------------

    use hvworker_virtio::gpu;

    fn gpu_host(w: u32, h: u32) -> PciHost {
        PciHost::with_extras(
            &PciDevices::default(),
            &PciExtras {
                gpu: Some(GpuConfig {
                    width: w,
                    height: h,
                }),
                ..PciExtras::default()
            },
            None,
        )
        .unwrap()
    }

    const REQ_AT: u64 = 0x20000;
    const RESP_AT: u64 = 0x21000;
    const RESP_LEN: u32 = 4096;
    const BACK_AT: u64 = 0x30000;
    const CTRL: u64 = 0;

    /// A GPU-only host with its BAR at [`MEM64_BASE`] and a driver that writes the registers through the BAR.
    struct GpuRig {
        host: PciHost,
        memory: hvworker_sys::GuestMemory,
        next: [u16; 2],
    }

    impl GpuRig {
        fn new() -> Self {
            let mut host = gpu_host(1024, 768);
            place(&mut host, 3, MEM64_BASE);
            Self {
                host,
                memory: hvworker_sys::GuestMemory::new(RAM).unwrap(),
                next: [0; 2],
            }
        }

        fn w(&mut self, offset: u64, size: usize, value: u64) {
            assert!(
                self.host
                    .mmio_write(MEM64_BASE + offset, size, value, &mut self.memory)
            );
        }

        fn r(&mut self, offset: u64, size: usize) -> u64 {
            self.host
                .mmio_read(MEM64_BASE + offset, size, &mut self.memory)
                .unwrap()
        }

        fn put(&mut self, at: u64, bytes: &[u8]) {
            assert!(self.memory.write(usize::try_from(at).unwrap(), bytes));
        }

        fn get(&self, at: u64, len: usize) -> Vec<u8> {
            self.memory.read(usize::try_from(at).unwrap(), len).unwrap()
        }

        /// The driver's bring-up (EVENT_IDX, VERSION_1) and DRIVER_OK; queue 0 at 0x1000/0x3000/0x4000, queue 1 at
        /// 0x10000/0x12000/0x13000.
        fn bring_up(&mut self) {
            self.next = [0; 2];
            // A driver clears its rings before it reuses them after a reset.
            for q in 0..2 {
                let (_, avail, used) = Self::rings(q);
                self.put(avail + 2, &[0, 0]);
                self.put(used + 2, &[0, 0]);
            }
            self.w(0x14, 1, 0);
            self.w(0x14, 1, 1);
            self.w(0x14, 1, 3);
            self.w(0x08, 4, 0);
            self.w(0x0c, 4, 1 << 29);
            self.w(0x08, 4, 1);
            self.w(0x0c, 4, 1);
            self.w(0x14, 1, 0xb);
            assert_eq!(self.r(0x14, 1) & 8, 8, "FEATURES_OK kept");
            for (q, (d, a, u)) in [
                (0x1000u64, 0x3000u64, 0x4000u64),
                (0x10000, 0x12000, 0x13000),
            ]
            .into_iter()
            .enumerate()
            {
                self.w(0x16, 2, q as u64);
                self.w(0x20, 8, d);
                self.w(0x28, 8, a);
                self.w(0x30, 8, u);
                self.w(0x1c, 2, 1);
            }
            self.w(0x14, 1, 0xf);
        }

        fn rings(q: u64) -> (u64, u64, u64) {
            if q == 0 {
                (0x1000, 0x3000, 0x4000)
            } else {
                (0x10000, 0x12000, 0x13000)
            }
        }

        /// Publishes one chain of `descs` (`(addr, len, writable)`) on queue `q` and kicks it; the host serves it in
        /// `pump`, not in the notify.
        fn post(&mut self, q: u64, descs: &[(u64, u32, bool)]) {
            let (desc, avail, _) = Self::rings(q);
            let last = descs.len() - 1;
            for (i, (addr, len, write)) in descs.iter().enumerate() {
                let mut d = [0u8; 16];
                d[..8].copy_from_slice(&addr.to_le_bytes());
                d[8..12].copy_from_slice(&len.to_le_bytes());
                let flags: u16 = u16::from(i != last) | if *write { 2 } else { 0 };
                d[12..14].copy_from_slice(&flags.to_le_bytes());
                d[14..16].copy_from_slice(&(u16::try_from(i + 1).unwrap()).to_le_bytes());
                self.put(desc + 16 * i as u64, &d);
            }
            let qi = usize::try_from(q).unwrap();
            let n = self.next[qi];
            self.put(avail + 4 + 2 * u64::from(n % 256), &0u16.to_le_bytes());
            self.next[qi] = n.wrapping_add(1);
            self.put(avail + 2, &self.next[qi].to_le_bytes());
            self.w(0x3000 + 4 * q, 2, q);
        }

        fn used_idx(&self, q: u64) -> u16 {
            let b = self.get(Self::rings(q).2 + 2, 2);
            u16::from_le_bytes([b[0], b[1]])
        }

        /// One command alone: request in a readable descriptor, a 4 KiB writable one for the answer. Returns the answer
        /// as long as the used length says.
        fn submit_on(&mut self, q: u64, req: &[u8]) -> Vec<u8> {
            self.put(REQ_AT, req);
            self.put(RESP_AT, &[0xAA; RESP_LEN as usize]);
            let before = self.used_idx(q);
            self.post(
                q,
                &[
                    (REQ_AT, u32::try_from(req.len()).unwrap(), false),
                    (RESP_AT, RESP_LEN, true),
                ],
            );
            let memory = &mut self.memory;
            self.host.pump(memory);
            assert_eq!(self.used_idx(q), before.wrapping_add(1), "answered");
            let used = self.get(Self::rings(q).2 + 4 + 8 * u64::from(before % 256), 8);
            let len = u32::from_le_bytes([used[4], used[5], used[6], used[7]]);
            assert!(len <= RESP_LEN);
            self.get(RESP_AT, len as usize)
        }

        fn submit(&mut self, req: &[u8]) -> Vec<u8> {
            self.submit_on(CTRL, req)
        }

        fn ok(&mut self, req: &[u8]) {
            let r = self.submit(req);
            assert_eq!(le32(&r, 0), gpu::RESP_OK_NODATA, "{req:02x?}");
            assert_eq!(r.len(), gpu::HDR_LEN);
        }

        fn counter(&self, name: &str) -> u64 {
            self.host.device_reports().remove(0).counter(name)
        }
    }

    fn byte(v: u32) -> u8 {
        u8::try_from(v & 0xff).unwrap()
    }

    fn le32(b: &[u8], at: usize) -> u32 {
        u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
    }

    fn words(ty: u32, ws: &[u32]) -> Vec<u8> {
        let mut v = vec![0u8; gpu::HDR_LEN];
        v[0..4].copy_from_slice(&ty.to_le_bytes());
        for x in ws {
            v.extend_from_slice(&x.to_le_bytes());
        }
        v
    }

    #[test]
    fn the_gpu_is_found_at_its_slot_with_the_ids_the_model_gives() {
        let mut host = gpu_host(1024, 768);
        // Device id 0x1040 + the model's virtio device id (16): 0x1050.
        assert_eq!(0x1040 + gpu::DEVICE_ID, 0x1050);
        assert_eq!(scan(&mut host), [(0, 0x0008_1b36), (3, 0x1050_1af4)]);
        // Class code (config offset 8, bits 31..8): display controller, "other".
        host.port_io(0xCF8, port(true, 4), 0x8000_0000 | 3 << 11 | 0x08);
        let class = host.port_io(0xCFC, port(false, 4), 0) & 0xffff_ffff;
        assert_eq!(class >> 8, 0x03_80_00);
        let reports = host.device_reports();
        assert_eq!(reports.len(), 1);
        assert_eq!((reports[0].name, reports[0].slot), ("gpu", 3));
        assert_eq!(reports[0].queue_notifies, [0, 0]);
    }

    #[test]
    fn the_gpu_takes_the_slot_after_console_net_and_balloon() {
        let mut host = PciHost::with_extras(
            &PciDevices {
                console: true,
                net: true,
                balloon: true,
                ..PciDevices::default()
            },
            &PciExtras {
                gpu: Some(GpuConfig {
                    width: 800,
                    height: 600,
                }),
                ..PciExtras::default()
            },
            None,
        )
        .unwrap();
        let ids: Vec<_> = scan(&mut host).into_iter().map(|(s, _)| s).collect();
        assert_eq!(ids, [0, 3, 4, 5, 6]);
        let names: Vec<_> = host
            .device_reports()
            .iter()
            .map(|r| (r.name, r.slot))
            .collect();
        assert_eq!(
            names,
            [("console", 3), ("net", 4), ("balloon", 5), ("gpu", 6)]
        );
        // Without extras nothing changes for the existing three.
        assert_eq!(all_devices().device_reports().len(), 3);
    }

    #[test]
    fn a_gpu_size_the_model_refuses_and_a_backend_without_a_net_device_refuse_the_host() {
        for (w, h) in [(0, 0), (63, 768), (1921, 768), (1024, 1201), (u32::MAX, 64)] {
            let r = PciHost::with_extras(
                &PciDevices::default(),
                &PciExtras {
                    gpu: Some(GpuConfig {
                        width: w,
                        height: h,
                    }),
                    ..PciExtras::default()
                },
                None,
            );
            assert!(matches!(r, Err(PciHostError::Gpu(_))), "{w}x{h}");
        }
        let r = PciHost::with_extras(
            &PciDevices::default(),
            &PciExtras::default(),
            Some(Box::new(EchoBackend::new())),
        );
        assert!(matches!(r, Err(PciHostError::BackendWithoutNet)));
        assert!(PciExtras::default().gpu.is_none() && !PciExtras::default().any());
        assert!(
            PciExtras {
                gpu: Some(GpuConfig {
                    width: 64,
                    height: 64
                }),
                ..PciExtras::default()
            }
            .any()
        );
    }

    #[test]
    fn the_gpu_configuration_space_reads_one_scanout_and_no_capsets() {
        let mut rig = GpuRig::new();
        // The device-specific structure is at +0x2000: events_read, events_clear, num_scanouts, num_capsets.
        assert_eq!(rig.r(0x2000, 4), 0);
        assert_eq!(rig.r(0x2008, 4), 1);
        assert_eq!(rig.r(0x200c, 4), 0);
        // num_queues at +0x12.
        assert_eq!(rig.r(0x12, 2), 2);
        // A write to a byte that is not events_clear is counted by the model, not applied.
        rig.w(0x2008, 1, 7);
        assert_eq!(rig.r(0x2008, 4), 1);
    }

    #[test]
    fn a_display_info_command_round_trips_through_pump() {
        let mut rig = GpuRig::new();
        rig.bring_up();
        let r = rig.submit(&words(gpu::CMD_GET_DISPLAY_INFO, &[]));
        assert_eq!(r.len(), gpu::DISPLAY_INFO_LEN);
        assert_eq!(le32(&r, 0), gpu::RESP_OK_DISPLAY_INFO);
        // Scanout 0: rectangle (0, 0, 1024, 768), enabled, flags 0.
        assert_eq!(
            [le32(&r, 24), le32(&r, 28), le32(&r, 32), le32(&r, 36)],
            [0, 0, 1024, 768]
        );
        assert_eq!(le32(&r, 40), 1, "enabled");
        assert_eq!(rig.counter("commands"), 1);
        assert_eq!(rig.counter("errors"), 0);
        let report = rig.host.device_reports().remove(0);
        assert!(report.driver_ok_seen);
        assert_eq!(report.queue_notifies, [1, 0]);
        // The kick alone did not serve the queue's work for the host: nothing is left over, and no frame exists yet.
        assert_eq!(rig.host.gpu_scanout_frame(), None);
    }

    #[test]
    fn a_flushed_scanout_is_readable_as_a_copy_of_the_host_validated_size() {
        let mut rig = GpuRig::new();
        rig.bring_up();
        let (w, h) = (64u32, 48u32);
        rig.ok(&words(
            gpu::CMD_RESOURCE_CREATE_2D,
            &[1, gpu::FORMAT_B8G8R8X8, w, h],
        ));
        let mut px = Vec::new();
        for y in 0..h {
            for x in 0..w {
                px.extend_from_slice(&[byte(x), byte(y), byte(x + y), 0]);
            }
        }
        rig.put(BACK_AT, &px);
        let mut att = words(gpu::CMD_RESOURCE_ATTACH_BACKING, &[1, 1]);
        att.extend_from_slice(&BACK_AT.to_le_bytes());
        att.extend_from_slice(&(w * h * 4).to_le_bytes());
        att.extend_from_slice(&0u32.to_le_bytes());
        rig.ok(&att);
        rig.ok(&words(gpu::CMD_SET_SCANOUT, &[0, 0, w, h, 0, 1]));
        assert_eq!(
            rig.host.gpu_scanout_frame().map(|f| (f.0, f.1, f.2.len())),
            Some((64, 48, 64 * 48 * 4)),
            "black before the first flush, at the validated size"
        );
        assert_eq!(
            rig.host.gpu_flushed_frame(),
            None,
            "a scanout that was never flushed is not a flushed frame"
        );
        let mut tr = words(gpu::CMD_TRANSFER_TO_HOST_2D, &[0, 0, w, h]);
        tr.extend_from_slice(&0u64.to_le_bytes());
        tr.extend_from_slice(&1u32.to_le_bytes());
        tr.extend_from_slice(&0u32.to_le_bytes());
        rig.ok(&tr);
        rig.ok(&words(gpu::CMD_RESOURCE_FLUSH, &[0, 0, w, h, 1, 0]));
        let (fw, fh, frame) = rig.host.gpu_scanout_frame().unwrap();
        assert_eq!((fw, fh), (64, 48));
        assert_eq!(&frame[4 * (5 * 64 + 7)..][..4], [7, 5, 12, 0xff]);
        assert_eq!(rig.host.gpu_flushed_frame().unwrap().2, frame);
        assert_eq!(rig.counter("transfers"), 1);
        assert_eq!(rig.counter("flushes"), 1);
        assert_eq!(rig.counter("resources"), 1);
        assert_eq!(rig.counter("resource_bytes"), u64::from(w * h * 4));
        assert_eq!(rig.counter("frame_serial"), 1);
        // The frame is a copy: a later change of guest memory does not reach it.
        rig.put(BACK_AT, &[0xEE; 64]);
        assert_eq!(rig.host.gpu_scanout_frame().unwrap().2, frame);
    }

    #[test]
    fn a_reset_after_a_flush_makes_the_black_new_scanout_not_a_flushed_frame() {
        let mut rig = GpuRig::new();
        rig.bring_up();
        let (w, h) = (64u32, 48u32);
        let session = |rig: &mut GpuRig, flush: bool| {
            rig.ok(&words(
                gpu::CMD_RESOURCE_CREATE_2D,
                &[1, gpu::FORMAT_B8G8R8X8, w, h],
            ));
            let mut att = words(gpu::CMD_RESOURCE_ATTACH_BACKING, &[1, 1]);
            att.extend_from_slice(&BACK_AT.to_le_bytes());
            att.extend_from_slice(&(w * h * 4).to_le_bytes());
            att.extend_from_slice(&0u32.to_le_bytes());
            rig.ok(&att);
            rig.ok(&words(gpu::CMD_SET_SCANOUT, &[0, 0, w, h, 0, 1]));
            if flush {
                let mut tr = words(gpu::CMD_TRANSFER_TO_HOST_2D, &[0, 0, w, h]);
                tr.extend_from_slice(&0u64.to_le_bytes());
                tr.extend_from_slice(&1u32.to_le_bytes());
                tr.extend_from_slice(&0u32.to_le_bytes());
                rig.ok(&tr);
                rig.ok(&words(gpu::CMD_RESOURCE_FLUSH, &[0, 0, w, h, 1, 0]));
            }
        };
        session(&mut rig, true);
        assert!(rig.host.gpu_flushed_frame().is_some());
        // Reset, then a new scanout that was never flushed: the counters still say one flush, the frame is black.
        rig.w(0x14, 1, 0);
        rig.bring_up();
        session(&mut rig, false);
        assert_eq!(rig.counter("flushes"), 1, "counters survive a reset");
        assert!(rig.host.gpu_scanout_frame().is_some());
        assert_eq!(rig.host.gpu_flushed_frame(), None);
        // A flush in the new epoch counts again.
        rig.ok(&words(gpu::CMD_RESOURCE_FLUSH, &[0, 0, w, h, 1, 0]));
        assert!(rig.host.gpu_flushed_frame().is_some());
    }

    #[test]
    fn malformed_gpu_requests_are_counted_and_never_panic() {
        let mut rig = GpuRig::new();
        rig.bring_up();
        // Shorter than the header.
        let r = rig.submit(&[1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(le32(&r, 0), gpu::RESP_ERR_INVALID_PARAMETER);
        assert_eq!(rig.counter("short_requests"), 1);
        // An unknown command, and a 3D one the model does not offer.
        let r = rig.submit(&words(0x7777, &[]));
        assert_eq!(le32(&r, 0), gpu::RESP_ERR_UNSPEC);
        assert_eq!(rig.counter("unsupported"), 1);
        // A request longer than the model reads whole.
        let r = rig.submit(&vec![0u8; gpu::MAX_REQUEST_BYTES + 8]);
        assert_eq!(le32(&r, 0), gpu::RESP_ERR_INVALID_PARAMETER);
        assert_eq!(rig.counter("oversize_requests"), 1);
        // A resource past the size cap.
        let r = rig.submit(&words(
            gpu::CMD_RESOURCE_CREATE_2D,
            &[1, gpu::FORMAT_B8G8R8X8, u32::MAX, u32::MAX],
        ));
        assert_ne!(le32(&r, 0), gpu::RESP_OK_NODATA);
        assert_eq!(rig.counter("resources"), 0);
        // A command with no writable buffer: the device asks for a reset and the guest sees NEEDS_RESET.
        rig.put(REQ_AT, &words(gpu::CMD_GET_DISPLAY_INFO, &[]));
        rig.post(
            CTRL,
            &[(REQ_AT, u32::try_from(gpu::HDR_LEN).unwrap(), false)],
        );
        let memory = &mut rig.memory;
        rig.host.pump(memory);
        assert_eq!(rig.counter("no_response_buffer"), 1);
        assert_eq!(rig.counter("resets_requested"), 1);
        assert_ne!(rig.r(0x14, 1) & NEEDS_RESET, 0);
        // Every command the guest sent is accounted for: five reached the device.
        assert_eq!(rig.counter("commands"), 4);
    }

    #[test]
    fn a_descriptor_table_that_ends_the_ram_makes_the_gpu_chain_a_counted_refusal() {
        let mut rig = GpuRig::new();
        rig.bring_up();
        // Point the request buffer past the end of RAM: the read fails, the device answers and asks for a reset.
        rig.post(
            CTRL,
            &[(RAM as u64 - 8, 24, false), (RESP_AT, RESP_LEN, true)],
        );
        let memory = &mut rig.memory;
        rig.host.pump(memory);
        assert_eq!(rig.counter("request_unreadable"), 1);
        assert_eq!(rig.counter("resets_requested"), 1);
        assert_ne!(rig.r(0x14, 1) & NEEDS_RESET, 0);
    }

    #[test]
    fn a_device_reset_frees_the_gpu_resources_and_the_scanout() {
        let mut rig = GpuRig::new();
        rig.bring_up();
        rig.ok(&words(
            gpu::CMD_RESOURCE_CREATE_2D,
            &[1, gpu::FORMAT_B8G8R8X8, 64, 48],
        ));
        rig.ok(&words(gpu::CMD_SET_SCANOUT, &[0, 0, 64, 48, 0, 1]));
        assert!(rig.host.gpu_scanout_frame().is_some());
        // The driver writes 0 to the status register: a device reset.
        rig.w(0x14, 1, 0);
        assert_eq!(rig.host.gpu_scanout_frame(), None);
        assert_eq!(rig.counter("resources"), 0);
        assert_eq!(rig.counter("resource_bytes"), 0);
        // One from the first bring-up (it writes status 0), one from this reset.
        assert_eq!(rig.counter("resets"), 2);
        // A second session works from nothing.
        rig.bring_up();
        let r = rig.submit(&words(gpu::CMD_GET_DISPLAY_INFO, &[]));
        assert_eq!(le32(&r, 0), gpu::RESP_OK_DISPLAY_INFO);
    }

    #[test]
    fn a_gpu_notify_before_driver_ok_is_not_counted_or_served() {
        let mut rig = GpuRig::new();
        rig.w(0x3000, 2, 0);
        assert_eq!(rig.host.device_reports()[0].queue_notifies, [0, 0]);
        assert_eq!(rig.counter("commands"), 0);
    }

    #[test]
    fn the_gpu_bar_is_one_slice_that_neither_aliases_nor_leaves_the_window() {
        let mut host = PciHost::with_extras(
            &PciDevices {
                net: true,
                ..PciDevices::default()
            },
            &PciExtras {
                gpu: Some(GpuConfig {
                    width: 640,
                    height: 480,
                }),
                ..PciExtras::default()
            },
            None,
        )
        .unwrap();
        let mut memory = hvworker_sys::GuestMemory::new(1 << 20).unwrap();
        let bar = hvworker_virtio::pci::layout::BAR_SIZE;
        place(&mut host, 3, MEM64_BASE);
        place(&mut host, 4, MEM64_BASE + bar);
        // Net answers in its slice (num_queues 2), the gpu in its own (also 2: tell them apart by the config space).
        assert_eq!(host.mmio_read(MEM64_BASE + 0x12, 2, &mut memory), Some(2));
        assert_eq!(
            host.mmio_read(MEM64_BASE + bar + 0x2008, 4, &mut memory),
            Some(1),
            "num_scanouts of the gpu"
        );
        assert_eq!(
            host.mmio_read(MEM64_BASE + 0x2000, 1, &mut memory),
            Some(u64::from(NET_MAC[0])),
            "the net device's first MAC byte, not the gpu's events_read"
        );
        // Past the end of the gpu's slice nothing decodes.
        assert_eq!(host.mmio_read(MEM64_BASE + 2 * bar, 2, &mut memory), None);
        // The windows the guest may use are fixed constants: both lie above any RAM the runner accepts and below the
        // APIC pages, and the devices (at most one per slot) fit in the 64-bit window.
        const {
            assert!(MEM32_BASE + MEM32_LEN <= 0xFEC0_0000);
            assert!(MEM64_BASE >= 1 << 36);
            assert!(32 * 0x8000 <= MEM64_LEN);
        }
        assert_eq!(bar, 0x8000, "one BAR size for every device, gpu included");
    }

    #[test]
    fn a_net_mac_override_reaches_the_device_specific_configuration() {
        let mut host = PciHost::with_extras(
            &PciDevices {
                net: true,
                ..PciDevices::default()
            },
            &PciExtras {
                net_mac: Some([2, 0, 0, 0, 0, 9]),
                ..PciExtras::default()
            },
            None,
        )
        .unwrap();
        place(&mut host, 3, MEM64_BASE);
        let mut memory = hvworker_sys::GuestMemory::new(1 << 20).unwrap();
        let mac: Vec<u8> = (0..6)
            .map(|i| {
                u8::try_from(
                    host.mmio_read(MEM64_BASE + 0x2000 + i, 1, &mut memory)
                        .unwrap(),
                )
                .unwrap()
            })
            .collect();
        assert_eq!(mac, [2, 0, 0, 0, 0, 9]);
    }

    /// A backend that records what the guest sent and hands back frames queued by the test.
    #[derive(Default)]
    struct Recorder {
        sent: std::sync::Arc<std::sync::Mutex<Vec<Vec<u8>>>>,
        inbox: std::collections::VecDeque<Vec<u8>>,
    }

    impl NetBackend for Recorder {
        fn transmit(&mut self, frame: &[u8]) {
            self.sent.lock().unwrap().push(frame.to_vec());
        }

        fn poll_receive(&mut self) -> Option<Vec<u8>> {
            self.inbox.pop_front()
        }
    }

    #[test]
    fn a_caller_supplied_net_backend_replaces_the_echo() {
        let rec = Recorder::default();
        let sent = rec.sent.clone();
        let mut host = PciHost::with_extras(
            &PciDevices {
                net: true,
                ..PciDevices::default()
            },
            &PciExtras::default(),
            Some(Box::new(rec)),
        )
        .unwrap();
        place(&mut host, 3, MEM64_BASE);
        let mut rig = NetRig {
            host,
            memory: hvworker_sys::GuestMemory::new(RAM).unwrap(),
        };
        rig.bring_up([(0x1000, 0x3000, 0x4000), (0x10000, 0x12000, 0x13000)]);
        put_tx_desc(&mut rig, 0x10000, 0, 0x20000);
        rig.kick_tx(0x12000, 0, 0);
        assert_eq!(
            sent.lock().unwrap().len(),
            1,
            "the frame reached the backend"
        );
        assert_eq!(rig.counters().counter("transmitted"), 1);
        assert!(rig.host.net_frames().is_empty(), "no echo record");
    }
}
