//! The PCI host the monitor drives: a [`PciBus`] with one virtio console on it, the port I/O of configuration mechanism #1,
//! the BAR memory accesses and the MSI-X messages the device asks for. Plain data and logic, no partition: the unit tests
//! drive it the way the monitor does.
//!
//! The windows the guest may place BARs in are the constants below; [`PciHost::bridge`] is the ACPI description of them.
//! RAM is at guest-physical 0 and the runner's usual 256 MiB ends far below [`MEM32_BASE`], and `MEM64_BASE` is above any
//! RAM this runner allocates (the memory is one block starting at 0 and sized by the caller), so neither window overlaps RAM
//! or the I/O APIC / local APIC pages (`0xFEC0_0000`, `0xFEE0_0000`).

use crate::bus::{IoAccess, merge_read};
use hvworker_boot::acpi::{PciBridge, PciWindows};
use hvworker_pci::{
    BarHandler, BarHit, CONFIG_ADDRESS_PORT, CONFIG_DATA_PORT, Function, MsixMessage, PciBus,
    PciError, Space,
};
use hvworker_virtio::console::ConsoleDevice;
use hvworker_virtio::mmio::status;
use hvworker_virtio::pci::PciSetupError;
use hvworker_virtio::{GuestMemory, VirtioPciDevice};
use std::fmt;

/// The slot of the host bridge function on bus 0 (class 0x0600, "host bridge").
pub const HOST_BRIDGE_SLOT: u8 = 0;
/// Vendor id of the host bridge function: 0x1B36 (Red Hat, Inc.), unconfirmed from the author's memory.
const HOST_BRIDGE_VENDOR: u16 = 0x1B36;
/// Device id of the host bridge function: 0x0008 (the QEMU PCIe host bridge), unconfirmed from memory.
const HOST_BRIDGE_DEVICE: u16 = 0x0008;
/// The slot of the console function on bus 0.
pub const CONSOLE_SLOT: u8 = 3;
/// Base of the 32-bit window the guest may place BARs in (outside RAM, below the APIC pages).
pub const MEM32_BASE: u64 = 0xC000_0000;
/// Length of the 32-bit window: 256 MiB, ending at `0xD000_0000`.
pub const MEM32_LEN: u64 = 0x1000_0000;
/// Base of the 64-bit window: 256 GiB.
pub const MEM64_BASE: u64 = 0x40_0000_0000;
/// Length of the 64-bit window: 64 GiB.
pub const MEM64_LEN: u64 = 0x10_0000_0000;
/// Largest queue the console offers.
const QUEUE_SIZE_MAX: u16 = 256;
/// Most lines kept in the PCI log.
const LOG_LIMIT: usize = 200;

/// Why the PCI host could not be built.
#[derive(Debug)]
pub enum PciHostError {
    /// The console could not be put behind the transport.
    Setup(PciSetupError),
    /// The function could not be put on the bus.
    Bus(PciError),
}

impl fmt::Display for PciHostError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Setup(e) => write!(f, "virtio console: {e}"),
            Self::Bus(e) => write!(f, "pci bus: {e}"),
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

struct Handler<'a, 'm> {
    device: &'a mut VirtioPciDevice<ConsoleDevice>,
    mem: &'a mut VirtioMem<'m>,
}

impl BarHandler for Handler<'_, '_> {
    fn read(&mut self, hit: BarHit, data: &mut [u8]) {
        let value = self.device.bar_read(hit.offset, data.len());
        data.copy_from_slice(&value.to_le_bytes()[..data.len()]);
    }

    fn write(&mut self, hit: BarHit, data: &[u8]) {
        let mut bytes = [0u8; 8];
        let n = data.len().min(8);
        bytes[..n].copy_from_slice(&data[..n]);
        self.device
            .bar_write(hit.offset, n, u64::from_le_bytes(bytes), self.mem);
    }
}

/// The PCI bus with the console on it.
pub struct PciHost {
    bus: PciBus,
    console: VirtioPciDevice<ConsoleDevice>,
    driver_ok_seen: bool,
    /// Input held back until the guest has written to the console (an unopened `hvc` port discards what it receives).
    reply: Vec<u8>,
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
        let mut dev = ConsoleDevice::new(QUEUE_SIZE_MAX);
        dev.push_input(input);
        let console = VirtioPciDevice::new(dev).map_err(PciHostError::Setup)?;
        let function = console.function().map_err(PciHostError::Setup)?;
        let mut bus = PciBus::new();
        // Linux's mechanism #1 probe accepts the bus only if device 0 is a host bridge (or a VGA controller): without
        // this function it logs "PCI: Fatal: No config space access function found" (first run, 2026-12-19).
        let bridge = Function::builder(HOST_BRIDGE_VENDOR, HOST_BRIDGE_DEVICE)
            .class(0x06, 0x00, 0x00)
            .build()
            .map_err(PciHostError::Bus)?;
        bus.add(HOST_BRIDGE_SLOT, bridge)
            .map_err(PciHostError::Bus)?;
        bus.add(CONSOLE_SLOT, function).map_err(PciHostError::Bus)?;
        Ok(Self {
            bus,
            console,
            driver_ok_seen: false,
            reply: reply.to_vec(),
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
            device: &mut self.console,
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
        let before = self.console.device().output().len();
        let mut mem = VirtioMem(memory);
        let mut handler = Handler {
            device: &mut self.console,
            mem: &mut mem,
        };
        let hit = self.bus.bar_write(Space::Memory, gpa, data, &mut handler);
        if hit {
            self.after_access();
            let after = self.console.device().output().len();
            if after != before {
                self.note(format!(
                    "guest wrote {} console bytes (write of {size} bytes at {gpa:#x}): {:?}",
                    after - before,
                    String::from_utf8_lossy(&self.console.device().output()[before..])
                ));
            }
        }
        hit
    }

    /// Serves the queues for host-produced work (console input). Input held back for "after the guest wrote" is released
    /// here once the console has output.
    pub fn pump(&mut self, memory: &mut hvworker_sys::GuestMemory) {
        if !self.reply.is_empty() && !self.console.device().output().is_empty() {
            let reply = std::mem::take(&mut self.reply);
            let taken = self.console.device_mut().push_input(&reply);
            self.note(format!("reply of {taken} bytes released to the guest"));
        }
        let pending = self.console.device().pending_input();
        if pending > 0 {
            self.console.pump(&mut VirtioMem(memory));
            self.after_access();
            let left = self.console.device().pending_input();
            if left != pending {
                self.note(format!(
                    "{} input bytes delivered to receive buffers ({left} still waiting)",
                    pending - left
                ));
            }
        }
    }

    /// Notes the device status and records transitions in the log.
    fn after_access(&mut self) {
        let status = self.console.mmio().status();
        if status & status::DRIVER_OK != 0 && !self.driver_ok_seen {
            self.driver_ok_seen = true;
            self.note("virtio console reached DRIVER_OK".to_string());
        }
    }

    /// The MSI-X messages to inject now: what the device raised since the last call, and the vectors the guest has
    /// just unmasked.
    pub fn take_messages(&mut self) -> Vec<MsixMessage> {
        let Some(function) = self.bus.function_mut(CONSOLE_SLOT) else {
            return Vec::new();
        };
        let interrupts = self.console.take_interrupts(function);
        let mut messages = interrupts.messages;
        if let Some(function) = self.bus.function_mut(CONSOLE_SLOT) {
            messages.extend(function.msix_drain_pending().into_iter().map(|p| p.1));
        }
        if interrupts.intx {
            self.dropped += 1;
            self.note("INTx requested (not delivered: no I/O APIC)".to_string());
        }
        messages
    }

    /// The function on the bus.
    #[must_use]
    pub fn function(&self) -> Option<&Function> {
        self.bus.function(CONSOLE_SLOT)
    }

    /// The device status register as the driver left it.
    #[must_use]
    pub fn status(&self) -> u32 {
        self.console.mmio().status()
    }

    /// Whether the driver has set DRIVER_OK at any time.
    #[must_use]
    pub fn driver_ok_seen(&self) -> bool {
        self.driver_ok_seen
    }

    /// Everything the guest has written to the console.
    #[must_use]
    pub fn output(&self) -> &[u8] {
        self.console.device().output()
    }

    /// Bytes of host input the guest has not yet received.
    #[must_use]
    pub fn pending_input(&self) -> usize {
        self.console.device().pending_input()
    }

    /// Queues host input for the guest.
    pub fn push_input(&mut self, bytes: &[u8]) -> usize {
        self.console.device_mut().push_input(bytes)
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

    #[test]
    fn the_mechanism_one_ports_are_claimed_and_nothing_else() {
        for p in 0xCF8..=0xCFF {
            assert!(PciHost::claims_port(p), "{p:#x}");
        }
        assert!(!PciHost::claims_port(0xCF7));
        assert!(!PciHost::claims_port(0xD00));
        assert!(!PciHost::claims_port(0x3f8));
    }

    #[test]
    fn the_console_is_found_by_a_scan_through_the_ports() {
        let mut host = PciHost::new(&[], &[]).unwrap();
        let mut found = Vec::new();
        for slot in 0..32u64 {
            host.port_io(0xCF8, port(true, 4), 0x8000_0000 | slot << 11);
            let id = host.port_io(0xCFC, port(false, 4), 0) & 0xffff_ffff;
            if id != 0xffff_ffff {
                found.push((slot, id));
            }
        }
        assert_eq!(found, [(0, 0x0008_1b36), (3, 0x1043_1af4)]);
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
}
