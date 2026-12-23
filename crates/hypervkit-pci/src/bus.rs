//! The bus: 32 device slots of one function each, mechanism #1 and ECAM access, and BAR decoding.

use crate::address::{
    CONFIG_ADDRESS_PORT, CONFIG_DATA_PORT, ConfigAddress, ECAM_BYTES_PER_BUS, EcamAddress,
};
use crate::function::{Function, PciError, Space};

/// Which part of a BAR an access hit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HitTarget {
    /// Device registers: forwarded to the [`BarHandler`].
    Bar,
    /// The MSI-X table; the bus serves it itself.
    MsixTable,
    /// The MSI-X pending bit array; the bus serves it itself.
    MsixPba,
}

/// The result of decoding an address: slot, BAR index and byte offset into that BAR.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BarHit {
    /// Device number (slot) of the function.
    pub device: u8,
    /// BAR index 0..=5.
    pub bar: u8,
    /// Offset of the access from the BAR base.
    pub offset: u64,
    /// Whether the access is device registers or MSI-X structures.
    pub target: HitTarget,
}

/// The device behind the BARs. The bus calls it only for [`HitTarget::Bar`] hits.
pub trait BarHandler {
    /// Fill `data` with the bytes at `hit.offset` of the BAR.
    fn read(&mut self, hit: BarHit, data: &mut [u8]);
    /// Store `data` at `hit.offset` of the BAR.
    fn write(&mut self, hit: BarHit, data: &[u8]);
}

/// Up to 32 single-function devices on bus 0, plus the mechanism #1 address latch.
#[derive(Clone, Debug)]
pub struct PciBus {
    devices: [Option<Function>; 32],
    address: u32,
}

impl Default for PciBus {
    fn default() -> Self {
        Self::new()
    }
}

const fn ones(size: usize) -> u32 {
    if size >= 4 {
        u32::MAX
    } else {
        (1 << (8 * size)) - 1
    }
}

impl PciBus {
    /// An empty bus.
    pub fn new() -> Self {
        Self {
            devices: std::array::from_fn(|_| None),
            address: 0,
        }
    }

    /// Put `function` in slot `device` (0..=31).
    pub fn add(&mut self, device: u8, function: Function) -> Result<(), PciError> {
        let slot = self
            .devices
            .get_mut(usize::from(device))
            .ok_or(PciError::BadDevice(device))?;
        if slot.is_some() {
            return Err(PciError::DeviceInUse(device));
        }
        *slot = Some(function);
        Ok(())
    }

    /// The function in slot `device`.
    pub fn function(&self, device: u8) -> Option<&Function> {
        self.devices.get(usize::from(device))?.as_ref()
    }

    /// Mutable access to the function in slot `device`.
    pub fn function_mut(&mut self, device: u8) -> Option<&mut Function> {
        self.devices.get_mut(usize::from(device))?.as_mut()
    }

    /// Read configuration space. Bus 1 and above, function 1 and above (devices are single-function) and empty
    /// slots all read all-ones for the access width: 0xFF, 0xFFFF or 0xFFFF_FFFF (a vendor id of 0xFFFF is what
    /// a Linux probe takes for "no device"; unconfirmed against the PCI specification).
    pub fn config_read(&self, bus: u8, device: u8, function: u8, offset: u16, size: usize) -> u32 {
        match self.present(bus, device, function) {
            Some(f) => f.config_read(offset, size),
            None => ones(size),
        }
    }

    /// Write configuration space; ignored when no function is there.
    pub fn config_write(
        &mut self,
        bus: u8,
        device: u8,
        function: u8,
        offset: u16,
        size: usize,
        value: u32,
    ) {
        if bus == 0 && function == 0 {
            if let Some(f) = self.function_mut(device) {
                f.config_write(offset, size, value);
            }
        }
    }

    fn present(&self, bus: u8, device: u8, function: u8) -> Option<&Function> {
        if bus != 0 || function != 0 {
            return None;
        }
        self.function(device)
    }

    /// An `IN` from `port` of `size` 1, 2 or 4 bytes. `None` when the port is not `0xCF8..=0xCFF`. The address
    /// latch reads back what was written; the data window reads configuration space at the latched register plus
    /// the byte lane of the port, or all-ones when the enable bit is clear.
    pub fn io_read(&self, port: u16, size: usize) -> Option<u32> {
        let lane = Self::lane(port, CONFIG_ADDRESS_PORT, size);
        if let Some(lane) = lane {
            return Some((self.address >> (8 * lane)) & ones(size));
        }
        let lane = Self::lane(port, CONFIG_DATA_PORT, size)?;
        let a = ConfigAddress::from_raw(self.address);
        if !a.enabled() {
            return Some(ones(size));
        }
        let off = u16::from(a.register()) + lane as u16;
        Some(self.config_read(a.bus(), a.device(), a.function(), off, size))
    }

    /// An `OUT` to `port`. Returns whether the port belongs to the bus.
    pub fn io_write(&mut self, port: u16, size: usize, value: u32) -> bool {
        if let Some(lane) = Self::lane(port, CONFIG_ADDRESS_PORT, size) {
            let m = ones(size) << (8 * lane);
            self.address = (self.address & !m) | ((value << (8 * lane)) & m);
            return true;
        }
        let Some(lane) = Self::lane(port, CONFIG_DATA_PORT, size) else {
            return false;
        };
        let a = ConfigAddress::from_raw(self.address);
        if a.enabled() {
            let off = u16::from(a.register()) + lane as u16;
            self.config_write(a.bus(), a.device(), a.function(), off, size, value);
        }
        true
    }

    /// Byte lane of `port` within the four-port window at `base`, if an access of `size` fits there.
    fn lane(port: u16, base: u16, size: usize) -> Option<usize> {
        let lane = usize::from(port.checked_sub(base)?);
        (lane < 4 && matches!(size, 1 | 2 | 4) && lane + size <= 4).then_some(lane)
    }

    /// A load from the ECAM window at `offset` bytes from its base.
    pub fn ecam_read(&self, offset: u64, size: usize) -> u32 {
        let a = EcamAddress::decode(offset);
        self.config_read(a.bus, a.device, a.function, a.offset, size)
    }

    /// A store to the ECAM window.
    pub fn ecam_write(&mut self, offset: u64, size: usize, value: u32) {
        let a = EcamAddress::decode(offset);
        self.config_write(a.bus, a.device, a.function, a.offset, size, value);
    }

    /// Size of an ECAM window covering bus 0 only.
    pub const fn ecam_window_size() -> u64 {
        ECAM_BYTES_PER_BUS
    }

    /// Which function and BAR decode an access of `len` bytes at `addr` in `space`, given the command register
    /// enables and wherever the guest has currently placed each BAR. The whole access must lie inside one BAR;
    /// where BARs overlap the lowest device, then lowest BAR index, wins.
    pub fn decode(&self, space: Space, addr: u64, len: u64) -> Option<BarHit> {
        let end = addr.checked_add(len)?;
        for (dev, f) in self.devices.iter().enumerate() {
            let Some(f) = f else { continue };
            for bar in 0..6 {
                let Some(r) = f.bar_range(bar) else { continue };
                if r.space != space || addr < r.base || end > r.base.saturating_add(r.size) {
                    continue;
                }
                let offset = addr - r.base;
                return Some(BarHit {
                    device: dev as u8,
                    bar: bar as u8,
                    offset,
                    target: Self::classify(f, bar as u8, offset, len),
                });
            }
        }
        None
    }

    fn classify(f: &Function, bar: u8, offset: u64, len: u64) -> HitTarget {
        let Some(t) = f.msix_table() else {
            return HitTarget::Bar;
        };
        let within = |loc: Option<(u8, u32)>, bytes: u64| {
            loc.is_some_and(|(b, o)| {
                b == bar && offset >= u64::from(o) && offset + len <= u64::from(o) + bytes
            })
        };
        if within(f.msix_table_location(), t.table_bytes()) {
            HitTarget::MsixTable
        } else if within(f.msix_pba_location(), t.pba_bytes()) {
            HitTarget::MsixPba
        } else {
            HitTarget::Bar
        }
    }

    /// Serve a guest load: decode, then answer from the MSI-X structures or `handler`. Returns false when no BAR
    /// decodes the access (the caller treats it as unclaimed).
    pub fn bar_read(
        &self,
        space: Space,
        addr: u64,
        data: &mut [u8],
        handler: &mut dyn BarHandler,
    ) -> bool {
        let Some(hit) = self.decode(space, addr, data.len() as u64) else {
            return false;
        };
        let f = self.function(hit.device).expect("decoded");
        match hit.target {
            HitTarget::Bar => handler.read(hit, data),
            HitTarget::MsixTable => {
                let (_, o) = f.msix_table_location().expect("msix");
                f.msix_table()
                    .expect("msix")
                    .read(hit.offset - u64::from(o), data);
            }
            HitTarget::MsixPba => {
                let (_, o) = f.msix_pba_location().expect("msix");
                f.msix_table()
                    .expect("msix")
                    .pba_read(hit.offset - u64::from(o), data);
            }
        }
        true
    }

    /// Serve a guest store. A write to the PBA is ignored. After a store to the MSI-X table or message control
    /// the caller should call [`Function::msix_drain_pending`].
    pub fn bar_write(
        &mut self,
        space: Space,
        addr: u64,
        data: &[u8],
        handler: &mut dyn BarHandler,
    ) -> bool {
        let Some(hit) = self.decode(space, addr, data.len() as u64) else {
            return false;
        };
        match hit.target {
            HitTarget::Bar => handler.write(hit, data),
            HitTarget::MsixTable => {
                let f = self.function_mut(hit.device).expect("decoded");
                let (_, o) = f.msix_table_location().expect("msix");
                f.msix_table_mut()
                    .expect("msix")
                    .write(hit.offset - u64::from(o), data);
            }
            HitTarget::MsixPba => {}
        }
        true
    }
}
