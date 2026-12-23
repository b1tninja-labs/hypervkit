//! The virtio-pci modern transport (`virtio:virtio-1.4§4.1`) over any [`VirtioDevice`]: the PCI identity and the
//! five-capability layout of one memory BAR, the common configuration register file, the notify region, the ISR
//! status byte, the device-specific configuration window and MSI-X routing.
//!
//! Like the rest of this crate it does no I/O. `hypervkit_pci::PciBus` owns the [`Function`] (the configuration
//! space, the BAR and the MSI-X table); this type owns what the BAR decodes to. A caller wires them together:
//!
//! 1. [`VirtioPciDevice::function`] builds the `Function` to put on the bus; the caller keeps the returned device
//!    next to it.
//! 2. A `BarHandler` forwards [`HitTarget::Bar`](hypervkit_pci::HitTarget::Bar) accesses to
//!    [`VirtioPciDevice::bar_read`] and [`VirtioPciDevice::bar_write`] (the bus itself serves the MSI-X table and
//!    PBA, which sit in the same BAR).
//! 3. After any access, and after the host fed the device ([`VirtioPciDevice::pump`],
//!    [`VirtioPciDevice::config_changed`]), the caller passes the bus's `Function` to
//!    [`VirtioPciDevice::take_interrupts`] and delivers the returned MSI-X messages (or drives INT#x from
//!    [`Interrupts::intx`]). The split exists because a `BarHandler` runs while the bus is borrowed, so the
//!    device cannot reach the `Function` there.
//!
//! Sources: `virtio:virtio-1.4§4.1.2` (identity), `§4.1.3` (access widths), `§4.1.4` (capabilities and the
//! structures), `§4.1.5` (MSI-X vector mapping, notifications), `§2.1` and `§3.1.1` (status and initialisation).
//! The PCI Local Bus Specification is not in the catalogue; every PCI-level statement (class code values, the PCI
//! status interrupt bit) is marked unconfirmed where it is used.

// Queue indices and counts are below 256 (checked in `new`), and config offsets below `DEVICE_LEN`.
#![allow(clippy::cast_possible_truncation, clippy::cast_lossless)]

use std::fmt;

use hypervkit_pci::{BarSpec, Function, MsixConfig, MsixMessage, PciError, VirtioCap};

use crate::device::VirtioDevice;
use crate::mmio::{F_EVENT_IDX, F_INDIRECT_DESC, MmioDevice, MmioEvent, reg};
use crate::queue::Queue;
use hypervkit_mem::GuestMemory;

/// What a BAR write asks of the caller; the same events as the MMIO transport, with `QueueNotify` already
/// served against the guest memory.
pub type PciEvent = MmioEvent;

/// PCI vendor ID of every virtio device (`virtio:virtio-1.4§4.1.2.1`).
pub const VENDOR_ID: u16 = 0x1AF4;
/// A non-transitional device's PCI device ID is this plus the virtio device ID (`virtio:virtio-1.4§4.1.2.1`).
pub const DEVICE_ID_BASE: u16 = 0x1040;
/// Largest virtio device ID with a PCI device ID in `0x1040..=0x107f` (`virtio:virtio-1.4§4.1.2`).
pub const MAX_DEVICE_ID: u32 = 0x3f;
/// Vector value that disables an event (`virtio:virtio-1.4§4.1.5.1.2`, VIRTIO_MSI_NO_VECTOR).
pub const NO_VECTOR: u16 = 0xFFFF;
/// The BAR that holds every structure (this transport's choice; the capabilities say so).
pub const BAR: u8 = 0;

/// `cfg_type` values of `struct virtio_pci_cap` (`virtio:virtio-1.4§4.1.4`).
pub mod cfg_type {
    /// VIRTIO_PCI_CAP_COMMON_CFG.
    pub const COMMON: u8 = 1;
    /// VIRTIO_PCI_CAP_NOTIFY_CFG.
    pub const NOTIFY: u8 = 2;
    /// VIRTIO_PCI_CAP_ISR_CFG.
    pub const ISR: u8 = 3;
    /// VIRTIO_PCI_CAP_DEVICE_CFG.
    pub const DEVICE: u8 = 4;
    /// VIRTIO_PCI_CAP_PCI_CFG (not offered by this transport).
    pub const PCI_CFG: u8 = 5;
}

/// Where each structure sits in [`BAR`]. The layout is this crate's choice; the specification only fixes the
/// alignments (common 4, notify 2, ISR none, device 4: `virtio:virtio-1.4§4.1.4.3.1`, `§4.1.4.4.1`, `§4.1.4.5`,
/// `§4.1.4.6.1`).
pub mod layout {
    /// Offset of the common configuration structure.
    pub const COMMON: u64 = 0x0000;
    /// Length reported for it: `struct virtio_pci_common_cfg` through `admin_queue_num`, 0x40 bytes
    /// (`virtio:virtio-1.4§4.1.4.3`).
    pub const COMMON_LEN: u64 = 0x40;
    /// Offset of the ISR status structure.
    pub const ISR: u64 = 0x1000;
    /// Length reported for it (the specification asks for at least one byte).
    pub const ISR_LEN: u64 = 4;
    /// Offset of the device-specific configuration.
    pub const DEVICE: u64 = 0x2000;
    /// Length reported for it.
    pub const DEVICE_LEN: u64 = 0x100;
    /// Offset of the notification structure.
    pub const NOTIFY: u64 = 0x3000;
    /// `notify_off_multiplier`: queue `n` is notified at `NOTIFY + 4 * n` (`virtio:virtio-1.4§4.1.4.4`; an even
    /// power of two as `§4.1.4.4.1` requires).
    pub const NOTIFY_OFF_MULTIPLIER: u32 = 4;
    /// Offset of the MSI-X table (16 bytes per vector).
    pub const MSIX_TABLE: u64 = 0x4000;
    /// Offset of the MSI-X pending bit array.
    pub const MSIX_PBA: u64 = 0x5000;
    /// Size of the BAR (a power of two).
    pub const BAR_SIZE: u64 = 0x8000;
    /// Most vectors the table region holds: one for configuration changes and one per queue.
    pub const MAX_VECTORS: u64 = (MSIX_PBA - MSIX_TABLE) / 16;
}

/// Byte offsets inside the common configuration structure (`virtio:virtio-1.4§4.1.4.3`).
pub mod common {
    /// `device_feature_select`, le32.
    pub const DEVICE_FEATURE_SELECT: u64 = 0x00;
    /// `device_feature`, le32.
    pub const DEVICE_FEATURE: u64 = 0x04;
    /// `driver_feature_select`, le32.
    pub const DRIVER_FEATURE_SELECT: u64 = 0x08;
    /// `driver_feature`, le32.
    pub const DRIVER_FEATURE: u64 = 0x0c;
    /// `config_msix_vector`, le16.
    pub const CONFIG_MSIX_VECTOR: u64 = 0x10;
    /// `num_queues`, le16.
    pub const NUM_QUEUES: u64 = 0x12;
    /// `device_status`, u8.
    pub const DEVICE_STATUS: u64 = 0x14;
    /// `config_generation`, u8.
    pub const CONFIG_GENERATION: u64 = 0x15;
    /// `queue_select`, le16.
    pub const QUEUE_SELECT: u64 = 0x16;
    /// `queue_size`, le16.
    pub const QUEUE_SIZE: u64 = 0x18;
    /// `queue_msix_vector`, le16.
    pub const QUEUE_MSIX_VECTOR: u64 = 0x1a;
    /// `queue_enable`, le16.
    pub const QUEUE_ENABLE: u64 = 0x1c;
    /// `queue_notify_off`, le16.
    pub const QUEUE_NOTIFY_OFF: u64 = 0x1e;
    /// `queue_desc`, le64.
    pub const QUEUE_DESC: u64 = 0x20;
    /// `queue_driver`, le64.
    pub const QUEUE_DRIVER: u64 = 0x28;
    /// `queue_device`, le64.
    pub const QUEUE_DEVICE: u64 = 0x30;
    /// `queue_notif_config_data`, le16 (reads zero: VIRTIO_F_NOTIF_CONFIG_DATA is not offered).
    pub const QUEUE_NOTIF_CONFIG_DATA: u64 = 0x38;
    /// `queue_reset`, le16 (reads zero: VIRTIO_F_RING_RESET is not offered).
    pub const QUEUE_RESET: u64 = 0x3a;
    /// `admin_queue_index`, le16 (reads zero).
    pub const ADMIN_QUEUE_INDEX: u64 = 0x3c;
    /// `admin_queue_num`, le16 (reads zero).
    pub const ADMIN_QUEUE_NUM: u64 = 0x3e;
}

/// ISR status bits (`virtio:virtio-1.4§4.1.4.5`).
pub mod isr {
    /// Queue interrupt.
    pub const QUEUE: u8 = 1;
    /// Device configuration interrupt.
    pub const CONFIG: u8 = 2;
}

/// Why a device cannot be put behind this transport.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PciSetupError {
    /// The virtio device ID is above [`MAX_DEVICE_ID`], so it has no non-transitional PCI device ID.
    BadDeviceId(u32),
    /// More queues than the MSI-X table region holds a vector for (one extra vector serves configuration
    /// changes), or none.
    BadQueueCount(usize),
    /// The PCI function could not be built.
    Pci(PciError),
}

impl fmt::Display for PciSetupError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadDeviceId(id) => write!(f, "virtio device id {id} has no PCI device id"),
            Self::BadQueueCount(n) => write!(f, "{n} queues cannot be given MSI-X vectors"),
            Self::Pci(e) => write!(f, "PCI function: {e}"),
        }
    }
}

impl std::error::Error for PciSetupError {}

impl From<PciError> for PciSetupError {
    fn from(e: PciError) -> Self {
        Self::Pci(e)
    }
}

/// The interrupts a caller has to act on after [`VirtioPciDevice::take_interrupts`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Interrupts {
    /// MSI-X messages to inject, one per distinct vector.
    pub messages: Vec<MsixMessage>,
    /// Whether INT#x should be asserted: MSI-X is off and the ISR status is non-zero. The line stays up until
    /// the driver reads the ISR byte (`virtio:virtio-1.4§4.1.4.5`).
    pub intx: bool,
}

/// A virtio device `D` behind the virtio-pci modern transport.
#[derive(Debug)]
pub struct VirtioPciDevice<D> {
    dev: D,
    mmio: MmioDevice,
    queues: Vec<Option<Queue>>,
    queue_max: Vec<u16>,
    queue_size: Vec<u16>,
    queue_vector: Vec<u16>,
    queue_addr: Vec<[u64; 3]>,
    config_vector: u16,
    device_feature_select: u32,
    driver_feature_select: u32,
    queue_select: u16,
    isr: u8,
    pending_config: bool,
    pending_queues: Vec<bool>,
    more_work: bool,
    resets_requested: u64,
    queue_enable_zero_ignored: u64,
}

impl<D: VirtioDevice> VirtioPciDevice<D> {
    /// Put `dev` behind the transport. Offers VIRTIO_F_VERSION_1 plus the device's own features
    /// (`virtio:virtio-1.4§6.2`).
    pub fn new(dev: D) -> Result<Self, PciSetupError> {
        let id = dev.device_id();
        if id > MAX_DEVICE_ID {
            return Err(PciSetupError::BadDeviceId(id));
        }
        let max = dev.queue_max();
        let n = max.len();
        if n == 0 || n as u64 + 1 > layout::MAX_VECTORS {
            return Err(PciSetupError::BadQueueCount(n));
        }
        let mut mmio = MmioDevice::new(id, u32::from(VENDOR_ID), dev.device_features(), &max, &[]);
        let queue_max = (0..n)
            .map(|q| {
                mmio.write(reg::QUEUE_SEL, 4, q as u64);
                u16::try_from(mmio.read(reg::QUEUE_SIZE_MAX, 4)).unwrap_or(0)
            })
            .collect::<Vec<_>>();
        mmio.write(reg::QUEUE_SEL, 4, 0);
        let mut d = Self {
            dev,
            mmio,
            queues: (0..n).map(|_| None).collect(),
            queue_max,
            queue_size: vec![0; n],
            queue_vector: vec![NO_VECTOR; n],
            queue_addr: vec![[0; 3]; n],
            config_vector: NO_VECTOR,
            device_feature_select: 0,
            driver_feature_select: 0,
            queue_select: 0,
            isr: 0,
            pending_config: false,
            pending_queues: vec![false; n],
            more_work: false,
            resets_requested: 0,
            queue_enable_zero_ignored: 0,
        };
        d.init_queue_sizes();
        Ok(d)
    }

    /// The PCI function to add to the bus: vendor [`VENDOR_ID`], device `0x1040 + id`, revision 1, subsystem
    /// device `0x40 + id` (all three per `virtio:virtio-1.4§4.1.2.1`), one 64-bit memory BAR ([`BAR`]) holding
    /// the structures at [`layout`], the common, notify, ISR and device-specific capabilities in that order,
    /// and an MSI-X capability with one vector per queue plus one for configuration changes, its table and PBA
    /// in the same BAR. The PCI configuration access capability (`virtio:virtio-1.4§4.1.4.9`) is not offered.
    pub fn function(&self) -> Result<Function, PciSetupError> {
        let id = u16::try_from(self.dev.device_id())
            .map_err(|_| PciSetupError::BadDeviceId(self.dev.device_id()))?;
        let (base, sub, prog) = self.dev.pci_class();
        let n = self.queues.len() as u64;
        let cap = |cfg_type, offset, length| {
            VirtioCap {
                cfg_type,
                bar: BAR,
                id: 0,
                offset: u32::try_from(offset).unwrap_or(0),
                length: u32::try_from(length).unwrap_or(0),
            }
            .body()
        };
        let mut notify = cap(
            cfg_type::NOTIFY,
            layout::NOTIFY,
            (n * u64::from(layout::NOTIFY_OFF_MULTIPLIER)).max(4),
        )
        .to_vec();
        notify.extend_from_slice(&layout::NOTIFY_OFF_MULTIPLIER.to_le_bytes());
        let f = Function::builder(VENDOR_ID, DEVICE_ID_BASE + id)
            .class(base, sub, prog)
            .revision(1)
            .subsystem(VENDOR_ID, 0x40 + id)
            .interrupt_pin(1)
            .bar(BAR, BarSpec::mem64(layout::BAR_SIZE, false))
            .vendor_capability(&cap(cfg_type::COMMON, layout::COMMON, layout::COMMON_LEN))
            .vendor_capability(&notify)
            .vendor_capability(&cap(cfg_type::ISR, layout::ISR, layout::ISR_LEN))
            .vendor_capability(&cap(cfg_type::DEVICE, layout::DEVICE, layout::DEVICE_LEN))
            .msix(MsixConfig {
                table_size: u16::try_from(n + 1)
                    .map_err(|_| PciSetupError::BadQueueCount(self.queues.len()))?,
                table_bir: BAR,
                table_offset: u32::try_from(layout::MSIX_TABLE).unwrap_or(0),
                pba_bir: BAR,
                pba_offset: u32::try_from(layout::MSIX_PBA).unwrap_or(0),
            })
            .build()?;
        Ok(f)
    }

    /// The device behind the transport.
    pub fn device(&self) -> &D {
        &self.dev
    }

    /// Mutable access, for the host side of the device (console input, say). Call [`Self::pump`] afterwards.
    pub fn device_mut(&mut self) -> &mut D {
        &mut self.dev
    }

    /// The register state machine (status, features, queue layout), for inspection.
    pub fn mmio(&self) -> &MmioDevice {
        &self.mmio
    }

    /// The ISR status byte as it stands (reading it through the BAR clears it).
    pub fn isr_status(&self) -> u8 {
        self.isr
    }

    /// Whether the last service call of any queue stopped at its work budget with work waiting; cleared at the
    /// start of the next [`Self::pump`]. A host that sees it should pump again.
    pub fn more_work(&self) -> bool {
        self.more_work
    }

    /// Times the device asked for a reset (DEVICE_NEEDS_RESET) since it was created, for any reason.
    pub fn resets_requested(&self) -> u64 {
        self.resets_requested
    }

    /// Writes of 0 to `queue_enable` that were ignored (the driver must not disable a queue, and
    /// VIRTIO_F_RING_RESET is not offered).
    pub fn queue_enable_zero_ignored(&self) -> u64 {
        self.queue_enable_zero_ignored
    }

    /// Number of MSI-X vectors the capability advertises.
    pub fn vector_count(&self) -> usize {
        self.queues.len() + 1
    }

    fn init_queue_sizes(&mut self) {
        // "On reset, [queue_size] specifies the maximum queue size supported by the device"
        // (`virtio:virtio-1.4§4.1.4.3`).
        for q in 0..self.queues.len() {
            self.mmio.write(reg::QUEUE_SEL, 4, q as u64);
            let max = self.queue_max[q];
            if max != 0 {
                self.mmio.write(reg::QUEUE_SIZE, 4, u64::from(max));
            }
            self.queue_size[q] = max;
        }
        self.mmio.write(reg::QUEUE_SEL, 4, 0);
    }

    fn reset_state(&mut self) {
        self.queues.fill_with(|| None);
        // "The device MUST have all queue and configuration change events ... unmapped upon reset"
        // (`virtio:virtio-1.4§4.1.5.1.2.1`).
        self.queue_vector.fill(NO_VECTOR);
        self.queue_addr.fill([0; 3]);
        self.config_vector = NO_VECTOR;
        self.device_feature_select = 0;
        self.driver_feature_select = 0;
        self.queue_select = 0;
        self.isr = 0;
        self.pending_config = false;
        self.pending_queues.fill(false);
        self.more_work = false;
        self.init_queue_sizes();
        self.dev.reset();
    }

    fn selected(&self) -> Option<usize> {
        let q = usize::from(self.queue_select);
        (q < self.queues.len()).then_some(q)
    }

    fn driver_feature_window(&self) -> u64 {
        match self.driver_feature_select {
            0 => self.mmio.driver_features() & 0xffff_ffff,
            1 => self.mmio.driver_features() >> 32,
            _ => 0,
        }
    }

    /// A load from the BAR at `offset`. Accesses follow the widths of `virtio:virtio-1.4§4.1.3.1`: 8-bit for
    /// 8-bit fields, 16-bit aligned for 16-bit fields, 32-bit aligned for 32-bit and 64-bit fields (a 64-bit
    /// access to a 64-bit field is accepted too). Anything else, and anything outside the structures, reads zero.
    /// A read of the ISR byte returns it and clears it (`virtio:virtio-1.4§4.1.4.5.1`).
    pub fn bar_read(&mut self, offset: u64, size: usize) -> u64 {
        if let Some(o) = rel(offset, layout::COMMON, layout::COMMON_LEN) {
            self.common_read(o, size)
        } else if rel(offset, layout::ISR, layout::ISR_LEN).is_some() {
            std::mem::take(&mut self.isr).into()
        } else if let Some(o) = rel(offset, layout::DEVICE, layout::DEVICE_LEN) {
            self.device_read(o, size)
        } else {
            0
        }
    }

    fn common_read(&self, o: u64, size: usize) -> u64 {
        let sel = self.selected();
        let q = |f: &dyn Fn(usize) -> u64| sel.map_or(0, f);
        match (o, size) {
            (common::DEVICE_FEATURE_SELECT, 4) => self.device_feature_select.into(),
            (common::DEVICE_FEATURE, 4) => self.mmio.read(reg::DEVICE_FEATURES, 4),
            (common::DRIVER_FEATURE_SELECT, 4) => self.driver_feature_select.into(),
            (common::DRIVER_FEATURE, 4) => self.driver_feature_window(),
            (common::CONFIG_MSIX_VECTOR, 2) => self.config_vector.into(),
            (common::NUM_QUEUES, 2) => self.queues.len() as u64,
            (common::DEVICE_STATUS, 1) => self.mmio.status() as u64 & 0xff,
            (common::CONFIG_GENERATION, 1) => self.mmio.read(reg::CONFIG_GENERATION, 4) & 0xff,
            (common::QUEUE_SELECT, 2) => self.queue_select.into(),
            (common::QUEUE_SIZE, 2) => q(&|i| self.queue_size[i].into()),
            (common::QUEUE_MSIX_VECTOR, 2) => {
                sel.map_or(NO_VECTOR.into(), |i| self.queue_vector[i].into())
            }
            (common::QUEUE_ENABLE, 2) => {
                q(&|i| u64::from(self.mmio.queue_layout(i as u16).is_some()))
            }
            (common::QUEUE_NOTIFY_OFF, 2) => q(&|i| i as u64), // `queue_notify_off` = queue index
            (o @ (common::QUEUE_DESC | common::QUEUE_DRIVER | common::QUEUE_DEVICE), 4 | 8) => {
                q(&|i| self.queue_addr[i][((o - common::QUEUE_DESC) / 8) as usize])
                    & if size == 4 { 0xffff_ffff } else { u64::MAX }
            }
            (o @ (0x24 | 0x2c | 0x34), 4) => {
                q(&|i| self.queue_addr[i][((o - 4 - common::QUEUE_DESC) / 8) as usize] >> 32)
            }
            _ => 0,
        }
    }

    fn device_read(&self, o: u64, size: usize) -> u64 {
        if !matches!(size, 1 | 2 | 4 | 8) {
            return 0;
        }
        // Only a feature set the device accepted (FEATURES_OK) shapes the configuration the driver reads.
        let cfg = self.dev.config(self.mmio.accepted_features());
        (0..size).fold(0u64, |v, i| {
            let b = usize::try_from(o)
                .ok()
                .and_then(|o| cfg.get(o + i))
                .copied()
                .unwrap_or(0);
            v | u64::from(b) << (8 * i)
        })
    }

    /// A store to the BAR. A write of a queue's notify address is an available buffer notification
    /// (`virtio:virtio-1.4§4.1.5.2`): it is served at once against `mem`, and the queue is taken from the
    /// address (`(offset - notify) / multiplier`), not from the value, because the multiplier is not zero. The
    /// device-specific configuration accepts writes at any time (the console's `emerg_wr` needs that,
    /// `virtio:virtio-1.4§5.3.5.1`) and forwards them to [`VirtioDevice::config_write`].
    pub fn bar_write(
        &mut self,
        offset: u64,
        size: usize,
        value: u64,
        mem: &mut dyn GuestMemory,
    ) -> PciEvent {
        if let Some(o) = rel(offset, layout::COMMON, layout::COMMON_LEN) {
            self.common_write(o, size, value)
        } else if let Some(o) = rel(offset, layout::NOTIFY, self.notify_len()) {
            if !matches!(size, 2 | 4) {
                return PciEvent::Ignored;
            }
            let queue = o / u64::from(layout::NOTIFY_OFF_MULTIPLIER);
            let event = self.mmio.write(reg::QUEUE_NOTIFY, 4, queue);
            if let PciEvent::QueueNotify(q) = event {
                self.service_queue(usize::from(q), mem);
            }
            event
        } else if let Some(o) = rel(offset, layout::DEVICE, layout::DEVICE_LEN) {
            self.device_write(o, size, value)
        } else {
            PciEvent::Ignored
        }
    }

    fn notify_len(&self) -> u64 {
        (self.queues.len() as u64 * u64::from(layout::NOTIFY_OFF_MULTIPLIER)).max(4)
    }

    fn device_write(&mut self, o: u64, size: usize, value: u64) -> PciEvent {
        let (Ok(off), true) = (usize::try_from(o), matches!(size, 1 | 2 | 4 | 8)) else {
            return PciEvent::Ignored;
        };
        let len = self.dev.config(0).len();
        if off + size > len {
            return PciEvent::Ignored;
        }
        self.dev.config_write(off, &value.to_le_bytes()[..size]);
        PciEvent::ConfigWrite {
            offset: off as u32,
            len: size as u8,
        }
    }

    fn common_write(&mut self, o: u64, size: usize, value: u64) -> PciEvent {
        let v32 = (value & 0xffff_ffff) as u32;
        let v16 = (value & 0xffff) as u16;
        match (o, size) {
            (common::DEVICE_FEATURE_SELECT, 4) => {
                self.device_feature_select = v32;
                self.mmio.write(reg::DEVICE_FEATURES_SEL, 4, value)
            }
            (common::DRIVER_FEATURE_SELECT, 4) => {
                self.driver_feature_select = v32;
                self.mmio.write(reg::DRIVER_FEATURES_SEL, 4, value)
            }
            (common::DRIVER_FEATURE, 4) => self.mmio.write(reg::DRIVER_FEATURES, 4, value),
            (common::CONFIG_MSIX_VECTOR, 2) => {
                // A vector outside the table is a mapping failure, reported by reading NO_VECTOR back
                // (`virtio:virtio-1.4§4.1.5.1.2.1`).
                self.config_vector = self.valid_vector(v16);
                PciEvent::None
            }
            (common::DEVICE_STATUS, 1) => {
                let was_live = self.mmio.driver_ok();
                let event = self.mmio.write(reg::STATUS, 4, value & 0xff);
                if event == PciEvent::Reset {
                    self.reset_state();
                } else if !was_live && self.mmio.driver_ok() {
                    // The feature set is frozen and validated by now: build the queues that were enabled.
                    self.build_ready_queues();
                }
                event
            }
            (common::QUEUE_SELECT, 2) => {
                self.queue_select = v16;
                self.mmio.write(reg::QUEUE_SEL, 4, u64::from(v16))
            }
            (common::QUEUE_SIZE, 2) => {
                let event = self.mmio.write(reg::QUEUE_SIZE, 4, u64::from(v16));
                if let (Some(i), true) = (self.selected(), event != PciEvent::Ignored) {
                    self.queue_size[i] = v16;
                }
                event
            }
            (common::QUEUE_MSIX_VECTOR, 2) => {
                if let Some(i) = self.selected() {
                    self.queue_vector[i] = self.valid_vector(v16);
                }
                PciEvent::None
            }
            (common::QUEUE_ENABLE, 2) => {
                // The driver must not write 0 to queue_enable (virtio-1.4 4.1.4.3.2, as the review cites it) and
                // VIRTIO_F_RING_RESET, the one way to disable a queue, is not offered: a zero is ignored and
                // counted, so a driver cannot drop a queue's state under a live device.
                if v16 & 1 == 0 {
                    self.queue_enable_zero_ignored += 1;
                    return PciEvent::Ignored;
                }
                let event = self.mmio.write(reg::QUEUE_READY, 4, u64::from(v16));
                self.on_queue_ready(event);
                event
            }
            (o @ (common::QUEUE_DESC | common::QUEUE_DRIVER | common::QUEUE_DEVICE), 8) => {
                self.queue_address(o, 0, value & 0xffff_ffff);
                self.queue_address(o, 4, value >> 32)
            }
            (o @ (0x20 | 0x28 | 0x30 | 0x24 | 0x2c | 0x34), 4) => {
                self.queue_address(o & !4, o & 4, value)
            }
            _ => PciEvent::Ignored,
        }
    }

    /// Write one half (`half` 0 low, 4 high) of a queue address through the register machine, mirroring it
    /// for read-back unless the queue is ready (then the machine ignores it).
    fn queue_address(&mut self, field: u64, half: u64, value: u64) -> PciEvent {
        let idx = (field - common::QUEUE_DESC) / 8;
        let mmio_reg = match (idx, half) {
            (0, 0) => reg::QUEUE_DESC_LOW,
            (0, _) => reg::QUEUE_DESC_HIGH,
            (1, 0) => reg::QUEUE_DRIVER_LOW,
            (1, _) => reg::QUEUE_DRIVER_HIGH,
            (_, 0) => reg::QUEUE_DEVICE_LOW,
            _ => reg::QUEUE_DEVICE_HIGH,
        };
        let event = self.mmio.write(mmio_reg, 4, value);
        if let (Some(i), true) = (self.selected(), event != PciEvent::Ignored) {
            let a = &mut self.queue_addr[i][idx as usize];
            *a = if half == 0 {
                (*a & !0xffff_ffff) | value
            } else {
                (*a & 0xffff_ffff) | value << 32
            };
        }
        event
    }

    fn valid_vector(&self, v: u16) -> u16 {
        if usize::from(v) < self.vector_count() {
            v
        } else {
            NO_VECTOR
        }
    }

    /// A queue is built from the frozen, validated feature set, so it is built at DRIVER_OK, not when
    /// `queue_enable` is written: the driver may still change its feature bits until FEATURES_OK. An enable
    /// after DRIVER_OK builds at once (the features have been frozen for a while).
    fn on_queue_ready(&mut self, event: PciEvent) {
        match event {
            PciEvent::QueueReady { queue, ready: true } => {
                if self.mmio.driver_ok() {
                    self.build_queue(queue);
                }
            }
            PciEvent::QueueReady {
                queue,
                ready: false,
            } => {
                if let Some(slot) = self.queues.get_mut(usize::from(queue)) {
                    *slot = None;
                }
            }
            _ => {}
        }
    }

    fn build_ready_queues(&mut self) {
        for queue in 0..self.queues.len() {
            if let Ok(queue) = u16::try_from(queue) {
                self.build_queue(queue);
            }
        }
    }

    fn build_queue(&mut self, queue: u16) {
        let features = self.mmio.accepted_features();
        let q = self.mmio.queue_layout(queue).and_then(|l| {
            Queue::new(
                l,
                features & F_INDIRECT_DESC != 0,
                features & F_EVENT_IDX != 0,
            )
            .ok()
        });
        if let Some(slot) = self.queues.get_mut(usize::from(queue)) {
            *slot = q;
        }
    }

    fn live(&self) -> bool {
        self.mmio.driver_ok() && self.mmio.status() & crate::mmio::status::DEVICE_NEEDS_RESET == 0
    }

    fn service_queue(&mut self, q: usize, mem: &mut dyn GuestMemory) {
        if !self.live() {
            return;
        }
        let Some(Some(queue)) = self.queues.get_mut(q) else {
            return;
        };
        let served = self.dev.service(q as u16, queue, mem);
        // A queue that failed after it returned a buffer (its notification words) is as broken as any other.
        let faulted = queue.faulted();
        if served.more_work {
            self.more_work = true;
        }
        if served.needs_reset || faulted {
            self.resets_requested += 1;
            self.mmio.set_needs_reset();
            // The register machine keeps its own interrupt status for the MMIO transport; PCI routes by vector
            // or by the ISR byte, so take the bits it set back and remember the event instead.
            self.mmio.write(reg::INTERRUPT_ACK, 4, 3);
            self.pending_config = true;
        }
        if served.notify {
            self.pending_queues[q] = true;
        }
    }

    /// Serve every ready queue now, for work the device produced by itself (host input for the console's
    /// `receiveq`). Does nothing before DRIVER_OK or after DEVICE_NEEDS_RESET.
    pub fn pump(&mut self, mem: &mut dyn GuestMemory) {
        self.more_work = false;
        for q in 0..self.queues.len() {
            self.service_queue(q, mem);
        }
    }

    /// The device changed its configuration space: bump `config_generation` and request a configuration change
    /// notification (`virtio:virtio-1.4§4.1.5.4`). Ignored for the notification before DRIVER_OK.
    pub fn config_changed(&mut self) {
        self.mmio.raise_config_change();
        self.mmio.write(reg::INTERRUPT_ACK, 4, 3);
        if self.mmio.driver_ok() {
            self.pending_config = true;
        }
    }

    /// Resolve the interrupts requested since the last call against `func`, the bus's copy of this device's
    /// function. With MSI-X enabled, each event goes to the vector the driver mapped it to: a vector of
    /// `NO_VECTOR` delivers nothing (`virtio:virtio-1.4§4.1.5.3.1`, `§4.1.5.4.1`); otherwise
    /// [`Function::msix_signal`] decides (a masked vector becomes pending in the PBA and is delivered later by
    /// [`Function::msix_drain_pending`]). With MSI-X off the ISR bit is set instead (`§4.1.4.5.1`) and
    /// [`Interrupts::intx`] says whether to hold INT#x up. The PCI status interrupt bit that
    /// `§4.1.4.5.1` also asks for is not modelled: `Function` keeps the status register read-only.
    pub fn take_interrupts(&mut self, func: &mut Function) -> Interrupts {
        let msix = func.msix_enabled();
        let mut out = Interrupts::default();
        let mut seen: Vec<u16> = Vec::new();
        let mut route = |vector: u16, bit: u8, isr: &mut u8, out: &mut Interrupts| {
            if !msix {
                *isr |= bit;
            } else if vector != NO_VECTOR && !seen.contains(&vector) {
                seen.push(vector);
                if let Some(m) = func.msix_signal(usize::from(vector)) {
                    out.messages.push(m);
                }
            }
        };
        if std::mem::take(&mut self.pending_config) {
            route(self.config_vector, isr::CONFIG, &mut self.isr, &mut out);
        }
        for q in 0..self.pending_queues.len() {
            if std::mem::take(&mut self.pending_queues[q]) {
                route(self.queue_vector[q], isr::QUEUE, &mut self.isr, &mut out);
            }
        }
        out.intx = !msix && self.isr != 0;
        out
    }

    /// Whether INT#x should currently be asserted (ISR status non-zero) when MSI-X is off.
    pub fn intx_level(&self) -> bool {
        self.isr != 0
    }
}

/// `offset` relative to a structure at `base` of `len` bytes, if inside it.
fn rel(offset: u64, base: u64, len: u64) -> Option<u64> {
    offset.checked_sub(base).filter(|&o| o < len)
}
