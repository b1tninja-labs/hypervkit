//! The virtio-mmio version 2 register window (`virtio:virtio-1.4§4.2`), device side.
//!
//! The model owns the registers and the initialization state machine (`virtio:virtio-1.4§3.1`); it never touches
//! guest memory. A caller routes loads and stores of the window to [`MmioDevice::read`] and
//! [`MmioDevice::write`], acts on the returned [`MmioEvent`] and asserts the interrupt line while
//! [`MmioDevice::interrupt_pending`] is true (`virtio:virtio-1.4§4.2.3.4`: one dedicated interrupt signal).

use crate::queue::{MAX_QUEUE_SIZE, QueueLayout};

/// MagicValue, `"virt"` little-endian (`virtio:virtio-1.4§4.2.2`, `virtio:virtio-1.4§4.2.2.1`).
pub const MAGIC_VALUE: u32 = 0x7472_6976;
/// Version of this interface (`virtio:virtio-1.4§4.2.2.1`); legacy devices used 1.
pub const VERSION: u32 = 2;

/// Register offsets, `virtio:virtio-1.4§4.2.2` Table 4.1 (the table prints InterruptStatus as `0x60`).
pub mod reg {
    /// MagicValue, R.
    pub const MAGIC_VALUE: u64 = 0x000;
    /// Version, R.
    pub const VERSION: u64 = 0x004;
    /// DeviceID, R.
    pub const DEVICE_ID: u64 = 0x008;
    /// VendorID, R.
    pub const VENDOR_ID: u64 = 0x00c;
    /// DeviceFeatures, R.
    pub const DEVICE_FEATURES: u64 = 0x010;
    /// DeviceFeaturesSel, W.
    pub const DEVICE_FEATURES_SEL: u64 = 0x014;
    /// DriverFeatures, W.
    pub const DRIVER_FEATURES: u64 = 0x020;
    /// DriverFeaturesSel, W.
    pub const DRIVER_FEATURES_SEL: u64 = 0x024;
    /// QueueSel, W.
    pub const QUEUE_SEL: u64 = 0x030;
    /// QueueSizeMax (formerly QueueNumMax), R.
    pub const QUEUE_SIZE_MAX: u64 = 0x034;
    /// QueueSize (formerly QueueNum), W.
    pub const QUEUE_SIZE: u64 = 0x038;
    /// QueueReady, RW.
    pub const QUEUE_READY: u64 = 0x044;
    /// QueueNotify, W.
    pub const QUEUE_NOTIFY: u64 = 0x050;
    /// InterruptStatus, R.
    pub const INTERRUPT_STATUS: u64 = 0x060;
    /// InterruptACK, W.
    pub const INTERRUPT_ACK: u64 = 0x064;
    /// Status, RW.
    pub const STATUS: u64 = 0x070;
    /// QueueDescLow, W (Descriptor Area).
    pub const QUEUE_DESC_LOW: u64 = 0x080;
    /// QueueDescHigh, W.
    pub const QUEUE_DESC_HIGH: u64 = 0x084;
    /// QueueDriverLow, W (Driver Area).
    pub const QUEUE_DRIVER_LOW: u64 = 0x090;
    /// QueueDriverHigh, W.
    pub const QUEUE_DRIVER_HIGH: u64 = 0x094;
    /// QueueDeviceLow, W (Device Area).
    pub const QUEUE_DEVICE_LOW: u64 = 0x0a0;
    /// QueueDeviceHigh, W.
    pub const QUEUE_DEVICE_HIGH: u64 = 0x0a4;
    /// SHMSel, W.
    pub const SHM_SEL: u64 = 0x0ac;
    /// SHMLenLow, R.
    pub const SHM_LEN_LOW: u64 = 0x0b0;
    /// SHMLenHigh, R.
    pub const SHM_LEN_HIGH: u64 = 0x0b4;
    /// SHMBaseLow, R.
    pub const SHM_BASE_LOW: u64 = 0x0b8;
    /// SHMBaseHigh, R.
    pub const SHM_BASE_HIGH: u64 = 0x0bc;
    /// ConfigGeneration, R.
    pub const CONFIG_GENERATION: u64 = 0x0fc;
    /// Start of the device-specific configuration space, RW, byte aligned.
    pub const CONFIG: u64 = 0x100;
}

/// Device status bits, `virtio:virtio-1.4§2.1`.
pub mod status {
    /// ACKNOWLEDGE (1).
    pub const ACKNOWLEDGE: u32 = 1;
    /// DRIVER (2).
    pub const DRIVER: u32 = 2;
    /// DRIVER_OK (4).
    pub const DRIVER_OK: u32 = 4;
    /// FEATURES_OK (8).
    pub const FEATURES_OK: u32 = 8;
    /// DEVICE_NEEDS_RESET (64).
    pub const DEVICE_NEEDS_RESET: u32 = 64;
    /// FAILED (128).
    pub const FAILED: u32 = 128;
}

/// InterruptStatus bit 0: used buffer notification (`virtio:virtio-1.4§4.2.2`).
pub const INT_USED_BUFFER: u32 = 1;
/// InterruptStatus bit 1: configuration change notification (`virtio:virtio-1.4§4.2.2`).
pub const INT_CONFIG_CHANGE: u32 = 2;

/// VIRTIO_F_INDIRECT_DESC (`virtio:virtio-1.4§6`).
pub const F_INDIRECT_DESC: u64 = 1 << 28;
/// VIRTIO_F_EVENT_IDX (`virtio:virtio-1.4§6`).
pub const F_EVENT_IDX: u64 = 1 << 29;
/// VIRTIO_F_VERSION_1 (`virtio:virtio-1.4§6`); a device MUST offer it (`virtio:virtio-1.4§6.2`).
pub const F_VERSION_1: u64 = 1 << 32;

const STATUS_MASK: u32 = status::ACKNOWLEDGE
    | status::DRIVER
    | status::DRIVER_OK
    | status::FEATURES_OK
    | status::DEVICE_NEEDS_RESET
    | status::FAILED;

/// What a register access asks the caller to do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MmioEvent {
    /// Nothing for the caller beyond the register change itself.
    None,
    /// The access was refused or ignored: a bad width or alignment, a read-only register, a queue register
    /// written while the queue is ready, or a notification the device must not act on yet.
    Ignored,
    /// The driver notified a ready queue (`virtio:virtio-1.4§4.2.3.3`); only sent once DRIVER_OK is set
    /// (`virtio:virtio-1.4§2.1.2`).
    QueueNotify(u16),
    /// QueueReady changed. On `ready: true` the caller reads the layout with [`MmioDevice::queue_layout`].
    QueueReady {
        /// Queue index.
        queue: u16,
        /// New state.
        ready: bool,
    },
    /// The status register changed to this value.
    StatusChanged(u32),
    /// The driver set FEATURES_OK with a feature set the device cannot accept, so the bit stays clear
    /// (`virtio:virtio-1.4§2.2.2`).
    FeaturesRejected,
    /// The driver set DRIVER_OK without FEATURES_OK having been accepted (`virtio:virtio-1.4§3.1.1` steps 5-8).
    /// DRIVER_OK is not set and DEVICE_NEEDS_RESET is.
    DriverOkRefused,
    /// A zero write to Status reset the device (`virtio:virtio-1.4§4.2.2`, `virtio:virtio-1.4§2.4.1`): status,
    /// interrupt status, negotiated features and every queue are cleared.
    Reset,
    /// The driver wrote device-specific configuration space bytes (already stored).
    ConfigWrite {
        /// Offset within the configuration space (register offset minus 0x100).
        offset: u32,
        /// Width in bytes.
        len: u8,
    },
}

#[derive(Debug, Clone, Default)]
struct QueueRegs {
    max: u16,
    num: u16,
    ready: bool,
    desc: u64,
    driver: u64,
    device: u64,
}

impl QueueRegs {
    fn layout(&self) -> QueueLayout {
        QueueLayout {
            size: self.num,
            desc: self.desc,
            driver: self.driver,
            device: self.device,
        }
    }
}

/// A virtio-mmio v2 device: registers, feature negotiation, status machine and per-queue configuration.
#[derive(Debug, Clone)]
pub struct MmioDevice {
    device_id: u32,
    vendor_id: u32,
    device_features: u64,
    config: Vec<u8>,
    config_generation: u32,
    device_features_sel: u32,
    driver_features_sel: u32,
    driver_features: u64,
    queue_sel: u32,
    queues: Vec<QueueRegs>,
    interrupt_status: u32,
    status: u32,
}

impl MmioDevice {
    /// A device of `device_id` (`virtio:virtio-1.4§5`) offering `features` (VIRTIO_F_VERSION_1 is always added,
    /// `virtio:virtio-1.4§6.2`), with one queue per entry of `queue_max` (the QueueSizeMax of each, a power of two
    /// at most 32768, or 0 for an unavailable queue) and the initial device-specific `config` bytes.
    /// `vendor_id` is device-defined: the specification gives it no values.
    pub fn new(
        device_id: u32,
        vendor_id: u32,
        features: u64,
        queue_max: &[u16],
        config: &[u8],
    ) -> Self {
        let queues = queue_max
            .iter()
            .map(|&max| QueueRegs {
                max: if max.is_power_of_two() {
                    max.min(MAX_QUEUE_SIZE)
                } else {
                    0
                },
                ..QueueRegs::default()
            })
            .collect();
        Self {
            device_id,
            vendor_id,
            device_features: features | F_VERSION_1,
            config: config.to_vec(),
            config_generation: 0,
            device_features_sel: 0,
            driver_features_sel: 0,
            driver_features: 0,
            queue_sel: 0,
            queues,
            interrupt_status: 0,
            status: 0,
        }
    }

    /// Current Status register value.
    pub fn status(&self) -> u32 {
        self.status
    }

    /// True once the driver has set DRIVER_OK (the device is "live", `virtio:virtio-1.4§3.1.1` step 8).
    pub fn driver_ok(&self) -> bool {
        self.status & status::DRIVER_OK != 0
    }

    /// The feature bits the driver has activated (meaningful once FEATURES_OK is set).
    pub fn driver_features(&self) -> u64 {
        self.driver_features
    }

    /// The feature set the device accepted: the driver's bits once FEATURES_OK is set (the set is frozen then,
    /// `virtio:virtio-1.4§3.1.1` step 5) and validated, 0 before that or after the device refused it. Anything
    /// that depends on a negotiated feature (queue behaviour, configuration contents) reads this, not the raw
    /// bits the driver may still be changing.
    pub fn accepted_features(&self) -> u64 {
        if self.status & status::FEATURES_OK != 0 {
            self.driver_features
        } else {
            0
        }
    }

    /// Whether the driver activated every bit of `mask` (e.g. [`F_INDIRECT_DESC`]).
    pub fn negotiated(&self, mask: u64) -> bool {
        self.driver_features & mask == mask
    }

    /// Current InterruptStatus.
    pub fn interrupt_status(&self) -> u32 {
        self.interrupt_status
    }

    /// Whether the interrupt line should be asserted (any InterruptStatus bit set).
    pub fn interrupt_pending(&self) -> bool {
        self.interrupt_status != 0
    }

    /// Record a used buffer notification: set InterruptStatus bit 0 until the driver acknowledges it
    /// (`virtio:virtio-1.4§4.2.2.1`). Ignored before DRIVER_OK (`virtio:virtio-1.4§2.1.2`).
    pub fn raise_used_buffer(&mut self) {
        if self.driver_ok() {
            self.interrupt_status |= INT_USED_BUFFER;
        }
    }

    /// Record a configuration change: bump ConfigGeneration (`virtio:virtio-1.4§4.2.2.1`) and set InterruptStatus
    /// bit 1.
    pub fn raise_config_change(&mut self) {
        self.config_generation = self.config_generation.wrapping_add(1);
        self.interrupt_status |= INT_CONFIG_CHANGE;
    }

    /// Mark the device as broken: set DEVICE_NEEDS_RESET and, when DRIVER_OK is set, send a configuration change
    /// notification (`virtio:virtio-1.4§2.1.2`).
    pub fn set_needs_reset(&mut self) {
        self.status |= status::DEVICE_NEEDS_RESET;
        if self.driver_ok() {
            self.raise_config_change();
        }
    }

    /// Replace the device-specific configuration bytes and bump ConfigGeneration.
    pub fn set_config(&mut self, config: &[u8]) {
        self.config = config.to_vec();
        self.config_generation = self.config_generation.wrapping_add(1);
    }

    /// The device-specific configuration bytes.
    pub fn config(&self) -> &[u8] {
        &self.config
    }

    /// The layout of queue `queue` if the driver has made it ready.
    pub fn queue_layout(&self, queue: u16) -> Option<QueueLayout> {
        let q = self.queues.get(usize::from(queue))?;
        q.ready.then(|| q.layout())
    }

    fn selected(&self) -> Option<&QueueRegs> {
        self.queues.get(usize::try_from(self.queue_sel).ok()?)
    }

    fn selected_mut(&mut self) -> Option<&mut QueueRegs> {
        self.queues.get_mut(usize::try_from(self.queue_sel).ok()?)
    }

    fn features_valid(&self) -> bool {
        self.driver_features & F_VERSION_1 != 0 && self.driver_features & !self.device_features == 0
    }

    fn reset(&mut self) {
        self.status = 0;
        self.interrupt_status = 0;
        self.driver_features = 0;
        self.device_features_sel = 0;
        self.driver_features_sel = 0;
        self.queue_sel = 0;
        for q in &mut self.queues {
            q.num = 0;
            q.ready = false;
            q.desc = 0;
            q.driver = 0;
            q.device = 0;
        }
    }

    /// A load of `size` bytes at `offset` in the window. Control registers need a 32 bit aligned access
    /// (`virtio:virtio-1.4§4.2.2.2`); other widths, unknown offsets and write-only registers read as 0. The
    /// configuration space (offset 0x100 and up) takes any width from 1 to 8 bytes at any byte offset; bytes
    /// beyond the configuration read as 0.
    pub fn read(&self, offset: u64, size: usize) -> u64 {
        if offset >= reg::CONFIG {
            return self.read_config(offset - reg::CONFIG, size);
        }
        if size != 4 || offset % 4 != 0 {
            return 0;
        }
        let q = self.selected();
        let v: u32 = match offset {
            reg::MAGIC_VALUE => MAGIC_VALUE,
            reg::VERSION => VERSION,
            reg::DEVICE_ID => self.device_id,
            reg::VENDOR_ID => self.vendor_id,
            reg::DEVICE_FEATURES => match self.device_features_sel {
                0 => low32(self.device_features),
                1 => low32(self.device_features >> 32),
                _ => 0,
            },
            reg::QUEUE_SIZE_MAX => q.map_or(0, |q| u32::from(q.max)),
            reg::QUEUE_READY => q.map_or(0, |q| u32::from(q.ready)),
            reg::INTERRUPT_STATUS => self.interrupt_status,
            reg::STATUS => self.status,
            // No shared memory regions: a non-existent region reads length -1 and base all ones
            // (`virtio:virtio-1.4§4.2.2`, SHMLen and SHMBase).
            reg::SHM_LEN_LOW | reg::SHM_LEN_HIGH | reg::SHM_BASE_LOW | reg::SHM_BASE_HIGH => {
                u32::MAX
            }
            reg::CONFIG_GENERATION => self.config_generation,
            _ => 0,
        };
        u64::from(v)
    }

    fn read_config(&self, offset: u64, size: usize) -> u64 {
        if !(1..=8).contains(&size) {
            return 0;
        }
        let mut v = 0u64;
        for i in 0..size {
            let byte = usize::try_from(offset)
                .ok()
                .and_then(|o| o.checked_add(i))
                .and_then(|p| self.config.get(p))
                .copied()
                .unwrap_or(0);
            v |= u64::from(byte) << (8 * i);
        }
        v
    }

    /// A store of `size` bytes of `value` at `offset`. See [`MmioDevice::read`] for the access rules; writes to
    /// read-only registers and to queue registers of a ready queue are ignored (`virtio:virtio-1.4§4.2.2.2`).
    pub fn write(&mut self, offset: u64, size: usize, value: u64) -> MmioEvent {
        if offset >= reg::CONFIG {
            return self.write_config(offset - reg::CONFIG, size, value);
        }
        if size != 4 || offset % 4 != 0 {
            return MmioEvent::Ignored;
        }
        let v = low32(value);
        match offset {
            reg::DEVICE_FEATURES_SEL => {
                self.device_features_sel = v;
                MmioEvent::None
            }
            reg::DRIVER_FEATURES_SEL => {
                self.driver_features_sel = v;
                MmioEvent::None
            }
            reg::DRIVER_FEATURES => self.write_driver_features(v),
            reg::QUEUE_SEL => {
                self.queue_sel = v;
                MmioEvent::None
            }
            reg::QUEUE_SIZE => self.queue_reg(|q| {
                if v != 0 && v <= u32::from(q.max) {
                    // v <= max <= 32768 fits u16
                    q.num = u16::try_from(v).unwrap_or(0);
                    true
                } else {
                    false
                }
            }),
            reg::QUEUE_READY => self.write_queue_ready(v),
            reg::QUEUE_NOTIFY => self.write_notify(v),
            reg::INTERRUPT_ACK => {
                self.interrupt_status &= !v;
                MmioEvent::None
            }
            reg::STATUS => self.write_status(v),
            reg::QUEUE_DESC_LOW => self.queue_reg(|q| {
                q.desc = set_low(q.desc, v);
                true
            }),
            reg::QUEUE_DESC_HIGH => self.queue_reg(|q| {
                q.desc = set_high(q.desc, v);
                true
            }),
            reg::QUEUE_DRIVER_LOW => self.queue_reg(|q| {
                q.driver = set_low(q.driver, v);
                true
            }),
            reg::QUEUE_DRIVER_HIGH => self.queue_reg(|q| {
                q.driver = set_high(q.driver, v);
                true
            }),
            reg::QUEUE_DEVICE_LOW => self.queue_reg(|q| {
                q.device = set_low(q.device, v);
                true
            }),
            reg::QUEUE_DEVICE_HIGH => self.queue_reg(|q| {
                q.device = set_high(q.device, v);
                true
            }),
            reg::SHM_SEL => MmioEvent::None,
            _ => MmioEvent::Ignored,
        }
    }

    /// Apply `f` to the selected queue's registers unless it is ready ("When QueueReady is not zero, the driver
    /// MUST NOT access QueueSize, QueueDesc*, QueueDriver*, QueueDevice*", `virtio:virtio-1.4§4.2.2.2`).
    fn queue_reg(&mut self, f: impl FnOnce(&mut QueueRegs) -> bool) -> MmioEvent {
        match self.selected_mut() {
            Some(q) if !q.ready => {
                if f(q) {
                    MmioEvent::None
                } else {
                    MmioEvent::Ignored
                }
            }
            _ => MmioEvent::Ignored,
        }
    }

    fn write_driver_features(&mut self, v: u32) -> MmioEvent {
        // "The driver MUST NOT accept new feature bits after" FEATURES_OK (`virtio:virtio-1.4§3.1.1` step 5).
        if self.status & status::FEATURES_OK != 0 {
            return MmioEvent::Ignored;
        }
        match self.driver_features_sel {
            0 => self.driver_features = (self.driver_features & !0xffff_ffff) | u64::from(v),
            1 => self.driver_features = (self.driver_features & 0xffff_ffff) | (u64::from(v) << 32),
            _ => return MmioEvent::Ignored,
        }
        MmioEvent::None
    }

    fn write_queue_ready(&mut self, v: u32) -> MmioEvent {
        let Ok(queue) = u16::try_from(self.queue_sel) else {
            return MmioEvent::Ignored;
        };
        let Some(q) = self.selected_mut() else {
            return MmioEvent::Ignored;
        };
        if v & 1 == 1 {
            if q.ready {
                return MmioEvent::None;
            }
            if q.max == 0 || q.layout().validate().is_err() {
                return MmioEvent::Ignored;
            }
            q.ready = true;
            MmioEvent::QueueReady { queue, ready: true }
        } else {
            q.ready = false;
            MmioEvent::QueueReady {
                queue,
                ready: false,
            }
        }
    }

    fn write_notify(&mut self, v: u32) -> MmioEvent {
        // VIRTIO_F_NOTIFICATION_DATA is not offered, so the value is the queue index
        // (`virtio:virtio-1.4§4.2.3.3`).
        if !self.driver_ok() || self.status & status::DEVICE_NEEDS_RESET != 0 {
            return MmioEvent::Ignored;
        }
        let Ok(queue) = u16::try_from(v) else {
            return MmioEvent::Ignored;
        };
        match self.queues.get(usize::from(queue)) {
            Some(q) if q.ready => MmioEvent::QueueNotify(queue),
            _ => MmioEvent::Ignored,
        }
    }

    fn write_status(&mut self, v: u32) -> MmioEvent {
        if v == 0 {
            self.reset();
            return MmioEvent::Reset;
        }
        let old = self.status;
        // The driver MUST NOT clear a status bit (`virtio:virtio-1.4§2.1.1`), so bits only accumulate.
        let mut new = old | (v & STATUS_MASK);
        let mut event = None;
        if new & status::FEATURES_OK != 0
            && old & status::FEATURES_OK == 0
            && !self.features_valid()
        {
            new &= !status::FEATURES_OK;
            event = Some(MmioEvent::FeaturesRejected);
        }
        if new & status::DRIVER_OK != 0
            && old & status::DRIVER_OK == 0
            && new & status::FEATURES_OK == 0
        {
            new &= !status::DRIVER_OK;
            new |= status::DEVICE_NEEDS_RESET;
            event = Some(MmioEvent::DriverOkRefused);
        }
        self.status = new;
        event.unwrap_or(MmioEvent::StatusChanged(new))
    }

    fn write_config(&mut self, offset: u64, size: usize, value: u64) -> MmioEvent {
        if !(1..=8).contains(&size) {
            return MmioEvent::Ignored;
        }
        let (Ok(off), Ok(len)) = (usize::try_from(offset), u8::try_from(size)) else {
            return MmioEvent::Ignored;
        };
        let Some(end) = off.checked_add(size).filter(|&e| e <= self.config.len()) else {
            return MmioEvent::Ignored;
        };
        self.config[off..end].copy_from_slice(&value.to_le_bytes()[..size]);
        match u32::try_from(off) {
            Ok(offset) => MmioEvent::ConfigWrite { offset, len },
            Err(_) => MmioEvent::Ignored,
        }
    }
}

fn low32(v: u64) -> u32 {
    u32::try_from(v & 0xffff_ffff).unwrap_or(0)
}

fn set_low(a: u64, v: u32) -> u64 {
    (a & !0xffff_ffff) | u64::from(v)
}

fn set_high(a: u64, v: u32) -> u64 {
    (a & 0xffff_ffff) | (u64::from(v) << 32)
}

#[cfg(test)]
mod tests {
    use super::reg::*;
    use super::{
        F_EVENT_IDX, F_INDIRECT_DESC, F_VERSION_1, INT_CONFIG_CHANGE, INT_USED_BUFFER, MmioDevice,
        MmioEvent, status,
    };

    fn dev() -> MmioDevice {
        MmioDevice::new(
            4,
            0x1234,
            F_INDIRECT_DESC | F_EVENT_IDX,
            &[8, 0, 16],
            &[1, 2, 3, 4, 5, 6, 7, 8, 9],
        )
    }

    fn w(d: &mut MmioDevice, off: u64, v: u32) -> MmioEvent {
        d.write(off, 4, u64::from(v))
    }

    fn r(d: &MmioDevice, off: u64) -> u32 {
        u32::try_from(d.read(off, 4)).unwrap()
    }

    fn negotiate(d: &mut MmioDevice, features: u64) {
        w(d, STATUS, status::ACKNOWLEDGE);
        w(d, STATUS, status::ACKNOWLEDGE | status::DRIVER);
        w(d, DRIVER_FEATURES_SEL, 0);
        w(
            d,
            DRIVER_FEATURES,
            u32::try_from(features & 0xffff_ffff).unwrap(),
        );
        w(d, DRIVER_FEATURES_SEL, 1);
        w(d, DRIVER_FEATURES, u32::try_from(features >> 32).unwrap());
    }

    #[test]
    fn identification_registers() {
        let d = dev();
        assert_eq!(r(&d, MAGIC_VALUE), 0x7472_6976);
        assert_eq!(r(&d, VERSION), 2);
        assert_eq!(r(&d, DEVICE_ID), 4);
        assert_eq!(r(&d, VENDOR_ID), 0x1234);
        assert_eq!(r(&d, STATUS), 0);
        assert_eq!(r(&d, INTERRUPT_STATUS), 0);
    }

    #[test]
    fn feature_words_follow_the_selector_and_version_1_is_always_offered() {
        let mut d = dev();
        w(&mut d, DEVICE_FEATURES_SEL, 0);
        assert_eq!(r(&d, DEVICE_FEATURES), (1 << 28) | (1 << 29));
        w(&mut d, DEVICE_FEATURES_SEL, 1);
        assert_eq!(r(&d, DEVICE_FEATURES), 1, "bit 32 is bit 0 of word 1");
        w(&mut d, DEVICE_FEATURES_SEL, 2);
        assert_eq!(r(&d, DEVICE_FEATURES), 0);
    }

    #[test]
    fn bad_widths_and_alignment_read_zero_and_write_nothing() {
        let mut d = dev();
        assert_eq!(d.read(MAGIC_VALUE, 2), 0);
        assert_eq!(d.read(MAGIC_VALUE, 8), 0);
        assert_eq!(d.read(MAGIC_VALUE + 1, 4), 0);
        assert_eq!(d.write(STATUS, 1, 1), MmioEvent::Ignored);
        assert_eq!(d.write(MAGIC_VALUE, 4, 0), MmioEvent::Ignored, "read-only");
        assert_eq!(d.status(), 0);
        assert_eq!(d.read(QUEUE_NOTIFY, 4), 0, "write-only register");
    }

    #[test]
    fn full_init_sequence_succeeds() {
        let mut d = dev();
        negotiate(&mut d, F_VERSION_1 | F_INDIRECT_DESC);
        assert_eq!(w(&mut d, STATUS, 11), MmioEvent::StatusChanged(11));
        assert_eq!(r(&d, STATUS) & status::FEATURES_OK, status::FEATURES_OK);
        assert_eq!(w(&mut d, STATUS, 15), MmioEvent::StatusChanged(15));
        assert!(d.driver_ok());
        assert!(d.negotiated(F_INDIRECT_DESC));
        assert!(!d.negotiated(F_EVENT_IDX));
    }

    #[test]
    fn unoffered_features_or_missing_version_1_fail_features_ok() {
        let mut d = dev();
        negotiate(&mut d, F_VERSION_1 | (1 << 5));
        assert_eq!(w(&mut d, STATUS, 11), MmioEvent::FeaturesRejected);
        assert_eq!(r(&d, STATUS) & status::FEATURES_OK, 0);
        let mut d = dev();
        negotiate(&mut d, F_INDIRECT_DESC);
        assert_eq!(w(&mut d, STATUS, 11), MmioEvent::FeaturesRejected);
    }

    #[test]
    fn a_driver_that_skips_features_ok_does_not_get_driver_ok() {
        let mut d = dev();
        negotiate(&mut d, F_VERSION_1);
        let ev = w(&mut d, STATUS, 1 | 2 | 4);
        assert_eq!(ev, MmioEvent::DriverOkRefused);
        assert!(!d.driver_ok());
        assert_ne!(d.status() & status::DEVICE_NEEDS_RESET, 0);
        assert_eq!(w(&mut d, QUEUE_NOTIFY, 0), MmioEvent::Ignored);
        assert_eq!(w(&mut d, STATUS, 0), MmioEvent::Reset);
        assert_eq!(d.status(), 0);
    }

    #[test]
    fn driver_features_cannot_change_after_features_ok() {
        let mut d = dev();
        negotiate(&mut d, F_VERSION_1);
        w(&mut d, STATUS, 11);
        w(&mut d, DRIVER_FEATURES_SEL, 0);
        assert_eq!(w(&mut d, DRIVER_FEATURES, 1 << 28), MmioEvent::Ignored);
        assert_eq!(d.driver_features(), F_VERSION_1);
    }

    #[test]
    fn status_bits_never_clear_except_by_reset() {
        let mut d = dev();
        negotiate(&mut d, F_VERSION_1);
        w(&mut d, STATUS, 11);
        w(&mut d, STATUS, 1);
        assert_eq!(d.status(), 11);
    }

    fn setup_queue(d: &mut MmioDevice, q: u32, size: u32) -> MmioEvent {
        w(d, QUEUE_SEL, q);
        w(d, QUEUE_SIZE, size);
        w(d, QUEUE_DESC_LOW, 0x1000);
        w(d, QUEUE_DESC_HIGH, 1);
        w(d, QUEUE_DRIVER_LOW, 0x2000);
        w(d, QUEUE_DRIVER_HIGH, 0);
        w(d, QUEUE_DEVICE_LOW, 0x3000);
        w(d, QUEUE_DEVICE_HIGH, 0);
        w(d, QUEUE_READY, 1)
    }

    #[test]
    fn queue_registers_are_per_selected_queue() {
        let mut d = dev();
        w(&mut d, QUEUE_SEL, 0);
        assert_eq!(r(&d, QUEUE_SIZE_MAX), 8);
        w(&mut d, QUEUE_SEL, 1);
        assert_eq!(r(&d, QUEUE_SIZE_MAX), 0, "queue 1 not available");
        w(&mut d, QUEUE_SEL, 2);
        assert_eq!(r(&d, QUEUE_SIZE_MAX), 16);
        w(&mut d, QUEUE_SEL, 3);
        assert_eq!(r(&d, QUEUE_SIZE_MAX), 0, "no such queue");
        assert_eq!(w(&mut d, QUEUE_SIZE, 4), MmioEvent::Ignored);
    }

    #[test]
    fn queue_setup_assembles_64_bit_addresses_and_enables_the_queue() {
        let mut d = dev();
        assert_eq!(
            setup_queue(&mut d, 0, 8),
            MmioEvent::QueueReady {
                queue: 0,
                ready: true
            }
        );
        let l = d.queue_layout(0).unwrap();
        assert_eq!(
            (l.size, l.desc, l.driver, l.device),
            (8, 0x1_0000_1000, 0x2000, 0x3000)
        );
        assert_eq!(r(&d, QUEUE_READY), 1);
        assert_eq!(d.queue_layout(2), None);
    }

    #[test]
    fn bad_queue_sizes_cannot_become_ready() {
        let mut d = dev();
        w(&mut d, QUEUE_SEL, 0);
        assert_eq!(w(&mut d, QUEUE_SIZE, 16), MmioEvent::Ignored, "above max 8");
        assert_eq!(w(&mut d, QUEUE_READY, 1), MmioEvent::Ignored, "size unset");
        assert_eq!(w(&mut d, QUEUE_SIZE, 6), MmioEvent::None);
        assert_eq!(w(&mut d, QUEUE_READY, 1), MmioEvent::Ignored, "not 2^n");
        assert_eq!(r(&d, QUEUE_READY), 0);
    }

    #[test]
    fn queue_registers_are_frozen_while_ready_and_ready_can_be_cleared() {
        let mut d = dev();
        setup_queue(&mut d, 0, 8);
        assert_eq!(w(&mut d, QUEUE_SIZE, 4), MmioEvent::Ignored);
        assert_eq!(w(&mut d, QUEUE_DESC_LOW, 0x8000), MmioEvent::Ignored);
        assert_eq!(d.queue_layout(0).unwrap().desc, 0x1_0000_1000);
        assert_eq!(
            w(&mut d, QUEUE_READY, 0),
            MmioEvent::QueueReady {
                queue: 0,
                ready: false
            }
        );
        assert_eq!(r(&d, QUEUE_READY), 0);
        assert_eq!(w(&mut d, QUEUE_SIZE, 4), MmioEvent::None);
    }

    #[test]
    fn misaligned_queue_parts_cannot_become_ready() {
        let mut d = dev();
        w(&mut d, QUEUE_SEL, 0);
        w(&mut d, QUEUE_SIZE, 8);
        w(&mut d, QUEUE_DESC_LOW, 0x1008);
        assert_eq!(w(&mut d, QUEUE_READY, 1), MmioEvent::Ignored);
    }

    fn live(d: &mut MmioDevice) {
        negotiate(d, F_VERSION_1);
        w(d, STATUS, 11);
        setup_queue(d, 0, 8);
        w(d, STATUS, 15);
    }

    #[test]
    fn notify_needs_driver_ok_and_a_ready_queue() {
        let mut d = dev();
        negotiate(&mut d, F_VERSION_1);
        w(&mut d, STATUS, 11);
        setup_queue(&mut d, 0, 8);
        assert_eq!(w(&mut d, QUEUE_NOTIFY, 0), MmioEvent::Ignored);
        w(&mut d, STATUS, 15);
        assert_eq!(w(&mut d, QUEUE_NOTIFY, 0), MmioEvent::QueueNotify(0));
        assert_eq!(w(&mut d, QUEUE_NOTIFY, 2), MmioEvent::Ignored, "not ready");
        assert_eq!(w(&mut d, QUEUE_NOTIFY, 9), MmioEvent::Ignored, "no queue");
        assert_eq!(w(&mut d, QUEUE_NOTIFY, 0x1_0000), MmioEvent::Ignored);
    }

    #[test]
    fn interrupt_status_is_set_until_acknowledged_bit_by_bit() {
        let mut d = dev();
        d.raise_used_buffer();
        assert_eq!(d.interrupt_status(), 0, "not before DRIVER_OK");
        live(&mut d);
        d.raise_used_buffer();
        d.raise_config_change();
        assert_eq!(r(&d, INTERRUPT_STATUS), 3);
        assert!(d.interrupt_pending());
        w(&mut d, INTERRUPT_ACK, INT_USED_BUFFER);
        assert_eq!(r(&d, INTERRUPT_STATUS), 2);
        w(&mut d, INTERRUPT_ACK, INT_CONFIG_CHANGE);
        assert!(!d.interrupt_pending());
    }

    #[test]
    fn reset_clears_everything_but_config_generation() {
        let mut d = dev();
        live(&mut d);
        d.raise_config_change();
        d.raise_used_buffer();
        let generation = r(&d, CONFIG_GENERATION);
        assert_eq!(generation, 1);
        assert_eq!(w(&mut d, STATUS, 0), MmioEvent::Reset);
        assert_eq!(d.status(), 0);
        assert_eq!(d.interrupt_status(), 0);
        assert_eq!(d.driver_features(), 0);
        assert_eq!(d.queue_layout(0), None);
        w(&mut d, QUEUE_SEL, 0);
        assert_eq!(r(&d, QUEUE_READY), 0);
        assert_eq!(r(&d, CONFIG_GENERATION), generation);
    }

    #[test]
    fn config_space_is_byte_addressable_and_bounded() {
        let mut d = dev();
        assert_eq!(d.read(CONFIG, 1), 1);
        assert_eq!(d.read(CONFIG + 1, 2), 0x0302);
        assert_eq!(d.read(CONFIG, 4), 0x0403_0201);
        assert_eq!(d.read(CONFIG + 4, 8), 0x09_0807_0605, "past the end is 0");
        assert_eq!(d.read(CONFIG + 100, 4), 0);
        assert_eq!(
            d.write(CONFIG + 2, 2, 0xbbaa),
            MmioEvent::ConfigWrite { offset: 2, len: 2 }
        );
        assert_eq!(&d.config()[..5], &[1, 2, 0xaa, 0xbb, 5]);
        assert_eq!(d.write(CONFIG + 8, 4, 0), MmioEvent::Ignored, "straddles");
    }

    #[test]
    fn config_generation_changes_when_the_config_does() {
        let mut d = dev();
        let g0 = r(&d, CONFIG_GENERATION);
        d.set_config(&[9, 9]);
        assert_ne!(r(&d, CONFIG_GENERATION), g0);
        assert_eq!(d.read(CONFIG, 2), 0x0909);
    }

    #[test]
    fn needs_reset_after_driver_ok_raises_a_config_change() {
        let mut d = dev();
        live(&mut d);
        d.set_needs_reset();
        assert_ne!(d.status() & status::DEVICE_NEEDS_RESET, 0);
        assert_eq!(d.interrupt_status(), INT_CONFIG_CHANGE);
        assert_eq!(w(&mut d, QUEUE_NOTIFY, 0), MmioEvent::Ignored);
    }

    #[test]
    fn shared_memory_regions_do_not_exist() {
        let d = dev();
        assert_eq!(r(&d, SHM_LEN_LOW), u32::MAX);
        assert_eq!(r(&d, SHM_LEN_HIGH), u32::MAX);
        assert_eq!(r(&d, SHM_BASE_LOW), u32::MAX);
        assert_eq!(r(&d, SHM_BASE_HIGH), u32::MAX);
    }
}
