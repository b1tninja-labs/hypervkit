//! The transport-independent half of a device: what a virtio device is (identity, features, queues,
//! configuration space) and how it serves one virtqueue, with no register file in sight. A transport such as
//! [`crate::pci::VirtioPciDevice`] owns the registers, negotiation and the [`Queue`] objects and calls into this
//! trait.

use crate::queue::Queue;
use hypervkit_mem::GuestMemory;

/// What serving a queue asks of the transport.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Served {
    /// At least one used buffer was returned and the suppression rules (`virtio:virtio-1.4§2.7.7.2`) say the
    /// driver wants a used buffer notification.
    pub notify: bool,
    /// The driver broke a rule or a chain was malformed: the transport sets DEVICE_NEEDS_RESET
    /// (`virtio:virtio-1.4§2.1.2`).
    pub needs_reset: bool,
    /// The device stopped at its per-call work budget with work still waiting: the host should serve the
    /// queue again (the next [`crate::pci::VirtioPciDevice::pump`]) instead of waiting for a notification that
    /// the driver, having already sent it, will not repeat.
    pub more_work: bool,
}

/// What one `service` call may still do: a queue's worth of chains and, for a device whose chains can be large, a
/// number of payload bytes. A driver on a second vCPU can refill the ring while the device drains it, so without this
/// one notification never ends. A device that stops here reports [`Served::more_work`].
pub(crate) struct Budget {
    chains: u32,
    bytes: u64,
}

impl Budget {
    /// One queue's worth of chains and no byte limit.
    pub(crate) fn chains(q: &Queue) -> Self {
        Self::bytes(q, u64::MAX)
    }

    /// One queue's worth of chains, and no further chain once `bytes` have been charged.
    pub(crate) fn bytes(q: &Queue, bytes: u64) -> Self {
        Self {
            chains: u32::from(q.layout().size),
            bytes,
        }
    }

    /// Call before each [`Queue::pop`]: true when the call must end here, with `out.more_work` set if the driver
    /// has chains waiting; otherwise one chain is counted.
    pub(crate) fn spent<M: GuestMemory + ?Sized>(
        &mut self,
        q: &Queue,
        mem: &M,
        out: &mut Served,
    ) -> bool {
        if self.chains == 0 || self.bytes == 0 {
            out.more_work |= q.has_avail(mem);
            return true;
        }
        self.chains -= 1;
        false
    }

    /// Count `n` payload bytes against the byte limit.
    pub(crate) fn charge(&mut self, n: u64) {
        self.bytes = self.bytes.saturating_sub(n);
    }
}

/// A virtio device as seen by a transport.
pub trait VirtioDevice {
    /// Virtio device ID (`virtio:virtio-1.4§5`).
    fn device_id(&self) -> u32;

    /// Feature bits the device offers, VIRTIO_F_VERSION_1 excluded (the transport always adds it,
    /// `virtio:virtio-1.4§6.2`).
    fn device_features(&self) -> u64;

    /// QueueSizeMax of each virtqueue, by queue index: a power of two, at most 32768, or 0 for an unavailable
    /// queue.
    fn queue_max(&self) -> Vec<u16>;

    /// The device-specific configuration space as the driver reads it, given the feature bits it activated.
    fn config(&self, negotiated: u64) -> Vec<u8>;

    /// PCI class code `(base class, sub class, programming interface)` a PCI transport reports. Default
    /// `(0xff, 0, 0)`, the "device does not fit any defined class" code (unconfirmed: the PCI Local Bus
    /// Specification was not read).
    fn pci_class(&self) -> (u8, u8, u8) {
        (0xff, 0x00, 0x00)
    }

    /// The driver wrote `data` at `offset` of the device-specific configuration space. Default: ignored.
    fn config_write(&mut self, _offset: usize, _data: &[u8]) {}

    /// The driver reset the device; drop any per-session state. Default: nothing to drop.
    fn reset(&mut self) {}

    /// Serve virtqueue `queue` (`q` is its ready queue state): take what the driver made available and return
    /// it through the used ring. Called when the driver notifies the queue and when the host asks the transport
    /// to pump (data the device produced on its own, such as console input).
    fn service(&mut self, queue: u16, q: &mut Queue, mem: &mut dyn GuestMemory) -> Served;
}
