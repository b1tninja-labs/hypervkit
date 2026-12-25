//! The entropy device, the simplest virtio device (`virtio:virtio-1.4§5.4`): device ID 4, one queue
//! (`requestq`, queue 0), no feature bits and no configuration space of its own.

use crate::device::{Budget, Served, VirtioDevice};
use crate::mmio::{F_EVENT_IDX, F_INDIRECT_DESC, MmioDevice, MmioEvent, status};
use crate::queue::Queue;
use hypervkit_mem::GuestMemory;

/// Entropy device ID (`virtio:virtio-1.4§5.4.1`, `virtio:virtio-1.4§5` device ID table).
pub const DEVICE_ID: u32 = 4;
/// Largest number of random bytes returned for one buffer. The device "MAY use less than the entire buffer
/// length" (`virtio:virtio-1.4§5.4.6.2`), so a huge buffer is not filled completely.
pub const MAX_BYTES_PER_REQUEST: usize = 64 * 1024;

/// A source of random bytes.
pub trait EntropySource {
    /// Fill `buf` completely.
    fn fill(&mut self, buf: &mut [u8]);
}

impl<F: FnMut(&mut [u8])> EntropySource for F {
    fn fill(&mut self, buf: &mut [u8]) {
        self(buf);
    }
}

/// The entropy device without a transport: serves `requestq` from an [`EntropySource`]. [`RngDevice`] puts it
/// behind virtio-mmio and [`crate::pci::VirtioPciDevice`] behind virtio-pci.
#[derive(Debug)]
pub struct EntropyDevice<S> {
    source: S,
    queue_size_max: u16,
}

impl<S: EntropySource> EntropyDevice<S> {
    /// A device whose request queue holds at most `queue_size_max` entries (a power of two, at most 32768).
    pub fn new(source: S, queue_size_max: u16) -> Self {
        Self {
            source,
            queue_size_max,
        }
    }

    fn serve<M: GuestMemory + ?Sized>(&mut self, queue: &mut Queue, mem: &mut M) -> Served {
        let mut out = Served::default();
        let mut budget = Budget::chains(queue);
        loop {
            if budget.spent(queue, &*mem, &mut out) {
                break;
            }
            let chain = match queue.pop(&*mem) {
                Ok(Some(c)) => c,
                Ok(None) => break,
                Err(_) => {
                    out.needs_reset = true;
                    break;
                }
            };
            if chain.buffers.iter().any(|b| !b.write) {
                // Hand the buffer back empty so the driver gets it, then stop serving.
                out.notify |= queue.push_used(mem, chain.head, 0).unwrap_or(false);
                out.needs_reset = true;
                break;
            }
            let want = usize::try_from(chain.writable_len())
                .unwrap_or(usize::MAX)
                .min(MAX_BYTES_PER_REQUEST);
            let mut data = vec![0u8; want];
            self.source.fill(&mut data);
            let result = chain
                .write_all(mem, &data)
                .and_then(|n| queue.push_used(mem, chain.head, n));
            if let Ok(n) = result {
                out.notify |= n;
            } else {
                out.needs_reset = true;
                break;
            }
        }
        out
    }
}

impl<S: EntropySource> VirtioDevice for EntropyDevice<S> {
    fn device_id(&self) -> u32 {
        DEVICE_ID
    }

    fn device_features(&self) -> u64 {
        F_INDIRECT_DESC | F_EVENT_IDX
    }

    fn queue_max(&self) -> Vec<u16> {
        vec![self.queue_size_max]
    }

    fn config(&self, _negotiated: u64) -> Vec<u8> {
        Vec::new()
    }

    fn service(&mut self, queue: u16, q: &mut Queue, mem: &mut dyn GuestMemory) -> Served {
        if queue == 0 {
            self.serve(q, mem)
        } else {
            Served::default()
        }
    }
}

/// A virtio-mmio entropy device: an [`MmioDevice`] with one request queue served from an [`EntropySource`].
#[derive(Debug)]
pub struct RngDevice<S> {
    mmio: MmioDevice,
    backend: EntropyDevice<S>,
    queue: Option<Queue>,
    more_work: bool,
}

impl<S: EntropySource> RngDevice<S> {
    /// A device whose request queue holds at most `queue_size_max` entries (a power of two, at most 32768), and
    /// which offers VIRTIO_F_INDIRECT_DESC and VIRTIO_F_EVENT_IDX besides the mandatory VIRTIO_F_VERSION_1
    /// (`virtio:virtio-1.4§6`).
    pub fn new(source: S, queue_size_max: u16) -> Self {
        Self {
            mmio: MmioDevice::new(
                DEVICE_ID,
                0,
                F_INDIRECT_DESC | F_EVENT_IDX,
                &[queue_size_max],
                &[],
            ),
            backend: EntropyDevice::new(source, queue_size_max),
            queue: None,
            more_work: false,
        }
    }

    /// The register model, for the interrupt line and for inspection.
    pub fn mmio(&self) -> &MmioDevice {
        &self.mmio
    }

    /// Load from the MMIO window.
    pub fn read(&self, offset: u64, size: usize) -> u64 {
        self.mmio.read(offset, size)
    }

    /// Store to the MMIO window. A notification on queue 0 is served at once against `mem`: each available
    /// chain is filled with random bytes and returned through the used ring, and the used buffer interrupt is
    /// raised when the suppression rules (`virtio:virtio-1.4§2.7.7.2`) say so. A malformed chain, or a
    /// device-readable buffer ("The driver MUST NOT place device-readable buffers into the queue",
    /// `virtio:virtio-1.4§5.4.6.1`), puts the device in DEVICE_NEEDS_RESET.
    pub fn write<M: GuestMemory + ?Sized>(
        &mut self,
        offset: u64,
        size: usize,
        value: u64,
        mem: &mut M,
    ) -> MmioEvent {
        let was_ok = self.mmio.driver_ok();
        let event = self.mmio.write(offset, size, value);
        // The feature set is final only now. Nothing was consumed before DRIVER_OK, so a queue made ready earlier
        // can be rebuilt from it.
        if !was_ok && self.mmio.driver_ok() {
            self.build_queue();
        }
        match event {
            MmioEvent::QueueReady {
                queue: 0,
                ready: true,
            } => self.build_queue(),
            MmioEvent::QueueReady {
                queue: 0,
                ready: false,
            }
            | MmioEvent::Reset => {
                self.queue = None;
                self.more_work = false;
            }
            MmioEvent::QueueNotify(0) => self.serve(mem),
            _ => {}
        }
        event
    }

    /// Whether the last pass stopped at its budget (one queue's worth of requests) with requests waiting.
    pub fn more_work(&self) -> bool {
        self.more_work
    }

    fn build_queue(&mut self) {
        let features = self.mmio.accepted_features();
        self.queue = self.mmio.queue_layout(0).and_then(|l| {
            Queue::new(
                l,
                features & F_INDIRECT_DESC != 0,
                features & F_EVENT_IDX != 0,
            )
            .ok()
        });
    }

    /// Serve the queue again without a notification: what a host does while [`RngDevice::more_work`] is set. Like a
    /// notification it does nothing before DRIVER_OK or after DEVICE_NEEDS_RESET.
    pub fn pump<M: GuestMemory + ?Sized>(&mut self, mem: &mut M) {
        self.serve(mem);
    }

    fn serve<M: GuestMemory + ?Sized>(&mut self, mem: &mut M) {
        self.more_work = false;
        // "The device MUST NOT consume buffers ... before DRIVER_OK" (`virtio:virtio-1.4§2.1.2`).
        if !self.mmio.driver_ok() || self.mmio.status() & status::DEVICE_NEEDS_RESET != 0 {
            return;
        }
        let Some(queue) = self.queue.as_mut() else {
            return;
        };
        let served = self.backend.serve(queue, mem);
        self.more_work = served.more_work;
        if served.needs_reset {
            self.mmio.set_needs_reset();
        }
        if served.notify {
            self.mmio.raise_used_buffer();
        }
    }
}
