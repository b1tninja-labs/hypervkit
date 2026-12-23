//! The console device (`virtio:virtio-1.4§5.3`): device ID 3, port 0 only. Two virtqueues, `receiveq(port0)`
//! (queue 0, host to guest) and `transmitq(port0)` (queue 1, guest to host). The multiport feature and its two
//! control queues are not offered, so there are exactly two queues and `max_nr_ports` reads zero.
//!
//! Guest output is appended to an output buffer the host drains with [`ConsoleDevice::take_output`]. Host input
//! is queued with [`ConsoleDevice::push_input`] and delivered into receive buffers the driver supplied, the next
//! time the transport serves queue 0 (a notification on it, or `VirtioPciDevice::pump`).

use std::collections::VecDeque;

use crate::device::{Budget, Served, VirtioDevice};
use crate::mmio::{F_EVENT_IDX, F_INDIRECT_DESC};
use crate::queue::Queue;
use hypervkit_mem::GuestMemory;

/// Console device ID (`virtio:virtio-1.4§5.3.1`).
pub const DEVICE_ID: u32 = 3;
/// `receiveq(port0)` (`virtio:virtio-1.4§5.3.2`).
pub const RECEIVEQ: u16 = 0;
/// `transmitq(port0)` (`virtio:virtio-1.4§5.3.2`).
pub const TRANSMITQ: u16 = 1;
/// VIRTIO_CONSOLE_F_SIZE (`virtio:virtio-1.4§5.3.3`, bit 0): `cols` and `rows` are valid.
pub const F_SIZE: u64 = 1 << 0;
/// VIRTIO_CONSOLE_F_MULTIPORT (`virtio:virtio-1.4§5.3.3`, bit 1). Never offered by this device.
pub const F_MULTIPORT: u64 = 1 << 1;
/// VIRTIO_CONSOLE_F_EMERG_WRITE (`virtio:virtio-1.4§5.3.3`, bit 2): `emerg_wr` is valid.
pub const F_EMERG_WRITE: u64 = 1 << 2;
/// Size of `struct virtio_console_config` (`virtio:virtio-1.4§5.3.4`): `le16 cols`, `le16 rows`,
/// `le32 max_nr_ports`, `le32 emerg_wr`.
pub const CONFIG_LEN: usize = 12;
/// Byte offset of `emerg_wr` in the configuration space.
pub const EMERG_WR_OFFSET: usize = 8;
/// Most host input bytes held while the driver has no receive buffer for them.
pub const MAX_PENDING_INPUT: usize = 1 << 20;
/// The most bytes one transmit chain may carry: 1 MiB, the same bound as [`MAX_PENDING_INPUT`]. A longer chain is a
/// driver error (`needs_reset`) and nothing is allocated for it.
pub const MAX_TRANSMIT_BYTES: u64 = 1 << 20;

/// The most transmitted bytes kept until [`ConsoleDevice::take_output`]; the rest are counted in
/// [`ConsoleDevice::output_dropped`], not kept (the host's choice, not an observed value).
pub const MAX_OUTPUT_BYTES: usize = 16 << 20;

/// A virtio console with one port.
#[derive(Debug)]
pub struct ConsoleDevice {
    queue_size_max: u16,
    features: u64,
    cols: u16,
    rows: u16,
    output: Vec<u8>,
    output_dropped: u64,
    input: VecDeque<u8>,
}

impl ConsoleDevice {
    /// A console whose two queues hold at most `queue_size_max` entries (a power of two, at most 32768) and which
    /// offers only VIRTIO_F_INDIRECT_DESC and VIRTIO_F_EVENT_IDX besides VIRTIO_F_VERSION_1.
    pub fn new(queue_size_max: u16) -> Self {
        Self {
            queue_size_max,
            features: F_INDIRECT_DESC | F_EVENT_IDX,
            cols: 0,
            rows: 0,
            output: Vec::new(),
            output_dropped: 0,
            input: VecDeque::new(),
        }
    }

    /// Also offer VIRTIO_CONSOLE_F_SIZE with these dimensions.
    #[must_use]
    pub fn with_size(mut self, cols: u16, rows: u16) -> Self {
        self.features |= F_SIZE;
        self.cols = cols;
        self.rows = rows;
        self
    }

    /// Also offer VIRTIO_CONSOLE_F_EMERG_WRITE: the low byte of a write to `emerg_wr` is appended to the output
    /// (`virtio:virtio-1.4§5.3.5.1`).
    #[must_use]
    pub fn with_emergency_write(mut self) -> Self {
        self.features |= F_EMERG_WRITE;
        self
    }

    /// Change the reported size. Only meaningful with [`Self::with_size`]; the caller then tells the transport
    /// (`VirtioPciDevice::config_changed`) so the driver learns of it (`virtio:virtio-1.4§5.3.6`).
    pub fn set_size(&mut self, cols: u16, rows: u16) {
        self.cols = cols;
        self.rows = rows;
    }

    /// Queue `bytes` as input for the guest. At most [`MAX_PENDING_INPUT`] bytes are held; returns how many were
    /// accepted.
    pub fn push_input(&mut self, bytes: &[u8]) -> usize {
        let room = MAX_PENDING_INPUT.saturating_sub(self.input.len());
        let n = room.min(bytes.len());
        self.input.extend(&bytes[..n]);
        n
    }

    /// Host input not yet delivered to the guest.
    pub fn pending_input(&self) -> usize {
        self.input.len()
    }

    /// Everything the guest has written so far and the host has not taken.
    pub fn output(&self) -> &[u8] {
        &self.output
    }

    /// Take and clear the guest's output.
    pub fn take_output(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.output)
    }

    /// Transmitted bytes not kept because the output already held [`MAX_OUTPUT_BYTES`].
    pub fn output_dropped(&self) -> u64 {
        self.output_dropped
    }

    fn keep(&mut self, data: &[u8]) {
        let n = data
            .len()
            .min(MAX_OUTPUT_BYTES.saturating_sub(self.output.len()));
        self.output.extend_from_slice(&data[..n]);
        self.output_dropped = self.output_dropped.saturating_add((data.len() - n) as u64);
    }

    /// Guest to host: every chain must be device-readable only ("The driver MUST NOT put a device-writable
    /// buffer in a transmitq", `virtio:virtio-1.4§5.3.6.1`). The used length is 0: the device wrote nothing
    /// into the chain (`virtio:virtio-1.4§2.7.8.2`).
    fn transmit(&mut self, q: &mut Queue, mem: &mut dyn GuestMemory) -> Served {
        let mut out = Served::default();
        let mut budget = Budget::bytes(q, MAX_OUTPUT_BYTES as u64);
        loop {
            if budget.spent(q, &*mem, &mut out) {
                break;
            }
            let chain = match q.pop(&*mem) {
                Ok(Some(c)) => c,
                Ok(None) => break,
                Err(_) => {
                    out.needs_reset = true;
                    break;
                }
            };
            if chain.buffers.iter().any(|b| b.write) {
                out.notify |= q.push_used(mem, chain.head, 0).unwrap_or(false);
                out.needs_reset = true;
                break;
            }
            let Ok(data) = chain.read_limited(&*mem, MAX_TRANSMIT_BYTES) else {
                out.needs_reset = true;
                break;
            };
            budget.charge(data.len() as u64);
            self.keep(&data);
            if let Ok(n) = q.push_used(mem, chain.head, 0) {
                out.notify |= n;
            } else {
                out.needs_reset = true;
                break;
            }
        }
        out
    }

    /// Host to guest: a buffer is taken from the queue only while there is input for it, so an empty queue costs
    /// nothing. "The driver MUST NOT put a device-readable buffer in a receiveq"
    /// (`virtio:virtio-1.4§5.3.6.1`).
    fn receive(&mut self, q: &mut Queue, mem: &mut dyn GuestMemory) -> Served {
        let mut out = Served::default();
        let mut budget = Budget::chains(q);
        while !self.input.is_empty() {
            if budget.spent(q, &*mem, &mut out) {
                break;
            }
            let chain = match q.pop(&*mem) {
                Ok(Some(c)) => c,
                Ok(None) => break,
                Err(_) => {
                    out.needs_reset = true;
                    break;
                }
            };
            if chain.buffers.iter().any(|b| !b.write) {
                out.notify |= q.push_used(mem, chain.head, 0).unwrap_or(false);
                out.needs_reset = true;
                break;
            }
            let room = usize::try_from(chain.writable_len()).unwrap_or(usize::MAX);
            let take = room.min(self.input.len());
            let data: Vec<u8> = self.input.iter().take(take).copied().collect();
            let result = chain
                .write_all(mem, &data)
                .and_then(|n| q.push_used(mem, chain.head, n).map(|notify| (n, notify)));
            if let Ok((n, notify)) = result {
                let sent = usize::try_from(n).unwrap_or(take).min(take);
                self.input.drain(..sent);
                out.notify |= notify;
            } else {
                out.needs_reset = true;
                break;
            }
        }
        out
    }
}

impl VirtioDevice for ConsoleDevice {
    fn device_id(&self) -> u32 {
        DEVICE_ID
    }

    fn device_features(&self) -> u64 {
        self.features
    }

    fn queue_max(&self) -> Vec<u16> {
        vec![self.queue_size_max; 2]
    }

    /// Base class 0x07 (simple communication), sub class 0x80 (other); unconfirmed, the PCI class code tables
    /// were not read.
    fn pci_class(&self) -> (u8, u8, u8) {
        (0x07, 0x80, 0x00)
    }

    /// `cols` and `rows` read as zero unless F_SIZE was activated; `max_nr_ports` is always zero (no
    /// F_MULTIPORT); `emerg_wr` reads zero.
    fn config(&self, negotiated: u64) -> Vec<u8> {
        let mut c = vec![0u8; CONFIG_LEN];
        if negotiated & F_SIZE != 0 {
            c[0..2].copy_from_slice(&self.cols.to_le_bytes());
            c[2..4].copy_from_slice(&self.rows.to_le_bytes());
        }
        c
    }

    /// A write to `emerg_wr` is honoured whenever the feature is offered, on an unconfigured device too
    /// (`virtio:virtio-1.4§5.3.5.1`): the low byte goes to the output. Every other field is read-only.
    fn config_write(&mut self, offset: usize, data: &[u8]) {
        if self.features & F_EMERG_WRITE != 0 && offset == EMERG_WR_OFFSET {
            if let Some(&b) = data.first() {
                self.keep(&[b]);
            }
        }
    }

    fn service(&mut self, queue: u16, q: &mut Queue, mem: &mut dyn GuestMemory) -> Served {
        match queue {
            RECEIVEQ => self.receive(q, mem),
            TRANSMITQ => self.transmit(q, mem),
            _ => Served::default(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::queue::{DESC_F_NEXT, QueueLayout};
    use hypervkit_mem::VecMemory;

    fn queue() -> Queue {
        let layout = QueueLayout {
            size: 8,
            desc: 0x1000,
            driver: 0x2000,
            device: 0x3000,
        };
        Queue::new(layout, false, false).unwrap()
    }

    fn put(m: &mut VecMemory, i: u64, addr: u64, len: u32, flags: u16, next: u16) {
        let mut b = [0u8; 16];
        b[0..8].copy_from_slice(&addr.to_le_bytes());
        b[8..12].copy_from_slice(&len.to_le_bytes());
        b[12..14].copy_from_slice(&flags.to_le_bytes());
        b[14..16].copy_from_slice(&next.to_le_bytes());
        assert!(m.write(0x1000 + 16 * i, &b));
    }

    fn publish(m: &mut VecMemory) {
        assert!(m.write(0x2004, &0u16.to_le_bytes()));
        assert!(m.write(0x2002, &1u16.to_le_bytes()));
    }

    #[test]
    fn a_transmit_chain_above_the_cap_is_a_driver_error_and_nothing_is_taken() {
        // Two readable buffers of 8 MiB each, both backed: only the cap keeps them out of the output.
        let mut m = VecMemory::new(0x80_4000);
        put(&mut m, 0, 0, 0x80_0000, DESC_F_NEXT, 1);
        put(&mut m, 1, 0, 0x80_0000, 0, 0);
        publish(&mut m);
        let mut dev = ConsoleDevice::new(8);
        let served = dev.service(TRANSMITQ, &mut queue(), &mut m);
        assert!(served.needs_reset);
        assert_eq!(dev.output(), []);
    }

    #[test]
    fn a_transmit_chain_at_the_cap_is_still_accepted() {
        let mut m = VecMemory::new(0x4000);
        put(&mut m, 0, 0x100, 5, 0, 0);
        assert!(m.write(0x100, b"hello"));
        publish(&mut m);
        let mut dev = ConsoleDevice::new(8);
        let served = dev.service(TRANSMITQ, &mut queue(), &mut m);
        assert!(!served.needs_reset);
        assert_eq!(dev.output(), b"hello");
        assert_eq!(MAX_TRANSMIT_BYTES, 1 << 20);
    }
}
