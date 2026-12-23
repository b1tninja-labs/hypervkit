//! Split virtqueue, device side (`virtio:virtio-1.4§2.7`).
//!
//! Layouts (all little-endian, `virtio:virtio-1.4§2.7`, table of alignment and size):
//!
//! | part | alignment | size |
//! |---|---|---|
//! | descriptor table | 16 | `16 * size` |
//! | available ring | 2 | `6 + 2 * size` |
//! | used ring | 4 | `6 + 8 * size` |

use hypervkit_mem::{GuestMemory, read_checked, write_checked};
use std::fmt;
use std::sync::atomic::{Ordering, fence};

/// `VIRTQ_DESC_F_NEXT`: the buffer continues via `next` (`virtio:virtio-1.4§2.7.5`).
pub const DESC_F_NEXT: u16 = 1;
/// `VIRTQ_DESC_F_WRITE`: the buffer is device write-only (`virtio:virtio-1.4§2.7.5`).
pub const DESC_F_WRITE: u16 = 2;
/// `VIRTQ_DESC_F_INDIRECT`: the buffer holds a table of descriptors (`virtio:virtio-1.4§2.7.5`).
pub const DESC_F_INDIRECT: u16 = 4;
/// `VIRTQ_AVAIL_F_NO_INTERRUPT`: the driver asks for no used buffer notification (`virtio:virtio-1.4§2.7.6`).
pub const AVAIL_F_NO_INTERRUPT: u16 = 1;
/// `VIRTQ_USED_F_NO_NOTIFY`: the device asks for no available buffer notification (`virtio:virtio-1.4§2.7.8`).
pub const USED_F_NO_NOTIFY: u16 = 1;
/// The largest queue size (`virtio:virtio-1.4§2.7`, "The maximum Queue Size value is 32768").
pub const MAX_QUEUE_SIZE: u16 = 32768;
/// Size of one `struct virtq_desc` (`virtio:virtio-1.4§2.7.5`: le64 + le32 + le16 + le16).
pub const DESC_SIZE: u64 = 16;
/// The most device-readable bytes [`Chain::read_all`] collects: 1 MiB. A request that carries more is a driver
/// error, reported before any buffer is allocated; a device with a smaller natural bound (the network's frame
/// limit, the balloon's page list) checks that first, and one that needs another cap calls
/// [`Chain::read_limited`].
pub const MAX_READ_BYTES: u64 = 1 << 20;

/// Why a queue operation failed. After any of these the device should treat the queue as broken
/// (the MMIO model sets DEVICE_NEEDS_RESET, `virtio:virtio-1.4§2.1.2`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QueueError {
    /// The queue size is zero, not a power of two or above 32768 (`virtio:virtio-1.4§2.7`).
    BadSize(u16),
    /// A queue part is not aligned as the table in `virtio:virtio-1.4§2.7` requires (`virtio:virtio-1.4§2.7.1`).
    Misaligned(u64),
    /// Guest memory at this address is not backed.
    Memory(u64),
    /// The available index is further ahead of the device than the queue size allows.
    AvailIdxInvalid,
    /// A descriptor index (head or `next`) is not below the table length.
    DescriptorOutOfRange(u32),
    /// A chain is longer than the queue size, which also catches loops (`virtio:virtio-1.4§2.7.5.3.1`).
    ChainTooLong,
    /// `VIRTQ_DESC_F_INDIRECT` was used without VIRTIO_F_INDIRECT_DESC negotiated.
    IndirectNotNegotiated,
    /// An indirect table is malformed; the text names the rule (`virtio:virtio-1.4§2.7.5.3`).
    BadIndirect(&'static str),
    /// A guest-controlled address plus an offset the device adds to it wraps the 64-bit address space.
    AddressOverflow(u64),
    /// The device-readable part of a chain is longer than the caller's limit (the limit is in the variant).
    TooLarge(u64),
}

impl fmt::Display for QueueError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadSize(s) => write!(f, "bad queue size {s}"),
            Self::Misaligned(a) => write!(f, "misaligned queue part at {a:#x}"),
            Self::Memory(a) => write!(f, "guest memory fault at {a:#x}"),
            Self::AvailIdxInvalid => f.write_str("available index too far ahead"),
            Self::DescriptorOutOfRange(i) => write!(f, "descriptor index {i} out of range"),
            Self::ChainTooLong => f.write_str("descriptor chain longer than the queue"),
            Self::IndirectNotNegotiated => f.write_str("indirect descriptor without the feature"),
            Self::BadIndirect(why) => write!(f, "bad indirect table: {why}"),
            Self::AddressOverflow(a) => write!(f, "address {a:#x} plus an offset wraps"),
            Self::TooLarge(max) => write!(f, "readable length above the limit of {max} bytes"),
        }
    }
}

impl std::error::Error for QueueError {}

/// Where a driver put the three parts of a queue (`virtio:virtio-1.4§4.2.3.2` step 6: Descriptor Area, Driver
/// Area, Device Area) and how many entries it chose.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QueueLayout {
    /// Number of entries; a power of two, at most 32768.
    pub size: u16,
    /// Guest-physical address of the descriptor table (alignment 16).
    pub desc: u64,
    /// Guest-physical address of the available ring, the Driver Area (alignment 2).
    pub driver: u64,
    /// Guest-physical address of the used ring, the Device Area (alignment 4).
    pub device: u64,
}

impl QueueLayout {
    /// Check size and alignment (`virtio:virtio-1.4§2.7`, `virtio:virtio-1.4§2.7.1`).
    pub fn validate(&self) -> Result<(), QueueError> {
        if self.size == 0 || !self.size.is_power_of_two() || self.size > MAX_QUEUE_SIZE {
            return Err(QueueError::BadSize(self.size));
        }
        for (addr, align) in [(self.desc, 16), (self.driver, 2), (self.device, 4)] {
            if addr % align != 0 {
                return Err(QueueError::Misaligned(addr));
            }
        }
        let n = u64::from(self.size);
        // Descriptor table: 16 bytes each. Available ring: flags, idx, `size` entries, used_event. Used ring:
        // flags, idx, `size` 8-byte elements, avail_event (`virtio:virtio-1.4§2.7.6`, `§2.7.8`, `§2.7.9`).
        for (addr, bytes) in [
            (self.desc, 16 * n),
            (self.driver, 6 + 2 * n),
            (self.device, 6 + 8 * n),
        ] {
            if addr.checked_add(bytes).is_none() {
                return Err(QueueError::AddressOverflow(addr));
            }
        }
        Ok(())
    }
}

/// One descriptor, `struct virtq_desc` (`virtio:virtio-1.4§2.7.5`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Descriptor {
    /// Guest-physical address of the buffer (or of the indirect table).
    pub addr: u64,
    /// Length in bytes.
    pub len: u32,
    /// `DESC_F_*` flags.
    pub flags: u16,
    /// Next descriptor when `DESC_F_NEXT` is set.
    pub next: u16,
}

/// One buffer of a chain: a descriptor reduced to what a device needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Buffer {
    /// Guest-physical address.
    pub addr: u64,
    /// Length in bytes.
    pub len: u32,
    /// True when the device may write it (`DESC_F_WRITE`), false when the device may only read it.
    pub write: bool,
}

/// A descriptor chain taken from the available ring, indirect tables already expanded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Chain {
    /// Index of the head descriptor; the `id` to report in the used ring.
    pub head: u16,
    /// The buffers in chain order.
    pub buffers: Vec<Buffer>,
}

impl Chain {
    /// Total length of the device-readable buffers.
    pub fn readable_len(&self) -> u64 {
        self.buffers
            .iter()
            .filter(|b| !b.write)
            .map(|b| u64::from(b.len))
            .sum()
    }

    /// Total length of the device-writable buffers.
    pub fn writable_len(&self) -> u64 {
        self.buffers
            .iter()
            .filter(|b| b.write)
            .map(|b| u64::from(b.len))
            .sum()
    }

    /// Read all device-readable buffers, in order, up to [`MAX_READ_BYTES`].
    pub fn read_all<M: GuestMemory + ?Sized>(&self, mem: &M) -> Result<Vec<u8>, QueueError> {
        self.read_limited(mem, MAX_READ_BYTES)
    }

    /// Read all device-readable buffers, in order. When their total length is above `max` this fails with
    /// [`QueueError::TooLarge`] before anything is allocated or read.
    pub fn read_limited<M: GuestMemory + ?Sized>(
        &self,
        mem: &M,
        max: u64,
    ) -> Result<Vec<u8>, QueueError> {
        if self.readable_len() > max {
            return Err(QueueError::TooLarge(max));
        }
        let mut out = Vec::with_capacity(usize::try_from(self.readable_len()).unwrap_or(0));
        for b in self.buffers.iter().filter(|b| !b.write) {
            let at = out.len();
            out.resize(at + b.len as usize, 0);
            read_mem(mem, b.addr, &mut out[at..])?;
        }
        Ok(out)
    }

    /// Write `data` into the device-writable buffers in order, stopping when either runs out; returns the byte
    /// count, which is the `len` to report in the used ring (`virtio:virtio-1.4§2.7.8.2`).
    pub fn write_all<M: GuestMemory + ?Sized>(
        &self,
        mem: &mut M,
        mut data: &[u8],
    ) -> Result<u32, QueueError> {
        let mut written = 0u32;
        for b in self.buffers.iter().filter(|b| b.write) {
            if data.is_empty() {
                break;
            }
            let n = data.len().min(b.len as usize);
            write_mem(mem, b.addr, &data[..n])?;
            data = &data[n..];
            // n <= b.len, so the sum stays below the chain's own total, which fits u64; clamp for u32.
            written = written.saturating_add(u32::try_from(n).unwrap_or(u32::MAX));
        }
        Ok(written)
    }
}

/// Order what follows after what precedes, for the guest's stores that the device reads. The guest runs on
/// other threads against the same memory, so the ring protocol needs the same barriers a hardware device gets
/// from the bus.
fn acquire() {
    fence(Ordering::Acquire);
    #[cfg(test)]
    trace::event("acquire");
}

/// See [`acquire`]: orders the device's stores before the one that publishes them.
fn release() {
    fence(Ordering::Release);
    #[cfg(test)]
    trace::event("release");
}

/// A full (sequentially consistent) fence: the store-then-load barrier. A release or acquire fence does not order an
/// earlier store before a later load, and that is the one thing the notification-suppression protocol needs.
///
/// The device stores the used index (and, with EVENT_IDX, `avail_event`) and then loads what the driver wrote
/// (`used_event`, the available flags, and on the next [`Queue::pop`] the available index); the driver does the
/// mirror image, storing its available index (or `used_event`) and then loading the device's `avail_event` (or
/// flags) after its own barrier (`virtio:virtio-1.4§2.7.13.4.1`: the driver MUST perform a suitable memory barrier before
/// reading flags or avail_event; `§2.7.13` step 6 says the same of checking suppression after the idx update). Without
/// a full barrier on this side both can read the other's old value: the device sees no new buffer and the driver
/// sees no request for a notification, and the queue stalls until something else kicks it. That the device side
/// needs the same barrier is what Linux's `virtio_mb` and QEMU's `smp_mb` do; the specification text read here
/// states the rule for the driver only, and the kernel and QEMU sources are not in the catalogue, so the device
/// half is **unconfirmed**. A store-load reordering cannot be provoked in a unit test (it needs another thread on
/// a weakly ordered CPU, and x86 hides it); the tests pin where the fence sits in the access order instead.
fn full() {
    fence(Ordering::SeqCst);
    #[cfg(test)]
    trace::event("seqcst");
}

/// A per-thread log of memory accesses and fences, so a unit test can see their order.
#[cfg(test)]
mod trace {
    use std::cell::RefCell;

    thread_local! {
        static LOG: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
    }

    pub(super) fn event(what: &str) {
        LOG.with(|l| l.borrow_mut().push(what.to_string()));
    }

    pub(super) fn take() -> Vec<String> {
        LOG.with(|l| std::mem::take(&mut *l.borrow_mut()))
    }
}

/// `base + offset`, or [`QueueError::AddressOverflow`]: the only way the queue adds to a guest-controlled address.
fn at(base: u64, offset: u64) -> Result<u64, QueueError> {
    base.checked_add(offset)
        .ok_or(QueueError::AddressOverflow(base))
}

fn read_mem<M: GuestMemory + ?Sized>(mem: &M, gpa: u64, buf: &mut [u8]) -> Result<(), QueueError> {
    if read_checked(mem, gpa, buf) {
        Ok(())
    } else {
        Err(QueueError::Memory(gpa))
    }
}

fn write_mem<M: GuestMemory + ?Sized>(mem: &mut M, gpa: u64, buf: &[u8]) -> Result<(), QueueError> {
    if write_checked(mem, gpa, buf) {
        Ok(())
    } else {
        Err(QueueError::Memory(gpa))
    }
}

fn read_u16<M: GuestMemory + ?Sized>(mem: &M, gpa: u64) -> Result<u16, QueueError> {
    let mut b = [0u8; 2];
    read_mem(mem, gpa, &mut b)?;
    Ok(u16::from_le_bytes(b))
}

fn read_descriptor<M: GuestMemory + ?Sized>(mem: &M, gpa: u64) -> Result<Descriptor, QueueError> {
    let mut b = [0u8; 16];
    read_mem(mem, gpa, &mut b)?;
    Ok(Descriptor {
        addr: u64::from_le_bytes(b[0..8].try_into().unwrap_or_default()),
        len: u32::from_le_bytes(b[8..12].try_into().unwrap_or_default()),
        flags: u16::from_le_bytes(b[12..14].try_into().unwrap_or_default()),
        next: u16::from_le_bytes(b[14..16].try_into().unwrap_or_default()),
    })
}

/// `vring_need_event`: true when moving the used index from `old` to `new` crossed `event`, modulo 2^16. For a
/// step of one this is the rule of `virtio:virtio-1.4§2.7.7.2` ("idx ... was equal to used_event"); the general
/// form is the one the Linux helpers named in `virtio:virtio-1.4§2.7.11` use for batches.
pub fn need_event(event: u16, new: u16, old: u16) -> bool {
    new.wrapping_sub(event).wrapping_sub(1) < new.wrapping_sub(old)
}

/// The device's view of one split virtqueue.
#[derive(Debug, Clone)]
pub struct Queue {
    layout: QueueLayout,
    indirect: bool,
    event_idx: bool,
    next_avail: u16,
    next_used: u16,
    fault: bool,
}

impl Queue {
    /// A queue at `layout`, freshly enabled (both free-running indices start at 0, `virtio:virtio-1.4§2.7.6`).
    /// `indirect` is whether VIRTIO_F_INDIRECT_DESC was negotiated and `event_idx` whether VIRTIO_F_EVENT_IDX was
    /// (`virtio:virtio-1.4§6`).
    pub fn new(layout: QueueLayout, indirect: bool, event_idx: bool) -> Result<Self, QueueError> {
        layout.validate()?;
        Ok(Self {
            layout,
            indirect,
            event_idx,
            next_avail: 0,
            next_used: 0,
            fault: false,
        })
    }

    /// The layout this queue was built from.
    pub fn layout(&self) -> QueueLayout {
        self.layout
    }

    /// Index the device will read next from the available ring (free running).
    pub fn next_avail(&self) -> u16 {
        self.next_avail
    }

    /// The used index the device has published (free running).
    pub fn used_idx(&self) -> u16 {
        self.next_used
    }

    /// Take the next descriptor chain the driver made available, if any (`virtio:virtio-1.4§2.7.6`).
    ///
    /// The available index is consumed even when the chain is malformed, so one bad chain cannot be re-read
    /// forever; the error is still returned.
    pub fn pop<M: GuestMemory + ?Sized>(&mut self, mem: &M) -> Result<Option<Chain>, QueueError> {
        let avail = self.layout.driver;
        let idx = read_u16(mem, at(avail, 2)?)?;
        if idx == self.next_avail {
            return Ok(None);
        }
        // The driver writes the slot and the descriptors before it publishes `idx`; an acquire fence keeps the
        // reads of them from being satisfied ahead of the read of `idx` (the barrier pairs with the driver's).
        acquire();
        if idx.wrapping_sub(self.next_avail) > self.layout.size {
            return Err(QueueError::AvailIdxInvalid);
        }
        let slot = u64::from(self.next_avail % self.layout.size);
        let head = read_u16(mem, at(avail, 4 + 2 * slot)?)?;
        self.next_avail = self.next_avail.wrapping_add(1);
        self.walk(mem, head).map(Some)
    }

    fn walk<M: GuestMemory + ?Sized>(&self, mem: &M, head: u16) -> Result<Chain, QueueError> {
        let size = u32::from(self.layout.size);
        let mut buffers = Vec::new();
        let mut idx = u32::from(head);
        loop {
            if idx >= size {
                return Err(QueueError::DescriptorOutOfRange(idx));
            }
            if u32::try_from(buffers.len()).unwrap_or(u32::MAX) >= size {
                return Err(QueueError::ChainTooLong);
            }
            let d = read_descriptor(mem, at(self.layout.desc, u64::from(idx) * DESC_SIZE)?)?;
            if d.flags & DESC_F_INDIRECT != 0 {
                if !self.indirect {
                    return Err(QueueError::IndirectNotNegotiated);
                }
                if d.flags & DESC_F_NEXT != 0 {
                    return Err(QueueError::BadIndirect("INDIRECT and NEXT both set"));
                }
                // The write-only flag on the descriptor that refers to the table is ignored
                // (`virtio:virtio-1.4§2.7.5.3.2`); a normal-then-indirect chain is valid.
                self.walk_indirect(mem, &d, &mut buffers)?;
                break;
            }
            buffers.push(Buffer {
                addr: d.addr,
                len: d.len,
                write: d.flags & DESC_F_WRITE != 0,
            });
            if d.flags & DESC_F_NEXT == 0 {
                break;
            }
            idx = u32::from(d.next);
        }
        Ok(Chain { head, buffers })
    }

    fn walk_indirect<M: GuestMemory + ?Sized>(
        &self,
        mem: &M,
        table: &Descriptor,
        buffers: &mut Vec<Buffer>,
    ) -> Result<(), QueueError> {
        if table.len == 0 || u64::from(table.len) % DESC_SIZE != 0 {
            return Err(QueueError::BadIndirect("length is not a multiple of 16"));
        }
        if table.addr.checked_add(u64::from(table.len)).is_none() {
            return Err(QueueError::BadIndirect("table wraps the address space"));
        }
        let entries = u64::from(table.len) / DESC_SIZE;
        let limit = usize::from(self.layout.size);
        let mut idx = 0u64;
        loop {
            if buffers.len() >= limit {
                return Err(QueueError::ChainTooLong);
            }
            let d = read_descriptor(mem, at(table.addr, idx * DESC_SIZE)?)?;
            if d.flags & DESC_F_INDIRECT != 0 {
                // "MUST NOT set the VIRTQ_DESC_F_INDIRECT flag within an indirect descriptor"
                return Err(QueueError::BadIndirect("nested indirect"));
            }
            buffers.push(Buffer {
                addr: d.addr,
                len: d.len,
                write: d.flags & DESC_F_WRITE != 0,
            });
            if d.flags & DESC_F_NEXT == 0 {
                return Ok(());
            }
            idx = u64::from(d.next);
            if idx >= entries {
                return Err(QueueError::DescriptorOutOfRange(u32::from(d.next)));
            }
        }
    }

    /// Return a chain to the driver: write `{id: head, len}` into the used ring, then advance the used index
    /// (`len` is set before the index, `virtio:virtio-1.4§2.7.8.2`). Returns whether the driver should be sent a
    /// used buffer notification, per the suppression rules of `virtio:virtio-1.4§2.7.7.2`: with EVENT_IDX the
    /// `used_event` word decides, otherwise bit 0 of the available ring's flags does.
    ///
    /// An error means nothing was published (the element or the index could not be written). Once the index is
    /// written the buffer is returned for good: if the notification bookkeeping after it fails (the
    /// `avail_event` store, the `used_event` or flags load) the result is `Ok(true)`, the safe answer, and
    /// [`Queue::faulted`] turns true.
    pub fn push_used<M: GuestMemory + ?Sized>(
        &mut self,
        mem: &mut M,
        head: u16,
        len: u32,
    ) -> Result<bool, QueueError> {
        let used = self.layout.device;
        let old = self.next_used;
        let slot = u64::from(old % self.layout.size);
        let mut elem = [0u8; 8];
        elem[..4].copy_from_slice(&u32::from(head).to_le_bytes());
        elem[4..].copy_from_slice(&len.to_le_bytes());
        write_mem(mem, at(used, 4 + 8 * slot)?, &elem)?;
        let new = old.wrapping_add(1);
        let idx_at = at(used, 2)?;
        // The element must be visible to the driver before the index that announces it.
        release();
        write_mem(mem, idx_at, &new.to_le_bytes())?;
        self.next_used = new;
        // From here the buffer is returned: a failure of the notification bookkeeping must neither hide it nor
        // lose the notification. Report "notify" and mark the queue faulted so the transport asks for a reset.
        Ok(self.notification(mem, old, new).unwrap_or_else(|_| {
            self.fault = true;
            true
        }))
    }

    /// Whether the queue hit a fault after a buffer was already returned (the `avail_event` word could not be
    /// written or `used_event` / the available flags could not be read). The transport treats it like any
    /// other broken-queue condition.
    pub fn faulted(&self) -> bool {
        self.fault
    }

    /// Whether any available buffer is waiting (does not consume it). A read error counts as "no".
    pub fn has_avail<M: GuestMemory + ?Sized>(&self, mem: &M) -> bool {
        at(self.layout.driver, 2)
            .and_then(|a| read_u16(mem, a))
            .is_ok_and(|idx| idx != self.next_avail)
    }

    fn notification<M: GuestMemory + ?Sized>(
        &self,
        mem: &mut M,
        old: u16,
        new: u16,
    ) -> Result<bool, QueueError> {
        let used = self.layout.device;
        let avail = self.layout.driver;
        if self.event_idx {
            // `avail_event` (the u16 after the used ring) tells the driver which new available index it must notify
            // for (`virtio:virtio-1.4§2.7.10`: "the device ... uses avail_event ... to suppress notifications"); left
            // at 0 the driver kicks for the first buffer only and every later buffer waits for a host poll (seen with
            // the Linux virtio_console driver, 2026-12-19: its second `hvc0` write was never kicked).
            let avail_event = self.next_avail.to_le_bytes();
            write_mem(
                mem,
                at(used, 4 + 8 * u64::from(self.layout.size))?,
                &avail_event,
            )?;
            // Store (used idx, avail_event), then load (used_event, and the available index at the next pop): the
            // store-load barrier, see `full`. The driver's own barrier pairs with it.
            full();
            let used_event = read_u16(mem, at(avail, 4 + 2 * u64::from(self.layout.size))?)?;
            Ok(need_event(used_event, new, old))
        } else {
            // The used index was stored just before; the flags load must not be satisfied ahead of that store.
            full();
            let flags = read_u16(mem, avail)?;
            Ok(flags & AVAIL_F_NO_INTERRUPT == 0)
        }
    }

    /// Set or clear `VIRTQ_USED_F_NO_NOTIFY` in the used ring (`virtio:virtio-1.4§2.7.10.2`). Without EVENT_IDX the
    /// device may write 0 or 1; with it the device must write 0, so this refuses to set the bit then.
    pub fn set_no_notify<M: GuestMemory + ?Sized>(
        &self,
        mem: &mut M,
        no_notify: bool,
    ) -> Result<(), QueueError> {
        let v = u16::from(no_notify && !self.event_idx) * USED_F_NO_NOTIFY;
        let r = write_mem(mem, self.layout.device, &v.to_le_bytes());
        // The store of the flags must not be satisfied after the load of the available index that the caller makes
        // next (to see a buffer added while the flag was set): the same store-then-load barrier as in `push_used`,
        // see `full`. The driver's own barrier before reading the flags pairs with it
        // (`virtio:virtio-1.4§2.7.13.4.1`).
        full();
        r
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hypervkit_mem::VecMemory;

    const DESC: u64 = 0x1000;
    const AVAIL: u64 = 0x2000;
    const USED: u64 = 0x3000;
    const TABLE: u64 = 0x2800;

    fn layout(size: u16) -> QueueLayout {
        QueueLayout {
            size,
            desc: DESC,
            driver: AVAIL,
            device: USED,
        }
    }

    fn put_desc(m: &mut VecMemory, base: u64, i: u64, d: Descriptor) {
        let mut b = [0u8; 16];
        b[0..8].copy_from_slice(&d.addr.to_le_bytes());
        b[8..12].copy_from_slice(&d.len.to_le_bytes());
        b[12..14].copy_from_slice(&d.flags.to_le_bytes());
        b[14..16].copy_from_slice(&d.next.to_le_bytes());
        assert!(m.write(base + i * 16, &b));
    }

    fn d(addr: u64, len: u32, flags: u16, next: u16) -> Descriptor {
        Descriptor {
            addr,
            len,
            flags,
            next,
        }
    }

    /// Publish `head` at available slot `slot` and set the available index to `idx`.
    fn avail(m: &mut VecMemory, slot: u64, head: u16, idx: u16) {
        assert!(m.write(AVAIL + 4 + 2 * slot, &head.to_le_bytes()));
        assert!(m.write(AVAIL + 2, &idx.to_le_bytes()));
    }

    fn used_idx(m: &VecMemory) -> u16 {
        let mut b = [0u8; 2];
        assert!(m.read(USED + 2, &mut b));
        u16::from_le_bytes(b)
    }

    fn used_elem(m: &VecMemory, slot: u64) -> (u32, u32) {
        let mut b = [0u8; 8];
        assert!(m.read(USED + 4 + 8 * slot, &mut b));
        (
            u32::from_le_bytes(b[..4].try_into().unwrap()),
            u32::from_le_bytes(b[4..].try_into().unwrap()),
        )
    }

    #[test]
    fn layout_rules() {
        assert_eq!(
            layout(0).validate(),
            Err(QueueError::BadSize(0)),
            "zero size"
        );
        assert_eq!(layout(3).validate(), Err(QueueError::BadSize(3)));
        assert_eq!(layout(MAX_QUEUE_SIZE).validate(), Ok(()));
        let mut l = layout(8);
        l.desc = 0x1008;
        assert_eq!(l.validate(), Err(QueueError::Misaligned(0x1008)));
        l = layout(8);
        l.driver = 0x2001;
        assert_eq!(l.validate(), Err(QueueError::Misaligned(0x2001)));
        l = layout(8);
        l.device = 0x3002;
        assert_eq!(l.validate(), Err(QueueError::Misaligned(0x3002)));
    }

    #[test]
    fn layout_rejects_parts_that_wrap_the_address_space() {
        // Each part, aligned, whose end passes u64::MAX; the part that wraps is named in the error.
        let mut l = layout(8);
        l.desc = u64::MAX - 15; // 16-aligned? 0x...fff0 yes; 8 * 16 bytes overflow
        assert_eq!(l.validate(), Err(QueueError::AddressOverflow(l.desc)));
        l = layout(8);
        l.driver = u64::MAX - 1; // 2-aligned; 6 + 16 bytes overflow
        assert_eq!(l.validate(), Err(QueueError::AddressOverflow(l.driver)));
        l = layout(8);
        l.device = u64::MAX - 3; // 4-aligned; 6 + 64 bytes overflow
        assert_eq!(l.validate(), Err(QueueError::AddressOverflow(l.device)));
        // Just below the top is fine.
        l = layout(8);
        l.desc = (u64::MAX - 8 * 16) & !15; // aligned down, ends below 2^64
        assert_eq!(l.validate(), Ok(()));
        // And the enable path refuses it too.
        let mut bad = layout(8);
        bad.device = u64::MAX - 3;
        assert_eq!(
            Queue::new(bad, false, false).map(|_| ()),
            Err(QueueError::AddressOverflow(bad.device))
        );
    }

    #[test]
    fn a_chain_of_three_descriptors_in_table_order_not_slot_order() {
        let mut m = VecMemory::new(0x4000);
        // head 5 -> 2 -> 7; two readable, one writable
        put_desc(&mut m, DESC, 5, d(0x100, 4, DESC_F_NEXT, 2));
        put_desc(&mut m, DESC, 2, d(0x200, 8, DESC_F_NEXT, 7));
        put_desc(&mut m, DESC, 7, d(0x300, 16, DESC_F_WRITE, 0));
        avail(&mut m, 0, 5, 1);
        let mut q = Queue::new(layout(8), false, false).unwrap();
        let c = q.pop(&m).unwrap().unwrap();
        assert_eq!(c.head, 5);
        assert_eq!(
            c.buffers,
            vec![
                Buffer {
                    addr: 0x100,
                    len: 4,
                    write: false
                },
                Buffer {
                    addr: 0x200,
                    len: 8,
                    write: false
                },
                Buffer {
                    addr: 0x300,
                    len: 16,
                    write: true
                },
            ]
        );
        assert_eq!(c.readable_len(), 12);
        assert_eq!(c.writable_len(), 16);
        assert_eq!(q.pop(&m).unwrap(), None, "ring is now empty");
    }

    #[test]
    fn readable_bytes_are_gathered_and_writable_bytes_scattered() {
        let mut m = VecMemory::new(0x4000);
        assert!(m.write(0x100, b"ab"));
        assert!(m.write(0x200, b"cde"));
        put_desc(&mut m, DESC, 0, d(0x100, 2, DESC_F_NEXT, 1));
        put_desc(&mut m, DESC, 1, d(0x200, 3, DESC_F_NEXT, 2));
        put_desc(&mut m, DESC, 2, d(0x300, 2, DESC_F_WRITE | DESC_F_NEXT, 3));
        put_desc(&mut m, DESC, 3, d(0x400, 2, DESC_F_WRITE, 0));
        avail(&mut m, 0, 0, 1);
        let mut q = Queue::new(layout(4), false, false).unwrap();
        let c = q.pop(&m).unwrap().unwrap();
        assert_eq!(c.read_all(&m).unwrap(), b"abcde");
        assert_eq!(
            c.write_all(&mut m, b"WXYZ!").unwrap(),
            4,
            "only 4 bytes fit"
        );
        assert_eq!(&m.as_slice()[0x300..0x302], b"WX");
        assert_eq!(&m.as_slice()[0x400..0x402], b"YZ");
    }

    #[test]
    fn indirect_table_is_expanded_and_its_write_flag_ignored() {
        let mut m = VecMemory::new(0x4000);
        put_desc(&mut m, TABLE, 0, d(0x100, 4, DESC_F_NEXT, 1));
        put_desc(&mut m, TABLE, 1, d(0x200, 8, DESC_F_NEXT, 2));
        put_desc(&mut m, TABLE, 2, d(0x300, 8, DESC_F_WRITE, 0));
        // WRITE on the indirect descriptor must be ignored
        put_desc(
            &mut m,
            DESC,
            1,
            d(TABLE, 48, DESC_F_INDIRECT | DESC_F_WRITE, 0),
        );
        avail(&mut m, 0, 1, 1);
        let mut q = Queue::new(layout(4), true, false).unwrap();
        let c = q.pop(&m).unwrap().unwrap();
        assert_eq!(c.head, 1);
        assert_eq!(c.buffers.len(), 3);
        assert!(!c.buffers[0].write && !c.buffers[1].write && c.buffers[2].write);
    }

    #[test]
    fn a_normal_descriptor_may_precede_the_indirect_one() {
        let mut m = VecMemory::new(0x4000);
        put_desc(&mut m, TABLE, 0, d(0x300, 8, DESC_F_WRITE, 0));
        put_desc(&mut m, DESC, 0, d(0x100, 4, DESC_F_NEXT, 1));
        put_desc(&mut m, DESC, 1, d(TABLE, 16, DESC_F_INDIRECT, 0));
        avail(&mut m, 0, 0, 1);
        let mut q = Queue::new(layout(4), true, false).unwrap();
        assert_eq!(q.pop(&m).unwrap().unwrap().buffers.len(), 2);
    }

    #[test]
    fn indirect_misuse_is_refused() {
        let mut m = VecMemory::new(0x4000);
        put_desc(&mut m, TABLE, 0, d(0x300, 8, 0, 0));
        // not negotiated
        put_desc(&mut m, DESC, 0, d(TABLE, 16, DESC_F_INDIRECT, 0));
        avail(&mut m, 0, 0, 1);
        let mut q = Queue::new(layout(4), false, false).unwrap();
        assert_eq!(q.pop(&m), Err(QueueError::IndirectNotNegotiated));
        // INDIRECT | NEXT
        put_desc(
            &mut m,
            DESC,
            0,
            d(TABLE, 16, DESC_F_INDIRECT | DESC_F_NEXT, 1),
        );
        avail(&mut m, 1, 0, 2);
        let mut q = Queue::new(layout(4), true, false).unwrap();
        q.next_avail = 1;
        assert!(matches!(q.pop(&m), Err(QueueError::BadIndirect(_))));
        // length not a multiple of 16
        put_desc(&mut m, DESC, 0, d(TABLE, 20, DESC_F_INDIRECT, 0));
        avail(&mut m, 0, 0, 1);
        let mut q = Queue::new(layout(4), true, false).unwrap();
        assert!(matches!(q.pop(&m), Err(QueueError::BadIndirect(_))));
        // nested indirect
        put_desc(&mut m, TABLE, 0, d(TABLE, 16, DESC_F_INDIRECT, 0));
        put_desc(&mut m, DESC, 0, d(TABLE, 16, DESC_F_INDIRECT, 0));
        let mut q = Queue::new(layout(4), true, false).unwrap();
        assert!(matches!(q.pop(&m), Err(QueueError::BadIndirect(_))));
        // next beyond the table
        put_desc(&mut m, TABLE, 0, d(0x300, 8, DESC_F_NEXT, 5));
        let mut q = Queue::new(layout(4), true, false).unwrap();
        assert!(matches!(
            q.pop(&m),
            Err(QueueError::DescriptorOutOfRange(5))
        ));
    }

    #[test]
    fn loops_and_bad_indices_are_refused_and_the_slot_is_consumed() {
        let mut m = VecMemory::new(0x4000);
        put_desc(&mut m, DESC, 0, d(0x100, 4, DESC_F_NEXT, 1));
        put_desc(&mut m, DESC, 1, d(0x100, 4, DESC_F_NEXT, 0));
        avail(&mut m, 0, 0, 1);
        let mut q = Queue::new(layout(4), false, false).unwrap();
        assert_eq!(q.pop(&m), Err(QueueError::ChainTooLong));
        assert_eq!(q.next_avail(), 1, "bad chain is consumed");
        assert_eq!(q.pop(&m).unwrap(), None);
        avail(&mut m, 1, 9, 2);
        assert_eq!(q.pop(&m), Err(QueueError::DescriptorOutOfRange(9)));
        // avail idx further ahead than the queue can hold
        assert!(m.write(AVAIL + 2, &100u16.to_le_bytes()));
        assert_eq!(q.pop(&m), Err(QueueError::AvailIdxInvalid));
    }

    #[test]
    fn indices_wrap_at_65536() {
        let mut m = VecMemory::new(0x4000);
        let mut q = Queue::new(layout(4), false, false).unwrap();
        q.next_avail = 0xfffe;
        q.next_used = 0xfffe;
        // four buffers offered: avail idx goes 0xfffe -> 0x0002 (wrapped)
        for i in 0u16..4 {
            let slot = u64::from(0xfffe_u16.wrapping_add(i) % 4);
            put_desc(
                &mut m,
                DESC,
                u64::from(i),
                d(0x100 + u64::from(i) * 16, 16, DESC_F_WRITE, 0),
            );
            assert!(m.write(AVAIL + 4 + 2 * slot, &i.to_le_bytes()));
        }
        assert!(m.write(AVAIL + 2, &2u16.to_le_bytes()));
        for i in 0u16..4 {
            let c = q.pop(&m).unwrap().unwrap();
            assert_eq!(
                c.head,
                i,
                "ring slot {} read in order across the wrap",
                0xfffe_u16.wrapping_add(i) % 4
            );
            q.push_used(&mut m, c.head, 7).unwrap();
        }
        assert_eq!(q.pop(&m).unwrap(), None);
        assert_eq!(q.next_avail(), 2);
        assert_eq!(q.used_idx(), 2);
        assert_eq!(used_idx(&m), 2);
        // used slots follow the free-running index modulo size: 0xfffe%4=2, 3, 0, 1
        assert_eq!(used_elem(&m, 2), (0, 7));
        assert_eq!(used_elem(&m, 3), (1, 7));
        assert_eq!(used_elem(&m, 0), (2, 7));
        assert_eq!(used_elem(&m, 1), (3, 7));
    }

    #[test]
    fn used_ring_update_and_flag_based_suppression() {
        let mut m = VecMemory::new(0x4000);
        let mut q = Queue::new(layout(4), false, false).unwrap();
        assert!(q.push_used(&mut m, 3, 99).unwrap(), "flags 0: must notify");
        assert_eq!(used_elem(&m, 0), (3, 99));
        assert_eq!(used_idx(&m), 1);
        assert!(m.write(AVAIL, &AVAIL_F_NO_INTERRUPT.to_le_bytes()));
        assert!(!q.push_used(&mut m, 1, 0).unwrap(), "flags 1: suppressed");
        assert_eq!(used_idx(&m), 2, "still published");
    }

    #[test]
    fn used_event_suppression_including_wrap() {
        let mut m = VecMemory::new(0x4000);
        let mut q = Queue::new(layout(4), false, true).unwrap();
        let ue = AVAIL + 4 + 2 * 4;
        // used_event 1: notify only when idx 1 is written (second buffer)
        assert!(m.write(ue, &1u16.to_le_bytes()));
        assert!(!q.push_used(&mut m, 0, 0).unwrap());
        assert!(q.push_used(&mut m, 0, 0).unwrap());
        assert!(!q.push_used(&mut m, 0, 0).unwrap());
        // across the wrap: used_event 0 fires again after the 65536th buffer
        q.next_used = 0xffff;
        assert!(m.write(ue, &0u16.to_le_bytes()));
        assert!(
            !q.push_used(&mut m, 0, 0).unwrap(),
            "old=0xffff, event 0 not crossed"
        );
        assert!(q.push_used(&mut m, 0, 0).unwrap(), "old=0, event 0 crossed");
        // the AVAIL_F_NO_INTERRUPT flag is ignored with EVENT_IDX
        assert!(m.write(AVAIL, &1u16.to_le_bytes()));
        assert!(m.write(ue, &q.used_idx().to_le_bytes()));
        assert!(q.push_used(&mut m, 0, 0).unwrap());
    }

    #[test]
    fn need_event_matches_the_reference_rule() {
        assert!(need_event(5, 6, 5));
        assert!(!need_event(5, 7, 6));
        assert!(need_event(0, 1, 0xffff));
        assert!(!need_event(1, 3, 2));
        assert!(need_event(2, 5, 0), "batch crossing the event");
    }

    #[test]
    fn no_notify_flag_is_only_written_without_event_idx() {
        let mut m = VecMemory::new(0x4000);
        let q = Queue::new(layout(4), false, false).unwrap();
        q.set_no_notify(&mut m, true).unwrap();
        let mut b = [0u8; 2];
        assert!(m.read(USED, &mut b));
        assert_eq!(u16::from_le_bytes(b), USED_F_NO_NOTIFY);
        q.set_no_notify(&mut m, false).unwrap();
        assert!(m.read(USED, &mut b));
        assert_eq!(b, [0, 0]);
        let q = Queue::new(layout(4), false, true).unwrap();
        q.set_no_notify(&mut m, true).unwrap();
        assert!(m.read(USED, &mut b));
        assert_eq!(b, [0, 0], "EVENT_IDX: device must write 0");
    }

    #[test]
    fn with_event_idx_the_device_publishes_avail_event_after_each_used_buffer() {
        let mut m = VecMemory::new(0x4000);
        let mut q = Queue::new(layout(4), false, true).unwrap();
        // Two chains available (descriptors 0 and 1, one byte each), avail idx 2.
        for i in 0..2u64 {
            put_desc(
                &mut m,
                DESC,
                i,
                Descriptor {
                    addr: 0x100,
                    len: 1,
                    flags: 0,
                    next: 0,
                },
            );
            assert!(m.write(AVAIL + 4 + 2 * i, &u16::try_from(i).unwrap().to_le_bytes()));
        }
        assert!(m.write(AVAIL + 2, &2u16.to_le_bytes()));
        let avail_event = USED + 4 + 8 * 4;
        let read = |m: &VecMemory| {
            let mut b = [0u8; 2];
            assert!(m.read(avail_event, &mut b));
            u16::from_le_bytes(b)
        };
        let first = q.pop(&m).unwrap().unwrap();
        q.push_used(&mut m, first.head, 0).unwrap();
        assert_eq!(
            read(&m),
            1,
            "the driver must notify only for the buffer after the one consumed"
        );
        let second = q.pop(&m).unwrap().unwrap();
        q.push_used(&mut m, second.head, 0).unwrap();
        assert_eq!(read(&m), 2);
    }

    #[test]
    fn unbacked_memory_is_a_memory_error() {
        let m = VecMemory::new(0x100);
        let mut q = Queue::new(layout(4), false, false).unwrap();
        assert_eq!(q.pop(&m), Err(QueueError::Memory(AVAIL + 2)));
    }

    /// Memory that backs every address, so only the device's own arithmetic can refuse an access. Counts reads.
    #[derive(Default)]
    struct Anywhere {
        reads: std::cell::Cell<u32>,
    }

    impl GuestMemory for Anywhere {
        fn read(&self, _: u64, buf: &mut [u8]) -> bool {
            self.reads.set(self.reads.get() + 1);
            buf.fill(0);
            true
        }
        fn write(&mut self, _: u64, _: &[u8]) -> bool {
            true
        }
    }

    /// A queue that skipped the enable-time layout check, to exercise the use-time defence on its own.
    fn unchecked(layout: QueueLayout, indirect: bool, event_idx: bool) -> Queue {
        Queue {
            layout,
            indirect,
            event_idx,
            next_avail: 0,
            next_used: 0,
            fault: false,
        }
    }

    fn at_layout(size: u16, desc: u64, driver: u64, device: u64) -> QueueLayout {
        QueueLayout {
            size,
            desc,
            driver,
            device,
        }
    }

    #[test]
    fn an_available_ring_at_the_top_of_the_address_space_is_an_error_not_a_panic() {
        let m = Anywhere::default();
        let mut q = unchecked(at_layout(4, DESC, u64::MAX - 1, USED), false, false);
        assert_eq!(q.pop(&m), Err(QueueError::AddressOverflow(u64::MAX - 1)));
    }

    #[test]
    fn a_descriptor_table_at_the_top_of_the_address_space_is_an_error_not_a_panic() {
        let mut m = VecMemory::new(0x4000);
        avail(&mut m, 0, 1, 1); // head 1: table + 16 wraps
        let desc = u64::MAX - 15;
        let mut q = unchecked(at_layout(4, desc, AVAIL, USED), false, false);
        assert_eq!(q.pop(&m), Err(QueueError::AddressOverflow(desc)));
        assert_eq!(q.next_avail(), 1, "the bad chain is still consumed");
    }

    #[test]
    fn an_indirect_table_that_wraps_the_address_space_is_refused() {
        let mut m = VecMemory::new(0x4000);
        put_desc(&mut m, DESC, 0, d(u64::MAX - 7, 32, DESC_F_INDIRECT, 0));
        avail(&mut m, 0, 0, 1);
        let mut q = Queue::new(layout(4), true, false).unwrap();
        assert!(matches!(
            q.pop(&m),
            Err(QueueError::BadIndirect("table wraps the address space"))
        ));
    }

    #[test]
    fn a_used_ring_at_the_top_of_the_address_space_is_an_error_not_a_panic() {
        let mut m = Anywhere::default();
        // The element would be at device + 4: it wraps.
        let mut q = unchecked(at_layout(4, DESC, AVAIL, u64::MAX - 3), false, false);
        assert_eq!(
            q.push_used(&mut m, 0, 0),
            Err(QueueError::AddressOverflow(u64::MAX - 3))
        );
        // The element and the index fit, `avail_event` (device + 4 + 8 * size) does not. This used to be an
        // `Err` that hid a buffer already returned and lost its notification; now the buffer counts as returned,
        // the answer is "notify" and the queue is marked faulted.
        let device = u64::MAX - 31;
        let mut q = unchecked(at_layout(4, DESC, AVAIL, device), false, true);
        assert_eq!(q.push_used(&mut m, 0, 0), Ok(true));
        assert!(q.faulted());
        assert_eq!(q.used_idx(), 1);
        // `used_event` (driver + 4 + 2 * size) does not: the same.
        let driver = u64::MAX - 7;
        let mut q = unchecked(at_layout(4, DESC, driver, USED), false, true);
        assert_eq!(q.push_used(&mut m, 0, 0), Ok(true));
        assert!(q.faulted());
        assert_eq!(q.used_idx(), 1);
    }

    /// Logs every access into the per-thread trace beside the fences.
    struct Spy(VecMemory);

    impl GuestMemory for Spy {
        fn read(&self, gpa: u64, buf: &mut [u8]) -> bool {
            trace::event(&format!("read {gpa:#x}"));
            self.0.read(gpa, buf)
        }
        fn write(&mut self, gpa: u64, buf: &[u8]) -> bool {
            trace::event(&format!("write {gpa:#x}"));
            self.0.write(gpa, buf)
        }
    }

    #[test]
    fn pop_fences_after_the_available_index_and_push_used_before_the_used_index() {
        let mut m = Spy(VecMemory::new(0x4000));
        put_desc(&mut m.0, DESC, 0, d(0x100, 4, 0, 0));
        avail(&mut m.0, 0, 0, 1);
        let mut q = Queue::new(layout(4), false, false).unwrap();
        let _ = trace::take();
        let c = q.pop(&m).unwrap().unwrap();
        assert_eq!(
            trace::take()[..3],
            [
                format!("read {:#x}", AVAIL + 2),
                "acquire".to_string(),
                format!("read {:#x}", AVAIL + 4),
            ],
            "the slot is read after the acquire that follows the index"
        );
        q.push_used(&mut m, c.head, 0).unwrap();
        assert_eq!(
            trace::take()[..3],
            [
                format!("write {:#x}", USED + 4),
                "release".to_string(),
                format!("write {:#x}", USED + 2),
            ],
            "the element is written, then the release, then the index"
        );
    }

    #[test]
    fn the_store_load_fence_sits_between_the_used_side_stores_and_the_driver_side_loads() {
        // EVENT_IDX: used idx store, avail_event store, full fence, used_event load.
        let mut m = Spy(VecMemory::new(0x4000));
        put_desc(&mut m.0, DESC, 0, d(0x100, 4, 0, 0));
        avail(&mut m.0, 0, 0, 1);
        let mut q = Queue::new(layout(4), false, true).unwrap();
        let c = q.pop(&m).unwrap().unwrap();
        let _ = trace::take();
        q.push_used(&mut m, c.head, 0).unwrap();
        assert_eq!(
            trace::take(),
            [
                format!("write {:#x}", USED + 4),
                "release".to_string(),
                format!("write {:#x}", USED + 2),
                format!("write {:#x}", USED + 4 + 8 * 4),
                "seqcst".to_string(),
                format!("read {:#x}", AVAIL + 4 + 2 * 4),
            ]
        );
        // Without EVENT_IDX: used idx store, full fence, flags load.
        let mut m = Spy(VecMemory::new(0x4000));
        put_desc(&mut m.0, DESC, 0, d(0x100, 4, 0, 0));
        avail(&mut m.0, 0, 0, 1);
        let mut q = Queue::new(layout(4), false, false).unwrap();
        let c = q.pop(&m).unwrap().unwrap();
        let _ = trace::take();
        q.push_used(&mut m, c.head, 0).unwrap();
        assert_eq!(
            trace::take()[2..],
            [
                format!("write {:#x}", USED + 2),
                "seqcst".to_string(),
                format!("read {AVAIL:#x}"),
            ]
        );
    }

    #[test]
    fn set_no_notify_fences_after_the_flags_store() {
        for event_idx in [false, true] {
            let mut m = Spy(VecMemory::new(0x4000));
            let q = Queue::new(layout(4), false, event_idx).unwrap();
            for no_notify in [true, false] {
                let _ = trace::take();
                q.set_no_notify(&mut m, no_notify).unwrap();
                assert_eq!(
                    trace::take(),
                    [format!("write {USED:#x}"), "seqcst".to_string()],
                    "event_idx {event_idx}, no_notify {no_notify}: store, then the full fence"
                );
            }
        }
        // A store that faults is fenced too (the caller reads the available index next either way).
        let mut m = Spy(VecMemory::new(0x4000));
        let mut l = layout(4);
        l.device = 0x10_0000;
        let q = Queue::new(l, false, false).unwrap();
        let _ = trace::take();
        assert!(q.set_no_notify(&mut m, true).is_err());
        assert!(trace::take().contains(&"seqcst".to_string()));
    }

    #[test]
    fn a_failed_avail_event_store_still_notifies_and_marks_the_queue_faulted() {
        // The memory ends exactly where `avail_event` would start: the element and the index are backed.
        let used = 0x100u64;
        let mut m = VecMemory::new(usize::try_from(used + 4 + 8 * 4).unwrap());
        let mut q = Queue::new(at_layout(4, 0, 0x40, used), false, true).unwrap();
        assert!(!q.faulted());
        assert_eq!(q.push_used(&mut m, 2, 5), Ok(true));
        assert!(q.faulted());
        assert_eq!(q.used_idx(), 1, "the buffer is returned");
        let mut b = [0u8; 2];
        assert!(m.read(used + 2, &mut b));
        assert_eq!(u16::from_le_bytes(b), 1, "and published");
    }

    #[test]
    fn a_failed_used_event_load_still_notifies_and_marks_the_queue_faulted() {
        // The available ring ends where `used_event` would start.
        let driver = 0x40u64;
        let mut m = VecMemory::new(usize::try_from(driver + 4 + 2 * 4).unwrap());
        // The used ring sits at 0, inside the memory; the descriptor table is never touched here.
        let mut q = Queue::new(at_layout(4, 0x200, driver, 0), false, true).unwrap();
        assert_eq!(q.push_used(&mut m, 0, 0), Ok(true));
        assert!(q.faulted());
        assert_eq!(q.used_idx(), 1);
    }

    #[test]
    fn a_failed_flags_load_without_event_idx_notifies_and_faults_too() {
        let mut m = VecMemory::new(0x30);
        // The available ring starts past the end of memory: the flags cannot be read.
        let mut q = Queue::new(at_layout(4, 0, 0x100, 0x10), false, false).unwrap();
        assert_eq!(q.push_used(&mut m, 0, 0), Ok(true));
        assert!(q.faulted());
    }

    #[test]
    fn has_avail_peeks_without_consuming() {
        let mut m = VecMemory::new(0x4000);
        put_desc(&mut m, DESC, 0, d(0x100, 4, 0, 0));
        let mut q = Queue::new(layout(4), false, false).unwrap();
        assert!(!q.has_avail(&m));
        avail(&mut m, 0, 0, 1);
        assert!(q.has_avail(&m));
        assert!(q.has_avail(&m), "still there");
        q.pop(&m).unwrap().unwrap();
        assert!(!q.has_avail(&m));
        assert!(
            !q.has_avail(&VecMemory::new(0)),
            "unreadable counts as empty"
        );
    }

    #[test]
    fn read_all_refuses_a_long_chain_before_reading_or_allocating() {
        let m = Anywhere::default();
        let chain = Chain {
            head: 0,
            buffers: vec![
                Buffer {
                    addr: 0,
                    len: u32::MAX,
                    write: false,
                },
                Buffer {
                    addr: 0,
                    len: u32::MAX,
                    write: false,
                },
            ],
        };
        assert_eq!(
            chain.read_all(&m),
            Err(QueueError::TooLarge(MAX_READ_BYTES))
        );
        assert_eq!(chain.read_limited(&m, 7), Err(QueueError::TooLarge(7)));
        assert_eq!(m.reads.get(), 0);
        let ok = Chain {
            head: 0,
            buffers: vec![Buffer {
                addr: 0,
                len: 7,
                write: false,
            }],
        };
        assert_eq!(ok.read_limited(&m, 7).unwrap().len(), 7);
    }

    #[test]
    fn read_all_never_hands_the_memory_a_wrapping_range() {
        let m = Anywhere::default();
        let chain = Chain {
            head: 0,
            buffers: vec![Buffer {
                addr: u64::MAX - 1,
                len: 4,
                write: false,
            }],
        };
        assert_eq!(chain.read_all(&m), Err(QueueError::Memory(u64::MAX - 1)));
        assert_eq!(m.reads.get(), 0);
    }
}
