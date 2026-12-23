//! The traditional memory balloon device (`virtio:virtio-1.4§5.5`): device ID 5. Queues `inflateq` (0),
//! `deflateq` (1) and, when VIRTIO_BALLOON_F_STATS_VQ is offered, `statsq` (2) (`virtio:virtio-1.4§5.5.2`).
//! Free page hinting, page poison and free page reporting are not offered, so the configuration space is the
//! two fields `num_pages` and `actual` (`virtio:virtio-1.4§5.5.4`), and VIRTIO_BALLOON_F_MUST_TELL_HOST is not
//! offered either.
//!
//! The host asks for memory with [`BalloonDevice::set_target_pages`] and then tells the transport
//! (`VirtioPciDevice::config_changed`) so the driver learns of it. The device records every page frame number
//! the driver inflated in [`BalloonDevice::inflated_pages`] and keeps the `actual` value the driver wrote. A
//! statistics round trip is started by [`BalloonDevice::request_stats`] followed by a pump of the transport;
//! the answer is read with [`BalloonDevice::stats`].
//!
//! Nothing here touches guest memory other than the descriptors of the buffers the driver gave: a real VMM
//! would also unmap or discard the inflated pages, which is outside this crate.

use std::collections::{BTreeMap, BTreeSet};

use crate::device::{Budget, Served, VirtioDevice};
use crate::mmio::{F_EVENT_IDX, F_INDIRECT_DESC};
use crate::queue::Queue;
use hypervkit_mem::GuestMemory;

/// Balloon device ID (`virtio:virtio-1.4§5.5.1`).
pub const DEVICE_ID: u32 = 5;
/// `inflateq` (`virtio:virtio-1.4§5.5.2`).
pub const INFLATEQ: u16 = 0;
/// `deflateq` (`virtio:virtio-1.4§5.5.2`).
pub const DEFLATEQ: u16 = 1;
/// `statsq` (`virtio:virtio-1.4§5.5.2`), present only with VIRTIO_BALLOON_F_STATS_VQ.
pub const STATSQ: u16 = 2;
/// VIRTIO_BALLOON_F_STATS_VQ (`virtio:virtio-1.4§5.5.3`, bit 1).
pub const F_STATS_VQ: u64 = 1 << 1;
/// VIRTIO_BALLOON_F_DEFLATE_ON_OOM (`virtio:virtio-1.4§5.5.3`, bit 2).
pub const F_DEFLATE_ON_OOM: u64 = 1 << 2;
/// Length of the configuration space this device exposes: `le32 num_pages`, `le32 actual`
/// (`virtio:virtio-1.4§5.5.4`; the later fields need features that are never offered).
pub const CONFIG_LEN: usize = 8;
/// Offset of `actual` in the configuration space.
pub const ACTUAL_OFFSET: usize = 4;
/// Size of one page frame number entry: the buffer is an array of `le32` addresses divided by 4096
/// (`virtio:virtio-1.4§5.5.6`).
pub const PFN_LEN: usize = 4;
/// Size of one `struct virtio_balloon_stat`: `le16 tag` and `le64 val`, packed
/// (`virtio:virtio-1.4§5.5.6.3`). The text of that section also says "multiple of 6 bytes" for the buffer size,
/// which does not match the 10-byte packed struct; this device requires a multiple of 10 (unconfirmed which
/// the specification means).
pub const STAT_LEN: usize = 10;
/// Most bytes accepted in one inflate, deflate or stats buffer. An implementation limit of this crate, not from
/// the specification: it bounds what a guest can make the device allocate.
pub const MAX_BUFFER_BYTES: u64 = 1 << 20;

/// VIRTIO_BALLOON_S_* statistic tags (`virtio:virtio-1.4§5.5.6.4`).
pub mod stat {
    /// Memory swapped in, bytes.
    pub const SWAP_IN: u16 = 0;
    /// Memory swapped out, bytes.
    pub const SWAP_OUT: u16 = 1;
    /// Major page faults.
    pub const MAJFLT: u16 = 2;
    /// Minor page faults.
    pub const MINFLT: u16 = 3;
    /// Memory not used for any purpose, bytes.
    pub const MEMFREE: u16 = 4;
    /// Total memory, bytes.
    pub const MEMTOT: u16 = 5;
    /// Estimate of memory available for new applications, bytes.
    pub const AVAIL: u16 = 6;
    /// Memory quickly reclaimable without I/O, bytes.
    pub const CACHES: u16 = 7;
    /// Successful hugetlb allocations.
    pub const HTLB_PGALLOC: u16 = 8;
    /// Failed hugetlb allocations.
    pub const HTLB_PGFAIL: u16 = 9;
}

/// The most page numbers remembered as inflated: 16 GiB of 4 KiB pages (the host's choice, far above any guest run
/// here). A page reported past it is counted in [`BalloonDevice::inflate_refused`] and not remembered.
pub const MAX_INFLATED_PAGES: usize = 1 << 22;
/// The page-number bytes one call reads before it leaves the rest for the next one.
const MAX_BYTES_PER_CALL: u64 = 4 << 20;

/// A traditional virtio memory balloon.
#[derive(Debug)]
pub struct BalloonDevice {
    queue_size_max: u16,
    features: u64,
    num_pages: u32,
    actual: u32,
    inflated: BTreeSet<u32>,
    unknown_deflates: u64,
    inflate_refused: u64,
    stats: BTreeMap<u16, u64>,
    stats_updates: u64,
    stats_requested: bool,
    /// Head of the statsq buffer the device holds back to start the next request
    /// (`virtio:virtio-1.4§5.5.6.3`, step 5).
    stats_held: Option<u16>,
}

impl BalloonDevice {
    /// A balloon whose queues hold at most `queue_size_max` entries (a power of two, at most 32768). Offers
    /// VIRTIO_BALLOON_F_STATS_VQ and VIRTIO_BALLOON_F_DEFLATE_ON_OOM besides VIRTIO_F_INDIRECT_DESC and
    /// VIRTIO_F_EVENT_IDX; the target is zero pages.
    pub fn new(queue_size_max: u16) -> Self {
        Self {
            queue_size_max,
            features: F_INDIRECT_DESC | F_EVENT_IDX | F_STATS_VQ | F_DEFLATE_ON_OOM,
            num_pages: 0,
            actual: 0,
            inflated: BTreeSet::new(),
            unknown_deflates: 0,
            inflate_refused: 0,
            stats: BTreeMap::new(),
            stats_updates: 0,
            stats_requested: false,
            stats_held: None,
        }
    }

    /// Do not offer VIRTIO_BALLOON_F_STATS_VQ: the device then has two queues.
    #[must_use]
    pub fn without_stats_vq(mut self) -> Self {
        self.features &= !F_STATS_VQ;
        self
    }

    /// Do not offer VIRTIO_BALLOON_F_DEFLATE_ON_OOM.
    #[must_use]
    pub fn without_deflate_on_oom(mut self) -> Self {
        self.features &= !F_DEFLATE_ON_OOM;
        self
    }

    /// Ask the guest for `pages` pages in the balloon (`num_pages`, counted in 4 KiB units like the page frame
    /// numbers, `virtio:virtio-1.4§5.5.6`). Returns whether the value changed; the caller then tells the
    /// transport (`VirtioPciDevice::config_changed`) so the driver re-reads it.
    pub fn set_target_pages(&mut self, pages: u32) -> bool {
        let changed = self.num_pages != pages;
        self.num_pages = pages;
        changed
    }

    /// The `num_pages` the host asked for.
    pub fn target_pages(&self) -> u32 {
        self.num_pages
    }

    /// The `actual` value the driver last wrote (`virtio:virtio-1.4§5.5.6`, step 5).
    pub fn actual_pages(&self) -> u32 {
        self.actual
    }

    /// Every page frame number the driver inflated and has not deflated, in ascending order.
    pub fn inflated_pages(&self) -> &BTreeSet<u32> {
        &self.inflated
    }

    /// Deflated page frame numbers that were not in the balloon (a driver bug or a repeated deflate; the
    /// buffer is still acknowledged, because the specification states no requirement either way: unconfirmed).
    pub fn unknown_deflates(&self) -> u64 {
        self.unknown_deflates
    }

    /// Inflated page numbers not remembered because [`MAX_INFLATED_PAGES`] already were.
    pub fn inflate_refused(&self) -> u64 {
        self.inflate_refused
    }

    /// The latest statistics the driver reported, by tag. Unknown tags are kept as sent
    /// (`virtio:virtio-1.4§5.5.6.3.2` only says a device must ignore what it does not recognise; they are
    /// stored and left to the caller). A tag repeated in one buffer keeps its last value.
    pub fn stats(&self) -> &BTreeMap<u16, u64> {
        &self.stats
    }

    /// How many statsq buffers have been parsed since the last reset.
    pub fn stats_updates(&self) -> u64 {
        self.stats_updates
    }

    /// Ask the driver for fresh statistics: the next time the transport serves the statsq (a pump), the held
    /// buffer is returned as used so the driver refills it (`virtio:virtio-1.4§5.5.6.3`, step 1). If the
    /// driver has not given a buffer yet, the request waits for it.
    pub fn request_stats(&mut self) {
        self.stats_requested = true;
    }

    /// Whether a request is waiting for the driver's answer.
    pub fn stats_pending(&self) -> bool {
        self.stats_requested
    }

    /// Read one inflate or deflate chain into page frame numbers. Err is a protocol violation.
    fn read_pfns(
        q: &mut Queue,
        mem: &mut dyn GuestMemory,
    ) -> Result<Option<(u16, Vec<u32>)>, Option<u16>> {
        let chain = match q.pop(&*mem) {
            Ok(Some(c)) => c,
            Ok(None) => return Ok(None),
            Err(_) => return Err(None),
        };
        // Both queues carry device-readable data only; the specification states the direction by showing the
        // driver "adding the descriptor" and the device never writing (`§5.5.6`): unconfirmed as a MUST.
        if chain.buffers.iter().any(|b| b.write)
            || chain.readable_len() > MAX_BUFFER_BYTES
            || chain.readable_len() % PFN_LEN as u64 != 0
        {
            return Err(Some(chain.head));
        }
        let Ok(data) = chain.read_all(&*mem) else {
            return Err(Some(chain.head));
        };
        let pfns = data
            .chunks_exact(PFN_LEN)
            .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
            .collect();
        Ok(Some((chain.head, pfns)))
    }

    fn page_queue(&mut self, inflate: bool, q: &mut Queue, mem: &mut dyn GuestMemory) -> Served {
        let mut out = Served::default();
        let mut budget = Budget::bytes(q, MAX_BYTES_PER_CALL);
        loop {
            if budget.spent(q, &*mem, &mut out) {
                break;
            }
            match Self::read_pfns(q, mem) {
                Ok(None) => break,
                Ok(Some((head, pfns))) => {
                    budget.charge((pfns.len() * PFN_LEN) as u64);
                    for pfn in pfns {
                        if inflate {
                            if self.inflated.len() < MAX_INFLATED_PAGES
                                || self.inflated.contains(&pfn)
                            {
                                self.inflated.insert(pfn);
                            } else {
                                self.inflate_refused = self.inflate_refused.saturating_add(1);
                            }
                        } else if !self.inflated.remove(&pfn) {
                            self.unknown_deflates += 1;
                        }
                    }
                    if let Ok(n) = q.push_used(mem, head, 0) {
                        out.notify |= n;
                    } else {
                        out.needs_reset = true;
                        break;
                    }
                }
                Err(head) => {
                    if let Some(h) = head {
                        out.notify |= q.push_used(mem, h, 0).unwrap_or(false);
                    }
                    out.needs_reset = true;
                    break;
                }
            }
        }
        out
    }

    fn stats_queue(&mut self, q: &mut Queue, mem: &mut dyn GuestMemory) -> Served {
        let mut out = Served::default();
        loop {
            let chain = match q.pop(&*mem) {
                Ok(Some(c)) => c,
                Ok(None) => break,
                Err(_) => {
                    out.needs_reset = true;
                    break;
                }
            };
            // "at most one buffer ... at all times" (`virtio:virtio-1.4§5.5.6.3.1`), output buffers only.
            let bad = self.stats_held.is_some()
                || chain.buffers.iter().any(|b| b.write)
                || chain.readable_len() > MAX_BUFFER_BYTES
                || chain.readable_len() % STAT_LEN as u64 != 0;
            let data = if bad {
                None
            } else {
                chain.read_all(&*mem).ok()
            };
            let Some(data) = data else {
                out.notify |= q.push_used(mem, chain.head, 0).unwrap_or(false);
                out.needs_reset = true;
                break;
            };
            for e in data.chunks_exact(STAT_LEN) {
                let tag = u16::from_le_bytes([e[0], e[1]]);
                let mut v = [0u8; 8];
                v.copy_from_slice(&e[2..]);
                self.stats.insert(tag, u64::from_le_bytes(v));
            }
            self.stats_updates += 1;
            // The device keeps the buffer to start the next request.
            self.stats_held = Some(chain.head);
        }
        if !out.needs_reset && self.stats_requested {
            if let Some(head) = self.stats_held {
                match q.push_used(mem, head, 0) {
                    Ok(n) => {
                        out.notify |= n;
                        self.stats_held = None;
                        self.stats_requested = false;
                    }
                    Err(_) => out.needs_reset = true,
                }
            }
        }
        out
    }
}

impl VirtioDevice for BalloonDevice {
    fn device_id(&self) -> u32 {
        DEVICE_ID
    }

    fn device_features(&self) -> u64 {
        self.features
    }

    fn queue_max(&self) -> Vec<u16> {
        let n = if self.features & F_STATS_VQ != 0 {
            3
        } else {
            2
        };
        vec![self.queue_size_max; n]
    }

    /// Base class 0xff (does not fit a defined class), the default; the PCI class code tables were not read.
    fn pci_class(&self) -> (u8, u8, u8) {
        (0xff, 0x00, 0x00)
    }

    fn config(&self, _negotiated: u64) -> Vec<u8> {
        let mut c = vec![0u8; CONFIG_LEN];
        c[0..4].copy_from_slice(&self.num_pages.to_le_bytes());
        c[4..8].copy_from_slice(&self.actual.to_le_bytes());
        c
    }

    /// Only `actual` is writable by the driver; a write to `num_pages` is ignored. Partial writes patch the
    /// bytes they cover (the legacy text, `virtio:virtio-1.4§5.5.6.2.1`, says drivers once wrote single bytes).
    fn config_write(&mut self, offset: usize, data: &[u8]) {
        let mut b = self.actual.to_le_bytes();
        for (i, &v) in data.iter().enumerate() {
            if let Some(slot) = (offset + i)
                .checked_sub(ACTUAL_OFFSET)
                .and_then(|k| b.get_mut(k))
            {
                *slot = v;
            }
        }
        self.actual = u32::from_le_bytes(b);
    }

    /// A reset empties the balloon (the guest owns all its memory again), clears `actual` and the statistics,
    /// and forgets a held statsq buffer. The host's target stays.
    fn reset(&mut self) {
        self.actual = 0;
        self.inflated.clear();
        self.unknown_deflates = 0;
        self.inflate_refused = 0;
        self.stats.clear();
        self.stats_updates = 0;
        self.stats_requested = false;
        self.stats_held = None;
    }

    fn service(&mut self, queue: u16, q: &mut Queue, mem: &mut dyn GuestMemory) -> Served {
        match queue {
            INFLATEQ => self.page_queue(true, q, mem),
            DEFLATEQ => self.page_queue(false, q, mem),
            STATSQ if self.features & F_STATS_VQ != 0 => self.stats_queue(q, mem),
            _ => Served::default(),
        }
    }
}
