//! The block device (`virtio:virtio-1.4§5.2`): device ID 2, one request queue, no multiqueue. Offered feature
//! bits besides the transport's: `VIRTIO_BLK_F_SIZE_MAX`, `VIRTIO_BLK_F_SEG_MAX`, `VIRTIO_BLK_F_BLK_SIZE` and
//! `VIRTIO_BLK_F_FLUSH`, plus `VIRTIO_BLK_F_RO` when the backend is read-only (`virtio:virtio-1.4§5.2.3`).
//! Geometry, topology, `CONFIG_WCE`, `MQ`, discard, write-zeroes, secure erase, lifetime and zoned are not
//! offered, so the configuration space ends after `blk_size` (`virtio:virtio-1.4§5.2.4`).
//!
//! A request is `struct virtio_blk_req` (`virtio:virtio-1.4§5.2.6`): a 16-byte header (`le32 type`,
//! `le32 reserved`, `le64 sector`), data, and a one-byte status written by the device. This model reads the
//! device-readable bytes of the chain as one stream whose first 16 bytes are the header and the device-writable
//! bytes as another whose last byte is the status, so it does not depend on how the driver split them over
//! descriptors (`virtio:virtio-1.4§2.7.4.2` is the general rule that a device must not assume an arrangement;
//! not re-read for this module).
//!
//! The host side is a [`BlockBackend`]. This crate has no file I/O: [`MemBackend`] and [`ReadOnlyMemBackend`]
//! keep the disk in memory; a file-backed backend belongs to a later step and to the caller.
//!
//! Malformed requests (no header, no status byte, data in the wrong direction, a read or write whose data length
//! is not a multiple of 512, a `GET_ID` buffer that is not 20 bytes) set `needs_reset` and, when a status byte
//! exists, are completed with `VIRTIO_BLK_S_IOERR`. The specification only says the driver MUST NOT do these
//! things; choosing `DEVICE_NEEDS_RESET` follows the convention of the other models here (unconfirmed for 5.2).

use crate::device::{Budget, Served, VirtioDevice};
use crate::mmio::{F_EVENT_IDX, F_INDIRECT_DESC};
use crate::queue::{Buffer, Queue};
use hypervkit_mem::{GuestMemory, read_checked, write_checked};

/// Block device ID (`virtio:virtio-1.4§5.2.1`).
pub const DEVICE_ID: u32 = 2;
/// `requestq1` (`virtio:virtio-1.4§5.2.2`).
pub const REQUESTQ: u16 = 0;
/// VIRTIO_BLK_F_SIZE_MAX (`virtio:virtio-1.4§5.2.3`, bit 1): `size_max` is valid.
pub const F_SIZE_MAX: u64 = 1 << 1;
/// VIRTIO_BLK_F_SEG_MAX (`virtio:virtio-1.4§5.2.3`, bit 2): `seg_max` is valid.
pub const F_SEG_MAX: u64 = 1 << 2;
/// VIRTIO_BLK_F_RO (`virtio:virtio-1.4§5.2.3`, bit 5): the device is read-only.
pub const F_RO: u64 = 1 << 5;
/// VIRTIO_BLK_F_BLK_SIZE (`virtio:virtio-1.4§5.2.3`, bit 6): `blk_size` is valid.
pub const F_BLK_SIZE: u64 = 1 << 6;
/// VIRTIO_BLK_F_FLUSH (`virtio:virtio-1.4§5.2.3`, bit 9): `VIRTIO_BLK_T_FLUSH` is supported.
pub const F_FLUSH: u64 = 1 << 9;
/// VIRTIO_BLK_T_IN (`virtio:virtio-1.4§5.2.6`).
pub const T_IN: u32 = 0;
/// VIRTIO_BLK_T_OUT (`virtio:virtio-1.4§5.2.6`).
pub const T_OUT: u32 = 1;
/// VIRTIO_BLK_T_FLUSH (`virtio:virtio-1.4§5.2.6`).
pub const T_FLUSH: u32 = 4;
/// VIRTIO_BLK_T_GET_ID (`virtio:virtio-1.4§5.2.6`).
pub const T_GET_ID: u32 = 8;
/// VIRTIO_BLK_S_OK (`virtio:virtio-1.4§5.2.6`).
pub const S_OK: u8 = 0;
/// VIRTIO_BLK_S_IOERR (`virtio:virtio-1.4§5.2.6`).
pub const S_IOERR: u8 = 1;
/// VIRTIO_BLK_S_UNSUPP (`virtio:virtio-1.4§5.2.6`).
pub const S_UNSUPP: u8 = 2;
/// Size of the request header: `le32 type`, `le32 reserved`, `le64 sector`.
pub const HDR_LEN: usize = 16;
/// The protocol's sector size, always 512 bytes whatever `blk_size` says (`virtio:virtio-1.4§5.2.5`).
pub const SECTOR: usize = 512;
const SECTOR_U32: u32 = 512;
const ID_LEN_U32: u32 = 20;
/// Length of the device ID string a `GET_ID` request fetches (`virtio:virtio-1.4§5.2.6.1`).
pub const ID_LEN: usize = 20;
/// Length of the configuration space reported: `capacity`, `size_max`, `seg_max`, `geometry`, `blk_size`
/// (`virtio:virtio-1.4§5.2.4`; everything after it belongs to features not offered).
pub const CONFIG_LEN: usize = 24;
/// Default `size_max`: the largest single segment, 1 MiB.
pub const DEFAULT_SIZE_MAX: u32 = 1 << 20;
/// Default `seg_max` (clamped to the queue size minus the header and status descriptors).
pub const DEFAULT_SEG_MAX: u32 = 126;

/// Why a backend refused an operation. Every variant completes the request with a failure status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlkError {
    /// The range lies beyond the end of the disk: `VIRTIO_BLK_S_IOERR`.
    OutOfRange,
    /// The backend failed, or is read-only and was asked to write: `VIRTIO_BLK_S_IOERR`.
    Io,
    /// The backend does not do this: `VIRTIO_BLK_S_UNSUPP`.
    Unsupported,
}

/// The host end of the disk. Offsets are in 512-byte sectors; `buf` and `data` are whole multiples of 512 bytes
/// and the range has already been checked against [`BlockBackend::len_sectors`].
pub trait BlockBackend {
    /// Capacity in 512-byte sectors.
    fn len_sectors(&self) -> u64;
    /// Fill `buf` from `sector` on.
    fn read(&mut self, sector: u64, buf: &mut [u8]) -> Result<(), BlkError>;
    /// Store `data` from `sector` on.
    fn write(&mut self, sector: u64, data: &[u8]) -> Result<(), BlkError>;
    /// Make completed writes stable (`virtio:virtio-1.4§5.2.6.2`).
    fn flush(&mut self) -> Result<(), BlkError>;
    /// Whether the disk refuses writes; the device then offers `VIRTIO_BLK_F_RO`. Default: no.
    fn read_only(&self) -> bool {
        false
    }
}

/// A disk held in memory.
#[derive(Debug, Default, Clone)]
pub struct MemBackend {
    data: Vec<u8>,
    flushes: u64,
}

impl MemBackend {
    /// A zero-filled disk of `sectors` sectors.
    ///
    /// # Panics
    /// When the size does not fit in the address space.
    pub fn new(sectors: u64) -> Self {
        let n = usize::try_from(sectors)
            .ok()
            .and_then(|s| s.checked_mul(SECTOR))
            .expect("disk size fits in memory");
        Self {
            data: vec![0; n],
            flushes: 0,
        }
    }

    /// A disk holding `data`, zero-padded to a whole number of sectors.
    pub fn from_bytes(mut data: Vec<u8>) -> Self {
        data.resize(data.len().div_ceil(SECTOR) * SECTOR, 0);
        Self { data, flushes: 0 }
    }

    /// The whole disk.
    pub fn as_bytes(&self) -> &[u8] {
        &self.data
    }

    /// How many flushes were requested.
    pub fn flushes(&self) -> u64 {
        self.flushes
    }

    fn span(&self, sector: u64, len: usize) -> Result<std::ops::Range<usize>, BlkError> {
        let start = usize::try_from(sector)
            .ok()
            .and_then(|s| s.checked_mul(SECTOR))
            .ok_or(BlkError::OutOfRange)?;
        let end = start.checked_add(len).ok_or(BlkError::OutOfRange)?;
        if end > self.data.len() {
            return Err(BlkError::OutOfRange);
        }
        Ok(start..end)
    }
}

impl BlockBackend for MemBackend {
    fn len_sectors(&self) -> u64 {
        (self.data.len() / SECTOR) as u64
    }
    fn read(&mut self, sector: u64, buf: &mut [u8]) -> Result<(), BlkError> {
        let r = self.span(sector, buf.len())?;
        buf.copy_from_slice(&self.data[r]);
        Ok(())
    }
    fn write(&mut self, sector: u64, data: &[u8]) -> Result<(), BlkError> {
        let r = self.span(sector, data.len())?;
        self.data[r].copy_from_slice(data);
        Ok(())
    }
    fn flush(&mut self) -> Result<(), BlkError> {
        self.flushes += 1;
        Ok(())
    }
}

/// An in-memory disk that refuses writes and reports itself read-only.
#[derive(Debug, Default, Clone)]
pub struct ReadOnlyMemBackend {
    inner: MemBackend,
}

impl ReadOnlyMemBackend {
    /// A read-only disk holding `data`, zero-padded to a whole number of sectors.
    pub fn from_bytes(data: Vec<u8>) -> Self {
        Self {
            inner: MemBackend::from_bytes(data),
        }
    }

    /// The whole disk.
    pub fn as_bytes(&self) -> &[u8] {
        self.inner.as_bytes()
    }
}

impl BlockBackend for ReadOnlyMemBackend {
    fn len_sectors(&self) -> u64 {
        self.inner.len_sectors()
    }
    fn read(&mut self, sector: u64, buf: &mut [u8]) -> Result<(), BlkError> {
        self.inner.read(sector, buf)
    }
    fn write(&mut self, _sector: u64, _data: &[u8]) -> Result<(), BlkError> {
        Err(BlkError::Io)
    }
    fn flush(&mut self) -> Result<(), BlkError> {
        Ok(())
    }
    fn read_only(&self) -> bool {
        true
    }
}

/// A virtio block device over a [`BlockBackend`].
#[derive(Debug)]
pub struct BlkDevice<B> {
    queue_size_max: u16,
    backend: B,
    size_max: u32,
    seg_max: u32,
    id: [u8; ID_LEN],
    reads: u64,
    writes: u64,
    flushes: u64,
}

type Seg = (u64, u32);

/// The most data bytes one request may move: 128 MiB, a little above what the default limits allow
/// ([`DEFAULT_SEG_MAX`] segments of [`DEFAULT_SIZE_MAX`] bytes is 126 MiB). `with_limits` can raise `size_max` and
/// `seg_max` to `u32::MAX` each; this bound keeps the buffer a request makes the device allocate finite whatever
/// they say. A request above it completes with `VIRTIO_BLK_S_IOERR`, like one that breaks `size_max`.
pub const MAX_REQUEST_BYTES: u64 = 128 << 20;

/// The bytes `[skip, skip + take)` of the stream formed by `bufs` (in order) as a list of segments, or `None` when
/// a segment's start (`addr + skip`) wraps the address space.
fn region(bufs: &[Buffer], skip: u64, take: u64) -> Option<Vec<Seg>> {
    let (mut skip, mut take) = (skip, take);
    let mut out = Vec::new();
    for b in bufs {
        if take == 0 {
            break;
        }
        let len = u64::from(b.len);
        if skip >= len {
            skip -= len;
            continue;
        }
        let n = (len - skip).min(take);
        out.push((
            b.addr.checked_add(skip)?,
            u32::try_from(n).unwrap_or(u32::MAX),
        ));
        take -= n;
        skip = 0;
    }
    Some(out)
}

fn gather(mem: &dyn GuestMemory, segs: &[Seg]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    for &(addr, len) in segs {
        let at = out.len();
        out.resize(at + len as usize, 0);
        if !read_checked(mem, addr, &mut out[at..]) {
            return None;
        }
    }
    Some(out)
}

fn scatter(mem: &mut dyn GuestMemory, segs: &[Seg], mut data: &[u8]) -> bool {
    for &(addr, len) in segs {
        let n = data.len().min(len as usize);
        if !write_checked(mem, addr, &data[..n]) {
            return false;
        }
        data = &data[n..];
    }
    true
}

/// What a request turned out to be, decided before the backend is touched.
enum Outcome {
    /// Complete with this status; `data_written` bytes went into the data area.
    Done { status: u8, data_written: u32 },
    /// The chain is malformed; the status byte is still written when the chain has one.
    Bad,
}

impl<B: BlockBackend> BlkDevice<B> {
    /// A device whose request queue holds at most `queue_size_max` entries (a power of two, at most 32768), with
    /// [`DEFAULT_SIZE_MAX`], a `seg_max` of [`DEFAULT_SEG_MAX`] clamped to `queue_size_max - 2`, and an empty
    /// serial.
    pub fn new(queue_size_max: u16, backend: B) -> Self {
        Self {
            queue_size_max,
            backend,
            size_max: DEFAULT_SIZE_MAX,
            seg_max: DEFAULT_SEG_MAX.min(u32::from(queue_size_max).saturating_sub(2).max(1)),
            id: [0; ID_LEN],
            reads: 0,
            writes: 0,
            flushes: 0,
        }
    }

    /// Set `size_max` (bytes per segment, at least 512) and `seg_max` (data segments per request, at least 1).
    /// They are limits the model enforces whether or not the driver negotiated the features: a request that
    /// exceeds either completes with `VIRTIO_BLK_S_IOERR` (unconfirmed: the specification does not say what a
    /// device does with a request that breaks them).
    #[must_use]
    pub fn with_limits(mut self, size_max: u32, seg_max: u32) -> Self {
        self.size_max = size_max.max(SECTOR_U32);
        self.seg_max = seg_max.max(1);
        self
    }

    /// Set the device ID string a `GET_ID` request returns: NUL-padded, truncated to 20 bytes
    /// (`virtio:virtio-1.4§5.2.6`).
    #[must_use]
    pub fn with_serial(mut self, serial: &str) -> Self {
        self.id = [0; ID_LEN];
        let n = serial.len().min(ID_LEN);
        self.id[..n].copy_from_slice(&serial.as_bytes()[..n]);
        self
    }

    /// The backend.
    pub fn backend(&self) -> &B {
        &self.backend
    }

    /// The backend, mutably.
    pub fn backend_mut(&mut self) -> &mut B {
        &mut self.backend
    }

    /// `size_max` as configured.
    pub fn size_max(&self) -> u32 {
        self.size_max
    }

    /// `seg_max` as configured.
    pub fn seg_max(&self) -> u32 {
        self.seg_max
    }

    /// Completed read requests.
    pub fn reads(&self) -> u64 {
        self.reads
    }

    /// Completed write requests.
    pub fn writes(&self) -> u64 {
        self.writes
    }

    /// Completed flush requests.
    pub fn flushes(&self) -> u64 {
        self.flushes
    }

    fn status_of(r: Result<(), BlkError>) -> u8 {
        match r {
            Ok(()) => S_OK,
            Err(BlkError::Unsupported) => S_UNSUPP,
            Err(_) => S_IOERR,
        }
    }

    /// Check a data region against `size_max` and `seg_max`.
    fn within_limits(&self, data: &[Seg]) -> bool {
        data.len() as u64 <= u64::from(self.seg_max)
            && data.iter().all(|s| s.1 <= self.size_max)
            && data.iter().map(|s| u64::from(s.1)).sum::<u64>() <= MAX_REQUEST_BYTES
    }

    /// Run one request. `r` and `w` are the readable and writable buffers of the chain, in order.
    fn execute(&mut self, mem: &mut dyn GuestMemory, r: &[Buffer], w: &[Buffer]) -> (Outcome, Seg) {
        let rlen: u64 = r.iter().map(|b| u64::from(b.len)).sum();
        let wlen: u64 = w.iter().map(|b| u64::from(b.len)).sum();
        let status_seg = region(w, wlen.saturating_sub(1), 1)
            .and_then(|r| r.first().copied())
            .unwrap_or((0, 0));
        if rlen < HDR_LEN as u64 || wlen < 1 {
            return (Outcome::Bad, status_seg);
        }
        let Some(hdr) = region(r, 0, HDR_LEN as u64).and_then(|h| gather(&*mem, &h)) else {
            return (Outcome::Bad, status_seg);
        };
        let ty = u32::from_le_bytes(hdr[0..4].try_into().unwrap_or_default());
        let sector = u64::from_le_bytes(hdr[8..16].try_into().unwrap_or_default());
        let done = |status, data_written| Outcome::Done {
            status,
            data_written,
        };
        let out = match ty {
            T_IN => {
                if rlen != HDR_LEN as u64 {
                    return (Outcome::Bad, status_seg);
                }
                let dlen = wlen - 1;
                if dlen % SECTOR as u64 != 0 {
                    return (Outcome::Bad, status_seg);
                }
                let Some(data) = region(w, 0, dlen) else {
                    return (Outcome::Bad, status_seg);
                };
                let Some(end) = sector.checked_add(dlen / SECTOR as u64) else {
                    return (done(S_IOERR, 0), status_seg);
                };
                if end > self.backend.len_sectors() || !self.within_limits(&data) {
                    return (done(S_IOERR, 0), status_seg);
                }
                let mut buf = vec![0u8; usize::try_from(dlen).unwrap_or(0)];
                if let Err(e) = self.backend.read(sector, &mut buf) {
                    return (done(Self::status_of(Err(e)), 0), status_seg);
                }
                if !scatter(mem, &data, &buf) {
                    return (Outcome::Bad, status_seg);
                }
                self.reads += 1;
                done(S_OK, u32::try_from(dlen).unwrap_or(u32::MAX))
            }
            T_OUT => {
                if wlen != 1 {
                    return (Outcome::Bad, status_seg);
                }
                let dlen = rlen - HDR_LEN as u64;
                if dlen % SECTOR as u64 != 0 {
                    return (Outcome::Bad, status_seg);
                }
                let Some(data) = region(r, HDR_LEN as u64, dlen) else {
                    return (Outcome::Bad, status_seg);
                };
                let Some(end) = sector.checked_add(dlen / SECTOR as u64) else {
                    return (done(S_IOERR, 0), status_seg);
                };
                // "A device MUST set the status byte to VIRTIO_BLK_S_IOERR for a write request if the
                // VIRTIO_BLK_F_RO feature if offered, and MUST NOT write any data" (virtio:virtio-1.4§5.2.6.2).
                if self.backend.read_only()
                    || end > self.backend.len_sectors()
                    || !self.within_limits(&data)
                {
                    return (done(S_IOERR, 0), status_seg);
                }
                let Some(bytes) = gather(&*mem, &data) else {
                    return (Outcome::Bad, status_seg);
                };
                let st = Self::status_of(self.backend.write(sector, &bytes));
                if st == S_OK {
                    self.writes += 1;
                }
                done(st, 0)
            }
            T_FLUSH => {
                let st = Self::status_of(self.backend.flush());
                if st == S_OK {
                    self.flushes += 1;
                }
                done(st, 0)
            }
            T_GET_ID => {
                if rlen != HDR_LEN as u64 || wlen - 1 != ID_LEN as u64 {
                    return (Outcome::Bad, status_seg);
                }
                let Some(id_segs) = region(w, 0, ID_LEN as u64) else {
                    return (Outcome::Bad, status_seg);
                };
                if !scatter(mem, &id_segs, &self.id) {
                    return (Outcome::Bad, status_seg);
                }
                done(S_OK, ID_LEN_U32)
            }
            _ => done(S_UNSUPP, 0),
        };
        (out, status_seg)
    }

    fn serve(&mut self, q: &mut Queue, mem: &mut dyn GuestMemory) -> Served {
        let mut out = Served::default();
        // At most one largest request of data past the first chain that reaches it: a queue of large requests, which
        // may all name the same memory, is served over several calls.
        let mut budget = Budget::bytes(q, MAX_REQUEST_BYTES);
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
            // Device-readable buffers precede device-writable ones (virtio:virtio-1.4§2.7.4.2); a readable buffer
            // after a writable one is as malformed as any other layout error and is treated the same way.
            let r: Vec<Buffer> = chain.buffers.iter().filter(|b| !b.write).copied().collect();
            let w: Vec<Buffer> = chain.buffers.iter().filter(|b| b.write).copied().collect();
            let ordered = chain
                .buffers
                .iter()
                .skip_while(|b| !b.write)
                .all(|b| b.write);
            budget.charge(
                chain
                    .readable_len()
                    .saturating_add(chain.writable_len())
                    .min(MAX_REQUEST_BYTES),
            );
            let (outcome, status_seg) = if ordered {
                self.execute(mem, &r, &w)
            } else {
                (Outcome::Bad, (0, 0))
            };
            let (status, used) = match outcome {
                Outcome::Done {
                    status,
                    data_written,
                } => (status, data_written.saturating_add(1)),
                Outcome::Bad => {
                    out.needs_reset = true;
                    (S_IOERR, 1)
                }
            };
            let have_status = status_seg.1 == 1 && ordered;
            if have_status && !write_checked(mem, status_seg.0, &[status]) {
                out.needs_reset = true;
            }
            let used = if have_status { used } else { 0 };
            if let Ok(n) = q.push_used(mem, chain.head, used) {
                out.notify |= n;
            } else {
                out.needs_reset = true;
            }
            if out.needs_reset {
                break;
            }
        }
        out
    }
}

impl<B: BlockBackend> VirtioDevice for BlkDevice<B> {
    fn device_id(&self) -> u32 {
        DEVICE_ID
    }

    fn device_features(&self) -> u64 {
        let ro = if self.backend.read_only() { F_RO } else { 0 };
        F_SIZE_MAX | F_SEG_MAX | F_BLK_SIZE | F_FLUSH | ro | F_INDIRECT_DESC | F_EVENT_IDX
    }

    fn queue_max(&self) -> Vec<u16> {
        vec![self.queue_size_max]
    }

    /// Base class 0x01 (mass storage), sub class 0x80 (other); unconfirmed, the PCI class code tables were not
    /// read.
    fn pci_class(&self) -> (u8, u8, u8) {
        (0x01, 0x80, 0x00)
    }

    /// `capacity` always; `size_max`, `seg_max` and `blk_size` (512) read as zero unless their feature was
    /// activated; geometry reads zero (`virtio:virtio-1.4§5.2.4`).
    fn config(&self, negotiated: u64) -> Vec<u8> {
        let mut c = vec![0u8; CONFIG_LEN];
        c[0..8].copy_from_slice(&self.backend.len_sectors().to_le_bytes());
        if negotiated & F_SIZE_MAX != 0 {
            c[8..12].copy_from_slice(&self.size_max.to_le_bytes());
        }
        if negotiated & F_SEG_MAX != 0 {
            c[12..16].copy_from_slice(&self.seg_max.to_le_bytes());
        }
        if negotiated & F_BLK_SIZE != 0 {
            c[20..24].copy_from_slice(&SECTOR_U32.to_le_bytes());
        }
        c
    }

    fn service(&mut self, queue: u16, q: &mut Queue, mem: &mut dyn GuestMemory) -> Served {
        if queue == REQUESTQ {
            self.serve(q, mem)
        } else {
            Served::default()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hypervkit_mem::VecMemory;

    fn buf(addr: u64, len: u32, write: bool) -> Buffer {
        Buffer { addr, len, write }
    }

    #[test]
    fn region_skips_across_buffers() {
        let b = [buf(0x100, 16, false), buf(0x200, 32, false)];
        assert_eq!(region(&b, 0, 16), Some(vec![(0x100, 16)]));
        assert_eq!(region(&b, 16, 8), Some(vec![(0x200, 8)]));
        assert_eq!(region(&b, 8, 16), Some(vec![(0x108, 8), (0x200, 8)]));
    }

    #[test]
    fn region_refuses_a_start_that_wraps_the_address_space() {
        // The repro: the first readable buffer at `u64::MAX - 5`, 64 bytes long, the header skipped.
        let b = [buf(u64::MAX - 5, 64, false)];
        assert_eq!(region(&b, 16, 48), None);
        assert_eq!(region(&b, 0, 16), Some(vec![(u64::MAX - 5, 16)]));
    }

    #[test]
    fn a_request_with_a_wrapping_buffer_is_malformed_not_a_panic() {
        let mut dev = BlkDevice::new(8, MemBackend::new(8));
        let mut mem = VecMemory::new(0x1000);
        // Header at 0 (a zeroed header is a read of sector 0); the writable buffer sits at `u64::MAX - 5`, so the
        // status byte (the last of its 64) is at a wrapping address.
        let r = [buf(0, 16, false)];
        let w = [buf(u64::MAX - 5, 64, true)];
        let (outcome, status_seg) = dev.execute(&mut mem, &r, &w);
        assert!(matches!(outcome, Outcome::Bad));
        assert_eq!(status_seg, (0, 0), "no status byte can be addressed");
        // A header that wraps the address space is unreadable.
        let r = [buf(u64::MAX - 5, 16, false)];
        let w = [buf(0x800, 1, true)];
        let (outcome, _) = dev.execute(&mut mem, &r, &w);
        assert!(matches!(outcome, Outcome::Bad));
    }

    #[test]
    fn a_request_above_the_byte_cap_is_an_io_error_whatever_the_limits_say() {
        let mut dev = BlkDevice::new(8, MemBackend::new(8)).with_limits(u32::MAX, u32::MAX);
        let two = [(0u64, u32::MAX), (0, u32::MAX)];
        assert!(!dev.within_limits(&two), "8 GiB is above MAX_REQUEST_BYTES");
        let ok = [(0u64, 1 << 20); 100];
        assert!(dev.within_limits(&ok));
        dev = dev.with_limits(u32::MAX, 1);
        assert!(dev.within_limits(&[(0, 1 << 20)]));
    }
}
