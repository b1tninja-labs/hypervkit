//! The disk behind a block device: the [`BlockBackend`] trait, two backends in memory, a write overlay
//! ([`overlay`]) and, with the feature `file`, the module `file` (read-only disk images, and capped reads of input files under the path policy).

#![allow(clippy::doc_markdown)] // register and feature names are prose, not code
#![allow(clippy::must_use_candidate, clippy::missing_errors_doc)]

#[cfg(feature = "file")]
pub mod file;
pub mod overlay;

/// The protocol's sector size, always 512 bytes whatever `blk_size` says (`virtio:virtio-1.4§5.2.5`).
pub const SECTOR: usize = 512;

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
