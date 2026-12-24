//! A writable view of another backend that keeps every write in memory: the base is read and never written.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::{BlkError, BlockBackend, SECTOR};

/// What an [`OverlayBackend`] has done, shared with whoever reports it after the device has taken the backend.
#[derive(Debug, Default)]
pub struct OverlayCounters {
    held: AtomicU64,
    refused: AtomicU64,
}

impl OverlayCounters {
    /// Distinct sectors held in memory.
    pub fn sectors_held(&self) -> u64 {
        self.held.load(Ordering::Relaxed)
    }

    /// Writes refused because they would have passed the cap.
    pub fn writes_refused(&self) -> u64 {
        self.refused.load(Ordering::Relaxed)
    }
}

/// Reads come from the base unless the sector has been written; writes go to a sparse map of at most `cap_sectors`
/// sectors. A write that needs more new sectors than are left is refused whole ([`BlkError::Io`]), so the disk is
/// never left holding part of it. Rewriting a held sector costs nothing. The overlay is dropped with the backend.
#[derive(Debug)]
pub struct OverlayBackend<B> {
    base: B,
    written: BTreeMap<u64, Box<[u8; SECTOR]>>,
    cap_sectors: u64,
    counters: Arc<OverlayCounters>,
}

impl<B: BlockBackend> OverlayBackend<B> {
    /// An empty overlay over `base` that holds at most `cap_sectors` sectors and reports into `counters`.
    pub fn new(base: B, cap_sectors: u64, counters: Arc<OverlayCounters>) -> Self {
        Self {
            base,
            written: BTreeMap::new(),
            cap_sectors,
            counters,
        }
    }

    /// The first sector past the range, or [`BlkError::OutOfRange`] when the range is not inside the base.
    fn end(&self, sector: u64, len: usize) -> Result<u64, BlkError> {
        sector
            .checked_add((len / SECTOR) as u64)
            .filter(|&end| end <= self.base.len_sectors())
            .ok_or(BlkError::OutOfRange)
    }
}

impl<B: BlockBackend> BlockBackend for OverlayBackend<B> {
    fn len_sectors(&self) -> u64 {
        self.base.len_sectors()
    }

    fn read(&mut self, sector: u64, buf: &mut [u8]) -> Result<(), BlkError> {
        self.end(sector, buf.len())?;
        for (lba, chunk) in (sector..).zip(buf.chunks_exact_mut(SECTOR)) {
            match self.written.get(&lba) {
                Some(held) => chunk.copy_from_slice(&held[..]),
                None => self.base.read(lba, chunk)?,
            }
        }
        Ok(())
    }

    fn write(&mut self, sector: u64, data: &[u8]) -> Result<(), BlkError> {
        let end = self.end(sector, data.len())?;
        let held = self.written.len() as u64;
        let overlapping = self.written.range(sector..end).count() as u64;
        let new = (end - sector) - overlapping;
        if new > self.cap_sectors.saturating_sub(held) {
            // Only this backend adds to the counter, so a plain load and store cannot lose a count.
            let refused = self.counters.writes_refused().saturating_add(1);
            self.counters.refused.store(refused, Ordering::Relaxed);
            return Err(BlkError::Io);
        }
        for (lba, chunk) in (sector..).zip(data.chunks_exact(SECTOR)) {
            self.written
                .entry(lba)
                .or_insert_with(|| Box::new([0; SECTOR]))
                .copy_from_slice(chunk);
        }
        self.counters.held.store(held + new, Ordering::Relaxed);
        Ok(())
    }

    /// Nothing to make stable: the writes are not meant to outlive the run.
    fn flush(&mut self) -> Result<(), BlkError> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ReadOnlyMemBackend;

    fn overlay(cap: u64) -> (OverlayBackend<ReadOnlyMemBackend>, Arc<OverlayCounters>) {
        let base = [
            vec![1u8; SECTOR],
            vec![2; SECTOR],
            vec![3; SECTOR],
            vec![4; SECTOR],
        ]
        .concat();
        let counters = Arc::new(OverlayCounters::default());
        let disk = OverlayBackend::new(ReadOnlyMemBackend::from_bytes(base), cap, counters.clone());
        (disk, counters)
    }

    fn firsts(disk: &mut impl BlockBackend) -> Vec<u8> {
        let mut all = vec![0; 4 * SECTOR];
        disk.read(0, &mut all).expect("read");
        all.chunks(SECTOR).map(|s| s[0]).collect()
    }

    #[test]
    fn writes_are_read_back_over_the_base_and_the_base_is_not_written() {
        let (mut disk, counters) = overlay(4);
        assert!(!disk.read_only());
        assert_eq!(disk.len_sectors(), 4);
        disk.write(1, &[9; 2 * SECTOR]).expect("write");
        assert_eq!(firsts(&mut disk), [1, 9, 9, 4]);
        disk.write(2, &[7; SECTOR]).expect("rewrite");
        assert_eq!(firsts(&mut disk), [1, 9, 7, 4]);
        assert_eq!(disk.base.as_bytes()[SECTOR], 2);
        assert_eq!(counters.sectors_held(), 2);
        assert_eq!(counters.writes_refused(), 0);
        disk.flush().expect("flush");
    }

    #[test]
    fn a_write_past_the_cap_is_refused_whole_and_held_sectors_stay_writable() {
        let (mut disk, counters) = overlay(2);
        disk.write(0, &[9; SECTOR]).expect("first");
        // Sectors 1 and 2 are both new and only one is left.
        assert_eq!(disk.write(1, &[8; 2 * SECTOR]), Err(BlkError::Io));
        assert_eq!(firsts(&mut disk), [9, 2, 3, 4]);
        // Sector 0 is held, so this needs one new sector.
        disk.write(0, &[6; 2 * SECTOR]).expect("overlapping");
        assert_eq!(disk.write(3, &[5; SECTOR]), Err(BlkError::Io));
        disk.write(1, &[5; SECTOR]).expect("held");
        assert_eq!(firsts(&mut disk), [6, 5, 3, 4]);
        assert_eq!(counters.sectors_held(), 2);
        assert_eq!(counters.writes_refused(), 2);
    }

    #[test]
    fn a_cap_of_nothing_refuses_the_first_write() {
        let (mut disk, counters) = overlay(0);
        assert_eq!(disk.write(0, &[9; SECTOR]), Err(BlkError::Io));
        assert_eq!(firsts(&mut disk), [1, 2, 3, 4]);
        assert_eq!(counters.writes_refused(), 1);
    }

    #[test]
    fn a_range_outside_the_base_is_refused_and_not_counted_as_the_cap() {
        let (mut disk, counters) = overlay(8);
        assert_eq!(disk.write(3, &[9; 2 * SECTOR]), Err(BlkError::OutOfRange));
        assert_eq!(
            disk.write(u64::MAX, &[9; SECTOR]),
            Err(BlkError::OutOfRange)
        );
        let mut buf = [0; SECTOR];
        assert_eq!(disk.read(4, &mut buf), Err(BlkError::OutOfRange));
        assert_eq!(counters.sectors_held(), 0);
        assert_eq!(counters.writes_refused(), 0);
    }
}
