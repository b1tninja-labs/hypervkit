//! Guest page frames for rings and buffers: the pages the caller sets aside, handed out in runs.

use alloc::vec::Vec;

/// A first-fit allocator over `count` page frames from `first`.
#[derive(Clone, Debug)]
pub struct PageAllocator {
    first: u64,
    used: Vec<bool>,
}

impl PageAllocator {
    /// The frames `first..first + count`. `None` if any of them is not addressable (`pfn * 4096` must fit 64 bits).
    #[must_use]
    pub fn new(first: u64, count: usize) -> Option<Self> {
        let end = first.checked_add(u64::try_from(count).ok()?)?;
        end.checked_mul(4096)?;
        Some(Self {
            first,
            used: alloc::vec![false; count],
        })
    }

    /// How many frames are free.
    #[must_use]
    pub fn free_pages(&self) -> usize {
        self.used.iter().filter(|used| !**used).count()
    }

    /// `count` consecutive frames, or `None` if there is no such run.
    pub fn alloc(&mut self, count: usize) -> Option<Vec<u64>> {
        if count == 0 {
            return None;
        }
        let mut run = 0;
        for i in 0..self.used.len() {
            run = if self.used[i] { 0 } else { run + 1 };
            if run == count {
                let start = i + 1 - count;
                self.used[start..=i].fill(true);
                return (start..=i)
                    .map(|n| u64::try_from(n).ok().map(|n| self.first + n))
                    .collect();
            }
        }
        None
    }

    /// Returns frames. `false`, changing nothing, unless every one of them is allocated and listed once.
    pub fn free(&mut self, pfns: &[u64]) -> bool {
        let mut used = self.used.clone();
        for pfn in pfns {
            let slot = pfn
                .checked_sub(self.first)
                .and_then(|n| usize::try_from(n).ok())
                .and_then(|n| used.get_mut(n));
            match slot {
                Some(taken @ true) => *taken = false,
                _ => return false,
            }
        }
        self.used = used;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runs_are_taken_first_fit_and_given_back() {
        let mut a = PageAllocator::new(10, 6).unwrap();
        assert_eq!(a.alloc(2), Some(alloc::vec![10, 11]));
        assert_eq!(a.alloc(3), Some(alloc::vec![12, 13, 14]));
        assert_eq!((a.alloc(2), a.alloc(0), a.free_pages()), (None, None, 1));
        assert!(a.free(&[10, 11]));
        assert_eq!(a.alloc(2), Some(alloc::vec![10, 11]));
    }

    #[test]
    fn a_wrong_free_changes_nothing() {
        let mut a = PageAllocator::new(10, 4).unwrap();
        a.alloc(2).unwrap();
        for wrong in [&[10, 12][..], &[10, 10], &[9], &[14], &[u64::MAX]] {
            assert!(!a.free(wrong), "{wrong:?}");
            assert_eq!(a.free_pages(), 2);
        }
        assert!(PageAllocator::new(u64::MAX >> 12, 2).is_none());
    }
}
