//! The MSI-X table and pending bit array. Register layout of the capability itself is in
//! [`crate::function`]; this module holds the memory-resident structures.

/// Bytes per table entry (`pci_regs.h`: `PCI_MSIX_ENTRY_SIZE 16`).
pub const ENTRY_SIZE: usize = 16;
/// Offset of the message address low dword within an entry (`pci_regs.h`: `PCI_MSIX_ENTRY_LOWER_ADDR 0x0`).
pub const ENTRY_LOWER_ADDR: usize = 0x0;
/// Message upper address (`pci_regs.h`: `PCI_MSIX_ENTRY_UPPER_ADDR 0x4`).
pub const ENTRY_UPPER_ADDR: usize = 0x4;
/// Message data (`pci_regs.h`: `PCI_MSIX_ENTRY_DATA 0x8`).
pub const ENTRY_DATA: usize = 0x8;
/// Vector control (`pci_regs.h`: `PCI_MSIX_ENTRY_VECTOR_CTRL 0xc`).
pub const ENTRY_VECTOR_CTRL: usize = 0xc;
/// Mask bit of vector control (`pci_regs.h`: `PCI_MSIX_ENTRY_CTRL_MASKBIT 0x00000001`).
pub const CTRL_MASKBIT: u32 = 1;
/// Largest table: the QSIZE field is 11 bits (`pci_regs.h`: `PCI_MSIX_FLAGS_QSIZE 0x07FF`, encoded N-1, unconfirmed).
pub const MAX_TABLE_SIZE: u16 = 2048;

/// One table entry. The steering tag in vector control bits 31:16 (`pci_regs.h`: `PCI_MSIX_ENTRY_CTRL_ST`) is
/// not modelled; those bits read as zero and ignore writes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MsixEntry {
    /// Message address (upper and lower dwords).
    pub address: u64,
    /// Message data.
    pub data: u32,
    /// Vector control; only [`CTRL_MASKBIT`] is stored.
    pub control: u32,
}

impl MsixEntry {
    /// Whether the per-vector mask bit is set.
    pub const fn masked(&self) -> bool {
        self.control & CTRL_MASKBIT != 0
    }
}

/// The (address, data) pair a caller writes to inject an interrupt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MsixMessage {
    /// Guest-physical address the data dword is written to.
    pub address: u64,
    /// The data value.
    pub data: u32,
}

/// Placement of the table and PBA inside the function's BARs, as the capability reports it
/// (`pci_regs.h`: `PCI_MSIX_TABLE`, `PCI_MSIX_PBA`; BIR in bits 2:0, offset in bits 31:3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MsixConfig {
    /// Number of vectors, 1..=2048.
    pub table_size: u16,
    /// BAR index of the table.
    pub table_bir: u8,
    /// Byte offset of the table in that BAR; a multiple of 8.
    pub table_offset: u32,
    /// BAR index of the pending bit array.
    pub pba_bir: u8,
    /// Byte offset of the PBA in that BAR; a multiple of 8.
    pub pba_offset: u32,
}

/// The table entries and the pending bit array (one bit per vector, in 64-bit words, little-endian).
#[derive(Clone, Debug)]
pub struct MsixTable {
    entries: Vec<MsixEntry>,
    pba: Vec<u64>,
}

impl MsixTable {
    /// A table of `n` vectors, every one masked with a zero message (reset values unconfirmed; masked-at-reset
    /// is what drivers rely on).
    pub fn new(n: u16) -> Self {
        let n = usize::from(n);
        Self {
            entries: vec![
                MsixEntry {
                    address: 0,
                    data: 0,
                    control: CTRL_MASKBIT,
                };
                n
            ],
            pba: vec![0; n.div_ceil(64)],
        }
    }

    /// Number of vectors.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the table has no vectors (never true for a table a function builds).
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Size of the table in bytes.
    pub fn table_bytes(&self) -> u64 {
        (self.entries.len() * ENTRY_SIZE) as u64
    }

    /// Size of the PBA in bytes, a whole number of qwords.
    pub fn pba_bytes(&self) -> u64 {
        (self.pba.len() * 8) as u64
    }

    /// Entry `n`.
    pub fn entry(&self, n: usize) -> Option<&MsixEntry> {
        self.entries.get(n)
    }

    /// Whether vector `n`'s pending bit is set.
    pub fn is_pending(&self, n: usize) -> bool {
        self.pba.get(n / 64).is_some_and(|w| w >> (n % 64) & 1 != 0)
    }

    /// Set vector `n`'s pending bit (the function does this when a masked vector fires).
    pub fn set_pending(&mut self, n: usize) {
        // A vector past the last one shares a PBA word with real ones: its bit is reserved and stays zero.
        if n < self.entries.len() {
            if let Some(w) = self.pba.get_mut(n / 64) {
                *w |= 1 << (n % 64);
            }
        }
    }

    /// Clear vector `n`'s pending bit.
    pub fn clear_pending(&mut self, n: usize) {
        if let Some(w) = self.pba.get_mut(n / 64) {
            *w &= !(1 << (n % 64));
        }
    }

    fn dword(&self, index: usize) -> u32 {
        let Some(e) = self.entries.get(index / 4) else {
            return 0;
        };
        match index % 4 {
            0 => e.address as u32,
            1 => (e.address >> 32) as u32,
            2 => e.data,
            _ => e.control,
        }
    }

    fn set_dword(&mut self, index: usize, value: u32) {
        let Some(e) = self.entries.get_mut(index / 4) else {
            return;
        };
        match index % 4 {
            0 => e.address = e.address & !0xffff_ffff | u64::from(value),
            1 => e.address = e.address & 0xffff_ffff | u64::from(value) << 32,
            2 => e.data = value,
            _ => e.control = value & CTRL_MASKBIT,
        }
    }

    /// Read table bytes at `offset` (relative to the table start) into `buf`; bytes past the end read as zero.
    pub fn read(&self, offset: u64, buf: &mut [u8]) {
        for (i, b) in buf.iter_mut().enumerate() {
            let o = offset.saturating_add(i as u64);
            *b = if o < self.table_bytes() {
                self.dword(o as usize / 4).to_le_bytes()[o as usize % 4]
            } else {
                0
            };
        }
    }

    /// Write table bytes; byte, word, dword and qword accesses all work (each byte merges into its dword).
    pub fn write(&mut self, offset: u64, data: &[u8]) {
        for (i, &b) in data.iter().enumerate() {
            let o = offset.saturating_add(i as u64);
            if o >= self.table_bytes() {
                continue;
            }
            let (d, lane) = (o as usize / 4, o as usize % 4);
            let mut bytes = self.dword(d).to_le_bytes();
            bytes[lane] = b;
            self.set_dword(d, u32::from_le_bytes(bytes));
        }
    }

    /// Read PBA bytes at `offset` (relative to the PBA start); the guest cannot write it.
    pub fn pba_read(&self, offset: u64, buf: &mut [u8]) {
        for (i, b) in buf.iter_mut().enumerate() {
            let o = offset.saturating_add(i as u64);
            *b = self
                .pba
                .get(o as usize / 8)
                .map_or(0, |w| w.to_le_bytes()[o as usize % 8]);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn programs_an_entry_by_dwords_and_bytes() {
        let mut t = MsixTable::new(4);
        assert!(t.entry(1).unwrap().masked(), "resets masked");
        t.write(16, &0xFEE0_1000u32.to_le_bytes());
        t.write(20, &0u32.to_le_bytes());
        t.write(24, &0x41u16.to_le_bytes());
        t.write(26, &[0]);
        t.write(27, &[0]);
        let e = *t.entry(1).unwrap();
        assert_eq!((e.address, e.data), (0xFEE0_1000, 0x41));
        // A qword write programs the address in one access.
        t.write(32, &0x1_FEE0_2000u64.to_le_bytes());
        assert_eq!(t.entry(2).unwrap().address, 0x1_FEE0_2000);
        let mut b = [0u8; 4];
        t.read(16, &mut b);
        assert_eq!(u32::from_le_bytes(b), 0xFEE0_1000);
        t.write(28, &0u32.to_le_bytes());
        assert!(!t.entry(1).unwrap().masked());
    }

    #[test]
    fn pending_bits_span_words() {
        let mut t = MsixTable::new(70);
        assert_eq!(t.pba_bytes(), 16);
        t.set_pending(65);
        assert!(t.is_pending(65) && !t.is_pending(64));
        let mut b = [0u8; 8];
        t.pba_read(8, &mut b);
        assert_eq!(u64::from_le_bytes(b), 2);
        t.clear_pending(65);
        assert!(!t.is_pending(65));
    }
}
