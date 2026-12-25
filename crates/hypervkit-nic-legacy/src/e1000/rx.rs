//! The receive side: filter a frame, copy it into the buffers of the descriptors from RDH on, write them back.
//!
//! From Intel's 8254x manual: a frame longer than a buffer spans descriptors and only the last has EOP (3.2.3); a
//! descriptor with a null buffer address gets DD and no data (3.2.5); nothing is stored past RDT (3.2.6); the long
//! packet limit includes the CRC, BAM, the multicast offset and the buffer sizes (13.4.22). A frame that does not fit
//! the posted descriptors is dropped whole with RXO (the receive FIFO, which would hold it, is not modelled).
//!
//! `netdde` facts (16.30, `0x08090e20`): the legacy 16-byte descriptor is read from `RDBAL + 16 * RDH`; RCTL bits
//! `EN` `0x2`, `UPE` `0x8`, `MPE` `0x10`, `LPE` `0x20`, `BAM` `0x8000`, the multicast offset in bits 12 and 13,
//! the buffer size in bits 16 and 17 with `BSEX` (bit 25): 2048 default, `0x2030000` 4096, `0x2020000` 8192,
//! `0x2010000` 16384; the multicast table is a bit array indexed by a 12-bit hash (`hash >> 5` dword, `hash & 31`
//! bit); the handler tests ICR `0x40` (RXO).
//!
//! The manual also gives the descriptor layout, DD and EOP and the CRC counted in the length unless RCTL.SECRC is set
//! (3.2.3). Not modelled: the receive delay timers (RDTR and RADV are stored, RXT0 is raised for every frame) and the
//! packet checksum (written as zero, with no checksum-performed bit).

use super::{
    E1000, GuestMemory, INT_RXDMT0, INT_RXO, INT_RXT0, MAX_RX_FRAME, MAX_RX_FRAME_NO_LPE,
    MIN_RX_FRAME, RAR_ENTRIES, RCTL_BAM, RCTL_BSEX, RCTL_EN, RCTL_LPE, RCTL_MO_SHIFT, RCTL_MPE,
    RCTL_RDMTS_SHIFT, RCTL_SECRC, RCTL_UPE, RCTL_VFE, STAT_DD, STAT_EOP, bump, tx::ring,
};

/// Bytes of the Ethernet CRC.
const CRC_LEN: usize = 4;

/// The Ethernet CRC-32 of `data` (reflected polynomial `0xedb88320`), as appended on the wire.
fn crc32(data: &[u8]) -> u32 {
    let mut crc = u32::MAX;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xedb8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

impl E1000 {
    /// The receive ring as (base, descriptor count), if its registers describe one the model accepts.
    pub(super) fn rx_ring(&self) -> Option<(u64, u32)> {
        ring(self.rdbah, self.rdbal, self.rdlen)
    }

    /// The receive buffer size RCTL selects.
    fn rx_buffer_size(&self) -> usize {
        let bsize = (self.rctl >> 16) & 3;
        if self.rctl & RCTL_BSEX != 0 {
            // BSEX with BSIZE 0 is reserved: kept at the default
            match bsize {
                0 => 2048,
                n => 16384 >> (n - 1),
            }
        } else {
            2048 >> bsize
        }
    }

    /// The 12-bit multicast hash of `dst` for the RCTL multicast offset.
    fn mc_hash(&self, dst: &[u8]) -> usize {
        let mo = (self.rctl >> RCTL_MO_SHIFT) & 3;
        // MO 00b to 11b select address bits [47:36], [46:35], [45:34] and [43:32]
        let shift = [4, 3, 2, 0][mo as usize];
        usize::from((u16::from_le_bytes([dst[4], dst[5]]) >> shift) & 0xfff)
    }

    /// Whether the address filter accepts a frame to `frame` (at least 14 bytes).
    fn accepts(&self, frame: &[u8]) -> bool {
        let dst = &frame[..6];
        let multicast = dst[0] & 1 != 0;
        let broadcast = dst.iter().all(|&b| b == 0xff);
        if !self.vlan_ok(frame) {
            return false;
        }
        // without BAM a broadcast is still a multicast that another filter may match
        if broadcast && self.rctl & RCTL_BAM != 0 {
            return true;
        }
        if multicast {
            if self.rctl & RCTL_MPE != 0 {
                return true;
            }
        } else if self.rctl & RCTL_UPE != 0 {
            return true;
        }
        for i in 0..RAR_ENTRIES {
            let (lo, hi) = (self.ra[2 * i], self.ra[2 * i + 1]);
            if hi & 0x8000_0000 == 0 {
                continue;
            }
            let l = lo.to_le_bytes();
            let h = hi.to_le_bytes();
            if dst == [l[0], l[1], l[2], l[3], h[0], h[1]] {
                return true;
            }
        }
        if multicast {
            let hash = self.mc_hash(dst);
            return self.mta[hash >> 5] >> (hash & 31) & 1 != 0;
        }
        false
    }

    /// The VLAN filter: with VFE set a tagged frame must have its VLAN id in the table. Untagged frames pass.
    fn vlan_ok(&self, frame: &[u8]) -> bool {
        if self.rctl & RCTL_VFE == 0 || frame.len() < 16 || frame[12..14] != [0x81, 0x00] {
            return true;
        }
        let vid = (usize::from(frame[14] & 0x0f) << 8) | usize::from(frame[15]);
        self.vfta[vid >> 5] >> (vid & 31) & 1 != 0
    }

    /// Offer `frame` (an Ethernet frame without FCS) to the guest. Returns `true` when it was written into
    /// posted buffers; every other outcome is a counted drop ([`crate::e1000::Counters`]). Raises ICR.RXT0 on
    /// delivery, ICR.RXDMT0 when the free descriptors fall to the threshold, and ICR.RXO when the ring had no
    /// descriptor.
    pub fn receive<M: GuestMemory + ?Sized>(&mut self, mem: &mut M, frame: &[u8]) -> bool {
        if self.rctl & RCTL_EN == 0 {
            bump(&mut self.counters.rx_disabled_drops);
            return false;
        }
        if frame.len() < MIN_RX_FRAME {
            bump(&mut self.counters.rx_runts);
            return false;
        }
        let limit = if self.rctl & RCTL_LPE != 0 {
            MAX_RX_FRAME - CRC_LEN
        } else {
            MAX_RX_FRAME_NO_LPE
        };
        if frame.len() > limit {
            bump(&mut self.counters.rx_oversize_drops);
            return false;
        }
        if !self.accepts(frame) {
            bump(&mut self.counters.rx_filtered);
            return false;
        }
        let Some((base, n)) = self.rx_ring() else {
            bump(&mut self.counters.rx_bad_ring);
            return false;
        };
        if self.rdh >= n || self.rdt >= n {
            bump(&mut self.counters.rx_bad_ring);
            return false;
        }
        if self.rdh == self.rdt {
            bump(&mut self.counters.rx_no_descriptor_drops);
            self.icr |= INT_RXO;
            return false;
        }
        let Some(next) = self.store(mem, frame, base, n) else {
            return false;
        };
        self.rdh = next;
        bump(&mut self.counters.rx_frames);
        self.icr |= INT_RXT0;
        let free = (self.rdt + n - self.rdh) % n;
        let shift = 1 + ((self.rctl >> RCTL_RDMTS_SHIFT) & 3).min(2);
        if u64::from(free) << shift <= u64::from(n) {
            self.icr |= INT_RXDMT0;
        }
        true
    }

    /// Write `frame` into the buffers of the descriptors from RDH on and write them back. Returns the new RDH, or
    /// `None` after counting why nothing was delivered. `n` is the ring size and RDT is below it.
    fn store<M: GuestMemory + ?Sized>(
        &mut self,
        mem: &mut M,
        frame: &[u8],
        base: u64,
        n: u32,
    ) -> Option<u32> {
        let crc = if self.rctl & RCTL_SECRC == 0 {
            CRC_LEN
        } else {
            0
        };
        let total = frame.len() + crc;
        let size = self.rx_buffer_size();
        // Plan first, so that a frame that cannot be stored whole leaves every descriptor posted. RDT < n, so the walk
        // ends within the ring.
        let mut plan = Vec::new();
        let mut next = self.rdh;
        let mut left = total;
        while left > 0 {
            if next == self.rdt {
                bump(&mut self.counters.rx_buffer_too_small);
                self.icr |= INT_RXO;
                return None;
            }
            let at = base + 16 * u64::from(next);
            let mut d = [0u8; 8];
            if !mem.read(at, &mut d) {
                bump(&mut self.counters.memory_faults);
                return None;
            }
            let buf = u64::from_le_bytes(d);
            let len = if buf == 0 { 0 } else { left.min(size) };
            if buf.checked_add(len as u64).is_none() {
                bump(&mut self.counters.rx_bad_descriptor);
                return None;
            }
            left -= len;
            plan.push((at, buf, len));
            next = if next + 1 == n { 0 } else { next + 1 };
        }
        let mut data = Vec::with_capacity(total);
        data.extend_from_slice(frame);
        if crc != 0 {
            data.extend_from_slice(&crc32(frame).to_le_bytes());
        }
        let mut rest = data.as_slice();
        for &(_, buf, len) in &plan {
            let (chunk, tail) = rest.split_at(len);
            rest = tail;
            if len != 0 && !mem.write(buf, chunk) {
                bump(&mut self.counters.memory_faults);
                return None;
            }
        }
        let mut left = total;
        for &(at, _, len) in &plan {
            left -= len;
            let written = if len == 0 {
                // a null descriptor: DD in the status byte, every other bit unchanged
                mem.write(at + 12, &[STAT_DD])
            } else {
                // length (2), checksum (2), status, errors, special (2); len <= 16384
                let l = u16::try_from(len).unwrap_or(u16::MAX).to_le_bytes();
                let status = if left == 0 {
                    STAT_DD | STAT_EOP
                } else {
                    STAT_DD
                };
                mem.write(at + 8, &[l[0], l[1], 0, 0, status, 0, 0, 0])
            };
            if !written {
                bump(&mut self.counters.memory_faults);
                return None;
            }
        }
        Some(next)
    }
}
