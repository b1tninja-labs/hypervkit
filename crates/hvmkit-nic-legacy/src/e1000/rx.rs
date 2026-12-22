//! The receive side: filter a frame, copy it into the buffer of the descriptor at RDH, write the descriptor back.
//!
//! `netdde` facts (16.30, `0x08090e20`): the legacy 16-byte descriptor is read from `RDBAL + 16 * RDH`; RCTL bits
//! `EN` `0x2`, `UPE` `0x8`, `MPE` `0x10`, `LPE` `0x20`, `BAM` `0x8000`, the multicast offset in bits 12 and 13,
//! the buffer size in bits 16 and 17 with `BSEX` (bit 25): 2048 default, `0x2030000` 4096, `0x2020000` 8192,
//! `0x2010000` 16384; the multicast table is a bit array indexed by a 12-bit hash (`hash >> 5` dword, `hash & 31`
//! bit); the handler tests ICR `0x40` (RXO).
//!
//! Unconfirmed (from memory), tested by the driver's receive clean path (not decompiled): the descriptor layout
//! (address 8 bytes, length 2, checksum 2, status 1, errors 1, special 2), status DD `0x1` and EOP `0x2`, the 4-byte
//! CRC counted in the written length unless RCTL.SECRC is set (the Linux 2.6 driver subtracts 4 unconditionally),
//! the buffer sizes 1024, 512 and 256 for BSIZE 1 to 3 without BSEX, the multicast hash
//! `((mac[4] >> (4 - mo)) | (mac[5] << (4 + mo))) & 0xfff` (`FUN_0808c9b0` was not read), the RXDMT0 threshold of
//! `RCTL.RDMTS`, the VLAN filter lookup, that a frame needing more than one descriptor is not delivered, and that
//! RXT0 is raised for every frame (the delay timers RDTR and RADV are stored and ignored).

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
        let v = u32::from(dst[4]) >> (4 - mo) | u32::from(dst[5]) << (4 + mo);
        (v & 0xfff) as usize
    }

    /// Whether the address filter accepts a frame to `frame` (at least 14 bytes).
    fn accepts(&self, frame: &[u8]) -> bool {
        let dst = &frame[..6];
        let multicast = dst[0] & 1 != 0;
        let broadcast = dst.iter().all(|&b| b == 0xff);
        if !self.vlan_ok(frame) {
            return false;
        }
        if broadcast {
            return self.rctl & RCTL_BAM != 0;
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

    /// Offer `frame` (an Ethernet frame without FCS) to the guest. Returns `true` when it was written into a
    /// posted buffer; every other outcome is a counted drop ([`crate::e1000::Counters`]). Raises ICR.RXT0 on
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
            MAX_RX_FRAME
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
        let at = base + 16 * u64::from(self.rdh);
        let mut d = [0u8; 16];
        if !mem.read(at, &mut d) {
            bump(&mut self.counters.memory_faults);
            return false;
        }
        let buf = u64::from_le_bytes([d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]]);
        let crc = if self.rctl & RCTL_SECRC == 0 {
            CRC_LEN
        } else {
            0
        };
        let total = frame.len() + crc;
        if total > self.rx_buffer_size() {
            bump(&mut self.counters.rx_buffer_too_small);
            return false;
        }
        if buf.checked_add(total as u64).is_none() {
            bump(&mut self.counters.rx_bad_descriptor);
            return false;
        }
        let mut data = Vec::with_capacity(total);
        data.extend_from_slice(frame);
        if crc != 0 {
            data.extend_from_slice(&crc32(frame).to_le_bytes());
        }
        if !mem.write(buf, &data) {
            bump(&mut self.counters.memory_faults);
            return false;
        }
        // length (2), checksum (2), status, errors, special (2)
        let len = u16::try_from(total).unwrap_or(u16::MAX).to_le_bytes();
        let wb = [len[0], len[1], 0, 0, STAT_DD | STAT_EOP, 0, 0, 0];
        if !mem.write(at + 8, &wb) {
            bump(&mut self.counters.memory_faults);
            return false;
        }
        self.rdh = if self.rdh + 1 == n { 0 } else { self.rdh + 1 };
        bump(&mut self.counters.rx_frames);
        self.icr |= INT_RXT0;
        let free = (self.rdt + n - self.rdh) % n;
        let shift = 1 + ((self.rctl >> RCTL_RDMTS_SHIFT) & 3).min(2);
        if u64::from(free) << shift <= u64::from(n) {
            self.icr |= INT_RXDMT0;
        }
        true
    }
}
