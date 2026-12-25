//! The transmit side: walk TDH to TDT, gather each frame, write status back, queue the frame for the host.
//!
//! `netdde 0x0808f100` fills 16-byte descriptors (buffer address, `length | cmd << 24`, status dword at offset 12
//! set to zero), data descriptors carry `IFCS`, the last one `EOP|IFCS|RS`, then TDT is written. Unconfirmed
//! (from memory), tested by the driver's clean path (not decompiled): the write-back is the status byte at offset
//! 12 with DD (bit 0), done only for descriptors with RS; TXQE is raised when the ring runs empty; short frames are
//! padded to 60 bytes when TCTL.PSP is set.
//!
//! An extended context descriptor (`DEXT` with type 0) without TSE sets the checksum offsets used by the packets
//! after it, and an extended data descriptor (type 1) carries a 20-bit length. Checksum insertion is in [`super::offload`], with its
//! sources; it happens before padding. TCP segmentation (TSE) is not modelled: such a packet is dropped and counted.

use super::offload::{Context, Field, Request};
use super::{
    CMD_DEXT, CMD_EOP, CMD_IC, CMD_RS, CMD_TSE, Counters, E1000, GuestMemory, INT_TXDW, INT_TXQE,
    MAX_RING_BYTES, MAX_TX_CHAIN_DESCRIPTORS, MAX_TX_DESCRIPTORS_PER_KICK, MAX_TX_FRAME,
    MAX_TX_QUEUE, POPTS_IXSM, POPTS_TXSM, STAT_DD, TCTL_EN, TCTL_PSP, bump,
};

/// Smallest frame the transmitter emits when padding (an Ethernet frame without FCS). Unconfirmed (from memory).
const MIN_FRAME: usize = 60;

impl E1000 {
    /// The transmit ring as (base, descriptor count), if its registers describe one the model accepts.
    pub(super) fn tx_ring(&self) -> Option<(u64, u32)> {
        ring(self.tdbah, self.tdbal, self.tdlen)
    }

    /// Drain the transmit ring through `mem`, at most [`MAX_TX_DESCRIPTORS_PER_KICK`] descriptors.
    pub(super) fn process_tx<M: GuestMemory + ?Sized>(&mut self, mem: &mut M) {
        if self.tdh == self.tdt {
            return;
        }
        if self.tctl & TCTL_EN == 0 {
            bump(&mut self.counters.tx_disabled_kicks);
            return;
        }
        let Some((base, n)) = self.tx_ring() else {
            bump(&mut self.counters.tx_bad_ring);
            return;
        };
        if self.tdh >= n || self.tdt >= n {
            bump(&mut self.counters.tx_bad_index);
            return;
        }
        let mut budget = MAX_TX_DESCRIPTORS_PER_KICK;
        let mut progressed = false;
        let mut txdw = false;
        while self.tdh != self.tdt {
            if budget == 0 {
                bump(&mut self.counters.tx_kick_limited);
                break;
            }
            if self.tx_out.len() >= MAX_TX_QUEUE {
                bump(&mut self.counters.tx_backpressure);
                break;
            }
            budget -= 1;
            // base + 16 * n does not wrap (checked in `ring`), so this cannot overflow
            let at = base + 16 * u64::from(self.tdh);
            let mut d = [0u8; 16];
            if !mem.read(at, &mut d) {
                bump(&mut self.counters.memory_faults);
                break;
            }
            let addr = u64::from_le_bytes([d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]]);
            let dw2 = u32::from_le_bytes([d[8], d[9], d[10], d[11]]);
            let cmd = d[11];
            let (len, data) = if cmd & CMD_DEXT == 0 {
                (u64::from(dw2 & 0xffff), true)
            } else {
                match (dw2 >> 20) & 0xf {
                    0 => {
                        // with TSE it loads the segmentation context, which is not modelled
                        if cmd & CMD_TSE == 0 {
                            self.tx_context = Some(Context::parse(&d));
                        }
                        bump(&mut self.counters.tx_context_descriptors);
                        (0, false)
                    }
                    1 => (u64::from(dw2 & 0xf_ffff), true),
                    _ => {
                        bump(&mut self.counters.tx_bad_descriptor);
                        self.tx_discard = true;
                        (0, false)
                    }
                }
            };
            if data {
                // byte 13 of a packet's first data descriptor: CSS (legacy) or POPTS (extended)
                if self.tx_chain_descs == 0 {
                    if cmd & CMD_DEXT == 0 {
                        self.tx_css = d[13];
                    } else {
                        self.tx_popts = d[13];
                    }
                }
                if cmd & CMD_DEXT != 0 && cmd & CMD_TSE != 0 && !self.tx_discard {
                    bump(&mut self.counters.tx_tso_refused);
                    self.discard_chain();
                }
                self.gather(mem, addr, len);
            }
            if cmd & CMD_EOP != 0 && data {
                let request = self.checksum_request(&d);
                self.finish_frame(request);
            }
            if cmd & CMD_RS != 0 {
                if mem.write(at + 12, &[STAT_DD]) {
                    txdw = true;
                } else {
                    bump(&mut self.counters.memory_faults);
                }
            }
            bump(&mut self.counters.tx_descriptors);
            progressed = true;
            self.tdh = if self.tdh + 1 == n { 0 } else { self.tdh + 1 };
        }
        if txdw {
            self.icr |= INT_TXDW;
        }
        if progressed && self.tdh == self.tdt {
            self.icr |= INT_TXQE;
        }
    }

    /// The insertions the packet ending at descriptor `d` asks for. A POPTS bit with no context descriptor since
    /// reset drops the packet.
    fn checksum_request(&mut self, d: &[u8; 16]) -> Request {
        let cmd = d[11];
        if cmd & CMD_DEXT == 0 {
            return Request {
                ip: None,
                tu: (cmd & CMD_IC != 0).then_some(Field {
                    start: self.tx_css,
                    offset: d[10],
                    end: 0,
                }),
            };
        }
        let popts = self.tx_popts;
        let (ixsm, txsm) = (popts & POPTS_IXSM != 0, popts & POPTS_TXSM != 0);
        if !(ixsm || txsm) {
            return Request::default();
        }
        if let Some(context) = self.tx_context {
            return Request::from_context(context, ixsm, txsm);
        }
        if !self.tx_discard {
            bump(&mut self.counters.tx_checksum_no_context);
            self.discard_chain();
        }
        Request::default()
    }

    /// Append `len` bytes at `addr` to the frame being gathered, or mark it for discard.
    fn gather<M: GuestMemory + ?Sized>(&mut self, mem: &mut M, addr: u64, len: u64) {
        if self.tx_discard {
            return;
        }
        if self.tx_chain_descs >= MAX_TX_CHAIN_DESCRIPTORS {
            bump(&mut self.counters.tx_chain_too_long);
            self.discard_chain();
            return;
        }
        self.tx_chain_descs += 1;
        // a null address or a zero length transfers no data (3.3.3); taken to hold for extended data descriptors too
        if len == 0 || addr == 0 {
            return;
        }
        let total = (self.tx_partial.len() as u64).saturating_add(len);
        if total > MAX_TX_FRAME as u64 {
            bump(&mut self.counters.tx_oversize);
            self.discard_chain();
            return;
        }
        if addr.checked_add(len).is_none() {
            bump(&mut self.counters.tx_bad_descriptor);
            self.discard_chain();
            return;
        }
        let start = self.tx_partial.len();
        // total <= MAX_TX_FRAME, so the cast is exact
        self.tx_partial.resize(total as usize, 0);
        if !mem.read(addr, &mut self.tx_partial[start..]) {
            bump(&mut self.counters.memory_faults);
            self.discard_chain();
        }
    }

    fn discard_chain(&mut self) {
        self.tx_discard = true;
        self.tx_partial.clear();
    }

    /// End of packet: insert the checksums and queue the frame, or count the drop, and start a new chain.
    fn finish_frame(&mut self, request: Request) {
        let c: &mut Counters = &mut self.counters;
        if self.tx_discard {
            bump(&mut c.tx_frames_dropped);
        } else if self.tx_partial.is_empty() {
            bump(&mut c.tx_empty_frames);
        } else {
            let mut frame = std::mem::take(&mut self.tx_partial);
            let (made, skipped) = request.apply(&mut frame);
            c.tx_checksums_inserted = c.tx_checksums_inserted.saturating_add(made);
            c.tx_checksum_bad_offsets = c.tx_checksum_bad_offsets.saturating_add(skipped);
            if self.tctl & TCTL_PSP != 0 && frame.len() < MIN_FRAME {
                frame.resize(MIN_FRAME, 0);
            }
            bump(&mut c.tx_frames);
            self.tx_out.push_back(frame);
        }
        self.tx_partial.clear();
        self.tx_chain_descs = 0;
        self.tx_css = 0;
        self.tx_popts = 0;
        self.tx_discard = false;
    }
}

/// A descriptor ring from its registers: the length must be non-zero and at most [`MAX_RING_BYTES`], and
/// `base + length` must not wrap. The registers already dropped the low bits the hardware ignores.
pub(super) fn ring(bah: u32, bal: u32, len: u32) -> Option<(u64, u32)> {
    if len == 0 || len > MAX_RING_BYTES {
        return None;
    }
    let base = (u64::from(bah) << 32) | u64::from(bal);
    base.checked_add(u64::from(len))?;
    Some((base, len / 16))
}
