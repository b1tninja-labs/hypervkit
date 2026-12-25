//! An NE2000-compatible PCI card (RealTek RTL-8029, `10ec:8029`), modelled as far as the Hurd installer's `netdde`
//! (`ne2k-pci` plus the `8390` core of Linux 2.6) exercises it.
//!
//! The model is pure: no I/O, no unsafe, no partition. The caller routes BAR 0 (an I/O range of [`IO_SIZE`] bytes)
//! to [`Ne2k::io_read`] and [`Ne2k::io_write`], hands the card frames with [`Ne2k::receive`], drains the frames the
//! guest sent with [`Ne2k::take_tx`] and delivers the level interrupt line [`Ne2k::irq_asserted`] reports.
//!
//! # Sources and confidence
//!
//! No datasheet is served by the catalogue (`docs/targets/legacy.md` 16.27). Facts are labelled:
//!
//! * **netdde** - read from the decompile of `/hurd/netdde`: the probe `FUN_081878ba` and the data paths of 16.28
//!   (`FUN_080d3ea0` block input, `FUN_080d4060` block output, `FUN_080d3df0` header read, `FUN_080d3fd0` reset), and
//!   in this pass the 8390 initialisation `FUN_080548a0` (reached from `FUN_08055d70`) and the multicast/RCR routine
//!   `FUN_08054760`. Those two show: CR 0x21, DCR 0x49 (or 0x4b), RBCR 0, RCR 0x20, TCR 0x02, TPSR, PSTART, BNRY =
//!   `stop - 1`, PSTOP, ISR 0xff, IMR 0, page 1 with PAR0..5 and CURR = PSTART, then (when starting) ISR 0xff, IMR
//!   0x3f, CR 0x22, TCR 0, RCR 0x04; and the multicast routine: CR 0x60, eight MAR bytes at page-1 offsets 8..0xf
//!   from a hash taking `crc >> 29` as the byte and `(crc >> 26) & 7` as the bit, CR 0x20, then RCR 0x04
//!   (broadcast), 0x0c (broadcast and multicast) or 0x1c (also promiscuous).
//! * **unconfirmed (from memory)** - everything else, the usual DP8390/NS8390 behaviour as the Linux 2.6 `8390.c`
//!   core uses it (`ei_start_xmit`, `ei_interrupt`, `ei_receive`, `ei_rx_overrun`). Each such item says so and names
//!   the driver path that would test it. `ei_receive` (`FUN_08054b70`) and `ei_interrupt` (`FUN_08055520`) have been
//!   decompiled since; the items have not all been checked against them.
//!
//! # Caps (the host's choice, not an observed value)
//!
//! Every cap is a named constant below with a counter in [`Counters`]; every counter saturates.

#![allow(clippy::cast_possible_truncation)] // every narrowing follows a mask or a range check

use hypervkit_pci::{BarSpec, Function, PciError};
use std::collections::VecDeque;

/// PCI vendor id of RealTek. netdde id table, 16.28.
pub const VENDOR_ID: u16 = 0x10ec;
/// PCI device id of the RTL-8029. netdde id table, 16.28.
pub const DEVICE_ID: u16 = 0x8029;
/// Size of BAR 0 in bytes. netdde probe step "request a region of 0x20 bytes", 16.28.
pub const IO_SIZE: u32 = 0x20;
/// Offset of the data port. netdde probe, 16.28. Offsets 0x10 to 0x17 all reach it (unconfirmed (from memory)).
pub const REG_DATA_PORT: u32 = 0x10;
/// Offset of the reset port. netdde probe step 3, 16.28.
pub const REG_RESET: u32 = 0x1f;
/// First page of the on-card buffer (transmit start page). netdde probe step 6.
pub const BUF_START_PAGE: u8 = 0x40;
/// One past the last page of the on-card buffer. netdde probe step 6 (stop page 0x80).
pub const BUF_STOP_PAGE: u8 = 0x80;
/// Bytes per buffer page (unconfirmed (from memory): 8390 pages are 256 bytes; 16.28 reading agrees).
pub const PAGE_SIZE: usize = 256;
/// Bytes of the on-card buffer, 16 KiB.
pub const MEM_BYTES: usize = (BUF_STOP_PAGE - BUF_START_PAGE) as usize * PAGE_SIZE;
/// Length of the station PROM the driver reads. netdde probe step 5.
pub const PROM_LEN: usize = 32;
/// Largest frame the guest may transmit; larger is refused and counted. The host's choice, not an observed value
/// (1518 is the Ethernet maximum with FCS, unconfirmed (from memory)).
pub const MAX_TX_FRAME: usize = 1518;
/// Smallest frame the guest may transmit. The host's choice, not an observed value (an Ethernet header).
pub const MIN_TX_FRAME: usize = 14;
/// Largest frame [`Ne2k::receive`] accepts. The host's choice, not an observed value.
pub const MAX_RX_FRAME: usize = 1518;
/// Smallest frame [`Ne2k::receive`] accepts, below which it is refused. The host's choice, not an observed value.
pub const MIN_RX_FRAME: usize = 14;
/// A received frame shorter than this is padded with zeros to it (the Ethernet minimum without FCS,
/// unconfirmed (from memory)). The host's choice, not an observed value.
pub const MIN_RX_PADDED: usize = 60;
/// Frames the guest transmitted that the host has not drained; a further one is dropped and counted. The host's
/// choice, not an observed value.
pub const MAX_TX_QUEUE: usize = 64;
/// Bytes of the receive header the card puts before each frame. netdde `get_8390_hdr` reads 4, 16.28.
pub const RX_HEADER_LEN: usize = 4;

/// Command register bits (unconfirmed (from memory); the values 0x21, 0x22, 0x0a, 0x12, 0x60, 0x61 are in netdde).
pub mod cr {
    /// Stop.
    pub const STP: u8 = 0x01;
    /// Start.
    pub const STA: u8 = 0x02;
    /// Transmit packet.
    pub const TXP: u8 = 0x04;
    /// Remote DMA read.
    pub const RD_READ: u8 = 0x08;
    /// Remote DMA write.
    pub const RD_WRITE: u8 = 0x10;
    /// Remote DMA field mask.
    pub const RD_MASK: u8 = 0x38;
    /// Page select shift.
    pub const PAGE_SHIFT: u8 = 6;
}

/// Interrupt status and mask bits. `0x40` (RDC) and `0x80` (reset) are in netdde; the rest are
/// unconfirmed (from memory) and would be tested by `ei_interrupt`.
pub mod isr {
    /// Packet received.
    pub const PRX: u8 = 0x01;
    /// Packet transmitted.
    pub const PTX: u8 = 0x02;
    /// Receive error.
    pub const RXE: u8 = 0x04;
    /// Transmit error.
    pub const TXE: u8 = 0x08;
    /// Receive ring overwrite.
    pub const OVW: u8 = 0x10;
    /// Counter overflow.
    pub const CNT: u8 = 0x20;
    /// Remote DMA complete.
    pub const RDC: u8 = 0x40;
    /// Reset status.
    pub const RST: u8 = 0x80;
}

/// Receive configuration bits (unconfirmed (from memory); 0x04, 0x0c, 0x1c, 0x20 appear in netdde).
pub mod rcr {
    /// Save errored packets.
    pub const SEP: u8 = 0x01;
    /// Accept runt packets.
    pub const AR: u8 = 0x02;
    /// Accept broadcast.
    pub const AB: u8 = 0x04;
    /// Accept multicast.
    pub const AM: u8 = 0x08;
    /// Promiscuous.
    pub const PRO: u8 = 0x10;
    /// Monitor mode: count but do not buffer.
    pub const MON: u8 = 0x20;
}

/// Every refusal and drop, by name. All saturate.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Counters {
    /// Register reads of an offset or page the model does not implement.
    pub unknown_reads: u64,
    /// Register writes of an offset or page the model does not implement (page 2 and 3 writes included).
    pub unknown_writes: u64,
    /// Accesses at an offset at or above [`IO_SIZE`].
    pub out_of_range_accesses: u64,
    /// Accesses of a size other than 1, 2 or 4.
    pub bad_access_sizes: u64,
    /// Multi-byte accesses to a register that is not the data port (split into byte accesses).
    pub wide_register_accesses: u64,
    /// Data-port reads with no remote DMA read in progress.
    pub data_port_idle_reads: u64,
    /// Data-port writes with no remote DMA write in progress.
    pub data_port_idle_writes: u64,
    /// Bytes the guest moved past the programmed remote byte count.
    pub rdma_excess_bytes: u64,
    /// Remote DMA bytes whose card address is outside the PROM and the buffer (reads give 0, writes are dropped).
    pub rdma_oob_bytes: u64,
    /// Remote DMA writes into the PROM (dropped).
    pub rdma_prom_writes: u64,
    /// Remote DMA commands naming the unsupported "send packet" mode.
    pub rdma_send_packet_refused: u64,
    /// Remote DMA start commands with a zero byte count (ignored).
    pub rdma_zero_count: u64,
    /// Transmit commands while the card was stopped.
    pub tx_while_stopped: u64,
    /// Transmit commands with a byte count under [`MIN_TX_FRAME`].
    pub tx_runt: u64,
    /// Transmit commands with a byte count over [`MAX_TX_FRAME`].
    pub tx_too_long: u64,
    /// Transmit commands whose start page and count leave the on-card buffer.
    pub tx_out_of_buffer: u64,
    /// Frames dropped because [`MAX_TX_QUEUE`] frames were waiting for the host.
    pub tx_queue_full: u64,
    /// Frames transmitted in loopback mode (TCR loopback bits set): completed but not handed to the host.
    pub tx_loopback: u64,
    /// Frames handed to the host.
    pub tx_frames: u64,
    /// Frames accepted into the receive ring.
    pub rx_frames: u64,
    /// Frames refused because the receiver was not started.
    pub rx_not_running: u64,
    /// Frames refused because the RCR monitor bit was set.
    pub rx_monitor_dropped: u64,
    /// Frames under [`MIN_RX_FRAME`].
    pub rx_too_short: u64,
    /// Frames over [`MAX_RX_FRAME`].
    pub rx_too_long: u64,
    /// Frames the address filter did not accept.
    pub rx_filtered: u64,
    /// Frames refused because PSTART, PSTOP, BNRY or CURR do not describe a ring inside the buffer.
    pub rx_bad_ring: u64,
    /// Frames dropped because the ring had no room (also sets the overwrite interrupt bit).
    pub rx_overflow: u64,
    /// Card resets through port 0x1f.
    pub resets: u64,
    /// Accesses to register page 3 (the RTL-8029 configuration page, not modelled).
    pub page3_accesses: u64,
    /// Times the running card was stopped or reset with frames still unread in the ring: a driver that then sets the ring
    /// up again loses them.
    pub stops_with_unread: u64,
}

impl Counters {
    /// Every counter, in field order (a test checks they only grow).
    pub fn values(&self) -> Vec<u64> {
        vec![
            self.unknown_reads,
            self.unknown_writes,
            self.out_of_range_accesses,
            self.bad_access_sizes,
            self.wide_register_accesses,
            self.data_port_idle_reads,
            self.data_port_idle_writes,
            self.rdma_excess_bytes,
            self.rdma_oob_bytes,
            self.rdma_prom_writes,
            self.rdma_send_packet_refused,
            self.rdma_zero_count,
            self.tx_while_stopped,
            self.tx_runt,
            self.tx_too_long,
            self.tx_out_of_buffer,
            self.tx_queue_full,
            self.tx_loopback,
            self.tx_frames,
            self.rx_frames,
            self.rx_not_running,
            self.rx_monitor_dropped,
            self.rx_too_short,
            self.rx_too_long,
            self.rx_filtered,
            self.rx_bad_ring,
            self.rx_overflow,
            self.resets,
            self.page3_accesses,
            self.stops_with_unread,
        ]
    }
}

fn bump(c: &mut u64) {
    *c = c.saturating_add(1);
}

fn add(c: &mut u64, n: u64) {
    *c = c.saturating_add(n);
}

/// State of the remote DMA engine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Rdma {
    Idle,
    Read,
    Write,
}

/// The ring registers as the guest last wrote them (raw, not validated).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RingRegisters {
    /// Receive ring start page.
    pub pstart: u8,
    /// Receive ring stop page (one past the last).
    pub pstop: u8,
    /// Boundary: the last page the driver has finished with.
    pub bnry: u8,
    /// Current page: where the card writes the next frame.
    pub curr: u8,
}

/// Ethernet CRC-32 as used by the 8390 multicast hash: big-endian, polynomial 0x04c11db7, initial value all ones,
/// no final complement. unconfirmed (from memory); netdde's `FUN_08054760` takes `crc >> 29` and `(crc >> 26) & 7`
/// of a routine it calls, which is this CRC if the driver is `ei_set_multicast_list` as in Linux 2.6.
pub fn multicast_crc(addr: &[u8; 6]) -> u32 {
    let mut crc: u32 = 0xffff_ffff;
    for &b in addr {
        crc ^= u32::from(b) << 24;
        for _ in 0..8 {
            crc = if crc & 0x8000_0000 != 0 {
                (crc << 1) ^ 0x04c1_1db7
            } else {
                crc << 1
            };
        }
    }
    crc
}

/// The NE2000-compatible card.
#[derive(Clone, Debug)]
pub struct Ne2k {
    mac: [u8; 6],
    prom: [u8; PROM_LEN],
    mem: Vec<u8>,
    cr: u8,
    started: bool,
    pstart: u8,
    pstop: u8,
    bnry: u8,
    curr: u8,
    tpsr: u8,
    tbcr: u16,
    tsr: u8,
    isr: u8,
    imr: u8,
    rcr: u8,
    tcr: u8,
    dcr: u8,
    rsr: u8,
    rsar: u16,
    rbcr: u16,
    rdma: Rdma,
    rdma_addr: u16,
    rdma_left: u16,
    par: [u8; 6],
    mar: [u8; 8],
    cntr: [u8; 3],
    tx: VecDeque<Vec<u8>>,
    counters: Counters,
}

impl Ne2k {
    /// A card in its power-on state (stopped, nothing pending) with station address `mac`.
    pub fn new(mac: [u8; 6]) -> Self {
        let mut prom = [0u8; PROM_LEN];
        prom[..6].copy_from_slice(&mac);
        // The NE2000 signature at bytes 14 and 15, and a second copy of the first half: unconfirmed (from
        // memory); the probe of 16.28 step 5 uses only the first six bytes.
        prom[14] = 0x57;
        prom[15] = 0x57;
        let (lo, hi) = prom.split_at_mut(16);
        hi.copy_from_slice(lo);
        Self {
            mac,
            prom,
            mem: vec![0; MEM_BYTES],
            cr: 0x21,
            started: false,
            pstart: 0,
            pstop: 0,
            bnry: 0,
            curr: 0,
            tpsr: 0,
            tbcr: 0,
            tsr: 0,
            isr: 0,
            imr: 0,
            rcr: 0,
            tcr: 0,
            dcr: 0,
            rsr: 0,
            rsar: 0,
            rbcr: 0,
            rdma: Rdma::Idle,
            rdma_addr: 0,
            rdma_left: 0,
            par: [0; 6],
            mar: [0; 8],
            cntr: [0; 3],
            tx: VecDeque::new(),
            counters: Counters::default(),
        }
    }

    /// The station address the PROM carries.
    pub fn mac(&self) -> [u8; 6] {
        self.mac
    }

    /// The PCI function: `10ec:8029`, class 02:00:00, BAR 0 an I/O range of [`IO_SIZE`] bytes, interrupt pin A. The
    /// interrupt line register is writable like any type 0 header's.
    pub fn pci_function(&self) -> Result<Function, PciError> {
        Function::builder(VENDOR_ID, DEVICE_ID)
            .class(0x02, 0x00, 0x00)
            .interrupt_pin(1)
            .bar(0, BarSpec::io(u64::from(IO_SIZE)))
            .build()
    }

    /// The counters.
    pub fn counters(&self) -> &Counters {
        &self.counters
    }

    /// The level interrupt line: some unmasked interrupt status bit is set. Bit 7 (reset status) never asserts it
    /// (unconfirmed (from memory); `ei_interrupt` masks with the 0x7f of the IMR).
    pub fn irq_asserted(&self) -> bool {
        self.isr & self.imr & 0x7f != 0
    }

    /// The ring registers as written.
    pub fn ring_registers(&self) -> RingRegisters {
        RingRegisters {
            pstart: self.pstart,
            pstop: self.pstop,
            bnry: self.bnry,
            curr: self.curr,
        }
    }

    /// Whether PSTART, PSTOP, BNRY and CURR describe a usable ring: `0x40 <= pstart < pstop <= 0x80`, CURR inside
    /// `[pstart, pstop)` and BNRY there or one page under it. The 8390 driver's `ei_receive` writes `next_frame - 1` to
    /// BNRY with no wrap check, so a frame that ends at PSTOP leaves `pstart - 1` there (read in gnumach's copy, a
    /// fork's `linux/src/drivers/net/8390.c`, 2026-12-24; the guest that showed it runs `netdde`'s copy of the Linux
    /// driver, which was not read).
    pub fn ring_is_valid(&self) -> bool {
        let r = self.ring_registers();
        r.pstart >= BUF_START_PAGE
            && r.pstop <= BUF_STOP_PAGE
            && r.pstart < r.pstop
            && (r.pstart - 1..r.pstop).contains(&r.bnry)
            && (r.pstart..r.pstop).contains(&r.curr)
    }

    /// The oldest frame the guest transmitted, if any.
    pub fn take_tx(&mut self) -> Option<Vec<u8>> {
        self.tx.pop_front()
    }

    /// Frames waiting for [`Ne2k::take_tx`].
    pub fn tx_pending(&self) -> usize {
        self.tx.len()
    }

    fn page(&self) -> u8 {
        self.cr >> cr::PAGE_SHIFT
    }

    /// Reset through port 0x1f (netdde step 3): stopped, remote DMA idle, ISR holds only the reset bit. The buffer
    /// and the station address survive; frames already queued for the host stay queued.
    fn reset(&mut self) {
        bump(&mut self.counters.resets);
        self.note_stop();
        self.cr = 0x21;
        self.started = false;
        self.isr = isr::RST;
        self.imr = 0;
        self.rdma = Rdma::Idle;
        self.rdma_left = 0;
    }

    /// Counts a running card about to stop with frames unread. An empty ring has all but one page free.
    fn note_stop(&mut self) {
        if self.started
            && self.ring_is_valid()
            && self.rx_free_pages() + 1 < usize::from(self.pstop - self.pstart)
        {
            bump(&mut self.counters.stops_with_unread);
        }
    }

    fn is_data_port(o: u32) -> bool {
        (REG_DATA_PORT..REG_DATA_PORT + 8).contains(&o)
    }

    /// Read `size` (1, 2 or 4) bytes at `offset` of BAR 0.
    pub fn io_read(&mut self, offset: u32, size: usize) -> u32 {
        if !matches!(size, 1 | 2 | 4) {
            bump(&mut self.counters.bad_access_sizes);
            return 0;
        }
        if offset >= IO_SIZE {
            bump(&mut self.counters.out_of_range_accesses);
            return u32::MAX >> (32 - 8 * size);
        }
        if Self::is_data_port(offset) {
            return self.data_read(size);
        }
        if size > 1 {
            bump(&mut self.counters.wide_register_accesses);
        }
        let mut v = 0u32;
        for i in 0..size {
            let o = offset.saturating_add(i as u32);
            let b = if o >= IO_SIZE {
                bump(&mut self.counters.out_of_range_accesses);
                0xff
            } else if Self::is_data_port(o) {
                self.data_read(1) as u8
            } else {
                self.reg_read(o)
            };
            v |= u32::from(b) << (8 * i);
        }
        v
    }

    /// Write `size` (1, 2 or 4) bytes of `value` at `offset` of BAR 0.
    pub fn io_write(&mut self, offset: u32, size: usize, value: u32) {
        if !matches!(size, 1 | 2 | 4) {
            bump(&mut self.counters.bad_access_sizes);
            return;
        }
        if offset >= IO_SIZE {
            bump(&mut self.counters.out_of_range_accesses);
            return;
        }
        if Self::is_data_port(offset) {
            self.data_write(size, value);
            return;
        }
        if size > 1 {
            bump(&mut self.counters.wide_register_accesses);
        }
        for i in 0..size {
            let o = offset.saturating_add(i as u32);
            let b = (value >> (8 * i)) as u8;
            if o >= IO_SIZE {
                bump(&mut self.counters.out_of_range_accesses);
            } else if Self::is_data_port(o) {
                self.data_write(1, u32::from(b));
            } else {
                self.reg_write(o, b);
            }
        }
    }

    /// Byte read of a register below the data port, or the reset port.
    fn reg_read(&mut self, o: u32) -> u8 {
        if o == REG_RESET {
            self.reset();
            return 0;
        }
        if o > 0x0f {
            bump(&mut self.counters.unknown_reads);
            return 0;
        }
        if o == 0 {
            return self.cr;
        }
        match self.page() {
            0 => match o {
                0x03 => self.bnry,
                0x04 => self.tsr,
                0x07 => self.isr,
                // CLDA, NCR and FIFO (offsets 1, 2, 5, 6) read 0 through the wildcard: unconfirmed (from
                // memory); nothing in netdde reads them.
                0x08 => self.rdma_addr as u8,
                0x09 => (self.rdma_addr >> 8) as u8,
                // 0x0a and 0x0b read as the RTL-8029 id bytes 0x50, 0x70: unconfirmed (from memory); no netdde
                // path reads them.
                0x0a => 0x50,
                0x0b => 0x70,
                0x0c => self.rsr,
                // The tally counters clear when read (netdde probe step 2 needs 0x0d to be 0 on the second read;
                // clear-on-read is unconfirmed (from memory)).
                0x0d..=0x0f => {
                    let i = (o - 0x0d) as usize;
                    std::mem::take(&mut self.cntr[i])
                }
                _ => 0,
            },
            1 => match o {
                0x01..=0x06 => self.par[(o - 1) as usize],
                0x07 => self.curr,
                0x08..=0x0f => self.mar[(o - 8) as usize],
                _ => 0,
            },
            2 => match o {
                0x01 => self.pstart,
                0x02 => self.pstop,
                0x04 => self.tpsr,
                0x0c => self.rcr,
                0x0d => self.tcr,
                0x0e => self.dcr,
                0x0f => self.imr,
                _ => {
                    bump(&mut self.counters.unknown_reads);
                    0
                }
            },
            _ => {
                bump(&mut self.counters.page3_accesses);
                bump(&mut self.counters.unknown_reads);
                0
            }
        }
    }

    /// Byte write of a register below the data port, or the reset port.
    fn reg_write(&mut self, o: u32, v: u8) {
        if o == REG_RESET {
            self.reset();
            return;
        }
        if o > 0x0f {
            bump(&mut self.counters.unknown_writes);
            return;
        }
        if o == 0 {
            self.write_cr(v);
            return;
        }
        match self.page() {
            0 => match o {
                0x01 => self.pstart = v,
                0x02 => self.pstop = v,
                0x03 => self.bnry = v,
                0x04 => self.tpsr = v,
                0x05 => self.tbcr = (self.tbcr & 0xff00) | u16::from(v),
                0x06 => self.tbcr = (self.tbcr & 0x00ff) | (u16::from(v) << 8),
                0x07 => self.isr &= !v,
                0x08 => self.rsar = (self.rsar & 0xff00) | u16::from(v),
                0x09 => self.rsar = (self.rsar & 0x00ff) | (u16::from(v) << 8),
                0x0a => self.rbcr = (self.rbcr & 0xff00) | u16::from(v),
                0x0b => self.rbcr = (self.rbcr & 0x00ff) | (u16::from(v) << 8),
                0x0c => self.rcr = v & 0x3f,
                0x0d => self.tcr = v & 0x1f,
                0x0e => self.dcr = v,
                0x0f => self.imr = v & 0x7f,
                _ => bump(&mut self.counters.unknown_writes),
            },
            1 => match o {
                0x01..=0x06 => self.par[(o - 1) as usize] = v,
                0x07 => self.curr = v,
                0x08..=0x0f => self.mar[(o - 8) as usize] = v,
                _ => bump(&mut self.counters.unknown_writes),
            },
            2 => bump(&mut self.counters.unknown_writes),
            _ => {
                bump(&mut self.counters.page3_accesses);
                bump(&mut self.counters.unknown_writes);
            }
        }
    }

    fn write_cr(&mut self, v: u8) {
        // Transmit completes at once, so TXP never reads back set.
        self.cr = v & !cr::TXP;
        if v & cr::STP != 0 {
            self.note_stop();
            self.started = false;
        } else if v & cr::STA != 0 {
            self.started = true;
        }
        match (v & cr::RD_MASK) >> 3 {
            0 => {}
            1 => self.start_rdma(Rdma::Read),
            2 => self.start_rdma(Rdma::Write),
            3 => bump(&mut self.counters.rdma_send_packet_refused),
            _ => {
                self.rdma = Rdma::Idle;
                self.rdma_left = 0;
            }
        }
        if v & cr::TXP != 0 {
            self.transmit();
        }
    }

    fn start_rdma(&mut self, kind: Rdma) {
        if self.rbcr == 0 {
            bump(&mut self.counters.rdma_zero_count);
            self.rdma = Rdma::Idle;
            return;
        }
        self.rdma = kind;
        self.rdma_addr = self.rsar;
        self.rdma_left = self.rbcr;
    }

    fn transmit(&mut self) {
        if !self.started {
            bump(&mut self.counters.tx_while_stopped);
            return;
        }
        let len = usize::from(self.tbcr);
        if len < MIN_TX_FRAME {
            bump(&mut self.counters.tx_runt);
            return;
        }
        if len > MAX_TX_FRAME {
            bump(&mut self.counters.tx_too_long);
            return;
        }
        let start = usize::from(self.tpsr) * PAGE_SIZE;
        let base = usize::from(BUF_START_PAGE) * PAGE_SIZE;
        let Some(frame) = start
            .checked_sub(base)
            .and_then(|off| self.mem.get(off..off.checked_add(len)?))
        else {
            bump(&mut self.counters.tx_out_of_buffer);
            return;
        };
        let frame = frame.to_vec();
        self.tsr = 0x01;
        self.isr |= isr::PTX;
        if self.tcr & 0x06 != 0 {
            bump(&mut self.counters.tx_loopback);
        } else if self.tx.len() >= MAX_TX_QUEUE {
            bump(&mut self.counters.tx_queue_full);
        } else {
            bump(&mut self.counters.tx_frames);
            self.tx.push_back(frame);
        }
    }

    /// Card address wrap: a remote DMA that reaches PSTOP continues at PSTART (unconfirmed (from memory); the
    /// driver's block input of a frame that wraps the ring depends on it).
    fn next_addr(&self, addr: u16) -> u16 {
        let next = addr.wrapping_add(1);
        if self.pstart >= BUF_START_PAGE
            && self.pstop <= BUF_STOP_PAGE
            && self.pstart < self.pstop
            && next == u16::from(self.pstop) << 8
        {
            u16::from(self.pstart) << 8
        } else {
            next
        }
    }

    fn card_byte(&self, addr: u16) -> Option<u8> {
        let a = usize::from(addr);
        if let Some(b) = self.prom.get(a) {
            return Some(*b);
        }
        let base = usize::from(BUF_START_PAGE) * PAGE_SIZE;
        a.checked_sub(base).and_then(|o| self.mem.get(o)).copied()
    }

    fn data_read(&mut self, size: usize) -> u32 {
        if self.rdma != Rdma::Read {
            bump(&mut self.counters.data_port_idle_reads);
            return 0;
        }
        let take = size.min(usize::from(self.rdma_left));
        add(&mut self.counters.rdma_excess_bytes, (size - take) as u64);
        let mut v = 0u32;
        for i in 0..take {
            let b = if let Some(b) = self.card_byte(self.rdma_addr) {
                b
            } else {
                bump(&mut self.counters.rdma_oob_bytes);
                0
            };
            v |= u32::from(b) << (8 * i);
            self.rdma_addr = self.next_addr(self.rdma_addr);
        }
        self.finish_rdma(take);
        v
    }

    fn data_write(&mut self, size: usize, value: u32) {
        if self.rdma != Rdma::Write {
            bump(&mut self.counters.data_port_idle_writes);
            return;
        }
        let take = size.min(usize::from(self.rdma_left));
        add(&mut self.counters.rdma_excess_bytes, (size - take) as u64);
        let base = usize::from(BUF_START_PAGE) * PAGE_SIZE;
        for i in 0..take {
            let b = (value >> (8 * i)) as u8;
            let a = usize::from(self.rdma_addr);
            if a < PROM_LEN {
                bump(&mut self.counters.rdma_prom_writes);
            } else if let Some(slot) = a.checked_sub(base).and_then(|o| self.mem.get_mut(o)) {
                *slot = b;
            } else {
                bump(&mut self.counters.rdma_oob_bytes);
            }
            self.rdma_addr = self.next_addr(self.rdma_addr);
        }
        self.finish_rdma(take);
    }

    fn finish_rdma(&mut self, took: usize) {
        // took <= rdma_left <= 0xffff
        self.rdma_left = self.rdma_left.saturating_sub(took as u16);
        if self.rdma_left == 0 {
            self.rdma = Rdma::Idle;
            self.isr |= isr::RDC;
        }
    }

    fn accepts(&self, frame: &[u8]) -> bool {
        let dst = &frame[..6];
        if self.rcr & rcr::PRO != 0 {
            return true;
        }
        if dst == [0xff; 6] {
            return self.rcr & rcr::AB != 0;
        }
        if dst[0] & 1 != 0 {
            if self.rcr & rcr::AM == 0 {
                return false;
            }
            let crc = multicast_crc(&[dst[0], dst[1], dst[2], dst[3], dst[4], dst[5]]);
            let byte = (crc >> 29) as usize;
            let bit = (crc >> 26) & 7;
            return (self.mar[byte] >> bit) & 1 != 0;
        }
        dst == self.par
    }

    fn ring_put(&mut self, mut addr: u16, bytes: &[u8]) {
        let base = usize::from(BUF_START_PAGE) * PAGE_SIZE;
        for &b in bytes {
            if let Some(slot) = usize::from(addr)
                .checked_sub(base)
                .and_then(|o| self.mem.get_mut(o))
            {
                *slot = b;
            }
            addr = self.next_addr(addr);
        }
    }

    /// Whether a frame of `len` bytes would be lost now only for want of ring space: the receiver is running, the ring
    /// could hold the frame once the guest has drained it, and it does not have the pages free yet. A caller that can
    /// wait keeps the frame and offers it again. False for a frame the receiver would drop for any other reason.
    pub fn rx_would_overflow(&self, len: usize) -> bool {
        if !self.started || self.rcr & rcr::MON != 0 || len > MAX_RX_FRAME || !self.ring_is_valid()
        {
            return false;
        }
        let pages = Self::rx_pages(len);
        pages < usize::from(self.pstop - self.pstart) && pages >= self.rx_free_pages()
    }

    /// Raise the receive interrupt again for frames still unread in a full ring, for a caller that is holding a frame
    /// back. **Not behaviour of a real card**, which sets PRX only when a frame arrives: it stands in for the arrivals
    /// (and the overwrite interrupt) the wire would have gone on delivering while the caller keeps the frame to itself.
    /// netdde's `ei_receive` (`FUN_08054b70`) reads at most 9 frames and then acknowledges PRX and RXE, whatever is
    /// left, so without an arrival the rest would stay.
    ///
    /// Only for a held frame. Frames left unread in a ring with room wait for the next arrival here as on a real card
    /// (unconfirmed (from memory): no DP8390 datasheet is in the catalogue).
    pub fn rx_remind(&mut self) {
        self.isr |= isr::PRX;
    }

    /// Ring pages a frame of `len` bytes takes: `1 + (count >> 8)`, the figure `ei_receive` recomputes to check the
    /// next-page byte (unconfirmed (from memory); it differs from a plain round-up only when `count` is a multiple of 256).
    fn rx_pages(len: usize) -> usize {
        1 + ((len.max(MIN_RX_PADDED) + RX_HEADER_LEN) >> 8)
    }

    /// Pages between CURR and BNRY. Only for a valid ring.
    fn rx_free_pages(&self) -> usize {
        let ring = usize::from(self.pstop - self.pstart);
        if self.bnry >= self.curr {
            usize::from(self.bnry - self.curr)
        } else {
            usize::from(self.bnry) + ring - usize::from(self.curr)
        }
    }

    /// Offer a frame (without FCS) to the receiver. Returns `true` when it went into the ring; otherwise it was
    /// dropped and exactly one counter says why. Needs the receiver started, the RCR monitor bit clear, the address
    /// filter satisfied and room in the ring (a full ring sets the overwrite interrupt bit and the missed-packet
    /// tally; the real card also halts the receiver until the driver's `ei_rx_overrun`, unconfirmed (from memory)
    /// and not modelled).
    pub fn receive(&mut self, frame: &[u8]) -> bool {
        if !self.started {
            bump(&mut self.counters.rx_not_running);
            return false;
        }
        if self.rcr & rcr::MON != 0 {
            bump(&mut self.counters.rx_monitor_dropped);
            return false;
        }
        if frame.len() < MIN_RX_FRAME {
            bump(&mut self.counters.rx_too_short);
            return false;
        }
        if frame.len() > MAX_RX_FRAME {
            bump(&mut self.counters.rx_too_long);
            return false;
        }
        if !self.accepts(frame) {
            bump(&mut self.counters.rx_filtered);
            return false;
        }
        if !self.ring_is_valid() {
            bump(&mut self.counters.rx_bad_ring);
            return false;
        }
        let len = frame.len().max(MIN_RX_PADDED);
        let pages = Self::rx_pages(len);
        let ring = usize::from(self.pstop - self.pstart);
        if pages >= self.rx_free_pages() {
            bump(&mut self.counters.rx_overflow);
            self.isr |= isr::OVW;
            self.cntr[2] = self.cntr[2].saturating_add(1);
            return false;
        }
        let mut next = usize::from(self.curr) + pages;
        if next >= usize::from(self.pstop) {
            next -= ring;
        }
        let multicast = frame[0] & 1 != 0;
        // Receive status: received intact, plus the multicast/broadcast flag (unconfirmed (from memory)).
        let status = 0x01 | if multicast { 0x20 } else { 0 };
        // The count includes the 4-byte FCS the card strips (`ei_receive` subtracts the header size).
        let count = (len + 4) as u16;
        let hdr = [status, next as u8, count as u8, (count >> 8) as u8];
        let at = u16::from(self.curr) << 8;
        self.ring_put(at, &hdr);
        let mut data = frame.to_vec();
        data.resize(len, 0);
        self.ring_put(at.wrapping_add(RX_HEADER_LEN as u16), &data);
        self.rsr = status;
        self.curr = next as u8;
        self.isr |= isr::PRX;
        bump(&mut self.counters.rx_frames);
        true
    }
}

#[cfg(test)]
mod tests;
