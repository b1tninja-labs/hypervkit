//! A read-only ATAPI CD-ROM for a PIO-only IDE driver, over a [`BlockBackend`] that holds the image (an ISO 9660 file, say),
//! as a pure state machine: no I/O, no clock, no interrupt delivery. It has the port interface of
//! [`AtaDisk`](crate::AtaDisk) but does **not** look at the DEV bit of the drive/head register: which device of a channel
//! is selected is the business of [`IdeChannel`](crate::IdeChannel).
//!
//! **Every register, bit, command, packet and sense fact in this file is unconfirmed (from memory).** The
//! `primarysource` catalogue serves no ATA/ATAPI, SFF-8020 or MMC collection that was read for this module, so nothing
//! below carries a reference, and no real driver has run against it.
//!
//! What is modelled (all unconfirmed, from memory):
//!
//! * the signature after power-on, `SRST`, `DEVICE RESET` 0x08, `EXECUTE DEVICE DIAGNOSTIC` 0x90 and an aborted
//!   `IDENTIFY DEVICE` 0xEC: sector count 1, LBA low 1, LBA mid 0x14, LBA high 0xEB. After a reset the status is 0
//!   (`DRDY` clear) until a command has been taken. `DEVICE RESET` raises no interrupt and is accepted in any state but
//!   `SRST`;
//! * `IDENTIFY PACKET DEVICE` 0xA1: 512 bytes, one interrupt. Word 0 is 0x8580: ATAPI, CD-ROM, removable, 12-byte
//!   packets, and DRQ type 0 (the driver polls for `DRQ` before sending the packet; no interrupt is raised for it);
//! * `SET FEATURES` 0xEF is accepted and ignored; every other ATA command aborts;
//! * `PACKET` 0xA0: features bit 0 (DMA) or bit 1 (overlap) set aborts. LBA mid and high give the byte count limit
//!   (0xFFFF is taken as 0xFFFE). The device sets `DRQ` with interrupt reason (the sector count register) 0x01 and
//!   takes six words. A reply is then sent in bursts: before each, LBA mid and high hold the burst's byte count, the
//!   interrupt reason is 0x02 and an interrupt is raised. A reply within the limit is one burst (its count may be odd;
//!   the last word is padded with a zero byte); a longer one is cut into bursts of the limit rounded down to even, and
//!   a limit that rounds to 0 is refused. After the last burst, and for a command with no data, the status is
//!   `DRDY | DSC`, the interrupt reason 0x03 and an interrupt is raised;
//! * a failed command ends with `ERR`, the sense key in bits 7..4 of the error register (plus `ABRT` for ILLEGAL
//!   REQUEST), interrupt reason 0x03 and an interrupt. The sense is kept until the next packet; `REQUEST SENSE` returns
//!   it and clears it;
//! * packets: `TEST UNIT READY` 0x00, `REQUEST SENSE` 0x03, `INQUIRY` 0x12, `START STOP UNIT` 0x1B (load and eject),
//!   `PREVENT ALLOW MEDIUM REMOVAL` 0x1E, `READ CAPACITY` 0x25, `READ(10)` 0x28, `READ TOC` 0x43 (formats 0 and 1, the
//!   format taken from byte 2 or, if that is 0, from bits 7..6 of byte 9 as older drivers send it), `MODE SENSE(10)`
//!   0x5A (pages 0x01, 0x2A and 0x3F) and `READ(12)` 0xA8. Every other packet, `MODE SENSE(6)` included, is ILLEGAL
//!   REQUEST / invalid command operation code;
//! * the medium is one data track of 2048-byte blocks, four backend sectors each; a trailing part of a block is not
//!   visible, and an image smaller than one block is "no medium". No unit attention is ever reported, after a reset or a
//!   load (a real drive reports one).
//!
//! The backend is only read. Work per port access is at most one block (2048 bytes) from the backend, whatever length the
//! guest asked for.

use crate::ata::{
    CTL_NIEN, CTL_SRST, ER_ABRT, REG_ALT_STATUS, REG_COUNT, REG_DATA, REG_DRIVE, REG_ERROR,
    REG_LBA_HIGH, REG_LBA_LOW, REG_LBA_MID, REG_STATUS, ST_BSY, ST_DRDY, ST_DRQ, ST_DSC, ST_ERR,
};
use crate::blk::{BlockBackend, SECTOR};

/// `PACKET`.
pub const CMD_PACKET: u8 = 0xA0;
/// `IDENTIFY PACKET DEVICE`.
pub const CMD_IDENTIFY_PACKET: u8 = 0xA1;
/// `DEVICE RESET`.
pub const CMD_DEVICE_RESET: u8 = 0x08;
/// Size of a logical block of the medium.
pub const BLOCK: usize = 2048;
/// Length of a command packet.
pub const PACKET_LEN: usize = 12;

/// Sense key NOT READY.
pub const SK_NOT_READY: u8 = 0x02;
/// Sense key MEDIUM ERROR.
pub const SK_MEDIUM_ERROR: u8 = 0x03;
/// Sense key ILLEGAL REQUEST.
pub const SK_ILLEGAL_REQUEST: u8 = 0x05;
/// Additional sense code: invalid command operation code.
pub const ASC_INVALID_OPCODE: u8 = 0x20;
/// Additional sense code: logical block address out of range.
pub const ASC_LBA_OUT_OF_RANGE: u8 = 0x21;
/// Additional sense code: invalid field in the command packet.
pub const ASC_INVALID_FIELD: u8 = 0x24;
/// Additional sense code: medium not present.
pub const ASC_NO_MEDIUM: u8 = 0x3A;
/// Additional sense code: unrecovered read error.
pub const ASC_READ_ERROR: u8 = 0x11;
/// Additional sense code: medium removal prevented (with qualifier 2).
pub const ASC_REMOVAL_PREVENTED: u8 = 0x53;

const PER_BLOCK: u64 = (BLOCK / SECTOR) as u64;
/// Interrupt reason: command or data (`CoD`).
const IR_COD: u8 = 0x01;
/// Interrupt reason: to the host.
const IR_IO: u8 = 0x02;

/// Counters for tests and for the caller; all saturate.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct AtapiStats {
    /// ATA commands taken (executed or aborted).
    pub commands: u64,
    /// Commands written during a transfer or while `SRST` was held, and therefore ignored.
    pub ignored_commands: u64,
    /// Command packets executed.
    pub packets: u64,
    /// Commands and packets that ended in `ERR`.
    pub errors: u64,
    /// Blocks fetched from the backend.
    pub blocks_read: u64,
    /// Data-port words moved while `DRQ` was set.
    pub data_words: u64,
    /// Data-port accesses with no `DRQ` or in the wrong direction.
    pub stray_data: u64,
    /// Task-file writes ignored because a transfer was active or `SRST` was held.
    pub ignored_writes: u64,
    /// Resets completed (`SRST` released or `DEVICE RESET`).
    pub resets: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    Idle,
    /// Collecting the packet, `pos` bytes so far.
    Packet {
        pos: usize,
    },
    /// `IDENTIFY PACKET DEVICE` data.
    Identify,
    /// A packet's reply.
    DataIn,
}

/// The reply being sent.
#[derive(Debug, Clone, Copy, Default)]
struct Transfer {
    /// Bytes of the reply.
    total: u64,
    /// Bytes taken by the guest.
    done: u64,
    /// Where the current burst ends.
    burst_end: u64,
    /// For a read, the block the reply starts at; `None` when the reply is in the buffer.
    first_block: Option<u64>,
    /// The byte count limit of the packet command.
    limit: u16,
}

/// An ATAPI CD-ROM over `B`. See the module documentation.
#[derive(Debug)]
#[allow(clippy::struct_excessive_bools)] // independent latches of the hardware
pub struct AtapiCdrom<B> {
    backend: B,
    serial: String,
    model: String,
    features: u8,
    /// Sector count (interrupt reason), LBA low, mid, high.
    count: u8,
    low: u8,
    mid: u8,
    high: u8,
    drive: u8,
    control: u8,
    error: u8,
    err: bool,
    ready: bool,
    intrq: bool,
    srst: bool,
    phase: Phase,
    xfer: Transfer,
    packet: [u8; PACKET_LEN],
    buf: [u8; BLOCK],
    /// Sense key, additional sense code and qualifier.
    sense: (u8, u8, u8),
    prevent: bool,
    tray_open: bool,
    stats: AtapiStats,
}

impl<B: BlockBackend> AtapiCdrom<B> {
    /// A drive holding the image of `backend`, with a fixed serial number and model string.
    pub fn new(backend: B) -> Self {
        let mut d = Self {
            backend,
            serial: "HVMKITCD01".into(),
            model: "hvmkit ATAPI CD-ROM".into(),
            features: 0,
            count: 0,
            low: 0,
            mid: 0,
            high: 0,
            drive: 0xA0,
            control: 0,
            error: 0,
            err: false,
            ready: false,
            intrq: false,
            srst: false,
            phase: Phase::Idle,
            xfer: Transfer::default(),
            packet: [0; PACKET_LEN],
            buf: [0; BLOCK],
            sense: (0, 0, 0),
            prevent: false,
            tray_open: false,
            stats: AtapiStats::default(),
        };
        d.reset_device();
        d
    }

    /// The backend.
    pub fn backend(&self) -> &B {
        &self.backend
    }

    /// The counters.
    pub fn stats(&self) -> AtapiStats {
        self.stats
    }

    /// Whether the interrupt line is asserted: an interrupt is pending and `nIEN` is clear.
    pub fn irq_pending(&self) -> bool {
        self.intrq && self.control & CTL_NIEN == 0
    }

    /// Whether `DRQ` is set.
    pub fn transfer_active(&self) -> bool {
        self.phase != Phase::Idle
    }

    /// Whether the guest ejected the medium.
    pub fn tray_open(&self) -> bool {
        self.tray_open
    }

    /// Whether the guest prevents removal of the medium.
    pub fn removal_prevented(&self) -> bool {
        self.prevent
    }

    /// The blocks of the medium (at most the 32-bit address space of the packets).
    pub fn blocks(&self) -> u64 {
        (self.backend.len_sectors() / PER_BLOCK).min(u64::from(u32::MAX))
    }

    /// The state a reset leaves (the tray stays where it was).
    fn reset_device(&mut self) {
        self.features = 0;
        self.signature();
        self.error = 0x01;
        self.err = false;
        self.ready = false;
        self.intrq = false;
        self.phase = Phase::Idle;
        self.sense = (0, 0, 0);
        self.prevent = false;
    }

    fn signature(&mut self) {
        self.count = 1;
        self.low = 1;
        self.mid = 0x14;
        self.high = 0xEB;
    }

    fn status_value(&self) -> u8 {
        if self.srst {
            return ST_BSY;
        }
        let mut s = if self.ready { ST_DRDY | ST_DSC } else { 0 };
        if self.phase != Phase::Idle {
            s |= ST_DRQ;
        }
        if self.err {
            s |= ST_ERR;
        }
        s
    }

    /// Read `size` bytes (1, 2 or 4) from `port`, with the access rules of [`AtaDisk::port_read`](crate::AtaDisk::port_read).
    pub fn port_read(&mut self, port: u16, size: u8) -> u32 {
        if port == REG_DATA {
            let lo = u32::from(self.read_data());
            return match size {
                4 => lo | u32::from(self.read_data()) << 16,
                1 => lo & 0xFF,
                _ => lo,
            };
        }
        u32::from(match port {
            REG_ERROR..=REG_STATUS | REG_ALT_STATUS => self.read_reg(port),
            _ => 0xFF,
        })
    }

    /// Write the low `size` bytes of `value` to `port`. An unknown port drops the write.
    pub fn port_write(&mut self, port: u16, size: u8, value: u32) {
        if port == REG_DATA {
            self.write_data((value & 0xFFFF) as u16);
            if size == 4 {
                self.write_data((value >> 16) as u16);
            }
            return;
        }
        if matches!(port, REG_ERROR..=REG_STATUS | REG_ALT_STATUS) {
            self.write_reg(port, (value & 0xFF) as u8);
        }
    }

    /// Read a register other than the data port. `HOB` reads are not modelled for this device (the registers have no
    /// previous value), so they read the current value.
    pub fn read_reg(&mut self, port: u16) -> u8 {
        match port {
            REG_STATUS => {
                self.intrq = false;
                self.status_value()
            }
            REG_ALT_STATUS => self.status_value(),
            REG_ERROR => self.error,
            REG_COUNT => self.count,
            REG_LBA_LOW => self.low,
            REG_LBA_MID => self.mid,
            REG_LBA_HIGH => self.high,
            REG_DRIVE => self.drive | 0xA0,
            _ => 0xFF,
        }
    }

    /// Write a register other than the data port.
    pub fn write_reg(&mut self, port: u16, v: u8) {
        match port {
            REG_ALT_STATUS => self.write_control(v),
            REG_DRIVE => self.drive = v,
            REG_STATUS => self.command(v),
            REG_ERROR | REG_COUNT | REG_LBA_LOW | REG_LBA_MID | REG_LBA_HIGH => {
                if self.srst || self.phase != Phase::Idle {
                    self.stats.ignored_writes = self.stats.ignored_writes.saturating_add(1);
                    return;
                }
                match port {
                    REG_ERROR => self.features = v,
                    REG_COUNT => self.count = v,
                    REG_LBA_LOW => self.low = v,
                    REG_LBA_MID => self.mid = v,
                    _ => self.high = v,
                }
            }
            _ => {}
        }
    }

    fn write_control(&mut self, v: u8) {
        let was = self.srst;
        let now = v & CTL_SRST != 0;
        self.control = v;
        if now && !was {
            self.srst = true;
            self.phase = Phase::Idle;
            self.err = false;
            self.intrq = false;
        } else if !now && was {
            self.srst = false;
            self.drive = 0xA0;
            self.reset_device();
            self.stats.resets = self.stats.resets.saturating_add(1);
        }
    }

    fn command(&mut self, cmd: u8) {
        if !self.srst && cmd == CMD_DEVICE_RESET {
            self.stats.commands = self.stats.commands.saturating_add(1);
            self.stats.resets = self.stats.resets.saturating_add(1);
            self.reset_device();
            return;
        }
        if self.srst || self.phase != Phase::Idle {
            self.stats.ignored_commands = self.stats.ignored_commands.saturating_add(1);
            return;
        }
        self.stats.commands = self.stats.commands.saturating_add(1);
        self.err = false;
        self.error = 0;
        self.ready = true;
        match cmd {
            CMD_PACKET => {
                if self.features & 0x03 != 0 {
                    self.abort();
                    return;
                }
                self.xfer = Transfer {
                    limit: u16::from_le_bytes([self.mid, self.high]),
                    ..Transfer::default()
                };
                self.count = IR_COD;
                self.phase = Phase::Packet { pos: 0 };
            }
            CMD_IDENTIFY_PACKET => {
                self.fill_identify();
                self.xfer = Transfer {
                    total: SECTOR as u64,
                    burst_end: SECTOR as u64,
                    ..Transfer::default()
                };
                self.phase = Phase::Identify;
                self.intrq = true;
            }
            crate::ata::CMD_SET_FEATURES => self.intrq = true,
            crate::ata::CMD_DIAGNOSTIC => {
                self.signature();
                self.error = 0x01;
                self.intrq = true;
            }
            crate::ata::CMD_IDENTIFY => {
                self.signature();
                self.abort();
            }
            _ => self.abort(),
        }
    }

    /// An ATA-level abort: the sense is not touched.
    fn abort(&mut self) {
        self.phase = Phase::Idle;
        self.error = ER_ABRT;
        self.err = true;
        self.intrq = true;
        self.stats.errors = self.stats.errors.saturating_add(1);
    }

    /// Ends a packet with CHECK CONDITION.
    fn check(&mut self, key: u8, asc: u8, ascq: u8) {
        self.sense = (key, asc, ascq);
        self.phase = Phase::Idle;
        let abrt = if key == SK_ILLEGAL_REQUEST {
            ER_ABRT
        } else {
            0
        };
        self.error = (key << 4) | abrt;
        self.err = true;
        self.count = IR_COD | IR_IO;
        self.intrq = true;
        self.stats.errors = self.stats.errors.saturating_add(1);
    }

    fn illegal(&mut self, asc: u8) {
        self.check(SK_ILLEGAL_REQUEST, asc, 0);
    }

    /// Ends a packet successfully.
    fn complete(&mut self) {
        self.phase = Phase::Idle;
        self.count = IR_COD | IR_IO;
        self.intrq = true;
    }

    /// Sends the first `len` bytes of the buffer, cut to the allocation length `alloc` of the packet.
    fn reply(&mut self, len: usize, alloc: usize) {
        self.xfer.total = len.min(alloc) as u64;
        self.xfer.first_block = None;
        self.begin_data();
    }

    fn begin_data(&mut self) {
        if self.xfer.total == 0 {
            self.complete();
            return;
        }
        self.xfer.done = 0;
        self.xfer.burst_end = 0;
        if self.xfer.first_block.is_some() && !self.load_block() {
            return;
        }
        self.next_burst();
    }

    /// Announces the next burst of the reply.
    fn next_burst(&mut self) {
        let limit = match self.xfer.limit {
            0xFFFF => 0xFFFE,
            l => u64::from(l),
        };
        let left = self.xfer.total - self.xfer.done;
        let n = if left <= limit { left } else { limit & !1 };
        if n == 0 {
            self.illegal(ASC_INVALID_FIELD);
            return;
        }
        self.xfer.burst_end = self.xfer.done + n;
        // n is at most the 16-bit limit
        let [mid, high] = u16::try_from(n).unwrap_or(0xFFFE).to_le_bytes();
        self.mid = mid;
        self.high = high;
        self.count = IR_IO;
        self.phase = Phase::DataIn;
        self.intrq = true;
    }

    /// Fetches the block that holds byte `done` of a read; on failure the command ends and `false` is returned.
    fn load_block(&mut self) -> bool {
        let Some(first) = self.xfer.first_block else {
            return true;
        };
        let block = first + self.xfer.done / BLOCK as u64;
        self.stats.blocks_read = self.stats.blocks_read.saturating_add(1);
        if self.backend.read(block * PER_BLOCK, &mut self.buf).is_err() {
            self.check(SK_MEDIUM_ERROR, ASC_READ_ERROR, 0);
            return false;
        }
        true
    }

    /// Read the data port. Without `DRQ` for a read it reads zero.
    pub fn read_data(&mut self) -> u16 {
        if self.srst || !matches!(self.phase, Phase::Identify | Phase::DataIn) {
            self.stats.stray_data = self.stats.stray_data.saturating_add(1);
            return 0;
        }
        self.stats.data_words = self.stats.data_words.saturating_add(1);
        // `done` is even: every burst but the last is, so a word never straddles two blocks
        let at = usize::try_from(self.xfer.done % BLOCK as u64).unwrap_or(0);
        let lo = self.buf[at];
        let hi = if self.xfer.done + 1 < self.xfer.total {
            self.buf[at + 1]
        } else {
            0
        };
        self.xfer.done = (self.xfer.done + 2).min(self.xfer.total);
        let done = self.xfer.done;
        if done == self.xfer.total {
            if self.phase == Phase::Identify {
                self.phase = Phase::Idle;
            } else {
                self.complete();
            }
        } else if (done % BLOCK as u64 != 0 || self.load_block()) && done >= self.xfer.burst_end {
            self.next_burst();
        }
        u16::from_le_bytes([lo, hi])
    }

    /// Write the data port: the command packet. In any other state the word is dropped.
    pub fn write_data(&mut self, w: u16) {
        let Phase::Packet { pos } = self.phase else {
            self.stats.stray_data = self.stats.stray_data.saturating_add(1);
            return;
        };
        if self.srst {
            return;
        }
        self.stats.data_words = self.stats.data_words.saturating_add(1);
        self.packet[pos..pos + 2].copy_from_slice(&w.to_le_bytes());
        if pos + 2 < PACKET_LEN {
            self.phase = Phase::Packet { pos: pos + 2 };
        } else {
            self.phase = Phase::Idle;
            self.execute();
        }
    }

    fn medium_present(&self) -> bool {
        !self.tray_open && self.blocks() != 0
    }

    fn execute(&mut self) {
        self.stats.packets = self.stats.packets.saturating_add(1);
        let p = self.packet;
        let op = p[0];
        if op != 0x03 {
            self.sense = (0, 0, 0);
        }
        // the packets that need a medium
        if matches!(op, 0x00 | 0x25 | 0x28 | 0x43 | 0xA8) && !self.medium_present() {
            self.check(SK_NOT_READY, ASC_NO_MEDIUM, 0);
            return;
        }
        match op {
            0x00 => self.complete(),
            0x03 => self.request_sense(usize::from(p[4])),
            0x12 => self.inquiry(),
            0x1B => self.start_stop(p[4]),
            0x1E => {
                self.prevent = p[4] & 0x01 != 0;
                self.complete();
            }
            0x25 => self.read_capacity(),
            0x28 => {
                let len = u16::from_be_bytes([p[7], p[8]]);
                self.read_blocks(u32::from_be_bytes([p[2], p[3], p[4], p[5]]), u32::from(len));
            }
            0xA8 => self.read_blocks(
                u32::from_be_bytes([p[2], p[3], p[4], p[5]]),
                u32::from_be_bytes([p[6], p[7], p[8], p[9]]),
            ),
            0x43 => self.read_toc(),
            0x5A => self.mode_sense(),
            _ => self.illegal(ASC_INVALID_OPCODE),
        }
    }

    fn read_blocks(&mut self, lba: u32, len: u32) {
        if u64::from(lba) + u64::from(len) > self.blocks() {
            self.illegal(ASC_LBA_OUT_OF_RANGE);
            return;
        }
        self.xfer.total = u64::from(len) * BLOCK as u64;
        self.xfer.first_block = Some(u64::from(lba));
        self.begin_data();
    }

    fn request_sense(&mut self, alloc: usize) {
        let (key, asc, ascq) = self.sense;
        self.sense = (0, 0, 0);
        self.buf[..18].fill(0);
        self.buf[0] = 0x70;
        self.buf[2] = key;
        self.buf[7] = 10;
        self.buf[12] = asc;
        self.buf[13] = ascq;
        self.reply(18, alloc);
    }

    fn inquiry(&mut self) {
        if self.packet[1] & 0x01 != 0 || self.packet[2] != 0 {
            self.illegal(ASC_INVALID_FIELD); // no vital product data pages
            return;
        }
        let alloc = usize::from(self.packet[4]);
        self.buf[..36].fill(b' ');
        self.buf[..8].copy_from_slice(&[0x05, 0x80, 0x00, 0x21, 31, 0, 0, 0]);
        self.buf[8..14].copy_from_slice(b"HVMKIT");
        self.buf[16..28].copy_from_slice(b"ATAPI CD-ROM");
        self.buf[32..35].copy_from_slice(b"0.1");
        self.reply(36, alloc);
    }

    fn start_stop(&mut self, v: u8) {
        if v & 0x02 != 0 {
            let start = v & 0x01 != 0;
            if !start && self.prevent {
                self.check(SK_ILLEGAL_REQUEST, ASC_REMOVAL_PREVENTED, 0x02);
                return;
            }
            self.tray_open = !start;
        }
        self.complete();
    }

    fn read_capacity(&mut self) {
        // the medium is present, so there is at least one block, and `blocks` is at most u32::MAX
        let last = u32::try_from(self.blocks() - 1).unwrap_or(u32::MAX);
        self.buf[..4].copy_from_slice(&last.to_be_bytes());
        self.buf[4..8].copy_from_slice(&u32::try_from(BLOCK).unwrap_or(u32::MAX).to_be_bytes());
        self.reply(8, 8);
    }

    fn read_toc(&mut self) {
        let p = self.packet;
        let msf = p[1] & 0x02 != 0;
        let format = if p[2] & 0x0F != 0 {
            p[2] & 0x0F
        } else {
            p[9] >> 6
        };
        let start = p[6];
        let alloc = usize::from(u16::from_be_bytes([p[7], p[8]]));
        let end = u32::try_from(self.blocks()).unwrap_or(u32::MAX);
        let mut at = 4;
        self.buf[..32].fill(0);
        match format {
            0 => {
                if start > 1 && start != 0xAA {
                    self.illegal(ASC_INVALID_FIELD);
                    return;
                }
                if start <= 1 {
                    self.descriptor(at, 1, 0, msf);
                    at += 8;
                }
                self.descriptor(at, 0xAA, end, msf);
                at += 8;
            }
            1 => {
                // one session, which starts with track 1
                self.descriptor(at, 1, 0, msf);
                at += 8;
            }
            _ => {
                self.illegal(ASC_INVALID_FIELD);
                return;
            }
        }
        // at most 20
        self.buf[1] = u8::try_from(at - 2).unwrap_or(u8::MAX);
        self.buf[2] = 1;
        self.buf[3] = 1;
        self.reply(at, alloc);
    }

    fn descriptor(&mut self, at: usize, track: u8, lba: u32, msf: bool) {
        self.buf[at + 1] = 0x14; // ADR 1, a data track
        self.buf[at + 2] = track;
        let address = if msf { to_msf(lba) } else { lba.to_be_bytes() };
        self.buf[at + 4..at + 8].copy_from_slice(&address);
    }

    fn mode_sense(&mut self) {
        let page = self.packet[2] & 0x3F;
        let alloc = usize::from(u16::from_be_bytes([self.packet[7], self.packet[8]]));
        if !matches!(page, 0x01 | 0x2A | 0x3F) {
            self.illegal(ASC_INVALID_FIELD);
            return;
        }
        self.buf[..64].fill(0);
        self.buf[2] = if self.medium_present() { 0x01 } else { 0x70 };
        let mut at = 8;
        if page != 0x2A {
            // read error recovery: 5 retries
            self.buf[at..at + 4].copy_from_slice(&[0x01, 0x06, 0x00, 0x05]);
            at += 8;
        }
        if page != 0x01 {
            // capabilities: a tray that ejects and locks; 706 KB/s (4x) maximum and current
            self.buf[at] = 0x2A;
            self.buf[at + 1] = 0x12;
            self.buf[at + 6] = 0x29;
            self.buf[at + 8..at + 10].copy_from_slice(&706u16.to_be_bytes());
            self.buf[at + 12..at + 14].copy_from_slice(&128u16.to_be_bytes());
            self.buf[at + 14..at + 16].copy_from_slice(&706u16.to_be_bytes());
            at += 20;
        }
        // at most 36
        self.buf[1] = u8::try_from(at - 2).unwrap_or(u8::MAX);
        self.reply(at, alloc);
    }

    fn fill_identify(&mut self) {
        let mut w = [0u16; SECTOR / 2];
        w[0] = 0x8580;
        put_string(&mut w[10..20], &self.serial);
        put_string(&mut w[23..27], "0.1");
        put_string(&mut w[27..47], &self.model);
        w[49] = 0x0200; // LBA, no DMA
        for (i, x) in w.iter().enumerate() {
            self.buf[i * 2..i * 2 + 2].copy_from_slice(&x.to_le_bytes());
        }
    }
}

/// An ATA string: two characters per word, first character in the high byte, padded with spaces.
fn put_string(words: &mut [u16], s: &str) {
    let bytes = s.as_bytes();
    for (i, w) in words.iter_mut().enumerate() {
        let at = |j: usize| bytes.get(j).copied().filter(u8::is_ascii).unwrap_or(b' ');
        *w = u16::from(at(i * 2)) << 8 | u16::from(at(i * 2 + 1));
    }
}

/// `lba` as a reserved byte, minutes, seconds and frames (75 a second, 150 frames of lead-in); saturates at 255 minutes.
fn to_msf(lba: u32) -> [u8; 4] {
    let f = u64::from(lba) + 150;
    let m = f / (75 * 60);
    if m > 255 {
        return [0, 255, 59, 74];
    }
    let byte = |v: u64| u8::try_from(v).unwrap_or(u8::MAX);
    [0, byte(m), byte(f / 75 % 60), byte(f % 75)]
}
