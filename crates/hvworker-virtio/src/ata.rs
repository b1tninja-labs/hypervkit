//! An ATA PIO disk on the legacy IDE primary channel (ports 0x1F0 to 0x1F7 and 0x3F6) over a [`BlockBackend`],
//! as a pure state machine: no I/O, no clock, no interrupt delivery. A caller routes port accesses to
//! [`AtaDisk::port_read`] and [`AtaDisk::port_write`] and reads [`AtaDisk::irq_pending`] to learn whether IRQ 14
//! should be asserted.
//!
//! **Every register, bit and command fact in this file is unconfirmed (from memory).** The `primarysource`
//! catalogue serves no ATA/ATAPI collection (`primarysource_collections`, 2026-12-19), so nothing below carries a
//! reference; the model matches its own reading of the commands, and only a real driver can check it.
//!
//! What is modelled (all unconfirmed, from memory):
//!
//! * the task file: error/features 0x1F1, sector count 0x1F2, LBA low/mid/high 0x1F3 to 0x1F5, drive/head 0x1F6
//!   (bit 6 LBA, bit 4 device, bits 3..0 LBA 27..24), status/command 0x1F7, alternate status and device control
//!   0x3F6 (bit 1 `nIEN`, bit 2 `SRST`, bit 7 `HOB`);
//! * status bits `BSY` 0x80, `DRDY` 0x40, `DSC` 0x10, `DRQ` 0x08, `ERR` 0x01; error bits `UNC` 0x40, `IDNF` 0x10,
//!   `ABRT` 0x04;
//! * commands `IDENTIFY DEVICE` 0xEC, `READ SECTORS` 0x20, `READ SECTORS EXT` 0x24, `WRITE SECTORS` 0x30,
//!   `WRITE SECTORS EXT` 0x34, `READ MULTIPLE` 0xC4, `WRITE MULTIPLE` 0xC5, `SET MULTIPLE MODE` 0xC6,
//!   `INITIALIZE DEVICE PARAMETERS` 0x91 and `SET FEATURES` 0xEF (accepted and ignored); every other command
//!   aborts with `ERR` and `ABRT`;
//! * multiple mode (unconfirmed, from memory/libata): `SET MULTIPLE MODE` takes the block size from the sector
//!   count register and accepts 1, 2, 4, 8 or 16 only (0 and every other value abort with `ABRT`, and the
//!   previous setting stays); `READ MULTIPLE` and `WRITE MULTIPLE` abort with `ABRT` until a size was set; the
//!   interrupt is raised once per block of that many sectors (the last block of a command may be shorter)
//!   instead of once per sector; the data port keeps `DRQ` across the sectors of a block. A reset (`SRST`
//!   released) clears the setting. `IDENTIFY` word 47 reports the maximum (0x8010: bit 15 set as libata checks
//!   it, 16 in the low byte) and word 59 the current setting (bit 8 valid, size in the low byte), all
//!   unconfirmed;
//! * 28-bit addressing (sector count 0 means 256) and 48-bit addressing (the 16-bit registers are written twice,
//!   previous value kept; sector count 0 means 65 536; `HOB` selects the previous values on read);
//! * CHS addressing (drive/head bit 6 clear; unconfirmed, from memory/libata): sector number in the LBA low
//!   register (1 based), cylinder in LBA mid (low) and LBA high (high), head in drive/head bits 3..0. The
//!   translation is `lba = (cylinder * heads + head) * sectors_per_track + (sector - 1)` over the *current*
//!   geometry ([`Geometry`]), which is the default one (the one IDENTIFY words 1, 3 and 6 report) until an
//!   `INITIALIZE DEVICE PARAMETERS` replaces it. A sector number of 0 or above the sectors per track, a head
//!   at or above the heads, a cylinder at or above the cylinders, or a transfer that would run past the
//!   cylinders or the end of the disk fails with `IDNF`; the 48-bit commands abort in CHS mode. A transfer
//!   that starts in range continues linearly (the next sector after the last one of a head is sector 1 of the
//!   next head), which is the same as the LBA sequence;
//! * `INITIALIZE DEVICE PARAMETERS` (unconfirmed, from memory/libata): heads = drive/head bits 3..0 plus 1,
//!   sectors per track = the sector count register (0 aborts with `ABRT`), cylinders = the disk's sectors
//!   divided by heads times sectors per track, at most 65 535. The values are recorded and reported in
//!   `IDENTIFY` words 54 to 58; bit 6 of the drive/head register is not examined;
//! * device 1 is absent: with it selected every register reads zero, the data port reads zero, commands are
//!   ignored and task-file writes (other than the drive/head and device control registers) are dropped; the
//!   state of device 0 is kept and resumes when device 0 is selected again;
//! * a command written while a transfer is in progress (`DRQ` set) or while `SRST` is held is ignored and
//!   counted; task-file writes during a transfer are ignored;
//! * transfers are one sector at a time: the backend is asked for 512 bytes when a sector is needed and the
//!   work of any one port access is at most one sector, whatever the sector count says. The model completes
//!   every step instantly, so `BSY` is only ever seen while `SRST` is held;
//! * an interrupt is raised (when `nIEN` is clear) when a sector of a read is ready, after the last sector of a
//!   write and after a command that ends in an error or has no data; the first sector of a write raises none.
//!   Reading the status register clears it; the alternate status register does not;
//! * a range that does not fit in the disk fails at once with `IDNF` (a real device might transfer the sectors
//!   that fit first).
//!
//! * the [`AtaCompat`] knob (unconfirmed, from memory): [`AtaCompat::Strict`], the default, aborts every command
//!   not listed above; [`AtaCompat::Legacy`] also completes `RECALIBRATE` 0x10, `EXECUTE DEVICE DIAGNOSTIC` 0x90
//!   (reset signature, error register 0x01), `SEEK` 0x70, `READ VERIFY` 0x40 and 0x41 (range check only),
//!   `FLUSH CACHE` 0xE7 (the backend is flushed), `IDLE` 0xE3, `IDLE IMMEDIATE` 0xE1, `STANDBY` 0xE2,
//!   `STANDBY IMMEDIATE` 0xE0 and `CHECK POWER MODE` 0xE5 (sector count 0xFF, active) as success with no data
//!   and an interrupt. `NOP` 0x00 still aborts in both modes: from memory the real command may abort too, and
//!   an abort is the safer answer when unsure. `READ VERIFY EXT` 0x42 and `FLUSH CACHE EXT` 0xEA are not
//!   answered in either mode;
//! * `IDENTIFY` word 255 carries the integrity signature 0xA5 in its low byte and a checksum in its high byte
//!   such that the 512 bytes sum to zero modulo 256 (unconfirmed, from memory), in both modes;
//!
//! The write policy is the backend's: when [`BlockBackend::read_only`] is true a write command aborts, and a
//! backend that refuses a write ends the command with `ERR` and `ABRT`.

use crate::blk::{BlockBackend, SECTOR};

/// Data register (read/write, 16-bit).
pub const REG_DATA: u16 = 0x1F0;
/// Error (read) and features (write).
pub const REG_ERROR: u16 = 0x1F1;
/// Sector count.
pub const REG_COUNT: u16 = 0x1F2;
/// LBA low.
pub const REG_LBA_LOW: u16 = 0x1F3;
/// LBA mid.
pub const REG_LBA_MID: u16 = 0x1F4;
/// LBA high.
pub const REG_LBA_HIGH: u16 = 0x1F5;
/// Drive/head select.
pub const REG_DRIVE: u16 = 0x1F6;
/// Status (read) and command (write).
pub const REG_STATUS: u16 = 0x1F7;
/// Alternate status (read) and device control (write).
pub const REG_ALT_STATUS: u16 = 0x3F6;

/// Status `BSY`.
pub const ST_BSY: u8 = 0x80;
/// Status `DRDY`.
pub const ST_DRDY: u8 = 0x40;
/// Status `DSC`.
pub const ST_DSC: u8 = 0x10;
/// Status `DRQ`.
pub const ST_DRQ: u8 = 0x08;
/// Status `ERR`.
pub const ST_ERR: u8 = 0x01;
/// Error `UNC`: the backend could not read.
pub const ER_UNC: u8 = 0x40;
/// Error `IDNF`: the sector is not on the disk.
pub const ER_IDNF: u8 = 0x10;
/// Error `ABRT`: the command is refused.
pub const ER_ABRT: u8 = 0x04;

/// `IDENTIFY DEVICE`.
pub const CMD_IDENTIFY: u8 = 0xEC;
/// `READ SECTORS`.
pub const CMD_READ: u8 = 0x20;
/// `READ SECTORS EXT`.
pub const CMD_READ_EXT: u8 = 0x24;
/// `WRITE SECTORS`.
pub const CMD_WRITE: u8 = 0x30;
/// `WRITE SECTORS EXT`.
pub const CMD_WRITE_EXT: u8 = 0x34;
/// `SET FEATURES`.
pub const CMD_SET_FEATURES: u8 = 0xEF;
/// `READ MULTIPLE` (unconfirmed, from memory/libata).
pub const CMD_READ_MULTIPLE: u8 = 0xC4;
/// `WRITE MULTIPLE` (unconfirmed, from memory/libata).
pub const CMD_WRITE_MULTIPLE: u8 = 0xC5;
/// `SET MULTIPLE MODE` (unconfirmed, from memory/libata).
pub const CMD_SET_MULTIPLE: u8 = 0xC6;
/// `INITIALIZE DEVICE PARAMETERS` (unconfirmed, from memory/libata).
pub const CMD_INIT_PARAMS: u8 = 0x91;
/// `RECALIBRATE` (unconfirmed, from memory; answered in [`AtaCompat::Legacy`] only).
pub const CMD_RECALIBRATE: u8 = 0x10;
/// `EXECUTE DEVICE DIAGNOSTIC` (unconfirmed, from memory; [`AtaCompat::Legacy`] only).
pub const CMD_DIAGNOSTIC: u8 = 0x90;
/// `SEEK` (unconfirmed, from memory; [`AtaCompat::Legacy`] only).
pub const CMD_SEEK: u8 = 0x70;
/// `READ VERIFY SECTORS` (unconfirmed, from memory; [`AtaCompat::Legacy`] only).
pub const CMD_READ_VERIFY: u8 = 0x40;
/// `READ VERIFY SECTORS` without retries (unconfirmed, from memory; [`AtaCompat::Legacy`] only).
pub const CMD_READ_VERIFY_NORETRY: u8 = 0x41;
/// `FLUSH CACHE` (unconfirmed, from memory; [`AtaCompat::Legacy`] only).
pub const CMD_FLUSH_CACHE: u8 = 0xE7;
/// `IDLE IMMEDIATE` (unconfirmed, from memory; [`AtaCompat::Legacy`] only).
pub const CMD_IDLE_IMMEDIATE: u8 = 0xE1;
/// `IDLE` (unconfirmed, from memory; [`AtaCompat::Legacy`] only).
pub const CMD_IDLE: u8 = 0xE3;
/// `STANDBY IMMEDIATE` (unconfirmed, from memory; [`AtaCompat::Legacy`] only).
pub const CMD_STANDBY_IMMEDIATE: u8 = 0xE0;
/// `STANDBY` (unconfirmed, from memory; [`AtaCompat::Legacy`] only).
pub const CMD_STANDBY: u8 = 0xE2;
/// `CHECK POWER MODE` (unconfirmed, from memory; [`AtaCompat::Legacy`] only).
pub const CMD_CHECK_POWER_MODE: u8 = 0xE5;
/// The largest multiple-mode block size the model accepts, in sectors (unconfirmed: the model's own bound).
pub const MAX_MULTIPLE: u8 = 16;

/// Device control `nIEN`.
pub const CTL_NIEN: u8 = 0x02;
/// Device control `SRST`.
pub const CTL_SRST: u8 = 0x04;
/// Device control `HOB`.
pub const CTL_HOB: u8 = 0x80;

const WORDS: usize = SECTOR / 2;
/// The default translation: the cylinders, heads and sectors per track of `IDENTIFY` words 1, 3 and 6
/// (unconfirmed: the usual values for a large disk).
pub const DEFAULT_GEOMETRY: Geometry = Geometry {
    cylinders: 16_383,
    heads: 16,
    sectors: 63,
};

/// A CHS translation (unconfirmed, from memory/libata). Every field is at least 1 for a geometry the disk
/// itself builds, except `cylinders`, which is 0 for a disk smaller than one cylinder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Geometry {
    /// Number of cylinders.
    pub cylinders: u32,
    /// Number of heads (1 to 16 for the drive/head register).
    pub heads: u32,
    /// Sectors per track (1 to 255 for the sector count register).
    pub sectors: u32,
}

impl Geometry {
    /// The number of sectors the geometry spans.
    pub fn total(&self) -> u64 {
        u64::from(self.cylinders) * u64::from(self.heads) * u64::from(self.sectors)
    }

    /// The LBA of cylinder `c`, head `h`, sector `s` (1 based), or `None` when any is out of range.
    pub fn to_lba(&self, c: u32, h: u32, s: u32) -> Option<u64> {
        if c >= self.cylinders || h >= self.heads || s == 0 || s > self.sectors {
            return None;
        }
        Some(
            (u64::from(c) * u64::from(self.heads) + u64::from(h)) * u64::from(self.sectors)
                + u64::from(s - 1),
        )
    }

    /// The `(cylinder, head, sector)` of `lba`, or `None` when it is past the geometry.
    pub fn from_lba(&self, lba: u64) -> Option<(u32, u32, u32)> {
        if self.sectors == 0 || self.heads == 0 || lba >= self.total() {
            return None;
        }
        let spt = u64::from(self.sectors);
        let heads = u64::from(self.heads);
        let s = u32::try_from(lba % spt).ok()? + 1;
        let track = lba / spt;
        let h = u32::try_from(track % heads).ok()?;
        let c = u32::try_from(track / heads).ok()?;
        Some((c, h, s))
    }
}

/// The most sectors one command can ask for (`READ SECTORS EXT` with a count of 0).
pub const MAX_SECTORS_PER_COMMAND: u32 = 65_536;
/// The largest capacity the 28-bit commands can address, in sectors.
const LBA28_LIMIT: u64 = 1 << 28;

/// How many commands beyond the core set the disk answers (unconfirmed, from memory).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum AtaCompat {
    /// Every command outside the core set aborts with `ABRT`. The default.
    #[default]
    Strict,
    /// An older driver's probe commands (see the module documentation) complete with no data and an interrupt.
    Legacy,
}

/// Counters for tests and for the caller; all saturate.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct AtaStats {
    /// Commands accepted (executed or aborted, not ignored).
    pub commands: u64,
    /// Commands written while a transfer was active or `SRST` was held and therefore ignored.
    pub ignored_commands: u64,
    /// Commands that ended in `ERR`.
    pub errors: u64,
    /// Sectors fetched from the backend.
    pub sectors_read: u64,
    /// Sectors stored to the backend.
    pub sectors_written: u64,
    /// Data-port words moved while `DRQ` was set.
    pub data_words: u64,
    /// Data-port accesses with no `DRQ` (refused).
    pub stray_data: u64,
    /// Task-file writes ignored because a transfer was active or `SRST` was held.
    pub ignored_writes: u64,
    /// Resets completed (the `SRST` bit going from set to clear).
    pub resets: u64,
    /// `READ MULTIPLE` commands accepted and started.
    pub read_multiple: u64,
    /// `WRITE MULTIPLE` commands accepted and started.
    pub write_multiple: u64,
    /// `READ MULTIPLE` and `WRITE MULTIPLE` refused with `ABRT` because no block size was set.
    pub multiple_unset: u64,
    /// `SET MULTIPLE MODE` commands that set a size.
    pub set_multiple: u64,
    /// `SET MULTIPLE MODE` commands refused (a size of 0, not a power of two, or above [`MAX_MULTIPLE`]).
    pub set_multiple_refused: u64,
    /// `INITIALIZE DEVICE PARAMETERS` commands accepted and recorded.
    pub init_params: u64,
    /// `INITIALIZE DEVICE PARAMETERS` commands refused (sectors per track 0).
    pub init_params_refused: u64,
    /// Read and write commands that used CHS addressing and were translated.
    pub chs_commands: u64,
    /// CHS commands that failed with `IDNF` (a coordinate or the transfer out of range).
    pub chs_out_of_range: u64,
    /// 48-bit commands refused with `ABRT` because the drive/head register selected CHS.
    pub chs_ext_refused: u64,
    /// Interrupts raised for a block of a multiple-mode transfer (counted once per block).
    pub multiple_blocks: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Xfer {
    Idle,
    /// `IDENTIFY DEVICE` data in the buffer; the command has one sector.
    Identify,
    /// The buffer holds a sector for the guest; `next` is the sector after it, `left` how many follow it.
    Read {
        next: u64,
        left: u32,
    },
    /// The buffer collects a sector from the guest for `lba`; `left` counts it and those after it.
    Write {
        lba: u64,
        left: u32,
    },
}

/// An ATA disk (device 0 of the primary channel) over `B`.
#[derive(Debug)]
pub struct AtaDisk<B> {
    backend: B,
    serial: String,
    model: String,
    /// `[count, low, mid, high][0 = current, 1 = previous]`.
    tf: [[u8; 2]; 4],
    features: u8,
    drive: u8,
    control: u8,
    error: u8,
    err: bool,
    intrq: bool,
    srst: bool,
    xfer: Xfer,
    buf: [u8; SECTOR],
    pos: usize,
    stats: AtaStats,
    /// The current CHS translation (`IDENTIFY` words 54 to 56).
    geometry: Geometry,
    /// The multiple-mode block size set by `SET MULTIPLE MODE`; 0 when unset.
    multiple: u8,
    /// The sectors per interrupt of the transfer in progress (1 for the single-sector commands).
    blk: u8,
    /// The sectors of the current block already moved.
    blk_pos: u8,
    compat: AtaCompat,
}

const SIGNATURE: [[u8; 2]; 4] = [[1, 0], [1, 0], [0, 0], [0, 0]];

impl<B: BlockBackend> AtaDisk<B> {
    /// A disk over `backend` with a fixed serial number and model string.
    pub fn new(backend: B) -> Self {
        Self::with_identity(backend, "HVWORKER0001", "hvworker ATA disk")
    }

    /// A disk with the given serial number (at most 20 characters) and model (at most 40); longer strings are cut.
    pub fn with_identity(backend: B, serial: &str, model: &str) -> Self {
        Self::with_identity_compat(backend, serial, model, AtaCompat::Strict)
    }

    /// A disk with the default identity and the given [`AtaCompat`] level.
    pub fn with_compat(backend: B, compat: AtaCompat) -> Self {
        Self::with_identity_compat(backend, "HVWORKER0001", "hvworker ATA disk", compat)
    }

    /// A disk with the given identity (see [`AtaDisk::with_identity`]) and [`AtaCompat`] level.
    pub fn with_identity_compat(backend: B, serial: &str, model: &str, compat: AtaCompat) -> Self {
        Self {
            compat,
            backend,
            serial: serial.chars().take(20).collect(),
            model: model.chars().take(40).collect(),
            tf: SIGNATURE,
            features: 0,
            drive: 0xA0,
            control: 0,
            error: 0x01,
            err: false,
            intrq: false,
            srst: false,
            xfer: Xfer::Idle,
            buf: [0; SECTOR],
            pos: 0,
            stats: AtaStats::default(),
            geometry: DEFAULT_GEOMETRY,
            multiple: 0,
            blk: 1,
            blk_pos: 0,
        }
    }

    /// The [`AtaCompat`] level chosen at construction.
    pub fn compat(&self) -> AtaCompat {
        self.compat
    }

    /// The backend.
    pub fn backend(&self) -> &B {
        &self.backend
    }

    /// The backend, mutably.
    pub fn backend_mut(&mut self) -> &mut B {
        &mut self.backend
    }

    /// The counters.
    pub fn stats(&self) -> AtaStats {
        self.stats
    }

    /// Whether the interrupt line is asserted: an interrupt is pending and `nIEN` is clear.
    pub fn irq_pending(&self) -> bool {
        self.intrq && self.control & CTL_NIEN == 0
    }

    /// The multiple-mode block size, 0 when none was set.
    pub fn multiple_sectors(&self) -> u8 {
        self.multiple
    }

    /// The current CHS translation.
    pub fn geometry(&self) -> Geometry {
        self.geometry
    }

    /// Whether a data transfer is in progress (`DRQ` set on device 0).
    pub fn transfer_active(&self) -> bool {
        self.xfer != Xfer::Idle
    }

    fn dev1(&self) -> bool {
        self.drive & 0x10 != 0
    }

    fn status_value(&self) -> u8 {
        if self.srst {
            return ST_BSY;
        }
        let mut s = ST_DRDY | ST_DSC;
        if self.xfer != Xfer::Idle {
            s |= ST_DRQ;
        }
        if self.err {
            s |= ST_ERR;
        }
        s
    }

    /// Read `size` bytes (1, 2 or 4) from `port`. A word access to the data port moves one word and a dword
    /// access two; byte access to the data port moves one word and returns its low byte. A register other than
    /// the data port is read as a byte whatever the size. An unknown port reads all ones.
    pub fn port_read(&mut self, port: u16, size: u8) -> u32 {
        if port == REG_DATA {
            let lo = u32::from(self.read_data());
            return match size {
                4 => lo | u32::from(self.read_data()) << 16,
                1 => lo & 0xFF,
                _ => lo,
            };
        }
        let v = match port {
            REG_ERROR..=REG_STATUS | REG_ALT_STATUS => self.read_reg(port),
            _ => 0xFF,
        };
        u32::from(v)
    }

    /// Write the low `size` bytes of `value` to `port`; see [`AtaDisk::port_read`] for the access rules. An
    /// unknown port drops the write.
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

    /// Read a register other than the data port.
    pub fn read_reg(&mut self, port: u16) -> u8 {
        if port == REG_ALT_STATUS || port == REG_STATUS {
            if self.dev1() && !self.srst {
                return 0;
            }
            let s = self.status_value();
            if port == REG_STATUS {
                self.intrq = false;
            }
            return s;
        }
        if self.dev1() {
            return 0;
        }
        let hob = usize::from(self.control & CTL_HOB != 0);
        match port {
            REG_ERROR => self.error,
            REG_COUNT => self.tf[0][hob],
            REG_LBA_LOW => self.tf[1][hob],
            REG_LBA_MID => self.tf[2][hob],
            REG_LBA_HIGH => self.tf[3][hob],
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
                if self.srst || self.xfer != Xfer::Idle {
                    self.stats.ignored_writes = self.stats.ignored_writes.saturating_add(1);
                    return;
                }
                if self.dev1() {
                    return; // device 1 is absent: its task file is not device 0's
                }
                if port == REG_ERROR {
                    self.features = v;
                } else {
                    let i = usize::from(port - REG_COUNT);
                    self.tf[i][1] = self.tf[i][0];
                    self.tf[i][0] = v;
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
            self.xfer = Xfer::Idle;
            self.err = false;
            self.intrq = false;
        } else if !now && was {
            self.srst = false;
            self.tf = SIGNATURE;
            self.features = 0;
            self.drive = 0xA0;
            self.error = 0x01;
            self.err = false;
            self.geometry = DEFAULT_GEOMETRY;
            self.multiple = 0;
            self.blk = 1;
            self.blk_pos = 0;
            self.stats.resets = self.stats.resets.saturating_add(1);
        }
    }

    fn fail(&mut self, error: u8) {
        self.xfer = Xfer::Idle;
        self.error = error;
        self.err = true;
        self.intrq = true;
        self.stats.errors = self.stats.errors.saturating_add(1);
    }

    fn command(&mut self, cmd: u8) {
        if self.dev1() && !self.srst {
            return; // device 1 is absent
        }
        if self.srst || self.xfer != Xfer::Idle {
            self.stats.ignored_commands = self.stats.ignored_commands.saturating_add(1);
            return;
        }
        self.stats.commands = self.stats.commands.saturating_add(1);
        self.err = false;
        self.error = 0;
        match cmd {
            CMD_IDENTIFY => {
                self.fill_identify();
                self.xfer = Xfer::Identify;
                self.pos = 0;
                self.intrq = true;
            }
            CMD_READ | CMD_READ_EXT => self.start_read(cmd == CMD_READ_EXT, 1),
            CMD_WRITE | CMD_WRITE_EXT => self.start_write(cmd == CMD_WRITE_EXT, 1),
            CMD_READ_MULTIPLE | CMD_WRITE_MULTIPLE => {
                if self.multiple == 0 {
                    self.stats.multiple_unset = self.stats.multiple_unset.saturating_add(1);
                    self.fail(ER_ABRT);
                } else if cmd == CMD_READ_MULTIPLE {
                    self.stats.read_multiple = self.stats.read_multiple.saturating_add(1);
                    self.start_read(false, self.multiple);
                } else {
                    self.stats.write_multiple = self.stats.write_multiple.saturating_add(1);
                    self.start_write(false, self.multiple);
                }
            }
            CMD_SET_MULTIPLE => {
                let n = self.tf[0][0];
                if n != 0 && n <= MAX_MULTIPLE && n.is_power_of_two() {
                    self.multiple = n;
                    self.stats.set_multiple = self.stats.set_multiple.saturating_add(1);
                    self.intrq = true;
                } else {
                    self.stats.set_multiple_refused =
                        self.stats.set_multiple_refused.saturating_add(1);
                    self.fail(ER_ABRT);
                }
            }
            CMD_INIT_PARAMS => {
                let spt = u32::from(self.tf[0][0]);
                if spt == 0 {
                    self.stats.init_params_refused =
                        self.stats.init_params_refused.saturating_add(1);
                    self.fail(ER_ABRT);
                } else {
                    let heads = u32::from(self.drive & 0x0F) + 1;
                    let cyl = (self.backend.len_sectors() / (u64::from(heads) * u64::from(spt)))
                        .min(65_535);
                    self.geometry = Geometry {
                        cylinders: cyl as u32,
                        heads,
                        sectors: spt,
                    };
                    self.stats.init_params = self.stats.init_params.saturating_add(1);
                    self.intrq = true;
                }
            }
            CMD_SET_FEATURES => self.intrq = true,
            _ if self.compat == AtaCompat::Legacy => self.legacy_command(cmd),
            _ => self.fail(ER_ABRT),
        }
    }

    /// The commands only [`AtaCompat::Legacy`] answers; anything else aborts as in `Strict`.
    fn legacy_command(&mut self, cmd: u8) {
        match cmd {
            CMD_RECALIBRATE
            | CMD_SEEK
            | CMD_IDLE
            | CMD_IDLE_IMMEDIATE
            | CMD_STANDBY
            | CMD_STANDBY_IMMEDIATE => self.intrq = true,
            CMD_DIAGNOSTIC => {
                // unconfirmed, from memory: the reset signature, and 0x01 (no error detected) in the error
                // register, which the generic command entry cleared
                self.tf = SIGNATURE;
                self.error = 0x01;
                self.intrq = true;
            }
            CMD_READ_VERIFY | CMD_READ_VERIFY_NORETRY => match self.range(false) {
                Ok(_) => self.intrq = true,
                Err(e) => self.fail(e),
            },
            CMD_FLUSH_CACHE => {
                if self.backend.flush().is_ok() {
                    self.intrq = true;
                } else {
                    self.fail(ER_ABRT);
                }
            }
            CMD_CHECK_POWER_MODE => {
                self.tf[0][1] = self.tf[0][0];
                self.tf[0][0] = 0xFF; // unconfirmed, from memory: active or idle
                self.intrq = true;
            }
            _ => self.fail(ER_ABRT),
        }
    }

    /// The start sector and sector count the task file describes, or the error the command ends with.
    fn range(&mut self, ext: bool) -> Result<(u64, u32), u8> {
        if self.drive & 0x40 == 0 {
            return self.range_chs(ext);
        }
        let r = |i: usize, h: usize| u64::from(self.tf[i][h]);
        let (lba, count) = if ext {
            let lba = r(1, 0)
                | r(2, 0) << 8
                | r(3, 0) << 16
                | r(1, 1) << 24
                | r(2, 1) << 32
                | r(3, 1) << 40;
            let c = u32::from(self.tf[0][0]) | u32::from(self.tf[0][1]) << 8;
            (lba, if c == 0 { MAX_SECTORS_PER_COMMAND } else { c })
        } else {
            let lba = r(1, 0) | r(2, 0) << 8 | r(3, 0) << 16 | u64::from(self.drive & 0x0F) << 24;
            let c = u32::from(self.tf[0][0]);
            (lba, if c == 0 { 256 } else { c })
        };
        let end = lba.checked_add(u64::from(count)).ok_or(ER_IDNF)?;
        if end > self.backend.len_sectors() {
            return Err(ER_IDNF);
        }
        Ok((lba, count))
    }

    /// [`AtaDisk::range`] for a CHS task file.
    fn range_chs(&mut self, ext: bool) -> Result<(u64, u32), u8> {
        if ext {
            self.stats.chs_ext_refused = self.stats.chs_ext_refused.saturating_add(1);
            return Err(ER_ABRT);
        }
        let g = self.geometry;
        let sector = u32::from(self.tf[1][0]);
        let cyl = u32::from(self.tf[2][0]) | u32::from(self.tf[3][0]) << 8;
        let head = u32::from(self.drive & 0x0F);
        let count = match self.tf[0][0] {
            0 => 256u32,
            c => u32::from(c),
        };
        let fits = g.to_lba(cyl, head, sector).and_then(|lba| {
            let end = lba.checked_add(u64::from(count))?;
            (end <= g.total() && end <= self.backend.len_sectors()).then_some(lba)
        });
        if let Some(lba) = fits {
            self.stats.chs_commands = self.stats.chs_commands.saturating_add(1);
            Ok((lba, count))
        } else {
            self.stats.chs_out_of_range = self.stats.chs_out_of_range.saturating_add(1);
            Err(ER_IDNF)
        }
    }

    fn start_read(&mut self, ext: bool, blk: u8) {
        match self.range(ext) {
            Err(e) => self.fail(e),
            Ok((lba, count)) => {
                self.blk = blk;
                self.blk_pos = 0;
                self.xfer = Xfer::Read {
                    next: lba,
                    left: count,
                };
                self.next_read_sector();
            }
        }
    }

    /// Fetch the sector `Read { next, left }` points at into the buffer, with `left` counting it.
    fn next_read_sector(&mut self) {
        let Xfer::Read { next, left } = self.xfer else {
            return;
        };
        self.stats.sectors_read = self.stats.sectors_read.saturating_add(1);
        if self.backend.read(next, &mut self.buf).is_err() {
            self.fail(ER_UNC);
            return;
        }
        self.pos = 0;
        if self.blk_pos == 0 {
            self.intrq = true; // one interrupt per block, as the block's first sector is ready
            if self.blk > 1 {
                self.stats.multiple_blocks = self.stats.multiple_blocks.saturating_add(1);
            }
        }
        self.xfer = Xfer::Read {
            next: next.saturating_add(1),
            left: left - 1,
        };
    }

    fn start_write(&mut self, ext: bool, blk: u8) {
        if self.backend.read_only() {
            self.fail(ER_ABRT);
            return;
        }
        match self.range(ext) {
            Err(e) => self.fail(e),
            Ok((lba, count)) => {
                self.blk = blk;
                self.blk_pos = 0;
                self.xfer = Xfer::Write { lba, left: count };
                self.pos = 0;
                // no interrupt for the first sector of a write
            }
        }
    }

    /// Read the data port. Without `DRQ` (or with device 1 selected) it reads zero.
    pub fn read_data(&mut self) -> u16 {
        if self.dev1() || self.srst {
            return 0;
        }
        match self.xfer {
            Xfer::Identify | Xfer::Read { .. } => {}
            _ => {
                self.stats.stray_data = self.stats.stray_data.saturating_add(1);
                return 0;
            }
        }
        self.stats.data_words = self.stats.data_words.saturating_add(1);
        let w = u16::from_le_bytes([self.buf[self.pos * 2], self.buf[self.pos * 2 + 1]]);
        self.pos += 1;
        if self.pos == WORDS {
            self.pos = 0;
            match self.xfer {
                Xfer::Read { left, .. } => {
                    self.blk_pos += 1;
                    if self.blk_pos >= self.blk {
                        self.blk_pos = 0;
                    }
                    if left > 0 {
                        self.next_read_sector();
                    } else {
                        self.xfer = Xfer::Idle;
                    }
                }
                _ => self.xfer = Xfer::Idle,
            }
        }
        w
    }

    /// Write the data port. Without `DRQ` for a write (or with device 1 selected) the word is dropped.
    pub fn write_data(&mut self, w: u16) {
        if self.dev1() || self.srst {
            return;
        }
        let Xfer::Write { lba, left } = self.xfer else {
            self.stats.stray_data = self.stats.stray_data.saturating_add(1);
            return;
        };
        self.stats.data_words = self.stats.data_words.saturating_add(1);
        let b = w.to_le_bytes();
        self.buf[self.pos * 2] = b[0];
        self.buf[self.pos * 2 + 1] = b[1];
        self.pos += 1;
        if self.pos < WORDS {
            return;
        }
        self.pos = 0;
        self.stats.sectors_written = self.stats.sectors_written.saturating_add(1);
        if self.backend.write(lba, &self.buf).is_err() {
            self.fail(ER_ABRT);
            return;
        }
        self.blk_pos += 1;
        if self.blk_pos >= self.blk || left == 1 {
            self.blk_pos = 0;
            self.intrq = true; // one interrupt per block, or at the end of the command
            if self.blk > 1 {
                self.stats.multiple_blocks = self.stats.multiple_blocks.saturating_add(1);
            }
        }
        if left > 1 {
            self.xfer = Xfer::Write {
                lba: lba.saturating_add(1),
                left: left - 1,
            };
        } else {
            self.xfer = Xfer::Idle;
        }
    }

    fn fill_identify(&mut self) {
        let mut w = [0u16; WORDS];
        let sectors = self.backend.len_sectors();
        w[0] = 0x0040;
        w[1] = clamp16(DEFAULT_GEOMETRY.cylinders);
        w[3] = clamp16(DEFAULT_GEOMETRY.heads);
        w[6] = clamp16(DEFAULT_GEOMETRY.sectors);
        put_string(&mut w[10..20], &self.serial);
        put_string(&mut w[23..27], "0.1");
        put_string(&mut w[27..47], &self.model);
        w[47] = 0x8000 | u16::from(MAX_MULTIPLE); // unconfirmed, from memory/libata
        w[49] = 0x0200; // LBA supported, no DMA
        w[53] = 0x0001;
        let g = self.geometry;
        w[54] = clamp16(g.cylinders); // at most 65 535 by construction
        w[55] = clamp16(g.heads);
        w[56] = clamp16(g.sectors);
        let chs = u32::try_from(g.total()).unwrap_or(u32::MAX); // at most 65 535 * 16 * 255, which fits
        w[57] = clamp16(chs & 0xFFFF);
        w[58] = clamp16(chs >> 16);
        if self.multiple != 0 {
            w[59] = 0x0100 | u16::from(self.multiple); // unconfirmed, from memory/libata
        }
        let lba28 = u32::try_from(sectors.min(LBA28_LIMIT - 1)).unwrap_or(u32::MAX);
        w[60] = (lba28 & 0xFFFF) as u16;
        w[61] = (lba28 >> 16) as u16;
        w[80] = 0x0070; // ATA-4 to ATA-6
        w[83] = 0x4400; // 48-bit address feature set supported
        w[86] = 0x0400; // and enabled
        for i in 0..4 {
            w[100 + i] = ((sectors >> (16 * i)) & 0xFFFF) as u16;
        }
        for (i, x) in w.iter().enumerate() {
            let b = x.to_le_bytes();
            self.buf[i * 2] = b[0];
            self.buf[i * 2 + 1] = b[1];
        }
        // word 255: signature 0xA5, then a checksum byte that makes the 512 bytes sum to zero (unconfirmed)
        self.buf[SECTOR - 2] = 0xA5;
        self.buf[SECTOR - 1] = 0;
        let sum = self.buf.iter().fold(0u8, |a, b| a.wrapping_add(*b));
        self.buf[SECTOR - 1] = 0u8.wrapping_sub(sum);
    }
}

/// `v` as a word, saturating (the callers pass values that fit).
fn clamp16(v: u32) -> u16 {
    u16::try_from(v).unwrap_or(u16::MAX)
}

/// An ATA string: two characters per word, first character in the high byte, padded with spaces.
fn put_string(words: &mut [u16], s: &str) {
    let bytes = s.as_bytes();
    for (i, w) in words.iter_mut().enumerate() {
        let at = |j: usize| bytes.get(j).copied().filter(u8::is_ascii).unwrap_or(b' ');
        *w = u16::from(at(i * 2)) << 8 | u16::from(at(i * 2 + 1));
    }
}

#[cfg(test)]
mod tests;
