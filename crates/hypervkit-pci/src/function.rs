//! A type 0 configuration header with BARs and a capability list.

use crate::msix::{MAX_TABLE_SIZE, MsixConfig, MsixMessage, MsixTable};
use std::fmt;

/// Byte offsets of the type 0 header (`pci_regs.h`).
pub mod reg {
    /// `PCI_VENDOR_ID 0x00`, 16 bits.
    pub const VENDOR_ID: usize = 0x00;
    /// `PCI_DEVICE_ID 0x02`, 16 bits.
    pub const DEVICE_ID: usize = 0x02;
    /// `PCI_COMMAND 0x04`, 16 bits.
    pub const COMMAND: usize = 0x04;
    /// `PCI_STATUS 0x06`, 16 bits.
    pub const STATUS: usize = 0x06;
    /// `PCI_REVISION_ID 0x08`.
    pub const REVISION_ID: usize = 0x08;
    /// `PCI_CLASS_PROG 0x09`; `PCI_CLASS_DEVICE 0x0a` is the 16-bit sub/base class above it.
    pub const CLASS_PROG: usize = 0x09;
    /// `PCI_CACHE_LINE_SIZE 0x0c`, 8 bits.
    pub const CACHE_LINE_SIZE: usize = 0x0c;
    /// `PCI_LATENCY_TIMER 0x0d`, 8 bits.
    pub const LATENCY_TIMER: usize = 0x0d;
    /// `PCI_HEADER_TYPE 0x0e`, 8 bits; `PCI_HEADER_TYPE_NORMAL` is 0 and bit 7 (`PCI_HEADER_TYPE_MFD`) is multifunction.
    pub const HEADER_TYPE: usize = 0x0e;
    /// `PCI_BIST 0x0f`, 8 bits.
    pub const BIST: usize = 0x0f;
    /// `PCI_BASE_ADDRESS_0 0x10`; BAR `n` is at `0x10 + 4 * n`, six of them in a type 0 header.
    pub const BASE_ADDRESS_0: usize = 0x10;
    /// `PCI_CARDBUS_CIS 0x28`.
    pub const CARDBUS_CIS: usize = 0x28;
    /// `PCI_SUBSYSTEM_VENDOR_ID 0x2c`.
    pub const SUBSYSTEM_VENDOR_ID: usize = 0x2c;
    /// `PCI_SUBSYSTEM_ID 0x2e`.
    pub const SUBSYSTEM_ID: usize = 0x2e;
    /// `PCI_ROM_ADDRESS 0x30` (not implemented here: reads zero, ignores writes).
    pub const ROM_ADDRESS: usize = 0x30;
    /// `PCI_CAPABILITY_LIST 0x34`: offset of the first capability.
    pub const CAPABILITY_LIST: usize = 0x34;
    /// `PCI_INTERRUPT_LINE 0x3c`, 8 bits.
    pub const INTERRUPT_LINE: usize = 0x3c;
    /// `PCI_INTERRUPT_PIN 0x3d`, 8 bits.
    pub const INTERRUPT_PIN: usize = 0x3d;
    /// `PCI_MIN_GNT 0x3e`.
    pub const MIN_GNT: usize = 0x3e;
    /// `PCI_MAX_LAT 0x3f`.
    pub const MAX_LAT: usize = 0x3f;
}

/// Command register bits (`pci_regs.h`).
pub mod command {
    /// `PCI_COMMAND_IO 0x1`: enable response in I/O space.
    pub const IO: u16 = 0x1;
    /// `PCI_COMMAND_MEMORY 0x2`: enable response in memory space.
    pub const MEMORY: u16 = 0x2;
    /// `PCI_COMMAND_MASTER 0x4`: enable bus mastering.
    pub const MASTER: u16 = 0x4;
    /// `PCI_COMMAND_INTX_DISABLE 0x400`.
    pub const INTX_DISABLE: u16 = 0x400;
    /// The bits this model lets the guest write; every other command bit is read-only zero (a simplification).
    pub const WRITABLE: u16 = IO | MEMORY | MASTER | INTX_DISABLE;
}

/// `PCI_STATUS_CAP_LIST 0x10`: the capability list exists.
pub const STATUS_CAP_LIST: u16 = 0x10;
/// `PCI_CAP_LIST_ID 0` and `PCI_CAP_LIST_NEXT 1`: the first two bytes of every capability.
pub const CAP_LIST_NEXT: usize = 1;
/// `PCI_CAP_ID_VNDR 0x09`: vendor-specific (also `virtio:virtio-1.4§4.1.4` `cap_vndr`).
pub const CAP_ID_VNDR: u8 = 0x09;
/// `PCI_CAP_ID_MSIX 0x11`.
pub const CAP_ID_MSIX: u8 = 0x11;
/// `PCI_CAP_MSIX_SIZEOF 12`: bytes of the MSI-X capability (id, next, control, table, PBA).
pub const CAP_MSIX_SIZEOF: usize = 12;
/// `PCI_MSIX_FLAGS_QSIZE 0x07FF`.
pub const MSIX_FLAGS_QSIZE: u16 = 0x07ff;
/// `PCI_MSIX_FLAGS_MASKALL 0x4000`: mask all vectors for this function.
pub const MSIX_FLAGS_MASKALL: u16 = 0x4000;
/// `PCI_MSIX_FLAGS_ENABLE 0x8000`.
pub const MSIX_FLAGS_ENABLE: u16 = 0x8000;
/// First byte a capability may occupy: just past the 64-byte type 0 header (unconfirmed).
pub const CAP_AREA_START: usize = 0x40;
/// Size of the legacy configuration space in bytes (unconfirmed); ECAM offsets above it read zero here.
pub const CFG_SPACE_SIZE: usize = 256;

/// Where a BAR decodes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Space {
    /// Memory space (guest-physical addresses).
    Memory,
    /// I/O port space.
    Io,
}

/// BAR flavour; the low bits of the register (`pci_regs.h`: `PCI_BASE_ADDRESS_SPACE`, `_MEM_TYPE_MASK`,
/// `_MEM_PREFETCH`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BarKind {
    /// Bit 0 set (`PCI_BASE_ADDRESS_SPACE_IO 0x01`).
    Io,
    /// Memory, type bits `00` (`PCI_BASE_ADDRESS_MEM_TYPE_32`).
    Mem32 {
        /// Bit 3 (`PCI_BASE_ADDRESS_MEM_PREFETCH 0x08`).
        prefetchable: bool,
    },
    /// Memory, type bits `10` (`PCI_BASE_ADDRESS_MEM_TYPE_64 0x04`); occupies this slot and the next.
    Mem64 {
        /// Bit 3.
        prefetchable: bool,
    },
}

/// Kind and size of one BAR.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BarSpec {
    /// Flavour.
    pub kind: BarKind,
    /// Size in bytes: a power of two, at least 4 for I/O (`PCI_BASE_ADDRESS_IO_MASK ~0x03`) and 16 for memory
    /// (`PCI_BASE_ADDRESS_MEM_MASK ~0x0f`), at most 2^32 for 32-bit kinds.
    pub size: u64,
}

impl BarSpec {
    /// A 32-bit memory BAR.
    pub const fn mem32(size: u64, prefetchable: bool) -> Self {
        Self {
            kind: BarKind::Mem32 { prefetchable },
            size,
        }
    }

    /// A 64-bit memory BAR.
    pub const fn mem64(size: u64, prefetchable: bool) -> Self {
        Self {
            kind: BarKind::Mem64 { prefetchable },
            size,
        }
    }

    /// An I/O BAR.
    pub const fn io(size: u64) -> Self {
        Self {
            kind: BarKind::Io,
            size,
        }
    }

    const fn flags(&self) -> u32 {
        match self.kind {
            BarKind::Io => 0x01,
            BarKind::Mem32 { prefetchable } => (prefetchable as u32) << 3,
            BarKind::Mem64 { prefetchable } => 0x04 | (prefetchable as u32) << 3,
        }
    }

    const fn space(&self) -> Space {
        match self.kind {
            BarKind::Io => Space::Io,
            _ => Space::Memory,
        }
    }

    /// Address bits the BAR implements: everything at or above `size`, within the register width.
    const fn addr_mask(&self) -> u64 {
        let m = !(self.size - 1);
        match self.kind {
            BarKind::Mem64 { .. } => m,
            _ => m & 0xffff_ffff,
        }
    }
}

/// Where a programmed BAR currently decodes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BarRange {
    /// Memory or I/O.
    pub space: Space,
    /// Base address the guest programmed.
    pub base: u64,
    /// Size in bytes.
    pub size: u64,
}

/// What can go wrong building a function or adding it to a bus.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PciError {
    /// BAR index is above 5, or a 64-bit BAR starts at index 5.
    BadBarIndex(u8),
    /// The BAR slot (or the upper half a 64-bit BAR needs) is already in use.
    BarInUse(u8),
    /// Size is not a power of two within the limits of [`BarSpec::size`].
    BadBarSize(u64),
    /// The capability list does not fit between 0x40 and 0x100.
    CapabilityListFull,
    /// Only one MSI-X capability is allowed.
    DuplicateMsix,
    /// MSI-X table size is 0 or above 2048, or a BIR/offset is invalid or names a missing BAR, or the table
    /// or PBA does not fit its BAR.
    BadMsix,
    /// Device number above 31.
    BadDevice(u8),
    /// A function already sits at that device number.
    DeviceInUse(u8),
}

impl fmt::Display for PciError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadBarIndex(i) => write!(f, "bad BAR index {i}"),
            Self::BarInUse(i) => write!(f, "BAR {i} already in use"),
            Self::BadBarSize(s) => write!(f, "bad BAR size {s:#x}"),
            Self::CapabilityListFull => f.write_str("capability list does not fit"),
            Self::DuplicateMsix => f.write_str("MSI-X capability added twice"),
            Self::BadMsix => f.write_str("invalid MSI-X configuration"),
            Self::BadDevice(d) => write!(f, "bad device number {d}"),
            Self::DeviceInUse(d) => write!(f, "device {d} already occupied"),
        }
    }
}

impl std::error::Error for PciError {}

#[derive(Clone, Copy, Debug)]
enum Slot {
    Empty,
    Bar {
        spec: BarSpec,
        addr: u64,
    },
    /// Upper dword of the 64-bit BAR in the previous slot.
    Upper,
}

/// The fields of the virtio structure capability that follow `cap_len` (`virtio:virtio-1.4§4.1.4`
/// `struct virtio_pci_cap`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VirtioCap {
    /// `cfg_type`: 1 common, 2 notify, 3 ISR, 4 device, 5 PCI cfg access, 8 shared memory, 9 vendor data.
    pub cfg_type: u8,
    /// `bar`: 0 to 5.
    pub bar: u8,
    /// `id`.
    pub id: u8,
    /// `offset` within the BAR.
    pub offset: u32,
    /// `length` of the structure.
    pub length: u32,
}

impl VirtioCap {
    /// The 13 bytes after `cap_len`: `cfg_type`, `bar`, `id`, two padding bytes, `offset`, `length` (little
    /// endian), so the whole capability is 16 bytes. Pass them to [`FunctionBuilder::vendor_capability`].
    pub fn body(&self) -> [u8; 13] {
        let mut b = [0u8; 13];
        b[0] = self.cfg_type;
        b[1] = self.bar;
        b[2] = self.id;
        b[5..9].copy_from_slice(&self.offset.to_le_bytes());
        b[9..13].copy_from_slice(&self.length.to_le_bytes());
        b
    }
}

#[derive(Clone, Debug)]
enum Cap {
    Vendor(Vec<u8>),
    Msix(MsixConfig),
}

#[derive(Clone, Debug)]
struct MsixState {
    cap: usize,
    table: MsixTable,
}

/// One PCI function with a type 0 header.
#[derive(Clone, Debug)]
pub struct Function {
    space: [u8; CFG_SPACE_SIZE],
    wmask: [u8; CFG_SPACE_SIZE],
    slots: [Slot; 6],
    msix: Option<MsixState>,
}

/// Builds a [`Function`]; the first error is kept and reported by [`FunctionBuilder::build`].
#[derive(Clone, Debug)]
#[must_use = "a builder does nothing until build() is called"]
pub struct FunctionBuilder {
    f: Function,
    caps: Vec<Cap>,
    err: Option<PciError>,
}

impl Function {
    /// Start a function with the given vendor and device id.
    pub fn builder(vendor_id: u16, device_id: u16) -> FunctionBuilder {
        let mut f = Function {
            space: [0; CFG_SPACE_SIZE],
            wmask: [0; CFG_SPACE_SIZE],
            slots: [Slot::Empty; 6],
            msix: None,
        };
        f.space[reg::VENDOR_ID..][..2].copy_from_slice(&vendor_id.to_le_bytes());
        f.space[reg::DEVICE_ID..][..2].copy_from_slice(&device_id.to_le_bytes());
        f.wmask[reg::COMMAND..][..2].copy_from_slice(&command::WRITABLE.to_le_bytes());
        f.wmask[reg::CACHE_LINE_SIZE] = 0xff;
        f.wmask[reg::LATENCY_TIMER] = 0xff;
        f.wmask[reg::INTERRUPT_LINE] = 0xff;
        FunctionBuilder {
            f,
            caps: Vec::new(),
            err: None,
        }
    }

    /// Vendor id.
    pub fn vendor_id(&self) -> u16 {
        self.word(reg::VENDOR_ID)
    }

    /// Device id.
    pub fn device_id(&self) -> u16 {
        self.word(reg::DEVICE_ID)
    }

    /// Command register.
    pub fn command(&self) -> u16 {
        self.word(reg::COMMAND)
    }

    /// Status register.
    pub fn status(&self) -> u16 {
        self.word(reg::STATUS)
    }

    fn word(&self, at: usize) -> u16 {
        u16::from_le_bytes([self.space[at], self.space[at + 1]])
    }

    /// Where BAR `index` currently decodes: `None` for an empty slot or when the command register's I/O or
    /// memory enable for that BAR's space is clear. A BAR the guest never programmed decodes at address 0.
    pub fn bar_range(&self, index: usize) -> Option<BarRange> {
        let Some(Slot::Bar { spec, addr }) = self.slots.get(index).copied() else {
            return None;
        };
        let enable = match spec.space() {
            Space::Io => command::IO,
            Space::Memory => command::MEMORY,
        };
        (self.command() & enable != 0).then_some(BarRange {
            space: spec.space(),
            base: addr,
            size: spec.size,
        })
    }

    /// The BAR specification in slot `index`, if one starts there.
    pub fn bar_spec(&self, index: usize) -> Option<BarSpec> {
        match self.slots.get(index)? {
            Slot::Bar { spec, .. } => Some(*spec),
            _ => None,
        }
    }

    /// Value of the BAR dword in slot `index` as the guest reads it (address bits plus type flags).
    fn bar_dword(&self, index: usize) -> u32 {
        match self.slots[index] {
            Slot::Empty => 0,
            Slot::Bar { spec, addr } => (addr as u32) | spec.flags(),
            Slot::Upper => match self.slots[index - 1] {
                Slot::Bar { addr, .. } => (addr >> 32) as u32,
                _ => 0,
            },
        }
    }

    fn set_bar_dword(&mut self, index: usize, merged: impl Fn(u32) -> u32) {
        match self.slots[index] {
            Slot::Empty => {}
            Slot::Bar { spec, addr } => {
                let lo = merged(addr as u32) & (spec.addr_mask() as u32);
                self.slots[index] = Slot::Bar {
                    spec,
                    addr: (addr & !0xffff_ffff) | u64::from(lo),
                };
            }
            Slot::Upper => {
                if let Slot::Bar { spec, addr } = self.slots[index - 1] {
                    let hi = merged((addr >> 32) as u32) & ((spec.addr_mask() >> 32) as u32);
                    self.slots[index - 1] = Slot::Bar {
                        spec,
                        addr: (addr & 0xffff_ffff) | u64::from(hi) << 32,
                    };
                }
            }
        }
    }

    fn dword(&self, at: usize) -> u32 {
        if (reg::BASE_ADDRESS_0..reg::BASE_ADDRESS_0 + 24).contains(&at) {
            return self.bar_dword((at - reg::BASE_ADDRESS_0) / 4);
        }
        u32::from_le_bytes(self.space[at..at + 4].try_into().expect("4 bytes"))
    }

    /// Read `size` (1, 2 or 4) bytes at byte `offset` of the configuration space (0..4096, so an ECAM offset
    /// works too). An access that is not within one dword reads all-ones for its width. Offsets of 256 and above read zero
    /// (no extended capabilities; unconfirmed that zero is what a Linux scan expects, it treats a zero header as
    /// "none").
    pub fn config_read(&self, offset: u16, size: usize) -> u32 {
        let lane = usize::from(offset & 3);
        if !matches!(size, 1 | 2 | 4) || lane + size > 4 {
            return if size == 1 || size == 2 {
                (1 << (8 * size)) - 1
            } else {
                u32::MAX
            };
        }
        let at = usize::from(offset & !3);
        if at >= CFG_SPACE_SIZE {
            return 0;
        }
        let v = self.dword(at) >> (8 * lane);
        if size == 4 {
            v
        } else {
            v & ((1 << (8 * size)) - 1)
        }
    }

    /// Write `size` (1, 2 or 4) bytes at byte `offset`. Only the addressed byte lanes change. Writes to
    /// read-only bytes, to an access spanning dwords and to offsets of 256 and above are ignored. A BAR keeps
    /// only its implemented address bits, which is what makes the size-probe protocol work: write all-ones,
    /// read back, and the value is the size mask plus the type flags.
    pub fn config_write(&mut self, offset: u16, size: usize, value: u32) {
        let lane = usize::from(offset & 3);
        if !matches!(size, 1 | 2 | 4) || lane + size > 4 {
            return;
        }
        let at = usize::from(offset & !3);
        if at >= CFG_SPACE_SIZE {
            return;
        }
        let lane_mask: u32 = if size == 4 {
            u32::MAX
        } else {
            (1 << (8 * size)) - 1
        } << (8 * lane);
        let shifted = value << (8 * lane);
        if (reg::BASE_ADDRESS_0..reg::BASE_ADDRESS_0 + 24).contains(&at) {
            self.set_bar_dword((at - reg::BASE_ADDRESS_0) / 4, |old| {
                (old & !lane_mask) | (shifted & lane_mask)
            });
            return;
        }
        for i in 0..4 {
            if lane_mask >> (8 * i) & 0xff != 0 {
                let w = self.wmask[at + i];
                let new = (shifted >> (8 * i)) as u8;
                self.space[at + i] = (self.space[at + i] & !w) | (new & w);
            }
        }
    }

    /// Whether the MSI-X enable bit of message control is set.
    pub fn msix_enabled(&self) -> bool {
        self.msix_control() & MSIX_FLAGS_ENABLE != 0
    }

    /// Whether the function mask bit of message control is set.
    pub fn msix_function_masked(&self) -> bool {
        self.msix_control() & MSIX_FLAGS_MASKALL != 0
    }

    fn msix_control(&self) -> u16 {
        self.msix.as_ref().map_or(0, |m| self.word(m.cap + 2))
    }

    /// The MSI-X table and PBA, if the function has the capability.
    pub fn msix_table(&self) -> Option<&MsixTable> {
        self.msix.as_ref().map(|m| &m.table)
    }

    /// Mutable access, for routing guest accesses to the table.
    pub fn msix_table_mut(&mut self) -> Option<&mut MsixTable> {
        self.msix.as_mut().map(|m| &mut m.table)
    }

    /// Where the table lives: `(bar index, offset)`.
    pub fn msix_table_location(&self) -> Option<(u8, u32)> {
        let m = self.msix.as_ref()?;
        let d = self.dword(m.cap + 4);
        Some(((d & 7) as u8, d & !7))
    }

    /// Where the pending bit array lives: `(bar index, offset)`.
    pub fn msix_pba_location(&self) -> Option<(u8, u32)> {
        let m = self.msix.as_ref()?;
        let d = self.dword(m.cap + 8);
        Some(((d & 7) as u8, d & !7))
    }

    /// A device raises vector `n`. Returns the message to inject, or `None` when nothing is delivered now:
    /// MSI-X is disabled or `n` is out of range (nothing recorded), or the function mask or the vector's mask
    /// is set (the vector's pending bit is set and [`Self::msix_drain_pending`] delivers it after unmasking).
    pub fn msix_signal(&mut self, n: usize) -> Option<MsixMessage> {
        let enabled = self.msix_enabled();
        let fmask = self.msix_function_masked();
        let t = &mut self.msix.as_mut()?.table;
        let e = *t.entry(n)?;
        if !enabled {
            return None;
        }
        if fmask || e.masked() {
            t.set_pending(n);
            return None;
        }
        Some(MsixMessage {
            address: e.address,
            data: e.data,
        })
    }

    /// Messages for every pending vector that is now deliverable (enabled, function and vector unmasked);
    /// their pending bits are cleared. Call after the guest writes message control or a vector control dword.
    pub fn msix_drain_pending(&mut self) -> Vec<(usize, MsixMessage)> {
        let mut out = Vec::new();
        if !self.msix_enabled() || self.msix_function_masked() {
            return out;
        }
        if let Some(m) = self.msix.as_mut() {
            for n in 0..m.table.len() {
                let e = *m.table.entry(n).expect("in range");
                if m.table.is_pending(n) && !e.masked() {
                    m.table.clear_pending(n);
                    out.push((
                        n,
                        MsixMessage {
                            address: e.address,
                            data: e.data,
                        },
                    ));
                }
            }
        }
        out
    }
}

impl FunctionBuilder {
    fn fail(&mut self, e: PciError) {
        self.err.get_or_insert(e);
    }

    /// Class code: base class, sub class, programming interface (`pci_regs.h`: `PCI_CLASS_PROG`,
    /// `PCI_CLASS_DEVICE`).
    pub fn class(mut self, base: u8, sub: u8, prog_if: u8) -> Self {
        self.f.space[reg::CLASS_PROG..reg::CLASS_PROG + 3].copy_from_slice(&[prog_if, sub, base]);
        self
    }

    /// Revision id.
    pub fn revision(mut self, revision: u8) -> Self {
        self.f.space[reg::REVISION_ID] = revision;
        self
    }

    /// Subsystem vendor and device ids.
    pub fn subsystem(mut self, vendor: u16, device: u16) -> Self {
        self.f.space[reg::SUBSYSTEM_VENDOR_ID..][..2].copy_from_slice(&vendor.to_le_bytes());
        self.f.space[reg::SUBSYSTEM_ID..][..2].copy_from_slice(&device.to_le_bytes());
        self
    }

    /// Interrupt pin: 0 none, 1 INTA# to 4 INTD# (unconfirmed encoding).
    pub fn interrupt_pin(mut self, pin: u8) -> Self {
        self.f.space[reg::INTERRUPT_PIN] = pin;
        self
    }

    /// Declare BAR `index`. A 64-bit BAR also takes `index + 1`.
    pub fn bar(mut self, index: u8, spec: BarSpec) -> Self {
        let i = usize::from(index);
        let wide = matches!(spec.kind, BarKind::Mem64 { .. });
        let (min, max) = match spec.kind {
            BarKind::Io => (4, 1 << 32),
            BarKind::Mem32 { .. } => (16, 1 << 32),
            BarKind::Mem64 { .. } => (16, 1 << 63),
        };
        if i > 5 || (wide && i == 5) {
            self.fail(PciError::BadBarIndex(index));
        } else if !spec.size.is_power_of_two() || spec.size < min || spec.size > max {
            self.fail(PciError::BadBarSize(spec.size));
        } else if !matches!(self.f.slots[i], Slot::Empty)
            || (wide && !matches!(self.f.slots[i + 1], Slot::Empty))
        {
            self.fail(PciError::BarInUse(index));
        } else {
            self.f.slots[i] = Slot::Bar { spec, addr: 0 };
            if wide {
                self.f.slots[i + 1] = Slot::Upper;
            }
        }
        self
    }

    /// Append a vendor-specific capability (id 0x09). `body` is every byte after `cap_len`; the builder writes
    /// `cap_vndr`, `cap_next` and `cap_len` (3 + `body.len()`), and pads to a dword. The capability is read-only
    /// to the guest. See [`VirtioCap::body`] for virtio-pci.
    pub fn vendor_capability(mut self, body: &[u8]) -> Self {
        if body.len() > 252 {
            self.fail(PciError::CapabilityListFull);
        } else {
            self.caps.push(Cap::Vendor(body.to_vec()));
        }
        self
    }

    /// Append the MSI-X capability. Message control's enable and function-mask bits are writable by the guest.
    pub fn msix(mut self, cfg: MsixConfig) -> Self {
        if self.caps.iter().any(|c| matches!(c, Cap::Msix(_))) {
            self.fail(PciError::DuplicateMsix);
        } else {
            self.caps.push(Cap::Msix(cfg));
        }
        self
    }

    /// Lay out the capability list (from 0x40, dword aligned, in the order added), set the status bit and the
    /// pointer at 0x34 when there is any, and return the function.
    pub fn build(mut self) -> Result<Function, PciError> {
        if let Some(e) = self.err {
            return Err(e);
        }
        let mut at = CAP_AREA_START;
        let mut prev_next = reg::CAPABILITY_LIST;
        let caps = std::mem::take(&mut self.caps);
        for cap in caps {
            let len = match &cap {
                Cap::Vendor(b) => (3 + b.len()).next_multiple_of(4),
                Cap::Msix(_) => CAP_MSIX_SIZEOF,
            };
            if at + len > CFG_SPACE_SIZE {
                return Err(PciError::CapabilityListFull);
            }
            self.f.space[prev_next] = at as u8;
            prev_next = at + CAP_LIST_NEXT;
            match cap {
                Cap::Vendor(b) => {
                    self.f.space[at] = CAP_ID_VNDR;
                    self.f.space[at + 2] = (3 + b.len()) as u8;
                    self.f.space[at + 3..at + 3 + b.len()].copy_from_slice(&b);
                }
                Cap::Msix(c) => self.lay_out_msix(at, c)?,
            }
            at += len;
        }
        if self.f.space[reg::CAPABILITY_LIST] != 0 {
            self.f.space[reg::STATUS..][..2].copy_from_slice(&STATUS_CAP_LIST.to_le_bytes());
        }
        Ok(self.f)
    }

    fn lay_out_msix(&mut self, at: usize, c: MsixConfig) -> Result<(), PciError> {
        let table_bytes = u64::from(c.table_size) * crate::msix::ENTRY_SIZE as u64;
        let pba_bytes = u64::from(c.table_size).div_ceil(64) * 8;
        let fits = |bir: u8, off: u32, bytes: u64| {
            matches!(self.f.slots.get(usize::from(bir)), Some(Slot::Bar { spec, .. })
                if spec.space() == Space::Memory && u64::from(off) + bytes <= spec.size)
        };
        if c.table_size == 0
            || c.table_size > MAX_TABLE_SIZE
            || c.table_offset & 7 != 0
            || c.pba_offset & 7 != 0
            || !fits(c.table_bir, c.table_offset, table_bytes)
            || !fits(c.pba_bir, c.pba_offset, pba_bytes)
            // The table and the PBA are separate structures: ranges that overlap in one BAR would let one access
            // answer as both, and the bus serves the table first.
            || (c.table_bir == c.pba_bir
                && u64::from(c.table_offset) < u64::from(c.pba_offset) + pba_bytes
                && u64::from(c.pba_offset) < u64::from(c.table_offset) + table_bytes)
        {
            return Err(PciError::BadMsix);
        }
        let s = &mut self.f.space;
        s[at] = CAP_ID_MSIX;
        s[at + 2..at + 4].copy_from_slice(&(c.table_size - 1).to_le_bytes());
        s[at + 4..at + 8].copy_from_slice(&(c.table_offset | u32::from(c.table_bir)).to_le_bytes());
        s[at + 8..at + 12].copy_from_slice(&(c.pba_offset | u32::from(c.pba_bir)).to_le_bytes());
        self.f.wmask[at + 3] = (MSIX_FLAGS_MASKALL | MSIX_FLAGS_ENABLE).to_le_bytes()[1];
        self.f.msix = Some(MsixState {
            cap: at,
            table: MsixTable::new(c.table_size),
        });
        Ok(())
    }
}
