//! An Intel 82540EM-style e1000 (`8086:100e`, MAC type 5 in the `netdde` id map) as a pure model: no I/O, no clock, no
//! partition. A caller routes accesses of BAR 0 to [`E1000::mmio_read`] and [`E1000::mmio_write`] and accesses of
//! BAR 2 to [`E1000::io_read`] and [`E1000::io_write`], hands it the Ethernet frames the host has for the guest
//! ([`E1000::receive`]), drains the frames the guest sent ([`E1000::take_tx`]) and delivers the level interrupt line
//! [`E1000::irq_asserted`]. The descriptor rings live in guest memory and are reached only through
//! [`hypervkit_mem::GuestMemory`]; a refused access is counted ([`Counters`]) and never panics.
//!
//! # Sources
//!
//! There is no Intel datasheet in the catalogue (`docs/targets/legacy.md` 16.27). Each fact carries one of these
//! tags:
//!
//! * `netdde 0x...`: read from the decompile of `/hurd/netdde` (the Linux 2.6 `e1000` driver, DDE port), at that
//!   address, in `docs/targets/legacy.md` 16.29 and 16.30 or in this pass (the second reading of 2026-12-21: the
//!   transmit path `0x0808f100`, `set_rx_mode` `0x08090e20`, the watchdog `0x080936a0`, `check_for_link`
//!   `0x0808a460`, the speed and duplex helper `0x08089090`, the PHY write helper `0x08088930`). The decompile
//!   shows what the driver writes and tests, not what the chip does with it.
//! * `unconfirmed (from memory)`: the author's knowledge of the Intel 8254x software developer's manual and the
//!   Linux driver. The doc comment names the driver code path that would test it.
//!
//! # Offload
//!
//! Checksum insertion on transmit is modelled ([`Counters::tx_checksums_inserted`]); TCP segmentation is not
//! ([`Counters::tx_tso_refused`]). The card has no register that says which offloads it has: a driver goes by the
//! device id. Linux v6.6 `e1000_probe` turns on checksum offload and TSO for this part (read as a web page,
//! `docs/sources.md` S14), so a Linux guest's TCP segmentation must be turned off (`ethtool -K <if> tso off`, not
//! tried) or its large sends are dropped.
//!
//! # What the driver showed (all `netdde`)
//!
//! * Probe `0x0817ed99`, open `0x08092bc0`, interrupt handler `0x0808df20`, reset `0x08089840` (16.29, 16.30).
//! * The watchdog (`0x080936a0`) asks the PHY for link through `check_for_link` (`0x0808a460`): PHY register 1 read
//!   twice, bit 2 is link. The speed and duplex then come from STATUS (`0x08089090`): bit `0x80` is 1000 Mb/s, else
//!   `0x40` 100 Mb/s, else 10; bit `0x1` is full duplex. On link up the watchdog **sets TCTL bit 1 (enable)**
//!   (`0x080936a0`: `TCTL |= 2`) and writes ICS `0x10` (RXDMT0). So the transmitter only works after the guest saw
//!   the link up; this model honours that and counts a kick made before it ([`Counters::tx_disabled_kicks`]).
//! * The transmit path (`0x0808f100`) fills legacy 16-byte descriptors (`buffer address, length | cmd << 24`),
//!   with data descriptors carrying `IFCS` (`0x02000000`) and the last one the adapter's `txd_cmd`
//!   (`EOP|IFCS|RS`, 16.30), then writes TDT. It may emit a context descriptor first (`DEXT` `0x20000000`, offload
//!   only) and may split a buffer into pieces of at most 4096 bytes.
//! * `set_rx_mode` (`0x08090e20`): RCTL `UPE` is `0x8`, `MPE` `0x10`, `BAM` `0x8000`, VLAN filter enable `0x40000`;
//!   the receive address array is at `0x5400` (RAL at `+8*i`, RAH at `+8*i+4`, entry 0 is the station address,
//!   entries 1 to 14 hold unicast and then multicast addresses), the multicast table at `0x5200` (128 dwords,
//!   `hash >> 5` selects the dword and `hash & 31` the bit).
//! * The PHY write opcode (`0x08088930`): `MDIC = reg << 16 | data | 0x04200000` (opcode write in bit 26, PHY
//!   address 1), ready bit 28, as the read of 16.30.

#![allow(clippy::cast_possible_truncation)]

use std::collections::VecDeque;

use hypervkit_pci::{BarSpec, Function, PciError};

use hypervkit_mem::GuestMemory;

mod eeprom;
mod offload;
mod phy;
mod rx;
mod tx;

#[cfg(test)]
mod tests;

/// PCI vendor id (Intel). `netdde` 16.29: the id table is all `8086`.
pub const VENDOR_ID: u16 = 0x8086;
/// PCI device id 82540EM. `netdde` 16.29: mapped to MAC type 5 by `FUN_080889d0`, in the group that expects an I/O BAR.
pub const DEVICE_ID: u16 = 0x100e;
/// Size of BAR 0, the register block: 128 KiB, 32-bit memory. `netdde` 16.29 (the probe maps BAR 0 as the registers);
/// the size is unconfirmed (from memory), the driver would only touch offsets below `0x5900`.
pub const REG_BAR_SIZE: u64 = 0x2_0000;
/// Size of BAR 2, the I/O window (IOADDR at +0, IODATA at +4): 32 bytes. Unconfirmed (from memory); `netdde` 16.29
/// shows only that the probe records an I/O base for this id.
pub const IO_BAR_SIZE: u64 = 32;

// ---- register offsets (netdde 16.29 and 16.30 unless noted) ----
/// CTRL, device control (`netdde 0x08089840`: bit `0x04000000` resets).
pub const CTRL: u32 = 0x0;
/// STATUS (`netdde 0x08089090`, `0x080936a0`).
pub const STATUS: u32 = 0x8;
/// EECD, the EEPROM bit-bang register (16.30).
pub const EECD: u32 = 0x10;
/// EERD, the EEPROM read register. Unconfirmed (from memory); the type-5 driver does not use it (16.29).
pub const EERD: u32 = 0x14;
/// CTRL_EXT (16.29: `0x2000` written after reset for older types).
pub const CTRL_EXT: u32 = 0x18;
/// MDIC, the PHY access register (16.30, `netdde 0x08088930`).
pub const MDIC: u32 = 0x20;
/// ICR, interrupt cause read (a read clears it, 16.30).
pub const ICR: u32 = 0xc0;
/// ITR, interrupt throttle (stored, not modelled).
pub const ITR: u32 = 0xc4;
/// ICS, interrupt cause set.
pub const ICS: u32 = 0xc8;
/// IMS, interrupt mask set / read.
pub const IMS: u32 = 0xd0;
/// IMC, interrupt mask clear.
pub const IMC: u32 = 0xd8;
/// RCTL, receive control.
pub const RCTL: u32 = 0x100;
/// TCTL, transmit control.
pub const TCTL: u32 = 0x400;
/// TIPG, transmit inter-packet gap (stored).
pub const TIPG: u32 = 0x410;
/// RDBAL, receive descriptor base low.
pub const RDBAL: u32 = 0x2800;
/// RDBAH.
pub const RDBAH: u32 = 0x2804;
/// RDLEN, ring size in bytes.
pub const RDLEN: u32 = 0x2808;
/// RDH, receive head (owned by the hardware).
pub const RDH: u32 = 0x2810;
/// RDT, receive tail (written by software to give buffers).
pub const RDT: u32 = 0x2818;
/// RDTR (stored).
pub const RDTR: u32 = 0x2820;
/// RADV (stored).
pub const RADV: u32 = 0x282c;
/// TDBAL.
pub const TDBAL: u32 = 0x3800;
/// TDBAH.
pub const TDBAH: u32 = 0x3804;
/// TDLEN.
pub const TDLEN: u32 = 0x3808;
/// TDH.
pub const TDH: u32 = 0x3810;
/// TDT, written by software to kick the transmitter.
pub const TDT: u32 = 0x3818;
/// TIDV (stored).
pub const TIDV: u32 = 0x3820;
/// TADV (stored).
pub const TADV: u32 = 0x382c;
/// RXCSUM (stored).
pub const RXCSUM: u32 = 0x5000;
/// First dword of the multicast table array (`netdde 0x08090e20`: `0x5200` for types above 2).
pub const MTA: u32 = 0x5200;
/// RAL of receive address entry 0 (`netdde 0x08090e20`: `0x5400`).
pub const RAL0: u32 = 0x5400;
/// First dword of the VLAN filter table array. Unconfirmed (from memory); `FUN_0808e370` was not read (16.30).
pub const VFTA: u32 = 0x5600;
/// First statistics register (read as zero and counted, 16.30 says the driver reads them).
pub const STAT_BASE: u32 = 0x4000;

// ---- bits ----
/// CTRL reset bit (`netdde 0x08089840`), self-clearing.
pub const CTRL_RST: u32 = 0x0400_0000;
/// CTRL PHY reset bit. Unconfirmed (from memory); no path of the driver read sets it.
pub const CTRL_PHY_RST: u32 = 0x8000_0000;
/// STATUS full duplex (`netdde 0x08089090`: `status & 1`).
pub const STATUS_FD: u32 = 0x1;
/// STATUS link up (`netdde 0x080936a0` for the fiber path: bit 1). Copper link comes from the PHY.
pub const STATUS_LU: u32 = 0x2;
/// STATUS speed 100 (`netdde 0x08089090`).
pub const STATUS_SPEED_100: u32 = 0x40;
/// STATUS speed 1000 (`netdde 0x08089090`).
pub const STATUS_SPEED_1000: u32 = 0x80;

/// ICR: transmit descriptor written back (`0x9d` bit 0, 16.30).
pub const INT_TXDW: u32 = 0x1;
/// ICR: transmit queue empty. Unconfirmed (from memory).
pub const INT_TXQE: u32 = 0x2;
/// ICR: link status change (`netdde 0x08092bc0`: ICS `0x4` forced at open).
pub const INT_LSC: u32 = 0x4;
/// ICR: receive sequence error (in `0x9d`; never raised here).
pub const INT_RXSEQ: u32 = 0x8;
/// ICR: receive descriptor minimum threshold (`netdde 0x080936a0` writes ICS `0x10`).
pub const INT_RXDMT0: u32 = 0x10;
/// ICR: receiver overrun (16.30: the handler tests `0x40`).
pub const INT_RXO: u32 = 0x40;
/// ICR: receiver timer, a packet was received (in `0x9d`: `0x80`).
pub const INT_RXT0: u32 = 0x80;
/// Interrupt bits the model keeps in ICR, IMS, ICS. Unconfirmed (from memory: the implemented bits of the 8254x).
pub const INT_IMPLEMENTED: u32 = 0x0001_f6df;

/// RCTL enable (`netdde` 16.30: `0x2`).
pub const RCTL_EN: u32 = 0x2;
/// RCTL unicast promiscuous (`netdde 0x08090e20`).
pub const RCTL_UPE: u32 = 0x8;
/// RCTL multicast promiscuous (`netdde 0x08090e20`).
pub const RCTL_MPE: u32 = 0x10;
/// RCTL long packet enable (16.30: `0x20`).
pub const RCTL_LPE: u32 = 0x20;
/// RCTL multicast offset shift (16.30: bits 12 and 13); the hash uses it. The hash formula is unconfirmed (from
/// memory): `FUN_0808c9b0` was not read.
pub const RCTL_MO_SHIFT: u32 = 12;
/// RCTL broadcast accept (16.30: `0x8000`).
pub const RCTL_BAM: u32 = 0x8000;
/// RCTL buffer size extension (16.30: bit 25).
pub const RCTL_BSEX: u32 = 0x0200_0000;
/// RCTL strip CRC. Unconfirmed (from memory); the driver never sets it, so frames carry their 4-byte CRC.
pub const RCTL_SECRC: u32 = 0x0400_0000;
/// RCTL VLAN filter enable (`netdde 0x08090e20`: `0x40000`).
pub const RCTL_VFE: u32 = 0x0004_0000;
/// RCTL descriptor minimum threshold size shift (bits 8 and 9). Unconfirmed (from memory).
pub const RCTL_RDMTS_SHIFT: u32 = 8;

/// TCTL enable (`netdde 0x080936a0` sets it on link up).
pub const TCTL_EN: u32 = 0x2;
/// TCTL pad short packets (`0x010000f8` of 16.30 includes `0x8`). The padding itself is unconfirmed (from memory).
pub const TCTL_PSP: u32 = 0x8;

/// Descriptor command: end of packet (16.30: `0x01000000`).
pub const CMD_EOP: u8 = 0x01;
/// Descriptor command: insert FCS (16.30: `0x02000000`). The model never appends an FCS.
pub const CMD_IFCS: u8 = 0x02;
/// Descriptor command: report status (16.30: `0x08000000`).
pub const CMD_RS: u8 = 0x08;
/// Legacy descriptor command: insert checksum (`e1000_defines.h` `E1000_TXD_CMD_IC`, `docs/sources.md` S14).
pub const CMD_IC: u8 = 0x04;
/// Extended data descriptor command: TCP segmentation (`E1000_TXD_CMD_TSE`), the same bit as [`CMD_IC`].
pub const CMD_TSE: u8 = 0x04;
/// Descriptor command: extension (`netdde 0x0808f100`: `0x20000000`).
pub const CMD_DEXT: u8 = 0x20;
/// Data descriptor POPTS (byte 13): insert the IP checksum (`E1000_TXD_POPTS_IXSM`).
pub const POPTS_IXSM: u8 = 0x01;
/// Data descriptor POPTS: insert the TCP or UDP checksum (`E1000_TXD_POPTS_TXSM`).
pub const POPTS_TXSM: u8 = 0x02;
/// Descriptor status: done (write-back). Unconfirmed (from memory); the clean path was not read.
pub const STAT_DD: u8 = 0x01;
/// Receive descriptor status: end of packet. Unconfirmed (from memory).
pub const STAT_EOP: u8 = 0x02;

// ---- caps: every one is the host's choice, not an observed value ----
/// Largest transmit frame gathered (the host's choice, not an observed value); a longer chain is dropped and
/// counted in [`Counters::tx_oversize`]. 16 KiB covers the driver's largest jumbo buffer (`RCTL` 16384, 16.30).
pub const MAX_TX_FRAME: usize = 16 * 1024;
/// Descriptors consumed per call that drains the transmit ring (the host's choice, not an observed value); the
/// rest waits for the next kick or [`E1000::poll_tx`] and is counted in [`Counters::tx_kick_limited`].
pub const MAX_TX_DESCRIPTORS_PER_KICK: usize = 64;
/// Data descriptors in one transmit chain (the host's choice, not an observed value); a longer chain is dropped
/// to its end of packet and counted in [`Counters::tx_chain_too_long`].
pub const MAX_TX_CHAIN_DESCRIPTORS: usize = 64;
/// Frames waiting in the transmit queue for [`E1000::take_tx`] (the host's choice, not an observed value); a
/// full queue stops the ring and is counted in [`Counters::tx_backpressure`].
pub const MAX_TX_QUEUE: usize = 256;
/// Largest descriptor ring in bytes (the host's choice, not an observed value): 4096 descriptors.
pub const MAX_RING_BYTES: u32 = 0x1_0000;
/// Largest receive frame accepted (the host's choice, not an observed value), with long packets enabled.
pub const MAX_RX_FRAME: usize = 16 * 1024;
/// Largest receive frame without long packets enabled, CRC excluded (the standard Ethernet frame). Unconfirmed
/// (from memory).
pub const MAX_RX_FRAME_NO_LPE: usize = 1518;
/// Smallest frame the receiver accepts (an Ethernet header); shorter ones are counted in [`Counters::rx_runts`].
pub const MIN_RX_FRAME: usize = 14;
/// Number of receive address entries. Unconfirmed (from memory: 16 on the 82540).
pub const RAR_ENTRIES: usize = 16;

/// Registers the model stores and returns without acting on (offsets the Linux driver writes: flow control,
/// VET, LED, queue controls, wake-up, management). Unconfirmed (from memory) except `0x2828`/`0x3828`.
const SCRATCH_REGS: [u32; 14] = [
    0x28, 0x2c, 0x30, 0x38, 0x170, 0x1000, 0x2160, 0x2168, 0x2828, 0x3828, 0xe00, 0x5800, 0x5808,
    0x5820,
];

/// Every refusal and drop, by name. All counters saturate.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Counters {
    /// Register accesses with a size other than 1, 2 or 4, or not inside one dword.
    pub bad_access: u64,
    /// Reads of offsets the model does not implement.
    pub unknown_reads: u64,
    /// Writes to offsets the model does not implement.
    pub unknown_writes: u64,
    /// Writes to registers that are read-only here (STATUS, statistics).
    pub readonly_writes: u64,
    /// Reads of the statistics block (always zero).
    pub stat_reads: u64,
    /// Accesses to the I/O window outside IOADDR and IODATA.
    pub io_bad_offset: u64,
    /// IODATA accesses whose IOADDR was beyond the register block or not a register.
    pub io_bad_address: u64,
    /// Device resets (CTRL.RST).
    pub resets: u64,
    /// EECD accesses while the EEPROM was not requested.
    pub eecd_without_request: u64,
    /// EEPROM commands other than READ.
    pub eeprom_unsupported_ops: u64,
    /// EERD reads of a word outside the image.
    pub eerd_out_of_range: u64,
    /// MDIC accesses with a PHY address other than 1, an unknown opcode or a register beyond 31.
    pub mdic_errors: u64,
    /// Writes to read-only PHY registers.
    pub phy_readonly_writes: u64,
    /// Transmit kicks while TCTL.EN was clear.
    pub tx_disabled_kicks: u64,
    /// Transmit kicks with a ring length that is zero, not a multiple of 128 or over [`MAX_RING_BYTES`], or a base
    /// that wraps.
    pub tx_bad_ring: u64,
    /// Transmit kicks with TDH or TDT beyond the ring.
    pub tx_bad_index: u64,
    /// Transmit descriptors consumed.
    pub tx_descriptors: u64,
    /// Context descriptors read; the last one without TSE holds the checksum offsets.
    pub tx_context_descriptors: u64,
    /// Checksums inserted into frames handed to the host.
    pub tx_checksums_inserted: u64,
    /// Checksums not inserted because their start, offset or end does not fit the frame (which is still sent).
    pub tx_checksum_bad_offsets: u64,
    /// Frames dropped because POPTS asked for a checksum and no context descriptor had been read since reset.
    pub tx_checksum_no_context: u64,
    /// Frames dropped because they asked for TCP segmentation, which is not modelled.
    pub tx_tso_refused: u64,
    /// Transmit frames handed to the host.
    pub tx_frames: u64,
    /// Transmit frames dropped (bad buffer, too long, memory fault) at their end of packet.
    pub tx_frames_dropped: u64,
    /// End-of-packet descriptors that closed an empty frame.
    pub tx_empty_frames: u64,
    /// Transmit descriptors with a wrapping buffer address or an unknown extended type.
    pub tx_bad_descriptor: u64,
    /// Transmit chains over [`MAX_TX_FRAME`] bytes.
    pub tx_oversize: u64,
    /// Transmit chains over [`MAX_TX_CHAIN_DESCRIPTORS`] data descriptors.
    pub tx_chain_too_long: u64,
    /// Kicks that stopped at [`MAX_TX_DESCRIPTORS_PER_KICK`].
    pub tx_kick_limited: u64,
    /// Ring drains that stopped because the transmit queue was full.
    pub tx_backpressure: u64,
    /// Receive frames delivered to the guest.
    pub rx_frames: u64,
    /// Frames refused because RCTL.EN was clear.
    pub rx_disabled_drops: u64,
    /// Frames shorter than [`MIN_RX_FRAME`].
    pub rx_runts: u64,
    /// Frames over the receive length limit.
    pub rx_oversize_drops: u64,
    /// Frames the address filter rejected.
    pub rx_filtered: u64,
    /// Frames dropped because the ring was empty (RDH == RDT); also raises RXO.
    pub rx_no_descriptor_drops: u64,
    /// Frames dropped because the receive ring or its indices were invalid.
    pub rx_bad_ring: u64,
    /// Frames that did not fit the posted buffer.
    pub rx_buffer_too_small: u64,
    /// Frames dropped because the buffer address wraps.
    pub rx_bad_descriptor: u64,
    /// Guest-memory accesses the memory refused (descriptors, buffers, write-backs).
    pub memory_faults: u64,
    /// Link changes requested by the host.
    pub link_changes: u64,
}

/// The mask of an access of `size` (1, 2 or 4) bytes, unshifted.
fn width_mask(size: usize) -> u32 {
    if size >= 4 {
        u32::MAX
    } else {
        (1u32 << (8 * size)) - 1
    }
}

/// Saturating increment of a counter.
fn bump(c: &mut u64) {
    *c = c.saturating_add(1);
}

/// An Intel 82540EM-style e1000. See the module documentation.
#[derive(Debug, Clone)]
pub struct E1000 {
    mac: [u8; 6],
    eeprom: eeprom::Eeprom,
    phy: phy::Phy,
    link_up: bool,
    ctrl: u32,
    ctrl_ext: u32,
    mdic: u32,
    icr: u32,
    ims: u32,
    itr: u32,
    rctl: u32,
    tctl: u32,
    tipg: u32,
    rdbal: u32,
    rdbah: u32,
    rdlen: u32,
    rdh: u32,
    rdt: u32,
    rdtr: u32,
    radv: u32,
    tdbal: u32,
    tdbah: u32,
    tdlen: u32,
    tdh: u32,
    tdt: u32,
    tidv: u32,
    tadv: u32,
    rxcsum: u32,
    mta: [u32; 128],
    ra: [u32; RAR_ENTRIES * 2],
    vfta: [u32; 128],
    scratch: [u32; SCRATCH_REGS.len()],
    ioaddr: u32,
    tx_out: VecDeque<Vec<u8>>,
    tx_partial: Vec<u8>,
    tx_chain_descs: usize,
    tx_discard: bool,
    /// CSS of the legacy packet being gathered.
    tx_css: u8,
    /// POPTS of the extended packet being gathered.
    tx_popts: u8,
    /// The last context descriptor without TSE, until reset.
    tx_context: Option<offload::Context>,
    counters: Counters,
}

impl E1000 {
    /// A card with station address `mac`, the link up and every register at its reset value. The address goes
    /// into EEPROM words 0 to 2 (low byte first, `netdde` 16.29) and receive address entry 0. A multicast first
    /// byte is stored as given (the driver then logs `Invalid MAC Address` and goes on, 16.29).
    pub fn new(mac: [u8; 6]) -> Self {
        let mut d = Self {
            mac,
            eeprom: eeprom::Eeprom::new(mac),
            phy: phy::Phy::new(true),
            link_up: true,
            ctrl: 0,
            ctrl_ext: 0,
            mdic: 0,
            icr: 0,
            ims: 0,
            itr: 0,
            rctl: 0,
            tctl: 0,
            tipg: 0,
            rdbal: 0,
            rdbah: 0,
            rdlen: 0,
            rdh: 0,
            rdt: 0,
            rdtr: 0,
            radv: 0,
            tdbal: 0,
            tdbah: 0,
            tdlen: 0,
            tdh: 0,
            tdt: 0,
            tidv: 0,
            tadv: 0,
            rxcsum: 0,
            mta: [0; 128],
            ra: [0; RAR_ENTRIES * 2],
            vfta: [0; 128],
            scratch: [0; SCRATCH_REGS.len()],
            ioaddr: 0,
            tx_out: VecDeque::new(),
            tx_partial: Vec::new(),
            tx_chain_descs: 0,
            tx_discard: false,
            tx_css: 0,
            tx_popts: 0,
            tx_context: None,
            counters: Counters::default(),
        };
        d.reset_registers();
        d
    }

    /// The PCI function: `8086:100e`, class 02:00:00 (Ethernet), BAR 0 a 128 KiB 32-bit memory range
    /// ([`REG_BAR_SIZE`]), BAR 2 an I/O range ([`IO_BAR_SIZE`]), interrupt pin A, the interrupt line register
    /// writable (`netdde 0x08092bc0` reads `pci_dev->irq`, which the PCI layer fills from it). `netdde` 16.29
    /// shows that `100e` expects both BARs; the BAR numbers, the revision and the subsystem ids are unconfirmed
    /// (from memory).
    pub fn pci_function() -> Result<Function, PciError> {
        Function::builder(VENDOR_ID, DEVICE_ID)
            .class(0x02, 0x00, 0x00)
            .revision(0x03)
            .subsystem(VENDOR_ID, 0x001e)
            .interrupt_pin(1)
            .bar(0, BarSpec::mem32(REG_BAR_SIZE, false))
            .bar(2, BarSpec::io(IO_BAR_SIZE))
            .build()
    }

    /// The station address given to [`E1000::new`].
    pub fn mac(&self) -> [u8; 6] {
        self.mac
    }

    /// EEPROM word `index` of the 64-word image (`None` beyond it).
    pub fn eeprom_word(&self, index: usize) -> Option<u16> {
        self.eeprom.word(index)
    }

    /// Counters of every refusal and drop.
    pub fn counters(&self) -> &Counters {
        &self.counters
    }

    /// The level interrupt line: `ICR & IMS != 0` (`netdde` 16.30: cleared by the ICR read and by IMC).
    pub fn irq_asserted(&self) -> bool {
        self.icr & self.ims != 0
    }

    /// Set the link state the PHY and STATUS report; a change raises ICR.LSC (the driver's watchdog then reads
    /// the PHY, `netdde 0x080936a0`).
    pub fn set_link(&mut self, up: bool) {
        if self.link_up != up {
            self.link_up = up;
            self.phy.set_link(up);
            self.icr |= INT_LSC;
            bump(&mut self.counters.link_changes);
        }
    }

    /// The next frame the guest sent, without FCS (the model never appends one, whatever `IFCS` says), at most
    /// [`MAX_TX_FRAME`] bytes. Call [`E1000::poll_tx`] afterwards if a ring drain stopped on a full queue.
    pub fn take_tx(&mut self) -> Option<Vec<u8>> {
        self.tx_out.pop_front()
    }

    /// Frames waiting for [`E1000::take_tx`].
    pub fn tx_pending(&self) -> usize {
        self.tx_out.len()
    }

    /// Whether [`E1000::receive`] would find a posted buffer now (receiver enabled, a valid ring, RDH != RDT).
    pub fn rx_ready(&self) -> bool {
        self.rctl & RCTL_EN != 0
            && self
                .rx_ring()
                .is_some_and(|(_, n)| self.rdh < n && self.rdt < n)
            && self.rdh != self.rdt
    }

    /// Whether a frame would be lost now only because the guest has posted no buffer: the receiver is enabled, the ring
    /// is valid and RDH == RDT. A caller that can wait keeps the frame and offers it again.
    pub fn rx_full(&self) -> bool {
        self.rctl & RCTL_EN != 0
            && self
                .rx_ring()
                .is_some_and(|(_, n)| self.rdh < n && self.rdh == self.rdt)
    }

    /// Resets everything the CTRL.RST bit resets (`netdde 0x08089840` writes IMC, RCTL, TCTL then CTRL.RST). The
    /// EEPROM, the PHY registers, the link state, the counters and the I/O selector are kept; queued transmit
    /// frames are dropped. Unconfirmed (from memory): what a real reset keeps.
    fn reset_registers(&mut self) {
        self.ctrl = 0x40; // SLU: unconfirmed (from memory)
        self.ctrl_ext = 0;
        self.mdic = 0;
        self.icr = 0;
        self.ims = 0;
        self.itr = 0;
        self.rctl = 0;
        self.tctl = 0;
        self.tipg = 0;
        self.rdbal = 0;
        self.rdbah = 0;
        self.rdlen = 0;
        self.rdh = 0;
        self.rdt = 0;
        self.rdtr = 0;
        self.radv = 0;
        self.tdbal = 0;
        self.tdbah = 0;
        self.tdlen = 0;
        self.tdh = 0;
        self.tdt = 0;
        self.tidv = 0;
        self.tadv = 0;
        self.rxcsum = 0;
        self.mta = [0; 128];
        self.ra = [0; RAR_ENTRIES * 2];
        // RAR 0 is reloaded from the EEPROM with the address-valid bit (unconfirmed, from memory).
        self.ra[0] = u32::from_le_bytes([self.mac[0], self.mac[1], self.mac[2], self.mac[3]]);
        self.ra[1] = u32::from(self.mac[4]) | u32::from(self.mac[5]) << 8 | 0x8000_0000;
        self.vfta = [0; 128];
        self.scratch = [0; SCRATCH_REGS.len()];
        self.eeprom.reset();
        self.tx_out.clear();
        self.tx_partial.clear();
        self.tx_chain_descs = 0;
        self.tx_discard = false;
        self.tx_css = 0;
        self.tx_popts = 0;
        self.tx_context = None;
    }

    /// STATUS as the driver decodes it (`netdde 0x08089090`): link up reports full duplex and 1000 Mb/s
    /// (the PHY of this model negotiates gigabit), link down only full duplex. The PCI bus bits stay zero, which
    /// the probe prints as `PCI:33MHz:32-bit` (16.29). Unconfirmed (from memory): the exact reset value.
    fn status(&self) -> u32 {
        if self.link_up {
            STATUS_FD | STATUS_LU | STATUS_SPEED_1000
        } else {
            STATUS_FD
        }
    }

    /// Side-effect-free read of the dword register at `reg` (a multiple of 4).
    fn peek(&self, reg: u32) -> u32 {
        match reg {
            CTRL => self.ctrl,
            STATUS => self.status(),
            EECD => self.eeprom.eecd(),
            EERD => self.eeprom.eerd(),
            CTRL_EXT => self.ctrl_ext,
            MDIC => self.mdic,
            ICR => self.icr,
            ITR => self.itr,
            ICS => 0,
            IMS | IMC => self.ims,
            RCTL => self.rctl,
            TCTL => self.tctl,
            TIPG => self.tipg,
            RDBAL => self.rdbal,
            RDBAH => self.rdbah,
            RDLEN => self.rdlen,
            RDH => self.rdh,
            RDT => self.rdt,
            RDTR => self.rdtr,
            RADV => self.radv,
            TDBAL => self.tdbal,
            TDBAH => self.tdbah,
            TDLEN => self.tdlen,
            TDH => self.tdh,
            TDT => self.tdt,
            TIDV => self.tidv,
            TADV => self.tadv,
            RXCSUM => self.rxcsum,
            0x5200..=0x53ff => self.mta[((reg - MTA) / 4) as usize],
            0x5400..=0x547f => self.ra[((reg - RAL0) / 4) as usize],
            0x5600..=0x57ff => self.vfta[((reg - VFTA) / 4) as usize],
            _ => SCRATCH_REGS
                .iter()
                .position(|&r| r == reg)
                .map_or(0, |i| self.scratch[i]),
        }
    }

    fn is_known(reg: u32) -> bool {
        matches!(
            reg,
            CTRL | STATUS
                | EECD
                | EERD
                | CTRL_EXT
                | MDIC
                | ICR
                | ITR
                | ICS
                | IMS
                | IMC
                | RCTL
                | TCTL
                | TIPG
                | RDBAL
                | RDBAH
                | RDLEN
                | RDH
                | RDT
                | RDTR
                | RADV
                | TDBAL
                | TDBAH
                | TDLEN
                | TDH
                | TDT
                | TIDV
                | TADV
                | RXCSUM
                | 0x5200..=0x547f
                | 0x5600..=0x57ff
                | 0x4000..=0x40ff
        ) || SCRATCH_REGS.contains(&reg)
    }

    /// Read a dword register with its side effects: ICR clears (`netdde` 16.30), a statistics read is counted.
    fn read_dword(&mut self, reg: u32) -> u32 {
        if reg == ICR {
            let v = self.icr;
            self.icr = 0;
            return v;
        }
        if (0x4000..=0x40ff).contains(&reg) {
            bump(&mut self.counters.stat_reads);
            return 0;
        }
        if !Self::is_known(reg) {
            bump(&mut self.counters.unknown_reads);
            return 0;
        }
        self.peek(reg)
    }

    /// Read `size` (1, 2 or 4) bytes at byte `offset` of BAR 0. Only a 4-byte aligned read of ICR clears it; a
    /// narrower read of any register has no side effect (unconfirmed (from memory): real hardware needs dword
    /// accesses). A bad size or an access across a dword reads zero and is counted in [`Counters::bad_access`].
    pub fn mmio_read(&mut self, offset: u64, size: usize) -> u32 {
        let Ok(offset) = u32::try_from(offset) else {
            bump(&mut self.counters.unknown_reads);
            return 0;
        };
        if offset >= REG_BAR_SIZE as u32 {
            bump(&mut self.counters.unknown_reads);
            return 0;
        }
        let lane = (offset & 3) as usize;
        if !matches!(size, 1 | 2 | 4) || lane + size > 4 {
            bump(&mut self.counters.bad_access);
            return 0;
        }
        let reg = offset & !3;
        if size == 4 {
            return self.read_dword(reg);
        }
        let v = if Self::is_known(reg) {
            self.peek(reg)
        } else {
            bump(&mut self.counters.unknown_reads);
            0
        };
        (v >> (8 * lane)) & width_mask(size)
    }

    /// Write `size` (1, 2 or 4) bytes at byte `offset` of BAR 0. A write to TDT, or to TCTL that sets the enable
    /// bit, drains the transmit ring through `mem`. A narrow write is merged into the register without side
    /// effects on the other lanes (unconfirmed (from memory): real hardware needs dword accesses).
    pub fn mmio_write<M: GuestMemory + ?Sized>(
        &mut self,
        mem: &mut M,
        offset: u64,
        size: usize,
        value: u32,
    ) {
        let Ok(offset) = u32::try_from(offset) else {
            bump(&mut self.counters.unknown_writes);
            return;
        };
        if offset >= REG_BAR_SIZE as u32 {
            bump(&mut self.counters.unknown_writes);
            return;
        }
        let lane = (offset & 3) as usize;
        if !matches!(size, 1 | 2 | 4) || lane + size > 4 {
            bump(&mut self.counters.bad_access);
            return;
        }
        let reg = offset & !3;
        if size == 4 {
            self.write_dword(mem, reg, value);
            return;
        }
        let mask = width_mask(size) << (8 * lane);
        let merged = (self.peek(reg) & !mask) | ((value << (8 * lane)) & mask);
        self.write_dword(mem, reg, merged);
    }

    fn write_dword<M: GuestMemory + ?Sized>(&mut self, mem: &mut M, reg: u32, v: u32) {
        match reg {
            CTRL => {
                self.ctrl = v & !(CTRL_RST | CTRL_PHY_RST);
                if v & CTRL_PHY_RST != 0 {
                    self.phy.reset(self.link_up);
                }
                if v & CTRL_RST != 0 {
                    bump(&mut self.counters.resets);
                    self.reset_registers();
                }
            }
            STATUS => bump(&mut self.counters.readonly_writes),
            EECD => {
                if !self.eeprom.write_eecd(v) {
                    bump(&mut self.counters.eecd_without_request);
                }
                self.count_eeprom_ops();
            }
            EERD => {
                self.eeprom.write_eerd(v);
                self.count_eeprom_ops();
            }
            CTRL_EXT => self.ctrl_ext = v,
            MDIC => self.write_mdic(v),
            ICR => self.icr &= !v,
            ITR => self.itr = v & 0xffff,
            ICS => self.icr |= v & INT_IMPLEMENTED,
            IMS => self.ims |= v & INT_IMPLEMENTED,
            IMC => self.ims &= !v,
            RCTL => self.rctl = v & 0x07ff_fffe,
            TCTL => {
                let was = self.tctl & TCTL_EN != 0;
                self.tctl = v;
                if !was && v & TCTL_EN != 0 {
                    self.process_tx(mem);
                }
            }
            TIPG => self.tipg = v & 0x3fff_ffff,
            RDBAL => self.rdbal = v,
            RDBAH => self.rdbah = v,
            RDLEN => self.rdlen = v & 0x000f_ffff,
            RDH => self.rdh = v & 0xffff,
            RDT => self.rdt = v & 0xffff,
            RDTR => self.rdtr = v & 0xffff,
            RADV => self.radv = v & 0xffff,
            TDBAL => self.tdbal = v,
            TDBAH => self.tdbah = v,
            TDLEN => self.tdlen = v & 0x000f_ffff,
            TDH => self.tdh = v & 0xffff,
            TDT => {
                self.tdt = v & 0xffff;
                self.process_tx(mem);
            }
            TIDV => self.tidv = v & 0xffff,
            TADV => self.tadv = v & 0xffff,
            RXCSUM => self.rxcsum = v & 0x3ff,
            0x5200..=0x53ff => self.mta[((reg - MTA) / 4) as usize] = v,
            0x5400..=0x547f => self.ra[((reg - RAL0) / 4) as usize] = v,
            0x5600..=0x57ff => self.vfta[((reg - VFTA) / 4) as usize] = v,
            0x4000..=0x40ff => bump(&mut self.counters.readonly_writes),
            _ => {
                if let Some(i) = SCRATCH_REGS.iter().position(|&r| r == reg) {
                    self.scratch[i] = v;
                } else {
                    bump(&mut self.counters.unknown_writes);
                }
            }
        }
    }

    /// Fold the EEPROM's own refusal counts into [`Counters`].
    fn count_eeprom_ops(&mut self) {
        let (ops, range) = self.eeprom.take_refusals();
        self.counters.eeprom_unsupported_ops =
            self.counters.eeprom_unsupported_ops.saturating_add(ops);
        self.counters.eerd_out_of_range = self.counters.eerd_out_of_range.saturating_add(range);
    }

    /// An MDIC write: decode the PHY command, run it and show the result with READY (bit 28) set, or ERROR
    /// (bit 30) for a PHY address other than 1, an opcode other than read (`0x08000000`) or write (`0x04000000`)
    /// (`netdde 0x08088930`, 16.30) or a register beyond 31. The command completes at once.
    fn write_mdic(&mut self, v: u32) {
        let reg = (v >> 16) & 0x1f;
        let addr = (v >> 21) & 0x1f;
        let op = (v >> 26) & 0x3;
        let mut out = v & 0x0fff_0000 & !0x1000_0000;
        let mut data = 0u16;
        let mut error = addr != 1;
        match op {
            2 if !error => data = self.phy.read(reg as usize),
            1 if !error => {
                if !self.phy.write(reg as usize, (v & 0xffff) as u16) {
                    bump(&mut self.counters.phy_readonly_writes);
                }
                data = (v & 0xffff) as u16;
            }
            _ => error = true,
        }
        if error {
            bump(&mut self.counters.mdic_errors);
            out |= 0x4000_0000;
        }
        out |= 0x1000_0000 | u32::from(data);
        self.mdic = out;
    }

    /// Read `size` bytes of the I/O window. Offset 0 is IOADDR, offset 4 is IODATA (unconfirmed (from memory):
    /// the type-5 driver may never use it, 16.30). A read of IODATA reads the register IOADDR selects, with the
    /// same side effects as [`E1000::mmio_read`].
    pub fn io_read(&mut self, offset: u64, size: usize) -> u32 {
        let lane = (offset & 3) as usize;
        if !matches!(size, 1 | 2 | 4) || lane + size > 4 {
            bump(&mut self.counters.bad_access);
            return 0;
        }
        let v = match offset & !3 {
            0 => self.ioaddr,
            4 => {
                if self.ioaddr >= REG_BAR_SIZE as u32 || self.ioaddr & 3 != 0 {
                    bump(&mut self.counters.io_bad_address);
                    0
                } else if size == 4 {
                    return self.read_dword(self.ioaddr);
                } else if Self::is_known(self.ioaddr) {
                    self.peek(self.ioaddr)
                } else {
                    bump(&mut self.counters.unknown_reads);
                    0
                }
            }
            _ => {
                bump(&mut self.counters.io_bad_offset);
                0
            }
        };
        (v >> (8 * lane)) & width_mask(size)
    }

    /// Write `size` bytes of the I/O window; a write of IODATA writes the register IOADDR selects.
    pub fn io_write<M: GuestMemory + ?Sized>(
        &mut self,
        mem: &mut M,
        offset: u64,
        size: usize,
        value: u32,
    ) {
        let lane = (offset & 3) as usize;
        if !matches!(size, 1 | 2 | 4) || lane + size > 4 {
            bump(&mut self.counters.bad_access);
            return;
        }
        let mask = if size == 4 {
            u32::MAX
        } else {
            width_mask(size) << (8 * lane)
        };
        match offset & !3 {
            0 => self.ioaddr = (self.ioaddr & !mask) | ((value << (8 * lane)) & mask),
            4 => {
                if self.ioaddr >= REG_BAR_SIZE as u32 || self.ioaddr & 3 != 0 {
                    bump(&mut self.counters.io_bad_address);
                } else {
                    let reg = self.ioaddr;
                    let merged = (self.peek(reg) & !mask) | ((value << (8 * lane)) & mask);
                    self.write_dword(mem, reg, if size == 4 { value } else { merged });
                }
            }
            _ => bump(&mut self.counters.io_bad_offset),
        }
    }

    /// Continue draining the transmit ring (after a kick stopped at [`MAX_TX_DESCRIPTORS_PER_KICK`] or on a full
    /// queue). A host calls it after [`E1000::take_tx`] when [`E1000::tx_pending`] has room again.
    pub fn poll_tx<M: GuestMemory + ?Sized>(&mut self, mem: &mut M) {
        self.process_tx(mem);
    }
}
