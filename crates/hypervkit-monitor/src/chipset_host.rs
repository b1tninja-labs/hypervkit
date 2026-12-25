//! The legacy chipset a [`crate::Vm`] can be given (`VmConfig::chipset`): an I/O APIC, an HPET and a CMOS RTC from
//! `hypervkit-chipset`, wired together and to the monitor. Plain data and logic, no partition: the unit tests drive it the way
//! the monitor does.
//!
//! **Every register fact lives in `hypervkit-chipset` and is unconfirmed** (that crate's README says why); the only
//! confirmed facts here are the ACPI ones (`hypervkit_boot::acpi`: the I/O APIC structure and the source override). What this
//! module adds is the wiring, and it is the author's own choices:
//!
//! - ISA interrupt *n* is I/O APIC pin *n* and GSI *n* (no source override, which ACPI 6.6 §5.2.12.5 allows: "It is assumed
//!   that the ISA interrupts will be identity-mapped into the first I/O APIC sources"). The RTC drives pin 8; an HPET timer
//!   routed to a pin drives that pin; legacy-replacement routing (timer 0 to IRQ 0, timer 1 to IRQ 8) drives pins 0 and 8.
//!   The PIT stub raises nothing.
//! - A pin driven by an edge source (an HPET one-shot or periodic timer in edge mode) is pulsed: the line is lowered, raised
//!   and lowered again, so a pin that is already high from another source still gets its edge. A pin driven by a level
//!   source (an HPET timer with its level bit set; the RTC while a flag and its enable are set) follows the source.
//! - Sizes: the I/O APIC window takes 1, 2 and 4-byte accesses and the HPET block 1, 2, 4 and 8 (the models' own rules);
//!   anything else, and any address in the device's page but outside its window, is *refused*: it reads all ones, a write is
//!   dropped and the access is counted (never a panic, never a run ended). The RTC takes byte accesses only.
//! - A delivery the I/O APIC makes with a delivery mode `WHvRequestInterrupt` has no type for (SMI, `ExtINT`, reserved) is
//!   counted and dropped; a level-triggered one then keeps its remote IRR set until an EOI for its vector arrives.
//!
//! # The legacy interrupt devices (opt-in)
//!
//! [`ChipsetHost::with_legacy`] adds, beside the three devices above, the 8254 channel 0 (`hypervkit_chipset::pit`), the
//! 8259 pair, a receive-capable 16550 at COM1 (ports 0x3F8 to 0x3FF, IRQ 4) and, when a backend is given, an ATA PIO disk
//! on the legacy primary channel (ports 0x1F0 to 0x1F7 and 0x3F6, IRQ 14). Without the call nothing here changes: the ports
//! stay with [`crate::PortBus`], [`ChipsetHost::claims_port_here`] is exactly [`ChipsetHost::claims_port`], and
//! [`ChipsetHost::sync`] does what it did. The rules, all the author's own choices:
//!
//! - **Port 0x43 is shared.** `devices::Pit` (in [`crate::PortBus`]) serves channel 2 on 0x42 and 0x61, the new model channel 0
//!   on 0x40; both see the control port. Every *write* to 0x43, of any width, reaches the old model exactly as before
//!   ([`ChipsetHost::forwards_to_bus`] says so and the caller forwards it), which acts only on a control word that selects
//!   channel 2 and ignores the rest; the new model acts only on a byte write that selects channel 0 or reads back channel 0,
//!   and counts the others as foreign. A read of 0x43 is answered by the chipset (all ones, the port is write-only); 0x40
//!   is the chipset's alone, 0x42 and 0x61 the bus's alone.
//! - **Sizes.** Every register takes byte accesses only, except the IDE data port 0x1F0, which takes 1, 2 and 4 bytes. Any
//!   other width is *refused* as the RTC's are: reads give all ones, writes are dropped, the access is counted.
//! - **Interrupt delivery.** Each [`ChipsetHost::sync`] polls the PIT, drives IRQ 4 and IRQ 14 to the line levels of their
//!   devices. It then acknowledges the PIC until it has nothing deliverable (at most [`MAX_ACKS_PER_SYNC`]), and returns one
//!   fixed, edge-triggered, physical-destination-0 request per vector acknowledged. The guest's EOI is the port write to the
//!   PIC (0x20 or 0xA0), which the next sync follows. **These lines do not reach the I/O APIC pins**, and a delivery as a
//!   fixed interrupt is a stand-in: a guest that stays in 8259 mode never writes the local APIC's EOI, so whether the
//!   platform delivers the second interrupt of a vector is **unconfirmed** (the proper route is an `ExtINT` pending event,
//!   which `hypervkit-whv` has no type for).
//!   **That stand-in does not work for a guest that never enables its local APIC** (a Multiboot kernel on the 8259 normally
//!   does not): the platform accepts the request (`Ok`) and the emulated APIC, software-disabled, drops it, while the PIC
//!   already holds the vector in service, so no second one follows (measured 2026-12-20,
//!   `docs/multiboot-cli-real-run-2026-12-20.md`). [`ChipsetHost::with_extint_delivery`] switches the legacy vectors to the
//!   route a real 8259 takes: [`ChipsetHost::sync`] neither acknowledges nor returns them. The monitor reads the vector the
//!   PIC would give ([`ChipsetHost::peek_extint`]), injects it into processor 0 as an external interrupt when the processor
//!   can take one (otherwise it asks for an interrupt-window exit), and only then is the PIC acknowledged
//!   ([`ChipsetHost::extint_injected`]). Until then a mask, a fallen level line, an EOI or a new vector base act as on a
//!   request that was never taken. A vector the processor could not take stays the next one while the PIC could still
//!   serve it, whatever higher priority request comes later ([`ChipsetHost::extint_held`]). The `VmConfig::legacy_irq`
//!   path uses it; the default of this type is unchanged.
//! - **COM1 output** is kept in [`LegacyReport::com1_output`] (at most [`COM1_OUTPUT_CAP`] bytes, the rest counted in
//!   [`LegacyReport::com1_output_dropped`]) and, as the monitor serves each port write ([`ChipsetHost::serve_port`]), also
//!   handed to the serial device of the [`PortBus`], the one `RunReport::serial`, the follow sink and the power-off scan
//!   read. **One owner**: with the legacy devices attached the 16550 here owns ports 0x3F8 to 0x3FF
//!   ([`ChipsetHost::claims_port_here`] is checked before the bus on every exit, string I/O included), so the bus's own
//!   serial device never answers a guest access and the bytes cannot arrive twice; without them nothing changes. The bus
//!   device is the shared sink and its [`crate::Uart16550::MAX_OUTPUT`] cap is the one cap: [`LegacyReport::com1_merged`]
//!   counts the bytes it kept and [`LegacyReport::com1_merge_dropped`] those it did not (past the cap).
//! - **String I/O** (`ins` and `outs`) is not wired: see the `hurd.stringio` row and the report of this change.
//!
//! Level pins need the guest's EOI. `WHvRunVpExitReasonX64ApicEoi` ("an exit caused by an APIC EOI of a level-triggered
//! interrupt", `WinHvPlatformDefs.h:2817`, `:3264-3273`, the context is the vector) exists, so [`ChipsetHost::eoi`] takes
//! it. **Whether it arrives under this partition's xApic emulation, whether it needs a property, and whether `Rip` must be
//! advanced for it have not been observed**: nothing in the Linux tests routes a level pin.

use crate::bus::{IoAccess, PortBus, merge_read};
use crate::clock::Clock;
use crate::device::{self, Device, InterruptController, InterruptSink};
use crate::devices::Uart16550;
use hypervkit_chipset::cmos_map;
use hypervkit_chipset::hpet::{self, Hpet, HpetConfig, Route};
use hypervkit_chipset::ioapic::{self, Delivery, DeliveryMode, DestMode, IoApic, PINS, Trigger};
use hypervkit_chipset::pcmisc::LegacyPc;
use hypervkit_chipset::pic::Pic8259;
use hypervkit_chipset::pit::{self, Pit8254};
use hypervkit_chipset::rtc::Rtc;
use hypervkit_chipset::uart::Uart16550Rx;
use hypervkit_chipset::{Clock as ChipsetClock, TimeSource};
use hypervkit_virtio::ata::{self, AtaCompat, AtaDisk, AtaStats};
use hypervkit_virtio::atapi::{AtapiCdrom, AtapiStats};
use hypervkit_virtio::blk::{BlkError, BlockBackend};
use hypervkit_virtio::ide::IdeChannel;
use hypervkit_whv::{DestinationMode, GuestMemory, InterruptControl, InterruptType, TriggerMode};
use std::any::Any;
use std::fmt;
use std::sync::Arc;
use std::time::Duration;

/// Guest-physical base of the I/O APIC (the value of `hypervkit_chipset::ioapic::MMIO_BASE`, the MADT entry's address).
pub const IOAPIC_BASE: u64 = ioapic::MMIO_BASE;
/// Guest-physical base of the HPET block.
pub const HPET_BASE: u64 = hpet::MMIO_BASE;
/// The ISA interrupt the RTC drives (the conventional one; unconfirmed, as the RTC model is).
pub const RTC_PIN: u8 = 8;
/// The pages a device owns: an access anywhere in one is the device's (served or refused), not an unclaimed address.
const PAGE: u64 = 0x1000;
/// The closest together two chipset wake-ups are scheduled. A hostile guest can program a periodic HPET timer with a
/// period of a few ticks; the monitor then wakes at most this often for it.
pub const MIN_WAKE_INTERVAL: Duration = Duration::from_micros(100);
/// The I/O APIC's input count as a pin number.
const PIN_COUNT: u8 = 24;
const _: () = assert!(PIN_COUNT as usize == PINS);
/// Most log lines kept.
const LOG_LIMIT: usize = 100;
/// The most COM1 output bytes the legacy UART's capture keeps; the rest are counted, not kept (the host's choice, the
/// same as the 4 MiB of the serial port on the bus).
pub const COM1_OUTPUT_CAP: usize = 4 << 20;
/// The most interrupt acknowledges one [`ChipsetHost::sync`] makes. A guest in the 8259's automatic-EOI mode could
/// otherwise drain every pending line in one pass; with this cap the rest wait for the next sync.
pub const MAX_ACKS_PER_SYNC: usize = 16;
/// The PIC input the primary IDE channel drives.
pub const IDE_IRQ: u8 = 14;
/// The ISA lines of the legacy devices.
const PIT_IRQ: u8 = 0;

/// The I/O APIC input the receiving COM1 drives (ISA interrupt 4, identity mapped).
pub const COM1_PIN: u8 = Uart16550Rx::IRQ;

/// The disk behind the legacy IDE channel: any [`BlockBackend`] that can move between threads, behind one type so that
/// [`ChipsetHost`] needs no type parameter.
pub struct IdeBackend(Box<dyn BlockBackend + Send>);

impl IdeBackend {
    /// Wraps `backend`.
    pub fn new(backend: impl BlockBackend + Send + 'static) -> Self {
        Self(Box::new(backend))
    }
}

impl fmt::Debug for IdeBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("IdeBackend")
    }
}

impl BlockBackend for IdeBackend {
    fn len_sectors(&self) -> u64 {
        self.0.len_sectors()
    }
    fn read(&mut self, sector: u64, buf: &mut [u8]) -> Result<(), BlkError> {
        self.0.read(sector, buf)
    }
    fn write(&mut self, sector: u64, data: &[u8]) -> Result<(), BlkError> {
        self.0.write(sector, data)
    }
    fn flush(&mut self) -> Result<(), BlkError> {
        self.0.flush()
    }
    fn read_only(&self) -> bool {
        self.0.read_only()
    }
}

/// The monitor clock as the chipset models read it.
struct ModelClock(Arc<dyn Clock>);

impl ChipsetClock for ModelClock {
    fn now_ns(&self) -> u64 {
        u64::try_from(self.0.now().as_nanos()).unwrap_or(u64::MAX)
    }
}

/// Wall time for the RTC: a base fixed at construction plus the monitor clock, so that it moves with the clock a test sets.
struct WallTime {
    clock: Arc<dyn Clock>,
    base_seconds: i64,
}

impl WallTime {
    fn total_ns(&self) -> u128 {
        self.clock.now().as_nanos()
    }
}

impl TimeSource for WallTime {
    fn unix_seconds(&self) -> i64 {
        let whole = i64::try_from(self.total_ns() / 1_000_000_000).unwrap_or(i64::MAX);
        self.base_seconds.saturating_add(whole)
    }

    fn subsec_nanos(&self) -> u32 {
        u32::try_from(self.total_ns() % 1_000_000_000).unwrap_or(0)
    }
}

/// Makes the [`IdeBackend`] of a `VmConfig` when the monitor is built: a factory rather than the backend so that the config
/// stays `Clone` (every clone builds its own disk).
#[derive(Clone)]
pub struct IdeFactory(Arc<dyn Fn() -> IdeBackend + Send + Sync>);

impl IdeFactory {
    /// A factory from a closure that makes a fresh backend each time.
    pub fn new(make: impl Fn() -> IdeBackend + Send + Sync + 'static) -> Self {
        Self(Arc::new(make))
    }

    /// Makes one backend.
    #[must_use]
    pub fn make(&self) -> IdeBackend {
        (self.0)()
    }
}

impl fmt::Debug for IdeFactory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("IdeFactory")
    }
}

/// What the chipset did, counted over the life of the [`crate::Vm`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ChipsetReport {
    /// Memory accesses served by the I/O APIC.
    pub ioapic_accesses: u32,
    /// Memory accesses served by the HPET.
    pub hpet_accesses: u32,
    /// Port accesses served by the RTC.
    pub rtc_accesses: u32,
    /// Accesses refused (hostile size, alignment or a hole in a device page).
    pub refused: u32,
    /// Interrupts the I/O APIC delivered (as requests to the platform).
    pub ioapic_deliveries: u32,
    /// Of those, level-triggered.
    pub level_deliveries: u32,
    /// Message interrupts the HPET sent directly (FSB delivery).
    pub hpet_messages: u32,
    /// Timer interrupts the HPET fired.
    pub hpet_fires: u32,
    /// Fires and deliveries that went nowhere (a pin the I/O APIC lacks, a delivery mode the platform has no type for, an
    /// undecodable message).
    pub dropped: u32,
    /// Interrupt requests the platform refused.
    pub request_failures: u32,
    /// Guest EOIs of level-triggered interrupts the monitor was told about.
    pub eois: u32,
    /// The raw redirection entries that were not masked at the end of the run, by pin.
    pub ioapic_entries: Vec<(u8, u64)>,
    /// The HPET main counter at the end of the run.
    pub hpet_counter: u64,
    /// The first events, one line each.
    pub log: Vec<String>,
    /// The legacy devices' counters; `None` unless [`ChipsetHost::with_legacy`] attached them.
    pub legacy: Option<LegacyReport>,
    /// The receiving COM1's counters; `None` unless [`ChipsetHost::with_com1_receiver`] attached it.
    pub com1: Option<Com1Report>,
}

/// What the receiving COM1 on the I/O APIC did (see [`ChipsetHost::with_com1_receiver`]); all of them saturate.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Com1Report {
    /// Port accesses served.
    pub uart_accesses: u32,
    /// Times the interrupt line to pin 4 went up.
    pub irq_edges: u32,
    /// Bytes the guest transmitted.
    pub tx_total: u64,
    /// Input bytes the host queued.
    pub input_accepted: u64,
    /// Input bytes refused because the queue was at `Uart16550Rx::INPUT_CAP`.
    pub input_dropped: u64,
}

/// What the legacy interrupt devices did (see the module documentation).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LegacyReport {
    /// Port accesses served by the 8259 pair.
    pub pic_accesses: u32,
    /// Port accesses served by the PIT's channel 0 (0x40 and 0x43).
    pub pit_accesses: u32,
    /// Port accesses served by COM1.
    pub uart_accesses: u32,
    /// Port accesses served by the IDE channel.
    pub ide_accesses: u32,
    /// Writes to 0x43 the caller was told to forward to the channel-2 model on the bus.
    pub pit_shared_writes: u32,
    /// Interrupt vectors the PIC acknowledged: turned into platform requests, or injected.
    pub pic_deliveries: u32,
    /// The last vector acknowledged.
    pub last_vector: Option<u8>,
    /// The vector the PIC would answer for IRQ 0 now (`None` before it is initialised).
    pub irq0_vector: Option<u8>,
    /// The vector the PIC would answer for IRQ 4.
    pub irq4_vector: Option<u8>,
    /// The vector the PIC would answer for IRQ 14.
    pub irq14_vector: Option<u8>,
    /// Rising edges of the IDE interrupt line.
    pub ide_irqs: u32,
    /// Timer edges the PIT reported.
    pub pit_edges: u64,
    /// Period ends the PIT folded into an edge already pending.
    pub pit_coalesced: u64,
    /// Control words that did not select channel 0.
    pub pit_foreign: u64,
    /// Bytes the guest transmitted on COM1.
    pub com1_tx_total: u64,
    /// The transmitted bytes kept, at most [`COM1_OUTPUT_CAP`].
    pub com1_output: Vec<u8>,
    /// Transmitted bytes not kept for want of room.
    pub com1_output_dropped: u64,
    /// Transmitted bytes the serial path of the port bus kept (the `RunReport::serial` bytes that came from COM1 here).
    pub com1_merged: u64,
    /// Transmitted bytes the serial path did not keep (its cap was reached, or the unmerged buffer of a caller that never merges overflowed).
    pub com1_merge_dropped: u64,
    /// Input bytes the host queued for COM1.
    pub com1_input_accepted: u64,
    /// Input bytes refused because the queue was at `Uart16550Rx::INPUT_CAP`.
    pub com1_input_dropped: u64,
    /// The IDE model's counters; `None` when no disk is attached.
    pub ide: Option<AtaStats>,
    /// The CD-ROM model's counters; `None` when none is attached.
    pub ide_cdrom: Option<AtapiStats>,
    /// The [`AtaCompat`] level the IDE disk was built with; `AtaCompat::Strict` (the default) when there is none.
    pub ide_compat: AtaCompat,
    /// What the external-interrupt route did; `None` unless [`ChipsetHost::with_extint_delivery`] was used.
    pub extint: Option<ExtIntReport>,
}

/// The external-interrupt route's counters (see [`ChipsetHost::with_extint_delivery`]); all of them saturate.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ExtIntReport {
    /// Vectors injected as a pending external interrupt.
    pub injected: u32,
    /// Times the processor could not take the interrupt (`RFLAGS.IF` clear, an interrupt shadow, or an interruption already
    /// pending) and an interrupt-window exit was asked for instead.
    pub deferred: u32,
    /// Interrupt-window exits the platform delivered.
    pub window_exits: u32,
    /// Times the monitor cancelled processor 0 so that it could inject (the processor was running or halted, so its registers
    /// could not be written).
    pub stops_requested: u32,
    /// Injections the platform refused (a register read or write that failed).
    pub failures: u32,
}

impl ExtIntReport {
    /// The one report line (no trailing newline).
    #[must_use]
    pub fn text(&self) -> String {
        format!(
            "chipset legacy extint: injected {} deferred {} window exits {} stops requested {} failures {}",
            self.injected, self.deferred, self.window_exits, self.stops_requested, self.failures
        )
    }
}

/// The I/O APIC, the HPET and the RTC, and the lines between them.
pub struct ChipsetHost {
    clock: Arc<dyn Clock>,
    ioapic: IoApic,
    hpet: Hpet,
    rtc: Rtc,
    /// Pins the level sources hold high now.
    held: u32,
    /// Interrupts produced by a register access and not yet taken.
    pending: Vec<InterruptControl>,
    /// Clock time of the last [`ChipsetHost::sync`].
    last_sync: Duration,
    stats: ChipsetReport,
    legacy: Option<Box<Legacy>>,
    com1: Option<Box<Com1>>,
    /// The RTC's ports are left to the port bus (see [`ChipsetHost::without_rtc`]).
    no_rtc: bool,
}

/// The receiving COM1 on the I/O APIC (see [`ChipsetHost::with_com1_receiver`]).
struct Com1 {
    uart: Uart16550Rx,
    /// The level pin 4 was last driven to.
    line: bool,
    counts: Com1Report,
}

/// The opt-in legacy devices.
struct Legacy {
    pic: Pic8259,
    pit: Pit8254,
    uart: Uart16550Rx,
    /// The primary IDE channel: the disk (device 0) and the CD-ROM (device 1). `None` when there is neither.
    ide: Option<IdeChannel<IdeBackend, IdeBackend>>,
    /// The small PC platform devices (8042, port 0x92, DMA and VGA register stubs); see [`ChipsetHost::with_legacy_pc`].
    pc: Option<LegacyPc>,
    /// The compatibility level the disk was built with (for the report).
    ide_compat: AtaCompat,
    ide_line: bool,
    /// A network card's interrupt: its PC IRQ and the level the monitor last gave it ([`ChipsetHost::with_nic_irq`]).
    nic_irq: Option<u8>,
    nic_line: bool,
    nic_prev: bool,
    nic_irqs: u32,
    out: Vec<u8>,
    out_dropped: u64,
    /// Transmitted bytes the serial path of the bus has not been given yet (what one access produced, unless the caller
    /// never merges: at most [`COM1_OUTPUT_CAP`]).
    pending: Vec<u8>,
    /// Bytes `pending` had no room for, not yet counted in `com1_merge_dropped`.
    pending_lost: u64,
    counts: LegacyReport,
    /// The external-interrupt route (see [`ChipsetHost::with_extint_delivery`]); `None` delivers through the local APIC.
    extint: Option<ExtInt>,
}

/// The external-interrupt route's state.
#[derive(Default)]
struct ExtInt {
    /// The line that was waiting when the processor could not take it: it goes next, ahead of a higher priority request
    /// that comes later (see [`ChipsetHost::extint_held`]).
    held: Option<u8>,
    /// An interrupt-window exit has been asked for and has not come yet.
    window_armed: bool,
    counts: ExtIntReport,
}

impl Legacy {
    /// Forgets the interrupt-window request when the PIC has nothing left to give: left armed it would throttle the cancel
    /// for the next vector (see [`ChipsetHost::extint_injected`]).
    fn settle_extint(&mut self) {
        if let Some(e) = self.extint.as_mut() {
            if !self.pic.intr_pending() {
                e.window_armed = false;
            }
            // Masked, fallen or blocked since: it was never taken.
            if e.held
                .is_some_and(|irq| self.pic.servable_vector(irq).is_none())
            {
                e.held = None;
            }
        }
    }

    /// The line and vector processor 0 is due: the held one, else the one the PIC would give.
    fn offered(&self) -> Option<(u8, u8)> {
        let e = self.extint.as_ref()?;
        let irq = e.held.or_else(|| self.pic.next_irq())?;
        Some((irq, self.pic.servable_vector(irq)?))
    }

    fn claims(&self, port: u16) -> bool {
        Pic8259::claims(port)
            || Pit8254::claims(port)
            || Uart16550Rx::claims(port)
            || (self.pc.is_some() && LegacyPc::claims(port))
            || (self.ide.is_some()
                && matches!(port, ata::REG_DATA..=ata::REG_STATUS | ata::REG_ALT_STATUS))
    }

    /// Moves what the UART transmitted into the capture.
    fn drain_tx(&mut self) {
        for byte in self.uart.take_output() {
            if self.out.len() < COM1_OUTPUT_CAP {
                self.out.push(byte);
            } else {
                self.out_dropped = self.out_dropped.saturating_add(1);
            }
            if self.pending.len() < COM1_OUTPUT_CAP {
                self.pending.push(byte);
            } else {
                self.pending_lost = self.pending_lost.saturating_add(1);
            }
        }
    }
}

impl ChipsetHost {
    /// A chipset reading time from `clock`; the RTC's calendar starts at `wall_seconds` (Unix seconds) and follows `clock`.
    #[must_use]
    pub fn new(clock: Arc<dyn Clock>, wall_seconds: i64) -> Self {
        let model_clock: Arc<dyn ChipsetClock> = Arc::new(ModelClock(clock.clone()));
        let wall: Arc<dyn TimeSource> = Arc::new(WallTime {
            clock: clock.clone(),
            base_seconds: wall_seconds,
        });
        Self {
            ioapic: IoApic::new(),
            hpet: Hpet::new(model_clock, HpetConfig::default()),
            rtc: Rtc::new(wall),
            held: 0,
            pending: Vec::new(),
            last_sync: Duration::ZERO,
            stats: ChipsetReport::default(),
            legacy: None,
            com1: None,
            no_rtc: false,
            clock,
        }
    }

    /// Attaches the legacy interrupt devices (see the module documentation): the PIT's channel 0, the 8259 pair and COM1,
    /// and, when `ide` is given, an ATA disk on the primary channel. `com1_input` is queued for the guest to read (what does
    /// not fit in `Uart16550Rx::INPUT_CAP` is counted as dropped).
    #[must_use]
    pub fn with_legacy(self, ide: Option<IdeBackend>, com1_input: &[u8]) -> Self {
        self.with_legacy_compat(ide, com1_input, AtaCompat::Strict)
    }

    /// [`ChipsetHost::with_legacy`] with the [`AtaCompat`] level of the IDE disk (`AtaCompat::Strict` is what `with_legacy`
    /// uses; the level has no effect without a disk).
    #[must_use]
    pub fn with_legacy_compat(
        self,
        ide: Option<IdeBackend>,
        com1_input: &[u8],
        ide_compat: AtaCompat,
    ) -> Self {
        self.with_legacy_ide(ide, None, com1_input, ide_compat)
    }

    /// [`ChipsetHost::with_legacy_compat`] with an ATAPI CD-ROM over `cdrom` as device 1 of the primary channel
    /// ([`IdeChannel`], whose behaviour is **unconfirmed**). With neither a disk nor a CD-ROM the IDE ports are not
    /// claimed; with no CD-ROM the disk behaves exactly as it does alone.
    #[must_use]
    pub fn with_legacy_ide(
        mut self,
        ide: Option<IdeBackend>,
        cdrom: Option<IdeBackend>,
        com1_input: &[u8],
        ide_compat: AtaCompat,
    ) -> Self {
        let disk = ide.map(|backend| AtaDisk::with_compat(backend, ide_compat));
        let cdrom = cdrom.map(AtapiCdrom::new);
        // The level of a disk that is not there is the default, so that the report does not claim one.
        let ide_compat = if disk.is_some() {
            ide_compat
        } else {
            AtaCompat::Strict
        };
        let channel = (disk.is_some() || cdrom.is_some()).then(|| IdeChannel::new(disk, cdrom));
        let model_clock: Arc<dyn ChipsetClock> = Arc::new(ModelClock(self.clock.clone()));
        let mut uart = Uart16550Rx::new();
        uart.push_input_slice(com1_input);
        self.legacy = Some(Box::new(Legacy {
            pic: Pic8259::new(),
            pit: Pit8254::new(model_clock),
            uart,
            ide: channel,
            pc: None,
            ide_compat,
            ide_line: false,
            nic_irq: None,
            nic_line: false,
            nic_prev: false,
            nic_irqs: 0,
            out: Vec::new(),
            out_dropped: 0,
            pending: Vec::new(),
            pending_lost: 0,
            counts: LegacyReport::default(),
            extint: None,
        }));
        self
    }

    /// Adds the small PC platform devices a Multiboot or BSD-era kernel probes at boot (see `hypervkit_chipset::pcmisc`): the
    /// 8042 keyboard controller (0x60, 0x64) with the A20 gate, system control port A (0x92), the 8237 DMA and page register
    /// stubs (0x00 to 0x0F, 0x80 to 0x8F, 0xC0 to 0xDE) and the VGA register stubs (0x3B4 to 0x3DA), and fills the RTC's CMOS
    /// RAM with the memory-size, floppy, equipment and shutdown bytes of a guest with `ram_bytes` of RAM
    /// (`hypervkit_chipset::cmos_map`). Does nothing without [`ChipsetHost::with_legacy`], so the Linux path, which never
    /// attaches the legacy devices, is unchanged. No interrupt is ever raised by these devices. A reset request is recorded
    /// ([`ChipsetHost::pc_reset_requested`]) and nothing more.
    #[must_use]
    pub fn with_legacy_pc(mut self, ram_bytes: u64) -> Self {
        if let Some(l) = self.legacy.as_mut() {
            l.pc = Some(LegacyPc::new());
            self.rtc.load_nvram(&cmos_map::image(ram_bytes));
        }
        self
    }

    /// Gives a network card's interrupt line to PC IRQ `irq` of the 8259 pair, as a **level** input (a level source the guest
    /// never configures: `Pic8259::set_level_triggered`). Does nothing without [`ChipsetHost::with_legacy`]. The monitor then
    /// drives the line with [`ChipsetHost::set_nic_line`]. `docs/targets/legacy.md` 16.32 step 4.
    #[must_use]
    pub fn with_nic_irq(mut self, irq: u8) -> Self {
        if let Some(l) = self.legacy.as_mut() {
            l.pic.set_level_triggered(irq);
            l.nic_irq = Some(irq);
        }
        self
    }

    /// The level of the card's interrupt line, taken at the next [`ChipsetHost::sync`]. Ignored without
    /// [`ChipsetHost::with_nic_irq`].
    pub fn set_nic_line(&mut self, level: bool) {
        if let Some(l) = self.legacy.as_mut() {
            if l.nic_irq.is_some() {
                l.nic_line = level;
            }
        }
    }

    /// Rising edges of the card's interrupt line seen by [`ChipsetHost::sync`] (saturating).
    #[must_use]
    pub fn nic_irqs(&self) -> u32 {
        self.legacy.as_ref().map_or(0, |l| l.nic_irqs)
    }

    /// The small PC devices, when [`ChipsetHost::with_legacy_pc`] attached them.
    #[must_use]
    pub fn legacy_pc(&self) -> Option<&LegacyPc> {
        self.legacy.as_ref().and_then(|l| l.pc.as_ref())
    }

    /// Whether the guest asked for a reset through the 8042 or port 0x92 (false without the small PC devices).
    #[must_use]
    pub fn pc_reset_requested(&self) -> bool {
        self.legacy_pc().is_some_and(LegacyPc::reset_requested)
    }

    /// Delivers the legacy PIC's vectors as **external interrupts** instead of local-APIC requests (see the module
    /// documentation). [`ChipsetHost::sync`] then no longer returns them; the monitor takes them with
    /// [`ChipsetHost::peek_extint`] and [`ChipsetHost::extint_injected`]. Does nothing without
    /// [`ChipsetHost::with_legacy`].
    #[must_use]
    pub fn with_extint_delivery(mut self) -> Self {
        if let Some(l) = self.legacy.as_mut() {
            l.extint = Some(ExtInt::default());
        }
        self
    }

    /// The vector waiting for processor 0, if the external-interrupt route is on and the PIC has one to give: the one
    /// [`ChipsetHost::extint_held`] kept, else the highest priority one. The PIC has not acknowledged it yet.
    #[must_use]
    pub fn peek_extint(&self) -> Option<u8> {
        self.legacy
            .as_ref()
            .and_then(|l| l.offered())
            .map(|(_, vector)| vector)
    }

    /// Processor 0 could not take the vector [`ChipsetHost::peek_extint`] gave: it stays the next one while the PIC could
    /// still serve it, whatever arrives later. Nothing is acknowledged.
    ///
    /// A real processor takes a request within microseconds of `sti`; this one is reached only when the monitor stops it,
    /// about 60 times a second, against a timer of 100 Hz. Choosing by priority at that late moment would find IRQ 0 there
    /// every time and starve every other line (`docs/targets/legacy.md` 16.80).
    pub fn extint_held(&mut self) {
        let Some(l) = self.legacy.as_mut() else {
            return;
        };
        let offered = l.offered().map(|(irq, _)| irq);
        if let Some(e) = l.extint.as_mut() {
            e.held = offered;
        }
    }

    /// Whether an interrupt-window exit has been asked for and has not come.
    #[must_use]
    pub fn extint_window_armed(&self) -> bool {
        self.legacy
            .as_ref()
            .and_then(|l| l.extint.as_ref())
            .is_some_and(|e| e.window_armed)
    }

    /// The monitor injected the vector [`ChipsetHost::peek_extint`] gave: acknowledges it at the PIC and counts it. Call it
    /// with no guest access or [`ChipsetHost::sync`] in between, so that both name the same interrupt.
    pub fn extint_injected(&mut self) {
        let Some(l) = self.legacy.as_mut() else {
            return;
        };
        let offered = l.offered();
        let Some(e) = l.extint.as_mut() else {
            return;
        };
        e.held = None;
        if let Some(vector) = offered.and_then(|(irq, _)| l.pic.acknowledge_irq(irq)) {
            l.counts.pic_deliveries = l.counts.pic_deliveries.saturating_add(1);
            l.counts.last_vector = Some(vector);
        }
        e.counts.injected = e.counts.injected.saturating_add(1);
        // The request for a window was for the vector now delivered, and no window exit is observed to spend it
        // (`docs/hurd-r6-gnumach-boot-2026-12-20.md`): left armed it throttled every later cancel to one in 10 ms and
        // gnumach's 100 Hz tick arrived at about 65 Hz. A vector still waiting asks again (`deliver_extint`).
        e.window_armed = false;
    }

    /// The processor could not take the waiting vector and the monitor asked for an interrupt-window exit.
    pub fn extint_deferred(&mut self) {
        if let Some(e) = self.legacy.as_mut().and_then(|l| l.extint.as_mut()) {
            e.window_armed = true;
            e.counts.deferred = e.counts.deferred.saturating_add(1);
        }
    }

    /// An interrupt-window exit arrived (the request is spent).
    pub fn extint_window_exit(&mut self) {
        if let Some(e) = self.legacy.as_mut().and_then(|l| l.extint.as_mut()) {
            e.window_armed = false;
            e.counts.window_exits = e.counts.window_exits.saturating_add(1);
        }
    }

    /// The monitor cancelled processor 0 so that it could inject.
    pub fn extint_stop_requested(&mut self) {
        if let Some(e) = self.legacy.as_mut().and_then(|l| l.extint.as_mut()) {
            e.counts.stops_requested = e.counts.stops_requested.saturating_add(1);
        }
    }

    /// A register read or write of an injection failed.
    pub fn extint_failed(&mut self, why: &str) {
        if let Some(e) = self.legacy.as_mut().and_then(|l| l.extint.as_mut()) {
            e.counts.failures = e.counts.failures.saturating_add(1);
        }
        self.note(format!("external interrupt injection failed: {why}"));
    }

    /// Queues console input for the guest to read on COM1; returns how many bytes were accepted (all of them unless the
    /// queue is full, 0 when no receiving COM1 is attached, neither the legacy one nor
    /// [`ChipsetHost::with_com1_receiver`]'s). The interrupt follows at the next [`ChipsetHost::sync`].
    pub fn push_com1_input(&mut self, bytes: &[u8]) -> usize {
        self.com1_uart()
            .map_or(0, |uart| uart.push_input_slice(bytes))
    }

    fn com1_uart(&mut self) -> Option<&mut Uart16550Rx> {
        match (self.legacy.as_mut(), self.com1.as_mut()) {
            (Some(l), _) => Some(&mut l.uart),
            (None, Some(c)) => Some(&mut c.uart),
            (None, None) => None,
        }
    }

    /// Bytes waiting in COM1's host-side receive queue (0 without a receiving COM1).
    #[must_use]
    pub fn com1_queued_input(&self) -> usize {
        let legacy = self.legacy.as_ref().map(|l| &l.uart);
        legacy
            .or_else(|| self.com1.as_ref().map(|c| &c.uart))
            .map_or(0, Uart16550Rx::queued_input)
    }

    /// Whether `port` is the chipset's on this host: the RTC's, and the legacy devices' when attached (the IDE ports only
    /// with a disk). Without [`ChipsetHost::with_legacy`] this is [`ChipsetHost::claims_port`].
    #[must_use]
    pub fn claims_port_here(&self, port: u16) -> bool {
        (Self::claims_port(port) && !self.no_rtc)
            || self.legacy.as_ref().is_some_and(|l| l.claims(port))
            || (self.com1.is_some() && Uart16550Rx::claims(port))
    }

    /// Adds a receive-capable 16550 at COM1 (ports 0x3F8 to 0x3FF) whose interrupt line drives I/O APIC input 4
    /// ([`COM1_PIN`]), for a guest that uses the I/O APIC and has no 8259 (the Linux boot path). The bytes the guest
    /// transmits still reach the serial device of the port bus, as with [`ChipsetHost::with_legacy`]. Do not use it
    /// together with [`ChipsetHost::with_legacy`], which has its own COM1 on the 8259: the call then does nothing.
    #[must_use]
    pub fn with_com1_receiver(mut self) -> Self {
        if self.legacy.is_none() {
            self.com1 = Some(Box::new(Com1 {
                uart: Uart16550Rx::new(),
                line: false,
                counts: Com1Report::default(),
            }));
        }
        self
    }

    /// Leaves ports 0x70 and 0x71 to the port bus, whose CMOS stub reads zero: a guest given this chipset for its serial
    /// interrupt is not also handed the host's time.
    #[must_use]
    pub fn without_rtc(mut self) -> Self {
        self.no_rtc = true;
        self
    }

    /// The monitor's entry for a port exit the chipset owns ([`ChipsetHost::claims_port_here`]): counts the access on `bus`
    /// once, serves it ([`ChipsetHost::port_io`]) and, for a write to the shared control port 0x43, gives the same write
    /// to the channel-2 model on `bus` as well. Returns the new `rax`.
    pub fn serve_port(&mut self, bus: &mut PortBus, port: u16, access: IoAccess, rax: u64) -> u64 {
        bus.count(port);
        if self.forwards_to_bus(port, access) {
            bus.write_sized(
                port,
                access.size,
                u32::try_from(rax & 0xffff_ffff).unwrap_or(0),
            );
        }
        let rax = self.port_io(port, access, rax);
        if access.write {
            self.merge_com1(bus);
        }
        rax
    }

    /// Gives the serial device of `bus` the COM1 bytes transmitted since the last call, in order, and counts what it kept
    /// and what it refused (see the module documentation). Nothing without the legacy devices.
    fn merge_com1(&mut self, bus: &mut PortBus) {
        if let Some(com1) = self.com1.as_mut() {
            // Drained after every write, so this holds at most the byte that write sent.
            for byte in com1.uart.take_output() {
                bus.write_sized(Uart16550::BASE, 1, u32::from(byte));
            }
        }
        let Some(l) = self.legacy.as_mut() else {
            return;
        };
        if l.pending.is_empty() && l.pending_lost == 0 {
            return;
        }
        let fresh = std::mem::take(&mut l.pending);
        let lost = std::mem::take(&mut l.pending_lost);
        let (total, refused) = (bus.uart().total_written(), bus.uart().dropped());
        for &byte in &fresh {
            bus.write_sized(Uart16550::BASE, 1, u32::from(byte));
        }
        let sent = fresh.len() as u64;
        let taken = bus.uart().total_written().saturating_sub(total);
        let capped = bus.uart().dropped().saturating_sub(refused);
        let counts = &mut l.counts;
        counts.com1_merged = counts
            .com1_merged
            .saturating_add(taken.saturating_sub(capped));
        counts.com1_merge_dropped = counts.com1_merge_dropped.saturating_add(
            capped
                .saturating_add(sent.saturating_sub(taken))
                .saturating_add(lost),
        );
    }

    /// Whether an access to `port` must also be given to the port bus: a write to the PIT's control port 0x43 when the
    /// legacy devices are attached, because channel 2 lives there (the sharing rule is in the module documentation). The
    /// caller performs that write with `PortBus::write_sized` and counts the access once.
    #[must_use]
    pub fn forwards_to_bus(&mut self, port: u16, access: IoAccess) -> bool {
        let Some(legacy) = self.legacy.as_mut() else {
            return false;
        };
        let forward = access.write && port == pit::CONTROL;
        if forward {
            legacy.counts.pit_shared_writes = legacy.counts.pit_shared_writes.saturating_add(1);
        }
        forward
    }

    /// Whether `gpa` is in the page of the I/O APIC or of the HPET.
    #[must_use]
    pub fn claims_mmio(gpa: u64) -> bool {
        Self::in_page(IOAPIC_BASE, gpa) || Self::in_page(HPET_BASE, gpa)
    }

    fn in_page(base: u64, gpa: u64) -> bool {
        gpa.checked_sub(base).is_some_and(|off| off < PAGE)
    }

    /// Whether `port` is the RTC's (0x70 and 0x71).
    #[must_use]
    pub fn claims_port(port: u16) -> bool {
        Rtc::claims(port)
    }

    fn note(&mut self, line: String) {
        if self.stats.log.len() < LOG_LIMIT {
            self.stats.log.push(line);
        }
    }

    fn refuse(&mut self, what: &str, at: u64, size: usize) {
        self.stats.refused = self.stats.refused.saturating_add(1);
        self.note(format!("refused {what} of {size} bytes at {at:#x}"));
    }

    /// A load of `size` bytes from `gpa`. `None` when no chipset device has the page; otherwise the value, all ones of the
    /// access width for a refused access.
    pub fn mmio_read(&mut self, gpa: u64, size: usize) -> Option<u64> {
        let ones = match size {
            1 => 0xff,
            2 => 0xffff,
            4 => 0xffff_ffff,
            _ => u64::MAX,
        };
        if Self::in_page(IOAPIC_BASE, gpa) {
            let off = gpa - IOAPIC_BASE;
            if off >= ioapic::MMIO_SIZE || !matches!(size, 1 | 2 | 4) {
                self.refuse("read", gpa, size);
                return Some(ones);
            }
            self.stats.ioapic_accesses = self.stats.ioapic_accesses.saturating_add(1);
            return Some(u64::from(self.ioapic.mmio_read(off, size)) & ones);
        }
        if Self::in_page(HPET_BASE, gpa) {
            let off = gpa - HPET_BASE;
            if off >= hpet::MMIO_SIZE || !matches!(size, 1 | 2 | 4 | 8) || off % size as u64 != 0 {
                self.refuse("read", gpa, size);
                return Some(ones);
            }
            self.stats.hpet_accesses = self.stats.hpet_accesses.saturating_add(1);
            return Some(self.hpet.mmio_read(off, size) & ones);
        }
        None
    }

    /// A store of the low `size` bytes of `value` to `gpa`. False when no chipset device has the page; true when the access
    /// was served or refused.
    pub fn mmio_write(&mut self, gpa: u64, size: usize, value: u64) -> bool {
        let value = match size {
            1 => value & 0xff,
            2 => value & 0xffff,
            4 => value & 0xffff_ffff,
            _ => value,
        };
        if Self::in_page(IOAPIC_BASE, gpa) {
            let off = gpa - IOAPIC_BASE;
            if off >= ioapic::MMIO_SIZE || !matches!(size, 1 | 2 | 4) {
                self.refuse("write", gpa, size);
                return true;
            }
            self.stats.ioapic_accesses = self.stats.ioapic_accesses.saturating_add(1);
            let released = self
                .ioapic
                .mmio_write(off, size, u32::try_from(value).unwrap_or(0));
            if let Some(delivery) = released {
                self.queue(delivery);
            }
            return true;
        }
        if Self::in_page(HPET_BASE, gpa) {
            let off = gpa - HPET_BASE;
            if off >= hpet::MMIO_SIZE || !matches!(size, 1 | 2 | 4 | 8) || off % size as u64 != 0 {
                self.refuse("write", gpa, size);
                return true;
            }
            self.stats.hpet_accesses = self.stats.hpet_accesses.saturating_add(1);
            self.hpet.mmio_write(off, size, value);
            return true;
        }
        false
    }

    /// An `in` or `out` on the chipset's ports against `rax`; returns the new `rax`. The RTC takes byte accesses only; the
    /// legacy devices' rules (when attached) are in the module documentation.
    pub fn port_io(&mut self, port: u16, access: IoAccess, rax: u64) -> u64 {
        if self.legacy.as_ref().is_some_and(|l| l.claims(port)) {
            return self.legacy_port_io(port, access, rax);
        }
        if self.com1.is_some() && Uart16550Rx::claims(port) {
            return self.com1_port_io(port, access, rax);
        }
        if access.size != 1 {
            return self.refuse_port(port, access, rax);
        }
        self.stats.rtc_accesses = self.stats.rtc_accesses.saturating_add(1);
        if access.write {
            self.rtc.write(port, rax.to_le_bytes()[0]);
            rax
        } else {
            let value = self.rtc.read(port).map_or(access.mask(), u32::from);
            merge_read(rax, value, access)
        }
    }

    /// An access to the receiving COM1: bytes only, any other width is refused.
    fn com1_port_io(&mut self, port: u16, access: IoAccess, rax: u64) -> u64 {
        if access.size != 1 {
            return self.refuse_port(port, access, rax);
        }
        let Some(com1) = self.com1.as_mut() else {
            return rax;
        };
        com1.counts.uart_accesses = com1.counts.uart_accesses.saturating_add(1);
        if access.write {
            com1.uart.io_write(port, rax.to_le_bytes()[0]);
            rax
        } else {
            let value = com1.uart.io_read(port).map_or(access.mask(), u32::from);
            merge_read(rax, value, access)
        }
    }

    /// Drives I/O APIC input 4 to the level of the receiving COM1's interrupt line.
    fn sync_com1(&mut self) {
        let Some(com1) = self.com1.as_mut() else {
            return;
        };
        let level = com1.uart.irq_level();
        if level == com1.line {
            return;
        }
        com1.line = level;
        if level {
            com1.counts.irq_edges = com1.counts.irq_edges.saturating_add(1);
            if let Some(delivery) = self.ioapic.assert_irq(COM1_PIN) {
                self.queue(delivery);
            }
        } else {
            self.ioapic.deassert_irq(COM1_PIN);
        }
    }

    /// A refused port access: a read gives all ones of the width, a write is dropped.
    fn refuse_port(&mut self, port: u16, access: IoAccess, rax: u64) -> u64 {
        self.refuse(
            if access.write { "out" } else { "in" },
            u64::from(port),
            usize::from(access.size),
        );
        if access.write {
            rax
        } else {
            merge_read(rax, access.mask(), access)
        }
    }

    fn legacy_port_io(&mut self, port: u16, access: IoAccess, rax: u64) -> u64 {
        let wide_ok = port == ata::REG_DATA && matches!(access.size, 1 | 2 | 4);
        if access.size != 1 && !wide_ok {
            return self.refuse_port(port, access, rax);
        }
        let Some(l) = self.legacy.as_mut() else {
            return rax;
        };
        let byte = rax.to_le_bytes()[0];
        let value: u32 = if Pic8259::claims(port) {
            l.counts.pic_accesses = l.counts.pic_accesses.saturating_add(1);
            if access.write {
                l.pic.io_write(port, byte);
                l.settle_extint();
                0
            } else {
                u32::from(l.pic.io_read(port).unwrap_or(0xff))
            }
        } else if Pit8254::claims(port) {
            l.counts.pit_accesses = l.counts.pit_accesses.saturating_add(1);
            if access.write {
                l.pit.io_write(port, byte);
                0
            } else {
                u32::from(l.pit.io_read(port).unwrap_or(0xff))
            }
        } else if Uart16550Rx::claims(port) {
            l.counts.uart_accesses = l.counts.uart_accesses.saturating_add(1);
            if access.write {
                l.uart.io_write(port, byte);
                l.drain_tx();
                0
            } else {
                u32::from(l.uart.io_read(port).unwrap_or(0xff))
            }
        } else if let Some(pc) = l.pc.as_mut().filter(|_| LegacyPc::claims(port)) {
            if access.write {
                pc.write(port, byte);
                0
            } else {
                u32::from(pc.read(port).unwrap_or(0xff))
            }
        } else if let Some(channel) = l.ide.as_mut() {
            l.counts.ide_accesses = l.counts.ide_accesses.saturating_add(1);
            if access.write {
                channel.port_write(
                    port,
                    access.size,
                    u32::try_from(rax & u64::from(access.mask())).unwrap_or(0),
                );
                0
            } else {
                channel.port_read(port, access.size)
            }
        } else {
            0xff
        };
        if access.write {
            rax
        } else {
            merge_read(rax, value, access)
        }
    }

    /// The I/O APIC's raw redirection entry for `pin`.
    #[must_use]
    pub fn entry(&self, pin: u8) -> Option<u64> {
        self.ioapic.entry(pin)
    }

    fn queue(&mut self, delivery: Delivery) {
        let Some(control) = to_control(&delivery) else {
            self.stats.dropped = self.stats.dropped.saturating_add(1);
            self.note(format!(
                "delivery {delivery:?} has no platform type; dropped"
            ));
            return;
        };
        self.stats.ioapic_deliveries = self.stats.ioapic_deliveries.saturating_add(1);
        if delivery.trigger == Trigger::Level {
            self.stats.level_deliveries = self.stats.level_deliveries.saturating_add(1);
        }
        if self.stats.ioapic_deliveries <= 20 {
            self.note(format!(
                "ioapic pin {} -> vector {:#x} destination {} ({:?}, {:?})",
                delivery.pin, delivery.vector, delivery.dest, delivery.dest_mode, delivery.trigger
            ));
        }
        self.pending.push(control);
    }

    /// Raises `pin` for one edge and lowers it again.
    fn pulse(&mut self, pin: u8) {
        if usize::from(pin) >= PINS {
            self.stats.dropped = self.stats.dropped.saturating_add(1);
            self.note(format!("an edge for pin {pin}, which the I/O APIC lacks"));
            return;
        }
        self.ioapic.deassert_irq(pin);
        if let Some(delivery) = self.ioapic.assert_irq(pin) {
            self.queue(delivery);
        }
        self.ioapic.deassert_irq(pin);
    }

    /// Runs the timers to the clock's time, follows the level sources, and returns every interrupt the I/O APIC and the HPET
    /// have to send now (including those a register access released since the last call).
    pub fn sync(&mut self) -> Vec<InterruptControl> {
        let now = self.clock.now();
        self.last_sync = now;
        let model_now = u64::try_from(now.as_nanos()).unwrap_or(u64::MAX);
        for fire in self.hpet.advance_to(model_now) {
            self.stats.hpet_fires = self.stats.hpet_fires.saturating_add(1);
            if fire.level {
                continue; // the line follows the status bits, below
            }
            match fire.route {
                Route::IoApicPin(pin) | Route::Legacy(pin) => self.pulse(pin),
                Route::Fsb { address, data } => {
                    if let Some(control) = InterruptControl::from_msi(u64::from(address), data) {
                        self.stats.hpet_messages = self.stats.hpet_messages.saturating_add(1);
                        self.pending.push(control);
                    } else {
                        self.stats.dropped = self.stats.dropped.saturating_add(1);
                        self.note(format!(
                            "hpet message {address:#x}/{data:#x} does not decode; dropped"
                        ));
                    }
                }
            }
        }
        // The level lines: HPET timers with their status bit set, and the RTC while it requests an interrupt.
        let mut wanted = 0u32;
        let status = self.hpet.level_lines();
        for timer in 0..32u8 {
            if status & (1 << timer) == 0 {
                continue;
            }
            if let Some(Route::IoApicPin(pin) | Route::Legacy(pin)) = self.hpet.route(timer) {
                if usize::from(pin) < PINS {
                    wanted |= 1 << pin;
                }
            }
        }
        if self.rtc.irq_line() {
            wanted |= 1 << RTC_PIN;
        }
        for pin in 0..PIN_COUNT {
            let bit = 1u32 << pin;
            if wanted & bit != 0 && self.held & bit == 0 {
                if let Some(delivery) = self.ioapic.assert_irq(pin) {
                    self.queue(delivery);
                }
            } else if wanted & bit == 0 && self.held & bit != 0 {
                self.ioapic.deassert_irq(pin);
            }
        }
        self.held = wanted;
        self.sync_com1();
        // Whatever else is deliverable now: an edge latched while its pin was masked and since unmasked, or a level pin
        // whose line is still high after an EOI. Bounded: each call either delivers one pin or returns `None`.
        for _ in 0..=PINS {
            let Some(delivery) = self.ioapic.poll() else {
                break;
            };
            self.queue(delivery);
        }
        self.sync_legacy();
        std::mem::take(&mut self.pending)
    }

    /// Polls the legacy devices, drives their lines into the PIC and turns what the PIC acknowledges into platform requests.
    fn sync_legacy(&mut self) {
        let Some(l) = self.legacy.as_mut() else {
            return;
        };
        l.pit.poll_into(&mut l.pic);
        l.uart.sync_irq(&mut l.pic);
        if let Some(channel) = l.ide.as_ref() {
            let level = channel.irq_pending();
            if level {
                l.pic.raise_irq(IDE_IRQ);
            } else {
                l.pic.lower_irq(IDE_IRQ);
            }
            if level && !l.ide_line {
                l.counts.ide_irqs = l.counts.ide_irqs.saturating_add(1);
            }
            l.ide_line = level;
        }
        if let Some(irq) = l.nic_irq {
            if l.nic_line && !l.nic_prev {
                l.nic_irqs = l.nic_irqs.saturating_add(1);
            }
            l.nic_prev = l.nic_line;
            if l.nic_line {
                l.pic.raise_irq(irq);
            } else {
                l.pic.lower_irq(irq);
            }
        }
        // On the external-interrupt route the acknowledge waits for the processor (`extint_injected`).
        if l.extint.is_some() {
            l.settle_extint();
            return;
        }
        for _ in 0..MAX_ACKS_PER_SYNC {
            if !l.pic.intr_pending() {
                break;
            }
            let Some(vector) = l.pic.acknowledge() else {
                break;
            };
            l.counts.pic_deliveries = l.counts.pic_deliveries.saturating_add(1);
            l.counts.last_vector = Some(vector);
            self.pending.push(InterruptControl {
                interrupt_type: InterruptType::Fixed,
                destination_mode: DestinationMode::Physical,
                trigger_mode: TriggerMode::Edge,
                target_vtl: 0,
                destination: 0,
                vector: u32::from(vector),
            });
        }
    }

    /// The guest's end of interrupt for `vector` (an `ApicEoi` exit). Clears the remote IRR of the level entries with that
    /// vector; the next [`ChipsetHost::sync`] delivers any whose line is still high.
    pub fn eoi(&mut self, vector: u8) {
        self.stats.eois = self.stats.eois.saturating_add(1);
        if let Some(delivery) = self.ioapic.eoi(vector) {
            self.queue(delivery);
        }
    }

    /// Counts an interrupt the platform refused.
    pub fn request_failed(&mut self, control: &InterruptControl, why: &str) {
        self.stats.request_failures = self.stats.request_failures.saturating_add(1);
        self.note(format!("request_interrupt {control:?} failed: {why}"));
    }

    /// Whether the legacy PC devices (the 8254 among them) are attached: a run that wants its timeouts finer than the
    /// system timer period (`run_vps`).
    #[must_use]
    pub fn has_legacy(&self) -> bool {
        self.legacy.is_some()
    }

    /// The monitor-clock time at which the chipset next needs a [`ChipsetHost::sync`] without an exit to cause it: the
    /// earliest armed HPET timer, or the RTC's next enabled event unless it is already requesting an interrupt. Never closer
    /// than [`MIN_WAKE_INTERVAL`] after the last sync. `None` when nothing is armed.
    #[must_use]
    pub fn next_due(&self) -> Option<Duration> {
        let now = self.clock.now();
        let mut best: Option<Duration> = None;
        let mut consider = |at: Duration| best = Some(best.map_or(at, |b| b.min(at)));
        if let Some(at) = self.hpet.next_deadline() {
            consider(Duration::from_nanos(at));
        }
        if self.held & (1 << RTC_PIN) == 0 {
            if let Some(rel) = self.rtc.next_event_ns() {
                consider(now + Duration::from_nanos(rel));
            }
        }
        if let Some(at) = self.legacy.as_ref().and_then(|l| l.pit.next_deadline_ns()) {
            consider(Duration::from_nanos(at));
        }
        best.map(|at| at.max(self.last_sync + MIN_WAKE_INTERVAL))
    }

    /// What the chipset has done, with the state worth recording.
    #[must_use]
    pub fn report(&self) -> ChipsetReport {
        let mut report = self.stats.clone();
        report.ioapic_entries = (0..PIN_COUNT)
            .filter_map(|pin| self.ioapic.entry(pin).map(|e| (pin, e)))
            .filter(|(_, entry)| entry & (1 << 16) == 0)
            .collect();
        report.hpet_counter = self.hpet.counter();
        if let Some(counts) = self
            .legacy_pc()
            .map(LegacyPc::counts)
            .filter(|c| c.accesses() > 0)
        {
            report.log.push(format!(
                "legacy pc: kbc {} port92 {} dma {} vga {} a20 {} (changes {}) reset requests {}",
                counts.kbc,
                counts.sysctl,
                counts.dma,
                counts.vga,
                if self.legacy_pc().is_some_and(LegacyPc::a20_enabled) {
                    "on"
                } else {
                    "off"
                },
                counts.a20_changes,
                counts.reset_requests
            ));
        }
        report.com1 = self.com1.as_ref().map(|c| {
            let mut r = c.counts;
            r.tx_total = c.uart.tx_total();
            r.input_accepted = c.uart.input_accepted();
            r.input_dropped = c.uart.input_dropped();
            r
        });
        report.legacy = self.legacy.as_ref().map(|l| {
            let mut r = l.counts.clone();
            r.irq0_vector = l.pic.vector_for_irq(PIT_IRQ);
            r.irq4_vector = l.pic.vector_for_irq(Uart16550Rx::IRQ);
            r.irq14_vector = l.pic.vector_for_irq(IDE_IRQ);
            r.pit_edges = l.pit.edges();
            r.pit_coalesced = l.pit.coalesced();
            r.pit_foreign = l.pit.foreign_commands();
            r.com1_tx_total = l.uart.tx_total();
            r.com1_output.clone_from(&l.out);
            r.com1_output_dropped = l.out_dropped.saturating_add(l.uart.tx_dropped());
            r.com1_input_accepted = l.uart.input_accepted();
            r.com1_input_dropped = l.uart.input_dropped();
            r.ide = l
                .ide
                .as_ref()
                .and_then(IdeChannel::disk)
                .map(AtaDisk::stats);
            r.ide_cdrom = l
                .ide
                .as_ref()
                .and_then(IdeChannel::cdrom)
                .map(AtapiCdrom::stats);
            r.ide_compat = l.ide_compat;
            r.extint = l.extint.as_ref().map(|e| e.counts);
            r
        });
        report
    }
}

/// An I/O APIC delivery as a `WHV_INTERRUPT_CONTROL`. `None` for a delivery mode the platform has no type for.
#[must_use]
pub fn to_control(delivery: &Delivery) -> Option<InterruptControl> {
    let interrupt_type = match delivery.delivery_mode {
        DeliveryMode::Fixed => InterruptType::Fixed,
        DeliveryMode::LowestPriority => InterruptType::LowestPriority,
        DeliveryMode::Nmi => InterruptType::Nmi,
        DeliveryMode::Init => InterruptType::Init,
        DeliveryMode::Smi | DeliveryMode::ExtInt | DeliveryMode::Reserved(_) => return None,
    };
    Some(InterruptControl {
        interrupt_type,
        destination_mode: match delivery.dest_mode {
            DestMode::Physical => DestinationMode::Physical,
            DestMode::Logical => DestinationMode::Logical,
        },
        trigger_mode: match delivery.trigger {
            Trigger::Edge => TriggerMode::Edge,
            Trigger::Level => TriggerMode::Level,
        },
        target_vtl: 0,
        destination: u32::from(delivery.dest),
        vector: u32::from(delivery.vector),
    })
}

impl Device for ChipsetHost {
    fn answers_port(&mut self, port: u16) -> bool {
        self.claims_port_here(port)
    }

    fn access_port(&mut self, port: u16, access: IoAccess, rax: u64, bus: &mut PortBus) -> u64 {
        self.serve_port(bus, port, access, rax)
    }

    // The chipset answers every access in its pages, a refused one with all ones, so being asked first it has them.
    fn load(&mut self, gpa: u64, size: usize, _memory: &mut GuestMemory) -> Option<u64> {
        self.mmio_read(gpa, size)
    }

    fn store(&mut self, gpa: u64, size: usize, value: u64, _memory: &mut GuestMemory) -> bool {
        self.mmio_write(gpa, size, value)
    }
}

impl InterruptController for ChipsetHost {
    fn as_device(&mut self) -> &mut dyn Device {
        self
    }

    fn as_any(&self) -> &dyn Any {
        self
    }

    fn as_any_mut(&mut self) -> &mut dyn Any {
        self
    }

    fn sync(&mut self, out: &mut dyn InterruptSink) {
        // The inherent `sync` returns what is due; a refusal goes back into the chipset's own count and log.
        for control in Self::sync(self) {
            if let Err(error) = out.fixed(control) {
                self.request_failed(&control, &error.0);
            }
        }
    }

    fn eoi(&mut self, vector: u8) {
        Self::eoi(self, vector);
    }

    fn extint(&self) -> Option<&dyn device::ExtInt> {
        Some(self)
    }

    fn extint_mut(&mut self) -> Option<&mut dyn device::ExtInt> {
        Some(self)
    }

    fn claims_mmio(&self, gpa: u64) -> bool {
        Self::claims_mmio(gpa)
    }

    fn next_due(&self) -> Option<Duration> {
        Self::next_due(self)
    }

    fn wants_fine_timer(&self) -> bool {
        self.has_legacy()
    }

    fn reset_requested(&self) -> bool {
        self.pc_reset_requested()
    }

    fn set_nic_line(&mut self, level: bool) {
        Self::set_nic_line(self, level);
    }

    fn push_serial_input(&mut self, bytes: &[u8]) {
        self.push_com1_input(bytes);
    }

    fn serial_input_queued(&self) -> usize {
        self.com1_queued_input()
    }
}

/// The monitor's tests built the chipset themselves and look into it; the monitor itself cannot.
#[cfg(test)]
impl dyn InterruptController {
    pub(crate) fn host(&self) -> &ChipsetHost {
        self.as_any().downcast_ref().expect("the chipset host")
    }

    pub(crate) fn host_mut(&mut self) -> &mut ChipsetHost {
        self.as_any_mut().downcast_mut().expect("the chipset host")
    }
}

impl device::ExtInt for ChipsetHost {
    fn peek(&self) -> Option<u8> {
        self.peek_extint()
    }

    fn window_armed(&self) -> bool {
        self.extint_window_armed()
    }

    fn injected(&mut self) {
        self.extint_injected();
    }

    fn deferred(&mut self) {
        self.extint_deferred();
    }

    fn held(&mut self) {
        self.extint_held();
    }

    fn window_exit(&mut self) {
        self.extint_window_exit();
    }

    fn stop_requested(&mut self) {
        self.extint_stop_requested();
    }

    fn failed(&mut self, why: &str) {
        self.extint_failed(why);
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod extint_tests;

#[cfg(test)]
mod nic_tests;

#[cfg(test)]
mod pc_tests;
