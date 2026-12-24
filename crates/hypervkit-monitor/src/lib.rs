//! The reusable virtual machine monitor: [`assemble`] builds the machine a [`VmConfig`] describes (a Linux boot, or a
//! Multiboot one), [`Vm`] owns the partition and runs its processors, and the port bus, the legacy chipset, the PCI hosts
//! and the other device models here are what its exits are served by. It began as the logic the first-boot prototype
//! (`hypervkit-whv/tests/linux.rs`) kept inside one test.
//!
//! Much of what a guest talks to lives in sibling crates, some re-exported here: the VMBus host and hypercall decoder
//! (`hypervkit-vmbus`, [`HypercallHandler`]), the integration components (`hypervkit-ic`, [`IcChannel`]), the network
//! host (`hypervkit-netvsp`, [`netvsp`]), the SCSI host (`hypervkit-storvsp`) and the virtio devices (`hypervkit-virtio`).
//!
//! The device models, [`PortBus`], [`ChipsetHost`] and [`PciHost`] are plain data and logic that need no partition, with
//! unit tests that run in `cargo test`. This crate contains no `unsafe`; the partition is reached through
//! `hypervkit-whv`.

#![allow(clippy::doc_markdown)] // port numbers, VMBus and register names are prose, not code
#![cfg_attr(test, allow(clippy::assert_is_empty))]

pub mod assemble;
pub mod bus;
pub mod chipset_host;
pub mod clock;
pub mod device;
pub mod devices;
pub mod empty_pci;
pub mod fb;
pub mod follow;
pub mod legacy_pci;
pub mod machine;
pub mod memory;
pub mod msr;
pub mod multiboot_entry;
pub mod pci_host;
pub mod vm;

pub use assemble::{
    FrameSource, GuestDialect, MultibootBoot, MultibootBootError, MultibootReport,
    NetBackendFactory, NetPump, ProbeResponderFactory, ProbeSpec, RunReport, Vm, VmConfig,
    probe_report_text,
};
pub use bus::{IoAccess, PortBus};
pub use chipset_host::{
    ChipsetHost, ChipsetReport, EXTINT_QUEUE_CAP, ExtIntReport, IdeBackend, IdeFactory,
    LegacyReport,
};
pub use clock::{Clock, ManualClock, SystemClock};
pub use devices::{CmosStub, Pit, Pm1a, SleepRegs, Uart16550};
pub use follow::{ConsoleFollow, FollowHandle, Stream, TerminalFollow};
pub use hypervkit_ic::{IcChannel, IcKind, IcResults};
/// The network host; the crate `hypervkit-netvsp`, re-exported so `hypervkit_monitor::netvsp::...` paths keep working.
pub use hypervkit_netvsp as netvsp;
pub use hypervkit_vmbus::hypercall::{
    Disposition, Effect, HypercallHandler, HypercallOutcome, HypercallProfile,
};
pub use msr::UnknownMsrPolicy;
pub use pci_host::{GpuConfig, PciDeviceReport, PciDevices, PciExtras, PciHost};
pub use vm::{
    BalloonControl, ConsoleInput, ControlStats, Ending, MAX_CPUS, OfferProfile, SerialInput,
    ShutdownControl, VmError, WakeCounts,
};
