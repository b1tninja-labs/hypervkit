//! The virtual machine monitor logic that the first-boot prototype (`hypervkit-whv/tests/linux.rs`) kept inside one test,
//! as a library: device models for the port-I/O devices a Linux guest probes, a port bus, a hypercall decoder, the
//! integration-component exchanges that drive a heartbeat and a time-sync channel, and a [`Vm`] that owns a partition
//! and runs it.
//!
//! Everything except [`Vm`] is plain data and logic that needs no partition: the device models, [`PortBus`],
//! [`HypercallHandler`] and [`IcChannel`] have unit tests that run in `cargo test`. This crate contains no `unsafe`; all
//! of it stays in `hypervkit-whv`.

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
