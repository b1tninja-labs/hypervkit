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

pub mod bus;
pub mod chipset_host;
pub mod clock;
pub mod devices;
pub mod empty_pci;
pub mod fb;
pub mod follow;
pub mod hypercall;
pub mod initrd;
pub mod initrd_net;
pub mod initrd_tty;
pub mod legacy_pci;
pub mod machine;
pub mod memory;
pub mod msr;
pub mod multiboot_entry;
pub mod pci_host;
pub mod report;
pub mod services;
pub mod storvsc;
pub mod synthdev;
pub mod vm;

pub use bus::{IoAccess, PortBus};
pub use chipset_host::{
    ChipsetHost, ChipsetReport, EXTINT_QUEUE_CAP, ExtIntReport, IdeBackend, IdeFactory,
    LegacyReport,
};
pub use clock::{Clock, ManualClock, SystemClock};
pub use devices::{CmosStub, Pit, Pm1a, SleepRegs, Uart16550};
pub use follow::{ConsoleFollow, FollowHandle, Stream, TerminalFollow};
pub use hypercall::{Effect, HypercallHandler, HypercallOutcome};
/// The netvsc responder; the crate `hypervkit-netvsc`, re-exported so `hypervkit_monitor::netvsc::...` paths keep working.
pub use hypervkit_netvsc as netvsc;
pub use msr::UnknownMsrPolicy;
pub use pci_host::{GpuConfig, PciDeviceReport, PciDevices, PciExtras, PciHost};
pub use services::{IcChannel, IcKind, IcResults};
pub use vm::{
    BalloonControl, ConsoleInput, ControlStats, Ending, FrameSource, GuestDialect, MAX_CPUS,
    NetBackendFactory, NetPump, OfferProfile, ProbeResponderFactory, ProbeSpec, RunReport,
    SerialInput, ShutdownControl, Vm, VmConfig, VmError, WakeCounts, probe_report_text,
};
pub use vm::{MultibootBoot, MultibootBootError, MultibootReport};
