//! The machine a [`VmConfig`] describes: the configuration, what it builds from it, the [`Vm`] that holds the result and
//! the report of its run. The one part of this crate that may name any device; the monitor ([`crate::vm`]) does not name it.

pub mod clock_mask;
pub(crate) mod config;
pub(crate) mod handle;
pub mod multiboot_boot;
pub(crate) mod offers;
pub mod report;
mod run_report;
mod setup;

pub use crate::vm::NetPump;
pub use config::{
    GuestClock, GuestDialect, LINUX_DISK_INSTANCE, LOWEST_CHIPSET_MMIO, NetBackendFactory,
    ProbeResponderFactory, ProbeSpec, VmConfig, WINDOWS_DISK_ID, WINDOWS_DISK_INSTANCE,
    WINDOWS_NETVSC_INSTANCE, WindowsDisk, WindowsDiskError, linux_disk_probe, ram_limit,
};
pub use handle::{FrameSource, Vm};
pub use hypervkit_virtio::ata::AtaCompat;
pub use hypervkit_vmui::proto::{HID_CLASS, KEYBOARD_CLASS, VIDEO_CLASS};
pub use hypervkit_vmui::wiring::{
    DisplayInput, DisplayReport, MAX_EVENTS_PER_POLL, MAX_QUEUED_EVENTS, WINDOWS_HID_INSTANCE,
    WINDOWS_KEYBOARD_INSTANCE, WINDOWS_VIDEO_INSTANCE,
};
pub use multiboot_boot::{MultibootBoot, MultibootBootError, MultibootReport};
pub use run_report::{
    ChannelSummary, RunReport, WindowsDiskReport, display_report_text, engine_report_text,
    probe_report_text, windows_clock_text, windows_report_text, windows_tsc_hz_text,
};
