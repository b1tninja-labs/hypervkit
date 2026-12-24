//! The runner: owns a partition, its memory, the devices and the VMBus host, and runs its processors, one host thread each.
//!
//! # Threads and the shared state
//!
//! [`Vm::run`] starts one thread per virtual processor. Each loops on `Partition::run_once` and, on an exit, sends the
//! exit to the *monitor* (the thread that called [`Vm::run`]) and waits for its answer. The monitor alone owns everything
//! the exits touch: the port devices, the hypercall handler, the VMBus host, the integration-component channels, the
//! per-processor outboxes and guest memory. It is a single owner behind a request channel rather than a `Mutex`, because
//! `hypervkit_whv::GuestMemory` is not `Send` and this crate contains no `unsafe` to make it so. The effect is the one a
//! mutex that is never held across `run_once` gives: a processor inside `run_once` holds nothing, and exits are handled
//! one at a time, in the order they arrive.

use std::time::Duration;

mod channels;
pub mod clock_mask;
mod config;
mod controls;
mod error;
mod exits;
mod extint;
mod guest_dump;
mod handle;
mod hypervisor;
mod logs;
mod mmio_bridge;
mod mmio_string;
mod monitor;
pub mod multiboot_boot;
mod offers;
mod platform;
mod run_loop;
mod run_report;
mod schedule;
mod seam;
mod stop_state;
pub mod string_io;

pub use config::{
    GuestClock, GuestDialect, LOWEST_CHIPSET_MMIO, NetBackendFactory, NetPump,
    ProbeResponderFactory, ProbeSpec, VmConfig, WINDOWS_DISK_ID, WINDOWS_DISK_INSTANCE,
    WINDOWS_NETVSC_INSTANCE, WindowsDisk, WindowsDiskError, ram_limit,
};
pub use controls::{BalloonControl, ConsoleInput, SerialInput, ShutdownControl};
pub use error::VmError;
pub use guest_dump::GuestDump;
pub use handle::{FrameSource, Vm};
use hypervisor::Hypervisor;
pub use hypervkit_ic::{EngineReport, HarvestedPool, MAX_ENGINE_HARVESTS, MAX_ENGINE_LOG_LINES};
pub use hypervkit_virtio::ata::AtaCompat;
pub use hypervkit_vmui::proto::{HID_CLASS, KEYBOARD_CLASS, VIDEO_CLASS};
pub use hypervkit_vmui::wiring::{
    DisplayInput, DisplayReport, MAX_EVENTS_PER_POLL, MAX_QUEUED_EVENTS, WINDOWS_HID_INSTANCE,
    WINDOWS_KEYBOARD_INSTANCE, WINDOWS_VIDEO_INSTANCE,
};
use monitor::{Monitor, Step, WakeReason};
pub use multiboot_boot::{MultibootBoot, MultibootBootError, MultibootReport};
pub use offers::{
    HEARTBEAT_INSTANCE, KVP_INSTANCE, OfferProfile, SHUTDOWN_INSTANCE, TIMESYNC_INSTANCE,
    VmbusVersion,
};
use platform::{Mem, slot_kind};
use run_loop::{Request, next_rip};
pub use run_report::{
    ChannelSummary, Ending, RunReport, WakeCounts, WindowsDiskReport, display_report_text,
    engine_report_text, probe_report_text, windows_clock_text, windows_report_text,
    windows_tsc_hz_text,
};
pub use seam::{
    Command, ConsoleCursor, ControlConfig, ControlHandle, ControlStats, DEFAULT_RING_BYTES,
    EndSummary, Event, MAX_PENDING_EVENTS, MAX_RING_BYTES, RunState, StatsSnapshot, StopMode,
};

/// `WHvPartitionPropertyCodeExtendedVmExits`.
const EXTENDED_VM_EXITS: u32 = 0x0000_0001;
/// `WHvPartitionPropertyCodeSyntheticProcessorFeaturesBanks`.
const SYNTHETIC_FEATURES_BANKS: u32 = 0x0000_100C;
/// `WHvPartitionPropertyCodeLocalApicEmulationMode`; 1 is xApic.
const LOCAL_APIC_EMULATION_MODE: u32 = 0x0000_1005;
/// The extended exits the prototype requested: the hypercall exit (bit 5) and the unknown-SynIC-connection exit
/// (bit 10), as `docs/linux-guest-plan.md` step 4 and `ROADMAP.md` row `feas.synic` record them. Bit 1 (`X64MsrExit`) lets the
/// MSR action list of `crate::msr` return an access as an exit; no MSR outside that list exits.
const EXITS: u64 = (1 << 1) | (1 << 5) | (1 << 10);
/// The SINT the host's messages and event flags go to.
const SINT: u32 = 2;
/// `WHvRunVpExitReasonX64ApicEoi` (`WinHvPlatformDefs.h:2817`): the guest acknowledged a level-triggered interrupt. The exit
/// context is the vector (`WHV_X64_APIC_EOI_CONTEXT`, :3268). Never observed here: see [`crate::chipset_host`].
const EXIT_APIC_EOI: u32 = 0x0000_0009;
/// The most virtual processors a [`Vm`] runs. Each has a host thread and an outbox; the limit is a sanity bound, not a
/// measured one: only 1 and 2 have been run (`docs/smp-plan.md`).
pub const MAX_CPUS: u8 = 8;
/// How long after the last servicing pass the monitor looks again while a host message is still queued for a processor
/// (`Monitor::outboxes`). The one case that needs it: a post is refused while the guest holds the previous message in the
/// `SynIC` slot, and the guest's end-of-message write that frees the slot is handled by the hypervisor and produces no exit,
/// so nothing else would say that a retry can succeed.
const OUTBOX_RETRY: Duration = Duration::from_millis(10);
/// The console lines with which the guest kernel announces the end of `reboot(2)` with `LINUX_REBOOT_CMD_POWER_OFF`.
/// A kernel with no power-off handler turns a power-off into a halt, so the first line is what the prototype's guest
/// printed.
const POWER_OFF_LINES: [&str; 2] = ["reboot: System halted", "reboot: Power down"];
/// Most host messages queued for one processor's `SynIC` slot. The guest decides whether it frees the slot, so without a bound
/// a guest that never does (and keeps asking for offers) grows the queue for ever; the newest message past the bound is
/// dropped and counted in [`RunReport::outbox_dropped`]. The host's choice, not an observed value.
pub const MAX_OUTBOX: usize = 256;
/// Most lines of [`RunReport::vmbus_log`], the last of them the note that the log is full; later lines are counted in
/// [`RunReport::vmbus_log_dropped`]. The host's choice.
pub const MAX_VMBUS_LOG_LINES: usize = 2000;
/// Most refused-post lines written to the log; every refusal is counted in [`RunReport::post_refusals`]. The host's choice.
const MAX_REFUSAL_LINES: u64 = 8;
/// The ACPI PM1a event block (status, enable) port, chosen outside every port the bus and the PCI host use (0x40 to 0x43, 0x61,
/// 0x70 and 0x71, 0x3F8 to 0x3FF, 0xCF8 to 0xCFF).
pub const PM1A_EVT_PORT: u16 = 0x600;
/// The ACPI PM1a control block port.
pub const PM1A_CNT_PORT: u16 = 0x604;
/// The hardware-reduced sleep control register port.
pub const SLEEP_CONTROL_PORT: u16 = 0x608;
/// The hardware-reduced sleep status register port.
pub const SLEEP_STATUS_PORT: u16 = 0x609;
/// The `SLP_TYPa` of the guest's `\_S5_` object.
pub const S5_SLP_TYP: u8 = 5;
/// The interrupt the FADT names as the SCI (never raised).
const SCI_INT: u16 = 9;
/// How long (wall clock) the console-text fallback waits after the kernel's power-off line before ending the run itself. The
/// kernel prints `reboot: Power down` and then writes the ACPI sleep register within a few milliseconds; the port write is the
/// primary signal and the text only decides when no write comes.
const POWER_OFF_GRACE: Duration = Duration::from_millis(300);
/// How long after the last servicing pass the monitor looks again while an IC channel waits for the guest's reply. The one
/// case that needs it: a guest that writes its reply to the ring without raising the host's signal (a guest that skips the
/// signal when it believes the ring was not empty, or one that signals through the monitor page, which has not been
/// observed); with a signal the reply arrives as an exit. Once every channel has answered nothing polls.
const REPLY_POLL: Duration = Duration::from_millis(50);
/// How long after the last servicing pass the monitor looks again while a network pump hook is installed
/// ([`VmConfig::net_pump`]): a frame that another port of the switch (a peer, a second guest) queues for the guest raises no
/// exit. The host's choice, the same as [`REPLY_POLL`].
const NET_POLL: Duration = Duration::from_millis(50);

#[cfg(test)]
mod tests {
    use super::handle::choose_frame;
    use super::offers::default_services;
    use super::platform::features_buffer;
    use super::*;
    use crate::clock::SystemClock;
    use crate::msr::MsrReport;
    use hypervkit_ic::{IcKind, IcResults};
    use hypervkit_vmbus::probe::ProbeStats;
    use hypervkit_vmbus_protocol::HvMessage;
    use hypervkit_whv::HResult;
    use std::collections::BTreeMap;
    use std::sync::Arc;

    #[test]
    fn the_feature_buffer_is_a_bank_count_then_bank_zero() {
        let buffer = features_buffer(0x0040_05ff);
        assert_eq!(buffer[..4], 1u32.to_le_bytes());
        assert_eq!(buffer[4..8], [0; 4]);
        assert_eq!(buffer[8..], 0x0040_05ffu64.to_le_bytes());
    }

    #[test]
    fn a_slot_names_its_channel_message_type() {
        let slot = HvMessage::channel(hypervkit_vmbus_protocol::message::request_offers())
            .unwrap()
            .to_bytes();
        assert_eq!(slot_kind(&slot), 3);
        assert_eq!(slot_kind(&[]), 0);
    }

    #[test]
    fn the_default_services_are_heartbeat_then_timesync() {
        let services = default_services();
        let relids: Vec<(IcKind, u32)> = services.iter().map(|(k, o)| (*k, o.relid)).collect();
        assert_eq!(relids, [(IcKind::Heartbeat, 1), (IcKind::TimeSync, 2)]);
        assert_eq!(
            IcKind::from_class(&services[0].1.class),
            Some(IcKind::Heartbeat)
        );
    }

    #[test]
    fn a_processor_count_outside_one_to_eight_is_refused_before_anything_is_created() {
        for cpus in [0, MAX_CPUS + 1, 200] {
            let error = Vm::boot_linux_with_clock(
                &[],
                &[],
                "",
                1 << 20,
                cpus,
                Arc::new(SystemClock::new()),
            )
            .err()
            .unwrap();
            assert_eq!(error, VmError::InvalidProcessorCount(cpus));
            assert!(error.to_string().contains("1 to 8"), "{error}");
        }
    }

    #[test]
    fn a_ram_size_that_overlaps_the_device_windows_is_refused_before_anything_is_created() {
        // Without a PCI device the I/O APIC page at 0xFEC0_0000 is the lowest window; with one, the 32-bit PCI window at
        // 0xC000_0000. The boot plan alone accepts up to 4 GiB.
        let plain = VmConfig::default();
        assert_eq!(ram_limit(&plain), 0xFEC0_0000);
        let with_pci = VmConfig {
            console: true,
            ..VmConfig::default()
        };
        assert_eq!(ram_limit(&with_pci), 0xC000_0000);
        for (config, ram) in [
            (&plain, 0xFEC0_0001u64),
            (&plain, 4 << 30),
            (&with_pci, 0xC000_0001),
            (&with_pci, 3 << 30 | 1),
        ] {
            let error = Vm::boot_linux_with_config(&[], &[], "", ram, 1, config)
                .err()
                .unwrap();
            assert_eq!(
                error,
                VmError::RamOverlapsMmio {
                    ram,
                    limit: ram_limit(config)
                }
            );
            assert!(error.to_string().contains("overlap"), "{error}");
        }
        // At the limit itself the request is not refused for this reason (it fails later, on the empty kernel or the
        // missing hypervisor).
        for (config, ram) in [(&plain, 0xFEC0_0000u64), (&with_pci, 0xC000_0000)] {
            let error = Vm::boot_linux_with_config(&[], &[], "", ram, 1, config)
                .err()
                .unwrap();
            assert!(!matches!(error, VmError::RamOverlapsMmio { .. }), "{error}");
        }
    }

    #[test]
    fn endings_and_errors_print_readably() {
        assert_eq!(Ending::Deadline.to_string(), "deadline");
        assert_eq!(
            Ending::Halt { rip: 0x1000 }.to_string(),
            "halt at rip 0x1000"
        );
        assert_eq!(
            VmError::Platform("WHvSetupPartition", HResult(-1)).to_string(),
            "WHvSetupPartition failed: 0xffffffff"
        );
    }

    fn boot_frame(width: u32, height: u32, fill: u8) -> crate::fb::FbFrame {
        let bytes = vec![fill; (width * height * 4) as usize];
        crate::fb::FbFrame::new(width, height, width * 4, bytes).unwrap()
    }

    #[test]
    fn a_snapshot_is_the_flushed_gpu_frame_else_the_boot_framebuffer_else_nothing() {
        let gpu = || Some((2u32, 2u32, vec![0x10u8; 16]));
        let (frame, source) = choose_frame(gpu(), Some(boot_frame(4, 4, 0x20))).unwrap();
        assert_eq!(
            source,
            FrameSource::Gpu,
            "the GPU frame wins when both exist"
        );
        assert_eq!((frame.width(), frame.height()), (2, 2));
        let (frame, source) = choose_frame(None, Some(boot_frame(4, 4, 0x20))).unwrap();
        assert_eq!(source, FrameSource::BootFramebuffer);
        assert_eq!((frame.width(), frame.height()), (4, 4));
        assert_eq!(choose_frame(gpu(), None).unwrap().1, FrameSource::Gpu);
        assert!(choose_frame(None, None).is_none());
        // A GPU frame that does not make a frame (here: too short for its own size) falls back instead of hiding the boot one.
        let broken = Some((64u32, 64u32, vec![0u8; 8]));
        assert_eq!(
            choose_frame(broken, Some(boot_frame(4, 4, 0x20)))
                .unwrap()
                .1,
            FrameSource::BootFramebuffer
        );
    }

    #[test]
    fn a_report_helper_reads_counts() {
        let mut counts = BTreeMap::new();
        counts.insert(0x5d, 4);
        let report = RunReport {
            ending: Ending::Deadline,
            exits: 0,
            vp_exits: vec![0, 0],
            wakeups: 0,
            wake_counts: WakeCounts::default(),
            cancels: 0,
            elapsed: Duration::ZERO,
            port_counts: BTreeMap::new(),
            hypercall_counts: counts,
            hypercall_log: Vec::new(),
            hypercall_dispositions: BTreeMap::new(),
            vmbus_log: Vec::new(),
            vmbus_log_dropped: 0,
            post_refusals: 0,
            outbox_dropped: 0,
            pm1a_powered_off: false,
            serial: b"login:".to_vec(),
            serial_dropped: 0,
            channels: Vec::new(),
            ic: IcResults::default(),
            console_output: Vec::new(),
            console_status: None,
            console_driver_ok: false,
            msi_delivered: 0,
            msi_dropped: 0,
            pci_log: Vec::new(),
            pci_devices: Vec::new(),
            balloon_inflated: Vec::new(),
            net_frames: Vec::new(),
            chipset: None,
            probe_log: Vec::new(),
            probe_dropped: 0,
            probe_stats: ProbeStats::default(),
            msr: MsrReport::default(),
            net_pump_calls: 0,
            engine: None,
            windows_disk: None,
            windows_netvsc: None,
            display: None,
            mmio_refusals: BTreeMap::new(),
            mmio_string_elements: 0,
            control: ControlStats::default(),
            vmbus_late: hypervkit_vmbus::LateStats::default(),
            vmbus_gpadl: hypervkit_vmbus::GpadlStats::default(),
        };
        assert_eq!(report.hypercalls(0x5d), 4);
        assert_eq!(report.hypercalls(0x5c), 0);
        assert_eq!(report.serial_text(), "login:");
    }
}

#[cfg(test)]
mod exit_cost_tests;
#[cfg(test)]
mod monitor_tests;
