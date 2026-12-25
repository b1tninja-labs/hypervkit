//! [`Vm`]: a partition, its virtual processors and the monitor, and how a Linux guest is booted into them.

use super::clock_mask::synthetic_mask;
use super::config::{VmConfig, check_ram};
use super::multiboot_boot::{self, MultibootReport};
use super::run_report::RunReport;
use crate::chipset_host::ChipsetHost;
use crate::clock::{Clock, SystemClock};
use crate::devices::SleepRegs;
use crate::pci_host::PciHost;
use crate::vm::ExitTally;
use crate::vm::Monitor;
use crate::vm::platform::{features_buffer, power_management, wall_seconds};
use crate::vm::run_loop::run_vps_limited;
use crate::vm::seam::{ControlConfig, ControlHandle};
use crate::vm::{
    BalloonControl, ConsoleInput, EXITS, EXTENDED_VM_EXITS, Ending, LOCAL_APIC_EMULATION_MODE,
    MAX_CPUS, S5_SLP_TYP, SLEEP_CONTROL_PORT, SLEEP_STATUS_PORT, SYNTHETIC_FEATURES_BANKS,
    SerialInput, ShutdownControl, VmError,
};
use hypervkit_boot::boot::{self, BOOT_CS, BOOT_DS};
use hypervkit_vmui::wiring::DisplayInput;
use hypervkit_whv::{
    Capabilities, GuestMemory, HResult, Partition, RegisterValue, TranslateFlags, TranslateResult,
    hypervisor_present, reg,
};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Where a snapshot frame came from ([`Vm::snapshot_frame`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameSource {
    /// The virtio-gpu scanout, after a flush.
    Gpu,
    /// The boot linear framebuffer (`efifb`).
    BootFramebuffer,
}

/// The precedence of [`Vm::snapshot_frame`], on its inputs: a GPU frame that converts to a frame beats the boot framebuffer.
pub(crate) fn choose_frame(
    gpu: Option<(u32, u32, Vec<u8>)>,
    boot: Option<crate::fb::FbFrame>,
) -> Option<(crate::fb::FbFrame, FrameSource)> {
    let from_gpu = gpu.and_then(|(w, h, bytes)| {
        let stride = w.checked_mul(4)?;
        crate::fb::FbFrame::new(w, h, stride, bytes).ok()
    });
    match (from_gpu, boot) {
        (Some(frame), _) => Some((frame, FrameSource::Gpu)),
        (None, Some(frame)) => Some((frame, FrameSource::BootFramebuffer)),
        (None, None) => None,
    }
}

/// The MADT's description of the chipset: one I/O APIC whose ID is the processor count (so that it differs from every local
/// APIC ID), at [`crate::chipset_host::IOAPIC_BASE`], GSI base 0, and no interrupt source override.
fn chipset_tables(cpus: u8) -> hypervkit_boot::acpi::Chipset {
    hypervkit_boot::acpi::Chipset {
        ioapic: hypervkit_boot::acpi::IoApicEntry {
            id: cpus,
            address: u32::try_from(crate::chipset_host::IOAPIC_BASE).unwrap_or(0xFEC0_0000),
            gsi_base: 0,
        },
        overrides: Vec::new(),
        rtc_irq: Some(crate::chipset_host::RTC_PIN),
        com1: false,
    }
}

/// A partition, its virtual processors and everything the monitor keeps for them.
pub struct Vm {
    // The partition is declared first so that it is dropped, and its mapping with it, before the memory it maps (the
    // memory is inside the monitor).
    partition: Partition,
    monitor: Monitor,
    /// The framebuffer's configuration and guest-physical base, when [`VmConfig::framebuffer`] was set.
    fb: Option<(crate::fb::FbConfig, u64)>,
    /// What the Multiboot boot loaded where, when [`VmConfig::multiboot`] was set.
    multiboot: Option<MultibootReport>,
}

impl Vm {
    /// Boots a Linux bzImage: builds the boot plan, allocates `ram` bytes of guest memory at guest-physical 0, creates
    /// the partition with a local APIC, the synthetic interface and hypercall and unknown-SynIC exits, creates `cpus`
    /// virtual processors and sets the 64-bit entry registers of processor 0. Nothing runs until [`Vm::run`]. The
    /// application processors are started by the guest through the hypervisor's local APIC emulation (INIT and SIPI),
    /// as the first two-processor run showed (`docs/smp-plan.md`).
    ///
    /// `cpus` is 1 to [`MAX_CPUS`] (8).
    ///
    /// # Errors
    ///
    /// [`VmError`] for a missing hypervisor, a processor count outside 1 to 8, a kernel the loader rejects, memory that
    /// cannot be allocated or a failed platform call.
    pub fn boot_linux(
        kernel: &[u8],
        initrd: &[u8],
        cmdline: &str,
        ram: u64,
        cpus: u8,
    ) -> Result<Self, VmError> {
        Self::boot_linux_with_clock(
            kernel,
            initrd,
            cmdline,
            ram,
            cpus,
            Arc::new(SystemClock::new()),
        )
    }

    /// As [`Vm::boot_linux`], with the host-time source given.
    ///
    /// # Errors
    ///
    /// As [`Vm::boot_linux`].
    pub fn boot_linux_with_clock(
        kernel: &[u8],
        initrd: &[u8],
        cmdline: &str,
        ram: u64,
        cpus: u8,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, VmError> {
        Self::boot_linux_configured(
            kernel,
            initrd,
            cmdline,
            ram,
            cpus,
            clock,
            &VmConfig::default(),
            false,
        )
    }

    /// As [`Vm::boot_linux`], with the devices of `config`: with `console`, `net` or `balloon` the ACPI tables declare a PCI host bridge
    /// ([`PciHost::bridge`]) and one virtio console is on bus 0 slot [`crate::pci_host::CONSOLE_SLOT`].
    ///
    /// # Errors
    ///
    /// As [`Vm::boot_linux`], and [`VmError::Pci`] if the console cannot be built.
    pub fn boot_linux_with_config(
        kernel: &[u8],
        initrd: &[u8],
        cmdline: &str,
        ram: u64,
        cpus: u8,
        config: &VmConfig,
    ) -> Result<Self, VmError> {
        Self::boot_linux_configured(
            kernel,
            initrd,
            cmdline,
            ram,
            cpus,
            Arc::new(SystemClock::new()),
            config,
            false,
        )
    }

    /// As [`Vm::boot_linux_with_config`], with a COM1 the guest can **receive** on: [`Vm::serial_input`] then feeds its
    /// `ttyS0`. The guest is told about an I/O APIC (MADT) and about COM1 on IRQ 4 (a `PNP0501` device in the DSDT), and
    /// the receive and transmit interrupts go to I/O APIC input 4. Without this call a Linux guest's COM1 only transmits
    /// and its kernel cannot use `ttyS0` from user space (measured, `docs/console-attach-2026-12-20.md`). With
    /// [`VmConfig::chipset`] the HPET and RTC are attached as usual; without it only the I/O APIC and COM1 are, so the
    /// guest is not handed the host's time.
    ///
    /// # Errors
    ///
    /// As [`Vm::boot_linux_with_config`], and [`VmError::Pci`] for a configuration with `legacy_irq` or `multiboot`, which
    /// have their own COM1.
    pub fn boot_linux_with_serial_input(
        kernel: &[u8],
        initrd: &[u8],
        cmdline: &str,
        ram: u64,
        cpus: u8,
        config: &VmConfig,
    ) -> Result<Self, VmError> {
        if config.legacy_irq || config.multiboot.is_some() {
            return Err(VmError::Pci(
                "serial input for a Linux guest excludes legacy_irq and multiboot".to_owned(),
            ));
        }
        Self::boot_linux_configured(
            kernel,
            initrd,
            cmdline,
            ram,
            cpus,
            Arc::new(SystemClock::new()),
            config,
            true,
        )
    }

    /// Boots the Multiboot kernel and modules of [`VmConfig::multiboot`] in 32-bit protected mode (see
    /// [`multiboot_boot`]). Guest memory is the configuration's `ram_mib`. Everything else is as for
    /// [`Vm::boot_linux_with_config`]; nothing runs until [`Vm::run`]. **Unverified**: whether WHP accepts the entry
    /// registers is not known until a partition has run this.
    ///
    /// # Errors
    ///
    /// [`VmError::Multiboot`] if the configuration has no `multiboot` or it is refused, and as [`Vm::boot_linux`].
    pub fn boot_multiboot_with_config(cpus: u8, config: &VmConfig) -> Result<Self, VmError> {
        let Some(boot) = &config.multiboot else {
            return Err(VmError::Multiboot(
                "boot_multiboot_with_config needs VmConfig::multiboot".to_owned(),
            ));
        };
        Self::boot_linux_configured(
            &[],
            &[],
            "",
            boot.ram_bytes(),
            cpus,
            Arc::new(SystemClock::new()),
            config,
            false,
        )
    }

    /// What the Multiboot boot loaded where; `None` unless the VM was booted with [`VmConfig::multiboot`].
    #[must_use]
    pub fn multiboot_report(&self) -> Option<&MultibootReport> {
        self.multiboot.as_ref()
    }

    #[allow(clippy::too_many_lines, clippy::too_many_arguments)] // one partition property per step
    fn boot_linux_configured(
        kernel: &[u8],
        initrd: &[u8],
        cmdline: &str,
        ram: u64,
        cpus: u8,
        clock: Arc<dyn Clock>,
        config: &VmConfig,
        com1_receiver: bool,
    ) -> Result<Self, VmError> {
        if cpus == 0 || cpus > MAX_CPUS {
            return Err(VmError::InvalidProcessorCount(cpus));
        }
        check_ram(ram, config)?;
        config.check_legacy().map_err(VmError::Pci)?;
        config.check_multiboot().map_err(VmError::Multiboot)?;
        config
            .check_multiboot_smp(cpus)
            .map_err(VmError::Multiboot)?;
        if let Some(boot) = &config.multiboot {
            if !kernel.is_empty() || !initrd.is_empty() || !cmdline.is_empty() {
                return Err(VmError::Multiboot(
                    "multiboot cannot be combined with a Linux kernel, initrd or command line"
                        .to_owned(),
                ));
            }
            if ram != boot.ram_bytes() {
                return Err(VmError::Multiboot(
                    "multiboot: the memory size is not the configuration's ram_mib".to_owned(),
                ));
            }
        }
        if hypervisor_present() != Ok(true) {
            return Err(VmError::NoHypervisor);
        }
        let devices = config.pci_devices();
        if config.net_backend.is_some() && !devices.net {
            return Err(VmError::Pci(
                "a network backend was given without a network device".to_owned(),
            ));
        }
        let pci = if devices.any() || config.extras.any() {
            let backend = config.net_backend.as_ref().map(|f| (f.0)());
            Some(
                PciHost::with_extras(&devices, &config.extras, backend)
                    .map_err(|e| VmError::Pci(e.to_string()))?,
            )
        } else {
            None
        };
        let madt_chipset = (config.chipset || com1_receiver).then(|| {
            let mut tables = chipset_tables(cpus);
            tables.com1 = com1_receiver;
            if !config.chipset {
                tables.rtc_irq = None;
            }
            tables
        });
        let plan = match config.multiboot {
            Some(_) => None,
            None => Some(
                boot::plan_with_framebuffer(
                    kernel,
                    initrd,
                    cmdline,
                    ram,
                    cpus,
                    pci.as_ref().map(|_| PciHost::bridge()),
                    Some(power_management()),
                    madt_chipset.as_ref(),
                    config.framebuffer,
                )
                .map_err(VmError::Boot)?,
            ),
        };
        let size = usize::try_from(ram).map_err(|_| VmError::Memory(ram))?;
        let mut memory = GuestMemory::new(size).ok_or(VmError::Memory(ram))?;
        for segment in plan.iter().flat_map(|p| &p.segments) {
            let at = usize::try_from(segment.gpa).map_err(|_| VmError::Segment(segment.gpa))?;
            if !memory.write(at, &segment.bytes) {
                return Err(VmError::Segment(segment.gpa));
            }
        }

        let mut multiboot = match &config.multiboot {
            Some(boot) => Some(
                multiboot_boot::prepare_with_smp(
                    boot,
                    &mut multiboot_boot::SysMemory::new(&mut memory, ram),
                    config.multiboot_smp_tables.then_some(cpus),
                )
                .map_err(|e| VmError::Multiboot(e.to_string()))?,
            ),
            None => None,
        };

        let platform = |call: &'static str| move |hr: HResult| VmError::Platform(call, hr);
        let partition = Partition::create().map_err(platform("WHvCreatePartition"))?;
        partition
            .set_processor_count(u32::from(cpus))
            .map_err(platform("ProcessorCount"))?;
        partition
            .set_property_raw(LOCAL_APIC_EMULATION_MODE, &1u32.to_le_bytes())
            .map_err(platform("LocalApicEmulationMode"))?;
        // Topology leaves (HTT, NC, ApicIdSize) so that the processors share one package; empty for one processor.
        let topology: Vec<_> = hypervkit_hv::cpuid::topology_overrides(u32::from(cpus))
            .iter()
            .map(hypervkit_hv::cpuid::CpuidResult2::to_bytes)
            .collect();
        if !topology.is_empty() {
            partition
                .set_cpuid_results2(&topology)
                .map_err(platform("CpuidResultList2"))?;
        }
        partition
            .set_property_raw(
                SYNTHETIC_FEATURES_BANKS,
                &features_buffer(synthetic_mask(config)),
            )
            .map_err(platform("SyntheticProcessorFeaturesBanks"))?;
        // ---- windows_clock frequencies: begin ----
        if let Some(f) = super::clock_mask::resolve_frequencies(
            config,
            Capabilities::processor_clock_frequency,
            Capabilities::interrupt_clock_frequency,
        )
        .map_err(VmError::Clock)?
        {
            partition
                .set_processor_clock_frequency(f.tsc_hz)
                .map_err(platform("ProcessorClockFrequency"))?;
            partition
                .set_interrupt_clock_frequency(f.apic_hz)
                .map_err(platform("InterruptClockFrequency"))?;
        }
        // ---- windows_clock frequencies: end ----
        partition
            .set_property_raw(EXTENDED_VM_EXITS, &EXITS.to_le_bytes())
            .map_err(platform("ExtendedVmExits"))?;
        partition
            .set_msr_action_list(&crate::msr::action_entries())
            .map_err(platform("MsrActionList"))?;
        partition
            .exit_on_unhandled_msrs()
            .map_err(platform("X64MsrExitBitmap"))?;
        partition.setup().map_err(platform("WHvSetupPartition"))?;
        partition
            .map_gpa(&mut memory, 0)
            .map_err(platform("WHvMapGpaRange"))?;
        for vp in 0..u32::from(cpus) {
            partition
                .create_vp(vp)
                .map_err(platform("WHvCreateVirtualProcessor"))?;
        }
        if let Some(prepared) = &mut multiboot {
            prepared
                .apply(&partition)
                .map_err(platform("WHvSetVirtualProcessorRegisters"))?;
        }
        if let Some(plan) = &plan {
            let e = plan.entry;
            let flat =
                |selector, attributes| RegisterValue::segment(0, 0xffff_ffff, selector, attributes);
            partition
                .set_registers(
                    0,
                    &[
                        (reg::CR0, RegisterValue::from_u64(e.cr0)),
                        (reg::CR3, RegisterValue::from_u64(e.cr3)),
                        (reg::CR4, RegisterValue::from_u64(e.cr4)),
                        (reg::EFER, RegisterValue::from_u64(e.efer)),
                        (reg::GDTR, RegisterValue::table(e.gdt_base, e.gdt_limit)),
                        (reg::CS, flat(BOOT_CS, 0xA09B)),
                        (reg::DS, flat(BOOT_DS, 0xC093)),
                        (reg::ES, flat(BOOT_DS, 0xC093)),
                        (reg::SS, flat(BOOT_DS, 0xC093)),
                        (reg::RSI, RegisterValue::from_u64(e.rsi)),
                        (reg::RFLAGS, RegisterValue::from_u64(2)),
                        (reg::RIP, RegisterValue::from_u64(e.rip)),
                    ],
                )
                .map_err(platform("WHvSetVirtualProcessorRegisters"))?;
        }

        let chipset = (config.chipset || com1_receiver).then(|| {
            let mut host = ChipsetHost::new(clock.clone(), wall_seconds());
            if com1_receiver {
                host = host.with_com1_receiver();
                if !config.chipset {
                    host = host.without_rtc();
                }
            }
            if config.legacy_irq {
                // The 8259's vectors go to processor 0 as external interrupts (`vm::extint`): a guest on the 8259 normally
                // never enables its local APIC, which drops a fixed request.
                let host = host
                    .with_legacy_ide(
                        config
                            .ide
                            .as_ref()
                            .map(crate::chipset_host::IdeFactory::make),
                        config
                            .ide_cdrom
                            .as_ref()
                            .map(crate::chipset_host::IdeFactory::make),
                        &config.com1_input,
                        config.ide_compat,
                    )
                    .with_extint_delivery();
                // The legacy PC devices are the Multiboot guest's (`VmConfig::legacy_pc`), never a Linux guest's.
                let host = if config.legacy_pc {
                    host.with_legacy_pc(ram)
                } else {
                    host
                };
                // A legacy network card's interrupt is a level input of the 8259 pair (`VmConfig::legacy_nic`).
                if config.legacy_nic.is_some() {
                    host.with_nic_irq(crate::legacy_pci::CARD_IRQ)
                } else {
                    host
                }
            } else {
                host
            }
        });
        Self::with_monitor(
            partition,
            memory,
            clock,
            cpus,
            chipset,
            pci,
            multiboot.map(|p| p.report),
            ram,
            config,
        )
    }

    /// The last step of a boot: the monitor over the mapped memory, and the handle that owns it and the partition. A function of its own so that the large `Monitor` temporaries are not all in one stack frame.
    #[allow(clippy::too_many_arguments)] // what the boot steps made
    fn with_monitor(
        partition: Partition,
        memory: GuestMemory,
        clock: Arc<dyn Clock>,
        cpus: u8,
        chipset: Option<ChipsetHost>,
        pci: Option<PciHost>,
        multiboot: Option<MultibootReport>,
        ram: u64,
        config: &VmConfig,
    ) -> Result<Self, VmError> {
        // Built before the monitor takes the memory, so that a card that does not build cannot free the memory while the
        // partition still maps it (parameters are dropped last first, which would take the memory before the partition).
        let card = match config
            .legacy_nic
            .as_ref()
            .map(crate::legacy_pci::LegacyNic::build)
            .transpose()
        {
            Ok(card) => card,
            Err(e) => {
                drop(partition);
                return Err(VmError::Pci(format!("legacy network card: {e}")));
            }
        };
        let mut monitor = Monitor::new(memory, clock, u32::from(cpus));
        monitor.chipset = chipset.map(|host| Box::new(host) as _);
        monitor.bus.set_sleep_regs(SleepRegs::new(
            SLEEP_CONTROL_PORT,
            SLEEP_STATUS_PORT,
            S5_SLP_TYP,
        ));
        monitor.set_pci(pci);
        if let Some(card) = card {
            monitor.bus.set_legacy_pci(card);
        }
        monitor.configure_services(config);
        let fb = config
            .framebuffer
            .and_then(|fb| fb.base_in(ram).map(|base| (fb, base)));
        Ok(Self {
            partition,
            monitor,
            fb,
            multiboot,
        })
    }

    /// A copy of the guest's framebuffer, or `None` without [`VmConfig::framebuffer`]. The size is the host's own (the
    /// configured width, height and stride), never anything the guest wrote; the guest may be running, so the frame can
    /// be torn but not mis-sized. Its pixels are guest output and untrusted.
    #[must_use]
    pub fn framebuffer(&self) -> Option<crate::fb::FbFrame> {
        let (fb, base) = self.fb?;
        let bytes = self.monitor.memory.read(
            usize::try_from(base).ok()?,
            usize::try_from(fb.size()).ok()?,
        )?;
        crate::fb::FbFrame::new(fb.width(), fb.height(), fb.stride(), bytes).ok()
    }

    /// The frame a snapshot should show, and where it came from. The rule: the GPU's scanout frame once the guest has flushed
    /// it ([`PciHost::gpu_flushed_frame`]), else the boot framebuffer (`efifb`, [`Vm::framebuffer`]), else `None`. A GPU
    /// that was set up but never flushed has only a black frame, so the boot framebuffer wins there.
    #[must_use]
    pub fn snapshot_frame(&self) -> Option<(crate::fb::FbFrame, FrameSource)> {
        choose_frame(
            self.monitor
                .pci
                .as_ref()
                .and_then(PciHost::gpu_flushed_frame),
            self.framebuffer(),
        )
    }

    /// The exits so far by kind, and the addresses of the memory-access ones.
    #[must_use]
    pub fn exit_tally(&self) -> &ExitTally {
        &self.monitor.tally
    }

    /// What the VM has seen so far, ending as `ending`.
    #[must_use]
    pub fn report(&self, ending: Ending, elapsed: Duration) -> RunReport {
        self.monitor.report(ending, elapsed)
    }

    /// Where processor 0 is now: registers, code bytes, stack and frame-pointer chain. `None` unless the VM booted a
    /// Multiboot kernel, or if the registers cannot be read. Meant for after [`Vm::run`]; it reads and changes nothing.
    #[must_use]
    pub fn stop_state_text(&self) -> Option<String> {
        self.multiboot.as_ref()?;
        crate::vm::stop_state::text(
            |names| self.partition.get_registers(0, names).ok(),
            |linear| {
                let t = self
                    .partition
                    .translate_gva(0, linear, TranslateFlags::VALIDATE_READ)
                    .ok()?;
                (t.result == TranslateResult::Success).then_some(t.gpa | (linear & 0xfff))
            },
            |gpa, len| self.monitor.memory.read(usize::try_from(gpa).ok()?, len),
        )
    }

    /// Writes the guest's RAM from guest-physical 0, byte for byte, to `ram`, and returns that size with every processor's
    /// registers as text. For reading a guest that went quiet offline. Meant for after [`Vm::run`]: it reads the processors
    /// and RAM and changes neither, and the bytes are guest data, untrusted. An error means the dump is incomplete.
    ///
    /// # Errors
    /// The write failed, or a piece of RAM could not be read.
    pub fn dump_guest(
        &self,
        ram: &mut dyn std::io::Write,
    ) -> std::io::Result<crate::vm::guest_dump::GuestDump> {
        let registers = crate::vm::guest_dump::registers_text(self.monitor.cpus, |vp, names| {
            self.partition.get_registers(vp, names).ok()
        });
        let ram_bytes = crate::vm::guest_dump::write_ram(
            self.monitor.memory.len(),
            |at, len| self.monitor.memory.read(at, len),
            ram,
        )?;
        Ok(crate::vm::guest_dump::GuestDump {
            ram_bytes,
            registers,
        })
    }

    /// A handle that feeds the legacy COM1 from another thread during [`Vm::run`] (see [`SerialInput`]).
    #[must_use]
    pub fn serial_input(&self) -> SerialInput {
        self.monitor.serial_input()
    }

    /// Queues host input for the console. Does nothing without one; returns how many bytes were accepted.
    pub fn push_console_input(&mut self, bytes: &[u8]) -> usize {
        self.monitor
            .pci
            .as_mut()
            .map_or(0, |pci| pci.push_input(bytes))
    }

    /// Sets the balloon target before or between runs and raises the configuration change. Returns whether the target
    /// changed; false without a balloon.
    pub fn set_balloon_target(&mut self, pages: u32) -> bool {
        self.monitor
            .pci
            .as_mut()
            .is_some_and(|pci| pci.set_balloon_target(pages))
    }

    /// A handle that sets the balloon target from another thread during [`Vm::run`] (see [`BalloonControl`]).
    #[must_use]
    pub fn balloon_control(&self) -> BalloonControl {
        self.monitor.balloon_control()
    }

    /// A handle that asks the guest to shut down from another thread during [`Vm::run`] (see [`ShutdownControl`]).
    #[must_use]
    pub fn request_shutdown(&self) -> ShutdownControl {
        self.monitor.shutdown_control()
    }

    /// A handle that feeds the console from another thread during [`Vm::run`] (see [`ConsoleInput`]).
    #[must_use]
    pub fn console_input(&self) -> ConsoleInput {
        self.monitor.console_input()
    }

    /// The handle that injects pointer and key events into the synthetic display channels (see [`DisplayInput`]); `None`
    /// unless [`VmConfig::windows_display`] was set and the channels were offered.
    #[must_use]
    pub fn display_input(&self) -> Option<DisplayInput> {
        self.monitor.display_input()
    }

    /// Runs the processors until the guest halts, an exit cannot be handled, a call fails or `deadline` has passed.
    ///
    /// One host thread runs each processor; this thread handles their exits one at a time. It is event-driven: it blocks
    /// until an exit arrives, a waker calls, something is due (an IC negotiation delay; a retry while a host message is
    /// queued or an IC reply is awaited) or the deadline passes, and a processor is cancelled only to end the run. After
    /// each exit and each wake-up the monitor services the opened channels and posts at most one queued message per
    /// processor. A halt, an unhandled exit or a failure on any processor ends the run for all of them.
    /// [`RunReport::wake_counts`] says what woke it.
    pub fn run(&mut self, deadline: Duration) -> RunReport {
        self.run_limited(Some(deadline))
    }

    /// As [`Vm::run`] with no deadline of its own: the run ends when the guest halts or powers off, an exit cannot be handled,
    /// a call fails, or a stop arrives ([`Vm::control`], [`Vm::serial_input`]). Nothing ends it otherwise, so take a handle
    /// that can stop it first.
    pub fn run_unbounded(&mut self) -> RunReport {
        self.run_limited(None)
    }

    fn run_limited(&mut self, deadline: Option<Duration>) -> RunReport {
        let started = Instant::now();
        let ending = run_vps_limited(&self.partition, &mut self.monitor, started, deadline);
        let elapsed = started.elapsed();
        self.monitor.finish_control(&ending, elapsed);
        self.report(ending, elapsed)
    }

    /// Attaches the `Control` seam (see [`ControlHandle`]) and returns its handle. Take it before the run; a VM without one
    /// runs exactly as before. A second call replaces the first seam.
    #[must_use]
    pub fn control(&mut self, config: ControlConfig) -> ControlHandle {
        self.monitor.attach_control(config)
    }
}
