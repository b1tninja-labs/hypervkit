//! What the monitor does with an exit: I/O ports, memory-mapped chipset and PCI access, MSRs and hypercalls, and the interrupts
//! the exits leave to deliver.

use super::mmio_bridge::{self, BridgeError, MmioDevice};
use super::mmio_string::{self, StringExit};
use super::route::Route;
use super::string_io::{StringMemory, StringPort, answer_string_io};
use super::{EXIT_APIC_EOI, Ending, Hypervisor, Mem, Monitor, Step, next_rip};
use crate::bus::IoAccess;
use crate::device::{DeliveryError, InterruptSink};
use crate::msr::MsrOutcome;
use hypervkit_vmbus::hypercall::Effect;
use hypervkit_whv::{
    EXIT_HALT, EXIT_HYPERCALL, EXIT_INTERRUPT_WINDOW, EXIT_IO_PORT, EXIT_MEMORY_ACCESS,
    EXIT_MSR_ACCESS, ExitContext, GuestMemory, HResult, InterruptControl, IoPortContext,
    REG_PENDING_EVENT, RegisterValue, reg,
};

impl Monitor {
    /// Handles an exit of processor `vp`: answers it (the registers are set before this returns) or says why the run ends.
    pub(crate) fn handle_exit(
        &mut self,
        hv: &impl Hypervisor,
        vp: u32,
        exit: &ExitContext,
    ) -> Step {
        if let Some(count) = usize::try_from(vp)
            .ok()
            .and_then(|at| self.vp_exits.get_mut(at))
        {
            *count = count.saturating_add(1);
        }
        self.tally_exit(exit.reason);
        self.post_next(hv, vp, "");
        // The instruction pointer the guest resumes at. A value the processor could not have (past 2^64, or an MSR
        // instruction whose length is not that of `rdmsr`/`wrmsr` with prefixes) ends the run instead of wrapping, panicking
        // or being re-executed forever.
        let next = match exit.reason {
            EXIT_IO_PORT | EXIT_HYPERCALL | EXIT_MSR_ACCESS => match next_rip(exit) {
                Some(next) => next,
                None => {
                    return Step::End(Ending::Unhandled(format!(
                        "instruction pointer overflows after the exit: {exit:x?}"
                    )));
                }
            },
            _ => 0,
        };
        if exit.reason == EXIT_MSR_ACCESS && !(2..=15).contains(&exit.instruction_length) {
            return Step::End(Ending::Unhandled(format!(
                "msr access with an impossible instruction length {}: {exit:x?}",
                exit.instruction_length
            )));
        }
        let answered = match exit.reason {
            // A string instruction (`ins`, `outs`, with or without `rep`) takes its own path; every other port exit is
            // answered exactly as before.
            EXIT_IO_PORT => match exit.io_port_access().filter(|ctx| ctx.string_op) {
                Some(ctx) => match self.string_io_exit(hv, vp, &ctx, next) {
                    Ok(done) => done,
                    Err(why) => {
                        return Step::End(Ending::Unhandled(format!("{why}: {exit:x?}")));
                    }
                },
                None => self.io_exit(hv, vp, exit, next),
            },
            EXIT_MEMORY_ACCESS => match self.memory_exit(hv, vp, exit) {
                Ok(done) => done,
                Err(why) => {
                    return Step::End(Ending::Unhandled(format!("{why}: {exit:x?}")));
                }
            },
            EXIT_HYPERCALL => self.hypercall_exit(hv, vp, exit, next),
            EXIT_APIC_EOI if self.chipset.is_some() => {
                // The exit context is the vector in its low 32 bits; `Rip` is left alone (nothing says the instruction
                // must be skipped, and nothing has been observed).
                if let Some(chipset) = self.chipset.as_mut() {
                    chipset.eoi(exit.union_words[0].to_le_bytes()[0]);
                }
                Ok(())
            }
            EXIT_INTERRUPT_WINDOW if self.chipset.is_some() => {
                // The processor can take the external interrupt the monitor asked to be told about: the request is spent
                // and the delivery below injects the waiting vector (`vm::extint`).
                if let Some(extint) = self.chipset.as_mut().and_then(|c| c.extint_mut()) {
                    extint.window_exit();
                }
                Ok(())
            }
            EXIT_MSR_ACCESS => match self.msr_exit(hv, vp, exit, next) {
                Some(done) => done,
                None => {
                    return Step::End(Ending::Unhandled(format!(
                        "msr access outside the table: {exit:x?}"
                    )));
                }
            },
            EXIT_HALT => return Step::End(Ending::Halt { rip: exit.rip }),
            _ => return Step::End(Ending::Unhandled(format!("{exit:x?}"))),
        };
        if let Err(error) = answered {
            return Step::End(Ending::Failed(format!(
                "answering exit at {:#x}: {error:?}",
                exit.rip
            )));
        }
        if exit.reason == EXIT_MEMORY_ACCESS || self.net_poll_due() {
            // A device register was touched, perhaps a queue kick, or the poll interval has passed among other exits:
            // move frames through the switch, then serve the host input the console was holding and the frames the
            // switch delivered.
            self.pump_net();
            self.pump_console();
        }
        if exit.reason == EXIT_IO_PORT && self.bus.pm1a_powered_off() {
            return Step::End(Ending::GuestPoweredOff);
        }
        // The 8042 command 0xFE and port 0x92 bit 0 are I/O port writes, so the exit that wrote one is the one to end on.
        // `pc_reset_requested` is false without the legacy PC devices: Linux and every other path never gets here.
        if exit.reason == EXIT_IO_PORT && self.chipset.as_ref().is_some_and(|c| c.reset_requested())
        {
            return Step::End(Ending::GuestReset);
        }
        self.deliver_msi(hv);
        self.deliver_chipset(hv);
        self.deliver_extint(hv, Some(vp));
        self.housekeep(hv, false);
        Step::Continue
    }

    fn tally_exit(&mut self, reason: u32) {
        let tally = &mut self.tally;
        let count = match reason {
            EXIT_IO_PORT => &mut tally.port_io,
            EXIT_MEMORY_ACCESS => &mut tally.memory,
            EXIT_HYPERCALL => &mut tally.hypercall,
            EXIT_MSR_ACCESS => &mut tally.msr,
            EXIT_APIC_EOI => &mut tally.apic_eoi,
            EXIT_INTERRUPT_WINDOW => &mut tally.interrupt_window,
            EXIT_HALT => &mut tally.halt,
            _ => &mut tally.other,
        };
        *count = count.saturating_add(1);
    }

    /// Runs the chipset's timers and lines to the clock's time and asks the platform to deliver what the I/O APIC and the
    /// HPET have to send. A request the platform refuses is counted and logged, and the interrupt is lost.
    pub(crate) fn deliver_chipset(&mut self, hv: &impl Hypervisor) {
        if self.chipset.is_none() {
            return;
        }
        if self.pump_legacy_nic() && self.net_pump.is_some() {
            // The card gave the switch frames on this pass: move them, and whatever answers at once, now rather than at
            // the next idle poll. A card on port I/O raises no memory exit, which is the other place the hook runs.
            self.pump_net();
            self.pump_legacy_nic();
        }
        let Some(chipset) = self.chipset.as_mut() else {
            return;
        };
        if let Some(nic) = self.bus.legacy_pci_mut() {
            chipset.set_nic_line(nic.irq_asserted());
        }
        chipset.sync(&mut PlatformSink(hv));
    }

    /// Moves the legacy card's frames; whether it handed any to its link.
    fn pump_legacy_nic(&mut self) -> bool {
        let Some(nic) = self.bus.legacy_pci_mut() else {
            return false;
        };
        let before = nic.counters().tx_frames;
        nic.pump(&mut Mem(&mut self.memory));
        nic.counters().tx_frames != before
    }

    /// Injects the MSI-X messages the console has raised (or that the guest's unmasking released). A message that does
    /// not decode as an x86 MSI, or that the platform refuses, is logged and dropped.
    pub(crate) fn deliver_msi(&mut self, hv: &impl Hypervisor) {
        let Some(pci) = self.pci.as_mut() else {
            return;
        };
        for (device, message) in pci.take_messages() {
            let Some(control) = InterruptControl::from_msi(message.address, message.data) else {
                pci.dropped = pci.dropped.saturating_add(1);
                pci.note(format!(
                    "msi {:#x}/{:#x} does not decode; dropped",
                    message.address, message.data
                ));
                continue;
            };
            match hv.request_interrupt(control) {
                Ok(()) => {
                    pci.count_delivered(device);
                    if pci.delivered <= 20 {
                        pci.note(format!(
                            "msi {:#x}/{:#x} -> vector {:#x} destination {}",
                            message.address, message.data, control.vector, control.destination
                        ));
                    }
                }
                Err(error) => {
                    pci.dropped = pci.dropped.saturating_add(1);
                    pci.note(format!("request_interrupt {control:?} failed: {error:?}"));
                }
            }
        }
    }

    /// A memory-access exit: a load or store to a BAR of the console. `Ok` carries the result of answering the exit;
    /// `Err` says why the access cannot be served (no PCI host, no instruction bytes, an instruction the decoder does
    /// not handle, an address no BAR decodes), which ends the run.
    fn memory_exit(
        &mut self,
        hv: &impl Hypervisor,
        vp: u32,
        exit: &ExitContext,
    ) -> Result<Result<(), HResult>, String> {
        let access = exit
            .memory_access()
            .ok_or_else(|| "memory exit without detail".to_string())?;
        self.tally.address(access.gpa);
        let chipset_hit = self
            .chipset
            .as_ref()
            .is_some_and(|c| c.claims_mmio(access.gpa));
        if !chipset_hit && self.pci.is_none() && self.bus.legacy_pci().is_none() {
            return Err(format!(
                "memory access at {:#x} with no PCI host",
                access.gpa
            ));
        }
        let bytes = access.instruction();
        if bytes.is_empty() {
            let count = self
                .mmio_refusals
                .entry(BridgeError::NoInstructionBytes.reason())
                .or_default();
            *count = count.saturating_add(1);
            return Err(format!(
                "memory access at {:#x} came with no instruction bytes",
                access.gpa
            ));
        }
        let names: Vec<u32> = (0..16).collect();
        let registers = hv
            .get_registers(vp, &names)
            .map_err(|e| format!("reading registers for the decoder: {e:?}"))?;
        let mut file = [0u64; 16];
        for (slot, value) in file.iter_mut().zip(&registers) {
            *slot = value.as_u64();
        }
        // The code size comes from the exit's `CS`, `CR0.PE` and `EFER.LMA` (`mmio_bridge::code_mode`); the wide decoder
        // decodes in that size, the direction is checked against the access type, and the next instruction pointer wraps
        // at the code size (and never in 64-bit code, where an overflow ends the run). There is no fallback to the old
        // decoder: see the module documentation of `mmio_bridge` for why. A refusal is counted by reason, and ends the run.
        let outcome = mmio_bridge::emulate(&access, exit.rip, &file, &mut MonitorMmio(self));
        let done = match outcome {
            Ok(done) => done,
            Err(why) => {
                // A `movs` or `stos` against a device window (32- and 16-bit code, paging off) is emulated; any other
                // refusal, and every other string instruction, goes on to the counting below unchanged.
                if mmio_string::is_string_refusal(&why) {
                    match self.mmio_string_exit(hv, vp, &access, exit.rip, &file) {
                        StringExit::NotApplicable => {}
                        StringExit::Answered(done) => return Ok(done),
                        StringExit::Refused(text) => return Err(text),
                    }
                }
                let count = self.mmio_refusals.entry(why.reason()).or_default();
                *count = count.saturating_add(1);
                return Err(match why {
                    BridgeError::NoDeviceForLoad { .. } => {
                        format!("no BAR decodes the read at {:#x}", access.gpa)
                    }
                    BridgeError::NoDeviceForStore { .. } => {
                        format!("no BAR decodes the write at {:#x}", access.gpa)
                    }
                    BridgeError::RipOverflow => {
                        "instruction pointer overflows after the memory exit".to_string()
                    }
                    other => format!(
                        "instruction {bytes:02x?} at {:#x} not decoded ({other:?}), access at {:#x}",
                        exit.rip, access.gpa
                    ),
                });
            }
        };
        let next = RegisterValue::from_u64(done.next_rip);
        Ok(match done.register {
            Some((dest, value)) => hv.set_registers(
                vp,
                &[
                    (u32::from(dest), RegisterValue::from_u64(value)),
                    (reg::RIP, next),
                ],
            ),
            None => hv.set_registers(vp, &[(reg::RIP, next)]),
        })
    }

    /// The devices, in the order they are asked ([`Route`]).
    pub(crate) fn route(&mut self) -> (Route<'_>, &mut GuestMemory) {
        let route = Route {
            chipset: self.chipset.as_deref_mut().map(|c| c as _),
            pci: self.pci.as_mut(),
            bus: &mut self.bus,
        };
        (route, &mut self.memory)
    }

    /// A load of `size` bytes from guest-physical `gpa`; `None` when nothing decodes it.
    pub(crate) fn mmio_load(&mut self, gpa: u64, size: usize) -> Option<u64> {
        let (mut route, memory) = self.route();
        route.load(gpa, size, memory)
    }

    /// A store of the low `size` bytes of `value` to guest-physical `gpa`; false when nothing decodes it.
    pub(crate) fn mmio_store(&mut self, gpa: u64, size: usize, value: u64) -> bool {
        let (mut route, memory) = self.route();
        route.store(gpa, size, value, memory)
    }

    fn io_exit(
        &mut self,
        hv: &impl Hypervisor,
        vp: u32,
        exit: &ExitContext,
        next: u64,
    ) -> Result<(), HResult> {
        let access = IoAccess::decode(exit.union_words[2]);
        let (mut route, _) = self.route();
        let rax = route.port(exit.port, access, exit.union_words[4]);
        hv.set_registers(
            vp,
            &[
                (reg::RAX, RegisterValue::from_u64(rax)),
                (reg::RIP, RegisterValue::from_u64(next)),
            ],
        )
    }

    /// A string port exit (`ins`/`outs`): moves the elements between guest memory and the port devices
    /// ([`answer_string_io`]) and writes the registers back. `Ok` carries the result of answering; `Err` says why the exit
    /// cannot be answered, which ends the run. The counters of the answer (elements moved, a cap reached) are dropped
    /// here: the run report has no field for them yet.
    fn string_io_exit(
        &mut self,
        hv: &impl Hypervisor,
        vp: u32,
        ctx: &IoPortContext,
        next: u64,
    ) -> Result<Result<(), HResult>, String> {
        let (route, memory) = self.route();
        let mut memory = GuestStringMemory(memory);
        let mut ports = MonitorPorts(route);
        let answered = answer_string_io(hv, vp, next, ctx, &mut memory, &mut ports)?;
        if vp == 0 && answered.is_ok_and(|summary| summary.page_fault) {
            self.fault_pending = true;
        }
        Ok(answered.map(|_summary| ()))
    }

    /// An MSR exit, answered from the table in `crate::msr`; `None` when the table does not cover the access.
    pub(crate) fn msr_exit(
        &mut self,
        hv: &impl Hypervisor,
        vp: u32,
        exit: &ExitContext,
        next: u64,
    ) -> Option<Result<(), HResult>> {
        let access = exit.msr_access()?;
        let at = usize::try_from(vp).unwrap_or(usize::MAX);
        let next = RegisterValue::from_u64(next);
        match self.msrs.handle(at, access) {
            MsrOutcome::Read(value) => Some(hv.set_registers(
                vp,
                &[
                    (reg::RAX, RegisterValue::from_u64(value & 0xffff_ffff)),
                    (reg::RDX, RegisterValue::from_u64(value >> 32)),
                    (reg::RIP, next),
                ],
            )),
            MsrOutcome::Written => Some(hv.set_registers(vp, &[(reg::RIP, next)])),
            // Not answered (outside the table under the `Fault` policy): the guest gets the `#GP` it would have had; `Rip`
            // stays on the instruction. Under `ReadZeroWriteIgnore` an unknown access comes back as `Read(0)` or `Written`.
            MsrOutcome::Fault => Some(hv.set_registers(
                vp,
                &[(REG_PENDING_EVENT, hypervkit_whv::pending_gp_fault())],
            )),
        }
    }

    fn hypercall_exit(
        &mut self,
        hv: &impl Hypervisor,
        vp: u32,
        exit: &ExitContext,
        next: u64,
    ) -> Result<(), HResult> {
        let (control, input) = (exit.union_words[2], exit.union_words[3]);
        let outcome =
            self.hypercalls
                .handle(control, input, &Mem(&mut self.memory), &mut self.host);
        if let Effect::PostMessage {
            size,
            kind,
            target_vcpu,
            replies,
            ..
        } = outcome.effect
        {
            self.vmbus_log
                .push(format!("guest channel message {kind:?} ({size} bytes)"));
            if let Some(target) = target_vcpu {
                self.contact_vp = self.in_range(target, "contact target vcpu");
                self.vmbus_log.push(format!(
                    "connection target vcpu {target}: host messages go to vp {}",
                    self.contact_vp
                ));
            }
            self.queue(&replies);
            self.discover_channels();
        }
        hv.set_registers(
            vp,
            &[
                (reg::RAX, RegisterValue::from_u64(outcome.status)),
                (reg::RIP, RegisterValue::from_u64(next)),
            ],
        )?;
        for target in 0..self.cpus {
            while self.post_next(hv, target, "") {}
        }
        Ok(())
    }

    /// `target` if it names a processor of this VM; otherwise processor 0, with a line in the log.
    pub(crate) fn in_range(&mut self, target: u32, what: &str) -> u32 {
        if target < self.cpus {
            target
        } else {
            self.vmbus_log.push(format!(
                "{what} {target} is not a processor of this VM ({}); using vp 0",
                self.cpus
            ));
            0
        }
    }

    /// The processor named by an OPEN's target, or processor 0 when it names none of this VM's.
    pub(crate) fn clamp_vp(&self, target: u32) -> u32 {
        if target < self.cpus { target } else { 0 }
    }
}

/// Guest memory for a string instruction: guest-physical address `gpa` is the offset into the one block, as for the
/// VMBus rings. With paging on the exit is refused before this is used.
struct GuestStringMemory<'a>(&'a mut GuestMemory);

impl StringMemory for GuestStringMemory<'_> {
    fn read(&mut self, addr: u64, out: &mut [u8]) -> Result<(), super::string_io::MemFault> {
        let at = usize::try_from(addr).map_err(|_| super::string_io::MemFault)?;
        let bytes = self
            .0
            .read(at, out.len())
            .ok_or(super::string_io::MemFault)?;
        out.copy_from_slice(&bytes);
        Ok(())
    }

    fn write(&mut self, addr: u64, data: &[u8]) -> Result<(), super::string_io::MemFault> {
        let at = usize::try_from(addr).map_err(|_| super::string_io::MemFault)?;
        if self.0.write(at, data) {
            Ok(())
        } else {
            Err(super::string_io::MemFault)
        }
    }
}

/// The platform as the chipset's sink.
struct PlatformSink<'a, H>(&'a H);

impl<H: Hypervisor> InterruptSink for PlatformSink<'_, H> {
    fn fixed(&mut self, control: InterruptControl) -> Result<(), DeliveryError> {
        self.0
            .request_interrupt(control)
            .map_err(|error| DeliveryError(format!("{error:?}")))
    }
}

/// The port devices of the monitor behind one string instruction: the same route as `io_exit`, one element at a time.
struct MonitorPorts<'a>(Route<'a>);

impl StringPort for MonitorPorts<'_> {
    fn port_in(&mut self, port: u16, size: u8) -> u32 {
        let access = IoAccess { write: false, size };
        // With `rax` 0 the merged result is the value read, masked to the width.
        let merged = self.0.port(port, access, 0);
        u32::try_from(merged & u64::from(access.mask())).unwrap_or(0)
    }

    fn port_out(&mut self, port: u16, size: u8, value: u32) {
        let access = IoAccess { write: true, size };
        self.0.port(port, access, u64::from(value));
    }
}

/// The monitor as the device window of the MMIO bridge: the chipset's pages first, then the PCI BARs.
struct MonitorMmio<'a>(&'a mut Monitor);

impl MmioDevice for MonitorMmio<'_> {
    fn load(&mut self, gpa: u64, size: usize) -> Option<u64> {
        self.0.mmio_load(gpa, size)
    }

    fn store(&mut self, gpa: u64, size: usize, value: u64) -> bool {
        self.0.mmio_store(gpa, size, value)
    }
}

#[cfg(test)]
mod dispatch_tests;
#[cfg(test)]
mod tests;
