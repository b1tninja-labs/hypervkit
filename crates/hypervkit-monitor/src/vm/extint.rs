//! The 8259's interrupts reach processor 0 as **external interrupts**, not through the local APIC.
//!
//! A real 8259 raises the processor's INTR line and the processor acknowledges it when `RFLAGS.IF` is set and no interrupt
//! shadow is active. The first version of this crate stood in with a fixed, edge-triggered request to the emulated local
//! APIC (`WHvRequestInterrupt`). A guest that never enables its local APIC (a Multiboot kernel on the 8259 does not) drops
//! such a request: the call returns `Ok`, the APIC is software-disabled, and the PIC already holds the vector in service, so
//! no handler ran and no second vector came (`docs/multiboot-cli-real-run-2026-12-20.md`, measured 2026-12-20).
//!
//! The route here is the one the SDK header documents for a host that emulates its own interrupt controller
//! (`WinHvPlatformDefs.h`, SDK 10.0.26100.0):
//!
//! - `WHvRegisterPendingInterruption` (0x80000000, `WHV_X64_PENDING_INTERRUPTION_REGISTER`, :974-989) with
//!   `InterruptionPending` = 1, `InterruptionType` = 0 (`WHvX64PendingInterrupt`, :3252) and the vector injects an external
//!   interrupt at the processor's next entry. It is written only when the processor can take it, as the header's
//!   `WHV_X64_INTERRUPT_STATE_REGISTER` (:960-970, `InterruptShadow`) and `RFLAGS.IF` say, and no interruption is already
//!   pending (that register's bit 0).
//! - Otherwise `WHvX64RegisterDeliverabilityNotifications` (0x80000004, :1192-1208) with `InterruptNotification` asks for a
//!   `WHvRunVpExitReasonX64InterruptWindow` exit (0x7, :2815; its context, :3257-3260, names the type that became
//!   deliverable) as soon as the processor can take one; [`Monitor::handle_exit`] answers it by injecting.
//!   **Measured 2026-12-20 (xApic emulation, a guest with `IF` clear for about 100 ms and then `sti` and `pause`): the register
//!   write succeeded and no interrupt-window exit ever came** (`window exits 0` in the run report); the delivery that worked
//!   was the periodic cancel below. The request is kept because it costs one register write and the header documents it, but
//!   nothing relies on it.
//!
//! **Order.** The PIC is acknowledged at the injection, but the vector is chosen when the processor first could not take
//! it: the monitor reaches a running processor much later than a real `sti` would (the cancel below, about 60 times a
//! second in the run of `docs/targets/legacy.md` 16.79), so a choice by priority at the injection gave a 100 Hz tick
//! every time and the disk and serial lines nothing (16.80).
//!
//! A processor that executed `hlt` under the emulated APIC reads `HaltSuspend` (bit 1 of `WHvRegisterInternalActivityState`,
//! 0x80000005, :1212-1223) and stays halted when an interruption is written, so the injection clears that bit too (measured
//! 2026-12-20: without it the handler never ran).
//!
//! Registers of a processor can be written only while its thread waits for the monitor's answer (its `run_once` has
//! returned). A processor that is running, or halted inside the hypervisor (`hlt` with the emulated APIC is not an exit), is
//! cancelled so that it returns, and the vector is injected when the cancel arrives ([`Monitor::service_parked`]). While a
//! vector waits and no window is armed, [`Monitor::next_due`] schedules a retry every [`EXTINT_RETRY`], so a cancel that
//! raced with the processor's next `run_once` is repeated. With a window armed the cancel is repeated every
//! [`EXTINT_ARMED_RECHECK`] all the same: no window exit was observed, whether the processor spun or executed `hlt` after
//! the request.
//!
//! Only processor 0 receives them (the PIC is wired to the boot processor). Everything here is inert unless
//! [`crate::chipset_host::ChipsetHost::with_extint_delivery`] was used, which `VmConfig::legacy_irq` does.

use super::{Hypervisor, Monitor};
use hypervkit_whv::{
    DELIVERABILITY_INTERRUPT_NOTIFICATION, INTERNAL_ACTIVITY_HALT_SUSPEND,
    REG_DELIVERABILITY_NOTIFICATIONS, REG_INTERNAL_ACTIVITY_STATE, REG_INTERRUPT_STATE,
    REG_PENDING_EVENT, REG_PENDING_INTERRUPTION, RegisterValue, pending_external_interrupt, reg,
};
use std::time::Duration;

/// How long after the last servicing pass the monitor looks again while a PIC vector waits and no interrupt window is armed
/// (the cancel that should have parked processor 0 may have raced with its `run_once`). The host's choice.
pub(crate) const EXTINT_RETRY: Duration = Duration::from_millis(5);
/// How long a cancel waits for the next one while an interrupt window is armed. The host's choice.
pub(crate) const EXTINT_ARMED_RECHECK: Duration = Duration::from_millis(10);

/// `RFLAGS.IF`.
const RFLAGS_IF: u64 = 1 << 9;
/// `WHV_X64_INTERRUPT_STATE_REGISTER.InterruptShadow`.
const INTERRUPT_SHADOW: u64 = 1;
/// `WHV_X64_PENDING_INTERRUPTION_REGISTER.InterruptionPending`.
const INTERRUPTION_PENDING: u64 = 1;
/// `WHV_X64_PENDING_EXCEPTION_EVENT.EventPending`.
const EVENT_PENDING: u64 = 1;

/// Whether a processor with these register values can take an external interrupt now.
pub(crate) const fn can_take_external_interrupt(
    rflags: u64,
    interrupt_state: u64,
    pending_interruption: u64,
) -> bool {
    rflags & RFLAGS_IF != 0
        && interrupt_state & INTERRUPT_SHADOW == 0
        && pending_interruption & INTERRUPTION_PENDING == 0
}

impl Monitor {
    /// Moves the PIC vector waiting for processor 0, if any, towards the guest. `parked` is the processor whose thread waits
    /// for the monitor's answer right now (`None` from a servicing pass with no processor to answer).
    ///
    /// - Processor 0 parked and able to take it: the vector is injected.
    /// - Processor 0 parked and not able (`IF` clear, an interrupt shadow, or an interruption pending): an interrupt-window
    ///   exit is asked for, once.
    /// - Processor 0 not parked: it is cancelled so that it parks (at most every [`EXTINT_ARMED_RECHECK`] while a window is
    ///   armed).
    pub(crate) fn deliver_extint(&mut self, hv: &impl Hypervisor, parked: Option<u32>) {
        let Some(extint) = self.chipset.as_mut().and_then(|c| c.extint_mut()) else {
            return;
        };
        let Some(vector) = extint.peek() else {
            return;
        };
        if parked != Some(0) {
            // Cancel so that processor 0 parks. With a window armed the window exit should bring it back, but none was ever
            // observed (measured 2026-12-20: `sti; hlt` with the window armed ran to the 20 s deadline before this recheck
            // existed, and `sti; pause` reported `window exits 0`), so the
            // cancel is repeated at a slow rate: [`EXTINT_ARMED_RECHECK`].
            let now = self.clock.now();
            let due = !extint.window_armed()
                || self
                    .extint_last_stop
                    .is_none_or(|at| now.saturating_sub(at) >= EXTINT_ARMED_RECHECK);
            if due {
                self.extint_last_stop = Some(now);
                extint.stop_requested();
                hv.cancel(0);
            }
            return;
        }
        let state = hv.get_registers(
            0,
            &[
                reg::RFLAGS,
                REG_INTERRUPT_STATE,
                REG_PENDING_INTERRUPTION,
                REG_INTERNAL_ACTIVITY_STATE,
            ],
        );
        let [rflags, interrupt_state, pending, activity] = match state.as_deref() {
            Ok([a, b, c, d]) => [a.as_u64(), b.as_u64(), c.as_u64(), d.as_u64()],
            Ok(other) => {
                extint.failed(&format!("{} registers read back", other.len()));
                return;
            }
            Err(error) => {
                extint.failed(&format!("reading the interrupt state: {error:?}"));
                return;
            }
        };
        if self.fault_pending {
            // An exception the processor has not entered yet goes first; reading the register says whether it has.
            let event = hv.get_registers(0, &[REG_PENDING_EVENT]);
            let Ok([event]) = event.as_deref() else {
                extint.failed("reading the pending event");
                return;
            };
            self.fault_pending = event.as_u64() & EVENT_PENDING != 0;
        }
        if !self.fault_pending && can_take_external_interrupt(rflags, interrupt_state, pending) {
            let mut writes = vec![(
                REG_PENDING_INTERRUPTION,
                RegisterValue::from_u64(pending_external_interrupt(vector)),
            )];
            if activity & INTERNAL_ACTIVITY_HALT_SUSPEND != 0 {
                // A processor halted by `hlt` stays halted when an interruption is written: wake it with the injection.
                writes.push((
                    REG_INTERNAL_ACTIVITY_STATE,
                    RegisterValue::from_u64(activity & !INTERNAL_ACTIVITY_HALT_SUSPEND),
                ));
            }
            match hv.set_registers(0, &writes) {
                Ok(()) => {
                    extint.injected();
                    if extint.peek().is_none() {
                        return;
                    }
                    // More vectors wait, and one interruption is pending now: ask to be told when the next can go.
                }
                Err(error) => {
                    extint.failed(&format!("writing the pending interruption: {error:?}"));
                    return;
                }
            }
        }
        // What could not go now goes first at the next chance: the tick must not overtake it for ever.
        extint.held();
        if extint.window_armed() {
            return;
        }
        let ask = hv.set_registers(
            0,
            &[(
                REG_DELIVERABILITY_NOTIFICATIONS,
                RegisterValue::from_u64(DELIVERABILITY_INTERRUPT_NOTIFICATION),
            )],
        );
        match ask {
            Ok(()) => extint.deferred(),
            Err(error) => {
                extint.failed(&format!("asking for an interrupt window: {error:?}"));
            }
        }
    }
}

#[cfg(test)]
mod tests;
