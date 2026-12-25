//! When the monitor looks again: the servicing pass, the pumps it runs, the next-wake computation and the console-text
//! fallback for a guest that powers off.

use super::extint::{EXTINT_ARMED_RECHECK, EXTINT_RETRY};
use super::{
    Hypervisor, Monitor, NET_POLL, OUTBOX_RETRY, POWER_OFF_GRACE, POWER_OFF_LINES, REPLY_POLL,
    WakeReason,
};
use crate::pci_host::PciHost;
use hypervkit_ic::IcChannel;
use std::time::{Duration, Instant};

impl Monitor {
    /// The monitor woke with no exit to answer: count why, pump the console, deliver its interrupts and service the
    /// channels and outboxes. No processor is cancelled: the hypervisor and the guest memory are reachable from this
    /// thread while the processors run, as `housekeep` already relied on when an exit of one processor posted to another.
    pub(crate) fn service(&mut self, hv: &impl Hypervisor, reason: WakeReason) {
        self.service_parked(hv, reason, None);
    }

    /// [`Monitor::service`] when processor `parked` is waiting for the monitor's answer (so its registers may be written):
    /// the cancel of [`Monitor::deliver_extint`] arrives this way.
    pub(crate) fn service_parked(
        &mut self,
        hv: &impl Hypervisor,
        reason: WakeReason,
        parked: Option<u32>,
    ) {
        match reason {
            WakeReason::Timer => self.wake_counts.timer += 1,
            WakeReason::Poll => self.wake_counts.poll += 1,
            WakeReason::Input => self.wake_counts.input += 1,
            WakeReason::Cancelled => self.wake_counts.cancelled += 1,
        }
        if reason == WakeReason::Input {
            self.take_pushed_input();
        }
        self.pump_net();
        self.pump_console();
        self.deliver_msi(hv);
        self.deliver_chipset(hv);
        self.deliver_extint(hv, parked);
        self.housekeep(hv, true);
    }

    /// Calls the network pump hook once, if there is one, with the monitor's clock in milliseconds. Called at most once per
    /// servicing pass, once per memory exit (a device register or queue kick) and once per pass in which the legacy card
    /// transmitted: one call is a switch poll of at most 64
    /// frames and a peer poll of at most 64, so the work per pass is bounded. It runs before [`Monitor::pump_console`],
    /// whose device pass then takes what the hook delivered to the guest's port.
    pub(crate) fn pump_net(&mut self) {
        let Some(pump) = &self.net_pump else {
            return;
        };
        self.last_net_pump = self.clock.now();
        let millis = u64::try_from(self.last_net_pump.as_millis()).unwrap_or(u64::MAX);
        pump.call(millis);
        self.net_pump_calls += 1;
    }

    /// Whether a hook is installed and [`NET_POLL`] has passed since its last call. Exits closer together than that keep
    /// the monitor from ever waiting it out, so an exit asks this.
    pub(crate) fn net_poll_due(&self) -> bool {
        self.net_pump.is_some() && self.clock.now() >= self.last_net_pump + NET_POLL
    }

    /// Hands the follow sink, if any, the serial and console bytes written since the last call.
    pub(crate) fn pump_follow(&mut self) {
        self.pump_tap();
        if let Some(follow) = self.follow.as_mut() {
            let uart = self.bus.uart();
            let console = self.pci.as_ref().map_or(&[][..], PciHost::output);
            follow.pump(uart.output(), uart.dropped(), console);
        }
    }

    pub(crate) fn pump_console(&mut self) {
        if let Some(pci) = self.pci.as_mut() {
            pci.pump(&mut self.memory);
        }
    }

    /// The earliest clock time at which something is due without an exit, and what it is. `None` when nothing is: the
    /// monitor then waits for an exit, a waker or the deadline.
    pub(crate) fn next_due(&self) -> Option<(Duration, WakeReason)> {
        let mut best: Option<(Duration, WakeReason)> = None;
        let mut consider = |at: Duration, why: WakeReason| {
            if best.is_none_or(|(earliest, _)| at < earliest) {
                best = Some((at, why));
            }
        };
        for at in self.channels.iter().filter_map(IcChannel::negotiation_due) {
            consider(at, WakeReason::Timer);
        }
        if self.outboxes.iter().any(|outbox| !outbox.is_empty()) {
            consider(self.last_service + OUTBOX_RETRY, WakeReason::Poll);
        }
        if self.net_pump.is_some() {
            // A frame another port puts on the switch raises no exit; look again NET_POLL after the last look.
            consider(self.last_net_pump + NET_POLL, WakeReason::Poll);
        }
        for at in self.channels.iter().filter_map(IcChannel::request_due) {
            consider(at, WakeReason::Timer);
        }
        if let Some(engine) = &self.engine {
            if let Some(at) = engine.next_deadline() {
                consider(at, WakeReason::Timer);
            }
            if self.channels.iter().any(IcChannel::is_engine) {
                // The guest's replies to the engine's requests raise no exit; look again unless an exit comes first.
                consider(self.last_service + REPLY_POLL, WakeReason::Poll);
            }
        }
        if self.channels.iter().any(IcChannel::awaiting_reply) || self.watching_for_power_off() {
            consider(self.last_service + REPLY_POLL, WakeReason::Poll);
        }
        if let Some(at) = self.chipset.as_ref().and_then(|c| c.next_due()) {
            consider(at, WakeReason::Timer);
        }
        if let Some(extint) = self
            .chipset
            .as_ref()
            .and_then(|c| c.extint())
            .filter(|e| e.peek().is_some())
        {
            // A PIC vector waits for processor 0 to be parked; the cancel that should park it may have been missed, and a
            // processor halted after an interrupt-window request never gets its exit.
            let every = if extint.window_armed() {
                EXTINT_ARMED_RECHECK
            } else {
                EXTINT_RETRY
            };
            consider(self.last_service + every, WakeReason::Poll);
        }
        if let Some(at) = self.control_due() {
            consider(at, WakeReason::Timer);
        }
        if !self.probes_open.is_empty() {
            // A probe channel never says when the guest will write; look again unless an exit comes first.
            consider(self.last_service + REPLY_POLL, WakeReason::Poll);
        }
        best
    }

    /// Whether the guest has accepted a shutdown request and the run is waiting for it to go quiet.
    pub(crate) fn watching_for_power_off(&self) -> bool {
        self.results.shutdown_reply == Some(0)
    }

    /// Whether the guest has accepted a shutdown request and has since printed the kernel's halt or power-down line. It
    /// halts with interrupts off, which produces no exit, so nothing else tells the monitor.
    ///
    /// Each call looks only at the serial bytes written since the last call, plus as many before them as the longest line
    /// is long less one (a line may straddle two calls); the answer, once the line has been seen, is remembered.
    pub(crate) fn guest_powered_off(&mut self) -> bool {
        self.scan_for_power_line();
        self.watching_for_power_off() && self.power_line_found
    }

    fn scan_for_power_line(&mut self) {
        if self.power_line_found {
            return;
        }
        let uart = self.bus.uart();
        let total = uart.total_written();
        let new = total - self.power_scanned;
        if new == 0 {
            return;
        }
        let longest = POWER_OFF_LINES.iter().map(|l| l.len()).max().unwrap_or(0);
        let recent = uart.recent();
        let want = usize::try_from(new)
            .unwrap_or(usize::MAX)
            .saturating_add(longest - 1)
            .min(recent.len());
        let window = &recent[recent.len() - want..];
        self.power_scan_work += window.len() as u64;
        self.power_line_found = POWER_OFF_LINES.iter().any(|line| {
            window
                .windows(line.len())
                .any(|candidate| candidate == line.as_bytes())
        });
        self.power_scanned = total;
    }

    /// The console-text fallback: [`Monitor::guest_powered_off`] has held for [`POWER_OFF_GRACE`] of wall time without the
    /// guest's sleep-register write having ended the run.
    pub(crate) fn power_off_by_text(&mut self) -> bool {
        if !self.guest_powered_off() {
            return false;
        }
        self.power_line_seen
            .get_or_insert_with(Instant::now)
            .elapsed()
            >= POWER_OFF_GRACE
    }

    /// Services the monitor if something is due at the clock's time now. Returns whether it did.
    pub(crate) fn wake_if_due(&mut self, hv: &impl Hypervisor) -> bool {
        match self.next_due() {
            Some((at, reason)) if at <= self.clock.now() => {
                self.service(hv, reason);
                true
            }
            _ => false,
        }
    }

    /// How long the monitor may block for the next thing that is due, `None` for nothing.
    pub(crate) fn wait_for_due(&self) -> Option<Duration> {
        self.next_due()
            .map(|(at, _)| at.saturating_sub(self.clock.now()))
    }

    /// What the prototype did before every run: step the channel exchanges and, once a channel is open (or at a wake-up,
    /// which exists to deliver what is queued), offer each processor the message at the front of its outbox.
    pub(crate) fn housekeep(&mut self, hv: &impl Hypervisor, woken: bool) {
        self.last_service = self.clock.now();
        self.service_channels(hv);
        if woken || !self.channels.is_empty() {
            for vp in 0..self.cpus {
                self.post_next(hv, vp, "(wake)");
            }
        }
    }
}
