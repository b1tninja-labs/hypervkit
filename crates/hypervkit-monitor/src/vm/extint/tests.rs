//! The external-interrupt route end to end against a scripted hypervisor: what is read, what is written and when the
//! processor is cancelled. No partition is created.

use super::super::{Hypervisor, Monitor, Step, WakeReason};
use super::{EXTINT_ARMED_RECHECK, EXTINT_RETRY, can_take_external_interrupt};
use crate::bus::IoAccess;
use crate::chipset_host::ChipsetHost;
use crate::clock::ManualClock;
use hypervkit_whv::{
    DELIVERABILITY_INTERRUPT_NOTIFICATION, EXIT_INTERRUPT_WINDOW, ExitContext, GuestMemory,
    HResult, INTERNAL_ACTIVITY_HALT_SUSPEND, InterruptControl, REG_DELIVERABILITY_NOTIFICATIONS,
    REG_INTERNAL_ACTIVITY_STATE, REG_INTERRUPT_STATE, REG_PENDING_EVENT, REG_PENDING_INTERRUPTION,
    RegisterValue, Run, pending_external_interrupt, reg,
};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const IF: u64 = 1 << 9;

/// A hypervisor whose processor-0 registers are set by the test and that records every write and cancel.
struct Fake {
    rflags: Mutex<u64>,
    interrupt_state: Mutex<u64>,
    pending: Mutex<u64>,
    activity: Mutex<u64>,
    event: Mutex<u64>,
    fail_reads: bool,
    fail_writes: bool,
    reads: Mutex<u32>,
    writes: Mutex<Vec<Vec<(u32, u64)>>>,
    cancels: Mutex<Vec<u32>>,
    interrupts: Mutex<Vec<InterruptControl>>,
}

impl Fake {
    fn new(rflags: u64) -> Self {
        Self {
            rflags: Mutex::new(rflags),
            interrupt_state: Mutex::new(0),
            pending: Mutex::new(0),
            activity: Mutex::new(0),
            event: Mutex::new(0),
            fail_reads: false,
            fail_writes: false,
            reads: Mutex::new(0),
            writes: Mutex::new(Vec::new()),
            cancels: Mutex::new(Vec::new()),
            interrupts: Mutex::new(Vec::new()),
        }
    }

    fn writes(&self) -> Vec<Vec<(u32, u64)>> {
        self.writes.lock().unwrap().clone()
    }

    fn cancels(&self) -> Vec<u32> {
        self.cancels.lock().unwrap().clone()
    }
}

impl Hypervisor for Fake {
    fn run_once(&self, _vp: u32) -> Result<Run, HResult> {
        Err(HResult(-1))
    }
    fn cancel(&self, vp: u32) {
        self.cancels.lock().unwrap().push(vp);
    }
    fn set_registers(&self, _vp: u32, registers: &[(u32, RegisterValue)]) -> Result<(), HResult> {
        if self.fail_writes {
            return Err(HResult(-5));
        }
        self.writes
            .lock()
            .unwrap()
            .push(registers.iter().map(|r| (r.0, r.1.as_u64())).collect());
        Ok(())
    }
    fn post_synic_message(&self, _vp: u32, _sint: u32, _message: &[u8]) -> Result<(), HResult> {
        Ok(())
    }
    fn signal_synic_event(&self, _vp: u32, _sint: u8, _flag: u16) -> Result<bool, HResult> {
        Ok(true)
    }
    fn get_registers(&self, _vp: u32, names: &[u32]) -> Result<Vec<RegisterValue>, HResult> {
        *self.reads.lock().unwrap() += 1;
        if self.fail_reads {
            return Err(HResult(-6));
        }
        Ok(names
            .iter()
            .map(|name| {
                RegisterValue::from_u64(match *name {
                    reg::RFLAGS => *self.rflags.lock().unwrap(),
                    REG_INTERRUPT_STATE => *self.interrupt_state.lock().unwrap(),
                    REG_PENDING_INTERRUPTION => *self.pending.lock().unwrap(),
                    REG_INTERNAL_ACTIVITY_STATE => *self.activity.lock().unwrap(),
                    REG_PENDING_EVENT => *self.event.lock().unwrap(),
                    _ => 0,
                })
            })
            .collect())
    }
    fn request_interrupt(&self, control: InterruptControl) -> Result<(), HResult> {
        self.interrupts.lock().unwrap().push(control);
        Ok(())
    }
}

fn out(h: &mut ChipsetHost, port: u16, value: u8) {
    h.port_io(
        port,
        IoAccess {
            write: true,
            size: 1,
        },
        u64::from(value),
    );
}

fn init_pic(h: &mut ChipsetHost) {
    for (port, value) in [
        (0x20, 0x11),
        (0x21, 0x20),
        (0x21, 0x04),
        (0x21, 0x01),
        (0xa0, 0x11),
        (0xa1, 0x28),
        (0xa1, 0x02),
        (0xa1, 0x01),
        (0x21, 0x00),
        (0xa1, 0x00),
    ] {
        out(h, port, value);
    }
}

/// A monitor with the legacy devices on the external-interrupt route and `vectors` waiting: IRQ 0 (0x20) after one PIT period,
/// and with two, COM1's IRQ 4 (0x24) first, which the higher-priority IRQ 0 then nests over.
fn monitor_with(vectors: usize) -> (Monitor, Arc<ManualClock>) {
    monitor_with_pit(vectors, 0x34)
}

/// [`monitor_with`] with the PIT control word `control` (0x30 is mode 0: one edge, so nothing else is ever due).
fn monitor_with_pit(vectors: usize, control: u8) -> (Monitor, Arc<ManualClock>) {
    let clock = Arc::new(ManualClock::new());
    let memory = GuestMemory::new(1 << 20).expect("guest memory");
    let mut m = Monitor::new(memory, clock.clone(), 2);
    let mut host = ChipsetHost::new(clock.clone(), 1_800_000_000)
        .with_legacy(None, &[])
        .with_extint_delivery();
    init_pic(&mut host);
    if vectors == 2 {
        out(&mut host, 0x3f9, 0x01); // IER: received data
        out(&mut host, 0x3fc, 0x08); // MCR: OUT2
        assert_eq!(host.push_com1_input(b"x"), 1);
        assert!(host.sync().is_empty());
    }
    if vectors >= 1 {
        out(&mut host, 0x43, control);
        out(&mut host, 0x40, 0xa9);
        out(&mut host, 0x40, 0x04); // 1193
        clock.advance(Duration::from_micros(1500));
        assert!(host.sync().is_empty());
    }
    m.chipset = Some(Box::new(host));
    (m, clock)
}

fn queued(m: &Monitor) -> Option<u8> {
    m.chipset.as_ref().unwrap().host().peek_extint()
}

fn counts(m: &Monitor) -> crate::ExtIntReport {
    m.chipset
        .as_ref()
        .unwrap()
        .host()
        .report()
        .legacy
        .unwrap()
        .extint
        .unwrap()
}

#[test]
fn the_deliverability_rule_needs_if_no_shadow_and_nothing_pending() {
    assert!(can_take_external_interrupt(IF, 0, 0));
    assert!(
        can_take_external_interrupt(IF | 0x202, 2, 0),
        "NmiMasked is not a shadow"
    );
    assert!(!can_take_external_interrupt(0x2, 0, 0), "IF clear");
    assert!(!can_take_external_interrupt(IF, 1, 0), "interrupt shadow");
    assert!(
        !can_take_external_interrupt(IF, 0, 1),
        "an interruption already pending"
    );
    assert!(
        !can_take_external_interrupt(IF, 0, 0x2_0001),
        "pending, with a vector"
    );
}

#[test]
fn a_parked_processor_that_can_take_it_gets_the_vector_as_a_pending_interruption() {
    let (mut m, _) = monitor_with(1);
    let hv = Fake::new(IF | 2);
    m.deliver_extint(&hv, Some(0));
    assert_eq!(
        hv.writes(),
        [[(REG_PENDING_INTERRUPTION, pending_external_interrupt(0x20))]],
        "one write, no activity write: the processor was not halted"
    );
    assert_eq!(queued(&m), None);
    let c = counts(&m);
    assert_eq!((c.injected, c.deferred, c.failures), (1, 0, 0));
    assert!(hv.cancels().is_empty());
    assert!(
        hv.interrupts.lock().unwrap().is_empty(),
        "never through the APIC"
    );
}

#[test]
fn a_halted_processor_is_woken_by_clearing_halt_suspend_with_the_injection_and_other_bits_stay() {
    let (mut m, _) = monitor_with(1);
    let hv = Fake::new(IF | 2);
    *hv.activity.lock().unwrap() = INTERNAL_ACTIVITY_HALT_SUSPEND | 0b101;
    m.deliver_extint(&hv, Some(0));
    assert_eq!(
        hv.writes(),
        [[
            (REG_PENDING_INTERRUPTION, pending_external_interrupt(0x20)),
            (REG_INTERNAL_ACTIVITY_STATE, 0b101),
        ]]
    );
    assert_eq!(counts(&m).injected, 1);
}

#[test]
fn a_processor_that_cannot_take_it_gets_one_interrupt_window_request_and_the_vector_waits() {
    for (label, rflags, state, pending) in [
        ("IF clear", 2u64, 0u64, 0u64),
        ("interrupt shadow", IF | 2, 1, 0),
        ("already pending", IF | 2, 0, 0x20_0001),
    ] {
        let (mut m, _) = monitor_with(1);
        let hv = Fake::new(rflags);
        *hv.interrupt_state.lock().unwrap() = state;
        *hv.pending.lock().unwrap() = pending;
        m.deliver_extint(&hv, Some(0));
        assert_eq!(
            hv.writes(),
            [[(
                REG_DELIVERABILITY_NOTIFICATIONS,
                DELIVERABILITY_INTERRUPT_NOTIFICATION
            )]],
            "{label}"
        );
        assert_eq!(queued(&m), Some(0x20), "{label}: the vector waits");
        assert!(
            m.chipset.as_ref().unwrap().host().extint_window_armed(),
            "{label}"
        );
        let c = counts(&m);
        assert_eq!((c.injected, c.deferred), (0, 1), "{label}");
        // Asked for once: another pass while the request is armed writes nothing.
        m.deliver_extint(&hv, Some(0));
        assert_eq!(hv.writes().len(), 1, "{label}");
        assert_eq!(counts(&m).deferred, 1, "{label}");
        assert!(hv.cancels().is_empty(), "{label}");
    }
}

#[test]
fn the_interrupt_window_exit_clears_the_request_and_injects_when_the_processor_can_now_take_it() {
    let (mut m, _) = monitor_with(1);
    let hv = Fake::new(2); // IF clear
    m.deliver_extint(&hv, Some(0));
    assert!(m.chipset.as_ref().unwrap().host().extint_window_armed());
    *hv.rflags.lock().unwrap() = IF | 2; // the guest executed sti
    let mut words = [0u64; 28];
    words[0] = u64::from(EXIT_INTERRUPT_WINDOW);
    let mut bytes = [0u8; 224];
    for (chunk, word) in bytes.chunks_exact_mut(8).zip(words) {
        chunk.copy_from_slice(&word.to_le_bytes());
    }
    let step = m.handle_exit(&hv, 0, &ExitContext::from_bytes(&bytes));
    assert!(matches!(step, Step::Continue));
    assert_eq!(queued(&m), None);
    assert!(!m.chipset.as_ref().unwrap().host().extint_window_armed());
    let c = counts(&m);
    assert_eq!((c.injected, c.deferred, c.window_exits), (1, 1, 1));
    assert_eq!(
        hv.writes().last().unwrap(),
        &[(REG_PENDING_INTERRUPTION, pending_external_interrupt(0x20))]
    );
}

#[test]
fn an_interrupt_window_exit_without_a_chipset_is_not_answered() {
    let clock = Arc::new(ManualClock::new());
    let mut m = Monitor::new(GuestMemory::new(1 << 16).unwrap(), clock, 1);
    let mut words = [0u64; 28];
    words[0] = u64::from(EXIT_INTERRUPT_WINDOW);
    let mut bytes = [0u8; 224];
    for (chunk, word) in bytes.chunks_exact_mut(8).zip(words) {
        chunk.copy_from_slice(&word.to_le_bytes());
    }
    let step = m.handle_exit(&Fake::new(IF), 0, &ExitContext::from_bytes(&bytes));
    assert!(matches!(step, Step::End(_)), "nothing asked for a window");
}

#[test]
fn a_lower_priority_vector_waits_for_the_eoi_of_the_one_injected() {
    let (mut m, _) = monitor_with(2);
    assert_eq!(queued(&m), Some(0x20), "IRQ 0 outranks IRQ 4");
    let hv = Fake::new(IF | 2);
    m.deliver_extint(&hv, Some(0));
    assert_eq!(
        hv.writes(),
        [[(REG_PENDING_INTERRUPTION, pending_external_interrupt(0x20))]],
        "IRQ 0 in service blocks IRQ 4: no window is asked for"
    );
    assert_eq!(queued(&m), None);
    out(m.chipset.as_mut().unwrap().host_mut(), 0x20, 0x20);
    assert_eq!(queued(&m), Some(0x24));
}

#[test]
fn a_second_vector_is_asked_for_through_a_window_after_the_first_is_injected_in_automatic_eoi() {
    let (mut m, clock) = monitor_with(0);
    let host = m.chipset.as_mut().unwrap().host_mut();
    for (port, value) in [
        (0x20, 0x11),
        (0x21, 0x20),
        (0x21, 0x04),
        (0x21, 0x03), // ICW4: automatic EOI
        (0x21, 0x00),
        (0x3f9, 0x01),
        (0x3fc, 0x08),
        (0x43, 0x30),
        (0x40, 0xa9),
        (0x40, 0x04),
    ] {
        out(host, port, value);
    }
    assert_eq!(host.push_com1_input(b"x"), 1);
    clock.advance(Duration::from_micros(1500));
    assert!(host.sync().is_empty());
    let hv = Fake::new(IF | 2);
    m.deliver_extint(&hv, Some(0));
    assert_eq!(
        hv.writes(),
        [
            vec![(REG_PENDING_INTERRUPTION, pending_external_interrupt(0x20))],
            vec![(
                REG_DELIVERABILITY_NOTIFICATIONS,
                DELIVERABILITY_INTERRUPT_NOTIFICATION
            )],
        ],
        "the first goes in, then a window for the second"
    );
    assert_eq!(queued(&m), Some(0x24));
    let c = counts(&m);
    assert_eq!((c.injected, c.deferred), (1, 1));
}

#[test]
fn a_processor_that_is_not_parked_is_cancelled_once_and_no_register_is_touched() {
    let (mut m, _) = monitor_with(1);
    let hv = Fake::new(IF | 2);
    m.deliver_extint(&hv, None);
    assert_eq!(hv.cancels(), [0]);
    assert_eq!(*hv.reads.lock().unwrap(), 0);
    assert!(hv.writes().is_empty());
    assert_eq!(counts(&m).stops_requested, 1);
    // Another processor's exit parks that processor, not processor 0.
    m.deliver_extint(&hv, Some(1));
    assert_eq!(hv.cancels(), [0, 0]);
    assert!(hv.writes().is_empty());
    assert_eq!(queued(&m), Some(0x20));
}

#[test]
fn with_a_window_armed_the_cancel_is_repeated_only_every_armed_recheck() {
    // A processor that executes `hlt` after the request is halted inside the hypervisor and gets no window exit, so the
    // cancel is repeated, slowly (measured 2026-12-20).
    let (mut m, clock) = monitor_with(1);
    let hv = Fake::new(2);
    m.deliver_extint(&hv, Some(0));
    assert!(m.chipset.as_ref().unwrap().host().extint_window_armed());
    m.deliver_extint(&hv, None);
    assert_eq!(hv.cancels(), [0], "the first one is not rate limited");
    clock.advance(
        EXTINT_ARMED_RECHECK
            .checked_sub(Duration::from_millis(1))
            .unwrap(),
    );
    m.deliver_extint(&hv, None);
    assert_eq!(hv.cancels(), [0], "too soon");
    clock.advance(Duration::from_millis(1));
    m.deliver_extint(&hv, None);
    assert_eq!(hv.cancels(), [0, 0], "due");
    assert_eq!(counts(&m).stops_requested, 2);
    // The cancel finds IF still clear: the request stays armed and nothing is written again.
    m.service_parked(&hv, WakeReason::Cancelled, Some(0));
    assert_eq!(hv.writes().len(), 1, "only the window request");
    assert_eq!(counts(&m).deferred, 1);
}

#[test]
fn an_injection_spends_the_window_request_so_the_next_vector_is_not_throttled() {
    // Observed 2026-12-20 with gnumach: one early request with IF clear left the window armed for good (no window exit
    // ever came), every later cancel waited for `EXTINT_ARMED_RECHECK` and the 100 Hz tick arrived at about 65 Hz.
    let (mut m, clock) = monitor_with(1);
    let hv = Fake::new(2); // IF clear: the window is requested
    m.deliver_extint(&hv, Some(0));
    assert!(m.chipset.as_ref().unwrap().host().extint_window_armed());
    *hv.rflags.lock().unwrap() = IF | 2; // the guest executed sti; the periodic cancel finds it parked
    m.service_parked(&hv, WakeReason::Cancelled, Some(0));
    assert_eq!(queued(&m), None);
    assert_eq!(counts(&m).injected, 1);
    assert!(
        !m.chipset.as_ref().unwrap().host().extint_window_armed(),
        "the injection spent the request"
    );
    // The guest's handler ends with an EOI; the next PIT period ends: a new vector waits, and the processor is cancelled at once, twice, with no wait.
    out(m.chipset.as_mut().unwrap().host_mut(), 0x20, 0x20);
    clock.advance(Duration::from_millis(11));
    assert!(m.chipset.as_mut().unwrap().host_mut().sync().is_empty());
    assert_eq!(queued(&m), Some(0x20));
    m.deliver_extint(&hv, None);
    m.deliver_extint(&hv, None);
    assert_eq!(hv.cancels(), [0, 0]);
}

#[test]
fn nothing_happens_without_a_waiting_vector_or_without_the_route() {
    let (mut m, _) = monitor_with(0);
    let hv = Fake::new(IF);
    m.deliver_extint(&hv, Some(0));
    m.deliver_extint(&hv, None);
    assert!(hv.writes().is_empty() && hv.cancels().is_empty());
    assert_eq!(*hv.reads.lock().unwrap(), 0);
    // A chipset without the route, and no chipset at all.
    let clock = Arc::new(ManualClock::new());
    let mut plain = Monitor::new(GuestMemory::new(1 << 16).unwrap(), clock.clone(), 1);
    plain.deliver_extint(&hv, Some(0));
    plain.chipset = Some(Box::new(
        ChipsetHost::new(clock, 1_800_000_000).with_legacy(None, &[]),
    ));
    plain.deliver_extint(&hv, None);
    assert!(hv.writes().is_empty() && hv.cancels().is_empty());
}

#[test]
fn a_failed_read_or_write_is_counted_logged_and_the_vector_stays_queued() {
    let (mut m, _) = monitor_with(1);
    let mut hv = Fake::new(IF | 2);
    hv.fail_reads = true;
    m.deliver_extint(&hv, Some(0));
    assert_eq!(queued(&m), Some(0x20));
    assert_eq!(counts(&m).failures, 1);
    hv.fail_reads = false;
    hv.fail_writes = true;
    m.deliver_extint(&hv, Some(0));
    assert_eq!(queued(&m), Some(0x20));
    assert_eq!(counts(&m).failures, 2);
    // Deferred, and the window request fails too.
    *hv.rflags.lock().unwrap() = 2;
    m.deliver_extint(&hv, Some(0));
    let c = counts(&m);
    assert_eq!((c.failures, c.deferred, c.injected), (3, 0, 0));
    assert!(
        !m.chipset.as_ref().unwrap().host().extint_window_armed(),
        "not armed: it will be asked again"
    );
    let log = m.chipset.as_ref().unwrap().host().report().log;
    assert!(
        log.iter()
            .any(|l| l.contains("reading the interrupt state")),
        "{log:?}"
    );
    assert!(
        log.iter()
            .any(|l| l.contains("writing the pending interruption")),
        "{log:?}"
    );
    assert!(
        log.iter()
            .any(|l| l.contains("asking for an interrupt window")),
        "{log:?}"
    );
}

#[test]
fn a_short_register_read_is_a_failure_not_a_panic() {
    struct Short;
    impl Hypervisor for Short {
        fn run_once(&self, _vp: u32) -> Result<Run, HResult> {
            Err(HResult(-1))
        }
        fn cancel(&self, _vp: u32) {}
        fn set_registers(&self, _: u32, _: &[(u32, RegisterValue)]) -> Result<(), HResult> {
            panic!("no write after a bad read");
        }
        fn post_synic_message(&self, _: u32, _: u32, _: &[u8]) -> Result<(), HResult> {
            Ok(())
        }
        fn signal_synic_event(&self, _: u32, _: u8, _: u16) -> Result<bool, HResult> {
            Ok(true)
        }
        fn get_registers(&self, _: u32, _: &[u32]) -> Result<Vec<RegisterValue>, HResult> {
            Ok(vec![RegisterValue::from_u64(IF)])
        }
    }
    let (mut m, _) = monitor_with(1);
    m.deliver_extint(&Short, Some(0));
    assert_eq!(counts(&m).failures, 1);
    assert_eq!(queued(&m), Some(0x20));
}

#[test]
fn a_cancel_parks_the_processor_and_the_service_pass_injects() {
    let (mut m, _) = monitor_with(1);
    let hv = Fake::new(IF | 2);
    // The timer's pass cannot write registers: it cancels.
    m.service(&hv, WakeReason::Timer);
    assert_eq!(hv.cancels(), [0]);
    assert!(hv.writes().is_empty());
    // The cancelled processor then reaches the monitor, parked.
    m.service_parked(&hv, WakeReason::Cancelled, Some(0));
    assert_eq!(
        hv.writes(),
        [[(REG_PENDING_INTERRUPTION, pending_external_interrupt(0x20))]]
    );
    assert_eq!(queued(&m), None);
    assert_eq!(m.wake_counts.cancelled, 1);
}

#[test]
fn a_waiting_vector_makes_the_monitor_look_again_soon_and_less_often_with_a_window_armed() {
    let (mut m, _) = monitor_with_pit(1, 0x30);
    let last = m.last_service;
    let due = m.next_due().expect("something is due");
    assert!(due.0 <= last + EXTINT_RETRY, "{due:?}");
    assert_eq!(due.1, WakeReason::Poll);
    let hv = Fake::new(2);
    m.deliver_extint(&hv, Some(0)); // arms the window
    assert_eq!(
        m.next_due()
            .filter(|(_, why)| *why == WakeReason::Poll)
            .map(|(at, _)| at),
        Some(m.last_service + EXTINT_ARMED_RECHECK),
        "armed: the slow recheck"
    );
    let (m, _) = monitor_with(0);
    assert!(m.next_due().is_none_or(|(_, why)| why != WakeReason::Poll));
}

/// A monitor whose chipset has a four-sector IDE disk on the external-interrupt route and a programmed 8259 pair.
fn monitor_with_ide() -> Monitor {
    let clock = Arc::new(ManualClock::new());
    let memory = GuestMemory::new(1 << 20).expect("guest memory");
    let mut m = Monitor::new(memory, clock.clone(), 2);
    let ide = crate::chipset_host::IdeBackend::new(hypervkit_virtio::blk::MemBackend::new(4));
    let mut host = ChipsetHost::new(clock, 1_800_000_000)
        .with_legacy(Some(ide), &[])
        .with_extint_delivery();
    init_pic(&mut host);
    m.chipset = Some(Box::new(host));
    m
}

/// A port write the way the monitor serves an `out` exit: the access, then the sync that follows every exit.
fn out_sync(m: &mut Monitor, port: u16, value: u8) {
    let host = m.chipset.as_mut().unwrap().host_mut();
    out(host, port, value);
    assert!(
        host.sync().is_empty(),
        "the external-interrupt route holds them, it does not return them"
    );
}

fn ide_command(m: &mut Monitor, command: u8) {
    for (port, value) in [
        (0x1f2, 1),
        (0x1f3, 0),
        (0x1f4, 0),
        (0x1f5, 0),
        (0x1f6, 0xe0),
        (0x1f7, command),
    ] {
        out_sync(m, port, value);
    }
}

#[test]
fn an_ide_command_completion_is_injected_as_vector_0x2e_into_a_parked_processor_and_not_again_after_the_eois()
 {
    let mut m = monitor_with_ide();
    ide_command(&mut m, 0xec);
    assert_eq!(queued(&m), Some(0x2e));
    let hv = Fake::new(IF | 2);
    m.deliver_extint(&hv, Some(0));
    assert_eq!(
        hv.writes(),
        [[(REG_PENDING_INTERRUPTION, pending_external_interrupt(0x2e))]]
    );
    assert_eq!(queued(&m), None);
    // The guest's handler: status read (the acknowledge), data, the two EOIs.
    let host = m.chipset.as_mut().unwrap().host_mut();
    let read = IoAccess {
        write: false,
        size: 1,
    };
    assert_eq!(host.port_io(0x1f7, read, 0) & 0x08, 0x08);
    out(host, 0xa0, 0x20);
    out(host, 0x20, 0x20);
    assert!(host.sync().is_empty());
    assert_eq!(queued(&m), None);
    let hv2 = Fake::new(IF | 2);
    m.deliver_extint(&hv2, Some(0));
    assert!(hv2.writes().is_empty() && hv2.cancels().is_empty());
}

#[test]
fn an_ide_vector_waits_for_a_processor_that_cannot_take_it_and_nien_keeps_it_from_being_queued_at_all()
 {
    let mut m = monitor_with_ide();
    ide_command(&mut m, 0xec);
    let hv = Fake::new(2); // IF clear
    m.deliver_extint(&hv, Some(0));
    assert!(
        hv.writes().len() <= 1,
        "only the window request, no injection"
    );
    assert_eq!(queued(&m), Some(0x2e), "the vector waits");
    // Under nIEN nothing is queued.
    let mut m = monitor_with_ide();
    out_sync(&mut m, 0x3f6, 0x02);
    ide_command(&mut m, 0xec);
    assert_eq!(queued(&m), None);
    let hv = Fake::new(IF | 2);
    m.deliver_extint(&hv, Some(0));
    assert!(hv.writes().is_empty() && hv.cancels().is_empty());
}

#[test]
fn an_interrupt_is_not_written_over_a_page_fault_the_processor_has_not_taken() {
    let (mut m, _clock) = monitor_with(1);
    let hv = Fake::new(IF);
    *hv.event.lock().unwrap() = 1;
    m.fault_pending = true;
    m.deliver_extint(&hv, Some(0));
    assert!(
        hv.writes()
            .iter()
            .flatten()
            .all(|w| w.0 != REG_PENDING_INTERRUPTION)
    );
    assert_eq!(queued(&m), Some(0x20), "it waits");
    *hv.event.lock().unwrap() = 0;
    m.deliver_extint(&hv, Some(0));
    assert_eq!(queued(&m), None);
    assert!(!m.fault_pending);
}

mod gnumach;
