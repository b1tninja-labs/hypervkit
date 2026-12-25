//! Tests of the monitor and of the thread layout of [`run_vps`] against a scripted [`Hypervisor`]: no partition is created.

use super::run_loop::run_vps;
use super::*;
use crate::assemble::config::check_ram;
use crate::assemble::offers::configured_services;
use crate::assemble::{
    LOWEST_CHIPSET_MMIO, ProbeResponderFactory, ProbeSpec, RunReport, VmConfig, probe_report_text,
    ram_limit,
};
use crate::bus::IoAccess;
use crate::chipset_host::ChipsetHost;
use crate::clock::{Clock, ManualClock, SystemClock};
use crate::pci_host::{PciDevices, PciHost};
use hypervkit_ic::{IcChannel, IcKind};
use hypervkit_vmbus::probe::{ChannelId, ProbeEvent, ProbeResponder};
use hypervkit_vmbus_protocol::HvMessage;
use hypervkit_vmbus_protocol::message::{self, InitiateContact, Open};
use hypervkit_whv::{
    EXIT_HALT, EXIT_HYPERCALL, EXIT_IO_PORT, EXIT_MSR_ACCESS, ExitContext, GuestMemory, HResult,
    InterruptControl, REG_PENDING_EVENT, RegisterValue, Run, reg,
};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

const RAM: usize = 1 << 20;
/// A guest page the tests put HvPostMessage inputs in.
const INPUT_GPA: u64 = 0x1000;

/// One `set_registers` call: the processor and its (register, 16 bytes) pairs.
type RegisterWrite = (u32, Vec<(u32, [u8; 16])>);

/// A hypervisor whose processors run a script of results and then block in `run_once` until cancelled.
struct Fake {
    script: Mutex<Vec<VecDeque<Result<Run, HResult>>>>,
    cancelled: Vec<AtomicBool>,
    /// Whether processor `n` is inside `run_once` right now.
    inside: Vec<AtomicBool>,
    /// Processor 1 does not start its script until processor 0 is inside `run_once`.
    wait_for_vp0: bool,
    posts: Mutex<Vec<(u32, u32, Vec<u8>)>>,
    refuse_posts_to: Mutex<Option<u32>>,
    signals: Mutex<Vec<(u32, u8, u16)>>,
    /// (processor, RAX, RIP, whether processor 0 was inside `run_once` at that moment).
    answers: Mutex<Vec<(u32, u64, u64, bool)>>,
    /// Every `set_registers` call: the processor and its (register, 16 bytes) pairs, in order.
    register_writes: Mutex<Vec<RegisterWrite>>,
    /// Calls of `cancel`, over all processors.
    cancel_calls: AtomicU32,
    /// Interrupts the monitor asked the platform to deliver, and the vectors it refuses.
    interrupts: Mutex<Vec<InterruptControl>>,
}

impl Fake {
    fn new(cpus: usize) -> Self {
        Self {
            script: Mutex::new(vec![VecDeque::new(); cpus]),
            cancelled: (0..cpus).map(|_| AtomicBool::new(false)).collect(),
            inside: (0..cpus).map(|_| AtomicBool::new(false)).collect(),
            wait_for_vp0: false,
            posts: Mutex::new(Vec::new()),
            refuse_posts_to: Mutex::new(None),
            signals: Mutex::new(Vec::new()),
            answers: Mutex::new(Vec::new()),
            register_writes: Mutex::new(Vec::new()),
            cancel_calls: AtomicU32::new(0),
            interrupts: Mutex::new(Vec::new()),
        }
    }

    fn script(self, vp: usize, runs: Vec<Result<Run, HResult>>) -> Self {
        self.script.lock().unwrap()[vp] = runs.into();
        self
    }

    fn posted_to(&self, vp: u32) -> Vec<u32> {
        let posts = self.posts.lock().unwrap();
        posts
            .iter()
            .filter(|p| p.0 == vp)
            .map(|p| slot_kind(&p.2))
            .collect()
    }
}

fn wait_until(what: &str, mut condition: impl FnMut() -> bool) {
    let limit = Instant::now() + Duration::from_secs(10);
    while !condition() {
        assert!(Instant::now() < limit, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(1));
    }
}

impl Hypervisor for Fake {
    fn run_once(&self, vp: u32) -> Result<Run, HResult> {
        let at = vp as usize;
        if self.wait_for_vp0 && vp == 1 {
            wait_until("vp 0 to be inside run_once", || {
                self.inside[0].load(Ordering::Acquire)
            });
        }
        if let Some(next) = self.script.lock().unwrap()[at].pop_front() {
            return next;
        }
        self.inside[at].store(true, Ordering::Release);
        let limit = Instant::now() + Duration::from_secs(10);
        let result = loop {
            if self.cancelled[at].swap(false, Ordering::AcqRel) {
                break Ok(Run::TimedOut(0));
            }
            if Instant::now() > limit {
                break Err(HResult(-1));
            }
            std::thread::sleep(Duration::from_millis(1));
        };
        self.inside[at].store(false, Ordering::Release);
        result
    }

    fn cancel(&self, vp: u32) {
        self.cancel_calls.fetch_add(1, Ordering::AcqRel);
        self.cancelled[vp as usize].store(true, Ordering::Release);
    }

    fn set_registers(&self, vp: u32, registers: &[(u32, RegisterValue)]) -> Result<(), HResult> {
        let value = |name| {
            registers
                .iter()
                .find(|r| r.0 == name)
                .map_or(0, |r| u64::from_le_bytes(r.1.0[..8].try_into().unwrap()))
        };
        self.register_writes
            .lock()
            .unwrap()
            .push((vp, registers.iter().map(|r| (r.0, r.1.0)).collect()));
        self.answers.lock().unwrap().push((
            vp,
            value(reg::RAX),
            value(reg::RIP),
            self.inside[0].load(Ordering::Acquire),
        ));
        Ok(())
    }

    fn post_synic_message(&self, vp: u32, sint: u32, message: &[u8]) -> Result<(), HResult> {
        if *self.refuse_posts_to.lock().unwrap() == Some(vp) {
            return Err(HResult(-2));
        }
        self.posts
            .lock()
            .unwrap()
            .push((vp, sint, message.to_vec()));
        Ok(())
    }

    fn signal_synic_event(&self, vp: u32, sint: u8, flag: u16) -> Result<bool, HResult> {
        self.signals.lock().unwrap().push((vp, sint, flag));
        Ok(true)
    }

    fn request_interrupt(&self, control: InterruptControl) -> Result<(), HResult> {
        self.interrupts.lock().unwrap().push(control);
        Ok(())
    }
}

fn monitor(cpus: u32) -> (Monitor, Arc<ManualClock>) {
    let clock = Arc::new(ManualClock::new());
    let memory = GuestMemory::new(RAM).expect("guest memory");
    (Monitor::new(memory, clock.clone(), cpus), clock)
}

fn exit(reason: u32, rip: u64) -> ExitContext {
    // `WHV_RUN_VP_EXIT_CONTEXT` as the platform writes it: reason at word 0, the instruction length in bits 16 to 19 of
    // word 1, `Rip` at word 4 and the exit union from word 6.
    let mut words = [0u64; 28];
    words[0] = u64::from(reason);
    words[1] = 1 << 16;
    words[4] = rip;
    let mut bytes = [0u8; 224];
    for (chunk, word) in bytes.chunks_exact_mut(8).zip(words) {
        chunk.copy_from_slice(&word.to_le_bytes());
    }
    ExitContext::from_bytes(&bytes)
}

/// Sets exit-union word `at` (the exit's `union_words[at]`).
fn with_word(mut exit: ExitContext, at: usize, value: u64) -> ExitContext {
    exit.union_words[at] = value;
    exit
}

/// `out dx, al` of `byte` to `port`: width 1, direction write.
fn out_byte(port: u16, byte: u8, rip: u64) -> ExitContext {
    let mut e = with_word(exit(EXIT_IO_PORT, rip), 2, 3 << 32);
    e.port = port;
    with_word(e, 4, u64::from(byte))
}

/// The guest posts `payload` with a slow HvPostMessage from processor `vp`.
fn guest_posts(monitor: &mut Monitor, hv: &Fake, vp: u32, payload: &[u8]) {
    let mut input = Vec::new();
    input.extend_from_slice(&4u32.to_le_bytes());
    input.extend_from_slice(&[0; 4]);
    input.extend_from_slice(&1u32.to_le_bytes());
    input.extend_from_slice(&u32::try_from(payload.len()).unwrap().to_le_bytes());
    input.extend_from_slice(payload);
    assert!(
        monitor
            .memory
            .write(usize::try_from(INPUT_GPA).unwrap(), &input)
    );
    let mut e = with_word(exit(EXIT_HYPERCALL, 0x500), 2, 0x5c);
    e = with_word(e, 3, INPUT_GPA);
    e.instruction_length = 3;
    assert_eq!(monitor.handle_exit(hv, vp, &e), Step::Continue);
}

fn contact(target_vcpu: u32) -> Vec<u8> {
    InitiateContact {
        version: 5 << 16 | 3,
        target_vcpu,
        ..InitiateContact::default()
    }
    .to_message()
}

fn open(relid: u32, ring_gpadl: u32, target_vcpu: u32) -> Vec<u8> {
    Open {
        relid,
        open_id: 0x55,
        ring_gpadl,
        target_vcpu,
        downstream_offset: 4,
        user_data: Vec::new(),
    }
    .to_message()
}

const VERSION_RESPONSE: u32 = message::kind::VERSION_RESPONSE;

#[test]
fn host_messages_go_to_the_processor_the_guest_named_in_initiate_contact() {
    let hv = Fake::new(2);
    let (mut m, _) = monitor(2);
    guest_posts(&mut m, &hv, 0, &contact(1));
    assert_eq!(hv.posted_to(1), [VERSION_RESPONSE]);
    assert!(hv.posted_to(0).is_empty());
    // Everything after it follows the connection, whichever processor the guest posts from.
    guest_posts(&mut m, &hv, 0, &message::request_offers());
    guest_posts(&mut m, &hv, 1, &message::request_offers());
    // Two offers and ALL_OFFERS_DELIVERED, twice, after the version response.
    assert_eq!(hv.posted_to(1).len(), 1 + 2 * 3);
    assert!(hv.posted_to(0).is_empty());
    assert!(hv.posts.lock().unwrap().iter().all(|p| p.1 == SINT));
    // Each exit is counted for the processor that made it, and answered on that processor.
    assert_eq!(m.vp_exits, [2, 1]);
    let answers = hv.answers.lock().unwrap();
    assert_eq!(
        answers.iter().map(|a| (a.0, a.1, a.2)).collect::<Vec<_>>(),
        [(0, 0, 0x503), (0, 0, 0x503), (1, 0, 0x503)]
    );
}

#[test]
fn a_contact_target_that_is_not_a_processor_falls_back_to_zero_and_says_so() {
    let hv = Fake::new(2);
    let (mut m, _) = monitor(2);
    guest_posts(&mut m, &hv, 0, &contact(5));
    assert_eq!(hv.posted_to(0), [VERSION_RESPONSE]);
    assert!(hv.posted_to(1).is_empty());
    assert!(
        m.vmbus_log
            .iter()
            .any(|l| l.contains("contact target vcpu 5 is not a processor"))
    );
}

#[test]
fn each_channels_event_flag_goes_to_the_processor_its_open_names() {
    let hv = Fake::new(2);
    let (mut m, clock) = monitor(2);
    guest_posts(&mut m, &hv, 0, &contact(0));
    // Heartbeat (relid 1) on vp 0 with rings at frames 0x20.., time sync (relid 2) on vp 1 with rings at 0x10...
    for (relid, gpadl, first, target) in [(1, 0xe1, 0x20u64, 0), (2, 0xe2, 0x10, 1)] {
        let pfns: Vec<u64> = (first..first + 8).collect();
        for payload in message::gpadl_messages(relid, gpadl, &pfns).unwrap() {
            guest_posts(&mut m, &hv, 0, &payload);
        }
        guest_posts(&mut m, &hv, 0, &open(relid, gpadl, target));
    }
    assert_eq!(m.channel_vp.get(&1), Some(&0));
    assert_eq!(m.channel_vp.get(&2), Some(&1));
    assert_eq!(m.channels.len(), 2);
    assert!(hv.signals.lock().unwrap().is_empty());
    // Both negotiations fall due the instant after the delay, and nothing sooner is due.
    let opened = clock.now();
    assert_eq!(
        m.next_due(),
        Some((
            opened + hypervkit_ic::NEGOTIATE_DELAY + Duration::from_nanos(1),
            WakeReason::Timer
        ))
    );
    assert!(!m.wake_if_due(&hv), "not due yet");
    clock.advance(Duration::from_millis(400)); // past the negotiation delay of both
    assert!(m.wake_if_due(&hv));
    let mut signals = hv.signals.lock().unwrap().clone();
    signals.sort_unstable();
    assert_eq!(signals, [(0, 2, 1), (1, 2, 2)]);
    assert_eq!(
        m.wake_counts,
        WakeCounts {
            timer: 1,
            ..WakeCounts::default()
        }
    );
}

#[test]
fn an_open_that_names_no_processor_of_the_vm_signals_processor_zero() {
    let hv = Fake::new(2);
    let (mut m, clock) = monitor(2);
    guest_posts(&mut m, &hv, 0, &contact(0));
    let pfns: Vec<u64> = (0x10..0x18).collect();
    for payload in message::gpadl_messages(2, 0xe2, &pfns).unwrap() {
        guest_posts(&mut m, &hv, 0, &payload);
    }
    guest_posts(&mut m, &hv, 0, &open(2, 0xe2, 7));
    clock.advance(Duration::from_millis(400));
    m.service(&hv, WakeReason::Timer);
    assert_eq!(*hv.signals.lock().unwrap(), [(0, 2, 2)]);
}

#[test]
fn a_refused_post_keeps_the_message_queued_for_that_processor_only() {
    let hv = Fake::new(2);
    let (mut m, _) = monitor(2);
    let slot = |n: u32| {
        HvMessage::channel(message::channel_message(n, &[0; 8]))
            .unwrap()
            .to_bytes()
            .to_vec()
    };
    m.outboxes[0].push_back(slot(20));
    m.outboxes[1].push_back(slot(21));
    *hv.refuse_posts_to.lock().unwrap() = Some(1);
    assert!(m.post_next(&hv, 0, ""));
    assert!(!m.post_next(&hv, 1, ""));
    assert_eq!(m.outboxes[1].len(), 1, "still queued for vp 1");
    assert!(m.outboxes[0].is_empty());
    *hv.refuse_posts_to.lock().unwrap() = None;
    assert!(m.post_next(&hv, 1, ""));
    assert_eq!((hv.posted_to(0), hv.posted_to(1)), (vec![20], vec![21]));
    // A processor that does not exist has no outbox.
    assert!(!m.post_next(&hv, 9, ""));
}

#[test]
fn an_unknown_hypercall_is_answered_with_the_invalid_code_status_on_the_calling_processor() {
    let hv = Fake::new(2);
    let (mut m, _) = monitor(2);
    let e = with_word(exit(EXIT_HYPERCALL, 0x700), 2, 0x1234);
    assert_eq!(m.handle_exit(&hv, 1, &e), Step::Continue);
    assert_eq!(*hv.answers.lock().unwrap(), [(1, 2, 0x701, false)]);
    assert_eq!(m.hypercalls.counts().get(&0x1234), Some(&1));
}

#[test]
fn an_exit_the_monitor_does_not_handle_ends_the_run() {
    let hv = Fake::new(1);
    let (mut m, _) = monitor(1);
    assert!(matches!(
        m.handle_exit(&hv, 0, &exit(0x1234, 0x10)),
        Step::End(Ending::Unhandled(_))
    ));
    assert_eq!(
        m.handle_exit(&hv, 0, &exit(EXIT_HALT, 0x10)),
        Step::End(Ending::Halt { rip: 0x10 })
    );
    assert_eq!(m.vp_exits, [2]);
}

#[test]
fn a_processor_inside_run_once_does_not_keep_another_from_being_served() {
    // Processor 0 never exits: it is inside `run_once` for the whole run. Processor 1 makes four serial-port exits and
    // then halts. If handling an exit needed something processor 0 holds across `run_once`, this would time out.
    let mut hv = Fake::new(2).script(
        1,
        vec![
            Ok(Run::Exited(out_byte(0x3f8, b'o', 0x100))),
            Ok(Run::Exited(out_byte(0x3f8, b'k', 0x101))),
            Ok(Run::Exited(out_byte(0x3f8, b'!', 0x102))),
            Ok(Run::Exited(exit(EXIT_HALT, 0x103))),
        ],
    );
    hv.wait_for_vp0 = true;
    let (mut m, _) = monitor(2);
    let ending = run_vps(&hv, &mut m, Instant::now(), Duration::from_secs(30));
    assert_eq!(ending, Ending::Halt { rip: 0x103 });
    let report = m.report(ending, Duration::ZERO);
    assert_eq!(report.serial, b"ok!");
    assert_eq!(report.vp_exits, [0, 4]);
    assert_eq!(report.exits, 4);
    let answers = hv.answers.lock().unwrap();
    assert_eq!(answers.len(), 3);
    assert!(
        answers.iter().all(|a| a.0 == 1 && a.3),
        "every answer was made while vp 0 was inside run_once: {answers:?}"
    );
    // The halt cancelled processor 0, which came out of `run_once`.
    assert!(!hv.inside[0].load(Ordering::Acquire));
}

#[test]
fn the_deadline_ends_a_run_in_which_no_processor_exits() {
    let hv = Fake::new(2);
    let (mut m, _) = monitor(2);
    let started = Instant::now();
    let ending = run_vps(&hv, &mut m, started, Duration::from_millis(180));
    assert_eq!(ending, Ending::Deadline);
    assert!(started.elapsed() >= Duration::from_millis(180));
    // Nothing was due, so nothing woke the monitor before the deadline, and the only cancel was the one that ended the run.
    assert_eq!(m.wake_counts.total(), 0);
    assert_eq!((m.cancels, hv.cancel_calls.load(Ordering::Acquire)), (1, 2));
    assert_eq!(m.vp_exits, [0, 0]);
}

#[test]
fn a_failed_run_on_one_processor_ends_the_run_for_all() {
    let hv = Fake::new(3).script(2, vec![Err(HResult(-5))]);
    let (mut m, _) = monitor(3);
    let ending = run_vps(&hv, &mut m, Instant::now(), Duration::from_secs(30));
    assert!(
        matches!(&ending, Ending::Failed(why) if why.contains("HResult")),
        "{ending:?}"
    );
}

#[test]
fn one_processor_behaves_as_before() {
    let hv = Fake::new(1).script(
        0,
        vec![
            Ok(Run::Exited(out_byte(0x3f8, b'a', 0x100))),
            Ok(Run::TimedOut(0)),
            Ok(Run::Exited(exit(EXIT_HALT, 0x200))),
        ],
    );
    let (mut m, _) = monitor(1);
    let ending = run_vps(&hv, &mut m, Instant::now(), Duration::from_secs(30));
    assert_eq!(ending, Ending::Halt { rip: 0x200 });
    assert_eq!(m.vp_exits, [2]);
    assert_eq!(m.wake_counts.cancelled, 1);
    assert_eq!(m.report(ending, Duration::ZERO).serial, b"a");
}

/// Opens the heartbeat channel (relid 1) on processor 0, with the clock at zero, as the guest would.
fn open_heartbeat(m: &mut Monitor, hv: &Fake) {
    guest_posts(m, hv, 0, &contact(0));
    let pfns: Vec<u64> = (0x20..0x28).collect();
    for payload in message::gpadl_messages(1, 0xe1, &pfns).unwrap() {
        guest_posts(m, hv, 0, &payload);
    }
    guest_posts(m, hv, 0, &open(1, 0xe1, 0));
    assert_eq!(m.channels.len(), 1);
}

#[test]
fn no_cancel_is_issued_when_nothing_is_due() {
    // An open channel whose negotiation is due 300 ms after the (manual, never advancing) clock's zero, and a run of 250
    // ms: the old 50 ms canceller would have cancelled both processors about five times.
    let hv = Fake::new(2);
    let (mut m, _) = monitor(2);
    open_heartbeat(&mut m, &hv);
    let started = Instant::now();
    let ending = run_vps(&hv, &mut m, started, Duration::from_millis(250));
    assert_eq!(ending, Ending::Deadline);
    assert_eq!(m.wake_counts.total(), 0);
    // One cancel of each processor, to end the run, and no other.
    assert_eq!(hv.cancel_calls.load(Ordering::Acquire), 2);
    assert_eq!(m.cancels, 1);
}

#[test]
fn a_nothing_due_monitor_with_no_channel_has_no_timeout_but_the_deadline() {
    let (m, _) = monitor(1);
    assert_eq!(m.next_due(), None);
    assert_eq!(m.wait_for_due(), None);
}

#[test]
fn the_deadline_ends_the_run_within_one_wake_even_with_a_later_timer_pending() {
    let hv = Fake::new(2);
    let (mut m, _) = monitor(2);
    open_heartbeat(&mut m, &hv);
    assert!(m.next_due().is_some());
    let deadline = Duration::from_millis(120);
    let started = Instant::now();
    let ending = run_vps(&hv, &mut m, started, deadline);
    let elapsed = started.elapsed();
    assert_eq!(ending, Ending::Deadline);
    assert!(elapsed >= deadline, "{elapsed:?}");
    // Only a guard against a run that never ends: a tight wall-clock bound flaked on a loaded host. What this test is for
    // is that the deadline, and not the pending timer, ended the run in one stop: no wake-up of any kind, and exactly one
    // cancel of each processor.
    assert!(
        elapsed < Duration::from_millis(1500),
        "ended {elapsed:?} after a {deadline:?} deadline"
    );
    assert_eq!(m.wake_counts.total(), 0);
    assert_eq!(m.cancels, 1);
    assert_eq!(hv.cancel_calls.load(Ordering::Acquire), 2);
}

#[test]
fn a_timer_that_falls_due_wakes_the_monitor_once_and_sends_the_negotiation() {
    let hv = Fake::new(1);
    let (mut m, clock) = monitor(1);
    open_heartbeat(&mut m, &hv);
    let waker = m.console_input();
    assert!(hv.signals.lock().unwrap().is_empty());
    let signalled = std::thread::scope(|scope| {
        let hv = &hv;
        let helper = scope.spawn(move || {
            std::thread::sleep(Duration::from_millis(20));
            clock.advance(Duration::from_millis(400));
            waker.recompute();
            wait_until("the negotiation signal", || {
                !hv.signals.lock().unwrap().is_empty()
            });
        });
        let ending = run_vps(hv, &mut m, Instant::now(), Duration::from_millis(500));
        helper.join().unwrap();
        ending
    });
    assert_eq!(signalled, Ending::Deadline);
    assert_eq!(*hv.signals.lock().unwrap(), [(0, 2, 1)]);
    assert_eq!(
        m.wake_counts,
        WakeCounts {
            timer: 1,
            ..WakeCounts::default()
        }
    );
    assert_eq!(m.channels[0].stage, 1);
}

#[test]
fn a_pushed_console_input_wakes_the_monitor_promptly() {
    // The clock never advances, so no timer and no retry can fire: only the waker can make the monitor deliver the
    // message queued for processor 0 before the 3 s deadline, which ends the run (and so fails the wait below) if the
    // waker does nothing.
    let hv = Fake::new(1);
    let (mut m, _) = monitor(1);
    m.pci = Some(PciHost::new(&[], &[]).unwrap());
    m.outboxes[0].push_back(
        HvMessage::channel(message::channel_message(20, &[0; 8]))
            .unwrap()
            .to_bytes()
            .to_vec(),
    );
    let waker = m.console_input();
    let started = Instant::now();
    let latency = std::thread::scope(|scope| {
        let hv = &hv;
        let helper = scope.spawn(move || {
            // The monitor is blocked on its inbox once the processor is inside `run_once`.
            wait_until("processor 0 to be inside run_once", || {
                hv.inside[0].load(Ordering::Acquire)
            });
            let woken = Instant::now();
            waker.push(b"hi");
            wait_until("the queued message to be posted", || {
                !hv.posts.lock().unwrap().is_empty()
            });
            woken.elapsed()
        });
        let ending = run_vps(hv, &mut m, started, Duration::from_secs(3));
        assert_eq!(ending, Ending::Deadline);
        helper.join().unwrap()
    });
    // Generous: the proof of a prompt wake is the input wake count and the zero poll count below, and that the post
    // happened before the 3 s deadline; this bound only catches a wake that took most of the run.
    assert!(latency < Duration::from_secs(2), "{latency:?}");
    assert_eq!(hv.posted_to(0), [20]);
    assert_eq!(m.wake_counts.input, 1);
    assert_eq!(
        m.pci.as_ref().unwrap().pending_input(),
        2,
        "queued for the guest's receive buffers"
    );
    assert_eq!(m.wake_counts.poll, 0, "the clock never advanced");
}

#[test]
fn a_balloon_target_pushed_through_the_handle_reaches_the_balloon_at_the_next_wake() {
    use crate::pci_host::PciDevices;
    let hv = Fake::new(1);
    let (mut m, _) = monitor(1);
    m.pci = Some(
        PciHost::with_devices(&PciDevices {
            console: true,
            balloon: true,
            ..PciDevices::default()
        })
        .unwrap(),
    );
    let handle = m.balloon_control();
    handle.set_target_pages(512);
    assert_eq!(
        m.pci.as_ref().unwrap().device_reports()[1].counter("target_pages"),
        0
    );
    m.service(&hv, WakeReason::Input);
    let reports = m.pci.as_ref().unwrap().device_reports();
    assert_eq!(reports[1].counter("target_pages"), 512);
    assert_eq!(m.wake_counts.input, 1);
    // Once taken, a second wake does not set it again.
    assert!(m.balloon_queue.lock().unwrap().is_none());
}

#[test]
fn a_queued_host_message_is_retried_on_the_outbox_interval_once_the_clock_reaches_it() {
    let hv = Fake::new(1);
    let (mut m, clock) = monitor(1);
    m.outboxes[0].push_back(
        HvMessage::channel(message::channel_message(21, &[0; 8]))
            .unwrap()
            .to_bytes()
            .to_vec(),
    );
    assert_eq!(
        m.next_due(),
        Some((OUTBOX_RETRY, WakeReason::Poll)),
        "from the last servicing pass, at zero"
    );
    assert!(!m.wake_if_due(&hv));
    clock.advance(OUTBOX_RETRY);
    assert!(m.wake_if_due(&hv));
    assert_eq!(hv.posted_to(0), [21]);
    assert_eq!(m.wake_counts.poll, 1);
    assert_eq!(
        m.next_due(),
        None,
        "the outbox is empty and no channel waits"
    );
}

fn print_line(monitor: &mut Monitor, line: &str) {
    for byte in line.bytes() {
        monitor.bus.handle(
            0x3f8,
            IoAccess {
                write: true,
                size: 1,
            },
            u64::from(byte),
        );
    }
}

fn a_shutdown_channel(monitor: &mut Monitor) {
    let ring =
        |first: u64| hypervkit_vmbus_protocol::Ring::new((first..first + 4).collect()).unwrap();
    monitor.channels.push(IcChannel::new(
        3,
        IcKind::Shutdown,
        ring(0x10),
        ring(0x20),
        Duration::ZERO,
    ));
}

#[test]
fn the_config_picks_which_services_are_offered_after_heartbeat_and_time_sync() {
    let kinds = |config: &VmConfig| -> Vec<(IcKind, u32)> {
        configured_services(config)
            .iter()
            .map(|(kind, offer)| (*kind, offer.relid))
            .collect()
    };
    let base = [(IcKind::Heartbeat, 1), (IcKind::TimeSync, 2)];
    assert_eq!(kinds(&VmConfig::default()), base);
    let shutdown = VmConfig {
        shutdown: true,
        ..VmConfig::default()
    };
    assert_eq!(kinds(&shutdown), [base[0], base[1], (IcKind::Shutdown, 3)]);
    let timed = VmConfig {
        shutdown_after: Some(Duration::from_secs(1)),
        kvp_probe: true,
        ..VmConfig::default()
    };
    assert_eq!(
        kinds(&timed),
        [base[0], base[1], (IcKind::Shutdown, 3), (IcKind::Kvp, 4)]
    );
    let (mut m, _) = monitor(1);
    m.configure_services(&timed);
    assert_eq!(m.services.len(), 4);
    assert_eq!(m.shutdown_after, Some(Duration::from_secs(1)));
    assert!(m.kvp_probe);
}

#[test]
fn offered_services_the_guest_never_opens_leave_the_servicing_pass_idle() {
    let hv = Fake::new(1);
    let (mut m, _) = monitor(1);
    m.configure_services(&VmConfig {
        offer_profile: crate::vm::OfferProfile::WindowsShaped,
        ..VmConfig::default()
    });
    assert_eq!(m.services.len(), 4);
    m.service_channels(&hv);
    assert!(m.channels.is_empty());
    // A host with every component disabled is equally idle.
    m.configure_services(&VmConfig {
        disabled_services: vec![IcKind::Heartbeat, IcKind::TimeSync],
        ..VmConfig::default()
    });
    assert!(m.services.is_empty());
    m.service_channels(&hv);
    assert!(m.channels.is_empty());
}

#[test]
fn a_shutdown_request_waits_for_a_shutdown_channel_and_is_then_handed_to_it() {
    let hv = Fake::new(1);
    let (mut m, _) = monitor(1);
    let control = m.shutdown_control();
    control.request();
    m.service_channels(&hv);
    assert!(
        m.shutdown_flag.load(Ordering::Acquire),
        "with no shutdown channel yet, the request stays pending"
    );
    a_shutdown_channel(&mut m);
    m.service_channels(&hv);
    assert!(!m.shutdown_flag.load(Ordering::Acquire));
    assert!(matches!(
        m.inbox.try_recv(),
        Ok(Request::Wake(WakeReason::Input))
    ));
}

#[test]
fn the_halt_line_ends_the_run_only_after_the_guest_accepted_the_request() {
    let (mut m, _) = monitor(1);
    print_line(&mut m, "[    3.372539] reboot: System halted\n");
    assert!(!m.guest_powered_off(), "no request was answered yet");
    m.results.shutdown_reply = Some(0x8000_4005);
    assert!(!m.guest_powered_off(), "a refusal is not a power-off");
    m.results.shutdown_reply = Some(0);
    assert!(m.guest_powered_off());
    let (mut other, _) = monitor(1);
    other.results.shutdown_reply = Some(0);
    print_line(&mut other, "[    3.3] reboot: Restarting system\n");
    assert!(!other.guest_powered_off(), "a restart is not a power-off");
    assert!(other.watching_for_power_off());
    assert!(
        other.next_due().is_some(),
        "the monitor polls while it watches"
    );
}

#[test]
fn a_run_ends_as_guest_powered_off_without_any_exit_once_the_halt_line_is_in_the_log() {
    let hv = Fake::new(1);
    let (mut m, _) = monitor(1);
    m.results.shutdown_reply = Some(0);
    print_line(&mut m, "reboot: Power down\n");
    let ending = run_vps(&hv, &mut m, Instant::now(), Duration::from_secs(5));
    assert_eq!(ending, Ending::GuestPoweredOff);
    assert_eq!(ending.to_string(), "guest powered off");
}

#[test]
fn a_run_with_the_line_but_no_accepted_request_runs_to_the_deadline() {
    let hv = Fake::new(1);
    let (mut m, _) = monitor(1);
    print_line(&mut m, "reboot: System halted\n");
    let ending = run_vps(&hv, &mut m, Instant::now(), Duration::from_millis(100));
    assert_eq!(ending, Ending::Deadline);
}

/// `in al, dx` from `port`: width 1, direction read, with `rax` as the register's old value.
fn in_byte(port: u16, rax: u64, rip: u64) -> ExitContext {
    let mut e = with_word(exit(EXIT_IO_PORT, rip), 2, 1 << 33);
    e.port = port;
    with_word(e, 4, rax)
}

fn chipset_monitor(cpus: u32) -> (Monitor, Arc<ManualClock>) {
    let (mut m, clock) = monitor(cpus);
    m.chipset = Some(Box::new(ChipsetHost::new(clock.clone(), 1_800_000_000)));
    (m, clock)
}

#[test]
fn without_a_chipset_no_memory_decodes_the_chipset_pages_and_nothing_is_ever_due() {
    let (mut m, clock) = monitor(1);
    assert_eq!(m.mmio_load(crate::chipset_host::IOAPIC_BASE, 4), None);
    assert!(!m.mmio_store(crate::chipset_host::HPET_BASE, 4, 0));
    assert!(m.next_due().is_none());
    clock.advance(Duration::from_secs(1));
    assert!(!m.wake_if_due(&Fake::new(1)));
    // The CMOS stub still answers zero at 0x71.
    let hv = Fake::new(1);
    m.handle_exit(&hv, 0, &out_byte(0x70, 0x0a, 0x100));
    m.handle_exit(&hv, 0, &in_byte(0x71, 0xff, 0x101));
    assert_eq!(hv.answers.lock().unwrap().last().unwrap().1, 0);
    assert!(hv.interrupts.lock().unwrap().is_empty());
}

#[test]
fn with_a_chipset_the_rtc_ports_reach_the_clock_chip_and_are_counted() {
    let (mut m, _) = chipset_monitor(1);
    let hv = Fake::new(1);
    m.handle_exit(&hv, 0, &out_byte(0x70, 0x0a, 0x100));
    m.handle_exit(&hv, 0, &in_byte(0x71, 0, 0x101));
    assert_eq!(
        hv.answers.lock().unwrap().last().unwrap().1 & 0xff,
        0x26,
        "status A at reset (the model's own value), not the stub's zero"
    );
    assert_eq!(m.bus.counts().get(&0x70), Some(&1));
    assert_eq!(m.bus.counts().get(&0x71), Some(&1));
    assert_eq!(m.chipset.as_ref().unwrap().host().report().rtc_accesses, 2);
}

#[test]
fn the_chipset_pages_are_served_through_the_memory_path_and_hostile_sizes_are_refused() {
    use crate::chipset_host::{HPET_BASE, IOAPIC_BASE};
    let (mut m, _) = chipset_monitor(1);
    assert!(m.mmio_store(IOAPIC_BASE, 4, 1));
    assert_eq!(m.mmio_load(IOAPIC_BASE + 0x10, 4), Some(0x0017_0020));
    assert_eq!(m.mmio_load(HPET_BASE, 8).unwrap() >> 32, 100_000_000);
    for size in [0, 3, 7, 9, usize::MAX] {
        assert!(m.mmio_load(IOAPIC_BASE, size).is_some());
        assert!(m.mmio_store(HPET_BASE, size, u64::MAX));
    }
    // Any other address is still nobody's.
    assert_eq!(m.mmio_load(0xFEE0_0000, 4), None);
    assert!(!m.mmio_store(0x1000, 4, 0));
    assert_eq!(m.chipset.as_ref().unwrap().host().report().refused, 10);
}

#[test]
fn an_hpet_timer_wakes_the_monitor_once_and_its_interrupt_is_requested_from_the_platform() {
    use crate::chipset_host::{HPET_BASE, IOAPIC_BASE};
    let (mut m, clock) = chipset_monitor(1);
    let hv = Fake::new(1);
    // I/O APIC pin 8: vector 0x41, fixed, edge, destination 0, unmasked.
    assert!(m.mmio_store(IOAPIC_BASE, 4, 0x11 + 16));
    assert!(m.mmio_store(IOAPIC_BASE + 0x10, 4, 0));
    assert!(m.mmio_store(IOAPIC_BASE, 4, 0x10 + 16));
    assert!(m.mmio_store(IOAPIC_BASE + 0x10, 4, 0x41));
    // HPET timer 0: interrupt enabled, pin 8; counter running; comparator 100 us ahead.
    assert!(m.mmio_store(HPET_BASE + 0x100, 8, (1 << 2) | (8 << 9)));
    assert!(m.mmio_store(HPET_BASE + 0x10, 8, 1));
    assert!(m.mmio_store(HPET_BASE + 0x108, 8, 1000));
    assert_eq!(m.wait_for_due(), Some(Duration::from_micros(100)));
    assert!(!m.wake_if_due(&hv), "nothing is due before the deadline");
    clock.advance(Duration::from_micros(100));
    assert!(m.wake_if_due(&hv));
    assert_eq!(m.wake_counts.timer, 1);
    let sent = hv.interrupts.lock().unwrap().clone();
    assert_eq!(sent.len(), 1, "{sent:?}");
    assert_eq!(sent[0].vector, 0x41);
    assert_eq!(sent[0].trigger_mode, hypervkit_whv::TriggerMode::Edge);
    assert!(m.next_due().is_none(), "a one-shot is spent");
    assert!(!m.wake_if_due(&hv));
}

#[test]
fn an_interrupt_the_platform_refuses_is_counted_not_fatal() {
    struct Refusing(Fake);
    impl Hypervisor for Refusing {
        fn run_once(&self, vp: u32) -> Result<Run, HResult> {
            self.0.run_once(vp)
        }
        fn cancel(&self, vp: u32) {
            self.0.cancel(vp);
        }
        fn set_registers(&self, vp: u32, r: &[(u32, RegisterValue)]) -> Result<(), HResult> {
            self.0.set_registers(vp, r)
        }
        fn post_synic_message(&self, vp: u32, sint: u32, m: &[u8]) -> Result<(), HResult> {
            self.0.post_synic_message(vp, sint, m)
        }
        fn signal_synic_event(&self, vp: u32, sint: u8, flag: u16) -> Result<bool, HResult> {
            self.0.signal_synic_event(vp, sint, flag)
        }
    }
    use crate::chipset_host::{HPET_BASE, IOAPIC_BASE};
    let (mut m, clock) = chipset_monitor(1);
    let hv = Refusing(Fake::new(1));
    assert!(m.mmio_store(IOAPIC_BASE, 4, 0x10 + 16));
    assert!(m.mmio_store(IOAPIC_BASE + 0x10, 4, 0x41));
    assert!(m.mmio_store(HPET_BASE + 0x100, 8, (1 << 2) | (8 << 9)));
    assert!(m.mmio_store(HPET_BASE + 0x10, 8, 1));
    assert!(m.mmio_store(HPET_BASE + 0x108, 8, 10));
    clock.advance(Duration::from_millis(1));
    assert!(m.wake_if_due(&hv));
    let report = m.chipset.as_ref().unwrap().host().report();
    assert_eq!(report.request_failures, 1);
}

#[test]
fn an_apic_eoi_exit_reaches_the_chipset_when_there_is_one_and_ends_the_run_when_there_is_not() {
    let (mut m, _) = chipset_monitor(1);
    let hv = Fake::new(1);
    let eoi = with_word(exit(EXIT_APIC_EOI, 0x300), 0, 0x60);
    assert_eq!(m.handle_exit(&hv, 0, &eoi), Step::Continue);
    assert_eq!(m.chipset.as_ref().unwrap().host().report().eois, 1);
    assert!(
        hv.answers.lock().unwrap().is_empty(),
        "no register was written for it"
    );
    let (mut plain, _) = monitor(1);
    assert!(matches!(
        plain.handle_exit(&hv, 0, &eoi),
        Step::End(Ending::Unhandled(_))
    ));
}

// ---- VMBus probe channels (VmConfig::probe) ----

use hypervkit_vmbus::Reply;
use hypervkit_vmbus::probe::{MAX_PROBE_BYTES, MAX_PROBE_EVENTS, MAX_PROBE_PACKETS};
use hypervkit_vmbus_protocol::Packet;
use hypervkit_vmbus_protocol::ring::{Ring, split_gpadl};

/// A class GUID no integration component uses (the storage candidate of `docs/vmbus-storage-plan.md`, typed as bytes).
const PROBE_CLASS: [u8; 16] = [
    0xd9, 0x63, 0x61, 0xba, 0xa1, 0x04, 0x29, 0x4d, 0xb6, 0x05, 0x72, 0xe2, 0xff, 0xb1, 0xdc, 0x7f,
];

fn probe_config(specs: Vec<ProbeSpec>) -> VmConfig {
    VmConfig {
        probe: specs,
        ..VmConfig::default()
    }
}

/// A monitor offering one silent probe as relid 3 (after heartbeat and time sync).
fn probe_monitor() -> (Monitor, Arc<ManualClock>) {
    let (mut m, clock) = monitor(1);
    m.configure_services(&probe_config(vec![ProbeSpec::new(
        PROBE_CLASS,
        [0x77; 16],
        "scsi",
    )]));
    (m, clock)
}

/// The guest opens relid `relid` on processor 0 with `pages` ring pages from `first`, half for each direction. Returns the
/// guest's send ring (the host reads it) and receive ring (the host writes it).
fn open_probe(m: &mut Monitor, hv: &Fake, relid: u32, first: u64, pages: u64) -> (Ring, Ring) {
    open_probe_on(m, hv, relid, first, pages, 0)
}

/// As [`open_probe`], naming processor `target` in the OPEN.
fn open_probe_on(
    m: &mut Monitor,
    hv: &Fake,
    relid: u32,
    first: u64,
    pages: u64,
    target: u32,
) -> (Ring, Ring) {
    if m.host.version().is_none() {
        guest_posts(m, hv, 0, &contact(0));
    }
    let pfns: Vec<u64> = (first..first + pages).collect();
    for payload in message::gpadl_messages(relid, 0xf1, &pfns).unwrap() {
        guest_posts(m, hv, 0, &payload);
    }
    let mut message = Open {
        relid,
        open_id: 0x66,
        ring_gpadl: 0xf1,
        target_vcpu: target,
        downstream_offset: u32::try_from(pages / 2).unwrap(),
        user_data: Vec::new(),
    }
    .to_message();
    guest_posts(m, hv, 0, &std::mem::take(&mut message));
    split_gpadl(&pfns, u32::try_from(pages / 2).unwrap()).unwrap()
}

fn guest_writes(m: &mut Monitor, send: &Ring, txid: u64, payload: &[u8]) {
    let mut memory = Mem(&mut m.memory);
    assert!(send.write_packet(&mut memory, 6, txid, 0, payload));
}

fn packets(report: &RunReport) -> Vec<&Packet> {
    report
        .probe_log
        .iter()
        .filter_map(|r| match &r.event {
            ProbeEvent::Packet(p) => Some(p),
            _ => None,
        })
        .collect()
}

/// Answers every packet with one inband reply that carries the packet's transaction id.
struct Echo;

impl ProbeResponder for Echo {
    fn on_packet(&mut self, packet: &Packet) -> Vec<Reply> {
        vec![Reply::inband(packet.transaction_id, vec![0xee; 8])]
    }
}

#[test]
fn a_probe_is_offered_only_when_configured_and_after_the_integration_components() {
    let offers = |config: &VmConfig| {
        let (mut m, _) = monitor(1);
        m.configure_services(config);
        // Offers, then the all-delivered message.
        m.host.handle(&message::request_offers()).len() - 1
    };
    assert_eq!(offers(&VmConfig::default()), 2);
    assert_eq!(offers(&probe_config(Vec::new())), 2);
    let one = probe_config(vec![ProbeSpec::new(PROBE_CLASS, [0x77; 16], "scsi")]);
    assert_eq!(offers(&one), 3);
    let (mut m, _) = monitor(1);
    m.configure_services(&VmConfig {
        shutdown: true,
        kvp: true,
        ..one
    });
    assert_eq!(m.host.handle(&message::request_offers()).len() - 1, 5);
    assert_eq!(m.probes, [ChannelId(5)]);
    assert_eq!(m.host.probe_name(ChannelId(5)), Some("scsi"));
    assert_eq!(
        m.host.probe_guids(ChannelId(5)),
        Some((PROBE_CLASS, [0x77; 16]))
    );
    let report = m.report(Ending::Deadline, Duration::ZERO);
    assert!(report.probe_log.is_empty());
    assert_eq!(probe_report_text(&report), "");
}

#[test]
fn a_probe_open_starts_no_integration_component_exchange() {
    let hv = Fake::new(1);
    let (mut m, _) = probe_monitor();
    open_probe(&mut m, &hv, 3, 0x40, 8);
    assert!(m.channels.is_empty());
    assert!(m.vmbus_log.iter().all(|l| !l.contains("no service")));
    assert_eq!(m.channel_vp.get(&3), Some(&0));
    assert!(hv.signals.lock().unwrap().is_empty());
}

#[test]
fn work_arriving_after_idle_passes_is_served_by_the_next_exit_or_timed_wake_and_signals_its_own_channel()
 {
    let hv = Fake::new(1);
    let (mut m, clock) = monitor(1);
    m.configure_services(&probe_config(vec![
        ProbeSpec::new(PROBE_CLASS, [0x77; 16], "a"),
        ProbeSpec::new(PROBE_CLASS, [0x78; 16], "b"),
    ]));
    for relid in [3, 4] {
        assert!(m.host.set_probe_responder(ChannelId(relid), Box::new(Echo)));
    }
    let a = open_probe(&mut m, &hv, 3, 0x40, 8);
    let pfns: Vec<u64> = (0x50..0x58).collect();
    for payload in message::gpadl_messages(4, 0xf2, &pfns).unwrap() {
        guest_posts(&mut m, &hv, 0, &payload);
    }
    let open = Open {
        relid: 4,
        open_id: 0x67,
        ring_gpadl: 0xf2,
        target_vcpu: 0,
        downstream_offset: 4,
        user_data: Vec::new(),
    };
    guest_posts(&mut m, &hv, 0, &open.to_message());
    let b = split_gpadl(&pfns, 4).unwrap();
    let port_exit = exit(EXIT_IO_PORT, 0x100);
    let mut txid = 0;
    for ((send, recv), flag) in [(&b, 4), (&a, 3), (&a, 3), (&b, 4)] {
        for timed in [false, true] {
            for _ in 0..3 {
                assert_eq!(m.handle_exit(&hv, 0, &port_exit), Step::Continue);
            }
            assert!(hv.signals.lock().unwrap().is_empty());
            txid += 1;
            guest_writes(&mut m, send, txid, &[0x5a; 16]);
            if timed {
                // No exit: the poll deadline must still be armed and must find the packet.
                let (due, why) = m.next_due().expect("an open probe is polled");
                assert_eq!(why, WakeReason::Poll);
                clock.advance(due.saturating_sub(m.clock.now()));
                assert!(m.wake_if_due(&hv));
            } else {
                assert_eq!(m.handle_exit(&hv, 0, &port_exit), Step::Continue);
            }
            let signals = std::mem::take(&mut *hv.signals.lock().unwrap());
            assert_eq!(signals, [(0, 2, flag)], "packet {txid}");
            assert_eq!(recv.read(&mut Mem(&mut m.memory)).len(), 1);
        }
    }
}

#[test]
fn guest_packets_are_recorded_in_the_report_in_order() {
    let hv = Fake::new(1);
    let (mut m, _) = probe_monitor();
    let (send, _) = open_probe(&mut m, &hv, 3, 0x40, 8);
    for txid in [7, 5, 9] {
        guest_writes(&mut m, &send, txid, &[u8::try_from(txid).unwrap(); 16]);
    }
    m.service(&hv, WakeReason::Poll);
    let report = m.report(Ending::Deadline, Duration::ZERO);
    let seen = packets(&report);
    assert_eq!(
        seen.iter().map(|p| p.transaction_id).collect::<Vec<_>>(),
        [7, 5, 9]
    );
    assert_eq!(seen[1].payload(), &[5u8; 16]);
    // The open and the GPADL come before the first packet, and sequence numbers only rise.
    assert!(matches!(
        report.probe_log[0].event,
        ProbeEvent::Gpadl { .. }
    ));
    assert!(
        report
            .probe_log
            .iter()
            .any(|r| matches!(r.event, ProbeEvent::Opened { .. }))
    );
    assert!(report.probe_log.windows(2).all(|w| w[0].seq < w[1].seq));
    // A second pass sees nothing new and records nothing twice.
    m.service(&hv, WakeReason::Poll);
    assert_eq!(
        m.report(Ending::Deadline, Duration::ZERO).probe_log.len(),
        report.probe_log.len()
    );
    let text = probe_report_text(&report);
    assert!(text.contains("packet @0x0 type=0x6"), "{text}");
    assert!(text.contains("open id=0x66"), "{text}");
    assert!(!text.contains("past the caps"));
    // Nothing was said to the guest.
    assert!(hv.signals.lock().unwrap().is_empty());
}

#[test]
fn the_report_keeps_at_most_the_packet_cap_and_counts_the_rest() {
    let hv = Fake::new(1);
    let (mut m, _) = probe_monitor();
    // 64 pages: 32 each way, 31 data pages of send ring.
    let (send, _) = open_probe(&mut m, &hv, 3, 0x40, 64);
    let total = MAX_PROBE_PACKETS + 904;
    for batch in 0..=(total / 100) {
        for n in 0..100 {
            let at = batch * 100 + n;
            if at < total {
                guest_writes(&mut m, &send, at as u64, &[1; 8]);
            }
        }
        m.service(&hv, WakeReason::Poll);
    }
    let report = m.report(Ending::Deadline, Duration::ZERO);
    let seen = packets(&report);
    assert_eq!(seen.len(), MAX_PROBE_PACKETS);
    assert_eq!(report.probe_dropped, 904);
    // The first ones are the ones kept, in order.
    assert_eq!(seen[0].transaction_id, 0);
    assert_eq!(
        seen[MAX_PROBE_PACKETS - 1].transaction_id,
        (MAX_PROBE_PACKETS - 1) as u64
    );
    assert!(probe_report_text(&report).contains("904 records past the caps"));
}

#[test]
fn the_report_keeps_at_most_the_byte_cap() {
    let hv = Fake::new(1);
    let (mut m, _) = probe_monitor();
    let (send, _) = open_probe(&mut m, &hv, 3, 0x40, 64);
    let payload = [3u8; 1000];
    let count = MAX_PROBE_BYTES / 1000 + 50;
    for batch in 0..=(count / 50) {
        for n in 0..50 {
            if batch * 50 + n < count {
                guest_writes(&mut m, &send, 1, &payload);
            }
        }
        m.service(&hv, WakeReason::Poll);
    }
    let report = m.report(Ending::Deadline, Duration::ZERO);
    let kept: usize = packets(&report).iter().map(|p| p.bytes.len()).sum();
    assert!(kept <= MAX_PROBE_BYTES, "{kept}");
    assert!(kept > MAX_PROBE_BYTES - 2000, "{kept}");
    assert!(report.probe_dropped > 0);
}

#[test]
fn a_responders_replies_reach_the_receive_ring_and_signal_the_guest() {
    let hv = Fake::new(1);
    let (mut m, _) = monitor(1);
    let spec = ProbeSpec::new(PROBE_CLASS, [0x77; 16], "scsi")
        .with_responder(ProbeResponderFactory::new(|| Box::new(Echo)));
    m.configure_services(&probe_config(vec![spec]));
    let (send, recv) = open_probe(&mut m, &hv, 3, 0x40, 8);
    guest_writes(&mut m, &send, 0x42, &[9; 8]);
    m.service(&hv, WakeReason::Poll);
    let replies = recv.read(&mut Mem(&mut m.memory));
    assert_eq!(replies.len(), 1);
    assert_eq!(&replies[0][8..16], &0x42u64.to_le_bytes());
    assert_eq!(&*hv.signals.lock().unwrap(), &[(0, 2, 3)]);
    let report = m.report(Ending::Deadline, Duration::ZERO);
    assert!(
        report
            .probe_log
            .iter()
            .any(|r| matches!(&r.event, ProbeEvent::Reply { written: true, .. }))
    );
    // No new packet, no new reply, no new signal.
    m.service(&hv, WakeReason::Poll);
    assert_eq!(hv.signals.lock().unwrap().len(), 1);
}

#[test]
fn a_configured_probe_leaves_integration_components_as_they_were() {
    let baseline = |with_probe: bool, open: bool| {
        let hv = Fake::new(1);
        let (mut m, clock) = monitor(1);
        if with_probe {
            m.configure_services(&probe_config(vec![ProbeSpec::new(
                PROBE_CLASS,
                [0x77; 16],
                "scsi",
            )]));
        }
        open_heartbeat(&mut m, &hv);
        if with_probe && open {
            let (send, _) = open_probe(&mut m, &hv, 3, 0x40, 8);
            guest_writes(&mut m, &send, 1, &[0; 8]);
        }
        let due = m.next_due();
        clock.advance(Duration::from_millis(400));
        assert!(m.wake_if_due(&hv));
        let signals = hv.signals.lock().unwrap().clone();
        (
            due.map(|(_, why)| why),
            signals,
            m.channels.len(),
            hv.posted_to(0),
        )
    };
    let plain = baseline(false, false);
    // Offered but never opened by the guest: indistinguishable.
    assert_eq!(baseline(true, false), plain);
    // Opened: the heartbeat still negotiates and is signalled on its own flag; the probe adds only its own polling.
    let opened = baseline(true, true);
    assert!(opened.1.contains(&(0, 2, 1)));
    assert_eq!(opened.2, 1);
    // The probe's own GPADL-created and open-result messages come after the heartbeat's, which are unchanged.
    assert_eq!(opened.3[..plain.3.len()], plain.3[..]);
    assert_eq!(opened.3.len(), plain.3.len() + 2);
}

// ---- Bounds on guest-driven state ----

fn log_count(m: &Monitor, needle: &str) -> usize {
    m.vmbus_log.iter().filter(|l| l.contains(needle)).count()
}

#[test]
fn an_outbox_the_guest_never_frees_holds_at_most_the_cap_drops_the_newest_and_says_so_once() {
    let hv = Fake::new(1);
    *hv.refuse_posts_to.lock().unwrap() = Some(0);
    let (mut m, _) = monitor(1);
    guest_posts(&mut m, &hv, 0, &contact(0));
    let requests = 2 * MAX_OUTBOX;
    for _ in 0..requests {
        guest_posts(&mut m, &hv, 0, &message::request_offers());
    }
    // The version response, then two offers and ALL_OFFERS_DELIVERED per request.
    let queued = 1 + 3 * requests;
    assert_eq!(m.outboxes[0].len(), MAX_OUTBOX);
    assert_eq!(m.outbox_dropped, (queued - MAX_OUTBOX) as u64);
    assert_eq!(
        slot_kind(m.outboxes[0].front().unwrap()),
        VERSION_RESPONSE,
        "the oldest message is still first"
    );
    assert_eq!(log_count(&m, "outbox of vp 0"), 1, "said once");
    let report = m.report(Ending::Deadline, Duration::ZERO);
    assert_eq!(report.outbox_dropped, (queued - MAX_OUTBOX) as u64);
    // Once the guest takes messages the queue drains and keeps its order.
    *hv.refuse_posts_to.lock().unwrap() = None;
    while m.post_next(&hv, 0, "") {}
    assert!(m.outboxes[0].is_empty());
    assert_eq!(hv.posted_to(0).len(), MAX_OUTBOX);
}

#[test]
fn refused_posts_are_counted_in_the_report_and_only_the_first_few_are_logged() {
    let hv = Fake::new(1);
    *hv.refuse_posts_to.lock().unwrap() = Some(0);
    let (mut m, _) = monitor(1);
    guest_posts(&mut m, &hv, 0, &contact(0));
    for _ in 0..50 {
        // The retry path (`(wake)`) used to be silent and the exit path capped by the log's length, not by refusals.
        m.post_next(&hv, 0, "(wake)");
        m.post_next(&hv, 0, "");
    }
    let report = m.report(Ending::Deadline, Duration::ZERO);
    assert!(report.post_refusals >= 100, "{}", report.post_refusals);
    assert_eq!(report.post_refusals, m.post_refusals);
    assert_eq!(
        log_count(&m, "post to vp 0 failed") as u64,
        MAX_REFUSAL_LINES
    );
    // A log that is otherwise long does not hide the refusals' own lines or decide when they stop.
    assert!(
        report
            .vmbus_log
            .iter()
            .filter(|l| l.contains("failed"))
            .count()
            <= 8
    );
}

#[test]
fn the_vmbus_log_is_capped_with_a_note_and_a_count_of_what_did_not_fit() {
    let hv = Fake::new(1);
    let (mut m, _) = monitor(1);
    guest_posts(&mut m, &hv, 0, &contact(0));
    // Each request logs a line for the guest message and one for each of the three host messages posted.
    for _ in 0..(MAX_VMBUS_LOG_LINES / 4 + 100) {
        guest_posts(&mut m, &hv, 0, &message::request_offers());
    }
    let report = m.report(Ending::Deadline, Duration::ZERO);
    assert_eq!(report.vmbus_log.len(), MAX_VMBUS_LOG_LINES);
    assert!(report.vmbus_log.last().unwrap().contains("log full"));
    assert!(report.vmbus_log_dropped >= 100 * 4 - 1);
    assert_eq!(log_count(&m, "log full"), 1);
}

#[test]
fn an_open_channel_with_no_service_is_said_once_however_often_the_guest_posts_again() {
    let hv = Fake::new(1);
    let (mut m, _) = monitor(1);
    // An offer the monitor has neither a service nor a probe for.
    let id = m.host.offer_probe(PROBE_CLASS, [0x99; 16], "orphan");
    guest_posts(&mut m, &hv, 0, &contact(0));
    let pfns: Vec<u64> = (0x40..0x48).collect();
    for payload in message::gpadl_messages(id.0, 0xf1, &pfns).unwrap() {
        guest_posts(&mut m, &hv, 0, &payload);
    }
    guest_posts(&mut m, &hv, 0, &open(id.0, 0xf1, 0));
    for _ in 0..50 {
        guest_posts(&mut m, &hv, 0, &message::request_offers());
    }
    assert_eq!(log_count(&m, "opened; no service for it"), 1);
}

/// Runs the processors until the run ends and checks how it ended.
fn run_that_ends_with(ending: &Ending, m: &mut Monitor, hv: &Fake, deadline: Duration) -> Ending {
    let end = run_vps(hv, m, Instant::now(), deadline);
    assert_eq!(&end, ending);
    end
}

#[test]
fn what_the_guest_wrote_just_before_the_run_ended_is_in_the_report_whatever_ended_it() {
    for halt in [true, false] {
        let hv = if halt {
            Fake::new(1).script(0, vec![Ok(Run::Exited(exit(EXIT_HALT, 0x40)))])
        } else {
            Fake::new(1)
        };
        let (mut m, _) = probe_monitor();
        let (send, _) = open_probe(&mut m, &hv, 3, 0x40, 8);
        guest_writes(&mut m, &send, 0x31, &[5; 8]);
        // Nothing has serviced the ring since the guest wrote: the run ends first.
        assert!(packets(&m.report(Ending::Deadline, Duration::ZERO)).is_empty());
        if halt {
            run_that_ends_with(
                &Ending::Halt { rip: 0x40 },
                &mut m,
                &hv,
                Duration::from_secs(30),
            );
        } else {
            run_that_ends_with(&Ending::Deadline, &mut m, &hv, Duration::from_millis(20));
        }
        let report = m.report(Ending::Deadline, Duration::ZERO);
        let seen = packets(&report);
        assert_eq!(seen.len(), 1, "halt: {halt}");
        assert_eq!(seen[0].transaction_id, 0x31);
    }
}

#[test]
fn the_integration_component_rings_are_drained_once_more_when_the_run_ends() {
    let hv = Fake::new(1).script(0, vec![Ok(Run::Exited(exit(EXIT_HALT, 0x40)))]);
    let (mut m, clock) = monitor(1);
    open_heartbeat(&mut m, &hv);
    let (send, _) = m.host.rings(1).unwrap();
    // The negotiation is sent, and then the guest writes something, with no pass in between. (The clock is manual, so
    // nothing falls due again while the run is short.)
    clock.advance(Duration::from_millis(400));
    m.service_channels(&hv);
    m.last_service = clock.now();
    assert_eq!(m.channels[0].stage, 1);
    assert!(send.write(&mut Mem(&mut m.memory), &[0; 8]));
    assert_eq!(m.channels[0].packets_read(), 0);
    let ending = run_vps(&hv, &mut m, Instant::now(), Duration::from_secs(30));
    assert_eq!(ending, Ending::Halt { rip: 0x40 });
    assert_eq!(m.channels[0].packets_read(), 1);
}

#[test]
fn a_power_off_line_is_found_across_scans_and_each_byte_is_scanned_about_once() {
    let (mut m, _) = monitor(1);
    m.results.shutdown_reply = Some(0);
    let line = "reboot: System halted";
    // A long stretch of noise first, scanned after every byte: the work done grows with the output, not with its square.
    let noise = 200_000usize;
    for _ in 0..noise {
        print_line(&mut m, "x");
        assert!(!m.guest_powered_off());
    }
    let longest = POWER_OFF_LINES.iter().map(|l| l.len()).max().unwrap();
    assert!(
        m.power_scan_work <= (noise * longest) as u64,
        "{}",
        m.power_scan_work
    );
    // The line itself arrives one byte at a time and is seen when its last byte lands, not before.
    for (at, byte) in line.bytes().enumerate() {
        assert!(!m.guest_powered_off(), "before byte {at}");
        m.bus.handle(
            0x3f8,
            IoAccess {
                write: true,
                size: 1,
            },
            u64::from(byte),
        );
    }
    assert!(m.guest_powered_off());
}

#[test]
fn serial_output_is_capped_and_a_power_off_line_after_the_cap_is_still_seen() {
    let (mut m, _) = monitor(1);
    m.results.shutdown_reply = Some(0);
    let noise = vec![b'.'; 64 << 10];
    let mut written = 0;
    let write = |m: &mut Monitor, bytes: &[u8]| {
        for &byte in bytes {
            m.bus.handle(
                0x3f8,
                IoAccess {
                    write: true,
                    size: 1,
                },
                u64::from(byte),
            );
        }
    };
    while written < crate::devices::Uart16550::MAX_OUTPUT + 1000 {
        write(&mut m, &noise);
        written += noise.len();
    }
    assert!(!m.guest_powered_off());
    write(&mut m, b"\n[   9.1] reboot: Power down\n");
    let report = m.report(Ending::Deadline, Duration::ZERO);
    assert_eq!(report.serial.len(), crate::devices::Uart16550::MAX_OUTPUT);
    assert!(report.serial_dropped > 1000);
    assert!(m.guest_powered_off(), "the line came after the cap");
}

#[test]
fn a_probe_that_is_reopened_on_another_processor_signals_that_one_and_a_closed_probe_is_not_polled()
{
    let hv = Fake::new(2);
    let (mut m, _) = monitor(2);
    let spec = ProbeSpec::new(PROBE_CLASS, [0x77; 16], "scsi")
        .with_responder(ProbeResponderFactory::new(|| Box::new(Echo)));
    m.configure_services(&probe_config(vec![spec]));
    let (send, _) = open_probe_on(&mut m, &hv, 3, 0x40, 8, 1);
    assert_eq!(m.channel_vp.get(&3), Some(&1));
    guest_writes(&mut m, &send, 1, &[1; 8]);
    m.service(&hv, WakeReason::Poll);
    assert_eq!(*hv.signals.lock().unwrap(), [(1, 2, 3)]);
    // The guest closes the channel: nothing polls it now.
    guest_posts(&mut m, &hv, 0, &message::close(3));
    assert!(m.probes_open.is_empty());
    assert_eq!(m.next_due(), None);
    // And opens it again, naming processor 0.
    hv.signals.lock().unwrap().clear();
    let pfns: Vec<u64> = (0x40..0x48).collect();
    guest_posts(&mut m, &hv, 0, &open(3, 0xf1, 0));
    assert_eq!(
        m.channel_vp.get(&3),
        Some(&0),
        "the stale processor is gone"
    );
    assert!(m.probes_open.contains(&3));
    let (send, _) = split_gpadl(&pfns, 4).unwrap();
    guest_writes(&mut m, &send, 2, &[2; 8]);
    m.service(&hv, WakeReason::Poll);
    assert_eq!(*hv.signals.lock().unwrap(), [(0, 2, 3)]);
}

#[test]
fn records_a_probe_dropped_on_its_own_caps_count_in_the_report() {
    let hv = Fake::new(1);
    let (mut m, _) = probe_monitor();
    guest_posts(&mut m, &hv, 0, &contact(0));
    // Before the open nothing drains the probe, and a guest can complete a GPADL for its relid as often as it likes.
    let pfns: Vec<u64> = (0x40..0x48).collect();
    let extra = 100;
    for _ in 0..MAX_PROBE_EVENTS + extra {
        for payload in message::gpadl_messages(3, 0xf1, &pfns).unwrap() {
            guest_posts(&mut m, &hv, 0, &payload);
        }
    }
    let overflowed = m.host.probe_stats(m.probes[0]).unwrap().events_overflowed;
    assert_eq!(overflowed, extra as u64);
    let report = m.report(Ending::Deadline, Duration::ZERO);
    assert_eq!(report.probe_dropped, overflowed);
    assert_eq!(report.probe_log.len(), 0, "nothing has drained them yet");
}

#[test]
fn the_report_prints_the_probe_records_once() {
    let hv = Fake::new(1);
    let (mut m, _) = probe_monitor();
    let (send, _) = open_probe(&mut m, &hv, 3, 0x40, 8);
    guest_writes(&mut m, &send, 0x77, &[7; 8]);
    m.service(&hv, WakeReason::Poll);
    let text = m.report(Ending::Deadline, Duration::ZERO).diagnostics();
    assert_eq!(text.matches("----- vmbus probe").count(), 1, "{text}");
    assert_eq!(text.matches("txid=0x77").count(), 1, "{text}");
}

#[test]
fn the_monitor_follows_serial_bytes_as_the_guest_writes_them() {
    use crate::follow::{ConsoleFollow, FollowHandle, Stream};
    #[derive(Clone, Default)]
    struct Seen(Arc<Mutex<Vec<u8>>>);
    impl ConsoleFollow for Seen {
        fn chunk(&mut self, stream: Stream, bytes: &[u8]) {
            assert_eq!(stream, Stream::Serial);
            self.0.lock().unwrap().extend_from_slice(bytes);
        }
    }
    let seen = Seen::default();
    let (mut m, _) = monitor(1);
    m.pump_follow(); // no sink configured: nothing happens
    m.configure_services(&VmConfig {
        follow: Some(FollowHandle::new(seen.clone())),
        ..VmConfig::default()
    });
    for byte in *b"Linux" {
        m.bus.write(0x3f8, u32::from(byte));
    }
    m.pump_follow();
    assert_eq!(*seen.0.lock().unwrap(), b"Linux");
    m.bus.write(0x3f8, u32::from(b'!'));
    m.pump_follow();
    assert_eq!(*seen.0.lock().unwrap(), b"Linux!");
    // The report still holds all of it, once.
    let report = m.report(Ending::Deadline, Duration::ZERO);
    assert_eq!(report.serial, b"Linux!");
}

/// `rdmsr` (`write` false) or `wrmsr` of `msr` as the platform reports it: `AccessInfo` and `MsrNumber` in union word 0,
/// `Rax` and `Rdx` in words 1 and 2, the instruction `len` bytes long.
fn msr_exit(msr: u32, write: bool, rax: u64, rdx: u64, rip: u64, len: u8) -> ExitContext {
    let mut e = exit(EXIT_MSR_ACCESS, rip);
    e.union_words[0] = u64::from(msr) << 32 | u64::from(write);
    e.union_words[1] = rax;
    e.union_words[2] = rdx;
    e.instruction_length = len;
    e
}

fn reg_value(value: u64) -> [u8; 16] {
    RegisterValue::from_u64(value).0
}

/// The registers written for one exit, as (register, low 64 bits) pairs; the processor is checked too.
fn written(hv: &Fake, vp: u32) -> Vec<(u32, u64)> {
    let writes = hv.register_writes.lock().unwrap();
    assert!(writes.iter().all(|w| w.0 == vp), "{writes:x?}");
    writes
        .iter()
        .flat_map(|w| {
            w.1.iter()
                .map(|r| (r.0, u64::from_le_bytes(r.1[..8].try_into().unwrap())))
        })
        .collect()
}

#[test]
fn a_table_msr_read_sets_eax_edx_and_steps_over_the_instruction_and_a_write_sets_only_rip() {
    let hv = Fake::new(1);
    let (mut m, _) = monitor(1);
    // `wrmsr` of NB_CFG with edx:eax = 0x4000_0000_1234_5678 ...
    let step = m.handle_exit(
        &hv,
        0,
        &msr_exit(
            crate::msr::NB_CFG,
            true,
            0x1234_5678,
            0x4000_0000,
            0x1000,
            2,
        ),
    );
    assert_eq!(step, Step::Continue);
    assert_eq!(
        hv.register_writes.lock().unwrap().clone(),
        [(0, vec![(reg::RIP, reg_value(0x1002))])],
        "a write that was taken writes only Rip"
    );
    hv.register_writes.lock().unwrap().clear();
    // ... and `rdmsr` of it returns the halves in rax and rdx, the high bits of the old registers dropped.
    let step = m.handle_exit(
        &hv,
        0,
        &msr_exit(crate::msr::NB_CFG, false, u64::MAX, u64::MAX, 0x2000, 3),
    );
    assert_eq!(step, Step::Continue);
    assert_eq!(
        written(&hv, 0),
        [
            (reg::RAX, 0x1234_5678),
            (reg::RDX, 0x4000_0000),
            (reg::RIP, 0x2003)
        ]
    );
    assert_eq!(m.msrs.report().faulted, 0);
}

#[test]
fn an_msr_the_table_does_not_cover_writes_only_the_pending_event_and_leaves_rip() {
    let hv = Fake::new(1);
    let (mut m, _) = monitor(1);
    for (write, rip) in [(false, 0x3000), (true, 0x3010)] {
        hv.register_writes.lock().unwrap().clear();
        let step = m.handle_exit(&hv, 0, &msr_exit(0x1234_5678, write, 1, 2, rip, 2));
        assert_eq!(step, Step::Continue);
        let writes = hv.register_writes.lock().unwrap().clone();
        assert_eq!(
            writes,
            [(
                0,
                vec![(REG_PENDING_EVENT, hypervkit_whv::pending_gp_fault().0)]
            )],
            "write {write}: no Rax, Rdx or Rip"
        );
    }
    assert_eq!(m.msrs.report().faulted, 2);
}

/// A monitor with the unknown-MSR policy of `policy`, set the way a [`VmConfig`] sets it.
fn monitor_with_msr_policy(cpus: u32, policy: crate::msr::UnknownMsrPolicy) -> Monitor {
    let (mut m, _) = monitor(cpus);
    m.configure_services(&VmConfig {
        unknown_msr: policy,
        ..VmConfig::default()
    });
    m
}

#[test]
fn the_default_config_keeps_the_fault_policy() {
    assert_eq!(
        VmConfig::default().unknown_msr,
        crate::msr::UnknownMsrPolicy::Fault
    );
    let (m, _) = monitor(1);
    assert_eq!(m.msrs.policy(), crate::msr::UnknownMsrPolicy::Fault);
}

#[test]
fn under_read_zero_an_unknown_read_sets_only_eax_edx_and_rip_and_injects_nothing() {
    let hv = Fake::new(1);
    let mut m = monitor_with_msr_policy(1, crate::msr::UnknownMsrPolicy::ReadZeroWriteIgnore);
    let step = m.handle_exit(
        &hv,
        0,
        &msr_exit(0x1234_5678, false, u64::MAX, u64::MAX, 0x3000, 3),
    );
    assert_eq!(step, Step::Continue);
    assert_eq!(
        written(&hv, 0),
        [(reg::RAX, 0), (reg::RDX, 0), (reg::RIP, 0x3003)],
        "eax, edx and rip: no pending event, no other register"
    );
    assert!(
        hv.register_writes
            .lock()
            .unwrap()
            .iter()
            .all(|w| w.1.iter().all(|r| r.0 != REG_PENDING_EVENT))
    );
    let r = m.msrs.report();
    assert_eq!((r.faulted, r.unknown_answered), (0, 1));
    assert_eq!(r.unknown_answered_by, [(0x1234_5678, false, 1)]);
}

#[test]
fn under_read_zero_an_unknown_write_sets_only_rip() {
    let hv = Fake::new(1);
    let mut m = monitor_with_msr_policy(1, crate::msr::UnknownMsrPolicy::ReadZeroWriteIgnore);
    let step = m.handle_exit(&hv, 0, &msr_exit(0xc001_1029, true, 1, 2, 0x4000, 2));
    assert_eq!(step, Step::Continue);
    assert_eq!(
        hv.register_writes.lock().unwrap().clone(),
        [(0, vec![(reg::RIP, reg_value(0x4002))])]
    );
    assert_eq!(
        m.msrs.report().unknown_answered_by,
        [(0xc001_1029, true, 1)]
    );
}

#[test]
fn the_table_is_unchanged_through_the_monitor_under_read_zero() {
    let hv = Fake::new(1);
    let mut m = monitor_with_msr_policy(1, crate::msr::UnknownMsrPolicy::ReadZeroWriteIgnore);
    let e = msr_exit(crate::msr::HWCR, false, 0, 0, 0x100, 2);
    assert_eq!(m.handle_exit(&hv, 0, &e), Step::Continue);
    assert_eq!(written(&hv, 0)[0], (reg::RAX, 0x0100_0000));
    assert_eq!(m.msrs.report().unknown_answered, 0);
}

#[test]
fn under_read_zero_the_length_and_rip_checks_still_end_the_run() {
    let hv = Fake::new(1);
    let mut m = monitor_with_msr_policy(1, crate::msr::UnknownMsrPolicy::ReadZeroWriteIgnore);
    for len in [0u8, 1, 16, 200] {
        for write in [false, true] {
            let e = msr_exit(0x1234_5678, write, 0, 0, 0x100, len);
            assert!(
                matches!(m.handle_exit(&hv, 0, &e), Step::End(Ending::Unhandled(_))),
                "length {len} write {write}"
            );
        }
    }
    assert!(matches!(
        m.handle_exit(&hv, 0, &msr_exit(0x1234_5678, false, 0, 0, u64::MAX, 2)),
        Step::End(Ending::Unhandled(_))
    ));
    assert!(hv.register_writes.lock().unwrap().is_empty());
    assert_eq!(m.msrs.report().unknown_answered, 0, "nothing was answered");
    for len in [2u8, 15] {
        let e = msr_exit(0x1234_5678, false, 0, 0, 0x100, len);
        assert_eq!(m.handle_exit(&hv, 0, &e), Step::Continue, "length {len}");
    }
}

#[test]
fn under_read_zero_a_processor_the_vm_does_not_have_still_gets_the_fault() {
    let hv = Fake::new(1);
    let mut m = monitor_with_msr_policy(1, crate::msr::UnknownMsrPolicy::ReadZeroWriteIgnore);
    let step = m.handle_exit(&hv, 5, &msr_exit(0x1234_5678, false, 0, 0, 0x100, 2));
    assert_eq!(step, Step::Continue);
    assert_eq!(
        hv.register_writes.lock().unwrap().clone(),
        [(
            5,
            vec![(REG_PENDING_EVENT, hypervkit_whv::pending_gp_fault().0)]
        )]
    );
}

#[test]
fn a_processor_the_vm_does_not_have_gets_the_fault_not_a_register_and_not_a_panic() {
    let hv = Fake::new(1);
    let (mut m, _) = monitor(1);
    // HWCR is a per-processor register; vp 5 has none. (OSVW_ID_LENGTH reads 0 for any processor, so use HWCR.)
    let step = m.handle_exit(&hv, 5, &msr_exit(crate::msr::HWCR, false, 0, 0, 0x100, 2));
    assert_eq!(step, Step::Continue);
    assert_eq!(
        hv.register_writes.lock().unwrap().clone(),
        [(
            5,
            vec![(REG_PENDING_EVENT, hypervkit_whv::pending_gp_fault().0)]
        )]
    );
    assert_eq!(m.vp_exits, [0], "no counter belongs to vp 5");
}

#[test]
fn hwcr_is_a_register_of_each_processor_through_the_monitor() {
    let hv = Fake::new(2);
    let (mut m, _) = monitor(2);
    let hwcr = |m: &mut Monitor, vp, write, value| {
        hv.register_writes.lock().unwrap().clear();
        let e = msr_exit(crate::msr::HWCR, write, value, 0, 0x100, 2);
        assert_eq!(m.handle_exit(&hv, vp, &e), Step::Continue);
        written(&hv, vp)
    };
    assert_eq!(hwcr(&mut m, 1, true, 0)[..], [(reg::RIP, 0x102)]);
    // Processor 0 still has the TSC P0 bit; processor 1 wrote it away.
    assert_eq!(hwcr(&mut m, 0, false, 0)[0], (reg::RAX, 0x0100_0000));
    assert_eq!(hwcr(&mut m, 1, false, 0)[0], (reg::RAX, 0));
}

#[test]
fn an_msr_instruction_of_an_impossible_length_ends_the_run_and_answers_nothing() {
    let hv = Fake::new(1);
    let (mut m, _) = monitor(1);
    // `rdmsr` and `wrmsr` are two bytes, up to fifteen with prefixes: 0 would be re-executed forever, 1 and 16 cannot be.
    for len in [0u8, 1, 16, 200] {
        let e = msr_exit(crate::msr::HWCR, false, 0, 0, 0x100, len);
        assert!(
            matches!(m.handle_exit(&hv, 0, &e), Step::End(Ending::Unhandled(_))),
            "length {len}"
        );
    }
    assert!(hv.register_writes.lock().unwrap().is_empty());
    for len in [2u8, 15] {
        let e = msr_exit(crate::msr::HWCR, false, 0, 0, 0x100, len);
        assert_eq!(m.handle_exit(&hv, 0, &e), Step::Continue, "length {len}");
    }
}

#[test]
fn a_rip_that_would_pass_two_to_the_64_ends_the_run_instead_of_wrapping_or_panicking() {
    let hv = Fake::new(1);
    let (mut m, _) = monitor(1);
    let rdmsr = |rip| msr_exit(crate::msr::HWCR, false, 0, 0, rip, 2);
    for rip in [u64::MAX, u64::MAX - 1] {
        assert!(
            matches!(
                m.handle_exit(&hv, 0, &rdmsr(rip)),
                Step::End(Ending::Unhandled(_))
            ),
            "{rip:#x}"
        );
    }
    // A port access and a hypercall step over the same way.
    assert!(matches!(
        m.handle_exit(&hv, 0, &out_byte(0x3f8, b'x', u64::MAX)),
        Step::End(Ending::Unhandled(_))
    ));
    assert!(matches!(
        m.handle_exit(&hv, 0, &exit(EXIT_HYPERCALL, u64::MAX)),
        Step::End(Ending::Unhandled(_))
    ));
    assert!(hv.register_writes.lock().unwrap().is_empty());
    // The last representable result is still fine.
    assert_eq!(m.handle_exit(&hv, 0, &rdmsr(u64::MAX - 2)), Step::Continue);
    assert_eq!(written(&hv, 0).last(), Some(&(reg::RIP, u64::MAX)));
}

#[test]
fn an_msr_answer_for_an_exit_that_is_not_an_msr_access_is_none_and_writes_nothing() {
    // `msr_access()` is `None` for any reason but `EXIT_MSR_ACCESS`; `handle_exit` only calls `msr_exit` for that reason, so
    // this is the function's own contract, and the run does not step over or fault anything.
    let hv = Fake::new(1);
    let (mut m, _) = monitor(1);
    assert!(exit(EXIT_HALT, 0x10).msr_access().is_none());
    assert!(m.msr_exit(&hv, 0, &exit(EXIT_HALT, 0x10), 0x12).is_none());
    assert!(hv.register_writes.lock().unwrap().is_empty());
}

#[test]
fn the_empty_pci_bus_is_installed_only_when_there_is_no_pci_host() {
    use crate::bus::IoAccess;
    let none = IoAccess {
        write: false,
        size: 4,
    };
    let (mut without, _) = monitor(1);
    without.set_pci(None);
    assert!(without.bus.empty_pci().is_some());
    assert!(without.pci.is_none());
    // Its latch answers.
    without.bus.handle(
        0xcf8,
        IoAccess {
            write: true,
            size: 4,
        },
        0x8000_0000,
    );
    assert_eq!(without.bus.handle(0xcf8, none, 0), 0x8000_0000);

    let (mut with, _) = monitor(1);
    with.set_pci(Some(PciHost::new(&[], &[]).unwrap()));
    assert!(with.bus.empty_pci().is_none(), "the real host answers");
    assert!(with.pci.is_some());
    // The RAM limit comes from the configuration, never from whether an empty bus is installed.
    assert_eq!(ram_limit(&VmConfig::default()), LOWEST_CHIPSET_MMIO);
    let console = VmConfig {
        console: true,
        ..VmConfig::default()
    };
    assert_eq!(ram_limit(&console), crate::pci_host::MEM32_BASE);
}

#[test]
fn ram_limit_counts_the_extras_as_pci_devices() {
    use crate::pci_host::{GpuConfig, PciExtras};
    // A GPU-only configuration has no console, net or balloon, yet its BARs live in the 32-bit window: RAM may not reach it.
    let gpu_only = VmConfig {
        extras: PciExtras {
            gpu: Some(GpuConfig {
                width: 640,
                height: 480,
            }),
            ..PciExtras::default()
        },
        ..VmConfig::default()
    };
    assert!(!gpu_only.pci_devices().any());
    assert_eq!(ram_limit(&gpu_only), crate::pci_host::MEM32_BASE);
    assert_eq!(
        check_ram(0xC000_0000 + 1, &gpu_only),
        Err(VmError::RamOverlapsMmio {
            ram: 0xC000_0001,
            limit: crate::pci_host::MEM32_BASE
        })
    );
    assert_eq!(check_ram(0xC000_0000, &gpu_only), Ok(()));
    // Extras that ask for no device (only a MAC) do not lower the limit below the plain one, nor raise it.
    let mac_only = VmConfig {
        extras: PciExtras {
            net_mac: Some([2, 0, 0, 0, 0, 9]),
            ..PciExtras::default()
        },
        ..VmConfig::default()
    };
    assert_eq!(ram_limit(&mac_only), LOWEST_CHIPSET_MMIO);
}

fn counting_pump() -> (NetPump, Arc<Mutex<Vec<u64>>>) {
    let ticks = Arc::new(Mutex::new(Vec::new()));
    let seen = ticks.clone();
    (NetPump::new(move |ms| seen.lock().unwrap().push(ms)), ticks)
}

#[test]
fn the_net_pump_runs_once_per_servicing_pass_with_the_clock_in_milliseconds() {
    let hv = Fake::new(1);
    let (mut m, clock) = monitor(1);
    let (pump, ticks) = counting_pump();
    m.configure_services(&VmConfig {
        net_pump: Some(pump),
        ..VmConfig::default()
    });
    clock.advance(Duration::from_millis(1234));
    m.service(&hv, WakeReason::Poll);
    clock.advance(Duration::from_micros(2500));
    m.service(&hv, WakeReason::Input);
    assert_eq!(*ticks.lock().unwrap(), [1234, 1236]);
    assert_eq!(m.net_pump_calls, 2);
    assert_eq!(m.report(Ending::Deadline, Duration::ZERO).net_pump_calls, 2);
}

#[test]
fn a_net_pump_makes_the_monitor_look_again_every_net_poll_and_no_pump_does_not() {
    let (mut m, clock) = monitor(1);
    assert_eq!(m.next_due(), None, "nothing installed, nothing due");
    let (pump, _) = counting_pump();
    m.configure_services(&VmConfig {
        net_pump: Some(pump),
        ..VmConfig::default()
    });
    assert_eq!(m.next_due(), Some((NET_POLL, WakeReason::Poll)));
    clock.advance(Duration::from_millis(30));
    assert_eq!(
        m.wait_for_due(),
        Some(Duration::from_millis(20)),
        "the wait is what is left of the interval, never a spin"
    );
}

#[test]
fn an_idle_run_with_a_net_pump_calls_it_at_the_poll_rate_and_not_in_a_loop() {
    let hv = Fake::new(1);
    let memory = GuestMemory::new(RAM).expect("guest memory");
    let mut m = Monitor::new(memory, Arc::new(SystemClock::new()), 1);
    let (pump, ticks) = counting_pump();
    m.configure_services(&VmConfig {
        net_pump: Some(pump),
        ..VmConfig::default()
    });
    let ending = run_vps(&hv, &mut m, Instant::now(), Duration::from_millis(500));
    assert_eq!(ending, Ending::Deadline);
    let calls = ticks.lock().unwrap().len();
    // 500 ms at one call per 50 ms is ten, plus the call after the processors stop; far from a busy loop.
    assert!((2..=14).contains(&calls), "{calls} calls in 500 ms");
    let ticks = ticks.lock().unwrap();
    assert!(
        ticks.windows(2).all(|w| w[0] <= w[1]),
        "ticks never go backwards: {ticks:?}"
    );
}

#[test]
fn a_net_backend_without_a_net_device_is_refused_before_a_partition_is_made_or_not_at_all() {
    // `boot_linux_configured` needs a hypervisor, so the check is exercised through the host it builds.
    use crate::pci_host::{BoxedNetBackend, PciExtras};
    let backend: BoxedNetBackend = Box::<hypervkit_virtio::net::EchoBackend>::default();
    let refused = PciHost::with_extras(
        &PciDevices {
            console: true,
            ..PciDevices::default()
        },
        &PciExtras::default(),
        Some(backend),
    );
    assert!(refused.is_err());
}

/// Monitor-level tests of the Windows-shaped dialect: the configured host, its offers and a scripted Windows guest through
/// the real [`Monitor`] and [`hypervkit_vmbus::Host`] in memory. The guest side is scripted from the findings, not observed:
/// no Windows guest has run.
mod dialect {
    use super::*;
    use crate::assemble::GuestDialect;
    use hypervkit_ic::pipe_packet;
    use hypervkit_ic::proto::{self as ic, IcHeader, IcProfile, IcVersion};
    use hypervkit_netvsp::NetProfile;
    use hypervkit_vmbus_protocol::Ring;
    use hypervkit_vmbus_protocol::message::{InitiateContact, kind};

    const V6_0: u32 = 6 << 16;
    const V5_3: u32 = 5 << 16 | 3;

    // Mixed-endian wire bytes written out from the GUID text in `docs/ghidra-icsvc-findings.md` section 2, not computed.
    const HB_WIN: [u8; 16] = [
        0x91, 0x9e, 0x14, 0xfd, 0xe0, 0x82, 0x7d, 0x4a, 0xaf, 0xa6, 0x2a, 0x41, 0x66, 0xcb, 0xd7,
        0xc0,
    ];
    const TS_WIN: [u8; 16] = [
        0x17, 0xce, 0xd1, 0x2d, 0x9e, 0x07, 0x3c, 0x40, 0xb3, 0x52, 0xa1, 0x92, 0x1e, 0xe2, 0x07,
        0xee,
    ];
    const SD_WIN: [u8; 16] = [
        0xf7, 0x0f, 0x65, 0xb6, 0xbc, 0x33, 0x40, 0x48, 0x80, 0x48, 0xe0, 0x67, 0x67, 0x86, 0xf3,
        0x93,
    ];
    const KVP_WIN: [u8; 16] = [
        0x19, 0xf9, 0x2f, 0x24, 0xdb, 0x07, 0x80, 0x41, 0x9c, 0x2e, 0xb8, 0x6c, 0xb6, 0x8c, 0x8c,
        0x55,
    ];
    const RDV_CLASS: [u8; 16] = [
        0xf4, 0xac, 0x6a, 0x27, 0x15, 0xac, 0x6c, 0x42, 0x98, 0xdd, 0x75, 0x21, 0xad, 0x3f, 0x01,
        0xfe,
    ];
    const RDV_INSTANCE: [u8; 16] = [
        0x9c, 0xe2, 0xbe, 0xf5, 0x41, 0x17, 0xad, 0x4a, 0xa4, 0xc2, 0x8f, 0xde, 0xdb, 0x46, 0xdc,
        0xc2,
    ];
    // The class GUIDs, also written out (the Linux offers' classes are the Windows ones').
    const HB_CLASS: [u8; 16] = [
        0x39, 0x4f, 0x16, 0x57, 0x15, 0x91, 0x78, 0x4e, 0xab, 0x55, 0x38, 0x2f, 0x3b, 0xd5, 0x42,
        0x2d,
    ];
    const TS_CLASS: [u8; 16] = [
        0x30, 0xe6, 0x27, 0x95, 0xae, 0xd0, 0x7b, 0x49, 0xad, 0xce, 0xe8, 0x0a, 0xb0, 0x17, 0x5c,
        0xaf,
    ];
    const SD_CLASS: [u8; 16] = [
        0x31, 0x60, 0x0b, 0x0e, 0x13, 0x52, 0x34, 0x49, 0x81, 0x8b, 0x38, 0xd9, 0x0c, 0xed, 0x39,
        0xdb,
    ];
    const KVP_CLASS: [u8; 16] = [
        0xe7, 0xf4, 0xa0, 0xa9, 0x45, 0x5a, 0x96, 0x4d, 0xb8, 0x27, 0x8a, 0x84, 0x1e, 0x8c, 0x03,
        0xe6,
    ];

    fn by_profile() -> VmConfig {
        VmConfig {
            offer_profile: crate::vm::OfferProfile::WindowsShaped,
            ..VmConfig::default()
        }
    }

    fn by_dialect() -> VmConfig {
        VmConfig {
            dialect: GuestDialect::Windows,
            ..VmConfig::default()
        }
    }

    fn contact_at(version: u32) -> Vec<u8> {
        InitiateContact {
            version,
            target_vcpu: 0,
            ..InitiateContact::default()
        }
        .to_message()
    }

    fn posted(hv: &Fake) -> Vec<HvMessage> {
        hv.posts
            .lock()
            .unwrap()
            .iter()
            .map(|p| HvMessage::from_bytes(&p.2).unwrap())
            .collect()
    }

    /// The OFFER messages (the payloads) the monitor posts to a guest that connects at 5.3 and asks for the offers.
    fn offers_for(config: &VmConfig) -> Vec<Vec<u8>> {
        let hv = Fake::new(1);
        let (mut m, _) = monitor(1);
        m.configure_services(config);
        offers_through(&mut m, &hv)
    }

    fn offers_through(m: &mut Monitor, hv: &Fake) -> Vec<Vec<u8>> {
        guest_posts(m, hv, 0, &contact_at(V5_3));
        guest_posts(m, hv, 0, &message::request_offers());
        let messages = posted(hv);
        let last = messages.last().unwrap();
        assert_eq!(
            message::message_kind(&last.payload),
            Some(kind::ALL_OFFERS_DELIVERED)
        );
        messages
            .into_iter()
            .filter(|msg| message::message_kind(&msg.payload) == Some(kind::OFFER))
            .map(|msg| msg.payload)
            .collect()
    }

    /// An OFFER laid out from the field offsets alone (`docs/vmbus-observed.md`): no monitor, a dedicated interrupt and
    /// connection id `0x10 + relid`.
    fn golden_offer(class: [u8; 16], instance: [u8; 16], relid: u32) -> Vec<u8> {
        let mut wire = vec![0u8; 0xc4];
        wire[0] = 1;
        wire[0x08..0x18].copy_from_slice(&class);
        wire[0x18..0x28].copy_from_slice(&instance);
        wire[0xb8..0xbc].copy_from_slice(&relid.to_le_bytes());
        wire[0xbc] = 0xff;
        wire[0xbe] = 1;
        wire[0xc0..0xc4].copy_from_slice(&(0x10 + relid).to_le_bytes());
        wire
    }

    fn relids_of(offers: &[Vec<u8>]) -> Vec<u32> {
        offers
            .iter()
            .map(|o| u32::from_le_bytes(o[0xb8..0xbc].try_into().unwrap()))
            .collect()
    }

    fn instances_of(offers: &[Vec<u8>]) -> Vec<[u8; 16]> {
        offers
            .iter()
            .map(|o| o[0x18..0x28].try_into().unwrap())
            .collect()
    }

    #[test]
    fn a_windows_monitor_refuses_6_0_and_then_accepts_5_3_while_a_linux_monitor_accepts_6_0() {
        for config in [by_profile(), by_dialect()] {
            let hv = Fake::new(1);
            let (mut m, _) = monitor(1);
            m.configure_services(&config);
            assert_eq!(m.host.version_ceiling(), Some((5, 3)));
            guest_posts(&mut m, &hv, 0, &contact_at(V6_0));
            let first = posted(&hv);
            assert_eq!(first.len(), 1);
            assert_eq!(
                message::message_kind(&first[0].payload),
                Some(VERSION_RESPONSE)
            );
            assert_eq!(first[0].payload[8], 0, "6.0 is refused");
            assert_eq!(m.host.version(), None);
            guest_posts(&mut m, &hv, 0, &contact_at(V5_3));
            let second = posted(&hv);
            assert_eq!(second.len(), 2);
            assert_eq!(second[1].payload[8], 1, "5.3 is accepted");
            assert_eq!(m.host.version(), Some(V5_3));
        }
        {
            let hv = Fake::new(1);
            let (mut m, _) = monitor(1);
            m.configure_services(&VmConfig::default());
            assert_eq!(m.host.version_ceiling(), None);
            guest_posts(&mut m, &hv, 0, &contact_at(V6_0));
            assert_eq!(posted(&hv)[0].payload[8], 1);
            assert_eq!(m.host.version(), Some(V6_0));
        }
    }

    #[test]
    fn the_four_windows_offers_carry_the_guests_instance_guids_and_the_real_classes() {
        let expected = [
            golden_offer(HB_CLASS, HB_WIN, 1),
            golden_offer(TS_CLASS, TS_WIN, 2),
            golden_offer(SD_CLASS, SD_WIN, 3),
            golden_offer(KVP_CLASS, KVP_WIN, 4),
        ];
        let by_profile = offers_for(&by_profile());
        assert_eq!(by_profile, expected);
        assert_eq!(by_profile, offers_for(&by_dialect()));
        assert_eq!(instances_of(&by_profile), [HB_WIN, TS_WIN, SD_WIN, KVP_WIN]);
    }

    #[test]
    fn the_rdv_offer_appears_only_when_asked_and_only_in_the_windows_dialect() {
        assert_eq!(relids_of(&offers_for(&by_dialect())), [1, 2, 3, 4]);
        let on = VmConfig {
            offer_rdv: true,
            ..by_dialect()
        };
        let offers = offers_for(&on);
        assert_eq!(relids_of(&offers), [1, 2, 3, 4, 5]);
        let rdv = &offers[4];
        assert_eq!(rdv[0x08..0x18], RDV_CLASS);
        assert_eq!(rdv[0x18..0x28], RDV_INSTANCE);
        assert_eq!(rdv[0x38..0x3a], [0x10, 0x00], "pipe mode alone");
        assert_eq!(rdv[0x3c..0x4c], RDV_INSTANCE);
        // The profile field alone gives the same five; the Linux dialect ignores the switch.
        let by_field = VmConfig {
            offer_rdv: true,
            ..by_profile()
        };
        assert_eq!(offers_for(&by_field), offers);
        let linux = VmConfig {
            offer_rdv: true,
            ..VmConfig::default()
        };
        assert_eq!(relids_of(&offers_for(&linux)), [1, 2]);
        // Every component disabled: the RDV offer stands alone.
        let alone = VmConfig {
            disabled_services: vec![
                IcKind::Heartbeat,
                IcKind::TimeSync,
                IcKind::Shutdown,
                IcKind::Kvp,
            ],
            ..on
        };
        assert_eq!(relids_of(&offers_for(&alone)), [5]);
    }

    #[test]
    fn disabled_services_win_over_the_windows_defaults_and_the_switches() {
        let config = VmConfig {
            shutdown: true,
            kvp: true,
            disabled_services: vec![IcKind::Shutdown, IcKind::TimeSync],
            ..by_dialect()
        };
        let offers = offers_for(&config);
        assert_eq!(relids_of(&offers), [1, 4]);
        assert_eq!(instances_of(&offers), [HB_WIN, KVP_WIN]);
        let (mut m, _) = monitor(1);
        m.configure_services(&config);
        assert_eq!(
            m.services.iter().map(|(k, _)| *k).collect::<Vec<_>>(),
            [IcKind::Heartbeat, IcKind::Kvp]
        );
    }

    #[test]
    fn the_linux_offers_are_the_golden_bytes_and_match_a_monitor_never_configured() {
        let default = [
            golden_offer(HB_CLASS, [0x11; 16], 1),
            golden_offer(TS_CLASS, [0x22; 16], 2),
        ];
        assert_eq!(offers_for(&VmConfig::default()), default);
        // The offers of a monitor that `configure_services` never touched are the same bytes.
        let hv = Fake::new(1);
        let (mut untouched, _) = monitor(1);
        assert_eq!(offers_through(&mut untouched, &hv), default);
        let all = VmConfig {
            shutdown: true,
            kvp: true,
            ..VmConfig::default()
        };
        assert_eq!(
            offers_for(&all),
            [
                default[0].clone(),
                default[1].clone(),
                golden_offer(SD_CLASS, [0x33; 16], 3),
                golden_offer(KVP_CLASS, [0x44; 16], 4),
            ]
        );
        // The Linux wire has the monitor-less dedicated-interrupt shape and a clear flags field.
        assert_eq!(default[0][0xbc], 0xff);
        assert_eq!(default[0][0xc0..0xc4], 0x11u32.to_le_bytes());
        assert_eq!(default[0][0x38..0x3a], [0, 0]);
    }

    /// The guest writes an IC message to its send ring.
    fn guest_writes(m: &mut Monitor, send: &Ring, msg_type: u16, payload: &[u8]) {
        let mut header = IcHeader::request(msg_type, u16::try_from(payload.len()).unwrap(), 1);
        header.flags = 5;
        let message = ic::write_packet(&header, payload).unwrap();
        assert!(send.write(&mut Mem(&mut m.memory), &pipe_packet(&message)));
    }

    /// The IC messages the host has written to the guest's receive ring since the last call.
    fn host_wrote(m: &mut Monitor, recv: &Ring) -> Vec<(IcHeader, Vec<u8>)> {
        recv.read(&mut Mem(&mut m.memory))
            .iter()
            .map(|packet| {
                // 16 bytes of ring descriptor, then the 8-byte pipe header.
                let body = &packet[24..];
                let header = IcHeader::parse_prefix(body).unwrap();
                let end = ic::HEADER_SIZE + usize::from(header.payload_size);
                (header, body[ic::HEADER_SIZE..end].to_vec())
            })
            .collect()
    }

    /// A Windows guest connecting through the real monitor: negotiate the VMBus version, request and take the offers, open
    /// the heartbeat channel, negotiate the IC framework and message versions and answer one heartbeat.
    #[test]
    fn a_scripted_windows_guest_negotiates_and_exchanges_a_heartbeat_through_the_monitor() {
        let hv = Fake::new(1);
        let (mut m, clock) = monitor(1);
        m.configure_services(&by_dialect());
        // The single-stage exchange this test pins is what a channel does when the engine is off; the Windows dialect turns
        // the engine on (`engine_wiring` below), so it is switched off here.
        m.engine = None;
        // VMBus: 6.0 is refused, 5.3 accepted, four offers and the end marker.
        guest_posts(&mut m, &hv, 0, &contact_at(V6_0));
        guest_posts(&mut m, &hv, 0, &contact_at(V5_3));
        guest_posts(&mut m, &hv, 0, &message::request_offers());
        let kinds: Vec<u32> = posted(&hv)
            .iter()
            .map(|msg| message::message_kind(&msg.payload).unwrap())
            .collect();
        assert_eq!(
            kinds,
            [
                VERSION_RESPONSE,
                VERSION_RESPONSE,
                kind::OFFER,
                kind::OFFER,
                kind::OFFER,
                kind::OFFER,
                kind::ALL_OFFERS_DELIVERED
            ]
        );
        // The guest takes the heartbeat offer (relid 1): a ring GPADL of 8 pages, then OPEN.
        let pfns: Vec<u64> = (0x20..0x28).collect();
        for payload in message::gpadl_messages(1, 0xe1, &pfns).unwrap() {
            guest_posts(&mut m, &hv, 0, &payload);
        }
        guest_posts(&mut m, &hv, 0, &open(1, 0xe1, 0));
        assert_eq!(m.channels.len(), 1);
        assert_eq!(m.channels[0].profile(), IcProfile::WindowsShaped);
        let (send, recv) = m.host.rings(1).unwrap();

        // Nothing is written before the negotiation delay; then the host sends a 0.0 negotiation header and signals.
        m.service(&hv, WakeReason::Timer);
        assert!(host_wrote(&mut m, &recv).is_empty());
        clock.advance(Duration::from_millis(400));
        m.service(&hv, WakeReason::Timer);
        assert_eq!(*hv.signals.lock().unwrap(), [(0, 2, 1)]);
        let mut wrote = host_wrote(&mut m, &recv);
        assert_eq!(wrote.len(), 1);
        let (header, payload) = wrote.remove(0);
        assert_eq!(header.msg_type, ic::NEGOTIATE_TYPE);
        assert_eq!(
            (header.frame, header.message),
            (IcVersion::new(0, 0), IcVersion::new(0, 0)),
            "the Windows guest drops a negotiation whose header versions are not 0.0"
        );
        let (frames, messages) = ic::negotiate::parse(&payload).unwrap();
        assert_eq!(frames, [IcVersion::new(1, 0), IcVersion::new(3, 0)]);
        // The host's own heartbeat list: 3.0 and 3.1 (`ic-host-side-ghidra-2026-12-20.md` section 3).
        assert_eq!(messages, [IcVersion::new(3, 0), IcVersion::new(3, 1)]);

        // The guest picks the highest of each and replies.
        let frame =
            ic::negotiate::pick_highest(&frames, &[IcVersion::new(1, 0), IcVersion::new(3, 0)]);
        let message = ic::negotiate::pick_highest(&messages, &[IcVersion::new(3, 0)]);
        let (frame, message) = (frame.unwrap(), message.unwrap());
        let reply = ic::negotiate::build(&[frame], &[message]).unwrap();
        guest_writes(&mut m, &send, ic::NEGOTIATE_TYPE, &reply);
        m.service(&hv, WakeReason::Timer);
        assert_eq!(m.channels[0].stage, 2);

        // The host's one heartbeat: the negotiated pair, 16 bytes, sequence 1, a state the Windows validator accepts.
        let mut wrote = host_wrote(&mut m, &recv);
        assert_eq!(wrote.len(), 1);
        let (header, payload) = wrote.remove(0);
        assert_eq!(header.msg_type, ic::heartbeat::MESSAGE_TYPE);
        assert_eq!((header.frame, header.message), (frame, message));
        assert_eq!(payload.len(), 16);
        assert!(ic::heartbeat::is_valid_request_for(
            IcProfile::WindowsShaped,
            &payload
        ));
        assert_eq!(
            ic::heartbeat::seq_for(IcProfile::WindowsShaped, &payload),
            Ok(2)
        );
        // The Windows sequence steps by 2 (2, 4, 6), the Linux one by 1.
        assert_eq!(
            ic::heartbeat::next_seq(IcProfile::WindowsShaped, Some(2)),
            4
        );
        assert_eq!(
            ic::heartbeat::next_seq(IcProfile::LinuxObserved, Some(1)),
            2
        );

        // The guest answers with request + 1 in 16 bytes.
        let mut answer = vec![0u8; 16];
        answer[..8].copy_from_slice(&3u64.to_le_bytes());
        answer[8..12].copy_from_slice(&1u32.to_le_bytes());
        guest_writes(&mut m, &send, ic::heartbeat::MESSAGE_TYPE, &answer);
        m.service(&hv, WakeReason::Timer);
        assert_eq!(m.channels[0].stage, 3);
        assert_eq!(m.results.heartbeat_reply, Some(3));
        assert_eq!(*hv.signals.lock().unwrap(), [(0, 2, 1), (0, 2, 1)]);
    }

    #[test]
    fn the_linux_dialect_keeps_every_channel_on_the_linux_codec() {
        let hv = Fake::new(1);
        let (mut m, _) = monitor(1);
        m.configure_services(&VmConfig::default());
        open_heartbeat(&mut m, &hv);
        assert_eq!(m.channels[0].profile(), IcProfile::LinuxObserved);
        // Setting only `offer_profile` changes the offers and the ceiling, not the codec: the dialect does that.
        let (mut by_field, _) = monitor(1);
        by_field.configure_services(&by_profile());
        open_heartbeat(&mut by_field, &Fake::new(1));
        assert_eq!(by_field.channels[0].profile(), IcProfile::LinuxObserved);
    }

    #[test]
    fn the_default_dialect_is_linux_and_every_layer_stays_on_its_linux_profile() {
        assert_eq!(GuestDialect::default(), GuestDialect::Linux);
        let config = VmConfig::default();
        assert_eq!(config.dialect, GuestDialect::Linux);
        assert_eq!(
            config.effective_offer_profile(),
            crate::vm::OfferProfile::LinuxObserved
        );
        assert_eq!(config.ic_profile(), IcProfile::LinuxObserved);
        let d = GuestDialect::Linux;
        assert_eq!(d.offer_profile(), crate::vm::OfferProfile::LinuxObserved);
        assert_eq!(d.ic_profile(), IcProfile::LinuxObserved);
        assert_eq!(
            d.stor_profile(),
            hypervkit_storvsp::StorProfile::LinuxObserved
        );
        assert_eq!(d.net_profile(), NetProfile::LinuxObserved);
        // The existing field keeps working on its own.
        assert_eq!(
            by_profile().effective_offer_profile(),
            crate::vm::OfferProfile::WindowsShaped
        );
        assert_eq!(by_profile().ic_profile(), IcProfile::LinuxObserved);
    }

    #[test]
    fn the_windows_dialect_sets_all_four_profiles() {
        let d = GuestDialect::Windows;
        assert_eq!(d.offer_profile(), crate::vm::OfferProfile::WindowsShaped);
        assert_eq!(d.ic_profile(), IcProfile::WindowsShaped);
        assert_eq!(
            d.stor_profile(),
            hypervkit_storvsp::StorProfile::WindowsShaped
        );
        assert_eq!(d.net_profile(), NetProfile::WindowsShaped);
        let config = by_dialect();
        assert_eq!(
            config.effective_offer_profile(),
            crate::vm::OfferProfile::WindowsShaped
        );
        assert_eq!(config.ic_profile(), IcProfile::WindowsShaped);
        // The dialect wins over a Linux `offer_profile` field left at its default.
        assert_eq!(config.offer_profile, crate::vm::OfferProfile::LinuxObserved);
    }

    /// A 48-byte storage packet offering protocol version `version` (`QUERY_PROTOCOL_VERSION`, operation 9) as an in-band
    /// guest packet.
    fn stor_version_query(version: u16) -> hypervkit_vmbus_protocol::packet::Packet {
        let mut payload = vec![0u8; 48];
        payload[0..4].copy_from_slice(&9u32.to_le_bytes());
        payload[4..8].copy_from_slice(&1u32.to_le_bytes());
        payload[12..14].copy_from_slice(&version.to_le_bytes());
        let mut bytes = vec![0u8; 16 + payload.len()];
        bytes[0..2].copy_from_slice(&6u16.to_le_bytes());
        bytes[2..4].copy_from_slice(&2u16.to_le_bytes());
        bytes[4..6].copy_from_slice(&u16::try_from(2 + payload.len() / 8).unwrap().to_le_bytes());
        bytes[6..8].copy_from_slice(&1u16.to_le_bytes());
        bytes[8..16].copy_from_slice(&1u64.to_le_bytes());
        bytes[16..].copy_from_slice(&payload);
        hypervkit_vmbus_protocol::packet::Packet::from_bytes(0, bytes).unwrap()
    }

    #[test]
    fn the_storage_factory_follows_the_dialect() {
        use hypervkit_storvsc_protocol::STATUS_REVISION_MISMATCH;
        use hypervkit_storvsp::StorVspStats;
        let shared = || Arc::new(Mutex::new(StorVspStats::default()));
        let windows = by_dialect().storvsc_factory(shared()).make();
        let linux = VmConfig::default().storvsc_factory(shared()).make();
        let (mut windows, mut linux) = (windows, linux);
        // A 48-byte first packet with a version the Windows guest would be refused: the Windows responder answers with the
        // revision-mismatch status; the Linux one only knows 64-byte packets and answers nothing.
        let replies = windows.on_packet(&stor_version_query(0x0a00));
        assert_eq!(replies.len(), 1);
        assert_eq!(
            u32::from_le_bytes(replies[0].payload[8..12].try_into().unwrap()),
            STATUS_REVISION_MISMATCH
        );
        assert!(linux.on_packet(&stor_version_query(0x0a00)).is_empty());
    }
}

/// The periodic engine behind the monitor: a scripted Windows guest through the real [`Monitor`] and
/// [`hypervkit_vmbus::Host`] in memory (no partition). The guest side is scripted from the findings, not observed: no
/// Windows guest has run.
mod engine_wiring {
    use super::*;
    use crate::assemble::{GuestClock, GuestDialect};
    use hypervkit_ic::engine::{EngineConfig, GuestState, ShutdownOutcome};
    use hypervkit_ic::pipe_packet;
    use hypervkit_ic::proto::timesync::{self, FixedClock};
    use hypervkit_ic::proto::{self as ic, IcHeader, IcProfile, IcVersion};
    use hypervkit_vmbus_protocol::Ring;
    use hypervkit_vmbus_protocol::message::InitiateContact;
    use std::collections::BTreeMap;

    const HB: u32 = 1;
    const TS: u32 = 2;
    const SD: u32 = 3;
    const KVP: u32 = 4;
    const MS: fn(u64) -> Duration = Duration::from_millis;

    struct Rig {
        m: Monitor,
        hv: Fake,
        clock: Arc<ManualClock>,
        rings: BTreeMap<u32, (Ring, Ring)>,
    }

    /// A Windows-dialect configuration with a one-second heartbeat and three misses to unresponsive.
    fn windows() -> VmConfig {
        VmConfig {
            dialect: GuestDialect::Windows,
            ic_engine_config: EngineConfig {
                heartbeat_interval_ms: 1_000,
                heartbeat_miss_limit: 3,
                ..EngineConfig::default()
            },
            ..VmConfig::default()
        }
    }

    /// The guest connects at VMBus 5.3, takes the offers and opens the channels `relids`, each with an 8-page ring GPADL.
    fn rig(config: &VmConfig, relids: &[u32]) -> Rig {
        let hv = Fake::new(1);
        let (mut m, clock) = monitor(1);
        m.configure_services(config);
        let contact = InitiateContact {
            version: 5 << 16 | 3,
            target_vcpu: 0,
            ..InitiateContact::default()
        };
        guest_posts(&mut m, &hv, 0, &contact.to_message());
        guest_posts(&mut m, &hv, 0, &message::request_offers());
        let mut rings = BTreeMap::new();
        for &relid in relids {
            let first = 0x20 + 0x10 * u64::from(relid);
            let pfns: Vec<u64> = (first..first + 8).collect();
            for payload in message::gpadl_messages(relid, 0xe0 + relid, &pfns).unwrap() {
                guest_posts(&mut m, &hv, 0, &payload);
            }
            guest_posts(&mut m, &hv, 0, &open(relid, 0xe0 + relid, 0));
            rings.insert(relid, m.host.rings(relid).unwrap());
        }
        Rig {
            m,
            hv,
            clock,
            rings,
        }
    }

    impl Rig {
        fn service(&mut self) {
            self.m.service(&self.hv, WakeReason::Timer);
        }

        fn advance(&mut self, ms: u64) {
            self.clock.advance(MS(ms));
            self.service();
        }

        /// The IC messages the host wrote to the guest's receive ring of `relid` since the last call.
        fn host_wrote(&mut self, relid: u32) -> Vec<(IcHeader, Vec<u8>)> {
            let recv = self.rings[&relid].1.clone();
            recv.read(&mut Mem(&mut self.m.memory))
                .iter()
                .map(|packet| {
                    let body = &packet[24..];
                    let header = IcHeader::parse_prefix(body).unwrap();
                    let end = ic::HEADER_SIZE + usize::from(header.payload_size);
                    (header, body[ic::HEADER_SIZE..end].to_vec())
                })
                .collect()
        }

        /// The guest writes raw bytes behind a pipe header; false when its ring is full.
        fn guest_writes_raw(&mut self, relid: u32, bytes: &[u8]) -> bool {
            let send = self.rings[&relid].0.clone();
            send.write(&mut Mem(&mut self.m.memory), &pipe_packet(bytes))
        }

        /// The guest answers `request` with `payload` and `status`.
        fn answer(&mut self, relid: u32, request: &IcHeader, payload: &[u8], status: u32) {
            let header = request.reply(u16::try_from(payload.len()).unwrap(), status);
            let bytes = ic::write_packet(&header, payload).unwrap();
            assert!(self.guest_writes_raw(relid, &bytes));
        }

        /// A heartbeat reply: the request's payload with the sequence plus one.
        fn answer_heartbeat(&mut self, request: &(IcHeader, Vec<u8>)) {
            let seq = u64::from_le_bytes(request.1[..8].try_into().unwrap());
            let mut payload = request.1.clone();
            payload[..8].copy_from_slice(&(seq + 1).to_le_bytes());
            self.answer(HB, &request.0, &payload, 0);
        }

        /// Runs the negotiation of `relid`: the host's request, the guest's reply choosing the highest versions of the lists,
        /// one servicing pass. Returns the chosen pair. The clock moves past the negotiation delay first.
        fn negotiate(&mut self, relid: u32) -> (IcVersion, IcVersion) {
            self.advance(400);
            let wrote = self.host_wrote(relid);
            let (request, payload) = wrote
                .iter()
                .find(|(h, _)| h.msg_type == ic::NEGOTIATE_TYPE)
                .expect("a negotiation request")
                .clone();
            let (frames, messages) = ic::negotiate::parse(&payload).unwrap();
            let frame = ic::negotiate::pick_highest(&frames, &frames).unwrap();
            let message = ic::negotiate::pick_highest(&messages, &messages).unwrap();
            let reply = ic::negotiate::build(&[frame], &[message]).unwrap();
            self.answer(relid, &request, &reply, 0);
            self.service();
            (frame, message)
        }

        fn engine(&self) -> crate::vm::EngineReport {
            self.m
                .report(Ending::Deadline, Duration::ZERO)
                .engine
                .expect("the engine ran")
        }
    }

    fn seq_of(request: &(IcHeader, Vec<u8>)) -> u64 {
        u64::from_le_bytes(request.1[..8].try_into().unwrap())
    }

    #[test]
    fn the_engine_is_off_by_default_and_on_for_the_windows_dialect_or_the_field() {
        assert!(!VmConfig::default().ic_engine);
        assert!(!VmConfig::default().ic_engine_enabled());
        assert!(windows().ic_engine_enabled());
        let field = VmConfig {
            ic_engine: true,
            ..VmConfig::default()
        };
        assert!(field.ic_engine_enabled());
        assert_eq!(field.dialect, GuestDialect::Linux);
        assert!(VmConfig::default().guest_clock.is_none());
        for (config, on) in [
            (VmConfig::default(), false),
            (windows(), true),
            (field, true),
        ] {
            let (mut m, _) = monitor(1);
            m.configure_services(&config);
            assert_eq!(m.engine.is_some(), on);
        }
    }

    #[test]
    fn a_negotiated_heartbeat_channel_gets_a_request_each_interval_with_the_sequence_stepping_by_two()
     {
        let mut r = rig(&windows(), &[HB]);
        let (frame, message) = r.negotiate(HB);
        assert_eq!(
            r.m.channels[0].stage, 3,
            "negotiated and idle: the engine sends from here"
        );
        let mut seqs = Vec::new();
        for _ in 0..4 {
            let mut wrote = r.host_wrote(HB);
            assert_eq!(wrote.len(), 1);
            let request = wrote.remove(0);
            assert_eq!(request.0.msg_type, ic::heartbeat::MESSAGE_TYPE);
            assert_eq!((request.0.frame, request.0.message), (frame, message));
            assert!(ic::heartbeat::is_valid_request_for(
                IcProfile::WindowsShaped,
                &request.1
            ));
            assert_eq!(request.1.len(), 16);
            seqs.push(seq_of(&request));
            r.answer_heartbeat(&request);
            r.service();
            // Nothing more until the interval has passed.
            assert!(r.host_wrote(HB).is_empty());
            r.advance(1_000);
        }
        assert_eq!(seqs, [2, 4, 6, 8]);
        let engine = r.engine();
        assert_eq!(engine.guest_state, Some(GuestState::Responsive));
        assert_eq!(engine.stats.heartbeat_misses, 0);
        assert!(r.hv.signals.lock().unwrap().iter().all(|s| *s == (0, 2, 1)));
    }

    #[test]
    fn the_engines_deadline_makes_the_monitor_wake_for_the_next_heartbeat() {
        let config = VmConfig {
            ic_engine_config: EngineConfig {
                heartbeat_interval_ms: 10,
                ..windows().ic_engine_config
            },
            ..windows()
        };
        let mut r = rig(&config, &[HB]);
        r.negotiate(HB);
        let sent = r.m.clock.now();
        assert_eq!(
            r.m.engine.as_ref().unwrap().next_deadline(),
            Some(sent + MS(10))
        );
        // The 10 ms deadline is earlier than the 50 ms reply poll, so it is what the monitor waits for.
        assert_eq!(r.m.next_due(), Some((sent + MS(10), WakeReason::Timer)));
        assert!(!r.m.wake_if_due(&r.hv));
        r.clock.advance(MS(10));
        assert!(r.m.wake_if_due(&r.hv));
        assert_eq!(
            r.host_wrote(HB).len(),
            2,
            "the first request and the one the wake sent"
        );
    }

    #[test]
    fn silence_for_the_miss_limit_is_unresponsive_and_the_next_reply_is_recovered() {
        let mut r = rig(&windows(), &[HB]);
        r.negotiate(HB);
        let first = r.host_wrote(HB).remove(0);
        r.answer_heartbeat(&first);
        r.service();
        assert_eq!(r.engine().guest_state, Some(GuestState::Responsive));
        // Three requests with no reply (limit 3): the third miss is declared when the fourth request comes due.
        let mut last = None;
        for _ in 0..4 {
            r.advance(1_000);
            last = r.host_wrote(HB).pop();
        }
        let engine = r.engine();
        assert_eq!(engine.guest_state, Some(GuestState::Unresponsive));
        assert_eq!(engine.stats.heartbeat_misses, 3);
        assert!(
            engine
                .log
                .iter()
                .any(|l| l.starts_with("guest Unresponsive"))
        );
        assert!(!engine.log.iter().any(|l| l.starts_with("guest Recovered")));
        // A valid reply to the newest request: recovered.
        r.answer_heartbeat(&last.unwrap());
        r.service();
        let engine = r.engine();
        assert_eq!(engine.guest_state, Some(GuestState::Responsive));
        assert!(engine.log.iter().any(|l| l.starts_with("guest Recovered")));
        assert!(
            r.m.report(Ending::Deadline, Duration::ZERO)
                .diagnostics()
                .contains("ic engine: guest Some(Responsive)")
        );
    }

    #[test]
    fn a_time_sample_is_sent_only_when_a_guest_clock_is_configured() {
        // No clock: the channel negotiates, nothing is ever sent, and the report says why.
        let mut none = rig(&windows(), &[TS]);
        none.negotiate(TS);
        none.advance(60_000);
        assert!(none.host_wrote(TS).is_empty());
        assert!(
            none.m
                .vmbus_log
                .lines
                .iter()
                .any(|l| l.contains("no guest clock configured"))
        );
        // With one: a 24-byte sample from that clock, flags "sample" (no clock step), then one per interval.
        let clock = FixedClock {
            host_utc: timesync::UNIX_EPOCH_AS_TICKS + 5,
            reference_time: 1_000,
        };
        let config = VmConfig {
            guest_clock: Some(GuestClock::new(clock)),
            ..windows()
        };
        let mut r = rig(&config, &[TS]);
        let (frame, message) = r.negotiate(TS);
        let mut wrote = r.host_wrote(TS);
        assert_eq!(wrote.len(), 1);
        let (header, payload) = wrote.remove(0);
        assert_eq!(header.msg_type, timesync::MESSAGE_TYPE);
        assert_eq!((header.frame, header.message), (frame, message));
        let sample =
            timesync::TimeSample::from_payload_for(IcProfile::WindowsShaped, &payload).unwrap();
        assert_eq!(sample.parent_time, clock.host_utc);
        assert_eq!(sample.reference_time, 1_000);
        assert_eq!(
            sample.flags,
            timesync::FLAG_SAMPLE,
            "the guest is not told to step its clock"
        );
        // The clock stands still, so the next sample is skipped and counted, not resent.
        r.answer(TS, &header, &payload, 0);
        r.advance(30_000);
        assert!(r.host_wrote(TS).is_empty());
        assert_eq!(r.engine().stats.timesync_skipped, 1);
    }

    /// A reply to an enumerate request: the item at `index`, or "no more items".
    fn enumerate_answer(
        r: &mut Rig,
        request: &(IcHeader, Vec<u8>),
        item: Option<(u32, &str, &str)>,
    ) {
        match item {
            Some((index, key, value)) => {
                let payload = ic::kvp::build_enumerate_reply(
                    index,
                    ic::kvp::TYPE_STRING,
                    &ic::kvp::utf16z(key),
                    &ic::kvp::utf16z(value),
                )
                .unwrap();
                r.answer(KVP, &request.0, &payload, ic::kvp::STATUS_OK);
            }
            None => r.answer(
                KVP,
                &request.0,
                &vec![0; ic::kvp::PAYLOAD_SIZE],
                ic::kvp::STATUS_NO_MORE_ITEMS,
            ),
        }
        r.service();
    }

    #[test]
    fn a_kvp_harvest_reads_all_four_pools_from_scripted_replies_into_the_report() {
        let mut r = rig(&windows(), &[KVP]);
        r.negotiate(KVP);
        // Pool 0: one item, then the end; pools 1 to 3 are empty.
        let mut asked = Vec::new();
        for step in 0..5 {
            let mut wrote = r.host_wrote(KVP);
            assert_eq!(wrote.len(), 1, "step {step}");
            let request = wrote.remove(0);
            assert_eq!(request.0.msg_type, ic::kvp::MESSAGE_TYPE);
            let (_, pool) = ic::kvp::read_request_header(&request.1).unwrap();
            let index = u32::from_le_bytes(request.1[4..8].try_into().unwrap());
            asked.push((pool, index));
            let item = (step == 0).then_some((0, "Name", "guest-1"));
            enumerate_answer(&mut r, &request, item);
        }
        assert_eq!(asked, [(0, 0), (0, 1), (1, 0), (2, 0), (3, 0)]);
        let engine = r.engine();
        assert_eq!(engine.harvests.len(), 4);
        assert_eq!(engine.harvests[0].pool, 0);
        assert_eq!(engine.harvests[0].items.len(), 1);
        assert_eq!(engine.harvests[0].items[0].key, ic::kvp::utf16z("Name"));
        assert_eq!(
            engine.harvests[0].items[0].value,
            ic::kvp::utf16z("guest-1")
        );
        assert!(!engine.harvests[0].truncated);
        assert!(engine.harvests[1..].iter().all(|h| h.items.is_empty()));
        assert_eq!(engine.stats.bad_replies, 0);
    }

    #[test]
    fn a_shutdown_request_reaches_the_guest_once_and_its_outcome_is_in_the_report() {
        for (status, expected, reply) in [
            (0, ShutdownOutcome::Accepted, Some(0)),
            (
                0x8000_4005,
                ShutdownOutcome::Refused(0x8000_4005),
                Some(0x8000_4005),
            ),
        ] {
            let mut r = rig(&windows(), &[SD]);
            r.negotiate(SD);
            assert!(
                r.host_wrote(SD).is_empty(),
                "no request before the host asks"
            );
            r.m.shutdown_flag.store(true, Ordering::Release);
            r.service();
            let mut wrote = r.host_wrote(SD);
            assert_eq!(wrote.len(), 1);
            let request = wrote.remove(0);
            assert_eq!(request.0.msg_type, ic::shutdown::MESSAGE_TYPE);
            r.answer(SD, &request.0, &request.1, status);
            r.service();
            r.advance(5_000);
            assert!(r.host_wrote(SD).is_empty(), "one request only");
            assert_eq!(r.engine().shutdown, Some(expected));
            assert_eq!(r.m.results.shutdown_reply, reply);
            assert_eq!(r.m.watching_for_power_off(), status == 0);
        }
        // Never answered: a timeout, and no accepted reply.
        let mut r = rig(&windows(), &[SD]);
        r.negotiate(SD);
        r.m.shutdown_flag.store(true, Ordering::Release);
        r.service();
        assert_eq!(r.host_wrote(SD).len(), 1);
        r.advance(60_000);
        assert_eq!(r.engine().shutdown, Some(ShutdownOutcome::Timeout));
        assert_eq!(r.m.results.shutdown_reply, None);
    }

    #[test]
    fn a_timed_shutdown_waits_for_its_time_and_for_the_negotiation() {
        let config = VmConfig {
            shutdown_after: Some(MS(1_000)),
            ..windows()
        };
        let mut r = rig(&config, &[SD]);
        r.negotiate(SD);
        assert!(r.host_wrote(SD).is_empty());
        r.advance(500);
        assert!(r.host_wrote(SD).is_empty());
        r.advance(500);
        assert_eq!(r.host_wrote(SD).len(), 1);
    }

    #[test]
    fn a_flood_of_garbage_never_panics_and_raises_the_counters() {
        let mut r = rig(&windows(), &[HB, TS, KVP]);
        r.negotiate(HB);
        r.negotiate(KVP);
        r.negotiate(TS);
        let hb_request = r.host_wrote(HB).remove(0);
        let mut seed = 0x2545_f491_4f6c_dd1d_u64;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        for round in 0..300u32 {
            for relid in [HB, TS, KVP] {
                let len = usize::try_from(next() % 300).unwrap();
                let garbage: Vec<u8> = (0..len)
                    .map(|_| u8::try_from(next() & 0xff).unwrap())
                    .collect();
                r.guest_writes_raw(relid, &garbage);
            }
            // Well-formed packets that match nothing: a reply with an invented transaction id, and a request.
            let mut invented = hb_request.0.reply(16, 0);
            invented.transaction_id = 200;
            r.guest_writes_raw(HB, &ic::write_packet(&invented, &[0; 16]).unwrap());
            let mut request = hb_request.0;
            request.flags = ic::REQUEST_FLAGS;
            r.guest_writes_raw(HB, &ic::write_packet(&request, &[0; 16]).unwrap());
            if round % 2 == 0 {
                r.advance(1);
            } else {
                r.service();
            }
        }
        let stats = r.engine().stats;
        assert!(stats.bad_packets > 0, "{stats:?}");
        assert!(
            stats.not_negotiated > 0,
            "the time-sync channel has no clock: {stats:?}"
        );
        assert!(stats.unexpected_replies > 0, "{stats:?}");
        assert!(stats.unexpected_requests > 0, "{stats:?}");
        // The run goes on: the report renders and the channels still answer.
        assert!(
            r.m.report(Ending::Deadline, Duration::ZERO)
                .diagnostics()
                .contains("bad packets")
        );
    }

    #[test]
    fn events_that_do_not_fit_the_engines_queue_are_counted_in_the_report() {
        let config = VmConfig {
            ic_engine_config: EngineConfig {
                max_events: 1,
                ..windows().ic_engine_config
            },
            ..windows()
        };
        // Both channels negotiate in one pass, so the heartbeat request and the first harvest request come due in one tick
        // and only one fits the queue.
        let mut both = rig(&config, &[HB, KVP]);
        both.advance(400);
        for relid in [HB, KVP] {
            let wrote = both.host_wrote(relid);
            let (request, payload) = wrote[0].clone();
            let (frames, messages) = ic::negotiate::parse(&payload).unwrap();
            let reply =
                ic::negotiate::build(&frames[frames.len() - 1..], &messages[messages.len() - 1..])
                    .unwrap();
            both.answer(relid, &request, &reply, 0);
        }
        both.service();
        let engine = both.engine();
        assert_eq!(engine.stats.events_dropped, 1);
        assert!(
            both.m
                .report(Ending::Deadline, Duration::ZERO)
                .diagnostics()
                .contains("events dropped 1,")
        );
    }

    #[test]
    fn the_engine_line_is_printed_only_when_the_engine_ran() {
        let (mut linux, _) = monitor(1);
        linux.configure_services(&VmConfig::default());
        let report = linux.report(Ending::Deadline, Duration::ZERO);
        assert!(report.engine.is_none());
        assert!(!report.diagnostics().contains("ic engine"));
        let (mut windows_m, _) = monitor(1);
        windows_m.configure_services(&windows());
        let report = windows_m.report(Ending::Deadline, Duration::ZERO);
        assert_eq!(
            report.engine.as_ref().unwrap().stats,
            hypervkit_ic::engine::EngineStats::default()
        );
        assert!(
            report
                .diagnostics()
                .contains("ic engine: guest None; events dropped 0")
        );
    }

    /// The raw ring packets the host writes to a Linux guest's heartbeat channel (negotiation, then the one request).
    fn linux_wire(config: &VmConfig) -> Vec<Vec<u8>> {
        let hv = Fake::new(1);
        let (mut m, clock) = monitor(1);
        m.configure_services(config);
        open_heartbeat(&mut m, &hv);
        assert!(m.engine.is_none());
        assert!(!m.channels[0].is_engine());
        let (send, recv) = m.host.rings(1).unwrap();
        let mut wire = Vec::new();
        clock.advance(MS(400));
        m.service(&hv, WakeReason::Timer);
        wire.extend(recv.read(&mut Mem(&mut m.memory)));
        let reply = ic::negotiate::build(&[IcVersion::new(3, 0)], &[IcVersion::new(3, 0)]).unwrap();
        let mut header =
            IcHeader::request(ic::NEGOTIATE_TYPE, u16::try_from(reply.len()).unwrap(), 1);
        header.flags = 5;
        let packet = ic::write_packet(&header, &reply).unwrap();
        assert!(send.write(&mut Mem(&mut m.memory), &pipe_packet(&packet)));
        m.service(&hv, WakeReason::Timer);
        clock.advance(MS(60_000));
        m.service(&hv, WakeReason::Timer);
        wire.extend(recv.read(&mut Mem(&mut m.memory)));
        wire
    }

    #[test]
    fn with_the_engine_off_the_bytes_on_the_ring_are_the_golden_bytes_whatever_the_engine_fields_say()
     {
        let plain = linux_wire(&VmConfig::default());
        let tuned = linux_wire(&VmConfig {
            ic_engine: false,
            ic_engine_config: EngineConfig {
                heartbeat_interval_ms: 1,
                max_events: 1,
                ..EngineConfig::default()
            },
            guest_clock: Some(GuestClock::new(FixedClock::default())),
            ..VmConfig::default()
        });
        assert_eq!(plain, tuned);
        assert_eq!(
            plain.len(),
            2,
            "the negotiation and the one heartbeat, nothing periodic"
        );
        // The heartbeat after its descriptor and pipe header: IC header (frame 3.0, type 1, message 3.0, 40 bytes, status 0,
        // transaction 1, flags 3) and the 40-byte payload with sequence 1.
        let body = &plain[1][24..];
        let mut golden = vec![3, 0, 0, 0, 1, 0, 3, 0, 0, 0, 40, 0, 0, 0, 0, 0, 1, 3, 0, 0];
        golden.extend_from_slice(&1u64.to_le_bytes());
        golden.extend_from_slice(&[0; 32]);
        assert_eq!(&body[..golden.len()], &golden[..]);
    }

    /// The opt-in host-shaped session, driven through the monitor's own channel discovery, servicing pass and engine, with a
    /// scripted guest and a manual clock. From decompile of the host binaries (`docs/ic-host-side-ghidra-2026-12-20.md`); no
    /// Windows guest has run.
    mod host_shaped {
        use super::*;
        use hypervkit_ic::proto::timesync::ClockSource;
        use std::sync::atomic::AtomicU64;

        /// A guest clock the test sets: host UTC moves only when the test says so.
        #[derive(Clone)]
        struct Stepped(Arc<AtomicU64>);

        impl ClockSource for Stepped {
            fn host_utc(&self) -> u64 {
                self.0.load(Ordering::Acquire)
            }
            fn reference_time(&self) -> u64 {
                self.0.load(Ordering::Acquire) / 2
            }
        }

        fn shaped(clock: Option<&Arc<AtomicU64>>) -> VmConfig {
            VmConfig {
                dialect: GuestDialect::Windows,
                guest_clock: clock.map(|c| GuestClock::new(Stepped(Arc::clone(c)))),
                ..VmConfig::default()
            }
            .with_ic_host_shaped(true)
        }

        /// The guest's negotiation reply to the request waiting in `relid`'s ring, now (no clock movement): it picks the
        /// highest frame version and the highest, or with `lowest` the lowest, message version, one of each.
        fn negotiate_now(r: &mut Rig, relid: u32, lowest: bool) -> (IcVersion, IcVersion) {
            let wrote = r.host_wrote(relid);
            assert_eq!(wrote.len(), 1, "one negotiation request on {relid}");
            answer_negotiation(r, relid, &wrote[0], lowest)
        }

        fn answer_negotiation(
            r: &mut Rig,
            relid: u32,
            wrote: &(IcHeader, Vec<u8>),
            lowest: bool,
        ) -> (IcVersion, IcVersion) {
            let (request, payload) = wrote.clone();
            assert_eq!(request.msg_type, ic::NEGOTIATE_TYPE);
            let (frames, messages) = ic::negotiate::parse(&payload).unwrap();
            let frame = ic::negotiate::pick_highest(&frames, &frames).unwrap();
            let message = if lowest {
                *messages.iter().min().unwrap()
            } else {
                ic::negotiate::pick_highest(&messages, &messages).unwrap()
            };
            let reply = ic::negotiate::build(&[frame], &[message]).unwrap();
            r.answer(relid, &request, &reply, 0);
            r.service();
            (frame, message)
        }

        #[test]
        fn a_host_shaped_channel_negotiates_at_once_and_again_every_sixty_seconds_until_answered() {
            let mut r = rig(&shaped(None), &[SD]);
            r.service();
            let first = r.host_wrote(SD);
            assert_eq!(first.len(), 1, "the request goes out with no 300 ms wait");
            assert_eq!(first[0].0.msg_type, ic::NEGOTIATE_TYPE);
            assert_eq!(r.m.channels[0].stage, 1);
            // The channel names the retry as its next due time, which the monitor wakes for.
            let now = r.m.clock.now();
            assert_eq!(r.m.channels[0].negotiation_due(), Some(now + MS(60_000)));
            assert!(r.m.next_due().is_some_and(|(at, _)| at <= now + MS(60_000)));
            r.advance(59_999);
            assert!(r.host_wrote(SD).is_empty(), "not before 60 s");
            r.advance(1);
            let again = r.host_wrote(SD);
            assert_eq!(again.len(), 1, "the retry at 60 s");
            assert_eq!(again[0].0.msg_type, ic::NEGOTIATE_TYPE);
            assert_eq!(again[0].1, first[0].1, "the same request");
            assert!(
                r.m.vmbus_log
                    .lines
                    .iter()
                    .any(|l| l.contains("negotiation timed out")),
                "the retry is said in the log"
            );
            r.advance(60_000);
            let third = r.host_wrote(SD);
            assert_eq!(third.len(), 1, "and again at 120 s");
            // An answer ends it.
            answer_negotiation(&mut r, SD, &third[0], false);
            assert_eq!(r.m.channels[0].stage, 3);
            r.advance(300_000);
            assert!(r.host_wrote(SD).is_empty(), "no retry once negotiated");
        }

        #[test]
        fn the_default_windows_dialect_still_waits_for_the_delay_and_never_retries() {
            let config = VmConfig {
                dialect: GuestDialect::Windows,
                ..VmConfig::default()
            };
            let mut r = rig(&config, &[SD]);
            r.service();
            assert!(r.host_wrote(SD).is_empty(), "nothing before 300 ms");
            r.advance(300);
            assert!(r.host_wrote(SD).is_empty(), "300 ms is not past the delay");
            r.advance(1);
            assert_eq!(r.host_wrote(SD).len(), 1);
            r.advance(120_000);
            assert!(
                r.host_wrote(SD).is_empty(),
                "an unanswered request is not repeated"
            );
        }

        #[test]
        #[allow(clippy::too_many_lines)] // one scripted session, read top to bottom
        fn a_full_host_shaped_session_runs_through_the_monitor() {
            let utc = Arc::new(AtomicU64::new(timesync::UNIX_EPOCH_AS_TICKS));
            let mut r = rig(&shaped(Some(&utc)), &[HB, TS, SD, KVP]);
            // Two items staged for the guest before it negotiates KVP.
            {
                let engine = r.m.engine.as_mut().unwrap().engine_mut();
                for (key, value) in [("Alpha", "1"), ("Beta", "2")] {
                    engine
                        .stage_host_item(
                            0,
                            ic::kvp::TYPE_STRING,
                            &ic::kvp::utf16z(key),
                            &ic::kvp::utf16z(value),
                        )
                        .unwrap();
                }
            }
            r.service();
            // Negotiation at once on every channel; shutdown is answered with the lowest message version.
            let hb = negotiate_now(&mut r, HB, false);
            let ts = negotiate_now(&mut r, TS, false);
            let sd = negotiate_now(&mut r, SD, true);
            let kvp = negotiate_now(&mut r, KVP, false);
            assert_eq!(r.m.clock.now(), Duration::ZERO, "nothing waited");
            assert!(r.m.channels.iter().all(|c| c.stage == 3));
            assert_eq!(
                sd.1,
                IcVersion::new(1, 0),
                "the lowest shutdown message version"
            );
            assert_eq!(hb.1, IcVersion::new(3, 1));
            assert_eq!(ts.1, IcVersion::new(4, 0));

            // Time sync: the first sample steps the clock (FLAG_SYNC).
            let mut wrote = r.host_wrote(TS);
            assert_eq!(wrote.len(), 1);
            let (header, payload) = wrote.remove(0);
            assert_eq!((header.frame, header.message), ts);
            let first =
                timesync::TimeSample::from_payload_for(IcProfile::WindowsShaped, &payload).unwrap();
            assert_eq!(first.flags, timesync::FLAG_SYNC);
            r.answer(TS, &header, &payload, 0);

            // KVP push: both staged items go out at once, pool 0 in staging order, and a status-0 reply settles each.
            let wrote = r.host_wrote(KVP);
            let mut pushed = Vec::new();
            for (header, payload) in &wrote {
                assert_eq!((header.frame, header.message), kvp);
                let set = ic::kvp::parse_set(payload).unwrap();
                pushed.push((set.pool, set.key));
            }
            assert_eq!(
                pushed,
                [(0, ic::kvp::utf16z("Alpha")), (0, ic::kvp::utf16z("Beta"))]
            );
            for (header, _) in &wrote {
                r.answer(
                    KVP,
                    header,
                    &vec![0; ic::kvp::PAYLOAD_SIZE],
                    ic::kvp::STATUS_OK,
                );
            }
            r.service();
            // Heartbeat: requests 2, 4 and 6, one per 2 s, each answered.
            let mut seqs = Vec::new();
            for step in 0..3 {
                let mut wrote = r.host_wrote(HB);
                assert_eq!(wrote.len(), 1, "seqs {seqs:?}");
                let request = wrote.remove(0);
                assert_eq!((request.0.frame, request.0.message), hb);
                seqs.push(seq_of(&request));
                r.answer_heartbeat(&request);
                r.service();
                if step < 2 {
                    r.advance(1_999);
                    assert!(r.host_wrote(HB).is_empty(), "not before 2 s");
                    r.advance(1);
                }
            }
            assert_eq!(seqs, [2, 4, 6]);
            assert_eq!(r.m.clock.now(), MS(4_000));

            // Time sync: the next sample is due 5 s after the first, and no longer steps the clock.
            utc.fetch_add(50_000_000, Ordering::AcqRel);
            r.advance(999);
            assert!(r.host_wrote(TS).is_empty(), "not before 5 s");
            r.advance(1);
            let mut wrote = r.host_wrote(TS);
            assert_eq!(wrote.len(), 1, "a sample at 5 s");
            let (header, payload) = wrote.remove(0);
            let sample =
                timesync::TimeSample::from_payload_for(IcProfile::WindowsShaped, &payload).unwrap();
            assert_eq!(sample.flags, timesync::FLAG_SAMPLE);
            assert_eq!(
                sample.parent_time,
                timesync::UNIX_EPOCH_AS_TICKS + 50_000_000
            );
            r.answer(TS, &header, &payload, 0);

            // Heartbeat timeout back-off: request 8 at 6 s is not answered and times out at 1 s, request 10 at 8 s at 2 s.
            r.advance(1_000);
            let eight = r.host_wrote(HB);
            assert_eq!(eight.iter().map(seq_of).collect::<Vec<_>>(), [8]);
            r.advance(999);
            assert_eq!(r.engine().stats.heartbeat_misses, 0, "1 s not yet spent");
            r.advance(1);
            assert_eq!(r.engine().stats.heartbeat_misses, 1, "a timeout at 1 s");
            assert_eq!(r.engine().guest_state, Some(GuestState::Responsive));
            r.advance(1_000);
            let ten = r.host_wrote(HB);
            assert_eq!(ten.iter().map(seq_of).collect::<Vec<_>>(), [10]);
            r.advance(1_999);
            assert_eq!(r.engine().stats.heartbeat_misses, 1, "2 s not yet spent");
            r.advance(1);
            assert_eq!(r.engine().stats.heartbeat_misses, 2, "a timeout at 2 s");
            assert_eq!(r.m.clock.now(), MS(10_000));
            // A timeout does not disconnect: the next request (12) is answered and the engine goes on.
            let twelve = r.host_wrote(HB);
            assert_eq!(twelve.iter().map(seq_of).collect::<Vec<_>>(), [12]);
            r.answer_heartbeat(&twelve[0]);
            r.service();
            assert_eq!(r.engine().stats.disconnects, 0);

            // Shutdown gating: the guest chose message version 1.0, so a restart is refused with nothing sent.
            let now_ms = u64::try_from(r.m.clock.now().as_millis()).unwrap();
            let restart =
                ic::shutdown::ShutdownRequest::host_default("restart", ic::shutdown::FLAG_RESTART);
            let refused =
                r.m.engine
                    .as_mut()
                    .unwrap()
                    .engine_mut()
                    .request_shutdown(now_ms, &restart)
                    .unwrap_err();
            assert!(
                format!("{refused:?}").contains("Unsupported"),
                "gated: {refused:?}"
            );
            r.service();
            assert!(
                r.host_wrote(SD).is_empty(),
                "nothing is sent for a gated restart"
            );
            // The monitor's own power-off request carries the host's constant reason and timeout, and a positive status
            // in the reply reads as the host's failure code.
            r.m.shutdown_flag.store(true, Ordering::Release);
            r.service();
            let mut wrote = r.host_wrote(SD);
            assert_eq!(wrote.len(), 1);
            let (header, payload) = wrote.remove(0);
            let request =
                ic::shutdown::ShutdownRequest::from_payload_for(IcProfile::WindowsShaped, &payload)
                    .unwrap();
            assert_eq!(request.reason_code, ic::shutdown::HOST_REASON_CODE);
            assert_eq!(request.timeout_seconds, ic::shutdown::HOST_TIMEOUT_SECONDS);
            assert_eq!(request.flags, 0);
            r.answer(SD, &header, &payload, 5);
            r.service();
            assert_eq!(
                r.engine().shutdown,
                Some(ShutdownOutcome::Refused(ic::shutdown::STATUS_HOST_INVALID))
            );
            assert_eq!(r.m.results.shutdown_reply, Some(0x8000_4005));

            // The KVP timer harvest is off under the push: a minute on, nothing enumerates the guest.
            r.advance(60_000);
            assert!(r.host_wrote(KVP).is_empty());
            assert!(r.engine().harvests.is_empty());
        }
    }
}

mod serial_merge {
    use super::*;
    use crate::devices::Uart16550;
    use crate::follow::{ConsoleFollow, FollowHandle, Stream};

    #[derive(Clone, Default)]
    struct Seen {
        bytes: Arc<Mutex<Vec<u8>>>,
        notes: Arc<Mutex<Vec<String>>>,
    }

    impl ConsoleFollow for Seen {
        fn chunk(&mut self, stream: Stream, bytes: &[u8]) {
            assert_eq!(stream, Stream::Serial);
            self.bytes.lock().unwrap().extend_from_slice(bytes);
        }
        fn note(&mut self, text: &str) {
            self.notes.lock().unwrap().push(text.to_owned());
        }
    }

    fn legacy_monitor(follow: Option<&Seen>) -> (Monitor, Arc<ManualClock>) {
        let (mut m, clock) = monitor(1);
        m.chipset = Some(Box::new(
            ChipsetHost::new(clock.clone(), 1_800_000_000).with_legacy(None, &[]),
        ));
        if let Some(seen) = follow {
            m.configure_services(&VmConfig {
                follow: Some(FollowHandle::new(seen.clone())),
                ..VmConfig::default()
            });
        }
        (m, clock)
    }

    /// The guest `out`s each byte to `port`, one exit apiece, through the monitor's own exit handler.
    fn guest_writes_port(m: &mut Monitor, hv: &Fake, port: u16, bytes: &[u8]) {
        for (at, &byte) in bytes.iter().enumerate() {
            let step = m.handle_exit(hv, 0, &out_byte(port, byte, 0x1000 + at as u64));
            assert_eq!(step, Step::Continue);
        }
    }

    fn legacy_counts(m: &Monitor) -> (u64, u64) {
        let l = m
            .report(Ending::Deadline, Duration::ZERO)
            .chipset
            .unwrap()
            .legacy
            .unwrap();
        (l.com1_merged, l.com1_merge_dropped)
    }

    #[test]
    fn serial_input_reaches_com1_and_pending_counts_what_the_guest_has_not_taken() {
        let hv = Fake::new(1);
        let (mut m, _) = legacy_monitor(None);
        let input = m.serial_input();
        input.push(b"hello");
        assert_eq!(input.pending(), 5, "queued but not yet serviced");
        m.service(&hv, WakeReason::Input);
        // The FIFO is off: one byte is in the receiver, four wait in the host queue.
        assert_eq!(input.pending(), 4);
        let report = m.report(Ending::Deadline, Duration::ZERO);
        let legacy = report.chipset.as_ref().unwrap().legacy.as_ref().unwrap();
        assert_eq!(
            (legacy.com1_input_accepted, legacy.com1_input_dropped),
            (5, 0)
        );
        assert!(
            !report.summary().contains("serial input:"),
            "{}",
            report.summary()
        );
    }

    #[test]
    fn serial_input_past_the_uart_queue_is_dropped_counted_and_reported_in_both_forms() {
        let hv = Fake::new(1);
        let (mut m, _) = legacy_monitor(None);
        m.serial_input().push(&vec![b'x'; 5000]);
        m.service(&hv, WakeReason::Input);
        let report = m.report(Ending::Deadline, Duration::ZERO);
        let legacy = report.chipset.as_ref().unwrap().legacy.as_ref().unwrap();
        // One byte sits in the receiver beside the 4096 of the queue.
        assert_eq!(legacy.com1_input_accepted, 4097);
        assert_eq!(legacy.com1_input_dropped, 903);
        for text in [report.summary(), report.verbose_summary()] {
            assert!(text.contains("serial input: 903 bytes dropped"), "{text}");
        }
    }

    #[test]
    fn serial_input_without_legacy_devices_does_nothing() {
        let hv = Fake::new(1);
        let (mut m, _) = monitor(1);
        let input = m.serial_input();
        input.push(b"ignored");
        m.service(&hv, WakeReason::Input);
        assert_eq!(input.pending(), 0);
    }

    #[test]
    fn login_written_to_port_0x3f8_reaches_the_report_the_follow_sink_and_the_power_off_scan() {
        let seen = Seen::default();
        let hv = Fake::new(1);
        let (mut m, _) = legacy_monitor(Some(&seen));
        m.results.shutdown_reply = Some(0);
        guest_writes_port(&mut m, &hv, 0x3f8, b"login:");
        m.pump_follow();
        let report = m.report(Ending::Deadline, Duration::ZERO);
        assert_eq!(report.serial, b"login:");
        assert_eq!(report.serial_text(), "login:");
        assert_eq!(report.serial_dropped, 0);
        assert_eq!(*seen.bytes.lock().unwrap(), b"login:");
        assert_eq!(report.port_counts.get(&0x3f8), Some(&6));
        assert_eq!(legacy_counts(&m), (6, 0));
        assert!(
            report
                .diagnostics()
                .contains("serial merged 6 merge dropped 0")
        );
        // The chipset's own log has the same bytes, and the bus's device saw them exactly once.
        let legacy = report.chipset.unwrap().legacy.unwrap();
        assert_eq!(legacy.com1_output, b"login:");
        assert_eq!(m.bus.uart().total_written(), 6);
        // The power-off scan reads the same stream.
        assert!(!m.guest_powered_off());
        guest_writes_port(&mut m, &hv, 0x3f8, b"\n[  3.1] reboot: Power down\n");
        assert!(m.guest_powered_off());
        m.pump_follow();
        assert_eq!(
            *seen.bytes.lock().unwrap(),
            b"login:\n[  3.1] reboot: Power down\n"
        );
    }

    #[test]
    fn a_run_whose_guest_prints_the_power_down_line_on_com1_ends_as_powered_off() {
        let seen = Seen::default();
        let line = b"reboot: Power down\n";
        let exits = line
            .iter()
            .enumerate()
            .map(|(at, &b)| Ok(Run::Exited(out_byte(0x3f8, b, 0x1000 + at as u64))))
            .collect();
        let hv = Fake::new(1).script(0, exits);
        let (mut m, _) = legacy_monitor(Some(&seen));
        m.results.shutdown_reply = Some(0);
        let ending = run_vps(&hv, &mut m, Instant::now(), Duration::from_secs(5));
        assert_eq!(ending, Ending::GuestPoweredOff);
        assert_eq!(*seen.bytes.lock().unwrap(), line);
        assert_eq!(m.report(ending, Duration::ZERO).serial, line);
    }

    #[test]
    fn with_legacy_irq_off_the_old_serial_device_answers_exactly_as_before() {
        let golden = b"Linux version 6.1\nlogin: ";
        let seen_plain = Seen::default();
        let seen_chipset = Seen::default();
        let hv = Fake::new(1);
        let (mut plain, _) = monitor(1);
        plain.configure_services(&VmConfig {
            follow: Some(FollowHandle::new(seen_plain.clone())),
            ..VmConfig::default()
        });
        let (mut chipset, clock) = monitor(1);
        chipset.chipset = Some(Box::new(ChipsetHost::new(clock, 1_800_000_000))); // no with_legacy
        chipset.configure_services(&VmConfig {
            follow: Some(FollowHandle::new(seen_chipset.clone())),
            ..VmConfig::default()
        });
        for m in [&mut plain, &mut chipset] {
            guest_writes_port(m, &hv, 0x3f8, golden);
            m.pump_follow();
        }
        let a = plain.report(Ending::Deadline, Duration::ZERO);
        let b = chipset.report(Ending::Deadline, Duration::ZERO);
        assert_eq!(a.serial, golden);
        assert_eq!(b.serial, a.serial);
        assert_eq!((a.serial_dropped, b.serial_dropped), (0, 0));
        assert_eq!(a.port_counts, b.port_counts);
        assert_eq!(*seen_plain.bytes.lock().unwrap(), golden);
        assert_eq!(*seen_chipset.bytes.lock().unwrap(), golden);
        assert!(b.chipset.unwrap().legacy.is_none());
    }

    #[test]
    fn the_chipset_uart_owns_the_whole_window_so_the_old_device_sees_no_guest_access() {
        let hv = Fake::new(1);
        let (mut m, _) = legacy_monitor(None);
        for port in 0x3f8..=0x3ffu16 {
            guest_writes_port(&mut m, &hv, port, b"a");
        }
        // Only the transmit register's byte is output; the other seven writes are register writes of the chipset's UART.
        assert_eq!(m.report(Ending::Deadline, Duration::ZERO).serial, b"a");
        assert_eq!(m.bus.uart().total_written(), 1);
        // A read answers from the chipset's UART (line status: transmitter empty), not from the bus's.
        m.handle_exit(&hv, 0, &in_byte(0x3fd, 0, 0x2000));
        assert_eq!(hv.answers.lock().unwrap().last().unwrap().1 & 0x60, 0x60);
        assert_eq!(m.bus.uart().total_written(), 1);
    }

    #[test]
    fn com1_bytes_interleave_in_arrival_order_with_the_old_device_and_other_ports() {
        let seen = Seen::default();
        let hv = Fake::new(1);
        let (mut m, _) = legacy_monitor(Some(&seen));
        guest_writes_port(&mut m, &hv, 0x3f8, b"AB");
        guest_writes_port(&mut m, &hv, 0x80, b"zz"); // another port between
        m.bus.write(0x3f8, u32::from(b'C')); // the old device, as a test double for a second writer
        guest_writes_port(&mut m, &hv, 0x3f8, b"D");
        m.pump_follow();
        guest_writes_port(&mut m, &hv, 0x3f8, b"E");
        m.bus.write(0x3f8, u32::from(b'F'));
        m.pump_follow();
        let serial = m.report(Ending::Deadline, Duration::ZERO).serial;
        assert_eq!(serial, b"ABCDEF");
        assert_eq!(*seen.bytes.lock().unwrap(), b"ABCDEF");
        assert_eq!(legacy_counts(&m), (4, 0));
    }

    #[test]
    fn the_serial_cap_applies_to_com1_bytes_counts_the_rest_and_tells_the_sink_once() {
        let seen = Seen::default();
        let (mut m, _) = legacy_monitor(Some(&seen));
        let chipset = m.chipset.as_mut().unwrap().host_mut();
        let access = IoAccess {
            write: true,
            size: 1,
        };
        let n = Uart16550::MAX_OUTPUT + 1000;
        for _ in 0..n {
            chipset.serve_port(&mut m.bus, 0x3f8, access, u64::from(b'.'));
        }
        m.pump_follow();
        m.pump_follow();
        let report = m.report(Ending::Deadline, Duration::ZERO);
        assert_eq!(report.serial.len(), Uart16550::MAX_OUTPUT);
        assert_eq!(report.serial_dropped, 1000);
        assert_eq!(
            legacy_counts(&m),
            (Uart16550::MAX_OUTPUT as u64, 1000),
            "merged plus dropped is every byte sent"
        );
        assert_eq!(seen.bytes.lock().unwrap().len(), Uart16550::MAX_OUTPUT);
        assert_eq!(seen.notes.lock().unwrap().len(), 1);
        assert!(report.diagnostics().contains("serial bytes dropped 1000"));
        // A power-off line past the cap is still seen: the scan reads the recent bytes, kept or not.
        m.results.shutdown_reply = Some(0);
        let hv = Fake::new(1);
        guest_writes_port(&mut m, &hv, 0x3f8, b"\nreboot: System halted\n");
        assert!(m.guest_powered_off());
    }

    #[test]
    fn a_hostile_64_kib_flood_of_every_byte_value_arrives_whole_and_in_order() {
        let seen = Seen::default();
        let hv = Fake::new(1);
        let (mut m, _) = legacy_monitor(Some(&seen));
        let flood: Vec<u8> = (0..64u32 << 10)
            .map(|i| (i * 7 + i / 256).to_le_bytes()[0])
            .collect();
        guest_writes_port(&mut m, &hv, 0x3f8, &flood);
        m.pump_follow();
        let report = m.report(Ending::Deadline, Duration::ZERO);
        assert_eq!(report.serial, flood);
        assert_eq!(*seen.bytes.lock().unwrap(), flood);
        assert_eq!(report.serial_dropped, 0);
        assert_eq!(legacy_counts(&m), (flood.len() as u64, 0));
    }
}

/// The Windows-profile devices of the configuration: a read-only disk behind a synthetic SCSI channel and a synthetic
/// network channel, both off unless asked for, both reachable only under [`GuestDialect::Windows`].
mod windows_devices {
    use super::*;
    use crate::assemble::GuestDialect;
    use crate::assemble::{
        WINDOWS_DISK_INSTANCE, WINDOWS_NETVSC_INSTANCE, WindowsDisk, WindowsDiskError,
    };
    use hypervkit_netvsc_protocol::NETWORK_CLASS;
    use hypervkit_netvsp::NetProfile;
    use hypervkit_storvsc_protocol::SCSI_CLASS;

    const PFN: u64 = 0x20;
    const DATA_GPA: usize = 0x20 * 4096;

    fn image() -> Vec<u8> {
        (0..8u8).flat_map(|sector| [sector + 1; 512]).collect()
    }

    fn windows(disk: Option<WindowsDisk>) -> VmConfig {
        VmConfig {
            dialect: GuestDialect::Windows,
            windows_disk: disk,
            ..VmConfig::default()
        }
    }

    /// A `vstor_packet` EXECUTE_SRB for `cdb` at path 0, target 0, LUN 0 with `dtl` bytes expected back.
    fn vstor_srb(cdb: &[u8], dtl: u32) -> Vec<u8> {
        let mut p = vec![0u8; 64];
        p[0..4].copy_from_slice(&3u32.to_le_bytes());
        p[4..8].copy_from_slice(&1u32.to_le_bytes());
        p[12..14].copy_from_slice(&0x34u16.to_le_bytes());
        p[20] = u8::try_from(cdb.len()).unwrap();
        p[21] = 0x14;
        p[22] = 1;
        p[24..28].copy_from_slice(&dtl.to_le_bytes());
        p[28..28 + cdb.len()].copy_from_slice(cdb);
        p
    }

    /// The payload of a type-9 packet after its 16-byte descriptor: one range of `len` bytes at page `PFN`, then the vstor.
    fn gpa_direct_payload(len: u32, vstor: &[u8]) -> Vec<u8> {
        let mut b = vec![0u8; 16];
        b[4..8].copy_from_slice(&1u32.to_le_bytes());
        b[8..12].copy_from_slice(&len.to_le_bytes());
        b[12..16].copy_from_slice(&0u32.to_le_bytes());
        b.extend_from_slice(&PFN.to_le_bytes());
        b.extend_from_slice(vstor);
        b
    }

    /// The guest sends one EXECUTE_SRB with a data buffer, flags 1 (completion requested), and the monitor serves it.
    fn ask(m: &mut Monitor, hv: &Fake, send: &Ring, txid: u64, cdb: &[u8], dtl: u32) {
        let payload = gpa_direct_payload(dtl, &vstor_srb(cdb, dtl));
        // The data offset is the 16-byte descriptor plus the range header and one frame number, in 8-byte units.
        assert!(send.write_packet_at(&mut Mem(&mut m.memory), 9, txid, 1, 5, &payload));
        m.service(hv, WakeReason::Poll);
    }

    fn guest_bytes(m: &Monitor, gpa: usize, len: usize) -> Vec<u8> {
        m.memory.read(gpa, len).unwrap()
    }

    #[test]
    fn nothing_is_offered_and_nothing_is_reported_without_the_fields() {
        for config in [VmConfig::default(), windows(None)] {
            let (mut m, _) = monitor(1);
            m.configure_services(&config);
            assert!(m.probes.is_empty());
            assert!(m.windows_disk_stats.is_none() && m.windows_netvsc_stats.is_none());
            let report = m.report(Ending::Deadline, Duration::ZERO);
            assert!(report.windows_disk.is_none() && report.windows_netvsc.is_none());
            let text = report.diagnostics() + &report.summary() + &report.verbose_summary();
            assert!(!text.contains("windows disk") && !text.contains("windows netvsc"));
        }
    }

    #[test]
    fn a_disk_without_the_windows_dialect_is_ignored_by_the_monitor_and_refused_at_boot() {
        let linux = VmConfig {
            windows_disk: Some(WindowsDisk::from_image(image()).unwrap()),
            ..VmConfig::default()
        };
        let (mut m, _) = monitor(1);
        m.configure_services(&linux);
        assert!(m.probes.is_empty() && m.windows_disk_stats.is_none());
        let error = linux.check_legacy().unwrap_err();
        assert!(
            error.contains("windows_disk needs dialect Windows"),
            "{error}"
        );
    }

    #[test]
    fn the_windows_fields_are_checked_as_a_table() {
        let disk = || Some(WindowsDisk::from_image(image()).unwrap());
        let windows_dialect = GuestDialect::Windows;
        let table: Vec<(VmConfig, Option<&str>)> = vec![
            (VmConfig::default(), None),
            (windows(None), None),
            (windows(disk()), None),
            (
                VmConfig {
                    windows_netvsc: true,
                    netvsc_trailing_pad: 36,
                    netvsc_initial_link: Some(false),
                    ..windows(disk())
                },
                None,
            ),
            (
                VmConfig {
                    netvsc_trailing_pad: 1728,
                    ..windows(None)
                },
                None,
            ),
            (
                VmConfig {
                    netvsc_trailing_pad: 1729,
                    ..windows(None)
                },
                Some("above the receive section size"),
            ),
            (
                VmConfig {
                    windows_netvsc: true,
                    ..VmConfig::default()
                },
                Some("windows_netvsc needs dialect Windows"),
            ),
            (
                VmConfig {
                    netvsc_trailing_pad: 1,
                    ..VmConfig::default()
                },
                Some("netvsc_trailing_pad needs dialect Windows"),
            ),
            (
                VmConfig {
                    netvsc_initial_link: Some(true),
                    ..VmConfig::default()
                },
                Some("netvsc_initial_link needs dialect Windows"),
            ),
            (
                VmConfig {
                    windows_disk: disk(),
                    dialect: GuestDialect::Linux,
                    ..VmConfig::default()
                },
                Some("windows_disk needs dialect Windows"),
            ),
            (
                // A disk with no sectors: the responder would refuse it, so the boot does.
                windows(Some(WindowsDisk::from_backend(|| {
                    Box::new(hypervkit_virtio::blk::MemBackend::default())
                }))),
                Some("the disk backend has no sectors"),
            ),
        ];
        assert_eq!(windows_dialect, GuestDialect::Windows);
        for (config, want) in table {
            match (config.check_windows(), want) {
                (Ok(()), None) => {}
                (Err(e), Some(w)) => assert!(e.contains(w), "{e} does not say {w}"),
                (got, want) => panic!("{got:?} but wanted {want:?}"),
            }
        }
    }

    #[test]
    fn a_windows_disk_is_checked_for_size_and_kind_and_never_names_its_path() {
        assert_eq!(
            WindowsDisk::from_image(Vec::new()).unwrap_err(),
            WindowsDiskError::Empty
        );
        assert_eq!(
            WindowsDisk::from_image(vec![0; 513]).unwrap_err(),
            WindowsDiskError::NotWholeSectors(513)
        );
        let dir = std::env::temp_dir();
        assert_eq!(
            WindowsDisk::from_file(&dir).unwrap_err(),
            WindowsDiskError::NotAFile
        );
        let missing = dir.join("hypervkit-no-such-disk-image.img");
        let error = WindowsDisk::from_file(&missing).unwrap_err();
        assert!(matches!(
            error,
            WindowsDiskError::Io(std::io::ErrorKind::NotFound)
        ));
        assert!(!error.to_string().contains("hypervkit-no-such"));
        // A real file: opened read-only and served; the Debug form has no path.
        let path = dir.join(format!("hypervkit-wdisk-{}.img", std::process::id()));
        std::fs::write(&path, image()).unwrap();
        let disk = WindowsDisk::from_file(&path).unwrap();
        let shown = format!("{disk:?}");
        let sectors = disk.make_disk().map(|d| d.sectors());
        // The factory holds the handle: drop it before the file can be removed.
        drop(disk);
        std::fs::remove_file(&path).unwrap();
        assert_eq!(sectors, Ok(8));
        assert!(!shown.contains("hypervkit-wdisk"), "{shown}");
    }

    #[test]
    fn a_windows_disk_answers_inquiry_and_read_through_the_monitor() {
        let hv = Fake::new(1);
        let (mut m, _) = monitor(1);
        m.configure_services(&windows(Some(WindowsDisk::from_image(image()).unwrap())));
        // Heartbeat, time sync, then the windows-shaped offers' own channels, then the disk.
        let id = *m.probes.last().unwrap();
        assert_eq!(m.host.probe_name(id), Some("windows-disk"));
        assert_eq!(
            m.host.probe_guids(id),
            Some((SCSI_CLASS, WINDOWS_DISK_INSTANCE))
        );
        let (send, recv) = open_probe(&mut m, &hv, id.0, 0x40, 8);
        // INQUIRY, 36 bytes.
        ask(&mut m, &hv, &send, 0x11, &[0x12, 0, 0, 0, 36, 0], 36);
        let inquiry = guest_bytes(&m, DATA_GPA, 36);
        assert_eq!(inquiry[0], 0x00, "a disk, not the absent target 0x7f");
        assert_eq!(&inquiry[8..16], b"HVMKIT  ");
        let replies = recv.read(&mut Mem(&mut m.memory));
        assert_eq!(replies.len(), 1);
        assert_eq!(&replies[0][8..16], &0x11u64.to_le_bytes());
        assert_eq!(replies[0][30], 1, "srb_status SUCCESS: {:?}", replies[0]);
        // READ(10) of sector 2, one block: the image's third sector.
        ask(
            &mut m,
            &hv,
            &send,
            0x12,
            &[0x28, 0, 0, 0, 0, 2, 0, 0, 1, 0],
            512,
        );
        assert_eq!(guest_bytes(&m, DATA_GPA, 512), vec![3u8; 512]);
        // WRITE(10) is refused and the image is as it was.
        ask(
            &mut m,
            &hv,
            &send,
            0x13,
            &[0x2a, 0, 0, 0, 0, 2, 0, 0, 1, 0],
            512,
        );
        let report = m.report(Ending::Deadline, Duration::ZERO);
        let w = report.windows_disk.expect("the disk was offered");
        assert_eq!(w.disk.commands, 3);
        assert_eq!((w.disk.reads, w.disk.read_bytes), (1, 512));
        assert_eq!(w.disk.writes_refused, 1);
        assert_eq!(w.storvsc.answered_srb, 3);
        assert!(report.windows_netvsc.is_none());
        let text = report.summary();
        assert!(
            text.contains("windows disk: commands 3 reads 1 read bytes 512 writes refused 1"),
            "{text}"
        );
        assert!(!text.contains("windows netvsc"), "{text}");
    }

    #[test]
    fn a_windows_network_channel_is_offered_with_the_pad_and_link_of_the_config() {
        let (mut m, _) = monitor(1);
        m.configure_services(&VmConfig {
            windows_netvsc: true,
            netvsc_trailing_pad: 36,
            netvsc_initial_link: Some(false),
            ..windows(None)
        });
        let id = *m.probes.last().unwrap();
        assert_eq!(m.host.probe_name(id), Some("windows-netvsc"));
        assert_eq!(
            m.host.probe_guids(id),
            Some((NETWORK_CLASS, WINDOWS_NETVSC_INSTANCE))
        );
        assert!(m.windows_disk_stats.is_none());
        let report = m.report(Ending::Deadline, Duration::ZERO);
        // Nothing has run, so the shared counters are still zero; the section exists because the feature does.
        assert_eq!(
            report.windows_netvsc,
            Some(hypervkit_netvsp::NetVspStats::default())
        );
        assert!(report.windows_disk.is_none());
        assert!(
            report
                .summary()
                .contains("windows netvsc: media requested 0")
        );
    }

    #[test]
    fn the_netvsc_factory_applies_the_pad_and_the_initial_link_and_is_unchanged_without_them() {
        let shared = || Arc::new(Mutex::new(hypervkit_netvsp::NetVspStats::default()));
        // Off: no request on the link, and the profile of the dialect.
        let link = hypervkit_netvsp::NetVspLink::new();
        let off = windows(None).netvsc_factory(link.clone(), shared());
        assert_eq!(link.pending_media(), None);
        drop(off);
        // On: the link announces the state once, when the factory is made.
        let link = hypervkit_netvsp::NetVspLink::new();
        let config = VmConfig {
            netvsc_trailing_pad: 36,
            netvsc_initial_link: Some(true),
            ..windows(None)
        };
        let _factory = config.netvsc_factory(link.clone(), shared());
        assert_eq!(link.pending_media(), Some(true));
        assert_eq!(config.dialect.net_profile(), NetProfile::WindowsShaped);
    }
}

// ---- The synthetic display and input channels (VmConfig::windows_display) ----

mod display_wiring {
    use super::*;
    use crate::assemble::GuestDialect;
    use crate::assemble::{
        DisplayInput, HID_CLASS, KEYBOARD_CLASS, MAX_EVENTS_PER_POLL, MAX_QUEUED_EVENTS,
        VIDEO_CLASS, WINDOWS_HID_INSTANCE, WINDOWS_KEYBOARD_INSTANCE, WINDOWS_VIDEO_INSTANCE,
    };
    use hypervkit_vmui::proto::hid::KeyInfo;

    fn windows(display: bool) -> VmConfig {
        VmConfig {
            dialect: GuestDialect::Windows,
            windows_display: display,
            ..VmConfig::default()
        }
    }

    /// The three channels of a Windows monitor with the display on, as `(video, hid, keyboard)`.
    fn channels(m: &Monitor) -> (u32, u32, u32) {
        let ids: Vec<u32> = m.probes.iter().map(|id| id.0).collect();
        assert_eq!(ids.len(), 3, "{ids:?}");
        (ids[0], ids[1], ids[2])
    }

    /// The guest opens `relid` with 8 ring pages from `first` under its own GPADL handle, on processor 0.
    fn open_channel(m: &mut Monitor, hv: &Fake, relid: u32, first: u64) -> (Ring, Ring) {
        if m.host.version().is_none() {
            guest_posts(m, hv, 0, &contact(0));
        }
        let handle = 0x100 + relid;
        let pfns: Vec<u64> = (first..first + 8).collect();
        for payload in message::gpadl_messages(relid, handle, &pfns).unwrap() {
            guest_posts(m, hv, 0, &payload);
        }
        guest_posts(m, hv, 0, &open(relid, handle, 0));
        split_gpadl(&pfns, 4).unwrap()
    }

    /// A rig with the three channels opened: `(monitor, hv, [video, hid, keyboard] rings)`.
    type Rings = [(Ring, Ring); 3];

    fn rig() -> (Monitor, Fake, Rings) {
        let hv = Fake::new(1);
        let (mut m, _) = monitor(1);
        m.configure_services(&windows(true));
        let (v, h, k) = channels(&m);
        let rings = [
            open_channel(&mut m, &hv, v, 0x40),
            open_channel(&mut m, &hv, h, 0x50),
            open_channel(&mut m, &hv, k, 0x60),
        ];
        (m, hv, rings)
    }

    /// The guest writes an in-band packet that asks for a completion (flag 1) with transaction id `txid`.
    fn ask(m: &mut Monitor, send: &Ring, txid: u64, payload: &[u8]) {
        assert!(send.write_packet(&mut Mem(&mut m.memory), 6, txid, 1, payload));
    }

    /// The guest writes an in-band packet that wants no completion.
    fn tell(m: &mut Monitor, send: &Ring, payload: &[u8]) {
        assert!(send.write_packet(&mut Mem(&mut m.memory), 6, 0, 0, payload));
    }

    fn drain(m: &mut Monitor, recv: &Ring) -> Vec<Vec<u8>> {
        recv.read(&mut Mem(&mut m.memory))
    }

    fn le32(v: u32) -> [u8; 4] {
        v.to_le_bytes()
    }

    fn vmsg(kind: u32, body: &[u8]) -> Vec<u8> {
        let mut m = le32(kind).to_vec();
        m.extend_from_slice(&le32(u32::try_from(8 + body.len()).unwrap()));
        m.extend_from_slice(body);
        m
    }

    /// The HID protocol request for version 2.0 and the device-info ack, each padded to 8 bytes.
    fn hid_protocol_request() -> Vec<u8> {
        let mut p = [le32(0), le32(4), le32(0x0002_0000)].concat();
        p.resize(16, 0);
        p
    }

    fn hid_ack() -> Vec<u8> {
        let mut p = [le32(3), le32(1)].concat();
        p.resize(16, 0);
        p
    }

    fn keyboard_protocol_request() -> Vec<u8> {
        [le32(1), le32(0x0001_0000)].concat()
    }

    /// Runs the guest's side of all three handshakes. Returns nothing: the report says what happened.
    fn handshakes(m: &mut Monitor, hv: &Fake, rings: &Rings) {
        ask(m, &rings[0].0, 1, &vmsg(1, &le32(0x0005_0003)));
        ask(m, &rings[1].0, 1, &hid_protocol_request());
        ask(m, &rings[2].0, 1, &keyboard_protocol_request());
        m.service(hv, WakeReason::Poll);
        tell(m, &rings[1].0, &hid_ack());
        m.service(hv, WakeReason::Poll);
    }

    fn text_of(report: &RunReport) -> String {
        report.diagnostics() + &report.summary() + &report.verbose_summary()
    }

    #[test]
    fn the_channels_are_offered_only_when_asked_and_only_in_the_windows_dialect() {
        for config in [
            VmConfig::default(),
            windows(false),
            VmConfig {
                windows_display: true,
                ..VmConfig::default()
            },
        ] {
            let (mut m, _) = monitor(1);
            m.configure_services(&config);
            assert!(m.probes.is_empty() && m.display.is_none(), "{config:?}");
            assert!(m.display_input().is_none());
            assert!(m.report(Ending::Deadline, Duration::ZERO).display.is_none());
        }
        let (mut m, _) = monitor(1);
        m.configure_services(&windows(true));
        let (v, h, k) = channels(&m);
        assert!(v < h && h < k, "offered after everything else, in order");
        assert_eq!(
            m.host.probe_guids(ChannelId(v)),
            Some((VIDEO_CLASS, WINDOWS_VIDEO_INSTANCE))
        );
        assert_eq!(
            m.host.probe_guids(ChannelId(h)),
            Some((HID_CLASS, WINDOWS_HID_INSTANCE))
        );
        assert_eq!(
            m.host.probe_guids(ChannelId(k)),
            Some((KEYBOARD_CLASS, WINDOWS_KEYBOARD_INSTANCE))
        );
        // The guids are the ones the findings name.
        assert_eq!(VIDEO_CLASS[..4], [0x02, 0x78, 0x0a, 0xda]);
        assert_eq!(HID_CLASS[..4], [0x9e, 0xb6, 0xa8, 0xcf]);
        assert_eq!(KEYBOARD_CLASS[..4], [0x6d, 0xad, 0x12, 0xf9]);
        assert!(m.display_input().is_some());
        // The extra offers come after the windows disk and network offers, which keep their relids.
        let (mut both, _) = monitor(1);
        both.configure_services(&VmConfig {
            windows_netvsc: true,
            ..windows(true)
        });
        let ids: Vec<u32> = both.probes.iter().map(|id| id.0).collect();
        assert_eq!(ids.len(), 4);
        assert_eq!(
            both.host.probe_name(ChannelId(ids[0])),
            Some("windows-netvsc")
        );
        assert_eq!(
            both.host.probe_name(ChannelId(ids[1])),
            Some("windows-video")
        );
    }

    #[test]
    fn the_config_is_refused_at_boot_without_the_windows_dialect() {
        let linux = VmConfig {
            windows_display: true,
            ..VmConfig::default()
        };
        let error = linux.check_legacy().unwrap_err();
        assert!(
            error.contains("windows_display needs dialect Windows"),
            "{error}"
        );
        assert_eq!(windows(true).check_legacy(), Ok(()));
        assert_eq!(windows(false).check_legacy(), Ok(()));
        assert_eq!(VmConfig::default().check_legacy(), Ok(()));
    }

    #[test]
    fn a_report_without_the_display_is_the_report_with_it_less_its_own_lines() {
        let off = {
            let (mut m, _) = monitor(1);
            m.configure_services(&windows(false));
            text_of(&m.report(Ending::Deadline, Duration::ZERO))
        };
        assert!(!off.contains("windows display"), "{off}");
        let on = {
            let (mut m, _) = monitor(1);
            m.configure_services(&windows(true));
            text_of(&m.report(Ending::Deadline, Duration::ZERO))
        };
        assert!(
            on.contains("windows display: video negotiated false packets 0"),
            "{on}"
        );
        assert!(on.contains("windows display video: "), "{on}");
        let stripped: String = on
            .split_inclusive('\n')
            .filter(|line| !line.starts_with("windows display"))
            .collect();
        assert_eq!(
            stripped, off,
            "everything but the display lines is as before"
        );
    }

    #[test]
    fn a_scripted_guest_negotiates_video_3_5_and_a_pointer_and_is_sent_its_device_info() {
        let (mut m, hv, rings) = rig();
        // Video 3.5, then the VRAM location and a mode.
        ask(&mut m, &rings[0].0, 0x11, &vmsg(1, &le32(0x0005_0003)));
        m.service(&hv, WakeReason::Poll);
        let replies = drain(&mut m, &rings[0].1);
        assert_eq!(replies.len(), 1);
        assert_eq!(&replies[0][..2], &0xbu16.to_le_bytes(), "a completion");
        assert_eq!(&replies[0][8..16], &0x11u64.to_le_bytes());
        assert_eq!(
            &replies[0][16..30],
            &[2, 0, 0, 0, 0xe, 0, 0, 0, 3, 0, 5, 0, 2, 1]
        );
        // Pointer: the protocol request is completed and the device info follows as an unsolicited packet.
        ask(&mut m, &rings[1].0, 0x22, &hid_protocol_request());
        m.service(&hv, WakeReason::Poll);
        let replies = drain(&mut m, &rings[1].1);
        assert_eq!(replies.len(), 2, "{replies:?}");
        assert_eq!(&replies[0][..2], &0xbu16.to_le_bytes());
        assert_eq!(&replies[0][8..16], &0x22u64.to_le_bytes());
        assert_eq!(&replies[1][..2], &6u16.to_le_bytes(), "in-band");
        assert_eq!(&replies[1][8..16], &[0; 8], "unsolicited: transaction id 0");
        assert_eq!(&replies[1][16..20], &le32(2), "device info");
        tell(&mut m, &rings[1].0, &hid_ack());
        m.service(&hv, WakeReason::Poll);
        // The keyboard.
        ask(&mut m, &rings[2].0, 0x33, &keyboard_protocol_request());
        m.service(&hv, WakeReason::Poll);
        let replies = drain(&mut m, &rings[2].1);
        assert_eq!(replies.len(), 1);
        assert_eq!(&replies[0][16..24], &[2, 0, 0, 0, 1, 0, 0, 0]);
        let report = m.report(Ending::Deadline, Duration::ZERO);
        let d = report.display.expect("the display was offered");
        assert!(d.video_negotiated && d.pointer_ready && d.keyboard_negotiated);
        assert_eq!(d.video.version_accepted, 1);
        assert_eq!(d.pointer.protocol_accepted, 1);
        assert_eq!(d.keyboard.protocol_accepted, 1);
        assert_eq!((d.events_queued, d.events_dropped), (0, 0));
        let text = report.summary();
        assert!(
            text.contains("windows display: video negotiated true packets 1 replies 1"),
            "{text}"
        );
    }

    #[test]
    fn a_request_that_waits_for_nothing_gets_no_completion_and_changes_nothing() {
        let (mut m, hv, rings) = rig();
        // Flag 0 and transaction id 0: the guest is not waiting, so nothing may be sent (video, pointer and keyboard).
        tell(&mut m, &rings[0].0, &vmsg(1, &le32(0x0005_0003)));
        tell(&mut m, &rings[1].0, &hid_protocol_request());
        tell(&mut m, &rings[2].0, &keyboard_protocol_request());
        m.service(&hv, WakeReason::Poll);
        for (_, recv) in &rings {
            assert!(drain(&mut m, recv).is_empty());
        }
        let d = m.report(Ending::Deadline, Duration::ZERO).display.unwrap();
        assert!(!d.video_negotiated && !d.pointer_ready && !d.keyboard_negotiated);
        assert_eq!(d.video.dropped_no_completion, 1);
        assert_eq!(d.pointer.dropped_no_completion, 1);
        assert_eq!(d.keyboard.dropped_no_completion, 1);
    }

    #[test]
    fn an_injected_event_waits_for_the_handshake_and_is_delivered_once() {
        let (mut m, hv, rings) = rig();
        let input: DisplayInput = m.display_input().unwrap();
        assert!(input.pointer(1, 0x1234, 0x5678, -1));
        assert!(input.key(0x1e, KeyInfo::default()));
        assert!(matches!(
            m.inbox.try_recv(),
            Ok(Request::Wake(WakeReason::Input))
        ));
        // Before the handshakes, a servicing pass sends nothing.
        m.service(&hv, WakeReason::Input);
        for (_, recv) in &rings {
            assert!(drain(&mut m, recv).is_empty());
        }
        handshakes(&mut m, &hv, &rings);
        assert_eq!(drain(&mut m, &rings[0].1).len(), 1, "the video completion");
        let pointer = drain(&mut m, &rings[1].1);
        let key = drain(&mut m, &rings[2].1);
        // The handshake pass(es) delivered each event exactly once: the pointer's after its device info.
        let reports: Vec<&Vec<u8>> = pointer
            .iter()
            .filter(|p| p.get(16..20) == Some(&le32(4)[..]))
            .collect();
        assert_eq!(reports.len(), 1, "{pointer:?}");
        assert_eq!(&reports[0][20..24], &le32(6), "report length");
        assert_eq!(&reports[0][24..30], &[1, 0x34, 0x12, 0x78, 0x56, 0xff]);
        assert_eq!(&reports[0][8..16], &[0; 8]);
        assert_eq!(
            key.len(),
            2,
            "the completion and the one key event: {key:?}"
        );
        assert_eq!(&key[1][16..28], &[3, 0, 0, 0, 0x1e, 0, 0, 0, 0, 0, 0, 0]);
        // More passes deliver nothing more.
        for _ in 0..3 {
            m.service(&hv, WakeReason::Poll);
        }
        for (_, recv) in &rings {
            assert!(drain(&mut m, recv).is_empty());
        }
        let d = m.report(Ending::Deadline, Duration::ZERO).display.unwrap();
        assert_eq!((d.events_queued, d.events_dropped), (2, 0));
        assert_eq!(d.pointer.reports_sent, 1);
        assert_eq!(d.keyboard.reports_sent, 1);
        // A release goes out with its own info bits, again once.
        assert!(input.key(
            0x1e,
            KeyInfo {
                release: true,
                ..KeyInfo::default()
            }
        ));
        m.service(&hv, WakeReason::Input);
        let key = drain(&mut m, &rings[2].1);
        assert_eq!(key.len(), 1);
        assert_eq!(&key[0][24..28], &le32(2));
    }

    #[test]
    fn the_queue_and_the_per_poll_delivery_are_capped_and_a_dropped_event_is_counted() {
        let (mut m, hv, rings) = rig();
        let input = m.display_input().unwrap();
        let sent = MAX_QUEUED_EVENTS + 8;
        let accepted = (0..sent)
            .filter(|&n| input.pointer(0, u16::try_from(n).unwrap(), 0, 0))
            .count();
        assert_eq!(accepted, MAX_QUEUED_EVENTS);
        // The coordinate is clamped to what the descriptor can carry.
        let mut hostile = rig();
        let capped = hostile.0.display_input().unwrap();
        assert!(capped.pointer(0xff, u16::MAX, u16::MAX, i8::MIN));
        ask(&mut hostile.0, &hostile.2[1].0, 1, &hid_protocol_request());
        hostile.0.service(&hostile.1, WakeReason::Poll);
        tell(&mut hostile.0, &hostile.2[1].0, &hid_ack());
        hostile.0.service(&hostile.1, WakeReason::Poll);
        let seen = drain(&mut hostile.0, &hostile.2[1].1);
        let report = seen
            .iter()
            .find(|p| p.get(16..20) == Some(&le32(4)[..]))
            .expect("the clamped report");
        assert_eq!(&report[24..30], &[7, 0xff, 0x7f, 0xff, 0x7f, 0x80]);
        // The original monitor: the handshake, then the queue drains at most MAX_EVENTS_PER_POLL a pass.
        ask(&mut m, &rings[1].0, 1, &hid_protocol_request());
        m.service(&hv, WakeReason::Poll);
        let _ = drain(&mut m, &rings[1].1);
        tell(&mut m, &rings[1].0, &hid_ack());
        let mut delivered = Vec::new();
        for _ in 0..8 {
            m.service(&hv, WakeReason::Poll);
            let n = drain(&mut m, &rings[1].1).len();
            assert!(n <= MAX_EVENTS_PER_POLL, "{n}");
            delivered.push(n);
        }
        assert_eq!(delivered.iter().sum::<usize>(), MAX_QUEUED_EVENTS);
        assert_eq!(delivered[0], MAX_EVENTS_PER_POLL, "{delivered:?}");
        let d = m.report(Ending::Deadline, Duration::ZERO).display.unwrap();
        assert_eq!(d.events_queued, MAX_QUEUED_EVENTS as u64);
        assert_eq!(d.events_dropped, 8);
        assert_eq!(d.pointer.reports_sent, MAX_QUEUED_EVENTS as u64);
        let text = m.report(Ending::Deadline, Duration::ZERO).summary();
        assert!(text.contains("input events queued 32 dropped 8"), "{text}");
        // The keyboard queue is separate and capped the same way.
        let kept = (0..sent)
            .filter(|_| input.key(4, KeyInfo::default()))
            .count();
        assert_eq!(kept, MAX_QUEUED_EVENTS);
    }

    /// A deterministic stream of bytes for the hostile tests.
    struct Lcg(u64);

    impl Lcg {
        fn next(&mut self) -> u64 {
            self.0 = self
                .0
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            self.0 >> 33
        }
    }

    #[test]
    fn hostile_packets_on_all_three_channels_never_panic_and_every_packet_is_counted() {
        let (mut m, hv, rings) = rig();
        let input = m.display_input().unwrap();
        let mut rng = Lcg(0x5eed);
        let mut written = [0u64; 3];
        for round in 0..300u32 {
            let which = usize::try_from(rng.next() % 3).unwrap();
            let len = usize::try_from(rng.next() % 200).unwrap();
            let mut payload: Vec<u8> = (0..len).map(|_| rng.next().to_le_bytes()[0]).collect();
            // Half the time start with a plausible message type so the parsers go past their first check.
            if round % 2 == 0 && payload.len() >= 8 {
                payload[..4].copy_from_slice(&le32(u32::try_from(rng.next() % 17).unwrap()));
            }
            let kind = [6u16, 6, 6, 1, 7, 9, 0xb, 0xffff][usize::try_from(rng.next() % 8).unwrap()];
            let flags = u16::try_from(rng.next() % 4).unwrap();
            let txid = rng.next() % 3;
            if rings[which]
                .0
                .write_packet(&mut Mem(&mut m.memory), kind, txid, flags, &payload)
            {
                written[which] += 1;
            }
            if round % 3 == 0 {
                let _ = input.pointer(0, 1, 1, 0);
                let _ = input.key(1, KeyInfo::default());
            }
            m.service(&hv, WakeReason::Poll);
            for (_, recv) in &rings {
                let _ = drain(&mut m, recv);
            }
        }
        let d = m.report(Ending::Deadline, Duration::ZERO).display.unwrap();
        assert_eq!(d.video.packets, written[0]);
        assert_eq!(d.pointer.packets, written[1]);
        assert_eq!(d.keyboard.packets, written[2]);
        assert!(written.iter().all(|&n| n > 20), "{written:?}");
        // Printing the report after all that works too.
        let _ = text_of(&m.report(Ending::Deadline, Duration::ZERO));
    }

    #[test]
    fn a_video_guest_that_names_huge_values_allocates_nothing_in_proportion() {
        let (mut m, hv, rings) = rig();
        ask(&mut m, &rings[0].0, 1, &vmsg(1, &le32(0x0005_0003)));
        // A VRAM location at the top of the address space and a situation update of 2^32 - 1 pixels a side.
        let mut vram = 0u64.to_le_bytes().to_vec();
        vram.push(1);
        vram.extend_from_slice(&u64::MAX.to_le_bytes());
        ask(&mut m, &rings[0].0, 2, &vmsg(3, &vram));
        let mut sit = 0u64.to_le_bytes().to_vec();
        sit.extend_from_slice(&[1, 1]);
        sit.extend_from_slice(&le32(0));
        sit.push(0x20);
        for _ in 0..3 {
            sit.extend_from_slice(&le32(u32::MAX));
        }
        ask(&mut m, &rings[0].0, 3, &vmsg(5, &sit));
        m.service(&hv, WakeReason::Poll);
        let d = m.report(Ending::Deadline, Duration::ZERO).display.unwrap();
        assert_eq!(d.video.packets, 3);
        assert_eq!(
            d.mode, None,
            "a mode that does not fit the 8 MiB is refused"
        );
        assert!(d.video.refused_invalid >= 1, "{:?}", d.video);
    }
}

// ---- BEGIN guest-closes-an-IC-channel tests ----
//
// The question these answer: when the guest CLOSEs an integration-component channel, or UNLOADs the connection, does the
// host stop servicing the old ring and renegotiate from scratch when the channel is opened again? Before the fix to
// `discover_channels` it did neither: `Monitor::channels` was only ever pushed to, so an IC channel (and the engine's
// negotiated state) outlived the guest's CLOSE and a reopened relid was skipped as "already present".
mod ic_channel_close {
    use super::*;
    use crate::assemble::GuestDialect;
    use hypervkit_ic::engine::EngineConfig;
    use hypervkit_ic::pipe_packet;
    use hypervkit_ic::proto::{self as ic, IcHeader};
    use hypervkit_vmbus_protocol::Ring;

    const HB: u32 = 1;
    const MS: fn(u64) -> Duration = Duration::from_millis;

    struct Rig {
        m: Monitor,
        hv: Fake,
        clock: Arc<ManualClock>,
        send: Ring,
        recv: Ring,
    }

    fn windows() -> VmConfig {
        VmConfig {
            dialect: GuestDialect::Windows,
            ic_engine_config: EngineConfig {
                heartbeat_interval_ms: 1_000,
                heartbeat_miss_limit: 3,
                ..EngineConfig::default()
            },
            ..VmConfig::default()
        }
    }

    fn connect(m: &mut Monitor, hv: &Fake) {
        guest_posts(m, hv, 0, &contact(0));
        guest_posts(m, hv, 0, &message::request_offers());
    }

    fn open_heartbeat_ring(m: &mut Monitor, hv: &Fake, with_gpadl: bool) {
        if with_gpadl {
            let pfns: Vec<u64> = (0x30..0x38).collect();
            for payload in message::gpadl_messages(HB, 0xe1, &pfns).unwrap() {
                guest_posts(m, hv, 0, &payload);
            }
        }
        guest_posts(m, hv, 0, &open(HB, 0xe1, 0));
    }

    fn rig(config: &VmConfig) -> Rig {
        let hv = Fake::new(1);
        let (mut m, clock) = monitor(1);
        m.configure_services(config);
        connect(&mut m, &hv);
        open_heartbeat_ring(&mut m, &hv, true);
        let (send, recv) = m.host.rings(HB).unwrap();
        Rig {
            m,
            hv,
            clock,
            send,
            recv,
        }
    }

    impl Rig {
        fn advance(&mut self, ms: u64) {
            self.clock.advance(MS(ms));
            self.m.service(&self.hv, WakeReason::Timer);
        }

        /// What the host has written to the (old or new) guest receive ring since the last call.
        fn host_wrote(&mut self) -> Vec<(IcHeader, Vec<u8>)> {
            self.recv
                .read(&mut Mem(&mut self.m.memory))
                .iter()
                .map(|packet| {
                    let body = &packet[24..];
                    let header = IcHeader::parse_prefix(body).unwrap();
                    let end = ic::HEADER_SIZE + usize::from(header.payload_size);
                    (header, body[ic::HEADER_SIZE..end].to_vec())
                })
                .collect()
        }

        /// The guest answers the host's negotiation request, as a Windows guest would, and the host takes it.
        fn answer_negotiation(&mut self) {
            let wrote = self.host_wrote();
            let (request, payload) = wrote
                .iter()
                .find(|(h, _)| h.msg_type == ic::NEGOTIATE_TYPE)
                .expect("a negotiation request")
                .clone();
            let (frames, messages) = ic::negotiate::parse(&payload).unwrap();
            let frame = ic::negotiate::pick_highest(&frames, &frames).unwrap();
            let message = ic::negotiate::pick_highest(&messages, &messages).unwrap();
            let reply = ic::negotiate::build(&[frame], &[message]).unwrap();
            let header = request.reply(u16::try_from(reply.len()).unwrap(), 0);
            let bytes = ic::write_packet(&header, &reply).unwrap();
            assert!(
                self.send
                    .write(&mut Mem(&mut self.m.memory), &pipe_packet(&bytes))
            );
            self.m.service(&self.hv, WakeReason::Timer);
        }

        /// The guest closes the channel and, as a real one does, leaves the old ring empty and its indices equal.
        fn close(&mut self) {
            guest_posts(&mut self.m, &self.hv, 0, &message::close(HB));
            let _ = self.host_wrote();
        }

        /// The guest reopens the heartbeat channel on the same ring memory and takes a fresh pair of rings.
        fn reopen(&mut self, with_gpadl: bool) {
            open_heartbeat_ring(&mut self.m, &self.hv, with_gpadl);
            let (send, recv) = self.m.host.rings(HB).unwrap();
            self.send = send;
            self.recv = recv;
        }
    }

    #[test]
    fn linux_a_close_before_the_negotiation_leaves_the_closed_ring_untouched() {
        let mut r = rig(&VmConfig::default());
        assert_eq!(r.m.channels.len(), 1);
        r.close();
        r.advance(1_500);
        assert!(r.m.channels.is_empty(), "the closed IC channel is dropped");
        assert!(
            r.host_wrote().is_empty(),
            "nothing is written into a ring the guest closed"
        );
    }

    #[test]
    fn linux_a_reopened_heartbeat_channel_is_renegotiated_from_scratch() {
        let mut r = rig(&VmConfig::default());
        r.advance(400);
        assert_eq!(r.host_wrote().len(), 1, "the first negotiation request");
        assert_eq!(r.m.channels[0].stage, 1);
        r.close();
        r.reopen(false);
        assert_eq!(r.m.channels.len(), 1);
        assert_eq!(r.m.channels[0].stage, 0, "a fresh channel, not the old one");
        r.advance(400);
        let wrote = r.host_wrote();
        assert_eq!(wrote.len(), 1, "a new negotiation request after the reopen");
        assert_eq!(wrote[0].0.msg_type, ic::NEGOTIATE_TYPE);
    }

    #[test]
    fn linux_an_unload_then_a_new_connection_renegotiates_the_channel() {
        let mut r = rig(&VmConfig::default());
        r.advance(400);
        assert_eq!(r.host_wrote().len(), 1);
        guest_posts(&mut r.m, &r.hv, 0, &message::unload());
        let _ = r.host_wrote();
        assert!(r.m.channels.is_empty(), "UNLOAD drops the IC channels");
        r.advance(1_500);
        assert!(r.host_wrote().is_empty(), "nothing after the UNLOAD");
        connect(&mut r.m, &r.hv);
        r.reopen(true);
        assert_eq!(r.m.channels[0].stage, 0);
        r.advance(400);
        let wrote = r.host_wrote();
        assert_eq!(wrote.len(), 1);
        assert_eq!(wrote[0].0.msg_type, ic::NEGOTIATE_TYPE);
    }

    #[test]
    fn windows_engine_a_close_stops_the_heartbeats_into_the_old_ring() {
        let mut r = rig(&windows());
        r.advance(400);
        r.answer_negotiation();
        r.advance(1);
        assert!(
            r.host_wrote()
                .iter()
                .any(|(h, _)| h.msg_type == ic::heartbeat::MESSAGE_TYPE),
            "the engine sends a heartbeat once negotiated"
        );
        r.close();
        for _ in 0..4 {
            r.advance(1_100);
            assert!(
                r.host_wrote().is_empty(),
                "a heartbeat was written into the closed ring"
            );
        }
        assert!(r.m.channels.is_empty());
        let engine = r.m.report(Ending::Deadline, Duration::ZERO).engine.unwrap();
        assert_eq!(
            engine.send_failed, 0,
            "the engine was told, not left to fail"
        );
    }

    #[test]
    fn windows_engine_a_reopened_heartbeat_channel_renegotiates_and_beats_again() {
        let mut r = rig(&windows());
        r.advance(400);
        r.answer_negotiation();
        r.advance(1_100);
        let _ = r.host_wrote();
        r.close();
        r.advance(1_100);
        r.reopen(false);
        r.advance(400);
        // `answer_negotiation` finds the new negotiation request in the reopened ring or fails.
        r.answer_negotiation();
        r.advance(1_100);
        assert!(
            r.host_wrote()
                .iter()
                .any(|(h, _)| h.msg_type == ic::heartbeat::MESSAGE_TYPE),
            "heartbeats resume on the renegotiated channel"
        );
    }

    #[test]
    fn windows_engine_an_unload_stops_the_heartbeats_and_a_new_connection_renegotiates() {
        let mut r = rig(&windows());
        r.advance(400);
        r.answer_negotiation();
        r.advance(1);
        let _ = r.host_wrote();
        guest_posts(&mut r.m, &r.hv, 0, &message::unload());
        let _ = r.host_wrote();
        for _ in 0..3 {
            r.advance(1_100);
            assert!(
                r.host_wrote().is_empty(),
                "a heartbeat was written after the UNLOAD"
            );
        }
        connect(&mut r.m, &r.hv);
        r.reopen(true);
        r.advance(400);
        let wrote = r.host_wrote();
        assert_eq!(wrote.len(), 1, "{wrote:?}");
        assert_eq!(wrote[0].0.msg_type, ic::NEGOTIATE_TYPE);
    }
}
// ---- END guest-closes-an-IC-channel tests ----

// ---- BEGIN round 4 survivors (docs/mutation-audit-round4-2026-12-20.md): channels.rs and synthdev_wiring.rs ----
mod survivors4_channels {
    use super::*;

    // channels.rs:156 `*relid == channel.relid` -> `!=` (retain polarity) and channels.rs:163 drop `channel_vp.remove`:
    // the guest closes one of two open IC channels. The other keeps its channel, its processor and its service; the
    // closed one loses all three and says so once.
    #[test]
    fn closing_one_of_two_ic_channels_keeps_the_other_and_forgets_the_closed_ones_processor() {
        let hv = Fake::new(2);
        let (mut m, _) = monitor(2);
        m.configure_services(&VmConfig::default());
        guest_posts(&mut m, &hv, 0, &contact(0));
        for (relid, handle, first) in [(1u32, 0xe1u32, 0x30u64), (2, 0xe2, 0x40)] {
            let pfns: Vec<u64> = (first..first + 8).collect();
            for payload in message::gpadl_messages(relid, handle, &pfns).unwrap() {
                guest_posts(&mut m, &hv, 0, &payload);
            }
        }
        guest_posts(&mut m, &hv, 0, &open(1, 0xe1, 1));
        guest_posts(&mut m, &hv, 0, &open(2, 0xe2, 0));
        let relids = |m: &Monitor| m.channels.iter().map(|c| c.relid).collect::<Vec<u32>>();
        assert_eq!(relids(&m), [1, 2]);
        assert_eq!(m.channel_vp.get(&1), Some(&1));
        assert_eq!(m.channel_vp.get(&2), Some(&0));

        guest_posts(&mut m, &hv, 0, &message::close(1));
        assert_eq!(relids(&m), [2], "only the closed channel is dropped");
        assert_eq!(m.channels[0].kind, IcKind::TimeSync);
        assert_eq!(m.channel_vp.get(&1), None, "the closed channel's processor");
        assert_eq!(m.channel_vp.get(&2), Some(&0), "the open channel keeps its");
        assert_eq!(
            log_count(&m, "channel 1 closed; Heartbeat service dropped"),
            1
        );
        assert_eq!(log_count(&m, "channel 2 closed"), 0);
    }
}

mod survivors4_display {
    use super::*;
    use crate::assemble::{GuestDialect, MAX_QUEUED_EVENTS};
    use hypervkit_vmui::proto::hid::KeyInfo;
    use hypervkit_vmui::video::Mode;

    fn rig() -> (Monitor, Fake, [(Ring, Ring); 3]) {
        let hv = Fake::new(1);
        let (mut m, _) = monitor(1);
        m.configure_services(&VmConfig {
            dialect: GuestDialect::Windows,
            windows_display: true,
            ..VmConfig::default()
        });
        let ids: Vec<u32> = m.probes.iter().map(|id| id.0).collect();
        assert_eq!(ids.len(), 3);
        guest_posts(&mut m, &hv, 0, &contact(0));
        let rings: Vec<(Ring, Ring)> = ids
            .iter()
            .zip([0x40u64, 0x50, 0x60])
            .map(|(&relid, first)| {
                let handle = 0x100 + relid;
                let pfns: Vec<u64> = (first..first + 8).collect();
                for payload in message::gpadl_messages(relid, handle, &pfns).unwrap() {
                    guest_posts(&mut m, &hv, 0, &payload);
                }
                guest_posts(&mut m, &hv, 0, &open(relid, handle, 0));
                split_gpadl(&pfns, 4).unwrap()
            })
            .collect();
        let rings: [(Ring, Ring); 3] = rings.try_into().ok().unwrap();
        (m, hv, rings)
    }

    fn le32(v: u32) -> [u8; 4] {
        v.to_le_bytes()
    }

    fn vmsg(kind: u32, body: &[u8]) -> Vec<u8> {
        let mut m = le32(kind).to_vec();
        m.extend_from_slice(&le32(u32::try_from(8 + body.len()).unwrap()));
        m.extend_from_slice(body);
        m
    }

    fn ask(m: &mut Monitor, send: &Ring, txid: u64, payload: &[u8]) {
        assert!(send.write_packet(&mut Mem(&mut m.memory), 6, txid, 1, payload));
    }

    fn drain(m: &mut Monitor, recv: &Ring) -> usize {
        recv.read(&mut Mem(&mut m.memory)).len()
    }

    // synthdev_wiring.rs:235 and :236 drop `s.vram_gpa = ...` / `s.mode = ...` in `VideoProbe::publish`: the real
    // message sequence (version, VRAM location, situation update) is visible in the report's `vram_gpa` and `mode`.
    #[test]
    fn the_video_probe_publishes_the_vram_address_and_the_mode() {
        let (mut m, hv, rings) = rig();
        ask(&mut m, &rings[0].0, 1, &vmsg(1, &le32(0x0005_0003)));
        let mut vram = 0u64.to_le_bytes().to_vec();
        vram.push(1);
        vram.extend_from_slice(&0x1000_0000u64.to_le_bytes());
        ask(&mut m, &rings[0].0, 2, &vmsg(3, &vram));
        let mut sit = 0u64.to_le_bytes().to_vec();
        sit.push(1);
        sit.push(1);
        sit.extend_from_slice(&le32(0));
        sit.push(0x20);
        for value in [640u32, 480, 2560] {
            sit.extend_from_slice(&le32(value));
        }
        ask(&mut m, &rings[0].0, 3, &vmsg(5, &sit));
        m.service(&hv, WakeReason::Poll);
        let d = m.report(Ending::Deadline, Duration::ZERO).display.unwrap();
        assert_eq!(d.vram_gpa, Some(0x1000_0000));
        assert_eq!(
            d.mode,
            Some(Mode {
                active: true,
                vram_offset: 0,
                width: 640,
                height: 480,
                pitch: 2560,
            })
        );
    }

    // synthdev_wiring.rs:211 drop `s.events_dropped = ...` in `DisplayInput::key`: only keys are sent.
    #[test]
    fn a_full_key_queue_counts_the_dropped_event() {
        let (m, _hv, _rings) = rig();
        let input = m.display_input().unwrap();
        for _ in 0..MAX_QUEUED_EVENTS {
            assert!(input.key(4, KeyInfo::default()));
        }
        assert!(!input.key(4, KeyInfo::default()));
        let d = m.report(Ending::Deadline, Duration::ZERO).display.unwrap();
        assert_eq!(d.events_dropped, 1);
        assert_eq!(d.events_queued, 32);
        assert!(!input.key(4, KeyInfo::default()));
        let d = m.report(Ending::Deadline, Duration::ZERO).display.unwrap();
        assert_eq!(d.events_dropped, 2);
    }

    // synthdev_wiring.rs:60 `MAX_EVENTS_PER_POLL` 8 -> 9: the literal. 20 pointer reports and 20 key events arrive as
    // 8, 8 and 4 per poll.
    #[test]
    fn a_poll_delivers_at_most_eight_events_per_device() {
        let (mut m, hv, rings) = rig();
        let mut hid = [le32(0), le32(4), le32(0x0002_0000)].concat();
        hid.resize(16, 0);
        ask(&mut m, &rings[1].0, 1, &hid);
        ask(
            &mut m,
            &rings[2].0,
            1,
            &[le32(1), le32(0x0001_0000)].concat(),
        );
        m.service(&hv, WakeReason::Poll);
        let mut ack = [le32(3), le32(1)].concat();
        ack.resize(16, 0);
        assert!(
            rings[1]
                .0
                .write_packet(&mut Mem(&mut m.memory), 6, 0, 0, &ack)
        );
        m.service(&hv, WakeReason::Poll);
        let _ = drain(&mut m, &rings[1].1);
        let _ = drain(&mut m, &rings[2].1);
        let input = m.display_input().unwrap();
        for n in 0..20u16 {
            assert!(input.pointer(0, n, 0, 0));
            assert!(input.key(n + 1, KeyInfo::default()));
        }
        let mut pointer = Vec::new();
        let mut keys = Vec::new();
        for _ in 0..3 {
            m.service(&hv, WakeReason::Poll);
            pointer.push(drain(&mut m, &rings[1].1));
            keys.push(drain(&mut m, &rings[2].1));
        }
        assert_eq!(pointer, [8, 8, 4]);
        assert_eq!(keys, [8, 8, 4]);
    }
}
// ---- END round 4 survivors: channels.rs and synthdev_wiring.rs ----

// ---- the legacy network card through the monitor (docs/targets/legacy.md 16.32 steps 3 to 5) ----
#[cfg(feature = "legacy-nic")]
mod legacy_nic {
    use super::*;
    use crate::legacy_pci::{E1000_MEM_BASE, LegacyLink, LegacyNicKind, LegacyPci};
    use hypervkit_nic_legacy::e1000 as e;
    use std::collections::VecDeque;

    #[derive(Default)]
    struct Wire {
        sent: Vec<Vec<u8>>,
        inbox: VecDeque<Vec<u8>>,
    }

    struct Link(Arc<Mutex<Wire>>);

    impl LegacyLink for Link {
        fn send(&mut self, frame: &[u8]) -> bool {
            self.0.lock().unwrap().sent.push(frame.to_vec());
            true
        }

        fn take(&mut self) -> Option<Vec<u8>> {
            self.0.lock().unwrap().inbox.pop_front()
        }
    }

    fn frame(tag: u8) -> Vec<u8> {
        let mut f = vec![0xff; 6];
        f.extend_from_slice(&[0x02, 0, 0, 0, 0, tag, 0x08, 0x00]);
        f.resize(60, tag);
        f
    }

    fn setup() -> (Monitor, Arc<Mutex<Wire>>) {
        let (mut m, clock) = monitor(1);
        m.chipset = Some(Box::new(
            ChipsetHost::new(clock, 1_800_000_000)
                .with_legacy(None, &[])
                .with_nic_irq(11),
        ));
        let mut pci =
            LegacyPci::new(LegacyNicKind::E1000, [0x52, 0x54, 0, 0x12, 0x34, 0x56]).unwrap();
        let wire = Arc::new(Mutex::new(Wire::default()));
        pci.attach_link(Box::new(Link(wire.clone())));
        m.bus.set_legacy_pci(pci);
        // The usual PC/AT 8259 programming: master base 0x20, slave base 0x28, everything unmasked.
        let acc = IoAccess {
            write: true,
            size: 1,
        };
        let chipset = m.chipset.as_mut().unwrap().host_mut();
        for (port, value) in [
            (0x20u16, 0x11u64),
            (0x21, 0x20),
            (0x21, 0x04),
            (0x21, 0x01),
            (0xa0, 0x11),
            (0xa1, 0x28),
            (0xa1, 0x02),
            (0xa1, 0x01),
            (0x21, 0),
            (0xa1, 0),
        ] {
            chipset.port_io(port, acc, value);
        }
        (m, wire)
    }

    fn wr(m: &mut Monitor, reg: u32, value: u32) {
        assert!(m.mmio_store(E1000_MEM_BASE + u64::from(reg), 4, u64::from(value)));
    }

    /// The guest's driver programs the rings through the memory BAR, kicks the transmit tail, and receives a frame; the
    /// interrupt it asked for reaches the platform as the slave's vector 0x2b.
    #[test]
    fn a_guest_sends_and_receives_through_the_bar_and_gets_its_interrupt() {
        let (mut m, wire) = setup();
        let hv = Fake::new(1);
        // Transmit: one descriptor at 0x1000 for a frame at 0x10000.
        let f = frame(1);
        assert!(m.memory.write(0x1_0000, &f));
        let mut d = [0u8; 16];
        d[..8].copy_from_slice(&0x1_0000u64.to_le_bytes());
        d[8..10].copy_from_slice(&u16::try_from(f.len()).unwrap().to_le_bytes());
        d[11] = e::CMD_EOP | e::CMD_IFCS | e::CMD_RS;
        assert!(m.memory.write(0x1000, &d));
        wr(&mut m, e::TDBAL, 0x1000);
        wr(&mut m, e::TDLEN, 8 * 16);
        wr(&mut m, e::TCTL, e::TCTL_EN);
        wr(&mut m, e::TDT, 1);
        // Receive ring: eight buffers from 0x20000, seven posted.
        for slot in 0..8u64 {
            let mut r = [0u8; 16];
            r[..8].copy_from_slice(&(0x2_0000 + slot * 0x800).to_le_bytes());
            assert!(
                m.memory
                    .write(0x2000 + usize::try_from(slot).unwrap() * 16, &r)
            );
        }
        wr(&mut m, e::RDBAL, 0x2000);
        wr(&mut m, e::RDLEN, 8 * 16);
        wr(&mut m, e::RCTL, e::RCTL_EN | e::RCTL_BAM);
        wr(&mut m, e::RDT, 7);
        wr(&mut m, e::IMS, e::INT_RXT0);
        wire.lock().unwrap().inbox.push_back(frame(2));
        m.deliver_chipset(&hv);
        assert_eq!(wire.lock().unwrap().sent, vec![f]);
        let vectors: Vec<u32> = hv
            .interrupts
            .lock()
            .unwrap()
            .iter()
            .map(|c| c.vector)
            .collect();
        assert_eq!(vectors, [0x2b], "RXT0 became IRQ 11 on the slave");
        let mut got = [0u8; 60];
        assert!(
            m.memory
                .read(0x2_0000, 60)
                .map(|b| got.copy_from_slice(&b))
                .is_some()
        );
        assert_eq!(got.to_vec(), frame(2));
        // The handler reads ICR (clearing the cause) and the line falls: no second interrupt after the EOI.
        assert_ne!(
            m.mmio_load(E1000_MEM_BASE + u64::from(e::ICR), 4).unwrap() & u64::from(e::INT_RXT0),
            0
        );
        let chipset = m.chipset.as_mut().unwrap().host_mut();
        chipset.port_io(
            0xa0,
            IoAccess {
                write: true,
                size: 1,
            },
            0x20,
        );
        chipset.port_io(
            0x20,
            IoAccess {
                write: true,
                size: 1,
            },
            0x20,
        );
        m.deliver_chipset(&hv);
        assert_eq!(hv.interrupts.lock().unwrap().len(), 1);
    }

    /// A frame the card transmits runs the network pump on the same pass, and what the pump answers with reaches the
    /// card's ring before the pass ends; a pass with nothing sent does not run it.
    #[test]
    fn a_transmitted_frame_runs_the_network_pump_at_once_and_an_idle_pass_does_not() {
        let (mut m, wire) = setup();
        let hv = Fake::new(1);
        let calls = Arc::new(Mutex::new(0u32));
        m.net_pump = Some(crate::vm::NetPump::new({
            let (calls, wire) = (calls.clone(), wire.clone());
            move |_| {
                *calls.lock().unwrap() += 1;
                wire.lock().unwrap().inbox.push_back(frame(9));
            }
        }));
        for slot in 0..8u64 {
            let mut r = [0u8; 16];
            r[..8].copy_from_slice(&(0x2_0000 + slot * 0x800).to_le_bytes());
            assert!(
                m.memory
                    .write(0x2000 + usize::try_from(slot).unwrap() * 16, &r)
            );
        }
        wr(&mut m, e::RDBAL, 0x2000);
        wr(&mut m, e::RDLEN, 8 * 16);
        wr(&mut m, e::RCTL, e::RCTL_EN | e::RCTL_BAM);
        wr(&mut m, e::RDT, 7);
        m.deliver_chipset(&hv);
        assert_eq!(*calls.lock().unwrap(), 0, "nothing was sent");
        let f = frame(1);
        assert!(m.memory.write(0x1_0000, &f));
        let mut d = [0u8; 16];
        d[..8].copy_from_slice(&0x1_0000u64.to_le_bytes());
        d[8..10].copy_from_slice(&u16::try_from(f.len()).unwrap().to_le_bytes());
        d[11] = e::CMD_EOP | e::CMD_IFCS | e::CMD_RS;
        assert!(m.memory.write(0x1000, &d));
        wr(&mut m, e::TDBAL, 0x1000);
        wr(&mut m, e::TDLEN, 8 * 16);
        wr(&mut m, e::TCTL, e::TCTL_EN);
        wr(&mut m, e::TDT, 1);
        m.deliver_chipset(&hv);
        assert_eq!(*calls.lock().unwrap(), 1);
        assert_eq!(wire.lock().unwrap().sent, vec![f]);
        let got = m.memory.read(0x2_0000, 60).expect("guest memory");
        assert_eq!(got.clone(), frame(9), "the answer arrived on the same pass");
    }

    #[test]
    fn a_memory_access_the_card_does_not_decode_is_still_refused() {
        let (mut m, _) = setup();
        assert_eq!(m.mmio_load(0xD000_0000, 4), None);
        assert!(!m.mmio_store(0xD000_0000, 4, 0));
    }

    /// The run report carries one line for the card, and only when there is one.
    #[test]
    fn the_report_has_a_line_for_the_card_and_only_with_a_card() {
        let (m, _) = setup();
        let r = m.report(Ending::Deadline, Duration::ZERO);
        let log = r.chipset.expect("a chipset").log;
        assert_eq!(
            log.iter().filter(|l| l.starts_with("legacy nic: ")).count(),
            1,
            "{log:?}"
        );
        assert_eq!(
            log.iter()
                .filter(|l| l.starts_with("legacy nic trace:"))
                .count(),
            1,
            "{log:?}"
        );
        let (mut bare, clock) = monitor(1);
        bare.chipset = Some(Box::new(
            ChipsetHost::new(clock, 1_800_000_000).with_legacy(None, &[]),
        ));
        let log = bare
            .report(Ending::Deadline, Duration::ZERO)
            .chipset
            .unwrap()
            .log;
        assert!(!log.iter().any(|l| l.starts_with("legacy nic")), "{log:?}");
    }
}

/// Writes the u32 at `offset` of `ring`'s header page, as the guest does.
fn guest_sets(m: &mut Monitor, ring: &Ring, offset: u64, value: u32) {
    let at = ring.pages()[0] * 4096 + offset;
    assert!(hypervkit_mem::GuestMemory::write(
        &mut Mem(&mut m.memory),
        at,
        &value.to_le_bytes()
    ));
}

#[test]
fn a_guest_waiting_for_room_in_its_send_ring_is_signalled_though_nothing_is_replied() {
    let hv = Fake::new(1);
    let (mut m, _) = probe_monitor();
    let (send, _) = open_probe(&mut m, &hv, 3, 0x40, 4);
    // One data page a side. The guest says it uses the pending send size and waits for 1600 bytes.
    guest_sets(&mut m, &send, 0x40, 1);
    guest_sets(&mut m, &send, 0xc, 1600);
    for txid in [1, 2] {
        guest_writes(&mut m, &send, txid, &[0x5a; 1500]);
    }
    m.service(&hv, WakeReason::Poll);
    assert_eq!(
        std::mem::take(&mut *hv.signals.lock().unwrap()),
        [(0, 2, 3)]
    );
    // There was room for that much before this packet, so the guest waits for nothing and is left alone.
    guest_writes(&mut m, &send, 3, &[0x5a; 100]);
    m.service(&hv, WakeReason::Poll);
    assert!(hv.signals.lock().unwrap().is_empty());
}
