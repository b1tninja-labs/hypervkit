//! Tests of the monitor and of the thread layout of [`run_vps`] against a scripted [`Hypervisor`]: no partition is created.

use super::*;
use crate::clock::ManualClock;
use hvworker_vmbus::message::{self, InitiateContact, Open};
use std::sync::Mutex;
use std::sync::atomic::AtomicU32;

const RAM: usize = 1 << 20;
/// A guest page the tests put HvPostMessage inputs in.
const INPUT_GPA: u64 = 0x1000;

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
            opened + crate::services::NEGOTIATE_DELAY + Duration::from_nanos(1),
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
    assert!(
        elapsed < deadline + Duration::from_millis(100),
        "ended {elapsed:?} after a {deadline:?} deadline"
    );
    assert_eq!(m.wake_counts.total(), 0);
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
    // message queued for processor 0, far sooner than the 5 s deadline.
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
            std::thread::sleep(Duration::from_millis(30));
            let woken = Instant::now();
            waker.push(b"hi");
            wait_until("the queued message to be posted", || {
                !hv.posts.lock().unwrap().is_empty()
            });
            woken.elapsed()
        });
        let ending = run_vps(hv, &mut m, started, Duration::from_millis(400));
        assert_eq!(ending, Ending::Deadline);
        helper.join().unwrap()
    });
    assert!(latency < Duration::from_millis(200), "{latency:?}");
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
    let ring = |first: u64| hvworker_vmbus::Ring::new((first..first + 4).collect()).unwrap();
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
    m.chipset = Some(ChipsetHost::new(clock.clone(), 1_800_000_000));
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
    assert_eq!(m.chipset.as_ref().unwrap().report().rtc_accesses, 2);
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
    assert_eq!(m.chipset.as_ref().unwrap().report().refused, 10);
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
    assert_eq!(sent[0].trigger_mode, hvworker_sys::TriggerMode::Edge);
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
    let report = m.chipset.as_ref().unwrap().report();
    assert_eq!(report.request_failures, 1);
}

#[test]
fn an_apic_eoi_exit_reaches_the_chipset_when_there_is_one_and_ends_the_run_when_there_is_not() {
    let (mut m, _) = chipset_monitor(1);
    let hv = Fake::new(1);
    let eoi = with_word(exit(EXIT_APIC_EOI, 0x300), 0, 0x60);
    assert_eq!(m.handle_exit(&hv, 0, &eoi), Step::Continue);
    assert_eq!(m.chipset.as_ref().unwrap().report().eois, 1);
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

use hvworker_vmbus::probe::{MAX_PROBE_BYTES, MAX_PROBE_PACKETS};
use hvworker_vmbus::ring::{Ring, split_gpadl};
use hvworker_vmbus::{Packet, Reply};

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
        target_vcpu: 0,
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
