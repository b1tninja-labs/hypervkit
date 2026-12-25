//! The `Control` seam against a scripted, recording [`Hypervisor`]: no partition is created.

use super::super::run_loop::{run_vps, run_vps_limited};
use super::super::{Ending, Hypervisor, Monitor, Request};
use super::{
    Command, ConsoleCursor, ControlConfig, Event, MAX_PENDING_EVENTS, Ring, RunState, StopMode,
};
use crate::clock::SystemClock;
use crate::follow::Stream;
use hypervkit_whv::{
    EXIT_HALT, EXIT_IO_PORT, ExitContext, GuestMemory, HResult, RegisterValue, Run,
};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

fn exit(reason: u32, rip: u64) -> ExitContext {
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

/// A serial-port byte write (`out 0x3f8`).
fn out_byte(byte: u8, rip: u64) -> ExitContext {
    let mut e = exit(EXIT_IO_PORT, rip);
    e.union_words[2] = 3 << 32;
    e.port = 0x3f8;
    e.union_words[4] = u64::from(byte);
    e
}

/// Records every call the monitor makes; each processor runs a script and then blocks in `run_once` until cancelled.
/// Counts its own drops, so a test can see when the "partition" is released.
struct Rec {
    script: Mutex<Vec<VecDeque<Result<Run, HResult>>>>,
    cancelled: Vec<AtomicBool>,
    calls: Mutex<Vec<String>>,
    drops: Arc<AtomicU32>,
    /// Whether processor `n` is inside `run_once` now.
    inside: Vec<AtomicBool>,
    /// While set, processor `n`'s `run_once` waits (ignoring a cancel) before it hands out its next scripted result.
    hold: Vec<AtomicBool>,
}

impl Rec {
    fn new(cpus: usize, drops: Arc<AtomicU32>) -> Self {
        Self {
            script: Mutex::new(vec![VecDeque::new(); cpus]),
            cancelled: (0..cpus).map(|_| AtomicBool::new(false)).collect(),
            calls: Mutex::new(Vec::new()),
            drops,
            inside: (0..cpus).map(|_| AtomicBool::new(false)).collect(),
            hold: (0..cpus).map(|_| AtomicBool::new(false)).collect(),
        }
    }

    fn script(self, vp: usize, runs: Vec<Result<Run, HResult>>) -> Self {
        self.script.lock().unwrap()[vp] = runs.into();
        self
    }

    fn note(&self, what: String) {
        self.calls.lock().unwrap().push(what);
    }

    fn calls(&self) -> Vec<String> {
        self.calls.lock().unwrap().clone()
    }
}

impl Rec {
    fn run_once_inner(&self, vp: u32) -> Result<Run, HResult> {
        let limit = Instant::now() + Duration::from_secs(10);
        while self.hold[vp as usize].load(Ordering::Acquire) {
            // An error, not a panic: a processor thread that panics never says `Gone`, and the run would not end.
            if Instant::now() > limit {
                return Err(HResult(-1));
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        if let Some(next) = self.script.lock().unwrap()[vp as usize].pop_front() {
            return next;
        }
        loop {
            if self.cancelled[vp as usize].swap(false, Ordering::AcqRel) {
                return Ok(Run::TimedOut(0));
            }
            if Instant::now() > limit {
                return Err(HResult(-1));
            }
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    fn is_inside(&self, vp: usize) -> bool {
        self.inside[vp].load(Ordering::Acquire)
    }
}

impl Drop for Rec {
    fn drop(&mut self) {
        self.drops.fetch_add(1, Ordering::AcqRel);
    }
}

impl Hypervisor for Rec {
    fn run_once(&self, vp: u32) -> Result<Run, HResult> {
        self.note(format!("run_once {vp}"));
        self.inside[vp as usize].store(true, Ordering::Release);
        let result = self.run_once_inner(vp);
        self.inside[vp as usize].store(false, Ordering::Release);
        result
    }

    fn cancel(&self, vp: u32) {
        self.note(format!("cancel {vp}"));
        self.cancelled[vp as usize].store(true, Ordering::Release);
    }

    fn set_registers(&self, vp: u32, registers: &[(u32, RegisterValue)]) -> Result<(), HResult> {
        self.note(format!("set_registers {vp} x{}", registers.len()));
        Ok(())
    }

    fn post_synic_message(&self, vp: u32, sint: u32, message: &[u8]) -> Result<(), HResult> {
        self.note(format!("post {vp} {sint} {}", message.len()));
        Ok(())
    }

    fn signal_synic_event(&self, vp: u32, sint: u8, flag: u16) -> Result<bool, HResult> {
        self.note(format!("signal {vp} {sint} {flag}"));
        Ok(true)
    }
}

fn monitor(cpus: u32) -> Monitor {
    Monitor::new(
        GuestMemory::new(1 << 16).unwrap(),
        Arc::new(SystemClock::new()),
        cpus,
    )
}

/// A default run (no seam attached) asks the hypervisor for exactly these calls, in this order. The list was recorded from
/// the run loop before the seam existed; if it changes, a default run changed.
#[test]
fn a_default_run_receives_exactly_the_calls_it_did() {
    let drops = Arc::new(AtomicU32::new(0));
    let hv = Rec::new(1, drops).script(
        0,
        vec![
            Ok(Run::Exited(out_byte(b'o', 0x100))),
            Ok(Run::Exited(out_byte(b'k', 0x101))),
            Ok(Run::Exited(exit(EXIT_HALT, 0x102))),
        ],
    );
    let mut m = monitor(1);
    let ending = run_vps(&hv, &mut m, Instant::now(), Duration::from_secs(30));
    assert_eq!(ending, Ending::Halt { rip: 0x102 });
    assert_eq!(
        hv.calls(),
        vec![
            "run_once 0",
            "set_registers 0 x2",
            "run_once 0",
            "set_registers 0 x2",
            "run_once 0",
            "cancel 0",
        ],
        "the recorded call list of a default run"
    );
}

fn wait_until(what: &str, mut condition: impl FnMut() -> bool) {
    let limit = Instant::now() + Duration::from_secs(10);
    while !condition() {
        assert!(Instant::now() < limit, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(1));
    }
}

fn three_exits() -> Vec<Result<Run, HResult>> {
    vec![
        Ok(Run::Exited(out_byte(b'o', 0x100))),
        Ok(Run::Exited(out_byte(b'k', 0x101))),
        Ok(Run::Exited(exit(EXIT_HALT, 0x102))),
    ]
}

fn plain_run_calls(deadline: Option<Duration>) -> Vec<String> {
    let hv = Rec::new(1, Arc::new(AtomicU32::new(0))).script(0, three_exits());
    let mut m = monitor(1);
    let ending = run_vps_limited(&hv, &mut m, Instant::now(), deadline);
    assert_eq!(ending, Ending::Halt { rip: 0x102 });
    hv.calls()
}

#[test]
fn a_run_with_no_deadline_makes_the_calls_a_run_with_one_makes() {
    assert_eq!(
        plain_run_calls(None),
        plain_run_calls(Some(Duration::from_secs(30)))
    );
}

#[test]
fn a_run_with_a_seam_that_is_never_used_has_the_report_of_one_without() {
    let report = |attach: bool| {
        let hv = Rec::new(1, Arc::new(AtomicU32::new(0))).script(0, three_exits());
        let mut m = monitor(1);
        let _handle = attach.then(|| m.attach_control(ControlConfig::default()));
        let ending = run_vps(&hv, &mut m, Instant::now(), Duration::from_secs(30));
        let report = m.report(ending, Duration::ZERO);
        (format!("{report:?}"), hv.calls())
    };
    assert_eq!(report(false), report(true));
}

#[test]
fn a_ring_evicts_the_oldest_bytes_and_counts_them() {
    let mut ring = Ring::new(4);
    assert_eq!(ring.push(b"ab"), 0);
    assert_eq!(ring.push(b"cdef"), 2);
    assert_eq!(ring.data.iter().copied().collect::<Vec<_>>(), b"cdef");
    // A chunk larger than the ring keeps its newest bytes and counts every other byte, held or new.
    assert_eq!(ring.push(b"0123456789"), 4 + 6);
    assert_eq!(ring.data.iter().copied().collect::<Vec<_>>(), b"6789");
    assert_eq!(ring.evicted, 12);
}

#[test]
fn a_reader_is_told_how_many_bytes_it_missed_and_only_once() {
    let mut ring = Ring::new(4);
    ring.push(b"abcd");
    let mut at = 0;
    assert_eq!(ring.read(&mut at, 2), (0, b"ab".to_vec()));
    ring.push(b"efghij");
    // The ring now holds "ghij"; the reader had taken 2 and wanted "cd" next: 4 bytes (c to f) are gone before "ghij".
    assert_eq!(ring.read(&mut at, 100), (4, b"ghij".to_vec()));
    assert_eq!(ring.read(&mut at, 100), (0, Vec::new()));
}

/// Runs `hv` on this thread with the seam attached and `act` on another thread, which gets the handle.
fn run_with_seam(
    hv: &Rec,
    ring_bytes: usize,
    deadline: Option<Duration>,
    act: impl FnOnce(&super::ControlHandle) + Send,
) -> (Ending, super::ControlHandle) {
    let mut m = monitor(u32::try_from(hv.inside.len()).unwrap());
    let handle = m.attach_control(ControlConfig { ring_bytes });
    let done = AtomicBool::new(false);
    let ending = std::thread::scope(|scope| {
        let h = handle.clone();
        scope.spawn(move || act(&h));
        // A test of a run with no deadline must not hang when it fails: a watchdog ends the run as `Failed`.
        let watch = handle.clone();
        let done_ref = &done;
        scope.spawn(move || {
            let limit = Instant::now() + Duration::from_secs(20);
            while !done_ref.load(Ordering::Acquire) && Instant::now() < limit {
                std::thread::sleep(Duration::from_millis(5));
            }
            if !done_ref.load(Ordering::Acquire) {
                let _ = watch
                    .wake
                    .send(Request::Finished(Ending::Failed("test watchdog".into())));
            }
        });
        let ending = run_vps_limited(hv, &mut m, Instant::now(), deadline);
        done.store(true, Ordering::Release);
        m.finish_control(&ending, Duration::ZERO);
        ending
    });
    (ending, handle)
}

fn console_text(events: &[Event]) -> (Vec<u8>, u64) {
    let mut bytes = Vec::new();
    let mut dropped = 0;
    for e in events {
        if let Event::ConsoleOut {
            stream: Stream::Serial,
            bytes: b,
            dropped_before,
        } = e
        {
            bytes.extend_from_slice(b);
            dropped += dropped_before;
        }
    }
    (bytes, dropped)
}

#[test]
fn console_output_overflow_is_counted_and_an_attach_learns_dropped_before() {
    let mut script: Vec<_> = b"0123456789"
        .iter()
        .zip(0x100..)
        .map(|(&b, rip)| Ok(Run::Exited(out_byte(b, rip))))
        .collect();
    script.push(Ok(Run::Exited(exit(EXIT_HALT, 0x200))));
    let hv = Rec::new(1, Arc::new(AtomicU32::new(0))).script(0, script);
    let (ending, handle) = run_with_seam(&hv, 4, None, |_| {});
    assert_eq!(ending, Ending::Halt { rip: 0x200 });
    assert_eq!(handle.stats().console_dropped, 6);
    // Attached only now: the ring replays its last 4 bytes and says 6 came before them.
    let mut cursor = handle.attach_console();
    let events = handle.drain(&mut cursor, 100);
    assert_eq!(console_text(&events), (b"6789".to_vec(), 6));
    // Nothing new, so nothing more.
    assert!(
        handle
            .drain(&mut cursor, 100)
            .iter()
            .all(|e| !matches!(e, Event::ConsoleOut { .. }))
    );
    assert!(matches!(events.last(), Some(Event::Ended(e)) if e.control.console_dropped == 6));
}

#[test]
fn the_report_carries_the_seams_counters_and_prints_them_only_when_one_is_set() {
    let mut script: Vec<_> = b"0123456789"
        .iter()
        .zip(0x100..)
        .map(|(&b, rip)| Ok(Run::Exited(out_byte(b, rip))))
        .collect();
    script.push(Ok(Run::Exited(exit(EXIT_HALT, 0x200))));
    let hv = Rec::new(1, Arc::new(AtomicU32::new(0))).script(0, script);
    let mut m = monitor(1);
    let _handle = m.attach_control(ControlConfig { ring_bytes: 4 });
    let ending = run_vps(&hv, &mut m, Instant::now(), Duration::from_secs(30));
    let report = m.report(ending, Duration::ZERO);
    assert_eq!(report.control.console_dropped, 6);
    assert_eq!(
        report.control_text(),
        "control: console bytes dropped 6, events dropped 0, pauses 0\n"
    );
    assert!(
        report
            .diagnostics()
            .contains("control: console bytes dropped 6")
    );
    // Without a seam, or with a quiet one, the field is zero and nothing is printed.
    let quiet = crate::RunReport {
        control: crate::ControlStats::default(),
        ..report
    };
    assert_eq!(quiet.control_text(), "");
    assert!(!quiet.diagnostics().contains("control:"));
    let pauses_only = crate::RunReport {
        control: crate::ControlStats {
            pauses: 1,
            ..crate::ControlStats::default()
        },
        ..quiet
    };
    assert!(pauses_only.control_text().contains("pauses 1"));
}

#[test]
fn a_reader_that_keeps_up_misses_nothing() {
    let hv = Rec::new(1, Arc::new(AtomicU32::new(0))).script(0, three_exits());
    let (_, handle) = run_with_seam(&hv, 4, None, |_| {});
    let mut cursor = ConsoleCursor::default();
    let events = handle.drain(&mut cursor, 100);
    assert_eq!(console_text(&events), (b"ok".to_vec(), 0));
    assert_eq!(handle.stats().console_dropped, 0);
}

#[test]
fn the_event_queue_is_bounded_keeps_the_newest_and_its_counter_saturates() {
    let shared = super::Shared::new(ControlConfig::default());
    let numbered = |n: usize| {
        Event::Ended(super::EndSummary {
            ending: Ending::Deadline,
            elapsed: Duration::ZERO,
            exits: n as u64,
            control: super::ControlStats::default(),
        })
    };
    for n in 0..MAX_PENDING_EVENTS + 44 {
        shared.push_event(numbered(n));
    }
    shared.push_event(Event::State(RunState::Ended));
    let (len, dropped, last, first) = shared
        .with(|i| {
            (
                i.events.len(),
                i.stats.events_dropped,
                i.events.back().cloned(),
                i.events.front().cloned(),
            )
        })
        .unwrap();
    assert_eq!(first, Some(numbered(45)), "the oldest went first");
    assert_eq!(len, MAX_PENDING_EVENTS);
    assert_eq!(dropped, 45);
    assert_eq!(last, Some(Event::State(RunState::Ended)));
    shared.with(|i| i.stats.events_dropped = u64::MAX);
    shared.push_event(Event::State(RunState::Running));
    assert_eq!(shared.stats().events_dropped, u64::MAX);
}

#[test]
fn the_console_counter_saturates() {
    let hv = Rec::new(1, Arc::new(AtomicU32::new(0))).script(0, three_exits());
    let mut m = monitor(1);
    let handle = m.attach_control(ControlConfig { ring_bytes: 1 });
    handle.shared.with(|i| i.stats.console_dropped = u64::MAX);
    run_vps(&hv, &mut m, Instant::now(), Duration::from_secs(30));
    m.finish_control(&Ending::Deadline, Duration::ZERO);
    assert_eq!(handle.stats().console_dropped, u64::MAX);
}

#[test]
fn a_forced_stop_ends_a_run_that_has_no_deadline_and_the_partition_is_released_by_drop() {
    let drops = Arc::new(AtomicU32::new(0));
    let (ending, handle) = {
        let hv = Rec::new(1, drops.clone());
        let (ending, handle) = run_with_seam(&hv, 64, None, |h| {
            std::thread::sleep(Duration::from_millis(30));
            h.send(Command::Stop(StopMode::Force));
        });
        assert_eq!(drops.load(Ordering::Acquire), 0, "released too early");
        assert!(hv.calls().iter().any(|c| c == "cancel 0"));
        (ending, handle)
    };
    assert_eq!(ending, Ending::HostStopped);
    assert_eq!(drops.load(Ordering::Acquire), 1, "released through Drop");
    let mut cursor = handle.attach_console();
    let events = handle.drain(&mut cursor, 10);
    assert!(matches!(events.last(), Some(Event::Ended(e)) if e.ending == Ending::HostStopped));
}

#[test]
fn a_run_with_a_deadline_of_zero_ends_as_deadline_so_the_stop_above_was_the_seams() {
    let hv = Rec::new(1, Arc::new(AtomicU32::new(0)));
    let mut m = monitor(1);
    let ending = run_vps_limited(&hv, &mut m, Instant::now(), Some(Duration::ZERO));
    assert_eq!(ending, Ending::Deadline);
}

#[test]
fn a_graceful_stop_asks_the_guest_then_ends_the_run_when_the_wait_runs_out() {
    let hv = Rec::new(1, Arc::new(AtomicU32::new(0)));
    let mut m = monitor(1);
    let handle = m.attach_control(ControlConfig::default());
    handle.send(Command::Stop(StopMode::Graceful {
        wait: Duration::from_millis(40),
    }));
    let started = Instant::now();
    let ending = run_vps_limited(&hv, &mut m, started, None);
    assert_eq!(ending, Ending::HostStopped);
    assert!(started.elapsed() >= Duration::from_millis(40));
    assert!(
        m.shutdown_flag.load(Ordering::Acquire),
        "the shutdown request was raised"
    );
    let mut cursor = ConsoleCursor::default();
    let states: Vec<_> = handle
        .drain(&mut cursor, 10)
        .into_iter()
        .filter_map(|e| match e {
            Event::State(s) => Some(s),
            _ => None,
        })
        .collect();
    assert_eq!(states, vec![RunState::Running, RunState::Stopping]);
}

fn run_once_calls(hv: &Rec) -> usize {
    hv.calls()
        .iter()
        .filter(|c| c.starts_with("run_once"))
        .count()
}

#[test]
fn pause_holds_the_processors_and_resume_lets_them_go_and_a_stop_ends_a_paused_run() {
    let hv = Rec::new(1, Arc::new(AtomicU32::new(0)));
    let (ending, handle) = run_with_seam(&hv, 64, None, |h| {
        h.send(Command::Pause);
        let mut cursor = ConsoleCursor::default();
        let mut seen = Vec::new();
        wait_until("the pause", || {
            seen.extend(h.drain(&mut cursor, 1));
            seen.contains(&Event::State(RunState::Paused))
        });
        // `Paused` says the processor is held already: nothing to wait for.
        assert!(!hv.is_inside(0), "a paused processor is inside run_once");
        let held = run_once_calls(&hv);
        std::thread::sleep(Duration::from_millis(60));
        assert_eq!(run_once_calls(&hv), held, "a paused processor ran again");
        h.send(Command::Resume);
        wait_until("a processor to run again", || run_once_calls(&hv) > held);
        h.send(Command::Pause);
        wait_until("the second pause", || h.stats().pauses == 2);
        // The run is paused with its processor held; a stop must still end it.
        h.send(Command::Stop(StopMode::Force));
    });
    assert_eq!(ending, Ending::HostStopped);
    assert_eq!(handle.stats().pauses, 2);
}

#[test]
fn a_stats_query_is_answered_at_a_wake_without_ending_the_run() {
    let mut script: Vec<_> = three_exits();
    script.pop(); // no halt: the run goes on
    let hv = Rec::new(1, Arc::new(AtomicU32::new(0))).script(0, script);
    let (ending, handle) = run_with_seam(&hv, 64, None, |h| {
        wait_until("the two exits", || run_once_calls(&hv) >= 3);
        h.send(Command::QueryStats);
        let mut cursor = ConsoleCursor::default();
        let mut got = None;
        wait_until("the snapshot", || {
            got = h.drain(&mut cursor, 1).into_iter().find_map(|e| match e {
                Event::Stats(s) => Some(s),
                _ => None,
            });
            got.is_some()
        });
        let mut cursor = h.attach_console();
        assert_eq!(console_text(&h.drain(&mut cursor, 10)).0, b"ok", "mid-run");
        let s = got.unwrap();
        assert_eq!((s.exits, s.serial_bytes, s.cancels), (2, 2, 0));
        h.send(Command::Stop(StopMode::Force));
    });
    assert_eq!(ending, Ending::HostStopped);
    let _ = handle;
}

#[test]
fn console_input_and_a_balloon_target_reach_the_queues_the_older_handles_feed() {
    let mut m = monitor(1);
    let handle = m.attach_control(ControlConfig::default());
    handle.send(Command::ConsoleInput(b"hi".to_vec()));
    handle.send(Command::BalloonTarget(7));
    assert_eq!(*m.input_queue.lock().unwrap(), b"hi");
    assert_eq!(*m.balloon_queue.lock().unwrap(), Some(7));
}

fn cancelled(hv: &Rec, vp: u32) -> bool {
    hv.calls().contains(&format!("cancel {vp}"))
}

fn states(events: &[Event]) -> Vec<RunState> {
    events
        .iter()
        .filter_map(|e| match e {
            Event::State(s) => Some(*s),
            _ => None,
        })
        .collect()
}

#[test]
fn an_exit_that_arrives_while_paused_is_handled_but_its_processor_is_held() {
    let script = vec![Ok(Run::Exited(out_byte(b'x', 0x100)))];
    let hv = Rec::new(1, Arc::new(AtomicU32::new(0))).script(0, script);
    hv.hold[0].store(true, Ordering::Release);
    let (ending, handle) = run_with_seam(&hv, 64, None, |h| {
        wait_until("the processor to be inside run_once", || hv.is_inside(0));
        h.send(Command::Pause);
        // The monitor has taken the pause, and the processor has not come out of the guest.
        wait_until("the cancel", || cancelled(&hv, 0));
        let mut cursor = ConsoleCursor::default();
        let mut seen = h.drain(&mut cursor, 10);
        assert_eq!(states(&seen), vec![RunState::Running], "not yet held");
        assert_eq!(h.stats().pauses, 0);
        // Now the exit comes out of the guest.
        hv.hold[0].store(false, Ordering::Release);
        wait_until("the pause", || {
            seen.extend(h.drain(&mut cursor, 10));
            seen.contains(&Event::State(RunState::Paused))
        });
        assert!(!hv.is_inside(0));
        wait_until("the exit to be handled", || {
            seen.extend(h.drain(&mut cursor, 10));
            console_text(&seen).0 == b"x"
        });
        std::thread::sleep(Duration::from_millis(40));
        assert_eq!(run_once_calls(&hv), 1, "the held processor ran again");
        h.send(Command::Resume);
        wait_until("the processor to run again", || run_once_calls(&hv) > 1);
        h.send(Command::Stop(StopMode::Force));
    });
    assert_eq!(ending, Ending::HostStopped);
    assert_eq!(handle.stats().pauses, 1);
}

#[test]
fn paused_waits_for_every_processor() {
    let hv = Rec::new(2, Arc::new(AtomicU32::new(0)));
    hv.hold[1].store(true, Ordering::Release);
    let (ending, handle) = run_with_seam(&hv, 64, None, |h| {
        wait_until("both processors to be inside run_once", || {
            hv.is_inside(0) && hv.is_inside(1)
        });
        h.send(Command::Pause);
        wait_until("processor 0 to come out", || !hv.is_inside(0));
        // Two queries answered one after the other: the monitor has made passes since processor 0 came out.
        let mut cursor = ConsoleCursor::default();
        let mut seen = Vec::new();
        for answered in 1..=2 {
            h.send(Command::QueryStats);
            wait_until("the snapshot", || {
                seen.extend(h.drain(&mut cursor, 1));
                seen.iter().filter(|e| matches!(e, Event::Stats(_))).count() == answered
            });
        }
        assert_eq!(
            states(&seen),
            vec![RunState::Running],
            "processor 1 is not held"
        );
        hv.hold[1].store(false, Ordering::Release);
        wait_until("the pause", || h.stats().pauses == 1);
        assert!(!hv.is_inside(0) && !hv.is_inside(1));
        h.send(Command::Stop(StopMode::Force));
    });
    assert_eq!(ending, Ending::HostStopped);
    let _ = handle;
}

#[test]
fn a_pause_resumed_before_the_processor_is_held_is_neither_reported_nor_counted() {
    let hv = Rec::new(1, Arc::new(AtomicU32::new(0)));
    hv.hold[0].store(true, Ordering::Release);
    let (ending, handle) = run_with_seam(&hv, 64, None, |h| {
        wait_until("the processor to be inside run_once", || hv.is_inside(0));
        h.send(Command::Pause);
        wait_until("the cancel", || cancelled(&hv, 0));
        h.send(Command::Resume);
        // A query sent after the resume is answered in the pass that takes the resume or a later one.
        h.send(Command::QueryStats);
        let mut cursor = ConsoleCursor::default();
        let mut seen = Vec::new();
        wait_until("the snapshot", || {
            seen.extend(h.drain(&mut cursor, 1));
            seen.iter().any(|e| matches!(e, Event::Stats(_)))
        });
        hv.hold[0].store(false, Ordering::Release);
        wait_until("the processor to run again", || run_once_calls(&hv) > 1);
        seen.extend(h.drain(&mut cursor, 1));
        assert_eq!(states(&seen), vec![RunState::Running]);
        h.send(Command::Stop(StopMode::Force));
    });
    assert_eq!(ending, Ending::HostStopped);
    assert_eq!(handle.stats().pauses, 0);
}
