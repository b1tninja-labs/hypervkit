//! The processor threads and the monitor's loop over them: what a thread sends, what the monitor answers, and [`run_vps`].

use super::{Ending, Hypervisor, Monitor, Step, WakeReason};
use hypervkit_whv::{ExitContext, Run, TimerResolution};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};

/// The `Rip` after the instruction that caused the exit, `None` if that is past 2^64. The exit context does not carry the
/// processor mode outside a memory-access exit, so a 32-bit guest's wrap at 2^32 is not modelled here.
pub(crate) fn next_rip(exit: &ExitContext) -> Option<u64> {
    exit.rip.checked_add(u64::from(exit.instruction_length))
}

/// The system timer period a legacy-irq run holds: 1 ms, the finest `timeBeginPeriod` grants (the PIT's 10 ms edges then
/// wake the monitor within about a millisecond).
const FINE_TIMER_PERIOD: Duration = Duration::from_millis(1);

/// Whether the run needs waits finer than the system timer period: only one with the legacy PC devices (the PIT), which is
/// what `--legacy-irq` attaches. A Linux guest and every other run keep the default period.
fn wants_fine_timer(monitor: &Monitor) -> bool {
    monitor
        .chipset
        .as_ref()
        .is_some_and(|c| c.wants_fine_timer())
}

/// A message to the monitor: from a processor thread, or from a [`ConsoleInput`].
pub(crate) enum Request {
    /// The processor exited; the monitor answers with a [`Reply`].
    Exit(u32, ExitContext),
    /// The processor's run ended without an exit and the deadline has not passed (the monitor cancels only to stop the
    /// run, so this is a stop in progress or a cancel from elsewhere); the monitor answers with a [`Reply`].
    Cancelled(u32),
    /// The processor stops for this reason and needs no answer.
    Finished(Ending),
    /// The processor's thread is ending; the last message it sends.
    Gone,
    /// Host work is ready for a device; the monitor makes a servicing pass.
    Wake(WakeReason),
    /// Nothing to service; the monitor recomputes how long to wait.
    #[cfg(test)]
    Recompute,
}

/// The monitor's answer to a processor thread.
pub(crate) enum Reply {
    Go,
    Stop,
}

/// One processor's thread: run, hand every exit to the monitor, wait for its answer. Holds no lock while in `run_once`.
/// Sends [`Request::Gone`] last, so that the monitor knows when every thread has ended.
pub(crate) fn vp_loop(
    hv: &impl Hypervisor,
    vp: u32,
    requests: &mpsc::Sender<Request>,
    replies: &mpsc::Receiver<Reply>,
    stop: &AtomicBool,
    started: Instant,
    deadline: Option<Duration>,
) {
    run_vp(hv, vp, requests, replies, stop, started, deadline);
    let _ = requests.send(Request::Gone);
}

pub(crate) fn run_vp(
    hv: &impl Hypervisor,
    vp: u32,
    requests: &mpsc::Sender<Request>,
    replies: &mpsc::Receiver<Reply>,
    stop: &AtomicBool,
    started: Instant,
    deadline: Option<Duration>,
) {
    let ask = |request: Request| {
        requests.send(request).is_ok() && matches!(replies.recv(), Ok(Reply::Go))
    };
    while !stop.load(Ordering::Acquire) {
        let carry_on = match hv.run_once(vp) {
            Ok(Run::Exited(exit)) => ask(Request::Exit(vp, exit)),
            Ok(Run::TimedOut(_)) => {
                if deadline.is_some_and(|limit| started.elapsed() >= limit) {
                    let _ = requests.send(Request::Finished(Ending::Deadline));
                    return;
                }
                ask(Request::Cancelled(vp))
            }
            Err(error) => {
                let _ = requests.send(Request::Finished(Ending::Failed(format!("{error:?}"))));
                return;
            }
        };
        if !carry_on {
            return;
        }
    }
}

/// Runs `cpus` processors, one thread each, with this thread as the monitor, until one of them ends the run or `deadline`
/// passes.
///
/// The monitor (this thread) blocks on its request channel for at most the time to the next thing that is due: the
/// deadline, or whatever [`Monitor::next_due`] names (an IC negotiation delay, a retry of a refused post, a poll for an
/// unanswered IC request). With nothing due it waits for the deadline alone. It cancels the processors once, to end the
/// run; a servicing pass needs no processor to leave `run_once`.
#[cfg(test)]
pub(crate) fn run_vps(
    hv: &impl Hypervisor,
    monitor: &mut Monitor,
    started: Instant,
    deadline: Duration,
) -> Ending {
    run_vps_limited(hv, monitor, started, Some(deadline))
}

/// [`run_vps`] with an optional deadline: `None` is a run with no limit of its own, which ends only through an exit, a
/// stop or a failure. No `Duration` is added to an `Instant` here, so there is no overflow to guard.
#[allow(clippy::too_many_lines)] // one loop over the requests; the pause and the wait are already helpers
pub(crate) fn run_vps_limited(
    hv: &impl Hypervisor,
    monitor: &mut Monitor,
    started: Instant,
    deadline: Option<Duration>,
) -> Ending {
    // A legacy-irq run waits for the next PIT edge, 10 ms apart at 100 Hz: with the system's default 15.6 ms timer period the
    // wait overshoots and a halted guest gets about 65 Hz (`docs/pit-rate-2026-12-20.md`). The finer period is held for
    // this run only and given back at its end; every other run keeps the default.
    let _fine_timer = wants_fine_timer(monitor).then(|| TimerResolution::begin(FINE_TIMER_PERIOD));
    let stop = AtomicBool::new(false);
    let cpus = monitor.cpus;
    let requests = monitor.requests.clone();
    let mut answers = Vec::new();
    let mut ending: Option<Ending> = None;
    let mut cancels = 0u32;
    // Processors the monitor holds while the run is paused (`vm::seam`), by processor number.
    let mut parked: Vec<u32> = Vec::new();
    let mut paused = false;
    std::thread::scope(|scope| {
        for vp in 0..cpus {
            let (answer, replies) = mpsc::channel();
            answers.push(answer);
            let requests = requests.clone();
            let stop = &stop;
            scope.spawn(move || vp_loop(hv, vp, &requests, &replies, stop, started, deadline));
        }
        drop(requests);
        let mut finish = |reason: Ending, ending: &mut Option<Ending>| {
            // A real reason outranks the deadline, whichever processor reported first.
            if ending.is_none() || (*ending == Some(Ending::Deadline) && reason != Ending::Deadline)
            {
                *ending = Some(reason);
            }
            if !stop.swap(true, Ordering::AcqRel) {
                for vp in 0..cpus {
                    hv.cancel(vp);
                }
                cancels += 1;
            }
        };
        let mut live = cpus;
        while live > 0 {
            monitor.pump_follow();
            let ctrl = monitor.control_poll();
            if let Some(reason) = ctrl.end {
                finish(reason, &mut ending);
            }
            hold_or_release(
                hv,
                ctrl.pause,
                &mut paused,
                &mut parked,
                &answers,
                stop.load(Ordering::Acquire),
            );
            // A pause is true only once every processor has handed back its run and waits for an answer.
            if paused && u32::try_from(parked.len()) == Ok(live) {
                monitor.control_held();
            }
            if !stop.load(Ordering::Acquire) && monitor.power_off_by_text() {
                finish(Ending::GuestPoweredOff, &mut ending);
            }
            let request = if stop.load(Ordering::Acquire) {
                // Stopping: every processor was cancelled and will say `Gone`.
                match monitor.inbox.recv() {
                    Ok(request) => request,
                    Err(_) => break,
                }
            } else {
                let received = receive(monitor, deadline, started);
                match received {
                    Ok(request) => request,
                    Err(mpsc::RecvTimeoutError::Timeout) => {
                        if deadline.is_some_and(|limit| started.elapsed() >= limit) {
                            finish(Ending::Deadline, &mut ending);
                        } else {
                            monitor.wake_if_due(hv);
                        }
                        continue;
                    }
                    Err(mpsc::RecvTimeoutError::Disconnected) => break,
                }
            };
            let (from, outcome) = match request {
                Request::Gone => {
                    live -= 1;
                    continue;
                }
                #[cfg(test)]
                Request::Recompute => continue,
                Request::Wake(reason) => {
                    if !stop.load(Ordering::Acquire) {
                        monitor.service(hv, reason);
                    }
                    continue;
                }
                Request::Finished(reason) => {
                    finish(reason, &mut ending);
                    continue;
                }
                Request::Exit(from, _) | Request::Cancelled(from)
                    if stop.load(Ordering::Acquire) =>
                {
                    send_reply(&answers, from, Reply::Stop);
                    continue;
                }
                Request::Cancelled(from) if paused => {
                    // Held: no answer until resume (or a stop).
                    parked.push(from);
                    continue;
                }
                Request::Exit(from, exit) => (from, monitor.handle_exit(hv, from, &exit)),
                Request::Cancelled(from) => {
                    monitor.service_parked(hv, WakeReason::Cancelled, Some(from));
                    (from, Step::Continue)
                }
            };
            match outcome {
                Step::Continue if paused => parked.push(from),
                Step::Continue => send_reply(&answers, from, Reply::Go),
                Step::End(reason) => {
                    finish(reason, &mut ending);
                    send_reply(&answers, from, Reply::Stop);
                }
            }
        }
        stop.store(true, Ordering::Release);
        for vp in parked.drain(..) {
            send_reply(&answers, vp, Reply::Stop);
        }
    });
    monitor.cancels += cancels;
    // Every processor has stopped, so guest memory is quiet: take what the guest wrote since the last pass (a packet
    // written just before a halt, a power-off or the deadline raises no exit, and the report would otherwise miss it).
    monitor.service_channels(hv);
    monitor.pump_net();
    monitor.pump_follow();
    ending.unwrap_or(Ending::Deadline)
}

/// Waits for the next request for at most the time to the next thing that is due or to the deadline, whichever is first;
/// with neither, until one arrives. The monitor holds a sender itself, so the channel does not close under it.
fn receive(
    monitor: &Monitor,
    deadline: Option<Duration>,
    started: Instant,
) -> Result<Request, mpsc::RecvTimeoutError> {
    let left = deadline.map(|limit| limit.saturating_sub(started.elapsed()));
    let wait = match (monitor.wait_for_due(), left) {
        (Some(due), Some(left)) => Some(due.min(left)),
        (due, left) => due.or(left),
    };
    match wait {
        Some(wait) => monitor.inbox.recv_timeout(wait),
        None => monitor
            .inbox
            .recv()
            .map_err(|_| mpsc::RecvTimeoutError::Disconnected),
    }
}

/// Applies a pause or resume and, when the run is stopping, lets every held processor go to be stopped (a stop outranks a
/// pause). A pause cancels every processor so that each one's next answer is held; a resume answers the ones held.
fn hold_or_release(
    hv: &impl Hypervisor,
    change: Option<bool>,
    paused: &mut bool,
    parked: &mut Vec<u32>,
    answers: &[mpsc::Sender<Reply>],
    stopping: bool,
) {
    if let Some(hold) = change {
        *paused = hold;
        if hold {
            for vp in 0..answers.len() {
                hv.cancel(u32::try_from(vp).unwrap_or(u32::MAX));
            }
        } else {
            for vp in parked.drain(..) {
                send_reply(answers, vp, Reply::Go);
            }
        }
    }
    if stopping {
        for vp in parked.drain(..) {
            send_reply(answers, vp, Reply::Stop);
        }
    }
}

pub(crate) fn send_reply(answers: &[mpsc::Sender<Reply>], vp: u32, reply: Reply) {
    if let Some(answer) = usize::try_from(vp).ok().and_then(|at| answers.get(at)) {
        let _ = answer.send(reply);
    }
}

#[cfg(test)]
mod timer_tests {
    use super::wants_fine_timer;
    use crate::chipset_host::ChipsetHost;
    use crate::clock::ManualClock;
    use crate::vm::Monitor;
    use hypervkit_whv::GuestMemory;
    use std::sync::Arc;

    fn monitor(chipset: Option<fn(Arc<ManualClock>) -> ChipsetHost>) -> Monitor {
        let clock = Arc::new(ManualClock::new());
        let mut m = Monitor::new(GuestMemory::new(1 << 16).unwrap(), clock.clone(), 1);
        m.chipset = chipset.map(|make| Box::new(make(clock)) as _);
        m
    }

    #[test]
    fn a_run_without_a_chipset_keeps_the_default_timer_period() {
        assert!(!wants_fine_timer(&monitor(None)));
    }

    #[test]
    fn a_run_with_the_chipset_but_no_legacy_devices_keeps_the_default_timer_period() {
        // A Linux guest: no PIT, so its timing and transcripts must not change.
        assert!(!wants_fine_timer(&monitor(Some(|c| ChipsetHost::new(
            c, 0
        )))));
    }

    #[test]
    fn a_legacy_run_holds_the_fine_timer_period() {
        assert!(wants_fine_timer(&monitor(Some(|c| {
            ChipsetHost::new(c, 0).with_legacy(None, &[])
        }))));
    }
}
