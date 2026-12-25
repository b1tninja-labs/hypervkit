//! The `Control` seam (stage H4 of `docs/hypervkit-design.md`): one handle for what another thread does to a run, and one
//! pull-based event stream for what the embedder learns, with no transport in this crate.
//!
//! **Commands in** ([`Command`]): stop (forced, or graceful with a bounded wait), pause, resume, console input, a balloon
//! target and a stats query. They reach the monitor the way [`crate::ConsoleInput`] and [`crate::BalloonControl`] already do:
//! a shared slot or flag and a [`Request::Wake`]; the four older handles are untouched and still work. **Events out**
//! ([`Event`]): the run state, console output, a stats snapshot and the end of the run, drained by the embedder with
//! [`ControlHandle::drain`]. The embedder's thread pulls; the monitor never calls into it, so a slow transport cannot slow
//! the guest.
//!
//! Everything here is opt-in: [`Vm::control`] attaches it, and a run without it executes none of this code beyond one
//! `Option` test per loop pass. The seam is read at a wake and at housekeeping, never per exit, and holds no trait object
//! (D4 of `docs/architecture-layering-2026-12-20.md`).
//!
//! # Caps (the host's choice, not observed values)
//!
//! The console ring is [`DEFAULT_RING_BYTES`] per stream (at most [`MAX_RING_BYTES`]); bytes evicted from it are counted in
//! [`ControlStats::console_dropped`]. The event queue holds [`MAX_PENDING_EVENTS`]; the oldest is evicted first, so the end
//! of the run is never the one lost, and each eviction is counted in [`ControlStats::events_dropped`]. Counters saturate.
//!
//! # Pause
//!
//! Pause is a monitor-level hold: every processor is cancelled and the monitor withholds the answer to its next exit or
//! cancel, so no processor re-enters the guest until resume. [`RunState::Paused`] is reported, and the pause counted, only
//! once every processor has handed back its run and waits for that answer; a pause resumed before then is never reported.
//! **Unconfirmed: nothing here has run it against WHP**, including that a cancel of a processor not yet running ends its
//! next run at once (if it does not, [`RunState::Paused`] waits for that processor's next exit). It is tested only against a
//! scripted [`Hypervisor`]. What the guest's clocks do across a pause is not handled (the monitor's
//! clock keeps running), and a run's deadline keeps counting while paused.

use super::{Ending, Monitor, Request, WakeReason};
#[cfg(doc)]
use crate::assemble::Vm;
use crate::follow::Stream;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;

/// Console ring size per stream when [`ControlConfig`] does not say. The host's choice.
pub const DEFAULT_RING_BYTES: usize = 64 * 1024;
/// The largest console ring per stream a [`ControlConfig`] may ask for. The host's choice.
pub const MAX_RING_BYTES: usize = 4 * 1024 * 1024;
/// Most events held for the embedder before the oldest is evicted. The host's choice.
pub const MAX_PENDING_EVENTS: usize = 256;

/// How a stop is carried out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StopMode {
    /// Ask the guest to shut down (the shutdown channel's request, if the VM has one), then end the run as
    /// [`Ending::HostStopped`] if the guest has not ended it within `wait` of the monitor's clock. A guest that powers off
    /// in time ends the run as [`Ending::GuestPoweredOff`] instead.
    Graceful {
        /// How long to wait for the guest.
        wait: Duration,
    },
    /// End the run now as [`Ending::HostStopped`]; the guest is not told.
    Force,
}

/// What another thread asks of a run ([`ControlHandle::send`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Command {
    /// Stop the run.
    Stop(StopMode),
    /// Hold every processor (see the module note: unconfirmed against WHP).
    Pause,
    /// Let the processors go again.
    Resume,
    /// Bytes for the virtio console, as [`crate::ConsoleInput::push`].
    ConsoleInput(Vec<u8>),
    /// A balloon target in 4 KiB pages, as [`crate::BalloonControl::set_target_pages`].
    BalloonTarget(u32),
    /// Take a [`StatsSnapshot`] at the monitor's next wake; it arrives as [`Event::Stats`].
    QueryStats,
}

/// Where a run is, as the seam reports it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RunState {
    /// The processors are running.
    Running,
    /// A pause took effect: the monitor holds every processor, and none is running the guest.
    Paused,
    /// A graceful stop was asked for and its wait has not run out.
    Stopping,
    /// The run is over.
    Ended,
}

/// The seam's own counters. Each saturates.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ControlStats {
    /// Console bytes evicted from a full ring ([`ControlConfig::ring_bytes`]) before every reader had them.
    pub console_dropped: u64,
    /// Events evicted from a full queue ([`MAX_PENDING_EVENTS`]).
    pub events_dropped: u64,
    /// Pauses that took effect.
    pub pauses: u64,
}

/// What the monitor counted so far, taken at a wake without ending the run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StatsSnapshot {
    /// The monitor's clock when it was taken.
    pub elapsed: Duration,
    /// Exits handled, over all processors.
    pub exits: u64,
    /// Exits handled by each processor.
    pub vp_exits: Vec<u32>,
    /// Wake-ups of the monitor.
    pub wakeups: u32,
    /// Processors cancelled to end the run.
    pub cancels: u32,
    /// Host messages dropped by a full outbox ([`crate::RunReport::outbox_dropped`]).
    pub outbox_dropped: u64,
    /// Posts the platform refused ([`crate::RunReport::post_refusals`]).
    pub post_refusals: u64,
    /// Serial bytes the guest has written, kept or not.
    pub serial_bytes: u64,
    /// Serial bytes the UART's own buffer refused ([`crate::RunReport::serial_dropped`]).
    pub serial_dropped: u64,
    /// The seam's counters.
    pub control: ControlStats,
}

/// How a run ended, for [`Event::Ended`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EndSummary {
    /// Why it ended.
    pub ending: Ending,
    /// How long it ran.
    pub elapsed: Duration,
    /// Exits handled, over all processors.
    pub exits: u64,
    /// The seam's counters at the end.
    pub control: ControlStats,
}

/// What the embedder learns ([`ControlHandle::drain`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// The run state changed.
    State(RunState),
    /// Console output. `dropped_before` is how many bytes of this stream the reader missed just before `bytes` (evicted from
    /// the ring before it read them); 0 when it missed none.
    ConsoleOut {
        /// Which device the bytes came from.
        stream: Stream,
        /// The bytes, exactly as the guest wrote them (unsanitised).
        bytes: Vec<u8>,
        /// Bytes missed immediately before `bytes`.
        dropped_before: u64,
    },
    /// The answer to [`Command::QueryStats`].
    Stats(StatsSnapshot),
    /// The run is over.
    Ended(EndSummary),
}

/// Settings for [`Vm::control`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ControlConfig {
    /// Console ring size per stream, clamped to 1 to [`MAX_RING_BYTES`].
    pub ring_bytes: usize,
}

impl Default for ControlConfig {
    fn default() -> Self {
        Self {
            ring_bytes: DEFAULT_RING_BYTES,
        }
    }
}

/// Where a reader is in the console rings: how many bytes of each stream it has taken. [`ControlHandle::attach_console`]
/// makes one that starts at the oldest byte still held.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ConsoleCursor {
    serial: u64,
    console: u64,
}

/// One stream's bounded buffer: the newest bytes, and how many older ones were evicted.
#[derive(Debug)]
struct Ring {
    data: VecDeque<u8>,
    /// Bytes ever evicted, which is also the absolute offset of the first byte held.
    evicted: u64,
    cap: usize,
}

impl Ring {
    fn new(cap: usize) -> Self {
        Self {
            data: VecDeque::new(),
            evicted: 0,
            cap,
        }
    }

    /// Appends `bytes`, evicting the oldest to stay within the cap. Returns how many bytes were evicted.
    fn push(&mut self, bytes: &[u8]) -> u64 {
        let mut gone = 0u64;
        // Only the newest `cap` bytes of an oversized chunk can be kept.
        let (skipped, keep) = bytes.split_at(bytes.len().saturating_sub(self.cap));
        gone = gone.saturating_add(skipped.len() as u64);
        self.data.extend(keep);
        let over = self.data.len().saturating_sub(self.cap);
        self.data.drain(..over);
        gone = gone.saturating_add(over as u64);
        self.evicted = self.evicted.saturating_add(gone);
        gone
    }

    /// What a reader at absolute offset `*at` gets: the bytes it missed, and up to `max` bytes. Advances `*at`.
    fn read(&self, at: &mut u64, max: usize) -> (u64, Vec<u8>) {
        let missed = self.evicted.saturating_sub(*at);
        if missed > 0 {
            *at = self.evicted;
        }
        let skip = usize::try_from(*at - self.evicted).unwrap_or(usize::MAX);
        let bytes: Vec<u8> = self.data.iter().skip(skip).take(max).copied().collect();
        *at += bytes.len() as u64;
        (missed, bytes)
    }
}

#[derive(Debug)]
struct Inner {
    serial: Ring,
    console: Ring,
    events: VecDeque<Event>,
    stats: ControlStats,
}

/// What the handle and the monitor share.
#[derive(Debug)]
pub(crate) struct Shared {
    inner: Mutex<Inner>,
    /// A graceful stop asked for and not yet taken by the monitor.
    graceful: Mutex<Option<Duration>>,
    want_paused: AtomicBool,
    stats_requested: AtomicBool,
}

impl Shared {
    fn new(config: ControlConfig) -> Self {
        let cap = config.ring_bytes.clamp(1, MAX_RING_BYTES);
        Self {
            inner: Mutex::new(Inner {
                serial: Ring::new(cap),
                console: Ring::new(cap),
                events: VecDeque::new(),
                stats: ControlStats::default(),
            }),
            graceful: Mutex::new(None),
            want_paused: AtomicBool::new(false),
            stats_requested: AtomicBool::new(false),
        }
    }

    fn with<R>(&self, f: impl FnOnce(&mut Inner) -> R) -> Option<R> {
        self.inner.lock().ok().map(|mut inner| f(&mut inner))
    }

    fn push_event(&self, event: Event) {
        self.with(|inner| {
            if inner.events.len() >= MAX_PENDING_EVENTS {
                inner.events.pop_front();
                inner.stats.events_dropped = inner.stats.events_dropped.saturating_add(1);
            }
            inner.events.push_back(event);
        });
    }

    fn stats(&self) -> ControlStats {
        self.with(|inner| inner.stats).unwrap_or_default()
    }
}

/// The handle another thread uses to command a run and to read what it reports. Cloneable. Taken from [`Vm::control`].
#[derive(Clone)]
pub struct ControlHandle {
    shared: Arc<Shared>,
    wake: mpsc::Sender<Request>,
    input_queue: Arc<Mutex<Vec<u8>>>,
    balloon_queue: Arc<Mutex<Option<u32>>>,
}

impl ControlHandle {
    /// Carries out `command`: a slot, a flag or a queue the monitor reads at its next wake, then a wake. Never blocks on the
    /// guest and never fails; a command for a device the VM lacks does nothing, as with the older handles.
    pub fn send(&self, command: Command) {
        match command {
            Command::Stop(StopMode::Force) => {
                let _ = self.wake.send(Request::Finished(Ending::HostStopped));
                return;
            }
            Command::Stop(StopMode::Graceful { wait }) => {
                if let Ok(mut slot) = self.shared.graceful.lock() {
                    *slot = Some(wait);
                }
            }
            Command::Pause => self.shared.want_paused.store(true, Ordering::Release),
            Command::Resume => self.shared.want_paused.store(false, Ordering::Release),
            Command::ConsoleInput(bytes) => {
                if let Ok(mut queue) = self.input_queue.lock() {
                    queue.extend_from_slice(&bytes);
                }
            }
            Command::BalloonTarget(pages) => {
                if let Ok(mut target) = self.balloon_queue.lock() {
                    *target = Some(pages);
                }
            }
            Command::QueryStats => self.shared.stats_requested.store(true, Ordering::Release),
        }
        let _ = self.wake.send(Request::Wake(WakeReason::Input));
    }

    /// A reader that starts at the oldest console byte still held, so what an attach receives first is the replay of the
    /// ring.
    #[must_use]
    pub fn attach_console(&self) -> ConsoleCursor {
        ConsoleCursor::default()
    }

    /// The events since the last call: first the console output `cursor` has not read (at most `max_console_bytes` per
    /// stream, each [`Event::ConsoleOut`] carrying `dropped_before`), then the queued state, stats and end events, oldest
    /// first. Several readers may each hold a cursor; the queued events go to whoever drains them first.
    pub fn drain(&self, cursor: &mut ConsoleCursor, max_console_bytes: usize) -> Vec<Event> {
        let mut out = Vec::new();
        self.shared.with(|inner| {
            for (stream, ring, at) in [
                (Stream::Serial, &inner.serial, &mut cursor.serial),
                (Stream::Console, &inner.console, &mut cursor.console),
            ] {
                let (dropped_before, bytes) = ring.read(at, max_console_bytes);
                if dropped_before > 0 || !bytes.is_empty() {
                    out.push(Event::ConsoleOut {
                        stream,
                        bytes,
                        dropped_before,
                    });
                }
            }
            out.extend(inner.events.drain(..));
        });
        out
    }

    /// The seam's counters now.
    #[must_use]
    pub fn stats(&self) -> ControlStats {
        self.shared.stats()
    }
}

/// How far a pause has got.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Pause {
    /// Not asked for.
    Off,
    /// Asked for, and not yet every processor is held, so [`RunState::Paused`] has not been reported.
    Asked,
    /// Every processor is held, and that has been reported.
    Held,
}

/// What the monitor keeps for an attached seam.
pub(crate) struct ControlState {
    shared: Arc<Shared>,
    serial_seen: usize,
    console_seen: usize,
    pause: Pause,
    stopping: bool,
    announced: bool,
    graceful_deadline: Option<Duration>,
}

/// What the run loop must do after [`Monitor::control_poll`].
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct ControlStep {
    /// End the run with this.
    pub(crate) end: Option<Ending>,
    /// The pause state changed to this.
    pub(crate) pause: Option<bool>,
}

impl Monitor {
    /// Attaches the seam (once; a second call replaces it and its history) and returns its handle.
    pub(crate) fn attach_control(&mut self, config: ControlConfig) -> ControlHandle {
        let shared = Arc::new(Shared::new(config));
        self.control = Some(ControlState {
            shared: shared.clone(),
            serial_seen: 0,
            console_seen: 0,
            pause: Pause::Off,
            stopping: false,
            announced: false,
            graceful_deadline: None,
        });
        ControlHandle {
            shared,
            wake: self.requests.clone(),
            input_queue: self.input_queue.clone(),
            balloon_queue: self.balloon_queue.clone(),
        }
    }

    /// The seam's counters for [`crate::RunReport::control`]; all zero when none is attached.
    pub(crate) fn control_stats(&self) -> ControlStats {
        self.control
            .as_ref()
            .map(|c| c.shared.stats())
            .unwrap_or_default()
    }

    /// Copies what the devices wrote since the last call into the rings. The guest is never waited on: this is a copy under a
    /// lock the embedder holds only to read.
    pub(crate) fn pump_tap(&mut self) {
        let Some(control) = self.control.as_mut() else {
            return;
        };
        let uart = self.bus.uart();
        let serial = uart.output();
        let console = self
            .pci
            .as_ref()
            .map_or(&[][..], crate::pci_host::PciHost::output);
        let new_serial = serial.get(control.serial_seen..).unwrap_or_default();
        let new_console = console.get(control.console_seen..).unwrap_or_default();
        if new_serial.is_empty() && new_console.is_empty() {
            return;
        }
        control.shared.with(|inner| {
            let gone = inner
                .serial
                .push(new_serial)
                .saturating_add(inner.console.push(new_console));
            inner.stats.console_dropped = inner.stats.console_dropped.saturating_add(gone);
        });
        control.serial_seen = serial.len();
        control.console_seen = console.len();
    }

    /// When the graceful stop's wait runs out, for [`Monitor::next_due`].
    pub(crate) fn control_due(&self) -> Option<Duration> {
        self.control.as_ref().and_then(|c| c.graceful_deadline)
    }

    /// Reads the seam's slots and flags: starts a graceful stop, ends it when its wait has run out, notes a pause or resume
    /// and answers a stats query. Called by the run loop once per pass; cheap, and nothing with no seam attached.
    pub(crate) fn control_poll(&mut self) -> ControlStep {
        let mut step = ControlStep::default();
        let Some(control) = self.control.as_mut() else {
            return step;
        };
        let shared = control.shared.clone();
        let now = self.clock.now();
        if !control.announced {
            control.announced = true;
            shared.push_event(Event::State(RunState::Running));
        }
        let asked = shared.graceful.lock().ok().and_then(|mut s| s.take());
        if let Some(wait) = asked.filter(|_| !control.stopping) {
            control.stopping = true;
            control.graceful_deadline = Some(now.saturating_add(wait));
            self.shutdown_flag.store(true, Ordering::Release);
            shared.push_event(Event::State(RunState::Stopping));
        }
        if control.graceful_deadline.is_some_and(|at| at <= now) {
            control.graceful_deadline = None;
            step.end = Some(Ending::HostStopped);
        }
        let want = shared.want_paused.load(Ordering::Acquire);
        if want != (control.pause != Pause::Off) {
            step.pause = Some(want);
            // `Paused` is reported by `control_held`, once the run loop holds every processor.
            let next = if want { Pause::Asked } else { Pause::Off };
            if std::mem::replace(&mut control.pause, next) == Pause::Held {
                let state = if control.stopping {
                    RunState::Stopping
                } else {
                    RunState::Running
                };
                shared.push_event(Event::State(state));
            }
        }
        if shared.stats_requested.swap(false, Ordering::AcqRel) {
            let snapshot = self.stats_snapshot(&shared);
            shared.push_event(Event::Stats(snapshot));
        }
        step
    }

    /// The run loop holds every processor of a paused run: counts the pause and reports [`RunState::Paused`], once per
    /// pause.
    pub(crate) fn control_held(&mut self) {
        let Some(control) = self.control.as_mut() else {
            return;
        };
        if control.pause == Pause::Asked {
            control.pause = Pause::Held;
            let shared = &control.shared;
            shared.with(|inner| inner.stats.pauses = inner.stats.pauses.saturating_add(1));
            shared.push_event(Event::State(RunState::Paused));
        }
    }

    fn stats_snapshot(&self, shared: &Shared) -> StatsSnapshot {
        let uart = self.bus.uart();
        StatsSnapshot {
            elapsed: self.clock.now(),
            exits: self.vp_exits.iter().map(|&n| u64::from(n)).sum(),
            vp_exits: self.vp_exits.clone(),
            wakeups: self.wake_counts.total(),
            cancels: self.cancels,
            outbox_dropped: self.outbox_dropped,
            post_refusals: self.post_refusals,
            serial_bytes: uart.total_written(),
            serial_dropped: uart.dropped(),
            control: shared.stats(),
        }
    }

    /// Tells the embedder the run is over: the last bytes, then [`Event::Ended`]. Called by [`Vm::run`] and its variants
    /// after the run; nothing without a seam.
    pub(crate) fn finish_control(&mut self, ending: &Ending, elapsed: Duration) {
        self.pump_tap();
        let Some(control) = self.control.as_ref() else {
            return;
        };
        let shared = control.shared.clone();
        shared.push_event(Event::State(RunState::Ended));
        let summary = EndSummary {
            ending: ending.clone(),
            elapsed,
            exits: self.vp_exits.iter().map(|&n| u64::from(n)).sum(),
            control: shared.stats(),
        };
        shared.push_event(Event::Ended(summary));
    }
}

#[cfg(test)]
mod tests;
