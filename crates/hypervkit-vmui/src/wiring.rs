//! The synthetic display and input channels as a set: what to offer, the responders attached through the probe
//! discipline of `windows-disk` (a completion only when the guest asked for one), the counters they publish for the
//! report, and [`DisplayInput`], the handle host code injects pointer and key events through.
//!
//! Everything here is bounded by the host's choice, not by anything the guest says: the video responder keeps no VRAM (it
//! holds a length, 8 MiB by [`VideoConfig::standard`], and the guest's own pages are never copied),
//! each input queue holds at most [`MAX_QUEUED_EVENTS`] events and a poll delivers at most [`MAX_EVENTS_PER_POLL`] per
//! device. An event past the queue is dropped and counted in [`DisplayReport::events_dropped`], never silently.

use crate::hid::InputStats;
use crate::hid::{
    HidKind, POINTER_MAX, POINTER_REPORT_LEN, SynthHid, SynthKeyboard, pointer_report,
};
use crate::proto::hid::{HidIds, KeyInfo};
use crate::proto::{HID_CLASS, KEYBOARD_CLASS, VIDEO_CLASS};
use crate::video::{Mode, SynthVideo, VideoConfig, VideoStats};
use hypervkit_vmbus::plugin::{PluginOffer, VmbusPlugin};
use hypervkit_vmbus::probe::{ProbeMemory, ProbeResponder, Reply};
use hypervkit_vmbus_protocol::packet::Packet;
use std::any::Any;
use std::collections::VecDeque;
use std::sync::{Arc, Mutex, MutexGuard};

/// The instance GUID bytes of the synthetic video channel. **Chosen** (the real host's were not seen); a `--probe` may not
/// use it.
pub const WINDOWS_VIDEO_INSTANCE: [u8; 16] = [0x60; 16];
/// The instance GUID bytes of the synthetic HID (pointer) channel. **Chosen**.
pub const WINDOWS_HID_INSTANCE: [u8; 16] = [0x61; 16];
/// The instance GUID bytes of the synthetic keyboard channel. **Chosen**.
pub const WINDOWS_KEYBOARD_INSTANCE: [u8; 16] = [0x62; 16];

/// Most events one input device holds for delivery; the next is dropped and counted. The host's choice.
pub const MAX_QUEUED_EVENTS: usize = 32;
/// Most events one device writes per poll of its channel: the rate cap on what a guest's ring sees. The host's choice.
pub const MAX_EVENTS_PER_POLL: usize = 8;

/// What the three responders publish, and the two input queues, behind one lock.
#[derive(Default)]
struct DisplayShared {
    video: VideoStats,
    video_negotiated: bool,
    vram_gpa: Option<u64>,
    mode: Option<Mode>,
    pointer: InputStats,
    pointer_ready: bool,
    keyboard: InputStats,
    keyboard_negotiated: bool,
    pointer_queue: VecDeque<[u8; POINTER_REPORT_LEN]>,
    key_queue: VecDeque<(u16, KeyInfo)>,
    events_queued: u64,
    events_dropped: u64,
}

type Shared = Arc<Mutex<DisplayShared>>;

/// What the synthetic display and input channels did (the monitor's `VmConfig::windows_display`): each responder's counters, what the
/// video channel was told, and the host-side input queue's two counts.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DisplayReport {
    /// The video responder's counters.
    pub video: VideoStats,
    /// Whether the guest asked for protocol 3.5 and it was accepted.
    pub video_negotiated: bool,
    /// The VRAM location the guest set (guest data, untrusted).
    pub vram_gpa: Option<u64>,
    /// The mode of output 0 the guest last set.
    pub mode: Option<Mode>,
    /// The pointer (HID) responder's counters.
    pub pointer: InputStats,
    /// Whether the guest completed the pointer's device-info handshake.
    pub pointer_ready: bool,
    /// The keyboard responder's counters.
    pub keyboard: InputStats,
    /// Whether the keyboard protocol was accepted.
    pub keyboard_negotiated: bool,
    /// Events [`DisplayInput`] queued, over the life of the wiring.
    pub events_queued: u64,
    /// Events refused because a device's queue held [`MAX_QUEUED_EVENTS`].
    pub events_dropped: u64,
}

/// What a [`DisplayInput`] calls after it queued or refused an event, so that the owner polls the channels.
pub type Wake = Arc<dyn Fn() + Send + Sync>;

/// One channel to offer and the responder that serves it.
pub type DisplayChannel = (ProbeIdent, Box<dyn ProbeResponder + Send>);

fn locked(shared: &Shared) -> MutexGuard<'_, DisplayShared> {
    shared
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// The three channels as their owner holds them: the shared state the responders publish to.
pub struct DisplayWiring {
    shared: Shared,
}

impl DisplayWiring {
    /// Makes the three responders, each with the shared state, and the wiring that reports on them.
    ///
    /// # Panics
    ///
    /// Never: the standard video configuration is valid.
    #[must_use]
    pub fn new() -> (Self, [DisplayChannel; 3]) {
        let shared: Shared = Arc::new(Mutex::new(DisplayShared::default()));
        let video = SynthVideo::new(VideoConfig::standard())
            .expect("the standard video configuration is valid");
        let channels: [DisplayChannel; 3] = [
            (
                ProbeIdent {
                    class: VIDEO_CLASS,
                    instance: WINDOWS_VIDEO_INSTANCE,
                    name: "windows-video",
                },
                Box::new(VideoProbe {
                    inner: video,
                    shared: Arc::clone(&shared),
                }),
            ),
            (
                ProbeIdent {
                    class: HID_CLASS,
                    instance: WINDOWS_HID_INSTANCE,
                    name: "windows-hid",
                },
                Box::new(HidProbe {
                    inner: SynthHid::new(HidKind::Pointer, HidIds::default()),
                    shared: Arc::clone(&shared),
                }),
            ),
            (
                ProbeIdent {
                    class: KEYBOARD_CLASS,
                    instance: WINDOWS_KEYBOARD_INSTANCE,
                    name: "windows-keyboard",
                },
                Box::new(KeyboardProbe {
                    inner: SynthKeyboard::new(),
                    shared: Arc::clone(&shared),
                }),
            ),
        ];
        (Self { shared }, channels)
    }

    /// The handle host code injects events through.
    #[must_use]
    pub fn input(&self, wake: Wake) -> DisplayInput {
        DisplayInput {
            shared: Arc::clone(&self.shared),
            wake,
        }
    }

    /// What the report shows.
    #[must_use]
    pub fn report(&self) -> DisplayReport {
        let s = locked(&self.shared);
        DisplayReport {
            video: s.video,
            video_negotiated: s.video_negotiated,
            vram_gpa: s.vram_gpa,
            mode: s.mode,
            pointer: s.pointer,
            pointer_ready: s.pointer_ready,
            keyboard: s.keyboard,
            keyboard_negotiated: s.keyboard_negotiated,
            events_queued: s.events_queued,
            events_dropped: s.events_dropped,
        }
    }
}

/// The video, pointer and keyboard channels as one [`VmbusPlugin`].
pub struct DisplayPlugin {
    wiring: DisplayWiring,
    channels: Option<[DisplayChannel; 3]>,
    wake: Option<Wake>,
}

impl DisplayPlugin {
    /// The three responders, not yet offered.
    #[must_use]
    pub fn new() -> Self {
        let (wiring, channels) = DisplayWiring::new();
        Self {
            wiring,
            channels: Some(channels),
            wake: None,
        }
    }

    /// The handle host code injects events through; `None` before the channels were offered.
    #[must_use]
    pub fn input(&self) -> Option<DisplayInput> {
        self.wake
            .as_ref()
            .map(|wake| self.wiring.input(Arc::clone(wake)))
    }

    /// What the report shows.
    #[must_use]
    pub fn report(&self) -> DisplayReport {
        self.wiring.report()
    }
}

impl Default for DisplayPlugin {
    fn default() -> Self {
        Self::new()
    }
}

impl VmbusPlugin for DisplayPlugin {
    fn offers(&mut self, wake: Wake) -> Vec<PluginOffer> {
        self.wake = Some(wake);
        self.channels
            .take()
            .into_iter()
            .flatten()
            .map(|(ident, responder)| PluginOffer {
                class: ident.class,
                instance: ident.instance,
                name: ident.name,
                responder,
            })
            .collect()
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

/// How a channel is offered.
pub struct ProbeIdent {
    /// The class GUID.
    pub class: [u8; 16],
    /// The instance GUID.
    pub instance: [u8; 16],
    /// The name the owner logs.
    pub name: &'static str,
}

/// A handle for injecting pointer and key events from another thread while the machine runs, or before it. Cloneable;
/// taken from [`DisplayWiring::input`] (the monitor's `Vm::display_input`).
///
/// An event waits in a queue of [`MAX_QUEUED_EVENTS`] per device until the guest has finished that device's handshake,
/// then goes to the guest's ring once, at most [`MAX_EVENTS_PER_POLL`] per poll. A full queue refuses the event and counts
/// it; nothing is delivered twice.
#[derive(Clone)]
pub struct DisplayInput {
    shared: Shared,
    wake: Wake,
}

impl DisplayInput {
    /// Queues one absolute pointer report: `buttons` (bits 0 to 2), `x` and `y` (clamped to the descriptor's 0x7fff) and the
    /// wheel step. Returns whether it was queued; `false` means the queue was full and the event was counted as dropped.
    #[allow(clippy::must_use_candidate)] // the caller may only want the side effect; a refusal is counted anyway
    pub fn pointer(&self, buttons: u8, x: u16, y: u16, wheel: i8) -> bool {
        let report = pointer_report(buttons, x.min(POINTER_MAX), y.min(POINTER_MAX), wheel);
        let queued = {
            let mut s = locked(&self.shared);
            if s.pointer_queue.len() >= MAX_QUEUED_EVENTS {
                s.events_dropped = s.events_dropped.saturating_add(1);
                false
            } else {
                s.pointer_queue.push_back(report);
                s.events_queued = s.events_queued.saturating_add(1);
                true
            }
        };
        (self.wake)();
        queued
    }

    /// Queues one key event (a make code and its info bits). Returns whether it was queued, as [`DisplayInput::pointer`].
    #[allow(clippy::must_use_candidate)] // as for `pointer`
    pub fn key(&self, make_code: u16, info: KeyInfo) -> bool {
        let queued = {
            let mut s = locked(&self.shared);
            if s.key_queue.len() >= MAX_QUEUED_EVENTS {
                s.events_dropped = s.events_dropped.saturating_add(1);
                false
            } else {
                s.key_queue.push_back((make_code, info));
                s.events_queued = s.events_queued.saturating_add(1);
                true
            }
        };
        (self.wake)();
        queued
    }
}

/// [`SynthVideo`] that publishes its counters and state after every call.
struct VideoProbe {
    inner: SynthVideo,
    shared: Shared,
}

impl VideoProbe {
    fn publish(&self) {
        let mut s = locked(&self.shared);
        s.video = self.inner.stats();
        s.video_negotiated = self.inner.negotiated();
        s.vram_gpa = self.inner.vram_gpa();
        s.mode = self.inner.mode();
    }
}

impl ProbeResponder for VideoProbe {
    fn on_packet(&mut self, packet: &Packet) -> Vec<Reply> {
        let out = self.inner.on_packet(packet);
        self.publish();
        out
    }

    fn on_poll(&mut self, memory: &mut ProbeMemory<'_>) -> Vec<Reply> {
        let out = self.inner.on_poll(memory);
        self.publish();
        out
    }
}

/// [`SynthHid`] (the pointer) that publishes its counters and delivers the queued pointer reports once it is ready.
struct HidProbe {
    inner: SynthHid,
    shared: Shared,
}

impl ProbeResponder for HidProbe {
    fn on_packet(&mut self, packet: &Packet) -> Vec<Reply> {
        let out = self.inner.on_packet(packet);
        let mut s = locked(&self.shared);
        s.pointer = self.inner.stats();
        s.pointer_ready = self.inner.ready();
        out
    }

    fn on_poll(&mut self, memory: &mut ProbeMemory<'_>) -> Vec<Reply> {
        let _ = memory;
        let mut out = Vec::new();
        let mut s = locked(&self.shared);
        if self.inner.ready() {
            for _ in 0..MAX_EVENTS_PER_POLL {
                let Some(report) = s.pointer_queue.pop_front() else {
                    break;
                };
                if let Ok(reply) = self.inner.input_report(&report) {
                    out.push(reply);
                }
            }
        }
        s.pointer = self.inner.stats();
        s.pointer_ready = self.inner.ready();
        out
    }
}

/// [`SynthKeyboard`] that publishes its counters and delivers the queued key events once the protocol is accepted.
struct KeyboardProbe {
    inner: SynthKeyboard,
    shared: Shared,
}

impl ProbeResponder for KeyboardProbe {
    fn on_packet(&mut self, packet: &Packet) -> Vec<Reply> {
        let out = self.inner.on_packet(packet);
        let mut s = locked(&self.shared);
        s.keyboard = self.inner.stats();
        s.keyboard_negotiated = self.inner.negotiated();
        out
    }

    fn on_poll(&mut self, memory: &mut ProbeMemory<'_>) -> Vec<Reply> {
        let _ = memory;
        let mut out = Vec::new();
        let mut s = locked(&self.shared);
        if self.inner.negotiated() {
            for _ in 0..MAX_EVENTS_PER_POLL {
                let Some((code, info)) = s.key_queue.pop_front() else {
                    break;
                };
                if let Ok(reply) = self.inner.key_event(code, info) {
                    out.push(reply);
                }
            }
        }
        s.keyboard = self.inner.stats();
        s.keyboard_negotiated = self.inner.negotiated();
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn each_input_queue_takes_32_events_counts_the_rest_and_wakes_for_every_one() {
        let (wiring, _channels) = DisplayWiring::new();
        let woken = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&woken);
        let input = wiring.input(Arc::new(move || {
            counter.fetch_add(1, Ordering::SeqCst);
        }));
        let pointer = (0..33).filter(|_| input.pointer(0, 1, 2, 0)).count();
        let keys = (0..34)
            .filter(|_| input.key(0x1e, KeyInfo::default()))
            .count();
        assert_eq!((pointer, keys), (32, 32));
        let report = wiring.report();
        assert_eq!((report.events_queued, report.events_dropped), (64, 3));
        assert_eq!(woken.load(Ordering::SeqCst), 67);
    }
}
