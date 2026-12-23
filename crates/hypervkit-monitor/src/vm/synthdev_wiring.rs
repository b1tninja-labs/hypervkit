//! The synthetic display and input channels of [`VmConfig::windows_display`]: the offers, the responders attached through
//! the probe discipline of `windows-disk` (a completion only when the guest asked for one), the counters they publish for
//! the report, and [`DisplayInput`], the handle host code injects pointer and key events through.
//!
//! Everything here is bounded by the host's choice, not by anything the guest says: the video responder keeps no VRAM (it
//! holds a length, 8 MiB by [`VideoConfig::standard`], and the guest's own pages are never copied),
//! each input queue holds at most [`MAX_QUEUED_EVENTS`] events and a poll delivers at most [`MAX_EVENTS_PER_POLL`] per
//! device. An event past the queue is dropped and counted in [`DisplayReport::events_dropped`], never silently.

#[cfg(doc)]
use super::Vm;
#[cfg(doc)]
use super::VmConfig;
use super::run_report::DisplayReport;
use super::{Request, WakeReason};
use crate::synthdev::hid::InputStats;
use crate::synthdev::hid::{
    HidIds, HidKind, KeyInfo, POINTER_MAX, POINTER_REPORT_LEN, SynthHid, SynthKeyboard,
    pointer_report,
};
use crate::synthdev::video::{Mode, SynthVideo, VideoConfig, VideoStats};
use hypervkit_vmbus::probe::{ProbeMemory, ProbeResponder, Reply};
use hypervkit_vmbus_protocol::guid::guid;
use hypervkit_vmbus_protocol::packet::Packet;
use std::collections::VecDeque;
use std::sync::{Arc, Mutex, MutexGuard, mpsc};

/// The class GUID of the synthetic video channel: `da0a7802-e377-4aac-8e77-0558eb1073f8`
/// (`docs/ghidra-synthvideo-input-findings.md`).
pub const VIDEO_CLASS: [u8; 16] = guid(
    0xda0a_7802,
    0xe377,
    0x4aac,
    [0x8e, 0x77, 0x05, 0x58, 0xeb, 0x10, 0x73, 0xf8],
);
/// The class GUID of the synthetic HID channel: `cfa8b69e-5b4a-4cc0-b98b-8ba1a1f3f95a`.
pub const HID_CLASS: [u8; 16] = guid(
    0xcfa8_b69e,
    0x5b4a,
    0x4cc0,
    [0xb9, 0x8b, 0x8b, 0xa1, 0xa1, 0xf3, 0xf9, 0x5a],
);
/// The class GUID of the synthetic keyboard channel: `f912ad6d-2b17-48ea-bd65-f927a61c7684`.
pub const KEYBOARD_CLASS: [u8; 16] = guid(
    0xf912_ad6d,
    0x2b17,
    0x48ea,
    [0xbd, 0x65, 0xf9, 0x27, 0xa6, 0x1c, 0x76, 0x84],
);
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
pub(super) struct DisplayShared {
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

/// One channel to offer and the responder that serves it.
pub(super) type DisplayChannel = (ProbeIdent, Box<dyn ProbeResponder + Send>);

fn locked(shared: &Shared) -> MutexGuard<'_, DisplayShared> {
    shared
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// The channels of [`VmConfig::windows_display`] as the monitor holds them: the shared state the responders publish to.
pub(super) struct DisplayWiring {
    shared: Shared,
}

impl DisplayWiring {
    /// Makes the three responders, each with the shared state, and the wiring that reports on them.
    pub(super) fn new() -> (Self, [DisplayChannel; 3]) {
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
    pub(super) fn input(&self, wake: mpsc::Sender<Request>) -> DisplayInput {
        DisplayInput {
            shared: Arc::clone(&self.shared),
            wake,
        }
    }

    /// What the report shows.
    pub(super) fn report(&self) -> DisplayReport {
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

/// How a channel is offered.
pub(super) struct ProbeIdent {
    pub(super) class: [u8; 16],
    pub(super) instance: [u8; 16],
    pub(super) name: &'static str,
}

/// A handle for injecting pointer and key events from another thread while [`Vm::run`] is running, or before it. Cloneable;
/// taken from [`Vm::display_input`], which is `None` unless [`VmConfig::windows_display`] was set and offered.
///
/// An event waits in a queue of [`MAX_QUEUED_EVENTS`] per device until the guest has finished that device's handshake,
/// then goes to the guest's ring once, at most [`MAX_EVENTS_PER_POLL`] per poll. A full queue refuses the event and counts
/// it; nothing is delivered twice.
#[derive(Clone)]
pub struct DisplayInput {
    shared: Shared,
    wake: mpsc::Sender<Request>,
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
        let _ = self.wake.send(Request::Wake(WakeReason::Input));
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
        let _ = self.wake.send(Request::Wake(WakeReason::Input));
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
