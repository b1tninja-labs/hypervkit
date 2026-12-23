//! Decodes the 64-bit hypercall ABI of a hypercall exit and acts on the two calls a VMBus guest makes.
//!
//! The ABI as the prototype used it: the control word is in RCX (call code in the low 16 bits, fast bit 16), the input
//! GPA in RDX. HvPostMessage (0x5C) carries a connection id u32 at +0, a message type u32 at +8, a payload size u32 at
//! +0xC and the payload from +0x10, at most 0xF0 bytes (`docs/vmbus-observed.md`). HvSignalEvent (0x5D) is issued in
//! its fast form, with the connection id in RDX.

use hypervkit_hv::hypercall::{
    HV_POST_MESSAGE, HV_SIGNAL_EVENT, STATUS_INVALID_HYPERCALL_CODE, call_code, is_fast,
};
use hypervkit_mem::GuestMemory;
use hypervkit_vmbus::Host;
use hypervkit_vmbus_protocol::HvMessage;
use hypervkit_vmbus_protocol::message::{kind, message_kind};
use hypervkit_vmbus_protocol::synic::MAX_PAYLOAD;
use std::collections::BTreeMap;

pub mod status;

/// How many hypercalls get a line in the log.
pub const LOG_LIMIT: usize = 16;

// ---- hypercall_profile: begin (own block) ----
/// How the dispatcher treats the calls it does not implement.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum HypercallProfile {
    /// What the Linux runs recorded: every call but 0x5C and 0x5D is answered `INVALID_HYPERCALL_CODE` and counted only
    /// in the per-code totals. The default; no new counter or report line.
    #[default]
    LinuxObserved,
    /// The same answers, but each refused call is also counted by code as `refused` and the calls the Windows decompile
    /// expects ([`status::WINDOWS_EXPECTED_CALLS`]) are named in the log. **Unconfirmed**: no Windows guest has run. The
    /// status stays 0x0002 because it is the only one a recorded source gives (`docs/ghidra-ntoskrnl-hv-findings.md`
    /// section 3: an error answer to 0x8001 leaves the capability mask 0 and is not fatal); no other value is invented.
    WindowsShaped,
}

/// What the dispatcher did with a call it did not serve in full.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Disposition {
    /// Answered success with no effect (the fast HvPostMessage, matrix H02).
    Stubbed,
    /// Answered with an error status.
    Refused,
}

impl Disposition {
    /// The word the report prints.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Stubbed => "stubbed",
            Self::Refused => "refused",
        }
    }
}
// ---- hypercall_profile: end ----

/// What the hypercall asked the monitor to do beyond answering it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Effect {
    /// Nothing: an unknown call, a call in a form this monitor does not handle, or an input page it could not read.
    None,
    /// An HvPostMessage; the VMBus host has been given the payload and these are the messages it wants posted back.
    PostMessage {
        /// Connection id at +0 of the input.
        connection_id: u32,
        /// Message type at +8 of the input.
        message_type: u32,
        /// Payload size the guest declared (the payload given to the host is cut to 240 bytes).
        size: u32,
        /// The channel message type at the front of the payload, if the payload has one.
        kind: Option<u32>,
        /// For an INITIATE_CONTACT, the target vCPU the guest named at +0xC of the message: the processor whose `SynIC`
        /// receives the host's messages for this connection. `None` for every other message.
        target_vcpu: Option<u32>,
        /// Messages to post to the guest, in order.
        replies: Vec<HvMessage>,
    },
    /// An HvSignalEvent.
    SignalEvent {
        /// Connection id: RDX in the fast form, +0 of the input page otherwise; `None` if the page was unreadable.
        connection_id: Option<u32>,
    },
}

/// The answer to a hypercall.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HypercallOutcome {
    /// The value for RAX: zero for the two calls this monitor implements (0x5c and 0x5d, whatever their form), and
    /// `STATUS_INVALID_HYPERCALL_CODE` (0x0002) for any other call code.
    pub status: u64,
    /// What else to do.
    pub effect: Effect,
}

/// Counts and logs hypercalls and turns the two VMBus ones into [`Effect`]s.
#[derive(Clone, Debug, Default)]
pub struct HypercallHandler {
    counts: BTreeMap<u16, u32>,
    log: Vec<String>,
    unknown_logged: usize,
    // ---- hypercall_profile: begin (own block) ----
    profile: HypercallProfile,
    dispositions: BTreeMap<(u16, Disposition), u32>,
    // ---- hypercall_profile: end ----
}

impl HypercallHandler {
    /// A handler with nothing counted.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    // ---- hypercall_profile: begin (own block) ----
    /// A handler in this profile.
    #[must_use]
    pub fn with_profile(profile: HypercallProfile) -> Self {
        Self {
            profile,
            ..Self::default()
        }
    }

    /// Switches the profile; counters are kept.
    pub fn set_profile(&mut self, profile: HypercallProfile) {
        self.profile = profile;
    }

    /// Calls answered without being served, by `(code, disposition)`: the fast HvPostMessage as `Stubbed` always, every
    /// other unserved code as `Refused` under [`HypercallProfile::WindowsShaped`] only.
    #[must_use]
    pub fn dispositions(&self) -> &BTreeMap<(u16, Disposition), u32> {
        &self.dispositions
    }

    fn note(&mut self, code: u16, disposition: Disposition) {
        let n = self.dispositions.entry((code, disposition)).or_default();
        *n = n.saturating_add(1);
    }
    // ---- hypercall_profile: end ----

    /// Hypercalls seen, by call code.
    #[must_use]
    pub fn counts(&self) -> &BTreeMap<u16, u32> {
        &self.counts
    }

    /// The first [`LOG_LIMIT`] hypercalls: control, RDX and, for a slow call, the first 48 bytes of the input page.
    #[must_use]
    pub fn log(&self) -> &[String] {
        &self.log
    }

    /// Handles one hypercall exit: `control` is RCX, `input_gpa` is RDX, and `memory` is the guest's memory. An
    /// HvPostMessage in the slow form is passed to `host`.
    pub fn handle(
        &mut self,
        control: u64,
        input_gpa: u64,
        memory: &impl GuestMemory,
        host: &mut Host,
    ) -> HypercallOutcome {
        let code = call_code(control);
        let fast = is_fast(control);
        let count = self.counts.entry(code).or_default();
        *count = count.saturating_add(1);
        if self.log.len() < LOG_LIMIT {
            let input = if fast {
                Vec::new()
            } else {
                memory.read_vec(input_gpa, 48).unwrap_or_default()
            };
            self.log.push(format!(
                "control {control:#x} rdx {input_gpa:#x} input {input:02x?}"
            ));
        }
        let effect = match code {
            // The fast form is implemented as nothing: answered with success, as before.
            HV_POST_MESSAGE if fast => {
                self.note(code, Disposition::Stubbed);
                Effect::None
            }
            HV_POST_MESSAGE => post_message(input_gpa, memory, host),
            HV_SIGNAL_EVENT => Effect::SignalEvent {
                connection_id: if fast {
                    u32::try_from(input_gpa & 0xffff_ffff).ok()
                } else {
                    memory
                        .read_vec(input_gpa, 4)
                        .and_then(|b| Some(u32::from_le_bytes(b.try_into().ok()?)))
                },
            },
            _ => {
                // Always logged (up to the limit), whatever the general log holds: an unknown call is the thing to see.
                let windows = self.profile == HypercallProfile::WindowsShaped;
                if windows {
                    self.note(code, Disposition::Refused);
                }
                if self.unknown_logged < LOG_LIMIT {
                    self.unknown_logged += 1;
                    match status::expected_call(code).filter(|_| windows) {
                        Some(call) => self.log.push(format!(
                            "expected hypercall code {code:#x} ({}; {}): answered {STATUS_INVALID_HYPERCALL_CODE:#x} (control {control:#x} rdx {input_gpa:#x})",
                            call.name, call.source
                        )),
                        None => self.log.push(format!(
                            "unknown hypercall code {code:#x}: answered {STATUS_INVALID_HYPERCALL_CODE:#x} (control {control:#x} rdx {input_gpa:#x})"
                        )),
                    }
                }
                return HypercallOutcome {
                    status: u64::from(STATUS_INVALID_HYPERCALL_CODE),
                    effect: Effect::None,
                };
            }
        };
        HypercallOutcome { status: 0, effect }
    }
}

fn post_message(input_gpa: u64, memory: &impl GuestMemory, host: &mut Host) -> Effect {
    let Some(header) = memory.read_vec(input_gpa, 16) else {
        return Effect::None;
    };
    let word = |at: usize| {
        u32::from_le_bytes([header[at], header[at + 1], header[at + 2], header[at + 3]])
    };
    let size = word(12);
    let take = usize::try_from(size).map_or(MAX_PAYLOAD, |n| n.min(MAX_PAYLOAD));
    // A guest-chosen address near the top of the space must not overflow: it is an unreadable page.
    let Some(payload_gpa) = input_gpa.checked_add(16) else {
        return Effect::None;
    };
    let Some(payload) = memory.read_vec(payload_gpa, take) else {
        return Effect::None;
    };
    let payload_kind = message_kind(&payload);
    // INITIATE_CONTACT carries the target vCPU at +0xC of the channel message, which is where `payload` starts.
    let target_vcpu = (payload_kind == Some(kind::INITIATE_CONTACT))
        .then(|| payload.get(0xc..0x10))
        .flatten()
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]));
    let replies = host.handle(&payload);
    Effect::PostMessage {
        connection_id: word(0),
        message_type: word(8),
        size,
        kind: payload_kind,
        target_vcpu,
        replies,
    }
}

#[cfg(test)]
mod tests;
