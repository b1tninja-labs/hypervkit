//! Decodes the 64-bit hypercall ABI of a hypercall exit and acts on the two calls a VMBus guest makes.
//!
//! The ABI as the prototype used it: the control word is in RCX (call code in the low 16 bits, fast bit 16), the input
//! GPA in RDX. HvPostMessage (0x5C) carries a connection id u32 at +0, a message type u32 at +8, a payload size u32 at
//! +0xC and the payload from +0x10, at most 0xF0 bytes (`docs/vmbus-observed.md`). HvSignalEvent (0x5D) is issued in
//! its fast form, with the connection id in RDX.

use hvworker_hv::hypercall::{
    HV_POST_MESSAGE, HV_SIGNAL_EVENT, STATUS_INVALID_HYPERCALL_CODE, call_code, is_fast,
};
use hvworker_vmbus::message::{kind, message_kind};
use hvworker_vmbus::synic::MAX_PAYLOAD;
use hvworker_vmbus::{Host, HvMessage, PageMemory};
use std::collections::BTreeMap;

/// How many hypercalls get a line in the log.
pub const LOG_LIMIT: usize = 16;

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
}

impl HypercallHandler {
    /// A handler with nothing counted.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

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
        memory: &impl PageMemory,
        host: &mut Host,
    ) -> HypercallOutcome {
        let code = call_code(control);
        let fast = is_fast(control);
        *self.counts.entry(code).or_default() += 1;
        if self.log.len() < LOG_LIMIT {
            let input = if fast {
                Vec::new()
            } else {
                memory.read(input_gpa, 48).unwrap_or_default()
            };
            self.log.push(format!(
                "control {control:#x} rdx {input_gpa:#x} input {input:02x?}"
            ));
        }
        let effect = match code {
            // The fast form is implemented as nothing: answered with success, as before.
            HV_POST_MESSAGE if fast => Effect::None,
            HV_POST_MESSAGE => post_message(input_gpa, memory, host),
            HV_SIGNAL_EVENT => Effect::SignalEvent {
                connection_id: if fast {
                    u32::try_from(input_gpa & 0xffff_ffff).ok()
                } else {
                    memory
                        .read(input_gpa, 4)
                        .and_then(|b| Some(u32::from_le_bytes(b.try_into().ok()?)))
                },
            },
            _ => {
                // Always logged (up to the limit), whatever the general log holds: an unknown call is the thing to see.
                if self.unknown_logged < LOG_LIMIT {
                    self.unknown_logged += 1;
                    self.log.push(format!(
                        "unknown hypercall code {code:#x}: answered {STATUS_INVALID_HYPERCALL_CODE:#x} (control {control:#x} rdx {input_gpa:#x})"
                    ));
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

fn post_message(input_gpa: u64, memory: &impl PageMemory, host: &mut Host) -> Effect {
    let Some(header) = memory.read(input_gpa, 16) else {
        return Effect::None;
    };
    let word = |at: usize| {
        u32::from_le_bytes([header[at], header[at + 1], header[at + 2], header[at + 3]])
    };
    let size = word(12);
    let take = usize::try_from(size).map_or(MAX_PAYLOAD, |n| n.min(MAX_PAYLOAD));
    let Some(payload) = memory.read(input_gpa + 16, take) else {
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
mod tests {
    use super::*;
    use hvworker_vmbus::SparseMemory;
    use hvworker_vmbus::message::{self, InitiateContact, Offer, VersionResponse};

    const SLOW_POST: u64 = HV_POST_MESSAGE as u64;
    const FAST_SIGNAL: u64 = HV_SIGNAL_EVENT as u64 | 1 << 16;

    /// A guest page holding an HvPostMessage input: connection id 4, message type 1, then the payload.
    fn memory_with_post(payload: &[u8], declared: u32) -> SparseMemory {
        let mut memory = SparseMemory::new();
        memory.map_page(0x10);
        let mut input = Vec::new();
        input.extend_from_slice(&4u32.to_le_bytes());
        input.extend_from_slice(&[0; 4]);
        input.extend_from_slice(&1u32.to_le_bytes());
        input.extend_from_slice(&declared.to_le_bytes());
        input.extend_from_slice(payload);
        assert!(memory.write(0x10 << 12, &input));
        memory
    }

    fn host() -> Host {
        Host::new(vec![Offer::new([1; 16], [2; 16], 1)])
    }

    fn contact() -> Vec<u8> {
        InitiateContact {
            version: 5 << 16 | 3,
            ..InitiateContact::default()
        }
        .to_message()
    }

    #[test]
    fn a_slow_post_message_reaches_the_host_and_the_replies_come_back() {
        let payload = contact();
        let memory = memory_with_post(&payload, u32::try_from(payload.len()).unwrap());
        let mut handler = HypercallHandler::new();
        let mut host = host();
        let outcome = handler.handle(SLOW_POST, 0x10 << 12, &memory, &mut host);
        assert_eq!(outcome.status, 0);
        let Effect::PostMessage {
            connection_id,
            message_type,
            size,
            kind,
            target_vcpu,
            replies,
        } = outcome.effect
        else {
            panic!("expected a posted message");
        };
        assert_eq!((connection_id, message_type), (4, 1));
        assert_eq!(size as usize, payload.len());
        assert_eq!(kind, message_kind(&payload));
        assert_eq!(target_vcpu, Some(0), "the default contact targets vCPU 0");
        assert_eq!(replies.len(), 1);
        assert_eq!(replies[0].payload, VersionResponse::new(true).to_message());
        assert_eq!(host.version(), Some(0x0005_0003));
        assert_eq!(handler.counts().get(&0x5c), Some(&1));
    }

    #[test]
    fn a_declared_size_over_240_is_cut_to_the_slot() {
        let payload = vec![0u8; 300];
        let memory = memory_with_post(&payload, 300);
        let mut handler = HypercallHandler::new();
        let mut host = host();
        let outcome = handler.handle(SLOW_POST, 0x10 << 12, &memory, &mut host);
        let Effect::PostMessage { size, .. } = outcome.effect else {
            panic!("expected a posted message");
        };
        assert_eq!(size, 300);
    }

    #[test]
    fn a_fast_post_message_and_an_unreadable_page_do_nothing_but_succeed() {
        let memory = SparseMemory::new();
        let mut handler = HypercallHandler::new();
        let mut host = host();
        let fast = handler.handle(SLOW_POST | 1 << 16, 0x10 << 12, &memory, &mut host);
        assert_eq!(
            fast,
            HypercallOutcome {
                status: 0,
                effect: Effect::None
            }
        );
        let unreadable = handler.handle(SLOW_POST, 0x10 << 12, &memory, &mut host);
        assert_eq!(unreadable.effect, Effect::None);
        assert_eq!(handler.counts().get(&0x5c), Some(&2));
    }

    #[test]
    fn the_request_offers_message_gives_the_offer_then_all_delivered() {
        let payload = message::request_offers();
        let memory = memory_with_post(&payload, u32::try_from(payload.len()).unwrap());
        let mut host = host();
        let outcome = HypercallHandler::new().handle(SLOW_POST, 0x10 << 12, &memory, &mut host);
        let Effect::PostMessage { replies, .. } = outcome.effect else {
            panic!("expected a posted message");
        };
        assert_eq!(replies.len(), 2);
    }

    #[test]
    fn a_fast_signal_event_takes_the_connection_id_from_rdx() {
        let memory = SparseMemory::new();
        let mut handler = HypercallHandler::new();
        let mut host = host();
        let outcome = handler.handle(FAST_SIGNAL, 0x11, &memory, &mut host);
        assert_eq!(outcome.status, 0);
        assert_eq!(
            outcome.effect,
            Effect::SignalEvent {
                connection_id: Some(0x11)
            }
        );
        assert_eq!(handler.counts().get(&0x5d), Some(&1));
    }

    #[test]
    fn a_slow_signal_event_reads_the_connection_id_from_the_input_page() {
        let mut memory = SparseMemory::new();
        memory.map_page(0x20);
        assert!(memory.write(0x20 << 12, &0x12u32.to_le_bytes()));
        let mut handler = HypercallHandler::new();
        let mut host = host();
        let outcome = handler.handle(HV_SIGNAL_EVENT.into(), 0x20 << 12, &memory, &mut host);
        assert_eq!(
            outcome.effect,
            Effect::SignalEvent {
                connection_id: Some(0x12)
            }
        );
        let missing = handler.handle(HV_SIGNAL_EVENT.into(), 0x30 << 12, &memory, &mut host);
        assert_eq!(
            missing.effect,
            Effect::SignalEvent {
                connection_id: None
            }
        );
    }

    #[test]
    fn the_target_vcpu_of_an_initiate_contact_is_read_from_the_message() {
        let payload = InitiateContact {
            version: 5 << 16 | 3,
            target_vcpu: 3,
            ..InitiateContact::default()
        }
        .to_message();
        let memory = memory_with_post(&payload, u32::try_from(payload.len()).unwrap());
        let outcome = HypercallHandler::new().handle(SLOW_POST, 0x10 << 12, &memory, &mut host());
        let Effect::PostMessage { target_vcpu, .. } = outcome.effect else {
            panic!("expected a posted message");
        };
        assert_eq!(target_vcpu, Some(3));
        // Any other channel message names no target.
        let payload = message::request_offers();
        let memory = memory_with_post(&payload, u32::try_from(payload.len()).unwrap());
        let outcome = HypercallHandler::new().handle(SLOW_POST, 0x10 << 12, &memory, &mut host());
        let Effect::PostMessage { target_vcpu, .. } = outcome.effect else {
            panic!("expected a posted message");
        };
        assert_eq!(target_vcpu, None);
    }

    #[test]
    fn an_unknown_call_is_answered_invalid_hypercall_code_and_logged() {
        let memory = SparseMemory::new();
        let mut handler = HypercallHandler::new();
        let mut host = host();
        // The code is the low 16 bits; the fast bit and everything above do not change which call it is.
        let outcome = handler.handle(0x1234_0000 | 1 << 16 | 0x0099, 0, &memory, &mut host);
        assert_eq!(
            outcome,
            HypercallOutcome {
                status: u64::from(STATUS_INVALID_HYPERCALL_CODE),
                effect: Effect::None
            }
        );
        assert_eq!(outcome.status, 2);
        assert_eq!(handler.counts().get(&0x99), Some(&1));
        assert!(
            handler
                .log()
                .iter()
                .any(|l| l.contains("unknown hypercall code 0x99")),
            "{:?}",
            handler.log()
        );
        // The two implemented calls, in any form, are still answered with success.
        for control in [
            SLOW_POST,
            SLOW_POST | 1 << 16,
            FAST_SIGNAL,
            HV_SIGNAL_EVENT.into(),
        ] {
            assert_eq!(handler.handle(control, 0, &memory, &mut host).status, 0);
        }
    }

    #[test]
    fn only_the_first_sixteen_calls_are_logged() {
        let memory = SparseMemory::new();
        let mut handler = HypercallHandler::new();
        let mut host = host();
        for _ in 0..40 {
            handler.handle(FAST_SIGNAL, 0x11, &memory, &mut host);
        }
        assert_eq!(handler.log().len(), LOG_LIMIT);
        assert!(handler.log()[0].starts_with("control 0x1005d rdx 0x11 input []"));
        assert_eq!(handler.counts().get(&0x5d), Some(&40));
    }
}
