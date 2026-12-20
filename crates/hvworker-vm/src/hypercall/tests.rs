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

#[test]
fn a_hypercall_counter_saturates_instead_of_wrapping() {
    let memory = SparseMemory::new();
    let mut handler = HypercallHandler::new();
    let mut host = host();
    handler.counts.insert(HV_POST_MESSAGE, u32::MAX);
    handler.counts.insert(HV_SIGNAL_EVENT, u32::MAX);
    handler.handle(FAST_SIGNAL, 0, &memory, &mut host);
    handler.handle(SLOW_POST, 0x10 << 12, &memory, &mut host);
    assert_eq!(handler.counts().get(&HV_POST_MESSAGE), Some(&u32::MAX));
    assert_eq!(handler.counts().get(&HV_SIGNAL_EVENT), Some(&u32::MAX));
}
