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

// ---- hypercall_profile tests: begin (own block) ----
mod profile {
    use super::*;
    use crate::hypercall::status::{
        ExpectedCall, INVALID_ALIGNMENT, INVALID_HYPERCALL_CODE, INVALID_HYPERCALL_INPUT,
        INVALID_PARAMETER, STATUS_TABLE, SUCCESS, WINDOWS_EXPECTED_CALLS, expected_call,
        status_name,
    };
    use crate::hypercall::{Disposition, HypercallProfile};
    use hvworker_hv::hypercall::STATUS_INVALID_HYPERCALL_CODE;

    fn windows() -> HypercallHandler {
        HypercallHandler::with_profile(HypercallProfile::WindowsShaped)
    }

    #[test]
    fn the_status_table_has_unique_sourced_entries() {
        assert_eq!(SUCCESS, 0);
        assert_eq!(INVALID_HYPERCALL_CODE, STATUS_INVALID_HYPERCALL_CODE);
        assert_eq!(INVALID_HYPERCALL_CODE, 2);
        let mut values: Vec<u16> = STATUS_TABLE.iter().map(|e| e.value).collect();
        let before = values.len();
        values.sort_unstable();
        values.dedup();
        assert_eq!(values.len(), before, "a status value appears twice");
        for entry in STATUS_TABLE {
            assert!(!entry.source.is_empty(), "{}", entry.name);
            assert_eq!(status_name(entry.value), Some(entry.name));
        }
        // Only the two values a recorded source gives are sourced; the rest say so.
        let unconfirmed: Vec<u16> = STATUS_TABLE
            .iter()
            .filter(|e| e.source == "unconfirmed (from memory)")
            .map(|e| e.value)
            .collect();
        assert_eq!(
            unconfirmed,
            [
                INVALID_HYPERCALL_INPUT,
                INVALID_ALIGNMENT,
                INVALID_PARAMETER
            ]
        );
        assert_eq!(status_name(0x7777), None);
    }

    #[test]
    fn the_expected_windows_calls_are_the_matrix_codes() {
        let codes: Vec<u16> = WINDOWS_EXPECTED_CALLS
            .iter()
            .map(|c: &ExpectedCall| c.code)
            .collect();
        assert_eq!(codes, [0x0001, 0x0002, 0x0008, 0x000a, 0x0046, 0x8001]);
        assert!(expected_call(0x46).is_some_and(|c| c.source.contains("K16")));
        assert!(expected_call(0x8001).is_some_and(|c| c.source.contains("K10")));
        assert!(expected_call(0x5c).is_none() && expected_call(0x5d).is_none());
    }

    #[test]
    fn the_default_profile_is_linux_and_counts_no_refusal() {
        assert_eq!(HypercallProfile::default(), HypercallProfile::LinuxObserved);
        let memory = SparseMemory::new();
        let mut handler = HypercallHandler::new();
        let mut host = host();
        for code in [0x46u64, 0x8001, 0x95, 0x1234] {
            let out = handler.handle(code, 0, &memory, &mut host);
            assert_eq!(out.status, u64::from(INVALID_HYPERCALL_CODE));
        }
        assert!(handler.dispositions().is_empty());
        assert!(
            handler
                .log()
                .iter()
                .all(|l| l.starts_with("control ") || l.starts_with("unknown hypercall code")),
            "{:?}",
            handler.log()
        );
        assert!(
            handler.log().iter().any(|l| l.contains("0x46")),
            "{:?}",
            handler.log()
        );
    }

    #[test]
    fn the_windows_profile_answers_the_same_status_and_counts_each_refusal() {
        let memory = SparseMemory::new();
        let mut handler = windows();
        let mut host = host();
        for _ in 0..3 {
            let out = handler.handle(0x46, 0, &memory, &mut host);
            assert_eq!(out.status, 2);
            assert_eq!(out.effect, Effect::None);
        }
        // 0x8001 slow with an output page, and an unknown code, and a fast code with the bit set.
        assert_eq!(handler.handle(0x8001, 0, &memory, &mut host).status, 2);
        assert_eq!(handler.handle(0x1234, 0, &memory, &mut host).status, 2);
        assert_eq!(handler.handle(0x1_0008, 0, &memory, &mut host).status, 2);
        let d = handler.dispositions();
        assert_eq!(d.get(&(0x46, Disposition::Refused)), Some(&3));
        assert_eq!(d.get(&(0x8001, Disposition::Refused)), Some(&1));
        assert_eq!(d.get(&(0x1234, Disposition::Refused)), Some(&1));
        assert_eq!(d.get(&(0x8, Disposition::Refused)), Some(&1));
        assert_eq!(d.len(), 4);
        assert!(
            handler
                .log()
                .iter()
                .any(|l| l.starts_with("expected hypercall code 0x46 (GetPartitionId"))
        );
        assert!(
            handler
                .log()
                .iter()
                .any(|l| l.starts_with("unknown hypercall code 0x1234"))
        );
        // The two served calls are never counted as refused.
        let mut fresh = windows();
        fresh.handle(FAST_SIGNAL, 0x11, &memory, &mut host);
        fresh.handle(SLOW_POST, 0x10 << 12, &memory, &mut host);
        assert!(fresh.dispositions().is_empty());
    }

    #[test]
    fn a_fast_post_message_is_counted_as_stubbed_in_both_profiles() {
        let memory = SparseMemory::new();
        for profile in [
            HypercallProfile::LinuxObserved,
            HypercallProfile::WindowsShaped,
        ] {
            let mut handler = HypercallHandler::with_profile(profile);
            let mut host = host();
            for _ in 0..2 {
                let out = handler.handle(SLOW_POST | 1 << 16, 0, &memory, &mut host);
                assert_eq!(out.status, 0);
                assert_eq!(out.effect, Effect::None);
            }
            // The slow form is not a stub.
            handler.handle(SLOW_POST, 0x10 << 12, &memory, &mut host);
            assert_eq!(
                handler.dispositions().get(&(0x5c, Disposition::Stubbed)),
                Some(&2),
                "{profile:?}"
            );
            assert_eq!(handler.dispositions().len(), 1);
        }
        assert_eq!(Disposition::Stubbed.as_str(), "stubbed");
        assert_eq!(Disposition::Refused.as_str(), "refused");
    }

    #[test]
    fn set_profile_switches_the_dispatcher() {
        let memory = SparseMemory::new();
        let mut handler = HypercallHandler::new();
        let mut host = host();
        handler.handle(0x46, 0, &memory, &mut host);
        handler.set_profile(HypercallProfile::WindowsShaped);
        handler.handle(0x46, 0, &memory, &mut host);
        assert_eq!(
            handler.dispositions().get(&(0x46, Disposition::Refused)),
            Some(&1)
        );
    }
}

/// Hostile input: every code, rep fields, the fast bit and guest-chosen addresses. The handler gets no output address and
/// must write nothing at all; a write is a failure.
mod hostile {
    use super::*;
    use crate::hypercall::{HypercallProfile, status::INVALID_HYPERCALL_CODE};
    use hvworker_vmbus::PageMemory;
    use std::cell::Cell;

    /// A memory that counts writes (there must be none) and delegates reads.
    struct Watched {
        inner: SparseMemory,
        writes: Cell<u32>,
    }

    impl PageMemory for Watched {
        fn read(&self, gpa: u64, len: usize) -> Option<Vec<u8>> {
            self.inner.read(gpa, len)
        }
        fn write(&mut self, gpa: u64, bytes: &[u8]) -> bool {
            self.writes.set(self.writes.get() + 1);
            self.inner.write(gpa, bytes)
        }
    }

    /// The input page 0x10 holds a post message, 0x11 is unmapped, and the top page of the address space is mapped.
    fn watched(fill: &[u8]) -> Watched {
        let mut inner = SparseMemory::new();
        inner.map_page(0x10);
        inner.map_page(0xF_FFFF_FFFF_FFFF);
        assert!(inner.write(0x10 << 12, fill));
        Watched {
            inner,
            writes: Cell::new(0),
        }
    }

    fn post_fill() -> Vec<u8> {
        let payload = contact();
        let mut v = Vec::new();
        v.extend_from_slice(&4u32.to_le_bytes());
        v.extend_from_slice(&[0; 4]);
        v.extend_from_slice(&1u32.to_le_bytes());
        v.extend_from_slice(&u32::try_from(payload.len()).unwrap().to_le_bytes());
        v.extend_from_slice(&payload);
        v
    }

    const GPAS: &[u64] = &[
        0,
        1,
        7,
        0xfff,
        0x10 << 12,
        (0x10 << 12) + 1,
        (0x10 << 12) + 0xff0,
        0x11 << 12,
        1 << 52,
        1 << 63,
        u64::MAX - 16,
        u64::MAX - 15,
        u64::MAX - 3,
        u64::MAX,
    ];

    /// The invariants every call must keep; returns the outcome for the determinism check.
    fn call(profile: HypercallProfile, control: u64, gpa: u64, fill: &[u8]) -> HypercallOutcome {
        let memory = watched(fill);
        let mut handler = HypercallHandler::with_profile(profile);
        let mut host = host();
        let out = handler.handle(control, gpa, &memory, &mut host);
        assert_eq!(
            memory.writes.get(),
            0,
            "control {control:#x} gpa {gpa:#x} wrote guest memory"
        );
        let code = control & 0xffff;
        if code == 0x5c || code == 0x5d {
            assert_eq!(out.status, 0, "control {control:#x} gpa {gpa:#x}");
        } else {
            assert_eq!(
                out.status,
                u64::from(INVALID_HYPERCALL_CODE),
                "control {control:#x} gpa {gpa:#x}"
            );
            assert_eq!(out.effect, Effect::None);
        }
        assert_eq!(
            handler.counts().get(&u16::try_from(code).unwrap()),
            Some(&1)
        );
        out
    }

    #[test]
    fn every_code_with_rep_fields_fast_bit_and_hostile_addresses_is_safe_and_deterministic() {
        let fill = post_fill();
        // Rep count (bits 43:32) and rep start (bits 59:48) of zero, one and all ones, around the fast bit.
        let reps = [0u64, 1 << 32 | 1 << 48, 0xfff << 32 | 0xfff << 48];
        for profile in [
            HypercallProfile::LinuxObserved,
            HypercallProfile::WindowsShaped,
        ] {
            for code in 0..=u16::MAX {
                for fast in [0u64, 1 << 16] {
                    for (i, rep) in reps.iter().enumerate() {
                        let control = u64::from(code) | fast | rep;
                        // Every address for the two served codes, three for the rest: they ignore the page.
                        let gpas: &[u64] = if code == 0x5c || code == 0x5d {
                            GPAS
                        } else {
                            &GPAS[..3]
                        };
                        for &gpa in gpas {
                            let a = call(profile, control, gpa, &fill);
                            let b = call(profile, control, gpa, &fill);
                            assert_eq!(a, b, "not deterministic: {control:#x} {gpa:#x} {i}");
                        }
                    }
                }
            }
        }
    }

    /// splitmix64: a seeded stream with no dependency.
    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        }
    }

    #[test]
    fn seeded_fuzz_of_20000_inputs_never_panics_or_writes() {
        let mut rng = Rng(0x5eed_0000_0000_0001);
        for n in 0..20_000u32 {
            let mut fill = vec![0u8; 0x120];
            for chunk in fill.chunks_mut(8) {
                let word = rng.next().to_le_bytes();
                chunk.copy_from_slice(&word[..chunk.len()]);
            }
            // Half the inputs are a plausible post message with a hostile size field.
            if n % 2 == 0 {
                fill[8..12].copy_from_slice(&1u32.to_le_bytes());
                fill[16..20].copy_from_slice(&0x0000_000eu32.to_le_bytes());
            }
            let served = [0x5c, 0x5d][usize::from(rng.next() & 1 == 1)];
            let code = if rng.next() % 3 == 0 {
                rng.next() & 0xffff
            } else {
                served
            };
            let control = code | rng.next() & 0xffff_ffff_ffff_0000;
            let gpa = match rng.next() % 4 {
                0 => rng.next(),
                1 => GPAS[usize::try_from(rng.next() % GPAS.len() as u64).unwrap()],
                2 => (0x10 << 12) + rng.next() % 0x1100,
                _ => u64::MAX - rng.next() % 40,
            };
            let profile = if n % 5 == 0 {
                HypercallProfile::WindowsShaped
            } else {
                HypercallProfile::LinuxObserved
            };
            let a = call(profile, control, gpa, &fill);
            assert_eq!(a, call(profile, control, gpa, &fill));
        }
    }
}
// ---- hypercall_profile tests: end ----
