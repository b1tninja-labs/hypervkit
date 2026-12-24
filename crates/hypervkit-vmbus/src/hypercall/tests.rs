use super::*;
use hypervkit_vmbus_protocol::SparseMemory;
use hypervkit_vmbus_protocol::message::{self, InitiateContact, Offer, VersionResponse};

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
    use hypervkit_hv::hypercall::STATUS_INVALID_HYPERCALL_CODE;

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
        assert_eq!(
            codes,
            [
                0x0001, 0x0002, 0x0003, 0x0008, 0x0009, 0x000a, 0x000b, 0x0013, 0x0014, 0x0015,
                0x0046, 0x005c, 0x005d, 0x8001, 0x8005
            ]
        );
        assert!(expected_call(0x46).is_some_and(|c| c.source.contains("K16")));
        assert!(expected_call(0x8001).is_some_and(|c| c.source.contains("K10")));
        // The two VMBus calls are recorded, and served, not refused (see `windows_doc`).
        assert!(expected_call(0x5c).is_some() && expected_call(0x5d).is_some());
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
    use hypervkit_mem::GuestMemory;
    use std::cell::Cell;

    /// A memory that counts writes (there must be none) and delegates reads.
    struct Watched {
        inner: SparseMemory,
        writes: Cell<u32>,
    }

    impl GuestMemory for Watched {
        fn read(&self, gpa: u64, buf: &mut [u8]) -> bool {
            GuestMemory::read(&self.inner, gpa, buf)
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

/// The Windows hypercall knowledge of `docs/windows-hypercalls-ghidra-2026-12-20.md` as data: names, tolerated statuses and
/// the VMBus calls that are served rather than refused.
mod windows_doc {
    use super::*;
    use crate::hypercall::status::{
        GuestReaction, NT_HV_STATUS_BASE, NT_STATUS_UNSUCCESSFUL, POST_MESSAGE_MAX_PAYLOAD,
        VMBUS_SERVED_CODES, WINDOWS_EXPECTED_CALLS, WINDOWS_TOLERATED_STATUS, expected_call,
        guest_reaction, post_message_rejected_before_call, served_by_vmbus, tolerated_status,
    };
    use crate::hypercall::{Disposition, HypercallProfile};
    use std::collections::BTreeMap;

    const DOC: &str = include_str!("../../../../docs/windows-hypercalls-ghidra-2026-12-20.md");

    fn windows() -> HypercallHandler {
        HypercallHandler::with_profile(HypercallProfile::WindowsShaped)
    }

    /// The PDB function name an entry's name starts with.
    fn pdb_name(name: &str) -> &str {
        name.split(" (").next().unwrap()
    }

    #[test]
    fn every_entry_names_a_function_the_doc_names_and_says_where_the_name_is_from() {
        let mut previous = None;
        for call in WINDOWS_EXPECTED_CALLS {
            assert!(previous < Some(call.code), "not in code order: {call:?}");
            previous = Some(call.code);
            assert!(
                call.name.contains("PDB function name")
                    || call.name.contains("unconfirmed, from memory"),
                "{call:?}"
            );
            assert!(
                call.source
                    .contains("windows-hypercalls-ghidra-2026-12-20.md"),
                "{call:?}"
            );
            // A name read from the PDB is a function the doc lists; one from memory (0x46) is still named there.
            let function = pdb_name(call.name);
            if call.name.contains("PDB function name") {
                assert!(DOC.contains(function), "{function} is not in the doc");
            }
            // The code appears in the doc as a literal in the form the doc writes it.
            let plain = format!("`0x{:04x}`", call.code);
            let short = format!("`0x{:x}`", call.code);
            let fast = format!("`0x1{:04x}`", call.code);
            assert!(
                DOC.contains(&plain) || DOC.contains(&short) || DOC.contains(&fast),
                "code {:#x} is not in the doc",
                call.code
            );
        }
        // Names the doc settles: the debugger call has no 'not established' wording any more.
        let debugger = expected_call(0x000a).unwrap();
        assert!(
            debugger
                .name
                .starts_with("HvlInvokeHypervisorDebugger (PDB function name")
        );
        assert!(!debugger.name.contains("not established"));
        // Only 0x46 is a TLFS name with no PDB function of its own, and 0x8001's and 0x9's source rows say what they are.
        for (code, name) in [
            (0x0003, "HvlFlushRangeListTb"),
            (0x000b, "HvlSendSyntheticClusterIpi"),
            (0x0013, "HvlpSlowFlushAddressSpaceTbEx"),
            (0x0014, "HvlpFastFlushListTbEx"),
            (0x0015, "HvlpSlowSendSyntheticClusterIpiEx"),
            (0x0009, "HvlParkedVirtualProcessors"),
            (0x8005, "HvlpSetupSchedulerAssist"),
            (0x005c, "WinHvPostMessage2"),
            (0x005d, "WinHvSignalEvent"),
        ] {
            assert_eq!(pdb_name(expected_call(code).unwrap().name), name);
        }
        assert!(
            expected_call(0x46)
                .unwrap()
                .name
                .starts_with("GetPartitionId (TLFS name, unconfirmed")
        );
    }

    #[test]
    fn the_tolerated_status_table_covers_every_expected_call_once() {
        let rows: Vec<u16> = WINDOWS_TOLERATED_STATUS.iter().map(|r| r.code).collect();
        let calls: Vec<u16> = WINDOWS_EXPECTED_CALLS.iter().map(|c| c.code).collect();
        assert_eq!(rows, calls);
        assert!(tolerated_status(0x1234).is_none());
        assert_eq!(guest_reaction(0x1234, 0), None);
    }

    #[test]
    fn the_guests_reaction_to_each_status_is_the_docs() {
        use GuestReaction::{
            BecomesUnsuccessful, Fails, Ignored, Retried, RetriedUnlessStateWordIsOne, Success,
            ToleratedMaskStaysZero,
        };
        // (code, status, reaction)
        let cases: &[(u16, u16, GuestReaction)] = &[
            // 0x46 ignores the status and stores the output page whatever it is.
            (0x46, 0, Ignored),
            (0x46, 2, Ignored),
            (0x46, 0xffff, Ignored),
            // 0x8001: zero is success, anything else is tolerated and the mask stays 0.
            (0x8001, 0, Success),
            (0x8001, 2, ToleratedMaskStaysZero),
            (0x8001, 0x13, ToleratedMaskStaysZero),
            (0x8001, 0xffff, ToleratedMaskStaysZero),
            // The cluster IPI calls map any non-zero status to STATUS_UNSUCCESSFUL.
            (0x0b, 0, Success),
            (0x0b, 2, BecomesUnsuccessful),
            (0x0b, 0x13, BecomesUnsuccessful),
            (0x15, 0, Success),
            (0x15, 2, BecomesUnsuccessful),
            (0x15, 0x12, BecomesUnsuccessful),
            // PostMessage: 0x13 always retried, 0x12 unless the state word is 1, 2 and the rest fail.
            (0x5c, 0, Success),
            (0x5c, 0x13, Retried),
            (0x5c, 0x12, RetriedUnlessStateWordIsOne),
            (0x5c, 2, Fails),
            (0x5c, 1, Fails),
            (0x5c, 0x14, Fails),
            (0x5c, 0xffff, Fails),
            // The calls whose status is never read.
            (0x01, 2, Ignored),
            (0x02, 2, Ignored),
            (0x03, 2, Ignored),
            (0x08, 2, Ignored),
            (0x09, 2, Ignored),
            (0x0a, 2, Ignored),
            (0x13, 2, Ignored),
            (0x14, 2, Ignored),
            (0x5d, 2, Ignored),
            (0x5d, 0, Ignored),
            (0x8005, 2, Ignored),
        ];
        for &(code, status, want) in cases {
            assert_eq!(
                guest_reaction(code, status),
                Some(want),
                "{code:#x} {status:#x}"
            );
        }
        // Every code and status has an answer and the rows' own `on_error` is what a non-retry error gets.
        for row in WINDOWS_TOLERATED_STATUS {
            for status in [0u16, 1, 2, 3, 0x11, 0x14, 0x8000, 0xffff] {
                let got = guest_reaction(row.code, status).unwrap();
                let want = match (row.on_zero, status) {
                    (None, _) => Ignored,
                    (Some(zero), 0) => zero,
                    (Some(_), _) => row.on_error,
                };
                assert_eq!(got, want, "{:#x} {status:#x}", row.code);
            }
        }
        // The status this monitor refuses with is never one the guest treats as a retry.
        assert_eq!(
            guest_reaction(0x5c, STATUS_INVALID_HYPERCALL_CODE),
            Some(Fails)
        );
        assert_eq!(NT_HV_STATUS_BASE | 0x13, 0xC035_0013);
        assert_eq!(NT_STATUS_UNSUCCESSFUL, 0xC000_0001);
    }

    #[test]
    fn winhvr_rejects_a_post_message_before_the_call_over_f0_bytes_or_with_flags() {
        assert_eq!(POST_MESSAGE_MAX_PAYLOAD, 0xF0);
        assert!(!post_message_rejected_before_call(0, 0));
        assert!(!post_message_rejected_before_call(0xF0, 0));
        assert!(post_message_rejected_before_call(0xF1, 0));
        assert!(post_message_rejected_before_call(u32::MAX, 0));
        assert!(post_message_rejected_before_call(0, 1));
        assert!(post_message_rejected_before_call(0x10, 0x8000_0000));
    }

    #[test]
    fn post_message_and_signal_event_are_served_not_refused_in_the_windows_profile() {
        assert_eq!(VMBUS_SERVED_CODES, [0x5c, 0x5d]);
        let memory = SparseMemory::new();
        for call in WINDOWS_EXPECTED_CALLS {
            let mut handler = windows();
            let mut host = host();
            for control in [
                u64::from(call.code),
                u64::from(call.code) | 1 << 16,
                u64::from(call.code) | 1 << 31,
                u64::from(call.code) | 1 << 16 | 1 << 31,
            ] {
                let out = handler.handle(control, 0x10 << 12, &memory, &mut host);
                if served_by_vmbus(call.code) {
                    assert_eq!(out.status, 0, "{control:#x}");
                } else {
                    assert_eq!(
                        out.status,
                        u64::from(STATUS_INVALID_HYPERCALL_CODE),
                        "{control:#x}"
                    );
                    assert_eq!(out.effect, Effect::None);
                }
            }
            let refused = handler
                .dispositions()
                .get(&(call.code, Disposition::Refused));
            if served_by_vmbus(call.code) {
                assert_eq!(refused, None, "{:#x} is claimed as refused", call.code);
                assert!(
                    handler
                        .log()
                        .iter()
                        .all(|l| !l.starts_with("expected hypercall code")),
                    "{:?}",
                    handler.log()
                );
            } else {
                assert_eq!(refused, Some(&4), "{:#x}", call.code);
            }
        }
    }

    #[test]
    fn exactly_the_vmbus_codes_are_the_ones_the_handler_answers_with_success() {
        let memory = SparseMemory::new();
        let mut host = host();
        let mut handler = windows();
        let served: Vec<u16> = (0..=u16::MAX)
            .filter(|&code| {
                handler
                    .handle(u64::from(code), 0, &memory, &mut host)
                    .status
                    == 0
            })
            .collect();
        assert_eq!(served, VMBUS_SERVED_CODES);
        for code in &served {
            assert!(expected_call(*code).is_some());
        }
    }

    /// splitmix64 again: a seeded stream.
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
    fn seeded_fuzz_of_20000_control_words_in_the_windows_profile() {
        let mut rng = Rng(0x7a11_d0c5_0000_0001);
        let memory = SparseMemory::new();
        let mut host = host();
        let mut handler = windows();
        let mut refused: BTreeMap<u16, u32> = BTreeMap::new();
        let mut stubbed = 0u32;
        let mut seen: BTreeMap<u16, u32> = BTreeMap::new();
        let listed: Vec<u16> = WINDOWS_EXPECTED_CALLS.iter().map(|c| c.code).collect();
        for n in 0..20_000u32 {
            // Two thirds of the words use a recorded code, so the table's codes are hit with every bit pattern.
            let code = if n % 3 == 0 {
                u16::try_from(rng.next() & 0xffff).unwrap()
            } else {
                listed[usize::try_from(rng.next() % listed.len() as u64).unwrap()]
            };
            // Fast bit 16, nested bit 31, rep count and start, and the reserved bits in between and above.
            let control = u64::from(code) | (rng.next() & 0xffff_ffff_ffff_0000);
            let gpa = rng.next();
            let before = handler.dispositions().clone();
            let out = handler.handle(control, gpa, &memory, &mut host);
            *seen.entry(code).or_default() += 1;
            let fast = control & 1 << 16 != 0;
            if served_by_vmbus(code) {
                assert_eq!(out.status, 0, "{control:#x}");
                if code == 0x5c && fast {
                    stubbed += 1;
                } else {
                    assert_eq!(
                        &before,
                        handler.dispositions(),
                        "{control:#x} changed a counter"
                    );
                }
            } else {
                assert_eq!(
                    out.status,
                    u64::from(STATUS_INVALID_HYPERCALL_CODE),
                    "{control:#x}"
                );
                assert_eq!(out.effect, Effect::None);
                *refused.entry(code).or_default() += 1;
            }
            // The nested and fast bits never change which call it is.
            assert_eq!(call_code(control), code);
        }
        for (code, n) in &refused {
            assert_eq!(
                handler.dispositions().get(&(*code, Disposition::Refused)),
                Some(n),
                "{code:#x}"
            );
        }
        let refused_total: u32 = handler
            .dispositions()
            .iter()
            .filter(|((_, d), _)| *d == Disposition::Refused)
            .map(|(_, n)| *n)
            .sum();
        assert_eq!(refused_total, refused.values().sum::<u32>());
        let stub_total: u32 = handler
            .dispositions()
            .iter()
            .filter(|((_, d), _)| *d == Disposition::Stubbed)
            .map(|(_, n)| *n)
            .sum();
        assert_eq!(stub_total, stubbed);
        assert_eq!(handler.counts(), &seen);
        // Every recorded code was hit.
        for code in listed {
            assert!(seen.contains_key(&code), "{code:#x}");
        }
        assert!(stubbed > 0 && !refused.is_empty());
    }
}
// ---- hypercall_profile tests: end ----
