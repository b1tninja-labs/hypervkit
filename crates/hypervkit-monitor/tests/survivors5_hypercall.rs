//! Round 5 survivors, row 9 (docs/mutation-audit-round5-2026-12-20.md): the cap on the unknown-call log of
//! `HypercallHandler` (`hypercall.rs:19`, `:199`, `:200`, lines of `0ce67e9`).

use hypervkit_monitor::hypercall::{HypercallHandler, HypercallProfile, LOG_LIMIT};
use hypervkit_vmbus::Host;
use hypervkit_vmbus_protocol::SparseMemory;
use hypervkit_vmbus_protocol::message::Offer;

fn is_unknown_line(line: &str) -> bool {
    line.starts_with("unknown hypercall code") || line.starts_with("expected hypercall code")
}

fn run(profile: HypercallProfile, codes: &[u64]) -> HypercallHandler {
    let memory = SparseMemory::new();
    let mut host = Host::new(vec![Offer::new([1; 16], [2; 16], 1)]);
    let mut handler = HypercallHandler::with_profile(profile);
    for &code in codes {
        // The fast form, so that no input page is read.
        let outcome = handler.handle(code | 1 << 16, 0, &memory, &mut host);
        assert_eq!(
            outcome.status, 2,
            "code {code:#x} is answered INVALID_HYPERCALL_CODE"
        );
    }
    handler
}

fn check(profile: HypercallProfile, codes: &[u64]) {
    assert_eq!(LOG_LIMIT, 16, "the documented limit is sixteen");
    let handler = run(profile, codes);
    let unknown: Vec<&String> = handler
        .log()
        .iter()
        .filter(|l| is_unknown_line(l))
        .collect();
    assert_eq!(
        unknown.len(),
        16,
        "{profile:?}: exactly sixteen unknown-call lines"
    );
    // The general log shares the vector: it stops taking lines once the vector holds sixteen, which the first eight
    // calls (a general line and an unknown line each) reach; the other eight unknown lines follow alone.
    let general = handler
        .log()
        .iter()
        .filter(|l| l.starts_with("control "))
        .count();
    assert_eq!(general, 8, "{profile:?}: eight general lines");
    assert_eq!(handler.log().len(), 24);
    // The first sixteen calls are the ones that were logged, in order.
    for (line, code) in unknown.iter().zip(codes) {
        assert!(
            line.contains(&format!("code {code:#x}")),
            "{profile:?}: {line} should name {code:#x}"
        );
    }
    // Nothing is lost from the counts.
    let total: u32 = handler.counts().values().sum();
    assert_eq!(total, 40);
    assert_eq!(handler.counts().len(), 40);
}

#[test]
fn at_most_sixteen_unknown_calls_are_logged_in_the_default_profile() {
    let codes: Vec<u64> = (0..40).map(|i| 0x100 + i).collect();
    check(HypercallProfile::LinuxObserved, &codes);
}

#[test]
fn at_most_sixteen_unknown_calls_are_logged_in_the_windows_profile() {
    // Six of the first calls are ones the Windows profile names as expected.
    let mut codes: Vec<u64> = vec![0x1, 0x2, 0x8, 0xa, 0x46, 0x8001];
    codes.extend((0..34).map(|i| 0x100 + i));
    check(HypercallProfile::WindowsShaped, &codes);
}

#[test]
fn exactly_sixteen_unknown_calls_are_all_logged_and_the_seventeenth_is_not() {
    let handler = run(
        HypercallProfile::LinuxObserved,
        &(0..16).map(|i| 0x200 + i).collect::<Vec<u64>>(),
    );
    assert_eq!(
        handler.log().iter().filter(|l| is_unknown_line(l)).count(),
        16
    );
    let handler = run(
        HypercallProfile::LinuxObserved,
        &(0..17).map(|i| 0x200 + i).collect::<Vec<u64>>(),
    );
    let lines: Vec<&String> = handler
        .log()
        .iter()
        .filter(|l| is_unknown_line(l))
        .collect();
    assert_eq!(lines.len(), 16);
    assert!(lines.iter().all(|l| !l.contains("code 0x210")));
}
