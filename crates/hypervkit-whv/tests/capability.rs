//! Read-only: asks the platform whether the hypervisor is present. No partition is created.

use hypervkit_whv::{HResult, hypervisor_present};

#[test]
fn the_capability_query_returns_an_answer_and_creates_nothing() {
    let answer: Result<bool, HResult> = hypervisor_present();
    // The value depends on the host: record it, do not assert it. What must hold is that the call returned.
    eprintln!("WHvGetCapability(HypervisorPresent) = {answer:?}");
    if let Err(HResult(code)) = answer {
        assert!(code < 0, "an HRESULT error is negative");
    }
}
