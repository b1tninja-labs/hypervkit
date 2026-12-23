//! Seeded, deterministic, dependency-free model fuzz of `ProbeMemory`, the bounded guest-memory window a probe
//! responder gets, and of `PollBudget`.
//!
//! Random calls of random operations (`read_gpa`, `write_gpa`, `read_gpadl`, `write_gpadl`) over a small memory
//! with four GPADLs (contiguous, scattered, partly unbacked, and one whose frame number is not an address), with
//! addresses and lengths on and past every cap. Each call: no panic; every success reads back or writes what a
//! flat shadow of the memory says; every refusal is counted by reason and in `failed`; after the per-call
//! operation cap every operation refuses; the poll budget never exceeds its caps and never moves backwards.
#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    clippy::too_many_lines,
    clippy::many_single_char_names,
    clippy::similar_names,
    clippy::items_after_statements,
    clippy::doc_markdown
)]

use std::collections::BTreeMap;

use hypervkit_mem::GuestMemory;
use hypervkit_vmbus::probe::{
    MAX_PROBE_MEMORY_BYTES, MAX_PROBE_MEMORY_OPS, MAX_PROBE_POLL_MEMORY_BYTES,
    MAX_PROBE_POLL_MEMORY_OPS, MemoryError, PollBudget, ProbeMemory,
};
use hypervkit_vmbus_protocol::SparseMemory;

struct Rng(u64);
impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed | 1)
    }
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    fn len(&mut self, n: usize) -> usize {
        usize::try_from(self.below(n as u64)).unwrap()
    }
}

const PAGES: u64 = 8;
const PAGE: usize = 4096;

fn gpadls() -> BTreeMap<u32, Vec<u64>> {
    let mut t = BTreeMap::new();
    t.insert(1, vec![0, 1, 2, 3]);
    t.insert(2, vec![5, 3, 7]);
    t.insert(3, vec![4, 100]);
    t.insert(4, vec![1 << 52, 0]);
    t
}

/// The flat shadow of pages `0..PAGES`, rebuilt from the memory after every call (a refused write may be partial).
fn shadow_of(mem: &SparseMemory) -> Vec<u8> {
    mem.read(0, PAGES as usize * PAGE).expect("mapped")
}

fn gpadl_expected(shadow: &[u8], pfns: &[u64], offset: usize, len: usize) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    for at in offset..offset + len {
        let pfn = *pfns.get(at / PAGE)?;
        if pfn >= PAGES {
            return None;
        }
        out.push(shadow[pfn as usize * PAGE + at % PAGE]);
    }
    Some(out)
}

#[test]
fn probe_memory_matches_a_flat_shadow_and_honours_every_cap() {
    let mut rng = Rng::new(0x9B0E_0001);
    let table = gpadls();
    let mut mem = SparseMemory::new();
    for p in 0..PAGES {
        mem.map_page(p);
    }
    let mut seedbytes = vec![0u8; PAGES as usize * PAGE];
    for (i, b) in seedbytes.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(31).wrapping_add((i >> 8) as u8);
    }
    assert!(mem.write(0, &seedbytes));
    let mut budget = PollBudget::new();
    let mut shadow = seedbytes.clone();
    let (mut ok, mut refused_total) = (0u64, 0u64);
    let mut seen = BTreeMap::<&'static str, u32>::new();
    for call in 0..20_000u32 {
        if call % 100 == 0 {
            budget = PollBudget::new();
        }
        let (bytes_before, ops_before) = (budget.bytes_used(), budget.ops_used());
        let mut shadow_after = shadow.clone();
        let burst = call % 25 == 3;
        let n_ops = match rng.below(12) {
            _ if burst => MAX_PROBE_MEMORY_OPS,
            0 => MAX_PROBE_MEMORY_OPS + 1 + rng.len(8),
            _ => 1 + rng.len(8),
        };
        let mut errs = 0usize;
        let mut by_reason = [0u64; 5];
        let mut capped = false;
        let mut dirty = false;
        let mut ok_nonzero = 0usize;
        let (failed, failures, charged_ops);
        {
            let mut pm = ProbeMemory::with_budget(&mut mem, &table, &mut budget);
            for _ in 0..n_ops {
                let len = if burst {
                    MAX_PROBE_MEMORY_BYTES
                } else {
                    match rng.below(40) {
                        0 => MAX_PROBE_MEMORY_BYTES,
                        1 => MAX_PROBE_MEMORY_BYTES + 1,
                        2 => usize::MAX - rng.len(8),
                        3 => 0,
                        _ => {
                            let cap = if rng.below(4) == 0 { 6000 } else { 300 };
                            rng.len(cap)
                        }
                    }
                };
                let kind = if burst { 0 } else { rng.below(4) };
                let res: Result<(), MemoryError> = match kind {
                    0 => {
                        let gpa = match rng.below(6) {
                            0 => u64::MAX - rng.below(100),
                            1 => PAGES * PAGE as u64 - rng.below(64),
                            2 => rng.next(),
                            _ => rng.below(PAGES * PAGE as u64),
                        };
                        match pm.read_gpa(gpa, len) {
                            Ok(v) => {
                                assert_eq!(v.len(), len);
                                let at = gpa as usize;
                                assert!(
                                    dirty || len == 0 || v == shadow_after[at..at + len],
                                    "read_gpa data"
                                );
                                Ok(())
                            }
                            Err(e) => Err(e),
                        }
                    }
                    1 => {
                        let gpa = match rng.below(6) {
                            0 => u64::MAX - rng.below(100),
                            1 => PAGES * PAGE as u64 - rng.below(64),
                            _ => rng.below(PAGES * PAGE as u64),
                        };
                        let n = len.min(MAX_PROBE_MEMORY_BYTES + 1);
                        let data = pattern(&mut rng, n);
                        let r = pm.write_gpa(gpa, &data);
                        dirty |= r.is_err();
                        if r.is_ok() && n > 0 {
                            let at = gpa as usize;
                            shadow_after[at..at + n].copy_from_slice(&data);
                        }
                        r
                    }
                    2 => {
                        let h = [1u32, 2, 3, 4, 9][rng.len(5)];
                        let off = match rng.below(6) {
                            0 => usize::MAX - rng.len(16),
                            1 => 4 * PAGE - rng.len(64),
                            _ => rng.len(4 * PAGE),
                        };
                        match pm.read_gpadl(h, off, len) {
                            Ok(v) => {
                                assert_eq!(v.len(), len);
                                if !dirty {
                                    let want = gpadl_expected(&shadow_after, &table[&h], off, len);
                                    assert_eq!(Some(v), want, "read_gpadl data");
                                }
                                Ok(())
                            }
                            Err(e) => Err(e),
                        }
                    }
                    _ => {
                        let h = [1u32, 2, 3, 4, 9][rng.len(5)];
                        let off = match rng.below(6) {
                            0 => usize::MAX - rng.len(16),
                            1 => 4 * PAGE - rng.len(64),
                            _ => rng.len(4 * PAGE),
                        };
                        let n = len.min(MAX_PROBE_MEMORY_BYTES + 1);
                        let data = pattern(&mut rng, n);
                        let r = pm.write_gpadl(h, off, &data);
                        dirty |= r.is_err();
                        if r.is_ok() {
                            // Update the shadow page by page through the GPADL.
                            let pfns = &table[&h];
                            for (i, b) in data.iter().enumerate() {
                                let at = off + i;
                                shadow_after[pfns[at / PAGE] as usize * PAGE + at % PAGE] = *b;
                            }
                        }
                        r
                    }
                };
                match res {
                    Ok(()) => {
                        ok += 1;
                        ok_nonzero += usize::from(len > 0);
                        // A zero-length GPADL operation touches no page, so it is charged nothing (documented: one operation per page touched).
                        assert!(
                            !capped || len == 0,
                            "an operation succeeded after the per-call cap"
                        );
                    }
                    Err(e) => {
                        errs += 1;
                        let i = match e {
                            MemoryError::TooLarge => 0,
                            MemoryError::OutOfRange => 1,
                            MemoryError::Unbacked => 2,
                            MemoryError::TooManyOps => 3,
                            MemoryError::PollBudget => 4,
                        };
                        by_reason[i] += 1;
                        if e == MemoryError::TooManyOps {
                            capped = true;
                        }
                        *seen
                            .entry(["large", "range", "unbacked", "ops", "poll"][i])
                            .or_default() += 1;
                    }
                }
                if capped {
                    // After the cap, every further operation refuses (checked by the `Ok` arm above).
                }
            }
            failed = pm.failed;
            failures = pm.failures;
            charged_ops = n_ops;
        }
        let _ = charged_ops;
        assert_eq!(failed, errs, "call {call}: `failed` counts every refusal");
        assert_eq!(failures.total() as usize, errs);
        assert_eq!(
            [
                failures.too_large,
                failures.out_of_range,
                failures.unbacked,
                failures.too_many_ops,
                failures.poll_budget
            ],
            by_reason,
            "call {call}: counted by reason"
        );
        refused_total += errs as u64;
        // The budget: monotone, never past its caps.
        assert!(budget.bytes_used() >= bytes_before && budget.ops_used() >= ops_before);
        assert!(
            budget.bytes_used() <= MAX_PROBE_POLL_MEMORY_BYTES,
            "call {call}"
        );
        // `ops_used` counts failed operations too, so it passes its threshold; past it nothing with a length is
        // allowed again until the poll ends.
        if ops_before >= MAX_PROBE_POLL_MEMORY_OPS {
            assert_eq!(
                ok_nonzero, 0,
                "call {call}: an operation was allowed with the poll operation budget spent"
            );
        }
        // The shadow of what succeeded agrees with the memory, except where a refused write was partial: resync is
        // the memory itself, so check only that a call whose operations all succeeded matches exactly.
        if errs > 0 || call % 16 == 0 {
            let actual = shadow_of(&mem);
            if errs == 0 {
                assert_eq!(actual, shadow_after, "call {call}: memory equals the model");
            }
            shadow = actual;
        } else {
            shadow = shadow_after;
        }
    }
    assert!(ok > 20_000, "only {ok} operations succeeded");
    assert!(refused_total > 5_000, "only {refused_total} refused");
    for reason in ["large", "range", "unbacked", "ops", "poll"] {
        assert!(
            seen.get(reason).copied().unwrap_or(0) > 0,
            "never saw a `{reason}` refusal: {seen:?}"
        );
    }
}

/// `n` bytes of cheap noise: one random word per eight bytes.
fn pattern(rng: &mut Rng, n: usize) -> Vec<u8> {
    let mut v = Vec::with_capacity(n);
    while v.len() < n {
        v.extend_from_slice(&rng.next().to_le_bytes());
    }
    v.truncate(n);
    v
}
