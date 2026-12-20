# Security review leftovers, 2026-12-20

What was left of `docs/security-review-2026-12-20.md` (F6, F8, F9, F10, F11) and `docs/security-review-2-2026-12-20.md`
(F19, F21, F22) after the first fixes, and what was done about each. F2 (access control on the loopback relay) is an owner
decision and is **not** implemented here. Gated on a `git archive` copy of 59aabba with only the changed files overlaid.

## Status

| Finding | Status | What was done |
|---|---|---|
| F2 | **Owner decision, untouched** | The loopback port still has no access control. |
| F6 | **Fixed** | A `Closed` event is never evicted. A close that does not fit the event queue waits in the overflow set and is delivered once. When the set holds its cap (`with_overflow_cap`, default four per connection; zero means "any waiting close") a new `open` is refused with `WouldBlock` and counted in the new `HvSockStats::refused_close_backlog` until the peer drains. Closes of connections already live still enter the set, so it is bounded by `cap + max_connections`. `HvSockStats::closed_evicted` stays in the struct and is always 0. Tests: `link_caps.rs` (`a_full_overflow_set_refuses_new_opens_and_evicts_nothing`, `a_zero_overflow_cap_refuses_opens_while_any_close_waits_and_loses_none`, `the_overflow_set_stays_below_its_cap_plus_the_live_connections_under_churn`), `hvsock_wire/tests.rs` (`a_release_the_queue_could_not_hold_still_clears_its_pending_entry`, which replaces the test that pinned the lost release). |
| F8 | **Fixed** | The COM1 counters of `Uart16550` (`total`, `dropped`, both `u64`) use `saturating_add`, and the merge accounting in `chipset_host.rs` (`taken`, `capped`, `sent - taken`) uses `saturating_sub` and `saturating_add`, so a saturated counter cannot underflow a difference. Test: `devices.rs::the_com1_byte_counters_saturate_instead_of_wrapping_or_panicking`. |
| F9 | **No fix needed** | Reviewed as holding; the accepted residuals stand (segment limits, the second-vCPU instruction-byte race, the `rcx = 0` zero-extension). |
| F10 | **No fix needed** | Reviewed as holding. |
| F11 | **Fixed, one owner decision remains** | Already at HEAD: `args_os` with a usage error (F20), a redacted `Debug` for the paths, size caps on the kernel, initrd and module reads (`read_file_capped`, `read_files_within`). `--fb-snapshot` still follows a symlink and replaces an existing file: an owner decision recorded in `AGENTS.md`. |
| F19 | **Fixed** | `RunReport::hypercall_dispositions_text` prints at most `MAX_HYPERCALL_LINES` = 32 keys (the busiest, in code order) and then one `hypercalls: other: <calls> calls in <codes> codes` line, only when something was omitted. Up to 32 keys the text is byte-identical to before; the Linux profile records no dispositions, so its report is unchanged. Test: `report/tests.rs::a_guest_that_issued_every_call_code_gets_a_bounded_summary_with_an_other_line` (40 codes, exactly 32, and all 65 536). |
| F21 | **Fixed** | `GuestLink::bytes_per_connection()` (default `None`) lets a link report its budget; `HvSockLink` reports `tx_ring + rx_ring`. `HvSockRelay::serve_on` charges the largest of the caller's `link_bytes_per_connection`, the report and the new `MIN_LINK_BYTES_PER_CONNECTION` (2 x 64 KiB): a declaration can raise the cost but never lower it below the real rings. `effective_max_connections()` keeps its signature (floor applied); `effective_max_connections_for(Some(n))` takes the report. Test: `relay_hardening.rs::a_declared_link_budget_below_the_links_real_rings_does_not_raise_the_cap`. |
| F22 | **Informational, skipped** | |

## Mutation checks

1. F6: the eviction (`pop_front` plus `closed_evicted += 1`) was put back in `push_closed`; `a_full_overflow_set_refuses_new_opens_and_evicts_nothing` and `a_zero_overflow_cap_refuses_opens_while_any_close_waits_and_loses_none` failed. Reverted.
2. F21: the link's report was removed from the cost (`.max(reported...)` deleted); `a_declared_link_budget_below_the_links_real_rings_does_not_raise_the_cap` failed. Reverted.

## Consequences for other files

`crates/hvworker-guestlink/tests/fuzz2_hvsock.rs` modelled the eviction (a `closed_evicted` count and a bound of `overflow_cap`).
It must follow the lossless rule: the model's two drop sites only `push_back`, an open is refused with
`refused_close_backlog` when the set is non-empty and at its cap (checked after the connection cap and before the queue-full
check), `closed_evicted` is asserted 0, the set is bounded by `overflow_cap + max_conn`, and at the end every released
connection was delivered. A tested patch is kept outside the tree.
