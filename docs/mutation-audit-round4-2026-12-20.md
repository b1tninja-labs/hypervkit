# Mutation audit, round 4, 2026-12-20

A fourth hand-rolled mutation audit (rounds 1 to 3: `docs/mutation-audit-2026-12-19.md`,
`docs/mutation-audit-round2-2026-12-19.md`, `docs/mutation-audit-round3-2026-12-20.md`), scoped to code that no earlier
round touched: the Multiboot boot path of the monitor, the exit dispatcher, the MMIO bridge and instruction decoder, the
clock mask, the integration-channel drop, the synthetic display wiring, the ring-read header guard, the new command-line
flags and the Multiboot loader. Nothing in `D:\code\hvworker` other than this document was written; no source, test or
other document was edited and nothing was committed, pushed or downloaded.

## Method and commands

The base is `git archive HEAD` of `60b6a15`, so uncommitted work of other agents in the live tree is not in the copies.
Six worker trees (`w1` to `w6`) were copied from one extraction, each with its own `CARGO_TARGET_DIR`, and one mutant was
applied at a time inside one worker tree:

    git archive HEAD | tar -x -C <scratch>/ma4/src      # then cp -r to w1..w6
    CARGO_TARGET_DIR=<scratch>/ma4/tgt-wN
    cd <scratch>/ma4/wN && cargo test --offline -p <owning crate>     # baseline first, then once per mutant

The baseline was green in the trees that ran one before the mutants (`hvworker-vm` 543 unit tests plus its integration
tests, `hvworker-sys`, `hvworker-vmbus`, `hvworker`, `hvworker-boot`; ignored partition tests are ignored and were not
run). `w6` ran no separate baseline: it is a byte-identical copy of the same extraction and built its own target
directory on its first mutant. The driver (`mut4.py`, scratch) takes the lines of a file above its column-0
`#[cfg(test)]` (or a stated line range), skips comments, attributes, `use`, `fn` signatures, string-literal operators and
lines with `format!`, `println!`, `write!`, `panic!` or `assert`, applies one textual mutation, runs the crate's tests
with a 300 s timeout and restores the file byte for byte. A failing test run is KILLED, a hang that ran into the timeout
is KILLED (the process tree was stopped by its id: only processes this audit started), a green run SURVIVED, a build
failure COMPILE (not counted). Operators: `<`/`<=`, `>`/`>=` flips, `==`/`!=`, `&&`/`||`, `+ 1` to `+ 0`, `- 1` to
`- 2`, `<< N` and `* N` literals plus one, every `const NAME: ty = N` to `N + 1`, `if cond {` to `if !(cond) {`, and a
dropped single-line call or assignment statement (replaced by `();`). Lines mentioning len, size, max, cap, offset,
count, end, idx, pad, flag, mask, base, addr, entry and similar words were taken first (two thirds of each quota), the
rest were sampled at random with a fixed seed per file.

Six workers in parallel, about 25 minutes wall clock. No ignored test and no partition was run. After the last mutant
`diff -rq` of every worker's `crates` against the pristine `src/crates` printed nothing, so every mutated file was
restored. Two mutants hung (the `zero` loop of the Multiboot memory view, `multiboot_boot.rs:533` `at <= end` and `:538`
the dropped `at += n`); each ran to the 300 s timeout, was stopped and is counted KILLED.

### Where the sampling is thin

- `crates/hvworker-vm/src/vm/multiboot_entry.rs` is named in the task but does not exist at `60b6a15`; the entry state is
  built in `crates/hvworker-boot/src/loader.rs` (`EntryState`) and its tests are `hvworker-boot/tests/entry_state.rs`
  and `loader/tests.rs`. `check_info_flags` is in `hvworker-boot/src/bootinfo.rs:142`, which the tests of `loader.rs` reach
  only through the loader; it was not mutated itself (round 3 sampled `bootinfo.rs`).
- `channels.rs` has no `#[cfg(test)]` module; only `drop_closed_ic_channels` (lines 153 to 172) was mutated: 6 sites, one
  of them COMPILE. `clock_mask.rs` has 7 sites in 45 lines and all were taken. `mmio_bridge.rs` has 17 sites, two of
  them COMPILE. `synthdev_wiring.rs` was sampled by line, not by type (its three `*Probe` wrappers are mostly
  assignment statements, which the dropped-statement operator hits).
- `cli.rs` is 1426 lines; only `parse_run` and below (lines 684 to 1394: the new flags, `parse_multiboot_module`,
  `parse_multiboot`, `resolve_kernel`, `check_initrd`) were mutated, 40 of several hundred sites. The help text, the
  small parsers above line 684 and `device_config` were not.
- The `ring.rs` mutants are the 49 lines of `read_limited` (303 to 351), 16 taken.
- Early-return and swapped-arm mutants were not generated (the driver has no operator for them); the match-arm sites
  of `exits.rs` are therefore only covered through the comparison and dropped-statement operators.
- Every file was run against its own crate's tests only. A survivor may be killed by a workspace integration test (the
  `hvworker` or `hvworker-netport` tests drive `hvworker-vm`); that was not checked, so the survivors are upper bounds.

## Counts

| crate | mutants (counted) | killed | survived | of which equivalent-suspected | real survivors | compile (not counted) |
|---|---|---|---|---|---|---|
| hvworker-vm (multiboot_boot, exits, mmio_bridge, clock_mask, channels, synthdev_wiring) | 122 | 87 | 35 | 6 | 29 | 6 |
| hvworker-sys (mmio_decode) | 36 | 35 | 1 | 0 | 1 | 0 |
| hvworker-vmbus (ring) | 16 | 15 | 1 | 1 | 0 | 0 |
| hvworker (cli) | 40 | 38 | 2 | 0 | 2 | 0 |
| hvworker-boot (loader) | 25 | 24 | 1 | 0 | 1 | 1 |
| total | 239 | 199 | 40 | 7 | 33 | 7 |

Per file (killed / survived / compile): `multiboot_boot` 31/4/1, `exits` 17/18/1, `mmio_bridge` 15/0/2, `clock_mask` 7/0/0,
`channels` 3/2/1, `synthdev_wiring` 14/11/1, `mmio_decode` 35/1/0, `ring` 15/1/0, `cli` 38/2/0, `loader` 24/1/1.

The kill rate is 83 per cent (round 3: 77, round 2: 89, round 1: 67). The decoder, the ring-read guard, the clock mask,
the MMIO bridge and the CLI parser are well pinned: 7 survivors in 117 mutants. The weak spots are the exit
dispatcher's post-answer tail (`exits.rs` 96 to 107, 12 of the 18 survivors there) and the publish statements of the
display wiring (`synthdev_wiring.rs`, 9 of 11). Both are statements whose effect is on state that the tests do not read
back, not comparisons.

## Survivors

`EQ?` means suspected equivalent (no input can tell the mutant from the original); `GAP` is a real test gap.

| # | file:line | mutation | why it survives | class | proposed test |
|---|---|---|---|---|---|
| 1 | `hvworker-vm/src/vm/exits.rs:31` | drop `self.post_next(hv, vp, "")` at the top of `handle_exit` | No test checks that a pending SynIC message is posted on the exit path; the tests that drive `handle_exit` use exits with an empty outbox, or call `post_next` themselves. | GAP | `handle_exit_posts_one_queued_message_before_answering`: queue a message for vp 0 in the `Fake` hypervisor's outbox, call `handle_exit` with a HALT exit, assert the fake saw one `post_message` (and none if the outbox is empty). |
| 2 | `exits.rs:96` | `exit.reason == EXIT_MEMORY_ACCESS` to `!=`, and `if !(...)` (two mutants) | Both `pump_net` and `pump_console` are called under it; no `handle_exit` test has a NIC or a held console input that the pump would move, so the guard is never observed either way. | GAP | `a_memory_access_exit_moves_net_frames_and_console_input`: a switch with a frame waiting and a console with held input; after an MMIO exit both are delivered, after an I/O-port exit neither is. |
| 3 | `exits.rs:99`, `:100` | drop `self.pump_net()` / `self.pump_console()` | Same test: nothing waits for a pump. | GAP | Same test, each side asserted on its own (frame delivered, console byte delivered). |
| 4 | `exits.rs:102` | `exit.reason == EXIT_IO_PORT && pm1a_powered_off()` to `!= EXIT_IO_PORT && ...` | Powering off is tested through a direct call to the bus or through a partition test, not through `handle_exit` with a non-I/O-port exit while the bus is already powered off. With `!=` a memory exit after power-off would end the run and an I/O exit would not. | GAP | `power_off_ends_the_run_only_on_the_io_port_exit_that_wrote_it`: set PM1a sleep-enable via an I/O exit (`Step::End(GuestPoweredOff)`); then with the flag set, a HALT exit yields `Step::Continue`. |
| 5 | `exits.rs:105`, `:106`, `:107` | drop `deliver_msi`, `deliver_chipset`, `housekeep(hv, false)` | The three calls at the end of every exit are each exercised by their own unit test, none through `handle_exit`: a pending MSI, a due HPET/PIT timer and a housekeeping pass are not observed after an exit. | GAP | `every_exit_delivers_pending_msi_chipset_lines_and_housekeeping`: one fake with a pending MSI, a due timer and a stale event; one `handle_exit`; assert one `request_interrupt` per source and that the housekeeping counter moved. |
| 6 | `exits.rs:141` | drop `pci.count_delivered(device)` | The MSI delivery counter in the PCI report is asserted only as "greater than zero" or not at all. | GAP | `delivered_msis_are_counted_per_device`: three deliveries to device 0 and one to device 1 give `[3, 1]` in the PCI report. |
| 7 | `exits.rs:142` | `pci.delivered <= 20` to `<`, and `if !(...)` | The first 20 deliveries get a note; the tests deliver fewer than 20 or do not read the notes. `<` would log 19; the negation would log none until 21. | GAP | `only_the_first_twenty_msi_deliveries_are_noted`: 25 deliveries, 20 `msi ` lines, the 20th present and the 21st absent. |
| 8 | `exits.rs:150` | drop `pci.dropped += 1` | The refused-interrupt counter is not read: the refusing fake (`monitor_tests.rs:876`) is used for post refusals, not for `request_interrupt`. | GAP | `a_refused_msi_is_counted_as_dropped_and_noted`: a hypervisor whose `request_interrupt` fails; `dropped == 1` and a `request_interrupt ... failed` line. |
| 9 | `exits.rs:169` | `self.chipset.is_some() && claims_mmio(gpa)` to `\|\|` | `claims_mmio` is a function of the address alone; the tests that reach it have a chipset, or an address outside the windows, never an address inside a window with no chipset. With `\|\|` an access to an I/O APIC address on a VM with no chipset would be claimed. | GAP | `an_mmio_access_in_the_chipset_window_without_a_chipset_is_not_claimed`: no chipset, access at 0xFEC0_0000; the exit is answered as an unclaimed access (the existing unclaimed-MMIO path), not served by the chipset. |
| 10 | `exits.rs:270`, `:437` | drop `self.bus.count(exit.port)` / `self.bus.count(port)` | The per-port access counts are asserted for the generic bus path only; the PCI-port path (`:437`) and the string-I/O path (`:270`) do not read `bus` counts back. | GAP | `port_counts_include_pci_config_ports_and_string_accesses`: one access to 0xCF8 and one `rep insb` to a known port; both appear in `RunReport` port counts. |
| 11 | `exits.rs:380` | `target < self.cpus` to `<=` in `in_range` | The out-of-range test uses a target far above `cpus`; exactly `cpus` (the first invalid processor) is not tried. | GAP | `a_target_equal_to_the_cpu_count_is_out_of_range`: 2 cpus, target 2 maps to 0 with a log line; target 1 stays 1. |
| 12 | `exits.rs:393` | `target < self.cpus` to `<=` in `clamp_vp` | Same boundary, for an OPEN's target. | GAP | The same test through `clamp_vp`: `clamp_vp(cpus) == 0`, `clamp_vp(cpus - 1) == cpus - 1`. |
| 13 | `hvworker-vm/src/vm/multiboot_boot.rs:55` | `LOW_END` 0x9_F000 to 0x9_F001 | The layout tests read the constant through its symbol; no test pins 0x9F000 (the conventional-memory end the doc comment names). | GAP (constant) | `the_low_available_region_ends_at_0x9f000`: the first available-memory map entry has `base 0` and `length 0x9F000`. |
| 14 | `multiboot_boot.rs:524` | `CHUNK` `1 << 13` to `1 << 14` | A zeroing chunk size: the result is the same bytes in fewer writes. The only difference is an upper bound on one write's length, which no test observes. | EQ? | A mock `GuestMemory` that records the largest write while zeroing 100 KiB and asserts `<= 8192`; otherwise leave it. |
| 15 | `multiboot_boot.rs:528` | `end > self.size` to `>=` in `zero` | The test refuses a zero that passes the end, and one that is well inside; a zero ending exactly at `size` (the last byte) is not tried. With `>=` the exact fit is refused. (`write` at `:518` is pinned; `zero` has its own copy of the check.) | GAP | `zeroing_up_to_exactly_the_end_of_memory_succeeds`: `zero(size - 16, 16)` is true and `zero(size - 16, 17)` is false. |
| 16 | `multiboot_boot.rs:591` | `if meta.len() > cap` to `if !(meta.len() > cap)` in `read_file_capped` | The cap is exercised by `read_capped` (a reader) and the too-large file by the CLI tests through a stub; the real `std::fs` branch is read for a file of the allowed size in one test only, and the reverse mutant would then return `TooLarge` for the small file. It survives, so no test runs `read_file_capped` on a real file under the cap in `hvworker-vm`. | GAP | `read_file_capped_reads_a_file_under_the_cap_and_refuses_one_over_it`: a temp file of 10 bytes, cap 10 reads, cap 9 is `TooLarge`; a directory is `Io(InvalidInput)`. |
| 17 | `hvworker-vm/src/vm/channels.rs:156` | `*relid == channel.relid` to `!=` in `drop_closed_ic_channels` | The retain closure keeps a channel whose relid is NOT in the open list, so every channel the guest still has open is dropped and every closed one kept. No test calls the function with a mix of open and closed channels and then looks at `channels`. | GAP | `closing_one_ic_channel_keeps_the_others`: three IC channels, `opened` names two; after the call `channels` holds exactly those two, `channel_vp` lost the third, and one `... closed; ... service dropped` line is logged. |
| 18 | `channels.rs:163` | drop `self.channel_vp.remove(&relid)` | The `channel_vp` entry of a closed channel is never read back. | GAP | The same test: `channel_vp` has no entry for the closed relid and a re-offered channel with the same relid takes the new processor. |
| 19 | `hvworker-vm/src/vm/synthdev_wiring.rs:60` | `MAX_EVENTS_PER_POLL` 8 to 9 | A rate cap: the tests queue at most 8 events or read the count through the symbol. | GAP (constant) | `a_poll_delivers_at_most_eight_events`: queue 20 keystrokes, one poll gives 8 replies, the next 8. |
| 20 | `synthdev_wiring.rs:211` | drop `s.events_dropped = ...saturating_add(1)` (key queue full) | The dropped-event counter of the keyboard queue is never read; the pointer queue's twin is pinned. | GAP | `a_full_key_queue_counts_the_dropped_event`: push `MAX_QUEUED_EVENTS + 1` keys; `key` returns false once and `events_dropped == 1`. |
| 21 | `synthdev_wiring.rs:235`, `:236` | drop `s.vram_gpa = ...` / `s.mode = ...` in `VideoProbe::publish` | Nothing reads `vram_gpa` or `mode` from the shared state after a video packet. | GAP | `the_video_probe_publishes_the_vram_address_and_the_mode`: negotiate video, set the resolution and the VRAM location with the real message sequence; `DisplayState` shows both. |
| 22 | `synthdev_wiring.rs:243`, `:249` | drop `self.publish()` in `on_packet` or in `on_poll` | `VideoProbe` publishes in both calls, so dropping one is covered by the other until the first poll or the next packet; no test observes the state between the two. Partly equivalent. | EQ? | Read the shared state right after `on_packet` with no poll (and after `on_poll` with no packet). |
| 23 | `synthdev_wiring.rs:264`, `:265` | drop `s.pointer = ...` / `s.pointer_ready = ...` in `HidProbe::on_packet` | `on_poll` republishes both; the tests always poll before reading. | EQ? | Read the shared state right after a packet with no poll. |
| 24 | `synthdev_wiring.rs:299`, `:300`, `:319` | drop `s.keyboard = ...` / `s.keyboard_negotiated = ...` (`on_packet`, `on_poll`) | Same: the twin statement in the other method covers each. `:319` (`on_poll`) is covered by `:300`. | EQ? | As row 23, for the keyboard. |
| 25 | `hvworker-sys/src/mmio_decode.rs:577` | `access_size < reg_size` to `<=` in the sign-extension of `load_result` | When the sizes are equal the sign-extension is a no-op: `v` already fills the register and `v \|= !mask(access_size)` is masked to `reg_size` the line after. The only difference is for `access_size == reg_size == 8`, where `!mask(8)` is 0. | EQ? | None. A comment on the line would record it. |
| 26 | `hvworker-vmbus/src/ring.rs:343` | drop `fence(Ordering::Release)` after the packet was copied | A memory fence has no visible effect in a single-threaded test; it orders the write of the new read index after the copy for a concurrent guest. | EQ? | None possible in a unit test. A comment already explains it. |
| 27 | `hvworker-boot/src/loader.rs:371` | `u64::from(u32::MAX) + 1` to `+ 0` in the `run_end` clamp | The clamp to 4 GiB is applied when `size` or the available region is larger; the loader tests use regions below 4 GiB, and the same bound is already enforced for `loaded.high` one line above (`:364`), so only a run that ends above 4 GiB with `high` below it would differ. | GAP | `the_run_end_is_clamped_to_4_gib`: a 4095 MiB layout and a kernel whose available run extends past 4 GiB: `esp` is at most 0x1_0000_0000 and the plan has no module above 4 GiB. |
| 28 | `hvworker/src/cli.rs:1091` | `first + size - 1` to `- 2` in the "inside the DHCP pool" message | The refusal is tested, its text only by prefix; the last address of the pool is not asserted. | GAP | `the_net_peer_in_pool_error_names_the_last_pool_address`: `--net-dhcp 100:10 --net-peer 10.0.0.105` says `.100 to .109`. |
| 29 | `cli.rs:1116` | `div_ceil(MAX_SNAPSHOT_FILES - 1)` to `- 2` in the `--fb-every-secs` refusal text | The refusal is tested for its prefix; the number the error suggests ("use at least N seconds") is not asserted. | GAP | `fb_every_secs_error_suggests_the_smallest_acceptable_interval`: a timeout of 600 s with `--fb-every-secs 1` names `600 / (MAX - 1)` rounded up; running with that number is accepted. |

The 40 survivors are 29 rows (a row can name several mutants). The "why it survives" column is inferred from the
mutated code and from which tests exist by name; the test files were not read line by line, so check a row against the
existing test before writing its proposed test.

### Suspected equivalent, no test proposed unless noted

| file:line | mutation | why it is probably equivalent |
|---|---|---|
| `multiboot_boot.rs:524` | `CHUNK` 1 << 13 to 1 << 14 | A transfer size of a zeroing loop; same bytes written. A write-size recorder would pin it. |
| `synthdev_wiring.rs:243`, `:249`, `:264`, `:265`, `:299`, `:300`, `:319` | dropped `publish()` and the state copies in one of two methods | Each method publishes the same state, so the other one republishes it before any test reads it. Not equivalent for a reader that runs between a packet and a poll. |
| `mmio_decode.rs:577` | `<` to `<=` | The sign-extension is a no-op at equal sizes (above). |
| `ring.rs:343` | drop `fence(Release)` | Memory ordering; not observable single-threaded. |

## Proposed work, in order

1. `handle_exit` end to end with the `Fake` hypervisor (rows 1 to 5, 9): one test file, about six tests. This is the
   largest cluster (13 of 40 survivors) and the dispatcher's tail is the code every exit passes through.
2. `drop_closed_ic_channels` (rows 17 and 18): a function with no test of its own at all; a single mixed open and closed
   case kills both mutants and the three compile-failures at `:158` need the same case to be meaningful.
3. The boundary tests (rows 11, 12, 15) and the PCI counters (rows 6 to 8).
4. The display wiring (rows 19 to 21) and the CLI message texts (rows 28, 29); constants 13 and 19 last.

## Update 2026-12-20 (2eeeafa, 39bc014): survivor tests written, audit not re-run

2eeeafa wrote tests for 11 of the 29 survivor rows: **13** `the_low_available_region_ends_at_0x9f000`, **15** `zeroing_up_to_exactly_the_end_of_memory_succeeds`, **16** `read_file_capped_reads_a_file_under_the_cap_and_refuses_one_over_it` (all in `multiboot_boot/tests.rs`); **17 and 18** `closing_one_of_two_ic_channels_keeps_the_other_and_forgets_the_closed_ones_processor`, **19** `a_poll_delivers_at_most_eight_events_per_device`, **20** `a_full_key_queue_counts_the_dropped_event`, **21** `the_video_probe_publishes_the_vram_address_and_the_mode` (all in `monitor_tests.rs`); **27** `hvworker-boot/tests/survivors4.rs::the_stack_top_of_a_run_past_4_gib_is_0xfffffff0`; **28 and 29** `hvworker/tests/survivors4_cli.rs` (2 tests). All pass (passed 2026-12-20 on a `git archive` copy of 39bc014). **The audit was not re-run against them**, so no mutant is recorded as killed by a mutation run; the tests follow the proposals of this document and the table is the audit's own.

**Remaining survivors (as of 2eeeafa; rows 1 to 12 are written since 23520b2, see the next section):** rows **1 to 12** (`exits.rs`: the post-answer tail of `handle_exit`, the `pump_net` and `pump_console` guard, the power-off condition, the PCI delivery counters and the `in_range` and `clamp_vp` boundaries), the largest cluster and a real gap; about six `Fake`-hypervisor tests are proposed above and none is written. The suspected-equivalent rows **14** (`CHUNK`), **22 to 24** (duplicated `publish` statements), **25** (`load_result` `<` to `<=`) and **26** (the release fence in `ring.rs`) have no test and are not expected to get one. The decoder, ring guard, clock mask, bridge and CLI parser stay as pinned as the counts above say.

## Update 2026-12-20 (23520b2, 73127af): rows 1 to 12 have tests, audit not re-run

23520b2 adds `crates/hvworker-vm/src/vm/exits/dispatch_tests.rs` (declared from `exits.rs`; 10 tests, no behaviour change), the file proposed above as work item 1. It drives `Monitor::handle_exit` with a recording `Hypervisor` and fake exit contexts, no partition. Row by row:

| Rows | Test |
|---|---|
| 1 | `handle_exit_posts_one_queued_message_before_answering` |
| 2, 3 | `a_memory_access_exit_moves_net_frames_and_console_input_and_a_port_exit_does_not` |
| 4 | `power_off_ends_the_run_only_on_the_io_port_exit_that_wrote_it` |
| 5 | `every_exit_delivers_pending_msi_chipset_lines_and_housekeeping` |
| 6 | `delivered_msis_are_counted_per_device` |
| 7 | `only_the_first_twenty_msi_deliveries_are_noted` |
| 8 | `a_refused_msi_is_counted_as_dropped_and_noted` |
| 9 | `an_mmio_access_in_the_chipset_window_without_a_chipset_is_not_claimed` |
| 10 | `port_counts_include_pci_config_ports_and_string_accesses` |
| 11, 12 | `a_target_equal_to_the_cpu_count_is_out_of_range` (checks `in_range` and `clamp_vp`) |

All ten pass (2026-12-20, `cargo test --workspace --no-fail-fast` on a `git archive` copy of 73127af: 2396 passed, 0 failed). The commit's author reports that all 19 mutants of these rows were killed when each was applied by hand; the table above lists 18 mutants for rows 1 to 12 (1, 2, 2, 1, 3, 1, 2, 1, 1, 2, 1 and 1), and the difference is not accounted for. **This pass re-ran no mutant and the audit was not re-run**, so the kill is the author's figure and no row is recorded as killed by a mutation run of this document's driver.

**State of the 29 rows:** 23 have a test written (rows 1 to 13, 15 to 21 and 27 to 29: 23520b2 and 2eeeafa). **Remaining survivors are only the six suspected-equivalent rows:** 14 (`CHUNK`, `1 << 13` to `1 << 14`), 22 to 24 (the duplicated `publish` statements of `synthdev_wiring.rs`), 25 (`access_size < reg_size` to `<=` in `load_result`) and 26 (the release fence in `ring.rs`). No test is proposed for 25 and 26; rows 14 and 22 to 24 have a proposal above (a write-size recorder, a read of the shared state between a packet and a poll) that no one has written. One site is still without a behavioural test although it is a counter: the undecodable-message branch of `deliver_msi` (`exits.rs:133`, `pci.dropped += 1`), which the audit did not list and `docs/security-review-2026-12-20.md` F8 records.

73127af adds no mutation work. Its real-partition tests (`string_mmio_real.rs`, `multiboot_cli_real.rs`) are ignored tests and are not part of any mutant's test run here.
