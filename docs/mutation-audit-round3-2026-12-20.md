# Mutation audit, round 3, 2026-12-20

A third hand-rolled mutation audit (rounds 1 and 2: `docs/mutation-audit-2026-12-19.md`,
`docs/mutation-audit-round2-2026-12-19.md`), scoped to code written since round 2: the synthetic video and HID devices,
the storvsc disk, string I/O, the sys I/O model, the netvsc media/hybrid/pad paths, the ATA multiple/CHS code, the
engine host of `services.rs`, the COM1 merge of `chipset_host.rs`, the hvsock wire and relay, the Multiboot builder and
loader and the integration-component engine. Nothing in `D:\code\hvworker` other than this document was written; no
source, test or other document was edited and nothing was committed, pushed or downloaded.

## Method and commands

The base is `git archive HEAD` of `420ce88`, so uncommitted work of other agents in the live tree (for example the
modified `report.rs` and `storvsc/disk.rs`) is not in the copies. One tree per worker (`w1` to `w9`), one fresh target
directory per worker, one mutant at a time inside its tree:

    git archive HEAD | tar -x -C <scratch>/ma3/src      # then cp -r to w1..w9
    CARGO_TARGET_DIR=<scratch>/ma3/tgt-wN               # fresh per worker
    cd <scratch>/ma3/wN && cargo test -p hvworker-<crate> --offline    # baseline first, then once per mutant

All nine baselines were green. The driver (`mut3.py`, scratch) lists candidate lines of a source file above its
column-0 `#[cfg(test)]`, applies one textual mutation, runs the crate's tests and restores the file byte for byte. A
failing test is KILLED, a green run SURVIVED, a build failure COMPILE (not counted). Operators: `<`/`<=`, `>`/`>=`,
`==`/`!=`, `&&`/`||`, `+ 1` to `+ 0`, `- 1` to `- 2`; every named `const NAME: ty = N` (any name, not only
MAX/LIMIT/CAP) to `N + 1`; numeric slice ranges `[a..b]` shifted by one; deletion of a single-line match arm. Lines that
mention len, size, max, cap, offset, count, end, idx, pad, align and similar words were taken first, then sampled evenly
by line. `merge_com1` and `drain_tx` of `chipset_host.rs` were mutated by hand as an extra list of 17 (`mut3b.py`),
because the sampler would not reliably land in them.

Nine workers in parallel, about 45 minutes wall clock including three hung mutants (below). No ignored test and no
partition was run. After the last mutant `diff -rq` of every worker's `crates` against the pristine `src/crates`
printed nothing, so every mutated file was restored. The only processes stopped were three test executables that I had
started and that hung on a mutant (a hang is counted KILLED): `link.rs:187` (`q.epoch != epoch` to `==`), and in
`merge_com1` the `total`/`refused` swap and the `fresh = l.pending.clone()` (no `take`) mutant.

### Where the sampling is thin

- Files with few operator sites got fewer than the quota: `hvsock_wire.rs` 7, `data.rs` 10, `link.rs` 9, `string_io.rs`
  12, `io.rs` 13, `disk.rs` 15. The total is 260 mutants, below the cap of 300 because the candidate sites ran out.
- `rndis.rs` and the codecs of `responder.rs` are mostly constants; the 10 mutants each are the constants and the
  comparisons. A codec offset is exercised only where a literal `[a..b]` slice or a named `OFF_*` constant exists; offsets
  written as `b[12]` or `u32_at(m, 0x12)` were not mutated (a different literal form than the sampler matches).
- `chipset_host.rs` (879 lines) was sampled by line, not by function; `merge_com1` and `drain_tx` have the 17 hand
  mutants and the sampler's pending-cap line.
- Match-arm deletion gave few mutants (arms mostly span more than one line) and no survivor.

## Counts

| crate | mutants (counted) | killed | survived | of which equivalent-suspected | real survivors | compile (not counted) |
|---|---|---|---|---|---|---|
| hvworker-vm (video, hid, disk, string_io, services, chipset_host) | 111 | 85 | 26 | 3 | 23 | 1 |
| hvworker-sys (io) | 13 | 13 | 0 | 0 | 0 | 0 |
| hvworker-netvsc (data, link, responder, rndis) | 39 | 36 | 3 | 2 | 1 | 0 |
| hvworker-virtio (ata) | 18 | 15 | 3 | 0 | 3 | 0 |
| hvworker-guestlink (hvsock_wire, hvsock_relay) | 23 | 13 | 10 | 6 | 4 | 1 |
| hvworker-boot (bootinfo, loader) | 34 | 21 | 13 | 0 | 13 | 0 |
| hvworker-hv (ic/engine) | 20 | 15 | 5 | 0 | 5 | 0 |
| total | 258 | 198 | 60 | 11 | 49 | 2 |

Per file (killed / survived): `video` 11/6, `hid` 15/2, `disk` 13/2, `string_io` 11/1, `services` 13/4, `chipset_host` 22/11,
`io` 13/0, `data` 10/0, `link` 7/2, `responder` 10/0, `rndis` 9/1, `ata` 15/3, `hvsock_wire` 5/2, `hvsock_relay` 8/8,
`bootinfo` 10/7, `loader` 11/6, `ic/engine` 15/5. The kill rate is 77 per cent (round 2: 89, round 1: 67). The netvsc
data path, the sys I/O model and the responder arms are well pinned (every mutant killed except three). Of the 49 real
survivors, 21 are constants that tests read only through their own symbol (the figure is a documented number in each
case) and the rest are exact-boundary comparisons.

"Equivalent-suspected" is a judgement from reading the code, not a proof; the eleven are marked `EQ?` below.

## Survivors that need a test

Priority order. The proposed tests are sketches: helper names follow each crate's existing tests, and a near-duplicate
may exist (the cause of a survivor was inferred from the mutant and the surrounding code, the existing tests were not all
re-read).

| # | file:line | mutation | why it survives | proposed test |
|---|---|---|---|---|
| 1 | `hvworker-boot/src/loader.rs:257` | `.filter(\|e\| *e <= run_end)` to `<` | No test places a module so that its end is exactly the end of the RAM run; the last byte of the run is refused. | `module_ending_exactly_at_the_end_of_ram_loads`: RAM layout whose run ends at `align_up(kernel high) + module.len()`; expect `Ok`; one byte more expects `ModuleOutsideRam`. |
| 2 | `hvworker-boot/src/loader.rs:243`, `:250`, `:247` | `loaded.high > u32::MAX + 1` to `>=` and to `+ 0`; `.min(u32::MAX + 1)` to `+ 0`; `high - 1` to `high - 2` | No test with a kernel whose end is exactly 4 GiB (accepted), or 4 GiB + 1 (`KernelAbove4Gib`), or a RAM run clipped at the 4 GiB line; `high - 1` picks the run of the last kernel byte, and one byte earlier is in the same run in every existing layout. | `kernel_ending_exactly_at_4gib_is_accepted_and_one_byte_more_is_refused` with a sparse layout (dry-run store, no 4 GiB buffer); `modules_are_clipped_at_4gib_when_the_run_extends_above`; `run_of_the_last_kernel_byte_is_used_when_ram_has_a_hole_right_after_it` (a hole between the byte at `high - 2` and the one at `high - 1`). |
| 3 | `hvworker-boot/src/loader.rs:203` | `module_bytes > MAX_MODULE_BYTES` to `>=` | Only a total over the cap is tested, not a total exactly at it. | `modules_totalling_exactly_the_cap_are_accepted`: a module of `MAX_MODULE_BYTES` (if the figure is large, build the request through the length check only, with a stub or a lowered test seam). |
| 4 | `hvworker-boot/src/bootinfo.rs:34`, `:46`, `:50`, `:54`, `:58` | `OFF_MEM_LOWER` 4, `OFF_SYMS` 28, `OFF_MMAP_ADDR` 48, `OFF_DRIVES_ADDR` 56, `OFF_LOADER_NAME` 64 each plus one | Tests build and read the structure through these same symbols, so a shifted offset moves writer and reader together. | `multiboot_info_offsets_are_the_specification_numbers`: build with fields set, read raw bytes at the literal Multiboot 0.6.96 offsets (4, 28, 48, 56, 64 and the already pinned ones) and assert the values; `assert_eq!` of the five constants to the literals. |
| 5 | `hvworker-boot/src/bootinfo.rs:93`, `:97` | `MAX_CMDLINE` 4095 to 4096, `MAX_LOADER_NAME` 63 to 64 | No test with a string of exactly the cap (accepted) and the cap plus one (refused). | `cmdline_of_exactly_max_is_kept_and_one_more_is_refused`; the same for the loader name (pin the literals 4095 and 63 too). |
| 6 | `hvworker-hv/src/ic/engine.rs:489`, `:494` | `at != u64::MAX` to `==`; heartbeat arm `&&` to `\|\|` | `next_deadline_ms` has no direct test at all (only `services.rs:867` calls it). No test that the "no deadline" sentinel is skipped, or that a zero heartbeat interval contributes no deadline. | `next_deadline_is_none_before_negotiation_and_the_earliest_hb_or_timesync_after`; `zero_heartbeat_interval_gives_no_deadline`; assert the exact value after a negotiated heartbeat and again after a timesync sample. |
| 7 | `hvworker-hv/src/ic/engine.rs:1057` | `pool + 1 < kvp::POOL_COUNT` to `<=` | The harvest after the last pool is not checked: with `<=` a request for pool `POOL_COUNT` would be sent. | `kvp_harvest_stops_after_the_last_pool`: drive a harvest to completion; assert exactly `POOL_COUNT` `Harvested` events and no further outbound request. |
| 8 | `hvworker-hv/src/ic/engine.rs:527` | `now_ms < self.last_now` to `<=` | A repeated, equal `now_ms` is not tested: with `<=` it counts as a regression. | `equal_time_is_not_a_regression`: step twice with the same `now_ms`; `stats.time_regressions == 0`; then one step backwards gives 1. |
| 9 | `hvworker-hv/src/ic/engine.rs:741` | `elapsed >= shutdown_timeout_ms.max(1)` to `>` | The instant the shutdown request has waited exactly the timeout is not tested. | `shutdown_times_out_at_exactly_the_timeout`: step at `sent + timeout - 1` (still pending) and at `sent + timeout` (`ShutdownOutcome::Timeout`); repeat with timeout 0 (the `max(1)` floor). |
| 10 | `hvworker-vm/src/chipset_host.rs` `merge_com1` (`saturating_add(capped + (sent - taken))`, with `+ lost` removed) | the `lost` term of `com1_merge_dropped` dropped | `pending_lost` is nonzero only when more than `COM1_OUTPUT_CAP` bytes arrive between two merges, and the merge runs after every write, so the integration tests never reach it. | Unit test on the legacy struct: call `drain_tx` with a UART holding more than `COM1_OUTPUT_CAP` bytes (or lower the cap through a test constructor), then `merge_com1`; assert `com1_merge_dropped` includes the lost count. |
| 11 | `chipset_host.rs` `merge_com1`: `if l.pending.is_empty() && l.pending_lost == 0` | second operand to `!= 0` | When `pending` is empty and `pending_lost` is zero the function returns early either way; with `!= 0` the early return is skipped only for `pending_lost != 0` with an empty `pending`, which also needs the case in 10. | Same test as 10 with an empty `pending` and a nonzero `pending_lost` (the early return must not swallow the lost count). |
| 12 | `chipset_host.rs` `merge_com1`: `let lost = l.pending_lost` (no `take`) and `drain_tx`: `pending_lost.saturating_add(0)` | the lost counter is not reset; the lost increment is a no-op | Same reason as 10: the counter is always zero in the tests. | Same test: assert it is zero after a merge and that a second merge does not count it twice. |
| 13 | `chipset_host.rs:330` | `self.pending.len() < COM1_OUTPUT_CAP` to `<=` | The off-by-one of the pending cap needs a burst of exactly the cap in one access. | Test on `drain_tx` (see 10): exactly `CAP` bytes kept, `CAP + 1` gives `pending_lost == 1`. |
| 14 | `chipset_host.rs:526`, `:541` | `off >= ioapic::MMIO_SIZE` (0x100) and `off >= hpet::MMIO_SIZE` (0x400) to `>` | No write at exactly the first offset past the device window (inside the same 4 KiB page). | `mmio_write_at_the_first_byte_past_the_ioapic_window_is_refused` and the same for the HPET: `gpa = BASE + MMIO_SIZE`, size 4; assert `refuse` counted and no `ioapic_accesses` bump. The same for the read path if it has its own check. |
| 15 | `chipset_host.rs:670` | `usize::from(pin) >= PINS` to `>` | `pulse(24)` is never called, so an edge for the pin one past the end would index outside the redirection table. | `pulse_of_pin_24_is_dropped_and_noted`: `stats.dropped == 1` and the note text. |
| 16 | `chipset_host.rs:82`, `:92` | `RTC_PIN` 8 to 9, `LOG_LIMIT` 100 to 101 | Tests read the symbols. | Pin `RTC_PIN == 8` (ISA IRQ 8) with a wire-level assertion (an RTC alarm raises I/O APIC pin 8); log 101 notes and assert 100 are kept and the 101st counted. |
| 17 | `hvworker-vm/src/synthdev/video.rs:490` | `raw.len() - size >= 8` to `>` | A packet padded by exactly 8 bytes (one pad quantum too many) is accepted. | `video_message_with_eight_bytes_of_padding_is_malformed`: pad 7 (accepted) and 8 (dropped_malformed). |
| 18 | `video.rs:65`, `:57`, `:61` | `MAX_MESSAGE_LEN` 0x201a, `MAX_SHAPE_CHUNK` 0x2000, `MAX_MODE_DIM` 8192 each plus one | Only far-over inputs are tested, and the numbers are read through the symbol. | Message of `MAX_MESSAGE_LEN` accepted, `+ 1` (padded to 8) dropped; a shape chunk of `MAX_SHAPE_CHUNK` and `+ 1` bytes; a mode of width 8192 accepted and 8193 refused; pin the three literals. |
| 19 | `video.rs:706` | `m.len() < HEADER` to `<=` | A pointer-shape message of exactly the header (a zero-byte data chunk) is not tested; it is accepted today and would be dropped as malformed. | `pointer_shape_with_no_data_bytes_is_accepted_as_an_empty_chunk` (or documented as refused, whichever the findings document says). |
| 20 | `hvworker-vm/src/synthdev/hid.rs:55`, `:424` | `MAX_MESSAGE_LEN` 0x240 plus one; `t <= MAX_MESSAGE_LEN` to `<` | A message of exactly the cap length is not tested. | HID message whose total is `MAX_MESSAGE_LEN` accepted; plus 8 dropped; pin 0x240. |
| 21 | `hvworker-vm/src/storvsc/disk.rs:300` | `offset >= PAGE` to `>`; `len > cap \|\| offset >= PAGE` to `&&` | No test of a page range whose first-page offset is exactly 4096, or of a length over `cap` with a valid offset (and the converse); presumably a later check in the caller catches the second, which hides it. | `gpa_direct_range_with_offset_equal_to_a_page_is_refused`; `range_longer_than_cap_is_refused_with_a_valid_offset`; `offset_page_or_more_with_a_short_length_is_refused`; assert on `range()` directly. |
| 22 | `hvworker-vm/src/vm/string_io.rs:36` | `MAX_STRING_ELEMENTS` 4096 to 4097 | No test with a repeat count of 4097 that checks exactly 4096 elements moved and `RIP` not advanced. | `rep_count_over_the_cap_moves_exactly_max_elements`: counts 4096 (completes, `RIP` advanced) and 4097 (4096 moved, registers written back, `RIP` unchanged). |
| 23 | `hvworker-vm/src/services.rs:66`, `:74` | `MAX_PACKETS_PER_PASS` 64 to 65; `MAX_LOGGED_PACKETS` 32 to 33 | The per-pass and log caps are read through the symbol. | 65 queued packets: one pass takes 64 and leaves one; 33 logged packets: 32 lines and a "more" marker (whatever the code emits). Pin both literals. |
| 24 | `services.rs:705` | `log_it \|\| (status == 0 && chosen.is_some())` to `status == 0 \|\| chosen.is_some()` | The negotiation-reply log line is not asserted for a nonzero status with a parsed version pair, or for status 0 with no pair. | Feed a negotiation reply with status 1 and a valid pair (no line unless `log_it`); a status-0 reply with an unparseable payload (no "chose" line). |
| 25 | `hvworker-netvsc/src/link.rs:98` | `old != up` to `old == up` in `set_link` | `media_superseded` (a requested state replaced before it was published) is not asserted in the test that flips the state twice. | `a_media_request_replaced_before_it_is_published_counts_as_superseded`: `set_link(true)`, `set_link(false)`: `media_superseded == 1`; `set_link(false)` again gives still 1 (same state is not a supersession). |
| 26 | `hvworker-virtio/src/ata.rs:182` | `MAX_SECTORS_PER_COMMAND` 65 536 to 65 537 | A count of 0 means 65 536 in LBA48; no test uses it (heavy) and the symbol is read in the tests that do. | `lba48_count_zero_means_65536_sectors`: a disk of exactly 65 536 sectors, command with count 0: success; on a 65 535-sector disk the same command fails. Pin the literal. |
| 27 | `ata.rs:63`, `:79` | `REG_DATA` 0x1F0, `REG_ALT_STATUS` 0x3F6 plus one | Tests use the symbols; the integration tests attach the device at the same constants. | `registers_are_at_the_legacy_primary_channel_ports`: drive a `PortBus` with the literals 0x1F0 and 0x3F6 and check a data read and the alternate status. |
| 28 | `hvworker-guestlink/src/hvsock_wire.rs:273` | `version > HVSOCK_THIRD_GUID_AFTER` to `>=` | No test at the version equal to the boundary (5.1): the request must have no third GUID there. | `third_guid_is_sent_only_above_5_1`: `sends_third_guid()` false at 5.1, true at the next version; request length 0x28 vs 0x38 (use the numbers of the module doc). |
| 29 | `hvsock_wire.rs:45` | `STATUS_REFUSED` 1 to 2 | Tests use the symbol or any nonzero status; the value is not pinned. | `status_refused_is_one`; a refused answer with status 1 and one with an arbitrary nonzero status are both refused. |
| 30 | `hvsock_relay.rs:41` | `DEFAULT_RELAY_CONNECTIONS` 16 to 17 | The default is only read through its symbol. | Pin 16 and open 17 connections to a default relay: the 17th is refused. |
| 31 | `hvsock_relay.rs:204` | `conns.is_empty() \|\| now >= end` to `&&` (with `>=` to `>` suspected equivalent) | The join-with-deadline loop is not timed: with `&&` an idle `stop()` would wait the whole `JOIN_DEADLINE`. | `stop_without_connections_returns_well_before_the_join_deadline`: time `stop()` and assert `< JOIN_DEADLINE / 4`. |

### Suspected equivalent (`EQ?`), no test proposed unless noted

| file:line | mutation | why it is probably equivalent |
|---|---|---|
| `hvworker-vm/src/synthdev/video.rs:53` | `MAX_REPLY_LEN` 0x18b to 0x18c | Only used as `Vec::with_capacity(MAX_REPLY_LEN)` (line 363): a capacity hint cannot change behaviour. A test that asserts the longest reply fits (`len() <= MAX_REPLY_LEN`) would make it checked. |
| `hvworker-vm/src/services.rs:552` | `.filter(\|&end\| end <= body.len())` to `<` | When `end == body.len()` the filtered value is `None` and `unwrap_or(body.len())` returns the same index. |
| `hvworker-netvsc/src/link.rs:71` | inner `frame.len() < MIN_FRAME` to `<=` | The outer `if` already excludes `len == MIN_FRAME`, so the inner test never sees it. |
| `hvworker-netvsc/src/rndis.rs:6` | `HALT` 3 to 4 | No code matches on `HALT` (it falls into "anything else": no answer); only the constant exists. A one-line pin (`HALT == 3`) is the only possible test. |
| `hvsock_relay.rs:204` | `Instant::now() >= end` to `>` | An instant exactly equal to the deadline is not observable. |
| `hvsock_relay.rs:235` (two mutants), `:320`, `:372` | `ErrorKind::Interrupted` arms (`==` to `!=`, `\|\|` to `&&`) | A real TCP loopback does not return `Interrupted`; the arms are unreachable from the tests. Only a stream wrapper that injects the error kind could kill them. |
| `hvsock_relay.rs:324` | `if up_off < up.len()` to `<=` | With `up_off == up.len()` the branch writes an empty slice; unless `write` of nothing is treated as closed it changes nothing. Unverified: check what `Ok(0)` does in that arm. |
| `chipset_host.rs` `merge_com1`: `capped + (sent - taken)` with `(sent - taken)` removed | `taken` counts bytes the UART kept **or** dropped (`total_written`: "kept or not", `devices.rs:88`), so `sent - taken` is zero whenever the UART is attached; it differs only if a byte never reaches it. |

## Notes on hangs and compile errors

- `hvworker-netvsc/src/link.rs:187` (`q.epoch != epoch` to `==`) and the two `merge_com1` mutants named above made a
  test spin until I stopped the process. They are counted killed. A test that has a hang as its only failure signal is
  fragile: the real code would be caught only by the test timeout of the harness.
- COMPILE (not counted): `chipset_host.rs:89` `PIN_COUNT` 25 (array length mismatch) and `hvsock_relay.rs:263` (a `||`
  inside a closure parameter list).

## What to do next

1. Rows 1 to 9 first: exact-boundary tests in the loader, the engine deadline and the KVP harvest end (a real defect would
   be an extra pool request or a module refused by one byte).
2. Row 4, 18, 26, 27 and 29 are one-line literal pins (spec numbers); they are cheap and close about 20 of the 49 real survivors.
3. Row 10 to 13 need a direct test on the legacy struct (or a test-only cap) because the integration path merges after
   every write and cannot reach the lost-byte counters.
4. Re-run this audit against the same file list after the tests are added; the 49 real survivors are the target.
