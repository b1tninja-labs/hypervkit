# Mutation audit, round 5, 2026-12-20

A fifth hand-rolled mutation audit (rounds 1 to 4: `docs/mutation-audit-2026-12-19.md`,
`docs/mutation-audit-round2-2026-12-19.md`, `docs/mutation-audit-round3-2026-12-20.md`,
`docs/mutation-audit-round4-2026-12-20.md`), scoped to code added after round 4 landed: the string-MMIO emulation and its
decoder, the hypercall profile and status table, the processor and interrupt clock properties, the clock mask, the
Hyper-V socket link and relay and the TCP relay (connection caps, the overflow set, the idle and backpressure clocks), the
`Legacy` level of the ATA disk and the two command-line flags `--ide-compat` and `--tsc-hz`. Nothing in `D:\code\hvworker`
other than this document was written; no source, test or other document was edited and nothing was committed, pushed or
downloaded. All figures are from `git archive HEAD` of `0ce67e9`, run 2026-12-20.

## Method and commands

The base is `git archive HEAD` of `0ce67e9`, so the uncommitted work of other agents in the live tree is not in the copies.
Eight worker trees (`w1` to `w8`) were copied from one extraction, each with its own `CARGO_TARGET_DIR`, and one mutant was
applied at a time inside one worker tree:

    git archive HEAD | tar -x -C <scratch>/mut5/src          # then cp -r to w1..w8
    CARGO_TARGET_DIR=<scratch>/mut5/tgtN
    cd <scratch>/mut5/wN && cargo test --offline -p <crate> <targets>     # baseline first, then once per mutant

The baseline was green in every worker tree before the first mutant. The driver (`mut5.py`, scratch) takes the lines of a
file in a stated range (always above the file's `#[cfg(test)]`), skips comments, attributes, `use`, `fn` signatures,
string-literal operators and lines with `format!`, `println!`, `write!`, `panic!` or `assert`, applies one textual
mutation, runs the named test targets with a 300 s timeout and restores the file byte for byte. A failing test run is
KILLED, a hang that ran into the timeout is KILLED (the process tree was stopped by its id: only processes this audit
started), a green run SURVIVED, a build failure COMPILE (not counted anywhere below).

**Operator set of round 4, unchanged:** `<`/`<=`, `>`/`>=` flips, `==`/`!=`, `&&`/`||`, `+ 1` to `+ 0`, `- 1` to `- 2`,
`<< N` and `* N` literals plus one, every `const NAME: ty = N` to `N + 1`, `if cond {` to `if !(cond) {`, and a dropped
single-line call or assignment statement (replaced by `();`). Lines mentioning len, size, max, cap, offset, count, end,
idx, pad, flag, mask, base, addr, entry, limit, idle, overflow, timeout or min were taken first (two thirds of each quota),
the rest were sampled at random with a fixed seed per file.

**Added in round 5 (second pass, same files, reported in the same tables):** the round 4 set has no operator for match-arm
literals and boolean results, which is most of what `StringInsn::decode` and the small files are made of (a first pass over
`StringInsn` found 11 sites). A second pass added: `true`/`false` flip, an integer literal after `=>`, `=`, `&`, `|`, `{` or
`(` minus one, `..=` to `..`, `&` to `|`, `saturating_add`/`sub` to `wrapping_`, `min`/`max` swap and a dropped
`return Err(..);`. Sites of the two passes that fall on the same line are separate mutants.

**Test targets (not the whole workspace):**

| file | crate | targets run per mutant |
|---|---|---|
| `mmio_string.rs`, `clock_mask.rs`, `hypercall.rs`, `hypercall/status.rs`, `mmio_decode.rs` (`StringInsn`) | `hvworker-vm` | `--lib`, `fuzz_string_io`, `windows_guest_model`, `survivors3` |
| `clock_frequency.rs` | `hvworker-sys` | `--lib`, `hardening`; the four constants were also run on `hvworker` (`--lib`, `survivors4_cli`) |
| `hvsock_link.rs`, `relay.rs`, `hvsock_relay.rs` | `hvworker-guestlink` | `--lib`, `link_caps`, `relay_hardening`, `relay`, `gaps`, `slots`, `survivors2`, `survivors3` (`fuzz_frame` skipped; no other crate depends on `hvworker-guestlink`, so for these files the targets are the whole set that can see the code) |
| `ata.rs` (Legacy, 605 to 644, plus the `CMD_*` constants 125 to 160) | `hvworker-virtio` | `--lib`, `ata_compat`, `survivors`, `survivors2`, `survivors3`, `ata_multi_chs`, `hardening` |
| `cli.rs` | `hvworker` | `--lib`, `survivors4_cli` |

`StringInsn` (`hvworker-sys/src/mmio_decode.rs`, lines 593 to 717) has no test in `hvworker-sys`; its tests are in
`hvworker-vm/src/vm/mmio_string/tests.rs`. A first run against `hvworker-sys` tests survived every site and was discarded
(wrong target); the figures below are the run against the `hvworker-vm` targets. Ignored (partition) tests were not run.

Eight workers in parallel, about an hour wall clock. Two mutants hung to the 300 s timeout (`mmio_decode.rs:652`, the
dropped `b = cur.next()?` of the prefix loop, and `hvsock_relay.rs:295`, the negated join-loop exit of `stop()`) and are counted KILLED. After the last mutant
`diff -rq` of every worker's `crates` against the pristine `src/crates` printed nothing.

### Where the sampling is thin

- `cli.rs`: the flag code is small. Only 4 sites were generated by the operators in the stated ranges (`parse_ide_compat`
  1237 to 1253, the `--tsc-hz` block 985 to 1003, the call at 893); the rest is usage text, `format!` messages and plain
  field plumbing. To cover the flags anyway 15 hand-written mutants were added: the duplicate-flag check of both flags
  inverted, `parse_ide_compat`'s `has_disk` inverted, each of its three results swapped, the `--tsc-hz` needs-frequency-msrs
  guard inverted, both range bounds moved by one, `tsc_hz` forced to `None` at the parse, in the options struct and in the
  `VmConfig`, `ide_compat` forced to `Strict` in the options struct and in the `VmConfig`, and `--tsc-hz` removed from
  `REFUSED_WITH_MULTIBOOT`. All 19 cli mutants were killed.
- `ata.rs`: `Legacy` is `legacy_command` (lines 612 to 645) and the dispatch arm at 607, plus the `CMD_*` constants for
  those commands. Only 9 plus 9 plus 11 sites exist there; the `CMD_*` constants that are `u8` literals mostly turn into
  COMPILE under the "drop statement" operator (6 of 29 sites). Line 606 (`CMD_SET_FEATURES`, the arm just above) fell into
  the range and is reported, but it is the Strict path, not Legacy.
- `clock_mask.rs` has 15 sites in 106 lines and all were taken. `status.rs` is a table of constants: 14 sites, 5 of them
  COMPILE (a dropped constant). `hypercall.rs` 1 to 253 yielded 28 sites.
- `mmio_string.rs` has 100 candidate sites in lines 1 to 552; 80 were taken (40 per pass).
- `relay.rs` (147 candidates, 40 taken), `hvsock_relay.rs` (116, 40) and `hvsock_link.rs` (53, 40) were sampled, with the
  cap, overflow, idle, timeout and limit lines first. The second pass was not run on the guestlink files.
- `mmio_decode.rs`: the whole of `StringInsn` (54 sites with both passes), nothing of `MmioInsn` (round 4 covered it).
- Early-return and swapped-arm mutants were not generated beyond the dropped `return Err(..);`.
- A survivor may be killed by a test target that was not run (for example the other `hvworker-vm` integration tests
  `linux_golden`, `kvp_linux`, `netvsc_linux`); the survivor counts are upper bounds for `hvworker-vm`, `hvworker-sys` and
  `hvworker-virtio`, and exact for `hvworker-guestlink`.

## Counts

| file | counted | killed | survived | of which equivalent-suspected | real gaps | compile (not counted) |
|---|---|---|---|---|---|---|
| `hvworker-vm/src/vm/mmio_string.rs` | 76 | 65 | 11 | 4 | 7 | 4 |
| `hvworker-sys/src/mmio_decode.rs` (`StringInsn`) | 49 | 34 | 15 | 0 | 15 | 5 |
| `hvworker-vm/src/hypercall/status.rs` | 9 | 8 | 1 | 0 | 1 | 5 |
| `hvworker-vm/src/hypercall.rs` | 26 | 20 | 6 | 1 | 5 | 2 |
| `hvworker-sys/src/clock_frequency.rs` | 10 | 8 | 2 | 0 | 2 | 6 |
| `hvworker-vm/src/vm/clock_mask.rs` | 12 | 12 | 0 | 0 | 0 | 3 |
| `hvworker-guestlink/src/hvsock_link.rs` | 33 | 31 | 2 | 1 | 1 | 7 |
| `hvworker-guestlink/src/relay.rs` | 33 | 17 | 16 | 1 | 15 | 7 |
| `hvworker-guestlink/src/hvsock_relay.rs` | 36 | 27 | 9 | 8 | 1 | 4 |
| `hvworker-virtio/src/ata.rs` (Legacy, constants) | 23 | 21 | 2 | 1 | 1 | 6 |
| `hvworker/src/cli.rs` (`--ide-compat`, `--tsc-hz`) | 19 | 19 | 0 | 0 | 0 | 0 |
| total | 326 | 262 | 64 | 16 | 48 | 49 |

The kill rate is **80.4 per cent** (262 of 326; round 4: 83, round 3: 77, round 2: 89, round 1: 67). Counting the 16
suspected-equivalent survivors out, it is 262 of 310, 84.5 per cent. The two processor-clock constants
(`clock_frequency.rs:26` and `:28`) survive the `hvworker-sys` tests and are killed by `hvworker` cli test
`tsc_hz_reaches_the_config_only_with_the_frequency_flag_and_in_range`; they are counted killed. The two interrupt-clock
constants (`:30`, `:32`) survive both.

What is pinned: the CLI flags (19 of 19), the clock mask (12 of 12), the MMIO string arithmetic and its refusals
(65 of 76), the connection caps and the idle, connect and backpressure clocks of the TCP relay (the cap and clock
comparisons were all killed except the two timing-equality sites below), the `Legacy` command table (21 of 23). What is
not: the `StringInsn` prefix and REX handling (15 of 49 survive, all in the byte tables at lines 655 to 671), the relay's
`PumpReport` and `RelayStats` fields (15 of 16 relay survivors) and the exit-level plumbing of the string emulation, which
the unit tests bypass by building a `StringMmioRequest` by hand.

## Survivors

`EQ?` is suspected equivalent (no input can tell the mutant from the original, or only a timing or a fault the test cannot
cause); `GAP` is a real test gap. "Why it survives" is inferred from the mutated code and from which tests exist by name;
the test files were not read line by line, so check a row against the existing test before writing the proposed one.

| # | file:line | mutation | why it survives | class | proposed test |
|---|---|---|---|---|---|
| 1 | `hvworker-sys/src/mmio_decode.rs:655` and `:660` | the REX range `0x40..=0x4f` to `0x40..=0x4e` and to `0x40..0x4f` (4 mutants, two sites) | No decoder test uses the REX byte `0x4F` (REX.WRXB) as the first or as the second prefix; both ends of the range are pinned only at `0x40` and `0x48`. | GAP | `rex_0x4f_is_a_rex_prefix_with_w`: `StringInsn::decode(&[0x4F, 0xA5], Bits64)` is `Movs`, `elem_size 8`, `len 2`; and `[0x48, 0x4F, 0xA5]` is `Err(RexNotAdjacent)`. |
| 2 | `mmio_decode.rs:656` | `rex_w = b & 8 != 0` to `b \| 8 != 0` | `(b \| 8) != 0` is always true, so every REX prefix would set W. Every 64-bit test uses `0x48`; the tests have no REX without W. | GAP | `a_rex_prefix_without_w_keeps_the_32_bit_element`: `[0x40, 0xA5]`, `[0x41, 0xAB]`, `[0x47, 0xA5]` decode with `elem_size 4`; with `0x66` before the REX, 2; and `[0x44, 0xA4]` keeps 1. |
| 3 | `mmio_decode.rs:662` to `:671` | each byte of the "prefix after REX" list moved down by one: `0x67`, `0xF0`, `0xF2`, `0xF3`, `0x26`, `0x2E`, `0x36`, `0x3E`, `0x64`, `0x65` (10 mutants) | Only `0x66` after REX is tested (`:661` was killed). The other ten prefixes after a REX are never given, so a list entry can be wrong without any test failing. | GAP | `every_legacy_prefix_after_a_rex_is_refused`: for each of the eleven bytes `0x66 0x67 0xF0 0xF2 0xF3 0x26 0x2E 0x36 0x3E 0x64 0x65` and for a second REX (`0x40` and `0x4F`), `[0x48, byte, 0xA5]` in `Bits64` is `Err(Refusal::RexNotAdjacent)`, and the same bytes before the REX decode. |
| 4 | `hvworker-vm/src/vm/mmio_string.rs:50` | `RFLAGS_DF` `1 << 10` to `1 << 11` and to `0 << 10` | The unit tests set `StringMmioRequest::df` directly; the `rflags & RFLAGS_DF` that builds it at `:512` is only run by the exit tests with rflags that has DF clear. | GAP | `df_in_rflags_makes_the_string_instruction_walk_down`: through `mmio_string_exit` (exit tests) a `rep movsb` RAM to device with rflags `0x0400` leaves RSI, RDI lower by the count and the device saw the last element first; with rflags `0x0800` (bit 11) and `0x0000` it walks up. |
| 5 | `mmio_string.rs:220` | `filter(\|n\| *n <= mask)` to `< mask` in `step` | Stepping to an offset equal to the mask (the last byte of the segment, `0xFFFF` in 16-bit code) is never done. With `<` it is marked as a wrap and the next element is refused. | GAP | `a_step_onto_the_last_byte_of_the_16_bit_segment_is_not_a_wrap`: `rep stosb`, 16-bit width, `rdi 0xFFFE`, `rcx 2`: both writes land (offsets `0xFFFE` and `0xFFFF`), the outcome is `Complete` with `rdi == 0` and `rcx == 0`; with `rcx 3` the third element is refused as a wrap. |
| 6 | `mmio_string.rs:322` | `mask_of`: `size * 8` to `size * 9` | The test devices truncate to the access size themselves, so the value handed to `dev_store` is never compared with the exact masked value. | GAP | `a_stos_hands_the_device_the_value_masked_to_the_element_size`: `rax = u64::MAX` for sizes 1, 2, 4 and 8; the recording device sees exactly `0xFF`, `0xFFFF`, `0xFFFF_FFFF`, `u64::MAX`. |
| 7 | `mmio_string.rs:418` and `:421` | drop `out.copy_from_slice(&bytes)`; `_ => false` to `true` in `MonitorStringEnv::ram_read` | `ram_read` of the monitor is reached only through exit tests whose source bytes are zeros and whose sources are inside guest memory. | GAP | `a_string_store_from_guest_ram_delivers_the_bytes_and_a_source_past_ram_is_refused`: write a known pattern into guest RAM, `rep movsb` to a device window and assert the device saw the pattern (kills `:418`); the same with the source at `memory.size() - 1` and a count of 2 and assert the refusal reason and that nothing was written (kills `:421`). |
| 8 | `mmio_string.rs:518` | `mode64: false` to `true` in the request | The 4 GiB wrap of the linear address is tested only on a hand-built request (`a_segment_base_wraps_at_4_gib_outside_64_bit_mode_only`). | GAP | `a_32_bit_string_exit_wraps_the_linear_address_at_4_gib`: 32-bit code, ES base `0xFFFF_FFF0`, `rdi 0x20`, `rep stosb` to RAM: the write lands at `0x10`, not `0x1_0000_0010`. |
| 9 | `hvworker-vm/src/hypercall.rs:19`, `:199`, `:200` | `LOG_LIMIT` 16 to 17 and to 15; `unknown_logged < LOG_LIMIT` to `<=`; drop `unknown_logged += 1` and `+= 0` (5 mutants) | The only test of the limit compares `log().len()` with the symbol `LOG_LIMIT`; no test sends more than 16 unknown calls and counts the lines. | GAP | `at_most_sixteen_unknown_calls_are_logged`: 40 distinct unknown call codes, in the default profile and in `WindowsShaped`; exactly 16 lines name an unknown or expected call, the 17th is absent and the per-code counts still total 40. Pin the literal `16`. |
| 10 | `hypercall/status.rs:21` | `INVALID_PARAMETER` `0x0005` to `0x6` | The table is tested for shape and for the two confirmed values, not entry by entry. The other three values are marked "unconfirmed (from memory)". | GAP (low: the value is unconfirmed) | `the_status_table_values_are_pinned`: only after the TLFS values were read with the spec tool; until then a test would pin a guess, so the row can stay open. |
| 11 | `hvworker-sys/src/clock_frequency.rs:30`, `:32` | `MIN_INTERRUPT_CLOCK_HZ` 1_000_000 to 1_000_001, `MAX_INTERRUPT_CLOCK_HZ` to 10_000_000_001 | The edge tests build their cases from the constants. The processor twins are pinned by a CLI test; the interrupt clock has no flag. | GAP | `the_interrupt_clock_limits_are_1_mhz_and_10_ghz`: literals: 999_999 invalid, 1_000_000 valid, 10_000_000_000 valid, 10_000_000_001 invalid; the same for the processor clock with the literals of the doc comments. |
| 12 | `hvworker-guestlink/src/hvsock_link.rs:36` | `DEFAULT_HVSOCK_CONNECTIONS` 16 to 17 | The default cap is read through the symbol. | GAP (low) | `the_default_link_allows_sixteen_connections`: `HvSockLink::new(default config).max_connections() == 16`, and the 17th open is refused at the cap. |
| 13 | `hvworker-guestlink/src/relay.rs:206`, `:208`, `:257`, `:259`, `:263` | drop `s.buffered_to_guest += ...`; drop the `peak_per_direction` max; `if done` negated; drop the peak update on a finished binding; drop `self.peak = peak` (5 mutants, `stats()` and `pump()`) | `RelayStats` is read back for `connections` and `buffered_from_guest` only. | GAP | `stats_report_buffered_bytes_in_both_directions_and_the_peak_survives_the_connection`: queue bytes both ways with one open binding, `stats()` shows both buffered counts; after the binding finishes `peak_per_direction` still equals the largest occupancy seen. |
| 14 | `relay.rs:264`, `:372`, `:373`, `:237`, `:390`, `:397`, `:408` | drop `rep.connections = ...`, `rep.from_guest += pulled`, `rep.backend_changed \|= pulled > 0`, and `rep.backend_changed = true` after connect, close-after-abort, connect timeout and the shutdown-timeout close (7 mutants) | The tests that call `pump` read the data, not the `PumpReport`. `backend_changed` is the signal that tells the caller to pump the virtio transport, so a lost `true` stalls the guest's receive queue. | GAP | `pump_reports_what_it_did`: one test per event (connect, bytes pulled from the guest, abort close, connect timeout, shutdown timeout) asserting `PumpReport { connections, from_guest, backend_changed }` for that call and `backend_changed == false` for an idle pump. |
| 15 | `relay.rs:337` | drop `pipe.finish(.., TransportReset)` when `backend.info(id)` is `None` | No test removes a connection from under the relay. | GAP | `a_connection_the_backend_forgot_ends_with_a_transport_reset`: bind, then `backend.close`/reset so `info` is `None`; one `pump` later the channel state is `Closed(Guest(TransportReset))`, the binding is gone and `stats().connections == 0`. |
| 16 | `relay.rs:402` | `\|\| rep.to_guest > moved_before` to `&& ...` in the idle clock's `active` | The idle clock restarts when bytes move to the guest, pull from the guest or wait for a reader. Only the pull side and the pending side are exercised. | GAP | `bytes_moving_to_the_guest_keep_the_shutdown_clock_from_expiring`: local side finished, `shutdown_timeout` T, guest receiving a stream for 3T with nothing coming back and nothing pending: the connection is not cut with `Timeout`; the same stream stopped for T is. |
| 17 | `relay.rs:608` | drop `self.pipe.reader_gone()` in `PipeChannel::drop` after `shutdown` | The discard of the guest's remaining bytes for a reader that is gone is not observed. | GAP | `dropping_a_shut_channel_discards_the_guests_remaining_bytes`: shut, drop, the guest sends 1 KiB; `stats().buffered_from_guest == 0` and the binding ends at `shutdown_timeout` at the latest. |
| 18 | `relay.rs:357` | drop `pipe.notify_all()` after a clean guest shutdown without EOF | Wake-up latency only: the readers in the tests poll with a timeout. | EQ? | A reader blocked in the pipe's condvar wait with no timeout: after `ConnState::Closed(Shutdown)` without EOF it returns the pulled bytes without another pump. Otherwise leave it. |
| 19 | `hvworker-guestlink/src/hvsock_relay.rs:308` | drop `self.stop()` in `Drop for HvSockRelay` | `stop()` is called by every test; no test drops the relay without it. | GAP | `dropping_the_relay_stops_the_listener_and_joins_its_clients`: bind, connect one client, drop, then a new connection to the port is refused and `accept_threads()` is back to its value before. |
| 20 | `hvsock_relay.rs:295`, `:507` | `Instant::now() >= end` to `>`; `now.duration_since(started) >= limits.connect` to `>` | Two instants that are equal to the nanosecond; no input can tell them apart in a run that sleeps. | EQ? | None. |
| 21 | `hvsock_relay.rs:301` | drop `thread::sleep(IDLE)` in `stop()` | The join loop would busy-wait until the threads end; same result, more CPU. | EQ? | None. |
| 22 | `hvsock_relay.rs:325`, `:326` | `ConnectionAborted` `==` to `!=`; `\|\|` to `&&` in the accept error arm | The other arm only sleeps 10 ms before the next accept; both arms loop. | EQ? | None (a test would need an accept error injected). |
| 23 | `hvsock_relay.rs:347` | drop `setup_failed.fetch_add(1)` | `set_nonblocking` on a live loopback stream does not fail; the counter cannot be reached without fault injection. | EQ? | A `GuestChannel`-style seam for the stream would be needed; not worth it. |
| 24 | `hvsock_relay.rs:427`, `:436` | drop `progress = true` on a local EOF; `Interrupted` `==` to `!=` | A local EOF makes progress in the same turn through the shutdown path; `Interrupted` cannot be produced on a loopback socket. Only the nap length differs. | EQ? | None. |
| 25 | `hvworker-guestlink/src/hvsock_link.rs:175` | drop `entry.shut_pending = false` | A second accepted `ConnectResult` is a violation and returns before this line. | EQ? | None. |
| 26 | `mmio_string.rs:319`, `:414`, `:449`, `:534` | `size >= 8` to `>= 7`; `return false` of the `usize::try_from` on a 64-bit host; `saturating_add` to `wrapping_add` on a refusal counter; `Vec::with_capacity(4)` to `3` | Sizes are 1, 2, 4 or 8; `usize` is 64-bit; a `u64` counter does not overflow; a capacity hint. | EQ? | None. |
| 27 | `hypercall.rs:138` | `saturating_add` to `wrapping_add` on a per-code counter | A `u64` counter that cannot overflow in a run. | EQ? | None. |
| 28 | `hvworker-virtio/src/ata.rs:640` | drop `self.tf[0][1] = self.tf[0][0]` in `CHECK POWER MODE` | Only the previous-value half of the sector count register changes, visible through a HOB read right after the command; what the HOB shows after `CHECK POWER MODE` is itself unconfirmed ("from memory"). | EQ? | None until the behaviour is read from the ATA text. |
| 29 | `ata.rs:606` | `CMD_SET_FEATURES => intrq = true` to `false` | Not a Legacy path (the Strict arm above it); no test checks that `SET FEATURES` raises the interrupt. | GAP | `set_features_raises_the_interrupt_in_both_compat_levels`: with `Strict` and with `Legacy`, `SET FEATURES` (0xEF) leaves `intrq` pending (status read clears it) and no error. |

29 rows cover the 64 survivors. Counting by mutant, 48 are real gaps (rows 1 to 17, 19 and 29) and 16 are suspected
equivalent (rows 18, 20 to 28).

## Proposed work, in order

1. `StringInsn` byte tables (rows 1 to 3): 15 of 49 decoder survivors, one test file, no fixture needed.
2. The string emulation at the exit level (rows 4, 5, 6, 7, 8): five small tests through `mmio_string_exit` and one
   `step` boundary; they pin the DF bit, the 16-bit boundary, the value mask, `ram_read` and the 32-bit wrap.
3. The relay's report and stats (rows 13 to 17): `pump` and `stats` are the interface the monitor uses; `backend_changed`
   is load-bearing (row 14).
4. Constants and limits (rows 9, 11, 12), then the drop of the relay (19) and `SET FEATURES` (29). Row 10 waits for a
   source for the status values.

## Per-mutant record

Every mutant of the run: line, operator, result, and the first killing test (`+N`: that many more tests failed). The line
numbers are those of `0ce67e9`. The 49 COMPILE rows are not counted.

#### `mmio_string.rs` (80 sites: 65 killed, 11 survived, 4 compile)

| line | operator | result | killed by |
|---|---|---|---|
| 47 | drop stmt | COMPILE (not counted) |  |
| 50 | <<N->N+1 | SURVIVED |  |
| 50 | drop stmt | COMPILE (not counted) |  |
| 50 | literal N->N-1 | SURVIVED |  |
| 52 | literal N->N-1 | KILLED | string_mmio_refusals_are_counted_by_reason_and_end_the_run |
| 172 | literal N->N-1 | KILLED | sixteen_bit_addresses_wrap_the_registers_but_refuse_the_offset +2 |
| 181 | literal N->N-1 | KILLED | sixteen_bit_addresses_wrap_the_registers_but_refuse_the_offset |
| 181 | &->\| | KILLED | rep_movsw_from_ram_to_the_hpet_in_16_bit_code_uses_the_segment_bases_and_wraps_rip +2 |
| 181 | &->\| | KILLED | rep_movsw_from_ram_to_the_hpet_in_16_bit_code_uses_the_segment_bases_and_wraps_rip +2 |
| 182 | &->\| | KILLED | a_string_exit_that_runs_off_the_device_page_stops_with_the_registers_and_no_rip +8 |
| 196 | &->\| | KILLED | rep_movsb_from_the_hpet_to_ram_reads_the_device_and_writes_the_guest +16 |
| 197 | bool flip | KILLED | a_string_exit_that_runs_off_the_device_page_stops_with_the_registers_and_no_rip +15 |
| 206 | -1->-2 | KILLED | rep_movsb_from_the_hpet_to_ram_reads_the_device_and_writes_the_guest +2 |
| 207 | drop stmt | COMPILE (not counted) |  |
| 207 | <=->< | KILLED | sixteen_bit_addresses_wrap_the_registers_but_refuse_the_offset |
| 208 | \|\|->&& | KILLED | sixteen_bit_addresses_wrap_the_registers_but_refuse_the_offset +1 |
| 208 | if cond->!(cond) | KILLED | a_string_exit_that_runs_off_the_device_page_stops_with_the_registers_and_no_rip +15 |
| 212 | &->\| | KILLED | rep_movsw_from_ram_to_the_hpet_in_16_bit_code_uses_the_segment_bases_and_wraps_rip +15 |
| 220 | <=->< | SURVIVED |  |
| 223 | drop stmt | KILLED | a_string_exit_that_runs_off_the_device_page_stops_with_the_registers_and_no_rip +11 |
| 225 | drop stmt | KILLED | sixteen_bit_addresses_wrap_the_registers_but_refuse_the_offset |
| 225 | bool flip | KILLED | sixteen_bit_addresses_wrap_the_registers_but_refuse_the_offset |
| 230 | &->\| | KILLED | sixteen_bit_addresses_wrap_the_registers_but_refuse_the_offset +1 |
| 245 | if cond->!(cond) | KILLED | a_string_exit_that_runs_off_the_device_page_stops_with_the_registers_and_no_rip +16 |
| 246 | drop early Err return | KILLED | string_mmio_refusals_are_counted_by_reason_and_end_the_run +1 |
| 248 | if cond->!(cond) | KILLED | a_string_exit_that_runs_off_the_device_page_stops_with_the_registers_and_no_rip +16 |
| 248 | literal N->N-1 | KILLED | rep_movs_from_ram_to_the_device_for_every_size_and_direction +2 |
| 248 | literal N->N-1 | KILLED | rep_movsw_from_ram_to_the_hpet_in_16_bit_code_uses_the_segment_bases_and_wraps_rip +2 |
| 248 | literal N->N-1 | COMPILE (not counted) |  |
| 249 | drop early Err return | KILLED | refusals_are_named_and_touch_nothing +1 |
| 251 | &&->\|\| | KILLED | a_string_exit_that_runs_off_the_device_page_stops_with_the_registers_and_no_rip +13 |
| 251 | ==->!= | KILLED | string_mmio_refusals_are_counted_by_reason_and_end_the_run +5 |
| 252 | drop early Err return | KILLED | string_mmio_refusals_are_counted_by_reason_and_end_the_run +1 |
| 258 | &->\| | KILLED | a_string_exit_that_runs_off_the_device_page_stops_with_the_registers_and_no_rip +12 |
| 262 | min<->max | KILLED | rep_stosd_to_the_ioapic_window_in_32_bit_code_is_emulated +11 |
| 265 | if cond->!(cond) | KILLED | string_mmio_refusals_are_counted_by_reason_and_end_the_run +2 |
| 273 | ==->!= | KILLED | a_string_exit_that_runs_off_the_device_page_stops_with_the_registers_and_no_rip +15 |
| 278 | &->\| | KILLED | rep_stos_to_the_device_for_every_size_and_direction |
| 281 | <-><= | KILLED | rep_movsw_from_ram_to_the_hpet_in_16_bit_code_uses_the_segment_bases_and_wraps_rip +11 |
| 281 | if cond->!(cond) | KILLED | a_string_exit_that_runs_off_the_device_page_stops_with_the_registers_and_no_rip +16 |
| 289 | literal N->N-1 | KILLED | a_string_exit_that_runs_off_the_device_page_stops_with_the_registers_and_no_rip +12 |
| 290 | drop stmt | KILLED | a_string_exit_that_runs_off_the_device_page_stops_with_the_registers_and_no_rip +11 |
| 292 | drop stmt | KILLED | rep_movsb_from_the_hpet_to_ram_reads_the_device_and_writes_the_guest +5 |
| 298 | <-><= | KILLED | rep_stosd_to_the_ioapic_window_in_32_bit_code_is_emulated +7 |
| 319 | >=->> | KILLED | seeded_fuzz_of_20000_register_and_memory_states_keeps_its_invariants +1 |
| 319 | if cond->!(cond) | KILLED | seeded_fuzz_of_20000_register_and_memory_states_keeps_its_invariants +1 |
| 319 | literal N->N-1 | SURVIVED |  |
| 322 | -1->-2 | KILLED | a_segment_base_wraps_at_4_gib_outside_64_bit_mode_only +1 |
| 322 | *N->N+1 | SURVIVED |  |
| 341 | if cond->!(cond) | KILLED | string_mmio_refusals_are_counted_by_reason_and_end_the_run +7 |
| 341 | ==->!= | KILLED | rep_movsb_from_the_hpet_to_ram_reads_the_device_and_writes_the_guest +7 |
| 354 | drop early Err return | KILLED | a_device_on_both_sides_is_refused_before_the_device_is_touched +1 |
| 357 | if cond->!(cond) | KILLED | a_copy_through_a_device_that_aliases_ram_overlaps_element_by_element +4 |
| 366 | drop early Err return | KILLED | a_device_on_both_sides_is_refused_before_the_device_is_touched +2 |
| 372 | if cond->!(cond) | KILLED | rep_movsb_from_the_hpet_to_ram_reads_the_device_and_writes_the_guest +2 |
| 387 | &->\| | KILLED | rep_stosd_to_the_ioapic_window_in_32_bit_code_is_emulated +2 |
| 388 | literal N->N-1 | KILLED | the_next_instruction_pointer_wraps_at_the_code_size |
| 388 | &->\| | KILLED | rep_movsw_from_ram_to_the_hpet_in_16_bit_code_uses_the_segment_bases_and_wraps_rip +1 |
| 414 | bool flip | SURVIVED |  |
| 417 | ==->!= | KILLED | rep_movsb_from_the_hpet_to_ram_reads_the_device_and_writes_the_guest +1 |
| 418 | drop stmt | SURVIVED |  |
| 419 | bool flip | KILLED | rep_movsw_from_ram_to_the_hpet_in_16_bit_code_uses_the_segment_bases_and_wraps_rip +1 |
| 421 | bool flip | SURVIVED |  |
| 449 | drop stmt | KILLED | string_mmio_refusals_are_counted_by_reason_and_end_the_run |
| 449 | saturating->wrapping | SURVIVED |  |
| 449 | literal N->N-1 | KILLED | string_mmio_refusals_are_counted_by_reason_and_end_the_run |
| 463 | ==->!= | KILLED | a_string_exit_that_runs_off_the_device_page_stops_with_the_registers_and_no_rip +5 |
| 463 | if cond->!(cond) | KILLED | a_string_exit_that_runs_off_the_device_page_stops_with_the_registers_and_no_rip +5 |
| 470 | drop stmt | KILLED | string_mmio_refusals_are_counted_by_reason_and_end_the_run |
| 478 | bool flip | KILLED | rep_movsb_from_the_hpet_to_ram_reads_the_device_and_writes_the_guest +1 |
| 479 | bool flip | KILLED | a_string_exit_that_runs_off_the_device_page_stops_with_the_registers_and_no_rip +2 |
| 512 | !=->== | KILLED | a_string_exit_that_runs_off_the_device_page_stops_with_the_registers_and_no_rip +1 |
| 512 | &->\| | KILLED | a_string_exit_that_runs_off_the_device_page_stops_with_the_registers_and_no_rip +1 |
| 518 | bool flip | SURVIVED |  |
| 519 | &->\| | KILLED | a_string_exit_that_runs_off_the_device_page_stops_with_the_registers_and_no_rip +3 |
| 533 | ==->!= | KILLED | a_string_exit_that_runs_off_the_device_page_stops_with_the_registers_and_no_rip +1 |
| 534 | literal N->N-1 | SURVIVED |  |
| 538 | ==->!= | KILLED | a_string_exit_that_runs_off_the_device_page_stops_with_the_registers_and_no_rip +1 |
| 541 | drop stmt | KILLED | a_string_exit_that_runs_off_the_device_page_stops_with_the_registers_and_no_rip +1 |
| 548 | saturating->wrapping | KILLED | the_string_element_counter_prints_only_when_it_is_not_zero |

#### `mmio_decode.rs` (54 sites: 34 killed, 15 survived, 5 compile)

| line | operator | result | killed by |
|---|---|---|---|
| 635 | bool flip | KILLED | movs_and_stos_decode_with_their_prefixes |
| 635 | bool flip | KILLED | a_string_exit_that_runs_off_the_device_page_stops_with_the_registers_and_no_rip +3 |
| 635 | bool flip | KILLED | rep_movsw_from_ram_to_the_hpet_in_16_bit_code_uses_the_segment_bases_and_wraps_rip +5 |
| 635 | bool flip | KILLED | a_string_exit_that_runs_off_the_device_page_stops_with_the_registers_and_no_rip +1 |
| 640 | bool flip | KILLED | movs_and_stos_decode_with_their_prefixes |
| 641 | bool flip | KILLED | movs_and_stos_decode_with_their_prefixes |
| 642 | bool flip | KILLED | other_string_instructions_and_odd_bytes_keep_their_refusals |
| 643 | literal N->N-1 | KILLED | a_string_exit_that_runs_off_the_device_page_stops_with_the_registers_and_no_rip +5 |
| 643 | bool flip | KILLED | a_string_exit_that_runs_off_the_device_page_stops_with_the_registers_and_no_rip +3 |
| 652 | drop stmt | KILLED | timeout (hang) |
| 654 | bool flip | KILLED | a_string_exit_that_runs_off_the_device_page_stops_with_the_registers_and_no_rip +1 |
| 655 | &&->\|\| | KILLED | movs_and_stos_decode_with_their_prefixes +1 |
| 655 | if cond->!(cond) | KILLED | a_string_exit_that_runs_off_the_device_page_stops_with_the_registers_and_no_rip +5 |
| 655 | ==->!= | KILLED | other_string_instructions_and_odd_bytes_keep_their_refusals +1 |
| 655 | ..=->.. | SURVIVED |  |
| 655 | literal N->N-1 | SURVIVED |  |
| 656 | !=->== | KILLED | movs_and_stos_decode_with_their_prefixes |
| 656 | drop stmt | KILLED | movs_and_stos_decode_with_their_prefixes |
| 656 | literal N->N-1 | KILLED | movs_and_stos_decode_with_their_prefixes |
| 656 | &->\| | SURVIVED |  |
| 657 | drop stmt | KILLED | movs_and_stos_decode_with_their_prefixes |
| 660 | literal N->N-1 | SURVIVED |  |
| 660 | ..=->.. | SURVIVED |  |
| 661 | literal N->N-1 | KILLED | other_string_instructions_and_odd_bytes_keep_their_refusals |
| 662 | literal N->N-1 | SURVIVED |  |
| 663 | literal N->N-1 | SURVIVED |  |
| 664 | literal N->N-1 | SURVIVED |  |
| 665 | literal N->N-1 | SURVIVED |  |
| 666 | literal N->N-1 | SURVIVED |  |
| 667 | literal N->N-1 | SURVIVED |  |
| 668 | literal N->N-1 | SURVIVED |  |
| 669 | literal N->N-1 | SURVIVED |  |
| 670 | literal N->N-1 | SURVIVED |  |
| 671 | literal N->N-1 | SURVIVED |  |
| 673 | drop early Err return | KILLED | other_string_instructions_and_odd_bytes_keep_their_refusals |
| 677 | literal N->N-1 | KILLED | rep_movsw_from_ram_to_the_hpet_in_16_bit_code_uses_the_segment_bases_and_wraps_rip +1 |
| 678 | literal N->N-1 | KILLED | a_string_exit_that_runs_off_the_device_page_stops_with_the_registers_and_no_rip +2 |
| 682 | if cond->!(cond) | KILLED | a_string_exit_that_runs_off_the_device_page_stops_with_the_registers_and_no_rip +5 |
| 683 | drop early Err return | KILLED | other_string_instructions_and_odd_bytes_keep_their_refusals |
| 686 | literal N->N-1 | KILLED | movs_and_stos_decode_with_their_prefixes |
| 688 | if cond->!(cond) | KILLED | rep_movsw_from_ram_to_the_hpet_in_16_bit_code_uses_the_segment_bases_and_wraps_rip +1 |
| 695 | if cond->!(cond) | KILLED | a_string_exit_that_runs_off_the_device_page_stops_with_the_registers_and_no_rip +2 |
| 703 | bool flip | COMPILE (not counted) |  |
| 703 | literal N->N-1 | KILLED | movs_and_stos_decode_with_their_prefixes |
| 703 | bool flip | COMPILE (not counted) |  |
| 704 | bool flip | COMPILE (not counted) |  |
| 704 | literal N->N-1 | KILLED | movs_and_stos_decode_with_their_prefixes |
| 704 | bool flip | COMPILE (not counted) |  |
| 705 | literal N->N-1 | KILLED | movs_and_stos_decode_with_their_prefixes |
| 705 | bool flip | COMPILE (not counted) |  |
| 709 | ==->!= | KILLED | a_string_exit_that_runs_off_the_device_page_stops_with_the_registers_and_no_rip +2 |
| 709 | &->\| | KILLED | rep_movsb_from_the_hpet_to_ram_reads_the_device_and_writes_the_guest +1 |
| 709 | literal N->N-1 | KILLED | a_string_exit_that_runs_off_the_device_page_stops_with_the_registers_and_no_rip +1 |
| 709 | literal N->N-1 | KILLED | rep_movsb_from_the_hpet_to_ram_reads_the_device_and_writes_the_guest +1 |

#### `status.rs` (14 sites: 8 killed, 1 survived, 5 compile)

| line | operator | result | killed by |
|---|---|---|---|
| 12 | const N->N+1 | KILLED | the_status_table_has_unique_sourced_entries |
| 12 | drop stmt | COMPILE (not counted) |  |
| 15 | drop stmt | COMPILE (not counted) |  |
| 17 | drop stmt | COMPILE (not counted) |  |
| 17 | const N->N+1 | KILLED | the_status_table_has_unique_sourced_entries |
| 17 | literal N->N-1 | KILLED | the_status_table_has_unique_sourced_entries |
| 19 | const N->N+1 | KILLED | the_status_table_has_unique_sourced_entries |
| 19 | drop stmt | COMPILE (not counted) |  |
| 19 | literal N->N-1 | KILLED | the_status_table_has_unique_sourced_entries |
| 21 | const N->N+1 | SURVIVED |  |
| 21 | drop stmt | COMPILE (not counted) |  |
| 21 | literal N->N-1 | KILLED | the_status_table_has_unique_sourced_entries |
| 68 | ==->!= | KILLED | the_status_table_has_unique_sourced_entries |
| 123 | ==->!= | KILLED | the_expected_windows_calls_are_the_matrix_codes +1 |

#### `hypercall.rs` (28 sites: 20 killed, 6 survived, 2 compile)

| line | operator | result | killed by |
|---|---|---|---|
| 19 | const N->N+1 | SURVIVED |  |
| 19 | drop stmt | COMPILE (not counted) |  |
| 19 | literal N->N-1 | SURVIVED |  |
| 126 | drop stmt | KILLED | set_profile_switches_the_dispatcher |
| 138 | drop stmt | KILLED | set_profile_switches_the_dispatcher +2 |
| 138 | saturating->wrapping | SURVIVED |  |
| 138 | literal N->N-1 | KILLED | the_windows_profile_answers_the_same_status_and_counts_each_refusal +2 |
| 166 | drop stmt | KILLED | a_fast_signal_event_takes_the_connection_id_from_rdx +5 |
| 166 | saturating->wrapping | KILLED | a_hypercall_counter_saturates_instead_of_wrapping |
| 166 | literal N->N-1 | KILLED | a_slow_post_message_reaches_the_host_and_the_replies_come_back +5 |
| 167 | <-><= | KILLED | only_the_first_sixteen_calls_are_logged |
| 167 | if cond->!(cond) | KILLED | only_the_first_sixteen_calls_are_logged |
| 180 | drop stmt | KILLED | a_fast_post_message_is_counted_as_stubbed_in_both_profiles |
| 186 | &->\| | KILLED | a_fast_signal_event_takes_the_connection_id_from_rdx |
| 195 | ==->!= | KILLED | the_default_profile_is_linux_and_counts_no_refusal +1 |
| 196 | if cond->!(cond) | KILLED | the_default_profile_is_linux_and_counts_no_refusal +1 |
| 197 | drop stmt | KILLED | set_profile_switches_the_dispatcher +1 |
| 199 | if cond->!(cond) | KILLED | an_unknown_call_is_answered_invalid_hypercall_code_and_logged +1 |
| 199 | <-><= | SURVIVED |  |
| 200 | drop stmt | SURVIVED |  |
| 200 | literal N->N-1 | SURVIVED |  |
| 226 | +1->+0 | KILLED | a_declared_size_over_240_is_cut_to_the_slot +1 |
| 228 | literal N->N-1 | KILLED | a_slow_post_message_reaches_the_host_and_the_replies_come_back +1 |
| 229 | min<->max | KILLED | the_report_keeps_at_most_the_byte_cap +1 |
| 231 | literal N->N-1 | KILLED | a_slow_post_message_reaches_the_host_and_the_replies_come_back +55 |
| 239 | ==->!= | KILLED | a_slow_post_message_reaches_the_host_and_the_replies_come_back +1 |
| 242 | drop stmt | COMPILE (not counted) |  |
| 246 | literal N->N-1 | KILLED | a_slow_post_message_reaches_the_host_and_the_replies_come_back |

#### `clock_frequency.rs` (16 sites: 8 killed, 2 survived, 6 compile)

| line | operator | result | killed by |
|---|---|---|---|
| 20 | drop stmt | COMPILE (not counted) |  |
| 20 | const N->N+1 | KILLED | the_property_codes_are_the_headers |
| 22 | drop stmt | COMPILE (not counted) |  |
| 22 | const N->N+1 | KILLED | the_property_codes_are_the_headers |
| 26 | const N->N+1 | KILLED | tsc_hz_reaches_the_config_only_with_the_frequency_flag_and_in_range (hvworker) |
| 26 | drop stmt | COMPILE (not counted) |  |
| 28 | const N->N+1 | KILLED | tsc_hz_reaches_the_config_only_with_the_frequency_flag_and_in_range (hvworker) |
| 28 | drop stmt | COMPILE (not counted) |  |
| 30 | drop stmt | COMPILE (not counted) |  |
| 30 | const N->N+1 | SURVIVED |  |
| 32 | drop stmt | COMPILE (not counted) |  |
| 32 | const N->N+1 | SURVIVED |  |
| 37 | ..=->.. | KILLED | the_processor_clock_range_has_inclusive_edges |
| 43 | ..=->.. | KILLED | the_interrupt_clock_range_has_inclusive_edges |
| 49 | if cond->!(cond) | KILLED | an_invalid_value_is_refused_and_a_valid_one_is_little_endian |
| 58 | if cond->!(cond) | KILLED | an_invalid_value_is_refused_and_a_valid_one_is_little_endian |

#### `clock_mask.rs` (15 sites: 12 killed, 0 survived, 3 compile)

| line | operator | result | killed by |
|---|---|---|---|
| 32 | drop stmt | COMPILE (not counted) |  |
| 32 | const N->N+1 | KILLED | the_windows_clock_line_is_printed_only_when_a_clock_flag_is_set +2 |
| 34 | drop stmt | COMPILE (not counted) |  |
| 34 | <<N->N+1 | KILLED | the_windows_clock_line_is_printed_only_when_a_clock_flag_is_set +1 |
| 34 | literal N->N-1 | KILLED | the_windows_clock_line_is_printed_only_when_a_clock_flag_is_set +1 |
| 36 | drop stmt | COMPILE (not counted) |  |
| 36 | <<N->N+1 | KILLED | the_windows_clock_line_is_printed_only_when_a_clock_flag_is_set +1 |
| 36 | literal N->N-1 | KILLED | the_windows_clock_line_is_printed_only_when_a_clock_flag_is_set +1 |
| 44 | if cond->!(cond) | KILLED | the_windows_clock_line_is_printed_only_when_a_clock_flag_is_set +2 |
| 45 | drop stmt | KILLED | the_windows_clock_line_is_printed_only_when_a_clock_flag_is_set +1 |
| 47 | if cond->!(cond) | KILLED | the_windows_clock_line_is_printed_only_when_a_clock_flag_is_set +2 |
| 48 | drop stmt | KILLED | the_windows_clock_line_is_printed_only_when_a_clock_flag_is_set +1 |
| 77 | if cond->!(cond) | KILLED | an_unreadable_zero_or_out_of_range_value_is_refused_with_a_clear_error +2 |
| 88 | if cond->!(cond) | KILLED | an_unreadable_zero_or_out_of_range_value_is_refused_with_a_clear_error +1 |
| 97 | if cond->!(cond) | KILLED | an_unreadable_zero_or_out_of_range_value_is_refused_with_a_clear_error +1 |

#### `hvsock_link.rs` (40 sites: 31 killed, 2 survived, 7 compile)

| line | operator | result | killed by |
|---|---|---|---|
| 36 | const N->N+1 | SURVIVED |  |
| 38 | drop stmt | COMPILE (not counted) |  |
| 38 | const N->N+1 | KILLED | the_link_cap_arithmetic_is_checked |
| 44 | *N->N+1 | KILLED | the_link_connection_cap_follows_the_total_memory_cap_at_its_exact_edges |
| 44 | drop stmt | COMPILE (not counted) |  |
| 47 | drop stmt | COMPILE (not counted) |  |
| 137 | *N->N+1 | KILLED | the_peer_event_queue_is_bounded +1 |
| 146 | if cond->!(cond) | KILLED | dropping_a_channel_cancels_it_and_frees_the_slot +2 |
| 146 | >=->> | KILLED | the_pending_table_prunes_entries_whose_release_event_was_dropped |
| 148 | if cond->!(cond) | KILLED | the_pending_table_prunes_entries_whose_release_event_was_dropped |
| 152 | if cond->!(cond) | KILLED | a_long_unpolled_run_still_closes_everything_once +1 |
| 153 | drop stmt | KILLED | a_full_overflow_set_evicts_its_oldest_and_counts_it |
| 154 | drop stmt | KILLED | a_full_overflow_set_evicts_its_oldest_and_counts_it |
| 156 | drop stmt | KILLED | a_full_overflow_set_evicts_its_oldest_and_counts_it +1 |
| 169 | if cond->!(cond) | KILLED | an_oversize_data_event_resets_the_channel_with_a_protocol_cause |
| 170 | drop stmt | KILLED | an_oversize_data_event_resets_the_channel_with_a_protocol_cause |
| 174 | &&->\|\| | KILLED | a_peer_that_never_reads_cannot_make_the_host_buffer_more_than_the_ring +10 |
| 174 | if cond->!(cond) | KILLED | a_frame_written_one_byte_at_a_time_is_reassembled_by_the_agent +13 |
| 175 | drop stmt | SURVIVED |  |
| 267 | >->>= | KILLED | the_link_cap_arithmetic_is_checked +1 |
| 284 | drop stmt | COMPILE (not counted) |  |
| 294 | drop stmt | KILLED | the_pending_table_prunes_entries_whose_release_event_was_dropped |
| 318 | drop stmt | KILLED | the_allow_list_maps_ports_to_caller_supplied_ids |
| 361 | drop stmt | COMPILE (not counted) |  |
| 365 | drop stmt | KILLED | a_connect_timeout_fails_the_channel_and_a_late_result_is_refused |
| 374 | drop stmt | KILLED | an_id_not_on_the_allow_list_is_refused_and_counted +1 |
| 380 | >=->> | KILLED | dropping_a_channel_cancels_it_and_frees_the_slot +2 |
| 380 | if cond->!(cond) | KILLED | a_connect_timeout_fails_the_channel_and_a_late_result_is_refused +41 |
| 381 | drop stmt | KILLED | dropping_a_channel_cancels_it_and_frees_the_slot +1 |
| 384 | if cond->!(cond) | KILLED | a_clean_close_differs_from_an_abrupt_one +41 |
| 384 | >=->> | KILLED | the_peer_event_queue_is_bounded |
| 385 | drop stmt | KILLED | the_peer_event_queue_is_bounded |
| 402 | drop stmt | COMPILE (not counted) |  |
| 403 | drop stmt | KILLED | a_local_client_reaches_the_agent_and_reads_its_hello |
| 480 | drop stmt | COMPILE (not counted) |  |
| 481 | ==->!= | KILLED | a_clean_close_differs_from_an_abrupt_one +16 |
| 541 | if cond->!(cond) | KILLED | a_connect_timeout_fails_the_channel_and_a_late_result_is_refused +25 |
| 577 | drop stmt | KILLED | shutdown_while_connecting_is_applied_on_accept +1 |
| 605 | if cond->!(cond) | KILLED | a_refusing_peer_gives_connection_refused +5 |
| 605 | !=->== | KILLED | a_refusing_peer_gives_connection_refused +5 |

#### `relay.rs` (80 sites: 44 killed, 25 survived, 11 compile)

| line | operator | result | killed by |
|---|---|---|---|
| 15 | const N->N+1 | KILLED | the_relay_connection_cap_follows_the_buffer_total_at_its_exact_edges |
| 18 | drop stmt | COMPILE (not counted) |  |
| 20 | *N->N+1 | KILLED | every_limit_is_clamped_at_its_exact_edges_and_the_shutdown_timeout_is_not |
| 22 | drop stmt | COMPILE (not counted) |  |
| 24 | drop stmt | COMPILE (not counted) |  |
| 24 | *N->N+1 | KILLED | the_relay_connection_cap_follows_the_buffer_total_at_its_exact_edges |
| 29 | *N->N+1 | KILLED | the_relay_connection_cap_follows_the_buffer_total_at_its_exact_edges |
| 36 | drop stmt | COMPILE (not counted) |  |
| 42 | drop stmt | COMPILE (not counted) |  |
| 47 | *N->N+1 | KILLED | the_connection_cap_is_clamped_to_the_total_memory_cap |
| 51 | drop stmt | COMPILE (not counted) |  |
| 65 | drop stmt | COMPILE (not counted) |  |
| 69 | drop stmt | COMPILE (not counted) |  |
| 69 | const N->N+1 | KILLED | a_default_relay_serves_sixteen_local_clients_and_refuses_the_seventeenth |
| 206 | drop stmt | SURVIVED |  |
| 208 | drop stmt | SURVIVED |  |
| 219 | if cond->!(cond) | KILLED | a_client_that_closes_at_once_frees_its_channel_and_the_agent_hears_of_it +12 |
| 237 | drop stmt | SURVIVED |  |
| 257 | if cond->!(cond) | SURVIVED |  |
| 259 | drop stmt | SURVIVED |  |
| 263 | drop stmt | SURVIVED |  |
| 264 | drop stmt | SURVIVED |  |
| 289 | drop stmt | KILLED | many_connect_and_drop_cycles_leave_no_thread_or_slot +1 |
| 295 | if cond->!(cond) | KILLED | timeout (hang) |
| 295 | >=->> | SURVIVED |  |
| 301 | drop stmt | SURVIVED |  |
| 308 | drop stmt | SURVIVED |  |
| 321 | drop stmt | KILLED | a_client_that_closes_at_once_frees_its_channel_and_the_agent_hears_of_it +11 |
| 325 | ==->!= | SURVIVED |  |
| 326 | \|\|->&& | SURVIVED |  |
| 336 | >=->> | KILLED | the_connection_cap_closes_the_surplus_client_and_keeps_the_others |
| 337 | drop stmt | SURVIVED |  |
| 338 | drop stmt | KILLED | the_connection_cap_closes_the_surplus_client_and_keeps_the_others |
| 345 | drop stmt | KILLED | every_way_a_channel_can_end_has_its_own_error_kind_on_read_and_write |
| 347 | drop stmt | SURVIVED |  |
| 353 | if cond->!(cond) | KILLED | every_way_a_channel_can_end_has_its_own_error_kind_on_read_and_write +1 |
| 356 | if cond->!(cond) | KILLED | random_channel_traffic_against_an_echo_guest_keeps_every_byte_in_order_inside_the_buffer +1 |
| 357 | drop stmt | SURVIVED |  |
| 363 | drop stmt | KILLED | every_way_a_channel_can_end_has_its_own_error_kind_on_read_and_write +1 |
| 368 | drop stmt | KILLED | every_way_a_channel_can_end_has_its_own_error_kind_on_read_and_write |
| 370 | drop stmt | KILLED | a_client_that_closes_at_once_frees_its_channel_and_the_agent_hears_of_it +2 |
| 372 | drop stmt | SURVIVED |  |
| 373 | drop stmt | SURVIVED |  |
| 373 | drop stmt | KILLED | stop_with_connections_open_returns_and_closes_every_socket |
| 381 | drop stmt | KILLED | every_way_a_channel_can_end_has_its_own_error_kind_on_read_and_write +1 |
| 387 | if cond->!(cond) | KILLED | reads_return_at_most_max_in_order_keep_the_rest_and_say_empty_not_eof_while_open +1 |
| 390 | drop stmt | SURVIVED |  |
| 394 | &&->\|\| | KILLED | reads_return_at_most_max_in_order_keep_the_rest_and_say_empty_not_eof_while_open +1 |
| 394 | &&->\|\| | KILLED | every_way_a_channel_can_end_has_its_own_error_kind_on_read_and_write +1 |
| 394 | if cond->!(cond) | KILLED | reads_return_at_most_max_in_order_keep_the_rest_and_say_empty_not_eof_while_open +1 |
| 397 | drop stmt | SURVIVED |  |
| 402 | \|\|->&& | SURVIVED |  |
| 405 | >=->> | COMPILE (not counted) |  |
| 408 | drop stmt | SURVIVED |  |
| 420 | ==->!= | KILLED | reads_return_at_most_max_in_order_keep_the_rest_and_say_empty_not_eof_while_open +1 |
| 423 | &&->\|\| | KILLED | a_flooding_client_is_held_by_the_budget_and_every_byte_arrives_later +2 |
| 423 | &&->\|\| | KILLED | a_flooding_client_is_held_by_the_budget_and_every_byte_arrives_later +2 |
| 427 | drop stmt | SURVIVED |  |
| 436 | ==->!= | SURVIVED |  |
| 439 | if cond->!(cond) | KILLED | every_way_a_channel_can_end_has_its_own_error_kind_on_read_and_write +1 |
| 458 | &&->\|\| | KILLED | a_flooding_client_is_held_by_the_budget_and_every_byte_arrives_later +2 |
| 458 | ==->!= | KILLED | a_client_that_closes_at_once_frees_its_channel_and_the_agent_hears_of_it +2 |
| 458 | if cond->!(cond) | KILLED | a_client_that_closes_at_once_frees_its_channel_and_the_agent_hears_of_it +3 |
| 460 | drop stmt | KILLED | a_local_fin_against_a_guest_that_never_ends_its_side_is_cut_after_the_idle_timeout |
| 465 | if cond->!(cond) | KILLED | a_client_that_closes_at_once_frees_its_channel_and_the_agent_hears_of_it +7 |
| 465 | &&->\|\| | KILLED | a_client_that_never_reads_holds_the_guest_back_and_loses_nothing |
| 470 | drop stmt | KILLED | a_client_that_never_reads_holds_the_guest_back_and_loses_nothing +1 |
| 492 | ==->!= | KILLED | a_client_that_closes_at_once_frees_its_channel_and_the_agent_hears_of_it +2 |
| 492 | &&->\|\| | KILLED | a_client_that_never_reads_holds_the_guest_back_and_loses_nothing +5 |
| 500 | &&->\|\| | KILLED | one_mebibyte_echoes_back_intact_and_a_half_close_ends_both_ways +1 |
| 507 | ==->!= | KILLED | a_local_fin_against_a_guest_that_never_ends_its_side_is_cut_after_the_idle_timeout +2 |
| 507 | if cond->!(cond) | KILLED | a_client_that_never_reads_holds_the_guest_back_and_loses_nothing +8 |
| 507 | &&->\|\| | KILLED | a_client_that_never_reads_holds_the_guest_back_and_loses_nothing +8 |
| 507 | >=->> | SURVIVED |  |
| 515 | <-><= | KILLED | a_stalled_reader_with_bytes_pending_is_given_more_patience_than_a_quiet_connection |
| 525 | if cond->!(cond) | KILLED | an_idle_connection_wakes_far_less_than_once_a_millisecond |
| 559 | if cond->!(cond) | KILLED | reads_return_at_most_max_in_order_keep_the_rest_and_say_empty_not_eof_while_open +1 |
| 608 | drop stmt | SURVIVED |  |
| 625 | drop stmt | COMPILE (not counted) |  |
| 630 | drop stmt | COMPILE (not counted) |  |

#### `hvsock_relay.rs` (40 sites: 27 killed, 9 survived, 4 compile)

| line | operator | result | killed by |
|---|---|---|---|
| 42 | drop stmt | COMPILE (not counted) |  |
| 47 | *N->N+1 | KILLED | the_connection_cap_is_clamped_to_the_total_memory_cap |
| 51 | drop stmt | COMPILE (not counted) |  |
| 65 | drop stmt | COMPILE (not counted) |  |
| 69 | drop stmt | COMPILE (not counted) |  |
| 69 | const N->N+1 | KILLED | a_default_relay_serves_sixteen_local_clients_and_refuses_the_seventeenth |
| 219 | if cond->!(cond) | KILLED | a_client_that_closes_at_once_frees_its_channel_and_the_agent_hears_of_it +12 |
| 289 | drop stmt | KILLED | many_connect_and_drop_cycles_leave_no_thread_or_slot +1 |
| 295 | if cond->!(cond) | KILLED | timeout (hang) |
| 295 | >=->> | SURVIVED |  |
| 301 | drop stmt | SURVIVED |  |
| 308 | drop stmt | SURVIVED |  |
| 321 | drop stmt | KILLED | a_client_that_closes_at_once_frees_its_channel_and_the_agent_hears_of_it +11 |
| 325 | ==->!= | SURVIVED |  |
| 326 | \|\|->&& | SURVIVED |  |
| 336 | >=->> | KILLED | the_connection_cap_closes_the_surplus_client_and_keeps_the_others |
| 338 | drop stmt | KILLED | the_connection_cap_closes_the_surplus_client_and_keeps_the_others |
| 347 | drop stmt | SURVIVED |  |
| 370 | drop stmt | KILLED | a_client_that_closes_at_once_frees_its_channel_and_the_agent_hears_of_it +2 |
| 373 | drop stmt | KILLED | stop_with_connections_open_returns_and_closes_every_socket |
| 423 | &&->\|\| | KILLED | a_flooding_client_is_held_by_the_budget_and_every_byte_arrives_later +2 |
| 423 | &&->\|\| | KILLED | a_flooding_client_is_held_by_the_budget_and_every_byte_arrives_later +2 |
| 427 | drop stmt | SURVIVED |  |
| 436 | ==->!= | SURVIVED |  |
| 458 | &&->\|\| | KILLED | a_flooding_client_is_held_by_the_budget_and_every_byte_arrives_later +2 |
| 458 | ==->!= | KILLED | a_client_that_closes_at_once_frees_its_channel_and_the_agent_hears_of_it +2 |
| 458 | if cond->!(cond) | KILLED | a_client_that_closes_at_once_frees_its_channel_and_the_agent_hears_of_it +3 |
| 460 | drop stmt | KILLED | a_local_fin_against_a_guest_that_never_ends_its_side_is_cut_after_the_idle_timeout |
| 465 | if cond->!(cond) | KILLED | a_client_that_closes_at_once_frees_its_channel_and_the_agent_hears_of_it +7 |
| 465 | &&->\|\| | KILLED | a_client_that_never_reads_holds_the_guest_back_and_loses_nothing |
| 470 | drop stmt | KILLED | a_client_that_never_reads_holds_the_guest_back_and_loses_nothing +1 |
| 492 | ==->!= | KILLED | a_client_that_closes_at_once_frees_its_channel_and_the_agent_hears_of_it +2 |
| 492 | &&->\|\| | KILLED | a_client_that_never_reads_holds_the_guest_back_and_loses_nothing +5 |
| 500 | &&->\|\| | KILLED | one_mebibyte_echoes_back_intact_and_a_half_close_ends_both_ways +1 |
| 507 | ==->!= | KILLED | a_local_fin_against_a_guest_that_never_ends_its_side_is_cut_after_the_idle_timeout +2 |
| 507 | if cond->!(cond) | KILLED | a_client_that_never_reads_holds_the_guest_back_and_loses_nothing +8 |
| 507 | &&->\|\| | KILLED | a_client_that_never_reads_holds_the_guest_back_and_loses_nothing +8 |
| 507 | >=->> | SURVIVED |  |
| 515 | <-><= | KILLED | a_stalled_reader_with_bytes_pending_is_given_more_patience_than_a_quiet_connection |
| 525 | if cond->!(cond) | KILLED | an_idle_connection_wakes_far_less_than_once_a_millisecond |

#### `ata.rs` (29 sites: 21 killed, 2 survived, 6 compile)

| line | operator | result | killed by |
|---|---|---|---|
| 125 | const N->N+1 | KILLED | a_command_written_during_a_multiple_transfer_is_ignored +8 |
| 125 | drop stmt | COMPILE (not counted) |  |
| 131 | const N->N+1 | KILLED | execute_device_diagnostic_reports_the_signature_and_error_01 +1 |
| 141 | drop stmt | COMPILE (not counted) |  |
| 143 | drop stmt | COMPILE (not counted) |  |
| 143 | const N->N+1 | KILLED | command_table_for_both_modes |
| 145 | const N->N+1 | KILLED | command_table_for_both_modes |
| 145 | drop stmt | COMPILE (not counted) |  |
| 147 | drop stmt | COMPILE (not counted) |  |
| 153 | drop stmt | COMPILE (not counted) |  |
| 153 | const N->N+1 | KILLED | set_multiple_accepts_only_powers_of_two_up_to_sixteen +1 |
| 606 | bool flip | SURVIVED |  |
| 607 | ==->!= | KILLED | unknown_commands_abort |
| 620 | bool flip | KILLED | a_legacy_answer_is_silent_under_nien_and_latched +1 |
| 624 | drop stmt | KILLED | execute_device_diagnostic_reports_the_signature_and_error_01 |
| 625 | drop stmt | KILLED | execute_device_diagnostic_reports_the_signature_and_error_01 +1 |
| 625 | literal N->N-1 | KILLED | command_table_for_both_modes +1 |
| 626 | drop stmt | KILLED | command_table_for_both_modes |
| 626 | bool flip | KILLED | command_table_for_both_modes |
| 628 | bool flip | KILLED | read_verify_checks_the_range_and_moves_no_data +1 |
| 629 | bool flip | KILLED | command_table_for_both_modes |
| 633 | if cond->!(cond) | KILLED | a_backend_that_cannot_flush_aborts_the_flush +1 |
| 634 | drop stmt | KILLED | command_table_for_both_modes |
| 634 | bool flip | KILLED | command_table_for_both_modes |
| 636 | drop stmt | KILLED | a_backend_that_cannot_flush_aborts_the_flush |
| 640 | drop stmt | SURVIVED |  |
| 641 | literal N->N-1 | KILLED | check_power_mode_reports_active_in_the_count_register |
| 642 | drop stmt | KILLED | command_table_for_both_modes |
| 642 | bool flip | KILLED | command_table_for_both_modes |

#### `cli.rs` (19 sites: 19 killed, 0 survived, 0 compile)

| line | operator | result | killed by |
|---|---|---|---|
| 476 | tsc_hz not carried to VmConfig | KILLED | tsc_hz_reaches_the_config_only_with_the_frequency_flag_and_in_range |
| 479 | ide_compat not carried to VmConfig | KILLED | ide_compat_is_strict_unless_legacy_is_given_and_reaches_the_config |
| 846 | --tsc-hz duplicate check inverted | KILLED | tsc_hz_reaches_the_config_only_with_the_frequency_flag_and_in_range |
| 850 | --ide-compat duplicate check inverted | KILLED | ide_compat_is_strict_unless_legacy_is_given_and_reaches_the_config +1 |
| 893 | parse_ide_compat has_disk inverted | KILLED | ide_compat_is_refused_without_a_disk_with_a_bad_value_or_twice +1 |
| 988 | &&->\|\| | KILLED | device_flags_default_off +41 |
| 988 | if cond->!(cond) | KILLED | balloon_target_rules +42 |
| 992 | tsc_hz always None | KILLED | tsc_hz_reaches_the_config_only_with_the_frequency_flag_and_in_range |
| 994 | --tsc-hz needs --windows-frequency-msrs inverted | KILLED | tsc_hz_reaches_the_config_only_with_the_frequency_flag_and_in_range |
| 1000 | tsc-hz lower bound +1 | KILLED | tsc_hz_reaches_the_config_only_with_the_frequency_flag_and_in_range |
| 1001 | tsc-hz upper bound -1 | KILLED | tsc_hz_reaches_the_config_only_with_the_frequency_flag_and_in_range |
| 1221 | tsc_hz not stored in options | KILLED | tsc_hz_reaches_the_config_only_with_the_frequency_flag_and_in_range |
| 1225 | ide_compat not stored in options | KILLED | ide_compat_is_strict_unless_legacy_is_given_and_reaches_the_config |
| 1240 | absent --ide-compat defaults to Legacy | KILLED | ide_compat_is_strict_unless_legacy_is_given_and_reaches_the_config +2 |
| 1242 | if cond->!(cond) | KILLED | ide_compat_is_refused_without_a_disk_with_a_bad_value_or_twice +1 |
| 1245 | if cond->!(cond) | KILLED | ide_compat_is_strict_unless_legacy_is_given_and_reaches_the_config +1 |
| 1246 | strict value maps to Legacy | KILLED | ide_compat_is_strict_unless_legacy_is_given_and_reaches_the_config |
| 1248 | legacy value maps to Strict | KILLED | ide_compat_is_strict_unless_legacy_is_given_and_reaches_the_config |
| 1296 | --tsc-hz dropped from REFUSED_WITH_MULTIBOOT | KILLED | every_linux_pci_vmbus_and_windows_flag_is_refused_with_a_multiboot_kernel |

## Update 2026-12-20: tests for the 48 real-gap survivors

Rows 1 to 9, 11 to 17, 19 and 29 have tests (47 of the 48 real-gap mutants); row 10 (`status.rs:21`, one mutant, counted
among the 48) is skipped on purpose (the value is unconfirmed, a test would pin a guess) and rows 18 and 20 to 28 are the suspected equivalents and have none. Nothing in `src` was
changed. Every mutant of the 47 was re-applied one at a time in a `git archive` copy of `a00d77e` (the test files overlaid)
and the new test named below failed on it; the file was restored byte for byte after each (`diff -rq` of the copy against
a fresh `git archive` shows only the overlaid test files). Lines are those of the audit (`0ce67e9`) and were
checked against the copy by content.

| rows | mutants killed | test | file |
|---|---|---|---|
| 1 (655, 660: `0x4f`, `..`, `0x3f`) | 4 (and 2 more variants, `0x3f`) | `rex_0x4f_is_a_rex_prefix_with_w`, `the_byte_below_the_rex_range_is_not_a_rex_prefix` | `hvworker-sys/tests/survivors5_decode.rs` |
| 2 (656 `b \| 8`) | 1 | `a_rex_prefix_without_w_keeps_the_32_bit_element` | same |
| 3 (662 to 671, ten bytes) | 10 | `every_legacy_prefix_after_a_rex_is_refused` | same |
| 4 (`RFLAGS_DF`, two mutants) | 2 | `df_in_rflags_makes_the_string_instruction_walk_down` | `hvworker-vm/src/vm/exits/tests.rs`, block `round 5 survivors` |
| 5 (`step`, 220) | 1 | `a_step_onto_the_last_byte_of_the_16_bit_segment_is_not_a_wrap` | `hvworker-vm/src/vm/mmio_string/tests.rs`, same block |
| 6 (`mask_of`, 322) | 1 | `a_stos_hands_the_device_the_value_masked_to_the_element_size` (a device that records the raw value; the old `Env` masked it with the mutated function itself) | same |
| 7 (418, 421) | 2 | `a_string_store_from_guest_ram_delivers_the_bytes_and_a_source_past_ram_is_refused` (the I/O APIC index register is the observable: the report does not show it, a read of the data window does) | `exits/tests.rs` |
| 8 (518) | 1 | `a_32_bit_string_exit_wraps_the_linear_address_at_4_gib` | `exits/tests.rs` |
| 9 (`hypercall.rs` 19, 199, 200) | 5 | three tests of `LOG_LIMIT` with 40 distinct unknown calls in both profiles; the literal 16 is pinned, and the shared log is 24 lines (the general lines stop at 16 lines in the vector, 8 calls, the 16 unknown lines go on) | `hvworker-vm/tests/survivors5_hypercall.rs` |
| 11 (`clock_frequency.rs` 30, 32) | 2 | `the_interrupt_clock_limits_are_1_mhz_and_10_ghz` (literals; also the processor clock) | `hvworker-sys/tests/survivors5_clock.rs` |
| 12 (`hvsock_link.rs:36`) | 1 | `the_default_link_allows_sixteen_connections` (the constant is only a published default, nothing else reads it) | `hvworker-guestlink/tests/survivors5_hvsock.rs` |
| 13 (206, 208, 257, 259, 263) | 5 | `stats_report_both_buffers_and_the_peak_of_a_live_connection`, `the_peak_of_a_connection_that_ends_in_the_next_pass_is_kept` (the bytes are queued and the channel dropped with no pump between, so the peak is reached in the pass that ends the binding; a peak reached while it was live would also be kept by the mutant `if !done`) | `hvworker-guestlink/tests/survivors5_relay.rs` |
| 14 (237, 264, 372, 373, 390, 397, 408) | 7 | `pump_reports_the_connect_the_bytes_pulled_and_the_connections`, `the_half_close_the_full_shutdown_and_the_timeout_each_report_a_backend_change` (each event is the only thing that happens in its pass; the guest is not stepped before the timeout, because a stepped guest answers the full SHUTDOWN with RST by itself) | same |
| 15 (337) | 1 | `a_connection_the_backend_forgot_ends_with_a_transport_reset` (the connection is closed on the backend by its id) | same |
| 16 (402) | 1 | `bytes_moving_to_the_guest_keep_the_shutdown_clock_from_expiring` (local side finished with 128 KiB queued, the guest freeing 4 KiB every 20 ms for twice the 300 ms timeout; then the clock expires) | same |
| 17 (608) | 1 | `dropping_a_shut_channel_discards_the_guests_remaining_bytes` | same |
| 19 (`hvsock_relay.rs:308`) | 1 | `dropping_the_relay_stops_the_listener_and_ends_its_clients` | `hvworker-guestlink/tests/survivors5_hvsock.rs` |
| 29 (`ata.rs:606`) | 1 | `set_features_raises_the_interrupt_in_both_compat_levels` | `hvworker-virtio/tests/survivors5_ata.rs` |

47 of 47 killed (54 mutant variants counting the extra `0x3f` and `0 << 10` forms). With the audit's 262 the kill rate is
309 of 326, 94.8 per cent; the 17 survivors that remain are row 10 and the 16 suspected equivalents. **Equivalents not killed, with the reason:** row 18 (`relay.rs:357`, `notify_all` after a clean
guest shutdown without EOF: only the wake-up latency of a blocked reader changes, and every reader of the tests polls with
a timeout); row 20 (`Instant::now() >= end` and `duration_since(started) >= limits.connect`: equal to the nanosecond);
row 21 (`thread::sleep(IDLE)` in `stop`: only CPU); row 22 (the two accept-error arms both loop; an accept error cannot be
injected); row 23 (`setup_failed` after a failed `set_nonblocking` on a live loopback stream); row 24 (`progress = true`
on a local EOF and `Interrupted`: only the nap length); row 25 (`entry.shut_pending = false` behind an earlier violation
return); row 26 (`size >= 8` with sizes 1, 2, 4, 8, a 64-bit `usize`, a `u64` counter, a capacity hint); row 27
(`saturating_add` on a `u64` counter); row 28 (`ata.rs:640`, the previous-value half of the sector count after CHECK
POWER MODE, itself unconfirmed). Row 10 stays open. Gates on a `git archive` copy of `a00d77e` with the new files
overlaid, own target directory: `cargo fmt --check` exit 0, `cargo clippy --workspace --all-targets -- -D warnings`
exit 0, `cargo test --workspace --no-fail-fast` 2452 passed, 0 failed, 77 ignored (162 `test result` lines),
`RUSTDOCFLAGS=-D warnings cargo doc --no-deps --workspace` exit 0, `cargo +1.85 check --workspace --all-targets` exit 0.

## Recorded at 38ccf54 (2026-12-20, documents-only pass)

The `survivors5_*.rs` tests named above and the additions to `vm/exits/tests.rs` and `vm/mmio_string/tests.rs` are in the tree at 38ccf54 and passed in a clean `git archive` copy (`cargo test --workspace --no-fail-fast`: 2566 passed, 0 failed, 90 ignored). The audit was not re-run in full, so 309 of 326 (94.8 per cent) remains the audit's own count with the survivor tests run against the survivors, not a fresh measurement. `ROADMAP.md` row `test.mutation.round5`.
