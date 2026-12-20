# Mutation audit, round 6, 2026-12-20

A sixth hand-rolled mutation audit (rounds 1 to 5: `docs/mutation-audit-2026-12-19.md`,
`docs/mutation-audit-round2-2026-12-19.md`, `docs/mutation-audit-round3-2026-12-20.md`,
`docs/mutation-audit-round4-2026-12-20.md`, `docs/mutation-audit-round5-2026-12-20.md`), scoped to code added after
round 5 (`git diff 316ca80..HEAD --stat`): the legacy chipset modules (`cmos_map`, `i8042`, `dma`, `vga`, `pcmisc`), the
MP and ACPI table builder `hvworker-boot/src/smp_tables.rs`, the tolerated-status table `hypercall/status.rs`, the strict
paths of the IC codecs (`heartbeat`, `timesync`, `shutdown`, `negotiate`, `ic/mod.rs`), the guest-reset branch of
`vm/exits.rs`, the new blocks of `vm/run_report.rs` and the SMP placement in `vm/multiboot_boot.rs`. Written: this
document and five new test files (below). No existing file was edited and nothing was committed, pushed or downloaded.
All figures are from `git archive` of `0c254d9`, run 2026-12-20 (HEAD had moved on to `f238694` by the end; the
mutated tree is the `0c254d9` extraction, not the live tree, which other agents were editing).

## Method and commands

Same procedure as round 5: one extraction, six worker trees (`w1` to `w6`) copied from it, each with its own
`CARGO_TARGET_DIR`, one mutant applied at a time, the owning crate's tests run, the file restored byte for byte.

    git archive HEAD | tar -x -C <scratch>/mut6/src          # then cp -r to w1..w6
    cd <scratch>/mut6/wN && CARGO_TARGET_DIR=<scratch>/mut6/tgtN cargo test --offline -p <crate> <targets>

The baseline was green in every worker tree before the first mutant. The driver is the round 5 driver (`mut5.py`
and `mut5x.py`, scratch) with the two operator passes merged and a line filter added. **Operators:** `<`/`<=`, `>`/`>=`,
`==`/`!=`, `&&`/`||`, `+ 1` to `+ 0`, `- 1` to `- 2`, `<< N` and `* N` plus one, `const NAME: ty = N` to `N + 1`,
`if cond {` to `if !(cond) {`, a dropped single-line statement (replaced by `();`), `true`/`false` flip, an integer
literal after `=>`, `=`, `&`, `|`, `{` or `(` minus one, `..=` to `..`, `&` to `|`, `saturating_` to `wrapping_`,
`min`/`max` swap, a dropped `return Err(..);`. Comments, attributes, `use`, `fn` signatures, string-literal operators and
lines with `format!`, `println!`, `write!`, `panic!` or `assert` are skipped.

**Sampling.** Every candidate was taken (no random quota) except `smp_tables.rs`, which has 277 candidates and was
sampled at 120 (the lines naming len, size, max, cap, offset, count, end, idx, pad, flag, mask, base, addr, entry, limit,
idle, overflow, timeout or min first, two thirds of the quota, the rest at random, seed 61). For the files that existed
before 316ca80 only the lines the diff added were mutated (`git diff -U0 316ca80..HEAD`): `status.rs`, the five IC files,
`exits.rs`, `run_report.rs`, `multiboot_boot.rs`. `smp_tables.rs` changed by 5 comment lines since round 5 but had never
been audited, so the whole file was taken. The chipset modules are new and were taken whole above their `#[cfg(test)]`.

**Test targets per mutant:**

| files | crate | targets |
|---|---|---|
| `cmos_map.rs`, `i8042.rs`, `dma.rs`, `vga.rs`, `pcmisc.rs` | `hvworker-chipset` | `--tests` (every test target, the in-crate tests included, no doc tests) |
| `smp_tables.rs` | `hvworker-boot` | `--tests` |
| `heartbeat.rs`, `timesync.rs`, `shutdown.rs`, `negotiate.rs`, `ic/mod.rs` | `hvworker-hv` | `--tests` |
| `status.rs`, `exits.rs`, `run_report.rs`, `multiboot_boot.rs` | `hvworker-vm` | `--lib`, `windows_guest_model`, `survivors3`, `survivors5_hypercall`, `input_policy` |

A failing test run is KILLED, a hang that ran into the 300 s timeout is KILLED (the process tree was stopped by its
id), a green run SURVIVED, a build failure COMPILE (not counted). Five mutants hung (`ic/mod.rs:358`, `:367`, `:371`,
`smp_tables.rs:76`, `:457`) and are counted killed. For `hvworker-vm` the other integration targets (`linux_golden`,
`kvp_linux`, `netvsc_linux`, `fuzz_vm`, ...) were not run, so a `hvworker-vm` survivor count is an upper bound.
Ignored (partition) tests were not run. Not mutated: `ic/engine.rs` (486 added lines, another agent is editing it),
`ic/kvp.rs`, `chipset_host.rs`, `vm/exits/dispatch_tests.rs`.

## Counts

"After" is the same mutants re-run on a clean copy with the new test files added (the survivors only; every other
mutant was killed already and the new files add tests, never remove one).

| file | generated | compile (not counted) | counted | killed | survived | % killed | killed after | survived after | % after |
|---|---|---|---|---|---|---|---|---|---|
| `hvworker-chipset/src/cmos_map.rs` | 49 | 12 | 37 | 26 | 11 | 70.3 | 35 | 2 | 94.6 |
| `hvworker-chipset/src/i8042.rs` | 78 | 7 | 71 | 54 | 17 | 76.1 | 67 | 4 | 94.4 |
| `hvworker-chipset/src/dma.rs` | 67 | 4 | 63 | 45 | 18 | 71.4 | 57 | 6 | 90.5 |
| `hvworker-chipset/src/vga.rs` | 90 | 2 | 88 | 66 | 22 | 75.0 | 86 | 2 | 97.7 |
| `hvworker-chipset/src/pcmisc.rs` | 46 | 1 | 45 | 36 | 9 | 80.0 | 43 | 2 | 95.6 |
| `hvworker-boot/src/smp_tables.rs` (120 sampled of 277) | 120 | 15 | 105 | 92 | 13 | 87.6 | 105 | 0 | 100.0 |
| `hvworker-vm/src/hypercall/status.rs` | 24 | 8 | 16 | 15 | 1 | 93.8 | 16 | 0 | 100.0 |
| `hvworker-hv/src/ic/heartbeat.rs` | 27 | 5 | 22 | 21 | 1 | 95.5 | 21 | 1 | 95.5 |
| `hvworker-hv/src/ic/timesync.rs` | 43 | 3 | 40 | 36 | 4 | 90.0 | 40 | 0 | 100.0 |
| `hvworker-hv/src/ic/shutdown.rs` | 30 | 6 | 24 | 24 | 0 | 100.0 | 24 | 0 | 100.0 |
| `hvworker-hv/src/ic/negotiate.rs` | 5 | 0 | 5 | 5 | 0 | 100.0 | 5 | 0 | 100.0 |
| `hvworker-hv/src/ic/mod.rs` | 26 | 2 | 24 | 23 | 1 | 95.8 | 23 | 1 | 95.8 |
| `hvworker-vm/src/vm/exits.rs` | 2 | 0 | 2 | 2 | 0 | 100.0 | 2 | 0 | 100.0 |
| `hvworker-vm/src/vm/run_report.rs` | 18 | 4 | 14 | 12 | 2 | 85.7 | 12 | 2 | 85.7 |
| `hvworker-vm/src/vm/multiboot_boot.rs` | 35 | 5 | 30 | 23 | 7 | 76.7 | 26 | 4 | 86.7 |
| total | 660 | 74 | 586 | 480 | 106 | **81.9** | 562 | 24 | **95.9** |

Of the 24 that still survive, 22 are suspected equivalent and 2 are real gaps that a new file cannot close (below).
Counting the 22 out, 562 of 564 is 99.6 per cent. The honest figure is the 95.9. Rounds 1 to 5: 67, 89, 77, 83, 80.4.

Thirteen of the 82 kills come only from a test that pins a public constant to its literal value (`REG_SHUTDOWN` and
`REG_FLOPPY`, two mutants each, which nothing reads; `FIRST_BASE`, `SECOND_BASE`; `MONO_INDEX` and `COLOR_INDEX`, two
each; `BIOS_AREA_END`; `MAX_ISA_OVERRIDES` to 17; `NT_HV_STATUS_BASE`). Several of those cannot change behaviour (see
the equivalent list), so they are kills of the constant, not of a defect.

What is pinned: the 8042 command set and its output cap, the CMOS register offsets and checksum, the DMA flip-flop and
both controllers' register files, the VGA mono and colour port banks and the DAC cycle, the `0x92` reset bit and the
router's port ownership, the APIC base alignment, the override bounds and the SDT header fields of the MP and ACPI
builder, the exact lengths at which the 28-byte time-sync reader changes its error, and the host-shaped request's
version checks. What is not: the overlap checks of `place_smp_tables` against the GDT and the end of the kernel, module
and information block (private function, in-crate tests only).

## Survivors before the new tests, and what closed them

`EQ` is suspected equivalent, `GAP` a real test gap. Rows with the new test name are closed (re-run killed).

| # | file:line | mutation | why it survived | class | closed by (new file) |
|---|---|---|---|---|---|
| 1 | `cmos_map.rs:22,24,26,30,32,34` | `REG_SHUTDOWN`, `REG_FLOPPY`, `REG_EQUIPMENT`, `REG_EXT_LO`, `REG_EXT2_LO`, `REG_ABOVE16_LO` each plus or minus one (9 mutants) | the in-crate tests read the image through the same constants | GAP | `survivors6_chipset`: `the_cmos_register_numbers_are_pinned`, `a_64_mib_image_has_every_register_at_its_literal_offset`, `a_different_size_...` |
| 2 | `cmos_map.rs:69` | checksum range `0x10..=0x2D` to `..0x2D` and to `..=0x2c` | bytes `0x2C` and `0x2D` are never written, so the sum cannot differ | EQ | none |
| 3 | `i8042.rs:29,31` | `PORT_DATA`, `PORT_STATUS` minus or plus one | claims tested through the constants | GAP | `the_8042_claims_exactly_ports_60_and_64` |
| 4 | `i8042.rs:33` | `OUTPUT_CAP` 16 to 15 and 17 | no test fills the buffer | GAP | `the_output_buffer_holds_sixteen_bytes_and_counts_the_rest_as_dropped` |
| 5 | `i8042.rs:175` | drop `self.pending = Pending::None` in `command` | no test sends a command while a data byte is pending | GAP | `a_new_controller_command_cancels_a_pending_data_byte` |
| 6 | `i8042.rs:179,181` | `0xA7` sets `0x1f` not `0x20`; `0xC0` to `0xbf` | command byte after `A7` and the `C0` answer unchecked | GAP | `a7_and_a8_...`, `the_zero_answer_commands_queue_one_byte_each` |
| 7 | `i8042.rs:217,218,221` | `0xF3` to `0xf2`, `0xF0` to `0xef`, drop the ACK, `0xF4..=0xF6` to `..`/`..=0xf5` | keyboard commands with an argument and `0xF6` untested | GAP | `keyboard_commands_with_an_argument_ack_twice_and_the_plain_ones_ack_once` |
| 8 | `i8042.rs:129,190` | `dropped` and `resets` `saturating_add` to `wrapping_add`; `0xF0..=0xFF` to `..` and to `..=0xfe` | a `u64` or `u32` counter that cannot overflow in a run; `0xFF` is odd and the arm only takes even commands | EQ | none (the even-command rule is pinned by `only_even_f0_to_ff_commands_request_a_reset`) |
| 9 | `dma.rs:18,22` | `FIRST_BASE` 0 to 1, `SECOND_BASE` 0xC0 to 0xbf | `FIRST_BASE` is read nowhere; `(port - 0xBF) >> 1` equals `(port - 0xC0) >> 1` for every even port | GAP (constant) | `the_dma_bases_are_pinned` |
| 10 | `dma.rs:44,62` | `0..=7` to `0..7` and `0..=6` (register 7, the channel 3 count) | no test touches channel 3's count | GAP | `every_address_and_count_register_of_both_controllers_round_trips` |
| 11 | `dma.rs:72` | low-byte write `& 0xFF00` to `\| 0xFF00` and to `& 0xfeff` | the tests write a register once from zero | GAP | `rewriting_the_low_byte_keeps_the_high_byte_and_drops_the_old_low_byte` |
| 12 | `dma.rs:86` | clear-flip-flop sets it instead | no test clears a flip-flop that is set | GAP | `clearing_the_flip_flop_makes_the_next_access_the_low_byte` |
| 13 | `dma.rs:146,152,158` | page write and controller write return `false`; `mask` of a missing controller `0xe` | return values and the out-of-range mask unchecked | GAP | `page_registers_and_controller_writes_report_a_claimed_write`, `the_mask_of_a_missing_controller_is_all_masked` |
| 14 | `dma.rs:85` | `mode[v & 3]` to `v & 2` and `v \| 3` | the mode register is written and never read; no public accessor | EQ | none |
| 15 | `dma.rs:122,128` | `0xC0..=0xDF` to `..=0xde` and to `..0xDF` | `0xDF` is odd and the arm requires an even port | EQ | none (`the_second_controller_claims_even_ports_c0_to_de_only` pins `0xDE` and `0xDF`) |
| 16 | `vga.rs:22,24` | `MONO_INDEX`, `COLOR_INDEX` | read only through the constants | GAP (constant) | `the_crtc_index_ports_are_pinned` |
| 17 | `vga.rs:108,109,111,118,122,139` | `0x3BA`/`0x3DA`, `& 0x1F`, `& 7`, `0x3CD`, `0xFF` each minus one | mono and colour banks and the top index of each register file untested | GAP | `in_colour_mode_...`, `in_mono_mode_...`, `crtc_index_31_and_sequencer_index_7_are_reachable`, `attribute_index_31_...`, `the_unused_vga_ports_read_ff_and_are_claimed_for_writes` |
| 18 | `vga.rs:147,148,151,156,163` | the ignore-arm port numbers, the `& 0x1F` and `& 7` of the index writes, `0x3CD`, `0x3DA`, `0x3CA`, `0x3CB` minus one | the write path of the other bank and `write` return values untested | GAP | the same tests, and `in_mono_mode_...` checks that a colour-port write left register 0 alone |
| 19 | `vga.rs:147,148` | `0x3BA` to `0x3b9` (mono arm), `0x3DA` to `0x3d9` (colour arm) | the port then falls to `0x3BA \| 0x3DA \| ... => {}` which does the same | EQ | none |
| 20 | `vga.rs:168,172` | drop `self.dac.sub = 0` on writes of `0x3C7` and `0x3C8` | the component cycle is never interrupted | GAP | `setting_a_dac_index_restarts_the_component_cycle` |
| 21 | `pcmisc.rs:20,72,115,139,142` | `PORT_SYSCTL_A` 0x91; three `\|\|` to `&&` in `claims`; drop `bump(sysctl)` in `read`; `value & 1` to `value \| 1`; write returns `false` | router tested through its constants and one device at a time | GAP | `the_router_claims_each_device_and_nothing_else`, `reading_port_92_is_counted_...`, `only_bit_0_of_port_92_requests_a_reset_and_the_write_is_claimed` |
| 22 | `pcmisc.rs:59,103` | `saturating_add` to `wrapping_add` on `u32` counters | needs 2^32 accesses | EQ | none |
| 23 | `smp_tables.rs:39,52` | `BIOS_AREA_END` plus one; `MAX_ISA_OVERRIDES` 15 and 17 | every placed structure is 4-byte sized, so none can end one byte past 0x100000; 17 distinct IRQs do not exist, so the duplicate rule refuses a 17th anyway. The 15 is a real gap | GAP (15), EQ in behaviour (the other two, killed only by the pin) | `sixteen_distinct_overrides_are_accepted`, `the_bios_area_end_and_the_override_cap_are_pinned` |
| 24 | `smp_tables.rs:277,288` | `local_apic_base & 0xFFF` to `0xffe`; `o.pin > 255` and `o.irq > 15` to `>=` | only bit 11 and bit 0 pairs and the exact limits untested | GAP | `every_low_bit_of_either_apic_base_is_refused`, `irq_15_and_pin_255_are_the_last_accepted_values` |
| 25 | `smp_tables.rs:428,429,458,460` | drop the OEM table id and revision of every SDT; drop the IRQ and flags of an ISA override entry | the in-crate tests do not read these bytes | GAP | `every_system_description_table_carries_the_oem_table_id_and_revision`, `an_isa_override_reaches_the_madt_with_its_irq_pin_and_flags` |
| 26 | `smp_tables.rs:520,580` | `\|\|` to `&&` twice in the EBDA check; `last > end` to `>=` | each EBDA fault is refused by another test only in combination; no structure ends exactly at the area end | GAP | `an_ebda_needs_a_length_an_aligned_base_and_a_base_at_or_above_512_kib`, `a_structure_may_end_exactly_at_the_end_of_the_area` |
| 27 | `status.rs:200` | `NT_HV_STATUS_BASE` to `0xC0350001` | the in-crate test ORs it with `0x13`, which already has bit 0 | GAP | `survivors6_status`: `the_nt_status_bases_are_exact_...` |
| 28 | `heartbeat.rs:134` | `backoff > 20` to `>= 20` | at 20 both branches give 20 | EQ | none |
| 29 | `timesync.rs:425,426` | payload cap `>` to `>=`; drop `return Err(TooLong)` | no test sends exactly `MAX_PAYLOAD` bytes or one past it to the 28-byte reader | GAP | `survivors6_ic`: `the_28_byte_reader_names_the_length_error_at_each_boundary` |
| 30 | `timesync.rs:470,471` | `\|\|` to `&&`; drop the `VersionMismatch` return | only the both-zero pair was tested | GAP | `a_host_shaped_request_below_message_4_needs_both_versions_nonzero` |
| 31 | `ic/mod.rs:366` | `size > rest.len()` to `>=` | at equality both paths return the whole remainder and leave an empty rest | EQ | none |
| 32 | `run_report.rs:500` | `kept.len() > MAX_HYPERCALL_LINES` to `>=` | at exactly 32 keys the split removes nothing and the re-sort by code gives the same text | EQ | none |
| 33 | `run_report.rs:512` | `saturating_add` to `wrapping_add` on a `u64` call total | cannot overflow in a run | EQ | none |
| 34 | `multiboot_boot.rs:501` | drop `params.overrides.clear()` | the plan's default override (IRQ 0 to pin 2) was never compared | GAP | `survivors6_multiboot_smp`: `the_smp_plan_has_no_isa_override_...` |
| 35 | `multiboot_boot.rs:609` | `.max()` to `.min()` for the end of the tables | the report's `end` is not compared with the blocks | GAP | `the_report_end_is_the_end_of_the_highest_block_written` |
| 36 | `multiboot_boot.rs:641` | drop `return Err(SmpMemoryRefused)` | no memory that refuses the write | GAP | `a_memory_that_refuses_the_table_write_is_reported_as_refused` |
| 37 | `multiboot_boot.rs:614`, `:615` | `r.base <= base` to `<`; `end > limit` to `>=` | with the fixed layout the reserved region starts at 0x9F000, below 0xE0000, and the blocks end near 0xF1000, far from 0x100000 | EQ through the public API | none |
| 38 | `multiboot_boot.rs:618`, `:637` | `base < hi` to `base <= hi` in the overlap test; drop `return Err(SmpOverlap("GDT"))` | `place_smp_tables` is a private function: the kernel, module and information block can never reach the BIOS area through `prepare_with_smp` (the loader refuses them first) and the GDT sits at a fixed low address. The existing in-crate tests build a custom layout and never put the GDT or an object ending at exactly `0xE0000` there | **GAP, open** | needs an in-crate test (see below) |

No survivor of `exits.rs` (2 of 2 killed), `shutdown.rs` (24 of 24) or `negotiate.rs` (5 of 5).

## Open gaps (not closable by a new file)

Two mutants in `multiboot_boot.rs::place_smp_tables` (row 38) need a test inside `vm/multiboot_boot/tests.rs`, which this
round was not allowed to edit.

- `:618`, `base < hi` to `base <= hi`: in the style of `the_overlap_check_names_what_it_would_overlap`, load a kernel
  with `loader::load`, then set `placement.bootinfo_addr` and `bootinfo_end` to `0xD_FFF0` and `0xE_0000` and call
  `place_smp_tables` with the standard layout: it must succeed (the block ends exactly where the tables begin). With
  `bootinfo_end` at `0xE_0001` it must give `SmpOverlap("information block")`.
- `:637`, the `GDT` overlap: `DEFAULT_GDT_BASE` is a constant below 0xE0000 and `smp_plan` is called inside, so the
  branch has no input that reaches it; as written it is dead code. A reviewer should decide whether to delete it or to
  make the GDT base a parameter of `place_smp_tables`; a test cannot be written for it until then.

## New files (to commit)

| file | tests | kills |
|---|---|---|
| `crates/hvworker-chipset/tests/survivors6_chipset.rs` | 27 | rows 1, 3 to 7, 9 to 13, 16 to 18, 20, 21 |
| `crates/hvworker-boot/tests/survivors6_smp.rs` | 8 | rows 23 to 26 |
| `crates/hvworker-hv/tests/survivors6_ic.rs` | 2 | rows 29, 30 |
| `crates/hvworker-vm/tests/survivors6_multiboot_smp.rs` | 3 | rows 34 to 36 |
| `crates/hvworker-vm/tests/survivors6_status.rs` | 1 | row 27 |
| `docs/mutation-audit-round6-2026-12-20.md` | | this document |

The five test files pass, are `cargo fmt --check` clean and are clippy clean under `-D warnings` (`--all-targets`, stable) on
the clean copy of `0c254d9` with only these files added. Every expected value is the value the module writes today; the
platform facts behind the CMOS layout, the 8042 command set, the VGA ports and the MP table are **unconfirmed (from
memory)**, as the modules say, so these tests pin behaviour, not the hardware. `survivors6_chipset.rs` and the other four
are public-API only and do not depend on `hvworker-vm`'s private items.

## Caveats

- `hvworker-vm` survivor counts are upper bounds (targets not run, above). The hung mutants were counted killed.
- `smp_tables.rs` was sampled (120 of 277); the other files were taken whole (or whole in the added lines).
- `ic/engine.rs`, `ic/kvp.rs` and `chipset_host.rs` were not audited this round.
- The equivalence calls are inferred from the mutated code; none was proved by a differential run.
