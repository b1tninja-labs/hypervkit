# Security review 3, 2026-12-20

Read-only review of everything added since `d04f4c9` (`git diff d04f4c9..HEAD --stat`: 112 files, 16 451 insertions), at HEAD
`0c254d9`. Nothing in the tree was changed except this file and four new test files (listed at the end). All line numbers are those
of a clean `git archive HEAD` copy under `D:\temp\claude\s\783438191693\scratchpad\sr3` (the live tree has other agents' uncommitted
edits, which were not read). No partition, VM or Hyper-V script was run and no file was downloaded; the target directory is
`...\scratchpad\sr3-target`, outside the repository.

Threat model and severities are those of `docs/security-review-2026-12-20.md` (review 1) and `docs/security-review-2-2026-12-20.md`
(review 2): **guest** (controls every register, ring byte and GPADL), **local user** (any other process that can reach 127.0.0.1 or
pass arguments) and **file content** (a kernel, initrd, module or disk image the operator names). A panic in the monitor is a
denial of service of the host process. Evidence labels: **confirmed** (a test ran and failed or passed as stated), **by reading**
(the path was read, no run), **speculation**.

## Summary

| Severity | Count | Findings |
|---|---|---|
| High | 0 | none |
| Medium | 0 | none |
| Low | 4 | F23, F24, F26, F27 |
| Info | 5 | F25, F28, F29, F30, F31 |

No panic, out-of-bounds index, arithmetic overflow or unbounded allocation reachable from guest input was found in the new code.
The guest-controlled sizes in the new paths are all bounded: `split_packets` (16-byte steps, at most `len / 16 + 1` items),
`parse_packet_strict` (a parse on top of the bounded one), the heartbeat back-off (`timeout_ms` clamps the shift at 20,
`heartbeat_failed_with` is `min(limit - 1)`, counters saturate), the KVP stage (1024 per pool, two pools, 16 in flight), every
index of the 8042, 8237 and VGA stubs (masked to the register count), the CMOS image (`u16::try_from` with saturation, offsets
fixed), `unexpected_srb_address` (checked add and `get`), `final_path_of_file` (the buffer loop stops at 32 768 units) and the
report blocks (32 hypercall keys, one fixed line for the VMBus counters). The Low findings are availability or policy gaps; **no
finding is reachable on the Linux path through the command line**. All four Low findings need an opt-in (the Windows-shaped
engine, a library caller, or an operator-chosen file).

Of the findings, F23, F24, F26 and F27 each have a test that fails today and is `#[ignore = "finding Fnn: ..."]`; F25 and F28
have a passing test that pins the behaviour; the rest have no test (reason in each row).

## Findings

| # | Severity | Where | One line | Evidence | Tests |
|---|---|---|---|---|---|
| F23 | Low | `hvworker-hv/src/ic/engine.rs:773` | A KVP push queue that cannot drain makes `next_deadline_ms` answer "now" | confirmed | `review3_ic.rs` (ignored) |
| F24 | Low | `engine.rs:1096`, `hvworker-vm/src/services.rs:292` | After a heartbeat disconnect a silent guest is never reported unresponsive | confirmed | `review3_ic.rs` (ignored) |
| F25 | Info | `hvworker-hv/src/ic/heartbeat.rs:104,160`, `engine.rs:117` | `HostPolicy::OFF` is not "the engine as it was": the codec follows the profile | confirmed | `review3_ic.rs` (passes) |
| F26 | Low | `hvworker-vm/src/vm/handle.rs:363`, `config.rs:801` | The legacy PC devices attach on `legacy_irq` alone, not on Multiboot | confirmed (config check) | `review3_vm.rs` (ignored) |
| F27 | Low | `hvworker-vm/src/vm/multiboot_boot.rs:768,790` | `read_file_capped` reads by growth: peak memory is a multiple of the file, plus a second copy | confirmed | `review3_vm.rs` (ignored) |
| F28 | Info | `multiboot_boot.rs:790`, `config.rs` `open_judged`, `main.rs:236` | The path policy now refuses `\\wsl.localhost`, mapped drives and any `:`/device name in `--kernel`, `--initrd`: a change on the Linux path | confirmed | `review3_vm.rs` (passes) |
| F29 | Info | `hvworker/src/cli.rs:1583,1615` | Two usage errors print the path the redacted `Debug` was built to hide | by reading | none: stderr text, the redaction test of `input_flags.rs` covers `Debug` only |
| F30 | Info | `hvworker/src/cli.rs:1626`, `vm/exits.rs:123` | A guest reset ends the run with exit code 0, as a power-off does | by reading | none: pins an exit-code table that `cli/tests.rs` already pins |
| F31 | Info | `services.rs:613` (the inbox walk) | Bytes after the last complete IC message of a read are dropped without a counter | by reading | none: the function is private and needs a ring; the sketch is below |

### F23 (Low, confirmed): a KVP push queue that cannot drain makes `next_deadline_ms` answer "now"

* Where: `crates/hvworker-hv/src/ic/engine.rs:773-775`
  (`if !self.kvp_push_queue.is_empty() && negotiated(Kvp) { consider(self.last_now) }`) and the push loop `drain_kvp_push`
  (`:957`), which puts an item back and stops when `send_host_kvp` answers `QueueFull` (16 host requests in flight,
  `max_pending_kvp`).
* Attacker: the guest, by not answering the pushed sets. Reachable only through `IcEngine::stage_host_item` and
  `HostPolicy::kvp_push`; **no product code calls `stage_host_item` today** (the monitor and the command line never stage an
  item), so this is a library-level finding until a caller does.
* Scenario: more than 16 items staged in pools 0 and 3 (up to 2 048 fit). The first tick sends 16; the rest stay queued. While
  the guest holds the 16 requests the deadline is `last_now`, which every tick moves to "now", so the monitor's
  `next_due` (`vm/schedule.rs`, `engine.next_deadline()`) is always already due and the wait never sleeps: a busy wake of the
  monitor thread for the 2 000 ms of each batch, up to 128 batches (about 256 s) for a full stage. Each wake is a `Timer` wake
  that also interrupts the guest's run.
* Confirmed: `crates/hvworker-hv/tests/review3_ic.rs` `a_stuck_kvp_push_queue_does_not_make_the_deadline_now`, run with
  `--ignored` on 2026-12-20: it fails with "at 1 ms the deadline is 1 ms: the caller would wake at once".
* Fix: report `last_now` only when the push can make progress (`host_pending < max_pending_kvp`); otherwise let the pending
  requests' own timeouts (`sent + 2 000`) be the deadline, which `next_deadline_ms` already computes.
* Status: open.

### F24 (Low, confirmed): after a heartbeat disconnect a silent guest is never reported unresponsive

* Where: `engine.rs:1096-1103` (`disconnect` sets `negotiated[Heartbeat] = None` and `hb_out = None`; it keeps `hb_status`,
  `hb_missed` and `hb_backoff`), triggered at `:1256` (any unparseable packet while a request waits, **whatever its transaction
  id**) and `:1317` (bad status, oversized or short reply to the outstanding request); the caller side is
  `services.rs:292` (`renegotiate`), which only restarts the negotiation request.
* Attacker: the guest. One malformed packet while a heartbeat request is outstanding makes the engine forget the service. With
  no negotiated heartbeat the engine schedules nothing (`next_deadline_ms` is `None`) and counts no miss, so a guest that then
  never answers the new negotiation stays at `GuestState::Responsive` (or `None`) for ever. Without the trick a silent guest
  is declared unresponsive after five timeouts (1, 2, 4, 8, 16 s).
* Impact: the only consumer of `GuestState::Unresponsive` is the report and the engine log, so the effect is a wrong health
  verdict for a guest that chose to hide, not a resource issue.
* Confirmed: `review3_ic.rs` `a_guest_that_provokes_a_disconnect_and_goes_silent_is_still_declared_unresponsive` (ignored): an
  hour of ticks after the disconnect gives no `Unresponsive` event and `next_deadline_ms() == None`.
* Fix: keep counting after a disconnect (a renegotiation timeout that feeds `heartbeat_failed_with`), or have the channel report
  a negotiation that got no reply within the host's heartbeat timeout; at least report `Unresponsive` when the renegotiation is
  not answered within `miss_limit` timeouts.
* Status: open.

### F25 (Info, confirmed): `HostPolicy::OFF` is documented as the old engine, but two codec rules follow the profile

* Where: `engine.rs:117` (`OFF` "the engine as it was before the policy existed"), `heartbeat.rs:104` (`next_seq` for
  `WindowsShaped` starts at 2), `heartbeat.rs:160` (`is_valid_reply_for` refuses a reply over 16 bytes for `WindowsShaped`).
  Both are in the codec and read the **profile**, not the policy.
* Scenario: an engine with `profile: WindowsShaped` and every switch off (the shape the guest-model tests use) now starts at
  sequence 2 and counts a 40-byte reply as bad, so a guest that echoes a 40-byte payload accrues misses. The Linux profile is
  unchanged, as claimed.
* Confirmed: `review3_ic.rs` `the_reply_limit_of_the_codec_applies_to_a_windows_engine_with_every_switch_off` (passes: it pins
  the behaviour).
* Fix: correct the doc comment of `HostPolicy::OFF` (and of the module note) to say the heartbeat codec is host-shaped under
  `WindowsShaped` whatever the policy, or gate both rules on `heartbeat_backoff`.
* Status: open (documentation).

### F26 (Low, confirmed for the config check): the legacy PC devices attach on `legacy_irq` alone

* Where: `crates/hvworker-vm/src/vm/handle.rs:363` (`.with_legacy_pc(ram)` inside `if config.legacy_irq`) and
  `config.rs:801` (`check_legacy` refuses `legacy_irq` without `chipset` but not without `multiboot`). The doc comment of
  `ChipsetHost::with_legacy_pc` says "the Linux path, which never attaches the legacy devices, is unchanged"; that holds for the
  command line (`cli.rs` refuses `--legacy-irq` without `--multiboot-kernel`) and not for a library caller.
* Attacker: nobody; a configuration error. A library caller that sets `chipset` and `legacy_irq` on a Linux guest gets an 8042
  that answers (the Linux `i8042` driver then probes and resets a keyboard it did not have), the CMOS RAM bytes replaced by
  `cmos_map::image`, DMA and VGA stubs on 0x00 to 0x0F, 0x80 to 0x8F, 0xC0 to 0xDE and 0x3B4 to 0x3DA, and a Linux reboot through
  the 8042 (`0xFE`) or port 0x92 ends the run as `Ending::GuestReset` (exit code 0) where it used to idle to the deadline.
* Confirmed: `review3_vm.rs` `legacy_irq_without_multiboot_is_refused_by_the_config_check` (ignored): `check_legacy()` is `Ok`.
* Fix: either refuse `legacy_irq` without `multiboot` in `check_legacy`, or make `with_legacy_pc` a separate switch
  (`VmConfig::legacy_pc`) that the Multiboot path sets.
* Status: open.

### F27 (Low, confirmed): `read_file_capped` reads by growth

* Where: `multiboot_boot.rs:768` (`read_capped`: `Vec::new()` then `take(cap + 1).read_to_end`) and `:790` (`read_file_capped`),
  used for `--kernel`, `--initrd` (cap `min(ram, 4 GiB)`, `main.rs`) and `--multiboot-kernel` (`MAX_KERNEL_FILE_BYTES`). The file's
  length is known and checked first, but the buffer is not sized from it. `read_files_within` (`:826`, the modules) was written
  to avoid exactly this and does.
* Attacker: file content / the operator's choice of file. A 4 GiB kernel or initrd read through `read_to_end` ends with a
  capacity up to twice the length (the test sees 4 194 304 for 3 145 745 bytes) while the doubling copies are in flight, and
  `kernel.into()` / `initrd` then copy it into the boot structures: peak memory several times the file against a 4 GiB cap.
  Not guest-reachable.
* Confirmed: `review3_vm.rs` `read_file_capped_makes_one_exact_allocation` (ignored): capacity 4 194 304 for 3 145 745 bytes.
* Fix: `Vec::with_capacity(len)` from the measured length (the same one-allocation form as `read_files_within`), then `read_exact`
  and the one-extra-byte probe it already uses for the modules.
* Status: open.

### F28 (Info, confirmed): the new input policy changes what the Linux path accepts

* Where: `multiboot_boot.rs:790` (`read_file_capped` now calls `open_input` / `open_judged`), `main.rs` `read_linux_inputs`
  (`check_input_path` before `resolve_kernel`), `config.rs` `path_policy`.
* What changed on the Linux path: `--kernel` and `--initrd` used to take any path `std::fs` could open. They now refuse a
  network path (`\\server\share`, `\\?\UNC`), so `--kernel \\wsl.localhost\Ubuntu\boot\vmlinuz` is a usage error; refuse a path
  whose **final path** after links is on a share (a kernel on a mapped network drive); refuse any path with a second colon, a
  stream name, or a reserved device name as **any component** (`C:\con\k`, `k:stream`). The default WSL kernel
  (`C:\Program Files\WSL\tools\kernel`) is unaffected. A residual of review 2 F15 stays: `main.rs:236`
  (`exists = |p| p.is_file()`) runs a by-name `metadata` before the handle is judged, so a symlink whose target is a share is
  contacted once there as well as in the open.
* Confirmed: `review3_vm.rs` `a_kernel_on_the_wsl_share_is_refused_as_a_network_path` (Windows only, passes).
* Fix: none needed if intended; document it in the `--kernel` help text and the README (the change is by design of review 2
  F14 but is a refusal of input that worked before).
* Status: open (documentation).

### F29 (Info, by reading): two usage errors print the path

* Where: `cli.rs:1583` (`kernel {} does not exist`) and `:1615` (`initrd {} does not exist`). The F20 fix redacts paths in `Debug`
  of the options and in the refusal of the input flags (`--kernel is on a network path`), but these two messages print the
  argument, to stderr only, to the person who typed it.
* Impact: none for the person who runs it; a wrapper that forwards stderr to a log writes the path. Same class as review 2 F20.
* Fix: print the flag name, as the other refusals do.
* Status: open.

### F30 (Info, by reading): a guest reset is a success exit

* Where: `cli.rs:1626` (`Ending::GuestReset` is `EXIT_OK` with `Deadline`, `Halt` and `GuestPoweredOff`) and `vm/exits.rs:123`
  (the run ends at the exit that wrote the request, once `pc_reset_requested` latches; the monitor does not restart the guest).
* Scenario: a Multiboot kernel that reboots through the 8042, or any guest that writes `0xFE` to it, ends the run
  at once with exit code 0 and one line `guest reset`; a script that tests only the exit code reads it as a clean run. The
  request is latched, so it is also not clearable by the guest.
* Fix: a distinct exit code for a guest reset (the table in `cli.rs` documents 0 as "halted, powered off or asked for a reset"),
  or keep 0 and say so in `--help`.
* Status: open (a decision).

### F31 (Info, by reading): trailing bytes after the last complete message are dropped silently

* Where: `services.rs:600-613` (`on_engine_packet`, stage 3: the walk keeps `body[..end]`, the end of the last complete message;
  `end == 0` keeps the whole read). Used when the engine runs with `strict_receive`.
* Scenario: a guest writes one valid heartbeat reply followed by seven garbage bytes in the same ring read; the inbox gets only
  the reply and `bad_packets` stays at 0. The engine's own `split_packets` would yield such a tail once, so that it is refused
  and counted; the channel removes it before the engine can. The host's `DispatchBuffer` loop (the model) would see the tail
  as the next message.
* Sketch of a test (needs a ring pair, so not written): `IcChannel` in engine mode at stage 3, `on_engine_packet(valid ++ [1; 7])`,
  `take_inbox_messages()` is `[valid]` and no counter moved.
* Fix: hand the tail over (the engine's `split_packets` already yields a short non-zero tail once, to be counted).
* Status: open.

## Checked, no finding

* `ic/mod.rs` `split_packets`, `parse_packet_strict`, `negotiate::parse_reply_strict`: bounded by the buffer, no index past
  `HEADER_SIZE` (the size is read from bytes 10 and 11 of a slice of at least 16), a declared size over the buffer yields the tail
  once and stops.
* `engine.rs` back-off, timeouts, `heartbeat_failed_with`, `drain_kvp_push`, `stage_host_item`, `alloc_txn` (a full table
  reuses an id, unreachable under the caps), `next_txn: u8::from(...)`: no overflow; `hb_backoff + 1` is bounded by `limit - 1`.
* `shutdown.rs` gating and `host_reply_status`; `timesync.rs` `to_payload_below4` / `from_payload_below4` (fixed 28 bytes,
  index range literal); no truncation (`BELOW4_PAYLOAD_SIZE as u16` is 28).
* `services.rs` strict negotiation reply (`frame.len() > 1 || message.len() > 1` refuses), `Event::Disconnect` handling
  (`renegotiate` clears versions and inbox; packets of the same read that follow the disconnect hit `not_negotiated`).
* `i8042.rs`: 16-byte output cap, argument state machine reset by every command write, no unbounded queue. `dma.rs`: the odd
  ports of the second controller are not claimed, `decode` maps to registers 0 to 15. `vga.rs`: every index masked, the DAC
  `sub` never reaches 3. `pcmisc.rs`: counters saturate. `cmos_map.rs`: saturating sizes, fixed offsets. A million random
  accesses (`review3_legacy.rs`) found no panic.
* `chipset_host.rs` `legacy_port_io`: sizes other than 1 are refused for the new ports (counted, logged under `LOG_LIMIT`), the
  port claims do not overlap the PIC, PIT, UART or IDE ranges.
* `exits.rs`: the reset test runs only on an I/O port exit, after the power-off test, and `pc_reset_requested` is false
  without the legacy devices, so the Linux command line cannot reach it.
* `multiboot_boot.rs` `smp_plan` / `place_smp_tables`: sizes bounded by 255 processors, the span is checked against the
  reserved region, the kernel, the modules, the information block and the GDT before the first write; for 2 to 8, 16, 64 and 255
  processors the blocks are disjoint and inside 0xE0000 to 0xFFFFF (`review3_vm.rs`). The command line allows 2 to 8 processors.
* `read_files_within`: files opened and measured before any read, one allocation each, a file that grew is refused by the
  one-byte probe, a shrunk file fails `read_exact`; the share mode closes the swap window on Windows.
* `hypercall/status.rs`: data only (the handler does not consult it; the doc says so and the code agrees), no new dispatch.
* `storvsc.rs` `unexpected_srb_address`: checked add, `get`, fixed 64-byte window, indices 17 to 19; counts only.
* `netvsc`: the effective pad is `max(pad, 0x24)` and the injected frame cap drops by the same amount under the Windows profile
  (`MAX_INJECT_FRAME_WINDOWS` 1648); a frame queued before `with_profile` that no longer fits is dropped and counted
  (`inject_pad_dropped`); the Linux profile's bytes are unchanged.
* `hvsock_link.rs` lossless close: the overflow set is bounded by `cap + max_connections` (an open is refused while it is full);
  one `Closed` per opened connection is delivered (`review3_hvsock.rs`); `ConnId` is `u64`, so `next_id += 1` cannot wrap.
* `hvsock_relay.rs`: the per-connection charge is `max(declared, reported, 2 x 64 KiB)` (`review3_hvsock.rs`); a saturated report
  leaves one connection, never zero; the lifetime check runs every loop.
* `final_path.rs`: the buffer loop ends at 32 768 units; the reparse parser uses checked arithmetic and `get` throughout.
* `report.rs` / `run_report.rs` blocks: the VMBus line has fixed content, the hypercall list is capped at 32 keys, the 8042
  line prints counters only (no guest bytes), the storvsc block prints one counter.
* `devices.rs` counters saturate.

## Re-check of review 2

| Finding | Status now | Note |
|---|---|---|
| F13 | **Fixed, opt-in; the default is still open** | `max_lifetime` exists and is tested (`relay_lifetime.rs`); `HvSockRelayConfig::default().max_lifetime` is `None`, so a default relay still lets one byte per idle window hold a slot. A caller that cannot trust its peers must set it. |
| F14 | **Fixed** | `--kernel`, `--initrd`, `--multiboot-kernel` and modules take the policy; see F28 for the visible change. |
| F15 | **Fixed for the swap window; residual** | the by-name `exists` probe at `main.rs:236` for a link to a share (F28). |
| F16 | **Fixed** | `read_files_within`; F27 is the same defect left in the kernel and initrd reads. |
| F19, F21 | **Fixed** | 32-key hypercall summary; the relay charges `max(declared, reported, minimum)`. |
| F8 | **Fixed** | the COM1 counters saturate. |

## Method and limits

Read in full at HEAD: the diff `d04f4c9..HEAD` of `ic/engine.rs`, `ic/mod.rs`, `ic/heartbeat.rs`, `ic/shutdown.rs`,
`ic/timesync.rs`, `ic/negotiate.rs`, `services.rs`, `channels.rs`, `exits.rs`, `handle.rs`, `config.rs`, `multiboot_boot.rs`,
`chipset_host.rs`, `hypercall/status.rs`, `storvsc.rs`, `run_report.rs`, `report.rs`, `hvsock_link.rs`, `hvsock_relay.rs`,
`netvsc/src/*`, `main.rs`, `cli.rs`; and whole files `cmos_map.rs`, `i8042.rs`, `dma.rs`, `vga.rs`, `pcmisc.rs`, `final_path.rs`.
Read in part: `smp_tables.rs` (validation and the id rules only; the diff there is a comment), `engine.rs` outside the diff
(`tick`, `expire`, `send_host_kvp`, `on_heartbeat`, `next_deadline_ms`). Not reviewed: the 7 000 lines of new tests in
`host_shaped.rs`, `fuzz2_*.rs`, `survivors5_*.rs` and the `*_real.rs` partition tests (no partition was run, so none of their
claims about a Windows or Multiboot guest were checked), the `docs/*ghidra*` decompile notes (every host-shaped value is "from
decompile, no Windows guest run", and this review took them as the stated model), and the other agents' uncommitted changes.
WHP's behaviour for the I/O exits of the new devices was not tested. Nothing here was confirmed on a real partition.

## Tests

New files (all under `crates/<crate>/tests/`, none touches a partition; the `#[ignore]` ones fail when run with `--ignored`):

| File | Tests | Ignored |
|---|---|---|
| `hvworker-hv/tests/review3_ic.rs` | F23, F24 (ignored); F25 (passes) | 2 |
| `hvworker-vm/tests/review3_vm.rs` | F26, F27 (ignored); F28 (Windows, passes); SMP placement (passes) | 2 |
| `hvworker-chipset/tests/review3_legacy.rs` | a million accesses; the 0x92 idiom; `0xFE` as data; CMOS saturation (all pass) | 0 |
| `hvworker-guestlink/tests/review3_hvsock.rs` | lossless close; relay charge (pass) | 0 |

Gates (a clean `git archive HEAD` copy of `0c254d9` with only the four files above overlaid; `CARGO_TARGET_DIR` outside the
repository), 2026-12-20: `cargo fmt --check` clean; `cargo clippy --workspace --all-targets -- -D warnings` clean;
`cargo test --workspace --no-fail-fast` 2631 passed, 0 failed, 98 ignored; `cargo +1.85 check --workspace --all-targets` clean. `rustfmt --edition 2024` was run on
the four files only. The four `#[ignore = "finding ..."]` tests were also run with `--ignored` and fail for the stated reason.

## Fixed, 2026-12-20 (F23, F24, F26, F27)

Library-level fixes on top of `76797ae`; the four `#[ignore]` finding tests are now ordinary passing tests (the finding text is
kept as their comment), and each fix has at least one new test and one mutation check (apply, watch it fail, revert).

* **F23.** `next_deadline_ms` reports `last_now` for a non-empty push queue only while fewer than `max_pending_kvp` host
  requests are in flight (`host_kvp_pending`); a queue blocked on the cap leaves the deadline to the pending requests'
  timeouts. New test `the_deadline_of_a_blocked_push_queue_is_the_first_request_timeout`. Mutation: dropping the new condition fails it and the
  finding test.
* **F24.** A heartbeat `disconnect` under `heartbeat_backoff` now arms `hb_lost`; each back-off timeout without a new
  negotiation counts a miss through `heartbeat_failed` (an `HeartbeatTimeout` event) and re-arms, up to the miss limit, where
  `Unresponsive` is reported and nothing more is scheduled. `set_negotiated(Heartbeat)` cancels it. New test
  `a_disconnected_heartbeat_counts_timeouts_up_to_the_limit_and_stops`. Mutation: not arming `hb_lost` fails both. One older test
  (`host_shaped.rs`, the disconnect cases) pinned "nothing is scheduled after a disconnect"; its tick at 2 000 ms now allows the
  `HeartbeatTimeout` events. Without the policy (`HostPolicy::OFF`, the Linux profile) nothing changes.
* **F26.** New `VmConfig::legacy_pc` (default `false`); `with_legacy_pc` is attached only with it, `check_legacy` refuses it
  without `legacy_irq` or without `multiboot`, and the command line sets it as `--legacy-irq` and `--multiboot-kernel` together
  (`legacy_irq` is already refused alone), so every current flag behaves as before. New tests in `review3_vm.rs`. Mutation:
  removing the multiboot check fails the test.
* **F27.** `read_file_capped` allocates `vec![0; len]` from the opened file's length (after the cap check), reads it exactly
  and refuses a file that grew by a one-byte probe, as `read_files_within` does. New test
  `read_file_capped_refuses_over_the_cap_and_reads_small_files_exactly`. Mutation: a growing buffer fails the capacity test.

Not changed: F25 (a documentation correction of `HostPolicy::OFF`, left to the owner of that text, the test pins today's
behaviour), F28 (intended behaviour of review 2 F14; a help-text change belongs with the CLI owner), F29 (stderr text in
`cli.rs`, another agent is in that file), F30 (an exit-code decision that is the owner's), F31 (needs a ring pair to test and
touches the channel walk; the fix is a design choice about whether to count the tail).
