# Security review 2, 2026-12-20

Read-only review of everything added since `9aa07b6` (24 commits, `git log 9aa07b6..HEAD --stat`), at HEAD `f44aa74`.
Nothing in the tree was changed except this file. All line numbers are those of a clean `git archive HEAD` copy under
`D:\temp\claude\s\783438191693\scratchpad\sr2` (the live tree has other agents' uncommitted edits to `hvworker-vm`, `hvworker-sys`,
`hvworker-chipset` and `hvworker-boot`, which were not read). No partition, `#[ignore]` test, VM or Hyper-V script was run and no
file was downloaded. The throwaway tests below were added to the scratch copy only (target directory
`...\scratchpad\sr2-target`, outside the repository).

Threat model and severities are those of `docs/security-review-2026-12-20.md` ("review 1"): **guest** (controls every register,
ring byte and GPADL), **local user** (any other process on the host that can reach 127.0.0.1 or pass arguments) and **file
content** (a kernel, initrd, module or disk image the operator names). A monitor panic is a denial of service of the host
process. Evidence labels: **confirmed** (a throwaway test ran), **by reading** (the path was read, no run), **speculation**.

## Summary

| Severity | Count | Findings |
|---|---|---|
| High | 0 | none |
| Medium | 0 | none |
| Low | 4 | F13, F14, F15, F16 |
| Info | 6 | F17 to F22 |

No memory-safety, host-file-write, panic-from-guest-input or cross-guest information path was found in the new code. Every
guest-controlled address in the new string-MMIO path is bounded by `GuestMemory::read/write` (`hvworker-sys/src/run.rs:122,140`,
`offset.checked_add(len)` against the one RAM block), every guest-controlled count is capped, and every guest-reachable
arithmetic site is checked or masked. The Low findings are availability or policy gaps with a local or operator-side attacker.
Because there is no Medium finding there is no mandatory reproducing sketch; F13 has a passing throwaway test, the others a
short sketch.

**Re-check of review 1** (details in the last section): F1, F3, F4, F7 and F12 are **confirmed fixed**; F5 is **fixed for the
two disk paths only** (the same policy is missing from every other file the program opens: F14, and the resolve step still
touches the network and re-opens by name: F15); F6 is **fixed in part, as its note says** (confirmed by reading and by tests);
the idle fix of F1 leaves a residual (F13).

## Findings

### F13 (Low, confirmed by test): the relay idle clock is reset by any single byte, so a drip holds a slot for ever

* Where: `crates/hvworker-guestlink/src/hvsock_relay.rs:504` (`if progress { last_progress = now; }`) and `:521`
  (`if now.duration_since(last_progress) >= allowed`). `progress` is true for any turn that moved one byte, in either
  direction. There is no maximum lifetime and no minimum rate. The backpressure grace (`BACKPRESSURE_IDLE_FACTOR`, `:63`)
  only lengthens the allowance when bytes are pending.
* Attacker: a local user (writes one byte every `idle - epsilon` seconds), or the guest (returns one byte every `idle - epsilon`
  seconds on a connection it accepted). With the default cap of 16 connections one process holds every slot for as long as it
  likes, and F2 (no access control on the port) means nothing keeps it out.
* Scenario: review 1's F1 fix cuts a connection that is silent for `idle_timeout` (default 120 s). A peer that sends 1 byte
  every 119 s never trips it.
* Confirmed: scratch test `crates/hvworker-guestlink/tests/sec2_probe.rs`, `one_byte_per_interval_holds_a_slot_far_past_the_idle_timeout`
  (passed 2026-12-20): `idle_timeout` 400 ms, `max_connections` 1, one byte every 250 ms for 4 s (10 idle timeouts);
  `live_connections() == 1`, `idle_timed_out == 0`, and a second client is closed with `refused_at_cap == 1`.
* Fix: add `max_lifetime: Option<Duration>` (default off, documented) and/or a floor of `min_bytes_per_window` per idle window
  before `last_progress` is renewed. Test: the sketch above with the lifetime set to 1 s ends the connection with a new
  `lifetime_timed_out` counter.
* Status: open.

### F14 (Low, by reading): the review 1 F5 path policy covers the two disks only; kernel, initrd and Multiboot files accept UNC and device-namespace paths

* Where: `crates/hvworker-vm/src/vm/multiboot_boot.rs:586` (`read_file_capped`: `metadata`, `is_file`, `File::open`, no policy),
  used by `crates/hvworker/src/main.rs:66` (`--multiboot-kernel`), `:70` (`--multiboot-module`) and, through
  `read_linux_file` (`main.rs:196`), `--kernel` and `--initrd`. The policy `path_policy` (`vm/config.rs:427`) is private to
  `config.rs` and only `WindowsDisk::from_file` calls it.
* Attacker: whoever chooses the argument (a wrapper that forwards a path from an untrusted source). Same class as review 1 F5
  item 1: `metadata` and `open` on `\\server\share\k` make Windows authenticate to that server. A device-namespace path fails in
  `metadata` or `is_file`, so only the network case is open. The files are also opened with the default share mode, so a writer
  can change a kernel while it is read (torn input, no host effect).
* Fix: make the policy a `pub(crate)` function of one module (`path_policy` plus the `FILE_SHARE_READ` open of
  `open_shared_read`), call it from `read_file_capped`, and judge the resolved path as `WindowsDisk::from_file` does.
  Test: `read_file_capped(Path::new(r"\\localhost\C$\Windows\notepad.exe"), u64::MAX)` returns `Err` of the network category
  without a `metadata` call (assert with a counting closure, as `disk_open_hardening.rs` does for the disk).
* Status: open.

### F15 (Low, by reading): `WindowsDisk::from_file` resolves a link before it judges it, and re-opens by name

* Where: `crates/hvworker-vm/src/vm/config.rs:321` (`std::fs::canonicalize(path)`), `:322` (policy on the result), `:327`
  (`open_shared_read(&resolved)`).
* Scenario 1 (network touched): the first `path_policy` is textual, so a local path passes. `canonicalize` opens the target to
  resolve it; for a symbolic link whose target is `\\server\share\f` that open makes Windows connect to the server, and only
  then does the second `path_policy` refuse the `\\?\UNC\...` result. The review 1 note and the test name
  (`a_network_path_is_refused_by_category_without_touching_the_network`) are true for a path that is textually a UNC path, not
  for a link to one. Needs the right to create the link (administrator or developer mode) in a directory the operator then names.
* Scenario 2 (TOCTOU): the comment at `:319` says the resolved path is the one opened, "so a link swapped in after the check is
  not followed". Opening a path resolves every component again, so a directory component swapped for a junction or link between
  `canonicalize` and `open` is followed. The handle is checked with `file.metadata().is_file()` but its final path is not
  compared. Needs write access to a directory on the path.
* Fix: open first with the share mode, then call `GetFinalPathNameByHandleW` on the open handle, run `path_policy` on that and
  refuse on a network or device result; drop the pre-open `canonicalize`. Test (needs the link privilege, `#[ignore]` otherwise): create a link to `\\localhost\C$\Windows\notepad.exe`
  and assert `from_file` returns `NetworkPath` (the network contact itself can only be seen with a packet capture, so the
  assertion is on the handle's final path); for the swap, rename a directory over a junction in a loop against `from_file` and
  assert the accepted disk's final path never leaves the starting directory.
* Status: open.

### F16 (Low, by reading): all Multiboot module files are read before the total is checked

* Where: `crates/hvworker/src/main.rs:69` to `:73` (a loop of `read_file_capped(&m.path, MAX_MODULE_FILE_BYTES)`, 1 GiB each),
  `:80` (`boot.validate()`, the first place `ModulesTooLarge` is tested, `multiboot_boot.rs:265` to `:269`). `MAX_BOOT_MODULES`
  is 16, so the program can hold 16 GiB of modules plus the kernel before the total cap of 1 GiB refuses. Each file is also held
  twice at its peak: `read_capped` returns a `Vec` (growth by doubling) and `data.into()` copies it into an `Arc<[u8]>`.
* Attacker: file content or a typo by the operator (their own memory). No guest or network input is involved.
* Fix: keep a running total in the loop and stop at `MAX_MODULE_FILE_BYTES` for the sum; pass `cap = remaining`. Test: three
  sparse 512 MiB files with a total cap of 1 GiB fail on the third read without reading it (assert with a reader that counts
  bytes, as `read_capped` already takes any `Read`).
* Status: open.

### F17 (Info): string MMIO holds against a guest that controls every input (extends F9)

By reading `vm/mmio_string.rs` in full, `StringInsn::decode` (`hvworker-sys/src/mmio_decode.rs:593` to `719`) and the wiring in
`vm/exits.rs:99` to `185`, plus one throwaway run:

* **Registers and bases.** `rCX`, `rSI` and `rDI` are masked to the address width (`Index::new`, `wanted`); an element whose last
  byte passes the width is `OffsetWrap` (`linear`, `:203`); a step past either end sets `wrapped` (`step`, `:215`) and the next
  element is refused instead of wrapped. The linear address is `base.wrapping_add(offset)` masked to 32 bits outside 64-bit mode
  (`:211`), and 64-bit code never reaches the module (`mmio_string_exit` returns `NotApplicable`, `:464`); `CR0.PG` is refused
  first (`:245`). Segment bases come from `WHV_X64_SEGMENT_REGISTER.Base` (low 8 bytes, `:439`).
* **Addresses reaching host memory.** Both RAM sides go through `GuestMemory::read/write` with `checked_add` against the block
  size; the device side goes through `mmio_load` / `mmio_store`, which test `claims_mmio` and check offset and size
  (`chipset_host.rs:504` to `564`). No guest value indexes a host buffer: `buf[..n]` has `n` in 1, 2, 4, 8 after the `BadSize`
  test (`:248`).
* **Loops and caps.** At most `MAX_MMIO_STRING_ELEMENTS` (4096) per exit; `wanted - done` cannot underflow (`done <= take <=
  wanted`); `merge` zero-extends a 32-bit register as the hardware does.
* **Partial completion.** A failure after progress writes the registers for the elements done and leaves `RIP`; a failure with
  no progress ends the run with the reason counted. A device-to-RAM element probes the RAM side with a read before the device is
  read (`:365`), so no device read is lost to a refused element.
* **Throwaway run (scratch only).** `vm::mmio_string::sec2_probe::random_requests_never_panic_and_respect_the_cap` appended to the
  scratch `mmio_string.rs`: 400 000 requests from an xorshift generator (all widths, sizes 0 to 8, both directions, both `DF`
  values, registers and bases drawn from 0, `u64::MAX`, `0xffff_ffff`, the device window and random values, `rCX` up to 6000) against
  a 64 KiB RAM and a 4 KiB device window. No panic (debug build, overflow checks on), `done <= 4096`, `done` equal to the device
  accesses made, the written-back `rCX` never above the masked input, and 32-bit `rDI` never above `0xffff_ffff`; passed 2026-12-20.
* **Accepted residuals, none a host risk.** (a) The instruction bytes are the hypervisor's copy taken at the exit; with a second
  vCPU (the SMP startup note records it can now run) another vCPU can change the bytes between the fetch and the copy, so the
  monitor emulates an instruction the CPU did not run. The only state written is that guest's own registers, RAM and device
  windows. (b) Segment limits and rights are not checked, so an element beyond a limit is served where hardware raises `#GP`.
  (c) Both `F2` and `F3` repeat without reading `ZF`; this is a correctness question the module states as unconfirmed.
  (d) A burst of up to 4096 chipset writes in one exit can queue up to 4096 deliveries (`chipset_host.rs:682`, bounded by the cap)
  that `deliver_chipset` then requests one by one after the exit: bounded work per exit, no growth across exits.

### F18 (Info): the wide MMIO bridge and decoder

`vm/mmio_bridge.rs` and `MmioInsn::decode` (`mmio_decode.rs:232` to `592`): the cursor refuses past 15 bytes, `instruction()`
clamps the reported count to 16 (`hvworker-sys/src/run.rs:315`), the `ModRM` skip lengths are fixed, the direction is checked
against the exit's access type, the next `RIP` is `checked_add` in 64-bit code and masked to the code size otherwise, and no
index into the 16 general registers exceeds `id & 15`. A refusal ends the run and is counted by reason (the guest can end its
own run in any case). The same hypervisor-copy caveat as F17 (a) applies.

### F19 (Info): hypercall dispatcher, status table, `post_message`

`hypercall.rs:221` to `252`: `payload_gpa` is `checked_add(16)`; the payload read is at most `MAX_PAYLOAD` (240) bytes; the header
is read as exactly 16 bytes before `word()` indexes it; a target vCPU the guest names goes through `in_range` (`exits.rs:391`) and
falls back to vCPU 0. The status table (`hypercall/status.rs`) is data only, and the dispatcher uses two of its values. Guest-keyed
state is bounded in count but not small: `counts` (`BTreeMap<u16, u32>`) and, under the Windows profile, `dispositions`
(`BTreeMap<(u16, Disposition), u32>`) can reach 65 536 keys, and `RunReport::hypercall_dispositions_text` prints one line per key
(`vm/run_report.rs:469`), so a guest issuing every call code makes the end-of-run summary about 65 000 lines under
`--guest-dialect windows`. Counters saturate. Not a memory or stability risk; optional fix: print at most 32 codes and a total.

### F20 (Info): `--tsc-hz`, `--ide-compat`, `--multiboot-*`, `--legacy-irq` parsing and the clock property setters

`clock_frequency.rs:36` to `88`: both setters validate the range (100 MHz to 10 GHz, 1 MHz to 10 GHz) before any platform call
and send an 8-byte buffer; `resolve_frequencies` (`vm/clock_mask.rs`) re-validates the host-read value, and `--tsc-hz` is parsed
with `number(.., MIN, MAX)` and refused without `--windows-frequency-msrs`. `parse_multiboot` refuses the Linux, PCI,
framebuffer, `VMBus` and Windows flags together with `--multiboot-kernel` through the `seen` list (`cli.rs`, by exact flag text, and
there is no `--flag=value` form to bypass it); a module string above 255 bytes or a command line above its cap is refused;
a NUL cannot come from a Windows argument and is also checked in `validate`. ATA `Legacy` mode (`virtio/src/ata.rs`,
`legacy_command`): every listed command completes without data and without a backend write (`FLUSH CACHE` calls
`backend.flush()`, a no-op for the read-only file backend), `READ VERIFY` only runs `range()`, unknown commands still abort.
Review 1 F11 carries over and is wider now: `RunOptions` still derives `Debug` and now holds the `--ide-disk` path and the
Multiboot kernel and module paths (no `{options:?}` exists today); `std::env::args()` (`main.rs:19`) still panics on a non-Unicode
argument; `--multiboot-module <path>=<string>` splits at the first `=`, so a path containing `=` silently names a different
file (the help says so).

### F21 (Info): relay and link caps, overflow set, fairness

By reading `hvsock_link.rs` (`effective_max_connections`, `push_closed`, `next_redelivered`), `hvsock_wire.rs` (`prune`,
`next_outbound`), `relay.rs` (`effective_max_connections`) and `hvsock_relay.rs`: every product is `checked_add` or
`checked_mul` or saturating; a connection cap never drops below 1 and a single connection may exceed a cap smaller than its own
rings (documented); the overflow set is bounded by `max_events` and counts an eviction. Two points to know. (a)
`HvSockRelayConfig::link_bytes_per_connection` is a number the caller declares: nothing ties it to the link's real
`HvConfig`, so a mismatched declaration gives a wrong cap (the doc says so). (b) Fairness is by scheduler: one thread per
connection polls the link's single mutex; a connection that keeps progressing never sleeps (`:525`), so streaming connections
use CPU in proportion to their throughput, and the 10 ms idle back-off only helps quiet ones. Nothing here grows without bound.
The relay's single accept thread performs `link.open` and the thread spawn inline (`serve_client`), which holds off later accepts
for that long; an attacker cannot stretch it.

### F22 (Info): VMBus GPADL table and a few guest-only effects

`vmbus/src/host.rs:757` to `781` (`gpadl_header`), `:581` (`expire_incomplete_gpadls`) and `:790` (`parse_ranges`): `range_len` is a
`u16`, a body is cut to `range_len - data.len()`, the table holds at most 256 entries and `MAX_GPADL_BYTES` (8 MiB) counted as
`pfns * 8` or the declared length, half-built entries at most 128 and 4096 messages old, and a failed GPADL is answered and
not kept. `parse_ranges` takes every offset with `get` or `checked_mul`; `n` for several ranges is at most `(2^32 + 2^32) / 4096` and
`data.get(..)` refuses anything past the 65 535-byte buffer. A frame number is checked only when a ring is built (`Ring::new`,
`pfn.checked_mul(4096)`) and in `read_gpadl` / `write_gpadl` (`probe.rs:501` to `610`, the same check per page). Guest-only
effects, no host consequence: a header for a handle in use replaces the entry even when an open channel's ring GPADL is that handle
(the channel then no longer splits and is skipped), and a GPADL teardown with the channel still open leaves the IC channel's `Ring`
copies of the freed pages in use until the guest closes the channel. `DisplayInput::pointer` and `::key` send a `Wake` request
on every call even when the event queue is full and the event dropped (`synthdev_wiring.rs:201,219`), so an in-process producer
that outruns the monitor grows the unbounded `mpsc` queue; the handle is a library API with no command-line caller.

## Re-check of the first review's claimed fixes

Checked against HEAD `f44aa74` by reading the code and running the named tests on the scratch copy (2026-12-20):
`relay_hardening` and `link_caps` (14 + 14, all passed), `disk_open_hardening` (10 passed),
`vm::exits::tests::a_64_bit_instruction_that_ends_past_2_to_the_64_ends_the_run_without_panicking` (passed), `gpadl_bounds` and
`gpadl_incomplete` (6 and 13 passed).

| Finding | Claim | Verdict | Evidence |
|---|---|---|---|
| F1 | connect and idle timeouts | **Confirmed fixed**, one residual (F13) | `hvsock_relay.rs:507` (`ChannelState::Connecting` and `limits.connect`), `:521` (idle), both counted; `ChannelState::Connecting` covers `New`, `Offered` and `Connecting` (`hvsock_link.rs:589`); the four named tests pass. |
| F3 | memory-exit `rip` add | **Confirmed fixed** | `mmio_bridge.rs` `emulate` uses `checked_add` in 64-bit code and masks otherwise; the string path's `next_rip` (`mmio_string.rs:382`) does the same and is not reached in 64-bit code; the named test passes. No unchecked `rip +` remains in `exits.rs` (`grep`). |
| F4 | shared seek cursor | **Confirmed fixed** | `config.rs` `read_exact_at` loops `seek_read` with an explicit offset; `ReadOnlyFile::read` checks `sector + sectors <= self.sectors` with `checked_add` and `sector * 512` cannot overflow after that; `concurrent_backends_over_one_handle_never_see_each_others_sectors` passes. |
| F5 | UNC, device, share mode | **Fixed for the two disks, reopened for the rest** | `path_policy` (`config.rs:427`) refuses `\\server\share`, `\\?\UNC`, `\\.\`, `\\?\` non-drive, `\??\`, a stream colon and reserved names (also with an extension or trailing spaces); `open_shared_read` uses share-read; 10 tests pass. Not covered: F14 (kernel, initrd, modules) and F15 (a link is resolved before it is judged; re-open by name). |
| F6 | pending-cap pruning and dropped closes | **Fixed in part, as stated** | `hvsock_wire.rs:277` to `292` times a pruned live entry out (`Event::Timeout`); `hvsock_link.rs:140` to `160` moves a `Closed` that did not fit into a bounded overflow set and `next_outbound` redelivers it after the queue; a close is still lost when the set overflows (`closed_evicted`). Consumers that only call `next_event` never see the overflow set (documented on `next_redelivered`). |
| F7 | 1 ms polling | **Confirmed fixed** | `next_nap` doubles to `IDLE_MAX` (10 ms) and returns to `IDLE` after a progress turn (`hvsock_relay.rs:54` to `61`); `an_idle_connection_wakes_far_less_than_once_a_millisecond` passes. |
| F8 | plain `+= 1` on guest-driven counters | **Fixed in part, as stated** | The listed sites saturate. New plain increments are all on bounded or `u64` counters: `outbox_dropped`, `post_refusals` and `VmbusLog::dropped` are `u64`; `Uart16550::total` and `dropped` were not shown to be wider than `u32` here (`devices.rs:49,53`; each COM1 byte is one exit, so 2^32 bytes take more than the run envelope). |
| F9 to F11 | informational | Unchanged; F11 widened (F20) | |
| F12 | `AGENTS.md` wording | **Confirmed fixed** | `AGENTS.md` now says the `--windows-disk` path "is neither printed nor kept". The kernel and initramfs reads are capped (`main.rs:196`, `min(ram, 4 GiB)`). |

## Method and limits

Read in full at HEAD: `vm/mmio_string.rs`, `vm/mmio_bridge.rs`, `vm/multiboot_boot.rs`, `vm/channels.rs` (posting), `hypercall.rs`,
`hypercall/status.rs`, `clock_frequency.rs`, `hvsock_relay.rs`, `hvsock_wire.rs` (adapter part), `frame.rs`, the new parts of
`hvsock_link.rs` and `relay.rs`, `vmbus/src/host.rs` (GPADL and handle paths), `vm/config.rs` (`WindowsDisk`, `path_policy`,
`ReadOnlyFile`), `main.rs` (`run`, `multiboot_boot`, input reads), `cli.rs` (the diff since `9aa07b6`), `synthdev_wiring.rs`
(structure), `virtio/src/ata.rs` (the diff), and the `chipset_host.rs` MMIO and queue paths. Read in part: `StringInsn::decode`
and `MmioInsn::decode` (all of it), `vm/exits.rs` (memory, hypercall and MSI arms), `probe.rs` `read_gpadl` and `write_gpadl`.
Not reviewed: the uncommitted working-tree changes of other agents, `hvworker-chipset` internals, `synthdev/video.rs` and
`hid.rs` (unchanged since review 1), `hvworker-boot` (only test files changed), and WHP's behaviour for a partially completed
string instruction (the module marks it unconfirmed). Nothing was confirmed on a real partition. Throwaway tests (`sec2_probe.rs`
in `hvworker-guestlink/tests` and the `sec2_probe` module appended to the scratch `mmio_string.rs`) exist only under
`D:\temp\claude\s\783438191693\scratchpad\sr2` and are not part of the repository.

## Fixes, 2026-12-20

Status of each finding after the fixes below (working tree on top of `d04f4c9`; the gates are in the report of the change, run on
a `git archive` copy with only the changed files overlaid). Nothing above this section was changed.

| Finding | Status | What was done |
|---|---|---|
| F13 | **Fixed, opt-in** | `HvSockRelayConfig::max_lifetime: Option<Duration>` (default `None`, so existing behaviour and tests are unchanged): a connection older than it is cut and counted in the new `HvSockRelayStats::lifetime_timed_out` (not in `aborted` or `idle_timed_out`). A caller that cannot trust its peers sets it. A minimum-throughput rule was not added. Tests: `crates/hvworker-guestlink/tests/relay_lifetime.rs` (the review's scenario: one byte every 250 ms against a 400 ms idle timeout, cut at a 1 s lifetime; the default holds the slot; a long lifetime cuts nothing). |
| F14 | **Fixed** | `read_file_capped` now applies the disk path policy (`path_policy`, now `pub(crate)`) to its argument, by text, before any file system access, opens with the `FILE_SHARE_READ` mode and judges the open handle's final path; `ReadCapError` gained `NetworkPath` and `DevicePath`. `main` calls `check_input_path` on `--kernel`, `--initrd`, `--multiboot-kernel` and every `--multiboot-module` before `resolve_kernel`, `check_initrd` or any read (those probe the file system), and the refusal names the flag (`--kernel is on a network path, which is refused`, `--multiboot-module #2 ...`). Tests: `crates/hvworker-vm/tests/input_policy.rs`, `crates/hvworker/tests/input_flags.rs`. |
| F15 | **Fixed for the swap window; one residual stays** | `WindowsDisk::from_file` (and every input file, through the new `open_judged`) no longer calls `canonicalize` and re-opens by name: it judges the text, opens once with the share mode and judges `GetFinalPathNameByHandleW` of the open handle (`hvworker_sys::final_path_of_file`, the one new `unsafe` call, in `hvworker-sys`). A link or junction swapped in after the check can no longer redirect the read, because the handle that is judged is the handle that is read. **Residual:** a link whose target is a network path is still *opened* before it is judged, so Windows still contacts that server for that open; the file is then refused unread. Opening without following the link would avoid that and was not done. The test that needs the link privilege (`a_link_to_a_local_file_is_read_and_a_link_to_a_share_is_judged_by_the_handle`, and the existing `a_link_is_judged_by_what_it_resolves_to`) returns early when the account may not create a symlink (it did not have the privilege on the development host, so those paths ran **skipped**); `hvworker-sys` has a unit test of the final path of an ordinary file. |
| F16 | **Fixed** | `read_files_within(paths, per_file_cap, total_cap)` opens and measures every module first (an over-total set is refused at the file that crosses the total, having read nothing), then reads each with its measured length into one `Arc<[u8]>` allocation (no doubling growth, no `Vec` to `Arc` copy). `main` uses it with the 1 GiB total. Tests in `input_policy.rs` use small caps and temporary files. |
| F20 | **Fixed in part** | `Debug` of `RunOptions`, `KernelSource`, `InitrdSource`, `MultibootOptions` and `MultibootModule` prints file paths as `<path>` (the `RunOptions` impl destructures without `..`, so a new field must be placed); `main` reads `std::env::args_os` and a non-Unicode argument is a usage error (`argument N is not valid Unicode`, exit 2), not a panic; the split rule of `--multiboot-module` (first `=` of the whole value, no escape, a path containing `=` names another file) is documented on `parse_multiboot_module` and pinned by a test, with the syntax unchanged. The other F20 items were accepted residuals and are unchanged. |

## Update 2026-12-20 (38ccf54): the Info items

`docs/security-leftovers-2026-12-20.md` (3a7dbdd) closes **F19** (the report prints at most `MAX_HYPERCALL_LINES` = 32 hypercall keys, the busiest, then one `other` line, only when something was omitted) and **F21** (`GuestLink::bytes_per_connection()` lets a link state its budget; `HvSockRelay::serve_on` charges the largest of the caller's figure, the link's and `MIN_LINK_BYTES_PER_CONNECTION` = 2 x 64 KiB, so a declaration can raise the cost and never lower it below the real rings); **F22** was skipped as informational. The fixes of 0c8ee09 above are recorded in `ROADMAP.md` row `audit.security2`. The clean `git archive` copy of 38ccf54 passes its tests (2566 passed, 0 failed, 90 ignored, 2026-12-20); no finding was confirmed on a real partition.
