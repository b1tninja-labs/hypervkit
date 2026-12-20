# Fuzz coverage of the guest-facing parsers and responders (2026-12-20)

Inventory taken on a `git archive` copy of HEAD a5c4de0 (`grep -rn 'fuzz\|seeded\|xorshift' crates/*/tests
crates/*/src`, then each hit read for its iteration count and what it asserts). Every test named here is seeded,
deterministic and dependency-free (an xorshift generator inside the file, fixed seeds). "Iterations" are the loop
counts read from the source, not measured run counts. Figures are for the debug test profile.

## What the new files add

Seven new files, all under `tests/` and all over the public API only; no source file and no `Cargo.toml` changed.

| New file | Entry points | Iterations | What it asserts |
|---|---|---|---|
| `crates/hvworker-guestlink/tests/fuzz_frame.rs` | `frame::encode`, `FrameReader::push`, `FrameReader::next_frame` | 4 tests: 20,000 stream round trips (random frames, random chunking), 20,000 random-byte streams, 20,000 hostile length fields (edge values and random), 200 buffer-cap probes | no panic; `pending() <= MAX_BUFFERED`; no frame over `MAX_PAYLOAD`; accepted frames round-trip through any chunking; a valid but incomplete header waits and allocates nothing for the payload; a failed reader repeats its error and holds 0 bytes; the length cap and the buffer cap are exact (mutating `<=` to `<` in `next_frame` fails two of the four tests) |
| `crates/hvworker-boot/tests/fuzz_bootinfo.rs` | `BootInfo::build`, `BootInfo::byte_len`, `validate_layout`, `available_end_from` | 30,000 builds, 30,000 layout checks | no panic; every refusal is the error the inputs call for, in the builder's order; an accepted block has exactly the size its inputs imply and stays under the named caps (`MAX_MODULES`, `MAX_MMAP_ENTRIES`, `MAX_CMDLINE`, ...); it ends inside the 32-bit space; flags, memory-map entries, module entries, strings, `mem_lower` and `mem_upper` parse back to the inputs; `validate_layout` and `available_end_from` equal a 128-bit reference |
| `crates/hvworker-netvsc/tests/fuzz_netvsc.rs` | `NetvscResponder` through `ProbeResponder::on_packet`, `on_packet_with_memory`, `on_poll`; `parse_rndis_data` | 20,000 packets each for Linux with memory, Windows with memory, and (both profiles) without memory; 50,000 `parse_rndis_data` inputs | no panic; at most two replies per packet and at most 16 per poll; no reply over `NETVSC_MAX_PACKET_UNCONFIRMED`; a completion reply echoes the guest's transaction id; `stats().accounted() == stats().packets` after every packet; `sections_in_flight() <= RECV_SECTION_RING`; `data_bytes` between `data_frames * MIN_FRAME` and `data_frames * MAX_FRAME`; `parse_rndis_data` equals a `u128` reference and returns a frame of `MIN_FRAME..=MAX_FRAME` bytes inside `msg_len` |
| `crates/hvworker-vm/tests/fuzz_vm.rs` | `HypercallHandler::handle`; `storvsc::answer_srb_for`; `StorvscResponder` through `ProbeResponder::on_packet` | 2 x 20,000 hypercalls; 2 x 30,000 SRB packets (Linux and Windows profile); 2 x 20,000 storvsc packets | status is 0 for 0x5c and 0x5d and 2 for everything else; the counters add up; the log stays inside its cap; no host reply over a slot payload; every write handed to guest memory stays inside one page, is a prefix of one of the two fixed answers, is no longer than 36 bytes and (Windows profile) no longer than the announced transfer; the completion echoes the transaction id and reports exactly the bytes written; `replies() + dropped() == packets + refused_oversize` |
| `crates/hvworker-vm/tests/fuzz_string_io.rs` | `vm::string_io::run_string_io` | 20,000 requests | equals a signed 128-bit reference on registers, element count, status, the bytes that reached memory and the values that reached the port; never more than `MAX_STRING_ELEMENTS`; every status kind is reached |
| `crates/hvworker-vmbus/tests/fuzz_probe_memory.rs` | `ProbeMemory::{read_gpa, write_gpa, read_gpadl, write_gpadl}`, `PollBudget` | 20,000 calls (up to 80 operations each, 64 KiB bursts every 25th call) | reads and writes agree with a flat shadow of memory through four GPADLs; every refusal is counted once, by reason, and in `failed`; nothing but a zero-length GPADL operation succeeds after the per-call operation cap; no allowed operation once the poll operation budget is spent; allowed poll bytes never pass `MAX_PROBE_POLL_MEMORY_BYTES`; each reason is seen |
| `crates/hvworker-virtio/tests/fuzz_ata.rs` | `AtaDisk::port_read`, `port_write`, `read_reg` in `AtaCompat::Strict` and `AtaCompat::Legacy` | 2 x 20,000 task-file sessions, 2 x 50,000 raw register accesses | a session resets, programs LBA28, LBA48 (with the previous-value registers) or CHS, issues one of about 25 command codes and drives the data port; an accepted read returns the sectors the backend holds; a completed write changes exactly the sectors it names (backend equals a model after every session); capacity never changes; BSY never comes with another status bit; no transfer runs past the command's count; at most 2 sectors fetched or stored per raw access (mutating the sector number of the read path fails the two session tests) |

Run time of each new file is under 2 s in the debug profile on this host (the slowest, `fuzz_probe_memory`, about
1.8 s alone; measured with the files in one clean copy, 2026-12-20).

## The gap table, per crate

"Existing" is what was in the tree at a5c4de0. "Gap" says what had no seeded loop of its own before this change.

| Crate | Entry point | Existing seeded coverage (iterations) | Gap before, and what closes it |
|---|---|---|---|
| `hvworker-vmbus` | `message` codecs (`GuestMessage`, `HostMessage`, `gpadl_messages`) | `tests/fuzz.rs`: idempotence over random bytes and round trip over random fields, 30,000 each | none |
| | `Ring::write`, `Ring::read`, split | `tests/fuzz.rs`: FIFO model through wraparound (1,500 steps x runs), random headers and indices drained within what they claim (3,000), `split_gpadl` partition (4,000); `tests/ring_header_guard.rs`: the offset guard, 20,000 random headers | none |
| | `Host` state machine, GPADL assembly | `tests/fuzz.rs`: GPADL assembles exactly or not at all (3,000), random sessions over a small alphabet (random message order) | iteration counts are below 20,000; not changed |
| | `ProbeMemory`, `PollBudget` | `probe_memory.rs`, `probe_hardening.rs`: scripted cases, no seeded loop | **closed** by `fuzz_probe_memory.rs` |
| | `Packet::from_bytes` | exercised by every responder fuzz | none |
| `hvworker-netvsc` | NVSP and RNDIS responder, Linux profile | `src/tests.rs`: 2,000, 3,000 and 4,000-iteration loops | no seeded loop with GPA-direct range tables; **closed** by `fuzz_netvsc.rs` |
| | Windows profile, completion packets | `tests/windows_profile.rs`: 3,000 and 6,000; `tests/windows_datapath.rs`: 6,000 | **closed** (20,000 each, accounting asserted after every packet) |
| | `parse_rndis_data` | unit cases | **closed** by a 50,000-input differential test |
| `hvworker-vm` | storvsc packet parser (Linux, Windows) | `src/storvsc/tests.rs`: 2,000, 5,000, 6,000 | **closed** at 20,000 per profile by `fuzz_vm.rs` |
| | `answer_srb_for` (absent target) | none seeded | **closed** (30,000 per profile) |
| | read-only disk CDB handler | `src/storvsc/disk/tests.rs`: `hostile_cdbs_never_panic_overrun_or_reach_the_backend_writer`, 6,000 iterations including 16-byte CDBs, out-of-range LBAs, corrupt and truncated packets, with an oracle on writes and reads | iteration count below 20,000; **not duplicated**, see "Not covered" |
| | synthdev video and HID message parsers | `src/synthdev/tests.rs`: three loops of 6,000 | iteration count below 20,000; not duplicated |
| | hypercall input | `src/hypercall/tests.rs`: scripted, one 40-iteration loop | **closed** by `fuzz_vm.rs` (2 x 20,000) |
| | `string_io` | `src/vm/string_io/tests.rs`: 5,000 and 3,000 | **closed** by a differential test against a 128-bit reference (20,000) |
| | `chipset_host`, `mmio_bridge`, `exits` | `exits/tests.rs`: every first byte, a spread of second bytes and a seeded sample | not in this task |
| `hvworker-hv` | IC codecs (heartbeat, timesync, shutdown, KVP), negotiation | `tests/fuzz.rs`: 20,000 header and packet codecs, 5,000 reply headers, bit-flip survival, store versus `BTreeMap` model (8,000); `fuzz_timesync.rs` 2,000; `fuzz_windows.rs` 1,500 | none (random bodies are covered; counts below 20,000 for the later modules) |
| `hvworker-boot` | Multiboot header search, ELF32 loader | `tests/fuzz_elf.rs`: 20,000 mutations and 20,000 header-scan comparisons against a naive check; `src/loader/tests.rs`: 5,000 | none (program header count, offset and size overflow are in `fuzz_elf.rs` `segment_refusals` and the mutation loop) |
| | Linux boot plan | `tests/fuzz.rs`: every single bit flip of the setup header; random memory, framebuffer and initramfs sizes | none |
| | Multiboot information builder | scripted cases in `src/bootinfo/tests.rs` | **closed** by `fuzz_bootinfo.rs` |
| `hvworker-guestlink` | frame reader | scripted cases in `src/frame/tests.rs` | **closed** by `fuzz_frame.rs` |
| | hvsock wire messages | `src/hvsock_wire/tests.rs`: 4 seeds x 4,000 rounds (decoders), 3 seeds x 3,000 (adapter against a live link) | none |
| | hvsock link state | `src/hvsock/tests.rs`: 300 seeds | none |
| `hvworker-virtio` | ATA task file | `src/ata/tests.rs`: 20 seeds x 50,000 raw accesses, default compat only | Strict and Legacy compared, with data and write oracles; **closed** by `fuzz_ata.rs` |
| | virtio block, net, balloon, entropy | `tests/fuzz_all.rs` (descriptor splits, reference disk, set model); `tests/hardening.rs` 6,000 | none |
| | virtio queue descriptor chains with loops and oversized lengths | `tests/hardening.rs` and `fuzz_all.rs` drive them through the devices; `queue` is not a public parser of its own | none further |
| `hvworker-pci`, `hvworker-chipset` | config space, BAR decode, MSI-X, PIC, IOAPIC, HPET, RTC | `tests/fuzz.rs` in each (up to 40,000) | not in this task |
| `hvworker-netpeer`, `hvworker-netswitch` | frame handling | `src/tests.rs` (20,000 and 30,000), `tests/properties.rs` | not in this task |

## Not covered (stated, not fixed)

- The read-only disk CDB handler and the synthdev video and HID parsers have seeded loops of 6,000 iterations
  inside their unit test modules, below the 20,000 asked for. Those loops already carry their own oracles (the disk
  one checks writes never reach the backend, reads stay inside the announced buffer and each completion matches its
  CDB), and the helpers they use are in the unit test modules, so a second copy from outside would assert less.
  They are listed, not duplicated; raising their counts is a one-line change in each module.
- The `Host` message-order session fuzz in `hvworker-vmbus/tests/fuzz.rs` runs 3,000 sessions; not raised.
- No fuzz reaches `hvworker-sys` beyond the decoder tests, and none starts a partition.

## Real bugs found

**None.** Every invariant above held on first run once the generators were tuned (the failures seen while writing
were all in the tests: an assertion that treated `PollBudget::ops_used` as capped, when its documentation says
refused operations are counted too; and an assertion that every operation after the per-call cap refuses, when a
zero-length GPADL operation touches no page and is charged nothing, which matches "one operation per page touched").

Two observations that are not bugs but are worth knowing:

1. `ProbeMemory::read_gpadl` and `write_gpadl` with length 0 on a valid handle cost no operation and succeed even
   after the per-call cap (`probe.rs`, the loop over pages never runs). Harmless: no memory moves.
2. `PollBudget::ops_used` keeps counting after the poll's operation cap, so it is not bounded by
   `MAX_PROBE_POLL_MEMORY_OPS`; the cap is a refusal threshold, not a ceiling on the counter.

## Seeds

Each file's seeds are constants at the top of its tests (`0xF2A3_000n` guestlink, `0xB007_000n` boot,
`0x4E45_000n` netvsc, `0x564D_000n` vm, `0x5710_0001` string_io, `0x9B0E_0001` probe memory, `0xA7A0_000n` ATA);
a failure message names the iteration, so a failing case replays by running the same test.
