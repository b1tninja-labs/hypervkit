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

## Round 2 (2026-12-20)

Six new files, all in `tests/` of the named crate, public API only, no source change. Each is a seeded xorshift
with a model (an oracle written from the module notes, not from the code under test) and runs in under 2 s in debug.

| File | Tests | Cases | Oracle |
|---|---|---|---|
| `crates/hvworker-vm/tests/fuzz2_disk.rs` | 4 | 20,000 CDBs per profile (Windows, Linux) plus 20,000 corrupt packets per profile | A naive model of the opcodes the handler answers (reads of every CDB size and the rest, from the module notes), with every other opcode unsupported, over capacities of 2048, 1 and `u64::MAX` sectors: reply kind and bytes, the exact guest writes, the backend reads and the `DiskStats` counters. 16-byte CDBs, LBA plus length overflow and out-of-range are generated on purpose; a quarter of the cases are forced well formed. The Linux profile must ignore the disk. |
| `crates/hvworker-vm/tests/fuzz2_synthdev.rs` | 6 | 20,000 each: video config validation, video packets (two configs), HID keyboard, HID pointer, keyboard channel | A model per device: every reply byte for byte, the whole stats struct, the accessors (negotiated, vram, mode, pointer, shape, dirty, LEDs) and the report and key helpers. |
| `crates/hvworker-vmbus/tests/fuzz2_host.rs` | 1 | 100 sessions x 250 ops = 25,000 | offer, open, GPADL (whole and hostile), close, teardown, release, unload, expiry, late offers, rescind, take_pending, garbage, fill to the caps, renegotiate. After every op: the GPADL, channel, offer and pending caps, relid uniqueness, monotone stats; after an unload the host is empty (no version, GPADLs, channels, pending, rescinded). The expiry of an incomplete GPADL is checked exactly (alive after `max_age` messages, gone one later). |
| `crates/hvworker-sys/tests/fuzz2_mmio_decode.rs` | 5 | about 430,000 assembled encodings (table, all 2^11 prefix subsets x REX x 3 modes x forms, 30,000 random specs), 100,000 random byte strings x 3 modes x 2 decoders, 30,000 value-helper cases | An assembler that builds every handled form (88-8B, A0-A3, C6/C7, 63, 0F B6/B7/BE/BF, string A4/A5/AA/AB) with every ModRM, SIB and displacement shape and computes the expected `MmioInsn` or `StringInsn` or refusal from the fields, including the order in which the decoder refuses and the 15-byte limit. Every accepted encoding decodes to its exact length, ignores trailing bytes and is refused as `Truncated` at every strict prefix; no input of 15 bytes or more is `Truncated`; the two decoders agree on what a string instruction is; `store_value` and `load_result` against a mask and sign-extend model. |
| `crates/hvworker-guestlink/tests/fuzz2_hvsock.rs` | 3 | 20,000 cap triples, 300 sessions x 200 = 60,000 ops, 20,000 wire messages | The memory-cap clamp against a naive rule (including ring sums that overflow) and `with_total_memory_cap` recomputing from the count asked for; a model of the link's event queue and overflow set predicts every refusal counter, `events_dropped`, `closed_evicted` and the order the wire hands requests and releases out (the queue first, the overflow set after it, the oldest evicted when it is full, a capacity of zero keeps none); every released connection is announced once or counted as evicted; the wire result matcher (oldest connection with the pair, `Unmatched`, malformed counting equal to the decoder's own refusals). |
| `crates/hvworker-virtio/tests/fuzz2_ata_compat.rs` | 3 | about 18,000 sessions, more than 24,000 commands, two backends (writable, read-only), plus all 256 opcodes | Two disks and a probe disk over equal backends see the same port accesses. For every command outside the eleven that only `Legacy` answers, every register and data word, the counters, the backends, the interrupt line, the geometry and the multiple size are equal. For the eleven: `Strict` aborts with `ABRT`; `Legacy` ends without `ERR` or `DRQ`, raises the interrupt (unless `nIEN`), changes no sector, restores the reset signature (0x90), leaves 0xFF in the count register (0xE5), flushes once (0xE7), and fails a verify exactly when a plain read of the same task file fails with the same error. A sweep of all 256 opcodes finds that the set whose answer differs is exactly those eleven. |

### Seeds

`0xD15C_0001`..`0004` (disk), `0x5D70_0001`..`0006` (synthdev), `0x4057_0001` (host), `0x3310_0001`..`0005`
(mmio decode), `0x4A51_0001`, `0x4A51_0003`, `0x4A51_1000 + n` (hvsock), `0xA7A2_0001`..`0002` (ATA compat).

### Mutations (applied in a scratch copy, the new tests failed, reverted)

| File | Mutation | Result |
|---|---|---|
| fuzz2_disk | `end <= self.sectors` to `end < self.sectors` in `ReadOnlyDisk::read` | Windows model test failed |
| fuzz2_disk | removed the RDPROTECT check on READ(10) | Windows model test failed |
| fuzz2_synthdev | HID Idle gate replaced by `false` | keyboard and pointer tests failed |
| fuzz2_synthdev | video `y2 < y1` rule dropped from the rectangle check | both video tests failed (after the generator was extended with inverted y rectangles; the first version missed it) |
| fuzz2_host | removed `self.pending.clear()` in Unload | failed (state left after unload) |
| fuzz2_host | expiry `<= max_age` to `< max_age` | failed |
| fuzz2_mmio_decode | the cursor's `at >= 15` bound to `at > 15` | failed |
| fuzz2_mmio_decode | high-byte registers 4..8 narrowed to 4..7 | failed (two tests) |
| fuzz2_hvsock | overflow-set eviction `>=` to `>` | session test failed |
| fuzz2_hvsock | memory-cap clamp: dropped the `.max(1)` and the zero-ring rule | caps test failed |
| fuzz2_ata_compat | Legacy verify checks the 48-bit range | all three failed |
| fuzz2_ata_compat | `SET MULTIPLE MODE` accepts non powers of two under Legacy only | both session tests failed |

### Real bugs found

**None.** The models matched on every generated case. One observation, not a defect, in `hvworker-vmbus`
`Host::gpadl_header`: a header refused because its relid was rescinded returns early and leaves an older GPADL of the
same handle in place, while the later refusal paths (byte cap, incomplete-GPADL cap) remove the older one first. The
two outcomes differ for the same handle value; whichever is intended, the host stays within its caps either way.

### Not covered (stated, not fixed)

- `hvworker-guestlink` frame handling is the existing `tests/fuzz_frame.rs`; round 2 covers the link and wire layer
  and the overflow set, not a second copy of the frame codec.
- The mmio decoder model restates the decoder's order of refusals (prefix loop, REX adjacency, string opcode, lock,
  rep, opcode); where the notes are silent that order is the model's own choice, so a deliberate reordering of
  refusals would fail the test and need the model updated.
- The ATA differential cannot say whether the eleven `Legacy` answers match real hardware; the module notes mark
  them as from memory.

## Recorded at 38ccf54 (2026-12-20, documents-only pass)

The six `fuzz2_*.rs` files pass in a clean `git archive` copy of 38ccf54 (`cargo test --workspace --no-fail-fast`: 2566 passed, 0 failed, 90 ignored, 2026-12-20). 3a7dbdd touched `fuzz2_hvsock.rs` and `hvsock_wire/tests.rs` (its message says it updated the fuzz model; the cause is read from the commit message and the diff stat, not re-derived): a close that does not fit the event queue is no longer evicted. `ROADMAP.md` row `test.fuzz.round2`.
