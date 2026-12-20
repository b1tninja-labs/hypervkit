# Mutation audit, round 2, 2026-12-19

A second hand-rolled mutation audit, scoped to the code written since the first one (`docs/mutation-audit-2026-12-19.md`,
base `7fff5c6`): the Windows-profile integration components, the reference TSC page, storvsc, the late-offer path and the
hvsock codecs of the VMBus host, the hvsock guest link, the ELF and Multiboot loaders, the PIT and UART models and the ATA
disk. Nothing in `D:\code\hvworker` other than this document was touched; no source, test or other document was edited.

## Method and commands

The base is `4f875d9` (HEAD when the copy was made, `git archive`, so other agents' uncommitted work, including the
untracked `ic/engine.rs` and the modified `ic/mod.rs` of the working tree, is not in it). `cargo-mutants` is installed on
this machine but was not used, as the brief asked for the round-1 approach: a small script (`mut3.py`, in the scratch
directory) lists candidate lines of one source file above its `#[cfg(test)]` line, applies one textual mutation, runs
`cargo test -p <crate> --offline`, records the verdict and restores the file byte for byte.

    git archive HEAD | tar -x -C <scratch>/ma2/src      # then one copy per worker: w1..w9
    CARGO_TARGET_DIR=<scratch>/ma2/tgt-wN               # fresh target directory per worker
    cd <scratch>/ma2/wN && cargo test -p hvworker-<crate> --offline    # baseline first: green on all nine, then per mutant

Nine workers ran in parallel (one copy and one target directory each; `hvworker-hv` was split in two), each mutant
strictly one at a time inside its copy. Wall clock about 35 minutes; the summed per-mutant run time
is about 94 minutes. A per-run timeout of 900 seconds applied; none fired. No ignored test and no partition was run, nothing
was downloaded or installed. After the last mutant a recursive compare of every worker copy against `src` (excluding
`target`) printed nothing, so every mutated file was restored.

Verdict: a failing test is KILLED, a green run SURVIVED, a build failure COMPILE (not counted, replaced from a reserve
list). Operators tried: `<`/`<=`, `>`/`>=`, `==`/`!=`, `&&`/`||`, `+ 1`/`- 1` (to `+ 0` and `- 2`), `const N` to `N + 1` on
`MAX|LIMIT|CAP|SIZE|LEN` constants, and a removed early `return` after an `if`. Candidates were ranked towards lines that
mention len, size, max, cap, bound, offset, count, end, idx and similar words, then sampled evenly (about 11 per file,
fewer where a file has few operator sites). Round 2 reaches 224 mutants (cap 250); several files have fewer candidate sites
than their quota (`hvsock_link.rs` 9, `offers.rs` 7, `multiboot.rs` 8).

### Where the sampling is thin

- `hvworker-netvsc`: only `responder.rs` (20 mutants, the Windows-profile arms `KEEPALIVE`, `RESET`, `DIRECT_OID`,
  `OID_MULTICAST_LIST`, `query_answer` and the read limits) and `messages.rs` (2) had candidate lines. `rndis.rs`, `nvsp.rs`,
  `stats.rs` and `lib.rs` are constants and codecs with no comparison operators, so they got no mutants. The netvsc row is
  therefore a sample of one file.
- `relay.rs` was restricted to lines that mention stop, shutdown, closed or cancel (6 mutants), as the brief asked for the stop path.
- The sampler only mutates operators and bounds. It does not change match arms, constants other than the named caps, or
  field offsets, so a codec offset error is not covered by this round.

## Counts

| crate | mutants | killed | survived | of which equivalent-suspected | real survivors |
|---|---|---|---|---|---|
| hvworker-hv (ic/, reftime) | 76 | 73 | 3 | 1 | 2 |
| hvworker-vm (storvsc, offers) | 18 | 18 | 0 | 0 | 0 |
| hvworker-vmbus (host, message) | 22 | 18 | 4 | 2 | 2 |
| hvworker-guestlink | 34 | 30 | 4 | 2 | 2 |
| hvworker-boot (elf, multiboot) | 19 | 16 | 3 | 2 | 1 |
| hvworker-chipset (pit, uart) | 22 | 15 | 7 | 1 | 6 |
| hvworker-virtio (ata) | 11 | 9 | 2 | 0 | 2 |
| hvworker-netvsc (responder, messages) | 22 | 21 | 1 | 0 | 1 |
| total | 224 | 200 | 24 | 8 | 16 |

Per file (killed / survived): `ic/heartbeat` 9/1, `ic/negotiate` 11/0, `ic/shutdown` 11/0, `ic/timesync` 11/0, `ic/kvp` 11/0,
`ic/mod` 11/0, `reftime` 9/2, `storvsc` 11/0, `offers` 7/0, `host` 8/3, `message` 10/1, `hvsock` 11/0, `hvsock_link` 6/3,
`frame` 8/0, `relay` 5/1, `elf` 8/3, `multiboot` 8/0, `pit` 8/3, `uart` 7/4, `ata` 9/2, `responder` 19/1, `messages` 2/0.
The kill rate (89 per cent) is higher than round 1 (67 per cent). The vm, ic and framing code is well pinned; the survivors
cluster in the chipset models, the exact-cap boundaries and constants that the tests reach only through their own symbol.

"Equivalent-suspected" is a judgement from reading the code. Six of the eight are constants (`NAME` becomes `N + 1`) that
every test reads through the symbol, so the test moves with the constant; those are not equivalent in the code, but no
test can notice until a test pins the number (and the number is a documented figure in each case). They are listed
separately below.

## Survivors that need a test

Rows are in priority order. The "why it survives" column is inferred from which mutant survived and from reading the
mutated function; the existing tests were not all re-read, so check for a near-duplicate before adding one. Proposed
tests are sketches; helper names follow each crate's existing tests and will differ.

| # | file:line | old -> new | why it survives | proposed test |
|---|---|---|---|---|
| 1 | `hvworker-chipset/src/uart.rs:216` | `rx.len() >= trigger` -> `rx.len() > trigger` | No test enables the FIFO and then checks the receive-data interrupt with exactly `trigger` bytes queued. With `>` the interrupt fires one byte late, and `timeout_pending` (`len < trigger`) does not cover the equal case either, so no interrupt at all at exactly the trigger level. | `fifo_rx_interrupt_fires_at_exactly_the_trigger_level`: write FCR enable with trigger 4, `IER_RX`, push 3 bytes (no RDA), push the 4th, assert IIR code 0x04 and `irq_pending()`; repeat for triggers 1, 8, 14. |
| 2 | `hvworker-chipset/src/uart.rs:282` | `was & THRE == 0 && ier & THRE != 0` -> `\|\|` | Rewriting IER with the THRE bit already set (or clearing it from zero) is not tested. With `\|\|` a rewrite of IER re-raises a THRE interrupt that an IIR read already acknowledged, and a write of 0 raises a stale flag. | `rewriting_ier_with_thre_already_enabled_does_not_reraise`: enable THRE, read IIR (acknowledges), write the same IER again, assert IIR 0x01; and write IER 0 with THRE off, then enable, assert exactly one raise. |
| 3 | `hvworker-chipset/src/uart.rs:223` | `fifo_enabled && !empty && len < trigger` -> `fifo_enabled \|\| ...` | `timeout_pending` is true whenever the FIFO is enabled, even with the queue empty or at the trigger level. Masked in the tests because IIR priority and `IER_RX` hide it. | `character_timeout_needs_a_non_empty_queue_below_trigger`: FIFO on, trigger 8, IER_RX, empty queue: IIR must be 0x01; 3 bytes: 0xC4; 8 bytes: 0xC4 via RDA, not via timeout. |
| 4 | `hvworker-chipset/src/pit.rs:164` | `mode == 3 \|\| mode == 2` -> `mode != 3 \|\| mode == 2` (unarmed output) | The output level of an unarmed channel is not read in any mode. The mutant makes modes 0, 1, 4, 5 and "none" read high while mode 3 reads low. | `an_unarmed_channel_idles_high_in_modes_2_and_3_and_low_otherwise`: program each mode without writing a count, read `output()`. |
| 5 | `hvworker-chipset/src/pit.rs:170` | `e % n != n - 1` -> `e % n != n - 2` | Mode 2's low pulse position (the last input clock of the period) is not tested to the tick; the nearby tests step coarsely. | `mode_2_output_is_low_for_exactly_the_last_tick_of_each_period`: reload 5, step the clock one tick at a time over two periods, assert the exact output sequence H H H H L H H H H L. |
| 6 | `hvworker-chipset/src/pit.rs:179` | removed `return 0` in `count_now` when unarmed | No read of the counter with the channel unarmed but a reload value loaded and a mode set. | `an_unarmed_counter_reads_zero`: set mode 0 and a reload, do not arm (or latch before the gate), read the count and compare with 0. |
| 7 | `hvworker-boot/src/elf.rs:261` | `file_end > image.len()` -> `>=` | No fixture has a PT_LOAD whose file range ends exactly at the end of the image; the fuzz images carry trailing padding. A real kernel's last segment often ends at the file's last byte, and the mutant would refuse it. | `a_segment_ending_exactly_at_the_end_of_the_image_is_accepted`: build the image so `offset + filesz == image.len()`; assert `Ok`, and `+1` gives `SegmentOutsideImage`. |
| 8 | `hvworker-vmbus/src/message.rs:430` | `user_data.len() > USER_DATA_SIZE` -> `>=` (in `hvsock_pipe`) | The sibling check at line 406 is pinned, `hvsock_pipe` is tested only with short user data and one oversize case; exactly 120 bytes is not offered. | `hvsock_pipe_accepts_exactly_120_user_data_bytes_and_refuses_121`. |
| 9 | `hvworker-vmbus/src/host.rs:396` | `pending.len() >= MAX_PENDING_HOST_MESSAGES` -> `>` (in `rescind`) | The rescind refusal when the queue is exactly full is not tested; the matching check in the late-offer path (line 315) is killed. | `rescind_is_refused_with_pending_full_at_exactly_the_cap`: fill `pending` to `MAX_PENDING_HOST_MESSAGES` after OFFERS_REQUESTED, assert `PendingFull` and `rescinds_refused == 1`; one below the cap succeeds. |
| 10 | `hvworker-guestlink/src/hvsock_link.rs:124` | `events.len() >= max_events()` -> `>` | The bounded peer-event queue is tested to be bounded (line 287 is killed) but not to the exact length; the closed-event queue accepts one event more than `4 * max_connections`. | `the_closed_event_queue_holds_exactly_four_per_connection`: `max_connections = 1`, trigger 5 closes, assert 4 queued and `events_dropped == 1`. |
| 11 | `hvworker-guestlink/src/hvsock_link.rs:376` | removed `return Ok(0)` in `send_some` | A zero-budget `send_some` (full receive window or `max_data` 0) then sends an empty data event to the peer; no test counts events or inspects the queue after a zero-byte send. | `send_some_with_no_room_sends_nothing`: fill the window, call `send_some`, assert `Ok(0)` and that no `Data` event was delivered to the peer. |
| 12 | `hvworker-virtio/src/ata.rs:260` | `size == 4` -> `size != 4` (data port write) | The 32-bit data-port write path through `port_write` is not tested at all (tests call `write_data` directly or write 16 bits). With the mutant a 16-bit write also writes a second, zero word and a 32-bit write writes one word. | `port_write_of_four_bytes_to_the_data_port_writes_two_words_and_two_bytes_writes_one`: sector write via `port_write(REG_DATA, 4, ...)`, assert both words land and `stats.data_words` counts 2. |
| 13 | `hvworker-virtio/src/ata.rs:474` | removed `return` for device 1 or soft reset in `write_data` | The "word is dropped" rule for device 1 and for SRST is not tested with the stray-data counter: the mutant falls through and counts `stray_data`. | `a_data_write_with_device_1_selected_or_in_reset_is_dropped_without_counting_stray_data`. |
| 14 | `hvworker-hv/src/ic/heartbeat.rs:87` | `LinuxObserved => len == PAYLOAD_SIZE` -> `!=` | `is_valid_request_for` is tested for the Windows profile only; the Linux arm is not called in a test with a wrong length. | `linux_profile_requires_exactly_the_payload_size`: sizes 0, `PAYLOAD_SIZE - 1`, `PAYLOAD_SIZE`, `+ 1`. |
| 15 | `hvworker-hv/src/reftime.rs:306` | mask `(1 << 12) - 1` -> `- 2` | `reference_tsc_msr_value` is tested with an unaligned address whose bit 0 is clear (0x1800, 0x1000 + 0x800); an address with only bit 0 set (0x1001) passes the mutant. | `reference_tsc_msr_value_refuses_an_address_with_only_bit_0_set`. |
| 16 | `hvworker-netvsc/src/responder.rs:439` | `nvsp.len() >= 12` -> `> 12` | A SEND_RNDIS_PKT message of exactly 12 bytes (the shortest the check allows) is not sent; the tests use longer in-band messages. The mutant would drop a legal minimum-size request with `Reject::Layout`. | `a_send_rndis_packet_message_of_exactly_twelve_bytes_is_read`: data offset 2, 12 bytes of in-band message, assert the request is answered; 11 bytes is `Layout`. |

## Equivalent or suspected equivalent

| file:line | old -> new | reason |
|---|---|---|
| `hvworker-boot/src/elf.rs:255` | `align > 1` -> `align >= 1` | Equivalent: with `align == 1` the power-of-two test is true and `paddr % 1 == offset % 1 == 0`, so the branch never errors. |
| `hvworker-guestlink/src/relay.rs:376` | `t.elapsed() >= timeout` -> `>` | Equivalent in practice: `Instant::elapsed` reaching exactly the timeout is unobservable (nanosecond clock, no fake clock in this loop); a test would need an injected clock. |
| `hvworker-hv/src/reftime.rs:22` | `PAGE_SIZE 4096` -> `4097` | Not equivalent in the code, but every test reads buffers through `PAGE_SIZE` or larger ones; a test with a literal 4096-byte buffer and a 4095-byte one would pin it (`write_page`/`read_page` accept exactly one page). |
| `hvworker-vmbus/src/host.rs:42` | `MAX_GPADLS 256` -> `257` | Tests (`tests/hardening.rs`) use `MAX_GPADLS * 4` and compare with the symbol, so they move with the constant. Pin with `assert_eq!(MAX_GPADLS, 256)` if the figure is a contract. |
| `hvworker-vmbus/src/host.rs:46` | `MAX_CHANNELS 256` -> `257` | As above. |
| `hvworker-guestlink/src/hvsock_link.rs:38` | `MAX_HVSOCK_CONNECTIONS 256` -> `257` | The value is only a `clamp` bound; tests pass values through the symbol. Pin with a literal-bound test (`clamp(1000)` gives 256). |
| `hvworker-boot/src/elf.rs:17` | `MAX_PHNUM 64` -> `65` | `fuzz_elf.rs` builds `elf::MAX_PHNUM` and `MAX_PHNUM + 1` program headers, so the mutant passes. Pin with a literal 64 and 65. |
| `hvworker-chipset/src/uart.rs:79` | `INPUT_CAP 4096` -> `4097` | Tests use `INPUT_CAP + n`. Pin with a literal 4096 bytes accepted and the 4097th dropped. |

## Prioritised list

1. **UART FIFO trigger and THRE edge** (`uart.rs:216`, `:282`, `:223`): guest-visible interrupt behaviour of a 16550 model;
   a late or spurious interrupt is what a guest serial driver would trip on. Three small tests, highest value of the round.
2. **PIT output and counter** (`pit.rs:164`, `:170`, `:179`): the timer model drives the Hurd and Linux boot ladder; the
   mode 2 pulse position and the unarmed output are exactly the behaviours a guest calibrates against.
3. **ELF segment ending at the end of the image** (`elf.rs:261`): a loader that refuses a valid last segment fails real
   kernels; one fixture.
4. **ATA 32-bit data port and device-1 write** (`ata.rs:260`, `:474`): `outl`/`rep outsl` to the data port is the common way
   a guest writes a sector.
5. **VMBus host exact caps** (`host.rs:396`, `message.rs:430`): off-by-one at the pending queue and the hvsock offer user
   data; low risk (guest does not choose either), cheap.
6. **hvsock link event queue and zero-budget send** (`hvsock_link.rs:124`, `:376`).
7. **Netvsc 12-byte SEND_RNDIS_PKT** (`responder.rs:439`) and **heartbeat Linux length** (`heartbeat.rs:87`) and **reference
   TSC bit 0** (`reftime.rs:306`): one-line boundary tests.
8. **Pin the documented constants** (the six constant rows above): one `assert_eq!` each, in the test that already uses the symbol.

## Reproducing

The mutation list is deterministic for a given source tree. `mut3.py` and the raw results (`res-w*.jsonl`, one JSON object
per mutant with file, line, old, new, verdict and the first failing tests) are in the scratch directory
`D:\temp\claude\s\783438191693\scratchpad\ma2`, not in the repository.
