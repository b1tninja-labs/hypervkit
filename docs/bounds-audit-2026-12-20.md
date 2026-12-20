# Bounds audit of guest-controlled and file-controlled numbers, 2026-12-20

Read-only audit of `D:\code\hvworker` at HEAD `cab3d04`, the whole `crates/` tree outside `hvworker-viewer` and the
dev-only `hvworker-testkit`, with the code of the last two days first. Nothing in the live tree was changed except this
document. Three throwaway tests were run in a scratch copy of `git archive HEAD` (section 6); no partition was started,
no `#[ignore]` test was run, nothing was committed or pushed.

## 1. Method and limits

- Grep sweep of non-test code (everything above the first `#[cfg(test)]`, plus `tests.rs`, `tests/` and
  `monitor_tests.rs` excluded) for `Vec::with_capacity`, `vec![x; n]`, `resize`, `repeat`, `reserve`, `collect`,
  `as usize` and `usize::try_from` on wire fields, `for`/`while`/`loop` over counts, `BTreeMap`/`HashMap`/`VecDeque`
  growth, timers and wake deadlines, and `+= 1` counters; then a read of each hit in the emphasis files.
- "Cap" is the named constant and its value. "Pinned" means a test file refers to the constant by name; **that was
  not checked to be a boundary test** (a grep cannot say), so it is a lower bound on pinning, not a verdict. "none by
  name" means no test file mentions the constant; a test may still use the literal.
- Not read to the end, so their rows say **unknown** or are missing: `hvworker-virtio/src/vsock.rs` beyond its caps
  (1,100+ lines), `hvworker-vm/src/pci_host.rs` (875), `vm/exits.rs`, `msr.rs`, `hvworker-netport`, and
  `hvworker-virtio/src/gpu.rs` beyond the attach path. The gpu, blk, queue, console and rng caps were read.
- The workspace is x86_64 Windows only (WHP), so 32-bit `usize` is not a target; the 32-bit notes below are for
  completeness and are all low.
- Worst-case figures are arithmetic from the constants unless a row says **measured**.

## 2. Counts

| Result | Rows |
|---|---|
| capped | 89 |
| uncapped | 6 (U1 to U6, section 4) |
| unknown (not read to the end) | 5 (section 5) |

A row is one controlling field or one family of fields with one cap. A "capped" row can still have a large worst case;
the table says so.

## 3. Capped, by area

Columns: location, controlling field, cap, worst case, pinned. Locations are `file:line` at `cab3d04`.

### 3.1 Synthetic video and HID (`hvworker-vm/src/synthdev/`)

| Where | Field | Cap | Worst case | Pinned |
|---|---|---|---|---|
| `video.rs:490` | message `size` @4 | `MAX_MESSAGE_LEN` 0x201a, also `size <= raw.len()` and padding under 8 | 8,218 bytes per packet, no allocation | by name (1 file) |
| `video.rs:783` `dirt` | rect count `m[9]` (u8) | the u8 itself and `m.len() == 0xa + 16*count` | 255 rects, 4 KiB `Vec` | none by name |
| `video.rs:704` `pointer_shape` | chunk bytes, `part`, width, height | `MAX_SHAPE_CHUNK` 0x2000, `MAX_SHAPE_DIM` 256, `next_part < 0xfe`, running `received` checked against `shape_bytes` | counter only, nothing stored: 262,144 bytes of claimed shape at most | **none by name** (tests use literals, 32x32 and 16x2) |
| `video.rs:102` `situation` | output count `m[0x10]`, width, height, pitch | `m.len() == 0x11 + 18*count`, count must be 1, `MAX_MODE_DIM` 8192, `u64` arithmetic, `end <= vram_len` | no allocation | **none by name** |
| `video.rs:146` `resolutions` | guest `max` @8 | `list.len().min(max)`, `MAX_RESOLUTIONS` 64 (host config) | reply fixed at 0x18b bytes | none by name |
| `hid.rs:424` | message `size` @4 | `MAX_MESSAGE_LEN` 0x240, `checked_add(8)`, padding under 8 | 576 bytes | by name |
| `hid.rs:324` | descriptor | clipped to `MAX_DESCRIPTOR_LEN` 128 | host data, not guest | by name |
| `hid.rs:410` repeated PROTOCOL_REQUEST | packet rate | each one re-queues one device-info packet; bounded by the ring pass (64 packets) | 64 queued replies per pass | not tested |

### 3.2 Storage (`hvworker-vm/src/storvsc.rs`, `storvsc/disk.rs`, `vm/config.rs`)

| Where | Field | Cap | Worst case | Pinned |
|---|---|---|---|---|
| `disk.rs:366` READ buffer | CDB block count, `data_transfer_length` | `bytes <= max_transfer` (at most `MAX_TRANSFER_BYTES_LIMIT` 0x80_0000) **before** `vec!`, `bytes == data_transfer_length`, `range` len <= cap | 8 MiB per READ, freed per command | by name |
| `disk.rs:371` DMA plan | range length, page offset | `dma_plan` loops `len / 4096`, so at most 2,049 pages; `pfn_at` bounded by `data_start` (u16 * 8 <= 524,280) | 2,049-entry `Vec` | by name |
| `disk.rs:271` `Srb::parse` | `data_start` @2 | `packet.get(..)`, `checked_add` | none | by name |
| `disk.rs:453` data-in | allocation length | `min(data.len(), alloc, data_transfer_length, range_len)` | at most the reply (<= 36 bytes for INQUIRY, 32 for READ CAPACITY) | by name |
| `storvsc.rs:795` reply buffer | `expected` | `VSTOR_PACKET_LEN` or `INITIAL_PACKET_LEN` after `payload.len() == expected` | 0x34 bytes | tests |
| `config.rs:324` `ReadOnlyFile::read` | sector, buffer length | `checked_add(...) <= sectors`; file size fixed at open | none | by name (survivors) |
| `main.rs` `--windows-disk` | file size | whole sectors, regular file, read on demand | no memory | tests |

### 3.3 Network: netvsc, switch, peer

| Where | Field | Cap | Worst case | Pinned |
|---|---|---|---|---|
| `data.rs:25` `parse_rndis_data` | `msg_len`, `data_offset`, `data_len` | `msg_len <= msg.len()`, `checked_add`, `MAX_FRAME` 9,014, `MIN_FRAME` 14 | slice, no copy | by name |
| `responder.rs:927` hybrid send | `index`, `size` @0xc | `size <= SEND_SECTION_SIZE` 6,144, `sections = pfns*4096/6144`, then ranges limited to `MAX_DATA_MESSAGE - size` | 16 KiB message | tests (windows_datapath) |
| `responder.rs:34` ranges | range count, pages | `MAX_RANGES` 8, `MAX_RANGE_PAGES` 3 (control); `MAX_DATA_RANGES` 20, `MAX_DATA_RANGE_PAGES` 5 (data); `MAX_RNDIS_REQUEST` 0x2000, `MAX_DATA_MESSAGE` 16 KiB | 16 KiB | by name |
| `responder.rs:655` OID_OFFLOAD_CAPS | size from request header | `clamp(0x70, 0x9c)` | 156 bytes | tests |
| `responder.rs:779` `pending` | host type-7 packets | `free_section()` over `RECV_SECTION_RING` 16; `1u32 << section` is below 32 | 16 entries | tests |
| `data.rs:74` trailing pad | `--netvsc-trailing-pad` | `MAX_NETVSC_TRAILING_PAD` 1,728 (operator, not guest) | 1,728 bytes | by name |
| `link.rs:69` inject | frame length, queue depth | `MAX_INJECT_FRAME` 1,684, `MAX_INJECT_QUEUE` 64 | 108 KiB | by name |
| `sink.rs` | recent frames | `RECENT_FRAMES` 16 | 16 summaries | tests |
| `netswitch` | ports, queues, MAC table | `MAX_PORTS` 8, `QUEUE_FRAMES` 256, `QUEUE_BYTES` 1 MiB, `MAC_TABLE_CAP` 256, `PORT_MAC_QUOTA` 32, `TOTAL_MEMORY_CAP` 16 MiB | 16 MiB | by name |
| `netpeer` | DHCP options, leases, poll | `MAX_DHCP_OPTIONS` 64 (PAD loop is bounded by the 9,014-byte frame), `MAX_LEASES` 16, `MAX_POLL_FRAMES` 64, `MAX_ECHO_PAYLOAD` 1,472, `MAX_NOW_STEP` 2^32 | small | by name |

### 3.4 VMBus (`hvworker-vmbus`) and hypercalls

| Where | Field | Cap | Worst case | Pinned |
|---|---|---|---|---|
| `host.rs:655` GPADL table | GPADL id (guest), `range_len` (u16), `range_count` (u16) | `MAX_GPADLS` 256; `range_len` is u16 so at most 8,190 frame numbers; replacing an existing id is allowed | **measured** 45,613,056 bytes for 256 full GPADLs (the raw range bytes are kept after parsing, see U6) | by name |
| `host.rs:689` `parse_ranges` | `count`, byte count, byte offset | the loop reads 8 bytes at least per range and `data.get(..)?` fails at `range_len`, so at most 8,191 iterations; `n.checked_mul(8)`. **measured**: `range_count` 65,535 over zeros costs 1.2 ms and ends GPADL_FAILED | 64 KiB | tests |
| `host.rs:509` GPADL_BODY | body data | `want = range_len - data.len()` | none | tests |
| `host.rs:52` offers, rescinded | host-chosen | `MAX_OFFERS` 256, `MAX_PENDING_HOST_MESSAGES` 512 | host-driven | by name |
| `host.rs:501` REQUEST_OFFERS | repeated message | answers at most 256 offers per 8-byte guest message; the outbox then caps at 256 messages per vCPU | 257 replies per message, no growth | by name (`MAX_OUTBOX`) |
| `host.rs:540` OPEN | relid, ring GPADL | relid must be offered, GPADL complete and splitting into two rings of at least two pages; one channel per relid, `MAX_CHANNELS` 256 | none | by name |
| `ring.rs:313` `read_limited` | write/read index, packet length | `pending` snapshot taken once, `len <= size`, `len <= max_len`, `len + 8 <= pending`; the ring is at most 8,190 pages, 32 MiB | one read allocates at most `max_len` | tests |
| `ring.rs:298` `Ring::read` | public, passes `usize::MAX` twice | bounded only by the ring size, 32 MiB; called only from tests in this tree | 32 MiB | tests |
| `ring.rs:170` `read_wrapped` | `len` | caller bounds; `peek` is called with `STALL_DUMP` 64 | 64 bytes | by name |
| `ring.rs:270` write | payload length | `u16` length field, `total < size`, `size - used > total` | ring size | tests |
| `probe.rs:43` | probe log, packets, events | `MAX_PROBE_BYTES` 1 MiB, `MAX_PROBE_PACKETS` 4,096, `MAX_PROBE_EVENTS` 1,024 | 1 MiB | by name |
| `probe.rs:500` `read_gpadl` | offset, length | `MAX_PROBE_MEMORY_BYTES` 64 KiB per op, 64 ops per call, 16 MiB and 1,024 ops per poll, `checked_add`, `try_reserve`-free but length is charged first | 64 KiB per call | by name |
| `probe.rs:51` replies | replies per packet | `MAX_REPLIES_PER_PACKET` 16 | 16 | by name |
| `hypercall.rs:95` | hypercall code (u16) | key space 65,536 in a `BTreeMap<u16, u32>`; log `LOG_LIMIT` | about 1.5 MiB; the u32 value wraps (U4) | not tested |
| `synic.rs` | message payload | `MAX_PAYLOAD` 240 | 240 | by name |

### 3.5 Integration components (`hvworker-hv/src/ic/`, `hvworker-vm/src/services.rs`)

| Where | Field | Cap | Worst case | Pinned |
|---|---|---|---|---|
| `services.rs:471` ring read | packets per pass, bytes per packet | `MAX_PACKETS_PER_PASS` 64, `MAX_PACKET_BYTES` 4,096 | 256 KiB per pass per channel | by name |
| `services.rs:554` inbox | `payload_size` | `end <= body.len()`; drained by `take_inbox` each `step` | 256 KiB | tests |
| `services.rs:476` log lines | packets | `MAX_LOGGED_PACKETS` 32 per channel | 64 lines | by name |
| `services.rs:871` engine log | events | `MAX_ENGINE_LOG_LINES` 64, `MAX_ENGINE_HARVESTS` 16 | see the next row | **none by name** |
| `engine.rs:1021` harvest | KVP items per pool | `kvp::MAX_ITEMS_PER_POOL` 1,024; key at most 0x200, value at most 0x800 | 2.6 MiB per pool, 10.5 MiB for four; the report keeps 16 harvests (about 42 MiB) and the store another 10.5 MiB. The cap counts items, not bytes | by name |
| `engine.rs:514` events | engine news | `max_events` 256, `max_pending_kvp` 16 | 256 events, each a `Harvested` up to 2.6 MiB (only 4 per cycle) | by name |
| `engine.rs:582` schedule | intervals | host config; `0` disables; one request per channel per tick, no catch-up; `now` regressions clamped, steps saturating | none | tests |
| `negotiate.rs:30` | version counts | `MAX_VERSIONS` 64 each, exact length check | 520 bytes | by name |
| `kvp.rs:182,237,267` | key size, value size | `4..=KEY_BYTES` 0x200, `<= VALUE_BYTES` 0x800, fixed payload length checked first, so every slice is inside | none | by name |
| `kvp.rs:432` `enumerate` | index (u32) | `nth(index)` over at most 1,024 items | 1,024 steps | tests |
| `mod.rs:335` `parse_packet` | `payload_size` | `MAX_PACKET`, `size + HEADER == len` | none | tests |
| `shutdown.rs:144`, `timesync.rs:228`, `heartbeat.rs:60` | payload | fixed or `MAX_PAYLOAD` checks before indexing | none | tests |

### 3.6 hvsock and relay (`hvworker-guestlink`)

| Where | Field | Cap | Worst case | Pinned |
|---|---|---|---|---|
| `hvsock_wire.rs:100` | message length | `MAX_WIRE_MESSAGE` = `MAX_PAYLOAD` 1 MiB; the decoders check fixed sizes | none | by name |
| `hvsock_wire.rs:281` `pending` | connection results | `cap`, oldest evicted | `cap` entries | tests |
| `hvsock_link.rs:36` | connections, events | `DEFAULT_HVSOCK_CONNECTIONS` 16, `MAX_HVSOCK_CONNECTIONS` 256, events at four per connection | see U3 for the aggregate | by name |
| `hvsock.rs:658` `accept_data` | data length | `max_data` (default 16 KiB), `rx_free()` | ring (default 64 KiB, `MAX_RING` 16 MiB) per direction | tests |
| `hvsock_relay.rs:296` | socket reads | `CHUNK` 16 KiB, per-connection buffers, default 16 connections, at most 256 | see U3 | by name |
| `relay.rs:140` | connections, buffers, timeouts | `max_connections` clamp 1 to 256, `conn_buffer` clamp to `MAX_CONN_BUFFER` 4 MiB, connect timeout clamp to 600 s | see U3 | by name |
| `pipe.rs:89` | opens queue | admitted against the connection cap before it is pushed | 256 | tests |

### 3.7 Port I/O, ATA, chipset

| Where | Field | Cap | Worst case | Pinned |
|---|---|---|---|---|
| `string_io.rs:178` | `rcx`, `rsi`, `rdi`, direction, width | `MAX_STRING_ELEMENTS` 4,096 per exit; every address step is `checked_add`/`checked_sub`; `size` is 1, 2 or 4 before the `buf[..size]` slice | 16 KiB per exit; an unbounded `rep` count costs one exit per 4,096 elements, as real hardware would | by name (13 hits) |
| `string_io.rs:355` | CR0.PG | paging on is an error that ends the run, not a loop | none | tests |
| `ata.rs:553,589` | sector count (8 or 16 bit), LBA, CHS | count 1..=256 (0 means 256) or 65,536; `checked_add`; `end <= len_sectors`; CHS also `end <= geometry.total()`; no allocation, one 512-byte buffer | 65,536 sectors streamed one at a time | `ata_multi_chs.rs` |
| `ata.rs:513` SET MULTIPLE | count | `n != 0`, `n <= MAX_MULTIPLE` 16, power of two | none | by name |
| `ata.rs:524` INIT DEVICE PARAMETERS | sectors per track, heads | spt 1..=255, heads 1..=16, cylinders `min(65,535)` | none | `ata_multi_chs.rs` |
| `ata.rs:670,704` | `pos`, `blk_pos` (u8) | `pos < WORDS` then reset; `blk_pos` reset at `blk` (at most 16) | none | tests |
| `chipset_host.rs:324` COM1 | UART output | `COM1_OUTPUT_CAP` 4 MiB for `out` and for `pending` (counted in `com1_merge_dropped`) | 8 MiB | by name |
| `chipset_host.rs:766` | PIC acknowledgements | `MAX_ACKS_PER_SYNC` 16; the IOAPIC poll loop is `0..=PINS` | 16 | by name |
| `chipset_host.rs:808` / `hpet.rs:310` | guest timer values | HPET fires at most once per timer per `advance_to` (no catch-up burst); wake time at least `MIN_WAKE_INTERVAL` after the last sync; `now + Duration::from_nanos(u64)` cannot overflow `Duration` | 24 fires per sync | tests |
| `hpet.rs:209` | `period_fs` | clamped `1..=MAX_PERIOD_FS` | none | tests |
| `pci/msix.rs:84` | table size | 11-bit field, at most 2,048 entries | 2,048 entries, 40 KiB | tests |

### 3.8 Boot, ELF, Multiboot (file-controlled)

| Where | Field | Cap | Worst case | Pinned |
|---|---|---|---|---|
| `elf.rs:225` | `e_phnum`, `e_phentsize` | `MAX_PHNUM` 64, `phentsize == 32`, table inside the image | 64 headers; `check_overlap` is quadratic in 64 | by name |
| `elf.rs:271` | `p_memsz`, `p_filesz`, `p_paddr` | total `MAX_LOAD_BYTES` 1 GiB, `filesz <= memsz`, `mem_end <= mem.size()`, `checked_add` everywhere | 1 GiB of zero fill (time), bounded by guest RAM (at most 4 GiB) | by name |
| `loader.rs:314` | module count and bytes | `MAX_MODULES` 64, `MAX_MODULE_BYTES` 1 GiB, each module non-empty, address checks against `run_end` | 1 GiB copy | by name |
| `bootinfo.rs:409` | cmdline, module strings, layout | `MAX_CMDLINE` 4,095, `MAX_MODULE_STRING` 255, `MAX_MODULES` 64, layout validated (ordered, no overlap, `checked_add`) | about 25 KiB block | by name |
| `multiboot.rs:96` | header search | first `SEARCH_BYTES` 8,192, `checked_add` on offsets | 2,048 iterations | tests |
| `boot.rs:425` | `kernel[0x201]` | `header_end = 0x202 + u8` is at most 0x301 and checked against `kernel.len()` before slicing | one page | tests |
| `boot.rs:440` | `init_size`, initrd length | `checked_add`, `initrd_end <= ram`, `ram <= 4 GiB`, `u32::try_from` | none | tests |
| `multiboot_entry.rs:96` | placement | every span checked against the layout with `checked_add` | none | `entry_state.rs` |
| `acpi.rs:215`, `:228` | AML length | host-chosen; `panic!` only for a package over 4 bytes of PkgLength, not reachable from the guest | none | tests |

### 3.9 virtio, PCI, system (older code, read for the caps only)

| Where | Field | Cap | Worst case |
|---|---|---|---|
| `queue.rs:178` | descriptor lengths | `readable_len() <= max` before any allocation; chain no longer than the queue (32,768) | `MAX_READ_BYTES` 1 MiB |
| `blk.rs:368,411` | request size | `seg_max`, `size_max`, `MAX_REQUEST_BYTES` 128 MiB checked before `vec!` and `gather` | 128 MiB, twice for a write that needs both |
| `gpu.rs:925` | backing entries | `MAX_BACKING_ENTRIES` 4,096, `req.len()` checked first, per-call charge | 4,096 entries |
| `rng.rs:64`, `console.rs:131`, `balloon.rs` | request sizes | 64 KiB, 1 MiB, 1 MiB | 1 MiB |
| `vsock.rs:496` | host-to-guest data | `MAX_OUTBOX` 1 MiB per connection, `MAX_CONNECTIONS` 1,024, `MAX_PENDING_CTL` 4,096 | see U3 |
| `sys/dirty.rs:51` | bitmap size | host-called, `words*8 <= u32::MAX` | 4 GiB if a host caller asks for it; the callers are in the monitor, not the guest |

## 4. Uncapped

### U1. `FrameReader` has no cap on buffered input and drains in quadratic time

- Where: `crates/hvworker-guestlink/src/frame.rs:110` (`push` appends without a limit) and `:146` (`next_frame` does
  `self.buf.drain(..total)` per frame).
- Controlling field: the byte stream a peer sends; the length field is checked (at most `MAX_PAYLOAD` 1 MiB), but
  the number of bytes pushed before `next_frame` is called is not, and a frame of length 5 is 9 bytes.
- Worst case: memory equal to everything pushed; time quadratic in the frame count. **Measured** (release, 9-byte
  frames, one `push`, then `next_frame` until empty): 1 MiB takes 0.32 s, 2 MiB 3.5 s, 4 MiB 22.3 s. The relay in
  this tree does not use `FrameReader` (only tests do), so nothing shipped is exposed, but it is a public type for a
  guest-facing protocol.
- Test pinning a cap: none.
- Proposed fix: keep a read offset (or a `VecDeque`) and compact once per `push`; make `push` return an error, and set
  `failed`, when `pending() + bytes.len() > HEADER_LEN + MAX_PAYLOAD`. Test: push 2 MiB of 9-byte frames, assert
  `next_frame` drains in under one second and that a push past the cap fails and repeats the error.

**Update 2026-12-20 (1e234ea): U1 is fixed.** `FrameReader` holds at most `MAX_BUFFERED` = 2 x (`HEADER_LEN` + `MAX_PAYLOAD`) bytes, refuses a push past it at exactly one byte over, and drains in linear time. Tests: `relay_hardening.rs` (`the_buffer_cap_is_refused_at_exactly_one_byte_over`, `a_partial_frame_counts_against_the_cap_after_a_drain`, `four_mebibytes_of_nine_byte_frames_drain_and_are_all_counted`) and `fuzz_frame.rs`; passed 2026-12-20 on a `git archive` copy of 39bc014.


### U2. Kernel and initramfs files are read whole, with no size limit

- Where: `crates/hvworker/src/main.rs:63` (`std::fs::read(&kernel_path)`) and `:80` (`std::fs::read(path)`).
- Controlling field: the size of the operator's `--kernel` and `--initrd` files (file-controlled, not guest).
- Cap: none at read time. `plan_core` checks `initrd_end <= ram` (RAM at most 4 GiB) but only after the bytes are in
  memory, so a 40 GB file is read first and refused after.
- Worst case: memory equal to the file; the run is refused afterwards.
- Pinned: no.
- Proposed fix: `metadata().len()` before reading, refuse above `ram` (kernel) and above the initramfs room (`ram`
  minus the kernel end), and read with `take(limit + 1)`. Test: a sparse file over the limit gives a usage error
  without allocating.
- Repro: **not run** (a sparse multi-gigabyte file was judged an unnecessary load on the host).

**Update 2026-12-20 (a5c4de0): U2 is fixed.** `--kernel` and `--initrd` are length-checked before they are read, at most the guest's RAM and never more than `MAX_LINUX_INPUT_BYTES` = 4 GiB, and the read is bounded as well; the error names the flag and no path. Tests: `hvworker/src/main.rs` `a_linux_input_over_the_cap_is_refused_by_flag_before_it_is_read` and `the_linux_input_cap_is_the_guest_ram_within_the_planners_four_gib`; passed 2026-12-20 on a `git archive` copy of 39bc014.


### U3. The per-connection caps have no aggregate cap

- Where: `hvsock_link.rs:36` and `hvsock.rs:252` (`MAX_RING` 16 MiB per direction), `relay.rs:18,24`
  (`MAX_RELAY_CONNECTIONS` 256, `MAX_CONN_BUFFER` 4 MiB per direction), `virtio/vsock.rs:93` (`MAX_OUTBOX` 1 MiB,
  `MAX_CONNECTIONS` 1,024).
- Controlling field: operator configuration, and the guest opening connections up to the connection cap.
- Worst case, by arithmetic: hvsock link 256 x 2 x 16 MiB = 8 GiB; relay 256 x 2 x 4 MiB = 2 GiB; virtio vsock
  1,024 x 1 MiB = 1 GiB. The defaults are far below this (16 connections of 64 KiB, 64 connections), so the exposure is
  a configuration that raises them. `hvworker-netswitch` has the model to copy: `TOTAL_MEMORY_CAP`.
- Pinned: the per-connection caps are, the product is not.
- Proposed fix: clamp `max_connections * 2 * ring` to one named total (for example 64 MiB) when the config is built.
  Test: a config at both maxima is refused or clamped.
- Repro: arithmetic only, not run.

**Update 2026-12-20 (1e234ea, a95df0c): U3 is fixed in part.** Aggregate caps now clamp the connection counts at construction: `RELAY_TOTAL_MEMORY_CAP` 64 MiB (Hyper-V socket relay), `HVSOCK_TOTAL_MEMORY_CAP` 64 MiB (`HvSockLink`) and `RELAY_TOTAL_BUFFER_CAP` 128 MiB (vsock relay), all the host's choice; the per-connection numbers of virtio and VMBus have no aggregate. Tests: `link_caps.rs` (`the_link_connection_cap_follows_the_total_memory_cap_at_its_exact_edges`, `the_relay_connection_cap_follows_the_buffer_total_at_its_exact_edges`) and `relay_hardening.rs::the_connection_cap_is_clamped_to_the_total_memory_cap`; passed 2026-12-20 on a `git archive` copy of 39bc014.


### U4. Counters that wrap

- Where, all `u32`, all `+= 1` with no saturation: `chipset_host.rs` `ChipsetReport` (`ioapic_accesses`
  `:500,530`, `hpet_accesses` `:509,545`, `rtc_accesses` `:561`, `refused` `:481`, `ioapic_deliveries` `:655`,
  `level_deliveries` `:657`, `hpet_fires` `:689`, `hpet_messages` `:697`, `dropped` `:649,671,700`, `eois` `:789`,
  `request_failures` `:797`); `pci_host.rs:669,677,679` (`dropped`, `delivered`, per-slot `delivered`) and
  `vm/exits.rs:132,150`; `hypercall.rs:95` (`BTreeMap<u16, u32>` values).
- Controlling field: guest access count (every IOAPIC, HPET or RTC access, every hypercall).
- Worst case: after 4,294,967,296 accesses a release build wraps to 0 silently and a debug build panics on overflow
  (`Cargo.toml` sets no `overflow-checks`). In the approved envelope (60 s) that is about 7 x 10^7 accesses a second, so
  it is not reachable today. The rest of the code uses `saturating_add` and `u64`.
- Pinned: no.
- Proposed fix: `saturating_add`, or `u64`. Test: set the counter to `u32::MAX` through a test hook, do one more
  access, assert it stays at `u32::MAX`.

**Update 2026-12-20 (a5c4de0, 5cfee29): U4 is fixed.** The `chipset_host`, PCI, hypercall and exit counters use `saturating_add`.


### U5. `WindowsDisk::from_image` copies the whole image for every disk it makes

- Where: `crates/hvworker-vm/src/vm/config.rs:235` (`image.as_ref().clone()` inside the `make` closure).
- Controlling field: image size (caller-supplied, library only; the command line uses `from_file`).
- Worst case: one full copy per `make_disk`, so N responders hold N copies.
- Pinned: no (`from_image(vec![0; 513])` is an error test only).
- Proposed fix: share the `Arc<Vec<u8>>` in a `ReadOnlyMemBackend` variant that borrows it. Test: two disks from one
  image share one allocation (`Arc::strong_count`).

### U6. VMBus GPADL table keeps raw range bytes and never evicts failed or half-built entries

- Where: `crates/hvworker-vmbus/src/host.rs:134` (`Gpadl.data` is kept after `parse_ranges`), `:650` and `:514`
  (incomplete or failed entries stay in `gpadls` and count against `MAX_GPADLS`).
- Controlling field: GPADL id (u32), `range_len` (u16), `range_count` (u16) in GPADL_HEADER.
- Cap: `MAX_GPADLS` 256 holds, **measured**: 256 GPADLs of 8,190 frame numbers were created, the 257th to 300th were
  refused, and the table held **45,613,056 bytes**; the frame numbers alone are 16.8 MB, so keeping `data` costs
  about 2.7 times what is needed. A header with `range_count` 65,535 over zeros is answered GPADL_FAILED and still
  occupies a slot, so a guest can fill the table with dead entries (a self-denial only; the table is per guest).
- Pinned: the cap is (`MAX_GPADLS` in three test files); the memory and the dead slots are not.
- Proposed fix: drop `data` once `pfns` is set; remove an entry whose parse failed and answer; optionally refuse a
  header for a relid that was not offered. Test: after a failed GPADL the table length is unchanged, and after a
  good one `data.capacity() == 0`.

**Update 2026-12-20 (a5c4de0): U6 is fixed; U5 is still open.** The GPADL table holds at most `MAX_GPADL_BYTES` = 8 MiB (the host's choice): an entry that fails to parse is answered `GPADL_FAILED` and is not kept, a half-built entry counts its declared length, and replacing a handle does not grow the table. Tests: `hvworker-vmbus/tests/gpadl_bounds.rs` (6); passed 2026-12-20 on a `git archive` copy of 39bc014. `WindowsDisk::from_image` still copies the image for every disk it makes.

**Update 2026-12-20 (e380474): half-built GPADLs are bounded by count and by age.** The a5c4de0 fix counted a half-built entry's declared length against `MAX_GPADL_BYTES` but let it wait for its bodies without limit. `Host` now holds at most `MAX_INCOMPLETE_GPADLS` = 128 GPADLs whose range bytes have not all arrived (a header over the cap is answered `GPADL_FAILED`, not kept, and counted in `GpadlStats::incomplete_refused`) and drops one that has waited more than `MAX_INCOMPLETE_GPADL_AGE` = 4096 calls of `Host::handle` for its last body (`GpadlStats::incomplete_expired`; a count of calls, not a clock, since the crate has none; the guest is told nothing, and a later body for the dropped handle is ignored like one for an unknown handle). Both are the host's choice and settable with `Host::with_gpadl_limits(GpadlLimits { max_incomplete, max_age })`; a GPADL that arrives whole is not held against the 128, a completed one never expires, and `MAX_GPADLS` (256) and `MAX_GPADL_BYTES` (8 MiB) are unchanged. Tests: `crates/hvworker-vmbus/tests/gpadl_incomplete.rs` (13, among them a seeded fuzz of 20,000 operations); passed 2026-12-20 on a `git archive` copy of 73127af. **U5 is still open.** The state of the others is as in the note above (U1, U2, U4, U6 fixed; U3 in part).


## 5. Unknown

| Item | Why unknown |
|---|---|
| `hvworker-virtio/src/vsock.rs` (1,100+ lines) | read only for its constants and `send`; the packet loops and the backlog were not traced |
| `hvworker-vm/src/pci_host.rs` | 875 lines, read for the counters and `notifies` only (sized by the device, not the guest) |
| `hvworker-vm/src/vm/exits.rs`, `msr.rs` | read for counters only; `msr.rs` `counts: vec![(0, 0); RULES.len()]` is a fixed table |
| `hvworker-netport` | `lib.rs` read for caps (inject queue, 60-byte frame pad); the switch tests were not read |
| `hvworker-virtio/src/gpu.rs` after the attach path | the 1,700-line command loop has `MAX_COMMANDS_PER_CALL` 64 and `MAX_COPY_BYTES_PER_CALL` 16 MiB; not traced past that |

## 6. `unwrap`, `expect` and indexing on guest-derived data outside tests

`unwrap()`, `expect(`, `panic!`, `unreachable!` and `assert*!` outside test code: 35 hits, none reachable by a guest
value except as noted.

| Where | What | Guest-reachable? |
|---|---|---|
| `hvworker-pci/src/bus.rs:239,243,245,249,251,273,274,276` | `.expect("decoded")`, `.expect("msix")` after `decode` returned a hit of that kind | no: the hit is built from the function's own MSI-X location |
| `hvworker-pci/src/function.rs:402` | `try_into().expect("4 bytes")` of a 4-byte slice | no |
| `hvworker-pci/src/function.rs:532` | `table.entry(n).expect("in range")` in `0..table.len()` | no |
| `hvworker-virtio/src/blk.rs:115` | `MemBackend::new` size | host |
| `hvworker-vm/src/empty_pci.rs:39,41`, `vm/offers.rs:237` | build-time invariants | host |
| `hvworker-boot/src/acpi.rs:228` | `panic!` when an AML package is over the PkgLength limit | host-chosen tables |
| `hvworker-vm/src/initrd_net.rs:186,573-608` | the assembler of the built-in probe initramfs (`expect` there is an assembler method, not `Option::expect`) | no |
| `const _: () = assert!` in `hpet.rs:53`, `interrupt.rs:84`, `chipset_host.rs:90`, `host.rs:713` | compile time | no |

Direct indexing of guest bytes was read in: `video.rs` (`m[8]`, `m[9]` after `m.len() >= 0xa` or an exact size,
`e[0..5]` after the `0x11 + 18*count` check), `hid.rs` (`raw[..total]` after the `total <= raw.len()` filter), `kvp.rs`
(every `payload[a..b]` after the fixed `PAYLOAD_SIZE` check and the key and value size ranges), `shutdown.rs:144`,
`timesync.rs:228`, `heartbeat.rs:60` (length checks first), `ring.rs:313` (`header[2..5]` of an 8-byte read), `ata.rs`
(`buf[pos*2]` with `pos < WORDS`, `tf[..][..]` fixed arrays), `disk.rs:288` (`vstor[28..28+len]`, `len <= 16`, `vstor`
is `VSTOR_PACKET_LEN` bytes), `netvsc` (`u32_at` helpers returning `Option`). I found no unchecked guest index.

32-bit notes, all low and moot for an x86_64-only workspace: `host.rs:695` `byte_offset + byte_count` (two `usize`
values from `u32`s) could wrap on a 32-bit `usize`; `video.rs:755` `a.received += data` is bounded by `expected`
(262,144).

## 7. Top five uncapped, with repro

1. **U1 `FrameReader`**: `hvworker-guestlink` frame reader, quadratic drain and no input cap. Repro (scratch copy, release):
   build 1, 2 and 4 MiB of the 9-byte frame `[5,0,0,0,0x13,0,0,0,0]`, `push` once, loop `next_frame` until `None`;
   measured 0.32 s, 3.5 s, 22.3 s.
2. **U6 GPADL table**: 256 GPADLs of 8,190 frame numbers are accepted and hold 45.6 MB (2.7 times the frame numbers),
   dead entries are never removed. Repro: `gpadl_messages(1, id, &pfns)` fed to `Host::handle` for 300 ids; 256 created,
   `heap_bytes=45613056`.
3. **U3 aggregate connection memory**: per-connection caps multiply to 8 GiB (hvsock link), 2 GiB (relay), 1 GiB (virtio
   vsock). Arithmetic only; defaults are small.
4. **U2 whole-file `fs::read` of kernel and initramfs**: refused only after the read. Not run.
5. **U4 u32 counters** in the chipset and PCI host reports and the hypercall table: wrap or debug panic at 2^32 events.
   Arithmetic only; not reachable in the 60 s envelope.

(U5 is a library-only copy and ranks sixth.)

## 8. Scratch work

All in `D:\temp\claude\s\783438191693\scratchpad\bnd` (a `git archive HEAD` of `cab3d04`), target directory
`D:\temp\claude\s\783438191693\scratchpad\bnd_target`. Three throwaway tests, none kept in the repository:
`bnd_gpadl_memory_and_cap` and `bnd_hostile_range_count` (appended to `host::tests` in `hvworker-vmbus/src/host.rs`) and
`bnd_frame_quadratic` (`hvworker-guestlink/tests/bnd_frame.rs`). The first `bnd_gpadl_memory_and_cap` run failed
because 8,191 frame numbers do not fit the u16 `range_len` (65,536); 8,190 is the real maximum, which is also a
measurement of the u16 cap. The first `bnd_frame_quadratic` run, with a 16 MiB case, was stopped by hand after about
four minutes (process id 52268, mine); the cases were reduced to 1, 2 and 4 MiB.

**Update 2026-12-20 (60b6a15):** this audit was read at `cab3d04` and its counts (89 capped, 6 uncapped, 5 unknown) are as written; none of U1 to U6 was changed by the commits since. Added since and not covered by it: the Multiboot boot mode reads its kernel and modules with a cap (`MAX_KERNEL_FILE_BYTES`, `MAX_MODULE_FILE_BYTES`, `MAX_BOOT_MODULES` = 16, `MAX_BOOT_CMDLINE`, `MAX_BOOT_MODULE_STRING`; `read_capped` stops one byte past the cap), the MMIO decoder is bounded at 15 instruction bytes, `RunReport::mmio_refusals` is keyed by a fixed set of reason names so it cannot grow with guest input, and the display channels hold at most `MAX_QUEUED_EVENTS` = 32 events per queue and deliver `MAX_EVENTS_PER_POLL` = 8 per poll. The Linux `--kernel` and `--initrd` reads of U2 were not re-read in this pass. Section 5's unread `vm/exits.rs` is now the memory arm that calls the bridge; it was not re-audited.

**Update 2026-12-20 (73127af):** one counter test was added without a code change, `crates/hvworker-vm/tests/pci_dropped.rs` (4 tests; `PciHost::dropped` saturates at `u32::MAX`; this is the U4 counter of `docs/security-review-2026-12-20.md` F8, see there). No other row of this audit was re-read: the new real-partition runs (`docs/string-mmio-real-run-2026-12-20.md`, `docs/multiboot-cli-real-run-2026-12-20.md`) exercised the 4096-element string cap (4097 requested elements stopped at 4096, `mmio_string_elements` 4096, WHP accepted the partial completion) and the `--ide-disk` path; that is a record of those runs only.
