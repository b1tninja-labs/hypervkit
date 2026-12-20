# Mutation audit, 2026-12-19

A hand-rolled mutation audit of eight crates. `cargo-mutants` is not installed and nothing was installed, so each
mutation was made by a small script that edits one line, runs the crate's tests, records the verdict and restores the
file. Nothing in `D:\code\hvworker` other than this document was touched.

## Method and commands

The base is commit `7fff5c6` (the HEAD when the scratch copy was made; the branch moved on while the audit ran, and
other agents' uncommitted work is not in the copy). A byte-for-byte compare of the scratch tree with
`git archive 7fff5c6` after the last mutation showed no difference, so every mutated file was restored.

    git archive HEAD | tar -x -C <scratch>/mut          # scratch copy, never D:\code\hvworker
    export CARGO_TARGET_DIR=<scratch>/tgt               # its own target directory
    cd <scratch>/mut && cargo test -p hvworker-<crate> --offline   # per mutation, one crate only
    diff -rq <scratch>/fresh <scratch>/mut              # fresh `git archive 7fff5c6` vs the mutated tree: empty

No ignored test and no partition was run, nothing was downloaded. The verdict is the exit status of
`cargo test -p <crate>` (unit tests in `src/`, `tests/` and doc tests of that crate only): a failing test is KILLED, a
green run is SURVIVED, a build failure is COMPILE-ERROR. Each crate got 14 to 26 mutations chosen by reading the
source for bounds, length, capacity and index checks: flip `<`/`<=` or `>`/`>=`, widen or narrow a range by one.
There are 160 distinct mutants.

## Counts

| crate | killed | survived | of which equivalent/dead | compile error |
|---|---|---|---|---|
| hvworker-vmbus | 13 | 7 | 2 | 0 |
| hvworker-hv | 15 | 4 | 2 | 0 |
| hvworker-pci | 15 | 5 | 2 | 0 |
| hvworker-chipset | 14 | 5 | 2 | 0 |
| hvworker-netswitch | 11 | 3 | 0 | 0 |
| hvworker-netpeer | 9 | 12 | 0 | 0 |
| hvworker-netvsc | 14 | 7 | 1 | 0 |
| hvworker-virtio | 16 | 10 | 0 | 1 (re-run, see note) |
| total | 107 | 53 | 9 | 1 |

"Equivalent/dead" is a judgement from reading the code, with the reason in the table; those rows need no test. The
compile error is `data.len() as u64 <= ...` becoming `... as u64 < ...` (parsed as a generic); it was re-run with
parentheses and that re-run is counted as killed. Survivors marked "low value" differ from the original only in
which drop reason or counter fires.

## The five most worrying survivors

1. `hvworker-virtio` `queue.rs:388` and `:453` (with `:391` and `:436`): a descriptor head equal to the queue size, and
   an indirect `next` equal to the entry count, are not tested as out of range, so a one-past-the-end descriptor read
   could slip in unnoticed; the chain-length caps are off-by-one untested too. Guest-controlled indices in the
   virtqueue walker.
2. `hvworker-netpeer` `lib.rs:991` (`in_pool` upper bound): the address `pool_first + pool_size` would be treated as
   inside the DHCP pool and could be offered.
3. `hvworker-netswitch` `lib.rs:451`: the pinned-source (anti-spoof) check is skipped for a frame of exactly
   `MIN_FRAME` bytes and no test notices.
4. `hvworker-vmbus` `ring.rs:327`, `:254`, `:321`, `:247`: the ring reader accepts a packet whose length field is one
   qword (shorter than the 16-byte header), the write and read paths do not test an index equal to the data size,
   and the writer's upper bound on the data offset is untested. All of it guest-written ring contents.
5. `hvworker-netvsc` `responder.rs:414`, `:404`, `:419`: a page-list range with offset 4096 (it must be below a page),
   and the exact range, page and byte caps, are untested. Also `netpeer` `lib.rs:873` (a 224.x.x.x multicast source is
   not tested as refused) is close behind.

## Table

Rows are in the order they were run. Proposed tests are sketches: names and bodies follow the existing test helpers of
each crate and the exact helper names will differ.

| crate | file:line | mutation | result | proposed test |
|---|---|---|---|---|
| vmbus | `src/ring.rs:84` | `offset >= pfns.len() -> offset > pfns.len()` | SURVIVED (equivalent) | none: `offset == len` leaves an empty second ring and `Ring::new` returns `None` for under two pages either way |
| vmbus | `src/ring.rs:84` | `offset == 0 -> offset == 99999` | SURVIVED (equivalent) | none: offset 0 leaves an empty first ring, refused by `Ring::new` anyway |
| vmbus | `src/ring.rs:117` | `>= 2 -> >= 1` | KILLED | -- |
| vmbus | `src/ring.rs:247` | `data_offset8 < 2 -> data_offset8 < 1` | KILLED | -- |
| vmbus | `src/ring.rs:247` | `* 8 > 16 -> * 8 > 24` | SURVIVED | `try_write_refuses_a_data_offset_past_the_payload_end`: write with `payload.len()=8` and `data_offset8 = 4` (32 bytes, one qword past 16+8); assert `Refused`; `data_offset8 = 3` assert `Written`. |
| vmbus | `src/ring.rs:254` | `write >= size -> write > size` | SURVIVED | `try_write_refuses_write_index_equal_to_data_size`: set header write index = `data_size()`, read index 0; assert `Refused` and no bytes written; same for read index == size (next row). |
| vmbus | `src/ring.rs:254` | `read >= size -> read > size` | SURVIVED | as above with read index == `data_size()`, write index 0: assert `Refused`. |
| vmbus | `src/ring.rs:263` | `total >= size -> total > size` | KILLED | -- |
| vmbus | `src/ring.rs:267` | `size - used <= total -> size - used < total` | KILLED | -- |
| vmbus | `src/ring.rs:321` | `write >= size -> write > size` | SURVIVED | `read_stops_when_write_index_equals_data_size`: header write == size, read == 0 and a valid 16-byte packet at 0; assert `read()` returns no packet and the read index is unchanged. |
| vmbus | `src/ring.rs:327` | `len < 16 -> len < 8` | SURVIVED | `read_stops_at_a_packet_whose_length_field_is_one_qword`: put a header with length field 1 (8 bytes), off=0 at index 0, write index 16; assert `read()` is empty and the read index did not move (a 16-byte minimum, not 8). |
| vmbus | `src/ring.rs:327` | `len > max_len -> len >= max_len` | KILLED | -- |
| vmbus | `src/ring.rs:327` | `off > len -> off >= len` | KILLED | -- |
| vmbus | `src/ring.rs:327` | `len + 8 > pending -> len + 8 >= pending` | KILLED | -- |
| vmbus | `src/host.rs:268` | `>= MAX_CHANNELS -> > MAX_CHANNELS` | KILLED | -- |
| vmbus | `src/host.rs:331` | `>= MAX_GPADLS -> > MAX_GPADLS` | KILLED | -- |
| vmbus | `src/host.rs:349` | `g.data.len() < g.range_len -> g.data.len() <= g.range_len` | KILLED | -- |
| vmbus | `src/message.rs:231` | `< OFFER_SIZE -> <= OFFER_SIZE` | KILLED | -- |
| vmbus | `src/synic.rs:25` | `<= MAX_PAYLOAD -> < MAX_PAYLOAD` | KILLED | -- |
| vmbus | `src/synic.rs:49` | `len > MAX_PAYLOAD -> len >= MAX_PAYLOAD` | KILLED | -- |
| hv | `src/ic/kvp.rs:70` | `text.len() < 2 -> text.len() < 1` | SURVIVED | `empty_value_is_not_a_valid_string`: `assert!(!is_valid_value(TYPE_STRING, &[]))`, same for `TYPE_EXPAND_STRING` and `is_valid_key(&[])`; with the mutation `text.len()-2` underflows and panics. Also `parse_set_request` with value_size 0 and type string returns `Invalid`. |
| hv | `src/ic/kvp.rs:70` | `text.len() > max -> text.len() >= max` | KILLED | -- |
| hv | `src/ic/kvp.rs:70` | `text.len() % 2 != 0 -> text.len() % 2 > 1` | KILLED | -- |
| hv | `src/ic/kvp.rs:92` | `>= 4 -> >= 2` | KILLED | -- |
| hv | `src/ic/kvp.rs:145` | `pool >= POOL_COUNT -> pool > POOL_COUNT` | KILLED | -- |
| hv | `src/ic/kvp.rs:163` | `>= POOL_COUNT -> > POOL_COUNT` | KILLED | -- |
| hv | `src/ic/kvp.rs:182` | `(4..=KEY_BYTES) -> (4..KEY_BYTES)` | KILLED | -- |
| hv | `src/ic/kvp.rs:182` | `value_size > VALUE_BYTES -> value_size >= VALUE_BYTES` | SURVIVED | `enumerate_reply_with_a_0x800_byte_string_value_is_accepted`: build a reply with value_size = 0x800 (UTF-16 string, NUL-terminated, no earlier NUL) and assert `Ok`; value_size 0x802 asserts `Invalid`. |
| hv | `src/ic/kvp.rs:237` | `(4..=KEY_BYTES) -> (2..=KEY_BYTES)` | SURVIVED (equivalent) | none: `is_valid_key` repeats the 4-byte floor on the next statement |
| hv | `src/ic/kvp.rs:237` | `value_size > VALUE_BYTES -> value_size > VALUE_BYTES + 1` | SURVIVED (equivalent) | none: `is_valid_value` rejects strings over 0x800 and dword/qword by exact size on the next statement |
| hv | `src/ic/kvp.rs:375` | `>= MAX_ITEMS_PER_POOL -> > MAX_ITEMS_PER_POOL` | KILLED | -- |
| hv | `src/ic/mod.rs:217` | `> MAX_PAYLOAD -> >= MAX_PAYLOAD` | KILLED | -- |
| hv | `src/ic/mod.rs:239` | `> MAX_PACKET -> >= MAX_PACKET` | KILLED | -- |
| hv | `src/ic/mod.rs:243` | `!= packet.len() -> > packet.len()` | KILLED | -- |
| hv | `src/ic/shutdown.rs:37` | `>= MESSAGE_BYTES -> > MESSAGE_BYTES` | KILLED | -- |
| hv | `src/synic.rs:179` | `> MESSAGE_PAYLOAD_MAX -> >= MESSAGE_PAYLOAD_MAX` | KILLED | -- |
| hv | `src/synic.rs:185` | `sint >= SINT_COUNT -> sint > SINT_COUNT` | KILLED | -- |
| hv | `src/msr.rs:37` | `n < SINT_COUNT -> n <= SINT_COUNT` | KILLED | -- |
| hv | `src/msr.rs:43` | `n < 4 -> n < 5` | KILLED | -- |
| pci | `src/bus.rs:165` | `lane < 4 -> lane < 5` | SURVIVED (equivalent) | none: `lane + size <= 4` with size >= 1 already implies `lane < 4` |
| pci | `src/bus.rs:165` | `lane + size <= 4 -> lane + size <= 5` | KILLED | -- |
| pci | `src/bus.rs:194` | `addr < r.base -> addr <= r.base` | KILLED | -- |
| pci | `src/bus.rs:194` | `end > r.base -> end >= r.base` | KILLED | -- |
| pci | `src/bus.rs:215` | `offset >= u64::from(o) -> offset > u64::from(o)` | KILLED | -- |
| pci | `src/bus.rs:215` | `offset + len <= u64::from(o) + bytes -> offset + len < u64::from(o) + bytes` | KILLED | -- |
| pci | `src/msix.rs:121` | `n < self.entries.len() -> n <= self.entries.len()` | KILLED | -- |
| pci | `src/msix.rs:175` | `o >= self.table_bytes() -> o > self.table_bytes()` | SURVIVED (equivalent) | none: `set_dword` ignores an entry index past the table, so a write at exactly `table_bytes` is dropped either way |
| pci | `src/function.rs:411` | `lane + size > 4 -> lane + size > 5` | KILLED | -- |
| pci | `src/function.rs:419` | `at >= CFG_SPACE_SIZE -> at > CFG_SPACE_SIZE` | KILLED | -- |
| pci | `src/function.rs:440` | `at >= CFG_SPACE_SIZE -> at > CFG_SPACE_SIZE` | KILLED | -- |
| pci | `src/function.rs:589` | `i > 5 -> i > 6` | KILLED | -- |
| pci | `src/function.rs:589` | `wide && i == 5 -> wide && i == 6` | KILLED | -- |
| pci | `src/function.rs:591` | `spec.size < min -> spec.size <= min` | KILLED | -- |
| pci | `src/function.rs:591` | `spec.size > max -> spec.size >= max` | KILLED | -- |
| pci | `src/function.rs:610` | `body.len() > 252 -> body.len() >= 252` | SURVIVED | `vendor_capability_of_252_bytes_is_accepted_and_253_refused`: `build()` with a 252-byte body succeeds only if it fits (use a fresh function, assert `Ok` and `cap_len` byte = 255), and with 253 returns `CapabilityListFull`. |
| pci | `src/function.rs:642` | `at + len > CFG_SPACE_SIZE -> at + len >= CFG_SPACE_SIZE` | KILLED | -- |
| pci | `src/function.rs:668` | `<= spec.size -> < spec.size` | SURVIVED | `msix_table_ending_exactly_at_the_bar_end_is_accepted`: 64-byte-entry-free layout: table_size 4 (64 bytes) at offset `bar_size - 64` in a 4 KiB BAR with the PBA in a second BAR; assert `build()` is `Ok`; offset `bar_size - 56` asserts `BadMsix`. |
| pci | `src/function.rs:671` | `c.table_size > MAX_TABLE_SIZE -> c.table_size >= MAX_TABLE_SIZE` | KILLED | -- |
| pci | `src/function.rs:679` | `u64::from(c.table_offset) < u64::from(c.pba_offset) + pba_bytes -> u64::from(c.table_offset) <= u64::from(c.pba_offset) + pba_bytes` | SURVIVED | `msix_table_directly_after_the_pba_in_one_bar_is_accepted`: same BAR, `pba_offset = 0`, `table_offset = pba_bytes` (8-aligned), assert `Ok`; `table_offset = pba_bytes - 8` asserts `BadMsix` (adjacent allowed, overlap refused). |
| chipset | `src/ioapic.rs:142` | `off < MMIO_SIZE -> off <= MMIO_SIZE` | KILLED | -- |
| chipset | `src/ioapic.rs:213` | `p >= PINS -> p > PINS` | KILLED | -- |
| chipset | `src/ioapic.rs:226` | `< PINS -> <= PINS` | SURVIVED (equivalent) | none: line bit 24 can never be set because `assert_irq` refuses pin 24; clearing it is a no-op |
| chipset | `src/ioapic.rs:264` | `+ size as u64 > 4 -> + size as u64 > 5` | KILLED | -- |
| chipset | `src/hpet.rs:157` | `cmp >= lo -> cmp > lo` | SURVIVED (equivalent) | none: with `cmp == lo` the else-if branch also yields 0 |
| chipset | `src/hpet.rs:159` | `lo - cmp > mask >> 1 -> lo - cmp >= mask >> 1` | KILLED | -- |
| chipset | `src/hpet.rs:208` | `clamp(1, MAX_TIMERS) -> clamp(0, MAX_TIMERS)` | KILLED | -- |
| chipset | `src/hpet.rs:209` | `clamp(1, MAX_PERIOD_FS) -> clamp(0, MAX_PERIOD_FS)` | KILLED | -- |
| chipset | `src/hpet.rs:225` | `off < MMIO_SIZE -> off <= MMIO_SIZE` | KILLED | -- |
| chipset | `src/hpet.rs:447` | `shift >= 32 -> shift > 32` | KILLED | -- |
| chipset | `src/hpet.rs:484` | `n >= self.timers.len() -> n > self.timers.len()` | KILLED | -- |
| chipset | `src/hpet.rs:525` | `offset >= MMIO_SIZE -> offset > MMIO_SIZE` | KILLED | -- |
| chipset | `src/rtc.rs:133` | `self.hour < 24 -> self.hour <= 24` | SURVIVED | `to_unix_rejects_hour_24`: `RtcTime{hour:24,..}.to_unix()` is `None`; hour 23 is `Some`. |
| chipset | `src/rtc.rs:134` | `self.minute < 60 -> self.minute <= 60` | SURVIVED | `to_unix_rejects_minute_60`: minute 60 gives `None`, 59 gives `Some` (second 60 is covered, minute is not). |
| chipset | `src/rtc.rs:138` | `self.day <= days_in_month -> self.day < days_in_month` | KILLED | -- |
| chipset | `src/rtc.rs:162` | `hi <= 9 && lo <= 9 -> hi <= 9 && lo <= 10` | KILLED | -- |
| chipset | `src/rtc.rs:241` | `i >= 0x0e -> i > 0x0e` | SURVIVED | `load_nvram_keeps_register_0x0e`: image with `image[0x0e] = 0xA5`, `load_nvram`, assert `nvram()[0x0e] == 0xA5` and `image[0x0d]` did not land in the clock registers. |
| chipset | `src/rtc.rs:270` | `*h < 24 -> *h <= 24` | KILLED | -- |
| chipset | `src/rtc.rs:308` | `>= 1_000_000_000 - UIP_NS -> > 1_000_000_000 - UIP_NS` | KILLED | -- |
| netswitch | `src/lib.rs:65` | `dst[5] <= 0x0F -> dst[5] < 0x0F` | KILLED | -- |
| netswitch | `src/lib.rs:250` | `< QUEUE_FRAMES -> <= QUEUE_FRAMES` | KILLED | -- |
| netswitch | `src/lib.rs:254` | `b <= QUEUE_BYTES -> b < QUEUE_BYTES` | SURVIVED | `a_frame_that_fills_the_ingress_queue_to_exactly_QUEUE_BYTES_is_accepted`: queue frames until `bytes == QUEUE_BYTES - 1000` then send a 1000-byte frame (`Ok`); the next 1-byte-over frame drops `QueueFull`. |
| netswitch | `src/lib.rs:418` | `>= PORT_PIN_MAX -> > PORT_PIN_MAX` | KILLED | -- |
| netswitch | `src/lib.rs:451` | `frame.len() >= MIN_FRAME -> frame.len() > MIN_FRAME` | SURVIVED | `a_14_byte_frame_from_a_pinned_source_on_another_port_is_dropped_pinned_source`: pin MAC M to port A, port B sends a `MIN_FRAME`-length frame with source M, assert `Err(Dropped(PinnedSource))`. |
| netswitch | `src/lib.rs:459` | `frame.len() < MIN_FRAME -> frame.len() <= MIN_FRAME` | KILLED | -- |
| netswitch | `src/lib.rs:461` | `frame.len() > MAX_FRAME -> frame.len() >= MAX_FRAME` | KILLED | -- |
| netswitch | `src/lib.rs:625` | `> self.age_ticks -> >= self.age_ticks` | KILLED | -- |
| netswitch | `src/lib.rs:644` | `< self.move_hold_ticks -> <= self.move_hold_ticks` | KILLED | -- |
| netswitch | `src/lib.rs:656` | `>= self.port_quota -> > self.port_quota` | KILLED | -- |
| netswitch | `src/lib.rs:670` | `>= MAC_TABLE_CAP -> > MAC_TABLE_CAP` | KILLED | -- |
| netswitch | `src/lib.rs:674` | `<= age -> < age` | SURVIVED | `an_entry_exactly_age_ticks_old_survives_the_full_table_sweep`: fill the table to `MAC_TABLE_CAP`, learn at `last_seen + age_ticks`, assert `aged` counter does not count that entry (and `age_ticks + 1` does). |
| netswitch | `src/lib.rs:678` | `>= MAC_TABLE_CAP -> > MAC_TABLE_CAP` | KILLED | -- |
| netswitch | `src/lib.rs:754` | `>= EGRESS_GROUP_FRAMES -> > EGRESS_GROUP_FRAMES` | KILLED | -- |
| netpeer | `src/lib.rs:552` | `d.len() < DHCP_FIXED + 4 -> d.len() <= DHCP_FIXED + 4` | SURVIVED (low value) | `dhcp_of_exactly_240_bytes_is_dhcp_malformed`: UDP/67 payload of 240 bytes (cookie, no options) asserts the counter for `Drop::DhcpMalformed` (today either threshold drops it, only the drop reason differs). |
| netpeer | `src/lib.rs:589` | `seen > MAX_DHCP_OPTIONS -> seen >= MAX_DHCP_OPTIONS` | SURVIVED | `dhcp_with_exactly_64_options_is_parsed`: 63 vendor options + message-type + END = 64 non-pad options, assert OFFER; 65 asserts `DhcpMalformed`. |
| netpeer | `src/lib.rs:589` | `i + 1 >= d.len() -> i + 1 > d.len()` | KILLED | -- |
| netpeer | `src/lib.rs:595` | `end > d.len() -> end >= d.len()` | SURVIVED | `dhcp_last_option_ending_exactly_at_the_datagram_end_is_accepted`: DISCOVER whose final option (no END byte) ends on the last byte; assert it is handled; one byte shorter asserts `DhcpMalformed`. |
| netpeer | `src/lib.rs:637` | `cfg.ip[0] >= 224 -> cfg.ip[0] > 224` | KILLED | -- |
| netpeer | `src/lib.rs:641` | `> MAX_LEASES -> >= MAX_LEASES` | KILLED | -- |
| netpeer | `src/lib.rs:645` | `last > 254 -> last >= 254` | SURVIVED | `pool_ending_at_254_is_accepted_and_255_refused`: `pool_first=250, pool_size=5` builds `Ok`; `pool_size=6` returns `ConfigError::PoolRange`. |
| netpeer | `src/lib.rs:761` | `now < self.last_now -> now <= self.last_now` | SURVIVED (low value) | `polling_with_an_unchanged_now_is_not_a_regression`: `poll(100)` twice, assert `now_regressions == 0`. |
| netpeer | `src/lib.rs:764` | `> MAX_NOW_STEP -> >= MAX_NOW_STEP` | KILLED | -- |
| netpeer | `src/lib.rs:775` | `now < l.expires -> now <= l.expires` | KILLED | -- |
| netpeer | `src/lib.rs:805` | `a.len() < ARP_LEN -> a.len() <= ARP_LEN` | KILLED | -- |
| netpeer | `src/lib.rs:844` | `b.len() < 20 -> b.len() <= 20` | SURVIVED (low value) | `ipv4_header_only_datagram_of_20_bytes_with_valid_checksum_reaches_the_protocol_check`: assert the drop reason is the protocol one, not `IpMalformed`. |
| netpeer | `src/lib.rs:848` | `ihl > b.len() -> ihl >= b.len()` | SURVIVED (low value) | `ihl_equal_to_buffer_length_is_accepted_as_a_headers_only_packet`: ihl=24 with 24 bytes, valid checksum; assert not `IpMalformed`. |
| netpeer | `src/lib.rs:852` | `total < ihl -> total <= ihl` | SURVIVED (low value) | `total_length_equal_to_ihl_is_accepted_as_an_empty_payload`: total=20=ihl; assert drop reason is `IcmpMalformed`/`UdpMalformed`, not `IpMalformed`. |
| netpeer | `src/lib.rs:852` | `total > b.len() -> total >= b.len()` | KILLED | -- |
| netpeer | `src/lib.rs:873` | `src[0] >= 224 -> src[0] > 224` | SURVIVED | `icmp_echo_from_a_224_dot_source_is_refused_bad_source`: echo request with source 224.0.0.1 and valid checksums; assert `Drop::IpBadSource` and no reply (mirrors the existing 240+ case). |
| netpeer | `src/lib.rs:943` | `> MAX_ECHO_PAYLOAD -> >= MAX_ECHO_PAYLOAD` | KILLED | -- |
| netpeer | `src/lib.rs:969` | `ulen < 8 -> ulen <= 8` | SURVIVED (low value) | `udp_length_8_is_an_empty_datagram_not_malformed`: ulen=8 to port 67 counts `DhcpMalformed`, not `UdpMalformed`. |
| netpeer | `src/lib.rs:969` | `ulen > p.len() -> ulen >= p.len()` | KILLED | -- |
| netpeer | `src/lib.rs:991` | `u16::from(ip[3]) < u16::from(d.pool_first) -> u16::from(ip[3]) <= u16::from(d.pool_first)` | SURVIVED | `a_requested_address_just_past_the_pool_is_not_offered`: pool_first=100, pool_size=4; DISCOVER with option 50 = x.x.x.104; assert the OFFER yiaddr is in 100..=103 (today x.x.x.104 is the first address outside the pool). |
| netpeer | `src/lib.rs:1113` | `>= KNOWN_GOOD_MAX -> > KNOWN_GOOD_MAX` | SURVIVED | `known_good_list_holds_at_most_KNOWN_GOOD_MAX_macs`: bind 17 distinct MACs (MAX_LEASES 16, with expiry between), assert the known-good set length never exceeds 16 and the oldest MAC was dropped. |
| netvsc | `src/responder.rs:248` | `>= RECV_RING_PAGES -> > RECV_RING_PAGES` | KILLED | -- |
| netvsc | `src/responder.rs:309` | `min <= NVSP_VERSION_6_1 -> min < NVSP_VERSION_6_1` | KILLED | -- |
| netvsc | `src/responder.rs:309` | `NVSP_VERSION_6_1 <= max -> NVSP_VERSION_6_1 < max` | KILLED | -- |
| netvsc | `src/responder.rs:404` | `count > limits.ranges -> count >= limits.ranges` | SURVIVED | `control_message_with_exactly_MAX_RANGES_ranges_is_read_and_one_more_refused`: craft a PAGEBUFFER message with 8 ranges (Ok) and 9 (`Reject::Layout`). |
| netvsc | `src/responder.rs:414` | `offset >= 4096 -> offset > 4096` | SURVIVED | `a_range_offset_of_4096_is_refused`: one range, offset 4096, len 8; assert `Reject::Layout`; offset 4095 with len 1 asserts it reads. |
| netvsc | `src/responder.rs:414` | `request.len() + len > limits.bytes -> request.len() + len >= limits.bytes` | SURVIVED | `rndis_request_of_exactly_MAX_RNDIS_REQUEST_bytes_is_read`: ranges summing to 0x2000 bytes parse; 0x2001 is `Layout`. |
| netvsc | `src/responder.rs:419` | `pages > limits.pages -> pages >= limits.pages` | SURVIVED | `a_range_of_exactly_MAX_RANGE_PAGES_pages_is_read`: offset 0, len 3*4096 reads; len 3*4096+1 (4 pages) is `Layout`. |
| netvsc | `src/responder.rs:419` | `end > nvsp_at -> end >= nvsp_at` | KILLED | -- |
| netvsc | `src/responder.rs:561` | `(12..=request.len()) -> (12..request.len())` | KILLED | -- |
| netvsc | `src/responder.rs:584` | `response.len() > RECV_SECTION_SIZE -> response.len() >= RECV_SECTION_SIZE` | SURVIVED | `a_response_of_exactly_RECV_SECTION_SIZE_bytes_is_published`: drive a query whose reply is padded to 1728 bytes (or call `publish` with a 1728-byte response); assert no `data_malformed` bump; 1729 bumps it. |
| netvsc | `src/responder.rs:714` | `section < n -> section <= n` | KILLED | -- |
| netvsc | `src/responder.rs:716` | `(RNDIS_PACKET_HEADER..=MAX_DATA_MESSAGE) -> (RNDIS_PACKET_HEADER..MAX_DATA_MESSAGE)` | SURVIVED (equivalent) | none: the next line caps `size` at `SEND_SECTION_SIZE` (6144), below `MAX_DATA_MESSAGE` (16384), so the upper bound here is dead |
| netvsc | `src/responder.rs:717` | `size <= usize -> size < usize` | SURVIVED | `a_send_section_message_of_exactly_SEND_SECTION_SIZE_bytes_is_accepted`: SEND_RNDIS_PKT with section size 6144 and a valid RNDIS packet filling it (`MAX_FRAME` 9014 exceeds a section, so use `size=6144` with `data_len` 6144-44); assert delivered, 6145 is `data_malformed`. |
| netvsc | `src/data.rs:25` | `msg.len() < RNDIS_PACKET_HEADER -> msg.len() <= RNDIS_PACKET_HEADER` | KILLED | -- |
| netvsc | `src/data.rs:36` | `msg_len > msg.len() -> msg_len >= msg.len()` | KILLED | -- |
| netvsc | `src/data.rs:42` | `start < RNDIS_PACKET_HEADER -> start <= RNDIS_PACKET_HEADER` | KILLED | -- |
| netvsc | `src/data.rs:42` | `end > msg_len -> end >= msg_len` | KILLED | -- |
| netvsc | `src/data.rs:45` | `data_len < MIN_FRAME -> data_len <= MIN_FRAME` | KILLED | -- |
| netvsc | `src/data.rs:48` | `data_len > MAX_FRAME -> data_len >= MAX_FRAME` | KILLED | -- |
| netvsc | `src/link.rs:65` | `frame.len() > MAX_INJECT_FRAME -> frame.len() >= MAX_INJECT_FRAME` | KILLED | -- |
| netvsc | `src/link.rs:73` | `>= MAX_INJECT_QUEUE -> > MAX_INJECT_QUEUE` | KILLED | -- |
| virtio | `src/queue.rs:97` | `self.size > MAX_QUEUE_SIZE -> self.size >= MAX_QUEUE_SIZE` | KILLED | -- |
| virtio | `src/queue.rs:185` | `self.readable_len() > max -> self.readable_len() >= max` | KILLED | -- |
| virtio | `src/queue.rs:374` | `> self.layout.size -> >= self.layout.size` | KILLED | -- |
| virtio | `src/queue.rs:388` | `idx >= size -> idx > size` | SURVIVED | `a_head_index_equal_to_queue_size_is_out_of_range`: queue size 8, put head 8 in the avail ring, `pop` returns `DescriptorOutOfRange(8)` (place a valid descriptor at slot 8 so the mutant would read it). |
| virtio | `src/queue.rs:391` | `>= size -> > size` | SURVIVED | `a_chain_of_exactly_queue_size_descriptors_is_ok_and_one_more_is_chain_too_long`: a linked chain of `size` descriptors pops, a cycle of `size+1` visits returns `ChainTooLong` after exactly `size` buffers. |
| virtio | `src/queue.rs:436` | `buffers.len() >= limit -> buffers.len() > limit` | SURVIVED | `an_indirect_table_of_queue_size_entries_is_ok_and_one_more_is_too_long`: indirect table with `size` entries chained pops; `size+1` entries returns `ChainTooLong`. |
| virtio | `src/queue.rs:453` | `idx >= entries -> idx > entries` | SURVIVED | `an_indirect_next_index_equal_to_entry_count_is_out_of_range`: indirect table of 4 entries, entry 3 has `next=4` with NEXT set and a decoy descriptor stored at entry 4; assert `DescriptorOutOfRange(4)`. |
| virtio | `src/blk.rs:144` | `end > self.data.len() -> end >= self.data.len()` | KILLED | -- |
| virtio | `src/blk.rs:369` | `<= u64::from(self.seg_max) -> < u64::from(self.seg_max)` | COMPILE-ERROR | `<` after `as u64` parses as a generic; re-run next row with parentheses |
| virtio | `src/blk.rs:370` | `s.1 <= self.size_max -> s.1 < self.size_max` | KILLED | -- |
| virtio | `src/blk.rs:371` | `<= MAX_REQUEST_BYTES -> < MAX_REQUEST_BYTES` | SURVIVED | `a_request_of_exactly_MAX_REQUEST_BYTES_is_served_and_one_more_is_ioerr`: two data segments summing to `MAX_REQUEST_BYTES` (each <= size_max) read OK; sum+1 gets `S_IOERR`. |
| virtio | `src/blk.rs:381` | `wlen < 1 -> wlen < 0` | KILLED | -- |
| virtio | `src/blk.rs:408` | `end > self.backend.len_sectors() -> end >= self.backend.len_sectors()` | KILLED | -- |
| virtio | `src/blk.rs:438` | `end > self.backend.len_sectors() -> end >= self.backend.len_sectors()` | KILLED | -- |
| virtio | `src/net.rs:83` | `>= MAX_BACKEND_QUEUE_FRAMES -> > MAX_BACKEND_QUEUE_FRAMES` | KILLED | -- |
| virtio | `src/net.rs:84` | `> MAX_BACKEND_QUEUE_BYTES -> >= MAX_BACKEND_QUEUE_BYTES` | SURVIVED | `backend_queue_accepts_frames_up_to_exactly_MAX_BACKEND_QUEUE_BYTES`: push frames summing to exactly 4 MiB, assert `dropped == 0`; one more byte drops. |
| virtio | `src/net.rs:314` | `< (HDR_LEN + MIN_FRAME) -> <= (HDR_LEN + MIN_FRAME)` | KILLED | -- |
| virtio | `src/net.rs:315` | `> (HDR_LEN + MAX_FRAME) -> >= (HDR_LEN + MAX_FRAME)` | KILLED | -- |
| virtio | `src/net.rs:371` | `frame.len() > MAX_FRAME -> frame.len() >= MAX_FRAME` | KILLED | -- |
| virtio | `src/net.rs:390` | `chain.writable_len() < total -> chain.writable_len() <= total` | KILLED | -- |
| virtio | `src/vsock.rs:452` | `>= MAX_CONNECTIONS -> > MAX_CONNECTIONS` | SURVIVED | `connect_fails_with_TooMany_at_exactly_MAX_CONNECTIONS`: open 1024 connections, assert the 1025th `connect` is `TooMany` and `conns.len() == 1024`. |
| virtio | `src/vsock.rs:777` | `>= MAX_CONNECTIONS -> > MAX_CONNECTIONS` | SURVIVED | `an_inbound_request_at_the_connection_cap_is_reset`: with 1024 live connections, a guest `OP_REQUEST` on a new tuple gets `OP_RST` and the table stays at 1024. |
| virtio | `src/vsock.rs:781` | `q.len() >= MAX_BACKLOG -> q.len() > MAX_BACKLOG` | KILLED | -- |
| virtio | `src/vsock.rs:823` | `> c.buf_alloc as usize -> >= c.buf_alloc as usize` | KILLED | -- |
| virtio | `src/vsock.rs:1019` | `> (HDR_LEN + MAX_PAYLOAD) -> >= (HDR_LEN + MAX_PAYLOAD)` | SURVIVED | `a_tx_chain_of_exactly_header_plus_MAX_PAYLOAD_is_processed`: send a `OP_RW` with `len = MAX_PAYLOAD` in a chain of `HDR_LEN + MAX_PAYLOAD` bytes; assert the data reaches the inbox; one byte more is dropped. |
| virtio | `src/vsock.rs:1026` | `len <= MAX_PAYLOAD -> len < MAX_PAYLOAD` | SURVIVED | same test as the row above: the header `len` field equal to `MAX_PAYLOAD` must be accepted, `MAX_PAYLOAD + 1` refused. |
| virtio | `src/blk.rs:369` | `data.len() as u64 <= u64::from(self.seg_max) -> (data.len() as u64) < u64::from(self.seg_max)` | KILLED | re-run of the row above, parenthesised |
