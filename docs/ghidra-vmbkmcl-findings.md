# What the guest `vmbkmcl.sys` says about VMBus packet formats (storvsc and netvsc)

Status: 2026-12-19. Read-only analysis with the Ghidra MCP (project `hyperv`, program `/vmbkmcl.sys`) of the Windows guest
VMBus kernel-mode client library, the export driver that `storvsc.sys` and `netvsc.sys` import `Vmb*` functions from.
Question: what packet formats does the library put on the ring (transfer-page set, GPA direct, in-band, completion), how
does it accept packets from the host, and where does that differ from the packet codecs in `crates/hvworker-vmbus`
(`ring.rs`, `probe.rs`) and their users (`hvworker-vm/src/storvsc.rs`, `hvworker-netvsc/src/responder.rs`)? Closes the
"page-buffer descriptor" and "reply descriptor type and flags" open items of `docs/ghidra-storvsc-findings.md`
(sections 5, 8 M10, 11).

Words: **observed** = read from the decompilation or disassembly of the named function (constants, compares, stores);
**inferred** = follows from observed facts plus a reading of what the code is for; **memory** = a name I recall from
Windows or Linux headers and did not verify. Confidence is high / medium / low. No decompiler text is reproduced; layouts and
short evidence summaries are in my own words. Addresses are virtual addresses in the image (base `0x140000000`).

## 0. Binary, method, limits

- Binary: `C:\Windows\System32\drivers\vmbkmcl.sys`, 179,616 bytes, x64 kernel driver, file version 10.0.26100.10248,
  PE `TimeDateStamp` `0x9b36c7ff`, `SizeOfImage` `0x27000` (159,744 bytes). The project copy `/vmbkmcl.sys` had been imported
  earlier (not by me). **Same binary as the System32 file** by PE header: the timestamp (read from the file and from the
  project program's header bytes at `0x140000080`) and the image size agree. A byte-for-byte hash of the project copy cannot
  be taken through the MCP, so "same" is by those header fields, not by hash. Nothing was imported by this work.
- The `/vmbkmcl.sys` program was **opened** (`open_program`; it was not open) and one non-dry `run_analysis` was run on it, as the
  playbook correction says. `analysis_status` reported `analyzing: true` right after the call (function count 337) and
  `analyzing: false, function_count: 455` when polled again after the reading below; `get_function_callees` and
  `get_function_callers` returned real answers (callers of the common sender `0x140001200` are the three public senders,
  the synchronous-request helper `0x1400096bc` and the copy helper `0x140008794`). So analysis finished and xrefs were usable. Most facts were read before that from the decompiler
  alone; the xref results were used only to confirm the sender call graph.
- Read-only otherwise: one inline script decompiled every function (336 at that time) into a text file in the session
  scratch folder (outside the repository, not kept); the same was done for `/guest/netvsc.sys` (603 functions) to see
  which flags netvsc passes. Both scripts used getters only. No rename, retype, comment, save, symbol download or PDB.
  Edits to the Ghidra project: opening the program and `run_analysis` (function count 336 to 455 after the background
  analysis). No refusal by Ghidra or a safeguard occurred.
- Function names below are the public export names where the export table has one, otherwise Ghidra's `FUN_<addr>`; I
  assigned none. Decompiler signatures of the stack-argument functions are wrong in places (arguments past the fourth are
  read from the caller's frame); for `VmbPacketSendWithExternalMdl` and `VmbPacketSend` I read the **disassembly** to fix
  the argument order.

## 1. The ring packet descriptor (all packet kinds) - observed, high

Written by every builder, read by the receive loop `FUN_140005dd0` (`0x140005dd0`).

| Offset | Size | Field | Notes |
|---|---|---|---|
| 0 | u16 | type | 6 in-band, 7 transfer pages, 9 GPA direct, 0xb completion (the only values the guest sends or accepts) |
| 2 | u16 | offset8 | start of the payload, in 8-byte units, from the packet start (descriptor plus ranges) |
| 4 | u16 | len8 | whole packet in 8-byte units, trailer excluded: `ceil(total / 8)` |
| 6 | u16 | flags | bit 0 = completion requested; no other bit is read |
| 8 | u64 | transaction id | |
| 0x10.. | | type-specific header, ranges, payload | |
| end | u64 | trailer | the write index before the packet shifted left by 32; the packet is padded to 8 bytes first |

- Total packet size limit when the guest **sends**: `total <= 0x7fff8` (checks `total < 0x7fff9`), else
  `STATUS_INVALID_PARAMETER` (`0xC000000D`). `0x7fff8` is `0xffff * 8`, the most `len8` can hold. In `0x140010ff4`
  (in-band), `0x1400110cc` (transfer pages), `0x1400116b8` and `0x140011860` (GPA direct), and `0x140002570` and `0x140002840`
  (completion).
- Ring space: a packet needs `padded_total + 8` free bytes; when there is not enough room the guest may wait for the host to
  read (it republishes its write index, re-reads the host's read index once, then returns "buffer overflow" `0x80000005` and
  queues the packet to retry). `0x140003860`, `0x140003138`, `0x1400031a4`. Confidence medium on the retry policy, high on the
  trailer and index publication.
- The trailer is `old_write_index << 32` (`0x1400031a4`). The receive loop **does not read the trailer** of host packets
  (observed: it only checks that `len + 8` bytes are available), so a wrong trailer from the host is not detected by the
  guest. Confidence medium (absence in one function, searched by reading, not by cross-reference).

### In-band packet (type 6) - builder `0x140010ff4`

Header word at +0: `0x00020006` (type 6, offset8 2). `len8 = (payload + 0x10 + 7) / 8`. Flags = 1 if the sender asked for a
completion, else 0. Transaction id at +8 (0 when no completion is wanted, else the allocated id below). Payload at +0x10.
Limit `payload + 0x10 <= 0x7fff8`. Confidence high.

### Transfer-page-set packet (type 7) - builder `0x1400110cc`, reached from `VmbPacketSendWithTransferPageRanges` (`0x140009c60`)

| Offset | Size | Field |
|---|---|---|
| 0 | u16 | 7 |
| 2 | u16 | offset8 = `(0x18 + 8 * range_count) / 8` |
| 4 | u16 | len8 |
| 6 | u16 | flags = **1 always** |
| 8 | u64 | transaction id (0 if no completion wanted) |
| 0x10 | u16 | transfer page set id (argument of `VmbPacketAddTransferPageRanges`, `0x1400098f0`) |
| 0x12 | u16 | 0 (written as zero; Linux calls the byte `sender_owns_set`, memory) |
| 0x14 | u32 | total range count over the caller's list |
| 0x18 | 8 each | `{u32 byte_count, u32 byte_offset}` copied verbatim from the caller's range list (list element: next pointer, u32 count at +8, ranges from +0xc) |
| offset8*8 | | payload |

Confidence high for the sender. The guest-side **receive** view of a host-built type-7 packet is read by `netvsc.sys`
(section 5): count at +0x14, ranges `{u32 length, u32 offset}` from +0x18, same layout. Neither `storvsc.sys` nor `netvsc.sys`
calls `VmbPacketSendWithTransferPageRanges` (not found in either import use), so the outgoing type 7 is a library capability,
not something a guest driver of this set produces.

### GPA-direct packet (type 9) - builder `0x1400116b8` (and `0x140011860`), reached from `VmbPacketSendWithExternalMdl` (`0x140001120`) and from `VmbPacketSend` with an MDL

| Offset | Size | Field |
|---|---|---|
| 0 | u16 | 9 |
| 2 | u16 | offset8 = `(0x18 + sum over ranges of (8 + 8 * pages)) / 8` |
| 4 | u16 | len8 |
| 6 | u16 | flags = **1 always** (even when the caller asked for no completion; then the transaction id is 0) |
| 8 | u64 | transaction id |
| 0x10 | u32 | **not written** by the builder (observed: no store; the value is whatever was in the ring memory). Linux calls it reserved (memory) |
| 0x14 | u32 | range count |
| 0x18 | per range | `{u32 byte_count, u32 byte_offset_in_first_page}` followed by `pages` u64 page frame numbers |
| offset8*8 | | payload (the 64- or 48-byte `vstor_packet`, the NVSP message) |

Per range: `byte_offset = (MDL.ByteOffset + bytes_skipped) & 0xfff`; `pages = (byte_offset + byte_count + 0xfff) >> 12`;
the PFNs are consecutive entries of the MDL's PFN array starting at `(MDL.ByteOffset + skipped) >> 12`. So **one range per MDL
of the chain** that has data (an MDL whose `ByteCount` is not above the bytes still to skip is skipped; a zero-length MDL
yields no range), and the byte count is the MDL's remaining bytes. Range byte counts are never zero and offsets are always
below `0x1000`. MDL fields used: `Next` at +0, `ByteCount` at +0x28, `ByteOffset` at +0x2c, PFN array at +0x30 (the standard
layout). Evidence: `0x1400116b8` (sizing and header), `0x1400113c8` (range fill). Confidence high.

How `(offset, length)` select the data (`VmbPacketSendWithExternalMdl`, arguments read from the disassembly: packet,
inline buffer, inline length, MDL, then on the stack `offset`, `length`, `flags`; `0x140001120`):
- `offset` bytes are skipped from the start of the MDL chain; `length` is the byte limit (0 = everything that remains).
- With **flag bit 1 (0x2)** the limit applies to the **first MDL only**: exactly one range is produced and its byte count is
  `length` even if that exceeds what the MDL holds (the library trusts the caller). Without bit 1 the chain is walked and
  every MDL contributes a range until `length` is reached.
- `VmbPacketSend(packet, buffer, length, mdl, flags)` with a non-null MDL is the same thing with offset 0, length 0 and bit 1
  forced off (`0x140009ac0` calls the setter `0x1400037f0` with `flags & ~2`): **the whole MDL chain, one range per MDL**.
  `netvsc.sys` uses this (section 5).
- `VmbPacketSendWithExternalPfns` (`0x140009b70`) builds a throw-away MDL of `pages << 12` bytes over a caller PFN array
  (the array is copied to MDL+0x30, MDL flags `|= 2`, offset 0) and calls the external-MDL sender: one range, byte offset
  0 within the first page. Confidence medium (the helper is short and plain).

**The `flags` argument** (observed, `0x140001120`, `0x140001200`, `0x140001bf0`): bit 0 (0x1) a completion is expected
(a transaction id is allocated; in-band flags bit 0 is set), bit 1 (0x2) single range (above), bit 2 (0x4) copy the inline
payload into the packet's own buffer before sending (the copy must fit the packet buffer, which is the channel's maximum
packet size), bit 3 (0x8) data-in, bit 4 (0x10) data-out. Bits 3 and 4 only set a direction marker (`0x10` / `0x20` in a
packet byte); they are consulted by the **bounce-buffer path** (a bus-wide byte at object+0xb51 selects it; the receive loop
copies bounce data back into the MDL only when the "data-out" marker is clear) and **change nothing on the wire**.
`storvsc.sys` passes `0x0B` (data-in), `0x13` (data-out) and `0x03` (other): in every case bits 0 and 1 are set, so a storvsc
GPA-direct packet has **exactly one range** and expects a completion. Whether the bounce path is ever active on a normal guest
is not established (low; presumably an isolated-VM mode). Confidence high on the bit meanings 0x1/0x2/0x4, medium on 0x8/0x10.

### Completion packet (type 0xb) - guest to host, `0x140002570` and `0x140002840` (`VmbChannelPacketComplete`)

Same descriptor with header word `0x0002000b`, flags **0**, transaction id echoed from the host packet, payload at +0x10,
total `<= 0x7fff8`. The guest sends this to complete a host-initiated packet that asked for it (flags bit 0). High.

### Transaction ids the guest allocates - `0x140008f8c`, `0x140010cc4`

An id is the index of a free slot in a table (a lock-free free list); it is a small non-zero 32-bit value stored in the
64-bit field, upper half zero, never 0. A request that wants no completion carries id 0. The ids are not constants
(the Linux `-3`/`-4` convention is not used). The table has at least 0x4000 slots by default (`0x1400088a8`). High on the
allocator, medium on the size.

## 2. How the guest accepts a packet from the host - `FUN_140005dd0`, `FUN_140005a18`, `FUN_1400115c0`

Observed, high unless marked. Checks in order, for each packet between the read and write indices (at most 0x40 packets per pass):

1. Ring indices: the host's write index must be below the ring size and a **multiple of 8**; otherwise protocol fault 4.
2. `len = len8 * 8` must be `>= 0x10` and `len + 8` bytes must be available before the write index; else fault 4.
3. `offset = offset8 * 8` must be `<= len` **and `>= 0x10`**; else fault 0.
4. `type` must be 6, 7, 9 or 0xb. **Any other value** (including 10 and 8) is fault 3.
5. Types 6, 7, 9: `len - offset` (payload length, padding included) must be `<=` the channel's maximum packet size (set
   with `VmbChannelInitSetMaximumPacketSize`, rounded up to 8: `0x140004530`); otherwise fault 0. Type 9 additionally needs
   `offset >= 0x18`, a non-zero range count at +0x14 that fits in `(offset - 0x18) / 8` entries, and every range valid:
   byte count non-zero, byte offset `<= 0xfff`, pages `<= 0xfffff`, and the range (8 + 8 per page bytes) inside the
   descriptor area (`FUN_1400115c0`); else fault 1. **Type 7 has no check of its ranges** (the client parses them).
6. Type 0xb (completion): the payload must be `<=` the completion limit (object+0x5ac, equal to the maximum packet size in
   the default configuration, medium); the transaction id is **truncated to 32 bits** and looked up in the guest's
   transaction table; the transaction must exist **and be in the "waiting for completion" state**, otherwise fault 2. The
   completion's descriptor `flags` are not examined. The payload is copied into the requester's buffer; the length reported
   to the requester is `len - offset` (padding included), or **0 if that exceeds the requester's buffer** (so a reply longer
   than the buffer is silently seen as empty: `storvsc.sys` then rejects it by its own length check).
7. Types 6, 7 and 9 are **never matched to a transaction**: they are queued to the client's packet callback as host-initiated
   requests (bit 0 of their flags says the client must complete them with `VmbChannelPacketComplete`).

A fault sets an error code in the channel (`+0x578`/`0x57c` words), returns "error" from the pass and the channel leaves its
running state. The meaning of the five fault numbers above is by the condition that sets each (inferred names, no text
read). Packets that arrive while the number of outstanding incoming packets is at the configured maximum stay in the ring
with no fault (return code 5, medium).

This is the answer to the open item "type and flags of the reply descriptor": **a reply to a guest request must be a type 0xb
packet whose transaction id is the guest's id; flags do not matter. A type 6 packet is not a reply, whatever its id.**
The descriptor of a type 6/7/9 host packet that wants a completion has flags bit 0 set; the guest does not inspect the other bits.

## 3. Facts table (address, evidence, confidence, closes)

| # | Fact | Function address | Evidence in short | Confidence | Closes |
|---|---|---|---|---|---|
| F1 | Descriptor `{type u16, offset8 u16, len8 u16, flags u16, txid u64}`; payload at `offset8*8`; trailer `write_index << 32` | `0x140010ff4`, `0x140005dd0`, `0x1400031a4` | header word stores, field extracts in the receive loop | high | in-band descriptor |
| F2 | In-band type 6, offset8 2, flags = completion wanted, limit `payload + 0x10 <= 0x7fff8` | `0x140010ff4` | constant `0x20006`, compare against `0x7fff9` | high | in-band descriptor |
| F3 | Transfer-page set type 7: id u16 +0x10, byte +0x12 zero, count u32 +0x14, ranges `{len, offset}` +0x18, flags always 1 | `0x1400110cc`, `0x140009c60`, `0x1400098f0` | stores in builder; netvsc reads the same layout | high | transfer-page header |
| F4 | GPA direct type 9: count +0x14, ranges `{len, offset-in-first-page, pfn[]}` from +0x18, flags always 1, +0x10 unwritten, one range per MDL | `0x1400116b8`, `0x1400113c8`, `0x140001120` | stores and the MDL walk | high | **page-buffer descriptor (storvsc open item section 5)** |
| F5 | External-MDL flags: 1 completion, 2 single range, 4 inline copy, 8 data-in marker, 0x10 data-out marker | `0x140001120`, `0x140001200`, `0x1400037f0` | flag tests in sender and builders; bounce loop | high / medium | meaning of `0x0B/0x13/0x03` |
| F6 | storvsc GPA-direct is always one range (flag 2 always set) | `0x140001120` with storvsc's constants | flag arithmetic | high | single-range assumption of `answer_srb` |
| F7 | `VmbPacketSend` with an MDL = whole chain, offset 0, length 0, bit 1 off | `0x140009ac0` | disassembly call to `0x1400037f0` with `flags & ~2` | high | netvsc multi-range |
| F8 | Completion type 0xb, flags 0, echoed id; the guest requires type 0xb to match a transaction and ignores the flags | `0x140002570`, `0x140002840`, `0x140005dd0` | stores; receive branches | high | **reply descriptor type and flags (M10)** |
| F9 | Types 6/7/9 are never matched to a transaction | `0x140005dd0`, `0x1400016f0` | queued to the callback list, no id lookup | high | M10 corollary |
| F10 | Completion for an id that is not pending (or id 0) is a protocol fault | `0x140005dd0` | state test, fault 2 path | high | reply-without-request hazard |
| F11 | Transaction id is the table index, small, non-zero, upper 32 bits zero; lookup uses the low 32 bits only | `0x140010cc4`, `0x140005dd0` | allocator; truncation in lookup | high (allocator), medium (lookup) | transaction id (storvsc section 4) |
| F12 | Incoming limits: len >= 0x10, offset in `[0x10, len]`, types {6,7,9,0xb}, payload <= max packet size, write index 8-aligned and in range | `0x140005dd0`, `0x140005a18` | compares | high | size limits and checks |
| F13 | Incoming type 9 needs non-zero ranges, offset <= 0xfff, pages <= 0xfffff, ranges inside the descriptor | `0x1400115c0`, `0x140005a18` | compares | high | host-sent GPA direct, if ever |
| F14 | Reply payload length seen by the client includes padding; larger than the requester's buffer reads as length 0 | `0x140005dd0` | `len - offset` stored; test against buffer size | high | explains storvsc's equal-length check |
| F15 | Maximum packet size: storvsc 0x40; netvsc passes `0x8008` in one channel setup | `0x140004530` and the callers | storvsc findings; netvsc call at its channel init | high (storvsc), medium (netvsc, two init sites, one decompiles without the size argument) | size limits |

## 4. Mismatches with hvworker

Numbering continues the style of `docs/ghidra-storvsc-findings.md` section 8; "today" means the source read on 2026-12-19.

| # | hvworker today | Windows guest library | Effect | Confidence |
|---|---|---|---|---|
| V1 | `hvworker-vm/src/storvsc.rs` answers the **handshake** (`BEGIN_INITIALIZATION`, `QUERY_PROTOCOL_VERSION`, `QUERY_PROPERTIES`, `END_INITIALIZATION`) with `Reply::inband`, a **type 6** packet (code at the end of `handle`; module notes say the guest "inspects neither the descriptor type nor the flags", which is the Linux reading) | A synchronous request is completed only by a **type 0xb** packet with the pending id; a type 6 packet goes to the unsolicited-packet callback (`FUN_140005dd0`) and the requester keeps waiting. The Windows `storvsc` handshake, which uses `VmbChannelSendSynchronousRequest`, would never complete | the Windows guest hangs at the first request | high |
| V2 | `answer_srb` replies are type 0xb flags 0 | matches F8 | none | high |
| V3 | The responder replies to every recognised request, "does not depend on the completion-requested flag" | A completion for a request that carried no completion flag has id 0 (or an id that is not pending); the guest treats it as protocol fault 2 | a reply to a request without bit 0 can put the channel in an error state | high for the guest rule, medium for the practical case (every storvsc and netvsc send I read sets the flag, so it needs a guest that sends otherwise) |
| V4 | `ring.rs` `read_limited` accepts a guest packet whose data offset is below 16 | the guest never writes one, and rejects one from the host (offset below 0x10 is fault 0) | none for reading guest packets; relevant only if a test feeds the host's own packets back | high |
| V5 | `write_packet_at` rejects `data_offset8 < 2`, offset past the padded payload, total `>= ring size`, `len8` above `u16::MAX` | the same rules, the same 0x7fff8 ceiling (one flat limit `len8 <= 0xffff`), 8-byte aligned write index, trailer unchecked | consistent | high |
| V6 | `storvsc.rs` `answer_srb` requires exactly one range (`count == 1`), offset below 4096, `array_end <= data_start` | Windows storvsc: always one range (F6), `data_start == 32 + 8*pages` exactly, count at +0x14, `{len, offset}` at +0x18/+0x1c, PFNs at +0x20 | consistent for storvsc; **not** consistent as a general rule for netvsc | high |
| V7 | `answer_srb` ignores the 4 reserved bytes at +0x10 | they are unwritten by the guest, so any value may be there | fine, keep ignoring them | high |
| V8 | `hvworker-netvsc` `read_request` accepts many ranges, requires `len != 0` and `offset < 4096` | netvsc sends the whole MDL chain, one range per MDL, with those two guarantees (F4, F7) | consistent; the range count a real NDIS chain produces is bounded only by the 0x7fff8 packet ceiling | high |
| V9 | `publish_section` writes a type-7 packet with `sender_owns_set = 1`, flags 1, offset8 4 | the guest's receive loop does not check the type-7 body; netvsc reads count and `{len, offset}` only | none; `sender_owns_set` is unread by the code I saw | medium |
| V10 | Reply payloads: 48 bytes (Windows profile steps 1 to 2) and 64 bytes | payload length is reported with its padding, so the reply must have exactly the requested payload bytes (a multiple of 8, which 48 and 64 are) | consistent | high |
| V11 | A host reply larger than the channel's maximum packet size has no hvworker guard | such a type 6/7/9 packet is fault 0; a completion over the limit is fault 2 | an oversized frame would break the channel; hvworker's packets are 48 to 64 bytes for storvsc | high |

## 5. How storvsc and netvsc use these calls (read from their decompilations)

- `storvsc.sys`: no-data commands go as an in-band packet with completion wanted; commands with data call
  `VmbPacketSendWithExternalMdl` with flags `0x0B` / `0x13` / `0x03` (F5, F6). It never calls the transfer-page senders.
- `netvsc.sys`: data and control sends call `VmbPacketSend` with a message of a few words, the send length, an MDL pointer and
  flags `0x11` (completion wanted plus the data-out marker; one call site read), i.e. the **whole MDL chain**, flags 0x2 off
  (F7). Control messages use in-band `VmbPacketSend` with a null MDL. Receive indications arrive as host type-7 packets
  and are read through `VmbChannelGetPacketDescriptor`, which returns the received packet (descriptor plus ranges plus
  payload) as the library stored it; netvsc reads the range count at +0x14 and `{u32 byte count, u32 offset}` at +0x18 + 8n and
  maps the offset into its receive-buffer sections. This agrees with the host-side builder `publish_section`. `netvsc` completes
  host packets with `VmbChannelPacketComplete` (type 0xb, section 1).
- Reply sizes the receivers insist on are the clients' (see `docs/ghidra-storvsc-findings.md` section 2), not the library's.

## 6. Proposed tests

1. **`windows_handshake_replies_are_completions`**: in `hvworker-vm`, assert that the `WindowsShaped` responder answers
   `BEGIN_INITIALIZATION`, `QUERY_PROTOCOL_VERSION`, `QUERY_PROPERTIES` and `END_INITIALIZATION` with `packet_type == 0xb`
   and the request's transaction id; keep a `LinuxObserved` case that documents type 6 (V1). Expected to fail today.
2. **`completion_flags_are_ignored_by_the_model`** / a guest-library model in `hvworker-vmbus` tests: a completion with
   flags 0 and flags 1 for the same pending id both complete; a type 6 packet with that id does not (F8, F9).
3. **`reply_without_completion_flag_is_not_sent`**: a request with flags 0 (txid 0) produces no completion from a
   `WindowsShaped` responder, or is counted as `dropped_no_completion` (V3).
4. **`gpa_direct_single_range_layout`**: build a type-9 packet exactly as `0x1400116b8` does (header 0x18, one range
   `{len, offset}`, `pages` PFNs, then the 64-byte payload; `offset8 == (32 + 8*pages)/8`, flags 1, bytes +0x10..+0x13 set to a
   non-zero junk value) and assert `answer_srb` parses it (V6, V7).
5. **`gpa_direct_multi_range_for_netvsc`**: three ranges with offsets 0x200, 0, 0 and lengths that end mid page; the netvsc
   reader returns the concatenation; also a range with `len == 0` and one with `offset == 4096` are refused (F4, F13, V8).
6. **`transfer_page_packet_layout`**: assert `publish_section` bytes: type 7, id at +0x10, count at +0x14, `{len, offset}` at
   +0x18, offset8 4, flags 1, NVSP message at +0x20 (F3, V9); parameterise `sender_owns_set` as unchecked.
7. **`host_packet_limits_match_the_guest`**: a table test of the receive rules of section 2 against `Ring::try_write_packet_at`
   plus the callers: offset8 below 2, type outside `{6,7,9,0xb}`, payload above the channel maximum (0x40 for storvsc),
   a write index that is not a multiple of 8 must all be refused or flagged by hvworker's encoders (V4, V5, V11).
8. **`oversized_reply_is_refused_before_it_reaches_the_ring`**: a storvsc reply above 0x40 payload bytes is a programming
   error, not a packet (V11).
9. **Real-guest capture** (needs a Windows guest and the ring dump): confirm the unwritten bytes +0x10..+0x13 of a type-9
   packet, that storvsc's range count is 1 for every command, and the first completion the guest accepts at type 0xb with flags 0.

## 7. Confirmed, open, and what was not done

- **Confirmed (observed, high):** the descriptor and trailer; in-band, transfer-page and GPA-direct sender layouts;
  how an MDL chain turns into ranges and which flag selects one range or all; the flag word of `VmbPacketSendWithExternalMdl`
  (bits 0x1, 0x2, 0x4 high, 0x8 and 0x10 medium); `VmbPacketSend` with an MDL; the completion packet; the transaction id form;
  every receive check of section 2, including that only type 0xb completes a request and that only 6, 7, 9 and 0xb are accepted;
  the 0x7fff8 and max-packet-size limits. Closes: the page-buffer descriptor open item, the reply descriptor type and flags (M10),
  and the transaction-id assumption in `docs/ghidra-storvsc-findings.md`.
- **Open:** whether the bounce-buffer mode (object byte +0xb51) can be on in an ordinary Windows guest, and what the
  data-in/data-out markers then change; the exact size of the transaction table and how the transaction quota
  (`VmbChannelSetTransactionQuota`) bounds outstanding ids; the effect and the numeric meaning of each protocol fault code
  and what the client sees on a fault (not traced past setting the code); the maximum-packet-size value of the netvsc channels
  (one call site passes `0x8008`, the other decompiles without the argument); the type-7 `sender_owns_set` byte on **receive**;
  the incoming packet record limits (`0x14000574c`) beyond "too big means no admission"; sub-channel (`VmbChannelInitSetPrimaryChannel`)
  differences, not read.
- **Not done:** no symbol-server or PDB use, no rename, retype, comment or save, nothing run. The only project edits are
  the program being opened and one `run_analysis`.

**Update 2026-12-20 (54c243a): V4 is closed.** `crates/hvworker-vmbus/src/ring.rs` `read_limited` now refuses a guest packet whose data offset is below 16 or past the packet's length (`!(16..=len).contains(&off)`, with the comment that a Windows guest refuses an offset below 0x10 from the host and neither guest writes one); the refusal is a sticky stop that leaves guest memory untouched. The test file is `crates/hvworker-vmbus/tests/ring_header_guard.rs` (5 tests, among them `boundary_table_of_offset_and_length`, passed 2026-12-20 on a `git archive` copy of 60b6a15). The finding's text above is kept as written. Closed against crafted headers only; no real guest was read through it.
