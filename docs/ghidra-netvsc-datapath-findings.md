# Windows guest netvsc.sys: the data path, indications, keepalive and the open items (Ghidra, read-only)

Status: 2026-12-19. Second pass over `/guest/netvsc.sys`; it closes the open items at the end of
`docs/ghidra-netvsc-findings.md` (section 7). Method and safety: decompiler only (`decompile_function`, `read_memory`, and three
getter-only `run_script_inline` text searches over all 603 functions, class names `PbDp1` to `PbDp3`). `analysis_status` still
said `analyzing: true`, so the listing holds no instructions and every call-graph and xref tool is unusable (playbook section 0.3):
callers were found by searching the decompiled text for `FUN_<addr>(`, and a caller reached through a function pointer or
through the guard-dispatch thunk `0x1400387d0` (an indirect-call thunk, about 150 call sites) is invisible. Where the decompiler
lost an argument I read the instruction bytes with `read_memory` and decoded them by hand (stated per fact). Nothing was run,
renamed, retyped, commented, saved, imported or downloaded; no symbol server or PDB; no `run_analysis` this time. The names below
are mine; NDIS names of constants are from memory of the headers and unconfirmed, only the numbers were read.

Confidence: **high** = a constant, compare or store read directly; **medium** = one function's control flow; **low** = inferred.
Offsets into an RNDIS message are from the start of the message (type at 0); "body" is from byte 8.

## 1. Receive path: what the host must send (host to guest)

### 1.1 Transfer-page packet and sections

| # | Fact | Address | Evidence | Conf. | Closes |
|---|---|---|---|---|---|
| D1 | The guest's receive handler (VMBus callback, NVSP type `0x6b` only) reads the transfer-page descriptor as: header length (`offset8 * 8`) at `+2`, range count u32 at `+0x14`, ranges from `+0x18` as `{byte count u32, byte offset u32}` (count at `+0x18 + 8k`, offset at `+0x1c + 8k`). The set id (`+0x10`) and `sender_owns_set` (`+0x12`) are **not read**, and the NVSP section-index field of the host's `0x6b` is not read either | `0x140001440` | field loads in the loop; no compare with the set id anywhere in the function | high | R2 of the first note |
| D2 | For each range the guest walks the receive sections (table copied from `RECV_BUF_COMPLETE`, stride 0x10 = `{offset, sub_alloc_size, count, end_offset}`) and takes the first section whose `end_offset` is **above the range offset**; the slot is `(offset - section.offset) / sub_alloc_size` (integer division) and the guest uses its **pre-built per-slot buffer**, not the offset itself. A range whose offset is in no section is silently skipped in the normal mode; in the isolated-VM mode (flag at context `+0x1e0`, not set here) the same walk is stricter (D3) and drops the whole packet | `0x140001440`, `0x14000ece8` | the division and the per-slot pointer table at context `+0x170` (isolated mode: `+0x200`) | high | R2 |
| D3 | Isolated-mode checks (only for completeness; the host should satisfy them anyway): descriptor header must be at least 0x18 bytes with `(header - 0x18) / 8 == range count`; `range byte count <= sub_alloc_size`; `(offset - section.offset) % sub_alloc_size == 0`; every range must land in a section or the whole packet is dropped and a drop counter is bumped. hvworker's one range per section at `section * 6144` with `offset8 = 4` satisfies all of them | `0x14000ece8` | the modulo and compare chain | high | |
| D4 | The guest builds each slot's MDL with `ByteCount = range byte count`. The message in the slot must start **at the slot start** (the slot base is what the MDL maps), so the range offset must be slot aligned even though the normal mode does not check it | `0x140001440` (MDL length store from the range) | the per-slot MDL is fixed, only its length is set from the range | medium | |
| D5 | Packets other than `0x6b`: `0x86` goes to a handler, and types in `0x64 + 1 .. 0x64 + row.count` with a non-null entry in the pointer table are dispatched; everything else is logged and completed (`VmbChannelPacketComplete(.., 0, 0)`). A host NVSP message shorter than 4 bytes is dropped the same way | `0x140001440` | compares in the first lines | high | N11 |
| D6 | Every received `0x6b` is accounted in an outstanding counter (context `+0x134`) which the guest decrements when it completes the transfer packet with `{0x6c, 1}` (size = the row's message size). Outstanding above `(context +0x148) - 0x40` raises a "low resources" argument to the indicate routine `0x14001e75c`. The host should not publish more sections than it has; hvworker's ring already bounds that | `0x140001440`, `0x140005880` | interlocked add and subtract | medium | |

### 1.2 RNDIS framing the guest enforces on every received message

All received RNDIS messages (control and data) arrive through the same NVSP `0x6b` packet; the guest decides by the **RNDIS
type**, not by the NVSP channel-type field (hvworker's `channel_type` 0 or 1 is not examined). Medium: the final dispatch is an
indirect call through the guard thunk and its target was not read; the validators below are direct.

| # | Fact | Address | Conf. |
|---|---|---|---|
| F1 | Validator entry: at least 8 bytes; type must be `1` (PACKET) if the message is not a single MDL (chained); **`MessageLength` (+4) must equal the received byte count (the range byte count) exactly**. One exception: for type 7 (INDICATE) in the normal mode a length field of exactly `0x14` is also accepted whatever the received size | `0x1400044c4` | high |
| F2 | Body size handed to the type validator is `MessageLength - 8`. Types with a validator: `1` (PACKET, only a bounds skip here; the real parse is F5), `3` (HALT-shaped, body exactly 4 bytes), `7` (INDICATE, F3), `8` (KEEPALIVE, body exactly 4 bytes), `0x80000002` (INITIALIZE_C), `0x80000004` (QUERY_C), `0x80000005` (SET_C), `0x80000008` (KEEPALIVE_C, body exactly 8 bytes), `0x80000009` (the type-9 reply). **Any other type, including `0x80000006` (RESET_C), is accepted as an opaque body of the stated length** (bounds-checked skip) and then handed on | `0x14000529c`, `0x140035c9c`, `0x140035da8`, `0x140031054` | high |
| F3 | Anything received before the adapter reaches state 2 (context `+0x5ac < 2`) is dropped if it is a PACKET (type 1); the control types are still accepted | `0x1400018c0`, `0x14000c870` | medium |
| F4 | Every received message, valid or not, refreshes the keepalive timestamp (context `+0x528`) | `0x1400018c0` | high |

### 1.3 RNDIS PACKET_MSG (type 1), host to guest

Layout the guest requires (`0x14000bf60` outer, `0x1400037c8` body, `0x140004168` per record):

```
+0x00 type        = 1
+0x04 length      >= 0x2c and == the range byte count
+0x08 DataOffset  >= 0x24, from byte 8
+0x0c DataLength
+0x10 OOBOffset   == 0
+0x14 OOBLength   == 0
+0x18 NumOOB      == 0
+0x1c PPIOffset   0 (with PPILength 0), else >= 0x24 and < 0x21d, from byte 8
+0x20 PPILength   0, else PPIOffset + PPILength <= DataOffset
+0x24 VcHandle    == 0
+0x28 reserved    not examined
```

| # | Fact | Address | Evidence | Conf. |
|---|---|---|---|---|
| P1 | Data starts at `8 + DataOffset`, `DataLength` bytes. After validation the guest sets the MDL byte count to `DataLength` and advances the MDL start by `DataOffset + 8` | `0x14000bf60` | stores after the parse | high |
| P2 | OOB data is refused (the three OOB fields must be zero); `VcHandle` must be zero; the reserved word is skipped unchecked | `0x1400037c8` | three zero compares then one for the handle | high |
| P3 | Per-packet-info (PPI) is optional: `PPIOffset == 0 && PPILength == 0` passes. A record is `{size u32, type u32, offset u32, data}` with `offset == 0xc` and `size >= 0xc`; bit 31 of `type` is an "internal" flag. Known normal types carry a 4-byte datum (types 0, 1, 4, 6, 8, 9, 0x17) or an 8-byte one (`0xd`), types `0x14` and `0x16` have their own parsers, and **an unknown type is skipped by its size**. Internal type 1 needs 4 bytes (one of whose bytes holds three flag bits used to chain several messages into one packet). The sum of record sizes must account for `PPILength` exactly or the message is refused | `0x140004168`, `0x140004920`, `0x140004ac4`, `0x14000303c`, `0x140003214` | switch on the type number | high (structure), low (meaning of any type) |
| P4 | A message the guest refuses is not delivered; the status is `0xC001000F` and the range is simply consumed, then completed | `0x14000bf60` | status stores | medium |
| **P5** | **Open and important.** The body validator is called with `MessageLength - 0x2c` as its limit (checked in the instruction bytes at `0x14000c0e4`: `add ecx, -0x2c` after `ecx = MessageLength`), and it then requires `DataLength <= limit` **and `DataOffset <= limit - DataLength`** (bytes at `0x1400037c8 + 0x92`: `cmp r12d, ecx` and `sub eax, ecx; cmp eax, r9d`). Read literally, `DataOffset + DataLength <= MessageLength - 0x2c`, which no tight message can meet (a tight message has `DataOffset + DataLength = MessageLength - 8`). Either the Hyper-V host always sends at least `0x24` spare bytes after the frame, or the decompiled operand of the first compare is not the byte I take it for. I could not settle it without a disassembly or a capture. See mismatch X1 | `0x14000c0e4`, `0x1400037c8` | | low-medium |

### 1.4 INDICATE_STATUS (type 7), host to guest

Layout and handling (`0x14003025c` validator, `0x14003072c` status table, `0x140024de0` handler):

```
+0x00 type            = 7
+0x04 length          >= 0x14 (0x14 is always accepted)
+0x08 Status
+0x0c StatusBufLength 0, or <= body
+0x10 StatusBufOffset 0 if the length is 0, else >= 0xc, from byte 8
...   status buffer, then any trailing bytes (skipped)
```

| # | Fact | Address | Conf. |
|---|---|---|---|
| I1 | **Media connect** is `Status = 0x4001000b`, **media disconnect** `0x4001000c`, both with no status buffer: a 20-byte message `{7, 0x14, status, 0, 0}`. The handler stores media state 1 (connected) or 2 (disconnected) at context `+0x5a8` (the same 1 and 2 as the initial state derived from OID `0x00010114`) and logs. It does not need any other message | `0x140024de0`, `0x14003072c` | high (constants and the stores), medium (that nothing else is required to bring NDIS link up) |
| I2 | `0x40010013`: a 4-byte status buffer, a link speed in 100 bit/s units (the guest multiplies by 100). `0x40010017`: a buffer of at least 0x28 bytes holding a state at `+4` and a 64-bit speed at `+0x18`. `0x40020006`: a buffer of at least 0x9c bytes, copied into the offload configuration with its header rewritten (revision 3, size 0x9c). `0x40010018` (4 bytes, value 1 to 3), `0x40020060` (4 bytes, value 0 to 2) and `0x40020080`, `0x4001000b/c` are accepted by the validator | `0x14003072c`, `0x140024de0` | high (numbers), low (names) |
| I3 | Unknown status codes go to a generic validator (`0x1400316a8`) which was not read | | open |

## 2. Send path: what the guest puts on the ring (guest to host)

| # | Fact | Address | Evidence | Conf. |
|---|---|---|---|---|
| S1 | The send routine builds the NVSP packet `{0x6b, channel type, section index, section size}` (all u32) at the start of the payload, the size taken from the version row (0x28 for 6.1). `channel type` is 0 for data, 1 for control. Index and size are described in S3 | `0x140006150` | `{0x6b, param_4}` stored, then `{index, size}` | high |
| S2 | The packet is sent through the whole MDL chain (one range per MDL) with VmbPacketSend flags `0x11`. Bit 0 is "completion wanted"; **bit 4 (`0x10`) is only a data-out direction marker for the external-MDL sender and changes nothing on the ring** (the descriptor flags are always 1 for a type-9 packet; `docs/ghidra-vmbkmcl-findings.md` F5, F7 and its note on `0x11`) | `0x140006150`, vmbkmcl `0x140001120` | | high (bit 0), medium (bit 4: read in vmbkmcl, not here) |
| S3 | Three shapes: **(a)** message fully copied into a send section: type 6 in-band, index = section, size = copied bytes; **(b)** message copied into a bounce MDL (second pool, or when the fragment count exceeds `max_mdl_chain_length`): type 9 GPA-direct, **index `0xffffffff`, size 0**, the ranges carry the whole message; **(c) hybrid**: the leading MDLs are copied into a send section and the **remaining MDLs are sent as GPA ranges on the same packet**, index = section, size = copied bytes. The message is then the section bytes followed by the range bytes in order | `0x140006150`, `0x140006598` (the copy stops at the first MDL that does not fit the remaining section size and returns the rest of the chain) | decompiled flow | medium-high |
| S4 | **`max_mdl_chain_length` = 0 (INIT_COMPLETE `+8`)**: the guard is "fragments in the chain > limit". With a limit of 0 every send has more than 0 fragments, so **every send takes the flatten path (b)**: one pool allocation of the whole message, a copy, one MDL, a type-9 packet with `index 0xffffffff, size 0`. That is functional and slow; the send sections are never used. A non-zero limit lets short chains use (a) or (c) | `0x140006150`, `0x140011f7c` | the compare against context `+0x130` and the helper that sums the byte counts, allocates, copies and builds the MDL | high | 
| S5 | Completion of a guest send: the guest expects a VMBus type-0xb completion on the transaction id. Its payload is looked at only if it is at least the version row's message size: type `0x6c` and `status == 2` mean failure (`0xC0000001` to NDIS), anything else, **including a shorter or empty payload, means success**. A transport error also fails the send | `0x140001120`, `0x140002414` | compares | high |
| S6 | Without a free send section **and** without a free bounce buffer the send fails (`0xC0000017`-class) when a context flag at `+0x230` is set, otherwise it is sent over the plain chain with index `0xffffffff` | `0x140006150` | | medium |

### 2.1 The RNDIS PACKET_MSG the guest builds (`0x140005918`)

```
+0x00 type 1
+0x04 MessageLength = 0x2c + PPI bytes + DataLength          (padding in front is not counted)
+0x08 DataOffset = 0x24 + PPI bytes                          (from byte 8)
+0x0c DataLength = frame length
+0x10 OOBOffset 0   +0x14 OOBLength 0   +0x18 NumOOB 0
+0x1c PPIOffset = 0x24, +0x20 PPILength = PPI bytes          (both 0 when there is no PPI)
+0x24 VcHandle 0
+0x28 reserved (not written)
+0x2c PPI records, then the frame
```

| # | Fact | Conf. |
|---|---|---|
| G1 | A plain frame without any offload, VLAN or hash produces **no PPI** (`PPIOffset = PPILength = 0`, `DataOffset = 0x24`): the 0x2c-byte header followed by the frame, which is exactly what `parse_rndis_data` reads | high |
| G2 | PPI record `{size 0x10 or 0x14, type, offset 0xc, 4 or 8 bytes}`, bit 31 of the type kept as zero. Types in the order written, with the 4-byte/8-byte data size: `0` (4), `2` (4), `6` (4), `1` (4), `0xb` (4), `0xc` (4), `0xd` (8, only if a feature flag at context `+0x768 & 1`), `0x14` (8, only if `+0x768 & 2`), `8` (4, only if `+0x761`), `0x11` (8), `4` (4). From memory of the NDIS numbering only: 0 = TCP/IP checksum, 2 = TCP large send, 6 = IEEE 802.1Q (VLAN); **the rest are unnamed**. All are written only when the OS supplies the corresponding NBL information, so a host that never advertises offload or VLAN sees none | high (numbers and layout), low (names) |
| G3 | Several messages per send: only when INITIALIZE_C reported `max_packets_per_message > 1` (context `+0x4cc` boolean). The sender then chains up to `+0x4c8` NBs into one NVSP send and puts **alignment padding between messages** (the padding length is derived from the INITIALIZE_C alignment factor); the length field of each message excludes its padding. With `max_packets_per_message = 1` (`RNDIS_MAX_PACKETS_WINDOWS`) no aggregation takes place | `0x14000684c`, `0x140005918` | high (boolean gate), medium (padding formula: the alignment fields were not traced to INITIALIZE_C) |

## 3. Control items

| # | Fact | Address | Conf. | Closes |
|---|---|---|---|---|
| K1 | **Keepalive request type is 8** (confirmed in the instruction bytes: `lea r8d, [r9+8]` with `r9d = 0` before the call to the builder at `0x14002792c`). Shape: 12 bytes `{8, 0xc, request id}`. The reply the guest recognises is `0x80000008`, 16 bytes `{type, 0x10, request id, status}` (validator: body exactly 8 bytes), which is what hvworker's `keepalive_c` builds. The guest's own VMBus completion callback for the request (`0x140027350`) only clears the pending flags, so an answer is also needed at the RNDIS level to keep the idle timer from setting the hang flag | `0x140027790`, `0x14000a050`, `0x140031054`, `0x140027350` | high (type, shapes), medium (what exactly clears the pending flag on the reply) | keepalive type |
| K2 | Host-originated KEEPALIVE (type 8, body 4 bytes) is answered by the guest with `0x80000008` (`{0x80000008, 0x10, id, 0}`), as in the first note | `0x14000a050` | high | |
| K3 | **RESET request** is 12 bytes `{6, 0xc, 0}` (reserved word 0, no request id). **The reply format could not be pinned**: no validator or handler for `0x80000006` was found; the receive validator accepts it as an opaque body (F2) and the logging code lists it among the known control types. hvworker's 16-byte `{0x80000006, 0x10, status 0, addressing_reset 0}` passes the validator. Whether anything waits for it is unknown | `0x14000a050`, `0x1400018c0`, `0x14000529c` | medium (request), low (reply) | RESET reply |
| K4 | **`0xfd010100`** is queried with a 16-byte buffer only if listed, into the buffer behind general-attribute field `+0x48`, which is the power-management capabilities pointer of the NDIS general attributes; if not listed the pointer is set to NULL. A 16-byte result fits NDIS_PNP_CAPABILITIES (a flags word and three wake-up states), i.e. the OID is `OID_PNP_CAPABILITIES` (from memory). Optional; leaving it out of the supported list is correct | `0x14001ce3c` | high (use and size), medium (name) | what `0xfd010100` is |
| K5 | **A missing `0xfc01020b` does not fail the offload step**: after a successful `0xfc01020d` the routine logs and returns with both 0xdc-byte buffers still zero; a missing or failed `0xfc01020d` is logged the same way. The routine returns nothing, so it cannot fail the probe by itself. What the caller does with all-zero offload structures was not read (low) | `0x14001c8c8` | high (for the routine) | the missing offload OID |
| K6 | The OIDs `0x00010202` (value 1 with an adapter flag at context `+0x98 == 0` fails initialisation; value 0 or absent is fine), `0x00010106` (default 0), `0x01010104` (default 0) and `0xfd010100` are optional; `0x00010107`, `0x00010114`, `0x01010102` and `0x01010101` are required (confirmed again from the `NdisOpenConfigurationEx` routine) | `0x14001ce3c` | high | |

## 4. Mismatches with hvworker's responder (current `crates/hvworker-netvsc/src`)

The responder has moved since the first note: it now has a `WindowsShaped` profile with the supported list, current address,
keepalive, reset and direct-OID answers, `max_packets = 1` and the multicast SET. Only differences against this note are listed.

| # | Windows | hvworker | Result | Severity |
|---|---|---|---|---|
| X1 | P5: a tight PACKET_MSG may fail the guest's body check if the literal reading is right (`DataOffset + DataLength <= MessageLength - 0x2c`) | `rndis_packet_msg` builds `length = 0x2c + frame`, `DataOffset = 0x24` | If P5 is real, **every injected frame is refused** with `0xC001000F` and nothing reaches the guest's stack; a Linux guest does not do this check. Needs one real run or a disassembly to settle | **high if real, unknown** |
| X2 | S3(c): a send may be a section plus trailing ranges (large sends, e.g. segmentation offload, or a message larger than the send section) | `inband_data` reads the section only; `data_gpa_direct` reads the ranges only and ignores index and size | A hybrid send is parsed as a truncated message and dropped as malformed. Not reachable for ordinary frames of 1514 bytes in 6144-byte sections | low-medium |
| X3 | S4: with `max_mdl_chain_length = 0` every send is type 9, index `0xffffffff`, size 0 | the responder handles that shape | fine; the in-band section path is simply never exercised | none |
| X4 | F1: every received message must have `MessageLength == range byte count`; type-7 INDICATE may be `0x14` | `publish_section(.., message.len(), ..)` publishes the exact message length | fine | none |
| X5 | D2 and D4: the slot is `(offset - start) / sub_alloc_size`, the message sits at the slot start | one section at `section * 6144`, range offset the same | fine | none |
| X6 | K1/K2: the Windows keepalive request is type 8, 12 bytes | answered with `0x80000008` (16 bytes) | matches; the `inferred` marker in the comments can become observed | none |
| X7 | K3: RESET reply is opaque to the validator | 16 bytes `{0x80000006, 0x10, 0, 0}` | passes; effect unknown | low |
| X8 | I1: media connect and disconnect are INDICATE messages of 20 bytes | no INDICATE is ever sent | link state is only what OID `0x00010114` returned at probe time; to change it later the responder must send `{7, 0x14, 0x4001000b or 0x4001000c, 0, 0}` through a receive section | feature gap |
| X9 | K4 and K5 | `0xfd010100` and `0xfc01020b/c/d` answered in the profile only as the offload query; no `0xfd010100` | fine as long as the supported list leaves `0xfd010100` and `0xfc01020b` out | none |
| X10 | F1/D6: the guest's transfer-page packet completion counts outstanding receives | the responder tracks `in_flight` per section | fine | none |

## 5. Proposed tests (host side)

Each should be made to fail once by breaking the code it names.

1. **`rndis_packet_msg_passes_the_windows_body_checks`**: model the guest validator of section 1.3 (type, `length >= 0x2c`, `length == range length`, `DataOffset >= 0x24`, OOB and handle zero, `PPIOffset/PPILength` rules) and assert `rndis_packet_msg` passes it. Add a second, **separate** assertion for P5 (`DataOffset + DataLength <= length - 0x2c`) marked as the unresolved hypothesis, so the first real run decides whether to pad.
2. **`received_message_length_equals_range_length`**: the type-7 range byte count equals the RNDIS `MessageLength` for data and control messages (F1).
3. **`range_offset_is_slot_aligned_and_in_a_section`** (D3, D4): every published range offset minus the section start is a multiple of the sub-allocation size and below `end_offset`.
4. **`keepalive_request_is_type_8_and_reply_is_16_bytes`**: `{8, 0xc, id}` yields `{0x80000008, 0x10, id, 0}` (K1); a repeated id answers again.
5. **`indicate_media_connect_layout`** once an indication helper exists: bytes `{7, 0x14, 0x4001000b, 0, 0}` and the disconnect variant with `0x4001000c` (I1).
6. **`hybrid_send_is_section_then_ranges`**: a type-9 packet with index 0 and size N followed by one range reassembles to `section[..N] + ranges` and parses (X2); a second case with index `0xffffffff` and size 0 still parses.
7. **`inband_section_send_requires_index_and_size_inside_the_section`** (already partly covered) extended with "size 0 and index `0xffffffff` in a type-6 packet is rejected" (the guest never sends it).
8. **`send_completion_with_short_payload_means_success`** model of S5: a type-0xb completion with an empty payload and with `{0x6c, 1}` both complete; `{0x6c, 2}` fails the guest send. Used only to document what the responder may send.
9. **`unknown_ppi_type_is_skipped_by_size`** (P3): a guest-model parse of a message with one unknown 0x10-byte record and a correct `PPILength` passes; with `PPILength` off by 4 it fails.

## 6. Confirmed and open

**Confirmed (high):** the transfer-page descriptor layout the guest reads and the fields it ignores (D1, D2); the exact-length rule
(F1); the PACKET_MSG header the guest accepts and builds, including "no PPI is fine" and "OOB must be zero" (P1 to P3, G1);
INDICATE layout and the media connect and disconnect numbers and effect (I1); the keepalive request type 8 (K1); flag bit 4 of
`0x11` being a direction marker (S2); `max_mdl_chain_length = 0` forcing the flatten path (S4); the send-completion leniency
(S5); `0xfd010100` being optional and what it feeds (K4); a missing `0xfc01020b` not failing its routine (K5).

**Open:**
* **P5**: the `MessageLength - 0x2c` bound in the guest's PACKET_MSG body check (may reject tight messages). Settle by a disassembly once the analysis finishes, or by one real run (test 1).
* The RESET reply: no consumer was found (K3). The sender of RESET (MiniportReset) was not located (the call site passes the type in a register the decompiler dropped, and a byte search for `mov r8d, 6` finds 34 candidates).
* The alignment padding formula for multi-packet sends (G3) and which context fields hold the INITIALIZE_C alignment factor.
* The meanings of PPI types other than 0, 2 and 6, and of the internal type-1 record (the flag byte that chains several messages into one NBL).
* The guard-thunk targets in `0x1400018c0`: which routine finally handles each RNDIS type after the validators (data type 1 appears to reach `0x14000c870`, the receive-indicate routine, medium).
* `0x1400316a8` (generic INDICATE status validator) and the effect of all-zero offload structures after K5.
* Static analysis never finished (`analyzing: true`): a caller missed by the text search is possible.
