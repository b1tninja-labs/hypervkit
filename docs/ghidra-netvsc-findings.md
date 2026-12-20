# Windows guest netvsc.sys: what the guest side sends and requires (Ghidra, read-only)

Status: 2026-12-19. Read-only reverse engineering of the Windows guest network driver, compared with the Linux-verified
responder in `crates/hvworker-netvsc/src` (`responder.rs`, `nvsp.rs`, `rndis.rs`, `lib.rs`, `messages.rs`). Nothing was run,
renamed, retyped, commented or saved; no PDB or symbol server was used; no trace of a live Windows guest was available.
Wire facts only (numbers, offsets, orderings, timeouts); no pseudocode is reproduced.

## 0. Binary, method, process facts

| Item | Value |
|---|---|
| File | `C:\Windows\System32\drivers\netvsc.sys`, 384,352 bytes, file date 2026-12-09 (same family as `vmbus.sys` 228,744 and `RNDISMP.sys` 77,824, which were only listed) |
| Ghidra project path | `/guest/netvsc.sys`, x86-64 PE, image base `0x140000000`, 603 functions, 12 memory blocks |
| Imported with | `import_file(auto_analyze=false)`, then one `run_analysis(netvsc.sys)` |
| Analysis state | `analysis_status` still said `analyzing: true` after about 10 minutes, the listing holds no instructions (`numInstructions` 0) and `get_function_callees 140012b10` returned nothing. **Per playbook section 0.3 every call-graph and xref tool is unusable here.** All findings below come from the decompiler (read per function and by a decompile-everything text search, playbook snippet 3, 603 functions, 0 failures) and from `read_memory` of data tables. Callers were found by searching the decompiled text for `FUN_<addr>(`; a caller could be missed if it is called through a pointer |
| Names | Every function is `FUN_<addr>`; names below are mine. NDIS names of OIDs (OID_GEN_SUPPORTED_LIST and so on) are from memory of the NDIS headers and **unconfirmed**; only the numbers were read |
| Side effects | Scripts `PbNv1` to `PbNv11` were run through `run_script_inline` (getters only). `PbNv6.java` has a compile error and was left with its `_failed` file in `C:\Users\<user>\ghidra_scripts` (mine; harmless to others). The imported program and a still-running auto-analysis exist in the project; nothing else was edited |

Confidence words: **high** = a constant, a compare or a store offset read directly; **medium** = follows from one function's
control flow, a second function not read; **low** = inferred from structure or a name.

Offsets into an NVSP message are from the start of the message (type at 0). `P` below is the payload of a VMBus packet.

## 1. NVSP: versions, order, message sizes

| # | Fact | Address | Evidence (own words) | Confidence |
|---|---|---|---|---|
| N1 | The guest tries six NVSP versions in this order: `0x00060001`, `0x00060000`, `0x00050000`, `0x00040000`, `0x00030002`, `0x00000002`. It stops at the first INIT_COMPLETE it accepts | loop `0x140015b0c`, table `0x140043200` (stride 0x18, six rows) | The loop walks the table by index and calls the sender for each row until one returns success. The same six constants and the same order as the Linux note | high |
| N2 | If the isolation flag (byte at context+0x1e0) is set, only versions at or above `0x60001` are tried; at the first lower row the loop gives up with status `0xC00000BB` | `0x140015b0c` | Early exit on a compare with `0x60001` | high (flag meaning low: it is the confidential-VM switch of the driver, not seen set here) |
| N3 | Each table row also holds two numbers used later: the count of NVSP message types handled and the guest message size. Rows: `0x60001` -> (0x25, 0x28), `0x60000` -> (0x23, 0x1c), `0x50000` -> (0x23, 0x1c), `0x40000` -> (0x1f, 0x1c), `0x30002` -> (0x1c, 0x1c), `0x2` -> (9, 0x1c) | table `0x140043200`; stored at context +0x120 and +0x124 | Row copied into the context after a successful version | high (bytes), medium (meaning of the first number: it bounds the handler-table index of the host-to-guest dispatch, section 1 N11) |
| N4 | **The size of the NVSP messages the guest sends is 0x28 (40) for 6.1 and 0x1c (28) for every older version.** The first INIT is always 0x1c bytes (it is sent before a version is chosen). All later guest messages (NDIS_CONFIG, NDIS_VER, RECV_BUF, SEND_BUF, subchannel request, SEND_RNDIS_PKT, completions) use the size from the row | senders `0x1400126d0` (size constant 0x1c), `0x1400154d4`, `0x140015324`, `0x140013b78`, `0x140014290`, `0x140006150` (all pass context +0x124) | The packet-send call in each takes that field as its length | high |
| N5 | INIT message: `P+0 = 1`, `P+4 = min = version`, `P+8 = max = version`, rest zero; sent with completion requested. Both min and max equal the version tried | `0x1400126d0` | Stack structure `{1, v, v}` and a packet-send of 0x1c bytes | high |
| N6 | The guest waits for the INIT completion with a **timed wait of 120 s** (three events: completion, and two cancel or teardown events); timeout or either other event ends the probe with status `0xC0000001`. No retry besides the version loop | `0x1400126d0` (the relative timeout constant is -1,200,000,000 in 100 ns units) | `KeWaitForMultipleObjects` with that constant, results 1, 2 and `0x102` map to the failure status | high |
| N7 | INIT_COMPLETE checks in the guest: completion payload length must be at least the row's message size (**40 for 6.1**, 28 otherwise); the guest must be in its "connecting" state; **`P+0xc` must be 1** (status); then it stores `P+8` (max_mdl_chain_length) at context +0x130 and takes the **proposed** version as negotiated (it does not read `P+4`) | `0x140011da4` | Compare of the length with context +0x124, compare of status with 1, copy of `P+8`, copy of the proposed version to the negotiated slot. After the wait the caller requires negotiated == proposed | high |
| N8 | After INIT: NDIS_CONFIG (type `0x7d`) is sent only if the version is at least `0x30002`; NDIS_VER (type `0x64`) only if the version is at least 2 (always). Order: INIT, NDIS_CONFIG, NDIS_VER, RECV_BUF, SEND_BUF. Neither of the first two is sent with a completion request and neither is answered | caller `0x140012b10` | Straight-line calls in that order | high |
| N9 | NDIS_CONFIG layout: `P+0 = 0x7d`, `P+4 = MTU` (the driver's value, default **0x5ea = 1514** when unset), `P+8 = 0`, `P+0xc = capability bits` = `0x4ec`, or `0x4e8` when the isolation flag is set and a second global flag is clear (so bits 3, 5, 6, 7, 10 always, bit 2 usually), `P+0x10 = 0`. Differs from Linux (`0x2c`/`0xac`) in bits 6 and 10; the host does not answer, so nothing needs to be done | `0x1400154d4` | Constants `0x4a0`/`0x4a4` or-ed with `0x48` | high (bit meanings unconfirmed) |
| N10 | NDIS_VER layout: `P+0 = 0x64`, `P+4 = major`, `P+8 = minor`, read from two globals `0x140043f10` and `0x140043f11` that the driver sets from its own miniport registration. The registered NDIS version is **6.70** (bytes `06 46`), independent of the NVSP version (Linux sends 6.30 for NVSP 5 and above, 6.1 below). The driver treats minor 30, 40, 50, 60 and 70 alike (offload structure revision 3, size 0x9c) | sender `0x140015324`; globals set in `0x14001e354` (driver entry: the characteristics block built there carries `0x0a4606`) | Globals written right after `NdisMRegisterMiniportDriver`; version table in `0x14001c7c8` | medium (the 6.70 reading assumes the byte order of that stack structure; both the write and the read agree) |
| N11 | Host-to-guest inband NVSP messages: the dispatcher accepts type `0x6b` (transfer-page packet), `0x86` (indirection table) and anything in `0x64 .. 0x64 + row.count` whose entry in a pointer table at `0x140043000` is non-null; every other type is logged, dropped and completed. The non-null entries are for types `0x80`, `0x81`, `0x82`, `0x86` (and unrelated data after). A packet shorter than 4 bytes is dropped | `0x140001440`; table `0x140043000` (index = type - 0x64) | Dispatch on the first dword, then the table lookup | medium (the pointer table meaning is read from its use; the exact handler names were not read) |
| N12 | `max_mdl_chain_length` (INIT_COMPLETE `P+8`) is used as the limit of fragments per guest send: a send with more fragments than this limit is copied into one buffer first; otherwise it is sent as a GPA-direct list | `0x140006150` (the compare against context +0x130, the copy helper `0x140011f7c`) | Compare of the fragment count with the stored value | medium |

### Receive and send buffer registration

| # | Fact | Address | Confidence |
|---|---|---|---|
| B1 | RECV_BUF: `P+0 = 0x65`, `P+4 = GPADL handle`, `P+8 = id` which is **`0x1981`** (a u16), rest zero, completion requested. The Linux id is `0xcafe`. The 120 s wait applies | `0x140013b78`, constant `0x1981` stored beside `0x65` | high |
| B2 | RECV_BUF_COMPLETE is accepted if: length at least the row's message size; guest state "connecting"; `P+4 == 1`; `P+8` (section count) is non-zero (zero is logged); and for the first section `P+0x18 == P+0x14 * P+0x10 + P+0xc` (end_offset equals offset + count * size) and it is at most the receive buffer size (context +0x150). The section table (count * 16 bytes starting at `P+0xc`) is copied; only the first section is checked. It then sets the completion event. Any failed check leaves the table unset and the caller then fails (`0xC0000001`) | `0x14001499c`; the caller's check `0x140013b78` | high |
| B3 | The receive buffer is the guest's own GPADL; section lists, MDLs and NET_BUFFER_LISTs are allocated per section (`sub_alloc_size` bytes each) | `0x140013b78` | medium |
| B4 | SEND_BUF: `P+0 = 0x68`, `P+4 = GPADL`, `P+8 = 0` (id), completion requested. SEND_BUF_COMPLETE accepted if: length at least the row size; `P+4 == 1`; `P+8` (section size) is non-zero and not larger than the send buffer size (context +0x178); a size that is not a multiple of 8 is only logged. The guest then builds `buffer size / section size` sections | `0x140014290`, `0x140014d44` | high |
| B5 | Without a send buffer or with a non-multiple-of-8 size the driver still continues; with section size 0 the probe fails | `0x140014d44` | medium |

## 2. NVSP at run time

| # | Fact | Address | Confidence |
|---|---|---|---|
| R1 | Guest packet `0x6b`: `P+0 = 0x6b`, `P+4 = channel type` (0 data, 1 control; the same split as Linux), `P+8 = send-buffer section index` or `0xffffffff` when the message travels in the GPA-direct ranges, `P+0xc = section size` or 0. Sent in a VMBus packet with flags `0x11` (the low bit is completion-requested; the meaning of bit 4 was not read) | `0x140006150` | high (fields), low (bit 4) |
| R2 | Host-to-guest RNDIS goes by transfer-page packets (VMBus type 7). The guest takes the packet's ranges (count at packet `+0x14`, pairs of `{byte count, byte offset}` from `+0x18`), maps each offset to a section by `(offset - section start) / sub_alloc_size` and silently skips a range whose offset is outside the registered sections. **No comparison with a fixed set id was seen** (Linux compares with `0xcafe`); hvworker echoes the id it was sent, which is right under both | `0x140001440` | medium (absence of a set-id check is read from one function) |
| R3 | The guest completes each processed receive packet with a type-0xb completion carrying `{0x6c, 1}`; the completion send uses the row size | `0x140005880` | high |
| R4 | Guest-to-host messages seen in the code that Linux never sends in probe: `0x85` (subchannel request, `P+4 = 1`, `P+8 = count`) only for NVSP 5 and above when the RSS capability query reports more than one queue; `0x81` (data-path switch, `P+4 = 1 when asked to use the VF path`) only with SR-IOV; `0x88` (a batched receive-return, only in a poll-mode path). None occurs if the supported-OID list (section 3) omits the receive-scale OIDs | `0x140017d7c`, `0x140013700`, `0x14001a468` | medium |
| R5 | The guest completion routine accepts these completion types: `2`, `0x66`, `0x69`, `0x6c`, `0x84`, `0x85`, `0x87`; others are logged and dropped | `0x140001120` | high |

## 3. RNDIS control: the order Windows uses, and what it requires

The whole sequence runs inside the NDIS `MiniportInitializeEx` of this driver (`0x14001f600`, the callback table of the
driver entry `0x14001e354` points to it). Control messages are VMBus type 9 with channel type 1, like Linux.

### 3.1 Sequence (Linux in brackets where it differs)

1. NVSP connect (section 1).
2. RNDIS INITIALIZE (type 2). Request: length 0x18, `+0xc = 1` major, `+0x10 = 0` minor, `+0x14 = max transfer size` from the context (`0x14002bb44` chain; `0x14000a050` builds it). The wait is **30 s** (the global at `0x140043314` is `0x7530` ms). Result needed (section 3.3).
3. **QUERY `0x00010101` (OID_GEN_SUPPORTED_LIST)**, the first query. [Linux does not send it.] The reply is an array of u32 OIDs and is **required**: a non-zero status or a malformed reply fails initialisation. See section 3.2.
4. If `0x0001021b` is in the supported list: SET `0x0001021b` per advanced-property parameter (`0x14001d75c`). [Linux never.] Leave it out of the list.
5. A block that fills NDIS general attributes, `0x14001ce3c`. Queries, each issued only if the OID is in the host's supported list (a "host-listed" test, `0x140008f54`), in this order:
   `0x00020216` (512 byte buffer, optional text; the answer is written to configuration), `0x00010202` (4 bytes; optional; **if the value is 1 and the adapter is of one kind the driver fails**), `0x00010106` (4 bytes, optional, default 0), `0x00010107` (4 bytes, **required**), `0x00010114` (4 bytes, **required**), `0xfd010100` (16 bytes, optional, meaning unknown), `0x01010104` (4 bytes, optional), **`0x01010102` (6 bytes, required: the current address)**, `0x01010101` (6 bytes, required: the permanent address).
   [Linux asks `0x10106`, `0x1010101`, `0x20216` then the offload query, SET offload, then `0x10114`, `0x10107`, `0x10203`.]
6. Offload: QUERY `0xfc01020d` (buffer 0xdc bytes) and then QUERY `0xfc01020b` (0xdc bytes), both only if host-listed (`0x14001c8c8`). The request buffers are **zero filled: no NDIS object header in the request** [Linux sends one]. The guest **overwrites the header fields of both answers itself** from its registered NDIS version (revision 3 and size `0x9c` for 6.70, revision 2 and size 0x90 for minor 1, revision 1 and size 0x70 for minor 0) and never validates the host's header. If `0xfc01020d` is not host-listed the step logs and is skipped; a missing `0xfc01020b` after a successful `0xfc01020d` also logs only (low confidence that the probe still completes).
7. Receive-scale: QUERY `0x00010203` (0x12 bytes) only if host-listed (`0x14001cab0`). If absent the driver zeroes the structure and uses one queue.
8. After attribute registration the driver may SET `0xfc01020c` when the OS asks (the guest forwards OS offload requests only for host-listed OIDs); no unconditional SET at probe was found [Linux sets it unconditionally at probe].
9. Interface up (NDIS packet filter): SET `0x0001010e` (value from NDIS, 4 bytes) [observed by Linux with filter 0x0d]. Windows forwards it only if `0x0001010e` is host-listed; it is **not** in the driver's own list (below), so an empty host list means no filter can ever be set and no frames arrive.
10. OS-driven requests later: any OID of the form the OS asks for, forwarded to the host if host-listed, answered by the driver itself if in its own list (3.4), else failed.

All of 2 to 7 are synchronous: the driver waits for the answer with no timeout (the internal request helper `0x140026418` waits with a zero timeout, meaning infinite).

### 3.2 OID_GEN_SUPPORTED_LIST is the key difference

The query `0x00010101` is answered by the host with an array of OIDs. The completion handler (`0x14000ccf0`, into `0x140025184`) builds a
table of (OID, source) pairs: the driver's own static list of 37 OIDs gets source 1, the host's list gets source 2, an OID in both
gets source 2, and `0x10101` and `0x10204` are forced to source 1. Every later "may I ask this OID" test is
"source is 2" (`0x140008f54`). Consequences, all from the same two functions:

* an OID missing from the host's list is **never sent to the host**; for the five required OIDs of step 5 the driver fails
  initialisation (`0xC0000001`) and logs;
* an OID in the driver's own list only is answered by the driver without a host round trip (3.4).

The static list (read at `0x1400433b0`, 37 u32s): `0x10101 0x20216 0x10104 0x10105 0x10111 0x10112 0x10108 0x10109 0x1010a 0x1010b 0x1010d 0x10110 0x1010c 0x10116 0x1010f 0x10115 0x20101 0x20102 0x20103 0x20104 0x20105 0x10113 0xffa0c90a 0x10117 0x20106 0xfa010101 0x10501 0x10502 0x10503 0xfc040203 0xfc040204 0xfc040201 0xfc040202 0x1021c 0x2021d 0x10701 0x10702`. Notably absent (so they must come from the host or they do not exist): `0x10106`, `0x10107`, `0x1010e`, `0x10114`, `0x10202`, `0x1010101`..`0x1010104`, `0x10203`, `0x1021b`, all `0xfc01....` and `0xfd01....`.

### 3.3 INITIALIZE_C requirements

Read at `0x14001f600` after the INIT wait, from the 0x2c-byte copy of the reply (message offsets in brackets):

| Field | Requirement | Else |
|---|---|---|
| status (`0xc`) | 0 | init fails |
| device flags (`0x18`) | at least one of bits 0 and 2 set (`flags & 5 != 0`) | fails `0xC00000BB` |
| medium (`0x1c`) | 0 | fails `0xC00000BB` |
| max packets per message (`0x20`) | 0 becomes 1; **if above 1 a "multi-packet send" boolean is set** (context +0x4cc) | n/a |
| max transfer size (`0x24`) | stored (context +0x4dc) | n/a |
| packet alignment factor (`0x28`) | `1 << min(value, 7)` | n/a |

### 3.4 Query reply checks in the guest (completion handler `0x14000ccf0`)

* The reply type must be the request type with bit 31 set (`0x80000004` for QUERY, `0x80000005` for SET, `0x80000009` for the type 9
  request, which has the same layout as QUERY). A reply of another type is dropped with a log.
* QUERY_C: `status @0xc` **is honoured**: non-zero completes the NDIS request with that status [Linux ignores it]. `info_buflen @0x10`
  must not exceed the caller's buffer (else `0xC0010016`, buffer too short); info is read at `message + 8 + info_buf_offset @0x14`
  and a bounds helper (`0x1400267e4`) checks offset and length against the message length. Same field layout as Linux.
* SET_C: `status @0xc` honoured (non-zero completes the OS request with it).
* The reply is matched by request id (`+8`).

### 3.5 Keepalive and hang detection (new relative to the Linux note)

A timer re-armed every **10 s** (relative `-100,000,000` x 100 ns) runs `0x140027790`. When more than 20 s (`0x4e21` ms
compared with the clock) have passed since the last stamp (context +0x528), it builds an RNDIS request through the same builder
`0x14000a050` (the builder has a 12-byte type-8 form, the KEEPALIVE request; the call's type argument was not recoverable from the
decompiler, so the type is inferred) and sends it. If a keepalive is already outstanding at the next tick (context +0x531 set) the
driver sets a "hang" flag (context +0x530) instead, which the miniport's hang check reports to NDIS, and NDIS then resets the
adapter. Completion of that request (`0x140027350`) clears the flags. **A host that never answers KEEPALIVE therefore gets a reset
of the adapter after roughly 20 to 30 s of guest idleness.** Confidence medium. The driver also answers a host-originated
KEEPALIVE with `0x80000008` (`{type, 0x10, req id, status 0}`).

### 3.6 What stops or restarts the link

| Situation | Guest behaviour | Address | Confidence |
|---|---|---|---|
| No INIT_COMPLETE, no RECV_BUF_COMPLETE, no SEND_BUF_COMPLETE, no subchannel completion | after 120 s the NDIS initialise fails with `0xC0000001` | `0x1400126d0`, `0x140013b78`, `0x140014290`, `0x140017d7c` | high |
| No RNDIS INITIALIZE_C | after 30 s fails (`0xC00000A3` family, constant `-0x3fffff5d`) | `0x14001f600` | high |
| Any later RNDIS query or set unanswered | the internal helper waits forever; the initialise never returns | `0x140026418` | high |
| Required OID missing from the host's list (section 3.1 step 5) | initialise fails `0xC0000001` | `0x14001ce3c` | high |
| INIT_C status non-zero, flags without bit 0 or 2, medium non-zero | fails `0xC00000BB` or the status | `0x14001f600` | high |
| Keepalive unanswered (3.5) | adapter reset | `0x140027790` | medium |
| MiniportReset (not read) | would send RNDIS RESET (type 6, 12 bytes, builder `0x14000a050`) and expect a reply; no code for a `0x80000006` reply was found in the completion handler | `0x14000a050`, `0x14000ccf0` | low |

## 4. Required answers to reach link up (the minimum Windows needs)

1. INIT_COMPLETE: status 1 at `P+0xc`, payload at least 40 bytes for 6.1, max_mdl_chain_length at `P+8` (see mismatch M5).
2. RECV_BUF_COMPLETE: status 1, one section, `end_offset = offset + count * size`, `end <=` the receive buffer, size above 0x43 is
   not tested on this side but keep it above the largest message.
3. SEND_BUF_COMPLETE: status 1, section size non-zero and no larger than the buffer.
4. RNDIS INITIALIZE_C: status 0, flags with bit 0 or 2, medium 0.
5. QUERY `0x00010101` with a list of at least: `0x00010106`, `0x00010107`, `0x00010114`, `0x01010101`, `0x01010102`, plus `0x0001010e`
   (packet filter) and `0x01010103` (multicast list) so the OS can set a filter.
6. QUERY `0x01010102` and `0x01010101`: 6 bytes each, the MAC.
7. QUERY `0x00010114`: 0 = media connected (the driver maps non-zero to disconnected). QUERY `0x00010107`: link speed in 100 bit/s units (the driver multiplies by 100 to get bit/s). QUERY `0x00010106`: maximum frame size (1500; this drives the MTU).
8. Answer SET `0x0001010e` and `0x01010103` with status 0.
9. Answer KEEPALIVE (type 8) with `0x80000008`.
10. Leave out of the supported list: `0x00010203`, `0x0001021b`, `0xfd010100`, `0xfa010101`, `0xfc01020b/c/d` unless the offload structures are wanted (zero body means no offload).

Not found for link up: any vendor id or vendor description query (both are in the driver's own list, `0x1010c`/`0x1010d`), any capability that must be non-zero, any query of a maximum frame size other than `0x00010106`, a link-state indication message (the media state comes from the `0x00010114` query; RNDIS INDICATE handling was **not read**).

## 5. Comparison with hvworker's responder (`crates/hvworker-netvsc/src`)

| # | What Windows does | What hvworker does | Result | Severity |
|---|---|---|---|---|
| M1 | First query is `0x00010101` and needs a list; required OIDs must be in it | `query_answer` has no arm for `0x10101`: answers empty with `0xC00000BB` | Windows fails initialisation (`0xC0000001`) at the supported-list step | **blocking** |
| M2 | Requires `0x01010102` (current address, 6 bytes) | no arm: not-supported | fails (and needs M1 first) | **blocking** |
| M3 | A required OID absent from the list, or a listed OID answered with failure, makes the request fail | n/a | After M1 the list must match what `query_answer` can answer | blocking |
| M4 | SET `0x0001010e` is forwarded only if host-listed; also SET `0x01010103` | SET: status 0 for `0xfc01020c` and `0x1010e`, `0xC00000BB` otherwise | add `0x01010103` and any other listed SET | medium |
| M5 | `max_mdl_chain_length` (INIT_COMPLETE `+8`) bounds fragments per send; 0 sends every multi-fragment packet through the copy path | `INIT_COMPLETE` leaves it 0 (`responder.rs` comment: "the guest does not read it", true for Linux) | works but takes the slow path every time; whether the copy path accepts a limit of 0 was not read | medium |
| M6 | KEEPALIVE (type 8) is sent after 20 s idle; unanswered means adapter reset | `respond` returns `None` for type 8 | reset after about 20 to 30 s of idleness | **high** (the first real Windows run will hit it) |
| M7 | `max_packets_per_message > 1` turns on multi-packet sends | INIT_C answers 8 (`RNDIS_MAX_PACKETS`) | Windows may put several RNDIS PACKET messages in one send; `parse_rndis_data` returns only the first | medium (confidence low-medium that Windows aggregates at light load) |
| M8 | Honours QUERY_C / SET_C status; info longer than its buffer is rejected | statuses are used; lengths 4, 6, 0x70..0x9c | fine while the reply sizes stay within the caller's buffers (0xdc for offload, 0x12 for scale) | low |
| M9 | RNDIS request type 9 (direct OID, QUERY layout) and RESET (6) exist | `respond` ignores them | only if the OS issues direct OIDs or a reset; guest then waits | low-medium |
| M10 | Offload queries carry a zero-filled buffer (no NDIS object header); the answer's header is overwritten by the driver | reads the request header, falls back to rev 1, size 0x70 | harmless | none |
| M11 | Messages from the guest are 28 bytes for versions below 6.1 | `handle_other` accepts any length at least 12 for INIT, 4 for others | harmless | none |
| M12 | Only versions in the six-row list are offered; older Windows offers fewer and stops at the first accepted | accepts only `0x60001` | a Windows guest older than the one tested (cannot offer 6.1) would be refused six times | medium |
| M13 | Receive buffer id `0x1981` | echoes the id | fine | none |
| M14 | RECV_BUF_COMPLETE: `end_offset == offset + count * size` | `end_offset = size * count`, offset 0 | fine | none |
| M15 | SEND_BUF_COMPLETE section size 6144 | 6144 | fine | none |
| M16 | NDIS_CONFIG MTU is 1514 by default and the driver reads OID `0x10106` for the MTU | 1500 | fine | none |

The first real Windows run needs M1, M2 and M6 before anything else can be observed. M3, M5, M7 and M12 are choices for the
host to make.

## 6. Proposed tests (host side, no guest)

Each test names an observable and should be made to fail once by breaking the code (AGENTS.md).

1. `supported_list_query_returns_the_oids_the_responder_answers`: QUERY `0x10101` returns a list whose every member `query_answer` also answers (no `0xC00000BB`); the list contains the required five of section 4 and `0x1010e`, `0x1010103`.
2. `current_address_equals_permanent_address`: QUERY `0x01010102` and `0x01010101` return the same six bytes `MAC`.
3. `query_reply_never_exceeds_the_guest_buffer`: for each answered OID the `info_buflen` is at most the caller's buffer (4 for `0x10106`, `0x10107`, `0x10114`; 6 for the MACs; 0xdc for offload).
4. `keepalive_is_answered`: KEEPALIVE `{8, 0xc, req}` returns `{0x80000008, 0x10, req, 0}` and bumps a `rndis_keepalive` counter; a second one with a repeated id also answers.
5. `a_set_on_every_listed_oid_succeeds`: SET `0x01010103` (multicast list) returns status 0.
6. `init_complete_max_mdl_chain_length_is_nonzero` once a value is chosen (**the value must come from a live observation or a source; none was found here**).
7. `init_c_reports_one_packet_per_message` if M7 is fixed by setting it to 1; or a data test where two RNDIS PACKET messages share one send section and both frames reach the sink.
8. `windows_probe_replay`: a scripted guest that sends, in order, INIT (28 bytes, version 6.1), NDIS_CONFIG (40 bytes, MTU 0x5ea, caps 0x4ec), NDIS_VER (6, 70), RECV_BUF (id 0x1981), SEND_BUF (id 0), RNDIS INIT, QUERY `0x10101`, then the queries of 3.1 step 5 in that order, and ends with SET `0x1010e`; the test asserts every reply is the one of section 4 and that no reply is `0xC00000BB`. Add a case where `0x10101` omits `0x10114` and expects the scripted guest to fail (this documents the guest's rule).
9. `init_refused_versions_try_next` extended: with a min=max of `0x60000`, `0x50000` and so on, the responder answers with the expected status (decide, then test M12).
10. `recv_buf_complete_end_offset_is_offset_plus_product`: the field relation Windows checks (`end == offset + count * size`).

## 7. Confirmed, open

**Confirmed** (high): version order and table (N1, N3), message sizes (N4), INIT, RECV_BUF and SEND_BUF layouts and the completion
checks (N5, N7, B1, B2, B4), 120 s and 30 s waits (N6, 3.6), NDIS_CONFIG and NDIS_VER layouts (N8 to N10), the first query is
`0x10101` and its effect (3.2), the OID list and order of step 5, the required-versus-optional split, the INIT_C checks (3.3),
the status handling of replies (3.4), the 37-OID static list.

**Open or medium or low**:

* what the type-8 request at `0x140027790` is exactly (inferred) and whether a reset sends RNDIS RESET (type 6) and what reply it needs;
* the use of `max_mdl_chain_length` below the copy helper `0x140011f7c` (does a limit of 0 break a send?);
* whether Windows aggregates RNDIS PACKET messages when `max_packets_per_message` is above 1, and with what alignment;
* whether `0xfc01020b` missing after `0xfc01020d` fails the probe;
* the RNDIS PACKET layout of the guest-to-host direction and the per-packet-information types Windows sends (checksum, VLAN, LSO) and expects: **not read** (data path routines `0x140006598`, `0x14000ece8`, `0x14001a2a0` not decompiled);
* RNDIS INDICATE (type 7) handling: which status values Windows acts on (media connect and disconnect are the likely ones; the handler was not located);
* what `0xfd010100` (16 bytes) is, and what `0x00010202` is used for beyond the "value 1" test;
* the exact flags `0x11` of the guest's `0x6b` send, bit 4;
* the host-to-guest handler table (N11) contents beyond which indices are non-null;
* the static analysis never finished, so a caller missed by the text search is possible; re-run section 0's check (`get_function_callees`) after analysis completes before relying on "only caller" statements.
