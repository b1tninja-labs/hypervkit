# What the Linux hv_storvsc driver says about the storage channel wire protocol

Question: the WSL2 guest binds `hv_storvsc` when `ba6163d9-04a1-4d29-b605-72e2ffb1dc7f` is offered, sends one packet
(`docs/vmbus-storage-plan.md`, "Observed") and, unanswered, fails its probe with -110 about 5 s later. What does the driver
send, what does it accept as a reply, and in what order? This note records wire facts read from the driver's code and type
information in the kernel image. It is read-only analysis: no guest was run, nothing was copied or written to disk from the
image, and nothing in the repository's code changed.

Tags, as in `docs/kvp-investigation.md`:

- **confirmed**: read directly from bytes of the image (its BTF type information, a constant, a compare, a call) or from the
  earlier probe run in `docs/vmbus-storage-plan.md`.
- **inferred**: follows from confirmed facts plus a reading of what the code is for; every name below is mine unless it is a
  BTF name, which the image carries.

## 1. Image, method and licensing posture

Image: `C:\Program Files\WSL\tools\kernel` (the Linux 6.6.87.2 kernel of the earlier notes, a bzImage whose embedded gzip
stream at file offset 17100 holds a statically linked x86-64 `vmlinux`). A script kept in the session scratchpad
(outside the repository) read the file read-only into memory, expanded the stream in memory (the same method as
`docs/kvp-investigation.md` section 1) and worked on the buffer. Two sources were used:

1. The `.BTF` section of the ELF (type information, 6,050,732 bytes). It gives struct layouts, member offsets and enum
   values by name: `struct vstor_packet`, `vmscsi_request`, `vmstorage_channel_properties`, `vmstorage_protocol_version`,
   `enum vstor_packet_operation`, `struct storvsc_device`, `struct Scsi_Host`. Confirmed.
2. Disassembly with Capstone of the `drivers/scsi/storvsc_drv.c` text (virtual addresses `0xffffffff81bfbd00` to
   `0xffffffff81bfe400`; functions are located by the immediate addresses of their log strings, because the ELF carries no symbol table; the
   image does carry one, though: its embedded kallsyms table decodes in memory and holds 186,378 symbols (figure
   given by the coordinating agent, 2026-12-19, not re-measured here), and the `.BTF` section above gives the struct layouts).
   Used for constants, compares, call order and timeouts. Confirmed unless tagged.

Licensing posture: the image is GPL-licensed software. This note records observed wire facts (sizes, offsets, operation
codes, version numbers, timeouts, which fields a receiver tests). It reproduces no code, no listing and no source text, and
no disassembly is in the repository. `CONFIG_HZ=250` (from the image's embedded configuration) converts jiffy constants to
seconds.

## 2. The first packet seen, decoded

Observed (`docs/vmbus-storage-plan.md`): `06 00 02 00 0a 00 01 00 fd ff ff ff ff ff ff ff | 07 00 00 00 01 00 00 00 ...`

| Bytes | Field | Value | Tag |
|---|---|---|---|
| 0..2 | VMBus descriptor type | 6, inband data | confirmed (the driver sends type 6, `r8d = 6`) |
| 2..4 | offset8 | 2 (payload starts at 16) | confirmed; the callback reads it at descriptor +2 |
| 4..6 | len8 | 10 (80 bytes: 16 + 64) | confirmed; the callback reads it at descriptor +4 |
| 6..8 | flags | 1, completion requested | confirmed (driver passes flags 1) |
| 8..16 | transaction id | `0xfffffffffffffffd` (-3) | confirmed |
| 16..20 | vstor_packet.operation | 7 = `VSTOR_OPERATION_BEGIN_INITIALIZATION` | confirmed (BTF enum, and the driver sets 7 first) |
| 20..24 | vstor_packet.flags | 1 | confirmed (set by `storvsc_execute_vstor_op`) |

The transaction id -3 is the id the driver hard-codes for its one synchronous "init request" slot; a second constant, -4,
is the reset request slot (confirmed: the id-to-address helper returns -3 and -4 unchanged, and the completion callback
maps -3 to the init request and -4 to the reset request). Every handshake packet therefore carries txid -3 and the host must
echo exactly that value.

## 3. `struct vstor_packet`: 64 bytes (confirmed, BTF)

| Offset | Size | Field | Notes |
|---|---|---|---|
| 0 | 4 | `operation` | enum below |
| 4 | 4 | `flags` | request side sets 1 (`REQUEST_COMPLETION_FLAG`, inferred name) on every packet it sends; the guest never tests this field on a reply |
| 8 | 4 | `status` | 0 on success; the guest tests it on replies |
| 12 | 52 | union | one of the layouts below; the packet is always sent and copied as 64 bytes |

Operation codes (BTF enum, confirmed):

| Code | Name | Sent by guest in the init handshake |
|---|---|---|
| 1 | `COMPLETE_IO` | no; this is what the guest requires in a reply |
| 2 | `REMOVE_DEVICE` | no; host-initiated, txid 0 |
| 3 | `EXECUTE_SRB` | no; one per SCSI command (section 7) |
| 4 / 5 / 6 | `RESET_LUN` / `RESET_ADAPTER` / `RESET_BUS` | no |
| 7 | `BEGIN_INITIALIZATION` | yes, first |
| 8 | `END_INITIALIZATION` | yes |
| 9 | `QUERY_PROTOCOL_VERSION` | yes |
| 10 | `QUERY_PROPERTIES` | yes |
| 11 | `ENUMERATE_BUS` | no; host-initiated, txid 0 |
| 12 | `FCHBA_DATA` | only on the Fibre Channel binding |
| 13 | `CREATE_SUB_CHANNELS` | only if the host advertises multi-channel |

Union layouts (confirmed, BTF; offsets from the start of the packet):

`version` (QUERY_PROTOCOL_VERSION), at 12:

| Offset | Size | Field |
|---|---|---|
| 12 | 2 | `major_minor` |
| 14 | 2 | `revision` (the guest sends 0) |

`storage_channel_properties` (QUERY_PROPERTIES reply), at 12, 24 bytes:

| Offset | Size | Field | Use by the driver |
|---|---|---|---|
| 12 | 4 | `reserved` | not read |
| 16 | 2 | `max_channel_cnt` | sub-channel ceiling |
| 18 | 2 | `reserved1` | not read |
| 20 | 4 | `flags` | bit 0 tested: multi-channel supported (inferred meaning; confirmed that only bit 0 is tested in the code read) |
| 24 | 4 | `max_transfer_bytes` | stored; see section 6 |
| 28 | 8 | `reserved2` | not read |

`sub_channel_count` (CREATE_SUB_CHANNELS), a u16 at 12.

`vm_srb` (`vmscsi_request`, 52 bytes, EXECUTE_SRB request and its completion), at 12:

| Offset in vm_srb | Packet offset | Size | Field |
|---|---|---|---|
| 0 | 12 | 2 | `length` (the driver writes 0x34 = 52 on the path read) |
| 2 | 14 | 1 | `srb_status` |
| 3 | 15 | 1 | `scsi_status` |
| 4 | 16 | 1 | `port_number` |
| 5 | 17 | 1 | `path_id` |
| 6 | 18 | 1 | `target_id` |
| 7 | 19 | 1 | `lun` |
| 8 | 20 | 1 | `cdb_length` |
| 9 | 21 | 1 | `sense_info_length` (the driver writes 0x14 = 20) |
| 10 | 22 | 1 | `data_in` (0 write, 1 read, set by the driver) |
| 11 | 23 | 1 | `reserved` |
| 12 | 24 | 4 | `data_transfer_length` |
| 16 | 28 | 20 | union: `cdb[16]`, or `sense_data[20]` in a completion |
| 36 | 48 | 2 | `reserve` |
| 38 | 50 | 1 | `queue_tag` |
| 39 | 51 | 1 | `queue_action` |
| 40 | 52 | 4 | `srb_flags` (0x80 write direction and 0x40 read direction, inferred from the direction switch; 0x8 and 0x1 are also set) |
| 44 | 56 | 4 | `time_out_value` (the driver writes 60) |
| 48 | 60 | 4 | `queue_sort_ey` (BTF spelling) |

`wwn_packet` (36 bytes) is the Fibre Channel layout and is not needed for the SCSI binding.

## 4. The init handshake (confirmed from the disassembly of the connect function unless tagged)

Every step is one guest packet, type 6, flags 1, 64-byte payload, txid -3, followed by a wait of 1250 jiffies = 5 s for the
completion (confirmed: constant 0x4e2, HZ 250; the observed -110 about 5 s after the unanswered first packet agrees). A wait
that times out returns -110 and the probe fails. The channel is opened first (`vmbus_open`, ring GPADL, as observed) and
the callback that fills the completion is the channel callback.

1. `BEGIN_INITIALIZATION` (7): packet zeroed except operation 7, flags 1. The send helper is asked to check the reply:
   **reply operation must be 1 and `status` must be 0**, otherwise the step returns -22 (confirmed: compare with 1 and
   with 0 after the wait).
2. `QUERY_PROTOCOL_VERSION` (9), once per candidate, in this order: `0x0602`, `0x0600`, `0x0501` (confirmed: three dwords
   in the read-only data the loop walks; the value goes in `major_minor`, `revision` 0). Here the helper does **not** check
   the reply; the caller does:
   - reply operation != 1: the handshake fails with -22 and no further candidate is tried;
   - reply operation 1 and `status` 0: this version is accepted and stored in a driver-wide variable (later code
     compares it with 0x501, 0x600 and 0x601 to choose request layouts);
   - reply operation 1 and `status` != 0: try the next candidate;
   - all three refused: the driver logs "Obsolete Hyper-V version" and fails with -22.
   Reading `0x0602` as major 6 minor 2 (`major << 8 | minor`) is inferred.
3. `QUERY_PROPERTIES` (10): zeroed packet with operation 10. Reply must be operation 1, `status` 0 (checked by the
   helper). The driver then reads, from the reply payload: `max_channel_cnt` (offset 16), `flags` (20) and
   `max_transfer_bytes` (24). It does not read `status` again, and it does not read any path id or target id from the
   reply (confirmed: no store of those fields in this function; the device's path and target bytes are never written in the
   driver text I read, so they stay at their allocation value, 0 inferred).
4. Fibre Channel binding only: `FCHBA_DATA` (12). Not sent for the SCSI class.
5. `END_INITIALIZATION` (8): zeroed packet, operation 8. Reply: operation 1, `status` 0 (helper check).
6. Multi-channel, only if `flags` bit 0 of step 3 is set and `min(max_channel_cnt, online CPUs - 1)` is greater than 0
   (confirmed shape; "online CPUs" is inferred from a global the code subtracts 1 from): `CREATE_SUB_CHANNELS` (13) with
   `sub_channel_count` at offset 12 (operation 13 and flags 1 are stored together as one 8-byte value). Wait 0x9c4 = 2500 jiffies = 10 s. The reply is accepted only as operation 1 and `status` 0; any other
   reply logs "Failed to create sub-channel: op=%d, sts=%d" and the probe still continues without sub-channels (the
   function returns 0). Offering `max_channel_cnt` 0 and `flags` 0 avoids the step.

After step 5 (or 6) `storvsc_connect_to_vsp` returns 0 and `storvsc_probe` continues to register the SCSI host and scan it
(section 6).

## 5. How the guest validates a reply (confirmed, `storvsc_on_channel_callback`)

For each packet read from the inbound ring:

- Payload length is `len8 * 8 - offset8 * 8` from the descriptor. If the transaction id is non-zero the payload must be at
  least 64 bytes; if it is 0 (unsolicited) at least 4. A shorter packet logs "Invalid pkt: id=%llu, len=%u, minlen=%u" and
  is dropped, so the handshake times out.
- The descriptor type and flags are **not** inspected. The transaction id decides what the packet is.
- Transaction id -3 (init) or -4 (reset): the driver copies exactly 64 bytes of payload into the request's packet and
  completes it. No other test happens in the callback; the tests of section 4 are made by the waiting code.
- Transaction id 0: unsolicited. Operation 1 (`COMPLETE_IO`) is rejected ("Invalid packet with ID of 0"); 2 and 11 start
  a rescan or removal; 12 carries FC world-wide names.
- Any other id is looked up in the driver's request table (index = id - 1). An id with no outstanding request logs
  "Incorrect transaction ID" and is dropped. A found request is completed through `storvsc_on_io_completion` (section 7), which
  acts only on operation 1.

## 6. Reply to the first packet, and what the later replies must carry

The first reply, to `BEGIN_INITIALIZATION`, is fully determined by the guest-side code:

| Part | Bytes (hex) | Notes |
|---|---|---|
| Descriptor | `06 00 02 00 0a 00 00 00 fd ff ff ff ff ff ff ff` | type 6, offset8 2, len8 10, flags 0, txid -3. Type and flags are not tested; type 6 and flags 0 are my choice (what the real host sends is not observed). |
| Payload, 64 bytes | `01 00 00 00 00 00 00 00 00 00 00 00` then 52 zero bytes | operation 1, flags 0 (not tested), status 0 |

The ring trailer (previous-write index) is the existing ring code's concern. Confidence: **high that this satisfies the
guest** (every tested field is listed above and nothing else is tested); **unverified against a real Hyper-V reply** (the
real host's `flags` value and descriptor flags are unknown). That is enough to move the guest to step 2.

Second reply (`QUERY_PROTOCOL_VERSION` 0x0602): same shape with operation 1, `status` 0; the guest then records 0x0602.
To make it fall back instead, reply `status` != 0 and see the 0x0600 packet.

Third reply (`QUERY_PROPERTIES`): operation 1, `status` 0, then the 24-byte properties at offset 12. A least-risk
content is `max_channel_cnt` 0 and `flags` 0 (no sub-channels) and a non-zero `max_transfer_bytes`. The driver derives the
host's limits from the value (confirmed in the probe): `max_transfer_bytes` rounded down to a multiple of 4096 gives
`sg_tablesize = bytes / 4096 + 1` and `max_sectors = bytes / 512` (BTF names `Scsi_Host.sg_tablesize` and `max_sectors`).
A value of 0 would give one segment and zero sectors, so it must not be 0. Which value Hyper-V uses is **not** recorded here.

Fixed driver choices, not read from the host (confirmed from constants stored into `Scsi_Host`): for the SCSI binding
`max_channel` 7, `max_id` 2, `max_lun` 255; for the IDE binding `max_channel` 0, `max_id` 1, `max_lun` 64. The `port_number`
the driver puts in each request is the guest's own `host_no`, not a host value.

Fourth reply (`END_INITIALIZATION`): operation 1, `status` 0.

## 7. After initialization: the request shape

This section was read less closely than sections 4 to 6.

- `EXECUTE_SRB` (3): operation 3 and flags 1 at the start of the packet; in `vm_srb` the driver writes `length` 0x34,
  `sense_info_length` 0x14, `port_number`, `path_id`, `target_id`, `lun`, `cdb_length`, `data_in`, `data_transfer_length`,
  `srb_flags`, `time_out_value` 60, and the CDB at packet offset 28. A command with no data goes as an ordinary type-6
  packet of 64 bytes with a request id from the driver's table (a small integer, not an address). A command with data
  goes through the multipage-buffer (GPA direct) send helper; the descriptor layout of that packet type is **not**
  decoded here.
- Completion: a packet whose transaction id is the request's id, payload at least 64 bytes, **operation 1**. The driver
  reads from `vm_srb`: `srb_status` (packet offset 14), `scsi_status` (15), `sense_info_length` (21), `data_transfer_length`
  (24) and `sense_data` (28, up to 20 bytes). An operation other than 1 is ignored and the request later times out.
  `srb_status` success is 1 (inferred from a branch that stores 1 on some INQUIRY completions; the SRB_STATUS table
  itself was not read). A short completion (`data_transfer_length` smaller than requested) is how the driver computes
  the residual (inferred).

## 8. Unconfirmed list

1. The exact `flags` and descriptor flags a real Hyper-V reply carries; the guest ignores both, but the real host's
   choice is not recorded.
2. Which `max_transfer_bytes`, `max_channel_cnt` and `flags` the real host reports for a SCSI controller.
3. Whether path id and target id are always 0 (the driver never loads them from a reply; the allocation's zeroing was not
   checked).
4. The SRB status table beyond success, the `srb_flags` bit meanings (names inferred), and the pre-0x600 request layout
   (the version-gated branch of the request builder was not decoded).
5. The GPA-direct send packet layout for commands with data, and the transfer-page and range structures it carries.
6. How the host enumerates LUNs (the guest scans targets 0..1 and LUNs up to 255 with INQUIRY / REPORT LUNS; which of
   those the host answers is a SCSI-layer question, not a wire one).
7. The sub-channel offer sequence after `CREATE_SUB_CHANNELS` (offers are VMBus channel messages, not storage packets).
8. The reset request path (txid -4), `RESET_*` operations and the unsolicited `ENUMERATE_BUS`/`REMOVE_DEVICE` handling.
9. Behaviour of the Fibre Channel class `FCHBA_DATA` exchange.
10. That any of this matches what Windows guests send: the sources here are the Linux driver only.

## 9. Biggest remaining gaps

The handshake sequence and the validity tests are settled by the guest's own code; the gaps are in what a real host
actually sends (limits, flags) and in the data path (GPA-direct packets and completion statuses), which a first
`EXECUTE_SRB` run would expose directly because the guest prints the packets it sends. No responder was written for this
note.

## 10. The first EXECUTE_SRB and the SCSI scan: what a host must answer (2026-12-19)

Question: after the handshake of section 4 the guest sends one type-9 packet (txid 0xc1, length 13, data offset 5, an
INQUIRY of 36 bytes for path 0 target 0 lun 0, `docs/vmbus-storage-plan.md` "Stage 1 result") and then nothing is visible.
What does that packet consist of, what does the guest accept as the completion, how does it map the status, and what
must the host return so that the scan finishes? Same method and posture as section 1, plus one source not used before:

- **The embedded symbol table (`kallsyms`)**, decoded in memory (186,378 symbols; the same source as
  `docs/netvsc-from-kernel-image.md`), named the functions below. Section 1 said the image has no symbol table in the ELF;
  that is true of the ELF, not of the image. No symbol list is kept in the repository.
- BTF (`struct vmbus_packet_mpb_array`, `hv_mpb_array`, `storvsc_cmd_request`, `Scsi_Host`, `scsi_device`,
  `scsi_target`, `enum vmbus_packet_type`) and Capstone disassembly, as before. Nothing was written to disk but the
  scratchpad, no listing is reproduced, nothing was run.

| Function (this image) | Address | Used for |
|---|---|---|
| `storvsc_queuecommand` (send path inlined) | `0xffffffff81bfdb40` | builds the vstor packet and the GPA range |
| `vmbus_sendpacket_mpb_desc`, `vmbus_sendpacket` | `0xffffffff81d6f020`, `0xffffffff81d6f660` | the two send helpers (type 9, type 6) |
| `storvsc_on_channel_callback` (completion inlined) | `0xffffffff81bfc9b0` | validates a reply, handles the SRB status |
| `storvsc_eh_timed_out` | `0xffffffff81bfbd30` | command timeout hook |
| `scsi_probe_lun.constprop.0`, `scsi_probe_and_add_lun` | `0xffffffff81bb4720`, `0xffffffff81bb52a0` | INQUIRY and what is done with the answer |
| `__scsi_scan_target`, `scsi_scan_host_selected` | `0xffffffff81bb6080`, `0xffffffff81bb68a0` | scan order, REPORT LUNS, sequential LUN scan |
| `sd_probe`, `sd_revalidate_disk.isra.0` | `0xffffffff81c04a80`, `0xffffffff81c02070` | what follows a disk |

Tags are as in the earlier sections. Where a statement is about the SCSI midlayer, not about the storvsc wire, it is
still read from the image's own code and says so.

### 10.1 (a) The GPA-direct packet the driver builds

Confirmed (BTF layout, the send helper's stores, and the observed 104-byte packet agree).

| Offset in packet | Size | Field | Value the driver writes |
|---|---|---|---|
| 0 | 2 | `type` | 9 (`VM_PKT_DATA_USING_GPA_DIRECT`, BTF enum) |
| 2 | 2 | `dataoffset8` | `payload_sz / 8` where `payload_sz = 32 + 8 * npages` (so `npages + 4`) |
| 4 | 2 | `length8` | `(payload_sz + 64 + 7) / 8` (so `npages + 12`; the 64 is the vstor packet) |
| 6 | 2 | `flags` | 1 (completion requested) |
| 8 | 8 | `trans_id` | placeholder `-2` in the helper, replaced by the request id the ring code allocates (observed 0xc1) |
| 16 | 4 | `reserved` | 0 |
| 20 | 4 | `rangecount` | 1 (always one range from this driver) |
| 24 | 4 | `range.len` | byte count of the transfer (`scsi_bufflen`; 0x24 for the INQUIRY) |
| 28 | 4 | `range.offset` | byte offset of the data inside the first page (`first segment address & 0xfff`; 0xe00 observed) |
| 32 | 8 * npages | `range.pfn_array` | one 64-bit 4 KiB frame number per page touched |
| `dataoffset8 * 8` | 64 | the `vstor_packet` of section 3 | operation 3, flags 1, `vm_srb` as in section 7 |

- `npages = (len + offset + 4095) / 4096`. For the INQUIRY, `npages = 1`, so `dataoffset8 = 5` (40 bytes: 24 + 8 + 8) and
  `length8 = 13` (104 bytes: 40 + 64). Both match the observation, which is why section 7's "length 13, data offset 5" is now
  decoded. The observed words `00000000 01000000 24000000 000e0000 ee48000000000000` are reserved 0, rangecount 1, len
  0x24, offset 0xe00, pfn 0x48ee. Confirmed; the earlier "inferred" tag of the Stage 1 result is upgraded.
- Byte `i` of the buffer is at guest physical address `pfn_array[(offset + i) / 4096] * 4096 + ((offset + i) % 4096)`.
  Inferred from how the driver fills the array (consecutive page frames for each scatter entry, the first entry's offset
  in `range.offset`, later entries page aligned) and from the field names; for a one-page transfer it is exact.
- A command with no data (`data_transfer_length` 0) goes as the ordinary type-6, 80-byte packet of section 7; a
  data command, **in either direction**, is the type-9 form above. `data_in` in `vm_srb` says which way:
  0 write (host reads the pages), 1 read (host writes the pages), 2 none. Confirmed from the three-way switch on the
  midlayer's data direction in the send path.
- `srb_flags`: 0x08 is always set, 0x40 for data-in, 0x80 for data-out (confirmed values; names inferred). `time_out_value`
  60 is stored but the host's value does not matter to the guest (10.3).
- `port_number` is the guest's `host_no`, `path_id` the `scsi_device.channel`, `target_id` the `scsi_device.id`, `lun`
  the low byte of `scsi_device.lun` (confirmed from the loads in the send path). They are the scan's coordinates, not
  host-supplied values.

### 10.2 What the guest accepts as a completion (confirmed)

Entry conditions are those of section 5 (payload at least 64 bytes for a non-zero txid, txid looked up in the driver's
table, an id with no outstanding request is dropped). For a request found, the code acts only if `operation == 1`
(anything else is ignored and the request is never completed). Fields read from the 64-byte reply, by packet offset:

| Offset | Field | Read how |
|---|---|---|
| 0 | `operation` | must be 1 |
| 8 | `status` | **not read** on this path (only in a log line) |
| 14 | `srb_status` | see 10.3; compared unmasked with 1 and 0x12, masked with 0x3f for the rest, bit 7 tested |
| 15 | `scsi_status` | stored as the command result; 2 plus `srb_status` bit 7 selects the sense copy |
| 21 | `sense_info_length` | clamped to 0x14, copied |
| 24 | `data_transfer_length` | residual = `range.len - min(data_transfer_length, range.len)`; zeroed unless `srb_status` is exactly 1 or 0x12 |
| 28 | `sense_data` | up to 20 bytes copied to the command's sense buffer, only when `scsi_status` is 2 and `srb_status` bit 7 is set |

The reply descriptor's type and flags are not inspected (as in section 5); `VM_PKT_COMP` (11) with flags 0 is the
natural choice and is **inferred** to be what a real host sends. No data comes back through the ring: the INQUIRY bytes
are the host's write into the pages of 10.1 and must be in place before the completion is queued.

### 10.3 (b) Status values and their mapping

`srb_status` constants compared by the code (confirmed numerically; the names are the Windows storport names and are
inferred, except where `MS-RSVD` section 2.2.5 lists the same number, marked `RSVD`):

| Value | Name (inferred) | What the guest does |
|---|---|---|
| 0x01 | `SRB_STATUS_SUCCESS` (RSVD) | success; `data_transfer_length` honoured; no error handling |
| 0x00 | `SRB_STATUS_PENDING` (RSVD) | no error handling, but `data_transfer_length` is forced to 0 (the whole transfer is a residual); result is `scsi_status` |
| 0x02, 0x04, 0x06, 0x09, 0x0A, 0x0E, 0x12, 0x30 | aborted, error, invalid request, timeout, selection timeout, bus reset, data overrun, internal error (0x02, 0x04, 0x06, 0x0A, 0x12 in RSVD) | the "error group" below; one bit-mask test selects exactly these eight values after masking with 0x3f |
| 0x20 | `SRB_STATUS_INVALID_LUN` (not in RSVD) | `host_byte = DID_NO_CONNECT` (1), schedules a work item that removes the LUN (it carries target id and lun from the request) |
| 0x80 bit | autosense valid | tested only inside the error group, and for the sense copy of 10.2 |
| any other (0x03, 0x05, 0x07, 0x08, 0x0B...) | | no host byte set; `data_transfer_length` zeroed; result is `scsi_status` |

Error group (confirmed from the branch structure; the DID names are the midlayer's, read as numeric immediates):

- with `srb_status` bit 7 set: sense ASC 0x2A / ASCQ 0x09, or ASC 0x3F with ASCQ not 0x03 and not 0x0E, gives
  `host_byte = DID_REQUEUE` (0xd) and schedules a rescan work item; any other sense leaves the host byte alone;
- without bit 7: CDB opcode 0x85 or 0xA1 gives `DID_PASSTHROUGH` (0xa); opcode 0x00 (TEST UNIT READY) leaves the host
  byte alone; every other opcode gives `DID_ERROR` (7).

Three facts decide what a host can and cannot do:

1. **INQUIRY (0x12) and MODE SENSE(6) (0x1A) completions are overwritten by the driver**: `srb_status` becomes 1 and
   `scsi_status` 0 whatever the host sent, before any of the above. Confirmed (compare of `cdb[0] & ~8` with 0x12). So an
   INQUIRY can never fail from the host's `srb_status`, and INVALID_LUN on an INQUIRY is a no-op. Only the data and
   `data_transfer_length` say anything.
2. **The command timer never expires.** `storvsc_eh_timed_out` is a function that returns the constant 1 and nothing
   else (confirmed); the value is the "reset the timer" return of the block layer's timeout hook (inferred meaning,
   consistent with the Stage 1 observation of a silent guest after 45 s). The driver's own `time_out_value` 60 is a
   field the host may ignore. Therefore **every EXECUTE_SRB must be completed** or the scan thread waits indefinitely;
   a failure is a completion, never silence. (The request timeout set in `storvsc_device_configure` is 0xafc8 jiffies =
   180 s at HZ 250 but is only reached through that hook.)
3. For `INQUIRY` a **zero-length answer is not an error**: `data_transfer_length` 0 leaves the whole buffer as residual,
   the midlayer sees "nothing transferred", retries up to 3 times (zeroing the buffer each time), and then accepts the
   zeroed buffer as the answer (confirmed from `scsi_probe_lun`). A zeroed INQUIRY is peripheral qualifier 0, type 0:
   **a phantom disk**. Do not answer an INQUIRY with 0 bytes to mean "absent".

### 10.4 (c) The INQUIRY answer: which bytes the Linux layer reads

The standard INQUIRY response layout is a SCSI fact: **unconfirmed: SCSI SPC not in catalogue** (the catalogue has
`MS-RSVD` section 2.2.5 for SRB status and a citation of SPC-3 in `MS-RSVD` section 1.2.2, not the document;
`virtio-1.4` section 5.6 covers virtio-scsi framing, not INQUIRY content). What the image shows is only which bytes of the
36-byte answer the guest reads, so the table below is "what the code looks at", with the field names taken from the
standard from memory and therefore **inferred**:

| Byte | Read by the guest | Effect |
|---|---|---|
| 0, bits 7..5 | `(b0 >> 5) == 3` | **qualifier 3: no LU here**; the LU is not added (result "target present", 10.5). Value 0x7F is the conventional byte. |
| 0, bits 4..0 | device type | 0 for a disk; `sd` binds only types 0, 7, 0x0E and 0x14 (confirmed from the mask in `sd_probe`). 0x1F with qualifier 0 is **not** treated as absent (it is only checked when the qualifier is 1 or the target sets a flag). |
| 1, bit 7 | removable | copied to the device |
| 2 | version | `scsi_level = version & 0xF`, then `+1` when it is 2 or more (version 5 gives level 6). Level decides REPORT LUNS, VPD and READ CAPACITY(16) (10.5, 10.6). Stored on the target for every successful probe, qualifier 3 included. |
| 3, low nibble | response data format | read only for version 1 (a value of 1 raises the scsi level by one) |
| 4 | additional length | `response_len = byte4 + 5` (capped 255). With 36 requested: if `response_len` is above 36 the driver sends a **second INQUIRY** for that length; if it is 35 or less it prints "INQUIRY result too short" and uses 36. **31 gives exactly 36 and no second command.** |
| 5, 7 | flag bits | byte 7 bits 0x60, 0x10, 0x02, 0x01 and byte 5 bit 0 are tested to set bus-width, sync, tagged-queue and protection flags; zero is accepted |
| 8..15, 16..31, 32..35 | vendor, product, revision | NUL bytes are replaced by spaces; used for the device-flags table lookup and printed. `storvsc_device_configure` compares the vendor with `Msft`; with the negotiated protocol 0x0602 the only effect read is clearing one device flag bit (meaning not determined) |

Nothing is required non-zero for the guest to accept an answer except what selects the behaviour above. Confidence:
**confirmed** that these are the bytes read; **unconfirmed** that they are the standard's names and that a real host's
bytes are these.

### 10.5 (d) The scan: numbered sequence (confirmed from the call structure; the first three steps observed)

1. Host registered with `max_channel` 7, `max_id` 2, `max_lun` 255 for the SCSI class (re-read from the three branches
   of `storvsc_probe`, selected by the device-id table's driver data: 0 gives 7/2/255, 2 gives 7/128/255, 1 gives
   0/1/64; that 0 is the SCSI class, 2 the Fibre Channel one and 1 the IDE one is **inferred** from the shapes, and agrees
   with section 6), then `scsi_scan_host`.
2. The scan runs channels 0..7 (inclusive) and, in each, ids 0..1: **16 targets**, so up to 16 INQUIRYs for lun 0 plus
   the follow-ups below, one at a time. Path 0 target 0 is first, which is the observed packet.
3. INQUIRY lun 0, CDB `12 00 00 00 24 00`, up to 3 tries (a retry also on UNIT ATTENTION with ASC 0x28 or 0x29, which a
   host will not send).
4. The answer decides, by `scsi_probe_and_add_lun`:
   - result of the command not zero (never, for INQUIRY: see 10.3): "no response", the scan of this target ends with no
     further command;
   - qualifier 3: the LU is not added, result "target present";
   - otherwise: the LU is added (sdev created, `storvsc_device_configure`, sysfs add), result "LU present".
5. After result "target present" or "LU present" for lun 0:
   - target scsi level above 3 (INQUIRY version 3 or more), and the target does not say `no_report_luns`: **REPORT LUNS**,
     CDB opcode 0xA0, allocation length 4096, three tries, to lun 0 (a temporary device is made if lun 0 was absent). Its
     answer is parsed as in 10.6;
   - level 3 or less: REPORT LUNS is sent only if the device-flags lookup returns the report-LUNS-2 flag
     (**unconfirmed** whether `storvsc_device_alloc`, which stores `0x10020000` into the device's flag word, reaches this test:
     the scan code overwrites that word later), otherwise, and if REPORT LUNS fails three times, a **sequential LUN scan**
     runs from lun 1 up to a limit (at most 8 for level 3 or less, at most 256 above, and not above the host's
     `max_lun` or the `max_scsi_luns` module parameter):
     INQUIRY per lun, stopping at the first lun that is not "LU present" (non-sparse targets).
6. After an LU is present, in this order (the first three confirmed as calls in `scsi_probe_and_add_lun`):
   `storvsc_device_configure` (no command), `scsi_attach_vpd` when scsi level is above 3 (INQUIRY with EVPD, starting
   with page 0; a zero answer simply leaves the VPD pages absent: inferred), sysfs registration, then REPORT LUNS
   as in step 5, then `sd_probe` for type 0, 7, 0x0E, 0x14. `sd_revalidate_disk` begins with **TEST UNIT READY** (a CDB of
   all zero bytes, confirmed), then READ CAPACITY: **16** (service action IN 0x9E) when scsi level is above 5 (version 5 or
   more) or the answer's byte 5 bit 0 is set, otherwise **10** (0x25); then MODE SENSE(6) for page 0x3F and the cache page,
   possibly REPORT SUPPORTED OPERATION CODES (0xA3, which the completion path special-cases by a GUID compare) and VPD
   pages 0xB0 to 0xB2 when listed. The count and exact order of those after READ CAPACITY are **unconfirmed** (the
   function is 10 KiB with many inlined helpers).

### 10.6 REPORT LUNS answer (confirmed from the parse)

The guest reads a big-endian 32-bit list length at byte 0 of the data; if `length + 8` exceeds the buffer it reallocates and
asks again; each following 8-byte entry (starting at byte 8) is one LUN, converted by the midlayer's `scsilun_to_int` and
skipped if above `max_lun`. Bytes 4..7 are not read. An empty list (all zero, `data_transfer_length` 8) ends the target;
a list with one all-zero entry (length 8, `data_transfer_length` 16) means LUN 0 only.

### 10.7 The minimal completions

Common to all (confirmed unless marked): descriptor type 11 (inferred, not tested), `offset8` 2, `len8` 10 (80 bytes, or any
length of at least 64 payload bytes), flags 0, `trans_id` = the request's id echoed exactly. Payload is a 64-byte vstor
packet of operation 1. Values in the tables are packet offsets; unlisted bytes are zero. The DMA into the guest pages
**precedes** the completion.

**A. INQUIRY, target absent** (the answer for every path/target other than the disk; guest stops after one more probe
of lun 1, or after REPORT LUNS if the version byte is 3 or more):

| Offset | Bytes | Meaning |
|---|---|---|
| 0 | `01 00 00 00` | operation 1 |
| 12 | `34 00` | `vm_srb.length` (not read; set for fidelity) |
| 14 | `01` | `srb_status` 1 (the driver forces it anyway) |
| 15 | `00` | `scsi_status` 0 (forced) |
| 24 | `24 00 00 00` | `data_transfer_length` 36: **required**, else 10.3 fact 3 |

DMA, 36 bytes at `pfn[0] * 4096 + range.offset`: byte 0 `7F`, byte 4 `1F`, all others `00`. Version byte 2 left 0 means target scsi
level 0: no REPORT LUNS (unless the flag question of 10.5 step 5 resolves the other way, so a REPORT LUNS completion,
section D, must exist regardless) and one further INQUIRY at lun 1, answered the same way. Confidence: **high** that this ends the
scan of the target without creating a device (qualifier 3 test, result path and the removal of the probing device are all
read); **unconfirmed** that a real host answers an absent target this way.

**B. INQUIRY, disk present** (only the scan acceptance is determined; the disk is not yet usable):

Same completion as A (`data_transfer_length` 36). DMA 36 bytes: byte 0 `00` (qualifier 0, type 0), byte 1 `00`, byte 2 the
version (5 gives scsi level 6: REPORT LUNS, VPD and READ CAPACITY(16) follow; 2 gives level 3: neither REPORT LUNS nor
VPD nor READ CAPACITY(16)), byte 3 `02`, byte 4 `1F`, bytes 8..35 printable text (vendor, product, revision; an
all-NUL string becomes spaces and is accepted). **High** confidence that the guest then registers the device and asks
for TEST UNIT READY and READ CAPACITY; whether it binds `sd` and creates a gendisk depends on answers to those commands
whose layouts (READ CAPACITY response, MODE SENSE data) are SBC/SPC and **not in the catalogue**: unconfirmed.

**C. Any non-INQUIRY command to a LUN that does not exist** (TEST UNIT READY, READ CAPACITY, ...):
`srb_status` `20` at offset 14, `scsi_status` 0, `data_transfer_length` 0. The guest sets `DID_NO_CONNECT` and queues the
LUN removal; nothing is retried. Confirmed from the branch; the removal path itself was not followed.

**D. REPORT LUNS, empty** (opcode 0xA0): `01 00 00 00` at 0, `srb_status` 1 at 14, `data_transfer_length` 8 at 24; DMA 8 zero
bytes. Confirmed from the parse of 10.6.

**E. Any other command, "not supported"**: `srb_status` `84` at 14 (error plus autosense valid), `scsi_status` `02` at 15,
`sense_info_length` at 21 (up to 20), the sense bytes at 28. The guest copies the sense and reports CHECK CONDITION; no
host byte is set (the ASC is not 0x2A or 0x3F), no retry from the storvsc side. The sense layout (fixed format, response
code 0x70, key 5, ASC 0x20 for an invalid opcode) is the SPC form: **unconfirmed: SCSI SPC not in catalogue**; what the guest
reads is "response code & 0x70 equal to 0x70" and the key byte at index 2 (confirmed from the INQUIRY retry test).

### 10.8 Unconfirmed list for this section

1. The standard INQUIRY, REPORT LUNS, READ CAPACITY, MODE SENSE and sense-data layouts: no SCSI SPC or SBC in the catalogue;
   everything above about them is limited to which bytes this kernel reads.
2. What Hyper-V itself returns for an absent path or target, for LUN 0, and its vendor and product strings; the values in
   10.7 are what satisfies this guest, not what the host does.
3. Whether the device-flags word set by `storvsc_device_alloc` (`0x10020000`) survives to the REPORT LUNS test of step 5, and
   so whether a level-3-or-less answer still gets a REPORT LUNS.
4. The meaning of the `srb_flags` bits and the exact `SRB_STATUS_*` names (numbers confirmed, names are the Windows ones),
   and the meaning of the one device bit cleared when the vendor is `Msft` and protocol above 0x601.
5. The order and count of the commands after READ CAPACITY in `sd_revalidate_disk` (MODE SENSE variants, REPORT SUPPORTED
   OPERATION CODES, VPD pages), and whether the inline `scsi_attach_vpd` asks for page 0 only or more.
6. Whether a completion with descriptor type 11 and flags 0 is accepted exactly like the type-6 replies of the handshake
   (nothing in the callback tests the type, so yes by the code; no run has shown it).
7. The reset path (`RESET_LUN` / `RESET_BUS`, txid -4) and the `REMOVE_DEVICE` / `ENUMERATE_BUS` host-initiated packets, still as
   in section 8.
8. Behaviour of the multi-page case (more than one pfn, offset plus length crossing pages, more than 32 pages using an
   allocated buffer of the same layout): the layout is the one of 10.1 by construction, but no packet of it has been seen.
