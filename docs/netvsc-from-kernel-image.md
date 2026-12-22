# netvsc wire protocol, read from the WSL2 kernel image

Status: **observed in one kernel image, read-only, not run.** Nothing here comes from a Microsoft document, a catalogue entry
or a Windows binary, and nothing was checked against a second guest or against a real Hyper-V host's answers. It answers one
question: what does the Linux `hv_netvsc` driver of this image send, and what must the host reply for the driver to
continue. It records wire facts only (numbers, field offsets, orderings, error codes) and reproduces no code.

Labels used below: **confirmed** = read from the image's bytes (an immediate, a compare, a store offset) or from the first
packet in `docs/vmbus-storage-plan.md` "Observed"; **derived** = follows from confirmed facts by reasoning about the driver's
control flow; **unconfirmed** = not shown by anything read here.

## 1. What was read and how

Image: `C:\Program Files\WSL\tools\kernel` (15,876,096 bytes, SHA-256 beginning `7fe3edb5b5dd2435`, banner
`Linux version 6.6.87.2-microsoft-standard-WSL2`). The method is the one of `docs/kvp-investigation.md` section 1: the file
was read read-only into memory, the gzip stream at file offset 17100 expanded in memory (statically linked x86-64 `vmlinux`),
and the in-memory bytes disassembled with Capstone from scripts kept in the session scratchpad, outside this repository.
Nothing from the image (ELF, extract, string list, symbol list, disassembly) was written into the repository or anywhere but
the scratchpad. The image was never run or debugged.

Two sources besides disassembly were decoded from the same buffer:

- **The embedded symbol table (`kallsyms`)**, decoded in memory (186,378 symbols), gave function addresses; the image is not
  stripped of them. Addresses below are virtual addresses in this exact file and mean nothing for another build.
- **The trace enum-value table** of the driver's `nvsp_*` and `rndis_*` trace events lists every NVSP and RNDIS message type by
  name together with its numeric value. That is what makes the type numbers in section 3 and 6 **confirmed** and not guessed.

| Function (this image) | Address | Used for |
|---|---|---|
| `netvsc_probe` | `0xffffffff81cbd690` | device-info defaults, calls `rndis_filter_device_add` |
| `netvsc_device_add` (contains the inlined connect-to-VSP and buffer set-up) | `0xffffffff81cc0400` | NVSP version negotiation, NDIS config, NDIS version, receive and send buffers |
| `netvsc_poll` (contains the inlined receive and completion handling) | `0xffffffff81cbf280` | what the guest accepts from the host |
| `netvsc_send_pkt`, `rndis_filter_send_request` | `0xffffffff81cbed00`, `0xffffffff81cc14c0` | packet forms the guest sends |
| `rndis_filter_device_add` | `0xffffffff81cc31e0` | RNDIS init and the query sequence |
| `rndis_filter_query_device`, `rndis_filter_receive` | `0xffffffff81cc1a10`, `0xffffffff81cc1d10` | query request and response checks, host-to-guest RNDIS dispatch |
| `rndis_netdev_set_hwcaps`, `rndis_filter_set_offload_params` | `0xffffffff81cc28c0`, `0xffffffff81cc2730` | offload query and set |
| `rndis_filter_open`, `rndis_filter_set_packet_filter` | `0xffffffff81cc37f0`, `0xffffffff81cc1670` | packet filter at interface up |

## 2. Licensing posture

The image is a Linux kernel and is GPL-licensed. This note records observed wire facts (message numbers, field offsets,
orderings, limits, error codes), which describe a protocol and not the kernel's expression of it, and reproduces none of its
code. No disassembly, decompiler output or byte dump of the image is in the repository; at most an instruction mnemonic is
named where it justifies an offset. The responder to be written from this note is written from the field tables, not from the
driver. This is a posture, not legal advice; the owner decides whether it is enough.

## 3. Packet forms on the netvsc channel

VMBus ring packet descriptor (16 bytes): `type u16 @0`, `data offset in 8-byte units u16 @2`, `length in 8-byte units u16 @4`,
`flags u16 @6`, `transaction id u64 @8`. Payload follows at `offset*8`; an 8-byte ring trailer follows the packet.

| Direction | Packet type | When | Layout after the descriptor | Confidence |
|---|---|---|---|---|
| guest to host | 6 (inband), flags 1 (completion requested) | NVSP INIT, RECV_BUF, SEND_BUF | one 40-byte NVSP message (every guest NVSP message is padded to 0x28 bytes) | confirmed |
| guest to host | 6 (inband), flags 0, txid `0xfffffffffffffffd` | NDIS_CONFIG, NDIS_VER | 40-byte NVSP message; no reply expected | confirmed |
| guest to host | 9 (GPA direct), flags 1 | every RNDIS control message (init, query, set) and, without a send-buffer section, data | `reserved u32 @0x10` (0), `range count u32 @0x14`, then the ranges from `@0x18`, then the 40-byte NVSP message; `data offset` points at the NVSP message. The general VMBus range is `(byte count u32, byte offset u32, pfn u64 x pages)` with `pages = ceil((offset + count) / 4096)`; the netvsc guest sends the one-page form (one pfn, 16 bytes per range) and uses **one range, or two when the RNDIS message crosses a 4 KiB page** (the storvsc form is one range with several pfns); `netvsc.rs` reads both | confirmed (one-page form, one or two ranges); the multi-pfn form is the general VMBus layout, not observed on this channel |
| guest to host | 0xb (completion) | acknowledges each host packet that carried data | 8-byte NVSP message `{0x6c, status}`, txid echoed | confirmed |
| host to guest | 0xb (completion) | reply to INIT, RECV_BUF, SEND_BUF, and to guest RNDIS-packet sends | one NVSP message; see sizes below | confirmed |
| host to guest | 7 (transfer page set) | every RNDIS message (control responses and data) | `xfer page set id u16 @0x10` (must be `0xcafe`), `sender owns set u8 @0x12`, `range count u32 @0x14`, per range `byte count u32 @0x18+8i`, `byte offset u32 @0x1c+8i` into the receive buffer, then the NVSP message | confirmed |
| host to guest | 6 (inband) | only NVSP messages 0x80 (VF association) and 0x86 (indirection table); both optional | NVSP message | confirmed |

The observed first packet decodes as: type 6, data offset 2 (16 bytes), length 7 (56 bytes), flags 1, transaction id 1,
payload `01 00 00 00 | 01 00 06 00 | 01 00 06 00 | 00 ...` (28 zero bytes), that is NVSP type 1 with minimum and maximum
protocol version both `0x00060001` and 28 bytes of padding to 40. The transaction id on the wire is a small number the
channel's request-id table hands out (the code passes the address of its own init packet as request id), so the reply must
echo the id it sees and need not know how it was chosen.

Constraints on what the guest accepts in a completion packet (type 0xb), confirmed from the length compares:

| NVSP message in the completion | Minimum payload bytes | Notes |
|---|---|---|
| 2 INIT_COMPLETE | 28 | a payload of 16 to 27 bytes is rejected with a log line and the guest keeps waiting; send 40 |
| 0x66 RECV_BUF_COMPLETE | 28 | same |
| 0x69 SEND_BUF_COMPLETE | 12 | |
| 0x6c RNDIS_PKT_COMPLETE | 8 | status u32 at +4 should be 1 |
| 0x85 SUBCHANNEL | 12 | only used if more than one queue is negotiated; out of scope |

The guest copies 40 bytes of the payload into its init-packet area and wakes the waiter; it looks nothing up by transaction id
for these types. An unknown NVSP type in a completion is logged and dropped (the waiter keeps waiting).

## 4. NVSP message numbers and layouts

Type numbers: **confirmed** from the trace enum table. Layouts: **confirmed** from the guest's stores and loads, offsets
from the start of the 40-byte message.

| Type | Value | Direction | Fields |
|---|---|---|---|
| `NVSP_MSG_TYPE_NONE` | 0 | | |
| `NVSP_MSG_TYPE_INIT` | 1 | guest to host | `min_protocol_version u32 @4`, `max_protocol_version u32 @8`; rest zero |
| `NVSP_MSG_TYPE_INIT_COMPLETE` | 2 | host to guest | `negotiated_protocol_version u32 @4`, `max_mdl_chain_length u32 @8`, `status u32 @0xc` (1 = success). The guest reads only the status here; it uses the version it proposed |
| `NVSP_MSG1_TYPE_SEND_NDIS_VER` | 0x64 | guest to host | `ndis_major u32 @4` = 6, `ndis_minor u32 @8` = 30 for NVSP 5 and above, 1 for NVSP 4 and below. No reply |
| `NVSP_MSG1_TYPE_SEND_RECV_BUF` | 0x65 | guest to host | `gpadl_handle u32 @4`, `id u16 @8` = `0xcafe` |
| `NVSP_MSG1_TYPE_SEND_RECV_BUF_COMPLETE` | 0x66 | host to guest | `status u32 @4` (1), `num_sections u32 @8` (must be 1), then one section: `offset u32 @0xc` (must be 0), `sub_alloc_size u32 @0x10`, `num_sub_allocs u32 @0x14`, `end_offset u32 @0x18` (not read) |
| `NVSP_MSG1_TYPE_REVOKE_RECV_BUF` | 0x67 | guest to host | on teardown |
| `NVSP_MSG1_TYPE_SEND_SEND_BUF` | 0x68 | guest to host | `gpadl_handle u32 @4`, `id u16 @8` = 0 |
| `NVSP_MSG1_TYPE_SEND_SEND_BUF_COMPLETE` | 0x69 | host to guest | `status u32 @4` (1), `section_size u32 @8`; the guest derives the section count as buffer size divided by section size |
| `NVSP_MSG1_TYPE_REVOKE_SEND_BUF` | 0x6a | guest to host | on teardown |
| `NVSP_MSG1_TYPE_SEND_RNDIS_PKT` | 0x6b | both | `channel_type u32 @4` (0 data, 1 control), `send_buf_section_index u32 @8` (`0xffffffff` = not in the send buffer), `send_buf_section_size u32 @0xc` |
| `NVSP_MSG1_TYPE_SEND_RNDIS_PKT_COMPLETE` | 0x6c | both | `status u32 @4` (1) |
| `NVSP_MSG2_TYPE_SEND_NDIS_CONFIG` | 0x7d | guest to host | `mtu u32 @4` (= interface MTU + 14), `reserved u32 @8` (0), `capabilities u64 @0xc`. No reply. Not sent when version 2 (NVSP 1) was negotiated |
| `NVSP_MSG4_TYPE_SEND_VF_ASSOCIATION` | 0x80 | host to guest, inband | out of scope (SR-IOV) |
| `NVSP_MSG4_TYPE_SWITCH_DATA_PATH` | 0x81 | guest to host | out of scope |
| `NVSP_MSG5_TYPE_SUBCHANNEL` | 0x85 | both | out of scope (one queue) |
| `NVSP_MSG5_TYPE_SEND_INDIRECTION_TABLE` | 0x86 | host to guest, inband | out of scope (one queue) |

`NDIS_CONFIG` capability bits set by the guest (bit numbers confirmed; what each bit means is **unconfirmed**, my memory of
the Linux header only): bit 3 always; for NVSP 5 and above also bits 2 and 5 (when the platform is not isolation-capable); for
NVSP 6.1 also bit 7. So the 64-bit value is `0x08` (NVSP 2 and 4), `0x2c` (NVSP 5, 6.0), `0xac` (NVSP 6.1). The host does not
reply, so the values only matter if the host wants to read them.

NVSP version constants, confirmed from the 6-entry table in the image's data and from the compare immediates in the
negotiation loop:

| Constant | Value | Where seen |
|---|---|---|
| NVSP 1 | `0x00000002` | last entry tried; with it the guest skips NDIS_CONFIG |
| NVSP 2 | `0x00030002` | |
| NVSP 4 | `0x00040000` | the NDIS version message uses minor 1 up to and including this |
| NVSP 5 | `0x00050000` | at and above: link-speed and RSS queries after RNDIS init, NDIS_CONFIG capability bits 2 and 5 |
| NVSP 6 | `0x00060000` | |
| NVSP 6.1 | `0x00060001` | the observed first proposal; the guest also sets capability bit 7 |

So `0x00060001` in the observed packet is the largest constant the driver defines, confirmed, not assumed.

## 5. Handshake sequence (after the VMBus channel open)

Numbered from the guest's first packet. "G" is the guest, "H" the host. Every wait in the guest is `wait_for_completion`
without a timeout (section 7).

1. G sends NVSP INIT (inband, flags 1, txid `T`) with min = max = `0x00060001`. **Observed.** G then blocks.
2. H replies with a completion (type 0xb, txid `T`) carrying INIT_COMPLETE with status 1 (bytes in section 8). If the status is
   not 1, G proposes the next version and repeats step 1, in the order `0x60001, 0x60000, 0x50000, 0x40000, 0x30002, 0x2`,
   each with min = max. After the sixth refusal it gives up (section 7).
3. G sends NDIS_CONFIG (txid `0xfffffffffffffffd`, flags 0) unless NVSP 1 was negotiated. No reply.
4. G sends NDIS_VER (same form). No reply.
5. G allocates the receive buffer and creates a GPADL for it at the VMBus level. Size: receive sections times section size
   from its device-info defaults, `9709 * 1728 = 16,777,152` bytes, rounded up to 4096 = **16 MiB (4096 pages)**; capped to
   15 MiB if the negotiated version is below `0x00030003` (NVSP 1 or 2). **Confirmed** (the defaults are immediates stored in
   `netvsc_probe`). H must answer the GPADL header and bodies with GPADL created.
6. G sends RECV_BUF with the GPADL handle, id `0xcafe`, flags 1. H replies with RECV_BUF_COMPLETE: status 1, one section,
   offset 0, a section size and count such that `size * count <= 16 MiB`. The guest rejects `sub_alloc_size <= 0x43` (67)
   and a product larger than the buffer. It also rejects, on receive, any RNDIS message longer than `sub_alloc_size`, so the
   section size must be at least the largest RNDIS message the host will send (the guest's own default is 1728).
7. G allocates the send buffer, size `170 * 6144 = 1,044,480` bytes (255 pages), creates its GPADL, and sends SEND_BUF
   (id 0, flags 1). H replies with SEND_BUF_COMPLETE: status 1, `section_size > 0x43` (the guest's own default is 6144).
   The guest may place data (not control) packets in this buffer; control messages never use it.
8. G sends the RNDIS INITIALIZE request (section 6) as a type 9 packet carrying NVSP SEND_RNDIS_PKT with channel type 1 and
   send-buffer index `0xffffffff`. G waits for the RNDIS reply, not for the packet completion.
9. H writes RNDIS INITIALIZE_COMPLETE into the receive buffer and sends a type 7 packet (set id `0xcafe`, one range) with
   an NVSP SEND_RNDIS_PKT message, and a type 0xb completion for G's packet carrying `{0x6c, 1}`. G acknowledges the type 7
   packet with a type 0xb completion `{0x6c, 1}` (same txid).
10. G sends in this order, each as steps 8 and 9, each blocking until answered: QUERY `0x00010106`, QUERY `0x01010101`,
    QUERY `0x00020216` (made when a driver-side field is zero, whose meaning was not traced, so treat it as always made; a "not supported" answer is fine), QUERY `0xfc01020d`,
    SET `0xfc01020c`, QUERY `0x00010114`, and for NVSP 5 and above QUERY `0x00010107` then QUERY `0x00010203`.
11. At interface up (`ip link set up`, not part of probe), G sends SET `0x0001010e` with filter `0x0d`. The driver does not
    inspect the status.
12. Data: host to guest frames are RNDIS PACKET messages in the receive buffer announced by type 7 packets; guest to host
    frames are type 6 (send-buffer section) or type 9 packets carrying NVSP SEND_RNDIS_PKT with channel type 0, each completed
    by the host with type 0xb `{0x6c, 1}`.

All of 1 to 10 happen inside `probe`; `register_netdev` and the MAC address assignment happen only after step 10 succeeded.

## 6. RNDIS layer

All RNDIS messages start with `type u32 @0`, `length u32 @4`. Types are **confirmed** from the enum table. Offsets are from the
start of the message; request id (`req_id`) is at +8 for control messages.

| Name | Type | Direction | Notes |
|---|---|---|---|
| `RNDIS_MSG_PACKET` | 0x00000001 | both | data frame |
| `RNDIS_MSG_INIT` | 0x00000002 | guest to host | |
| `RNDIS_MSG_INIT_C` | 0x80000002 | host to guest | |
| `RNDIS_MSG_HALT` | 0x00000003 | guest to host | on removal |
| `RNDIS_MSG_QUERY` | 0x00000004 | guest to host | |
| `RNDIS_MSG_QUERY_C` | 0x80000004 | host to guest | |
| `RNDIS_MSG_SET` | 0x00000005 | guest to host | |
| `RNDIS_MSG_SET_C` | 0x80000005 | host to guest | |
| `RNDIS_MSG_RESET`, `_C` | 6, 0x80000006 | | not used in the handshake; the guest does not dispatch `RESET_C` |
| `RNDIS_MSG_INDICATE` | 0x00000007 | host to guest | status indication; see below |
| `RNDIS_MSG_KEEPALIVE`, `_C` | 8, 0x80000008 | | the guest does not handle a host keepalive (it logs "unhandled rndis message") and does not send one |

The guest accepts from the host only types 1, 7, `0x80000002`, `0x80000004`, `0x80000005`. A control response is matched to
its request by `req_id`; the response length must be at least 12 and at most `0x1034`. A response before INIT was sent is
dropped ("got rndis message uninitialized"). The guest requires `8 < msg_len <= buffer length of the range`.

Message layouts (**confirmed** unless noted):

| Message | Length | Fields |
|---|---|---|
| INIT request | 0x18 | `req_id @8`, `major u32 @0xc` = 1, `minor u32 @0x10` = 0, `max_transfer_size u32 @0x14` = `0x4000` |
| INIT_C | 0x34 | `req_id @8`, `status u32 @0xc` (0 = success, anything else fails probe), `major @0x10`, `minor @0x14`, `device flags @0x18`, `medium @0x1c`, `max_packets_per_message u32 @0x20` (kept), `max_transfer_size @0x24`, `packet_alignment_factor u32 @0x28` (the guest uses `1 << value`, so keep it below 32), `af_list_offset @0x2c`, `af_list_size @0x30` (the last two not read) |
| QUERY request | 0x1c + info | `req_id @8`, `oid u32 @0xc`, `info_buflen u32 @0x10`, `info_buf_offset u32 @0x14` (0x14, from `req_id`), `device_vc_handle u32 @0x18` (0), info bytes at +0x1c |
| QUERY_C | 0x18 + info | `req_id @8`, `status u32 @0xc`, `info_buflen u32 @0x10`, `info_buf_offset u32 @0x14`, info bytes at `info_buf_offset + 8` |
| SET request | 0x1c + info | same header as QUERY, `info_buflen` = size of the value, value at +0x1c |
| SET_C | 0x10 | `req_id @8`, `status u32 @0xc` |
| INDICATE | | `status u32 @8`, `status_buflen u32 @0xc`, `status_buf_offset u32 @0x10`; the guest acts on status values `0x4001000b`, `0x4001000c`, `0x40010013`, `0x40010018` and ignores others (meaning of the four: unconfirmed) |
| PACKET | `0x2c` + payload | `data_offset u32 @8` (from byte 8), `data_len u32 @0xc`, `oob_offset @0x10`, `oob_len @0x14`, `num_oob @0x18`, `per_packet_info_offset @0x1c`, `per_packet_info_len @0x20`, `vc_handle @0x24`, `reserved @0x28`. The guest rejects `data_offset + 8 + data_len > msg_len` and accepts a message with no per-packet info |

Query response checks in the guest (the only checks it makes; it does **not** read the status of a QUERY_C): `msg_len - 8 >=
info_buf_offset`, `info_buf_offset >= 0x10`, `msg_len - 8 - info_buf_offset >= info_buflen`, `info_buflen <= the caller's
buffer size`. A response failing these makes the query return failure (-1). A "not supported" reply with `info_buflen` 0,
`info_buf_offset` 0x10 and `msg_len` 0x18 passes all of them and returns a zero-length result.

OIDs the guest uses during probe, in order (numbers **confirmed**; the names are from my memory of the NDIS list and
**unconfirmed**; no catalogue here has them):

| # | OID | Verb | Guest buffer | What the guest does with the answer |
|---|---|---|---|---|
| 1 | `0x00010106` (frame size) | query | 4 bytes | if 4 bytes came back, lowers the interface MTU to it when it is smaller. Answer `0x5dc` |
| 2 | `0x01010101` (permanent MAC) | query | 6 bytes | copies 6 bytes as the interface MAC; a failed query fails probe. `info_buflen` must be at most 6 |
| 3 | `0x00020216` (friendly name) | query | 512 bytes | optional; a zero-length answer is ignored, a text answer becomes the interface alias |
| 4 | `0xfc01020d` (offload capabilities) | query | 0x9c bytes | **must** carry an NDIS object header or probe fails: byte 0 = `0xa7`, byte 1 (revision) nonzero, `u16 @2` (size) in `0x70 .. info_buflen`. The request carries the same header with revision 1/2/3 and size `0x70`/`0x90`/`0x9c` for NVSP below 4 / 4 / 5 and above. Body bytes the guest reads are fields at +8, +0x18, +0x50 and +0x90; zero means "no offload", which is what "advertise nothing" is |
| 5 | `0xfc01020c` (offload parameters) | **set** | 0x16 or 0x1c bytes | header `{0x80, 3, size}`; the guest then requires **SET_C status 0** or probe fails ("Fail to set offload on host side") |
| 6 | `0x00010114` (media connect state) | query | 4 bytes | value 0 = link up, nonzero = down; the guest reads this answer specially (requires `status == 0`, `info_buflen >= 4`) |
| 7 | `0x00010107` (link speed), NVSP 5 and above | query | 4 bytes | divided by 10000 to get Mbit/s; a failure is ignored |
| 8 | `0x00010203` (receive-scale capabilities), NVSP 5 and above | query | 0x12 bytes, request header `{0x88, 2, 0x12}` | `u32 @0xc` of the answer, if more than 1, enables multi-queue. A failed or empty answer means one queue, and is fine. Answer empty |

## 7. Timeouts and what happens on each failure

| Situation | Guest behaviour | Confidence |
|---|---|---|
| No reply to INIT | `wait_for_completion`, **no timeout**, no console line. This is exactly the observed stall (nothing in 60 s and no timeout message, in contrast with storvsc which failed with -110 after about 5 s) | confirmed (no timed wait anywhere in these functions; every wait in section 5 is the untimed form) |
| INIT_COMPLETE status other than 1 | try the next version in the list | confirmed |
| All six versions refused | `unable to connect to NetVSP - -71` (EPROTO); probe fails with `unable to add netvsc device (ret -71)`; the channel is closed | confirmed |
| INIT_COMPLETE payload shorter than 28 bytes | log `nvsp_msg1 length too small`, keep waiting (hang) | confirmed |
| GPADL for a buffer fails | `unable to establish receive buffer's gpadl` (or send), error is the VMBus error | confirmed |
| RECV_BUF_COMPLETE status not 1, `num_sections != 1`, `offset != 0`, section size at most 0x43, or `size * count` over the buffer | probe fails with -22 (EINVAL), after tearing down the GPADLs; messages `Unable to complete receive buffer initialization with NetVsp - status %d` or `invalid recv_section_size %u` | confirmed |
| SEND_BUF_COMPLETE status not 1 or section size at most 0x43 | probe fails with -22 | confirmed |
| Allocation failure | -12 (ENOMEM) | confirmed |
| Any RNDIS request unanswered | `wait_for_completion`, no timeout, the probe hangs with the RNDIS device already allocated | confirmed |
| INIT_C status nonzero | probe fails with -22 | confirmed |
| MAC query fails (bad lengths) | probe fails with -1 | confirmed |
| Offload query without a valid header, or offload SET_C status nonzero | probe fails with -22 | confirmed |
| RNDIS response with unknown `req_id` | logged `no rndis request found for this response`, dropped (the waiter keeps waiting) | confirmed |
| Host packet of an unhandled VMBus type | `unhandled packet type %d`, dropped | confirmed |
| Host transfer page set id not `0xcafe` | `Invalid xfer page set id`, packet dropped | confirmed |
| Range outside the receive buffer, or longer than the section size | `Packet offset ... too big` / `Packet too big`, dropped | confirmed |

A host that answers only some requests therefore hangs `probe` forever, and a host that answers wrongly fails `probe` with
the code above. There is no retry other than the version loop.

## 8. Minimal INIT_COMPLETE reply (step 2 only)

Fully determined for the guest's first step; confidence **high** that the guest then continues to step 3 and 4 and blocks at
step 6 on RECV_BUF (which the next reply must satisfy). It was not tried against a guest.

Ring packet, 56 bytes plus the 8-byte ring trailer the existing ring writer adds (`T` is the transaction id the guest used, 1 in
the observed run):

```
offset  bytes                                  field
0x00    0b 00                                  type 0xb (completion)
0x02    02 00                                  data offset 2 (16 bytes)
0x04    07 00                                  length 7 (56 bytes)
0x06    00 00                                  flags 0
0x08    01 00 00 00 00 00 00 00                transaction id T (echo)
0x10    02 00 00 00                            NVSP_MSG_TYPE_INIT_COMPLETE
0x14    01 00 06 00                            negotiated version 0x00060001
0x18    00 00 00 00                            max_mdl_chain_length (not read by the guest here)
0x1c    01 00 00 00                            status 1 (success)
0x20    00 x 24                                padding to 40 bytes
```

Notes: the guest does not use bytes 4 to 11 of the payload; `0x00060001` is the natural value and `0` the least committal
for the chain length (what a real host sends there is unconfirmed). Total payload must be at least 28 bytes; 40 is used so the
guest's 40-byte copy reads only packet data. The host must signal the guest after writing (event or interrupt as for the
integration components). For a host that wants the simplest later path, replying with status 0 to the first proposals until
`0x2` arrives is also legal (NVSP 1 needs no NDIS_CONFIG and no link-speed or RSS queries), but costs five more
round trips and a 15 MiB receive buffer cap; accepting `0x60001` is the shorter exchange.

## 9. Unconfirmed, and the biggest remaining gaps

1. **No reply was ever tried.** Every statement of the form "the guest then continues" is read from control flow, not seen on
   a console. The first test must run the INIT_COMPLETE bytes above and read the guest's next packet (NDIS_CONFIG, NDIS_VER,
   then the GPADL header for a 16 MiB buffer, then RECV_BUF).
2. **GPADL scale.** The receive buffer is 4096 pages and the send buffer 255 pages. `hvmkit-vmbus` has a count cap
   (256 GPADLs) but this note did not check whether its GPADL header and body assembly, its guest-memory mapping and its
   cap on pages per GPADL cover 4096 pages. This is the most likely first failure after the INIT reply.
3. **Real Microsoft host values.** What a Windows host puts in `max_mdl_chain_length`, the receive-section size and count, the
   send-section size, `packet_alignment_factor`, `max_packets_per_message`, and in the offload and receive-scale replies is
   not in this image; the values in this note are the least the guest accepts. Linux does not need more.
4. **Names.** The names of the OIDs, the NDIS_CONFIG capability bits and the indicated status codes are not in the image;
   only the numbers are confirmed. `MS-RNDIS` is not in the specification catalogue (`docs/vmbus-storage-plan.md` section 3.3),
   so the RNDIS field names above are mine and the offsets are what the guest reads and writes.
5. **Offload parameter layouts.** The body of the `0xfc01020d` answer and of the `0xfc01020c` set were read only as far as the
   fields the guest tests (the header and four dwords); the full layout is not recorded. A zero body is accepted.
6. **Data path.** The RNDIS PACKET layout is confirmed for the host-to-guest direction (offsets in section 6); the
   per-packet-information format the guest looks for (four types) was not decoded and the guest-to-host framing of
   frames in the send buffer was not read beyond the NVSP message.
7. **Not read:** sub-channels and multi-queue (`0x85`, `0x86`), VF association (`0x80`), the data-path switch (`0x81`), RNDIS
   reset, halt and keepalive, the guest's behaviour at remove, and the VMBus open-channel timeout (the channel was observed
   open; this note starts after it).
8. **Whether the host must acknowledge guest control packets.** The driver sends them with the completion-requested flag. It
   waits for the RNDIS response, not for the packet completion, so omitting the completion does not block `probe`; the driver's
   pending-send counter and request-id table then fill. The safe course is to complete them with `{0x6c, 1}`.
9. **One kernel build.** Everything is kernel 6.6.87.2; other guests (older Linux, Windows, FreeBSD) may propose other
   versions or order the queries differently.

## 10. Stage 2: what was observed against a real guest (2026-12-19)

Method: two runs of the WSL2 kernel in a partition against the responder of `crates/hvmkit-monitor/src/netvsc.rs`, reading the
probe's record of the guest's ring and the responder's counters. No Capstone or BTF reading was needed: every field below was
read from the guest's packets or is a statement that the guest accepted a reply. Labels as in the head of this note; "observed"
means seen on the wire in a run.

| Fact | Label |
|---|---|
| The guest sends its RNDIS control messages in the order of section 5 step 10 with NVSP 6.1: INITIALIZE, QUERY `0x10106`, `0x1010101`, `0x20216`, `0xfc01020d`, SET `0xfc01020c`, QUERY `0x10114`, `0x10107`, `0x10203`; nothing else before interface up | observed (counters: 1 init, 7 queries, 1 set; last query `0x10203`; the guest sent each only after the previous answer) |
| A type-9 control packet is `type 9, data offset 5, length 10 (80 bytes), flags 1`, `reserved @0x10`, `range count @0x14` = 1, `byte count @0x18`, `byte offset @0x1c` = 0x88 or the request's page offset, `pfn @0x20`, then the 40-byte NVSP message at 0x28: `6b 00 00 00 \| 01 00 00 00 \| ff ff ff ff` | observed |
| The SET `0x0001010e` request is 0x20 bytes (0x1c header and 4 bytes of filter); it follows the ninth answer when the interface is opened and no earlier | observed |
| The guest accepts a host type-7 packet of the form `xfer id 0xcafe u16 @0x10`, `sender owns u8 @0x12` = 1, `range count u32 @0x14` = 1, `{byte count, byte offset}` @0x18, NVSP `{0x6b, 1, 0xffffffff}` at data offset 4 (0x20), flags 1, and acknowledges it with a type-0xb completion carrying the same transaction id; it also accepts the separate type-0xb completion `{0x6c, 1}` for its own packet | observed (9 and 10 acknowledgements, no "Invalid xfer page set id" or "Packet too big" lines) |
| The guest accepts INITIALIZE_C of 0x34 bytes with the field values of `netvsc.rs`, QUERY_C answers with `info_buf_offset` 0x10 for 4, 6 and 0x9c (offload, header `a7 03 9c 00`, zero body) bytes and for an empty "not supported" answer, and SET_C status 0 for `0xfc01020c` and `0x1010e` | observed (the probe completed; none of the failure lines of section 7 appeared) |
| The `sender owns set` value (1), the host's NVSP channel type for a control response (1), `max_packets_per_message` 8, `max_transfer_size` 0x4000, alignment factor 0 and the status `0xc00000bb` for "not supported" are not read by the guest or not distinguished by it | unconfirmed (accepted, not shown to matter) |
| After interface up the guest sends frames as inband (type 6, flags 1) `SEND_RNDIS_PKT` with channel type 0, a send-buffer section index and a section size, and expects a `{0x6c, 1}` completion | observed (52 packets in 45 s; first fields `6b 00 00 00 \| 00 00 00 00 \| 00 00 00 00 \| 68 00 00 00`) |
| The contents of the send-buffer section (the RNDIS PACKET of the guest-to-host direction) | unconfirmed (not read) |

## 11. Review fixes (2026-12-19)

A read-only review of `crates/hvmkit-monitor/src/netvsc.rs` found no way for the guest to reach host memory; it found ways to hang
or confuse the guest and to make the host write into guest memory the guest did not mean as a receive buffer. Fixed in the
responder (tests are named in `docs/vmbus-storage-plan.md`, "Netvsc review fixes"). Facts this note supplies or lacks for them:

| Item | What the note says | Label |
|---|---|---|
| `REVOKE_RECV_BUF` 0x67, `REVOKE_SEND_BUF` 0x6a | the numbers are in the section 4 table, read from the trace enum table; the responder handles both by forgetting the buffer and sending nothing | numbers **confirmed**; their field layout and whether the guest sets the completion-requested flag on them **unconfirmed** (not read; the revokes happen on teardown, and no run reached it) |
| Status of a refused `RECV_BUF_COMPLETE` | the guest fails its probe with -22 for any status other than 1 (section 7). The responder sends 2 (`NVSP_STATUS_FAIL`, the Linux header's `NVSP_STAT_FAIL` from memory) | the "any other value" is **confirmed**; the value 2 is **unconfirmed**; never seen on a wire |
| A distinct `INIT_COMPLETE` failure status | not in the note: the guest compares only with 1 and tries the next version. Status 0 stays | not done (no source for another value) |
| Receive-buffer id (`u16 @8` of `RECV_BUF`) | the guest sends `0xcafe`; the type-7 packet must carry the same id, else "Invalid xfer page set id" (section 7). The responder now echoes the id it was sent | **confirmed** for `0xcafe`; echoing another is **derived** |
| Buffer ownership | a receive-buffer section is the guest's until it completes the type-7 packet (section 5 step 9: "G acknowledges the type 7 packet with a type 0xb completion `{0x6c, 1}` (same txid)") | **confirmed** (ten and nine acknowledgements matched ten and nine type-7 packets in the 2026-12-19 runs) |
| Completion only when asked | the guest's control and data packets carry flags 1 (section 3); a packet without the flag is not completed | **derived**; every packet seen had flags 1 |

The receive buffer the responder needs is the first 16 sections: `ceil(16 * 1728 / 4096)` = 7 pages. The guest's own buffer is 4096
pages, so a `RECV_BUF` whose GPADL is shorter than 7 pages is not the guest's.

## 12. Stage 3: the frame path (2026-12-19)

Method: the responder of `crates/hvmkit-monitor/src/netvsc.rs` now reads the guest's data packets and delivers frames; one run of
the WSL2 kernel (6.6.87.2, `net_sender_initrd`, 1 vCPU, 256 MiB, 45 s, no disk, no network on the host) against it. Labels as in
the head of this note. Everything below that says "observed" was seen in that run's counters or on the sink; nothing was read
from the kernel image again.

| Fact | Label |
|---|---|
| The guest-to-host data message is a RNDIS `PACKET_MSG` as laid out in section 6 ("PACKET"): type 1 @0, `msg_len` @4, `data_offset` @8 (from byte 8; 36 when there is no per-packet information), `data_len` @0xc, the frame at `8 + data_offset`. The first packet's section size `0x68` is 44 + 60, and all 52 messages parsed with the offsets above | observed (52 of 52 parsed, 0 malformed) |
| A guest data packet is an inband (type 6) `SEND_RNDIS_PKT` `{0x6b, channel type 0 @4, section index @8, section size @0xc}` with the message in section `index` of the send buffer (`index * 6144`, 6144 being the section size the host answered in `SEND_BUF_COMPLETE`) | observed (all 52; first fields `6b 00 00 00 \| 00 00 00 00 \| 00 00 00 00 \| 68 00 00 00`) |
| The guest completes each type-7 packet the host publishes with a type-0xb `{0x6c, status}` whose status is 1 for a frame the driver accepted. The word at offset 4 is read as the status; "1 means the driver took the frame, another value means it refused it" is from memory of the Linux driver | observed that the status read as 1 for 2 of 2 injected frames; the meaning of other values **unconfirmed** |
| The host-to-guest data message the responder builds (44-byte `PACKET_MSG` header, `data_offset` 36, `data_len` = frame length, no OOB, no per-packet information, `vc_handle` 0) inside one range of a type-7 packet whose NVSP message has channel type 0 | the guest completed it with status 1 (2 of 2); that the type-7 NVSP message carries channel type 0 for data rather than 1 is **derived**, not shown to matter |
| The frames the guest sent in this run carry the MAC the host answered to `OID 0x01010101` (`02:48:57:00:00:01`) as source when the kernel's own stack sent them (an IPv6 router solicitation, ethertype `0x86dd`, 70 bytes, destination `33:33:00:00:00:02`) | observed |
| The guest's frames carry no frame check sequence | derived (the smallest frame seen is 60 bytes, the minimum without one) |

Guest-side limits the host chose, not observed: the data message cap (16 KiB), the frame limits (14 to 9014 bytes) and the host
to guest frame limit (a frame must fit a 1728-byte receive section after the 44-byte header, so at most 1684 bytes). A real host
would use larger receive sections for 9000-byte frames; the guest's 4096-page receive buffer would allow them.

Still unread: the per-packet-information types (ignored on purpose), the RSC/LRO and checksum-offload paths (nothing was offered,
so none should appear), and the guest's behaviour on a frame addressed to a MAC other than the one it was told. Whether the kernel
registered the net device is **not** shown by its console in this run (no `eth0` or netvsc registration line; see
`docs/vmbus-storage-plan.md`, "Netvsc stage 3").
