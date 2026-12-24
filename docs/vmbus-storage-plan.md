# Plan: VMBus synthetic SCSI (storvsc) and network (netvsc) devices

Written 2026-12-19. Design note only: nothing here has been built or run, no partition was started, nothing was downloaded
and no file was created in the repository other than this page. Scope: the two VMBus devices a Windows guest needs
(`docs/windows-guest-plan.md`, path E and stage 5 and 7) and that a Linux guest uses when it has no virtio
(`docs/linux-guest-plan.md`). Companion pages: `docs/vmbus-observed.md` (generic VMBus layer, observed in Microsoft binaries and
on a live Linux guest) and `docs/sources.md`.

**The short answer.** No source available to this project specifies the storvsc or netvsc packet layouts. The `primarysource`
catalogue has no VMBus document and no `MS-RNDIS`; the layouts exist in the Linux guest drivers (not read) and in Microsoft's host
drivers (not read). What we do have is a live guest, the WSL2 kernel, that contains both drivers. Because **hvmkit is the
host**, that guest will send us its half of every exchange: the cheapest honest way to learn the layouts is to offer the channel,
log every packet the driver writes, and answer one message at a time. Section 3 lists what has to be observed.

## 1. What was read, and how

All through `primarysource` unless a line says otherwise. A hit that only appeared in a search result is marked "hit only": it was
not read, and nothing below depends on its content.

| Ref | How | What it gave |
|---|---|---|
| `openspecs_search` "storvsc synthetic SCSI VMBus" | search | No VMBus document. Hits: `openspecs:MS-VSOD§3.2.2`, `MS-VSOD§3.2`, `MS-RSVD§3.2.5.5.5`, `MS-RSVD§2.2.4.8` (all hit only): the shared virtual disk protocols over SMB, not storvsc |
| `openspecs:MS-RSVD§2.2.4.7` (SVHDX_TUNNEL_SCSI_REQUEST) | read | A Microsoft-documented SCSI-request-in-a-message layout over SMB2: CDB length, CDB buffer (16 bytes), SRB flags, data transfer length. **A different protocol.** It shows what such a structure carries; it is not the storvsc layout and must not be used as one |
| `openspecs_search` "Remote NDIS RNDIS message set", `openspecs_search` "REMOTE_NDIS_INITIALIZE_MSG" (exact), `openspecs_outline` `MS-RNDIS` | search, outline | **No result**; the outline call answers `no specification MS-RNDIS`. `openspecs_docs` "RNDIS" lists 0 RNDIS entries (the list is alphabetic from MC-BUP; only its first page was returned). `MS-ERREF§2.3.1` returned for the NDIS offload status names (hit only) |
| `openspecs_search` "VMBus channel offer ring buffer GPADL", "Hyper-V virtual machine bus VSP VSC synthetic device" | search | No VMBus document. `MS-HVRS` (Hyper-V remote storage on SMB3 shares: virtual disk files on a share, hit only) is about where a VHD lives, not how a guest sees it |
| `msdocs:hyperv-generation§whats-the-difference-in-device-support` | read | Product description: generation 2 replaces IDE with a virtual SCSI controller, the legacy network adapter with a synthetic one, needs no PCI bus, PIC, PIT or super I/O; synthetic adapter gives network boot over IPv4 and IPv6 |
| `msdocs:hyperv-add-vmnetworkadapter§-islegacy`, `msdocs:msvm-virtualsystemsettingdata§properties` | search hits only | The legacy versus synthetic adapter exists as a setting; "VMBus Pipe" and "Hyper-V Socket" are named as a setting's values. No wire content |
| `msdocs_search` "Hypervisor Top Level Functional Specification", "...VMBus" | search | No TLFS page (consistent with `docs/sources.md` S6). `docs/sources.md` S4 and S10 record that the TLFS 6.0b PDF is a local copy outside the catalogue; **it was not consulted for this page**, and VMBus is not specified in it as far as `windows-guest-plan.md` records |
| `tianocore_search` "Hyper-V VMBus storvsc synthetic" | search | `no sections matched`. `tianocore:driver-guide/20_scsi_driver_design_guidelines/.../2015_implementing_extended_scsi_pass_thru_protocol` and `tianocore:driver-guide/25_network_driver_design_guidelines/253_simple_network_protocol_implementations` (hits only): the interfaces a firmware storage or network driver ends in. No VMBus driver for firmware is described |
| `info_search` "hyperv vmbus storvsc netvsc" | search | `no sections matched` (the catalogue's Linux documentation family is not served by this session's MCP, `docs/sources.md` S12) |
| WSL2 kernel `C:\Program Files\WSL\tools\kernel` | **read-only, in memory** (gzip payload expanded by a short script kept in the session scratchpad; nothing written to disk, nothing copied) | Section 2 |

## 2. Is there a real guest with the drivers? Yes (measured 2026-12-19, read-only)

The kernel is the 6.6.87.2 WSL2 image already described in `docs/linux-guest-plan.md`. Searching the expanded image, and its
embedded configuration (`IKCFG_ST`), for strings and byte patterns:

- Configuration lines present: `CONFIG_HYPERV=y`, `CONFIG_HYPERV_STORAGE=y`, `CONFIG_HYPERV_NET=y`, `CONFIG_SCSI=y`,
  `CONFIG_BLK_DEV_SD=y`, `CONFIG_SCSI_LOWLEVEL=y`, `CONFIG_HYPERV_UTILS=y`, `CONFIG_HYPERV_KEYBOARD=y`, `CONFIG_FB_HYPERV=m`
  (also `CONFIG_HYPERV_VSOCKETS=y`, `CONFIG_SCSI_VIRTIO=y`). So both drivers are built in: no module disk is needed.
- Driver strings present, which prove the code is linked in (not that it works against us): `drivers/scsi/storvsc_drv.c`,
  `storvsc_on_io_completion`, the module parameters `hv_storvsc.storvsc_ringbuffer_size`, `.storvsc_max_hw_queues`,
  `.storvsc_vcpus_per_sub_channel`, `.ring_avail_percent_lowater`, `.logging_level`; `drivers/net/hyperv/netvsc.c`,
  `netvsc_drv.c`, `netvsc_connect_vsp`, `netvsc_init_buf`, `netvsc_device_add`, `rndis_filter_device_add`, `dump_rndis_message`,
  the module parameters `hv_netvsc.ring_size` and `.debug`.
- Message-type names present as trace-event strings, which settles the **names** of the sets the netvsc driver uses (not the
  numeric values): the netvsc-level names `NVSP_MSG_TYPE_INIT`, `NVSP_MSG1_TYPE_SEND_RNDIS_PKT`,
  `NVSP_MSG1_TYPE_SEND_RNDIS_PKT_COMPLETE`, `NVSP_MSG2_TYPE_SEND_NDIS_CONFIG`; the RNDIS names `RNDIS_MSG_PACKET`,
  `RNDIS_MSG_INDICATE`, `RNDIS_MSG_INIT`, `RNDIS_MSG_INIT_C`, `RNDIS_MSG_HALT`, `RNDIS_MSG_QUERY`, `RNDIS_MSG_QUERY_C`,
  `RNDIS_MSG_SET`, `RNDIS_MSG_SET_C`, `RNDIS_MSG_RESET`, `RNDIS_MSG_RESET_C`, `RNDIS_MSG_KEEPALIVE`, `RNDIS_MSG_KEEPALIVE_C`.
  The storvsc driver's own operation names did **not** show up as strings; its message set is not named by anything we read.
- Failure strings that will make the first runs readable: `hv_vmbus: Failed to establish GPADL`, `hv_vmbus: Unable to connect
  to host`, `Invalid icmsg negotiate`, `rndis msg_len too small: %u`, `nvsp_rndis_pkt_complete error status: %x`, `Ring buffer not
  empty after closing rndis`, `Resetting invalid storvsc_max_hw_queues value to default.`
- Device class GUID byte patterns (mixed-endian, as the offer carries them) found in the expanded image, two hits each:
  `ba6163d9-04a1-4d29-b605-72e2ffb1dc7f` and `f8615163-df3e-46c5-913f-f2d2f965ed0e`; the shutdown GUID
  `0e0b6031-5213-4934-818b-38d90ced39db`, which a real guest bound in `docs/vmbus-observed.md`, was searched as a control and
  also has two hits. The two candidates were typed from memory and **the search only shows the bytes exist**: that the first is
  the synthetic SCSI class and the second the synthetic network class is an inference from where they sit (in one table, about
  40 bytes apart, a few hundred bytes before the shutdown entry) and from the drivers' names. It becomes an observation when a
  guest probes a channel offered with one of them (stage S0 and N0). `docs/vmbus-observed.md` says class GUIDs found "by
  searching for remembered values" are medium confidence at best; these are no better.

Not read: the driver source. `docs/sources.md` S5 stays "not read yet". This page does not need it, and the observation route
below is preferred because it needs no copying and cannot go stale against the kernel we actually boot.

## 3. What is known and what is missing, per device

### 3.1 The part that is already in hand (both devices)

From `docs/vmbus-observed.md` and `crates/hvmkit-vmbus`: the channel-management messages (offer, open, GPADL header and body,
close, teardown), the offer layout, the ring layout, the packet header and trailer, the packet types (6 inband, 7 transfer pages,
9 GPA direct, 0xb completion), signalling in both directions (the guest signals with HvSignalEvent, fast form, connection id from
the offer, observed on 6.6.87.2). Integration components already run over it against a real guest: heartbeat, time sync and
shutdown. A storage or network device is another offer plus a different payload on the same rings.

### 3.2 storvsc (synthetic SCSI)

| Item | Status |
|---|---|
| Device class GUID | Candidate bytes exist in the WSL2 kernel (section 2); role inferred, not observed. Not in any catalogue |
| Transport | A VMBus channel; the guest opens it with the ring GPADL as for any channel. Known from the generic layer |
| Payload carried | SCSI over the ring. The existence of the CDB and an SRB-style request is evidenced by one kernel string, `field "vm_srb->cdb" at drivers/scsi/storvsc_drv.c:1797` (a bounds-check string), and by the Microsoft SMB-tunnelled analogue `MS-RSVD§2.2.4.7`. **The storvsc request layout itself is not in any source we have** |
| Packet types used for data | Expected: GPA-direct (type 9) with a GPA range list for the data buffer, completions (type 0xb) from the host. Not observed for storvsc. The ring writer in `hvmkit-vmbus` writes only a fixed 16-byte header (data offset 2), and GPA-direct packets carry a range list between header and payload; the reader returns whole packets without parsing it |
| Version negotiation | Expected: a protocol version exchange before use, with an initialization bracket. **No value, no field and no message name was read**; the kernel strings give no storvsc operation names. All of it needs observation |
| Sub-channels | The kernel has `storvsc_max_hw_queues` and `storvsc_vcpus_per_sub_channel`, so more than one channel per controller exists. The host-side request-sub-channels exchange is among the VMBus message types `docs/vmbus-observed.md` lists as "not decoded" (18 to 26). First stage: one channel, one vCPU |
| Unit and LUN addressing, device identification, capacity, block size | Carried in SCSI responses (INQUIRY, READ CAPACITY, MODE SENSE are named in the kernel's SCSI strings). Which are sent to the host and how the target/LUN pair is encoded in the request: needs observation |

The SCSI command layer (what a CDB means, the INQUIRY and READ CAPACITY data, sense data) is the SCSI standard, which the
`primarysource` catalogue does not serve (T10 is not among its families); it must be taken from a source before the response
builders are written, or confirmed by what the Linux SCSI midlayer accepts. Unconfirmed until then.

### 3.3 netvsc (synthetic network)

| Item | Status |
|---|---|
| Device class GUID | Same position as for storvsc |
| Two layers | Names of both are observed in the kernel: an NVSP-level message set (init, NDIS config, receive and send buffer set-up, RNDIS packet send and its completion) and, carried as the payload of `SEND_RNDIS_PKT`, the RNDIS message set (section 2 for names). Numeric type values, field layouts, version values and which NVSP messages are mandatory: **not in any source we have** |
| RNDIS | The Microsoft specification `MS-RNDIS` is **not in this catalogue** (no document of that name; section 1). RNDIS is also defined in Microsoft's own Windows driver kit documentation and in the USB class specifications, none of which this project has read, so every RNDIS field, status code and object identifier (OID) is unconfirmed here. A guest also queries NDIS object identifiers (MAC address, link status, packet filter, offload capabilities): which ones it asks, in what order, is an observation |
| Data path | Receive and send buffers shared through GPADLs (named by `netvsc_init_buf`); packets reference them with transfer-page ranges (type 7) and inband messages. The existing ring code does not parse transfer-page ranges |
| Offloads, VF/SR-IOV, RSS, sub-channels | Out of scope: the host must advertise nothing it does not implement. What "advertising nothing" means for the guest's capability queries is an observation, and a possible failure point |
| What the network connects to | Decision: nothing is approved. The approved envelope is "no disk or network" (`AGENTS.md`). Until the owner says otherwise a netvsc device could at most loop back (answer ARP and nothing else, or discard frames) |

### 3.4 Firmware (Windows' boot path)

A generation-2 style boot needs UEFI firmware that itself has VMBus storage and network drivers (the product description,
`msdocs:hyperv-generation§whats-the-difference-in-device-support`, says the boot disk is a SCSI disk and the network adapter
boots over IPv4 and IPv6). The `tianocore` catalogue has no hit for such a driver (section 1), so whether the firmware we
can get contains one is **unconfirmed**; that belongs to `docs/windows-guest-plan.md`, not this page.

## 4. Observations needed from a real guest (the exact field list)

The WSL2 kernel has both drivers (section 2). For each item the observation is made on the **host side**: the monitor already
reads the guest's send ring, so a logging channel that records every packet the driver writes, with the transaction id, the
type, flags and payload as hex, answers it without reading the driver source. Nothing below needs a disk or a network: the
first answers come from what the driver sends before any I/O.

Common to both:

1. The class GUID the driver binds (does the Linux guest probe our offer; the console line from `hv_vmbus` or the SCSI/net
   subsystem). Also the instance GUID rules and what `user_data` in the offer must contain, if anything (the 120 bytes are zero
   in the integration-component offers).
2. The ring sizes the guest asks for (`storvsc_ringbuffer_size`, `ring_size` are the module parameters, defaults unknown to us) and
   the downstream offset, to size memory.
3. Whether the guest wants a monitor id or a dedicated interrupt for these channels. Integration components worked with a dedicated
   interrupt and no monitor (`docs/vmbus-observed.md`); a storage channel is a heavier user, so confirm.
4. Which VMBus messages beyond 14 to 17 the guest sends around the channel (sub-channel requests): types 18 to 26 are not decoded.
5. Whether the guest expects the host to initiate anything (as the host does for the integration components) or only responds.

storvsc, per message the guest sends:

| # | Field to observe | Why |
|---|---|---|
| S-a | The first packet the guest writes after open: packet type, flags, transaction id, payload length, payload bytes | It is the first message of the set; its operation code and size fix the header layout |
| S-b | The structure of the protocol version message and what reply makes the driver continue: version number encoding, accepted flag, any status field | Negotiation |
| S-c | The properties query and its reply: fields the driver reads (number of sub-channels, path id, target id, max transfer size, flags such as a request for multichannel) | Gives target/LUN addressing and the transfer limit |
| S-d | The layout of an execute-SRB request: operation code, SRB status fields, path/target/LUN encoding, CDB length, CDB (16 bytes?), data-in/out direction, data transfer length, sense-buffer length | Core of the device. Observe with INQUIRY first |
| S-e | The GPA range list in a GPA-direct packet: header (length, offset) then page numbers; what happens for a transfer that starts mid-page | Needed to find the data |
| S-f | The completion reply: SRB status, SCSI status, data transfer length actually done, sense buffer; the size the driver demands, the transaction id echo | Needed for the driver to complete the command |
| S-g | The remove-device and reset messages the guest sends, and the bus-reset handling | Needed for clean shutdown and error recovery |
| S-h | Whether the driver issues commands other than INQUIRY, TEST UNIT READY, READ CAPACITY, MODE SENSE, REPORT LUNS, READ and WRITE during probe | Sets the first stage's command set |

netvsc, per message:

| # | Field to observe | Why |
|---|---|---|
| N-a | The first NVSP message: type value, version numbers offered by the driver, reply fields | NVSP version negotiation |
| N-b | The NDIS version message and the config message (MTU, capabilities bits) | What the guest announces |
| N-c | The receive-buffer and send-buffer set-up: GPADL handle, buffer id, section table in the reply (count, entry sizes, offsets), and the completion that must come back | The data-path memory |
| N-d | The RNDIS initialization message and reply: version fields, max transfer size, packet alignment, `max packets per message`; how it is carried (inside which NVSP message, with which transaction id) | Start of the RNDIS layer |
| N-e | The queries and sets that follow: the OID values, the order, and which are fatal when a reply is an error | The minimum NDIS object set |
| N-f | A data message: RNDIS packet header, per-packet info offsets, how an Ethernet frame is placed, and the matching send-completion; receive path: how the host indicates a frame (transfer-page range versus inband) | Both directions |
| N-g | Keepalive and halt: whether the driver sends keepalive and the timeout it expects | Link liveness |

If the guest cannot reach a state without a host reply the host does not yet produce, the exchange stops at that point and the
observed sequence up to it is still the answer to the questions before it. The integration-component KVP run (`docs/vmbus-observed.md`)
is the precedent: the guest opened the channel and never read; that is a result, not a failure of the method.

## 5. How it fits `hvmkit-vmbus`

What exists (`crates/hvmkit-vmbus/src`, all pure, no partition): `Host::new(Vec<Offer>)` with offers fixed at construction;
`Host::handle` for channel messages; `Host::rings(relid)` returning `(guest send ring, guest receive ring)`; `Ring::read` returning
whole packets, `Ring::write` (inband) and `Ring::write_packet(type, transaction id, flags, payload)`; `PageMemory` as the memory
trait; caps of 256 GPADLs and 256 channels.

| Need | Where it lands | Change |
|---|---|---|
| A channel offer for a storage or network device | `Offer::new(class, instance, relid)` already exists | Add the two class constants next to the integration-component ones **after** the first observation confirms them; nothing in the library changes |
| A device model per channel | A new pure crate or module with a trait of the shape "take one received packet, return packets to write" over a `PageMemory` and a backing store, parallel to how `hvmkit-virtio` models devices over `GuestMemory`. Not yet a crate: do not create one until the first observation is recorded | New code, after S-a and N-a |
| GPA-direct packets (type 9) | `ring.rs` reads whole packets. The caller needs a parser that splits the range list from the payload and a way to read and write the described guest pages through `PageMemory` | New parse function and tests; `Ring::write_packet` fixes the data offset at 2 (8-byte units), which a completion for a GPA-direct packet may not need but a host-initiated GPA packet would |
| Transfer-page packets (type 7), netvsc | As above, for the receive and send buffers set up with GPADLs | Needs `Host::gpadl_pfns` of buffer GPADLs that are **not** rings; the host already stores every completed GPADL |
| Sub-channels | Offers are static and `Host::handle` has no case for sub-channel requests | A later row; stage 1 is one channel |
| Signalling | The monitor already writes the guest's interrupt through the same path as the integration components | No new mechanism; a storage device completes many commands, so the "one signal per reply" observation should be re-tested under a burst |
| Caps | Host-chosen caps on guest-chosen state (`AGENTS.md`) | Any new per-channel queue depth, buffer count and request size is a new cap: choose it, say it is the host's choice, test it fails first |
| Concurrency | The device model is called from the monitor's event loop | A storage request that blocks on a file would block every vCPU; keep the first backing store in memory (section 7) |

## 6. Staged plan

Each stage ends in a check that can fail. Everything marked "guest run" needs the owner's word in chat that session; none is
approved by this page. The envelope is one partition, at most 2 vCPUs, 256 MiB, 60 s, **no disk or network** (`AGENTS.md`): the
storage stages need a disk and so need an explicit extension of the envelope, which this page asks for (section 11, D-S1). An
**in-memory** disk is the smallest extension: it is not a file and not a partition on the host.

### 6.1 Storage (storvsc)

| Stage | Adds | Check | Needs |
|---|---|---|---|
| S0 | Offer one channel with the candidate SCSI class GUID; accept open and GPADL; read what the guest writes and log it; send nothing | Guest console shows the storage driver probing (or not, which refutes the GUID); first packet recorded as hex (S-a) | Guest run; nothing else |
| S1 | Decode the first message and answer the negotiation (S-b) | Driver proceeds to the next message, or prints an error that names the reason | Observation S-b |
| S2 | Initialization bracket and properties reply (S-c) with one target, one LUN, one channel | Driver registers a SCSI host; console shows a device-found line | S-c |
| S3 | Execute-SRB with the commands of S-h, answered from a fixed device description: INQUIRY, TEST UNIT READY, REPORT LUNS, READ CAPACITY(10 and 16), MODE SENSE; no data blocks yet | A disk of the declared capacity appears (`/sys/block`, visible from the guest init's output on the console) | SCSI standard reads |
| S4 | READ with a GPA-direct data buffer (S-e), from an in-memory backing store | The guest reads sector 0 and prints a checksum equal to the host's | Backing store trait (section 7) |
| S5 | WRITE, SYNCHRONIZE CACHE, read-back after write | A guest write is visible in a second read, and in the host's backing store | |
| S6 | Error paths: out-of-range LBA, an unsupported opcode (CHECK CONDITION with sense data), bus reset, remove | The guest sees an I/O error, not a hang; reset clears the queue | S-g |
| S7 | Multiple outstanding commands (queue depth above 1), burst signalling | A parallel read test against the in-memory store with no lost completion | Cap chosen |
| S8 | A file-backed store, read-only first | Same checks as S4 against a named file the owner approved | Owner decision D-S2 |
| S9 | Sub-channels (only if S7 shows a need) | Throughput; none needed for correctness | Types 18 to 26 decoded |
| S10 | Windows: the Windows boot disk presented, with an inbox storvsc | Windows Setup sees the disk | `windows-guest-plan.md` stage 7; firmware that boots |

### 6.2 Network (netvsc)

| Stage | Adds | Check | Needs |
|---|---|---|---|
| N0 | Offer one channel with the candidate network class GUID; log the guest's first packets; send nothing | Driver probes (console line); first packet recorded (N-a) | Guest run |
| N1 | NVSP init reply and version choice (N-a); NDIS version and config (N-b) | Driver proceeds to buffer set-up | N-a, N-b |
| N2 | Receive and send buffer set-up (N-c): complete the GPADLs and reply with the section tables | Driver proceeds to RNDIS init | N-c |
| N3 | RNDIS initialize (N-d) and the first queries and sets (N-e), a fixed MAC address, link up | A network interface appears (guest prints its name and MAC); the sequence of OIDs is recorded and every one has an answer or a recorded refusal | `MS-RNDIS` or the guest's own bytes |
| N4 | Send path: RNDIS data message from the guest, completed; frames handed to a sink | Guest sends an ARP request; the host records the frame and its length, and the guest does not stall on completion | N-f |
| N5 | Receive path: host indicates a frame (an ARP reply to the guest's request, built by the host) | The guest's ARP table (or `ip neigh` output) shows the answer | N-f |
| N6 | Keepalive, halt, reset | A clean `ip link set down` and re-up; no leaked buffers | N-g |
| N7 | A real network attachment | None approved. Needs a decision on what the guest may reach (D-S3) | Owner |
| N8 | Windows netvsc | Windows sees an adapter | `windows-guest-plan.md` |

## 7. Backing-store abstraction (no disk is approved; no file is proposed)

The device model must not know where bytes live. Shape (a design, not code):

- A trait for a block store: capacity in sectors, logical and physical sector size, `read(lba, count) -> bytes`,
  `write(lba, bytes)`, `flush`, and a read-only flag the SCSI layer reports (write-protect in MODE SENSE). Errors are a small
  closed set (out of range, medium error, write-protected, device failure) that the SCSI layer maps to sense data.
- Implementations in order:
  1. **Memory store**: a `Vec<u8>` of a stated size (for example a few MiB), contents generated by a function of the LBA so a read
     checks itself without any file. Needed for S0 to S7. It is the only implementation this page proposes building now.
  2. **Fault store** wrapping another store: fails the Nth request, delays, returns short data: for S6.
  3. **Read-only file store**: opens a file the owner names, never creates it, never writes to it. Requires D-S2. Raw image first;
     whether to read a VHDX (`MS-VHDX` is in the catalogue, only a search hit was seen for this page, nothing was read) is a separate
     later decision.
  4. **Read-write file store** (a copy-on-write overlay in memory over a read-only base, or a file the owner provides): separate
     decision, because a guest write must never land in a file nobody agreed to change.
- Caps (host's choice): maximum request size and maximum outstanding requests; the existing 128 MiB block-request cap in
  `hvmkit-virtio` is not a reference value for the guest to be offered, since the guest's limit comes from the properties reply.
- A shared store with `hvmkit-virtio`'s block device is possible if the trait is placed in a crate both can use; whether to share
  is a layout decision (`docs/layout.md`) and is left open. It must not make `hvmkit-vmbus` depend on `hvmkit-virtio`.
- Do not name or create any image file in this repository or on the host from this page.

## 8. Test plan, using the real WSL2 guest

Principles: pure tests first, one guest run per question, break the code once and watch the test fail.

1. **Pure tests, no guest.** A fake guest that writes packets into a `SparseMemory` ring (as `hvmkit-vmbus` tests already do) and
   asserts the host's reply. Every stage adds the packets observed in the previous guest run as recorded fixtures, written as hex in
   the test source (small, ours, no Microsoft or Linux bytes copied beyond the few fields we observed).
2. **Guest observation runs (S0, N0).** Same harness as `crates/hvmkit-monitor/tests/linux.rs` (the shutdown and KVP tests are the
   template); the initramfs init prints what the SCSI or network subsystem shows (`/proc/scsi`, `/sys/block`, `ip link`); the
   host log records every packet. The module parameter names in section 2 (for example `hv_storvsc.logging_level`) can raise the
   guest's own logging on the kernel command line; whether the parameters have an effect is unconfirmed.
3. **Stage-by-stage guest runs.** One new message type per run. The success line is the guest console, as for `hv_utils`
   (`Shutdown request received`). A run that ends at the deadline with no new line is the answer "the driver is waiting for
   something we did not send" and the recorded sequence is the next stage's input.
4. **Regression.** Heartbeat, time sync and shutdown must still run in the same guest with the new offers present
   (`shutdown_request_powers_the_guest_off`), since the storage channel shares the connection and the ring signalling.
5. **Negative tests (hardening).** A guest that sends a GPA-direct packet with a range list longer than the packet, a transfer past
   the end of the store, an unknown opcode, a completion for a transaction that does not exist: every one must give an error
   reply or a drop, never a panic and never an unbounded allocation (`hvmkit-vmbus/tests/hardening.rs` is the pattern).
6. **Windows.** Only after the Linux stages (S10, N8): a Windows guest has its own storvsc and netvsc, which may require
   different protocol versions or fields than Linux's. The Linux-proven subset is the floor and not proof for Windows; each
   Windows requirement discovered is a recorded observation, not an assumption.

## 9. Risks

- **The layouts are not documented to us.** All field-level work depends on observation; a wrong inference that happens to work
  with Linux's driver may fail with Windows' (different version, different optional fields).
- **GUID inference.** If the candidate bytes are not the class IDs, S0 and N0 show no probe. That is detectable: the guest
  console shows nothing and the offer is received but not opened.
- **Version drift.** One kernel (6.6.87.2) and one Windows build observed; other guests may negotiate other versions. Record the
  kernel version beside every observed layout.
- **Unbounded guest-chosen sizes.** Ranges, transfer lengths, queue depth and buffer sizes come from the guest. Each needs a cap and
  a test that fails first.
- **Memory safety through a trusted-ring assumption.** The guest controls the ring; the existing reader already refuses
  inconsistent indices. A GPA range list adds guest-chosen addresses; reading a GPA that is not backed must fail cleanly
  (`PageMemory::read` returns `None`).
- **Completion ordering and lost signals.** The existing signalling was observed with one reply per request; a storage burst has not
  been tested. Under-signalling hangs the guest's I/O.
- **A blocking backing store inside the monitor loop** stalls every vCPU; keep stores non-blocking until the monitor has an I/O
  thread (not designed).
- **Licensing.** The Linux drivers are GPL-2.0. This plan uses their behaviour on the wire, not their code. If the source is ever
  read for protocol facts (D-S4), record paraphrase only, as `docs/sources.md` S5 requires.
- **Windows boot needs more than the two devices** (firmware, interrupts, timers; `docs/windows-guest-plan.md`). A working Linux
  storvsc rehearsal does not mean Windows boots.
- **Network exposure.** A network device is a path out of the sandbox. No attachment is approved; the first stages must have a
  sink, not a link.

## 10. Unconfirmed claims

1. That `ba6163d9-04a1-4d29-b605-72e2ffb1dc7f` is the synthetic SCSI class and `f8615163-df3e-46c5-913f-f2d2f965ed0e` the synthetic
   network class: bytes found in the WSL2 kernel, role inferred from table position, not observed on a guest.
2. That storage requests travel as GPA-direct packets and network data uses transfer pages and inband messages (from the packet
   types known to the generic layer and the kernel's function names; no packet seen).
3. That storvsc has a protocol version negotiation and an initialization bracket, and that the properties query yields sub-channel
   and transfer-size fields. No source read; from general knowledge.
4. That netvsc's NVSP messages are, in order, init, NDIS version, receive and send buffer set-up, RNDIS send; the names of the
   first and last are observed as strings, the middle ones are not.
5. That a guest tolerates a host which answers only the OIDs it asks; and which OIDs it asks.
6. That `MS-RNDIS` exists as a Microsoft Open Specification: not shown by this catalogue; it is not in it.
7. That the kernel module parameters named in section 2 take effect for the built-in drivers on the command line.
8. That a Windows guest's storvsc and netvsc speak a superset of what Linux's does.
9. That firmware with VMBus drivers can be obtained (windows-guest-plan.md).
10. That 8-byte data-offset rounding and the 16-byte header of `Ring::write_packet` suit GPA-direct packets.
11. The SCSI command and sense-data formats (T10 standard not in the catalogue).
12. That the "one HvSignalEvent per reply" behaviour observed for integration components holds under storage load.

## 11. Decisions for the owner (none taken here)

| Id | Question | Default if unanswered |
|---|---|---|
| D-S1 | May a guest run offer a VMBus SCSI channel (S0 onward) and, for S3 and later, expose an in-memory disk? The envelope today says no disk | No run; the pure stages and the fixtures can be prepared only after S0 data exists |
| D-S2 | Which file, if any, may be a read-only backing store, and may a read-write one ever exist | None; memory store only |
| D-S3 | May a netvsc device reach anything beyond a sink | No; N7 stays closed |
| D-S4 | May the Linux `hv_storvsc` and `hv_netvsc` driver sources, or the host-side Microsoft binaries (`storvsp`, `vmswitch`, read-only in Ghidra, as S1, S8 and S11 were) be read for protocol facts, once the observation route has run out | Observation first; reading a driver only to settle a named field |
| D-S5 | Whether the layouts that are learnt belong in a new crate or in `hvmkit-vmbus` (`docs/layout.md`) | New pure crate after the first layouts exist |

## 12. Biggest gaps

1. No source for the storvsc request/response layout, version numbers or operation codes.
2. No source for the NVSP layer (names are observed in the kernel, values are not) and `MS-RNDIS` is not in the catalogue.
3. The class GUIDs are inferred from bytes in the kernel, not observed on a probe.
4. The ring code has no GPA-direct or transfer-page packet parsing, no sub-channels, and offers are fixed at construction.
5. No approved disk or network: nothing past S0 and N0 can run without the owner.
6. Windows needs more than these two devices, and firmware that has its own VMBus drivers.

## Observed (2026-12-19, probe runs; detail in `docs/vmbus-observed.md`)

- **Confirmed (bytes seen):** offering `ba6163d9-04a1-4d29-b605-72e2ffb1dc7f` made the guest bind `hv_storvsc`; it sent one 64-byte-payload inband packet (txid `0xfffffffffffffffd`, payload begins `07 00 00 00 01 00 00 00`, rest zero) and, unanswered, failed the probe with -110 about 5 s later. Offering `f8615163-df3e-46c5-913f-f2d2f965ed0e` made the guest open a channel with a 1 MiB ring GPADL and send one 40-byte-payload inband packet, txid 1, payload begins `01 00 00 00 01 00 06 00 01 00 06 00`; the guest then stalled (no timeout line in 60 s) and the integration components behind it never opened. Ring sizes: SCSI 64 pages total (32 + 32), network 256 pages (128 + 128), shutdown probe 8 pages.
- **Inferred (not read from a source):** the first is a version/init request of storvsc and the second an NVSP init with min and max version 0x00060001, because of how they look beside my memory of the Linux drivers. The class names (SCSI, network) follow from the guest binding the two named drivers, which section 2 had only inferred from table position.
- **Unconfirmed:** every field meaning, the reply layouts, the effect of a reply, why netvsc did not time out, and whether the guest ever sends more than one packet before a reply. No responder was written.
- **Consequence for stage S0/N0:** both candidates are the classes of those drivers and a first packet is recorded; any reply needs a source for the layouts, which this page still lacks.

## Stage 1 result (2026-12-19)

`hvmkit_monitor::storvsc::StorvscResponder` answers only the init handshake of `docs/storvsc-from-kernel-image.md` (operation 1,
status 0, txid echoed, descriptor type 6 flags 0; `QUERY_PROPERTIES` with `max_channel_cnt` 0, `flags` 0 and a **chosen**
`max_transfer_bytes` 0x10000). There is no disk, no LUN and no data path. Test:
`cargo test -p hvmkit-monitor --test storvsc_linux -- --ignored --nocapture` (one partition, 1 vCPU, 256 MiB, 45 s, WSL2 kernel).

- **The handshake works.** In 3 consecutive passing runs (a fourth, the first, failed only on an assertion of mine that the
  responder saw no non-inband packet; see below) the host log shows the four txid -3 requests (operations 7, 9 with 0x0602, 10,
  8) each answered with a reply that the ring took, and the guest printed no `probe of ... failed with error -110`. The guest
  printed `scsi host0: storvsc_host_t`: the SCSI host was registered.
- **What the guest did next.** Right after END_INITIALIZATION it sent a type-9 (GPA direct) packet, txid 0xc1,
  length 13 (104 bytes), data offset 5. At payload offset 0 it is `03 00 00 00 01 00 00 00` (EXECUTE_SRB, flags 1), `vm_srb`
  length 0x34, port/path/target/lun 0, cdb_length 6, sense_info_length 0x14, data_in 1, data_transfer_length 0x24, and a CDB
  starting `12 00 00 00 24 00`: an INQUIRY of 36 bytes for target 0 lun 0. The header words between the descriptor and the
  payload (`00000000 01000000 24000000 000e0000 ee48000000000000` in run 1) look like a GPA range list of one range, byte
  count 0x24, offset 0xe00, page frame 0x48ee; that reading is inferred, not confirmed. The responder does not answer it
  (the note gives no failure `srb_status`), so nothing came back.
- **Then, nothing visible.** No further packet, no `hv_storvsc` message, no `sd` line, no hang report and no console line later
  than about 2 s of guest time appeared in the 45 s of the run (the run ends by its deadline, `Ending` not failed). Whether the
  guest's scan would give up on its own (the command carries `time_out_value` 60 in the driver) was not waited for.
- **Not claimed:** no disk exists, no INQUIRY was answered, and the PF_PACKET/other lines are unrelated. Next stage would be
  answering that INQUIRY, which needs the SCSI INQUIRY layout (T10, not in the catalogue) and the SRB failure/success status
  values and the GPA-direct range layout, none of which is confirmed.

## Netvsc stage 1 result (2026-12-19)

`hvmkit_monitor::netvsc::NetvscResponder` (class `f8615163-df3e-46c5-913f-f2d2f965ed0e`) answers only the NVSP handshake of
`docs/netvsc-from-kernel-image.md`: INIT with a type-0xb completion (INIT_COMPLETE, status 1, version `0x00060001` when the
guest's `min..=max` contains it, else status 0 and version 0), NDIS_CONFIG and NDIS_VER silently (counted), RECV_BUF with
RECV_BUF_COMPLETE (status 1, one section at offset 0, `sub_alloc_size` 1728, `num_sub_allocs` 9709, `end_offset` 16,777,152) and
SEND_BUF with SEND_BUF_COMPLETE (status 1, `section_size` 6144). The section sizes are **chosen** (the guest's own defaults, which
satisfy the note's floor of 0x43 and the 16 MiB bound), not observed on a real host. **There is no RNDIS**: the type-9 (GPA direct)
packets that carry every RNDIS control message are counted and dropped, and no `RNDIS_PKT_COMPLETE` is sent. **No NIC exists.**
Test: `cargo test -p hvmkit-monitor --test netvsc_linux -- --ignored --nocapture` (one partition, 1 vCPU, 256 MiB, 45 s, WSL2 kernel).

Two runs, identical (a third was not needed):

- **Every NVSP step of the note's sequence was observed in order.** INIT (txid 1, min = max = `0x00060001`) was answered; the
  guest then sent NDIS_CONFIG (txid `0xfffffffffffffffd`, mtu 0x5ea, capabilities `0xac`) and NDIS_VER (6, 30) with no reply;
  then **a GPADL of 4096 pages was created** (`hvmkit-vmbus` accepted it, no cap change needed), then RECV_BUF (txid 2, gpadl
  `0xe1e11`, id `0xcafe`) answered; a GPADL of 255 pages (`0xe1e12`), SEND_BUF (txid 3) answered. Reply bytes written to the ring
  (payload from offset 0x10, run 1): INIT_COMPLETE `02 00 00 00 01 00 06 00 00 00 00 00 01 00 00 00`, RECV_BUF_COMPLETE
  `66 00 00 00 01 00 00 00 01 00 00 00 00 00 00 00 c0 06 00 00 ed 25 00 00 c0 ff ff 00`, SEND_BUF_COMPLETE
  `69 00 00 00 01 00 00 00 00 18 00 00`.
- **The guest accepted all three replies**: no `unable to connect to NetVSP`, no `invalid recv_section_size`, no probe failure line.
  The only netvsc console line is `hv_vmbus: registering driver hv_netvsc`.
- **The next packet is the first RNDIS message.** Type 9 (GPA direct), flags 1, txid 4, data offset 5, length 10 (80 bytes): range
  count 1, one range of byte count 0x18 at byte offset 0x88 in page frame `0x60fd` (the RNDIS INITIALIZE request, 0x18 bytes, as the
  note says), then the NVSP message `6b 00 00 00 | 01 00 00 00 | ff ff ff ff`: SEND_RNDIS_PKT, channel type 1 (control), send-buffer
  index `0xffffffff`. The responder counted it in `rndis_dropped` and sent nothing. The guest then wrote no further packet and
  printed no further network line in the rest of the 45 s (the run ends by its deadline, not failed); the note predicts it waits
  without a timeout for the RNDIS INITIALIZE_C.
- Counters, both runs: `packets 6, init_accepted 1, ndis_config 1, ndis_ver 1, recv_buf 1, send_buf 1, rndis_dropped 1`, nothing else.
- **Not claimed:** no NIC, no MAC, no link. The RNDIS request's bytes in the guest page were not read (the probe records only the
  ring); a RNDIS layer would need the host to read the page at `0x60fd` (guest memory access from the responder, which the
  `ProbeResponder` trait does not offer: `on_packet` sees ring bytes only) and to write INITIALIZE_C into the receive buffer
  (`0xe1e11`) and announce it with a type-7 packet. That is the next blocker.

## Storvsc stage 2 (absent target) result (2026-12-19)

Scope: `crates/hvmkit-monitor/src/storvsc.rs` only. **No guest was run**; everything below is unit-tested bytes, not an
observation, and no real-guest test was changed.

- **`answer_srb(packet, &mut dyn GuestWrite) -> Option<Reply>`** is a pure function. It parses the type-9 packet of
  `docs/storvsc-from-kernel-image.md` 10.1 (rangecount must be 1, `range.len` at most `MAX_DMA_BYTES` = 0x10000,
  `range.offset` below 4096, the frame-number array must fit before the vstor packet, every address computed with checked
  arithmetic and planned **before** the first write, so an overflow on page 2 writes nothing on page 1) or a type-6 packet with no
  data, requires operation 3, writes the data through `GuestWrite`, and only then returns the completion (type 11, flags 0,
  txid echoed, 64-byte payload). `None` means "do not answer": untrusted packet, a command that must carry data has no buffer, or
  a write failed. That is deliberate: a zero-byte INQUIRY completion makes a phantom disk (10.3 fact 3), and the guest's
  command timer never fires, so silence is a hang and not a wrong answer.
- **Answers** (payload offsets as in 10.7; byte 12..14 = `34 00` is set in all three although only A lists it, the guest does not
  read it): INQUIRY (0x12) -> A: `srb_status` 1, `data_transfer_length` 36, DMA `7F 00 00 00 1F` then 31 zero bytes (shorter if
  `range.len` is shorter); REPORT LUNS (0xA0) -> D: `srb_status` 1, `data_transfer_length` 8, DMA 8 zero bytes; every other opcode,
  an empty CDB included, and a type-6 command with no data -> C: `srb_status` 0x20, everything else 0. No present LUN is ever
  reported.
- **Tested exact vectors**: A = `01 00 00 00 | 00*8 | 34 00 01 00 | 00*8 | 24 00 00 00 | 00*36` (64 bytes; DMA of 36 bytes at
  `0x48ee * 4096 + 0xe00` for the observed packet `pfn 0x48ee, offset 0xe00, len 0x24, txid 0xc1`); C = same with byte 14 = `20` and
  bytes 24..28 = 0; D = same as A with bytes 24..28 = `08 00 00 00`. Also tested: a transfer across two pages (16 + 20 bytes), a
  short buffer, rangecount 0/2/0xffffffff, offset 4096/0xffffffff, an array too short for the range, every truncation of a valid
  packet, data offset past the packet, operation not 3, packet types 0/7/11/0xffff, `range.len` of 0x10001/0x7fffffff/0xffffffff,
  the cap itself, `pfn` of `u64::MAX`, `1 << 52` and `(u64::MAX >> 12) + 1` (the top valid frame is accepted), a failing writer
  (first and second write), and 5000 mutated packets that must not panic.
- **Wiring status: wired to the vmbus memory access, not exercised on a real guest.** While this was written the other agent added
  `ProbeResponder::on_packet_with_memory` and `ProbeMemory` to `hvmkit-vmbus`. `StorvscResponder::with_absent_target()` (factory:
  `absent_target_factory_with_shared_stats`) implements it and routes `EXECUTE_SRB` (type 9, and type 6 with operation 3) through
  `answer_srb` over `ProbeMemory::write_gpa`; a failed write or a refused packet is counted in `dropped_srb`, an answer in
  `answered_srb` (included in `replies()`). `with_guest_write` does the same with any writer for `on_packet`. The default
  responder, used by `tests/storvsc_linux.rs`, is unchanged (stage 1: `EXECUTE_SRB` dropped), so the real-guest test still runs
  stage 1; a stage 2 real-guest run needs that test pointed at the absent-target factory, which is for the coordinator. Tested
  against `SparseMemory` through `ProbeMemory` (INQUIRY bytes land at `0x48ee * 4096 + 0xe00`; an unbacked page yields no reply).
- **Still unconfirmed** (from 10.8): that a real host answers an absent target this way. That a type-11 completion is accepted
  was listed here too; the guest has since accepted it for `srb_status` 1 ("Storvsc stage 2 guest result" below; the `0x20`
  completion was not exercised).

## Netvsc stage 2 result (2026-12-19)

Scope: `hvmkit-vmbus` (probe memory access), `hvmkit-monitor` `netvsc.rs` and `tests/netvsc_linux.rs`. Two real-guest runs (one
partition at a time, 1 vCPU, 256 MiB, 45 s, the WSL2 kernel); logs kept outside the repository. A third was not needed.

- **API change (additive).** `hvmkit_vmbus::probe::ProbeResponder` gained a defaulted `on_packet_with_memory(&mut self, packet,
  &mut ProbeMemory)` that calls `on_packet` unless overridden, so existing responders compile unchanged. `ProbeMemory` offers
  `read_gpa(gpa, len)`, `write_gpa(gpa, bytes)`, `gpadl_pfns(handle)` and `write_gpadl(handle, offset, bytes)`; each moves at
  most `MAX_PROBE_MEMORY_BYTES` (64 KiB), one call makes at most `MAX_PROBE_MEMORY_OPS` (64) operations, a wrapping range, an
  unbacked page, an unknown handle and a range past the end of a GPADL are `MemoryError`s, never panics. `Ring::write_packet_at`
  writes a packet with a chosen data offset, and a type-7 reply is written with data offset `3 + range count` (past the
  transfer-page header and ranges); every other type keeps 2. `Probe::poll` receives the GPADL table of the `Host`. `vm.rs` and
  `services.rs` needed no change: `Host::poll_probes` already runs over the monitor's guest memory.
- **`NetvscResponder` now answers RNDIS control requests.** It reads the request from the type-9 packet's ranges (each range is
  `len u32, offset u32, pfn u64 * ceil((offset + len) / 4096)`; this covers both the netvsc form of one pfn per range and the
  storvsc form of one range with a pfn array), builds the response, writes it to section `n mod 16` (1728-byte sub-allocations)
  of the receive buffer GPADL of the last `RECV_BUF`, and returns a type-7 packet then the completion. Reply bytes, payloads from
  ring offset 0x10, `req_id` 1: INITIALIZE_C `02 00 00 80 34 00 00 00 01 00 00 00 00 00 00 00 01 00 00 00 00 00 00 00 01 00 00
  00 00 00 00 00 08 00 00 00 00 40 00 00 00 00 00 00 00 00 00 00 00 00 00 00` (52 bytes: status 0, version 1.0, flags 1, medium
  0, 8 packets per message, 0x4000 transfer size, alignment 0); type-7 packet payload `fe ca 01 00 01 00 00 00 <len u32>
  <section offset u32> 6b 00 00 00 01 00 00 00 ff ff ff ff 00 .. 00` (set id `0xcafe`, sender-owns 1, one range, 40-byte NVSP
  message) with flags 1 and a host transaction id from `0x1000`; completion `6c 00 00 00 01 00 00 00` plus 32 zero bytes with the
  guest's transaction id. Values for QUERY, SET and the other answers are in the module notes of `netvsc.rs`; every one is
  **chosen**, not seen on a real host (MAC `02:48:57:00:00:01`, frame size 1500, link up, 1 Gbit/s, no offload, `0xc00000bb` for
  "not supported", which is from memory and unconfirmed). An inband (type 6) `SEND_RNDIS_PKT` (a frame in a send-buffer section) and a
  type-9 one of channel type 0 are only completed with `{0x6c, 1}`; there is no frame path.
- **Unit tests on the fake platform** (`SparseMemory`): every answer's bytes against the note's checks, the section ring over a
  receive buffer of non-adjacent pages, two request forms across a page, and hostile packets (no ranges, nine ranges, zero length,
  offset 4096 and `u32::MAX`, oversize length, over the 0x2000 request cap, a short pfn array, a pfn of `u64::MAX`, `1 << 52` and an
  unbacked one, a wrong NVSP type, a short NVSP message, a RNDIS length over the ranges or under 12, no receive buffer, a receive
  buffer GPADL too small); 3000 random packets that must not panic with the counters adding up to the packets sent.
- **Run 1 (the sleeper initramfs, no userspace network code).** The guest sent, in order, INIT (answered), NDIS_CONFIG, NDIS_VER,
  the 4096-page GPADL, RECV_BUF (answered), the 255-page GPADL, SEND_BUF (answered), and then nine type-9 packets, **all answered**:
  INITIALIZE, then QUERY `0x00010106`, `0x01010101`, `0x00020216`, `0xfc01020d`, then SET `0xfc01020c`, then QUERY `0x00010114`,
  `0x00010107`, `0x00010203` (counters: `rndis_init 1, rndis_query 7, rndis_set 1, rndis_answered 9, rndis_dropped 0`,
  `rndis_bad_layout 0, rndis_memory_errors 0`, `last_query_oid 0x10203`, `last_set_oid 0xfc01020c`). The guest acknowledged each
  type-7 packet with a type-0xb completion carrying our transaction id. After the ninth answer **no further packet arrived** for the
  rest of the run: the probe had finished. The only console line about the network was `[    1.269915] hv_vmbus: registering driver
  hv_netvsc`. No `eth0` line, no failure line (`unable to connect`, `Fail to set offload`, `invalid recv_section_size`). The kernel
  prints nothing when a net device registers, so run 1 alone does not show one.
- **Run 2 (the net-sender initramfs, which brings `eth0` up with `SIOCSIFFLAGS` and sends a frame once a second).** The same ten
  answered requests, then a **tenth RNDIS request: SET `0x0001010e`** (packet filter, sent by the driver only when the interface
  is opened; request length 0x20, answered with status 0), then **52 inband `SEND_RNDIS_PKT` packets** of channel type 0 (data),
  send-buffer section 0, size 0x68 in the observed one, each completed. Counters: `packets 77, rndis_init 1, rndis_query 7,
  rndis_set 2, rndis_answered 10, data_completed 52, rndis_dropped 0, last_set_oid 0x1010e`. The console again printed only
  `[    1.310243] hv_vmbus: registering driver hv_netvsc` about the network. **Conclusion, stated precisely:** the guest's `hv_netvsc`
  probe completed against these answers, registered a network device that user space could open as `eth0` (the opened interface
  produced the packet-filter SET and data packets), and transmitted frames into our send buffer. **That is a NIC in the sense of a
  guest-visible interface only**: no console line says so, the frames were not read or checked (the responder discards them), nothing
  was received by the guest, and the link state, MAC and MTU the guest settled on were not read back.
- **Not done:** no host-to-guest frame (RNDIS PACKET in the receive buffer), no read of the send buffer, no inspection of the
  guest's view (`ip link` or `/sys`), no NVSP version other than 6.1, no sub-channels, no RNDIS HALT or keepalive handling beyond
  completing the packet.
- **Next blocker.** A frame path: read the guest's frames from the send-buffer section named by an inband `SEND_RNDIS_PKT` (needs
  the send buffer's GPADL and the RNDIS PACKET layout of the guest-to-host direction, which the note records only for host to
  guest) and write RNDIS PACKET messages into receive-buffer sections announced by type-7 packets (layout in the note, section 6).
  Reading the guest's own view of the interface needs an initramfs that prints it.

## Storvsc stage 2 guest result (2026-12-19)

Test: `cargo test -p hvmkit-monitor --test storvsc_linux storvsc_absent_target_is_answered -- --ignored --nocapture` (the
responder is `StorvscResponder::absent_target_factory_with_shared_stats`; one partition at a time, 1 vCPU, 256 MiB, 45 s, the
WSL2 kernel, no disk, no network). Two runs gave the same result (logs kept outside the repository); the stage 1 test
(`the_guest_completes_the_storvsc_handshake_against_a_responder_with_no_disk`) was run once more after the test file was
refactored and behaved as in "Stage 1 result" (INQUIRY counted in `dropped_kind`, no reply, nothing further from the guest).

- **The type-11 completion worked.** The guest sent 32 `EXECUTE_SRB` packets (type 9, flags 1, txids `0xc1` to `0xe0`) and the
  responder answered every one with a type-11, flags-0 completion that the ring took (32 of 32 `written`, `answered_srb` 32,
  `dropped_srb` 0, probe `replies_dropped` 0, `replies_deferred` 0, `memory_failures` 0). Each next command was sent only after
  the previous completion, so the guest accepted the completions as completions (the 10.8 item 6 question: **observed**, for
  `srb_status` 1 on INQUIRY and REPORT LUNS; the `0x20` completion was never exercised by this guest).
- **The scan, as sent.** For each of the **16 targets** (port 0, path 0 to 7, target 0 and 1, lun 0, in that order, path-major) the
  guest sent exactly two commands: an INQUIRY (CDB `12 00 00 00 24 00`, 36 bytes into pfn `0x48ee` at offset `0x600` or `0x800`)
  and then a REPORT LUNS (CDB `a0 00 00 00 00 00 00 00 10 00 00 00`, allocation length 4096, into pfn `0x47bf` at offset 0). The
  INQUIRY completion carried `data_transfer_length` 36 and the REPORT LUNS one 8. **The guest sent REPORT LUNS although the
  INQUIRY said "version 0, qualifier 3"** (10.7 A had left this open, 10.8 item 3), and **no INQUIRY for lun 1 followed**. No
  other opcode (no TEST UNIT READY, no READ CAPACITY, no MODE SENSE) was ever sent.
- **What the guest printed.** After `scsi host0: storvsc_host_t` (1.06 s of guest time) nothing about SCSI: no `scsi 0:0:t:l`
  line, no `sd` line, no `Direct-Access`, no error, timeout, abort or hung-task line. The last console line is at 1.46 s
  (`hv_utils: TimeSync IC version 4.0`); the run ended by its deadline, `Ending` not failed. After the last REPORT LUNS
  completion (txid `0xe0`) the guest wrote no further packet. No command hung: every request had its completion.
- **Not claimed:** no disk, no LUN, no device node exists. That the scan found the absent target "absent" rather than not looking
  at the answer is inferred from the absence of any device line. A real Hyper-V host's answer was not observed.
- **Review fixes carried by this run** (the run above is the first with them): a receive ring with no room for a reply now defers
  it instead of dropping it (`ProbeStats::replies_deferred`, `backpressure_polls`); the memory caps are per poll as well as per
  call (`PollBudget`, `budget_limited_polls`) and every refusal is counted (`ProbeStats::memory_failures`, by reason, in
  `RunReport::probe_stats` and the probe report); `Ring` fences around its indices and refuses a frame number of 2^52 or more;
  RAM that would overlap the device windows is refused (`VmError::RamOverlapsMmio`); `answer_srb` looks at the data range only
  for INQUIRY and REPORT LUNS. `write_gpadl` and `answer_srb` can leave the first page written when a later page is unbacked
  (documented, tested). `answered_srb` counts completions produced, not completions the guest's ring took; read the probe's
  `replies_dropped` beside it.

## Netvsc review fixes (2026-12-19)

A read-only review of `netvsc.rs` found no host-memory escape; the findings were guest-side hangs and writes into guest-owned
memory. All of the findings below were fixed in the responder and in `hvmkit-vmbus` (additively) and each has a unit test. Finding
numbers are the review's; #9, #11 and #12 were not part of this work (#9 was optional).

| # | Finding | Fix | Tests (`netvsc::tests` unless noted) |
|---|---|---|---|
| 1 | `RECV_BUF` handle never validated | with memory access the GPADL must exist and have at least `RECV_RING_PAGES` (7) pages, else `RECV_BUF_COMPLETE` with `NVSP_STATUS_FAIL` (2, **unconfirmed**; the guest compares only with 1), the old buffer forgotten, `recv_buf_refused` counted. Without memory (`on_packet`) nothing can be checked and the handle is taken as before; `write_gpadl` still bounds every write | `a_recv_buf_whose_gpadl_is_unknown_or_too_small_is_refused_and_forgets_the_old_buffer`, `a_second_recv_buf_replaces_the_first_and_its_id_is_echoed_as_the_set_id` |
| 2 | GPADL lookup host-wide | `Host::poll_probes` hands a probe only the GPADLs created for its own channel, minus the channel's ring GPADL (`GpadlTable` in `host.rs`; `GpadlLookup` is unchanged, so every implementor still compiles) | `hvmkit-vmbus` `a_responder_cannot_write_to_its_rings_or_to_another_channels_gpadl`, `the_probe_gives_the_responder_memory_and_the_gpadl_table`; `host_scope::a_recv_buf_naming_the_channels_ring_or_another_channels_gpadl_is_refused` (a real `Host`) |
| 3 | section ownership untracked | in-flight bitmap over the 16 sections plus a txid-to-section map; set when the type-7 packet is published, cleared by the guest's completion of that host txid (`HOST_TXID_BASE` + n); no free section means a counted refusal (`rndis_no_section`) | `a_section_stays_the_guests_until_it_completes_the_type_7_packet` (also the more-than-16-unconsumed-replies gap) |
| 4 | error paths sent nothing | every type-9 error (layout, memory, no handle, no free section) still returns `{0x6c, 1}` (`rndis_error_completed`) if the packet asked for it, else `rndis_dropped` | `hostile_type_9_packets_are_completed_and_counted`, `without_a_receive_buffer_or_with_a_bad_one_the_answer_is_not_written_but_the_packet_is_completed`, `errors_with_a_missing_completion_flag_are_dropped_not_completed` |
| 5 | re-INIT and revoke | `INIT` and every `RECV_BUF` reset the receive buffer, rotation, bitmap and map (`INIT` also the send handle); `REVOKE_RECV_BUF` 0x67 and `REVOKE_SEND_BUF` 0x6a clear their handle, are counted and get no reply. The numbers are confirmed in `docs/netvsc-from-kernel-image.md` section 4; their layout and completion flag are not, so no image reading was needed or done | `a_new_init_resets_the_session`, `a_send_buf_and_the_revokes_are_tracked_counted_and_unanswered` |
| 6 | data-channel completions in `rndis_answered` | counted in `rndis_data_completed` | `halt_data_and_unknown_messages_are_only_completed` |
| 7 | completion without the flag | the `{0x6c, 1}` is sent only if flags bit 0 is set (`completions_not_requested` otherwise); the INIT, `RECV_BUF` and `SEND_BUF` replies are the guest's wait target and are unconditional | `a_packet_without_the_completion_flag_gets_no_completion` |
| 8 | constant set id | the `u16` at payload 8 of the accepted `RECV_BUF` is echoed | `a_second_recv_buf_replaces_the_first_and_its_id_is_echoed_as_the_set_id` |
| 9 | distinct INIT failure status | not done: the note has no other value | none |
| 10 | `rndis_query`/`rndis_set` before the OID is read | counted after the OID read | `a_truncated_query_or_set_is_not_counted_as_one` |
| 13 | doc table wording about ranges | `docs/netvsc-from-kernel-image.md` section 3 now separates the one-page 16-byte form from the VMBus `(len, offset, pfn x pages)` form | none (documentation) |

Existing tests changed because they pinned a defect: `halt_data_and_unknown_messages_are_only_completed` (counters `(2, 2, 0)` for
completed-only, answered, dropped, now `(1, 1, 1, 0)` with the data-channel counter); `hostile_type_9_packets_get_no_reply_and_are_counted`
(now `..._are_completed_and_counted`: one `{0x6c, 1}` per packet instead of none, and the reason counters sum to `rndis_error_completed`
instead of `rndis_dropped`); `without_a_receive_buffer_or_with_a_bad_one_...` (the failing packets are completed, not silent);
`sections_rotate_over_a_receive_buffer_of_non_adjacent_pages` (the guest now completes each type-7 packet, else the 17th is refused);
and in `hvmkit-vmbus`, `the_probe_gives_the_responder_memory_and_the_gpadl_table`, which asserted that the responder could see the
channel's own ring GPADL (`Some(16)`) and now asserts `None` for the ring and for another channel's GPADL and `Some(4)` for one of
its own. `netvsc_linux.rs` gained a sleeper-initrd variant and an `accounted() == packets` assertion; nothing was removed from it.

Real-guest result (WSL2 kernel 6.6.87.2, one partition at a time, 1 vCPU, 256 MiB, 45 s deadline, no disk, no network; logs in the
session scratchpad, not in the repository):

| Run | packets | rndis answered | sections released by a guest completion | data_completed | errors (bad layout, memory, no section, refused) |
|---|---|---|---|---|---|
| `net_sender_initrd` | 77 | 10 (1 init, 7 queries, 2 sets) | 10 (unmatched 0) | 52 | 0, 0, 0, 0 |
| `sleeper_initrd` | 23 | 9 (1 init, 7 queries, 1 set) | 9 (unmatched 0) | 0 | 0, 0, 0, 0 |

Both runs ended by the deadline, not failed. No `RECV_BUF` was refused and no packet was dropped. The console shows
`hv_vmbus: registering driver hv_netvsc` and no line that names a net device (no `eth0`, no `netvsc` registration, no link line).
**No NIC is claimed.** With the sender initrd the guest wrote 52 inband `SEND_RNDIS_PKT` packets after the probe and the packet-filter
SET, which a driver sends only after it has registered and opened a device, but the console never says so; with the sleeper the
probe ran to its ninth answer (last query `0x10203`) and sent nothing more.

## Netvsc stage 3 (2026-12-19)

The frame path, bounded: `crates/hvmkit-monitor/src/netvsc.rs` reads the guest's data packets and delivers the frames to a sink,
and publishes frames the host injects. Library only (the CLI installs no responder); no network, no bridge, no NIC on the host.
Facts for the guest-side layouts are in `docs/netvsc-from-kernel-image.md` section 12.

**Guest to host.** A `SEND_RNDIS_PKT` of channel type 0 is a data packet. Inband (type 6) the RNDIS `PACKET_MSG` is read from the
send buffer GPADL: the section index must be below `pages * 4096 / 6144` (170 for the guest's 255-page buffer), the size from 44
(a RNDIS header) to 6144, every product checked, through the new `ProbeMemory::read_gpadl` (one operation per page, bounded like
`write_gpadl`). In a type-9 packet the message is the concatenation of the ranges (20 ranges of up to 5 pages, 16 KiB in all).
`parse_rndis_data` takes `msg_len`, `data_offset` and `data_len` and refuses everything that does not leave a frame of 14 to 9014
bytes wholly inside `msg_len` and after the header; per-packet information is ignored. A frame goes to every `FrameSink`: the
link's `SharedSink` (a `CountingSink`: frames, bytes and the `FrameSummary` {dst, src, ethertype, length} of the last 16, never
the payload) and, if given, `NetvscResponder::with_sink`. Every data packet, good or malformed, is completed with `{0x6c, 1}` if
it asked, and counted once in an outcome counter (`rndis_data_completed`, `data_completed`, `completions_not_requested`), so
`accounted() == packets` still holds; detail counters give the reason (`data_malformed` and `data_bad_layout`,
`data_not_packet_msg`, `data_frame_too_short`, `data_frame_too_long`, `data_bad_section`, `data_unreadable`).

**Host to guest.** `NetvscLink::inject_frame` (or `NetvscResponder::inject_frame`, the same queue) queues a frame of 14 to 1684
bytes in a queue of 64 and refuses, counted, a shorter or longer frame or a 65th. The new additive hook
`ProbeResponder::on_poll(&mut ProbeMemory) -> Vec<Reply>` (default: nothing) is called at the end of every
`Host::poll_probes` pass of an open channel when no reply waits for ring room; the replies take the same path as a packet's
(`MAX_REPLIES_PER_PACKET`, the poll's memory budget, the pending queue, the signal). The responder wraps each queued frame in a
`PACKET_MSG`, writes it into a free section of the receive ring (the ownership bitmap of the review fixes) and publishes a
type-7 packet. With no receive buffer or no free section the frame stays queued (`inject_no_buffer`, `inject_no_section`, once per
poll); a failed write drops that frame and stops the poll (`inject_write_errors`). The guest's completion frees the section;
its status is counted (`inject_completed_ok`, `inject_completed_other`, `last_inject_status`).

Tests (`netvsc::tests` in `crates/hvmkit-monitor/src/netvsc.rs` unless noted): `a_frame_in_a_send_section_reaches_the_sink_with_its_macs_and_ethertype`,
`a_send_section_is_checked_against_the_buffer_the_guest_registered`, `malformed_rndis_data_is_counted_by_reason_and_completed`,
`parse_rndis_data_returns_only_a_frame_wholly_inside_the_message`, `inband_data_without_memory_or_a_send_buffer_is_completed_and_counted`,
`an_unbacked_send_page_is_unreadable_not_a_panic`, `a_frame_in_gpa_direct_ranges_reaches_the_sink`,
`hostile_gpa_direct_data_is_completed_and_bounded`, `data_packets_without_the_completion_flag_get_no_completion_but_are_read`,
`the_default_sink_keeps_the_last_sixteen_frames_and_a_custom_sink_sees_every_frame`,
`inject_frame_refuses_what_cannot_be_delivered_and_counts_each_refusal`, `the_inject_queue_holds_sixty_four_frames_and_refuses_the_sixty_fifth`,
`an_injected_frame_is_wrapped_in_a_packet_msg_in_a_free_section_and_published`, `a_guest_completion_with_another_status_is_counted_as_such`,
`with_every_section_in_flight_a_frame_stays_queued_and_the_poll_is_counted`, `queued_frames_are_delivered_in_order_across_polls_as_the_guest_completes_them`,
`no_receive_buffer_keeps_the_frame_queued_and_a_revoke_stops_delivery`, `a_failed_write_drops_the_frame_without_leaking_the_section`,
`a_new_init_forgets_in_flight_frames_but_keeps_the_queue`, `what_the_guest_sends_can_be_sent_back_as_a_received_frame`,
`data_and_injection_garbage_never_panics_and_counters_stay_consistent` (4000 mixed operations, invariants on every step), and
`host_scope::an_injected_frame_reaches_the_guests_ring_through_a_real_host` (a real `Host`). In `hvmkit-vmbus`
(`tests/probe_on_poll.rs`): `the_default_on_poll_originates_nothing`, `a_reply_originated_by_on_poll_reaches_the_guest_without_any_guest_packet`,
`more_than_the_per_poll_reply_cap_is_truncated_and_counted`, `on_poll_is_not_asked_while_a_reply_waits_for_ring_room`,
`read_gpadl_follows_the_page_list_and_refuses_what_leaves_it`, `read_gpadl_refuses_a_pfn_that_is_not_an_address_and_an_unbacked_page`,
`read_gpadl_counts_one_operation_per_page`. Two mutations were made once and reverted to see the tests fail (the send-section bound
`<` to `<=`, the frame cap `> 9014` to `> 9015`); each failed its test. No existing assertion was changed.

Real-guest run (WSL2 kernel 6.6.87.2, `net_sender_initrd`, one partition, 1 vCPU, 256 MiB, 45 s, no disk, no network; log in the
session scratchpad, not in the repository), `netvsc_linux::the_guests_frames_reach_the_sink_and_an_injected_frame_is_completed`:

| Item | Value |
|---|---|
| packets | 79, `accounted()` equal |
| frames reaching the sink | 52 (3306 bytes), 0 malformed, 0 unreadable; the same 52 inband packets as the stage-2 run |
| last 16 frames | 15 of ethertype `0x88b5`, 60 bytes (the init's own, dst `02:00:00:00:00:02`, src `02:00:00:00:00:01`) and 1 of `0x86dd`, 70 bytes, dst `33:33:00:00:00:02`, src `02:48:57:00:00:01` (the MAC the host answered; an IPv6 router solicitation from the kernel's own stack). 3306 bytes over 52 frames leaves 186 bytes above 60 per frame, so the earlier 36 frames held more IPv6 traffic; only the last 16 are kept, so they are not itemized |
| ARP, DHCP | none seen in the retained frames |
| injected | an ARP request (broadcast) and one `0x88b5` frame, both queued and published (`inject_published` 2), both completed by the guest with status 1 (`inject_completed_ok` 2, `inject_completed_other` 0, `last_inject_status` 1), no section left in flight |

What the guest did with the injected frames could **not** be observed: the init is a hand-built ELF with no shell, `ip`, busybox
or `/proc/net/dev` reader, and nothing new was built. The console shows `hv_vmbus: registering driver hv_netvsc` and no line that
names a net device. **No NIC is claimed.** What the run does show: the init's `sendto` on the interface it looked up as `eth0` delivered
frames to the host, the kernel's own IPv6 frames carry the MAC the host answered as source, and the guest completed the injected
frames with the success status; that is strong evidence of a registered device, not a console confirmation.

## A read-only disk for a Linux guest (2026-12-23)

Until this change a Linux guest could get no disk: under the Linux profile the responder ignored an attached disk and
answered every command as an absent target, and the Windows profile (the one that served a disk) does not answer the
guest's 64-byte `BEGIN_INITIALIZATION`. `StorVsp::with_linux_disk` now serves the disk under the Linux profile, with the
handshake replies unchanged; `linux_disk_probe` offers it as a channel, and `run --linux-disk <path>` is the flag (the
Linux dialect, the default; the file is opened read-only). The default and the Windows-shaped wire bytes are unchanged.

`crates/hypervkit-storvsp/tests/linux_traffic.rs` replays the guest's side from the notes; only the first handshake
packet and the first INQUIRY of it have been observed, and the rest is read from the kernel image or the standard forms.
**Since then one real run had a Linux guest read this disk's partition table** (at `6a827f1`, no file system mounted and
no file data read; `docs/linux-disk-real-run-2026-12-23.md`). The test that showed it starts one partition (1 vCPU, 256 MiB,
45 s), reads the host's `WSL2` kernel file, and serves an 8 MiB disk held in memory, so it opens no disk file and has no
network:

`cargo test -p hypervkit-monitor --test storvsc_linux a_linux_guest_reads_the_read_only_disk -- --ignored --nocapture`

The run report carries no disk counters for this channel; the evidence is the guest's `sda: sda1` line.
