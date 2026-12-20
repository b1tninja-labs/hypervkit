# Ghidra findings: guest `vmbus.sys` and `hvsocketcontrol.sys` (Hyper-V sockets, version negotiation, rescind)

Written 2026-12-19. Read-only reverse engineering in Ghidra through the MCP (project `hyperv`): `/vmbus.sys` (guest VMBus bus
driver, KMDF, 709 functions, image base `0x140000000`) and `/guest/hvsocketcontrol.sys` (76 functions, file version
10.0.26100.10068 per its version resource). Companion of `docs/ghidra-hvsocket-findings.md` (callbacks 6 and 7 of
`hvsocket.sys`). Nothing was run, patched, renamed, commented or saved; no symbol server or PDB was used. No decompiler text is
reproduced: only constants, small layouts and short evidence summaries in my own words.

Process facts (playbook section 7 item 10). `analysis_status` said `analyzed:true` for both programs. `vmbus.sys` had a working
call graph. `hvsocketcontrol.sys` returned no callees, so, as the coordinator's note said, I ran `run_analysis` once on it
(1 ms, function count stayed 76; callees worked afterwards). That is the only edit to the project copy. For `vmbus.sys` I ran one
read-only inline script that decompiled all 530 functions it enumerated into a text file in the session scratch folder
(outside the repository, not kept); I then searched that text. A second read-only script listed UTF-16 strings of
`hvsocketcontrol.sys`. Both scripts used only getters. No refusal by Ghidra or a safeguard occurred.

Confidence words: **high** = read directly in code or data, unambiguous; **medium** = read, with one inference step; **low** =
inferred or pattern-matched. Addresses are virtual addresses in the named image. "Memory" means a recollection of Linux headers,
not read in this session; such statements are marked and must not be treated as sources.

## 1. Guest message numbers seen in `vmbus.sys`

The host-to-guest dispatcher is `0x140013654` (reached with a message pointer and its length; refuses below 8 bytes). The type is
the first dword. Handlers and minimum lengths it enforces:

| Type (dec) | Handler | Min length | Role (by behaviour) | Confidence |
|---|---|---|---|---|
| 1 | `0x140013cd0` | checked by `0x1400146e0` | CHANNELMSG offer | high |
| 2 | `0x140014020` | 0x0c | rescind channel offer, relid at +8 | high |
| 4 | `0x140013904` | none | all offers delivered | high |
| 6 | `0x140013f14` | 0x14 | open result: relid +8, open id +0xc, status +0x10 | high |
| 10 | `0x140013a0c` | 0x14 | GPADL created: relid +8, GPADL +0xc, status +0x10 | medium |
| 12 | `0x140013b20` | 0x0c | GPADL torn down | medium |
| 15 | `0x14001423c` | 0x10 | version response (copied, at most 0x14 bytes) | high |
| 17 | `0x14001411c` | none | unload response | high |
| 23 | `0x140030324` | 0x2c | **Hyper-V socket connect result** (section 4) | high |
| 24 | `0x140030200` | 0x10 | modify-channel response: relid +8, status +0xc | medium |

Anything else is refused with `0xC000000D`. Guest-to-host messages built in this binary (builder `0x140013600(bus, size, type)`):
type 3 (8 bytes, request offers), 5 (0x9c, open), 7 (0x0c, close), 11 (0x10, GPADL teardown), 13 (0x0c, relid released),
14 (0x28, initiate contact), 16 (8, unload), 22 (0x10, modify channel), **21 (0x38, Hyper-V socket connect request)**.

## 2. Version negotiation, guest side (supports W3, U12)

| Fact | Address | Evidence | Confidence |
|---|---|---|---|
| The guest offers versions from a table of nine dwords (`major<<16 | minor`) at `0x14001af40`: **6.0, 5.3, 5.2, 4.1, 4.0, 3.0, 2.4, 1.1, 0x0000000d**. It **starts at 6.0**. This build has **no 5.1 and no 5.0** entry. The last dword equals the host's own last list entry in `hvworker-vmbus` (`13`). | table `0x14001af40`; walker `0x1400142dc` | bytes read with `read_memory`; loop bound 9 read in code | high (bytes), medium (that the ninth is deliberately probed) |
| One INITIATE_CONTACT per attempt, size 0x28: version +8, target VP +0xc (0), interrupt page +0x10 **only below 3.0** (zero otherwise), **feature flags +0x14 only from 6.0**, monitor page physical addresses +0x18 and +0x20 | `0x1400144a8` | field stores read | high |
| Requested feature flags are 0, except when a bus-wide mode byte at bus+0x142 is set: then only the **first three** versions (6.0, 5.3, 5.2) are tried and flags 0x10 are requested. What the mode byte means (restricted or isolated mode is my guess) is not established | `0x1400142dc` | read | low |
| The guest waits for one reply per attempt (event). Reply with `version_supported == 0` (byte +8) maps to status `0xC0000059` (REVISION_MISMATCH) and **the walker moves to the next lower entry**. Any **other** failure ends negotiation with no further try | `0x1400144a8`, `0x1400142dc` | read | high |
| From 2.4 up, byte +9 of the reply (connection state) must be 0; 1 gives `0xC0000468`, any other value `0xC0000185`. A reply shorter than 0x14 bytes fast-fails the guest when the version is 6.0 or more. The negotiated features are the requested flags ANDed with the reply's flags | `0x1400144a8` | read | high / medium for the field name |
| If **every** entry is refused the guest logs, sends an **UNLOAD (type 16, 8 bytes)** and fails bus start with `0xC0000059`. There is no retry loop and no fallback below the table | `0x1400142dc` | read | high |
| The negotiated version is stored at bus+0xa8 and features at +0xac; later code branches on it: `>= 0x10001` extra offer fields, `> 0x20003` target-VP and GPADL changes, `>= 0x40000` offer relid at +0xb6 and others, `> 0x50001` (5.2 or later) the third GUID of the connect request (section 4) | `0x140013cd0`, `0x140030170` | read | high |

Consequences for W3 (ceiling): a host that stops at 5.3 gets a 6.0 INITIATE_CONTACT first; answering `version_supported = 0`
makes this guest retry at 5.3 immediately, so a **ceiling of 5.3 is safe against this guest and costs one round trip**. Do not
refuse by silence: the guest waits on an event and the code shows no timeout in the walker. A host list that **lacks 5.3 and
5.2 but has 5.1 or 5.0** would push this guest down to **4.1**, because 5.1 and 5.0 are not in the guest table. The message
connection id the guest uses at 6.0 was not traced (U12 stays open for that part).

## 3. Offer reception and routing to Hyper-V sockets (U10)

**Offer message layout read by `0x140013cd0`** (offsets from message start), agrees with `docs/vmbus-observed.md`: class GUID
+0x08, instance GUID +0x18, flags u16 +0x38, u16 +0x3a (MMIO megabytes in the Linux header; memory), user data 120 bytes +0x3c
to +0xb3, u16 +0xb4, u16 +0xb6, relid u32 +0xb8, monitor id byte +0xbc (0xff if the "monitor allocated" bit of +0xbd is clear),
dedicated-interrupt bit of +0xbe, connection id u32 +0xc0 (from 1.1 up only). The guest validates the flags word against a mask
(`0xdfee`, or `0xdfe8` when feature bit 0x10 was negotiated) from 5.2 up and fast-fails on a stray bit (same constant as
`docs/vmbus-observed.md`; confidence medium: the decompiler's expression for this was awkward).

**The offer-flag bit that routes an offer to Hyper-V sockets is bit `0x2000` of the flags word at +0x38.** Where: the
per-offer routine `0x1400085a8`. It tests, in order: pipe mode (`0x10`) with the class GUID compared against one constant
(`4d12e519-17a0-4ae4-8eaa-5270fc6abdb7` at `0x14001ab08`; role not established) and the ordinary enumerate path (`0x1` or a
sub-channel); then `(flags >> 13) & 1`. **If `0x2000` is clear the offer becomes a normal PnP child device** (WDF child-list
add, a 0xd0-byte description). **If it is set no child device is created**: the guest creates a channel object marked as a
provider channel (allocator `0x140007808`, flag byte 1), opens `\Device\VMBus\<name>` for it with `IoGetDeviceObjectPointer`
and moves its state 1 to 2. Confidence **high** that `0x2000` is the gate (the bit is also copied into the guest's internal
flags at `0x140013cd0`); the name of the bit ("TLNPI provider offer" in Linux headers) is memory. Pipe mode alone (0x10) does not
route to Hyper-V sockets. The offer's instance GUID does not matter to routing (class GUID is not compared for the 0x2000 path).

**Closes the "offer flag bit" open item of `ghidra-hvsocket-findings.md` section 7.**

Delivery to the provider (`hvsocket.sys`): `HvSocketFillInterface` is called once per VMBus device instance in `0x14002e0dc`
(KMDF per-device setup; it also calls `HvSocketProviderStart`). That function then calls **callback 1** of the filled table (the
register call), passing the provider context, the device, `HV_GUID_PARENT` (`a42e7cda-d03f-480c-9cc2-a4de20abb878`, read at
`0x14001a548`), a bus pointer, and a **two-entry table of `vmbus.sys` functions**: entry 0 `0x140008590` (channel close/cleanup)
and entry 1 `0x140030170` (**send connect request**, section 4). It stores **callback 7** in the device context
(`0x14002d964`: +0xa8 function, +0xb0 argument) and **callback 8** in the bus (`0x1400300e4`: +0x4a0 function, +0x498
argument). Callback 7 is invoked by `0x14002df30`, which walks the device's provider-channel list and, for each channel in state
2, takes a reference and calls it with (provider argument, device, **file object of `\Device\VMBus\<name>`**, a pointer to the
offer data) and then advances the state to 3. Callback 8 is invoked by the type-23 handler. **Callback 6 has no caller in
`vmbus.sys`'s decompiled text** (searched for the table slot offset; low confidence for the negative).

Hence the order guest-side from offer to first data: (1) type 1 arrives, size and allow-list checks, duplicate check; (2) the
channel is created and `0x1400085a8` routes it by flag `0x2000`; (3) the provider-channel object is opened by device name and
queued; (4) `0x14002df30` runs (at provider registration and as offers arrive) and calls callback 7; (5) `hvsocket.sys` builds
the connection object from the offer data and, for a guest-initiated connection, calls entry 1 to send type 21; (6) type 23
arrives and callback 8 completes the pending connect; (7) data moves as pipe I/O on the file object (section 5). Steps 4 to 6
are by name and argument shape; I did not trace `hvsocket.sys` back into step 5.

**Late offers.** The offer handler has no state test on "all offers delivered" (type 4): an offer after type 4 goes through the
same path (confidence high for the absence of a gate in `0x140013cd0`, `0x140012b6c`, `0x1400085a8`). **Duplicate rule**
(`0x140012b6c`): an existing channel with the same **instance GUID** and sub-channel index is reused only if it is flagged stale
from an unload; otherwise the new offer is **rejected with `0xC000020E`** and the guest immediately posts a RELID_RELEASED
(type 13) for the **offered** relid. Confidence medium (failure path read, not run). Supports U15: repeated-byte instance GUIDs
are not refused by value, only by duplication.

**Allow-list.** When the bus byte at +0x142 is set (see section 2, meaning unknown), `0x140013bf8` accepts only offers whose
class GUID is in a fixed table (six GUIDs at `0x14001e2d0` and one at `0x14001af78`), unless that bus has the other mode bytes
(+0x143, +0x144) set; others are logged and ignored. The bytes decode (little-endian first three groups) to
`a9a0f4e7-5a45-4d96-b827-8a841e8c03e6`, `ba6163d9-04a1-4d29-b605-72e2ffb1dc7f`, `f8615163-df3e-46c5-913f-f2d2f965ed0e`,
`57164f39-9115-4e78-ab55-382f3bd5422d`, `0e0b6031-5213-4934-818b-38d90ced39db`, `9527e630-d0ae-497b-adce-e80ab0175caf`, and the
separate one `44c4f61d-4444-4400-9d52-802e27ede19f`. I do not name them (names need a string or code path). Notably **no
Hyper-V socket service id and no IC class appears in this list**, so a restricted-mode guest would drop such offers (relevant
only if the mode byte is set on the target guest; unknown). Confidence on the existence of the allow-list: high; on its
trigger: low.

### 3.1 User-data bytes read by callback 7 (partially open)

`hvsocket.sys` callback 7 reads, from its offer pointer P: class GUID at P+0x00, instance GUID at P+0x10, a byte at P+0x3c
(non-zero sets a flag), a byte at P+0x3d (zero: peer is the default; non-zero: the offer carries a peer), an s16 at P+0x3e (then
a VM id lookup path), 16 bytes at P+0x42. **What `vmbus.sys` passes as P is not resolved**, and the two candidate bases differ by
four bytes:

- Base B, P = wire offer minus the 8-byte header (class GUID at message +0x08): the bytes are user-data indexes 8, 9, 10..11 and
  14..29 (the reading in `ghidra-hvsocket-findings.md`). With the Linux header's 4-byte pipe-mode dword at user data 0..3 (memory),
  index 9 is the 6th byte of the pipe user area, which Linux code (memory) uses as the "connection came from the host" byte.
  That fits base B.
- Base A, P = the guest's internal offer record (class GUID at +0x00, flags at +0x28, user data at +0x38; read at `0x140013cd0`):
  the bytes are user-data indexes 4, 5, 6..7 and 10..25.

I could not see which record `0x14002df30` passes: it passes `(a pointer taken from the channel node) + 0x70`, and the node field
it comes from is zeroed at allocation and I did not find its writer. **Status: open**; the user-data layout of a host-initiated
Hyper-V socket offer must come from a Linux or Windows trace (test T6) before R6 commits bytes. Layout tag stays `[unc]`.

## 4. Connect request and connect result (types 21 and 23) - closes the layout part of U10

**Connect request (guest to host), type 21, 0x38 bytes**, built by `0x140030170`:

| Offset | Size | Content |
|---|---|---|
| +0 | u32 | message type 21 |
| +4 | u32 | zero (builder zeroes the allocation; not set by the code) |
| +0x08 | 16 | first GUID argument of the call |
| +0x18 | 16 | second GUID argument of the call |
| +0x28 | 16 | third GUID: from the caller **only when the negotiated version is above 5.1** (5.2 or later); otherwise **all zero** (the default constant at `0x14001a508`) |

Confidence high on size, offsets and the version rule. **Which GUID is the guest endpoint id and which the host service id is
not stated by the binary** (the arguments are unnamed in `vmbus.sys`); Linux headers (memory) order them endpoint then service,
and the result below returns the same pair, which agrees. The third GUID's meaning (silo or partition scope is my guess) is
open.

**Connect result (host to guest), type 23, minimum length 0x2c**, handler `0x140030324`, which calls callback 8 with:
(bus argument, GUID at **+0x18**, GUID at **+0x08**, dword at **+0x28**). So the result layout is: +0 type 23, +4 padding,
+0x08 GUID, +0x18 GUID, +0x28 u32 status. The two GUIDs are the same pair that was sent in the request (pair order swapped in the
callback's argument order, which is why `ghidra-hvsocket-findings.md` saw "a GUID pair"). The status value meaning (0 is success;
others) is **not decoded here**; `hvsocket.sys` consumes it (`ProcessConnectResult` names). Confidence high on layout, medium on
"same pair as the request" (inferred from the callback shape and lookup by GUID pair, not from a value comparison).

Callback 7 and the connect request are separate paths: a **guest-initiated** connect sends type 21 and expects type 23; a
**host-initiated** connection arrives as an offer with flag `0x2000` and no request or result message.

## 5. Pipe-mode channels and ring parameters

- The channel file object is a **pipe-style** device: read and write IRPs (`0x140008de0`) and two IOCTLs (`0x3ec098`,
  `0x3ec09c`; handlers `0x1400071b8`, `0x14000757c`) are accepted **only when the channel's pipe flag (0x10 in its flags) is set**;
  otherwise they are passed down. Confidence medium.
- Open of a channel by a client: IOCTL `0x3ec02e` (8-byte input: ring size and downstream page offset; creates the ring GPADL)
  then `0x3ec034` (0x80-byte input) which builds the **OPEN_CHANNEL (type 5, 0x9c bytes)**: relid +8, open id +0xc (a bus
  counter), ring GPADL +0x10, target VP +0x14 (set to 0 for versions above 2.3), downstream ring page offset +0x18, user data
  120 bytes at +0x1c..+0x93 copied from the first 0x78 bytes of the caller's input. A flag bit in the input's dword at +0x7c selects
  the target VP (input dword at +0x78); a second bit selects the "not-server" polarity stored in the channel (+0x2de). This agrees
  with `docs/vmbus-observed.md` row 5. Confidence high on the OPEN layout, medium on the flag meanings.
- **Ring sizes and the exact pipe-mode dword for a Hyper-V socket channel are chosen by the caller of these IOCTLs, not by
  `vmbus.sys`.** `hvsocket.sys` contains none of the IOCTL constants `0x3ec02e`, `0x3ec034`, `0x3ec098`, `0x3ec09c` (byte search,
  no hit), so the caller is not it. **The ring size for a Hyper-V socket channel is therefore still open**; observed Linux rings
  (`docs/vmbus-observed.md`) are the only data. **U10 ring-size part stays open.**
- OPEN result (type 6) is routed by relid and open id; the open completion callback is invoked with the status.

## 6. `hvsocketcontrol.sys` (U11, registration surface)

| Fact | Address | Evidence | Confidence |
|---|---|---|---|
| Product string "Microsoft Hyper-V Socket Provider Control Driver", 10.0.26100.10068. A **WDM driver** (no KMDF) of 76 functions that imports `hvsocket.sys` (all 16 `HvSocket*` exports) and **no VMBus API at all**. It **does not open or offer any VMBus channel** | resources, imports | strings and imports | high |
| `DriverEntry` `0x14000d078` creates **two device objects** and DOS symbolic links: `\Device\HvSocketSystem` (link `\DosDevices\HvSocketSystem`) and `\Device\HvSocket` (link `\DosDevices\HvSocket`), then calls `HvSocketProviderStart` once per device (two providers). Unload `0x140009c50`; create `0x140009140`; close `0x140009010`; device control `0x1400094c0`. Which of the two creation calls made which device is inferred from the order and from the later "system device only" checks | `0x14000d078`, strings at `0x1400042d0..0x140004360` | high / medium |
| Security: IoCreateDeviceSecure path with `D:P(A;;GA;;;BA)(A;;GA;;;SY)(A;;GA;;;S-1-5-83-0)` (Administrators, System and the virtual-machines group) and a second descriptor `D:P(A;;GA;;;SY)(A;;GA;;;BA)`; a fallback reads device class properties (`Class`, `Security`, `DeviceType`, `DeviceCharacteristics`, `Exclusive`) under `\Registry\Machine\System\CurrentControlSet\Control\Class`, plus names `HvSocketControl`, `AddressInfo`, `Properties` | strings `0x140004390..0x140004720` | strings | high |
| **No registry key for services is read or written by this driver** (no `GuestCommunicationServices`, no service-id value names). Registry use is only the device-class security fallback above | string scan, 48 strings | negative | high for the strings, medium for the conclusion |
| **Create** (`0x140009140`): requires the create disposition `FILE_CREATE` (2) and an extended-attribute buffer parsed by `0x140009e14`. Kind 1 (only on the first device) calls `HvSocketCreateProviderHandle`. Kind 2 calls `HvSocketCreateAddressInfo(provider, vm id, flag, out)`; on the second device the VM id is **derived from a VMBus handle** in the EA by `HvSocketGetVmIdFromVmbusHandle`, on the first device it is given in the EA. The result is stored in the file object (`+0x18` handle, `+0x20` kind) | `0x140009140` | read | medium |
| **IOCTLs** (device type 0x21, access RW, buffered; function numbers 1..8): kind-2 handles accept `0x21c004` UpdateAddressInfo (in at least 0x34 bytes; on the second device only if a caller test `0x140001020` is 0), `0x21c008` UpdatePartitionProperties (at least 0x10), `0x21c00c` UpdateServiceInfo (at least 0x30), `0x21c010` GetServiceInfo (in at least 0x10, out at least 0x18, returns 0x18), `0x21c014` UpdateServiceTable (in at least 8; a leading u32 length must fit the buffer). Kind-1 handles (first device only) accept `0x21c018` UpdateProviderProperties (at least 0x28), `0x21c01c` GetPartitionListeners and `0x21c020` GetPartitionConnections (out at least 0x40; result is `count * 0x38 + 8` bytes; status `0xC0000023` returns the required count). A wrong handle kind or device gives `0xC0000010`/`0xC000000D` | `0x1400094c0`, `0x14000997c`, `0x140009570` | read | high on codes and minimum sizes, medium on role names (taken from the called export) |

So `hvsocketcontrol.sys` is the **user-mode management front end of the provider** (the Hyper-V host compute service or a
tool opens the device and pushes service tables, address info and properties; list calls return listeners and connections). It
is **not** a control channel and carries no wire protocol. **U11: closed for the guest binaries read**: nothing in `vmbus.sys`
or `hvsocketcontrol.sys` opens a static control offer; Windows learns services through the IOCTL surface above and the
registered table, and connections arrive as late offers with flag `0x2000` (medium; the question whether `AF_HYPERV` works with
no table entry at all was not tested and the transient-service finding of `ghidra-hvsocket-findings.md` still stands).

## 7. Rescind and RELID_RELEASED, guest side (supports R5)

| Fact | Address | Confidence |
|---|---|---|
| RESCIND_CHANNELOFFER (type 2, at least 0x0c bytes, relid dword at +8): the guest looks the relid up in the bus channel list under the bus mutex. **Unknown relid: logged and ignored, no reply.** Known: the channel is marked rescinded, its state becomes 3, a pending open is completed with `0xC00002B6`, the pre-built close message is freed, the provider-channel or child device is removed (`0x140008888`), and the offer reference is dropped | `0x140014020`, `0x1400132f0` | high |
| **RELID_RELEASED (type 13, 0x0c bytes, relid dword at +8) is built when the offer is accepted**, not at teardown, so that it cannot fail for lack of memory; it is posted when the channel object is destroyed. I saw the pre-allocation (`channel+0x2d0`) and the immediate send on an **offer that is refused** (duplicate or out of memory); I did not trace the send on a normal teardown | `0x140012b6c` | medium |
| Open-failure and unload paths mark every channel stale; ALL_OFFERS_DELIVERED (type 4) after a reconnect reconciles: channels still stale are rescinded locally | `0x14001411c`, `0x140013904` | medium |
| A late offer is processed like any other (section 3). A guest that has not yet sent REQUEST_OFFERS would see it in its list request; one that has gets it at once | `0x140013cd0` | high (no state gate) |

Compared with `crates/hvworker-vmbus/src/host.rs` (read-only): the host's rule "a relid is not reused before RELID_RELEASED, a
rescinded relid pins a slot, GPADL headers for a rescinded relid are refused, late offers follow ALL_OFFERS_DELIVERED" is
**consistent with this guest**: the guest does answer rescind with a RELID_RELEASED once its teardown is done (medium, see above),
refuses an offer with a duplicate instance GUID while the old one is live and releases its relid at once, and ignores a rescind
for a relid it does not know (so the host's counter for a never-seen offer is the only record). `SUPPORTED_VERSIONS` in
`host.rs` includes 5.1 and 5.0 which this guest never proposes (section 2); harmless.

## 8. U numbers

| U | Status after this read |
|---|---|
| U10 | **Mostly closed.** Closed: the routing bit is `0x2000` of the offer flags; the provider is called through callback 7 per offer and callback 8 per type-23 message; **type 21 is 0x38 bytes and type 23 is 0x2c bytes with the offsets of section 4**; the guest-side order of events (section 3); late offers use the normal path. **Open**: user-data byte base (A or B, section 3.1) and meanings, status values of type 23, meaning of the third GUID of type 21, ring sizes and the pipe-mode dword for these channels (caller-chosen, not in these binaries), end-of-stream encoding (no code in `vmbus.sys` or `hvsocketcontrol.sys` for it; the pipe I/O paths pass data through) |
| U11 | **Closed for the guest binaries (medium).** No static control channel in `vmbus.sys` or `hvsocketcontrol.sys`; the latter is an IOCTL management front end |
| U12 | **Partly closed.** 6.0 is the first guest offer, refusal drops to the next lower entry, features at 6.0 are an AND with the reply, no 5.1 or 5.0 in the guest table. Open: the message connection id at 6.0 |
| U15 | Partly: a duplicate instance GUID is refused; repeated-byte values are not examined by value in the offer path I read (medium) |
| W3 | Evidence supports ceiling 5.3 (section 2) |

## 9. Proposed tests for `hvworker-vmbus` (from these findings)

Tests marked `[unc]` encode a finding that is medium or lower and must carry the tag until a real guest run.

1. **T1 `negotiation_refuses_6_0_then_accepts_5_3`**: host with ceiling 5.3 answers the guest's 6.0 INITIATE_CONTACT with
   `version_supported = 0` and the next INITIATE_CONTACT at 5.3 with 1; the host's recorded version is 5.3 and it never answers 6.0
   with an error state. Replay the guest table order 6.0, 5.3, 5.2, 4.1, 4.0, 3.0, 2.4, 1.1.
2. **T2 `ceiling_without_5_3_and_5_2_drops_to_4_1`** `[unc]`: host list `{5.1, 5.0, 4.1}` receives 4.1 as the next INITIATE_CONTACT
   after 6.0, 5.3 and 5.2 are refused (documents the W3 hazard).
3. **T3 `all_versions_refused_ends_in_unload`** `[unc]`: refuse every proposed version; expect the guest's UNLOAD (type 16) and
   no further INITIATE_CONTACT.
4. **T4 `connection_state_nonzero_is_not_retried`** `[unc]`: a reply with `version_supported=1, connection_state=1` must not be
   followed by another proposal (guest-side behaviour; the host test only checks it never relies on a retry).
5. **T5 `late_offer_flag_2000_is_not_a_child_device`**: builder test for an Hyper-V socket offer: flags have bit `0x2000` set
   and the pipe bit `0x10` set; the message length is 0xc4 and flags are at +0x38; a 6.0-sized offer keeps the connection id at
   +0xc0. Layout tag: the flag bit is high confidence.
6. **T6 `hvsock_offer_user_data_layout`** `[unc]`: two table-driven cases, base A (indexes 4, 5, 6..7, 10..25) and base B
   (8, 9, 10..11, 14..29), asserted against a captured Linux or Windows offer; the case that does not match is deleted when the
   capture exists. Until then the builder must not claim a layout.
7. **T7 `connect_request_roundtrip_0x38`**: parse a type-21 message of exactly 0x38 bytes, GUIDs at +8, +0x18, +0x28; reject 0x37
   and 0x39 bytes? (the guest builds exactly 0x38; the host may accept 0x30 below 5.2 `[unc]`); the third GUID is zero when the
   negotiated version is at most 5.1.
8. **T8 `connect_result_roundtrip_0x2c`**: build type 23 with the same GUID pair and a status dword at +0x28; length is exactly
   0x2c; a result for an unknown pair is ignored by the guest model (no error).
9. **T9 `duplicate_instance_guid_offer_is_released_at_once`** `[unc]`: a host model that offers two live channels with the same
   instance GUID and sub-channel index expects the guest model to post RELID_RELEASED for the second relid immediately; the
   host's `relids_released` counter increments and the relid is reusable.
10. **T10 `rescind_unknown_relid_is_silent`**: rescind of a relid the guest never saw produces no reply; `rescinded_relids`
    stays as the host defines; no counter treats it as an error.
11. **T11 `relid_not_reused_until_released_with_late_offers`**: existing host-side behaviour, extended with the guest model: a
    late offer after ALL_OFFERS_DELIVERED must not take a relid still awaiting RELID_RELEASED; a guest model that sends
    RELID_RELEASED after teardown frees it.
12. **T12 `offer_after_all_offers_delivered_is_accepted`** `[unc]`: encodes "no state gate" (R5), for a real-guest run.
13. **T13 `open_message_layout_0x9c`**: parse an OPEN (type 5): relid +8, open id +0xc, ring GPADL +0x10, target VP +0x14,
    downstream offset +0x18, 120 bytes of user data at +0x1c; for pipe channels the first user-data dword is the pipe mode.
14. **T14 `hvsocketcontrol_ioctl_table`** (documentation test, no host code): a table of the eight codes with their minimum
    input sizes, to stop a later reader inventing a control channel (U11).

## 10. Not found / limits

- No end-of-stream or half-close encoding in these binaries (data and close pass through pipe IRPs).
- No ring-size constant for Hyper-V socket channels; the channel is opened by a caller outside these two images.
- The caller of callback 6 and the meaning of the bus mode byte `+0x142` were not found.
- The exact record passed to callback 7 (section 3.1) is unresolved; `P` is `(node field) + 0x70` and the field's writer was not seen.
- `hvsocket.sys` was not re-read in this pass.
