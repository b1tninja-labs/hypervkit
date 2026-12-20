# Ghidra findings: `hvsocket.sys` (Windows guest), Hyper-V sockets over VMBus

Written 2026-12-19. Read-only reverse engineering of `C:\Windows\System32\drivers\hvsocket.sys` (project `hyperv`, program
`/guest/hvsocket.sys`, 314 functions, image base `0x140000000`) in Ghidra through the MCP. Nothing was run, patched, renamed or
saved; no decompiler text is reproduced here, only constants, small layouts and short evidence summaries in my own words.
`/vmbus.sys` was opened only to decide which side it is on (section 1); `/vmbusr.sys` was not opened. Closes parts of U10 and U11
of `docs/windows-guest-services-plan.md`; **it does not close U10's message layouts** (section 7).

Confidence words: **high** = read directly in code or data, unambiguous; **medium** = read, with one inference step;
**low** = pattern-matched or inferred from names. Addresses are virtual addresses in the image.

## 1. What the binary is, and which side it is on

| Fact | Address | Evidence (own words) | Confidence | U |
|---|---|---|---|---|
| `hvsocket.sys` is an exported-function library (`DllInitialize`, `DllUnload`, 16 `HvSocket*` exports), not a device driver with its own VMBus client | exports `0x1400280dc..0x14002829b`; entry `0x140029010` | The export list is Create/Delete/Update AddressInfo, Create/Delete ProviderHandle, FillInterface, GetPartitionConnections/Listeners, GetServiceInfo, GetVmIdFromVmbusHandle, ProviderStart/Stop, UpdatePartitionProperties/ProviderProperties/ServiceInfo/ServiceTable | high | U10 |
| It imports **no** VMBus kernel client API (no `Vmb*`, no `vmbkmcl`, no ring or GPADL calls, no hypercall or SynIC) | import list, 92 symbols | Imports are only `ntoskrnl` (pools, fast mutexes, AVL tables, IRPs, registry `Zw*`, silo monitor, ETW), `netio` (`NmrRegisterProvider`, `Tl*` defaults, work queues) and `ndis` (compartment id). It is a **NMR transport-layer provider** for the TCP/IP stack's socket interface | high | U10 |
| So the wire protocol (offer, connect-request message, ring framing) is **not in this binary** | n/a | The VMBus side hands this library offers and I/O requests through a callback table; the library never touches a ring | high (negative result) | U10 |
| `vmbus.sys` is the **guest** bus driver and is the consumer of this library | `vmbus.sys` delay-load names at `0x140027704/0x14002771c/0x1400276ec`, dll name `ext-ms-win-vmbus-hvsocket-l1-1-0.dll` at `0x140027732` | It delay-imports exactly `HvSocketProviderStart`, `HvSocketFillInterface`, `HvSocketProviderStop`; it also imports `HvlRegisterInterruptCallback`/`HvlInvokeHypercall` and talks to the host through SynIC (as `docs/vmbus-observed.md` records for the guest). No guest `vmbus.sys` code was read beyond this | medium | U10, U11 |
| The same library is the host-side provider too (names of root-side functions are present) | name table `0x140011ab0` | See section 4: trace names contain both `Root` and `Child` forms | medium | U10 |

## 2. Provider start and the callback interface

| Fact | Address | Evidence | Confidence |
|---|---|---|---|
| `HvSocketProviderStart(ctx, workqueue/IO object, &ctx2, &out handle)` builds one global provider object (0x640 bytes, tag `Vnpi`), four lookaside lists (entry sizes 0x100, 0x150, 0x4c0, 0x1b0), an AVL table, a service table, two security descriptors from SDDL strings, then registers with NETIO (`NmrRegisterProvider`). A second call increments the refcount and returns the same object | `0x140024d80` | read; the provider keeps `ctx` at +0xb0 and a second value at +0x5d8 and later uses them to answer `HvSocketGetVmIdFromVmbusHandle` through an indirect call (so the VM id of a VMBus handle is looked up by **vmbus.sys**, not here) | high / medium |
| `HvSocketFillInterface(table)` writes version **4** (u32) then eight function pointers at +0x08, +0x10 ... +0x40 | `0x14000b4f0` | read | high |
| The eight callbacks (inferred roles): 1 `0x140024d20` -> `0x1400214e0` register an endpoint/service listener (takes service GUID, two contexts, an optional 32-byte peer descriptor; creates an endpoint object with a work queue); 2 `0x140024890` -> `0x14001ff2c` destroy endpoint; 3 `0x140024a60` cancel/close an endpoint with a wait for in-flight work; 4 `0x140024a40` -> `0x14002108c` quiesce an endpoint (sets a stop flag, drains, waits); 5 `0x140024c00` re-enable an endpoint (clears the stop flag); 6 `0x1400248b0` queue a 0x60-byte "new connection" work item built from **four GUIDs and two flag bytes**; 7 `0x140026540` **new channel offer** handler (section 3); 8 `0x140026360` look up a pending connection by a GUID pair and complete it | listed addresses | roles from argument shapes and the trace-name table, not from names in the binary | medium / low |
| Built-in service created at provider start: `999e53d4-3d5c-4c3e-8779-bed06ec056e1` (the rdpkit "VM Session Service" id), with its own SDDL | `0x140024d80` (stack constant), creator `0x140026e88` | read | high for the GUID, medium for "built in" |
| Trace-function names embedded (these are the module's own names for its internals): `VmbusTlXPartRootSetupConnection`, `...RootConnectRequestCompleted`, `...RootCancelConnect`, `...ChildSetupConnection`, `...CloseLPipeForGracefulShutdown`, `...CreatePipe`, `...AcceptPipe`, `...AcceptConnection`, `...ProcessIoRequest`, `...IoRequestCompleted`, `...ProcessNewConnection`, `...NotifyConnectResult`, `...ProcessConnectResult`, `...IndicateReceive`; and `VmbusTlProviderListen/Connect/Cancel`, `VmbusTlConnectionSend/Receive`, `VmbusTlCreateService`, `...CreateTransientService`, `...UpdateServiceTable/ServiceInfo`, `...CreateWildcardDescriptor`, `...UpdateWildcardDescriptorList`, `...GetConnections/GetListeners`, and per-handle socket options | `0x140011ab0..0x140011400` | strings, high for existence; the reading "XPart = cross-partition" is mine | high / low |

## 3. How a connection arrives (offer handling), U10 and U11

Callback 7, `0x140026540`, receives a pointer to the channel offer and a pair of values from the VMBus side. The fields it reads
(offsets from that pointer; I take the pointer to be the offer body **without** the 8-byte message header, because the call
that follows passes pointer+0x10 as the second GUID of the pair, which matches `docs/vmbus-observed.md` "class GUID +0x08,
instance GUID +0x18" shifted by 8; **medium**):

| Offset in offer body (wire-message offset) | Use | Confidence |
|---|---|---|
| +0x00 (msg +0x08), 16 bytes | the offer **class GUID**, passed on as the service id | medium |
| +0x10 (msg +0x18), 16 bytes | the offer **instance GUID**, passed on beside it | medium |
| byte at +0x3c (msg +0x44) | non-zero sets bit 0 of a connection-flags word | medium |
| byte at +0x3d (msg +0x45) | selects the path: zero means the peer is **not named in the offer** and the peer is one of the well-known ids (below); non-zero means the offer carries peer identity. Reads like "connection initiated by the other partition" but that label is mine | low-medium |
| s16 at +0x3e (msg +0x46) | when the byte at +0x3d is set: if `< 1` the VM id is looked up in the provider's own address table (`0x14001978c`, the entry flagged as the local/parent record) and flags gain `4`; if `>= 1` the 16 bytes at +0x42 (msg +0x4a) are the peer VM id and are looked up by id (`0x140019aa8`), flags gain `8|4` | low-medium |

Reading the three offsets against `docs/vmbus-observed.md` (user data of 120 bytes at msg +0x3C): they are user-data bytes 8, 9,
10..11 and 14..29. In the Linux offer user-data layout that the plan quotes from memory, "conn from host" is a single byte in the
same area; the Windows offsets above do not contradict it, but **nothing here confirms the Linux layout**.

What the handler then does: allocates a connection object, takes a reference on the offered channel object, and calls the
connection-creation routine `0x14001ce04` with (peer id, local id, flags). If the offer names no peer the **peer defaults to the
`HV_GUID_CHILDREN`-valued well-known id and the local id to the zero (wildcard) id** (constants `0x14000f348`, `0x14000f328`,
see section 5). It is gated first on a provider "running" byte (+0x78 of the per-VM object): offers arriving while the provider
is not started are dropped with no error.

**Consequences for U10/U11** (confidence as stated):
- A connection is handled as **a channel offer that arrives at connect time, matched by class GUID to a service id** (medium: the
  service id enters the connection routine from the offer's class GUID; the routine's own service-table lookup was not read to
  the end). This agrees with the plan's late-offer assumption.
- The data path is **pipe-style I/O through IRPs** (`VmbusTlCreateIrp`, `VmbusTlCreateIoRequest`, `CancelIosInQueue`,
  "Pending I/O request guard", `ConnectionSend`/`ConnectionReceive`, `IndicateReceive`): the provider creates IRPs and sends them
  to the VMBus pipe-mode channel object, so ring framing and any pipe header belong to the VMBus pipe stack (`vmbuspipe`/`vmbkmcl`
  side), not to this library (medium). **The pipe-mode offer is the carrier**; `docs/vmbus-observed.md` already records the 8-byte
  pipe header for IC messages (u32 flags 1, u32 size).
- **No static control channel is needed by this library**: no code here opens a channel of its own; the service table is filled
  by calls (`HvSocketUpdateServiceTable/ServiceInfo`), see section 6. A guest-side control channel could still exist in the
  consumer (`vmbus.sys` or `hvsocketcontrol.sys`, not read). U11 stays **open**.
- **The guest connect-request message (types 21 and 23 of the plan) is not in this binary** and its layout is not recovered.
  The names `RootConnectRequestCompleted`, `NotifyConnectResult`, `ProcessConnectResult` show that a connect request/result
  exchange exists, and callback 6 (four GUIDs, two flag bytes) is the likely shape of one end of it; the field order is not
  confirmed (low).

## 4. Close, shutdown, cancel

`CloseLPipeForGracefulShutdown`, `SetCancellable/RemoveCancellable`, `StartCancelConnection`, `ProviderCancel` and the
`ConnectTimeout` socket option exist as names (high for existence). Graceful shutdown is therefore **closing the pipe with a
graceful variant**, and a connect can be cancelled before it completes. No message layout is in this binary (the pipe close is an
IRP/IOCTL to the VMBus side). A zero-length end-of-stream packet, as the plan assumed, is neither confirmed nor refuted.

## 5. GUID constants (table at `0x14000f328`, 16 bytes each, high confidence on bytes; names are the Learn names recalled, medium)

| Address | Value | Name (recalled from the Microsoft Learn page; not read from the catalogue) |
|---|---|---|
| `0x14000f328` | `00000000-0000-0000-0000-000000000000` | `HV_GUID_ZERO` (wildcard) |
| `0x14000f338` | `e0e16197-dd56-4a10-9195-5ee7a155a838` | `HV_GUID_LOOPBACK` |
| `0x14000f348` | `90db8b89-0d35-4f79-8ce9-49ea0ac8b7cd` | `HV_GUID_CHILDREN` |
| `0x14000f358` | `ffffffff-ffff-ffff-ffff-ffffffffffff` | broadcast |
| `0x14000f368` | `36bd0c5c-7276-4223-88ba-7d03b654c568` | `HV_GUID_SILOHOST` |
| `0x14000f378` | `a42e7cda-d03f-480c-9cc2-a4de20abb878` | `HV_GUID_PARENT` |

- `HvSocketCreateAddressInfo` (`0x140019340`) **rejects all six** as a real VM address with `0xC000000D`; the strings say "Well
  known guids are not valid as the provider local address" and "... parent local address".
- The service-id **template** (`<port as 8 hex digits>-facb-11e6-bd58-64006a7986d3`) does **not occur** in this binary
  (searched the data section for the tail bytes; nothing). The template conversion is therefore not done here; it belongs to the
  user-mode/AFD layer or to the Linux guest. The Windows guest's service table is keyed by the 16-byte id; **port 3389 style ids
  are just ids to this library** (high for absence of the bytes searched, medium for the conclusion).

## 6. Registry, service table, wildcards

| Fact | Address | Confidence |
|---|---|---|
| Registry key read at start: `HKLM\Software\Microsoft\Windows NT\CurrentVersion\Virtualization\HvSocket\Addresses` with string values `LocalAddress` and `ParentAddress` (GUID strings; "Registry expects a null terminated string"; failure message "Failed to open HvSocket Addresses registry key"). They give the provider's own VM id and the parent id, and well-known ids are refused | strings `0x140010c20`, `0x140010d20`+ | high |
| The words `GuestCommunicationServices` and `ElementName` **do not appear** in this binary. The guest does not read the host-style per-service registration key here: services reach the table through `HvSocketUpdateServiceTable`/`UpdateServiceInfo`, and a **transient service** can be created ("Transient service created", `CreateTransientService`). This agrees with hyperward's phase-0 observation that an unregistered id was reachable in a Windows guest | strings `0x140011020..0x140011400` | medium (the creation conditions of the transient service were not read) |
| Service table messages: "ServiceInfoTable is invalid", "Invalid service ID found", services can be disabled or removed by `UpdateServiceInfo` | same | high for names |
| **Wildcard descriptors**: lists of service ids matched generically (`CreateWildcardDescriptor`, `FindAndReferenceWildcardDescriptor`, `UpdateWildcardDescriptorList`, "Invalid wildcard descriptor list size"), with their own SDDL | strings, SDDL at `0x1400116c0..` | high for existence |
| Two SDDL default security descriptors: a DACL granting full access to World and to an AppContainer capability SID (provider/default) and one granting to a different SID for the built-in session service | `0x1400116c0`, `0x140011820` | medium |
| Socket options per handle: ConnectTimeout, HvProtocolLevelIoControl, ConnectedSuspend, PauseResumeAccept, CompartmentId, IoControl | name table `0x140011340..` | high |
| The provider is silo-aware (`PsRegisterSiloMonitor`, silo host id `36bd0c5c-...`) and compartment-aware | imports | high |

## 7. What is **not** found (limits, flow control, framing)

- **Maximum payload and flow control**: no credit, window or buffer-size constant, and no message that reads like a credit
  update, exists in this binary (no ring access at all). Flow control is therefore whatever the VMBus pipe ring provides:
  producer back-pressure through the ring's free space and the interrupt-mask/pending-send mechanism that
  `docs/vmbus-observed.md` records (medium; negative evidence). The lookaside entry sizes (0x100, 0x150, 0x4c0, 0x1b0) are object
  sizes, not payload limits.
- **Offer flag bit** that marks a Hyper-V socket channel (the Linux `TLNPI` bit): not seen here; the library tests user-data
  bytes of the offer, not the flags word. Whether the VMBus side also filters on a flags bit before calling callback 7 is open.
- **Connect-request / connect-result message layouts** (types 21/23): open; they are in `vmbus.sys` (guest) and the host's
  `vmbusr.sys`, not read.
- Whether a Windows guest accepts a host-initiated connection **without** a registry entry: consistent with the transient
  service (medium) and with hyperward's phase-0 run, but not proven from code.

## 8. U numbers

| U | Status after this read |
|---|---|
| U10 | **Partly closed.** Closed (medium): a Hyper-V socket connection is carried as a pipe-mode VMBus channel offered at connect time and matched by class GUID to a service id; the provider consumes offers through an eight-entry callback table (interface version 4); data moves by IRP I/O on the pipe. **Open**: the offer flag value, the user-data bytes' exact meaning, the connect-request/result message layouts, ring framing details beyond the known pipe header, end-of-stream encoding. |
| U11 | **Open, leaning "no static control channel in this library".** Evidence is only the absence of any channel-open code here. The consumer side (`vmbus.sys` guest) was not read for it. |
| U12, U13, U15 | not touched |

## 9. How this changes the plan's rungs

**`win.hvsock.proto` (R6).** Keep the shape (service-id/port conversion, late-offer builder, per-connection state machine over a
ring pair) but change three things. (1) Make the **template conversion a separate, optional helper**: Windows guests do not use
it (the template is absent here); service ids are 16-byte ids and the Windows listener side can be any id (consistent with
hyperward's id `91546693-...`). (2) The offer the host builds must be a **pipe-mode offer** whose user data carries the bytes
this library reads (offsets 0x3c, 0x3d, 0x3e, 0x42..0x51 in the offer body, i.e. wire message +0x44, +0x45, +0x46, +0x4a);
the exact values for a host-initiated connection are **not** confirmed and must be fixed by reading `vmbus.sys` (guest) or by a
Linux/Windows trace before R6's byte layout is committed. Until then the layout fields stay `[unc]` and the tests must be tagged
accordingly. (3) Drop "credit" and "payload cap" as protocol concepts: there is no evidence of any; the connection state machine
needs only the pipe's ring back-pressure, the pipe header already in `ic`, close, and cancel/timeout.

**Late-offer rung (R5).** Strengthened in principle: a connection is **a channel that appears at connect time**, which is
exactly "offer after ALL_OFFERS_DELIVERED". The guest side drops it silently if its provider is not running, so R5/R6 tests
need a guest-side "provider started" precondition, and a guest that never started the hvsocket provider (for example a Linux
guest without `hv_sock`) will simply ignore the offer: the host cannot tell "refused" from "not supported" by the offer alone.

**Next reads that would close U10/U11** (need the owner's word on scope, not done): the guest `vmbus.sys` code that calls
callback 7 and callback 6 (flags test, connect-request message builders, types 21/23), and `hvsocketcontrol.sys` if it holds a
control channel.
