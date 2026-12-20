# Findings: the guest `vmicrdv` service in `icsvcext.dll` (read-only, Ghidra)

Written 2026-12-19. Read-only reverse engineering of the Windows **guest-side** binary `C:\Windows\System32\icsvcext.dll`
(143,360 bytes, 64-bit, image base `0x180000000`, 397 functions) in the Ghidra project `hyperv`, program `/guest/icsvcext.dll`.
Nothing was run, patched or copied; no symbol download. No decompiler dumps are kept here, only summaries, constants and small
layouts. It targets item U13 and the RDV row of `docs/windows-guest-services-plan.md`.

Confidence words: **high** = a constant or a table read directly from the image; **medium** = read from decompiled code whose
indirect calls (control-flow-guard thunks) were not all resolved; **low** = inference. Addresses are image addresses.

Method caveat: the analysis is incomplete (Ghidra reported `analyzing: true` throughout; one `run_analysis` changed nothing,
and function bodies such as `RdvServiceMain` are cut short in the listing). Most of the findings below come from raw bytes
and from scripts that scan instructions for rip-relative references, not from clean xrefs. Two side effects on the Ghidra
database, both harmless to the binary: one `run_analysis` call on this program and one `disassemble_bytes` call
(`0x18000b7b0`, 200 bytes) that was made before the listing tools were understood.

## 1. What the DLL is

| Fact | Address | Evidence | Confidence |
|---|---|---|---|
| The DLL exports exactly one service entry, `RdvServiceMain` (ordinal 3), plus `DllRegisterServer`/`DllUnregisterServer` (ordinals 1, 2) which all point at one trivial address `0x18000b7a0`. **The DLL hosts one service, `vmicrdv`; it does not contain the time-sync, VSS, file-copy or any other service code.** | exports `0x18000b7a0`, `0x18000b7b0` | export list; the service name string `vmicrdv` (UTF-16) at `0x180016f88` is stored in the service object | high |
| Its only VMBus-related imports are two functions of `vmbuspipe.dll`: `VmbusPipeClientEnumeratePipes` and `VmbusPipeClientOpenChannel`. There is no winsock, no `AF_HYPERV`, no direct driver IOCTL. The channel is used through ordinary overlapped `ReadFile`/`WriteFile`/`GetOverlappedResult`/`CancelIoEx` on the handle `VmbusPipeClientOpenChannel` returns. | import list; call sites `0x1800113c9` (enumerate), `0x1800111f8` (open) | import table plus rip-relative scan | high |
| The service also loads `vmrdvcore.dll` (UTF-16 string at `0x1800176f0`) with `LoadLibraryW`, and calls its exports `VmRdvCore_CreateInstance` (ASCII at `0x180017a98`) and `VmRdvCore_TerminateInstance` (ASCII at `0x180017ab8`). | `FUN_1800121b0`, `FUN_180012310`, `FUN_1800124ec` | strings and the call sequence; the argument list passed to `CreateInstance` was not recovered | medium |
| The service's C++ classes carry the log prefixes `ICRdvChild` (`Initialize`, `Run`), `ICRdvMsgHandler`, `ICRdvVerify`. The `Run` log reads "Connecting endpoint (waiting infinitely)", then "Connected". | strings `0x1800176b0` to `0x180017c50` | wide strings | high |
| The GUID table in the image (see 2) is a shared table of eight integration-component classes, but only **index 6** is ever used by this DLL: the service object stores 6 at `0x18001e248`, and `FUN_1800121b0` also calls the object factory with the literal 6. | `0x18001e248`, `FUN_1800121b0` | byte read, decompile | high |

## 2. The class GUID (answers U13): yes

The DLL carries two parallel tables of eight 16-byte GUIDs, indexed by component number 0 to 7 (the object factory
`FUN_18000f468` rejects an index above 8, and uses `table_A + 16 * index` and `table_B + 16 * index`). Table A starts at
`0x18001ea00`, table B at `0x18001e970`.

| Index | Table A (class, the offer's type) | Table B (a second GUID, see 3) |
|---|---|---|
| 0 | `9722c3e7-8f86-456d-8b6c-6009da4ccd0b` (not a known component here) | `77b80a1a-c226-427b-b65b-dba0df85c812` |
| 1 | `57164f39-9115-4e78-ab55-382f3bd5422d` (heartbeat) | `fd149e91-82e0-4a7d-afa6-2a4166cbd7c0` |
| 2 | `a9a0f4e7-5a45-4d96-b827-8a841e8c03e6` (KVP / data exchange) | `242ff919-07db-4180-9c2e-b86cb68c8c55` |
| 3 | `0e0b6031-5213-4934-818b-38d90ced39db` (shutdown) | `b6650ff7-33bc-4840-8048-e0676786f393` |
| 4 | `9527e630-d0ae-497b-adce-e80ab0175caf` (time sync) | `2dd1ce17-079e-403c-b352-a1921ee207ee` |
| 5 | `35fa2e29-ea23-4236-96ae-3a6ebacba440` (VSS) | `2450ee40-33bf-4fbd-892e-9fb06e9214cf` |
| **6** | **`276aacf4-ac15-426c-98dd-7521ad3f01fe`** (**RDV**, at `0x18001ea60`) | **`f5bee29c-1741-4aad-a4c2-8fdedb46dcc2`** (at `0x18001e9d0`) |
| 7 | `34d14be3-dee4-41c8-9ae7-6b174977c192` (guest service interface / file copy) | `eb765408-105f-49b6-b4aa-c123b64d17d4` |

- **Confirmed (high):** the class GUID of the `vmicrdv` channel is `276aacf4-ac15-426c-98dd-7521ad3f01fe`. Evidence: the
  service object holds index 6, the factory computes `table_A + 6 * 16`, and that entry is this value; the service whose
  log strings read `ICRdvChild` is the one using it. The names in column 1 for the other rows are the same classes the
  plan already knows (heartbeat, KVP, shutdown, time sync, VSS, guest service interface); only the RDV row is new. Table
  A index 0 is an unknown extra class and is not used here.
- The GUID values were converted from the image bytes with the first three fields little-endian; the match with the
  host-side table of `docs/guest-service-re.md` (F2, index 6 of its table B) is by value, which this note did not re-read.

## 3. How the service opens its VMBus channel

Functions: object factory `FUN_18000f468` (calls `FUN_18001124c`, which stores table A entry at object `+0x68` and table B
entry at object `+0x78`), open routine `FUN_1800112f0` (vtable slot 8), enumerate callback `FUN_1800111d0`.

1. The service builds a "VMBus pipe client" object for index 6: class GUID (table A) at `+0x68`, a second GUID (table B) at `+0x78`.
2. `FUN_1800112f0` calls `VmbusPipeClientEnumeratePipes(&object+0x68, object, FUN_1800111d0)`. The callback receives each
   pipe the VMBus pipe driver knows for that class; if the GUID it is handed equals the object's `+0x78` value (the table B
   entry), it calls `VmbusPipeClientOpenChannel(pipe, 0x40000000)` and stores the handle at object `+0x18`. `0x40000000` is
   the Win32 value of `FILE_FLAG_OVERLAPPED`.
3. On Windows 8 or later (the code compares the OS version with 6.2 using `GetVersionExW`) the enumerate is done once. On
   an older OS it retries in steps of 1000 ms until a timeout.
4. The "Run" step prints "waiting infinitely": a connect with no timeout.

What this says about the host side (medium; the semantics of the second argument of `VmbusPipeClientEnumeratePipes` are
in `vmbuspipe.dll`, which was not opened): **an offer for RDV must have the class GUID `276aacf4-...` and the instance GUID
`f5bee29c-1741-4aad-a4c2-8fdedb46dcc2`**, otherwise this service will enumerate the class and not open anything. The same
pairing holds for the other table rows, e.g. the heartbeat pair `57164f39-...` / `fd149e91-...`, which is the well-known pair.
This matters for hvworker: today its offers use repeated-byte instance GUIDs (`[0x11; 16]` and so on), which this
service would not match if the second GUID is a filter (U15). That is the first thing to test on a real guest.

> **Correction (2026-12-19; `docs/ghidra-vmbuspipe-findings.md` sections 2, 3 and 8, 6ddf532; medium).** The paragraph above
> and the first sentence of this section's last-but-one paragraph (an instance-GUID match) are kept as written and are
> superseded. The guest does not match the offer's instance GUID. `FUN_1800111d0` here compares the table B GUID with the
> **first 16 bytes of the `UserDefined` registry value** of the device interface, which `vmbus.sys` writes only for an offer
> that carries the pipe flag `0x10`, from the offer's user data (function `0x180005db4` in `vmbuspipe.dll`, `0x1400082dc` in
> `vmbus.sys`). So an offer is opened only if its class is table A, it carries flag `0x10`, and its first 16 user-data bytes equal
> table B. Ring sizes ride the open path (vmbuspipe note, section 3). hvworker's RDV offer since 5b6258b sets the flag and puts
> `f5bee29c-...` in both the instance id and the user data (`win.rdv.offer`); that is not tested against a guest.

## 4. The message layers the service speaks

### 4.1 Framing (shared "IC" layer; the same machinery as the other integration components)

Read by `FUN_180010780` (a reader thread that issues overlapped reads of up to **0x3400** bytes into a buffer and passes
each result to `FUN_180010430`). The buffer may hold several packets back to back; the loop advances by each packet's length.

- 20-byte (0x14) header, which matches the usual integration-component header: frame version (two u16: major, minor) at
  +0, message type u16 at +4, message version (two u16) at +6, payload size u16 at +10, status u32 at +12, transaction id u8
  at +16, flags u8 at +17, 2 reserved bytes. `FUN_180010430` insists that `payload size + 0x14` equals the parsed packet
  length, and that the total is at most `0x33ec + 0x14`. Confidence: high for the offsets used (they are read directly);
  the field names are the standard ones, not names found in the image.
- Message types 0 to 8 are accepted (a type above 8 is refused); a handler table has nine pointer slots at transport
  `+0x40`. Slot 0 is the **negotiation** handler (`FUN_18000ecd0`, which calls `FUN_18000ff48`); **slot 6 is the RDV handler
  `FUN_180012580`**, set at `FUN_1800121b0`. So the RDV message type is **6** (equals the class index). High.
- Flags: replies are built with flags **5** (`FUN_1800114f8`, the reply builder, writes 5 at +17). A packet whose flags
  have both bits 0 and 2 set (`& 5 == 5`) is treated as a response to a request this side sent and is matched to a pending
  transaction by the transaction id (`FUN_180011630`); everything else is dispatched by type. Medium.
- After negotiation, every non-negotiate packet must carry exactly the negotiated frame and message versions (stored at
  transport `+0x108` and `+0x10c`); otherwise it is dropped with a log. Replies refuse to send before negotiation has stored versions. Medium.
- Writes: `FUN_180010a68` sends a reply with a 60,000 ms timeout; a reply payload is at most `0x33eb` bytes (plus the header).
- Is there an 8-byte pipe header before the 0x14 header? This code does not add or strip one: whatever the pipe driver
  delivers is parsed from the IC header at byte 0. So any pipe framing is below this layer (in `vmbuspipe.dll`/the driver)
  and is **not** visible in this DLL. Medium. (The Linux record in `docs/vmbus-observed.md` shows a pipe header; where the
  Windows split lies is open.)

### 4.2 Version negotiation (type 0), `FUN_18000ff48` (medium to high)

- Request payload (at least 12 bytes): u16 frame-version count, u16 message-version count, 4 reserved bytes, then the
  frame versions (4 bytes each), then the message versions (4 bytes each). Each count must be at most 100 (`0x64`).
- **Frame versions this service supports: 1.0 and 3.0** (table at `0x180017438`, entries `01 00 00 00` and `03 00 00 00`,
  count 2; read as u16 major, u16 minor with minor 0).
- **Message versions this service supports for RDV: 1.0 and 3.0** (a 2-entry table at `0x18001e8b0`, same encoding, count
  2 stored in the service object at `+0x30`, pointer at `+0x38`). The reading as major.minor is by analogy with the frame
  table; the encoding could be swapped. So **RDV message version 1.0 and 3.0** are accepted. Medium.
- Selection: the loop compares each of its own entries against the host's and keeps the last of its own list that the host
  offered, i.e. the **highest** common version of 1.0 and 3.0.
- Reply: payload of 16 bytes on success: `01 00 01 00` (one frame version, one message version), 4 reserved zero bytes, the
  chosen frame version (u32), the chosen message version (u32). On failure it sends 8 bytes with both counts zero. The reply
  header status is 0 in both cases. Medium.

### 4.3 The RDV message itself (type 6), `FUN_180012580` (ICRdvMsgHandler / ICRdvVerify) (medium to high)

This handler is small. It implements a **ping** and nothing else.

- The header payload size must be at least **0x804** (the log "Invalid Rdv message size"), and the received data must be at
  least 0x804 bytes.
- Payload layout: **u32 flags** at +0, then **a UTF-16 string at +4**; the string must contain a terminating NUL within
  0x400 wide characters (`wcsnlen(..., 0x400) < 0x400`, so the field is 0x800 bytes; total 0x804).
- Flags **0**: logged as "Other-side is pinging: 0x%X"; replied to as success. Flags **1**: accepted silently, replied to
  as success. Any other flags value: logged as "Invalid Rdv flags, 0x%08X" and the reply carries status
  `0x80070057` (`E_INVALIDARG`). A bad string or size: the same status `0x80070057`.
- The reply (success or failure) has **no payload** (size 0) and flags 5. Success status is 0.
- What the string contains and what a flags-1 message is for is not visible here; the service only checks it is terminated.
  That the host sends this message at all, and when, is not visible in this DLL (open).

**So the RDV integration channel in this DLL carries a keepalive-style message, not the remote desktop data.** The actual
enhanced-session data path is not in `icsvcext.dll`. It is reached through `vmrdvcore.dll` (see 5). Medium to high for
"this DLL carries no RDP bytes": the only read/write loop is the packet reader above, and its dispatcher has one RDV
handler of the ping type.

## 5. What triggers it, pre-connection data, TLS and CredSSP

| Question | What this DLL shows | Confidence |
|---|---|---|
| What starts the service | The service entry itself is a normal `ServiceMain`: it registers a control handler (`RegisterServiceCtrlHandlerExW`) with the name `vmicrdv`, reports running, then waits forever. The *trigger* (rdpkit: "trigger-started") is configured in the service database, not in this DLL; nothing here reads or sets a trigger. | high for the entry; low for the trigger source |
| An environment check at start | After reporting running (`FUN_18000f064`) it reads hypervisor CPUID leaves `0x40000003` and `0x40000004`: if bit 44 of the 64-bit pair (EAX:EBX) of leaf `0x40000003` is set, it requires bit 12 of EAX of leaf `0x40000004` to be set, otherwise it returns without starting the channel code. The meaning of those bits was not looked up here (a memory of the hypervisor interface, not a source) | medium for what it tests; low for what it means |
| Pre-connection data (the MS-RDPEPS PDU) | **None in this DLL.** There is no string `EnhancedMode`, no VM id, no TPKT/X.224/RDP constant and no PDU builder in `icsvcext.dll`. The pre-connection PDU of `[src: openspecs:MS-RDPEPS§2.2.1.1]` is consumed by the host's `vmms`/`vmwp` (rdpkit saw it on TCP 2179), not by this guest service. | high for the absence of those strings in this image |
| TLS / CredSSP | **None in this DLL.** No SChannel, SSPI or CredSSP import. Where the guest terminates TLS and CredSSP for an enhanced session (the guest's TermService, or `vmrdvcore.dll`) is not shown here. rdpkit saw the host terminate TLS 1.3 and CredSSP (SPN `Microsoft Virtual Console Service/127.0.0.1`) toward the client. | high for the absence in this image |
| How the connection is handed on | The service creates a `vmrdvcore` instance (`VmRdvCore_CreateInstance`) once the channel is connected, and calls `VmRdvCore_TerminateInstance` when the channel closes or the service stops. The arguments of the create call (a pipe handle? a flag? nothing?) were not recovered: the call goes through a control-flow-guard indirect call whose argument setup the decompiler dropped. A literal `1` appears as the first argument in the listing. | medium for the sequence; open for the arguments |

## 6. The guest service interface (file copy) and other services

- **Not in this DLL.** `icsvcext.dll` has one service. The class GUID `34d14be3-...` and its instance `eb765408-...` are
  present as table entries (index 7) only. No file-copy operation layout (start, write chunk and so on) exists in this image.
  The plan's open question U9b (the guest's reply format for operations 0 to 3) is **not** answered by this DLL. The likely
  place is `icsvc.dll` (open in the same project, 1,361 functions; not examined beyond one string scan that found only the
  registry key `SOFTWARE\Microsoft\Virtual Machine\Guest` and `...\Guest\Parameters`).
- Time sync, VSS, KVP, shutdown and heartbeat layouts are likewise not here (the table rows are class and instance GUIDs only).
- One extra class pair exists that nothing here names: class `9722c3e7-8f86-456d-8b6c-6009da4ccd0b`, instance
  `77b80a1a-c226-427b-b65b-dba0df85c812` (index 0).

## 7. Relation to rdpkit's observations (`docs/notes/live-hvsocket.md`, `live-rdpvm.md`, read-only)

- rdpkit found that `vmicrdv` (`icsvcext.dll`, `RdvServiceMain`) is trigger-started, running, and has **no** Hyper-V socket id in its
  registry key, and that the guest's `TermService` listens on TCP/UDP 3389 only. That agrees with this DLL: it uses a **VMBus
  pipe channel** (class `276aacf4-...`), not an `AF_HYPERV` socket, so no service id would appear in the registry.
- rdpkit's tests of `vmms` on TCP 2179 (pre-connection PDU, host terminates TLS and CredSSP) are on the host side of a
  different hop. The hop between `vmwp` and the guest remains unobserved. This finding removes one candidate: the RDV IC
  channel is a ping channel, so the data hop is more likely a path through `vmrdvcore.dll` and whatever it connects to (a
  different VMBus channel, a socket, or the guest TermService). Low: this is an inference, nothing here shows it.

## 8. What is now confirmed against the plan's unconfirmed list

| Plan id | Result |
|---|---|
| U13 (`276aacf4-...` is the RDV class) | **Closed** (high): it is class index 6, the one `vmicrdv` uses. Instance GUID `f5bee29c-1741-4aad-a4c2-8fdedb46dcc2`. |
| U1 (a Windows guest binds the same GUIDs as Linux) | Partly: the Windows guest image holds the same five classes (heartbeat, KVP, shutdown, time sync, VSS) as a table in this DLL, but binds only RDV from this binary; the binding of the others is in `icsvc.dll`. |
| U15 (repeated-byte instance GUIDs are accepted) | **New risk** (medium): `vmicrdv` filters enumerated pipes by a fixed instance GUID per class, so hvworker's `[0x11;16]` style instance ids will probably not match; the fixed per-class instance GUIDs in section 2 are the ones to offer. **Corrected (2026-12-19):** the match is on the first 16 bytes of the user data of a pipe-flag-0x10 offer, not on the instance GUID; see the correction in section 3. |
| U10, U11 (Hyper-V socket carrier) | Not touched: no hv_sock logic in this image. `hvsocket.sys` is open in the project and not examined here. |
| U14 (video, input, Remote Desktop needed) | Not answered. The CPUID gate in section 5 is the only start condition seen. |

## 9. Open items

1. Arguments of `VmRdvCore_CreateInstance` and what `vmrdvcore.dll` connects to (not imported into the project; it is a
   separate guest binary). This is the next binary to read for the data path of an enhanced session.
2. The `vmbuspipe.dll` side: the meaning of the two GUID arguments of `VmbusPipeClientEnumeratePipes`, and whether a pipe
   header sits below the IC header. A confirming read of `vmbuspipe.dll` and `vmbus.sys` would turn the section 3 and 4.1
   mediums into highs.
3. Where the host sends the RDV ping and what the 0x800-byte string holds (host binary `vmiccore.dll`/`vmwp.exe` side).
4. The service trigger definition (registry/service database; not in this DLL).
5. Guest service interface (file copy) reply layout: look in `icsvc.dll`.
6. What the CPUID gate in `FUN_18000f064` tests, from a source (the hypervisor interface), not from memory.
