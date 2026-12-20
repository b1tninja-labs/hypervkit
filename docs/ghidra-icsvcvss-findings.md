# Ghidra findings: the VSS guest service (`icsvcvss.dll`) and the guest service interface (file copy, in `icsvc.dll`)

Written 2026-12-19. Read-only reverse engineering of Windows guest binaries on this host, through the Ghidra MCP
(`http://127.0.0.1:8089`, project `hyperv`). Companion of `docs/ghidra-icsvc-findings.md` (same framework, same
confidence words) and input to `docs/windows-guest-services-plan.md` (U9, U9b, U15, W4, W5). No decompiler dump, no
binary and no byte dump beyond 16-byte GUIDs is kept here: addresses, constants, small layouts and evidence summaries only.

Confidence words: **high** = constant or branch read directly in decompiled code and consistent in two places;
**medium** = read once, or a meaning inferred from a Win32/COM call it feeds; **low** = inferred, not traced.

## 0. Binaries, method, limits

- `C:\Windows\System32` names containing `icsvc` or `vmic` (names and sizes only, nothing run): `icsvc.dll` 359,776;
  `icsvcext.dll` 143,360; `icsvcvss.dll` 347,496; `vmiccore.dll` 392,584; `vmickrnl.dll` 236,888; `vmicrdv.dll` 261,504;
  `vmictimeprovider.dll` 101,744; `vmicvdev.dll` 351,624. There is **no separate file-copy binary**: the registry values
  `Services\vmicguestinterface\Parameters` (`ServiceDll` = `icsvc.dll`, `ServiceMain` = `GuestInterfaceServiceMain`) and
  `Services\vmicvss\Parameters` (`icsvcvss.dll`, `VssServiceMain`) were read (read-only) and agree with the export tables.
- `icsvcvss.dll`: x64, image base `0x180000000`, file version 10.0.26100.10248, imported read-only into `/guest/icsvcvss.dll`
  (943 functions at import, 1244 after `run_analysis`). The guest service interface was read in the already imported
  `/guest/icsvc.dll`. `vmbuspipe.dll` was read for one function.
- **Analysis state, honestly:** `run_analysis` was called once on `icsvcvss.dll`; `analysis_status` then reported
  `analyzing:false` with `analyzed:false` and a stable function count (1244), but `get_function_callees` on `VssServiceMain`
  still answered "no callees". So the call graph and xrefs of this program are **not trusted**. Every fact below comes from
  the decompiler, from raw `read_memory`, and from scripts that decompile all functions and grep the text (playbook
  snippet 3). Vtable slots and data pointers were read as raw bytes.
- `icsvc.dll`'s listing is thin (playbook section 0.3): `disassemble_function` returned nothing; one call site was decoded by
  hand from `read_memory` bytes (section 5, hand-decoded, flagged).
- Nothing was renamed, retyped, commented, saved or patched. No symbol-server or PDB use (RTTI class and vftable symbols
  are in the binary itself). One `run_analysis` on `icsvcvss.dll` and one `import_file` are the only edits to the Ghidra project.
  Host observations: `sc qc`, `sc qtriggerinfo`, `sc query` and two registry reads of the two services, nothing started or stopped.
- Not done: no Windows guest was run, no message was observed on the wire. Everything is "what the guest code does".

## 1. How the VSS service is built (all high unless marked)

- Export `VssServiceMain` (`0x18000b5c0`) is the service entry; `DllRegisterServer`/`DllUnregisterServer` (`0x18000b150`) are ATL
  registration. It runs the shared IC child framework (source path strings: `onecore\vm\ic\framework\icchild.cpp`,
  `...\icendpoint.cpp`, `...\ictransportvmbus.cpp`; the feature code is `onecore\vm\ic\features\vss\{child,common,requester}`).
  The same framework code as `icsvc.dll` (negotiation, header checks, 0x33ec payload cap) is statically linked in.
- Static service object at `0x180049470` (built by `FUN_18000ece0`, a C++ global constructor, `ICTemplate<ICVssChild>`):
  **IC type 5** at +8, message-version count **3** at +0x30, version array pointer at +0x38 (`0x1800484e0`), name `vmicvss` at +0x40.
- **Message versions the guest lists: 5.0, 6.0 and 7.0** (three u32 values, major in the low u16, minor in the high u16:
  `05 00 00 00`, `06 00 00 00`, `07 00 00 00`). Frame versions (shared constant `0x18003d298`): **1.0 and 3.0**.
  Confidence high for the values. With the selection rule of `ghidra-icsvc-findings.md` section 3 (last guest entry that
  the host also lists wins) a host offering 5.0, 6.0 and 7.0 gets **7.0**; a host offering only 5.0 gets 5.0; a host offering
  none of the three gets a zero-count negotiation reply (failure) and the channel never carries a VSS message.
  Closes the version half of U9.
- **GUIDs** (tables `0x1800485a0` instance, `0x180048630` class, indexed by IC type, valid for 0 to 8; entry 5 read raw):
  class `35fa2e29-ea23-4236-96ae-3a6ebacba440`, instance `2450ee40-33bf-4fbd-892e-9fb06e9214cf`. Identical to the type-5 row of
  `ghidra-icsvc-findings.md` section 2 (two independent binaries now agree). High. The two tables are the same 9 rows as
  in `icsvc.dll` (entry 7 class `34d14be3-dee4-41c8-9ae7-6b174977c192` is also present here).
- **Service start trigger (host observation, high):** `sc qtriggerinfo vmicvss`: START SERVICE on DEVICE INTERFACE ARRIVAL of
  interface class `35fa2e29-ea23-4236-96ae-3a6ebacba440`; start type DEMAND (3); account LocalSystem; the service was
  STOPPED on this host. The same holds for `vmicguestinterface` with class `34d14be3-dee4-41c8-9ae7-6b174977c192`
  (STOPPED, demand, trigger on that class). So **no offer, no service**; an offer **starts** the service.
- The guest is **passive**: the host initiates negotiation (type 0) and every VSS request. No guest-initiated message was
  found in the VSS code (every send is `FUN_1800237a0`, a reply to a request header). High for what was read.

## 2. The channel match, and what this says about U15 (high for the code, medium for the argument meaning)

- The transport object (`FUN_180023ffc`, `ICTransportVMBusClient`) stores the **class GUID at +0x68** and the **instance GUID at
  +0x78**. Connect (`FUN_1800240a0`) calls `VmbusPipeClientEnumeratePipes(&class_guid, ctx, callback)`; the callback
  (`FUN_180023f80`, and the identical `FUN_18002c390` in `icsvc.dll`) compares a 16-byte GUID it is handed with the
  **instance GUID** and only on equality calls `VmbusPipeClientOpenChannel(path, 0x40000000)`; otherwise it does nothing
  (a failed open logs "Failed to open channel offering"). `vmbuspipe.dll` `FUN_180005db4` (`0x180005db4`) enumerates the
  device interfaces of the class GUID (SetupDi-style `DevObj*` calls), reads a registry value of each, and hands the callback
  the device path and a 16-byte value derived from the interface (that this value is the offer's instance id is inferred, medium).
- **Consequence for hvworker (U15, narrowed strongly):** an offer with the right class GUID and an instance GUID that is
  **not** the one in the guest table is enumerated and **ignored**; the channel never opens. hvworker's repeated-byte
  instance GUIDs (`[0x11;16]`, ...) would not match any of these services. Confidence medium-high; the open half is a live check.
  Closes U15 (code side) for both `icsvc.dll` and `icsvcvss.dll`.
- On Windows 6.2 and later the enumeration is one pass (no polling); on older versions the framework retries until the
  timeout. The device-interface-arrival trigger is what makes the late offer start the service in time.

## 3. Message layouts of the VSS service (type 5)

Entry: message handler `FUN_180011cb0` (`ICVssMsgHandler`), registered for message type 5 by `ICVssChild::Initialize`
(`0x1800105a0`). Negotiation (type 0) is `FUN_180021be0` -> `FUN_180022bdc`, as in `icsvc.dll`.

Header checks and framing are the framework's (0x14-byte header, flags 5 on replies, versions must equal the negotiated pair;
`ghidra-icsvc-findings.md` section 3). Handler-level facts (high):

| Check | Value | If it fails |
|---|---|---|
| payload size field in the header | at least 5 | logged ("IC message size is too small"), **no reply** |
| payload length | at least 0x20 | logged (HRESULT 0xd), **no reply** |
| service initialisation finished (`DAT_180049248`) | must be 1 | reply status **0x80070015** (ERROR_NOT_READY), no payload |
| operation byte (payload +0) | 2, 3, 4, 5, 6, 7, 8 | any other (0, 1, 9+): reply status **0x80004005**, no payload |
| per-operation minimum payload (below) | see table | logged "Invalid message data" (0x80070057), **no reply** |

Operations (the payload starts with the operation as a byte, then padding; function addresses are the worker functions):

| Op | Name (from the guest's own log strings) | Worker | Min payload | Reply payload |
|---|---|---|---|---|
| 2 | CheckHotBackupSupport | `FUN_1800177b4` -> `0x180019c40` | 0x20 | 0x20 |
| 3 | direct-mapped disk probe (no name logged; disk bus type scan, `CheckIfDiskIsDirectMapped`) | `FUN_18001bd64` + `0x18001ae60` | 0x20 | 0x20 |
| 4 | BackupComplete | `0x180017640` | 0x20 | 0x20 |
| 5 | FreezeApplications | `0x18001803c` via `FUN_18001205c` (Msg2) | 0x1874 | none (header only) |
| 6 | ThawApplications | `0x180019130` | 0x20 | 0x20 |
| 7 | AutoRecover | `0x1800171ac` via `FUN_18001205c` (negotiated major 5) or `FUN_180011ff8` (major 6 or 7) | 0x1874 (v5), 0x30d4 (v6, v7) | none |
| 8 | QueryGuestClusterInformation | `0x180018c04` via `FUN_180012164` (major 6) or `FUN_1800120e8` (major 7) | 0x1c90 (v6), 0x1c98 (v7) | 0x1c90 (v6), 0x1c98 (v7) |

Operation 8 is only reachable with a negotiated major of 6 or 7 in the sense that the handler branches on major 6 versus
anything else (so major 5 falls into the 0x1c98 branch too; whether the host ever sends it at 5.0 is not known). High for the
branches, medium for the numbering of versions to formats (the guest names them Msg, Msg2, Msg2Ex, Msg3, Msg3Ex in its logs).

Field layouts (offsets into the payload; high for offsets read in code, medium for meanings):

- **Ops 2, 3, 4, 6 ("Msg" format, 0x20 bytes):** op byte at +0; a u32 at +8 is the argument for op 4 and the **result** for ops 2 and 3.
  Op 4: nonzero at +8 means "backup succeeded" (commit), zero means abort the ongoing backup (the guest logs "Aborting the
  ongoing backup operation"). Op 2 result written to +8: **0** when supported (OS version check passes), **5** when the
  version check fails (guest Windows older than 6.1), **1** when the machine has dynamic disks, **4** when it has Storage
  Spaces disks; if `GetVersionEx` reports a major below 6 the reply status is 0x80070032 instead. The reading of 0/1/4/5 as
  host-visible reasons is medium. Op 3 result at +8 is a bit set: bit 0 for an iSCSI disk (bus type 9), bit 1 for a Fibre
  Channel disk (bus type 6); medium. Op 6 writes nothing back.
- **Op 5 (freeze, 0x1874 bytes):** +8 u32 backup type, only values **1 and 5** accepted (`(v-1) & ~4 == 0`), anything else
  returns status **0x80070032** (they look like `VSS_BACKUP_TYPE` full and copy; that naming is memory, low);
  +0xc u32 flags (bit value **2** = "the freeze message includes shared LUNs", makes the guest re-validate cluster ownership);
  +0x10 u32 LUN count; +0x14 an array of **32-byte LUN records** filling up to +0x1874 (195 records), a u32 disk number at
  +0x1c of each record (the other 28 bytes were not read). The guest first aborts any earlier backup it still holds
  (`ICVssAbortPreviousBackup`), creates a VSS client, enumerates local volumes (`FindFirstVolumeW`, fixed drives only), maps
  them to the LUN list, then calls StartSnapshotSet / AddToSnapshotSet / DoSnapshotSet on its own VSS with the Hyper-V
  provider. Reply: header only, status 0 or the HRESULT.
- **Op 7 (auto recover):** v5: +0x10 u32 count, +0x14 LUN array (0x1860 bytes); v6 and v7: +0x10 count, original-LUN array at
  +0x14 and a second (shadow-LUN) array at +0x1874 (so 0x30d4 = 0x1874 + 0x1860). The guest maps shadow LUNs to original
  LUNs by disk number and calls AutoRecover on its VSS client. Reply header only.
- **Op 8 (cluster info):** u32 count at +0x1c, LUN records from +0x20 (to +0x1880); outputs: a 16-byte cluster instance GUID
  at +8 (from the registry value `ClusterInstanceID`), a u32 at +0x18 (cluster resource count), a u32 per LUN at +0x1880
  (shared-LUN info), and in the major-7 form a u64 at +0x1c90 (maximum value seen). Fails with the Win32 error as HRESULT when
  the guest is not a cluster (`OpenCluster` fails). Medium.
- **Reply shape (high):** for ops 2, 3, 4, 6 and 8 the guest answers with the **request buffer modified in place**, payload size
  0x20 (ops 2, 3, 4, 6) or 0x1c90/0x1c98 (op 8), status 0. For ops 5 and 7 the reply is **header only** (payload size 0). On any
  failure of a worker the reply is header only with the HRESULT in the header status (the worker result is `uVar7`, then the
  reply builder `FUN_1800237a0`, which refuses a body of 0 with a non-null buffer and sends at most 0x33ec bytes).
- **Failure codes seen (high):** `0x80004005` unknown operation; `0x80070015` not initialised; `0x80070032` unsupported backup
  type or too-old OS; `0x8000ffff` wrong state (thaw without freeze, backup-complete without a session, auto-recover without
  thaw) or "unable to get the vss client singleton"; `0x800705b4` (timeout) from the provider when the thaw message does not
  arrive; `0x80070057` bad data, logged, **no reply**.
- **State machine (high):** a session counter in the VSS client (offset +0xe0): freeze sets 1; thaw requires 1 and sets 2;
  auto-recover requires 2 and sets 3; backup-complete sets 4 and tears the session down. A request out of order gets 0x8000ffff.

Closes the message-set half of U9 (what the host must send: freeze, thaw, auto-recover, backup-complete, optional checks).
What the host must **do** between freeze and thaw (take the snapshot) is outside the guest.

## 4. What the guest needs from the host (so we can state why a host without VSS must not offer it)

1. **A matching offer**: class `35fa2e29-...a440` and instance `2450ee40-...14cf` (section 2).
2. **A host-driven protocol**: negotiation request with header versions 0.0 and a payload listing frame 1.0/3.0 and message
   5.0/6.0/7.0 (any subset with at least one match per list), then requests with the negotiated versions in the header.
3. **The VSS conversation in order**: freeze (op 5) -> host takes the snapshot -> thaw (op 6) -> (auto-recover, op 7, for
   a differencing disk) -> backup-complete (op 4). Time limits in the guest (high, from two callbacks): after the guest's
   provider reaches `CommitSnapshots` (`CHyperVICProvider`, `0x1800145a0`) it waits **10,000 ms** for the thaw message
   (`WaitForThawMessage`, event wait in `FUN_18001a4e0`) and on timeout fails the snapshot with `0x800705b4`; it waits
   **120,000 ms** for the auto-recover message (`FUN_18001a620`). So a host that freezes and never thaws releases the
   guest writers after about 10 s with a failed snapshot, not never.
4. **Things the guest does on its own account** (these are why "offered but unused" is not free):
   - **On service start** (device interface arrival, i.e. as soon as an offer for the class appears) the guest's
     `ICVssChild::CompleteInitialization` (`0x18000f7b0`) registers a COM class object and then calls
     `IVssAdmin::RegisterProvider` for **"Hyper-V IC Software Shadow Copy Provider"** (provider id
     `74600e39-7dc5-4567-a03b-f091d6c7b092`, provider class `3e02620c-e180-44f3-b154-2473646e4cb8`), and sets the
     initialised flag. `Finalize` and `PreShutdown` (`0x18000ff10`, `0x180011040`) unregister it. High for the registration
     calls; the exact timing (before or after the channel is connected) is medium (it runs in a background task that the
     `ICVssChild::Run` loop waits for before connecting).
   - So a **new VSS provider appears in the guest** as soon as the channel is offered, whether or not the host ever speaks.
5. **No data from the host is needed at start**: the guest does not wait for a host message to register, and it sends nothing on
   its own.

**If an offer exists and the host never sends a request (medium; no timers were seen in the idle path):** the service
starts at arrival, registers its provider, opens the channel, and then sits in the receive loop; it sends nothing and has no
idle timeout in the code read (`ICVssChild::Run`, `0x1800114f0`, loops connect-then-serve). Any message that arrives before
negotiation completes is dropped silently (versions in the header must equal the negotiated pair, and the negotiated pair is
zero until negotiation). The only way the guest side can fail on its own is a **guest-local** snapshot that explicitly selects
this provider (a guest backup tool): its `CommitSnapshots` waits 10 s for a thaw message that never comes, then fails with
`0x800705b4`. The default VSS provider is not this one, so an unattended guest is unaffected.

**Why a host that does not implement VSS must not offer the channel** (derived, medium-high): (a) an offer is not inert, it
starts the guest service and registers a VSS provider the host will never drive; (b) a guest-local request that picks it times
out after 10 s by design; (c) the guest then reports a negotiated and "working" integration service to guest-side tools and to
anything that reads the offer, so a host that cannot take the snapshot would still advertise application-consistent backup;
(d) if a host did send a freeze it would have to answer the same conversation, snapshot and thaw within the guest's limits.
Not offering it costs nothing: the service stays stopped (observed state on this host: `vmicvss` STOPPED, demand start).
This supports W4's default (**do not offer**).

## 5. Guest service interface (file copy), `icsvc.dll` (type 7)

- Export `GuestInterfaceServiceMain` (`0x1800061b0`); service name `vmicguestinterface`; static object `0x18004a120`:
  **IC type 7**, **one message version: 1.1** (array `0x18004bca4`, bytes `01 00 01 00`), frame 1.0 and 3.0.
  GUIDs: class `34d14be3-dee4-41c8-9ae7-6b174977c192`, instance `eb765408-105f-49b6-b4aa-c123b64d17d4` (table row 7 of
  `ghidra-icsvc-findings.md`; the same class GUID and a type-7 row also appear in `icsvcvss.dll`'s tables). The service is
  start-on-device-interface-arrival of that class GUID, demand start (host observation above). High.
- The IC start function (`FUN_1800064c0`, vtable slot 2) creates the transport for type 7 and registers the message handler
  **`FUN_180008360`** for message type 7 (`FUN_18002bc18(endpoint, 7, FUN_180008360)`); it also clears the global file handle
  (`0x18004cbe8`) and a 0x208-byte path buffer (`0x18004c9e0`). High. This is the "handler not read" of U9b in
  `ghidra-icsvc-findings.md` section 8.
- **Handler checks (high):** payload at least **0x24** bytes, u32 operation at +0; an invalid size, an unknown operation
  (not 0 to 3) or a too-short payload for the operation returns status **0x8007000d** (ERROR_INVALID_DATA). The reply is
  built with `FUN_18002bc34(endpoint, request_header, NULL, 0, status)`: **header only, payload size 0, status 0 on success,
  the HRESULT (negative) on failure**. This is the reply format U9b said was unknown; the hyperward note could not find it
  in the host binaries because the guest sends no payload.

| Op | Meaning | Min payload | Layout (offsets into payload) |
|---|---|---|---|
| 0 | start a transfer (create file) | **0x440** | +0x24 wide file name (0x208 bytes, up to +0x22c); +0x22c wide destination path (0x208 bytes, up to +0x434); +0x434 u32 flags; +0x438 u64 file size |
| 1 | write a chunk | **0x1838** | +0x28 u64 file offset; +0x30 u32 byte count; +0x34 data |
| 2 | complete: close the file | 0x24 | none |
| 3 | cancel: close the file and **delete** it | 0x24 | none |

  Offsets of op 0 and 1 were hand-decoded from the call sites in `read_memory` bytes (the decompiler dropped two arguments):
  `lea rcx,[+0x24]`, `lea rdx,[+0x22c]`, `mov r8d,[+0x434]`, `mov r9,[+0x438]` (op 0) and `mov r8,[+0x28]`, `mov edx,[+0x30]`,
  `lea rcx,[+0x34]` (op 1). High for the offsets, medium for "wide" (the strings go to `ExpandEnvironmentStringsW` and
  `PathIsFileSpecW`, so they are UTF-16). Maximum data per write: the hyperward note's 0x1800 matches 0x1838 minus the
  0x34-byte head plus slack; the guest itself only requires the 0x1838 minimum and writes the byte count given (no upper bound
  check was seen against 0x1800, medium-low).
- **What op 0 does (medium-high, `FUN_180008690`):** closes any previous transfer handle (the old file is left on disk); expands
  environment variables in the destination path (`%...%` works); if the destination is an existing directory the name is
  combined with it (a name that is not a bare file spec is refused, which blocks `..\` and path separators in the name);
  strips to the parent directory; flag **bit 1** (value 2), only when the destination is not an existing directory, creates the
  missing directories; a DACL check on the parent (`GetNamedSecurityInfoW`, effective rights for the well-known SID 0x1a) runs
  first; `CreateFileW` with access `0xc0000000` (read and write), share mode 0, disposition `(flags & 1) + 1` so **bit 0 set =
  CREATE_ALWAYS (overwrite), bit 0 clear = CREATE_NEW (fail if it exists)**, then pre-sizes the file to the u64 at +0x438
  (`SetFilePointerEx`, `SetEndOfFile`). A failure ends the transfer (handle closed and path cleared).
- **One transfer at a time:** one global handle and one global path; a new op 0 closes the previous one.
- Guest "enabled" switch: the host-side toggle ("off by default in Hyper-V Manager") is not in this DLL; the guest side is
  gated only by the offer (the service starts when the class appears). So the host must not offer it unless it means to let
  the host write files anywhere the guest account can (LocalSystem, section 1 host observation). This supports W5's default.
- Not seen: which security context the file is created in (the code calls helper functions around `FUN_180007ebc` that look like
  token or impersonation handling; not traced, low), and what the 28 unread bytes at +0x04 to +0x23 of op 0 mean (none of
  the read code touches them; the hyperward note's "job GUID" would have to live there).

## 6. Table for the plan

| Fact | Where | Confidence | Closes |
|---|---|---|---|
| VSS = type 5, message versions 5.0, 6.0, 7.0, frame 1.0 and 3.0 | `0x180049470` object, array `0x1800484e0`, frame `0x18003d298` | high | U9 (versions) |
| VSS class and instance GUIDs | tables `0x180048630`, `0x1800485a0`, entry 5 | high | U1 for VSS; U9 |
| operations 2 to 8, layouts, minimum sizes, replies | `FUN_180011cb0` and workers (section 3) | high for sizes and ops, medium for meanings | U9 (message set) |
| fail codes | section 3 | high | U9 |
| 10 s thaw timeout, 120 s auto-recover wait | `FUN_18001a4e0`, `FUN_18001a620`, `0x1800145a0` | high | W4 reasoning |
| guest registers a VSS provider on service start; service starts on offer arrival | `0x18000f7b0`; `sc qtriggerinfo vmicvss` | high (registration), high (trigger) | W4 |
| guest ignores an offer whose instance GUID differs from its table | `FUN_180023f80`, `FUN_18002c390`, `vmbuspipe.dll!FUN_180005db4` | medium-high | U15 (code side); R4 |
| guest service interface: type 7, version 1.1 only, handler `0x180008360` | `icsvc.dll` | high | U9b |
| file-copy ops 0 to 3, layouts, reply header-only | section 5 | high offsets, medium meanings | U9b, W5 |
| no separate file-copy DLL; services map to `icsvc.dll` and `icsvcvss.dll` | registry `ServiceDll` values | high | scope of W2 |

## 7. Open

- The 28 unread bytes of each 32-byte LUN record and the 0x20 bytes at +0x04 of the file-copy start message.
- Whether the freeze reply is sent before the snapshot completes (the guest's provider path was only partly traced; the reply is
  sent when `FUN_18001803c` returns).
- The exact point in time at which the provider is registered relative to the channel connect (background task).
- The impersonation context of the file-copy `CreateFileW`.
- Live behaviour: nothing here was seen on a wire; all of it is code reading.
