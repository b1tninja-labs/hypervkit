# Findings: `vmbuspipe.dll` and the pipe-open path of `vmbus.sys` (read-only, Ghidra)

Written 2026-12-19. Read-only reverse engineering in the Ghidra project `hyperv`. Imported for this note:
`C:\Windows\System32\vmbuspipe.dll` (95,072 bytes, x64, image base `0x180000000`, 199 functions) as
`/guest/vmbuspipe.dll`. Also read: `/vmbus.sys` (already in the project, image base `0x140000000`) and, for the caller,
`/guest/icsvcext.dll`. Other files seen by name and size only: `vmbuspiper.dll` (85,384 bytes), `vmbkmcl.sys`,
`vmbkmclr.sys`, `vmbusr.sys`, `vmbusproxy.sys` (not opened). Nothing was run, patched, renamed or saved; no symbol
download. One non-dry `run_analysis` was issued on the new import; `analysis_status` still reported `analyzing: true`
at the end (the listing is incomplete, as in the icsvcext note), so all evidence below is from the decompiler plus
raw-byte reads, not from xrefs. No decompiler text is kept here.

Confidence: **high** = a constant or table read directly from the image; **medium** = read from decompiled code
(signatures were partly lost: control-flow-guard calls and register arguments); **low** = inference.
Two edits on the Ghidra copy only: the import and the `run_analysis` call.

## 1. What `vmbuspipe.dll` is

A thin user-mode wrapper, not a protocol implementation. Exports (all high): `VmbusPipeClientEnumeratePipes`
`0x180006d10` (ordinal 1), `VmbusPipeClientOpenChannel` `0x180006d70` (2), `VmbusPipeClientOpenChannelEx` `0x180006da0` (3),
`VmbusPipeClientReadyForChannelNotification` `0x180006df0`, `VmbusPipeClientRegisterChannelNotification` `0x180006f80`,
`VmbusPipeClientUnregisterChannelNotification` `0x180006fe0`, `VmbusPipeClientWaitChannel` `0x1800070c0`,
`VmbusPipeServerConnectPipe` `0x180007ae0`, `VmbusPipeServerOfferChannel` `0x180007b40`, `VmbusPipeServerOfferChannelEx`
`0x180007c70`. It imports the device-interface enumeration set (`DevObj*`), `CreateFileW`, `NtOpenFile`,
`DeviceIoControl`, `RegQueryValueExW`, `CM_Register_Notification`, `StringFromGUID2`. It has **no** `ReadFile`/`WriteFile`
and no ring code: the client's I/O is ordinary file I/O on the returned handle, so the pipe packet header, the size
limits on a read or write and the end-of-stream behaviour are **not in this DLL** (see sections 4 to 6).

## 2. Enumerate: how the two GUIDs are used (closes U15, with a correction)

Function `FUN_180005db4` (worker of `VmbusPipeClientEnumeratePipes`; wrapper at `0x180006d10` turns an HRESULT in the
Win32 facility into a Win32 code and calls `SetLastError`). Medium to high.

1. The first argument is the **device interface class GUID** (this is what the caller passes as `&object+0x68`, table A
   of the icsvcext note). The function creates an empty device info list, calls `DevObjGetClassDevs(list, classGuid, 0,
   0x12)` (flags 0x2 and 0x10: `DIGCF_PRESENT | DIGCF_DEVICEINTERFACE`, from the usual setupapi values; medium) and loops
   `DevObjEnumDeviceInterfaces` until the error is `ERROR_NO_MORE_ITEMS` (0x103 in this code path, shown as the loop end).
2. For each interface it gets the interface detail (the device path), opens the interface's device registry key
   (`DevObjOpenDevRegKey(..., 1, ...)`) and reads the binary value named **`UserDefined`** (UTF-16 name at `0x18000aa58`),
   buffer capacity 0x70 bytes, registry type 3 (`REG_BINARY`).
3. If a callback was given it is called with `(context, <value buffer>, <device path>, <pointer to the 0x70-byte
   buffer>)`. **`vmbuspipe.dll` itself performs no GUID comparison.** The second GUID of the caller is never seen
   by this DLL.
4. The matching is in the caller: `FUN_1800111d0` in `icsvcext.dll` compares the **first 16 bytes of the `UserDefined`
   value** (two 64-bit loads) with the object's second GUID (table B entry, `object+0x78`); on equality it calls
   `VmbusPipeClientOpenChannel(devicePath, 0x40000000)`.

Where `UserDefined` comes from (vmbus.sys, `FUN_1400082dc` at `0x1400082dc`, and `FUN_14002bcf8` at `0x14002bcf8`; high for
the names and sizes, medium for the meaning): when vmbus.sys publishes the device interface of an offer it writes two
`REG_BINARY` values on the interface's registry key: **`InstanceGuid`** (16 bytes, from offer record `+0x10`) and, **only if
bit `0x10` of the byte at record `+0x28` is set, `UserDefined`** (0x70 = 112 bytes, from record `+0x3c`). The record's base
relative to the wire message was not fixed here (the offsets do not line up with the wire offsets in `vmbus-observed.md` by a
constant I could confirm); bit `0x10` is probably the offer's channel-flags named-pipe-mode bit (Linux's `HV_CHANNEL_NAMED_PIPE_MODE`
is 0x10; from memory, not read from a source here: low). The value `UserDefined` is the offer's user-defined bytes.

Answer to U15 (**closed with a correction**, medium): the second GUID is **not** compared with the offer's instance id by
`vmbuspipe.dll`. It is compared by `icsvcext.dll` with the **first 16 bytes of the offer's user-defined data**, and that value
exists only on offers that carry the 0x10 flag. So a Windows guest's `vmicrdv` (and any other component using the same
pattern) opens a channel only if (a) the offer's class GUID is the class the service enumerates (table A), (b) the offer has
the flag bit 0x10 set, and (c) the first 16 bytes of its user data equal the table B GUID. Whether a real Hyper-V host also
puts the same GUID into the instance id field is not shown here (the `InstanceGuid` value exists but this caller does not
read it). For hvworker: offering `[0x11;16]` as instance id will not open a vmicrdv channel; set the instance id **and** the
first 16 user-data bytes to the table B GUID, and set flag 0x10. This changes the icsvcext note's section 3 (which assumed
an instance-id match) and its row for U15.

## 3. Open: ring sizes, flags, open IOCTLs

### 3.1 Client open (`VmbusPipeClientOpenChannel` and `Ex`)

- `VmbusPipeClientOpenChannel(path, flags)` (`0x180006d70`) builds a 16-byte options struct `{u32 version = 1, u32 size =
  0x10, u32 incoming_size = 0, u32 outgoing_size = 0}` and calls `VmbusPipeClientOpenChannelEx(path, flags, &options)`.
  So the plain call asks for default ring sizes. High.
- `Ex` -> `FUN_1800060d4`: requires `version == 1`, `size >= 0x10` and a non-empty path, else `ERROR_INVALID_PARAMETER`
  (0x57). It formats the device name `"%s\incoming_size=%#x,outgoing_size=%#x"` (string at `0x18000aa70`) from the path and the
  two sizes, then `CreateFileW(name, access 0x1f01ff, share 0, security NULL, disposition 4 (OPEN_ALWAYS), flags =
  caller_flags | 0x100000)`. Flag 0x100000 is `FILE_FLAG_SESSION_AWARE`; 0x40000000 from the caller is
  `FILE_FLAG_OVERLAPPED`. High for the constants, medium for the flag names. The returned handle is the pipe.
- **The ring sizes therefore travel in the file name, not in an IOCTL.** vmbus.sys parses them in `FUN_14002c8f8`
  (`0x14002c8f8`): comma-separated `key=value` pairs, keys `incoming_size` and `outgoing_size` (UTF-16 tokens in a table at
  `0x14001a000` and `0x14001a010`), values parsed by `RtlUnicodeStringToInteger` base 0 (so `0x...` hex is accepted). Any other
  key or a pair without `=` gives `STATUS_INVALID_PARAMETER` (0xC000000D). High.
- The sizes are then turned into **page counts** in `FUN_14002c6e0` (`0x14002c6e0`): `pages = ceil(bytes / 4096)`; **default 5
  pages when the size is 0 or the option is absent**; **valid range 5 to 256 pages (20 KiB to 1 MiB)**, otherwise `0xC000000D`.
  The channel is created through `VmbChannelAllocate`, `VmbChannelInitSetFlags(ch, 1)`,
  `VmbClientChannelInitSetRingBufferPageCount(ch, incoming_pages, outgoing_pages)` (argument order as the decompiler shows it:
  incoming from the `+0x14` field, outgoing from `+0x10`), and `VmbClientChannelInitSetTargetFile`. Whether the page count
  includes the ring header page was not read. High for the range and default, medium for the incoming/outgoing order.
  (icsvcext uses the default: it calls the plain `OpenChannel`.)
- The device name has the shape `<token>\<params>` and the first component selects a kind (`FUN_14002e950`): `vdev` ->3,
  `pipe` ->5, `offer` ->1, `kmcl_interface` ->8, `rdma` ->9, or a 0xA4/0xA5-byte (82-character) name ->7. Tokens are at
  `0x14001a020` to `0x14001a060`. The enumerated pipe's device path (from the interface detail) evidently takes the
  form that selects an existing offer; the kind-7 open does a lookup of the offer by the name (`FUN_140007d4c`) and refuses a
  second open of an offer that already has a client (`STATUS_...011F` = `0xC000011F`, "too many opens", medium).

### 3.2 IOCTLs 0x3ec02e and 0x3ec034 (vmbus.sys, `FUN_140004ec4` at `0x140004ec4`; high for the codes, medium for fields)

These are **not** used by `vmbuspipe.dll` (a script search found only 0x3ec03c and 0x3ec058 in it, both server-side). They are in
the vmbus.sys dispatch with 0x3ec008, 0x3ec024, 0x3ec040 and 0x3ec080 and belong to the kernel client (`vmbkmcl`) path already
described in `vmbus-observed.md`. Additional layout seen:

- `0x3ec02e` (`FUN_140004c50`): input 8 bytes (two u32: the ring size in pages, then the downstream offset in pages, as in the
  existing note), output 4 bytes (the GPADL handle); the request is parked and completed from a callback (STATUS_PENDING).
- `0x3ec034` (`FUN_1400050c8`): input **0x80** bytes. The u32 at `+0x78` is a target processor, the u32 at `+0x7c`: **bit 0
  makes the driver apply the `+0x78` value as the channel's target processor first; bit 1 is passed to the open as a
  boolean** (its meaning not read). The first 0x78 bytes are the user data. This refines `vmbus-observed.md` ("u32 at `+0x7c`
  unknown"). Fails with `0xC0000... ` (a "not initialised" status) if the GPADL step did not run first (medium).
- `0x3ec03c` (server offer, in `vmbuspipe.dll` `FUN_180007534`): input structure 0x120 bytes; `0x3ec058` (connect pipe): no
  input, `ERROR_..._0x217` is mapped to "not connected yet". Server offer builds a 0xC0-byte struct `{u32 version = 1, u32 size
  = 0xC0, offer fields...}` out of the caller's offer (class, instance, flags, 120 bytes of user data, sub-channel index...).
  Medium to low (field names not recovered).

## 4. The pipe packet header (flags + size): not in this DLL; evidence and the open point

The header is not built or removed in `vmbuspipe.dll`. In `icsvcext.dll` the reader (`FUN_180010780`) issues overlapped reads
of up to 0x3400 bytes and parses an IC header at **byte 0** of what `ReadFile` returns (icsvcext note, section 4.1). Hence
**on a Windows guest the 8-byte `{flags, size}` header is consumed below `ReadFile`, in the kernel**, for a pipe-mode channel
(the one the enumeration finds: the offer carries bit 0x10). This **agrees** with the Linux observation in
`vmbus-observed.md` (a Linux `hv_utils` reply carries `flags = 1, size = len` before the IC header: Linux's `vmbus_recvpacket`
users skip a `struct vmbuspipe_hdr`) and with hvworker's `pipe_packet` in `crates/hvworker-vm/src/services.rs`, **as far as an
inference goes**: nothing in these three binaries shows the header's field layout or the meaning of flags other than 1. I did
not find the kernel code that adds or strips it (the read/write dispatch callbacks of the pipe handle are among the WDF
callbacks set in `FUN_14002cae0`: `FUN_14002d5f0`, `FUN_14002da30`, `FUN_14002db70`, `FUN_14002d4c0`, `FUN_14002d500`; not read).
Confidence: low-to-medium that the header is stripped in vmbus.sys; **not confirmed or contradicted**: layout, endianness, flag
values. U-item left open.

## 5. End of stream and close

Not visible in `vmbuspipe.dll`: it has no read, write or close logic beyond `CloseHandle`. In `icsvcext.dll` the channel is torn
down by the owner closing the handle and cancelling pending I/O (`CancelIoEx`, per its imports). What a host-side close or rescind
looks like to a guest `ReadFile` (error code, zero-length read) was not read. Open.

## 6. Read/write size limits

Nothing in `vmbuspipe.dll`. In `icsvcext.dll`: reads of up to 0x3400 bytes, accepted IC payload at most 0x33ec bytes, reply payload
at most 0x33eb (icsvcext note 4.1). Kernel-side maxima (ring max packet 0x7fff8 from `vmbkmcl.sys`, per `vmbus-observed.md`) were not
re-derived. A pipe write larger than the outgoing ring minus 8 bytes cannot succeed, so with the default 5-page ring the practical
ceiling is below 20 KiB (low; inferred from the ring size, not read).

## 7. Closure table

| Item | Result | Confidence | Functions |
|---|---|---|---|
| U15 (repeated-byte instance GUIDs) | **Closed, corrected**: the match is on the first 16 bytes of offer user data (`UserDefined`), only present when flag 0x10 is set, made by the caller; `vmbuspipe.dll` does no GUID match | medium | `0x180005db4`, icsvcext `0x1800111d0`, vmbus `0x1400082dc` |
| Open ring sizes | in the file name `...\incoming_size=%#x,outgoing_size=%#x`; defaults 0 = 5 pages; range 5..256 pages | high | `0x1800060d4`, vmbus `0x14002c8f8`, `0x14002c6e0` |
| Open flags | `CreateFileW` access 0x1f01ff, share 0, OPEN_ALWAYS, flags `0x40000000 | 0x100000` | high | `0x1800060d4` |
| IOCTL 0x3ec02e / 0x3ec034 | not in vmbuspipe; layouts 8-in/4-out and 0x80-in in vmbus.sys | medium | vmbus `0x140004c50`, `0x1400050c8` |
| Pipe header flags + size | not in this DLL; consistent with an in-kernel 8-byte header; layout not confirmed | low | none |
| End of stream, read/write limits | not in these binaries; icsvcext limits as before | low | none |

## 8. Proposed tests for `hvworker-vmbus` / `hvworker-vm`

1. Offer the RDV class `276aacf4-ac15-426c-98dd-7521ad3f01fe` with instance GUID `f5bee29c-1741-4aad-a4c2-8fdedb46dcc2` **and**
   the same 16 bytes at the start of the offer's user data, flag 0x10 set, on a Windows guest; check the guest's `vmicrdv`
   opens it (GPADL, OPEN). Variants to separate the three conditions: (a) instance GUID only, user data zero; (b) user data only,
   instance GUID `[0x11;16]`; (c) flag 0x10 clear. Expectation from this note: only the full set opens (a and c fail, b opens).
2. A unit test in `hvworker-vmbus` that builds a pipe-mode offer and asserts that user data bytes 0..16 equal the instance GUID
   and the flag bit 0x10 is set (a regression guard for the offer builder).
3. A ring-size test: offer ring sizes of 5 pages (20 KiB) to match the default the guest asks for, and check the open request's
   GPADL length matches.
4. Pipe header: a recorded-guest test that a reply to a Windows guest's read of a pipe-mode channel is accepted with the 8-byte
   header and, as a separate case, with the header omitted; expectation unknown, which is the point (it settles section 4).

## 9. Open items

- The kernel read/write callbacks of the pipe handle (vmbus.sys `FUN_14002d5f0` family): header layout, flag values, end of
  stream and error codes, the per-I/O maximum.
- The base offset relation between vmbus.sys's offer record and the wire message (to name the flag byte and the user-data
  offset exactly).
- Whether the `UserDefined` of a real host's IC offers holds the table B GUID (needs a live guest trace or the host offer
  builder in `vmwp`/`vmiccore`).
