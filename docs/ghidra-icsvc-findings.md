# Ghidra findings: the Windows guest integration services (`icsvc.dll`), against hvworker's IC codec

Written 2026-12-19. Read-only reverse engineering of the guest-side Windows binary `C:\Windows\System32\icsvc.dll`
(359,776 bytes, image base `0x180000000`, imported into the Ghidra project `hyperv` as `/guest/icsvc.dll`). Nothing was
run, patched or written; the original binary was only read through Ghidra. No decompiler dump is kept here: function
addresses, constants, small layouts and one-line evidence summaries only. This note closes or narrows U1 to U13 of
`docs/windows-guest-services-plan.md` (its rung R0) and lists the places where `crates/hvworker-hv/src/ic` and
`crates/hvworker-vm/src/services.rs` disagree with what the guest binary does.

Confidence words: **high** = a constant or a branch read directly in decompiled code and consistent across two
functions; **medium** = read once, or a field name inferred from a Win32 call it feeds; **low** = inferred, not traced.

Scope: only `icsvc.dll` was read. The VSS service lives in a different DLL (`icsvcvss.dll`) and the RDV service in
`icsvcext.dll`; neither was analysed beyond one byte search (section 9). The Ghidra listing of this program is thin
(functions are reached through vtables and thunks, and automatic cross-references to data are partly missing), so
addresses below are function entry points taken from the decompiler and from vtable slots read as raw bytes.

## 1. How the DLL is organised (high)

- Exports: `GuestInterfaceServiceMain` (`0x1800061b0`), `HeartbeatServiceMain` (`0x1800061d0`), `KvpexchangeServiceMain`
  (`0x1800061e0`), `ShutdownServiceMain` (`0x180006200`), `TimesyncServiceMain` (`0x180006220`), `VMSessionServiceMain`
  (`0x180006240`). Each is a stub that loads the address of a static service object and jumps into one shared runner,
  `FUN_18002a67c` (source path in its log strings: `onecore\vm\ic\framework\icchild.cpp`). A svchost-style host process
  calls the export for the service it hosts; there is no VSS or RDV export in this DLL.
- A static service object per service (heartbeat `0x18004a1b0`, KVP `0x18004a230`, shutdown `0x18004a3c0`, time sync
  `0x18004a440`, guest interface `0x18004a120`) holds: vtable pointer, **IC type number at +8** (1, 2, 3, 4, and 7 for the
  guest interface), **message-version count at +0x30**, **pointer to the message-version array at +0x38**, and the service
  name (wide string) at +0x40 (`vmicheartbeat`, `vmicguestinterface`, ...).
- The framework (`icfeaturetransport.cpp`, `icendpoint.cpp`, `ictransportvmbus.cpp`) opens a channel for the type, builds
  an endpoint (`FUN_18002af94`/`FUN_18002b9b0`), keeps a handler table indexed by message type at endpoint +0x40
  (type 1 at +0x48, type 2 at +0x50, type 3 at +0x58, type 4 at +0x60), and imports `VmbusPipeClientOpenChannel` and
  `VmbusPipeClientEnumeratePipes` from `vmbuspipe.dll` for the transport. Which GUIDs `VmbusPipeClientOpenChannel` is called
  with was not traced (section 9); the GUID tables below are read, the call wiring is inferred.

## 2. Service GUIDs it knows (closes U1 and U13 for this DLL; high for the table, medium for the use)

`FUN_18002aa0c(type)` looks up **two GUIDs by IC type** (`FUN_18002c32c`: valid for type 0 to 8 only, 16 bytes each) with the
log strings "GUID lookup failed for TypeGuid" and "... InstanceGuid" and passes both to the transport object
(`FUN_18002c40c`, which stores them side by side at +0x68 and +0x78). Tables at `0x18004be50` (class/type GUIDs) and
`0x18004bdc0` (instance GUIDs):

| IC type | Class (type) GUID | Instance GUID | Service |
|---|---|---|---|
| 0 | `9722c3e7-8f86-456d-8b6c-6009da4ccd0b` | `77b80a1a-c226-427b-b65b-dba0df85c812` | not named here (the DLL also exports `VMSessionServiceMain`; the link is not traced) |
| 1 | `57164f39-9115-4e78-ab55-382f3bd5422d` | `fd149e91-82e0-4a7d-afa6-2a4166cbd7c0` | heartbeat |
| 2 | `a9a0f4e7-5a45-4d96-b827-8a841e8c03e6` | `242ff919-07db-4180-9c2e-b86cb68c8c55` | KVP |
| 3 | `0e0b6031-5213-4934-818b-38d90ced39db` | `b6650ff7-33bc-4840-8048-e0676786f393` | shutdown |
| 4 | `9527e630-d0ae-497b-adce-e80ab0175caf` | `2dd1ce17-079e-403c-b352-a1921ee207ee` | time sync |
| 5 | `35fa2e29-ea23-4236-96ae-3a6ebacba440` | `2450ee40-33bf-4fbd-892e-9fb06e9214cf` | VSS (the service itself is in `icsvcvss.dll`, not read) |
| 6 | `276aacf4-ac15-426c-98dd-7521ad3f01fe` | `f5bee29c-1741-4aad-a4c2-8fdedb46dcc2` | RDV candidate (see below) |
| 7 | `34d14be3-dee4-41c8-9ae7-6b174977c192` | `eb765408-105f-49b6-b4aa-c123b64d17d4` | guest service interface |

- **U1 closed for the four services hvworker offers (high):** the Windows guest uses exactly the class GUIDs hvworker offers
  (heartbeat, time sync, shutdown, KVP), and the IC type number of each equals the table index (1, 2, 3, 4). The
  message-type numbers on the wire (1 heartbeat, 2 KVP, 3 shutdown, 4 time sync, 7 guest service) are the handler-table
  indices of section 3 (high).
- **U13 narrowed (medium):** `276aacf4-ac15-426c-98dd-7521ad3f01fe` is entry 6 of this type table, between VSS (5) and the
  guest service interface (7), so it is a real IC type slot of the guest framework. A byte search finds the same 16 bytes in
  `icsvcext.dll` (at `0x18001ea60`), the DLL the plan names for `vmicrdv`/`RdvServiceMain`. That this is the RDV class is
  therefore strongly supported but not traced to `RdvServiceMain`'s own channel code.
- **U15 evidence (high for the values, medium for the use):** the guest has a fixed, per-type **instance GUID** (column 3,
  the values the real host uses) next to the class GUID. hvworker offers instance GUIDs `[0x11; 16]`, `[0x22; 16]`, ... A guest
  that opens a channel by (class, instance) pair would not match them. Whether `VmbusPipeClientOpenChannel` filters on the
  instance is the open half of U15.

## 3. IC framing, header validation and version negotiation (closes the framing part of U2, U4, U5, U7)

All in `icendpoint.cpp`; entry points `FUN_18002b55c` (receive and validate), `FUN_18002b798` (dispatch), `FUN_18002b0c4`
(negotiation), `FUN_18002bc34` (send a reply), `FUN_18002c72c` (build a header).

- **Header layout and sizes (high):** 0x14 bytes: frame version u32 at +0 (major u16, minor u16), message type u16 at +4,
  message version u32 at +6, payload size u16 at +10, status u32 at +12, transaction id u8 at +0x10, flags u8 at +0x11
  (reply builder writes **5**), two reserved bytes. A packet is accepted only when `payload size + 0x14` equals the length
  the parser reports; at least 0x14 bytes; the whole read must satisfy `length - 0x14 <= 0x33ec` (so at most 0x3400 bytes);
  several messages may be concatenated in one read and are processed in turn. A reply body is limited to 1..0x33ec bytes
  (or none). These agree with `ic::HEADER_SIZE`, `MAX_PAYLOAD` 0x33ec and `MAX_PACKET` 0x3400.
- **Request versus reply (high):** `(flags & 5) == 5` is a reply and goes to the pending-request matcher
  (`FUN_18002c8f8`, matched on the transaction id byte); anything else is a request and goes to the handler registered for
  the message type. An unregistered type is logged ("No registered message handler") and **dropped without any reply**.
- **Version fields of the header (high, and the first significant mismatch):** for a **negotiation** message (type 0)
  the guest requires the frame version **and** the message version in the header to be **0.0** (`FUN_18002c638` is
  "both halves zero"; the failure text is "Invalid message header for version negotiation"). For every **other** message
  the header must carry non-zero versions that equal the negotiated pair exactly ("Invalid message header with incorrect
  version"), and sending a feature message before negotiation completes is refused by the guest's own send path. Invalid
  headers are dropped silently.
- **Negotiation payload (high):** at least 0xc bytes; u16 framework count, u16 message count, four reserved bytes, the
  framework versions, then the message versions (same as `ic::negotiate`). The guest's framework list is a constant at
  `0x18003be18`: **1.0, then 3.0**. Version comparison is exact equality of major and minor (`FUN_18002c5fc`). The selection
  loop (`FUN_18002c654`) runs over the **guest's own list** in order and keeps the **last** guest entry that the host also
  listed, so the guest prefers its later (higher) entries, and the choice does not depend on the order of the host's list.
  Each of the framework and the message lists is chosen independently.
- **Negotiation reply (high):** success = status 0, header versions 0.0 and 0.0 (the reply to type 0 does not echo the pair),
  payload 16 bytes: u16 1, u16 1, u32 0, chosen frame version u32, chosen message version u32. **Failure = status 0 and an
  8-byte all-zero payload (both counts zero)**, not an error status. The guest stores the pair only on success.
- **Every other reply (high):** header copies the request's type and transaction id, carries the negotiated versions, flags 5,
  status as given, payload size as given (the shutdown and KVP-error paths can send size 0).
- **Guest message-version lists (high for the decoded values, medium that the array is the one offered to the endpoint;
  `FUN_18002abf0` passes `+0x30`/`+0x38` of the service object to the endpoint initialiser):**

| Service | Guest message versions (ascending as stored) | hvworker offers | Result with hvworker as host |
|---|---|---|---|
| heartbeat | 3.0, 3.1 | 3.0, 4.0 | 3.0 |
| KVP | **5.0 only** | 3.0, 4.0, 5.0 | 5.0 (Linux chose 4.0; a Windows guest will pick 5.0) |
| shutdown | 1.0, 3.0, 3.1, 3.2 | 1.0, 3.0, 3.1, 3.2 | 3.2 |
| time sync | **4.0 only** | 3.0, 4.0 | 4.0 |
| guest interface | 1.1 | not offered | n/a |

  The frame list is 1.0, 3.0 for every service; hvworker's host frame list is 1.0, 3.0, so frame 3.0 is chosen. **U2 (heartbeat
  versions), U4 (time sync versions), U5 (shutdown versions) and U7 (KVP version) are closed for the version question**:
  a Windows guest negotiates with hvworker's present offer lists in every case, but a time-sync-only offer of 3.0 would fail
  ("No compatible message version found" and a zero-count reply) and so would a KVP offer without 5.0.
- **Guest-initiated transport details not seen:** the guest never sends a request of its own in any handler read (no
  heartbeat from the guest, no guest-initiated KVP); the only guest-sent frames are replies. `docs`' statement that
  `KvpStore::handle_request` serves guest-initiated requests has no support in this DLL (see section 8).

## 4. Heartbeat (closes U2; handler `FUN_18000e320`, validator `FUN_18002fc1c`; high)

- Registered for type 1. **Accepted request payload: at least 16 bytes.** Layout checked by the validator: u64 sequence at
  +0, u32 at +8 (an application-state value that must be 0 to 3), 4 reserved bytes at +0xc (unconstrained). Bytes beyond 16
  are not examined, so a 40-byte payload is accepted (the Linux-observed size), and so is 16.
- **Sequence rule:** the sequence must be non-zero. The guest keeps the value it last answered (request + 1, in the global
  `0x18004c800`, initially 0). A request is accepted when that stored value is 0, **or** the request equals 2, **or** the
  request equals stored + 1. Because the stored value is request + 1, a host must advance by **2** per request (1, 3, 5, ...);
  a +1 step (1, 2, 3, ...) is refused after the second request. A refused request is logged ("Invalid heartbeat data,
  dropping message") and **gets no reply**.
- **Reply:** exactly **16 bytes** (`FUN_18002bc34(..., 0x10, status 0)`): u64 request + 1, u32 application state
  (0 -> 1, 1 -> 2, 2 -> 3, anything else -> 1, taken from a COM application-health object), 4 reserved bytes. Status 0,
  flags 5, versions as negotiated. **A Windows guest replies with a 16-byte payload even when the host sent 40**, where the
  recorded Linux guest echoed 40.
- The message version (3.0 or 3.1) changes nothing in this handler.

## 5. Time sync (closes U3 and U4 for message layout, flags, time base; handler `FUN_1800269e0` -> `FUN_180026a68`; high unless noted)

- Registered for type 4. The handler does nothing (returns, no reply) if the negotiated message **major** is below 4; the
  guest only lists 4.0, so every negotiated channel qualifies.
- **Payload: at least 0x18 (24) bytes**, validated by `FUN_180030cf4`: u64 **parent time** at +0, u64 **reference time** at
  +8, u8 **flags** at +0x10 which **must be 1 or 2** (any other value, including 0, fails the "constraint" check), u8 at
  +0x11 and u8 at +0x12 (leap and stratum in the usual naming; not constrained), then 5 reserved bytes (+0x13 to +0x17,
  unconstrained). A shorter payload is logged ("Invalid message data") and **dropped with no reply**.
- **Reply:** the same 0x18 bytes echoed back, status 0, after the sample was processed. No reply is sent when the sample is
  rejected.
- **Time base (high):** parent time is a Windows FILETIME-style count of 100 ns ticks since 1601-01-01 UTC; the guest feeds
  `parent + elapsed` straight into `FileTimeToSystemTime` and `SetSystemTime`.
- **Use of the reference time (high):** the guest reads its own hypervisor reference time through a device I/O control
  (`DeviceIoControl`, code `0x32c004`, on a handle opened with `CreateFileW` at start-up on a device path built from the
  strings `\\.\` and `\VmGid`; the device name is medium confidence). If the sample's reference time is **not strictly less**
  than the guest's own reference time the sample is rejected ("Invalid reference time received") and there is no reply.
  Otherwise the guest computes `adjusted = parent + (guest_reference_now - sample_reference)` and compares it with its own
  precise system time.
- **What flag bit 0 does (medium-high):** with flags = 1 (sync) the guest **steps its clock with `SetSystemTime`** when it
  is behind the host estimate, or when the difference exceeds a window; with flags = 2 (sample) it only hands the sample to
  the time provider (`vmictimeprovider`, via a shared structure) unless the difference exceeds the window. The window is
  read from `HKLM\SOFTWARE\Microsoft\Virtualization\TimeSync`: value `TimeSampleWindowInMicroseconds` (x 10 -> ticks) or, if
  absent, a second value counted in seconds (x 10,000,000); default **5 s** (`0x02faf080` ticks, global `0x18004bcd0`). The
  second value's exact name was seen but not recorded here (low).
- Consequence for hvworker's constant sample (parent `134_100_000_000_000_000`, reference 0, flags 1): a Windows guest would
  accept it (0 is below its reference time), compute a parent time of that constant plus the guest's reference time, and
  **step the guest clock to it** because flag bit 0 is set. This is the behaviour owner question W15 asked about; the default
  there (samples only) corresponds to flags = 2, not 0.

## 6. Shutdown (closes U5; handler `FUN_180025900`, validator `FUN_180030a80`; high unless noted)

- Registered for type 3. Payload must be at least **0x80c (2060)** bytes (`reason` u32 at +0, `timeout` u32 at +4, `flags` u32
  at +8, message at +0xc for 0x800 bytes). The validator additionally requires **`flags < 6`**: values 0 to 5 pass, 6 and above
  are refused ("Invalid shutdown message", no reply).
- **Flag bits (high, read from the argument set-up of `InitiateSystemShutdownExW`):** **bit 0 = force applications closed**
  (`bForceAppsClosed`), **bit 1 = restart after shutdown** (`bRebootAfterShutdown`), **bit 2 = hibernate** (selects a
  different path: `GetPwrCapabilities`, a thread that suspends; refused with `0x80070032` if hibernate is not available).
  `reason` is passed unchanged as `dwReason`; `timeout` seconds as `dwTimeout`. The message at +0xc is passed as
  `lpMessage` of the **wide** function, so it is **UTF-16LE text, not UTF-8**, up to 1024 characters.
- Security context: with bit 0 clear the guest tries to run the request as the console user (token of the active console
  session, impersonated); with bit 0 set (or no console user) it impersonates itself.
- **Reply (high):** header only: **payload size 0**, status **0** on success or the Win32 error as `0x8007xxxx` on failure,
  flags 5. It is sent **after** the shutdown call returned, not echoed from the request. The recorded Linux guest echoed the
  2060-byte payload; a Windows guest sends none.
- Whether the guest then powers off through the hardware-reduced FADT sleep control register (U6) is **not** a property of
  this DLL (the OS shutdown path takes over); U6 stays open.

## 7. KVP (narrows U7 and U8; handler `FUN_180010b90`; high unless noted)

- Registered for type 2. The guest implements the **host-initiated** operations only; it never originates a KVP request.
- Payload: first two bytes are **operation** and **pool**. Minimum payload 2 bytes for the header; operations 1 to 3 need at
  least **0xa14 (2580)** bytes; operations **4 and 5 need at least 0x1d04** and answer with **0xe84** bytes (these are the IP
  configuration pair; the layout was not read). **Operation 0 (get) is not implemented**: any operation outside 1 to 5 ends in
  an invalid-argument error (`0x80070057`) and the code path read sends no reply.
- Operation 1 (**set**): value type u32 at +4 (the registry type is used as given: 1, 2, 4, 11 and others pass through), key
  at +0x10 (UTF-16, up to 0x200 bytes), value at +0x210 (up to 0x800 bytes; a size above 0x800 is refused); stored with
  `RegSetValueExW` under the pool's registry key. Reply: the request echoed, 0xa14 bytes, status 0.
- Operation 2 (**delete**): key at +8; a missing value is not an error. Reply: 0xa14 bytes, status 0.
- Operation 3 (**enumerate**): index u32 at +4; the guest calls `RegEnumValueW` with that index on the pool key and writes the
  key at +0x14 (size, in bytes with the terminator, at +0xc) and the value at +0x214; reply 0xa14 bytes, status 0. An index
  past the end makes `RegEnumValueW` return `ERROR_NO_MORE_ITEMS` (259), converted to `0x80070103`; how that status reaches
  the wire header was **not** established (the error leaves through a C++ exception in the framework's message-handler
  scope, whose reply path was not read) (medium-low). The host-side note that the end of an enumeration is status
  `0x80070103` stays unconfirmed from the guest side.
- **Pools (high):** the four pools are registry keys under `HKLM\SOFTWARE\Microsoft\Virtual Machine`: pool 0 = `External`,
  pool 1 = `Guest`, pool 2 = `Auto`, pool 3 = `Guest\Parameters`. A fifth table slot is null, so pool index 4 or above is
  refused (`FUN_180013038`, `0x80070057`). The service creates the keys at start-up. So the **Windows guest store is the
  registry** and a pool-file format does not exist on Windows, and the items the guest publishes by itself (pool 1 and the
  intrinsic items of pool 2, U8) are written by other code in the service that was not read (open).

## 8. Services and parts not in this DLL, and open items

- **Guest service interface (type 7, `GuestInterfaceServiceMain`):** present; guest message version **1.1**; its handler was not
  read (U9b stays open).
- **VSS (type 5):** its class and instance GUIDs are in the table but there is no service main in `icsvc.dll`; the code is in
  `icsvcvss.dll`, not analysed. **U9 stays open.**
- **VM session (`VMSessionServiceMain`):** the export and a type-0 GUID pair exist; not analysed, and not tied to rdpkit's
  `999E53D4-...` id.
- **Hyper-V sockets, RDV channel (U10, U11, U12, U14):** not part of this DLL. `hvsocket.sys` and `icsvcext.dll` are imported
  in the same Ghidra project and were not read for this note.

## 9. Closing table (what each U number now is)

| U | State | Where |
|---|---|---|
| U1 | **closed** for heartbeat, time sync, shutdown, KVP (and the guest interface, VSS and slot 6 GUIDs are tabulated); high | section 2 |
| U2 | **closed**: accepts payload >= 16 including 40; replies 16 bytes; versions 3.0 and 3.1; sequence rule found; high | sections 3, 4 |
| U3 | **closed** for payload layout (24 bytes), flags (1 sync, 2 sample, others refused), time base (1601 100 ns), reference-time use; medium-high for the step-versus-sample details | section 5 |
| U4 | **closed**: only 4.0; high | sections 3, 5 |
| U5 | **closed**: versions 1.0, 3.0, 3.1, 3.2; flags 1 force, 2 restart, 4 hibernate, below 6; UTF-16 message; empty-payload reply; high | section 6 |
| U6 | **open** (the OS performs the power-off) | section 6 |
| U7 | **partly closed**: guest version 5.0 only, no daemon needed (registry-backed service); the 0x80070103 wire path unconfirmed | section 7 |
| U8 | **open**: which items the guest publishes was not read; the pool-to-registry mapping is known | section 7 |
| U9, U9b | **open** (VSS in `icsvcvss.dll`; guest-service handler unread) | section 8 |
| U10, U11, U12 | **open** (outside `icsvc.dll`) | section 8 |
| U13 | **narrowed**: GUID is IC type slot 6 in the guest framework table and also present in `icsvcext.dll`; high that it is a real class, medium that it is RDV | section 2 |
| U14 | **open** | |
| U15 | **narrowed**: the real instance GUIDs are tabulated; whether a repeated-byte instance GUID is accepted depends on the open call, not traced. **Later (6ddf532):** closed with a correction in `docs/ghidra-vmbuspipe-findings.md` section 2: the match is on the user data of a pipe-flag-0x10 offer | section 2 |
| U16 | **open** | |

## 10. Mismatches with hvworker, as proposed tests

None of these has been written; names are proposals. "Profile" is the `windows-assumed` profile of rung R2, which can now be
renamed `windows-icsvc-read` for the items below because each value has a function address. Files read:
`crates/hvworker-hv/src/ic/{mod,heartbeat,timesync,shutdown,kvp}.rs`, `crates/hvworker-vm/src/services.rs` (lines near 286 to 500).

1. **Negotiation header versions.** hvworker sends the negotiation request with frame **1.0** (`services.rs`
   `ic_request(NEGOTIATE_TYPE, (1, 0), (0, 0), ...)`, `ic::timesync::negotiate_packet` sets `frame = 1.0`). The Windows guest
   refuses a negotiation whose header versions are not both 0.0 and answers nothing. Test
   `windows_profile_drops_a_negotiate_request_with_a_nonzero_header_version`; fix: send 0.0/0.0 (the value
   `IcHeader::request` already uses). Real-host behaviour for this field is not shown here (a Linux guest ignored it), so
   the same test should pin whichever value the host binary sends once that is known.
2. **Heartbeat reply size.** `ic::heartbeat::seq` and `is_valid_reply` require **exactly 40** bytes (`PAYLOAD_SIZE`) and
   `services.rs` reads `HEADER_SIZE..HEADER_SIZE + 40` from the reply. A Windows reply is **16 bytes**. Tests:
   `heartbeat_reply_of_16_bytes_is_accepted`, `heartbeat_reply_of_40_bytes_is_accepted` (both read the first 8 bytes only);
   `heartbeat_request_payload_may_be_16_or_40`; request `application state` field at +8 must be 0 to 3.
3. **Heartbeat sequence step.** The guest accepts only request 2 or `previous + 2` (after the first non-zero value); `build_request`
   callers that count 1, 2, 3 would be dropped silently from the third request. Test
   `heartbeat_sequence_steps_by_two_like_the_host_and_never_sends_zero` (a periodic supervisor, R3, must use +2; the request
   value 0 is invalid).
4. **Time sync payload size, flags and effect.** hvworker's sample is **22 bytes** (`ic::timesync::PAYLOAD_SIZE`,
   `to_payload`), and the inline builder in `services.rs` sends 22 bytes too. The Windows guest requires **at least 24** and
   silently drops anything shorter. `FLAG_PROBE = 0` is **refused** (flags must be 1 or 2), so probe is not a valid value
   at all. `from_payload` refuses a 24-byte payload (`SizeMismatch`), which is the size a Windows guest replies with. Tests:
   `timesync_sample_is_24_bytes_with_five_reserved`, `timesync_flags_other_than_1_or_2_are_not_sent`,
   `timesync_reply_of_24_bytes_parses`, `timesync_reference_time_is_below_the_guest_reference_time` (a clock-trait
   contract: `reference_time()` must be the hypervisor reference counter and must not exceed the guest's; hvworker's
   `SystemClock` counts from creation and `FixedClock::LEGACY` is 0), and
   `timesync_flag_1_is_not_sent_without_the_owners_word` (W15: flag 1 steps the guest clock).
5. **Time sync epoch.** `UNIX_EPOCH_AS_TICKS` (1601 base) is now confirmed; the doc comments that say unconfirmed (U3) can be
   updated and the test `the_system_clock_is_after_2020_in_1601_ticks` stays valid.
6. **Shutdown payload and reply.** (a) The message field is **UTF-16LE** on Windows; `ShutdownRequest` encodes UTF-8 and
   rejects non-UTF-8, so a request text appears as garbage (a Windows guest reads two UTF-8 bytes as one wide character).
   Test `shutdown_message_is_utf16le_for_the_windows_profile`. (b) Flags: add `FLAG_RESTART = 2` and `FLAG_HIBERNATE = 4`;
   reject flags >= 6 when building (`shutdown_request_with_flags_6_or_more_is_not_built`). `FLAG_FORCE = 1` agrees.
   (c) `ShutdownReply::to_packet` echoes the request payload and `write_packet` rejects empty payloads, so the codec cannot
   model the Windows reply (status in the header, payload size 0); `from_packet` already parses it. Test
   `shutdown_reply_with_no_payload_is_accepted_and_status_is_read`. (d) The request is built with zero versions
   (`ShutdownRequest::to_packet`), which a Windows guest refuses after negotiation (it needs the negotiated pair); the
   monitor in `services.rs` already passes the negotiated versions, so the test is for the standalone `to_packet`:
   `shutdown_packet_carries_the_negotiated_versions`.
7. **KVP.** Offer list (3.0, 4.0, 5.0) works (5.0 chosen). A Windows guest answers only operations 1, 2, 3 (and 4, 5 with the
   IP layouts), so `Operation::Get` (0) and guest-initiated serving (`KvpStore::handle_request`) have no Windows
   counterpart: label them "Linux/unconfirmed" and add `kvp_get_is_not_sent_to_a_windows_profile`. `POOL_COUNT = 4` agrees
   with the four registry keys, and the set/delete/enumerate offsets agree with `build_set` (type +4, key +0x10, value
   +0x210) for the part read; the **size fields** (`build_set` writes key size at +8 and value size at +0xc) were not
   confirmed individually, and `build_delete` (key size +4, key +8) matches the guest's key position (+8). Tests:
   `kvp_set_with_value_over_0x800_is_refused_by_the_codec` (already implied), plus a negotiate test that a Windows
   profile that lists only 5.0 selects 5.0 and an offer without 5.0 fails with a zero-count reply
   (`negotiate_reply_with_zero_counts_means_no_common_version`; `parse` must treat it as a refusal, not as `Invalid`).
8. **Negotiation reply header.** For a negotiation reply a Windows guest sets header versions 0.0/0.0 and status 0, and
   signals failure by a 16-versus-8-byte payload with zero counts. `ic::timesync::parse_negotiate_reply` requires the
   first versions to be in the offered lists, so an 8-byte zero-count reply returns `Invalid`; add
   `negotiate_failure_reply_is_reported_as_no_common_version`.
9. **Instance GUIDs.** `vm/offers.rs` uses repeated-byte instance GUIDs; the real host values are in section 2. Proposed test
   `offer_instance_guids_match_the_real_host_table_when_the_windows_profile_is_selected` (the six values; note the guest
   was not shown to filter on them). **Status 2026-12-19:** landed for the four components in 5b6258b (`WINDOWS_*_INSTANCE` in
   `hvworker-vm/src/vm/offers.rs`, test `vm::offers::tests::the_windows_profile_uses_the_instance_guids_of_the_guest_table`); the guest
   matches the first 16 user-data bytes of a pipe-flag-0x10 offer, not the instance GUID (`docs/ghidra-vmbuspipe-findings.md`
   section 2), so the four offers still carry neither.
10. **Message sizes.** `MAX_PAYLOAD` 0x33ec and `MAX_PACKET` 0x3400 agree with the guest (`FUN_18002b55c`, `FUN_18002bc34`);
    no test needed, add a one-line comment citing this note.

## 11. Method and limits

- Tools: Ghidra MCP on `http://127.0.0.1:8089`, project `hyperv`, program `/guest/icsvc.dll`; list/search strings, byte
  patterns, raw memory reads and the decompiler only. The program's listing is mostly undisassembled (function bodies are one
  byte; automatic data and call cross-references are missing), so call chains were followed through the decompiler and vtable
  slots, not through Ghidra's call graph. One `disassemble_bytes` call was made on `0x1800061a0` (160 bytes of export stubs)
  to see them, and one `run_analysis` call was started once, as the coordinator advised, after the first cross-reference
  queries came back empty; it was still running when this note was written, so nothing in this note depends on its result.
  No rename, retype, comment, struct or save was made.
- Not read: `icsvcvss.dll`, the body of `icsvcext.dll`, `hvsocket.sys`, `vmbuspipe.dll`, `vmictimeprovider.dll`, the
  heartbeat COM application-health class, the KVP IP-info layouts (ops 4 and 5), the KVP guest-published items, the guest
  service interface handler, and the call to `VmbusPipeClientOpenChannel` (so the class/instance wiring of section 2 is
  inferred from the two tables handed to the transport object).
- A conflict to keep in view: the decompiler lost some arguments of `InitiateSystemShutdownExW` (shown with two); they were
  recovered from the instruction bytes at `0x180025b7b`. All other facts are from decompiled code.
