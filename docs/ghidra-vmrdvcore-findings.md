# Findings: the guest `vmrdvcore.dll` (read-only, Ghidra)

Written 2026-12-19. Read-only reverse engineering of `C:\Windows\System32\vmrdvcore.dll` (503,808 bytes, x64, image base
`0x180000000`, 1,324 functions after analysis) in the Ghidra project `hyperv`, program `/guest/vmrdvcore.dll`. It follows
`docs/ghidra-icsvcext-findings.md` (vmicrdv loads this DLL and calls `VmRdvCore_CreateInstance`) and targets item U13 and the RDV
row of `docs/windows-guest-services-plan.md`, and question W10. Nothing was run, patched, renamed or saved; no symbol or PDB
download. No decompiler dumps are kept here, only summaries, constants and small layouts.

Process facts: `import_file` with `auto_analyze=false` into `/guest`, then one `run_analysis` and polling `analysis_status` until
`analyzing` was false (function count went 975, 1038, 1324). Xrefs and callees were checked against decompilation before being
trusted. Several read-only scripts (`Pb*` class names: a UTF-16 string scan, a decompile grep over `0x180040000..0x180048a00`, a
GUID decoder) were run; they left no files. The one addition to the earlier note is a re-read of `icsvcext.dll` `0x1800111d0`
(a getter-only decompile), see 3.4. Confidence words as in the icsvcext note: **high** = constant or table read from the image;
**medium** = read from decompiled code with some indirect calls unresolved; **low** = inference. Addresses are image addresses.

## 0. Summary of answers

| Question | Answer | Confidence |
|---|---|---|
| What does `icsvcext` pass to `VmRdvCore_CreateInstance`? | `(int type = 1, void** out_instance)`. No GUID, no channel handle, no pipe handle. | high |
| Does the instance receive the VMBus pipe channel from `icsvcext`? | No. It opens its own VMBus pipe by device-interface notification and `VmbusPipeClientOpenChannel`. | medium to high |
| Is the RDP byte stream tunnelled over the VMBus pipe in this DLL? | No evidence. The pipe carries control messages (endpoint protocols: allow-list, task manager, zero-config, UVHD, trace). No TLS/SSPI/CredSSP import, no socket creation, no TCP port, no Hyper-V socket id. | medium to high |
| Loopback to local TermService? | No connection to it. The DLL only reads and sets TermService registry values and waits for the RDP listener (readiness check). | medium |
| Framing on the channel | Message-oriented stream, read buffer `0x4000`, no extra header added or stripped by the stream layer. One 4-byte-header frame is known: `0x0999` trace line. | medium |
| The `ping` and its UTF-16 string | Nothing in this DLL consumes the IC `ping` of `icsvcext`. The only guest-to-host UTF-16 line in this DLL is the `0x0999` trace text (255 wide chars max). The IC ping string stays unexplained. | medium for the trace; open for the ping |

## 1. What the DLL is

| Fact | Address | Evidence | Confidence |
|---|---|---|---|
| Exports: `VmRdvCore_CreateInstance` (ordinal 1), `VmRdvCore_GetInstance` (2), `VmRdvCore_TerminateInstance` (3), plus the entry. File description string `VmRdvCore EndPoints`. | `0x1800039c0`, `0x1800039d0`, `0x1800039e0` | export list; version resource | high |
| It is a library of several **endpoints** hosted in the guest and in the host's per-VM process (the same image is used for both roles): allow-list (RemoteApp style `CHECK_APP_ALIAS`, `CHECK_APP_FULL`, `PUSH_ALLOW_LIST`), task manager (including a Windows Update task), unified API, session monitor, zero-config (domain join wait, enabling RDP, waiting for the RDP listener), and a user-disk (UVHD) profile control channel. Names found: `RdvVmEndPointTransport`, `RdvVmEndPointZeroConfig`, `RdvVmEndPointTaskManager`, `RdvVmEndPointSessionMonitor`, `RdvVmEndPointUnifiedApi`, `RdvVmEndPointAllowList`, `RdvVmTraceChannel`. | strings `0x180057e48..0x18006b9e0` | wide strings | high for existence; medium for the grouping into one product |
| It is not an RDP implementation. Imports include registry, services, WTS session APIs, WMI/COM, RPC (ncalrpc), VDS/VirtDisk, but **no** `secur32`/`sspi`/`schannel`, no winsock socket calls (only `WSAGetLastError`, `GetAdaptersAddresses`, `InetNtopW` for IP configuration). | import list | import table | high |

## 2. `VmRdvCore_CreateInstance`

| Item | Address | Evidence | Confidence |
|---|---|---|---|
| Signature as used: `int CreateInstance(int type, void** instance)`; `instance == NULL` returns `E_POINTER` (`0x80004003`). `TerminateInstance` takes no useful argument; `GetInstance` is a third export. | `0x1800039c0` (body mirrors `0x180005fac`) | decompilation | high |
| `type` selects the transport role in a factory (`0x18003dbe0` allocates `0x98` bytes, constructor `0x18003d8a0`). Role number: **1 = guest side** (log tag "GUEST"/"Guest"), **2 = VM host side** (tag is the VM's `ElementName` from `Msvm_ComputerSystem`), **3 = VDEV** (host side, tag "VDEV"). Role 1 = VMBus pipe only; role 2 = named pipe only; role 3 = both (flag bits 1 = VMBus pipe, 2 = named pipe). | `0x180041854`, `0x180040640`, `0x180047690` | tag selection and flag assignment read directly; the "host/guest" reading is inferred from the tags | medium to high |
| With `type == 1` it sets the endpoint name `RdvVmEndPointTransport`, a zero endpoint id at props `+0x70`, and the **instance GUID `f5bee29c-1741-4aad-a4c2-8fdedb46dcc2`** at props `+0x80` (bytes at `0x180058098`, read by `0x180006154`), then creates the other endpoints in the guest process (`0x1800492d0`, `0x180008b78`, `0x18000e314`, `0x18000fe54`, `0x1800118a0`, `0x18001587c`). | `0x1800039c0` | decompilation; GUID decoded from image bytes | high for the GUID value; medium for the roles of the sub-calls |
| `icsvcext` passes the literal `1` as first argument (icsvcext note, 5 last row), which now matches: `type == 1` is the guest role. The second argument is the out-pointer for the instance. **Closes the open "arguments of CreateInstance" item.** | icsvcext `FUN_1800121b0` | cross-read of both notes | medium to high |

Closes: icsvcext note open item 1 (arguments). Relates to U13, W10.

## 3. How the instance reaches the host: its own VMBus pipe

### 3.1 Resolution of the pipe API

`FUN_180040cf0` (`0x180040cf0`) does `LoadLibraryW(L"vmbuspipe.dll")` and `GetProcAddress` for `VmbusPipeClientOpenChannel`,
`VmbusPipeServerOfferChannel`, `VmbusPipeServerConnectPipe`, `VmbusPipeClientEnumeratePipes`. So both client (guest) and server
(host) roles exist in one image. High.

### 3.2 Guest role (type 1) open sequence

`FUN_1800465b8` (guest connect) calls `FUN_180046120`, which creates a hidden window, registers a device-interface notification
(`RegisterDeviceNotificationW`; window procedure `0x180046c60`) for a pair of GUIDs and, on arrival, `FUN_180047288` calls
`VmbusPipeClientOpenChannel(path, 0x40000000)` (`FILE_FLAG_OVERLAPPED`) and stores the handle at object `+0x58`. If the
channel is missing it retries (1 s steps; the log says the connection is retried). High for the call; medium for the notification being keyed on the pair below.

The two GUIDs given to `FUN_180046120`:

| Role | GUID | Source | Confidence |
|---|---|---|---|
| Class | `276aacf4-ac15-426c-98dd-7521ad3f01fe` | constant at `0x1800580a8` (passed as argument 3) | high for the constant; medium for it being the class |
| Instance | `f5bee29c-1741-4aad-a4c2-8fdedb46dcc2` for the Transport endpoint | props `+0x80` (`wchar_t*` index `0x40`), set in `CreateInstance` | medium |

This is **the same pair that `icsvcext` uses for `vmicrdv`** (class `276aacf4`, table-B instance `f5bee29c`). Closes U13 a second
time (high): `276aacf4-...` is the RDV class in the guest, confirmed in two images.

### 3.3 Other endpoints and GUID table

The block `0x180057fe8..0x180058098` holds eleven GUIDs in a row: `c474ff1d-c9e3-4b5d-a751-44aa13c88e53`,
`ce44efed-9e60-458a-ba5e-8599494cc3a7`, `9b2dfdd6-20f1-411c-8ac2-4faf34a11eb8`, `ec2f6497-8dfd-4810-91b0-a6f3eada76b2`,
`abe27cce-0e02-4197-8e45-5e92124e1c2a`, `6e169767-53f8-49b7-bfe1-b499168057c4`, `dce50012-e321-4262-9ddc-bccddc5662a6`,
`217ca48d-c569-478c-aacf-25e904e5aefb`, `4bf84976-13d3-43b2-b992-e30cac29bfd5`, `25847cf6-b6e9-4560-ab31-affd68a918c4`,
`01faff30-4278-4c2b-8711-84838e97a7a1`, followed by `f5bee29c-...` (Transport) and the class. Each endpoint constructor copies one
of them into props `+0x80`; verified for exactly two: AllowList uses `6e169767-53f8-49b7-bfe1-b499168057c4` (`FUN_180012260`,
`0x180058038`) and Transport uses `f5bee29c`. The other nine are **not** attributed to endpoints here (low). If all of them
are VMBus instance GUIDs on the common class, the host must offer one pipe per endpoint with that instance id (low).

### 3.4 Open contradiction with the icsvcext note (kept, not smoothed)

`icsvcext` (`FUN_1800111d0`, re-read) opens a channel when the enumerated instance equals `f5bee29c` (class `276aacf4`); `vmrdvcore`
guest role also opens class `276aacf4`, instance `f5bee29c`. One VMBus pipe offer normally has one handle. How the two coexist
(the IC child only watches, a second offer with the same ids, or `vmrdvcore` opens only after `icsvcext` was told to) is **not
shown by either image**. Do not offer two channels with the same ids until it is tested on a guest.

## 4. Named pipe and RPC (the other half, mostly the VM host side)

- Named-pipe transport (roles 2, 3): pipe `\\.\pipe\Rdv-<id1>-<id2>-<id3>` (UUID strings; format string `0x18006a300`), event
  `Global\Rdv-...`, security descriptor with deny for BG/AN and allow for `S-1-5-80-4130899010-3337817248-2959896732-3640118089-1866760602`
  (a service SID) and BA (`FUN_180045c90`, `0x180045c90`); the client end does `CreateFileW` with `GENERIC_READ|GENERIC_WRITE` and
  `SetNamedPipeHandleState(PIPE_READMODE_MESSAGE)` (`FUN_1800444b4`). Medium to high. Not a TCP port.
- Host side lookups: the VM's worker `ProcessID` is read from WMI `root\virtualization\v2` `Msvm_ComputerSystem` (`FUN_1800451c4`,
  `FUN_180040640`); an ncalrpc endpoint is resolved from `HKLM\SYSTEM\CurrentControlSet\Services\VmHostAgent\Parameters\VMEndpoints`
  (value named by the endpoint UUID, `FUN_180045718`). These are host-side facts, listed so nobody searches the guest for them.
- No TCP port, no `AF_HYPERV` socket id and no loopback TCP connection to `127.0.0.1` were found. High for the absence of socket
  creation imports; medium for the absence in dynamically loaded code (only `kernel32` `CancelIoEx`, `vmbuspipe.dll` and COM were seen being loaded).

## 5. Framing on the channel

| Fact | Address | Evidence | Confidence |
|---|---|---|---|
| Reads: overlapped `ReadFile` with a **`0x4000`**-byte buffer per call; the byte count returned is handed up as one message (message-mode pipe semantics). `WriteFile` writes one message per call. The stream layer adds and strips nothing. | `0x180048800`, `0x180048c24`, `0x180047968` | decompilation | high |
| Trace frame (guest to host): 4-byte header, **u16 type `0x0999`, u16 total length `0x0202` (514)**, then a UTF-16 text of up to 255 characters, NUL padded (`0x1fe` bytes). Built by a printf-style function that formats at most 253 characters (`FUN_180042ca0`, then `FUN_1800473e0`); it sends only when the transport has the VMBus flag. The host-role reader recognises exactly `0x0999/0x0202`, copies the text and logs it with the tag `FROM_GUEST`. Every other message goes to the endpoint's handler. | `0x180042ca0`, `0x1800473e0`, `0x180047968` | decompilation, constants read directly | medium to high |
| Endpoint message header (AllowList, seen from the VM host side checks): receive size at least `0x10`; byte `+0` must be `1` (version); u32 at `+4` selects the endpoint/message source for the routed path; u32 at `+8` is a message type (accepted `< 4`; `1` is the class-checked path); u32 at `+0xc` is the class (`0xca` expected for type 1). Log texts: "unexpected version / message type / message class". | `0x180012630` | decompilation | medium (field names inferred) |
| No pre-connection PDU, no TPKT/X.224 constant and no MS-RDPEPS structure appeared in the strings or in the read/write path. | whole image (strings scan) | strings | medium |
| TLS / CredSSP: not terminated here (no SSPI/SChannel import). The guest TermService terminates RDP security for its own TCP listener; this DLL reads `SelfSignedCertificate` under `WinStations` and logs whether it exists, which is a presence check. | strings `0x180058b70..0x180058dd0` | strings | medium |

## 6. The `ping` and its UTF-16 string

- `icsvcext` `FUN_180012580` accepts type 6 with a `0x804`-byte payload (u32 flags 0 or 1, 0x800-byte UTF-16 string); it only logs and
  replies. This DLL contains **no consumer of that message**: `VmRdvCore_CreateInstance` is given no channel and the guest-role
  handlers in `vmrdvcore` do not see IC packets. Open (high that it is not handled here).
- The only UTF-16 text this DLL sends on a pipe is the `0x0999` trace line above. If the IC ping string is meant as a liveness or
  diagnostic text from the host, it plausibly belongs to the same family, but nothing shows it (low).
- Conclusion for hvworker: a host that answers the IC negotiation and sends type 6 pings satisfies `icsvcext`; the string content
  is unconstrained (the guest only needs it NUL-terminated within `0x400` characters).

## 7. What this closes and what stays open

| Id | Result |
|---|---|
| U13 (`276aacf4-...` is the RDV class) | Closed (high), now from two images. Pair: class `276aacf4-ac15-426c-98dd-7521ad3f01fe`, instance `f5bee29c-1741-4aad-a4c2-8fdedb46dcc2` (Transport endpoint). |
| Open item 1 of the icsvcext note (arguments of CreateInstance; what vmrdvcore connects to) | Arguments closed: `(1, &instance)`. Connects to: its own VMBus pipe (class `276aacf4`, instance `f5bee29c`) plus guest-local registry/WTS/RPC; no socket. |
| W10 (pursue enhanced session) | Evidence that **this DLL is not the RDP data path**. An enhanced session's TLS/CredSSP/RDP bytes are not here; where the hop to the guest `3389` listener lives remains **unobserved** (the earlier rdpkit finding that the guest listens on 3389 only still stands). Do not build the RDV offer expecting it to carry RDP. Medium to high; absence of evidence in one image, not a proof about the product. |
| U1, U15 | The pair above is a fixed class plus fixed instance, consistent with the icsvcext note's U15 risk (repeated-byte instance GUIDs will not match). |

Open items (nothing below was seen in this image):

1. How `icsvcext` and `vmrdvcore` share (or split) the single offer `276aacf4` / `f5bee29c` (3.4).
2. The instance GUIDs of the other endpoints (3.3) and whether the host offers them as separate VMBus pipes.
3. The semantics of `vmbuspipe.dll` (class/instance filter, any pipe header below the message): not opened.
4. The body of each endpoint protocol (allow-list, task manager, zero-config, UVHD); only headers and log texts were read.
5. Whether the host-side `vmwp.exe`/`vmiccore.dll` sends the IC type-6 ping and what the string holds.
6. The actual transport of an enhanced session between `vmwp` and the guest `TermService` (candidates not examined: `vmbus.sys`, `hvsocket.sys`, `termdd`/`rdpbus`, `vmicvdev` family).
