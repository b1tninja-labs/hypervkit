# Plan: the Windows guest services (integration components, Hyper-V sockets, enhanced session) on hvworker

Written 2026-12-19. A planning note. Nothing here was run: no partition, no VM, no Hyper-V command, no download, no build, no
elevation, no partition of a disk. It adds this one file and changes no code, no ROADMAP row and no other document. It is the
services-first companion of `docs/windows-guest-plan.md` (UEFI and Windows stages) and `docs/windows-vmbus-needs.md` (what
Windows needs from the hypervisor interface, the platform and the VMBus devices); it does not repeat them. File name: the owner
asked for `docs/windows-guest-plan.md`, but that name is already a tracked document (3e112f3) by another author, and overwriting
it would delete its headings, so this note has a different name (owner question W1).

**The one-paragraph answer.** For a Windows guest the host side has to provide four things the Linux runs never needed: (1) the
IC channels done *properly* (today each IC channel runs one exchange and stops, time sync has no codec module, and the Windows
behaviour of every field is unconfirmed because every recorded byte comes from a Linux guest); (2) late, per-connection VMBus
offers, which the host cannot make today (offers are appended and delivered only in answer to REQUEST_OFFERS), because a Hyper-V
socket connection is a channel offered at connect time (that statement is itself unconfirmed, U10); (3) a Hyper-V socket layer on
those channels with an in-process connect API that `hvworker-guestlink`'s existing `GuestLink`/`GuestChannel` traits can carry;
(4) for enhanced session, the host half of a protocol nobody has written down in any source this project can read (the RDV
channel). Everything in (1) to (3) can be built and checked against scripted peers with no Windows guest; (4) and every claim
about Windows itself wait for a Windows guest, and a Windows guest waits on the boot prerequisites of section 7, all of which are
owner decisions whose safe default is "nothing boots, no disk, no firmware, nothing downloaded". One cheap way to turn many
`unconfirmed` into facts without any guest is open to the owner: the guest-side Windows binaries are on this host (section 2.3,
question W2, answered yes on 2026-12-19: section 10).

## 0. How to read the claims

| Tag | Meaning |
|---|---|
| `[src: ref]` | read on 2026-12-19 through the `primarysource` tools; the ref is the one the tool printed |
| `[hv: path]` | read in this repository (`D:\code\hvworker`) on 2026-12-19 |
| `[hyp: path]` | read in the hyperward worktree `D:\code\hyperward\.claude\worktrees\heuristic-haslett-c93199` (branch `claude/guest-service-ghidra-bbc101`), read-only. `docs/guest-service-re.md` there is from Microsoft's **host** binaries, read in Ghidra by another agent; its own confidence words apply (observed, inferred, memory) |
| `[rdp: path]` | read in `D:\code\rdpkit` (`main`, 2d93a70), read-only; the note's own source-quality label applies (MS-doc, MS-spec, MS-blog, personal blog) |
| `[obs: section]` | observed on a real **Linux** guest and recorded in `docs/vmbus-observed.md`; says nothing about Windows |
| `[unc]` | **unconfirmed**: general knowledge, memory or inference; no source read. Collected as U1.. in section 9 |

Facts about what a Windows guest does are `[unc]` unless a `[hyp]`/`[rdp]` run on a real Windows guest is named. **No byte of any
IC or VMBus exchange with a Windows guest is recorded anywhere this note could read**: `docs/vmbus-observed.md` is Linux only, and
`ROADMAP.md` `ic.guestcheck` says "Not checked: any Windows guest". The `primarysource` catalogue holds no Hyper-V document of
the relevant kind (section 1), so a ref string exists only for the few facts in section 1's table.

## 1. What the catalogue answered

Searched 2026-12-19 with `primarysource`:

| Question | Query / tool | Result |
|---|---|---|
| Hyper-V sockets, service-id template, `GuestCommunicationServices` | `msdocs_search` "Hyper-V socket service GUID GuestCommunicationServices"; "Make your own integration services" | no relevant hit (certificate, `Set-VMFirmware` and PDB pages only) |
| Enhanced session mode | `msdocs_search` "enhanced session mode Hyper-V remote desktop" | no relevant hit |
| WMI classes of the integration services | `msdocs_search` "Msvm_HeartbeatComponent ..."; `msdocs_read` `msdocs:msvm-kvpexchangecomponent`, `msdocs:msvm-guestcommunicationservice` | not imported. The imported `msvm-*` pages are `bootsourcesettingdata`, `computersystem`, `concretejob`, `emulatedethernetportsettingdata`, `ethernetportallocationsettingdata`, `externalethernetport`, `imagemanagementservice`, `memorysettingdata`, `processorsettingdata`, `securityservice` (and its methods), `securitysettingdata`, `syntheticethernetportsettingdata`, `virtualethernetswitch`, `virtualsystemmanagementservice`, `virtualsystemsettingdata`: none concerns an integration service |
| Any VMBus, IC, hv_sock or RDV protocol document | `openspecs_search` "virtual machine bus transport Hyper-V socket RDP over VMBus" | none; the hits are `MS-RDPEUDP`, `MS-RDPEUDP2`, `MS-HVRS` (VM files on SMB) and `MS-RDPEPS§6` |
| What RDP needs from a Hyper-V host | `openspecs_read` `openspecs:MS-RDPEPS§2.2.1.1` | the pre-connection PDU layout (4 x u32: `cbSize`, `Flags` = 0, `Version` 1 or 2, `Id`) `[src: openspecs:MS-RDPEPS§2.2.1.1]`; its Hyper-V use, V2 with the VM GUID and the `EnhancedMode` key, is in `[src: openspecs:MS-RDPEPS§6]` (Appendix A footnotes, a search hit; read in full by `[rdp: docs/notes/preconnect.md]`, which quotes the footnotes) |
| Which devices a Generation 2 VM has | `msdocs_read` `msdocs:hyperv-generation§whats-the-difference-in-device-support` | synthetic SCSI replaces IDE, UEFI replaces BIOS, the synthetic network adapter replaces the legacy one, "software-based" keyboard, mouse and video replace the emulated ones; no PCI bus, PIC or PIT required `[src: msdocs:hyperv-generation§whats-the-difference-in-device-support]`. Nothing about integration services |
| Collections not served | `primarysource_collections` | 14 not served (`dmtf`, `gitdocs`, ...); "not served" is not "does not exist" |

So the protocol sources are: (a) Microsoft's **host** binaries as read by hyperward (`docs/guest-service-re.md`, observed, with
its own caveats); (b) a real Linux guest's behaviour (`docs/vmbus-observed.md`); (c) Learn pages as summarised by rdpkit's
`docs/notes/hyperv-transport.md` (MS-doc quality, not re-read here, not in the catalogue). For each fact below the ref string
named is the best one that exists; where none exists the line says `no ref`.

## 2. What is known about Windows guests, and what is not

### 2.1 Observed on real Windows Server 2025 guests (by the sibling projects, not by hvworker)

- **hyperward phase 0** `[hyp: docs/phase0.md]`: on a Generation 2 Windows Server 2025 Datacenter Evaluation guest (build 26100)
  hyperward's own agent, an `AF_HYPERV` listener bound to `HV_GUID_PARENT` in the guest, answered the host with no guest
  credentials, even though its service id was **not** registered under the host's `GuestCommunicationServices` key (which
  Microsoft's page says is needed). The agent answered 8 s after a hard reset. So a Windows guest *does* accept a host-initiated
  Hyper-V socket connection to a service id of the application's choosing, when the real Hyper-V host connects.
- **rdpkit, 2026-12-05** `[rdp: docs/notes/live-hvsocket.md]`, same guest build: `TermService` listens on TCP and UDP 3389 only;
  `vmicrdv` (`icsvcext.dll`, entry `RdvServiceMain`) is a *trigger-started* service and was running; no Hyper-V socket id appears
  in the `TermService`, `vmicrdv` or `vmicheartbeat` registry keys; the Linux-template id for port 3389
  (`00000d3d-facb-11e6-bd58-64006a7986d3`) and the host key `A5201C21-...` timed out; the host key `999E53D4-3D5C-4C3E-8779-BED06EC056E1`
  ("VM Session Service") connected only in windows that began at a guest boot and answered `PASS` (4 octets) to anything it was
  sent, `FAIL` to a malformed TPKT; what it is, is not known. **No Hyper-V socket service of the guest carried RDP.**
- **rdpkit, 2026-12-13** `[rdp: docs/notes/live-rdpvm.md]`: the console of a running VM reached `Active`, basic and enhanced,
  by a TCP connection to the host's `vmms.exe` on port 2179 carrying the MS-RDPEPS pre-connection PDU (`<VM id>;EnhancedMode=1`
  for enhanced), then TLS 1.3, then CredSSP (NTLM, SPN `Microsoft Virtual Console Service/127.0.0.1`), then RDP. So on a real
  host the *host* terminates TLS and CredSSP and bridges to the guest; the transport between `vmwp` and the guest is not
  visible from there.

### 2.2 What this means for the host side of enhanced session

Enhanced session on a real host is the host worker process bridging a client's RDP stream to a guest-side service
(`vmicrdv`, the "Remote Desktop Virtualization" integration service; the name `RDV` is from `RdvServiceMain` `[rdp: live-hvsocket.md]`).
The channel between them is **not** a plain Hyper-V socket to a known service id (rdpkit found none) and its protocol is in no source
available to this project: not in the catalogue, not in a trace, not in the host-binary notes (`guest-service-re.md` lists
`276aacf4-ac15-426c-98dd-7521ad3f01fe` as an unnamed entry of the host's GUID table, F2, index 6 of table B; that this value is
the RDV class is memory of a Linux header, U13). The `Learn` pages say enhanced session needs Remote Desktop turned on in the VM
(2026) and an older blog says it does not (2013): the two conflict `[rdp: docs/notes/hyperv-transport.md rows 11, 12]`. Whether
synthetic video, keyboard and mouse are needed for an *enhanced* session to start is `[unc]` (U14); the Generation 2 table says
the input and video are "software-based" devices `[src: msdocs:hyperv-generation§whats-the-difference-in-device-support]`.

### 2.3 The guest-side Windows binaries are on this host (a way to find facts without a guest)

Listed read-only on 2026-12-19 (`ls` in `C:\Windows\System32`; nothing opened, copied or loaded): `icsvc.dll` (359,776 bytes),
`icsvcext.dll` (143,360), `icsvcvss.dll` (347,496), `vmictimeprovider.dll` (101,744), `vmbuspipe.dll` (95,072), `vmbuspiper.dll`
(85,384), `vmbusvdev.dll` (282,040) and, in `drivers\`, `vmbus.sys` (228,744), `hvsocket.sys` (208,288), `hvsocketcontrol.sys`,
`vmbkmcl.sys`, `storvsc.sys`, `netvsc.sys`, `VMBusHID.sys`, `HyperVideo.sys`, `vpci.sys`. Which service is in which DLL is `[unc]` except
`vmicrdv` in `icsvcext.dll` `[rdp]`. These are the Windows **guest** halves of the protocols; the host halves (`vmiccore.dll`,
`vmicvdev.dll`, `vmwp.exe`, `vmbusr.sys`) are what hyperward's note read. Reading them in a disassembler, read-only, in place,
is the practice `AGENTS.md` already permits for Microsoft binaries on the host (never copied, patched or committed). It would turn
the Windows column of the gap table (section 3) from `unconfirmed` into `observed in the guest binary` for: the message-version
lists each IC service supports, the time-sync payload and flags, the shutdown flags, the KVP guest operations, the RDV and
Hyper-V socket channel handling (offer flags, connect request message, ring framing). Not opened by this note; opened since by the Ghidra pass of 2026-12-19 (owner question W2, answered: section 10; the findings are in the `docs/ghidra-*-findings.md` documents).

## 3. The gap table

Rows are the services the owner listed. "hvworker today" was checked against the code on 2026-12-19 (crate and item named).
Class GUIDs: the first four are bound by a real Linux guest (`hv_utils`) `[obs: Shutdown and KVP integration components]`
and hvworker offers them `[hv: crates/hvworker-vm/src/services.rs]`; all six are present in Microsoft's host binaries
`[hyp: guest-service-re.md F2, G1, G2]`; that a **Windows** guest binds the same GUIDs is `[unc]` (U1; the host offers them to
Windows guests, so it is very likely, but nobody here has seen it).

| Service (class GUID) | Windows behaviour (source, else unconfirmed) | hvworker today | Work |
|---|---|---|---|
| **Heartbeat** `57164f39-9115-4e78-ab55-382f3bd5422d`, IC type 1 | Microsoft's host sends type 1 with a 16-byte payload, counter +2 per send, expects first qword = request + 1; back-off timing base 1000 ms, retry threshold 5, wait 2000 ms `[hyp: guest-service-re.md, Heartbeat paragraph, medium to high]`. The Linux guest answered a 40-byte (0x28) payload `[obs]` / `[hyp: follow-up 8]`. Whether a Windows guest accepts 16, 40 or both: `[unc]` (U2). Frame versions the host offers 1.0 and 3.0 `[hyp: F-3]`; heartbeat message versions: not read in the host binary (F-3), hvworker offers 3.0 and 4.0, Linux chose 3.0 `[hv: services.rs IcKind::message_versions]` | Offered by default as relid 1, instance `0x11` x 16 `[hv: vm/offers.rs]`. Codec `hvworker_hv::ic::heartbeat` (payload 40). **One request per channel**: `IcChannel` is a stage machine that ends at stage 3 after one reply, so there is no periodic heartbeat and no "guest lost" state `[hv: services.rs IcChannel::service]` | R2 fixtures with both payload sizes; R3 periodic supervisor with the host's observed back-off numbers; payload size a profile field |
| **Time sync** `9527e630-d0ae-497b-adce-e80ab0175caf`, IC type 4 | Host table has the value (index 4 of table B, not tied to a device, `[hyp: follow-up 5]`). Linux answered type 4, message version 4.0, with the sync flag, status 0, flags 5 `[hv: ROADMAP ic.guestcheck]`. Payload layout in `services.rs` (parent time u64, reference time u64, flags, leap, stratum, pad) is from memory of Linux headers `[unc]` (U3). How a Windows guest uses it (the `vmictimeprovider.dll` W32Time provider is on this host, section 2.3), what flag values mean (probe, sync, sample), how it uses the reference time, and which message versions it supports: `[unc]` (U3, U4) | Offered by default as relid 2. **No `ic::timesync` module**: the request is built inline with a constant parent time `134_100_000_000_000_000` and flags `1,0,1` `[hv: services.rs, service()]`; one sample per channel; no clock source. The hypervisor reference-time MSR and reference TSC page are not in `hvworker-hv` (`msr.rs` says REFERENCE_TSC has "no number in the notes") | R1 `ic::timesync` codec with a clock trait (host wall clock to the guest's time base; the epoch is unconfirmed, U3); R3 periodic samples; the reference-time MSR is a `docs/windows-vmbus-needs.md` item, not duplicated here |
| **Shutdown** `0e0b6031-5213-4934-818b-38d90ced39db`, IC type 3 | Real Linux guest: negotiated frame 3.0, chose message 3.2 of the offered 1.0, 3.0, 3.1, 3.2; accepted the 2060-byte request (reason u32, timeout u32, flags u32, 2048-byte message) with status 0, flags 5, and powered off through ACPI S5 `[obs: Shutdown request]`, `[obs: ACPI soft-off]`. The host binary's own constants for shutdown were not read (hyperward lists them as open, G8). A Windows guest's accepted versions, whether `flags` bit 0 means "force", the encoding of the message text, and whether a restart is a flag value: `[unc]` (U5). That a Windows guest powers off through hvworker's hardware-reduced FADT sleep control register: `[unc]` (U6; `docs/windows-vmbus-needs.md` section 3) | Offered when `VmConfig::shutdown`/`shutdown_after` is set, relid 3 `[hv: vm/offers.rs]`. Codec `ic::shutdown` (`FLAG_FORCE` = 1 is a constant of hvworker's, not observed). The monitor ends the run on the guest's S5 write to port 0x608 or on the Linux console text `reboot: Power down` `[obs: Ordering]` (a Windows guest prints neither text) | R2 fixtures; R3: a request that is retried or escalated, and a "no S5 seen within the grace" outcome that is not a Linux console string; the poweroff detector must not depend on console text for a guest with no serial console |
| **Data exchange (KVP)** `a9a0f4e7-5a45-4d96-b827-8a841e8c03e6`, IC type 2 | Host binary: message versions 3.0, 4.0, 5.0; set (op 1) accepted for pools 0 and 3 only; **enumerate is op 3, a host request**: index at +4, reply key at +0x14 (0x200 bytes) and value at +0x214 (0x800 bytes), status `0x80070103` = no more items, 5 s timeout, pools 0 to 3; key 4 to 0x200 bytes UTF-16; value types 1, 2 (strings), 4 (dword), 11 (qword); pool 2 is generated by the host `[hyp: guest-service-re.md follow-ups 4 and 5, medium to high]`. So the **host pulls** the guest's items by enumerating; the wire form is UTF-16LE for keys and string values, which is the same for any guest OS as far as the host side shows. What differs for Windows is **who answers**: a Linux guest needs a userspace daemon registered before its driver reads anything (`docs/kvp-investigation.md`; observed `[obs: KVP negotiation]`), while a Windows guest has a native service (`vmickvpexchange`, name from `[hyp: guest-service-re.md Scope]`); that it negotiates without a daemon is `[unc]` (U7). Pool *files* (`.kvp_pool_N`) belong to the Linux daemon; the host side keeps its store in the registry `[hyp: H5, medium]` and the guest-side Windows store is unknown. Which items a Windows guest publishes (OS name, version, computer name, IP addresses) and in which pool: `[unc]` (U8) | Offered only when `VmConfig::kvp`/`kvp_probe`, relid 4. Codec `ic::kvp` (set, delete, enumerate, get, a `KvpStore` of four `BTreeMap` pools, 1024 items per pool). The monitor sends **one** enumerate probe and logs one reply; no harvest loop. `KvpStore::handle_request` serves *guest-initiated* requests, which no source says a guest sends (its own doc comment: "unconfirmed") | R3 KVP harvester: enumerate pools 0 to 3 until `0x80070103`, keep a host-side view of the guest's items; push pool 0 items with `build_set`; the guest-initiated path stays as is and is labelled unconfirmed |
| **VSS** `35fa2e29-ea23-4236-96ae-3a6ebacba440`, IC type 5 | Value in the host table (F2); its identity as VSS is from the ProgID order, medium `[hyp: G2]`. Message set, freeze and thaw semantics: `[unc]` (U9). A guest with no host peer on this channel: `[unc]` | Not offered; no codec; `IcKind` has four members | none: not offered (question W4). State only: the guest service stays idle for lack of an offer (`[unc]`). Nothing here asks for application-consistent snapshots |
| **Guest service interface** (file copy) `34d14be3-dee4-41c8-9ae7-6b174977c192`, IC type 7 | Host binary: operations 0 start (0x440 payload), 1 write chunk (0x1838, at most 0x1800 data bytes), 2 and 3 (0x24, names unknown), 60 s timeout; **the guest's reply format and the names of ops 2 and 3 were not found** `[hyp: follow-up 5]`. Windows: the service is separate and off by default in Hyper-V Manager `[unc]` (U9b) | Codec only (`ic::guest_service`: `build_start`, `build_write`, `build_short`, `read_operation`); not offered; no `IcKind` for it | Last: needs the guest reply layout first (R0 or a Windows run). If built: host-initiated only, a destination-path policy, off by default (question W5) |
| **RDV / enhanced-session transport** (candidate class `276aacf4-ac15-426c-98dd-7521ad3f01fe`, `[hyp: F2]` unnamed; name `[unc]` U13) | Guest service `vmicrdv` exists, trigger-started `[rdp: live-hvsocket.md]`. The channel protocol: no source. The RDP side is well known: RDP itself `[src: openspecs:MS-RDPBCGR]` and the pre-connection PDU `[src: openspecs:MS-RDPEPS§2.2.1.1]`; the host's `vmms` terminates TLS and CredSSP `[rdp: live-rdpvm.md]` | Nothing | Blocked on R0 (guest binary) or a Windows guest run with the channel offered as a probe (`vmbus.probe` exists). Section 6. **Status 2026-12-19:** `icsvcext.dll` and `vmrdvcore.dll` were read (`docs/ghidra-icsvcext-findings.md`, `docs/ghidra-vmrdvcore-findings.md`); RDV is not the RDP data path (`vmrdvcore.dll` carries control messages on its own VMBus pipe), so the data path is still unlocated; an opt-in RDV offer with no responder exists (5b6258b, `win.rdv.offer` in `ROADMAP.md`) |
| **Hyper-V sockets** (`AF_HYPERV`; the "HvSocket" provider) | Service-id template `<port as 8 hex digits>-facb-11e6-bd58-64006a7986d3` for Linux guests, `HV_GUID_PARENT` `a42e7cda-d03f-480c-9cc2-a4de20abb878`, wildcard and loopback ids, calls `socket/bind/connect/send/listen/accept`: Learn page via `[rdp: docs/notes/hyperv-transport.md rows 1 to 7]` (MS-doc; **no catalogue ref**); template arithmetic confirmed live for port 5000 = `00001388-...` on a Linux guest `[hyp: docs/research/linux-guests.md line 161]`. A Windows guest accepted a host connect to hyperward's id `91546693-5ed0-457d-a6fb-eb9646751e08` `[hyp: phase0.md]`. **How the connection is carried over VMBus** (an offer per connection, a connect-request message, an offer flag, the ring framing): `[unc]`, Linux-source memory only (U10). Whether a Windows guest needs a static control offer first: `[unc]` (U11); `hvsocket.sys` and `hvsocketcontrol.sys` are on this host (section 2.3) | Nothing. `docs/vsock-hyperward.md` says so itself: "hvworker ... offers integration-component channels on VMBus, not hvsocket service offers". Guest-initiated `VMBus` messages of types 18 to 26 are not decoded (`[hyp]`, `Not decoded: ... 21 and 23`); `GuestMessage::Other(u32)` swallows them; **offers cannot be added after REQUEST_OFFERS was answered** `[hv: host.rs offer_probe, handle]` | R5 late offers; R6 protocol layer; R7 in-process API |
| **Synthetic NIC, SCSI, video, input** (not services, listed for completeness) | `docs/windows-vmbus-needs.md` | netvsc stage 3 exists as a library (`hvworker-netvsc`), storvsc stage 2 is an absent-target responder, no video or input device on VMBus | out of scope here; section 7 |

**Windows-specific differences, collected.** (i) VMBus version: a Windows guest tries 6.0 first, then 5.3, 5.2, 4.1, 4.0, 3.0,
2.4, 1.1, 0.13 `[obs: "Guest connection to the host" in docs/vmbus-observed.md; read in vmbus.sys, high]`; hvworker accepts 6.0 and
five more `[hv: host.rs SUPPORTED_VERSIONS]`, so a Windows guest will settle on **6.0**, which no guest has exercised (the Linux
6.6.87.2 guest used 5.3 `[hyp: follow-up 8]`). Behaviour at 6.0 is `[unc]` (U12). (ii) IC negotiation numbers: the host's lists
are known only for KVP and the frame versions; the Windows guest's accepted lists are `[unc]` (U2, U4, U5, U7). (iii) KVP: UTF-16
on the wire for every guest; the Windows/Linux difference is the answering component, not the encoding or a pool file format.
(iv) Time sync v4: payload and flags from memory (U3). (v) Shutdown flags: U5. (vi) The Windows guest has no serial-console
text hvworker can read, so every Linux-console-string heuristic of the monitor (`reboot: Power down`, `System halted`) is
useless for it.

## 4. B: the host-side Hyper-V socket provider and an in-process API

### 4.1 What must be offered (and what is not known)

A Hyper-V socket is not one static channel. Everything below about the VMBus side is `[unc]` (U10, U11) because it rests on
memory of the Linux `hv_sock` source and on nothing read in this project; section 2.3 is how to replace it with observation.

- *Host connects to a service the guest listens on* (hyperward's case): the host makes a **late OFFER** whose class GUID is the
  service id (hyperward's `91546693-...`, or a Linux-template id), with a fresh instance GUID and a relid not in use, flagged as a
  Hyper-V socket channel by an offer flag whose value is `[unc]`. The guest's provider matches the class against its listeners,
  creates the GPADL and OPENs; the host then sees the ring through `Host::rings(relid)` as for any channel.
- *Guest connects to a service the host listens on*: a guest message that names a host service id and a guest endpoint id (the
  decoded gap, types 18 to 26); the host answers by offering the channel or refusing. `[unc]`; not needed for hyperward, whose
  agents only listen.
- *Ring contents*: an in-band stream, probably with the 8-byte pipe header that IC messages carry (`pipe_packet`, `[obs]`), a
  zero-length packet as end of stream. `[unc]`.
- *Service id to channel mapping* is therefore class-GUID equality (host offer) and nothing else: no registry. The host-side
  registry key and the `HV_GUID_PARENT` filter belong to `vmms` and the guest provider; hvworker is the host, so **its own
  policy** (an allow-list of service ids, section 4.3) replaces the registry.

### 4.2 The API (in process, no new crate)

Reuse what exists. `hvworker-guestlink` already defines the carrier-neutral part: `GuestLink::open(port) -> Box<dyn GuestChannel>`
and `GuestChannel { read, write, shutdown, state }`, all non-blocking `[hv: crates/hvworker-guestlink/src/channel.rs]`, with a
loopback TCP relay on 127.0.0.1 (`LinkHandle::serve_loopback`) that is access-control free by design and documented as such. Two
changes only:

1. **Pure protocol in `hvworker-vmbus`** (new module `hvsock`): service-id/port conversion (`port_to_service_id`, `service_id_to_port`
   with the template; tests 3389 -> `00000d3d-...` and 5000 -> `00001388-...`), the late-offer builder, the ring framing, a
   per-connection state machine `HvSockConn { Offered, Opening, Established, HalfClosed, Closed }` over a ring pair with bounded
   buffers. No VM, no partition: it takes `PageMemory` like `Ring` does.
2. **`HvSockLink: GuestLink`** in `hvworker-guestlink` (new `hvsock.rs`) mapping `open(port)` to a service id by the template, plus
   an `open_service(service_id)` for ids that are not Linux-template ids (hyperward's default id is not, and it is not a valid
   Linux port id either: `0x91546693 > 0x7FFFFFFF`, `[hyp: docs/research/linux-guests.md]`). `CloseCause` today carries
   `hvworker_virtio::vsock::CloseReason`; it needs one carrier-neutral variant (additive, question W7). `serve_loopback` then works
   unchanged, so hyperward's `GuestClient.FromStream` over TCP, its test hook `HYPERWARD_GUEST_LOOPBACK_TCP`, and any in-process
   peer reach the guest through the same path as the virtio-vsock design of `docs/vsock-hyperward.md`.

The monitor owns the host and the rings; the link is pumped from the same servicing pass as the IC channels and the probes
(`hvworker-vm/src/vm/channels.rs`), with a `RunReport` counter for everything dropped, as `AGENTS.md` requires of a cap.

### 4.3 Policy and limits (defaults, host's choice, none observed)

- Default **deny**: no service id is connectable until the VM configuration names it (one id for hyperward's agent). The
  hyperward policy tier `guest-exec` is checked on its side before it connects (`[hyp: docs/vsock-hyperward.md §1.1]`); hvworker's
  check is the allow-list.
- Caps in the style of the existing ones: 64 connections, 256 KiB per direction per connection, a connect timeout, an idle
  deadline; each with a counter.
- Frames are never parsed here (as in `hvworker-guestlink`); hyperward's frame protocol is `u32 length | u8 type | u32 channel |
  payload`, payload at most 1 MiB, the agent speaks first with a Hello `[hyp: via docs/vsock-hyperward.md §1.1]`.

## 5. A: what the IC channels need, as work

1. **Codec for what has none**: `ic::timesync` (R1).
2. **A conformance suite with profiles** (R2). A `Profile` bundles the answers of a scripted guest: frame/message version lists
   it accepts, the heartbeat payload size it tolerates, status codes, whether it answers a KVP negotiation without a daemon.
   Profiles: `linux-6.6.87.2` (every value replayed from `docs/vmbus-observed.md`: the heartbeat reply with payload 0x28, frame 3.0 /
   message 3.0, the shutdown reply with status 0 and flags 5 and its 2060-byte payload starting `00 00 00 00 1e 00 00 00`, the KVP
   failure reply with status `0x80004005` and payload 2580 with first byte 3, the KVP negotiation to message 4.0) and
   `windows-assumed` (every value that is not observed, each tagged with the U number that would settle it). The same test
   bodies run for both; a test that only passes for `windows-assumed` is labelled so. Style: the seeded, bounded-iteration tests of
   `crates/hvworker-hv/tests/hardening.rs` and `hardening2.rs` (no third-party dependencies), plus a table of negative cases:
   reply with a wrong transaction id, a replayed reply, payload size not matching the packet, an unknown negotiated version, a
   reply without flag bit 2, a packet over 0x3400, a negotiation with more than 64 versions, a guest that answers nothing
   (timeouts: the 60 s negotiation timeout and the heartbeat back-off numbers from `[hyp]`).
3. **Fixtures**: three tiers, kept apart in the file names: *replayed* (bytes recorded from a real Linux guest), *derived* (built
   from layouts read in the host binary, e.g. the KVP enumerate request and its no-more-items reply `0x80070103`), *assumed*
   (Windows guesses). No Microsoft binary content and no guest-originated file is copied into the tree; only the numbers
   already recorded in the docs.
4. **An IC engine, not a stage machine** (R3): periodic heartbeat with a miss counter, periodic time sync, a KVP harvest, a
   shutdown request that reports "accepted / refused / no reply", each with a cap and a counter. `IcChannel` (517 lines in
   `services.rs`) is the place; moving it to `services/` modules is part of the rung.
5. **Offers for a Windows-shaped machine** (R4): all six classes selectable, instance GUIDs unique per VM (today
   `[0x11; 16]`, `[0x22; 16]`, ...: whether Windows accepts repeated-byte instance GUIDs is `[unc]` U15), a **version ceiling** on
   INITIATE_CONTACT (default 5.3, the one a real guest used, so that a Windows guest falls through its own list 6.0 -> 5.3
   instead of exercising an untried 6.0; question W3), and a per-VM list in `VmConfig`.

## 6. C: enhanced session, and the order

Beyond HvSocket the host needs: (a) the RDV channel offer and its protocol (unknown; blocked); (b) a listener that speaks to
rdpkit's `rdpvm` the way `vmms` does: TCP, the pre-connection PDU `[src: openspecs:MS-RDPEPS§2.2.1.1]`, then TLS and CredSSP
terminated **by the host** `[rdp: live-rdpvm.md]` (a server side of TLS 1.3 and CredSSP/NTLM that hvworker, with no
dependencies and no `unsafe`, does not have, and rdpkit lists "the CredSSP server side" as not checked against any real peer);
(c) whether synthetic video, keyboard and mouse must be present (`[unc]` U14). An honest reading: **enhanced session is the last
rung, it needs a Windows guest and a source for (a), and its cost is dominated by (b)**, not by VMBus. Two cheaper ways to a
Windows guest console exist and are owner decisions, not plans: the synthetic video, keyboard and mouse devices of
`docs/graphics-plan.md` (a basic console), and RDP to the guest's own TCP port 3389 through the existing netvsc/netswitch path,
which needs a TCP-terminating peer that `hvworker-netpeer` (ARP, ICMP, DHCP only) is not (question W10).

Order of work (each rung ends in something a test can fail on; none needs a partition unless marked):

R0 (docs, in parallel) -> R1 -> R2 -> R4 -> R3 -> R5 -> R6 -> R7 -> (owner decisions of section 7) -> R9 Windows run -> R10 enhanced session.

## 7. Boot prerequisites for a Windows guest (all owner questions; default: nothing)

None of these is started by this plan. Each has a safe default that leaves the repository and the host untouched.

| Prerequisite | State on 2026-12-19 | Source | Owner question |
|---|---|---|---|
| UEFI firmware | not available to hvworker: no firmware image, no flash, no fw_cfg, no SMBIOS, no framebuffer model; EDK2 is described in the catalogue only by six `OvmfPkg` pages, none a platform contract; no download is approved | `docs/windows-guest-plan.md §2`, `docs/windows-vmbus-needs.md §3` | W11 (default: none; no firmware) |
| GPT boot disk behind a synthetic SCSI controller | no present-disk path: the storvsc responder answers the handshake and an absent target; SPC/SBC response layouts (INQUIRY, READ CAPACITY, MODE SENSE, READ/WRITE) are **not in the catalogue**, so a disk cannot be served from sourced layouts, and "SCSI layouts" for a Windows boot disk (one LUN, GPT, EFI system partition) are not in any catalogue; no backing file is approved | `docs/vmbus-storage-plan.md §3.2, §7`, `docs/windows-vmbus-needs.md §4.2` | W12 (default: no disk) |
| Synthetic NIC | exists as a library (`hvworker-netvsc`, stage 3), switch and protocol peer exist, no CLI option | `docs/layout.md` | none needed for the services |
| Install media or a prepared image | none: nothing is downloaded and none exists in the tree; a Windows ISO or VHD is a download or an owner-supplied file | `AGENTS.md` | W13 (default: none) |
| Licensing and EULA | Windows media carry licence terms (evaluation or retail); accepting them, activating, and keeping a Windows image on this host are the owner's acts; this plan does not accept terms or enter keys | `AGENTS.md` | W13 (default: none; the owner supplies any media and accepts any terms) |
| A partition run | D3 of `PLAN.md`: the approved envelope is one partition, 256 MiB, at most 2 vCPUs, 60 s, no disk, no external network; a Windows guest exceeds it | `AGENTS.md` | W14 (default: no partition; fixtures only) |

Because of this table the rungs R1 to R7 are defined to be verified **without** a booted Windows guest, and R9 (the first Windows
run) is a placeholder whose entry condition is "owner has answered W11 to W14".

## 8. The ladder

Estimates are rough lines of Rust including tests, host-side only; they are the author's guess, not measured. "Verified" means
verified against what it names; nothing in R1 to R7 is verified against a Windows guest.

| Rung | What | Files and crates | Lines (code + tests) | Test that proves it | Verified / unconfirmed |
|---|---|---|---|---|---|
| **R0** | Read the Windows **guest** binaries read-only (section 2.3), record IC version lists, time-sync payload and flags, shutdown flags, KVP guest operations, RDV and hv_sock channel handling, in a new note (with function addresses and confidence words, no dump) | a doc; Ghidra project outside the tree | 0 | each U number it settles is closed with a cite | **unconfirmed**: owner question W2, default not done. Docs only |
| **R1** | `ic::timesync`: build the sample request, parse the reply, flag and version constants (tagged unconfirmed until R0), a `TimeSource` trait; move the inline code out of `services.rs` | `hvworker-hv/src/ic/timesync.rs`, `ic/mod.rs`, `services.rs` | 150 + 150 | round-trip; every length 0..4096 accepted or refused exactly; the hostile cases of `hardening.rs`; replay of the Linux-observed reply | verified for layout against memory and Linux only; Windows **unconfirmed** (U3, U4) |
| **R2** | IC conformance suite with `linux` and `windows-assumed` profiles, scripted guest over in-memory rings, table of negative cases, three fixture tiers | `hvworker-hv/tests/ic_profiles.rs`; a scripted guest in `hvworker-vm/tests/` or `hvworker-testkit`-style helper | 100 + 600 | the suite itself; break each check once and watch it fail (`AGENTS.md`) | Linux profile verified against recorded bytes; Windows profile **unconfirmed** by construction |
| **R3** | IC engine: periodic heartbeat with miss counter, periodic time sync, KVP harvest (enumerate until `0x80070103`), shutdown outcome (accepted / refused / silent), caps and `RunReport` counters; `services.rs` split into `services/` | `hvworker-vm/src/services/*`, `vm/channels.rs`, `vm/run_report.rs` | 400 + 350 | scripted-guest tests of R2: three missed heartbeats -> state; harvest of 1100 items stops at the 1024 cap and counts; a silent guest times out | host numbers (1000 ms, 5, 2000 ms; 5 s KVP; 60 s) are `[hyp]` medium; Linux real-guest check of the harvest needs the owner's word and a daemon; Windows **unconfirmed** |
| **R4** | Offer set for a Windows-shaped machine: six selectable classes, unique instance GUIDs, version ceiling (default 5.3), offers from `VmConfig`; class GUID table test against the six values of `[hyp: F2, G1, G2]` | `hvworker-vm/src/vm/offers.rs`, `vm/config.rs`, `hvworker-vmbus/src/host.rs` | 150 + 200 | INITIATE_CONTACT with each version of the Windows order of `[obs]` -> accepted only up to the ceiling; offers byte layout | Linux can check the ceiling and the unique GUIDs (owner's word for a run); Windows **unconfirmed** (U12, U15) |
| **R5** | Late offers: `Host::offer_late`, relid allocation and reuse (RELID_RELEASED), `rescind`, GPADL and OPEN for them, pending host messages queued behind SINT occupancy as the monitor does today | `hvworker-vmbus/src/host.rs`, `message.rs`, `hvworker-vm/src/vm/channels.rs` | 250 + 300 | after ALL_OFFERS_DELIVERED the host offers, a scripted guest opens, the host rescinds, the guest closes and releases; relid not reused before RELID_RELEASED; cap of 256 offers | unit-level verified; a real Linux guest handling a late offer: **unconfirmed** (needs a partition run, the existing probe path can offer a probe class late) |
| **R6** | `hvsock` protocol layer: service-id template conversion, late-offer builder, ring framing, connection state machine with bounded buffers, half close | `hvworker-vmbus/src/hvsock.rs` | 400 + 500 | template tests (3389, 5000, port 0 and `0x7FFFFFFF` edges, non-template id refused by `service_id_to_port`); a scripted guest endpoint over two in-memory rings exchanging 2 MiB both ways; half-close; reset; the caps | layout assumptions U10, U11 stay **unconfirmed** until R0 or a guest; the loopback behaviour is verified |
| **R7** | `HvSockLink: GuestLink` and the monitor wiring; `serve_loopback` reuse; allow-list policy; the scripted-guest **Hello** test: a Rust test double speaks hyperward's frame header over an in-memory guest endpoint (the idea of hyperward's `GuestLoopbackTests`: an agent that says Hello, answers `Exec`, echoes a large payload, closes abruptly), a Rust client does what `GuestClient` does | `hvworker-guestlink/src/hvsock.rs`, `channel.rs` (one variant), `hvworker-vm/src/pci_host.rs` or a new `hvsock_host.rs`, `vm/channels.rs` | 300 + 400 | Hello round trip; 1 MiB frame; frame split in 1-byte writes; abrupt close fails the channel with a distinct cause, not a hang; connect to an id not on the allow-list is refused with a counter | verified against a Rust double, **not** against hyperward's real `GuestClient`; the cross-repo run (hyperward's tests with `HYPERWARD_GUEST_LOOPBACK_TCP` pointed at `serve_loopback`) needs the owner's word (W9) and `dotnet` |
| **R8** | Probe a Windows guest's listening ids: `HvSockLink::probe(service_id)` (connect, wait, record accept/refuse/timeout) for the ids rdpkit tried (`00000d3d-...`, `999E53D4-...`, `A5201C21-...`, hyperward's) | `hvworker-guestlink` | 80 + 100 | scripted guest that listens on one id | needs a Windows guest to mean anything; **unconfirmed** |
| **R9** | First Windows run: record the guest's first VMBus messages, which offers it requests and opens, which IC channels it negotiates and with which versions, in the style of `docs/vmbus-observed.md` | a doc, `hvworker-vm/tests/` (ignored test) | 100 | the recorded log | **blocked** on W11 to W14 |
| **R10** | Enhanced session: RDV offer plus protocol, a `vmms`-like TCP listener with the pre-connection PDU, whatever the guest needs; or the owner's alternative (W10) | `hvworker-vm`, `hvworker-guestlink`, maybe a tool outside the workspace | unknown (the TLS/CredSSP side alone is large) | an rdpkit `rdpvm` connection reaching `Active` | **blocked** on R0 or R9, and on W10 (R0 has been read for the RDV channel, and it is not the RDP data path: `docs/ghidra-vmrdvcore-findings.md`, so R10 stays blocked on R9 and W10) |

Rough total of R1 to R7: about 1,650 lines of code and 2,600 of tests (author's estimate), and everything but R9 and R10 is
runnable on the existing four gates (`cargo fmt --check`, `clippy -D warnings`, `cargo test`, `cargo doc`) with no partition.

## 9. Unconfirmed claims (collected)

| Id | Claim | What would settle it |
|---|---|---|
| U1 | A Windows guest binds the same class GUIDs as Linux for heartbeat, time sync, shutdown and KVP, and the GUIDs hvworker offers are the Windows ones | R0, or R9 |
| U2 | Heartbeat: the Windows guest's accepted message versions and payload sizes (16 as the host binary sends, 40 as the Linux run used, or both) | R0, R9 |
| U3 | Time-sync payload layout, flag meanings, time base and use of the reference time (memory of Linux headers) | R0, R9 |
| U4 | The message versions a Windows guest supports for time sync | R0, R9 |
| U5 | Shutdown: Windows guest's accepted versions, `flags` meaning (force, restart), message text encoding | R0, R9 |
| U6 | A Windows guest powers off through the hardware-reduced FADT sleep control register hvworker builds | R9 (and `docs/windows-vmbus-needs.md`) |
| U7 | A Windows guest negotiates KVP with no daemon and which message version it picks | R0, R9 |
| U8 | Which items a Windows guest publishes and in which pool (the "guest" versus "guest intrinsic" split is memory of WMI property names) | R0, R9 |
| U9 | VSS message set; U9b: Guest Service Interface is disabled by default in Windows and its reply layout | R0 |
| U10 | The carrier of a Hyper-V socket over VMBus: a late offer per connection with class = service id, an offer flag, a guest connect-request message, in-band packets with the pipe header, a zero-length end-of-stream packet | R0 (`hvsocket.sys`, `vmbus.sys`), or a Linux `hv_sock` source read the way `src.vmbus-linux` records |
| U11 | Whether a Windows guest needs a static control offer before `AF_HYPERV` works | R0, R9 |
| U12 | Behaviour of a Windows guest at VMBus protocol version 6.0 (and the message connection id it uses) | R9; or the ceiling of R4 avoids it |
| U13 | `276aacf4-...` is the RDV class | R0 |
| U14 | Whether synthetic video, keyboard and mouse must exist for enhanced session to start; whether Remote Desktop must be enabled in the guest (Learn 2026 says yes, a 2013 blog no) | R9 |
| U15 | A Windows guest accepts offers whose instance GUIDs are 16 repeated bytes | R4 test against a real guest; R9 |
| U16 | The hardware-reduced FADT, no I/O APIC and no PIC are enough for Windows to reach any of the above | `docs/windows-vmbus-needs.md` |

## 10. Owner questions (none taken; each with a safe default)

| Id | Question | Default if unanswered |
|---|---|---|
| W1 | The requested name `docs/windows-guest-plan.md` is an existing tracked document; keep this note as `windows-guest-services-plan.md`, or merge it into that plan as a section | keep separate; nothing merged |
| W2 | May the guest-side Windows binaries in `C:\Windows\System32` (section 2.3) be read read-only in a disassembler, as hyperward did for the host ones, to settle U1 to U13 without a guest | no; the Windows column stays unconfirmed. **Answered 2026-12-19:** yes, by the owner in chat ("ghidra is listening on port 8089 use ghidra mcp"), as relayed to the author of this status note; no file records the message. The binaries are read read-only and in place through the Ghidra MCP server, never copied, patched or committed; the findings are in the `docs/ghidra-*-findings.md` documents and the method in `docs/ghidra-mcp-playbook.md` |
| W3 | VMBus version ceiling for a Windows guest: accept up to 5.3 (what a real Linux guest used) or also 6.0 | 5.3 |
| W4 | Offer the VSS channel | no |
| W5 | Offer the Guest Service Interface (host writes files into the guest) | no; if ever built: host-initiated only, destination-path policy |
| W6 | A new crate for the Hyper-V socket layer, or a module in `hvworker-vmbus` plus `hvworker-guestlink` | module, no new crate |
| W7 | A carrier-neutral variant in `hvworker-guestlink`'s public `CloseCause` | yes, additive, virtio variants unchanged |
| W8 | Access control for the in-process HvSocket API | in-process only; service-id allow-list, empty by default; the 127.0.0.1 relay keeps its documented lack of ACL and is not widened |
| W9 | Run hyperward's real `GuestClient` (dotnet, its test hook) against `serve_loopback`; this reads and executes in the sibling repository | no; a Rust double only |
| W10 | Pursue enhanced session at all; or a basic console through the synthetic video and input devices; or RDP through the netvsc path with a TCP peer | nothing built. **Status note 2026-12-19:** the RDV service is not the RDP data path (`docs/ghidra-vmrdvcore-findings.md`: `vmrdvcore.dll` has no TLS, SSPI, socket or Hyper-V socket id, and its own pipe carries control messages), so where an enhanced session's RDP byte stream travels is still not located; the question stays the owner's and its default is unchanged |
| W11 | UEFI firmware: which, from where, whether any download | none; nothing boots |
| W12 | A disk: a backing file, its size cap, the SPC/SBC source for the present-disk path | no disk |
| W13 | Windows media or a prepared image, and who accepts any licence or evaluation terms | none; the owner supplies and accepts |
| W14 | A partition run for any rung of this plan (D3) | none; fixtures only |
| W15 | Time-sync policy: may the host set the guest clock (sync flag) or only offer samples | samples only, until U3 is settled |

## 11. ROADMAP rows (proposed)

Not merged: `ROADMAP.md` is held by another agent. Format `Status | Obligation | Anchor | Test`.

```
| [ ] | `win.ic.sources` Read the Windows guest-side integration-service and VMBus binaries on this host read-only and record the IC version lists, time-sync payload and flags, shutdown flags, KVP guest operations, RDV and Hyper-V socket channel handling; closes U1 to U13 of `docs/windows-guest-services-plan.md`. Needs the owner's word (W2) | docs/windows-guest-services-plan.md section 2.3 | none: a documentation row; the check is that each closed U number names a function address |
| [ ] | `win.ic.timesync` `hvworker_hv::ic::timesync`: build and parse the time-sync message, a `TimeSource` trait; the inline code of `services.rs` moves into it. Layout and flags unconfirmed (U3) | docs/windows-guest-services-plan.md R1; hvworker-hv/src/ic | (to be written) |
| [ ] | `win.ic.profiles` IC conformance suite with a `linux` profile replayed from recorded bytes and a `windows-assumed` profile, a scripted guest over in-memory rings, a table of negative cases | docs/windows-guest-services-plan.md R2; docs/vmbus-observed.md | (to be written) |
| [ ] | `win.ic.engine` IC engine: periodic heartbeat with a miss counter, periodic time sync, KVP harvest until `0x80070103` with the 1024-item cap, shutdown outcome (accepted, refused, silent); caps counted in `RunReport` | docs/windows-guest-services-plan.md R3; hyperward docs/guest-service-re.md follow-ups 4 and 5 | (to be written) |
| [ ] | `win.offers` Offer set for a Windows-shaped machine: six selectable classes, unique instance GUIDs, VMBus version ceiling defaulting to 5.3 (W3); class GUID table checked against the host-binary values | docs/windows-guest-services-plan.md R4; hyperward docs/guest-service-re.md F2, G1, G2 | (to be written) |
| [ ] | `win.vmbus.late-offer` Late offers and rescind after ALL_OFFERS_DELIVERED, relid reuse only after RELID_RELEASED, a cap of 256, with a counter | docs/windows-guest-services-plan.md R5; crates/hvworker-vmbus/src/host.rs | (to be written) |
| [ ] | `win.hvsock.proto` Pure Hyper-V socket layer in `hvworker-vmbus`: service-id and port conversion by the template, late-offer builder, ring framing, per-connection state machine with bounded buffers, half close. Channel-level behaviour unconfirmed (U10, U11) | docs/windows-guest-services-plan.md R6; rdpkit docs/notes/hyperv-transport.md rows 1 to 7 (no `primarysource` ref) | (to be written) |
| [ ] | `win.hvsock.link` `HvSockLink: GuestLink` and monitor wiring, a service-id allow-list empty by default, a carrier-neutral `CloseCause` variant (W7), counters for every drop | docs/windows-guest-services-plan.md R7; docs/vsock-hyperward.md section 2 | (to be written) |
| [ ] | `win.hvsock.hello` A scripted-guest test in the style of hyperward's `GuestLoopbackTests`: Hello, Exec, a 1 MiB echo, byte-at-a-time writes, an abrupt close, against an in-memory guest endpoint | docs/windows-guest-services-plan.md R7; hyperward tests/HyperWard.Core.Tests/GuestLoopbackTests.cs | (to be written) |
| [ ] | `win.hvsock.crossrepo` Run hyperward's real `GuestClient` over `serve_loopback` against the Rust double, with `HYPERWARD_GUEST_LOOPBACK_TCP`. Needs the owner's word (W9) | docs/windows-guest-services-plan.md R7, W9; hyperward docs/vsock-hyperward.md section 1.1 | none: manual cross-repository run, not a gate |
| [ ] | `win.hvsock.probe` `HvSockLink::probe(service_id)` to find which ids a Windows guest listens on (rdpkit's candidates) | docs/windows-guest-services-plan.md R8; rdpkit docs/notes/live-hvsocket.md | (to be written) |
| [ ] | `win.run.first` First Windows guest run recorded in the style of `docs/vmbus-observed.md`. Blocked on W11 to W14 | docs/windows-guest-services-plan.md R9, section 7 | none: blocked on owner decisions, no firmware, disk or media |
| [ ] | `win.enhanced` Enhanced session: the RDV channel and a host-side RDP front, or the owner's alternative (W10). Blocked on `win.ic.sources` or `win.run.first` | docs/windows-guest-services-plan.md section 6, R10; rdpkit docs/notes/live-rdpvm.md; MS-RDPEPS section 2.2.1.1 | none: blocked, the protocol is not in any source read |
| [ ] | `win.boot.prereq` Record the Windows boot prerequisites as owner questions, none started: firmware, a present-disk storvsc path (SPC/SBC layouts are not in the catalogue), media, licensing, a partition envelope | docs/windows-guest-services-plan.md section 7, W11 to W14 | none: decisions, nothing runs |
```

14 rows.

## 12. What was read, and how

- `primarysource`: `msdocs_search` (4 queries, section 1), `msdocs_read` of `msdocs:hyperv-generation§whats-the-difference-in-device-support`
  and two refs that are not imported; `openspecs_search` (2 queries), `openspecs_read` `openspecs:MS-RDPEPS§2.2.1.1`;
  `primarysource_collections`. **Not read**: MS-RDPEPS Appendix A (§6) itself (taken through rdpkit's notes), MS-RDPBCGR beyond the
  search hit, any RDV or hv_sock document (none exists in the catalogue).
- This repository: `AGENTS.md`, `docs/layout.md`, `docs/vmbus-observed.md` (whole), `docs/vsock-hyperward.md` (sections 0 to 2),
  the section headings of `docs/vmbus-storage-plan.md`, `docs/control-plane-design.md`, `docs/linux-guest-plan.md`,
  `docs/kvp-investigation.md`, the whole of `docs/windows-vmbus-needs.md` section 5 and the headings and section 10 of
  `docs/windows-guest-plan.md`; the code of `hvworker-hv/src/ic/*`, `hvworker-vm/src/services.rs`, `vm/offers.rs`,
  `hvworker-vmbus/src/host.rs` and `message.rs`, `hvworker-guestlink/src/channel.rs` and the top of `relay.rs`, and the test
  function names of `hvworker-hv/tests/hardening.rs` and `hardening2.rs`. Not read: `hvworker-vm/src/services/tests.rs`,
  `monitor_tests.rs`.
- `docs/hurd-plan.md` does not exist yet (another agent is writing it); not read.
- hyperward (read-only): `docs/guest-service-re.md` (all), `docs/phase0.md` (Windows agent status), `GuestLoopbackTests.cs`
  (head and test names), the file lists of `src/HyperWard.Guest` and `src/HyperWard.Agent`, and grep hits in `docs/research/`.
  The files `Protocol.cs`, `GuestClient.cs` and `Program.cs` were taken through `docs/vsock-hyperward.md`, not re-read.
- rdpkit (read-only): `README.md`, `docs/notes/hyperv-transport.md`, `docs/notes/live-hvsocket.md`, `docs/notes/live-rdpvm.md`
  (first part). `tools/rdpvm-ffi` was located but its header `include/rdpvm.h` was not read; this note assumes only that the
  console window loads it and that it connects to the host's port 2179.
- Host file listing of `C:\Windows\System32` (names, sizes and dates only).

## Status note, 2026-12-20 (38ccf54)

Documents and models only; no Windows guest has run and nothing here was observed on one. Since f116157 the Ghidra project has Microsoft symbol names for 27 programs of the guest and host stacks (PDB files fetched with the owner's authorisation, `docs/ghidra-symbols-2026-12-20.md`), and four readings came out of it: the netvsc receive validators (`docs/netvsc-validator-ghidra-2026-12-20.md`, **from decompile**: question P5 is answered, and the Windows netvsc profile now pads every injected frame by at least 0x24 and caps a frame at 1648), the host side of the integration components (`docs/ic-host-side-ghidra-2026-12-20.md`: eight differences from our engine and codecs, **not implemented at 38ccf54, in progress by another agent**), the hypercall codes the Windows kernel and the VMBus stack issue (`docs/windows-hypercalls-ghidra-2026-12-20.md`; a table change landed as c933130 while this note was written and is not reviewed here) and the `vmbkmcl.sys` name mapping (`docs/vmbkmcl-pdb-names-2026-12-20.md`). `ROADMAP.md` rows `win.netvsc.p5`, `win.ic.hostside`, `win.hypercalls`, `tools.ghidra.symbols`. The open owner questions (`W11` to `W15`, `B-Q1` to `B-Q11`) are unchanged and unanswered. **Since 38ccf54 (2026-12-20):** the host-shaped integration-component behaviour of `docs/ic-host-side-ghidra-2026-12-20.md` section 6 items 1 to 6 is implemented offline (85db499), opt-in behind `HostPolicy` except the codec changes and the host offer lists, which are on in the Windows profile; the immediate negotiation with a 60 s retry, heartbeat states 4 and 5, VSS and the guest interface are not done, and the 28-byte time-sample fields are inferred. The Windows hypercall table has 15 expected codes (c933130), `0x5c` and `0x5d` are served by VMBus, and the tolerated-status table is data only. Still no Windows guest has run. `ROADMAP.md` rows `win.ic.hostside` and `win.hypercalls`.

## Status note, 2026-12-20 (cedd0f3)

Documents and models only; no Windows guest has run and nothing here was observed on one. Since the note of 0c254d9: a bounded VSS integration-component message codec exists, **from decompile and not wired into the engine** (`hvworker_hv::ic::vss`, 04509b2, `docs/vss-codec-2026-12-20.md`; row `win.ic.vss`), so the VSS service of section 4 is still not offered; the host-shaped engine of 85db499 is reachable from the command line as the opt-in `--ic-host-shaped` (76797ae; needs `--guest-dialect windows`; the negotiation request is sent at once and again after 60 s, which closes one of the not-done items of `win.ic.hostside`; still not done: heartbeat states 4 and 5, the resume reconnect of time sync, VSS and the guest interface in the engine, RDV, `vmwp.exe`); security review 3 (`docs/security-review-3-2026-12-20.md`) found two defects of that engine, a push queue that blocked on its 16-request cap made the deadline "now" (F23) and a silent guest after a heartbeat disconnect was never reported unresponsive (F24), and 778fcb2 fixed both with tests; a GPADL header refused for a rescinded relid now drops an older GPADL of the same handle (802f2c1). **Still open, unchanged:** the owner questions `W11` to `W15` and `B-Q1` to `B-Q11`, any run with a Windows guest, and every behaviour that comes from decompile and is marked so. `docs/targets/windows.md` and `docs/architecture-layering-2026-12-20.md` (decisions D1 to D10, of which D1 keeps the guest dialect in its own slot of the machine profile) are documents only and change no row of the ladder here.
