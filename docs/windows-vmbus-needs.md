# What a Windows guest would need from hvworker (hypervisor interface, platform, VMBus devices)

Written 2026-12-19. A research note. Nothing was run: no partition, no VM, no Hyper-V script, no download, no build, no
elevation. It adds one file and changes no code, no ROADMAP row and no other document. It complements
`docs/windows-guest-plan.md` (UEFI and Windows stages) and `docs/vmbus-storage-plan.md` (storage and network VSPs): it asks
only which requirements a Windows guest on a Gen2-shaped UEFI machine puts on hvworker, and how much of each is sourced.

**The headline finding.** The `primarysource` catalogue holds no Hypervisor Top Level Functional Specification, no VMBus
document, no storvsc, netvsc, RNDIS, synthetic video or synthetic input protocol and no ACPI identifier for the VMBus device
(section 1 lists the searches). Part A is therefore almost entirely `unconfirmed: not in catalogue`, and parts B and C rest on
three kinds of source: (i) ACPI and UEFI specification text, which is catalogue-backed but generic; (ii) one Microsoft Learn
product page about Generation 2 VMs; (iii) the repository's own observations of a Linux guest, which say what *Linux* does and
nothing about what *Windows* does. No source read for this note describes a Windows guest's behaviour on any hvworker-visible
interface.

## 0. How to read the claims

| Tag | Meaning |
|---|---|
| `[tool: ref]` | read on 2026-12-19 through a `primarysource` tool; the ref is the one the tool printed |
| `[repo: path§section]` | stated in a repository note, with the section; the note's own confidence label applies (confirmed, inferred, observed, chosen) |
| `[crate: file]` | a comment in `crates/hvworker-hv` that cites TLFS 6.0b or HVREQ from **local copies not served by the catalogue** (`docs/sources.md` S10). Second-hand: the page numbers there were not checked against the PDF and are not tool refs |
| `unconfirmed: not in catalogue` | no tool returned a source and no repo note records one; author's memory or inference at most, and not asserted here |

A claim in a table row without one of the first three tags is `unconfirmed`. Nothing here is a claim about Windows behaviour
unless a cite says so.

## 1. What was searched, and what the catalogue answered

| Question | Tool and query | Result |
|---|---|---|
| Any VMBus document | `openspecs_search "VMBus"` | no output (no hit) |
| Hypercalls, SynIC, synthetic interrupt controller, hypervisor CPUID or MSRs | `openspecs_search "hypercall"`, `"synthetic interrupt controller"`, `"hypervisor CPUID synthetic MSR SynIC"`; `msdocs_search "hypercall"`, `"hypervisor enlightenment partition"`, `"Hypervisor Top Level Functional Specification"`, `"reference TSC page synthetic timer"` | no hit for any (the hits are unrelated: RDP, SPNEGO, certificate pages, PDB format); `msdocs_search "hypercall"` returned "no matches" |
| Any Hyper-V architecture page | `msdocs_info` (catalogue list), `openspecs_search "Hyper-V"`, `msos_search "Hyper-V hypervisor"` | Hyper-V pages held: the Generation 1 versus 2 page, `Set-VMFirmware`, `Add-VMNetworkAdapter`, the WMI classes (`Msvm_*`), `Msvm_SyntheticEthernetPortSettingData`; open specifications: `MS-HVRS` (VM files on SMB), `MS-HRL` (replica log), `MS-RSVD`, `MS-VSOD` (shared virtual disk over SMB). None describes VMBus, a synthetic device wire protocol or the hypervisor interface |
| RNDIS | `openspecs_search "RNDIS remote NDIS"` | one pointer only: `[MS-RNDIS]` is listed as an archived document in `openspecs:MS-WINPROTLP§archive-documents`; no `MS-RNDIS` pages are held (the same conclusion as `docs/vmbus-storage-plan.md` section 3.3) |
| SCSI command set | `openspecs_search "SCSI INQUIRY READ CAPACITY"` | no SPC or SBC; `MS-RSVD§2.2.5` (SRB status codes) and `MS-RSVD§2.2.4.7` (a SCSI request structure over SMB) are the nearest, and they belong to a different protocol |
| OVMF or EDK2 and VMBus | `tianocore_search "VMBus Hyper-V"`; `uefi_search "VMBus"`, `"Hyper-V"`; `virtio_search "VMBus Hyper-V"` | no hit in any |
| ACPI object for VMBus | `uefi_search "VMBus"` over the ACPI 6.6 and UEFI 2.11 text | no hit; the ACPI specification text defines the table formats, not a vendor device ID |
| Collections this server does not serve | `primarysource_collections` | 14 are not served (`bbf`, `cavp`, `cfr`, `cve`, `debpolicy`, `dmtf`, `gitdocs`, `itur`, `kconfig`, `pep`, `pms`, `rpmdocs`, `usbids`, `zim`); none of those was searched for a Hyper-V source, so "not served" is not "does not exist" |

So the TLFS pages the task asked about **are not in the catalogue**: `docs/sources.md` S4 and S10 already say so (local PDFs
exist outside it, and the crate `hvworker-hv` cites them second-hand).

## 2. (A) The hypervisor interface a Windows guest sees

No row of this table has a tool-returned TLFS section. The "repo state" column says what hvworker has already built
(`docs/layout.md` crate map; `ROADMAP.md` rows `feas.synic`, `hv.consts`, `hv.interface`). The "needed by Windows" column is
`unconfirmed: not in catalogue` on every row unless noted, because no source read says what Windows checks; where the Linux
observation is relevant it is cited, but it is Linux.

| Item | TLFS section per a tool | Repo state | Needed by Windows: mandatory or optional |
|---|---|---|---|
| CPUID leaf 1 ECX bit 31 (hypervisor present) | none: unconfirmed: not in catalogue | A default WHP partition shows no hypervisor; setting the synthetic-feature banks makes the guest read bit 31 = 1 `[repo: ROADMAP.md row feas.synic]` | unconfirmed |
| CPUID 0x40000000 (max leaf, vendor "Microsoft Hv"), 0x40000001 (`Hv#1`) | none | Built and read by a guest (`feas.synic`: max leaf 0x40000006, signature 0x31237648) `[repo: ROADMAP.md feas.synic]`; the values are cited to TLFS 6.0b 2.2 to 2.4 `[crate: cpuid.rs]` | unconfirmed (whether Windows requires the signature to take any enlightened path) |
| CPUID 0x40000002 (system identity), 0x40000003 (features), 0x40000004 (recommendations), 0x40000005 (limits), 0x40000006 (hardware features) | none | 0x40000003 EAX read as 0x7c with SynIC, timers, interrupt control, hypercall and VP-index privileges on `[repo: ROADMAP.md feas.synic]`; leaves 4 and 5 are built by `minimal_leaf` `[repo: ROADMAP.md hv.consts]`; leaves 0x40000007 and up are not built (`TODO(src)` in `cpuid.rs`) | unconfirmed: which bits Windows reads from 3 to 6, and whether a clear "recommendation" bit in leaf 4 changes its choice of timer, APIC or TLB paths |
| `HV_X64_MSR_GUEST_OS_ID` 0x40000000, `HV_X64_MSR_HYPERCALL` 0x40000001 (hypercall page) | none | MSR indices recorded `[crate: msr.rs]`; the hypercall page was exercised: the guest wrote both MSRs and read `0F 01 D9 C3` (vmmcall; ret) back, and a fast HvSignalEvent arrived as a hypercall exit `[repo: ROADMAP.md hv.interface]` | unconfirmed (the Linux driver is the only guest seen using it) |
| `HV_X64_MSR_VP_INDEX` 0x40000002 | none | indexed; reads 0 on VP 0 `[repo: ROADMAP.md feas.synic]` | unconfirmed |
| SynIC: `SCONTROL` 0x40000080, `SVERSION` 0x40000081, `SIEFP` 0x40000082, `SIMP` 0x40000083, `EOM` 0x40000084, `SINT0..15` 0x40000090 + n | none | Message delivery by `WHvPostVirtualProcessorSynicMessage` into a guest-enabled SIMP, an interrupt on SINT2 delivered once the local APIC is software-enabled `[repo: ROADMAP.md hv.interface]`; the Windows guest connection uses message connection id 1 and SINT 2 `[repo: docs/vmbus-observed.md "Guest connection to the host"]` (observed in `vmbus.sys`, not run) | The VMBus connection needs it; unconfirmed whether Windows needs SynIC for anything before VMBus |
| Synthetic timers `STIMER0..3` (config 0x400000B0 + 2n, count + 1) | none | Indices recorded `[crate: msr.rs]`; no timer model exists and **timers are untested on a guest** `[repo: docs/windows-guest-plan.md §4 last row]` | unconfirmed: mandatory or optional |
| Reference time: `TIME_REF_COUNT` 0x40000020 (partition reference time, 100 ns) | none | Index recorded `[crate: msr.rs]`; no model | unconfirmed |
| Reference TSC page MSR | none | **No index recorded**: `TODO(src)` in `msr.rs` | unconfirmed (index and layout unknown to the repo) |
| APIC assist (EOI, ICR and TPR accelerated MSRs; the "APIC assist page") | none | **No index recorded**: `msr.rs` says only that the APIC MSRs are "at 0x40000070 and following" `[crate: msr.rs]` | unconfirmed |
| Frequency MSRs (TSC and APIC frequency), reset MSR, guest idle MSR | none | no index recorded `[crate: msr.rs]` | unconfirmed (the Linux guest needed `tsc_early_khz` and `lpj` on the command line `[repo: docs/windows-guest-plan.md §4, from ROADMAP guest.linux]`; how Windows learns its TSC rate is unknown) |
| Hypercalls other than HvPostMessage 0x5C and HvSignalEvent 0x5D (fast form, bit 16 of the input value); HvCallConnectPort 0x96, CreatePort 0x95, PostMessageDirect 0xC1 | none | codes recorded as observed in `winhvr.sys`, not catalogue-backed `[repo: docs/vmbus-observed.md "Hypercalls and SynIC"]` | unconfirmed: which of the rest (flush, rep calls, `HvCallNotifyLongSpinWait`, VP-assist related) Windows issues on boot |
| Local APIC | none | WHP xApic or x2Apic emulation is on; the hypervisor owns the LAPIC and its timer `[repo: docs/windows-guest-plan.md §4]` | The ACPI MADT can carry local APICs and I/O APICs (`uefi:acpi-6.6§5.2.12`); whether Windows needs an I/O APIC is unconfirmed |
| Topology CPUID (leaf 0xB and others) | none | overrides exist in `hvworker-hv` (`topology_overrides`) `[repo: docs/layout.md crate map]` | unconfirmed |

What the sources do establish for part A, and only that:

- A Gen2 machine's device list drops the PIC, the PIT, the PCI bus and the super I/O device as "No longer required"
  `[tool: msdocs:hyperv-generation§whats-the-difference-in-device-support]`. That is a statement about Hyper-V's virtual hardware, so a
  guest that runs there does not need those devices *when the Hyper-V interface is present*. It does not say which
  enlightenments take their place, and it does not say Windows would run without them on a machine that lacks the Hyper-V
  interface. The mandatory list is the open question of part A.
- hvworker can present the leaves and the SynIC registers to a guest (`feas.synic` and `hv.interface` above); it cannot yet present
  the reference TSC page, the APIC assist MSRs, synthetic timers or the frequency MSRs, and none of those has an index in the
  repository.

## 3. (B) Firmware and platform

| Item | What is sourced | Tag | Gap |
|---|---|---|---|
| UEFI hands tables to the OS | The OS loader finds the RSDP through the EFI Configuration Table: ACPI 2.0 GUID first, then 1.0; SMBIOS and SMBIOS3 GUIDs are in the same list | `[repo: docs/windows-guest-plan.md §2]` citing `uefi:acpi-6.6§5.2.5.2`, `uefi:uefi-2.11§4.6.1.1` | none for the mechanism; which tables Windows insists on is unconfirmed |
| Hardware-reduced ACPI is a defined, legal profile | "Platforms that are designed for the Hardware-reduced ACPI definition must implement Revision 5 or greater of the Fixed ACPI Descriptor Table, and must set the HW_REDUCED_ACPI flag"; no Global Lock, no SMI_CMD, no ACPI enable/disable, no GPE blocks; the OS always starts in ACPI mode | `[tool: uefi:acpi-6.6§4.1]`; and with the flag set OSPM ignores the FADT fields at offsets 46 to 108 and 148 to 232 and flag bits 1, 2, 3, 7, 8, 13, 14, 16, 17 `[tool: uefi:acpi-6.6§5.2.9]` | **Whether Windows boots on a hardware-reduced FADT is unconfirmed** (`docs/windows-guest-plan.md` U12). **Whether the Hyper-V Gen2 virtual firmware's FADT is hardware-reduced is unconfirmed: not in catalogue** |
| What hvworker's own FADT is | Reduced hardware, `SLEEP_CONTROL_REG` at port 0x608, `\_S5_`; a legacy PM1 variant failed for want of an interrupt controller to allocate the SCI | `[repo: docs/vmbus-observed.md "ACPI soft-off"]` (Linux only) | none for Linux; no Windows run |
| MADT | The ACPI interrupt model may be PC-AT dual 8259 or APIC; `PCAT_COMPAT` bit 0 says a dual-8259 is present and must be masked when the APIC is enabled; the OS picks one model and does not mix; processor objects are `Device()` with `_HID` ACPI0007 from ACPI 6.3 | `[tool: uefi:acpi-6.6§5.2.12]` | what a Gen2 MADT contains (local APICs only? an I/O APIC?) is unconfirmed: not in catalogue. The Gen2 page lists no PIC and no PIT `[tool: msdocs:hyperv-generation§whats-the-difference-in-device-support]` and says nothing about an I/O APIC |
| DSDT with the VMBus device | The DSDT is the definition block that gives the OS "variable information ... concerning the base system design" | `[tool: uefi:acpi-6.6§5.2.9]`, `uefi:acpi-6.6§5.2.11.1` (DSDT) | **The ACPI object for VMBus (its `_HID`, `_CRS` interrupt and memory resources) is `unconfirmed: not in catalogue`.** hvworker already emits a `Device(VMBS)` for Linux `[repo: docs/layout.md crate map, hvworker-boot]`; the Linux guest bound the VMBus driver to it (shutdown, heartbeat, time sync and probe runs `[repo: docs/vmbus-observed.md]`). Nothing sourced says Windows' `vmbus.sys` matches the same `_HID`, or what resources it requires |
| Boot firmware exists and is UEFI | Gen2 uses UEFI firmware "independent of the physical Hyper-V host's firmware" | `[tool: msdocs:hyperv-generation§use-uefi-firmware]` | the firmware image for hvworker is an owner decision (`docs/windows-guest-plan.md` D-W3) |
| Windows versions on Gen2 | Windows 11 supported only on Gen2; Windows Server 2012 through 2025 and Windows 10 on both | `[tool: msdocs:hyperv-generation§windows-guest-operating-system-support]` | a product support matrix, not a statement of what the OS requires |
| UEFI services the loader uses | `GetTime`, variables, `ResetSystem`, serial console, memory map | `[repo: docs/windows-guest-plan.md §2]` citing `uefi:uefi-2.11§8.3.1`, `§8.2.1`, `§8.2.3`, `§8.5.1.1`, `§12.8.3.5` | the exact set Windows' loader calls is unconfirmed |
| Graphics at boot | The Graphics Output Protocol exists so firmware and "EFI OS loader" can draw to a linear frame buffer; "Graphics output may also be required as part of the startup of an operating system" | `[tool: uefi:uefi-2.11§12.9]` | whether Windows' loader requires a GOP on a Gen2 machine is unconfirmed |
| Optional serial port | COM ports are absent from a Gen2 VM until added; the page presents one for kernel debugging | `[tool: msdocs:hyperv-generation§add-a-com-port-for-kernel-debugging]` and the device table's "Optional UART for debugging" | a Windows boot-debug transport on this VMM is unconfirmed (`docs/windows-guest-plan.md` U22) |
| RTC, HPET, PM timer, I/O APIC | not in any source read for Windows | none | unconfirmed (`docs/windows-guest-plan.md` U9, U17, U18) |

## 4. (C) The VMBus devices for a minimal boot

### 4.1 What is known, split by who knows it

| Layer | Known from a Microsoft source | Known from the repository (Linux guest or Microsoft binaries) | Unknown |
|---|---|---|---|
| VMBus channel management (offers, GPADL, open, rings, packet types 6, 7, 9, 0xb) | none: no VMBus document | `[repo: docs/vmbus-observed.md]`: values read from `vmbus.sys`, `vmbusr.sys`, `vmbkmcl.sys`, `winhvr.sys` (one Windows build, not run); the Windows guest tries versions 6.0, 5.3, 5.2, 4.1, 4.0, 3.0, 2.4, 1.1, 0.13 in that order, the host accepts 6.0 to 5.0 as listed there; ring layout and signalling confirmed on Linux 6.6.87.2 | Windows' behaviour as a *guest* of hvworker (every Windows fact in `vmbus-observed.md` is from the host-side or guest-side binaries, with no run) |
| Integration components (heartbeat, time sync, shutdown, KVP) | none | Linux `hv_utils` proven against hvworker `[repo: docs/vmbus-observed.md]` | `ic.guestcheck` says "Not checked: any Windows guest" `[repo: docs/windows-guest-plan.md §8 row 7, citing ROADMAP.md ic.guestcheck]` |
| storvsc | Only SCSI-layer neighbours: SRB status 0x01 success, 0x02 aborted, 0x04 other error, 0x06 not supported, 0x08 device gone, 0x0A selection timeout, 0x12 overrun or underrun `[tool: openspecs:MS-RSVD§2.2.5]`, and SRB flags 0x40 and 0x80 for the two data directions, a 16-byte CDB buffer, a 20-byte sense size `[tool: openspecs:MS-RSVD§2.2.4.7]`. Both are the **SMB-tunnelled** shared-virtual-disk protocol, not VMBus (`openspecs:MS-RSVD§1.3`); the storvsc note already treats them as hints only | `[repo: docs/storvsc-from-kernel-image.md]` sections 3 to 7 and 10: the 64-byte `vstor_packet`, operations 1 to 13, the four-step handshake (versions 0x0602, 0x0600, 0x0501 tried in that order), the type-9 GPA-direct request, completion rules, INQUIRY and REPORT LUNS answers, all **from the Linux driver** | What a **Windows** `storvsc.sys` sends and requires: not in any source. `docs/storvsc-from-kernel-image.md` §8 item 10: "the sources here are the Linux driver only" |
| netvsc / RNDIS | none (`MS-RNDIS` exists only as an archive pointer: `openspecs:MS-WINPROTLP§archive-documents`) | `[repo: docs/netvsc-from-kernel-image.md]` sections 3 to 8 and 10: NVSP numbers, RNDIS handshake and OID order, GPADL sizes (a 4096-page receive buffer), the observed nine-message sequence after INIT; all from the Linux driver; the host's real values are "chosen" | Windows' NVSP version choice, OID set and offload queries; whether it needs more than the Linux driver does |
| Synthetic video, keyboard, mouse (Linux `hyperv_fb`, `hid-hyperv`) | the existence of "software-based video", "software-based keyboard" and "software-based mouse" in Gen2, replacing S3 video, PS/2 keyboard and mouse `[tool: msdocs:hyperv-generation§whats-the-difference-in-device-support]` | none: no note records a class GUID, a message layout or a probe run for them | everything: the protocol, the class GUIDs, whether Windows boots to a usable desktop without them |
| Synthetic storage as a *boot* device | The Gen2 page: boot from "a SCSI virtual hard disk (.VHDX) or virtual DVD (.ISO)", and PXE through the standard (synthetic) adapter `[tool: msdocs:hyperv-generation§how-can-i-boot-the-virtual-machine]`; SCSI replaces IDE `[tool: msdocs:hyperv-generation§whats-the-difference-in-device-support]` | `docs/vmbus-storage-plan.md §3.4` records the same page and that the `tianocore` catalogue has "no hit for such a driver" | see 4.2 |
| Host behaviour visible to a Windows guest on a virtual SCSI disk | When the backing file system does not support trim, "support for the SCSI UNMAP command is still advertised to the virtual machine operating system in the response to SCSI INQUIRY commands" and UNMAP requests complete successfully with no side effect `[tool: openspecs:MS-HVRS§2.2.2]` (case C0006) | none | what else Hyper-V reports in INQUIRY and VPD pages to a Windows guest: not in catalogue |

### 4.2 The boot path: does Windows boot from a SCSI VMBus disk under UEFI?

- **Product fact (sourced).** Hyper-V's Gen2 VM boots a Windows guest from a virtual SCSI disk under UEFI firmware, with no PCI bus
  `[tool: msdocs:hyperv-generation§how-can-i-boot-the-virtual-machine]`, `[tool: msdocs:hyperv-generation§whats-the-difference-in-device-support]`.
  The page does not say how the firmware reaches the disk.
- **What UEFI says a SCSI controller driver looks like (sourced, generic).** A firmware driver for a SCSI host controller
  installs the Extended SCSI Pass Thru Protocol on the controller handle; the platform firmware's generic SCSI bus driver then
  scans targets and the SCSI disk driver installs the Block I/O Protocol `[tool: tianocore:driver-guide/20_scsi_driver_design_guidelines/201_scsi_host_controller_driver/2011_single-channel_scsi_adapters@98808290faf5§1]`;
  the protocol is `[tool: uefi:uefi-2.11§15.7.1]` (`PassThru`, `GetNextTargetLun`, `BuildDevicePath`, `GetTargetLun`,
  `ResetChannel`, `ResetTargetLun`, `GetNextTarget`); Block I/O is `uefi:uefi-2.11§13.9.1`. So any firmware that lets the
  loader read a VMBus disk must contain *some* driver that speaks storvsc over VMBus and publishes that shape.
- **Who has that driver: unconfirmed.** No catalogue source says that Hyper-V's own UEFI firmware contains a storvsc driver (it
  must, by the product fact, or the disk must be reached some other way: both are inferences, not read). No source says OVMF
  or any EDK2 platform contains one: `tianocore_search "VMBus Hyper-V"` and `"storvsc synthetic SCSI hypervisor"` returned no
  VMBus or Hyper-V hit, only the generic SCSI driver guide. The six OvmfPkg pages in the catalogue are not platform-contract
  pages (`docs/windows-guest-plan.md §2`). **Claim not made:** that OVMF cannot boot from VMBus, or that it can with a
  build option. The only statement supported is that the catalogue does not mention it.
- **Consequence for hvworker.** A Windows boot from a VMBus SCSI disk needs either (a) a firmware image with a VMBus
  client (source and licence not identified by any source read), or (b) a different boot device in the firmware's reach
  (`docs/windows-guest-plan.md §3` path H: an AHCI or NVMe model, or virtio-blk with firmware support), with VMBus storage
  taken up only after the OS is running. The AHCI and NVMe specifications are not in the catalogue families listed by
  `primarysource_collections` for this server; virtio-blk and virtio-scsi are (`virtio-1.4`).

### 4.3 Display, keyboard, mouse

| Option | What a source supports | Gap |
|---|---|---|
| Synthetic video, keyboard, mouse (what Gen2 gives) | Product description only (4.1). No protocol in the catalogue or the repository | the three VMBus protocols, class GUIDs, and Windows' dependence on them |
| GOP framebuffer for the firmware stage | `[tool: uefi:uefi-2.11§12.9]` describes the protocol and says the loader can reach a linear frame buffer | what Windows' own display driver needs once running; a bare GOP frame buffer is only the pre-OS stage |
| virtio-input for keyboard and mouse | `[tool: virtio:virtio-1.4§5.8]` (input device for "keyboards, mice and tablets") | needs a Windows driver, which is an external download (`docs/windows-guest-plan.md §6`) |
| virtio-gpu 2D scanout | `[tool: virtio:virtio-1.4§5.7.6.1]` (create a framebuffer and configure scanout), `§5.7.7` (VGA compatibility) | same: a Windows driver is needed |
| USB HID keyboard | The HID boot keyboard requirements are in the USB catalogue (`usb:device-class-definition-hid-111§F.3`) | a host-controller model (xHCI) is a larger piece of work; the xHCI specification was not searched in a catalogue that holds it |
| Serial only (headless) | Optional UART exists on Gen2 `[tool: msdocs:hyperv-generation§add-a-com-port-for-kernel-debugging]` | a headless Windows install is unconfirmed (`docs/windows-guest-plan.md` U20) |

### 4.4 Network

Netvsc over VMBus is the Gen2 adapter `[tool: msdocs:hyperv-generation§whats-the-difference-in-device-support]`; the host-side
settings class names it "Microsoft:Hyper-V:Synthetic Ethernet Port" `[tool: msdocs:msvm-syntheticethernetportsettingdata§syntax]`.
The Linux handshake and its observed completion (INIT, buffers, nine RNDIS control messages, then 52 frame packets in 45 s)
are in `docs/netvsc-from-kernel-image.md` sections 5 and 10; a frame path does not exist yet. Windows' netvsc behaviour is
unconfirmed. A network is not needed to install or boot `[repo: docs/windows-guest-plan.md §5, item 6, itself "engineering inference"]`.

## 5. (D) A staged plan with evidence needed

Order: what Linux can prove first. Any stage that starts a partition needs the owner's word in chat that session (`AGENTS.md`,
`PLAN.md` D3); the approved envelope is one partition, at most 2 vCPUs, 256 MiB, 60 s, no disk or network, so a stage
that needs a disk or a network (3, 4) needs a wider envelope from the owner.

| # | Work item | Proves what | Tested first against | Evidence needed (what would count) | Owner input |
|---|---|---|---|---|---|
| 1 | Run the existing `storvsc` absent-target responder (stage 2 in `docs/vmbus-storage-plan.md`) against the WSL2 guest; point `tests/storvsc_linux.rs` at `absent_target_factory_with_shared_stats` | that a type-11 completion and an absent-target answer satisfy a real guest's scan | Linux | The guest console shows the scan finishing with no `sd` line and no hang; counters `answered_srb` greater than 0 and `dropped_srb` 0. Closes unconfirmed item 6 of `docs/storvsc-from-kernel-image.md §10.8` | the word to run the partition |
| 2 | storvsc present LUN: READ CAPACITY, TEST UNIT READY, MODE SENSE, READ and WRITE over a backing store | a synthetic disk that Linux mounts | Linux | The guest prints a disk with the served capacity; a read returns known bytes; a write is read back from the host store. **Needs SBC and SPC response layouts that are not in the catalogue** (gap G4) | a disk size cap, a file location, a wider envelope |
| 3 | storvsc remaining paths: multi-page transfers, reset (txid -4), REMOVE_DEVICE and ENUMERATE_BUS, sub-channels | the gaps listed in `docs/storvsc-from-kernel-image.md §8` | Linux | the guest log lines for each path; none of them is a Windows fact | none beyond the above |
| 4 | netvsc frame path (RNDIS PACKET in both directions, per-packet info) with a loopback or discard backend | a NIC Linux can bring up | Linux | `ip link` shows the MAC served; an ARP request reaches the host and a reply is accepted; the packet filter SET is seen. The format of the per-packet info is not decoded (`docs/netvsc-from-kernel-image.md §9` item 6) | the network policy: the approved envelope is "no network" |
| 5 | Hypervisor interface to the full set Linux reads: reference TSC page, synthetic timers (STIMER0-3, expiry delivered on a SINT), APIC-assist MSRs | the enlightenments Linux uses on the Hyper-V interface | Linux (its Hyper-V clocksource and clock-event drivers use them: **from memory, unconfirmed**) | A Linux boot log showing a Hyper-V time source and the timer working for 60 s of guest time; then a gap list of which MSR indices were read. **The MSR indices and the TSC page layout are gap G1**: no number may be written from memory |  the word to read a source (G1), if a download |
| 6 | VMBus offer set for a Windows-shaped machine: confirm which classes Windows' `vmbus.sys` requests (it requests offers; the answer is the host's choice) | the offers Windows binds | none: cannot be proved with Linux | A Windows guest's first VMBus messages in the host log (the same lines the Linux run records, `ROADMAP.md guest.linux`) | Windows media (download, licence) and a boot path (stage 8) |
| 7 | Platform tables: I/O APIC and HPET models and ACPI entries, PM and reset registers (`docs/windows-guest-plan.md` stage 1) | the platform rows Linux reports in its boot log | Linux | `cat /proc/interrupts` shows I/O-APIC lines (Linux-side proof only); whether Windows accepts a hardware-reduced FADT is **not** testable on Linux | decision D-W1 |
| 8 | Firmware stage: choose A, B or C of `docs/windows-guest-plan.md §2.1`, with a boot device the firmware can read (4.2) | a UEFI loader reaches the boot disk | Linux through UEFI (`windows-guest-plan.md` stage 4) | The firmware banner on 0x3F8 and the kernel's own output after it; a boot variable surviving a reset | the firmware image (download) and the boot-device decision (D-W2, D-W3) |
| 9 | VMBus client in firmware, if the firmware chosen lacks one and the owner wants a VMBus boot disk | Gen2-shaped boot | Linux through UEFI | the loader finds the disk through a driver that talks to the storvsc responder of stage 1 to 3 | a licence-compatible firmware source (G7) |
| 10 | Windows PE or setup boot attempt, with a boot-debug transport | what Windows demands (CPUID leaves, timers, ACPI, display, input) | Windows only | A recorded boot failure or success with the loader's own output (U22); then the gaps of A and B close by observation | Windows media, licence, the word to run a long guest, the transport choice |

Items 1 to 5 and 7 leave the Linux platform rows closer to done even if Windows is never attempted (the rule of
`docs/windows-guest-plan.md §7`).

## 6. Gaps no available source covers

Each gap lists candidate documents as **suggestions only**. Nothing was fetched, and the owner decides on any download
(`docs/windows-guest-plan.md D-W4`).

| Id | Gap | Why it matters | Candidate source (a name, not checked today) |
|---|---|---|---|
| G1 | The Hypervisor Top Level Functional Specification: CPUID leaf layouts and bit names (0x40000003 to 0x40000006), the reference TSC page, synthetic timer, APIC-assist and frequency MSR indices, hypercall status values, "mandatory versus optional" for a guest | Part A is otherwise empty | The Microsoft TLFS PDFs (6.0b and later, published on GitHub and linked from Learn); the 2012 "Requirements for Implementing the Microsoft Hypervisor Interface". Local copies already exist outside the catalogue (`docs/sources.md` S10), so the first step is to have `primarysource` serve them (S10 says that is not yet done), not a new download |
| G2 | The VMBus ACPI object: `_HID`, `_CRS` resources, and which tables Gen2 Windows sees (FADT profile, MADT contents, HPET and others) | decides whether Windows binds `vmbus.sys` to hvworker's `Device(VMBS)` | a DSDT dump from a Windows Gen2 guest (the owner's own VM, read-only, with the owner's word); the Linux `drivers/hv/vmbus_drv.c` (GPL, facts only: S5 is "not read yet") |
| G3 | The Windows guest side of storvsc, netvsc, synthetic video, keyboard, mouse | the Linux notes do not say what Windows sends | Linux headers and driver sources for the shared protocol structures (`include/linux/hyperv.h`, `drivers/scsi/storvsc_drv.c`, `drivers/net/hyperv/*`, `drivers/hid/hid-hyperv.c`, `drivers/video/fbdev/hyperv_fb.c`; GPL, facts only, S5); the Windows side needs an observation of a real Windows guest on hvworker (stage 10) |
| G4 | SCSI SPC and SBC response layouts (INQUIRY, REPORT LUNS, READ CAPACITY, MODE SENSE, sense data) | needed to serve a present disk | the T10 SPC and SBC drafts (T10 is not a family in this catalogue); `docs/storvsc-from-kernel-image.md §10.8` item 1 says the same |
| G5 | MS-RNDIS and the NDIS OID names | field and OID names in `docs/netvsc-from-kernel-image.md` are the author's | `[MS-RNDIS]` on Microsoft Learn as an archived open specification (listed in `openspecs:MS-WINPROTLP§archive-documents`; no pages held) |
| G6 | UEFI-firmware platform contract (what an EDK2 image needs from a VMM) and any VMBus support in it | stage 8 and 9 | the EDK2 `OvmfPkg` and platform source; a Microsoft-maintained firmware project if any (not searched) |
| G7 | Licence and source of a firmware with a VMBus client | stage 9 | none identified |
| G8 | AHCI, NVMe and xHCI specifications | the "H" path of `docs/windows-guest-plan.md §3` needs an inbox-driver boot device | the AHCI 1.3.1, NVMe base and xHCI specifications from their publishers; not in the catalogue families served here |
| G9 | Windows' loader behaviour: the UEFI services it needs, GOP, the debug transport | stage 10 | the owner's observation of a real Gen2 guest, or Microsoft Learn pages on Windows boot and debugging (not searched) |
| G10 | Windows' own device-class GUIDs for the VMBus classes | `docs/vmbus-observed.md` says class GUIDs found by searching for remembered values are medium confidence at best | observation of a real Windows host's offers (read-only) |

## 7. Unconfirmed claims (collected)

| Id | Claim | Why unconfirmed |
|---|---|---|
| W1 | Windows requires any particular set of the CPUID 0x40000003 to 0x40000006 bits | TLFS not in catalogue |
| W2 | The reference TSC page, synthetic timers and APIC assist are mandatory (or optional) for Windows | same |
| W3 | MSR indices for the reference TSC page, APIC assist, frequency and reset MSRs | no index in the repository or the catalogue |
| W4 | Windows boots on a hardware-reduced FADT | ACPI 6.6 §4.1 defines the profile; no source about Windows. `docs/windows-guest-plan.md` U12 |
| W5 | The Gen2 virtual firmware exposes a hardware-reduced FADT, a given MADT, a given DSDT | not in catalogue |
| W6 | The VMBus device's ACPI `_HID` and resources as Windows expects them | not in catalogue |
| W7 | Hyper-V's UEFI firmware contains a storvsc driver | inference from the product page only |
| W8 | OVMF contains, or can be built with, a VMBus storage driver | catalogue has no VMBus hit; claim neither way |
| W9 | A Windows guest sends the same storvsc and netvsc messages as the Linux driver, in the same order | every protocol fact in the repository notes is from the Linux driver |
| W10 | The class GUIDs, message layouts and probe behaviour of synthetic video, keyboard and mouse | nothing recorded |
| W11 | Windows needs no PIC, PIT, HPET, I/O APIC or CMOS when the Hyper-V interface is present | the Gen2 page lists the PIC and PIT as "No longer required" for Hyper-V's hardware; no source about the guest's requirement |
| W12 | Linux's clocksource and clock-event drivers use the reference TSC page and STIMER0 | author's memory (stage 5) |

## 8. What was read, and how

- Repository: `AGENTS.md`, `docs/layout.md`, `docs/sources.md`, `docs/windows-guest-plan.md`, `docs/vmbus-storage-plan.md` (sections 3.2 to 3.4,
  "Observed", the stage results), `docs/storvsc-from-kernel-image.md`, `docs/netvsc-from-kernel-image.md`, `docs/vmbus-observed.md`; and, to state what
  exists, `ROADMAP.md` rows `feas.synic`, `hv.consts`, `hv.interface` and the headers of `crates/hvworker-hv/src/{lib,cpuid,msr,hypercall}.rs`.
- `primarysource`: `msdocs_info`, `msdocs_search` (several), `msdocs_outline` and `msdocs_read` of `hyperv-generation` (sections on advantages,
  Windows guests, boot, device support, UEFI firmware, COM port), `msdocs:msvm-syntheticethernetportsettingdata§syntax` (via a search hit);
  `openspecs_search` (VMBus, hypercall, synthetic interrupt controller, Hyper-V, RNDIS, SCSI INQUIRY), `openspecs_outline` of `MS-RSVD`,
  `openspecs_read` of `MS-RSVD§2.2.5`, `§2.2.4.7`, `§1.3` and `MS-HVRS§2.2.2`; `uefi_read` of `acpi-6.6§4.1`, `§5.2.9`, `§5.2.12`,
  `uefi-2.11§15.7.1`, `§12.9`; `uefi_search` for HW_REDUCED, VMBus, Hyper-V, MADT, DSDT, EXT_SCSI_PASS_THRU, GOP, BLOCK_IO (the BLOCK_IO and DSDT
  refs were not read in full); `tianocore_search` (VMBus, storvsc) and `tianocore_read` of the single-channel SCSI adapter page;
  `virtio_search` (VMBus, input, GPU), `usb_search` (HID boot keyboard), `man_search`, `msos_search`, `primarysource_collections`.
- Not read, and not fetched: any TLFS text, any Linux driver source, any firmware source, any specification outside the catalogue. Nothing was
  run.