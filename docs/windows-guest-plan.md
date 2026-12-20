# Plan: a UEFI guest, and eventually a Windows guest, on hvworker

Written 2026-12-19. A research note. Nothing here was run: no partition, no VM, no Hyper-V script, no download, no build. It
answers one question: what would it take for `hvworker` to boot a UEFI firmware image and, later, Windows? Linux stays first
(section 7 and the order of stages in section 8). Nothing in this note changes a ROADMAP row.

## 0. How to read the claims

| Tag | Meaning |
|---|---|
| `[src: ref]` | read on 2026-12-19 through the `primarysource` tools (`uefi_*`, `tianocore_*`, `msdocs_*`, `virtio_*`, `openspecs_*`); the ref is the one the tool printed |
| `[hdr: line]` | read in `C:\Program Files (x86)\Windows Kits\10\Include\10.0.26100.0\um\WinHvPlatformDefs.h`, read-only |
| `[repo]` | read in this repository (`docs/layout.md`, `ROADMAP.md`, `docs/virtio-transport-plan.md`, `docs/smp-plan.md`, `docs/vmbus-observed.md`, crate sources) |
| `[unc]` | **unconfirmed**: author's general knowledge or inference, no source read. Collected as U1.. in section 9 |

## 1. Where hvworker stands (the base the plan builds on)

`[repo]`, `docs/layout.md` of 2026-12-19 and `ROADMAP.md`:

- Boots Linux by the 64-bit boot protocol (`hvworker-boot::plan`), not through firmware. ACPI is built by us: RSDP rev 2, XSDT,
  FADT reduced-hardware, MADT with local APICs only, DSDT with `Device(VMBS)` and an optional PCI host bridge with MCFG.
- Port devices: 16550 on 0x3F8, a PIT channel 2 stub with port 0x61, a CMOS stub on 0x70/0x71 that reads zero. Everything else on the port
  bus reads all ones. No I/O APIC, no 8259, no HPET, no PM timer, no flash, no SMBIOS, no fw_cfg, no framebuffer, no keyboard
  controller.
- WHP local APIC emulation (xApic) is on, 1 to 8 vCPUs, SynIC, hypercall exits, a Hyper-V CPUID surface up to leaf 0x40000006.
- VMBus host with two IC channels (heartbeat, time sync) proven against an unmodified Linux `hv_utils`; KVP codec exists, no
  guest run. Rings, GPADL, offers, open and close exist in `hvworker-vmbus`.
- PCI: `hvworker-pci` (mechanism 1, ECAM, BARs, MSI-X) and `hvworker-virtio` models for console, net, balloon, blk, vsock, rng.
  **Attached to a guest and run: console over PCI is the first target (`dev.virtio.attach`, open); net, balloon, blk, vsock
  have models and in-memory tests only.** The ROADMAP rows `dev.block`, `dev.vsock` and `boot.linux` are `[open]`.

What no guest has yet shown (ROADMAP): a memory-access exit from a real device, MSI-X delivery through `WHvRequestInterrupt`,
PCI enumeration under Linux, a shell. A UEFI or Windows guest exercises all of those harder, which is the reason for the order in
section 8: the Linux rows come first and double as the platform rehearsal.

## 2. Firmware: what an EDK2/OVMF-style image needs from the VMM

### What was read

- ACPI on a UEFI system: the OS loader finds the RSDP by the EFI Configuration Table GUIDs, ACPI 2.0 GUID
  `8868e871-e4f1-11d3-bc22-0080c73c8881` first, then the 1.0 GUID `[src: uefi:acpi-6.6§5.2.5.2]`. The Industry Standard Configuration
  Table GUID list also gives the SMBIOS and SMBIOS3 table GUIDs `[src: uefi:uefi-2.11§4.6.1.1]`. So the firmware, not the VMM, hands
  the tables to the OS; the VMM's job is to give the firmware the table bytes.
- Runtime services the guest will call and that the firmware must back with something: `GetTime`/`SetTime` use "a battery backed real
  time clock device" `[src: uefi:uefi-2.11§8.3.1]`; `GetVariable`/`SetVariable` `[src: uefi:uefi-2.11§8.2.1, §8.2.3]`;
  `ResetSystem` `[src: uefi:uefi-2.11§8.5.1.1]`. Console through the serial I/O protocol `[src: uefi:uefi-2.11§12.8.3.5]`.
- EDK2 OVMF documents (edk2-stable202611, `tianocore_status`): OVMF is configured from the host mostly through `fw_cfg` files in the
  `opt/org.tianocore/` namespace `[src: tianocore:edk2/ovmfpkg/runtime_config§1]`; it uses the CPU's physical-address-bits CPUID to
  place a 64-bit PCI MMIO window near the top of the address space `[src: tianocore:edk2/ovmfpkg/runtime_config§1.16]`; the host
  firmware config can switch the EFI shell, IPv4/IPv6, PXE and the virtio-net driver on or off `[src: same, §1.4-1.12]`; the direct
  kernel loader (`-kernel`/`-initrd` style) is an OVMF feature that, in 202602 and newer, is off by default
  `[src: same, §1.13]`.
- Variable storage: the firmware tree documents two ways to supply it: the traditional flash (pflash) variable image, and, from QEMU
  10.0, a host-side variable-store device discovered on x64 through the `etc/hardware-info` fw_cfg file, built with a
  compile-time option (`QEMU_PV_VARS`) `[src: tianocore:edk2/ovmfpkg/qemu_pv_vars§1.2, §1.3]`. That doc says the second needs the QEMU
  device to exist; it does not describe the wire protocol, so a hvworker version of it cannot be built from what was read (U3).
- No catalogue document describes the OVMF platform's *hardware contract* (which ports, which MMIO addresses, which fw_cfg files it
  insists on). The only `OvmfPkg` pages in the tree are the six listed by `tianocore_docs` (`inteltdx`, `loongarchvirt`,
  `qemu_pv_vars`, `runtime_config`, `riscvvirt`, `virthstidxe`); none is a platform-contract page. **That contract is therefore
  not confirmed here**; section 2.2 is from memory and tagged.

### 2.1 Three ways to get a firmware (an owner decision)

| Option | What it is | What it costs us | Confirmed? |
|---|---|---|---|
| A. QEMU-shaped OVMF as published | A prebuilt `OVMF_CODE`/`OVMF_VARS` pair, expecting a QEMU-like machine | Emulate enough of the QEMU `i440fx`/`q35` platform and `fw_cfg` that it does not stop in its platform init (U1) | no |
| B. An EDK2 platform built for hvworker | Our own `.dsc`/`.fdf` using the EDK2 build tools (the DSC/FDF/INF specs are in the catalogue and were not read for this note) | The owner takes on an EDK2 build toolchain on Windows; we choose the platform contract ourselves and pass tables in a form we design | the specs exist `[src: tianocore_status trees dsc, fdf, inf, build]`; the effort is U2 |
| C. A different firmware that expects a VMM-built table set (the "cloud" style: tables from the VMM, direct-kernel boot) | A smaller firmware image | Need to find one that fits Windows; not searched | no (U4) |

Recommendation: **B or C are the realistic ones for a hand-written VMM, A is the quickest first try**; but nothing in the
catalogue lets this note rank them, so the first stage that touches firmware is a read-only spike that opens the chosen image's
documentation, not a run (stage 3).

### 2.2 What the firmware will need, by device (from memory unless a ref is shown)

| Need | Why | State in hvworker | Tag |
|---|---|---|---|
| Reset vector at 0xFFFFF0 in the top 16 bytes of the 4 GiB space, code mapped read-only just below 4 GiB | x86 reset state | WHP resets a VP to the architectural state; mapping the image and starting in real mode is new (`Vm` starts 64-bit direct) | U5 |
| Variable store: a writable region (flash-shaped, or the paravirtual store) persisted to a host file | `SetVariable` of boot options | none | `[src]` for the API, U3 for the contract |
| Flash command emulation, if the image uses a flash variable driver | a flash-looking variable region needs command-set writes, not plain RAM | none | U6 |
| fw_cfg (ports 0x510/0x511 or the MMIO variant, "etc/..." files: e820 map, ACPI table loader, SMBIOS, boot order) | how QEMU-shaped firmware learns RAM size, tables and CPUs | none | U1 |
| 16550 console (OVMF prints on the first serial port) | the only output we can read | exists (0x3F8) | U7 |
| RTC/CMOS: time, and the RAM-size bytes older platforms read | `GetTime`; memory sizing | CMOS stub reads zero, ignores writes | `[src]` GetTime, U8 |
| PCI host bridge, ECAM/MCFG, 32-bit and 64-bit MMIO windows | device discovery, option ROMs not needed | built and proved only against unit tests; ECAM base and `_CRS` windows exist in `hvworker-boot` | `[repo]` |
| Legacy PIC/PIT/I/O APIC/HPET (see section 4) | firmware timer and interrupt protocol | PIT stub only | U9 |
| Reset and power: a way for `ResetSystem` to reach the VMM (ACPI reset register in the FADT, port 0xCF9, or a keyboard-controller pulse) | warm reset and shutdown | FADT is reduced-hardware, no reset register | U10 |
| SMBIOS entry point and structures | Windows setup reads system identity; OVMF builds its own if told | none | `[src]` GUIDs, U11 |
| ACPI tables: either the VMM builds them (as today) and passes them in, or the firmware's own generator builds them | Windows requires an ACPI machine | our builder exists; the FADT is reduced-hardware, which a Windows boot may or may not accept (U12) | `[repo]` |

## 3. The Hyper-V enlightened path versus the emulated-hardware path

Microsoft's own generation-2 VM is the existence proof of the enlightened path: it uses UEFI firmware, a synthetic SCSI controller
in place of IDE, a synthetic network adapter, software-based keyboard, mouse and video, and **no PCI bus, no PIC, no PIT and no
super I/O device** `[src: msdocs:hyperv-generation§whats-the-difference-in-device-support]`. That page is a product description, not
a guest-visible contract: it does not say what a Windows guest does if those devices are absent and a non-Hyper-V platform is
presented instead, and it does not name a VMBus offer, GUID or ring layout.

| Path | Devices the guest sees | hvworker today | Missing | Needs the owner |
|---|---|---|---|---|
| E (enlightened, Hyper-V gen-2 shaped) | UEFI, VMBus storvsc, netvsc, synthetic video and input, IC services | VMBus host, rings, GPADL, SynIC, hypercall exits, IC heartbeat and time sync, Hv CPUID to 0x40000006 | offers and **VSP protocols** for storage, network, video, input; CPUID leaves for synthetic timers and reference TSC page; firmware that boots such a machine | decisions; no download for the devices themselves |
| V (virtio) | PCI bus with virtio-blk/net/console; ACPI; UEFI | virtio-pci models for blk/net/console/balloon/vsock, unit-tested | attach to a guest (ROADMAP `dev.virtio.attach` is `[open]`); **Windows needs signed drivers for virtio** | owner: the virtio-win driver ISO is an external download |
| H (hybrid, probably the real answer) | Boot and installer on a device Windows ships a driver for, then virtio or VMBus for speed | none | a model of AHCI SATA or NVMe (new crate work) so Windows Setup sees a disk with an inbox driver | owner: choice of boot device |

**Published protocol documents.** `openspecs_search` for the VMBus synthetic storage, network and video protocols returned no
VMBus document (a search for `VMBus` alone returned nothing); the only storage hit was `MS-VSOD` (the shared virtual disk protocols
over SMB, which is not storvsc); `MS-RNDIS` is mentioned in the catalogue's roadmap page but returned no pages when searched by
document. `openspecs_docs` lists specifications with `0/N pages` stored for most of them, so "not in this catalogue" is not
"not published". **I could not confirm any Microsoft-published specification of the storvsc, netvsc, synthvid or synthetic-keyboard
VSP protocols, and I did not guess one.** The repository's own source for the generic VMBus layer is observation of Microsoft
binaries plus a live Linux guest (`docs/vmbus-observed.md`, `ROADMAP.md` `ic.guestcheck`), and the VSP protocols would be learnt the
same way (the guest-side Linux `hv_storvsc` and `hv_netvsc` drivers are the open implementations, GPL, read for protocol facts only;
this note did not read them, U13). Because the Linux guest that boots today ships those drivers built in
(`docs/linux-guest-plan.md`, step 1: `HYPERV_STORAGE`, `HYPERV_NET` are `=y`), a storage VSP can be proved against Linux first,
which is the Linux-first way to buy the Windows path (stage 7).

## 4. The interrupt, timer and CPU model Windows expects

All `[hdr]` unless tagged. The partition already uses xApic (`Vm` sets `LocalApicEmulationMode` = 1).

| Item | What WHP gives | What is ours | Open |
|---|---|---|---|
| Local APIC | `WHvPartitionPropertyCodeLocalApicEmulationMode` 0x1005 with modes None, XApic, X2Apic `[hdr: 2228, 2705-2709]`; the APIC register file is readable and writable as VP registers (ID, version, TPR, ISR/TMR/IRR, ICR, LVT timer, init/current count, divide, self-IPI) `[hdr: 231-274]` | nothing; INIT/SIPI already handled by the hypervisor (`sys.smp`) | whether x2APIC is what Windows wants when there are more than 8 or 255 CPUs, and whether guests prefer it when offered (U14) |
| LAPIC timer | the LVT timer, initial and current count and divide registers are in the emulated APIC `[hdr: 265-273]` | none | its accuracy against the TSC without a frequency MSR (the Linux guest needed `tsc_early_khz` and `lpj`: ROADMAP `guest.linux`); Windows calibrates differently (U15) |
| TSC deadline | register `WHvX64RegisterTscDeadline` exists `[hdr: 201]` | none | whether CPUID advertises the TSC-deadline timer on this host and whether WHP implements it for a guest that selects it (U16) |
| I/O APIC | **not provided**: no mention in the header (grep for `IoApic`/`IOAPIC` over `WinHvPlatformDefs.h` found only the APIC-write traps and the register set above) | the whole device: redirection table, level and edge, EOI routing, MADT entry | `WHvRunVpExitReasonX64ApicEoi` for level-triggered interrupts exists `[hdr: 2817, 3264-3273]` (per `docs/virtio-transport-plan.md`); whether it arrives by default is U5 there |
| PIC (8259) | **no ExtINT type** in `WHV_INTERRUPT_TYPE`; an ExtINT is a pending-event register write `[hdr: 996, 1021-1033, 3442-3450]` per `docs/virtio-transport-plan.md` | the PIC if any firmware or guest insists | OVMF-style firmware is believed to need either PIC or APIC timer ticks (U9) |
| PIT | none | channel 2 stub today; a real tick means a timer thread plus an interrupt | whether Windows needs it when an enlightened timer or LAPIC timer exists (U17) |
| HPET | none (no `HPET` in the header) | an MMIO device at the conventional address, an ACPI `HPET` table, level or edge routing through the I/O APIC or FSB delivery | whether Windows demands it on a non-Hyper-V platform (U18) |
| MSI/MSI-X | `WHvRequestInterrupt`, 16 bytes `[hdr: 3464-3475]` | MSI address and data decoding, already bound in `hvworker-sys` | the MSI layout is from memory (`ROADMAP sys.interrupt`), and no guest has used it |
| CPUID/MSR surface | a CPUID result list and an exit list `[hdr: 2226-2227, 2240]`, an MSR exit bitmap (unhandled MSRs, TSC write/read, APIC base write, MISC_ENABLE read, microcode patch level read) `[hdr: 2327-2339]`, extended exits (CPUID, MSR, INIT/SIPI trap, APIC write traps) `[hdr: 1488-1509]` | the Hyper-V leaves through 0x40000006 (`hvworker-hv::minimal_leaf`); topology overrides added in 683cc20 | a Windows guest reads leaves 0x40000003 to 0x40000006 (features, recommendations, limits) and several more MSRs than Linux did; **the full list is unconfirmed and comes from the TLFS, which the catalogue does not hold** (S4, S10) |
| Synthetic timers (STIMER0-3), reference TSC page, TIME_REF_COUNT | the privilege bits are settable (`feas.synic`: mask 0x7c adds SynIC, timers, interrupt control); constants exist in `hvworker-hv` | the STIMER MSR model: count expiry, deliver a SynIC message on a SINT | **timers are untested on a guest**; ROADMAP `hv.interface` lists them as open |

So: with xApic or x2Apic emulation the hypervisor owns the local APIC and its timer; **every other interrupt and timer source is
ours**, as is the I/O APIC. Windows on a "legacy" machine description (firmware ACPI with an I/O APIC) will want those; Windows on the
enlightened description (no PIC/PIT, MSI, synthetic timers) will want the Hyper-V MSR and CPUID model instead. The two are not
exclusive, and which to build first is an owner decision (section 10, D-W2).

## 5. Minimum device set for a Windows installer and boot

Nothing in the catalogue states the minimum; this is what has to exist for *any* path, and it is mostly an engineering inference
(U19):

1. Firmware that finds a boot device and hands over an RSDP, SMBIOS and a memory map, with a variable store that holds `BootOrder`.
2. A boot device with an inbox Windows driver, or a driver the installer can load: virtio-blk or virtio-scsi plus the virtio-win
   driver disk (external, owner), AHCI or NVMe (new models, in-box drivers), or storvsc (VSP, section 3).
3. An install medium visible as a second block device or an optical drive: a read-only, file-backed device (`dev.block`).
4. Some display and input. A headless install via an answer file and the serial console is possible in principle (U20); a framebuffer
   device (a linear framebuffer handed to the firmware's graphics output) plus a pointing/keyboard device is the interactive route.
5. A timer source Windows will accept (section 4) and a clock that survives (CMOS/RTC).
6. A network adapter is *not* needed to install, but is to be useful: virtio-net with a signed driver, or netvsc.

## 6. Artifacts that have to come from outside (owner-decision downloads; do not fetch)

All sizes are **expected, not measured**, and every source is a name, not a link checked today.

| Artifact | Source (to be chosen by the owner) | Expected size | Why |
|---|---|---|---|
| Firmware image(s): `OVMF_CODE`-style code and `VARS`-style template | a distribution package of EDK2, or the EDK2 project's own release, or a self-built image (owner takes the toolchain) | a few MiB for code, hundreds of KiB for vars (U21) | stage 3 and later |
| A UEFI-bootable Linux image or ISO, small | a distribution's minimal ISO | a few hundred MiB (U21) | stage 5 rehearsal: UEFI boot of a guest we already trust |
| Windows install media (ISO) | Microsoft's evaluation or retail channel, under the owner's licence | multiple GiB (U21) | stage 8; **licence and activation are the owner's** |
| virtio drivers for Windows (the `virtio-win` driver ISO, from the Fedora/Red Hat project) | the project's download page | several hundred MiB (U21) | if the virtio path is chosen |
| A host disk image to install into | created by us (a sparse file) | the owner picks the cap | writes only inside the run's temp directory |

The WSL2 kernel at `C:\Program Files\WSL\tools\kernel` stays the only guest artifact that needs no download (`docs/linux-guest-plan.md`).

## 7. Linux-first rule

Every stage below that adds a platform device (I/O APIC, HPET, CMOS, flash, fw_cfg, a block device, a VMBus storage VSP) is proved
first against the Linux guest that already boots, because that guest ships the drivers built in (`docs/virtio-transport-plan.md`
section 1; `docs/linux-guest-plan.md`), prints what it found, and costs no download. A stage may start only when the Linux rows it
leans on are `[ok]` in `ROADMAP.md`; as of 2026-12-19 that means `dev.virtio.attach`, `dev.block` and `boot.linux` first.

## 8. Staged roadmap

Each stage has an observable proof, the claims that have not been confirmed, and what needs the owner. Any stage that starts a
partition needs the owner's word in chat that session (AGENTS.md; PLAN.md D3).

| # | Stage | Observable proof | Unconfirmed claims | Owner |
|---|---|---|---|---|
| 0 | **Linux gates, unchanged**: `dev.virtio.attach` (console over PCI with MSI-X), `dev.block`, `boot.linux` to a shell, `vm.eventloop` | a guest log line `virtio_pci 0000:00:..: ...` is not predicted here; the proof is the ignored test in ROADMAP that asserts bytes in both directions, and a shell prompt on the console | MSI-X without an I/O APIC (virtio-transport-plan U10) | the owner's word to run partition tests |
| 1 | **Platform completeness, still Linux**: an I/O APIC model and MADT entry; an HPET model and ACPI `HPET` table; a real RTC/CMOS (time, RAM-size bytes, update-in-progress); a PM timer or reset register; the 8259 as a stub or a real device; ECAM proved | the Linux log shows an IOAPIC, an HPET clocksource and an RTC read; `cat /proc/interrupts` on a shell shows IO-APIC lines; the reset and poweroff paths end the run cleanly | which Linux messages appear (U9, U17, U18); WHP delivery of level EOI (virtio-transport-plan U5) | decision D-W1 (which timer to build first) |
| 2 | **Firmware loader and flash model**: map a firmware image read-only at the top of 4 GiB, a variable region as a host file with the write protocol the image uses, reset-vector start in real mode, serial console | the firmware's first banner line on 0x3F8 (its exact text is not confirmed, so the test asserts "some bytes appear before the 60 s limit", then the owner reads them) | reset state and entry (U5); flash write protocol (U6); variable region size and layout (U3, U21) | the firmware image: a download, choice in D-W3 |
| 3 | **Table handoff**: pick the mechanism the chosen firmware uses (a minimal `fw_cfg`-style file store, or a different one) and feed it the tables `hvworker-boot` already builds, plus an SMBIOS table | in the firmware's own shell or setup (if enabled): the tables are listed; Linux booted from firmware prints the ACPI and SMBIOS banners it prints today | the contract (U1, U2, U4, U11); whether `HW_REDUCED_ACPI` is acceptable (U12) | choose A, B or C of section 2.1 (D-W3) |
| 4 | **Linux through UEFI**: boot a kernel image or EFI stub from a virtio-blk ESP (`dev.block`) and keep a boot variable across a reset | the console shows the firmware menu or loader messages and then the kernel's own; after a `reset` run, the boot entry is still there (read through a shell in the guest, not by trusting the file) | the kernel's EFI banner text; whether the WSL2 kernel (`CONFIG_EFI=y`) boots through firmware (linux-guest-plan step 1) | a small UEFI Linux image (download) |
| 5 | **Rehearsal of the storage VSP, on Linux**: offer a synthetic SCSI channel and serve one disk to `hv_storvsc` | the Linux log shows a SCSI disk appearing through storvsc, with the capacity we served, and a read through the ring returns known bytes | the whole protocol (U13): it comes from the Linux driver's behaviour and a binary reading, not a Microsoft spec | none to run; owner decides the protocol-reading route (D-W2) |
| 6 | **Windows PE or installer, emulated devices**: boot installation media from firmware on a device Windows has an inbox driver for (AHCI or NVMe model) or on virtio-blk with the driver ISO | the firmware menu offers the medium; the loader begins; a debug or serial line from the loader appears (U22: a boot debug transport is needed to see failures at all); Setup sees the disk | everything Windows-specific: CPUID/MSR demands, which timer, ACPI acceptance, display (U12, U14-U20, U22) | Windows media and virtio-win ISO (downloads, licence), an AHCI/NVMe/virtio decision |
| 7 | **Hyper-V enlightened path for Windows**: Hv CPUID leaves to the full set Windows reads, STIMER, reference TSC page, SynIC SINTs on all vCPUs, VMBus offers for synthetic storage and network, with the IC services answering from Windows' own integration-service drivers | a VMBus negotiation line from our `Host` when Windows connects (the same lines `ROADMAP guest.linux` records for Linux), then an offer-open for storage; heartbeat and time sync exchange as the Linux run does | whether Windows binds with the offers we make (U13, U23); the IC GUIDs already seen are Linux-observed only (`ic.guestcheck`: "Not checked: any Windows guest") | decision D-W2; permission to read Microsoft binaries further, if wanted |
| 8 | **Windows to a login or a service state**: complete an install into a file-backed disk image, boot it twice, reach the point where a guest agent over vsock or an IC channel reports | an IC heartbeat or a vsock hello from the installed Windows; the second boot finds its boot variable | all of it; graphics, driver signing and activation are open | licence and activation are the owner's; the owner's word to run a long installer |

Stages 0 and 1 are worth doing even if 2-8 never happen: they finish the Linux platform rows. Stage 5 is also Linux-only and has
value on its own (a synthetic disk for the Linux guest).

## 9. Unconfirmed claims (collected)

| Id | Claim | Why it is unconfirmed |
|---|---|---|
| U1 | OVMF in its published form expects QEMU's platform (fw_cfg, an i440fx/q35 chipset, a flash pair) and stops early without it | The catalogue's OVMF pages are runtime config and platform variants; none states the hardware contract |
| U2 | Building an EDK2 platform for a new VMM is feasible without a QEMU model | The DSC/FDF/INF/build specs exist in the catalogue and were not read for this note |
| U3 | The variable store contract (size, layout, write protocol), and that the paravirtual store would need a hvworker-side device | `qemu_pv_vars` says only that QEMU provides a device found through a fw_cfg file |
| U4 | A smaller firmware that takes VMM-built tables exists and fits Windows | Not searched |
| U5 | WHP resets a VP to the architectural reset state and the reset vector can be mapped by us | Not read; `Vm` only starts 64-bit direct |
| U6 | The image's flash driver speaks a flash command set | From memory |
| U7 | OVMF prints on the first 16550 and uses nothing else for console with no video | From memory |
| U8 | The platform's RAM-size bytes are read from CMOS, not from fw_cfg | From memory |
| U9 | Which of PIC, PIT, APIC timer, HPET the firmware needs | From memory |
| U10 | The reset and power methods a firmware or Windows uses (ACPI reset register, 0xCF9, keyboard controller) | From memory; the FADT fields were not re-read |
| U11 | The SMBIOS structures Windows setup needs | From memory |
| U12 | Windows boots on a reduced-hardware FADT | Not read; Windows is untested |
| U13 | The storvsc and netvsc protocols are learnable from Linux's open drivers and our own observation | The Linux `drivers/hv` source is not in the sources read (`docs/sources.md` S5 "not read yet"); no Microsoft document found |
| U14 | x2APIC is preferred by Windows when offered; WHP's x2APIC mode gives MSR-based access to every APIC register | Header shows the mode; guest behaviour not read |
| U15 | Windows calibrates its TSC and timers differently from Linux | From memory |
| U16 | The TSC-deadline timer is advertised and implemented by WHP's emulation | Register exists in the header; CPUID bit not read |
| U17 | Windows needs a PIT when an enlightened timer exists | From memory |
| U18 | Windows requires an HPET on a non-Hyper-V platform | From memory |
| U19 | The minimum device set in section 5 | Engineering inference |
| U20 | A headless install via serial or an answer file is practical | From memory |
| U21 | Every size in section 6 | From memory; nothing fetched or measured |
| U22 | How to read a Windows loader's boot failures on this VMM (a debug transport) | From memory |
| U23 | The Windows integration-service drivers bind to the channels hvworker offers with no extra offers | `ic.guestcheck` records only Linux |

## 10. Owner decisions this plan raises (none are taken)

| Id | Question | Default if unanswered |
|---|---|---|
| D-W1 | Which legacy timer and interrupt devices to build first for a firmware: I/O APIC and HPET, or enlightened synthetic timers only | I/O APIC then HPET, because Linux can prove both |
| D-W2 | Windows device path: virtio with a driver ISO, AHCI or NVMe emulation, or the VMBus storage and network VSPs (and whether further Microsoft binaries may be read for them) | Hybrid: emulated boot device first, virtio next, VSP last |
| D-W3 | Firmware route A, B or C of section 2.1, and who supplies the image | none; stage 2 does not begin |
| D-W4 | Whether to download firmware, a UEFI Linux image, the virtio-win drivers and Windows media (section 6), from where, and when | none; nothing is downloaded |
| D-W5 | Whether this work is in scope at all while the Linux rows are `[open]` | Linux first |

## 11. What was read, and how

- `primarysource` `uefi_search`/`uefi_read`: `uefi:acpi-6.6§5.2.5.2`, `uefi:uefi-2.11§4.6.1.1`, `§8.3.1`; hits (not read in full):
  `§8.2.1`, `§8.2.3`, `§8.5.1.1`, `§12.8.3.5`, `acpi-6.6§5.2.12` (MADT), `§5.2.6`. A search for MCFG returned no hit (MCFG is not in the
  ACPI spec text; the PCI Firmware Specification is not in the catalogue, as `docs/virtio-transport-plan.md` already says).
- `primarysource` `tianocore_status`, `tianocore_docs` (prefix `edk2/ovmf`), `tianocore_search` (several), `tianocore_read` of
  `edk2/ovmfpkg/runtime_config` and `edk2/ovmfpkg/qemu_pv_vars`. The six OvmfPkg documents are listed in section 2; no platform contract.
- `primarysource` `msdocs_read` of `msdocs:hyperv-generation§whats-the-difference-in-device-support` (ms.date 2025-06-18).
- `primarysource` `openspecs_search` (`VMBus`, storage, network, RNDIS) and `openspecs_docs` (first 300 entries only): no VMBus storage or
  network protocol document found. `virtio_search` for the device ID table returned no usable hit; the device IDs come from
  `docs/virtio-transport-plan.md`.
- `WinHvPlatformDefs.h` of SDK 10.0.26100.0, selected lines only; no function page of Microsoft Learn was read.
- This repository: `AGENTS.md`, `PLAN.md`, `ROADMAP.md`, `docs/layout.md`, `docs/plan.md`, `docs/sources.md`, `docs/linux-guest-plan.md`,
  `docs/vmbus-observed.md`, the section headings of `docs/smp-plan.md` and `docs/virtio-transport-plan.md` (sections 0-2 read), the crate
  library headers, and the source file lists.
- Not read: the TLFS, the PCI Firmware Specification, Intel SDM/AMD APM, the Linux `drivers/hv` sources, any EDK2 platform source, the
  Windows loader behaviour. Everything that depends on them is in section 9.

## Status note, 2026-12-20 (38ccf54)

Documents and models only; no Windows guest has run and nothing here was observed on one. Since f116157 the Ghidra project has Microsoft symbol names for 27 programs of the guest and host stacks (PDB files fetched with the owner's authorisation, `docs/ghidra-symbols-2026-12-20.md`), and four readings came out of it: the netvsc receive validators (`docs/netvsc-validator-ghidra-2026-12-20.md`, **from decompile**: question P5 is answered, and the Windows netvsc profile now pads every injected frame by at least 0x24 and caps a frame at 1648), the host side of the integration components (`docs/ic-host-side-ghidra-2026-12-20.md`: eight differences from our engine and codecs, **not implemented at 38ccf54, in progress by another agent**), the hypercall codes the Windows kernel and the VMBus stack issue (`docs/windows-hypercalls-ghidra-2026-12-20.md`; a table change landed as c933130 while this note was written and is not reviewed here) and the `vmbkmcl.sys` name mapping (`docs/vmbkmcl-pdb-names-2026-12-20.md`). `ROADMAP.md` rows `win.netvsc.p5`, `win.ic.hostside`, `win.hypercalls`, `tools.ghidra.symbols`. The open owner questions (`W11` to `W15`, `B-Q1` to `B-Q11`) are unchanged and unanswered. **Since 38ccf54 (2026-12-20):** the host-shaped integration-component behaviour of `docs/ic-host-side-ghidra-2026-12-20.md` section 6 items 1 to 6 is implemented offline (85db499), opt-in behind `HostPolicy` except the codec changes and the host offer lists, which are on in the Windows profile; the immediate negotiation with a 60 s retry, heartbeat states 4 and 5, VSS and the guest interface are not done, and the 28-byte time-sample fields are inferred. The Windows hypercall table has 15 expected codes (c933130), `0x5c` and `0x5d` are served by VMBus, and the tolerated-status table is data only. Still no Windows guest has run. `ROADMAP.md` rows `win.ic.hostside` and `win.hypercalls`.
