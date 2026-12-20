# Design: what a Windows guest needs from hvworker to boot to a desktop

Written 2026-12-19. A design note, **documents only**: nothing was run, no partition or VM was started, no Hyper-V command was run, nothing was downloaded, no disk or partition was created, nothing was built. It adds this one file and changes no code, no ROADMAP row and no other document. It turns the owner questions W11 to W14 of `docs/windows-guest-services-plan.md` section 7 into an engineering design: which pieces the VMM must provide, in what order, and which of them can be proved without a partition. It leans on `docs/windows-guest-plan.md` (UEFI and Windows stages; its section 2 is the firmware survey), `docs/windows-vmbus-needs.md` (what is and is not sourced for Windows), `docs/vmbus-storage-plan.md` (storvsc), `docs/graphics-plan.md` (framebuffer), `docs/architecture-review-2026-12-19.md` (machine profiles) and `docs/hurd-plan.md` (the style, and the legacy-device rungs it already ladders). It does not repeat them.

**The answer in one paragraph.** Booting Windows to a desktop is a UEFI boot of a signed-by-Microsoft PE/COFF loader from a GPT disk, and the VMM's job is to be a machine on which an EDK II-style firmware image runs and then hands an ACPI, memory-map and framebuffer description to that loader. Six things are missing and none of them is the VMBus work the other plans cover: (1) a firmware image and a way to start a vCPU at the reset vector with that image mapped read-only below 4 GiB; (2) a persistent variable store the firmware can write; (3) a disk the firmware **and** Windows Setup both have a driver for, which is an owner decision between an AHCI or NVMe model (in-box Windows drivers, specifications not in the catalogue), virtio-blk (model exists, Windows needs an external signed driver) and storvsc (model exists as a handshake responder, the firmware needs a VMBus client nobody has identified); (4) install media presented as a device; (5) a display the firmware's Graphics Output Protocol can describe and Windows can keep using; (6) a keyboard. The recommended first path is UEFI, not BIOS, with an emulated boot disk and the synthetic devices taken up after the OS runs. Everything Windows-specific is **unconfirmed**: no source in the catalogue describes what a Windows loader or kernel demands of a non-Hyper-V platform, and every such statement below is tagged. Licensing and activation are the owner's (section 8). The run envelope is the owner's too: a Windows boot is far outside the approved one (256 MiB, 2 vCPUs, 60 s, no disk).

## 0. How to read the claims

| Tag | Meaning |
|---|---|
| `[src: ref]` | read on 2026-12-19 through the `primarysource` tools (`uefi_*`, `tianocore_*`, `msdocs_*`, `virtio_*`, `usb_*`, `ecma_*`); the ref is the one the tool printed |
| `[src-title: ref]` | the section exists and the search printed its title; **the body was not read** for this note |
| `[repo: path]` | read in this repository on 2026-12-19 (working tree; other agents' uncommitted edits were present) |
| `[prior: doc]` | a statement an earlier note in `docs/` makes, with its own tag; not re-read here |
| **unconfirmed (from memory)** | the author's general knowledge or inference, no source read. Collected as B1.. in section 11 |
| **no source in catalogue** | searched, and the catalogue served no document; the gap is named |

Catalogue coverage relevant to this note, checked 2026-12-19 (`primarysource_collections` and the searches below): `uefi` (UEFI 2.11, ACPI 6.6, PI 1.10 and 1.9), `tianocore` (EDK II documentation at edk2-stable202611, minimum-platform 0.7, driver-guide, build, DSC/FDF/INF), `msdocs`, `virtio` (1.4 and the PCI ID registry), `usb` (HID class definition), `ecma` (119 ISO 9660, 167 volume structure, 107 FAT-era file systems). **Not served**: an AHCI specification, an NVMe specification, an ATA/ATAPI specification, an i8042 or PS/2 description, a VGA or VBE description, the PCI Firmware Specification (MCFG), the IA-PC HPET specification, the SMBIOS specification, the Hypervisor Top Level Functional Specification, the El Torito specification (UEFI §13.3.2.1 describes how firmware treats it but does not define it), the FAT specification, an xHCI specification, and any Windows boot-loader or Setup document. The statement "not served" is about this catalogue; it is not "not published".

## 1. Boot path: UEFI firmware or BIOS

### 1.1 What UEFI promises the loader, from the specification

These are the facts the VMM has to make true; the firmware image supplies the rest.

| Fact | Source |
|---|---|
| A UEFI image is a PE32+ file with a modified header signature; subsystem 10 is an application, 11 a boot-service driver, 12 a runtime driver; the x64 machine type is `0x8664`; the platform must implement the image type native to the platform; `LoadImage` loads all sections, applies fix-ups and enters at `AddressOfEntryPoint` | `[src: uefi:uefi-2.11§2.1.1]` |
| An OS loader is an application: its code goes to `EfiLoaderCode`, its data to `EfiLoaderData` | `[src: uefi:uefi-2.11§2.1.1]` (Table 2.1) |
| On x64 during boot services: uniprocessor, long mode, paging on with every region of the UEFI memory map identity-mapped, flat selectors, interrupts enabled but serviced only by the boot-services timer, direction flag clear, 128 KiB or more of stack | `[src: uefi:uefi-2.11§2.3.4]` |
| For runtime services the OS must preserve runtime code and data, and ACPI tables loaded at boot sit in `EfiACPIReclaimMemory` (recommended) or `EfiACPIMemoryNVS`; the FACS must be in `EfiACPIMemoryNVS`; those descriptors are 4 KiB aligned and sized | `[src: uefi:uefi-2.11§2.3.4]` |
| The loader finds the RSDP in the EFI Configuration Table, ACPI 2.0 GUID `8868e871-e4f1-11d3-bc22-0080c73c8881` first and then the 1.0 GUID `eb9d2d30-2d88-11d3-9a16-0090273fc14d`, and must read it before `ExitBootServices` | `[src: uefi:acpi-6.6§5.2.5.2]` |
| `ExitBootServices(ImageHandle, MapKey)` ends boot services; the loader passes the `MapKey` of the **latest** `GetMemoryMap`; a stale key returns `EFI_INVALID_PARAMETER` and the loader repeats both calls; afterwards the loader owns all memory marked boot-services code and data | `[src: uefi:uefi-2.11§7.4.6]`, `[src-title: uefi:uefi-2.11§7.2.3]` |
| `GetTime` reports local time kept by "a battery backed real time clock device" | `[src: uefi:uefi-2.11§8.3.1]` |
| `SetVariable` creates, changes or deletes a variable by name and vendor GUID with an attribute mask; a zero `DataSize` deletes | `[src: uefi:uefi-2.11§8.2.3]`, `[src-title: uefi:uefi-2.11§8.2.1]` |
| The firmware boot manager runs `Boot####` entries in `BootOrder`; if `BootOrder` is missing or names nothing runnable the firmware must apply a default boot | `[src-title: uefi:uefi-2.11§3.1.1, §3.1.5]`, `[src: uefi:uefi-2.11§3.4.3]` |
| With no file path in an entry the firmware appends `\EFI\BOOT\BOOT{machine}.EFI`; for x64 the name is `BOOTx64.EFI` (machine `0x8664`) | `[src: uefi:uefi-2.11§3.5.1.1]` (Table 3.2) |
| The firmware must support FAT32, FAT16 and FAT12 on the EFI system partition and loads files without executing media code | `[src: uefi:uefi-2.11§13.3.1.1]` |
| The disk is GPT: protective MBR at LBA 0, primary header at LBA 1, backup header at the last LBA, a partition entry array of at least 16 384 bytes, first usable LBA at least 34 for 512-byte blocks and at least 6 for 4096-byte blocks | `[src: uefi:uefi-2.11§5.3.1]`, `[src-title: uefi:uefi-2.11§5.3.2, §5.3.3]` |
| A CD-ROM or DVD-ROM boots through ISO 9660 and "El Torito" no-emulation mode, with Platform ID `0xEF` marking an EFI system partition image; a UDF 2.0 bridge DVD boots if it holds exactly one conforming ISO 9660 file system | `[src: uefi:uefi-2.11§13.3.2.1]`, `[src-title: uefi:uefi-2.11§13.3.4.4]` |
| The loader can draw through the Graphics Output Protocol; a mode reports resolution, a pixel format (`PixelRedGreenBlueReserved8BitPerColor`, `PixelBlueGreenRedReserved8BitPerColor`, `PixelBitMask`, `PixelBltOnly`) and `PixelsPerScanLine`; "the linear address of the hardware frame buffer is also exposed" | `[src: uefi:uefi-2.11§12.9.2]` |
| Keyboard input to the loader is `EFI_SIMPLE_TEXT_INPUT_PROTOCOL.ReadKeyStroke` | `[src-title: uefi:uefi-2.11§12.3.1, §12.3.3]` |

### 1.2 What the firmware needs from the machine (the DXE contract)

The Platform Initialization specification lists the **architectural protocols** a platform must produce for the DXE core: CPU, Metronome (short calibrated stalls), Timer (the heartbeat interrupt), BDS, Watchdog, Runtime, Variable, Variable Write (non-volatile variables), Monotonic Counter, Reset and Real Time Clock `[src: uefi:pi-1.10-vol2§2.6]`. Each of these is a requirement on hardware the VMM supplies:

| Architectural protocol | What the guest hardware must provide | EDK II reference module (name only) | State in hvworker |
|---|---|---|---|
| Timer | a periodic interrupt source: the local APIC timer, or an HPET (the minimum platform notes `HpetTimerDxe.efi` as one instance and that "an alternative timer module may be used") `[src: tianocore:minimum-platform/5_stage_3_boot_to_uefi_shell/53_modules§1.1]` | `HpetTimerDxe.efi` | HPET and I/O APIC models attached, opt-in `VmConfig::chipset`, no CLI flag, **no interrupt of either has been delivered into a running guest** `[repo: ROADMAP.md dev.chipset.attach, chipset.ioapic-delivery]` |
| Real Time Clock | a clock readable at `GetTime`; the minimum platform lists `PcatRealTimeClockRuntimeDxe.efi` (the CMOS RTC, ports 0x70/0x71) `[src: same, §1.1]` | `PcatRealTimeClockRuntimeDxe.efi` | MC146818-style RTC and CMOS model exist in `hvworker-chipset::rtc`, attached with the chipset; the default port bus still has the zero-reading CMOS stub `[repo: crates/hvworker-chipset/src/lib.rs, docs/windows-guest-plan.md §1]` |
| Variable, Variable Write | storage that survives a reset (section 1.5) | `VariableRuntimeDxe.efi` | none |
| Reset | a way for `ResetSystem` to reach the VMM: the FADT `RESET_REG` and `RESET_VALUE` (flag `RESET_REG_SUP` bit 10) `[src: uefi:acpi-6.6§5.2.9]`; other mechanisms are unconfirmed (from memory) | `ResetSystemRuntimeDxe`-style | FADT is reduced hardware with a sleep-control register for soft off, no reset register `[repo: docs/windows-vmbus-needs.md §3]` |
| Metronome | a calibrated stall source (a timer or the TSC) | `Metronome.efi` | none |
| CPU | cache, interrupt and timer queries on the vCPU | `CpuDxe.efi` | WHP gives the architectural CPU |
| Watchdog, Monotonic Counter, Runtime | firmware-internal; no device | `WatchdogTimer.efi`, `MonotonicCounterRuntimeDxe.efi`, `RuntimeDxe.efi` | none needed |

The minimum-platform list also shows what a console needs: `PciBusDxe.efi`, `TerminalDxe.efi` and `ConSplitterDxe.efi` are required, `GraphicsOutputDxe.efi` and `GraphicsConsoleDxe.efi` are optional `[src: tianocore:minimum-platform/5_stage_3_boot_to_uefi_shell/53_modules§1.1]`, and the serial console in the debug stage is a 16550 whose base and baud come from PCDs (`PcdSerialBaudRate`, `PcdSerialUseMmio`) `[src: tianocore:minimum-platform/3_stage_1_minimum_debug/36_data_flows§1.2]`; the SEC phase is the reset vector and `SerialPortLib` `[src: tianocore:minimum-platform/3_stage_1_minimum_debug/33_modules§1.1]`. The Stage IV list, whose objective is "a minimal boot path that successfully boots a commercial operating system such as Linux or Windows", names minimum ACPI tables, additional input, output and storage support, UEFI variable support and kernel debug support `[src: tianocore:minimum-platform/6_stage_4_boot_to_os/readme§1]`. That list is for a physical Intel board (it also lists SMM and ACPI enable); the VMM-relevant lesson is only the shape: serial, PCI, timer, RTC, variables, ACPI, storage, input.

**Gap, repeated from `docs/windows-guest-plan.md` §2:** no catalogue page states the hardware contract of the OVMF platform (ports, MMIO addresses, `fw_cfg` files it insists on). The six `OvmfPkg` pages are runtime configuration, a QEMU variable-store device and platform variants `[src: tianocore:edk2/ovmfpkg/runtime_config§1, tianocore:edk2/ovmfpkg/qemu_pv_vars§1.2-1.3]` `[prior: windows-guest-plan.md §2]`. So the choice in 1.3 cannot be settled from sources; it can only be narrowed.

### 1.3 The firmware image: three ways, one recommendation

| Option | What the VMM provides | Cost to hvworker | Cost to the owner | Sourced? |
|---|---|---|---|---|
| **A. A QEMU-shaped OVMF as published** | an i440fx or q35 lookalike: `fw_cfg` file store, flash pair for code and variables, the PCI topology the image's platform code probes, ACPI tables produced through the `fw_cfg` table loader | the largest: emulate enough of a platform nobody has written down for us (B1) | download a prebuilt image (W11) | no: the OVMF platform contract is not in the catalogue |
| **B. An EDK II platform built for hvworker** | whatever the owner's platform code expects: we choose it. A thin contract: reset vector, 16550, RTC, timer, a variable region, a table blob in ROM or RAM, PCI ECAM, a framebuffer descriptor | smallest *host* surface and every register is ours to define and test; a new EDK II module set (serial, RTC, timer, variable store, GOP) is written in C by someone | an EDK II build toolchain on Windows and a platform package (W11); the DSC, FDF, INF and build specifications are in the catalogue `[src-title: tianocore trees dsc, fdf, inf, build]` and were not read for this note | partly: generic EDK II pieces sourced; the platform is ours |
| **C. A firmware that takes VMM-built tables and a direct payload** (the "universal payload" style; `UefiPayloadPkg` is described in one line, "provide UEFI Universal Payload for different bootloader to generate EFI environment") | a bootloader-style handoff: tables and a memory map passed by the VMM in a structure | the VMM does the work a boot ROM does | find or build a payload image (W11) | `[src: tianocore:edk2/uefipayloadpkg/readme§1]` one sentence only; the handoff structure is not in the catalogue, so the interface is **unconfirmed** |

**Recommendation: B, with A as a one-day curiosity probe only if the owner already holds an image.** Reasons: (1) the VMM already builds its own ACPI tables (`hvworker-boot::acpi`) and has no `fw_cfg`; B lets those tables travel as a blob the firmware's `EFI_ACPI_TABLE_PROTOCOL.InstallAcpiTable` installs into the XSDT `[src: uefi:uefi-2.11§20.2]` (it links a copy of each table, and the DSDT and FACS pointers update in the FADT), so no QEMU table-loader protocol is needed; (2) every device the VMM must write is then one that a test in this repository can prove against a scripted driver before a firmware ever runs, and the firmware platform code is the owner's to keep consistent; (3) Option A's platform contract is not in any source this project can read, which is the situation `docs/windows-guest-plan.md` §2.1 already records. The honest cost of B is that someone writes and builds an EDK II platform: that is outside this repository and is owner question B-Q1. Option C is recorded because its VMM side is the cheapest if the owner has a payload; nothing here depends on it.

### 1.4 BIOS (legacy) boot

Windows Server 2012 to 2025 and Windows 10 run on Hyper-V generation 1 (BIOS) as well as generation 2 (UEFI); **Windows 11 is generation 2 only** `[src: msdocs:hyperv-generation§windows-guest-operating-system-support]`. A BIOS path means INT 10h, 13h, 15h, 16h, 1Ah services, a boot sector read from an MBR disk, an IDE or compatible disk and a text or VGA console; the Hurd plan already treats BIOS by trap-and-emulate as deferred and "no firmware blob" `[prior: docs/hurd-plan.md R10, Q7]`. For Windows it would additionally need an INT 15h E820 memory map, an ACPI RSDP in the legacy BIOS area (the UEFI-less discovery path of ACPI §5.2.5.1, **not read**) and a real-mode execution environment the monitor does not have (`Vm` starts 64-bit direct; the full register set exists since f04a54c but no real-mode entry is wired) `[repo: docs/hurd-plan.md §2.1, ROADMAP.md hurd.entry32]`.

| | UEFI | BIOS |
|---|---|---|
| Windows versions | all listed, including Windows 11 `[src: msdocs:hyperv-generation§windows-guest-operating-system-support]` | not Windows 11 |
| Boot disk | GPT with an EFI system partition, FAT, the specification is in the catalogue (section 1.1) | MBR boot code; the INT 13h contract is not in the catalogue |
| What the VMM writes | reset vector, RTC, timer, variable store, framebuffer descriptor; the firmware does the rest | an entire BIOS in the VMM (hundreds of services), no firmware image to reuse |
| Display | GOP, a linear framebuffer the VMM already has (`docs/graphics-plan.md` Milestone 1) | VGA text and VBE modes; no VGA or VBE source in the catalogue |
| Install media | El Torito no-emulation EFI image or a pre-built disk | El Torito legacy emulation or a pre-built disk |
| Sourced | much of the contract | little |

**Recommendation: UEFI.** It is the only path that reaches Windows 11, it has the specification in the catalogue, and it reuses what exists (ACPI builder, framebuffer, chipset, PCI). BIOS is recorded only as the thing not to build.

### 1.5 What the firmware needs, by hardware item

Everything in the "From memory" column is **unconfirmed (from memory)**; the table says what to design against and what to ask the firmware's author.

| Need | Why | Design | State |
|---|---|---|---|
| Reset vector and image placement | x86 reset begins at the top of the 4 GiB space; the image must be mapped read-only just below it | map the image file read-only at `4 GiB - size`; start vCPU 0 at the architectural reset state with `rip` at the reset vector (the image's last 16 bytes) | `Vm` has only a 64-bit direct start; whether WHP's reset state is the architectural one and whether a 4 GiB-ending read-only mapping behaves is unobserved (B2) |
| Serial | the only readable output before a display | 16550 on 0x3F8, exists; the firmware platform's `SerialPortLib` uses the same base | exists `[repo: docs/windows-guest-plan.md §1]`; the receive path is a separate pure model (`uart::Uart16550Rx`) not attached |
| Variable store | `Boot####`, `BootOrder` | a writable region the firmware's variable driver addresses, persisted to a host file; its layout and write protocol are the firmware's, so the model cannot be written before the firmware is chosen | none; blocked on B-Q1 (two documented forms exist: a flash-shaped region and, from QEMU 10.0, a host-side device found through a `fw_cfg` file; the second's wire protocol is not described `[src: tianocore:edk2/ovmfpkg/qemu_pv_vars§1.2-1.3]`) |
| RTC | `GetTime` | `hvworker-chipset::rtc` | model exists, attached opt-in, no guest has read it |
| Timer interrupt | the Timer architectural protocol | local APIC timer (WHP) or HPET and I/O APIC (models exist) | delivery unobserved |
| PCI | `PciBusDxe` enumerates; the disk, display and NIC are PCI functions if not synthetic | `hvworker-pci` and `PciHost` with ECAM and MCFG | built; enumeration by a real guest never seen `[repo: ROADMAP.md]` |
| ACPI tables to the firmware | the loader gets them through the configuration table | the tables as a blob (B) or `fw_cfg`-style (A) | builder exists; no handoff |
| SMBIOS | `SMBIOS` and `SMBIOS3` GUIDs exist in the Industry Standard Configuration Table list `[src: uefi:uefi-2.11§4.6.1.1]` `[prior: windows-guest-plan.md §2]`; whether Windows Setup needs the structures is unconfirmed (from memory) | the firmware's own generator, with defaults | none |
| Reset/power | `ResetSystem`; soft off | FADT reset register, sleep control register | soft off proven for Linux, reset register absent |

## 2. ACPI tables the VMM must supply

### 2.1 Who builds them and how they reach the loader

On a UEFI system the firmware hands the RSDP pointer to the loader in the EFI Configuration Table `[src: uefi:acpi-6.6§5.2.5.2]`; the VMM's job is to give the firmware the table bytes, or to let the firmware's generator make its own. The Stage IV minimal list says "a minimum set of ACPI tables, namely RSDT, FACP, FACS, FADT, MADT, HPET and DSDT, need to be initialized and published" `[src: tianocore:minimum-platform/6_stage_4_boot_to_os/readme§1.2]`; that is the list for a physical board, and for a hardware-reduced guest the FACS may be absent (FADT `FIRMWARE_CTRL` and `X_FIRMWARE_CTRL` both zero with `HW_REDUCED_ACPI` set means "there is no FACS available" `[src: uefi:acpi-6.6§5.2.9]`). **Whether Windows boots on a hardware-reduced FADT is unconfirmed** (`docs/windows-guest-plan.md` U12; the Hyper-V generation 2 firmware's FADT profile is **no source in catalogue**). Two profiles are therefore designed, and the choice is a run-time evidence question, not a decision made here:

| Profile | FADT | Consequence |
|---|---|---|
| **R, hardware reduced** (what `hvworker-boot::acpi` builds today) | `HW_REDUCED_ACPI` set; OSPM ignores the PM1/GPE register fields and flag bits 1, 2, 3, 7, 8, 13, 14, 16, 17 `[src: uefi:acpi-6.6§5.2.9]`; sleep control register for S5 | smallest; proven for Linux soft off; Windows acceptance unconfirmed |
| **L, legacy PM** | PM1a event and control blocks, PM timer (`PM_TMR_BLK`, length 4), GPE0, `SCI_INT`, `SMI_CMD` zero (no SMM), `RESET_REG` | needs a PM1 register model, an SCI interrupt that the interrupt controller can route (a previous attempt failed for want of an interrupt controller to allocate the SCI `[prior: docs/windows-vmbus-needs.md §3]`), and a PM timer model; every register layout is in ACPI §4.8 and **was not read** here |

### 2.2 The tables and their fields

All layouts below were read in ACPI 6.6 on 2026-12-19. Where a value is a choice it says "ours". The existing builder is `crates/hvworker-boot/src/acpi.rs` (`build`, `build_with_pci`, `build_with_chipset`, `build_with_pm`).

| Table | Field (offset, size) | Value to supply | Source |
|---|---|---|---|
| RSDP | Signature (0, 8) | `"RSD PTR "` with the trailing blank | `[src: uefi:acpi-6.6§5.2.5.3]` |
| | Checksum (8, 1) | bytes 0 to 19 sum to zero | same |
| | Revision (15, 1) | 2 | same |
| | Length (20, 4); XsdtAddress (24, 8); Extended Checksum (32, 1) | 36; physical address of the XSDT; whole table sums to zero | same |
| XSDT | header then 64-bit pointers (`FACP`, `APIC`, `MCFG`, any `SSDT`) | ours | `[src-title: uefi:acpi-6.6§5.2.8]`, `[prior: acpi.rs header]` |
| FADT (`FACP`) | Length (4, 4), Major version (8, 1) = 6, minor (131, 1) | 276 bytes at revision 6 (ours; `acpi.rs` already builds it) | `[src: uefi:acpi-6.6§5.2.9]`, `[repo: acpi.rs header]` |
| | X_DSDT (140, 8); X_FIRMWARE_CTRL (132, 8) | DSDT address; zero in profile R, FACS in `EfiACPIMemoryNVS` in profile L | `[src: uefi:acpi-6.6§5.2.9]`, `[src: uefi:uefi-2.11§2.3.4]` |
| | Preferred_PM_Profile (45, 1) | 1 desktop or 4 enterprise server (ours; unconfirmed whether Windows reads it for policy) | `[src: uefi:acpi-6.6§5.2.9]` |
| | SCI_INT (46, 2), SMI_CMD (48, 4), ACPI_ENABLE (52, 1), ACPI_DISABLE (53, 1) | profile L: an SCI the I/O APIC routes; SMI_CMD, ACPI_ENABLE, ACPI_DISABLE zero ("reserved and must be zero on a system that does not support System Management mode") | same |
| | PM1a_EVT_BLK (56), PM1a_CNT_BLK (64), PM_TMR_BLK (76), PM1_EVT_LEN (88) >= 4, PM1_CNT_LEN (89) >= 2, PM_TMR_LEN (91) = 4 | profile L only; the PM timer is optional | same |
| | DAY_ALRM (106), MON_ALRM (107), CENTURY (108) | RTC CMOS indices, or zero if unsupported; the century index matters to a CMOS model | same |
| | IAPC_BOOT_ARCH (109, 2) bit 0 `LEGACY_DEVICES`, bit 1 `8042`, bit 2 `VGA Not Present`, bit 3 `MSI Not Supported`, bit 5 `CMOS RTC Not Present` | set `8042` only if an i8042 model exists (section 6); set `VGA Not Present` unless a VGA is modelled (section 5); leave `MSI Not Supported` clear (the PCI models use MSI-X); `CMOS RTC Not Present` clear while the CMOS RTC exists | `[src: uefi:acpi-6.6§5.2.9.3]` |
| | Flags (112, 4): bit 0 `WBINVD`, bit 10 `RESET_REG_SUP`, bit 12 `HEADLESS`, bit 15 `USE_PLATFORM_CLOCK`, bit 20 `HW_REDUCED_ACPI` | `WBINVD` set; `RESET_REG_SUP` with the reset register; `HEADLESS` clear once input and display exist; `HW_REDUCED_ACPI` per profile | `[src: uefi:acpi-6.6§5.2.9]` (FADT flags table) |
| | RESET_REG (116, 12), RESET_VALUE (128, 1) | a Generic Address Structure in system I/O space, bit width 8, offset 0, and the value to write | `[src: uefi:acpi-6.6§5.2.9]` |
| | SLEEP_CONTROL_REG (244, 12), SLEEP_STATUS_REG (256, 12) | as today (soft off through `\_S5_`) | same, `[repo: windows-vmbus-needs.md §3]` |
| | Hypervisor Vendor Identity (268, 8) | the identifier of this VMM; "a hypervisor vendor that presents ACPI tables of its own construction ... would provide its identity in this field" | `[src: uefi:acpi-6.6§5.2.9]` (note after the table) |
| MADT (`APIC`) | Local Interrupt Controller Address (36, 4); Flags (40, 4) | `0xFEE00000` (the local APIC window); flags bit 0 `PCAT_COMPAT` = 1 only when a dual 8259 exists, "the 8259 vectors must be disabled (masked) when enabling APIC operation" | `[src: uefi:acpi-6.6§5.2.12]` |
| | Processor Local APIC (type 0, length 8): UID, APIC ID, flags bit 0 `Enabled` | one per vCPU, with the APIC ids the partition uses | `[src: uefi:acpi-6.6§5.2.12.2]`, `[repo: docs/apic-id-notes.md]` |
| | I/O APIC (type 1, length 12): ID, address, GSI base | the chipset model's window `0xFEC00000`, GSI base 0 | `[src: uefi:acpi-6.6§5.2.12.3]`, `[repo: chipset_host.rs]` |
| | Interrupt Source Override (type 2, length 10): bus 0 (ISA), source, GSI, MPS INTI flags | one for the PIT if it is wired to a different input; one per ISA line that is not identity mapped or has non-standard polarity ("only those that are not identity-mapped") | `[src: uefi:acpi-6.6§5.2.12.5]` |
| DSDT | `Device(VMBS)`; PCI host bridge `PCI0` with `_HID PNP0A08`, `_CRS` windows, MCFG; the serial port, RTC, i8042, HPET as ACPI devices if their legacy enumeration is not otherwise implied | existing builder emits `VMBS` and `PCI0`; the legacy device objects are **new** | `[repo: acpi.rs header]`; the object model for legacy devices is `[src-title: uefi:acpi-6.6§5.2.11.1]` only |
| FACS | profile L only; "must be contained in memory of type `EfiACPIMemoryNVS`" | one table, 64 bytes by the specification | `[src: uefi:uefi-2.11§2.3.4]`; the layout was **not read** (B8) |
| MCFG | ECAM base, segment, bus range | existing builder | layout from the PCI Firmware Specification: **no source in catalogue** `[repo: acpi.rs header]` |
| HPET | the HPET table | **blocked**: the layout is in the IA-PC HPET specification, **no source in catalogue** (ROADMAP `chipset.hpet-table` is `[open]`) | `[repo: ROADMAP.md]` |
| SSDT, others | none required | | |

The checksum rule is common: "Entire table must sum to zero" for the FADT and MADT headers `[src: uefi:acpi-6.6§5.2.9, §5.2.12]`, and `InstallAcpiTable` recomputes the XSDT checksum and the installed copy's `[src: uefi:uefi-2.11§20.2]`, so a firmware that installs the tables rewrites checksums but not contents.

**What Windows reads from these tables beyond the ACPI specification, and which tables it treats as mandatory, is unconfirmed (from memory).** The only Windows-adjacent source is the Hyper-V generation 2 page, which lists no PIC, no PIT, no PCI bus and no super I/O device as devices a generation 2 guest needs `[src: msdocs:hyperv-generation§whats-the-difference-in-device-support]`; it does not say what Windows requires on a platform that is not Hyper-V's.

## 3. Disk presentation

### 3.1 The layout of the boot disk

A Windows boot disk the firmware can use is a GPT disk with at least an EFI system partition holding a FAT file system `[src: uefi:uefi-2.11§5.3.1, §13.3.1.1]`. Windows' own partition set (an EFI system partition, a reserved partition, the system partition and possibly a recovery partition) is **unconfirmed (from memory)** and **no source in catalogue**; Windows Setup creates it, so the VMM does not have to. What the VMM must get right is the whole-disk presentation:

| Point | Requirement | Source |
|---|---|---|
| Block size | 512 bytes is the model's; 4096-byte logical blocks change the first usable LBA to at least 6 and are not planned | `[src: uefi:uefi-2.11§5.3.1]` |
| Last LBA | the backup GPT header lives in the last LBA of the device, so the reported capacity must be the file's exact sector count; a capacity that changes between boots breaks it | same |
| Size | a sparse host file with an owner-set cap (B-Q5); Windows needs tens of GiB (unconfirmed) | owner |
| Write policy | Windows Setup writes; the Hurd plan's policies apply (P1 read-only, P2 RAM overlay, a real write path for an installed image); the install to a persistent file is outside every approved envelope | `[prior: docs/hurd-plan.md §6.2]` |
| CRC | `hvworker` should never *write* GPT metadata itself; a **test fixture generator** builds a valid GPT image (header CRC32, partition array CRC32, backup) to prove the reader side | `[src: uefi:uefi-2.11§5.3.1]` |

### 3.2 Install media

A Windows installation ISO is presented to firmware as a CD or DVD, which UEFI boots through ISO 9660 and El Torito no-emulation mode `[src: uefi:uefi-2.11§13.3.2.1]`; the ISO 9660 volume structure is ECMA-119 `[src: ecma:119@6]` and UDF is ECMA-167 `[src: ecma:167@3]`. **The VMM does not parse either**: the firmware does. The VMM's job is to present a device the firmware's block stack reads as optical media. That is the real cost, and it differs by device:

| Device | Optical presentation | Notes |
|---|---|---|
| AHCI | an ATAPI device behind an AHCI port (PACKET command) | AHCI and ATAPI specifications: **no source in catalogue** |
| NVMe | none: NVMe has no optical device | the ISO must be a disk image; see "pre-built installer disk" below |
| IDE (`hvworker_virtio::ata::AtaDisk`, exists) | ATAPI packet commands: **not modelled** (the model is a PIO disk: IDENTIFY, READ and WRITE SECTORS, SET FEATURES) `[repo: crates/hvworker-virtio/src/ata.rs]` | a second drive on the primary channel; ATAPI is new work |
| virtio-blk | none: virtio-blk is a disk; the block backend can serve the ISO file read-only as a disk `[src-title: virtio:virtio-1.4§5.2.6]` | a firmware that reads El Torito from a *disk* device: **unconfirmed** (UEFI §13.3.2.1 describes CD-ROM media; whether a block device carrying an ISO image is booted through the same path is not stated) |
| storvsc | a SCSI CD-ROM LUN (the Hyper-V generation 2 "virtual DVD (.ISO)" boot) `[src: msdocs:hyperv-generation§how-can-i-boot-the-virtual-machine]` | SPC and MMC response layouts: **no source in catalogue** `[prior: windows-guest-services-plan.md §7]` |

**The pre-built installer disk.** Because ISO-as-optical is the costly part, a cheaper arrangement is for the owner to supply, as a *disk image*, a GPT disk whose EFI system partition carries `\EFI\BOOT\BOOTx64.EFI` `[src: uefi:uefi-2.11§3.5.1.1]` and the Setup files (this is a media-preparation act, the owner's, and the file-size limits of FAT32 against the large files in Windows installation media are **unconfirmed (from memory)**). This needs no optical device model at all. It is a decision (B-Q4), not an assumption.

### 3.3 The device choice: effort, as the author's guess

Estimates are guesses of Rust lines including tests, host side only. "Windows has a driver" is **unconfirmed (from memory)** for every row; the repository's own Windows Setup facts are nil.

| Device | What exists | New work | Estimate (lines) | In-box Windows driver (from memory) | Firmware driver (from memory) | Sourced? |
|---|---|---|---|---|---|---|
| **AHCI (SATA)** | none; the IDE PIO model is a different controller | PCI function (class mass storage, SATA), the AHCI HBA register block, command list and FIS structures, PRDT scatter-gather, ATA command set incl. READ/WRITE DMA EXT, FLUSH, IDENTIFY, ATAPI PACKET for optical, interrupts via MSI or INTx | 2000 to 3000 | yes, AHCI is the classic in-box path | EDK II has `SataControllerDxe`, `AtaAtapiPassThru`, `AtaBusDxe` `[src: tianocore:minimum-platform/6_stage_4_boot_to_os/63_modules§1.2]` | **no**: AHCI and ATA specifications not in catalogue |
| **NVMe** | none | PCI function, controller registers, admin and I/O queues, namespace identify, PRP lists, MSI-X (the PCI layer has MSI-X) | 1500 to 2500 | yes on current Windows (version floor unconfirmed) | an NVMe driver exists in EDK II (not among the pages read) | **no**: NVMe specification not in catalogue |
| **virtio-blk over PCI** | `hvworker-virtio::BlkDevice`, `VirtioPciDevice`, queue and MSI-X, a driver in `hvworker-testkit`; attached to a real guest: not yet (the console is first; `dev.virtio.attach` is `[open]` per `docs/windows-guest-plan.md` §1) | none for the device; a read-only file backend for the media | 200 for a file backend | **no**: Windows ships no virtio driver; the signed virtio-win drivers are an external download (owner) | a virtio-blk UEFI driver must be in the firmware build (EDK II-side, unconfirmed) | **yes**: `virtio:virtio-1.4§4.1.2` (PCI discovery: vendor `0x1AF4`, ids `0x1000`-`0x107F`; modern id = `0x1040` + device id) and `§5.2.6` (device operation, status `VIRTIO_BLK_S_OK`/`IOERR`/`UNSUPP`) |
| **storvsc (VMBus)** | a responder that does the handshake, an absent-target answer and a "Windows-shaped" profile `[repo: ROADMAP.md, 49b5979]` | a present-disk path: INQUIRY, REPORT LUNS, READ CAPACITY, MODE SENSE, READ/WRITE, plus optical commands; **and a VMBus client in the firmware** (nobody has identified one `[prior: windows-vmbus-needs.md §4.2]`) | 800 to 1500 | yes (Hyper-V's own path) | **none known** | **no**: SPC/SBC layouts not in catalogue |
| **IDE (PIO)** | `AtaDisk` for ports 0x1F0 to 0x1F7, 0x3F6 | a PCI IDE function (or ISA legacy decode), ATAPI; PIO throughput for a multi-GiB install is poor (unconfirmed) | 400 | probably (generation 1 Hyper-V uses IDE) but a UEFI boot needs the firmware's ATA stack to drive a legacy IDE channel: unconfirmed | `AtaAtapiPassThru` handles ATA/ATAPI pass-through (unconfirmed which controller modes) | **no** |

**Recommendation.** The first Windows disk is **AHCI**, because it is the one device that gives (a) an in-box Windows driver, (b) an in-box-equivalent firmware stack, (c) an optical device (ATAPI) for the ISO, and (d) no external download. Its cost is the new model and the fact that **its specification is not in the catalogue** (owner question B-Q3: whether to fetch the AHCI and ATA specifications, with source, filename and size, like the Hurd plan's Q2). virtio-blk is the cheapest *model* (already built) and has a sourced specification, but Windows cannot use it without a driver from outside, and the firmware must carry a virtio-blk driver; use it only as the **second** disk, to carry a pre-built installer image or the virtio-win ISO if the owner supplies it. storvsc is the Windows-native end state but needs a firmware VMBus client and unsourced SCSI layouts, so it comes after the OS runs, as `docs/vmbus-storage-plan.md` already orders it.

## 4. Install flow without in-box drivers

"Without drivers in-box" means: if the only block device the VMM presents is one Windows has no driver for, Setup shows no disk, because the Setup boot image contains the drivers it was built with. Three ways around it, with their costs:

1. **Use a device with an in-box driver** (AHCI, or NVMe): Setup sees the disk on its own. Cost: the model (section 3.3). No external file. **Recommended path.**
2. **Use virtio-blk and load the driver at Setup**: Setup offers a "load driver" step reading a driver from another medium. Needs two media (the Windows ISO and the driver ISO or a small disk image), the firmware able to boot from the first, the VMM presenting both, and the signed virtio-win drivers from the owner (an external download, licence the owner's). Cost: no new model; a firmware virtio-blk driver; an owner download (B-Q4). The mechanics of Setup's driver step and of driver signature checking are **unconfirmed (from memory)** and **no source in catalogue**.
3. **Skip Setup**: the owner supplies a prepared bootable image (a "ready" disk) that already contains the needed drivers. The VMM does nothing but present it. Cost: the owner's act; media preparation is outside this repository; licensing is the owner's (section 8).

In every case the network adapter is not needed to install `[prior: windows-guest-plan.md §5]`. Whether Windows Setup can run completely headless over serial is **unconfirmed** (U20 there); the design assumes a framebuffer and a keyboard (sections 5 and 6).

## 5. Display during boot

### 5.1 Stage 1: the firmware's Graphics Output Protocol

The loader and the Setup environment draw through GOP when it exists `[src: uefi:uefi-2.11§12.9.2]`; a mode reports its resolution, pixel format and `PixelsPerScanLine`, and the protocol exposes the linear frame buffer address, so a GOP driver for a plain linear framebuffer needs from the VMM exactly: an address, a size, a width, a height, a stride and a pixel format. `PixelFormat` of `PixelBlueGreenRedReserved8BitPerColor` (byte 0 blue, 1 green, 2 red, 3 reserved) is the format `hvworker-vm::fb` already writes (32 bits per pixel, stride = width x 4) `[repo: docs/graphics-plan.md Milestone 1; src: uefi:uefi-2.11§12.9.2]`. The note on scan lines is the one trap: the byte offset from line y to y+1 is `PixelsPerScanLine` times the pixel size, not the horizontal resolution `[src: uefi:uefi-2.11§12.9.2]`.

What exists: `hvworker_boot::boot::FbConfig`, a guest-physical RAM region reserved in the e820 map for a Linux `screen_info` framebuffer, up to 1920 x 1200 at 32 bits, at most 16 MiB, and a PPM snapshot on the host `[repo: docs/graphics-plan.md Milestone 1]`. For UEFI the reserved region must instead appear in the **UEFI** memory map as a reserved or memory-mapped-I/O type (the memory attributes table, §4.6.3, is the UEFI-side description of per-region attributes `[src-title: uefi:uefi-2.11§4.6.3]`) and the firmware's GOP driver must learn the base and geometry. Three ways, from cheapest on the VMM:

| Way | VMM work | Firmware work | Note |
|---|---|---|---|
| **G1. A fixed platform constant** (base, size, mode baked into the owner's platform build) | none beyond the existing region | a 100-line GOP driver in the owner's platform (unconfirmed) | zero discovery; any mode change means a rebuild |
| **G2. A tiny PCI display function** (a BAR for the framebuffer, a few registers for mode) | a PCI function with a linear BAR and a mode-set register; new | a GOP driver that maps the BAR | the firmware already enumerates PCI; an existing virtio-gpu 2D model could serve if a firmware driver and a Windows driver existed, neither of which is in-box |
| **G3. A descriptor table in ROM or `fw_cfg`-like store** | the descriptor | a GOP driver that reads it | needs the table handoff of option A or C |

### 5.2 Stage 2: what Windows displays after `ExitBootServices`

After `ExitBootServices` the boot-services GOP driver is gone `[src: uefi:uefi-2.11§7.4.6]` and the OS display driver must find its own device. The Windows side is **unconfirmed (from memory) and no source in catalogue**: that Windows keeps using the loader-reported framebuffer through a basic display driver at the firmware's mode and cannot change it; that Hyper-V's synthetic video device is the only other in-box display path and its protocol is not in any source (`docs/windows-vmbus-needs.md` §4.3); that a legacy VGA path (the `VGA Not Present` bit tells the OS whether it may probe `A0000h-BFFFFh` and ports `3B0h-3BBh` and `3C0h-3DFh` `[src: uefi:acpi-6.6§5.2.9.3]`) is what older Windows drivers fall back to. For a desktop that works at one fixed resolution, the framebuffer of 5.1 may be enough; whether a Windows desktop needs more than a boot framebuffer is the question the display rung of section 9 settles by a snapshot. Options beyond it, each with a driver that would come from outside: virtio-gpu 2D (`virtio:virtio-1.4§5.7.6.1`, `§5.7.7` VGA compatibility, read for `docs/windows-vmbus-needs.md` §4.3), or synthetic video over VMBus (protocol unsourced).

Set `VGA Not Present` in `IAPC_BOOT_ARCH` unless a VGA model exists, so Windows does not probe VGA ranges `[src: uefi:acpi-6.6§5.2.9.3]`.

## 6. Input

| Option | What it is | Windows driver | Firmware driver | Source |
|---|---|---|---|---|
| **PS/2 via an i8042 model** | keyboard controller on ports 0x60 and 0x64, IRQ 1 and 12; the FADT `8042` bit tells the OS it exists `[src: uefi:acpi-6.6§5.2.9.3]` | in-box (unconfirmed, from memory; Hyper-V generation 1 used it) | EDK II has a PS/2 keyboard driver (unconfirmed which module; the minimum platform lists only USB and ATA pieces in Stage IV `[src: tianocore:minimum-platform/6_stage_4_boot_to_os/63_modules§1.2]`) | the i8042 and scan-code behaviour: **no source in catalogue** |
| **USB HID keyboard (xHCI)** | an xHCI controller and a boot-protocol keyboard `[src: usb:device-class-definition-hid-111§F.3, §B]` | in-box (unconfirmed) | `XhciDxe`, `UsbBusDxe`, `UsbKbDxe` are in the minimum platform list `[src: tianocore:minimum-platform/6_stage_4_boot_to_os/63_modules§1.2]` | HID boot protocol sourced; **xHCI specification not in catalogue**; the model is the largest of the three |
| **virtio-input** | keyboard, mouse and tablet over virtio `[src: virtio:virtio-1.4§5.8.6]` | none in-box (external driver) | not known | sourced for the device, not for Windows |
| **Synthetic keyboard and mouse (VMBus)** | the generation 2 "software-based keyboard and mouse" `[src: msdocs:hyperv-generation§whats-the-difference-in-device-support]` | in-box | none for firmware | protocol **no source in catalogue** |

**Recommendation: an i8042 with a PS/2 keyboard first** (smallest model, in-box on the Windows side from memory, one IRQ line to route), with the receive path of the existing `Uart16550Rx` pattern for a host input queue; USB HID is the later, larger option. The first key press is not needed to *boot* (the install can be answered by an unattended answer file, unconfirmed), only to interact; the host input channel (a viewer window or a scripted keystroke queue) is the owner's choice (B-Q7). Mouse is not needed to boot.

## 7. Minimal boot with no measured-boot facility

This design requires no measured-boot facility. The firmware platform of section 1.3 is built without one, the VMM provides no device for one, and nothing else in this document depends on one. The Stage IV minimal list (section 1.2) names none either `[src: tianocore:minimum-platform/6_stage_4_boot_to_os/readme§1.1]`. That list does name system-management mode and ACPI enable; hvworker provides neither, which is why the FADT `SMI_CMD`, `ACPI_ENABLE` and `ACPI_DISABLE` fields are zero in both profiles of section 2.1 `[src: uefi:acpi-6.6§5.2.9]`.

## 8. Licensing and activation (the owner's)

None of the following is done, decided or assisted by this plan. They are listed so no rung starts by accident.

- Windows installation media and its licence terms (evaluation or retail); accepting terms during Setup.
- Product keys, activation, and keeping a Windows image on this host.
- Any download of media, of the virtio driver ISO, or of a firmware image (the project rule is an explicit yes with source, filename and size).
- Which account or entity owns a Windows image produced by these runs.

These are owner questions B-Q4 and B-Q8 and `W13` of `docs/windows-guest-services-plan.md`.

## 9. A staged plan: rungs, tests, and what needs a partition

Row ids are **proposed**, in the style `<area>.<what>`; none is added to `ROADMAP.md` by this note (the owner merges). "Pure" means the proof runs on the four gates (`cargo fmt --check`, `clippy -D warnings`, `cargo test`, `cargo doc`) with no partition. "Partition" means an `#[ignore]` test that needs the owner's word in chat in that session and fits the approved envelope (one partition, 256 MiB by default, at most 2 vCPUs, at most 60 s, no disk, no external network). "Envelope change" means the run needs more than that and the owner must raise W14 first. Line estimates are the author's guess.

| Rung | Proposed row | What | Where | Lines | Test that proves it | Class |
|---|---|---|---|---|---|---|
| **B0** | `winboot.sources` | Record the sources this design lacks (AHCI, ATA/ATAPI, NVMe, i8042, HPET table, PCI Firmware, SMBIOS) as "fetch needs the owner's yes"; record the EDK II platform route; extend `docs/sources.md` | docs | 60 | none: a reading | docs |
| **B1** | `winboot.gpt.fixture` | A test-only GPT image builder (protective MBR, primary and backup header, partition array, CRC32 of both) and a reader that refuses every malformed field; builds a disk with an EFI system partition and a FAT stub | `hvworker-boot` or `hvworker-testkit` (dev) | 350 | the builder's output round-trips through the reader; a flip of any covered byte is refused; first usable LBA 34 (512 B) and 6 (4096 B) boundaries; backup at the last LBA | pure |
| **B2** | `winboot.acpi.uefi` | The ACPI set of section 2: a FACS (profile L only), an FADT flag set builder with `IAPC_BOOT_ARCH`, reset register, `RESET_REG_SUP`, a hypervisor vendor id; MADT with local APICs, I/O APIC, interrupt source overrides and `PCAT_COMPAT` coherent with whether a PIC is attached; every table's checksum and length | `hvworker-boot/src/acpi.rs` | 400 | byte-exact layout tests against the field table of section 2.2; a hostile set: bad length, a count at the cap, an override for a non-ISA bus refused | pure |
| **B3** | `winboot.fw.loader` | Place a firmware image read-only at `4 GiB - size` with the size cap (B-Q6); compute the reset-vector start state (the register set exists since f04a54c); refuse an image that is zero, over the cap, not a multiple of 4 KiB, or that overlaps RAM or the device windows | `hvworker-boot`, `hvworker-vm` config | 300 | pure placement tests; a fake-hypervisor test that vCPU 0 gets the reset state and APs are held | pure |
| **B3b** | `winboot.fw.reset-run` | A hand-built 16-byte reset stub image (a few bytes that write a byte to 0x3F8 and halt) started at the reset vector: proves WHP's reset state and the read-only top-of-4-GiB mapping | `hvworker-sys/tests/` | 60 | one ignored partition test asserting the byte | partition (word each run) |
| **B4** | `winboot.nvstore` | A bounded non-volatile region backed by a host file with a write-protect line and a size cap; the guest-visible protocol is **blocked on the firmware choice** (B-Q1), so this rung is first the host-side persistence only | `hvworker-vm` | 200 | temp-file tests under the test temp dir: a write survives a restart of the model, a write past the cap is refused and counted, the file is never created outside the run's directory | pure (device protocol blocked) |
| **B5** | `winboot.chipset.deliver` | The existing rows `chipset.ioapic-delivery` and `chipset.eoi-exit` are prerequisites: an RTC or HPET interrupt delivered into a running guest and its EOI seen; these are not re-proposed, only ordered before B6 | existing | existing | existing ignored tests | partition |
| **B6** | `winboot.rtc.attach` | CMOS RTC on the default bus (not only with the chipset) with the century index and the FADT index fields consistent | `hvworker-vm` | 120 | read the time and the update-in-progress bit through the port bus; century index tests | pure |
| **B7** | `winboot.disk.ahci` | An AHCI HBA model over `BlockBackend`: HBA registers, one port, command list and FIS receive area, PRDT, IDENTIFY, READ/WRITE DMA EXT, FLUSH, an ATAPI PACKET path with READ(10) and a read-only ISO backend. Blocked on `winboot.sources` (B0) | new `crates/hvworker-ahci` (pure) | 2000 to 3000 | a test driver in the style of `hvworker-testkit` issuing the command sequence a driver would, plus a hostile-driver suite (a PRDT that wraps, a command list entry with a huge length, a command while the port is stopped, a seeded 100 000 register-write sweep) and byte-for-byte reads of the GPT fixture | pure (guest check is B13) |
| **B7alt** | `winboot.disk.nvme` | the same for NVMe; an alternative to B7, not an addition | new crate | 1500 to 2500 | likewise | pure, same blockers |
| **B8** | `winboot.disk.file` | A read-only file backend for a disk image or an ISO with the length cap, a sparse overlay for writes and the path policy of the Hurd plan; the same backend serves AHCI, NVMe or virtio-blk | `hvworker-virtio::blk` backend or `hvworker-vm` | 300 | temp-file tests; a refusal of a path outside an allowed root; a hash-unchanged test after a write storm to the overlay | pure |
| **B9** | `winboot.display.gop` | Describe the framebuffer region to the firmware (G1, G2 or G3 of section 5.1) and keep the host snapshot working; the region goes into the UEFI memory map as reserved | `hvworker-vm/src/fb.rs`, a descriptor in `hvworker-boot` | 250 | the descriptor's byte layout tests; a stride test: stride = width x 4 x pixel and `PixelsPerScanLine`; snapshot of a pre-filled pattern equals the pattern | pure |
| **B10** | `winboot.input.i8042` | An i8042 with a keyboard queue and IRQ 1, bounded input and counters, a `HEADLESS`-clear FADT; a host injection API | new module in `hvworker-chipset` | 500 | command sequences (self test, enable, scan-code set), a flood of 1 MiB input is bounded and counted | pure |
| **B11** | `winboot.fw.first-banner` | The owner's firmware image boots to its first serial line: 60 s, 1 vCPU, no disk | `hvworker-vm/tests/` | 80 | an ignored test asserting any bytes on 0x3F8 before the limit; the owner reads them | partition, the owner supplies the image (W11) |
| **B12** | `winboot.fw.shell` | The firmware reaches its boot manager, enumerates the GPT fixture disk through the chosen device and reports the ESP; a trivial UEFI application from the owner's build prints a line through the loader path (PE32+ subsystem 10, `\EFI\BOOT\BOOTx64.EFI` `[src: uefi:uefi-2.11§2.1.1, §3.5.1.1]`) | tests | 100 | an ignored test asserting the line | partition plus a disk (envelope change: W12) |
| **B13** | `winboot.windows.loader` | The Windows loader starts from the installer disk and the framebuffer snapshot shows a non-black screen; first serial or debug line | tests | 100 | ignored test; snapshot checks | partition, disk, media, more RAM and time (W12 to W14) |
| **B14** | `winboot.windows.setup` | Setup shows the disk and takes keyboard input | tests | 100 | snapshot | as B13 |
| **B15** | `winboot.windows.desktop` | After installation, a second boot reaches a desktop (a snapshot with a stable non-black image, then an IC heartbeat or a Hyper-V socket hello from `docs/windows-guest-services-plan.md` R9 to R11) | tests | 150 | snapshot and service-channel line | partition, a persistent disk, long run |

Order and reason: B0 and B1 are cheap and are the anchor of everything else; B2 to B4 and B6 touch only the VMM and can be gated now; B7 (or B7alt) is the large item and is blocked on a source decision; B5 is the existing interrupt-delivery work and is **the least known thing in the whole ladder**: no interrupt has ever been delivered from a chipset model into a running guest, and a firmware's timer needs one in its first second; B9 and B10 are parallel; B11 onward are the first partition runs and are placed behind owner decisions. Per `AGENTS.md`, no `#[ignore]` partition test is run without the owner's word in chat in that session.

## 10. Owner questions (none taken; each with a safe default)

| Id | Question | Default if unanswered |
|---|---|---|
| B-Q1 | Firmware route: A (a QEMU-shaped OVMF image the owner already holds), B (an EDK II platform built for hvworker; who writes it), or C (a payload with a VMM handoff); and whether any image may be downloaded | none; nothing boots (this is `W11`) |
| B-Q2 | Boot path: UEFI only (recommended) or also a BIOS by trap-and-emulate | UEFI only |
| B-Q3 | Boot disk device: AHCI (recommended), NVMe, or virtio-blk with an external driver; and whether the AHCI, ATA/ATAPI and NVMe specifications may be fetched (source, filename, size) | none; B7 stays blocked |
| B-Q4 | Install route: a pre-built installer disk image supplied by the owner, a Windows ISO presented as optical media (needs ATAPI in B7), or a second medium carrying a driver; who prepares the media | none; the owner supplies and accepts (`W13`) |
| B-Q5 | A backing file for the install: location outside any other project's files, size cap, write policy (read-only, RAM overlay, persistent write) | no disk (`W12`) |
| B-Q6 | A size cap for the firmware image file | 16 MiB, refused above |
| B-Q7 | Console: serial only, or a framebuffer plus keyboard (section 5 and 6); the viewer and the host input path | serial only; no Windows interaction |
| B-Q8 | Licensing, evaluation terms, product keys and activation | none; the owner acts alone |
| B-Q9 | Run envelope for a Windows run: RAM (the approved default 256 MiB cannot hold Windows), vCPUs, wall time, the persistent disk, a window or a PPM snapshot | the approved envelope; no Windows run (`W14`) |
| B-Q10 | ACPI profile order: try hardware-reduced first (what exists) or legacy PM first (more work, closer to a physical PC) | hardware-reduced first, because it exists and Linux proves its soft off |
| B-Q11 | Whether the guest-side Windows binaries on this host may be read read-only in a disassembler to settle the unconfirmed list of section 11 without a guest | no; the Windows column stays unconfirmed (`W2`) |

## 11. Unconfirmed claims (collected)

| Id | Claim | What would settle it |
|---|---|---|
| B1 | The OVMF platform's hardware contract (`fw_cfg` files, flash pair, chipset it probes) | a source for it, or building option B |
| B2 | WHP's partition reset state is the architectural reset state and a read-only mapping ending at 4 GiB is accepted | B3b |
| B3 | Which firmware variable-store protocol the owner's platform uses and its size, layout and write sequence | B-Q1 |
| B4 | A firmware serial driver needs only a 16550 at a fixed base; the RTC driver needs only CMOS ports | the owner's platform source; B11 |
| B5 | A firmware's timer needs either the local APIC timer or an HPET, and which one a given build picks | B5 interrupt delivery; B11 |
| B6 | Windows boots on a hardware-reduced FADT | B13 |
| B7 | Which ACPI tables beyond RSDP, XSDT, FADT, MADT, DSDT Windows insists on; whether it needs an HPET table, an MCFG, an SRAT or a table of any other kind | B13 |
| B8 | The FACS layout and the PM1 register layouts (read neither) | ACPI §5.2.10 and §4.8, in the catalogue, not read here |
| B9 | The partition set Windows Setup creates and the loader path (`\EFI\Microsoft\Boot\bootmgfw.efi`, the default-path fallback is the sourced one) | B14 |
| B10 | The in-box Windows drivers: AHCI, NVMe, PS/2, xHCI, VGA fallback; their version floors | B14 |
| B11 | Whether Setup can load a driver from a second medium and what signing it demands | owner's media |
| B12 | FAT32 file-size limits against the largest files in Windows installation media | the owner's media |
| B13 | Whether a boot framebuffer is enough for a usable Windows desktop; what resolution Windows accepts without a display driver | B15 |
| B14 | A firmware virtio-blk driver is available in an EDK II build | B-Q1 |
| B15 | A firmware PS/2 keyboard driver exists in EDK II; which module | the owner's platform |
| B16 | PIO IDE throughput is poor enough to rule it out for an install | none planned; AHCI is recommended without it |
| B17 | A block device carrying an ISO image is booted by the firmware through the El Torito path | B12 with the owner's firmware |
| B18 | Windows reads the FADT `Preferred_PM_Profile` or the hypervisor vendor id | B13 |

## 12. What was read, and how

- **UEFI 2.11**, through `uefi_search` and `uefi_read`: read `§2.1.1`, `§2.3.4`, `§3.4.3`, `§3.5.1.1`, `§5.3.1`, `§7.4.6`, `§8.2.3`, `§8.3.1`, `§12.9.2`, `§13.3.1.1`, `§13.3.2.1`, `§13.3.4.4`, `§20.2`; found by title only (body not read): `§3.1`, `§3.1.1`, `§3.1.5`, `§4.6.1.1`, `§4.6.3`, `§5.3.2`, `§5.3.3`, `§7.2.3`, `§8.2.1`, `§12.3.1`, `§12.3.3`, `§13.9.1`, `§20.1`, `§20.3`.
- **ACPI 6.6**: read `§5.2.5.2`, `§5.2.5.3`, `§5.2.9` (the table, the flags table, the notes), `§5.2.9.3`, `§5.2.12` (header and flags), `§5.2.12.2`, `§5.2.12.3`, `§5.2.12.5`; found by title: `§5.2.6`, `§5.2.8`, `§5.2.11`, `§5.2.11.1`, `§5.2.11.2`. A search for `HPET` returned only `§5.2.6` and `§5.2.9` (the `USE_PLATFORM_CLOCK` flag mentions it); there is no HPET table layout in the catalogue.
- **UEFI Platform Initialization 1.10**: read volume 2 `§2.6` (architectural protocols).
- **TianoCore**: read `minimum-platform/6_stage_4_boot_to_os/readme§1`, `63_modules`, `5_stage_3_boot_to_uefi_shell/53_modules`, `3_stage_1_minimum_debug/33_modules`, `edk2/uefipayloadpkg/readme`; hits only: `3_stage_1_minimum_debug/36_data_flows§1.2`, `edk2/ovmfpkg/*` (read in full by `docs/windows-guest-plan.md`). `tianocore_docs` prefix `edk2/` (45 documents) lists no OVMF platform-contract page.
- **msdocs**: read `hyperv-generation§whats-the-difference-in-device-support` and `§windows-guest-operating-system-support` (ms.date 2025-06-18); the search for Windows partition layout, Setup driver loading and Windows ACPI requirements returned only unrelated pages (certificate stores, policy CSP, Active Directory), so those are **no source in catalogue**.
- **virtio**: hits only: `virtio-1.4§4.1.2`, `§4.1.2.1`, `§4.1.2.2`, `§5.2.6`, `§5.8.6`, `pci-ids#af4-vendor-id`.
- **usb**: hit only: `device-class-definition-hid-111§F.3`, `§B`, `§4.2`, `§F.5`. **ecma**: hits only: `ecma:119@6` (ISO 9660), `ecma:167@3` (volume and file structure, UDF), front matter.
- **This repository**: `AGENTS.md`; `docs/windows-guest-services-plan.md` (sections 7 to 11), `docs/windows-guest-plan.md` (whole), `docs/windows-vmbus-needs.md` (sections 0, 3, 4), `docs/hurd-plan.md` (sections 0 and 9 to the end, for the ladder and rows style), headings of `docs/architecture-review-2026-12-19.md`, `docs/vmbus-storage-plan.md` and `docs/graphics-plan.md` plus the "Milestone 1" and "Storvsc stage 2 guest result" sections; the file lists and module headers of `crates/hvworker-vm`, `-chipset`, `-virtio`, `-pci`, `-boot`; the `ata.rs` header; `ROADMAP.md` lines naming the chipset, hurd and win rows.
- **Not read**: the TLFS, any EDK II platform source, any Windows loader behaviour, ACPI §4.8 and §5.2.10, the PCI Firmware Specification, the SMBIOS specification, any AHCI, ATA, NVMe, i8042, xHCI, VGA or El Torito specification (none is served).
- Nothing was run, built, downloaded or copied; no file other than this one was written.
