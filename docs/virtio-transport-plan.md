# Plan: how a virtio device reaches the Linux guest (transport options)

Written 2026-12-19. A research note. Nothing here was run: no partition, no VM, no Hyper-V script, no download. It compares three
ways to attach `hvworker-virtio` devices to the Linux guest that already boots (`crates/hvworker-sys/tests/linux.rs`, the
`hvworker-vm` runner), recommends one, and leaves the owner decisions open (section 8).

## 0. How to read the claims

Every claim carries one of these tags. A claim without a tag is a statement about this repository or a design choice.

| Tag | Meaning |
|---|---|
| `[src: ref]` | read in a catalogue source on 2026-12-19: `virtio:virtio-1.4§...` through `virtio_read`, `uefi:acpi-6.6§...` through `uefi_read` |
| `[hdr: file:line]` | read in the Windows SDK 10.0.26100.0 header, `C:\Program Files (x86)\Windows Kits\10\Include\10.0.26100.0\um\` (`WinHvPlatform.h`, `WinHvPlatformDefs.h`, `WinHvEmulation.h`), read-only. The assignment named a `D:` path; the headers are on `C:` (as `docs/sources.md` S9 says) |
| `[cfg]` | read in the embedded configuration (`IKCFG_ST`) of the host WSL kernel `C:\Program Files\WSL\tools\kernel` (6.6.87.2), decompressed in memory on 2026-12-19; scratch copies were written outside the repository only |
| `[img]` | a string was found in the decompressed kernel image. It shows the string exists in the binary; it says nothing about when the code runs |
| `[repo]` | read in this repository at the time of writing |
| `[unc]` | **unconfirmed**: from the author's general knowledge or inferred, no source read. Numbered `U1`..`U16` in section 7 |

The `primarysource` `linuxdoc` collection is **not served** in this session (`primarysource_collections`, 2026-12-19: not in the
served list, and `kconfig` is not served either). So no statement about what a Linux driver does is `[src]`; where this note says
what Linux does it is `[img]` or `[unc]`. The PCI Local Bus and PCI Firmware specifications and the Intel SDM are not in the
catalogue either.

## 1. The facts everything else rests on

**The guest today** `[repo]`: `crates/hvworker-boot/src/acpi.rs` builds RSDP, XSDT, FADT, MADT and a DSDT. The FADT sets
`HW_REDUCED_ACPI`; the MADT has flags 0 and one Processor Local APIC entry per CPU and **no I/O APIC entry**; the DSDT holds only
`\_SB_.VMBS` (`_HID "VMBus"`, `_UID 0`, empty `_CRS`). `docs/linux-guest-plan.md` records that the kernel prints
`No IOAPIC entries present` and `PCI: Fatal: No config space access function found`. `PortBus` (`hvworker-vm/src/bus.rs`) answers
only 0x3F8, 0x42/0x43/0x61 and 0x70/0x71; any other port reads as all ones and drops writes, so 0xCF8/0xCFC are unanswered.
`Vm::run_loop` handles three exits (I/O port, hypercall, halt); anything else, including a memory-access exit, ends the run as
`Ending::Unhandled`. `hvworker-sys` has no `WHvRequestInterrupt`; its only injection paths are `post_synic_message` and
`signal_synic_event`.

**The host kernel configuration** `[cfg]` (read from the IKCFG of the kernel image, 2026-12-19). This answers two open items and
corrects one detail of `docs/linux-guest-plan.md`.

| Symbol | Value | Why it matters here |
|---|---|---|
| `CONFIG_PCI_MMCONFIG` | `y` | ECAM is compiled in. The plan said "unknown"; it is answered |
| `CONFIG_PCI_DIRECT` | `y` | configuration mechanism #1 (0xCF8/0xCFC) is compiled in |
| `CONFIG_PCI`, `PCI_MSI`, `GENERIC_MSI_IRQ`, `PCI_QUIRKS` | `y` | PCI and MSI/MSI-X support are built in |
| `CONFIG_X86_IO_APIC`, `X86_LOCAL_APIC`, `X86_X2APIC` | `y` | the kernel can use an I/O APIC if the MADT declares one |
| `CONFIG_ACPI_REDUCED_HARDWARE_ONLY` | not set | the kernel is not built reduced-hardware-only |
| `CONFIG_PCI_HYPERV`, `HYPERV_IOMMU`, `IRQ_REMAP` | `y` | Hyper-V vPCI and IRQ-remap code is present; its effect on native MSI is unconfirmed (U10) |
| `CONFIG_VIRTIO_MMIO` | `y` | virtio-mmio driver built in |
| `CONFIG_VIRTIO_MMIO_CMDLINE_DEVICES` | not set | no `virtio_mmio.device=`; the string `virtio_mmio.device` is also absent from the image `[img]` |
| `CONFIG_VIRTIO_PCI`, `VIRTIO_PCI_LEGACY` | `y`, `y` | virtio-pci with the legacy interface built in |
| `CONFIG_VIRTIO_CONSOLE`, `VIRTIO_BALLOON`, `VIRTIO_NET`, `VIRTIO_FS`, `SCSI_VIRTIO`, `NET_9P_VIRTIO` | `y` | these guest drivers are built in |
| `CONFIG_HW_RANDOM_VIRTIO`, `VIRTIO_BLK`, `VIRTIO_VSOCKETS`, `CRYPTO_DEV_VIRTIO`, `VIRTIO_MEM` | `m` | **module only**; `HW_RANDOM` itself is `y` |
| `CONFIG_MODULES` | `y` | modules exist, but they live on `modules.vhd` (an ext4 image); our own initramfs carries none |

The consequence for any option: **the entropy device has no built-in guest driver** (`HW_RANDOM_VIRTIO=m`, and the image has no
`virtio_rng` string `[img]`). The existing `RngDevice` proves the device model in memory, but a partition test that waits for the
guest to use it would need a module we do not have. Section 6 picks a different device for the partition proof.

**The virtio spec, as it bears on the choice**

- MMIO has no discovery: "the guest OS will need to know the location of the registers and interrupt(s) used"
  `[src: virtio:virtio-1.4§4.2.1]`. The device uses "a single, dedicated interrupt signal, which is asserted when at least one of
  the bits ... of InterruptStatus is set" `[src: virtio:virtio-1.4§4.2.3.4]`: a level, with a read of InterruptStatus and a write
  of InterruptACK per interrupt.
- PCI discovery: vendor 0x1AF4, device ID 0x1040 plus the virtio device ID for a non-transitional device
  `[src: virtio:virtio-1.4§4.1.2, §4.1.2.1]`; entropy is device ID 4 `[src: virtio:virtio-1.4§5]`, so 0x1044.
- Layout is found through vendor-specific capabilities (cap_vndr 0x09; cfg_type 1 common, 2 notify, 3 ISR, 4 device, 5 PCI cfg
  access) and each structure lives at `bar`/`offset`/`length` `[src: virtio:virtio-1.4§4.1.4]`. A BAR "can map Memory Space or I/O
  Space" and the spec's own note describes a device offering the notify structure in an I/O BAR first and a memory BAR second
  `[src: virtio:virtio-1.4§4.1.4]`. Notify address is `cap.offset + queue_notify_off * notify_off_multiplier`
  `[src: virtio:virtio-1.4§4.1.4.4]`. The common configuration structure carries `config_msix_vector` and `queue_msix_vector`
  `[src: virtio:virtio-1.4§4.1.4.3]`.
- With MSI-X enabled "the ISR Status is unused"; the driver maps each event to a vector by writing the MSI-X table entry number and
  reads it back (`NO_VECTOR` 0xFFFF means failure); a device SHOULD support at least 2 vectors
  `[src: virtio:virtio-1.4§4.1.5.1.2, §4.1.5.1.2.1, §4.1.5.1.2.2]`. A used-buffer notification is "request the appropriate MSI-X
  interrupt message" for `queue_msix_vector` `[src: virtio:virtio-1.4§4.1.5.3]`.
- Legacy (transitional) PCI: BAR0 in I/O space, no virtio capabilities, only feature bits 0 to 31, queue address in pages,
  with the MSI-X fields inserted after the header only when MSI-X is enabled
  `[src: virtio:virtio-1.4§4.1.5.1.1.1, §4.1.4.10]`.

**What WHP offers** (all `[hdr]`; the Learn pages for these calls were not read in this session, see U6)

- Local APIC: `WHvPartitionPropertyCodeLocalApicEmulationMode = 0x00001005` (WinHvPlatformDefs.h:2228), modes None, XApic, X2Apic
  (:2705-2709), capability bit `LocalApicEmulation` (:1449). The partition already runs xApic emulation `[repo]`.
- **Interrupt injection**: `WHvRequestInterrupt(Partition, const WHV_INTERRUPT_CONTROL*, UINT32 InterruptControlSize)`
  (WinHvPlatform.h:247-252). On x64 `WHV_INTERRUPT_CONTROL` is 16 bytes (WinHvPlatformDefs.h:3464-3475): `Type:8`
  (`Fixed`=0, `LowestPriority`=1, `Nmi`=4, `Init`=5, `Sipi`=6, `LocalInt1`=9; :3442-3450), `DestinationMode:4`
  (`Physical`, `Logical`; :3452-3456), `TriggerMode:4` (`Edge`, `Level`; :3458-3462), `TargetVtl:8`, 40 reserved bits, then
  `UINT32 Destination` and `UINT32 Vector` (:3471-3472). So an MSI is one call: vector, destination, delivery type and trigger
  mode are plain fields. The same name has a different 32-byte layout under `_ARM64_` (:3504-3515), irrelevant here.
- There is **no external-interrupt (ExtINT) type** in `WHV_INTERRUPT_TYPE` (:3442-3450; `LocalInt1` is LINT1). A legacy 8259 would
  have to use the pending-event register: `WHV_X64_PENDING_EXT_INT_EVENT` with `EventType = WHvX64PendingEventExtInt (5)` and an
  8-bit vector (:996, :1021-1033), registers `WHvRegisterPendingEvent` (:314) and the deliverability-notification register
  (:316, struct :1194-1199), and the exit `WHvRunVpExitReasonX64InterruptWindow` (:2815).
- **Memory-access exit**: `WHvRunVpExitReasonMemoryAccess = 0x1` (:2810), union member `MemoryAccess` (:3403). The context
  (:2927-2942, 40 bytes) holds `InstructionByteCount`, `InstructionBytes[16]`, `AccessInfo` (`AccessType` 2 bits read/write/execute
  :2916 and :2483-2488, `GpaUnmapped` :2917, `GvaValid`), `Gpa` and `Gva`. **It holds no data value**: for a store the value and for
  a load the destination register come from decoding the instruction bytes. `WinHvEmulation.h` offers the decoder as a separate
  API: `WHvEmulatorCreateEmulator` (:137) and `WHvEmulatorTryMmioEmulation` (:160) with port and memory callbacks.
- **Level-triggered EOI**: `WHvRunVpExitReasonX64ApicEoi = 0x9` (:2817), context `WHV_X64_APIC_EOI_CONTEXT { UINT32
  InterruptVector }` "caused by an APIC EOI of a level-triggered interrupt" (:3264-3273). It sits among the "standard exits"; no
  property in `WHV_EXTENDED_VM_EXITS` (:1479-1513) enables it, so whether it arrives by default is U5.
- **Kick without an exit** (a later optimisation): doorbell and trigger objects exist: `WHV_DOORBELL_MATCH_DATA` (:3519-3529),
  `WHvRegisterPartitionDoorbellEvent` (WinHvPlatform.h:348-352, marked deprecated in favour of `WHvCreateNotificationPort` :608),
  `WHvCreateTrigger` (:580) with `WHV_TRIGGER_TYPE` `Interrupt`, `SynicEvent`, `DeviceInterrupt` (WinHvPlatformDefs.h:4206-4213);
  the `DeviceInterrupt` parameters carry `LogicalDeviceId`, `MsiAddress` and `MsiData` (:4223-4228). What they require is U14.
- `VirtualPciDeviceSupport` (:1462) and `WHvCreateVpciDevice` and friends (:4053 onward) exist; they were not evaluated, see U14.

## 2. The interrupt problem in one paragraph

The guest has local APICs and nothing else `[repo]`. A device interrupt can reach a local APIC in exactly three ways: (a) a
**wired line** through an I/O APIC, which the MADT must declare `[src: uefi:acpi-6.6§5.2.12.3]` and which we would have to emulate;
(b) a **message** (MSI/MSI-X) that the device writes, which we turn into `WHvRequestInterrupt` ourselves; (c) a **legacy 8259**
through ExtINT, which WHP's `WHvRequestInterrupt` cannot express. ACPI says an `Interrupt` resource without a `ResourceSource`
"identif[ies] Global System Interrupts ... [that] target the main interrupt controller described in the MADT"
`[src: uefi:acpi-6.6§19.6.65]`, and that in the 8259 model "only interrupt number values of 0-15 will be used"
`[src: uefi:acpi-6.6§6.4.3.6]`. Options A, B and C below are (a), (b) and (c).

## 3. Option A: virtio-mmio, discovered through an ACPI device, interrupt through an emulated I/O APIC

**Idea.** Keep `MmioDevice` as the transport. Describe each device as an ACPI device with a memory range and an interrupt, add one
I/O APIC to the MADT and emulate it.

**Guest-visible requirements**

- A virtio-mmio window per device: 0x200 bytes covers the registers and a small config space (`MmioDevice` uses 0x100 for the
  registers and the config space after it `[repo]`; the window length is the device's choice) placed outside RAM and outside
  the e820 RAM entries. Where the existing boot plan leaves holes is not read here (U11).
- An I/O APIC at a physical address (conventionally 0xFEC00000, U2) with indirect IOREGSEL/IOWIN registers and a redirection
  table; the MADT entry gives its address and its Global System Interrupt base
  `[src: uefi:acpi-6.6§5.2.12.3]`.
- The device interrupt as a **level** line, since virtio-mmio asserts while InterruptStatus is non-zero
  `[src: virtio:virtio-1.4§4.2.3.4]`.

**ACPI / AML to add** (describe only)

- MADT: one I/O APIC structure, type 1, length 12, I/O APIC ID, 32-bit address, GSI base
  `[src: uefi:acpi-6.6§5.2.12.3]`; MADT length grows by 12; the checksum is recomputed. ISA interrupts are assumed identity-mapped
  into the first I/O APIC inputs, so no Interrupt Source Override is needed unless an ISA line differs
  `[src: uefi:acpi-6.6§5.2.12.5]`. Whether to also set PCAT_COMPAT stays 0 (`[src: uefi:acpi-6.6§5.2.12]` defines it as "the system
  also has a PC-AT-compatible dual-8259"; we would have none).
- DSDT: per device a `Device` under `\_SB_` with `_HID`, `_UID`, and a `_CRS` buffer holding one 32-bit Fixed Memory Range
  descriptor (large item 0x86, length 9: base and length, read/write) `[src: uefi:acpi-6.6§6.4.3.4]` and one Extended Interrupt
  descriptor (large item 0x89: consumer, level-triggered, active-high, exclusive, one GSI) `[src: uefi:acpi-6.6§6.4.3.6]`, then
  the end tag.
- **What `_HID` the kernel matches**: the id table of the virtio-mmio platform driver is not readable in any source available
  here. The decompressed image contains the string `LNRO0005` exactly once, in a zero-padded region shaped like an id table
  followed by an empty terminator, and the strings `virtio-mmio`, `Wrong magic value 0x%08lx!` and
  `New virtio-mmio devices (version 2) must provide VIRTIO_F_VERSION_1` `[img]`. It is **inferred, unconfirmed** that
  `LNRO0005` is that table's entry and that the driver needs only one memory and one interrupt resource (U1). `PNP0A08`,
  `PNP0A03`, `ACPI0004` and `PNP0A05` are also present as strings and are not related to this option.
- AML size: the current builder encodes only one-byte package lengths ("every package length here is below 64"). A device with a
  `_CRS` of about 35 bytes pushes the scope past 63, so the builder needs the multi-byte PkgLength form
  `[src: uefi:acpi-6.6§20.2.4]` (lead byte bits 7-6 give the count of following bytes, 1 to 3).

**Exits that will occur**

- Memory-access exits (0x1) for every register access of the window: the probe reads (MagicValue, Version, DeviceID, VendorID,
  DeviceFeatures with selector writes), status writes, queue setup writes, QueueNotify, and per interrupt one InterruptStatus read
  plus one InterruptACK write. Roughly three to four dozen exits at probe, then two to three per request.
- Memory-access exits for the I/O APIC: each redirection entry is written as two 32-bit halves through IOREGSEL/IOWIN, so four
  exits per entry programmed, plus the exits for reading version and ID. Writes to the I/O APIC EOI register on a level line are
  U5/U2 territory.
- No exit for the interrupt itself: `WHvRequestInterrupt` is a host call.
- Possibly `WHvRunVpExitReasonX64ApicEoi` for level interrupts (U5).

**Host code needed beyond `hvworker-virtio`**

1. `hvworker-sys`: `WHvRequestInterrupt` and the 16-byte control struct (the `unsafe` stays in that crate).
2. A memory-access exit path: a decoded `(gpa, size, read/write, value)` access routed by an address-range table. Either the
   `WinHvEmulation` API through callbacks (extern "system" function pointers, again `unsafe` in `hvworker-sys`) or an own decoder
   for a few `mov` forms (U12). This part is shared by option B.
3. An I/O APIC model (pure: register file, redirection table with mask/vector/delivery/trigger/polarity, `assert(line)` /
   `deassert(line)` returning an interrupt request, level-retrigger logic) and its glue.
4. ACPI additions above; the `RngDevice` (or the chosen device) wrapped in a router entry that turns
   `MmioDevice::interrupt_pending` into assert/deassert of its line.

**Test plan** (in-memory tests plus one ignored partition test)

- In-memory: AML bytes for the new device (lengths, descriptor bytes, multi-byte PkgLength; same style as the existing
  `acpi.rs` tests); MADT length `44 + 8n + 12` and the I/O APIC entry fields; the I/O APIC register file (indirect access,
  mask bit, vector, trigger, edge versus level, re-fire on unmask while asserted); the router (width and alignment, unmapped
  address reads as all ones); the instruction decoder or the emulator callback adapter on canned instruction bytes; the existing
  test driver (`hvworker-virtio`) running behind the router with a recording "interrupt sink" instead of `WHvRequestInterrupt`.
- One ignored partition test: boot with the new tables and assert that the guest (i) leaves `No IOAPIC entries present` out of
  the log, (ii) reads MagicValue/DeviceID of the window and writes Status with ACKNOWLEDGE (U13), and (iii) still completes the
  existing heartbeat exchange (regression of the VMBus path). A used-buffer interrupt is observable only through a device whose
  guest driver is built in (section 6).

**Risks**

- It changes the whole guest's interrupt model, not just one device: the kernel will switch from the PIC to the I/O APIC for the
  timer too. The image contains `IO-APIC + timer doesn't work!  Boot with apic=debug...` and the option `no_timer_check` `[img]`;
  our guest has no PIT tick source (recorded in `docs/linux-guest-plan.md`), so this check failing is a real risk and the boot
  that works today could stop working (U3).
- The level line needs re-delivery semantics we implement ourselves; a wrong model shows as an interrupt storm or a lost
  completion (U5).
- Every device repeats the ACPI device and a window; there is no enumeration.
- `_HID` and resources are inferred (U1).

## 4. Option B: virtio-pci, configuration mechanism #1, MSI-X

**Idea.** Present a PCI host bridge and bus 0 with virtio functions. The guest finds devices by scanning configuration space and
learns, from the MSI-X table it writes, which vector and which APIC to interrupt. No I/O APIC and no change to the interrupt model
of the rest of the guest. (A pure PCI model, `crates/hvworker-pci`, was an untracked directory in the working tree at the time of
writing; it was not part of this reading beyond the first lines of its `lib.rs`, which describe mechanism #1, ECAM, BARs and
MSI-X as a pure model.)

**Guest-visible requirements**

- Configuration mechanism #1: a 32-bit write to port 0xCF8 selects bus/device/function/register, then 8/16/32-bit accesses to
  0xCFC..0xCFF read and write the register (layout from the PCI Local Bus specification, not in the catalogue: U8). The kernel
  has `CONFIG_PCI_DIRECT=y` `[cfg]` and the string `PCI: Using configuration type %d for base access` `[img]`.
- A type-0 function with vendor 0x1AF4 and device ID 0x1040 + virtio ID, a capability list holding the virtio capabilities
  (cfg_type 1, 2, 3 and 4 at least) and an MSI-X capability `[src: virtio:virtio-1.4§4.1.2, §4.1.4]`, BARs whose sizes the guest
  probes, and a table size of at least 2 vectors for the device `[src: virtio:virtio-1.4§4.1.5.1.2.1]`. Memory-space BARs
  carry the virtio structures, the MSI-X table and PBA; the MSI-X table is a memory-BAR structure (U8).
- The virtio-pci register model: common configuration (`virtio_pci_common_cfg`: feature selects, status, queue select/size/enable,
  three 64-bit queue addresses, `config_msix_vector`, `queue_msix_vector`), a notify area, a one-byte ISR (unused under MSI-X) and
  the device-specific configuration `[src: virtio:virtio-1.4§4.1.4.3, §4.1.4.4, §4.1.5.1.2]`. This is a sibling of `MmioDevice`
  that shares the feature, status and queue logic and differs in register layout and in interrupt delivery.
- BAR windows outside RAM; either pre-programmed BARs (as firmware would leave them) or the guest allocates them from the
  host-bridge windows. Which the kernel does is U11.

**ACPI / AML to add** (describe only)

- A host bridge device under `\_SB_`. ACPI 6.6 shows a PCI host bridge as `_HID EISAID("PNP0A03")` with `_ADR`, `_SEG` and `_BBN`
  `[src: uefi:acpi-6.6§6.5.6]`, and a PCIe/CXL bridge with `_CID EISAID("PNP0A08")` plus "standard PCIe methods like `_BBN`, `_CRS`"
  and `_OSC` `[src: uefi:acpi-6.6§6.5.11]`. What `PNP0A08` formally means is defined in the PCI Firmware Specification, which was
  not read (U9). Both strings exist in the kernel image `[img]`. So: `_HID PNP0A08`, `_CID PNP0A03` (or the reverse), `_UID 0`,
  `_SEG 0` (omitting it means segment 0 `[src: uefi:acpi-6.6§6.5.6]`), `_BBN 0` (the base bus number, "the lower 8 bits"
  `[src: uefi:acpi-6.6§6.5.5]`).
- Its `_CRS`: a bus-number range (`WordBusNumber`, 16-bit bus-number descriptor `[src: uefi:acpi-6.6§19.6.151]`, for example bus
  0 to 0 or 0 to 255), and memory windows for the BARs (Word/DWord/QWord address-space descriptors, ResourceProducer; the
  `DWordSpace` macro is `[src: uefi:acpi-6.6§19.6.37]`), optionally an I/O window. Whether the kernel needs the I/O window or a
  `_OSC` method is U9.
- No `_PRT` is needed if every function uses MSI-X only and reports no INTx pin (U9, U10).
- **MCFG / ECAM is not required to enumerate**: MCFG is "not defined in the ACPI specification" `[src: uefi:acpi-6.6§21.1]`
  (its layout is in the PCI Firmware Specification, not read), and virtio-pci needs nothing above offset 0xFF of configuration
  space. The kernel has `PCI_MMCONFIG=y` `[cfg]` and contains the strings `MCFG`, `PCI: MMCONFIG at %pR reserved as %s` and
  `PCI: not using MMCONFIG` `[img]`, so an MCFG table would be honoured if present. Add it only if a later device needs
  extended capabilities (owner decision O6). Whether the kernel scans bus 0 with mechanism #1 and no MCFG when a PCI host bridge
  is present in the namespace is U9.
- AML size: the multi-byte PkgLength form again `[src: uefi:acpi-6.6§20.2.4]`.

**Exits that will occur**

- I/O-port exits (reason 0x2, already handled by `PortBus`): one pair per configuration access (CF8 write, CFC access); a bus scan
  of 32 slots with a few registers each is a few hundred exits, once; probing three BARs is six more accesses each.
- Memory-access exits for the BAR regions: common configuration (probe), notify (**every** kick), ISR (not read under MSI-X),
  device configuration, and the MSI-X table (written once per vector, plus the MSI-X enable write in config space, which is an
  I/O-port access). Same decoder requirement as option A (shared host code item 2).
- **No exit for the interrupt and none for the ISR/ACK** that option A pays per request: MSI-X ISR is unused
  `[src: virtio:virtio-1.4§4.1.5.1.2]`, and the host calls `WHvRequestInterrupt` with the vector from the table entry.

**MSI to `WHvRequestInterrupt`.** The guest writes an address/data pair into the MSI-X table entry mapped to a queue. At
completion the host builds `WHV_INTERRUPT_CONTROL` `[hdr: WinHvPlatformDefs.h:3464-3475]`: `Type` Fixed (or LowestPriority if the
address asks for redirection), `DestinationMode` from the address, `TriggerMode` Edge, `Destination` the APIC ID, `Vector` the low
byte of the data. The bit layout of the x86 MSI address and data is architecture (Intel SDM), **not read** (U7). Masked entries
and the pending-bit array need handling (U8).

**Host code needed beyond `hvworker-virtio`**

1. `hvworker-sys`: `WHvRequestInterrupt` (as option A, item 1).
2. The memory-access exit path (as option A, item 2).
3. Routing of ports 0xCF8..0xCFF to the PCI model in `PortBus` (the existing `claims` pattern).
4. A PCI function model (config space, BAR probing and decode, capability list, MSI-X table/PBA): the pure model in
   `crates/hvworker-pci` covers this; its fitness is for its owner to state.
5. A virtio-pci register wrapper over `Queue`/the device trait of `hvworker-virtio`, and the interrupt step that turns a pending
   used-buffer event into an MSI.
6. The ACPI additions above.

**Test plan**

- In-memory: AML for the host bridge (bytes, lengths, descriptor fields); a config-space scan test (mechanism #1 sequence
  against the function model: vendor/device read, BAR sizing by all-ones write, capability walk to the virtio capabilities,
  MSI-X enable); the virtio-pci register wrapper driven by the existing test driver (feature negotiation with VERSION_1,
  queue setup, notify, used-buffer to an MSI recorded by a sink); MSI message to `WHV_INTERRUPT_CONTROL` conversion on fixed
  vectors; masked-entry behaviour; the decoder on canned instruction bytes; `PortBus` claims 0xCF8..0xCFF.
- One ignored partition test, in two assertions of increasing strength: (1) with the PCI host bridge in the DSDT and one
  function, the serial log shows `PCI host bridge to bus` and `[%04x:%04x] type %02x class %#08x` lines `[img]`
  (the format strings exist; the exact lines are U9) and the host sees the guest read the function's IDs; this needs no virtio
  driver and no MSI. (2) With a built-in-driver device (section 6), the host sees the guest write the MSI-X table and the
  `queue_msix_vector` fields and, after a host-raised event, the guest's response. Keep (1) as the cheap probe that precedes
  any further building.

**Risks**

- The whole option depends on the kernel enabling MSI-X with no I/O APIC and no `_PRT` (U10). The kernel does contain the Hyper-V
  IRQ-remap and vPCI code `[cfg]`, which may alter MSI domain selection in a Hyper-V guest (U10). The one cheap probe in
  section 6 answers this before the larger work.
- Configuration-space details (BAR probing, capability pointers, command register, MSI-X table offset/BIR encoding) come from a
  specification not in the catalogue; every constant must be read from a source before use (U8; `hvworker-pci` records its own
  sources in its README).
- BAR placement and e820 (U11).
- A new register model beside the MMIO one (more code than option A for the transport itself), repaid by enumeration: later
  devices (console, blk, vsock) are only new functions.

## 5. Option C: smaller alternatives

**C1. `virtio_mmio.device=` on the kernel command line.** Not available. `CONFIG_VIRTIO_MMIO_CMDLINE_DEVICES` is not set
`[cfg]` and the string `virtio_mmio.device` is not in the image `[img]`. Dead end with this kernel; it would work with a kernel
we build, which this project does not (`docs/linux-guest-plan.md`: the WSL kernel is used read-only).

**C2. virtio-mmio via ACPI over the legacy 8259 model (no I/O APIC, no MSI).** The ACPI text supports it: in the 8259 model GSIs
0 to 15 map to the PIC IRQs `[src: uefi:acpi-6.6§5.2.13, §5.2.12.4]` and an Extended Interrupt descriptor carries one
`[src: uefi:acpi-6.6§6.4.3.6]`. Host code: a dual 8259 on ports 0x20/0x21/0xA0/0xA1 (ICW1 to ICW4, masks, EOI) and delivery
through the pending-event register as an external interrupt, with interrupt-window management
`[hdr: WinHvPlatformDefs.h:996, 1021-1033, 2815]` because `WHvRequestInterrupt` has no ExtINT type
`[hdr: WinHvPlatformDefs.h:3442-3450]`. Unknowns that decide it: whether WHP accepts a pending ExtInt while it emulates the local
APIC, whether the kernel programs LINT0 as ExtINT in a `HW_REDUCED_ACPI` guest with `PCAT_COMPAT` 0, and whether the Hyper-V
platform code leaves the legacy PIC enabled (U4). Smallest conceptually, most unknowns. It also gives each device its own ISA
IRQ (only 16, and the ones the guest already uses are taken). Not recommended.

**C3. virtio-pci with the virtio structures in I/O-space BARs.** The spec allows a BAR to map I/O space and shows a device offering
its notify structure there `[src: virtio:virtio-1.4§4.1.4]`. All common-configuration, notify, ISR and device-config accesses
would then be I/O-port exits that `PortBus` already decodes, with no instruction decoder on the data path. The MSI-X table still
lives in a memory BAR (U8), so the decoder is only avoided if MSI-X is dropped, and then interrupts need INTx and an I/O APIC
(option A's problem). Whether the Linux driver accepts I/O BARs for modern structures is unconfirmed (U15). A possible later
optimisation, or a stepping stone for the probe in section 6, not a transport by itself.

**C4. Legacy virtio-pci (transitional, I/O BAR0, no capabilities).** `CONFIG_VIRTIO_PCI_LEGACY=y` `[cfg]`. Legacy has only
feature bits 0 to 31 and no VERSION_1 `[src: virtio:virtio-1.4§4.1.4.10]`, while `MmioDevice` always offers VERSION_1 and the
spec says a device MUST (`virtio:virtio-1.4§6.2`, cited by `mmio.rs` and not re-read here). Interrupts have the same problem as C3. Only useful as
a decoder-free enumeration probe; not worth a second register model.

**C5. Skip virtio for the first devices.** The guest already has built-in VMBus drivers (`HYPERV_STORAGE`, `HYPERV_NET`,
`HYPERV_VSOCKETS` `[cfg]`) and `hvworker-vmbus`/`hvworker-vm` already offer channels, exchange rings and signal events
(`docs/linux-guest-plan.md`). Virtio is worth its transport cost only for devices where the VMBus device model is the larger job;
that is an owner call (O1).

## 6. Recommendation and the first proof

1. **Recommended: option B** (virtio-pci modern, memory BARs, MSI-X only, configuration mechanism #1, no MCFG initially). The reason
   is the interrupt: an MSI is a message the guest programs and one `WHvRequestInterrupt` call delivers `[hdr]`, so the I/O APIC
   and its effect on the timer check never enter the guest (`IO-APIC + timer doesn't work!` `[img]`, U3) and no per-interrupt
   ISR/ACK exits occur.
2. **Option A is the fallback**, chosen only if the cheap probe below shows the kernel will not use MSI-X without an I/O APIC
   (U10). Its transport is already written (`MmioDevice`), which is its one advantage; its interrupt model is its cost.
3. **Shared first work (either option), no VM needed**: `WHvRequestInterrupt` in `hvworker-sys`; the memory-access exit path
   with its decoder or emulator adapter; the AML builder with multi-byte PkgLength; each with in-memory tests.
4. **The partition proof must use a built-in guest driver**, not entropy (`HW_RANDOM_VIRTIO=m`). Candidates with built-in drivers
   `[cfg]`: `VIRTIO_BALLOON` (a config-change interrupt is the whole story: the host raises it and the guest writes back
   `actual`), `VIRTIO_CONSOLE`. What each driver does at probe is not read (U13). Choose one in O4.
5. **First probe, smallest, before any virtio code**: boot with only the PCI host bridge and one inert type-0 function (IDs 0x1AF4
   and 0x1044, no capabilities needed to be listed) and read the serial log: it shows whether bus 0 is scanned without MCFG and
   whether the function is seen. Then add the capabilities and MSI-X to learn whether MSI-X can be enabled with no I/O APIC.

## 7. Unconfirmed claims

| # | Claim not confirmed | How to confirm |
|---|---|---|
| U1 | That `LNRO0005` is the ACPI id of the Linux virtio-mmio driver, and the resources it needs (one memory range, one interrupt; whether `_CCA` or `_DSD` is needed). Only the string and an id-table-shaped region were seen `[img]` | `linuxdoc` (not served), the driver source, or one partition boot |
| U2 | The conventional I/O APIC address 0xFEC00000, the choice of GSI base and GSI number for devices, and that Linux maps a `_CRS` GSI through an I/O APIC with level/active-high flags | ACPI/MP specifications, partition boot |
| U3 | That adding an I/O APIC makes the kernel run its timer check and fail without a PIT tick; that `no_timer_check` (string present `[img]`) cures it | partition boot |
| U4 | The 8259 route: kernel PIC use in a reduced-hardware guest with `PCAT_COMPAT` 0; Hyper-V platform code leaving the PIC on; WHP accepting a pending ExtInt with local-APIC emulation | partition boot, WHP Learn pages |
| U5 | Whether `WHvRunVpExitReasonX64ApicEoi` arrives by default (the header lists it among standard exits, `:2817`, and no enabling property was found); how a level interrupt requested through `WHvRequestInterrupt` is retriggered | WHP Learn pages, small partition test |
| U6 | `WHvRequestInterrupt` semantics beyond the header: `Destination` meaning (APIC ID in xApic mode), required partition setup, thread rules, error HRESULTs. The Learn page was not read here | Learn page for `WHvRequestInterrupt`, one test |
| U7 | The x86 MSI address and data bit layout (destination ID, redirection hint, destination mode, vector, trigger) | Intel SDM |
| U8 | All PCI facts: mechanism #1 layout, type-0 header, BAR probing, capability list, MSI-X capability and table/PBA layout, MSI-X table in a memory BAR, interrupt-pin 0 for no INTx | PCI Local Bus Specification, `pci_regs.h` (see `hvworker-pci` README for how it was read) |
| U9 | `PNP0A08`/`PNP0A03` formal meaning and what the kernel needs in `_CRS`, `_OSC`, `_PRT`; the MCFG layout; whether the kernel scans bus 0 by mechanism #1 without MCFG; the exact enumeration log lines | PCI Firmware Specification, `linuxdoc`, partition boot |
| U10 | That the Linux kernel enables MSI/MSI-X with no I/O APIC, with `HYPERV_IOMMU`, `IRQ_REMAP` and `PCI_HYPERV` built in, and that INTx is not needed | partition boot (the probe in section 6) |
| U11 | Whether the kernel keeps pre-programmed BARs or reassigns them; where the boot plan's e820 leaves holes for windows | `hvworker-boot` e820 code (not read in detail), partition boot |
| U12 | That Linux's MMIO accessors use only decodable `mov` forms (so an own decoder is enough); that `WinHvEmulation` is present and usable on the host (the header declares it, the DLL was not checked) | read the DLL list on the host (read-only), canned-instruction tests |
| U13 | What the Linux virtio core and the built-in console/balloon drivers do at probe (does the core set ACKNOWLEDGE with no matching driver; what the balloon writes back) | `linuxdoc` or the driver source |
| U14 | Triggers, notification ports and VPCI calls (`WHvCreateTrigger`, `DeviceInterrupt` with MSI address/data, `WHvCreateVpciDevice`): what they do, what they need | WHP Learn pages |
| U15 | That the Linux virtio-pci driver accepts I/O-space BARs for the modern structures | driver source |
| U16 | That the kernel in use at run time is the one whose IKCFG was read (6.6.87.2, `[cfg]`); the file is the host's WSL kernel and may be updated | re-read before relying on it |

## 8. Open owner decisions

| # | Decision | Default if unanswered |
|---|---|---|
| O1 | Transport: A, B, or no virtio yet (C5) | B, after the probe |
| O2 | Whether an I/O APIC may be added to the guest at all (it affects the whole interrupt model) | no |
| O3 | Memory-access exit decoding: `WinHvEmulation` (Microsoft's DLL, on the host) or an own decoder | `WinHvEmulation`, pending U12 |
| O4 | Which device proves the transport in the partition: balloon, console, or a new device | balloon if its probe proves cheap (U13), else console |
| O5 | Whether to ship guest modules (not possible without reading `modules.vhd`) so entropy could be used | no |
| O6 | Whether to add an MCFG/ECAM window | not initially |
| O7 | Where the BAR/MMIO windows live relative to RAM and the e820 map | high, above 3 GiB, subject to U11 |
| O8 | Whether I/O-space BARs (C3) are an accepted later optimisation | later |
| O9 | Whether the kick moves to a doorbell/trigger object once the exit path works (U14) | later |
| O10 | Who owns `crates/hvworker-pci` and whether it is the PCI model for option B | the owner of that directory |

## 9. What was read, and how

- `AGENTS.md`, `PLAN.md`, `ROADMAP.md` (rows `src.virtio`, `guest.linux`), `docs/linux-guest-plan.md`, `docs/sources.md`,
  `crates/hvworker-boot/src/acpi.rs`, `crates/hvworker-virtio/src/*` (heads and public surface), `crates/hvworker-vm/src/bus.rs`
  and `vm.rs` (the run loop), `crates/hvworker-sys` (the list of exported calls), and the first lines of the untracked
  `crates/hvworker-pci/src/lib.rs`.
- `virtio_read` of `virtio:virtio-1.4§4.1.1`, `§4.1.2`, `§4.1.3`, `§4.1.4`, `§4.1.4.2`, `§4.1.4.4`, `§4.1.4.10`, `§4.1.5`, `§4.2`,
  `§4.2.2.2`, `§4.2.3.4`, `§5`. `uefi_read` of `uefi:acpi-6.6§5.2.12`, `§5.2.12.3`, `§5.2.12.4`, `§5.2.12.5`, `§5.2.13`,
  `§6.1`, `§6.4.3.4`, `§6.4.3.6`, `§6.5.5`, `§6.5.6`, `§6.5.11`, `§19.6.65`, `§19.6.151`, `§20.2.4`, `§21.1`. A `uefi_search` for
  `PNP0A08` found it only inside `§6.5.11`; `MCFG` only in `§21.1` and `§5.2.6`.
- The Windows SDK header lines cited above, with `grep -n` and `sed -n` over the three headers.
- The host kernel: the setup header's `payload_offset`/`payload_length` fields locate the gzip payload; it was decompressed in
  memory by a script in the session scratchpad, which wrote the embedded configuration and a copy of the image under the
  scratchpad (outside every repository) and searched them for the symbols and strings quoted. Nothing was written under
  `C:\Program Files\WSL` or into any repository, and the image copy was deleted afterwards.
- Not read: `linuxdoc` (not served), the PCI Local Bus and PCI Firmware specifications, the Intel SDM, the WHP Learn pages for
  `WHvRequestInterrupt`, triggers and the emulator, `modules.vhd`.
