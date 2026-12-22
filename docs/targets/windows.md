# Target: Windows guests

> Layering, the machine profile, dependency rules and the migration order are decided in `docs/architecture-layering-2026-12-20.md`; this document keeps its per-target content and defers those subjects to that note.

Written 2026-12-20 at HEAD 76797ae. **Phase 1 of a three-target organisation pass (Linux, Windows, legacy/BIOS with Hurd): a design and organisation note, documents only.** Nothing was run: no partition, no VM, no Hyper-V script, no download, no build, no Ghidra analysis, no source edit. It adds this one file and changes no ROADMAP row, no code and no other document. Sibling notes are `docs/targets/linux.md` and `docs/targets/legacy.md` (written in parallel; not edited here). Owner decisions (PLAN.md D1 to D7, W1 to W15, AR1 to AR11, O1 to O10, B-Q1 to B-Q11) stay with the owner; this note raises and orders them, it does not take them.

**The state in one paragraph.** Everything Windows in this repository is **from decompile; no Windows guest has run**. The VMM has, as opt-in profiles behind `--guest-dialect windows`, a Windows-shaped answer for each of: the integration components (offers, codecs, a host-policy engine), storvsc (a read-only disk), netvsc (validators, padding, media status), synthetic video and input, the hypercall table, two clock enlightenments, and a CLI to reach them. It has no way to *start* Windows: no firmware route, no boot disk Windows can be loaded from by firmware, no display or keyboard the loader can use, no interrupt delivery from a chipset model proven on a real guest, and a run envelope (256 MiB, 60 s, no disk) that cannot hold Windows. **The main blocker is the boot path, not the VMBus work.** Section 4 ranks the work; section 7 is a request for comment on how to lay the code out per target.

## 0. How to read the claims

| Tag | Meaning |
|---|---|
| **from decompile** | read in a Microsoft binary on this host, read-only, in place, through Ghidra, and recorded in a `docs/ghidra-*.md` or `docs/*-ghidra-2026-12-20.md` document. One Windows build (10.0.26100); says what the code does, not what a guest does at run time |
| **observed (Linux)** | seen on a real Linux guest and recorded (`docs/vmbus-observed.md`, ROADMAP `guest.linux`, `ic.guestcheck`). Says nothing about Windows |
| **sourced** | read through the `primarysource` catalogue; the earlier plans carry the refs and this note repeats none it did not re-read |
| **unconfirmed** | memory, inference, or a plan's claim not re-checked. Nothing in the catalogue describes Windows' demands on a VMM (no TLFS, VMBus, storvsc, netvsc or firmware-contract page; `docs/windows-vmbus-needs.md` section 1) |
| **not re-verified here** | a figure or commit id taken from a document or the ROADMAP of 2026-12-20, not re-run in this pass |

Sources read for this note: `AGENTS.md`, `README.md` (sections via the plans), `ROADMAP.md` (the `win.*`, `chipset.*`, `hv.*` and `tools.ghidra.*` rows), `docs/windows-guest-plan.md`, `docs/windows-guest-services-plan.md`, `docs/windows-boot-prerequisites.md`, `docs/windows-vmbus-needs.md` (section 6 and 7), `docs/enlightenment-matrix.md` (sections 0, 7 to 9), `docs/ic-host-side-ghidra-2026-12-20.md` (sections 5 to 9), `docs/netvsc-validator-ghidra-2026-12-20.md` (sections 4 and 8), `docs/windows-hypercalls-ghidra-2026-12-20.md` (sections 4 to 6), `docs/vss-codec-2026-12-20.md`. The other `docs/ghidra-*.md` findings were read only through those and the ROADMAP rows. The catalogue was not queried afresh: no protocol claim in this note is new.

## 1. What a Windows guest needs

Grouped as the guest meets them, in boot order. "Have" means exists in the tree; **a "have" is never "worked on a Windows guest"**.

### 1.1 Boot: firmware, or a loader the project does not have

Windows boots through UEFI on every version this project could target (Windows 11 is generation 2 only; the BIOS path needs an entire BIOS in the VMM and is the thing not to build: `docs/windows-boot-prerequisites.md` section 1.4, sourced to the Hyper-V generation page). The boot chain is: reset vector → EDK II-style firmware (DXE with its architectural protocols: timer, RTC, variable store, reset, metronome) → boot manager reads a GPT disk's ESP (`\EFI\BOOT\BOOTx64.EFI` default path) → Windows loader uses Graphics Output, memory map, ACPI RSDP from the configuration table → `ExitBootServices` → kernel with a loader block (all sourced to UEFI 2.11 and PI 1.10 in `docs/windows-boot-prerequisites.md` section 1.1 and 1.2).

What this asks of the VMM, and what is there:

| Need | Have | Gap |
|---|---|---|
| Firmware image mapped read-only below 4 GiB, vCPU started at the 16-bit reset vector | `Vm` starts 64-bit direct; full register set is settable (f04a54c); a 32-bit Multiboot entry ran on a real partition (268d98f) | No real-mode reset start, no read-only top-of-4-GiB mapping, WHP reset state unobserved (B2 of the boot note) |
| Non-volatile variable store, `GetTime` clock, `ResetSystem` path, a timer interrupt | `hvmkit-chipset::rtc` / `hpet` / `ioapic` / `pic` / `pit` exist and attach opt-in (`dev.chipset.attach`); FADT is hardware-reduced with a sleep-control register only | Store protocol is the firmware's and cannot be written before the firmware is chosen; no reset register; **no chipset interrupt has been delivered into a running guest** on this path (`chipset.ioapic-delivery`, `chipset.eoi-exit` open; PIT ticks reached a hand-assembled Multiboot kernel only, `hurd.pit-delivery`, **not re-verified here**) |
| Tables to the firmware (ACPI, SMBIOS) | ACPI builder in `hvmkit-boot::acpi`; `smp_tables` writes MP/ACPI for Multiboot | No handoff mechanism for a UEFI image; no SMBIOS; `HPET` table has no source (`chipset.hpet-table`) |
| A boot disk the **firmware** and Windows Setup both have a driver for | `ReadOnlyDisk` behind storvsc (`win.disk.readonly`); virtio-blk model; an ATA PIO model (`--ide-disk`) | storvsc needs a VMBus client in the firmware (Hyper-V's own firmware has one; nothing available here does: boot note section 3.3). AHCI and NVMe models do not exist; their specifications are not in the catalogue |
| Install media | none; nothing is downloaded | ISO as optical media needs ATAPI, or the owner supplies a prepared disk image (B-Q4) |
| Display for GOP, keyboard for the loader | linear framebuffer in `hvmkit-monitor::fb` as a Linux `screen_info` region; synthetic video/HID channels behind `windows_display` (VMBus, not visible to firmware) | Firmware-visible framebuffer descriptor; i8042 (none) or USB HID (none) |
| Run envelope | one partition, 256 MiB, 2 vCPUs, 60 s, no disk | Windows needs far more (sizes unconfirmed); `ram_limit` is 0xC000_0000 with a PCI device, so RAM above 4 GiB with a hole is a layout change nobody has made. Owner question W14 / B-Q9 |

**Three firmware routes** (from `docs/windows-guest-plan.md` section 2.1 and boot note section 1.3; the OVMF platform contract is **not in the catalogue**, so the ranking is judgement, not evidence):

| Route | What | Verdict |
|---|---|---|
| F-A. QEMU-shaped OVMF as published | emulate `fw_cfg`, a flash pair, an i440fx/q35-like platform | Largest hidden cost; the platform contract is unwritten in any source we can read. Curiosity probe only, if the owner already holds an image |
| F-B. An EDK II platform built for hvmkit (a thin contract: reset vector, 16550, RTC, timer, a variable region, a table blob, ECAM, a framebuffer descriptor) | we choose and test every register; the owner takes an EDK II toolchain | **Recommended.** The image lives outside the tree (no binaries in the repository) |
| F-C. A payload-style firmware with a VMM-built handoff | cheapest on the VMM | Handoff structure is not in the catalogue; **unconfirmed** |
| F-D. No firmware: construct the loader's post-`ExitBootServices` state in the VMM | would need the Windows loader block and boot-time structures | **Not recommended**: undocumented, one build, and fakes a firmware the loader checks. Recorded only so nobody proposes it twice |

Corollary that couples two decisions: **if the boot device is storvsc, the firmware needs a VMBus client; if the boot device is AHCI or NVMe, it does not.** That is why the disk device question (B-Q3) and the firmware question (B-Q1) are one decision, and why the work done for storvsc (`win.disk.readonly`) does not shorten the boot path by itself.

### 1.2 The Hyper-V interface: enlightenments and hypercalls

Whether Windows gets the Hyper-V surface at all is a platform choice: a default WHP partition shows a guest **no** hypervisor (`feas.synic`); the Hyper-V CPUID leaves, SynIC and hypercall exits are an opt-in surface this VMM builds (mask `DEFAULT_MASK` 0x0040_05ff, `clock_mask::synthetic_mask`). So there are two Windows machines, and they are not the same work:

- **Path E (enlightened, Hyper-V generation-2 shaped):** `Hv#1` leaves, SynIC, hypercall page, STIMER, VMBus, synthetic devices. What this project's Windows work targets. Needs a firmware that boots such a machine (section 1.1).
- **Path P (plain PC):** no Hyper-V leaves; Windows runs as on hardware and needs the legacy platform (I/O APIC, HPET or PM timer, RTC, 8042, a disk with an in-box driver, likely the FADT legacy PM profile). **This is the legacy target's platform** (Hurd, Multiboot, `--legacy-irq`); see section 6. Whether Windows requires an HPET or PIT on Path P is **unconfirmed** (U17, U18 of the plan).

Path E facts, all **from decompile** (`ntoskrnl.exe` 10.0.26100, `docs/ghidra-ntoskrnl-hv-findings.md` through `docs/enlightenment-matrix.md`; **Windows side only, one build; indices and names from memory unless a row says otherwise**):

- The hypercall chokepoint is `HvlInvokeHypercall` through the hypercall page; the guest's init chain issues `0x0046` GetPartitionId (status unchecked: the output page must hold a valid id) and `0x8001` extended capability query (status must be 0 or the mask stays 0), then the flush, switch, spin-wait and IPI calls on demand (`0x1, 0x2, 0x3, 0x8, 0x9, 0xa, 0xb, 0x13, 0x14, 0x15, 0x8005`) and VMBus's `0x5c` PostMessage and `0x5d` SignalEvent (`docs/windows-hypercalls-ghidra-2026-12-20.md`). `WINDOWS_EXPECTED_CALLS` has these 15; the handler serves `0x5c`/`0x5d` and answers every other call `0x0002` (status table is data the handler does not read). Status `0x12` / `0x13` are from the decompile only.
- The Windows timer path is **message-mode STIMER0 on SINT3**, and Windows works without the reference TSC page (reads the MSR counter) (K20, K23, K24; matrix G3, G4). STIMER has never been run on a guest here (`hv.stimer`).
- Frequency MSRs (mask bit 11) are served by WHP itself on a real-mode stub (`win.clock.frequency-properties`); the reference TSC page (bit 9) is opt-in and unobserved. Neither was ever read by a Windows guest.
- The matrix counts 64 rows: 35 answered by the platform, 7 by the monitor, 7 refused (hypercalls), 10 not offered, 4 unmodelled, 1 stubbed; **no row has a Windows run** (`docs/enlightenment-matrix.md` section 7, **not re-verified here**). The full leaf/MSR index table is second-hand (TLFS 6.0b notes outside the repo): matrix gap G1.
- Windows probes other MSRs than Linux; the unknown-MSR policy (`--unknown-msr`) and vendor gating is an open owner decision (matrix G11).

### 1.3 VMBus: offers and channel protocols

- **Version:** a Windows guest tries 6.0 first, then 5.3 ... (read in `vmbus.sys`); hvmkit accepts 6.0 and five more. `Host::with_version_ceiling` exists (`win.vmbus.ceiling`) and the Windows dialect wires a ceiling (W3 default 5.3) so Windows steps to the version a real guest used. Behaviour at 6.0 is untested (U12).
- **Offers:** `OfferProfile::WindowsShaped` offers exactly the four components heartbeat, time sync, shutdown, KVP (`win.offers`), with the host's offer lists after `win.ic.hostside` (heartbeat 3.0/3.1, time sync 1.0/3.0/4.0). The guest matches IC channels by the first 16 bytes of the offer's user data, **not** the instance GUID (`win.offers.pipe-match`, from decompile). A stable list of instance GUIDs from the host's table A is pinned.
- **IC set** (all from decompile of `icsvc.dll`, `vmiccore.dll`, `vmicvdev.dll`, `vmbuspiper.dll`): heartbeat (16-byte request, reply at most 16, sequence 2, 4, 6, back-off 1 s doubling to 16 s), time sync (flags 1 once at connect, 2 every 5 s; a 28-byte form below message 4.0 whose fields are **inferred**), shutdown (restart needs 3.1, hibernate 3.2, reason `0x80000000`), KVP (host pushes pools 0 and 3 after negotiation, 750 ms enumerate timeout), VSS (codec only, `vss.rs`, not wired, not offered: W4), guest-service interface (codec only; reply layout unknown; not offered: W5), RDV (offer with no responder; the RDV service is **not** the RDP data path, `docs/ghidra-vmrdvcore-findings.md`).
- **Host-shaped engine** (`win.ic.engine`, `win.ic.hostside`, 85db499 and the `--ic-host-shaped` flag of 76797ae): all behind `HostPolicy`, `OFF` by default and ignored unless the profile is Windows-shaped; immediate negotiation with a 60 s retry is on under `HostPolicy::HOST`. Not done: heartbeat host states 4 and 5, resume reconnect, `vmwp.exe` (never read), VSS wiring, the guest interface, the unconfirmed 28-byte sample.
- **Hyper-V sockets:** the protocol layer, link, wire adapter, relay and scripted-guest test all exist (`win.hvsock.*`, `hvmkit-vmbus::hvsock`, `hvmkit-guestlink`); the carrier (late offer per connection, offer flag, connect request/result types 21 and 23) is from decompile of `hvsocket.sys` only as far as `win.ic.sources` read it. Nothing has been attached to a Windows guest; `win.hvsock.probe` and `win.hvsock.crossrepo` are open. Access control on the loopback relay is the owner's (finding F2).
- **Storage (storvsc):** 13 mismatches between the stage-1 responder and `storvsc.sys` were listed and the Windows profile addresses them (`win.storvsc.mismatches`); `ReadOnlyDisk` answers REPORT LUNS, INQUIRY (standard and VPD 00/80/83/B1), READ CAPACITY and READ at one address (`win.disk.readonly`). SPC/SBC layouts are **not in the catalogue** (they are from decompile and memory); the disk is never written (write → DATA PROTECT) and its path is never printed or kept.
- **Network (netvsc):** 16 mismatches (`win.netvsc.mismatches`); the P5 validator finding (every injected frame needs at least 0x24 spare bytes, frames over 1648 refused) is implemented under `NetProfile::WindowsShaped` (`win.netvsc.p5`); media-connect status exists (`win.netvsc.media`); `--netvsc-trailing-pad` reaches it. The data path was read, never run against Windows.
- **Synthetic video, keyboard, mouse (HID):** responders and wiring exist behind `VmConfig::windows_display` (83a16c3), **no CLI flag**, counters published, never seen by Windows.
- **Balloon / dynamic memory:** nothing. The VMBus balloon and dynamic-memory protocols are not in any source here; virtio-balloon exists as a Linux/virtio model. Not on the Windows critical path; listed so it is not forgotten (section 3, gap row).

### 1.4 Clocks, APIC, SMP, memory

| Area | What Windows is expected to need | State |
|---|---|---|
| Local APIC | WHP emulates xAPIC (and x2APIC as a mode); timer is the hypervisor's | `LocalApicEmulationMode` xApic set; x2APIC preference **unconfirmed** (U14) |
| TSC/APIC frequency | MSRs 0x40000022/0x40000023 or CPUID 0x15/0x16 | `windows_frequency_msrs` (mask bit 11) gives them, WHP-served, real-mode stub only; `--tsc-hz` sets the property |
| Reference time | MSR counter (always), reference TSC page (optional) | page opt-in (`windows_reference_tsc`, bit 9), unobserved |
| STIMER / SINT3 | message-mode STIMER0 is the kernel timer | never exercised (`hv.stimer`; matrix G4) |
| PIC/PIT/HPET/I/O APIC | not required on Hyper-V gen 2 (sourced product page) but Path P wants them | models attached opt-in; delivery unobserved; ExtINT injection path built for the 8259 (`vm::extint`) |
| SMP | Windows on Path E starts APs; mechanism (INIT/SIPI via WHP vs a start-VP hypercall) **unconfirmed**; `0x99`-class start-VP calls are not among the 15 expected codes | `--cpus 2` partition tests exist for stubs and Multiboot (`ap_start_real`, `multiboot_smp_real`); MADT built per vCPU; no Windows evidence |
| Memory | Windows 11 and most Server SKUs want gigabytes (**unconfirmed**) | 256 MiB default, hard `ram_limit` below the PCI window; no RAM above 4 GiB; UEFI memory map is the firmware's, not ours |
| Power | S5 through the FADT sleep register for soft off; reset register absent | S5 proven for Linux; Windows acceptance of a hardware-reduced FADT is **unconfirmed** (U12, B6) |

### 1.5 Out of scope

A virtual-TPM capability is **in scope as a later feature, not in the MVP, with no stage chosen** (owner, relayed 2026-12-22; an open item for the owner, no design or behaviour here). Other needs the owner has ruled out of scope: out of scope per owner. Licensing and activation, Windows media, and any download remain the owner's acts (B-Q4, B-Q8, W13).

## 2. What exists, with evidence

Everything is a pure model or a profile unless a row says a partition ran. Row ids are ROADMAP rows; commit ids are those the rows and docs give (**not re-verified here**).

| Area | Landed | Evidence | What it does not show |
|---|---|---|---|
| Dialect switch | `GuestDialect::{Linux, Windows}`, one field selects offer, IC, storvsc, netvsc, hypercall profiles and turns the IC engine on (`win.dialect`, dd8f676, `win.hypercall.profile`, 5cfee29) | tests pin the Linux default for each (`the_windows_flags_change_nothing_but_their_own_fields`, `linux_golden*`) | any guest |
| CLI | `--guest-dialect`, `--ic-engine`, `--ic-host-shaped`, `--windows-disk`, `--netvsc-trailing-pad`, `--windows-frequency-msrs`, `--windows-reference-tsc`, `--tsc-hz` (`win.cli.wiring`, 4c5c417, 60b6a15, 76797ae) | `crates/hvmkit/src/cli/tests.rs`, `tests/device_combinations.rs`, `input_flags.rs` | a run |
| IC | codecs in the Windows profile, host-shaped engine, strict receive, VSS codec (`win.ic.*`, 04509b2) | `tests/ic_conformance.rs`, `host_shaped.rs`, `hardening_windows.rs`, monitor-path session tests in `vm/monitor_tests.rs` | a Windows guest answering any of it; Linux `hv_utils` does answer the Linux profile (`ic.guestcheck`) |
| VMBus host | late offers, rescind, relid reuse, version ceiling, GPADL bounds (e380474), refuse-on-bad-OPEN (29c1d00) | unit and hardening tests; probe against real Linux | Windows' 6.0 contact |
| Storage | present-disk responder + read-only file path policy; never written | `storvsc/disk/tests.rs`, `disk_open_hardening.rs` | a Windows boot disk |
| Network | validators, pad, media, switch/peer (ARP, DHCP, ICMP) | `windows_datapath.rs` | RNDIS from a real Windows `netvsc.sys` |
| Display/input | video, HID, keyboard responders | `synthdev/tests.rs`, `display_wiring` | any frame |
| Hypercalls | 15-entry table, tolerance table, 0x5c/0x5d served | `hypercall/tests.rs` (20 000 fuzzed control words; two mutations seen to fail) | any call from Windows |
| Clock | opt-in mask bits, frequency properties | one real partition run with a real-mode stub (`win.clock.frequency-properties`) | Windows time keeping |
| Tooling | Ghidra playbook, 28 PDBs from the symbol server (owner-authorised, PDB files only) | `docs/ghidra-symbols-2026-12-20.md`; three hypervisor PDBs (`hvax64`, `hvix64`, `hvloader`) are not published | n/a |
| Boot prerequisites | **design only**: `docs/windows-boot-prerequisites.md`, ROADMAP `win.boot.prereq` | rungs B0 to B15 proposed, none built | everything |

Test and size figures are the project's own and stale the moment another agent commits; the last recorded figures are at 0c254d9 (2622 passed, 94 ignored; **not re-measured**). The gate is the four commands of `AGENTS.md`.

## 3. Gaps

| # | Gap | Class | Where recorded |
|---|---|---|---|
| G-1 | **No firmware route and no reset-vector start.** The first run of any Windows guest needs both | blocker, owner decision (W11, B-Q1) | boot note 1.3, 1.5 |
| G-2 | **No boot disk model with an in-box driver** (AHCI or NVMe, plus ATAPI for an ISO); specifications not in the catalogue | blocker, source + owner decision (B-Q3) | boot note 3.3 |
| G-3 | **No framebuffer the firmware can describe, no i8042 or other keyboard** | blocker for interaction; headless install is **unconfirmed** | boot note 5, 6 |
| G-4 | **Interrupt and timer delivery unproven** on this platform (`chipset.ioapic-delivery`, `chipset.eoi-exit`, STIMER) | blocker (firmware's timer protocol needs one in its first second) | boot note rung B5; matrix G4 |
| G-5 | **No Windows evidence at all**, and no trace facility sized for a guest that fails in its first second (U22: how to see a loader failure) | risk: a first run may return nothing | plan U22 |
| G-6 | **ACPI profile**: hardware-reduced FADT, no HPET table (no source), no SMBIOS, no reset register; acceptance by Windows unconfirmed | risk | boot note 2; ROADMAP `chipset.hpet-table` |
| G-7 | **Run envelope and memory layout** (256 MiB, 60 s, no disk, RAM below the PCI window) | owner decision (W12, W14, B-Q5, B-Q9) | AGENTS.md invariants |
| G-8 | **IC residuals:** heartbeat host states 4 and 5, resume reconnect, `vmwp.exe` unread, 28-byte time sample inferred, VSS and guest-interface not wired, no clock source from a flag (W15) | known, small | `docs/ic-host-side-ghidra-2026-12-20.md` section 7, 8 |
| G-9 | **Leaf/MSR table second-hand** (TLFS 6.0b copy outside the repo not catalogued); leaf 3 EBX / privileges, `SignalEvents`, post-message privilege (G1, G6 of the matrix) | source | matrix section 8 |
| G-10 | **SMP start for Windows** and the start-VP calls, **unconfirmed** | research | not in hypercall doc's 15 |
| G-11 | **Synthetic video and input are not wired to a CLI flag** and `windows_display` is library-only | small | 83a16c3 |
| G-12 | **Dynamic memory / balloon, enhanced session, file copy**: no source or protocol; low priority | later | plan section 6; W5, W10 |
| G-13 | `win.hvsock.probe`, `win.hvsock.crossrepo` open; relay ACL (F2) is the owner's | deferred behind a Windows guest | ROADMAP |
| G-14 | **Windows-profile `HostPolicy` is not the default** even under the Windows dialect: a user must pass `--ic-host-shaped`. Decide whether a Windows boot should flip it (and the pinned tests with it) | design choice | ic-host doc section 8 |

## 4. Prioritised enhancements, with proposed ROADMAP rows

Rows are **proposed** (`Status | Obligation | Anchor | Test`), id style `<area>.<what>`; none is added to `ROADMAP.md` (it is another agent's file). Order is by what blocks the first Windows byte, then by cost. "Pure" = proof runs on the four gates; "partition" = an `#[ignore]` test needing the owner's word in chat that session and the approved envelope.

**Top five.**

1. **`win.fw.route` and `win.fw.reset-spike`: settle the firmware route (owner) and prove the reset-vector start.** First an owner decision between F-B (recommended), F-A and F-C, coupled to the disk device (section 1.1 corollary). Independent of that decision, the reset path can be proved on a 16-byte hand-assembled image (rung B3/B3b: read-only mapping ending at 4 GiB, WHP reset state, a byte on 0x3F8). The hand assembler `crates/hvmkit/tests/stub_asm/mod.rs` exists. Pure for placement and refusal rules, one ignored partition test for the state. Unblocks everything below G-1.
2. **`win.disk.ahci` (or `win.disk.nvme`) with ATAPI over `BlockBackend`, plus the GPT fixture builder.** A new pure crate, hostile-driver test suite in the style of `hvmkit-testkit`, byte-for-byte reads of a generated GPT image (rungs B1, B7, B8). Blocked on a source decision: the AHCI/ATA and NVMe specifications are not in the catalogue (B-Q3: fetch with source, filename and size, or read nothing). In-box drivers and optical presentation make it the only device that serves both firmware and Windows Setup without an external driver ISO. Reuses the existing read-only backend and path policy.
3. **`win.interrupts.delivery`: take `chipset.ioapic-delivery`, `chipset.eoi-exit` and a message-mode STIMER0/SINT3 test to `[ok]` on one real partition.** These are owner-word partition tests already named in the ROADMAP, now ranked as the Windows critical path: firmware's Timer protocol and the Windows kernel timer both need an interrupt in the first second. Shared with the legacy target (section 6). One vCPU, a stub guest, inside the approved envelope.
4. **`win.trace.first-contact`: a bounded, always-on-for-Windows record of every exit.** CPUID leaf and result, MSR read/write and the `#GP` or value returned, hypercall code and status, SynIC/VMBus message type, port I/O and MMIO address, last-N RIPs, with counters and caps (a new counter saturates; nothing dropped silently), printed in a stable section of `RunReport` and only when non-empty so `linux_golden` stays byte-identical. This turns a first run that dies in 200 ms into evidence that settles the unconfirmed list (U12 to U20, B6, B7) and answers U22. Pure; the recording shape is tested on the existing fake `Hypervisor`.
5. **`win.display.firmware-fb` + `win.input.i8042`: the firmware-visible framebuffer descriptor (G1 fixed-constant first) and an i8042 with a bounded keyboard queue.** Rungs B9 and B10; pure; set `VGA Not Present` and `8042` ACPI bits accordingly. Lets the loader draw and Setup take keystrokes. Headless install via serial or answer file is unconfirmed and should not be assumed (B-Q7).

**Rest of the list (not ranked tightly).**

| Proposed row | What | Class |
|---|---|---|
| `win.acpi.profiles` | ACPI builder variants: profile R (today) and profile L (PM1 blocks, PM timer, reset register, SCI route, optional FACS), `IAPC_BOOT_ARCH` set from the attached devices; byte-exact tests against the field table (boot note 2.2). New builder functions, **default builder unchanged** | pure |
| `win.nvstore` | bounded host-file non-volatile region with a size cap and write-protect line; guest protocol after the firmware is chosen (rung B4) | pure |
| `win.rtc.default-bus` | CMOS RTC with century index on the default bus (rung B6), kept off for Linux unless chipset is requested | pure |
| `win.memory.above-4g` | RAM above 4 GiB with an MMIO hole; `ram_limit` stays the default | pure plus partition |
| `win.smp.start` | read the Windows AP start path (decompile) and prove INIT/SIPI vs start-VP with a Windows-shaped stub; add the missing hypercall codes with their gates | research then pure |
| `win.enlight.tlfs` | read the local TLFS 6.0b notes and fill the index column of the matrix; resolve matrix G1, G6, G10 | docs; needs the owner to catalogue or point at the notes |
| `win.ic.finish` | heartbeat host states 4/5, resume reconnect, VSS and guest-interface wiring behind `HostPolicy`, time sample from a caller clock; each its own switch (W4, W5, W15 stay the owner's) | pure |
| `win.cli.display` | a flag for `windows_display` once video/input are wired (needs `--guest-dialect windows`) | small |
| `win.policy.host-default` | decide whether the Windows profile implies `HostPolicy::HOST` (section 7.5: `windows-hyperv` says yes; today's flag says no) | owner |
| `win.run.first` | already `[open]` in ROADMAP; first run, **blocked on W11 to W14** | blocked |
| `win.env.run` | a recorded Windows run envelope (RAM, vCPUs, wall time, a persistent disk, a snapshot path), W14 and B-Q9 | owner |

**Deliberately not proposed:** a BIOS for Windows, F-D, enhanced session before a Windows run, any change to a `LinuxObserved` byte.

## 5. Invariants this target keeps

1. **Every Windows path is opt-in and leaves the default untouched.** `GuestDialect::Linux` is the default; a Windows-shaped behaviour gets a `VmConfig` field that is off by default, is refused at boot unless the dialect is Windows, and reaches the program only as a flag that names it (`AGENTS.md`).
2. **`LinuxObserved` bytes never change.** The golden-bytes tests (`linux_golden.rs`, `linux_golden_cli.rs`, `ic_conformance` Linux profile, `the_default_profile_is_the_linux_observed_one_and_keeps_todays_bytes`) pin each. A change to a shared codec that needs a different byte for Windows is a new profile arm, never an edit to the shared arm. Where a test pinned an old value and the Windows profile changed it (heartbeat sequence, reply bound), the test names the profile.
3. **The Windows disk is never written and its path is never printed or kept;** the guest is never handed the host's time unless `VmConfig::guest_clock` is set, which no flag does (W15).
4. **Nothing starts a partition without the owner's word in chat that session** (PLAN.md D3). The approved envelope does not hold Windows.
5. **Unconfirmed stays labelled.** A new Windows fact states whether it is from decompile (with the function), from the catalogue (with the ref), or from memory (with a U number). A figure carries its date and command.
6. **Caps on guest-chosen state are the host's choice, counted, with a test that fails first;** a counter a guest can drive saturates.
7. **Microsoft binaries are read-only and in place; no binary, dump or firmware image enters the tree.** Firmware images, media and drivers are the owner's and stay outside it.
8. **Owner decisions stay with the owner:** W11 to W15, B-Q1 to B-Q11, whether the symbol-server authorisation stays, and approval to push.

## 6. The cross-target boundary

### 6.1 Shared core: do not fork per target

| Shared | Windows uses it for | Notes |
|---|---|---|
| `hvmkit-sys` (WHP bindings, the only `unsafe`), `mmio_decode`, `final_path` | everything | one decoder for memory exits |
| `hvmkit-vmbus` (host, rings, GPADL, hvsock layer) | offers, channels | generic; Windows-shaped *offers* live in `hvmkit-monitor`, not here |
| `hvmkit-hv` constants and codecs | IC set | profile enums live here already (`IcProfile`) |
| `hvmkit-boot::acpi` and `smp_tables` | MADT per vCPU, FADT variants | the Windows ACPI profile L is a **new variant of the builder**, shared with the legacy target's wishes |
| `hvmkit-chipset` (PIC, PIT, HPET, I/O APIC, RTC, 8042, CMOS, DMA stubs) | Path P, firmware timer/RTC | **owned by the legacy target's needs, consumed by Windows firmware** |
| `hvmkit-pci`, `hvmkit-virtio` | ECAM, virtio fallbacks, `BlockBackend`, ATA PIO | AHCI would join as a sibling crate |
| `hvmkit-netswitch`, `-netpeer`, `-netvsc`, `-netport` | Windows netvsc | netvsc's Windows profile is already inside the crate |
| `hvmkit-monitor` monitor, exit loop, `RunReport` | everything | new counters here need the stable-section rule (print only when non-zero) |
| `hvmkit-guestlink` | hvsock | loopback only, empty allow-list, no ACL |

### 6.2 Windows-specific, and where it lives today

`GuestDialect::Windows` and its derived profiles (`vm/config.rs`), `OfferProfile::WindowsShaped` (`vm/offers.rs`), `IcProfile::WindowsShaped` and `HostPolicy` (`hvmkit-hv::ic`), `StorProfile::WindowsShaped` and `ReadOnlyDisk` (`hvmkit-monitor::storvsc`), `NetProfile::WindowsShaped` (`hvmkit-netvsc`), `HypercallProfile::WindowsShaped` and `status.rs` (`hvmkit-monitor::hypercall`), `vm::clock_mask`, `vm::synthdev_wiring`, the `vss` codec, and the `windows_guest_model.rs` integration tests.

### 6.3 What Windows must not push into the Linux path

| Windows will want | Rule |
|---|---|
| A different FADT (legacy PM, reset register, `IAPC_BOOT_ARCH` bits) | New builder variant selected by profile; `build_with_pm` output bytes stay what Linux boots on (soft off proven) |
| A stricter VMBus host (6.0, receive strictness, unique instance GUIDs) | Version ceiling, strict-receive and instance GUIDs stay per-profile; the default ceiling stays "accept 6.0 then fall back" for Linux |
| Hypercalls answered other than `0x0002` | per-profile table (done); Linux's two codes stay as observed |
| A different unknown-MSR policy | owner decision; flag-selected (`--unknown-msr`), not dialect-derived without the owner |
| Firmware boot and a real-mode reset start | a separate boot method (`VmConfig::firmware`), not a change to the Linux direct boot plan or the Multiboot entry |
| RAM above 4 GiB / a hole | a layout field with the current layout the default; Linux e820 bytes unchanged |
| More time/APIC properties | gated like `windows_frequency_msrs` (a field plus a usage error without the dialect) |
| IC engine on by default | stays off outside the Windows dialect; `HostPolicy::OFF` stays the default until the owner flips it for Windows only |
| A new report line | printed only when non-zero (as the storvsc address block and `vmbus host:` line are) so the Linux report is unchanged |

### 6.4 What Windows can reuse from, and give back to, the others

Windows reuses: the Multiboot and hand-assembled stub test pattern (`stub_asm`), `--legacy-irq`'s 8259 injection (`vm::extint`), the 8042 and CMOS models, the `smp_tables` MP/ACPI writer, the `HvSockRelay`, the ATA PIO model. It gives back: the GPT fixture builder, the AHCI and ATAPI models (usable by BIOS-era guests), the firmware loader and reset-vector path (usable by anything UEFI, including Linux through an EFI stub: rung 4 of `docs/windows-guest-plan.md`), the first-contact trace (any guest that fails early), and the ACPI profile L.

## 7. RFC: layers, machine profiles and a migration path (the main deliverable of this note)

Read 7.12 first: how hvmkit will be used (a hyperward equivalent without C# or Hyper-V host service layers, possibly under a `hypervkit` repository) is what decides the layers; it adds an L5 control plane, a sixth seam, and makes the machine profile the serialisable VM definition. Revised 2026-12-20 on the owner's instruction (relayed by the parent session): splitting by target forces the machine and platform configurations to be structured and layered on purpose. **Proposal only; no code, crate or flag moves in phase 1.** It is written from the Windows side and meant to be answered by the Linux and legacy targets; legacy.md section 12 proposes a smaller version of the same idea (its L-A, L-B), and this section is compatible with it and goes further (section 7.9).

### 7.1 The problem, measured on today's tree

- The target is chosen at run time by scattered `VmConfig` fields and CLI flags: `GuestDialect`, `multiboot: Option<_>`, `legacy_irq`, `ide`, `windows_disk`, `windows_display`, `windows_frequency_msrs`, `windows_reference_tsc`, `tsc_hz`, `offer_rdv`, `ic_engine`, `ic_engine_config` (`--ic-host-shaped`), `netvsc_trailing_pad`, `multiboot_smp_tables`, `guest_clock`. Which of them are legal together lives in `cli.rs` usage errors and `VmConfig` boot checks, one rule at a time (`--ide-disk` needs `--legacy-irq`; `--windows-disk` needs the Windows dialect; `--multiboot-kernel` refuses every Linux, PCI, framebuffer, VMBus and Windows option).
- `hvmkit-monitor` is one crate holding three different things: the monitor (vCPU run loop, exit dispatch, memory), platform code (`chipset_host`, `extint`, `pci_host`, `multiboot_boot`, `multiboot_entry`, ACPI placement) and guest-interface code (`hypercall`, SynIC, `vm/offers`, `services`, `storvsc`, `synthdev_wiring`, `clock_mask`). The monitor calls into the last group by hard-coded paths, so there is no seam where a target could plug something in.
- The pure crates are mostly well placed already (`hvmkit-vmbus`, `-hv`, `-chipset`, `-pci`, `-virtio`, `-netvsc`); the exceptions are naming (`hvmkit-boot` holds Linux boot, ACPI and Multiboot; `hvmkit-virtio` holds the ATA PIO model; `hvmkit-chipset` mixes APIC-era and PC-AT devices).
- A new target today is a new flag trail plus new usage-error rules plus a new golden pin. Windows alone has added nine flags and a profile enum in five crates.

### 7.2 The layers

Five layers. Dependency direction is **downward only** (a layer may use the layers below it, never above).

| Layer | Contains | Today's home | Rule |
|---|---|---|---|
| **L4 Front-end** | CLI parsing, report printing, exit codes | `hvmkit` (`cli`, `run`) | knows profiles by name; builds a `MachineProfile`; calls L3 |
| **L3 Machine profile** | the declarative description of one machine, the table of named built-in profiles, validation, desugaring of legacy flags | scattered (`vm/config.rs` checks, `cli.rs` rules) | **pure data plus pure functions**; no I/O, no WHP; depends on L0 types only, and on L1/L2 *spec types* (enums), not their implementations |
| **L2 Guest interface** | what the guest sees of the hypervisor or the virtual hardware *above* the platform: Hyper-V enlightenments (CPUID/MSR/hypercall/SynIC/timers), VMBus host, offers, IC engine, storvsc, netvsc, synthetic video and input, hvsock; virtio devices and transports; legacy PC devices (8042, VGA, DMA, IDE PIO) | `hvmkit-hv`, `-vmbus`, `-netvsc`, `-guestlink`, `-virtio`, parts of `hvmkit-monitor`, parts of `hvmkit-chipset` | implements traits defined in L0; never names a target; a profile enum here is a statement about a wire format |
| **L1 Platform** | firmware and boot method, memory map, ACPI/MP/SMBIOS tables, chipset (interrupt controllers, timers, RTC), PCI host, reset and power | `hvmkit-boot`, `-chipset`, `-pci`, parts of `hvmkit-monitor` (`chipset_host`, `extint`, `pci_host`, `multiboot_*`) | implements `Platform`; decides *where* things are and *how an interrupt arrives*; never touches VMBus or IC |
| **L0 Core** | WHP bindings and the only `unsafe` (`hvmkit-sys`), vCPU run loop and exit dispatch, guest memory, port and MMIO buses, the wide MMIO decoder, serial, block and network *backends* (`BlockBackend`, path policy, switch), `RunReport` machinery, the trait seams below | `hvmkit-sys`, the monitor part of `hvmkit-monitor`, `hvmkit-netswitch`, `-netpeer` | no knowledge of any guest OS |

Words of caution about the draw: a "device" is in L0 when it is a backend (a file, a switch port), in L1 when it is part of the machine the firmware or kernel expects (RTC, PIC, I/O APIC, PCI host), in L2 when it is how a guest talks to the host (VMBus channel, virtio queue, IDE register file). The ATA PIO model is an L2 legacy-PC device on an L0 `BlockBackend`; AHCI would be the same.

### 7.3 The trait seams (what makes L1 and L2 pluggable)

Defined in L0 (a small `hvmkit-machine` crate, or a module of `hvmkit-sys`'s neighbour; the home is part of the question in 7.10). Each is a narrow interface the monitor already calls by hard-coded path; a seam is the same call behind a trait, **with the existing code as the default implementation**.

| Seam | Methods (sketch) | Default implementation = today's code | Plugged by |
|---|---|---|---|
| `Platform` | `plan(memory, cpus) -> BootPlan` (entry state, memory map, table placement), `ports() / mmio()` (device windows), `inject(vector)` (how a chipset interrupt reaches a vCPU), `on_reset()`, `tables(&MachineProfile)` | the Linux direct plan in `hvmkit-boot::plan`, xApic-only interrupts | Multiboot platform, firmware platform, legacy-PC platform |
| `GuestInterface` | `cpuid(leaf)`, `rdmsr/wrmsr`, `hypercall(code, ...)`, `synic_message`, `poll(now) -> Wake`, `report(&mut RunReport)` | the `LinuxObserved` Hyper-V surface | Windows surface, none (Path P / legacy) |
| `DeviceSet` | `build(profile) -> Vec<Box<dyn PortDevice / MmioDevice / VmbusProbe>>` | whatever the flags construct now | profile-selected |
| `Clock`/`TimeSource` | already exist in `hvmkit-chipset` | | move to L0 |

Constraint: **a seam call on the default path must not change an instruction's worth of observable behaviour**; a seam is added only together with the golden test that proves it (7.7).

### 7.4 The first-class machine profile

A `MachineProfile` is a plain struct tree that names, per layer, which implementation and which settings. It is the single answer to "what does this run turn on". Sketch (not code; field names are proposals):

```
MachineProfile {
  name,
  boot:      BootMethod { LinuxDirect | Multiboot{ kernel, modules, cmdline } | Firmware{ image, vars } },
  platform:  PlatformSpec { memory{ ram, above_4g }, cpus, acpi: AcpiProfile{ HwReduced | LegacyPm | None },
                            interrupts: { XApic | XApic+Pic8259 | IoApic+Pic8259 }, timers[], rtc, pci, reset },
  interface: InterfaceSpec { hv_surface: HyperV{ dialect, mask_features, ic{ engine, host_policy }, hypercalls } | None,
                             vmbus: [ offers... ], virtio: [ ... ], legacy_pc: [ 8042, vga, dma, ide{..} ] },
  devices:   [ disk{ backend, policy }, nic{ ... }, console, framebuffer ],
  limits:    Envelope { ram, cpus, wall_time }
}
```

Properties:
- **Declarative and total.** Every behaviour a target needs is a field of the profile; there is no hidden `if dialect == Windows` outside the table that desugars a profile (7.6).
- **Validated in one place.** `validate(&MachineProfile) -> Result<(), Vec<ProfileError>>` replaces the scattered usage errors. The combination rules become a table (legacy.md 12.1 proposes the same); an invalid combination names the field pair. A profile may also be **refused with a named blocker** rather than missing: `Firmware{..}` is a legal variant that `validate` refuses with `no firmware loader (blocker W11)` until the loader exists. This is how an unfinished target stays visible in code instead of only in a document.
- **Named built-ins** in a Rust table (no data-file format yet: a file format is a dependency and an owner decision, 7.10): `linux-direct` (today's default, bit-for-bit), `multiboot-pc` (today's `--multiboot-kernel` plus `--legacy-irq`), `windows-hyperv` (Path E) and `windows-pc` (Path P), later `linux-uefi`.
- **Flags become overrides.** `--machine <name>` selects a built-in; every existing flag stays and desugars into a profile edit (`--guest-dialect windows` replaces `interface.hv_surface.dialect`; `--legacy-irq` sets `platform.interrupts` and `interface.legacy_pc`; `--ic-host-shaped` sets `ic.host_policy`). With no `--machine` the profile is `linux-direct` and every old command line means exactly what it meant.
- **The profile is also the report header.** A run prints its resolved profile only when it is not `linux-direct` (print-only-when-non-empty, so the Linux transcript is unchanged).

### 7.5 What a Windows machine profile contains

Two profiles, because Windows has two possible machines (section 1.2). Everything is **from decompile or unconfirmed**; this lists what the profile *would* name, not what is known to boot.

**`windows-hyperv` (Path E, Hyper-V generation-2 shaped):**

| Layer | Setting | State today |
|---|---|---|
| boot | `Firmware{ image: owner-supplied, vars: host file }`, reset-vector start in real mode | **GAP: no implementation.** `validate` refuses with the blocker (route F-B, W11, B-Q1). The profile can be written and tested now; it cannot run until the loader and the variable store exist |
| platform: memory | RAM above 4 GiB with a hole; envelope above the approved one | not built; owner W14 / B-Q9 |
| platform: ACPI | `HwReduced` first, `LegacyPm` as the alternative (B-Q10); `IAPC_BOOT_ARCH` derived from the attached devices | reduced exists; legacy PM does not |
| platform: interrupts and timers | xApic only; no PIC, no PIT; RTC for firmware `GetTime` | RTC model exists; delivery unproven |
| platform: tables | ACPI blob to the firmware, SMBIOS from the firmware | blob builder exists; handoff mechanism does not |
| interface: hv_surface | `HyperV{ dialect: Windows, mask: 0x400fff-class (frequency MSRs, reference TSC as opted), hypercalls: WindowsShaped (15 codes), ic: engine + HostPolicy::HOST, version ceiling 5.3 }` | all exists, opt-in, no Windows guest |
| interface: vmbus offers | four IC channels (host lists), optionally RDV; storvsc `WindowsShaped` with one `ReadOnlyDisk`; netvsc `WindowsShaped` with pad; synthetic video and HID | all exists, each behind its own field |
| interface: legacy_pc | none | |
| devices | boot disk: **AHCI/NVMe model (gap) or storvsc plus a firmware VMBus client (gap)**; read-only, never written; optional ISO as optical (needs ATAPI) | storvsc disk exists; the firmware-visible disk does not |
| devices | framebuffer described to firmware (gap); i8042 or USB keyboard (gap) | |
| limits | a Windows envelope, owner's | undecided |

**`windows-pc` (Path P, no Hyper-V surface, a plain PC):** boot `Firmware`; `hv_surface: None`; interrupts `IoApic+Pic8259`; timers PIT, HPET, RTC; ACPI `LegacyPm`; legacy PC devices; AHCI. It is the legacy platform plus firmware plus AHCI, and exists only if the owner decides Path P is worth it (it is the larger platform effort and it *removes* the work the Windows interface layer has done). Recorded so the profile table has the shape of both options.

The two profiles share `boot`, `devices` and `limits` and differ in `interface` and `platform.interrupts`: a good sign that the layer boundary is in the right place.

### 7.6 What moves where

No behaviour change in any row. Moves are in three groups: (a) new traits and the profile type (additions), (b) module renames with `pub use` shims at the old paths, (c) crate extractions, only where a dependency direction forces them.

| From | To | Kind | Why |
|---|---|---|---|
| `VmConfig` Windows, legacy and clock fields; `GuestDialect`; the `effective_*` methods | `MachineProfile` (L3) plus a single `desugar` function; `VmConfig` becomes the resolved low-level config the monitor consumes | (a) | one place answers "what is on" |
| scattered usage errors in `cli.rs` and boot checks in `vm/config.rs` | `validate(&MachineProfile)` | (a) | combination rules as a table |
| `hvmkit-monitor`: `hypercall`, `vm/offers`, `services`, `storvsc`, `synthdev_wiring`, `clock_mask`, IC wiring | `hvmkit-monitor::guest_interface::hyperv::*` implementing `GuestInterface` | (b) | the monitor stops naming them |
| `hvmkit-monitor`: `chipset_host`, `extint`, `pci_host`, `multiboot_boot`, `multiboot_entry` | `hvmkit-monitor::platform::*` implementing `Platform` | (b) | same |
| `hvmkit-boot`: bzImage plan, `acpi` | `hvmkit-boot::linux` and `::acpi` (ACPI is shared by every platform) | (b) | grep-by-target |
| `hvmkit-boot`: `multiboot`, `elf`, `loader`, `bootinfo`, `smp_tables` | `hvmkit-boot::multiboot` | (b) | legacy.md 12.2 |
| `hvmkit-chipset`: `pic`, `pit`, `uart`, `cmos_map`, `i8042`, `dma`, `vga`, `pcmisc` | `::pc`; `ioapic`, `hpet`, `rtc` stay `::apic`; `Clock`/`TimeSource` move to L0 | (b) | legacy.md 12.2 |
| `hvmkit-virtio::ata` | a neutral storage crate (`hvmkit-storage`: ATA PIO now, AHCI and ATAPI later; `BlockBackend` beside it) | (c) | AHCI would also be a storage model; the name should not be legacy-only or virtio |
| new: firmware loader, reset-vector placement, variable store | `hvmkit-fw` (named for the device or function, not the OS) | new | serves Windows, Linux-through-UEFI and any UEFI guest |
| new: AHCI, ATAPI | `hvmkit-storage` | new | see above |
| new: profile type and table | `hvmkit-machine` (L3 types plus the L0 trait seams) or a module of `hvmkit`, see 7.10 | new | |

### 7.7 Dependency-direction rules (enforceable by a test)

1. **Downward only.** L4 → L3 → {L2, L1} → L0. L2 and L1 do not depend on each other; they meet only through L0 traits and are composed by the profile. (Today `hvmkit-guestlink` depends on `hvmkit-vmbus` and `hvmkit-netport` on `hvmkit-netvsc`: both inside L2, fine.)
2. **No layer imports a target name.** L0, L1 and L2 may not mention `Windows`, `Linux`, `Hurd` or `Multiboot` in a public type; targets appear only in L3 (profile names) and in L2 *profile enums named for a wire shape* (`WindowsShaped` is the existing exception that stays, as a statement about bytes).
3. **L3 is pure data.** `MachineProfile`, `validate` and `desugar` have no I/O, no WHP, no clock; a profile can be built and validated on any machine, and the unit tests need no partition.
4. **Only `hvmkit-sys` holds `unsafe`.** Unchanged.
5. **A seam's default is the old code.** A trait extracted from a hard-coded call must keep that call as its default implementation and may not alter its arguments or order.
6. **A new capability enters as a profile field first.** No new top-level `VmConfig` bool without the profile field it desugars from.
7. **Checked, not trusted.** A test (text-level, like `vss_codec.rs` reading its doc with `include_str!`) walks the `Cargo.toml` dependency graph and `use` lines and fails on an upward edge or a target name in L0/L1/L2 public items; it is added in migration step M1, not at the end.

### 7.8 Migration path that keeps `linux_golden` byte-identical

Each step is its own commit, gated by the four commands, with **`crates/hvmkit-monitor/tests/linux_golden.rs` and `crates/hvmkit/tests/linux_golden_cli.rs` unchanged and passing** (no golden file edited, no `--help` line moved: additions only). A step that needs a golden edit is a design error and stops the migration.

| Step | Change | Proof it is inert |
|---|---|---|
| **M0** | Pin what the profile must reproduce: a test that, for every CLI invocation currently covered by `cli/tests.rs` and `device_combinations.rs`, snapshots the resolved `VmConfig` (a `Debug` or hand-written canonical form) | the snapshot test passes on today's code; it is the oracle for M1 and M2 |
| **M1** | Add `MachineProfile` as pure data with `to_vm_config` and `from_vm_config`; add `linux-direct`; add the layering test of rule 7 | round trip `VmConfig::default() == linux-direct.to_vm_config()`; every M0 snapshot equals `desugar(flags).to_vm_config()`; `linux_golden*` untouched |
| **M2** | Move combination rules into `validate`, keeping each old error string byte-for-byte (the CLI tests already assert them) | all existing usage-error tests pass unchanged; a new table test lists every rule once |
| **M3** | Add `--machine <name>` (additive; `--help` gains lines, loses none) and print the resolved profile only for a non-default profile; old flags become aliases that edit the profile | `linux_golden_cli` passes; a test that each old flag equals its alias |
| **M4** | Extract `GuestInterface` first (hypercall, CPUID/MSR answers, SynIC poll, report hook), then `Platform`; one seam per commit | each seam has a recording-double test that the default implementation receives exactly the calls the old code made, in the same order; `linux_golden` untouched; the existing mutation-audit survivor tests still pass |
| **M5** | Module renames with `pub use` shims; storage crate extraction (`ata` moves out of `hvmkit-virtio`, `pub use` left behind) | `cargo test --workspace` count of passed tests is unchanged; docs citing old paths still resolve through shims |
| **M6** | New targets arrive as profile members: `Firmware` platform, `hvmkit-storage` AHCI, `windows-hyperv` profile (refused until its blockers are gone), `multiboot-pc` as a named profile | each new profile has its own golden; Linux untouched by construction (it never selects them) |

Roll-back rule: M0 to M3 add code and move nothing, so they can be reverted without touching a seam. M4 and M5 are the risky steps and are done one seam or one rename per commit. **Estimated size** (author's guess, not measured): M0 to M3 about 1,000 lines with tests; M4 about 1,500 lines of moved code; M5 mostly renames.

### 7.9 Relation to the other two proposals

- legacy.md 12.1 (a machine-profile enum with `GuestDialect` meaningless for `LegacyPc`) is the same idea; here the profile is a struct tree rather than an enum, because Windows needs Path E and Path P to share boot and devices and differ elsewhere. Their L-B (`::pc` and `::apic`, `::multiboot` and `::linux` namespaces) is row (b) of 7.6, adopted as proposed. Their L-C (a crate only when a second member forces it) is adopted: the only extractions proposed are the storage crate (AHCI forces it) and the firmware crate (a new function).
- Cargo features (both documents): not for behaviour. The one place a feature might be justified, a build without a target's code, needs the layer split first (L-B is its precondition, as legacy.md says).
- linux.md asks that clock enlightenments get neutral names (E2): in this structure `interface.hv_surface.mask_features` is neutral and `--windows-frequency-msrs` becomes one alias among others.

### 7.10 Open design questions

1. **Where do L3 and the L0 traits live?** A new `hvmkit-machine` crate (clean, but `hvmkit-monitor` and `hvmkit` both depend on it, and every crate that defines a spec enum would be depended on by it) versus modules of `hvmkit-monitor` (fewer crates, weaker boundary). Lean: a crate, because rule 7's layering test is cheapest to state across crates.
2. **Profile as Rust consts or a data file.** (Superseded in part by 7.12: a supervisor needs a stored form.) A file (TOML or similar) makes profiles editable without a build but adds a parser dependency or a hand-written one, and needs a bounded, hostile-input-tested parser. Lean: Rust consts now, a file only on the owner's request.
3. **Does `GuestDialect` survive?** In this design it is `interface.hv_surface.dialect` and the CLI flag remains an alias. A Hurd or Windows-Path-P guest has `hv_surface: None`. Does Linux want `hv_surface` to be a *named* thing too (today it is the default)?
4. **Trait objects or generics for the seams.** The monitor is hot and tested with fakes; `Box<dyn ...>` is simpler, generics are faster. The exit loop has a cost budget nobody has measured; measure before choosing.
5. **Report stability.** The profile header prints only when non-default; every new section prints only when non-zero. Agree for all three targets.
6. **Who owns L3?** It touches every target's flags. Suggest one owner per migration step and the owner's approval before M3 (it adds a public flag).
7. **Does the firmware belong to L1 as a platform or to L0 as a loader?** It decides where the reset vector, the variable store and the table handoff live; the Linux-through-UEFI stage and the legacy BIOS question both depend on the answer.

### 7.11 Per-target pins that survive the migration

Each target keeps its own golden and a "changes nothing but its own fields" test, now per profile: `linux_golden*` (default), a `windows_hyperv` profile golden once the profile exists, `multiboot-pc` golden. A change to L0 must pass all three; a change to a target's layer passes its own and leaves the others untouched by construction.

### 7.12 Use first: how hvmkit will be used decides where the layers and repositories go

Added 2026-12-20 on the owner's remark that the layering question can only be answered from how hvmkit will be used: it should become **the hyperward equivalent without C# and without Hyper-V's host service layers**, possibly housed by a top-level repository (working name `hypervkit`). This subsection ties that to 7.2 to 7.11. Sources: `docs/control-plane-design.md` (options a, b, c; section 9 protocol sketch; owner questions O1 to O10, **open when written; since decided: 7.14**), `docs/vsock-hyperward.md`, `D:\code\hyperward-rs\AGENTS.md` (a Rust workspace of optional front ends for hyperward: a broker client crate and a CLI; read for its first lines only). I did not re-read hyperward's code.

**What "hyperward equivalent" asks for** (the use cases; each is a requirement on a layer):

| Use | What it needs | Layer it lands in | State |
|---|---|---|---|
| U-1 Inventory and lifecycle: define, start, stop, pause, list, events | a VM definition that is stored, a supervisor that starts one worker process per VM, events out | L3 (the definition) and a new L5 (supervisor, broker) | designed (`control-plane-design.md` option c, section 9); nothing built; O1 to O10 since decided (7.14) |
| U-2 Guest agents: exec, files, console of record over a hypervisor socket | hvsock or virtio-vsock carrier, the length-framed agent protocol, per-target guest agents | L2 (carrier, exists: `hvmkit-guestlink`, `HvSockRelay`) plus guest-side agent code | carrier exists, no guest has used it; agent is hyperward's C# today |
| U-3 Console and display | serial of record, framebuffer snapshot, a viewer, input | L0/L2 plus a viewer front end | serial and snapshot exist; the viewer is excluded from the workspace |
| U-4 Disks and networks | image files with a write policy, a switch, DHCP/ARP/ICMP peer | L0 backends (exist) | exist, library-level |
| U-5 Research and conformance: record what a guest does on first contact, replay protocols in CI | trace, golden profiles | L0 plus the profile pins | the use that drives the current work; no Windows guest yet |
| U-6 Embedding by other Rust projects as a test lab | stable library surface, no daemon needed | L0 to L3, no L5 | possible consumers named by the sibling sessions (pxekit, netlab); **not checked** |

**What "free from C# and the Hyper-V service layers" does and does not remove.** It removes the *host* side of Hyper-V: WMI, `vmms`, `vmwp`, the registry-held VM configuration and the broker's `IHyperVBackend` indirection. hvmkit already is the VMM, so nothing has to be wrapped. It does **not** remove the *guest-facing* Hyper-V interface (VMBus, the IC protocol, hvsock): a Windows guest has only Hyper-V drivers, so L2's Hyper-V enlightenment code is exactly the replacement for what `vmwp` does for the guest, and it stays. The generated artefact that replaces `vmms` is the control plane (L5) and the replacement for the VM configuration store is the machine profile (L3).

**Consequences for 7.2 to 7.11:**

1. **The machine profile becomes the VM definition.** A supervisor must store, list, edit and send a definition to a worker, so L3 needs a bounded, serialisable form. That reverses my earlier lean in 7.10 item 2 (Rust constants only): constants stay for the built-ins, but a text form of a profile is required once there is a supervisor. A hand-written, bounded, hostile-input-tested parser is the repository's habit (no dependencies, `unsafe` forbidden); whether the sibling bounded-JSON project fits the dependency policy is **not checked** and is an owner decision. Rule 3 of 7.7 (L3 is pure) is what makes this cheap: a profile can be parsed and validated by the supervisor without starting a partition.
2. **A sixth seam and a new layer.** Add `Control` to the seams of 7.3: the worker takes `Command`s in (start, stop, pause, console input, attach) and emits `Event`s out, over a trait defined in L0; **`hvmkit-monitor` never learns what the transport is** (named pipe, TCP loopback, in-process channel for an embedder). L5 holds the supervisor, the broker-facing protocol and the client library. L5 may depend on L3 and L0 types; **L0 to L2 never depend on L5**.
3. **One worker process per VM** (the vmconnect split, option c). This also answers the standing finding that two partitions in one process fail at the second `WHvMapGpaRange` (0xc0370008): the supervisor starts a second process. It means L0's "one partition" assumption stays valid and nothing in the layering needs to make the monitor multi-partition.
4. **Per-target guest agents are part of the target.** A target's machine profile names its agent (Linux over virtio-vsock or hvsock, Windows over hvsock). The agent protocol is language-neutral (`hvmkit_guestlink::frame`); a Rust agent removes the .NET dependency in the guest, which is the one place C# would otherwise remain. Guest-side code is a *separate artefact* (built for the guest, never linked into the VMM, and **no guest binary enters the tree**, per `AGENTS.md`).
5. **Security moves with the layer.** The VMM layers keep the invariants of `AGENTS.md` (no partition without the owner's word, loopback-only relay with an empty allow-list, no ACL on the relay: finding F2). Who may start a partition, per-VM tokens and policy tiers are L5 concerns (`control-plane-design.md` section 5) and are not decided by any target document.

**Where the code lives: three options for a top-level repository.** Today every project in `D:\code` is its own repository and the root tracks only shared notes (`AGENTS.md`), so a new repository is a normal move. `hvmkit`'s documents cite crate and file paths heavily, which makes a relocation a large mechanical change; that argues for doing the layering **inside** hvmkit first (M0 to M5 of 7.8) and any relocation after, as one mechanical commit with a path map.

| Option | What it is | For | Against |
|---|---|---|---|
| **K1. `hypervkit` above, `hvmkit` unchanged (recommended)** | A new repository, a Cargo workspace holding L3 (`machine`), L5 (`control`: protocol types, supervisor, client library), the guest agents, the CLI and the viewer; it depends on the `hvmkit-*` crates by path or git. hvmkit stays the VMM (L0 to L2) with its own gates, invariants and "never push" rule | zero churn in hvmkit; different rule sets (VMM invariants versus control-plane security) in different repositories; dependency direction is a repository boundary (hypervkit → hvmkit, never back); the existing `hyperward-rs` crates can move or be re-pointed | L3 is needed *by* hvmkit's CLI (`--machine`), so the profile type would sit above the VMM that consumes it: either L3 stays in hvmkit (and hypervkit re-exports it) or the CLI moves up. Lean: L3 stays in hvmkit, because it is pure data and the VMM's validation depends on it |
| K2. `hvmkit` becomes the umbrella | Rename or restructure hvmkit as the workspace root; add `control`, `agents`, `cli` members | one set of gates; simplest to build | the research-prototype rules (never push, partition word, no-binaries) would govern a product-shaped control plane; the control plane's different security posture lives under the VMM's AGENTS.md; docs churn at its largest |
| K3. Several repositories by layer | `vmm-core`, `machine`, `control`, `agents`, targets | hard boundaries | a version-skew problem between repositories for a project with one maintainer and one consumer; gates and AGENTS.md multiply; premature |

**Recommendation: K1.** Layer inside hvmkit first (7.8); when the supervisor design (the O questions) is accepted, create `hypervkit` holding L5, the agents, the CLI and the viewer, depending on `hvmkit-*`. Keep the crate names `hvmkit-*` (a rename is churn with no behavioural gain) and name new crates for what they are (`hvkit-control`, `hvkit-agent-*`, `hvkit-cli`). Decide the repository only after the owner answers whether hyperward's C# front ends stay as clients of the new control protocol (options a/c of the control-plane note) or are retired in favour of the Rust CLI.

**Questions this adds for the owner** (none taken; default in brackets): (1) Is the control plane (L5) to be built in this effort, or is hvmkit to stay an embeddable library plus a CLI for now? [library plus CLI]. (2) Do hyperward's C# front ends stay as clients, or does the Rust CLI replace them? [stay; no change]. (3) Repository: K1, K2 or K3? [K1, deferred]. (4) A serialised machine profile format and who writes its parser [Rust consts; no file]. (5) Is a Rust guest agent wanted, replacing the .NET and C# agents in guests? [no; hyperward's agents stay]. (6) The control-plane questions O1 to O10 of `control-plane-design.md`, which this section does not answer.

### 7.13 Check against the code and the merged note (2026-12-20)

`docs/architecture-layering-2026-12-20.md` (f0dc391) now decides layering, profile shape, dependency rules and migration order; **7.2 to 7.11 are kept as the Windows input to it, not as a second plan.** Where 7.12 recommends a control plane, a Rust agent or a repository, note decisions D7 to D10 defer them; the owner's "hyperward equivalent without C#" remark that prompted 7.12 is not mentioned by the note, so whether it reverses D7 to D10 was an open owner question (**D7 since answered: see 7.14**). Three read-only subagent checks were run against the tree (no build, no run); what they found that changes this document or should inform the note's steps (line numbers as reported, **not re-read by me**):

- **M0 already exists** (2f0bc51): `crates/hvmkit/tests/resolved_config_snapshot.rs`, goldens under `tests/golden/resolved_config/`. Extend it; 7.8's M0 row is done. Gaps: it copies `main.rs`'s private field filling by hand, and its command lines are a chosen set, not every CLI test invocation.
- **A profile cannot describe a whole run.** Kernel, initrd, command line, CPUs, RAM and timeout live outside `VmConfig`, so `from_vm_config`/`to_vm_config` (7.8 M1) covers configuration only, as the note's section 5 also says.
- **Desugaring has derived and order-dependent cases:** the Windows dialect overrides the offer and hypercall profiles and enables the IC engine; `--net-switch` sets `net`; `--netvsc-trailing-pad 0` still enables netvsc; `--framebuffer`, `--console-of-record`, `builtin-kvp-daemon`, `--shutdown-after` and `--net-peer` change other settings; `--probe` order sets default instance and name; check order decides which refusal is reported. The CLI refuses `--ic-host-shaped` under Linux and the library ignores it.
- **7.6's moves are not enough for the monitor to stop naming guest interfaces:** `vm/channels.rs` (VMBus/IC logic), `run_report.rs`, `bus.rs` (owns the PIT, CMOS and PM device models) and `schedule.rs` also call across layers, beside `monitor.rs`, `exits.rs` and `handle.rs`; `synthdev` is not listed. `pci_host` and `chipset_host` (platform) use virtio and ATA devices (guest interface).
- **Edges the rules must list or allow:** `hvmkit-virtio` depends on `hvmkit-pci` (guest interface to platform); `hvmkit-sys` has upward dev-dependencies on `-boot`, `-hv`, `-vmbus`; `-netport`/`-netpeer` are adapters (note), not L0 (7.2 was wrong there).
- **The L0 traits have no cycle-free home as drawn.** A trait in a module of `hvmkit-monitor` (note D2) cannot be implemented by the crates below `hvmkit-monitor`. `BlockBackend` and `NetBackend` live in `hvmkit-virtio`, `virtio`, `boot` and `vmbus` each have a guest-memory trait, and there are two `Clock` traits (`hvmkit-monitor/src/clock.rs`, `hvmkit-chipset/src/clock.rs`). M4 needs either a small low crate or traits kept where they are; D2's own reversal test ("a boundary a module cannot hold") may be met here.
- **Target names below the profile layer** are wider than rule 3's allow-list: besides the profile enums and `GuestDialect`, `WINDOWS_*` constants and `windows_*` functions in `hvmkit-hv` and `-netvsc`, the `multiboot` module in `-boot`, and `windows_*`/`multiboot*` items in `hvmkit-monitor`.

### 7.14 Owner decision: a hyperward replacement is in scope (2026-12-20)

**Decided by the owner in chat, 2026-12-20:** asked "should a hyperward replacement be in scope now, reversing the note's deferral?", the answer was **"Yes, in scope"**. This reverses decision **D7** of `docs/architecture-layering-2026-12-20.md` (no control plane now). It does **not** by itself decide D8, D9 or D10 (D8 and D10 were then decided: 7.15), start a partition, or by itself answer O1 to O10 (**O1 to O10 were then decided: see the paragraph after the Order below**). It authorises no code in this phase. The architecture note is not this document's to edit; its owner should record the reversal there.

**What the note's own reversal clauses now reopen:**

| Note item | Reversal clause | Consequence now | Proposed (not decided) |
|---|---|---|---|
| D7 | the owner starts the control plane: add the `Control` seam at L0, design the serialised profile, revisit D2 and D9 | triggered | do all three, as below |
| D2 (modules, no new crate) | a second assembly point, such as a supervisor building a `Vm` from a profile | triggered | one low crate for the profile, `validate` and the L0 traits; this also removes the trait cycle of 7.13 |
| D3 (profile as constants) | a supervisor is built | triggered | a bounded text form of a profile with a hostile-input test suite, its own step |
| D9 (repository) | D7 reversed and the supervisor design accepted | due once the design is accepted | K1 (7.12): `hypervkit` holds supervisor, client, CLI, agents, viewer |
| D8 (C# front ends stay) | the owner wants a Rust-only front end | **open** | the remark "free to avoid C#" points to a Rust CLI and supervisor, hyperward left untouched for Hyper-V VMs |
| D10 (no Rust agent) | the owner asks for a guest agent | **open** | Linux: hyperward's C agent over virtio-vsock needs no rewrite (inferred, never run); Windows: its agent is C#, so "no C#" means a Rust agent |

**Scope of a first usable replacement** (measured against hyperward's operations as a subagent reported them from `OpCatalog.cs`, 53 operations; not re-read by me):

- **First:** define (a profile plus its run inputs: kernel, disks, RAM, CPUs, which 7.13 shows live outside the profile), list, start, stop (graceful and forced), status and events, streaming console, then guest exec.
- **Later:** pause and resume, disk creation, ISO, networks, screenshot and input.
- **Not meaningful or far off:** checkpoints and save, Hyper-V export and import, WMI host settings, external-switch binding.
- **Gaps in hvmkit:** no persistent VM object, pause, snapshot, forced stop or streaming console tap (`control-plane-design.md` section 9.4, dated 2026-12-19; `vm/controls.rs` and `handle.rs` had uncommitted edits by another agent when this was written, so re-check).
- **The hard limit is unchanged:** only Linux and Multiboot guests run today. A replacement can manage those; it cannot manage a Windows guest until the boot path exists (section 1.1).

**Order** (the stages of `control-plane-design.md` section 10, with its hyperward-side stages 4 to 6 replaced if D8 goes Rust-only): (0) O1 to O7 decided (below); (1) pure protocol crate and a fake worker, no partition; (2) `serve` mode against a fake VM, with the stop handle and console tap; (3) `serve` on one real partition, owner's word; (4) Rust supervisor and CLI against the fake, one worker process per VM (D6); (5) real run. Layering steps M1 to M3 precede stage 2, because `start` sends a profile.

**O1 to O10 are decided (2026-12-20 and 2026-12-21, by the owner in chat).** O1 to O7: the owner accepted the seven defaults of `control-plane-design.md` section 13. O8 to O10: the owner told the design session to take the defaults, and `docs/hypervkit-design.md` records them: the supervisor is one Rust service that is also the broker (O8); hypervkit owns the client-to-broker and supervisor-to-worker protocols and hvmkit owns only the `Command` and `Event` types (O9); a `console` tier exists before any console stream is exposed (O10). The owner also told it to take the defaults for its Q1 to Q14. This is the owner's word as relayed in chat to another session and recorded in that document; this note did not hear it first-hand. **Three documents still call these open and are stale on this point:** `AGENTS.md`, `control-plane-design.md` section 13 and `docs/architecture-layering-2026-12-20.md` (D7). Deciding a question authorises no code, repository, dependency, toolkit or partition run; the repository is still not created, and each partition run needs the owner's word in chat. **Order, decided by the owner in chat, 2026-12-21:** the supervisor and CLI come **before** the first real partition run (H5 and H6 before H7 of `docs/hypervkit-design.md`; the alternative H7a was not chosen). This reverses the order of the layering note (C3 before C4) and of `control-plane-design.md` stages 1 to 4; the design's section 9.1 lists the reason and the cost (a fault at the first run may lie in any of worker, supervisor or CLI). It still authorises no partition run: each one needs the owner's word in chat. **Departures 2 to 5 of the design's section 9.1 (worker binary in hypervkit, M3b merged into H2 after M4a, M4's other seams unscheduled, the L0 `Command` and `Event` types arriving with the seam at H4) were left on their defaults by the owner in chat, 2026-12-21.** **The supervisor-to-worker framing (section 5.2: channels multiplexed over one pipe, not NDJSON with a second console pipe pair) was also left as designed by the owner in chat, 2026-12-21.**

### 7.15 Owner decision: the replacement is all Rust (2026-12-20)

**Decided by the owner in chat, 2026-12-20:** asked "should the replacement also drop hyperward's C# front ends and guest agents?", the answer was **"Yes, all Rust"**. Following 7.14, this reverses **D8** (C# front ends stay) and **D10** (no Rust guest agent) of `docs/architecture-layering-2026-12-20.md`. The architecture note's owner should record both.

**What the replacement therefore includes**, all in Rust: the supervisor and broker (policy, audit, approval), the client library, the CLI, a graphical front end, the viewer, and the guest agents for Windows and Linux. The frame format already exists in Rust (`hvmkit_guestlink::frame`); `hyperward-rs` has a broker client and CLI whose framing and text cleaning can be reused, though its operation set is tied to the C# catalogue (subagent report, not re-read).

**Not decided, and not to be assumed:** whether hyperward itself is retired for Hyper-V-hosted VMs or simply left alone; the repository (D9, K1 recommended); the GUI toolkit (a dependency decision, with `unsafe` confined as the repository rules require); whether the Linux agent, written in C and needing no change over virtio-vsock (inferred, never run), is rewritten for uniformity (read here as yes, "all Rust"; correct me if not); O1 to O7 (now decided, above).

**Rules that carry over:** no guest binary enters any tree; the agents are built for the guest and never linked into the VMM; L0 to L2 never depend on the control plane; a Windows agent cannot be tried until a Windows guest boots.

## 8. Cross-target questions

`docs/targets/legacy.md` appeared while this note was being finished and was read (sections 7, 8, 12, 13); `docs/targets/linux.md` did not exist yet (checked 2026-12-20), so questions to Linux are written to be answerable without reading it. Neither file was edited.

**Responses to legacy.md section 13 (no conflict found; one disagreement of emphasis):**

- **L13.1 profile enum.** Agree in principle with a machine-profile selector, with one change: the profile should be a struct tree (section 7.4), not an enum, because Windows Path P and Path E share boot and devices and differ in the interface layer and interrupts; `GuestDialect` becomes `interface.hv_surface.dialect`, and boot method is a field of the profile, so `LegacyPc` and `Multiboot` stop overlapping. A table of legal combinations in one function (their 12.1) is welcome and Windows would add its rows. Not an objection to L-A.
- **L13.2 guest clock.** W15 is about the Hyper-V time-sync IC and `VmConfig::guest_clock` (the Windows guest being handed host time), not about a CMOS RTC. A legacy RTC reading host time is not a counter-example; the Windows firmware path needs the same RTC for `GetTime` and will want the same host-time source behind a `Clock` trait. Windows asks only that the RTC stay on the legacy/chipset opt-in and not become the default bus (`win.rtc.default-bus` is therefore a Windows-firmware row, off unless requested).
- **L13.3 shared chipset models.** Agree: `apic` namespace (`ioapic`, `hpet`, `rtc`) shared, `pc` namespace legacy. Windows consumes `ioapic`, `hpet`, `rtc`, `pic` and `pit` (Path P), and the 8042 (input) and CMOS map (firmware RTC); the `pc` namespace is shared in practice for Path P.
- **L13.4 hide the Hyper-V CPUID leaves.** No objection from Windows for a legacy-only CPUID profile behind a flag. Windows Path P would want the same profile (no hypervisor surface); this is `interface.hv_surface: None` in section 7.4.
- **L13.5 string I/O.** Windows is 64-bit and uses the wide decoder; no Windows evidence yet that it hits string MMIO. Suggest the legacy document owns the design (it has the run evidence in 16- and 32-bit) and Windows only requests 64-bit coverage when a first-contact trace shows a refusal (`mmio_refusals` by name).
- **L13.6 disk naming.** Windows would use a shared `hvmkit-storage` crate (or a device-named pair `hvmkit-ata`, `hvmkit-ahci`), not a legacy-only name; AHCI and the ATA PIO model share the ATA command layer and `BlockBackend`. Prefer the neutral name.
- **L13.7 two partitions per process.** No Windows need.

**Where legacy.md and this note touch (not conflicts, but read them together):** Windows' interrupt-delivery rung (`win.interrupts.delivery`) and legacy's `hurd.pit-delivery`/R5 are the same work, with legacy holding the only run evidence; the SMP tables (`--multiboot-smp-tables`) are the MADT writer a Windows firmware path would reuse; legacy's BIOS question (their 2.3, default "never") and Windows' F-D ("no firmware") are both answered no, and a shared firmware loader (section 8 item 1 below) is the only firmware either would accept; their section 9 invariant 5 (stubs assembled at test time, no binaries) is the same rule as ours.

**Responses to linux.md (skimmed: its 3, 4, E2, E3 and section 8; no conflict found):** (a) linux.md asks that a clock-enlightenment feature Linux needs (E2: frequency MSRs, reference TSC) get a neutral name with the `--windows-*` flags as aliases, and that Linux never run the Windows dialect to get one. **Windows agrees**: the field and flag names `windows_frequency_msrs`, `--windows-reference-tsc`, `--tsc-hz` should become neutral (`clock_features`, `--hv-frequency-msrs`) with the old spellings kept as aliases that still require the Windows dialect only if the owner wants them to; the mask arithmetic and the "a field without its dialect is a usage error" rule would change for the neutral spelling, so that is a joint decision, not Windows' to make alone. (b) linux.md's E3 proposes a storvsc present LUN for Linux from the same read-only backend as `win.disk.readonly`; **the responder's present-disk path is shared work**, with the Windows profile keeping its own completion rules (byte 23, srb status set, never-write, no path printed). Whoever lands it first should put the SCSI command set behind a profile-neutral module so neither target forks it. (c) Windows consumes, and does not duplicate, linux.md's virtio attach and read-only blk backend (E1) for the firmware rehearsal (stage 4 of the plan). (d) Both documents record the same invariant rows (Linux default byte-identical, a Windows model's output never a Linux test input).

**Questions from this target to legacy and Linux:**

1. **Firmware is a shared deliverable** (reset-vector start, read-only top-of-4-GiB mapping, variable store, table handoff). Windows needs it; Linux has its stage 4 ("Linux through UEFI", `docs/windows-guest-plan.md`) and legacy needs a real-mode start for any BIOS-style entry. Who owns it? Proposal: a shared rung under a neutral id (`fw.*`), sequenced by Windows' need, proved first on a Linux EFI-stub kernel.
2. **Interrupt delivery** (`chipset.ioapic-delivery`, `hurd.pit-delivery`, `win.interrupts.delivery`) is the same work. Legacy has the only real evidence (PIT ticks to a Multiboot stub). Can legacy own the I/O APIC/HPET/EOI proof and Windows consume it?
3. **ACPI profile L and the HPET table:** legacy has `smp_tables` and the legacy PC devices and will want a legacy FADT; Windows wants profile L. One builder variant for both? The `HPET` layout has no source for anyone.
4. **Disk models:** if AHCI is built for Windows, should the legacy target use it, or does it stay with the ATA PIO model? Hurd's IDE needs are a different quirk surface (`--ide-compat legacy`); AHCI would not replace it.
5. **Dialect, boot method and profile (sections 7.4 and 7.10 item 3).** Does legacy want `GuestDialect::Legacy`, or is boot method plus opt-in devices enough? Does Linux want its own named dialect (today it is the absence of one)?
6. **Report stability rule:** do both agree that new report sections print only when non-zero and a new counter saturates?
7. **Hypercall and MSR policy:** unknown-MSR policy is shared and unresolved (matrix G11); Windows and Hurd probe different MSRs. Per-dialect default or owner's flag?
8. **Run envelope:** the approved envelope (256 MiB, 60 s, no disk) blocks Windows and, for a different reason, a Hurd install. Ask the owner once for a two-tier envelope instead of three separate asks?
9. **Linux's virtio path** (balloon, vsock, console attach) is the platform rehearsal for several Windows rows (stage 0 and 1 of the plan). Which rows of the Linux target must reach `[ok]` before Windows rung B5 is meaningful?
10. **Where does Path P (Windows without Hyper-V leaves) belong,** in this target or the legacy one? I treat it as Windows' to *request* and legacy's to *build* (the chipset), because the platform is shared.

## 9. Owner questions (none taken; defaults in brackets)

| Id | Question | Default |
|---|---|---|
| W11 / B-Q1 | Firmware route F-A, F-B (recommended), F-C; who supplies and builds the image; any download | none; nothing boots |
| B-Q3 | Boot disk: AHCI (recommended), NVMe, or virtio-blk; fetch the AHCI/ATA/NVMe specifications (source, filename, size) | none; `win.disk.ahci` stays blocked |
| B-Q4 / W13 | Install route: prepared disk image, ISO as optical (needs ATAPI), driver medium; who accepts licence terms | none |
| W12 / B-Q5 | A backing file, size cap, write policy | no disk |
| W14 / B-Q9 | A Windows run envelope: RAM, vCPUs, wall time, snapshot | the approved envelope; no Windows run |
| B-Q7 | Console: serial only, or a framebuffer plus keyboard | serial only |
| B-Q10 | ACPI order: hardware-reduced first (exists) or legacy PM first | hardware-reduced |
| W15 | May the host set the guest clock | samples only; no flag |
| W3 | VMBus version ceiling for Windows | 5.3 |
| W4, W5, W10 | Offer VSS; file copy; pursue enhanced session | no |
| (new) | Whether `--guest-dialect windows` should imply the host IC policy | no; separate flag |
| (new) | Whether the first-contact trace (section 4, item 4) may be on by default for the Windows dialect | off until asked |
| (new) | Whether to ask for a two-tier envelope for Windows and Hurd (section 8, item 8) | no ask |
| inherited | symbol-server authorisation (stay, widen, withdraw); the three unpublished hypervisor PDBs; relay ACL (F2); the unknown-MSR policy; approval to push | unchanged |

## 10. What was not done

No partition, VM or Hyper-V script; no download; no Ghidra analysis (read-only, nothing opened for this pass); no code or ROADMAP edit; no figure re-measured; `docs/targets/linux.md` skimmed late by grep only (its section 8 and rows E2, E3); `docs/targets/legacy.md` read late, sections 7, 8, 12, 13 only; the catalogue not re-queried; the other `docs/ghidra-*.md` findings read only through the documents named in section 0. Every claim of Windows behaviour above is from decompile or unconfirmed, and no Windows guest has run.
