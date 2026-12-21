# Target: Linux guests

> Layering, the machine profile, dependency rules and the migration order are decided in `docs/architecture-layering-2026-12-20.md`; this document keeps its per-target content and defers those subjects to that note.

Written 2026-12-20 against HEAD 76797ae (the working tree held other agents' uncommitted edits to `hvworker-hv/src/ic/engine.rs`,
`hvworker-vm/src/vm/{config,handle,multiboot_boot}.rs` and `hvworker/src/cli.rs`; they were not read as part of the design and nothing
here depends on them, except where a line says so). This is **phase 1: a design and organisation document.** No source file was changed,
no partition was started, nothing was downloaded, `D:\hurd` was not touched. One of three target documents: `docs/targets/windows.md` and
`docs/targets/legacy.md` belong to sibling sessions and this file edits neither.

How to read the tags. **[run]** a partition run is recorded (the ROADMAP row or run document is named). **[test]** a pure test passes, no
guest involved. **[decomp]** read from a Windows decompile (not a Linux fact). **[unconfirmed]** a claim that no source or recorded run
here supports, usually from memory. **[kernel]** read from the host's WSL2 kernel image, in memory, read-only (`docs/linux-guest-plan.md`,
`docs/storvsc-from-kernel-image.md`, `docs/netvsc-from-kernel-image.md`). Protocol claims in this document were **not** re-read from
`primarysource` in this pass (the catalogue holds no VMBus, TLFS or Hyper-V document, `docs/windows-vmbus-needs.md` section 1); they are
cited to the repository document that records their source, and where that document says "from memory" so does this one. Owner decisions
(`PLAN.md` D1 to D7, the `W`, `AR`, `B`, `Q` and `O` questions) are not taken here; each appears below only as a question.

## 1. What a Linux guest needs from hvworker

The guest in every recorded run is the host's WSL2 kernel 6.6.87.2, read in place from `C:\Program Files\WSL\tools\kernel` and never
copied (`docs/linux-guest-plan.md`, step 1). Its embedded configuration is the only Linux configuration this project has seen; every row
of the table is therefore "what that kernel configuration asks for", not "what Linux asks for". **[kernel]**

| Need | What the guest does | What hvworker provides | Where |
|---|---|---|---|
| **Boot protocol** | 64-bit entry of a bzImage (boot protocol 0x20f, `pref_address` 0x1000000, `loadflags` 0x01), `boot_params` zero page, e820, command line, initramfs fields | `hvworker-boot::boot::plan` / `plan_with_pci` / `plan_with_framebuffer`: the whole memory image, GDT, identity page tables and the 64-bit entry state; loader fields `type_of_loader` 0xFF, `ramdisk_image`, `ramdisk_size`, `cmd_line_ptr`, `acpi_rsdp_addr`, e820. Layouts from the kernel.org boot protocol files (`docs/sources.md` S12) | `crates/hvworker-boot/src/boot*`, `setup.rs` |
| **ACPI (mandatory for this kernel)** | `CONFIG_ACPI=y`, `CONFIG_OF` unset, `CONFIG_X86_MPPARSE` unset: processors, the VMBus device, the I/O APIC and the RTC are found **only** through ACPI tables **[kernel]** | RSDP rev 2, XSDT, FADT rev 6 hardware-reduced (sleep control register at port 0x608, `\_S5_`), MADT (local APICs, optional I/O APIC), DSDT with `Device(VMBS)`, optional PCI host bridge, MCFG, `PNP0B00` RTC | `hvworker-boot::acpi` |
| **Hyper-V interface** | CPUID `0x40000000..` (`Hv#1`), hypercall page, SynIC, `HvPostMessage` (0x5C), `HvSignalEvent` (0x5D); privilege flags 0x47f, hints 0x228 seen | partition properties (xApic emulation, synthetic feature mask, exits 0x422), `hvworker-hv` constants, `hvworker-vm::hypercall` (profile `LinuxObserved`: 0x5C and 0x5D served, everything else `0x0002`) | `ROADMAP` `guest.linux`, `feas.synic`; `docs/enlightenment-matrix.md` |
| **VMBus** | version 5.3 `INITIATE_CONTACT`, offers, GPADLs, ring open, signalling | `hvworker-vmbus::Host` (version ceiling, GPADL and channel caps, `OPEN_REFUSED` rules), offers in `hvworker-vm::vm::offers` (`OfferProfile::LinuxObserved`) | `vmbus.host`, `docs/vmbus-observed.md` |
| **hv_utils** (heartbeat, time sync, shutdown, KVP) | negotiate, answer heartbeat, time sync, graceful shutdown, KVP through a userspace daemon | `hvworker-hv::ic` codecs (`IcProfile::LinuxObserved`), the monitor's IC channels, optional periodic engine | `ic.*` rows |
| **hv_storvsc** | a 16-target scan: INQUIRY then REPORT LUNS on every path/target | `StorProfile::LinuxObserved`: handshake and an **absent target** for every LUN. **No disk is ever shown.** Library only under the Linux dialect: the tests install it as a probe channel, and `hvworker run` offers no such channel | `vmbus.storvsc.stage2` |
| **hv_netvsc** | NVSP init, receive/send buffers, RNDIS control, frame path | `hvworker-netvsc` (`NetProfile::LinuxObserved`): handshake, RNDIS control, bounded frame path with a `FrameSink`. **No console line names a net device**; the test init brought up `eth0` and sent frames through it (`docs/vmbus-storage-plan.md`, netvsc stages 2 and 3). The guest's own view (MAC, MTU, link) was not read back; no peer behind it. Library only under the Linux dialect, like `hv_storvsc` | `dev.netvsc`, `vmbus.netvsc.stage3` |
| **hv_balloon** | offered by the kernel as a driver | **Not offered.** virtio-balloon is attached instead and records pages; it does not reclaim host memory | `dev.balloon`, `arch.balloon.reclaim`, AR question 8 |
| **virtio fallback** (D6) | `virtio_pci` / `virtio_mmio` (`CONFIG_VIRTIO_MMIO_CMDLINE_DEVICES` unset, so MMIO needs ACPI or DT; PCI is used) | `hvworker-pci` (config mech 1, ECAM, MSI-X) and `hvworker-virtio`: console, net, balloon, GPU (2D), block, vsock, entropy models; console, net, balloon and GPU are attached | `dev.virtio.attach`, `dev.net`, `dev.gpu.model` |
| **Console** | `ttyS0` 16550 at 0x3F8 (earlycon + console), or `hvc0` through virtio-console (`8250.nr_uarts=0 console=hvc0` avoids the irq 4 clash) | `hvworker-vm::devices` UART, `--console-of-record hvc0` | `dev.irqclash` |
| **Clocks** | TSC calibration; with no PIT tick and no frequency MSRs the guest hangs, so the default command line carries `tsc_early_khz=3000000 lpj=12000000` | the Hyper-V MSR clocksource and enlightened xAPIC work; **frequency MSRs and the reference TSC page are not offered under the Linux dialect.** A pure model (`hvworker-hv::reftime`) exists, unwired | `hv.freqmsr`, `docs/enlightenment-matrix.md` G2 to G4 |
| **SMP** | INIT/SIPI to application processors, topology | 1 to 8 vCPUs accepted, each on its own host thread; the hypervisor's APIC handled INIT/SIPI; topology CPUID overrides give `Max logical packages: 1` | `sys.smp`, `smp.apicid` |
| **Memory** | RAM below `ram_limit` (0xC000_0000 with PCI, else 0xFEC0_0000) | `GuestMemory` over `VirtualAlloc`, `--mem-mib` from 64 MiB up to the RAM limit (4076 MiB, or 3072 MiB with a PCI device; the parser's outer bound of 16384 is never reachable), 256 MiB in every run | `dev.memory`, `vm.config` |
| **Power off / reset** | ACPI S5 write to port 0x608 | `Ending::GuestPoweredOff`; the shutdown IC drives it | `ic.shutdown.s5` |
| **MSRs the platform does not serve** | AMD MSRs `0xC0010140`, `0xC001001F`, `0xC0010015` and others probed by `early_init_amd` on this AMD host | `hvworker-vm::msr` table; `--unknown-msr fault` (default) or `read-zero-write-ignore` | `vm.msr`, `docs/enlightenment-matrix.md` section 5 |

**ACPI-less operation.** The question in the brief has a flat answer for the only kernel seen: it cannot run without ACPI, because MP
parsing and device tree are both compiled out **[kernel]**. A Linux with `CONFIG_X86_MPPARSE` could find processors through MP tables, and
`hvworker-boot::smp_tables` (written for the Multiboot path, `--multiboot-smp-tables`) already writes an MP table whose layout is
**[unconfirmed]** (from memory, `AGENTS.md`). Whether a Linux kernel built without ACPI would boot on those tables is not known, no such
kernel is on this host, and getting one needs a build or a download (owner's word). ACPI-less is a design option, not a current capability.

## 2. What exists, with evidence

Every "[run]" is one partition, 256 MiB (unless noted), at most 2 vCPUs, at most 60 s, no disk, no external network, the WSL kernel
read-only, with the owner's word in chat (`AGENTS.md`). The most recent whole-set run of the ignored tests is
`docs/partition-run-2026-12-20.md` at 60b6a15: **30 of 33 passed**; all 28 tests of `hvworker-vm/linux`, `hvworker-sys/*` and
`hvworker/real_net_probe` passed, and the three failures are the `two_guests_*` tests (second partition's `WHvMapGpaRange` 0xc0370008). That
run is also the evidence that the Linux default still boots with every Windows and legacy path off. After 60b6a15, one recorded run
repeated two Linux tests: `the_host_kernel_boots_and_answers_the_integration_components` and `ioapic_and_hpet_are_seen_by_the_guest`
passed on `f44aa74` plus 19 changed source files (`docs/multiboot-cli-real-run-2026-12-20.md`). The other Linux tests were last proven
at 60b6a15, and no Linux run is recorded for later trees.

| Capability | Status | Evidence |
|---|---|---|
| Boot of the WSL2 kernel to initcalls, `Hypervisor detected: Microsoft Hyper-V`, `hv_vmbus` version 5.3 | **[run]** 2026-12-17, 2026-12-19, re-run 2026-12-20 | `guest.linux` `[part]`; `docs/linux-guest-plan.md`; `partition-run-2026-12-20.md` |
| Boot **to a shell** | **not done** | `boot.linux` `[open]`; the test initramfs images are hand-assembled and carry no shell (`netvsc` row: "no shell or `ip`") |
| hv_utils heartbeat, time sync, shutdown (3.2) to `GuestPoweredOff` | **[run]** 2026-12-19, twice, 4.5 to 6 s | `ic.kvp-shutdown`, `ic.guestcheck`, `ic.shutdown.s5` |
| KVP | channel opens; **negotiates only once a userspace daemon registers** (E1/E2: `hv_utils: KVP IC version 4.0`, enumerate forwarded, failed `0x80004005` by the driver). **No KVP data has crossed** | `ic.kvp.e1` `[ok]`, `docs/kvp-investigation.md` |
| Periodic IC engine (heartbeat miss count, time-sync cadence, KVP harvest, shutdown outcome) | **[test]** pure; driven by the monitor and opt-in (`--ic-engine`); no timer-driven Linux run is recorded in this document's sources | `win.ic.engine` `[part]` |
| 2 vCPUs: `Brought up 1 node, 2 CPUs`, `Max logical packages: 1`, ICs on both | **[run]** 2026-12-19 twice; >2 vCPUs never run; "ICs on both" means both IC channels (heartbeat, time sync) open. VMBus delivery follows the VP the guest names (tested against a fake hypervisor); no recorded run shows a guest naming a VP other than 0 | `sys.smp`, `smp.apicid` |
| PCI host bridge, virtio-pci console over MSI-X | **[run]** 2026-12-19 (8 interrupts, none dropped) | `dev.virtio.attach` `[ok]`, `boot.pci` `[ok]` |
| virtio-net (switch, peer: ARP, DHCP DISCOVER/OFFER and ICMP seen by a real guest through `hvworker-netswitch` and `-netpeer`), balloon, boot framebuffer (`efifb`), snapshot; the virtio-GPU function is only enumerated (no guest driver) | **[run]** by the built-in probe initramfs and `--framebuffer`; GPU stayed at status 0x1 so snapshots are the boot framebuffer | `dev.netport`, `dev.netpeer`, `dev.fb.boot`, `test.regression` |
| I/O APIC, HPET (undiscoverable: no ACPI table), RTC (`rtc_cmos` registered), irq 4 clash gone with I/O APIC declared | **[run]** 2026-12-19; no interrupt delivery through the I/O APIC has been seen; the clash returned in two regression runs with the chipset off | `dev.chipset.attach`, `dev.irqclash` |
| Synthetic SCSI: handshake and 16-target absent scan | **[run]** 2 runs | `vmbus.storvsc.stage1/2` |
| Synthetic network: init, RNDIS control, a frame injected and completed with status 1 | **[run]** (`netvsc_linux.rs`); no netdev named on the console | `dev.netvsc` `[part]`, `vmbus.netvsc.stage1-3` |
| virtio-block, vsock models | **[test]** only: no file backend, not attached to any guest | `dev.block`, `dev.vsock`, `dev.blk.file` `[open]`, `dev.vsock.attach` `[open]` |
| Linux default byte-identity | **[test]** 13 tests in `hvworker-vm/tests/linux_golden.rs` and 3 in `hvworker/tests/linux_golden_cli.rs`. **The golden bytes are the code's behaviour at b180968, not bytes recaptured from a Linux guest**, and no mutation check was recorded for them | `test.golden.linux` `[part]` |
| Hardening and fuzz | **[test]** bounds audit, six mutation rounds, two fuzz rounds, three security reviews, whose subject is mostly the guest-facing parsers Linux exercises | `audit.*`, `test.mutation.*`, `test.fuzz*` |

What a Linux guest has **never** been shown, and so what is unproven: a root filesystem; a present SCSI LUN; a frame delivered to a `hv_netvsc` interface that guest user space was seen to read;
a `hv_balloon`; a `hyperv_fb`, `hid-hyperv` or `hv_sock` channel; KVP data; any VMBus device bound by a **second** open after a close
(`arch.vsp-rebind`, `[open]`); a clock without `tsc_early_khz` / `lpj`; a timer from STIMER (`hv.stimer`); more than two vCPUs; a boot
with `VmbusOnly` machine shape (no PCI bridge in the DSDT; `vm.profile` `[open]`).

## 3. Invariants that protect the Linux path

These are mostly enforced by tests, not only by prose (6 and 7 are rules). A change that weakens one needs an owner decision.

1. **`GuestDialect::Linux` is the default; only `--guest-dialect windows` changes it.** Windows-shaped fields are off by default, and
   `check_windows` refuses the disk, netvsc, display, clock and hypercall-profile ones without that dialect (`ic_engine` is allowed
   under Linux, `--ic-engine`). `multiboot`, `legacy_irq`, `legacy_pc` and `ide` are off by default and checked by `check_legacy` and
   `check_multiboot`. Some fields (`chipset`, `windows_display`, `offer_rdv`, `hypercall_profile`) have no flag of their own.
2. **The profile pattern.** One enum per layer (`OfferProfile`, `IcProfile`, `StorProfile`, `NetProfile`, `HypercallProfile`, `AtaCompat`),
   with `LinuxObserved` (or `Strict`) the default and the observed bytes; `GuestDialect::{offer,ic,stor,net}_profile()` is the one place
   that maps a dialect to those four (the hypercall profile is mapped by `effective_hypercall_profile`; `AtaCompat` is not dialect-mapped). A new behaviour is a new enum arm or a new default-off field, never an edit of an existing arm.
3. **`linux_golden.rs` transcripts byte-identical.** `crates/hvworker-vm/tests/linux_golden.rs` pins: the VMBus handshake and offers, the
   heartbeat, time-sync, shutdown and KVP exchanges, storvsc absent-target and handshake-only answers, netvsc init and RNDIS answers,
   default port routing (and that nothing but the RTC claims a chipset port without the legacy devices), the run-report text without the
   new sections, `the_default_configuration_has_every_windows_and_legacy_knob_off` and
   `the_default_configuration_s_factories_play_the_linux_bytes`. `crates/hvworker/tests/linux_golden_cli.rs` pins the default options,
   the Windows options being off, and every old help line verbatim and in order. A golden file changes only with a stated reason; a
   change that makes it fail is a change to the Linux path. `crates/hvworker/tests/resolved_config_snapshot.rs` (M0) renders the whole
   resolved `VmConfig` against goldens; the knob-off test asserts only some of the knobs, despite its name.
4. **The report text is part of the contract.** New report sections print only when a counter is non-zero (done for the storvsc
   unexpected-address block and the `vmbus host:` line, 0c254d9); the default report is a golden.
5. **Within the workspace, unsafe lives in `hvworker-sys` only** and refused ring page frame numbers, caps and saturating counters apply to every guest-driven
   number (`AGENTS.md`). Nothing Linux-specific may relax them.
6. **No partition without the owner's word, one partition per process.** Two partitions in one process fails (`sys.twoparts`).
7. **No binary in the tree.** The kernel is read in place; any initramfs a Linux test needs is a builder in code (`hvworker-vm::initrd`,
   `initrd_net`; `stub_asm` builds Multiboot kernels) or a path the user supplies. This is why "boot to a shell" is blocked (section 5, E1).

Known weaknesses of the protection, to be fixed rather than relied on: the goldens prove non-drift only; the last Linux run is two feature
waves old; `linux_golden` does not cover the SMP-table, extint or string-MMIO paths because those are reachable only with the legacy flags
(that is by design; a Linux **boot** would not catch an accidental default, though the resolved-config goldens would); and `VmConfig` has
41 flat public fields.

## 4. Gaps

Grouped by what they block. `G` ids are new in this document; ROADMAP rows are existing or proposed (section 5).

- **L-G1 No root filesystem or shell.** `boot.linux` `[open]` since 2026-12-17. virtio-blk has no file backend wired
  (`dev.blk.file`, an owner decision because the guest controls offsets into a host file) and is not attached. A read-only file backend
  already exists (`ReadOnlyFile` in `vm/config.rs`, used by `--windows-disk` and `--ide-disk`), but no Linux path reaches it; the synthetic
  SCSI shows no LUN under the Linux dialect (`dev.storvsc` `[open]`).
- **L-G2 Clock.** Linux needs `tsc_early_khz` / `lpj` on the command line (a hard-coded 3 GHz in `DEFAULT_CMDLINE`, which is wrong on any
  other host). The opt-ins that would fix it are named for Windows and **require the Windows dialect** (`--windows-frequency-msrs`,
  `--windows-reference-tsc`, `--tsc-hz`); every MSR index and bit in `reftime` is **[unconfirmed]** (from memory) except those the Windows
  decompile confirmed. WHP itself serves the two frequency MSRs when mask bit 11 is set (seen by a real-mode stub guest only,
  `docs/partition-run-2026-12-20.md`), so no monitor model is needed for them. STIMER is untested and may be served by the platform
  (`enlightenment-matrix` G4). No Linux guest has ever read these in a recorded run.
- **L-G3 Synthetic devices stop at the handshake.** storvsc has no LUN; netvsc has no sub-channels (NVSP 6.1 only) or wired peer (`hvworker_netport::NetvscPort` exists but no run installs it);
  `hv_balloon`, `hyperv_fb`, `hid-hyperv`, `hv_sock` have no responder for Linux (the Windows-shaped video/HID responders exist behind
  `windows_display`; the `hyperv_fb` side is untouched and the installed kernel has `hyperv_fb` as a module with no module tree, which
  needs a guest image: owner decision, AR question 7).
- **L-G4 Guest services.** KVP data has not crossed (needs a real daemon in the guest: an image). No second OPEN after a close has been
  run (`arch.vsp-rebind`). The IC engine's cadence is unrun against Linux.
- **L-G5 SMP.** Two vCPUs is the maximum run; 3 to 8 are accepted and untested; VP-aware message and event delivery is written
  (`vm/exits.rs`, `vm/channels.rs`) but has only fake-hypervisor evidence; AP start details for ACPI-booted Linux were seen only as
  "it worked".
- **L-G6 Evidence quality.** Goldens are not recaptures. The Hyper-V leaf/MSR table is second-hand (`enlightenment-matrix` G1). "What Linux
  reads" is inferred from absence of faults, because only MSRs that reach the monitor are counted (matrix section 9). There is no CPUID/MSR
  trace.
- **L-G7 Host-side limits.** The balloon does not reclaim; two partitions in one process fail to map (`sys.twoparts`) and whether two processes work is untried; the unknown-MSR policy is open; the loopback relay
  has no access control (security finding F2, owner question).
- **L-G8 Machine shape.** No `VmbusOnly` boot (a Gen2-like Linux with no PCI bridge); `vm.profile` is `[open]`: no profile field, parse rule or test exists.
- **L-G9 Coverage of defaults.** Only two Linux tests were re-run after 60b6a15 (on `f44aa74` plus 19 files), while 20+ commits changed shared code (`hvworker-vm`, `-hv`,
  `-vmbus`, `-sys`).

## 5. Prioritised enhancements (proposed ROADMAP rows)

Nothing here is started and none of it is added to `ROADMAP.md`; the ids are proposals, prefixed `linux.` so that a target can be read off
a row. "Pure" means the four gates and no partition. "Run" needs the owner's word in chat for one partition run inside the standing
envelope. Order is by what unblocks the most Linux evidence per unit of risk.

| # | Proposed row | What and why | Proof | Needs |
|---|---|---|---|---|
| **E1** | `linux.boot.shell` | Boot to a shell and a root file system, which `boot.linux` has asked for since day one. Two routes, not exclusive. (a) A **read-only virtio-blk** backend over a host file attached on PCI, so the guest mounts a root; this is `dev.blk.file` + attach, and its path policy can reuse the Windows disk's (never written, read-only open, path never printed, network and device paths refused). (b) A caller-supplied initramfs with a shell (no binary in the tree; a path argument already exists). Pure half: hand the existing read-only file backend and its path policy to `hvworker-virtio::blk` and attach it on PCI, with tests of the attach and the refusals. `VIRTIO_BLK` is a module (`=m`) in the WSL kernel (`docs/linux-guest-plan.md`), so the initramfs must carry it, or another kernel is needed. Overlaps `boot.linux` and `dev.blk.file`. Run half: a console line from a shell prompt and a `cat` of a file. | pure: backend tests that fail when read-only is disabled; run: a recorded console transcript | **Owner:** `dev.blk.file` (host file whose offsets the guest controls) and where the guest image comes from (a download or a build needs source, name, size). |
| **E2** | `linux.clock.enlightenments` | Retire `tsc_early_khz=3000000 lpj=12000000` from the default command line **as an opt-in first**: a Linux-valid way to set the frequency-MSR and reference-TSC mask bits, then one boot and read the log. Today those opt-ins are Windows-only by construction (flags named `--windows-*`, refused under the Linux dialect). Propose a dialect-neutral capability field (`clock_features`) that the Windows flags set and a Linux flag may too, so the Linux target does not depend on the Windows dialect. Also record a CPUID/MSR **trace** so "what Linux reads" stops being an inference (L-G6). | pure: mask, cmdline and refusal tests; run: a boot with no `tsc_early_khz`, clocksource name logged, 60 s with no clocksource warning | Owner's word for one run; the frequency-MSR half needs only the mask bit (`win.clock.frequency-properties`), the TSC page is still unexercised; extends `hv.freqmsr`. **Shared with the Windows target** (cross-target question Q1). |
| **E3** | `linux.vmbus.devices` | Make the synthetic devices real enough for Linux to bind them, in order: (1) **storvsc**: let the Linux arm serve the existing `ReadOnlyDisk` (`storvsc/disk.rs`, today Windows-shaped only) so `sda` appears; (2) **netvsc**: wire the existing `hvworker_netport::NetvscPort` and the peer into a run so ARP/DHCP/ICMP work over VMBus, as they already do over virtio-net; (3) `hv_sock` through `hvworker-guestlink` (`win.hvsock.*` rows are the Windows side of the same codec). Each reuses the Linux-verified responder that exists and adds a mode, not a rewrite. | run: guest log lines for `sd 0:0:0:0: [sda]` and a netdev, a recorded ARP/DHCP exchange | E1's backend; the storvsc/netvsc answers for Linux are already tagged **[kernel]** in `docs/*-from-kernel-image.md`. `dev.storvsc`'s "no guest has been shown a present LUN" is the open item. |
| **E4** | `linux.ic.complete` | Finish the guest-service story: a **real KVP daemon round trip** in the guest (E1 image), `arch.vsp-rebind` (unbind and rebind a served channel; this is also what makes the common VSP lifecycle trait safe to build), and a 60 s run of the **periodic engine** against `hv_utils` (heartbeat miss counter, time-sync cadence) so the engine has a Linux run, not only the Windows model. Decide `hv_balloon` (AR question 8 default: no). | run: KVP get/set data crossing; a second OPEN served; a timer-driven heartbeat sequence | Owner's word for runs; a guest image with a daemon (E1). |
| **E5** | `linux.smp.four` | SMP beyond two: a 4-vCPU boot that shows whether the existing VP-aware VMBus delivery works when the guest names a non-zero VP. Also add the **Linux default boot to the regular gate**: the golden tests prove non-drift but nothing after 60b6a15 proved a boot, so a short post-merge partition checklist for the shared crates belongs here (L-G9). | pure: already covered (`monitor_tests.rs`); run: `Brought up 1 node, 4 CPUs`, IC channels open, a heartbeat on a non-zero VP target | Owner's word for runs; `cpus <= 2` stays the standing envelope unless widened. |

Further rows, lower priority, listed so they are not lost:

- `linux.golden.recapture`: replace the code-derived goldens with bytes recaptured from a Linux guest (a captured Linux offer also
  closes `guest_conformance` T6) and run a mutation check on `linux_golden.rs`. Pure plus one run. The open remainder of
  `test.golden.linux`.
- `linux.machine.vmbus-only`: boot with no PCI bridge in the DSDT and only VMBus devices and ICs (`vm.profile` `VmbusOnly`); the Gen2-like
  rehearsal that the architecture review proposes. Existing row `vm.profile`; do not add.
- `linux.vsock.attach`: virtio-vsock plus `hvworker-guestlink` to a guest agent (`dev.vsock.attach`); needs the `virtio_vsock` module,
  which is `=m` in the WSL kernel and so needs a module tree: a guest image. Existing row `dev.vsock.attach`; do not add.
- `linux.display.synth`: `hyperv_fb` and `hid-hyperv` (`dev.synthvid`, `dev.synthinput`); the responders exist from the Windows side,
  the Linux side is untouched; needs a kernel with `hyperv_fb` (AR question 7). Existing rows; do not add.
- `linux.stimer`: existing row `hv.stimer`, only after E2's trace says Linux reads STIMER; the platform may already serve it.
- `linux.acpi-less`: a feasibility note only: which kernel configuration could use MP tables, and whether `smp_tables` serves it. No code.
- `linux.balloon.honest`: existing row `arch.balloon.reclaim` (do not add): make inflate unmap and count, or say plainly it does not.
- `linux.msr.policy`: owner decision on `--unknown-msr` default and vendor gating; the Linux path lives with the lenient and the strict
  policy differently (12 accesses against 4, `enlightenment-matrix` section 5). `vm.msr.policy` is `[ok]`; only the decision is new.
- `linux.smp.aps-over-two`: only if E5 finds trouble.
- `linux.boot.initrd-tools`: a documented way to build a test initramfs outside the tree (a script that reads the user's own files),
  without committing binaries.

## 6. The cross-target boundary

### 6.1 Shared core (no target owns it; a change needs all three targets' agreement)

| Crate / module | Why shared |
|---|---|
| `hvworker-sys` (WHP, the only `unsafe`, exits, MSR action list, interrupts, decoders, clock-frequency properties) | every target runs a partition through it; the wide MMIO decoder is **the one decoder** (`AGENTS.md`: no fallback) |
| `hvworker-vm`: `vm::{monitor, run_loop, exits, handle, hypervisor, schedule, run_report, controls, logs}`, `bus`, `devices`, `clock`, `follow`, `report`, `msr`, `fb`, `pci_host`, `empty_pci`, `services` | the monitor and its bookkeeping; the report is a golden for Linux and is read by all |
| `hvworker-hv`: `cpuid`, `msr`, `synic`, `hypercall` constants, `reftime`, `ic` (codecs and engine; the `LinuxObserved` arm is Linux's) | Hyper-V constants, the integration-component codecs and the clock model |
| `hvworker-vmbus` (`Host`, rings, GPADLs, `probe`, `ProbeMemory`) | one VMBus host serves Linux and Windows; its caps and `OPEN_REFUSED` rules are for all |
| `hvworker-boot`: `acpi` (the builder, with PM, PCI, MCFG, I/O APIC, RTC), `smp_tables`, `setup`/`boot` (bzImage) vs `multiboot`/`loader`/`bootinfo`/`elf` | the **bzImage half is Linux's; the Multiboot half is the legacy target's**; `acpi` is shared (Linux requires it; the legacy MP/ACPI path writes the same tables) |
| `hvworker-pci`, `hvworker-virtio` (queues, transports, models), `hvworker-testkit` | virtio is Linux's D6 fallback and also what the legacy and Windows (path H) targets may use; the ATA model is the legacy target's |
| `hvworker-netswitch`, `-netport`, `-netpeer`, `-netvsc` | one network fabric behind virtio-net and netvsc |
| `hvworker-guestlink` | the vsock/hvsock byte relay to a guest agent |
| `hvworker-chipset` | the I/O APIC, HPET and RTC are Linux-observed; PIT, 8259, 16550-rx, CMOS map, 8042, DMA, VGA are the legacy target's |
| `hvworker` (CLI), `cli` parsing | one command line; the usage rules (what needs what) are shared |

### 6.2 Linux-specific (the Linux target owns these)

- `hvworker-boot::{setup, boot}` (bzImage header, `boot_params`, e820, `screen_info`/`FbConfig`) and the hand-built initramfs builders
  (`hvworker-vm::initrd`, `initrd_net`).
- The `LinuxObserved` arms of every profile enum and `linux_golden.rs` / `linux_golden_cli.rs`.
- The default command lines (`DEFAULT_CMDLINE`, `CMDLINE_HVC0_RECORD`) and the `--console-of-record` logic.
- `hvworker-vm/tests/{linux,kvp_linux,probe_linux,storvsc_linux,netvsc_linux}.rs`, `hvworker/tests/real_net_probe.rs`, and the KVP daemon
  initramfs.
- Everything that exists to serve `hv_utils`, `hv_storvsc`, `hv_netvsc`, virtio-pci drivers in a Linux guest: the observed IC bytes, the
  16-target absent scan, the netvsc RNDIS answers.
- The `LinuxObserved` hypercall profile, the unknown-MSR policy as Linux sees it, the irq 4 clash notes.

### 6.3 What the Linux target must never absorb

1. **From the Windows target:** `WindowsShaped` arms, `GuestDialect::Windows`, `windows_disk`, `windows_display`, `offer_rdv`,
   `HostPolicy` (the host-shaped IC cadence, `--ic-host-shaped`), the Windows hypercall table and its tolerated-status table, the
   Windows netvsc padding and frame cap, the VSS codec, the guest-clock policy W15. None may become a Linux default; none may be
   switched on by a Linux flag; and a Linux test must not depend on a Windows model's output (`windows_guest_model.rs`).
2. **From the legacy target:** `multiboot`, `legacy_irq` (its injection of 8259 vectors into processor 0, the extint queue and the 1 ms
   timer period), `ide` (with IRQ 14), `legacy_pc` and the devices it attaches (CMOS map, 8042, DMA, VGA stubs), string-MMIO, guest reset
   ending a run (`Ending::GuestReset` needs `legacy_pc`, that is `--legacy-irq` with `--multiboot-kernel`), the MP-table writer in a
   bzImage run, ELF32 loading, the 1 GiB module cap.
3. **Hurd or Windows facts labelled unconfirmed.** An unconfirmed index, bit or layout stays labelled in its own target's document; the
   Linux document must not quote it as Linux behaviour.
4. **Windows-only vocabulary as the Linux API.** If Linux needs a thing the Windows opt-ins already provide (clock features, E2), the
   shared thing gets a neutral name and the Windows flags become aliases; Linux must not call a `--windows-*` flag, nor run the
   Windows dialect to get one feature.
5. **Absorbing the shared monitor's bookkeeping into a Linux-only struct** (or the reverse): the report, the counters and the caps stay
   in the shared modules so that every target's report keeps the same shape.

### 6.4 Cross-target questions

(Listed for the sibling sessions and the owner. Q1 to Q8 were written before the sibling documents existed; section 6.5 records what
was found when both were read at the end of this pass.)

- **Q1 (with Windows).** Who owns the frequency-MSR / reference-TSC / STIMER capability and its `hv.freqmsr`, `hv.stimer` rows? Proposal:
  shared core, neutral flag names, Windows flags as aliases. Today the only wiring is Windows-gated.
- **Q2 (with Windows).** Should the periodic IC engine and the host-shaped policy ever be on for Linux? `HostPolicy::OFF` is the default
  and ignored unless the profile is Windows-shaped; Linux has no recorded engine run.
- **Q3 (with Windows).** There is no `--guest-clock` flag (W15). Is the Linux time-sync answer (constant parent time and reference time 0, matrix G5) acceptable for Linux, which uses the
  sample differently? Linux's `hv_timesync` behaviour is **[unconfirmed]** here.
- **Q4 (with legacy).** Both targets want a read-only disk and a file path policy. One `FileBackend` for virtio-blk, ATA and storvsc, with
  one path policy (`hvworker-sys::final_path`, read-only, never printed)? The legacy ATA backend (`BlockBackend`) and E1 are the same trait.
  Legacy answers yes (`legacy.md` 16.4); no path under `D:\hurd` is refused by name today.
- **Q5 (with legacy).** `hvworker-boot::smp_tables` writes MP and ACPI tables for Multiboot. The ACPI half is read from the specification,
  the MP half is from memory. Linux (this kernel) needs the ACPI half; should the builder be a shared module with one owner, and may a
  Linux boot ever opt into the MP half? Legacy answers: shared; a Linux opt-in to the MP half is the owner's call (`legacy.md` 16.4).
- **Q6 (with both).** The chipset: Linux uses the I/O APIC, HPET (undiscoverable) and RTC through `VmConfig::chipset`; the legacy target
  adds PIT, PIC and injection through `legacy_irq`. Are these two flags two capabilities, or one machine profile (section 7)?
- **Q7 (all).** After 60b6a15 the Linux default has no recorded boot. Who runs the post-merge Linux boot, and with whose word?
- **Q8 (owner, existing).** `dev.blk.file` (host file, guest-controlled offsets), the guest image (download or build), `hv_balloon`
  (AR8), the unknown-MSR policy, two partitions vs two processes, `MAX_FRAME` 65 589, and the guest-clock policy.

### 6.5 After reading `docs/targets/windows.md` and `docs/targets/legacy.md`

Both appeared during this pass and were read (not edited). All three documents independently recommend **runtime profile enums and no
cargo features for behaviour**, and each proposes that a run is selected by more than one axis. Neither contradicts a Linux invariant.
The differences, and the answers Linux gives:

| Topic | Windows says | Legacy says | Linux answer |
|---|---|---|---|
| Axes (sections 7.2 and 7.3) | boot method (`LinuxDirect`, `Multiboot`, `Firmware`) x dialect x opt-in devices; a `HypervisorSurface` axis only if Path P is built | a machine `Profile {Direct, LegacyPc, VmbusOnly}` on top, `GuestDialect` nested and meaningless for `LegacyPc` | Compatible if the profile keeps `boot`, `interface` (the dialect) and the machine slots as separate fields (7.3) (Windows' `Firmware` is one more boot value, legacy's `LegacyPc` one more profile value). Settled by D1 of the layering note: the dialect is a separate slot. Linux prefers that: a Linux guest may run `Direct` or `VmbusOnly`, so the profile cannot imply the dialect. |
| Does Linux want a named dialect? (Windows Q5) | asks | asks | **No.** `GuestDialect::Linux` stays the default arm; a preset constructor `MachineProfile::linux()` names it in code and docs without adding an enum value. |
| One `dialect.rs` with `fn profiles(GuestDialect) -> ProfileSet` | proposes, with a test that the Linux set equals the all-default set | | **Agree.** It is the check `the_default_configuration_s_factories_play_the_linux_bytes` already makes, in one place. |
| Boot module split | | `hvworker-boot::linux` (bzImage and the ACPI build for Linux) beside `::multiboot` | Agree on bzImage / multiboot. **Disagree** that ACPI is Linux's: Windows wants an ACPI profile L and legacy a legacy FADT, so `acpi` and `smp_tables` stay shared at the top, one builder with named variants (Windows Q3, legacy 12.2). |
| Chipset ownership | I/O APIC, HPET, RTC shared | an `apic` namespace shared, a `pc` namespace legacy | **Agree.** Linux consumes `apic` (`VmConfig::chipset`) and nothing in `pc`. |
| Interrupt-delivery proof (Windows Q2) | legacy owns it, Windows consumes | | **Agree.** Linux has the I/O APIC declared and the RTC registered **[run]** with 0 deliveries counted (`dev.chipset.attach`); it would consume the result for a timer (E2), not own it. |
| Disk models (Windows Q4, legacy Q6) | AHCI/ATAPI for Windows | asks about a shared storage crate | Linux's disk is virtio-blk then storvsc, both over `BlockBackend`. E1's `FileBackend` is the same one all three need: **one read-only file backend and one path policy in the shared core**; models (AHCI, ATA, virtio-blk, storvsc) stay per target. |
| Guest clock (legacy Q2, W15) | W15 is Windows-only | an RTC from host time is acceptable for legacy, W15 stays Windows-only | **Agree.** Under `VmConfig::chipset` the CMOS RTC is seeded from host wall time and advances with the monitor clock (`legacy.md` 16.2), so a library-configured Linux run already sees host time outside W15; the command line sets `chipset` only with `--legacy-irq`. |
| Unknown-MSR policy (Windows Q7) | per-dialect default or owner's flag | | **Flag, not dialect-derived.** Deriving the default from the dialect would change the Linux default (12 against 4 accesses, matrix section 5) and needs the owner. |
| Hiding the Hyper-V leaves (legacy Q4) | | asks | No Linux objection if it is a legacy-only flag, off by default; the Linux path depends on those leaves. |
| Firmware (Windows Q1) | a shared `fw.*` rung, "proved first on a Linux EFI-stub kernel"; cites a Linux "stage 4, Linux through UEFI" | | **Correction for the Windows document:** `docs/linux-guest-plan.md` has no UEFI stage; Linux boots by direct protocol and needs no firmware. The kernel has `CONFIG_EFI=y` **[kernel]**, so an EFI-stub test is possible, but no run exists and it would be a firmware row, not a Linux row, unless the Linux target adopts it. |
| Which Linux rows Windows needs before rung B5 (Windows Q9) | asks | | **None is a hard prerequisite.** What Linux can give shared code that no other target can: `arch.vsp-rebind`, a periodic IC engine run and VP-aware delivery (E4, E5), because they test shared code against a real guest that exists. The virtio balloon, vsock and console attach do not rehearse Windows rows. |
| Run envelope (Windows Q8) | one two-tier ask | | **Agree.** Linux E5 needs 4 vCPUs and E1 a root file; Linux would join the same ask. |
| Report stability (Windows Q6) | new sections print only when non-zero; counters saturate | | **Agree**; it is invariant 4 here. |
| `VmConfig` shape (legacy 12.1, Windows 7.2) | `dialect.rs` | one validation function per profile | **Compatible with 7.3**: `MachineProfile::resolve` is the one validation function. |
| String-MMIO and the wide decoder (legacy Q5) | | one design, whose document? | Linux has no opinion on ownership and does not use string MMIO; it asks that the decoder stay **one** decoder. |

New questions Linux adds:

- **Q9 (Windows).** Windows G-14 asks whether `--guest-dialect windows` should imply `HostPolicy::HOST`. Linux asks the converse: confirm
  that no `HostPolicy` arm can be reached with the Linux dialect, and pin it with a test on the Linux path (today it is "ignored unless
  the profile is Windows-shaped" by code, not by a Linux-side test).
- **Q10 (Windows, legacy).** There is no `--guest-clock` flag, and `cli/tests.rs` pins that it is refused. Linux asks that any future
  one be refused outside the Windows dialect and listed as off by `linux_golden_cli.rs`.
- **Q11 (all).** One owner for the post-merge Linux boot (Q7 above): Linux proposes that it keeps the short checklist in this file and
  asks the owner for one run after the next shared-code wave.

## 7. RFC: layering the code base and selecting it by machine profile (proposal, **not applied**)

**Superseded as a plan** by `docs/architecture-layering-2026-12-20.md`, which decides layering, the profile shape, dependency rules and
migration order (M0 done; M1 to M7 not started). Sections 7.1 to 7.9 are kept as the Linux input to it; where they differ, the note
wins. Nothing here changed any source file. Requested by the owner (via the coordinating session): splitting work by target forces the project to
layer its machine and platform configurations on purpose, instead of letting each target add booleans.

### 7.1 What is wrong today, measured

- `VmConfig` is one flat struct of about 40 public fields (`crates/hvworker-vm/src/vm/config.rs`, 988 lines). Target identity is spread
  over `dialect: GuestDialect`, `multiboot: Option<_>`, `legacy_irq`, `legacy_pc`, `ide`, `chipset`, `windows_*` and `extras`.
- "What does this run turn on" is answered by reading validation code: `check_multiboot`, `check_multiboot_smp`, `check_legacy`,
  `check_windows` and the `effective_*_profile` methods, all in `config.rs`. Target-specific branching is concentrated, not everywhere: a
  text count of `GuestDialect::Windows`, `multiboot.is_some` and `legacy_irq` outside test files, at 25e45dc, is 31 in `config.rs`
  (13 outside comments), 20 in `cli.rs`, 2 in `main.rs`, and 1 code site each in `handle.rs` and `monitor.rs`. That concentration is
  what makes a clean migration possible.
- The dependency graph is already layered in practice (read from the manifests, 2026-12-20): leaf model crates (`-sys`, `-hv`, `-vmbus`,
  `-boot`, `-pci`, `-chipset`, `-netswitch`) depend on nothing in the workspace; `-virtio` depends on `-pci`; `-netvsc` on `-vmbus`;
  `-netport` on `-netswitch`, `-virtio`, `-netvsc`; `-netpeer` on `-netport`; `-guestlink` on `-virtio` and `-vmbus`; and `hvworker-vm` is the
  one assembly point (it depends on `-sys`, `-boot`, `-hv`, `-vmbus`, `-netvsc`, `-pci`, `-chipset`, `-virtio`). `hvworker` (CLI) depends on
  `-sys`, `-vm`, `-netport`, `-netpeer`. No leaf has a normal dependency upward (`hvworker-sys` has dev-dependencies on `-boot`, `-hv`
  and `-vmbus`). The RFC keeps that and names it.
- What is **not** layered: inside `hvworker-vm`, the monitor, the target glue and the device wiring share modules (`chipset_host.rs`, 1130
  lines, holds Linux-observed devices and legacy PC devices; `pci_host.rs` mixes the bus with console/net/balloon/GPU wiring). Profile
  enums live in four different crates (`IcProfile` in `-hv`, `NetProfile` in `-netvsc`, `AtaCompat` in `-virtio`, `StorProfile`,
  `HypercallProfile`, `OfferProfile`, `GuestDialect` in `-vm`).

### 7.2 The layers

Layer numbers and dependency rules are those of the layering note, sections 2 to 4: L0 core, L1 platform, L2 guest interface, L3
machine profile, L4 front end, L5 control plane. The table below is the earlier Linux proposal, numbered differently, and is kept as
input only. Each layer is a set of modules or crates with one reason to change; a lower layer never names a higher one.

| Layer | Contents today (where it lives) | Reason to change |
|---|---|---|
| **L0 Platform binding** | `hvworker-sys`: WHP partition, vCPU, run loop and exits, interrupt injection, MSR action list, decoders, `final_path` | the host OS API |
| **L1 Shared core** | `hvworker-vm`: guest memory, `Hypervisor` trait, vCPU threads and the exit dispatcher (`vm::{monitor, run_loop, exits, handle, schedule, hypervisor}`), port bus (`bus`), MMIO bridge and wide decoder (`mmio_bridge`), the 16550 transmit and console plumbing (`devices`, `follow`), `RunReport` and every cap and counter; **backend traits** `BlockBackend` (`-virtio::blk`), `NetBackend`, `FrameSink`; **backends** (to be built): the one read-only `FileBackend`, the in-process switch (`-netswitch`, `-netport`, `-netpeer`) | the monitor's mechanics; almost never |
| **L2 Platform layer** (what a PC-like machine is made of, independent of guest OS) | **boot**: `hvworker-boot::{setup, boot}` (bzImage), `{multiboot, elf, loader, bootinfo}` (Multiboot), later firmware; **tables**: `acpi`, `smp_tables`, (SMBIOS, none); **interrupt controllers**: local APIC (WHP), `hvworker-chipset::{ioapic, pic}`, `vm::extint` (PIC injection); **timers**: `pit`, `hpet`, `hvworker-hv::reftime`, STIMER (unbuilt); **clock and power**: `rtc`, `cmos_map`, `pcmisc`, PM/reset; **bus**: `hvworker-pci` | which machine we pretend to be |
| **L3 Guest-interface layer** (how the guest talks to the host) | **Hyper-V**: CPUID/MSR/hypercall surface (`hvworker-hv`, `vm::{hypercall, clock_mask, msr}`), `hvworker-vmbus`, IC (`hvworker-hv::ic` and the engine), `storvsc`, `hvworker-netvsc`, `synthdev`, `hvworker-guestlink`'s hvsock side. **virtio**: `hvworker-virtio` transport and devices, `PciHost`. **Legacy PC devices**: `ata`, `uart::Uart16550Rx`, `i8042`, `dma`, `vga`, string I/O | what the guest's drivers expect |
| **L4 Machine profile** (new) | a declarative value that **selects** one implementation per slot of L2 and L3 and a device list; presets `linux()`, `windows()`, `hurd()`; the validation that today is `check_*` | what a "target" is |
| **L5 Front end** | `hvworker` CLI, tests, scripts | how a person or test asks |

Three observations that justify the split. (1) `chipset` mixes platform devices (I/O APIC, HPET, RTC, PIC, PIT,
and the legacy glue: CMOS map, 8042, port 0x92, DMA and VGA stubs) with guest-interface devices (16550 receive, IDE PIO); the split is
the one in the layering note, section 2. (2) The Hyper-V surface is **L3 and
optional**: Windows Path P (the Windows document, 7.1) and a legacy guest that does not want the Hyper-V CPUID leaves (legacy question 4)
are both "L3 guest interface: none", which a flat dialect cannot say. (3) "Boot" is L2 and has three implementations already (bzImage,
Multiboot, and a firmware one the Windows plan needs); it is selected, not branched on.

### 7.3 The machine profile (L4)

A `MachineProfile` is **data**: a struct of enums and small structs, no behaviour of its own, built in code by presets and checked by one
function. It replaces the flat booleans, which stay as CLI spellings.

```rust
// hvworker-vm::machine  (a module first; a crate only if a second consumer needs it)
pub struct MachineProfile {
    pub name: &'static str,                 // "linux", "windows", "hurd": for reports and docs only
    pub boot: BootSpec,                     // BzImage{..} | Multiboot{..} | Firmware{..}
    pub tables: TableSpec,                  // Acpi{variant, ioapic, pci, mcfg, pm} | Mp+Acpi{..} | None
    pub irq: IrqSpec,                       // Lapic{xapic} + {ioapic: bool, pic: PicInject | Off}
    pub timers: TimerSpec,                  // pit, hpet, reference_tsc, stimer, frequency_msrs, tsc_hz
    pub clock: ClockPolicy,                 // rtc: Off|Host|Fixed, guest_time: Never|Source(..)  (W15 lives here)
    pub interface: InterfaceSpec,           // HyperV{dialect: GuestDialect, ic_engine, host_policy, hypercalls} | None
    pub devices: Vec<DeviceSpec>,           // console, virtio-net, virtio-gpu, balloon, ide(disk,compat), storvsc(disk), netvsc, hid ...
    pub limits: Limits,                     // cpus, memory, timeout, unknown_msr policy
}
```

Rules for the type:

1. **Built-ins are the only place a target is named:** `linux`, `multiboot-pc` (with `hurd-i386` a preset of it), `windows-hyperv` and
   `windows-pc` (layering note D5), each with a unit test. No other code compares `profile.name`; the monitor and the devices consume **slots**, never a target name. (Today the decision
   is made again in several places, for example `config.rs` lines 774, 852, 913, 924 and 940 and `vm/monitor.rs` line 254; after the
   move it is made once, when the profile is built.)
2. **Validation is one function**, `validate` (layering note D3), behind which `check_multiboot`, `check_multiboot_smp`,
   `check_legacy`, `check_windows` and `effective_*` delegate (M2), with the usage-error strings unchanged. The command line keeps its
   stricter `--ic-host-shaped` refusal (note section 7).
3. **A slot has a default, and the default is the Linux arm.** Every enum in the profile derives `Default` as the arm the Linux runs
   recorded. `MachineProfile::default()` equals `MachineProfile::linux()` minus devices.
4. **Overrides, not forks.** A CLI flag is `profile.with(|p| ...)`: it changes one slot of a preset and nothing else (`--ide-disk`
   appends a `DeviceSpec::Ide`; `--legacy-irq` sets `irq.pic` and `tables`). Every flag keeps its name and its "needs" rule, which becomes
   a `ProfileError` variant.
5. **Orthogonality.** `interface` and `boot` are independent slots: Windows Path P is `windows()` with `interface = None`; a Linux
   `VmbusOnly` machine is `linux()` with `tables.pci = false` and `devices` limited to VMBus classes; the legacy `LegacyPc` machine is
   `hurd()` with `interface = None` only if gnumach needs it (legacy question 4), otherwise unchanged.

### 7.4 What a Linux machine profile contains by default

`MachineProfile::linux()` is the **description of today's default run**; it adds no behaviour. Each line names the evidence and the field
that exists now.

| Slot | Default value | Today's field and evidence |
|---|---|---|
| `boot` | `BzImage`: 64-bit entry, `type_of_loader` 0xFF, kernel from `--kernel` (a path or `wsl`), optional initramfs, `DEFAULT_CMDLINE` (`earlycon=uart8250,io,0x3f8,115200 console=ttyS0 panic=-1 nokaslr tsc_early_khz=3000000 lpj=12000000 loglevel=8 rdinit=/init`) | `cli::DEFAULT_CMDLINE`; `guest.linux` |
| `tables` | ACPI rev 2: RSDP, XSDT, FADT rev 6 hardware-reduced with sleep control at 0x608 and `\_S5_`, MADT (one local APIC per vCPU), DSDT with `Device(VMBS)`; PCI bridge and MCFG **only when a PCI device is configured**; I/O APIC and `PNP0B00` RTC only with `chipset` | `hvworker-boot::acpi::build_with_pm`; `boot.pci`; `dev.chipset.attach` |
| `irq` | WHP local APIC in xApic mode (emulated), no I/O APIC, no 8259; MSI-X through `WHvRequestInterrupt` for virtio-pci | `sys.interrupt`; `legacy_irq` false |
| `timers` | no PIT tick, no HPET table, no frequency MSRs, no reference TSC page (feature mask 0x4005ff, exits 0x422); the clock comes from the Hyper-V MSR clocksource and the command line's `tsc_early_khz` / `lpj` | `guest.linux`; `hv.freqmsr` `[part]`. **This is the slot E2 changes.** |
| `clock` | no RTC unless `chipset`; guest time never supplied (`guest_clock` None; W15) | `VmConfig::guest_clock`, `dev.chipset.attach` |
| `interface` | `HyperV { dialect: Linux }`: `OfferProfile::LinuxObserved`, `IcProfile::LinuxObserved`, `StorProfile::LinuxObserved` (absent target), `NetProfile::LinuxObserved`, `HypercallProfile::LinuxObserved`; offers: heartbeat and time sync by default, shutdown and KVP only when asked, plus probe channels on request; IC engine off; `HostPolicy::OFF`; VMBus version ceiling none | `GuestDialect::Linux`; `win.dialect` |
| `devices` | **console on `ttyS0` only** (the 16550 at 0x3F8) and nothing else; opt-in list: `virtio-console` (`--console`), `virtio-net` (`--net`, `--net-switch`), `balloon`, `gpu` (`--gpu`), boot framebuffer (`--framebuffer`), `--probe` channels (offered with no responder), the KVP daemon initramfs; the netvsc and storvsc absent-target responders are library-only under the Linux dialect | `VmConfig::{console, net, balloon, extras, framebuffer, probe}` |
| `limits` | 1 vCPU, 256 MiB, 60 s, `unknown_msr = Fault` (`--unknown-msr` to change); `ram_limit` 0xC000_0000 with a PCI device else 0xFEC0_0000 | `cli` defaults, `ram_limit` |

A named variant is a preset with a slot changed, not a new type: `linux().with_pci_console()` (what `--console` does), `linux().vmbus_only()`
(proposed, no PCI bridge), `linux().with_chipset()`. Anything outside this table is **not** in the Linux default; in particular the
Linux profile never contains a Windows or legacy slot value. A test pins it: `linux_profile_equals_the_default_configuration`, which
compares `MachineProfile::linux()` with `VmConfig::default()` converted, and which subsumes
`the_default_configuration_has_every_windows_and_legacy_knob_off`.

### 7.5 What moves where

Moves are of paths and ownership, **not of behaviour**, and are ordered by risk in 7.7.

| Item | From | To | Why |
|---|---|---|---|
| `GuestDialect`, `OfferProfile`, `HypercallProfile`, `StorProfile` | `hvworker-vm` (config, offers, hypercall, storvsc) | `hvworker-vm::machine::interface` (re-exported at the old paths) | the interface slot is one thing |
| `IcProfile`, `NetProfile`, `AtaCompat` | their crates | **stay**; `machine` imports them | a profile is a statement about a wire format, kept with the wire format (Windows 7.2) |
| `VmConfig` flat fields | `vm/config.rs` | `MachineProfile` as input; `VmConfig` stays as the resolved low-level form the monitor consumes | layering note, M4 |
| `check_*`, `effective_*` | `VmConfig` methods | `MachineProfile::resolve` | one validation point |
| target decisions in `cli.rs` (20 text matches) | CLI parse | preset choice + `with(..)` overrides | one place names a target |
| `chipset_host.rs` (1130 lines) | one file | `platform/{ioapic_host, rtc_host, pit_host, pic_host, legacy_pc}.rs`; the dispatcher `chipset_host` keeps its port-routing role | L2 vs L3, and so Linux does not read legacy files |
| `pci_host.rs` | bus + device wiring | bus (L2, `platform/pci_host.rs`), device attach (L3, `guest_iface/virtio_attach.rs`) | the bus is the platform, the devices are the interface |
| `vm::multiboot_boot`, `multiboot_entry`, `extint`, `mmio_string`, `string_io` | `hvworker-vm` | `platform/boot_multiboot.rs`, `platform/extint.rs`, `guest_iface/legacy_pc/` | target ownership visible in the path |
| `hvworker-boot` | flat | `::linux` and `::multiboot` submodules, `acpi` and `smp_tables` top-level shared with named variants | Linux, Windows and legacy all need a table builder |
| ATA PIO model | `hvworker-virtio::ata` | stays until a second consumer (legacy, Windows AHCI) wants a `hvworker-storage` crate | not yet |
| profile of devices | booleans | `DeviceSpec` list | adding a device is adding a variant, not a field |
| tests | `hvworker-vm/tests/*.rs` flat | stay where they are (the layering note moves no tests) | golden pins unedited; Cargo would not discover subdirectory files without a `main.rs` each |

`hvworker-vm` keeps its name and stays the assembly crate; new top-level modules `platform`, `guest_iface`, `machine` are directories inside it.
Extracting `platform` or `guest_iface` into their own crates is **not** proposed: the cost (circular `Vm` references, the report) buys nothing
while there is one assembly point (the organisation review reached the same view for other splits).

### 7.6 Dependency rules (enforceable)

The layering note's rules replace these; the layer check is a test landing at M1 (note section 4). The list below is the Linux input.

1. **Downward only:** L5 → L4 → L3 and L2 → L1 → L0. A leaf model crate never depends on `hvworker-vm` or on a crate in a higher layer.
2. **No sideways edges inside L3:** `hv/vmbus/ic`, `virtio`, and `legacy PC devices` do not depend on one another. They meet only at L1 traits
   (`GuestMemory`, `BlockBackend`, `NetBackend`, `FrameSink`, `ProbeResponder`, `Clock`) and at the L4 profile. (Two sideways edges exist
   today: `hvworker-netport` on `-virtio` and `-netvsc`, and `hvworker-guestlink` on `-virtio` and `-vmbus`. Both are adapters and would
   need to be on the layer test's allow-list.)
3. **L2 does not know the guest OS.** `acpi`, `smp_tables` and the chipset models never read `GuestDialect`; they take explicit parameters
   (the builder already does).
4. **L1 never names a target.** The monitor takes `ResolvedMachine` slots. A `match` on a target name outside `machine::presets` and the
   CLI is a review failure. (Check: a test or a grep in `scripts/gate.ps1` that rejects `GuestDialect::` outside the allow-listed files.)
5. **Only `hvworker-sys` holds `unsafe`.** Unchanged.
6. **Every L3 profile default is its Linux-observed arm**, and a new arm is added, never an existing one edited.
7. **New report output is conditional** (non-zero); new counters saturate; each new cap has a counter and a test that fails first.
8. **Tests may cross layers; code may not.** `linux_golden` imports L1 to L3; no production module does.

### 7.7 Migration path that keeps `linux_golden` byte-identical

Superseded by `docs/architecture-layering-2026-12-20.md` section 6 (steps M0 to M7; M0 is done, 2f0bc51 and f238694).
`linux_golden.rs` and `linux_golden_cli.rs` pass unedited at every step, and the resolved-configuration goldens
(`docs/targets/migration-m0-2026-12-20.md`) are read line by line. No step starts a partition; a Linux baseline run is optional (M7)
and needs the owner's word.

### 7.8 Choices considered and rejected

- **Cargo features per target.** Rejected (all three documents agree): the golden tests must see the Windows and legacy code to prove it is inert,
  and a feature matrix multiplies the four gates, the MSRV check and the mutation audits. Features remain right only for a heavy optional
  dependency, which none is.
- **A crate per layer.** Rejected for now: `Vm` is the assembly point and the report spans all layers; the manifests already enforce
  rule 1 for leaf crates. Revisit if a second assembly point (a supervisor, `ctl.plane`) appears.
- **A trait object per slot.** The profile stays plain data; trait objects are allowed at cold seams only, and the exit loop is measured
  before any change (layering note D4).
- **A named "Linux" dialect value.** Rejected (6.5): the default arm of each enum is the Linux arm; the name lives on the preset.
- **Nesting the dialect under the machine profile (legacy's 12.1).** Rejected in favour of orthogonal slots (6.5); a legacy machine's
  `interface` is just `None` or `HyperV{..}`.

### 7.9 Risks

- The migration touches files other agents edit; it needs a quiet tree and one owner.
- `VmConfig` is `Clone` and built by about a hundred tests, so keeping it as the resolved form (M4) is what avoids a mass test edit.
- A profile that is too expressive hides what a run does; mitigate by printing the **resolved profile** as the first lines of the verbose
  report (conditional, so the default report stays golden) and by keeping presets few.
- Layers named in prose drift unless a check exists: the layer test of M1 is not optional.
- Nothing here has been prototyped; the line counts and the manifest dependencies were read on 2026-12-20, but the proposed signatures have
  not been compiled.

## 8. Open owner questions (Linux target)

1. **`dev.blk.file`:** may a read-only host-file backend for virtio-blk (and later storvsc) be built, with the Windows-disk path policy?
2. **Guest image:** how may a Linux root filesystem, a KVP daemon, the `virtio_vsock` module or a kernel with `hyperv_fb` be obtained
   (a download or a build; source, filename and size needed)?
3. **Partition runs:** one boot of the Linux default now (baseline at the current HEAD), and the run in E2 and E5. Standing envelope: one partition,
   256 MiB, at most 2 vCPUs, 60 s; E5 asks for 4 vCPUs.
4. **Clock capability:** neutral naming (E2). The frequency-MSR indices are now from a decompile and a stub run; the TSC page layout is
   still unconfirmed (AR9).
5. **`hv_balloon`:** offer it (AR8) or keep virtio-balloon only.
6. **Unknown-MSR policy** and vendor gating.
7. **Two partitions:** two processes or not at all (affects any Linux guest-to-guest network test).
8. **Layering:** decided in `docs/architecture-layering-2026-12-20.md`; only M0 is done, and M1 to M7 still need the owner's word to start.
