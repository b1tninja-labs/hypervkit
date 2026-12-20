# Target: Linux guests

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
| **Hyper-V interface** | CPUID `0x40000000..` (`Hv#1`), hypercall page, SynIC, `HvPostMessage` (0x5C), `HvSignalEvent` (0x5D); privilege flags 0x47f, hints 0x228 seen | partition properties (xApic emulation, synthetic feature mask, exits 0x420), `hvworker-hv` constants, `hvworker-vm::hypercall` (profile `LinuxObserved`: 0x5C and 0x5D served, everything else `0x0002`) | `ROADMAP` `guest.linux`, `feas.synic`; `docs/enlightenment-matrix.md` |
| **VMBus** | version 5.3 `INITIATE_CONTACT`, offers, GPADLs, ring open, signalling | `hvworker-vmbus::Host` (version ceiling, GPADL and channel caps, `OPEN_REFUSED` rules), offers in `hvworker-vm::vm::offers` (`OfferProfile::LinuxObserved`) | `vmbus.host`, `docs/vmbus-observed.md` |
| **hv_utils** (heartbeat, time sync, shutdown, KVP) | negotiate, answer heartbeat, time sync, graceful shutdown, KVP through a userspace daemon | `hvworker-hv::ic` codecs (`IcProfile::LinuxObserved`), the monitor's IC channels, optional periodic engine | `ic.*` rows |
| **hv_storvsc** | a 16-target scan: INQUIRY then REPORT LUNS on every path/target | `StorProfile::LinuxObserved`: handshake and an **absent target** for every LUN. **No disk is ever shown.** | `vmbus.storvsc.stage2` |
| **hv_netvsc** | NVSP init, receive/send buffers, RNDIS control, frame path | `hvworker-netvsc` (`NetProfile::LinuxObserved`): handshake, RNDIS control, bounded frame path with a `FrameSink`. **The guest shows no netdev** (no `eth0`); no peer behind it | `dev.netvsc`, `vmbus.netvsc.stage3` |
| **hv_balloon** | offered by the kernel as a driver | **Not offered.** virtio-balloon is attached instead and records pages; it does not reclaim host memory | `dev.balloon`, `arch.balloon.reclaim`, AR question 8 |
| **virtio fallback** (D6) | `virtio_pci` / `virtio_mmio` (`CONFIG_VIRTIO_MMIO_CMDLINE_DEVICES` unset, so MMIO needs ACPI or DT; PCI is used) | `hvworker-pci` (config mech 1, ECAM, MSI-X) and `hvworker-virtio`: console, net, balloon, GPU (2D), block, vsock, entropy models; console, net, balloon and GPU are attached | `dev.virtio.attach`, `dev.net`, `dev.gpu.model` |
| **Console** | `ttyS0` 16550 at 0x3F8 (earlycon + console), or `hvc0` through virtio-console (`8250.nr_uarts=0 console=hvc0` avoids the irq 4 clash) | `hvworker-vm::devices` UART, `--console-of-record hvc0` | `dev.irqclash` |
| **Clocks** | TSC calibration; with no PIT tick and no frequency MSRs the guest hangs, so the default command line carries `tsc_early_khz=3000000 lpj=12000000` | the Hyper-V MSR clocksource and enlightened xAPIC work; **frequency MSRs and the reference TSC page are not offered under the Linux dialect.** A pure model (`hvworker-hv::reftime`) exists, unwired | `hv.freqmsr`, `docs/enlightenment-matrix.md` G2 to G4 |
| **SMP** | INIT/SIPI to application processors, topology | 1 to 8 vCPUs accepted, each on its own host thread; the hypervisor's APIC handled INIT/SIPI; topology CPUID overrides give `Max logical packages: 1` | `sys.smp`, `smp.apicid` |
| **Memory** | RAM below `ram_limit` (0xC000_0000 with PCI, else 0xFEC0_0000) | `GuestMemory` over `VirtualAlloc`, 64 to 16384 MiB by flag, 256 MiB in every run | `dev.memory`, `vm.config` |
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
run is also the evidence that the Linux default still boots with every Windows and legacy path off. Commits after 60b6a15 (to 76797ae)
have **no** recorded Linux partition run, except where a run document says it re-ran the legacy tests; treat the Linux claim as "last
proven at 60b6a15".

| Capability | Status | Evidence |
|---|---|---|
| Boot of the WSL2 kernel to initcalls, `Hypervisor detected: Microsoft Hyper-V`, `hv_vmbus` version 5.3 | **[run]** 2026-12-17, 2026-12-19, re-run 2026-12-20 | `guest.linux` `[part]`; `docs/linux-guest-plan.md`; `partition-run-2026-12-20.md` |
| Boot **to a shell** | **not done** | `boot.linux` `[open]`; the test initramfs images are hand-assembled and carry no shell (`netvsc` row: "no shell or `ip`") |
| hv_utils heartbeat, time sync, shutdown (3.2) to `GuestPoweredOff` | **[run]** 2026-12-19, twice, 4.5 to 6 s | `ic.kvp-shutdown`, `ic.guestcheck`, `ic.shutdown.s5` |
| KVP | channel opens; **negotiates only once a userspace daemon registers** (E1/E2: `hv_utils: KVP IC version 4.0`, enumerate forwarded, failed `0x80004005` by the driver). **No KVP data has crossed** | `ic.kvp.e1` `[ok]`, `docs/kvp-investigation.md` |
| Periodic IC engine (heartbeat miss count, time-sync cadence, KVP harvest, shutdown outcome) | **[test]** pure; driven by the monitor and opt-in (`--ic-engine`); no timer-driven Linux run is recorded in this document's sources | `win.ic.engine` `[part]` |
| 2 vCPUs: `Brought up 1 node, 2 CPUs`, `Max logical packages: 1`, ICs on both | **[run]** 2026-12-19 twice; >2 vCPUs never run; VMBus messages and event flags still go to VP 0 | `sys.smp`, `smp.apicid` |
| PCI host bridge, virtio-pci console over MSI-X | **[run]** 2026-12-19 (8 interrupts, none dropped) | `dev.virtio.attach` `[ok]`, `boot.pci` `[ok]` |
| virtio-net (switch, peer: ARP, DHCP, ICMP seen by a real guest through `hvworker-netswitch` and `-netpeer`), balloon, GPU 2D, boot framebuffer (`efifb`), snapshot | **[run]** by the built-in probe initramfs and `--framebuffer`; GPU stayed at status 0x1 so snapshots are the boot framebuffer | `dev.netport`, `dev.netpeer`, `dev.fb.boot`, `test.regression` |
| I/O APIC, HPET (undiscoverable: no ACPI table), RTC (`rtc_cmos` registered), irq 4 clash gone with I/O APIC declared | **[run]** 2026-12-19; the clash returned in two regression runs with the chipset off | `dev.chipset.attach`, `dev.irqclash` |
| Synthetic SCSI: handshake and 16-target absent scan | **[run]** 2 runs | `vmbus.storvsc.stage1/2` |
| Synthetic network: init, RNDIS control, a frame injected and completed with status 1 | **[run]** (`netvsc_linux.rs`); no netdev named on the console | `dev.netvsc` `[part]`, `vmbus.netvsc.stage1-3` |
| virtio-block, vsock models | **[test]** only: no file backend, not attached to any guest | `dev.block`, `dev.vsock`, `dev.blk.file` `[open]`, `dev.vsock.attach` `[open]` |
| Linux default byte-identity | **[test]** 13 tests in `hvworker-vm/tests/linux_golden.rs` and 3 in `hvworker/tests/linux_golden_cli.rs`. **The golden bytes are the code's behaviour at b180968, not bytes recaptured from a Linux guest**, and no mutation check was recorded for them | `test.golden.linux` `[part]` |
| Hardening and fuzz | **[test]** bounds audit, five mutation rounds, two fuzz rounds, three security reviews, whose subject is mostly the guest-facing parsers Linux exercises | `audit.*`, `test.mutation.*`, `test.fuzz*` |

What a Linux guest has **never** been shown, and so what is unproven: a root filesystem; a present SCSI LUN; a netdev from `hv_netvsc`;
a `hv_balloon`; a `hyperv_fb`, `hid-hyperv` or `hv_sock` channel; KVP data; any VMBus device bound by a **second** open after a close
(`arch.vsp-rebind`, `[open]`); a clock without `tsc_early_khz` / `lpj`; a timer from STIMER (`hv.stimer`); more than two vCPUs; a boot
with `VmbusOnly` machine shape (no PCI bridge in the DSDT; `vm.profile` `[part]`).

## 3. Invariants that protect the Linux path

These are enforced by tests, not only by prose. A change that weakens one needs an owner decision.

1. **`GuestDialect::Linux` is the default and nothing sets another.** Every Windows-shaped behaviour is a `VmConfig` field that is off by
   default, refused at boot unless the dialect is Windows, and reaches the program only through a flag that names it
   (`AGENTS.md`). The same holds for `multiboot`, `legacy_irq`, `ide`, the clock opt-ins and the hypercall profile.
2. **The profile pattern.** One enum per layer (`OfferProfile`, `IcProfile`, `StorProfile`, `NetProfile`, `HypercallProfile`, `AtaCompat`),
   with `LinuxObserved` (or `Strict`) the default and the observed bytes; `GuestDialect::{offer,ic,stor,net}_profile()` is the one place
   that maps a dialect to them. A new behaviour is a new enum arm or a new default-off field, never an edit of an existing arm.
3. **`linux_golden.rs` transcripts byte-identical.** `crates/hvworker-vm/tests/linux_golden.rs` pins: the VMBus handshake and offers, the
   heartbeat, time-sync, shutdown and KVP exchanges, storvsc absent-target and handshake-only answers, netvsc init and RNDIS answers,
   default port routing (and that nothing but the RTC claims a chipset port without the legacy devices), the run-report text without the
   new sections, `the_default_configuration_has_every_windows_and_legacy_knob_off` and
   `the_default_configuration_s_factories_play_the_linux_bytes`. `crates/hvworker/tests/linux_golden_cli.rs` pins the default options,
   the Windows options being off, and every old help line verbatim and in order. A golden file changes only with a stated reason; a
   change that makes it fail is a change to the Linux path.
4. **The report text is part of the contract.** New report sections print only when a counter is non-zero (done for the storvsc
   unexpected-address block and the `vmbus host:` line, 0c254d9); the default report is a golden.
5. **Unsafe lives in `hvworker-sys` only** and refused ring page frame numbers, caps and saturating counters apply to every guest-driven
   number (`AGENTS.md`). Nothing Linux-specific may relax them.
6. **No partition without the owner's word, one partition per process.** Two partitions in one process fails (`sys.twoparts`).
7. **No binary in the tree.** The kernel is read in place; any initramfs a Linux test needs is a builder in code (`hvworker-vm::initrd`,
   `initrd_net`, `stub_asm`) or a path the user supplies. This is why "boot to a shell" is blocked (section 5, E1).

Known weaknesses of the protection, to be fixed rather than relied on: the goldens prove non-drift only; the last Linux run is two feature
waves old; `linux_golden` does not cover the SMP-table, extint or string-MMIO paths because those are reachable only with the legacy flags
(that is by design, but an accidental default would not be caught by a Linux **boot**); and `VmConfig` has about 40 flat public fields, so
"default off" is a convention per field, checked by one test.

## 4. Gaps

Grouped by what they block. `G` ids are new in this document; ROADMAP rows are existing or proposed (section 5).

- **L-G1 No root filesystem or shell.** `boot.linux` `[open]` since 2026-12-17. The only block device model (virtio-blk) has no file
  backend (`dev.blk.file`, an owner decision because the guest controls offsets into a host file) and is not attached; the synthetic SCSI
  never shows a LUN (`dev.storvsc` `[open]`, "blocked"). The Windows disk path (`--windows-disk`, read-only) is Windows-dialect-only.
- **L-G2 Clock.** Linux needs `tsc_early_khz` / `lpj` on the command line (a hard-coded 3 GHz in `DEFAULT_CMDLINE`, which is wrong on any
  other host). The opt-ins that would fix it are named for Windows and **require the Windows dialect** (`--windows-frequency-msrs`,
  `--windows-reference-tsc`, `--tsc-hz`); every MSR index and bit in `reftime` is **[unconfirmed]** (from memory) except those the Windows
  decompile confirmed. STIMER is untested and may be served by the platform (`enlightenment-matrix` G4). No Linux guest has ever read these
  in a recorded run.
- **L-G3 Synthetic devices stop at the handshake.** storvsc has no LUN; netvsc has no netdev, peer or sub-channels (NVSP 6.1 only);
  `hv_balloon`, `hyperv_fb`, `hid-hyperv`, `hv_sock` have no responder for Linux (the Windows-shaped video/HID responders exist behind
  `windows_display`; the `hyperv_fb` side is untouched and the installed kernel has `hyperv_fb` as a module with no module tree, which
  needs a guest image: owner decision, AR question 7).
- **L-G4 Guest services.** KVP data has not crossed (needs a real daemon in the guest: an image). No second OPEN after a close has been
  run (`arch.vsp-rebind`). The IC engine's cadence is unrun against Linux. VMBus delivery is VP 0 only.
- **L-G5 SMP.** Two vCPUs is the maximum run; 3 to 8 are accepted and untested; VP-aware message and event delivery is unwritten; AP start
  details for ACPI-booted Linux were seen only as "it worked".
- **L-G6 Evidence quality.** Goldens are not recaptures. The Hyper-V leaf/MSR table is second-hand (`enlightenment-matrix` G1). "What Linux
  reads" is inferred from absence of faults, because only MSRs that reach the monitor are counted (matrix section 9). There is no CPUID/MSR
  trace.
- **L-G7 Host-side limits.** The balloon does not reclaim; two guests need two processes; the unknown-MSR policy is open; the loopback relay
  has no access control (security finding F2, owner question).
- **L-G8 Machine shape.** No `VmbusOnly` boot (a Gen2-like Linux with no PCI bridge); `vm.profile` has parse rules but no run.
- **L-G9 Coverage of defaults.** No Linux partition run after 60b6a15, while 20+ commits changed shared code (`hvworker-vm`, `-hv`,
  `-vmbus`, `-sys`).

## 5. Prioritised enhancements (proposed ROADMAP rows)

Nothing here is started and none of it is added to `ROADMAP.md`; the ids are proposals, prefixed `linux.` so that a target can be read off
a row. "Pure" means the four gates and no partition. "Run" needs the owner's word in chat for one partition run inside the standing
envelope. Order is by what unblocks the most Linux evidence per unit of risk.

| # | Proposed row | What and why | Proof | Needs |
|---|---|---|---|---|
| **E1** | `linux.boot.shell` | Boot to a shell and a root file system, which `boot.linux` has asked for since day one. Two routes, not exclusive. (a) A **read-only virtio-blk** backend over a host file attached on PCI, so the guest mounts a root; this is `dev.blk.file` + attach, and its path policy can reuse the Windows disk's (never written, read-only open, path never printed, network and device paths refused). (b) A caller-supplied initramfs with a shell (no binary in the tree; a path argument already exists). Pure half: a `FileBackend` behind `BlockBackend`, with tests of the refusals; run half: a console line from a shell prompt and a `cat` of a file. | pure: backend tests that fail when read-only is disabled; run: a recorded console transcript | **Owner:** `dev.blk.file` (host file whose offsets the guest controls) and where the guest image comes from (a download or a build needs source, name, size). |
| **E2** | `linux.clock.enlightenments` | Retire `tsc_early_khz=3000000 lpj=12000000` from the default command line **as an opt-in first**: a Linux-valid way to set the frequency-MSR and reference-TSC mask bits, then one boot and read the log. Today those opt-ins are Windows-only by construction (flags named `--windows-*`, refused under the Linux dialect). Propose a dialect-neutral capability field (`clock_features`) that the Windows flags set and a Linux flag may too, so the Linux target does not depend on the Windows dialect. Also record a CPUID/MSR **trace** so "what Linux reads" stops being an inference (L-G6). | pure: mask, cmdline and refusal tests; run: a boot with no `tsc_early_khz`, clocksource name logged, 60 s with no clocksource warning | Owner's word for one run; indices only from a source (`hv.freqmsr`, AR question 9). **Shared with the Windows target** (cross-target question Q1). |
| **E3** | `linux.vmbus.devices` | Make the synthetic devices real enough for Linux to bind them, in order: (1) **storvsc with one present read-only LUN** (TEST UNIT READY, READ CAPACITY, MODE SENSE, READ(10/16) from the same read-only backend as E1) so `sda` appears; (2) **netvsc to the in-process switch and peer** so `eth0` appears and ARP/DHCP/ICMP work over VMBus, as they already do over virtio-net; (3) `hv_sock` through `hvworker-guestlink` (`win.hvsock.*` rows are the Windows side of the same codec). Each reuses the Linux-verified responder that exists and adds a mode, not a rewrite. | run: guest log lines for `sd 0:0:0:0: [sda]` and a netdev, a recorded ARP/DHCP exchange | E1's backend; the storvsc/netvsc answers for Linux are already tagged **[kernel]** in `docs/*-from-kernel-image.md`. `dev.storvsc`'s "no guest has been shown a present LUN" is the open item. |
| **E4** | `linux.ic.complete` | Finish the guest-service story: a **real KVP daemon round trip** in the guest (E1 image), `arch.vsp-rebind` (unbind and rebind a served channel; this is also what makes the common VSP lifecycle trait safe to build), and a 60 s run of the **periodic engine** against `hv_utils` (heartbeat miss counter, time-sync cadence) so the engine has a Linux run, not only the Windows model. Decide `hv_balloon` (AR question 8 default: no). | run: KVP get/set data crossing; a second OPEN served; a timer-driven heartbeat sequence | Owner's word for runs; a guest image with a daemon (E1). |
| **E5** | `linux.smp.vp-aware` | SMP beyond two: VP-aware delivery of VMBus messages and event flags (today all to VP 0), a 4-vCPU boot, and per-VP exit breakdown in the report. Also add the **Linux default boot to the regular gate**: the golden tests prove non-drift but nothing after 60b6a15 proved a boot, so a short post-merge partition checklist for the shared crates belongs here (L-G9). | pure: fake-hypervisor delivery tests; run: `Brought up 1 node, 4 CPUs`, IC channels open, a heartbeat on a non-zero VP target | Owner's word for runs; `cpus <= 2` stays the standing envelope unless widened. |

Further rows, lower priority, listed so they are not lost:

- `linux.golden.recapture`: replace the code-derived goldens with bytes recaptured from a Linux guest (a captured Linux offer also
  closes `guest_conformance` T6) and run a mutation check on `linux_golden.rs`. Pure plus one run.
- `linux.machine.vmbus-only`: boot with no PCI bridge in the DSDT and only VMBus devices and ICs (`vm.profile` `VmbusOnly`); the Gen2-like
  rehearsal that the architecture review proposes.
- `linux.vsock.attach`: virtio-vsock plus `hvworker-guestlink` to a guest agent (`dev.vsock.attach`); needs the `virtio_vsock` module,
  which is `=m` in the WSL kernel and so needs a module tree: a guest image.
- `linux.display.synth`: `hyperv_fb` and `hid-hyperv` (`dev.synthvid`, `dev.synthinput`); the responders exist from the Windows side,
  the Linux side is untouched; needs a kernel with `hyperv_fb` (AR question 7).
- `linux.stimer`: `hv.stimer`, only after E2's trace says Linux reads STIMER; the platform may already serve it.
- `linux.acpi-less`: a feasibility note only: which kernel configuration could use MP tables, and whether `smp_tables` serves it. No code.
- `linux.balloon.honest`: `arch.balloon.reclaim`: make inflate unmap and count, or say plainly it does not.
- `linux.msr.policy`: owner decision on `--unknown-msr` default and vendor gating; the Linux path lives with the lenient and the strict
  policy differently (12 accesses against 4, `enlightenment-matrix` section 5).
- `linux.smp.aps-over-two`: only if E5 finds trouble.
- `linux.boot.initrd-tools`: a documented way to build a test initramfs outside the tree (a script that reads the user's own files),
  without committing binaries.

## 6. The cross-target boundary

### 6.1 Shared core (no target owns it; a change needs all three targets' agreement)

| Crate / module | Why shared |
|---|---|
| `hvworker-sys` (WHP, the only `unsafe`, exits, MSR action list, interrupts, decoders, clock-frequency properties) | every target runs a partition through it; the wide MMIO decoder is **the one decoder** (`AGENTS.md`: no fallback) |
| `hvworker-vm`: `vm::{monitor, run_loop, exits, handle, hypervisor, schedule, run_report, controls, logs}`, `bus`, `devices`, `clock`, `follow`, `report`, `msr`, `fb`, `pci_host`, `empty_pci`, `services` | the monitor and its bookkeeping; the report is a golden for Linux and is read by all |
| `hvworker-hv`: `cpuid`, `msr`, `synic`, `hypercall` constants, `reftime` | Hyper-V constants and the clock model |
| `hvworker-vmbus` (`Host`, rings, GPADLs, `probe`, `ProbeMemory`) | one VMBus host serves Linux and Windows; its caps and `OPEN_REFUSED` rules are for all |
| `hvworker-boot`: `acpi` (the builder, with PM, PCI, MCFG, I/O APIC, RTC), `smp_tables`, `setup`/`boot` (bzImage) vs `multiboot`/`loader`/`bootinfo`/`elf` | the **bzImage half is Linux's; the Multiboot half is the legacy target's**; `acpi` is shared (Linux requires it; the legacy MP/ACPI path writes the same tables) |
| `hvworker-pci`, `hvworker-virtio` (queues, transports, models), `hvworker-testkit` | virtio is Linux's D6 fallback and also what the legacy and Windows (path H) targets may use; the ATA model is the legacy target's |
| `hvworker-netswitch`, `-netport`, `-netpeer`, `-netvsc`, `-guestlink` | one network fabric behind virtio-net and netvsc |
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
2. **From the legacy target:** `multiboot`, `legacy_irq` (its injection of 8259 vectors into processor 0 and the extint queue), `ide`,
   the legacy PC device set (CMOS map, 8042, DMA, VGA stubs), string-MMIO, guest reset ending a run (`Ending::GuestReset` is reachable only
   with `--legacy-irq`), the MP-table writer in a bzImage run, ELF32 loading, the 1 GiB module cap.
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
- **Q3 (with Windows).** `--guest-clock` appears in the working tree's `cli.rs` and not in HEAD. W15 says no flag may hand the guest the
  host's time. Is the Linux time-sync answer (constant parent time and reference time 0, matrix G5) acceptable for Linux, which uses the
  sample differently? Linux's `hv_timesync` behaviour is **[unconfirmed]** here.
- **Q4 (with legacy).** Both targets want a read-only disk and a file path policy. One `FileBackend` for virtio-blk, ATA and storvsc, with
  one path policy (`hvworker-sys::final_path`, read-only, never printed)? The legacy ATA backend (`BlockBackend`) and E1 are the same trait.
- **Q5 (with legacy).** `hvworker-boot::smp_tables` writes MP and ACPI tables for Multiboot. The ACPI half is read from the specification,
  the MP half is from memory. Linux (this kernel) needs the ACPI half; should the builder be a shared module with one owner, and may a
  Linux boot ever opt into the MP half?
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
| Axes (section 7.1) | boot method (`LinuxDirect`, `Multiboot`, `Firmware`) x dialect x opt-in devices; a `HypervisorSurface` axis only if Path P is built | a machine `Profile {Direct, LegacyPc, VmbusOnly}` on top, `GuestDialect` nested and meaningless for `LegacyPc` | Compatible with three axes, **boot method x dialect x machine profile** (Windows' `Firmware` is one more boot value, legacy's `LegacyPc` one more profile value). **Conflict to settle:** legacy nests the dialect under the profile; Windows and this document keep them orthogonal. Linux prefers orthogonal: a Linux guest may run `Direct` or `VmbusOnly`, so the profile cannot imply the dialect. |
| Does Linux want a named dialect? (Windows Q5) | asks | asks | **No.** `GuestDialect::Linux` stays the default arm; a preset constructor `TargetProfile::linux()` names it in code and docs without adding an enum value. |
| One `dialect.rs` with `fn profiles(GuestDialect) -> ProfileSet` | proposes, with a test that the Linux set equals the all-default set | | **Agree.** It is the check `the_default_configuration_s_factories_play_the_linux_bytes` already makes, in one place. |
| Boot module split | | `hvworker-boot::linux` (bzImage and the ACPI build for Linux) beside `::multiboot` | Agree on bzImage / multiboot. **Disagree** that ACPI is Linux's: Windows wants an ACPI profile L and legacy a legacy FADT, so `acpi` and `smp_tables` stay shared at the top, one builder with named variants (Windows Q3, legacy 12.2). |
| Chipset ownership | I/O APIC, HPET, RTC shared | an `apic` namespace shared, a `pc` namespace legacy | **Agree.** Linux consumes `apic` (`VmConfig::chipset`) and nothing in `pc`. |
| Interrupt-delivery proof (Windows Q2) | legacy owns it, Windows consumes | | **Agree.** Linux has the I/O APIC declared and the RTC registered **[run]** with 0 deliveries counted (`dev.chipset.attach`); it would consume the result for a timer (E2), not own it. |
| Disk models (Windows Q4, legacy Q6) | AHCI/ATAPI for Windows | asks about a shared storage crate | Linux's disk is virtio-blk then storvsc, both over `BlockBackend`. E1's `FileBackend` is the same one all three need: **one read-only file backend and one path policy in the shared core**; models (AHCI, ATA, virtio-blk, storvsc) stay per target. |
| Guest clock (legacy Q2, W15) | W15 is Windows-only | an RTC from host time is acceptable for legacy, W15 stays Windows-only | **Agree, with a question:** what does the CMOS RTC return to a Linux guest under `VmConfig::chipset`? This pass did not establish it. If it is host time, Linux already has a host-clock path that W15 does not cover; that should be stated, not changed here. |
| Unknown-MSR policy (Windows Q7) | per-dialect default or owner's flag | | **Flag, not dialect-derived.** Deriving the default from the dialect would change the Linux default (12 against 4 accesses, matrix section 5) and needs the owner. |
| Hiding the Hyper-V leaves (legacy Q4) | | asks | No Linux objection if it is a legacy-only flag, off by default; the Linux path depends on those leaves. |
| Firmware (Windows Q1) | a shared `fw.*` rung, "proved first on a Linux EFI-stub kernel"; cites a Linux "stage 4, Linux through UEFI" | | **Correction for the Windows document:** `docs/linux-guest-plan.md` has no UEFI stage; Linux boots by direct protocol and needs no firmware. The kernel has `CONFIG_EFI=y` **[kernel]**, so an EFI-stub test is possible, but no run exists and it would be a firmware row, not a Linux row, unless the Linux target adopts it. |
| Which Linux rows Windows needs before rung B5 (Windows Q9) | asks | | **None is a hard prerequisite.** What Linux can give shared code that no other target can: `arch.vsp-rebind`, a periodic IC engine run and VP-aware delivery (E4, E5), because they test shared code against a real guest that exists. The virtio balloon, vsock and console attach do not rehearse Windows rows. |
| Run envelope (Windows Q8) | one two-tier ask | | **Agree.** Linux E5 needs 4 vCPUs and E1 a root file; Linux would join the same ask. |
| Report stability (Windows Q6) | new sections print only when non-zero; counters saturate | | **Agree**; it is invariant 4 here. |
| `VmConfig` shape (legacy 12.1, Windows 7.2) | `dialect.rs` | one validation function per profile | **Compatible with 7.3** (sub-structs by owner): each sub-struct gets a validation function, and the profile table says which may combine. |
| String-MMIO and the wide decoder (legacy Q5) | | one design, whose document? | Linux has no opinion on ownership and does not use string MMIO; it asks that the decoder stay **one** decoder. |

New questions Linux adds:

- **Q9 (Windows).** Windows G-14 asks whether `--guest-dialect windows` should imply `HostPolicy::HOST`. Linux asks the converse: confirm
  that no `HostPolicy` arm can be reached with the Linux dialect, and pin it with a test on the Linux path (today it is "ignored unless
  the profile is Windows-shaped" by code, not by a Linux-side test).
- **Q10 (Windows, legacy).** `--guest-clock` is in the working tree's `cli.rs` and in no commit. Whoever owns it: Linux asks that it be
  refused outside the Windows dialect like the other Windows flags, and that `linux_golden_cli.rs` list it as off in the default run.
- **Q11 (all).** One owner for the post-merge Linux boot (Q7 above): Linux proposes that it keeps the short checklist in this file and
  asks the owner for one run after the next shared-code wave.

## 7. RFC: organising the code base per target (proposal, **not applied**)

Status: for the Windows and legacy sessions to respond to. Nothing here is a decision. The shape of the problem: three targets share one
monitor; each added its own boolean knobs to a flat `VmConfig` of about 40 public fields (`console`, `net`, `chipset`, `legacy_irq`,
`ide`, `windows_disk`, `windows_display`, `windows_frequency_msrs`, `multiboot`, `multiboot_smp_tables`, ...), and a dialect enum that
means "Windows or not" while Multiboot is selected by a different mechanism (an `Option`). The protection of the Linux path is a
convention that each field defaults off plus one test.

### 7.1 Three axes, named once

The architecture review (AR5) already named machine profiles. This RFC separates three axes that are tangled today:

1. **Boot protocol:** `BzImage` (default) or `Multiboot` (today `VmConfig::multiboot: Option<MultibootBoot>`). Decided by what the user
   passes (`--kernel` vs `--multiboot-kernel`), so it is already mutually exclusive in the CLI.
2. **Guest dialect:** `Linux` (default) or `Windows` (today `GuestDialect`), choosing the per-layer profiles. Unchanged. A third value for
   Hurd is **not** proposed: Hurd is a Multiboot guest using Linux-independent legacy devices, not a Hyper-V dialect (the legacy session's
   call).
3. **Machine profile:** `Direct` (today), `LegacyPci` (PCI host, chipset, virtio), `VmbusOnly`, plus the legacy target's own `LegacyPc`
   (8259, PIT, 8042, IDE) as a candidate. Replaces the unrelated booleans `chipset`, `legacy_irq`, `legacy_pc` and the PCI-extras flags
   over time. `device_combinations.rs` already parses the rules and would parse the profile.

A run is the triple, and the rule "a field outside the active triple is a usage error" (already how `--windows-disk` and `--ide-disk`
behave) becomes a table instead of scattered checks.

### 7.2 Profile enums, not cargo features

**Do not** gate target code behind cargo features. Reasons: the golden tests need both arms compiled in the same test binary (the Linux
bytes are the default **of the same build** that contains the Windows arm); a feature matrix multiplies the four gates and the MSRV check;
and runtime opt-in is already the invariant. Keep the pattern, tighten it:

- a `TargetProfile` struct in `hvworker-vm::vm::config` holding `(boot, dialect, machine)`, built by one constructor per target with named
  presets (`TargetProfile::linux()`, `::windows()`, `::hurd()`), where `linux()` is `Default`;
- each profile enum documented with a one-line "default arm is frozen; a new behaviour is a new arm or a default-off field";
- a lint-like test (`linux_golden`'s `the_default_configuration_has_every_windows_and_legacy_knob_off`, generalised) that enumerates
  every `VmConfig` field and fails when a new one is added without a stated default and a target tag.

Cargo features remain right for what they are already used for (the excluded viewer; none else). A `--features` axis would be revisited
only if a target pulled in a heavy dependency, which none does.

### 7.3 `VmConfig` into sub-structs by owner

Group the flat fields without changing behaviour (a mechanical move with the old field names kept as accessors for one release, as AR
question 1 did for `probe`):

```
VmConfig {
    common:   CommonConfig    // cpus, memory, timeout, console, follow, unknown_msr, kvp/shutdown, ...
    machine:  MachineProfile  // Direct | LegacyPci | VmbusOnly | LegacyPc
    dialect:  GuestDialect    // Linux | Windows
    boot:     BootKind        // BzImage | Multiboot(MultibootBoot)
    linux:    LinuxOptions    // probe, hvc0-of-record, framebuffer, gpu, net switch wiring, balloon
    windows:  WindowsOptions  // disk, display, netvsc pad, clock features, offer_rdv, host policy
    legacy:   LegacyOptions   // legacy_irq, ide + compat, smp_tables, com1
}
```

Ownership follows: a field in `windows` is the Windows session's to change and the Linux golden must not move. `common` is shared and
changed only by agreement. Neutral capabilities (E2's clock features) live in `common` with target aliases.

### 7.4 Module layout

- `hvworker-vm/src/vm/config.rs` splits along the sub-structs (`config/common.rs`, `linux.rs`, `windows.rs`, `legacy.rs`); `GuestDialect`
  moves to `config/dialect.rs`.
- Profile enums stay beside their code (they are layered, not target-owned), but each file's first doc line states which target owns each
  arm.
- `hvworker-boot`: group `bzimage` (setup, boot, `screen_info`) and `multiboot` (elf, loader, bootinfo, multiboot, entry) as two
  submodules; `acpi` and `smp_tables` stay shared at the top. This is a rename of paths, not of items.
- `hvworker-vm/tests`: a directory per target (`tests/linux/`, `tests/windows/`, `tests/legacy/`), and the shared `survivors*` /
  `fuzz*` files stay at the top. Partition tests keep their names so `scripts/run-guest-tests.ps1` (which scans named files) is only
  re-pointed.
- `crates/hvworker/src/cli`: group `--help` by target (a flag's section is its owner), and keep every old help line verbatim for the
  Linux section (`linux_golden_cli.rs`).
- Run documents: `docs/runs/` and a table in each `docs/targets/*.md` listing the latest run per ignored test; the 2026-12-20 run
  documents stay where they are.
- **ROADMAP:** a `Target` column (`linux` / `windows` / `legacy` / `core`) beside Status. The existing ids (`win.*`, `hurd.*`) already
  carry it for two targets; Linux rows would use `linux.*` and the old unprefixed rows (`guest.linux`, `ic.*`, `dev.*`) get a tag, not a
  rename (a rename would break the ids that documents and commit messages already cite).

### 7.5 What this RFC deliberately does not do

It does not move a crate, add a crate, or split `hvworker-vm` (the architecture and organisation reviews cover that, and the crate count
is already 15). It does not touch the CLI's flag names. It does not decide Hurd's place beyond "not a dialect". It changes no default.

### 7.6 Risks and how Linux would check them

- A mechanical `VmConfig` move touches a file other agents are editing today (`config.rs` is modified in the working tree). It should
  land as one commit by one owner after the three target documents settle, with `linux_golden.rs` and `linux_golden_cli.rs` unchanged.
- A neutral capability field (E2) that is named in a Linux flag is a **new default-off field**; the Linux golden for "every knob off" gains
  one line, which is the intended signal.
- After the move, run the Linux partition set once (owner's word) and record it as the new baseline, because the last Linux run
  predates 20+ commits of shared-code changes (L-G9).

## 8. Open owner questions (Linux target)

1. **`dev.blk.file`:** may a read-only host-file backend for virtio-blk (and later storvsc) be built, with the Windows-disk path policy?
2. **Guest image:** how may a Linux root filesystem, a KVP daemon, the `virtio_vsock` module or a kernel with `hyperv_fb` be obtained
   (a download or a build; source, filename and size needed)?
3. **Partition runs:** one boot of the Linux default now (baseline at 76797ae), and the run in E2 and E5. Standing envelope: one partition,
   256 MiB, at most 2 vCPUs, 60 s; E5 asks for 4 vCPUs.
4. **Clock capability:** neutral naming (E2) and indices from the local TLFS copy (AR9).
5. **`hv_balloon`:** offer it (AR8) or keep virtio-balloon only.
6. **Unknown-MSR policy** and vendor gating.
7. **Two partitions:** two processes or not at all (affects any Linux guest-to-guest network test).
8. **Section 7:** whether to adopt the three-axis `TargetProfile` and the `VmConfig` sub-structs, and who lands the move.
