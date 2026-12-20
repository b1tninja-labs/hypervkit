# Architecture review: the Hyper-V architecture page against hvworker (2026-12-19)

Documents only. No code was changed, no partition was started and nothing was downloaded beyond reading the page below. The owner asked
us to "focus on improvements to our roadmap and design" using
<https://learn.microsoft.com/en-us/windows-server/virtualization/hyper-v/architecture> (page `updated_at` 2026-01-21 per the fetch).
This note records what that page says, maps it to the crates as they are today, ranks the design changes it suggests and proposes
roadmap rows. `ROADMAP.md`, `README.md` and `docs/layout.md` were not edited (others hold them); the merge is the coordinator's.

## 0. How to read the claims

- `[page]` is the architecture page above. It is **not in the `primarysource` `msdocs` catalogue** (`msdocs_search` returned only
  the Gen1/Gen2 page and unrelated pages), so it was fetched once with `WebFetch` and summarised here in my own words. The page
  has no body links to other pages of the two Learn trees; none were fetched.
- `[gen]` is `msdocs:hyperv-generation§whats-the-difference-in-device-support` (catalogue, retrieved 2026-12-05), already used by
  `docs/windows-guest-plan.md` and `docs/windows-vmbus-needs.md`.
- `[repo]` is a fact checked in this repository on 2026-12-19 (crate sources, `ROADMAP.md`, the docs named).
- `unconfirmed (from memory)` is exactly that. Hyper-V internals beyond the page (how `vmwp` is sandboxed, what the scheduler types
  do, dynamic memory) are not on the page and are marked **unread**; nothing about them is asserted as fact.
- This repository documents hvworker's own design, not Microsoft's source. Where the page names a Microsoft component, only its
  role is used.
- Security features of the guest platform are out of scope of this note and are not discussed.

## 1. What the page says

### 1.1 Covered (summary, own words) `[page]`

- **Hypervisor.** A thin layer between the hardware and the operating systems whose job is to provide isolated execution
  environments, called partitions. It needs hardware-assisted virtualisation (Intel VT or AMD-V); SLAT is required from Windows
  Server 2016.
- **Root and child partitions.** A partition is the unit of isolation. At least one parent (root) partition runs Windows and hosts
  the virtualization management stack, which has direct access to hardware devices. The root creates child partitions, which host
  guests, through the hypercall API. Children get a virtual view of resources (virtual devices, "VDevs") and their requests are
  redirected, via VMBus or the hypervisor, to the parent that handles them.
- **Interrupts and memory.** Partitions do not touch the physical processor or take its interrupts: they see virtual processors
  and a private guest address space. The hypervisor takes interrupts and redirects them to the owning partition. An IOMMU can
  remap physical addresses for device isolation.
- **VMBus, VSP, VSC.** VMBus is a logical inter-partition channel. The parent hosts Virtualization Service Providers (VSPs) that
  answer device-access requests; children host Virtualization Service Clients/Consumers (VSCs) that forward device requests to the
  VSPs over VMBus. The page says the whole process is transparent to the guest OS.
- **Enlightened I/O and integration services.** Storage, networking, graphics and input can use "Enlightened I/O": a
  virtualisation-aware implementation of high-level protocols (the page's example is SCSI) that talks to VMBus directly and bypasses
  any device-emulation layer. This is more efficient but needs a guest that is hypervisor- and VMBus-aware. The hypervisor-aware
  kernel and the enlightened I/O drivers come with the integration services; integration components (including VSC drivers) exist
  for other guest operating systems too.
- **Glossary entries, by role.** Hypercall (the interface to the hypervisor); MSR; APIC; IC (lets a child talk to other partitions
  and the hypervisor); VID (partition, virtual-processor and memory management services in the root); VMMS (manages the state of
  all VMs); VMWP (a user-mode worker; the management service spawns **one worker process per running VM**); WinHv (the library that
  lets root drivers call the hypervisor); WMI (the management API of the management service); I/O stack. The root partition is
  "the only partition that has direct access to physical memory and devices".

### 1.2 Asked for, and not on the page (**unread**)

The following were requested but are **not covered by this page**; I did not find them elsewhere in the catalogue and I did not
fetch further pages (the page links none). They are therefore unread, not "absent from Hyper-V":

| Topic | State |
|---|---|
| Which integration services exist and which are optional | unread (the page names ICs only generically) |
| Why synthetic rather than emulated devices | only the page's efficiency statement; `[gen]` adds fewer resources and a smaller guest-facing attack surface for software input and video |
| `vmcompute` and the Windows-container/compute service | unread (not on the page) |
| Memory management beyond "private guest address space", dynamic memory | unread |
| Scheduler types (classic, core, root) | unread (`msdocs_search` found nothing) |
| Nested virtualisation | unread |
| A guest request walked end to end (storage VSC to VHD) | not walked on the page; the VSC-to-VSP rule above is all it says. The walk below (1.3) is built from `[page]` plus `[repo]` and is labelled |
| Gen1 vs Gen2 | not on this page; `[gen]` covers it (1.4) |
| Enhanced session, synthetic video and keyboard protocols | unread (and not on the page) |

### 1.3 The request flow as the repository can state it

Page rule: guest driver (VSC) -> VMBus channel -> VSP in the root -> the root's real device. For hvworker's one observed device
class the same shape, `[repo]` (`docs/storvsc-from-kernel-image.md`, `docs/vmbus-storage-plan.md` stage 1 and 2): guest `hv_storvsc`
writes a packet into its send ring -> signals with HvSignalEvent (a hypercall exit) -> `hvworker-vmbus` polls the ring ->
`StorvscResponder` parses it -> completion written into the receive ring -> event signalled to the guest. No VHD stands behind it
yet: the end of the chain answers "no target".

### 1.4 Gen1 versus Gen2 `[gen]`

Gen2 replaces the IDE controller with a virtual SCSI controller, legacy BIOS with UEFI, the legacy NIC with a synthetic one, and
PS/2 keyboard, mouse and S3 video with software-based input and video; the floppy and DMA controllers go, COM ports become an
optional debug UART, and the PCI bus, PIC, PIT and super I/O device are "no longer required". The page states that the
software-based input and video use fewer resources and reduce the guest's attack surface because nothing is emulated.

## 2. Mapping to hvworker today

Status words: **verified-by-real-guest** (a guest run whose log was read, recorded in `ROADMAP.md`), **model-only** (code and tests,
no guest, or a guest that did not use it), **absent**. The row ids are `ROADMAP.md`'s.

| Element | Hyper-V role (page) | hvworker equivalent | Status | Notes |
|---|---|---|---|---|
| Hypervisor | Isolation, interrupt routing, hypercalls | The host's own hypervisor reached through WHP: `hvworker-sys` (the only `unsafe`) | verified-by-real-guest | We do not write a hypervisor; WHP is the hypervisor interface. Coexistence with Hyper-V's own VMs is `feas.coexist` `[open]` |
| Root partition (management stack, direct device access) | Hosts VMMS, VMWP, VSPs | The `hvworker` process (host user mode) | verified-by-real-guest | Runs as a normal host process; the user-mode root-side role only |
| Child partition | Hosts one guest | One WHP partition per `Vm` (`hvworker-vm`), 1 to 8 vCPUs | verified-by-real-guest | `sys.smp` (two vCPUs); more than two never run. Two partitions in one process is an open owner question (`README`, `docs/two-guests-2026-12-19.md`) |
| Hypercall API (root creates children) | Partition creation, management | WHP calls in `hvworker-sys`; guest-issued hypercalls decoded by `hvworker-vm::hypercall` | verified-by-real-guest | Only 0x5C (HvPostMessage) and 0x5D (HvSignalEvent) are answered; any other code returns `STATUS_INVALID_HYPERCALL_CODE` (0x0002) `[repo: hypercall.rs]` |
| VID (partition, VP, memory services) | Root driver | none; WHP is the equivalent | n/a | Nothing to build |
| Virtual processor / interrupt view | Hypervisor-owned | WHP emulated xApic; one host thread per VP; `WHvRequestInterrupt` for MSI | verified-by-real-guest | `vm.eventloop`, `dev.virtio.attach`; I/O APIC delivery never seen (`chipset.ioapic-delivery`) |
| Private guest address space / SLAT | Hypervisor | WHP maps host memory into the partition; `GuestMemory` trait for models | verified-by-real-guest | RAM is static; no dynamic resize |
| IOMMU | Device isolation / assignment | none | absent | No passthrough exists or is planned |
| VMBus | Channel transport, offers, GPADL, rings | `hvworker-vmbus` (`Host`, `Ring`, probe channel) + SynIC in `hvworker-hv` | verified-by-real-guest | Linux 5.3, heartbeat, time sync, shutdown, GPADL and open observed (`guest.linux`, `vmbus.host`). No monitor-page path; messages and event flags go to VP 0 only; channel versions are Linux-observed only |
| VSP (provider) abstraction | One provider per synthetic device | `ProbeResponder` (`on_packet`, `on_packet_with_memory`, `on_poll`) for storvsc/netvsc; `IcChannel` (`hvworker-vm::services`) for ICs | model-only as an abstraction | Two separate lifecycles; there is no common offer, open, ring-service and teardown contract (section 3, item 1) |
| VSP storage | storvsc provider | `StorvscResponder` (`hvworker-vm::storvsc`) | partial: handshake and absent-target scan verified-by-real-guest; no LUN, no disk | `vmbus.storvsc.stage1/2` `[ok]`; `dev.storvsc` `[open]` |
| VSP networking | netvsc provider | `hvworker-netvsc` (being extracted from `hvworker-vm`, uncommitted in the tree) + `hvworker-netport` | partial: NVSP init, RNDIS control and frames to a sink verified-by-real-guest; **no NIC claimed** | `vmbus.netvsc.stage1..3`; the netvsc port is wired to no run; the NIC a guest has used is virtio-net |
| VSP video | synthetic video provider | none; boot-time framebuffer (`hvworker-boot::FbConfig`) and virtio-gpu 2D model (`hvworker-virtio::gpu`) | framebuffer verified-by-real-guest (efifb); virtio-gpu enumerated only; synthetic video absent | `dev.fb.boot`, `dev.gpu.model`; Linux `hyperv_fb` is a module in the installed kernel (`docs/graphics-plan.md`) |
| VSP input | synthetic keyboard/mouse | none | absent | No input device of any kind; virtio-input is not modelled |
| Integration components | Heartbeat, time sync, shutdown, KVP, ... | `hvworker-hv::ic` codecs + `IcChannel` | heartbeat, time sync, shutdown verified-by-real-guest; KVP negotiation only (with a daemon of ours); VSS, file copy, guest service interface absent | `ic.services`, `ic.kvp-shutdown`, `ic.guestcheck`; Windows never checked |
| hv_sock / socket service | (not on the page) | virtio-vsock model + `hvworker-guestlink` relay | model-only (`dev.vsock.attach` `[open]`) | Hyper-V-socket (VMBus) flavour: absent. Choice of virtio-vsock is `docs/vsock-hyperward.md`'s |
| Enlightenments (hypervisor-aware kernel) | CPUID 0x40000000+ leaves, MSRs, SynIC, hypercall page | `hvworker-hv::{cpuid,msr,synic,hypercall}`; partition feature mask 0x4005ff; leaves to 0x40000006 | partly verified-by-real-guest | Linux detected the hypervisor and used the MSR clocksource and enlightened xAPIC (`guest.linux`). Not built: STIMER model, reference TSC page, APIC assist, frequency MSRs, leaf 0x40000007+ (`hv.consts`, `windows-vmbus-needs.md` section 2) |
| Emulated devices (the legacy path) | Gen1: IDE, PS/2, S3, PIC, PIT... | `hvworker-vm`: 16550, PIT/CMOS stubs, optional I/O APIC, HPET, RTC (`hvworker-chipset`), virtio-pci over `hvworker-pci` | 16550 and virtio console verified-by-real-guest; I/O APIC/RTC registered by Linux; HPET undiscoverable | The page's "emulation layer" is our PCI+chipset path |
| VMMS (VM management service) | Per-host state of all VMs | none in hvworker; `ctl.plane` design: supervisor in the hyperward broker | absent (design only) | `docs/control-plane-design.md` option (c), nothing built |
| VMWP (one worker per VM) | User-mode process per VM | `hvworker run`: one process, one partition | verified-by-real-guest as a process shape | Not a sandboxed worker; no restricted token, no job object, no named-pipe control (all open, `ctl.plane`) |
| WMI | Management API | none; hyperward's WMI backend is the Hyper-V one, not ours | n/a | Do not copy (section 3 "what not to copy") |
| WinHv | Library bridging to hypercalls | `hvworker-sys` | verified-by-real-guest | |
| Memory management | (page: private, hypervisor-translated) | static RAM; virtio-balloon model records inflate/deflate and does not unmap; no `hv_balloon` | model-only; balloon attached by tests whose runs are not itemised | Dynamic memory itself: page unread |
| Scheduler types | (unread) | one host thread per VP under the host's scheduler (WHP) | n/a | No hvworker policy; see item 7 |
| Nested virtualisation | (unread) | none | absent | `feas.coexist` also open |
| Gen2 shape (UEFI, SCSI, no legacy) | `[gen]` | No firmware: direct 64-bit Linux boot (`hvworker-boot`); `docs/windows-guest-plan.md` stages 2 to 4 for UEFI | absent | Firmware question is owner decision D-W3 |
| Gen1 shape (BIOS, IDE, legacy) | `[gen]` | closest is the PCI + chipset + virtio path | partial | No BIOS, no IDE/AHCI model |
| Checkpoints | (unread) | `hvworker-sys` has dirty-page and XSAVE bindings, ignored tests not run | absent | No device-model serialisation exists |

## 3. Design improvements, ranked

Each: rationale, crate-map consequence, verification path. Ranking is by (leverage across planned work) / (cost), with the
hostile-guest consequence weighted up.

### 1. A common VSP lifecycle (one trait for every synthetic device)

- **Rationale.** The page's whole model is one provider per synthetic device on one bus, and the guest-visible contract is the
  same for storage, network, video and input: an offer, a channel open with ring GPADLs, ring service, teardown and re-offer.
  `[repo]` today: `hvworker-vmbus::probe::ProbeResponder` has only `on_packet`, `on_packet_with_memory`, `on_poll`; offer is
  by `ProbeSpec` (`Host::offer_probe`); the ICs are a separate path (`IcChannel`, `services.rs`); netvsc re-implements "reset on
  re-init" inside itself (`vmbus.netvsc.review`); there is no open/close/rescind callback, so a guest that closes and reopens a
  channel is a per-device special case. A fourth and fifth device (synthetic video, input, hv_sock) would copy a third lifecycle.
  The name "probe" also now describes production devices.
- **Change.** In `hvworker-vmbus`, define a `Vsp` (name open to the owner) trait: `offer() -> Offer { class, instance, name,
  flags }`, `on_open(&mut self, ring_info)`, `on_packet_with_memory`, `on_poll`, `on_close`/`on_rescind`, `reset`, and a
  `stats()` view; keep `ProbeResponder` as a blanket-compatible sub-case (additive, as `on_poll` was). `IcChannel`, `storvsc`,
  `hvworker-netvsc` implement it; `VmConfig::probe` becomes `VmConfig::channels`. `hvworker-vm` keeps the poll scheduling.
- **Verification.** Fake-platform unit tests of close/reopen/rescind per device (no partition); then one ignored Linux run that
  unbinds and rebinds the driver (`echo <id> > unbind/bind` in an initramfs; the Linux driver is the only guest seen) and asserts
  a second OPEN is served. `unconfirmed (from memory)` that Linux supports rebind of vmbus drivers through sysfs; check on the
  first run.

### 2. Make "one partition per process" an invariant and give the worker its own boundary

- **Rationale.** The page's `VMWP` row: a separate user-mode worker per VM, spawned by a management service. A hostile guest
  talks to every host-side parser (ring readers, SCSI and RNDIS parsers, virtio queues); in a shared process one successful bug
  reaches every other VM and the supervisor. `[repo]`: `hvworker run` is already one process per partition and `forbid(unsafe)`
  in every crate but `hvworker-sys` plus seeded hardening tests (`hardening`) cover parsing, but nothing restricts what the
  process can do once a parser is subverted: no restricted token, no job object, no limit on CPU, memory or child processes, and
  the control plane (`docs/control-plane-design.md`, sections 5.1 to 5.2, O1, O2, O6) is a design with owner questions open. Two
  guests in one process is an open owner question (`README`).
- **What the page does not say (unread).** How `vmwp` is sandboxed; do not infer a token or isolation recipe from it.
- **Change.** No new crate for the first step: record the invariant (one partition per worker process; a supervisor, not the
  worker, holds more than one) as a roadmap row and in `docs/control-plane-design.md`; the later `serve` subcommand and
  control-protocol crate stay as designed. Job-object limits and a restricted token are `unsafe`-bearing and live in the
  supervisor (O7/O8) or `hvworker-sys` only if the owner allows.
- **Verification.** Document-level now. Later: a supervisor test that kills a worker mid-run and shows the other worker and the
  supervisor unaffected (two partitions, owner's word, one at a time); a job-object limit test that is a plain host process test
  with no partition.

### 3. An enlightenment coverage matrix, then the cheap enlightenments the Linux guest asks for

- **Rationale.** The page's enlightened-I/O statement implies the guest chooses paths from what the hypervisor interface offers.
  `[repo]`: the Linux guest needed `tsc_early_khz=3000000 lpj=12000000` because the frequency MSRs are not offered (`guest.linux`);
  `hv.consts` leaves reference TSC page, APIC assist and frequency MSR indices out as unknown; STIMER indices exist and no timer
  model does; Windows reads leaves 0x40000003 to 0x40000006 and more (`windows-vmbus-needs.md` section 2, all unconfirmed because
  no TLFS is in the catalogue). `docs/boot-log-notes.md` already tracks the MSRs the monitor answers (three, the rest `#GP` by
  policy `UnknownMsrPolicy`). That is a per-guest reactive list, not a matrix.
- **Change.** A doc table (in `docs/boot-log-notes.md` or a new `docs/enlightenments.md`, owner's choice) with one row per CPUID
  leaf, MSR and hypercall: offered? read by Linux? read by Windows? source (TLFS 6.0b read from local copy, `src.tlfs`)?
  Crate impact: `hvworker-hv::msr` gains indices only as read from a source; `hvworker-vm` gains a STIMER model and a reference
  time source only when a row says Linux asks for it.
- **Verification.** `--verbose` report already lists MSR faults; the matrix's "read by Linux" column is filled from those logs.
  A Linux boot with the frequency MSRs answered must show no `tsc_early_khz` need (before/after boot log).

### 4. Order of synthetic devices: storage, network, then input/video; keep ICs independent

- **Rationale.** `[gen]` ties Gen2's boot to a SCSI disk and its input/video to software devices; the page puts graphics and input
  in the same enlightened-I/O family as storage and network. The Windows guest-services focus (heartbeat, time, KVP, a guest
  agent) needs none of video or input: a headless guest is possible in principle (unconfirmed, `windows-guest-plan.md` U20).
  So for the Windows plan: IC services and a disk first, then network, then video/input; the existing virtio-gpu and
  framebuffer work is the interim display.
- **Change.** In the roadmap: `dev.storvsc` (LUN, then a real read path) before `dev.synthvid`/`dev.synthinput`; the latter two
  are `[open]`, each a Linux `hyperv_fb` / `hid-hyperv` rehearsal first (both are modules in the installed kernel per
  `docs/graphics-plan.md`: the guest image has to be one that carries them; owner decision). New files would be
  `hvworker-vm/src/synthvid.rs` and `synthinput.rs` as `Vsp` implementations (or a `hvworker-synth` crate if they grow past
  one file; follow `docs/organization-review.md` finding 2).
- **Verification.** Class GUIDs and layouts are **not in any available source**; follow the storage method: offer a silent probe,
  record the first packets, then read the Linux driver from the kernel image (as for storvsc and netvsc). Every layout stays
  tagged confirmed or inferred.

### 5. Name two machine profiles, Gen1-like and Gen2-like, and say which one each plan targets

- **Rationale.** `[gen]` draws the line: PCI, PIC, PIT and super I/O vs UEFI, SCSI, synthetic NIC, software input. hvworker's
  Linux path is Gen1-ish plus virtio (PCI, chipset, virtio); the Windows plan wants Gen2-ish (VMBus storage) but also considers
  AHCI/virtio (path H). The plans mix the two without naming it, which is how `windows-guest-plan.md` ended with 22 unconfirmed
  items.
- **Change.** `VmConfig` gets a `profile` enum (`Direct` = today; `LegacyPci`; `VmbusOnly`), each a fixed set of devices and
  ACPI shape, replacing the unrelated booleans (`chipset`, `framebuffer`, `extras`). `hvworker-boot::acpi` already builds a
  VMBus-only DSDT; a `VmbusOnly` profile would not emit the PCI bridge, which exactly tests the "no PCI" half of Gen2 against Linux.
- **Verification.** `crates/hvworker/tests/device_combinations.rs`-style parse tests (no partition) plus a `VmbusOnly` boot of the
  WSL2 kernel to the integration components (it already boots without the bridge when no PCI device is configured, `vm.emptypci`).
  Whether Windows accepts a hardware-reduced FADT stays U12.

### 6. Firmware: decide the profile first, then the firmware

- **Rationale.** `[gen]` Gen2 means UEFI; the page does not say how a boot reaches a VMBus disk. Our Windows plan has three
  firmware options and no source says whether any contains a storvsc client (`windows-vmbus-needs.md` 4.2).
- **Change.** Nothing built. The Windows plan's firmware question (D-W3) should be answered after item 5, because a `VmbusOnly`
  profile needs a firmware with a VMBus storage client, whereas `LegacyPci` needs an AHCI/NVMe/virtio-blk path the firmware
  already has. State this dependency in the plan.
- **Verification.** None yet; the first stage is the read-only firmware documentation spike already in the plan (stage 3).

### 7. Memory, scheduler and CPU limits: record the choices, defer the machinery

- **Memory.** The page names no dynamic memory; the relation to our balloon is therefore **unread**. `[repo]`: the guest registers
  `hv_balloon` (a Linux Hyper-V balloon driver) in the VMBus log but we do not offer it; we model `virtio-balloon`, which
  records pages and unmaps nothing. Keep virtio-balloon as the one memory-adjustment model; do not add `hv_balloon` until a
  Windows guest needs it (`unconfirmed (from memory)` that Windows uses the Hyper-V one). Make the balloon row say that "inflate"
  must call `WHvUnmapGpaRange` or similar before it is claimed as memory reclaim.
- **Scheduler.** unread. `[repo]`: one host thread per VP, no affinity or priority policy. A hostile guest can burn host CPU.
  The practical answer is a job-object CPU-rate cap on the worker process (item 2), not a scheduler of ours. Record the policy as
  an owner question (CPU cap default).
- **Verification.** A balloon driver run that checks guest-visible `MemAvailable` falls and a monitor counter shows pages unmapped;
  a job-object test on a plain process.

### 8. Checkpoints and snapshots: plan for serialisable device state, build nothing

- **Rationale.** The page is silent. `[repo]`: `hvworker-sys` binds XSAVE and dirty-page tracking with ignored, unrun tests; no
  device model can save its state. If a snapshot is ever wanted, the VSP trait (item 1) is where `save`/`restore` would attach, so
  reserve it now in the trait doc, not in code.
- **Change.** A sentence in the `Vsp` trait docs and one `[open]` row. No crate impact.
- **Verification.** None (design only).

### 9. Keep every integration component independently optional and negotiated

- **Rationale.** The page says ICs are what lets child partitions talk to other partitions; whether a given IC is optional is
  unread. `[repo]`: hvworker offers heartbeat, time sync, shutdown and (opt-in) KVP, each negotiated per channel and each separately
  testable (`VmConfig::shutdown`, `kvp`); there is no Windows check. Keep that: a guest that does not bind one must not fail the
  run, and a missing IC must not block another.
- **Verification.** A monitor test with only shutdown offered (exists in effect for heartbeat/time sync); one guest run with
  KVP unoffered stays green.

### What NOT to copy

- The management surface: VMMS and its WMI API are what hyperward already drives on Hyper-V; hvworker should expose a small
  control protocol (`docs/control-plane-design.md`), not a second WMI.
- The kernel pieces (VID, WinHv): WHP is our equivalent.
- An IOMMU or any device-assignment path (out of scope; no hardware to assign).
- Live migration (out of scope as asked).
- The legacy-emulation catalogue (IDE, floppy, DMA, S3 video, super I/O): `[gen]` itself calls most of it unnecessary;
  add a legacy device only when a named guest refuses to boot without it, with the log line as evidence (the rule `boot-log-notes.md`
  follows for the MSR table).
- A second monitor per device class: every new synthetic device must go through the item 1 trait, not another responder shape.

## 4. Roadmap changes

### 4.1 ROADMAP rows (proposed)

Format as `ROADMAP.md`: `Status | Obligation | Anchor | Test`. Ids are mine; Status `[open]` unless it records an existing part.

```
| [open] | `arch.vsp-trait` One lifecycle for every synthetic device in `hvworker-vmbus`: a trait covering offer, open (ring GPADL known), packet with bounded guest memory, poll, close, rescind and reset, with `ProbeResponder` kept compatible and a `stats()` view; `StorvscResponder`, `NetvscResponder` and `IcChannel` implement it and `VmConfig::probe` is renamed or aliased `channels`. Today ProbeResponder has three methods, `IcChannel` is a separate path and netvsc handles re-init internally | docs/architecture-review-2026-12-19.md item 1; hvworker-vmbus/src/probe.rs | (to be written: fake-platform close/reopen/rescind tests per device, no partition) |
| [open] | `arch.vsp-rebind` A real guest closes and reopens a served channel (driver unbind and rebind) and the second OPEN is served; the first run records whether Linux allows it | docs/architecture-review-2026-12-19.md item 1 | (to be written; ignored guest test, one partition, owner's word) |
| [open] | `arch.isolation.one-partition-per-process` Record as an invariant that a worker process owns exactly one partition, and that anything holding several is a supervisor with no guest-controlled parser in it; answers the README's two-partitions-in-one-process question | docs/architecture-review-2026-12-19.md item 2; docs/control-plane-design.md 5.1 | none: a decision to be recorded (owner question Q2) |
| [open] | `arch.isolation.job-limits` Run a worker under a job object with a CPU-rate cap, a memory cap and no child processes, and a restricted token (unsafe lives in the supervisor or `hvworker-sys`, owner decision O7). What Hyper-V's own worker uses is unread: do not copy it | docs/control-plane-design.md 5.1, 5.2, O1, O2, O7 | (to be written; a plain host-process test, no partition) |
| [open] | `hv.enlightenments.matrix` A table of every CPUID leaf, MSR and hypercall: offered by us, read by Linux (from `--verbose` logs), read by Windows (unconfirmed until a source or a run), source and tag. Closes the gap list of `windows-vmbus-needs.md` section 2 as sources arrive | docs/architecture-review-2026-12-19.md item 3; docs/boot-log-notes.md | none: a table, filled from recorded logs |
| [open] | `hv.stimer` Synthetic timer model (STIMER0 to 3: config, count, expiry as a SynIC message on the configured SINT) and a time source, only for what the matrix says Linux reads; indices exist in `hvworker-hv::msr` | docs/windows-guest-plan.md section 4; hv.interface | (to be written; first a unit test against the fake platform, then a guest log with no clocksource warning for 60 s) |
| [open] | `hv.freqmsr` Offer the TSC and APIC frequency MSRs (indices to be read from a source, `src.tlfs`; none from memory), and show a Linux boot with no `tsc_early_khz` and `lpj` on the command line | docs/linux-guest-plan.md; guest.linux | (to be written; ignored guest test) |
| [open] | `vm.profile` `VmConfig::profile`: `Direct` (today), `LegacyPci` (PCI host, chipset, virtio) and `VmbusOnly` (VMBus devices and ICs, no PCI bridge in the DSDT), each a fixed device and ACPI set; `device_combinations.rs` parses every profile | docs/architecture-review-2026-12-19.md item 5 | (to be written: parse tests, then a `VmbusOnly` Linux boot to the integration components) |
| [open] | `dev.synthvid` Synthetic video (Linux `hyperv_fb`): class GUID and packet layouts from a silent probe then the kernel image, never from memory; needs a guest image that carries `hyperv_fb` (owner decision; a module in the installed kernel) | docs/graphics-plan.md; docs/vmbus-storage-plan.md method | (to be written, blocked: no source for the protocol; after `dev.storvsc` has a LUN) |
| [open] | `dev.synthinput` Synthetic keyboard and mouse (Linux `hid-hyperv`): same method as `dev.synthvid`; no input device of any kind exists today | docs/graphics-plan.md | (to be written, blocked: no source for the protocol) |
| [open] | `arch.balloon.reclaim` State what the balloon does to host memory: today `hvworker-virtio::balloon` records pages and unmaps none; make "inflate" unmap and count, or say plainly it does not; `hv_balloon` (the Hyper-V flavour) is not offered | docs/architecture-review-2026-12-19.md item 7; dev.balloon | (to be written; a guest run asserting a host unmapped-page counter) |
| [open] | `arch.snapshot.reserve` Reserve save and restore in the VSP trait documentation; no implementation; XSAVE and dirty bindings stay unit-tested only | docs/architecture-review-2026-12-19.md item 8 | none: a design sentence |
| [open] | `docs.arch-map` Put the section 2 element-to-crate table into `docs/layout.md` (as a short table beside the crate map) and keep its status words in step with `ROADMAP.md` | docs/architecture-review-2026-12-19.md section 2 | none: a document |
```

### 4.2 Existing rows whose wording or ordering should change

| Row | Change |
|---|---|
| `vmbus.probe` | Rename in prose to "VMBus channel service"; add: "`ProbeResponder` is the channel contract for the synthetic devices; the common lifecycle is `arch.vsp-trait`". Keeps the id. |
| `vmbus.host` | Add to "Not done": "no rescind or close-then-reopen test for any device", pointing to `arch.vsp-trait`/`arch.vsp-rebind`. |
| `ic.services` | Add: "each IC is offered, negotiated and may be absent independently of the others; a guest that does not bind one must not fail the run (`VmConfig::shutdown`, `kvp`)". |
| `dev.vmbus-storage` | Add a sentence on order: "after `dev.storvsc` has a LUN, `dev.storvsc` real I/O, then network, then synthetic video and input (`dev.synthvid`, `dev.synthinput`); the Windows guest-services focus needs none of the last two". |
| `dev.display` | Change the stage order sentence to say the framebuffer and virtio-gpu are the interim display and that synthetic video is `dev.synthvid`, later. |
| `hv.interface` | In "Open", replace "timers, EOM handling" by "timers: `hv.stimer`; frequency MSRs: `hv.freqmsr`; the full table: `hv.enlightenments.matrix`". |
| `hv.consts` | Left-out list is the input of `hv.enlightenments.matrix`; say so. |
| `dev.balloon` | Add: "does not unmap or return memory to the host (`arch.balloon.reclaim`); the Hyper-V `hv_balloon` is not offered". |
| `ctl.plane` | Add the invariant: "one partition per worker process; any multi-guest holder is a supervisor with no guest-controlled parser (`arch.isolation.one-partition-per-process`)". Link to `arch.isolation.job-limits`. |
| `docs.plans` | Add `docs/architecture-review-2026-12-19.md` to the list; say it is a document only. |
| `src.hvif` / `src.tlfs` | Note that the architecture page is a glossary-level source and replaces neither. |
| `vm.config` | Note that `profile` (`vm.profile`) is the planned replacement for the independent device switches. |

## 5. Owner questions (each with a safe default)

1. **Rename `probe` to a general "channel service" and add the lifecycle trait now** (before a fourth device)? Default: yes, as an
   additive change with the old names kept as aliases for one release; nothing is deleted.
2. **Is one partition per process a standing rule**, so that two guests need two workers under a supervisor? Default: yes; keep
   the in-process two-guest experiment (`docs/two-guests-2026-12-19.md`) a test-only configuration.
3. **May a restricted token and a job object be applied to a worker, and where do they live** (hvworker-sys with an `unsafe`
   exception, or the supervisor; links O2 and O7)? Default: in the supervisor; `hvworker-sys` unchanged.
4. **CPU and memory caps for a worker**: values and whether a hostile guest burning CPU is in scope. Default: a cap equal to
   the VM's vCPU count with no memory beyond RAM plus a fixed 256 MiB headroom, off until a supervisor exists.
5. **Machine profiles**: accept `Direct`, `LegacyPci`, `VmbusOnly` as the vocabulary, and decide which one the Windows plan
   targets first. Default: `LegacyPci` for the first Windows boot attempt (path H of the Windows plan), `VmbusOnly` as the
   Linux-proved rehearsal.
6. **Which of synthetic video and input matters before the Windows guest-services work?** Default: neither; the framebuffer and
   virtio-gpu stay the display, and IC/KVP plus a disk come first.
7. **Guest image for the synthetic video/input rehearsals**: the installed kernel has `hyperv_fb` as a module and no
   initramfs module tree; build or obtain a kernel/initrd that has it (a download or a build, owner's word). Default: do not
   start `dev.synthvid` until the owner provides one.
8. **Do we offer `hv_balloon`?** Default: no; virtio-balloon only, with `arch.balloon.reclaim` made honest.
9. **STIMER and frequency MSRs**: may `hvworker-hv` take their indices from the TLFS 6.0b copy already read for `src.tlfs`, as
   the Windows note asked? Default: yes, only from that copy, each tagged with the page; none from memory.
10. **Checkpoint and snapshot**: is it ever in scope? Default: no; only the trait sentence of item 8.
11. **Enhanced-session or any Windows display protocol beyond a framebuffer**: out of scope until a Windows guest boots. Default:
    not planned.

## 6. What could not be read

- Scheduler types, memory management beyond what the page says, dynamic memory, nested virtualisation, `vmcompute`, the optional
  or required status of each integration service, checkpoints, how `vmwp` is sandboxed, the protocols of synthetic video,
  keyboard and mouse, and Gen1/Gen2 on the architecture page itself: all unread (not on the page; the page links nothing to follow).
  Gen1/Gen2 was read from `msdocs:hyperv-generation` instead (omitting the firmware-security row, out of scope here).
- The architecture page's diagram (an image) was not viewed; its alt text only names the hypervisor, root partition, child
  partitions, VMBus, VSPs and VSCs.
- `docs/hurd-plan.md` does not exist yet, so it was not read; `docs/control-plane-design.md`, `docs/windows-guest-plan.md`,
  `docs/windows-vmbus-needs.md`, `docs/vmbus-storage-plan.md`, `docs/organization-review.md` were read (the last for finding 2 and 4 only).
- The `hvworker-netvsc` crate is in the working tree as an uncommitted rename out of `hvworker-vm`; the map above describes it as
  that, not as committed.
