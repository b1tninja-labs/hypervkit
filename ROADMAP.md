# hvworker roadmap

Rows are `Status | Obligation | Anchor | Test`. An `[ok]` row names a test that exists and passed; `[open]` has none yet. Written
2026-12-17; nothing is built. Owner decisions are in `PLAN.md`.

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [open] | `src.tlfs` Read the Hypervisor Top Level Functional Specification (v6.0b PDF linked from the Learn landing page) and record the synthetic CPUID leaves, MSRs, SynIC, hypercall ABI and timers a guest expects | docs/sources.md S4 | none: a reading, recorded in docs/sources.md |
| [open] | `src.hvif` Read "Requirements for Implementing the Microsoft Hypervisor Interface" and record the minimal interface a third-party monitor must provide | docs/sources.md S4 | none: a reading |
| [open] | `src.whp` Read the WHP function and structure pages (partition, processor, memory, exits, partition properties, SynIC, notification ports) and record which synthetic features a partition may enable | docs/sources.md S3 | none: a reading |
| [open] | `src.vmbus-linux` Read the Linux kernel's `drivers/hv` guest VMBus code (channel offers, GPADL, rings, messages) as the open description of the protocol; record the licence terms and do not copy code | docs/sources.md S5 | none: a reading |
| [ok] | `src.virtio` Read the virtio specification parts for block, console and vsock through `primarysource`. Recorded 2026-12-17 (spec 1.4): the only mandatory device feature is VIRTIO_F_VERSION_1 (`virtio:virtio-1.4§6.2`); MMIO transport §4.2 (no discovery, one interrupt line) and PCI §4.1; blk §5.2, console §5.3 (EMERG_WRITE without queues), vsock §5.10 (host CID 2); init sequence §3.1.1. Open: how an x86 guest finds MMIO devices, which block features the Linux driver needs, MSI-X | primarysource `virtio_*` (refs above); notes in the shared notes folder `hvworker-src-vmbus-virtio.md` | none: a reading |
| [open] | `feas.synic` Decide from the sources whether a WHP partition can show a guest the Hyper-V interface (CPUID leaves, SynIC, hypercalls, synthetic timers) | PLAN.md, central unknown | none: a recorded verdict, owner reviews |
| [open] | `feas.coexist` Record whether and how WHP runs beside Hyper-V's own VMs on one host | PLAN.md D3 | none: a recorded verdict |
| [part] | `sys.bindings` `hvworker-sys`: bindings to `WinHvPlatform.dll` with the `unsafe` confined to that crate. Done: `WHvGetCapability` for `HypervisorPresent` only (no partition). Open: everything else | PLAN.md D2; docs/sources.md S9 | `crates/hvworker-sys/tests/capability.rs::the_capability_query_returns_an_answer_and_creates_nothing` (passed 2026-12-17; the host answered `Ok(true)`) |
| [open] | `spike.partition` Create, set up and delete a partition and a virtual processor without running a guest | docs/sources.md S3 | (to be written; needs D3 before it runs) |
| [open] | `spike.run` Run a trivial guest to a halt and decode every exit | docs/sources.md S3 | (to be written; needs D3) |
| [open] | `dev.memory` Guest memory map and the memory-access exit path | docs/sources.md S3 | (to be written) |
| [open] | `dev.virtio` virtio-mmio or virtio-pci transport with a console device | docs/sources.md S2 | (to be written) |
| [open] | `dev.block` virtio block over a file | docs/sources.md S2 | (to be written) |
| [open] | `dev.vsock` virtio vsock, for a guest agent | docs/sources.md S2 | (to be written) |
| [open] | `boot.linux` Boot a Linux kernel and initramfs to a shell on the console | PLAN.md P2 | (to be written; needs D3, D4) |
| [open] | `hv.interface` The Hyper-V synthetic interface, if `feas.synic` says it is possible | PLAN.md P3 | (to be written) |
| [open] | `vmbus.host` A host-side VMBus: channel offers, GPADLs, rings, messages | PLAN.md P4 | (to be written) |
| [open] | `ic.services` The integration services over that VMBus, with the framing recorded in `hyperward/docs/guest-service-re.md` (observed in Microsoft's host binaries, unverified against a guest) | hyperward `src/HyperWard.Guest/Ic` | (to be written) |
| [open] | `ic.guestcheck` Check the recorded framing against a real guest's behaviour, since it was observed on the host side only | hyperward docs/guest-service-re.md | (to be written) |
