# hvmkit plan

Written 2026-12-17. `hvmkit` is a working name (owner decision D1). A Rust project that hosts a virtual machine from
its own process on Windows, so that the host side of a VM (the role `vmwp.exe` plays for a Hyper-V VM) is ours for the VMs
we create. `ROADMAP.md` holds the rows, `docs/sources.md` the sources and what was read how, `docs/plan.md` the
position in the portfolio.

## Why it exists

`hyperward` (the Hyper-V control library) found, by reading Microsoft's host binaries, that each integration service
(heartbeat, data exchange, shutdown, time sync, VSS, guest service interface) is a host-side device class inside the VM's
worker process, and that the worker offers each channel to the guest. A program outside that worker has nothing to attach
to (`hyperward/docs/guest-service-re.md`). The owner's decision of 2026-12-17: if the only way in is our own worker, build
one. This project is that.

## What it is not

- Not a way into VMs that Hyper-V already runs. Those stay under Microsoft's worker; `hyperward` manages them.
- Not a replacement for Hyper-V's management stack, and not a hypervisor. It would sit on the Windows Hypervisor
  Platform (WHP), Microsoft's user-mode API for third-party monitors.
- Nothing runs a partition until the owner says so (D3). Research and codecs come first.

## The central unknown

Whether a WHP partition can present what a Windows or Linux guest needs to use VMBus and the integration services:
Hyper-V-compatible CPUID leaves, the synthetic interrupt controller, hypercalls and synthetic timers. Microsoft's
Learn pages for WHP list the synthetic-feature partition properties and a SynIC function group but **say nothing** about
the guest seeing the Hyper-V interface or about VMBus (docs/sources.md, S3 and S4). The Hypervisor Top Level Functional
Specification and a document on "requirements for implementing the Microsoft Hypervisor Interface" are published as PDFs,
which this project has not yet read. Until those are read, the plan is conditional.

A cheaper floor exists and is the default fallback: a guest that uses **virtio** devices needs no VMBus at all. The
virtio specification is in the `primarysource` catalogue. A Linux guest can run that way; a Windows guest needs virtio
drivers. Integration-service-like functions (heartbeat, key-value exchange, file copy) would then be our own guest agent
over a virtio-vsock-style channel, not Microsoft's protocol.

## Phases

| Phase | What | Gate |
|---|---|---|
| P0 | Sources and feasibility: read the TLFS PDFs, the Hypervisor Interface requirements document, the Linux kernel's open VMBus guest code; record what WHP can expose. Documents only. | Rows `src.*` and `feas.*` `[ok]` |
| P1 | Spike: create a WHP partition and run a trivial real-mode or long-mode program to a halt, with a software-only device model. | Owner says a partition may run on the dev host (D3) |
| P2 | Boot a Linux guest on virtio (block, console, vsock). | P1 |
| P3 | If P0 says it is possible: the Hyper-V synthetic interface (CPUID leaves, MSRs, SynIC, hypercalls, synthetic timers). | P0 verdict |
| P4 | A host-side VMBus (offers, GPADLs, ring buffers) and the integration services, using the framing recorded in `hyperward` (`src/HyperWard.Guest/Ic`), ported. | P3 |
| P5 | Windows guests, synthetic storage, network, video. | Out of scope until P4 works |

## Language and unsafe code

Rust. The workspace lint table forbids `unsafe`; WHP is a C API and needs it. Proposed (D2): one small crate,
`hvmkit-sys`, may allow `unsafe`, holds only the raw bindings and thin safe wrappers, and is covered by tests and a
review row; every other crate keeps the `forbid`.

## Owner decisions

| Id | Question | Default taken |
|---|---|---|
| D1 | Name (`hvmkit`, `vmmkit`, `whpkit`, other) | `hvmkit`, working name; free on crates.io and PyPI 2026-12-17. **Superseded 2026-12-22 by D9 below: the base name is `hypervkit`.** |
| D2 | May a bindings crate allow `unsafe` | Yes, one crate only |
| D3 | May a WHP partition run on the development host, and under what rules (it shares the host with other people's Hyper-V VMs) | No partition runs |
| D4 | First guest target (Linux on virtio, or Windows) | Linux on virtio |
| D5 | Relation to `hyperward` (separate project that `hyperward` may drive, or folded in) | Separate project, no dependency either way |
| D6 | Whether a virtio-only floor (no VMBus, no Microsoft integration services) is acceptable | Yes, as the fallback |
| D7 | Whether a GitHub repository and board entries are created | No repository, no issues, no `projecthub sync`. **Still the state today;** D9 plans a private repository at its step S11, which is the owner's to create and push |
| D8 | Where the machine profile lives and how it is consumed (six sub-decisions) | **Owner-decided 2026-12-22 ("accept all six defaults"):** a new zero-dependency crate `hypervkit-machine` at layer L3; the profile split from the later L0 traits crate (two low crates); the profile steps P1 to P4 (retype in place, extract with a re-export shim, move the bounded JSON reader out of `hvmkit-proto`, write the text form) done before M2 and M3 and without waiting for the D4 cost measurement; hypervkit takes a vendored copy pinned to an hvworker commit, tested against P4's golden corpus (**superseded by D9 below: one repository, so no vendored copy**); text form version 1, which the owner still wants to see before it is stable. Recorded as D11 of `docs/architecture-layering-2026-12-20.md`. **Not started.** |
| D9 | Repository, naming and layout of the whole VM stack (seven sub-decisions) | **Owner-decided 2026-12-22 ("accept hypervkit and the six defaults", after the owner said they no longer like the `hvm` prefix),** from the layout plan at `D:\temp\claude\s\783438191693\scratchpad\repo-layout-plan.md`: (1) the single base name for the whole VM stack is **`hypervkit`**: the repository, and crates `hypervkit-<role>` (this **supersedes the earlier `hvmkit` choice of D1**, so `hvmkit-machine` of D8 is `hypervkit-machine`); (2) **one repository, not two** (reverses the earlier separate-`hypervkit`-repository choice and the deferral of K1); (3) `hyperhurd` is retired as a source (its docs fold into the repository as the `multiboot-pc` profile docs; any bundle is generated from tagged releases, never an edited copy), and the owner's publish-order rule reads "kits before `hypervkit` is pushed"; (4) the bounded JSON reader stays in-tree for now (`jsoncore` later, when published); (5) `hyperward-rs` is frozen and the C# `hyperward` stays as it is; (6) no kit domain monorepos for now; (7) a Windows CI runner is added with the first push. Steps S0 to S11 and the name table are in D12 of `docs/architecture-layering-2026-12-20.md`. **Nothing is renamed, created or pushed yet.** |
