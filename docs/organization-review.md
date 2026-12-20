# Organization review (read-only audit)

Measured 2026-12-19 at HEAD 164926c. Nothing was moved or edited; this file is the only write.

## How this was measured

- Line counts, file lists and the `pub` heuristic come from a `git archive HEAD` copy (164926c) in a scratch directory, so
  they describe the commit and not the working tree. The working tree had 27 changed paths from other agents (for example
  `hvworker-netpeer/src/lib.rs`, `hvworker-netport/src/lib.rs`, `hvworker-virtio/src/gpu.rs`, `.../tests/gpu_driver.rs`, the
  three new `tests/gaps.rs`); a few greps (dependency lists, names of helpers) ran on the working tree and are marked as such.
- The task text says 14 crates; `ls crates` shows **13** (`crates/hvworker*`, 13 directories, `Cargo.toml:3` is `crates/*`).
- Totals: 134 `.rs` files, 71 984 lines; `src/` 49 388, `tests/` 22 596; 1164 `#[test]` attributes (`grep -rc`; the
  1109 passed + 36 ignored in `docs/layout.md:11` was counted by `cargo test -- --list` at 66a3610, a different method).
- "Inline test lines" below = lines from the first `#[cfg(test)]` of a `src` file to its end (plus `tests.rs` and
  `monitor_tests.rs` files). It is a count of text, not of tests.
- Not measured: compile times, incremental rebuild cost per crate, `cargo tree` feature unification, the real number of
  callers of each `pub` item (only a name heuristic, finding 9), anything about `#[ignore]` tests (not run).

## Ranked findings

Ranked by (benefit of fixing) / (risk and effort). "Effort" is one agent, one sitting, with `cargo test` between steps.

| # | Finding | Evidence | Fix | Effort |
|---|---|---|---|---|
| 1 | One virtio-pci test "driver" (`World`, `Handler`, `Caps`, `put_desc`, `kick`, `setup_queue`) is copied into 6 test files in `hvworker-virtio` and once more into `hvworker-netport`; about 3 000 lines, roughly 2 600 of them redundant | `hvworker-virtio/tests/{net,blk,balloon,vsock,gpu,pci}_driver.rs` lines 1-450 differ from `net_driver.rs` by 6 to 32 diff lines; `hvworker-netport/tests/common/driver.rs:1` says "Copied from"; 92 diff lines | `tests/common/virtio_driver.rs` inside virtio first, then a `hvworker-testkit` dev crate | S: 0.5 day, then M: 1 day |
| 2 | `hvworker-netport` (and through it the "pure" `hvworker-netpeer`) depends on the whole monitor crate `hvworker-vm`, hence on `hvworker-sys` (WHP, the only `unsafe`), for four netvsc types | `hvworker-netport/Cargo.toml:13`; `src/lib.rs:31` imports only `FrameSink, InjectRefused, MAX_INJECT_QUEUE, NetvscLink`; `hvworker-netpeer/Cargo.toml:11` | Move `netvsc.rs` into its own crate; netport depends on that | M: 1 day |
| 3 | `netvsc.rs` is 3 594 lines: 1 543 production plus 2 051 of tests, one `impl NetvscResponder` of about 770 lines; seven responsibilities in one file | `hvworker-vm/src/netvsc.rs:114-1543` (consts, `rndis`, `nvsp`, stats, link, sinks, responder), tests from `:1544` | `netvsc/` directory by responsibility (target below) | M: 1 day |
| 4 | `hvworker-vm` is 35 % of all `src` (17 179 of 49 388 lines) and mixes the monitor, three device-model families, two VMBus probe responders, initramfs builders, a framebuffer writer, the report formatter and an MSR table | `hvworker-vm/src/lib.rs:12-28` lists 17 modules; line counts in section 1.3 | Extract `netvsc` (finding 2); leave the rest; split `vm.rs` internally (finding 5); do not split further yet | covered by 2 and 5 |
| 5 | `vm.rs` is 2 668 lines: errors, `RunReport` (34 public fields), controls, a 1 090-line `impl Monitor`, `VmConfig`, three factory newtypes, `Vm`, tests | `hvworker-vm/src/vm.rs:135-340` (types), `:886-1976` (`impl Monitor`), `:2035-2121` (factories), `:2490` tests, `:2668` `mod monitor_tests;` (1 821 more lines) | `vm/` module directory: `config.rs`, `error.rs`, `report_types.rs`, `monitor.rs`, `handle.rs`, `tests/` | M: 1 day |
| 6 | Most files over 1 500 lines are over because of inline tests: of the 8 such files 6 are test files or have a test tail above 40 % of the file. Moving the tail to a sibling file cuts `cli.rs` 2 028 to 997, `pci_host.rs` 1 852 to 874, `ic.rs` 1 652 to 1 138, `acpi.rs` 1 572 to 315 | per-file `#[cfg(test)]` line in section 1.2 | `#[cfg(test)] mod tests;` plus `tests.rs`; pure renames | S per file, 0.5 day for all |
| 7 | `hvworker-hv::ic` holds five protocols as inline `pub mod` blocks in one 1 652-line file (`kvp` alone is 511 lines) | `hvworker-hv/src/ic.rs:259` negotiate, `:329` heartbeat, `:366` kvp, `:877` shutdown, `:1019` guest_service | `ic/` directory, one file per inline module; paths unchanged | S: 0.5 day |
| 8 | Constants with several homes: the guest address map (MMIO bases, MSI address, window sizes) is written out separately in the monitor, tests and chipset; frame limits exist three times with two different values | `hvworker-vm/src/vm.rs:111` `LOWEST_CHIPSET_MMIO = 0xFEC0_0000` vs `hvworker-chipset/src/ioapic.rs:21` `MMIO_BASE = 0xFEC0_0000`; `BAR_BASE = 0x1_8000_0000` in 7 files; `0xFEE0_0000` in 19 places; `MAX_FRAME` at `hvworker-netswitch/src/lib.rs:18` (9014), `hvworker-vm/src/netvsc.rs:163` (9014), `hvworker-virtio/src/net.rs:48` (65 589) | Derive, do not copy: `LOWEST_CHIPSET_MMIO = ioapic::MMIO_BASE`; one `memmap` module for the PCI windows and the MSI address; document why virtio differs | S: 0.5 day |
| 9 | Public surface wider than needed (heuristic): of 1 637 `pub` item names, 905 appear in no other crate and 519 appear in no other crate nor in the crate's own `tests/` | section 1.6 | Make `pub(crate)` module by module; only after the splits | L: 2 days, low value now |
| 10 | Error and counter conventions differ: 13 of 25 error types have no `Display` or `Error` impl; two different `PciError`; two different `PumpReport`; counter suffix/prefix order differs (`outbox_dropped` vs `dropped_length`) | section 1.7 | Write a convention (below), apply to new code; rename only with a compatibility alias | M: 1 day, optional |
| 11 | `docs/layout.md` is accurate in substance but one table row is 3 523 characters; the `hvworker` row lists 2 dependencies, `Cargo.toml` has 4; `linux-guest-plan.md` is not indexed there | `docs/layout.md:31`, `crates/hvworker/Cargo.toml:15-18`, `docs/layout.md` (no mention of `linux-guest-plan.md`) | Split the table into a short table plus per-crate notes; index docs by kind | S: 0.5 day |
| 12 | Test file names that say a round, not a subject: `hardening.rs` x7, `hardening2.rs` x3, and three untracked `gaps.rs` | section 1.8 | Rename by subject when next touched | S, but conflicts: do last |

## 1. Measurements

### 1.1 Crate graph

Normal dependencies from the `Cargo.toml` of each crate (working tree; all 13 manifests):

```
hvworker (bin+lib) -> sys, vm, netport, netpeer           hvworker/Cargo.toml:15-18
hvworker-vm        -> sys, boot, hv, vmbus, pci, chipset, virtio
hvworker-netpeer   -> netport                              (dev: netswitch, pci, virtio)
hvworker-netport   -> netswitch, virtio, vm                (dev: pci, sys)   hvworker-netport/Cargo.toml:11-17
hvworker-guestlink -> virtio
hvworker-virtio    -> pci
hvworker-sys       -> (none)                               (dev: boot, hv, vmbus)
hv, vmbus, boot, pci, chipset, netswitch -> (none)
```

Layers, bottom to top: `{hv, vmbus, boot, pci, chipset, netswitch}` and `sys` (no workspace deps), then `virtio`,
then `vm`, then `netport` and `guestlink`, then `netpeer`, then `hvworker`.

Violations of "Dependencies point downwards" (`docs/layout.md:9`) and of the purity claims:

1. `netport -> vm` (`hvworker-netport/Cargo.toml:13`). The only reason is four netvsc items, plus the doc links at
   `hvworker-netport/src/lib.rs:7,14`. `netvsc.rs` itself needs nothing of the monitor except
   `ProbeResponderFactory` and `ProbeSpec` (`hvworker-vm/src/netvsc.rs:111`, used at `:825-864` in four constructor
   helpers). Those two types are plain data over `hvworker_vmbus::probe::ProbeResponder`
   (`hvworker-vm/src/vm.rs:2092-2139`); they belong in `hvworker-vmbus::probe`. `hvworker-vm/src/storvsc.rs` has the same single
   import (`use crate::vm::{ProbeResponderFactory, ProbeSpec}`).
2. Consequence: `hvworker-netpeer` is described as "pure" (`docs/layout.md:25`: no socket, thread, clock) but its normal
   dependency chain is `netpeer -> netport -> vm -> sys`. Anyone linking the peer links the WHP bindings. The net crates
   "need" `hvworker-vm` only because netvsc lives in it (answer to the question asked).
3. `hvworker-vm/src/initrd.rs` reaches into the PCI host for a constant (`crate::pci_host::NET_MAC`, `initrd.rs`
   `NET_PROBE_SRC`), tying a test-guest builder to a device model.
4. No cycles. `hvworker-sys` is the only crate where `unsafe` is allowed (`docs/layout.md:11`); nothing found contradicts it.
5. Netvsc is the right crate boundary candidate: a netvsc crate would depend only on `hvworker-vmbus` after the move
   in 1.

### 1.2 Files over about 1 500 lines (and near it), `git ls-files | xargs wc -l` equivalent at 164926c

Files at or over 1 000 lines are 20. Those at or over 1 500 are 8. "Test tail" is the line of the first `#[cfg(test)]`.

| Lines | File | Test tail from | Production lines |
|---|---|---|---|
| 3 594 | `hvworker-vm/src/netvsc.rs` | 1 544 | 1 543 |
| 2 668 | `hvworker-vm/src/vm.rs` | 2 490 | 2 489 (+1 821 in `vm/monitor_tests.rs`) |
| 2 028 | `hvworker/src/cli.rs` | 997 | 996 |
| 1 879 | `hvworker-virtio/tests/gpu_driver.rs` | tests/ | n/a |
| 1 852 | `hvworker-vm/src/pci_host.rs` | 874 | 873 |
| 1 821 | `hvworker-vm/src/vm/monitor_tests.rs` | file is tests | n/a |
| 1 652 | `hvworker-hv/src/ic.rs` | 1 138 | 1 137 |
| 1 572 | `hvworker-boot/src/acpi.rs` | 315 | 314 (so 1 258 lines of tests) |
| 1 457 | `hvworker-virtio/src/gpu.rs` | 1 208 | 1 207 |
| 1 397 | `hvworker-virtio/tests/vsock_driver.rs` | tests/ | n/a |
| 1 335 | `hvworker-boot/tests/hardening2.rs` | tests/ | n/a |
| 1 331 | `hvworker-virtio/src/vsock.rs` | 1 171 | 1 170 |
| 1 295 | `hvworker-hv/tests/hardening2.rs` | tests/ | n/a |
| 1 210 | `hvworker-vmbus/src/probe.rs` | none | 1 210 |
| 1 176 | `hvworker-virtio/tests/net_driver.rs` | tests/ | n/a |
| 1 165 | `hvworker-chipset/src/hpet.rs` | 537 | 536 |
| 1 160 | `hvworker-virtio/src/queue.rs` | 255 | 254 |
| 1 143 | `hvworker-pci/tests/hardening2.rs` | tests/ | n/a |
| 1 134 | `hvworker-vm/src/storvsc.rs` | 512 | 511 |
| 1 056 | `hvworker-netpeer/src/tests.rs` | file is tests | n/a |

Reading: only `vm.rs` (2 489) and `cli.rs` (996, a parser) and `probe.rs` (1 210, no inline tests) carry real production
size; `netvsc.rs` is 1 543. Most of the headline sizes are tests (finding 6). The per-crate split (`src` lines / `tests/`
lines / inline-test lines): vm 17 179 / 1 080 / 8 198; virtio 8 042 / 8 194 / 2 129; chipset 3 522 / 370 / 1 617; vmbus
3 268 / 2 100 / 623; sys 3 035 / 2 014 / 708; boot 2 647 / 1 623 / 1 683; hv 2 611 / 1 899 / 807; hvworker 2 573 / 6 /
1 147; netpeer 2 000 / 215 / 1 058; pci 1 375 / 2 184 / 77; netswitch 1 333 / 159 / 686; guestlink 1 165 / 1 202 / 0;
netport 638 / 1 550 / 110.

### 1.3 Crates that are too big or mixed

`hvworker-vm` (`hvworker-vm/src/lib.rs:12-28`, 17 modules):

| Module | Lines | What it holds | Name says it? |
|---|---|---|---|
| `netvsc.rs` | 3 594 | netvsc/NVSP/RNDIS probe responder, link, sinks, stats | yes, but it is a protocol stack, not a module |
| `vm.rs` | 2 668 | `Vm`, `Monitor`, `VmConfig`, `RunReport`, `VmError`, `Ending`, factories, input/balloon/shutdown controls | no: it is "monitor and config" |
| `pci_host.rs` | 1 852 | `PciHost`, device selection (`PciDevices`, `PciExtras`, `GpuConfig`), BAR handling for virtio devices, MSI queue, report | partly: also `VirtioMem` adapter at `:182` |
| `storvsc.rs` | 1 134 | storvsc probe responder | yes |
| `services.rs` | 967 | integration-component channel driver (`IcChannel`, `ic_request`, `pipe_packet`) | no: "services" is "IC channels" |
| `initrd.rs` | 905 | six cpio builders for test guests | yes (but a test-guest builder inside the monitor) |
| `chipset_host.rs` | 765 | glue from `hvworker-chipset` models to the port bus | yes |
| `devices.rs` | 609 | legacy port-I/O devices: `CmosStub`, `Pit`, `Pm1a`, `SleepRegs`, `Uart16550` | no: "devices" says nothing; `legacy_io.rs` would |
| `report.rs` | 562 | text rendering of `RunReport` and `run_sliced`; the report type itself lives in `vm.rs:258` | no: formatting only |
| `fb.rs` | 439 | framebuffer frame and PPM writer; no workspace import (`use std::fmt; use std::path`) | yes; could be anywhere |
| `msr.rs` | 400 | the monitor's MSR table | name collides with `hvworker-hv::msr` and `hvworker-sys::msr` |
| `follow.rs`, `hypercall.rs`, `bus.rs`, `empty_pci.rs`, `clock.rs` | 389, 383, 368, 194, 87 | as named | `hypercall` collides with `hvworker-hv::hypercall` |

Mixed concerns in other crates: `hvworker-hv` is "documented constants" and "IC codec with KVP store" in one crate
(`hvworker-hv/src/lib.rs:17-21`: `cpuid`, `hypercall`, `ic`, `msr`, `synic`); `ic.rs` is 63 % of it. Not worth a split (finding "Not worth
moving", below). `hvworker-virtio` is 13 modules, 8 042 lines, one concept (virtio devices); fine.
`hvworker-boot` is two concepts (bzImage plan; ACPI), 2 647 lines; fine.

Duplicate module names across crates (not errors, but unclear in docs and imports): `synic` (`hvworker-hv/src/lib.rs:21`,
`hvworker-vmbus/src/lib.rs:16`), `msr` (hv `:20`, sys, vm `lib.rs:22`), `cpuid` (hv `:17`, sys), `hypercall` (hv `:18`, vm
`lib.rs:20`), `mmio` (`hvworker-sys/src/lib.rs:259`, `hvworker-virtio/src/lib.rs:18`).

### 1.4 Duplicated helpers

Counts are `grep` over all `.rs` files in the working tree; "definitions" means a local `fn` of that purpose.

- **Virtio PCI test driver**: 7 copies. `hvworker-virtio/tests/{net,blk,balloon,vsock,gpu,pci}_driver.rs` each define
  `SLOT`, `BAR_BASE`, `QSIZE`, `MSI_ADDR` (`net_driver.rs:16-19`), `q_desc/q_avail/q_used` (21 definitions in all), `Handler`,
  `Caps`, `World`, with `setup_queue`, `put_desc`, `kick` at the same line numbers in blk, balloon, net, vsock and pci
  (`:338`, `:392`, `:416`); `hvworker-netport/tests/common/driver.rs:1` admits the copy. Diff of the first 450 lines against
  `net_driver.rs`: blk 12, balloon 12, vsock 6, pci 6, gpu 32, netport 92 changed lines. `rng_driver.rs:54-93` has a
  smaller separate variant.
- **Little-endian readers/writers**: 25 local definitions in 12 files in 6 crates: boot (`acpi.rs:791,795`, `setup.rs:41,45,49`,
  `tests/hardening2.rs:121-127`), hv (`ic.rs:1289`), sys (`capabilities.rs:53`), virtio (`gpu.rs:389,395`, `queue.rs:294`,
  `tests/gpu_driver.rs:469,472`), vm (`netvsc.rs:735,1079,1879`, `pci_host.rs:1423`, `storvsc.rs:137-145`), vmbus
  (`message.rs:73-81`). Return types differ (`Option<u32>` in vmbus/storvsc/netvsc, bare `u32` elsewhere), so this is
  "similar", not copy-paste. Underlying calls: `from_le_bytes` 188 times in 8 crates, `to_le_bytes` at least 635 times (the
  grep listed four crates).
- **Internet checksum**: one production definition, `hvworker-netpeer/src/lib.rs:388` (`pub fn checksum`) plus its UDP form
  `:392`; the other "checksum" functions are the ACPI 8-bit one (`hvworker-boot/src/acpi.rs:176`) and its test verifier
  (`hvworker-boot/tests/hardening.rs:50`). Not duplicated; the expectation in the task did not hold.
- **Hex dump**: one (`hvworker-vmbus/src/probe.rs:1110`). Not duplicated.
- **Ethernet frame builders in tests**: `hvworker-netport/tests/common/mod.rs:13` (`eth`), `driver.rs:462` (`frame`),
  `tests/review_fixes.rs:19`, `hvworker-netpeer/tests/peer_virtio.rs:32`, `hvworker-netpeer/src/tests.rs:116-152`,
  `hvworker-netswitch/src/tests.rs:13`, `hvworker-virtio/tests/net_driver.rs:457`, `hvworker/src/netsim.rs:177`: 8 variants.
- **Guest-memory adapters**: `Mem<'a>(&mut GuestMemory)` in `hvworker-sys/tests/linux.rs:559` and `hvworker-vm/src/vm.rs:522`
  (both `impl PageMemory`); `VirtioMem` at `hvworker-vm/src/pci_host.rs:182`; test-only `GuestMemory` impls `Spy` in
  `virtio/src/memory.rs:96` and `queue.rs:1042`, `Holey`/`LateHole` in `gpu.rs:1352,1416`.
- **Test "Guest" fixture structs** named `Guest` in three `tests/common` modules (vmbus `common/mod.rs:16`, guestlink `:50`,
  netport `common/mod.rs:25`): same name, different content; confusing but not duplicated code.

### 1.5 Duplicated constants

| Constant | Where | Note |
|---|---|---|
| I/O APIC page `0xFEC0_0000` | `hvworker-chipset/src/ioapic.rs:21` and `hvworker-vm/src/vm.rs:111` (13 occurrences of the literal) | `LOWEST_CHIPSET_MMIO` can be defined as `ioapic::MMIO_BASE` |
| local APIC / MSI address `0xFEE0_0000` | 19 occurrences: `hvworker-sys/src/interrupt.rs` x3, `hvworker-pci/tests/enumerate.rs` x4, all 6 virtio drivers, `hvworker-netport/tests/common/driver.rs:24`, `vm.rs`, `pci_host.rs`, `chipset_host.rs`, `monitor_tests.rs` | no named constant in any production crate |
| virtio BAR base `0x1_8000_0000` | `BAR_BASE` in 7 test files (`net_driver.rs:17`, `driver.rs:22`, ...), 9 literals | goes with finding 1 |
| PCI windows `MEM32_BASE 0xC000_0000`, `MEM64_BASE 0x40_0000_0000` | `hvworker-vm/src/pci_host.rs:41-47`; `0xC000_0000` 18 times | the boot crate also describes windows (`hvworker_boot::acpi::PciWindows`), so the window values have two owners in principle |
| Ethernet limits | `MIN_FRAME` 14 in netswitch `:16`, netvsc `:161`, virtio-net `:45`; `MAX_FRAME` 9014 in netswitch `:18` and netvsc `:163`, 65 589 in virtio-net `:48` | `docs/layout.md:23` marks 65 589 as an owner decision; the two 9014 values are meant to agree and nothing asserts it |
| NIC MAC | `netvsc.rs:144` (`02:48:57:..`), `virtio/tests/net_driver.rs:453`, `driver.rs:458` | test values, harmless |
| Caps | 160 `const [A-Z_]*(FRAME|PORTS|QUEUE|CAP|MAX)...` in `src/` | the cap list is spread over `AGENTS.md`, `docs/layout.md` and code; no single table in code |

### 1.6 Public API surface (heuristic)

Method: a Python scan of `git ls-files 'crates/*.rs'` at 164926c. For every `pub fn/struct/enum/const/trait/type/static`
name defined in a crate's `src/`, test whether the identifier (whole word) appears anywhere in another crate's files, and
if not, whether it appears in the crate's own `tests/`. **This is a heuristic**: it counts doc comments, ignores re-export
paths, and common method names (`new`, `len`) occur everywhere, so it understates the unused set; items reachable only
through a `pub` module are counted as public.

| Crate | `pub` names | Not named in any other crate | ...and not in own `tests/` |
|---|---|---|---|
| hvworker-virtio | 381 | 209 | 84 |
| hvworker-vm | 334 | 205 | 179 |
| hvworker-hv | 192 | 137 | 56 |
| hvworker-sys | 157 | 77 | 41 |
| hvworker-vmbus | 134 | 62 | 34 |
| hvworker-pci | 122 | 59 | 30 |
| hvworker-chipset | 81 | 39 | 21 |
| hvworker-boot | 51 | 22 | 5 |
| hvworker | 51 | 43 | 43 |
| hvworker-netswitch | 45 | 11 | 6 |
| hvworker-netport | 36 | 8 | 2 |
| hvworker-guestlink | 29 | 21 | 6 |
| hvworker-netpeer | 24 | 12 | 12 |
| total | 1 637 | 905 | 519 |

Reading: `hvworker-vm` is the outlier (179 of 334 names are used nowhere outside its own `src/`); `hvworker`'s 43 are
binary-internal (`cli`, `main`), so `pub` there is cosmetic. `hvworker-vm` items that other crates do use are few:
`netvsc::*` and `pci_host::{FIRST_DEVICE_SLOT, MEM64_BASE, PciExtras, PciHost}` (`hvworker-netport/tests/pci_switch.rs:8-10`).

### 1.7 Error types and counter naming

Error types (25 `pub enum/struct *Error` found by grep): 12 with `Display` and `Error` impls, 13 without any
(`hvworker-boot/src/acpi.rs:132` `ChipsetError`, `:322` `PciError`, `:703` `BuildError`; `hvworker-boot/src/boot.rs:45`
`BootError`; `hvworker-boot/src/setup.rs` `SetupError`; `hvworker-hv/src/synic.rs` `DeliverError`;
`hvworker-netpeer/src/lib.rs` `ConfigError`; `hvworker-netswitch/src/lib.rs` `PinError`, `SwitchError`, `SendError`;
`hvworker-sys/src/mmio.rs` `DecodeError`; `hvworker-virtio/src/blk.rs` `BlkError`; `hvworker-vm/src/netvsc.rs`
`DataError`). Two crates define a `PciError` (`hvworker-boot/src/acpi.rs:322`, `hvworker-pci/src/function.rs:185`); the
first is a table-builder error, the second a function-model error. No `thiserror`/`anyhow` anywhere (no dependency
outside the workspace), so each impl is hand written. Consequence: `BootError` and `VmError` chains cannot print their
sources through `?` into `Box<dyn Error>`.

Counters: types are named `Stats` (`NetvscStats` `netvsc.rs:243`, `StorvscStats` `storvsc.rs:273`, `GpuStats`, `PortStats`,
`ProbeStats` `probe.rs:667`, `RelayStats`), `Counters` (`PeerCounters`, `Counters` `netswitch/lib.rs:115`,
`SwitchCounters` `:187`), and `Report` (`RunReport` `vm.rs:258`, `MsrReport`, `ChipsetReport`, `PciDeviceReport`,
`PumpReport` twice: `hvworker-guestlink/src/relay.rs:76`, `hvworker-netport/src/lib.rs:66`, with different fields). Field
suffix vs prefix: `outbox_dropped`, `vmbus_log_dropped`, `serial_dropped`, `storm_dropped`, `post_refusals` (suffix, `vm.rs:285-287`) against
`dropped_length`, `dropped_kind`, `dropped_runt`, `dropped_oversize` (prefix, netswitch/netpeer); `refused`, `refusals`,
`*_refused`; `errors`, `*_errors`, `*_failures`. `AGENTS.md` requires "a new cap gets a `RunReport` counter", so the
naming is load-bearing for review, and it has no written rule.

### 1.8 Test layout

- 57 `src` files have inline `#[cfg(test)]`; 3 use a sibling file (`hvworker-netpeer/src/tests.rs`,
  `hvworker-netswitch/src/tests.rs`, `hvworker-vm/src/vm/monitor_tests.rs`); 52 files in `crates/*/tests/`.
- `docs/layout.md:6-7` says unit tests are beside the code and integration tests in `tests/`: true; the third pattern
  (`tests.rs` sibling) is not mentioned.
- Names by round: `hardening.rs` x7 (boot, chipset, hv, pci, sys, virtio, vmbus), `hardening2.rs` x3 (boot, hv, pci;
  1 335, 1 295, 1 143 lines), and, in the working tree only, untracked `gaps.rs` in boot, chipset and hv. These say when a
  file was written, not what it covers. Content of `hvworker-boot/tests/hardening2.rs:1-5` is "power-management, chipset
  and PCI window builders with random parameters": that is a subject (`acpi_builders_random.rs`).
- Ignored tests: 53 `#[ignore]` attributes (grep) across `hvworker-sys/tests` and 5 files in `hvworker-vm/tests`;
  `scripts/run-guest-tests.ps1` scans only two of those locations (stated in `AGENTS.md`, not re-measured here).
- `tests/common/mod.rs` exists in three crates (vmbus, guestlink, netport) with unrelated content.

### 1.9 Docs layout

- `docs/` has 22 markdown files (6 507 lines with `PLAN.md`, `ROADMAP.md`, `README.md`) and an ignored `docs/demo/`
  (`.gitignore`, boot logs). Kinds, from the file names and first lines:
  plans (7): `ethernet-nic-plan`, `graphics-plan`, `linux-guest-plan`, `smp-plan`, `virtio-transport-plan`,
  `vmbus-storage-plan`, `windows-guest-plan`; design (2): `control-plane-design`, `vsock-hyperward`; research notes (3):
  `apic-id-notes`, `irq-clash-notes`, `boot-log-notes`; measurements and investigations (2): `vmbus-observed`,
  `kvp-investigation`; derived wire layouts (3): `netvsc-from-kernel-image`, `storvsc-from-kernel-image`,
  `windows-vmbus-needs`; project meta (5): `layout`, `plan`, `msrv`, `sources`, `quickstart`.
- They are one flat directory; the separation exists only in file-name suffixes. Plans carry their built-status inside the
  plan (for example `ethernet-nic-plan.md` sections 10 to 13 are results), so a plan is also a log.
- Index accuracy (`docs/layout.md`): 21 of 22 files are referenced from `layout.md`, `README.md`, `ROADMAP.md` or
  `AGENTS.md` (script check at 164926c); `linux-guest-plan.md` appears only in `ROADMAP.md`. `layout.md` is 17 957 characters
  on 37 lines, 7 lines over 1 000 characters, longest 3 523 (`docs/layout.md:31`, the `hvworker-vm` row); it is a changelog
  inside table cells. Stale: the `hvworker` row lists `-vm`, `-sys` while `crates/hvworker/Cargo.toml:15-18` has also
  `hvworker-netport` and `hvworker-netpeer`; the test totals are stated for 66a3610, not HEAD.
- Rules in `docs/layout.md:4-9` vs reality: "keep `lib.rs` to module declarations and re-exports" holds (`hvworker-vm/src/lib.rs`
  is 42 lines of `pub mod`/`pub use`); "lints in the manifest" holds except `hvworker-vm/src/lib.rs:10-11` (`#![allow]`).

### 1.10 Scripts layout

`scripts/` has 7 files (841 lines): `gate.ps1`, `run-guest-tests.ps1`, `demo-boot.ps1`, `view-snapshot.ps1`, `ppm2png.py` with
`test_ppm2png.py`, and `README.md` (83 lines, accurate for the first four as far as read). The Python pair is a tool and its
test living in the PowerShell directory, with no gate that runs `test_ppm2png.py` (`scripts/gate.ps1` runs the four cargo
gates only). Not measured: whether `gate.ps1` is run in any CI (no CI files in the tree).

## 2. Target structure (proposal, nothing moved)

### 2.1 Files to split

`hvworker-vm/src/netvsc.rs` becomes `netvsc/` (or, after step 6, the `hvworker-netvsc` crate `src/`):

```
netvsc/mod.rs        docs, `NETWORK_CLASS`, constants, re-exports          now :1-181
netvsc/nvsp.rs       `nvsp` constants + NVSP packet builders              now :214-243, parts of :967-1128
netvsc/rndis.rs      `rndis` constants, request read, query answers       now :182-213, :1131-1250
netvsc/stats.rs      NetvscStats, FrameSummary                            now :243-421
netvsc/link.rs       FrameSink, CountingSink, SharedSink, InjectRefused, NetvscLink   now :423-618
netvsc/data.rs       DataError, parse_rndis_data, data path (:1372-1485)  now :620-710
netvsc/responder.rs  NetvscResponder, ProbeResponder impl                 now :711-1543 (still ~800 lines)
netvsc/tests/*.rs    one file per area of the 57 tests                    now :1544-3594
```

`responder.rs` keeps the one `impl`; a further split of `handle_other` (`:967`, 160 lines) is a later, behavioral step.

`hvworker-vm/src/vm.rs` becomes `vm/`: `config.rs` (`VmConfig`, `ProbeSpec`, three factories, `ram_limit`, now `:100-135`,
`:1976-2155`), `error.rs` (`VmError`, `Ending`, `:135-216`), `report_types.rs` (`RunReport`, `WakeCounts`,
`ChannelSummary`, `probe_report_text`, `:217-520`; `report.rs` keeps formatting), `monitor.rs` (`Monitor`, 1 090-line impl,
`:679-1976`; split exits from housekeeping if wanted: `handle_exit` `:1264`, `service` `:1101`), `handle.rs` (`Vm`, controls,
`:828-884`, `:2156-2489`), `tests.rs`, `monitor_tests.rs` (exists).

`hvworker-hv/src/ic.rs` becomes `ic/mod.rs` (header, version, `IcError`, `write_packet`, `parse_packet`; now `:1-258`),
`ic/negotiate.rs`, `heartbeat.rs`, `kvp.rs`, `shutdown.rs`, `guest_service.rs`, `ic/tests.rs`.

Test extraction only (`#[cfg(test)] mod tests;`): `hvworker/src/cli.rs` (tail `:997`), `hvworker-vm/src/pci_host.rs` (`:874`),
`hvworker-boot/src/acpi.rs` (`:315`), `hvworker-virtio/src/{gpu,vsock}.rs`, `hvworker-chipset/src/hpet.rs`,
`hvworker-vm/src/storvsc.rs`, `hvworker-hv/src/ic.rs`.

`hvworker-vm/src/pci_host.rs` later: `pci_host/{mod,devices,extras,report}.rs`; `devices.rs` renamed `legacy_io.rs`
(with a `pub use` alias for one release); `services.rs` renamed `ic_channels.rs`. Renames of public modules are API
changes for `hvworker` and `hvworker-netport` (grep before).

### 2.2 Crate boundaries

Change:

1. Move `ProbeResponderFactory` and `ProbeSpec` (`vm.rs:2092-2139`) to `hvworker-vmbus::probe`; `hvworker_vm::vm` re-exports them.
   They are plain data over `ProbeResponder`; `vm.rs` is the only thing in `vm` that touches them besides netvsc and storvsc.
2. New crate `hvworker-netvsc` (deps: `hvworker-vmbus` only), holding the netvsc module. `hvworker-vm` depends on it and
   `pub use hvworker_netvsc as netvsc;` in `lib.rs` keeps every `hvworker_vm::netvsc::...` path working.
   `hvworker-netport` then depends on `hvworker-netvsc` instead of `hvworker-vm`; `hvworker-vm` stays a dev-dependency of
   netport for `tests/pci_switch.rs` (no cycle: `vm` does not depend on `netport`). Result: `netpeer -> netport -> {netswitch,
   virtio, netvsc -> vmbus}`; no WHP in the net stack. Justification: finding 2, measurable by `cargo tree -p hvworker-netpeer`.
3. Optionally the same for `storvsc.rs` (1 134 lines) as `hvworker-storvsc`; **not recommended now**: nothing outside the
   monitor needs it, and the extraction would only reduce `hvworker-vm`.

Would not be worth moving:

- `hvworker-hv` into two crates (constants vs IC codec): same dependents (`vm`, `sys` dev), no layering gain, would break the
  `docs/sources.md` structure.
- `pci_host.rs`, `chipset_host.rs`, `devices.rs` out of `hvworker-vm`: they use the monitor's `IoAccess`/`PortBus`
  (`pci_host.rs:48` imports `crate::bus`), and the devices have one consumer.
- `fb.rs`, `msr.rs`, `follow.rs`, `empty_pci.rs` as crates: 87 to 439 lines each; a crate costs a manifest, a lint table and
  documentation entries.
- `hvworker-guestlink`, `hvworker-boot`, `hvworker-chipset`, `hvworker-pci`: boundaries match their content.
- Unifying little-endian readers into a crate: 25 definitions, but 3 to 5 lines each with differing signatures; a shared
  crate adds an edge to 6 crates for a gain smaller than the churn.
- A common error type via `thiserror`: needs a new dependency (`AGENTS.md`: justify each); hand-written impls are fine.
- Re-homing ignored `#[ignore]` guest tests: owner-gated, and the runner's file list is already documented.

### 2.3 Naming conventions to adopt (written once in `docs/layout.md`)

- Test files in `tests/` are named for their subject (`acpi_builders.rs`, `vmbus_negotiation.rs`), not a round
  (`hardening2`, `gaps`); a file with more than about 600 lines is split by subject.
- Counter structs: `...Stats` for per-component counters, `...Report` for a value returned by one run; fields are
  `<what>_<outcome>` with outcome in {`dropped`, `refused`, `failed`, `deferred`} (suffix, as the monitor already does).
- Every `pub` error type implements `Display` and `std::error::Error`.
- One name, one meaning across crates: no second `PciError`, no second `PumpReport`; module names that repeat an existing
  crate's module (`msr`, `synic`) get a qualifier (`monitor_msr` or a re-export alias) when next touched.
- Constants that describe the guest address map or a limit that two crates must agree on have one definition and others
  derive from it (`pub const X: u64 = other::X`), with a test asserting equality where derivation is not possible.

### 2.4 Sharing: `hvworker-testkit`

A `publish = false` dev crate at `crates/hvworker-testkit` with, in order of benefit: the virtio-pci driver `World`
(from `hvworker-virtio/tests/net_driver.rs:16-450`, parameterised by the device), Ethernet frame builders
(8 variants in 1.4), little-endian test readers (`le16/le32/le64`, 6 copies in tests), and a PCI constants module
(`SLOT`, `BAR_BASE`, `MSI_ADDR`, `QSIZE`). Dependencies: `hvworker-pci`, `hvworker-virtio`.
Caveats to settle first (not measured here): `hvworker-virtio` would dev-depend on a crate that depends on it. Cargo allows
that for integration tests in `tests/` (they link the same library), but unit tests inside `src/` would see two copies of the
crate and their types would not match; the drivers are all in `tests/`, so it works, but nothing from `src` unit tests
may use the testkit. If that is unwelcome, a two-stage plan: first `tests/common/virtio_driver.rs` shared by `#[path]`
inside `hvworker-virtio` (removes 6 copies), and leave `hvworker-netport`'s copy until the testkit exists.

## 3. Ordered migration plan

Every step: `git status` clean and no other agent holds the files named; run `cargo fmt --check`, `cargo clippy --all-targets
-- -D warnings`, `cargo test` (the number of passed tests must be unchanged from the previous step; record it before step 1),
`cargo doc --no-deps`; then `git diff --stat -M` should show the files as renames/moves plus small edits (a step that shows
a content-only diff is not mechanical). No partition tests run (`AGENTS.md`). One commit per step, no formatter outside
this directory.

| # | Step | Verify | Effort | Risk |
|---|---|---|---|---|
| 0 | Record baseline: `cargo test` pass count, `cargo tree -p hvworker-netpeer`, `git diff --stat -M` empty | numbers saved outside the repo | 0.1 day | none |
| 1 | Extract inline tests into sibling files in the files of finding 6 (`#[cfg(test)] mod tests;` + `tests.rs`), one file per commit: `acpi.rs`, `cli.rs`, `pci_host.rs`, `ic.rs`, `gpu.rs`, `vsock.rs`, `hpet.rs`, `storvsc.rs`, `netvsc.rs`, `vm.rs` | test count unchanged; diff shows the tail as a new file with `-M` (similarity below 100 % since the `use super::*;` header is added) | 0.5 day for 10 files | low; conflicts with anyone editing the test tails |
| 2 | `hvworker-hv/src/ic.rs` to `ic/`: one file per inline `pub mod` plus `mod.rs` and `tests.rs` | same; public paths `hvworker_hv::ic::kvp::...` unchanged | 0.5 day | low |
| 3 | Dedupe virtio test driver inside `hvworker-virtio`: create `tests/common/mod.rs` with `World`/`Handler`/`Caps`, make the 6 files `mod common;` (cargo treats `tests/common/mod.rs` as not a test) | test count unchanged; `git diff --stat` shows about 2 000 lines deleted and about 450 added | 0.5 day | medium: five files differ by up to 32 lines; keep per-device constants local |
| 4 | `netvsc.rs` to `netvsc/` by responsibility (2.1), tests in `netvsc/tests/` | test count unchanged; `git diff --stat -M` shows renames | 1 day | medium: one `impl NetvscResponder` of 800 lines must stay in one file; other agents editing `netvsc.rs` conflict |
| 5 | Move `ProbeResponderFactory` and `ProbeSpec` to `hvworker-vmbus::probe`; re-export from `hvworker_vm::vm` | all tests unchanged; no downstream `use` edited | 0.25 day | low |
| 6 | New crate `hvworker-netvsc` from `netvsc/`; `hvworker-vm` re-exports `netvsc`; `hvworker-netport` switches to it (`vm` becomes a dev-dep) | tests unchanged; `cargo tree -p hvworker-netpeer` no longer lists `hvworker-sys`; `git diff --stat -M` shows moves | 1 day | medium: manifest, lint table, `docs/layout.md` crate row, the `unsafe` claim in `docs/layout.md:11` stays true |
| 7 | `vm.rs` to `vm/` (config, error, report types, monitor, handle) | tests unchanged; `pub use` list in `lib.rs:30-34` unchanged | 1 day | high of the code steps: largest private surface (`Monitor` fields); do after 6 so that nobody edits a moving netvsc |
| 8 | Constants: `LOWEST_CHIPSET_MMIO = ioapic::MMIO_BASE`; named MSI address and BAR base in one module; test asserting the two 9014 values agree | tests + 1 new test | 0.5 day | low |
| 9 | `hvworker-testkit` crate (2.4); replace the 7 driver copies and frame builders | tests unchanged | 1 day | medium (dev-dependency cycle) |
| 10 | Rename test files by subject (`hardening2`, `gaps`) and legacy modules (`devices`, `services`) with aliases | tests unchanged (names of test binaries change) | 0.5 day | medium: scripts and docs cite test file names (`scripts/`, `AGENTS.md` cites `tests/linux.rs`, `kvp_linux.rs`, ...): grep first |
| 11 | `docs/layout.md`: split the row table, correct the `hvworker` deps, index `linux-guest-plan.md`, add the conventions of 2.3; optionally group `docs/` into `plans/`, `notes/`, `measured/` (breaks every cross-link: only with a link checker) | `cargo doc` is unaffected; grep for old paths | 0.5 day | low; docs the owner says are not ours to edit (`smp-plan`, `virtio-transport-plan`, `vmbus-observed`) must not be moved from here |
| 12 | `pub` to `pub(crate)` sweep, crate by crate, starting with `hvworker-vm` | build fails where wrong; tests unchanged | 2 days | low-value, high-churn; optional |

Estimated total for steps 1 to 11: about 7.5 days of one agent. The first three steps are the cheapest and independent of
each other.

### Risks

- **Parallel agents**: every code step touches files other agents edit (at the time of audit 7 tracked files were modified
  and 3 `gaps.rs` files untracked in the tree). Steps 1, 4, 6, 7, 9 and 10 move or rename files; run them only when no
  agent holds the affected files (`vm.rs`, `netvsc.rs`, `pci_host.rs`, the virtio tests, `hvworker-netport`), preferably
  in a worktree of its own, one step per merge, with others rebasing afterwards. Moves must be commits of their own,
  with no content changes, so `git log --follow` and `git diff -M` stay useful.
- **Test visibility**: moving a test tail to `tests.rs` as a child module keeps access to private items; moving tests to
  `tests/` would not. Use child modules.
- **Doc links**: intra-doc links such as `[`hvworker_vm::netvsc::NetvscLink::inject_frame`]`
  (`hvworker-netport/src/lib.rs:7`) must still resolve after step 6; `cargo doc --no-deps` with `-D warnings` catches it.
- **Re-exports hide breakage**: `pub use hvworker_netvsc as netvsc;` keeps old paths, so a green build says nothing about
  downstream use of removed paths; steps that rename public modules (10) need a grep over all 13 crates.
- **Counts quoted in docs** (`docs/layout.md` tables, `AGENTS.md`) go stale with every step; update them in step 11 only,
  with the date and commit.
- **Not measured**: build-time benefit of the crate split, whether any external tool reads the file paths named in
  `scripts/`, and what the other agents' uncommitted edits change in the figures above.

## Status 2026-12-19

Measured on 2026-12-19 from a `git archive` copy of HEAD 1687349 in a scratch directory with its own target directory (the working
tree held other agents' uncommitted edits and was not measured). The audit above is left as written; this section says what moved
since 164926c and what did not. Nothing in the audit's figures was edited.

### Totals now

- 13 crates (`ls crates | wc -l`), 155 `.rs` files and 74 395 lines under `crates/` (`find crates -name '*.rs' | xargs wc -l`), of
  them 50 690 under `src/` and 23 705 under `tests/` (the audit measured 134 files, 71 984, 49 388 and 22 596 at 164926c).
- 1234 `#[test]` attributes (`grep -rn '#\[test\]' crates --include=*.rs | wc -l`), the same number as `cargo test --workspace
  -- --list` lists (1234), of which 37 are ignored (`-- --list --ignored`) and 1197 passed in `cargo test --workspace
  --no-fail-fast` with 0 failed. At 164926c the audit counted 1164 attributes.
- `hvworker-vm/src` is 18 139 of the 50 690 `src` lines (35.8 %; finding 4 measured 17 179 of 49 388).

### Findings, one by one

| # | State at 1687349 | Evidence |
|---|---|---|
| 1 | **Done in `hvworker-virtio` only.** 287d584 moved the shared driver into `tests/common/mod.rs` (462 lines); `balloon_driver.rs`, `blk_driver.rs`, `gpu_driver.rs`, `net_driver.rs`, `pci_driver.rs` and `vsock_driver.rs` include it with `#[path = "common/mod.rs"]` (not `mod common;` as step 3 planned: a module named `common` collides with `hvworker_virtio::pci::common`). `rng_driver.rs` (343 lines) was not changed. `hvworker-netport/tests/common/driver.rs` (485 lines) is still a copy ("Copied from `hvworker-virtio/tests/net_driver.rs`"), and there is no `hvworker-testkit` crate | `grep -ln 'common/mod.rs' crates/hvworker-virtio/tests/*.rs`; `head crates/hvworker-netport/tests/common/driver.rs`; `ls crates` |
| 2 | Not done: `hvworker-netport/Cargo.toml` still depends on `hvworker-vm` | `crates/hvworker-netport/Cargo.toml` |
| 3 | Not done: `hvworker-vm/src/netvsc.rs` is still one file, 3 594 lines, tests from `:1544`; there is no `netvsc/` directory | `wc -l`, `grep -n '#\[cfg(test)\]'` |
| 4 | Not done beyond what 2 and 5 cover | see 2, 5 |
| 5 | Not done: `vm.rs` is 2 672 lines (2 668 in the audit) with `vm/monitor_tests.rs` 1 821 lines; no `vm/` split | `wc -l` |
| 6 | **Done for three of the ten files, and `netpeer`/`netswitch` already had `src/tests.rs`.** `cli.rs` 1 012 lines with `cli/tests.rs` 1 017 (23cf669; the audit predicted 997), `pci_host.rs` 875 with `pci_host/tests.rs` 976 (1687349; predicted 874), `acpi.rs` 802 with `acpi/tests.rs` 785 (9b61e88). The audit's prediction for `acpi.rs` (315) was wrong: its first `#[cfg(test)]` at `:315` was on a test-only helper function (`vmbus_aml`), and the test module began at `:781` of the 1 572-line file; the measured `acpi.rs` is 802, not 315. **Not done:** `gpu.rs` (1 527 lines, tests from `:1208`), `vsock.rs` (1 331, `:1171`), `hpet.rs` (1 165, `:537`), `storvsc.rs` (1 134, `:512`), `netvsc.rs` (3 594, `:1544`) and `vm.rs` (2 672, tests at `:860` and `:1793`) | `wc -l`, `grep -n '#\[cfg(test)\]'`, `git show 164926c:crates/hvworker-boot/src/acpi.rs` |
| 7 | **Done** (2148df1): `hvworker-hv/src/ic.rs` is gone; `ic/mod.rs` 278 lines, `negotiate.rs` 66, `heartbeat.rs` 33, `kvp.rs` 495, `shutdown.rs` 137, `guest_service.rs` 116 and `tests.rs` 511 (1 636 lines in all against 1 652). The `pub mod` names are the same (`hvworker_hv::ic::kvp` and the others); `hvworker-hv` still lists 46 unit tests | `wc -l crates/hvworker-hv/src/ic/*.rs`; `grep -n 'mod ' crates/hvworker-hv/src/ic/mod.rs` |
| 8 | Not done: `LOWEST_CHIPSET_MMIO` is still the literal `0xFEC0_0000` at `hvworker-vm/src/vm.rs:111` beside `ioapic::MMIO_BASE` at `hvworker-chipset/src/ioapic.rs:21`. The rest of the finding (BAR base, MSI address, the three frame limits) was not re-measured | `grep -n` |
| 9 | Not re-measured | none |

### Steps of the migration plan

Done: step 2 (`ic/`, 2148df1), step 3 for `hvworker-virtio` (287d584), and the first step for `acpi.rs`, `cli.rs`, `pci_host.rs` and `ic.rs`
(9b61e88, 23cf669, 1687349 and as part of 2148df1). Not done: step 1 for `gpu.rs`, `vsock.rs`, `hpet.rs`, `storvsc.rs`, `netvsc.rs` and `vm.rs`, and
steps 4 to 10 and 12 (no `netvsc/`, no `hvworker-netvsc` or `hvworker-testkit` crate, `ProbeSpec` and `ProbeResponderFactory` still in
`hvworker-vm/src/vm.rs`, test files still named `hardening2` and `gaps`). Step 11 is partly done: `docs/layout.md` now lists the
dependencies of `hvworker` (`-vm`, `-sys`, `-netport`, `-netpeer`) and the test-file moves; its row table was not split. Step 0's baseline was
not recorded by the commits above as far as this file can tell (not verified).

### What else changed that the audit's figures did not know about

- f76a9bf wired `--gpu`, `--net-switch`, `--net-peer` and `--net-dhcp` into `VmConfig`, the monitor and the program, adding
  `crates/hvworker/src/netsim.rs` (270 lines); 48c7c0e added `crates/hvworker-vm/src/initrd_net.rs` (956 lines),
  `crates/hvworker/tests/device_combinations.rs` (924 lines) and `crates/hvworker/tests/real_net_probe.rs` (69 lines, ignored). The
  `hvworker` crate now depends on `hvworker-netport` and `hvworker-netpeer`, which the audit's table of dependencies did not have.
- MSRV 1.85 was made true by 48c7c0e (`docs/quickstart.md`, "Build configuration"); `cargo +1.85 check --workspace --all-targets`
  finished on the 1687349 copy on 2026-12-19. That is a type-check, not a test run on 1.85.

Status 2026-12-19 (finding 1, step 9): the `hvworker-testkit` crate now exists in the working tree on top of 3a80540, not yet committed when
this line was written. It holds the shared virtio-pci driver (`crates/hvworker-testkit/src/lib.rs`, 520 lines with doc comments) and is a
`[dev-dependencies]` path dependency of `hvworker-virtio`, `hvworker-netport` and `hvworker-netpeer`; `crates/hvworker-virtio/tests/common/mod.rs`
(462 lines) and the copied part of `crates/hvworker-netport/tests/common/driver.rs` (485 lines, now 39 with only the virtio-net helpers) are gone,
and the six `*_driver.rs` files and `fuzz_all.rs` say `use hvworker_testkit::...` in place of the `#[path]` include. The risk row of step 9 (a
dev-dependency cycle, `hvworker-testkit` on `hvworker-virtio` and back) did not bite: cargo built one copy of `hvworker-virtio` for every
`tests/*.rs` binary and no type mismatch arose; the unit tests inside `hvworker-virtio/src` do not use the testkit, which is the only place the
two copies would show. The sorted `cargo test --workspace -- --list` output is byte-identical before and after (1491 lines), `cargo test
--workspace` gave 1279 passed, 0 failed, 37 ignored on a `git archive` copy plus these files, and breaking `put_desc` in the testkit made the
driver tests of `hvworker-virtio` and `hvworker-netport` (and `hvworker-netpeer`'s `peer_virtio`) fail. The crate count is 14.

## Status 2026-12-19 (step 6: the hvworker-netvsc crate)

Finding 2 (`netport -> vm -> sys`) is fixed. Measured on a `git archive` copy of 45b61ee with the files below overlaid, into a scratch target
directory outside the repository; nothing was committed or pushed and no partition was started.

**What netvsc needed from `hvworker-vm`.** Only two items, both outside the old `netvsc/` directory: `ProbeResponderFactory` and `ProbeSpec`
(`crates/hvworker-vm/src/vm/config.rs`), used by `NetvscResponder::factory`, `factory_with_shared_stats` and `probe_spec` (`responder.rs`) and by
one unit test. Every other import was `hvworker_vmbus` (`ProbeResponder`, `Packet`, `Reply`, `ProbeMemory`, `PageMemory`, `SparseMemory`, `Host`,
`message`), and `std`. Both types depend only on `hvworker_vmbus::probe::ProbeResponder`, so the layering needed no redesign: they moved down to
`hvworker-vmbus`, the crate that owns the trait they wrap.

**What moved, with no behaviour change.**

- `crates/hvworker-vmbus/src/probe_spec.rs` (new): `ProbeResponderFactory` and `ProbeSpec`, text unchanged except that the factory's tuple field,
  which the monitor read as `(factory.0)()`, is private behind a new `ProbeResponderFactory::make(&self)`; the monitor calls `factory.make()`.
  Re-exported at the `hvworker-vmbus` crate root, and from `hvworker-vm/src/vm/config.rs` by `pub use`, so `hvworker_vm::{ProbeSpec,
  ProbeResponderFactory}` and `hvworker_vm::vm::...` are the same paths as before.
- `crates/hvworker-vm/src/netvsc/` became the crate `crates/hvworker-netvsc` (`git mv`: `mod.rs` is `lib.rs`; the other nine files keep their
  names): `data`, `link`, `messages`, `nvsp`, `responder`, `rndis`, `sink`, `stats`, `tests`. Its only dependency is `hvworker-vmbus`; the two
  `use crate::vm::...` lines now read `use hvworker_vmbus::probe_spec::...`. The two crate attributes that `hvworker-vm` carried
  (`clippy::doc_markdown` allowed, `assert_is_empty` allowed under `cfg(test)`) were copied to its `lib.rs`.
- `hvworker-vm` depends on `hvworker-netvsc` and has `pub use hvworker_netvsc as netvsc;`, so `hvworker_vm::netvsc::...` compiles everywhere it did,
  including `crates/hvworker-vm/tests/netvsc_linux.rs` and the netport tests, which were not touched. `hvworker-netport` depends on `hvworker-netvsc`
  instead of `hvworker-vm` (`src/lib.rs` and its doc links say `hvworker_netvsc`); `hvworker-vm` stays as a dev-dependency of `hvworker-netport`
  for `tests/pci_switch.rs`, which uses `PciHost`.

**`cargo tree -p hvworker-netpeer -e normal`** (`mig6-tree-before.txt` and `mig6-tree-after.txt` in the session scratchpad):

    before: netpeer -> netport -> { netswitch, virtio -> pci, vm -> { boot, chipset, hv, pci, sys, virtio, vmbus } }
    after:  netpeer -> netport -> { netswitch, netvsc -> vmbus, virtio -> pci }

`hvworker-vm` and `hvworker-sys` are no longer in the tree of the protocol peer; `hvworker-netpeer` and `hvworker-netport` link no WHP binding.

**The test list is unchanged.** `cargo test --workspace -- --list` on the 45b61ee copy and again after the move: 1321 tests each; keyed by binary,
the multiset of names is equal once the `netvsc::` module prefix that the moved unit tests lose is stripped, and the only per-binary count that
moved is `hvworker_vm` unit 322 to 265 and `hvworker_netvsc` unit 0 to 57. `cargo test --workspace -- --ignored --list`: 42 tests before and after,
names and per-binary counts identical (the 21 of `hvworker-vm` are all in `tests/`, none moved). `cargo test --workspace`: 1279 passed, 0 failed,
42 ignored; no ignored test was run.

**Gates** (the same copy): `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `RUSTDOCFLAGS='-D warnings' cargo doc
--no-deps --workspace` and `cargo +1.85 check --workspace --all-targets` all exit 0; `Cargo.lock` gained the `hvworker-netvsc` package and
its two dependents' edges (9 lines).

**The moved tests can fail.** In a scratch copy of the two crates the version range check of `INIT` in `responder.rs` was replaced by `true`;
`cargo test -p hvworker-netvsc` then failed `tests::init_whose_range_excludes_6_1_is_refused_with_status_0` (56 passed, 1 failed).

**Steps of the plan.** Step 4 (the `netvsc/` directory) was done by 7ff9191 and step 7 (`vm.rs` to `vm/`) by 45b61ee. Step 5 is done here with
one deviation: the two types are in a new module `hvworker_vmbus::probe_spec` (re-exported at the crate root) instead of `probe.rs`, which is
already large; the re-exports keep every old path. Step 6 is done here (`hvworker-vm` is a dev-dependency of `hvworker-netport`, as the plan
said). Not touched here: step 8 (constants), step 10 (test file names) and step 12, and the owner decision on `MAX_FRAME`; step 1 for `gpu.rs`,
`vsock.rs` and `hpet.rs` was not re-checked (`hpet/tests.rs` exists now). The crate count is 15 (`docs/layout.md`, re-measured the same day).
