# Crate layout

A Cargo workspace. The root `Cargo.toml` holds shared package metadata and the lint table; each
member lives in `crates/<name>/` and inherits both with `workspace = true`. Add a crate by adding a
directory under `crates/`.

- Library code lives under `src/`; keep `lib.rs` to module declarations and re-exports.
- Integration tests live in `tests/` and use only the public API. Unit tests sit beside the code in
  `#[cfg(test)]` modules.
- Lints are configured in the manifest (`[lints]`), not with `#![...]` attributes scattered in files.

## Crate map (2026-12-19)

Dependencies point downwards. Test counts are from `cargo test --workspace` on 2026-12-19 at 09:00 (ignored tests excluded), run into a
scratch target directory on a working tree that held uncommitted changes in several crates and the untracked `hardening.rs` test files; the
workspace compiled and every counted test passed. `unsafe` is
allowed only in `hvworker-sys` (`PLAN.md` D2); every other crate inherits the workspace `forbid`.

| Crate | What it is | Depends on (in this workspace) | Tests (2026-12-19) |
|---|---|---|---|
| `hvworker` | The command-line program: `info`, `help`, `run` (argument parsing in `cli`, pure) | `-vm`, `-sys` | 12 unit, 1 in `tests/smoke.rs` |
| `hvworker-hv` | Documented Hyper-V constants (CPUID, MSRs, SynIC pages, hypercall codes) and the integration-component packet codec (`ic`, with KVP and shutdown codecs and a `KvpStore`) and the topology CPUID overrides | none | 46 unit, 17 in `tests/hardening.rs` |
| `hvworker-vmbus` | VMBus channel messages, SynIC `HV_MESSAGE` wrapper, ring buffers over page memory, host-side negotiation state machine | none | 27 unit, 13 in `tests/hardening.rs` |
| `hvworker-boot` | bzImage setup header, ACPI tables (RSDP, XSDT, FADT, MADT, DSDT with `Device(VMBS)`, optional PCI host bridge and MCFG), `plan` and `plan_with_pci` for the 64-bit boot layout | none | 28 |
| `hvworker-pci` | Pure PCI function-bus model: configuration mechanism 1, ECAM, type 0 headers, BAR sizing and decoding, capabilities, MSI-X | none | 6 unit, 14 in `tests/enumerate.rs`, 10 in `tests/hardening.rs` |
| `hvworker-virtio` | virtio-mmio v2 window, split virtqueues over a `GuestMemory` trait, entropy, console, balloon, net, block and vsock devices, virtio-pci modern transport | `hvworker-pci` | 38 unit; driver tests: 16 `pci_driver`, 13 `rng_driver`, 10 `balloon_driver`, 15 `net_driver`, 16 `blk_driver`, 25 `vsock_driver` |
| `hvworker-sys` | WHP bindings (the only `unsafe`): partition, VPs, run loop and exits, SynIC calls, `WHvRequestInterrupt`, MMIO `mov` decoder, topology CPUID properties (`set_cpuid_results2`, `cpuid_output`) | none (dev-dependencies on `hvworker-boot`, `-hv`, `-vmbus` for the ignored tests) | 26 unit, 1 in `tests/capability.rs`; 12 ignored partition tests |
| `hvworker-vm` | The monitor: port-I/O device models, hypercall decoder, IC channels, clock, initramfs builders, PCI host (`PciHost`: console, net, balloon), `VmConfig` and the event-driven `Vm` runner on 1 to 8 vCPUs | `-sys`, `-boot`, `-hv`, `-vmbus`, `-pci`, `-virtio` | 71 unit; 7 ignored boot tests |

Status of what each crate has shown a real guest, and what it has not, is in `ROADMAP.md`; this table says only what exists. Docs that
are not ours to edit from here: `docs/smp-plan.md`, `docs/virtio-transport-plan.md` and `docs/vmbus-observed.md` (written and kept by
the agents that did that research).
