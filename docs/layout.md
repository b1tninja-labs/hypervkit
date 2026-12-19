# Crate layout

A Cargo workspace. The root `Cargo.toml` holds shared package metadata and the lint table; each
member lives in `crates/<name>/` and inherits both with `workspace = true`. Add a crate by adding a
directory under `crates/`.

- Library code lives under `src/`; keep `lib.rs` to module declarations and re-exports.
- Integration tests live in `tests/` and use only the public API. Unit tests sit beside the code in
  `#[cfg(test)]` modules.
- Lints are configured in the manifest (`[lints]`), not with `#![...]` attributes scattered in files.

## Crate map (2026-12-19)

Dependencies point downwards. Test counts are from `cargo test --workspace` on 2026-12-19 (ignored tests excluded). `unsafe` is
allowed only in `hvworker-sys` (`PLAN.md` D2); every other crate inherits the workspace `forbid`.

| Crate | What it is | Depends on (in this workspace) | Tests (2026-12-19) |
|---|---|---|---|
| `hvworker` | Placeholder: `name()` only | none | 2 |
| `hvworker-hv` | Documented Hyper-V constants (CPUID, MSRs, SynIC pages, hypercall codes) and the integration-component packet codec (`ic`) | none | 34 |
| `hvworker-vmbus` | VMBus channel messages, SynIC `HV_MESSAGE` wrapper, ring buffers over page memory, host-side negotiation state machine | none | 27 |
| `hvworker-boot` | bzImage setup header, ACPI tables (RSDP, XSDT, FADT, MADT, DSDT with `Device(VMBS)`, optional PCI host bridge and MCFG), `plan` and `plan_with_pci` for the 64-bit boot layout | none | 28 |
| `hvworker-pci` | Pure PCI function-bus model: configuration mechanism 1, ECAM, type 0 headers, BAR sizing and decoding, capabilities, MSI-X | none | 6 unit, 14 in `tests/enumerate.rs` |
| `hvworker-virtio` | virtio-mmio v2 window, split virtqueues over a `GuestMemory` trait, entropy and console devices, virtio-pci modern transport | `hvworker-pci` | 34 unit, 16 in `tests/pci_driver.rs`, 13 in `tests/rng_driver.rs` |
| `hvworker-sys` | WHP bindings (the only `unsafe`): partition, VPs, run loop and exits, SynIC calls, `WHvRequestInterrupt`, MMIO `mov` decoder | none (dev-dependencies on `hvworker-boot`, `-hv`, `-vmbus` for the ignored tests) | 24 unit; ignored partition tests |
| `hvworker-vm` | The monitor: port-I/O device models, hypercall decoder, IC channels, clock, initramfs builders, PCI host (`PciHost`) and the `Vm` runner on 1 to 8 vCPUs | `-sys`, `-boot`, `-hv`, `-vmbus`, `-pci`, `-virtio` | 58 unit; 3 ignored boot tests |

Status of what each crate has shown a real guest, and what it has not, is in `ROADMAP.md`; this table says only what exists. Docs that
are not ours to edit from here: `docs/smp-plan.md`, `docs/virtio-transport-plan.md` and `docs/vmbus-observed.md` (written and kept by
the agents that did that research).
