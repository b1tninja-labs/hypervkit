# Crate layout

A Cargo workspace. The root `Cargo.toml` holds shared package metadata and the lint table; each
member lives in `crates/<name>/` and inherits both with `workspace = true`. Add a crate by adding a
directory under `crates/`.

- Library code lives under `src/`; keep `lib.rs` to module declarations and re-exports.
- Integration tests live in `tests/` and use only the public API. Unit tests sit beside the code in
  `#[cfg(test)]` modules.
- Lints are configured in the manifest (`[lints]`), not with `#![...]` attributes scattered in files.

## Crate map (2026-12-19)

Dependencies point downwards. Test counts are from `cargo test --workspace --no-fail-fast` (ignored tests excluded) on 2026-12-19 at HEAD 78db969, run into a
scratch target directory. The workspace builds (at d75a47d it did not: `crates/hvworker/src/main.rs` lacked the `Ending::GuestPoweredOff` arm that ced62f6 added, `error[E0004]`, fixed in 4282bf0). No test failed. `unsafe` is allowed only in `hvworker-sys` (`PLAN.md` D2); every other crate inherits the workspace `forbid`.

| Crate | What it is | Depends on (in this workspace) | Tests (2026-12-19) |
|---|---|---|---|
| `hvworker` | The command-line program: `info`, `help`, `run` (argument parsing in `cli`, pure; device, shutdown, KVP and `--console-of-record hvc0` flags, e3f4ed6) | `-vm`, `-sys` | 19 unit, 1 in `tests/smoke.rs` |
| `hvworker-hv` | Documented Hyper-V constants (CPUID, MSRs, SynIC pages, hypercall codes) and the integration-component packet codec (`ic`, with KVP and shutdown codecs and a `KvpStore`) and the topology CPUID overrides (every field saturates at its width, 13114bc) | none | 46 unit, 17 in `tests/hardening.rs`, 23 in `tests/hardening2.rs` |
| `hvworker-vmbus` | VMBus channel messages, SynIC `HV_MESSAGE` wrapper, ring buffers over page memory, host-side negotiation state machine, and the probe channel for an arbitrary device class (`probe`, 8daa2d8: records guest packets, decodes only the common descriptor; not attached to the `Vm`) | none | 27 unit, 13 in `tests/hardening.rs`, 12 in `tests/probe.rs`, 5 in `tests/probe_hardening.rs` (caps: 256 GPADLs, 256 open channels) |
| `hvworker-boot` | bzImage setup header, ACPI tables (RSDP, XSDT, FADT, MADT, DSDT with `Device(VMBS)`, optional PCI host bridge and MCFG), `plan` and `plan_with_pci` for the 64-bit boot layout; `acpi::build_with_pm` (hardware-reduced sleep control register and `\_S5_`, 6a8628a) | none | 36 unit, 6 in `tests/hardening.rs` |
| `hvworker-pci` | Pure PCI function-bus model: configuration mechanism 1, ECAM, type 0 headers, BAR sizing and decoding, capabilities, MSI-X | none | 6 unit, 14 in `tests/enumerate.rs`, 10 in `tests/hardening.rs` |
| `hvworker-virtio` | virtio-mmio v2 window, split virtqueues over a `GuestMemory` trait, entropy, console, balloon, net, block and vsock devices, virtio-pci modern transport | `hvworker-pci` | 57 unit; 9 in `tests/hardening.rs`; driver tests: 16 `pci_driver`, 13 `rng_driver`, 10 `balloon_driver`, 15 `net_driver`, 16 `blk_driver`, 25 `vsock_driver`. Caps: console transmit 1 MiB, block request 128 MiB, 4096 pending vsock control packets (8258770); queue layouts that wrap the address space are refused at enable time |
| `hvworker-chipset` | Pure models of an I/O APIC, an HPET, an MC146818 RTC with CMOS RAM and a dual 8259 PIC, with `Clock` and `TimeSource` traits; the I/O APIC, HPET and RTC are attached to the `Vm` as an opt-in by 224f6e0 (the HPET is undiscoverable: no ACPI table), the PIC is not; register facts unconfirmed except three ACPI facts (f7477df) | none | 97 unit, 8 in `tests/hardening.rs` |
| `hvworker-guestlink` | A bounded loopback relay between virtio-vsock connections (a `VsockBackend`) and local TCP clients: `Relay::pump`, `LinkHandle`, `GuestChannel`; connect timeout, local idle deadline and slot-leak fixes (8258770); no access control on the loopback port (52e3e27) | `-virtio` | 20 in `tests/relay.rs`, 9 in `tests/slots.rs` |
| `hvworker-sys` | WHP bindings (the only `unsafe`): partition, VPs, run loop and exits, SynIC calls, `WHvRequestInterrupt`, MMIO `mov` decoder, topology CPUID properties (`set_cpuid_results2`, `cpuid_output`), `WHvTranslateGva`, XSAVE state, dirty-page tracking and capability queries (d75a47d; XSAVE buffers 64-byte aligned and SDK line citations corrected, 78db969; the ignored tests for those have not been run) | none (dev-dependencies on `hvworker-boot`, `-hv`, `-vmbus` for the ignored tests) | 41 unit, 1 in `tests/capability.rs`, 5 in `tests/hardening.rs`, 1 in `tests/xsave_state.rs`; 14 ignored partition tests |
| `hvworker-vm` | The monitor: port-I/O device models, hypercall decoder, IC channels, clock, initramfs builders, PCI host (`PciHost`: console, net, balloon), `VmConfig` and the event-driven `Vm` runner on 1 to 8 vCPUs; shutdown and KVP integration-component channels; the opt-in chipset (`chipset_host`: I/O APIC, HPET, RTC, 224f6e0); `Ending::GuestPoweredOff` (from the ACPI sleep control write, with serial text as the fallback) | `-sys`, `-boot`, `-hv`, `-vmbus`, `-pci`, `-virtio`, `-chipset` | 111 unit; 11 ignored boot tests |

Status of what each crate has shown a real guest, and what it has not, is in `ROADMAP.md`; this table says only what exists. The scripts are
`scripts/gate.ps1` and `scripts/run-guest-tests.ps1` (`scripts/README.md`). Other docs: `docs/windows-guest-plan.md` (UEFI and Windows stages),
`docs/vsock-hyperward.md` (the guest-agent link design), `docs/vmbus-storage-plan.md` (VMBus storage and network design note, f951b01), `docs/kvp-investigation.md` (why the guest never reads the KVP negotiation, 0c6989d), `docs/quickstart.md` (build, gates and the `run` options), `docs/irq-clash-notes.md` and `docs/apic-id-notes.md` (research notes). Docs that
are not ours to edit from here: `docs/smp-plan.md`, `docs/virtio-transport-plan.md` and `docs/vmbus-observed.md` (written and kept by
the agents that did that research).
