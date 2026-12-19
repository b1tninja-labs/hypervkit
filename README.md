# hvworker

hvworker: a user-mode virtual machine monitor on the Windows Hypervisor Platform (WHP), written in Rust.

Status (2026-12-19): a research prototype, not a usable product. On the development host, with the owner's word in chat, it has
booted the host's WSL2 Linux kernel (read in place, never copied) in a WHP partition on one and on two virtual processors, shown it
the Hyper-V synthetic interface (SynIC, hypercall page) and a VMBus with two offered channels, and had an unmodified Linux `hv_utils`
answer a heartbeat and a time-sync exchange. A PCI host bridge, a virtio-pci transport and a virtio console are attached to the
guest: it enumerated the device (`1af4:1043` at `00:03.0`), set `DRIVER_OK` and exchanged bytes with the host over `hvc0` through
MSI-X delivered with `WHvRequestInterrupt` (2026-12-19, 8 interrupts, none dropped). Two processors boot and exchange the
integration components (`Max logical packages: 1` after topology CPUID overrides), and the monitor loop is event-driven (one wake-up
in a 60 s run). Virtio network and balloon devices are attached by written tests whose runs `ROADMAP.md` does not itemise; block and
vsock device models exist and are unit-tested only. There is no disk or network a guest can use, no shell in the guest, no Windows
guest, and the KVP and shutdown codecs are written but not offered to a guest. `ROADMAP.md` holds every claim with the test that
backs it. The `hvworker` program (`info`, `help`, `run`) parses its arguments under test; `run` has not been exercised on a guest
from the binary. Every crate is `publish = false`.

Nothing in this repository starts a partition unless an ignored test is run on purpose (`PLAN.md` D3). Other people's VMs run on the
development host.

## Crates

See `docs/layout.md` for the map. In short: `hvworker-sys` is the only crate with `unsafe` (WHP bindings), `hvworker-vm` runs a guest,
and the rest are pure models with unit tests (`hvworker-hv`, `hvworker-vmbus`, `hvworker-boot`, `hvworker-pci`, `hvworker-virtio`); `hvworker` is the command-line program.

## Use

    cargo add hvworker    # after the first publish; the name is not yet reserved
    cargo run

## Develop

    cargo fmt --check
    cargo clippy --all-targets -- -D warnings
    cargo test
    cargo doc --no-deps

Minimum supported Rust version: 1.85 (see `docs/msrv.md`). Contributing: `CONTRIBUTING.md`.

## Scripts

`scripts\gate.ps1` runs the four gates; `scripts\run-guest-tests.ps1` runs the ignored partition tests one at a time, only on purpose. See `scripts/README.md`.
