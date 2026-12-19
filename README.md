# hvworker

hvworker: a user-mode virtual machine monitor on the Windows Hypervisor Platform (WHP), written in Rust.

Status (2026-12-19): a research prototype, not a usable product. On the development host, with the owner's word in chat, it has
booted the host's WSL2 Linux kernel (read in place, never copied) in a WHP partition on one and on two virtual processors, shown it
the Hyper-V synthetic interface (SynIC, hypercall page) and a VMBus with two offered channels, and had an unmodified Linux `hv_utils`
answer a heartbeat and a time-sync exchange. A PCI host bridge, a virtio-pci transport and a virtio console are written and
unit-tested but **not yet attached to a guest**; `WHvRequestInterrupt` and a memory-access exit decoder are bound but not yet run
against one. There is no disk, no network, no shell in the guest, no Windows guest, no KVP or shutdown service. `ROADMAP.md` holds
every claim with the test that backs it; `crates/hvworker` itself is still the placeholder (`name()` only), and every crate is
`publish = false`.

Nothing in this repository starts a partition unless an ignored test is run on purpose (`PLAN.md` D3). Other people's VMs run on the
development host.

## Crates

See `docs/layout.md` for the map. In short: `hvworker-sys` is the only crate with `unsafe` (WHP bindings), `hvworker-vm` runs a guest,
and the rest are pure models with unit tests (`hvworker-hv`, `hvworker-vmbus`, `hvworker-boot`, `hvworker-pci`, `hvworker-virtio`).

## Use

    cargo add hvworker    # after the first publish; the name is not yet reserved
    cargo run

## Develop

    cargo fmt --check
    cargo clippy --all-targets -- -D warnings
    cargo test
    cargo doc --no-deps

Minimum supported Rust version: 1.85 (see `docs/msrv.md`). Contributing: `CONTRIBUTING.md`.
