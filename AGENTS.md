# Instructions for coding agents

`hvworker` is a Rust workspace (edition 2024, MSRV 1.85). Read `docs/layout.md` before adding modules.

## Commands

Run these from this directory; all four must pass before a change is done.

    cargo fmt --check
    cargo clippy --all-targets -- -D warnings
    cargo test
    cargo doc --no-deps

## Invariants

- `unsafe` is forbidden by the lint table in `Cargo.toml`; do not relax it to make something compile.
- Never run `cargo fmt` or `cargo clippy --fix` outside this directory.
- Do not raise `rust-version` without updating `clippy.toml`, `docs/msrv.md` and CI together.
- Do not add a dependency without saying why in the commit message.
- Write scratch output outside the repository; `git add -A` will commit it.
- A test that cannot fail is not a test: break the code once, watch it fail, revert.
- Commit messages carry no AI attribution trailer.
- Nothing in this project may start a partition, a VM or a Hyper-V script on the development host without the owner's word in chat (PLAN.md D3). Other people's VMs run there.
- Every WHP, VMBus or TLFS fact comes from a source recorded in `docs/sources.md`; the `primarysource` catalogue has none of them, so say how a source was read.
- This is a research prototype: `hvworker-sys` (WHP), `hvworker-vm` (monitor) and seven pure model crates exist, `hvworker-chipset` and `hvworker-guestlink` among them (`docs/layout.md`); `crates/hvworker` is the command-line program (argument parsing under test, `run` not yet exercised on a guest). The VMBus probe channel (`hvworker-vmbus::probe`) is attached to the monitor (`VmConfig::probe`, 430acb6; `--probe` on the command line, 7567e11) and tested against a fake platform, but what a real guest writes to it is not recorded yet; the chipset is an opt-in `VmConfig` field with no CLI flag; `docs/quickstart.md` is the new-clone walkthrough. Do not add code beyond the row being worked, and do not run an `#[ignore]` partition test without the owner's word in chat in this session.
- `scripts\gate.ps1` runs the four gates; `scripts\run-guest-tests.ps1` is the only supported way to run the `#[ignore]` partition tests as a batch, refuses without `-IKnowThisStartsPartitions`, and its run path has not been exercised (`scripts/README.md`). It scans only `crates/hvworker-vm/tests/linux.rs` and `crates/hvworker-sys/tests/*.rs`, so the ignored tests of `kvp_linux.rs` and `probe_linux.rs` are not in its list and it does not run them; those are run by hand, with the owner's word, as `cargo test -p hvworker-vm --test <name> -- --ignored`. The approved envelope is one partition at a time, at most 2 vCPUs, 256 MiB, 60 s, no disk or network.
- Caps on guest-chosen state are the host's choice, not observed values: 256 GPADLs and 256 open channels (`hvworker-vmbus`), 1024 KVP items per pool (`hvworker-hv`), a 1 MiB console transmit, a 128 MiB block request and 4096 pending vsock control packets (`hvworker-virtio`), and for the VMBus probe 4096 packets, 1 MiB and 1024 events held undrained (`hvworker-vmbus`). Do not raise one without a test that fails first.
- `hvworker-guestlink` binds `127.0.0.1` only and its port has no access control; do not widen the bind address.
