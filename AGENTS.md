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
- This is a research prototype: `hvworker-sys` (WHP), `hvworker-vm` (monitor) and seven pure model crates exist, `hvworker-chipset` and `hvworker-guestlink` among them (`docs/layout.md`); `crates/hvworker` is the command-line program (argument parsing under test, `run` not yet exercised on a guest). The VMBus probe channel (`hvworker-vmbus::probe`) is attached to the monitor (`VmConfig::probe`, 430acb6; `--probe` on the command line, 7567e11) and has been observed on a real guest (bb3fa3a); `hvworker_vm::storvsc` and `hvworker_vm::netvsc` are stage-1 probe responders (c8fefb4, f2d5516) that answer only the init handshake, give the guest no disk and no NIC, and are library-only (the CLI has no option that installs a responder); the chipset is an opt-in `VmConfig` field with no CLI flag; `docs/quickstart.md` is the new-clone walkthrough. Do not add code beyond the row being worked, and do not run an `#[ignore]` partition test without the owner's word in chat in this session.
- `scripts\gate.ps1` runs the four gates; `scripts\run-guest-tests.ps1` is the only supported way to run the `#[ignore]` partition tests as a batch, refuses without `-IKnowThisStartsPartitions`, and its run path has not been exercised (`scripts/README.md`). It scans only `crates/hvworker-vm/tests/linux.rs` and `crates/hvworker-sys/tests/*.rs`, so the ignored tests of `kvp_linux.rs`, `probe_linux.rs`, `storvsc_linux.rs` and `netvsc_linux.rs` are not in its list and it does not run them; those are run by hand, with the owner's word, as `cargo test -p hvworker-vm --test <name> -- --ignored`. The approved envelope is one partition at a time, at most 2 vCPUs, 256 MiB, 60 s, no disk or network.
- Caps on guest-chosen state are the host's choice, not observed values: 256 GPADLs and 256 open channels (`hvworker-vmbus`), 1024 KVP items per pool (`hvworker-hv`), a 1 MiB console transmit, a 128 MiB block request and 4096 pending vsock control packets (`hvworker-virtio`), for the VMBus probe 4096 packets, 1 MiB and 1024 events held undrained (`hvworker-vmbus`), and, since 29c1d00, in `hvworker-vm`: an outbox of `MAX_OUTBOX` = 256 messages per vCPU (`RunReport::outbox_dropped`), a VMBus log of `MAX_VMBUS_LOG_LINES` = 2000 lines (`vmbus_log_dropped`, and `post_refusals` for refused posts), integration-component ring reads of 64 packets per pass and 4096 bytes per packet, and a UART output of 4 MiB (`serial_dropped`). Do not raise one without a test that fails first, and do not drop anything silently: a new cap gets a `RunReport` counter. Probe memory access (`hvworker-vmbus::probe`, the host's choice): 64 KiB per `ProbeMemory` operation and 64 operations per responder call, and per poll 16 MiB and 1024 operations over every packet (`PollBudget`; a poll stops reading packets when it could not cover another call, `budget_limited_polls`), every refusal counted in `ProbeStats::memory_failures` and by reason (`RunReport::probe_stats`); a reply the guest's receive ring has no room for waits (at most 16 replies, no packet read meanwhile) and is counted in `replies_deferred` and `backpressure_polls`, never dropped silently. Guest RAM may not reach the lowest device window: `ram_limit` (0xC000_0000 with a PCI device, else 0xFEC0_0000), refused with `VmError::RamOverlapsMmio`. A ring page frame number of 2^52 or more refuses the ring.
- The VMBus host refuses an OPEN with `OPEN_REFUSED` when its relid was never offered or its ring GPADL is missing, incomplete or does not split at the downstream offset into two rings of at least two pages (29c1d00). A test that opens a channel must offer the relid and complete a ring GPADL first; two hardening tests were changed because they pinned the old behaviour, so do not loosen the check to make a test pass.
- `post to vp N failed: HResult(-1070268391)` (0xC0350019, `STATUS_HV_OBJECT_IN_USE`) is the occupied-SINT-slot retry and benign (c665329, `docs/vmbus-observed.md`); the monitor retries, and refusals are counted in `RunReport::post_refusals`, not a sign of lost messages.
- `hvworker-guestlink` binds `127.0.0.1` only and its port has no access control; do not widen the bind address.
