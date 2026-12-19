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
- This is a research prototype: `hvworker-sys` (WHP), `hvworker-vm` (monitor) and five pure model crates exist (`docs/layout.md`); `crates/hvworker` is the command-line program (argument parsing under test, `run` not yet exercised on a guest). Do not add code beyond the row being worked, and do not run an `#[ignore]` partition test without the owner's word in chat in this session.
