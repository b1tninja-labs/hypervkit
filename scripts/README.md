# Scripts

Windows PowerShell 5.1, no modules, no network, no elevation. Run from the repository root.

## gate.ps1

Runs the four gates in order and stops at the first failure: `cargo fmt --check`,
`cargo clippy --all-targets -- -D warnings`, `cargo test` (non-ignored tests only), and
`cargo doc --no-deps` with `RUSTDOCFLAGS=-D warnings` set for that child process only. It prints the time per
step and a summary, and refuses unless the current directory is the hvworker root (workspace `Cargo.toml`
and `git rev-parse --show-toplevel` agree).

    scripts\gate.ps1
    scripts\gate.ps1 -Package hvworker-pci          # restricts every step with -p

Exit codes: 0 all passed, 1 a step failed, 2 wrong directory.

## run-guest-tests.ps1

Runs the `#[ignore]` partition tests of `crates/hvworker-vm/tests/linux.rs` and `crates/hvworker-sys/tests/*.rs`
one at a time. These tests create hypervisor partitions on the host, so the script refuses to run unless
`-IKnowThisStartsPartitions` is given, and only with the owner's word in chat for the session (`AGENTS.md`).
The approved envelope is 1 partition at a time, at most 2 vCPUs, 256 MiB, 60 s, no disk or network; the script has
no parameter to change it (the limits live in the tests).

It scans only those two places, so the ignored tests of `crates/hvworker-vm/tests/kvp_linux.rs` (2),
`crates/hvworker-vm/tests/probe_linux.rs` (3), `crates/hvworker-vm/tests/storvsc_linux.rs` (2) and
`crates/hvworker-vm/tests/netvsc_linux.rs` (1) are not listed by `-List` and are not run by it: `-List` printed 26
ignored tests (11 + 15) at 7567e11, and the workspace held 34 at f3c4f8d (`--ignored --list`; `-List` was not re-run since 7567e11,
but the script's file list, `crates/hvworker-vm/tests/linux.rs` and `crates/hvworker-sys/tests/*.rs`, is unchanged, so 26 is 11 + 15).
The script was not edited for the eight it omits, so the storvsc (including the stage 2 absent-target test), netvsc, KVP and probe real-guest tests are run by hand,
with the owner's word in chat, as `cargo test -p hvworker-vm --test <name> -- --ignored --nocapture`.

    scripts\run-guest-tests.ps1 -List                         # names only; runs nothing, needs no switch
    scripts\run-guest-tests.ps1 -List -Filter apic
    scripts\run-guest-tests.ps1 -IKnowThisStartsPartitions -Filter two_processors
    scripts\run-guest-tests.ps1 -IKnowThisStartsPartitions -TimeoutSeconds 90

- Each test binary is built first (`cargo test --no-run`), then started alone with `--ignored --exact <name>`.
  A test that outlives `-TimeoutSeconds` (default 150, range 10-600) is killed; only the process the script
  started is ever killed.
- A lock file `%TEMP%\hvworker-guest-tests.lock` stops a second instance (exit 3).
- Logs go to `%TEMP%\hvworker-guest-logs-<timestamp>\` (printed at the end), never into the repository.
- Before the first run, around each run and after the last, the process ids of `vmwp`, `vmmem`, `vmms` and
  `vmcompute` are compared, and leftover test processes of this repo are looked for. Changes are reported as
  warnings only; nothing is stopped. A `vmmem`/`vmwp` change during a run can be the test's own partition.
