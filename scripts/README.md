# Scripts

Windows PowerShell 5.1, no modules, no network, no elevation. Run from the repository root.

## gate.ps1

Runs the four gates in order and stops at the first failure: `cargo fmt --check`,
`cargo clippy --all-targets -- -D warnings`, `cargo test` (non-ignored tests only), and
`cargo doc --no-deps` with `RUSTDOCFLAGS=-D warnings` set for that child process only. It prints the time per
step and a summary, and refuses unless the current directory is the hypervkit root (workspace `Cargo.toml`
and `git rev-parse --show-toplevel` agree).

    scripts\gate.ps1
    scripts\gate.ps1 -Package hypervkit-pci          # restricts every step with -p
    scripts\gate.ps1 -IncludeViewer                 # also fmt, clippy, test, doc and build of crates/hypervkit-viewer

`-IncludeViewer` adds five steps for `crates/hypervkit-viewer`, which is excluded from the workspace (own `Cargo.lock`, `unsafe` allowed in
`win32.rs` only) and so is never reached by the workspace steps: the same `fmt --check`, `clippy --all-targets -- -D warnings`, `test`, `doc --no-deps`
(with `-D warnings`) and `build`, each with `--manifest-path crates/hypervkit-viewer/Cargo.toml`. It is off by default, so the default is still the four gates.
The script starts no partition and runs no ignored test. The MSRV check (`cargo +1.85 check --workspace --all-targets`) is not in the script; CI runs it.
The `-IncludeViewer` path was parse-checked but the script was not run for this change (another agent had uncommitted edits in the tree); the same cargo
commands each exited 0 on a `git archive HEAD` copy of 45b61ee.

Exit codes: 0 all passed, 1 a step failed, 2 wrong directory.

## demo-boot.ps1

Boots the host's WSL2 kernel once under hypervkit and shows the boot as it happens (712c29f): builds `target\release\hypervkit.exe` if it is missing or older than the sources, then runs
`hypervkit run --kernel wsl --initrd builtin-sleeper --follow --timestamps --mem-mib 256 --cpus 1 --timeout-secs 60 --shutdown-after 30`.
**This starts a hypervisor partition** (256 MiB, 1 vCPU, at most 60 s, no disk, no network), so the script refuses and exits 2 unless
`-IUnderstand` is given, and only with the owner's word in chat (`AGENTS.md`). Everything printed is also written to
`docs\demo\boot-<yyyyMMdd-HHmmss>.log` (git-ignored), and the end prints the kernel version line, the `ended:` line, whether the guest
powered off and the exit code.

    scripts\demo-boot.ps1                 # refuses, starts nothing
    scripts\demo-boot.ps1 -IUnderstand    # starts a partition

Recorded runs (2026-12-19, reported by the coordinating agent; the two newest local logs were read): kernel 6.6.87.2, `reboot: Power down`
at 34.99 s and 35.29 s of guest time, `ended: guest powered off` after 43617 exits and 36.18 s and 38.88 s of host time, serial only
(no video). The script was not run for this file, and the refusal path was not run either **(not verified)**.

## run-guest-tests.ps1

Runs the `#[ignore]` partition tests of `crates/hypervkit-monitor/tests/linux.rs`, `crates/hypervkit-whv/tests/*.rs` and, since 48c7c0e,
`crates/hypervkit/tests/real_net_probe.rs` one at a time. These tests create hypervisor partitions on the host, so the script refuses to run unless
`-IKnowThisStartsPartitions` is given, and only with the owner's word in chat for the session (`AGENTS.md`).
The approved envelope is 1 partition at a time, at most 2 vCPUs, 256 MiB, 60 s, no disk or network; the script has
no parameter to change it (the limits live in the tests). `real_net_probe.rs` asks for 1 vCPU, 256 MiB and 45 s with `--net-switch --net-peer 10.0.2.2`, an in-process switch and peer with no host network; whether that sits inside "no network" is the owner's call, and the test was not run for this file **(not verified)**.

It scans only those three places, so the ignored tests of `crates/hypervkit-monitor/tests/kvp_linux.rs` (2),
`crates/hypervkit-monitor/tests/probe_linux.rs` (3), `crates/hypervkit-monitor/tests/storvsc_linux.rs` (2) and
`crates/hypervkit-monitor/tests/netvsc_linux.rs` (3) are not listed by `-List` and are not run by it: `-List` printed 26
ignored tests (11 + 15) at 7567e11 and at 712c29f, and 27 (11 + 15 + 1) on 2026-12-19 on a scratch copy of HEAD 1687349 (`(27 ignored tests; nothing was run)`, a static scan), and the workspace holds 37 at 1687349 (`--ignored --list`, 2026-12-19: 1 in `crates/hypervkit/tests/real_net_probe.rs`, 15 in `hypervkit-whv`, 21 in `hypervkit-monitor`; 36 at 712c29f and 66a3610, 34 at f3c4f8d: the two new ones are in `netvsc_linux.rs`). The one ignored test added since 66a3610 is `real_net_probe.rs`, which is why the script gained its third place. `-Filter` matches the test's name, not its file: `-List -Filter net_probe` printed `(0 ignored tests; nothing was run)` at 1687349, and `-Filter the_real_guest` printed the one test.
The script was not edited for the ten it omits, so the storvsc (including the stage 2 absent-target test), netvsc, KVP and probe real-guest tests are run by hand,
with the owner's word in chat, as `cargo test -p hypervkit-monitor --test <name> -- --ignored --nocapture`.

    scripts\run-guest-tests.ps1 -List                         # names only; runs nothing, needs no switch
    scripts\run-guest-tests.ps1 -List -Filter apic
    scripts\run-guest-tests.ps1 -IKnowThisStartsPartitions -Filter two_processors
    scripts\run-guest-tests.ps1 -IKnowThisStartsPartitions -TimeoutSeconds 90

- Each test binary is built first (`cargo test --no-run`), then started alone with `--ignored --exact <name>`.
  A test that outlives `-TimeoutSeconds` (default 150, range 10-600) is killed; only the process the script
  started is ever killed.
- A lock file `%TEMP%\hypervkit-guest-tests.lock` stops a second instance (exit 3).
- Logs go to `%TEMP%\hypervkit-guest-logs-<timestamp>\` (printed at the end), never into the repository.
- Before the first run, around each run and after the last, the process ids of `vmwp`, `vmmem`, `vmms` and
  `vmcompute` are compared, and leftover test processes of this repo are looked for. Changes are reported as
  warnings only; nothing is stopped. A `vmmem`/`vmwp` change during a run can be the test's own partition.

## view-snapshot.ps1 and ppm2png.py

Turns a P6 PPM written by `hypervkit run --fb-snapshot` into an 8-bit RGB PNG, and optionally opens it. Starts no partition and
reads and writes only the two paths given. `ppm2png.py` is Python 3.12+, standard library only (zlib and struct); the script
calls it with an argument array and `-I`.

    scripts\view-snapshot.ps1 boot.ppm boot.png            # convert
    scripts\view-snapshot.ps1 boot.ppm boot.png -Open      # convert, then Invoke-Item the PNG
    scripts\view-snapshot.ps1 boot.ppm boot.png -Force     # replace an existing boot.png
    scripts\view-snapshot.ps1 boot.ppm boot.png -Watch -MaxIterations 120

The snapshot is the guest's output, so it is validated strictly: magic `P6`, maxval 255 only, width 1 to 1920 and height 1 to 1200,
a payload of exactly width x height x 3 bytes (truncated files and trailing bytes are refused), a regular file of at most 10 MiB.
The output path must end in `.png`, its directory must exist, it must not be the input, and an existing file is never replaced
without `-Force` (`--force` for the Python program). `-Watch` polls the input's mtime and size once a second and re-converts on a
change, for at most `-MaxIterations` polls (default 600, so at most ten minutes); a snapshot caught mid-write is retried on the
next poll. The first write obeys `-Force`; later writes replace the file the loop made. Exit codes: 0 done, 1 refused, 2 no Python.

Tests: `python -I scripts/test_ppm2png.py` (22 tests, fixtures generated in a temp directory, nothing committed; `Ran 22 tests ... OK` on 2026-12-19 from a `git archive HEAD` copy of 1687349).

Added by 5608b6e. On 2026-12-19 at 66a3610 `python -I scripts/test_ppm2png.py` ran 22 tests, all passed, from a `git archive HEAD` copy; `view-snapshot.ps1` itself (the PowerShell wrapper, its `-Open` and `-Watch` paths and its exit code 2 for a missing Python) was **not run** for this file **(not verified)**. The converter was not tried on a real snapshot here: a snapshot from a guest run is recorded in `docs/graphics-plan.md` (milestone 1, run 3, PNG made from it), and which program made that PNG is not stated there. `docs/quickstart.md` does not mention these two scripts yet (it is edited by another agent, not here).
