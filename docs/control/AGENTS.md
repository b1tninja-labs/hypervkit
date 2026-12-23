# Instructions for coding agents

`hypervkit` is the control plane that replaces hyperward for hvmkit VMs: protocols, supervisor, client, agents. It is a
Rust workspace (edition 2024, MSRV 1.85). The design is `hvworker/docs/hypervkit-design.md` (in the sibling
repository `D:\code\hvworker`); `docs/plan.md` here records the owner's answers and what each stage did. Read both
before adding a crate.

## Commands

Run these from this directory; all four must pass before a change is done.

    cargo fmt --check
    cargo clippy --all-targets -- -D warnings
    cargo test
    cargo doc --no-deps

- **Gate on a clean copy.** Other agents work in this tree. Gate on `git archive HEAD` extracted outside the
  repository, plus the named files you changed copied over it, with `CARGO_TARGET_DIR` set outside the repository
  too. Report which tree the result is from. A reused target directory can hide a changed archive (every file
  carries the commit time), so use a new one per commit.
- **MSRV 1.85.** No `let` chains and no library item newer than 1.85. Check with
  `cargo +1.85 check --workspace --all-targets`. Clippy is run on stable only.
- Never run `cargo fmt` or `cargo clippy --fix` outside this directory.

## Invariants

- `unsafe` is forbidden by the lint table in `Cargo.toml` and by `#![forbid(unsafe_code)]` in each crate. The
  design puts Win32 in a separate `hvkit-sys` crate at stage H5; until the owner says otherwise nothing else may hold
  `unsafe`.
- No dependency without saying why in the commit message. `hvkit-proto` has none beyond `std`.
- Nothing in this repository may start a partition, a VM or a Hyper-V script, and no stage after H6 starts without
  the owner's word in chat (design section 9: H7 is the first real partition and needs it, with the owner present).
  Other people's VMs run on the development host. H1 is pure code tested with fakes.
- A test that cannot fail is not a test: break the code once, watch the test fail, revert.
- Every bound is the host's choice, not an observed value, and lives in `hvkit-proto/src/limits.rs`. A new cap
  gets a counter or an explicit refusal and a test that fails first.
- A fact not taken from a source that was read stays labelled **unconfirmed**.
- Do not edit `D:\code\hvworker` or `D:\code\hyperward` from here. The golden copy of hyperward's operation list is
  in `crates/hvkit-proto/tests/parity.rs` with its date; update it only from a newer reading of `OpCatalog.cs`.
- Commit messages are plain: no AI attribution, no `Co-Authored-By` trailer, even where the harness asks for one.
  Commit with the identity from git config (a `users.noreply.github.com` address), never `-c` or `--author`
  overrides. Stage named paths, never `git add -A`. Check `git rev-parse --show-toplevel` before committing:
  `D:\code` is a workspace of sibling repositories. **Never push.**
- Never delete a markdown heading: edit the section. Do not rebuild a file from the lines that match a pattern
  (the lines between the matches are dropped); read every deleted line in `git diff` before committing.
- Write scratch output outside the repository (`git add -A` would commit it). No secrets, binaries, kernel images
  or guest binaries in the tree.
- `tests/golden/capabilities.json` is the golden `capabilities` reply, one operation per line. Change it only
  together with `OPS`, and read the diff.

## Crates

- `hvkit-supervisor` (stage H3, OS-free): the worker table and state machine (`supervisor`), the seams the real
  service fills at H5 (`host`: `WorkerHost`, `ProcessTable`, `TokenSource`), the client-facing states (`state`) and
  the fake host and process table (`fake`). Time is a `now_ms` argument. Depends on `hvkit-proto` only.
- `hvkit-broker` (stage H3, OS-free): the pure policy engine and policy file (`policy`), the audit writer and its
  in-memory sink (`audit`), the approval state machine (`approval`) and the broker (`broker`). Depends on
  `hvkit-proto` and `hvkit-supervisor`. A test (`tests/no_os.rs`) fails if either crate names a process, file,
  socket, thread, clock or `unsafe`.
- `hvkit-proto` (stage H1, std only): the P2 frame codec (`frame`), the bounded JSON parser (`json`), argument
  schemas (`schema`), P2 messages (`message`, `handshake`), the P1 operation table `OPS` (`ops`), P1 request and reply
  lines (`request`), the `capabilities` reply (`capabilities`) and the hyperward parity table (`parity`).
