# Architecture note: layers, the machine profile and the migration order (decided 2026-12-20)

This note merges three overlapping proposals into one: `docs/targets/linux.md` section 7, `docs/targets/windows.md` sections 7 and 7.8 to
7.12, and `docs/targets/legacy.md` sections 12.6 to 12.11. It also uses `docs/targets/migration-m0-2026-12-20.md` (the M0 oracle) and
`docs/control-plane-design.md` (O1 to O7 decided since, O8 to O10 still open). **Documents only: no source file, flag, crate or test was changed by this note.**

## 0. Status and how to read the claims

- **Decided.** The owner delegated the decisions in this note to the author in chat on 2026-12-20 ("you have more information on the
  subject and can make a better decision"). Each decision in section 1 is recorded as decided, with its reason and what would reverse it.
  A reversal is the owner's to order; nothing here widens a permission, starts a partition or touches an owner question outside the ten
  decisions (the control-plane questions O8 to O10 stay open; O1 to O7 were decided later, section 1, decision 7).
- **Confirmed** means read from a file in this repository on 2026-12-20 (the three target documents, the M0 note, `AGENTS.md`, and
  `crates/hvmkit-sys/Cargo.toml`). **Unconfirmed** means from memory or inferred and not re-read in code; each such claim says so. No
  count or line figure of the three target documents was re-measured here; they carry their own dates (written at 76797ae, HEAD of the
  time).
- The three target documents keep their per-OS content (what a Linux, Windows or Hurd guest needs, evidence, gaps, risks). They defer
  **layering, profile shape, dependency rules and migration order** to this note; a one-line pointer at the top of each says so. Where
  they still disagree with this note on those subjects, this note wins (section 8 lists the disagreements).

## 1. The decisions

Each row: what is decided, why, and what would reverse it.

### D1. The guest dialect is a separate slot from the machine profile, not nested

**Decided.** The Hyper-V-facing side of a run (today `GuestDialect`, plus the wire-format profiles it selects: `OfferProfile`,
`HypercallProfile`, `StorProfile`, `NetProfile`, `IcProfile`, the IC engine and its `HostPolicy`) is its own slot of the definition, beside
the slots for boot, platform, devices and limits. It is a value in its own right (`HyperV{dialect, ...}` or `None`), not a field buried
inside the platform description. A built-in profile name selects a pair: one machine description and one dialect slot value.

**Reason.** (1) The Windows plan needs one boot, device and limit set with two interface values (Path E has the Hyper-V surface, Path P
has none; `windows.md` 7.5), and the Hurd needs `None` while the monitor today still shows the Hyper-V leaves to every guest
(`legacy.md` 12.9 note). A dialect nested in the platform cannot say either. (2) `linux.md` 7.8 rejects nesting for the same reason, and
the M0 note shows what a nested reading would break: the default `ic_engine_config.profile` is `WindowsShaped` for a Linux run and is
ignored there, so "the profile's dialect" and "the config's profile enums" are already two different things that must not be merged by
accident. (3) The enums that write bytes stay in the crates that write them (all three documents agree).

**Reversal.** If a profile is found whose machine description cannot be stated without its dialect (a platform that exists only as a
consequence of a dialect), nest it, in one commit, with a golden diff. Not expected.

### D2. Modules inside `hvmkit-vm` first; no new crate until a migration step proves a boundary; a layer-check test

**Decided.** The profile type, the validator, the platform glue and the guest-interface glue become modules (directories) of
`hvmkit-vm`. No new crate is created by this effort. A crate is extracted only when a migration step shows, with the layer-check test,
a dependency that a module boundary cannot hold, and then one crate per commit with a `pub use` shim at the old path. The layer-check
test (section 4) lands with the first step that adds a module (M1), not at the end.

**Reason.** `hvmkit-vm` is the one assembly point and the report spans all layers (`linux.md` 7.5 and 7.8); extracting `platform` or
`guest_interface` into crates would cost circular `Vm` references and buys nothing while there is one assembly point (`legacy.md` 12.3,
`windows.md` 7.9 both adopt "a crate only when a second member forces it"). A layer that is only prose drifts (all three documents);
the test is the cheap enforcement. `windows.md` 7.10 item 1 leaned toward a new `hvmkit-machine` crate because the layering test is
cheapest across crates; section 4 shows the same test can be written over module paths plus the manifest graph, so the lean is
outweighed.

**Reversal.** A second assembly point appears (a supervisor that builds a `Vm` from a profile, or an embedder that must depend on the
profile without the monitor): then extract the profile and the L0 traits into a crate. Also reversed if the module-path check proves too
weak in practice (a layer violation that the text check cannot see).

### D3. The machine profile is plain Rust data and constants now; one validation function; `--machine <name>` additive; old flags are aliases

**Decided.** The profile is a struct tree of enums and small structs with no behaviour of its own, built by named constructor
functions or constants, checked by exactly one function (`validate`, returning a named error per rule). `--machine <name>` is added
(additive: `--help` gains lines and loses none). Every existing flag stays, keeps its name and its "needs" rule, and **desugars into an
override of the profile** (`--legacy-irq` plus Multiboot flags equals the named profile; `--guest-dialect windows` replaces the
dialect slot value). With no `--machine`, the profile is `linux` and every old command line resolves to exactly what the M0 goldens
say. **A serialised text form of a profile is deferred until a supervisor exists** (decision 7), because a text form is a parser, a
parser takes hostile input, and the repository's habit is a bounded, hand-written, tested parser or none.

**Reason.** The three documents agree on the shape and differ only in the type of the container (`windows.md` 7.4 a struct tree,
`legacy.md` 12.1 an enum, `linux.md` 7.3 a struct); a struct tree is what Path E and Path P sharing boot and devices need. One
validator replaces the usage errors scattered over `cli.rs` and `vm/config.rs` (the M0 note records that the CLI holds the same rules a
second time). Flags as aliases make the whole migration provable by the M0 oracle: the old command lines must resolve unchanged.
`windows.md` 7.12 reversed its own earlier lean (constants only) once a supervisor was assumed; with decision 7 there is no supervisor
now, so constants stand.

**Reversal.** Decision 7 reversed (a supervisor is built), or the owner asks for a profile file. Then a serialised form is designed
together with its parser, its bounds and a hostile-input test suite, as its own step.

### D4. Trait objects at cold seams; enum or generics on the exit-loop hot path; measure first

**Decided.** Control, device registration and the front end (cold, called once or per command) may use trait objects. The exit loop
(`handle_exit` and what it calls per exit: the port and MMIO buses, the wide MMIO decoder, interrupt injection) keeps enums or generics,
and **no change to it is made before the cost of an exit has been measured** on a recording `Hypervisor` (the `dispatch_tests`
harness exists) and recorded in a dated document with the command that produced it. A hot-path seam is accepted only if the measured
cost does not move beyond a margin chosen when the baseline is recorded (the margin is not set here: no measurement exists).

**Reason.** `windows.md` 7.10 item 4 says the exit loop has a cost budget nobody has measured and to measure before choosing;
`linux.md` 7.8 rejects `dyn Platform` per slot because enums keep the profile `Clone`, comparable and printable, which the golden tests
need. Both are satisfied: profiles are data (no trait objects), trait objects only where a backend already is a trait.

**Reversal.** A measurement shows trait-object dispatch on the hot path costs nothing observable (then a seam may use one), or a seam
cannot be written without one.

### D5. Built-in profiles: `linux`, `multiboot-pc` (hurd-i386), `windows-hyperv`, `windows-pc`

**Decided.** Four names. `linux` is today's default, bit for bit (it is the all-default value; the M0 goldens are its definition).
`multiboot-pc` is today's `--multiboot-kernel` with `--legacy-irq` (the class; `hurd-i386` is a preset of it, recorded as a name or a
documented override set, not a fifth type). `windows-hyperv` (Path E, a Hyper-V generation-2 shaped machine) and `windows-pc` (Path P, a
plain PC with no Hyper-V surface) exist as profile **values** that `validate` may refuse with a named blocker (for example the missing
firmware loader, blocker W11), so an unfinished target stays visible in code. A profile that is refused names the blocker; it never runs
partially.

**Reason.** Names and shapes from `windows.md` 7.4 and 7.5 and `legacy.md` 12.9, which agree; `linux-direct` in the Windows and legacy
documents and `linux` in the Linux document are the same value, and `linux` is the shorter name that is not tied to one boot method.

**Reversal.** The owner rules Path P is not wanted (drop `windows-pc`), or another class member forces a new name.

### D6. One worker process per VM

**Decided.** One process owns one partition. Nothing in the layering makes the monitor multi-partition.

**Reason.** It matches the control-plane note's option c and answers the standing finding that two partitions in one process fail at the
second partition's `WHvMapGpaRange` with 0xc0370008 (the three `two_guests_*` tests, `AGENTS.md`); `windows.md` 7.12 item 3 reaches the
same conclusion. L0's "one partition" assumption stays valid.

**Reversal.** The owner wants two partitions in one process (an open owner question in `AGENTS.md`) and a cause for the 0xc0370008
failure other than a per-process limit is found.

### D7. The control plane is not part of this effort now

**Decided.** hvmkit stays a library plus a command-line program. The layer L5 (supervisor, protocol, client library) is reserved in the
diagram and **not built**; no `Control` seam is added. `docs/control-plane-design.md` O1 to O10 stay open and are not answered here (as written; O1 to O7 were decided afterwards, see the amendment below).

**Reason.** The control plane has ten open owner questions about who may start a partition, accounts, transports and where the
supervisor lives (O1 to O10); building any of it would answer them by default. The profile, the validator and the layer rules are
needed by the research use (U-5 of `windows.md` 7.12) whether or not a supervisor ever exists.

**Reversal.** The owner starts the control-plane work. Then: add the `Control` seam at L0 (commands in, events out, transport unknown
to `hvmkit-vm`), design the serialised profile form (D3), and revisit D2 and D9.

**Amended 2026-12-20: reversed by the owner.** A hyperward replacement is in scope (`windows.md` 7.14 records the question and the
answer; the owner also told this note's author to record it). The control plane is therefore part of the effort. The reversal
authorises design work and the order below, not a partition run, and it answers none of O1 to O10 itself (O1 to O7 were decided separately, below). Consequences:

- **L5 is planned, not yet built,** and the `Control` seam is added at L0 (commands in, events out; `hvmkit-vm` never learns the
  transport). **O1 to O7 are decided** (`docs/control-plane-design.md` section 13: "accept all seven defaults", the worker's standard
  input and output as the control channel); O8 to O10 stay open, and no partition run is authorised by the answers.
- **D2** holds for M1 to M3. Its reversal test is met at M4: a trait in a module of `hvmkit-vm` cannot be implemented by the crates
  below it, so M4 extracts one low crate for the L0 traits and the profile.
- **D3:** a bounded text form of a profile, with a hostile-input test suite, is its own step after M3 and before the protocol sends a
  profile. A profile does not describe a whole run (kernel, disks, CPUs, RAM and timeout live outside `VmConfig`), so the VM
  definition is the profile plus those run inputs.
- **Order:** M1 to M3, then a pure protocol crate against a fake worker, then `serve` against a fake VM, then one real partition with
  the owner's word, then the supervisor and command line.
- **Limit:** only Linux and Multiboot guests run today. A replacement cannot manage a Windows guest until that boot path exists.

### D8. hyperward's C# front ends stay as clients; no replacement is planned

**Decided.** hyperward's C# GUI, broker and Python layers are untouched and are not retired in favour of a Rust CLI by this effort.

**Reason.** Nothing in hvmkit's present scope replaces them (D7); this is the default `windows.md` 7.12 question 2 already named.
(That section also says hyperward's code was not re-read; it still was not.)

**Reversal.** The owner decides on a Rust-only front end (it then affects D7 and D9).

**Amended 2026-12-20.** Superseded in part by D7's reversal: a Rust supervisor and command line are now planned for hvmkit's
VMs. hyperward's C# GUI, broker and Python layers are not edited or retired by this effort and remain the tools for Hyper-V VMs.

**Amended again 2026-12-20: reversed by the owner.** Asked whether the replacement should also drop hyperward's C# front ends and
guest agents, the owner answered "Yes, all Rust" (`windows.md` 7.15). The replacement therefore includes its own graphical front
end, broker, client library, CLI and viewer in Rust; none of that is designed by this note. Whether hyperward itself is retired for
Hyper-V VMs or left alone is **not decided**, and nothing here edits it. The reversal starts no partition and authorises no code by
itself.

### D9. Repository option K1 (a separate kit workspace) is deferred; no relocation

**Decided.** All code stays in this repository. K1 of `windows.md` 7.12 (a new repository above hvmkit for the control plane, agents, CLI
and viewer) is neither adopted nor rejected: it is deferred until D7 is reversed. No crate or path is moved for it.

**Reason.** The documents cite crate and file paths heavily, so a relocation is a large mechanical change, and `windows.md` itself
argues for layering inside hvmkit first. Dependency direction is already enforced inside this repository by section 4's test.

**Reversal.** D7 reversed and the supervisor design accepted: then K1 is decided with the owner's answers to O8 and O9, and the move is one
mechanical commit with a path map.

**Amended 2026-12-20.** D7 is reversed, so this is now due when the supervisor design is accepted, with the answers to O8 and O9.
Until then no code moves (superseded by the next amendment).

**Amended 2026-12-22: decided by the owner (D12).** K1 (a separate repository for the control plane) is **not adopted**: the control
plane lives in this repository, under the new base name `hypervkit`. The existing `hypervkit` repository (the Windows broker, crates
`hvkit-*`) is merged in with its history. Nothing is moved yet.

### D10. No Rust guest agent now

**Decided.** No Rust (or other) guest-side agent is started by this effort. hyperward's existing agents stay as they are. No guest binary
enters the tree (`AGENTS.md`).

**Reason.** An agent is a separate artefact built for the guest, serves the control-plane use (U-2) and has no consumer while D7 holds; the
carrier (`hvmkit-guestlink`) exists and is not changed.

**Reversal.** The owner asks for a guest agent; the profile then names it per target (`windows.md` 7.12 item 4) and the decision is made
with the guest-image questions of the Linux and Windows documents.

**Amended 2026-12-20.** D7 is reversed; this decision is unchanged and still open to the owner. Note that hyperward's Windows agent
is C#, so a replacement free of C# end to end would need a new Windows agent; its Linux agent is C.

**Amended again 2026-12-20: reversed by the owner** ("Yes, all Rust", `windows.md` 7.15). The replacement's guest agents, for
Windows and Linux, are to be Rust; none exists yet. `windows.md` reads "all Rust" as including a rewrite of the C Linux agent and
asks to be corrected if that is wrong. No guest binary enters the tree (`AGENTS.md` still holds).

### D11. The machine profile lives in its own crate `hypervkit-machine` (owner-decided 2026-12-22)

**Decided by the owner on 2026-12-22** ("accept all six defaults", given in the parent chat, on the review at
`D:\temp\claude\s\783438191693\scratchpad\profile-structure-decision.md`, written at `df53f0d`; its figures are from that review, not
re-measured here). The six decisions:

1. **A new crate `hypervkit-machine`, layer L3 (`Profile`), zero dependencies.** It holds the profile data, the four built-ins, its own
   spec types (plain typed ids) for the types the profile names, the bounded JSON reader and the text form; later the profile-only
   `validate`. The wire enums stay where they are (rule 5): `hvmkit-vm::machine` keeps `RunInputs`, `to_config`/`from_config` and the
   maps between spec types and wire types, written as exhaustive matches so a new wire variant stops compiling until its map has it.
2. **M4's extraction is split.** The profile crate (P1 and P2 below) is done now and does **not** wait for the D4 cost measurement,
   because it changes no call path (nothing calls `machine` in production). The L0 traits crate follows only after the D4 measurement
   is recorded. The bounded text form (M3b, P4 below) is done **before** M2 and M3, so that the validator and the desugaring are
   written against the profile crate's types, not wire types.
3. **Two low crates, not one:** the profile at L3 and, later, the L0 traits crate at L0. The profile names `Linux`, `Windows` and
   `Multiboot`, so rule 3 keeps it out of L0, and the traits must sit below L1 and L2; they cannot share a crate.
4. **hypervkit takes the profile as a vendored copy**, pinned to an hvworker commit, with a conformance test against the golden corpus
   of step P4; not a path or git dependency (this follows hypervkit's own H1 decision 1). The repository question (K1, O8 and O9) stays
   open. **Superseded 2026-12-22 by D12:** one repository, so the control plane uses the in-workspace crate and no vendored copy or
   conformance corpus is needed for that purpose (the golden texts of P4 stay as the profile's own tests).
5. **The text form is version 1:** the printer emits full data; the parser accepts full data and `base` plus partial slots; unknown
   members are refused. **The owner still wants to see the form before it is treated as stable** (the M3b condition stands).
6. **The bounded JSON reader moves out of `hvmkit-proto` into `hypervkit-machine`;** `hvmkit-proto` re-exports it and keeps its current
   limits.

**What this closes.** The "one low crate for the L0 traits and the profile" of the D7 amendment and of the M4 row (it is two crates);
the "unresolved against rules 4 and 5" paragraph of section 6 (the profile's types are spec types of its own, mapped one layer up);
the section 8 row "Home of the profile and the L0 traits" (the profile is a crate from step P2; the traits crate is later); D3's "text form after the supervisor" and the M3b ordering (now before M2 and M3); and `windows.md` 7.10 item 1, which leaned to
a `hypervkit-machine` crate. **What it leaves open:** the exact member names and the override syntax of the text form (decision 5);
whether `ic_engine_config.profile` (ignored by the monitor) stays in the text form (the review kept it for a bit-for-bit round trip);
whether `hvmkit-proto` survives (**D12 settles the rest: one repository, so the worker reaches the monitor crate inside the workspace; the
older protocol crate is folded into `hypervkit-protocol` at S5, which makes the re-export of decision 6 temporary, and the order of P3
against S5 is open, see below**); M2 and M3 themselves, which wait for P4.

**Does not start any code.** This decision recorded the order below, when P1 to P4 were not started. Since then **P1 to P3 are done**
(640756a, d8c643d, 4c19874) and **P4 is done, but the text form awaits the owner's review** (`docs/profile-text-form-v1.md`, a
proposal; no flag or run path uses it). The crate `hvmkit-vm` was renamed `hvmkit-monitor` in
`4d15232` after most of this note was written; where this note says `hvmkit-vm`, read the monitor crate.

### D12. One repository and one base name, `hypervkit` (owner-decided 2026-12-22)

**Decided by the owner on 2026-12-22** ("accept hypervkit and the six defaults", which listed seven numbered decisions, given in the parent chat after the owner said they no
longer like the `hvm` prefix). Source: the layout plan at `D:\temp\claude\s\783438191693\scratchpad\repo-layout-plan.md` (a read-only
review of 2026-12-22; its figures are from `git`, `ls`, `grep` and `wc` that day and were not re-measured here). The decisions:

1. **The single base name for the whole VM stack is `hypervkit`:** the repository, the binary and the crates `hypervkit-<role>`. This
   **supersedes the earlier `hvmkit` choice** (`PLAN.md` D1), so the profile crate of D11 is **`hypervkit-machine`** (updated above).
2. **One repository, not two.** This reverses the earlier choice of a separate `hypervkit` repository for the control plane (K1) and
   the deferral of D9 above; the layer test of section 4 replaces the repository boundary as the enforcement of dependency direction.
3. **`hyperhurd` is retired as a source.** The Hurd is the `multiboot-pc` profile (D5); its docs fold into this repository, and any
   "everything" bundle is generated from tagged releases and never edited or committed. The owner's rule "kits before `hyperhurd` is
   published" becomes **"kits before `hypervkit` is pushed"**.
4. **The bounded JSON reader stays in-tree** (in `hypervkit-machine`, D11 decision 6) for now; `jsoncore` is reconsidered once published.
5. **`hyperward-rs` is frozen;** the C# `hyperward` stays as it is.
6. **No kit domain monorepos for now.** Kits stay standalone, taken only by crates.io version (a git `rev` pin while a kit is
   unpublished); no cross-repository path dependency and no vendored copy.
7. **A Windows CI runner is added with the first push.**

**Name table** (from the layout plan, with `hvmkit` replaced by `hypervkit` as the owner decided; **no row renames a published crate,
and no name was checked on crates.io**, no network call was made):

| Current | Target |
|---|---|
| directory `D:\code\hvworker` (the repository) | `D:\code\hypervkit` (see the collision below) |
| `hvmkit-*` crates (the old `hvworker-*`), for example `hvmkit-monitor` (earlier `hvmkit-vm`), `hvmkit-sys`, `hvmkit-boot`, `hvmkit-virtio` | the same role with the prefix `hypervkit-`, for example `hypervkit-monitor`, `hypervkit-sys` |
| the command-line crate and binary `hvmkit` | `hypervkit` |
| `hvmkit-machine` (planned, D11) | `hypervkit-machine` |
| `hvmkit-proto` (NDJSON on stdio) and `hvkit-proto` (the frame codec) | one crate `hypervkit-protocol`; the older one is folded in and deleted |
| `hvkit-supervisor`, `hvkit-broker` | `hypervkit-supervisor`, `hypervkit-broker` |
| planned `hvkit-sys`, `-worker`, `-client`, `-cli`, `-agent-*` | `hypervkit-winsys` (avoids a clash with `hypervkit-sys`), `hypervkit-worker`, `hypervkit-client`, the CLI inside `hypervkit`, `hypervkit-agent-linux` and `-windows` |
| the `hyperhurd` crates `hvworker-*` and `kits/` | retired with `hyperhurd`; none is carried over |
| `D:\code\symkit` | `D:\code\symsrvkit` (GitHub already renamed); `yubikeykit` may keep its directory, **never rename the crate `ykit`** |

**Collision the executing step must handle.** A directory `D:\code\hypervkit` **already exists**: it is the Windows broker repository
(crates `hvkit-*`, 13 commits when the plan was written). `D:\code\hvworker` therefore **cannot be renamed to `hypervkit` until that
repository has been moved aside and merged in with its history**, in that order (steps S1, S2 and S3 below). Never delete either
directory, and never rename over the other.

The steps of the layout plan, with its numbering changed where the new name forces a different order (the plan's own order renamed the
directory first, because the target name was then free; plan step numbers are given for comparison). **Status 2026-12-23: S1 to S6 are done (S3a included; S3 is `291eb60` onward), S7 is dropped, S8 is assessed with no replacement, S9 has the directory rename only (git pins fail because `pdbkit` and `certpath` name sibling crates outside their repositories):**

| Step | Change | Proves | Who |
|---|---|---|---|
| **S0** | Freeze: no new repository, no new copy into `hyperhurd/kits`, no new vendored code; record the layout in `D:\code\PORTFOLIO.md` (its section 10 is a "corrections and assumptions log", not a layout section, and it records neither the layout nor the "kits before `hypervkit` is pushed" rule yet; where to put them is the executing step's choice) | none | the owner's yes (given in D12) |
| **S1** (new) | Move the existing `D:\code\hypervkit` aside (rename it to a name that is not `hypervkit`, kept read-only; its choice is the executing step's) | the broker repository is intact (`git status`, `git log`) and nothing refers to the old path in a build | local; **its agent (`hypervkit-h1`) must be idle** |
| **S2** (plan S2) | Bring that repository in **with history**: in a scratch clone, `git filter-repo` moves its docs under `docs/control/`; then in this repository `git fetch` the scratch clone and `git merge --allow-unrelated-histories` | all 13 commits reachable; the gate green with both workspaces' tests and the counts added up | local; revert the merge or reset (nothing is pushed) |
| **S3** (plan S1) | Rename `D:\code\hvworker` to `D:\code\hypervkit`; `git worktree repair` for nested worktrees (or prune them first). **Only after S1 and S2** | the gate passes from the new path | local; **every session in that tree idle** (`hvworker-h4`, `hvw-legacy` and others) |
| **S3a** (new) | Merge the two `AGENTS.md` files into one at the root (see below) | no heading deleted (`git diff` read line by line); the pre-commit hook passes | local |
| **S4** (plan S3) | Rename the crates in one rename-only commit (the name table); add the L5 rows to `layer_check.rs` | `git diff -M` shows only renames; the layer check is green | local |
| **S5** (plan S4) | Fold the older protocol crate into `hypervkit-protocol` and delete it | its tests pass, ported unedited where possible | local |
| **S6** (plan S5) | The profile track P1 to P4 (D11), then delete the vendored JSON reader of the broker repository: the supervisor uses the in-workspace crate | the M0 goldens are byte-identical; one reader is left (`grep`) | local |
| **S7** (plan S6) | **Dropped by the owner on 2026-12-23** ("just ignore hyperhurd completely"): `hyperhurd` is not read, edited, moved or retired by any step here | none | none |
| **S8** (plan S7) | **Assessed 2026-12-23, nothing replaced:** no in-house partition or image-format reader exists; `elfobjkit` parses headers only and is unpublished; no kit covers Multiboot. The one candidate is `vmlinuxkit` for the bzImage setup header (`hypervkit-boot/src/setup.rs`), which is stricter (it requires 0xAA55) and is left as the owner's option | read-only assessment; no build of the kits was run | none unless the owner wants the `vmlinuxkit` swap |
| **S9** (plan S8) | `symsrvkit`: replace its nine `../../../` path dependencies with versions or git pins; rename `D:\code\symkit` | the clean-archive gate passes without junctions | local; the rename needs that session idle |
| **S10** (plan S9) | Docs and registry: `PORTFOLIO.md`, the projecthub registry, the root `AGENTS.md`, the hyperward docs that mention `hvworker`, memory notes | `grep -r hvworker` finds only history | local commits; pushing the workspace root and hyperward needs the owner |
| **S11** (plan S10 and S11) | Create the private repository and push; add the Windows CI workflow with the push (decision 7); archive the old directories; later publish the kits first, then the crates | the remote matches local | **the owner**, each time (repository creation, push and publish) |

**How the tracks fit the steps (decided 2026-12-22 by the owner's instruction to execute S0 to S9, relayed by the parent session).**
- **P3 runs after S5.** After S5 the JSON reader lives in `hypervkit-protocol` (folded in from the old `hvmkit-proto`); P3 moves it into
  `hypervkit-machine::json` and `hypervkit-protocol` re-exports it. Where the P3 and C1 rows above say `hvmkit-proto`, read
  `hypervkit-protocol` from S5 on.
- **Placement of the other tracks.** P1 to P4 are S6. M2 and M3 come after P4. M4 (the low crate, with the `Control` seam) and then M5 to
  M7 come after S6, in that order. C1 (completing the protocol crate) comes after S5; C2 after the `Control` seam of M4; C3 needs the
  owner's word in chat for a partition; C4 comes after C2. None of these is part of the S0 to S9 run.
- **Pins and the rename.** The pins of section 6 name `hvmkit-*` paths. S4's rename-only commit may change the crate-name and path
  strings in the pinned test files and in `layer_check.rs`'s `CRATES` table and nothing else; after it the pins are read with the new
  names, and the golden byte contents must not change.
- **One `AGENTS.md`.** Step **S3a** (new, after S3) merges the root `AGENTS.md` of this repository with the broker repository's, which S2
  moved to `docs/control/AGENTS.md`, into a single `AGENTS.md` at the root; the moved file stays as the control-plane section's source until
  the merge, and no heading is deleted (a heading that a merge makes redundant is edited into its section, not dropped).
In `PLAN.md` these decisions are numbered D8 and D9, in this note D11 and D12.

**Pins that gate every step** are those of section 6 (the golden pins, the four gates and `cargo +1.85 check` on a `git archive` copy
with a fresh target directory, a quiet tree). **No step starts a partition.** The risks recorded by the plan: about 90 docs and 660 lines
of the broker's design cite `hvkit-*`, `hvmkit-vm` and `hvworker-*`, so S4 needs a path map and a grep check; gate time for the
single workspace is unmeasured; whether `hypervkit-sys` builds off Windows is unknown; and the C# hyperward remote is recorded as private
while a memory note mentions a public one, to be checked before S10 touches it (the plan said before its S9, the docs step). **Where this note says `hvmkit-*` or `hvworker-*`
elsewhere, read `hypervkit-*` once S4 lands;** it is not mass-renamed here because the names change again at that step.

## 2. The layers (text diagram)

A layer is a dependency level. Crates and modules are assigned to layers; the crate split stays as it is until the check of section 4
finds a violation worth a move (D2).

```
 L5  control plane (supervisor, protocol, client)      PLANNED (D7 amended); `hvmkit-proto` exists   [O8 to O10 open]
 ------------------------------------------------------------------------------------------------
 L4  front end         `hvmkit` CLI: parses flags, builds a profile (name + overrides), prints the report, exit codes
        |                                  (calls L3; never reaches into L1 or L2 for a decision)
 L3  machine profile   `hvmkit-vm::machine` (module): the profile data, the built-in table (D5), `validate` (D3),
        |              the desugaring of flags into overrides; PURE: no I/O, no WHP, no clock, no dependency
        |              L3 may name L1 and L2 *spec types* (enums), never their implementations
 -----+-----------------+------------------------------------------------------------------------
 L2  guest interface                       L1  platform                      (siblings: no edge between them;
     what the guest's drivers talk to          what machine the guest         they meet only at L0 traits and
     hyperv: hv, vmbus, ic, netvsc,            believes it is on              are composed by the profile)
       storvsc, synthdev, hypercall,           boot: bzImage, Multiboot,
       SynIC, offers, guestlink                  firmware (later)
     virtio: transports and devices          tables: acpi, smp_tables
     legacy PC devices: 16550 receive,       interrupts: PIC injection (extint),
       IDE PIO (ata), later NIC                  I/O APIC; timers: pit, hpet, rtc
     adapters (netport: depends on two       memory map, ram_limit, pci host bus
       L2 crates; netpeer: on netport;       chipset glue: CMOS map, 8042, 0x92,
       nothing else depends on them)           DMA, VGA stubs
 -----+----------------------------------------------+---------------------------------------------
 L0  core   WHP bindings and the only `unsafe` (`hvmkit-sys`); guest memory; the `Hypervisor` trait; vCPU run loop, exit
            dispatch and scheduling (the monitor); port and MMIO bus mechanism and the wide MMIO decoder; `RunReport` and every
            cap and counter; backend traits and backends (`BlockBackend`, `NetBackend`/frame sinks, path policy,
            `hvmkit-netswitch`); L0 knows no guest OS
```

Notes on the draw.

- **The drawing is the intended layout, not today's table.** Compared on 2026-12-21 with `crates/hvmkit-vm/tests/layer_check.rs`
  (read, the test not run), these placements differ, and where they do the test is what is enforced:
  `hvmkit-nic-legacy` is L2 here and `Platform` (L1) there; the 16550 UART in `hvmkit-chipset` is L2 here and `Platform` there; ATA PIO
  is a legacy-PC family here and `Virtio` there until M5; and every module under `vm/` (`offers`, `extint`, `multiboot_boot`,
  `synthdev_wiring`, `hypervisor`, `schedule`, `clock_mask`) is `Core` there, except `multiboot_entry` (`Platform`). The test also places
  modules the drawing omits: `services` (`HyperV`); `devices`, `empty_pci`, `legacy_pci`, `fb`, `initrd`, `initrd_net` and `initrd_tty`
  (`Platform`); `follow`, `msr` and `clock` (`Core`); and the crate `hvmkit-testkit` (test support).
  **Open by the boundary rule below:** `hvmkit-nic-legacy` should be L2 (how a guest talks to the host), so the test or this drawing
  changes; the UART could be defended either way; `initrd_net` and `initrd_tty` build guest payloads and fit neither L1 nor L2;
  `fb` looks like a backend (L0) if it is only a framebuffer sink; and `bus` (L0) names `devices`, `empty_pci` and `legacy_pci` (L1),
  which `MODULE_ALLOW` lists. None of this is decided here.

- **Boundary rule for a device.** In L0 when it is a backend (a file, a switch port); in L1 when it is part of the machine a firmware or
  kernel expects (PIC, PIT, RTC, I/O APIC, PCI host); in L2 when it is how a guest talks to the host (a VMBus channel, a virtio queue,
  an IDE register file). The ATA PIO model is an L2 legacy-PC device on an L0 `BlockBackend` (its home is still `hvmkit-virtio`; M5).
- **Where the three documents differed on layer numbering**, this note takes the Windows and legacy numbering (L0 core, L1 platform,
  L2 guest interface, L3 profile, L4 front end) and puts the control plane at L5. `linux.md` numbered the same things L0 platform
  binding, L1 shared core, L2 platform, L3 guest interface, L4 profile, L5 front end; its L0 and L1 are merged here into L0.
- **Adapters** (`hvmkit-netport`, `hvmkit-netpeer`): `hvmkit-netport` depends on `hvmkit-netswitch`, `hvmkit-virtio` and
  `hvmkit-netvsc` (the last two are L2 siblings), and `hvmkit-netpeer`'s only normal dependency is `hvmkit-netport` (both
  manifests read 2026-12-20; `-virtio` is a dev-dependency of `-netpeer`). `-netport` is the adapter that uses the allowed sideways
  pattern: an adapter may depend on two L2 crates; nothing depends on an adapter except the assembly (the `hvmkit` program, L4, has
  normal dependencies on both) and `-netpeer`, itself an adapter, on `-netport`. `hvmkit-vm` does not depend on either. Two other edges break rule 2 and are in `CRATE_ALLOW`
  (dated 2026-12-21): `hvmkit-guestlink` depends on `hvmkit-virtio` and `hvmkit-vmbus`, and `hvmkit-virtio` on `hvmkit-pci`
  (an L2 crate on an L1 one). `windows.md` 7.2 placed the
  adapters in L0; this note places them as L2 adapters because of their dependencies (section 8).
- **`hvmkit-vm` is split by module, not by crate** (D2): its monitor part is L0, `platform/*` is L1, `guest_interface/*` is L2,
  `machine` is L3. **The `platform/` and `guest_interface/` directories do not exist yet**: `hvmkit-vm/src` is flat today (checked
  2026-12-21) and they are the layout M5 aims at. Until M5 the files are where they are today; the module-to-layer table is data in
  `crates/hvmkit-vm/tests/layer_check.rs` (M1 landed as 07442b3), not a table in this note. Note that the monitor part (`vm.rs`,
  `vm/monitor.rs`) names `GuestDialect`, which rule 3 allows only through the dialect allow-list.
- **The Hyper-V surface is L2 and optional** (D1): `HyperV{dialect, ...}` or `None`. Declaring `None` for the Hurd is a record of intent
  until a behaviour change (with its own default-off field and a test that fails first) makes the monitor honour it
  (`legacy.md` 12.9 note).

## 3. Dependency rules (downward only)

1. **Downward only:** L4 to L3 to {L2, L1} to L0. A lower layer never names a higher one. L5, when built, depends on L3 and L0 types
   only, and **L0 to L2 never depend on L5**.
2. **L1 and L2 do not depend on each other.** They meet through L0 traits (`GuestMemory`, `BlockBackend`, the net frame traits, an
   interrupt-line trait the platform supplies, `Clock`) and are composed by the profile. Within L2 the families (hyperv, virtio, legacy
   PC) do not import one another; the adapter exception is stated in section 2.
3. **No layer below L3 names a target.** L0, L1 and L2 public types do not mention `Windows`, `Linux`, `Hurd` or `Multiboot`. The two
   existing exceptions stay and are listed in the allow-list: profile enums named for a wire shape (`WindowsShaped`, `LinuxObserved`) are
   statements about bytes, and `GuestDialect` itself until M4 moves its decision into the profile.
4. **L3 is pure.** The profile, `validate` and the desugaring have no I/O, no WHP, no clock read, no `unsafe` and no dependency
   beyond the spec types of L0 to L2 that it names (`machine.rs` imports `fb`, `hypercall`, `msr`, `pci_host`, `services`,
   `AtaCompat`, `GuestDialect`, `OfferProfile` and `hvmkit_hv::ic::engine::EngineConfig`, as of 2026-12-21). A profile can be built
   and validated on any machine; its unit tests need no partition. `validate` does not exist yet (M2).
5. **Enums that write bytes stay with the wire format** (`IcProfile` in `hvmkit-hv`, `NetProfile` in `hvmkit-netvsc`, `AtaCompat` in
   `hvmkit-virtio`, `StorProfile`, `HypercallProfile`, `OfferProfile` in `hvmkit-vm`). L3 selects a variant; it does not own it.
6. **A seam's default is the old code.** A trait or module boundary extracted from a hard-coded call keeps that call as its default and
   does not change its arguments or their order. A new capability enters as a profile field first: no new top-level `VmConfig` bool
   without the profile field it desugars from.
7. **Every default is the Linux-observed arm;** a new arm is added, never an existing one edited. New report output is conditional
   (non-zero). New counters saturate; each new cap has a counter and a test that fails first (`AGENTS.md`).
8. **Only `hvmkit-sys` holds `unsafe`.** Unchanged.
9. **Tests may cross layers; production code may not.**

## 4. The layer-check test (D2)

Landed with M1 (07442b3, `crates/hvmkit-vm/tests/layer_check.rs`; its `CRATE_ALLOW` and `MODULE_ALLOW` lists are the allow-lists
and win over any list in this note). The text below is the design; it was **not re-checked against the test file** line by line.
The test places `hvmkit-nic-legacy` (Platform), `hvmkit-proto` (Control) and `hvmkit-testkit` (test support) in its `CRATES`
table; the `-nic-legacy` to `-pci` edge is Platform to Platform and needs no allow-list entry. `hvmkit-viewer` has no layer: the
workspace excludes it, so `cargo metadata` never reports it and the test cannot see it (checked 2026-12-21). As built, the test scans
`crate::<module>` and `hvmkit_<crate>` paths in production code (not only `use` lines), allows Platform only on Core or Platform,
HyperV only on Core or HyperV and Virtio only on Core or Virtio (so it also forbids sideways edges between L2 families), and checks only
`GuestDialect::` for rule 3 (allow-list: `machine.rs`, `vm/config.rs`, `vm/monitor.rs`; the `hvmkit` crate is not scanned).

- **Crate edges.** A test reads `cargo metadata --no-deps` and fails on a normal-dependency edge that the layer table forbids. Edges that
  exist today and break a rule are listed in a **dated allow-list that only shrinks**. Dev-dependencies are checked separately and
  allowed to cross layers (rule 9), but are listed.
- **Module edges inside `hvmkit-vm`.** A text-level check (in the style of `vss_codec.rs`, which reads a file with `include_str!`)
  maps each module path to a layer and fails on a `use` line that goes upward or sideways between L1 and L2, and on `GuestDialect::`
  outside the files named in the allow-list (the preset table, the CLI, the modules the dialect selects).
- **The layer table is data in the test file**, with every existing module of `hvmkit-vm` assigned a layer on the day M1 lands. A new
  module with no layer fails the test.
- **The allow-list may not grow** without a dated line and a reason, reviewed in `git diff`.

### Open check: `hvmkit-sys` and `-boot`, `-hv`, `-vmbus`

`legacy.md` 12.6 reads that `hvmkit-sys` depends on `hvmkit-boot`, `-hv` and `-vmbus` and forbids it by rule (the reason unread
there). **Read on 2026-12-20 from `crates/hvmkit-sys/Cargo.toml` here: those three appear under `[dev-dependencies]` only** (the manifest
shows no normal dependency on them; `AGENTS.md` names `hvmkit-sys/tests/cpuid.rs` and `tests/smp.rs`, but which test uses which
crate was not read). So the question is narrower than the legacy document states. **Still to do before M1's allow-list is written:**
(a) confirm with `cargo metadata` that no normal edge exists; (b) read why each dev-dependency is there; (c) decide whether tests that
need `-boot`, `-hv` or `-vmbus` constants belong in a higher crate's tests so that L0 stays free of upward dev-edges too. If a normal edge
turns up, the constant moves down or is passed in (`legacy.md` 12.7 rule 1), as its own step (M6 or earlier).

## 5. What a profile holds

(Shape only; field names are proposals and nothing here is compiled. The three documents' sketches agree on the content and differ in
naming.)

| Slot | Holds | Today's field or evidence |
|---|---|---|
| name | one of the built-in names, for the report and for `--machine` | none (new) |
| boot | `LinuxDirect` / `MultibootDirect` / `Firmware` (a legal value `validate` refuses with a blocker until the loader exists) | none for Linux (the default); `multiboot: Option<_>` is the only discriminator today |
| platform | memory shape, CPUs, tables (ACPI variant, MP tables), interrupts (xApic, PIC injection, I/O APIC), timers, RTC and CMOS, PCI topology, reset policy | `legacy_irq`, `legacy_pc`, `multiboot_smp_tables`, `chipset`, the function `ram_limit` |
| interface (the dialect slot, D1) | `HyperV{dialect, wire-format profiles, IC engine, host policy, clock opt-ins}` or `None` | `GuestDialect`, `ic_engine`, `windows_*`, `offer_rdv`, `tsc_hz` |
| devices | console, virtio set, IDE disk and compatibility, storvsc and netvsc disks and NICs, framebuffer, display | `console`, `net`, `ide`, `windows_disk`, `windows_display`, ... |
| limits | RAM, CPUs, timeout, unknown-MSR policy | CLI defaults, the function `ram_limit` |

What the profile does **not** hold: file paths, secrets, host addresses, per-run state (those are run inputs, as `--kernel` is).

## 6. Migration order: M0 and M1 (done) to M7

Each step is its own commit (a rename or move is never mixed with a behaviour change; the moves of M5 are one per commit). Every step
must pass the four gates of `AGENTS.md` and `cargo +1.85 check` (on a `git archive` copy with a fresh target directory) and the pins
below. **No step starts a partition.** Any partition run needs the owner's word in chat in that session.

**Pins that gate every step:**

- `crates/hvmkit-vm/tests/linux_golden.rs` and `crates/hvmkit/tests/linux_golden_cli.rs` pass **unedited** (no golden edited, no
  `--help` line moved: additions only). A step that needs one of these edited is a design error; stop and report.
- `crates/hvmkit/tests/resolved_config_snapshot.rs` and its goldens (`crates/hvmkit/tests/golden/resolved_config/`): the diff of
  `git diff -- crates/hvmkit/tests/golden/resolved_config` is **read line by line before commit**, and what is allowed to change
  differs per step (below). Never regenerate to make a failing step pass; if a step was meant to be inert, the step is wrong
  (the M0 note's checklist item 7).
- The partition-test files and the Windows and Multiboot "changes nothing but its own fields" tests still compile and pass
  (`windows_guest_model.rs`, `multiboot_cli_real.rs` and the other ignored files are compiled but **not run**; running them needs the
  owner's word).
- A field added to `VmConfig` or `RunOptions` is added to the golden rendering in the same commit (the M0 note's checklist item 6).

| Step | Change | Changes a call path? | Goldens allowed to change | Gate beyond the common pins |
|---|---|---|---|---|
| **M0** (done: 2f0bc51 and f238694) | the resolved-configuration oracle: 134 command lines and 512 device subsets, rendered as text goldens; a `legacy_pc:` line per accepted case (62 `config:` blocks, 72 refused cases) landed in f238694 | no | n/a | the oracle passes on today's code |
| **M1** (done: 07442b3, 2026-12-21; it also added `tests/resolved_config/conversion.rs` and three lines to `resolved_config_snapshot.rs`) | the profile as pure data (`hvmkit-vm::machine`), the four built-ins of D5, conversions to and from `VmConfig`, the layer-check test of section 4 with its first allow-list | no (nothing calls the new module; it does edit `lib.rs` and adds a directory) | none | round trip: `VmConfig::default()` equals the `linux` profile converted; every M0 case equals the conversion of its desugared profile; a mutation check on one default (break it, watch the test fail) |
| **M2** | one validator behind `check_multiboot`, `check_multiboot_smp`, `check_legacy`, `check_windows` and the `effective_*` methods, which delegate to it | **yes** (rule checks and derived answers) | none: every `checks:` and `derived:` line and every `message:` line byte for byte | each rule appears once in a table test; a reworded refusal is a decision for the owner, not a side effect |
| **M3** | `--machine <name>` and the old flags as aliases that edit the profile; the profile printed in the report only for a non-`linux` profile | **yes** (the front end builds a profile) | old lines unchanged; new cases appear as **new blocks only** | alias test: each old flag set equals the named profile's resolved configuration; moving `vm_config` and the file-opening assignments out of `main.rs` into the library so the oracle calls the real code (the M0 note's gap); owner sees the new flag before it lands (it adds a public flag) |
| **M3b** (D7 amendment; **D11 moves it before M2 and M3, as step P4 of the profile track below**; before any protocol sends a profile) | a bounded text form of a profile (parse and print), with a hostile-input test suite (size, depth, duplicate keys, unknown names, truncation) and a round trip against the built-ins; the form describes the profile only, not a whole run (kernel, disks, CPUs, RAM, timeout stay run inputs, so a VM definition is the profile plus those) | no (a new module; no flag, nothing calls it) | none | the hostile suite fails first on a broken bound (break one, watch it fail); the form is not stable until the owner has seen it, so it carries a version tag |
| **M4** | boot from the profile: `VmConfig` becomes the resolved low-level form that the monitor consumes; then **extract the L0 traits crate**, a separate crate from the profile crate (D7 amendment: a trait in a module of `hvmkit-vm` cannot be implemented by the crates below it, which is D2's reversal test; D11: the profile is `hypervkit-machine`, extracted by P1 and P2 without waiting for the D4 measurement, and this traits crate follows the D4 measurement); then the `GuestInterface` seam, then the `Platform` seam, and the `Control` seam (commands in, events out, transport unknown to `hvmkit-vm`) with its null default, one per commit | **yes** (the largest surface; the hot path possibly) | the `config:` block of every case still what boot is built from; a new field appears as one line per block | **before touching the exit loop: the cost measurement of D4 is recorded**; a recording-double test per seam that the default receives exactly the calls the old code made, in the same order; the existing mutation-audit survivor tests still pass |
| **M5** | module namespaces (`platform`, `guest_interface`, the `::pc` and `::apic` split of the chipset crate, `::multiboot` and `::linux` in the boot crate) with `pub use` shims at the old paths; the ATA model out of `hvmkit-virtio` into a neutral storage crate **only if** a second consumer exists (decided by the check, D2) | **yes** (paths only) | none | number of passed tests unchanged; docs citing old paths still resolve through the shims; one move per commit |
| **M6** | new members as profile values: `multiboot-pc` named, `windows-hyperv` and `windows-pc` accepted by the data model and refused by `validate` with their blockers; each new profile has its own golden | no for the default; **yes** for the new paths | new blocks only | Linux untouched by construction: it never selects them |
| **M7** | tighten the checks (an allow-list that only shrinks, the `hvmkit-sys` edge question closed); optionally one Linux partition run recorded as a new baseline, **only with the owner's word** | no | none | the allow-list diff is read in review |

**Profile track (D11, owner-decided 2026-12-22).** Four steps that make the profile a crate and write its text form. They come
**before M2 and M3**, change no call path (nothing calls `machine` in production), do not wait for the D4 measurement, and run only on
a quiet tree (no uncommitted edit under `crates/`), each its own commit with the four gates and `cargo +1.85 check` on a `git archive`
copy. **Done 2026-12-23** (P1 `640756a`, P2 `d8c643d`, P3 `4c19874`, P4 `48b8e19`); the P4 text form awaits the owner's review. The step
contents are from the review at `D:\temp\claude\s\783438191693\scratchpad\profile-structure-decision.md` (at `df53f0d`, nothing built
or run there).

| Step | Change | Must prove |
|---|---|---|
| **P1** (retype in place, in the monitor crate) | split `machine` into `machine/data.rs` (the profile, built-ins and spec types, with **no `crate::` or `hvmkit_` path**) and `machine.rs` (maps, `RunInputs`, conversions); retype the profile fields to the spec types | `linux_golden*` and the `resolved_config` goldens unedited and green; M1's round trips green (`VmConfig::default()` equals the `linux` profile converted; every M0 case equals its desugared profile); a new test that each built-in's interface maps to the same wire values as today (the two Windows built-ins cannot reach `VmConfig`, so the round trip does not cover them); a test that `data.rs` names no crate path; a mutation check (break one map arm, watch a test fail); the only test-file edit is two lines in `conversion.rs`, read in review |
| **P2** (extract with a re-export shim) | `git mv` `machine/data.rs` to `crates/hypervkit-machine/src/lib.rs`; `pub use hypervkit_machine::*` shim in `machine.rs` (the crate name of D11); one `CRATES` row `("hypervkit-machine", Layer::Profile)` in `layer_check.rs` | the layer check green with **no allow-list change**; `cargo tree -p hypervkit-machine` shows no dependency; every test passes with no edit beyond the `CRATES` row; `git diff -M` shows a rename |
| **P3** (move the JSON reader) | move `hvmkit-proto/src/json.rs` into `hypervkit-machine::json` with a `Bounds` value; `hvmkit-proto` re-exports it and passes its current limits; port hypervkit's four extra bounds (member, item, string and key) as `Bounds` fields, recording the port both ways | `hvmkit-proto` tests unedited and green (same behaviour); new bound tests that fail first when a bound is broken |
| **P4 = M3b** (the text form) | the printer emits full data with a version tag; the parser accepts full data and `base` plus partial slots; unknown members are refused | the hostile-input suite (line over the cap, depth, duplicate and unknown members, wrong types, huge numbers, invalid UTF-8, truncation, a seeded fuzz in the house style); every M0 command line round-trips profile to text to profile (in `crates/hvmkit/tests`, where the desugar is); a one-byte edit is refused or changes exactly that field; golden texts of the four built-ins committed as the profile's own conformance corpus (D12 retires the vendored copy it was first meant for); **the owner sees the form before it is treated as stable** |

**Risks recorded by the review.** The spec crate duplicates defaults and bounds (the `EngineConfig::windows_host()` timings, the
framebuffer and GPU bounds), guarded only by P1's constant-equality and per-built-in tests; two, then three, JSON readers exist across
the repositories until one is retired; and if M2 or M3 lands first it is written against wire types and P1 grows, so P1 and P2 come
first.

**Control-plane track (D7 and D8 amendments).** The reversals add steps after M3; they change no pin above. Each is its own commit
series, and none starts a partition. Order, from D7: M1 to M3, then M3b, then C1 to C4 (D11 moves M3b, as P4, before M2 and M3). M4 (above) and C1 may proceed in either order
once M3b is done, but C2 needs M4's `Control` seam (this dependency is **inferred here**, not stated in D7).

| Step | Change | Needs the owner first |
|---|---|---|
| **C1** | a pure protocol crate (messages, framing, version, bounds) tested against a **fake worker**; every length and count is a stated cap with a counter and a test that fails first (the `AGENTS.md` rule). **`hvmkit-proto` already exists** (bounded NDJSON framing and codec, messages, a worker state machine and an in-memory fake worker; no dependencies), so C1 is its completion, not a new crate; D12 folds it into `hypervkit-protocol` at S5, so after S5 read this row as that crate | none: O1 to O7 are decided (O5 gives the bounds as proposed, unmeasured values) |
| **C2** | `serve`: a worker-side loop that answers C1 messages against a **fake VM** through the `Control` seam | none for the transport: O6 fixes it as the worker's standard input and output; O10 (console tier) before a console stream is exposed |
| **C3** | one real partition driven through `serve`, within the standing envelope (one partition, at most 2 vCPUs, 60 s, no disk, no external network) | **the owner's word in chat in that session**, per partition run |
| **C4** | the supervisor and the command line (D7), then the Rust front ends, broker, client library and viewer the owner asked for in D8's second amendment (not designed here) | O8 (one service binary); the repository question (O9, K1) is closed by D12 |

**Limits that stay.** Only Linux and Multiboot guests run today; a replacement cannot manage a Windows guest until that boot path
exists (D7 amendment). Whether hyperward itself is retired for Hyper-V VMs is not decided and nothing here edits it (D8). Agents inside
guests are all Rust by the owner's answer (D10); none is designed here. `hvmkit-proto` is already in the layer test as `Control`; the
layer-check test must list any new crate with its layer on the day it is added (section 4). **Beyond D7 and labelled inferred here:**
the hostile-input cases listed for M3b, the version tag on the text form, the `Control` seam's placement and null default inside M4, and
the seam order; D7 says only "added at L0" and "a bounded text form ... with a hostile-input test suite". M4's "one low crate for the
L0 traits and the profile" was unresolved against rules 4 and 5 (the profile names types that live in L1/L2 crates and in
`hvmkit-vm`); **D11 (owner-decided 2026-12-22) closes it:** two crates, the profile with spec types of its own mapped one layer up. D3's "deferred until a supervisor exists" is superseded by the D7 amendment (M3b).

**Which steps need a quiet tree.** M0 only added files. **M1 and every later step touch files other agents edit** (`vm/config.rs`,
`cli.rs`, `lib.rs`, `handle.rs`, `multiboot_boot.rs`, the chipset and boot crates, and a working-tree change in
`crates/hvmkit-boot/src/elf.rs` was present when this note was written), so they run **only after the real-gnumach boot agent has
committed** and the tree has no uncommitted edit under `crates/`; a gate is taken on `git archive HEAD` with a fresh target directory
(`AGENTS.md`). M1 changes no call path but still needs the quiet tree because it adds a module to `hvmkit-vm`'s `lib.rs` and the
layer-check test names every module. M2, M3, M4 and M5 change call paths and are the risky steps; roll back is a revert of one commit.

Estimated sizes in the three documents (about 1,000 lines for the first steps, about 1,500 moved for the seams) are the authors'
guesses, not measured, and are not repeated as a plan.

## 7. Findings from M0 that M2 must preserve, or the owner must rule on

From `docs/targets/migration-m0-2026-12-20.md` ("Things the first run showed"). M2 keeps every one byte for byte unless the owner rules;
none is fixed by a refactor.

| Finding (M0 note) | M2 rule | Owner ruling needed? |
|---|---|---|
| The default `ic_engine_config.profile` is `WindowsShaped` for a Linux run; the field is ignored there | a profile that replaces `ic_engine_config` must not "fix" it; the Linux default keeps the same value in the rendered config | no (keep); note that it makes "the profile's dialect" and the config field two things (D1) |
| `--ic-host-shaped` is refused by the CLI under the Linux dialect, while `with_ic_host_shaped` and `check_windows` accept it at the library level | the CLI refusal stays, with its message; the library accepts it as before | **yes**, if the owner wants the two layers to agree (either the library refuses or the CLI allows); until then the validator keeps both behaviours, which means the validator needs a "front end" strictness, not just one rule set. This is the one place where "one validation function" meets two intentional behaviours: the CLI check is part of the front end (L4) and the library check part of L3 |
| The documented memory range (64 to 16384 MiB) is not the accepted one: `--mem-mib` above 4076 is refused, above 3072 with any PCI device; a Multiboot run is refused above 4076 although `MultibootBoot` allows up to 4095 | preserve both numbers and the refusal texts | **yes**: which number is right (4076 or 4095), and whether the documentation or the code moves |
| Multiboot accepts `--unknown-msr` (the one Linux-run option not refused) | keep it accepted | no |
| `--netvsc-trailing-pad 0` under the Windows dialect still sets `windows_netvsc: true` (presence, not value) | keep: a profile field for the pad needs to distinguish "absent" from "zero" | no |
| `legacy_pc` is a `VmConfig` field derived as `legacy_irq && multiboot.is_some()` | landed with the golden regeneration f238694 (log subject, **not re-read**); M2 keeps the derivation | no |
| Gaps the oracle does not cover: `main.rs` private functions, file existence, boot-time rechecks with the real memory size, factory presence only | M3 moves the `main.rs` steps into the library so the oracle can call them; until then M2 must not change code that only `main` calls without a test of its own | no |

## 8. Where this note disagrees with the three target documents

| Subject | Target documents | This note | Effect |
|---|---|---|---|
| Home of the profile and the L0 traits | `windows.md` 7.10 item 1 leans to a new `hvmkit-machine` crate; `windows.md` 7.6 proposes a `hvmkit-fw` and a `hvmkit-storage` crate; `linux.md` 7.5 and `legacy.md` 12.8 a module of `hvmkit-vm` | a module of `hvmkit-vm`; no new crate for M1 to M3 (D2); the D7 amendment extracted one low crate at M4, as `windows.md` 7.14 proposes; **D11 (2026-12-22) replaces that with two crates:** the profile in `hypervkit-machine` (steps P1 and P2; named `hvmkit-machine` when decided, renamed by D12) and the L0 traits crate after the D4 measurement | `windows.md` 7.6 rows marked "new crate" become "later, when forced" |
| Dialect as a field of the profile | `windows.md` 7.4: `interface.hv_surface.dialect`; `legacy.md` 12.8: `hyperv: Option<HypervProfile>` inside the interface set | a separate slot beside boot and platform (D1) | `windows.md` 7.4 already puts `hv_surface` in a slot beside boot and platform, so only `legacy.md` 12.8 nests it; see the reading below |
| Serialised profile | `windows.md` 7.12 item 1: a text form is required once there is a supervisor | deferred with the supervisor when written (D3); **its own step M3b** after the D7 amendment; **before M2 and M3 as step P4** since D11 (2026-12-22) | follow the amendment |
| The `Control` seam (a sixth seam) | `windows.md` 7.12 item 2 adds it | not added when written (D7); **reversed by the D7 amendment** (a hyperward replacement is in scope), so `windows.md` 7.12 item 2 and 7.14 stand | follow the amendment |
| Layer check timing | `windows.md` 7.7 rule 7: with M1; `legacy.md` 12.10 said M7, but `legacy.md` now says M1 (its 16.3) | with M1, an allow-list that only shrinks | agreed; M7 tightens |
| Step order | `windows.md` 7.8 has M4 extracting seams before module moves; `legacy.md` 12.10 is now superseded and adopts this order; `linux.md` 7.7 is now a pointer to this note | boot-from-profile, then the two seams, then module moves (M4 then M5) | M4 is split in three commits |
| `hvmkit-netport` and `-netpeer` layer | `windows.md` 7.2 lists `-netpeer` (and `-netswitch`) in L0; `-netport` is not in 7.2, and `windows.md` 7.13 says 7.2 was wrong there | L2 adapters: `-netport` depends on two L2 crates, `-netpeer` on `-netport` | not a code move |
| `hvmkit-sys` edges | `legacy.md` 12.6: depends on `-boot`, `-hv`, `-vmbus` (`legacy.md` now marks that wrong, dev-dependencies only, its 16.2) | dev-dependencies only, per the manifest read on 2026-12-20 | agreed; the remaining open check is in section 4 |
| Repository | `windows.md` 7.12 recommends K1 | deferred when written (D9); **due, not decided** after the D7 reversal (its amendment; O8 and O9); **decided 2026-12-22 (D12): K1 is not adopted, one repository** | no code moves until the steps of D12 are run; the existing `D:\code\hypervkit` directory is moved aside and merged first (S1 and S2) |
| Guest agent | `windows.md` 7.12 item 4 names a Rust agent as one answer | none when written; **reversed 2026-12-20** (`windows.md` 7.15, D10's second amendment): Rust agents | no guest binary enters the tree; none is designed here |
| L1 over L2 | `legacy.md` 12.7 rule 3: L1 never imports L2 (one direction) | rule 2: L1 and L2 do not depend on each other | `legacy.md` 16.3 adopts this note's rule; its 12.7 text is not updated in place |
| ATA extraction | `windows.md` 7.6 and its M5: a `hvmkit-storage` crate unconditionally; `legacy.md` 12.3: an `hvmkit-ata` crate; `linux.md` 7.5 and `legacy.md` 16.3: only when a second consumer exists | M5: a neutral storage crate only if a second consumer exists (D2); its home today is `hvmkit-virtio`; the name is open | follows `linux.md` and `legacy.md` 16.3 |

**Reading of D1 to confirm.** The instruction was "the guest dialect is a separate slot from the machine profile, not nested". This
note reads it as: the dialect is a sibling slot of boot, platform, devices and limits (not a field inside any of them), and a built-in
profile name selects a pair. If the intended meaning was stronger (the profile type has no dialect at all and `--machine` and
`--guest-dialect` are two independent inputs that a third function combines), the difference is small (the pair is the combination), but
the `--machine windows-hyperv` name would then not imply the Windows dialect, and `windows-hyperv` would need to be a preset of both. The
author judged the first reading the one that keeps one name per machine; **flagged for the owner.**

## 9. What this note does not do

- It does not change code, a flag, a test or a golden.
- It does not answer O8 to O10 (O1 to O7 were decided by the owner, `docs/control-plane-design.md` section 13), the `W11` to `W15` and `B-Q1` to `B-Q11` questions, or any other open owner question of `AGENTS.md`.
- It claims few sizes, counts or timings (section 6 states 134 command lines and 512 subsets, from the M0 note); the three documents'
  figures carry their own dates.
- No partition, VM or Hyper-V script was started; nothing was downloaded; nothing under `D:\hurd` was opened.
- Unconfirmed in this note (from memory or inference): the details of the layer-check test (section 4); that M1 needs the quiet tree
  only because of `lib.rs` and the module table; that the margin for the exit-loop measurement can be set when its baseline is recorded;
  the layer assignment of every `hvmkit-vm` module (to be written down when M1 lands); the names `machine`, `platform` and
  `guest_interface` for the directories.

## Sides (added 2026-12-23)

The layers above say what a crate may name. The refactor of `docs/refactor-plan-2026-12-23.md` added a second axis,
the side a crate runs on (protocol, common, host, guest, client), so that guest and client code can be built without
the worker. Both are checked by `hypervkit-monitor/tests/layer_check.rs`; the current map is "Sides and crates" in
`docs/layout.md`, and crate names in the text above are those of its date.
