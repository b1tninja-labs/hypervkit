# Migration step M0: the resolved-configuration oracle (2026-12-20)

M0 of the three target documents (`windows.md` 7.8, `linux.md` 7.7 step 0 to 1, `legacy.md` 12.10) is a test and no production change. It
records, as text under version control, what the program resolves a command line to today, so that M1 (machine profile as data), M2
(one resolver), M3 (flags as aliases of a profile) and M4 (boot from the profile) can each be shown to change nothing.

Added files only: `crates/hvworker/tests/resolved_config_snapshot.rs`, `crates/hvworker/tests/golden/resolved_config/cli_matrix.txt`,
`crates/hvworker/tests/golden/resolved_config/device_subsets.txt` and this note. No call path changed.

## What is rendered

For every command line the test calls the public front end only:

1. `cli::parse(["run", ...])` gives a `RunOptions` or a usage error. The error text is rendered as it is.
2. The options are rendered with their own redacting `Debug` (file paths print as `<path>`).
3. `cli::device_config(&options)` gives the part of `VmConfig` the flags decide. The test then does what `main` does on top of it (the
   shutdown and KVP switches, the probes, `--follow`, the unknown-MSR policy) and replaces the three file openings with placeholders:
   `--windows-disk` and `--ide-disk` open a 512-byte scratch image from the temporary directory, and a Multiboot run gets a 12-byte
   kernel that is only a Multiboot header, one byte per module. Nothing named on a command line is read. The whole `VmConfig` is
   rendered with its derived `Debug` (so a field added later appears in every golden), lists of numbers joined onto one line.
4. The answers derived from it: `cli::ram_limit_mib`, `cli::mem_bytes`, `effective_offer_profile`, `effective_hypercall_profile`,
   `ic_profile`, `ic_engine_enabled`, `pci_devices`, `extras.any()`.
5. The rule checks, each as `ok` or `refused: <text>`: `check_multiboot`, `check_multiboot_smp(cpus)`, `check_legacy` (which includes
   `check_windows`).

Goldens contain no path, no secret, no timestamp and no process id. `the_rendering_is_deterministic_and_names_no_path` enforces it.

## The matrix (134 command lines, and 512 device subsets)

| Group (name prefix) | Lines | Accepted | Refused | What it covers |
|---|---|---|---|---|
| `linux-` | 35 | 21 | 14 | default run; `--kernel wsl`; sizes and reporting flags; replaced and appended command lines; the five initrd sources; console of record; shutdown, KVP, probes; unknown-MSR policy; the CPU, memory and timeout bounds, the 4076 and 3072 MiB device-window edges |
| `dev-` | 25 | 14 | 11 | console, stdin console, `--net`, `--net-switch` with peer and DHCP pool, balloon and target, GPU, framebuffer, snapshots, all Linux devices at once, and each refused pair (`--net` with `--net-switch`, peer without switch, snapshot without a display, stdin console without console, and so on) |
| `win-` | 24 | 13 | 11 | `--guest-dialect windows` and `linux`; `--ic-engine`; `--ic-host-shaped`; netvsc trailing pad; frequency MSRs, reference TSC, `--tsc-hz`; `--windows-disk`; each switch that needs the Windows dialect without it |
| `mb-` | 50 | 14 | 36 | Multiboot kernel, modules and command line; `--multiboot-smp-tables` with 1, 2 and 8 CPUs; `--legacy-irq`; `--ide-disk` with `--ide-compat` strict and legacy; a Hurd-shaped line; every Linux, PCI, VMBus and Windows flag refused with a Multiboot kernel |
| `device_subsets.txt` | 512 | 168 | 344 | every subset of the nine switches `device_combinations.rs` enumerates (`--console`, `--net`, `--net-switch`, `--net-peer`, `--balloon`, `--gpu`, `--framebuffer`, `--fb-snapshot`, `--stdin-console`): result, PCI devices, framebuffer, GPU, memory limit. The 168 and 344 are the figures that test asserts |

(Counts of 2026-12-20 from the golden's own `=== name` and `parse:` lines.)

## How to run and regenerate

    cargo test -p hvworker --test resolved_config_snapshot

A golden that does not exist is written by the first run. To rewrite them after an intended change:

    HVW_UPDATE_GOLDEN=1 cargo test -p hvworker --test resolved_config_snapshot     (PowerShell: $env:HVW_UPDATE_GOLDEN = "1")

then read `git diff -- crates/hvworker/tests/golden/resolved_config` line by line. A diff that is not the change you meant is the bug the
oracle exists to catch. Line endings are compared after `\r\n` becomes `\n`.

To add a command line, add one `(name, &[args])` entry to `LINUX`, `DEVICES`, `WINDOWS` or `LEGACY` (arguments after `run`; names must be
unique) and regenerate; the diff of the golden is the new block only.

## What the oracle does not cover

- **Runtime behaviour.** No partition starts, no guest runs, no byte of ACPI, boot plan, VMBus offer or report is produced. The
  `linux_golden*.rs` tests and the real-host tests pin those; this pins only the configuration they are built from.
- **`main.rs` itself.** `vm_config`, `multiboot_boot`, `read_linux_inputs` and the exit-code mapping are private to the binary. The
  test repeats the three assignments of `vm_config` that matter (shutdown, KVP, probes, follow, unknown MSR) and the field
  assignments of the three file openings. If `main` gains a step, the test does not see it until it is copied there. A step that moves
  that code into the library (M3 or M4) should make the test call it instead.
- **Files.** Kernel and initrd existence (`resolve_kernel`, `check_initrd`), image size and sector checks, the Multiboot header search
  on a real kernel and the Multiboot module caps are not exercised; the placeholders always pass. `--net-switch`'s backend and pump
  (built by `netsim::build` in `main`) are left unset.
- **Boot-time checks that need a boot.** `Vm::boot_*` calls the `check_*` rules and `ram` checks again with the real memory size;
  only the rule functions are called here. `MultibootBoot::validate` is called only inside `check_multiboot`.
- **Fields that are not `Debug`.** Factories print as their type name (`IdeFactory`, `WindowsDisk`, `FollowHandle`); only presence is
  pinned, not what they build.
- **Help text and exit codes.** Pinned by `cli/tests.rs` and `linux_golden_cli.rs`.

## Checklist for the steps that follow (M1 to M4)

1. Start from a clean tree at a commit where `cargo test -p hvworker --test resolved_config_snapshot` passes.
2. M1 (a profile as data, nothing calls it): the goldens must not change. Add the conversion tests the plan names; do not touch
   a golden.
3. M2 (one resolver behind `check_*` and `effective_*`): the `checks:` and `derived:` lines of every case must not change, and every
   `message:` line must stay byte for byte. A reworded refusal is a decision for the owner, not a side effect.
4. M3 (`--machine <name>` and flags as aliases): the old command lines in the matrix keep their goldens unchanged. New lines for the new
   flag are added as new cases, and an alias test (`--legacy-irq` plus the Multiboot flags equals the named profile) compares the two
   resolved configurations with each other.
5. M4 (boot from the profile): the `config:` block of every case must still be what the boot is built from. Add the new field to the
   render in the same commit as the field.
6. A field added to `VmConfig` or `RunOptions` shows up in every golden. Regenerate with `HVW_UPDATE_GOLDEN=1`, read the diff (it must be
   the same one line, with the default, in each block that does not set it), and commit the golden in the same commit as the field.
7. Never regenerate to make a failing step pass. Read the diff first; if the step was meant to be inert, the step is wrong.
8. Gate on a `git archive` copy with your files overlaid, as `AGENTS.md` says, and report which tree the result is from.

## Things the first run showed (read before relying on the goldens)

- The default `ic_engine_config.profile` is `WindowsShaped` for a Linux run; the field is documented as ignored (the engine speaks the
  dialect's profile), so it is a value the Linux run never reads. A profile that replaces `ic_engine_config` must not "fix" it.
- `--ic-host-shaped` is refused by the command line under the Linux dialect, while `with_ic_host_shaped` and `check_windows` accept it
  at the library level ("ignored under the Linux profile"). The two layers disagree on purpose; M2 must keep the CLI refusal.
- The documented memory range (64 to 16384 MiB) is not the accepted range: `--mem-mib` above 4076 is refused, and above 3072 with any PCI
  device. A Multiboot run is refused above 4076 although `MultibootBoot` itself allows up to 4095.
- Multiboot accepts `--unknown-msr` (the one Linux-run option that is not refused), while `--console-of-record`, `--cmdline` and the
  rest are.
- `--netvsc-trailing-pad 0` under the Windows dialect still sets `windows_netvsc: true` (the pad's presence, not its value, decides).
- `legacy_pc` is not a field of `VmConfig` at the commit these goldens were made from (a working-tree edit by another agent adds it:
  `legacy_pc: legacy_irq && multiboot.is_some()`). Whoever lands it regenerates the goldens; the diff must be one `legacy_pc:` line per
  block, `true` only in the cases that have both `--legacy-irq` and `--multiboot-kernel`.

## Mutation checks made

Both on a scratch copy, not in the tree; the snapshot test failed each time and passed again after restoring the file.

| Mutation | Result |
|---|---|
| `DEFAULT_MEM_MIB` 256 to 257 in `cli.rs` | `cli_matrix.txt` differs at line 13 (`mem_mib`) |
| `effective_offer_profile`: the Windows dialect no longer overrides `offer_profile` (precedence) | `cli_matrix.txt` differs in the first Windows block |
| `device_config`: `net: options.net` instead of `options.net \|\| options.net_switch` | both `cli_matrix.txt` and `device_subsets.txt` differ |
