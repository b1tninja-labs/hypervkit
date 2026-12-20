# The `hvworker` binary booting a Multiboot kernel on a real partition, 2026-12-20

The owner approved (in chat, 2026-12-20) running the ignored partition tests without asking and widening the envelope as needed.
`docs/multiboot-real-run-2026-12-20.md` ran the library path (`Vm::boot_multiboot_with_config`). This run drives the **built
`hvworker` program** (`CARGO_BIN_EXE_hvworker`) through its command line: `--multiboot-kernel`, `--multiboot-module`,
`--multiboot-cmdline`, `--legacy-irq`, `--ide-disk` and `--cpus 2`.

## What ran

- Tree: a clean `git archive HEAD` copy (`0ce67e9`) with the new files overlaid (`crates/hvworker/tests/multiboot_cli_real.rs`,
  `crates/hvworker/tests/stub_asm/mod.rs`, `scripts/run-guest-tests.ps1`), a `CARGO_TARGET_DIR` outside the repository.
- Command: `powershell -File scripts\run-guest-tests.ps1 -IKnowThisStartsPartitions -Filter multiboot_cli -TimeoutSeconds 150`.
  Log directory of the final run: `D:\temp\hvworker-guest-logs-20261220-120933`. All four ignored tests **passed**.
- The test starts the binary with stdout and stderr redirected to files, waits (at most 90 s, then kills only its own child) and
  reads both. Files it writes under the temp directory, removed at the end: the kernel, a 12-byte module (`hello module`) and a
  2048-byte disk image (4 sectors; sector n begins `HVWORKER-SEC<n>`, bytes 510 and 511 of sector 0 are `55 AA`, the rest a
  counting pattern). The kernel is assembled in the test (`stub_asm/mod.rs`, a local copy of the assembler of `common/mod.rs`,
  which was not edited); no binary file is in the repository.
- Envelope: 64 MiB, 1 vCPU (2 in one test), 20 s or 5 s guest timeout; no network, no existing VM, no image of anyone else's.
- The kernel (`cli_kernel`): checks EAX, builds its own GDT, prints `flags`, the command line, the module count, string and bytes,
  then (with the disk) issues `READ SECTORS` for LBA 0 and 1 and `IDENTIFY DEVICE` through the legacy ports, reading each 256-word
  sector with `rep insw`; (with ticks) builds an IDT gate for vector 0x20, remaps the 8259 pair to 0x20 and 0x28 with only IRQ 0
  unmasked, programs the PIT's channel 0 (mode 2, 11932, about 100 Hz), executes `sti` and loops on `hlt` until three interrupts
  have been counted, and prints the count; it ends with `END` and the sleep-control write.

## Exact results

### All flags, one vCPU (`multiboot_cli_kernel_with_module_cmdline_legacy_irq_and_ide_disk`)

Arguments: `run --multiboot-kernel <k> --multiboot-module <m>=mod one --multiboot-cmdline "root=/dev/hd0 --verbose" --legacy-irq
--ide-disk <img> --mem-mib 64 --timeout-secs 20 --verbose`. Exit code **0** after 0.1 s. Stdout:

    --- serial ---
    MB OK
    flags=0000024D
    cmd=root=/dev/hd0 --verbose
    mods=00000001
    mstr=mod one
    mdat=hello module
    sec0=HVWORKER-SEC0..
    sig0=0000AA55
    sec1=HVWORKER-SEC1...
    sig1=00001312
    idsec=00000004
    END

    guest powered off

Stderr (excerpt): `multiboot boot (64 MiB)`, `kernel: 0x00100000..0x001003ee (1006 bytes in memory, file 1006 bytes)`,
`modules: 1 (12 bytes)`, `module 0: 0x00101000..0x0010100c (12 bytes, string 7 bytes)`, `info block: 0x00102000..0x001020d9 (217
bytes), command line 23 bytes`, `gdt: 0x00007000`, `entry: eip 0x00100060 esp 0x04000000 eax 0x2badb002 ebx 0x00102000`,
`registers set on processor 0: 17`, `ended: guest powered off after 210 exits, 7.93ms`, `exits per vp: [210]`,
`io ports (port: count): {1f0: 768, 1f2: 3, 1f3: 3, 1f4: 3, 1f5: 3, 1f6: 3, 1f7: 6, 3f8: 185, 608: 1}`.

Reading: the CLI read the files and reached the library with the right values (flags `0x24D` = memory, command line, modules, memory
map, loader name; command line, module string and module bytes as given). The IDE disk answered `READ SECTORS` (sector 0 text and
the `55 AA` signature, sector 1 text and its last word `0x1312` = bytes 18 and 19 of the pattern) and `IDENTIFY` (word 60 and 61 =
4 sectors). `rep insw` on port 0x1F0 moved 3 x 256 words (768 port accesses, one per element) through the string port path; each of the
three commands wrote sector count, LBA low, mid, high and drive/head once (3 each) and 0x1F7 six times in all (a command write and a status
read per command); no other claim is made about the status polling.

### No legacy flags (`multiboot_cli_kernel_without_the_legacy_flags_boots_and_powers_off`)

`run --multiboot-kernel <k> --mem-mib 64 --timeout-secs 20`: exit 0, serial `MB OK`, `flags=00000245`, `cmd=`, `END`, then
`guest powered off`.

### Two vCPUs (`multiboot_cli_kernel_with_two_vcpus`)

`run --multiboot-kernel <k> --cpus 2 --mem-mib 64 --timeout-secs 20`: the CLI and the library **accept** `--cpus 2` with a Multiboot
kernel. Exit 0 after 0.1 s; serial `MB OK`, `flags=00000245`, `cmd=`, `END`; `guest powered off`. Stderr:
`registers set on processor 0: 17`, `ended: guest powered off after 31 exits, 1.31ms`, **`exits per vp: [31, 0]`**.
So processor 1 was created and run (a thread each) but produced **no exit at all**, and no register image or start-up
(no INIT or SIPI) was given to it. The kernel never tried to start it; what processor 1 executes, if anything, is not known from this run
(it raised no exit, no unhandled exit and no failure in the 1.31 ms the run lasted). A kernel that brings up its second processor
was not run.

### PIT interrupts (`multiboot_cli_pit_ticks_are_not_delivered_to_the_guest_observed_2026_12_20`)

`run --multiboot-kernel <k> --legacy-irq --mem-mib 64 --timeout-secs 5 --verbose`. The 8259 pair and PIT channel 0 were programmed
(`io ports`: `20: 1, 21: 4, 40: 2, 43: 1, a0: 1, a1: 4`, 39 exits), the guest executed `sti` and `hlt`, and **no interrupt arrived**:
exit 0 after 5.1 s, `ended: deadline after 39 exits, 5.01s`, `wakeups 0 (timer 0, poll 0, input 0, cancelled 0)`, serial ends
after `cmd=` (no `ticks=` line, no `END`). The test pins this observation (named with the date) and is expected to fail, and be
changed to expect `ticks=00000003`, when the cause is fixed.

Follow-up probes (library path in a scratch copy, 4 s deadline, `RunReport::diagnostics()`; not kept as tests):

| Guest wait loop | Local APIC SVR | Wakeups | `pit edges` | `pic deliveries` | Result |
|---|---|---|---|---|---|
| `hlt` | untouched | timer 0 | 0 | 0 | no tick |
| `pause` spin | untouched | timer 1 (once) | 1 (coalesced 15) | 1 (vector 0x20) | no tick reached the guest's handler (its `out 0x20` EOI never exited: port 0x20 count stayed 1) |
| `pause` spin, run again | untouched | timer 0 | 0 | 0 | no tick |
| `hlt` | written (0xFEE000F0 = 0x1FF) | timer 0 | 0 | 0 | no tick |
| `pause` spin | written | timer 0 | 0 | 0 | no tick |

The one run with a wake-up delivered a vector to the platform and the guest still did not run its handler; the same configuration
did not repeat it. **Cause not found.** Leads, none confirmed: the monitor's wait for the PIT deadline (`ChipsetHost::next_due`
through `Monitor::next_due`) does not fire reliably when the processor sits in `hlt` or in a loop with no exits;
the delivery uses `InterruptType::Fixed` through the emulated local APIC, which a guest that never enables its APIC (as a Multiboot
kernel on legacy interrupts normally does not) may not receive. The kernel in this test is the ordinary shape of such a guest, so
the second lead matters for any real Multiboot kernel on `--legacy-irq`.

### A usage error needs no partition

`ide_disk_without_legacy_irq_is_a_usage_error_before_any_partition` (not ignored, runs in the normal gate): `--ide-disk` without
`--legacy-irq` exits 2 with `--ide-disk needs --legacy-irq (its interrupt goes through the 8259)` and the disk path appears nowhere
in the output.

## Failures on the way (test stubs, not the program)

- The first `sig0` printed `0000AA00`: the stub loaded the word into EAX and then called `print_str` (which ends with AL = 0)
  before `print_hex`. Fixed in the stub.
- No other deviation: the program's exit codes, the boot summary and the serial text were as documented in `--help`.

## What stays unverified

- A kernel that is not a few hundred bytes of assembler (gnumach, Hurd): not run.
- Interrupts from the 8259, the IDE interrupt (IRQ 14, which the kernel here polls instead), the receive side of COM1
  (`com1_input` has no flag), the HPET and the I/O APIC (no ACPI tables, so no guest finds them).
- More than one processor actually executing guest code.
- `--ide-compat legacy` and write commands (the disk is read-only).

## Gates (clean `git archive` copy of 0ce67e9 plus the new files)

`cargo fmt --check` exit 0; `cargo clippy --workspace --all-targets -- -D warnings` clean; `cargo test --workspace --no-fail-fast`
2369 passed, 0 failed; `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --workspace` clean; `cargo +1.85 check --workspace
--all-targets` clean.
