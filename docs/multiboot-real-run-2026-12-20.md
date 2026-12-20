# Multiboot boot mode on a real partition, 2026-12-20

The owner approved (in chat, 2026-12-20) running the ignored partition tests without asking and widening the envelope as needed.
This is the first run of `VmConfig::multiboot` (`Vm::boot_multiboot_with_config`, `multiboot_boot.rs`, `multiboot_entry.rs`, the
`hvworker-boot` loader, the `Entry32` register image of `hvworker-sys`) on a real partition. Before it, nothing in the Multiboot
path had run against WHP.

## What ran

- Tree: a clean `git archive HEAD` copy (`2feae5d`) with only the three new files overlaid (`crates/hvworker/tests/multiboot_real.rs`,
  `crates/hvworker/tests/common/mod.rs`, `scripts/run-guest-tests.ps1`), `CARGO_TARGET_DIR` outside the repository.
- Command: `powershell -File scripts\run-guest-tests.ps1 -IKnowThisStartsPartitions -Filter multiboot -TimeoutSeconds 60`
  (the script's lock file; one partition at a time).
- Envelope used: 256 MiB, 1 vCPU, 30 s run deadline. No disk, no network, no PCI device, no VMBus service. No existing VM, no image
  of anyone else's and nothing under `D:\hurd` was touched. The guest is two kernels assembled in Rust code (`common/mod.rs`):
  an ELF32 file with one `PT_LOAD` segment at 1 MiB, the Multiboot header (magic `0x1BADB002`, flags `0x3`, checksum) at file
  offset 84, 32-bit code after it. No binary file is in the repository. The kernels write to COM1 and end by writing `0x34`
  (`SLP_EN`, `SLP_TYP` 5) to the sleep control port 0x608, which the monitor reports as `Ending::GuestPoweredOff`.
- Tests (all `#[ignore = "needs a partition: owner approved 2026-12-20"]`), all four **passed**, each in about 0.1 s:

| Test | What it asserts |
|---|---|
| `a_minimal_multiboot_kernel_prints_mb_ok_and_powers_off` | serial is exactly `MB OK\n` (EAX was `0x2BADB002`), ending `GuestPoweredOff` |
| `the_multiboot_reporting_kernel_sees_the_magic_and_the_memory_fields` | flags bit 0 set, bits 2 and 3 as configured, `mem_lower` = 0x27C (636 KiB), `mem_upper` = 0x3FC00 KiB (255 MiB of 256) |
| `the_multiboot_entry_register_image_is_protected_mode_with_interrupts_off` | CR0.PE set, CR0.PG clear, EFLAGS.IF and VM clear, CS, DS and SS non-null |
| `a_multiboot_module_and_command_line_reach_the_kernel` | the kernel echoes the command line, the module count (1), the module string and the module bytes |

## Exact results

First run (serial text of the reporting kernel, no module, empty command line):

    MB OK
    flags=00000245
    lower=0000027C
    upper=0003FC00
    cmd=
    END

After the register probe was added to the kernel (same run configuration):

    cr0=00000011   efl=00000046   cs=00000010   ds=00000018   ss=00000018

With a module (`"mod one"`, 12 bytes `hello module`) and command line `root=/dev/hd0 --verbose`: flags `0x24D`, `mods=1`,
`mstr=mod one`, `mdat=hello module`, `cmd=root=/dev/hd0 --verbose`, `END`.

Reading of the values:

- EAX was the bootloader magic `0x2BADB002`, so the loader's register image reached the guest as the Multiboot machine state
  requires for EAX. EBX pointed at a readable information structure (the fields above came from it).
- flags `0x245` is memory (bit 0), command line (bit 2), memory map (bit 6) and loader name (bit 9); `0x24D` adds modules (bit 3).
  The command-line flag is set even when the line is empty.
- CR0 `0x11` is PE plus ET (bit 4, which WHP keeps set), paging off. EFLAGS `0x46` is bit 1 (always set) with ZF and PF from the
  kernel's own `cmp`; IF (bit 9) is clear. CS selector 0x10 and DS/SS 0x18 are the host's GDT slots.
- `mem_lower` = 636 KiB is the loader's own choice (conventional memory ends at 0x9F000); the standard does not fix that number.
- A mutation check: the kernel's expected magic was changed to `0x2BADB003` in the scratch copy; the minimal kernel then printed
  `MB BAD 2BADB002`, the three tests that check the output failed, and the change was reverted.

## WHP errors and deviations

- **WHP error codes: none.** Every call of the boot (`WHvCreatePartition`, `WHvSetupPartition`, `WHvMapGpaRange`,
  `WHvCreateVirtualProcessor`, `WHvSetVirtualProcessorRegisters` with the 32-bit entry image) succeeded and the processor ran to the
  power-off write. No exit context other than the port writes was seen.
- **Deviations from the Multiboot machine state that WHP needed: none found.** No change was made to `regs.rs`,
  `multiboot_entry.rs` or `loader.rs`; no golden value moved. This says only that this register image runs a kernel that reads
  CR0, EFLAGS, CS, DS, SS and EAX/EBX; it does not say the image equals the specification's state in every field (see below).

## What stays unverified

- **No gnumach, no Hurd, no real kernel.** The kernels here are a few dozen instructions; a real kernel uses far more of the
  machine (paging set-up, the GDT it loads itself, the PIT and 8259, interrupts, the ATA disk).
- ES, FS, GS, LDTR, TR, IDTR, GDTR contents, the A20 state, CR4, EFER and the segment limits and attributes were not read back, so
  the exact match to the Multiboot machine state is **unconfirmed** for them. The kernels never loaded a segment register, so a
  bad descriptor would not have shown.
- Reading the Multiboot specification second-hand (the `primarysource` `multiboot` collection is not available), every statement
  about the required state remains **unconfirmed** against the text.
- Not run: more than one vCPU, the `--legacy-irq` chipset (PIT, 8259, receive-capable COM1), the IDE disk, interrupts of any kind,
  a module of page-aligned size beyond 12 bytes, memory above 256 MiB, the CLI flags (`--multiboot-kernel`); only the library path
  through `hvworker_vm::Vm` was exercised.
- The sleep-control power-off was the end signal; a `hlt` with interrupts off was not exercised (the monitor reports
  `Ending::Halt` for it only when the hypervisor produces the exit).

## Gates (clean `git archive` copy of 2feae5d plus the three files)

`cargo fmt --check` exit 0; `cargo clippy --workspace --all-targets -- -D warnings` clean; `cargo test --workspace --no-fail-fast`
2272 passed, 0 failed (the new tests stay ignored); `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --workspace` clean;
`cargo +1.85 check --workspace --all-targets` clean. The target directory was reused from the partition runs, not fresh.
