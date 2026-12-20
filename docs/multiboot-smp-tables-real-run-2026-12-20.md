# Multiboot SMP tables: placement and a real-partition run (2026-12-20)

`--multiboot-smp-tables` (`VmConfig::multiboot_smp_tables`) writes the processor-discovery tables of
`crates/hvworker-boot/src/smp_tables.rs` into the guest's BIOS area before a Multiboot kernel starts. Opt-in; off by default; the
Linux boot path and its transcripts are untouched.

## What it does

| Item | Value |
|---|---|
| Flag | `--multiboot-smp-tables`; needs `--multiboot-kernel` and `--cpus` of at least 2 (usage errors `--multiboot-smp-tables needs --multiboot-kernel`, `--multiboot-smp-tables needs --cpus of at least 2`) |
| Library | `VmConfig::multiboot_smp_tables`, checked with `VmConfig::check_multiboot_smp(cpus)`; `multiboot_boot::prepare_with_smp(boot, mem, Some(cpus))` |
| ACPI | RSDP at 0xE0000, then RSDT, XSDT and MADT, each 16-byte aligned |
| MP | floating pointer at 0xF0000, `PCMP` table at 0xF0010 |
| Local APIC | 0xFEE00000 |
| I/O APIC | `chipset_host::IOAPIC_BASE` = 0xFEC00000, id = the processor count (as `chipset_tables` already gives the Linux MADT) |
| ISA overrides | none: the chipset wires ISA interrupt n to pin n (`chipset_host.rs` module documentation) |
| Report | stderr line `multiboot smp tables: N cpus at 0x000e0000` (the area start), only when enabled |

## Placement checks

The Multiboot memory map the guest gets (`MultibootBoot::layout`) already has 0x9F000 to 0x100000 as **reserved**, so the BIOS area
0xE0000 to 0xFFFFF is never offered as free RAM, and the loader refuses a kernel or module there. `place_smp_tables` checks the
span anyway against the kernel, every module, the information block, the GDT (0x7000) and the memory map (the span must lie in one
reserved region), names what it would overlap, and refuses before writing anything. Guest memory is RAM from address 0, so the
area is RAM-backed.

## Real run

`crates/hvworker/tests/multiboot_smp_real.rs`: a hand-assembled Multiboot kernel (the assembler of `tests/stub_asm`, read-only)
scans 0xF0000 to 0xFFFFF for `_MP_` and 0xE0000 to 0xFFFFF for `RSD PTR `, validates the floating pointer checksum, the `PCMP`
checksum, both RSDP checksums, the XSDT and the MADT checksums, counts type-0 MP entries and enabled MADT local APIC structures,
reads the local APIC and I/O APIC addresses, prints them to COM1 and powers off. Run with
`scripts\run-guest-tests.ps1 -IKnowThisStartsPartitions -Filter multiboot_smp` from a clean `git archive` copy (the script's file
list needs `multiboot_smp_real.rs` added; the copy had it added), 64 MiB, `--cpus 2` and `--cpus 4`, through the built binary.

Measured 2026-12-20, one run each, exit code 0, "guest powered off":

| `--cpus` | MP floating pointer | MP processors | MP local APIC | RSDP | MADT enabled local APICs | MADT local APIC | I/O APIC | stderr line | exits (vp 0) | wall |
|---|---|---|---|---|---|---|---|---|---|---|
| 2 | 0x000F0000 | 2 | 0xFEE00000 | 0x000E0000 | 2 | 0xFEE00000 | 0xFEC00000 | `multiboot smp tables: 2 cpus at 0x000e0000` | 122 | 62.6 ms |
| 4 | 0x000F0000 | 4 | 0xFEE00000 | 0x000E0000 | 4 | 0xFEE00000 | 0xFEC00000 | `multiboot smp tables: 4 cpus at 0x000e0000` | 122 | 70.3 ms |

Every checksum the kernel computed was 0 (the kernel prints `BAD` otherwise). The first attempt printed `RSDP=none`: the test
kernel's constant for the second RSDP signature dword was wrong (`PTR ` written as ` PTR`); the tables were right, and the
corrected constant found them.

## What this does not show

Only processor 0 ran in these runs (`exits per vp: [122, 0]` and `[122, 0, 0, 0]`): the tables are present and correct, but no
application processor was started, so whether a kernel such as gnumach brings its processors up from them is still **unknown**
(`docs/smp-startup-2026-12-20.md`). The MP half of the layout is from memory and unconfirmed (`docs/smp-tables-2026-12-20.md`).
No FADT or DSDT is built.

## Mutation checks

Both applied in a clean copy, seen to fail and reverted:

1. `place_smp_tables` skipping the `mem.write` of every block (`if false && ...`): the unit test
   `the_tables_for_n_cpus_are_placed_in_the_bios_area_and_found_by_a_scan` fails.
2. The CLI check `--cpus` below 2 weakened to below 1: `multiboot_smp_tables_is_refused_without_its_prerequisites` fails.
