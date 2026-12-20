# The Hurd rehearsal kernel, 2026-12-20

No gnumach binary was available (the owner's Hurd image directory is off limits and a download needs the owner), so
`crates/hvworker/tests/stub_asm_gnumach/mod.rs` assembles, byte by byte, a Multiboot-1 kernel that does in order what an early
gnumach is **believed** to do at boot and what the monitor must serve. Everything about what gnumach does is **unconfirmed (from
memory)**. The kernel is an ELF32 file of about 6.4 KB (`stub_asm::wrap`, one `PT_LOAD` at 1 MiB, header flags 3), built with the
assembler of `tests/stub_asm` (not edited). No binary is kept in the repository.

## What it does

Each step prints its values and a `STEP <name> OK` or `STEP <name> FAIL` line to COM1; the kernel carries on after a failure and
ends with `END fails=<n>`, then writes `SLP_EN | S5` to port 0x608.

| Step | What it does | Pass condition |
|---|---|---|
| `multiboot` | EAX magic; prints flags, `mem_lower`, `mem_upper`, the command line and its word count, the module list with strings, the memory map, the loader name | flags carry memory, command line, modules, map and loader name (0x24D) |
| `cpuid` | leaves 0 and 1 | FPU and TSC bits |
| `cmos_base`, `cmos_ext` | CMOS 0x15/16, 0x17/18, 0x30/31, 0x34/35 against the information structure; RTC fields | base within 0 to 4 KiB above `mem_lower`; extended equals `min(mem_upper, 65535)` |
| `kbc_selftest`, `a20_8042`, `a20_port92`, `a20_wrap` | 8042 command 0xAA (0x55), 0xD1 then 0xDF, 0xD0 read-back, port 0x92, a write 1 MiB apart | 0x55; input buffer empties; output port bit 1 set; wrap test sees no aliasing |
| `pic_masks`, `pic_idle` | ICW1 to ICW4 on both 8259s (vectors 0x20, 0x28), both masks 0xFF, IMR read back, IRR and ISR read through OCW3 | IMR 0xFFFF; IRR and ISR 0 |
| `pit_count_moves`, `pit_status` | PIT channel 0 mode 2, reload 11932; the latched count read twice; read-back status | the counts differ and are at most 11932; status low six bits 0x34 |
| `port61_refresh_toggles`, `pit2_oneshot` | port 0x61 bit 4 toggles; channel 2 mode 0 about 10 ms, OUT (0x61 bit 5) goes high | both within a bounded number of reads |
| `gdt`, `idt` | its own GDT (null, code, data), `lgdt`, far jump, selectors; 48 exception stubs plus the vector 0x20 gate in an IDT, `lidt` | CS 8, DS 0x10; the gate's handler is in the alias |
| `paging_high_eip`, `high_alias` | four page tables map 16 MiB, the directory points at them at 0 and at 0xC0000000, CR3, CR0.PG, jump to the alias, the stack moves to the alias | EIP at 0xC...; writes through one map read back through the other |
| `pit_ticks` | unmask IRQ 0, `sti`, `hlt` until 11 interrupts; the TSC distance between ticks is printed (`d=`) | the count is reached |
| `pci_mech1`, `pci_empty_slot` | 0xCF8 write and read back; bus 0, 32 devices, function 0: prints vendor/device and class; an empty slot | 0xCF8 holds its value; the empty slot reads all ones |
| `com1_lsr`, `com1_divisor`, `com1_lcr`, `com1_scratch` | poll the line status for THRE; divisor latch write and read back; LCR; scratch register | LSR 0x60; DLL 0x0C and DLM 0; LCR 3; SCR 0x5A |
| (informational) | the IDE ports with no disk; scans for the MP floating pointer (0xF0000) and the ACPI RSDP (0xE0000) | none |

A vector with no handler lands in a stub that prints `EXC`, the vector and two stack words, then powers off.

## Mutations (the checks must be able to fail)

`Mutation::WrongIcw2` (ICW2 0x30), `WrongMask` (0xFF written before `sti`), `NoEoi` (the handler never sends the end of
interrupt) and `WrongPitChannel` (control word 0x74). Non-ignored tests show each changes the image in one place (or removes the
four bytes of the EOI); the ignored tests boot them and require the checker to name a problem (`docs/hurd-rehearsal-real-run-2026-12-20.md`).

## Tests

`crates/hvworker/tests/hurd_rehearsal_real.rs`: four non-ignored tests (header and size, the stub table, the mutations, the
checker itself) and the ignored partition tests, run with `scripts\run-guest-tests.ps1 -IKnowThisStartsPartitions -Filter hurd_rehearsal`.
Boot arguments: `--multiboot-module <file>=<string>` twice (a Hurd-style `ext2fs` and `exec` string), `--multiboot-cmdline
"console=com0 root=part:1:device:hd0"`, `--legacy-irq`, `--mem-mib 64`, `--timeout-secs 20`; the second test adds `--cpus 2
--multiboot-smp-tables`.

## What it does not cover

gnumach's real driver code, its 4 MiB pages, the local APIC and I/O APIC (no ACPI tables are read by this kernel beyond the scan),
the IDE interrupt, DMA, a second processor actually running, and anything about the Hurd servers. The ISA keyboard and mouse
paths, floppy and the NIC are not exercised.
